"""v9.4 WAF autoscaling end to end against PostgreSQL and a fake Oracle Cloud (tests/fake_oci.py,
httpx.MockTransport — no real OCI call is made):

    cd src && set -a && . ../../autoscale.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_waf_autoscale_it.py -q

* scale OUT, automatic: policy API (validation, viewer 403, audit) → high CPU for the out window →
  action → node job (VM from the group's template, autoscale flag) → API restart (new engine) →
  VM running → cloud-init code exchange → gateway online → waits until the group's site is
  deployed on it → NLB backends → action succeeded with the node job's steps mirrored; then
  in-flight / cooldown blockers; a quota failure mid-way → WAF-AUTOSCALE-FAILED + paused
* scale IN: low load for the in window → the newest autoscaler node (never the manual one) →
  drain work request FAILS → rollback (isDrain=false, drain flag cleared) + alert + pause →
  resume → console "Scale in now" (confirm, manual node refused) → UpdateBackend isDrain=true on
  both sets (exact bodies / paths) → wait for connections → removal (backends deleted,
  terminate with preserveBootVolume=false, gateway unregistered) → floor refusal; drain timeout
  path removing a console-created node
* manual group: recommendations (+ install command, WAF-AUTOSCALE-RECOMMEND, once per
  cooldown), Scale out now refused with the command, v9.0 auto_create path skipped, loop lock,
  RBAC route mapping
"""
import asyncio
import base64
import os
import re
import sys
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

IT = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")


async def _nosleep(_s):
    return None


def _dispose():
    from db.db import async_engine
    asyncio.run(async_engine.dispose())


def _rsa():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return k, k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def _code(body: dict) -> str:
    ud = base64.b64decode(body["metadata"]["user_data"]).decode()
    return re.search(r"GL_CODE='?(gbc_[A-Za-z0-9_-]+)", ud).group(1)


class Env:
    def __init__(self):
        from auth.jwt_auth import create_access_token
        from tests import fake_oci as F
        self.tag = uuid.uuid4().hex[:6]
        self.email = f"it-{self.tag}@bank.in"
        self.H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': self.email, 'role': 'super_admin'})}"}
        self.HV = {"Authorization": f"Bearer {create_access_token({'id': 2, 'email': 'viewer-' + self.email, 'role': 'viewer'})}"}
        self.fake = F.FakeOci()
        self.st: dict = {}

    def client(self):
        from main import app
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("10.20.30.40", 5555)), base_url="http://test")

    async def as_tick(self, gid, **kw):
        from waf_engine import autoscale as AS
        return await AS.tick(transport=self.fake.transport(), sleep=_nosleep, group_ids=[gid], **kw)

    async def pv_tick(self, ids):
        from cloud import provision as PV
        return await PV.tick(transport=self.fake.transport(), sleep=_nosleep, do_autoscale=False, job_ids=ids)

    async def setup(self, c, oci_group=True, auto_node=False):
        """Account (through the API so the key is encrypted like in production), a group with one
        site, a manual node and — for an OCI group — a RADIS-created template node behind an
        ACTIVE NLB (and optionally one autoscaler-created node)."""
        from api.v1.waf_gateway_api import _sha
        from cloud import oci
        from db.db import get_async_session
        from models.cloud_model import WafCloudLbs, WafCloudNodes
        from models.waf_gateway_model import WafGatewayGroups
        from models.waf_model import WafGateways, WafSites
        from tests import fake_oci as F
        st = self.st
        key, pem = _rsa()
        if oci_group:
            r = await c.post("/api/v1/cloud/accounts", headers=self.H, json={
                "name": f"it-{self.tag}-oci", "region": "ap-mumbai-1", "tenancy_ocid": F.TENANCY, "user_ocid": F.USER,
                "fingerprint": oci.fingerprint(key), "compartment_ocid": F.COMP, "private_key": pem})
            assert r.status_code == 201, r.text
            st["acct"] = r.json()["data"]["id"]
        async with get_async_session() as db:
            site = WafSites(name=f"it-{self.tag}", hostname=f"it-{self.tag}.bank.in", upstream="10.0.0.9:8080", tls=False)
            db.add(site)
            await db.flush()
            grp = WafGatewayGroups(name=f"it-{self.tag}", mode="active_active", site_ids=[site.id], created_by=self.email)
            db.add(grp)
            await db.flush()
            st["gid"], st["site"] = grp.id, {"id": site.id, "hostname": site.hostname}
            st["tokens"] = {}

            def gw(name):
                tok = "gwt_" + uuid.uuid4().hex
                g = WafGateways(name=name, token_sha256=_sha(tok), token_hint=tok[-6:], group_id=grp.id, created_by=self.email)
                db.add(g)
                st["tokens"][name] = tok
                return g
            m1 = gw(f"it-{self.tag}-m1")
            await db.flush()
            st["m1"] = m1.id
            if oci_group:
                t = gw(f"it-{self.tag}-01")
                await db.flush()
                spec = dict(shape="VM.Standard.E4.Flex", ocpus=2.0, memory_gb=16.0, image_id=F.IMAGE, availability_domain=F.AD,
                            subnet_id=F.SUBNET, assign_public_ip=True, boot_volume_gb=50)
                tj = WafCloudNodes(mode="automatic", account_id=st["acct"], group_id=grp.id, gateway_id=t.id, gateway_name=t.name,
                                   display_name=t.name, state="done", step="done", instance_ocid=F.EXISTING, private_ip="192.168.1.38",
                                   lb_backend=True, control_url="http://140.238.1.1:8000", ssh_key_ids=[], steps=[], created_by=self.email,
                                   **spec)
                db.add(tj)
                ips = ["192.168.1.30", "192.168.1.38"]
                st["t1"], st["tj"] = t.id, None
                if auto_node:
                    a = gw(f"it-{self.tag}-02")
                    await db.flush()
                    iid = "ocid1.instance.oc1.ap-mumbai-1.autonode"
                    self.fake.instances[iid] = {"id": iid, "displayName": a.name, "lifecycleState": "RUNNING", "shape": spec["shape"],
                                                "availabilityDomain": F.AD, "compartmentId": F.COMP, "freeformTags": {}, "_polls": 99,
                                                "_ip": "192.168.1.50", "_pub": None}
                    aj = WafCloudNodes(mode="automatic", account_id=st["acct"], group_id=grp.id, gateway_id=a.id, gateway_name=a.name,
                                       display_name=a.name, state="done", step="done", instance_ocid=iid, private_ip="192.168.1.50",
                                       lb_backend=True, autoscale=True, control_url="http://140.238.1.1:8000", ssh_key_ids=[], steps=[],
                                       created_by="system:autoscale", **spec)
                    db.add(aj)
                    ips.append("192.168.1.50")
                    st["a2"], st["iid"] = a.id, iid
                await db.flush()
                st["tj"] = tj.id
                st["aj"] = aj.id if auto_node else None
                nid = "ocid1.networkloadbalancer.oc1.ap-mumbai-1.itnlb" + self.tag
                self.fake.nlbs[nid] = {"id": nid, "displayName": f"guardlynx-it-{self.tag}", "lifecycleState": "ACTIVE", "_polls": 0,
                                       "ipAddresses": [{"ipAddress": "158.101.20.30", "isPublic": True}],
                                       "backendSets": {s: {"backends": [{"ipAddress": ip, "port": p, "weight": 1, "name": f"{ip}:{p}"}
                                                                        for ip in ips]} for s, p in (("http", 80), ("https", 443))}}
                st["nlb"] = nid
                db.add(WafCloudLbs(account_id=st["acct"], group_id=grp.id, nlb_ocid=nid, display_name=f"guardlynx-it-{self.tag}",
                                   state="ACTIVE", public_ip="158.101.20.30", subnet_id=F.SUBNET, created_by=self.email,
                                   backends=[{"ip": ip, "source": "node", "gateway_id": None, "node_id": None, "http": "added",
                                              "https": "added"} for ip in ips]))
            await db.commit()

    async def status(self, c, name, cpu=50.0, conns=10, serving=True):
        site = self.st["site"]
        body = {"version": "v1", "ok": True, "agent_version": "9.3.4", "nginx_version": "1.27",
                "load": {"cpu_pct": cpu, "mem_pct": 40.0, "connections": conns, "rps": 30.0}}
        if serving:
            body["serving"] = [{"site_id": site["id"], "hostname": site["hostname"], "https": False}]
        r = await c.post("/api/v1/waf-gateway/status", headers={"X-Gateway-Token": self.st["tokens"][name]}, json=body)
        assert r.status_code == 200, r.text

    async def metrics(self, names, minutes, **vals):
        """Past per-minute load samples for the named gateways (minutes 1..N ago)."""
        from sqlalchemy import select
        from db.db import get_async_session
        from models.waf_gateway_model import WafNodeMetrics
        from models.waf_model import WafGateways
        now = datetime.now(timezone.utc)
        async with get_async_session() as db:
            ids = [g.id for g in (await db.execute(select(WafGateways).where(WafGateways.name.in_(names)))).scalars().all()]
            for gid in ids:
                for k in range(1, minutes + 1):
                    db.add(WafNodeMetrics(gateway_id=gid, ts=now - timedelta(minutes=k), cpu_pct=vals.get("cpu", 50.0), mem_pct=40.0,
                                          rps=vals.get("rps", 30.0), connections=vals.get("conns", 10)))
            await db.commit()

    async def action(self, aid):
        from db.db import get_async_session
        from models.waf_autoscale_model import WafScalingActions
        async with get_async_session() as db:
            return await db.get(WafScalingActions, aid)

    async def job(self, jid):
        from db.db import get_async_session
        from models.cloud_model import WafCloudNodes
        async with get_async_session() as db:
            return await db.get(WafCloudNodes, jid)

    async def alerts(self, rule):
        from sqlalchemy import select
        from db.db import get_async_session
        from models.security_alert_model import SecurityAlerts
        async with get_async_session() as db:
            return (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == rule,
                                                                  SecurityAlerts.agent_name == f"waf-group:it-{self.tag}"))).scalars().all()

    async def cleanup(self):
        from sqlalchemy import delete, select
        from db.db import get_async_session
        from models.audit_log_model import AuditLogs
        from models.cloud_model import CloudAccounts, WafCloudLbs, WafCloudNodes
        from models.security_alert_model import SecurityAlerts
        from models.waf_autoscale_model import WafScalingActions, WafScalingPolicies
        from models.waf_gateway_model import WafGatewayGroups, WafNodeMetrics
        from models.waf_model import WafGateways, WafSites
        async with get_async_session() as db:
            gids = [g.id for g in (await db.execute(select(WafGatewayGroups).where(WafGatewayGroups.name.like(f"it-{self.tag}%")))).scalars().all()]
            gw = [g.id for g in (await db.execute(select(WafGateways).where(WafGateways.name.like(f"it-{self.tag}%")))).scalars().all()]
            await db.execute(delete(WafScalingActions).where(WafScalingActions.group_id.in_(gids or [-1])))
            await db.execute(delete(WafScalingPolicies).where(WafScalingPolicies.group_id.in_(gids or [-1])))
            await db.execute(delete(WafCloudNodes).where(WafCloudNodes.group_id.in_(gids or [-1])))
            await db.execute(delete(WafCloudLbs).where(WafCloudLbs.group_id.in_(gids or [-1])))
            await db.execute(delete(WafNodeMetrics).where(WafNodeMetrics.gateway_id.in_(gw or [-1])))
            await db.execute(delete(WafGateways).where(WafGateways.name.like(f"it-{self.tag}%")))
            await db.execute(delete(WafGatewayGroups).where(WafGatewayGroups.id.in_(gids or [-1])))
            await db.execute(delete(WafSites).where(WafSites.hostname.like(f"it-{self.tag}%")))
            await db.execute(delete(CloudAccounts).where(CloudAccounts.name.like(f"it-{self.tag}%")))
            await db.execute(delete(SecurityAlerts).where(SecurityAlerts.agent_name == f"waf-group:it-{self.tag}"))
            await db.execute(delete(AuditLogs).where(AuditLogs.actor_email.in_([self.email, "system:autoscale"])))
            await db.commit()


POLICY = {"enabled": True, "mode": "automatic", "min_nodes": 2, "max_nodes": 4,
          "metrics": {"cpu_pct": {"out": 70, "in": 20}}, "out_window_min": 3, "in_window_min": 5,
          "cooldown_out_min": 5, "cooldown_in_min": 15, "max_changes_per_hour": 4}


def _run(env, *phases):
    from cloud import oci
    oci.TRANSPORT.update(t=env.fake.transport(), sleep=_nosleep)
    async def in_loop(ph):
        from db.db import async_engine
        try:
            await ph()
        finally:
            await async_engine.dispose()       # a new event loop + engine per phase: the API process restarted

    async def clean():
        from db.db import async_engine
        try:
            await env.cleanup()
        finally:
            await async_engine.dispose()
    try:
        for ph in phases:
            asyncio.run(in_loop(ph))
    finally:
        asyncio.run(clean())
        oci.TRANSPORT.clear()


# ── scale out ────────────────────────────────────────────────────────────────
@IT
def test_scale_out_automatic_end_to_end():
    from db.db import create_db_and_tables
    env = Env()
    st = env.st

    async def phase1():
        await create_db_and_tables()
        from sqlalchemy import select
        from db.db import get_async_session
        from models.audit_log_model import AuditLogs
        async with env.client() as c:
            await env.setup(c)
            gid = st["gid"]
            # the Scaling tab before any policy: defaults, manual group? no — OCI group, ready
            r = await c.get(f"/api/v1/waf/autoscale/groups/{gid}", headers=env.HV)
            d = r.json()["data"]
            assert r.status_code == 200 and d["saved"] is False and d["oci"]["is_oci"] and d["oci"]["ready"], d["oci"]
            assert {n["name"]: n["origin"] for n in d["nodes"]} == {f"it-{env.tag}-m1": "manual", f"it-{env.tag}-01": "guardlynx"}
            assert d["oci"]["template"] == f"it-{env.tag}-01" and d["oci"]["shape"] == "VM.Standard.E4.Flex"
            # policy API: viewer refused, validation, saved + audited
            assert (await c.put(f"/api/v1/waf/autoscale/groups/{gid}/policy", headers=env.HV, json=POLICY)).status_code == 403
            r = await c.put(f"/api/v1/waf/autoscale/groups/{gid}/policy", headers=env.H, json={**POLICY, "min_nodes": 5})
            assert r.status_code == 400 and "must not exceed maximum" in r.json()["detail"]
            r = await c.put(f"/api/v1/waf/autoscale/groups/{gid}/policy", headers=env.H,
                            json={**POLICY, "metrics": {"cpu_pct": {"out": 70, "in": 80}}})
            assert r.status_code == 400 and "below the scale-out threshold" in r.json()["detail"]
            r = await c.put(f"/api/v1/waf/autoscale/groups/{gid}/policy", headers=env.H, json={**POLICY, "account_id": 999999})
            assert r.status_code == 400 and "account does not exist" in r.json()["detail"]
            r = await c.put(f"/api/v1/waf/autoscale/groups/{gid}/policy", headers=env.H, json=POLICY)
            assert r.status_code == 200 and r.json()["data"]["effective_mode"] == "automatic", r.text
            async with get_async_session() as db:
                au = (await db.execute(select(AuditLogs).where(AuditLogs.actor_email == env.email,
                                                               AuditLogs.action == "waf.autoscale.policy.save"))).scalars().all()
            assert len(au) == 1 and au[0].detail["created"] is True and au[0].detail["changed"]["mode"]["to"] == "automatic"
            # no load data yet: nothing
            res = (await env.as_tick(gid, do_eval=True))["evaluated"]
            assert res == [{**res[0], "action": None, "started": None}]
            # CPU over 70 % for the out window → one automatic scale-out action
            await env.metrics([f"it-{env.tag}-m1", f"it-{env.tag}-01"], 4, cpu=92.0)
            await env.status(c, f"it-{env.tag}-m1", cpu=93)
            await env.status(c, f"it-{env.tag}-01", cpu=91)
            res = (await env.as_tick(gid, do_eval=True))["evaluated"][0]
            assert res["mode"] == "automatic" and res["action"] == "out" and res["count"] == 1 and res["started"], res
            st["a1"] = res["started"]
            a = await env.action(st["a1"])
            assert a.state == "running" and a.step == "launch" and a.kind == "automatic" and a.nodes_before == 2 and a.nodes_target == 3
            assert a.reasons[0].startswith("average CPU 9") and a.reasons[0].endswith(">= 70% for 3 min")
            # the next tick launches the node job from the template
            await env.as_tick(gid, do_eval=False)
            a = await env.action(st["a1"])
            assert a.step == "provision" and a.gateway_names == [f"it-{env.tag}-02"] and len(a.job_ids) == 1, a.steps
            j = await env.job(a.job_ids[0])
            assert j.autoscale and j.mode == "automatic" and j.lb_backend and j.created_by == "system:autoscale"
            assert j.shape == "VM.Standard.E4.Flex" and j.ocpus == 2.0 and j.subnet_id and j.control_url == "http://140.238.1.1:8000"
            st["j"] = j.id
            # another evaluation while it runs: blocked (never two actions per group)
            res = (await env.as_tick(gid, do_eval=True))["evaluated"][0]
            assert res["started"] is None and res["blocked"].startswith(f"scaling action #{st['a1']} (scale-out) is in progress")

    async def phase2():     # the API restarted: the action and the node job resume from the DB
        async with env.client() as c:
            gid = st["gid"]
            for _ in range(6):
                await env.pv_tick([st["j"]])
            j = await env.job(st["j"])
            assert j.step == "gateway" and j.instance_state == "RUNNING", (j.step, j.error, j.steps[-3:])
            launch = env.fake.requests("POST", r"/instances$")[-1]["body"]
            assert launch["freeformTags"]["guardlynx-gateway"] == f"it-{env.tag}-02" and launch["shapeConfig"] == {"ocpus": 2.0, "memoryInGBs": 16.0}
            r = await c.post("/api/v1/waf-cloud/bootstrap", json={"code": _code(launch)})
            assert r.status_code == 200, r.text
            st["tokens"][f"it-{env.tag}-02"] = r.json()["data"]["token"]
            # online, but its nginx does not serve the group's site yet → it must NOT join the NLB
            await env.status(c, f"it-{env.tag}-02", cpu=30, serving=False)
            await env.pv_tick([st["j"]])
            j = await env.job(st["j"])
            assert j.step == "gateway" and "waiting for the group's sites to be deployed" in j.steps[-1]["message"], j.steps[-2:]
            # v9.5: registered in the NLB while installing, but only as isOffline=true (no traffic yet)
            assert all(x["body"].get("isOffline") is True for x in env.fake.requests("POST", r"/backends$"))
            await env.as_tick(gid, do_eval=False)
            a = await env.action(st["a1"])
            assert a.state == "running" and any("waiting for the group's sites" in s["message"] for s in a.steps)
            # the site is deployed → load balancer → done
            await env.status(c, f"it-{env.tag}-02", cpu=30, serving=True)
            for _ in range(8):
                await env.pv_tick([st["j"]])
            j = await env.job(st["j"])
            assert j.state == "done", (j.step, j.error, j.steps[-3:])
            adds = env.fake.requests("POST", r"/backends$")
            assert sorted(x["body"]["port"] for x in adds) == [80, 443] and all(x["body"]["ipAddress"] == j.private_ip for x in adds)
            # v9.5: whatever was registered offline is switched online now; every backend takes traffic
            for x in env.fake.requests("PUT", r"/backends/"):
                assert x["body"] == {"isOffline": False, "isDrain": False}, x["body"]
            for s_ in ("http", "https"):
                b = next(b for b in env.fake.nlbs[st["nlb"]]["backendSets"][s_]["backends"] if b["ipAddress"] == j.private_ip)
                assert not b.get("isOffline"), b
            await env.as_tick(gid, do_eval=False)
            a = await env.action(st["a1"])
            assert a.state == "succeeded" and a.finished_at, a.steps[-3:]
            assert "serving behind the load balancer; the group has 3 node(s)" in a.steps[-1]["message"]
            msgs = " | ".join(s["message"] for s in a.steps)
            assert "1 site(s) deployed" in msgs and "serves behind the Network Load Balancer" in msgs
            r = await c.get(f"/api/v1/waf/autoscale/actions/{st['a1']}", headers=env.HV)
            ao = r.json()["data"]
            assert [s["status"] for s in ao["steps"]] == ["done", "done", "done"] and len(ao["timeline"]) >= 8
            # cooldown now blocks the next scale-out, and the Scaling tab says so
            await env.status(c, f"it-{env.tag}-02", cpu=95)
            res = (await env.as_tick(gid, do_eval=True))["evaluated"][0]
            assert res["action"] == "out" and res["blocked"].startswith("cooldown: "), res
            r = await c.get(f"/api/v1/waf/autoscale/groups/{gid}", headers=env.H)
            d = r.json()["data"]
            assert d["decision"]["blocked"].startswith("cooldown") and d["last_evaluation"]["blocked"].startswith("cooldown")
            assert d["counts"]["nodes"] == 3 and {n["origin"] for n in d["nodes"]} == {"manual", "guardlynx", "autoscaler"}
            assert d["next_eval_at"] and d["recent"][0]["id"] == st["a1"]
            r = await c.get(f"/api/v1/waf/autoscale/groups/{gid}/actions", headers=env.H, params={"state": "succeeded"})
            assert r.json()["data"]["total"] == 1

    async def phase3():     # a failure mid-way: OCI quota on launch → failed action, alert, paused
        from db.db import get_async_session
        from models.waf_autoscale_model import WafScalingActions
        async with env.client() as c:
            gid = st["gid"]
            async with get_async_session() as db:              # let the cooldown pass
                a = await db.get(WafScalingActions, st["a1"])
                a.finished_at = a.created_at = datetime.now(timezone.utc) - timedelta(minutes=70)
                await db.commit()
            env.fake.quota = True
            r = await c.post(f"/api/v1/waf/autoscale/groups/{gid}/scale-out", headers=env.H, json={"count": 1})
            assert r.status_code == 400 and "confirm=true" in r.json()["detail"]
            assert (await c.post(f"/api/v1/waf/autoscale/groups/{gid}/scale-out", headers=env.HV,
                                 json={"count": 1, "confirm": True})).status_code == 403
            r = await c.post(f"/api/v1/waf/autoscale/groups/{gid}/scale-out", headers=env.H, json={"count": 2, "confirm": True})
            assert r.status_code == 409 and "exceed its maximum of 4" in r.json()["detail"]
            res = (await env.as_tick(gid, do_eval=True))["evaluated"][0]      # automatic scale-out (cooldown over)
            aid = res["started"]
            assert aid, res
            await env.as_tick(gid, do_eval=False)
            a = await env.action(aid)
            jid = a.job_ids[0]
            for _ in range(3):
                await env.pv_tick([jid])
            assert (await env.job(jid)).state == "failed"
            await env.as_tick(gid, do_eval=False)
            a = await env.action(aid)
            assert a.state == "failed" and "LimitExceeded" in a.error and "Retry / Remove node" in a.error
            al = await env.alerts("WAF-AUTOSCALE-FAILED")
            assert len(al) == 1 and f"#{aid}" in al[0].detail and "PAUSED" in al[0].detail
            d = (await c.get(f"/api/v1/waf/autoscale/groups/{gid}", headers=env.H)).json()["data"]
            assert d["paused"] is True and d["paused_reason"].startswith(f"paused after scaling action #{aid} failed")
            # the failed node's registration still counts until it is removed: max 4 reached, no runaway launches
            assert d["counts"]["nodes"] == 4 and d["decision"]["blocked"] == "the group already has 4 node(s) (maximum 4)"
            # resume (audited)
            assert (await c.post(f"/api/v1/waf/autoscale/groups/{gid}/pause", headers=env.H, json={"paused": False})).status_code == 200
            d = (await c.get(f"/api/v1/waf/autoscale/groups/{gid}", headers=env.H)).json()["data"]
            assert d["paused"] is False and d["changes_last_hour"] == 1     # the failed launch counts (a VM was requested)
            env.fake.quota = False

    _run(env, phase1, phase2, phase3)


# ── scale in ─────────────────────────────────────────────────────────────────
@IT
def test_scale_in_drain_terminate_rollback():
    from db.db import create_db_and_tables
    env = Env()
    st = env.st

    async def phase1():
        await create_db_and_tables()
        async with env.client() as c:
            await env.setup(c, auto_node=True)
            gid = st["gid"]
            names = [f"it-{env.tag}-m1", f"it-{env.tag}-01", f"it-{env.tag}-02"]
            r = await c.put(f"/api/v1/waf/autoscale/groups/{gid}/policy", headers=env.H, json=POLICY)
            assert r.status_code == 200
            await env.metrics(names, 6, cpu=8.0)
            for n in names:
                await env.status(c, n, cpu=8, conns=7)
            # the drain work request fails → rollback, alert, pause
            env.fake.fail_wr_ops = {"UPDATE_BACKEND"}
            res = (await env.as_tick(gid, do_eval=True))["evaluated"][0]
            assert res["action"] == "in" and res["mode"] == "automatic" and res["started"], res
            aid = res["started"]
            for _ in range(4):
                await env.as_tick(gid, do_eval=False)
            a = await env.action(aid)
            assert a.state == "failed" and a.step == "drain" and "FAILED while draining 192.168.1.50" in a.error, (a.state, a.steps)
            assert a.drain["name"] == f"it-{env.tag}-02"                                   # the autoscaler node, never m1 / 01
            puts = env.fake.requests("PUT", r"/backends/")
            assert [x["body"] for x in puts] == [{"isDrain": True}, {"isDrain": False}]       # drained http, rolled back
            assert any(s["step"] == "rollback" and s["ok"] for s in a.steps)
            nlb = env.fake.nlbs[st["nlb"]]
            assert next(b for b in nlb["backendSets"]["http"]["backends"] if b["ipAddress"] == "192.168.1.50")["isDrain"] is False
            from db.db import get_async_session
            from models.waf_model import WafGateways
            async with get_async_session() as db:
                assert (await db.get(WafGateways, st["a2"])).drain is False
            assert len(await env.alerts("WAF-AUTOSCALE-FAILED")) == 1
            res = (await env.as_tick(gid, do_eval=True))["evaluated"][0]
            assert res["blocked"] == "automatic scaling is paused"
            # resume; the console "Scale in now" ignores the cooldown, refuses a manual node
            env.fake.fail_wr_ops = set()
            assert (await c.post(f"/api/v1/waf/autoscale/groups/{gid}/pause", headers=env.H, json={"paused": False})).status_code == 200
            r = await c.post(f"/api/v1/waf/autoscale/groups/{gid}/scale-in", headers=env.H, json={"gateway_id": st["m1"], "confirm": True})
            assert r.status_code == 409 and "not created by RADIS" in r.json()["detail"]
            r = await c.post(f"/api/v1/waf/autoscale/groups/{gid}/scale-in", headers=env.H, json={"confirm": True})
            assert r.status_code == 201, r.text
            st["a"] = r.json()["data"]["id"]
            assert r.json()["data"]["drain"] == {"gateway_id": st["a2"]} and r.json()["data"]["kind"] == "manual"
            r = await c.post(f"/api/v1/waf/autoscale/groups/{gid}/scale-in", headers=env.H, json={"confirm": True})
            assert r.status_code == 409 and "in progress" in r.json()["detail"]

    async def phase2():     # restart, then drain → wait → remove
        async with env.client() as c:
            gid = st["gid"]
            env.fake.log.clear()
            for _ in range(6):
                await env.as_tick(gid, do_eval=False)
            a = await env.action(st["a"])
            assert a.step == "wait_drain" and a.drain["sets"] == {"http": "drained", "https": "drained"}, (a.step, a.steps[-4:])
            puts = env.fake.requests("PUT", r"/backends/")
            assert [(x["raw"].rsplit("/", 3)[-3], x["raw"].rsplit("/", 1)[1], x["body"]) for x in puts] == [
                ("http", "192.168.1.50%3A80", {"isDrain": True}), ("https", "192.168.1.50%3A443", {"isDrain": True})]
            assert puts[0]["retry_token"] == f"guardlynx-drain-{st['a']}-http"
            await env.status(c, f"it-{env.tag}-02", cpu=5, conns=6)
            await env.as_tick(gid, do_eval=False)
            a = await env.action(st["a"])
            assert a.step == "wait_drain" and "6 open connection(s)" in a.steps[-1]["message"]
            await env.status(c, f"it-{env.tag}-02", cpu=2, conns=1)       # nginx counts its own status probe
            await env.as_tick(gid, do_eval=False)
            a = await env.action(st["a"])
            assert a.step == "remove" and "1 open connection(s)" in a.steps[-1]["message"]
            await env.as_tick(gid, do_eval=False)
            assert (await env.job(st["aj"])).state == "removing"
            for _ in range(10):
                await env.pv_tick([st["aj"]])
            j = await env.job(st["aj"])
            assert j.state == "removed", (j.step, j.error, j.steps[-3:])
            await env.as_tick(gid, do_eval=False)
            a = await env.action(st["a"])
            assert a.state == "succeeded" and "boot volume deleted" in a.steps[-1]["message"]
            dels = env.fake.requests("DELETE", r"/backends/")
            assert [x["raw"].rsplit("/", 1)[1] for x in dels] == ["192.168.1.50%3A80", "192.168.1.50%3A443"]
            term = env.fake.requests("DELETE", r"/instances/")
            assert term[-1]["query"] == {"preserveBootVolume": "false"} and env.fake.instances[st["iid"]]["lifecycleState"] == "TERMINATING"
            r = await c.get("/api/v1/waf/gateways", headers=env.H)
            assert not any(g["name"] == f"it-{env.tag}-02" for g in r.json()["data"])
            # 2 nodes = minimum → no further scale-in
            r = await c.post(f"/api/v1/waf/autoscale/groups/{gid}/scale-in", headers=env.H, json={"confirm": True})
            assert r.status_code == 409 and "minimum of 2" in r.json()["detail"]

    async def phase3():     # drain timeout: the console removes the console-created node 01 (min lowered to 1)
        from db.db import get_async_session
        from models.waf_autoscale_model import WafScalingActions
        async with env.client() as c:
            gid = st["gid"]
            r = await c.put(f"/api/v1/waf/autoscale/groups/{gid}/policy", headers=env.H, json={**POLICY, "min_nodes": 1, "drain_timeout_s": 60})
            assert r.status_code == 200
            r = await c.post(f"/api/v1/waf/autoscale/groups/{gid}/scale-in", headers=env.H, json={"gateway_id": st["t1"], "confirm": True})
            assert r.status_code == 201, r.text
            aid = r.json()["data"]["id"]
            for _ in range(6):
                await env.as_tick(gid, do_eval=False)
            await env.status(c, f"it-{env.tag}-01", cpu=20, conns=40)
            await env.as_tick(gid, do_eval=False)
            async with get_async_session() as db:              # 2 minutes later, still 40 connections
                a = await db.get(WafScalingActions, aid)
                a.drain = {**a.drain, "drained_at": (datetime.now(timezone.utc) - timedelta(seconds=120)).isoformat()}
                await db.commit()
            await env.as_tick(gid, do_eval=False)
            a = await env.action(aid)
            assert a.step == "remove" and "drain timeout of 60 s reached (40 connection(s) still open)" in a.steps[-1]["message"], a.steps[-3:]

    _run(env, phase1, phase2, phase3)


# ── manual group, recommendations, lock, RBAC ────────────────────────────────
@IT
def test_manual_group_recommendations_lock_and_rbac():
    from db.db import create_db_and_tables
    env = Env()
    st = env.st

    async def go():
        await create_db_and_tables()
        from auth import rbac
        from cloud import provision as PV
        from db.db import get_async_session
        from db.locks import advisory_lock
        from models.waf_gateway_model import WafGatewayGroups
        from waf_engine import autoscale as AS
        assert rbac.module_for("/waf/autoscale/groups/3") == (True, "waf")
        assert rbac.module_for("/waf/autoscale/actions/9") == (True, "waf")
        async with env.client() as c:
            await env.setup(c, oci_group=False)
            gid = st["gid"]
            d = (await c.get(f"/api/v1/waf/autoscale/groups/{gid}", headers=env.H)).json()["data"]
            assert d["oci"]["is_oci"] is False and "Linux - bash as root" in d["manual_command"] and "setup-waf.sh" in d["manual_command"]
            r = await c.put(f"/api/v1/waf/autoscale/groups/{gid}/policy", headers=env.H, json={**POLICY, "min_nodes": 1})
            assert r.status_code == 200 and r.json()["data"]["effective_mode"] == "recommend" and "only recommends" in r.json()["message"]
            await env.metrics([f"it-{env.tag}-m1"], 5, cpu=97.0)
            await env.status(c, f"it-{env.tag}-m1", cpu=97)
            res = (await env.as_tick(gid, do_eval=True))["evaluated"][0]
            assert res["mode"] == "recommend" and res["action"] == "out" and res["started"]
            a = await env.action(res["started"])
            assert a.state == "recommended" and a.kind == "recommend" and f"it-{env.tag}-01" in a.advice and "--node-name" in a.advice
            al = await env.alerts("WAF-AUTOSCALE-RECOMMEND")
            assert len(al) == 1 and "recommend scale-out by 1" in al[0].detail
            res = (await env.as_tick(gid, do_eval=True))["evaluated"][0]
            assert res["started"] is None and res["blocked"].startswith("cooldown")        # once per cooldown
            r = await c.post(f"/api/v1/waf/autoscale/groups/{gid}/scale-out", headers=env.H, json={"count": 1, "confirm": True})
            assert r.status_code == 400 and "no OCI Network Load Balancer" in r.json()["detail"] and "setup-waf.sh" in r.json()["detail"]
            assert (await c.get(f"/api/v1/waf/autoscale/groups", headers=env.HV)).status_code == 200
            # the v9.0 auto_create path leaves a group with an active v9.4 policy alone
            async with get_async_session() as db:
                grp = await db.get(WafGatewayGroups, gid)
                grp.scaling = {"enabled": True, "cpu_pct": 70, "sustain_minutes": 2,
                               "auto_create": {"enabled": True, "max_nodes": 3, "cooldown_minutes": 5}}
                await db.commit()
            async with get_async_session() as db:
                res = [x for x in await PV.autoscale(db) if x["group"] == f"it-{env.tag}"]
            assert res == [{"group": f"it-{env.tag}", "action": "skipped: the group's v9.4 scaling policy is active"}]
            # the loop lock: while another process holds it, a tick does nothing
            async with advisory_lock(AS.LOCK_KEY) as got:
                assert got
                st2 = await AS.tick(group_ids=[gid], do_eval=True)
                assert st2["skipped"] is True and st2["evaluated"] is None
            st3 = await AS.tick(group_ids=[gid], do_eval=True)
            assert st3["skipped"] is False and st3["evaluated"] is not None

    _run(env, go)
