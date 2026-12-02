"""v9.5 WAF front door end to end against PostgreSQL (WAF_IT_DB=1) and fake clouds (no real cloud call):

    cd src && WAF_IT_DB=1 python -m pytest tests/test_waf_frontdoor_it.py -q

* AWS node: Front door API (validation, viewer 403, audit) → Add node → preflight → RunInstances → running →
  cloud-init code exchange → gateway online + serving → RegisterTargets on both target groups → done;
  then Remove node → DeregisterTargets → TerminateInstances → unregistered
* LB pair: front door lb_pair (needs the VIP) → LB node registered (role lb, its installer gets --role lb and the
  VIP) → the LB node's bundle balances to the serving WAF node at 8080 / 8443; the WAF node's bundle gets the
  PROXY-protocol listeners trusting the LB node; WAF nodes enrolling now get --proxy-protocol
* DNS: front door dns needs a provider; the failover check drops a node that stops reporting and re-adds it
  (provider calls replaced by recorders), never empties DNS, alerts WAF-DNS-FAILOVER
"""
import asyncio
import base64
import json
import os
import re
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

IT = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")


def _tok(role="super_admin", email="fd@bank.in"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "id": 1, "email": email, "role": role, "type": "access",
                                                      "exp": int(time.time()) + 900}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}


class FakeAws:
    def __init__(self):
        self.calls, self.polls, self.ud = [], 0, None

    def handler(self, req):
        svc = req.url.host.split(".")[0]
        f = {k: v[0] for k, v in parse_qs(req.content.decode()).items()}
        self.calls.append((svc, f))
        a = f["Action"]
        if a == "RunInstances":
            self.ud = base64.b64decode(f["UserData"]).decode()
            return httpx.Response(200, text="<R><instancesSet><item><instanceId>i-0fd</instanceId><instanceState><name>pending</name>"
                                             "</instanceState></item></instancesSet></R>")
        if a == "DescribeInstances":
            self.polls += 1
            st = "running" if self.polls >= 2 else "pending"
            return httpx.Response(200, text=f"<R><reservationSet><item><instancesSet><item><instanceState><name>{st}</name></instanceState>"
                                             "<privateIpAddress>10.9.0.5</privateIpAddress><ipAddress>13.1.1.1</ipAddress></item></instancesSet>"
                                             "</item></reservationSet></R>")
        if a == "DescribeSubnets":
            return httpx.Response(200, text="<R><subnetSet><item><subnetId>subnet-1</subnetId></item></subnetSet></R>")
        if a == "DescribeImages":
            return httpx.Response(200, text="<R><imagesSet><item><imageId>ami-0abc</imageId></item></imagesSet></R>")
        return httpx.Response(200, text=f"<{a}Response/>")


TEMPLATE = {"region": "ap-south-1", "image_id": "ami-0abc", "instance_type": "t3.medium", "subnet_id": "subnet-1",
            "security_group_ids": ["sg-1"], "assign_public_ip": True,
            "target_group_arns": ["arn:aws:elasticloadbalancing:ap-south-1:1:targetgroup/w80/a", "arn:aws:elasticloadbalancing:ap-south-1:1:targetgroup/w443/b"]}


@IT
def test_front_door_aws_lb_pair_and_dns():
    from db.db import async_engine, create_db_and_tables
    from cloud import multicloud as MC
    tag = uuid.uuid4().hex[:6]
    fake = FakeAws()
    MC.TRANSPORT["aws"] = httpx.MockTransport(fake.handler)
    st: dict = {}

    def client():
        from main import app
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("10.9.0.5", 4444)), base_url="http://test")

    async def status(c, token, serving=True):
        body = {"version": "v1", "ok": True, "agent_version": "9.5.0", "nginx_version": "1.24",
                "node": {"hostname": "x", "role": "waf", "host_ip": None}}
        if serving:
            body["serving"] = [{"site_id": st["site"], "hostname": f"fd-{tag}.bank.in", "https": False}]
        r = await c.post("/api/v1/waf-gateway/status", headers={"X-Gateway-Token": token}, json=body)
        assert r.status_code == 200, r.text

    async def tick(ids):
        from cloud import provision as PV
        return await PV.tick(do_autoscale=False, job_ids=ids)

    async def phase_aws():
        await create_db_and_tables()
        from sqlalchemy import select
        from db.db import get_async_session
        from models.audit_log_model import AuditLogs
        from models.cloud_model import WafCloudNodes
        from models.cloudmon_model import CloudMonAccounts
        from models.waf_gateway_model import WafGatewayGroups
        from models.waf_model import WafSites
        from utils.crypto import encrypt
        async with get_async_session() as db:
            site = WafSites(name=f"fd-{tag}", hostname=f"fd-{tag}.bank.in", upstream="10.0.0.9:8080", tls=False)
            db.add(site)
            await db.flush()
            grp = WafGatewayGroups(name=f"fd-{tag}", mode="active_active", site_ids=[site.id], created_by="fd@bank.in")
            acct = CloudMonAccounts(provider="aws", name=f"fd-{tag}-aws", credentials_enc=encrypt(json.dumps(
                {"access_key_id": "AKIAFD", "secret_access_key": "s"})), config={}, regions=["ap-south-1"])
            db.add_all([grp, acct])
            await db.commit()
            st.update(gid=grp.id, site=site.id, acct=acct.id)
        H, HV = _tok(), _tok("viewer", "v@bank.in")
        async with client() as c:
            gid = st["gid"]
            r = await c.get(f"/api/v1/waf/frontdoor/groups/{gid}", headers=HV)
            d = r.json()["data"]
            assert r.status_code == 200 and d["effective"] == "none" and {f["key"] for f in d["fields"]["aws"]} >= {"region", "image_id"}
            assert any(a["id"] == st["acct"] for a in d["accounts"])
            cl = {"provider": "aws", "account_id": st["acct"], "template": TEMPLATE, "control_url": "https://glx.bank.in"}
            assert (await c.put(f"/api/v1/waf/frontdoor/groups/{gid}", headers=HV, json={"front_door": "cloud_lb", "cloud": cl})).status_code == 403
            r = await c.put(f"/api/v1/waf/frontdoor/groups/{gid}", headers=H, json={"front_door": "cloud_lb", "cloud": {**cl, "template": {**TEMPLATE, "image_id": ""}}})
            assert r.status_code == 400 and "image_id is required" in r.json()["detail"]
            r = await c.put(f"/api/v1/waf/frontdoor/groups/{gid}", headers=H, json={"front_door": "cloud_lb", "cloud": {**cl, "control_url": "glx"}})
            assert r.status_code == 400 and "control_url" in r.json()["detail"]
            r = await c.put(f"/api/v1/waf/frontdoor/groups/{gid}", headers=H, json={"front_door": "cloud_lb", "cloud": cl})
            assert r.status_code == 200, r.text
            r = await c.post(f"/api/v1/waf/frontdoor/groups/{gid}/test", headers=H)
            assert r.status_code == 200 and [x["level"] for x in r.json()["data"]["checks"]] == ["ok", "ok"], r.json()
            assert (await c.post(f"/api/v1/waf/frontdoor/groups/{gid}/nodes", headers=H, json={"count": 1})).status_code == 400
            r = await c.post(f"/api/v1/waf/frontdoor/groups/{gid}/nodes", headers=H, json={"count": 1, "confirm": True})
            assert r.status_code == 201, r.text
            jid = r.json()["data"]["jobs"][0]["id"]
            st["gw"] = r.json()["data"]["jobs"][0]["gateway_name"]
            async with get_async_session() as db:
                au = (await db.execute(select(AuditLogs.action).where(AuditLogs.target_id == f"fd-{tag}"))).scalars().all()
            assert {"waf.frontdoor.save", "waf.frontdoor.nodes"} <= set(au)
            for _ in range(6):
                await tick([jid])
            async with get_async_session() as db:
                j = await db.get(WafCloudNodes, jid)
            assert j.provider == "aws" and j.step == "gateway" and j.private_ip == "10.9.0.5" and j.instance_ocid == "i-0fd", (j.step, j.error, j.steps[-3:])
            assert "Create the VM in AWS" in [lbl for _k, lbl in __import__("cloud.provision", fromlist=["x"]).steps_for(j)]
            code = re.search(r"GL_CODE='?(gbc_[A-Za-z0-9_-]+)", fake.ud).group(1)
            r = await c.post("/api/v1/waf-cloud/bootstrap", json={"code": code})
            assert r.status_code == 200, r.text
            st["token"] = r.json()["data"]["token"]
            assert "--proxy-protocol" not in r.json()["data"]["setup_args"]
            await status(c, st["token"])
            for _ in range(4):
                await tick([jid])
            async with get_async_session() as db:
                j = await db.get(WafCloudNodes, jid)
            assert j.state == "done", (j.step, j.error, j.steps[-3:])
            regs = [f for s, f in fake.calls if f["Action"] == "RegisterTargets"]
            assert [x["TargetGroupArn"].rsplit("/", 2)[-2] for x in regs] == ["w80", "w443"] and regs[0]["Targets.member.1.Id"] == "i-0fd"
            st["jid"] = jid

    async def phase_lb_pair():
        from sqlalchemy import select
        from db.db import get_async_session
        from models.waf_model import WafGateways
        H = _tok()
        async with client() as c:
            gid = st["gid"]
            r = await c.put(f"/api/v1/waf/frontdoor/groups/{gid}", headers=H, json={"front_door": "lb_pair"})
            assert r.status_code == 400 and "virtual IP" in r.json()["detail"]
            r = await c.put(f"/api/v1/waf/frontdoor/groups/{gid}", headers=H, json={"front_door": "lb_pair", "lb_pair": {"vip": "10.9.0.100", "router_id": 51}})
            assert r.status_code == 400 and "router_id" in r.json()["detail"]
            r = await c.put(f"/api/v1/waf/frontdoor/groups/{gid}", headers=H, json={"front_door": "lb_pair", "lb_pair": {"vip": "10.9.0.100", "router_id": 60}})
            assert r.status_code == 200 and "--proxy-protocol" in r.json()["message"]
            # no LB node yet: the WAF node's bundle has no PROXY-protocol listener
            b = (await c.get("/api/v1/waf-gateway/bundle", headers={"X-Gateway-Token": st["token"]}, params={"node": True, "agent_version": "9.5.0"})).json()
            assert not any("proxy_protocol" in v for k, v in b["files"].items() if k.startswith("sites/"))
            r = await c.post(f"/api/v1/waf/frontdoor/groups/{gid}/lb-nodes", headers=H, json={"priority": "primary", "control_url": "https://glx.bank.in"})
            assert r.status_code == 201, r.text
            d = r.json()["data"]
            assert d["gateway"] == f"fd-{tag}-lb1" and "WAF_HA_AUTH_PASS" in d["command"] and d["vip"] == "10.9.0.100"
            code = re.search(r"code=(gbc_[A-Za-z0-9_-]+)", d["command"]).group(1)
            r = await c.post("/api/v1/waf-cloud/bootstrap", json={"code": code})
            args = r.json()["data"]["setup_args"]
            assert args[:2] == ["--role", "lb"] and "--ha-vip" in args and "10.9.0.100" in args and "--proxy-protocol" not in args
            lbtok = r.json()["data"]["token"]
            body = {"version": "v1", "ok": True, "agent_version": "9.5.0", "node": {"hostname": "lb1", "role": "lb", "host_ip": "10.9.0.11"}}
            assert (await c.post("/api/v1/waf-gateway/status", headers={"X-Gateway-Token": lbtok}, json=body)).status_code == 200
            async with get_async_session() as db:
                g = (await db.execute(select(WafGateways).where(WafGateways.name == f"fd-{tag}-lb1"))).scalars().first()
                assert g.role == "lb"
                g.node = {**(g.node or {}), "host_ip": "10.9.0.11"}
                await db.commit()
            await status(c, st["token"])
            lb = (await c.get("/api/v1/waf-gateway/bundle", headers={"X-Gateway-Token": lbtok}, params={"node": True, "agent_version": "9.5.0"})).json()
            conf = lb["files"]["stream/lb.conf"]
            assert "server 10.9.0.5:8080" in conf and "server 10.9.0.5:8443" in conf and "proxy_protocol on;" in conf, conf
            assert not any(k.startswith("sites/") for k in lb["files"])
            b = (await c.get("/api/v1/waf-gateway/bundle", headers={"X-Gateway-Token": st["token"]}, params={"node": True, "agent_version": "9.5.0"})).json()
            site = next(v for k, v in b["files"].items() if k.startswith("sites/"))
            assert "listen 8080 proxy_protocol;" in site and "set_real_ip_from 10.9.0.11;" in site and "set_real_ip_from 10.9.0.100;" in site
            # the WAF node now enrolling (a re-install) gets --proxy-protocol; the LB pair status lists both sides
            r = await c.get(f"/api/v1/waf/frontdoor/groups/{gid}", headers=H)
            lp = r.json()["data"]["lb_pair"]
            assert [n["name"] for n in lp["lb_nodes"]] == [f"fd-{tag}-lb1"] and lp["upstreams"][0]["serving"] is True
            assert lp["proxy_protocol"]["from"] == ["10.9.0.100", "10.9.0.11"]
            # the autoscaler does not count the LB node as a WAF node
            from waf_engine import autoscale as AS
            from models.waf_gateway_model import WafGatewayGroups
            async with get_async_session() as db:
                n = await AS.group_nodes(db, await db.get(WafGatewayGroups, gid))
            assert [m["name"] for m in n["members"]] == [st["gw"]]

    async def phase_dns(monkeypatch_calls):
        from sqlalchemy import select, update
        from db.db import get_async_session
        from models.security_alert_model import SecurityAlerts
        from models.waf_model import WafDnsProviders, WafGateways
        from waf_engine import dns_failover as DF
        H = _tok()
        async with client() as c:
            gid = st["gid"]
            r = await c.put(f"/api/v1/waf/frontdoor/groups/{gid}", headers=H, json={"front_door": "dns"})
            assert r.status_code == 400 and "DNS provider" in r.json()["detail"]
            async with get_async_session() as db:
                p = WafDnsProviders(name=f"fd-{tag}-cf", kind="cloudflare", zones=[{"name": "bank.in", "id": "z1"}])
                db.add(p)
                from models.waf_model import WafHosts
                db.add(WafHosts(name=f"fd-{tag}.bank.in", record_type="A", content="10.0.0.9", proxied=True, site_id=st["site"]))
                await db.flush()
                # a second WAF node (manual) with a public IP; the AWS node got 13.1.1.1
                tok2 = "gwt_" + uuid.uuid4().hex
                from api.v1.waf_gateway_api import _sha
                db.add(WafGateways(name=f"fd-{tag}-m2", token_sha256=_sha(tok2), token_hint=tok2[-6:], group_id=gid, public_ips=["5.5.5.5"]))
                await db.commit()
                st["prov"], st["tok2"] = p.id, tok2
            r = await c.put(f"/api/v1/waf/frontdoor/groups/{gid}", headers=H, json={"front_door": "dns", "dns_provider_id": st["prov"],
                                                                                   "dns_failover": {"ttl": 60, "fail_checks": 2, "ok_checks": 1}})
            assert r.status_code == 200, r.text
            await status(c, st["token"])
            await status(c, st["tok2"])
            r = await c.post(f"/api/v1/waf/frontdoor/groups/{gid}/dns/check", headers=H)
            d = r.json()["data"]
            assert sorted(d["addresses"]) == ["13.1.1.1", "5.5.5.5"] and d["changes"] >= 1
            res = await DF.tick(group_ids=[gid])
            assert res[0]["applied"] and sorted(monkeypatch_calls[-1]) == ["13.1.1.1", "5.5.5.5"]
            # m2 stops reporting: out after 2 checks, AWS node stays
            async with get_async_session() as db:
                await db.execute(update(WafGateways).where(WafGateways.name == f"fd-{tag}-m2")
                                 .values(last_seen=datetime.now(timezone.utc) - timedelta(minutes=10)))
                await db.commit()
            await status(c, st["token"])
            r1 = (await DF.tick(group_ids=[gid]))[0]
            assert not r1["removed"]
            r2 = (await DF.tick(group_ids=[gid]))[0]
            assert r2["removed"] == [f"fd-{tag}-m2 (not reporting)"] and monkeypatch_calls[-1] == ["13.1.1.1"]
            async with get_async_session() as db:
                al = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "WAF-DNS-FAILOVER",
                                                                    SecurityAlerts.agent_name == f"waf-group:fd-{tag}"))).scalars().all()
            assert al and "removed from DNS" in al[-1].detail
            await status(c, st["tok2"])
            r3 = (await DF.tick(group_ids=[gid]))[0]
            assert r3["added"] == [f"fd-{tag}-m2"] and sorted(monkeypatch_calls[-1]) == ["13.1.1.1", "5.5.5.5"]

    async def phase_remove():
        from db.db import get_async_session
        from models.cloud_model import WafCloudNodes
        async with get_async_session() as db:
            j = await db.get(WafCloudNodes, st["jid"])
            j.state, j.step = "removing", "lb_remove"
            await db.commit()
        for _ in range(4):
            await tick([st["jid"]])
        async with get_async_session() as db:
            j = await db.get(WafCloudNodes, st["jid"])
        assert j.state == "removed", (j.step, j.error, j.steps[-3:])
        acts = [f["Action"] for s, f in fake.calls]
        assert acts.count("DeregisterTargets") == 2 and acts[-1] == "TerminateInstances"

    async def cleanup():
        from sqlalchemy import delete, select
        from db.db import get_async_session
        from models.cloud_model import WafCloudNodes
        from models.cloudmon_model import CloudMonAccounts
        from models.waf_gateway_model import WafGatewayGroups
        from models.waf_model import WafDnsChanges, WafDnsProviders, WafGateways, WafSites
        async with get_async_session() as db:
            gids = [g.id for g in (await db.execute(select(WafGatewayGroups).where(WafGatewayGroups.name == f"fd-{tag}"))).scalars().all()]
            await db.execute(delete(WafCloudNodes).where(WafCloudNodes.group_id.in_(gids or [-1])))
            await db.execute(delete(WafGateways).where(WafGateways.name.like(f"fd-{tag}%")))
            await db.execute(delete(WafGatewayGroups).where(WafGatewayGroups.id.in_(gids or [-1])))
            await db.execute(delete(WafSites).where(WafSites.hostname == f"fd-{tag}.bank.in"))
            from models.waf_model import WafHosts
            await db.execute(delete(WafHosts).where(WafHosts.name == f"fd-{tag}.bank.in"))
            await db.execute(delete(CloudMonAccounts).where(CloudMonAccounts.name.like(f"fd-{tag}%")))
            pids = [p.id for p in (await db.execute(select(WafDnsProviders).where(WafDnsProviders.name.like(f"fd-{tag}%")))).scalars().all()]
            await db.execute(delete(WafDnsChanges).where(WafDnsChanges.provider_id.in_(pids or [-1])))
            await db.execute(delete(WafDnsProviders).where(WafDnsProviders.id.in_(pids or [-1])))
            await db.commit()

    applied: list = []

    async def fake_records(p, zone):
        return [{"name": f"fd-{tag}.bank.in", "type": "A", "content": ip, "ttl": 60, "id": ip} for ip in (applied[-1] if applied else ["9.9.9.9"])]

    async def fake_run(conn, zone, changes):
        a = next((c for c in changes if c.get("type") == "A"), None)
        applied.append(sorted(a["after"]) if a else (applied[-1] if applied else []))
        return [{**c, "ok": True} for c in changes], None
    import api.v1.waf_dns_api as WD
    orig = (WD._provider_records, WD._run)
    WD._provider_records, WD._run = fake_records, fake_run

    def run(ph, *a):
        async def inner():
            try:
                await ph(*a)
            finally:
                await async_engine.dispose()
        asyncio.run(inner())
    try:
        run(phase_aws)
        run(phase_lb_pair)
        run(phase_dns, applied)
        run(phase_remove)
    finally:
        WD._provider_records, WD._run = orig
        MC.TRANSPORT.clear()
        run(cleanup)


@IT
def test_enable_ha_with_other_clouds_and_front_doors():
    """v9.5.1 WAF → Admin → Enable HA offers AWS / Azure / Google Cloud, the RADIS LB pair and DNS only:
    options → one call creates the group + front door + node jobs (+ LB node installers); all or nothing."""
    from db.db import async_engine, create_db_and_tables
    from cloud import multicloud as MC
    tag = uuid.uuid4().hex[:6]
    fake = FakeAws()
    MC.TRANSPORT["aws"] = httpx.MockTransport(fake.handler)
    st: dict = {}

    def client():
        from main import app
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://glx.bank.in")

    async def go():
        await create_db_and_tables()
        from sqlalchemy import select
        from db.db import get_async_session
        from models.audit_log_model import AuditLogs
        from models.cloud_model import WafCloudNodes
        from models.cloudmon_model import CloudMonAccounts
        from models.waf_gateway_model import WafGatewayGroups
        from models.waf_model import WafDnsProviders, WafGateways
        from utils.crypto import encrypt
        async with get_async_session() as db:
            acct = CloudMonAccounts(provider="aws", name=f"eh-{tag}-aws", credentials_enc=encrypt(json.dumps(
                {"access_key_id": "AKIAEH", "secret_access_key": "s3cr3t-eh"})), config={}, regions=["ap-south-1"])
            prov = WafDnsProviders(name=f"eh-{tag}-cf", kind="cloudflare", zones=[{"name": "bank.in", "id": "z1"}])
            db.add_all([acct, prov])
            await db.commit()
            st.update(acct=acct.id, prov=prov.id)
        H, HV = _tok(), _tok("viewer", "v@bank.in")
        cl = {"provider": "aws", "account_id": st["acct"], "template": TEMPLATE, "control_url": "https://glx.bank.in"}
        async with client() as c:
            r = await c.get("/api/v1/waf/frontdoor/options", headers=HV)
            d = r.json()["data"]
            assert r.status_code == 200 and d["providers"] == ["aws", "azure", "gcp", "linode"] and "s3cr3t" not in r.text
            assert any(a["id"] == st["acct"] and a["provider"] == "aws" for a in d["accounts"])
            assert {f["key"] for f in d["fields"]["gcp"]} >= {"zone", "machine_type"} and any(p["id"] == st["prov"] for p in d["dns_providers"])

            body = {"name": f"eh-{tag}-aws", "front_door": "cloud_lb", "cloud": cl, "count": 2, "confirm": True}
            assert (await c.post("/api/v1/waf/frontdoor/enable-ha", headers=HV, json=body)).status_code == 403
            assert (await c.post("/api/v1/waf/frontdoor/enable-ha", headers=H, json={**body, "confirm": False})).status_code == 400
            r = await c.post("/api/v1/waf/frontdoor/enable-ha", headers=H, json={**body, "cloud": {**cl, "template": {**TEMPLATE, "subnet_id": ""}}})
            assert r.status_code == 400 and "subnet_id" in r.json()["detail"]
            r = await c.post("/api/v1/waf/frontdoor/enable-ha", headers=H, json={**body, "cloud": {**cl, "provider": "oci"}})
            assert r.status_code == 400
            async with get_async_session() as db:      # all or nothing: no group left behind by the 400s
                assert not (await db.execute(select(WafGatewayGroups).where(WafGatewayGroups.name == f"eh-{tag}-aws"))).scalars().first()
            r = await c.post("/api/v1/waf/frontdoor/enable-ha", headers=H, json=body)
            assert r.status_code == 201, r.text
            d = r.json()["data"]
            assert d["group"]["front_door"] == "cloud_lb" and d["group"]["provider"] == "aws" and len(d["jobs"]) == 2
            assert any("load balancer" in n for n in d["notes"])
            assert (await c.post("/api/v1/waf/frontdoor/enable-ha", headers=H, json=body)).status_code == 409
            async with get_async_session() as db:
                g = await db.get(WafGatewayGroups, d["group"]["id"])
                assert g.mode == "active_active" and g.cloud["provider"] == "aws" and g.cloud["template"]["instance_type"] == "t3.medium"
                jobs = (await db.execute(select(WafCloudNodes).where(WafCloudNodes.group_id == g.id))).scalars().all()
                assert len(jobs) == 2 and {j.provider for j in jobs} == {"aws"}
                au = (await db.execute(select(AuditLogs).where(AuditLogs.action == "waf.ha.enable",
                                                               AuditLogs.target_id == f"eh-{tag}-aws"))).scalars().all()
                assert au and au[0].detail["provider"] == "aws" and "s3cr3t" not in json.dumps(au[0].detail)

            # AWS nodes behind the RADIS LB pair, LB node installers right away, no VM yet (count 0)
            r = await c.post("/api/v1/waf/frontdoor/enable-ha", headers=H, json={
                "name": f"eh-{tag}-lbp", "front_door": "lb_pair", "cloud": cl, "count": 0, "lb_nodes": True,
                "lb_pair": {"vip": "10.9.0.200", "router_id": 61}})
            assert r.status_code == 201, r.text
            d = r.json()["data"]
            assert [x["priority"] for x in d["lb_nodes"]] == ["primary", "backup"]
            assert [x["gateway"] for x in d["lb_nodes"]] == [f"eh-{tag}-lbp-lb1", f"eh-{tag}-lbp-lb2"]
            assert all("WAF_HA_AUTH_PASS" in x["command"] for x in d["lb_nodes"]) and not d["jobs"]
            code = re.search(r"code=(gbc_[A-Za-z0-9_-]+)", d["lb_nodes"][1]["command"]).group(1)
            args = (await c.post("/api/v1/waf-cloud/bootstrap", json={"code": code})).json()["data"]["setup_args"]
            assert args[:2] == ["--role", "lb"] and args[args.index("--ha-priority") + 1] == "100" and args[args.index("--ha-router-id") + 1] == "61"

            # DNS only needs a DNS provider
            r = await c.post("/api/v1/waf/frontdoor/enable-ha", headers=H, json={"name": f"eh-{tag}-dns", "front_door": "dns", "cloud": cl, "count": 0})
            assert r.status_code == 400 and "DNS provider" in r.json()["detail"]
            r = await c.post("/api/v1/waf/frontdoor/enable-ha", headers=H, json={"name": f"eh-{tag}-dns", "front_door": "dns", "cloud": cl,
                                                                               "count": 0, "dns_provider_id": st["prov"],
                                                                               "dns_failover": {"ttl": 30, "fail_checks": 3, "ok_checks": 2}})
            assert r.status_code == 201, r.text
            async with get_async_session() as db:
                g = await db.get(WafGatewayGroups, r.json()["data"]["group"]["id"])
                assert g.front_door == "dns" and g.dns_failover == {"enabled": True, "ttl": 30, "fail_checks": 3, "ok_checks": 2}

            # Manual on my own servers + the RADIS LB pair: WAF node commands carry --proxy-protocol
            m = {"name": f"eh-{tag}-man", "mode": "active_active", "front_door": "lb_pair", "lb_nodes": True,
                 "lb_pair": {"vip": "10.8.0.50"}, "nodes": [{"name": f"eh-{tag}-w1"}, {"name": f"eh-{tag}-w2"}]}
            r = await c.post("/api/v1/waf/admin/enable-ha", headers=H, json={**m, "mode": "active_passive", "virtual_ip": "10.8.0.9"})
            assert r.status_code == 400 and "active-active" in r.json()["detail"]
            r = await c.post("/api/v1/waf/admin/enable-ha", headers=H, json={**m, "lb_pair": {"vip": "nope"}})
            assert r.status_code == 400 and "lb_pair.vip" in r.json()["detail"]
            async with get_async_session() as db:
                assert not (await db.execute(select(WafGatewayGroups).where(WafGatewayGroups.name == f"eh-{tag}-man"))).scalars().first()
                assert not (await db.execute(select(WafGateways).where(WafGateways.name == f"eh-{tag}-w1"))).scalars().first()
            r = await c.post("/api/v1/waf/admin/enable-ha", headers=H, json=m)
            assert r.status_code == 201, r.text
            d = r.json()["data"]
            assert d["group"]["front_door"] == "lb_pair" and len(d["lb_nodes"]) == 2
            assert all(n["command"].rstrip().endswith("--proxy-protocol") for n in d["nodes"])
            assert "10.8.0.50" in d["notes"][0]
            code = re.search(r"code=(gbc_[A-Za-z0-9_-]+)", d["nodes"][0]["installer"]["command"]).group(1)
            args = (await c.post("/api/v1/waf-cloud/bootstrap", json={"code": code})).json()["data"]["setup_args"]
            assert "--proxy-protocol" in args
            # plain active-active keeps the pre-9.5.1 behaviour (no front door saved)
            r = await c.post("/api/v1/waf/admin/enable-ha", headers=H, json={"name": f"eh-{tag}-rr", "mode": "active_active",
                                                                            "nodes": [{"name": f"eh-{tag}-r1"}]})
            assert r.status_code == 201 and r.json()["data"]["group"]["front_door"] is None
            assert "--proxy-protocol" not in r.json()["data"]["nodes"][0]["command"]

    async def cleanup():
        from sqlalchemy import delete, select
        from db.db import get_async_session
        from models.cloud_model import WafCloudNodes
        from models.cloudmon_model import CloudMonAccounts
        from models.waf_gateway_model import WafGatewayGroups
        from models.waf_model import WafDnsProviders, WafGateways
        async with get_async_session() as db:
            gids = [g.id for g in (await db.execute(select(WafGatewayGroups).where(WafGatewayGroups.name.like(f"eh-{tag}%")))).scalars().all()]
            await db.execute(delete(WafCloudNodes).where(WafCloudNodes.group_id.in_(gids or [-1])))
            await db.execute(delete(WafGateways).where(WafGateways.group_id.in_(gids or [-1])))
            await db.execute(delete(WafGateways).where(WafGateways.name.like(f"eh-{tag}%")))
            await db.execute(delete(WafGatewayGroups).where(WafGatewayGroups.id.in_(gids or [-1])))
            await db.execute(delete(CloudMonAccounts).where(CloudMonAccounts.name.like(f"eh-{tag}%")))
            await db.execute(delete(WafDnsProviders).where(WafDnsProviders.name.like(f"eh-{tag}%")))
            await db.commit()

    async def run(ph):
        try:
            await ph()
        finally:
            await async_engine.dispose()
    try:
        asyncio.run(run(go))
    finally:
        MC.TRANSPORT.clear()
        asyncio.run(run(cleanup))
