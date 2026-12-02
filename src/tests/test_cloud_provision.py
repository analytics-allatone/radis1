"""Cloud & SSH keys + gateway node jobs (v9.0), end to end against PostgreSQL and a fake
Oracle Cloud (tests/fake_oci.py):

    cd src && set -a && . /home/claude/work90/cloud.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_cloud_provision.py -q

* accounts API: validation, fingerprint check, passphrase, secrets never in responses / audit / logs
* SSH keys API: validation, fingerprint, duplicates
* automatic job end to end: preflight refusal (nothing created) → Enable HA automatic with an
  existing node → launch (one 429 retried) → PROVISIONING → RUNNING → cloud-init code exchange →
  installer phases → gateway online → NLB create (exact JSON) → ACTIVE → done; restart resume;
  crash-window idempotency (same retry token + same code → same VM); quota failure + Retry;
  NLB backend add / remove; Remove node (backend → terminate → unregister); autoscale; NLB delete
* manual one-liner: bootstrap.sh with a valid code, code burnt, wrong / expired code, progress,
  regenerate, GeoIP served only with the bootstrap key
"""
import asyncio
import base64
import json
import os
import re
import sys
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

IT = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")


def _rsa(password=None):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    enc = serialization.BestAvailableEncryption(password.encode()) if password else serialization.NoEncryption()
    return k, k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc).decode()


def _ssh_pub():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    return ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


def _dispose():
    from db.db import async_engine
    asyncio.run(async_engine.dispose())


async def _nosleep(_s):
    return None


class Env:
    """Shared fixtures of one test: tag, admin token, ASGI client factory, cleanup."""

    def __init__(self):
        from auth.jwt_auth import create_access_token
        self.tag = uuid.uuid4().hex[:6]
        self.email = f"it-{self.tag}@bank.in"
        self.H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': self.email, 'role': 'super_admin'})}"}
        self.HU = {"Authorization": f"Bearer {create_access_token({'id': 2, 'email': 'viewer-' + self.email, 'role': 'viewer'})}"}

    def client(self):
        from main import app
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("10.20.30.40", 5555)), base_url="http://test")

    async def cleanup(self):
        from sqlalchemy import delete, select
        from db.db import get_async_session
        from models.audit_log_model import AuditLogs
        from models.cloud_model import CloudAccounts, SshKeys, WafCloudLbs, WafCloudNodes
        from models.waf_gateway_model import WafGatewayGroups
        from models.waf_model import WafGateways
        async with get_async_session() as db:
            gids = [g.id for g in (await db.execute(select(WafGatewayGroups).where(WafGatewayGroups.name.like(f"it-{self.tag}%")))).scalars().all()]
            await db.execute(delete(WafCloudNodes).where(WafCloudNodes.group_id.in_(gids or [-1])))
            await db.execute(delete(WafCloudLbs).where(WafCloudLbs.group_id.in_(gids or [-1])))
            await db.execute(delete(WafGateways).where(WafGateways.name.like(f"it-{self.tag}%")))
            await db.execute(delete(WafGatewayGroups).where(WafGatewayGroups.id.in_(gids or [-1])))
            await db.execute(delete(CloudAccounts).where(CloudAccounts.name.like(f"it-{self.tag}%")))
            await db.execute(delete(SshKeys).where(SshKeys.name.like(f"it-{self.tag}%")))
            await db.execute(delete(AuditLogs).where(AuditLogs.actor_email.in_([self.email, "system:autoscale"])
                                                     | AuditLogs.actor_email.like(f"node:it-{self.tag}%")))
            await db.commit()


# ── accounts + SSH keys ──────────────────────────────────────────────────────
@IT
def test_accounts_and_ssh_keys_api(capsys):
    from db.db import create_db_and_tables
    from cloud import oci
    from tests import fake_oci as F
    env = Env()
    fake = F.FakeOci()
    oci.TRANSPORT.update(t=fake.transport(), sleep=_nosleep)
    key, pem = _rsa()
    ekey, epem = _rsa("Pa55-phrase!")
    fp = oci.fingerprint(key)

    async def body():
        async with env.client() as c:
            base = {"name": f"it-{env.tag}-oci", "region": "ap-mumbai-1", "tenancy_ocid": F.TENANCY, "user_ocid": F.USER,
                    "fingerprint": fp, "compartment_ocid": F.COMP, "private_key": pem}
            r = await c.post("/api/v1/cloud/accounts", headers=env.HU, json=base)
            assert r.status_code == 403
            for patch, msg in (({"region": "Mumbai"}, "region"), ({"tenancy_ocid": "abc"}, "tenancy OCID"),
                               ({"user_ocid": F.TENANCY}, "user OCID"), ({"fingerprint": "zz"}, "16 hex pairs"),
                               ({"fingerprint": "aa:" * 15 + "aa"}, "fingerprint is " + fp),
                               ({"private_key": "ssh-rsa AAAA"}, "public key"),
                               ({"private_key": epem, "fingerprint": oci.fingerprint(ekey)}, "enter its passphrase"),
                               ({"private_key": epem, "fingerprint": oci.fingerprint(ekey), "passphrase": "wrong"}, "passphrase is wrong"),
                               ({"defaults": {"subnet_id": "ocid1.vcn.oc1..x"}}, "subnet_id")):
                r = await c.post("/api/v1/cloud/accounts", headers=env.H, json={**base, **patch})
                assert r.status_code == 400 and msg in r.json()["detail"], (patch, r.text)
                assert "PRIVATE KEY" not in r.text and "Pa55" not in r.text
            r = await c.post("/api/v1/cloud/accounts", headers=env.H, json={**base, "private_key": epem, "fingerprint": oci.fingerprint(ekey).upper(),
                                                                           "passphrase": "Pa55-phrase!",
                                                                           "defaults": {"subnet_id": F.SUBNET, "shape": "VM.Standard.E4.Flex",
                                                                                        "ocpus": 2, "memory_gb": 16, "assign_public_ip": True}})
            assert r.status_code == 201, r.text
            a = r.json()["data"]
            assert a["fingerprint"] == oci.fingerprint(ekey) and a["key_hint"].startswith("RSA 2048")
            assert "private_key" not in a and "passphrase" not in a and "key_enc" not in a
            assert "PRIVATE KEY" not in r.text and "Pa55" not in r.text
            r = await c.post("/api/v1/cloud/accounts", headers=env.H, json={**base, "name": a["name"]})
            assert r.status_code == 409
            # replace the key: fingerprint must match the new one
            r = await c.patch(f"/api/v1/cloud/accounts/{a['id']}", headers=env.H, json={"private_key": pem})
            assert r.status_code == 400 and "fingerprint is" in r.json()["detail"]
            r = await c.patch(f"/api/v1/cloud/accounts/{a['id']}", headers=env.H, json={"private_key": pem, "fingerprint": fp})
            assert r.status_code == 200 and r.json()["data"]["fingerprint"] == fp and r.json()["data"]["last_test_ok"] is None
            # test + lookups through the fake OCI
            r = await c.post(f"/api/v1/cloud/accounts/{a['id']}/test", headers=env.H)
            assert r.status_code == 200 and r.json()["data"]["ok"] is True
            assert r.json()["data"]["last_test_detail"] == {"user": "guardlynx-api", "availability_domains": [F.AD]}
            sub = (await c.get(f"/api/v1/cloud/accounts/{a['id']}/subnets", headers=env.H)).json()["data"]
            assert {s["id"]: s["public"] for s in sub} == {F.SUBNET: True, F.SUBNET_PRIV: False} and sub[0]["vcn"] == "prod-vcn"
            img = (await c.get(f"/api/v1/cloud/accounts/{a['id']}/images", headers=env.H, params={"shape": "VM.Standard.E4.Flex"})).json()["data"]
            assert img["images"][0]["id"] == F.IMAGE and img["images"][0]["version"] == "9"            # v9.1: flat list + families
            assert [f["label"] for f in img["families"]][:4] == ["Oracle Linux 9", "Oracle Linux 8", "Ubuntu 24.04", "Ubuntu 22.04"]
            sh = (await c.get(f"/api/v1/cloud/accounts/{a['id']}/shapes", headers=env.H, params={"availability_domain": F.AD})).json()["data"]
            assert sh[0] == {**sh[0], "shape": "VM.Standard.E2.1.Micro"} and any(s["flexible"] and s["ocpus_max"] == 64 for s in sh)
            inst = (await c.get(f"/api/v1/cloud/accounts/{a['id']}/instances", headers=env.H)).json()["data"]
            assert inst == [{**inst[0], "id": F.EXISTING, "private_ip": "192.168.1.38"}]
            img_req = fake.requests("GET", r"/images$")[0]["query"]
            assert img_req == {"compartmentId": F.COMP, "shape": "VM.Standard.E4.Flex", "sortBy": "TIMECREATED", "sortOrder": "DESC",
                               "lifecycleState": "AVAILABLE", "limit": "100"}                       # every OS, paged
            # list never carries secrets
            r = await c.get("/api/v1/cloud/accounts", headers=env.H)
            assert "PRIVATE KEY" not in r.text and "Pa55" not in r.text and "key_enc" not in r.text
            # SSH keys
            pub = _ssh_pub()
            r = await c.post("/api/v1/cloud/ssh-keys", headers=env.H, json={"name": f"it-{env.tag}-k1", "public_key": pub + " ops@bank"})
            assert r.status_code == 201 and r.json()["data"]["fingerprint"].startswith("SHA256:") and r.json()["data"]["add_to_gateways"]
            kid = r.json()["data"]["id"]
            r = await c.post("/api/v1/cloud/ssh-keys", headers=env.H, json={"name": f"it-{env.tag}-k2", "public_key": pub})
            assert r.status_code == 409 and "already stored" in r.json()["detail"]
            r = await c.post("/api/v1/cloud/ssh-keys", headers=env.H, json={"name": f"it-{env.tag}-k3", "public_key": "ssh-dss AAAAB3NzaC1kc3MAAACBAP"})
            assert r.status_code == 400
            r = await c.patch(f"/api/v1/cloud/ssh-keys/{kid}", headers=env.H, json={"add_to_gateways": False})
            assert r.json()["data"]["add_to_gateways"] is False
            assert (await c.delete(f"/api/v1/cloud/ssh-keys/{kid}", headers=env.H)).status_code == 200
            # audit trail without secrets
            from sqlalchemy import select
            from db.db import get_async_session
            from models.audit_log_model import AuditLogs
            async with get_async_session() as db:
                rows = (await db.execute(select(AuditLogs).where(AuditLogs.actor_email == env.email))).scalars().all()
            acts = {x.action for x in rows}
            assert {"cloud.account.create", "cloud.account.update", "cloud.account.test", "cloud.ssh_key.create",
                    "cloud.ssh_key.update", "cloud.ssh_key.delete"} <= acts
            assert "PRIVATE KEY" not in json.dumps([x.detail for x in rows], default=str)
            assert (await c.delete(f"/api/v1/cloud/accounts/{a['id']}", headers=env.H)).status_code == 200

    async def go():
        await create_db_and_tables()
        try:
            await body()
        finally:
            await env.cleanup()
    try:
        asyncio.run(go())
    finally:
        oci.TRANSPORT.clear()
    out = capsys.readouterr()
    assert "PRIVATE KEY" not in out.out + out.err and "Pa55-phrase!" not in out.out + out.err


# ── automatic node, end to end ───────────────────────────────────────────────
def _code_from_user_data(body: dict) -> str:
    ud = base64.b64decode(body["metadata"]["user_data"]).decode()
    return re.search(r"GL_CODE='?(gbc_[A-Za-z0-9_-]+)", ud).group(1)


@IT
def test_automatic_nodes_end_to_end(monkeypatch):
    from db.db import create_db_and_tables, get_async_session
    from cloud import oci, provision as PV
    from models.cloud_model import WafCloudNodes, WafCloudLbs
    from tests import fake_oci as F
    env = Env()
    fake = F.FakeOci()
    oci.TRANSPORT.update(t=fake.transport(), sleep=_nosleep)
    key, pem = _rsa()
    st: dict = {}

    async def tick(ids):
        return await PV.tick(transport=fake.transport(), sleep=_nosleep, do_autoscale=False, job_ids=ids)

    async def job(jid):
        async with get_async_session() as db:
            return await db.get(WafCloudNodes, jid)

    async def lb_row(gid):
        from sqlalchemy import select
        async with get_async_session() as db:
            return (await db.execute(select(WafCloudLbs).where(WafCloudLbs.group_id == gid))).scalars().first()

    async def online(c, token):
        r = await c.post("/api/v1/waf-gateway/status", headers={"X-Gateway-Token": token},
                         json={"version": "v1", "ok": True, "agent_version": "9.0.0", "nginx_version": "1.27"})
        assert r.status_code == 200, r.text

    async def phase1():
        await create_db_and_tables()
        async with env.client() as c:
            r = await c.post("/api/v1/cloud/accounts", headers=env.H, json={
                "name": f"it-{env.tag}-oci", "region": "ap-mumbai-1", "tenancy_ocid": F.TENANCY, "user_ocid": F.USER,
                "fingerprint": oci.fingerprint(key), "compartment_ocid": F.COMP, "private_key": pem})
            st["acct"] = r.json()["data"]["id"]
            r = await c.post("/api/v1/cloud/ssh-keys", headers=env.H, json={"name": f"it-{env.tag}-ops", "public_key": _ssh_pub() + " ops"})
            st["ssh"] = r.json()["data"]
            r = await c.post("/api/v1/waf/gateways", headers=env.H, json={"name": f"it-{env.tag}-old"})
            st["old"] = r.json()["data"]["id"]
            auto = {"account_id": st["acct"], "count": 1, "shape": "VM.Standard.E4.Flex", "ocpus": 2, "memory_gb": 16, "image_id": F.IMAGE,
                    "availability_domain": F.AD, "subnet_id": F.SUBNET, "assign_public_ip": True, "boot_volume_gb": 50,
                    "nlb": True, "control_url": "http://140.238.1.1:8000"}
            st["auto"] = auto
            # preflight refuses: security list misses 443 → 400, nothing created
            fake.ingress = [x for x in fake.ingress if x["tcpOptions"]["destinationPortRange"]["min"] != 443]
            r = await c.post("/api/v1/waf-cloud/preflight", headers=env.H, json=auto)
            chk = r.json()["data"]
            assert chk["ok"] is False and any(x["check"] == "security_list" and x["level"] == "error" and "443" in x["message"]
                                              and "Add ingress rules" in x["fix"] for x in chk["checks"])
            r = await c.post("/api/v1/waf-cloud/enable-ha", headers=env.H, json={
                "name": f"it-{env.tag}", "automatic": auto, "existing": [{"node_id": st["old"], "instance_ocid": F.EXISTING}]})
            assert r.status_code == 400 and "nothing was created" in r.json()["detail"] and "443" in r.json()["detail"]
            assert not fake.requests("POST", r"/instances$")
            r = await c.get("/api/v1/waf/admin/nodes", headers=env.H)
            assert not any(g["name"] == f"it-{env.tag}" for g in r.json()["data"]["groups"])
            fake.ingress.append({"protocol": "6", "source": "0.0.0.0/0", "tcpOptions": {"destinationPortRange": {"min": 443, "max": 443}}})
            # private subnet + public IP → precise error
            r = await c.post("/api/v1/waf-cloud/preflight", headers=env.H, json={**auto, "subnet_id": F.SUBNET_PRIV})
            assert any(x["check"] == "subnet" and x["level"] == "error" and "prohibits public IPs" in x["message"] for x in r.json()["data"]["checks"])
            r = await c.post("/api/v1/waf-cloud/preflight", headers=env.H, json={**auto, "control_url": "http://127.0.0.1:8000"})
            assert any(x["check"] == "guardlynx_url" and x["level"] == "error" for x in r.json()["data"]["checks"])
            # Enable HA — automatic, with the existing gateway as NLB backend (its private IP resolved from OCI)
            r = await c.post("/api/v1/waf-cloud/enable-ha", headers=env.H, json={
                "name": f"it-{env.tag}", "automatic": auto, "existing": [{"node_id": st["old"], "instance_ocid": F.EXISTING}]})
            assert r.status_code == 201, r.text
            d = r.json()["data"]
            st["gid"] = d["group"]["id"]
            assert d["group"]["mode"] == "active_active" and len(d["jobs"]) == 1
            j = d["jobs"][0]
            st["j1"] = j["id"]
            assert j["mode"] == "automatic" and j["state"] == "running" and j["step"] == "preflight" and j["gateway"]["name"] == f"it-{env.tag}-01"
            assert [s["step"] for s in j["steps"]] == ["register", "preflight", "launch", "instance", "gateway", "load_balancer", "done"]
            assert d["load_balancer"]["state"] == "planned" and [b["ip"] for b in d["load_balancer"]["backends"]] == ["192.168.1.38"]
            # ticks: preflight → launch (429 retried) → instance
            await tick([st["j1"]])
            assert (await job(st["j1"])).step == "launch"
            await tick([st["j1"]])
            n = await job(st["j1"])
            assert n.step == "instance" and n.instance_ocid and fake.calls["launch"] == 2      # 429 then created
            launch = [x for x in fake.requests("POST", r"/instances$")][-1]
            b = launch["body"]
            assert set(b) == {"compartmentId", "availabilityDomain", "displayName", "shape", "sourceDetails", "createVnicDetails",
                              "metadata", "freeformTags", "shapeConfig"}
            assert b["shapeConfig"] == {"ocpus": 2.0, "memoryInGBs": 16.0} and b["sourceDetails"] == {
                "sourceType": "image", "imageId": F.IMAGE, "bootVolumeSizeInGBs": 50}
            assert b["createVnicDetails"] == {"subnetId": F.SUBNET, "assignPublicIp": True, "displayName": f"it-{env.tag}-01-vnic"}
            assert b["metadata"]["ssh_authorized_keys"] == st["ssh"]["public_key"]           # flagged key by default
            assert b["freeformTags"] == {"guardlynx-group": f"it-{env.tag}", "guardlynx-node": str(st["j1"]), "guardlynx-gateway": f"it-{env.tag}-01"}
            ud = base64.b64decode(b["metadata"]["user_data"]).decode()
            assert "GL_URL=http://140.238.1.1:8000" in ud and "gwt_" not in ud                  # URL + code only, no token
            st["code1"] = _code_from_user_data(b)
            assert launch["retry_token"] == f"guardlynx-node-{st['j1']}-1"
            # crash window: the VM id never reached the DB → the same retry token + same cloud-init → the same VM
            async with get_async_session() as db:
                x = await db.get(WafCloudNodes, st["j1"])
                iid, x.instance_ocid, x.step = x.instance_ocid, None, "launch"
                await db.commit()
            await tick([st["j1"]])
            n = await job(st["j1"])
            assert n.instance_ocid == iid and len(fake.instances) == 2 and _code_from_user_data(fake.requests("POST", r"/instances$")[-1]["body"]) == st["code1"]

    async def phase2():     # a new event loop + engine: the API process restarted
        PV._state["last_autoscale"] = None
        async with env.client() as c:
            for _ in range(4):
                await tick([st["j1"]])
            n = await job(st["j1"])
            assert n.step == "gateway" and n.private_ip == "192.168.1.11" and n.public_ip and n.instance_state == "RUNNING"
            # the VM's cloud-init: installer with the code, token exchange (burns the code)
            r = await c.get("/api/v1/waf-cloud/bootstrap.sh", params={"code": st["code1"]})
            assert r.status_code == 200 and "GL_CODE=" + st["code1"] in r.text and "setup-waf.sh" in r.text
            r = await c.post("/api/v1/waf-cloud/bootstrap", json={"code": st["code1"]})
            assert r.status_code == 200, r.text
            boot = r.json()["data"]
            assert boot["token"].startswith("gwt_") and boot["node_name"] == f"it-{env.tag}-01" and boot["setup_args"] == ["--open-firewall"]
            assert (await c.post("/api/v1/waf-cloud/bootstrap", json={"code": st["code1"]})).status_code == 404     # burnt
            kh = {"X-Bootstrap-Key": boot["key"]}
            for ph in ("packages", "package", "geoip", "setup"):
                assert (await c.post("/api/v1/waf-cloud/bootstrap/progress", headers=kh, json={"phase": ph, "ok": True, "message": f"{ph} ok"})).status_code == 200
            await tick([st["j1"]])
            n = await job(st["j1"])
            assert n.phase == "setup" and n.step == "gateway" and n.bootstrap_enc is None
            await online(c, boot["token"])
            await tick([st["j1"]])
            n = await job(st["j1"])
            assert n.step == "load_balancer"
            await tick([st["j1"]])                         # NLB create
            nlb = list(fake.nlbs.values())[0]["_body"]
            assert nlb == {"compartmentId": F.COMP, "displayName": f"guardlynx-it-{env.tag}", "subnetId": F.SUBNET, "isPrivate": False,
                           "isPreserveSourceDestination": False,
                           "listeners": {"http": {"name": "http", "defaultBackendSetName": "http", "port": 80, "protocol": "TCP"},
                                         "https": {"name": "https", "defaultBackendSetName": "https", "port": 443, "protocol": "TCP"}},
                           "backendSets": {s: {"policy": "FIVE_TUPLE", "isPreserveSource": True,
                                               "backends": [{"ipAddress": "192.168.1.38", "port": p, "weight": 1},
                                                            {"ipAddress": "192.168.1.11", "port": p, "weight": 1}],
                                               "healthChecker": {"protocol": "TCP", "port": p, "intervalInMillis": 10000,
                                                                 "timeoutInMillis": 3000, "retries": 3}}
                                           for s, p in (("http", 80), ("https", 443))},
                           "freeformTags": {"guardlynx-group": f"it-{env.tag}"}}
            for _ in range(4):
                await tick([st["j1"]])
            n = await job(st["j1"])
            assert n.state == "done", (n.state, n.step, n.error, n.steps[-3:])
            assert "158.101.20.30" in n.steps[-1]["message"] and n.steps[-1]["message"].startswith(f"it-{env.tag}-01 is serving")
            lb = await lb_row(st["gid"])
            assert lb.state == "ACTIVE" and lb.public_ip == "158.101.20.30"
            assert all(b["http"] == b["https"] == "added" for b in lb.backends)
            r = await c.get(f"/api/v1/waf-cloud/groups/{st['gid']}/lb", headers=env.H)
            assert r.json()["data"]["dns_hint"] is None or "158.101.20.30" in r.json()["data"]["dns_hint"]

            # ── second node: quota error → failed job with OCI's message → Retry
            fake.quota = True
            r = await c.post(f"/api/v1/waf-cloud/groups/{st['gid']}/nodes", headers=env.H, json={"automatic": {**st["auto"], "ssh_key_ids": []}})
            assert r.status_code == 201, r.text
            st["j2"] = r.json()["data"]["jobs"][0]["id"]
            await tick([st["j2"]])
            await tick([st["j2"]])
            n = await job(st["j2"])
            assert n.state == "failed" and n.step == "launch" and "LimitExceeded" in n.error and "standard-e4-core-count" in n.error
            ov = (await c.get("/api/v1/waf-cloud/overview", headers=env.H, params={"group_id": st["gid"]})).json()["data"]
            jo = next(x for x in ov["jobs"] if x["id"] == st["j2"])
            assert jo["actions"]["retry"] and jo["actions"]["remove"] and any(s["status"] == "failed" and s["step"] == "launch" for s in jo["steps"])
            fake.quota = False
            r = await c.post(f"/api/v1/waf-cloud/jobs/{st['j2']}/retry", headers=env.H)
            assert r.status_code == 200 and r.json()["data"]["state"] == "running"
            await tick([st["j2"]])
            n = await job(st["j2"])
            assert n.step == "instance" and "metadata" in fake.requests("POST", r"/instances$")[-1]["body"]
            assert "ssh_authorized_keys" not in fake.requests("POST", r"/instances$")[-1]["body"]["metadata"]
            code2 = _code_from_user_data(fake.requests("POST", r"/instances$")[-1]["body"])
            for _ in range(4):
                await tick([st["j2"]])
            boot2 = (await c.post("/api/v1/waf-cloud/bootstrap", json={"code": code2})).json()["data"]
            await online(c, boot2["token"])
            for _ in range(8):
                await tick([st["j2"]])
            n = await job(st["j2"])
            assert n.state == "done", (n.step, n.error, n.steps[-4:])
            adds = fake.requests("POST", r"/backends$")
            assert [x["body"] for x in adds] == [{"ipAddress": n.private_ip, "port": 80, "weight": 1},
                                                 {"ipAddress": n.private_ip, "port": 443, "weight": 1}]
            assert [x["path"].split("/")[-2] for x in adds] == ["http", "https"]
            nlb = list(fake.nlbs.values())[0]
            assert sorted(b["name"] for b in nlb["backendSets"]["https"]["backends"]) == sorted(
                ["192.168.1.38:443", "192.168.1.11:443", f"{n.private_ip}:443"])

            # ── remove node 2: backends → terminate → unregister
            r = await c.post(f"/api/v1/waf-cloud/jobs/{st['j2']}/remove", headers=env.H)
            assert r.status_code == 200 and r.json()["data"]["state"] == "removing"
            for _ in range(10):
                await tick([st["j2"]])
            n = await job(st["j2"])
            assert n.state == "removed", (n.step, n.error, n.steps[-3:])
            dels = fake.requests("DELETE", r"/backends/")
            assert [x["raw"].rsplit("/", 1)[1] for x in dels] == [f"{n.private_ip}%3A80", f"{n.private_ip}%3A443"]   # RFC 3986 on the wire
            assert fake.instances[n.instance_ocid]["lifecycleState"] == "TERMINATING"
            r = await c.get("/api/v1/waf/gateways", headers=env.H)
            assert not any(g["name"] == n.gateway_name for g in r.json()["data"])
            assert len(nlb["backendSets"]["http"]["backends"]) == 2
            assert (await c.delete(f"/api/v1/waf-cloud/jobs/{st['j2']}", headers=env.H)).status_code == 200
            # the account cannot be deleted while its NLB exists
            r = await c.delete(f"/api/v1/cloud/accounts/{st['acct']}", headers=env.H)
            assert r.status_code == 409 and "load balancer" in r.json()["detail"]

    async def phase3():     # autoscale + NLB delete
        from sqlalchemy import select
        from models.waf_gateway_model import WafGatewayGroups, WafNodeMetrics
        from models.waf_model import WafGateways
        async with env.client() as c:
            r = await c.patch(f"/api/v1/waf/admin/groups/{st['gid']}/scaling", headers=env.H, json={"scaling": {
                "enabled": True, "cpu_pct": 70, "sustain_minutes": 2, "auto_create": {"enabled": True, "max_nodes": 3, "cooldown_minutes": 5}}})
            assert r.status_code == 200 and r.json()["data"]["scaling"]["auto_create"]["max_nodes"] == 3
            r = await c.patch(f"/api/v1/waf/admin/groups/{st['gid']}/scaling", headers=env.H, json={"scaling": {
                "enabled": False, "auto_create": {"enabled": True}}})
            assert r.status_code == 400
            r = await c.patch(f"/api/v1/waf/admin/groups/{st['gid']}/scaling", headers=env.H, json={"scaling": {
                "enabled": True, "cpu_pct": 70, "sustain_minutes": 2, "auto_create": {"enabled": True, "max_nodes": 3, "cooldown_minutes": 5}}})
            async with get_async_session() as db:
                members = (await db.execute(select(WafGateways).where(WafGateways.group_id == st["gid"]))).scalars().all()
                now = datetime.now(timezone.utc)
                for m in members:
                    for k in range(1, 5):
                        db.add(WafNodeMetrics(gateway_id=m.id, ts=now - timedelta(minutes=k), cpu_pct=95.0, rps=10.0))
                await db.commit()
                res = await PV.autoscale(db)
                await db.commit()
                mine = [x for x in res if x["group"] == f"it-{env.tag}"]
                assert mine and mine[0]["action"] == f"created it-{env.tag}-02", res
                res = await PV.autoscale(db)
                assert [x for x in res if x["group"] == f"it-{env.tag}"][0]["action"] == "skipped: a node job is in flight"
                auto_job = (await db.execute(select(WafCloudNodes).where(WafCloudNodes.group_id == st["gid"],
                                                                         WafCloudNodes.autoscale.is_(True)))).scalars().first()
                assert auto_job.shape == "VM.Standard.E4.Flex" and auto_job.lb_backend and auto_job.created_by == "system:autoscale"
                grp = await db.get(WafGatewayGroups, st["gid"])
                plan = await PV.autoscale_plan(db, grp)
                assert plan["ready"] is False and plan["reason"] == "a node job is in flight"
                auto_job.state = "removed"
                await db.commit()
            ov = (await c.get("/api/v1/waf-cloud/overview", headers=env.H)).json()["data"]
            assert ov["autoscale"][str(st["gid"])]["reason"] == "the group already has 3 node(s) (max 3)"
            await c.patch(f"/api/v1/waf/admin/groups/{st['gid']}/scaling", headers=env.H, json={"scaling": {
                "enabled": True, "cpu_pct": 70, "sustain_minutes": 2, "auto_create": {"enabled": True, "max_nodes": 5, "cooldown_minutes": 5}}})
            ov = (await c.get("/api/v1/waf-cloud/overview", headers=env.H)).json()["data"]
            assert ov["autoscale"][str(st["gid"])]["reason"].startswith("cooldown: ")
            # the group cannot be deleted while its NLB exists in Oracle Cloud
            r = await c.delete(f"/api/v1/waf/gateway-groups/{st['gid']}", headers=env.H)
            assert r.status_code == 409 and "OCI Network Load Balancer (ACTIVE, 158.101.20.30)" in r.json()["detail"]
            # delete the NLB
            r = await c.delete(f"/api/v1/waf-cloud/groups/{st['gid']}/lb", headers=env.H)
            assert r.status_code == 200
            await PV.tick(transport=fake.transport(), sleep=_nosleep, do_autoscale=False, job_ids=[])
            await PV.tick(transport=fake.transport(), sleep=_nosleep, do_autoscale=False, job_ids=[])
            assert await lb_row(st["gid"]) is None
            assert list(fake.nlbs.values())[0]["lifecycleState"] == "DELETED"

    try:
        asyncio.run(phase1())
        _dispose()
        asyncio.run(phase2())
        _dispose()
        asyncio.run(phase3())
    finally:
        _dispose()
        asyncio.run(env.cleanup())
        oci.TRANSPORT.clear()


# ── manual one-liner + bootstrap API ─────────────────────────────────────────
@IT
def test_manual_installer_and_bootstrap(tmp_path, monkeypatch):
    from db.db import create_db_and_tables, get_async_session
    from cloud import provision as PV
    from models.cloud_model import WafCloudNodes
    env = Env()
    geo = tmp_path / "geo"
    geo.mkdir()
    (geo / "GeoLite2-Country.mmdb").write_bytes(b"MMDB-test")
    monkeypatch.setenv("WAF_GEOIP_DIR", str(geo))

    async def go():
        await create_db_and_tables()
        try:
            async with env.client() as c:
                r = await c.post("/api/v1/waf/admin/enable-ha", headers=env.H, json={
                    "name": f"it-{env.tag}", "mode": "active_passive", "virtual_ip": "203.0.113.9/24", "installer_hours": 2,
                    "nodes": [{"name": f"it-{env.tag}-a"}, {"name": f"it-{env.tag}-b"}]})
                assert r.status_code == 201, r.text
                d = r.json()["data"]
                gid = d["group"]["id"]
                n0 = d["nodes"][0]
                inst = n0["installer"]
                assert inst and inst["command"].startswith("curl -fsSL 'http://test/api/v1/waf-cloud/bootstrap.sh?code=gbc_")
                assert "WAF_HA_AUTH_PASS=" in inst["command"] and inst["hours"] == 2
                code = re.search(r"code=(gbc_[A-Za-z0-9_-]+)", inst["command"]).group(1)
                code_b = re.search(r"code=(gbc_[A-Za-z0-9_-]+)", d["nodes"][1]["installer"]["command"]).group(1)
                # wrong code: one generic 404, no hint which part was wrong
                for bad in ("gbc_nope", "xyz", ""):
                    r1 = await c.get("/api/v1/waf-cloud/bootstrap.sh", params={"code": bad})
                    r2 = await c.post("/api/v1/waf-cloud/bootstrap", json={"code": bad})
                    assert r1.status_code == r2.status_code == 404 and r1.json()["detail"] == r2.json()["detail"]
                r = await c.get("/api/v1/waf-cloud/bootstrap.sh", params={"code": code})
                assert r.status_code == 200 and r.headers["content-type"].startswith("text/x-shellscript")
                assert f"GL_CODE={code}" in r.text and "GL_URL=http://test" in r.text
                r = await c.get("/api/v1/waf-cloud/bootstrap.sh", params={"code": code})     # fetching does not burn it
                assert r.status_code == 200
                r = await c.post("/api/v1/waf-cloud/bootstrap?format=env", json={"code": code})
                assert r.status_code == 200
                envtxt = r.text
                assert re.search(r"^GL_TOKEN=gwt_", envtxt, re.M) and re.search(r"^GL_KEY=gbk_", envtxt, re.M)
                assert f"GL_NODE_NAME=it-{env.tag}-a" in envtxt
                assert "GL_SETUP_ARGS=(--ha-vip 203.0.113.9/24 --ha-priority 150 --ha-router-id 51 --open-firewall)" in envtxt
                key = re.search(r"^GL_KEY=(\S+)$", envtxt, re.M).group(1)
                token = re.search(r"^GL_TOKEN=(\S+)$", envtxt, re.M).group(1)
                assert (await c.get("/api/v1/waf-cloud/bootstrap.sh", params={"code": code})).status_code == 404   # burnt
                assert (await c.post("/api/v1/waf-cloud/bootstrap", json={"code": code})).status_code == 404
                # the old token from the printed command no longer works, the new one does
                assert (await c.get("/api/v1/waf-gateway/version", headers={"X-Gateway-Token": n0["token"]})).status_code == 401
                assert (await c.get("/api/v1/waf-gateway/version", headers={"X-Gateway-Token": token})).status_code == 200
                # GeoIP only with the bootstrap key
                assert (await c.get("/api/v1/waf-cloud/bootstrap/geoip")).status_code == 401
                assert (await c.get("/api/v1/waf-cloud/bootstrap/geoip", headers={"X-Bootstrap-Key": "gbk_wrong"})).status_code == 401
                r = await c.get("/api/v1/waf-cloud/bootstrap/geoip", headers={"X-Bootstrap-Key": key})
                assert r.text.strip() == "GeoLite2-Country.mmdb"
                r = await c.get("/api/v1/waf-cloud/bootstrap/geoip/GeoLite2-Country.mmdb", headers={"X-Bootstrap-Key": key})
                assert r.content == b"MMDB-test"
                r = await c.get("/api/v1/waf-cloud/bootstrap/geoip/..%2Fetc%2Fpasswd", headers={"X-Bootstrap-Key": key})
                assert "root:" not in r.text                                  # never a file outside the GeoIP folder (SPA fallback)
                assert (await c.get("/api/v1/waf-cloud/bootstrap/geoip/passwd.mmdb", headers={"X-Bootstrap-Key": key})).status_code == 404
                assert (await c.get("/api/v1/waf-cloud/bootstrap/geoip/notes.txt", headers={"X-Bootstrap-Key": key})).status_code == 404
                # progress phases → timeline; a failure fails the job with the installer's message
                for ph in ("packages", "package"):
                    r = await c.post("/api/v1/waf-cloud/bootstrap/progress", headers={"X-Bootstrap-Key": key},
                                     json={"phase": ph, "ok": True, "message": ph})
                    assert r.status_code == 200
                r = await c.post("/api/v1/waf-cloud/bootstrap/progress", headers={"X-Bootstrap-Key": key},
                                 json={"phase": "setup", "ok": False, "message": "port 443 is in use by httpd"})
                jobs = (await c.get("/api/v1/waf-cloud/jobs", headers=env.H, params={"group_id": gid})).json()["data"]
                ja = next(j for j in jobs if j["gateway"]["name"] == f"it-{env.tag}-a")
                assert ja["state"] == "failed" and "installer failed during setup: port 443 is in use by httpd" in ja["error"]
                assert [t["message"] for t in ja["timeline"]][1:4] == ["installer: package — package", "installer: packages — packages",
                                                                      "installer started on 10.20.30.40: token issued"]
                assert ja["installer"]["state"] == "used" and ja["actions"]["regenerate"]
                # regenerate → a fresh code works, the job waits for the installer again
                r = await c.post(f"/api/v1/waf-cloud/jobs/{ja['id']}/installer", headers=env.H, json={"hours": 24})
                assert r.status_code == 200 and "code=gbc_" in r.json()["data"]["command"]
                code3 = re.search(r"code=(gbc_[A-Za-z0-9_-]+)", r.json()["data"]["command"]).group(1)
                assert (await c.get("/api/v1/waf-cloud/bootstrap.sh", params={"code": code3})).status_code == 200
                j = (await c.get(f"/api/v1/waf-cloud/jobs/{ja['id']}", headers=env.H)).json()["data"]
                assert j["state"] == "waiting" and j["step"] == "installer"
                # node b: its code expires unused → the job fails with what to do
                async with get_async_session() as db:
                    from sqlalchemy import select
                    nb = (await db.execute(select(WafCloudNodes).where(WafCloudNodes.gateway_name == f"it-{env.tag}-b"))).scalars().first()
                    nb.bootstrap_expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
                    await db.commit()
                    jb = nb.id
                assert (await c.get("/api/v1/waf-cloud/bootstrap.sh", params={"code": code_b})).status_code == 404
                await PV.tick(do_autoscale=False, job_ids=[jb])
                j = (await c.get(f"/api/v1/waf-cloud/jobs/{jb}", headers=env.H)).json()["data"]
                assert j["state"] == "failed" and "expired unused" in j["error"]
                r = await c.post(f"/api/v1/waf-cloud/jobs/{jb}/retry", headers=env.H)
                assert r.status_code == 409 and "Regenerate" in r.json()["detail"]
                # node a comes online after the classic command: the job completes
                await c.post("/api/v1/waf-gateway/status", headers={"X-Gateway-Token": token}, json={"version": "v1", "ok": True, "agent_version": "9.0.0"})
                await PV.tick(do_autoscale=False, job_ids=[ja["id"]])
                j = (await c.get(f"/api/v1/waf-cloud/jobs/{ja['id']}", headers=env.H)).json()["data"]
                assert j["state"] == "done" and j["installer"]["state"] == "none"            # the unused code was voided
                # join-command: manual node with an NLB backend needs an NLB and a private IP
                r = await c.post(f"/api/v1/waf/admin/groups/{gid}/join-command", headers=env.H,
                                 json={"name": f"it-{env.tag}-c", "lb_backend": True, "private_ip": "10.0.0.5"})
                assert r.status_code == 400 and "no OCI Network Load Balancer" in r.json()["detail"]
                r = await c.post(f"/api/v1/waf/admin/groups/{gid}/join-command", headers=env.H, json={"name": f"it-{env.tag}-c"})
                assert r.status_code == 201 and r.json()["data"]["installer"]["hours"] == 24
                # remove a manual node: no VM to terminate, the gateway is unregistered
                jc = r.json()["data"]["installer"]["job_id"]
                assert (await c.post(f"/api/v1/waf-cloud/jobs/{jc}/remove", headers=env.H)).status_code == 200
                for _ in range(3):
                    await PV.tick(do_autoscale=False, job_ids=[jc])
                j = (await c.get(f"/api/v1/waf-cloud/jobs/{jc}?", headers=env.H)).json()["data"]
                assert j["state"] == "removed" and [s["step"] for s in j["steps"]] == ["lb_remove", "unregister"]
                assert (await c.post(f"/api/v1/waf-cloud/jobs/{jc}/installer", headers=env.H, json={})).status_code == 409
                # a gateway deleted under WAF → Gateways closes its manual job (nothing left to clean up)
                r = await c.post(f"/api/v1/waf/admin/groups/{gid}/join-command", headers=env.H, json={"name": f"it-{env.tag}-d"})
                jd, gd = r.json()["data"]["installer"]["job_id"], r.json()["data"]["node"]["id"]
                assert (await c.delete(f"/api/v1/waf/gateways/{gd}", headers=env.H)).status_code == 200
                await PV.tick(do_autoscale=False, job_ids=[jd])
                j = (await c.get(f"/api/v1/waf-cloud/jobs/{jd}", headers=env.H)).json()["data"]
                assert j["state"] == "removed" and "registration was deleted" in j["timeline"][0]["message"]
                # viewers cannot act
                assert (await c.post(f"/api/v1/waf-cloud/jobs/{jb}/remove", headers=env.HU)).status_code == 403
        finally:
            await env.cleanup()
    asyncio.run(go())
