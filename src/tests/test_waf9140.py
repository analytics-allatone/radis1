"""v9.14.0 - WAF: which gateways serve a site and attaching a site to groups; stop / start and
hard / soft for a gateway node; AWS Route 53 as a DNS provider.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_waf9140.py -q
"""
import asyncio
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)
DB = os.getenv("WAF_IT_DB") == "1"

from waf_engine import dns_providers as DP  # noqa: E402
from waf_engine import node_restart as NR  # noqa: E402
from waf_engine import node_ssh as SSH  # noqa: E402


# ── AWS Route 53 ─────────────────────────────────────────────────────────────
ZONES = """<?xml version="1.0"?><ListHostedZonesResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><HostedZones>
<HostedZone><Id>/hostedzone/Z1PUB</Id><Name>example.in.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone>
<HostedZone><Id>/hostedzone/Z2PRIV</Id><Name>corp.local.</Name><Config><PrivateZone>true</PrivateZone></Config></HostedZone>
</HostedZones><IsTruncated>false</IsTruncated></ListHostedZonesResponse>"""
RRSETS = """<?xml version="1.0"?><ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ResourceRecordSets>
<ResourceRecordSet><Name>shop.example.in.</Name><Type>A</Type><TTL>300</TTL><ResourceRecords><ResourceRecord><Value>203.0.113.10</Value></ResourceRecord>
<ResourceRecord><Value>203.0.113.11</Value></ResourceRecord></ResourceRecords></ResourceRecordSet>
<ResourceRecordSet><Name>\\052.example.in.</Name><Type>CNAME</Type><TTL>60</TTL><ResourceRecords><ResourceRecord><Value>Edge.Example.NET.</Value></ResourceRecord></ResourceRecords></ResourceRecordSet>
<ResourceRecordSet><Name>www.example.in.</Name><Type>A</Type><AliasTarget><HostedZoneId>Z3</HostedZoneId><DNSName>d1.cloudfront.net.</DNSName><EvaluateTargetHealth>false</EvaluateTargetHealth></AliasTarget></ResourceRecordSet>
<ResourceRecordSet><Name>example.in.</Name><Type>MX</Type><TTL>300</TTL><ResourceRecords><ResourceRecord><Value>10 mail.example.in.</Value></ResourceRecord></ResourceRecords></ResourceRecordSet>
</ResourceRecordSets><IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>"""


def test_route53_zones_records_upsert_delete_and_errors():
    seen = []

    def handler(req: httpx.Request):
        seen.append((req.method, req.url.path, req.content.decode(), dict(req.headers)))
        if req.headers.get("authorization", "").find("Credential=AKIABAD/") > 0:
            return httpx.Response(403, text="<ErrorResponse><Error><Code>InvalidClientTokenId</Code><Message>The security token included in the request is invalid.</Message></Error></ErrorResponse>")
        if req.url.path.endswith("/hostedzone"):
            return httpx.Response(200, text=ZONES)
        if req.method == "GET":
            return httpx.Response(200, text=RRSETS)
        return httpx.Response(200, text="<ChangeResourceRecordSetsResponse><ChangeInfo><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>")

    def conn(key="AKIAGOOD"):
        return DP.connector("route53", {"access_key_id": key, "secret_access_key": "s3cr3t"}, {}, httpx.AsyncClient(transport=httpx.MockTransport(handler)))

    async def go():
        p = conn()
        assert await p.list_zones() == [{"name": "example.in", "id": "Z1PUB"}]          # the private zone is left out
        h = seen[-1][3]
        assert h["authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIAGOOD/") and "/us-east-1/route53/aws4_request" in h["authorization"]
        assert "s3cr3t" not in str(seen)
        recs = await p.list_records("example.in")
        assert {"name": "shop.example.in", "type": "A", "content": "203.0.113.10", "ttl": 300} in recs and len([r for r in recs if r["type"] == "A"]) == 2
        assert {"name": "*.example.in", "type": "CNAME", "content": "edge.example.net", "ttl": 60} in recs
        assert not any(r["name"] == "www.example.in" for r in recs) and not any(r["type"] == "MX" for r in recs)    # alias and MX are left alone
        await p.set_rrset("example.in", "shop.example.in", "A", ["198.51.100.7"], 60)
        m, path, body, _ = seen[-1]
        assert m == "POST" and path.endswith("/hostedzone/Z1PUB/rrset") and "<Action>UPSERT</Action>" in body
        assert "<Name>shop.example.in.</Name><Type>A</Type><TTL>60</TTL>" in body and "<Value>198.51.100.7</Value>" in body and "203.0.113.10" not in body
        await p.set_rrset("example.in", "shop.example.in", "A", [], 60)                  # delete = exactly what is there
        body = seen[-1][2]
        assert "<Action>DELETE</Action>" in body and "<TTL>300</TTL>" in body and "<Value>203.0.113.10</Value>" in body and "<Value>203.0.113.11</Value>" in body
        n = len(seen)
        await p.set_rrset("example.in", "gone.example.in", "A", [], 60)                  # nothing there: no change request
        assert all(x[0] == "GET" for x in seen[n:])
        with pytest.raises(DP.ProviderError, match="alias or a routing-policy record"):
            await p.set_rrset("example.in", "www.example.in", "A", ["198.51.100.7"], 60)
        with pytest.raises(DP.ProviderError, match="no public hosted zone other.in"):
            await p.list_records("other.in")
        with pytest.raises(DP.ProviderError, match="InvalidClientTokenId.*check the access key"):
            await conn("AKIABAD").list_zones()
        with pytest.raises(DP.ProviderError, match="needs an access key ID and a secret access key"):
            await DP.connector("route53", {"access_key_id": "x"}, {}).list_zones()
    asyncio.run(go())
    assert DP.KINDS["route53"]["label"] == "AWS Route 53" and [f["secret"] for f in DP.KINDS["route53"]["fields"]] == [False, True]
    assert "route53" in DP.ELIGIBILITY and DP.connector("route53", {}, {}).clamp_ttl(0) == 300


# ── command lines for stop / start, soft / hard ──────────────────────────────
def test_stop_start_and_hard_command_lines():
    a = SimpleNamespace(use_sudo=True, runtime="podman", container="sentinel-waf")
    assert SSH.build("restart", a) == "sudo -n podman restart sentinel-waf"
    assert SSH.build("restart", a, hard=True) == "sudo -n podman restart -t 0 sentinel-waf"
    stop = SSH.build("stop", a)
    assert stop == ("if systemctl cat container-sentinel-waf.service >/dev/null 2>&1; then sudo -n systemctl stop container-sentinel-waf.service; "
                    "else sudo -n podman stop sentinel-waf; fi")
    assert "podman kill sentinel-waf" in SSH.build("stop", a, hard=True) and "systemctl stop container-sentinel-waf.service" in SSH.build("stop", a, hard=True)
    assert SSH.build("start", a).endswith("else sudo -n podman start sentinel-waf; fi") and "systemctl start container-sentinel-waf.service" in SSH.build("start", a)
    # the container of restart / stop / start is always the gateway container, never one that was asked for
    assert "other" not in SSH.build("stop", a, container="other") and "other" not in SSH.build("restart", a, container="other")
    d = SimpleNamespace(use_sudo=False, runtime="docker", container="sentinel-waf")
    assert "else docker stop sentinel-waf; fi" in SSH.build("stop", d) and "sudo" not in SSH.build("start", d)
    lines = SSH.setup_lines("guardlynx", "ssh-ed25519 AAAA c")
    for need in ("$RT restart -t 0 sentinel-waf", "$RT stop sentinel-waf", "$RT kill sentinel-waf", "$RT start sentinel-waf", "$SC stop $U", "$SC start $U"):
        assert need in lines
    assert "ALL=(ALL)" not in lines and "NOPASSWD: ALL" not in lines
    assert "systemctl stop container-sentinel-waf.service" in NR.host_commands("sentinel-waf", "stop")
    assert "podman kill sentinel-waf" in NR.host_commands("sentinel-waf", "stop", True)
    assert "podman restart -t 0 sentinel-waf" in NR.host_commands("sentinel-waf", "restart", True)
    assert NR.host_commands().startswith("# bash, on the gateway host")
    # every cloud: what exists and what does not
    assert set(NR.CLOUD_OPS) == {"oci", "aws", "azure", "gcp", "linode"}
    assert ("restart", True) in NR.CLOUD_OPS["oci"] and ("restart", True) not in NR.CLOUD_OPS["aws"] and ("restart", False) not in NR.CLOUD_OPS["gcp"]
    assert all(("start", False) in ops and ("stop", False) in ops for ops in NR.CLOUD_OPS.values())


def test_cloud_power_calls(monkeypatch):
    from cloud import multicloud as MC
    calls = []

    class C:
        async def request(self, method, url, **kw):
            calls.append((method, url))
            return {}

    async def aws(c, service, region, action, params, version):
        calls.append((action, params))

    async def lin(c, method, path, body=None, op="", x_filter=None):
        calls.append((method, path))
    monkeypatch.setattr(MC, "_aws", aws)
    monkeypatch.setattr(MC, "_linode", lin)
    vm = "/subscriptions/s/resourceGroups/r/providers/Microsoft.Compute/virtualMachines/vm1"

    async def go():
        await MC.power(C(), "aws", {"region": "ap-south-1"}, "i-1", {}, "stop")
        await MC.power(C(), "aws", {"region": "ap-south-1"}, "i-1", {}, "stop_force")
        await MC.power(C(), "aws", {"region": "ap-south-1"}, "i-1", {}, "start")
        await MC.power(C(), "aws", {"region": "ap-south-1"}, "i-1", {}, "reboot")
        await MC.power(C(), "azure", {}, vm, {}, "poweroff")
        await MC.power(C(), "azure", {}, vm, {}, "poweroff_hard")
        await MC.power(C(), "azure", {}, vm, {}, "start")
        await MC.power(C(), "gcp", {"project": "p", "zone": "z"}, "vm1", {}, "stop")
        await MC.power(C(), "gcp", {"project": "p", "zone": "z"}, "vm1", {}, "reset")
        await MC.power(C(), "linode", {}, "4711", {}, "shutdown")
        await MC.power(C(), "linode", {}, "4711", {}, "boot")
        with pytest.raises(MC.CloudError):
            await MC.power(C(), "linode", {}, "4711", {}, "poweroff_hard")
    asyncio.run(go())
    assert calls[0] == ("StopInstances", {"InstanceId.1": "i-1"}) and calls[1] == ("StopInstances", {"InstanceId.1": "i-1", "Force": "true"})
    assert calls[2][0] == "StartInstances" and calls[3][0] == "RebootInstances"
    assert "/powerOff?" in calls[4][1] and "skipShutdown=false" in calls[4][1] and "skipShutdown=true" in calls[5][1] and "/start?" in calls[6][1]
    assert calls[7][1].endswith("/instances/vm1/stop") and calls[8][1].endswith("/instances/vm1/reset")
    assert calls[9] == ("POST", "/linode/instances/4711/shutdown") and calls[10] == ("POST", "/linode/instances/4711/boot")


def test_gateway_hard_restart_stops_nginx_at_once(tmp_path, monkeypatch):
    import importlib
    GW = os.path.join(os.path.dirname(SRC), "gateway")
    sys.path.insert(0, GW)
    for k, v in (("CONF_DIR", "sentinel"), ("STATE_DIR", "state"), ("LOG_DIR", "logs"), ("NODE_DIR", "node")):
        monkeypatch.setenv(k, str(tmp_path / v))
    monkeypatch.setenv("GUARDLYNX_URL", "http://10.0.0.20:8000")
    sys.modules.pop("agent", None)
    a = importlib.import_module("agent")
    assert a.AGENT_VERSION == "9.14.0"
    order, running = [], {"v": True}
    monkeypatch.setattr(a, "nginx", lambda *args: (order.append("nginx " + " ".join(args)), running.update(v=False), (0, ""))[2])
    monkeypatch.setattr(a, "nginx_running", lambda: running["v"])
    for name in ("glog", "log"):
        monkeypatch.setattr(a, name, lambda *x, **k: None)
    monkeypatch.setattr(a, "save_spool", lambda: None)
    monkeypatch.setattr(a, "save_log_spool", lambda force=False: None)
    monkeypatch.setattr(a, "_EXEC", lambda exe, argv: order.append("exec"))
    a.CMD_ACKED.clear(); a.CMD_ACKED.append("h1")
    a.restart_self("h1", wait=1.0, pause=0.0, hard=True)
    assert order == ["nginx -s stop", "exec"]
    order.clear(); running["v"] = True; a.CMD_ACKED.append("s1")
    a.restart_self("s1", wait=1.0, pause=0.0)
    assert order == ["nginx -s quit", "exec"]
    sys.modules.pop("agent", None)


# ── the API ──────────────────────────────────────────────────────────────────
def _tok(role="super_admin"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": f"{role}@v9140.test", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key,
                                                     algorithm=settings.jwt_algorithm)}


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_site_gateways_attach_and_stop_start(monkeypatch):
    from cloud import multicloud as MC
    from cloud import provision as PV
    tag = uuid.uuid4().hex[:6]
    now = datetime.now(timezone.utc)
    calls = []

    async def linode(c, method, path, body=None, op="", x_filter=None):
        calls.append((method, path))
        return {}

    async def client_for(acct):
        return object()

    class FakeOci:
        async def instance_action(self, iid, action, retry_token=None):
            calls.append(("oci", action))
            return {}

    async def oci_client(self, account_id):
        return FakeOci()
    monkeypatch.setattr(MC, "_linode", linode)
    monkeypatch.setattr(MC, "client_for", client_for)
    monkeypatch.setattr(PV.Ctx, "client", oci_client)

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete, select
        from models.audit_log_model import AuditLogs
        from models.cloud_model import WafCloudNodes
        from models.cloudmon_model import CloudMonAccounts
        from models.waf_gateway_model import WafGatewayGroups as G
        from models.waf_model import WafDnsProviders, WafGateways as W, WafSites
        from models.waf_ops_model import WafNodeRestarts
        await create_db_and_tables()
        A, V = _tok(), _tok("viewer")
        async with get_async_session() as db:
            s1, s2 = WafSites(name="shop", hostname=f"shop-{tag}.example.in", upstream="10.0.0.5:80"), WafSites(name="blog", hostname=f"blog-{tag}.example.in", upstream="10.0.0.6:80")
            prov = WafDnsProviders(name=f"cf-{tag}", kind="cloudflare", zones=[{"name": "example.in", "id": "z"}])
            acct = CloudMonAccounts(provider="linode", name=f"lin-{tag}")
            db.add_all([s1, s2, prov, acct])
            await db.commit()
            ga = G(name=f"mum-{tag}", mode="active_active", site_ids=[s1.id], front_door="dns", dns_provider_id=prov.id)
            gb = G(name=f"che-{tag}", mode="active_passive", site_ids=None)
            gc = G(name=f"one-{tag}", mode="active_active", site_ids=[], front_door="dns", dns_provider_id=prov.id)
            db.add_all([ga, gb, gc])
            await db.commit()

            def gw(name, grp, seen=0, **kw):
                d = dict(name=f"{name}-{tag}", token_sha256=uuid.uuid4().hex * 2, status="online", group_id=grp, agent_version="9.14.0",
                         last_seen=now - timedelta(seconds=seen), node={"started_at": "2026-11-18T10:00:00Z"}, public_ips=["203.0.113.9"])
                d.update(kw)
                return W(**d)
            a1 = gw("a1", ga.id, serving=[{"site_id": s1.id, "hostname": s1.hostname, "https": True}])
            a2 = gw("a2", ga.id, seen=7200)
            b1, c1 = gw("b1", gb.id), gw("c1", gc.id)
            oldgw = gw("old", ga.id, agent_version="9.13.0")
            db.add_all([a1, a2, b1, c1, oldgw])
            await db.commit()
            db.add_all([WafCloudNodes(mode="automatic", gateway_id=a2.id, state="done", instance_ocid="4711", provider="linode", cm_account_id=acct.id,
                                      provider_spec={"region": "in-maa"}),
                        WafCloudNodes(mode="automatic", gateway_id=a1.id, state="done", instance_ocid="ocid1.i", account_id=1)])
            await db.commit()
            ids = dict(s1=s1.id, s2=s2.id, ga=ga.id, gb=gb.id, gc=gc.id, a1=a1.id, a2=a2.id, b1=b1.id, c1=c1.id, old=oldgw.id, prov=prov.id, acct=acct.id)
            host1 = s1.hostname
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            # ---- which gateways serve a site
            d = (await c.get("/waf/sites/gateways", headers=V)).json()["data"]
            mine = d["sites"][str(ids["s1"])]
            by = {g["name"]: g for g in mine["groups"]}
            assert set(by) >= {f"mum-{tag}", f"che-{tag}"} and f"one-{tag}" not in by
            nodes = {n["name"]: n for n in by[f"mum-{tag}"]["nodes"]}
            assert nodes[f"a1-{tag}"]["live"] is True and nodes[f"a1-{tag}"]["address"] == "203.0.113.9"
            assert nodes[f"a2-{tag}"]["live"] is False and nodes[f"a2-{tag}"]["status"] == "offline"
            f = by[f"mum-{tag}"]["dns_failover"]
            assert f["active"] is True and f["provider"]["kind"] == "cloudflare" and f["ttl"] == 60 and mine["dns_failover"] is True
            assert by[f"che-{tag}"]["all_sites"] is True and "does its own failover" in by[f"che-{tag}"]["dns_failover"]["why_not"]
            one = next(g for g in d["groups"] if g["name"] == f"one-{tag}")
            assert one["dns_failover"]["active"] is False and "one node" in one["dns_failover"]["why_not"]
            assert mine["live_count"] >= 1 and mine["node_count"] >= 4

            # ---- attach
            assert (await c.put(f"/waf/sites/{ids['s2']}/gateways", headers=V, json={"group_ids": [ids["ga"]]})).status_code == 403
            assert (await c.put("/waf/sites/999999999/gateways", headers=A, json={"group_ids": []})).status_code == 404
            assert (await c.put(f"/waf/sites/{ids['s2']}/gateways", headers=A, json={"group_ids": [999999999]})).status_code == 400
            # the groups it is on already (this test's "every site" group, and any other test's) stay; one is added
            cur = [g["id"] for g in (await c.get("/waf/sites/gateways", headers=A)).json()["data"]["sites"][str(ids["s2"])]["groups"]]
            assert ids["gb"] in cur and ids["ga"] not in cur
            r = await c.put(f"/waf/sites/{ids['s2']}/gateways", headers=A, json={"group_ids": cur + [ids["ga"]]})
            assert r.status_code == 200 and r.json()["data"]["changed"] == [f"+mum-{tag}"] and "next sync" in r.json()["message"]
            async with get_async_session() as db:
                assert sorted((await db.get(G, ids["ga"])).site_ids) == sorted([ids["s1"], ids["s2"]])
                assert (await db.get(G, ids["gb"])).site_ids is None                       # still every site
            # taking it off the group that serves every site makes that group's list explicit
            keep = [i for i in cur if i != ids["gb"]] + [ids["ga"]]
            r = await c.put(f"/waf/sites/{ids['s2']}/gateways", headers=A, json={"group_ids": keep})
            assert r.json()["data"]["changed"] == [f"-che-{tag}"]
            async with get_async_session() as db:
                lst = (await db.get(G, ids["gb"])).site_ids
                assert lst is not None and ids["s2"] not in lst and ids["s1"] in lst
                au = (await db.execute(select(AuditLogs).where(AuditLogs.action == "waf.site.gateways"))).scalars().all()
                assert any((x.detail or {}).get("changed") == [f"-che-{tag}"] for x in au)
            assert (await c.put(f"/waf/sites/{ids['s2']}/gateways", headers=A, json={"group_ids": keep})).json()["data"]["changed"] == []

            # ---- stop / start / hard
            def routes(p):
                return {r["route"]: r for r in p["routes"]}
            p = (await c.get(f"/waf/admin/nodes/{ids['a2']}/restart-plan", headers=A, params={"action": "stop"})).json()["data"]
            assert p["action"] == "stop" and p["chosen"] == "cloud" and "cannot stop through its own connection" in routes(p)["sync"]["why_not"]
            assert "Linode shut down" in routes(p)["cloud"]["does"] and "I want to stop it" in p["acknowledge"]
            p = (await c.get(f"/waf/admin/nodes/{ids['a2']}/restart-plan", headers=A, params={"action": "stop", "hard": True})).json()["data"]
            assert routes(p)["cloud"]["available"] is False and "has no hard stop" in routes(p)["cloud"]["why_not"] and "choose soft" in routes(p)["cloud"]["why_not"]
            p = (await c.get(f"/waf/admin/nodes/{ids['a1']}/restart-plan", headers=A, params={"action": "restart", "hard": True})).json()["data"]
            assert p["hard"] is True and routes(p)["sync"]["available"] and "stops nginx at once" in routes(p)["sync"]["does"]
            assert "Oracle Cloud reset: power off and on" in routes(p)["cloud"]["does"] and "A hard restart does not wait" in p["acknowledge"]
            p = (await c.get(f"/waf/admin/nodes/{ids['old']}/restart-plan", headers=A, params={"action": "restart", "hard": True})).json()["data"]
            assert routes(p)["sync"]["available"] is False and "needs 9.14.0" in routes(p)["sync"]["why_not"]
            p = (await c.get(f"/waf/admin/nodes/{ids['old']}/restart-plan", headers=A)).json()["data"]
            assert routes(p)["sync"]["available"] is True                                  # a soft restart works on 9.13.0
            p = (await c.get(f"/waf/admin/nodes/{ids['a1']}/restart-plan", headers=A, params={"action": "start"})).json()["data"]
            assert "nothing to start" in p["refuse"] and p["acknowledge"] is None
            assert (await c.get(f"/waf/admin/nodes/{ids['a1']}/restart-plan", headers=A, params={"action": "format"})).status_code == 422

            # hard restart through the gateway carries hard
            r = await c.post(f"/waf/admin/nodes/{ids['a1']}/restart", headers=A, json={"acknowledged": True, "hard": True})
            assert r.status_code == 202 and r.json()["data"]["restart"]["what"] == "hard restart" and "hard restart of" in r.json()["message"]
            async with get_async_session() as db:
                cmd = (await db.get(W, ids["a1"])).pending_commands[-1]
                assert cmd["cmd"] == "restart" and cmd["hard"] is True
            # stop of the offline Linode node: acknowledged, sent to Linode, then "stopped"
            assert (await c.post(f"/waf/admin/nodes/{ids['a2']}/restart", headers=A, json={"action": "stop"})).status_code == 400
            r = await c.post(f"/waf/admin/nodes/{ids['a2']}/restart", headers=A, json={"action": "stop", "acknowledged": True})
            assert r.status_code == 202 and ("POST", "/linode/instances/4711/shutdown") in calls
            assert r.json()["data"]["restart"]["action"] == "stop"
            st = (await c.get("/waf/admin/restarts", headers=A, params={"node_id": ids["a2"]})).json()["data"][0]
            assert st["state"] == "stopped" and st["outcome"] == "stopped" and st["what"] == "stop"
            # start: no acknowledgement; back when the node reports a new start
            r = await c.post(f"/waf/admin/nodes/{ids['a2']}/restart", headers=A, json={"action": "start"})
            assert r.status_code == 202 and ("POST", "/linode/instances/4711/boot") in calls
            async with get_async_session() as db:
                g = await db.get(W, ids["a2"]); g.last_seen = datetime.now(timezone.utc) + timedelta(seconds=70); g.node = {"started_at": "2026-11-20T09:00:00Z"}
                au = (await db.execute(select(AuditLogs).where(AuditLogs.action == "waf.gateway.restart"))).scalars().all()
                assert any((x.detail or {}).get("action") == "stop" and (x.detail or {}).get("acknowledged") is True for x in au)
                assert any((x.detail or {}).get("action") == "start" for x in au)
                await db.commit()
            bk = (await c.get("/waf/admin/restarts", headers=A, params={"node_id": ids["a2"]})).json()["data"][0]
            assert bk["action"] == "start" and bk["state"] == "back"
            # a stop that did not stop
            r = await c.post(f"/waf/admin/nodes/{ids['b1']}/restart", headers=A, json={"action": "stop", "acknowledged": True})
            assert r.status_code == 400 and "no route" in r.text                          # no cloud VM, no SSH: said so, nothing sent
        finally:
            await c.aclose()
            async with get_async_session() as db:
                gids = [ids[k] for k in ("a1", "a2", "b1", "c1", "old")]
                await db.execute(delete(WafNodeRestarts).where(WafNodeRestarts.gateway_id.in_(gids)))
                await db.execute(delete(WafCloudNodes).where(WafCloudNodes.gateway_id.in_(gids)))
                await db.execute(delete(W).where(W.id.in_(gids)))
                await db.execute(delete(G).where(G.id.in_([ids["ga"], ids["gb"], ids["gc"]])))
                await db.execute(delete(WafSites).where(WafSites.id.in_([ids["s1"], ids["s2"]])))
                await db.execute(delete(WafDnsProviders).where(WafDnsProviders.id == ids["prov"]))
                await db.commit()
    asyncio.run(go())
