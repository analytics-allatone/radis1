"""WAF → Admin + domain-based backends (v8.9): pure helpers always; the end-to-end part
against PostgreSQL with WAF_IT_DB=1:

    cd src && python -m pytest tests/test_waf_admin_api.py -q
    set -a; . ../../ha.env; set +a; WAF_IT_DB=1 python -m pytest tests/test_waf_admin_api.py -q
"""
import asyncio
import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

IT = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")


# ── pure helpers ─────────────────────────────────────────────────────────────
def test_scaling_validate_and_evaluate():
    from waf_engine import scaling as SC
    cfg = SC.validate_scaling({"enabled": True, "rps": "1000", "cpu_pct": 80, "latency_p95_ms": None, "sustain_minutes": 3})
    assert cfg["rps"] == 1000 and cfg["latency_p95_ms"] is None and cfg["sustain_minutes"] == 3
    with pytest.raises(SC.ScalingError):
        SC.validate_scaling({"enabled": True, "cpu_pct": None})                   # no threshold at all
    with pytest.raises(SC.ScalingError):
        SC.validate_scaling({"cpu_pct": 250})
    m = lambda rps, cpu=50: {"t": "x", "rps": rps, "cpu_pct": cpu, "mem_pct": None, "connections": None,  # noqa: E731
                             "latency_p95_ms": None, "error_5xx_pct": None, "nodes": 2}
    ev = SC.evaluate(cfg, [m(1200), m(1300), m(900)])
    assert not ev["breached"] and ev["per_metric"]["rps"]["exceeded_minutes"] == 2                # last minute below
    ev = SC.evaluate(cfg, [m(1200), m(1300), m(1100)])
    assert ev["breached"] and ev["reasons"] == ["requests/s 1100 ≥ 1000 for 3 min"] and ev["current"]["rps"] == 1100
    ev = SC.evaluate(cfg, [m(1200), m(None)])                                     # a gap never counts as breached
    assert not ev["breached"] and ev["samples"] == 2
    assert not SC.evaluate({**cfg, "enabled": False}, [m(5000)] * 3)["breached"]


def test_aggregate_minute_and_join_command():
    from waf_engine import scaling as SC
    rows = [{"gateway_id": 1, "cpu_pct": 40, "mem_pct": 50, "connections": 100, "rps": 200},
            {"gateway_id": 1, "cpu_pct": 60, "mem_pct": 50, "connections": 120, "rps": 220},
            {"gateway_id": 2, "cpu_pct": 20, "mem_pct": 30, "connections": 10, "rps": 30}]
    a = SC.aggregate_minute(rows, {"requests": 6000, "s5xx": 60, "bytes_in": 600, "bytes_out": 6000, "rt_p95": 120.0})
    assert a["nodes"] == 2 and a["cpu_pct"] == 35.0 and a["connections"] == 120 and a["rps"] == 240   # per-node avg, then sum
    assert a["latency_p95_ms"] == 120.0 and a["error_5xx_pct"] == 1.0 and a["bandwidth_bps"] == 880
    b = SC.aggregate_minute([], {"requests": 600, "s5xx": 0, "bytes_in": 0, "bytes_out": 0, "rt_p95": None})
    assert b["rps"] == 10.0 and b["nodes"] == 0                                   # 8.8 nodes: req/s from rollups
    cmd = SC.join_command("https://gl.bank.in:8000", "gwt_abc", "dmz-02", "active_passive", "203.0.113.10/24", 100, 51,
                          ["10.0.0.11"], "eth0")
    assert "export WAF_HA_AUTH_PASS=" in cmd and "--token gwt_abc" in cmd and "--ha-priority 100" in cmd
    assert "--ha-peer 10.0.0.11" in cmd and "--ha-interface eth0" in cmd and "--open-firewall" in cmd
    aa = SC.join_command("https://gl", None, "n", "active_active", None, None, 51, [], trusted_proxies="10.1.0.0/24")
    assert "WAF_HA_AUTH_PASS" not in aa and "<token" in aa and "--trusted-proxies 10.1.0.0/24" in aa


def test_node_role_and_supports():
    from api.v1.waf_admin_api import node_role, supports
    from models.waf_model import WafGateways
    from models.waf_gateway_model import WafGatewayGroups
    g = WafGateways(name="a", status="online", agent_version="8.9.0", ha={"state": "MASTER", "configured": True, "commands": True})
    grp = WafGatewayGroups(mode="active_passive")
    assert node_role(g, grp, True) == "active" and node_role(g, None, True) == "standalone"
    g.ha = {"state": "BACKUP"}
    assert node_role(g, grp, True) == "standby" and node_role(g, grp, False) == "offline"
    g.drain = True
    assert node_role(g, grp, True) == "draining"
    assert supports(WafGateways(agent_version="8.8.0"))["load"] is False and supports(g)["commands"] is True
    assert supports(g)["ha_control"] is False                                      # commands flag false


def test_origin_states_and_failover_order():
    from api.v1.waf_backends_api import origin_states, failover_order
    from models.waf_model import WafGateways
    s1 = {"scheme": "http", "host": "10.0.0.5", "port": 80, "weight": 2, "backup": False, "enabled": True}
    s2 = {"scheme": "http", "host": "10.0.0.6", "port": 80, "weight": 1, "backup": True, "enabled": True}
    a = WafGateways(id=1, name="gw-a", origin_health=[{"upstream": "s1_p1", "addr": "10.0.0.5:80", "up": True, "latency_ms": 5},
                                                     {"upstream": "s1_p1", "addr": "10.0.0.6:80", "up": False, "error": "refused"}],
                    origin_traffic={"10.0.0.5:80": {"n": 90, "e5xx": 9, "urt_ms": 900}, "10.0.0.6:80": {"n": 10, "e5xx": 0, "urt_ms": 50}})
    b = WafGateways(id=2, name="gw-b", origin_health=[{"upstream": "s1_p1", "addr": "10.0.0.6:80", "up": True}])
    st = origin_states([a, b], "s1_p1", [s1, s2])
    assert st[0]["state"] == "up" and st[0]["share_pct"] == 90.0 and st[0]["error_rate_pct"] == 10.0 and st[0]["avg_upstream_ms"] == 10.0
    assert st[1]["state"] == "partial" and st[1]["down_on"] == ["gw-a"] and st[1]["up_on"] == ["gw-b"]
    assert origin_states([], "s1_p1", [s1])[0]["state"] == "unknown"
    assert failover_order([s1, s2], "round_robin") == ["http://10.0.0.5:80 (weight 2)", "then, when every primary is down: http://10.0.0.6:80"]
    assert failover_order([s1, s2], "ip_hash") == ["http://10.0.0.5:80 (weight 2)"]


def test_detection_rule_registered():
    from detections.engine import DEFAULT_RULES
    assert "WAF-SCALE-UP" in {r["rule_id"] for r in DEFAULT_RULES}


# ── end to end ───────────────────────────────────────────────────────────────
@IT
def test_admin_and_backends_end_to_end(monkeypatch):
    from sqlalchemy import delete, select
    from auth.jwt_auth import create_access_token
    from db.db import create_db_and_tables, get_async_session
    from main import app
    from models.audit_log_model import AuditLogs
    from models.waf_gateway_model import WafGatewayGroups, WafGatewayLogs, WafNodeMetrics, WafBackendGroups, WafTrafficRollups
    from models.waf_model import WafGateways, WafSites, WafDnsProviders, WafDnsChanges
    from detections.waf_gateway_checks import check_waf_gateways, WAF_GATEWAY_RULES
    from waf_engine import dns_providers as DP
    from tests.test_dns_providers import FakeGoDaddy

    tag = uuid.uuid4().hex[:6]
    host = f"it-{tag}.bank.in"
    zone = f"it-{tag}-zone.example"
    tok = create_access_token({"id": 1, "email": f"it-{tag}@bank.in", "role": "super_admin"})
    H = {"Authorization": f"Bearer {tok}"}
    fake = FakeGoDaddy()
    fake.rr = {("A", "@"): [("198.51.100.5", 3600)], ("A", "app"): [("198.51.100.5", 3600)]}

    def handler(req):
        req.url = req.url.copy_with(path=req.url.path.replace(zone, "example.com"))
        if req.url.path == "/v1/domains":
            return httpx.Response(200, json=[{"domain": zone, "status": "ACTIVE"}])
        return fake.handler(req)
    real = DP.connector
    monkeypatch.setattr(DP, "connector", lambda kind, c, o=None, client=None:
                        real(kind, c, o, httpx.AsyncClient(transport=httpx.MockTransport(handler))))

    async def cleanup():
        async with get_async_session() as db:
            ids = [g.id for g in (await db.execute(select(WafGateways).where(WafGateways.name.like(f"it-{tag}-%")))).scalars().all()]
            for M, col in ((WafNodeMetrics, WafNodeMetrics.gateway_id), (WafGatewayLogs, WafGatewayLogs.gateway_id),
                           (WafTrafficRollups, WafTrafficRollups.gateway_id)):
                await db.execute(delete(M).where(col.in_(ids)))
            from models.cloud_model import WafCloudNodes          # v9.0: enable-ha / join-command create manual node jobs
            await db.execute(delete(WafCloudNodes).where(WafCloudNodes.gateway_name.like(f"it-{tag}-%")))
            await db.execute(delete(WafGateways).where(WafGateways.id.in_(ids)))
            await db.execute(delete(WafGatewayGroups).where(WafGatewayGroups.name.like(f"it-{tag}%")))
            pids = [p.id for p in (await db.execute(select(WafDnsProviders).where(WafDnsProviders.name == f"it-{tag}-gd"))).scalars().all()]
            await db.execute(delete(WafDnsChanges).where(WafDnsChanges.provider_id.in_(pids)))
            await db.execute(delete(WafDnsProviders).where(WafDnsProviders.id.in_(pids)))
            await db.execute(delete(AuditLogs).where(AuditLogs.actor_email == f"it-{tag}@bank.in"))
            await db.commit()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
            hosts = (await c.get("/api/v1/waf/hosts", headers=H)).json()["data"]
            items = hosts if isinstance(hosts, list) else hosts.get("items") or hosts.get("records") or []
            for h in items:
                if h.get("name", "").endswith(zone):
                    await c.delete(f"/api/v1/waf/hosts/{h['id']}", headers=H)
            for s in (await c.get("/api/v1/waf/sites", headers=H)).json()["data"]:
                if s["hostname"].endswith(zone) or s["hostname"] == host:
                    await c.delete(f"/api/v1/waf/sites/{s['id']}", headers=H)
        async with get_async_session() as db:
            await db.execute(delete(WafBackendGroups).where(WafBackendGroups.name == f"it-{tag}-core"))
            await db.commit()

    async def go():
        await create_db_and_tables()
        try:
            await body()
        finally:
            await cleanup()

    async def body():
        tr = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=tr, base_url="http://test") as c:
            # ── enable HA in one click: group + 2 nodes + commands
            r = await c.post("/api/v1/waf/admin/enable-ha", headers=H, json={
                "name": f"it-{tag}", "mode": "active_passive", "virtual_ip": "203.0.113.9/24", "ha_router_id": 61,
                "nodes": [{"name": f"it-{tag}-a"}, {"name": f"it-{tag}-b"}]})
            assert r.status_code == 201, r.text
            d = r.json()["data"]
            gid = d["group"]["id"]
            assert [n["priority"] for n in d["nodes"]] == [150, 100]
            cmd_a = d["nodes"][0]["command"]
            assert d["nodes"][0]["token"].startswith("gwt_") and f"--token {d['nodes'][0]['token']}" in cmd_a
            assert "--ha-vip 203.0.113.9/24" in cmd_a and "--ha-router-id 61" in cmd_a and "--node-name it-" in cmd_a
            toks = {n["node"]["name"]: n["token"] for n in d["nodes"]}
            r = await c.post("/api/v1/waf/admin/enable-ha", headers=H, json={"name": f"it-{tag}", "nodes": [{"name": "xx"}], "virtual_ip": "1.2.3.4"})
            assert r.status_code == 409
            r = await c.post("/api/v1/waf/admin/enable-ha", headers=H, json={"name": f"it-{tag}-2", "nodes": [{"name": "xx"}]})
            assert r.status_code == 400 and "virtual IP" in r.json()["detail"]
            # add a third node to the group later
            r = await c.post(f"/api/v1/waf/admin/groups/{gid}/join-command", headers=H, json={"name": f"it-{tag}-c"})
            assert r.status_code == 201 and r.json()["data"]["priority"] == 100 and "--ha-priority 100" in r.json()["data"]["command"]
            toks[f"it-{tag}-c"] = r.json()["data"]["token"]

            # ── a site with a shared backend group + health check
            r = await c.post("/api/v1/waf/sites", headers=H, json={"name": "IT", "hostname": host, "upstream": "127.0.0.1:8099",
                                                                  "mode": "enforce", "tls": False})
            sid = r.json()["data"]["id"]
            r = await c.post("/api/v1/waf/backend-groups", headers=H, json={
                "name": f"it-{tag}-core", "servers": [{"url": "http://10.9.0.5:8080", "weight": 2}, {"url": "http://10.9.0.6:8080", "backup": True}],
                "lb_method": "ip_hash", "health": {"enabled": True, "path": "/health", "interval_s": 5}})
            assert r.status_code == 400 and "backup" in r.json()["detail"]                   # ip_hash + backup refused like nginx does
            r = await c.post("/api/v1/waf/backend-groups", headers=H, json={
                "name": f"it-{tag}-core", "servers": [{"url": "http://10.9.0.5:8080", "weight": 2, "max_fails": 5},
                                                      {"url": "http://10.9.0.6:8080", "backup": True}],
                "lb_method": "round_robin", "health": {"enabled": True, "path": "/health", "interval_s": 5, "expected": "200"}})
            assert r.status_code == 201, r.text
            bg = r.json()["data"]
            assert bg["health"]["enabled"] and bg["health"]["timeout_s"] == 3 and bg["failover_order"][1].startswith("then, when")
            r = await c.get(f"/api/v1/waf/sites/{sid}/backends", headers=H)
            b = r.json()["data"]
            default_id = b["default_pool_id"]
            assert b["hostnames"] == [host] and b["pools"][0]["servers"][0]["url"] == "http://127.0.0.1:8099"
            assert not any(x.startswith(f"it-{tag}-") for x in b["probing_gateways"])   # registered but not online yet
            # link the default pool to the shared group → effective servers come from the group
            r = await c.patch(f"/api/v1/waf/pools/{default_id}", headers=H, json={"backend_group_id": bg["id"]})
            assert r.status_code == 200, r.text
            b = (await c.get(f"/api/v1/waf/backends?hostname={host}", headers=H)).json()["data"]
            p0 = b["pools"][0]
            assert p0["backend_group"] == f"it-{tag}-core" and [s["url"] for s in p0["servers"]] == ["http://10.9.0.5:8080", "http://10.9.0.6:8080"]
            assert p0["upstream"] == f"bg{bg['id']}" and p0["servers"][0]["max_fails"] == 5 and p0["servers"][0]["state"] == "unknown"
            r = await c.delete(f"/api/v1/waf/backend-groups/{bg['id']}", headers=H)
            assert r.status_code == 409                                                      # in use
            # a second pool with sticky cookie + per-server down flag, used by a route
            r = await c.post(f"/api/v1/waf/sites/{sid}/pools", headers=H, json={
                "name": "api", "lb_method": "sticky_cookie", "servers": ["http://10.9.0.7:9000", {"url": "http://10.9.0.8:9000", "down": True}],
                "health": {"enabled": True, "path": "/ping", "interval_s": 4, "timeout_s": 2, "rise": 1, "fall": 2}})
            assert r.status_code == 201, r.text
            api_pool = r.json()["data"]
            assert api_pool["servers"][1]["down"] is True and api_pool["lb_label"].startswith("sticky")
            r = await c.post(f"/api/v1/waf/sites/{sid}/routes", headers=H, json={"name": "API", "action": "forward", "pool_id": api_pool["id"],
                                                                                "match": {"path_prefix": "/api/"}})
            assert r.status_code == 201

            # ── nodes sync: an 8.8 node gets inline servers + a warning instead of includes …
            r = await c.get("/api/v1/waf-gateway/bundle?node=1&agent_version=8.8.0", headers={"X-Gateway-Token": toks[f"it-{tag}-a"]})
            assert "include /etc/nginx/sentinel-node/upstreams" not in r.json()["files"]["http.conf"]
            assert any("need gateway 8.9" in w for w in r.json()["warnings"])
            # … 8.9 nodes get the includes; status with load / ha / origins / command results
            versions = []
            for i, name in enumerate(sorted(toks)):
                G = {"X-Gateway-Token": toks[name]}
                r = await c.get("/api/v1/waf-gateway/bundle?node=1&agent_version=8.9.0", headers=G)
                assert r.status_code == 200, r.text
                body = r.json()
                versions.append(body["version"])
                ups = {u["name"]: u for u in json.loads(body["files"]["upstreams.json"])["upstreams"]}
                assert ups[f"bg{bg['id']}"]["include"] and ups[f"bg{bg['id']}"]["health"]["path"] == "/health"
                assert f"include /etc/nginx/sentinel-node/upstreams/bg{bg['id']}.conf" in body["files"]["http.conf"]
                assert f"hash $s{sid}_p{api_pool['id']}_sk consistent;" in body["files"]["http.conf"]
                r = await c.post("/api/v1/waf-gateway/status", headers=G, json={
                    "version": body["version"], "ok": True, "agent_version": "8.9.0", "sync": {"result": "applied", "failures": 0},
                    "stats": {"active_connections": 40 + i, "requests_total": 1000},
                    "load": {"cpu_pct": 90 + i, "mem_pct": 55, "mem_used_mb": 900, "mem_total_mb": 1600, "connections": 40 + i, "rps": 700, "requests": 7000, "interval_s": 10},
                    "ha": {"configured": True, "state": "MASTER" if i == 0 else "BACKUP", "priority": 150 if i == 0 else 100, "commands": True, "router_id": 61},
                    "origins": [{"upstream": f"bg{bg['id']}", "addr": "10.9.0.5:8080", "up": True, "latency_ms": 4.2, "status": 200},
                                {"upstream": f"bg{bg['id']}", "addr": "10.9.0.6:8080", "up": i != 0, "status": 503, "error": "HTTP 503"}],
                    "origins_traffic": {"10.9.0.5:8080": {"n": 100, "e5xx": 2, "urt_ms": 1500}}})
                assert r.status_code == 200 and r.json()["commands"] == []
            assert len(set(versions)) == 1                                                    # byte-identical in the group

            # ── dashboard
            d = (await c.get("/api/v1/waf/admin/nodes", headers=H)).json()["data"]
            mine = sorted([n for n in d["nodes"] if n["name"].startswith(f"it-{tag}-")], key=lambda n: n["name"])
            assert [n["role"] for n in mine] == ["active", "standby", "standby"]
            assert mine[0]["load"]["cpu_pct"] == 90 and mine[0]["ha"]["priority"] == 150 and mine[0]["supports"]["ha_control"]
            grp = [g for g in d["groups"] if g["id"] == gid][0]
            assert grp["status"]["master"] == f"it-{tag}-a" and grp["evaluation"]["enabled"] is False
            assert "setup-waf.sh" in grp["evaluation"]["add_node_command"]
            b = (await c.get(f"/api/v1/waf/sites/{sid}/backends", headers=H)).json()["data"]
            o5, o6 = b["pools"][0]["servers"]
            assert o5["state"] == "up" and o5["share_pct"] == 100.0 and o5["error_rate_pct"] == 2.0 and o5["avg_upstream_ms"] == 15.0
            assert o6["state"] == "partial" and o6["down_on"] == [f"it-{tag}-a"]
            assert len([x for x in b["probing_gateways"] if x.startswith(f"it-{tag}-")]) == 3

            # ── commands: failover on the active node, refused on a standby; drain; fetch via Test button
            na, nb = mine[0], mine[1]
            r = await c.post(f"/api/v1/waf/admin/nodes/{nb['id']}/commands", headers=H, json={"cmd": "failover"})
            assert r.status_code == 400 and "does not hold" in r.json()["detail"]
            r = await c.post(f"/api/v1/waf/admin/nodes/{na['id']}/commands", headers=H, json={"cmd": "failover"})
            assert r.status_code == 201 and r.json()["data"]["command"]["priority"] == 10
            cid = r.json()["data"]["command"]["id"]
            r = await c.post(f"/api/v1/waf/sites/{sid}/backends/test", headers=H, json={"path": "/api/x"})
            assert r.status_code == 202 and r.json()["data"]["gateway"]["name"] == f"it-{tag}-a"
            fid = r.json()["data"]["command"]["id"]
            G = {"X-Gateway-Token": toks[f"it-{tag}-a"]}
            r = await c.post("/api/v1/waf-gateway/status", headers=G, json={"version": versions[0], "ok": True, "agent_version": "8.9.0"})
            assert [x["id"] for x in r.json()["commands"]] == [cid, fid]                       # handed to the agent
            r = await c.post("/api/v1/waf-gateway/status", headers=G, json={
                "version": versions[0], "ok": True, "agent_version": "8.9.0",
                "command_results": [{"id": cid, "cmd": "ha_priority", "ok": True, "output": "priority 150 → 10, keepalived reloaded"},
                                    {"id": fid, "cmd": "fetch", "ok": True, "output": "HTTP 200 in 12 ms via 10.9.0.7:9000",
                                     "result": {"status": 200, "upstream": "10.9.0.7:9000", "ms": 12}}]})
            assert r.json()["commands"] == []
            res = (await c.get(f"/api/v1/waf/admin/nodes/{na['id']}/commands", headers=H)).json()["data"]
            assert res["pending"] == [] and {x["id"] for x in res["results"]} == {cid, fid}
            assert [x for x in res["results"] if x["id"] == fid][0]["result"]["upstream"] == "10.9.0.7:9000"
            lg = (await c.get(f"/api/v1/waf/gateway-logs?hours=1&kind=ha&q=it-{tag}-a", headers=H)).json()["data"]
            assert lg["total"] >= 1 and "ha_priority" in lg["items"][0]["message"]
            r = await c.post(f"/api/v1/waf/admin/nodes/{nb['id']}/drain", headers=H, json={"drain": True})
            assert r.status_code == 200 and r.json()["data"]["command"]["priority"] == 10
            d = (await c.get("/api/v1/waf/admin/nodes", headers=H)).json()["data"]
            assert [n for n in d["nodes"] if n["id"] == nb["id"]][0]["role"] == "draining"

            # ── scaling thresholds + evaluation + detection
            r = await c.patch(f"/api/v1/waf/admin/groups/{gid}/scaling", headers=H, json={"scaling": {"enabled": True, "cpu_pct": 80, "sustain_minutes": 1}})
            assert r.status_code == 200 and r.json()["data"]["scaling"]["cpu_pct"] == 80
            r = await c.patch(f"/api/v1/waf/admin/groups/{gid}/scaling", headers=H, json={"scaling": {"enabled": True, "cpu_pct": 0}})
            assert r.status_code == 400
            sc = [x for x in (await c.get("/api/v1/waf/admin/scaling", headers=H)).json()["data"] if x["group_id"] == gid][0]
            # the status reports above landed in this minute at CPU 90–92 % → average over nodes 91 ≥ 80 for the 1-minute window
            assert sc["breached"] is True and sc["reasons"][0].startswith("CPU 91") and sc["current"]["connections"] == 123
            hist = (await c.get(f"/api/v1/waf/admin/groups/{gid}/load?minutes=5", headers=H)).json()["data"]
            assert len(hist["series"]) == 6 and hist["series"][-1]["nodes"] == 3 and hist["evaluation"]["breached"]
            nl = (await c.get(f"/api/v1/waf/admin/nodes/{na['id']}/load?minutes=5", headers=H)).json()["data"]
            assert nl["series"][-1]["cpu_pct"] == 90.0

            # ── active-active DNS: add / remove a node with the (fake) GoDaddy provider
            r = await c.post("/api/v1/waf/dns/providers", headers=H, json={"name": f"it-{tag}-gd", "kind": "godaddy",
                                                                           "credentials": {"api_key": "KEY", "api_secret": "SECRET"}})
            pid = r.json()["data"]["id"]
            await c.post(f"/api/v1/waf/dns/providers/{pid}/test", headers=H)
            r = await c.post("/api/v1/waf/admin/enable-ha", headers=H, json={
                "name": f"it-{tag}-aa", "mode": "active_active", "dns_provider_id": pid, "nodes": [{"name": f"it-{tag}-aa1"}, {"name": f"it-{tag}-aa2"}]})
            assert r.status_code == 201, r.text
            aa = r.json()["data"]
            assert "WAF_HA_AUTH_PASS" not in aa["nodes"][0]["command"] and "Active-active" in aa["notes"][0]
            aa_gid, aa_nodes = aa["group"]["id"], [n["node"]["id"] for n in aa["nodes"]]
            r = await c.post("/api/v1/waf/hosts", headers=H, json={"name": f"app.{zone}", "content": "198.51.100.5", "proxied": True})
            assert r.status_code == 201, r.text
            r = await c.post(f"/api/v1/waf/admin/groups/{aa_gid}/dns/plan", headers=H, json={"action": "add", "node_id": aa_nodes[0]})
            assert r.status_code == 400 and "public IP" in r.json()["detail"]
            await c.patch(f"/api/v1/waf/gateways/{aa_nodes[0]}", headers=H, json={"public_ips": ["203.0.113.21"]})
            await c.patch(f"/api/v1/waf/gateways/{aa_nodes[1]}", headers=H, json={"public_ips": ["203.0.113.22"]})
            r = await c.post(f"/api/v1/waf/admin/groups/{aa_gid}/dns/plan", headers=H, json={"action": "add", "node_id": aa_nodes[0]})
            plan = r.json()["data"]
            assert sorted(plan["addresses"]) == ["203.0.113.21", "203.0.113.22"], r.text
            ch = [x for x in plan["changes"] if x["name"] == f"app.{zone}" and x["type"] == "A"][0]
            assert ch["before"] == ["198.51.100.5"] and sorted(ch["after"]) == ["203.0.113.21", "203.0.113.22"]
            r = await c.post(f"/api/v1/waf/admin/groups/{aa_gid}/dns/apply", headers=H, json={"action": "add", "node_id": aa_nodes[0], "plan_hash": "x" * 16})
            assert r.status_code == 409
            r = await c.post(f"/api/v1/waf/admin/groups/{aa_gid}/dns/apply", headers=H, json={"action": "add", "node_id": aa_nodes[0], "plan_hash": plan["plan_hash"]})
            assert r.status_code == 200, r.text
            assert sorted(v for v, _ in fake.rr[("A", "app")]) == ["203.0.113.21", "203.0.113.22"]        # provider changed
            r = await c.post(f"/api/v1/waf/admin/groups/{aa_gid}/dns/plan", headers=H, json={"action": "remove", "node_id": aa_nodes[0]})
            plan = r.json()["data"]
            assert plan["addresses"] == ["203.0.113.22"] and [x["after"] for x in plan["changes"] if x["type"] == "A"] == [["203.0.113.22"]]
            r = await c.post(f"/api/v1/waf/admin/groups/{aa_gid}/dns/apply", headers=H, json={"action": "remove", "node_id": aa_nodes[0], "plan_hash": plan["plan_hash"]})
            assert r.status_code == 200 and fake.rr[("A", "app")] == [("203.0.113.22", 600)]
            await c.post(f"/api/v1/waf/admin/nodes/{aa_nodes[0]}/drain", headers=H, json={"drain": True})   # draining nodes leave DNS
            r = await c.post(f"/api/v1/waf/admin/groups/{aa_gid}/dns/plan", headers=H, json={"action": "remove", "node_id": aa_nodes[1]})
            assert r.status_code == 400 and "no address" in r.json()["detail"]                 # never empty DNS
            r = await c.post(f"/api/v1/waf/admin/groups/{gid}/dns/plan", headers=H, json={"action": "add", "node_id": na["id"]})
            assert r.status_code == 400 and "active-active" in r.json()["detail"]
            changes = (await c.get("/api/v1/waf/dns/changes", headers=H)).json()["data"]
            assert sum(1 for x in changes if x["zone"] == zone) == 2                            # revertable under Proxy → DNS changes

        async with get_async_session() as db:               # detection
            raised = []

            async def fake_alert(db_, rule_id, rule, agent, entity, detail, **kw):
                raised.append((rule_id, agent, detail))
                return True
            rules = {r["rule_id"]: {**r, "enabled": True} for r in WAF_GATEWAY_RULES}
            await check_waf_gateways(db, rules, fake_alert)
            mine = [x for x in raised if x[0] == "WAF-SCALE-UP" and x[1] == f"waf-group:it-{tag}"]
            assert mine and "CPU 91" in mine[0][2] and "setup-waf" not in mine[0][2] and "Add a node" in mine[0][2]

    asyncio.run(go())
