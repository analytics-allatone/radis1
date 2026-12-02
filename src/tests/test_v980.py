"""v9.8.0
  * WebLogic server control: GET /apm/weblogic/servers, POST /apm/weblogic/control (the one-time administrator
    reaches the agent and is in no answer and not in the audit log), failed actions get a diagnosis
  * apm/wls_errors: exact error + explanations for BEA- / ORA- / FRM- codes
  * request page: the statements of the collection interval that contains the request
  * /apm/requests from / to (a click on a chart) and order=slowest; WebLogic dashboard `slowest`
  * GET /cloudmon/network: bytes in / out per account, Internet part from flow logs

    cd src && WAF_IT_DB=1 python -m pytest tests/test_v980.py -q
"""
import asyncio
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DB = os.getenv("WAF_IT_DB") == "1"


def _tok(role="super_admin"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": f"{role}@v980.test", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key,
                                                     algorithm=settings.jwt_algorithm)}


# ── the error catalogue ──────────────────────────────────────────────────────
def test_explain_finds_the_cause_under_the_wrapper():
    from apm import wls_errors as WE
    text = ("####<Nov 19, 2026> <Critical> <WebLogicServer> <BEA-000386> <Server subsystem failed. Reason: "
            "weblogic.security.SecurityInitializationException: Authentication denied: Boot identity not valid>\n"
            "<Critical> <Security> <BEA-090402> <Authentication denied: Boot identity not valid; The user name or password ...>")
    d = WE.diagnose(text)
    assert d["exact"].startswith("weblogic.security.SecurityInitializationException")
    codes = [e["code"] for e in d["explanations"]]
    assert codes[0] == "BEA-090402" and codes[-1] == "BEA-000386"            # the cause before the wrapper
    assert any("boot.properties" in step for step in d["explanations"][0]["fix"])


def test_explain_oracle_forms_and_plain_java():
    from apm import wls_errors as WE
    one = lambda t: [e["code"] for e in WE.explain(t)]                       # noqa: E731
    assert one("java.sql.SQLException: ORA-28000: the account is locked") == ["ORA-28000"]
    assert one("<BEA-001129> <Received exception while creating connection for pool \"formsDS\": ORA-01017: invalid username/password>") == ["ORA-01017", "BEA-001129"]
    assert one("FRM-93652: The runtime process has terminated abnormally.") == ["FRM-93652"]
    assert one("java.lang.OutOfMemoryError: Java heap space") == ["OutOfMemoryError"]
    assert one("java.net.BindException: Address already in use: JVM_Bind") == ["BEA-002606"]
    assert one("<BEA-000337> <[STUCK] ExecuteThread: '12' has been busy for \"612\" seconds") == ["BEA-000337"]
    assert one("everything is fine") == [] and WE.explain(None) == []
    assert WE.root_cause("a\nCaused by: x.Y: one\n at z\nCaused by: java.net.ConnectException: Connection refused") == \
        "java.net.ConnectException: Connection refused"
    for _p, code, area, title, cause, fix in WE._RULES:
        assert title and cause and fix and all(isinstance(s, str) and s for s in fix), code


def test_job_view_adds_a_diagnosis_only_to_a_failed_job():
    from apm import wls_control as WC
    ok = WC.job_view({"id": "1", "server": "WLS_FORMS", "action": "restart", "state": "done"})
    assert "diagnosis" not in ok
    bad = WC.job_view({"id": "2", "server": "WLS_REPORTS", "action": "start", "state": "failed",
                       "error": "WLS_REPORTS did not reach RUNNING (it is FAILED_NOT_RESTARTABLE)",
                       "task_error": "java.io.IOException: Server failed to start up. See server output log for more details.",
                       "lines": [{"file": "/d/servers/WLS_REPORTS/logs/WLS_REPORTS.out",
                                  "line": "<Emergency> <Security> <BEA-090402> <Authentication denied: Boot identity not valid>"}]})
    d = bad["diagnosis"]
    assert d["explanations"][0]["code"] == "BEA-090402" and d["read_files"] == ["/d/servers/WLS_REPORTS/logs/WLS_REPORTS.out"]
    assert "note" not in d
    none = WC.job_view({"id": "3", "server": "X", "action": "start", "state": "failed", "error": "X did not reach RUNNING", "lines": []})
    assert "found no error line" in none["diagnosis"]["note"] and none["diagnosis"]["explanations"] == []


def test_old_agent_and_status_can():
    from apm import wls_control as WC
    assert WC._old({"success": False, "error": "unknown command wls_control"})["old_agent"]

    async def ask(agent, command, args, timeout=40.0):
        assert command == "wls_control" and args["action"] == "status"
        return {"success": True, "domain": "allatone", "admin_server": "AdminServer", "servers": [
            {"name": "AdminServer", "state": "RUNNING", "admin": True}, {"name": "WLS_FORMS", "state": "RUNNING", "admin": False},
            {"name": "WLS_REPORTS", "state": "SHUTDOWN", "admin": False}, {"name": "WLS_X", "state": "STARTING", "admin": False}],
            "jobs": [{"id": "a", "server": "WLS_X", "action": "start", "state": "running", "steps": []}]}
    orig, WC._ask = WC._ask, ask
    try:
        r = asyncio.run(WC.status("ag", None))
    finally:
        WC._ask = orig
    can = {s["name"]: s["can"] for s in r["servers"]}
    assert can == {"AdminServer": [], "WLS_FORMS": ["stop", "restart", "force_stop"], "WLS_REPORTS": ["start"], "WLS_X": []}
    assert [s["job"] for s in r["servers"]] == [None, None, None, "a"]


# ── through the API ──────────────────────────────────────────────────────────
@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_weblogic_control_api(monkeypatch):
    import httpx
    from apm import wls_control as WC
    agent = f"it980-{uuid.uuid4().hex[:6]}"
    seen = []

    async def ask(a, command, args, timeout=40.0):
        seen.append(dict(args))
        if args["action"] == "status":
            return {"success": True, "domain": "allatone", "admin_server": "AdminServer",
                    "servers": [{"name": "WLS_FORMS", "state": "RUNNING", "admin": False}], "jobs": []}
        if args["server"] == "AdminServer":
            return {"success": False, "refused": "admin_server", "error": "AdminServer is the Administration Server", "hint": "h"}
        return {"success": True, "job": {"id": "j1", "server": args["server"], "action": args["action"], "state": "running",
                                         "steps": [], "by": args.get("by")}}
    monkeypatch.setattr(WC, "_ask", ask)
    secret = "One-Time-" + uuid.uuid4().hex

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import select
        from models.audit_log_model import AuditLogs as AuditLog
        await create_db_and_tables()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        H = _tok()
        try:
            r = await c.get("/apm/weblogic/servers", headers=H, params={"agent": agent})
            assert r.status_code == 200 and r.json()["data"]["servers"][0]["can"] == ["stop", "restart", "force_stop"]
            body = {"agent_name": agent, "server": "WLS_FORMS", "action": "restart", "admin_user": "weblogic", "admin_password": secret,
                    "acknowledged": True}                                   # v9.11.0: a restart needs the acknowledgement
            r = await c.post("/apm/weblogic/control", headers=H, json=body)
            assert r.status_code == 200, r.text
            assert r.json()["data"]["job"]["id"] == "j1" and secret not in r.text
            assert seen[-1]["admin_user"] == "weblogic" and seen[-1]["admin_password"] == secret and seen[-1]["by"] == "super_admin@v980.test"
            r = await c.post("/apm/weblogic/control", headers=H, json={"agent_name": agent, "server": "AdminServer", "action": "stop", "acknowledged": True})
            assert r.status_code == 200 and r.json()["data"]["refused"] == "admin_server"
            assert (await c.post("/apm/weblogic/control", headers=H, json={**body, "action": "reboot"})).status_code == 422
            assert (await c.post("/apm/weblogic/control", headers=_tok("analyst"), json=body)).status_code == 403
            assert (await c.post("/apm/weblogic/control", json=body)).status_code in (401, 403)
            r = await c.post("/apm/weblogic/explain", headers=H, json={"text": "ORA-12541: TNS:no listener"})
            assert r.json()["data"]["explanations"][0]["code"] == "ORA-12541"
            async with get_async_session() as db:
                rows = (await db.execute(select(AuditLog).where(AuditLog.target_id == agent))).scalars().all()
            assert {x.action for x in rows} == {"apm.weblogic.restart", "apm.weblogic.stop"}
            assert all(secret not in str(x.detail) for x in rows) and {x.outcome for x in rows} == {"success", "failure"}
        finally:
            await c.aclose()
    asyncio.run(go())


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_request_statements_time_range_and_slowest():
    import httpx
    agent = f"it980r-{uuid.uuid4().hex[:6]}"
    now = datetime.now(timezone.utc).replace(microsecond=0)
    t_req = now - timedelta(minutes=30)                    # the request ended here and took 2 s

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from models.apm_model import ApmWebRequests as W, ApmDbStatements as S
        await create_db_and_tables()
        async with get_async_session() as db:
            db.add(W(timestamp=t_req, agent_name=agent, server="weblogic", site="wls_forms", request_id=f"rq-{agent}", client_ip="10.1.1.5",
                     method="POST", path="/forms/lservlet", status=200, rt_ms=2000.0, sample_reason="slow", weight=1.0))
            for i, ms in enumerate((90000.0, 40.0, 700.0, 5.0)):                       # other requests, for the slowest list
                db.add(W(timestamp=now - timedelta(minutes=5 + i), agent_name=agent, server="weblogic", site="wls_reports",
                         client_ip="10.1.1.9", method="GET", path=f"/reports/rwservlet/{i}", status=200, rt_ms=ms, sample_reason="slow", weight=1.0))

            def stmt(ts, digest, text, total, interval=60.0):
                return S(timestamp=ts, agent_name=agent, engine="oracle", service_name="ALLATONE", interval_s=interval, digest=digest,
                         statement=text, calls=3, total_ms=total, mean_ms=total / 3)
            db.add(stmt(t_req - timedelta(seconds=70), "old1", "SELECT old FROM before_the_request", 999.0))      # interval ended before the request began
            db.add(stmt(t_req + timedelta(seconds=20), "in1", "SELECT * FROM orders WHERE id = :1", 120.0))       # the interval that contains it
            db.add(stmt(t_req + timedelta(seconds=20), "in2", "UPDATE stock SET qty = :1 WHERE item = :2", 480.0))
            db.add(stmt(t_req + timedelta(seconds=80), "next1", "SELECT next FROM after_the_request", 5000.0))    # the following interval
            await db.commit()
        from apm.ingest import ingest_apm
        await ingest_apm("apm_web", [{"agent_name": agent, "kind": "rollup", "rows": [
            {"ts": (now - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:00Z"), "server": "weblogic", "site": "wls_reports", "method": "GET",
             "route": "/reports/rwservlet/{n}", "count": 4, "errors_5xx": 0, "errors_4xx": 0, "rt_n": 4, "rt_sum": 90745.0, "rt_max": 90000.0,
             "rt_p50": 40.0, "rt_p95": 90000.0, "bytes": 100, "hist": [0] * 10 + [4]}]}])
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        H = _tok()
        try:
            d = (await c.get("/apm/request", headers=H, params={"key": f"rid:rq-{agent}"})).json()["data"]["db"]
            assert d["statements_match"] == "covering", d
            assert [s["digest"] for s in d["statements"]] == ["in2", "in1"]            # that interval only, most time first
            assert "contains this request" in d["statements_note"] and d["statements"][0]["collected_at"]

            # a request whose own interval was never stored gets the nearest collection, and is told so
            async with get_async_session() as db:
                from models.apm_model import ApmWebRequests as W2
                db.add(W2(timestamp=t_req + timedelta(minutes=8), agent_name=agent, server="weblogic", site="wls_forms",
                          request_id=f"rq2-{agent}", client_ip="10.1.1.5", method="GET", path="/forms/x", status=200, rt_ms=10.0,
                          sample_reason="sampled", weight=1.0))
                await db.commit()
            d2 = (await c.get("/apm/request", headers=H, params={"key": f"rid:rq2-{agent}"})).json()["data"]["db"]
            assert d2["statements_match"] == "nearest" and d2["statements"][0]["digest"] == "next1" and "nearest collection" in d2["statements_note"]

            # a click on a chart: only the requests of that time range
            p = {"agent": agent, "hours": 24, "from": (t_req - timedelta(minutes=1)).isoformat(), "to": (t_req + timedelta(minutes=1)).isoformat()}
            rr = await c.get("/apm/requests", headers=H, params=p)
            assert rr.status_code == 200, rr.text
            r = rr.json()["data"]
            assert [x["path"] for x in r["requests"]] == ["/forms/lservlet"] and r["mode"] == "completed" and r["from"]
            assert [x["ip"] for x in r["clients"]] == ["10.1.1.5"] and r["clients"][0]["requests"] == 1
            assert (await c.get("/apm/requests", headers=H, params={**p, "from": "yesterday"})).status_code == 400
            assert (await c.get("/apm/requests", headers=H, params={**p, "to": p["from"]})).status_code == 400

            # top 10 slowest
            r = (await c.get("/apm/requests", headers=H, params={"agent": agent, "hours": 24, "mode": "completed", "order": "slowest", "limit": 10})).json()["data"]
            ms = [x["web"]["rt_ms"] for x in r["requests"]]
            assert ms == sorted(ms, reverse=True) and ms[0] == 90000.0 and len(ms) == 6
            w = (await c.get("/apm/weblogic", headers=H, params={"agent": agent, "hours": 24})).json()["data"]["requests"]
            assert [x["ms"] for x in w["slowest"]][:3] == [90000.0, 2000.0, 700.0] and w["slowest"][1]["key"] == f"rid:rq-{agent}"
            assert w["slowest"][0]["key"].startswith("web:") and all(x["key"] for x in w["samples"])
        finally:
            await c.aclose()
    asyncio.run(go())


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_cloud_network_per_account():
    import httpx
    tag = uuid.uuid4().hex[:6]
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from models.cloudmon_model import CloudMonAccounts, CloudFlows
        from models.cloud_metrics_model import CloudMetrics
        await create_db_and_tables()
        async with get_async_session() as db:
            oci = CloudMonAccounts(provider="oci", name=f"tenancy-{tag}")
            lin = CloudMonAccounts(provider="linode", name=f"linode-{tag}")
            idle = CloudMonAccounts(provider="aws", name=f"aws-idle-{tag}")
            db.add_all([oci, lin, idle])
            await db.commit()
            for a in (oci, lin, idle):
                await db.refresh(a)

            def m(a, rid, metric, v, mins):
                return CloudMetrics(ts=now - timedelta(minutes=mins), provider=a.provider, account_id=a.id, resource_type="instance",
                                    resource_id=rid, resource_name=rid.upper(), metric=metric, value=float(v), unit="bytes")
            GB = 1024 ** 3
            db.add_all([m(oci, "web1", "net_in_bytes", 2 * GB, 30), m(oci, "web1", "net_in_bytes", 6 * GB, 180), m(oci, "web1", "net_out_bytes", 1 * GB, 30),
                        m(oci, "db1", "net_in_bytes", 1 * GB, 30), m(oci, "db1", "net_out_bytes", 3 * GB, 30),
                        m(lin, "node1", "net_in_bytes", 4 * GB, 30), m(lin, "node1", "net_out_bytes", 5 * GB, 30),
                        CloudMetrics(ts=now - timedelta(minutes=30), provider="oci", account_id=oci.id, resource_type="lb", resource_id="lb1",
                                     metric="lb_bytes", value=float(7 * GB), unit="bytes"),
                        m(oci, "web1", "net_in_bytes", 50 * GB, 60 * 40)])                                  # 40 h ago: outside 24h, inside 7d

            def f(cls, nbytes, action="ACCEPT"):
                return CloudFlows(ts=now - timedelta(minutes=20), provider="oci", account_id=oci.id, src_ip="1.2.3.4", dst_ip="10.0.0.5",
                                  dst_port=443, protocol="6", bytes=nbytes, action=action, flow_class=cls, source="vcn_flow")
            db.add_all([f("north_south", 2 * GB), f("egress", GB // 2), f("internal", 9 * GB), f("rejected", 3 * GB, "REJECT")])
            await db.commit()
            ids = oci.id, lin.id, idle.id
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        H = _tok()
        GB = 1024 ** 3
        try:
            d = (await c.get("/cloudmon/network", headers=H, params={"range": "24h"})).json()["data"]
            by = {r["account_id"]: r for r in d["accounts"]}
            o, l, i = by[ids[0]], by[ids[1]], by[ids[2]]
            assert o["in_bytes"] == 9 * GB and o["out_bytes"] == 4 * GB and o["instances"] == 2 and o["lb_bytes"] == 7 * GB
            assert o["external"] == {**o["external"], "in_bytes": 2 * GB, "out_bytes": GB // 2, "source": "flow_logs"}
            assert [t["resource_id"] for t in o["top"]] == ["web1", "db1"] and o["top"][0]["in_bytes"] == 8 * GB
            assert o["peak_in_bps"] == round(6 * GB * 8 / 3600, 1) and o["peak_in_at"]
            assert l["external"]["source"] == "public_interface" and l["external"]["out_bytes"] == 5 * GB
            assert i["has_data"] is False and i["external"]["source"] == "none" and i["in_bytes"] == 0
            s = d["series"]["by_account"][str(ids[0])]
            assert sum(s["in"]) == 9 * GB and sum(s["out"]) == 4 * GB and str(ids[2]) not in d["series"]["by_account"]
            assert len(d["series"]["buckets"]) == len(d["series"]["in"]) and d["step_seconds"] == 3600
            one = (await c.get("/cloudmon/network", headers=H, params={"range": "7d", "account": ids[0]})).json()["data"]
            assert len(one["accounts"]) == 1 and one["accounts"][0]["in_bytes"] == 59 * GB and one["totals"]["in_bytes"] == 59 * GB
            assert (await c.get("/cloudmon/network", headers=H, params={"range": "1y"})).status_code == 400
            assert (await c.get("/cloudmon/network")).status_code in (401, 403)
        finally:
            await c.aclose()
    asyncio.run(go())
