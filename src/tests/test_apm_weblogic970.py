"""v9.7.0 - WebLogic requests in APM and the WebLogic dashboard.

  * rollups / samples with server = "weblogic" are ingested like any web log
  * GET /apm/weblogic: health, requests per server, slow / failed samples, access-log state, server-log errors
  * totals count the web tier only where a web server in front logs the same requests on the agent;
    an agent whose only source is WebLogic shows its WebLogic requests in the APM overview and Request flow
  * the other APM pages do not break on a "weblogic" web source

    cd src && WAF_IT_DB=1 python -m pytest tests/test_apm_weblogic970.py -q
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
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": f"{role}@wls970.test", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key,
                                                     algorithm=settings.jwt_algorithm)}


def _roll(ts, server, site, route, count, ms, e5=0, timed=True):
    hist = [0] * 11
    hist[5 if ms <= 500 else 8] = count if timed else 0
    return {"ts": ts, "server": server, "site": site, "method": "GET", "route": route, "count": count, "errors_5xx": e5,
            "errors_4xx": 0, "rt_n": count if timed else 0, "rt_sum": ms * count if timed else 0, "rt_max": ms * 2 if timed else None,
            "rt_p50": ms, "rt_p95": ms * 1.5, "bytes": 1000 * count, "hist": hist}


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_weblogic_requests_and_dashboard():
    import httpx
    tag = uuid.uuid4().hex[:6]
    only, both = f"wls970-only-{tag}", f"wls970-both-{tag}"
    now = datetime.now(timezone.utc)
    t1 = (now - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:00Z")
    acc = "C:\\Oracle\\domains\\forms\\servers\\{}\\logs\\access.log"

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete
        from apm.ingest import ingest_apm
        from models.apm_model import ApmWebRollups, ApmWebRequests, ApmSources, ApmRequestEvidence
        from models.appserver_events_model import AppServerEvents
        await create_db_and_tables()
        evs = [
            {"agent_name": only, "kind": "rollup", "rows": [_roll(t1, "weblogic", "wls_forms", "/forms/frmservlet", 40, 300, e5=2),
                                                         _roll(t1, "weblogic", "wls_reports", "/reports/rwservlet", 10, 4000),
                                                         _roll(t1, "weblogic", "adminserver", "/console/{n}", 5, 0, timed=False)]},
            {"agent_name": only, "kind": "samples", "rows": [
                {"ts": now.isoformat(), "server": "weblogic", "site": "wls_reports", "method": "GET", "path": "/reports/rwservlet",
                 "status": 200, "rt_ms": 8200.0, "client_ip": "10.0.0.9", "sample_reason": "slow", "weight": 1, "log_path": acc.format("WLS_REPORTS")},
                {"ts": now.isoformat(), "server": "weblogic", "site": "wls_forms", "method": "POST", "path": "/forms/lservlet",
                 "status": 500, "rt_ms": 120.0, "client_ip": "10.0.0.7", "sample_reason": "error", "weight": 1, "log_path": acc.format("WLS_FORMS")}]},
            {"agent_name": only, "kind": "status", "sources": [
                {"server": "weblogic", "log_path": acc.format("WLS_FORMS"), "site": "WLS_FORMS", "status": "ok", "format": "extended",
                 "lines": 40, "parsed": 40, "with_request_time": 40},
                {"server": "weblogic", "log_path": acc.format("AdminServer"), "site": "AdminServer", "status": "no_timing", "format": "common",
                 "hint": "This WebLogic server writes its access log without the request time", "lines": 5, "parsed": 5}]},
            # an agent with Oracle HTTP Server in front of WebLogic: the same 100 requests in both logs
            {"agent_name": both, "kind": "rollup", "rows": [_roll(t1, "apache", "forms.bank.in", "/forms/frmservlet", 100, 350),
                                                         _roll(t1, "weblogic", "wls_forms", "/forms/frmservlet", 100, 300)]},
        ]
        await ingest_apm("apm_web", evs)
        ms = int(time.time() * 1000)
        await ingest_apm("apm_evidence", [{"agent_name": only, "kind": "lines", "rows": [
            {"request_id": None, "component": "app", "source": "C:\\Oracle\\domains\\forms\\servers\\WLS_FORMS\\logs\\WLS_FORMS.log",
             "ts": now.isoformat(), "severity": "error", "extra": {"subsystem": "HTTP", "thread": "ExecuteThread: '3'"},
             "line": f"####<Nov 18, 2026 1:40:01,123 PM IST> <Error> <HTTP> <h> <WLS_FORMS> <t> <> <> <> <{ms}> <BEA-101017> <Root cause of ServletException.>"},
            {"request_id": None, "component": "app", "source": "/var/log/app/other.log", "ts": now.isoformat(), "severity": "error",
             "line": "2026-11-18 ERROR something that is not WebLogic"}]}])
        async with get_async_session() as db:
            db.add(AppServerEvents(agent_name=only, service_name="weblogic", server="weblogic", engine="appserver", action="inspect",
                                   timestamp=now, health_status="warning", server_state="RUNNING", app_version="12.2.1.4.0",
                                   target_name="AdminServer", heap_pct=71.5, thread_count=42, datasource_wait_total=3,
                                   deployments_ok=7, deployments_total=8,
                                   threads={"thread_count": 42, "idle": 30, "hogging": 2, "stuck": 1, "queue_length": 0},
                                   datasources={"datasources": [{"name": "formsDS", "state": "Running", "active": 12, "capacity": 20,
                                                                 "waiting": 3, "leaked": 1}]},
                                   deployments={"deployments": [{"name": "formsapp", "status": "OK", "state": "ACTIVE", "sessions_open": 14}]}))
            await db.commit()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        H = _tok()
        try:
            r = await c.get("/apm/weblogic", headers=H, params={"agent": only, "hours": 1})
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert only in d["agents"] and both in d["agents"] and d["agent"] == only
            h = d["health"][0]
            assert h["state"] == "RUNNING" and h["heap_pct"] == 71.5 and h["threads"]["stuck"] == 1 and h["threads"]["hogging"] == 2
            assert h["datasources"][0] == {**h["datasources"][0], "name": "formsDS", "active": 12, "waiting": 3, "leaked": 1}
            assert h["deployments"][0]["name"] == "formsapp" and h["deployments_total"] == 8
            assert d["health_series"] and d["health_series"][-1]["heap_pct"] == 71.5
            q = d["requests"]
            assert q["total"]["requests"] == 55 and q["total"]["errors_5xx"] == 2 and q["total"]["timed"] == 50
            by = {s["server"]: s for s in q["servers"]}
            assert set(by) == {"adminserver", "wls_forms", "wls_reports"}
            assert by["wls_forms"]["avg_ms"] == 300.0 and by["wls_reports"]["avg_ms"] == 4000.0 and by["adminserver"]["avg_ms"] is None
            assert by["wls_forms"]["error_pct"] == 5.0 and by["wls_reports"]["p95_ms"] > 2000
            assert q["routes"][0]["route"] == "/reports/rwservlet"                       # most time first
            assert {s["reason"] for s in q["samples"]} == {"slow", "error"} and q["samples"][0]["server"] in ("wls_reports", "wls_forms")
            assert {x["site"]: x["status"] for x in d["logs"]["access"]} == {"WLS_FORMS": "ok", "AdminServer": "no_timing"}
            assert len(d["logs"]["errors"]) == 1 and d["logs"]["errors"][0]["code"] == "BEA-101017"
            assert d["logs"]["errors"][0]["server"] == "WLS_FORMS" and d["logs"]["by_code"][0] == {"code": "BEA-101017", "subsystem": "HTTP", "count": 1}
            assert d["hint"] is None
            assert (await c.get("/apm/weblogic", params={"hours": 1})).status_code in (401, 403)

            # the agent with a web server in front: the dashboard shows the WebLogic side ...
            d2 = (await c.get("/apm/weblogic", headers=H, params={"agent": both, "hours": 1})).json()["data"]
            assert d2["requests"]["total"]["requests"] == 100 and d2["health"] == []
            # ... and the APM totals count each request once
            o = (await c.get("/apm/overview", headers=H, params={"agent": both, "hours": 1})).json()
            from apm import queries as Q
            async with get_async_session() as db:
                tb = await Q.web_totals(db, now - timedelta(hours=1), agent=both)
                to = await Q.web_totals(db, now - timedelta(hours=1), agent=only)
            assert tb["count"] == 100 and round(tb["rt_sum"] / tb["rt_n"]) == 350          # the web tier's time, once
            assert to["count"] == 55                                                       # WebLogic is this agent's only source
            # the other pages take a "weblogic" source without breaking
            for path, params in (("/apm/overview", {"agent": only, "hours": 1}), ("/apm/components", {"hours": 1}),
                                 ("/apm/requests", {"agent": only, "hours": 1}), ("/apm/service-map", {"hours": 1}),
                                 ("/apm/setup", {"agent": only}), ("/apm/sources", {"agent": only}), ("/apm/filters", {})):
                rr = await c.get(path, headers=H, params=params)
                assert rr.status_code == 200, (path, rr.status_code, rr.text[:300])
            reqs = (await c.get("/apm/requests", headers=H, params={"agent": only, "hours": 1})).text
            assert "/reports/rwservlet" in reqs                                            # shown in Request flow
            setup = (await c.get("/apm/setup", headers=H, params={"agent": only})).json()["data"]
            assert not [x for x in setup["components"] if x.get("kind") == "web" and "access.log" in str(x.get("title", "")) + str(x.get("id", ""))]

            # nothing for an unknown agent: the first one is shown; no WebLogic anywhere: a plain hint
            d3 = (await c.get("/apm/weblogic", headers=H, params={"agent": "nope", "hours": 1})).json()["data"]
            assert d3["agent"] in d3["agents"]
        finally:
            async with get_async_session() as db:
                for M in (ApmWebRollups, ApmWebRequests, ApmSources, ApmRequestEvidence, AppServerEvents):
                    await db.execute(delete(M).where(M.agent_name.in_((only, both))))
                await db.commit()
            await c.aclose()
    asyncio.run(go())


def test_hops_of_a_weblogic_request_v971():
    """The time of a request from WebLogic's own access log belongs to the app server; without time-taken the
    advice is to restart that server, not to change a web server's log format."""
    from apm import hops as H
    w = {"server": "weblogic", "site": "wls_forms", "agent_name": "a", "log_path": "x", "rt_ms": None}
    ctx = {"web_sources": {"x": {"name": "x", "detail": {"format": "common"}}}}
    p = H.path_for({"web": w, "gateway": None, "db": None}, ctx, False)
    assert p["web"]["state"] == "absent" and p["web"]["fix"] is None and "WebLogic server wls_forms" in p["web"]["reason"]
    assert p["app"]["state"] == "untimed" and "restart this server" in p["app"]["reason"] and "common format" in p["app"]["reason"]
    assert p["app"]["fix_label"] == "Restart the WebLogic server"
    p = H.path_for({"web": {**w, "rt_ms": 250.0}, "gateway": None, "db": None}, ctx, False)
    assert p["app"] == {**p["app"], "state": "measured", "by": "WebLogic access log: time-taken"} and p["web"]["state"] == "absent"
    # a web server's request is annotated as before
    p = H.path_for({"web": {"server": "nginx", "agent_name": "a", "log_path": "x", "rt_ms": 12.0}, "gateway": None, "db": None}, ctx, False)
    assert p["web"]["state"] == "measured" and p["web"]["by"] == "$request_time"


def test_logs_the_agent_no_longer_reports_are_left_out_v973():
    from datetime import datetime, timedelta, timezone
    from apm import weblogic as WL
    now = datetime.now(timezone.utc)
    new = {"name": "C:\\Oracle\\Middleware\\d\\servers\\WLS_FORMS\\logs\\access.log", "updated_at": now.isoformat()}
    old = {"name": "C:\\Oracle\\MIDDLE~1\\d\\servers\\WLS_FORMS\\logs\\access.log", "updated_at": (now - timedelta(hours=3)).isoformat()}
    assert WL.fresh_logs([old, new]) == [new]
    assert WL.fresh_logs([old]) == [old] and WL.fresh_logs([]) == []          # an agent that is offline: its last state is still shown
    assert WL.fresh_logs([{"name": "x", "updated_at": None}, new]) == [new]
