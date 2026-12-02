"""v9.12.0
  * apm/wls_threads: threads grouped by the request they work on, the dump of some threads, what can end them
  * POST /apm/weblogic/thread-dump with `threads`, POST /apm/weblogic/thread-logs, GET /apm/weblogic/databases
  * GET /apm/weblogic/servers says why no Oracle HTTP Server is listed
  * the enterprise WebLogic report: status, score, availability, capacity, trend, operations, recommendations

    cd src && WAF_IT_DB=1 python -m pytest tests/test_v9120.py -q
"""
import asyncio
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_v9110 import DB, DUMP, _tok          # noqa: E402

T12 = "[STUCK] ExecuteThread: '12' for queue: 'weblogic.kernel.Default (self-tuning)'"
T14 = "[STUCK] ExecuteThread: '14' for queue: 'weblogic.kernel.Default (self-tuning)'"
POOL = [{"name": T12, "stuck": True, "hogger": True, "request": "Http Request Information: ServletRequestImpl@1b[\nPOST /orders/open/4411?x=1 HTTP/1.1",
         "started_ms": 1_000_000.0, "user": "kiran", "work_manager": "default", "application": "orders"},
        {"name": T14.replace("[STUCK]", "[ACTIVE]"), "stuck": True, "request": "ServletRequestImpl@2c[POST /orders/open/9 HTTP/1.1]", "started_ms": 1_300_000.0}]
LOGREC = ("####<Nov 19, 2026> <Error> <WebLogicServer> <BEA-000337> <[STUCK] ExecuteThread: '12' for queue: 'weblogic.kernel.Default (self-tuning)' "
          "has been busy for \"612\" seconds working on the request \"Http Request Information: weblogic.servlet.internal.ServletRequestImpl@1b[GET /forms/frmservlet?ifcmd=x]\n"
          "\", which is more than the configured time")


def test_threads_are_grouped_by_the_request_they_work_on():
    from apm import wls_threads as WT
    g = WT.request_groups(DUMP, POOL, None, now_ms=1_700_000.0)
    top = g[0]
    assert top["label"] == "POST /orders/open/*" and top["by"] == "request" and top["count"] == 2 and top["stuck"] == 2
    assert top["longest_s"] == 700 and top["threads"][0]["running_s"] == 700 and top["threads"][0]["user"] == "kiran"
    assert top["threads"][0]["frames"] and top["app_frame"] and set(top["waits_mix"]) <= {"database", "lock", "network", "running", "other"}
    assert all("STANDBY" not in t["name"] for x in g for t in x["threads"])                  # idle threads are in no group
    # without the pool: WebLogic's own stuck-thread record names the request and the time
    g2 = WT.request_groups(DUMP, None, WT.requests_from_log([LOGREC]))
    r = next(x for x in g2 if x["by"] == "request")
    assert r["label"] == "GET /forms/frmservlet" and r["longest_s"] == 612 and r["count"] == 1
    assert any(x["by"] == "code" for x in g2)                                                # the other stuck thread: by its line of code
    assert WT.request_groups("no dump", None, None) == []


def test_the_dump_of_some_threads_and_what_can_end_them():
    from apm import wls_threads as WT
    part = WT.dump_of(DUMP, [T12.replace("[STUCK]", "[ACTIVE]")])                            # the prefix changes between dumps
    assert part.startswith('"[STUCK] ExecuteThread: \'12\'') and "OrderDao.java:88" in part and "ExecuteThread: '14'" not in part
    assert len(WT.parse(part)) == 1 and WT.dump_of(DUMP, ["nobody"]) == ""
    assert WT.core(T12) == "ExecuteThread: '12' for queue: 'weblogic.kernel.Default (self-tuning)'"
    assert WT.request_label("x[GET /a/123/b;jsessionid=1?q=2 HTTP/1.1]") == "GET /a/*/b" and WT.request_label(None) is None
    e = WT.end_options("database")
    assert e["can"] == "db_session" and "no supported way to end one thread" in e["note"]
    assert WT.end_options("lock")["can"] == "restart" and WT.end_options("running")["can"] == "restart"


def test_score_and_recommendations():
    from apm import wls_report as WR
    assert WR.score_of(False, 100.0, 0, 60.0, 0.1, False, False, 0) == (100, "Healthy", [])
    sc, st, why = WR.score_of(True, 97.0, 3, 96.0, 4.0, True, False, 2)
    assert sc == 0 and st == "Critical" and len(why) == 7
    sc, st, _ = WR.score_of(False, 99.95, 2, 80.0, 0.0, False, False, 1)
    assert sc == 80 and st == "Needs attention"
    r = WR.recommend(False, 99.95, 2, 96.0, 80.0, 0.0, 4200.0, 4, 1, [{"code": "BEA-001129", "count": 9, "meaning": "m", "fix": "f"}], 100)
    titles = " | ".join(x["title"] for x in r)
    assert "stuck threads" in titles and "more heap" in titles and "connection pool" in titles and "slow requests" in titles and "restarts" in titles
    assert WR.recommend(False, 100.0, 0, 50.0, 40.0, 0.0, 200.0, 0, 0, [], 100)[0]["title"] == "Keep it this way"
    assert WR.recommend(False, None, 0, None, None, None, None, 0, 0, [], 0)[0]["title"].startswith("No health reading")
    assert WR.period_label(168).startswith("Weekly")


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_thread_api_logs_databases_ohs_note_and_report(monkeypatch):
    import httpx
    from apm import wls_control as WC
    tag = uuid.uuid4().hex[:6]
    agent = f"wl9120-{tag}"
    now = datetime.now(timezone.utc)
    asked, mode = [], {"status": "old"}

    async def ask(a, command, args, timeout=40.0):
        asked.append(dict(args))
        if args["action"] == "status":
            base = {"success": True, "domain": "allatone", "servers": [{"name": "WLS_FORMS", "state": "RUNNING", "admin": False}], "jobs": []}
            if mode["status"] == "old":
                return base                                                                  # an agent before 9.11.0: no components key
            if mode["status"] == "none":
                return {**base, "components": [], "components_note": "WebLogic lists no system component in this domain. standalone"}
            return {**base, "components": [{"name": "ohs1", "type": "OHS", "state": "UNKNOWN", "kind": "component", "source": "local"}],
                    "components_note": "read from the domain's config.xml"}
        if args["action"] == "thread_dump":
            return {"success": True, "server": args["server"], "taken_at": time.time(), "dump": DUMP, "truncated": False,
                    "pool_threads": POOL, "stuck_log": [LOGREC]}
        if args["action"] == "thread_logs":
            if mode.get("logs") == "old":
                return {"success": False, "error": "unknown action thread_logs"}
            return {"success": True, "server": args["server"], "files": ["D:/dom/servers/WLS_FORMS/logs/WLS_FORMS.log"], "found": 1, "truncated": False,
                    "threads": ["ExecuteThread: '12'"], "records": [{"file": "x", "text": LOGREC}], "note": None}
        return {"success": True}
    monkeypatch.setattr(WC, "_ask", ask)

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import select
        from models.appserver_events_model import AppServerEvents as A
        from models.apm_model import ApmDbLive as L, ApmWebRollups as R
        from models.audit_log_model import AuditLogs
        await create_db_and_tables()
        async with get_async_session() as db:
            for i in range(20):                                                              # 20 readings, 2 of them down, one restart
                down = i in (7, 8)
                db.add(A(agent_name=agent, service_name="aryanweblogic", server="weblogic", engine="appserver", action="inspect",
                         timestamp=now - timedelta(minutes=5 * (20 - i)), server_state="SHUTDOWN" if down else "RUNNING",
                         inspect_error="connection refused" if down else None, health_status="ok", heap_pct=70.0 + i, thread_count=60,
                         uptime_ms=(i * 300000) if i < 9 else ((i - 9) * 300000), datasource_wait_total=3 if i == 12 else 0,
                         threads={"thread_count": 60, "stuck": 2 if i == 15 else 0}))
            db.add(L(timestamp=now, agent_name="db-host", engine="oracle", service_name=f"ALLATONE{tag}", session_id="131,4471"))
            db.add(AuditLogs(action="apm.weblogic.restart", actor_email="kiran@example.com", target_type="agent", target_id=agent,
                             outcome="success", detail={"server": "WLS_FORMS"}))
            await db.commit()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        H = _tok()
        try:
            # ---- why no Oracle HTTP Server is listed
            s = (await c.get("/apm/weblogic/servers", headers=H, params={"agent": agent})).json()["data"]
            assert s["components"] == [] and s["components_old_agent"] and "older than 9.11.0" in s["components_note"]
            mode["status"] = "none"
            s = (await c.get("/apm/weblogic/servers", headers=H, params={"agent": agent})).json()["data"]
            assert s["components"] == [] and "standalone" in s["components_note"] and not s.get("components_old_agent")
            mode["status"] = "local"
            s = (await c.get("/apm/weblogic/servers", headers=H, params={"agent": agent})).json()["data"]
            assert s["components"][0]["can"] == ["start", "stop"] and "config.xml" in s["components_note"]   # state not known: both offered

            # ---- groups, a dump of one group, the logs
            td = (await c.post("/apm/weblogic/thread-dump", headers=H, json={"agent_name": agent, "server": "WLS_FORMS"})).json()["data"]
            g = td["groups"][0]
            assert td["requests_known"] and g["label"] == "POST /orders/open/*" and g["stuck"] == 2 and g["end"]["can"] in ("db_session", "restart")
            assert td["scope"] is None and "pool_threads" not in td and "stuck_log" not in td
            one = (await c.post("/apm/weblogic/thread-dump", headers=H, json={"agent_name": agent, "server": "WLS_FORMS", "raw": True,
                                                                              "threads": [T12]})).json()["data"]
            assert one["scope"] == {"asked": 1, "found": 1, "of": 6} and one["analysis"]["threads"] == 1 and "ExecuteThread: '14'" not in one["dump"]
            assert one["dump"].startswith('"[STUCK] ExecuteThread: \'12\'') and len(one["groups"]) == 1
            gone = (await c.post("/apm/weblogic/thread-dump", headers=H, json={"agent_name": agent, "server": "WLS_FORMS", "threads": ["x"]})).json()["data"]
            assert gone["scope"]["found"] == 0 and "finished" in gone["note"]
            lg = await c.post("/apm/weblogic/thread-logs", headers=H, json={"agent_name": agent, "server": "WLS_FORMS", "threads": [T12]})
            ld = lg.json()["data"]
            assert lg.status_code == 200 and ld["count"] == 1 and "BEA-000337" in ld["text"] and ld["text"].startswith("WebLogic server log - WLS_FORMS")
            assert asked[-1]["action"] == "thread_logs" and asked[-1]["threads"] == [T12]
            mode["logs"] = "old"
            old = (await c.post("/apm/weblogic/thread-logs", headers=H, json={"agent_name": agent, "server": "WLS_FORMS"})).json()["data"]
            assert not old["success"] and "older than 9.12.0" in old["hint"]
            assert (await c.post("/apm/weblogic/thread-logs", headers=_tok("analyst"), json={"agent_name": agent, "server": "WLS_FORMS"})).status_code == 403
            dbs = (await c.get("/apm/weblogic/databases", headers=H)).json()["data"]["databases"]
            assert {"agent_name": "db-host", "service_name": f"ALLATONE{tag}", "engine": "oracle"} in dbs
            async with get_async_session() as db:
                au = (await db.execute(select(AuditLogs).where(AuditLogs.target_id == agent, AuditLogs.action == "apm.weblogic.thread_logs"))).scalars().all()
            assert au and all("BEA-000337" not in str(x.detail) for x in au)

            # ---- the report
            rep = (await c.get("/apm/weblogic/report", headers=H, params={"agent": agent, "hours": 24})).json()["data"]
            a = rep["agents"][0]
            av = a["availability"]
            assert av["pct"] == 90.0 and av["met"] is False and av["services"][0]["outages"] == 1 and av["restarts"] == 1 and av["readings"] == 20
            assert a["capacity"]["heap_max"] == 89.0 and a["capacity"]["ds_waiting_max"] == 3 and a["stuck_max"] == 2
            assert a["status"] in ("Needs attention", "Critical") and a["score"] < 85 and any("availability" in w["text"] for w in a["score_why"])
            assert any("stuck threads" in x["title"] for x in a["recommendations"]) and any("restarts" in x["title"] for x in a["recommendations"])
            assert any(o["action"] == "restart" and o["by"] == "kiran@example.com" and o["server"] == "WLS_FORMS" for o in a["operations"])
            assert rep["summary"]["status"] == a["status"] and rep["summary"]["availability_pct"] == 90.0 and rep["period"].startswith("Daily")
            pdf = await c.get("/apm/weblogic/report", headers=H, params={"agent": agent, "hours": 168, "format": "pdf"})
            assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF" and "guardlynx-weblogic-" in pdf.headers["content-disposition"]
            assert len(pdf.content) > 4000
            none = (await c.get("/apm/weblogic/report", headers=H, params={"agent": "nobody", "hours": 24})).json()["data"]
            assert none["agents"] == [] and none["summary"]["status"] == "No data"
        finally:
            await c.aclose()
    asyncio.run(go())
