"""v9.11.0
  * apm/wls_threads: a thread dump read into stuck threads, what each waits for, the application line, locks, hot spots
  * WebLogic control: Oracle HTTP Server (kind=component), the acknowledgement, POST /apm/weblogic/thread-dump
  * detections/wls_checks: the WebLogic alert rules
  * the WebLogic report and its place in the report scheduler
  * GET /apm/sql (one statement in full), trace.modules, a line logged as 0 ms
  * the Linode NodeBalancer of a group in /waf-cloud/overview

    cd src && WAF_IT_DB=1 python -m pytest tests/test_v9110.py -q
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

DUMP = '''2026-11-19 16:40:01
Full thread dump Java HotSpot(TM) 64-Bit Server VM (25.391-b13 mixed mode):

"[STUCK] ExecuteThread: '12' for queue: 'weblogic.kernel.Default (self-tuning)'" #45 daemon prio=1 os_prio=0 tid=0x1 nid=0x2 runnable [0x1]
   java.lang.Thread.State: RUNNABLE
	at java.net.SocketInputStream.socketRead0(Native Method)
	at java.net.SocketInputStream.read(SocketInputStream.java:171)
	at oracle.net.ns.Packet.receive(Packet.java:311)
	at oracle.jdbc.driver.T4CPreparedStatement.executeQuery(T4CPreparedStatement.java:1009)
	at weblogic.jdbc.wrapper.PreparedStatement.executeQuery(PreparedStatement.java:144)
	at com.aryan.orders.OrderDao.findOpen(OrderDao.java:88)
	at com.aryan.web.OrderServlet.doGet(OrderServlet.java:41)
	at weblogic.servlet.internal.ServletStubImpl.execute(ServletStubImpl.java:286)
	- locked <0x00000000e0a1b2c8> (a com.aryan.orders.OrderCache)

"[STUCK] ExecuteThread: '14' for queue: 'weblogic.kernel.Default (self-tuning)'" #47 daemon prio=1 tid=0x3 nid=0x4 waiting for monitor entry [0x2]
   java.lang.Thread.State: BLOCKED (on object monitor)
	at com.aryan.orders.OrderCache.get(OrderCache.java:52)
	- waiting to lock <0x00000000e0a1b2c8> (a com.aryan.orders.OrderCache)
	at com.aryan.web.OrderServlet.doGet(OrderServlet.java:39)
	at weblogic.servlet.internal.ServletStubImpl.execute(ServletStubImpl.java:286)

"[ACTIVE] ExecuteThread: '3' for queue: 'weblogic.kernel.Default (self-tuning)'" #30 daemon prio=5 tid=0x5 nid=0x6 waiting for monitor entry [0x3]
   java.lang.Thread.State: BLOCKED (on object monitor)
	at com.aryan.orders.OrderCache.get(OrderCache.java:52)
	- waiting to lock <0x00000000e0a1b2c8> (a com.aryan.orders.OrderCache)
	at com.aryan.web.OrderServlet.doGet(OrderServlet.java:39)

"[ACTIVE] ExecuteThread: '4' for queue: 'weblogic.kernel.Default (self-tuning)'" #31 daemon prio=5 tid=0x7 nid=0x8 waiting for monitor entry [0x4]
   java.lang.Thread.State: BLOCKED (on object monitor)
	at com.aryan.orders.OrderCache.get(OrderCache.java:52)
	- waiting to lock <0x00000000e0a1b2c8> (a com.aryan.orders.OrderCache)
	at com.aryan.web.OrderServlet.doGet(OrderServlet.java:39)

"[STANDBY] ExecuteThread: '9' for queue: 'weblogic.kernel.Default (self-tuning)'" #40 daemon prio=5 tid=0x9 nid=0xa in Object.wait() [0x5]
   java.lang.Thread.State: WAITING (on object monitor)
	at java.lang.Object.wait(Native Method)
	at weblogic.work.ExecuteThread.waitForRequest(ExecuteThread.java:207)
	at weblogic.work.ExecuteThread.run(ExecuteThread.java:254)

"Timer-2" #20 daemon prio=5 tid=0xb nid=0xc in Object.wait() [0x6]
   java.lang.Thread.State: TIMED_WAITING (on object monitor)
	at java.lang.Object.wait(Native Method)
	at java.util.TimerThread.mainLoop(Timer.java:552)
'''


def _tok(role="super_admin"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": f"{role}@v9110.test", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key,
                                                     algorithm=settings.jwt_algorithm)}


# ── the thread dump ──────────────────────────────────────────────────────────
def test_a_dump_shows_where_each_stuck_thread_waits():
    from apm import wls_threads as T
    a = T.analyse(DUMP)
    assert a["threads"] == 6 and a["parsed"] and a["by_pool"] == {"STUCK": 2, "ACTIVE": 2, "STANDBY": 1, "other": 1}
    s12, s14 = a["stuck"]
    assert s12["waits_on"] == "database" and s12["what"].startswith("oracle.net.ns.Packet.receive")
    assert s12["app_frame"] == "com.aryan.orders.OrderDao.findOpen(OrderDao.java:88)" and s12["locks_held"] == ["0x00000000e0a1b2c8"]
    assert s14["waits_on"] == "lock" and s14["lock_wanted"] == "0x00000000e0a1b2c8" and s14["app_frame"].startswith("com.aryan.orders.OrderCache.get")
    lk = a["locks"][0]
    assert lk["waiting"] == 3 and "'12'" in lk["held_by"] and lk["holder_waits_on"] == "database" and lk["holder_app_frame"].startswith("com.aryan.orders.OrderDao")
    assert len(a["blocked"]) == 3 and not a["deadlock"]
    titles = [f["title"] for f in a["findings"]]
    assert "1 stuck thread(s): waits for the database" in titles and "1 stuck thread(s): waits for a lock another thread holds" in titles
    assert "3 threads wait for the same lock" in titles
    f = next(x for x in a["findings"] if x["title"].startswith("3 threads"))
    assert "which waits for the database in com.aryan.orders.OrderDao.findOpen" in f["why"]
    hot = a["hot_spots"][0]
    assert hot["count"] >= 1 and hot["stuck"] == 1 and all(g["waits_on"] != "idle" for g in a["hot_spots"])
    text = T.as_text("WLS_FORMS", a, "2026-11-19 11:10:01 UTC")
    assert "STUCK: [STUCK] ExecuteThread: '12'" in text and "application line: com.aryan.orders.OrderDao.findOpen" in text and "3 threads wait" in text


def test_a_healthy_dump_a_deadlock_and_something_that_is_no_dump():
    from apm import wls_threads as T
    calm = T.analyse(DUMP.split('"[STUCK]')[0] + '"[STANDBY]' + DUMP.split('"[STANDBY]')[1])
    assert calm["stuck"] == [] and calm["findings"][0]["title"] == "No stuck thread and no deadlock in this dump"
    dead = T.analyse(DUMP + "\nFound one Java-level deadlock:\n=============================\n")
    assert dead["deadlock"] and dead["findings"][0]["title"].startswith("Java threads block each other")
    none = T.analyse("<html>error</html>")
    assert none["threads"] == 0 and none["parsed"] is False
    jr = T.analyse('"[STUCK] ExecuteThread: \'1\'" id=45 idx=0x98 tid=12 prio=1 alive, blocked, daemon\n'
                   '    -- Blocked trying to get lock: java/lang/Object@0x7f[fat lock]\n    at com/acme/Pay.run(Pay.java:9)\n')
    assert jr["stuck"][0]["waits_on"] == "lock" and jr["stuck"][0]["lock_wanted"].startswith("java/lang/Object@0x7f")


# ── modules of a trace, a 0 ms line ──────────────────────────────────────────
def test_trace_modules_and_a_line_logged_as_zero():
    from apm import trace as T
    sql = {"match": "time", "sessions": [
        {"session_id": "396,40652", "program": "frmweb.exe", "module": "STOCK_PRINT", "user_name": "ARYAN", "client_addr": "ARYANFOOD",
         "statements": [{"digest": "a", "statement": "SELECT SYSDATE FROM SYS.DUAL", "mean_ms": 0.1, "at": "x", "offset_ms": 0},
                        {"digest": "b", "statement": "SELECT s FROM stock", "mean_ms": 900.0, "at": "x", "offset_ms": 0}]},
        {"session_id": "20,60021", "program": "frmweb.exe", "module": "MARKTING_MAST", "user_name": "ARYAN", "client_addr": "ARYANFOOD",
         "statements": [{"digest": "c", "statement": "SELECT VENDOR_NAME FROM v", "mean_ms": 0.7, "at": "x", "offset_ms": 0}]}]}
    m = T.modules(sql)
    assert [x["module"] for x in m] == ["STOCK_PRINT", "MARKTING_MAST"] and m[0]["mean_ms"] == 900.1 and m[0]["statements"] == 2
    assert m[0]["slowest"]["digest"] == "b" and m[0]["sessions"] == 1 and m[0]["program"] == "frmweb.exe" and T.modules(None) == []
    t0 = datetime(2026, 11, 19, 10, 57, tzinfo=timezone.utc)
    it = {"request_id": "r", "path": "/forms/lservlet", "client_ip": "10.0.1.237", "status": 200, "gateway": None, "db": None, "app": {},
          "web": {"server": "apache", "rt_ms": 0.0, "urt_ms": None}}
    wf = T.waterfall(it, t0, t0, sql)
    assert wf["total_ms"] == 0.0 and len(wf["modules"]) == 2
    adv = T.advice(it, wf, sql)
    assert adv[0]["title"] == "This hop logged the request as taking 0 ms" and "the proxy's" in adv[0]["why"]
    it["web"]["rt_ms"] = None
    assert T.waterfall(it, t0, t0, None)["total_ms"] is None


# ── rules ────────────────────────────────────────────────────────────────────
@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_weblogic_rules_report_sql_detail_and_control_api(monkeypatch):
    import httpx
    from apm import wls_control as WC
    tag = uuid.uuid4().hex[:6]
    agent = f"wl9110-{tag}"
    now = datetime.now(timezone.utc)
    asked = []

    async def ask(a, command, args, timeout=40.0):
        asked.append(dict(args))
        if args["action"] == "status":
            return {"success": True, "domain": "allatone", "admin_server": "AdminServer",
                    "servers": [{"name": "WLS_FORMS", "state": "RUNNING", "admin": False}],
                    "components": [{"name": "ohs1", "type": "OHS", "state": "RUNNING", "kind": "component", "machine": "m"},
                                   {"name": "ohs2", "type": "OHS", "state": "SHUTDOWN", "kind": "component", "machine": "m"}], "jobs": []}
        if args["action"] == "thread_dump":
            return {"success": True, "server": args["server"], "taken_at": time.time(), "dump": DUMP, "truncated": False, "heap_free_pct": 23}
        return {"success": True, "job": {"id": "j1", "server": args["server"], "action": args["action"], "state": "running", "steps": [], "kind": args.get("kind")}}
    monkeypatch.setattr(WC, "_ask", ask)

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import select
        from apm.ingest import ingest_apm
        from detections import engine as EN
        from detections.wls_checks import WLS_RULES, check_weblogic
        from models.appserver_events_model import AppServerEvents as A
        from models.apm_model import ApmRequestEvidence as E, ApmDbStatements as S, ApmDbLive as L
        from models.audit_log_model import AuditLogs
        await create_db_and_tables()
        async with get_async_session() as db:
            for mins, heap in ((8, 93.0), (4, 95.0), (1, 96.0)):
                db.add(A(agent_name=agent, service_name="aryanweblogic", server="weblogic", engine="appserver", action="inspect",
                         timestamp=now - timedelta(minutes=mins), server_state="RUNNING", health_status="ok", heap_pct=heap, thread_count=67,
                         threads={"thread_count": 67, "stuck": 3, "hogging": 1, "queue_length": 5},
                         datasources={"datasources": [{"name": "formsDS", "state": "Running", "active": 10, "capacity": 10, "waiting": 4, "leaked": 7},
                                                      {"name": "opssDS", "state": "Suspended", "active": 0, "capacity": 5, "waiting": 0}]},
                         deployments={"deployments": [{"name": "formsapp", "state": "STATE_ACTIVE"}, {"name": "reports", "state": "STATE_FAILED"}]},
                         deployments_ok=1, deployments_total=2))
            db.add(A(agent_name=agent, service_name="olddomain", server="weblogic", engine="appserver", action="inspect",
                     timestamp=now - timedelta(minutes=40), server_state="RUNNING", health_status="ok"))
            for i in range(3):
                db.add(E(ts=now - timedelta(minutes=2), agent_name=agent, component="app", severity="error",
                         source="C:\\dom\\servers\\WLS_FORMS\\logs\\WLS_FORMS.log",
                         line="####<Nov 19> <Error> <JDBC> <h> <WLS_FORMS> <t> <<WLS Kernel>> <> <e> <1> <BEA-001129> <Received exception while creating "
                              "connection for pool formsDS: ORA-28000: the account is locked>"))
            db.add(E(ts=now - timedelta(minutes=3), agent_name=agent, component="app", severity="critical", source="C:\\dom\\servers\\WLS_FORMS\\logs\\WLS_FORMS.log",
                     line="####<Nov 19> <Critical> <Health> <h> <WLS_FORMS> <t> <<WLS Kernel>> <> <e> <1> <BEA-310003> <java.lang.OutOfMemoryError: Java heap space>"))
            for k, (calls, total) in enumerate(((4, 3600.0), (2, 2600.0))):
                db.add(S(timestamp=now - timedelta(minutes=5 + k), agent_name=agent, engine="oracle", service_name="ALLATONE", interval_s=60.0,
                         digest="7h3k2p9a", statement="SELECT o.order_no FROM sales_orders o WHERE o.order_date BETWEEN ? AND ?", user_name="ARYAN",
                         calls=calls, total_ms=total, mean_ms=total / calls, rows=40, extra={"buffer_gets": 5000, "disk_reads": 120, "plan_hash_value": "991"}))
            db.add(L(timestamp=now - timedelta(seconds=20), agent_name=agent, engine="oracle", service_name="ALLATONE", session_id="131,4471",
                     user_name="ARYAN", digest="7h3k2p9a", statement="SELECT o.order_no ...", state="ACTIVE", wait_event="db file scattered read", elapsed_ms=4200.0))
            await db.commit()
        row = lambda sid, mod, secs: {"session_id": sid, "user_name": "ARYAN", "client_addr": "ARYANFOOD", "client_pid": "7412:1", "program": "frmweb.exe",   # noqa: E731
                                      "module": mod, "digest": "7h3k2p9a", "statement": "SELECT o.order_no FROM sales_orders o", "mean_ms": 1033.0,
                                      "ts": (now - timedelta(seconds=secs)).isoformat()}
        await ingest_apm("apm_db", [{"agent_name": agent, "kind": "session_sql", "engine": "oracle", "service_name": "ALLATONE",
                                     "rows": [row("131,4471", "SALES_ORDER", 100), row("131,4471", "SALES_ORDER", 60), row("200,9", "STOCK_PRINT", 30)]}])

        # ---- the rules
        raised = []

        async def raise_alert(db, rule_id, rule, agent_, entity, detail, count=1, category="detection", phase=""):
            raised.append((rule_id, agent_, entity, detail, count, category))
            return True
        rules = {r["rule_id"]: {"enabled": True, "params": dict(r["params"])} for r in WLS_RULES}
        async with get_async_session() as db:
            n = await check_weblogic(db, rules, raise_alert)
        mine = [r for r in raised if r[1] == agent]
        by = {}
        for r in mine:
            by.setdefault(r[0], []).append(r)
        assert n >= len(mine) and set(by) == {"WLS-SERVER-DOWN", "WLS-STUCK-THREADS", "WLS-HEAP-HIGH", "WLS-DATASOURCE", "WLS-DEPLOYMENT-FAILED", "WLS-ERROR-BURST"}, sorted(by)
        assert by["WLS-SERVER-DOWN"][0][2] == "weblogic:olddomain" and "no reading for 40 min" in by["WLS-SERVER-DOWN"][0][3] and len(by["WLS-SERVER-DOWN"]) == 1
        assert "3 stuck thread(s) and 1 hogging" in by["WLS-STUCK-THREADS"][0][3] and by["WLS-STUCK-THREADS"][0][4] == 3 and "thread dump" in by["WLS-STUCK-THREADS"][0][3]
        assert "stayed at or above 90 % for 10 min" in by["WLS-HEAP-HIGH"][0][3] and "lowest 93 %" in by["WLS-HEAP-HIGH"][0][3]
        ds = {r[2]: r[3] for r in by["WLS-DATASOURCE"]}
        assert set(ds) == {"weblogic:aryanweblogic:formsDS", "weblogic:aryanweblogic:opssDS"}
        assert "4 request(s) waiting" in ds["weblogic:aryanweblogic:formsDS"] and "leaked" not in ds["weblogic:aryanweblogic:formsDS"].split(":")[1]
        assert "state Suspended" in ds["weblogic:aryanweblogic:opssDS"]
        assert [r[2] for r in by["WLS-DEPLOYMENT-FAILED"]] == ["weblogic:aryanweblogic:reports"]
        eb = by["WLS-ERROR-BURST"][0]
        assert "4 error line(s)" in eb[3] and "including a critical one" in eb[3] and "BEA-001129 (3)" in eb[3] and "The Java heap is full" in eb[3]
        off = {k: {**v, "enabled": False} for k, v in rules.items()}
        async with get_async_session() as db:
            assert await check_weblogic(db, off, raise_alert) == 0
        assert {r["rule_id"] for r in WLS_RULES} <= {r["rule_id"] for r in EN.DEFAULT_RULES}

        # ---- the report, and the scheduler's type
        from apm import wls_report as WR
        from compliance import scheduler as SC
        async with get_async_session() as db:
            rep = await WR.build_report(db, 24, agent)
            a = rep["agents"][0]
            assert rep["summary"]["agents"] == 1 and a["stuck_max"] == 3 and a["heap_max"] == 96.0 and a["error_total"] >= 4
            att = " | ".join(a["attention"])
            assert "data source opssDS: state Suspended" in att and "4 request(s) waiting" in att and "deployment reports: STATE_FAILED" in att
            assert "stuck threads: up to 3" in att and "JVM heap reached 96 %" in att and "BEA-001129" in att
            txt = WR.summary_text(rep)
            assert f"{agent}: Critical - needs attention" in txt and "Overall: Critical" in txt and "up to 3 stuck thread(s)" in txt
            pdf = WR.build_pdf(rep)
            assert pdf[:4] == b"%PDF" and len(pdf) > 2000
            assert "weblogic" in SC.REPORT_TYPES
            sched = type("S", (), {"report_type": "weblogic", "timezone": "Asia/Kolkata", "cadence": "daily", "filters": {"agent": agent}})()
            data, name, text = await SC.generate(db, sched)
            assert data[:4] == b"%PDF" and name.startswith("guardlynx-weblogic-") and agent in text
            empty = await WR.build_report(db, 24, "no-such-agent")
            assert empty["agents"] == [] and "No WebLogic reading" in WR.summary_text(empty) and WR.build_pdf(empty)[:4] == b"%PDF"

        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        H = _tok()
        try:
            # ---- one statement in full
            d = (await c.get("/apm/sql", headers=H, params={"agent": agent, "service": "ALLATONE", "digest": "7h3k2p9a"})).json()["data"]
            assert d["found"] and d["totals"]["executions"] == 6 and d["totals"]["elapsed_ms"] == 6200.0 and d["totals"]["mean_ms"] == round(6200 / 6, 3)
            assert d["totals"]["buffer_gets"] == 10000 and d["totals"]["disk_reads"] == 240 and d["totals"]["rows"] == 80 and d["plan_hash"] == "991"
            assert [m["module"] for m in d["modules"]] == ["SALES_ORDER", "STOCK_PRINT"] and d["modules"][0]["executions_seen"] == 2
            assert {s["session_id"] for s in d["sessions"]} == {"131,4471", "200,9"} and d["sessions"][0]["program"] == "frmweb.exe"
            assert d["running"][0]["session_id"] == "131,4471" and d["running"][0]["wait_event"] == "db file scattered read"
            assert len(d["series"]) == 2 and d["engine"] == "oracle" and d["internal"] is False
            assert (await c.get("/apm/sql", headers=H, params={"agent": agent, "service": "ALLATONE", "digest": "nope"})).json()["data"]["found"] is False

            # ---- Oracle HTTP Server, the acknowledgement, the thread dump
            s = (await c.get("/apm/weblogic/servers", headers=H, params={"agent": agent})).json()["data"]
            assert {x["name"]: x["can"] for x in s["components"]} == {"ohs1": ["stop", "restart"], "ohs2": ["start"]}
            body = {"agent_name": agent, "server": "ohs1", "action": "restart", "kind": "component"}
            r = await c.post("/apm/weblogic/control", headers=H, json=body)
            assert r.status_code == 400 and "acknowledged" in r.text and asked[-1]["action"] == "status"       # nothing reached the agent
            r = await c.post("/apm/weblogic/control", headers=H, json={**body, "acknowledged": True})
            assert r.status_code == 200 and asked[-1]["kind"] == "component" and asked[-1]["action"] == "restart" and asked[-1]["server"] == "ohs1"
            r = await c.post("/apm/weblogic/control", headers=H, json={"agent_name": agent, "server": "ohs2", "action": "start", "kind": "component"})
            assert r.status_code == 200 and asked[-1]["action"] == "start"                                     # a start needs no acknowledgement
            t = await c.post("/apm/weblogic/thread-dump", headers=H, json={"agent_name": agent, "server": "WLS_FORMS"})
            td = t.json()["data"]
            assert t.status_code == 200 and td["analysis"]["threads"] == 6 and len(td["analysis"]["stuck"]) == 2 and "dump" not in td
            assert "STUCK:" in td["text"] and td["size"] == len(DUMP)
            raw = (await c.post("/apm/weblogic/thread-dump", headers=H, json={"agent_name": agent, "server": "WLS_FORMS", "raw": True})).json()["data"]
            assert raw["dump"] == DUMP
            assert (await c.post("/apm/weblogic/thread-dump", headers=_tok("analyst"), json={"agent_name": agent, "server": "WLS_FORMS"})).status_code == 403
            async with get_async_session() as db:
                au = (await db.execute(select(AuditLogs).where(AuditLogs.target_id == agent))).scalars().all()
            acts = {x.action for x in au}
            assert {"apm.weblogic.restart", "apm.weblogic.start", "apm.weblogic.thread_dump"} <= acts
            assert all("ExecuteThread" not in str(x.detail) for x in au)
            rr = (await c.get("/detections/rules", headers=H)).json()["data"]
            assert len([x for x in rr if x["category"] == "weblogic"]) == 6
            meta = (await c.get("/compliance/report-types", headers=H))
            if meta.status_code == 200:
                assert any(x["id"] == "weblogic" for x in meta.json()["data"]["report_types"])
        finally:
            await c.aclose()
    asyncio.run(go())


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_linode_nodebalancer_address_on_the_group(monkeypatch):
    import httpx
    from cloud import multicloud as MC
    tag = uuid.uuid4().hex[:6]
    calls = []

    class C:
        async def __aexit__(self, *a):
            return None

    async def client_for(acct):
        return C()

    async def linode(c, method, path, body=None, op="", x_filter=None):
        calls.append(path)
        if path.endswith("/777"):
            raise MC.CloudError("Not found", status=404) if hasattr(MC, "CloudError") else RuntimeError("Not found")
        return {"id": 555, "label": "nb-existing", "ipv4": "203.0.113.55", "hostname": "203-0-113-55.ip.linodeusercontent.com"}
    monkeypatch.setattr(MC, "client_for", client_for)
    monkeypatch.setattr(MC, "_linode", linode)

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from models.cloudmon_model import CloudMonAccounts
        from models.waf_gateway_model import WafGatewayGroups as G
        await create_db_and_tables()
        async with get_async_session() as db:
            acct = CloudMonAccounts(provider="linode", name=f"lin-{tag}")
            db.add(acct)
            await db.commit(); await db.refresh(acct)
            mk = lambda name, cloud, door="cloud_lb": G(name=f"{name}-{tag}", mode="active_active", front_door=door, cloud=cloud)   # noqa: E731
            made = mk("made", {"provider": "linode", "account_id": acct.id, "template": {"nodebalancer_id": 900, "proxy_protocol": True},
                               "nodebalancer": {"id": 900, "label": "guardlynx-made", "ipv4": "198.51.100.9", "hostname": "h.example", "ports": [80, 443],
                                                "created_by_guardlynx": True}})
            picked = mk("picked", {"provider": "linode", "account_id": acct.id, "template": {"nodebalancer_id": 555}})
            gone = mk("gone", {"provider": "linode", "account_id": acct.id, "template": {"nodebalancer_id": 777}})
            other = mk("aws", {"provider": "aws", "account_id": acct.id, "template": {}})
            dns = mk("dns", None, "dns")
            db.add_all([made, picked, gone, other, dns])
            await db.commit()
            ids = {k: g.id for k, g in (("made", made), ("picked", picked), ("gone", gone), ("aws", other), ("dns", dns))}
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            d = (await c.get("/waf-cloud/overview", headers=_tok())).json()["data"]
            by = {x["group_id"]: x for x in d["cloud_load_balancers"]}
            assert ids["aws"] not in by and ids["dns"] not in by
            m, p, g = by[ids["made"]], by[ids["picked"]], by[ids["gone"]]
            assert m["public_ip"] == "198.51.100.9" and m["kind"] == "Linode NodeBalancer" and m["created_by_guardlynx"] and m["proxy_protocol"]
            assert "/nodebalancers/900" not in calls                                    # the stored address needs no call
            assert p["public_ip"] == "203.0.113.55" and p["name"] == "nb-existing" and p["created_by_guardlynx"] is False and p["error"] is None
            assert "203.0.113.55" in (p["dns_hint"] or "")
            assert g["public_ip"] is None and "Linode did not return the NodeBalancer" in g["error"]
            n = calls.count("/nodebalancers/555")
            await c.get("/waf-cloud/overview", headers=_tok())
            assert calls.count("/nodebalancers/555") == n                               # kept for ten minutes
        finally:
            await c.aclose()
    asyncio.run(go())
