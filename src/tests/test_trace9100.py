"""v9.10.0 - the trace of a request: the SQL of the session that served it, the timeline, what to do.

  * apm_db kind=session_sql is stored; the request page links it by ECID, by the Forms runtime of the client,
    or by the seconds the request ran in - and says which
  * the database's own statements and the monitor's are left out of "queries that ran with this request"
  * `trace` puts the hops and the statements on one axis; `advice` names what the numbers point to

    cd src && WAF_IT_DB=1 python -m pytest tests/test_trace9100.py -q
"""
import asyncio
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DB = os.getenv("WAF_IT_DB") == "1"


def _tok(role="super_admin"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": f"{role}@t9100.test", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key,
                                                     algorithm=settings.jwt_algorithm)}


def test_internal_statements_are_recognised():
    from apm import trace as T
    assert T.is_internal(NS(extra={"internal": True}, user_name="ARYAN", statement="select 1"))
    assert T.is_internal(NS(extra={}, user_name="SYS", statement="select 1"))
    assert T.is_internal(NS(extra=None, user_name=None, statement="SELECT df.tablespace_name FROM dba_data_files df"))
    assert T.is_internal(NS(extra=None, user_name=None, statement="BEGIN sys.dbms_auto_report_internal.i_save_report (:1); END;"))
    assert not T.is_internal(NS(extra=None, user_name=None, statement="SELECT * FROM sales_orders WHERE id = :1"))
    assert not T.is_internal(NS(extra={}, user_name="ARYAN", statement="SELECT * FROM dba_like_named_table"))   # the schema is known: an application's
    assert T._ecid_match("72e49659-9240-4208-a2ba-23895ce8a792-00000038", "72e49659-9240-4208-a2ba-23895ce8a792-00000038,0")
    assert not T._ecid_match("short", "short") and T._pid("7412:8120") == "7412"


def _item(**kw):
    base = {"request_id": "r1", "path": "/forms/lservlet", "client_ip": "10.0.0.5", "status": 200,
            "web": {"server": "weblogic", "rt_ms": 1000.0, "urt_ms": None, "bytes": 10}, "gateway": None,
            "db": {"est_ms": 30.0, "statements": [], "live": []}, "app": {"appserver": {"heap_pct": 60}}}
    base.update(kw)
    return base


def test_waterfall_and_advice_for_a_forms_request():
    from apm import trace as T
    t0 = datetime(2026, 11, 19, 7, 51, 30, tzinfo=timezone.utc)
    sql = {"match": "client", "sessions": [{"session_id": "131,4471", "program": "frmweb.exe", "module": "SALES_ORDER",
                                            "statements": [{"at": (t0 + timedelta(seconds=1)).isoformat(), "offset_ms": 1000, "digest": "a", "statement": "SELECT x", "mean_ms": 640.0, "module": None},
                                                           {"at": t0.isoformat(), "offset_ms": -400, "digest": "b", "statement": "UPDATE y", "mean_ms": 4.0, "module": None}]}]}
    it = _item()
    wf = T.waterfall(it, t0, t0 + timedelta(seconds=1), sql)
    by = {s["key"]: s for s in wf["spans"]}
    assert wf["total_ms"] == 1000.0 and by["app"]["ms"] == 970.0 and by["db"]["ms"] == 30.0 and by["web"]["ms"] is None
    assert by["db"]["start_ms"] == 970.0 and by["app"]["start_ms"] == 0.0
    assert [m["offset_ms"] for m in wf["sql"]] == [0, 1000] and wf["sql"][1]["module"] == "SALES_ORDER" and wf["sql_match"] == "client"
    adv = T.advice(it, wf, sql)
    assert adv[0]["area"] == "forms" and "97 %" in adv[0]["why"] and "640 ms" in " ".join(adv[0]["do"])
    # the same request with a nearly full heap and stuck threads: those come first
    it2 = _item(app={"appserver": {"heap_pct": 93, "stuck_threads": 2, "hogging_threads": 1, "datasource_wait_total": 4}})
    areas = [a["area"] for a in T.advice(it2, T.waterfall(it2, t0, t0 + timedelta(seconds=1), sql), sql)]
    assert areas[:3] == ["memory", "threads", "database"] and "forms" in areas


def test_advice_database_lock_error_and_nothing_special():
    from apm import trace as T
    t0 = datetime(2026, 11, 19, 7, 0, tzinfo=timezone.utc)
    it = _item(path="/orders/7", web={"server": "nginx", "rt_ms": 2000.0, "urt_ms": 1900.0},
               db={"est_ms": 1500.0, "live": [{"session_id": "44,1", "blocked_by": "90", "wait_event": "enq: TX - row lock contention"}],
                   "statements": [{"statement": "SELECT * FROM big WHERE c = ?", "total_ms": 9000, "mean_ms": 1500.0, "findings": ["full table scan"]},
                                  {"statement": "select 1 from dba_x", "total_ms": 99999, "mean_ms": 9.0, "internal": True}]})
    adv = T.advice(it, T.waterfall(it, t0, t0 + timedelta(seconds=2), None), None)
    assert [a["area"] for a in adv][:2] == ["database", "database"] and "blocked by session 90" in adv[0]["why"]
    assert "75 %" in adv[1]["why"] and "SELECT * FROM big" in adv[1]["why"] and any("full table scan" in d for d in adv[1]["do"])
    bad = _item(status=500, web={"server": "weblogic", "rt_ms": 50.0})
    adv = T.advice(bad, T.waterfall(bad, t0, t0, None), None, [{"line": "<Error> <JDBC> <BEA-001129> <...: ORA-28000: the account is locked>"}])
    assert adv[0]["area"] == "error" and any(a["title"].startswith("ORA-28000") for a in adv)
    calm = _item(path="/x", web={"server": "nginx", "rt_ms": 40.0, "urt_ms": 15.0}, db=None, app={})
    assert T.advice(calm, T.waterfall(calm, t0, t0, None), None)[0]["area"] == "info"
    untimed = _item(web={"server": "apache", "rt_ms": None}, db=None)
    assert T.advice(untimed, T.waterfall(untimed, t0, t0, None), None)[0]["area"] == "setup"


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_request_is_linked_to_the_sql_of_its_session():
    import httpx
    tag = uuid.uuid4().hex[:6]
    agent = f"t9100-{tag}"
    now = datetime.now(timezone.utc).replace(microsecond=0)
    end = now - timedelta(minutes=20)                      # the request ended here and took 2 s
    ecid = f"72e49659-9240-4208-a2ba-{tag}8a792-00000038"

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from apm.ingest import ingest_apm
        from models.apm_model import ApmWebRequests as W, ApmDbStatements as S, ApmFormsReports as FR
        await create_db_and_tables()

        def row(sid, pid, prog, digest, text, at, ecid_=None, mean=10.0, module=None):
            return {"session_id": sid, "user_name": "ARYAN", "client_addr": "ARYANFOOD", "client_pid": pid, "program": prog, "module": module,
                    "ecid": ecid_, "digest": digest, "statement": text, "ts": at.isoformat(), "mean_ms": mean}
        c1 = await ingest_apm("apm_db", [{"agent_name": agent, "kind": "session_sql", "engine": "oracle", "service_name": "ALLATONE", "rows": [
            row("131,4471", "7412:8120", "frmweb.exe", "f1", "SELECT order_no FROM sales_orders WHERE party_code = :1", end - timedelta(seconds=1), mean=640.0, module="SALES_ORDER"),
            row("131,4471", "7412:8120", "frmweb.exe", "f2", "UPDATE stock_ledger SET qty = qty - :1", end, mean=4.0),
            row("200,9", "9000:1", "frmweb.exe", "o1", "SELECT other_user FROM party_master", end - timedelta(seconds=1)),          # another user's Forms session
            row("300,2", "1234", "JDBC Thin Client", "j1", "SELECT jdbc_stmt FROM t", end - timedelta(seconds=1), ecid_=ecid + ",0"),
            row("131,4471", "7412:8120", "frmweb.exe", "old", "SELECT long_before FROM x", end - timedelta(seconds=40)),
            {"session_id": None, "digest": "bad"}]}])
        assert c1["session_sql"] == 5, c1
        async with get_async_session() as db:
            for rid, ip, path in ((f"a-{tag}", "10.20.4.17", "/forms/lservlet"), (f"b-{tag}", "0:0:0:0:0:0:0:1", "/forms/lservlet"),
                                  (ecid, "10.9.9.9", "/app/orders"), (f"c-{tag}", "10.20.4.17", "/forms/lservlet")):
                db.add(W(timestamp=end if not rid.startswith("c-") else end + timedelta(minutes=5), agent_name=agent, server="weblogic", site="wls_forms",
                         request_id=rid, client_ip=ip, method="POST", path=path, status=200, rt_ms=2000.0, sample_reason="slow", weight=1.0))
            db.add(FR(timestamp=end + timedelta(seconds=30), agent_name=agent, forms_sessions=2,
                      forms_runtimes=[{"pid": 7412, "user": "oracle", "client": "10.20.4.17"}, {"pid": 9000, "user": "oracle", "client": "10.20.4.99"}]))
            for dg, text, user, total, extra in (("f1", "SELECT order_no FROM sales_orders WHERE party_code = :1", "ARYAN", 1280.0, None),
                                                 ("m1", "SELECT df.tablespace_name FROM dba_data_files df", None, 2580.0, None),
                                                 ("s1", "BEGIN x; END;", "SYS", 198.0, None), ("g1", "SELECT 1 FROM t", "GLX", 150.0, {"internal": True})):
                db.add(S(timestamp=end + timedelta(seconds=20), agent_name=agent, engine="oracle", service_name="ALLATONE", interval_s=60.0, digest=dg,
                         statement=text, user_name=user, calls=2, total_ms=total, mean_ms=total / 2, extra=extra))
            await db.commit()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        H = _tok()
        try:
            async def req(rid):
                r = await c.get("/apm/request", headers=H, params={"key": f"rid:{rid}"})
                assert r.status_code == 200, r.text
                return r.json()["data"]
            # the client's own Forms runtime -> its database session
            a = await req(f"a-{tag}")
            ss = a["db"]["session_sql"]
            assert ss["match"] == "client" and [s["session_id"] for s in ss["sessions"]] == ["131,4471"], ss
            assert [x["digest"] for x in ss["sessions"][0]["statements"]] == ["f1", "f2"] and "10.20.4.17" in ss["note"]
            assert ss["sessions"][0]["module"] == "SALES_ORDER" and ss["sessions"][0]["client_pid"] == "7412:8120"
            # the interval list: the database's own statements and the monitor's are left out, and counted
            assert [x["digest"] for x in a["db"]["statements"]] == ["f1"] and a["db"]["statements_internal"] == 3
            assert "3 statement(s) of the database itself" in a["db"]["statements_note"]
            # the timeline and the advice
            tr = a["trace"]
            assert tr["total_ms"] == 2000.0 and [m["digest"] for m in tr["sql"]] == ["f1", "f2"] and tr["sql"][0]["offset_ms"] == 1000
            assert {s["key"] for s in tr["spans"]} == {"net", "waf", "web", "app", "db"} and tr["sql_match"] == "client"
            assert a["advice"] and all(x["title"] and x["why"] and x["do"] for x in a["advice"])
            # seen from the proxy on the same machine: by time only, Forms sessions, each shown separately, and said so
            b = (await req(f"b-{tag}"))["db"]["session_sql"]
            assert b["match"] == "time" and {s["session_id"] for s in b["sessions"]} == {"131,4471", "200,9"}
            assert "could not be tied to one session" in b["note"] and "0:0:0:0:0:0:0:1" in b["note"]
            # the same ECID in the access log and in the database session
            e = (await req(ecid))["db"]["session_sql"]
            assert e["match"] == "ecid" and [x["digest"] for s in e["sessions"] for x in s["statements"]] == ["j1"]
            # nothing in those seconds
            n = (await req(f"c-{tag}"))["db"]["session_sql"]
            assert n["match"] == "none" and n["sessions"] == [] and "No application session executed" in n["note"]
            # the agent could not read the view: the reason reaches the page
            await ingest_apm("apm_db", [{"agent_name": agent, "kind": "session_sql", "engine": "oracle", "service_name": "ALLATONE", "rows": [],
                                         "error": "no access to V$OPEN_CURSOR", "hint": "GRANT SELECT ON V_$OPEN_CURSOR TO guardlynx_mon;"}])
            n = (await req(f"c-{tag}"))["db"]["session_sql"]
            assert "V$OPEN_CURSOR" in n["note"] and "GRANT SELECT ON V_$OPEN_CURSOR" in n["note"]
            for path, params in (("/apm/overview", {"agent": agent, "hours": 1}), ("/apm/setup", {"agent": agent}), ("/apm/sources", {"agent": agent}),
                                 ("/apm/components", {"hours": 1})):
                assert (await c.get(path, headers=H, params=params)).status_code == 200, path
        finally:
            await c.aclose()
    asyncio.run(go())


def test_weblogics_informational_thread_pool_line_is_not_a_warning():
    from apm import evidence as E
    info = {"line": "####<19 Nov, 2026 1:21:33,637 PM IST> <Info> <WorkManager> <ARYANFOOD> <WLS_FORMS> <Timer-2> <<WLS Kernel>> <> <x> <1> "
                    "<BEA-002959> <Self-tuning thread pool contains 2 running threads, 1 idle threads, and 40 standby threads>", "severity": "info"}
    r = E.derive_reason("app", {"web": {"rt_ms": 989.0}, "db": {}}, [info, dict(info)])
    assert "warning" not in r and "2 informational thread-pool line(s)" in r and "not a fault" in r
    warn = {"line": "<Warning> <WorkManager> <BEA-002936> <maximum thread constraint reached for thread pool>", "severity": "warning"}
    assert "1 GC / thread-pool warning(s)" in E.derive_reason("app", {"web": {"rt_ms": 989.0}, "db": {}}, [info, warn])
    oom = {"line": "<Info> <x> java.lang.OutOfMemoryError: Java heap space", "severity": "info"}
    assert "1 GC / thread-pool warning(s)" in E.derive_reason("app", {"web": {"rt_ms": 989.0}, "db": {}}, [oom])
