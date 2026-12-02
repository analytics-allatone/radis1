"""v9.14.0 - WebLogic: the visitor's address behind a web server, alerts a person defines, the check
that runs when data arrives, and the request log as a file.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_wls9140.py -q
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

from apm import clients as CL  # noqa: E402
from detections import wls_custom as WCU  # noqa: E402


def test_which_logged_clients_are_the_web_server():
    for ip in ("127.0.0.1", "::1", "0:0:0:0:0:0:0:1", "0.0.0.0", "::ffff:127.0.0.1"):
        assert CL.is_local(ip), ip
    assert CL.is_local("10.0.0.5", own="10.0.0.5") and not CL.is_local("10.0.0.5") and not CL.is_local("10.0.0.6", own="10.0.0.5")
    for ip in ("203.0.113.9", "192.168.1.20", None, "", "not-an-ip"):
        assert not CL.is_local(ip)


def test_custom_alert_fields_are_checked_and_described():
    v = WCU.validate({"name": " Pool exhausted ", "kind": "log_text", "match": "BEA-001129", "threshold": 3, "window_minutes": 10, "severity": 4})
    assert v["name"] == "Pool exhausted" and v["threshold"] == 3 and v["agent_name"] is None and v["enabled"] is True
    assert WCU.describe(SimpleNamespace(**v)) == "3 or more server-log line(s) containing 'BEA-001129' in 10 min"
    v = WCU.validate({"name": "slow forms", "kind": "slow_request", "match": "/forms/", "min_count": 2, "agent_name": "ARYANFOOD"})
    assert v["threshold"] == 5000 and "2 or more request(s) to a path containing '/forms/' taking 5000 ms or longer in 5 min on ARYANFOOD" == WCU.describe(SimpleNamespace(**v))
    assert WCU.validate({"name": "h", "kind": "heap", "match": "ignored", "threshold": 80})["match"] is None
    for bad, msg in (({"name": "x", "kind": "nope"}, "kind must be"), ({"name": "", "kind": "heap"}, "name"),
                     ({"name": "x", "kind": "log_text", "match": "ab"}, "3 characters"), ({"name": "x", "kind": "heap", "threshold": 140}, "between 1 and 100"),
                     ({"name": "x", "kind": "heap", "threshold": "abc"}, "number"), ({"name": "x", "kind": "http_errors", "window_minutes": 5000}, "window"),
                     ({"name": "x", "kind": "http_errors", "severity": 9}, "severity")):
        with pytest.raises(ValueError, match=msg):
            WCU.validate(bad)
    assert WCU._like("50%_a\\b") == "%50\\%\\_a\\\\b%"
    assert set(WCU.KINDS) == {"log_text", "slow_request", "http_errors", "heap"}


def test_poke_runs_once_per_gap(monkeypatch):
    ran = []

    async def fake():
        ran.append(1)
        return 0
    monkeypatch.setattr(WCU, "run_now", fake)
    WCU._poke.update(at=0.0, task=None)
    assert WCU.poke() is False                               # no running loop: nothing scheduled, nothing raised

    async def go():
        assert WCU.poke() is True
        assert WCU.poke() is False                           # one is under way
        await asyncio.sleep(0.05)
        assert WCU.poke() is False                           # ran within the gap
        WCU._poke["at"] = time.monotonic() - WCU.POKE_GAP_S - 1
        assert WCU.poke() is True
        await asyncio.sleep(0.05)
    asyncio.run(go())
    assert len(ran) == 2


def _tok(role="super_admin"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": f"{role}@v9140.test", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key,
                                                     algorithm=settings.jwt_algorithm)}


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_visitor_address_custom_alerts_and_export():
    tag = uuid.uuid4().hex[:6]
    agent, other = f"wls-{tag}", f"wls2-{tag}"
    now = datetime.now(timezone.utc)

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session, push_data_to_db
        from sqlalchemy import delete, select
        from models.apm_model import ApmRequestEvidence as E, ApmWebRequests as W, ApmWebRollups as R
        from models.appserver_events_model import AppServerEvents as A
        from models.security_alert_model import SecurityAlerts
        from models.wls_alert_model import ApmWlsCustomAlerts as C
        from detections import engine as EN
        await create_db_and_tables()

        def w(server, path, ip, sec, ms=120.0, status=200, rid=None, ag=agent, reason="sampled"):
            return W(timestamp=now - timedelta(seconds=sec), agent_name=ag, agent_ip="10.0.0.5", server=server, site="WLS_FORMS" if server == "weblogic" else "ohs1",
                     path=path, method="GET", client_ip=ip, rt_ms=ms, status=status, request_id=rid, sample_reason=reason, weight=1.0)
        async with get_async_session() as db:
            rows = [w("weblogic", "/forms/frmservlet", "0:0:0:0:0:0:0:1", 100, ms=9000, reason="slow"),      # matched by time
                    w("apache", "/forms/frmservlet", "203.0.113.50", 101),
                    w("weblogic", "/forms/lservlet", "127.0.0.1", 200, ms=7000, rid=f"r-{tag}", reason="slow"),   # matched by request id (other agent, 2.5 s apart)
                    w("apache", "/forms/lservlet", "198.51.100.7", 202.5, rid=f"r-{tag}", ag=other),
                    w("weblogic", "/reports/rwservlet", "10.0.0.5", 300, status=500, reason="error"),         # the machine's own address, nothing in front
                    w("weblogic", "/console/login", "203.0.113.99", 400),                                       # a real client: left alone
                    w("weblogic", "/forms/frmservlet", "127.0.0.1", 900, ms=6500, reason="slow"),              # too far from any web-server line
                    w("apache", "/forms/frmservlet", "203.0.113.51", 950),
                    w("weblogic", "/reports/rwservlet", "127.0.0.1", 60, status=503, reason="error"),
                    w("weblogic", "/reports/rwservlet", "127.0.0.1", 50, status=500, reason="error")]
            db.add_all(rows)
            db.add(R(timestamp=now - timedelta(minutes=2), agent_name=agent, server="weblogic", site="WLS_FORMS", method="GET", route="/forms/frmservlet",
                     count=10, rt_sum=1000.0, rt_max=9000.0))
            db.add_all([E(ts=now - timedelta(seconds=30 + i), agent_name=agent, component="app", severity="error",
                          line=f"####<Nov 20> <Error> <JDBC> <BEA-001129> <Received exception while creating connection for pool FormsDS: ORA-12541 #{i}>") for i in range(3)])
            db.add(A(agent_name=agent, service_name="AdminServer", server="weblogic", action="appserver_detected", timestamp=now - timedelta(seconds=20),
                     heap_pct=93.0, server_state="RUNNING"))
            await db.commit()
            ids = [r.id for r in rows]
            got = await CL.resolve(db, [{"id": r.id, "agent": r.agent_name, "agent_ip": r.agent_ip, "ts": r.timestamp, "path": r.path, "client_ip": r.client_ip,
                                         "request_id": r.request_id} for r in rows if r.server == "weblogic"])
            assert got[ids[0]] == {"client_ip": "203.0.113.50", "via": "0:0:0:0:0:0:0:1", "matched": "time", "web_server": "apache"}
            assert got[ids[2]]["client_ip"] == "198.51.100.7" and got[ids[2]]["matched"] == "request id"
            assert ids[4] not in got and ids[5] not in got and ids[6] not in got
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        A_, V = _tok(), _tok("viewer")
        try:
            # ---- the WebLogic page and the request list show the visitor
            d = (await c.get("/apm/weblogic", headers=A_, params={"agent": agent, "hours": 1})).json()["data"]
            top = {s["path"] + str(round(s["ms"])): s for s in d["requests"]["slowest"]}
            assert top["/forms/frmservlet9000"]["client_ip"] == "203.0.113.50" and top["/forms/frmservlet9000"]["client_via"] == "0:0:0:0:0:0:0:1"
            assert "WebLogic Plug-In Enabled" in top["/forms/frmservlet6500"]["client_note"] and top["/forms/frmservlet6500"]["client_ip"] == "127.0.0.1"
            lst = (await c.get("/apm/requests", headers=A_, params={"hours": 1, "agent": agent, "limit": 200})).json()["data"]["requests"]
            mine = [i for i in lst if (i.get("web") or {}).get("server") == "weblogic"]
            by = {(i["path"], round(i["web"]["rt_ms"])): i for i in mine}
            assert by[("/forms/frmservlet", 9000)]["client_ip"] == "203.0.113.50" and by[("/forms/frmservlet", 9000)]["client_via"]
            assert by[("/console/login", 120)]["client_ip"] == "203.0.113.99" and "client_via" not in by[("/console/login", 120)]
            # ---- the request log as a file
            r = await c.get("/apm/weblogic/requests-export", headers=A_, params={"agent": agent, "hours": 1})
            assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv") and "attachment" in r.headers["content-disposition"]
            lines = r.text.strip().splitlines()
            assert lines[0].startswith("time_utc,server,client,client_logged_by_weblogic,method,path,status,ms") and len(lines) == 1 + 7
            assert any("203.0.113.50,0:0:0:0:0:0:0:1,GET,/forms/frmservlet,200,9000.0" in ln for ln in lines)
            assert any(",203.0.113.99,,GET,/console/login" in ln for ln in lines)

            # ---- alerts a person defines
            assert (await c.post("/apm/weblogic/custom-alerts", headers=V, json={"name": "x", "kind": "heap"})).status_code in (401, 403)
            r = await c.post("/apm/weblogic/custom-alerts", headers=A_, json={"name": "x", "kind": "log_text", "match": "a"})
            assert r.status_code == 400 and "3 characters" in r.text
            mk = lambda **kw: c.post("/apm/weblogic/custom-alerts", headers=A_, json={"agent_name": agent, **kw})   # noqa: E731
            a1 = (await mk(name=f"pool {tag}", kind="log_text", match="ORA-12541", threshold=3, severity=4, note="Start the listener")).json()["data"]
            a2 = (await mk(name=f"slow {tag}", kind="slow_request", match="/forms/", threshold=6000, min_count=2, window_minutes=30)).json()["data"]
            a3 = (await mk(name=f"5xx {tag}", kind="http_errors", threshold=3, window_minutes=10)).json()["data"]
            a4 = (await mk(name=f"heap {tag}", kind="heap", threshold=90)).json()["data"]
            a5 = (await mk(name=f"quiet {tag}", kind="log_text", match="NEVER-IN-THE-LOG")).json()["data"]
            a6 = (await mk(name=f"off {tag}", kind="heap", threshold=50, enabled=False)).json()["data"]
            assert a1["rule_id"] == f"WLS-CUSTOM-{a1['id']}" and "3 or more server-log line(s) containing 'ORA-12541' in 5 min" in a1["sentence"]
            got = (await c.get("/apm/weblogic/custom-alerts", headers=A_)).json()["data"]
            assert got["immediate"]["gap_s"] == WCU.POKE_GAP_S and "log_text" in got["kinds"] and len([x for x in got["alerts"] if tag in x["name"]]) == 6

            r = (await c.post("/apm/weblogic/alerts/check-now", headers=A_)).json()["data"]
            assert r["error"] is None and r["raised"] >= 4
            async with get_async_session() as db:
                al = {x.rule_id: x for x in (await db.execute(select(SecurityAlerts).where(SecurityAlerts.agent_name == agent))).scalars().all()}
                p = al[a1["rule_id"]]
                assert p.severity == 4 and p.category == "weblogic" and p.event_count == 3 and "3 server-log line(s) containing 'ORA-12541'" in p.detail
                assert "What to do: Start the listener" in p.detail and p.entity == f"weblogic:custom:{a1['id']}"
                assert "3 request(s) took 6000 ms or longer in 30 min; the slowest 9000 ms" in al[a2["rule_id"]].detail
                assert "3 HTTP 5xx answer(s) in 10 min" in al[a3["rule_id"]].detail
                assert "the JVM heap of 'AdminServer' is at 93 % (alert at 90 %)" in al[a4["rule_id"]].detail
                assert a5["rule_id"] not in al and a6["rule_id"] not in al
            # the same problem is not raised twice
            assert (await c.post("/apm/weblogic/alerts/check-now", headers=A_)).json()["data"]["raised"] == 0
            got = (await c.get("/apm/weblogic/custom-alerts", headers=A_)).json()["data"]["alerts"]
            assert next(x for x in got if x["id"] == a1["id"])["last_raised"] and next(x for x in got if x["id"] == a5["id"])["last_raised"] is None
            # change and delete
            r = await c.put(f"/apm/weblogic/custom-alerts/{a5['id']}", headers=A_, json={"name": f"quiet {tag}", "kind": "log_text", "match": "BEA-001129", "threshold": 1, "agent_name": agent})
            assert r.status_code == 200 and "BEA-001129" in r.json()["data"]["sentence"]
            assert (await c.put("/apm/weblogic/custom-alerts/999999999", headers=A_, json={"name": "x", "kind": "heap"})).status_code == 404
            assert (await c.delete(f"/apm/weblogic/custom-alerts/{a6['id']}", headers=A_)).status_code == 200
            assert (await c.delete(f"/apm/weblogic/custom-alerts/{a6['id']}", headers=A_)).status_code == 404

            # ---- the moment data arrives: ingest asks for the check (no waiting for the sweep)
            WCU._poke.update(at=0.0, task=None)
            before = WCU._poke["runs"]
            await push_data_to_db({"meta_data": {"agent_name": agent, "main_ip": "10.0.0.5"},
                                   "event_data": [{"category": "apm_evidence", "kind": "evidence", "rows": []}]})
            assert WCU._poke["task"] is not None
            await WCU._poke["task"]
            assert WCU._poke["runs"] == before + 1 and WCU._poke["last_error"] is None
            async with get_async_session() as db:
                assert (await db.execute(select(SecurityAlerts).where(SecurityAlerts.agent_name == agent, SecurityAlerts.rule_id == a5["rule_id"]))).scalars().first() is not None
            WCU._poke.update(at=0.0, task=None)
            await push_data_to_db({"meta_data": {"agent_name": agent}, "event_data": [{"category": "auth"}]})
            assert WCU._poke["task"] is None                    # other data does not start a WebLogic check
        finally:
            await c.aclose()
            async with get_async_session() as db:
                for m, col in ((W, W.agent_name), (R, R.agent_name), (E, E.agent_name), (A, A.agent_name), (SecurityAlerts, SecurityAlerts.agent_name)):
                    await db.execute(delete(m).where(col.in_([agent, other])))
                await db.execute(delete(C).where(C.name.like(f"%{tag}")))
                await db.commit()
    asyncio.run(go())
