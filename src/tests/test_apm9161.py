"""v9.16.1 - the component page of APM
  * requests per second, and the machine's CPU and memory, on the same points as the response time
  * a selected time (the chart point that was clicked): totals, routes and charts are those of that time
  * routes that differ only by ;jsessionid=... are one route (when read, and when stored)
  * what the "Block this address" box shows before anything is blocked; the block itself and its release

    cd src && WAF_IT_DB=1 python -m pytest tests/test_apm9161.py -q
"""
import asyncio
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)
DB = os.getenv("WAF_IT_DB") == "1"

from apm import ingest as ING  # noqa: E402
from apm import service as S  # noqa: E402

UTC = timezone.utc


def _tok(role="super_admin"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": f"{role}@v9161.test", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}


# ── pure logic ───────────────────────────────────────────────────────────────
def test_the_session_id_is_not_part_of_a_route():
    assert S.clean_route("/forms/lservlet;jsessionid=nXv3!-1890!1764") == "/forms/lservlet"
    assert S.clean_route("/a;JSESSIONID=abc/b") == "/a/b"
    assert S.clean_route("/plain/{n}") == "/plain/{n}" and S.clean_route(None) is None and S.clean_route("/a;v=1") == "/a;v=1"
    row = ING.rollup_row("web01", {"ts": "2026-11-24T06:00:00Z", "server": "apache", "site": "s", "method": "GET",
                                   "route": "/forms/lservlet;jsessionid=AAA!1", "count": 3})
    assert row["route"] == "/forms/lservlet" and row["count"] == 3


def test_the_time_a_component_page_works_with():
    now = datetime(2026, 11, 24, 12, 0, 30, tzinfo=UTC)
    w = S.pick_window(24, None, None, now)
    assert not w["selected"] and w["step"] == 60 and w["since"] == now - timedelta(hours=24) and w["until"] is None
    assert S.pick_window(72, None, None, now)["step"] == 900 and S.pick_window(720, None, None, now)["step"] == 3600
    # one minute: the charts show 15 minutes before and after it, at one point per minute
    a = datetime(2026, 11, 24, 11, 30, tzinfo=UTC)
    w = S.pick_window(24, a, a + timedelta(minutes=1), now)
    assert w["selected"] and (w["since"], w["until"]) == (a, a + timedelta(minutes=1)) and w["step"] == 60
    assert w["chart_since"] == a - timedelta(minutes=15) and w["chart_until"] == a + timedelta(minutes=16)
    assert len(S.timeline(w["chart_since"], w["chart_until"], 60)) == 31
    # a point of a 7-day chart is a quarter of an hour: it opens at one point per minute
    w = S.pick_window(168, a, a + timedelta(minutes=15), now)
    assert w["step"] == 60 and len(S.timeline(w["chart_since"], w["chart_until"], 60)) == 45
    # the newest point: the charts do not run into the future
    z = datetime(2026, 11, 24, 12, 0, tzinfo=UTC)
    w = S.pick_window(24, z, z + timedelta(minutes=1), now)
    assert w["chart_until"] == z + timedelta(minutes=1)
    # the points start on the step
    assert S.timeline(datetime(2026, 11, 24, 6, 0, 40, tzinfo=UTC), datetime(2026, 11, 24, 6, 3, tzinfo=UTC), 60)[0] == datetime(2026, 11, 24, 6, 0, tzinfo=UTC)


# ── on PostgreSQL through the API ────────────────────────────────────────────
@pytest.mark.skipif(not DB, reason="needs PostgreSQL (WAF_IT_DB=1)")
def test_component_page_rps_cpu_memory_selection_and_routes():
    import httpx

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete
        from models.apm_model import ApmWebRollups as R
        from models.event_model import CapacityMonitoringEvents as C
        await create_db_and_tables()
        agent = "web61-" + uuid.uuid4().hex[:6]
        A = _tok()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        now = datetime.now(UTC).replace(second=0, microsecond=0)
        m = lambda n: now - timedelta(minutes=n)                                    # noqa: E731

        def roll(t, route, count, e5=0, e4=0, rt=100.0):
            return R(timestamp=t, agent_name=agent, server="apache", site="erp.example.in", method="GET", route=route, count=count,
                     errors_5xx=e5, errors_4xx=e4, rt_n=count, rt_sum=rt * count, rt_max=rt * 2, up_n=0, up_sum=0.0, uct_n=0, uct_sum=0.0, bytes=0)
        try:
            async with get_async_session() as db:
                db.add_all([
                    roll(m(30), "/forms/lservlet;jsessionid=AAA!1", 60), roll(m(30), "/forms/lservlet;jsessionid=BBB!2", 60, e5=6),
                    roll(m(30), "/forms/frmservlet", 30, e4=3, rt=400.0),
                    roll(m(10), "/forms/lservlet;jsessionid=CCC!3", 240, rt=50.0),
                    C(agent_name=agent, action="capacity", timestamp=m(30) + timedelta(seconds=10), cpu_percent=80.0, cpu_count=4, memory_percent=60.0, memory_used_mb=9830.0, memory_total_mb=16384.0),
                    C(agent_name=agent, action="capacity", timestamp=m(30) + timedelta(seconds=40), cpu_percent=90.0, cpu_count=4, memory_percent=62.0, memory_used_mb=10158.0, memory_total_mb=16384.0),
                    C(agent_name=agent, action="capacity", timestamp=m(10) + timedelta(seconds=5), cpu_percent=20.0, cpu_count=4, memory_percent=40.0, memory_used_mb=6553.0, memory_total_mb=16384.0),
                ])
                await db.commit()
            cid = f"web|{agent}|apache"
            # ---- the last 2 hours ----
            d = (await c.get("/apm/component", params={"id": cid, "hours": 2}, headers=A)).json()["data"]
            sr = d["series"]
            n = len(sr["buckets"])
            assert sr["step_seconds"] == 60 and 119 <= n <= 121 and d["range"]["selected"] is False
            assert all(len(sr[k]) == n for k in ("rps", "count", "errors", "errors_4xx", "avg", "p95", "cpu", "mem"))
            at = {datetime.fromisoformat(b): i for i, b in enumerate(sr["buckets"])}
            i30, i10 = at[m(30)], at[m(10)]
            assert sr["count"][i30] == 150 and sr["rps"][i30] == 2.5 and sr["errors"][i30] == 6 and sr["errors_4xx"][i30] == 3
            assert sr["count"][i10] == 240 and sr["rps"][i10] == 4.0
            assert sr["count"][at[m(20)]] == 0 and sr["rps"][at[m(20)]] == 0 and sr["avg"][at[m(20)]] is None      # an empty minute is 0 requests
            assert sr["cpu"][i30] == 85.0 and sr["mem"][i30] == 61.0 and sr["cpu"][i10] == 20.0 and sr["cpu"][at[m(20)]] is None
            h = d["host"]
            assert h["cpu_count"] == 4 and h["memory_total_mb"] == 16384 and h["cpu_max"] == 90.0 and h["samples"] == 2 and h["note"] is None
            assert h["memory_used_mb"] == 6553 and abs(h["cpu_avg"] - 52.5) < 0.01                                  # mean of the two minutes' means
            assert d["stats"]["requests"] == 390 and d["stats"]["errors_5xx"] == 6 and d["stats"]["errors_4xx"] == 3
            # the three session ids are one route
            routes = {r["route"]: r for r in d["routes"]}
            assert set(routes) == {"/forms/lservlet", "/forms/frmservlet"}
            assert routes["/forms/lservlet"]["count"] == 360 and routes["/forms/lservlet"]["error_pct"] == round(6 / 360 * 100, 2)
            assert d["routes"][0]["route"] == "/forms/lservlet"                                                   # 24 000 ms in total, before 12 000

            # ---- the minute that was clicked ----
            p = {"id": cid, "hours": 2, "from": m(30).isoformat(), "to": m(29).isoformat()}
            d = (await c.get("/apm/component", params=p, headers=A)).json()["data"]
            assert d["range"]["selected"] is True and d["range"]["step_seconds"] == 60
            assert datetime.fromisoformat(d["range"]["from"]) == m(30) and datetime.fromisoformat(d["range"]["chart_from"]) == m(45)
            assert d["stats"]["requests"] == 150 and d["stats"]["rps"] == 2.5 and d["stats"]["errors_5xx"] == 6
            assert {r["route"]: r["count"] for r in d["routes"]} == {"/forms/lservlet": 120, "/forms/frmservlet": 30}
            sr = d["series"]
            assert len(sr["buckets"]) == 31 and datetime.fromisoformat(sr["buckets"][0]) == m(45) and datetime.fromisoformat(sr["buckets"][-1]) == m(15)
            assert sr["count"][15] == 150 and sr["cpu"][15] == 85.0 and sum(sr["count"]) == 150                    # the minute -10 is outside
            assert d["host"]["cpu_avg"] == 85.0 and d["host"]["mem_max"] == 62.0                                   # the machine in that minute
            # a minute without samples of the machine
            p = {"id": cid, "hours": 2, "from": m(20).isoformat(), "to": m(19).isoformat()}
            d = (await c.get("/apm/component", params=p, headers=A)).json()["data"]
            assert d["stats"]["requests"] == 0 and d["routes"] == [] and d["host"]["cpu_avg"] is None

            # ---- refused ----
            assert (await c.get("/apm/component", params={"id": cid, "hours": 2, "from": m(30).isoformat()}, headers=A)).status_code == 400
            assert (await c.get("/apm/component", params={"id": cid, "hours": 2, "from": m(29).isoformat(), "to": m(30).isoformat()}, headers=A)).status_code == 400
            assert (await c.get("/apm/component", params={"id": cid, "hours": 1, "from": m(300).isoformat(), "to": m(100).isoformat()}, headers=A)).status_code == 400
            assert (await c.get("/apm/component", params={"id": cid, "hours": 2, "from": "yesterday", "to": m(1).isoformat()}, headers=A)).status_code == 400
            # a machine that sent nothing
            d = (await c.get("/apm/component", params={"id": f"web|nobody-{agent}|apache", "hours": 2}, headers=A)).json()["data"]
            assert d["host"]["samples"] == 0 and "sent no CPU / memory samples" in d["host"]["note"] and set(d["series"]["cpu"]) == {None}
        finally:
            async with get_async_session() as db:
                await db.execute(delete(R).where(R.agent_name == agent))
                await db.execute(delete(C).where(C.agent_name == agent))
                await db.commit()
            await c.aclose()
    asyncio.run(go())


@pytest.mark.skipif(not DB, reason="needs PostgreSQL (WAF_IT_DB=1)")
def test_block_box_state_block_and_release(monkeypatch):
    import httpx
    from waf_engine import containment
    pushed = []

    async def push_scopes(db, scopes):
        pushed.append(scopes)
        return 0
    monkeypatch.setattr(containment, "push_scopes", push_scopes)

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete, select
        from models.apm_model import ApmWebRequests as W
        from models.response_model import BlockedIps
        from models.audit_log_model import AuditLogs
        await create_db_and_tables()
        agent = "web61b-" + uuid.uuid4().hex[:6]
        ip = "185.220.103.%d" % (int(uuid.uuid4().hex[:2], 16) % 200 + 20)
        A = _tok()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        now = datetime.now(UTC)
        try:
            async with get_async_session() as db:
                await db.execute(delete(BlockedIps).where(BlockedIps.ip == ip))
                db.add_all([W(timestamp=now - timedelta(minutes=i), agent_name=agent, server="apache", site="erp.example.in", client_ip=ip,
                              method="GET", path="/forms/lservlet", status=200, rt_ms=10.0, weight=1.0) for i in (1, 2, 3)])
                await db.commit()
            # ---- before: seen by the web server, not blocked, nothing changed by looking ----
            r = await c.get("/apm/client-block", params={"ip": ip}, headers=A)
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert d["ip"] == ip and d["blocked"] is False and d["block"] is None and d["private"] is False and d["own_machines"] == []
            assert [(w["agent_name"], w["server"], w["requests"]) for w in d["seen_by"]["web"]] == [(agent, "apache", 3)]
            assert (await c.get("/apm/client-block", params={"ip": "not-an-ip"}, headers=A)).status_code == 400
            assert (await c.get("/apm/client-block", params={"ip": "10.1.2.3"}, headers=A)).json()["data"]["private"] is True
            assert (await c.get("/apm/client-block", params={"ip": ip})).status_code in (401, 403)
            async with get_async_session() as db:
                assert (await db.execute(select(BlockedIps).where(BlockedIps.ip == ip))).scalars().first() is None
            # ---- the block the box sends ----
            body = {"ip": ip, "reason": "APM: GET /forms/lservlet", "deny_on_sites": False, "direction": "inbound", "scope": "agents",
                    "scope_agents": [agent], "expires_hours": 24}
            r = await c.post("/response/block", json=body, headers=A)
            assert r.status_code == 200, r.text
            d = (await c.get("/apm/client-block", params={"ip": ip}, headers=A)).json()["data"]
            assert d["blocked"] is True
            b = d["block"]
            assert b["direction"] == "inbound" and b["scope"] == "agents" and b["scope_agents"] == [agent] and b["reason"] == "APM: GET /forms/lservlet"
            assert b["created_by"] == "super_admin@v9161.test"
            left = datetime.fromisoformat(b["expires_at"]) - datetime.now(UTC)
            assert timedelta(hours=23, minutes=50) < left <= timedelta(hours=24)
            async with get_async_session() as db:
                a = (await db.execute(select(AuditLogs).where(AuditLogs.action == "response.block", AuditLogs.target_id == ip))).scalars().first()
                assert a is not None
            # ---- release ----
            assert (await c.post("/response/unblock", json={"ip": ip}, headers=A)).status_code == 200
            d = (await c.get("/apm/client-block", params={"ip": ip}, headers=A)).json()["data"]
            assert d["blocked"] is False and d["block"] is None
            assert pushed, "the changed list is handed to the agents' channel"
        finally:
            async with get_async_session() as db:
                await db.execute(delete(W).where(W.agent_name == agent))
                await db.execute(delete(BlockedIps).where(BlockedIps.ip == ip))
                await db.commit()
            await c.aclose()
    asyncio.run(go())
