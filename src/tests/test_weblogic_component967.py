"""v9.6.7 - the WebLogic component page: /api/db/data, /series and /live answered "unknown engine 'weblogic'"
although the WebLogic inspector (v9.1) stores its readings in appserver_events like WildFly / JBoss.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_weblogic_component967.py -q
"""
import asyncio
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _rows(payload, depth=0):
    """The stored rows wherever the answer nests them (the console's unwrapRows does the same)."""
    if isinstance(payload, list):
        return payload
    if not isinstance(payload, dict) or depth > 6:
        return []
    for k in ("rows", "data"):
        if isinstance(payload.get(k), (list, dict)):
            return _rows(payload[k], depth + 1)
    return []


def _values(series):
    """Numbers of one series whatever its point shape ([v], [[t, v]], [{..}])."""
    out = []
    for p in series or []:
        if isinstance(p, dict):
            out.append(next((p[k] for k in ("avg", "value", "v", "max") if k in p), None))
        elif isinstance(p, (list, tuple)):
            out.append(p[-1])
        else:
            out.append(p)
    return out


def test_engine_is_known():
    from api.v1.db_data_read import ENGINE_MODEL, _canon
    from models.appserver_events_model import AppServerEvents
    assert ENGINE_MODEL["weblogic"] is AppServerEvents and ENGINE_MODEL["wildfly"] is AppServerEvents
    assert _canon("WebLogic") == "weblogic" and _canon("wls") == "weblogic"


@pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_data_series_and_live_for_weblogic():
    import httpx
    tag = uuid.uuid4().hex[:6]
    agent = f"wls-host-{tag}"

    async def go():
        from sqlalchemy import delete
        from main import app
        from auth.jwt_auth import create_access_token
        from db.db import create_db_and_tables, get_async_session
        from models.appserver_events_model import AppServerEvents
        await create_db_and_tables()
        H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': f'it-{tag}@bank.in', 'role': 'super_admin'})}"}
        now = datetime.now(timezone.utc)
        async with get_async_session() as db:
            for i, heap in enumerate((40.0, 55.0, 61.5)):
                db.add(AppServerEvents(agent_name=agent, service_name="weblogic-prod", action="inspect", server="weblogic", backend="api", engine="appserver",
                                       health_status="ok", server_state="RUNNING", app_version="14.1.1.0.0", heap_pct=heap, heap_used=int(heap * 1e7),
                                       thread_count=30 + i, gc_time_ms=100 * i, deployments_ok=4, deployments_total=4, timestamp=now - timedelta(minutes=10 * (2 - i))))
            # a WildFly on the same agent must not be mixed in
            db.add(AppServerEvents(agent_name=agent, service_name="wildfly-1", action="inspect", server="wildfly", backend="cli", engine="appserver",
                                   health_status="ok", heap_pct=99.0, thread_count=7, timestamp=now))
            await db.commit()
        try:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1") as c:
                # the page's first call when only the agent and the engine are known
                r = await c.get("/api/db/data", params={"agent_name": agent, "engine": "weblogic"}, headers=H)
                assert r.status_code == 200, r.text
                d = r.json()["data"]
                rows = _rows(d)
                assert rows[0]["service_name"] == "weblogic-prod" and rows[0]["server"] == "weblogic" and rows[0]["heap_pct"] == 61.5
                # with the service name, several readings
                r = await c.get("/api/db/data", params={"agent_name": agent, "engine": "weblogic", "service_name": "weblogic-prod", "limit": 5}, headers=H)
                d = r.json()["data"]
                rows = _rows(d)
                assert r.status_code == 200 and [x["heap_pct"] for x in rows] == [61.5, 55.0, 40.0]
                # nothing stored for another agent: 404 with the reason, not "unknown engine"
                r = await c.get("/api/db/data", params={"agent_name": f"none-{tag}", "engine": "weblogic"}, headers=H)
                assert r.status_code == 404 and "unknown engine" not in r.text and "no stored weblogic data" in r.text
                # real-time and trends
                r = await c.get("/api/db/live", params={"agent_name": agent, "engine": "weblogic", "service_name": "weblogic-prod"}, headers=H)
                assert r.status_code == 200, r.text
                r = await c.get("/api/db/series", params={"agent_name": agent, "engine": "weblogic", "service_name": "weblogic-prod", "days": 1, "step": "5m"}, headers=H)
                assert r.status_code == 200, r.text
                sd = r.json()["data"]
                assert {"heap", "threads", "gc", "deploy_ok"} <= set(sd["series"]) and sd["meta"]["heap"]["label"] == "Heap used"
                heaps = [v for v in _values(sd["series"]["heap"]) if v is not None]
                assert heaps and max(heaps) == 61.5 and 99.0 not in heaps          # the WildFly reading is not part of it
        finally:
            async with get_async_session() as db:
                await db.execute(delete(AppServerEvents).where(AppServerEvents.agent_name == agent))
                await db.commit()

    asyncio.run(go())
