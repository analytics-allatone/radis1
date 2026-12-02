"""Agent health API (v8.9) against the real database: the agent's own CPU per
collector from its last resource snapshot, history, unknown-agent 404, and the
profile command relayed over MQTT (the MQTT request is replaced by a fake).

    cd src && set -a && . /home/claude/work89/agentcpu.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_agent_health_api.py -v
"""
import asyncio
import os
import sys
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")

NAME = "it-health-agent"


def _token():
    import jwt
    from core.settings import settings
    return jwt.encode({"sub": "t", "email": "health-test@example.com", "role": "super_admin", "type": "access",
                       "exp": int(time.time()) + 600}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def test_health_endpoint_reads_the_last_snapshot_and_history(monkeypatch):
    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete
        from models.agent_model import Agents
        from models.event_model import CapacityMonitoringEvents as Snap
        await create_db_and_tables()
        now = datetime.now(timezone.utc)
        async with get_async_session() as db:
            await db.execute(delete(Snap).where(Snap.agent_name == NAME))
            await db.execute(delete(Agents).where(Agents.agent_name == NAME))
            db.add(Agents(agent_name=NAME, host_name="hrms01", main_ip="10.0.0.9", os="linux", version="5.14", status="active"))
            # three snapshots: an 8.8-style one (total only), then two 8.9 ones, the last throttled
            db.add(Snap(agent_name=NAME, action="resource_snapshot", timestamp=now - timedelta(seconds=20),
                        agent_cpu_percent=1.2, cpu_count=2))
            db.add(Snap(agent_name=NAME, action="resource_snapshot", timestamp=now - timedelta(seconds=10),
                        agent_cpu_percent=0.8, agent_cpu_core_percent=1.6, cpu_count=2,
                        agent_cpu_breakdown={"writer": 0.8, "process": 0.5, "network": 0.3}, agent_throttled=None))
            db.add(Snap(agent_name=NAME, action="resource_snapshot", timestamp=now,
                        agent_cpu_percent=2.6, agent_cpu_core_percent=5.2, cpu_count=2, agent_rss_mb=61.5,
                        agent_num_threads=34, agent_events_per_min=140.0, agent_cpu_budget_percent=4.0,
                        agent_cpu_breakdown={"file": 3.1, "writer": 1.2, "process": 0.9},
                        agent_throttled={"level": 1, "max_level": 4, "budget_percent": 4.0, "mean_core_percent_60s": 5.0,
                                         "reduced": ["network back-off ceiling 30 s, process poll 3 s, hashes only below 8 MB"],
                                         "since": 1700000000}))
            await db.commit()
        h = {"Authorization": f"Bearer {_token()}"}
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            r = await c.get(f"/agent-health?agent_name={NAME}&points=10", headers=h)
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert d["supports_breakdown"] is True
            s = d["snapshot"]
            assert (s["agent_cpu_core_percent"], s["agent_cpu_percent"], s["agent_rss_mb"]) == (5.2, 2.6, 61.5)
            assert s["agent_cpu_breakdown"]["file"] == 3.1
            assert s["agent_throttled"]["level"] == 1
            assert s["agent_cpu_budget_percent"] == 4.0
            assert [p["core_percent"] for p in d["history"]] == [None, 1.6, 5.2]          # oldest first
            assert [p["throttled_level"] for p in d["history"]] == [None, None, 1]
            assert d["labels"]["file"] == "File watcher"
            assert d["os"] == "linux"

            r = await c.get("/agent-health?agent_name=does-not-exist-xyz", headers=h)
            assert r.status_code == 404

            # only the 8.8-style row left → total only, no breakdown
            async with get_async_session() as db:
                await db.execute(delete(Snap).where(Snap.agent_name == NAME, Snap.agent_cpu_core_percent.isnot(None)))
                await db.commit()
            r = await c.get(f"/agent-health?agent_name={NAME}", headers=h)
            d = r.json()["data"]
            assert d["supports_breakdown"] is False and d["snapshot"]["agent_cpu_percent"] == 1.2

            # no snapshot at all → snapshot null, not an error
            async with get_async_session() as db:
                await db.execute(delete(Snap).where(Snap.agent_name == NAME))
                await db.commit()
            r = await c.get(f"/agent-health?agent_name={NAME}", headers=h)
            assert r.status_code == 200 and r.json()["data"]["snapshot"] is None

            # profile: relayed over MQTT (faked here), the agent's reply returned unchanged
            import api.v1.agent_health_api as H
            calls = []

            async def fake_request(agent_name, command, args=None, timeout=None):
                calls.append((agent_name, command, args, timeout))
                if agent_name == "offline":
                    return None
                return {"request_id": "x", "command": command,
                        "result": {"success": True, "seconds": args["seconds"], "agent_cpu_core_percent": 2.3,
                                   "agent_cpu_breakdown": {"network": 1.5}, "hottest_thread": "net-monitor",
                                   "hottest_collector": "network", "top": [{"function": "_walk_fds"}]}}
            monkeypatch.setattr(H, "mqtt_request", fake_request)
            r = await c.post("/agent-health/profile", headers=h, json={"agent_name": NAME, "seconds": 5})
            assert r.status_code == 200, r.text
            p = r.json()["data"]["profile"]
            assert p["hottest_collector"] == "network" and p["top"][0]["function"] == "_walk_fds"
            assert calls[-1] == (NAME, "agent_profile", {"seconds": 5.0}, 25.0)
            r = await c.post("/agent-health/profile", headers=h, json={"agent_name": "offline", "seconds": 5})
            assert r.status_code == 504
            r = await c.post("/agent-health/profile", headers=h, json={"agent_name": NAME, "seconds": 1})
            assert r.status_code == 422
            r = await c.get(f"/agent-health?agent_name={NAME}")                  # no token
            assert r.status_code in (401, 403)
        finally:
            await c.aclose()
            async with get_async_session() as db:
                await db.execute(delete(Snap).where(Snap.agent_name == NAME))
                await db.execute(delete(Agents).where(Agents.agent_name == NAME))
                await db.commit()

    asyncio.run(go())
