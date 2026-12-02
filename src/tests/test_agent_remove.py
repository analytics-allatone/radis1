"""Remove agent (v9.2.1): DELETE /agents/{name} uninstalls (mocked agent), revokes access, deletes state rows,
keeps history unless purge_history, audits, 404 afterwards. Needs WAF_IT_DB=1."""
import asyncio
import os
import sys
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")

NAME = "it-remove-agent"


def _tok(role="super_admin"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": "rm-test@example.com", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}


async def _seed():
    from db.db import create_db_and_tables, get_async_session
    from sqlalchemy import delete
    from models.agent_model import Agents
    from models.compliance_model import PatchInventory
    from models.event_model import ProcessEvents
    await create_db_and_tables()
    async with get_async_session() as db:
        for t in (PatchInventory, ProcessEvents, Agents):
            await db.execute(delete(t).where(t.agent_name == NAME))
        db.add(Agents(agent_name=NAME, os="linux", is_active=True, status="active", agent_version="9.2.1"))
        db.add(PatchInventory(agent_name=NAME, os_family="linux"))
        db.add(ProcessEvents(agent_name=NAME, action="start", outcome="success", severity="informational",
                             collector="process", timestamp=datetime.now(timezone.utc)))
        await db.commit()


def test_remove_agent_end_to_end(monkeypatch):
    """Online agent: uninstall sent (mock), rows gone, history kept, audit written, second DELETE → 404."""
    from main import app
    from agents import decommission as D
    from db.db import get_async_session
    from sqlalchemy import select, func
    from models.agent_model import Agents
    from models.compliance_model import PatchInventory
    from models.event_model import ProcessEvents
    from models.audit_log_model import AuditLogs
    sent = []

    async def fake_request(agent_name, command, args=None, timeout=None):
        sent.append((agent_name, command, args))
        return {"success": True, "uninstaller": "/etc/sentinel-agent/uninstall.sh", "pid": 4242}

    import utils.mqtt_utils as MU
    monkeypatch.setattr(MU, "mqtt_request", fake_request)

    async def go():
        await _seed()
        assert "patch_inventory" in D.tables_with_agent_name() and "process_events" in D.HISTORY_TABLES
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            r = await c.delete(f"/agents/{NAME}", headers=_tok("analyst"))
            assert r.status_code == 403
            r = await c.delete(f"/agents/{NAME}", headers=_tok())
            assert r.status_code == 200, r.text
            rep = r.json()["data"]
            assert [(n, c) for n, c, _ in sent] == [(NAME, "agent_uninstall")] and sent[0][2]["keep_config"] is False
            assert rep["uninstall"]["ok"] is True
            # v9.3.5: "uninstaller started" -> kept as "uninstalling" until the agent stops answering
            assert rep["verifying"] is True and "deleted" not in rep
            async with get_async_session() as db:
                a = (await db.execute(select(Agents).where(Agents.agent_name == NAME))).scalars().one()
                assert a.decommission["state"] == "uninstalling"
            t0 = datetime.now(timezone.utc)
            async with get_async_session() as db:      # still answering 1 min later -> nothing yet
                assert await D.process_pending(db, send=fake_request, now=t0 + timedelta(seconds=60)) == []
            async with get_async_session() as db:      # still answering after 5 min -> manual, with the reason
                done = await D.process_pending(db, send=fake_request, now=t0 + timedelta(seconds=400))
                assert done and done[0]["completed"] is False and "still running" in done[0]["uninstall"]["detail"]
            async with get_async_session() as db:
                a = (await db.execute(select(Agents).where(Agents.agent_name == NAME))).scalars().one()
                assert a.decommission["state"] == "manual" and "UNINSTALL.md" in a.decommission["detail"]
                a.decommission = dict(a.decommission, state="uninstalling", started_at=t0.isoformat())
                await db.commit()

            async def gone(agent_name, command, args=None, timeout=None):
                return None
            async with get_async_session() as db:      # stopped answering -> removal completed
                done = await D.process_pending(db, send=gone, now=t0 + timedelta(seconds=60))
            assert done and done[0]["completed"] is True
            async with get_async_session() as db:
                assert (await db.execute(select(Agents).where(Agents.agent_name == NAME))).scalars().first() is None
                assert (await db.execute(select(PatchInventory).where(PatchInventory.agent_name == NAME))).scalars().first() is None
                n_hist = (await db.execute(select(func.count()).select_from(ProcessEvents).where(ProcessEvents.agent_name == NAME))).scalar()
                assert n_hist == 1
                a = (await db.execute(select(AuditLogs).where(AuditLogs.action.in_(("agent.remove.pending", "agent.remove.completed")), AuditLogs.target_id == NAME))).scalars().first()
                assert a is not None
            r = await c.delete(f"/agents/{NAME}", headers=_tok())
            assert r.status_code == 404
            # v9.3: offline machine → pending removal (nothing deleted, broker account kept)
            await _seed()

            async def offline(agent_name, command, args=None, timeout=None):
                return None
            monkeypatch.setattr(MU, "mqtt_request", offline)
            r = await c.delete(f"/agents/{NAME}", params={"purge_history": "true"}, headers=_tok())
            assert r.status_code == 200
            rep = r.json()["data"]
            assert rep["pending"] is True and rep["uninstall"]["kind"] == "offline" and "deleted" not in rep
            async with get_async_session() as db:
                a = (await db.execute(select(Agents).where(Agents.agent_name == NAME))).scalars().one()
                assert a.decommission["state"] == "pending" and a.decommission["purge_history"] is True
            # the status loop finds it online → uninstall (script sent along) → removal completed
            got = []

            async def online(agent_name, command, args=None, timeout=None):
                got.append(args)
                return {"result": {"success": True, "uninstaller": "/tmp/x/uninstall.sh"}}
            async with get_async_session() as db:
                done = await D.process_pending(db, send=online)
            assert done and done[0]["completed"] is False
            async with get_async_session() as db:
                a = (await db.execute(select(Agents).where(Agents.agent_name == NAME))).scalars().one()
                assert a.decommission["state"] == "uninstalling" and a.decommission["purge_history"] is True
            async with get_async_session() as db:
                done = await D.process_pending(db, send=offline, now=datetime.now(timezone.utc) + timedelta(seconds=30))
            assert done and done[0]["completed"] is True
            assert got and "script" in got[0] and got[0]["script"].startswith("#!")
            async with get_async_session() as db:
                assert (await db.execute(select(Agents).where(Agents.agent_name == NAME))).scalars().first() is None
                n_hist = (await db.execute(select(func.count()).select_from(ProcessEvents).where(ProcessEvents.agent_name == NAME))).scalar()
                assert n_hist == 0          # purge_history carried over
            # an old agent → pending with the reason; cancel keeps it; force removes it now
            await _seed()

            async def old_agent(agent_name, command, args=None, timeout=None):
                return {"success": False, "error": "unsupported command 'agent_uninstall' (category None)"}
            monkeypatch.setattr(MU, "mqtt_request", old_agent)
            r = await c.delete(f"/agents/{NAME}", headers=_tok())
            rep = r.json()["data"]
            assert rep["pending"] is True and rep["uninstall"]["kind"] == "old" and "UNINSTALL.md" in rep["uninstall"]["detail"]
            assert (await c.delete(f"/agents/{NAME}/removal", headers=_tok())).status_code == 200
            assert (await c.delete(f"/agents/{NAME}/removal", headers=_tok())).status_code == 404
            r = await c.delete(f"/agents/{NAME}", params={"force": "true"}, headers=_tok())
            rep = r.json()["data"]
            assert rep["pending"] is False and rep["deleted"]["agents"] == 1
        finally:
            await c.aclose()

    asyncio.new_event_loop().run_until_complete(go())
