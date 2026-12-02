"""v9.5.1 DB inspectors come back after an agent restart (monitor_creds/keeper.py) and
POST /monitor-credentials/restore; DB health → Sessions says why and offers the restart.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_inspector_keeper.py -q
"""
import asyncio
import os
import sys
import time
from datetime import datetime, timezone
from types import SimpleNamespace as NS

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("CRED_ENC_KEY", "ftVNu_fBPZ7GuJ5-b3sLHxzUJJTAOOFWmzDORlBvtQ8=")

from monitor_creds import keeper as KP   # noqa: E402

DB = os.getenv("WAF_IT_DB") == "1"
AGENT = "it-keeper-agent"
OFFLINE = "it-keeper-offline"


def _row(name, engine="oracle", active=True, tech=None, pw="gAAAA-enc", agent=AGENT):
    return NS(service_name=name, engine=engine, is_active=active, extra={"technology": tech} if tech else {},
              password_enc=pw, agent_name=agent)


# ── pure ─────────────────────────────────────────────────────────────────────
def test_inspector_rows_filters():
    rows = [_row("ALLATONE"), _row("PG", "postgresql"), _row("OFF", active=False), _row("LEGACY", pw="$argon2id$v=19$x"),
            _row("WEB", "nginx", tech="nginx"), _row("IIS", "iis", tech="iis"), _row("NOAGENT", agent=None)]
    # nginx has a live web inspector (lost on restart too); IIS is monitored through its logs only
    assert [r.service_name for r in KP.inspector_rows(rows)] == ["ALLATONE", "PG", "WEB"]


def test_missing_keeps_paused_and_running():
    rows = [_row("A"), _row("B"), _row("C")]
    assert [r.service_name for r in KP.missing(rows, {"running": ["A"], "paused": ["B"]})] == ["C"]
    assert [r.service_name for r in KP.missing(rows, {"running": [], "paused": []})] == ["A", "B", "C"]
    assert [r.service_name for r in KP.missing(rows, None)] == ["A", "B", "C"]


def test_live_sessions_says_why_and_offers_restart(monkeypatch):
    from apm import configure as CF

    async def ask(agent, command, args, timeout=20.0):
        return {"services": [{"service_name": "OTHER", "ok": True, "rows": []}]}

    async def latest_live(db, secs, agent, svc):
        return []
    monkeypatch.setattr(CF, "_ask", ask)
    monkeypatch.setattr(CF.Q, "latest_live", latest_live)
    out = asyncio.run(CF.live_sessions(None, "ARYANFOOD", "ALLATONE"))
    assert out["error"] == "the agent has no running inspector for ALLATONE"
    assert out["restorable"] is True and "restarted" in out["hint"] and "Start the inspector now" in out["hint"]
    assert out["source"].startswith("stored snapshot")


def test_kill_not_configured_gets_hint(monkeypatch):
    from apm import configure as CF

    async def ask(agent, command, args, timeout=30.0):
        return {"success": False, "error": "service 'ALLATONE' is not configured on this agent"}
    monkeypatch.setattr(CF, "_ask", ask)
    res = asyncio.run(CF.kill_session("ARYANFOOD", "oracle", "ALLATONE", "12,345", "kill"))
    assert not res["success"] and "Start the inspector now" in res["hint"] and "ARYANFOOD" in res["hint"]


def _tok(role="super_admin"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": f"{role}@keeper.test", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key,
                                                     algorithm=settings.jwt_algorithm)}


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_restart_restores_inspectors(monkeypatch):
    import httpx
    import utils.mqtt_utils as MU
    agent_runs = {AGENT: set()}            # what the "agent" runs now (empty = just restarted)
    paused = {AGENT: {"HANDPAUSED"}}
    sent = []
    fail = {"PGDOWN"}

    async def fake(agent_name, command, args=None, timeout=None):
        sent.append((agent_name, command, dict(args or {})))
        if agent_name not in agent_runs:
            return None
        if command == "list_threads":
            return {"request_id": "r", "result": {"status": "running", "running": sorted(agent_runs[agent_name]),
                                                  "paused": sorted(paused[agent_name]), "static": []}}
        if command == "start":
            if args["service_name"] in fail:
                return {"request_id": "r", "result": {"success": False, "error": "boom"}}
            agent_runs[agent_name].add(args["service_name"])
            return {"request_id": "r", "result": {"ok": True, "status": "started"}}
        return {"request_id": "r", "result": {"ok": True}}
    monkeypatch.setattr(MU, "mqtt_request", fake)
    KP._failed.clear()

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete, select
        from models.agent_model import Agents
        from models.audit_log_model import AuditLogs
        from models.credential_model import CredentialStorage
        from monitor_creds import service as SVC
        await create_db_and_tables()
        async with get_async_session() as db:
            for a in (AGENT, OFFLINE):
                await db.execute(delete(CredentialStorage).where(CredentialStorage.agent_name == a))
                await db.execute(delete(Agents).where(Agents.agent_name == a))
            await db.execute(delete(AuditLogs).where(AuditLogs.action == "monitor.inspector.restore"))
            now = datetime.now(timezone.utc)
            db.add(Agents(agent_name=AGENT, os="linux", status="active", is_active=True, last_seen_at=now))
            db.add(Agents(agent_name=OFFLINE, os="linux", status="active", is_active=True,
                          last_seen_at=datetime(2026, 1, 1, tzinfo=timezone.utc)))
            forms = {"ALLATONE": ("oracle", {"host": "127.0.0.1", "port": 1522, "connect_by": "service_name",
                                             "oracle_service_name": "ALLATONE", "user_name": "MON", "password": "S3cret-ora"}),
                     "PGDOWN": ("postgresql", {"host": "pg1", "dbname": "erp", "user_name": "mon", "password": "S3cret-pg"}),
                     "HANDPAUSED": ("mysql", {"host": "my1", "user_name": "mon", "password": "S3cret-my"}),
                     "WEB": ("nginx", {"status_url": "http://web/nginx_status"})}
            for name, (tech, vals) in forms.items():
                n = SVC.normalize(tech, {**vals, "name": name})
                row = CredentialStorage(agent_name=AGENT, engine=n.engine, service_name=name, is_active=True)
                SVC.apply(row, n, agent_name=AGENT, user_email="t@keeper")
                db.add(row)
            n = SVC.normalize("oracle", {"host": "h", "oracle_service_name": "X", "connect_by": "service_name",
                                         "user_name": "u", "password": "p", "name": "OFFDB"})
            row = CredentialStorage(agent_name=OFFLINE, engine=n.engine, service_name="OFFDB", is_active=True)
            SVC.apply(row, n, agent_name=OFFLINE, user_email="t@keeper")
            db.add(row)
            await db.commit()

        # 1. the loop: the restarted agent gets ALLATONE and the nginx inspector back; PGDOWN fails (retried later);
        #    the hand-paused one is left alone; the offline agent is not asked
        res = await KP.tick()
        mine = [r for r in res if r["agent_name"] == AGENT]
        assert len(mine) == 1 and sorted(mine[0]["started"]) == ["ALLATONE", "WEB"], res
        assert [f["service_name"] for f in mine[0]["failed"]] == ["PGDOWN"]
        assert "ALLATONE" in agent_runs[AGENT] and "HANDPAUSED" not in agent_runs[AGENT]
        start = [s for s in sent if s[1] == "start" and s[2]["service_name"] == "ALLATONE"][-1][2]
        assert start["password"] == "S3cret-ora" and start["oracle_service_name"] == "ALLATONE" and start["engine"] == "oracle"
        assert not any(a == OFFLINE for a, _, _ in sent)
        # 2. next minute: nothing to do, PGDOWN waits for its back-off
        n_before = len([s for s in sent if s[1] == "start"])
        res = await KP.tick()
        assert not [r for r in res if r["agent_name"] == AGENT]
        assert len([s for s in sent if s[1] == "start"]) == n_before
        async with get_async_session() as db:
            au = (await db.execute(select(AuditLogs).where(AuditLogs.action == "monitor.inspector.restore"))).scalars().all()
            assert au and "S3cret" not in str([a.detail for a in au])

        # 3. the console button: forced (ignores the back-off), one service, view_only refused, unknown agent 404
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            assert (await c.post("/monitor-credentials/restore", json={"agent_name": AGENT}, headers=_tok("view_only"))).status_code == 403
            assert (await c.post("/monitor-credentials/restore", json={"agent_name": "nobody"}, headers=_tok())).status_code == 404
            fail.clear()
            r = await c.post("/monitor-credentials/restore", json={"agent_name": AGENT, "service_name": "PGDOWN"}, headers=_tok("analyst"))
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert d["started"] == ["PGDOWN"] and d["reachable"] and "S3cret" not in r.text
            r = await c.post("/monitor-credentials/restore", json={"agent_name": AGENT, "service_name": "ALLATONE"}, headers=_tok())
            assert r.json()["data"]["started"] == [] and r.json()["message"] == "already running"
            r = await c.post("/monitor-credentials/restore", json={"agent_name": OFFLINE}, headers=_tok())
            assert r.json()["data"]["reachable"] is False and "did not answer" in r.json()["message"]
        finally:
            await c.aclose()
            async with get_async_session() as db:
                for a in (AGENT, OFFLINE):
                    await db.execute(delete(CredentialStorage).where(CredentialStorage.agent_name == a))
                    await db.execute(delete(Agents).where(Agents.agent_name == a))
                await db.commit()
    asyncio.run(go())
