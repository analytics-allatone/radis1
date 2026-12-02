"""Agent releases + one-click upgrades (v9.1) against the real database and the FastAPI routes.

    cd src && set -a && . ../../upgrade.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_agent_updates.py -q

Bundled release registration, Windows upload (sha256, current, refusals), one-time download
tokens, batch creation per agents / groups / all with preview, the loop (concurrency, stop after
failures, offline handling, done on version report, rollback report, verify timeout), progress
events, pause / resume / cancel / retry, the AGENT-UPDATE-FAILED alert, audit rows, /get-agents.
"""
import asyncio
import hashlib
import io
import os
import sys
import time
import tempfile
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")

P = "it-upd-"
EXE = b"MZ" + b"\x90" * 4000 + b"guardlynx-windows-agent-test"


def _tok(role="super_admin", email="upd-test@example.com"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": email, "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}


async def _clean():
    from db.db import create_db_and_tables, get_async_session
    from sqlalchemy import delete, select
    from models.agent_model import Agents, AgentGroups
    from models.agent_update_model import AgentReleases, AgentUpdateBatches, AgentUpdateJobs, AgentDownloadTokens
    from models.security_alert_model import SecurityAlerts
    from models.audit_log_model import AuditLogs
    await create_db_and_tables()
    async with get_async_session() as db:
        await db.execute(delete(AgentUpdateJobs))
        await db.execute(delete(AgentUpdateBatches))
        await db.execute(delete(AgentDownloadTokens))
        for r in (await db.execute(select(AgentReleases).where(AgentReleases.source == "upload"))).scalars().all():
            if r.path and os.path.isfile(r.path):
                os.remove(r.path)
            await db.delete(r)
        await db.execute(delete(SecurityAlerts).where(SecurityAlerts.rule_id == "AGENT-UPDATE-FAILED"))
        await db.execute(delete(AuditLogs).where(AuditLogs.action.like("agent_update%")).where(AuditLogs.actor_email == "upd-test@example.com"))
        await db.execute(delete(AuditLogs).where(AuditLogs.action.like("agent_release%")).where(AuditLogs.actor_email == "upd-test@example.com"))
        await db.execute(delete(Agents).where(Agents.agent_name.like(P + "%")))
        await db.execute(delete(AgentGroups).where(AgentGroups.group_name.like(P + "%")))
        await db.commit()


def _bundled() -> str:
    """Version of the agent this tree ships (agent/version.py) — "already current" in the fixtures."""
    from agent_updates import releases as R
    return R._source_version() or "9.1.1"


async def _seed():
    """Two groups: web (3 linux agents on 9.0.0, one offline) and db (1 windows 9.0.0, 1 linux already on
    the bundled version, 1 linux with no version); one ungrouped linux 9.0.0."""
    from db.db import get_async_session
    from models.agent_model import Agents, AgentGroups
    now = datetime.now(timezone.utc)
    async with get_async_session() as db:
        g1, g2 = AgentGroups(group_name=P + "web"), AgentGroups(group_name=P + "db")
        db.add_all([g1, g2]); await db.flush()
        rows = [
            Agents(agent_name=P + "l1", os="linux", release="5.15", agent_version="9.0.0", is_active=True, status="active", group_id=g1.id, last_seen_at=now),
            Agents(agent_name=P + "l2", os="linux", agent_version="9.0.0", is_active=True, status="active", group_id=g1.id, last_seen_at=now),
            Agents(agent_name=P + "l3", os="linux", agent_version="9.0.0", is_active=False, status="disconnected", group_id=g1.id),
            Agents(agent_name=P + "w1", os="windows", release="10", agent_version="9.0.0", is_active=True, status="active", group_id=g2.id, last_seen_at=now),
            Agents(agent_name=P + "l4", os="linux", agent_version=_bundled(), is_active=True, status="active", group_id=g2.id, last_seen_at=now),
            Agents(agent_name=P + "l5", os="linux", agent_version=None, is_active=True, status="active", group_id=g2.id, last_seen_at=now),
            Agents(agent_name=P + "l6", os="linux", agent_version="9.0.0", is_active=True, status="active", last_seen_at=now),
        ]
        db.add_all(rows)
        await db.commit()
        return g1.id, g2.id


async def _agent(name, **set_):
    from db.db import get_async_session
    from sqlalchemy import select
    from models.agent_model import Agents
    async with get_async_session() as db:
        a = (await db.execute(select(Agents).where(Agents.agent_name == name))).scalars().first()
        for k, v in set_.items():
            setattr(a, k, v)
        await db.commit()
        return a


async def _jobs(bid):
    from db.db import get_async_session
    from sqlalchemy import select
    from models.agent_update_model import AgentUpdateJobs
    async with get_async_session() as db:
        return {j.agent_name: j for j in (await db.execute(select(AgentUpdateJobs).where(AgentUpdateJobs.batch_id == bid))).scalars().all()}


async def _batch(bid):
    from db.db import get_async_session
    from models.agent_update_model import AgentUpdateBatches
    async with get_async_session() as db:
        return await db.get(AgentUpdateBatches, bid)


class FakeSend:
    """Stands in for mqtt_request: records what was sent, answers per agent."""
    def __init__(self):
        self.calls = []
        self.answers = {}          # agent → reply dict | None | Exception
        self.default = {"result": {"success": True, "message": "installing — restarting", "log": [{"t": "x", "step": "verified", "detail": "sha ok"}]}}

    async def __call__(self, agent_name, command, args=None, timeout=None):
        self.calls.append((agent_name, command, args))
        a = self.answers.get(agent_name, self.default)
        if isinstance(a, Exception):
            raise a
        if a == "slow":                      # the agent restarts before its reply gets out
            await asyncio.sleep(0.6)
            return None
        return a


async def _settle(S):
    if S._tasks:
        await asyncio.gather(*list(S._tasks), return_exceptions=True)


def test_releases_upload_download_and_fleet():
    async def go():
        from main import app
        from db.db import get_async_session
        from agent_updates import releases as R
        from models.agent_update_model import AgentReleases
        from sqlalchemy import select
        await _clean()
        await _seed()
        h = _tok()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            # bundled linux_agent registered at start (idempotent)
            async with get_async_session() as db:
                r1 = await R.register_bundled(db)
                r2 = await R.register_bundled(db)
            assert r1 and r1 == r2 and r1["version"] and r1["current"] is True, r1
            r = await c.get("/agent-releases", headers=h)
            lin = [x for x in r.json()["data"]["releases"] if x["os"] == "linux" and x["source"] == "bundled"]
            assert len(lin) == 1 and lin[0]["is_current"] and lin[0]["present"] and len(lin[0]["sha256"]) == 64
            bundled_version = lin[0]["version"]

            # upload: viewer refused, bad magic, missing version, ok with version.txt, duplicate
            files = {"file": ("window_agent.exe", io.BytesIO(EXE), "application/octet-stream"), "version_file": ("version.txt", io.BytesIO(b"9.2.0\n"), "text/plain")}
            assert (await c.post("/agent-releases/upload", headers=_tok("viewer"), files=files, data={"os": "windows"})).status_code == 403
            r = await c.post("/agent-releases/upload", headers=h, files={"file": ("x.exe", io.BytesIO(b"not an exe"), "application/octet-stream")}, data={"os": "windows", "version": "9.2.0"})
            assert r.status_code == 400 and "MZ" in r.text
            r = await c.post("/agent-releases/upload", headers=h, files={"file": ("x.exe", io.BytesIO(EXE), "application/octet-stream")}, data={"os": "windows"})
            assert r.status_code == 400 and "version" in r.text
            r = await c.post("/agent-releases/upload", headers=h, files=files, data={"os": "windows", "notes": "built on PC-01"})
            assert r.status_code == 201, r.text
            w = r.json()["data"]
            assert w["version"] == "9.2.0" and w["sha256"] == hashlib.sha256(EXE).hexdigest() and w["size"] == len(EXE) and w["is_current"] and w["source"] == "upload"
            assert os.path.isfile(R.store_path("windows", "9.2.0", "window_agent.exe"))
            r = await c.post("/agent-releases/upload", headers=h, files={"file": ("window_agent.exe", io.BytesIO(EXE), "application/octet-stream")}, data={"os": "windows", "version": "9.2.0"})
            assert r.status_code == 409
            # v9.3.2: the file vanished (pre-9.3.1 container volume) -> the row says missing, the same version can be uploaded again
            os.remove(R.store_path("windows", "9.2.0", "window_agent.exe"))
            r = await c.get("/agent-releases", headers=h)
            assert [x for x in r.json()["data"]["releases"] if x["id"] == w["id"]][0]["present"] is False
            r = await c.post("/agent-releases/upload", headers=h, files={"file": ("window_agent.exe", io.BytesIO(EXE), "application/octet-stream")}, data={"os": "windows", "version": "9.2.0"})
            assert r.status_code == 201 and r.json()["data"]["id"] == w["id"] and r.json()["data"]["is_current"] and r.json()["data"]["present"], r.text
            assert os.path.isfile(R.store_path("windows", "9.2.0", "window_agent.exe"))
            # a second windows build, not current; set current; delete rules
            r = await c.post("/agent-releases/upload", headers=h, files={"file": ("window_agent.exe", io.BytesIO(EXE + b"2"), "application/octet-stream")},
                             data={"os": "windows", "version": "9.1.5", "set_current": "false"})
            assert r.status_code == 201 and r.json()["data"]["is_current"] is False
            w2 = r.json()["data"]["id"]
            r = await c.get("/agent-releases/latest?os=windows", headers=h)
            assert r.json()["data"]["windows"]["version"] == "9.2.0"
            assert (await c.delete(f"/agent-releases/{w['id']}", headers=h)).status_code == 409          # current
            assert (await c.delete(f"/agent-releases/{lin[0]['id']}", headers=h)).status_code == 409      # bundled
            assert (await c.post(f"/agent-releases/{w2}/current", headers=h)).status_code == 200
            r = await c.get("/agent-releases/latest", headers=h)
            assert r.json()["data"]["windows"]["version"] == "9.1.5" and r.json()["data"]["linux"]["version"] == bundled_version
            assert (await c.delete(f"/agent-releases/{w['id']}", headers=h)).status_code == 200
            assert not os.path.isfile(R.store_path("windows", "9.2.0", "window_agent.exe"))
            assert (await c.post(f"/agent-releases/{w['id']}/current", headers=h)).status_code == 404

            # one-time download token
            async with get_async_session() as db:
                tok = await R.mint_token(db, w2, None, P + "w1")
                await db.commit()
            assert (await c.get(f"/agent-releases/{w2}/download")).status_code == 403
            assert (await c.get(f"/agent-releases/{w2}/download", headers={"X-Update-Token": "nope"})).status_code == 403
            r = await c.get(f"/agent-releases/{w2}/download", headers={"X-Update-Token": tok})
            assert r.status_code == 200 and r.content == EXE + b"2"
            assert (await c.get(f"/agent-releases/{w2}/download?token={tok}")).status_code == 403     # used
            async with get_async_session() as db:                                                  # wrong release
                tok2 = await R.mint_token(db, w2 + 1000, None, None); await db.commit()
            assert (await c.get(f"/agent-releases/{w2}/download", headers={"X-Update-Token": tok2})).status_code == 403
            # the download never needs a login, everything else does
            assert (await c.get("/agent-releases")).status_code in (401, 403)

            # fleet + /get-agents
            r = await c.get("/agent-releases/fleet", headers=h)
            f = r.json()["data"]
            assert f["current"]["linux"]["version"] == bundled_version and f["current"]["windows"]["version"] == "9.1.5"
            assert P + "l1" in f["outdated_agents"] and P + "l4" not in f["outdated_agents"] and f["unknown"] >= 1
            assert any(x["version"] == "9.0.0" and x["count"] >= 4 for x in f["by_os"]["linux"])
            r = await c.get("/get-agents", headers=h)
            ag = {a["agent_name"]: a for a in r.json()["data"]["agents"]}
            assert ag[P + "l1"]["agent_version"] == "9.0.0" and ag[P + "l1"]["update_available"] is True and ag[P + "l1"]["update_state"] is None
            assert ag[P + "l4"]["update_available"] is False and ag[P + "l5"]["update_available"] is False
            # audit rows
            from models.audit_log_model import AuditLogs
            async with get_async_session() as db:
                acts = [a.action for a in (await db.execute(select(AuditLogs).where(AuditLogs.actor_email == "upd-test@example.com"))).scalars().all()]
            assert {"agent_release.upload", "agent_release.set_current", "agent_release.delete"} <= set(acts)
        finally:
            await c.aclose()
    asyncio.run(go())


def test_batches_loop_and_controls():
    async def go():
        from main import app
        from db.db import get_async_session
        from agent_updates import releases as R, service as S
        from sqlalchemy import select
        from models.security_alert_model import SecurityAlerts
        from models.audit_log_model import AuditLogs
        await _clean()
        g1, g2 = await _seed()
        h = _tok()
        async with get_async_session() as db:
            await R.register_bundled(db)
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        send = FakeSend()
        try:
            # ── preview + skips ─────────────────────────────────────────
            r = await c.post("/agent-updates/batches", headers=h, json={"all": True, "preview": True})
            p = r.json()["data"]
            by = {a["agent_name"]: a for a in p["agents"]}
            assert by[P + "l4"]["skip"].startswith("already on") and by[P + "w1"]["skip"] == "no windows release on the server"
            assert by[P + "l1"]["skip"] is None and by[P + "l5"]["skip"] is None and "linux" in p["releases"]
            assert (await c.post("/agent-updates/batches", headers=_tok("analyst"), json={"all": True})).status_code == 403
            assert (await c.post("/agent-updates/batches", headers=h, json={})).status_code == 400
            assert (await c.post("/agent-updates/batches", headers=h, json={"agents": ["no-such-agent"]})).status_code == 400

            # ── group batch: concurrency 1, offline agent waits ─────────
            r = await c.post("/agent-updates/batches", headers=h, json={"group_ids": [g1], "concurrency": 1, "name": "web group"})
            assert r.status_code == 201, r.text
            b1 = r.json()["data"]
            assert b1["counts"]["total"] == 3 and b1["counts"]["queued"] == 3 and b1["state"] == "queued"
            await S.tick(send=send); await _settle(S)
            j = await _jobs(b1["id"])
            assert send.calls and len(send.calls) == 1                                  # one at a time
            name, cmd, args = send.calls[0]
            assert cmd == "agent_update" and args["version"] == args["version"] and args["url"].endswith(f"/api/v1/agent-releases/{args['url'].rsplit('/', 2)[1]}/download")
            assert args["sha256"] and args["size"] > 0 and args["token"] and args["job_id"] == j[name].id and "http" in args["url"]
            assert j[name].state == "restarting" and any(s["step"] == "verified" for s in j[name].steps)
            assert (await _batch(b1["id"])).state == "running"
            # the token sent is usable exactly once
            r = await c.get(args["url"].split("/api/v1")[1], headers={"X-Update-Token": args["token"]})
            assert r.status_code == 200 and len(r.content) == args["size"]
            assert (await c.get(args["url"].split("/api/v1")[1], headers={"X-Update-Token": args["token"]})).status_code == 403
            # progress event from the agent
            await S.handle_progress(name, {"job_id": j[name].id, "step": "installing", "detail": "helper started", "timestamp": "2026-11-05T10:00:00Z"})
            j = await _jobs(b1["id"])
            assert j[name].state == "restarting" and j[name].steps[-1]["step"] == "installing"     # a later state is kept
            await S.handle_progress("someone-else", {"job_id": j[name].id, "step": "failed", "detail": "spoof"})
            assert (await _jobs(b1["id"]))[name].state == "restarting"
            # still restarting → no new send (slot taken)
            await S.tick(send=send); await _settle(S)
            assert len(send.calls) == 1
            # the agent comes back and reports the new version → done, next agent sent
            await _agent(name, agent_version=args["version"], last_seen_at=datetime.now(timezone.utc) + timedelta(seconds=1))
            await S.tick(send=send); await _settle(S)
            j = await _jobs(b1["id"])
            assert j[name].state == "done" and j[name].finished_at and "reports" in j[name].steps[-1]["detail"]
            assert len(send.calls) == 2
            second = send.calls[1][0]
            assert second != name and second != P + "l3"                                   # l3 is offline
            # /get-agents shows the state
            r = await c.get("/get-agents", headers=h)
            ag = {a["agent_name"]: a for a in r.json()["data"]["agents"]}
            assert ag[name]["update_state"] == "done" and ag[name]["update_available"] is False and ag[second]["update_state"] == "restarting"
            # second agent: helper rolled back (reported in its status ping)
            await _agent(second, agent_version="9.0.0", last_seen_at=datetime.now(timezone.utc) + timedelta(seconds=2),
                         update_report={"failed": args["version"], "ok": None, "reason": "new agent did not connect within 90s — rolled back",
                                        "log": "2026-11-05 10:00:00 === update\n... rolling back", "at": (datetime.now(timezone.utc) + timedelta(seconds=2)).isoformat()})
            await S.tick(send=send); await _settle(S)
            j = await _jobs(b1["id"])
            assert j[second].state == "rolled_back" and "rolled back" in j[second].error and "rolling back" in j[second].helper_log
            # offline agent: waits, then offline after 24 h
            assert j[P + "l3"].state == "queued"
            async with get_async_session() as db:
                from models.agent_update_model import AgentUpdateJobs
                jj = await db.get(AgentUpdateJobs, j[P + "l3"].id)
                jj.created_at = datetime.now(timezone.utc) - timedelta(hours=25)
                await db.commit()
            await S.tick(send=send); await _settle(S)
            j = await _jobs(b1["id"])
            b = await _batch(b1["id"])
            assert j[P + "l3"].state == "offline" and b.state == "done" and b.finished_at
            assert b.counts == {"total": 3, "queued": 0, "active": 0, "done": 1, "failed": 0, "rolled_back": 1, "offline": 1, "skipped": 0, "cancelled": 0}
            # one alert for the batch
            async with get_async_session() as db:
                al = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "AGENT-UPDATE-FAILED"))).scalars().all()
            assert len(al) == 1 and al[0].entity == f"batch-{b1['id']}" and second in al[0].detail and al[0].agent_name == second
            r = await c.get(f"/agent-updates/batches/{b1['id']}", headers=h)
            d = r.json()["data"]
            assert d["state"] == "done" and len(d["jobs"]) == 3 and {x["state"] for x in d["jobs"]} == {"done", "rolled_back", "offline"}
            assert all(x["elapsed_s"] is not None for x in d["jobs"] if x["state"] != "offline")
            r = await c.get(f"/agent-updates/agents/{second}", headers=h)
            d = r.json()["data"]
            assert d["jobs"][0]["state"] == "rolled_back" and d["update_report"]["failed"] == args["version"] and d["update_available"] is True

            # ── retry the rolled-back agent → new one-agent batch (old one is done) ──
            send.answers[second] = {"result": {"success": False, "refused": True, "error": "refusing downgrade from 9.5.0 to 9.1.0 (allow_downgrade not set)"}}
            r = await c.post(f"/agent-updates/agents/{second}/retry", headers=h)
            assert r.status_code == 201, r.text
            rb = r.json()["data"]["batch_id"]
            assert rb != b1["id"]
            await S.tick(send=send); await _settle(S)
            j = await _jobs(rb)
            assert j[second].state == "failed" and "downgrade" in j[second].error
            assert (await c.post(f"/agent-updates/agents/{P + 'l4'}/retry", headers=h)).status_code == 409        # already on it

            # ── all + stop_after_failures 1, no reply / MQTT error, cancel ──
            send.calls.clear()
            send.answers = {P + "l5": None, P + "l6": RuntimeError("MQTT error: broker down")}
            r = await c.post("/agent-updates/batches", headers=h, json={"all": True, "os": "linux", "concurrency": 10, "stop_after_failures": 1})
            assert r.status_code == 201, r.text
            b2 = r.json()["data"]
            st = {x["agent_name"]: x for x in b2["jobs"]}
            assert st[P + "l4"]["state"] == "skipped" and st[P + "l1"]["state"] == "skipped" and st[P + "l5"]["state"] == "queued" and P + "w1" not in st
            # pause before anything is sent
            assert (await c.post(f"/agent-updates/batches/{b2['id']}/pause", headers=h)).status_code == 200
            await S.tick(send=send); await _settle(S)
            assert send.calls == []
            assert (await c.post(f"/agent-updates/batches/{b2['id']}/pause", headers=h)).status_code == 409
            assert (await c.post(f"/agent-updates/batches/{b2['id']}/resume", headers=h)).status_code == 200
            await S.tick(send=send); await _settle(S)
            j = await _jobs(b2["id"])
            assert j[P + "l5"].state == "failed" and "no answer" in j[P + "l5"].error
            assert j[P + "l6"].state == "failed" and "MQTT error" in j[P + "l6"].error
            await S.tick(send=send); await _settle(S)
            b = await _batch(b2["id"])
            j = await _jobs(b2["id"])
            assert b.state == "stopped" and "failure" in b.error and j[P + "l3"].state == "skipped" and b.finished_at
            # the verify timeout: a job restarting for > 10 min fails with the helper log it has
            send.answers = {}
            await _agent(P + "l1", agent_version="9.0.0", update_report=None)
            r = await c.post("/agent-updates/batches", headers=h, json={"agents": [P + "l1"], "allow_downgrade": True, "release_ids": {}})
            assert r.status_code == 201, r.text
            b3 = r.json()["data"]["id"]
            await S.tick(send=send); await _settle(S)
            async with get_async_session() as db:
                from models.agent_update_model import AgentUpdateJobs
                jj = (await db.execute(select(AgentUpdateJobs).where(AgentUpdateJobs.batch_id == b3))).scalars().first()
                assert jj.state == "restarting"
                jj.last_event_at = datetime.now(timezone.utc) - timedelta(minutes=11); jj.sent_at = jj.last_event_at
                await db.commit()
            await S.tick(send=send); await _settle(S)
            jj = list((await _jobs(b3)).values())[0]
            assert jj.state == "failed" and "within 10 minutes" in jj.error and "9.0.0" in jj.error
            # cancel: queued → cancelled, running finish
            send.answers = {}
            await _agent(P + "l2", agent_version="9.0.0", update_report=None)
            r = await c.post("/agent-updates/batches", headers=h, json={"agents": [P + "l2", P + "l6"], "concurrency": 1, "start_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()})
            b4 = r.json()["data"]["id"]
            await S.tick(send=send); await _settle(S)
            assert (await _batch(b4)).state == "queued"                                      # maintenance window not open
            async with get_async_session() as db:
                from models.agent_update_model import AgentUpdateBatches
                bb = await db.get(AgentUpdateBatches, b4); bb.start_at = datetime.now(timezone.utc) - timedelta(minutes=1); await db.commit()
            await S.tick(send=send); await _settle(S)
            j = await _jobs(b4)
            assert j[P + "l2"].state == "restarting" and j[P + "l6"].state == "queued"
            assert (await c.post(f"/agent-updates/batches/{b4}/cancel", headers=h)).status_code == 200
            j = await _jobs(b4)
            assert j[P + "l6"].state == "cancelled" and j[P + "l2"].state == "restarting"
            await _agent(P + "l2", agent_version=args["version"], last_seen_at=datetime.now(timezone.utc) + timedelta(seconds=3))
            await S.tick(send=send); await _settle(S)
            b = await _batch(b4); j = await _jobs(b4)
            assert b.state == "cancelled" and b.finished_at and j[P + "l2"].state == "done"
            # the reply is lost (agent restarted first) but its status ping reports the new version → done
            send.answers = {P + "l6": "slow"}
            await _agent(P + "l6", agent_version="9.0.0", update_report=None)
            r = await c.post("/agent-updates/batches", headers=h, json={"agents": [P + "l6"]})
            b5 = r.json()["data"]["id"]
            await S.tick(send=send)                                                       # sent, reply pending
            j = await _jobs(b5)
            assert j[P + "l6"].state == "sent"
            await S.handle_progress(P + "l6", {"job_id": j[P + "l6"].id, "step": "installing", "detail": "helper started"})
            await _agent(P + "l6", agent_version=args["version"], last_seen_at=datetime.now(timezone.utc) + timedelta(seconds=5))
            await S.tick(send=send)
            j = await _jobs(b5)
            assert j[P + "l6"].state == "done"
            await _settle(S)                                                              # the late "no reply" must not undo it
            assert (await _jobs(b5))[P + "l6"].state == "done" and (await _batch(b5)).state == "done"
            r = await c.get("/agent-updates/batches", headers=h)
            assert [x["id"] for x in r.json()["data"]][:1] == [b5]
            async with get_async_session() as db:
                acts = [a.action for a in (await db.execute(select(AuditLogs).where(AuditLogs.actor_email == "upd-test@example.com"))).scalars().all()]
            assert {"agent_update.batch_create", "agent_update.batch_pause", "agent_update.batch_resume", "agent_update.batch_cancel", "agent_update.retry"} <= set(acts)
        finally:
            await c.aclose()
    asyncio.run(go())


def test_failure_reason_explains_pre_911_agents():
    """An old agent's "unsupported command" reply becomes the reinstall-once instruction; other errors pass through."""
    from agent_updates import service as S
    assert S.failure_reason({"error": "unsupported command 'agent_update' (category None)"}) == S.NO_SELF_UPDATE
    assert "9.1.1" in S.NO_SELF_UPDATE and "by hand" in S.NO_SELF_UPDATE
    assert S.failure_reason({"error": "refusing downgrade"}) == "refusing downgrade"
    assert S.failure_reason({}) == "the agent refused"


def test_windows_pre_921_is_skipped_with_the_reason():
    """plan(): a Windows agent reporting < 9.2.1 is skipped with the charmap explanation; 9.2.1 is not."""
    from agent_updates import service as S
    from db.db import get_async_session
    from models.agent_model import Agents
    from models.agent_update_model import AgentReleases
    from sqlalchemy import delete

    async def go():
        async with get_async_session() as db:
            for n in (P + "w911", P + "w921"):
                await db.execute(delete(Agents).where(Agents.agent_name == n))
            await db.execute(delete(AgentReleases).where(AgentReleases.os == "windows", AgentReleases.version == "9.9.9"))
            db.add(Agents(agent_name=P + "w911", os="Windows 11", is_active=True, agent_version="9.1.1"))
            db.add(Agents(agent_name=P + "w921", os="Windows 11", is_active=True, agent_version="9.2.1"))
            rel = AgentReleases(os="windows", version="9.9.9", file_name="window_agent.exe", path="/nope", size=10, sha256="0" * 64, is_current=True)
            db.add(rel)
            await db.commit()
            pl = await S.plan(db, {"kind": "agents", "agents": [P + "w911", P + "w921"]}, {"windows": rel.id})
            by = {i["agent_name"]: i for i in pl["agents"]}
            assert by[P + "w911"]["skip"] == S.WIN_PRE_921 and "charmap" in S.WIN_PRE_921
            assert by[P + "w921"]["skip"] is None
            await db.execute(delete(AgentReleases).where(AgentReleases.id == rel.id))
            for n in (P + "w911", P + "w921"):
                await db.execute(delete(Agents).where(Agents.agent_name == n))
            await db.commit()
    asyncio.new_event_loop().run_until_complete(go())


def test_job_log_text_and_fetch(monkeypatch):
    """job_log_text() lists header, steps, helper log and report; fetch_agent_log() stores the agent's apply.log."""
    from agent_updates import service as S
    from db.db import get_async_session
    from models.agent_model import Agents
    from models.agent_update_model import AgentUpdateJobs, AgentUpdateBatches
    from sqlalchemy import delete

    async def go():
        async with get_async_session() as db:
            await db.execute(delete(Agents).where(Agents.agent_name == P + "logx"))
            a = Agents(agent_name=P + "logx", os="linux", is_active=True, agent_version="9.2.1",
                       update_report={"ok": True, "version": "9.2.1", "log": "helper: swapped binary"})
            b = AgentUpdateBatches(name="log test", scope={"kind": "agents"}, state="done", created_by="t")
            db.add_all([a, b]); await db.flush()
            j = AgentUpdateJobs(batch_id=b.id, agent_name=P + "logx", from_version="9.1.1", to_version="9.2.1", release_id=1,
                                state="done", steps=[{"t": "2026-11-05T10:00:00+00:00", "step": "sent", "detail": "server: agent_update 9.2.1 sent"}])
            db.add(j); await db.commit()
            text = S.job_log_text(j, b, a)
            assert f"job #{j.id}" in text and "from 9.1.1 to 9.2.1" in text and "server: agent_update 9.2.1 sent" in text
            assert "apply.log from the report:" in text and "helper: swapped binary" in text

            async def fake(agent_name, command, args=None, timeout=None):
                assert command == "agent_update_status"
                return {"result": {"in_progress": False, "marker_ok": True, "apply_log": "line1\nline2"}}
            res = await S.fetch_agent_log(db, j, send=fake)
            assert res["marker_ok"] is True and j.helper_log == "line1\nline2"
            assert j.steps[-1]["step"] == "status" and "marker_ok" in j.steps[-1]["detail"]
            assert "update helper log (apply.log on the machine):\nline1\nline2" in S.job_log_text(j, b, a)
            await db.execute(delete(AgentUpdateJobs).where(AgentUpdateJobs.id == j.id))
            await db.execute(delete(AgentUpdateBatches).where(AgentUpdateBatches.id == b.id))
            await db.execute(delete(Agents).where(Agents.agent_name == P + "logx"))
            await db.commit()
    asyncio.new_event_loop().run_until_complete(go())


def test_new_installs_get_the_current_release():
    """GET /binaries/window_agent.exe serves the release marked current (uploaded under Agent updates), and the
    bundled linux_agent when no Linux release points elsewhere."""
    from main import app
    from db.db import get_async_session
    from models.agent_update_model import AgentReleases
    from sqlalchemy import delete, update

    async def go():
        async with get_async_session() as db:
            await db.execute(update(AgentReleases).where(AgentReleases.os == "windows").values(is_current=False))
            await db.execute(delete(AgentReleases).where(AgentReleases.os == "windows", AgentReleases.version == "9.8.7"))
            d = tempfile.mkdtemp(prefix="rel-")
            path = os.path.join(d, "window_agent.exe")
            with open(path, "wb") as fh:
                fh.write(EXE)
            rel = AgentReleases(os="windows", version="9.8.7", file_name="window_agent.exe", path=path, size=len(EXE),
                                sha256=hashlib.sha256(EXE).hexdigest(), is_current=True)
            db.add(rel); await db.commit(); rid = rel.id
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            r = await c.get("/binaries/window_agent.exe")
            assert r.status_code == 200 and r.content == EXE
        finally:
            await c.aclose()
            async with get_async_session() as db:
                await db.execute(delete(AgentReleases).where(AgentReleases.id == rid))
                await db.commit()
    asyncio.new_event_loop().run_until_complete(go())
