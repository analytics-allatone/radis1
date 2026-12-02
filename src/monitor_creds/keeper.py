"""Database inspectors come back after an agent restart (v9.5.1).

The agent keeps its running inspectors in memory only: after a restart (an agent upgrade, a reboot,
a service restart) every DB inspector is gone until someone saves the credential again or starts it in
the services panel. DB health → Sessions then says "the agent has no running inspector", Kill session
answers "not configured on this agent" and APM stops polling the database.

This loop, every CHECK_S, for each agent seen in the last ONLINE_S that has active inspector
credentials: asks the agent what it runs (`list_threads`, every agent version) and starts each active
inspector that is neither running nor paused on the agent (a hand-paused inspector stays paused).
A start that fails (wrong password, database down) is retried after RETRY_S, not every minute.
Credentials saved before 9.3 as a one-way hash cannot be started (the agent needs the password).

MONITOR_KEEPER=0 turns the loop off. restore_agent() is also behind
POST /monitor-credentials/restore (DB health → Sessions → Start the inspector now).
"""
from __future__ import annotations

import asyncio
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select

CHECK_S = 60
ONLINE_S = 180
RETRY_S = 600
LOCK_KEY = 0x6B656570          # "keep"
_failed: Dict[tuple, float] = {}  # (agent, service) -> monotonic time of the last failed start
_state: Dict[str, Any] = {"ticks": 0, "last_error": None, "started": 0}


def inspector_rows(rows) -> list:
    """The active rows whose technology has a live inspector and whose password the agent can use."""
    from monitor_creds import catalog as CAT
    from monitor_creds import service as SVC
    out = []
    for r in rows:
        if not r.is_active or not r.agent_name or SVC.is_legacy_hash(r.password_enc):
            continue
        tech = (r.extra or {}).get("technology") or CAT.technology_for(r.engine) or r.engine
        if (CAT.BY_KEY.get(tech) or {}).get("inspector"):
            out.append(r)
    return out


def missing(rows, threads: Optional[dict]) -> list:
    """Rows not running and not paused on the agent (threads = the agent's list_threads answer)."""
    have = set((threads or {}).get("running") or []) | set((threads or {}).get("paused") or [])
    return [r for r in rows if r.service_name not in have]


async def restore_agent(db, agent_name: str, *, force: bool = False, only: Optional[str] = None) -> Dict[str, Any]:
    """Starts the agent's active inspectors that are not running (or paused) on it. force=True ignores
    the retry back-off (the console button); `only` limits it to one service name. Returns
    {reachable, running, started: [...], failed: [{service_name, reason}], skipped: [...]}."""
    from api.v1.monitor_credentials_api import _start_monitor
    from models.credential_model import CredentialStorage
    from monitor_creds import service as SVC
    from utils import mqtt_utils
    q = select(CredentialStorage).where(CredentialStorage.agent_name == agent_name)
    if only:
        q = q.where(CredentialStorage.service_name == only)
    rows = inspector_rows((await db.execute(q)).scalars().all())
    out: Dict[str, Any] = {"agent_name": agent_name, "reachable": False, "running": [], "started": [], "failed": [], "skipped": []}
    if not rows:
        return out
    reply = await mqtt_utils.mqtt_request(agent_name=agent_name, command="list_threads", args={}, timeout=10.0)
    threads = reply.get("result") if isinstance(reply, dict) and isinstance(reply.get("result"), dict) else reply
    if not isinstance(threads, dict) or "running" not in threads:
        return out
    out["reachable"] = True
    out["running"] = sorted(threads.get("running") or [])
    now = time.monotonic()
    for r in missing(rows, threads):
        key = (agent_name, r.service_name)
        if not force and now - _failed.get(key, -1e9) < RETRY_S:
            out["skipped"].append(r.service_name)
            continue
        try:
            res = await _start_monitor(r, SVC.from_row(r))
        except Exception as e:  # noqa: BLE001  (a bad stored secret must not stop the others)
            res = {"started": False, "reason": f"{e.__class__.__name__}: {e}"[:300]}
        if res.get("started"):
            _failed.pop(key, None)
            out["started"].append(r.service_name)
            _state["started"] += 1
        else:
            _failed[key] = now
            out["failed"].append({"service_name": r.service_name, "reason": res.get("reason")})
    return out


async def tick() -> List[dict]:
    """One pass over the agents seen in the last ONLINE_S that have active inspector credentials."""
    from db.db import AsyncSessionLocal
    from models.agent_model import Agents
    from models.credential_model import CredentialStorage
    from utils.audit import audit
    results = []
    async with AsyncSessionLocal() as db:
        names = {r.agent_name for r in inspector_rows((await db.execute(
            select(CredentialStorage).where(CredentialStorage.is_active.is_(True)))).scalars().all())}
        if not names:
            return results
        since = datetime.now(timezone.utc) - timedelta(seconds=ONLINE_S)
        online = {a for (a,) in (await db.execute(select(Agents.agent_name).where(
            Agents.agent_name.in_(names), Agents.last_seen_at >= since))).all()}
        for name in sorted(online):
            res = await restore_agent(db, name)
            if res["started"] or res["failed"]:
                results.append(res)
                try:
                    await audit(db, None, action="monitor.inspector.restore",
                                actor={"email": "system:inspector-keeper", "role": "system"}, target_type="agent",
                                target_id=name, detail={"started": res["started"], "failed": res["failed"]})
                except Exception as e:  # noqa: BLE001
                    print(f"[inspector-keeper] audit: {e}")
    return results


async def run() -> None:
    """Started at API startup (MONITOR_KEEPER=0 disables it)."""
    from db.locks import advisory_lock
    await asyncio.sleep(30)
    while True:
        try:
            async with advisory_lock(LOCK_KEY) as got:
                if got:
                    for r in await tick():
                        print(f"[inspector-keeper] {r['agent_name']}: started {r['started']} failed {[f['service_name'] for f in r['failed']]}")
            _state["ticks"] += 1
            _state["last_error"] = None
        except Exception as e:  # noqa: BLE001
            _state["last_error"] = f"{e.__class__.__name__}: {e}"
            print(f"[inspector-keeper] {e.__class__.__name__}: {e}")
        await asyncio.sleep(CHECK_S)
