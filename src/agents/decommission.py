"""Remove an agent from RADIS (v9.2.1) — Agents → full view → Remove.

What "remove" means here, in order:
1. optionally tell the agent (when it is online) to uninstall itself with the uninstaller its
   installer saved (`agent_uninstall`; agents 9.2.1+ — older ones answer "unsupported command" and
   the console shows the manual command from UNINSTALL.md instead);
2. revoke its broker account (Mosquitto dynamic security), so a copy that is still running cannot
   reconnect, and every unused enrollment token for that name;
3. delete its state rows — every table that has an `agent_name` column except the event / metric
   history (TimescaleDB hypertables in db.timescale), which is kept for forensics unless
   `purge_history=True`; then the `agents` row itself.
Everything is reported back per table so the admin sees exactly what went away.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from db.base import Base
import db.db  # noqa: F401  (registers every model)
from db.timescale import EVENT_TABLES, METRIC_TABLES
from models.agent_enrollment_model import AgentEnrollments
from models.agent_model import Agents

HISTORY_TABLES = frozenset(EVENT_TABLES) | frozenset(METRIC_TABLES)


def tables_with_agent_name() -> list[str]:
    """Every model table with an `agent_name` column, `agents` last."""
    out = [name for name, t in Base.metadata.tables.items() if "agent_name" in t.c and name != "agents"]
    return sorted(out)


def uninstaller_text(os_name: str | None) -> str | None:
    """The uninstaller for the agent's OS as served by /api/v1/scripts (sent with the command so agents
    installed before the installer saved one can still remove themselves)."""
    import os
    name = "uninstall-windows.ps1" if "win" in (os_name or "").lower() else "uninstall-linux.sh"
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts", name)
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return None


async def uninstall_on_machine(agent_name: str, keep_config: bool = False, timeout: float = 15.0,
                               os_name: str | None = None, send=None) -> dict[str, Any]:
    """Ask a running agent to uninstall itself. Returns {"sent", "ok", "detail", "kind"}; never raises.
    kind: ok | offline | old (no agent_uninstall command) | refused."""
    from utils.mqtt_utils import mqtt_request
    args: dict[str, Any] = {"keep_config": keep_config}
    script = uninstaller_text(os_name)
    if script:
        args["script"] = script
    try:
        res = await (send or mqtt_request)(agent_name=agent_name, command="agent_uninstall", args=args, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        return {"sent": True, "ok": False, "kind": "offline", "detail": f"could not reach the broker: {e}"}
    if not res:
        return {"sent": True, "ok": False, "kind": "offline", "detail": "no answer (offline)"}
    if isinstance(res.get("result"), dict):
        res = res["result"]
    if res.get("success"):
        return {"sent": True, "ok": True, "kind": "ok", "detail": f"uninstaller started on the machine ({res.get('uninstaller')})"}
    err = str(res.get("error") or "the agent refused")
    if "unsupported command" in err:
        return {"sent": True, "ok": False, "kind": "old",
                "detail": "this agent is older than 9.2.1 and cannot uninstall itself: upgrade it (Linux 9.1.1+) or run the "
                          "command from UNINSTALL.md on the machine"}
    return {"sent": True, "ok": False, "kind": "refused", "detail": err}


async def revoke_access(db: AsyncSession, agent_name: str) -> dict[str, Any]:
    """Delete the broker account (when dynamic security is on) and revoke unused enrollment tokens."""
    out: dict[str, Any] = {"broker": "skipped", "enrollments_revoked": 0}
    try:
        from utils import mqtt_dynsec
        await mqtt_dynsec.delete_agent(agent_name)
        out["broker"] = "deleted"
    except Exception as e:  # noqa: BLE001
        out["broker"] = f"not removed: {e}"
    rows = (await db.execute(select(AgentEnrollments).where(AgentEnrollments.agent_name == agent_name,
                                                           AgentEnrollments.used_at.is_(None),
                                                           AgentEnrollments.revoked.is_(False)))).scalars().all()
    for r in rows:
        r.revoked = True
    out["enrollments_revoked"] = len(rows)
    return out


async def delete_rows(db: AsyncSession, agent_name: str, purge_history: bool = False) -> dict[str, Any]:
    """Delete the agent's rows table by table; returns {"deleted": {table: n}, "kept_history": [tables]}."""
    deleted: dict[str, int] = {}
    kept: list[str] = []
    for name in tables_with_agent_name():
        if name in HISTORY_TABLES and not purge_history:
            kept.append(name)
            continue
        t = Base.metadata.tables[name]
        try:
            res = await db.execute(delete(t).where(t.c.agent_name == agent_name))
            n = res.rowcount if res.rowcount is not None and res.rowcount >= 0 else 0
        except Exception as e:  # noqa: BLE001   (a table that does not exist in this installation yet)
            await db.rollback()
            deleted[name] = 0
            print(f"[agents] remove {agent_name}: {name}: {e}")
            continue
        if n:
            deleted[name] = n
    res = await db.execute(delete(Agents).where(Agents.agent_name == agent_name))
    deleted["agents"] = res.rowcount or 0
    await db.commit()
    return {"deleted": deleted, "kept_history": kept}


async def finalize(db: AsyncSession, agent_name: str, purge_history: bool) -> dict[str, Any]:
    """Revoke access and delete the rows (the server half of a removal)."""
    out: dict[str, Any] = {"access": await revoke_access(db, agent_name)}
    out.update(await delete_rows(db, agent_name, purge_history=purge_history))
    return out


async def remove_agent(db: AsyncSession, agent_name: str, *, uninstall: bool, purge_history: bool,
                       keep_config: bool = False, force: bool = False, requested_by: str | None = None,
                       send=None) -> dict[str, Any]:
    """The whole removal; see the module docstring. Returns the report shown in the console.

    v9.3: when the uninstall cannot be delivered now (offline, or an agent too old for the command)
    and `force` is not set, the agent is NOT deleted: it is marked `decommission = {"state": "pending"}`
    and keeps its broker account, so `process_pending()` can uninstall it the moment it reconnects and
    then finish the removal. `report["pending"] = True` in that case."""
    report: dict[str, Any] = {"agent_name": agent_name, "pending": False}
    row = (await db.execute(select(Agents).where(Agents.agent_name == agent_name))).scalars().one_or_none()
    os_name = row.os if row is not None else None
    if uninstall:
        res = await uninstall_on_machine(agent_name, keep_config=keep_config, os_name=os_name, send=send)
        report["uninstall"] = res
        if res["ok"] and not force and row is not None:
            # v9.3.5: "uninstaller started" is not "uninstalled" - keep the agent until it really stops answering
            row.decommission = {"state": "uninstalling", "requested_at": datetime.now(timezone.utc).isoformat(),
                                "started_at": datetime.now(timezone.utc).isoformat(), "requested_by": requested_by,
                                "purge_history": bool(purge_history), "keep_config": bool(keep_config),
                                "tries": 1, "detail": res["detail"], "kind": "ok"}
            await db.commit()
            report["pending"] = True
            report["verifying"] = True
            return report
        if not res["ok"] and not force and row is not None:
            row.decommission = {"state": "pending" if res.get("kind") in ("offline", "old") else "manual",
                                "requested_at": datetime.now(timezone.utc).isoformat(), "requested_by": requested_by,
                                "purge_history": bool(purge_history), "keep_config": bool(keep_config),
                                "tries": 1, "detail": res["detail"], "kind": res.get("kind")}
            await db.commit()
            report["pending"] = True
            return report
    report.update(await finalize(db, agent_name, purge_history))
    return report


async def cancel_pending(db: AsyncSession, agent_name: str) -> bool:
    """Keep the agent after all: clear a pending removal. False when none was pending."""
    row = (await db.execute(select(Agents).where(Agents.agent_name == agent_name))).scalars().one_or_none()
    if row is None or not row.decommission:
        return False
    row.decommission = None
    await db.commit()
    return True


UNINSTALL_VERIFY_SECONDS = 300    # the agent must stop answering within this time after "uninstaller started"


async def _still_answering(agent_name: str, send=None) -> bool:
    """One cheap ping (the status command every agent has)."""
    from utils.mqtt_utils import mqtt_request
    try:
        res = await (send or mqtt_request)(agent_name=agent_name, command="agent_update_status", args={}, timeout=8)
    except Exception:  # noqa: BLE001
        return False
    return bool(res)


async def process_pending(db: AsyncSession, send=None, now=None) -> list[dict[str, Any]]:
    """Called from the status loop.
    * state "pending": the agent could not be reached / was too old - when it is online, send agent_uninstall;
      on "started" move to "uninstalling".
    * state "uninstalling": the uninstaller was started - when the agent stops answering, finish the removal
      (revoke access, delete rows, audit); if it still answers after UNINSTALL_VERIFY_SECONDS, the uninstaller
      did not get through (e.g. killed with the service by an agent older than 9.3.5): state "manual" with the
      reason, the agent stays listed.
    Returns what was done."""
    done: list[dict[str, Any]] = []
    now = now or datetime.now(timezone.utc)
    rows = (await db.execute(select(Agents).where(Agents.decommission.isnot(None)))).scalars().all()
    for row in rows:
        d = dict(row.decommission or {})
        state = d.get("state")
        if state == "pending" and row.is_active:
            res = await uninstall_on_machine(row.agent_name, keep_config=bool(d.get("keep_config")), os_name=row.os, send=send)
            d.update(tries=int(d.get("tries") or 0) + 1, last_try=now.isoformat(), detail=res["detail"], kind=res.get("kind"))
            if res["ok"]:
                d.update(state="uninstalling", started_at=now.isoformat())
            elif res.get("kind") == "refused":
                d["state"] = "manual"
            row.decommission = d
            await db.commit()
            done.append({"agent_name": row.agent_name, "completed": False, "uninstall": res})
        elif state == "uninstalling":
            started = d.get("started_at")
            try:
                started_at = datetime.fromisoformat(started) if started else now
            except ValueError:
                started_at = now
            if now - started_at < timedelta(seconds=20):
                continue                                   # give the uninstaller time to stop the service
            if not await _still_answering(row.agent_name, send=send):
                name, purge = row.agent_name, bool(d.get("purge_history"))
                rep = await finalize(db, name, purge)
                try:
                    from utils.audit import audit
                    await audit(db, None, action="agent.remove.completed", actor={"email": "system"}, target_type="agent",
                                target_id=name, detail={"deleted": rep.get("deleted"), "requested_by": d.get("requested_by")})
                except Exception as e:  # noqa: BLE001
                    print(f"[agents] audit of the completed removal of {name} failed: {e}")
                done.append({"agent_name": name, "completed": True,
                             "uninstall": {"ok": True, "detail": "the agent stopped - removal completed"}})
            elif now - started_at > timedelta(seconds=UNINSTALL_VERIFY_SECONDS):
                old = row.agent_version or "unknown"
                d.update(state="manual", kind="still_running",
                         detail=(f"the uninstaller was started but the agent (version {old}) is still running after "
                                 f"{UNINSTALL_VERIFY_SECONDS // 60} min - agents before 9.3.5 (Linux) / 9.3.4 (Windows) "
                                 "run it inside their own service, which stops it. Upgrade the agent and press Remove "
                                 "again, or run the command from UNINSTALL.md on the machine, then Remove now."))
                row.decommission = d
                await db.commit()
                done.append({"agent_name": row.agent_name, "completed": False, "uninstall": {"ok": False, "detail": d["detail"]}})
    return done
