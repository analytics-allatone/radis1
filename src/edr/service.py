"""v9.19.0 - EDR response: host isolation and file quarantine (the console side of the two agent actions).

Nothing here ever raises to the caller for an offline or refusing agent: it records what happened (including "the
agent did not answer") and returns the row, exactly like the kill / trace actions do.
"""
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from models.edr_model import IsolationState, QuarantinedFiles
from models.response_model import ResponseActions

UTC = timezone.utc
ISOLATE_TIMEOUT = 45.0
QUARANTINE_TIMEOUT = 120.0


def now():
    return datetime.now(UTC)


def _unwrap(reply) -> Optional[dict]:
    if reply is None:
        return None
    if isinstance(reply, dict) and "result" in reply and isinstance(reply["result"], dict):
        return reply["result"]
    return reply if isinstance(reply, dict) else None


async def _record_action(db: AsyncSession, *, kind: str, agent_name: str, actor: str, target: dict, label: str,
                         reason: Optional[str], result: str, summary: str, detail: Optional[dict]) -> ResponseActions:
    row = ResponseActions(kind=kind[:16], agent_name=agent_name, actor=actor, target=target, target_label=label[:512],
                          reason=reason, result=result, summary=(summary or "")[:2000], detail=detail or {})
    db.add(row)
    await db.flush()
    return row


async def isolation_row(db: AsyncSession, agent_name: str) -> IsolationState:
    row = (await db.execute(select(IsolationState).where(IsolationState.agent_name == agent_name))).scalars().first()
    if row is None:
        row = IsolationState(agent_name=agent_name, isolated=False)
        db.add(row)
        await db.flush()
    return row


def isolation_view(row: IsolationState) -> dict:
    return {"agent_name": row.agent_name, "isolated": bool(row.isolated), "reason": row.reason, "allow": row.allow or [],
            "allowed_effective": row.allowed_effective, "auto_release_at": _iso(row.auto_release_at),
            "isolated_by": row.isolated_by, "isolated_at": _iso(row.isolated_at), "released_by": row.released_by,
            "released_at": _iso(row.released_at), "last_result": row.last_result, "last_error": row.last_error,
            "updated_at": _iso(row.updated_at)}


def _iso(t) -> Optional[str]:
    return t.isoformat() if t else None


async def isolate(db: AsyncSession, *, agent_name: str, allow: list, auto_release_minutes: Optional[int], reason: Optional[str],
                  actor: str, mqtt_request) -> IsolationState:
    """Cut all of the machine's traffic except the RADIS channel. Records the outcome; never raises for an offline agent."""
    row = await isolation_row(db, agent_name)
    row.allow = allow or []
    args = {"mode": "isolate", "allow": allow or [], "reason": reason}
    if auto_release_minutes:
        args["auto_release_minutes"] = int(auto_release_minutes)
    reply = _unwrap(await mqtt_request(agent_name, "isolate_host", args, timeout=ISOLATE_TIMEOUT))
    if reply is None:
        row.last_result, row.last_error = "offline", "the agent did not answer (offline, paused, or older than 9.19)"
        await _record_action(db, kind="isolate", agent_name=agent_name, actor=actor, target={"allow": allow}, label=f"isolate {agent_name}",
                             reason=reason, result="offline", summary=row.last_error, detail=None)
        return row
    ok = bool(reply.get("isolated"))
    row.isolated, row.last_detail = ok, reply
    row.last_result = "ok" if ok else "failed"
    row.last_error = None if ok else (reply.get("error") or "the firewall change did not take effect")
    row.allowed_effective = (reply.get("allowed") or {}).get("all") if isinstance(reply.get("allowed"), dict) else reply.get("allowed")
    row.auto_release_at = _parse(reply.get("auto_release_at"))
    if ok:
        row.reason, row.isolated_by, row.isolated_at = reason, actor, now()
    summary = "isolated" if ok else f"isolation failed: {row.last_error}"
    await _record_action(db, kind="isolate", agent_name=agent_name, actor=actor, target={"allow": allow, "auto_release_minutes": auto_release_minutes},
                         label=f"isolate {agent_name}", reason=reason, result=row.last_result, summary=summary, detail=reply)
    return row


async def release(db: AsyncSession, *, agent_name: str, reason: Optional[str], actor: str, mqtt_request) -> IsolationState:
    row = await isolation_row(db, agent_name)
    reply = _unwrap(await mqtt_request(agent_name, "isolate_host", {"mode": "release", "reason": reason}, timeout=ISOLATE_TIMEOUT))
    if reply is None:
        row.last_result, row.last_error = "offline", "the agent did not answer; it stays isolated until it does"
        await _record_action(db, kind="isolate", agent_name=agent_name, actor=actor, target={"release": True}, label=f"release {agent_name}",
                             reason=reason, result="offline", summary=row.last_error, detail=None)
        return row
    still = bool(reply.get("isolated"))
    row.isolated, row.last_detail = still, reply
    row.last_result = "ok" if not still else "failed"
    row.last_error = None if not still else (reply.get("error") or "the host is still isolated")
    if not still:
        row.released_by, row.released_at, row.auto_release_at = actor, now(), None
    await _record_action(db, kind="isolate", agent_name=agent_name, actor=actor, target={"release": True}, label=f"release {agent_name}",
                         reason=reason, result=row.last_result, summary="released" if not still else row.last_error, detail=reply)
    return row


def _parse(s) -> Optional[datetime]:
    if not s:
        return None
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None


# ── quarantine ───────────────────────────────────────────────────────────────
def quarantine_view(row: QuarantinedFiles) -> dict:
    return {"id": row.id, "agent_name": row.agent_name, "quarantine_id": row.quarantine_id, "original_path": row.original_path,
            "file_name": row.file_name, "sha256": row.sha256, "size_bytes": row.size_bytes, "permissions": row.permissions,
            "owner": row.owner, "status": row.status, "reason": row.reason, "from_alert_id": row.from_alert_id,
            "quarantined_by": row.quarantined_by, "quarantined_at": _iso(row.quarantined_at), "restored_by": row.restored_by,
            "restored_at": _iso(row.restored_at), "last_error": row.last_error}


async def quarantine(db: AsyncSession, *, agent_name: str, path: str, sha256: Optional[str], reason: Optional[str],
                     from_alert_id: Optional[int], actor: str, mqtt_request) -> tuple[Optional[QuarantinedFiles], dict]:
    args = {"mode": "quarantine", "path": path, "reason": reason}
    if sha256:
        args["sha256"] = sha256.lower()
    reply = _unwrap(await mqtt_request(agent_name, "quarantine_file", args, timeout=QUARANTINE_TIMEOUT))
    if reply is None:
        await _record_action(db, kind="quarantine", agent_name=agent_name, actor=actor, target={"path": path}, label=f"quarantine {path}",
                             reason=reason, result="offline", summary="the agent did not answer (offline, paused, or older than 9.19)", detail=None)
        return None, {"ok": False, "error": "offline"}
    if not reply.get("ok"):
        await _record_action(db, kind="quarantine", agent_name=agent_name, actor=actor, target={"path": path}, label=f"quarantine {path}",
                             reason=reason, result="failed", summary=reply.get("error") or "quarantine failed", detail=reply)
        return None, reply
    row = QuarantinedFiles(agent_name=agent_name, quarantine_id=reply["quarantine_id"], original_path=reply.get("original_path") or path,
                           file_name=reply.get("file_name"), sha256=reply.get("sha256"), size_bytes=reply.get("size_bytes"),
                           permissions=reply.get("permissions"), owner=reply.get("owner"), status="quarantined", reason=reason,
                           from_alert_id=from_alert_id, quarantined_by=actor, detail=reply)
    db.add(row)
    await _record_action(db, kind="quarantine", agent_name=agent_name, actor=actor, target={"path": path, "sha256": reply.get("sha256")},
                         label=f"quarantine {reply.get('file_name') or path}", reason=reason, result="ok",
                         summary=f"quarantined {reply.get('file_name') or path}", detail=reply)
    await db.flush()
    return row, reply


async def restore(db: AsyncSession, *, row: QuarantinedFiles, overwrite: bool, restore_path: Optional[str], actor: str, mqtt_request) -> dict:
    args = {"mode": "restore", "quarantine_id": row.quarantine_id, "overwrite": bool(overwrite)}
    if restore_path:
        args["restore_path"] = restore_path
    reply = _unwrap(await mqtt_request(row.agent_name, "quarantine_file", args, timeout=QUARANTINE_TIMEOUT))
    if reply is None:
        row.last_error = "the agent did not answer"
        await _record_action(db, kind="quarantine", agent_name=row.agent_name, actor=actor, target={"restore": row.quarantine_id},
                             label=f"restore {row.file_name or row.original_path}", reason=None, result="offline", summary=row.last_error, detail=None)
        return {"ok": False, "error": "offline"}
    if not reply.get("ok"):
        row.last_error = reply.get("error")
        await _record_action(db, kind="quarantine", agent_name=row.agent_name, actor=actor, target={"restore": row.quarantine_id},
                             label=f"restore {row.file_name or row.original_path}", reason=None, result="failed", summary=reply.get("error") or "restore failed", detail=reply)
        return reply
    row.status, row.restored_by, row.restored_at, row.last_error = "restored", actor, now(), None
    await _record_action(db, kind="quarantine", agent_name=row.agent_name, actor=actor, target={"restore": row.quarantine_id, "to": reply.get("restored_to")},
                         label=f"restore {row.file_name or row.original_path}", reason=None, result="ok", summary=f"restored to {reply.get('restored_to')}", detail=reply)
    return reply
