"""v9.19.0 - EDR: host isolation, file quarantine, threat hunting and the storyline / incident view.

Isolation and quarantine are response actions (write on Response actions, and the agent must be in the caller's
scope). Hunting and the storyline read endpoint telemetry (read on Events); a user limited to some agents must name
one of their machines.
"""
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from auth import rbac
from auth.jwt_auth import verify_token
from auth.rbac import Principal, require
from db.db import get_async_db
from edr import hunt, service, storyline
from models.edr_model import HuntQueries, IsolationState, QuarantinedFiles
from models.security_alert_model import SecurityAlerts
from response.actions import agent_row
from schemas.v1.standard_schema import standard_success_response as ok_
from utils.audit import audit

edr_router = APIRouter(prefix="/edr")


def ok(data, message="ok"):
    return ok_(data=data, message=message)


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "unknown"


async def _need_agent(db: AsyncSession, agent_name: str):
    if not await agent_row(db, agent_name):
        raise HTTPException(404, "agent not found")


# ── host isolation ───────────────────────────────────────────────────────────
class IsolateIn(BaseModel):
    agent_name: str = Field(..., max_length=255)
    allow: list[str] = Field(default_factory=list)
    auto_release_minutes: Optional[int] = Field(None, ge=0, le=10080)
    reason: Optional[str] = Field(None, max_length=500)


@edr_router.get("/isolation")
async def isolation_list(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                         p: Principal = Depends(require("response", "read"))):
    """Every machine that is isolated now, with when and by whom. v9.19.0."""
    rows = (await db.execute(select(IsolationState).where(IsolationState.isolated.is_(True)).order_by(desc(IsolationState.isolated_at)))).scalars().all()
    rows = [r for r in rows if rbac.can_see_agent(p, r.agent_name)] if p.agent_mode != "all" else rows
    return ok({"isolated": [service.isolation_view(r) for r in rows], "count": len(rows)})


@edr_router.get("/isolation/{agent_name}")
async def isolation_status(agent_name: str, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                           p: Principal = Depends(require("response", "read"))):
    """Whether one machine is isolated, what is kept reachable, and when it auto-releases. v9.19.0."""
    rbac.ensure_agent(p, agent_name)
    row = (await db.execute(select(IsolationState).where(IsolationState.agent_name == agent_name))).scalars().first()
    return ok(service.isolation_view(row) if row else {"agent_name": agent_name, "isolated": False})


@edr_router.post("/isolate")
async def isolate(body: IsolateIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                  p: Principal = Depends(require("response", "write"))):
    """Cut ALL of a machine's network traffic except the RADIS management channel (loopback, the broker/server, DNS,
    and anything in `allow`). `auto_release_minutes` makes the host release itself after that time - a safety net
    against a mistaken isolation. Sends `isolate_host` over MQTT, records the state and a response action, audits as
    `edr.isolate`. 404 unknown agent; an offline agent gives result `offline` (HTTP 200, recorded, not isolated).
    Needs write on Response actions and the agent in scope. The agent itself stays reachable, so Release always works
    once the host answers again."""
    from utils.mqtt_utils import mqtt_request
    rbac.ensure_agent(p, body.agent_name)
    await _need_agent(db, body.agent_name)
    row = await service.isolate(db, agent_name=body.agent_name, allow=body.allow, auto_release_minutes=body.auto_release_minutes,
                                reason=body.reason, actor=_who(user), mqtt_request=mqtt_request)
    await audit(db, request, action="edr.isolate", actor=user, target_type="agent", target_id=body.agent_name,
                detail={"result": row.last_result, "allow": body.allow, "auto_release_minutes": body.auto_release_minutes, "reason": body.reason},
                outcome="success" if row.last_result == "ok" else "fail", commit=False)
    await db.commit()
    await db.refresh(row)
    return ok(service.isolation_view(row), {"ok": "Machine isolated.", "failed": f"Isolation failed: {row.last_error}",
                                            "offline": "The agent did not answer; nothing changed."}.get(row.last_result, row.last_result))


class ReleaseIn(BaseModel):
    agent_name: str = Field(..., max_length=255)
    reason: Optional[str] = Field(None, max_length=500)


@edr_router.post("/release")
async def release(body: ReleaseIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                  p: Principal = Depends(require("response", "write"))):
    """Lift isolation: remove the firewall lock so the machine is back on the network. An offline agent stays
    isolated and the result is `offline` (try again when it reconnects). Audited as `edr.release`. v9.19.0."""
    from utils.mqtt_utils import mqtt_request
    rbac.ensure_agent(p, body.agent_name)
    await _need_agent(db, body.agent_name)
    row = await service.release(db, agent_name=body.agent_name, reason=body.reason, actor=_who(user), mqtt_request=mqtt_request)
    await audit(db, request, action="edr.release", actor=user, target_type="agent", target_id=body.agent_name,
                detail={"result": row.last_result, "reason": body.reason}, outcome="success" if row.last_result == "ok" else "fail", commit=False)
    await db.commit()
    await db.refresh(row)
    return ok(service.isolation_view(row), {"ok": "Machine released.", "failed": f"Release failed: {row.last_error}",
                                            "offline": "The agent did not answer; it stays isolated until it does."}.get(row.last_result, row.last_result))


# ── file quarantine ──────────────────────────────────────────────────────────
class QuarantineIn(BaseModel):
    agent_name: str = Field(..., max_length=255)
    path: str = Field(..., max_length=2000)
    sha256: Optional[str] = Field(None, max_length=64)
    reason: Optional[str] = Field(None, max_length=500)
    from_alert_id: Optional[int] = None


@edr_router.get("/quarantine")
async def quarantine_list(agent: Optional[str] = Query(None, max_length=255), status: Optional[str] = Query(None, max_length=16),
                          limit: int = Query(100, ge=1, le=500), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                          p: Principal = Depends(require("response", "read"))):
    """Files in the vault across the fleet (or one machine), newest first: where each came from, its hash and whether
    it is still quarantined or was restored. v9.19.0."""
    q = select(QuarantinedFiles).order_by(desc(QuarantinedFiles.id)).limit(limit)
    if agent:
        q = q.where(QuarantinedFiles.agent_name == agent)
    if status:
        q = q.where(QuarantinedFiles.status == status)
    rows = (await db.execute(q)).scalars().all()
    rows = [r for r in rows if rbac.can_see_agent(p, r.agent_name)] if p.agent_mode != "all" else rows
    return ok({"files": [service.quarantine_view(r) for r in rows], "count": len(rows)})


@edr_router.post("/quarantine")
async def quarantine_create(body: QuarantineIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                            p: Principal = Depends(require("response", "write"))):
    """Move a file on a machine into its protected vault (the file stays on the endpoint; nothing is uploaded). With
    `sha256` the agent refuses if the file's hash is not that, so a swapped file is never taken by mistake. Records
    the vault entry and a response action, audits as `edr.quarantine`. The agent never quarantines its own program, a
    directory or a system-critical file (reported as an error). 404 unknown agent; offline/failed give HTTP 200 with
    the reason. Needs write on Response actions and the agent in scope."""
    from utils.mqtt_utils import mqtt_request
    rbac.ensure_agent(p, body.agent_name)
    await _need_agent(db, body.agent_name)
    if body.from_alert_id and await db.get(SecurityAlerts, body.from_alert_id) is None:
        raise HTTPException(404, "from_alert_id: no such alert")
    row, reply = await service.quarantine(db, agent_name=body.agent_name, path=body.path, sha256=body.sha256, reason=body.reason,
                                          from_alert_id=body.from_alert_id, actor=_who(user), mqtt_request=mqtt_request)
    await audit(db, request, action="edr.quarantine", actor=user, target_type="file", target_id=f"{body.agent_name}:{body.path}",
                detail={"ok": bool(row), "sha256": reply.get("sha256"), "error": reply.get("error"), "reason": body.reason},
                outcome="success" if row else "fail", commit=False)
    await db.commit()
    if row is None:
        return ok({"ok": False, "error": reply.get("error")}, reply.get("error") or "Quarantine failed.")
    await db.refresh(row)
    return ok(service.quarantine_view(row), "File quarantined.")


class RestoreIn(BaseModel):
    overwrite: bool = False
    restore_path: Optional[str] = Field(None, max_length=2000)


@edr_router.post("/quarantine/{qid}/restore")
async def quarantine_restore(qid: int, body: RestoreIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                             p: Principal = Depends(require("response", "write"))):
    """Put a quarantined file back where it was (or at `restore_path`), with its original permissions. Refused by the
    agent if a file is now at the target unless `overwrite`. Audited as `edr.restore`. 404 unknown entry; 409 if it is
    not currently quarantined. v9.19.0."""
    from utils.mqtt_utils import mqtt_request
    row = await db.get(QuarantinedFiles, qid)
    if row is None:
        raise HTTPException(404, "no such quarantine entry")
    rbac.ensure_agent(p, row.agent_name)
    if row.status != "quarantined":
        raise HTTPException(409, f"this file is {row.status}, not restorable")
    reply = await service.restore(db, row=row, overwrite=body.overwrite, restore_path=body.restore_path, actor=_who(user), mqtt_request=mqtt_request)
    await audit(db, request, action="edr.restore", actor=user, target_type="file", target_id=f"{row.agent_name}:{row.original_path}",
                detail={"ok": bool(reply.get("ok")), "error": reply.get("error")}, outcome="success" if reply.get("ok") else "fail", commit=False)
    await db.commit()
    await db.refresh(row)
    if not reply.get("ok"):
        return ok(service.quarantine_view(row), reply.get("error") or "Restore failed.")
    return ok(service.quarantine_view(row), f"Restored to {reply.get('restored_to')}.")


# ── threat hunting ───────────────────────────────────────────────────────────
@edr_router.get("/hunt/catalog")
async def hunt_catalog(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                       p: Principal = Depends(require("events", "read"))):
    """What a hunt can query: every source (processes, network, files, USB, sign-ins), its fields and the operators
    each field allows, and the columns the result shows. Plus the saved queries. v9.19.0."""
    saved = (await db.execute(select(HuntQueries).order_by(HuntQueries.name))).scalars().all()
    return ok({"sources": hunt.catalog(),
               "saved": [{"id": q.id, "name": q.name, "description": q.description, "source": q.source, "conditions": q.conditions,
                          "match": q.match, "created_by": q.created_by} for q in saved]})


class HuntIn(BaseModel):
    source: str = Field(..., max_length=24)
    conditions: list[dict[str, Any]] = Field(default_factory=list)
    match: str = Field("all", max_length=4)
    hours: float = Field(24, ge=0.1, le=2160)
    agent: Optional[str] = Field(None, max_length=255)
    limit: int = Field(200, ge=1, le=1000)


def _scope_hunt(p: Principal, agent: Optional[str]):
    if p.agent_mode != "all":
        if not agent:
            raise HTTPException(403, "Your access is limited to some machines: choose one of your machines to hunt in.")
        rbac.ensure_agent(p, agent)


@edr_router.post("/hunt")
async def hunt_run(body: HuntIn, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                   p: Principal = Depends(require("events", "read"))):
    """Run a hunt. Each condition is a {field, op, value} on an allow-listed field only - nothing typed becomes SQL.
    Returns {source, columns, rows, count, returned, truncated}. 400 names the bad condition in words. A user limited
    to some machines must set `agent` to one of theirs. v9.19.0."""
    _scope_hunt(p, body.agent)
    why = hunt.validate(body.source, body.conditions, body.match)
    if why:
        raise HTTPException(400, why)
    try:
        res = await hunt.run(db, body.source, body.conditions, body.match, hours=body.hours, agent=body.agent, limit=body.limit)
    except hunt.HuntError as e:
        raise HTTPException(400, str(e))
    return ok(res)


class SaveHuntIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=160)
    description: Optional[str] = Field(None, max_length=400)
    source: str = Field(..., max_length=24)
    conditions: list[dict[str, Any]] = Field(default_factory=list)
    match: str = Field("all", max_length=4)


@edr_router.post("/hunt/saved", status_code=201)
async def hunt_save(body: SaveHuntIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                    p: Principal = Depends(require("events", "write"))):
    """Save a hunt so it can be run again. The conditions are validated the same way as running one. v9.19.0."""
    why = hunt.validate(body.source, body.conditions, body.match)
    if why:
        raise HTTPException(400, why)
    row = HuntQueries(name=" ".join(body.name.split()), description=body.description, source=body.source,
                      conditions=body.conditions, match=body.match, created_by=_who(user))
    db.add(row)
    await audit(db, request, action="edr.hunt.save", actor=user, target_type="hunt_query", target_id=row.name, commit=False)
    await db.commit()
    return ok({"id": row.id, "name": row.name}, "Query saved")


@edr_router.delete("/hunt/saved/{query_id}")
async def hunt_delete(query_id: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                      p: Principal = Depends(require("events", "write"))):
    """Delete a saved hunt. v9.19.0."""
    row = await db.get(HuntQueries, query_id)
    if row is None:
        raise HTTPException(404, "no such saved query")
    await db.delete(row)
    await audit(db, request, action="edr.hunt.delete", actor=user, target_type="hunt_query", target_id=row.name, commit=False)
    await db.commit()
    return ok({"id": query_id}, "Query deleted")


# ── storyline ────────────────────────────────────────────────────────────────
@edr_router.get("/storyline/{alert_id}")
async def storyline_view(alert_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                         p: Principal = Depends(require("events", "read"))):
    """One picture of an alert: the process behind it, that process's tree (parents and children), the network
    connections and file activity around it, the response actions taken, and a single time-ordered trail. Reads the
    stored events; nothing live. 404 unknown alert. A user limited to some machines can only open an alert on one of
    theirs. v9.19.0."""
    alert = await db.get(SecurityAlerts, alert_id)
    if alert is None:
        raise HTTPException(404, "no such alert")
    if p.agent_mode != "all" and alert.agent_name:
        rbac.ensure_agent(p, alert.agent_name)
    data = await storyline.build(db, alert_id)
    if data is None:
        raise HTTPException(404, "no such alert")
    return ok(data)
