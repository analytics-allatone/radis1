"""APM process workflow (v9.4) — who calls whom, down to OS processes and DB sessions, with Kill.

Console (JWT; RBAC module `apm`, write for changes; DB kills also need write on `dashboard`, the
DB health module):
    GET    /apm/workflow/targets          agents the caller sees + their "record workflow" settings
    GET    /apm/workflow                  the live graph of one agent's application (agent command
                                          `apm_workflow` + peer agents + DB sessions), or with `at`
                                          the recorded snapshot at that time
    GET    /apm/workflow/snapshots        recorded snapshot times of one target (the clock)
    GET    /apm/workflow/diff             new / disappeared processes and connections between two times
    PUT    /apm/workflow/settings         record workflow on / off for one target — analyst / admin, audited
    POST   /apm/workflow/kill-process     Kill one process of the graph (kill_process safety rules,
                                          optional software block) — analyst / admin, audited
    POST   /apm/workflow/db-kill          Cancel query / Kill session for one or more DB sessions (one
                                          session node, or every session behind a connection) — admin,
                                          audited per session
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from apm import workflow as WF
from auth import rbac
from auth.jwt_auth import verify_admin_token, verify_analyst_token
from auth.rbac import Principal, require
from db.db import get_async_db
from models.agent_model import Agents
from models.apm_workflow_model import ApmWorkflowSettings as WS
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

apm_workflow_router = APIRouter(prefix="/apm/workflow")

Scope = Query("", max_length=255, description="'' (every application listener), ports:<p,...>, names:<n,...> or pids:<pid,...>")
MAX_KILL_SESSIONS = 50


def ok(data, message="ok"):
    return standard_success_response(data=data, message=message)


def _scope(scope: Optional[str]) -> str:
    s = (scope or "").strip()
    try:
        WF.scope_args(s)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return s


def _when(v: Optional[str], name: str) -> Optional[datetime]:
    if not v or v == "now":
        return None
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(400, f"{name} must be an ISO date-time (or 'now')")
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


async def _agent_or_404(db: AsyncSession, name: str) -> Agents:
    a = (await db.execute(select(Agents).where(Agents.agent_name == name))).scalars().first()
    if a is None:
        raise HTTPException(404, "agent not found")
    return a


def _seer(p: Principal):
    return lambda name: rbac.can_see_agent(p, name)


@apm_workflow_router.get("/targets")
async def targets(db: AsyncSession = Depends(get_async_db), p: Principal = Depends(require("apm"))):
    """Lists the agents the caller may see (name, host, OS, status, last seen, agent version) with
    the process-workflow targets recorded for each (scope, record on / off, last snapshot, last
    error), for the agent and service pickers of APM → Process workflow."""
    q = rbac.scope_query(select(Agents.agent_name, Agents.host_name, Agents.os, Agents.status, Agents.last_seen_at,
                                Agents.agent_version, Agents.main_ip).where(Agents.deactivated_at.is_(None)), p, Agents.agent_name)
    agents = [{"agent_name": n, "host_name": h, "os": o, "status": s, "last_seen_at": ls.isoformat() if ls else None,
               "agent_version": v, "ip": ip} for n, h, o, s, ls, v, ip in (await db.execute(q.order_by(Agents.agent_name))).all()]
    settings = [WF.setting_dict(s) for s in (await db.execute(rbac.scope_query(select(WS), p, WS.agent_name)
                                                              .order_by(WS.agent_name, WS.scope))).scalars().all()]
    return ok({"agents": agents, "targets": settings, "snapshot_every_s": WF.SNAPSHOT_EVERY,
               "retention_days": WF.RETENTION_DAYS, "recorder": WF.STATE}, "workflow targets")


@apm_workflow_router.get("")
async def workflow(agent_name: str = Query(..., max_length=255), scope: str = Scope,
                   at: Optional[str] = Query(None, max_length=40, description="ISO time: the recorded snapshot at or before it"),
                   db: AsyncSession = Depends(get_async_db), p: Principal = Depends(require("apm"))):
    """Returns the process workflow of one agent's application. Live (no `at`): the agent answers
    `apm_workflow` (listener processes of the scope, their children, their connections with
    same-host peers resolved through the 4-tuple, the client sessions of databases its DB
    inspector monitors) within 10 s; the agents at the other end of its connections and the agents
    whose inspector watches a database it reaches are then asked in parallel (10 s each) and
    joined: process / host / database / DB session nodes and edges with protocol, port, connection
    count, client ports, latency p95 from the APM hops when present and the DB sessions behind each
    connection. An agent that does not answer leaves the graph partial (`partial`, `sources`).
    With `at`: the snapshot recorded at or before that time (`snapshot.taken_at`, `missing` when
    there is none). Agents outside the caller's scope are shown as addresses only. 400 for a bad
    scope / time, 404 for an unknown agent."""
    scope = _scope(scope)
    rbac.ensure_agent(p, agent_name)
    await _agent_or_404(db, agent_name)
    when = _when(at, "at")
    if when is not None:
        row = await WF.snapshot_at(db, agent_name, scope, when)
        if row is None:
            return ok({"agent_name": agent_name, "scope": scope, "scope_label": WF.scope_label(scope), "live": False,
                       "missing": True, "nodes": [], "edges": [], "sources": [], "notes": [], "services": [],
                       "snapshot": None, "at": when.isoformat()}, "no snapshot at or before that time")
        return ok(WF.redact(WF.from_snapshot(row, when), _seer(p)), "workflow snapshot")
    g = await WF.build_live(db, agent_name, scope, _seer(p))
    return ok(g, "workflow" if g.get("ok") else "the agent did not answer")


@apm_workflow_router.get("/snapshots")
async def snapshots(agent_name: str = Query(..., max_length=255), scope: str = Scope,
                    hours: float = Query(24, gt=0, le=24 * 90), until: Optional[str] = Query(None, max_length=40),
                    db: AsyncSession = Depends(get_async_db), p: Principal = Depends(require("apm"))):
    """Lists the recorded snapshots of one workflow target (time, partial, counts, size) over the
    `hours` before `until` (default now), newest first, at most 2000 — the ticks of the clock."""
    scope = _scope(scope)
    rbac.ensure_agent(p, agent_name)
    end = _when(until, "until") or WF.now()
    rows = await WF.snapshot_list(db, agent_name, scope, end - timedelta(hours=hours), end)
    s = (await db.execute(select(WS).where(WS.agent_name == agent_name, WS.scope == scope))).scalars().first()
    return ok({"agent_name": agent_name, "scope": scope, "snapshots": rows, "setting": WF.setting_dict(s) if s else None},
              "workflow snapshots")


@apm_workflow_router.get("/diff")
async def diff(agent_name: str = Query(..., max_length=255), scope: str = Scope,
               from_: str = Query(..., alias="from", max_length=40), to: str = Query("now", max_length=40),
               db: AsyncSession = Depends(get_async_db), p: Principal = Depends(require("apm"))):
    """Compares the workflow at `from` (the snapshot at or before it) with `to` (a snapshot time, or
    `now` = the live graph): processes that appeared / disappeared (a restarted process is both, its
    pid and start time differ), connections that appeared / disappeared and connection counts that
    changed (compared by process name and endpoint, not pid). 404 when no snapshot exists at or
    before `from` (or `to`)."""
    scope = _scope(scope)
    rbac.ensure_agent(p, agent_name)
    t_from = _when(from_, "from")
    if t_from is None:
        raise HTTPException(400, "from must be a time")
    a = await WF.snapshot_at(db, agent_name, scope, t_from)
    if a is None:
        raise HTTPException(404, "no snapshot recorded at or before 'from' (turn on Record workflow for this service)")
    t_to = _when(to, "to")
    if t_to is None:
        b = await WF.build_live(db, agent_name, scope, _seer(p))
        if not b.get("ok"):
            raise HTTPException(504, f"the agent did not answer: {b['sources'][0].get('error')}")
        b_at = b["taken_at"]
    else:
        row = await WF.snapshot_at(db, agent_name, scope, t_to)
        if row is None:
            raise HTTPException(404, "no snapshot recorded at or before 'to'")
        b, b_at = row.graph or {}, row.taken_at.isoformat()
    ga, gb = WF.redact(a.graph or {}, _seer(p)), WF.redact(b, _seer(p))
    return ok({"agent_name": agent_name, "scope": scope, "from": a.taken_at.isoformat(), "to": b_at,
               **WF.diff_graphs(ga, gb)}, "workflow diff")


class SettingsIn(BaseModel):
    agent_name: str = Field(max_length=255)
    scope: str = Field("", max_length=255)
    record: bool
    label: Optional[str] = Field(None, max_length=160)


@apm_workflow_router.put("/settings")
async def put_settings(body: SettingsIn, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_analyst_token), p: Principal = Depends(require("apm", "write"))):
    """Turns "record workflow" on or off for one target (agent + scope; default off): while on, the
    server stores the joined graph every 5 minutes in apm_workflow_snapshots (each snapshot capped
    at APM_WORKFLOW_SNAPSHOT_MAX_KB, kept APM_WORKFLOW_RETENTION_DAYS days, the table capped at
    APM_WORKFLOW_MAX_MB) so the clock (`at`) and the diff can show how it looked at an incident
    time. Analyst / admin with write on APM; audited. 400 for a bad scope, 404 for an unknown agent."""
    scope = _scope(body.scope)
    rbac.ensure_agent(p, body.agent_name)
    await _agent_or_404(db, body.agent_name)
    s = (await db.execute(select(WS).where(WS.agent_name == body.agent_name, WS.scope == scope))).scalars().first()
    before = WF.setting_dict(s) if s else None
    if s is None:
        s = WS(agent_name=body.agent_name, scope=scope)
        db.add(s)
    s.record = body.record
    s.label = body.label
    s.updated_by = user.get("email") or user.get("sub")
    s.updated_at = WF.now()
    await db.commit()
    await db.refresh(s)
    await audit(db, request, action="apm.workflow.settings", actor=user, target_type="apm_workflow",
                target_id=f"{body.agent_name}/{scope or '*'}",
                detail={"record": body.record, "label": body.label, "before": (before or {}).get("record")})
    return ok(WF.setting_dict(s), "recording on" if s.record else "recording off")


class KillProcIn(BaseModel):
    agent_name: str = Field(max_length=255)
    pid: int = Field(ge=1)
    create_time: Optional[float] = Field(None, description="the start time the graph showed: refused when the pid was reused")
    process_name: Optional[str] = Field(None, max_length=255)
    tree: bool = False
    block_after: bool = Field(False, description="also block the program (software block on this agent)")
    reason: Optional[str] = Field(None, max_length=500)
    scope: Optional[str] = Field(None, max_length=255)


@apm_workflow_router.post("/kill-process")
async def kill_process(body: KillProcIn, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_analyst_token), p: Principal = Depends(require("apm", "write"))):
    """Kills one process node of the workflow through the agent's `kill_process` with its safety
    rules: with `create_time` the agent refuses when the pid now belongs to another process, it
    never kills itself, PID 0 / 1 / 4 or a system-critical program (reported under `refused`),
    Windows TerminateProcess / Linux SIGTERM then SIGKILL after 3 s, `tree` takes the children too.
    `block_after` also creates a software block on this agent so the program cannot start again
    (needs write on Blocking). Recorded in response_actions like a console kill and audited as
    apm.workflow.kill. Analyst / admin with write on APM. 404 for an unknown agent; an offline agent
    gives result `offline` (HTTP 200, recorded)."""
    from response import actions as ra
    from utils.mqtt_utils import mqtt_request
    rbac.ensure_agent(p, body.agent_name)
    if not await ra.agent_row(db, body.agent_name):
        raise HTTPException(404, "agent not found")
    reason = body.reason or "APM process workflow"
    target = {"pid": body.pid, "create_time": body.create_time, "process_name": body.process_name, "tree": body.tree}
    row, res = await ra.kill(db, agent_name=body.agent_name, target=target, reason=reason,
                             actor=user.get("email") or user.get("sub") or "console", mqtt_request=mqtt_request)
    block, block_error = None, None
    if body.block_after:
        if not p.can("xdr-blocking", "write"):
            block_error = "your role cannot create software blocks (needs write on Blocking)"
        else:
            killed = [k for k in (res.get("killed") or []) if not k.get("child")] or (res.get("killed") or [])
            sha = next((k.get("sha256") for k in killed if k.get("sha256")), None)
            path = next((k.get("path") for k in killed if k.get("path")), None)
            name = next((k.get("name") for k in killed if k.get("name")), None) or body.process_name
            if not (sha or path or name):
                block_error = "nothing to block: the agent reported no executable"
            else:
                from api.v1.response_api import SoftwareBlockIn, software_block_create
                try:
                    bl = SoftwareBlockIn(name=name, sha256=sha, path=path, block_run=True, scope="agents",
                                         scope_agents=[body.agent_name], reason=f"killed from the APM process workflow: {reason}")
                    block = (await software_block_create(bl, request, db, user)).data
                except HTTPException as e:
                    block_error = str(e.detail)
    await audit(db, request, action="apm.workflow.kill", actor=user, target_type="process", target_id=row.target_label,
                outcome="success" if row.result in ("ok", "partial") else "failure",
                detail={"agent_name": body.agent_name, "target": target, "reason": reason, "result": row.result,
                        "summary": row.summary, "killed": [k.get("pid") for k in res.get("killed", [])],
                        "refused": [k.get("reason") for k in res.get("refused", [])], "scope": body.scope,
                        "block_after": body.block_after, "block_id": (block or {}).get("id"), "block_error": block_error},
                commit=False)
    await db.commit()
    await db.refresh(row)
    return ok({"action": ra.action_json(row), "agent_reply": res, "block": block, "block_error": block_error},
              f"{body.agent_name}: {row.summary or row.result}")


class DbKillIn(BaseModel):
    agent_name: str = Field(max_length=255, description="the agent whose DB inspector holds the credential")
    engine: str = Field(pattern="^(oracle|postgresql|mysql|mariadb|mongodb)$")
    service_name: str = Field(max_length=255)
    session_ids: list[str] = Field(min_length=1, max_length=MAX_KILL_SESSIONS)
    mode: str = Field("kill", pattern="^(kill|cancel)$")
    reason: Optional[str] = Field(None, max_length=400)
    edge: Optional[str] = Field(None, max_length=600, description="the connection the sessions are behind (for the audit)")


@apm_workflow_router.post("/db-kill")
async def db_kill(body: DbKillIn, request: Request, db: AsyncSession = Depends(get_async_db),
                  user: dict = Depends(verify_admin_token), p: Principal = Depends(require("apm", "write")),
                  p2: Principal = Depends(require("dashboard", "write"))):
    """Cancels the running statement of (mode cancel: ALTER SYSTEM CANCEL SQL / pg_cancel_backend /
    KILL QUERY) or ends (mode kill: ALTER SYSTEM KILL SESSION … IMMEDIATE / pg_terminate_backend /
    KILL / killOp) one or more database sessions — a session node, or every session behind one
    connection of the workflow (at most 50) — through the inspector agent's `db_kill_session` with
    its own credential. Each session is audited (apm.workflow.db_kill / db_cancel); when the database
    refuses, `hint` carries the exact GRANT the monitoring user needs. Admin with write on APM and
    on DB health (dashboard). Raises 504 when the agent does not answer the first session."""
    from apm import configure as CF
    rbac.ensure_agent(p, body.agent_name)
    ids = list(dict.fromkeys(s.strip() for s in body.session_ids if s and s.strip()))
    results = []
    for i, sid in enumerate(ids):
        try:
            res = await CF.kill_session(body.agent_name, body.engine, body.service_name, sid, body.mode)
        except HTTPException as e:
            await audit(db, request, action=f"apm.workflow.db_{body.mode}", actor=user, target_type="db_session",
                        target_id=f"{body.agent_name}/{body.service_name}/{sid}", outcome="failure",
                        detail={"engine": body.engine, "error": str(e.detail)[:200], "reason": body.reason, "edge": body.edge},
                        commit=False)
            if i == 0:
                await db.commit()
                raise
            results.append({"session_id": sid, "success": False, "error": str(e.detail)})
            continue
        await audit(db, request, action=f"apm.workflow.db_{body.mode}", actor=user, target_type="db_session",
                    target_id=f"{body.agent_name}/{body.service_name}/{sid}",
                    outcome="success" if res.get("success") else "failure",
                    detail={"engine": body.engine, "command": res.get("command"), "error": res.get("error"),
                            "hint": res.get("hint"), "reason": body.reason, "edge": body.edge}, commit=False)
        results.append({"session_id": sid, "success": bool(res.get("success")), "command": res.get("command"),
                        "error": res.get("error"), "hint": res.get("hint"), "detail": res.get("detail")})
    await db.commit()
    n = sum(1 for r in results if r["success"])
    hint = next((r["hint"] for r in results if r.get("hint")), None)
    return ok({"results": results, "done": n, "failed": len(results) - n, "hint": hint, "mode": body.mode},
              f"{n} of {len(results)} session(s) {'ended' if body.mode == 'kill' else 'cancelled'}")
