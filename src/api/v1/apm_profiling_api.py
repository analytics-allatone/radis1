"""APM code-level profiling API (v9.6.2) — which functions an application spends its time in.

    GET    /apm/profiling/agents                 agents, their version, whether they can profile, always-on count
    GET    /apm/profiling/targets?agent=         the Java / Python / Node.js / PHP / .NET applications the agent sees now,
                                                 the profiler it would use (or what to install), their always-on setting
    GET    /apm/profiling/applications           applications with stored profiles (no agent call)
    GET    /apm/profiling/always                 the always-on list with each application's state
    PUT    /apm/profiling/always                 switch always-on profiling on / off for one application (admin)
    DELETE /apm/profiling/always/{id}            remove an always-on entry (admin)
    POST   /apm/profiling/sessions               profile one application now for a chosen time (admin)
    GET    /apm/profiling/sessions               sessions, newest first
    GET    /apm/profiling/sessions/{id}          one session (state, progress, samples, notes)
    POST   /apm/profiling/sessions/{id}/cancel   stop a running session, keep what it has (admin)
    DELETE /apm/profiling/sessions/{id}          delete a finished session and its profile (admin)
    GET    /apm/profiling/flame                  the flame graph, top functions and timeline of a session or of a
                                                 time range of one application

See src/apm/profiling.py for how the two modes work and agent/collectors/profiler for what each
profiler does to the process (nothing is installed, changed or restarted).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from apm import profiling as P
from auth.jwt_auth import verify_admin_token
from db.db import get_async_db
from models.apm_profile_model import ApmProfileSessions as S, ApmProfileSlices as L, ApmProfileTargets as T
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

apm_profiling_router = APIRouter(prefix="/apm/profiling")


def ok(data, message="ok"):
    return standard_success_response(data=data, message=message)


def _dt(v: Optional[str], name: str) -> Optional[datetime]:
    if not v:
        return None
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(400, f"{name} must be an ISO date and time")
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


@apm_profiling_router.get("/agents")
async def profiling_agents(db: AsyncSession = Depends(get_async_db)):
    """Lists the agents for the profiling page: name, host, OS, online, agent version, `too_old`
    (older than 9.6.2: cannot profile, update it first) and how many applications it profiles
    all the time. Also returns the languages and the limits of a session."""
    return ok({"agents": await P.agents(db), "languages": [{"id": k, "name": v} for k, v in P.LANGUAGE_NAMES.items()],
               "limits": {"min_duration_s": P.MIN_DURATION, "max_duration_s": P.MAX_DURATION, "max_always": P.MAX_ALWAYS_PER_AGENT,
                          "keep_always_days": P.KEEP_ALWAYS_DAYS, "keep_session_days": P.KEEP_SESSION_DAYS}}, "profiling agents")


@apm_profiling_router.get("/targets")
async def profiling_targets(agent: str = Query(..., max_length=255), db: AsyncSession = Depends(get_async_db)):
    """Asks the agent which applications it can profile right now (`apm_profile_targets`): one row
    per application = language + label (the jar or main class, the script, the php-fpm pool, the
    .NET assembly) with its processes, user, CPU and memory, whether it runs in a container, and
    the profiler the agent would use — `tool.ready` false comes with `tool.hint`, the exact
    command that installs it (py-spy for Python, the JDK's jcmd for Java, phpspy for PHP;
    Node.js and .NET need nothing). Each row carries its always-on setting and a running
    session, if any; applications that are configured but not running are listed too
    (`running` false). Raises 404 for an unknown agent, 409 when the agent is older than
    9.6.2, 504 when it does not answer."""
    return ok(await P.agent_targets(db, agent), "profilable applications")


@apm_profiling_router.get("/applications")
async def profiling_applications(days: int = Query(14, ge=1, le=90), db: AsyncSession = Depends(get_async_db)):
    """Applications that have stored profiles in the last `days` days (agent, key, language,
    label, number of slices, first and last profile, samples), newest first — the list a flame
    graph can be opened from without asking an agent."""
    return ok({"applications": await P.applications(db, days)}, "profiled applications")


@apm_profiling_router.get("/always")
async def always_list(agent: Optional[str] = Query(None, max_length=255), db: AsyncSession = Depends(get_async_db)):
    """The applications profiled all the time, with their state: ok (slices arrive), waiting (no
    slice yet), error (with the agent's reason and hint: process not running, profiler missing …),
    offline (the agent did not answer the last pull) or off. Optional agent filter."""
    q = select(T).order_by(T.agent_name, T.key)
    if agent:
        q = q.where(T.agent_name == agent)
    return ok({"targets": [P.target_dict(t) for t in (await db.execute(q)).scalars().all()]}, "always-on profiling")


class AlwaysIn(BaseModel):
    agent_name: str = Field(min_length=1, max_length=255)
    key: str = Field(min_length=3, max_length=300, description="<language>:<application> as returned by /apm/profiling/targets")
    enabled: bool = True
    hz: Optional[int] = Field(None, ge=1, le=200, description="samples per second; empty = the agent's low-overhead default")
    every_s: int = Field(60, ge=20, le=3600, description="one slice every this many seconds")
    slice_s: int = Field(10, ge=2, le=60, description="length of each slice in seconds")


@apm_profiling_router.put("/always")
async def always_set(body: AlwaysIn, request: Request, db: AsyncSession = Depends(get_async_db),
                     user: dict = Depends(verify_admin_token)):
    """Switches always-on profiling of one application on or off (admin). While it is on, the
    agent profiles the application for `slice_s` seconds every `every_s` seconds (default 10 s
    per minute) at a low rate and the server stores the result with each pull; the agent keeps
    no setting of its own, so removing the entry (or the server going away) stops it. The agent
    is told at once. Raises 400 for a bad key or a slice longer than 80 % of the interval, 404
    for an unknown agent, 409 when the agent is older than 9.6.2 or already has 12 always-on
    applications. Audited."""
    t = await P.set_always(db, body.agent_name, body.key, body.enabled, body.hz, body.every_s, body.slice_s,
                           user.get("email") or user.get("sub"))
    await P.pull_agent(db, body.agent_name)
    await db.refresh(t)
    await audit(db, request, action="apm.profiling.always", actor=user, target_type="agent", target_id=body.agent_name,
                detail={"key": body.key, "enabled": body.enabled, "hz": body.hz, "every_s": body.every_s, "slice_s": body.slice_s})
    return ok(P.target_dict(t), "always-on profiling switched " + ("on" if body.enabled else "off"))


@apm_profiling_router.delete("/always/{tid}")
async def always_delete(tid: int, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_admin_token)):
    """Removes an always-on entry (admin) and tells the agent to stop; the profiles stored so
    far stay until their retention ends. Raises 404 when the entry does not exist. Audited."""
    t = await P.delete_always(db, tid)
    if t is None:
        raise HTTPException(404, "always-on entry not found")
    await P.pull_agent(db, t.agent_name)
    await audit(db, request, action="apm.profiling.always.delete", actor=user, target_type="agent", target_id=t.agent_name,
                detail={"key": t.key})
    return ok({"id": tid}, "always-on entry removed")


class SessionIn(BaseModel):
    agent_name: str = Field(min_length=1, max_length=255)
    key: str = Field(min_length=3, max_length=300)
    duration_s: int = Field(60, ge=P.MIN_DURATION, le=P.MAX_DURATION)
    hz: Optional[int] = Field(None, ge=1, le=1000, description="samples per second; empty = the profiler's default")


@apm_profiling_router.post("/sessions", status_code=201)
async def session_start(body: SessionIn, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_admin_token)):
    """Starts an on-demand profile of one application for `duration_s` seconds (10 s to 1 h,
    admin). The agent takes it in slices of up to 30 s, so progress and a partial flame graph
    are available while it runs. The answer is the session; when the agent refused (profiler
    missing, process gone, already profiling) its state is failed with `error` and `hint`.
    Raises 400 for a bad key, 404 for an unknown agent, 409 when the agent is older than 9.6.2
    or the application is already being profiled. Audited."""
    s = await P.start_session(db, body.agent_name, body.key, body.duration_s, body.hz, user.get("email") or user.get("sub"))
    await audit(db, request, action="apm.profiling.session", actor=user, target_type="agent", target_id=body.agent_name,
                outcome="success" if s.state == "running" else "failure",
                detail={"key": body.key, "duration_s": body.duration_s, "hz": body.hz, "session_id": s.id, "error": s.error})
    return ok(P.session_dict(s), "profile started" if s.state == "running" else "profile not started")


@apm_profiling_router.get("/sessions")
async def session_list(agent: Optional[str] = Query(None, max_length=255), key: Optional[str] = Query(None, max_length=300),
                       limit: int = Query(50, ge=1, le=200), db: AsyncSession = Depends(get_async_db)):
    """On-demand sessions, newest first: application, length, state (starting, running, done,
    failed, cancelled, lost), progress, samples, who asked. Optional agent and key filters."""
    q = select(S).order_by(S.created_at.desc()).limit(limit)
    if agent:
        q = q.where(S.agent_name == agent)
    if key:
        q = q.where(S.key == key)
    return ok({"sessions": [P.session_dict(s) for s in (await db.execute(q)).scalars().all()]}, "profiling sessions")


@apm_profiling_router.get("/sessions/{sid}")
async def session_get(sid: str, db: AsyncSession = Depends(get_async_db)):
    """One session with its state, progress, samples, the profiler used, the processes and the
    agent's notes. Raises 404 when it does not exist."""
    s = await db.get(S, sid)
    if s is None:
        raise HTTPException(404, "session not found")
    return ok(P.session_dict(s), "profiling session")


@apm_profiling_router.post("/sessions/{sid}/cancel")
async def session_cancel(sid: str, request: Request, db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_admin_token)):
    """Stops a running session (admin); the slices taken until then are kept and its flame graph
    stays available. A finished session is returned as it is. Raises 404 when it does not exist.
    Audited."""
    s = await P.cancel_session(db, sid)
    if s is None:
        raise HTTPException(404, "session not found")
    await audit(db, request, action="apm.profiling.session.cancel", actor=user, target_type="agent", target_id=s.agent_name,
                detail={"session_id": sid, "state": s.state})
    return ok(P.session_dict(s), "session cancelled" if s.state == "cancelled" else f"session is {s.state}")


@apm_profiling_router.delete("/sessions/{sid}")
async def session_delete(sid: str, request: Request, db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_admin_token)):
    """Deletes a finished session and its stored profile (admin). Raises 404 when it does not
    exist and 409 while it is still running (cancel it first). Audited."""
    s = await db.get(S, sid)
    if s is None:
        raise HTTPException(404, "session not found")
    if s.state in ("starting", "running"):
        raise HTTPException(409, "the session is still running; cancel it first")
    await db.execute(delete(L).where(L.session_id == sid))
    await db.delete(s)
    await db.commit()
    await audit(db, request, action="apm.profiling.session.delete", actor=user, target_type="agent", target_id=s.agent_name,
                detail={"session_id": sid, "key": s.key})
    return ok({"id": sid}, "session deleted")


@apm_profiling_router.get("/flame")
async def flame(session_id: Optional[str] = Query(None, max_length=36), agent: Optional[str] = Query(None, max_length=255),
                key: Optional[str] = Query(None, max_length=300), hours: Optional[float] = Query(None, gt=0, le=24 * 90),
                since: Optional[str] = None, until: Optional[str] = None,
                kind: Optional[str] = Query(None, pattern="^(always|session)$"),
                max_nodes: int = Query(P.MAX_NODES, ge=100, le=10000), db: AsyncSession = Depends(get_async_db)):
    """The profile of a session (`session_id`) or of one application over a time range (`agent`
    + `key` with `hours` or `since` / `until`, default the last hour; `kind` narrows to
    always-on or on-demand slices). Returns `tree` — the flame graph as nested {name, value,
    self, children}, values in milliseconds of thread time, children heaviest first, folded to
    at most `max_nodes` nodes — `top`, the 100 heaviest functions with self and total time and
    their share, `timeline` (thread time and busy threads per slice or bucket), and the totals:
    samples, thread_ms, profiled_seconds, busy (threads working on average), the profilers
    used, the agent's notes, `truncated` when a slice was cut at the agent. Raises 400 without
    session_id or agent + key, or for a bad date; 404 for an unknown session."""
    start, end = _dt(since, "since"), _dt(until, "until")
    if not session_id and start is None:
        end = end or datetime.now(timezone.utc)
        start = end - timedelta(hours=hours or 1)
    return ok(await P.flame(db, session_id, agent, key, start, end, kind, max_nodes), "profile")
