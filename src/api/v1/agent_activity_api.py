"""Agent activity grouped by kind (v9.5) - Agents -> full view -> Activity.

GET /agents/{agent_name}/activity?hours=&category=        categories -> groups ("same kind of events")
GET /agents/{agent_name}/activity/events?category=&...    drill-down: newest events of one group + facets

The group key travels as query parameters named after its fields (process: name, exe; network: ip,
port, transport, direction; dns: query; file: path; authentication: user, src, outcome; usb: vendor,
model, serial). Allow / block are the existing endpoints (events allowlist, /response/block,
/response/software/block, /response/deny-list); these two calls only read.
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession

from agents import activity as A
from auth.rbac import Principal, ensure_agent, require
from db.db import get_async_db
from response import actions as ra
from schemas.v1.standard_schema import standard_success_response

agent_activity_router = APIRouter()

KEY_PARAMS = ("name", "exe", "ip", "port", "transport", "direction", "query", "path", "user", "src", "outcome",
              "vendor", "model", "serial")


@agent_activity_router.get("/agents/{agent_name}/activity")
async def agent_activity(agent_name: str, hours: int = Query(24, ge=1, le=24 * 30),
                         category: Optional[str] = Query(None, description="one category only (process, network, dns, "
                                                                           "file, authentication, usb)"),
                         db: AsyncSession = Depends(get_async_db), p: Principal = Depends(require("agents"))):
    """The agent's telemetry of the last `hours`, by category and folded into groups of the same kind
    (process name + path, remote address + port, DNS name, file path, user + source + outcome, USB
    device): events, high / critical count, first / last seen, the users / processes / actions seen and
    what the console can do with each group (`actions.allow` = allowlist matchers for this agent,
    `actions.block` = how to block it, `actions.kill`). At most 200 groups per category, newest first
    (`truncated` says when there are more). 404 for an unknown agent, 403 outside the caller's scope."""
    ensure_agent(p, agent_name)
    if not await ra.agent_row(db, agent_name):
        raise HTTPException(404, "agent not found")
    try:
        d = await A.grouped(db, agent_name, hours, [category] if category else None)
    except A.ActivityError as e:
        raise HTTPException(400, str(e))
    n = sum(c["events"] for c in d["categories"])
    return standard_success_response(data=d, message=f"{n} event(s)")


@agent_activity_router.get("/agents/{agent_name}/activity/events")
async def agent_activity_events(agent_name: str, request: Request, category: str = Query(...),
                                hours: int = Query(24, ge=1, le=24 * 30), limit: int = Query(100, ge=1, le=200),
                                db: AsyncSession = Depends(get_async_db), p: Principal = Depends(require("agents"))):
    """Drill-down of one activity group: its newest events (up to `limit`) with every field the agent
    sent for that kind (pid, command line, addresses, bytes, hashes ...) and the counts per action /
    severity / user / pid / process in the window. The group is named by the query parameters of its
    key (see the module docstring); a missing parameter means "empty". 400 for an unknown category or
    a non-numeric port, 404 for an unknown agent, 403 outside the caller's scope."""
    ensure_agent(p, agent_name)
    if not await ra.agent_row(db, agent_name):
        raise HTTPException(404, "agent not found")
    key = {k: request.query_params.get(k) for k in KEY_PARAMS if request.query_params.get(k) is not None}
    try:
        d = await A.group_events(db, agent_name, category, key, hours, limit)
    except A.ActivityError as e:
        raise HTTPException(400, str(e))
    return standard_success_response(data=d, message=f"{d['events']} event(s)")
