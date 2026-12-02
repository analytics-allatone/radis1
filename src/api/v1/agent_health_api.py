"""Agent health (v8.9): how much CPU the endpoint agent itself uses, per
collector, whether its CPU budget has stepped collectors down, and an
on-demand profile.

The numbers come from the `resource_snapshot` events the agent already sends
(capacity_monitoring_events: agent_cpu_percent, agent_cpu_core_percent,
agent_cpu_breakdown, agent_throttled, agent_rss_mb, agent_events_per_min),
so the panel works while the agent is offline; the profile asks the agent over
MQTT (`agent_profile`) and needs it online.

GET  /agent-health?agent_name=…&points=…
POST /agent-health/profile  {agent_name, seconds}
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from db.db import get_async_db
from models.agent_model import Agents
from models.event_model import CapacityMonitoringEvents as Snap
from schemas.v1.standard_schema import standard_success_response
from utils.mqtt_utils import mqtt_request

agent_health_router = APIRouter()

# the agent's thread groups → what the console calls them
COLLECTOR_LABELS = {
    "process": "Processes", "network": "Network", "file": "File watcher", "usb": "USB", "resource": "Resources",
    "auth": "Authentication", "ai_policy": "AI policy", "ip_block": "Blocking", "dns_cache": "DNS cache",
    "posture": "Posture", "apm": "APM", "inspectors": "Service inspectors", "writer": "Sending (MQTT)",
    "commands": "Commands", "profiler": "Profiler", "main": "Main thread", "other": "Other",
}


def _iso(ts):
    return ts.isoformat() if ts else None


class ProfileRequest(BaseModel):
    agent_name: str = Field(..., min_length=1, max_length=200)
    seconds: float = Field(10, ge=2, le=60)


@agent_health_router.get("/agent-health", response_model=standard_success_response, status_code=200)
async def agent_health(agent_name: str = Query(..., min_length=1), points: int = Query(30, ge=1, le=500),
                       db: AsyncSession = Depends(get_async_db)):
    """The agent's own footprint from its last resource snapshot: `agent_cpu_percent` (% of the whole
    machine), `agent_cpu_core_percent` (% of one core), `agent_cpu_breakdown` ({collector: % of one core},
    with display labels in `labels`), `agent_throttled` (null, or the CPU-budget step the agent is at and
    what it reduced), `agent_rss_mb`, `agent_num_threads`, `agent_events_per_min`, `agent_cpu_budget_percent`,
    `cpu_count` and `timestamp`; plus `history` — the last `points` snapshots as
    [{t, core_percent, machine_percent, throttled_level}] oldest first — and the agent's version / OS
    from its enrolment row (`agent_version` is the OS version the agent reported, `os` the platform). `snapshot` is null when the agent has never sent one (the panel then says
    so). `supports_breakdown` is false for agents older than 8.9 (they send agent_cpu_percent only)."""
    name = agent_name.strip()
    agent = (await db.execute(select(Agents).where(Agents.agent_name == name))).scalars().first()
    if agent is None:
        raise HTTPException(404, f"unknown agent {name!r}")
    rows = (await db.execute(
        select(Snap).where(Snap.agent_name == name, Snap.action == "resource_snapshot")
        .order_by(Snap.timestamp.desc()).limit(points))).scalars().all()
    last: Optional[Snap] = rows[0] if rows else None
    history = [{"t": _iso(r.timestamp), "core_percent": r.agent_cpu_core_percent,
                "machine_percent": r.agent_cpu_percent,
                "throttled_level": (r.agent_throttled or {}).get("level") if isinstance(r.agent_throttled, dict) else None}
               for r in reversed(rows)]
    snapshot = None
    if last is not None:
        snapshot = {
            "timestamp": _iso(last.timestamp),
            "agent_cpu_percent": last.agent_cpu_percent,
            "agent_cpu_core_percent": last.agent_cpu_core_percent,
            "agent_cpu_breakdown": last.agent_cpu_breakdown or {},
            "agent_throttled": last.agent_throttled,
            "agent_rss_mb": last.agent_rss_mb,
            "agent_num_threads": last.agent_num_threads,
            "agent_open_files": last.agent_open_files,
            "agent_events_per_min": last.agent_events_per_min,
            "agent_cpu_budget_percent": last.agent_cpu_budget_percent,
            "cpu_count": last.cpu_count,
            "cpu_percent": last.cpu_percent,
            "memory_percent": last.memory_percent,
        }
    data = {
        "agent_name": name,
        "agent_version": getattr(agent, "version", None),          # OS version string the agent reported
        "os": getattr(agent, "os", None),
        "status": getattr(agent, "status", None),
        "snapshot": snapshot,
        "supports_breakdown": bool(last is not None and last.agent_cpu_core_percent is not None),
        "history": history,
        "labels": COLLECTOR_LABELS,
    }
    return standard_success_response(data=data, message="agent health")


@agent_health_router.post("/agent-health/profile", response_model=standard_success_response, status_code=200)
async def agent_health_profile(req: ProfileRequest):
    """Asks the agent over MQTT to profile itself for `seconds` (2–60, default 10): it answers with the
    per-collector CPU breakdown over that window (% of one core and of the machine), its per-thread
    percentages, the hottest thread / collector and the 30 hottest functions of that thread (sampled every
    5 ms: function, file:line, self and total samples, self %), plus its current `throttled` state. The
    agent's reply is returned unchanged under `profile`; 504 when the agent does not answer within
    seconds + 20 s (offline, or older than 8.9 — then it replies with "unsupported command")."""
    result = await mqtt_request(req.agent_name.strip(), "agent_profile", {"seconds": req.seconds},
                                timeout=req.seconds + 20)
    if result is None:
        raise HTTPException(504, "Agent did not respond (offline, or paused)")
    inner = result.get("result") if isinstance(result, dict) else None
    if isinstance(inner, dict) and inner.get("success") is False:
        raise HTTPException(502, inner.get("error") or "the agent refused the profile request")
    return standard_success_response(data={"agent_name": req.agent_name.strip(), "profile": inner or result,
                                           "labels": COLLECTOR_LABELS},
                                     message="agent profile")
