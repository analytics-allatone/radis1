"""Detections: rule config, engine status, and a live test harness.

/detections/rules             list (defaults seeded on first read)
/detections/rules/{rule_id}   PATCH enabled / severity / params (admin)
/detections/status            engine counters, sweep timing, delivery config + log
/detections/test              POST {scenario, agent_name?} — injects synthetic
                              telemetry through the SAME path real events take
                              and evaluates immediately; returns the alerts it
                              raised. Scenarios: brute_force, brute_force_success,
                              phishing_domain, office_spawn, cpu_spike, cpu_drop,
                              disk_full.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select, insert
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from core.settings import settings
from db.db import get_async_db
from detections import engine, notify
from models.detection_model import DetectionRules
from models.event_model import AuthEvents, NetworkEvents, ProcessEvents, CapacityMonitoringEvents
from models.security_alert_model import SecurityAlerts
from schemas.v1.standard_schema import standard_success_response

detections_router = APIRouter(prefix="/detections")
TEST_AGENT = "detect-test"


def _rule(r: DetectionRules) -> dict:
    return {"rule_id": r.rule_id, "name": r.name, "category": r.category,
            "description": r.description, "severity": r.severity, "enabled": r.enabled,
            "params": r.params or {}, "technique": r.technique,
            "updated_by": r.updated_by,
            "updated_at": r.updated_at.isoformat() if r.updated_at else None,
            "fired": engine.STATS["by_rule"].get(r.rule_id, 0)}


@detections_router.get("/rules")
async def list_rules(db: AsyncSession = Depends(get_async_db)):
    """Lists every detection rule ordered by category and id with its settings and how
    often it has fired; default rules are seeded when the table is empty."""
    await engine.load_rules(db, force=True)           # seeds defaults when empty
    rows = (await db.execute(select(DetectionRules).order_by(DetectionRules.category, DetectionRules.rule_id))).scalars().all()
    return standard_success_response(data=[_rule(r) for r in rows], message="detection rules")


class RulePatch(BaseModel):
    enabled: Optional[bool] = None
    severity: Optional[int] = Field(None, ge=1, le=5)
    params: Optional[dict] = None


@detections_router.patch("/rules/{rule_id}")
async def patch_rule(rule_id: str, req: RulePatch, db: AsyncSession = Depends(get_async_db),
                     user: dict = Depends(verify_token)):
    """Changes a detection rule's enabled flag, severity (1-5) and/or params (merged
    into the existing ones), records the editor and reloads the engine's rules.
    Raises 404 when the rule is unknown."""
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can change detection rules")
    r = (await db.execute(select(DetectionRules).where(DetectionRules.rule_id == rule_id))).scalars().first()
    if not r:
        raise HTTPException(404, "rule not found")
    if req.enabled is not None:
        r.enabled = req.enabled
    if req.severity is not None:
        r.severity = req.severity
    if req.params is not None:
        r.params = {**(r.params or {}), **req.params}
    r.updated_by = user.get("email") or "admin"
    await db.commit(); await db.refresh(r)
    engine.invalidate_rules()
    return standard_success_response(data=_rule(r), message="rule updated")


@detections_router.get("/status")
async def status():
    """Returns the detection engine status: whether it is enabled, the sweep interval,
    its counters, and the alert delivery configuration with the last ten delivery log
    entries."""
    return standard_success_response(data={
        "enabled": settings.detections_enabled,
        "sweep_seconds": settings.detections_sweep_seconds,
        "stats": engine.STATS,
        "delivery": {"min_severity": settings.alert_notify_min_severity,
                     "channels": notify.channels(),
                     "email_to": settings.alert_email_to,
                     "recent": notify.LOG[-10:]},
    }, message="detection engine status")


# ── live test harness ──────────────────────────────────────────────────────
class TestRequest(BaseModel):
    scenario: str
    agent_name: Optional[str] = None


SCENARIOS = {
    "brute_force": "12 failed SSH logins for 'administrator' from one source in 2 minutes",
    "brute_force_success": "9 failures then a successful login for 'svc-backup'",
    "phishing_domain": "a browser resolving secure-login-hdfc-verify.tk",
    "office_spawn": "WINWORD.EXE launching powershell.exe with an encoded command",
    "cpu_spike": "CPU at 97% after two hours around 20%",
    "cpu_drop": "CPU at 1% after two hours around 55%",
    "disk_full": "a disk reporting 96% used",
}


@detections_router.post("/test")
async def run_test(req: TestRequest, db: AsyncSession = Depends(get_async_db),
                   user: dict = Depends(verify_token)):
    """Inject a synthetic scenario and evaluate it right now."""
    if req.scenario not in SCENARIOS:
        raise HTTPException(400, f"scenario must be one of {sorted(SCENARIOS)}")
    agent = (req.agent_name or TEST_AGENT).strip()
    now = datetime.now(timezone.utc)
    before = (await db.execute(
        select(SecurityAlerts.id).where(SecurityAlerts.agent_name == agent))).scalars().all()
    before_ids = set(before)

    events: list[dict] = []
    if req.scenario in ("brute_force", "brute_force_success"):
        n = 12 if req.scenario == "brute_force" else 9
        user_name = "administrator" if req.scenario == "brute_force" else "svc-backup"
        rows = [dict(agent_name=agent, action="login", outcome="failure", severity="medium",
                     collector="auth", username=user_name, auth_source_ip="203.0.113.77",
                     auth_method="ssh", auth_failure_reason="invalid password",
                     timestamp=now - timedelta(seconds=120 - i * 9)) for i in range(n)]
        if req.scenario == "brute_force_success":
            rows.append(dict(agent_name=agent, action="login", outcome="success", severity="info",
                             collector="auth", username=user_name, auth_source_ip="203.0.113.77",
                             auth_method="ssh", timestamp=now - timedelta(seconds=3)))
        await db.execute(insert(AuthEvents), rows)
        await db.commit()
        events = [{"category": "authentication", **r} for r in rows]
    elif req.scenario == "phishing_domain":
        row = dict(agent_name=agent, action="dns", outcome="success", severity="info", collector="network",
                   network_direction="outbound", network_transport="udp", network_dst_ip="203.0.113.9",
                   network_dst_port=443, network_dns_query="secure-login-hdfc-verify.tk",
                   process_name="chrome.exe", timestamp=now)
        await db.execute(insert(NetworkEvents), [row]); await db.commit()
        events = [{"category": "network", **row}]
    elif req.scenario == "office_spawn":
        parent = dict(agent_name=agent, action="start", outcome="success", severity="info", collector="process",
                      process_pid=4321, process_ppid=800, process_name="WINWORD.EXE",
                      process_executable=r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
                      process_command_line='"WINWORD.EXE" /n "Invoice_8831.docm"', process_user="priya.n",
                      timestamp=now - timedelta(seconds=20))
        child = dict(agent_name=agent, action="start", outcome="success", severity="high", collector="process",
                     process_pid=4388, process_ppid=4321, process_name="powershell.exe",
                     process_executable=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                     process_command_line="powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBi…",
                     process_user="priya.n", timestamp=now)
        await db.execute(insert(ProcessEvents), [parent, child]); await db.commit()
        events = [{"category": "process", **child}]
    elif req.scenario in ("cpu_spike", "cpu_drop", "disk_full"):
        base = 20.0 if req.scenario == "cpu_spike" else 55.0
        rows = [dict(agent_name=agent, action="sample", cpu_percent=round(base + random.uniform(-4, 4), 1),
                     memory_percent=48.0, disk_percent=61.0, disk_percent_max=61.0,
                     timestamp=now - timedelta(minutes=110 - i * 5)) for i in range(22)]
        last = dict(agent_name=agent, action="sample", memory_percent=48.0,
                    cpu_percent=97.0 if req.scenario == "cpu_spike" else 1.0 if req.scenario == "cpu_drop" else base,
                    disk_percent=96.0 if req.scenario == "disk_full" else 61.0,
                    disk_percent_max=96.0 if req.scenario == "disk_full" else 61.0, timestamp=now)
        await db.execute(insert(CapacityMonitoringEvents), rows + [last]); await db.commit()

    # evaluate through the real engine paths
    raised = 0
    if events:
        raised += await engine.evaluate_batch(agent, events)
    raised += await engine.sweep()

    after = (await db.execute(
        select(SecurityAlerts).where(SecurityAlerts.agent_name == agent)
        .order_by(SecurityAlerts.last_seen.desc()).limit(10))).scalars().all()
    new = [a for a in after if a.id not in before_ids]
    return standard_success_response(data={
        "scenario": req.scenario, "injected": SCENARIOS[req.scenario], "agent_name": agent,
        "alerts_raised": raised,
        "alerts": [{"id": a.id, "rule_id": a.rule_id, "severity": a.severity, "entity": a.entity,
                    "detail": a.detail, "event_count": a.event_count,
                    "last_seen": a.last_seen.isoformat() if a.last_seen else None} for a in new],
        "delivery": notify.LOG[-len(new):] if new else [],
        "note": ("Synthetic telemetry was written under agent '%s' and evaluated by the same "
                 "code path live events take; alerts are visible in the SOC feed." % agent),
    }, message="scenario evaluated")
