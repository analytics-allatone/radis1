"""
api/v1/compliance_patch_api.py — v9.1 patch level data and the OS-level
compliance report (Compliance → Patches / OS compliance).

GET  /compliance/patches                       fleet tiles + one row per agent
GET  /compliance/patches/builds                latest known Windows builds (admin-maintained)
PUT  /compliance/patches/builds                replace that table (admin)
GET  /compliance/patches/{agent}               inventory + items (filters kind, severity, q)
GET  /compliance/patches/{agent}/export.csv    the same items as CSV
POST /compliance/patches/{agent}/scan          ask the agent for a fresh inventory (analyst)
GET  /compliance/os                            fleet score per OS, per-agent scores, failed controls
GET  /compliance/os/trend                      daily score history (agent optional)
GET  /compliance/os/report[.pdf]               the report JSON / branded PDF (agent optional)
GET  /compliance/os/{agent}                    one agent's control table with evidence
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional, List

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select, delete
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token, verify_admin_token, verify_analyst_token
from db.db import get_async_db
from models.compliance_model import WindowsBuilds
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

patch_router = APIRouter(prefix="/compliance")


async def _rule_days() -> tuple[int, int]:
    """PATCH-OVERDUE / PATCH-REBOOT-PENDING thresholds from detection_rules (console-tunable)."""
    try:
        from detections.engine import load_rules
        from db.db import get_async_session
        async with get_async_session() as db:
            rules = await load_rules(db)
        return (int((rules.get("PATCH-OVERDUE") or {}).get("params", {}).get("days", 30)),
                int((rules.get("PATCH-REBOOT-PENDING") or {}).get("params", {}).get("days", 7)))
    except Exception:                                        # noqa: BLE001
        return 30, 7


# ── patches ──────────────────────────────────────────────────────────────────
@patch_router.get("/patches")
async def patches_fleet(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns the fleet patch picture: tiles (agents with pending security updates, agents with overdue security
    updates — pending longer than the PATCH-OVERDUE days —, reboot pending / overdue, agents whose Windows build is
    behind the admin-entered latest build, last and oldest scan, per-OS totals) and one row per enrolled agent with
    its latest inventory (OS, build and build comparison, installed / pending security / critical / total, last
    install, reboot pending since, kernel running vs installed, scan age, collector errors). Agents that have not
    sent an inventory have `inventory: null`."""
    from compliance.patches import fleet
    overdue, reboot = await _rule_days()
    return standard_success_response(data=await fleet(db, overdue, reboot), message="Patch inventory")


class BuildIn(BaseModel):
    build: str = Field(..., min_length=4, max_length=16, pattern=r"^\d{4,6}$")
    label: Optional[str] = Field(None, max_length=128)
    latest_ubr: Optional[int] = Field(None, ge=0, le=999999)
    latest_kb: Optional[str] = Field(None, max_length=32)
    released_at: Optional[str] = None
    note: Optional[str] = Field(None, max_length=255)


class BuildsIn(BaseModel):
    builds: List[BuildIn]


def _build_dict(b: WindowsBuilds) -> dict:
    return {"id": b.id, "build": b.build, "label": b.label, "latest_ubr": b.latest_ubr, "latest_kb": b.latest_kb,
            "released_at": b.released_at.isoformat() if b.released_at else None, "note": b.note,
            "updated_by": b.updated_by, "updated_at": b.updated_at.isoformat() if b.updated_at else None}


@patch_router.get("/patches/builds")
async def builds_list(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns the admin-maintained table of latest known Windows builds: per major build (e.g. 26100 = Windows 11
    24H2) the latest UBR, the KB that ships it, its release date and a note. The Patches tab compares each Windows
    agent's build.UBR against it; a version with no row is shown as unknown, never guessed."""
    rows = (await db.execute(select(WindowsBuilds).order_by(WindowsBuilds.build.desc()))).scalars().all()
    return standard_success_response(data=[_build_dict(b) for b in rows], message="Latest Windows builds")


@patch_router.put("/patches/builds")
async def builds_replace(req: BuildsIn, request: Request, db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_admin_token)):
    """Replaces the latest-builds table with the given rows (admin / super_admin; audited). Each row: build
    (4–6 digits), label, latest_ubr, latest_kb, released_at (ISO date), note. Duplicate builds are rejected (422)."""
    seen = set()
    for b in req.builds:
        if b.build in seen:
            raise HTTPException(status_code=422, detail=f"build {b.build} listed twice")
        seen.add(b.build)
    await db.execute(delete(WindowsBuilds))
    for b in req.builds:
        rel = None
        if b.released_at:
            try:
                rel = datetime.fromisoformat(b.released_at.replace("Z", "+00:00"))
                rel = rel if rel.tzinfo else rel.replace(tzinfo=timezone.utc)
            except ValueError:
                raise HTTPException(status_code=422, detail=f"released_at for build {b.build} must be a date (YYYY-MM-DD)")
        db.add(WindowsBuilds(build=b.build, label=(b.label or "").strip() or None, latest_ubr=b.latest_ubr,
                             latest_kb=(b.latest_kb or "").strip() or None, released_at=rel, note=(b.note or "").strip() or None,
                             updated_by=user.get("email") or user.get("sub")))
    await db.flush()
    await audit(db, request, action="compliance.patches.builds", actor=user, detail={"builds": len(req.builds)}, commit=False)
    await db.commit()
    rows = (await db.execute(select(WindowsBuilds).order_by(WindowsBuilds.build.desc()))).scalars().all()
    return standard_success_response(data=[_build_dict(b) for b in rows], message="Latest Windows builds saved")


@patch_router.get("/patches/{agent_name}")
async def patches_agent(agent_name: str, kind: Optional[str] = Query(None, pattern="^(installed|pending)$"),
                        severity: Optional[str] = Query(None, pattern="^(critical|security|definition|driver|other)$"),
                        q: Optional[str] = Query(None, max_length=120), limit: int = Query(2000, ge=1, le=2000),
                        db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns one agent's latest patch inventory (same fields as the fleet row, plus Defender signature details,
    sources and errors) with its items: kind installed | pending, id (KB / package), title, severity (critical,
    security, definition, driver, other), date (installed on / released), first_seen (when RADIS first saw a
    pending item), age in days, source, and version / advisory / MSRC severity where known. Filters: kind,
    severity, q (id or title contains). 404 when the agent has not sent an inventory."""
    from compliance.patches import agent_detail
    d = await agent_detail(db, agent_name, kind, severity, q, limit)
    if d is None:
        raise HTTPException(status_code=404, detail="no patch inventory from this agent yet (agent v9.1 patch collector, online)")
    return standard_success_response(data=d, message="Patch inventory")


@patch_router.get("/patches/{agent_name}/export.csv")
async def patches_agent_csv(agent_name: str, kind: Optional[str] = Query(None, pattern="^(installed|pending)$"),
                            severity: Optional[str] = Query(None, pattern="^(critical|security|definition|driver|other)$"),
                            q: Optional[str] = Query(None, max_length=120),
                            db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Downloads the agent's patch items (same filters as GET /compliance/patches/{agent}) as CSV: agent, kind, id,
    title, severity, date, first_seen, age_days, source, version, advisory, msrc_severity."""
    from compliance.patches import agent_detail, items_csv
    d = await agent_detail(db, agent_name, kind, severity, q, 2000)
    if d is None:
        raise HTTPException(status_code=404, detail="no patch inventory from this agent yet")
    name = f"guardlynx-patches-{agent_name}-{datetime.now(timezone.utc):%Y%m%d-%H%M}.csv"
    return Response(content=items_csv(d), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@patch_router.post("/patches/{agent_name}/scan")
async def patches_scan(agent_name: str, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_analyst_token)):
    """Asks the agent to collect and send its patch inventory now (MQTT command `patch_scan`; up to 15 min on
    Windows because the Windows Update search contacts WU/WSUS) and returns the agent's answer (counts, reboot
    pending, collector errors). Analyst, admin or super_admin; audited. 504 if the agent does not answer, 409 if
    its version has no patch collector."""
    from utils.mqtt_utils import mqtt_request
    reply = await mqtt_request(agent_name=agent_name, command="patch_scan", args={}, timeout=900.0)
    if not reply:
        raise HTTPException(status_code=504, detail="agent did not answer (offline?)")
    res = reply.get("result") if isinstance(reply, dict) else None
    if not isinstance(res, dict) or res.get("success") is not True:
        raise HTTPException(status_code=409, detail=(res or {}).get("error") if isinstance(res, dict) else
                            "this agent version has no patch collector — deploy agent v9.1")
    await audit(db, request, action="compliance.patches.scan", actor=user, target_type="agent", target_id=agent_name,
                detail={"pending_total": res.get("pending_total"), "pending_security": res.get("pending_security")})
    return standard_success_response(data=res, message="Patch inventory collected")


# ── OS compliance ─────────────────────────────────────────────────────────────
@patch_router.get("/os")
async def os_fleet(days: int = Query(30, ge=1, le=365), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns the OS-level compliance report as JSON: summary (agents, judged, fleet score, lowest agent, failed and
    unknown checks), score per OS family, one row per agent (score, pass / fail / unknown / N/A counts, when judged,
    the full check list with result, evidence and remediation), the failed controls across the fleet with the agents
    that fail each, and the daily score trend over `days`. Agents without a benchmark judgement say why."""
    from compliance.os_report import build_report
    return standard_success_response(data=await build_report(db, None, days), message="OS compliance")


@patch_router.get("/os/trend")
async def os_trend(agent: Optional[str] = None, days: int = Query(30, ge=1, le=365),
                   db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns the daily OS benchmark score per agent (last judgement of each day) for the last `days` days, for
    one agent or all, from the os_compliance_results history."""
    from compliance.os_report import trend
    return standard_success_response(data=await trend(db, agent, days), message="OS compliance trend")


@patch_router.get("/os/report")
async def os_report_json(agent: Optional[str] = None, days: int = Query(30, ge=1, le=365),
                         db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Same as GET /compliance/os, optionally narrowed to one agent (404 if that agent is not enrolled)."""
    from compliance.os_report import build_report
    rep = await build_report(db, agent, days)
    if agent and not rep["agents"]:
        raise HTTPException(status_code=404, detail="unknown agent")
    return standard_success_response(data=rep, message="OS compliance report")


@patch_router.get("/os/report.pdf")
async def os_report_pdf(agent: Optional[str] = None, days: int = Query(30, ge=1, le=365),
                        db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Downloads the OS-level compliance report as a branded PDF: cover, summary (fleet score, per-OS table, agent
    table), failed controls with remediation and the agents failing each, then one page per judged agent with its
    full check table and evidence. `agent` narrows it to one agent."""
    from compliance.os_report import build_report, build_pdf
    rep = await build_report(db, agent, days)
    if agent and not rep["agents"]:
        raise HTTPException(status_code=404, detail="unknown agent")
    name = f"guardlynx-os-compliance{('-' + agent) if agent else ''}-{datetime.now(timezone.utc):%Y%m%d-%H%M}.pdf"
    return Response(content=build_pdf(rep), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@patch_router.get("/os/{agent_name}")
async def os_agent(agent_name: str, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns one agent's latest OS benchmark judgement: score, counts, benchmark name, when it was judged and from
    which posture, and every check (id, title, CIS reference, category, result pass | fail | unknown |
    not_applicable, the evidence string, remediation for anything not passing). 404 if the agent has no judgement."""
    from compliance.os_report import latest_per_agent
    r = (await latest_per_agent(db)).get(agent_name)
    if r is None:
        raise HTTPException(status_code=404, detail="no OS benchmark judgement for this agent yet (needs a posture report from agent v9.1)")
    return standard_success_response(data={
        "agent_name": r.agent_name, "os_family": r.os_family, "benchmark": r.benchmark, "score": r.score,
        "passed": r.passed, "failed": r.failed, "unknown": r.unknown, "not_applicable": r.not_applicable,
        "judged_at": r.ts.isoformat() if r.ts else None, "collected_at": r.collected_at.isoformat() if r.collected_at else None,
        "results": r.results or []}, message="OS compliance")
