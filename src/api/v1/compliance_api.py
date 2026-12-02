"""
api/v1/compliance_api.py — data for the /app/compliance dashboard.

GET  /compliance/dashboard          everything the page needs in one call
GET  /compliance/overview           KPI tiles
GET  /compliance/inventory          by class / owner / coverage / unmanaged
GET  /compliance/patching?type=os|db
GET  /compliance/sources            regulatory sources + sync state
GET  /compliance/controls           list (filter: source, verdict, category)
GET  /compliance/controls/{id}      requirement → clause → evidence → verdict
GET  /compliance/deviations         NEW / CLOSED / REOPENED diff vs previous run
GET  /compliance/routing-rules
GET  /compliance/dataflow           static description of the pipeline
GET  /compliance/scheduled-reports  + POST / PUT / DELETE, /{id}/run, /{id}/runs
GET  /compliance/report-types       generators, cadences, channels and senders for the editor
POST /compliance/sources/upload-pdf customer policy PDF as a rule source
POST /compliance/evaluate           run the evidence engine now (v8.8)
GET  /compliance/report[.pdf]       RBI / DPDP / all-framework evidence report (v8.8)
GET  /compliance/posture            latest endpoint posture per agent (v8.8)
POST /compliance/controls/{id}/attestations   manual evidence + attestation (v8.8)
POST /compliance/seed-demo          (super_admin, dev flag only) load SAMPLE data

v8.8: verdicts come from the evidence engine (compliance/evidence.py). Rows the
dev-only seeder wrote ("SAMPLE…", "demo-…", engine IS NULL) are hidden unless
COMPLIANCE_DEMO_SEED is on outside production.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Optional, List

from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile, File, Form, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select, func, case, and_, desc, text
from sqlalchemy.ext.asyncio import AsyncSession

from db.db import get_async_db
from auth.jwt_auth import verify_token, verify_admin_token, verify_superadmin_token, verify_analyst_token
from core.settings import settings
from compliance.evidence import ENGINE
from models.compliance_model import (Assets, PatchStatus, RegulatorySources, ComplianceControls,
                                     ComplianceReportRuns, ComplianceDeviations, AlertRoutingRules,
                                     ScheduledReports, ScheduledReportRuns, ComplianceAttestations, AgentPosture)
from models.security_alert_model import SecurityAlerts
from models.agent_model import Agents
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from compliance import seed as seeder
from auth import rbac   # v9.3 organization / agent scope
from auth.rbac import Principal, require

compliance_router = APIRouter(prefix="/compliance")


def _iso(dt: Optional[datetime]) -> Optional[str]:
    return dt.isoformat() if dt else None


def _demo() -> bool:
    return settings.demo_seed_active


def _ctrl_real():
    """Engine-produced controls only (sample/legacy rows hidden) unless in dev sample mode."""
    return [] if _demo() else [ComplianceControls.engine == ENGINE]


def _asset_real():
    return [] if _demo() else [~Assets.asset_key.like("demo-%")]


def _source_real():
    return [] if _demo() else [~RegulatorySources.name.like("SAMPLE%"),
                               ~func.coalesce(RegulatorySources.sync_detail, "").like("SAMPLE%")]


def _run_real():
    return [] if _demo() else [ComplianceReportRuns.summary["engine"].astext == ENGINE]


def _row(obj, skip=("_sa_instance_state", "file_data")) -> dict:
    out = {}
    for k, v in vars(obj).items():
        if k in skip:
            continue
        out[k] = _iso(v) if isinstance(v, datetime) else v
    return out


# ── overview ─────────────────────────────────────────────────────────────────

async def _overview(db: AsyncSession) -> dict:
    assets_total = (await db.execute(select(func.count()).select_from(Assets).where(*_asset_real()))).scalar() or 0
    managed = (await db.execute(select(func.count()).select_from(Assets).where(Assets.managed.is_(True), *_asset_real()))).scalar() or 0

    async def _pct(ctype: str):
        q = select(func.count(), func.sum(case((PatchStatus.compliant.is_(True), 1), else_=0)),
                   func.sum(case((PatchStatus.end_of_support.is_(True), 1), else_=0)),
                   func.sum(case((PatchStatus.sla_breached.is_(True), 1), else_=0))
                   ).join(Assets, Assets.id == PatchStatus.asset_id).where(PatchStatus.component_type == ctype, *_asset_real())
        total, ok, eos, breached = (await db.execute(q)).one()
        total = total or 0
        return {"total": total, "compliant": int(ok or 0), "eos": int(eos or 0), "sla_breached": int(breached or 0),
                "percent": round(100.0 * (ok or 0) / total, 1) if total else None}

    os_n1 = await _pct("os")
    db_n1 = await _pct("db")

    verdicts = dict((await db.execute(
        select(ComplianceControls.verdict, func.count()).where(*_ctrl_real()).group_by(ComplianceControls.verdict))).all())
    controls_total = sum(verdicts.values())
    passing = verdicts.get("pass", 0)
    manual = verdicts.get("manual", 0)
    automated = controls_total - manual

    latest_run = (await db.execute(select(ComplianceReportRuns).where(*_run_real())
                                   .order_by(desc(ComplianceReportRuns.run_at)).limit(1))).scalars().first()
    dev_q = select(ComplianceDeviations.change, func.count()).group_by(ComplianceDeviations.change)
    if latest_run:
        dev_q = dev_q.where(ComplianceDeviations.run_id == latest_run.id)
    changes = dict((await db.execute(dev_q)).all())
    open_devs = (await db.execute(select(func.count()).select_from(ComplianceDeviations)
                                  .join(ComplianceControls, ComplianceControls.control_id == ComplianceDeviations.control_id)
                                  .where(ComplianceDeviations.state == "open", *_ctrl_real()))).scalar() or 0

    crit_alerts = (await db.execute(select(func.count()).select_from(SecurityAlerts)
                                    .where(SecurityAlerts.severity >= 4,
                                           SecurityAlerts.last_seen >= text("now() - interval '24 hours'")))).scalar() or 0
    crit_devs = (await db.execute(select(func.count()).select_from(ComplianceDeviations)
                                  .join(ComplianceControls, ComplianceControls.control_id == ComplianceDeviations.control_id)
                                  .where(ComplianceDeviations.state == "open", *_ctrl_real(),
                                         ComplianceDeviations.severity == "critical"))).scalar() or 0

    return {
        "assets": {"total": assets_total, "managed": managed, "unmanaged": assets_total - managed,
                   "coverage_percent": round(100.0 * managed / assets_total, 1) if assets_total else None},
        "os_n1": os_n1,
        "db_n1": db_n1,
        "controls": {"total": controls_total, "passing": passing,
                     "partial": verdicts.get("partial", 0), "failing": verdicts.get("fail", 0),
                     "not_assessed": verdicts.get("not_assessed", 0), "manual": manual, "automated": automated,
                     # share of AUTOMATED controls that pass; manual controls never count as passing
                     "percent": round(100.0 * passing / automated, 1) if automated else None},
        "deviations": {"open": open_devs, "new": changes.get("NEW", 0), "closed": changes.get("CLOSED", 0),
                       "reopened": changes.get("REOPENED", 0), "unchanged": changes.get("UNCHANGED", 0)},
        "critical_alerts": {"security_24h": crit_alerts, "compliance_open": crit_devs},
        "last_run": _row(latest_run) if latest_run else None,
    }


@compliance_router.get("/overview")
async def overview(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns the compliance KPI tiles: asset totals and coverage, OS and DB patch compliance, control verdict counts (pass/partial/fail/not_assessed/manual; `percent` = passing share of the automated controls), deviation change counts from the latest evidence-engine run, critical security alerts in the last 24 hours, open critical deviations and the last run. Seeded sample rows are excluded unless the dev sample flag is on."""
    return standard_success_response(data=await _overview(db), message="Compliance overview")


# ── inventory ────────────────────────────────────────────────────────────────

async def _inventory(db: AsyncSession) -> dict:
    real = _asset_real()
    _p = rbac.current_principal()   # v9.3: a console request is limited to the caller's agents' assets
    if _p is not None and rbac.agent_clause(_p, Assets.agent_name) is not None:
        real = [*real, rbac.agent_clause(_p, Assets.agent_name)]
    by_class = [{"asset_class": c, "total": t, "managed": int(m or 0)} for c, t, m in (await db.execute(
        select(Assets.asset_class, func.count(), func.sum(case((Assets.managed.is_(True), 1), else_=0)))
        .where(*real).group_by(Assets.asset_class).order_by(desc(func.count())))).all()]
    by_owner = [{"owner": o or "— unassigned —", "total": t, "managed": int(m or 0)} for o, t, m in (await db.execute(
        select(Assets.owner, func.count(), func.sum(case((Assets.managed.is_(True), 1), else_=0)))
        .where(*real).group_by(Assets.owner).order_by(desc(func.count())))).all()]
    by_via = [{"discovered_via": v or "unknown", "total": t} for v, t in (await db.execute(
        select(Assets.discovered_via, func.count()).where(*real).group_by(Assets.discovered_via))).all()]
    unmanaged = [_row(a) for a in (await db.execute(
        select(Assets).where(Assets.managed.is_(False), *real).order_by(Assets.criticality, Assets.display_name))).scalars().all()]
    _ac = [c for c in [rbac.agent_clause(_p, Agents.agent_name) if _p is not None else None] if c is not None]
    agents_active = (await db.execute(select(func.count()).select_from(Agents).where(Agents.is_active.is_(True), *_ac))).scalar() or 0
    agents_total = (await db.execute(select(func.count()).select_from(Agents).where(*_ac))).scalar() or 0
    return {"by_class": by_class, "by_owner": by_owner, "by_discovery": by_via, "unmanaged": unmanaged,
            "agents": {"total": agents_total, "active": agents_active}}


@compliance_router.get("/inventory")
async def inventory(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                    p: Principal = Depends(require(("compliance", "policies")))):
    """Returns the asset inventory grouped by asset class, owner and discovery method, the list of unmanaged assets, and total/active agent counts. v9.3: assets of the caller's agents only (assets without an agent only for users who see the whole Default organization)."""
    return standard_success_response(data=await _inventory(db), message="Inventory")


# ── patching ─────────────────────────────────────────────────────────────────

async def _patching(db: AsyncSession, ctype: str) -> dict:
    rows = (await db.execute(
        select(PatchStatus, Assets).join(Assets, Assets.id == PatchStatus.asset_id)
        .where(PatchStatus.component_type == ctype, *_asset_real()).order_by(PatchStatus.family, Assets.display_name))).all()
    families: dict[str, dict] = {}
    items = []
    for p, a in rows:
        f = families.setdefault(p.family, {"family": p.family, "current_version": p.current_version,
                                           "previous_version": p.previous_version, "total": 0,
                                           "N": 0, "N-1": 0, "older": 0, "eos": 0, "unknown": 0,
                                           "exceptions": 0, "sla_breached": 0})
        f["total"] += 1
        f[p.level if p.level in f else "unknown"] += 1
        if p.exception_reason:
            f["exceptions"] += 1
        if p.sla_breached:
            f["sla_breached"] += 1
        d = _row(p)
        d.update({"asset_key": a.asset_key, "asset_name": a.display_name, "owner": a.owner,
                  "environment": a.environment, "criticality": a.criticality, "asset_class": a.asset_class})
        items.append(d)
    for f in families.values():
        ok = f["N"] + f["N-1"] + f["exceptions"]
        f["compliant_percent"] = round(100.0 * min(ok, f["total"]) / f["total"], 1) if f["total"] else None
    return {"component_type": ctype, "families": list(families.values()), "items": items,
            "exceptions": [i for i in items if i.get("exception_reason")],
            "sla_breaches": [i for i in items if i.get("sla_breached")],
            "end_of_support": [i for i in items if i.get("end_of_support")]}


@compliance_router.get("/patching")
async def patching(type: str = Query("os", pattern="^(os|db)$"), db: AsyncSession = Depends(get_async_db),
                   user: dict = Depends(verify_token)):
    """Returns the patch posture for one component type selected by the query parameter type (os or db): per-family N/N-1/older/EoS counts with a compliance percentage, every asset's patch row, and the exception, SLA-breach and end-of-support subsets."""
    return standard_success_response(data=await _patching(db, type), message=f"{type} patch posture")


# ── sources / controls ───────────────────────────────────────────────────────

async def _sources(db: AsyncSession) -> list[dict]:
    srcs = (await db.execute(select(RegulatorySources).where(*_source_real())
                             .order_by(RegulatorySources.kind, RegulatorySources.code))).scalars().all()
    verdicts = (await db.execute(select(ComplianceControls.source_code, ComplianceControls.verdict, func.count())
                                 .where(*_ctrl_real())
                                 .group_by(ComplianceControls.source_code, ComplianceControls.verdict))).all()
    vmap: dict[str, dict] = {}
    for code, v, n in verdicts:
        vmap.setdefault(code, {})[v] = n
    out = []
    for s in srcs:
        d = _row(s)
        v = vmap.get(s.code, {})
        total = sum(v.values())
        auto = total - v.get("manual", 0)
        d["verdicts"] = {"pass": v.get("pass", 0), "partial": v.get("partial", 0), "fail": v.get("fail", 0),
                         "not_assessed": v.get("not_assessed", 0), "manual": v.get("manual", 0), "total": total,
                         "automated": auto,
                         "pass_percent": round(100.0 * v.get("pass", 0) / auto, 1) if auto else None}
        out.append(d)
    return out


@compliance_router.get("/sources")
async def sources(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns every regulatory source with its sync state and, per source, the pass/partial/fail/not_assessed/manual control counts and the passing percentage of its automated controls."""
    return standard_success_response(data=await _sources(db), message="Regulatory sources")


async def _controls(db: AsyncSession, source: Optional[str] = None, verdict: Optional[str] = None,
                    category: Optional[str] = None) -> list[dict]:
    q = select(ComplianceControls).where(*_ctrl_real())
    if source:
        q = q.where(ComplianceControls.source_code == source)
    if verdict:
        q = q.where(ComplianceControls.verdict == verdict)
    if category:
        q = q.where(ComplianceControls.category == category)
    sev_order = case((ComplianceControls.severity == "critical", 0), (ComplianceControls.severity == "high", 1),
                     (ComplianceControls.severity == "medium", 2), else_=3)
    ver_order = case((ComplianceControls.verdict == "fail", 0), (ComplianceControls.verdict == "partial", 1),
                     (ComplianceControls.verdict == "not_assessed", 2), (ComplianceControls.verdict == "manual", 3), else_=4)
    rows = (await db.execute(q.order_by(ver_order, sev_order, ComplianceControls.control_id))).scalars().all()
    return [_row(c) for c in rows]


@compliance_router.get("/controls")
async def controls(source: Optional[str] = None, verdict: Optional[str] = None, category: Optional[str] = None,
                   db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns compliance controls ordered by verdict (fail, partial, not_assessed, manual, pass) then severity, each with its evidence items, per-agent results, coverage gaps, evidence sources and automation (automated/manual). Optional query parameters source, verdict and category narrow the list."""
    return standard_success_response(data=await _controls(db, source, verdict, category), message="Controls")


@compliance_router.get("/controls/{control_id}")
async def control_detail(control_id: str, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns one control by its control_id together with its regulatory source, its attestations (manual evidence, newest first, without file contents) and every deviation recorded against it, each with the affected asset. Raises 404 if the control does not exist."""
    c = (await db.execute(select(ComplianceControls).where(ComplianceControls.control_id == control_id, *_ctrl_real()))).scalars().first()
    if not c:
        raise HTTPException(status_code=404, detail="Control not found")
    src = (await db.execute(select(RegulatorySources).where(RegulatorySources.code == c.source_code))).scalars().first()
    devs = (await db.execute(select(ComplianceDeviations, Assets).outerjoin(Assets, Assets.id == ComplianceDeviations.asset_id)
                             .where(ComplianceDeviations.control_id == control_id)
                             .order_by(desc(ComplianceDeviations.opened_at)))).all()
    d = _row(c)
    d["source"] = _row(src) if src else None
    from compliance.evidence import attestation_dict
    d["attestations"] = [attestation_dict(a) for a in (await db.execute(
        select(ComplianceAttestations).where(ComplianceAttestations.control_id == control_id,
                                             ComplianceAttestations.revoked_at.is_(None))
        .order_by(desc(ComplianceAttestations.attested_at)))).scalars().all()]
    d["deviations"] = []
    for dev, a in devs:
        r = _row(dev)
        r["asset"] = {"asset_key": a.asset_key, "display_name": a.display_name, "owner": a.owner} if a else None
        d["deviations"].append(r)
    return standard_success_response(data=d, message="Control detail")


# ── deviations ───────────────────────────────────────────────────────────────

async def _deviations(db: AsyncSession, change: Optional[str] = None, state: Optional[str] = None) -> dict:
    runs = (await db.execute(select(ComplianceReportRuns).where(*_run_real())
                             .order_by(desc(ComplianceReportRuns.run_at)).limit(2))).scalars().all()
    latest = runs[0] if runs else None
    previous = runs[1] if len(runs) > 1 else None
    q = (select(ComplianceDeviations, ComplianceControls, Assets)
         .join(ComplianceControls, ComplianceControls.control_id == ComplianceDeviations.control_id)
         .outerjoin(Assets, Assets.id == ComplianceDeviations.asset_id)
         .where(*_ctrl_real()))
    if latest:
        q = q.where(ComplianceDeviations.run_id == latest.id)
    if change:
        q = q.where(ComplianceDeviations.change == change.upper())
    if state:
        q = q.where(ComplianceDeviations.state == state)
    chg_order = case((ComplianceDeviations.change == "NEW", 0), (ComplianceDeviations.change == "REOPENED", 1),
                     (ComplianceDeviations.change == "CLOSED", 2), else_=3)
    sev_order = case((ComplianceDeviations.severity == "critical", 0), (ComplianceDeviations.severity == "high", 1),
                     (ComplianceDeviations.severity == "medium", 2), else_=3)
    rows = (await db.execute(q.order_by(chg_order, sev_order, desc(ComplianceDeviations.opened_at)))).all()
    items = []
    for dev, ctrl, a in rows:
        r = _row(dev)
        r["control_title"] = ctrl.title
        r["source_code"] = ctrl.source_code
        r["category"] = ctrl.category
        r["asset"] = {"asset_key": a.asset_key, "display_name": a.display_name, "owner": a.owner} if a else None
        items.append(r)
    summary = {k: sum(1 for i in items if i["change"] == k) for k in ("NEW", "CLOSED", "REOPENED", "UNCHANGED")}
    rules = await _routing(db)
    return {"latest_run": _row(latest) if latest else None, "previous_run": _row(previous) if previous else None,
            "summary": summary, "items": items, "routing_rules": rules}


@compliance_router.get("/deviations")
async def deviations(change: Optional[str] = None, state: Optional[str] = None,
                     db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns the deviations of the latest report run, each with its control title, source, category and asset, plus a NEW/CLOSED/REOPENED/UNCHANGED summary, the latest and previous runs and the alert routing rules. Optional query parameters change and state filter the items."""
    return standard_success_response(data=await _deviations(db, change, state), message="Deviations")


class AckRequest(BaseModel):
    note: Optional[str] = None


@compliance_router.post("/deviations/{deviation_id}/acknowledge")
async def acknowledge_deviation(deviation_id: int, req: AckRequest, request: Request,
                                db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Marks a deviation as acknowledged by the signed-in user's email with the current timestamp, writes a compliance.deviation.ack audit entry with the optional note, and returns the updated row. Raises 404 if the deviation does not exist."""
    dev = (await db.execute(select(ComplianceDeviations).where(ComplianceDeviations.id == deviation_id))).scalars().first()
    if not dev:
        raise HTTPException(status_code=404, detail="Deviation not found")
    dev.acknowledged_by = user.get("email")
    dev.acknowledged_at = datetime.now(timezone.utc)
    await db.commit()
    await audit(db, request, action="compliance.deviation.ack", actor=user, target_type="deviation",
                target_id=deviation_id, detail={"note": req.note})
    return standard_success_response(data=_row(dev), message="Acknowledged")


async def _routing(db) -> list[dict]:
    rows = [_row(r) for r in (await db.execute(select(AlertRoutingRules).order_by(AlertRoutingRules.id))).scalars().all()]
    if not _demo():                  # seeded sample rules target @sample-bank.in addresses
        import json as _json
        rows = [r for r in rows if "sample-bank.in" not in _json.dumps(r.get("channels") or []).lower()]
    return rows


@compliance_router.get("/routing-rules")
async def routing_rules(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns all alert routing rules ordered by id (seeded sample rules are hidden outside dev sample mode)."""
    return standard_success_response(data=await _routing(db), message="Alert routing rules")


# ── data flow (static description of the pipeline) ──────────────────────────

DATAFLOW = {
    "stages": [
        {"id": "sources", "title": "Sources", "items": [
            {"name": "RADIS-Agents", "detail": "auth, process, network, file, USB, capacity; endpoint posture every 6 h (Windows / Linux)"},
            {"name": "DB / web / app probes", "detail": "PostgreSQL, MySQL, Oracle, Redis, MongoDB, nginx, Apache, WildFly"},
            {"name": "Firewalls (syslog)", "detail": "perimeter devices registered under XDR → Firewalls"},
            {"name": "WAF gateway & email security", "detail": "site modes, mail connectors"},
            {"name": "Console configuration", "detail": "users / two-factor, retention settings"},
        ]},
        {"id": "collection", "title": "Collection", "items": [
            {"name": "MQTT (per-agent accounts, QoS 1)", "detail": "offline buffering on the agent"},
            {"name": "Batch ingest", "detail": "size + time based batching into the event tables"},
        ]},
        {"id": "normalise", "title": "Normalise & enrich", "items": [
            {"name": "Common event schema", "detail": "flattened per-category tables"},
            {"name": "Agent → asset", "detail": "every enrolled agent is an inventory asset"},
            {"name": "Posture normalisation", "detail": "Windows and Linux facts mapped to one schema"},
        ]},
        {"id": "engine", "title": "Detection & compliance engine", "items": [
            {"name": "Sigma rules + stateful detections", "detail": "brute force, phishing chains, AI shadow routes → security_alerts"},
            {"name": "Compliance evaluation", "detail": "control → evidence (agents, data, time) → verdict; manual controls need an attestation; diff vs previous run → NEW/CLOSED/REOPENED"},
        ]},
        {"id": "outputs", "title": "Outputs", "items": [
            {"name": "Dashboards & evidence report", "detail": "this page; RBI / DPDP report as PDF"},
            {"name": "Scheduled reports", "detail": "PDF by email (attached), Slack / Teams (summary) — Administration → Policies"},
            {"name": "Audit trail", "detail": "every admin action, attestation and acknowledgement"},
        ]},
    ],
    "rule_sources": [
        {"name": "Built-in RBI library", "feeds": "engine", "detail": "Cyber Security Framework 2016 Annex 1 + IT Governance Master Direction 2023, mapped to evidence"},
        {"name": "DPDP Act 2023", "feeds": "engine", "detail": "§8 security safeguards mapped to evidence"},
        {"name": "Customer PDFs", "feeds": "engine", "detail": "registered as rule sources; requirement mapping is manual"},
    ],
}


@compliance_router.get("/dataflow")
async def dataflow(user: dict = Depends(verify_token)):
    """Returns the static description of the compliance data pipeline (sources, collection, normalisation, engine and outputs stages plus rule sources)."""
    return standard_success_response(data=DATAFLOW, message="Data flow")


# ── scheduled reports ────────────────────────────────────────────────────────

class ScheduledReportIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    report_type: str = "rbi"
    cadence: str = Field("daily", pattern="^(daily|weekly|monthly)$")
    run_time: str = Field("07:00", pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    timezone: str = "Asia/Kolkata"
    day_of_week: Optional[int] = Field(None, ge=0, le=6)       # weekly: 0 = Monday
    day_of_month: Optional[int] = Field(None, ge=1, le=28)     # monthly
    format: str = Field("pdf", pattern="^pdf$")
    recipients: List[str] = []                                 # email addresses
    channel_ids: List[int] = []                                # saved communication channels
    channels: List[str] = []                                   # informational: kinds chosen in the editor
    sender_account_id: Optional[int] = None                    # channel_accounts id; None = server .env sender
    filters: Optional[dict] = None
    enabled: bool = True
    cron: Optional[str] = None                                 # ignored — derived from the fields above


def _sched_row(r) -> dict:
    d = _row(r)
    from compliance.scheduler import REPORT_TYPES, cron_of
    d["report_label"] = REPORT_TYPES.get(r.report_type, {}).get("label", r.report_type)
    d["cron"] = cron_of(r)
    return d


async def _validate_schedule(db: AsyncSession, req: ScheduledReportIn) -> dict:
    from zoneinfo import ZoneInfo
    from compliance.scheduler import REPORT_TYPES, EMAIL_RE
    from models.user_model import CommunicationChannel
    from models.channel_account_model import ChannelAccount
    if req.report_type not in REPORT_TYPES:
        raise HTTPException(status_code=422, detail=f"report_type must be one of {', '.join(REPORT_TYPES)}")
    try:
        ZoneInfo(req.timezone)
    except Exception:
        raise HTTPException(status_code=422, detail=f"unknown time zone '{req.timezone}'")
    bad = [r for r in req.recipients if not EMAIL_RE.match(r.strip())]
    if bad:
        raise HTTPException(status_code=422, detail=f"not an email address: {', '.join(bad)}")
    if req.channel_ids:
        have = {i for (i,) in (await db.execute(select(CommunicationChannel.id).where(
            CommunicationChannel.id.in_(req.channel_ids)))).all()}
        missing = sorted(set(req.channel_ids) - have)
        if missing:
            raise HTTPException(status_code=422, detail=f"communication channel(s) not found: {missing}")
    if not req.recipients and not req.channel_ids:
        raise HTTPException(status_code=422, detail="add at least one email recipient or channel")
    if req.sender_account_id is not None and not await db.get(ChannelAccount, req.sender_account_id):
        raise HTTPException(status_code=422, detail="sender account not found")
    d = req.model_dump(exclude={"cron"})
    if req.report_type == "cloud_cost":                        # v9.6.6: {account, services, by, period}
        from cloudmon.cost_report import clean_filters
        from models.cloudmon_model import CloudMonAccounts
        try:
            d["filters"] = clean_filters(req.filters)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e)) from None
        if d["filters"].get("account") and not await db.get(CloudMonAccounts, d["filters"]["account"]):
            raise HTTPException(status_code=422, detail="filters.account: that cloud account does not exist")
    d["recipients"] = [r.strip() for r in req.recipients]
    if req.cadence != "weekly":
        d["day_of_week"] = None
    elif d["day_of_week"] is None:
        d["day_of_week"] = 0
    if req.cadence != "monthly":
        d["day_of_month"] = None
    elif d["day_of_month"] is None:
        d["day_of_month"] = 1
    return d


def _sched_filter():
    return [] if _demo() else [func.coalesce(ScheduledReports.created_by, "") != "seed"]


@compliance_router.get("/report-types")
async def report_types(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns what the scheduled-report editor offers: the report generators (rbi, compliance, dpdp, soc2),
    cadences, the saved communication channels (id, name, type and whether that type gets the PDF attached),
    the sender accounts (Gmail / Outlook 365 / Teams Graph) and whether the server .env email sender is configured."""
    import notifier
    from compliance.scheduler import REPORT_TYPES, CADENCES, TYPE_KIND
    from models.user_model import CommunicationChannel
    from models.channel_account_model import ChannelAccount
    chans = (await db.execute(select(CommunicationChannel).order_by(CommunicationChannel.name))).scalars().all()
    accs = (await db.execute(select(ChannelAccount).where(ChannelAccount.is_active.is_(True))
                             .order_by(ChannelAccount.label))).scalars().all()
    return standard_success_response(data={
        "report_types": [{"id": k, "label": v["label"]} for k, v in REPORT_TYPES.items()],
        "cadences": list(CADENCES),
        "channels": [{"id": c.id, "name": c.name, "type": c.type,
                      "kind": TYPE_KIND.get((c.type or "").lower()),
                      "attaches_pdf": TYPE_KIND.get((c.type or "").lower()) in ("email", "discord", "telegram")}
                     for c in chans],
        "sender_accounts": [{"id": a.id, "label": a.label, "channel_type": a.channel_type, "identifier": a.identifier}
                            for a in accs if a.channel_type in ("gmail", "outlook365", "teams")],
        "env_email_sender": "gmail" if notifier.gmail_ready() else "outlook" if notifier.outlook_ready() else None,
    }, message="Report types")


@compliance_router.get("/scheduled-reports")
async def list_scheduled(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns every scheduled report ordered by id with its report label, equivalent cron, next/last run and
    last status (seeded sample schedules are hidden outside dev sample mode)."""
    rows = [_sched_row(r) for r in (await db.execute(select(ScheduledReports).where(*_sched_filter())
                                                     .order_by(ScheduledReports.id))).scalars().all()]
    return standard_success_response(data=rows, message="Scheduled reports")


@compliance_router.post("/scheduled-reports", status_code=201)
async def create_scheduled(req: ScheduledReportIn, request: Request, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_admin_token)):
    """Creates a scheduled report: report_type (rbi | compliance | dpdp | soc2), cadence daily/weekly/monthly at
    run_time (HH:MM) in an IANA timezone (weekly: day_of_week 0=Mon; monthly: day_of_month 1–28), email recipients,
    saved channel_ids, optional sender_account_id, enabled. Computes next_run_at, records the caller as created_by,
    writes a compliance.schedule.create audit entry and returns the row. Admin or super_admin only; 422 on invalid input."""
    from compliance.scheduler import schedule_next
    d = await _validate_schedule(db, req)
    row = ScheduledReports(created_by=user.get("email"), **d)
    row.next_run_at = schedule_next(row)
    db.add(row)
    await db.commit()
    await db.refresh(row)
    await audit(db, request, action="compliance.schedule.create", actor=user, target_type="scheduled_report", target_id=row.id)
    return standard_success_response(data=_sched_row(row), message="Scheduled report created")


@compliance_router.put("/scheduled-reports/{report_id}")
async def update_scheduled(report_id: int, req: ScheduledReportIn, request: Request,
                           db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_admin_token)):
    """Replaces every field of the scheduled report identified by report_id with the request body (same fields and
    validation as create), recomputes next_run_at, writes a compliance.schedule.update audit entry and returns the
    updated row. Admin or super_admin only; 404 if the report does not exist, 422 on invalid input."""
    from compliance.scheduler import schedule_next
    row = (await db.execute(select(ScheduledReports).where(ScheduledReports.id == report_id))).scalars().first()
    if not row:
        raise HTTPException(status_code=404, detail="Scheduled report not found")
    for k, v in (await _validate_schedule(db, req)).items():
        setattr(row, k, v)
    row.next_run_at = schedule_next(row)
    await db.commit()
    await db.refresh(row)
    await audit(db, request, action="compliance.schedule.update", actor=user, target_type="scheduled_report", target_id=report_id)
    return standard_success_response(data=_sched_row(row), message="Scheduled report updated")


@compliance_router.delete("/scheduled-reports/{report_id}")
async def delete_scheduled(report_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_admin_token)):
    """Deletes the scheduled report identified by report_id together with its run history and writes a compliance.schedule.delete audit entry. Requires an admin or super_admin token; raises 404 if the report does not exist."""
    row = (await db.execute(select(ScheduledReports).where(ScheduledReports.id == report_id))).scalars().first()
    if not row:
        raise HTTPException(status_code=404, detail="Scheduled report not found")
    from sqlalchemy import delete as _del
    await db.execute(_del(ScheduledReportRuns).where(ScheduledReportRuns.schedule_id == report_id))
    await db.delete(row)
    await db.commit()
    await audit(db, request, action="compliance.schedule.delete", actor=user, target_type="scheduled_report", target_id=report_id)
    return standard_success_response(data={"deleted": report_id}, message="Scheduled report deleted")


@compliance_router.post("/scheduled-reports/{report_id}/run")
async def run_scheduled_now(report_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                            user: dict = Depends(verify_admin_token)):
    """Runs the scheduled report now (Run now): generates the PDF, delivers it to every recipient and channel,
    records a run (status ok | partial | failed with per-target results) and returns it. The regular schedule is
    unchanged. Admin or super_admin only; 404 if the report does not exist."""
    from compliance.scheduler import run_schedule
    if not await db.get(ScheduledReports, report_id):
        raise HTTPException(status_code=404, detail="Scheduled report not found")
    result = await run_schedule(report_id, "manual", user.get("email"))
    await audit(db, request, action="compliance.schedule.run", actor=user, target_type="scheduled_report",
                target_id=report_id, detail={"status": result.get("status")})
    return standard_success_response(data=result, message=f"Run {result.get('status')}")


@compliance_router.get("/scheduled-reports/{report_id}/runs")
async def scheduled_runs(report_id: int, limit: int = Query(30, ge=1, le=100), db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_token)):
    """Returns the run history of one scheduled report, newest first (up to `limit`, the last 30 are kept):
    trigger, status, start/finish, error, per-target deliveries and the generated file name/size."""
    from compliance.scheduler import run_dict
    rows = (await db.execute(select(ScheduledReportRuns).where(ScheduledReportRuns.schedule_id == report_id)
                             .order_by(desc(ScheduledReportRuns.started_at)).limit(limit))).scalars().all()
    return standard_success_response(data=[run_dict(r) for r in rows], message="Scheduled report runs")


@compliance_router.get("/scheduled-report-runs/{run_id}/file")
async def scheduled_run_file(run_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Downloads the PDF a scheduled-report run generated. 404 if the run is unknown or produced no file."""
    r = await db.get(ScheduledReportRuns, run_id)
    if not r or not r.file_data:
        raise HTTPException(status_code=404, detail="No file for this run")
    return Response(content=bytes(r.file_data), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{r.file_name or "report.pdf"}"'})


# ── evidence engine, reports, posture, attestations (v8.8) ───────────────────

@compliance_router.post("/evaluate")
async def evaluate_now(request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_analyst_token)):
    """Runs the evidence engine now: evaluates every control of the built-in RBI CSF 2016, RBI IT Governance 2023
    and DPDP library from live data, stores verdicts, a report run and the deviation diff, and returns the run
    summary (verdict counts, open/new/closed deviations, duration). Analyst, admin or super_admin; 409 while the
    dev-only sample data flag is on."""
    from compliance.evidence import evaluate
    r = await evaluate("manual")
    if r.get("skipped"):
        raise HTTPException(status_code=409, detail=r["skipped"])
    await audit(db, request, action="compliance.evaluate", actor=user, detail={"run_id": r.get("run_id")})
    return standard_success_response(data=r, message="Controls evaluated")


@compliance_router.get("/report")
async def compliance_report(framework: str = Query("rbi", pattern="^(rbi|dpdp|all)$"),
                            db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns the evidence report for a framework (rbi = RBI CSF 2016 + IT Governance 2023, dpdp, all): sources,
    when controls were last evaluated, summary (automated pass/partial/fail/no-data, manual attested/missing,
    automated pass %), scope (agents, which sent posture and when), every coverage gap, and per control its status,
    reason, evidence items, per-agent results, evidence sources and attestations."""
    from compliance.report import build_report
    return standard_success_response(data=await build_report(db, framework), message="Compliance report")


@compliance_router.get("/report.pdf")
async def compliance_report_pdf(framework: str = Query("rbi", pattern="^(rbi|dpdp|all)$"),
                                db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Downloads the same evidence report as GET /compliance/report as a PDF: summary, scope and coverage gaps,
    control status table, then per control the clause, finding, evidence, per-agent results and attestations."""
    from compliance.report import build_report, build_pdf
    rep = await build_report(db, framework)
    pdf = build_pdf(rep)
    name = f"guardlynx-{framework}-compliance-{datetime.now(timezone.utc):%Y%m%d-%H%M}.pdf"
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@compliance_router.get("/posture")
async def posture_list(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                       p: Principal = Depends(require("compliance"))):
    """Returns every enrolled agent with its latest endpoint posture report (agent v8.8 posture collector): OS,
    when it was collected and received, agent version, the normalised posture (anti-malware, firewall, disk
    encryption, patching, administrators, password policy, screen lock, remote access, USB, time sync, hardening)
    and the checks that failed on the machine. Agents without a report have `posture: null`. v9.3: the caller's
    organization / scope only."""
    from models.agent_model import Agents
    agents = (await db.execute(rbac.scope_query(select(Agents).where(Agents.deactivated_at.is_(None)), p, Agents.agent_name)
                               .order_by(Agents.agent_name))).scalars().all()
    pmap = {p.agent_name: p for p in (await db.execute(select(AgentPosture))).scalars().all()}
    out = []
    for a in agents:
        p = pmap.get(a.agent_name)
        out.append({"agent_name": a.agent_name, "host_name": a.host_name, "os": a.os, "status": a.status,
                    "collected_at": _iso(p.collected_at) if p else None, "received_at": _iso(p.received_at) if p else None,
                    "agent_version": p.agent_version if p else None, "posture": p.posture if p else None,
                    "errors": (p.errors if p else None) or {}})
    return standard_success_response(data=out, message="Endpoint posture")


@compliance_router.post("/posture/{agent_name}/scan")
async def posture_scan(agent_name: str, user: dict = Depends(verify_analyst_token)):
    """Asks the agent to collect and send a posture report now (MQTT command `posture_scan`, 240 s timeout) and
    returns its answer; the controls are re-evaluated shortly after the report arrives. 504 if the agent does not
    answer, 409 if its version has no posture collector."""
    from utils.mqtt_utils import mqtt_request
    reply = await mqtt_request(agent_name=agent_name, command="posture_scan", args={}, timeout=240.0)
    if not reply:
        raise HTTPException(status_code=504, detail="agent did not answer (offline?)")
    res = reply.get("result") if isinstance(reply, dict) else None
    if not isinstance(res, dict) or res.get("success") is not True:
        raise HTTPException(status_code=409, detail=(res or {}).get("error") if isinstance(res, dict) else
                            "this agent version has no posture collector — deploy agent v8.8")
    return standard_success_response(data=res, message="Posture collected")


MAX_EVIDENCE_BYTES = 15 * 1024 * 1024


def _date(v: Optional[str], field: str) -> Optional[datetime]:
    if not v:
        return None
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(status_code=422, detail=f"{field} must be a date (YYYY-MM-DD)")
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


@compliance_router.get("/controls/{control_id}/attestations")
async def list_attestations(control_id: str, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns the current (not revoked) attestations of a control, newest first: statement, evidence date, valid
    until (and whether it has expired), attached file name/type/size/SHA-256, who attested and when."""
    from compliance.evidence import attestation_dict
    rows = (await db.execute(select(ComplianceAttestations).where(ComplianceAttestations.control_id == control_id,
                                                                  ComplianceAttestations.revoked_at.is_(None))
                             .order_by(desc(ComplianceAttestations.attested_at)))).scalars().all()
    return standard_success_response(data=[attestation_dict(a) for a in rows], message="Attestations")


@compliance_router.post("/controls/{control_id}/attestations", status_code=201)
async def add_attestation(control_id: str, request: Request, statement: str = Form(..., min_length=10, max_length=4000),
                          evidence_date: Optional[str] = Form(None), valid_until: Optional[str] = Form(None),
                          file: Optional[UploadFile] = File(None), db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_analyst_token)):
    """Attaches evidence to a MANUAL control: a statement (10–4000 chars), the evidence date, an optional
    valid-until date and an optional file (≤ 15 MB, stored with its SHA-256), attested by the signed-in user now.
    The control is re-evaluated and shows as attested — never as passed. Analyst, admin or super_admin; 404 unknown
    control, 409 for an automated control, 413 file too large, 422 bad dates."""
    from compliance.evidence import BY_ID, evaluate, attestation_dict
    c = BY_ID.get(control_id)
    if c is None:
        raise HTTPException(status_code=404, detail="Control not found")
    if c.evaluator is not None:
        raise HTTPException(status_code=409, detail="This control is evaluated automatically from live data; attestations apply to manual controls only")
    ev_date, vu = _date(evidence_date, "evidence_date"), _date(valid_until, "valid_until")
    if vu and vu < datetime.now(timezone.utc):
        raise HTTPException(status_code=422, detail="valid_until is in the past")
    row = ComplianceAttestations(control_id=control_id, statement=statement.strip(), evidence_date=ev_date,
                                 valid_until=vu, attested_by=user.get("email") or "unknown",
                                 attested_at=datetime.now(timezone.utc))
    if file is not None and (file.filename or ""):
        data = await file.read()
        if len(data) > MAX_EVIDENCE_BYTES:
            raise HTTPException(status_code=413, detail="evidence file larger than 15 MB")
        row.file_name, row.file_type, row.file_size = file.filename[:255], (file.content_type or "")[:128], len(data)
        row.file_sha256, row.file_data = hashlib.sha256(data).hexdigest(), data
    db.add(row)
    await db.commit()
    await db.refresh(row)
    await audit(db, request, action="compliance.attest", actor=user, target_type="control", target_id=control_id,
                detail={"attestation": row.id, "file": row.file_name, "sha256": row.file_sha256})
    if not _demo():
        await evaluate("attestation")
    return standard_success_response(data=attestation_dict(row), message="Evidence attached")


@compliance_router.get("/attestations/{attestation_id}/file")
async def attestation_file(attestation_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Downloads the evidence file of an attestation. 404 if there is none."""
    a = await db.get(ComplianceAttestations, attestation_id)
    if not a or not a.file_data:
        raise HTTPException(status_code=404, detail="No file for this attestation")
    return Response(content=bytes(a.file_data), media_type=a.file_type or "application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{a.file_name or "evidence"}"'})


@compliance_router.delete("/attestations/{attestation_id}")
async def revoke_attestation(attestation_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                             user: dict = Depends(verify_admin_token)):
    """Revokes an attestation (kept for the audit trail, no longer counted) and re-evaluates the controls.
    Admin or super_admin; 404 if unknown."""
    from compliance.evidence import evaluate
    a = await db.get(ComplianceAttestations, attestation_id)
    if not a or a.revoked_at:
        raise HTTPException(status_code=404, detail="Attestation not found")
    a.revoked_at, a.revoked_by = datetime.now(timezone.utc), user.get("email")
    await db.commit()
    await audit(db, request, action="compliance.attest.revoke", actor=user, target_type="control",
                target_id=a.control_id, detail={"attestation": attestation_id})
    if not _demo():
        await evaluate("attestation")
    return standard_success_response(data={"revoked": attestation_id}, message="Attestation revoked")


# ── customer PDF as a rule source ────────────────────────────────────────────

@compliance_router.post("/sources/upload-pdf", status_code=201)
async def upload_policy_pdf(request: Request, file: UploadFile = File(...), name: str = Form(...),
                            code: Optional[str] = Form(None), version: Optional[str] = Form(None),
                            db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_admin_token)):
    """Registers a customer policy document as its own rule source. Requirement
    extraction from the PDF is the compliance engine's job (next slice); here we
    store the document identity so controls can be traced back to it."""
    if not (file.filename or "").lower().endswith(".pdf"):
        raise HTTPException(status_code=422, detail="Only PDF files are accepted")
    data = await file.read()
    if len(data) > 25 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="PDF larger than 25 MB")
    sha = hashlib.sha256(data).hexdigest()
    code = code or f"CUST-PDF-{sha[:8].upper()}"
    existing = (await db.execute(select(RegulatorySources).where(RegulatorySources.code == code))).scalars().first()
    if existing:
        raise HTTPException(status_code=409, detail=f"Source {code} already exists")
    row = RegulatorySources(code=code, name=name, kind="customer_pdf", issuer="Customer (uploaded)", version=version,
                            document_name=file.filename, document_sha256=sha, last_sync_at=datetime.now(timezone.utc),
                            sync_status="manual", sync_detail="uploaded; requirement extraction pending",
                            uploaded_by=user.get("email"))
    db.add(row)
    await db.commit()
    await db.refresh(row)
    await audit(db, request, action="compliance.source.upload", actor=user, target_type="regulatory_source",
                target_id=code, detail={"file": file.filename, "sha256": sha, "bytes": len(data)})
    return standard_success_response(data=_row(row), message="Policy document registered as a rule source")


# ── aggregate + seed ─────────────────────────────────────────────────────────

@compliance_router.get("/dashboard")
async def dashboard(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns everything the compliance page needs in one call: overview, inventory, OS and DB patching, sources, all controls (with evidence, per-agent results and coverage gaps), latest-run deviations, the static dataflow description, the scheduled reports, `sample_mode` (dev sample flag) and the last evaluation status."""
    data = {
        "overview": await _overview(db),
        "inventory": await _inventory(db),
        "patching_os": await _patching(db, "os"),
        "patching_db": await _patching(db, "db"),
        "sources": await _sources(db),
        "controls": await _controls(db),
        "deviations": await _deviations(db),
        "dataflow": DATAFLOW,
        "scheduled_reports": [_sched_row(r) for r in (await db.execute(
            select(ScheduledReports).where(*_sched_filter()).order_by(ScheduledReports.id))).scalars().all()],
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sample_mode": _demo(),
        "evaluation": __import__("compliance.evidence", fromlist=["LAST"]).LAST,
    }
    return standard_success_response(data=data, message="Compliance dashboard")


@compliance_router.post("/seed-demo")
async def seed_demo(request: Request, force: bool = False, db: AsyncSession = Depends(get_async_db),
                    user: dict = Depends(verify_superadmin_token)):
    """DEV ONLY. Loads the labelled SAMPLE compliance data set (super_admin) and writes a compliance.seed audit entry — only when COMPLIANCE_DEMO_SEED=true and APP_ENV is not production, otherwise 403. Seeding is skipped when the compliance tables already contain data unless the query parameter force=true, which first deletes the existing compliance rows."""
    if not _demo():
        raise HTTPException(status_code=403, detail="Sample data is disabled: it needs COMPLIANCE_DEMO_SEED=true outside production")
    result = await seeder.seed(db, force=force)
    await audit(db, request, action="compliance.seed", actor=user, detail=result)
    return standard_success_response(data=result, message="Demo data seeded" if result.get("seeded") else "Skipped")
