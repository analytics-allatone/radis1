"""
api/v1/me_api.py — the signed-in user's own profile, password, dashboard
layout, and the activity (audit) log.

GET  /me                         profile (incl. display time zone)
PUT  /me                         name, display time zone
PUT  /me/password                change own password (needs current password)
GET  /me/dashboard?board=home    widget layout
PUT  /me/dashboard?board=home    save widget layout
GET  /audit-logs                 (admin) paged audit trail
GET  /overview/summary           one call that feeds the widget board
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
from typing import Optional, Any

from fastapi import APIRouter, Depends, HTTPException, Request, Query
from pydantic import BaseModel, Field
from sqlalchemy import select, func, desc, text, Integer, cast
from sqlalchemy.ext.asyncio import AsyncSession

from db.db import get_async_db
from auth.jwt_auth import verify_token, verify_admin_token
from auth.crypto import hash_password, verify_password
from models.user_model import Users
from models.user_dashboard_model import UserDashboards
from models.audit_log_model import AuditLogs
from models.agent_model import Agents
from models.security_alert_model import SecurityAlerts
from models.event_model import (AuthEvents, FileEvents, NetworkEvents, ProcessEvents, USBEvents,
                                CapacityMonitoringEvents)
from models.compliance_model import ComplianceControls, ComplianceDeviations, PatchStatus
from schemas.v1.standard_schema import standard_success_response
from utils.password_policy import validate_password
from utils.audit import audit
from auth import rbac   # v9.3 organizations / roles / scope
from auth.rbac import Principal, require

me_router = APIRouter()


def _iso(v):
    return v.isoformat() if isinstance(v, datetime) else v


# ── profile ──────────────────────────────────────────────────────────────────

class MeUpdate(BaseModel):
    name: Optional[str] = Field(None, max_length=128)
    # IANA zone name ("Asia/Kolkata", "UTC"); "" clears it (follow the browser)
    timezone: Optional[str] = Field(None, max_length=64)


_TZ_NAME = re.compile(r"^(UTC|[A-Z][A-Za-z_]+(/[A-Za-z0-9_+\-]+){1,2}|Etc/[A-Za-z0-9+\-]+)$")


def _valid_timezone(tz: str) -> bool:
    """True when `tz` is an IANA zone name. Checked against the zone database
    when the server has one; a slim image without tzdata falls back to the
    name's shape (the browser that displays the times validates it too)."""
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
    if not _TZ_NAME.match(tz or ""):
        return False
    try:
        ZoneInfo(tz)
        return True
    except (ZoneInfoNotFoundError, ValueError, OSError):
        try:
            ZoneInfo("Etc/UTC")
        except (ZoneInfoNotFoundError, ValueError, OSError):
            return True   # no zone database here: the shape check above is all we can do
        return False


def _profile(u: Users) -> dict:
    return {"id": u.id, "name": u.name, "email": u.email, "role": u.role,
            "two_fa_enabled": bool(u.two_fa_enabled), "timezone": u.timezone or None}


class PasswordChange(BaseModel):
    current_password: str
    new_password: str


@me_router.get("/me")
async def me(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
             p: Principal = Depends(require(None))):
    """Returns the signed-in user's own profile: id, name, email, role (the pre-9.3 role name: super_admin, admin, analyst or view_only), two_fa_enabled and timezone (the IANA zone the console displays times in, or null when the user follows the browser's zone). v9.3 adds the user's access: role_id, role_name, role_key (built-in key or null for a custom role), is_super_admin, organization (the one they work in; null = all organizations, super admins only), home_organization, organizations (those a super admin can switch to with the X-Org header), permissions and effective_permissions ({module: none|read|write}; effective = after organization / scope limits, what the console shows), scope {kind, ids, agent_count} and limited. v9.17.0 adds deployment {mode: onprem|saas|tenant, company_slug}. Raises 404 if the user row no longer exists."""
    u = (await db.execute(select(Users).where(Users.id == user["id"]))).scalars().first()
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    # v9.17.0: deployment.mode = onprem | saas (the operator's RADIS of a SaaS installation) | tenant (a customer's RADIS)
    from core.settings import settings as _s
    dep = {"mode": "tenant" if _s.is_tenant else "saas" if _s.is_saas else "onprem", "company_slug": _s.tenant_slug if _s.is_tenant else None}
    return standard_success_response(data={**_profile(u), **(await rbac.me_payload(p)), "deployment": dep}, message="Profile")


@me_router.put("/me")
async def update_me(req: MeUpdate, request: Request, db: AsyncSession = Depends(get_async_db),
                    user: dict = Depends(verify_token)):
    """Updates the signed-in user's display name and/or display time zone (body fields name, timezone; a field left out is unchanged, timezone "" clears the preference so the browser's zone is used), writes a me.update audit entry and returns the updated profile. Raises 422 for a timezone that is not an IANA zone name (e.g. "Asia/Kolkata") and 404 if the user row no longer exists."""
    u = (await db.execute(select(Users).where(Users.id == user["id"]))).scalars().first()
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    if req.timezone is not None:
        tz = req.timezone.strip()
        if tz and not _valid_timezone(tz):
            raise HTTPException(status_code=422, detail=f"Unknown time zone: {tz!r} (use an IANA name such as Asia/Kolkata)")
        u.timezone = tz or None
    if req.name is not None:
        u.name = req.name.strip()
    await db.commit()
    await audit(db, request, action="me.update", actor=user, target_type="user", target_id=u.email)
    return standard_success_response(data=_profile(u), message="Profile updated")


@me_router.put("/me/password")
async def change_password(req: PasswordChange, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token)):
    """Changes the signed-in user's password after verifying the current one and validating the new one against the password policy (422), then writes a me.password audit entry. Raises 401 and records a failure audit entry when the current password is wrong."""
    u = (await db.execute(select(Users).where(Users.id == user["id"]))).scalars().first()
    if not u or not verify_password(req.current_password, u.password):
        await audit(db, request, action="me.password", actor=user, outcome="failure")
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    validate_password(req.new_password, email=u.email)
    u.password = hash_password(req.new_password)
    await db.commit()
    await audit(db, request, action="me.password", actor=user, target_type="user", target_id=u.email)
    return standard_success_response(data={"changed": True}, message="Password changed")


# ── dashboard layout ─────────────────────────────────────────────────────────

class LayoutIn(BaseModel):
    version: int = 1
    widgets: list[dict[str, Any]] = []
    settings: dict[str, Any] = {}


@me_router.get("/me/dashboard")
async def get_dashboard(board: str = Query("home", max_length=64), db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token)):
    """Returns the signed-in user's saved widget layout for the given board (query parameter board, default home), or null when none has been saved."""
    row = (await db.execute(select(UserDashboards).where(UserDashboards.user_id == user["id"],
                                                         UserDashboards.board == board))).scalars().first()
    return standard_success_response(data=(row.layout if row else None), message="Dashboard layout")


@me_router.put("/me/dashboard")
async def save_dashboard(req: LayoutIn, board: str = Query("home", max_length=64),
                         db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Creates or replaces the signed-in user's widget layout for the given board (query parameter board, default home) and returns the stored layout. Raises 422 when more than 60 widgets are submitted."""
    if len(req.widgets) > 60:
        raise HTTPException(status_code=422, detail="Too many widgets (max 60)")
    row = (await db.execute(select(UserDashboards).where(UserDashboards.user_id == user["id"],
                                                         UserDashboards.board == board))).scalars().first()
    if not row:
        row = UserDashboards(user_id=user["id"], board=board)
        db.add(row)
    row.layout = req.model_dump()
    await db.commit()
    return standard_success_response(data=row.layout, message="Dashboard saved")


# ── audit log ────────────────────────────────────────────────────────────────

@me_router.get("/audit-logs")
async def audit_logs(action: Optional[str] = None, actor: Optional[str] = None, outcome: Optional[str] = None,
                     q: Optional[str] = None, page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200),
                     db: AsyncSession = Depends(get_async_db), p: Principal = Depends(require("activity"))):
    """Returns a page of audit-log entries, newest first, with the total count and the list of distinct actions. Needs read on Activity Logs (v9.3: Org admin, Auditor and Super admin by default); entries are those of the caller's organization (entries without one count as Default; super admins working across all organizations see every entry). Query parameters action (prefix), actor (email substring), outcome and q (free text over target, actor and action) filter the results; page and page_size control paging."""
    filters = []
    if action:
        filters.append(AuditLogs.action.like(f"{action}%"))
    if actor:
        filters.append(AuditLogs.actor_email.ilike(f"%{actor}%"))
    if outcome:
        filters.append(AuditLogs.outcome == outcome)
    if q:
        filters.append((AuditLogs.target_id.ilike(f"%{q}%")) | (AuditLogs.actor_email.ilike(f"%{q}%"))
                       | (AuditLogs.action.ilike(f"%{q}%")))
    if rbac.org_clause(p, AuditLogs.org_id) is not None:   # v9.3: own organization's entries only
        filters.append(rbac.org_clause(p, AuditLogs.org_id))
    cq = select(func.count()).select_from(AuditLogs)
    sq = select(AuditLogs)
    if filters:
        cq = cq.where(*filters)
        sq = sq.where(*filters)
    total = (await db.execute(cq)).scalar() or 0
    rows = (await db.execute(sq.order_by(desc(AuditLogs.created_at)).limit(page_size)
                             .offset((page - 1) * page_size))).scalars().all()
    aq = select(AuditLogs.action).distinct().order_by(AuditLogs.action)
    if rbac.org_clause(p, AuditLogs.org_id) is not None:
        aq = aq.where(rbac.org_clause(p, AuditLogs.org_id))
    actions = [a for (a,) in (await db.execute(aq)).all()]
    items = [{k: _iso(v) for k, v in vars(r).items() if k != "_sa_instance_state"} for r in rows]
    return standard_success_response(data={"total": total, "page": page, "page_size": page_size,
                                           "items": items, "actions": actions}, message="Audit log")


# ── overview summary for the widget board ────────────────────────────────────

@me_router.get("/overview/summary")
async def overview_summary(hours: int = Query(24, ge=1, le=24 * 30), db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_token),
                           p: Principal = Depends(require(("overview", "desktop", "dashboard")))):
    """Returns a single summary for the widget board: agent counts by status and OS plus recent agents, alert counts by severity, recent alerts and top rules, per-hour event totals across the five event tables, latest capacity sample per agent, and compliance verdict/deviation/patch counts. Query parameter hours sets the look-back window (default 24). v9.3: everything is limited to the caller's organization and agent scope; fleet-wide control verdicts are left out (empty) for users limited to part of the agents; detections muted by the Events allowlist are not counted."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    _sa = lambda q: rbac.scope_query(q, p, SecurityAlerts.agent_name)   # noqa: E731  v9.3 scope

    # agents
    agents = [a for a in (await db.execute(select(Agents))).scalars().all() if rbac.can_see_agent(p, a.agent_name)]
    by_status: dict[str, int] = {}
    for a in agents:
        by_status[a.status or "unknown"] = by_status.get(a.status or "unknown", 0) + 1
    by_os: dict[str, int] = {}
    for a in agents:
        by_os[a.os or "unknown"] = by_os.get(a.os or "unknown", 0) + 1

    # alerts
    # v9.3: caller's scope; detections muted by an Events allowlist entry are left out of the overview
    sev_rows = (await db.execute(_sa(select(SecurityAlerts.severity, func.count())
                                 .where(SecurityAlerts.last_seen >= since, SecurityAlerts.muted.isnot(True)))
                                 .group_by(SecurityAlerts.severity))).all()
    recent = (await db.execute(_sa(select(SecurityAlerts).where(SecurityAlerts.muted.isnot(True)))
                               .order_by(desc(SecurityAlerts.last_seen)).limit(10))).scalars().all()
    top_rules = (await db.execute(_sa(select(SecurityAlerts.rule_id, SecurityAlerts.detail, func.count().label("c"))
                                  .where(SecurityAlerts.last_seen >= since, SecurityAlerts.muted.isnot(True)))
                                  .group_by(SecurityAlerts.rule_id, SecurityAlerts.detail)
                                  .order_by(desc("c")).limit(8))).all()

    # events per hour per category (last `hours`)
    # one query across the five event tables; bound parameters inside
    # date_trunc confuse Postgres' GROUP BY matching, so the SQL is literal.
    _ev_and, _ev_params = rbac.sql_agent_filter(p)   # v9.3 scope
    ev_sql = " UNION ALL ".join(
        f"SELECT '{name}' AS category, date_trunc('hour', \"timestamp\") AS bucket, count(*) AS n "
        f"FROM {table} WHERE \"timestamp\" >= :since{_ev_and} GROUP BY date_trunc('hour', \"timestamp\")"
        for name, table in (("authentication", "auth_events"), ("file", "file_events"),
                            ("network", "network_events"), ("process", "process_events"), ("usb", "usb_events")))
    ev_rows = (await db.execute(text(f"SELECT category, bucket, n FROM ({ev_sql}) t ORDER BY bucket"),
                                {"since": since, **_ev_params})).all()
    timeline: dict[str, dict[str, int]] = {}
    totals: dict[str, int] = {}
    for cat, b, n in ev_rows:
        key = b.isoformat() if b else "unknown"
        timeline.setdefault(key, {})[cat] = int(n)
        totals[cat] = totals.get(cat, 0) + int(n)
    timeline_rows = [{"bucket": k, **v} for k, v in sorted(timeline.items())]

    # capacity: latest sample per agent
    M = CapacityMonitoringEvents
    latest_ids = select(func.max(M.id)).group_by(M.agent_name).scalar_subquery()
    cap = (await db.execute(select(M).where(M.id.in_(latest_ids)).order_by(desc(M.cpu_percent)))).scalars().all()
    capacity = [{"agent_name": c.agent_name, "cpu_percent": c.cpu_percent, "memory_percent": c.memory_percent,
                 "disk_percent": c.disk_percent_max if c.disk_percent_max is not None else c.disk_percent,
                 "timestamp": _iso(c.timestamp)} for c in cap if rbac.can_see_agent(p, c.agent_name)]

    # compliance snapshot
    # (v9.3: control verdicts are fleet-wide, so users limited to part of the agents do not get them;
    # deviations and patch rows are limited to the assets of their agents)
    verdicts = {} if p.limited else dict((await db.execute(select(ComplianceControls.verdict, func.count())
                                      .group_by(ComplianceControls.verdict))).all())
    from models.compliance_model import Assets
    _as = (lambda q: rbac.scope_query(q.outerjoin(Assets, Assets.id == ComplianceDeviations.asset_id), p, Assets.agent_name)) \
        if p.agent_mode != "all" else (lambda q: q)   # noqa: E731
    open_devs = (await db.execute(_as(select(ComplianceDeviations.severity, func.count()))
                                  .where(ComplianceDeviations.state == "open")
                                  .group_by(ComplianceDeviations.severity))).all()
    _ap = (lambda q: rbac.scope_query(q.outerjoin(Assets, Assets.id == PatchStatus.asset_id), p, Assets.agent_name)) \
        if p.agent_mode != "all" else (lambda q: q)   # noqa: E731
    patch = (await db.execute(_ap(select(PatchStatus.component_type, func.count(),
                                     func.sum(cast(PatchStatus.compliant, Integer))))
                              .group_by(PatchStatus.component_type))).all()

    return standard_success_response(data={
        "window_hours": hours,
        "agents": {"total": len(agents), "active": sum(1 for a in agents if a.is_active),
                   "by_status": by_status, "by_os": by_os,
                   "recent": [{"agent_name": a.agent_name, "status": a.status, "os": a.os, "main_ip": a.main_ip,
                               "is_active": a.is_active} for a in sorted(agents, key=lambda x: x.id, reverse=True)[:12]]},
        "alerts": {"by_severity": {int(s): int(c) for s, c in sev_rows},
                   "total": sum(int(c) for _, c in sev_rows),
                   "recent": [{"id": r.id, "rule_id": r.rule_id, "severity": r.severity, "agent_name": r.agent_name,
                               "entity": r.entity, "detail": r.detail, "technique": r.technique,
                               "last_seen": _iso(r.last_seen), "event_count": r.event_count} for r in recent],
                   "top_rules": [{"rule_id": r, "detail": d, "count": int(c)} for r, d, c in top_rules]},
        "events": {"totals": totals, "timeline": timeline_rows},
        "capacity": capacity,
        "compliance": {"verdicts": {k: int(v) for k, v in verdicts.items()},
                       "open_deviations": {k: int(v) for k, v in open_devs},
                       "patch": {ct: {"total": int(t), "compliant": int(c or 0)} for ct, t, c in patch}},
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }, message="Overview")
