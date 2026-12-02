"""
api/v1/patch_policy_api.py - v9.16 patch policy (Compliance -> Patches -> Policy / Approvals / Exceptions /
Blackout dates / Rings).

GET|PUT /patching/policy                      SLA days, KEV as critical, deferral days, time zone
GET     /patching/sla                         every machine against the SLA
GET     /patching/updates                     pending updates across the machines: age, deferred / approved
POST    /patching/updates/approve             release an update before its deferral ends
DELETE  /patching/updates/approve?item_id=    take the approval back
GET|POST /patching/blackouts, PUT|DELETE /patching/blackouts/{id}
GET|POST /patching/exceptions, POST /patching/exceptions/{id}/end
GET|PUT /patching/rings                       ring and HA set per machine
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from db.db import get_async_db
from models.agent_model import Agents, AgentGroups
from models.patch_policy_model import PatchAgentSettings, PatchApprovals, PatchBlackouts, PatchExceptions, PatchPolicy, RINGS
from patching import policy as PP
from patching import schedule as W
from patching import service as S
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

patch_policy_router = APIRouter(prefix="/patching")
ADMIN = ("super_admin", "admin")


def _admin(user: dict, what: str) -> None:
    if user.get("role") not in ADMIN:
        raise HTTPException(403, f"only an admin can change {what}")


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


async def _today(db) -> date:
    try:
        z = W.zone((await PP.get_policy(db))["timezone"])
    except ValueError:
        z = timezone.utc
    return datetime.now(z).date()


# ── policy and SLA ───────────────────────────────────────────────────────────
class PolicyIn(BaseModel):
    sla_critical_days: int = Field(7, ge=1, le=365)
    sla_important_days: int = Field(30, ge=1, le=365)
    kev_as_critical: bool = True
    defer_days: int = Field(0, ge=0, le=90)
    timezone: str = Field("UTC", max_length=64)


@patch_policy_router.get("/policy")
async def get_policy(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The patch policy: `sla_critical_days` / `sla_important_days` (the days a critical / an important security
    update may stay pending before PATCH-OVERDUE is raised), `kev_as_critical` (an update against an actively
    exploited CVE gets the critical limit), `defer_days` (install only updates released at least that many days
    ago, unless approved; 0 = off), `timezone` (the zone a day is taken in for a manual start and for the end
    of an exception). `saved` is false while the defaults apply."""
    p = await db.get(PatchPolicy, 1)
    return standard_success_response(data={**PP.policy_out(p), "saved": p is not None}, message="patch policy")


@patch_policy_router.put("/policy")
async def put_policy(body: PolicyIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Saves the patch policy (admin; audited with the old and the new values). The critical limit may not be
    longer than the important one. 422 for an unknown time zone."""
    _admin(user, "the patch policy")
    if body.sla_critical_days > body.sla_important_days:
        raise HTTPException(422, "the limit for critical updates cannot be longer than the limit for important ones")
    try:
        W.zone(body.timezone)
    except ValueError as e:
        raise HTTPException(422, str(e))
    p = await db.get(PatchPolicy, 1)
    before = PP.policy_out(p)
    if p is None:
        p = PatchPolicy(id=1)
        db.add(p)
    p.sla_critical_days, p.sla_important_days, p.kev_as_critical = body.sla_critical_days, body.sla_important_days, body.kev_as_critical
    p.defer_days, p.timezone, p.updated_by, p.updated_at = body.defer_days, body.timezone, _who(user), datetime.now(timezone.utc)
    keys = ("sla_critical_days", "sla_important_days", "kev_as_critical", "defer_days", "timezone")
    await audit(db, request, actor=user, action="patching.policy_update", target_type="patch_policy", target_id="1",
                detail={"before": {k: before[k] for k in keys}, "after": {k: getattr(body, k) for k in keys}}, commit=False)
    await db.commit()
    return standard_success_response(data={**PP.policy_out(p), "saved": True}, message="patch policy saved")


@patch_policy_router.get("/sla")
async def sla(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Every machine with a patch inventory against the SLA. Per machine: the overdue security updates (the
    actively exploited first, then critical; each with its age, its limit and by how many days it is over),
    counts of critical / important / actively-exploited overdue ones, how many are within their limit and
    how many are excepted. `totals`: machines, compliant machines, percent, overdue counts. An update's age
    counts from its release date, or - when the package manager gives none - from the day it was first seen
    pending."""
    return standard_success_response(data=await PP.sla_status(db), message="patch SLA")


# ── deferral and approval ────────────────────────────────────────────────────
class ApproveIn(BaseModel):
    item_id: str = Field(..., min_length=1, max_length=128)
    note: Optional[str] = Field(None, max_length=300)


@patch_policy_router.get("/updates")
async def updates(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The pending updates across all machines, one row per KB / package: title, severity, on how many machines
    it is pending, its age in days (from the release date, else from when it was first seen), and its `state`
    under the deferral: `deferred` (younger than `defer_days`, with `days_left` and `release_on`), `approved`
    (by whom, when, note), `due` (old enough) - or `off` when no deferral is set. Newest first."""
    from models.compliance_model import PatchItems
    now = datetime.now(timezone.utc)
    pol = await PP.get_policy(db)
    defer = int(pol["defer_days"] or 0)
    appr = {a.item_id.upper(): a for a in (await db.execute(select(PatchApprovals))).scalars().all()}
    rows = (await db.execute(select(PatchItems).where(PatchItems.kind == "pending"))).scalars().all()
    out: dict[str, dict] = {}
    for r in rows:
        it = {"item_id": r.item_id, "title": r.title, "severity": r.severity, "date": r.date, "first_seen": r.first_seen}
        key = PP.item_key(it)
        if not key:
            continue
        age = PP.age_days(it, now)
        u = out.setdefault(key.upper(), {"item_id": key, "title": r.title, "severity": r.severity, "machines": 0, "age": age,
                                         "has_release_date": bool(r.date)})
        u["machines"] += 1
        if age is not None and (u["age"] is None or age > u["age"]):
            u["age"] = age                                 # the oldest sighting is the update's age
        if r.severity == "critical" or (r.severity == "security" and u["severity"] not in ("critical",)):
            u["severity"] = r.severity
    for k, u in out.items():
        a = appr.get(k)
        if a:
            u.update(state="approved", approved_by=a.approved_by, approved_at=a.approved_at.isoformat() if a.approved_at else None, note=a.note)
        elif not defer:
            u["state"] = "off"
        elif u["age"] is None or u["age"] < defer:
            left = defer - (u["age"] or 0)
            u.update(state="deferred", days_left=left, release_on=(now + timedelta(days=left)).date())
        else:
            u["state"] = "due"
    data = sorted(out.values(), key=lambda u: (u["age"] if u["age"] is not None else -1, u["item_id"]))
    return standard_success_response(data={"defer_days": defer, "updates": data[:3000], "total": len(data),
                                           "deferred": sum(1 for u in data if u["state"] == "deferred"),
                                           "approved": sum(1 for u in data if u["state"] == "approved")}, message="pending updates")


@patch_policy_router.post("/updates/approve")
async def approve(body: ApproveIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Approves one update (KB / package) for installation before its deferral ends - on every machine and in
    every schedule (admin; audited). Approving again replaces the note."""
    from models.compliance_model import PatchItems
    _admin(user, "approvals")
    key = body.item_id.strip()
    a = await db.get(PatchApprovals, key)
    title = (await db.execute(select(PatchItems.title).where(PatchItems.item_id == key).limit(1))).scalar()
    if a is None:
        a = PatchApprovals(item_id=key)
        db.add(a)
    a.title, a.note, a.approved_by, a.approved_at = title, (body.note or "").strip() or None, _who(user), datetime.now(timezone.utc)
    await audit(db, request, actor=user, action="patching.update_approve", target_type="patch_update", target_id=key,
                detail={"title": title, "note": a.note}, commit=False)
    await db.commit()
    return standard_success_response(data={"item_id": key, "approved_by": a.approved_by}, message=f"{key} approved - it is installed at the next run")


@patch_policy_router.delete("/updates/approve")
async def unapprove(item_id: str = Query(..., min_length=1, max_length=128), request: Request = None,
                    db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Takes an approval back (admin; audited). The update is deferred again until it is old enough.
    Raises 404 when it was not approved."""
    _admin(user, "approvals")
    a = await db.get(PatchApprovals, item_id.strip())
    if a is None:
        raise HTTPException(404, "this update is not approved")
    await db.delete(a)
    await audit(db, request, actor=user, action="patching.update_unapprove", target_type="patch_update", target_id=item_id.strip(), commit=False)
    await db.commit()
    return standard_success_response(data={"item_id": item_id.strip()}, message="approval removed")


# ── blackout dates ───────────────────────────────────────────────────────────
class BlackoutIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    start_date: date
    end_date: date
    yearly: bool = False
    note: Optional[str] = Field(None, max_length=300)


def _blackout(body: BlackoutIn) -> None:
    if body.end_date < body.start_date:
        raise HTTPException(422, "the last day is before the first day")
    if (body.end_date - body.start_date).days > 92:
        raise HTTPException(422, "a blackout can be at most 92 days long")


@patch_policy_router.get("/blackouts")
async def list_blackouts(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Blackout dates: name, first and last day (inclusive), `yearly`, note, who added it, and `state`
    (`past` | `now` | `coming`; a yearly one is never past). A schedule window that touches one of these days
    in the schedule's time zone is skipped; a manual start on such a day needs a confirmation."""
    today = await _today(db)
    out = []
    for b in await PP.load_blackouts(db):
        now_in = PP._in_blackout(b, today)
        out.append({**b, "state": "now" if now_in else "coming" if b["yearly"] or b["start_date"] > today else "past"})
    return standard_success_response(data=out, message="blackout dates")


@patch_policy_router.post("/blackouts", status_code=201)
async def add_blackout(body: BlackoutIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Adds blackout days (admin; audited). `yearly` repeats the same days every year. 422 when the last day is
    before the first or the range is longer than 92 days."""
    _admin(user, "blackout dates")
    _blackout(body)
    b = PatchBlackouts(name=body.name.strip(), start_date=body.start_date, end_date=body.end_date, yearly=body.yearly,
                       note=(body.note or "").strip() or None, created_by=_who(user))
    db.add(b)
    await db.flush()
    await audit(db, request, actor=user, action="patching.blackout_create", target_type="patch_blackout", target_id=b.id,
                detail={"name": b.name, "from": str(b.start_date), "to": str(b.end_date), "yearly": b.yearly}, commit=False)
    await db.commit()
    return standard_success_response(data=PP.blackout_out(b), message=f"blackout '{b.name}' saved")


@patch_policy_router.put("/blackouts/{bid}")
async def update_blackout(bid: int, body: BlackoutIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Changes blackout days (admin; audited). Raises 404, 422 as for adding."""
    _admin(user, "blackout dates")
    _blackout(body)
    b = await db.get(PatchBlackouts, bid)
    if b is None:
        raise HTTPException(404, "blackout not found")
    b.name, b.start_date, b.end_date, b.yearly, b.note = body.name.strip(), body.start_date, body.end_date, body.yearly, (body.note or "").strip() or None
    await audit(db, request, actor=user, action="patching.blackout_update", target_type="patch_blackout", target_id=b.id,
                detail={"name": b.name, "from": str(b.start_date), "to": str(b.end_date), "yearly": b.yearly}, commit=False)
    await db.commit()
    return standard_success_response(data=PP.blackout_out(b), message=f"blackout '{b.name}' saved")


@patch_policy_router.delete("/blackouts/{bid}")
async def delete_blackout(bid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Deletes blackout days (admin; audited). Raises 404."""
    _admin(user, "blackout dates")
    b = await db.get(PatchBlackouts, bid)
    if b is None:
        raise HTTPException(404, "blackout not found")
    name = b.name
    await db.delete(b)
    await audit(db, request, actor=user, action="patching.blackout_delete", target_type="patch_blackout", target_id=bid, detail={"name": name}, commit=False)
    await db.commit()
    return standard_success_response(data={"id": bid}, message=f"blackout '{name}' deleted")


# ── exceptions ───────────────────────────────────────────────────────────────
class ExceptionIn(BaseModel):
    agent_name: Optional[str] = Field(None, max_length=255, description="the machine; empty = every machine (then item_id is needed)")
    item_id: Optional[str] = Field(None, max_length=128, description="the KB / package; empty = every update of the machine")
    reason: str = Field(..., min_length=5, max_length=1000)
    approver: str = Field(..., min_length=2, max_length=255, description="who approved the exception (a name or e-mail)")
    expires_on: date


@patch_policy_router.get("/exceptions")
async def list_exceptions(all: bool = Query(False, description="also the expired and ended ones"),
                          db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Patch exceptions, newest first: machine and / or update, reason, approver, last day, who recorded it, and
    `state` (`active` with `days_left`, `expired`, `ended`). Default: the active ones."""
    rows = (await db.execute(select(PatchExceptions).order_by(PatchExceptions.id.desc()))).scalars().all()
    today = await _today(db)
    out = [PP.exception_out(e, today) for e in rows]
    return standard_success_response(data=out if all else [e for e in out if e["state"] == "active"], message="patch exceptions")


@patch_policy_router.post("/exceptions", status_code=201)
async def add_exception(body: ExceptionIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Records an exception (admin; audited): a machine (no update is installed on it by a batch or schedule),
    an update on every machine, or one update on one machine - until `expires_on` (at most 366 days ahead),
    with the reason and the approver. An excepted update is not installed, not counted as overdue, and is
    named in the job's log. Raises 422 when neither machine nor update is given, the day is in the past or
    too far ahead, or the machine is unknown."""
    _admin(user, "patch exceptions")
    agent, item = (body.agent_name or "").strip() or None, (body.item_id or "").strip() or None
    if not agent and not item:
        raise HTTPException(422, "name the machine, the update, or both")
    today = await _today(db)
    if body.expires_on < today:
        raise HTTPException(422, "the last day is in the past")
    if (body.expires_on - today).days > 366:
        raise HTTPException(422, "an exception can last at most one year - renew it when it ends")
    if agent and (await db.execute(select(Agents.id).where(Agents.agent_name == agent))).first() is None:
        raise HTTPException(422, f"no machine named {agent}")
    e = PatchExceptions(agent_name=agent, item_id=item, reason=body.reason.strip(), approver=body.approver.strip(), expires_on=body.expires_on,
                        created_by=_who(user))
    db.add(e)
    await db.flush()
    await audit(db, request, actor=user, action="patching.exception_create", target_type="patch_exception", target_id=e.id,
                detail={"agent": agent, "update": item, "reason": e.reason, "approver": e.approver, "until": str(e.expires_on)}, commit=False)
    await db.commit()
    await db.refresh(e)
    return standard_success_response(data=PP.exception_out(e, today), message="exception recorded")


@patch_policy_router.post("/exceptions/{eid}/end")
async def end_exception(eid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Ends an exception today (admin; audited). From the next run the machine / update is patched again.
    Raises 404, 409 when it has already ended or expired."""
    _admin(user, "patch exceptions")
    e = await db.get(PatchExceptions, eid)
    if e is None:
        raise HTTPException(404, "exception not found")
    today = await _today(db)
    if PP.exception_out(e, today)["state"] != "active":
        raise HTTPException(409, "this exception has already ended")
    e.ended_at, e.ended_by = datetime.now(timezone.utc), _who(user)
    await audit(db, request, actor=user, action="patching.exception_end", target_type="patch_exception", target_id=e.id,
                detail={"agent": e.agent_name, "update": e.item_id}, commit=False)
    await db.commit()
    return standard_success_response(data=PP.exception_out(e, today), message="exception ended")


# ── rings and HA sets ────────────────────────────────────────────────────────
class RingsIn(BaseModel):
    agents: list[str] = Field(..., min_length=1, max_length=2000)
    ring: Optional[str] = Field(None, pattern="^(test|pilot|production)$", description="absent = leave the ring as it is")
    ha_set: Optional[str] = Field(None, max_length=64, description="absent = leave as it is; an empty text removes the machine from its HA set")


@patch_policy_router.get("/rings")
async def rings(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Every enrolled machine with its patch ring (`test` | `pilot` | `production`; production unless set) and its
    HA set (machines with the same HA set name are patched one at a time, the next only after the one before
    is patched and connected again; when one fails the others are left alone). Plus counts per ring and the
    HA sets with their members."""
    settings = await PP.load_settings(db)
    groups = {g.id: g.group_name for g in (await db.execute(select(AgentGroups))).scalars().all()}
    rows = [a for a in (await db.execute(select(Agents).order_by(Agents.agent_name))).scalars().all()
            if a.deactivated_at is None and (a.status or "") not in ("removed", "uninstalled")]
    out, sets = [], {}
    for a in rows:
        ha = PP.ha_of(settings, a.agent_name)
        out.append({"agent_name": a.agent_name, "host_name": a.host_name, "os": S.os_key(a.os), "group": groups.get(a.group_id),
                    "online": bool(a.is_active), "ring": PP.ring_of(settings, a.agent_name), "ha_set": ha})
        if ha:
            sets.setdefault(ha, []).append(a.agent_name)
    return standard_success_response(data={"agents": out, "counts": {r: sum(1 for a in out if a["ring"] == r) for r in RINGS},
                                           "ha_sets": [{"name": k, "agents": v, "note": None if len(v) > 1 else "only one machine - a set needs at least two"}
                                                       for k, v in sorted(sets.items())]}, message="patch rings")


@patch_policy_router.put("/rings")
async def set_rings(body: RingsIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Sets the ring and / or the HA set of the named machines (admin; audited). Raises 422 when nothing is to
    change or the HA set name has other characters than letters, digits, space, dot, dash, underscore."""
    import re
    _admin(user, "patch rings")
    if body.ring is None and body.ha_set is None:
        raise HTTPException(422, "give a ring, an HA set, or both")
    ha = None if body.ha_set is None else body.ha_set.strip()
    if ha and not re.match(r"^[A-Za-z0-9 ._-]{1,64}$", ha):
        raise HTTPException(422, "an HA set name may contain letters, digits, space, dot, dash and underscore")
    names = sorted({n.strip() for n in body.agents if n and n.strip()})
    known = set((await db.execute(select(Agents.agent_name).where(Agents.agent_name.in_(names)))).scalars().all())
    settings = await PP.load_settings(db)
    changed = []
    for n in names:
        if n not in known:
            continue
        s = settings.get(n)
        if s is None:
            s = PatchAgentSettings(agent_name=n, ring="production")
            db.add(s)
        if body.ring is not None:
            s.ring = body.ring
        if ha is not None:
            s.ha_set = ha or None
        s.updated_by, s.updated_at = _who(user), datetime.now(timezone.utc)
        changed.append(n)
    await audit(db, request, actor=user, action="patching.rings_update", target_type="patch_rings", target_id=str(len(changed)),
                detail={"agents": changed[:200], "ring": body.ring, "ha_set": ha}, commit=False)
    await db.commit()
    return standard_success_response(data={"changed": changed, "unknown": [n for n in names if n not in known]},
                                     message=f"{len(changed)} machine(s) updated")
