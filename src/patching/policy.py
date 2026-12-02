"""Patch policy (v9.16) - what may be installed, and when.

Pure functions (unit-tested) plus the few queries the scheduler, the rules and the API share:

  blackout_hit      does a maintenance window touch a blackout day (in the schedule's time zone)?
  matches_scope     does a pending update of the inventory belong to an install scope?
  decide            the pending updates of one machine -> allowed / deferred / excepted
  sla_of            which SLA (critical | important) an update falls under, and how overdue it is
  ring_result       did the batch of a ring succeed?

Deferral: an update younger than `defer_days` is not installed unless it is approved. Its age counts
from its release date; an update without one (most Linux packages) from the day the console first saw
it pending. Updates a person picked by name ("specific updates") are not deferred - the pick is the approval.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select

from models.patch_policy_model import PatchAgentSettings, PatchApprovals, PatchBlackouts, PatchExceptions, PatchPolicy, RINGS

RING_LABEL = {"test": "Test", "pilot": "Pilot", "production": "Production"}
INVENTORY_FRESH = timedelta(hours=48)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(d: Optional[datetime]) -> Optional[datetime]:
    return d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)


# ── blackout dates ───────────────────────────────────────────────────────────
def _in_blackout(b, day: date) -> bool:
    s, e = b["start_date"], b["end_date"]
    if not b.get("yearly"):
        return s <= day <= e
    for year in (day.year - 1, day.year, day.year + 1):       # a range may cross New Year
        try:
            ys = s.replace(year=year)
        except ValueError:                                     # 29 Feb in a common year
            ys = date(year, 3, 1)
        ye = ys + (e - s)
        if ys <= day <= ye:
            return True
    return False


def blackout_hit(blackouts: list, start: datetime, end: datetime, zone) -> Optional[dict]:
    """The first blackout a window touches: any local day from its start to its end (the reboot at the end of a
    window must not fall on a blocked day either)."""
    d0, d1 = start.astimezone(zone).date(), (end - timedelta(seconds=1)).astimezone(zone).date()
    day = d0
    while day <= d1:
        for b in blackouts:
            if _in_blackout(b, day):
                return b
        day += timedelta(days=1)
    return None


def blackout_out(b) -> dict:
    return {"id": b.id, "name": b.name, "start_date": b.start_date, "end_date": b.end_date, "yearly": bool(b.yearly), "note": b.note,
            "created_by": b.created_by}


def blackout_text(b: dict) -> str:
    fmt = "%d %b" if b.get("yearly") else "%d %b %Y"
    span = b["start_date"].strftime(fmt) if b["start_date"] == b["end_date"] else f"{b['start_date'].strftime(fmt)} to {b['end_date'].strftime(fmt)}"
    return f"'{b['name']}' ({span}{', every year' if b.get('yearly') else ''})"


# ── which updates ────────────────────────────────────────────────────────────
def item_key(it: dict) -> str:
    """How an update is named to the agent and in approvals / exceptions: its KB / package, else its title."""
    return (it.get("item_id") or it.get("title") or "").strip()


def matches_scope(it: dict, scope: str, items: Optional[list] = None) -> bool:
    sev = (it.get("severity") or "").lower()
    if scope == "all":
        return True
    if scope == "items":
        want = {str(i).strip().upper() for i in items or []}
        return item_key(it).upper() in want or (it.get("title") or "").upper() in want
    if scope == "critical_important":
        msrc = str((it.get("extra") or {}).get("msrc_severity") or "").lower()
        if msrc:
            return msrc in ("critical", "important")
    return sev in ("critical", "security")


def exception_for(exceptions: list, agent: str, key: str, today: date) -> Optional[dict]:
    for e in exceptions:
        if e.get("ended_at") or e["expires_on"] < today:
            continue
        if e.get("agent_name") and e["agent_name"] != agent:
            continue
        if e.get("item_id") and e["item_id"].upper() != (key or "").upper():
            continue
        return e
    return None


def machine_exception(exceptions: list, agent: str, today: date) -> Optional[dict]:
    """An exception that takes the whole machine out."""
    for e in exceptions:
        if not e.get("ended_at") and e["expires_on"] >= today and e.get("agent_name") == agent and not e.get("item_id"):
            return e
    return None


def age_days(it: dict, now: datetime) -> Optional[int]:
    since = _aware(it.get("date") or it.get("first_seen"))
    return None if since is None else max(0, (now - since).days)


def decide(pending: list, *, scope: str, items: Optional[list], defer_days: int, approved: set, exceptions: list, agent: str,
           now: datetime) -> dict:
    """The pending updates of one machine that fall under the install scope, split into
    allowed / deferred / excepted (lists of {key, title, age, why})."""
    out = {"allowed": [], "deferred": [], "excepted": []}
    today = now.date()
    approved_u = {a.upper() for a in approved}
    for it in pending:
        if not matches_scope(it, scope, items):
            continue
        key = item_key(it)
        if not key:
            continue
        row = {"key": key, "title": it.get("title") or key, "age": age_days(it, now)}
        ex = exception_for(exceptions, agent, key, today)
        if ex and ex.get("item_id"):
            out["excepted"].append({**row, "why": f"excepted until {ex['expires_on']:%d %b %Y} ({ex['approver']})"})
        elif defer_days and scope != "items" and key.upper() not in approved_u and (row["age"] is None or row["age"] < defer_days):
            left = defer_days - (row["age"] or 0)
            out["deferred"].append({**row, "why": f"released {row['age'] if row['age'] is not None else '?'} day(s) ago, held for {defer_days}: {left} more day(s), or approve it"})
        else:
            out["allowed"].append(row)
    return out


# ── SLA ──────────────────────────────────────────────────────────────────────
def sla_of(it: dict, kev: bool, policy: dict, now: datetime) -> Optional[dict]:
    """None for an update that has no SLA (not security / critical). Else {sla, days, age, overdue_by, kev}."""
    sev = (it.get("severity") or "").lower()
    if sev not in ("critical", "security"):
        return None
    crit = sev == "critical" or (kev and policy.get("kev_as_critical", True))
    days = int(policy["sla_critical_days"] if crit else policy["sla_important_days"])
    age = age_days(it, now)
    return {"sla": "critical" if crit else "important", "days": days, "age": age, "kev": bool(kev),
            "overdue_by": None if age is None else max(0, age - days) if age > days else 0}


def kev_keys(findings: list) -> set:
    """What the vulnerability findings of a machine say is needed against an actively exploited CVE:
    upper-case KBs / advisories / package names."""
    out = set()
    for f in findings:
        for v in (f.get("fix_ref"), f.get("product")):
            if v:
                out.add(str(v).strip().upper())
        for v in str(f.get("packages") or "").replace(",", " ").split():
            out.add(v.strip().upper())
    return out


# ── rings ────────────────────────────────────────────────────────────────────
def ring_result(counts: dict, state: str) -> tuple[bool, str]:
    """Did a ring's batch succeed? Nothing failed, and at least one machine was patched."""
    c = counts or {}
    bad = int(c.get("failed") or 0) + int(c.get("partial") or 0)
    if state in ("cancelled", "stopped"):
        return False, f"its batch was {state}"
    if bad:
        return False, f"{bad} machine(s) failed"
    if not int(c.get("done") or 0):
        return False, "no machine of it was patched (" + ", ".join(f"{c.get(k) or 0} {k}" for k in ("offline", "skipped")) + ")"
    return True, f"{c.get('done')} machine(s) patched, none failed"


def next_ring(ring: Optional[str]) -> Optional[str]:
    i = RINGS.index(ring) if ring in RINGS else -1
    return RINGS[i + 1] if i + 1 < len(RINGS) else None


# ── queries ──────────────────────────────────────────────────────────────────
def policy_out(p: Optional[PatchPolicy]) -> dict:
    return {"sla_critical_days": p.sla_critical_days if p else 7, "sla_important_days": p.sla_important_days if p else 30,
            "kev_as_critical": bool(p.kev_as_critical) if p else True, "defer_days": p.defer_days if p else 0,
            "timezone": (p.timezone if p else None) or "UTC",
            "updated_by": p.updated_by if p else None, "updated_at": p.updated_at.isoformat() if p and p.updated_at else None}


async def get_policy(db) -> dict:
    return policy_out(await db.get(PatchPolicy, 1))


async def load_blackouts(db) -> list:
    return [blackout_out(b) for b in (await db.execute(select(PatchBlackouts).order_by(PatchBlackouts.start_date))).scalars().all()]


def exception_out(e: PatchExceptions, today: Optional[date] = None) -> dict:
    today = today or _now().date()
    state = "ended" if e.ended_at and e.ended_by != "expired" else "expired" if e.expires_on < today else "active"
    return {"id": e.id, "agent_name": e.agent_name, "item_id": e.item_id, "reason": e.reason, "approver": e.approver, "expires_on": e.expires_on,
            "created_by": e.created_by, "created_at": e.created_at.isoformat() if e.created_at else None,
            "ended_at": e.ended_at if state == "ended" else None, "ended_by": e.ended_by, "state": state,
            "days_left": (e.expires_on - today).days if state == "active" else None}


async def load_exceptions(db, active_only: bool = True) -> list:
    rows = (await db.execute(select(PatchExceptions).order_by(PatchExceptions.id.desc()))).scalars().all()
    out = [exception_out(e) for e in rows]
    return [e for e in out if e["state"] == "active"] if active_only else out


async def load_approved(db) -> set:
    return {r for r in (await db.execute(select(PatchApprovals.item_id))).scalars().all()}


async def load_settings(db) -> dict:
    return {s.agent_name: s for s in (await db.execute(select(PatchAgentSettings))).scalars().all()}


def ring_of(settings: dict, agent: str) -> str:
    s = settings.get(agent)
    return s.ring if s and s.ring in RINGS else "production"


def ha_of(settings: dict, agent: str) -> Optional[str]:
    s = settings.get(agent)
    return (s.ha_set or None) if s else None


async def sla_status(db, now: Optional[datetime] = None) -> dict:
    """Every pending security / critical update against its SLA. Per machine: the overdue updates (oldest
    first), counts, whether an exception covers them. Used by the PATCH-OVERDUE rule and by the Policy tab."""
    from models.compliance_model import PatchInventory, PatchItems
    from models.vuln_model import VulnFindings
    now = now or _now()
    today = now.date()
    policy = await get_policy(db)
    exceptions = await load_exceptions(db)
    kev: dict[str, list] = {}
    for a, ref, prod, pk in (await db.execute(select(VulnFindings.agent_name, VulnFindings.fix_ref, VulnFindings.product, VulnFindings.packages)
                                              .where(VulnFindings.kev.is_(True), VulnFindings.state == "open"))).all():
        kev.setdefault(a, []).append({"fix_ref": ref, "product": prod, "packages": pk})
    kev = {a: kev_keys(v) for a, v in kev.items()}
    rows = (await db.execute(select(PatchItems).where(PatchItems.kind == "pending", PatchItems.severity.in_(("security", "critical")))
                             .order_by(PatchItems.agent_name))).scalars().all()
    inv = {r.agent_name: r for r in (await db.execute(select(PatchInventory))).scalars().all()}
    agents: dict[str, dict] = {a: {"agent_name": a, "os": r.os_family, "scanned_at": r.received_at.isoformat() if r.received_at else None,
                                   "overdue": [], "within": 0, "excepted": 0, "critical_overdue": 0, "important_overdue": 0, "kev_overdue": 0,
                                   "kev_pending": 0, "worst_overdue_days": 0} for a, r in inv.items()}
    for r in rows:
        it = {"item_id": r.item_id, "title": r.title, "severity": r.severity, "date": r.date, "first_seen": r.first_seen, "extra": r.extra}
        key = item_key(it)
        a = agents.setdefault(r.agent_name, {"agent_name": r.agent_name, "os": None, "scanned_at": None, "overdue": [], "within": 0, "excepted": 0,
                                             "critical_overdue": 0, "important_overdue": 0, "kev_overdue": 0, "kev_pending": 0, "worst_overdue_days": 0})
        is_kev = key.upper() in kev.get(r.agent_name, ())
        x = sla_of(it, is_kev, policy, now)
        if x is None:
            continue
        if is_kev:
            a["kev_pending"] += 1
        ex = exception_for(exceptions, r.agent_name, key, today)
        if ex:
            a["excepted"] += 1
            continue
        if not x["overdue_by"]:
            a["within"] += 1
            continue
        a["overdue"].append({"item": key, "title": r.title, "severity": r.severity, **x})
        a[f"{x['sla']}_overdue"] += 1
        a["kev_overdue"] += 1 if is_kev else 0
        a["worst_overdue_days"] = max(a["worst_overdue_days"], x["overdue_by"])
    out = sorted(agents.values(), key=lambda a: (-a["kev_overdue"], -a["critical_overdue"], -a["important_overdue"], a["agent_name"]))
    for a in out:
        a["overdue"].sort(key=lambda o: (not o["kev"], o["sla"] != "critical", -(o["overdue_by"] or 0)))
        a["compliant"] = not a["overdue"]
    n = len(out)
    ok = sum(1 for a in out if a["compliant"])
    return {"policy": policy, "agents": out,
            "totals": {"machines": n, "compliant": ok, "percent": round(100 * ok / n, 1) if n else None,
                       "critical_overdue": sum(a["critical_overdue"] for a in out), "important_overdue": sum(a["important_overdue"] for a in out),
                       "kev_overdue": sum(a["kev_overdue"] for a in out), "excepted": sum(a["excepted"] for a in out)}}


async def record_expired(db, today: date) -> int:
    """Exceptions whose last day has passed are closed and written to the audit log, once."""
    from utils.audit import audit
    rows = (await db.execute(select(PatchExceptions).where(PatchExceptions.ended_at.is_(None), PatchExceptions.expires_on < today))).scalars().all()
    for e in rows:
        e.ended_at, e.ended_by = _now(), "expired"
        await audit(db, None, action="patching.exception_expired", actor={"email": "system"}, target_type="patch_exception", target_id=e.id,
                    detail={"agent": e.agent_name, "update": e.item_id, "until": str(e.expires_on), "approver": e.approver}, commit=False)
    return len(rows)
