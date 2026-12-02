"""Events allowlist / suppression (v9.3) — /api/v1/events/allowlist.

  GET    /events/allowlist                 entries (filters q / action / state / kind / agent) with counters,
                                           24 h sparkline, 7-day hits and the runtime state
  GET    /events/allowlist/options         agents, groups, sites, matcher catalogue and raw-field ops
  GET    /events/allowlist/draft           a pre-filled entry from an Events row (?alert_id=)
  POST   /events/allowlist/preview         how many stored events of the last 24 h / 7 d an entry would match
  GET    /events/allowlist/export          every entry as text lines (import format)
  POST   /events/allowlist/import          text lines → plan (dry run) or applied (merge / sync)
  GET    /events/allowlist/{id}            one entry
  POST   /events/allowlist                 create          PUT /events/allowlist/{id}   replace
  PATCH  /events/allowlist/{id}            enable / disable DELETE /events/allowlist/{id} remove

Every signed-in user reads; admins and analysts write (verify_analyst_token). Every change is
audited (events.allowlist.*) and rebuilds the ingest matcher at once.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from allowlist import service as S
from allowlist.matcher import (AllowlistError, CATALOG, ACTIONS, SCOPES, CATEGORIES, RAW_OPS, format_line, parse_line,
                               validate_entry)
from auth.jwt_auth import verify_token, verify_analyst_token
from db.db import get_async_db
from models.event_allowlist_model import EventAllowlist, EventAllowlistHits
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

allowlist_router = APIRouter(prefix="/events/allowlist")
MAX_ENTRIES = 5000


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


def _iso(ts):
    return ts.isoformat() if ts else None


def _state(r: EventAllowlist, now: datetime) -> str:
    if r.expires_at is not None and r.expires_at <= now:
        return "expired"
    return "active" if r.enabled else "disabled"


def _json(r: EventAllowlist, now: Optional[datetime] = None, spark: Optional[list[int]] = None,
          hits_7d: Optional[int] = None) -> dict:
    now = now or _now()
    d = S.entry_dict(r)
    d.update(expires_at=_iso(r.expires_at), state=_state(r, now), hits_total=int(r.hits_total or 0),
             hits_24h=int(r.hits_24h or 0), last_hit_at=_iso(r.last_hit_at), created_by=r.created_by,
             created_at=_iso(r.created_at), updated_by=r.updated_by, updated_at=_iso(r.updated_at),
             line=format_line(S.entry_dict(r)))
    if spark is not None:
        d["spark_24h"] = spark
    if hits_7d is not None:
        d["hits_7d"] = hits_7d
    pend = S.pending().get(r.id)
    if pend:
        d["hits_pending"] = pend
    return d


def _bad(e: AllowlistError):
    raise HTTPException(status_code=400, detail=str(e))


async def _name_taken(db, name: str, exclude: Optional[int] = None) -> bool:
    q = select(EventAllowlist.id).where(func.lower(EventAllowlist.name) == name.lower())
    if exclude is not None:
        q = q.where(EventAllowlist.id != exclude)
    return (await db.execute(q.limit(1))).first() is not None


async def _sparks(db, ids: list[int]) -> tuple[dict[int, list[int]], dict[int, int]]:
    """Hourly counts of the last 24 h (oldest first) and 7-day totals per entry."""
    if not ids:
        return {}, {}
    hour_now = S._hour(_now())
    first = hour_now - timedelta(hours=23)
    rows = (await db.execute(select(EventAllowlistHits.entry_id, EventAllowlistHits.hour, EventAllowlistHits.count)
                             .where(EventAllowlistHits.entry_id.in_(ids),
                                    EventAllowlistHits.hour >= hour_now - timedelta(days=7))
                             )).all()
    spark = {i: [0] * 24 for i in ids}
    week = {i: 0 for i in ids}
    for eid, hour, n in rows:
        week[eid] += int(n or 0)
        if hour >= first:
            idx = int((hour - first).total_seconds() // 3600)
            if 0 <= idx < 24:
                spark[eid][idx] += int(n or 0)
    return spark, week


class EntryBody(BaseModel):
    name: str = ""
    reason: str = ""
    owner: Optional[str] = None
    kind: str = "allowlist"
    action: str = "mute"
    enabled: bool = True
    expires_at: Optional[str] = None
    scope: str = "all"
    scope_groups: list[str] = Field(default_factory=list)
    scope_sites: list[str] = Field(default_factory=list)
    scope_agents: list[str] = Field(default_factory=list)
    matchers: dict[str, Any] = Field(default_factory=dict)


class EnabledBody(BaseModel):
    enabled: bool


class ImportBody(BaseModel):
    text: str = ""
    mode: str = Field("merge", description="merge: create new names, update existing ones; sync: also delete entries not in the text")
    dry_run: bool = True


def _apply(row: EventAllowlist, clean: dict) -> list[str]:
    """Copy a validated body onto a row; returns the names of the fields that changed."""
    changed = []
    for k in ("name", "reason", "owner", "kind", "action", "enabled", "expires_at", "scope", "scope_groups",
              "scope_sites", "scope_agents", "matchers"):
        v = clean[k]
        if getattr(row, k) != v:
            changed.append(k)
            setattr(row, k, v)
    return changed


def _audit_detail(clean: dict) -> dict:
    return {"name": clean["name"], "kind": clean["kind"], "action": clean["action"], "enabled": clean["enabled"],
            "scope": clean["scope"], "scope_targets": clean.get(f"scope_{clean['scope']}") if clean["scope"] != "all" else None,
            "matchers": clean["matchers"], "expires_at": _iso(clean["expires_at"]), "reason": clean["reason"]}


# ── read ─────────────────────────────────────────────────────────────────
@allowlist_router.get("")
async def list_entries(q: Optional[str] = Query(None, description="text in the name, reason, owner or matchers"),
                       action: Optional[str] = Query(None, description="drop | mute"),
                       state: Optional[str] = Query(None, description="active | disabled | expired"),
                       kind: Optional[str] = Query(None, description="allowlist | rule_disable"),
                       agent: Optional[str] = Query(None, description="only entries whose scope covers this agent"),
                       db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Lists the allowlist entries, newest first, with hits_total / hits_24h / hits_7d / last_hit_at, a
    24-value hourly sparkline (oldest first), the entry as an import line, and the runtime state (events
    and detections dropped / muted since the API started, last reload / flush). `counts` are over all
    entries (active / disabled / expired)."""
    now = _now()
    rows = (await db.execute(select(EventAllowlist).order_by(EventAllowlist.id.desc()).limit(MAX_ENTRIES))).scalars().all()
    counts = {"active": 0, "disabled": 0, "expired": 0, "total": len(rows)}
    for r in rows:
        counts[_state(r, now)] += 1
    if action:
        rows = [r for r in rows if r.action == action.strip().lower()]
    if state:
        rows = [r for r in rows if _state(r, now) == state.strip().lower()]
    if kind:
        rows = [r for r in rows if (r.kind or "allowlist") == kind.strip().lower()]
    if agent:
        groups, sites = await S.agent_maps(db)
        from allowlist.matcher import Compiled
        rows = [r for r in rows if Compiled(S.entry_dict(r)).in_scope(agent, groups.get(agent), sites.get(agent))]
    if q:
        needle = q.strip().lower()
        rows = [r for r in rows if needle in " ".join(str(x or "") for x in (r.name, r.reason, r.owner,
                                                                                format_line(S.entry_dict(r)))).lower()]
    spark, week = await _sparks(db, [r.id for r in rows])
    return standard_success_response(
        data={"entries": [_json(r, now, spark.get(r.id), week.get(r.id)) for r in rows], "counts": counts,
              "runtime": {**S.STATS, "cached_entries": len(S._STATE["matcher"].entries) if S._STATE["matcher"] else None}},
        message=f"{len(rows)} allowlist entries")


@allowlist_router.get("/options")
async def options(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """What the editor offers: agents (name, group, site, online), agent groups, sites (Compliance asset
    locations of agents), the matcher catalogue, raw-field ops, actions, scopes and categories."""
    from models.agent_model import Agents, AgentGroups
    groups, sites = await S.agent_maps(db)
    agents = [{"name": a, "group": groups.get(a), "site": sites.get(a), "os": os_, "status": st}
              for a, os_, st in (await db.execute(select(Agents.agent_name, Agents.os, Agents.status)
                                                  .order_by(Agents.agent_name))).all()]
    gnames = [g for (g,) in (await db.execute(select(AgentGroups.group_name).order_by(AgentGroups.group_name))).all()]
    return standard_success_response(data={
        "agents": agents, "groups": gnames, "sites": sorted({s for s in sites.values() if s}),
        "catalog": CATALOG, "raw_ops": list(RAW_OPS), "actions": list(ACTIONS), "scopes": list(SCOPES),
        "categories": list(CATEGORIES), "role_can_write": user.get("role") in ("super_admin", "admin", "analyst"),
    }, message="allowlist options")


@allowlist_router.get("/draft")
async def draft(alert_id: int = Query(..., description="security_alerts id of the Events row"),
                db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """A pre-filled entry for "Allowlist…" on an Events row: the detection's rule, the source event's image
    path + SHA-256 (or the process name when the agent sent no path), scoped to this agent; plus the
    alert, the rule (Sigma title / description / false positives, or the engine rule), the source event
    found in the event tables (null when it aged out) and further matchers it could add (user, parent,
    command line, addresses). 404 when the alert does not exist."""
    d = await S.draft_from_alert(db, alert_id)
    if d is None:
        raise HTTPException(status_code=404, detail="No such event")
    return standard_success_response(data=d, message="draft")


@allowlist_router.post("/preview")
async def preview(body: EntryBody, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Counts, without saving, the stored events of the last 24 h and 7 days this entry would have matched
    (for an entry with a rule: the events whose detection by that rule it would have suppressed) and, with
    a rule, that rule's detections in scope. At most 200,000 newest events are read per table; `capped`
    says when that limit was hit (the 7-day figure is then a lower bound). 400 lists invalid matchers."""
    try:
        res = await S.preview(db, body.model_dump())
    except AllowlistError as e:
        _bad(e)
    return standard_success_response(data=res, message="preview")


@allowlist_router.get("/export")
async def export(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Every entry as one text line each (the import format: `key=value; …`), oldest first, preceded by a
    comment header. Returns {text, count}."""
    rows = (await db.execute(select(EventAllowlist).order_by(EventAllowlist.id))).scalars().all()
    head = ("# RADIS events allowlist — one entry per line: key=value; key=value (a literal ';' is \\;)\n"
            "# keys: name reason owner action(drop|mute) enabled expires scope(all|agents:a,b|groups:g|sites:s) kind "
            "rule category severity_max process image sha256 parent cmdline cmdline_re user dst_ip dst_port src_ip "
            "file_path registry_key field(=name op value)\n")
    return standard_success_response(data={"text": head + "\n".join(format_line(S.entry_dict(r)) for r in rows)
                                           + ("\n" if rows else ""), "count": len(rows)}, message="export")


@allowlist_router.post("/import")
async def import_text(body: ImportBody, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_analyst_token)):
    """Reads text lines (the export format). Entries are matched by name (case-insensitive): new names are
    created, existing ones replaced (counters kept); mode `sync` also deletes entries whose name is not in
    the text. With dry_run (default) nothing changes and the plan is returned: {create, update, unchanged,
    delete, errors: [{line, text, error}]}. Applying is all-or-nothing: any invalid line → 400 with the
    errors and nothing written. Admin / analyst; audited as events.allowlist.import."""
    mode = (body.mode or "merge").strip().lower()
    if mode not in ("merge", "sync"):
        raise HTTPException(400, "mode: merge or sync")
    errors, parsed, seen = [], [], {}
    for no, line in enumerate((body.text or "").splitlines(), start=1):
        try:
            b = parse_line(line)
            if b is None:
                continue
            clean = validate_entry(b)
        except (AllowlistError, ValueError) as e:
            errors.append({"line": no, "text": line[:300], "error": str(e)})
            continue
        key = clean["name"].lower()
        if key in seen:
            errors.append({"line": no, "text": line[:300], "error": f"duplicate name (also on line {seen[key]})"})
            continue
        seen[key] = no
        parsed.append(clean)
    rows = (await db.execute(select(EventAllowlist))).scalars().all()
    by_name = {r.name.lower(): r for r in rows}
    plan = {"create": [], "update": [], "unchanged": 0, "delete": [], "errors": errors, "mode": mode}
    for c in parsed:
        r = by_name.get(c["name"].lower())
        if r is None:
            plan["create"].append(c["name"])
        else:
            same = all(getattr(r, k) == c[k] for k in ("reason", "owner", "kind", "action", "enabled", "expires_at",
                                                        "scope", "scope_groups", "scope_sites", "scope_agents", "matchers"))
            if same:
                plan["unchanged"] += 1
            else:
                plan["update"].append(c["name"])
    if mode == "sync":
        plan["delete"] = sorted(r.name for r in rows if r.name.lower() not in seen)
    if body.dry_run:
        return standard_success_response(data=plan, message="import plan (nothing changed)")
    if errors:
        raise HTTPException(400, {"message": f"{len(errors)} line(s) cannot be imported; nothing was changed",
                                  "errors": errors})
    if len(rows) - len(plan["delete"]) + len(plan["create"]) > MAX_ENTRIES:
        raise HTTPException(400, f"at most {MAX_ENTRIES} entries")
    who, now = _who(user), _now()
    for c in parsed:
        r = by_name.get(c["name"].lower())
        if r is None:
            db.add(EventAllowlist(**{**c, "owner": c["owner"] or who}, created_by=who, created_at=now,
                                  updated_by=who, updated_at=now))
        elif c["name"] in plan["update"]:
            _apply(r, {**c, "owner": c["owner"] or r.owner})
            r.updated_by, r.updated_at = who, now
    for r in rows:
        if r.name in plan["delete"]:
            await db.delete(r)
    await db.commit()
    S.invalidate()
    await audit(db, request, action="events.allowlist.import", actor=user, target_type="event_allowlist",
                target_id=mode, detail={"created": plan["create"], "updated": plan["update"], "deleted": plan["delete"],
                                        "unchanged": plan["unchanged"]})
    return standard_success_response(data=plan, message=f"{len(plan['create'])} created, {len(plan['update'])} updated, "
                                                         f"{len(plan['delete'])} deleted")


@allowlist_router.get("/{entry_id}")
async def get_entry(entry_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """One entry with its counters, sparkline and 7-day hits. 404 when it does not exist."""
    r = await db.get(EventAllowlist, entry_id)
    if r is None:
        raise HTTPException(404, "No such allowlist entry")
    spark, week = await _sparks(db, [r.id])
    return standard_success_response(data=_json(r, None, spark.get(r.id), week.get(r.id)), message="allowlist entry")


# ── write ────────────────────────────────────────────────────────────────
@allowlist_router.post("", status_code=201)
async def create_entry(body: EntryBody, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_analyst_token)):
    """Creates an entry (admin / analyst). The body is validated (name, reason, action drop|mute, scope and its
    targets, at least one matcher; rule_disable entries match only the rule; expiry in the future); 400 lists
    every problem, 409 when the name is taken. The ingest matcher is rebuilt at once. Audited as
    events.allowlist.create."""
    try:
        clean = validate_entry(body.model_dump())
    except AllowlistError as e:
        _bad(e)
    if await _name_taken(db, clean["name"]):
        raise HTTPException(409, f"An entry named “{clean['name']}” already exists")
    who, now = _who(user), _now()
    r = EventAllowlist(**{**clean, "owner": clean["owner"] or who}, created_by=who, created_at=now,
                       updated_by=who, updated_at=now)
    db.add(r)
    await db.commit()
    await db.refresh(r)
    S.invalidate()
    await audit(db, request, action="events.allowlist.create", actor=user, target_type="event_allowlist",
                target_id=r.id, detail=_audit_detail(clean))
    return standard_success_response(data=_json(r), message=f"“{r.name}” saved")


@allowlist_router.put("/{entry_id}")
async def update_entry(entry_id: int, body: EntryBody, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_analyst_token)):
    """Replaces an entry (admin / analyst); counters are kept. Same validation as create (an expiry already in
    the past is accepted only when it is unchanged). 404 / 400 / 409 as for create. Audited as
    events.allowlist.update with the changed fields."""
    r = await db.get(EventAllowlist, entry_id)
    if r is None:
        raise HTTPException(404, "No such allowlist entry")
    raw = body.model_dump()
    try:
        same_exp = r.expires_at is not None and raw.get("expires_at") and \
            abs((S._ts(raw["expires_at"]) or _now()) - r.expires_at) < timedelta(seconds=1)
        clean = validate_entry(raw, partial_expiry_ok=bool(same_exp))
    except AllowlistError as e:
        _bad(e)
    if await _name_taken(db, clean["name"], exclude=r.id):
        raise HTTPException(409, f"An entry named “{clean['name']}” already exists")
    before = S.entry_dict(r)
    changed = _apply(r, {**clean, "owner": clean["owner"] or r.owner})
    r.updated_by, r.updated_at = _who(user), _now()
    await db.commit()
    await db.refresh(r)
    S.invalidate()
    await audit(db, request, action="events.allowlist.update", actor=user, target_type="event_allowlist",
                target_id=r.id, detail={**_audit_detail(clean), "changed": changed,
                                        "before": {k: (_iso(before[k]) if k == "expires_at" else before[k]) for k in changed}})
    return standard_success_response(data=_json(r), message=f"“{r.name}” saved" if changed else "No change")


@allowlist_router.patch("/{entry_id}")
async def set_enabled(entry_id: int, body: EnabledBody, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_analyst_token)):
    """Enables or disables an entry (admin / analyst). The matcher is rebuilt at once. Audited as
    events.allowlist.enable / events.allowlist.disable."""
    r = await db.get(EventAllowlist, entry_id)
    if r is None:
        raise HTTPException(404, "No such allowlist entry")
    r.enabled = bool(body.enabled)
    r.updated_by, r.updated_at = _who(user), _now()
    await db.commit()
    await db.refresh(r)
    S.invalidate()
    await audit(db, request, action=f"events.allowlist.{'enable' if r.enabled else 'disable'}", actor=user,
                target_type="event_allowlist", target_id=r.id, detail={"name": r.name})
    return standard_success_response(data=_json(r), message=f"“{r.name}” {'enabled' if r.enabled else 'disabled'}")


@allowlist_router.delete("/{entry_id}")
async def delete_entry(entry_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_analyst_token)):
    """Deletes an entry and its hourly hit buckets (admin / analyst). Detections it muted stay muted (they
    keep allowlist_id for the record). Audited as events.allowlist.delete with the entry's content."""
    r = await db.get(EventAllowlist, entry_id)
    if r is None:
        raise HTTPException(404, "No such allowlist entry")
    detail = {**_audit_detail(S.entry_dict(r)), "hits_total": int(r.hits_total or 0)}
    from sqlalchemy import delete as _delete
    await db.execute(_delete(EventAllowlistHits).where(EventAllowlistHits.entry_id == r.id))
    await db.delete(r)
    await db.commit()
    S.invalidate()
    await audit(db, request, action="events.allowlist.delete", actor=user, target_type="event_allowlist",
                target_id=entry_id, detail=detail)
    return standard_success_response(data={"id": entry_id}, message=f"“{detail['name']}” deleted")
