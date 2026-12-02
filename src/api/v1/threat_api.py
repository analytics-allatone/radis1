"""Threat intelligence (v9.1): the threat database, Google Threat Intelligence /
Safe Browsing / free-feed sources, automatic blocking and custom policies.

Sources (admin)
  GET    /threat/sources                        configured sources + the feed catalogue + engine state
  POST   /threat/sources                        add GTI / Safe Browsing (API key, encrypted) or a feed
  PATCH  /threat/sources/{id}                   enable / schedule / quota / replace key
  DELETE /threat/sources/{id}                   remove (and its indicators)
  POST   /threat/sources/{id}/test              a real lookup / download
  POST   /threat/sources/{id}/run               fetch now
  POST   /threat/sources/feeds                  add every free feed from the catalogue
Database
  GET    /threat/stats                          indicators by type / source / verdict, cache, hits
  GET    /threat/search?q=                      any indicator
  GET    /threat/verdict?type=&value=[&lookup=1] merged verdict + every source's view (+ live lookup)
  POST   /threat/indicators                     manual indicator (the response area calls this from drill-downs)
  DELETE /threat/indicators/{id}
  GET    /threat/hits                           indicator / rule matches (what was seen, blocked)
  GET/POST/DELETE /threat/allowlist             overrides every feed
Automatic blocking
  GET/PUT /threat/policy                        the auto-block policy (admin)
  GET    /threat/blocks                         what it blocked; POST …/{id}/keep | release
  POST   /threat/block | /threat/allow          act on one indicator from the search drawer
Custom policies
  GET    /threat/rules/schema                   fields / ops / actions for the editor
  GET/POST /threat/rules, PUT/DELETE /threat/rules/{id}, POST /threat/rules/test, GET /threat/rules/{id}/hits
  GET    /threat/status                         engine state
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, delete, func, or_
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from db.db import get_async_db
from models.threat_model import (ThreatSources, ThreatIndicators, ThreatHits, ThreatAllowList, ThreatBlocks, ThreatRules)
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from utils.crypto import encrypt
from threat import feeds as F
from threat import store, autoblock, policy as P, enrich
from threat import engine as E

threat_router = APIRouter(prefix="/threat")
ADMIN = ("super_admin", "admin")
ANALYST = ("super_admin", "admin", "analyst")


def _admin(user: dict):
    if user.get("role") not in ADMIN:
        raise HTTPException(403, "only an admin can change threat-intelligence settings")


def _analyst(user: dict):
    if user.get("role") not in ANALYST:
        raise HTTPException(403, "only an admin or analyst can do this")


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


def _iso(ts):
    return ts.isoformat() if ts else None


async def _push(db, scopes):
    if scopes:
        from waf_engine import containment
        return await containment.push_scopes(db, scopes)
    return 0


# ── sources ──────────────────────────────────────────────────────────────
def _source_json(s: ThreatSources) -> dict:
    cfg = {k: v for k, v in (s.config or {}).items()}
    out = {"id": s.id, "kind": s.kind, "source_id": s.source_id, "name": s.name, "url": s.url, "config": cfg,
           "credential_hint": s.credential_hint, "has_credentials": bool(s.credentials_enc), "enabled": s.enabled,
           "schedule_minutes": s.schedule_minutes, "last_run": _iso(s.last_run), "last_ok": _iso(s.last_ok),
           "last_error": s.last_error, "last_test_at": _iso(s.last_test_at), "last_test_ok": s.last_test_ok,
           "indicators_count": int(s.indicators_count or 0), "created_by": s.created_by, "created_at": _iso(s.created_at),
           "last_run_detail": E.STATE["last_feed_run"].get(s.source_id)}
    if s.kind == "gti":
        from threat.gti import _LIMITERS
        lim = _LIMITERS.get(s.id)
        out["quota"] = lim.snapshot() if lim else None
    if s.kind == "safe_browsing":
        from threat.safe_browsing import _LIMITERS as L2
        lim = L2.get(s.id)
        out["quota"] = lim.snapshot() if lim else None
    if s.kind == "feed":
        out["catalog"] = {k: v for k, v in F.CATALOG.get(s.source_id, {}).items() if k != "url"}
    return out


class SourceIn(BaseModel):
    kind: str = Field(..., description="gti | safe_browsing | feed")
    source_id: Optional[str] = Field(None, description="feed id from the catalogue (feeds only)")
    name: Optional[str] = Field(None, max_length=120)
    api_key: Optional[str] = Field(None, max_length=512, description="GTI / Safe Browsing API key (stored encrypted)")
    auth_key: Optional[str] = Field(None, max_length=512, description="abuse.ch Auth-Key (feeds, optional)")
    url: Optional[str] = Field(None, max_length=1024, description="override the feed URL (feeds only)")
    enabled: bool = True
    schedule_minutes: int = Field(60, ge=5, le=24 * 60)
    rate_per_minute: Optional[int] = Field(None, ge=0, le=100_000)
    rate_per_day: Optional[int] = Field(None, ge=0, le=100_000_000)
    ioc_stream: Optional[bool] = Field(None, description="GTI: also poll the IoC Stream on the schedule")


class SourcePatch(BaseModel):
    name: Optional[str] = Field(None, max_length=120)
    api_key: Optional[str] = Field(None, max_length=512)
    auth_key: Optional[str] = Field(None, max_length=512)
    url: Optional[str] = Field(None, max_length=1024)
    enabled: Optional[bool] = None
    schedule_minutes: Optional[int] = Field(None, ge=5, le=24 * 60)
    rate_per_minute: Optional[int] = Field(None, ge=0, le=100_000)
    rate_per_day: Optional[int] = Field(None, ge=0, le=100_000_000)
    ioc_stream: Optional[bool] = None


def _check_key(v: Optional[str], label: str) -> Optional[str]:
    v = (v or "").strip()
    if not v:
        return None
    if any(c.isspace() for c in v) or len(v) < 8:
        raise HTTPException(400, f"{label} looks wrong (spaces or too short)")
    return v


def _hint(v: Optional[str]) -> Optional[str]:
    return f"…{v[-4:]}" if v and len(v) > 8 else ("set" if v else None)


@threat_router.get("/sources")
async def list_sources(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Configured threat sources (API keys never returned — a hint only) with last run / last
    error / indicator counts and the live quota counters; the free-feed catalogue (what can be
    added, which are already configured); and the engine state (queue, watermarks, last tick)."""
    rows = (await db.execute(select(ThreatSources).order_by(ThreatSources.kind, ThreatSources.name))).scalars().all()
    have = {s.source_id for s in rows}
    catalog = [{"source_id": k, "name": v["name"], "url": v["url"], "types": v["types"], "ttl_hours": v["ttl_hours"],
                "needs_auth_key": v.get("auth") == "abusech", "configured": k in have} for k, v in F.CATALOG.items()]
    return standard_success_response(data={"sources": [_source_json(s) for s in rows], "catalog": catalog,
                                           "engine": E.status()}, message="threat sources")


@threat_router.post("/sources", status_code=201)
async def add_source(req: SourceIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Adds a source. `kind` gti (Google Threat Intelligence / VirusTotal v3 key — one per server),
    safe_browsing (Google Safe Browsing API key — one per server) or feed (`source_id` from the
    catalogue, optional abuse.ch `auth_key`). Keys are Fernet-encrypted with CRED_ENC_KEY and never
    returned. Quotas (`rate_per_minute` / `rate_per_day`) and `ioc_stream` go to config. Run Test
    afterwards. Admin only; 400 on a bad kind / id / key, 409 when it exists."""
    _admin(user)
    kind = (req.kind or "").strip().lower()
    if kind not in ("gti", "safe_browsing", "feed"):
        raise HTTPException(400, "kind must be gti, safe_browsing or feed")
    if kind == "feed":
        sid = (req.source_id or "").strip().lower()
        if sid not in F.CATALOG:
            raise HTTPException(400, f"unknown feed '{req.source_id}' — pick one from the catalogue: {', '.join(F.CATALOG)}")
        name = req.name or F.CATALOG[sid]["name"]
        creds = {"auth_key": _check_key(req.auth_key, "Auth-Key")} if _check_key(req.auth_key, "Auth-Key") else {}
        cfg = {}
        url = (req.url or "").strip() or None
        if url and not url.startswith("https://"):
            raise HTTPException(400, "the feed URL must start with https://")
    else:
        sid = "gti" if kind == "gti" else "gsb"
        name = req.name or ("Google Threat Intelligence" if kind == "gti" else "Google Safe Browsing")
        key = _check_key(req.api_key, "API key")
        if not key:
            raise HTTPException(400, "api_key is required")
        creds = {"api_key": key}
        cfg = {"rate_per_minute": req.rate_per_minute if req.rate_per_minute is not None else (4 if kind == "gti" else 60),
               "rate_per_day": req.rate_per_day if req.rate_per_day is not None else (500 if kind == "gti" else 10_000)}
        if kind == "gti":
            cfg["ioc_stream"] = bool(req.ioc_stream)
        url = None
    if (await db.execute(select(ThreatSources).where(ThreatSources.source_id == sid))).scalars().first():
        raise HTTPException(409, f"source '{sid}' is already configured — edit it instead")
    s = ThreatSources(kind=kind, source_id=sid, name=name[:120], url=url, config=cfg,
                      credentials_enc=encrypt(json.dumps(creds)) if creds else None,
                      credential_hint=_hint(creds.get("api_key") or creds.get("auth_key")), enabled=req.enabled,
                      schedule_minutes=req.schedule_minutes, created_by=_who(user))
    db.add(s)
    await db.flush()
    await audit(db, request, action="threat.source.add", actor=user, target_type="threat_source", target_id=sid,
                detail={"kind": kind, "name": name, "enabled": req.enabled, "schedule_minutes": req.schedule_minutes}, commit=False)
    await db.commit()
    await db.refresh(s)
    return standard_success_response(data=_source_json(s), message=f"{name} added — run Test to check it")


@threat_router.post("/sources/feeds", status_code=201)
async def add_all_feeds(request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Adds every free feed of the catalogue that is not configured yet (enabled, hourly).
    Admin only. Returns the added ids."""
    _admin(user)
    have = {s.source_id for s in (await db.execute(select(ThreatSources))).scalars().all()}
    added = []
    for sid, meta in F.CATALOG.items():
        if sid in have:
            continue
        db.add(ThreatSources(kind="feed", source_id=sid, name=meta["name"], config={}, enabled=True, schedule_minutes=60,
                             created_by=_who(user)))
        added.append(sid)
    await audit(db, request, action="threat.source.add", actor=user, target_type="threat_source", target_id="feeds",
                detail={"added": added}, commit=False)
    await db.commit()
    return standard_success_response(data={"added": added}, message=f"{len(added)} feed(s) added — they download within a minute")


async def _get_source(db, sid: int) -> ThreatSources:
    s = await db.get(ThreatSources, sid)
    if not s:
        raise HTTPException(404, "threat source not found")
    return s


@threat_router.patch("/sources/{sid}")
async def patch_source(sid: int, req: SourcePatch, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """Changes name / enabled / schedule / quota / IoC Stream, or replaces the key (`api_key` or
    `auth_key`; the old one is overwritten, never shown). Admin only; 404 if unknown."""
    _admin(user)
    s = await _get_source(db, sid)
    changed = {}
    if req.name is not None:
        s.name = req.name.strip()[:120] or s.name; changed["name"] = s.name
    if req.enabled is not None:
        s.enabled = req.enabled; changed["enabled"] = req.enabled
    if req.schedule_minutes is not None:
        s.schedule_minutes = req.schedule_minutes; changed["schedule_minutes"] = req.schedule_minutes
    if req.url is not None and s.kind == "feed":
        u = req.url.strip()
        if u and not u.startswith("https://"):
            raise HTTPException(400, "the feed URL must start with https://")
        s.url = u or None; changed["url"] = s.url
    cfg = dict(s.config or {})
    for k in ("rate_per_minute", "rate_per_day", "ioc_stream"):
        v = getattr(req, k)
        if v is not None:
            cfg[k] = v; changed[k] = v
    s.config = cfg
    key = _check_key(req.api_key, "API key") if s.kind != "feed" else _check_key(req.auth_key, "Auth-Key")
    if key:
        s.credentials_enc = encrypt(json.dumps({"api_key" if s.kind != "feed" else "auth_key": key}))
        s.credential_hint = _hint(key); s.last_test_ok = None; changed["credentials"] = "replaced"
    await audit(db, request, action="threat.source.update", actor=user, target_type="threat_source", target_id=s.source_id,
                detail=changed, commit=False)
    await db.commit()
    await db.refresh(s)
    return standard_success_response(data=_source_json(s), message=f"{s.name} updated")


@threat_router.delete("/sources/{sid}")
async def delete_source(sid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Removes a source and every indicator it contributed (automatic blocks that came only
    from it are lifted on the next sweep unless kept). Admin only."""
    _admin(user)
    s = await _get_source(db, sid)
    n = (await db.execute(select(func.count()).select_from(ThreatIndicators).where(ThreatIndicators.source == s.source_id))).scalar() or 0
    await db.execute(delete(ThreatIndicators).where(ThreatIndicators.source == s.source_id))
    await audit(db, request, action="threat.source.delete", actor=user, target_type="threat_source", target_id=s.source_id,
                detail={"indicators_removed": int(n)}, commit=False)
    await db.delete(s)
    await db.commit()
    store.index_invalidate()
    return standard_success_response(data={"id": sid, "indicators_removed": int(n)}, message=f"{s.name} removed")


@threat_router.post("/sources/{sid}/test")
async def test_source(sid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """A REAL call: GTI looks up 8.8.8.8 (and says whether the key carries the GTI assessment or
    is a plain VirusTotal key), Safe Browsing checks Google's test URL, a feed is downloaded and
    parsed (nothing stored). Records last_test_ok / last_error. Admin only."""
    _admin(user)
    s = await _get_source(db, sid)
    r = await E.test_source(db, s)
    await db.commit()
    return standard_success_response(data={**r, "source": _source_json(s)},
                                     message=(r.get("note") or "test passed") if r.get("ok") else f"test failed: {r.get('error')}")


@threat_router.post("/sources/{sid}/run")
async def run_source(sid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Fetches the feed (or the GTI IoC Stream) now and stores the indicators; returns new /
    refreshed / stale counts or the error. Analyst or admin."""
    _analyst(user)
    s = await _get_source(db, sid)
    r = await E.run_source(db, s)
    await db.commit()
    await db.refresh(s)
    msg = (f"{s.name}: {r.get('new', 0)} new, {r.get('updated', 0)} refreshed, {r.get('stale', 0)} stale" if r.get("ok") and "new" in r
           else r.get("skipped") or f"{s.name}: {r.get('error')}")
    return standard_success_response(data={**r, "source": _source_json(s)}, message=msg)


# ── database ─────────────────────────────────────────────────────────────
@threat_router.get("/stats")
async def stats(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Threat database statistics: live indicators by type / source (with last update) /
    verdict, rows expiring within 24 h, the lookup cache, hits in the last 24 h by action,
    allow-list size and the in-memory match index."""
    return standard_success_response(data=await store.stats(db), message="threat database")


@threat_router.get("/search")
async def search(q: str = Query(..., min_length=2, max_length=2048), limit: int = Query(100, ge=1, le=500),
                 db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Finds indicators whose value, malware family or note contains `q`, worst first. When `q`
    is itself an IP / domain / URL / hash, `exact` carries its merged verdict (every source's
    view, allow list, recent hits and blocks) even when no row contains it."""
    rows = await store.search(db, q, limit)
    exact = None
    try:
        t, v = store.normalize(None, q)
        exact = await store.verdict_for(db, t, v, with_related=True)
    except ValueError:
        pass
    return standard_success_response(data={"q": q, "results": rows, "exact": exact}, message=f"{len(rows)} indicator(s)")


@threat_router.get("/verdict")
async def verdict(type: Optional[str] = Query(None, description="ip | cidr | domain | url | sha256 | md5 | path (guessed when omitted)"),
                  value: str = Query(..., min_length=1, max_length=2048),
                  lookup: bool = Query(False, description="ask Google Threat Intelligence / Safe Browsing now when nothing is known (quota permitting)"),
                  db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The threat verdict of one indicator for drill-downs: {verdict, score, source, categories,
    malware_family, sources, allow_listed} plus every source's view, the allow-list entry,
    recent hits and automatic blocks. With `lookup=1` and nothing known locally, a live GTI /
    Safe Browsing lookup is made (cached by TTL; a quota wait is reported, not awaited).
    400 for a malformed value."""
    try:
        t, v = store.normalize(type, value)
    except ValueError as e:
        raise HTTPException(400, str(e))
    out = await store.verdict_for(db, t, v, with_related=True)
    out["lookup"] = None
    if lookup and not out["allow_listed"] and out["verdict"] == "unknown":
        sources = await store.sources_map(db)
        if any(s.enabled and s.kind in ("gti", "safe_browsing") for s in sources.values()):
            m = await enrich.lookup_one(db, sources, t, v, wait=False)
            await db.commit()
            out = await store.verdict_for(db, t, v, with_related=True)
            out["lookup"] = {"done": not m.get("errors"), "errors": m.get("errors") or []}
            store.index_invalidate()
        else:
            out["lookup"] = {"done": False, "errors": ["no lookup source configured — add a Google Threat Intelligence or Safe Browsing key on /app/threat"]}
    return standard_success_response(data=out, message=f"{v}: {out['verdict']}")


class IndicatorIn(BaseModel):
    type: Optional[str] = Field(None, description="ip | cidr | domain | url | sha256 | md5 | path (guessed when omitted)")
    value: str = Field(..., min_length=1, max_length=2048)
    verdict: str = Field("malicious", description="malicious | suspicious | clean")
    score: Optional[int] = Field(None, ge=0, le=100)
    note: Optional[str] = Field(None, max_length=2000)
    categories: Optional[list[str]] = None
    malware_family: Optional[str] = Field(None, max_length=255)
    expires_hours: Optional[int] = Field(None, ge=1, le=24 * 365, description="empty = never")
    block_now: bool = Field(False, description="also block it now with the auto-block policy's scopes (even in dry-run)")


@threat_router.post("/indicators", status_code=201)
async def add_indicator(req: IndicatorIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Adds (or updates) a manual indicator (source `manual`): type ip | cidr | domain | url | sha256 |
    md5 | path, verdict malicious / suspicious / clean, score, note, optional expiry. The response
    area calls this from the IP / process / file drill-downs. With `block_now` it is blocked at once
    through the auto-block policy's scopes (WAF / endpoints / email) regardless of dry-run. Analyst
    or admin; 400 for a malformed value."""
    _analyst(user)
    try:
        t, v = store.normalize(req.type, req.value)
        verdict = store.norm_verdict(req.verdict)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if verdict == "unknown":
        raise HTTPException(400, "verdict must be malicious, suspicious or clean")
    score = req.score if req.score is not None else {"malicious": 100, "suspicious": 60, "clean": 0}[verdict]
    exp = datetime.now(timezone.utc) + timedelta(hours=req.expires_hours) if req.expires_hours else None
    item = {"type": t, "value": v, "verdict": verdict, "score": score, "categories": [c.strip() for c in (req.categories or []) if c.strip()][:15],
            "tags": [], "malware_family": req.malware_family, "note": req.note, "raw": {"added_by": _who(user)}, "expires_at": exp}
    await store.upsert_many(db, "manual", [item], exp, created_by=_who(user))
    rows = (await db.execute(select(ThreatIndicators).where(ThreatIndicators.source == "manual", ThreatIndicators.type == t,
                                                            ThreatIndicators.value == v))).scalars().all()
    for r in rows:
        r.note, r.created_by = req.note, _who(user)
    blocked = None
    if req.block_now and verdict in ("malicious", "suspicious"):
        pol = await autoblock.get_policy(db)
        info = {"verdict": verdict, "score": score, "source": "manual", "categories": item["categories"], "malware_family": req.malware_family}
        r = await autoblock.enforce(db, t, v, info, who=_who(user), dry_run=False, waf=pol.scope_waf, endpoints=pol.scope_endpoints,
                                    direction=pol.endpoint_direction or "both", email=pol.scope_email, source="manual",
                                    expires_hours=req.expires_hours)
        blocked = r["blocked"]
        await autoblock.record_hit(db, indicator_type=t, indicator_value=v, source="manual", verdict=verdict, score=score, event_type="console",
                                   agent_name=None, entity=v, action="blocked" if blocked else "seen",
                                   action_detail=f"blocked from the console on {', '.join(blocked)}" if blocked else r.get("skipped"))
        scopes = r["scopes"]
    else:
        scopes = []
    await audit(db, request, action="threat.indicator.add", actor=user, target_type=t, target_id=v[:250],
                detail={"verdict": verdict, "score": score, "note": req.note, "block_now": req.block_now, "blocked": blocked}, commit=False)
    await db.commit()
    n = await _push(db, scopes)
    out = await store.verdict_for(db, t, v, with_related=True)
    out["blocked_now"] = blocked
    return standard_success_response(data=out, message=f"{v} recorded as {verdict}" + (f" and blocked on {', '.join(blocked)}" if blocked else "")
                                     + (f" — sent to {n} agent(s)" if n else ""))


@threat_router.delete("/indicators/{iid}")
async def delete_indicator(iid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Deletes one indicator row (manual rows by an analyst; feed rows by an admin — they come
    back on the next download unless the source is disabled). 404 if unknown."""
    _analyst(user)
    r = await db.get(ThreatIndicators, iid)
    if not r:
        raise HTTPException(404, "indicator not found")
    if r.source != "manual":
        _admin(user)
    await audit(db, request, action="threat.indicator.delete", actor=user, target_type=r.type, target_id=r.value[:250],
                detail={"source": r.source}, commit=False)
    await db.delete(r)
    await db.commit()
    store.index_invalidate()
    return standard_success_response(data={"id": iid}, message="indicator deleted")


@threat_router.get("/hits")
async def hits(hours: int = Query(24, ge=1, le=24 * 30), q: Optional[str] = Query(None, max_length=200),
               action: Optional[str] = Query(None), kind: Optional[str] = Query(None, description="indicator | rule"),
               rule_id: Optional[int] = Query(None), agent: Optional[str] = Query(None),
               page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500),
               db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Indicator and rule matches of the last `hours`: when, what matched (indicator / rule), the
    event (agent, site, type), the verdict and what was done (seen / alert / blocked / dry_run /
    kill / tag / error). Filter by text, action, kind, rule or agent. Paginated, newest first."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    cond = [ThreatHits.timestamp >= since]
    if q:
        like = f"%{q}%"
        cond.append(or_(ThreatHits.indicator_value.ilike(like), ThreatHits.entity.ilike(like), ThreatHits.rule_name.ilike(like),
                        ThreatHits.agent_name.ilike(like), ThreatHits.action_detail.ilike(like)))
    if action:
        cond.append(ThreatHits.action == action)
    if kind:
        cond.append(ThreatHits.kind == kind)
    if rule_id is not None:
        cond.append(ThreatHits.rule_id == rule_id)
    if agent:
        cond.append(ThreatHits.agent_name == agent)
    total = (await db.execute(select(func.count()).select_from(ThreatHits).where(*cond))).scalar() or 0
    rows = (await db.execute(select(ThreatHits).where(*cond).order_by(ThreatHits.timestamp.desc())
                             .offset((page - 1) * page_size).limit(page_size))).scalars().all()
    by_action = dict((await db.execute(select(ThreatHits.action, func.count()).where(*cond).group_by(ThreatHits.action))).all())
    return standard_success_response(data={"items": [store.hit_json(h) for h in rows], "total": int(total), "page": page,
                                           "page_size": page_size, "by_action": {k: int(v) for k, v in by_action.items()}},
                                     message=f"{total} hit(s)")


# ── allow list ───────────────────────────────────────────────────────────
class AllowIn(BaseModel):
    type: Optional[str] = None
    value: str = Field(..., min_length=1, max_length=2048)
    note: Optional[str] = Field(None, max_length=2000)


def _allow_json(a: ThreatAllowList) -> dict:
    return {"id": a.id, "type": a.type, "value": a.value, "note": a.note, "created_by": a.created_by, "created_at": _iso(a.created_at)}


@threat_router.get("/allowlist")
async def allowlist(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The allow list: indicators never flagged or blocked whatever the feeds say (an IP, a
    CIDR covering IPs, a domain and its subdomains, a URL, a hash)."""
    rows = (await db.execute(select(ThreatAllowList).order_by(ThreatAllowList.created_at.desc()))).scalars().all()
    return standard_success_response(data=[_allow_json(a) for a in rows], message="allow list")


@threat_router.post("/allowlist", status_code=201)
async def allow_add(req: AllowIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Adds an allow-list entry and lifts every automatic block of that indicator (kept ones
    too — the admin says it is fine). Analyst or admin; 400 for a malformed value; 409 if present."""
    _analyst(user)
    try:
        t, v = store.normalize(req.type, req.value)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if (await db.execute(select(ThreatAllowList).where(ThreatAllowList.type == t, ThreatAllowList.value == v))).scalars().first():
        raise HTTPException(409, "already on the allow list")
    a = ThreatAllowList(type=t, value=v, note=req.note, created_by=_who(user))
    db.add(a)
    rel = await autoblock.release(db, t, v, f"allow-listed by {_who(user)}", who=_who(user), force=True)
    await audit(db, request, action="threat.allow.add", actor=user, target_type=t, target_id=v[:250],
                detail={"note": req.note, "released": rel["released"]}, commit=False)
    await db.commit()
    await db.refresh(a)
    n = await _push(db, rel["scopes"])
    store.index_invalidate()
    return standard_success_response(data={**_allow_json(a), "released": rel["released"]},
                                     message=f"{v} allow-listed" + (f" — {len(rel['released'])} automatic block(s) lifted" if rel["released"] else "")
                                     + (f", sent to {n} agent(s)" if n else ""))


@threat_router.delete("/allowlist/{aid}")
async def allow_delete(aid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Removes an allow-list entry (the feeds' verdict applies again). Analyst or admin; 404 if unknown."""
    _analyst(user)
    a = await db.get(ThreatAllowList, aid)
    if not a:
        raise HTTPException(404, "allow-list entry not found")
    await audit(db, request, action="threat.allow.delete", actor=user, target_type=a.type, target_id=a.value[:250], commit=False)
    await db.delete(a)
    await db.commit()
    store.index_invalidate()
    return standard_success_response(data={"id": aid}, message="allow-list entry removed")


# ── automatic blocking ───────────────────────────────────────────────────
class PolicyIn(BaseModel):
    enabled: Optional[bool] = None
    dry_run: Optional[bool] = None
    block_malicious: Optional[bool] = None
    block_suspicious: Optional[bool] = None
    min_score: Optional[int] = Field(None, ge=0, le=100)
    types: Optional[list[str]] = None
    scope_waf: Optional[bool] = None
    scope_endpoints: Optional[bool] = None
    endpoint_direction: Optional[str] = None
    scope_email: Optional[bool] = None
    sources: Optional[list[str]] = None
    exceptions: Optional[list[str]] = None
    unblock_on_clean: Optional[bool] = None
    raise_alerts: Optional[bool] = None


@threat_router.get("/policy")
async def read_policy(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The automatic-blocking policy: enabled, dry_run (alert only), which verdicts / score /
    indicator types / sources are blocked, where (WAF, endpoints + direction, email), the exception
    list, unblock_on_clean, raise_alerts, and who last changed it."""
    p = await autoblock.get_policy(db)
    await db.commit()
    return standard_success_response(data=autoblock.policy_json(p), message="automatic blocking policy")


@threat_router.put("/policy")
async def write_policy(req: PolicyIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Updates the fields present in the body (validated: types ⊂ ip cidr domain url sha256,
    direction inbound/outbound/both, exceptions are IPs / CIDRs / domains / hashes) and audits
    the change. Admin only; 400 on invalid input."""
    _admin(user)
    p = await autoblock.get_policy(db)
    if req.types is not None:
        bad = [t for t in req.types if t not in ("ip", "cidr", "domain", "url", "sha256")]
        if bad:
            raise HTTPException(400, f"types: {', '.join(bad)} not allowed (ip, cidr, domain, url, sha256)")
    if req.endpoint_direction is not None:
        from response import endpoint_block as eb
        try:
            req.endpoint_direction = eb.norm_direction(req.endpoint_direction)
        except ValueError as e:
            raise HTTPException(400, str(e))
    if req.exceptions is not None:
        clean = []
        for x in req.exceptions:
            t, c = F.classify(str(x))
            if not t:
                raise HTTPException(400, f"exceptions: '{x}' is not an IP, CIDR, domain, URL or hash")
            clean.append(c)
        req.exceptions = sorted(set(clean))
    if req.sources is not None:
        known = set(F.CATALOG) | {"gti", "gsb", "manual"}
        bad = [s for s in req.sources if s not in known]
        if bad:
            raise HTTPException(400, f"sources: unknown {', '.join(bad)}")
    changed = {}
    for f in PolicyIn.model_fields:
        v = getattr(req, f)
        if v is not None:
            setattr(p, f, v); changed[f] = v
    p.updated_by = _who(user)
    await audit(db, request, action="threat.policy.update", actor=user, target_type="threat_policy", target_id="1", detail=changed, commit=False)
    await db.commit()
    await db.refresh(p)
    return standard_success_response(data=autoblock.policy_json(p), message="automatic blocking policy saved"
                                     + (" — dry run: alerts only" if p.dry_run and p.enabled else "" if p.enabled else " (off)"))


@threat_router.get("/blocks")
async def blocks(include_released: bool = Query(False), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Everything automatic blocking (and custom rules) put on a block list: indicator, source,
    reason, where (blocklist / software / email), kept-by-admin flag, released when / why."""
    stmt = select(ThreatBlocks).order_by(ThreatBlocks.created_at.desc()).limit(1000)
    if not include_released:
        stmt = stmt.where(ThreatBlocks.active.is_(True))
    rows = (await db.execute(stmt)).scalars().all()
    return standard_success_response(data=[store.block_json(b) for b in rows], message=f"{len(rows)} block(s)")


@threat_router.post("/blocks/{bid}/keep")
async def block_keep(bid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Marks an automatic block `kept_by_admin`: it stays when the indicator ages out or turns
    clean (toggle: a kept block becomes automatic again). Admin only; 404 if unknown."""
    _admin(user)
    b = await db.get(ThreatBlocks, bid)
    if not b:
        raise HTTPException(404, "block not found")
    b.kept_by_admin = not b.kept_by_admin
    b.kept_by = _who(user) if b.kept_by_admin else None
    await audit(db, request, action="threat.block.keep", actor=user, target_type=b.indicator_type, target_id=b.indicator_value[:250],
                detail={"kept": b.kept_by_admin}, commit=False)
    await db.commit()
    await db.refresh(b)
    return standard_success_response(data=store.block_json(b), message="kept — it will not be unblocked automatically" if b.kept_by_admin
                                     else "automatic again — it is lifted when the indicator expires")


@threat_router.post("/blocks/{bid}/release")
async def block_release(bid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Lifts one automatic block now (the indicator stays in the database; it is not blocked
    again until it is seen again with a blockable verdict). Analyst or admin; 404 / 409."""
    _analyst(user)
    b = await db.get(ThreatBlocks, bid)
    if not b:
        raise HTTPException(404, "block not found")
    if not b.active:
        raise HTTPException(409, "already released")
    rel = await autoblock.release(db, b.indicator_type, b.indicator_value, f"released from the console by {_who(user)}", who=_who(user), force=True)
    await audit(db, request, action="threat.block.release", actor=user, target_type=b.indicator_type, target_id=b.indicator_value[:250],
                detail={"released": rel["released"]}, commit=False)
    await db.commit()
    n = await _push(db, rel["scopes"])
    return standard_success_response(data={"id": bid, "released": rel["released"], "endpoint_agents": n},
                                     message=f"{b.indicator_value} released from {', '.join(rel['released']) or 'nothing'}"
                                     + (f" — sent to {n} agent(s)" if n else ""))


class ActIn(BaseModel):
    type: Optional[str] = None
    value: str = Field(..., min_length=1, max_length=2048)
    note: Optional[str] = Field(None, max_length=2000)


@threat_router.post("/block")
async def block_indicator(req: ActIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Blocks one indicator now from the search drawer with the auto-block policy's scopes
    (WAF / endpoints / email) and marks it kept-by-admin; records a manual malicious indicator
    when none is known. Analyst or admin."""
    _analyst(user)
    try:
        t, v = store.normalize(req.type, req.value)
    except ValueError as e:
        raise HTTPException(400, str(e))
    cur = await store.verdict_for(db, t, v)
    if cur["allow_listed"]:
        raise HTTPException(409, "this indicator is on the allow list — remove it from the allow list first")
    info = cur if cur["verdict"] in ("malicious", "suspicious") else {"verdict": "malicious", "score": 100, "source": "manual",
                                                                      "categories": ["blocked from the console"], "malware_family": None}
    if cur["verdict"] not in ("malicious", "suspicious"):
        await store.upsert_many(db, "manual", [{"type": t, "value": v, "verdict": "malicious", "score": 100, "categories": info["categories"],
                                                "note": req.note or "blocked from the console", "raw": {}}], None, created_by=_who(user))
    pol = await autoblock.get_policy(db)
    r = await autoblock.enforce(db, t, v, info, who=_who(user), dry_run=False, waf=pol.scope_waf, endpoints=pol.scope_endpoints,
                                direction=pol.endpoint_direction or "both", email=pol.scope_email, source=info.get("source") or "manual",
                                reason=(autoblock.reason_text(info) + (f" — {req.note}" if req.note else "")))
    for b in (await db.execute(select(ThreatBlocks).where(ThreatBlocks.indicator_type == t, ThreatBlocks.indicator_value == v,
                                                          ThreatBlocks.active.is_(True)))).scalars().all():
        b.kept_by_admin, b.kept_by = True, _who(user)
    await autoblock.record_hit(db, indicator_type=t, indicator_value=v, source=info.get("source"), verdict=info["verdict"], score=info["score"],
                               event_type="console", entity=v, action="blocked" if r["blocked"] else "seen",
                               action_detail=f"blocked from the console on {', '.join(r['blocked'])}" if r["blocked"] else r.get("skipped"))
    await audit(db, request, action="threat.block", actor=user, target_type=t, target_id=v[:250], detail={"blocked": r["blocked"], "note": req.note}, commit=False)
    await db.commit()
    n = await _push(db, r["scopes"])
    if not r["blocked"]:
        raise HTTPException(400, r.get("skipped") or "nothing to block — enable a scope in the automatic-blocking policy")
    return standard_success_response(data={"type": t, "value": v, "blocked": r["blocked"], "endpoint_agents": n},
                                     message=f"{v} blocked on {', '.join(r['blocked'])}" + (f" — sent to {n} agent(s)" if n else ""))


# ── custom rules ─────────────────────────────────────────────────────────
@threat_router.get("/rules/schema")
async def rules_schema(user: dict = Depends(verify_token)):
    """What the policy editor needs: event types, the fields of each, the operators, the
    actions available per event type and the default field of each action."""
    return standard_success_response(data={"event_types": list(P.EVENT_TYPES), "fields": P.FIELDS, "ops": list(P.OPS),
                                           "actions": list(P.ACTION_TYPES), "actions_for": P.ACTIONS_FOR, "ip_field": P.IP_FIELD,
                                           "hash_field": P.HASH_FIELD}, message="rule schema")


@threat_router.get("/rules")
async def list_rules(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Every custom rule by priority, with hit counts (total and last 24 h) and the last error."""
    rows = (await db.execute(select(ThreatRules).order_by(ThreatRules.priority, ThreatRules.id))).scalars().all()
    c24 = await P.hit_counts(db, 24)
    return standard_success_response(data=[{**P.rule_json(r), "hits_24h": c24.get(r.id, 0)} for r in rows], message=f"{len(rows)} rule(s)")


@threat_router.post("/rules", status_code=201)
async def create_rule(body: dict, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Saves a custom rule (see threat/policy.py for the shape). Validated server-side with one
    message per problem (400). Analyst or admin."""
    _analyst(user)
    try:
        clean = P.validate(body)
    except P.RuleError as e:
        raise HTTPException(400, str(e))
    r = ThreatRules(**clean, created_by=_who(user), updated_by=_who(user))
    db.add(r)
    await db.flush()
    await audit(db, request, action="threat.rule.create", actor=user, target_type="threat_rule", target_id=str(r.id),
                detail={"name": r.name, "event_type": r.event_type, "dry_run": r.dry_run, "actions": [a["type"] for a in r.actions]}, commit=False)
    await db.commit()
    await db.refresh(r)
    P.invalidate()
    return standard_success_response(data=P.rule_json(r), message=f"rule '{r.name}' saved" + (" (dry run)" if r.dry_run else ""))


@threat_router.put("/rules/{rid}")
async def update_rule(rid: int, body: dict, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Replaces a rule's definition (validated like create; a partial body with only `enabled` /
    `dry_run` toggles those). Analyst or admin; 404 if unknown."""
    _analyst(user)
    r = await db.get(ThreatRules, rid)
    if not r:
        raise HTTPException(404, "rule not found")
    if set(body) <= {"enabled", "dry_run", "priority"}:
        for k, v in body.items():
            setattr(r, k, int(v) if k == "priority" else bool(v))
        changed = body
    else:
        try:
            clean = P.validate({**P.rule_json(r), **body})
        except P.RuleError as e:
            raise HTTPException(400, str(e))
        for k, v in clean.items():
            setattr(r, k, v)
        changed = {"name": r.name, "event_type": r.event_type, "dry_run": r.dry_run, "enabled": r.enabled}
    r.updated_by = _who(user)
    await audit(db, request, action="threat.rule.update", actor=user, target_type="threat_rule", target_id=str(r.id), detail=changed, commit=False)
    await db.commit()
    await db.refresh(r)
    P.invalidate()
    return standard_success_response(data=P.rule_json(r), message=f"rule '{r.name}' updated")


@threat_router.delete("/rules/{rid}")
async def delete_rule(rid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Deletes a rule (its hits stay in the history). Analyst or admin; 404 if unknown."""
    _analyst(user)
    r = await db.get(ThreatRules, rid)
    if not r:
        raise HTTPException(404, "rule not found")
    await audit(db, request, action="threat.rule.delete", actor=user, target_type="threat_rule", target_id=str(r.id), detail={"name": r.name}, commit=False)
    await db.delete(r)
    await db.commit()
    P.invalidate()
    return standard_success_response(data={"id": rid}, message="rule deleted")


class TestIn(BaseModel):
    rule: dict
    hours: int = Field(24, ge=1, le=24 * 7)


@threat_router.post("/rules/test")
async def test_rule(req: TestIn, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """"Test against the last 24 h": validates the rule (400 with every problem), evaluates it over
    the stored events of its type (up to 50 000 rows) and returns how many matched, which groups
    would have fired for a windowed rule, a sample of the events and what each action WOULD have
    done. Nothing is blocked, killed or alerted."""
    try:
        res = await P.test_run(db, req.rule, hours=req.hours)
    except P.RuleError as e:
        raise HTTPException(400, str(e))
    return standard_success_response(data=res, message=f"{res['matched']} event(s) matched in the last {req.hours} h"
                                     + (f" — {res['would_fire']} group(s) would fire" if req.rule.get("window") else ""))


@threat_router.get("/rules/{rid}/hits")
async def rule_hits(rid: int, hours: int = Query(24 * 7, ge=1, le=24 * 30), db: AsyncSession = Depends(get_async_db),
                    user: dict = Depends(verify_token)):
    """The latest hits of one rule (what matched, what was done)."""
    if not await db.get(ThreatRules, rid):
        raise HTTPException(404, "rule not found")
    return standard_success_response(data=await P.rule_hits(db, rid, hours), message="rule hits")


@threat_router.get("/status")
async def engine_status(user: dict = Depends(verify_token)):
    """Engine state: started / last tick, last feed runs, lookup queue, enrichment counters,
    poll watermarks of the WAF / firewall / email tables."""
    return standard_success_response(data=E.status(), message="threat engine")
