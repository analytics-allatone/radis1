"""WAF operations (v8.8): gateway HA groups, the WAF → Logs view and the traffic dashboard.

Console (JWT):
    GET    /waf/gateway-groups                groups with node health and group status
    POST   /waf/gateway-groups                create (admin)
    PATCH  /waf/gateway-groups/{id}           edit (admin)
    DELETE /waf/gateway-groups/{id}           delete; its nodes become ungrouped (admin)
    GET    /waf/gateway-logs                  gateway-side errors / sync results (filter + search)
    GET    /waf/audit                         who changed what in the WAF (audit_logs, action waf.*)
    GET    /waf/traffic                       all-traffic dashboard from waf_traffic_rollups
    GET    /waf/config-warnings               per-site / per-gateway configuration problems (banners)
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import Integer, String, and_, cast, func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from apm.analytics import HIST_BOUNDS, hist_percentile
from auth.jwt_auth import verify_token
from db.db import get_async_db
from models.audit_log_model import AuditLogs
from models.waf_gateway_model import WafGatewayGroups, WafGatewayLogs, WafTrafficRollups as T
from models.waf_model import WafGateways, WafSites
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

waf_ops_router = APIRouter(prefix="/waf")

NB = len(HIST_BOUNDS) + 1
LEVEL_RANK = {"emerg": 0, "alert": 1, "crit": 2, "error": 3, "warn": 4, "notice": 5, "info": 6}


def _now():
    return datetime.now(timezone.utc)


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can change WAF gateway groups")


def _iso(d):
    return d.isoformat() if d else None


def _parse_dt(v: Optional[str], name: str) -> Optional[datetime]:
    if not v:
        return None
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(400, f"{name} must be an ISO 8601 date-time")
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


# ── HA groups ────────────────────────────────────────────────────────────────
def group_status(nodes: list[dict]) -> dict:
    """Health of a group from its nodes (as returned by GET /waf/gateways):
    healthy  every node online and running the configuration it was last served
    degraded at least one node online (possibly on its previous configuration) but not all healthy
    down     no node online;  empty  no node in the group."""
    if not nodes:
        return {"state": "empty", "nodes": 0, "healthy": 0, "online": 0, "versions": [], "consistent": True,
                "master": None, "detail": "no gateway in this group yet"}
    healthy = [n for n in nodes if n["status"] == "online" and n["sync_state"] == "in_sync"]
    online = [n for n in nodes if n["status"] in ("online", "error")]     # "error" nodes still serve their last good config
    versions = sorted({n["applied_version"] for n in online if n.get("applied_version")})
    masters = [n["name"] for n in nodes if (n.get("node") or {}).get("ha_state") == "MASTER" and n["status"] != "offline"]
    state = "healthy" if len(healthy) == len(nodes) else ("degraded" if online else "down")
    problems = []
    for n in nodes:
        if n["status"] == "offline":
            problems.append(f"{n['name']} offline (last seen {n['last_seen'] or 'never'})")
        elif n["status"] == "pending":
            problems.append(f"{n['name']} never connected")
        elif n["sync_state"] == "failing":
            problems.append(f"{n['name']} cannot apply its configuration")
        elif n["sync_state"] == "behind":
            problems.append(f"{n['name']} has not applied the latest configuration yet")
    if len(masters) > 1:
        problems.append("more than one node holds the virtual IP (MASTER): " + ", ".join(masters) +
                        " — check that VRRP packets pass between them (split brain)")
        state = "degraded" if state == "healthy" else state
    return {"state": state, "nodes": len(nodes), "healthy": len(healthy), "online": len(online),
            "versions": versions, "consistent": len(versions) <= 1, "master": masters[0] if len(masters) == 1 else None,
            "detail": "; ".join(problems) or "every node is online and runs the same configuration"}


def _group_out(gr: WafGatewayGroups, nodes: list[dict], sites: dict) -> dict:
    ids = gr.site_ids
    return {"id": gr.id, "name": gr.name, "description": gr.description, "mode": gr.mode,
            "virtual_ip": gr.virtual_ip, "site_ids": ids,
            "sites": [sites[i] for i in ids if i in sites] if ids is not None else None,
            "nodes": [{"id": n["id"], "name": n["name"], "status": n["status"], "sync_state": n["sync_state"],
                       "applied_version": n["applied_version"], "ha_state": (n.get("node") or {}).get("ha_state")}
                      for n in nodes],
            "status": group_status(nodes), "created_by": gr.created_by, "updated_by": gr.updated_by,
            "created_at": _iso(gr.created_at), "updated_at": _iso(gr.updated_at)}


async def _nodes_by_group(db: AsyncSession) -> dict:
    from api.v1.waf_gateway_api import _gw_out, package_version
    latest = package_version()
    out: dict = {}
    for g in (await db.execute(select(WafGateways).order_by(WafGateways.id))).scalars().all():
        out.setdefault(g.group_id, []).append(_gw_out(g, latest))
    return out


@waf_ops_router.get("/gateway-groups")
async def list_groups(db: AsyncSession = Depends(get_async_db)):
    """Lists the gateway HA groups with their mode (active_passive / active_active),
    virtual IP, sites (null = every proxied site), nodes and the group status
    (healthy / degraded / down / empty, whether all nodes run the same configuration
    version, which node holds the virtual IP); ungrouped nodes are listed separately."""
    sites = {s.id: {"id": s.id, "hostname": s.hostname} for s in (await db.execute(select(WafSites))).scalars().all()}
    nodes = await _nodes_by_group(db)
    rows = (await db.execute(select(WafGatewayGroups).order_by(WafGatewayGroups.name))).scalars().all()
    known = {r.id for r in rows}
    ungrouped = [n for gid, ns in nodes.items() if gid not in known for n in ns]
    return standard_success_response(
        data={"groups": [_group_out(r, nodes.get(r.id, []), sites) for r in rows],
              "ungrouped": [{"id": n["id"], "name": n["name"], "status": n["status"]} for n in ungrouped]},
        message="gateway groups")


_IP = re.compile(r"^[0-9a-fA-F:.]{2,45}(/\d{1,3})?$")


class GroupIn(BaseModel):
    name: Optional[str] = Field(None, min_length=2, max_length=120, pattern=r"^[A-Za-z0-9 _.-]+$")
    description: Optional[str] = Field(None, max_length=1000)
    mode: Optional[str] = Field(None, pattern="^(active_passive|active_active)$")
    virtual_ip: Optional[str] = Field(None, max_length=64)
    site_ids: Optional[list[int]] = None
    all_sites: Optional[bool] = Field(None, description="true = every proxied site (site_ids ignored)")


async def _apply_group(db: AsyncSession, gr: WafGatewayGroups, body: GroupIn):
    if body.name is not None:
        dup = (await db.execute(select(WafGatewayGroups).where(WafGatewayGroups.name == body.name.strip(),
                                                               WafGatewayGroups.id != (gr.id or 0)))).scalars().first()
        if dup:
            raise HTTPException(409, "a gateway group with this name already exists")
        gr.name = body.name.strip()
    if body.description is not None:
        gr.description = body.description.strip() or None
    if body.mode is not None:
        gr.mode = body.mode
    if body.virtual_ip is not None:
        v = body.virtual_ip.strip()
        if v and not _IP.match(v):
            raise HTTPException(400, "virtual_ip must be an IP address (optionally with /prefix)")
        if v:
            import ipaddress
            try:
                ipaddress.ip_interface(v)
            except ValueError:
                raise HTTPException(400, "virtual_ip must be an IP address (optionally with /prefix)")
        gr.virtual_ip = v or None
    if body.all_sites:
        gr.site_ids = None
    elif body.site_ids is not None:
        have = {s for (s,) in (await db.execute(select(WafSites.id))).all()}
        bad = [i for i in body.site_ids if i not in have]
        if bad:
            raise HTTPException(400, f"unknown site id(s): {', '.join(map(str, bad))}")
        gr.site_ids = sorted(set(body.site_ids))


@waf_ops_router.post("/gateway-groups", status_code=201)
async def create_group(body: GroupIn, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """Creates a gateway HA group (admin). Every node in the group receives the same
    configuration bundle (the group's sites; all proxied sites when all_sites or no
    site_ids). Writes an audit entry. Raises 400 for an invalid virtual IP or unknown
    site, 409 for a duplicate name and 422 when name is missing."""
    _admin(user)
    if not body.name:
        raise HTTPException(422, "name is required")
    gr = WafGatewayGroups(mode="active_passive", created_by=user.get("email"), updated_by=user.get("email"))
    await _apply_group(db, gr, body)
    db.add(gr)
    await db.flush()
    await audit(db, request, action="waf.gateway_group.create", actor=user, target_type="waf_gateway_group",
                target_id=gr.name, detail={"mode": gr.mode, "virtual_ip": gr.virtual_ip, "site_ids": gr.site_ids},
                commit=False)
    await db.commit()
    sites = {s.id: {"id": s.id, "hostname": s.hostname} for s in (await db.execute(select(WafSites))).scalars().all()}
    return standard_success_response(data=_group_out(gr, [], sites), message="gateway group created")


@waf_ops_router.patch("/gateway-groups/{gid}")
async def update_group(gid: int, body: GroupIn, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """Edits a gateway group (admin): name, description, mode, virtual IP, sites. Its
    nodes fetch the new bundle on their next sync. Writes an audit entry. Raises 404
    for an unknown group, 400 for an invalid virtual IP or unknown site and 409 for a
    duplicate name."""
    _admin(user)
    gr = await db.get(WafGatewayGroups, gid)
    if not gr:
        raise HTTPException(404, "gateway group not found")
    await _apply_group(db, gr, body)
    gr.updated_by = user.get("email")
    await audit(db, request, action="waf.gateway_group.update", actor=user, target_type="waf_gateway_group",
                target_id=gr.name, detail=body.model_dump(exclude_none=True), commit=False)
    await db.commit()
    sites = {s.id: {"id": s.id, "hostname": s.hostname} for s in (await db.execute(select(WafSites))).scalars().all()}
    return standard_success_response(data=_group_out(gr, (await _nodes_by_group(db)).get(gr.id, []), sites),
                                     message="gateway group updated")


@waf_ops_router.delete("/gateway-groups/{gid}")
async def delete_group(gid: int, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """Deletes a gateway group (admin); its nodes stay registered, leave the group and
    serve every proxied site again from their next sync. Writes an audit entry.
    Raises 404 for an unknown group; 409 (v9.0) while the group has an OCI Network Load
    Balancer or node jobs in flight — delete / finish those first so nothing is left
    unmanaged in Oracle Cloud."""
    _admin(user)
    gr = await db.get(WafGatewayGroups, gid)
    if not gr:
        raise HTTPException(404, "gateway group not found")
    from cloud.provision import cloud_blockers
    blocked = await cloud_blockers(db, gid)
    if blocked:
        raise HTTPException(409, f"group {gr.name} still has {blocked} — remove it under WAF → Admin first")
    moved = 0
    for g in (await db.execute(select(WafGateways).where(WafGateways.group_id == gid))).scalars().all():
        g.group_id = None
        moved += 1
    name = gr.name
    await db.delete(gr)
    await audit(db, request, action="waf.gateway_group.delete", actor=user, target_type="waf_gateway_group",
                target_id=name, detail={"nodes_ungrouped": moved}, commit=False)
    await db.commit()
    return standard_success_response(data={"id": gid, "nodes_ungrouped": moved}, message="gateway group deleted")


# ── WAF → Logs ───────────────────────────────────────────────────────────────
def _window(since: Optional[str], until: Optional[str], hours: Optional[float], default_hours: float):
    end = _parse_dt(until, "until") or _now()
    start = _parse_dt(since, "since") or (end - timedelta(hours=hours or default_hours))
    if start >= end:
        raise HTTPException(400, "since must be before until")
    return start, end


@waf_ops_router.get("/gateway-logs")
async def gateway_logs(gateway_id: Optional[int] = Query(None), kind: Optional[str] = Query(None, max_length=16),
                       level: Optional[str] = Query(None, description="minimum severity: error | warn | info"),
                       q: Optional[str] = Query(None, max_length=200, description="text search in message and detail"),
                       hours: Optional[float] = Query(None, gt=0, le=24 * 90),
                       since: Optional[str] = None, until: Optional[str] = None,
                       page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200),
                       db: AsyncSession = Depends(get_async_db)):
    """Gateway-side log entries shipped by the gateway agents, newest first: nginx
    error-log lines, upstream and certificate errors, config sync results (with the
    nginx -t output of a rejected configuration), reload failures, GeoIP and update
    notices; since v9.0 also kind "container" (the gateway container's own output,
    repeats folded: count with detail.first_ts / last_ts) and kind "connectivity" (one
    record per outage between a gateway and RADIS, with diagnosis and fix).
    Filter by gateway, kind, minimum level (error includes crit/alert/emerg)
    and time (hours, or since/until ISO 8601; default last 24 h), search text. Also
    returns counts per level and kind for the filtered window. Raises 400 for an
    invalid date."""
    start, end = _window(since, until, hours, 24)
    L = WafGatewayLogs
    conds = [L.ts >= start, L.ts <= end]
    if gateway_id:
        conds.append(L.gateway_id == gateway_id)
    if kind:
        conds.append(L.kind == kind)
    if level:
        if level not in LEVEL_RANK:
            raise HTTPException(400, "level must be one of " + ", ".join(LEVEL_RANK))
        conds.append(L.level.in_([k for k, v in LEVEL_RANK.items() if v <= LEVEL_RANK[level]]))
    if q:
        like = f"%{q.strip()}%"
        conds.append(or_(L.message.ilike(like), cast(L.detail, String).ilike(like), L.gateway_name.ilike(like)))
    where = and_(*conds)
    total = (await db.execute(select(func.count()).select_from(L).where(where))).scalar() or 0
    rows = (await db.execute(select(L).where(where).order_by(L.ts.desc(), L.id.desc())
                             .offset((page - 1) * page_size).limit(page_size))).scalars().all()
    by_level = dict((await db.execute(select(L.level, func.coalesce(func.sum(L.count), 0)).where(where)
                                      .group_by(L.level))).all())
    by_kind = dict((await db.execute(select(L.kind, func.coalesce(func.sum(L.count), 0)).where(where)
                                     .group_by(L.kind))).all())
    gws = [{"id": g.id, "name": g.name} for g in
           (await db.execute(select(WafGateways).order_by(WafGateways.name))).scalars().all()]
    return standard_success_response(data={
        "total": total, "page": page, "page_size": page_size, "since": start.isoformat(), "until": end.isoformat(),
        "by_level": {k: int(v) for k, v in by_level.items()}, "by_kind": {k: int(v) for k, v in by_kind.items()},
        "gateways": gws,
        "items": [{"id": r.id, "ts": _iso(r.ts), "gateway_id": r.gateway_id, "gateway": r.gateway_name, "kind": r.kind,
                   "level": r.level, "message": r.message, "detail": r.detail, "count": r.count} for r in rows]},
        message="gateway logs")


@waf_ops_router.get("/audit")
async def waf_audit(q: Optional[str] = Query(None, max_length=200, description="search actor, action, target"),
                    actor: Optional[str] = Query(None, max_length=255), outcome: Optional[str] = Query(None, pattern="^(success|failure)$"),
                    hours: Optional[float] = Query(None, gt=0, le=24 * 400),
                    since: Optional[str] = None, until: Optional[str] = None,
                    page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200),
                    db: AsyncSession = Depends(get_async_db)):
    """Admin audit trail of WAF changes, newest first: who (email, role, source IP)
    changed what (action waf.*, target, request details, success/failure) — sites,
    policies, rules, proxy records, redirects, certificates, routing, gateways and
    groups, blocks. Filter by actor, outcome and time (hours, or since/until ISO 8601;
    default last 7 days); q searches actor, action and target. Raises 400 for an
    invalid date."""
    start, end = _window(since, until, hours, 24 * 7)
    A = AuditLogs
    conds = [A.action.like("waf.%"), A.created_at >= start, A.created_at <= end]
    if actor:
        conds.append(A.actor_email.ilike(f"%{actor.strip()}%"))
    if outcome:
        conds.append(A.outcome == outcome)
    if q:
        like = f"%{q.strip()}%"
        conds.append(or_(A.actor_email.ilike(like), A.action.ilike(like), A.target_id.ilike(like),
                         A.target_type.ilike(like)))
    where = and_(*conds)
    total = (await db.execute(select(func.count()).select_from(A).where(where))).scalar() or 0
    rows = (await db.execute(select(A).where(where).order_by(A.created_at.desc(), A.id.desc())
                             .offset((page - 1) * page_size).limit(page_size))).scalars().all()
    return standard_success_response(data={
        "total": total, "page": page, "page_size": page_size, "since": start.isoformat(), "until": end.isoformat(),
        "items": [{"id": r.id, "ts": _iso(r.created_at), "actor": r.actor_email, "role": r.actor_role,
                   "action": r.action, "target_type": r.target_type, "target": r.target_id, "outcome": r.outcome,
                   "source_ip": r.source_ip, "detail": r.detail} for r in rows]},
        message="WAF audit trail")


# ── traffic dashboard ────────────────────────────────────────────────────────
def pick_step(seconds: float) -> int:
    """Bucket size for a time range: ≈ 60–300 points per chart."""
    if seconds <= 3 * 3600:
        return 60
    if seconds <= 12 * 3600:
        return 300
    if seconds <= 2 * 86400:
        return 900
    if seconds <= 8 * 86400:
        return 3600
    return 4 * 3600


def _bucket(col, step: int):
    return func.to_timestamp(func.floor(func.extract("epoch", col) / step) * step)


def _hist_sum(col, prefix: str):
    return [func.coalesce(func.sum(cast(col[i].astext, Integer)), 0).label(f"{prefix}{i}") for i in range(NB)]


SUMS = ("requests", "blocked", "monitored", "rate_limited", "bots_good", "bots_automation",
        "s2xx", "s3xx", "s4xx", "s5xx", "bytes_in", "bytes_out", "rt_n", "up_n")


def _aggs():
    return ([func.coalesce(func.sum(getattr(T, k)), 0).label(k) for k in SUMS] +
            [func.coalesce(func.sum(T.rt_sum), 0.0).label("rt_sum"), func.coalesce(func.sum(T.up_sum), 0.0).label("up_sum"),
             func.max(T.rt_max).label("rt_max"), func.max(T.up_max).label("up_max")] +
            _hist_sum(T.hist, "h") + _hist_sum(T.up_hist, "u"))


def _kpis(r) -> dict:
    h = [float(getattr(r, f"h{i}") or 0) for i in range(NB)]
    u = [float(getattr(r, f"u{i}") or 0) for i in range(NB)]
    req = int(r.requests or 0)
    bots = int(r.bots_good or 0) + int(r.bots_automation or 0)
    out = {k: int(getattr(r, k) or 0) for k in SUMS}
    out.update(humans=max(0, req - bots), bots=bots, errors=int(r.s4xx or 0) + int(r.s5xx or 0),
               rt_avg=round(float(r.rt_sum or 0) / r.rt_n, 1) if r.rt_n else None,
               rt_p50=hist_percentile(h, 0.50, r.rt_max), rt_p95=hist_percentile(h, 0.95, r.rt_max),
               rt_p99=hist_percentile(h, 0.99, r.rt_max), rt_max=round(float(r.rt_max), 1) if r.rt_max is not None else None,
               up_avg=round(float(r.up_sum or 0) / r.up_n, 1) if r.up_n else None,
               up_p95=hist_percentile(u, 0.95, r.up_max))
    return out


async def _tops(db: AsyncSession, col: str, conds_sql: str, params: dict, limit: int = 10) -> list[dict]:
    sql = text(f"SELECT e.key AS k, SUM(e.value::bigint) AS n FROM waf_traffic_rollups t, "
               f"LATERAL jsonb_each_text(COALESCE(t.{col}, '{{}}'::jsonb)) e WHERE {conds_sql} "
               f"GROUP BY e.key ORDER BY n DESC LIMIT {int(limit)}")
    return [{"key": k, "count": int(n)} for k, n in (await db.execute(sql, params)).all()]


@waf_ops_router.get("/traffic")
async def traffic(site_id: Optional[int] = Query(None), gateway_id: Optional[int] = Query(None),
                  minutes: Optional[int] = Query(None, ge=5, le=360, description="live mode: the last N minutes"),
                  hours: Optional[float] = Query(None, gt=0, le=24 * 90),
                  since: Optional[str] = None, until: Optional[str] = None,
                  db: AsyncSession = Depends(get_async_db)):
    """All-traffic dashboard for the WAF from the per-minute rollups the gateways ship
    (every request, not only attacks): KPIs for the window (requests, blocked,
    monitored, rate-limited, good bots, automation, humans, 2xx–5xx, bytes in/out,
    latency avg/p50/p95/p99 and upstream time) with the previous window of equal
    length for trends, a time series (bucket chosen from the range: 1 min up to 3 h,
    5 min ≤ 12 h, 15 min ≤ 2 d, 1 h ≤ 8 d, else 4 h; empty buckets are zero), top paths / countries /
    status codes / sites, and live connection counts per gateway. Range: minutes (live),
    hours, or since/until ISO 8601 (default last 24 h). Optional site and gateway
    filter. Raises 400 for an invalid range."""
    if minutes:
        end = _now()
        start = end - timedelta(minutes=minutes)
    else:
        start, end = _window(since, until, hours, 24)
    if (end - start).total_seconds() > 92 * 86400:
        raise HTTPException(400, "the range may span at most 92 days")
    step = pick_step((end - start).total_seconds())
    conds = [T.timestamp >= start, T.timestamp < end]
    sql_conds, params = ["t.timestamp >= :s", "t.timestamp < :e"], {"s": start, "e": end}
    if site_id:
        conds.append(T.site_id == site_id)
        sql_conds.append("t.site_id = :site")
        params["site"] = site_id
    if gateway_id:
        conds.append(T.gateway_id == gateway_id)
        sql_conds.append("t.gateway_id = :gw")
        params["gw"] = gateway_id
    where = and_(*conds)
    tot = (await db.execute(select(*_aggs()).where(where))).one()
    span = end - start
    prev = (await db.execute(select(*_aggs()).where(and_(T.timestamp >= start - span, T.timestamp < start,
                                                         *conds[2:])))).one()
    b = _bucket(T.timestamp, step).label("b")
    series = []
    for r in (await db.execute(select(b, *_aggs()).where(where).group_by(b).order_by(b))).all():
        k = _kpis(r)
        series.append({"t": r.b.astimezone(timezone.utc).isoformat(), "requests": k["requests"], "blocked": k["blocked"],
                       "monitored": k["monitored"], "rate_limited": k["rate_limited"],
                       "bots_good": k["bots_good"], "bots_automation": k["bots_automation"], "humans": k["humans"],
                       "s2xx": k["s2xx"], "s3xx": k["s3xx"], "s4xx": k["s4xx"], "s5xx": k["s5xx"],
                       "bytes_in": k["bytes_in"], "bytes_out": k["bytes_out"],
                       "rt_p50": k["rt_p50"], "rt_p95": k["rt_p95"], "rt_p99": k["rt_p99"], "up_p95": k["up_p95"],
                       "rps": round(k["requests"] / step, 3)})
    # every bucket of the range, empty ones as zero (a gap must not be drawn as a slope)
    have = {x["t"]: x for x in series}
    full, t = [], int(start.timestamp()) // step * step
    zero = {k: 0 for k in ("requests", "blocked", "monitored", "rate_limited", "bots_good", "bots_automation", "humans",
                           "s2xx", "s3xx", "s4xx", "s5xx", "bytes_in", "bytes_out", "rps")}
    while t < end.timestamp():
        iso = datetime.fromtimestamp(t, timezone.utc).isoformat()
        full.append(have.get(iso) or {"t": iso, **zero, "rt_p50": None, "rt_p95": None, "rt_p99": None, "up_p95": None})
        t += step
    series = full
    cs = " AND ".join(sql_conds)
    tops = {"paths": await _tops(db, "top_paths", cs, params), "countries": await _tops(db, "top_countries", cs, params),
            "status": await _tops(db, "top_status", cs, params)}
    site_rows = (await db.execute(select(T.site_id, T.hostname, func.sum(T.requests).label("n"),
                                         func.sum(T.blocked).label("blk"), func.sum(T.bytes_out).label("out"))
                                  .where(where).group_by(T.site_id, T.hostname)
                                  .order_by(func.sum(T.requests).desc()).limit(20))).all()
    tops["sites"] = [{"site_id": r.site_id, "hostname": r.hostname, "requests": int(r.n or 0),
                      "blocked": int(r.blk or 0), "bytes_out": int(r.out or 0)} for r in site_rows]
    gws = (await db.execute(select(WafGateways).order_by(WafGateways.name))).scalars().all()
    from api.v1.waf_gateway_api import ONLINE_SECONDS, version_tuple
    live_gws = [{"id": g.id, "name": g.name, "online": bool(g.last_seen and (_now() - g.last_seen).total_seconds() < ONLINE_SECONDS),
                 "active_connections": (g.stats or {}).get("active_connections"),
                 "requests_total": (g.stats or {}).get("requests_total"),
                 "ships_traffic": version_tuple(g.agent_version) >= (8, 8)} for g in gws]
    any_rows = (await db.execute(select(func.count()).select_from(T).where(T.timestamp >= _now() - timedelta(days=92)))).scalar()
    sites = [{"id": s.id, "hostname": s.hostname} for s in (await db.execute(select(WafSites).order_by(WafSites.hostname))).scalars().all()]
    hint = None
    if not any_rows:
        if not gws:
            hint = "No gateway is registered — register one under WAF → Gateways; its traffic appears here within a minute."
        elif not any(x["ships_traffic"] for x in live_gws):
            hint = ("Your gateways run a version older than 8.8 and only send attacks. Update them "
                    "(sudo bash update-gateway.sh on each gateway server) to see all traffic here.")
        else:
            hint = "No request has reached a protected site through the gateways yet."
    return standard_success_response(data={
        "range": {"from": start.isoformat(), "to": end.isoformat(), "step_seconds": step, "live": bool(minutes)},
        "kpis": _kpis(tot), "previous": _kpis(prev), "series": series, "top": tops, "gateways": live_gws,
        "sites": sites, "has_data": bool(any_rows), "hint": hint}, message="WAF traffic")


# ── configuration problems, per site and per gateway ─────────────────────────
def site_of_warning(w: str, hosts: dict) -> Optional[int]:
    """Bundle warnings start with the hostname ("app.example.in: …", "app.example.in pool x: …")."""
    head = re.split(r"[: ]", w, maxsplit=1)[0].strip().lower()
    if head in hosts:
        return hosts[head]
    m = re.match(r"site (\d+):", w)
    return int(m.group(1)) if m else None


@waf_ops_router.get("/config-warnings")
async def config_warnings(db: AsyncSession = Depends(get_async_db)):
    """Every configuration problem the gateways would hit, for banners in the console:
    per site the warnings of the bundle (custom rule or rate-limit path skipped, TLS on
    without an active certificate, geo block not enforced on a gateway without a GeoIP
    database, v9.6.3: a CAPTCHA that a gateway older than 9.6.3 does not ask …) and per gateway a rejected configuration (nginx -t output), a failed
    render or a missing GeoIP database. Builds the current bundle of every HA group
    (and of ungrouped gateways)."""
    from api.v1.waf_gateway_api import build_bundle, _gw_out, package_version, geo_rules_configured, version_tuple
    from waf_engine.gateway_render import RenderError
    sites = {s.id: s for s in (await db.execute(select(WafSites))).scalars().all()}
    hosts = {s.hostname.lower(): s.id for s in sites.values()}
    groups = {g.id: g for g in (await db.execute(select(WafGatewayGroups))).scalars().all()}
    gws = (await db.execute(select(WafGateways).order_by(WafGateways.name))).scalars().all()
    scopes = {None: None}                                   # ungrouped nodes: every site
    for g in gws:
        if g.group_id in groups:
            scopes[g.group_id] = groups[g.group_id].site_ids
    by_site: dict = {}
    general: list = []
    render_errors: list = []

    def add(sid, msg):
        if sid is None:
            if msg not in general:
                general.append(msg)
            return
        ent = by_site.setdefault(sid, {"site_id": sid, "hostname": sites[sid].hostname if sid in sites else None,
                                       "warnings": []})
        if msg not in ent["warnings"]:
            ent["warnings"].append(msg)
    for gid, ids in scopes.items():
        try:
            b = await build_bundle(db, None, False, node_local=True, site_ids=ids, captcha=True)
        except RenderError as e:
            render_errors.append({"group_id": gid, "group": groups[gid].name if gid in groups else None, "error": str(e)})
            continue
        for w in b["warnings"]:
            if not str(w).lower().startswith("info:"):       # informational lines are not problems
                add(site_of_warning(w, hosts), w)
    latest = package_version()
    gw_out = []
    geo_rules = {}
    from models.waf_model import WafRules
    for r in (await db.execute(select(WafRules).where(WafRules.kind == "geo_block", WafRules.enabled.is_(True)))).scalars().all():
        cs = (r.config or {}).get("countries") or []
        if r.action != "off" and cs:
            geo_rules[r.site_id] = cs
    cap_sites = [r.site_id for r in (await db.execute(select(WafRules).where(WafRules.kind == "captcha", WafRules.enabled.is_(True)))).scalars().all()
                 if r.action != "off" and r.site_id in sites and sites[r.site_id].mode == "enforce"]
    for g in gws:
        grp = groups.get(g.group_id)
        ids = grp.site_ids if grp else None
        o = _gw_out(g, latest, groups, await geo_rules_configured(db, ids))
        problems = []
        if o["status"] == "error" and o["last_error"]:
            problems.append({"kind": "rejected", "message": o["last_error"][-2000:]})
            m = re.search(r"belongs to site (\S+)", o["last_error"])
            first = o["last_error"].strip().splitlines()[0][:300]
            sid = hosts.get(m.group(1).lower()) if m else None
            first = re.sub(r"^\S+ \S+ \[emerg\] \d+#\d+: ", "", first)
            add(sid, f"gateway {g.name} rejected the latest configuration and still runs its previous one: {first}")
        if o["geo_warning"]:
            problems.append({"kind": "geo", "message": o["geo_warning"]})
            for sid, cs in geo_rules.items():
                if ids is None or sid in ids:
                    add(sid, f"geo block for {', '.join(cs)} is not enforced on gateway {g.name} — "
                             "it has no GeoIP database loaded")
        if cap_sites and version_tuple(g.agent_version) < (9, 6, 3):       # v9.6.3: this node does not run the CAPTCHA yet
            for sid in cap_sites:
                if ids is None or sid in ids:
                    add(sid, f"the CAPTCHA is not asked on gateway {g.name} (it runs {g.agent_version or 'a version before 8.8'}; "
                             "9.6.3 is needed) - update it: sudo bash update-gateway.sh on the gateway")
        if o["status"] == "offline":
            problems.append({"kind": "offline", "message": f"offline since {o['last_seen'] or 'never'}"})
        if o["update_available"]:
            problems.append({"kind": "update", "message": f"runs {o['agent_version'] or 'a version before 8.8'}; "
                                                          f"{latest} is available (sudo bash update-gateway.sh)"})
        if problems:
            gw_out.append({"id": g.id, "name": g.name, "status": o["status"], "problems": problems})
    return standard_success_response(data={"sites": sorted(by_site.values(), key=lambda x: x["hostname"] or ""),
                                           "general": general, "gateways": gw_out, "render_errors": render_errors},
                                     message="configuration warnings")
