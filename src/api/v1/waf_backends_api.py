"""Domain-based backends (v8.9): for every hostname the WAF serves, its origins, balancing
method, active health checks, live origin health, traffic share and the routing rules —
plus named backend groups shared by several hostnames.

Console (JWT; changes admin only):
    GET    /waf/backend-groups                       shared backend groups with the hostnames using them and origin health
    POST   /waf/backend-groups                       create
    PATCH  /waf/backend-groups/{id}                  edit (every pool linked to it changes with it)
    DELETE /waf/backend-groups/{id}                  refuse while a pool links to it
    GET    /waf/sites/{id}/backends                  the Backends panel of a hostname (pools, health, share, routes)
    GET    /waf/backends?hostname=                   same, by hostname (site or proxied record)
    POST   /waf/sites/{id}/backends/test             fetch the hostname through a gateway and report which origin answered

Pools themselves are edited with the routing endpoints (POST /waf/sites/{id}/pools, PATCH
/waf/pools/{id}) which accept health and backend_group_id since 8.9.
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from db.db import get_async_db
from models.waf_gateway_model import WafBackendGroups
from models.waf_model import WafSites, WafPools, WafRoutes, WafHosts, WafGateways
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from waf_engine import routing as R
from waf_engine.gateway_render import upstream_name, server_addr

waf_backends_router = APIRouter(prefix="/waf")


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can change backends")


def _iso(d):
    return d.isoformat() if d else None


# ── health / traffic aggregation over the gateways ──────────────────────────
def origin_states(gws: list[WafGateways], upstream: str, servers: list[dict]) -> list[dict]:
    """Per origin of an upstream: what every gateway's health probe says (8.9 agents) and
    the requests / 5xx it served in the last 5 minutes (from the gateways' origin
    traffic counters). state: up | down | partial | unknown (no probe)."""
    out = []
    total = 0
    traffic = {}
    for g in gws:
        for addr, t in (g.origin_traffic or {}).items():
            e = traffic.setdefault(addr, {"n": 0, "e5xx": 0, "urt_ms": 0.0})
            e["n"] += int(t.get("n") or 0)
            e["e5xx"] += int(t.get("e5xx") or 0)
            e["urt_ms"] += float(t.get("urt_ms") or 0)
    for s in servers:
        addr = server_addr(s)
        per_gw = []
        for g in gws:
            for o in g.origin_health or []:
                if o.get("upstream") == upstream and o.get("addr") == addr:
                    per_gw.append({"gateway_id": g.id, "gateway": g.name, "up": o.get("up"), "latency_ms": o.get("latency_ms"),
                                   "status": o.get("status"), "error": o.get("error"), "fails": o.get("fails"),
                                   "checked_at": o.get("checked_at") or o.get("reported_at"), "since": o.get("since")})
        ups = [x for x in per_gw if x["up"] is True]
        downs = [x for x in per_gw if x["up"] is False]
        state = "unknown" if not per_gw else "up" if not downs else "down" if not ups else "partial"
        t = traffic.get(addr, {"n": 0, "e5xx": 0, "urt_ms": 0.0})
        total += t["n"]
        lat = [x["latency_ms"] for x in ups if x.get("latency_ms") is not None]
        out.append({**s, "url": R.backend_url(s), "addr": addr, "state": state, "probes": per_gw,
                    "down_on": [x["gateway"] for x in downs], "up_on": [x["gateway"] for x in ups],
                    "probe_latency_ms": round(sum(lat) / len(lat), 1) if lat else None,
                    "requests_5m": t["n"], "errors_5xx_5m": t["e5xx"],
                    "error_rate_pct": round(100.0 * t["e5xx"] / t["n"], 2) if t["n"] else None,
                    "avg_upstream_ms": round(t["urt_ms"] / t["n"], 1) if t["n"] else None})
    for o in out:
        o["share_pct"] = round(100.0 * o["requests_5m"] / total, 1) if total else None
    return out


def failover_order(servers: list[dict], lb: str) -> list[str]:
    """How nginx uses the origins: enabled primaries (by weight) first, backups when every
    primary is down (hash / random methods have no backups), disabled ones never."""
    prim = sorted([s for s in servers if s.get("enabled", True) and not s.get("backup")], key=lambda s: -int(s.get("weight", 1)))
    back = [s for s in servers if s.get("enabled", True) and s.get("backup") and lb not in R.LB_NO_BACKUP]
    out = [f"{R.backend_url(s)} (weight {s.get('weight', 1)})" for s in prim]
    if back:
        out.append("then, when every primary is down: " + ", ".join(R.backend_url(s) for s in back))
    return out


def _group_out(bg: WafBackendGroups, users: list[dict], gws: list[WafGateways]) -> dict:
    try:
        servers = R.normalize_servers(bg.servers) if bg.servers else []
    except R.RoutingError:
        servers = []
    return {"id": bg.id, "name": bg.name, "description": bg.description, "servers": origin_states(gws, f"bg{bg.id}", servers),
            "scheme": R.pool_scheme(servers), "lb_method": bg.lb_method, "lb_label": R.LB_LABEL.get(bg.lb_method, bg.lb_method),
            "host_header": bg.host_header, "host_header_value": bg.host_header_value,
            "verify_origin_cert": bool(bg.verify_origin_cert), "sni_name": bg.sni_name,
            "health": {**R.HEALTH_DEFAULTS, **(bg.health or {})}, "max_fails": bg.max_fails, "fail_timeout_s": bg.fail_timeout_s,
            "connect_timeout_s": bg.connect_timeout_s, "read_timeout_s": bg.read_timeout_s,
            "failover_order": failover_order(servers, bg.lb_method), "upstream": f"bg{bg.id}",
            "used_by": users, "created_by": bg.created_by, "updated_by": bg.updated_by, "updated_at": _iso(bg.updated_at)}


async def _group_users(db: AsyncSession) -> dict[int, list[dict]]:
    pools = (await db.execute(select(WafPools).where(WafPools.backend_group_id.isnot(None)).order_by(WafPools.id))).scalars().all()
    sites = {s.id: s for s in (await db.execute(select(WafSites))).scalars().all()}
    out: dict[int, list] = {}
    for p in pools:
        s = sites.get(p.site_id)
        out.setdefault(p.backend_group_id, []).append({"pool_id": p.id, "pool": p.name, "site_id": p.site_id,
                                                        "hostname": s.hostname if s else None})
    return out


async def _gateways(db: AsyncSession) -> list[WafGateways]:
    return (await db.execute(select(WafGateways).order_by(WafGateways.id))).scalars().all()


@waf_backends_router.get("/backend-groups")
async def list_backend_groups(db: AsyncSession = Depends(get_async_db)):
    """Named backend groups shared across hostnames: origins with live health (every
    gateway's probe), balancing method, health-check settings, failover order and
    which site pools use each group."""
    users = await _group_users(db)
    gws = await _gateways(db)
    rows = (await db.execute(select(WafBackendGroups).order_by(WafBackendGroups.name))).scalars().all()
    return standard_success_response(data=[_group_out(bg, users.get(bg.id, []), gws) for bg in rows], message="backend groups")


class BackendGroupIn(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=80, pattern=r"^[A-Za-z0-9 _.-]+$")
    description: Optional[str] = Field(None, max_length=1000)
    servers: Optional[list] = None
    lb_method: Optional[str] = None
    host_header: Optional[str] = None
    host_header_value: Optional[str] = Field(None, max_length=255)
    verify_origin_cert: Optional[bool] = None
    sni_name: Optional[str] = Field(None, max_length=255)
    health: Optional[dict] = None
    max_fails: Optional[int] = Field(None, ge=0, le=100)
    fail_timeout_s: Optional[int] = Field(None, ge=1, le=3600)
    connect_timeout_s: Optional[int] = Field(None, ge=1, le=120)
    read_timeout_s: Optional[int] = Field(None, ge=1, le=3600)


def apply_backend_settings(o, b) -> None:
    """Shared by pools and backend groups: servers, balancing, Host/SNI, health, limits."""
    try:
        if getattr(b, "servers", None) is not None:
            o.servers = R.normalize_servers(b.servers)
        if getattr(b, "health", None) is not None:
            o.health = R.validate_health(b.health)
    except R.RoutingError as e:
        raise HTTPException(400, str(e))
    if b.lb_method is not None:
        if b.lb_method not in R.LB_METHODS:
            raise HTTPException(400, f"lb_method must be one of {', '.join(R.LB_METHODS)}")
        o.lb_method = b.lb_method
    if b.host_header is not None:
        if b.host_header not in ("client", "backend", "custom"):
            raise HTTPException(400, "host_header must be client, backend or custom")
        o.host_header = b.host_header
    if b.host_header_value is not None:
        o.host_header_value = b.host_header_value.strip() or None
    if o.host_header == "custom":
        if not o.host_header_value or not R._HOST_RE.match(o.host_header_value.split(":")[0].lower()):
            raise HTTPException(400, "custom Host header must be a valid host name")
    for f in ("verify_origin_cert", "max_fails", "fail_timeout_s", "connect_timeout_s", "read_timeout_s"):
        v = getattr(b, f, None)
        if v is not None:
            setattr(o, f, v)
    if b.sni_name is not None:
        sni = b.sni_name.strip().lower()
        if sni and not R._HOST_RE.match(sni):
            raise HTTPException(400, "SNI name must be a valid host name")
        o.sni_name = sni or None
    if o.lb_method in R.LB_NO_BACKUP and any(s.get("backup") for s in (o.servers or [])):
        raise HTTPException(400, f"{R.LB_LABEL[o.lb_method]} cannot use backup servers — nginx refuses them with hash / "
                                 "random balancing; use weights or round robin instead")


@waf_backends_router.post("/backend-groups", status_code=201)
async def create_backend_group(body: BackendGroupIn, request: Request, db: AsyncSession = Depends(get_async_db),
                               user: dict = Depends(verify_token)):
    """Creates a shared backend group from a name and at least one origin (IP or domain,
    http/https, port, weight, backup, max_fails/fail_timeout_s, down), balancing method
    (round_robin | least_conn | ip_hash | sticky_cookie | random), Host/SNI/TLS settings
    and the active health check {enabled, path, interval_s, timeout_s, expected, rise,
    fall, host}. Admin only. Raises 400 on invalid values (including backups with a hash
    method) and 409 on a duplicate name."""
    _admin(user)
    if not body.name or not body.servers:
        raise HTTPException(400, "name and at least one origin server are required")
    if (await db.execute(select(WafBackendGroups).where(WafBackendGroups.name == body.name.strip()))).scalars().first():
        raise HTTPException(409, f"a backend group named '{body.name}' already exists")
    bg = WafBackendGroups(name=body.name.strip(), description=(body.description or "").strip() or None,
                          created_by=user.get("email"), updated_by=user.get("email"))
    apply_backend_settings(bg, body)
    db.add(bg)
    await db.flush()
    await audit(db, request, action="waf.backend_group.create", actor=user, target_type="waf_backend_group", target_id=bg.name,
                detail={"servers": [R.backend_url(s) for s in bg.servers], "lb_method": bg.lb_method}, commit=False)
    await db.commit()
    return standard_success_response(data=_group_out(bg, [], await _gateways(db)), message="backend group created")


@waf_backends_router.patch("/backend-groups/{bid}")
async def update_backend_group(bid: int, body: BackendGroupIn, request: Request, db: AsyncSession = Depends(get_async_db),
                               user: dict = Depends(verify_token)):
    """Edits a shared backend group; every hostname whose pool links to it gets the
    change on the gateways' next sync. Admin only. Raises 404 when unknown, 400 for
    invalid values and 409 for a duplicate name."""
    _admin(user)
    bg = await db.get(WafBackendGroups, bid)
    if not bg:
        raise HTTPException(404, "backend group not found")
    if body.name and body.name.strip() != bg.name:
        if (await db.execute(select(WafBackendGroups).where(WafBackendGroups.name == body.name.strip()))).scalars().first():
            raise HTTPException(409, f"a backend group named '{body.name}' already exists")
        bg.name = body.name.strip()
    if body.description is not None:
        bg.description = body.description.strip() or None
    apply_backend_settings(bg, body)
    bg.updated_by = user.get("email")
    from api.v1.waf_gateway_api import forget_unresolvable
    forget_unresolvable(*[s["host"] for s in (bg.servers or []) if not s.get("is_ip")])
    await audit(db, request, action="waf.backend_group.update", actor=user, target_type="waf_backend_group", target_id=bg.name,
                detail=body.model_dump(exclude_none=True), commit=False)
    await db.commit()
    users = await _group_users(db)
    return standard_success_response(data=_group_out(bg, users.get(bg.id, []), await _gateways(db)), message="backend group saved")


@waf_backends_router.delete("/backend-groups/{bid}")
async def delete_backend_group(bid: int, request: Request, db: AsyncSession = Depends(get_async_db),
                               user: dict = Depends(verify_token)):
    """Deletes a shared backend group. Admin only. Raises 404 when unknown and 409 while
    any hostname's pool still links to it (unlink or point them elsewhere first)."""
    _admin(user)
    bg = await db.get(WafBackendGroups, bid)
    if not bg:
        raise HTTPException(404, "backend group not found")
    users = (await _group_users(db)).get(bg.id, [])
    if users:
        raise HTTPException(409, "used by " + ", ".join(f"{u['hostname'] or u['site_id']} ({u['pool']})" for u in users))
    name = bg.name
    await db.delete(bg)
    await audit(db, request, action="waf.backend_group.delete", actor=user, target_type="waf_backend_group", target_id=name, commit=False)
    await db.commit()
    return standard_success_response(data={"id": bid}, message="backend group deleted")


# ── the Backends panel of a hostname ────────────────────────────────────────
def pool_view(p: WafPools, site: WafSites, groups: dict, gws: list[WafGateways], routes: list[WafRoutes]) -> dict:
    """A pool with its effective settings (from the linked backend group when set), live
    origin health, traffic share, failover order and the routes forwarding to it."""
    from api.v1.waf_routing_api import _pool
    base = _pool(p)
    bg = groups.get(p.backend_group_id) if p.backend_group_id else None
    src = bg if bg is not None else p
    try:
        servers = R.normalize_servers(src.servers) if src.servers else []
    except R.RoutingError:
        servers = []
    up = upstream_name(f"s{site.id}", {"id": p.id, "backend_group_id": bg.id if bg else None})
    eff = {"servers": origin_states(gws, up, servers), "scheme": R.pool_scheme(servers), "lb_method": src.lb_method,
           "lb_label": R.LB_LABEL.get(src.lb_method, src.lb_method), "host_header": src.host_header,
           "host_header_value": src.host_header_value, "verify_origin_cert": bool(src.verify_origin_cert), "sni_name": src.sni_name,
           "health": {**R.HEALTH_DEFAULTS, **(src.health or {})}, "max_fails": src.max_fails, "fail_timeout_s": src.fail_timeout_s,
           "connect_timeout_s": src.connect_timeout_s, "read_timeout_s": src.read_timeout_s}
    used = [{"id": r.id, "name": r.name, "canary": False} for r in routes if r.action == "forward" and r.pool_id == p.id]
    used += [{"id": r.id, "name": r.name, "canary": True} for r in routes if (r.options or {}).get("canary_pool_id") == p.id]
    return {**base, "own": {"servers": base["servers"], "lb_method": p.lb_method, "health": {**R.HEALTH_DEFAULTS, **(p.health or {})}},
            "backend_group_id": bg.id if bg else None, "backend_group": bg.name if bg else None,
            "backend_group_missing": bool(p.backend_group_id and bg is None),
            **eff, "upstream": up, "failover_order": failover_order(servers, src.lb_method), "used_by_routes": used,
            "health_summary": {"up": sum(1 for s in eff["servers"] if s["state"] == "up"),
                               "down": sum(1 for s in eff["servers"] if s["state"] == "down"),
                               "partial": sum(1 for s in eff["servers"] if s["state"] == "partial"),
                               "unknown": sum(1 for s in eff["servers"] if s["state"] == "unknown")}}


async def backends_view(db: AsyncSession, site: WafSites) -> dict:
    from api.v1.waf_routing_api import ensure_default_pool, _route
    from api.v1.waf_admin_api import supports
    default = await ensure_default_pool(db, site)
    await db.commit()
    pools = (await db.execute(select(WafPools).where(WafPools.site_id == site.id).order_by(WafPools.id))).scalars().all()
    routes = (await db.execute(select(WafRoutes).where(WafRoutes.site_id == site.id).order_by(WafRoutes.position, WafRoutes.id))).scalars().all()
    groups = {g.id: g for g in (await db.execute(select(WafBackendGroups).order_by(WafBackendGroups.name))).scalars().all()}
    gws = await _gateways(db)
    hosts = (await db.execute(select(WafHosts).where((WafHosts.site_id == site.id) | (func.lower(WafHosts.name) == site.hostname.lower()))
                              .order_by(WafHosts.name))).scalars().all()
    users = await _group_users(db)
    probing = [g.name for g in gws if supports(g)["health_probes"] and g.status in ("online", "error")]
    hints = []
    if not gws:
        hints.append("No gateway is registered — health probes, traffic share and the Test button need a gateway (WAF → Gateways).")
    elif not probing:
        hints.append("Your gateways run a version before 8.9: active health checks, per-origin traffic and the Test button need "
                     "the 8.9 agent (sudo bash update-gateway.sh on each gateway server). Until then nginx's passive checks "
                     "(max_fails / fail_timeout) apply.")
    return {"site": {"id": site.id, "name": site.name, "hostname": site.hostname, "upstream": site.upstream, "mode": site.mode, "tls": site.tls},
            "hostnames": [site.hostname] + [h.name for h in hosts if h.name.lower() != site.hostname.lower()],
            "proxy_records": [{"id": h.id, "name": h.name, "proxied": h.proxied, "dns_status": h.dns_status} for h in hosts],
            "default_pool_id": default.id, "pools": [pool_view(p, site, groups, gws, routes) for p in pools],
            "routes": [_route(r) for r in routes],
            "backend_groups": [{"id": g.id, "name": g.name, "lb_method": g.lb_method, "servers": len(g.servers or []),
                                "used_by": users.get(g.id, [])} for g in groups.values()],
            "gateways": [{"id": g.id, "name": g.name, "status": g.status, "supports": supports(g)} for g in gws],
            "probing_gateways": probing, "lb_methods": [{"id": k, "label": v} for k, v in R.LB_LABEL.items()],
            "health_defaults": R.HEALTH_DEFAULTS, "hints": hints}


@waf_backends_router.get("/sites/{site_id}/backends")
async def site_backends(site_id: int, db: AsyncSession = Depends(get_async_db)):
    """The Backends panel of a hostname: the site, every hostname/proxy record served
    by it, its pools (default pool = the domain's backends; others for routes) with
    the effective origins (from the linked shared backend group when set), each
    origin's live health per gateway (up/down/partial/unknown), request share and 5xx
    rate over the last 5 minutes, balancing method, health-check settings, failover
    order and the routes using the pool; the ordered routes; the shared backend groups
    available; the gateways and which of them run health probes (8.9); hints. Creates
    the default pool when missing. Raises 404 for an unknown site."""
    site = await db.get(WafSites, site_id)
    if not site:
        raise HTTPException(404, "site not found")
    return standard_success_response(data=await backends_view(db, site), message="backends")


@waf_backends_router.get("/backends")
async def backends_by_hostname(hostname: str = Query(min_length=1, max_length=255), db: AsyncSession = Depends(get_async_db)):
    """Same as GET /waf/sites/{id}/backends, looked up by hostname — a protected site's
    hostname or a proxied record's name (resolved to the site that protects it).
    Raises 404 when no site serves the hostname."""
    name = hostname.strip().lower()
    site = (await db.execute(select(WafSites).where(func.lower(WafSites.hostname) == name))).scalars().first()
    if not site:
        h = (await db.execute(select(WafHosts).where(func.lower(WafHosts.name) == name))).scalars().first()
        site = await db.get(WafSites, h.site_id) if h and h.site_id else None
    if not site:
        raise HTTPException(404, f"no protected site serves {hostname}")
    return standard_success_response(data=await backends_view(db, site), message="backends")


class TestIn(BaseModel):
    path: str = Field("/", max_length=1024)
    host: Optional[str] = Field(None, max_length=255)
    gateway_id: Optional[int] = None
    scheme: Optional[str] = Field(None, pattern="^(http|https)$")


@waf_backends_router.post("/sites/{site_id}/backends/test", status_code=202)
async def test_backends(site_id: int, body: TestIn, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token)):
    """Test button: asks a gateway (the given one, else the first online 8.9 node
    serving the site) to request the hostname through its own nginx and report the
    status, latency, request id and the origin that answered (from its access log).
    Returns the queued command and the gateway to poll (GET /waf/admin/nodes/{id}/
    commands; the agent answers within ~10–20 s). Admin only. Raises 404 for an unknown
    site, 400 for a bad path or when no online 8.9 gateway can run the test."""
    from api.v1.waf_admin_api import queue_command, supports
    from api.v1.waf_gateway_api import ONLINE_SECONDS
    from datetime import datetime, timezone
    _admin(user)
    site = await db.get(WafSites, site_id)
    if not site:
        raise HTTPException(404, "site not found")
    if not body.path.startswith("/") or any(c in body.path for c in " \"'`"):
        raise HTTPException(400, "path must start with / and contain no spaces or quotes")
    now = datetime.now(timezone.utc)
    gws = await _gateways(db)
    live = [g for g in gws if g.last_seen and (now - g.last_seen).total_seconds() < ONLINE_SECONDS and supports(g)["commands"]]
    if body.gateway_id:
        g = next((x for x in live if x.id == body.gateway_id), None)
        if g is None:
            raise HTTPException(400, "that gateway is offline or runs a version before 8.9")
    else:
        g = live[0] if live else None
        if g is None:
            raise HTTPException(400, "no online 8.9 gateway can run the test — update a gateway (sudo bash update-gateway.sh) "
                                     "or check it is online under WAF → Gateways")
    host = (body.host or site.hostname).lower()
    if host.startswith("*."):
        host = "www" + host[1:]
    c = queue_command(g, "fetch", path=body.path, host=host, scheme=body.scheme or ("https" if site.tls else "http"))
    await audit(db, request, action="waf.backends.test", actor=user, target_type="waf_site", target_id=site.hostname,
                detail={"gateway": g.name, "path": body.path}, commit=False)
    await db.commit()
    return standard_success_response(data={"command": c, "gateway": {"id": g.id, "name": g.name}, "host": host},
                                     message=f"{g.name} fetches {host}{body.path} on its next sync (≤ 10 s) — the result appears here")
