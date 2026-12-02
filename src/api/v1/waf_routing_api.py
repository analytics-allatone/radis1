"""WAF traffic routing per site.

GET    /waf/sites/{id}/routing              pools + ordered routes (+ default pool)
POST   /waf/sites/{id}/pools                create pool (backends: IP or domain, http/https)
PATCH  /waf/pools/{id}                      update
DELETE /waf/pools/{id}                      refuse while routes use it / if it is "default"
POST   /waf/sites/{id}/routes               create route
PATCH  /waf/routes/{id}                     update
DELETE /waf/routes/{id}
POST   /waf/sites/{id}/routes/reorder       {"ids": [..]} → positions 10, 20, …
POST   /waf/sites/{id}/routing/test         where would this request go?
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from db.db import get_async_db
from models.waf_model import WafSites, WafPools, WafRoutes
from schemas.v1.standard_schema import standard_success_response
from waf_engine import routing as R

waf_routing_router = APIRouter(prefix="/waf")


def _editor(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can change traffic routing")


def _pool(p: WafPools) -> dict:
    return {"id": p.id, "site_id": p.site_id, "name": p.name,
            "servers": [{**s, "url": R.backend_url(s), "down": not s.get("enabled", True)} for s in (p.servers or [])],
            "scheme": R.pool_scheme(p.servers or []), "lb_method": p.lb_method,
            "lb_label": R.LB_LABEL.get(p.lb_method, p.lb_method),
            "host_header": p.host_header, "host_header_value": p.host_header_value,
            "verify_origin_cert": bool(p.verify_origin_cert), "sni_name": p.sni_name,
            "health_path": p.health_path, "max_fails": p.max_fails, "fail_timeout_s": p.fail_timeout_s,
            "connect_timeout_s": p.connect_timeout_s, "read_timeout_s": p.read_timeout_s,
            "health": {**R.HEALTH_DEFAULTS, **(p.health or {})}, "backend_group_id": p.backend_group_id,
            "is_default": p.name == "default"}


def _route(r: WafRoutes) -> dict:
    return {"id": r.id, "site_id": r.site_id, "name": r.name, "position": r.position,
            "enabled": bool(r.enabled), "match": r.match or {}, "action": r.action,
            "pool_id": r.pool_id, "options": r.options or {}}


async def _site(db, site_id: int) -> WafSites:
    s = await db.get(WafSites, site_id)
    if not s:
        raise HTTPException(404, "site not found")
    return s


async def ensure_default_pool(db, site: WafSites) -> WafPools:
    """Every site has a 'default' pool; it is created from the site's
    origin field the first time routing is opened (existing sites keep working)."""
    p = (await db.execute(select(WafPools).where(WafPools.site_id == site.id,
                                                 WafPools.name == "default"))).scalars().first()
    if p:
        return p
    try:
        servers = R.normalize_servers([site.upstream]) if site.upstream else []
    except R.RoutingError:
        servers = []
    p = WafPools(site_id=site.id, name="default", servers=servers)
    db.add(p)
    await db.flush()
    return p


async def _load(db, site_id: int):
    pools = (await db.execute(select(WafPools).where(WafPools.site_id == site_id)
                              .order_by(WafPools.id))).scalars().all()
    routes = (await db.execute(select(WafRoutes).where(WafRoutes.site_id == site_id)
                               .order_by(WafRoutes.position, WafRoutes.id))).scalars().all()
    return pools, routes


@waf_routing_router.get("/sites/{site_id}/routing")
async def get_routing(site_id: int, db: AsyncSession = Depends(get_async_db)):
    """Returns a site's traffic routing: its pools, ordered routes and the id of the
    default pool, which is created from the site's upstream when missing. Raises 404
    when the site is unknown."""
    site = await _site(db, site_id)
    default = await ensure_default_pool(db, site)
    await db.commit()
    pools, routes = await _load(db, site_id)
    return standard_success_response(data={
        "site": {"id": site.id, "name": site.name, "hostname": site.hostname, "upstream": site.upstream},
        "default_pool_id": default.id, "pools": [_pool(p) for p in pools],
        "routes": [_route(r) for r in routes]}, message="routing")


# ── pools ────────────────────────────────────────────────────────────────
class PoolBody(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=80, pattern=r"^[A-Za-z0-9 _.-]+$")
    servers: Optional[list] = None          # ["https://10.0.0.5:8443", {"url": "...", "weight": 2, "backup": false, "down": false, "max_fails": 3, "fail_timeout_s": 30}]
    lb_method: Optional[str] = None         # round_robin | least_conn | ip_hash | sticky_cookie | random
    health: Optional[dict] = None           # v8.9 active health check {enabled, path, interval_s, timeout_s, expected, rise, fall, host}
    backend_group_id: Optional[int] = Field(None, description="v8.9: use a shared backend group's origins/method/health; 0 = none")
    host_header: Optional[str] = None
    host_header_value: Optional[str] = Field(None, max_length=255)
    verify_origin_cert: Optional[bool] = None
    sni_name: Optional[str] = Field(None, max_length=255)
    health_path: Optional[str] = Field(None, max_length=255)
    max_fails: Optional[int] = Field(None, ge=0, le=100)
    fail_timeout_s: Optional[int] = Field(None, ge=1, le=3600)
    connect_timeout_s: Optional[int] = Field(None, ge=1, le=120)
    read_timeout_s: Optional[int] = Field(None, ge=1, le=3600)


async def _apply_pool(db, p: WafPools, b: PoolBody):
    try:
        if b.servers is not None:
            p.servers = R.normalize_servers(b.servers)
        if b.health is not None:
            p.health = R.validate_health(b.health)
    except R.RoutingError as e:
        raise HTTPException(400, str(e))
    if b.backend_group_id is not None:
        if b.backend_group_id:
            from models.waf_gateway_model import WafBackendGroups
            if not await db.get(WafBackendGroups, b.backend_group_id):
                raise HTTPException(404, "backend group not found")
        p.backend_group_id = b.backend_group_id or None
    if b.lb_method is not None:
        if b.lb_method not in R.LB_METHODS:
            raise HTTPException(400, f"lb_method must be one of {', '.join(R.LB_METHODS)}")
        p.lb_method = b.lb_method
    if b.host_header is not None:
        if b.host_header not in ("client", "backend", "custom"):
            raise HTTPException(400, "host_header must be client, backend or custom")
        p.host_header = b.host_header
    if b.host_header_value is not None:
        p.host_header_value = b.host_header_value.strip() or None
    if p.host_header == "custom":
        if not p.host_header_value or not R._HOST_RE.match(p.host_header_value.split(":")[0].lower()):
            raise HTTPException(400, "custom Host header must be a valid host name")
    for f in ("verify_origin_cert", "max_fails", "fail_timeout_s", "connect_timeout_s", "read_timeout_s"):
        v = getattr(b, f)
        if v is not None:
            setattr(p, f, v)
    if b.sni_name is not None:
        sni = b.sni_name.strip().lower()
        if sni and not R._HOST_RE.match(sni):
            raise HTTPException(400, "SNI name must be a valid host name")
        p.sni_name = sni or None
    if b.health_path is not None:
        hp = b.health_path.strip()
        if hp and (not hp.startswith("/") or any(c in hp for c in " \"';{}$")):
            raise HTTPException(400, "health path must start with / and have no spaces or special characters")
        p.health_path = hp or None
    if p.lb_method in R.LB_NO_BACKUP and any(s.get("backup") for s in (p.servers or [])) and not p.backend_group_id:
        raise HTTPException(400, f"{R.LB_LABEL[p.lb_method]} cannot use backup servers — nginx refuses them with hash / "
                                 "random balancing; use weights or round robin instead")


@waf_routing_router.post("/sites/{site_id}/pools", status_code=201)
async def create_pool(site_id: int, body: PoolBody, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_token)):
    """Creates a backend pool on a site from a name and at least one server (or a
    shared backend_group_id), validating servers (IP or domain, http/https, port,
    weight, backup, down, max_fails/fail_timeout_s), load-balancing method
    (round_robin | least_conn | ip_hash | sticky_cookie | random), Host header, SNI,
    active health check and health path. Raises 404 for an unknown site or backend
    group, 400 on missing or invalid values and 409 on a duplicate name."""
    _editor(user)
    await _site(db, site_id)
    if not body.name or not (body.servers or body.backend_group_id):
        raise HTTPException(400, "name and at least one backend server (or a shared backend group) are required")
    if (await db.execute(select(WafPools).where(WafPools.site_id == site_id,
                                                WafPools.name == body.name))).scalars().first():
        raise HTTPException(409, f"a pool named '{body.name}' already exists on this site")
    p = WafPools(site_id=site_id, name=body.name, servers=[])
    await _apply_pool(db, p, body)
    db.add(p)
    await db.commit()
    return standard_success_response(data=_pool(p), message="pool created")


@waf_routing_router.patch("/pools/{pool_id}")
async def update_pool(pool_id: int, body: PoolBody, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_token)):
    """Updates a pool's servers and settings (health check and shared backend group
    included; 8.9). Raises 404 when the pool or backend group is unknown and 400 when
    renaming the default pool, on invalid values, or when the change would give a
    canary route two pools with different schemes."""
    _editor(user)
    p = await db.get(WafPools, pool_id)
    if not p:
        raise HTTPException(404, "pool not found")
    if body.name and body.name != p.name:
        if p.name == "default":
            raise HTTPException(400, "the default pool cannot be renamed")
        p.name = body.name
    await _apply_pool(db, p, body)
    from api.v1.waf_gateway_api import forget_unresolvable
    forget_unresolvable(*[s["host"] for s in (p.servers or []) if not s.get("is_ip")])
    # changing a pool's scheme must not break canary pairs
    routes = (await db.execute(select(WafRoutes).where(WafRoutes.site_id == p.site_id))).scalars().all()
    pools = await effective_servers(db, (await db.execute(select(WafPools).where(
        WafPools.site_id == p.site_id))).scalars().all())
    for r in routes:
        o = r.options or {}
        if r.action == "forward" and o.get("canary_pool_id") and p.id in (r.pool_id, o["canary_pool_id"]):
            a, b = pools.get(r.pool_id) or [], pools.get(o.get("canary_pool_id")) or []
            if a and b and R.pool_scheme(a) != R.pool_scheme(b):
                raise HTTPException(400, f"route '{r.name}' splits traffic between this pool and another "
                                         "with a different scheme — change both or remove the canary")
    await db.commit()
    return standard_success_response(data=_pool(p), message="pool updated")


@waf_routing_router.delete("/pools/{pool_id}")
async def delete_pool(pool_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Deletes a backend pool. Raises 404 when the pool is unknown, 400 for the default
    pool and 409 while any route forwards or canaries traffic to it."""
    _editor(user)
    p = await db.get(WafPools, pool_id)
    if not p:
        raise HTTPException(404, "pool not found")
    if p.name == "default":
        raise HTTPException(400, "the default pool cannot be deleted — edit its servers instead")
    users = [r.name for r in (await db.execute(select(WafRoutes).where(WafRoutes.site_id == p.site_id)))
             .scalars().all() if r.pool_id == p.id or (r.options or {}).get("canary_pool_id") == p.id]
    if users:
        raise HTTPException(409, f"pool is used by route(s): {', '.join(users)}")
    await db.delete(p)
    await db.commit()
    return standard_success_response(data={"id": pool_id}, message="pool deleted")


# ── routes ───────────────────────────────────────────────────────────────
class RouteBody(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=120)
    enabled: Optional[bool] = None
    position: Optional[int] = Field(None, ge=0, le=100000)
    match: Optional[dict] = None
    action: Optional[str] = None
    pool_id: Optional[int] = None
    options: Optional[dict] = None


async def effective_servers(db, pools: list) -> dict:
    """{pool id: servers} with a linked shared backend group's servers in place of the pool's (8.9)."""
    from models.waf_gateway_model import WafBackendGroups
    ids = {p.backend_group_id for p in pools if p.backend_group_id}
    groups = {g.id: g for g in (await db.execute(select(WafBackendGroups).where(WafBackendGroups.id.in_(ids)))).scalars().all()} if ids else {}
    return {p.id: (groups[p.backend_group_id].servers if p.backend_group_id in groups else p.servers) or [] for p in pools}


async def _validate_route(db, site_id: int, r: WafRoutes):
    pools = await effective_servers(db, (await db.execute(select(WafPools).where(
        WafPools.site_id == site_id))).scalars().all())
    try:
        r.match = R.validate_match(r.match or {})
        r.options = R.validate_options(r.action, r.options or {}, set(pools), r.pool_id, pools, r.match)
    except R.RoutingError as e:
        raise HTTPException(400, str(e))
    if r.action != "forward":
        r.pool_id = None


@waf_routing_router.post("/sites/{site_id}/routes", status_code=201)
async def create_route(site_id: int, body: RouteBody, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """Creates a route on a site, validating its match and options against the site's
    pools; position defaults to last. Raises 404 for an unknown site and 400 when
    name or action is missing or the route is invalid."""
    _editor(user)
    site = await _site(db, site_id)
    await ensure_default_pool(db, site)
    if not body.name or not body.action:
        raise HTTPException(400, "name and action are required")
    last = (await db.execute(select(WafRoutes.position).where(WafRoutes.site_id == site_id)
                             .order_by(WafRoutes.position.desc()))).scalars().first()
    r = WafRoutes(site_id=site_id, name=body.name.strip(), enabled=body.enabled if body.enabled is not None else True,
                  position=body.position if body.position is not None else (last or 0) + 10,
                  match=body.match or {}, action=body.action, pool_id=body.pool_id, options=body.options or {})
    await _validate_route(db, site_id, r)
    db.add(r)
    await db.commit()
    return standard_success_response(data=_route(r), message="route created")


@waf_routing_router.patch("/routes/{route_id}")
async def update_route(route_id: int, body: RouteBody, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """Updates a route's fields and re-validates the result; pool_id is cleared when the
    action is not forward. Raises 404 when the route is unknown and 400 when the
    result is invalid."""
    _editor(user)
    r = await db.get(WafRoutes, route_id)
    if not r:
        raise HTTPException(404, "route not found")
    for f in ("name", "enabled", "position", "match", "action", "pool_id", "options"):
        v = getattr(body, f)
        if v is not None:
            setattr(r, f, v)
    await _validate_route(db, r.site_id, r)
    await db.commit()
    return standard_success_response(data=_route(r), message="route updated")


@waf_routing_router.delete("/routes/{route_id}")
async def delete_route(route_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Deletes a route. Raises 404 when the route is unknown."""
    _editor(user)
    r = await db.get(WafRoutes, route_id)
    if not r:
        raise HTTPException(404, "route not found")
    await db.delete(r)
    await db.commit()
    return standard_success_response(data={"id": route_id}, message="route deleted")


class Reorder(BaseModel):
    ids: list[int]


@waf_routing_router.post("/sites/{site_id}/routes/reorder")
async def reorder(site_id: int, body: Reorder, db: AsyncSession = Depends(get_async_db),
                  user: dict = Depends(verify_token)):
    """Sets the evaluation order of a site's routes from the given id list (positions
    10, 20, ...). Raises 400 unless every route id of the site is sent exactly once."""
    _editor(user)
    _, routes = await _load(db, site_id)
    by_id = {r.id: r for r in routes}
    if set(body.ids) != set(by_id):
        raise HTTPException(400, "send every route id of the site exactly once")
    for i, rid in enumerate(body.ids):
        by_id[rid].position = (i + 1) * 10
    await db.commit()
    return standard_success_response(data=[rid for rid in body.ids], message="routes reordered")


class SimReq(BaseModel):
    method: str = "GET"
    url: str = "/"
    headers: dict = Field(default_factory=dict)
    client_ip: Optional[str] = None


@waf_routing_router.post("/sites/{site_id}/routing/test")
async def simulate(site_id: int, body: SimReq, db: AsyncSession = Depends(get_async_db)):
    """Evaluates a sample request (method, url, headers, client_ip) against a site's
    routes and reports the matching route, action and pool, or the default pool when
    nothing matches. Raises 404 when the site is unknown."""
    site = await _site(db, site_id)
    default = await ensure_default_pool(db, site)
    await db.commit()
    pools, routes = await _load(db, site_id)
    res = R.simulate([_route(r) for r in routes], {p.id: {"name": p.name, "servers": p.servers or []} for p in pools},
                     default.id, body.method, body.url, body.headers, body.client_ip)
    return standard_success_response(data=res, message="routing decision")
