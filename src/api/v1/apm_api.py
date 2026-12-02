"""APM — application performance monitoring API.

Console (JWT; router registered with the login dependency):
    GET    /apm/filters                  agents / sites / web servers that have data
    GET    /apm/overview                 KPIs, where-the-time-goes tiers, p95 by tier over time
    GET    /apm/components               web / app / DB tiles
    GET    /apm/component?id=            one component's page
    GET    /apm/slow-queries             statements by total time, per engine/service
    GET    /apm/requests                 request flow list (all / live / completed) + clients
    GET    /apm/request?key=             one request: WAF + web + app + DB hops joined on request_id
    GET    /apm/regions                  p50 / p95 / error rate per client region and country
    POST   /apm/plan                     execution plan via the agent (analyst/admin, audited, 24 h cache)
    GET    /apm/service-map              nodes/edges derived from observed traffic
    GET    /apm/slos  POST /apm/slos  PUT/DELETE /apm/slos/{id}
    GET    /apm/transactions  POST /apm/transactions  DELETE /apm/transactions/{id}
    GET    /apm/capacity                 linear forecast (db_series_api) + p95 trend
    GET    /apm/anomalies                z-score vs 7-day hour-of-day baseline
    GET    /apm/alerts                   alerts raised by the APM-* detection rules
    GET    /apm/sources                  what each collector can see / what to enable
    GET    /apm/setup                    setup guide per detected component + reference guides
    v9.1:
    POST   /apm/configure                one-click setup: preview (diff) / apply (backup, test, reload) — admin, audited
    GET    /apm/configure/changes        change log (file, backup, diff, status, rollback available)
    POST   /apm/configure/changes/{id}/rollback   restore the backup — admin, audited
    GET    /apm/db/sessions              sessions running one statement now (fresh from the agent)
    POST   /apm/db/kill-session          Kill session / Cancel query through the agent — admin, audited
    GET    /apm/forms                    Oracle Forms sessions + Reports Server queue per agent

Gateway (X-Gateway-Token, like /waf-gateway/events):
    POST   /waf-gateway/timings          per-request timing records from the WAF gateway

Every read endpoint returns an empty structure, not an error, when there is no data.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from apm import business, queries as Q, service
from apm.ingest import gateway_row, evidence_row, ts
from apm import evidence as EV
from auth.jwt_auth import verify_analyst_token, verify_admin_token
from db.db import get_async_db
from models.apm_model import ApmGatewayRequests, ApmPlans, ApmSlos, ApmTransactions
from models.security_alert_model import SecurityAlerts
from models.waf_model import WafGateways
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

apm_router = APIRouter(prefix="/apm")
apm_gateway_router = APIRouter(prefix="/waf-gateway")

Hours = Query(24, gt=0, le=720, description="window in hours")
Region = Query(None, pattern=r"^(g:[a-z_]{2,20}|c:[A-Za-z]{2})$",
               description="client region: g:<group> (india, asia, europe, north_america, south_america, africa, "
                           "oceania, antarctica, internal, unknown) or c:<ISO country>")
PLAN_TTL_HOURS = 24


def ok(data, message="ok"):
    return standard_success_response(data=data, message=message)


@apm_router.get("/filters")
async def filters(db: AsyncSession = Depends(get_async_db)):
    """Returns the agents, sites and web servers that have APM data in the last 30 days,
    for populating the console filters."""
    return ok(await service.filters(db), "apm filters")


@apm_router.get("/overview")
async def overview(hours: float = Hours, agent: Optional[str] = None, site: Optional[str] = None,
                   region: Optional[str] = Region, db: AsyncSession = Depends(get_async_db)):
    """Returns the APM overview for the last `hours`: KPIs with the previous window for
    comparison, where-the-time-goes tiers (edge, web, app, database), p95 by tier
    over time, gateway counts, sources and hints; agent and site narrow the data.
    `region` (g:<group> or c:<country>) computes KPIs, tiers and the trend for the clients
    of that region only — weighted estimates from the request samples (or the WAF gateway's
    records when there are no samples); `region` in the answer says which."""
    return ok(await service.overview(db, hours, agent or None, site or None, region or None), "apm overview")


@apm_router.get("/regions")
async def regions_(hours: float = Hours, agent: Optional[str] = None, site: Optional[str] = None,
                   db: AsyncSession = Depends(get_async_db)):
    """Returns response time per client region for the last `hours`: for each region group
    (India, Asia excl. India, Europe, North America, South America, Africa, Oceania, Internal,
    Unknown) and each country, the estimated requests, share, average, p50, p95, Apdex and
    5xx rate. Client countries come from the WAF gateway, else the server-side geo lookup
    (MaxMind GEOIP_DB_PATH or the online lookup, cached in apm_ip_geo); private addresses
    are Internal, addresses not resolved yet are Unknown (`unresolved_ips`)."""
    from apm import regions
    return ok(await regions.table(db, hours, agent or None, site or None), "apm regions")


@apm_router.get("/components")
async def components(hours: float = Hours, agent: Optional[str] = None, db: AsyncSession = Depends(get_async_db)):
    """Returns the web, app and database component tiles with their series for the last
    `hours`; agent narrows them to one host."""
    return ok(await service.components(db, hours, agent or None), "apm components")


@apm_router.get("/sql")
async def sql_detail(agent: str = Query(..., max_length=255), service: str = Query(..., max_length=255),
                     digest: str = Query(..., max_length=64), hours: int = Query(24, ge=1, le=720),
                     db: AsyncSession = Depends(get_async_db)):
    """v9.11.0: one statement of one monitored database, in full - the drill-down behind a statement in a
    request's trace. `totals`: executions, elapsed_ms, mean_ms per execution, the highest interval mean, rows
    and (Oracle) buffer_gets / disk_reads over `hours`; `series`: the same per collection interval;
    `sessions`: which database sessions ran it (program, module, client machine and process, first / last
    time, how often the agent saw it); `modules`: the same grouped by module and program (Oracle Forms: the
    form); `running`: sessions executing it in the last 90 seconds with wait event and blocker; `findings`
    of the collector; `plan_hash`. The execution plan and Kill are the existing POST /apm/plan and
    /db/kill calls. `found` is false when nothing is stored for this digest in the window."""
    from apm import trace as TR
    return ok(await TR.sql_detail(db, agent, service, digest, hours), "statement")


@apm_router.get("/component")
async def component(id: str = Query(..., max_length=600), hours: float = Hours,
                    start: Optional[str] = Query(None, alias="from", max_length=40),
                    end: Optional[str] = Query(None, alias="to", max_length=40),
                    db: AsyncSession = Depends(get_async_db)):
    """Returns one component's page (totals, histogram and time series) for the id from
    /apm/components over the last `hours`. Raises 400 for an unknown component id.
    v9.16.1: `series` has one point per step for the whole time (`buckets`, `step_seconds`) with `count`, `rps`
    (requests per second), `errors`, `errors_4xx`, `avg`, `p95` and the host's `cpu` and `mem` (percent of the
    whole machine, from the agent's capacity samples; null where no sample arrived); `host` = {cpu_avg, cpu_max,
    mem_avg, mem_max, cpu_count, memory_total_mb, memory_used_mb, last_at, samples, note}. `from` and `to` (ISO
    times, both or none) select a time - the point of a chart that was clicked: totals, routes and statements are
    then those of the selection, the charts show 15 points before and after it at one point per minute, and
    `range` = {selected, from, to, chart_from, chart_to, step_seconds} says so. Routes that differ only by
    `;jsessionid=...` are one route. Raises 400 when only one of from / to is given, when `to` is not after
    `from`, or when the selection is longer than `hours`."""
    t0, t1 = _ts(start, "from"), _ts(end, "to")
    if (t0 is None) != (t1 is None):
        raise HTTPException(400, "from and to are given together")
    if t0 is not None and (t1 <= t0 or (t1 - t0).total_seconds() > hours * 3600 + 60):
        raise HTTPException(400, "to must be after from, and the selection not longer than the hours shown")
    d = await service.component(db, id, hours, t0, t1)
    if d is None:
        raise HTTPException(400, "unknown component id")
    return ok(d, "apm component")


@apm_router.get("/client-block")
async def client_block(ip: str = Query(..., max_length=64), hours: float = Query(24, ge=1, le=720),
                       db: AsyncSession = Depends(get_async_db)):
    """v9.16.1 - what the "Block this address" box of a request's client IP shows before anything is blocked.
    Returns {ip, private, blocked, block {ip, reason, created_by, direction, scope, scope_agents, expires_at},
    denied_on_sites [{site_id, hostname}], own_machines [{agent_name, host_name}] (enrolled machines that have
    this address - blocking one of them cuts our own servers off), seen_by {web [{agent_name, server, requests,
    last_at}] (web servers whose access log has this address as the client), gateway_requests (requests the WAF
    gateways saw from it)} for the last `hours`, and waf_sites (how many protected sites a deny entry would be
    written to). Nothing is changed by this call; the block itself is POST /response/block. 400 for a text that
    is not an IP address."""
    import ipaddress
    from sqlalchemy import func
    from models.response_model import BlockedIps
    from models.waf_model import WafSites
    from waf_engine import containment
    from xdr import drill as xdrill
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        raise HTTPException(400, "not an IP address")
    ip = str(addr)
    since = Q.now() - timedelta(hours=hours)
    state = await containment.ip_block_state(db, ip)
    row = None
    if state["blocklist"]:
        row = (await db.execute(select(BlockedIps).where(BlockedIps.active.is_(True), BlockedIps.ip == state["blocklist"]["ip"]))).scalars().first()
    W, G = Q.W, Q.G
    web = (await db.execute(select(W.agent_name, W.server, func.count(), func.max(W.timestamp))
                            .where(W.timestamp >= since, W.client_ip == ip).group_by(W.agent_name, W.server)
                            .order_by(func.count().desc()).limit(20))).all()
    gw = (await db.execute(select(func.count()).where(G.timestamp >= since, G.client_ip == ip))).scalar() or 0
    sites = (await db.execute(select(func.count()).select_from(WafSites))).scalar() or 0
    return ok({"ip": ip, "private": bool(addr.is_private or addr.is_loopback or addr.is_link_local), "window_hours": hours,
               "blocked": state["blocked"],
               "block": ({"ip": row.ip, "reason": row.reason, "created_by": row.created_by, "direction": row.direction,
                          "scope": row.scope, "scope_agents": row.scope_agents or [],
                          "expires_at": Q._iso(row.expires_at) if row.expires_at else None} if row else None),
               "denied_on_sites": [{"site_id": x["site_id"], "hostname": x["hostname"]} for x in state["sites"]],
               "own_machines": [{"agent_name": a["agent_name"], "host_name": a.get("host_name")} for a in await xdrill.agents_at_ip(db, ip)],
               "seen_by": {"web": [{"agent_name": r[0], "server": r[1], "requests": int(r[2]), "last_at": Q._iso(r[3])} for r in web],
                           "gateway_requests": int(gw)},
               "waf_sites": int(sites)}, "client block state")


@apm_router.get("/slow-queries")
async def slow_queries(hours: float = Hours, agent: Optional[str] = None, engine: Optional[str] = None,
                       service_name: Optional[str] = None, limit: int = Query(15, ge=1, le=100),
                       db: AsyncSession = Depends(get_async_db)):
    """Returns the top database statements by total time grouped per agent, engine and
    service for the last `hours`, plus the database sources; agent, engine and
    service_name filter the groups and limit caps statements per service."""
    since = Q.now() - timedelta(hours=hours)
    services = None
    if agent:
        d = await Q.directory(db)
        services = Q.services_for(await Q.db_links(db, since, d), agent)
    rows = await Q.top_statements(db, since, services=services, engine=engine, service=service_name,
                                  limit_per_service=limit)
    groups: dict[tuple, dict] = {}
    for r in rows:
        k = (r["agent_name"], r["engine"], r["service_name"])
        g = groups.setdefault(k, {"key": "|".join(k), "agent_name": k[0], "engine": k[1], "service_name": k[2],
                                  "label": f"{service.ENGINE_LABEL.get(k[1], k[1])} · {k[2]}", "total_ms": 0.0,
                                  "rows": []})
        g["rows"].append(r)
        g["total_ms"] += r["total_ms"]
    out = sorted(groups.values(), key=lambda g: -g["total_ms"])
    srcs = [s for s in await Q.sources(db, None) if s["kind"] == "db"]
    return ok({"window_hours": hours, "engines": out, "sources": srcs}, "slow queries")


@apm_router.get("/requests")
async def requests_(hours: float = Query(1, gt=0, le=720), mode: str = Query("all", pattern="^(all|live|completed)$"),
                    ip: Optional[str] = None, q: Optional[str] = Query(None, max_length=200),
                    status: Optional[str] = Query(None, max_length=8), stage: Optional[str] = Query(None, max_length=16),
                    web: Optional[str] = Query(None, max_length=300), site: Optional[str] = None,
                    agent: Optional[str] = None, limit: int = Query(200, ge=1, le=1000),
                    order: str = Query("recent", pattern="^(recent|slowest)$"), region: Optional[str] = Region,
                    from_: Optional[str] = Query(None, alias="from", max_length=40, description="ISO time: requests finished at or after it"),
                    to: Optional[str] = Query(None, max_length=40, description="ISO time: requests finished before it"),
                    db: AsyncSession = Depends(get_async_db)):
    """Lists the request flow for the last `hours` (default 1) with totals, distinct IPs
    and client summaries; mode selects all, live or completed requests, and ip, q,
    status, stage, web, site, agent and region (g:<group> / c:<country>) filter them,
    with order recent or slowest. Each request carries its client country / region and
    `hops`: per hop (net, waf, web, app, db) whether it was measured, reached but not
    timed, or not on the path — with the reason and the setup-guide anchor that fixes it.
    `from` / `to` (ISO times, v9.8.0) narrow the list to one time range - the console sends them when a
    point of a chart is clicked; `order=slowest&limit=10` is the top 10 slowest requests."""
    start, end = _ts(from_, "from"), _ts(to, "to")
    if start and end and end <= start:
        raise HTTPException(400, "to must be after from")
    return ok(await service.requests_list(db, hours, mode, ip or None, q or None, status or None, stage or None,
                                          web or None, site or None, agent or None, limit, order, region or None,
                                          start, end),
              "requests")


def _ts(v: Optional[str], name: str):
    if not v:
        return None
    from datetime import datetime, timezone
    try:
        d = datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(400, f"{name} is not an ISO time")
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


@apm_router.get("/request")
async def request_detail(key: str = Query(..., max_length=120), db: AsyncSession = Depends(get_async_db)):
    """Returns one request joined across WAF gateway, web server, app and database hops
    by its key (rid:, web:, gw: or live:), with `hops` (per hop: measured / reached but not
    timed / not on the path, the reason and the setup-guide anchor), the app server's own
    time when its access log recorded the request (app.measured_ms) and the web server's
    health-record service name for the engine page (web.engine_service). Raises 404 when
    the request is no longer in the retained samples.
    v9.10.0: `db.session_sql` = the statements of the database session(s) that served the request
    {match: ecid | client | time | none, note, sessions: [{session_id, user_name, program, module, client_addr,
    client_pid, statements: [{at, offset_ms, digest, statement, mean_ms}]}]} - `match` says how surely they are
    this request's; `db.statements` leaves out the database's own and monitoring statements
    (`statements_internal` counts them); `trace` = the hops on one time axis (`spans`: key, label, start_ms,
    ms) with the statements (`sql`); `advice` = [{area, title, why, do: [...]}], what this request's numbers
    point to."""
    d = await service.request_detail(db, key)
    if d is None:
        raise HTTPException(404, "request not found (samples are kept for the retention period)")
    return ok(d, "request")


@apm_router.get("/requests/{request_id}/evidence")
async def request_evidence(request_id: str, component: Optional[str] = Query(None, pattern="^(waf|web|app|db)$"),
                           db: AsyncSession = Depends(get_async_db)):
    """Log lines behind each hop of one request + a reason derived only from the data.
    `request_id` may also be a request key (rid:/web:/gw:/live:) for requests without an id."""
    key = request_id if ":" in request_id else f"rid:{request_id}"
    d = await EV.request_evidence(db, key[:120], (component,) if component else EV.COMPONENTS)
    if d is None:
        raise HTTPException(404, "request not found")
    return ok(d, "request evidence")


# ── execution plans ─────────────────────────────────────────────────────────
class PlanRequest(BaseModel):
    agent_name: str = Field(max_length=255)
    engine: str = Field(max_length=16)
    service_name: str = Field(max_length=255)
    digest: Optional[str] = Field(None, max_length=64)
    statement: Optional[str] = Field(None, max_length=4000)
    db_name: Optional[str] = Field(None, max_length=128)
    child_number: Optional[int] = None
    ns: Optional[str] = Field(None, max_length=255)
    refresh: bool = False


def plan_key(b: PlanRequest) -> str:
    ident = b.digest or b.statement or ""
    return hashlib.sha256("\x1f".join([b.agent_name, b.engine, b.service_name, b.db_name or "", ident])
                          .encode()).hexdigest()[:64]


@apm_router.post("/plan")
async def plan(body: PlanRequest, request: Request, db: AsyncSession = Depends(get_async_db),
               user: dict = Depends(verify_analyst_token)):
    """Returns the execution plan of a database statement: a plan cached within 24 h
    is reused unless refresh=true, otherwise the agent runs it via the apm_explain
    MQTT command and the result is stored. Every call is audited. Raises 400 without
    digest or statement and 504 when the agent does not answer."""
    if not (body.digest or body.statement):
        raise HTTPException(400, "digest or statement is required")
    key = plan_key(body)
    if not body.refresh:
        cached = (await db.execute(select(ApmPlans).where(
            ApmPlans.plan_key == key, ApmPlans.created_at >= Q.now() - timedelta(hours=PLAN_TTL_HOURS))
            .order_by(ApmPlans.created_at.desc()).limit(1))).scalars().first()
        if cached is not None:
            await audit(db, request, action="apm.explain", actor=user, target_type="db_statement",
                        target_id=f"{body.agent_name}/{body.service_name}/{body.digest or key[:12]}",
                        detail={"engine": body.engine, "cached": True})
            return ok({"ok": True, "cached": True, "fetched_at": cached.created_at.isoformat(),
                       "requested_by": cached.requested_by, **(cached.plan or {})}, "cached plan")
    from utils.mqtt_utils import mqtt_request
    args = {"engine": body.engine, "service_name": body.service_name, "digest": body.digest,
            "statement": body.statement, "db_name": body.db_name, "child_number": body.child_number, "ns": body.ns}
    try:
        resp = await mqtt_request(agent_name=body.agent_name, command="apm_explain", args=args, timeout=30.0)
    except HTTPException as e:
        await audit(db, request, action="apm.explain", actor=user, target_type="db_statement",
                    target_id=f"{body.agent_name}/{body.service_name}", outcome="failure",
                    detail={"engine": body.engine, "error": str(e.detail)[:200]})
        raise
    result = (resp or {}).get("result") if isinstance(resp, dict) else None
    if resp is None or result is None:
        await audit(db, request, action="apm.explain", actor=user, target_type="db_statement",
                    target_id=f"{body.agent_name}/{body.service_name}", outcome="failure",
                    detail={"engine": body.engine, "error": "agent did not answer"})
        raise HTTPException(504, f"agent {body.agent_name} did not answer (is it online?)")
    if not result.get("success"):
        await audit(db, request, action="apm.explain", actor=user, target_type="db_statement",
                    target_id=f"{body.agent_name}/{body.service_name}", outcome="failure",
                    detail={"engine": body.engine, "error": str(result.get("error"))[:200]})
        return ok({"ok": False, "error": result.get("error"), "hint": result.get("hint")}, "plan not available")
    plan_data = {k: result.get(k) for k in ("tree", "raw", "command", "notes", "engine", "child_number", "statement")}
    db.add(ApmPlans(agent_name=body.agent_name, engine=body.engine, service_name=body.service_name, plan_key=key,
                    digest=body.digest, statement=body.statement, plan=plan_data,
                    requested_by=user.get("email") or user.get("sub")))
    await db.commit()
    await audit(db, request, action="apm.explain", actor=user, target_type="db_statement",
                target_id=f"{body.agent_name}/{body.service_name}/{body.digest or key[:12]}",
                detail={"engine": body.engine, "cached": False})
    return ok({"ok": True, "cached": False, "fetched_at": Q.now().isoformat(),
               "requested_by": user.get("email"), **plan_data}, "plan")


# ── service map, SLOs, transactions, capacity, anomalies ────────────────────
@apm_router.get("/service-map")
async def service_map(hours: float = Hours, db: AsyncSession = Depends(get_async_db)):
    """Returns the service map (nodes and edges for gateways, web servers, app servers
    and databases with health, rps, p95 and error rate) derived from traffic observed
    in the last `hours`."""
    return ok(await service.service_map(db, hours), "service map")


class SloIn(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    kind: str = Field(pattern="^(availability|latency|db_latency)$")
    site: Optional[str] = Field(None, max_length=255)
    path_pattern: Optional[str] = Field(None, max_length=255, pattern=r"^[/*][A-Za-z0-9_./*{}~%\-]*$")
    agent_name: Optional[str] = Field(None, max_length=255)
    service_name: Optional[str] = Field(None, max_length=255)
    threshold_ms: Optional[float] = Field(None, gt=0, le=600000)
    target_pct: float = Field(99.0, gt=50, lt=100)
    window_days: int = Field(30, ge=1, le=90)
    enabled: bool = True


def _check_slo(b: SloIn):
    if b.kind in ("latency", "db_latency") and not b.threshold_ms:
        raise HTTPException(400, "a latency SLO needs threshold_ms")
    if b.kind == "db_latency" and not b.service_name:
        raise HTTPException(400, "a database SLO needs service_name")


@apm_router.get("/slos")
async def slos(db: AsyncSession = Depends(get_async_db)):
    """Lists every SLO with its current status (compliance, error budget) or state
    disabled when it is switched off."""
    return ok(await business.list_slos(db), "slos")


@apm_router.post("/slos", status_code=201)
async def create_slo(body: SloIn, request: Request, db: AsyncSession = Depends(get_async_db),
                     user: dict = Depends(verify_analyst_token)):
    """Creates an SLO and returns its computed status; writes an audit entry. Raises 400
    when a latency SLO lacks threshold_ms or a database SLO lacks service_name."""
    _check_slo(body)
    s = ApmSlos(**body.model_dump(), created_by=user.get("email"))
    db.add(s)
    await db.commit()
    await audit(db, request, action="apm.slo.create", actor=user, target_type="apm_slo", target_id=s.id,
                detail=body.model_dump())
    return ok(await business.slo_status(db, s), "slo created")


@apm_router.put("/slos/{sid}")
async def update_slo(sid: int, body: SloIn, request: Request, db: AsyncSession = Depends(get_async_db),
                     user: dict = Depends(verify_analyst_token)):
    """Replaces every field of an SLO from the body and returns its computed status;
    writes an audit entry. Raises 404 when the SLO is unknown and 400 on an invalid
    definition."""
    _check_slo(body)
    s = await db.get(ApmSlos, sid)
    if s is None:
        raise HTTPException(404, "slo not found")
    for k, v in body.model_dump().items():
        setattr(s, k, v)
    await db.commit()
    await audit(db, request, action="apm.slo.update", actor=user, target_type="apm_slo", target_id=sid,
                detail=body.model_dump())
    return ok(await business.slo_status(db, s), "slo updated")


@apm_router.delete("/slos/{sid}")
async def delete_slo(sid: int, request: Request, db: AsyncSession = Depends(get_async_db),
                     user: dict = Depends(verify_analyst_token)):
    """Deletes an SLO and writes an audit entry. Raises 404 when the SLO is unknown."""
    s = await db.get(ApmSlos, sid)
    if s is None:
        raise HTTPException(404, "slo not found")
    await db.delete(s)
    await db.commit()
    await audit(db, request, action="apm.slo.delete", actor=user, target_type="apm_slo", target_id=sid)
    return ok({"id": sid}, "slo deleted")


class TxIn(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    pattern: str = Field(min_length=1, max_length=255, pattern=r"^[/*][A-Za-z0-9_./*{}~%\-]*$")
    site: Optional[str] = Field(None, max_length=255)
    method: Optional[str] = Field(None, pattern="^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$")


@apm_router.get("/transactions")
async def transactions(hours: float = Hours, db: AsyncSession = Depends(get_async_db)):
    """Returns every business transaction with its traffic statistics for the last
    `hours`, plus up to eight discovered routes that cost the most time and no
    transaction covers yet."""
    return ok(await business.transactions(db, hours), "business transactions")


@apm_router.post("/transactions", status_code=201)
async def create_tx(body: TxIn, request: Request, db: AsyncSession = Depends(get_async_db),
                    user: dict = Depends(verify_analyst_token)):
    """Creates a business transaction (name, route pattern, optional site and method)
    and writes an audit entry. Raises 409 when a transaction with that name exists."""
    if (await db.execute(select(ApmTransactions).where(ApmTransactions.name == body.name))).scalars().first():
        raise HTTPException(409, "a transaction with this name exists")
    t = ApmTransactions(**body.model_dump(), created_by=user.get("email"))
    db.add(t)
    await db.commit()
    await audit(db, request, action="apm.transaction.create", actor=user, target_type="apm_transaction",
                target_id=t.id, detail=body.model_dump())
    return ok(business.tx_dict(t), "transaction created")


@apm_router.delete("/transactions/{tid}")
async def delete_tx(tid: int, request: Request, db: AsyncSession = Depends(get_async_db),
                    user: dict = Depends(verify_analyst_token)):
    """Deletes a business transaction and writes an audit entry. Raises 404 when the
    transaction is unknown."""
    t = await db.get(ApmTransactions, tid)
    if t is None:
        raise HTTPException(404, "transaction not found")
    await db.delete(t)
    await db.commit()
    await audit(db, request, action="apm.transaction.delete", actor=user, target_type="apm_transaction", target_id=tid)
    return ok({"id": tid}, "transaction deleted")


@apm_router.get("/capacity")
async def capacity(days: int = Query(30, ge=7, le=365), db: AsyncSession = Depends(get_async_db)):
    """Returns a linear capacity forecast for each component APM knows about and the p95
    latency trend per web server over the last `days` (default 30, 7 to 365)."""
    return ok(await business.capacity(db, days), "capacity forecast")


@apm_router.get("/anomalies")
async def anomalies(z: float = Query(3.0, ge=1.0, le=10.0), db: AsyncSession = Depends(get_async_db)):
    """Returns metrics whose last complete hour deviates from their 7-day hour-of-day
    baseline by at least z standard deviations (default 3), up to 30 rows."""
    return ok(await business.anomalies(db, z), "anomalies")


@apm_router.get("/alerts")
async def alerts(hours: float = Hours, db: AsyncSession = Depends(get_async_db)):
    """Lists up to 100 alerts raised by the APM-* detection rules in the last `hours`,
    newest first."""
    since = Q.now() - timedelta(hours=hours)
    rows = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id.like("APM-%"),
                                                          SecurityAlerts.last_seen >= since)
                             .order_by(SecurityAlerts.last_seen.desc()).limit(100))).scalars().all()
    return ok([{"id": a.id, "rule_id": a.rule_id, "severity": a.severity, "agent_name": a.agent_name,
                "entity": a.entity, "detail": a.detail, "count": a.event_count, "status": a.status,
                "first_seen": a.first_seen.isoformat() if a.first_seen else None,
                "last_seen": a.last_seen.isoformat() if a.last_seen else None} for a in rows], "apm alerts")


@apm_router.get("/setup")
async def setup_guide(agent: Optional[str] = None, db: AsyncSession = Depends(get_async_db)):
    """Returns the APM setup guide: every component an agent reported (web logs, app servers,
    databases, WAF gateways) with what it records now (log path, log format, the configuration
    file and block holding the access_log, which timing / request-id fields are present or
    missing, OS and version), a state (green / amber / red / grey), and the exact changes for its
    OS family — what to add, where, how to validate and reload, and how to confirm; plus
    reference guides for every supported component on Oracle Linux / RHEL, Debian / Ubuntu and
    Windows. `agent` narrows the detected components to one host."""
    from apm import setup as SETUP
    return ok(await SETUP.build(db, agent or None), "apm setup guide")


@apm_router.get("/sources")
async def sources(agent: Optional[str] = None, db: AsyncSession = Depends(get_async_db)):
    """Lists what each APM collector can see (kind, engine, status, hint) and what to
    enable; agent narrows it to one host."""
    return ok(await Q.sources(db, agent or None), "apm sources")


# ── v9.1: one-click setup, kill / cancel sessions, Forms & Reports ───────────
class ConfigureIn(BaseModel):
    agent_name: str = Field(max_length=255)
    component: str = Field(pattern="^(nginx|apache|tomcat|wildfly|jboss|weblogic|postgresql|mysql|mariadb|mongodb|oracle|wls_domain|iis)$")
    action: str = Field("preview", pattern="^(preview|apply)$")
    service_name: Optional[str] = Field(None, max_length=255)
    file: Optional[str] = Field(None, max_length=1024)
    reload: bool = False
    admin_user: Optional[str] = Field(None, max_length=255)        # v9.6.8, wls_domain: an Administrators user for this call only
    admin_password: Optional[str] = Field(None, max_length=1024)
    servers: Optional[List[str]] = Field(None, max_length=200)     # v9.6.9, wls_domain apply: only these servers in this step
    ohs: Optional[bool] = None                                     # v9.6.9, wls_domain apply: false = leave Oracle HTTP Server
    sites: Optional[List[str]] = Field(None, max_length=500)       # v9.9.0, iis: only these sites
    request_id: Optional[bool] = None                              # v9.9.0, iis: also log the X-Request-ID header (custom field)

    def scope(self) -> dict:
        out = {}
        if self.component == "wls_domain" and self.action == "apply":
            if self.servers is not None:
                out["servers"] = [str(n)[:255] for n in self.servers]
            if self.ohs is not None:
                out["ohs"] = bool(self.ohs)
        if self.component == "iis":
            if self.sites is not None:
                out["sites"] = [str(n)[:255] for n in self.sites]
            if self.request_id is not None:
                out["request_id"] = bool(self.request_id)
        return out

    def admin(self) -> Optional[dict]:
        return {"user": self.admin_user.strip(), "password": self.admin_password or ""} if (self.admin_user or "").strip() else None


@apm_router.post("/configure")
async def configure(body: ConfigureIn, request: Request, db: AsyncSession = Depends(get_async_db),
                    user: dict = Depends(verify_admin_token)):
    """One-click APM setup through the agent (`apm_configure`): action preview returns the
    configuration file the agent found and the unified diff of what it would change, nothing
    is written; action apply backs the file up (<file>.guardlynx-<timestamp>.bak), writes the
    change, runs the component's syntax test (a failed test restores the backup at once) and,
    only with reload=true, reloads / activates it (nginx, Apache, pg_reload_conf + CREATE
    EXTENSION, performance_schema consumers, setProfilingLevel). Every apply is recorded in the
    change log with its backup path (Rollback) and audited; admin only. Raises 504 when the
    agent does not answer. v9.5.2: component also takes tomcat, wildfly and jboss; `file` is the
    main configuration file on the agent's machine (Linux, Windows or Unix path) when the agent
    did not find it itself - the answer then lists `candidates`; a change that spans several
    files (nginx sites, Apache virtual hosts) returns them in `files`, each with its backup.
    v9.6.8: component `wls_domain` sets up a whole WebLogic domain with the WebLogic sign-in saved for the
    agent (`service_name`): every server's HTTP access log gets the extended format with time-taken through
    the Administration Server's REST API (one edit session, activated; config.xml is not edited by hand, no
    server is restarted), and Oracle HTTP Server on the same machine gets the Apache change in the copy it
    runs with and in its master copy. The answer lists `components` (each server and system component with
    its state), `restart_servers` (the servers WebLogic says must restart) and `needs_admin` when the saved
    user may not change the configuration: send `admin_user` + `admin_password` (a user in Administrators)
    with the call - they go to the agent for that call only and are never stored, logged or audited.
    v9.6.9: a `wls_domain` apply can be done in steps: `servers` (a list of server names) changes only those
    servers, `ohs` false leaves Oracle HTTP Server alone; what was not ticked is returned in `left` and is
    offered again at the next preview. Each step is its own entry in the change list with its own Rollback.
    v9.9.0: component `iis` sets up Microsoft IIS on a Windows agent through IIS's own appcmd.exe: every site
    (or only `sites`) gets the W3C log format with Time taken - missing fields are added, none removed - after
    an IIS restore point; `request_id` true also logs the X-Request-ID request header as a custom field
    (IIS 8.5+). `components` lists each site with its fields and whether it is `ok`. IIS applies the change at
    once, nothing is restarted; Rollback puts the earlier values back."""
    from apm import configure as CF
    if body.action == "preview":
        res = await CF.preview(body.agent_name, body.component, body.service_name, body.file, body.admin(), body.scope())
        await audit(db, request, action="apm.configure.preview", actor=user, target_type="agent",
                    target_id=body.agent_name, detail={"component": body.component, "file": res.get("file")})
        return ok(res, "configuration preview")
    res = await CF.apply(db, body.agent_name, body.component, body.service_name, body.file, body.reload,
                         user.get("email") or user.get("sub"), body.admin(), body.scope())
    await audit(db, request, action="apm.configure.apply", actor=user, target_type="agent", target_id=body.agent_name,
                outcome="success" if res.get("success") else "failure",
                detail={"component": body.component, "file": res.get("file"), "backup": res.get("backup_path"),
                        "status": res.get("status"), "reload": body.reload, "error": res.get("error")})
    return ok(res, "configuration applied" if res.get("success") else "configuration not applied")


@apm_router.get("/configure/changes")
async def configure_changes(agent: Optional[str] = None, component: Optional[str] = None,
                            limit: int = Query(100, ge=1, le=500), db: AsyncSession = Depends(get_async_db)):
    """Lists the configuration changes made through one-click setup, newest first: agent,
    component, file, backup path, diff, notes, status (applied / applied_not_reloaded /
    applied_restart_required / failed_restored / rolled_back / failed), syntax-test result,
    who applied it and whether its backup can still be restored."""
    from apm import configure as CF
    return ok({"changes": await CF.changes(db, agent or None, component or None, limit)}, "configuration changes")


class RollbackIn(BaseModel):
    reload: bool = False
    admin_user: Optional[str] = Field(None, max_length=255)        # v9.6.8: a WebLogic domain change is put back by an administrator
    admin_password: Optional[str] = Field(None, max_length=1024)


@apm_router.post("/configure/changes/{change_id}/rollback")
async def configure_rollback(change_id: int, body: RollbackIn, request: Request, db: AsyncSession = Depends(get_async_db),
                             user: dict = Depends(verify_admin_token)):
    """Restores the backup of one configuration change through the agent (the current file is
    kept as <file>.guardlynx-<timestamp>.rollback.bak), runs the syntax test and reloads when
    reload=true; admin only, audited. Raises 404 for an unknown change, 409 when there is no
    backup to restore and 504 when the agent does not answer. v9.6.8: a `wls_domain` change puts the
    earlier access-log settings back through the Administration Server (and the Oracle HTTP Server files);
    `admin_user` + `admin_password` as on POST /apm/configure, never stored."""
    from apm import configure as CF
    admin = {"user": body.admin_user.strip(), "password": body.admin_password or ""} if (body.admin_user or "").strip() else None
    res = await CF.rollback(db, change_id, body.reload, user.get("email") or user.get("sub"), admin)
    await audit(db, request, action="apm.configure.rollback", actor=user, target_type="apm_config_change",
                target_id=change_id, outcome="success" if res.get("success") else "failure",
                detail={"agent": res.get("agent_name"), "component": res.get("component"), "file": res.get("file"),
                        "backup": res.get("backup_path"), "error": res.get("error")})
    return ok(res, "rolled back" if res.get("success") else "rollback failed")


@apm_router.get("/db/sessions")
async def db_sessions(agent_name: str = Query(..., max_length=255), service_name: str = Query(..., max_length=255),
                      digest: Optional[str] = Query(None, max_length=64), statement: Optional[str] = Query(None, max_length=4000),
                      fresh: bool = True, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_analyst_token)):
    """Returns the sessions running right now on one monitored database (fresh from the agent's
    `apm_live` command when fresh=true, else the stored snapshot of the last 60 s), narrowed to
    one statement by digest or normalised statement text — what the console lists before
    "Kill the sessions running this statement". `source` says where the rows came from and
    `error` why the agent could not answer."""
    from apm import configure as CF
    return ok(await CF.live_sessions(db, agent_name, service_name, digest or None, statement or None, fresh), "db sessions")


class KillIn(BaseModel):
    agent_name: str = Field(max_length=255)
    engine: str = Field(pattern="^(oracle|postgresql|mysql|mariadb|mongodb)$")
    service_name: str = Field(max_length=255)
    session_id: str = Field(min_length=1, max_length=80)
    mode: str = Field("kill", pattern="^(kill|cancel)$")
    reason: Optional[str] = Field(None, max_length=400)


@apm_router.post("/db/kill-session")
async def db_kill_session(body: KillIn, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_admin_token)):
    """Ends one database session (mode kill: ALTER SYSTEM KILL SESSION … IMMEDIATE /
    pg_terminate_backend / KILL id / killOp) or cancels its running statement (mode cancel:
    ALTER SYSTEM CANCEL SQL / pg_cancel_backend / KILL QUERY) through the agent's
    `db_kill_session` command, with the inspector's own credential. Admin only; every call is
    audited with the session id and the reason. When the database refuses, `hint` carries the
    exact GRANT the monitoring user needs. Raises 504 when the agent does not answer."""
    from apm import configure as CF
    try:
        res = await CF.kill_session(body.agent_name, body.engine, body.service_name, body.session_id, body.mode)
    except HTTPException as e:
        await audit(db, request, action=f"apm.db.{body.mode}_session", actor=user, target_type="db_session",
                    target_id=f"{body.agent_name}/{body.service_name}/{body.session_id}", outcome="failure",
                    detail={"engine": body.engine, "error": str(e.detail)[:200], "reason": body.reason})
        raise
    await audit(db, request, action=f"apm.db.{body.mode}_session", actor=user, target_type="db_session",
                target_id=f"{body.agent_name}/{body.service_name}/{body.session_id}",
                outcome="success" if res.get("success") else "failure",
                detail={"engine": body.engine, "command": res.get("command"), "error": res.get("error"),
                        "hint": res.get("hint"), "reason": body.reason})
    return ok(res, "session ended" if res.get("success") else "not done")


@apm_router.get("/forms")
async def forms(hours: float = Hours, agent: Optional[str] = None, db: AsyncSession = Depends(get_async_db)):
    """Returns Oracle Forms & Reports monitoring per agent for the last `hours`: the latest
    sample (Forms sessions with CPU / memory per runtime and per user, Reports Server jobs
    running / queued / failed / finished and engines) and the session / queue series for the
    chart; `agent` narrows it to one host. Empty `agents` when no agent runs frmweb / rwserver."""
    from apm import forms as F
    return ok(await F.overview(db, hours, agent or None), "forms & reports")


@apm_router.get("/weblogic")
async def weblogic(hours: float = Hours, agent: Optional[str] = None, db: AsyncSession = Depends(get_async_db)):
    """v9.7.0: the WebLogic dashboard of one agent for the last `hours`. Returns `agents` (every agent that
    runs WebLogic; `agent` picks one, the first otherwise) and for it: `health` (latest reading of each
    WebLogic sign-in: state, version, heap, threads incl. hogging / stuck, JDBC data sources, deployments,
    findings) with `health_series`; `requests` from WebLogic's own access logs (`total`, per `servers`,
    `series`, the `routes` that took most time, the latest slow / failed `samples`); `logs` (state of every
    access log with what to do when it has no request time, and the Error / Critical / STUCK lines of the
    WebLogic server logs with counts per message code). `hint` says in words why a part is empty. Read-only."""
    from apm import weblogic as WL
    return ok(await WL.dashboard(db, hours, agent or None), "weblogic")


class WlsControlIn(BaseModel):
    agent_name: str = Field(max_length=255)
    server: str = Field(min_length=1, max_length=255)
    action: str = Field(pattern="^(start|stop|force_stop|restart)$")
    kind: str = Field("server", pattern="^(server|component)$")     # v9.11.0: component = Oracle HTTP Server
    acknowledged: bool = False                                      # v9.11.0: the person ticked "I understand ..."
    service_name: Optional[str] = Field(None, max_length=255)
    admin_user: Optional[str] = Field(None, max_length=255)         # an Operators / Administrators user for this action only
    admin_password: Optional[str] = Field(None, max_length=1024)

    def admin(self) -> Optional[dict]:
        return {"user": self.admin_user.strip(), "password": self.admin_password or ""} if (self.admin_user or "").strip() else None


class ExplainIn(BaseModel):
    text: str = Field(min_length=1, max_length=20000)


@apm_router.get("/weblogic/servers")
async def weblogic_servers(agent: str = Query(..., max_length=255), service_name: Optional[str] = Query(None, max_length=255)):
    """v9.8.0: the servers of the WebLogic domain as its Administration Server reports them now, asked
    through the agent (`wls_control`, action status) with the WebLogic sign-in saved for it
    (`service_name`; the only one when left out). `servers`: name, state (RUNNING, SHUTDOWN, STARTING,
    FAILED_NOT_RESTARTABLE ...), health, machine, port, `admin` for the Administration Server,
    `restart_required`, and `can` - the actions offered for it now. `jobs`: the start / stop / restart
    actions of this agent session, newest first, each with its steps; a failed one carries `error`,
    `task_error` (WebLogic's own text), `lines` (the error lines the agent read in the server's output and
    Node Manager's log) and `diagnosis` {exact, explanations: [{code, title, cause, fix}]}. When the
    Administration Server cannot be asked, `success` is false with `error`, `hint` and a `diagnosis`.
    Raises 504 when the agent does not answer."""
    from apm import wls_control as WC
    return ok(await WC.status(agent, service_name or None), "weblogic servers")


@apm_router.post("/weblogic/control")
async def weblogic_control(body: WlsControlIn, request: Request, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_admin_token)):
    """v9.8.0: start, stop (graceful), force_stop or restart one server of a WebLogic domain through its
    Administration Server (REST serverLifeCycleRuntimes, the calls the Administration Console makes; start
    needs Node Manager on the server's machine). The agent answers at once with the `job`; follow it with
    GET /apm/weblogic/servers. restart = stop, wait for SHUTDOWN, start, wait for RUNNING. The
    Administration Server itself is refused (`refused: admin_server`), as is a second action on a server
    that still has one running (`refused: busy`). When the saved WebLogic user may not control servers the
    job fails with `needs_admin`: send `admin_user` + `admin_password` (group Operators or Administrators)
    with the call - they are used for this action only and are never stored, logged or audited.
    Admin only; audited with server, action and outcome.
    v9.11.0: `kind: "component"` controls a system component of the domain - Oracle HTTP Server (start, stop,
    restart; `components` in GET /apm/weblogic/servers lists them with their state). stop, force_stop and
    restart need `acknowledged: true` (the console's tick box "I understand that users are disconnected"),
    400 without it; the acknowledgement is recorded in the audit entry."""
    from apm import wls_control as WC
    if body.action != "start" and not body.acknowledged:            # v9.11.0: stopping needs an explicit acknowledgement
        raise HTTPException(400, "acknowledged must be true: stopping or restarting disconnects the users of that server")
    res = await WC.control(body.agent_name, body.service_name, body.server.strip(), body.action,
                           user.get("email") or user.get("sub"), body.admin(), body.kind)
    await audit(db, request, action=f"apm.weblogic.{body.action}", actor=user, target_type="agent", target_id=body.agent_name,
                outcome="success" if res.get("success") else "failure",
                detail={"server": body.server, "kind": body.kind, "acknowledged": body.acknowledged, "service_name": body.service_name,
                        "job": (res.get("job") or {}).get("id"),
                        "error": res.get("error")})
    return ok(res, f"{body.action} requested" if res.get("success") else f"{body.action} not started")


class ThreadDumpIn(BaseModel):
    agent_name: str = Field(max_length=255)
    server: str = Field(min_length=1, max_length=255)
    service_name: Optional[str] = Field(None, max_length=255)
    raw: bool = False
    threads: Optional[List[str]] = Field(None, max_length=200)
    admin_user: Optional[str] = Field(None, max_length=255)
    admin_password: Optional[str] = Field(None, max_length=1024)

    def admin(self) -> Optional[dict]:
        return {"user": self.admin_user.strip(), "password": self.admin_password or ""} if (self.admin_user or "").strip() else None


@apm_router.get("/weblogic/report")
async def weblogic_report(agent: Optional[str] = Query(None, max_length=255), hours: int = Query(24, ge=1, le=744),
                          format: str = Query("json", pattern="^(json|pdf)$"), db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_analyst_token)):
    """v9.12.0: the WebLogic operations report for a period, now (the report the scheduler mails): per
    WebLogic machine `status` (Healthy | Needs attention | Critical) and `score` (0-100) with `score_why`,
    `availability` {pct, target_pct, met, services: [{service_name, pct, outages, restarts, readings}]},
    `capacity` {heap_avg, heap_max, threads_max, ds_waiting_max}, `trend` (requests, failed, average per day -
    per hour up to 48 h), `busiest`, `recommendations` [{title, why, do}], `operations` (who started /
    stopped / restarted / dumped what, from the audit log), and the 9.11.0 parts: attention, servers,
    requests, slowest, codes, alerts. `summary` holds the overall status and the figures across machines.
    `format=pdf` returns the PDF file instead. `agent` narrows to one machine; `hours` 1-744."""
    from apm import wls_report as WR
    rep = await WR.build_report(db, hours, agent or None)
    if format == "pdf":
        from fastapi.responses import Response
        stamp = rep["generated_at"][:10]
        return Response(WR.build_pdf(rep), media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="guardlynx-weblogic-{stamp}.pdf"'})
    return ok(rep, "weblogic report")


class WlsCustomAlertIn(BaseModel):
    name: str = Field(max_length=120)
    kind: str = Field(description="log_text | slow_request | http_errors | heap")
    enabled: bool = True
    agent_name: Optional[str] = Field(None, max_length=255, description="one WebLogic machine; absent = every one")
    match: Optional[str] = Field(None, max_length=300)
    threshold: Optional[float] = None
    min_count: Optional[int] = 1
    window_minutes: Optional[int] = 5
    severity: Optional[int] = 3
    note: Optional[str] = Field(None, max_length=2000)


def _wls_custom_out(a, last=None) -> dict:
    from detections import wls_custom as WCU
    return {"id": a.id, "name": a.name, "kind": a.kind, "enabled": a.enabled, "agent_name": a.agent_name, "match": a.match,
            "threshold": a.threshold, "min_count": a.min_count, "window_minutes": a.window_minutes, "severity": a.severity,
            "note": a.note, "rule_id": f"WLS-CUSTOM-{a.id}", "sentence": WCU.describe(a), "updated_by": a.updated_by,
            "last_raised": last.isoformat() if last else None}


@apm_router.get("/weblogic/custom-alerts")
async def wls_custom_alerts(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_analyst_token)):
    """v9.14.0: the WebLogic alerts a person defined, each with its `sentence` (what raises it), its rule id
    WLS-CUSTOM-<id> and when it was last raised; `kinds` describes the four kinds (log_text, slow_request,
    http_errors, heap) with their unit; `immediate` tells how soon alerts are checked: the WebLogic rules,
    built-in and custom, run the moment an agent's WebLogic data arrives (at most every `gap_s` seconds)
    and again with every sweep."""
    from sqlalchemy import func as _f, select as _s
    from detections import wls_custom as WCU
    from models.security_alert_model import SecurityAlerts
    from models.wls_alert_model import ApmWlsCustomAlerts as C
    rows = (await db.execute(_s(C).order_by(C.name))).scalars().all()
    last = dict((await db.execute(_s(SecurityAlerts.rule_id, _f.max(SecurityAlerts.last_seen)).where(SecurityAlerts.rule_id.like("WLS-CUSTOM-%"))
                                  .group_by(SecurityAlerts.rule_id))).all()) if rows else {}
    return ok({"alerts": [_wls_custom_out(a, last.get(f"WLS-CUSTOM-{a.id}")) for a in rows], "kinds": WCU.KINDS,
               "immediate": {"gap_s": WCU.POKE_GAP_S, "checks_run": WCU._poke["runs"], "last_error": WCU._poke["last_error"]}}, "custom alerts")


@apm_router.post("/weblogic/custom-alerts", status_code=201)
async def wls_custom_alert_create(body: WlsCustomAlertIn, request: Request, db: AsyncSession = Depends(get_async_db),
                                  user: dict = Depends(verify_admin_token)):
    """v9.14.0: creates a WebLogic alert. kind log_text needs `match` (text or a BEA code, 3 characters or
    more) and raises at `threshold` lines; slow_request raises when `min_count` requests took `threshold` ms
    or longer (`match` = part of the path, optional); http_errors at `threshold` answers with 5xx; heap at
    `threshold` percent. `window_minutes` 1-1440, `severity` 1-5, `note` = what to do (put into the alert).
    Admin only; audited. Raises 400 with the reason for an invalid field."""
    from detections import wls_custom as WCU
    from models.wls_alert_model import ApmWlsCustomAlerts as C
    try:
        v = WCU.validate(body.model_dump())
    except ValueError as e:
        raise HTTPException(400, str(e))
    who = str(user.get("email") or user.get("sub") or "")[:255]
    a = C(**v, created_by=who, updated_by=who)
    db.add(a)
    await db.flush()
    await audit(db, request, action="apm.weblogic.custom_alert.create", actor=user, target_type="wls_custom_alert", target_id=a.id,
                detail={k: v[k] for k in ("name", "kind", "match", "threshold", "window_minutes", "severity", "agent_name")}, commit=False)
    await db.commit()
    return ok(_wls_custom_out(a), "alert created")


@apm_router.put("/weblogic/custom-alerts/{aid}")
async def wls_custom_alert_update(aid: int, body: WlsCustomAlertIn, request: Request, db: AsyncSession = Depends(get_async_db),
                                  user: dict = Depends(verify_admin_token)):
    """v9.14.0: changes a WebLogic alert (same fields and checks as creating one; `enabled: false` switches
    it off without deleting it). Admin only; audited. Raises 404 for an unknown alert, 400 for an invalid field."""
    from detections import wls_custom as WCU
    from models.wls_alert_model import ApmWlsCustomAlerts as C
    a = await db.get(C, aid)
    if a is None:
        raise HTTPException(404, "no such alert")
    try:
        v = WCU.validate(body.model_dump())
    except ValueError as e:
        raise HTTPException(400, str(e))
    for k, val in v.items():
        setattr(a, k, val)
    a.updated_by = str(user.get("email") or user.get("sub") or "")[:255]
    await audit(db, request, action="apm.weblogic.custom_alert.update", actor=user, target_type="wls_custom_alert", target_id=aid,
                detail={k: v[k] for k in ("name", "kind", "enabled", "match", "threshold", "window_minutes", "severity", "agent_name")}, commit=False)
    await db.commit()
    return ok(_wls_custom_out(a), "alert saved")


@apm_router.delete("/weblogic/custom-alerts/{aid}")
async def wls_custom_alert_delete(aid: int, request: Request, db: AsyncSession = Depends(get_async_db),
                                  user: dict = Depends(verify_admin_token)):
    """v9.14.0: deletes a WebLogic alert. Alerts it already raised stay in the SOC feed. Admin only; audited.
    Raises 404 for an unknown alert."""
    from models.wls_alert_model import ApmWlsCustomAlerts as C
    a = await db.get(C, aid)
    if a is None:
        raise HTTPException(404, "no such alert")
    name = a.name
    await db.delete(a)
    await audit(db, request, action="apm.weblogic.custom_alert.delete", actor=user, target_type="wls_custom_alert", target_id=aid,
                detail={"name": name}, commit=False)
    await db.commit()
    return ok({"id": aid}, "alert deleted")


@apm_router.post("/weblogic/alerts/check-now")
async def wls_alerts_check_now(user: dict = Depends(verify_admin_token)):
    """v9.14.0: runs the WebLogic rules, built-in and custom, now and answers how many new alerts were
    raised (`raised`; an alert already open for the same machine in its window is not raised again). The same
    check runs by itself whenever WebLogic data of an agent arrives. Admin only."""
    from detections import wls_custom as WCU
    n = await WCU.run_now()
    return ok({"raised": n, "error": WCU._poke["last_error"]}, f"{n} new alert(s)" if not WCU._poke["last_error"] else "the check failed")


@apm_router.get("/weblogic/requests-export")
async def wls_requests_export(agent: str = Query(..., max_length=255), hours: float = Query(24, ge=0.25, le=744),
                              db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_analyst_token)):
    """v9.14.0: the WebLogic requests of one machine in the period as a CSV file (newest first, up to
    50,000): time (UTC), server, client address (the visitor's, taken from the web server's log when
    WebLogic logged the web server - column client_logged_by_weblogic keeps what WebLogic wrote), method,
    path, status, milliseconds, bytes, request id, why the line was kept (slow | error | sampled) and its
    sampling weight. These are the lines the agent shipped: every slow or failed request, and a sample of
    the others."""
    import csv
    import io
    from datetime import timedelta as _td
    from fastapi.responses import Response
    from sqlalchemy import select as _s
    from apm import clients as CL
    from models.apm_model import ApmWebRequests as W
    since = datetime.now(timezone.utc) - _td(hours=hours)
    rows = (await db.execute(_s(W).where(W.agent_name == agent, W.server == "weblogic", W.timestamp >= since)
                             .order_by(W.timestamp.desc()).limit(50000))).scalars().all()
    found = {}
    for i in range(0, min(len(rows), 4000), 400):         # the visitor's address for the newest 4,000
        found.update(await CL.resolve(db, [{"id": w.id, "agent": w.agent_name, "agent_ip": w.agent_ip, "ts": w.timestamp, "path": w.path,
                                            "client_ip": w.client_ip, "request_id": w.request_id} for w in rows[i:i + 400]]))
    buf = io.StringIO()
    out = csv.writer(buf)
    out.writerow(["time_utc", "server", "client", "client_logged_by_weblogic", "method", "path", "status", "ms", "bytes", "request_id", "kept_because", "weight"])
    for w in rows:
        f = found.get(w.id)
        out.writerow([w.timestamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), w.site or "", (f or {}).get("client_ip") or w.client_ip or "",
                      w.client_ip or "" if f else "", w.method or "", w.path or "", w.status if w.status is not None else "",
                      round(w.rt_ms, 1) if w.rt_ms is not None else "", w.bytes if w.bytes is not None else "", w.request_id or "",
                      w.sample_reason or "", w.weight])
    name = "".join(c if c.isalnum() or c in "-_." else "_" for c in agent)[:60]
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="weblogic-requests-{name}.csv"'})


@apm_router.get("/weblogic/databases")
async def weblogic_databases(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_analyst_token)):
    """v9.12.0: the monitored databases (agent_name, service_name, engine) with data in the last 48 hours -
    the choice offered under a stuck thread that waits for the database, before "Show the sessions running
    now" (GET /apm/db/sessions) and Kill session (POST /apm/db/kill-session)."""
    from apm import wls_control as WC
    return ok({"databases": await WC.databases(db)}, "databases")


@apm_router.post("/weblogic/thread-logs")
async def weblogic_thread_logs(body: ThreadDumpIn, request: Request, db: AsyncSession = Depends(get_async_db),
                               user: dict = Depends(verify_admin_token)):
    """v9.12.0: the complete server-log records of the given `threads` of one WebLogic server - every record
    that names one of them, whole, with its stack trace - read by the agent from
    <domain>/servers/<server>/logs/<server>.log (the current and the previous file) and <server>.out.
    Without `threads`: WebLogic's own stuck-thread records (BEA-000337 "has been busy for ... seconds working
    on the request ...", BEA-000339). `text` is the content to download, `count` the records in it, `files`
    what was read, `truncated` when only the newest fit (800 KB), `note` when the agent found no log of that
    server on its machine. Admin only; audited (no log text in the audit)."""
    from apm import wls_control as WC
    res = await WC.thread_logs(body.agent_name, body.service_name, body.server.strip(), body.threads, body.admin())
    await audit(db, request, action="apm.weblogic.thread_logs", actor=user, target_type="agent", target_id=body.agent_name,
                outcome="success" if res.get("success") else "failure",
                detail={"server": body.server, "threads": len(body.threads or []), "records": res.get("count"), "error": res.get("error")})
    return ok(res, "thread logs" if res.get("success") else "no thread logs")


@apm_router.post("/weblogic/thread-dump")
async def weblogic_thread_dump(body: ThreadDumpIn, request: Request, db: AsyncSession = Depends(get_async_db),
                               user: dict = Depends(verify_admin_token)):
    """v9.11.0: takes a JVM thread dump of one running WebLogic server (JVMRuntime.threadStackDump through
    the Administration Server - the dump of the Administration Console's "Dump Thread Stacks") and reads it.
    `analysis`: `threads`, `by_state`, `by_pool`, `stuck` / `hogging` / `blocked` threads (each with `waits_on`
    database | network | lock | file | running | idle, `what` = the frame that shows it, `app_frame` = the
    first frame of the application's own code, and its stack), `locks` (which thread holds a lock others wait
    for), `hot_spots` (threads grouped by the same top frames), `deadlock`, and `findings` [{title, why, do}].
    `text` is a plain summary to send on; `raw: true` adds the dump itself as `dump`. Taking a dump does not
    stop the server, but it pauses its threads for a moment. Admin only; audited (no dump text in the audit).
    v9.12.0: `groups` - every working thread grouped by the request it works on (`label` e.g. "POST
    /forms/lservlet", `by` request | code when WebLogic names no request, `count`, `stuck`, `hogging`,
    `waits_on`, `longest_s`, `threads` with stack, `running_s`, `user`, and `end` = what can really be done to
    free them). The request comes from ThreadPoolRuntime.executeThreads or the stuck-thread log record;
    `requests_known` is false when WebLogic gave neither. `threads: [names]` takes a new dump and narrows the
    whole answer - analysis, groups, text and the raw `dump` - to those threads (`scope` {asked, found, of})."""
    from apm import wls_control as WC
    res = await WC.thread_dump(body.agent_name, body.service_name, body.server.strip(), body.admin(), body.raw, body.threads)
    await audit(db, request, action="apm.weblogic.thread_dump", actor=user, target_type="agent", target_id=body.agent_name,
                outcome="success" if res.get("success") else "failure",
                detail={"server": body.server, "threads": (res.get("analysis") or {}).get("threads"),
                        "stuck": len((res.get("analysis") or {}).get("stuck") or []), "error": res.get("error")})
    return ok(res, "thread dump" if res.get("success") else "no thread dump")


@apm_router.post("/weblogic/explain")
async def weblogic_explain(body: ExplainIn):
    """v9.8.0: what an error text means. Give any text from WebLogic, Oracle Forms / Reports or the
    database driver (a log entry, a stack trace, a failed start); the answer is `exact` (the innermost
    "Caused by" or the "Reason" of the entry) and `explanations`: the known BEA- / ORA- / FRM- / REP- codes
    and Java errors found in it, each with title, cause and the steps that usually solve it. Empty
    `explanations` when nothing in the text is in the catalogue. Nothing is stored."""
    from apm import wls_errors as WE
    return ok(WE.diagnose(body.text), "explained")


# ── WAF gateway: per-request timing ─────────────────────────────────────────
class GatewayTiming(BaseModel):
    ts: Optional[str] = None
    request_id: Optional[str] = Field(None, max_length=64)
    site_id: Optional[int] = None
    host: Optional[str] = Field(None, max_length=255)
    client_ip: str = Field(max_length=64)
    country: Optional[str] = Field(None, max_length=8)
    method: Optional[str] = Field(None, max_length=16)
    uri: Optional[str] = Field(None, max_length=4096)
    status: Optional[int] = None
    rt: Optional[str] = Field(None, max_length=64)            # seconds, as nginx logs them
    uct: Optional[str] = Field(None, max_length=128)
    uht: Optional[str] = Field(None, max_length=128)
    urt: Optional[str] = Field(None, max_length=128)
    upstream: Optional[str] = Field(None, max_length=255)
    tls: Optional[str] = Field(None, max_length=16)
    bytes: Optional[int] = None
    ua: Optional[str] = Field(None, max_length=1024)
    hit: Optional[str] = Field(None, max_length=32)
    hit_action: Optional[str] = Field(None, max_length=16)
    rate_limit: Optional[str] = Field(None, max_length=32)
    rules: list[dict] = Field(default_factory=list)
    evidence: list[dict] = Field(default_factory=list)     # ModSecurity / error-log lines (blocked, failed, slow)
    rum: Optional[str] = Field(None, max_length=2000)      # v9.14: the query string of a browser-timing beacon (/__radis/rum)


async def _gateway_auth(request: Request, db: AsyncSession = Depends(get_async_db)):
    from api.v1.waf_gateway_api import gateway_auth
    return await gateway_auth(request, request.headers.get("x-gateway-token"), db)


@apm_gateway_router.post("/timings")
async def gateway_timings(batch: list[GatewayTiming], g: WafGateways = Depends(_gateway_auth),
                          db: AsyncSession = Depends(get_async_db)):
    """Called by a WAF gateway node (X-Gateway-Token) with a batch of per-request timing
    records; stores valid ones as gateway requests and their evidence lines as
    request evidence. Raises 413 for more than 5000 records."""
    if len(batch) > 5000:
        raise HTTPException(413, "send at most 5000 records per batch")
    from apm import rum as RUM                             # v9.14: browser-timing beacons travel with the timings
    rum_rows = [x for x in (RUM.row("gateway", t.host, t.site_id, t.rum, t.client_ip, t.ua, t.country, ts(t.ts))
                            for t in batch if t.rum and not RUM.is_error(t.rum)) if x]
    rum_errs = [x for x in (RUM.error_row("gateway", t.host, t.site_id, t.rum, t.client_ip, t.ua, t.country, ts(t.ts))
                            for t in batch if t.rum and RUM.is_error(t.rum)) if x]          # v9.15 errors in the browser
    batch = [t for t in batch if not t.rum]
    rows = [r for r in (gateway_row(g, t) for t in batch) if r]
    ev = []
    for t in batch:
        if t.evidence and t.request_id:
            for e in t.evidence[:50]:
                if isinstance(e, dict):
                    x = evidence_row(f"gateway:{g.name}", {**e, "request_id": t.request_id, "component": "waf",
                                                           "ts": e.get("ts") or t.ts})
                    if x:
                        ev.append(x)
    from sqlalchemy import insert
    if rum_rows:
        from models.rum_model import ApmRumEvents
        await db.execute(insert(ApmRumEvents), rum_rows)
    if rum_errs:
        from models.rum_model import ApmRumErrors
        await db.execute(insert(ApmRumErrors), rum_errs)
    if rows:
        await db.execute(insert(ApmGatewayRequests), rows)
    if ev:
        from models.apm_model import ApmRequestEvidence
        await db.execute(insert(ApmRequestEvidence), ev)
    await db.commit()
    return {"received": len(batch) + len(rum_rows) + len(rum_errs), "stored": len(rows) + len(rum_rows) + len(rum_errs)}
