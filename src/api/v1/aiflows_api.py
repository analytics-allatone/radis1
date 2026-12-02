"""AI & data flow observability (Aurva-style).

/aiflows/overview     KPIs + provider roll-up + recent shadow routes
/aiflows/flows        the evidence table (filter by sanctioned / provider / agent)
/aiflows/providers    catalog with policy; PATCH one to sanction / block
/aiflows/scan         retro-classify stored network_events against the catalog
/aiflows/data-access  workloads → data stores map, from credentials + observed connections
/aiflows/resolve      re-resolve every catalog domain to its IP set now (v8.8)
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from aiflows.classify import scan_network_events, invalidate_cache
from db.db import get_async_db
from models.aiflow_model import AiProviders, AiFlows, AiProviderIps, DnsObservations
from models.credential_model import CredentialStorage
from schemas.v1.standard_schema import standard_success_response
from auth.jwt_auth import verify_token
from utils.audit import audit
from utils.crypto import canon_engine

aiflows_router = APIRouter(prefix="/aiflows")


def _flow(f: AiFlows) -> dict:
    return {
        "id": f.id, "agent_name": f.agent_name, "process_name": f.process_name,
        "process_executable": f.process_executable, "user_name": f.user_name,
        "provider_name": f.provider_name, "category": f.category,
        "remote_host": f.remote_host, "remote_ip": f.remote_ip,
        "remote_port": f.remote_port, "direction": f.direction,
        "hits": f.hits, "bytes_out": f.bytes_out, "bytes_in": f.bytes_in,
        "sanctioned": bool(f.sanctioned), "status": f.status,
        "matched_by": f.matched_by, "match_detail": f.match_detail,
        "first_seen": f.first_seen.isoformat() if f.first_seen else None,
        "last_seen": f.last_seen.isoformat() if f.last_seen else None,
    }


@aiflows_router.get("/overview")
async def overview(hours: int = Query(24, ge=1, le=24 * 30),
                   db: AsyncSession = Depends(get_async_db)):
    """Returns AI usage KPIs for the last `hours` (providers seen, AI and shadow workloads, routes, new
    routes, hits, catalog size), a per-provider roll-up with its sanctioned flag and policy, and up to 50
    recent routes to unsanctioned ("shadow") providers; based on the 500 most recent flows. `sources`
    says what the classifier can work with: how many provider IPs the server resolved (and when), how
    many agents sent connection events and how many sent DNS-cache hostnames in the window."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)

    flows = (await db.execute(
        select(AiFlows).where(AiFlows.last_seen >= since)
        .order_by(AiFlows.last_seen.desc()).limit(500))).scalars().all()

    new_routes = (await db.execute(
        select(func.count()).select_from(AiFlows)
        .where(AiFlows.first_seen >= since))).scalar() or 0

    providers = (await db.execute(
        select(AiProviders).order_by(AiProviders.name))).scalars().all()
    pmap = {p.name: p for p in providers}

    by_provider: dict[str, dict] = {}
    workloads, shadow_workloads = set(), set()
    total_hits = 0
    for f in flows:
        total_hits += f.hits or 0
        wl = (f.agent_name, f.process_name)
        workloads.add(wl)
        p = by_provider.setdefault(f.provider_name, {
            "provider": f.provider_name, "category": f.category,
            "sanctioned": bool(pmap[f.provider_name].sanctioned) if f.provider_name in pmap else f.sanctioned,
            "policy": pmap[f.provider_name].policy if f.provider_name in pmap else "monitor",
            "routes": 0, "hits": 0, "workloads": set(),
        })
        p["routes"] += 1
        p["hits"] += f.hits or 0
        p["workloads"].add(wl)
        if not p["sanctioned"]:
            shadow_workloads.add(wl)
    provider_rows = sorted(
        ({**p, "workloads": len(p["workloads"])} for p in by_provider.values()),
        key=lambda p: (-p["hits"], p["provider"]))

    shadow = [_flow(f) for f in flows
              if not (pmap[f.provider_name].sanctioned if f.provider_name in pmap else f.sanctioned)]

    from aiflows.resolver import STATUS as resolve_status
    from models.event_model import NetworkEvents
    conn_agents = (await db.execute(
        select(func.count(func.distinct(NetworkEvents.agent_name)))
        .where(NetworkEvents.timestamp >= since, NetworkEvents.network_dst_ip.isnot(None)))).scalar() or 0
    dns_agents = (await db.execute(
        select(func.count(func.distinct(DnsObservations.agent_name)))
        .where(DnsObservations.last_seen >= since))).scalar() or 0
    provider_ips = (await db.execute(select(func.count(func.distinct(AiProviderIps.ip))))).scalar() or 0

    return standard_success_response(data={
        "window_hours": hours,
        "sources": {"provider_ips": provider_ips, "resolved_at": resolve_status.get("at"),
                    "unresolved_domains": resolve_status.get("failed", []),
                    "resolve_error": resolve_status.get("error"),
                    "agents_with_connections": conn_agents, "agents_with_dns": dns_agents},
        "kpis": {
            "providers_seen": len(by_provider),
            "ai_workloads": len(workloads),
            "shadow_workloads": len(shadow_workloads),
            "routes": len(flows),
            "new_routes": new_routes,
            "hits": total_hits,
            "catalog_size": len(providers),
            "sanctioned_providers": sum(1 for p in providers if p.sanctioned),
        },
        "providers": provider_rows,
        "shadow_routes": shadow[:50],
    }, message="ai flow overview")


@aiflows_router.get("/flows")
async def flows(sanctioned: Optional[bool] = Query(None),
                provider: Optional[str] = Query(None),
                agent_name: Optional[str] = Query(None),
                page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=200),
                db: AsyncSession = Depends(get_async_db)):
    """Lists observed AI flows (agent, process, user, provider, remote host/IP/port, hits, bytes, first/last
    seen) newest first and paged, optionally filtered by `sanctioned`, `provider` and `agent_name`."""
    filters = []
    if sanctioned is not None:
        filters.append(AiFlows.sanctioned.is_(sanctioned))
    if provider:
        filters.append(AiFlows.provider_name == provider)
    if agent_name:
        filters.append(AiFlows.agent_name == agent_name)

    total = (await db.execute(
        select(func.count()).select_from(AiFlows).where(*filters))).scalar() or 0
    rows = (await db.execute(
        select(AiFlows).where(*filters).order_by(AiFlows.last_seen.desc())
        .offset((page - 1) * page_size).limit(page_size))).scalars().all()
    return standard_success_response(
        data={"total": total, "page": page, "flows": [_flow(f) for f in rows]},
        message="ai flows")


@aiflows_router.get("/providers")
async def providers(db: AsyncSession = Depends(get_async_db)):
    """Returns the AI provider catalog ordered by name: each provider's vendor, category, known domains,
    sanctioned flag, global policy (allow/monitor/block), notes, and `resolved_ips` / `resolved_at` — how
    many current addresses the server resolved for its domains (connections are matched by IP)."""
    rows = (await db.execute(select(AiProviders).order_by(AiProviders.name))).scalars().all()
    ipc = {n: (c, at) for n, c, at in (await db.execute(
        select(AiProviderIps.provider_name, func.count(func.distinct(AiProviderIps.ip)),
               func.max(AiProviderIps.last_seen)).group_by(AiProviderIps.provider_name))).all()}
    return standard_success_response(data=[{
        "id": p.id, "name": p.name, "vendor": p.vendor, "category": p.category,
        "domains": p.domains or [], "sanctioned": bool(p.sanctioned),
        "policy": p.policy, "notes": p.notes,
        "resolved_ips": (ipc.get(p.name) or (0, None))[0],
        "resolved_at": (ipc.get(p.name) or (0, None))[1].isoformat() if (ipc.get(p.name) or (0, None))[1] else None,
    } for p in rows], message="ai provider catalog")


class ProviderPolicy(BaseModel):
    sanctioned: Optional[bool] = None
    policy: Optional[str] = None       # allow | monitor | block
    notes: Optional[str] = None


@aiflows_router.patch("/providers/{provider_id}")
async def set_policy(provider_id: int, req: ProviderPolicy,
                     db: AsyncSession = Depends(get_async_db)):
    """Changes one catalog provider's global policy (allow/monitor/block), sanctioned flag and/or notes;
    sanctioning a blocked provider switches it to allow. Bumps every workstation policy's version so
    enforcing agents fetch it on their next check-in and clears the classifier cache. 404 if unknown, 400 for a bad policy."""
    p = (await db.execute(
        select(AiProviders).where(AiProviders.id == provider_id))).scalars().first()
    if not p:
        raise HTTPException(404, "provider not found")
    if req.policy is not None:
        if req.policy not in ("allow", "monitor", "block"):
            raise HTTPException(400, "policy must be allow|monitor|block")
        p.policy = req.policy
    if req.sanctioned is not None:
        p.sanctioned = req.sanctioned
        if req.sanctioned and p.policy == "block":
            p.policy = "allow"
    if req.notes is not None:
        p.notes = req.notes
    # agents enforce the effective policy, so every workstation policy changes version
    from sqlalchemy import update as _upd
    await db.execute(_upd(AiAgentPolicies).values(version=AiAgentPolicies.version + 1))
    await db.commit()
    invalidate_cache()
    return standard_success_response(
        data={"id": p.id, "name": p.name, "sanctioned": bool(p.sanctioned),
              "policy": p.policy},
        message="provider policy updated — enforcing workstations receive it on their next check-in")


@aiflows_router.post("/scan")
async def scan(hours: int = Query(24, ge=1, le=24 * 30)):
    """Re-classifies stored network events from the last `hours` (up to 50,000, DNS-cache events first)
    against the provider catalog — hostnames the agents resolved, then the provider IPs the server
    resolved (refreshed first if none are known) — creating or updating AI flow routes. Hit counts of
    routes that were already classified at ingest are added to again. Returns events scanned and routes touched."""
    result = await scan_network_events(hours=hours)
    return standard_success_response(data=result, message="network events re-classified")


@aiflows_router.post("/resolve")
async def resolve_now():
    """Resolves every catalog domain (plus api./www. for bare registrable domains) to its current public
    IP set from the API server now, stores the answers in ai_provider_ips (kept AI_IP_TTL_DAYS after last
    seen) and returns the summary: domains, resolved domains, distinct IPs, unresolved domains, duration.
    The same refresh runs every AI_IP_REFRESH_MINUTES in the background."""
    from aiflows.resolver import refresh_provider_ips
    result = await refresh_provider_ips()
    return standard_success_response(data=result, message="provider IPs resolved")


# well-known data-store ports → engine (connections the agents observed)
DATASTORE_PORTS = {
    5432: "postgresql", 3306: "mysql", 1521: "oracle", 1433: "mssql", 27017: "mongodb",
    6379: "redis", 9200: "elasticsearch", 9042: "cassandra", 5984: "couchdb", 11211: "memcached",
    50000: "db2", 8086: "influxdb", 9000: "clickhouse", 8123: "clickhouse", 26257: "cockroachdb",
    5672: "rabbitmq", 9092: "kafka", 445: "smb", 2049: "nfs",
}


def _host_ips(host) -> list[str]:
    """A credential's host as the addresses a socket would show."""
    h = str(host or "").strip()
    if h.lower() in ("localhost", "127.0.0.1", "::1"):
        return ["127.0.0.1", "::1", "localhost"]
    return [h]


async def _dns_names(db, agent: Optional[str], ips: set, since) -> dict:
    """{ip: hostname} the agent(s) resolved for these addresses (latest wins)."""
    if not ips:
        return {}
    q = (select(DnsObservations.ip, DnsObservations.hostname)
         .where(DnsObservations.ip.in_(list(ips)[:5000]), DnsObservations.last_seen >= since)
         .order_by(DnsObservations.last_seen))
    if agent:
        q = q.where(DnsObservations.agent_name == agent)
    return {ip: h for ip, h in (await db.execute(q)).all()}


@aiflows_router.get("/data-access")
async def data_access(hours: int = Query(24, ge=1, le=24 * 30), db: AsyncSession = Depends(get_async_db)):
    """Workload → data-store edges. Two sources: the credential inventory (data stores monitoring is
    configured for, `observed: false`) and connections the agents actually observed in the last `hours`
    to well-known data-store ports (PostgreSQL 5432, MySQL 3306, Oracle 1521, MSSQL 1433, MongoDB 27017,
    Redis 6379, Elasticsearch 9200, Kafka 9092, SMB 445, …), with the programs, hit counts and last time
    seen (`observed: true`). Destination hostnames come from the agents' DNS cache when known."""
    from models.event_model import NetworkEvents
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    creds = (await db.execute(select(CredentialStorage))).scalars().all()
    nodes, edges = {}, []
    for c in creds:
        engine = canon_engine(c.engine)
        a_id = f"agent:{c.agent_name}"
        s_id = f"store:{engine}:{c.service_name}"
        nodes.setdefault(a_id, {"id": a_id, "kind": "workload", "label": c.agent_name})
        nodes.setdefault(s_id, {"id": s_id, "kind": "datastore", "label": c.service_name,
                                "engine": engine})
        edges.append({"source": a_id, "target": s_id, "engine": engine,
                      "host": c.host, "port": c.port, "active": bool(c.is_active), "observed": False})

    rows = (await db.execute(
        select(NetworkEvents.agent_name, NetworkEvents.process_name, NetworkEvents.network_dst_ip,
               NetworkEvents.network_dst_port, func.count(), func.max(NetworkEvents.timestamp))
        .where(NetworkEvents.timestamp >= since, NetworkEvents.network_dst_port.in_(list(DATASTORE_PORTS)),
               NetworkEvents.network_direction == "outbound",
               NetworkEvents.action != "close", NetworkEvents.network_dst_ip.isnot(None))
        .group_by(NetworkEvents.agent_name, NetworkEvents.process_name,
                  NetworkEvents.network_dst_ip, NetworkEvents.network_dst_port)
        .order_by(func.count().desc()).limit(2000))).all()
    names = await _dns_names(db, None, {r[2] for r in rows}, since - timedelta(days=1))
    observed: dict[tuple, dict] = {}
    for agent, proc, ip, port, n, last in rows:
        engine = DATASTORE_PORTS.get(port, "datastore")
        a_id = f"agent:{agent}"
        s_id = f"store:{engine}:{ip}:{port}"
        nodes.setdefault(a_id, {"id": a_id, "kind": "workload", "label": agent})
        nodes.setdefault(s_id, {"id": s_id, "kind": "datastore", "engine": engine,
                                "label": f"{names.get(ip, ip)}:{port}"})
        e = observed.setdefault((a_id, s_id), {
            "source": a_id, "target": s_id, "engine": engine, "host": names.get(ip, ip), "ip": ip,
            "port": port, "active": True, "observed": True, "hits": 0, "processes": [], "last_seen": None})
        e["hits"] += int(n or 0)
        if proc and proc not in e["processes"]:
            e["processes"].append(proc)
        if last and (e["last_seen"] is None or last.isoformat() > e["last_seen"]):
            e["last_seen"] = last.isoformat()
    edges.extend(observed.values())
    return standard_success_response(
        data={"nodes": list(nodes.values()), "edges": edges, "window_hours": hours},
        message="data access map")


# ═══════════════════════════════════════════════════════════════════════════
# v8.7 — per-workstation enforcement
#
#   /aiflows/workstations                 every agent with its mode, effective
#                                         blocks, applied version, recent blocks
#   /aiflows/workstations/{agent}         GET effective policy / PUT change it
#   /aiflows/workstations/{agent}/push    send the policy to the agent now
#   /aiflows/blocks                       attempts the agents blocked (or observed)
#
# How enforcement works:
#   1. the catalog gives every provider a global policy (allow / monitor / block)
#   2. a workstation policy can override providers and allow named programs
#   3. the API compiles that into one effective policy with a version number
#   4. the agent fetches it (command `ai_policy` over MQTT, or on reconnect),
#      resolves each blocked provider's domains and installs OS firewall rules
#      (Windows Firewall / nftables / iptables), then confirms the version
#   5. every connection the firewall drops — and in observe mode, every one
#      that would have been dropped — is reported as an `ai_block` event
# ═══════════════════════════════════════════════════════════════════════════
from datetime import datetime as _dt
from models.aiflow_model import AiAgentPolicies, AiBlockEvents
from models.agent_model import Agents

MODES = ("observe", "enforce")


def _compile(providers: list[AiProviders], pol: Optional[AiAgentPolicies]) -> dict:
    """The policy an agent receives: only what it needs to enforce."""
    overrides = (pol.overrides if pol else {}) or {}
    rules = []
    for p in providers:
        eff = overrides.get(p.name) or p.policy or "monitor"
        rules.append({"provider": p.name, "category": p.category, "policy": eff,
                      "domains": p.domains or [], "ip_prefixes": p.ip_prefixes or [],
                      "ports": p.ports or [], "overridden": p.name in overrides})
    return {"agent_name": pol.agent_name if pol else None,
            "mode": pol.mode if pol else "observe",
            "version": pol.version if pol else 0,
            "allowed_processes": (pol.allowed_processes if pol else []) or [],
            "rules": rules,
            "blocked_providers": [r["provider"] for r in rules if r["policy"] == "block"]}


async def _policy_row(db, agent: str, create: bool = False) -> Optional[AiAgentPolicies]:
    pol = (await db.execute(select(AiAgentPolicies).where(AiAgentPolicies.agent_name == agent))).scalars().first()
    if not pol and create:
        pol = AiAgentPolicies(agent_name=agent, mode="observe", overrides={}, allowed_processes=[], version=1)
        db.add(pol)
        await db.flush()
    return pol


async def effective_policy(db, agent: str) -> dict:
    providers = (await db.execute(select(AiProviders).order_by(AiProviders.name))).scalars().all()
    return _compile(providers, await _policy_row(db, agent))


@aiflows_router.get("/workstations")
async def workstations(hours: int = Query(24, ge=1, le=24 * 30), db: AsyncSession = Depends(get_async_db)):
    """Lists every agent with its AI enforcement mode (observe/enforce), policy version vs. the version
    the agent confirmed applying, blocked providers, override and allowed-process counts, and the number
    of blocked, observed and AI-route events in the last `hours`."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    agents = (await db.execute(select(Agents).order_by(Agents.agent_name))).scalars().all()
    pols = {p.agent_name: p for p in (await db.execute(select(AiAgentPolicies))).scalars().all()}
    providers = (await db.execute(select(AiProviders))).scalars().all()
    blocks = dict((await db.execute(
        select(AiBlockEvents.agent_name, func.count()).where(AiBlockEvents.timestamp >= since, AiBlockEvents.action == "blocked")
        .group_by(AiBlockEvents.agent_name))).all())
    observed = dict((await db.execute(
        select(AiBlockEvents.agent_name, func.count()).where(AiBlockEvents.timestamp >= since, AiBlockEvents.action == "observed")
        .group_by(AiBlockEvents.agent_name))).all())
    flows = dict((await db.execute(
        select(AiFlows.agent_name, func.count()).where(AiFlows.last_seen >= since).group_by(AiFlows.agent_name))).all())
    out = []
    for a in agents:
        pol = pols.get(a.agent_name)
        eff = _compile(providers, pol)
        out.append({"agent_name": a.agent_name, "host_name": a.host_name, "os": a.os, "status": a.status,
                    "is_active": bool(a.is_active), "mode": eff["mode"], "version": eff["version"],
                    "applied_version": pol.applied_version if pol else None,
                    "in_sync": bool(pol and pol.applied_version == pol.version) if pol and pol.mode == "enforce" else None,
                    "applied_detail": (pol.applied_detail if pol else None) or {},
                    "blocked_providers": eff["blocked_providers"], "overrides": len((pol.overrides if pol else {}) or {}),
                    "allowed_processes": eff["allowed_processes"],
                    "blocked": blocks.get(a.agent_name, 0), "observed": observed.get(a.agent_name, 0),
                    "ai_routes": flows.get(a.agent_name, 0)})
    return standard_success_response(data={"workstations": out, "window_hours": hours,
                                           "enforcing": sum(1 for w in out if w["mode"] == "enforce")},
                                     message="workstation AI policies")


@aiflows_router.get("/workstations/{agent_name}")
async def workstation(agent_name: str, db: AsyncSession = Depends(get_async_db)):
    """Returns one workstation's effective AI policy as the agent receives it (mode, version, per-provider
    rules with domains/IP prefixes/ports, allowed processes, blocked providers) plus its overrides, notes,
    what version the agent last applied and its 50 most recent block/observe events."""
    eff = await effective_policy(db, agent_name)
    pol = await _policy_row(db, agent_name)
    recent = (await db.execute(select(AiBlockEvents).where(AiBlockEvents.agent_name == agent_name)
                               .order_by(AiBlockEvents.timestamp.desc()).limit(50))).scalars().all()
    return standard_success_response(data={
        **eff, "notes": pol.notes if pol else None, "overrides_map": (pol.overrides if pol else {}) or {},
        "applied_version": pol.applied_version if pol else None,
        "applied_at": pol.applied_at.isoformat() if pol and pol.applied_at else None,
        "applied_detail": (pol.applied_detail if pol else None) or {},
        "updated_by": pol.updated_by if pol else None,
        "recent": [{"id": e.id, "timestamp": e.timestamp.isoformat() if e.timestamp else None, "process_name": e.process_name,
                    "user_name": e.user_name, "provider_name": e.provider_name, "remote_host": e.remote_host,
                    "remote_ip": e.remote_ip, "remote_port": e.remote_port, "action": e.action} for e in recent],
    }, message="effective AI policy")


class WorkstationPolicyIn(BaseModel):
    mode: Optional[str] = None
    overrides: Optional[dict] = None             # {provider: allow|monitor|block}; "" or null removes an override
    allowed_processes: Optional[list[str]] = None
    notes: Optional[str] = None
    push: bool = True                            # send to the agent immediately


async def push_policy(db, agent_name: str) -> dict:
    """Send the effective policy to the agent over MQTT; returns what it answered."""
    from utils.mqtt_utils import mqtt_request
    eff = await effective_policy(db, agent_name)
    reply = await mqtt_request(agent_name=agent_name, command="ai_policy", args=eff, timeout=20.0)
    pol = await _policy_row(db, agent_name)
    if reply and isinstance(reply.get("result"), dict) and pol:
        res = reply["result"]
        if res.get("success"):
            pol.applied_version = res.get("version", eff["version"])
            pol.applied_at = datetime.now(timezone.utc)
        pol.applied_detail = {k: res.get(k) for k in ("success", "backend", "rules", "resolved", "error", "warnings") if k in res}
        await db.commit()
        return {"delivered": True, "result": res}
    return {"delivered": False, "result": None}


@aiflows_router.put("/workstations/{agent_name}")
async def set_workstation(agent_name: str, req: WorkstationPolicyIn, request: Request,
                          db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Sets a workstation's AI policy (mode observe/enforce, per-provider overrides, allowed processes,
    notes), bumping its version when something changed, writing an audit entry and, unless `push` is false,
    sending it to the agent over MQTT (`ai_policy`, 20 s). 403 for non-admin/analyst, 404 unknown agent, 400 bad mode/provider."""
    if user.get("role") not in ("super_admin", "admin", "analyst"):
        raise HTTPException(403, "only an admin or analyst can change workstation AI policies")
    if not (await db.execute(select(Agents).where(Agents.agent_name == agent_name))).scalars().first():
        raise HTTPException(404, "agent not found")
    names = {p.name for p in (await db.execute(select(AiProviders))).scalars().all()}
    pol = await _policy_row(db, agent_name, create=True)
    changed = False
    if req.mode is not None:
        if req.mode not in MODES:
            raise HTTPException(400, "mode must be observe or enforce")
        changed |= pol.mode != req.mode; pol.mode = req.mode
    if req.overrides is not None:
        ov = dict(pol.overrides or {})
        for name, v in req.overrides.items():
            if name not in names:
                raise HTTPException(400, f"unknown provider '{name}'")
            if v in (None, ""):
                ov.pop(name, None)
            elif v not in ("allow", "monitor", "block"):
                raise HTTPException(400, f"{name}: policy must be allow, monitor or block")
            else:
                ov[name] = v
        changed |= ov != (pol.overrides or {}); pol.overrides = ov
    if req.allowed_processes is not None:
        ap = sorted({str(x).strip().lower() for x in req.allowed_processes if str(x).strip()})
        changed |= ap != (pol.allowed_processes or []); pol.allowed_processes = ap
    if req.notes is not None:
        pol.notes = req.notes
    if changed:
        pol.version = (pol.version or 0) + 1
        pol.updated_by = user.get("email") or "console"
    await audit(db, request, action="aiflows.workstation.policy", actor=user, target_type="agent", target_id=agent_name,
                detail={"mode": pol.mode, "overrides": pol.overrides, "allowed_processes": pol.allowed_processes, "version": pol.version},
                commit=False)
    await db.commit()
    pushed = await push_policy(db, agent_name) if req.push else {"delivered": False}
    eff = await effective_policy(db, agent_name)
    msg = (f"policy v{pol.version} applied on {agent_name} ({(pushed['result'] or {}).get('rules', 0)} firewall rule(s))"
           if pushed.get("delivered") and (pushed.get("result") or {}).get("success")
           else f"policy v{pol.version} saved — {agent_name} is offline, it applies when the agent reconnects"
           if not pushed.get("delivered") else f"policy saved but the agent reported: {(pushed.get('result') or {}).get('error')}")
    return standard_success_response(data={**eff, "pushed": pushed}, message=msg)


@aiflows_router.post("/workstations/{agent_name}/push")
async def push_workstation(agent_name: str, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Sends the workstation's current effective AI policy to the agent now over MQTT (`ai_policy` command,
    20 s timeout), records the version and firewall-rule detail the agent reports back, and returns that
    reply; 504 if the agent does not answer (it applies the policy when it reconnects)."""
    pushed = await push_policy(db, agent_name)
    if not pushed["delivered"]:
        raise HTTPException(504, "agent did not respond (offline?) — the policy applies when it reconnects")
    return standard_success_response(data=pushed, message="policy sent to the agent")


@aiflows_router.get("/blocks")
async def block_events(hours: int = Query(24, ge=1, le=24 * 30), agent_name: Optional[str] = Query(None),
                       action: Optional[str] = Query(None), limit: int = Query(200, ge=1, le=2000),
                       db: AsyncSession = Depends(get_async_db)):
    """Lists AI connection attempts the agents blocked (or, in observe mode, would have blocked) in the
    last `hours`, newest first up to `limit`, optionally filtered by `agent_name` and `action`
    (blocked/observed), with top-10 breakdowns by provider and by process over the whole window."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    stmt = select(AiBlockEvents).where(AiBlockEvents.timestamp >= since)
    if agent_name:
        stmt = stmt.where(AiBlockEvents.agent_name == agent_name)
    if action:
        stmt = stmt.where(AiBlockEvents.action == action)
    rows = (await db.execute(stmt.order_by(AiBlockEvents.timestamp.desc()).limit(limit))).scalars().all()
    by_provider = (await db.execute(select(AiBlockEvents.provider_name, func.count()).where(AiBlockEvents.timestamp >= since)
                                    .group_by(AiBlockEvents.provider_name).order_by(func.count().desc()).limit(10))).all()
    by_process = (await db.execute(select(AiBlockEvents.process_name, func.count()).where(AiBlockEvents.timestamp >= since)
                                   .group_by(AiBlockEvents.process_name).order_by(func.count().desc()).limit(10))).all()
    return standard_success_response(data={
        "events": [{"id": e.id, "agent_name": e.agent_name, "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                    "process_name": e.process_name, "process_executable": e.process_executable, "user_name": e.user_name,
                    "provider_name": e.provider_name, "remote_host": e.remote_host, "remote_ip": e.remote_ip,
                    "remote_port": e.remote_port, "action": e.action, "policy_version": e.policy_version} for e in rows],
        "by_provider": [{"provider": p or "unknown", "count": n} for p, n in by_provider],
        "by_process": [{"process": p or "unknown", "count": n} for p, n in by_process],
    }, message="AI block events")


async def record_block_events(agent_name: str, events: list[dict]) -> int:
    """Called by the ingest bot for category `ai_block` events from an agent."""
    from db.db import get_async_session
    n = 0
    async with get_async_session() as db:
        for ev in events:
            ts = ev.get("timestamp")
            try:
                ts = _dt.fromisoformat(ts.replace("Z", "+00:00")) if isinstance(ts, str) else None
            except ValueError:
                ts = None
            db.add(AiBlockEvents(agent_name=agent_name, timestamp=ts or datetime.now(timezone.utc),
                                 process_name=ev.get("process_name"), process_executable=ev.get("process_executable"),
                                 user_name=ev.get("user_name"), provider_name=ev.get("provider_name"),
                                 remote_host=ev.get("remote_host"), remote_ip=ev.get("remote_ip"),
                                 remote_port=ev.get("remote_port"), action=ev.get("action") or "blocked",
                                 policy_version=ev.get("policy_version")))
            n += 1
        await db.commit()
    return n


# ── software flow: program → destinations, per workstation (v8.7) ─────────
@aiflows_router.get("/software-flow")
async def software_flow(agent_name: Optional[str] = Query(None), hours: int = Query(24, ge=1, le=24 * 30),
                        limit_programs: int = Query(40, ge=1, le=200), db: AsyncSession = Depends(get_async_db)):
    """What each program on a workstation talks to in the last `hours`, as program → destination edges:
    AI providers (from ai_flows, with how each route was matched), data stores (credential inventory plus
    observed outbound connections to well-known database ports, private addresses included) and other
    external servers (public destinations from network_events, named by the agent's DNS cache when known).
    One entry per agent (or only `agent_name`); at most `limit_programs` programs each."""
    from models.event_model import NetworkEvents
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    agents = [agent_name] if agent_name else [a for (a,) in (await db.execute(select(Agents.agent_name))).all()]
    out = []
    pols = {p.agent_name: p for p in (await db.execute(select(AiAgentPolicies))).scalars().all()}
    providers = {p.name: p for p in (await db.execute(select(AiProviders))).scalars().all()}
    for a in agents:
        nodes: dict[str, dict] = {}
        edges: dict[tuple, dict] = {}
        def prog(name, exe=None, user=None):
            k = f"prog:{name or 'unknown'}"
            nodes.setdefault(k, {"id": k, "kind": "program", "label": name or "unknown", "exe": exe, "user": user, "edges": 0})
            return k
        # AI providers
        flows = (await db.execute(select(AiFlows).where(AiFlows.agent_name == a, AiFlows.last_seen >= since))).scalars().all()
        pol = pols.get(a); ov = (pol.overrides if pol else {}) or {}
        for f in flows:
            p = providers.get(f.provider_name)
            eff = ov.get(f.provider_name) or (p.policy if p else "monitor")
            pk = f"ai:{f.provider_name}"
            nodes.setdefault(pk, {"id": pk, "kind": "ai", "label": f.provider_name, "category": f.category,
                                  "sanctioned": bool(f.sanctioned), "policy": eff,
                                  "blocked": eff == "block" and bool(pol and pol.mode == "enforce")})
            src = prog(f.process_name, f.process_executable, f.user_name)
            e = edges.setdefault((src, pk), {"source": src, "target": pk, "hits": 0, "bytes_out": 0, "kind": "ai",
                                             "matched_by": f.matched_by, "remote_host": f.remote_host})
            e["hits"] += f.hits or 0; e["bytes_out"] += f.bytes_out or 0
        # data stores (monitoring credentials on this agent)
        for c in (await db.execute(select(CredentialStorage).where(CredentialStorage.agent_name == a))).scalars().all():
            engine = canon_engine(c.engine)
            sk = f"store:{engine}:{c.service_name}"
            nodes.setdefault(sk, {"id": sk, "kind": "datastore", "label": c.service_name, "engine": engine, "host": c.host, "port": c.port})
        # other external destinations by program, from network events (top talkers)
        rows = (await db.execute(
            select(NetworkEvents.process_name, NetworkEvents.network_dst_ip, NetworkEvents.network_dst_port, func.count(), func.sum(NetworkEvents.network_bytes_sent))
            .where(NetworkEvents.agent_name == a, NetworkEvents.timestamp >= since,
                   NetworkEvents.network_is_private_ip.isnot(True), NetworkEvents.action != "close",
                   NetworkEvents.network_dst_ip.isnot(None), NetworkEvents.network_dst_ip != "")
            .group_by(NetworkEvents.process_name, NetworkEvents.network_dst_ip, NetworkEvents.network_dst_port)
            .order_by(func.count().desc()).limit(300))).all()
        # observed connections to data-store ports (internal databases are private addresses)
        db_rows = (await db.execute(
            select(NetworkEvents.process_name, NetworkEvents.network_dst_ip, NetworkEvents.network_dst_port, func.count())
            .where(NetworkEvents.agent_name == a, NetworkEvents.timestamp >= since,
                   NetworkEvents.network_dst_port.in_(list(DATASTORE_PORTS)), NetworkEvents.action != "close",
                   NetworkEvents.network_direction == "outbound", NetworkEvents.network_dst_ip.isnot(None))
            .group_by(NetworkEvents.process_name, NetworkEvents.network_dst_ip, NetworkEvents.network_dst_port)
            .order_by(func.count().desc()).limit(100))).all()
        names = await _dns_names(db, a, {r[1] for r in rows} | {r[1] for r in db_rows}, since - timedelta(days=1))
        ai_ips = {f.remote_ip for f in flows if f.remote_ip}
        for pname, ip, port, n in db_rows:
            engine = DATASTORE_PORTS.get(port, "datastore")
            sk = f"store:{engine}:{ip}:{port}"
            nodes.setdefault(sk, {"id": sk, "kind": "datastore", "label": f"{names.get(ip, ip)}:{port}",
                                  "engine": engine, "host": ip, "port": port, "observed": True})
            src = prog(pname)
            e = edges.setdefault((src, sk), {"source": src, "target": sk, "hits": 0, "bytes_out": 0, "kind": "datastore"})
            e["hits"] += int(n or 0)
        for pname, ip, port, n, b in rows:
            if ip in ai_ips or port in DATASTORE_PORTS:
                continue                                  # already shown as an AI / data-store edge
            dk = f"host:{ip}"
            nodes.setdefault(dk, {"id": dk, "kind": "external", "label": names.get(ip, ip), "ip": ip, "port": port})
            src = prog(pname)
            e = edges.setdefault((src, dk), {"source": src, "target": dk, "hits": 0, "bytes_out": 0, "kind": "external", "port": port})
            e["hits"] += int(n or 0); e["bytes_out"] += int(b or 0)
        # programs that touch monitored data stores (DB clients seen in network events to the store host:port)
        stores = [v for v in nodes.values() if v["kind"] == "datastore" and v.get("host") and not v.get("observed")]
        for st in stores:
            hits = (await db.execute(
                select(NetworkEvents.process_name, func.count()).where(
                    NetworkEvents.agent_name == a, NetworkEvents.timestamp >= since,
                    NetworkEvents.network_dst_ip.in_(_host_ips(st["host"])), NetworkEvents.action != "close",
                    *([NetworkEvents.network_dst_port == st["port"]] if st.get("port") else []))
                .group_by(NetworkEvents.process_name).order_by(func.count().desc()).limit(20))).all()
            for pname, n in hits:
                src = prog(pname)
                edges.setdefault((src, st["id"]), {"source": src, "target": st["id"], "hits": int(n or 0), "bytes_out": 0, "kind": "datastore"})
        for e in edges.values():
            nodes[e["source"]]["edges"] += 1
        progs = sorted((v for v in nodes.values() if v["kind"] == "program"), key=lambda v: -v["edges"])[:limit_programs]
        keep = {p["id"] for p in progs}
        edge_list = [e for e in edges.values() if e["source"] in keep]
        used = keep | {e["target"] for e in edge_list}
        out.append({"agent_name": a, "mode": pol.mode if pol else "observe",
                    "nodes": [v for v in nodes.values() if v["id"] in used], "edges": edge_list,
                    "counts": {"programs": len(progs), "ai": sum(1 for v in nodes.values() if v["kind"] == "ai"),
                               "datastores": sum(1 for v in nodes.values() if v["kind"] == "datastore"), "external": sum(1 for v in nodes.values() if v["kind"] == "external" and v["id"] in used)}})
    return standard_success_response(data={"workstations": out, "window_hours": hours}, message="software flow")
