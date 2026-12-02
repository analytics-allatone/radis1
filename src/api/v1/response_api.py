"""IP drill-down and response actions.

/response/ip/{ip}            everything the platform knows about one address:
                             geo, per-process network activity, files changed
                             on the involved agents during the activity window,
                             WAF hits, AI flows, firewall verdicts, block state.
/response/block|unblock      manual blocklist actions (audited via created_by)
/response/blocklist          current list
/response/policy             the admin automation policy (GET/PUT)
/response/firewall-commands  copy-paste block rules for Cisco/FortiGate/PAN-OS

Enforcement model: the blocklist is authoritative here and the auto-engine
feeds it. The WAF gateways deny listed sources, the firewall-commands endpoint
generates per-vendor perimeter rules, and since v8.8 the endpoint agents enforce
it too — each row has a direction (inbound / outbound / both) and a scope (all
agents / groups / specific agents / perimeter only); see response/endpoint_block.py.

/response/endpoint           per-agent enforcement state (backend, errors, in sync)
/response/endpoint/push      re-send the endpoint lists now

v9.1: a block (IP or software hash) is also pushed to the antivirus connectors
(av/service.py); an unblock asks them to remove it. The Blocking dashboard shows
the per-connector result ("Defender ✓, Sophos ✗ (401)").
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Optional

from auth import rbac   # v9.3 organization / agent scope
from auth.rbac import Principal, require
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, func, or_
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from db.db import get_async_db
from models.aiflow_model import AiFlows
from models.event_model import NetworkEvents, FileEvents, ProcessEvents
from models.response_model import BlockedIps, ResponsePolicy
from models.syslog_model import FirewallEvents
from models.waf_model import WafEvents
from response.engine import get_policy
from response import endpoint_block as eb
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from waf_engine import containment
from xdr import geo as xdr_geo

response_router = APIRouter(prefix="/response")


def _iso(ts):
    return ts.isoformat() if ts else None


@response_router.get("/ip/{ip}")
async def ip_drilldown(ip: str, hours: int = Query(24, ge=1, le=24 * 30),
                       db: AsyncSession = Depends(get_async_db)):
    """Returns everything known about one IP for the last `hours`: geo, per-process
    network activity with process identity, files changed on those agents during the
    connection window, recent connections, firewall verdicts, WAF events, AI flows
    and its block state across the blocklist and site deny lists. When a blocklist
    entry covers the address, `endpoint` gives its direction and scope, each in-scope
    agent's enforcement (enforced / pending / offline / error / partial / skipped, with
    backend and error text) and the attempts the agents' firewalls dropped since the
    block: per-direction timeline, by agent, by agent → process, latest rows.
    v9.3: `host_agents` are the enrolled agents that own the address (machine name, OS,
    online — the pivot to the desktop drill-down), `subnet` its /24 (IPv4) or /64 (IPv6),
    `private`, and `ports` the destination ports seen on it (endpoint connections and
    firewall syslog counts, `listening` when an agent at this address listens on it)."""
    ip = ip.strip()
    since = datetime.now(timezone.utc) - timedelta(hours=hours)

    # geo (cache/GeoLite2/online — same chain as the map)
    geo = (await xdr_geo.locate_many([ip])).get(ip) or {}

    # ── endpoint telemetry: which process on which agent talked to it ───────
    net = (await db.execute(
        select(NetworkEvents.agent_name, NetworkEvents.process_name,
               NetworkEvents.process_executable, NetworkEvents.network_direction,
               func.count(), func.min(NetworkEvents.timestamp),
               func.max(NetworkEvents.timestamp),
               func.coalesce(func.sum(NetworkEvents.network_bytes_sent), 0),
               func.coalesce(func.sum(NetworkEvents.network_bytes_recv), 0))
        .where(NetworkEvents.timestamp >= since,
               or_(NetworkEvents.network_dst_ip == ip, NetworkEvents.network_src_ip == ip))
        .group_by(NetworkEvents.agent_name, NetworkEvents.process_name,
                  NetworkEvents.process_executable, NetworkEvents.network_direction)
        .order_by(func.count().desc()).limit(40))).all()

    processes = [{
        "agent_name": r[0], "process_name": r[1] or "unknown",
        "process_executable": r[2], "direction": r[3],
        "events": r[4], "first_seen": _iso(r[5]), "last_seen": _iso(r[6]),
        "bytes_out": int(r[7]), "bytes_in": int(r[8]),
    } for r in net]

    window_lo = min((r[5] for r in net), default=None)
    window_hi = max((r[6] for r in net), default=None)
    agents = sorted({r[0] for r in net if r[0]})
    proc_names = sorted({r[1] for r in net if r[1]})

    # enrich the processes with their latest process-event identity (hash, cmdline)
    proc_detail = {}
    if proc_names:
        rows = (await db.execute(
            select(ProcessEvents.agent_name, ProcessEvents.process_name,
                   ProcessEvents.process_command_line, ProcessEvents.process_sha256,
                   ProcessEvents.process_user, func.max(ProcessEvents.timestamp))
            .where(ProcessEvents.agent_name.in_(agents) if agents else True,
                   ProcessEvents.process_name.in_(proc_names))
            .group_by(ProcessEvents.agent_name, ProcessEvents.process_name,
                      ProcessEvents.process_command_line, ProcessEvents.process_sha256,
                      ProcessEvents.process_user)
            .limit(80))).all()
        for a, n, cmd, sha, user, _ in rows:
            proc_detail.setdefault((a, n), {"command_line": cmd, "sha256": sha, "user": user})
    for p in processes:
        p.update(proc_detail.get((p["agent_name"], p["process_name"]), {}))
    # v8.8: software blocks that match these processes
    from response import software_block as sb
    sw_rules = await sb.live_rules(db)
    for p in processes:
        p["software_blocks"] = [{"id": r.id, "summary": sb.describe(r), "scope_label": eb.scope_label(r)}
                                for r in sw_rules if sb.rule_matches(r, p["process_name"], p.get("process_executable"),
                                                                     p.get("sha256"))]

    # ── files changed on those agents while the IP was active ──────────────
    files = []
    if agents and window_lo and window_hi:
        lo = window_lo - timedelta(minutes=5)
        hi = window_hi + timedelta(minutes=5)
        frows = (await db.execute(
            select(FileEvents).where(
                FileEvents.agent_name.in_(agents),
                FileEvents.timestamp >= lo, FileEvents.timestamp <= hi)
            .order_by(FileEvents.timestamp.desc()).limit(25))).scalars().all()
        files = [{
            "agent_name": f.agent_name, "action": f.action, "path": f.file_path,
            "name": f.file_name, "size": f.file_size_bytes, "sha256": f.file_sha256,
            "user": f.user_name, "timestamp": _iso(f.timestamp),
            "note": "changed on this agent during the connection window",
        } for f in frows]

    # recent raw connections
    recent = (await db.execute(
        select(NetworkEvents.agent_name, NetworkEvents.process_name,
               NetworkEvents.network_dst_port, NetworkEvents.network_transport,
               NetworkEvents.network_direction, NetworkEvents.timestamp)
        .where(NetworkEvents.timestamp >= since,
               or_(NetworkEvents.network_dst_ip == ip, NetworkEvents.network_src_ip == ip))
        .order_by(NetworkEvents.timestamp.desc()).limit(15))).all()

    # ── perimeter telemetry ────────────────────────────────────────────────
    fw = (await db.execute(
        select(FirewallEvents.action, func.count())
        .where(FirewallEvents.timestamp >= since,
               or_(FirewallEvents.src_ip == ip, FirewallEvents.dst_ip == ip))
        .group_by(FirewallEvents.action))).all()

    waf = (await db.execute(
        select(WafEvents).where(WafEvents.src_ip == ip,
                                WafEvents.timestamp >= since)
        .order_by(WafEvents.timestamp.desc()).limit(10))).scalars().all()

    flows = (await db.execute(
        select(AiFlows).where(AiFlows.remote_ip == ip)
        .order_by(AiFlows.last_seen.desc()).limit(10))).scalars().all()

    block = (await db.execute(
        select(BlockedIps).where(BlockedIps.ip == ip))).scalars().first()
    # the blocklist AND every site deny list that covers this address
    state = await containment.ip_block_state(db, ip)

    # ── endpoint enforcement (v8.8): the row covering this address, who enforces
    # it, and the attempts the agents' firewalls dropped since ─────────────────
    rows = await eb.active_rows(db)
    cover = eb.Matcher(rows).match(ip)
    endpoint = None
    if cover is not None:
        enf = await eb.enforcement_for_row(db, cover, rows=rows)
        since_block = cover.blocked_at or cover.created_at
        endpoint = {
            "entry": cover.ip, "direction": eb.row_direction(cover), "scope": eb.row_scope(cover),
            "scope_groups": cover.scope_groups or [], "scope_agents": cover.scope_agents or [],
            "scope_label": eb.scope_label(cover), "blocked_at": _iso(since_block),
            "enforcement": enf, "summary": eb.summarize(enf),
            "attempts": await eb.attempts(db, cover.ip, max(since, since_block) if since_block else since),
        }
        for p in processes:        # telemetry seen after the block = attempts (or traffic not yet enforced)
            last = p.get("last_seen")
            p["after_block"] = bool(since_block and last and last >= since_block.isoformat())

    # ── v9.3: the machine behind the address, its subnet and the ports seen on it ──
    from xdr import drill as xdrill
    host_agents = await xdrill.agents_at_ip(db, ip)
    port_rows = (await db.execute(
        select(NetworkEvents.network_dst_port, func.count(), func.max(NetworkEvents.timestamp))
        .where(NetworkEvents.timestamp >= since, NetworkEvents.network_dst_ip == ip, NetworkEvents.network_dst_port > 0)
        .group_by(NetworkEvents.network_dst_port).order_by(func.count().desc()).limit(30))).all()
    fw_ports = (await db.execute(
        select(FirewallEvents.dst_port, func.count())
        .where(FirewallEvents.timestamp >= since, FirewallEvents.dst_ip == ip, FirewallEvents.dst_port > 0)
        .group_by(FirewallEvents.dst_port).order_by(func.count().desc()).limit(30))).all()
    ports: dict[int, dict] = {}
    for p, n, last in port_rows:
        ports[int(p)] = {"port": int(p), "service": xdrill.service_name(p), "endpoint": int(n), "firewall": 0, "last_seen": _iso(last)}
    for p, n in fw_ports:
        ports.setdefault(int(p), {"port": int(p), "service": xdrill.service_name(p), "endpoint": 0, "firewall": 0, "last_seen": None})["firewall"] = int(n)
    if host_agents:
        names = [a["agent_name"] for a in host_agents]
        for p, n, last in (await db.execute(
                select(NetworkEvents.network_src_port, func.count(), func.max(NetworkEvents.timestamp))
                .where(NetworkEvents.timestamp >= since, NetworkEvents.agent_name.in_(names),
                       func.upper(func.coalesce(NetworkEvents.network_connection_status, "")) == "LISTEN")
                .group_by(NetworkEvents.network_src_port).limit(50))).all():
            if p:
                ports.setdefault(int(p), {"port": int(p), "service": xdrill.service_name(p), "endpoint": 0, "firewall": 0,
                                          "last_seen": _iso(last)})["listening"] = True
    addr = xdrill._addr(ip)

    return standard_success_response(data={
        "ip": ip, "window_hours": hours,
        "host_agents": host_agents,
        "subnet": xdrill.subnet_of(ip),
        "private": bool(addr and addr.is_private),
        "ports": sorted(ports.values(), key=lambda x: -(x["endpoint"] + x["firewall"]))[:40],
        "geo": {"city": geo.get("city"), "country": geo.get("country"),
                "lat": geo.get("lat"), "lng": geo.get("lng")},
        "blocked": state["blocked"],
        "block": ({"source": block.source, "reason": block.reason,
                   "created_by": block.created_by, "created_at": _iso(block.created_at)}
                  if block and block.active else
                  ({**state["blocklist"], "created_at": None} if state["blocklist"] else
                   ({"source": "site deny list", "reason": "denied on " + ", ".join(x["hostname"] for x in state["sites"]),
                     "created_by": None, "created_at": None} if state["sites"] else None))),
        "denied_on_sites": state["sites"],
        "endpoint": endpoint,
        "processes": processes,
        "files": files,
        "recent_connections": [{
            "agent_name": r[0], "process_name": r[1], "port": r[2],
            "transport": r[3], "direction": r[4], "timestamp": _iso(r[5]),
        } for r in recent],
        "firewall": {a or "unknown": n for a, n in fw},
        "waf_events": [{
            "hostname": w.hostname, "rule_kind": w.rule_kind, "action": w.action,
            "path": w.path, "severity": w.severity, "timestamp": _iso(w.timestamp),
        } for w in waf],
        "ai_flows": [{
            "agent_name": f.agent_name, "process_name": f.process_name,
            "provider_name": f.provider_name, "hits": f.hits,
            "sanctioned": bool(f.sanctioned), "last_seen": _iso(f.last_seen),
        } for f in flows],
    }, message="ip drill-down")


# ── blocklist actions ────────────────────────────────────────────────────
class BlockRequest(BaseModel):
    ip: Optional[str] = Field(None, max_length=64)
    ips: Optional[list[str]] = Field(None, description="several IPs / CIDR ranges at once")
    reason: Optional[str] = None
    deny_on_sites: bool = True        # also add to every protected site's IP deny list
    direction: Optional[str] = Field(None, description="inbound | outbound | both (endpoint enforcement; default both)")
    scope: Optional[str] = Field(None, description="all | groups | agents | none (default all)")
    scope_groups: Optional[list[str]] = Field(None, description="agent group names when scope=groups")
    scope_agents: Optional[list[str]] = Field(None, description="agent names when scope=agents")
    expires_hours: Optional[int] = Field(None, ge=1, le=24 * 365,
                                         description="v9.1: release automatically after this many hours (none = until unblocked)")
    skip_invalid: bool = Field(False, description="v9.1: block the valid entries and report the bad ones per entry "
                                                  "instead of refusing the whole request")

    def all_ips(self) -> list[str]:
        return containment.split_values(list(self.ips or []) + ([self.ip] if self.ip else []))


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


@response_router.post("/block")
async def block_ip(req: BlockRequest, request: Request,
                   db: AsyncSession = Depends(get_async_db),
                   user: dict = Depends(verify_token)):
    """Block one address or many: IPs, CIDR ranges and (v9.1) IP ranges such as
    `10.0.0.1-10.0.0.50`, which are expanded to CIDRs — up to 50 000 entries in one
    request. The answer carries one result per entry (`results`: entry, the addresses it
    became, or its error). Invalid entries make the request fail with 400 unless
    `skip_invalid` is set, in which case the valid ones are blocked and the bad ones are
    only reported. `direction` (inbound / outbound / both, default both) and `scope`
    (all agents / groups / specific agents / none = perimeter only, default all) decide
    what the endpoint agents drop; `expires_hours` (v9.1) releases the block automatically
    (the response engine sweeps every minute). Blocking an address that is already blocked
    updates its direction, scope and expiry. The changed lists are pushed to the affected
    agents over MQTT (`ip_block`) in the background; `endpoint_agents` says how many were
    targeted. 400 on invalid input."""
    entries = containment.norm_entries(req.all_ips(), "ip")
    bad = [e for e in entries if e["error"]]
    if bad and not req.skip_invalid:
        raise HTTPException(400, "; ".join(e["error"] for e in bad[:50])
                            + (f" … and {len(bad) - 50} more" if len(bad) > 50 else ""))
    ips = [v for e in entries for v in e["values"]]
    if len(ips) > containment.MAX_LIST_ENTRIES:
        raise HTTPException(400, f"{len(ips)} addresses — the maximum for one request is {containment.MAX_LIST_ENTRIES}")
    if not ips:
        raise HTTPException(400, "give ip or ips" if not bad else "none of the entries is a valid address: "
                            + "; ".join(e["error"] for e in bad[:10]))
    try:
        direction = eb.norm_direction(req.direction)
        scope = eb.norm_scope(req.scope, req.scope_groups, req.scope_agents)
    except ValueError as e:
        raise HTTPException(400, str(e))
    expires_at = (datetime.now(timezone.utc) + timedelta(hours=req.expires_hours)) if req.expires_hours else None
    sites: set[str] = set()
    scopes = []
    for ip in ips:
        r = await containment.block_ip(db, ip, _who(user), req.reason or "blocked from the console",
                                       deny_on_sites=req.deny_on_sites, direction=direction,
                                       scope=scope[0], scope_groups=scope[1], scope_agents=scope[2],
                                       expires_at=expires_at)
        sites.update(r["sites"])
        scopes += [r["prev_scope"], r["scope"]]
    await audit(db, request, action="response.block", actor=user, target_type="ip",
                target_id=",".join(ips)[:250],
                detail={"ips": ips[:1000], "count": len(ips), "invalid": [e["entry"] for e in bad][:200],
                        "reason": req.reason, "direction": direction, "scope": scope[0],
                        "scope_groups": scope[1], "scope_agents": scope[2],
                        "expires_at": _iso(expires_at)}, commit=False)
    await db.commit()
    n_agents = await containment.push_scopes(db, scopes)
    n_av = eb.av_fanout(ips, req.reason or "blocked from the console")              # v9.1 antivirus connectors
    where = (f" on the blocklist and {len(sites)} site(s)" if sites else " on the blocklist")
    ep = (" — endpoint enforcement off (perimeter only)" if scope[0] == "none" else
          f" — {direction} enforcement sent to {n_agents} agent(s)" if n_agents else
          " — no agent in scope yet")
    results = [{"entry": e["entry"], "ips": e["values"], "ok": not e["error"],
                "error": e["error"], "duplicate": e["duplicate"]} for e in entries]
    return standard_success_response(
        data={"ip": ips[0], "ips": ips, "blocked": True, "sites": sorted(sites), "direction": direction,
              "scope": scope[0], "scope_groups": scope[1], "scope_agents": scope[2], "endpoint_agents": n_agents,
              "expires_at": _iso(expires_at), "results": results, "invalid": len(bad),
              "antivirus_push": bool(n_av)},
        message=(f"{ips[0]} blocked" if len(ips) == 1 else f"{len(ips)} addresses blocked")
                + (f" ({len(bad)} invalid entr{'y' if len(bad) == 1 else 'ies'} skipped)" if bad else "")
                + where + ep + (f" · expires in {req.expires_hours} h" if req.expires_hours else "")
                + " · gateways apply it on their next sync (~10 s)")


@response_router.post("/unblock")
async def unblock_ip(req: BlockRequest, request: Request, db: AsyncSession = Depends(get_async_db),
                     user: dict = Depends(verify_token)):
    """Release from the blocklist AND from every site's IP deny list (a block made
    from a WAF drill-down writes both, so both must be cleared). The agents that
    enforced it receive their new list over MQTT and remove the firewall rules; the
    antivirus connectors are asked to remove the indicator (v9.1)."""
    ips, errs = containment.norm_list(req.all_ips(), "ip")
    if errs:
        raise HTTPException(400, "; ".join(errs))
    if not ips:
        raise HTTPException(400, "give ip or ips")
    released, sites, scopes = [], set(), []
    for ip in ips:
        r = await containment.release_ip(db, ip, _who(user))
        if r["blocklist_released"] or r["sites"]:
            released.append(ip)
        sites.update(r["sites"])
        scopes.append(r["prev_scope"])
    if not released:
        raise HTTPException(404, "none of these addresses is blocked")
    await audit(db, request, action="response.unblock", actor=user, target_type="ip",
                target_id=",".join(released)[:250], detail={"ips": released}, commit=False)
    await db.commit()
    n_agents = await containment.push_scopes(db, scopes)
    eb.av_fanout(released, remove=True)                                             # v9.1: remove the AV indicators
    return standard_success_response(
        data={"ip": released[0], "ips": released, "blocked": False, "sites": sorted(sites),
              "endpoint_agents": n_agents},
        message=(f"{released[0]} released" if len(released) == 1 else f"{len(released)} addresses released")
                + (f" (also removed from {len(sites)} site deny list(s))" if sites else "")
                + (f" — rules removed on {n_agents} agent(s)" if n_agents else "")
                + " · gateways apply it on their next sync (~10 s)")


@response_router.get("/blocklist")
async def blocklist(include_released: bool = Query(False),
                    db: AsyncSession = Depends(get_async_db)):
    """Everything that is denied: global blocklist rows (with the sites that also
    deny them) plus addresses that are only on a site's IP deny list. v8.8: each row
    carries its endpoint direction and scope, an enforcement summary over the agents
    in scope (targeted / enforced / pending / offline / error / partial / skipped) and
    the attempts the agents' firewalls dropped in the last 24 h."""
    from models.waf_model import WafRules, WafSites
    stmt = select(BlockedIps).order_by(BlockedIps.created_at.desc()).limit(500)
    if not include_released:
        stmt = stmt.where(BlockedIps.active.is_(True))
    rows = (await db.execute(stmt)).scalars().all()
    hosts = {s.id: s.hostname for s in (await db.execute(select(WafSites))).scalars().all()}
    deny_by_ip: dict[str, list[str]] = {}
    for r in (await db.execute(select(WafRules).where(WafRules.kind == "ip_acl",
                                                      WafRules.enabled.is_(True)))).scalars().all():
        for d in (r.config or {}).get("deny", []):
            try:
                key = containment.norm_addr(d)
            except ValueError:
                key = d
            deny_by_ip.setdefault(key, []).append(hosts.get(r.site_id, f"site {r.site_id}"))
    agents = await eb.agent_index(db)
    st_map = await eb.states(db)
    act = await eb.active_rows(db)
    tried = await eb.attempts_count(db, datetime.now(timezone.utc) - timedelta(hours=24))
    out = []
    for r in rows:
        enf = await eb.enforcement_for_row(db, r, agents=agents, st_map=st_map, rows=act) if r.active else []
        out.append({
            "ip": r.ip, "reason": r.reason, "source": r.source, "active": r.active,
            "created_by": r.created_by, "created_at": _iso(r.created_at),
            "released_at": _iso(r.released_at), "sites": sorted(deny_by_ip.pop(r.ip, [])),
            "direction": eb.row_direction(r), "scope": eb.row_scope(r),
            "scope_groups": r.scope_groups or [], "scope_agents": r.scope_agents or [],
            "scope_label": eb.scope_label(r), "blocked_at": _iso(r.blocked_at or r.created_at),
            "expires_at": _iso(r.expires_at),
            "endpoint": eb.summarize(enf), "attempts_24h": tried.get(r.ip, 0),
        })
    for ip, sites in sorted(deny_by_ip.items()):
        out.append({"ip": ip, "reason": "on the site IP deny list", "source": "site policy", "active": True,
                    "created_by": None, "created_at": None, "released_at": None, "sites": sorted(sites),
                    "direction": "inbound", "scope": "none", "scope_groups": [], "scope_agents": [],
                    "scope_label": "WAF sites only", "blocked_at": None, "expires_at": None,
                    "endpoint": eb.summarize([]), "attempts_24h": 0})
    return standard_success_response(data=out, message="blocklist")


# ── admin automation policy ──────────────────────────────────────────────
class PolicyUpdate(BaseModel):
    auto_block_bots: Optional[bool] = None
    bot_threshold: Optional[int] = Field(None, ge=3, le=10_000)
    window_minutes: Optional[int] = Field(None, ge=5, le=24 * 60)
    raise_alert: Optional[bool] = None


def _policy(p: ResponsePolicy) -> dict:
    return {"auto_block_bots": p.auto_block_bots, "bot_threshold": p.bot_threshold,
            "window_minutes": p.window_minutes, "raise_alert": p.raise_alert,
            "updated_by": p.updated_by, "updated_at": _iso(p.updated_at)}


@response_router.get("/policy")
async def read_policy(db: AsyncSession = Depends(get_async_db)):
    """Returns the admin automation policy: auto_block_bots, bot_threshold,
    window_minutes, raise_alert and who last updated it."""
    return standard_success_response(data=_policy(await get_policy(db)),
                                     message="response policy")


@response_router.put("/policy")
async def write_policy(req: PolicyUpdate, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """Updates the automation policy fields present in the body (auto_block_bots,
    bot_threshold, window_minutes, raise_alert) and records the editor. Raises 403
    unless the caller is an admin."""
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can change the response policy")
    p = await get_policy(db)
    for f in ("auto_block_bots", "bot_threshold", "window_minutes", "raise_alert"):
        v = getattr(req, f)
        if v is not None:
            setattr(p, f, v)
    p.updated_by = user.get("email") or "admin"
    await db.commit()
    await db.refresh(p)   # commit expires attributes; re-load before serialising
    return standard_success_response(data=_policy(p), message="response policy updated")


# ── perimeter enforcement helpers ────────────────────────────────────────
@response_router.get("/firewall-commands")
async def firewall_commands(ip: Optional[str] = Query(None),
                            db: AsyncSession = Depends(get_async_db)):
    """Copy-paste block rules for perimeter devices and hosts without an agent: one IP,
    or the whole active blocklist. Host rules (Linux iptables, Windows netsh) follow each
    entry's direction (inbound → INPUT / dir=in, outbound → OUTPUT / dir=out)."""
    rows = await eb.active_rows(db)
    if ip:
        cover = eb.Matcher(rows).match(ip.strip().split("/")[0])
        items = [(ip.strip(), eb.row_direction(cover) if cover else "both")]
    else:
        items = [(r.ip, eb.row_direction(r)) for r in rows]
    ips = [i for i, _ in items]
    if not ips:
        return standard_success_response(data={"vendors": []}, message="blocklist is empty")

    cisco = ["object-group network GL-BLOCKLIST"] + \
            [f" network-object host {i}" for i in ips] + \
            ["access-list OUTSIDE_IN deny ip object-group GL-BLOCKLIST any"]
    forti = ["config firewall address"] + \
            sum([[f' edit "GL-BLOCK-{i}"', f"  set subnet {i} 255.255.255.255", " next"]
                 for i in ips], []) + ["end"]
    pan = [f"set address GL-BLOCK-{i} ip-netmask {i}/32" for i in ips] + \
          ["set rulebase security rules GL-BLOCKLIST from any to any "
           "source [ " + " ".join(f"GL-BLOCK-{i}" for i in ips) + " ] action deny"]
    linux, windows = [], []
    for i, d in items:
        ipt = "ip6tables" if ":" in i else "iptables"
        if "inbound" in eb.directions_of(d):
            linux.append(f"{ipt} -I INPUT -s {i} -j DROP")
            windows.append(f'netsh advfirewall firewall add rule name="GuardLynx block {i} in" dir=in action=block remoteip={i}')
        if "outbound" in eb.directions_of(d):
            linux.append(f"{ipt} -I OUTPUT -d {i} -j DROP")
            windows.append(f'netsh advfirewall firewall add rule name="GuardLynx block {i} out" dir=out action=block remoteip={i}')

    return standard_success_response(data={"count": len(ips), "vendors": [
        {"id": "cisco_asa", "label": "Cisco ASA", "commands": "\n".join(cisco)},
        {"id": "fortigate", "label": "FortiGate", "commands": "\n".join(forti)},
        {"id": "paloalto", "label": "PAN-OS", "commands": "\n".join(pan)},
        {"id": "linux", "label": "Linux iptables", "commands": "\n".join(linux)},
        {"id": "windows", "label": "Windows Firewall (netsh)", "commands": "\n".join(windows)},
    ]}, message="block rules generated")


# ── endpoint enforcement (v8.8) ──────────────────────────────────────────
@response_router.get("/endpoint")
async def endpoint_status(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Endpoint IP-block enforcement per agent: group, online state, how many blocklist
    entries (inbound / outbound) and software rules its effective policy holds, whether it confirmed the
    current list (in sync), its firewall backend (windows-firewall / nftables / iptables),
    rule count, last error (e.g. firewall turned off) and warnings, plus the agent groups
    (for the block scope picker) and the agents' dropped attempts in the last 24 h."""
    from response import software_block as sb
    agents = await eb.agent_index(db)
    rows = await eb.active_rows(db)
    software = await sb.live_rules(db)
    st_map = await eb.states(db)
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    from models.response_model import IpBlockEvents
    tried = dict((await db.execute(
        select(IpBlockEvents.agent_name, func.coalesce(func.sum(IpBlockEvents.attempts), 0))
        .where(IpBlockEvents.timestamp >= since).group_by(IpBlockEvents.agent_name))).all())
    out = []
    for a in agents:
        eff = await eb.effective_list(db, a["agent_name"], rows=rows, agents=agents, software=software)
        st = st_map.get(a["agent_name"])
        info = eb.agent_status_for(a, st, eff["hash"])
        out.append({**info, "version": a.get("version"), "status_agent": a.get("status"),
                    "entries": len(eff["entries"]),
                    "inbound": sum(1 for e in eff["entries"] if "inbound" in eb.directions_of(e["direction"])),
                    "outbound": sum(1 for e in eff["entries"] if "outbound" in eb.directions_of(e["direction"])),
                    "software": len(eff["software"]),
                    "hash": eff["hash"], "applied_hash": st.applied_hash if st else None,
                    "skipped": (st.skipped or []) if st else [],
                    "pushed_at": _iso(st.pushed_at) if st else None,
                    "attempts_24h": int(tried.get(a["agent_name"], 0))})
    groups = {}
    for a in agents:
        if a["group"]:
            groups[a["group"]] = groups.get(a["group"], 0) + 1
    for g in await eb.group_names(db):
        groups.setdefault(g, 0)
    return standard_success_response(data={
        "agents": out,
        "groups": [{"group": g, "agents": n} for g, n in sorted(groups.items())],
        "summary": eb.summarize(out) | {"entries": len(rows), "software_rules": len(software)},
    }, message="endpoint enforcement")


class PushRequest(BaseModel):
    agent_name: Optional[str] = None


@response_router.post("/endpoint/push")
async def endpoint_push(req: PushRequest, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token)):
    """Re-sends the effective endpoint blocklist now (`ip_block` over MQTT) to one agent,
    or to every enrolled agent when `agent_name` is omitted, waits up to 15 s for the
    replies and returns per agent whether it answered and what it enforced. Agents that do
    not answer apply the list when they reconnect. 404 for an unknown agent; 403 for
    view-only users."""
    if user.get("role") not in ("super_admin", "admin", "analyst"):
        raise HTTPException(403, "only an admin or analyst can push endpoint block lists")
    names = None
    if req.agent_name:
        if req.agent_name not in {a["agent_name"] for a in await eb.agent_index(db)}:
            raise HTTPException(404, "agent not found")
        names = [req.agent_name]
    res = await eb.push_many(names)
    ok = sum(1 for r in res if r.get("delivered"))
    return standard_success_response(data={"results": res, "delivered": ok, "targeted": len(res)},
                                     message=f"list sent — {ok}/{len(res)} agent(s) confirmed")


# ── software blocking (v8.8) ─────────────────────────────────────────────
class SoftwareIdentity(BaseModel):
    name: Optional[str] = Field(None, max_length=255, description="display name, e.g. chrome.exe")
    sha256: Optional[str] = Field(None, max_length=64)
    path: Optional[str] = Field(None, max_length=1024)
    scope: Optional[str] = Field(None, description="all | groups | agents (default all)")
    scope_groups: Optional[list[str]] = None
    scope_agents: Optional[list[str]] = None
    match_name: bool = Field(False, description="agents also match running programs by file name, in any folder "
                                                 "and any version (always on when only a name is given)")


class SoftwareBlockIn(SoftwareIdentity):
    block_network: bool = False
    net_direction: Optional[str] = Field(None, description="inbound | outbound | both (default both)")
    net_target: str = Field("all", description="all | ips | country")
    net_ips: Optional[list[str]] = Field(None, description="addresses / CIDRs when net_target=ips")
    net_country: Optional[str] = Field(None, description="ISO code when net_target=country: the IPs XDR saw for it")
    net_country_minutes: int = Field(1440, ge=1, le=24 * 60)
    block_run: bool = False
    block_by_name: bool = Field(True, description="Windows: also block by image file name (IFEO)")
    remove_exec_bit: bool = Field(False, description="Linux: also remove the execute permission")
    allow_critical: bool = Field(False, description="admin override for system-critical programs")
    confirm: Optional[str] = Field(None, description="must equal the program name when allow_critical is used")
    reason: Optional[str] = None
    expires_hours: Optional[int] = Field(None, ge=1, le=24 * 365)


def _sw_ident(req: SoftwareIdentity):
    from response import software_block as sb
    try:
        sha, path = sb.validate_identity(req.sha256, req.path, req.name)
        scope = eb.norm_scope(req.scope, req.scope_groups, req.scope_agents)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if scope[0] == "none":
        raise HTTPException(400, "a software block needs agents to enforce it (scope all, groups or agents)")
    name = (req.name or sb.base_name(path) or sb.base_name(req.path) or (sha[:12] + "…" if sha else "")).strip()
    return sha, path, name, scope


@response_router.post("/software/preview")
async def software_preview(req: SoftwareIdentity, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_token)):
    """Impact and safety check before blocking a program: which agents ran it or used the network
    with it in the last 24 h (from process / network telemetry, matched by sha256 or path — and by file name
    with `match_name` or when only a name such as chrome.exe is given), how many of
    them the chosen scope covers, whether it is the RADIS-Agent (never blockable) or a system-critical
    program (needs an admin override), and the active rules that already match it."""
    from response import software_block as sb
    from models.response_model import SoftwareBlocks
    sha, path, name, scope = _sw_ident(req)
    imp = await sb.impact(db, sha, path, name, scope, match_name=bool(req.match_name or not (sha or path)))
    safe = sb.safety(name, path)
    existing = [sb.row_json(r) for r in (await db.execute(select(SoftwareBlocks).where(
        SoftwareBlocks.active.is_(True)))).scalars().all() if sb.rule_matches(r, name, path, sha)]
    return standard_success_response(data={"name": name, "sha256": sha, "path": path, "impact": imp,
                                           "safety": safe, "existing": existing}, message="software block preview")


@response_router.post("/software/block")
async def software_block_create(req: SoftwareBlockIn, request: Request, db: AsyncSession = Depends(get_async_db),
                                user: dict = Depends(verify_token)):
    """Blocks a program on the endpoints in scope: its network access (`block_network`: all traffic, or only
    `net_ips` / the IPs XDR saw for `net_country`, in `net_direction`) and/or running it (`block_run`; Windows
    also by image name via IFEO when `block_by_name`; Linux optionally removes the execute bit). Identity is
    sha256 and/or path. The rule is pushed to the agents with the IP blocklist (`ip_block` command). Refuses the
    RADIS-Agent itself; system-critical programs need `allow_critical` from an admin with `confirm` equal to
    the program name. Identity may also be a file name alone (`name`=chrome.exe, or a path without a folder):
    such a rule, and any rule with `match_name`, makes the agents match every program of that file name in any
    folder and any version (self-updating or per-user installs such as Chrome). v9.1: a rule with a sha256 is
    also pushed to the antivirus connectors that can block a hash (`antivirus_push`). 400 on invalid input,
    403 for view-only users or a non-admin override."""
    from response import software_block as sb
    from models.response_model import SoftwareBlocks
    if user.get("role") not in ("super_admin", "admin", "analyst"):
        raise HTTPException(403, "only an admin or analyst can block software")
    sha, path, name, scope = _sw_ident(req)
    if not req.block_network and not req.block_run:
        raise HTTPException(400, "choose what to block: network access and/or running it")
    safe = sb.safety(name, path)
    if safe["agent"]:
        raise HTTPException(400, "this is the RADIS-Agent — it cannot be blocked")
    if safe["critical"] and not req.allow_critical:
        raise HTTPException(400, "refused: " + "; ".join(safe["critical"]) + " — an admin can override with explicit confirmation")
    if req.allow_critical:
        if user.get("role") not in ("super_admin", "admin"):
            raise HTTPException(403, "only an admin can override the system-critical safety check")
        if (req.confirm or "").strip().lower() != name.lower():
            raise HTTPException(400, f"type the program name ({name}) to confirm the override")
    net_ips, label = [], None
    try:
        direction = eb.norm_direction(req.net_direction)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if req.block_network and req.net_target == "ips":
        net_ips, errs = containment.norm_list(req.net_ips or [], "ip")
        if errs:
            raise HTTPException(400, "; ".join(errs))
        if not net_ips:
            raise HTTPException(400, "give the addresses to block for this program")
        label = net_ips[0] if len(net_ips) == 1 else f"{len(net_ips)} addresses"
    elif req.block_network and req.net_target == "country":
        from api.v1.xdr_api import _country_rows, _norm_cc
        cc = _norm_cc(req.net_country or "")
        picked, _ = await _country_rows(db, cc, req.net_country_minutes)
        net_ips = sorted({ip for _, ip, _, _ in picked})[:2000]
        if not net_ips:
            raise HTTPException(400, f"no address of {cc} was seen in the window — nothing to block for this program")
        label = f"country {cc} ({len(net_ips)} IPs)"
    elif req.block_network and req.net_target != "all":
        raise HTTPException(400, "net_target must be all, ips or country")
    row = SoftwareBlocks(
        name=name[:255], sha256=sha, path=path, block_network=req.block_network, net_direction=direction,
        net_target="all" if not req.block_network or req.net_target == "all" else "ips", net_ips=net_ips,
        net_label=label, block_run=req.block_run, block_by_name=req.block_by_name or not (sha or path),
        match_name=bool(req.match_name or not (sha or path)),
        remove_exec_bit=req.remove_exec_bit, allow_critical=bool(req.allow_critical and safe["critical"]),
        scope=scope[0], scope_groups=scope[1], scope_agents=scope[2], reason=req.reason, active=True,
        expires_at=(datetime.now(timezone.utc) + timedelta(hours=req.expires_hours)) if req.expires_hours else None,
        created_by=_who(user))
    db.add(row)
    await db.flush()
    await audit(db, request, action="response.software.block", actor=user, target_type="software",
                target_id=str(row.id), detail={**sb.row_json(row), "override": bool(req.allow_critical)}, commit=False)
    await db.commit()
    await db.refresh(row)
    n = await containment.push_scopes(db, [scope])
    av_pushed = sb.av_fanout(row)                                                  # v9.1: push the sha256 to the AV connectors
    return standard_success_response(data={**sb.row_json(row), "endpoint_agents": n, "antivirus_push": av_pushed},
                                     message=f"{name}: {sb.describe(row)} — sent to {n} agent(s)"
                                             + (" and to the antivirus connectors" if av_pushed else ""))


class SoftwareBulkItem(BaseModel):
    name: Optional[str] = Field(None, max_length=255)
    sha256: Optional[str] = Field(None, max_length=64)
    path: Optional[str] = Field(None, max_length=1024)


class SoftwareBulkIn(BaseModel):
    """v9.1: many programs, one request. `entries` are text tokens (one per line as pasted:
    a program name such as `anydesk.exe`, a full path, or a sha256 — classified by shape);
    `items` are explicit identities. Everything else applies to every rule created."""
    entries: Optional[list[str]] = Field(None, description="program names / paths / sha256, one per entry")
    items: Optional[list[SoftwareBulkItem]] = None
    block_network: bool = True
    net_direction: Optional[str] = Field(None, description="inbound | outbound | both (default both)")
    net_target: str = Field("all", description="all | ips")
    net_ips: Optional[list[str]] = Field(None, description="addresses / CIDRs / ranges when net_target=ips")
    block_run: bool = False
    block_by_name: bool = True
    remove_exec_bit: bool = False
    match_name: bool = True
    scope: Optional[str] = None
    scope_groups: Optional[list[str]] = None
    scope_agents: Optional[list[str]] = None
    reason: Optional[str] = None
    expires_hours: Optional[int] = Field(None, ge=1, le=24 * 365)
    skip_invalid: bool = Field(True, description="create the valid rules and report the rest per entry; "
                                                 "false = refuse the whole request when any entry is bad")


def classify_program_entry(tok: str) -> SoftwareBulkItem:
    """One pasted token → identity: 64 hex = sha256, a folder separator = path, else a file name."""
    t = (tok or "").strip().strip('"')
    if re.fullmatch(r"[0-9a-fA-F]{64}", t):
        return SoftwareBulkItem(sha256=t.lower())
    if re.search(r"[\\/]", t):
        return SoftwareBulkItem(path=t)
    return SoftwareBulkItem(name=t)


@response_router.post("/software-blocks/bulk")
async def software_block_bulk(req: SoftwareBulkIn, request: Request, db: AsyncSession = Depends(get_async_db),
                              user: dict = Depends(verify_token)):
    """v9.1 bulk software block: creates one rule per program in ONE request (one commit, one
    audit entry, one push to the agents) for a list pasted or imported in the console. Each
    entry is a program file name (`anydesk.exe` — matched in any folder and version), a full
    path or a sha256 (`entries`, classified by shape) or an explicit `items` identity. Every
    rule gets the same options: network access (`block_network`, `net_direction`, all traffic
    or `net_ips`) and/or running it (`block_run`, `block_by_name`, `remove_exec_bit`), scope,
    reason and `expires_hours`. Per-entry results: created rule id, `duplicate` when an active
    rule already matches it, or the error — the RADIS-Agent and system-critical programs
    are refused here (no override in bulk: block them one by one with the admin confirmation).
    With `skip_invalid` (default) the good entries are created and the bad ones reported;
    without it any bad entry fails the request with 400. Admin/analyst only (403)."""
    from response import software_block as sb
    from models.response_model import SoftwareBlocks
    if user.get("role") not in ("super_admin", "admin", "analyst"):
        raise HTTPException(403, "only an admin or analyst can block software")
    if not req.block_network and not req.block_run:
        raise HTTPException(400, "choose what to block: network access and/or running it")
    items: list[tuple[str, SoftwareBulkItem]] = []
    for raw in (req.entries or []):
        for line in str(raw).splitlines():          # one program per line (names may contain spaces)
            line = line.strip()
            if line and not line.startswith("#"):
                items.append((line, classify_program_entry(line)))
    for it in (req.items or []):
        items.append(((it.name or it.path or it.sha256 or "").strip(), it))
    if not items:
        raise HTTPException(400, "give the programs to block (entries or items)")
    if len(items) > 5000:
        raise HTTPException(400, f"{len(items)} programs — the maximum for one request is 5000")
    try:
        scope = eb.norm_scope(req.scope, req.scope_groups, req.scope_agents)
        direction = eb.norm_direction(req.net_direction)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if scope[0] == "none":
        raise HTTPException(400, "a software block needs agents to enforce it (scope all, groups or agents)")
    net_ips: list[str] = []
    if req.block_network and req.net_target == "ips":
        net_ips, errs = containment.norm_list(req.net_ips or [], "ip")
        if errs:
            raise HTTPException(400, "; ".join(errs[:20]))
        if not net_ips:
            raise HTTPException(400, "give the addresses to block for these programs")
    elif req.block_network and req.net_target != "all":
        raise HTTPException(400, "net_target must be all or ips")
    label = None if not net_ips else (net_ips[0] if len(net_ips) == 1 else f"{len(net_ips)} addresses")
    existing = (await db.execute(select(SoftwareBlocks).where(SoftwareBlocks.active.is_(True)))).scalars().all()
    expires_at = (datetime.now(timezone.utc) + timedelta(hours=req.expires_hours)) if req.expires_hours else None
    results, rows, seen = [], [], set()
    for entry, it in items:
        try:
            sha, path = sb.validate_identity(it.sha256, it.path, it.name)
        except ValueError as e:
            results.append({"entry": entry, "ok": False, "error": str(e)})
            continue
        name = (it.name or sb.base_name(path) or sb.base_name(it.path) or (sha[:12] + "…" if sha else "")).strip()
        key = (sha, path, (name or "").lower())
        if key in seen:
            results.append({"entry": entry, "ok": False, "duplicate": True, "error": "listed twice"})
            continue
        seen.add(key)
        safe = sb.safety(name, path)
        if safe["agent"]:
            results.append({"entry": entry, "ok": False, "error": "this is the RADIS-Agent — it cannot be blocked"})
            continue
        if safe["critical"]:
            results.append({"entry": entry, "ok": False, "error": "refused: " + "; ".join(safe["critical"])
                            + " — block it on its own with the admin override if you really mean it"})
            continue
        dup = next((r for r in existing + rows if sb.rule_matches(r, name, path, sha)), None)
        if dup is not None and getattr(dup, "id", None):
            results.append({"entry": entry, "ok": False, "duplicate": True, "name": name,
                            "error": f"already blocked by rule #{dup.id} ({sb.describe(dup)})"})
            continue
        row = SoftwareBlocks(
            name=name[:255], sha256=sha, path=path, block_network=req.block_network, net_direction=direction,
            net_target="all" if not req.block_network or not net_ips else "ips", net_ips=net_ips, net_label=label,
            block_run=req.block_run, block_by_name=req.block_by_name or not (sha or path),
            match_name=bool(req.match_name or not (sha or path)), remove_exec_bit=req.remove_exec_bit,
            allow_critical=False, scope=scope[0], scope_groups=scope[1], scope_agents=scope[2], reason=req.reason,
            active=True, expires_at=expires_at, created_by=_who(user))
        rows.append(row)
        results.append({"entry": entry, "ok": True, "name": name, "sha256": sha, "path": path})
    bad = [r for r in results if not r["ok"] and not r.get("duplicate")]
    if bad and not req.skip_invalid:
        raise HTTPException(400, "; ".join(f"{r['entry']}: {r['error']}" for r in bad[:30]))
    if not rows:
        return standard_success_response(
            data={"created": 0, "results": results, "endpoint_agents": 0},
            message="nothing to block: " + ("; ".join(r["error"] for r in results[:5]) if results else "no entries"))
    db.add_all(rows)
    await db.flush()
    for r, row in zip([x for x in results if x["ok"]], rows):
        r["id"] = row.id
        r["summary"] = sb.describe(row)
    await audit(db, request, action="response.software.block", actor=user, target_type="software",
                target_id=",".join(str(r.id) for r in rows)[:250],
                detail={"bulk": True, "count": len(rows), "ids": [r.id for r in rows][:1000],
                        "names": [r.name for r in rows][:200], "skipped": len(results) - len(rows),
                        "block_network": req.block_network, "block_run": req.block_run, "net_direction": direction,
                        "scope": scope[0], "scope_groups": scope[1], "scope_agents": scope[2], "reason": req.reason,
                        "expires_at": _iso(expires_at)}, commit=False)
    await db.commit()
    n = await containment.push_scopes(db, [scope])
    skipped = len(results) - len(rows)
    return standard_success_response(
        data={"created": len(rows), "ids": [r.id for r in rows], "results": results, "endpoint_agents": n,
              "expires_at": _iso(expires_at)},
        message=f"{len(rows)} program{'s' if len(rows) != 1 else ''} blocked"
                + (f" ({skipped} entr{'y' if skipped == 1 else 'ies'} skipped)" if skipped else "")
                + f" — sent to {n} agent(s)")


@response_router.get("/software")
async def software_list(include_released: bool = Query(False), db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token)):
    """Blocked software: every rule (active, or also released/expired with `include_released`) with what it
    blocks, its scope, a per-agent enforcement summary (enforced / pending / offline / error / partial) and the
    enforcement events (killed, blocked start, blocked connection …) of the last 24 h."""
    from response import software_block as sb
    from models.response_model import SoftwareBlocks, SoftwareBlockEvents
    stmt = select(SoftwareBlocks).order_by(SoftwareBlocks.created_at.desc()).limit(500)
    if not include_released:
        stmt = stmt.where(SoftwareBlocks.active.is_(True))
    rows = (await db.execute(stmt)).scalars().all()
    agents, st_map, act, sw = await eb.agent_index(db), await eb.states(db), await eb.active_rows(db), await sb.live_rules(db)
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    counts = dict((await db.execute(select(SoftwareBlockEvents.rule_id, func.coalesce(func.sum(SoftwareBlockEvents.attempts), 0))
                                    .where(SoftwareBlockEvents.timestamp >= since)
                                    .group_by(SoftwareBlockEvents.rule_id))).all())
    out = []
    for r in rows:
        enf = await sb.enforcement(db, r, agents=agents, st_map=st_map, rows=act, sw=sw)
        out.append({**sb.row_json(r), "endpoint": eb.summarize(enf), "events_24h": int(counts.get(r.id, 0))})
    return standard_success_response(data=out, message="blocked software")


@response_router.get("/software/{rule_id}")
async def software_detail(rule_id: int, hours: int = Query(24 * 7, ge=1, le=24 * 30),
                          db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """One software block: the rule, each in-scope agent's enforcement (status, network/run parts, paths the
    agent found it at, instances killed, notes such as Linux limitations) and its enforcement events in the last
    `hours`. 404 if unknown."""
    from response import software_block as sb
    from models.response_model import SoftwareBlocks
    r = await db.get(SoftwareBlocks, rule_id)
    if not r:
        raise HTTPException(404, "software block not found")
    enf = await sb.enforcement(db, r)
    return standard_success_response(data={**sb.row_json(r), "enforcement": enf, "summary": eb.summarize(enf),
                                           "events": await sb.events(db, rule_id=r.id,
                                                                     since=datetime.now(timezone.utc) - timedelta(hours=hours))},
                                     message="software block")


@response_router.post("/software/{rule_id}/unblock")
async def software_unblock(rule_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_token)):
    """Releases a software block: the agents in its scope receive their new policy and remove everything it
    installed (per-program firewall rules, IFEO entries, restored execute permission, address drops); the
    antivirus connectors are asked to remove the hash indicator (v9.1). 404 if unknown, 409 if already released."""
    from response import software_block as sb
    from models.response_model import SoftwareBlocks
    if user.get("role") not in ("super_admin", "admin", "analyst"):
        raise HTTPException(403, "only an admin or analyst can unblock software")
    r = await db.get(SoftwareBlocks, rule_id)
    if not r:
        raise HTTPException(404, "software block not found")
    if not r.active:
        raise HTTPException(409, "already released")
    r.active = False; r.released_at = datetime.now(timezone.utc); r.released_by = _who(user)
    scope = (eb.row_scope(r), list(r.scope_groups or []), list(r.scope_agents or []))
    await audit(db, request, action="response.software.unblock", actor=user, target_type="software",
                target_id=str(r.id), detail={"name": r.name, "sha256": r.sha256, "path": r.path}, commit=False)
    await db.commit()
    n = await containment.push_scopes(db, [scope])
    sb.av_fanout(r, remove=True)                                                   # v9.1: remove the AV indicator
    return standard_success_response(data={"id": rule_id, "active": False, "endpoint_agents": n},
                                     message=f"{r.name} unblocked — removed on {n} agent(s)")


# ── Blocking dashboard (v8.9): everything blocked, where it is enforced ──
from response import blocking_overview as bo  # noqa: E402


def _bo_user_ok(user: dict):
    if user.get("role") not in ("super_admin", "admin", "analyst"):
        raise HTTPException(403, "only an admin or analyst can unblock")


@response_router.get("/blocking/overview")
async def blocking_overview(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """KPIs for the Blocking dashboard, computed from the existing tables (no new source of
    truth): blocked items by type (ip, country, path, category, software, ai_provider, email)
    and by enforcement state (enforced / partial / pending / not_enforced), attempts blocked
    today across WAF events, endpoint drops, software and AI block events, the endpoint
    agents' enforcement summary (enforced / pending / offline / error), WAF gateways in sync
    / offline / error, protected sites (served, in enforce mode) and how many items were
    unblocked in the last 24 h."""
    data = await bo.collect(db)
    return standard_success_response(data=bo.overview(data), message="blocking overview")


@response_router.get("/blocking/items")
async def blocking_items(type: Optional[str] = Query(None, description="ip | country | path | category | software | ai_provider | email"),
                         q: Optional[str] = Query(None, max_length=200),
                         status: Optional[str] = Query(None, description="enforced | partial | pending | not_enforced | unblocked"),
                         include_unblocked: bool = Query(False, description="also list items unblocked in the last 24 h"),
                         page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500),
                         db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """One row per blocked item in the whole platform — blocklist IPs/CIDRs (and addresses only
    on a site deny list), geo-blocked countries, blocked paths (custom rules), managed attack
    categories set to block, software blocks, AI-provider blocks (catalog and per-workstation
    policies) and email sender/domain/IP blocks — each with what/type, who blocked it and when
    (row or audit log), reason, direction and scope, expiry, its enforcement state and summary
    ("2 gateways · 3 sites", "4 agents"), the reasons when nothing enforces it (scope none, site
    in monitor mode, no gateway serving the site, agent older than v8.8, no GeoIP database, no
    email connector …), the attempts blocked since the block (WAF events + endpoint drops +
    software / AI events, email list hits) with the last attempt time, and short per-gateway /
    per-agent state lists, plus `antivirus` (v9.1): the result per antivirus connector of the pushed
    indicator (ok / error / unsupported reason, vendor reference, time) for IP and software-hash items.
    `include_unblocked` (or status=unblocked) adds the items released in
    the last 24 h with who/when and the snapshot needed to re-block them. Sorted worst first
    (not enforced, partial, pending, enforced), then by attempts. Paginated."""
    if type and type not in bo.TYPES:
        raise HTTPException(400, f"type must be one of {', '.join(bo.TYPES)}")
    if status and status not in bo.STATES + ("unblocked",):
        raise HTTPException(400, f"status must be one of {', '.join(bo.STATES + ('unblocked',))}")
    data = await bo.collect(db)
    rows = bo.filter_items(data, type, q, status, include_unblocked)
    total = len(rows)
    start = (page - 1) * page_size
    return standard_success_response(data={
        "items": [bo.compact(r) for r in rows[start:start + page_size]],
        "total": total, "page": page, "page_size": page_size, "pages": max(1, -(-total // page_size)),
        "counts": {"all": len(data["items"]), "unblocked": len(data["recent"])},
        "agents": data["agent_rows"], "gateways": data["gateways"]["rows"], "generated_at": data["generated_at"],
    }, message="blocked items")


@response_router.get("/blocking/item")
async def blocking_item(key: str = Query(..., description="item key, e.g. ip:203.0.113.7, country:RU, software:12"),
                        hours: int = Query(24 * 7, ge=1, le=24 * 30),
                        db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """One blocked item in full for the drill-down drawer: the enforcement matrix — every WAF
    gateway (state applied / pending / offline / error / no_geoip with served and applied bundle
    versions and times), every site (mode, how it blocks: blocklist, ip_acl, geo_block, custom,
    managed kind; enforced or the reason not), every endpoint agent in scope (enforced / pending /
    offline / error / partial / skipped with backend, rule count, last report, agent version) or
    the email policy server — plus the attempt timeline (hourly buckets of WAF and endpoint
    attempts over `hours`) and the latest attempts. 404 when the key is not blocked (recently
    unblocked items are returned with state `unblocked`)."""
    try:
        bo.split_key(key)
    except ValueError as e:
        raise HTTPException(400, str(e))
    data = await bo.collect(db)
    it = next((x for x in data["items"] if x["key"] == key), None) or next((x for x in data["recent"] if x["key"] == key), None)
    if it is None:
        raise HTTPException(404, "this item is not blocked")
    return standard_success_response(data={**it, "timeline": await bo.timeline(db, it, hours)}, message="blocked item")


class BlockingKeys(BaseModel):
    keys: list[str] = Field(..., min_length=1, max_length=500, description="item keys (type:value)")


@response_router.post("/blocking/unblock")
async def blocking_unblock(req: BlockingKeys, request: Request, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_token)):
    """Unblocks the given items EVERYWHERE they are enforced: an IP leaves the global blocklist and
    every site's deny list (containment.release_ip) and the endpoint agents in its scope receive
    their new list; a country leaves every geo-block list; a path's custom rules are deleted; a
    category drops to alert on every site; a software block is released and removed on its agents;
    an AI-provider block is lifted from the catalog or the workstation policy (the agents receive
    the new policy); an email entry leaves the block list; IP and hash indicators are removed at the
    antivirus connectors (v9.1). Each item is audited
    (`response.blocking.unblock`, with the operator and a snapshot used by Undo) and returned with
    where it was removed and the snapshot. 400 for a malformed key, 403 for view-only users;
    keys that are not blocked are reported as `released: false`."""
    _bo_user_ok(user)
    try:
        keys = [k for k in dict.fromkeys(req.keys) if bo.split_key(k)]
    except ValueError as e:
        raise HTTPException(400, str(e))
    data = await bo.collect(db, include_recent=False)
    by_key = {x["key"]: x for x in data["items"]}
    out, scopes, ai_agents, who = [], [], [], _who(user)
    for k in keys:
        it = by_key.get(k)
        if it is None:
            out.append({"key": k, "released": False, "where": [], "note": "not blocked"})
            continue
        snap = bo.snapshot(it)
        r = await bo.unblock_one(db, it, who)
        scopes += r["scopes"]; ai_agents += r["ai_agents"]
        if r["released"]:
            await audit(db, request, action=bo.UNBLOCK_ACTION, actor=user, target_type=it["type"], target_id=it["value"][:250],
                        detail={"where": r["where"], "snapshot": snap}, commit=False)
        out.append({"key": k, "released": r["released"], "where": r["where"], "snapshot": snap,
                    "unblocked_by": who, "unblocked_at": datetime.now(timezone.utc).isoformat()})
    await db.commit()
    n_agents = await containment.push_scopes(db, scopes)
    bo.schedule_ai_push(ai_agents)
    bo.av_fanout_items([by_key[x["key"]] for x in out if x["released"]], remove=True)   # v9.1
    n = sum(1 for x in out if x["released"])
    return standard_success_response(data={"results": out, "released": n, "endpoint_agents": n_agents},
                                     message=(f"{n} item{'s' if n != 1 else ''} unblocked"
                                              + (f" — new lists sent to {n_agents} agent(s)" if n_agents else "")
                                              + " · gateways apply it on their next sync (~10 s)"))


class BlockingSnapshots(BaseModel):
    snapshots: list[dict] = Field(..., min_length=1, max_length=500, description="snapshots returned by /blocking/unblock")


@response_router.post("/blocking/reblock")
async def blocking_reblock(req: BlockingSnapshots, request: Request, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_token)):
    """Undo of an unblock: restores items from the snapshots `/blocking/unblock` returned (IP back on
    the blocklist and the deny lists it was on with its direction/scope, country back on the geo
    lists, path rules re-created, categories back to block, software block re-activated, AI policy
    back to block, email entry re-added), pushes the endpoint / AI policies (and IP / hash indicators to the
    antivirus connectors, v9.1) and audits each item (`response.blocking.reblock`). 400 for a snapshot without type/value, 403 for view-only users."""
    _bo_user_ok(user)
    who = _who(user)
    out, scopes, ai_agents = [], [], []
    for snap in req.snapshots:
        if snap.get("type") not in bo.TYPES or snap.get("value") in (None, ""):
            raise HTTPException(400, "each snapshot needs type and value")
        try:
            r = await bo.reblock_one(db, snap, who)
        except ValueError as e:
            raise HTTPException(400, str(e))
        scopes += r["scopes"]; ai_agents += r["ai_agents"]
        if r["restored"]:
            await audit(db, request, action=bo.REBLOCK_ACTION, actor=user, target_type=snap["type"],
                        target_id=str(snap["value"])[:250], detail={"where": r["where"], "snapshot": snap}, commit=False)
        out.append({"key": snap.get("key") or bo.item_key(snap["type"], str(snap["value"])), "restored": r["restored"], "where": r["where"]})
    await db.commit()
    n_agents = await containment.push_scopes(db, scopes)
    bo.schedule_ai_push(ai_agents)
    bo.av_fanout_items([s for s, x in zip(req.snapshots, out) if x["restored"]])          # v9.1
    n = sum(1 for x in out if x["restored"])
    return standard_success_response(data={"results": out, "restored": n, "endpoint_agents": n_agents},
                                     message=f"{n} item{'s' if n != 1 else ''} blocked again" + (f" — sent to {n_agents} agent(s)" if n_agents else ""))


# ── kill / trace / history (v9.1) ────────────────────────────────────────
from response import actions as ra  # noqa: E402
from models.response_model import ResponseActions, ResponseTraces  # noqa: E402


def _can_respond(user: dict):
    if user.get("role") not in ("super_admin", "admin", "analyst"):
        raise HTTPException(403, "only an admin or analyst can run response actions")


class KillRequest(BaseModel):
    agent_name: str = Field(..., max_length=255)
    pid: Optional[int] = Field(None, ge=1, description="one process; with create_time only when it is still the same one")
    create_time: Optional[float] = Field(None, description="the process's create_time the console saw (epoch seconds)")
    process_name: Optional[str] = Field(None, max_length=255, description="every running instance of this file name")
    sha256: Optional[str] = Field(None, max_length=64, description="every process whose executable has this hash")
    path: Optional[str] = Field(None, max_length=1024, description="every process started from this executable")
    tree: bool = Field(False, description="also terminate the children")
    reason: Optional[str] = Field(None, max_length=500)
    block_after: bool = Field(False, description="also create a software block (block_run) so it stays dead")
    block_scope: Optional[str] = Field(None, description="all | groups | agents for the block (default: this agent only)")
    block_scope_groups: Optional[list[str]] = None
    block_scope_agents: Optional[list[str]] = None


@response_router.post("/kill")
async def kill_process(req: KillRequest, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token), p: Principal = Depends(require("response", "write"))):
    """Terminates a process on one agent (`kill_process` over MQTT): by `pid` (with `create_time`
    the agent refuses when the pid was reused), by `process_name` (every instance), `sha256` or
    `path`; `tree` takes the children too. Windows: TerminateProcess; Linux: SIGTERM then SIGKILL
    after 3 s. The agent never kills itself or a system-critical process (reported under
    `refused`). The outcome is recorded in `response_actions` (shown in the Blocking dashboard
    history and on the agent page) and audited as `response.kill`. With `block_after` a software
    block (`block_run`, scoped to this agent unless `block_scope` says otherwise) is created
    from the killed program's sha256 / path so it cannot start again. 400 without a selector,
    403 for view-only users, 404 for an unknown agent; an offline agent gives result `offline`
    (HTTP 200 — the action is recorded). v9.3: needs write on Response actions; 403 for an agent outside the
    caller's organization / scope, and users limited to part of the agents can only scope the follow-up block
    to agents they see (not all / groups)."""
    _can_respond(user)
    rbac.ensure_agent(p, req.agent_name)   # v9.3 scope
    if p.agent_mode != "all" and req.block_after and req.block_scope in ("all", "groups"):
        raise HTTPException(403, "Your access is limited to some agents: scope the block to agents (block_scope agents)")
    for _n in (req.block_scope_agents or []) if req.block_after else []:
        rbac.ensure_agent(p, _n)
    if not (req.pid or req.process_name or req.sha256 or req.path):
        raise HTTPException(400, "give pid, process_name, sha256 or path")
    if not await ra.agent_row(db, req.agent_name):
        raise HTTPException(404, "agent not found")
    target = {"pid": req.pid, "create_time": req.create_time, "process_name": req.process_name,
              "sha256": (req.sha256 or "").lower() or None, "path": req.path, "tree": req.tree}
    from utils.mqtt_utils import mqtt_request
    row, res = await ra.kill(db, agent_name=req.agent_name, target=target, reason=req.reason, actor=_who(user),
                             mqtt_request=mqtt_request)
    await audit(db, request, action="response.kill", actor=user, target_type="process", target_id=row.target_label,
                detail={"agent_name": req.agent_name, "target": target, "reason": req.reason, "result": row.result,
                        "summary": row.summary, "killed": [k.get("pid") for k in res.get("killed", [])],
                        "block_after": req.block_after}, outcome="success" if row.result in ("ok", "partial") else "failure",
                commit=False)
    block = None
    block_error = None
    if req.block_after:
        killed = [k for k in (res.get("killed") or []) if not k.get("child")] or (res.get("killed") or [])   # the target, not its children
        sha = next((k.get("sha256") for k in killed if k.get("sha256")), None) or target["sha256"]
        path = next((k.get("path") for k in killed if k.get("path")), None) or target["path"]
        name = next((k.get("name") for k in killed if k.get("name")), None) or target["process_name"]
        if not (sha or path or name):
            block_error = "nothing to block: the agent reported no executable (it did not answer, or nothing matched)"
        else:
            try:
                scope = req.block_scope or "agents"
                bl = SoftwareBlockIn(name=name, sha256=sha, path=path, block_run=True, scope=scope,
                                     scope_groups=req.block_scope_groups,
                                     scope_agents=req.block_scope_agents if scope != "agents" or req.block_scope_agents else [req.agent_name],
                                     reason=req.reason or f"killed from the console by {_who(user)}")
                block = (await software_block_create(bl, request, db, user)).data
            except HTTPException as e:
                block_error = str(e.detail)
    await db.commit()
    await db.refresh(row)
    msg = row.summary or row.result
    if block:
        msg += f" · software block #{block['id']} created so it stays dead"
    elif block_error:
        msg += f" · block not created: {block_error}"
    return standard_success_response(data={"action": ra.action_json(row), "agent_reply": res, "block": block,
                                           "block_error": block_error}, message=f"{req.agent_name}: {msg}")


class TraceRequest(BaseModel):
    agent_name: Optional[str] = Field(None, max_length=255)
    process_name: Optional[str] = Field(None, max_length=255)
    pid: Optional[int] = Field(None, ge=1)
    create_time: Optional[float] = None
    ip: Optional[str] = Field(None, max_length=64, description="trace an address instead of a process")
    seconds: int = Field(0, ge=0, le=60, description="live sampling window on the agent (connection / file deltas)")
    hours: int = Field(24, ge=1, le=24 * 30, description="how far back the stored history goes")
    live: bool = Field(True, description="ask the agent for a live snapshot (history only when false)")


@response_router.post("/trace")
async def trace_process(req: TraceRequest, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token), p: Principal = Depends(require("response", "write"))):
    """Builds and saves a trace. For a process (`agent_name` + `pid` or `process_name`): the agent's
    live snapshot (`trace_process` over MQTT: tree, connections, open files, modules, DNS names,
    and `seconds` of per-second connection / file deltas) merged with the stored history of that
    process on that agent over `hours` — process events with parent names, network events grouped
    per remote address (hits, bytes, denied, country, block state), file events of the same user on
    that agent, auth events of that user, WAF events from the agent's address, enforcement events and
    earlier response actions — as one ordered timeline plus Network / Files / Tree tabs. For an
    address (`ip`): every agent and process that talked to it, WAF hits, firewall verdicts and files
    changed on the involved agents, with the process list as Kill / Trace targets. An offline agent
    (or one older than 9.1) gives a history-only trace with `live_error` set — never an error. The
    trace is stored in `response_traces` (re-read with GET /response/trace/{id}) and recorded in
    `response_actions`; audited as `response.trace`. 400 without a target, 404 for an unknown agent. v9.3: needs
    write on Response actions; 403 for an agent outside the caller's organization / scope; address traces (which
    span every agent) only for users who see the whole Default organization or all organizations."""
    _can_respond(user)
    rbac.ensure_agent(p, req.agent_name)   # v9.3 scope
    if req.ip and p.agent_mode != "all":
        raise HTTPException(403, "Address traces span every agent: they need access to the whole organization's agents")
    if not req.ip and not (req.agent_name and (req.pid or req.process_name)):
        raise HTTPException(400, "give agent_name with pid or process_name, or an ip")
    if req.agent_name and not await ra.agent_row(db, req.agent_name):
        raise HTTPException(404, "agent not found")
    ip = None
    if req.ip:
        try:
            ip = containment.norm_addr(req.ip.strip())
        except ValueError as e:
            raise HTTPException(400, str(e))
    from utils.mqtt_utils import mqtt_request
    row = await ra.trace(db, actor=_who(user), agent_name=req.agent_name if not ip else None, process_name=req.process_name,
                         pid=req.pid, create_time=req.create_time, ip=ip, seconds=req.seconds, hours=req.hours,
                         live=req.live, mqtt_request=mqtt_request)
    await audit(db, request, action="response.trace", actor=user, target_type="trace", target_id=str(row.id),
                detail={"agent_name": req.agent_name, "process_name": row.process_name, "pid": row.pid, "ip": ip,
                        "seconds": req.seconds, "hours": req.hours, "live": row.live, "live_error": row.live_error},
                commit=False)
    await db.commit()
    await db.refresh(row)
    n = len((row.data or {}).get("timeline") or [])
    return standard_success_response(data=ra.trace_json(row),
                                     message=f"trace #{row.id}: {n} event(s)" + (" · live snapshot included" if row.live else f" · {row.live_error}"))


@response_router.get("/trace/{trace_id}")
async def read_trace(trace_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                     p: Principal = Depends(require("response"))):
    """Re-reads a saved trace exactly as it was built (header, timeline, network, files, tree, live
    snapshot, live_error). 404 if unknown or (v9.3) of an agent outside the caller's organization / scope."""
    t = await db.get(ResponseTraces, trace_id)
    if not t or not rbac.keep_row(p, t.agent_name, org_level_row=not t.agent_name):
        raise HTTPException(404, "trace not found")
    return standard_success_response(data=ra.trace_json(t), message="trace")


@response_router.get("/traces")
async def list_traces(agent_name: Optional[str] = Query(None), ip: Optional[str] = Query(None),
                      limit: int = Query(50, ge=1, le=500),
                      db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                      p: Principal = Depends(require("response"))):
    """Saved traces, newest first (id, kind, agent, process / pid or ip, who, when, live or why not,
    event count) — without the timelines. Filter by `agent_name` or `ip`. v9.3: traces of the caller's agents only."""
    stmt = rbac.scope_query(select(ResponseTraces), p, ResponseTraces.agent_name).order_by(ResponseTraces.created_at.desc()).limit(limit)
    if agent_name:
        stmt = stmt.where(ResponseTraces.agent_name == agent_name)
    if ip:
        stmt = stmt.where(ResponseTraces.ip == ip)
    rows = (await db.execute(stmt)).scalars().all()
    return standard_success_response(data=[{
        "id": t.id, "created_at": ra._iso(t.created_at), "created_by": t.created_by, "kind": t.kind, "agent_name": t.agent_name,
        "process_name": t.process_name, "pid": t.pid, "ip": t.ip, "hours": t.hours, "live": t.live, "live_error": t.live_error,
        "events": len((t.data or {}).get("timeline") or []), "counts": (t.data or {}).get("counts") or {},
    } for t in rows], message="traces")


@response_router.get("/actions")
async def list_actions(agent_name: Optional[str] = Query(None), kind: Optional[str] = Query(None, description="kill | trace | block | deny_list"),
                       hours: int = Query(24 * 7, ge=1, le=24 * 90), limit: int = Query(100, ge=1, le=1000),
                       db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                       p: Principal = Depends(require(("response", "xdr-blocking")))):
    """Response action history (v9.1): every kill / trace / block an operator ran, newest first —
    kind, agent, target (pid, name, hash, path, ip), actor, result (ok / partial / failed / refused /
    offline), one-line summary, the agent's full reply and the trace id. Filter by `agent_name` and
    `kind`; `hours` bounds the window. v9.3: actions on the caller's agents only (counts too)."""
    if kind and kind not in ra.KINDS:
        raise HTTPException(400, f"kind must be one of {', '.join(ra.KINDS)}")
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    stmt = rbac.scope_query(select(ResponseActions).where(ResponseActions.ts >= since), p, ResponseActions.agent_name) \
        .order_by(ResponseActions.ts.desc()).limit(limit)
    if agent_name:
        stmt = stmt.where(ResponseActions.agent_name == agent_name)
    if kind:
        stmt = stmt.where(ResponseActions.kind == kind)
    rows = (await db.execute(stmt)).scalars().all()
    counts = dict((await db.execute(rbac.scope_query(select(ResponseActions.kind, func.count()).where(ResponseActions.ts >= since),
                                                     p, ResponseActions.agent_name)
                                    .group_by(ResponseActions.kind))).all())
    return standard_success_response(data={"actions": [ra.action_json(a) for a in rows], "counts": counts, "hours": hours},
                                     message="response actions")


@response_router.get("/processes")
async def agent_process_list(agent_name: str = Query(..., max_length=255), hours: int = Query(24, ge=1, le=24 * 30),
                             db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The processes telemetry saw on one agent in the last `hours` — one row per (name, path,
    pid, user, sha256) with first / last seen, event count and the last action telemetry reported
    (started / stopped …) — the Kill / Trace targets of the agent page. 404 for an unknown agent."""
    if not await ra.agent_row(db, agent_name):
        raise HTTPException(404, "agent not found")
    rows = await ra.agent_processes(db, agent_name, hours)
    return standard_success_response(data={"agent_name": agent_name, "hours": hours, "processes": rows},
                                     message=f"{len(rows)} process(es)")


class DenyListRequest(BaseModel):
    type: str = Field(..., description="ip | cidr | domain | sha256 | path")
    value: str = Field(..., max_length=1024)
    reason: Optional[str] = Field(None, max_length=500)
    agent_name: Optional[str] = None


@response_router.post("/deny-list")
async def add_to_deny_list(req: DenyListRequest, request: Request, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_token)):
    """"Add to deny list" from a drill-down: hands the indicator to the threat area's policy engine
    (`POST /threat/indicators`, type ip | cidr (v9.3, from the subnet drill-down) | domain | sha256 | path)
    and records the action. When that
    endpoint is not installed (404 / 405) the answer says so plainly (`available: false`) instead of
    failing; 400 for an unknown type, 403 for view-only users."""
    _can_respond(user)
    if req.type not in ("ip", "cidr", "domain", "sha256", "path"):
        raise HTTPException(400, "type must be ip, cidr, domain, sha256 or path")
    import httpx
    from fastapi import FastAPI
    app: FastAPI = request.app
    available, detail, status = False, None, None
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://threat", timeout=15) as c:
            r = await c.post("/api/v1/threat/indicators", json={"type": req.type, "value": req.value, "reason": req.reason,
                                                                 "source": "response drill-down"},
                             headers={"Authorization": request.headers.get("authorization", "")})
            status = r.status_code
            if r.status_code in (404, 405):          # 405: only the SPA catch-all GET route matches the path
                detail = "the threat policy engine is not installed on this server (POST /threat/indicators answers 404) — upgrade to a build that includes the threat area"
            elif r.status_code >= 400:
                detail = (r.json().get("detail") if r.headers.get("content-type", "").startswith("application/json") else r.text)[:300]
            else:
                available = True
                detail = r.json().get("message") if r.headers.get("content-type", "").startswith("application/json") else "added"
    except Exception as e:                                              # noqa: BLE001
        detail = f"could not reach the threat policy engine: {e}"
    row = await ra.record(db, kind="deny_list", agent_name=req.agent_name, actor=_who(user),
                          target={req.type: req.value, "type": req.type, "value": req.value}, reason=req.reason,
                          result="ok" if available else "failed", summary=detail or "", detail={"status": status})
    await audit(db, request, action="response.deny_list", actor=user, target_type=req.type, target_id=req.value[:250],
                detail={"reason": req.reason, "available": available, "status": status}, commit=False)
    await db.commit()
    return standard_success_response(data={"available": available, "status": status, "action_id": row.id},
                                     message=(f"{req.value} added to the deny list — {detail}" if available else detail))


# ── v9.27.0: disable a program for good ───────────────────────────────────────
class DisableScanIn(BaseModel):
    agent_name: str = Field(..., min_length=1, max_length=255)
    path: str = Field(..., min_length=2, max_length=4096, description="the program file's full path on the agent")


class DisableApplyIn(DisableScanIn):
    items: list[str] = Field(default_factory=list, max_length=200, description="ids of the start entries (from the scan) to switch off")
    kill: bool = Field(True, description="kill the running instances and the shells that launch it")
    lock_file: bool = Field(True, description="remove every permission from the program file and make it immutable")
    reason: Optional[str] = Field(None, max_length=500)


class DisableUndoIn(BaseModel):
    agent_name: str = Field(..., min_length=1, max_length=255)
    id: str = Field(..., min_length=4, max_length=32, pattern=r"^[0-9a-f]+$")
    reason: Optional[str] = Field(None, max_length=500)


async def _disable(mode: str, agent_name: str, args: dict, reason, request: Request, db: AsyncSession, user: dict, p: Principal):
    _can_respond(user)
    rbac.ensure_agent(p, agent_name)
    if not await ra.agent_row(db, agent_name):
        raise HTTPException(404, "agent not found")
    from utils.mqtt_utils import mqtt_request
    row, res = await ra.disable(db, agent_name=agent_name, mode=mode, args=args, reason=reason, actor=_who(user), mqtt_request=mqtt_request)
    if mode != "scan":
        await audit(db, request, action=f"response.software_disable.{mode}", actor=user, target_type="process",
                    target_id=(args.get("path") or args.get("id") or "")[:200],
                    detail={"agent_name": agent_name, "args": args, "reason": reason, "result": res.get("result"), "summary": res.get("summary"),
                            "steps": [s.get("detail") for s in (res.get("steps") or [])][:60]},
                    outcome="success" if res.get("result") in ("ok", "partial") else "failure", commit=False)
        await db.commit()
    return standard_success_response(data={"reply": res, "action": ra.action_json(row) if row else None},
                                     message=f"{agent_name}: {res.get('summary')}")


@response_router.post("/software-disable/scan")
async def software_disable_scan(req: DisableScanIn, request: Request, db: AsyncSession = Depends(get_async_db),
                                user: dict = Depends(verify_token), p: Principal = Depends(require("response", "write"))):
    """v9.27.0 - asks one Linux agent what runs a program and what keeps starting it (`software_disable`, mode
    scan). Nothing is changed on the machine. `reply` holds `processes` (running instances with their parents
    and the addresses they talk to), `launchers` (other processes that name the program on their command line),
    `findings` [{id, kind (cron | shell | systemd | autostart | initscript), file, line, text, user, action}] -
    every entry that would start it again, `files` next to it when it lies in a private folder, `file` (mode,
    immutable, executable) and `remotes`. A line counts when it names the program's full path, or - only for a
    program in a private folder (inside a home folder, /tmp, /var/tmp, /dev/shm) - that folder. The agent
    refuses its own executable and system-critical programs. Admin or analyst with write on Response actions;
    404 for an unknown agent; an agent that does not answer gives result `offline`; agents older than 9.27.0
    say so."""
    return await _disable("scan", req.agent_name, {"path": req.path.strip()}, None, request, db, user, p)


@response_router.post("/software-disable/apply")
async def software_disable_apply(req: DisableApplyIn, request: Request, db: AsyncSession = Depends(get_async_db),
                                 user: dict = Depends(verify_token), p: Principal = Depends(require("response", "write"))):
    """v9.27.0 - stops a program for good on one Linux agent (`software_disable`, mode apply), in this order:
    the start entries named in `items` are switched off (a cron / shell line is commented out with a marker, a
    systemd unit is stopped, disabled and its file renamed; a copy of every changed file is kept on the agent),
    with `kill` the launching shells and the running instances are killed, with `lock_file` the program file
    loses every permission and is made immutable (it is not deleted). `reply.steps` lists each step with ok and
    detail; `still_running` and `remaining` say what is left; `reply.id` is what undo needs. Recorded in the
    response history (kind `disable`) and audited as `response.software_disable.apply`. Same access rules as
    the scan."""
    return await _disable("apply", req.agent_name, {"path": req.path.strip(), "items": req.items, "kill": req.kill, "lock_file": req.lock_file},
                          req.reason, request, db, user, p)


@response_router.post("/software-disable/undo")
async def software_disable_undo(req: DisableUndoIn, request: Request, db: AsyncSession = Depends(get_async_db),
                                user: dict = Depends(verify_token), p: Principal = Depends(require("response", "write"))):
    """v9.27.0 - puts back what one apply changed on the agent (`id` from its reply): the commented lines, the
    renamed unit files (not started and not enabled again) and the program file's permissions. Recorded (kind
    `disable`) and audited as `response.software_disable.undo`. Same access rules as the scan."""
    return await _disable("undo", req.agent_name, {"id": req.id}, req.reason, request, db, user, p)


# ── v9.28.0: URL lists and address lists ──────────────────────────────────────
class TrafficListIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=28)
    kind: str = Field(..., pattern="^(url|address)$")
    address_type: Optional[str] = Field(None, pattern="^(IP|FQDN)$", description="for kind address: IP or FQDN, never mixed")
    action: str = Field("deny", pattern="^(deny|allow)$")
    description: Optional[str] = Field(None, max_length=1000)
    entries: str = Field(..., max_length=2_200_000, description="one URL or address per line")
    enabled: bool = True
    direction: str = Field("outbound", description="on agents: inbound | outbound | both")
    scope: str = Field("all", description="which agents enforce it: all | groups | agents | none (cloud only)")
    scope_groups: list[str] = Field(default_factory=list, max_length=500)
    scope_agents: list[str] = Field(default_factory=list, max_length=5000)
    agent_paths: bool = Field(True, description="URL lists: agents drop the whole host for a URL with a path (a host firewall cannot see paths)")


class TrafficCloudPushIn(BaseModel):
    account_id: int = Field(..., ge=1, description="an Oracle Cloud account from Administration > Cloud")
    policy_id: str = Field(..., min_length=20, max_length=255, pattern=r"^ocid1\.networkfirewallpolicy\.[A-Za-z0-9._-]+$")
    policy_name: Optional[str] = Field(None, max_length=255)
    with_rule: bool = Field(True, description="also create / update the security rule that drops (deny) or allows (allow) the list's traffic")


def _tl_admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can write to Oracle Cloud")


async def _tl_row(db, list_id: int):
    from models.response_model import TrafficLists
    row = (await db.execute(select(TrafficLists).where(TrafficLists.id == list_id))).scalar_one_or_none()
    if not row:
        raise HTTPException(404, "list not found")
    return row


async def _tl_fill(db, row, req: TrafficListIn, user: dict, creating: bool):
    from response import traffic_lists as tl
    rows = await tl.all_rows(db)
    try:
        name = tl.check_name(req.name)
        if any(r.name.lower() == name.lower() and r.id != row.id for r in rows):
            raise tl.ListError(f"A list named '{name}' exists already - names are unique across URL and address lists.")
        if not creating and (req.kind != row.kind or (req.kind == "address" and req.address_type != row.address_type)):
            raise tl.ListError("The kind of a list cannot be changed - create a new list instead.")
        entries = tl.check_entries(req.kind, req.address_type, req.entries)
        tl.check_totals(rows, req.kind, req.address_type, len(entries), skip_id=row.id)
        direction = eb.norm_direction(req.direction, "outbound")
        scope, groups, agents = eb.norm_scope(req.scope, req.scope_groups, req.scope_agents)
    except tl.ListError as e:
        raise HTTPException(400, detail=str(e)) from None
    except ValueError as e:
        raise HTTPException(400, detail=str(e)) from None
    row.name, row.kind, row.action = name, req.kind, req.action
    row.address_type = req.address_type if req.kind == "address" else None
    row.description = (req.description or "").strip() or None
    row.entries, row.enabled, row.direction = entries, bool(req.enabled), direction
    row.scope, row.scope_groups, row.scope_agents = scope, groups, agents
    row.agent_paths = bool(req.agent_paths)
    row.updated_by, row.updated_at = _who(user), datetime.now(timezone.utc)
    if creating:
        row.created_by = _who(user)


@response_router.get("/traffic-lists")
async def traffic_lists(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """v9.28.0 - the URL lists and address lists. `lists` [{id, name, kind (url | address), address_type (IP |
    FQDN), action (deny | allow), description, enabled, direction, scope, scope_groups, scope_agents,
    scope_label, count, on_agents (entries an agent can enforce), cloud_only (entries only a cloud firewall can
    - a wildcard host or a path), cloud (pushes to Oracle Cloud firewall policies), created_by, updated_by, ...}],
    `limits` {url_lists, urls, ip_addresses, fqdns: {used, max}; per_url_list, per_address_list} and `groups`
    (agent group names for the scope picker). Entries themselves come with GET /traffic-lists/{id}."""
    from response import traffic_lists as tl
    rows = await tl.all_rows(db)
    return standard_success_response(data={"lists": [tl.to_json(r) for r in rows], "limits": tl.limits(rows),
                                           "groups": await eb.group_names(db)}, message=f"{len(rows)} lists")


@response_router.get("/traffic-lists/export")
async def traffic_lists_export(kind: str = Query(..., pattern="^(url|address)$"), address_type: Optional[str] = Query(None, pattern="^(IP|FQDN)$"),
                               db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """v9.28.0 - every list of one kind as the JSON file Oracle Cloud's "Import firewall policy components"
    accepts: URL lists [{name, urls: [{type: "SIMPLE", pattern}]}], address lists [{name, type: IP | FQDN,
    addresses: [...]}]. Returned as a download (application/json)."""
    from fastapi.responses import Response
    from response import traffic_lists as tl
    data = tl.export(await tl.all_rows(db), kind, address_type)
    fname = "radis-url-lists.json" if kind == "url" else f"radis-address-lists{'-' + address_type.lower() if address_type else ''}.json"
    return Response(content=tl.dumps(data), media_type="application/json", headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@response_router.get("/traffic-lists/cloud/accounts")
async def traffic_lists_cloud_accounts(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """v9.28.0 - the Oracle Cloud accounts (Administration > Cloud) a list can be pushed with: [{id, name, region,
    compartment_ocid}]. No key material."""
    from models.cloud_model import CloudAccounts
    rows = (await db.execute(select(CloudAccounts).where(CloudAccounts.provider == "oci").order_by(CloudAccounts.name))).scalars().all()
    return standard_success_response(data={"accounts": [{"id": r.id, "name": r.name, "region": r.region, "compartment_ocid": r.compartment_ocid} for r in rows]},
                                     message=f"{len(rows)} accounts")


@response_router.get("/traffic-lists/cloud/policies")
async def traffic_lists_cloud_policies(account_id: int = Query(..., ge=1), compartment_id: Optional[str] = Query(None, max_length=255, pattern=r"^ocid1\.(compartment|tenancy)\.[A-Za-z0-9._-]+$"),
                                       db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """v9.28.0 - reads the Network Firewall policies of one compartment with that Oracle Cloud account (the
    account's own compartment unless `compartment_id` is given): [{id, name, state, in_use_by: [firewall names]}].
    Read only. Oracle's error is returned as it is (502) - for example when the account's user may not read
    network firewalls."""
    _tl_admin(user)
    from cloudmon import ocimon
    from cloudmon.base import CloudError
    from models.cloud_model import CloudAccounts
    from response import traffic_lists as tl
    acct = (await db.execute(select(CloudAccounts).where(CloudAccounts.id == account_id, CloudAccounts.provider == "oci"))).scalar_one_or_none()
    if not acct:
        raise HTTPException(404, "Oracle Cloud account not found")
    try:
        async with ocimon.client_for(acct, interactive=True) as c:
            pols = await tl.cloud_policies(c, compartment_id or acct.compartment_ocid)
    except CloudError as e:
        raise HTTPException(502, f"Oracle Cloud: {e}") from None
    return standard_success_response(data={"policies": pols, "compartment_id": compartment_id or acct.compartment_ocid}, message=f"{len(pols)} policies")


@response_router.get("/traffic-lists/{list_id}")
async def traffic_list_get(list_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """v9.28.0 - one list with its `entries`, `plan` (the entries agents cannot enforce, each with `why`), and
    `agents`: every agent in the list's scope with status (enforced | pending | offline | error | skipped ...),
    firewall backend, note, and for host names `domains` {name: {addresses, error}} as that agent resolved
    them; `domains_supported` false means the agent is older than 9.28.0 and enforces the addresses only.
    v9.29.0: `notes` (entries enforced more widely than written: the whole host for a URL with a path), wildcard
    hosts in `domains` as {pattern: true, matches {name: [addresses]}, error (no readable DNS cache)}, and
    `patterns_supported` false when the agent is older than 9.29.0."""
    from response import software_block as sb
    from response import traffic_lists as tl
    row = await _tl_row(db, list_id)
    out = tl.to_json(row, full=True)
    agents = await eb.agent_index(db)
    rows, software, lists, st_map = await eb.active_rows(db), await sb.live_rules(db), await tl.live_rows(db), await eb.states(db)
    plan = tl.agent_plan(row)
    mine = {p["value"] for p in plan if p["agent"] in ("domain", "pattern")}
    pats = {p["value"] for p in plan if p["agent"] == "pattern"}
    enf = []
    for a in agents:
        if not tl._applies(row, a["agent_name"], a.get("group")):
            continue
        eff = await eb.effective_list(db, a["agent_name"], rows=rows, agents=agents, software=software, lists=lists)
        st = st_map.get(a["agent_name"])
        info = eb.agent_status_for(a, st, eff["hash"])
        doms = (st.domains if st and isinstance(st.domains, dict) else None)
        info["domains_supported"] = doms is not None or not mine
        info["domains"] = {k: v for k, v in (doms or {}).items() if k in mine}
        # v9.29.0: wildcard hosts need an agent that reports them (9.29.0) and a readable DNS cache on the machine
        info["patterns_supported"] = not pats or any(isinstance(v, dict) and v.get("pattern") for v in (doms or {}).values())
        enf.append(info)
    out["agents"] = enf
    return standard_success_response(data=out, message=row.name)


@response_router.post("/traffic-lists")
async def traffic_list_create(req: TrafficListIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """v9.28.0 - creates a URL list or an address list. `entries`: one per line; URLs without the protocol
    (wildcards * and ^), or IPv4 / IPv6 addresses and CIDR blocks (address_type IP), or host names
    (address_type FQDN) - IP and FQDN are never mixed in one list. 400 names the line that is wrong, or the limit
    that would be passed: 1,000 URL lists, 1,000 URLs per list, 25,000 URLs in total; 1,000 addresses per list,
    20,000 IP addresses and 2,000 FQDNs in total. An enabled list with a scope reaches the agents at once.
    Admin or analyst; audited as `traffic_list.create`."""
    _can_respond(user)
    from models.response_model import TrafficLists
    from response import traffic_lists as tl
    row = TrafficLists(cloud=[])
    await _tl_fill(db, row, req, user, creating=True)
    db.add(row)
    await db.flush()
    await audit(db, request, action="traffic_list.create", actor=user, target_type="traffic_list", target_id=str(row.id),
                detail={"name": row.name, "kind": row.kind, "address_type": row.address_type, "action": row.action, "entries": len(row.entries),
                        "scope": tl.scope_label(row), "direction": row.direction, "enabled": row.enabled}, commit=False)
    await db.commit()
    eb.schedule_push()
    return standard_success_response(data=tl.to_json(row, full=True), message=f"List '{row.name}' created with {len(row.entries)} entr{'y' if len(row.entries) == 1 else 'ies'}")


@response_router.put("/traffic-lists/{list_id}")
async def traffic_list_update(list_id: int, req: TrafficListIn, request: Request, db: AsyncSession = Depends(get_async_db),
                              user: dict = Depends(verify_token)):
    """v9.28.0 - replaces a list (name, action, entries, scope, direction, enabled). The kind cannot be changed.
    Same validation and limits as create; the agents in the old and the new scope get the change at once. A copy
    already pushed to Oracle Cloud is NOT changed by this - push again. Audited as `traffic_list.update`."""
    _can_respond(user)
    from response import traffic_lists as tl
    row = await _tl_row(db, list_id)
    before = {"name": row.name, "entries": len(row.entries or []), "action": row.action, "enabled": row.enabled, "scope": tl.scope_label(row)}
    await _tl_fill(db, row, req, user, creating=False)
    await audit(db, request, action="traffic_list.update", actor=user, target_type="traffic_list", target_id=str(row.id),
                detail={"before": before, "after": {"name": row.name, "entries": len(row.entries), "action": row.action, "enabled": row.enabled,
                                                    "scope": tl.scope_label(row)}}, commit=False)
    await db.commit()
    eb.schedule_push()
    return standard_success_response(data=tl.to_json(row, full=True), message=f"List '{row.name}' saved with {len(row.entries)} entr{'y' if len(row.entries) == 1 else 'ies'}")


@response_router.delete("/traffic-lists/{list_id}")
async def traffic_list_delete(list_id: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """v9.28.0 - deletes a list; the agents stop enforcing it at once. A copy pushed to an Oracle Cloud firewall
    policy stays there (RADIS never deletes in the cloud) - the answer names those policies. Audited as
    `traffic_list.delete`."""
    _can_respond(user)
    row = await _tl_row(db, list_id)
    left = [f"{h.get('policy') or h.get('policy_id')} ({h.get('account')})" for h in (row.cloud or []) if h.get("ok")]
    name = row.name
    await audit(db, request, action="traffic_list.delete", actor=user, target_type="traffic_list", target_id=str(row.id),
                detail={"name": name, "kind": row.kind, "entries": len(row.entries or []), "left_in_cloud": left}, commit=False)
    await db.delete(row)
    await db.commit()
    eb.schedule_push()
    return standard_success_response(data={"deleted": name, "left_in_cloud": left},
                                     message=f"List '{name}' deleted" + (f"; it is still in: {', '.join(left)}" if left else ""))


@response_router.post("/traffic-lists/{list_id}/cloud-push")
async def traffic_list_cloud_push(list_id: int, req: TrafficCloudPushIn, request: Request, db: AsyncSession = Depends(get_async_db),
                                  user: dict = Depends(verify_token)):
    """v9.28.0 - writes one list into an Oracle Cloud Network Firewall policy under the list's name: created, or
    its entries replaced when a list of that name is there. v9.29.0: with `with_rule` (the default) the security
    rule "radis-<list name>" is created or updated too - DROP for a deny list, ALLOW for an allow list, matching
    the URL list, or the address list as destination (source for direction inbound); a new rule is placed first
    in the policy. RADIS never clones a policy and never changes a firewall. Oracle refuses changes to a policy
    that a firewall uses: that answer is returned in `error` as it is. Returns {ok, action (created | updated),
    error, status, entries, rule {ok, action, name, error, note}}; the result is kept on the list (`cloud`).
    Admin only; audited as `traffic_list.cloud_push`."""
    _tl_admin(user)
    from cloudmon import ocimon
    from cloudmon.base import CloudError
    from models.cloud_model import CloudAccounts
    from response import traffic_lists as tl
    row = await _tl_row(db, list_id)
    acct = (await db.execute(select(CloudAccounts).where(CloudAccounts.id == req.account_id, CloudAccounts.provider == "oci"))).scalar_one_or_none()
    if not acct:
        raise HTTPException(404, "Oracle Cloud account not found")
    try:
        async with ocimon.client_for(acct, interactive=True) as c:
            res = await tl.cloud_push(c, row, req.policy_id)
            if res["ok"] and req.with_rule:          # v9.29.0: the rule that makes the list block (or allow)
                res["rule"] = await tl.cloud_rule(c, row, req.policy_id)
    except CloudError as e:
        res = {"ok": False, "action": None, "error": str(e)[:900], "status": getattr(e, "status", None), "entries": len(row.entries or [])}
    tl.remember_push(row, {"account_id": acct.id, "account": acct.name, "policy_id": req.policy_id, "policy": req.policy_name or req.policy_id,
                           "at": tl.now_iso(), "by": _who(user), **res})
    from sqlalchemy.orm.attributes import flag_modified
    flag_modified(row, "cloud")
    await audit(db, request, action="traffic_list.cloud_push", actor=user, target_type="traffic_list", target_id=str(row.id),
                detail={"name": row.name, "account": acct.name, "policy_id": req.policy_id, **res},
                outcome="success" if res["ok"] else "failure", commit=False)
    await db.commit()
    rule = res.get("rule")
    msg = (f"List '{row.name}' {res['action']} in the firewall policy ({res['entries']} entries)" if res["ok"]
           else f"Oracle Cloud did not take the list: {res['error']}")
    if rule:
        msg += (f"; security rule '{rule['name']}' {rule['action']}" if rule["ok"] else f"; the security rule was NOT written: {rule['error']}")
    return standard_success_response(data=res, message=msg)
