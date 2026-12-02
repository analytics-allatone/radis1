"""WAF → Admin (v8.9): the gateway nodes dashboard, HA enablement, load-based scaling and
node control.

Console (JWT; changes admin only):
    GET    /waf/admin/nodes                          every node with role, group, load, traffic, HA, health; groups with scaling state
    GET    /waf/admin/nodes/{id}/load                load history of one node (CPU, memory, connections, req/s, p95, 5xx)
    GET    /waf/admin/groups/{id}/load               aggregated load history of a group + scaling evaluation
    POST   /waf/admin/nodes/{id}/commands            queue a command for the node's agent (failover, ha_priority, probe_now, fetch)
    GET    /waf/admin/nodes/{id}/commands            pending commands and the latest results (poll after queuing)
    POST   /waf/admin/nodes/{id}/drain               {drain: true|false} take a node out of / back into its group gracefully
    POST   /waf/admin/enable-ha                      one click: create the group, register the nodes, return every node's command
    POST   /waf/admin/groups/{id}/join-command       register or pick a node and return its exact setup-waf.sh command
    PATCH  /waf/admin/groups/{id}/scaling            thresholds + sustain window, DNS provider, VRRP router id / interface
    GET    /waf/admin/scaling                        scaling state of every group (breached, reasons, ready-made command)
    POST   /waf/admin/groups/{id}/dns/plan           preview adding / removing a node's addresses in the hostnames' DNS
    POST   /waf/admin/groups/{id}/dns/apply          apply exactly the previewed diff (revertable under Proxy → DNS changes)

v9.0: adding a node has two equal paths. Manual (any server): the setup-waf.sh command AND a
one-line installer with a one-time code (enable-ha / join-command below; the node job is
tracked under /waf-cloud/jobs). Automatic (Oracle Cloud): RADIS creates the VM and an OCI
Network Load Balancer (api/v1/cloud_api.py, cloud/provision.py), also on a scaling breach when
scaling.auto_create is on. Without an OCI account WAF-SCALE-UP shows the manual one-liner.
"""
from __future__ import annotations

import hashlib
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from apm.analytics import HIST_BOUNDS, hist_percentile
from auth.jwt_auth import verify_token
from db.db import get_async_db
from models.waf_gateway_model import WafGatewayGroups, WafNodeMetrics, WafTrafficRollups as T
from models.waf_model import WafGateways, WafSites, WafHosts, WafDnsProviders, WafDnsChanges
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from waf_engine import scaling as SC
from waf_engine import dns_providers as DP
from waf_engine import proxy as PX

waf_admin_router = APIRouter(prefix="/waf/admin")

NB = len(HIST_BOUNDS) + 1
LIVE_MINUTES = 5
DRAIN_PRIORITY = 10


def _now():
    return datetime.now(timezone.utc)


def _iso(d):
    return d.isoformat() if d else None


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can administer WAF gateways")


# ── node view ────────────────────────────────────────────────────────────────
def node_role(g: WafGateways, grp: Optional[WafGatewayGroups], online: bool) -> str:
    """active | standby | fault | standalone | draining | offline | pending | unknown."""
    if g.status == "pending":
        return "pending"
    if not online:
        return "offline"
    if g.drain:
        return "draining"
    if grp is None:
        return "standalone"
    state = ((g.ha or {}).get("state") or (g.node or {}).get("ha_state") or "").upper()
    if grp.mode == "active_passive":
        return {"MASTER": "active", "BACKUP": "standby", "FAULT": "fault", "STOP": "fault"}.get(state, "unknown")
    return "active"


def supports(g: WafGateways) -> dict:
    from api.v1.waf_gateway_api import version_tuple
    v = version_tuple(g.agent_version)
    ha = g.ha or {}
    return {"load": v >= (8, 9), "health_probes": v >= (8, 9), "commands": v >= (8, 9),
            "ha_control": bool(ha.get("configured")) and bool(ha.get("commands")),
            "agent_version": g.agent_version}


async def live_traffic(db: AsyncSession, gateway_ids: list[int], minutes: int = LIVE_MINUTES) -> dict[int, dict]:
    """Per gateway, the last `minutes` of traffic rollups: req/s, p95 latency, 5xx %, bandwidth."""
    if not gateway_ids:
        return {}
    since = _now() - timedelta(minutes=minutes)
    from sqlalchemy import Integer, cast
    cols = [T.gateway_id, func.sum(T.requests), func.sum(T.s5xx), func.sum(T.bytes_in), func.sum(T.bytes_out),
            func.max(T.rt_max)] + [func.coalesce(func.sum(cast(T.hist[i].astext, Integer)), 0) for i in range(NB)]
    rows = (await db.execute(select(*cols).where(T.gateway_id.in_(gateway_ids), T.timestamp >= since)
                             .group_by(T.gateway_id))).all()
    out = {}
    for r in rows:
        gid, req, s5, bi, bo, rtmax = r[0], int(r[1] or 0), int(r[2] or 0), int(r[3] or 0), int(r[4] or 0), r[5]
        h = [float(x or 0) for x in r[6:6 + NB]]
        out[gid] = {"requests": req, "rps": round(req / (minutes * 60.0), 2), "s5xx": s5,
                    "error_5xx_pct": round(100.0 * s5 / req, 2) if req else None,
                    "latency_p95_ms": hist_percentile(h, 0.95, rtmax), "bandwidth_bps": round(8.0 * (bi + bo) / (minutes * 60.0)),
                    "minutes": minutes}
    return out


def _node_out(g: WafGateways, base: dict, grp: Optional[WafGatewayGroups], traffic: dict) -> dict:
    online = base["status"] in ("online", "error")
    ha = g.ha or {}
    cmds = g.pending_commands or []
    return {**base, "role": node_role(g, grp, online), "drain": bool(g.drain),
            "group": {"id": grp.id, "name": grp.name, "mode": grp.mode, "virtual_ip": grp.virtual_ip} if grp else None,
            "load": g.load or None, "traffic": traffic.get(g.id),
            "ha": {"configured": bool(ha.get("configured")), "state": ha.get("state") or (g.node or {}).get("ha_state"),
                   "priority": ha.get("priority"), "vip": ha.get("vip") or (g.node or {}).get("ha_vip"),
                   "commands": bool(ha.get("commands")), "router_id": ha.get("router_id"), "interface": ha.get("interface"),
                   "error": ha.get("error")},
            "supports": supports(g), "pending_commands": cmds,
            "last_command": (g.command_results or [None])[0],
            "origins": g.origin_health or [], "origins_traffic": g.origin_traffic or {}}


async def _all(db: AsyncSession):
    from api.v1.waf_gateway_api import _gw_out, package_version, geo_rules_configured
    gws = (await db.execute(select(WafGateways).order_by(WafGateways.id))).scalars().all()
    groups = {x.id: x for x in (await db.execute(select(WafGatewayGroups).order_by(WafGatewayGroups.name))).scalars().all()}
    latest = package_version()
    need_all = await geo_rules_configured(db)
    traffic = await live_traffic(db, [g.id for g in gws])
    nodes = []
    for g in gws:
        grp = groups.get(g.group_id)
        need = need_all if not (grp and grp.site_ids is not None) else await geo_rules_configured(db, grp.site_ids)
        nodes.append(_node_out(g, _gw_out(g, latest, groups, need), grp, traffic))
    return gws, groups, nodes, latest


# ── load series ──────────────────────────────────────────────────────────────
def _minute(d: datetime) -> str:
    return d.astimezone(timezone.utc).replace(second=0, microsecond=0).isoformat()


async def load_series(db: AsyncSession, gateway_ids: list[int], minutes: int) -> list[dict]:
    """Per-minute series (oldest first, every minute of the window present) aggregated
    over the given nodes from waf_node_metrics (CPU, memory, connections, req/s) and
    waf_traffic_rollups (p95 latency, 5xx rate, bandwidth; req/s when nodes send no load)."""
    end = _now().replace(second=0, microsecond=0)
    start = end - timedelta(minutes=minutes)
    by_min: dict[str, list] = {}
    if gateway_ids:
        M = WafNodeMetrics
        for r in (await db.execute(select(M).where(M.gateway_id.in_(gateway_ids), M.ts >= start, M.ts < end + timedelta(minutes=1))
                                   .order_by(M.ts))).scalars().all():
            by_min.setdefault(_minute(r.ts), []).append({"gateway_id": r.gateway_id, "cpu_pct": r.cpu_pct, "mem_pct": r.mem_pct,
                                                          "connections": r.connections, "rps": r.rps})
    roll: dict[str, dict] = {}
    if gateway_ids:
        from sqlalchemy import Integer, cast
        cols = [T.timestamp, func.sum(T.requests), func.sum(T.s5xx), func.sum(T.bytes_in), func.sum(T.bytes_out),
                func.max(T.rt_max)] + [func.coalesce(func.sum(cast(T.hist[i].astext, Integer)), 0) for i in range(NB)]
        for r in (await db.execute(select(*cols).where(T.gateway_id.in_(gateway_ids), T.timestamp >= start,
                                                        T.timestamp < end + timedelta(minutes=1)).group_by(T.timestamp))).all():
            h = [float(x or 0) for x in r[6:6 + NB]]
            roll[_minute(r[0])] = {"requests": int(r[1] or 0), "s5xx": int(r[2] or 0), "bytes_in": int(r[3] or 0),
                                   "bytes_out": int(r[4] or 0), "rt_p95": hist_percentile(h, 0.95, r[5])}
    out = []
    t = start
    while t <= end:
        k = _minute(t)
        e = SC.aggregate_minute(by_min.get(k, []), roll.get(k))
        out.append({"t": k, **e})
        t += timedelta(minutes=1)
    return out


def _scaling_view(grp: WafGatewayGroups, series: list[dict], nodes: list[dict], control_url: str) -> dict:
    cfg = {**SC.DEFAULTS, **(grp.scaling or {})}
    ev = SC.evaluate(cfg, series)
    active = [n for n in nodes if n["status"] in ("online", "error") and not n["drain"]]
    peers = sorted({n["remote_ip"] for n in nodes if n.get("remote_ip")})
    nxt = f"{grp.name}-{len(nodes) + 1:02d}"
    ev["recommendation"] = ("capacity threshold exceeded — add a node to this group" if ev["breached"]
                            else "within thresholds" if ev["enabled"] else "load-based scaling is off for this group")
    ev["add_node_command"] = SC.join_command(control_url, None, nxt, grp.mode, grp.virtual_ip,
                                            100 if grp.mode == "active_passive" else None, grp.ha_router_id or 51, peers,
                                            grp.ha_interface)
    ev["suggested_node_name"] = nxt
    ev["active_nodes"] = len(active)
    return ev


# ── endpoints: dashboard ─────────────────────────────────────────────────────
@waf_admin_router.get("/nodes")
async def nodes(request: Request, db: AsyncSession = Depends(get_async_db)):
    """The WAF → Admin dashboard: every gateway node with its role (active / standby /
    standalone / draining / fault), group and virtual IP, latest load (CPU %, memory,
    open connections, requests/s from the 8.9 agent), live traffic of the last 5 min
    from the rollups (req/s, latency p95, 5xx rate, bandwidth), configuration version
    and sync state, update_available, GeoIP state, last error, keepalived state /
    priority and whether the node accepts HA commands, pending commands and the last
    result, origin health; plus every group with its status, scaling thresholds and
    the current evaluation (breached → reasons + ready-made add-node command), the
    API-driven DNS providers usable for active-active DNS changes, the gateway
    package version and a hint when nothing is registered."""
    gws, groups, nodes_out, latest = await _all(db)
    control_url = str(request.base_url).rstrip("/")
    from api.v1.waf_ops_api import group_status
    out_groups = []
    for grp in groups.values():
        mine = [n for n in nodes_out if n["group_id"] == grp.id]
        series = await load_series(db, [n["id"] for n in mine], max(5, int((grp.scaling or {}).get("sustain_minutes") or 5)))
        out_groups.append({"id": grp.id, "name": grp.name, "description": grp.description, "mode": grp.mode,
                           "virtual_ip": grp.virtual_ip, "site_ids": grp.site_ids, "ha_router_id": grp.ha_router_id or 51,
                           "ha_interface": grp.ha_interface, "dns_provider_id": grp.dns_provider_id,
                           "scaling": {**SC.DEFAULTS, **(grp.scaling or {})}, "evaluation": _scaling_view(grp, series, mine, control_url),
                           "status": group_status([{**n, "node": {"ha_state": n["ha"]["state"]}} for n in mine]),
                           "nodes": [n["id"] for n in mine]})
    provs = [{"id": p.id, "name": p.name, "kind": p.kind, "api": p.kind != "manual", "zones": [z.get("name") for z in (p.zones or [])]}
             for p in (await db.execute(select(WafDnsProviders).order_by(WafDnsProviders.name))).scalars().all()]
    sites = [{"id": s.id, "hostname": s.hostname} for s in (await db.execute(select(WafSites).order_by(WafSites.hostname))).scalars().all()]
    hint = None
    if not gws:
        hint = ("No gateway is registered. Use “Enable HA” to create a group and register its nodes, or register a single "
                "gateway under WAF → Gateways; nodes appear here within 10 s of running setup-waf.sh.")
    elif not any(supports(g)["load"] for g in gws):
        hint = ("Your gateways run a version before 8.9: CPU, memory, connections, origin health probes and HA commands need "
                "the 8.9 agent — run `sudo bash update-gateway.sh` on each gateway server.")
    return standard_success_response(data={"nodes": nodes_out, "groups": out_groups, "dns_providers": provs, "sites": sites,
                                           "latest_version": latest, "control_url": control_url, "hint": hint,
                                           "vm_note": "Add nodes automatically in Oracle Cloud (RADIS creates the VM and an OCI "
                                                      "Network Load Balancer — needs an account under Cloud & SSH keys) or manually on "
                                                      "any server (one-line installer or setup-waf.sh command). On a scaling breach "
                                                      "RADIS raises WAF-SCALE-UP and, with automatic node creation on, adds the VM."},
                                     message="WAF nodes")


async def _node(db: AsyncSession, nid: int) -> WafGateways:
    g = await db.get(WafGateways, nid)
    if not g:
        raise HTTPException(404, "gateway not found")
    return g


async def _group(db: AsyncSession, gid: int) -> WafGatewayGroups:
    gr = await db.get(WafGatewayGroups, gid)
    if not gr:
        raise HTTPException(404, "gateway group not found")
    return gr


@waf_admin_router.get("/nodes/{nid}/load")
async def node_load(nid: int, minutes: int = Query(60, ge=5, le=24 * 60), db: AsyncSession = Depends(get_async_db)):
    """Load history of one node, one point per minute (CPU %, memory %, open
    connections, requests/s from the agent; latency p95, 5xx % and bandwidth from the
    traffic rollups). Raises 404 for an unknown gateway."""
    g = await _node(db, nid)
    return standard_success_response(data={"gateway": {"id": g.id, "name": g.name}, "minutes": minutes,
                                           "series": await load_series(db, [g.id], minutes)}, message="node load")


@waf_admin_router.get("/groups/{gid}/load")
async def group_load(gid: int, request: Request, minutes: int = Query(60, ge=5, le=24 * 60),
                     db: AsyncSession = Depends(get_async_db)):
    """Aggregated load history of a group (req/s and connections summed over nodes,
    CPU / memory averaged, latency p95 and 5xx % over all its traffic) and the
    scaling evaluation against the group's thresholds. Raises 404 for an unknown group."""
    grp = await _group(db, gid)
    gws, groups, nodes_out, _ = await _all(db)
    mine = [n for n in nodes_out if n["group_id"] == grp.id]
    series = await load_series(db, [n["id"] for n in mine], minutes)
    return standard_success_response(data={"group": {"id": grp.id, "name": grp.name}, "minutes": minutes, "series": series,
                                           "evaluation": _scaling_view(grp, series, mine, str(request.base_url).rstrip("/"))},
                                     message="group load")


# ── commands ─────────────────────────────────────────────────────────────────
class CommandIn(BaseModel):
    cmd: str = Field(pattern="^(failover|ha_priority|probe_now|fetch)$")
    priority: Optional[int] = Field(None, ge=1, le=254, description="ha_priority: new VRRP priority")
    restore: bool = Field(False, description="ha_priority: put back the priority setup-waf.sh configured")
    path: Optional[str] = Field(None, max_length=1024, description="fetch: request path")
    host: Optional[str] = Field(None, max_length=255, description="fetch: hostname (Host header / SNI)")
    scheme: Optional[str] = Field(None, pattern="^(http|https)$")


def queue_command(g: WafGateways, cmd: str, **args) -> dict:
    c = {"id": secrets.token_hex(6), "cmd": cmd, "queued_at": _now().isoformat(), **{k: v for k, v in args.items() if v is not None}}
    pend = [x for x in (g.pending_commands or []) if x.get("cmd") != cmd or cmd == "fetch"][-9:]
    g.pending_commands = pend + [c]
    return c


@waf_admin_router.post("/nodes/{nid}/commands", status_code=201)
async def post_command(nid: int, body: CommandIn, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """Queues a command the node's agent picks up with its next status report (≤ 10 s)
    and answers in the one after; poll GET …/commands for the result. Commands:
    `failover` — the node gives up the virtual IP (VRRP priority lowered to 10; the
    other node takes over within ~3 s); `ha_priority` {priority | restore} — set the
    keepalived priority or put back the configured one; `probe_now` — run the origin
    health probes immediately; `fetch` {path, host, scheme} — the gateway requests the
    hostname through its own nginx and reports status, latency and the origin that
    answered. Admin only. Raises 404 for an unknown node, 400 when the agent predates
    8.9, when HA commands are not possible on the node (no keepalived / helper) or
    for failover on a node that does not hold the virtual IP."""
    _admin(user)
    g = await _node(db, nid)
    sup = supports(g)
    if not sup["commands"]:
        raise HTTPException(400, f"gateway {g.name} runs {g.agent_version or 'a version before 8.9'} — update it "
                                 "(sudo bash update-gateway.sh) to accept commands")
    if body.cmd in ("failover", "ha_priority"):
        if not sup["ha_control"]:
            raise HTTPException(400, f"{g.name} cannot change keepalived: HA is not configured on it or the host helper "
                                     "(sentinel-waf-ha.service, installed by setup-waf.sh 8.9 with --ha-vip) is not running")
        if body.cmd == "failover":
            state = ((g.ha or {}).get("state") or "").upper()
            if state != "MASTER":
                raise HTTPException(400, f"{g.name} does not hold the virtual IP (state {state or 'unknown'}) — failover only applies to the active node")
            c = queue_command(g, "ha_priority", priority=DRAIN_PRIORITY, reason="failover")
        else:
            if not body.restore and body.priority is None:
                raise HTTPException(400, "give priority or restore=true")
            c = queue_command(g, "ha_priority", priority=None if body.restore else body.priority, restore=body.restore or None)
    elif body.cmd == "fetch":
        if not body.path or not body.path.startswith("/") or not body.host:
            raise HTTPException(400, "fetch needs host and a path starting with /")
        c = queue_command(g, "fetch", path=body.path, host=body.host.lower(), scheme=body.scheme or "http")
    else:
        c = queue_command(g, "probe_now")
    await audit(db, request, action="waf.gateway.command", actor=user, target_type="waf_gateway", target_id=g.name,
                detail=c, commit=False)
    await db.commit()
    return standard_success_response(data={"command": c, "pending": g.pending_commands},
                                     message=f"queued for {g.name} — the agent picks it up on its next sync (≤ 10 s)")


@waf_admin_router.get("/nodes/{nid}/commands")
async def get_commands(nid: int, db: AsyncSession = Depends(get_async_db)):
    """Pending commands of a node and its latest results (newest first, last 30):
    {id, cmd, ok, output, result, ts}. Raises 404 for an unknown node."""
    g = await _node(db, nid)
    return standard_success_response(data={"pending": g.pending_commands or [], "results": g.command_results or []},
                                     message="commands")


class DrainIn(BaseModel):
    drain: bool = True


@waf_admin_router.post("/nodes/{nid}/drain")
async def drain(nid: int, body: DrainIn, request: Request, db: AsyncSession = Depends(get_async_db),
                user: dict = Depends(verify_token)):
    """Takes a node out of its group gracefully (drain=true) or back in: a draining node
    is left out of DNS plans for its group, its keepalived priority is lowered to 10 so
    the virtual IP moves to a peer (when the node accepts HA commands), and the console
    shows it as draining; it keeps syncing and serving whatever still reaches it.
    drain=false restores the configured priority. Admin only. Raises 404 for an unknown node."""
    _admin(user)
    g = await _node(db, nid)
    g.drain = body.drain
    queued = None
    if supports(g)["ha_control"]:
        queued = queue_command(g, "ha_priority", priority=DRAIN_PRIORITY if body.drain else None, restore=(not body.drain) or None,
                               reason="drain" if body.drain else "undrain")
    await audit(db, request, action="waf.gateway.drain", actor=user, target_type="waf_gateway", target_id=g.name,
                detail={"drain": body.drain, "command": queued}, commit=False)
    await db.commit()
    msg = (f"{g.name} is draining" + (" — VRRP priority lowered on its next sync" if queued else
                                      "; it does not accept HA commands, so move the virtual IP by hand if it holds it")
           if body.drain else f"{g.name} is back in service" + (" — priority restored on its next sync" if queued else ""))
    return standard_success_response(data={"id": g.id, "drain": g.drain, "command": queued}, message=msg)


# ── HA enablement ────────────────────────────────────────────────────────────
class NodeSpec(BaseModel):
    name: Optional[str] = Field(None, min_length=2, max_length=120, pattern=r"^[A-Za-z0-9 _.-]+$")
    node_id: Optional[int] = Field(None, description="an existing registered gateway to move into the group")
    priority: Optional[int] = Field(None, ge=1, le=254)
    peers: Optional[list[str]] = None
    interface: Optional[str] = Field(None, max_length=32, pattern=r"^[A-Za-z0-9_.:-]+$")


class EnableHaIn(BaseModel):
    installer_hours: float = Field(24, ge=1, le=168, description="validity of each new node's one-line installer code")
    name: str = Field(min_length=2, max_length=120, pattern=r"^[A-Za-z0-9 _.-]+$")
    description: Optional[str] = Field(None, max_length=1000)
    mode: str = Field("active_passive", pattern="^(active_passive|active_active)$")
    virtual_ip: Optional[str] = Field(None, max_length=64)
    ha_router_id: int = Field(51, ge=1, le=255)
    ha_interface: Optional[str] = Field(None, max_length=32, pattern=r"^[A-Za-z0-9_.:-]+$")
    all_sites: bool = True
    site_ids: Optional[list[int]] = None
    dns_provider_id: Optional[int] = None
    trusted_proxies: Optional[str] = Field(None, max_length=500)
    nodes: list[NodeSpec] = Field(min_length=1, max_length=16)
    # v9.5.1: how visitors reach the nodes (active-active only): none = DNS round-robin / your load balancer,
    # lb_pair = the RADIS LB pair, dns = DNS only with automatic failover (waf_frontdoor_api.apply_front_door rules)
    front_door: Optional[str] = Field(None, pattern="^(none|lb_pair|dns)$")
    lb_pair: Optional[dict] = None
    dns_failover: Optional[dict] = None
    lb_nodes: bool = Field(False, description="lb_pair: also register the primary and backup LB nodes (one-line installers)")


async def _node_command(db: AsyncSession, grp: WafGatewayGroups, spec: NodeSpec, control_url: str, who: str,
                        all_specs: list[NodeSpec], trusted_proxies: Optional[str], installer_hours: float = 24,
                        lb_backend: bool = False, private_ip: Optional[str] = None) -> dict:
    """Register (or move) one node into the group and build its command; a newly registered
    node also gets a manual node job with a one-line installer (one-time code)."""
    from api.v1.waf_gateway_api import _sha, _gw_out
    token = None
    if spec.node_id:
        g = await _node(db, spec.node_id)
        g.group_id = grp.id
    else:
        if not spec.name:
            raise HTTPException(400, "each node needs a name or node_id")
        g = (await db.execute(select(WafGateways).where(WafGateways.name == spec.name))).scalars().first()
        if g and g.group_id not in (None, grp.id):
            raise HTTPException(409, f"gateway {spec.name} already belongs to another group")
        if g is None:
            token = "gwt_" + secrets.token_urlsafe(32)
            g = WafGateways(name=spec.name, token_sha256=_sha(token), token_hint=token[-6:], created_by=who)
            db.add(g)
        g.group_id = grp.id
    await db.flush()
    peers = spec.peers
    if peers is None:
        others = [await _node(db, s.node_id) for s in all_specs if s.node_id and s.node_id != g.id]
        peers = sorted({o.remote_ip for o in others if o.remote_ip})
    prio = spec.priority
    if prio is None and grp.mode == "active_passive":
        idx = all_specs.index(spec)
        prio = 150 if idx == 0 else max(50, 100 - 10 * (idx - 1))
    peer_list = [p for p in (peers or []) if p]
    cmd = SC.join_command(control_url, token, g.name, grp.mode, grp.virtual_ip, prio, grp.ha_router_id or 51,
                         peer_list, spec.interface or grp.ha_interface, trusted_proxies)
    if getattr(grp, "front_door", None) == "lb_pair":
        cmd += " \\\n  --proxy-protocol"          # v9.5.1: behind the RADIS LB pair (the installer adds it itself)
    installer = None
    if token:
        from cloud import bootstrap as BS
        from cloud import provision as PV
        args = SC.join_args(grp.mode, grp.virtual_ip, prio, grp.ha_router_id or 51, peer_list,
                            spec.interface or grp.ha_interface, trusted_proxies)
        job, code = await PV.create_manual_job(db, grp, g, args, control_url, installer_hours, who, lb_backend, private_ip)
        installer = {"job_id": job.id, "hours": installer_hours, "expires_at": job.bootstrap_expires_at.isoformat(),
                     "command": BS.one_liner(control_url, code, grp.mode == "active_passive" and bool(grp.virtual_ip))}
    elif lb_backend:
        from cloud import provision as PV
        await PV.create_manual_job(db, grp, g, [], control_url, installer_hours, who, True, private_ip, with_code=False)
    return {"node": _gw_out(g), "token": token, "priority": prio, "peers": peers or [], "command": cmd, "installer": installer,
            "token_note": None if token else "this node was registered earlier: its token is not stored — paste the one "
                                           "you copied then, or use Rotate token under WAF → Gateways"}


@waf_admin_router.post("/enable-ha", status_code=201)
async def enable_ha(body: EnableHaIn, request: Request, db: AsyncSession = Depends(get_async_db),
                    user: dict = Depends(verify_token)):
    """One click “Enable HA” — Manual path (any server): creates the gateway group
    (active-passive with a keepalived virtual IP, or active-active behind DNS round-robin /
    an external load balancer), registers the listed nodes (new names get a token, shown
    once; node_id moves an existing gateway), and returns for every node the exact
    setup-waf.sh command (URL, token, node name, VIP, VRRP priority — 150 for the first node
    then 100, 90, … — router id, peers = the other nodes' addresses, firewall) and, for new
    nodes, a one-line installer with a one-time code valid installer_hours (default 24 h;
    tracked as a node job under /waf-cloud/jobs). The Automatic path (RADIS creates the
    VMs in Oracle Cloud) is POST /waf-cloud/enable-ha. Optionally
    links the API-driven DNS provider used for active-active DNS changes and limits
    the group to given sites. Admin only. Raises 400 for an invalid virtual IP or a
    missing one in active-passive mode, 404 for unknown sites / provider / node, 409 for
    a duplicate group name or a node already in another group."""
    import ipaddress
    _admin(user)
    if (await db.execute(select(WafGatewayGroups).where(WafGatewayGroups.name == body.name.strip()))).scalars().first():
        raise HTTPException(409, "a gateway group with this name already exists")
    vip = (body.virtual_ip or "").strip() or None
    if body.mode == "active_passive" and not vip:
        raise HTTPException(400, "active-passive needs the virtual IP (e.g. 203.0.113.10/24) DNS will point at")
    if vip:
        try:
            ipaddress.ip_interface(vip)
        except ValueError:
            raise HTTPException(400, "virtual_ip must be an IP address, optionally with /prefix")
    site_ids = None
    if not body.all_sites and body.site_ids is not None:
        have = {s for (s,) in (await db.execute(select(WafSites.id))).all()}
        bad = [i for i in body.site_ids if i not in have]
        if bad:
            raise HTTPException(404, f"unknown site id(s): {', '.join(map(str, bad))}")
        site_ids = sorted(set(body.site_ids))
    if body.dns_provider_id and not await db.get(WafDnsProviders, body.dns_provider_id):
        raise HTTPException(404, "DNS provider not found")
    who = user.get("email") or "admin"
    grp = WafGatewayGroups(name=body.name.strip(), description=(body.description or "").strip() or None, mode=body.mode,
                           virtual_ip=vip, site_ids=site_ids, ha_router_id=body.ha_router_id, ha_interface=body.ha_interface,
                           dns_provider_id=body.dns_provider_id, created_by=who, updated_by=who)
    if body.front_door and body.front_door != "none" and body.mode != "active_active":
        raise HTTPException(400, "the RADIS LB pair and DNS-only front doors need active-active")
    if body.lb_nodes and body.front_door != "lb_pair":
        raise HTTPException(400, "lb_nodes applies to the RADIS LB pair front door only")
    db.add(grp)
    await db.flush()
    control_url = str(request.base_url).rstrip("/")
    lb_out = []
    try:
        if body.front_door:
            from api.v1.waf_frontdoor_api import FrontDoorIn, apply_front_door
            await apply_front_door(db, grp, FrontDoorIn(front_door=body.front_door, dns_provider_id=body.dns_provider_id,
                                                         dns_failover=body.dns_failover, lb_pair=body.lb_pair))
        out = [await _node_command(db, grp, s, control_url, who, body.nodes, body.trusted_proxies, body.installer_hours)
               for s in body.nodes]
        if body.lb_nodes:
            from api.v1.waf_frontdoor_api import register_lb_node
            from cloud import bootstrap as BS
            lbs = []
            for prio in ("primary", "backup"):
                n, job, code = await register_lb_node(db, grp, prio, control_url, body.installer_hours, who, lbs)
                lbs.append(type("N", (), {"name": n})())
                lb_out.append({"gateway": n, "priority": prio, "job_id": job.id, "command": BS.one_liner(control_url, code, True)})
    except HTTPException:
        await db.rollback()
        raise
    await audit(db, request, action="waf.ha.enable", actor=user, target_type="waf_gateway_group", target_id=grp.name,
                detail={"mode": grp.mode, "virtual_ip": vip, "nodes": [n["node"]["name"] for n in out],
                        "front_door": grp.front_door, "lb_nodes": [x["gateway"] for x in lb_out]}, commit=False)
    await db.commit()
    notes = [("Active-passive: run the command on every node; the node with the highest priority holds the virtual IP, "
              "the others take it over within ~3 s when its gateway stops answering. Point the hostnames' DNS at the virtual IP.")
             if body.mode == "active_passive" else
             ("Active-active: run the command on every node, set each node's public IP under WAF → Gateways, then publish one "
              "A record per node (DNS round-robin) or put the nodes behind your load balancer (add its address with "
              "--trusted-proxies). Rate limits count per node."),
             "Copy the tokens and one-line installers now — they are shown only once."]
    if grp.front_door == "lb_pair":
        notes[0] = (f"RADIS LB pair: run the command on every WAF node (it listens on 8080 / 8443 with the PROXY protocol for "
                    f"the LB nodes) and each LB node command on its own small Linux server with the SAME VRRP password; point DNS "
                    f"at the virtual IP {(grp.lb_pair or {}).get('vip')}."
                    + ("" if lb_out else " Add the two LB nodes on the group's Scaling → Front door & clouds tab."))
    elif grp.front_door == "dns":
        notes[0] = ("DNS only: run the command on every node and set each node's public IP under WAF → Gateways; every 30 s "
                    "RADIS keeps the hostnames' A records at the healthy nodes' addresses (Front door & clouds → Check now).")
    notes += [
             "Manual path: prepare one Linux server per node (any cloud, on-prem, VMware). The one-line installer installs "
             "Podman if needed, fetches the token with its one-time code and runs setup-waf.sh — or run the setup-waf.sh command "
             "inside the copied gateway folder. Progress shows under Node jobs."]
    return standard_success_response(data={"group": {"id": grp.id, "name": grp.name, "mode": grp.mode, "virtual_ip": grp.virtual_ip,
                                                     "ha_router_id": grp.ha_router_id, "front_door": grp.front_door},
                                           "nodes": out, "notes": notes, "lb_nodes": lb_out},
                                     message=f"group {grp.name} created with {len(out)} node(s) — run the commands on the servers")


class JoinIn(NodeSpec):
    trusted_proxies: Optional[str] = Field(None, max_length=500)
    rotate: bool = Field(False, description="node_id given: issue a new token so the command is complete")
    installer_hours: float = Field(24, ge=1, le=168, description="validity of the one-line installer code (new nodes)")
    lb_backend: bool = Field(False, description="add the node to the group's OCI Network Load Balancer (needs private_ip)")
    private_ip: Optional[str] = Field(None, max_length=64, description="the node's private IP (load balancer backend)")


@waf_admin_router.post("/groups/{gid}/join-command", status_code=201)
async def join_command(gid: int, body: JoinIn, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """Add node — Manual path (any server): with `name` a new gateway is registered in the
    group (token shown once) and gets the setup-waf.sh command plus a one-line installer
    (one-time code, installer_hours, tracked as a node job); with `node_id` an existing
    gateway is moved in (rotate=true issues a new token so the command is complete,
    otherwise it carries a placeholder). lb_backend + private_ip put the new node behind the
    group's OCI Network Load Balancer once it is online. Priority defaults to 100 (active-
    passive), peers to the other nodes' addresses. Admin only. Raises 404 for an unknown
    group / node, 409 for a node in another group, 400 for lb_backend without a load
    balancer or a private IP."""
    import ipaddress
    from api.v1.waf_gateway_api import _sha
    _admin(user)
    grp = await _group(db, gid)
    pip = (body.private_ip or "").strip() or None
    if body.lb_backend:
        from models.cloud_model import WafCloudLbs
        lb = (await db.execute(select(WafCloudLbs).where(WafCloudLbs.group_id == grp.id))).scalars().first()
        if not lb or lb.state in ("DELETING", "DELETED", "FAILED"):
            raise HTTPException(400, f"group {grp.name} has no OCI Network Load Balancer to add the node to")
        try:
            if not pip or not ipaddress.ip_address(pip).is_private:
                raise ValueError
        except ValueError:
            raise HTTPException(400, "the load balancer reaches the node on its private IP — enter it (e.g. 10.0.1.25)") from None
    others = (await db.execute(select(WafGateways).where(WafGateways.group_id == grp.id).order_by(WafGateways.id))).scalars().all()
    spec = NodeSpec(name=body.name, node_id=body.node_id, priority=body.priority, peers=body.peers, interface=body.interface)
    if spec.peers is None:
        spec.peers = sorted({o.remote_ip for o in others if o.remote_ip and o.id != spec.node_id})
    if spec.priority is None and grp.mode == "active_passive":
        spec.priority = 100
    res = await _node_command(db, grp, spec, str(request.base_url).rstrip("/"), user.get("email") or "admin", [spec],
                              body.trusted_proxies, body.installer_hours, body.lb_backend, pip)
    if body.node_id and body.rotate and not res["token"]:
        g = await _node(db, body.node_id)
        token = "gwt_" + secrets.token_urlsafe(32)
        g.token_sha256, g.token_hint, g.status = _sha(token), token[-6:], "pending"
        res["token"] = token
        res["command"] = SC.join_command(str(request.base_url).rstrip("/"), token, g.name, grp.mode, grp.virtual_ip, spec.priority,
                                         grp.ha_router_id or 51, spec.peers or [], spec.interface or grp.ha_interface, body.trusted_proxies)
        res["token_note"] = "token rotated — the running gateway (if any) must be set up again with this command"
    await audit(db, request, action="waf.ha.join", actor=user, target_type="waf_gateway_group", target_id=grp.name,
                detail={"node": res["node"]["name"], "priority": res["priority"]}, commit=False)
    await db.commit()
    return standard_success_response(data={**res, "group": {"id": grp.id, "name": grp.name, "mode": grp.mode}},
                                     message=f"run this on {res['node']['name']}")


# ── scaling thresholds ───────────────────────────────────────────────────────
class ScalingIn(BaseModel):
    scaling: Optional[dict] = None
    dns_provider_id: Optional[int] = Field(None, description="0 = none")
    ha_router_id: Optional[int] = Field(None, ge=1, le=255)
    ha_interface: Optional[str] = Field(None, max_length=32)


@waf_admin_router.patch("/groups/{gid}/scaling")
async def patch_scaling(gid: int, body: ScalingIn, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token)):
    """Sets a group's load-based scaling thresholds — requests/s, CPU %, memory %, open
    connections, latency p95 (ms), 5xx rate (%) — with the sustain window (minutes a
    threshold must stay exceeded before WAF-SCALE-UP is raised and the banner appears),
    the API-driven DNS provider for active-active DNS changes (0 = none) and the VRRP
    router id / interface used in generated node commands. Admin only. Raises 404 for
    an unknown group / provider and 400 for invalid thresholds."""
    _admin(user)
    grp = await _group(db, gid)
    if body.scaling is not None:
        try:
            grp.scaling = SC.validate_scaling(body.scaling)
        except SC.ScalingError as e:
            raise HTTPException(400, str(e))
    if body.dns_provider_id is not None:
        if body.dns_provider_id and not await db.get(WafDnsProviders, body.dns_provider_id):
            raise HTTPException(404, "DNS provider not found")
        grp.dns_provider_id = body.dns_provider_id or None
    if body.ha_router_id is not None:
        grp.ha_router_id = body.ha_router_id
    if body.ha_interface is not None:
        v = body.ha_interface.strip()
        if v and not all(c.isalnum() or c in "_.:-" for c in v):
            raise HTTPException(400, "interface name contains invalid characters")
        grp.ha_interface = v or None
    grp.updated_by = user.get("email")
    await audit(db, request, action="waf.gateway_group.scaling", actor=user, target_type="waf_gateway_group",
                target_id=grp.name, detail=body.model_dump(exclude_none=True), commit=False)
    await db.commit()
    return standard_success_response(data={"id": grp.id, "scaling": {**SC.DEFAULTS, **(grp.scaling or {})},
                                           "dns_provider_id": grp.dns_provider_id, "ha_router_id": grp.ha_router_id,
                                           "ha_interface": grp.ha_interface}, message="scaling settings saved")


@waf_admin_router.get("/scaling")
async def scaling_status(request: Request, db: AsyncSession = Depends(get_async_db)):
    """Scaling state of every group: thresholds, current values, breached (with the
    reasons) and the ready-made command for one more node — what the WAF-SCALE-UP
    detection and the Admin banner are based on."""
    gws, groups, nodes_out, _ = await _all(db)
    control_url = str(request.base_url).rstrip("/")
    out = []
    for grp in groups.values():
        mine = [n for n in nodes_out if n["group_id"] == grp.id]
        series = await load_series(db, [n["id"] for n in mine], max(5, int((grp.scaling or {}).get("sustain_minutes") or 5)))
        out.append({"group_id": grp.id, "group": grp.name, "mode": grp.mode, **_scaling_view(grp, series, mine, control_url)})
    return standard_success_response(data=out, message="scaling")


async def evaluate_groups(db: AsyncSession) -> list[dict]:
    """For the detection engine: every group with scaling enabled → its evaluation."""
    gws, groups, nodes_out, _ = await _all(db)
    out = []
    for grp in groups.values():
        cfg = grp.scaling or {}
        if not cfg.get("enabled"):
            continue
        mine = [n for n in nodes_out if n["group_id"] == grp.id]
        series = await load_series(db, [n["id"] for n in mine], max(5, int(cfg.get("sustain_minutes") or 5)))
        out.append({"group": grp, "members": mine, **_scaling_view(grp, series, mine, "https://<guardlynx>")})
    return out


# ── active-active DNS: add / remove a node ──────────────────────────────────
class DnsPlanIn(BaseModel):
    action: str = Field(pattern="^(add|remove)$")
    node_id: int
    ttl: int = Field(300, ge=60, le=86400)


class DnsApplyIn(DnsPlanIn):
    plan_hash: str = Field(min_length=8, max_length=64)


async def _group_hosts(db: AsyncSession, grp: WafGatewayGroups) -> list[WafHosts]:
    hosts = (await db.execute(select(WafHosts).where(WafHosts.proxied.is_(True)).order_by(WafHosts.name))).scalars().all()
    if grp.site_ids is None:
        return list(hosts)
    ids = set(grp.site_ids)
    names = {s.hostname.lower() for s in (await db.execute(select(WafSites).where(WafSites.id.in_(ids)))).scalars().all()}
    return [h for h in hosts if h.site_id in ids or h.name.lower() in names]


async def _dns_plan(db: AsyncSession, grp: WafGatewayGroups, body: DnsPlanIn):
    from api.v1.waf_dns_api import _conn, _provider_records
    if grp.mode != "active_active":
        raise HTTPException(400, "DNS node changes apply to active-active groups (active-passive uses the virtual IP)")
    if not grp.dns_provider_id:
        raise HTTPException(400, "link an API-driven DNS provider to this group first (Admin → group → Scaling & DNS)")
    p = await db.get(WafDnsProviders, grp.dns_provider_id)
    if not p:
        raise HTTPException(404, "the group's DNS provider no longer exists")
    node = await _node(db, body.node_id)
    if node.group_id != grp.id:
        raise HTTPException(400, f"{node.name} is not in group {grp.name}")
    node_ips = [ip for ip in (node.public_ips or [])]
    if not node_ips:
        raise HTTPException(400, f"set the public IP of {node.name} under WAF → Gateways first")
    members = (await db.execute(select(WafGateways).where(WafGateways.group_id == grp.id).order_by(WafGateways.id))).scalars().all()
    want: list[str] = []
    for m in members:
        if m.id == node.id:
            continue
        if m.drain:
            continue
        for ip in m.public_ips or []:
            if ip not in want:
                want.append(ip)
    if body.action == "add":
        want += [ip for ip in node_ips if ip not in want]
    if not want:
        raise HTTPException(400, "removing this node would leave no address in DNS — add another node first")
    zones = [z.get("name") for z in (p.zones or []) if z.get("name")]
    if not zones and p.kind != "manual":
        try:
            p.zones = await _conn(p).list_zones()
            zones = [z.get("name") for z in p.zones if z.get("name")]
        except DP.ProviderError as e:
            raise HTTPException(502, f"cannot list the provider's zones: {e}")
    hosts = await _group_hosts(db, grp)
    by_zone: dict[str, list] = {}
    skipped = []
    for h in hosts:
        z = PX.zone_of(h.name, zones) if zones else None
        if not z:
            skipped.append(h.name)
            continue
        by_zone.setdefault(z, []).append({"name": h.name})
    ttl = DP.connector(p.kind, {}).clamp_ttl(body.ttl)
    changes, warn = [], []
    for z, hs in sorted(by_zone.items()):
        if p.kind == "manual":
            from api.v1.waf_proxy_api import _resolve
            current = [{"name": h["name"], "type": "AAAA" if ":" in ip else "A", "content": ip, "ttl": None}
                       for h in hs for ip in _resolve(PX.check_name(h["name"]))]
        else:
            current = await _provider_records(p, z)
        ch, w = DP.plan_point_to_gateway(z, hs, current, want, ttl)
        changes += [{**c, "zone": z} for c in ch]
        warn += [f"{z}: {x}" for x in w]
    if skipped:
        warn.append("not in a zone of this provider (unchanged): " + ", ".join(skipped[:20]))
    if not hosts:
        warn.append("the group serves no proxied hostname yet")
    h = hashlib.sha256(json.dumps([grp.id, body.action, node.id, changes], sort_keys=True).encode()).hexdigest()[:16]
    return p, node, want, changes, warn, h, ttl


@waf_admin_router.post("/groups/{gid}/dns/plan")
async def dns_plan(gid: int, body: DnsPlanIn, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Preview of adding (action=add) or removing (remove) a node of an active-active
    group in DNS: for every proxied hostname the group serves, the A/AAAA records at
    the group's DNS provider become exactly the public addresses of the group's
    non-draining nodes plus / minus this node's. Returns the diff per record,
    warnings, the address set, the TTL and plan_hash for apply; nothing is changed.
    Admin only. Raises 400 when the group is not active-active, has no provider, the
    node has no public IP or the removal would empty DNS; 404 for unknown ids."""
    _admin(user)
    grp = await _group(db, gid)
    p, node, want, changes, warn, h, ttl = await _dns_plan(db, grp, body)
    return standard_success_response(data={"group": grp.name, "node": node.name, "action": body.action, "addresses": want,
                                           "provider": {"id": p.id, "name": p.name, "kind": p.kind, "manual": p.kind == "manual"},
                                           "changes": changes, "warnings": warn, "plan_hash": h, "ttl": ttl},
                                     message=f"{len(changes)} record change(s)" if changes else "DNS already matches")


@waf_admin_router.post("/groups/{gid}/dns/apply")
async def dns_apply(gid: int, body: DnsApplyIn, request: Request, db: AsyncSession = Depends(get_async_db),
                    user: dict = Depends(verify_token)):
    """Applies exactly the previewed node DNS change at the provider (recomputed; 409
    when the records changed since the preview), records it under Proxy → DNS changes
    (revertable) and writes an audit entry. Admin only. Raises 400 for the manual
    provider."""
    from api.v1.waf_dns_api import _conn, _run, _change_out
    _admin(user)
    grp = await _group(db, gid)
    p, node, want, changes, warn, h, ttl = await _dns_plan(db, grp, body)
    if p.kind == "manual":
        raise HTTPException(400, "the manual provider has no API — change the records at your registrar, then Check DNS on the Proxy tab")
    if h != body.plan_hash:
        raise HTTPException(409, "the records changed since the preview — preview again before applying")
    if not changes:
        return standard_success_response(data={"changes": []}, message="nothing to change")
    rows = []
    err = None
    for z in sorted({c["zone"] for c in changes}):
        mine = [{k: v for k, v in c.items() if k != "zone"} for c in changes if c["zone"] == z]
        done, e = await _run(_conn(p), z, DP.order_for_apply(mine))
        ok = sum(1 for c in done if c["ok"])
        row = WafDnsChanges(provider_id=p.id, zone=z, changes=done, applied_by=user.get("email") or "console", error=e,
                            status="applied" if not e else "partial" if ok else "failed")
        db.add(row)
        rows.append(row)
        if e:
            err = e
            break
    await audit(db, request, action="waf.ha.dns", actor=user, target_type="waf_gateway_group", target_id=grp.name,
                outcome="success" if not err else "failure",
                detail={"action": body.action, "node": node.name, "changes": len(changes), "error": err}, commit=False)
    await db.commit()
    for r in rows:
        await db.refresh(r)
    return standard_success_response(data={"changes": [_change_out(r, {p.id: p.name}) for r in rows], "addresses": want},
                                     message=(f"{node.name} {'added to' if body.action == 'add' else 'removed from'} DNS at {p.name} — "
                                              "resolvers follow within the old TTL" if not err else f"stopped: {err}"))
