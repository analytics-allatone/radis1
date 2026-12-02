"""
api/v1/xdr_api.py — cross-source connection view (agents + firewalls).

GET /xdr/connections?minutes=15        geolocated inbound/outbound connections for the live map
GET /xdr/flows?minutes=60&prefix=24     CIDR → CIDR flow graph (Sankey)
GET /xdr/summary?minutes=60             counters for the XDR header
GET /xdr/country/{cc}?minutes=60        one country: connections, agents, processes, IPs, ports, timeline, blocks
POST /xdr/country/{cc}/block            block a country: its observed IPs on the endpoints (+ WAF geo-block)
POST /xdr/country/{cc}/unblock          undo that

v8.8: connections to/from blocklisted addresses are marked (`blocked`): the
entry and its direction, whether it applies to the arc's direction, attempts
seen after the block, attempts the agent's firewall dropped, and whether the
agent enforces it.

Sources merged:
  network_events   (endpoint agents: network_src_ip/dst_ip, process context)
  firewall_events  (syslog from Cisco / Palo Alto / FortiGate / …)
"""
from __future__ import annotations

import ipaddress
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import text, select, func
from sqlalchemy.ext.asyncio import AsyncSession

from core.settings import settings
from db.db import get_async_db
from auth.jwt_auth import verify_token
from models.syslog_model import SyslogSources
from models.response_model import IpBlockEvents
from response import endpoint_block as eb
from schemas.v1.standard_schema import standard_success_response
from xdr.geo import locate_many, is_public, cache_stats
from auth import rbac   # v9.3 organization / agent scope
from auth.rbac import Principal, require

xdr_router = APIRouter(prefix="/xdr")


def _since(minutes: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(minutes=minutes)


def cidr_of(ip: Optional[str], prefix_private: int, prefix_public: int) -> Optional[str]:
    """10.20.4.77 -> 10.20.4.0/24 ; public IPs use a wider prefix so the graph stays readable."""
    if not ip:
        return None
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if a.version == 6:
        p = 64 if a.is_private else 48
    else:
        p = prefix_private if (a.is_private or a.is_loopback) else prefix_public
    return str(ipaddress.ip_network(f"{ip}/{p}", strict=False))


def _remote_of(r) -> tuple[Optional[str], Optional[str]]:
    """(remote ip, direction) of one merged connection row; (None, None) when internal."""
    src, dst = r["src"], r["dst"]
    if not src or not dst:
        return None, None
    sp, dp = is_public(src), is_public(dst)
    direction = r["dir"]
    if direction is None:
        direction = "inbound" if sp and not dp else "outbound" if dp and not sp else ("external" if sp and dp else "internal")
    if direction == "internal":
        return None, None
    if r["source"] == "agent":
        # the agent's dst column is always the remote end, whatever the direction
        return dst, direction
    return (src if direction == "inbound" else dst), direction


class _BlockMarks:
    """Blocklist context for the XDR views: which row covers an address, whether
    it applies to a direction, and whether a given agent enforces it."""

    def __init__(self, rows, agents, st_map):
        self.rows, self.agents, self.st_map = rows, agents, st_map
        self.m = eb.Matcher(rows)
        self._hash: dict[str, str] = {}
        self._agent = {a["agent_name"]: a for a in agents}

    @classmethod
    async def load(cls, db):
        return cls(await eb.active_rows(db), await eb.agent_index(db), await eb.states(db))

    def match(self, ip):
        return self.m.match(ip)

    @staticmethod
    def since(row):
        return row.blocked_at or row.created_at

    async def enforcement(self, db, row, agent_name: str) -> Optional[dict]:
        a = self._agent.get(agent_name)
        if not a or not eb.row_applies(row, agent_name, a["group"]):
            return {"status": "not_in_scope", "note": f"{agent_name} is outside this block's scope ({eb.scope_label(row)})"} if a else None
        if agent_name not in self._hash:
            self._hash[agent_name] = (await eb.effective_list(db, agent_name, rows=self.rows, agents=self.agents))["hash"]
        st = eb.agent_status_for(a, self.st_map.get(agent_name), self._hash[agent_name], row.ip, eb.row_direction(row))
        return {k: st.get(k) for k in ("status", "note", "backend", "inbound", "outbound", "applied_at") if k in st}

    def mark(self, row, direction: str) -> dict:
        d = "outbound" if direction == "external" else direction
        since = self.since(row)
        return {"entry": row.ip, "direction": eb.row_direction(row), "applies": d in eb.directions_of(eb.row_direction(row)),
                "scope": eb.row_scope(row), "scope_label": eb.scope_label(row),
                "since": since.isoformat() if since else None}


async def _dropped(db, since, agent_name: Optional[str] = None) -> dict[tuple, int]:
    """{(agent, remote ip, direction): attempts the agent's firewall dropped} since."""
    stmt = (select(IpBlockEvents.agent_name, IpBlockEvents.remote_ip, IpBlockEvents.direction,
                   func.coalesce(func.sum(IpBlockEvents.attempts), 0))
            .where(IpBlockEvents.timestamp >= since)
            .group_by(IpBlockEvents.agent_name, IpBlockEvents.remote_ip, IpBlockEvents.direction))
    if agent_name:
        stmt = stmt.where(IpBlockEvents.agent_name == agent_name)
    return {(a, ip, d): int(n) for a, ip, d, n in (await db.execute(stmt)).all()}


_CONN_SQL = """
WITH agent AS (
    SELECT 'agent' AS source, agent_name AS local_name,
           network_src_ip AS src, network_dst_ip AS dst, network_dst_port AS port,
           lower(coalesce(network_transport, network_protocol, '')) AS proto,
           CASE WHEN lower(coalesce(network_direction,'')) IN ('inbound','incoming','in') THEN 'inbound'
                WHEN lower(coalesce(network_direction,'')) IN ('outbound','outgoing','out') THEN 'outbound'
                ELSE NULL END AS dir,
           NULL::text AS action, process_name AS detail,
           coalesce(network_bytes_sent,0) + coalesce(network_bytes_recv,0) AS bytes,
           "timestamp" AS ts
    FROM network_events WHERE "timestamp" >= :since
),
fw AS (
    SELECT 'firewall' AS source, coalesce(device_name, source_ip) AS local_name,
           src_ip AS src, dst_ip AS dst, dst_port AS port, lower(coalesce(protocol,'')) AS proto,
           CASE WHEN direction IN ('inbound','outbound') THEN direction ELSE NULL END AS dir,
           action, coalesce(threat, app, rule) AS detail,
           coalesce(bytes_sent,0) + coalesce(bytes_recv,0) AS bytes,
           "timestamp" AS ts
    FROM firewall_events WHERE "timestamp" >= :since AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
)
SELECT * FROM agent UNION ALL SELECT * FROM fw
ORDER BY ts DESC
LIMIT :limit
"""


@xdr_router.get("/connections")
async def connections(minutes: int = Query(15, ge=1, le=24 * 60), limit: int = Query(5000, ge=100, le=50000),
                      db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                      p: Principal = Depends(require("xdr-map"))):
    """Builds the live-map arcs for the last `minutes`: merges endpoint network events and firewall events
    (up to `limit` rows), aggregates them per remote IP and direction, geolocates the remote IPs, anchors
    each arc at the syslog source's or HQ coordinates, and returns up to 600 arcs, per-country totals and overall inbound/outbound/denied counts.
    v8.8: an arc whose remote address is on the active blocklist carries `blocked` — the entry, its direction and
    scope, whether it applies to the arc's direction, connections seen after the block (`attempts_after_block`),
    attempts the agent's firewall dropped (`dropped`) and the agent's enforcement status; totals add blocked
    arcs/attempts and `blocked_unlocated` lists blocked arcs that could not be geolocated.
    v9.3: only the caller's agents; firewall rows only for users who see the whole Default organization."""
    rows = (await db.execute(text(_CONN_SQL), {"since": _since(minutes), "limit": limit})).mappings().all()
    rows = [r for r in rows if rbac.keep_row(p, r["local_name"], r["source"] == "firewall")]   # v9.3 scope

    # where each local thing lives on the map
    srcs = (await db.execute(select(SyslogSources))).scalars().all()
    local_pos = {s.name: (s.lat, s.lng) for s in srcs}
    local_pos.update({s.ip: (s.lat, s.lng) for s in srcs})
    hq = {"lat": settings.hq_lat, "lng": settings.hq_lng, "label": settings.hq_label}

    marks = await _BlockMarks.load(db)

    # aggregate per (remote ip, direction, local)
    agg: dict[tuple, dict] = {}
    for r in rows:
        remote, direction = _remote_of(r)
        if not remote:
            continue
        key = (remote, direction, r["local_name"], r["source"])
        a = agg.get(key)
        denied = (r["action"] or "") in ("deny", "drop", "reset")
        if a is None:
            a = agg[key] = {"remote_ip": remote, "direction": direction, "local_name": r["local_name"], "source": r["source"],
                            "count": 0, "denied": 0, "bytes": 0, "ports": defaultdict(int), "detail": r["detail"],
                            "last_seen": r["ts"], "after_block": 0}
            cover = marks.match(remote)
            a["_cover"] = cover
        a["count"] += 1
        a["denied"] += 1 if denied else 0
        a["bytes"] += int(r["bytes"] or 0)
        if r["port"]:
            a["ports"][int(r["port"])] += 1
        if r["ts"] and r["ts"] > a["last_seen"]:
            a["last_seen"] = r["ts"]
        if not a["detail"] and r["detail"]:
            a["detail"] = r["detail"]
        cov = a["_cover"]
        if cov is not None and r["ts"] and marks.since(cov) and r["ts"] >= marks.since(cov):
            a["after_block"] += 1

    dropped = await _dropped(db, _since(minutes)) if marks.m else {}
    for a in agg.values():
        cov = a.pop("_cover")
        if cov is None:
            a["blocked"] = None
            continue
        b = marks.mark(cov, a["direction"])
        b["attempts_after_block"] = a.pop("after_block")
        if a["source"] == "agent":
            d = "outbound" if a["direction"] == "external" else a["direction"]
            b["dropped"] = dropped.get((a["local_name"], a["remote_ip"], d), 0)
            b["enforcement"] = await marks.enforcement(db, cov, a["local_name"])
        else:
            b["dropped"] = 0
            b["enforcement"] = None
        a["blocked"] = b
    for a in agg.values():
        a.pop("after_block", None)

    geo = await locate_many([a["remote_ip"] for a in agg.values()])
    arcs, unlocated = [], 0
    by_country: dict[str, dict] = defaultdict(lambda: {"inbound": 0, "outbound": 0, "denied": 0, "blocked_ips": 0})
    for a in agg.values():
        g = geo.get(a["remote_ip"])
        if not g:
            unlocated += 1
            continue
        lp = local_pos.get(a["local_name"])
        try:
            llat, llng = (float(lp[0]), float(lp[1])) if lp and lp[0] and lp[1] else (hq["lat"], hq["lng"])
        except (TypeError, ValueError):
            llat, llng = hq["lat"], hq["lng"]
        top_ports = sorted(a["ports"].items(), key=lambda kv: -kv[1])[:3]
        arcs.append({**{k: v for k, v in a.items() if k != "ports"},
                     "last_seen": a["last_seen"].isoformat() if a["last_seen"] else None,
                     "ports": [p for p, _ in top_ports],
                     "lat": g["lat"], "lng": g["lng"], "city": g.get("city"), "country": g.get("country"),
                     "local_lat": llat, "local_lng": llng})
        c = by_country[g.get("country") or "??"]
        c["inbound" if a["direction"] == "inbound" else "outbound"] += a["count"]
        c["denied"] += a["denied"]
        if a.get("blocked"):
            c["blocked_ips"] = c.get("blocked_ips", 0) + 1

    arcs.sort(key=lambda x: -x["count"])
    located = {x["remote_ip"] for x in arcs}
    countries = sorted(({"country": k, **v, "total": v["inbound"] + v["outbound"]} for k, v in by_country.items()),
                       key=lambda x: -x["total"])
    return standard_success_response(data={
        "minutes": minutes, "events_scanned": len(rows), "arcs": arcs[:600], "unlocated": unlocated,
        "countries": countries[:25], "hq": hq,
        "totals": {"inbound": sum(a["count"] for a in arcs if a["direction"] == "inbound"),
                   "outbound": sum(a["count"] for a in arcs if a["direction"] != "inbound"),
                   "denied": sum(a["denied"] for a in arcs), "remote_ips": len(arcs),
                   "blocked_arcs": sum(1 for a in agg.values() if a.get("blocked")),
                   "blocked_attempts": sum((a["blocked"] or {}).get("attempts_after_block", 0)
                                           for a in agg.values() if a.get("blocked")),
                   "blocked_dropped": sum((a["blocked"] or {}).get("dropped", 0)
                                          for a in agg.values() if a.get("blocked"))},
        "blocked_unlocated": [{k: a[k] for k in ("remote_ip", "direction", "local_name", "source", "count", "blocked")}
                              for a in agg.values() if a.get("blocked") and a["remote_ip"] not in located][:50],
        "geo": cache_stats(),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }, message="Connections")


@xdr_router.get("/flows")
async def flows(minutes: int = Query(60, ge=1, le=24 * 60), prefix: int = Query(24, ge=8, le=32),
                public_prefix: int = Query(16, ge=8, le=32), max_links: int = Query(40, ge=5, le=200),
                db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                p: Principal = Depends(require("xdr-map"))):
    """Returns a CIDR-to-CIDR flow graph for the Sankey view over the last `minutes` (up to 50,000 merged
    agent and firewall events): source and destination IPs are rolled up to `prefix` (private) or
    `public_prefix` (public) networks, and the top `max_links` links by count are returned as nodes, links and a table with denied counts, bytes and top ports. v9.3: limited to the caller's agents (firewall rows only for the whole Default organization)."""
    rows = (await db.execute(text(_CONN_SQL), {"since": _since(minutes), "limit": 50000})).mappings().all()
    rows = [r for r in rows if rbac.keep_row(p, r["local_name"], r["source"] == "firewall")]   # v9.3 scope
    links: dict[tuple, dict] = {}
    for r in rows:
        s = cidr_of(r["src"], prefix, public_prefix)
        d = cidr_of(r["dst"], prefix, public_prefix)
        if not s or not d or s == d:
            continue
        k = (s, d)
        l = links.get(k)
        if l is None:
            l = links[k] = {"source": s, "target": d, "count": 0, "denied": 0, "bytes": 0, "ports": defaultdict(int)}
        l["count"] += 1
        l["denied"] += 1 if (r["action"] or "") in ("deny", "drop", "reset") else 0
        l["bytes"] += int(r["bytes"] or 0)
        if r["port"]:
            l["ports"][int(r["port"])] += 1
    top = sorted(links.values(), key=lambda x: -x["count"])[:max_links]

    # Sankey needs a DAG: prefix every node with its side so A→B and B→A do not form a cycle.
    nodes, idx = [], {}

    def node(name: str, side: str) -> int:
        key = f"{side}:{name}"
        if key not in idx:
            net = ipaddress.ip_network(name)
            idx[key] = len(nodes)
            nodes.append({"name": name, "side": side, "private": net.is_private})
        return idx[key]

    out_links = []
    for l in top:
        out_links.append({"source": node(l["source"], "src"), "target": node(l["target"], "dst"), "value": l["count"],
                          "denied": l["denied"], "bytes": l["bytes"],
                          "ports": [p for p, _ in sorted(l["ports"].items(), key=lambda kv: -kv[1])[:3]]})
    table = [{"source": l["source"], "target": l["target"], "count": l["count"], "denied": l["denied"], "bytes": l["bytes"],
              "ports": [p for p, _ in sorted(l["ports"].items(), key=lambda kv: -kv[1])[:5]]} for l in top]
    return standard_success_response(data={"minutes": minutes, "prefix": prefix, "public_prefix": public_prefix,
                                           "nodes": nodes, "links": out_links, "table": table,
                                           "total_links": len(links)}, message="CIDR flows")


@xdr_router.get("/summary")
async def summary(minutes: int = Query(60, ge=1, le=24 * 60), db: AsyncSession = Depends(get_async_db),
                  user: dict = Depends(verify_token), p: Principal = Depends(require("xdr-map"))):
    """Returns header counters for the last `minutes`: endpoint network events, firewall events, firewall
    denied (deny/drop/reset) and threat events, and security alerts last seen in the window. v9.3: counts of the
    caller's agents only; firewall counts are 0 for users who do not see the whole Default organization;
    detections muted by an Events allowlist entry are not counted."""
    since = _since(minutes)
    _and, _ap = rbac.sql_agent_filter(p)   # v9.3 scope
    ne = (await db.execute(text('SELECT count(*) FROM network_events WHERE "timestamp" >= :s' + _and), {"s": since, **_ap})).scalar() or 0
    fe = (await db.execute(text('''SELECT count(*), count(*) FILTER (WHERE action IN ('deny','drop','reset')),
                                          count(*) FILTER (WHERE event_type='threat')
                                   FROM firewall_events WHERE "timestamp" >= :s'''), {"s": since})).one() if p.org_level else (0, 0, 0)
    al = (await db.execute(text("SELECT count(*) FROM security_alerts WHERE last_seen >= :s AND muted IS NOT TRUE" + _and),
                           {"s": since, **_ap})).scalar() or 0
    return standard_success_response(data={"minutes": minutes, "endpoint_connections": int(ne), "firewall_events": int(fe[0]),
                                           "firewall_denied": int(fe[1]), "firewall_threats": int(fe[2]), "alerts": int(al)},
                                     message="XDR summary")


# ═══════════════════════════════════════════════════════════════════════════
# Country drill-down (v8.8): click a country on the map or in a country list
# ═══════════════════════════════════════════════════════════════════════════
def _norm_cc(cc: str) -> str:
    v = (cc or "").strip().upper()
    if v == "??":
        return v
    from waf_engine.containment import norm_country
    try:
        return norm_country(v)
    except ValueError as e:
        raise HTTPException(400, str(e))


def _bucket_minutes(minutes: int) -> int:
    return 1 if minutes <= 60 else 5 if minutes <= 360 else 15 if minutes <= 1440 else 60


async def _country_rows(db, cc: str, minutes: int):
    """Merged connection rows whose remote end geolocates to `cc` + their geo."""
    rows = (await db.execute(text(_CONN_SQL), {"since": _since(minutes), "limit": 50000})).mappings().all()
    _p = rbac.current_principal()   # v9.3 scope (set by the route's require())
    if _p is not None:
        rows = [r for r in rows if rbac.keep_row(_p, r["local_name"], r["source"] == "firewall")]
    remotes = []
    for r in rows:
        ip, d = _remote_of(r)
        if ip:
            remotes.append((r, ip, d))
    geo = await locate_many(list({ip for _, ip, _ in remotes}))
    picked = []
    for r, ip, d in remotes:
        g = geo.get(ip)
        c = (g or {}).get("country") or "??"
        if g and c == cc:
            picked.append((r, ip, d, g))
    return picked, len(rows)


async def _waf_geo_sites(db, cc: str) -> list[str]:
    from models.waf_model import WafRules, WafSites
    hosts = {s.id: s.hostname for s in (await db.execute(select(WafSites))).scalars().all()}
    out = []
    for r in (await db.execute(select(WafRules).where(WafRules.kind == "geo_block",
                                                      WafRules.enabled.is_(True)))).scalars().all():
        if cc in ((r.config or {}).get("countries") or []):
            out.append(hosts.get(r.site_id, f"site {r.site_id}"))
    return sorted(out)


@xdr_router.get("/country/{cc}")
async def country_drilldown(cc: str, minutes: int = Query(60, ge=1, le=24 * 60),
                            db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                            p: Principal = Depends(require("xdr-map"))):
    """Everything XDR saw for one country (ISO code; `??` is not accepted for blocking) in the last
    `minutes`: inbound/outbound/denied/bytes totals, a per-minute (or 5/15/60-minute) in/out timeline,
    the agents and firewalls involved, the processes (agent → process) that talked to it, every remote IP
    with city, ports, agents and blocklist state, top ports, the blocklist entries that cover its IPs,
    attempts the agents' firewalls dropped for those IPs, and the WAF sites that geo-block the country.
    Geolocation uses the same cache/database as the map; IPs not yet located are not counted. v9.3: connections
    of the caller's agents only (firewalls for users who see the whole Default organization)."""
    cc = _norm_cc(cc)
    picked, scanned = await _country_rows(db, cc, minutes)
    marks = await _BlockMarks.load(db)
    step = _bucket_minutes(minutes) * 60

    tot = {"inbound": 0, "outbound": 0, "denied": 0, "bytes": 0, "events": 0}
    timeline: dict[int, dict] = {}
    agents: dict[tuple, dict] = {}
    procs: dict[tuple, dict] = {}
    ips: dict[str, dict] = {}
    ports: dict[tuple, int] = defaultdict(int)
    for r, ip, d, g in picked:
        dd = "inbound" if d == "inbound" else "outbound"
        denied = (r["action"] or "") in ("deny", "drop", "reset")
        b = int(r["bytes"] or 0)
        tot[dd] += 1; tot["events"] += 1; tot["bytes"] += b; tot["denied"] += 1 if denied else 0
        if r["ts"]:
            k = int(r["ts"].timestamp()) // step * step
            t = timeline.setdefault(k, {"t": datetime.fromtimestamp(k, timezone.utc).isoformat(),
                                        "inbound": 0, "outbound": 0, "denied": 0})
            t[dd] += 1; t["denied"] += 1 if denied else 0
        ak = (r["local_name"], r["source"])
        a = agents.setdefault(ak, {"name": r["local_name"], "source": r["source"], "inbound": 0, "outbound": 0,
                                   "bytes": 0, "remote_ips": set(), "last_seen": None})
        a[dd] += 1; a["bytes"] += b; a["remote_ips"].add(ip)
        if r["ts"] and (a["last_seen"] is None or r["ts"] > a["last_seen"]):
            a["last_seen"] = r["ts"]
        if r["source"] == "agent":
            pk = (r["local_name"], r["detail"] or "unknown", dd)
            p = procs.setdefault(pk, {"agent_name": r["local_name"], "process_name": r["detail"] or "unknown",
                                      "direction": dd, "count": 0, "bytes": 0, "remote_ips": set(), "ports": set()})
            p["count"] += 1; p["bytes"] += b; p["remote_ips"].add(ip)
            if r["port"]:
                p["ports"].add(int(r["port"]))
        i = ips.setdefault(ip, {"ip": ip, "city": g.get("city"), "inbound": 0, "outbound": 0, "denied": 0,
                                "bytes": 0, "ports": set(), "agents": set(), "last_seen": None})
        i[dd] += 1; i["bytes"] += b; i["denied"] += 1 if denied else 0
        i["agents"].add(r["local_name"])
        if r["port"]:
            i["ports"].add(int(r["port"]))
            ports[(int(r["port"]), r["proto"] or "")] += 1
        if r["ts"] and (i["last_seen"] is None or r["ts"] > i["last_seen"]):
            i["last_seen"] = r["ts"]

    dropped = await _dropped(db, _since(minutes))
    entries: dict[str, dict] = {}
    for i in ips.values():
        cov = marks.match(i["ip"])
        i["blocked"] = None
        if cov is not None:
            m = marks.mark(cov, "outbound")
            m.pop("applies", None)
            m["dropped"] = sum(n for (ag, rip, dd), n in dropped.items() if rip == i["ip"])
            i["blocked"] = m
            e = entries.setdefault(cov.ip, {**m, "ips": 0, "dropped": 0})
            e["ips"] += 1; e["dropped"] += m["dropped"]
        i["ports"] = sorted(i["ports"])[:8]
        i["agents"] = sorted(x for x in i["agents"] if x)
        i["last_seen"] = i["last_seen"].isoformat() if i["last_seen"] else None
    for a in agents.values():
        a["remote_ips"] = len(a["remote_ips"])
        a["last_seen"] = a["last_seen"].isoformat() if a["last_seen"] else None
    for p in procs.values():
        p["remote_ips"] = sorted(p["remote_ips"])[:10]
        p["ports"] = sorted(p["ports"])[:10]

    from models.response_model import BlockedIps
    country_rows = (await db.execute(select(BlockedIps).where(BlockedIps.source == f"country:{cc}",
                                                              BlockedIps.active.is_(True)))).scalars().all()
    return standard_success_response(data={
        "country": cc, "minutes": minutes, "events_scanned": scanned,
        "bucket_minutes": step // 60, "totals": {**tot, "remote_ips": len(ips)},
        "timeline": [timeline[k] for k in sorted(timeline)],
        "agents": sorted(agents.values(), key=lambda x: -(x["inbound"] + x["outbound"]))[:50],
        "processes": sorted(procs.values(), key=lambda x: -x["count"])[:50],
        "remote_ips": sorted(ips.values(), key=lambda x: -(x["inbound"] + x["outbound"]))[:200],
        "ports": [{"port": p, "proto": pr, "count": n} for (p, pr), n in
                  sorted(ports.items(), key=lambda kv: -kv[1])[:20]],
        "blocked": {"entries": sorted(entries.values(), key=lambda e: -e["ips"]),
                    "blocked_ips": sum(1 for i in ips.values() if i["blocked"]),
                    "country_block": {"active": bool(country_rows), "ips": len(country_rows),
                                      "direction": eb.row_direction(country_rows[0]) if country_rows else None,
                                      "scope_label": eb.scope_label(country_rows[0]) if country_rows else None},
                    "waf_geo_block_sites": await _waf_geo_sites(db, cc)},
    }, message=f"country {cc}")


class CountryBlockIn(BaseModel):
    direction: Optional[str] = Field(None, description="inbound | outbound | both (default both)")
    scope: Optional[str] = Field(None, description="all | groups | agents | none (default all)")
    scope_groups: Optional[list[str]] = None
    scope_agents: Optional[list[str]] = None
    minutes: int = Field(60, ge=1, le=24 * 60, description="window whose observed IPs are blocked")
    waf_geo_block: bool = Field(False, description="also geo-block the country on every protected WAF site")
    reason: Optional[str] = None


def _can_act(user: dict):
    if user.get("role") not in ("super_admin", "admin", "analyst"):
        raise HTTPException(403, "only an admin or analyst can block a country")


@xdr_router.post("/country/{cc}/block")
async def country_block(cc: str, req: CountryBlockIn, request: Request,
                        db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Blocks a country where that is enforceable: every public IP of that country XDR saw in the last
    `minutes` goes on the blocklist with the chosen `direction` and `scope` (source `country:<CC>`), so the
    endpoint agents drop it, and with `waf_geo_block` the country is also added to every protected site's
    geo-block list (inbound web traffic only). Endpoints cannot block a whole country's address space, so the
    answer says how many IPs were blocked; addresses already on the blocklist keep their own direction and scope
    (`already_blocked`). 400 for an unknown code or when no new IP of that country was seen."""
    _can_act(user)
    cc = _norm_cc(cc)
    if cc == "??":
        raise HTTPException(400, "unlocated addresses cannot be blocked as a country")
    from waf_engine import containment
    from utils.audit import audit
    try:
        direction = eb.norm_direction(req.direction)
        scope = eb.norm_scope(req.scope, req.scope_groups, req.scope_agents)
    except ValueError as e:
        raise HTTPException(400, str(e))
    picked, _ = await _country_rows(db, cc, req.minutes)
    seen_ips = sorted({ip for _, ip, _, _ in picked if is_public(ip)})
    # addresses already on the blocklist keep their own direction/scope (an admin chose them)
    already_m = eb.Matcher(await eb.active_rows(db))
    already = [ip for ip in seen_ips if already_m.match(ip) is not None]
    ips = [ip for ip in seen_ips if ip not in set(already)][:2000]
    if not ips and not req.waf_geo_block and already:
        raise HTTPException(400, f"every {cc} address seen in the last {req.minutes} min is already blocked")
    if not ips and not req.waf_geo_block:
        raise HTTPException(400, f"no connection to or from {cc} in the last {req.minutes} min — nothing to block on the endpoints")
    who = user.get("email") or user.get("sub") or "console"
    scopes, sites = [], []
    for ip in ips:
        r = await containment.block_ip(db, ip, who, req.reason or f"Country {cc} blocked from XDR",
                                       source=f"country:{cc}", deny_on_sites=False, direction=direction,
                                       scope=scope[0], scope_groups=scope[1], scope_agents=scope[2])
        scopes += [r["prev_scope"], r["scope"]]
    if req.waf_geo_block:
        from api.v1.waf_api import _sites_for, _rule_of
        for s in await _sites_for(db, None):
            g = await _rule_of(db, s.id, "geo_block", countries=[])
            cfg = dict(g.config or {}); cs = list(cfg.get("countries", []))
            if cc not in cs:
                cs.append(cc)
            g.config = {**cfg, "countries": cs}; g.enabled = True; g.action = "block"
            sites.append(s.hostname)
    await audit(db, request, action="xdr.country.block", actor=user, target_type="country", target_id=cc,
                detail={"ips": len(ips), "direction": direction, "scope": scope[0], "scope_groups": scope[1],
                        "scope_agents": scope[2], "waf_geo_block": req.waf_geo_block, "sites": sites}, commit=False)
    await db.commit()
    n_agents = await containment.push_scopes(db, scopes)
    parts = [f"{len(ips)} {cc} address(es) blocked ({direction})"]
    if already:
        parts.append(f"{len(already)} already blocked (left as they were)")
    parts.append(f"sent to {n_agents} agent(s)" if n_agents else
                 "perimeter only" if scope[0] == "none" else "no agent in scope")
    if req.waf_geo_block:
        parts.append(f"geo-blocked on {len(sites)} WAF site(s)")
    return standard_success_response(data={"country": cc, "ips": ips, "already_blocked": already,
                                           "direction": direction, "scope": scope[0],
                                           "endpoint_agents": n_agents, "waf_sites": sites},
                                     message=" · ".join(parts))


@xdr_router.post("/country/{cc}/unblock")
async def country_unblock(cc: str, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token)):
    """Undoes a country block: releases every blocklist entry created by it (source `country:<CC>`) on the
    endpoints and gateways and removes the country from the WAF sites' geo-block lists; the agents receive
    their new lists. 404 when nothing is blocked for that country."""
    _can_act(user)
    cc = _norm_cc(cc)
    from models.response_model import BlockedIps
    from models.waf_model import WafRules
    from waf_engine import containment
    from utils.audit import audit
    who = user.get("email") or user.get("sub") or "console"
    rows = (await db.execute(select(BlockedIps).where(BlockedIps.source == f"country:{cc}",
                                                      BlockedIps.active.is_(True)))).scalars().all()
    scopes = []
    for r in rows:
        res = await containment.release_ip(db, r.ip, who)
        scopes.append(res["prev_scope"])
    sites = 0
    for g in (await db.execute(select(WafRules).where(WafRules.kind == "geo_block"))).scalars().all():
        cs = list((g.config or {}).get("countries") or [])
        if cc in cs:
            g.config = {**g.config, "countries": [c for c in cs if c != cc]}
            sites += 1
    if not rows and not sites:
        raise HTTPException(404, f"{cc} is not blocked")
    await audit(db, request, action="xdr.country.unblock", actor=user, target_type="country", target_id=cc,
                detail={"ips": len(rows), "sites": sites}, commit=False)
    await db.commit()
    n_agents = await containment.push_scopes(db, scopes)
    return standard_success_response(data={"country": cc, "released": len(rows), "waf_sites": sites,
                                           "endpoint_agents": n_agents},
                                     message=f"{cc}: {len(rows)} address(es) released"
                                             + (f", geo-block removed from {sites} site(s)" if sites else "")
                                             + (f" — rules removed on {n_agents} agent(s)" if n_agents else ""))


# ═══════════════════════════════════════════════════════════════════════════
# Process drill-down (v8.8): IP → agent → process, with Block software
# ═══════════════════════════════════════════════════════════════════════════
@xdr_router.get("/process")
async def process_drilldown(agent_name: str = Query(..., max_length=255), process_name: str = Query(..., max_length=255),
                            process_executable: Optional[str] = Query(None, max_length=1024),
                            hours: int = Query(24, ge=1, le=24 * 30),
                            db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                            p: Principal = Depends(require("xdr-map"))):
    """One program on one agent over the last `hours`: identity from process telemetry (paths, sha256, command
    lines, users, run count), every remote address it talked to (direction, connections, bytes, ports, country,
    blocklist state), the software blocks that match it with this agent's enforcement, the enforcement events
    (killed, blocked start, blocked connection) and the IP-block attempts the firewall dropped for it, and how many
    other agents ran the same sha256. v9.3: 403 for an agent outside the caller's organization / scope (the guard
    checks agent_name); the other-agents count only counts agents the caller can see."""
    rbac.ensure_agent(p, agent_name)
    from models.event_model import ProcessEvents, NetworkEvents
    from models.response_model import IpBlockEvents
    from response import software_block as sb
    since = _since(hours * 60)
    pcond = [ProcessEvents.agent_name == agent_name, ProcessEvents.process_name == process_name,
             ProcessEvents.timestamp >= since]
    if process_executable:
        pcond.append(ProcessEvents.process_executable == process_executable)
    ident = (await db.execute(
        select(ProcessEvents.process_executable, ProcessEvents.process_sha256, ProcessEvents.process_command_line,
               ProcessEvents.process_user, func.count(), func.max(ProcessEvents.timestamp))
        .where(*pcond)
        .group_by(ProcessEvents.process_executable, ProcessEvents.process_sha256,
                  ProcessEvents.process_command_line, ProcessEvents.process_user)
        .order_by(func.max(ProcessEvents.timestamp).desc()).limit(20))).all()
    paths = sorted({r[0] for r in ident if r[0]})
    shas = sorted({r[1].lower() for r in ident if r[1]})
    ncond = [NetworkEvents.agent_name == agent_name, NetworkEvents.process_name == process_name,
             NetworkEvents.timestamp >= since]
    if process_executable:
        ncond.append(NetworkEvents.process_executable == process_executable)
    net = (await db.execute(
        select(NetworkEvents.network_dst_ip, NetworkEvents.network_direction, func.count(),
               func.coalesce(func.sum(NetworkEvents.network_bytes_sent), 0),
               func.coalesce(func.sum(NetworkEvents.network_bytes_recv), 0),
               func.max(NetworkEvents.timestamp), func.array_agg(func.distinct(NetworkEvents.network_dst_port)))
        .where(*ncond).group_by(NetworkEvents.network_dst_ip, NetworkEvents.network_direction)
        .order_by(func.count().desc()).limit(200))).all()
    if not paths:
        paths = sorted({p for (p,) in (await db.execute(select(func.distinct(NetworkEvents.process_executable))
                                                         .where(*ncond))).all() if p})
    geo = await locate_many([r[0] for r in net if r[0]])
    marks = await _BlockMarks.load(db)
    remotes = []
    for ip, d, n, bo, bi, last, ports in net:
        g = geo.get(ip) or {}
        cov = marks.match(ip)
        remotes.append({"ip": ip, "direction": d or "outbound", "connections": int(n), "bytes_out": int(bo),
                        "bytes_in": int(bi), "last_seen": last.isoformat() if last else None,
                        "ports": sorted(p for p in (ports or []) if p)[:8], "country": g.get("country"),
                        "city": g.get("city"),
                        "blocked": marks.mark(cov, d or "outbound") if cov is not None else None})
    rules = [r for r in await sb.live_rules(db)
             if any(sb.rule_matches(r, process_name, p, s) for p in (paths or [None]) for s in (shas or [None]))]
    agent = next((a for a in marks.agents if a["agent_name"] == agent_name), None)
    rule_out = []
    for r in rules:
        st = None
        if agent and eb.row_applies(r, agent_name, agent["group"]):
            eff = await eb.effective_list(db, agent_name, rows=marks.rows, agents=marks.agents)
            st = sb.agent_rule_status(agent, marks.st_map.get(agent_name), r, eff["hash"])
        rule_out.append({**sb.row_json(r), "enforcement": st})
    sw_events = [e for e in await sb.events(db, since=since, agent=agent_name, limit=500)
                 if e["process_name"] == process_name or (e["process_executable"] and e["process_executable"] in paths)][:50]
    ipb = (await db.execute(select(IpBlockEvents).where(IpBlockEvents.agent_name == agent_name,
                                                        IpBlockEvents.process_name == process_name,
                                                        IpBlockEvents.timestamp >= since)
                            .order_by(IpBlockEvents.timestamp.desc()).limit(50))).scalars().all()
    other = 0
    if shas:
        other = (await db.execute(select(func.count(func.distinct(ProcessEvents.agent_name)))
                                  .where(func.lower(ProcessEvents.process_sha256).in_(shas),
                                         *[c for c in [rbac.agent_clause(p, ProcessEvents.agent_name)] if c is not None],
                                         ProcessEvents.timestamp >= since,
                                         ProcessEvents.agent_name != agent_name))).scalar() or 0
    return standard_success_response(data={
        "agent_name": agent_name, "process_name": process_name, "hours": hours,
        "agent": agent, "paths": paths, "sha256": shas,
        "instances": [{"path": r[0], "sha256": r[1], "command_line": r[2], "user": r[3], "events": int(r[4]),
                       "last_seen": r[5].isoformat() if r[5] else None} for r in ident],
        "remotes": remotes, "totals": {"remote_ips": len(remotes), "connections": sum(x["connections"] for x in remotes)},
        "software_blocks": rule_out, "software_events": sw_events,
        "ip_block_events": [{"timestamp": e.timestamp.isoformat() if e.timestamp else None, "block_ip": e.block_ip,
                             "remote_ip": e.remote_ip, "direction": e.direction, "attempts": e.attempts,
                             "remote_port": e.remote_port, "local_port": e.local_port} for e in ipb],
        "other_agents_same_sha256": int(other),
        "safety": sb.safety(process_name, paths[0] if paths else None),
    }, message="process drill-down")


# ═══════════════════════════════════════════════════════════════════════════
# File drill-down (v9.1): SIEM rows → one file across the fleet
# ═══════════════════════════════════════════════════════════════════════════
@xdr_router.get("/file")
async def file_drilldown(path: Optional[str] = Query(None, max_length=1024), sha256: Optional[str] = Query(None, max_length=64),
                         agent: Optional[str] = Query(None, max_length=255), hours: int = Query(24 * 7, ge=1, le=24 * 30),
                         db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                         p: Principal = Depends(require("xdr-map"))):
    """One file, by `path` and/or `sha256` (optionally on one `agent`), over the last `hours`: which
    agents have it (file events, runs as a process, who wrote it, who ran it, the paths and hashes seen
    there, last seen), the ordered timeline of file events (created / modified / renamed / deleted,
    with old path and hash) and process starts of that executable, the software blocks that match it,
    the safety check (RADIS-Agent / system-critical) and — when the threat area has a verdict for
    the hash — `threat_verdict`. 400 when neither path nor sha256 is given. v9.3: agents and timeline events of the
    caller's organization / scope only."""
    from response import actions as ra
    if not (path or sha256):
        raise HTTPException(400, "give path and/or sha256")
    data = await ra.file_drilldown(db, path, sha256, agent, hours)
    if p.agent_mode != "all":   # v9.3: only the caller's agents
        data["agents"] = [a for a in data.get("agents", []) if rbac.can_see_agent(p, a.get("agent_name"))]
        data["timeline"] = [e for e in data.get("timeline", []) if rbac.can_see_agent(p, e.get("agent_name"))]
        data["counts"] = ra._counts(data["timeline"])
        data["first_seen"] = min((e["ts"] for e in data["timeline"] if e.get("ts")), default=None)
        data["last_seen"] = max((e["ts"] for e in data["timeline"] if e.get("ts")), default=None)
    return standard_success_response(data=data, message="file drill-down")
