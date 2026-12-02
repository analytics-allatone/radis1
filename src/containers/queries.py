"""Read side of the Containers page (v9.4): list, hosts, drill-down, network peers, flow map.

Everything is built from what agents reported (containers, container_stats, container_events,
process_events / network_events carrying container_id); nothing is invented. A host whose last
inventory is older than STALE_MINUTES is marked `stale` (the agent is offline or stopped reporting) -
its containers keep the state they had then.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import and_, func, or_, select, text

from models.agent_model import Agents
from models.container_model import ContainerEvents, ContainerHosts, Containers
from models.event_model import NetworkEvents, ProcessEvents
from models.security_alert_model import SecurityAlerts

STALE_MINUTES = 20
MAX_ROWS = 5000


def _iso(v) -> Optional[str]:
    if v is None:
        return None
    if isinstance(v, datetime):
        return (v if v.tzinfo else v.replace(tzinfo=timezone.utc)).isoformat()
    return str(v)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stale(inv_at) -> bool:
    if inv_at is None:
        return True
    if inv_at.tzinfo is None:
        inv_at = inv_at.replace(tzinfo=timezone.utc)
    return _now() - inv_at > timedelta(minutes=STALE_MINUTES)


def row_json(c: Containers, host: Optional[dict] = None) -> dict:
    k = c.k8s or {}
    return {
        "agent_name": c.agent_name, "host_name": (host or {}).get("host_name"), "container_id": c.container_id,
        "short_id": c.container_id[:12], "runtime": c.runtime, "name": c.name, "image": c.image, "image_id": c.image_id,
        "image_digest": c.image_digest, "state": c.state, "status_text": c.status_text, "created": _iso(c.created),
        "started_at": _iso(c.started_at), "finished_at": _iso(c.finished_at), "exit_code": c.exit_code,
        "oom_killed": c.oom_killed, "reason": c.reason, "restart_count": c.restart_count, "privileged": c.privileged,
        "labels": c.labels or {}, "ports": c.ports or [], "mounts": c.mounts or [], "networks": c.networks or [],
        "ips": c.ips or [], "network_mode": c.network_mode, "command": c.command, "actions": c.actions or [],
        "pid": c.pid, "k8s": ({"cluster": c.k8s_cluster, "namespace": c.k8s_namespace, "pod": c.k8s_pod,
                               "container": c.k8s_container, "pod_uid": c.k8s_pod_uid, "owner_kind": k.get("owner_kind"),
                               "owner_name": k.get("owner_name"), "phase": k.get("phase"), "pod_ip": k.get("pod_ip"),
                               "service_account": k.get("service_account"), "host_network": k.get("host_network")}
                              if (c.k8s_pod or c.k8s_namespace) else None),
        "cpu_percent": c.cpu_percent, "mem_bytes": c.mem_bytes, "mem_limit": c.mem_limit, "rx_rate": c.rx_rate,
        "tx_rate": c.tx_rate, "stats_at": _iso(c.stats_at), "first_seen": _iso(c.first_seen), "last_seen": _iso(c.last_seen),
        "gone_at": _iso(c.gone_at), "stale": bool((host or {}).get("stale")),
        "online": (host or {}).get("online"),
    }


async def hosts_index(db) -> dict[str, dict]:
    """agent_name -> {host_name, os, online, stale, inventory_at, k8s_cluster, k8s_node} for agents that report containers."""
    from xdr.drill import agent_table
    agents = {a["agent_name"]: a for a in await agent_table(db)}
    out = {}
    for h in (await db.execute(select(ContainerHosts))).scalars().all():
        a = agents.get(h.agent_name) or {}
        out[h.agent_name] = {"agent_name": h.agent_name, "host_name": a.get("host_name"), "os": a.get("os"), "release": a.get("release"),
                             "online": a.get("online"), "agent_version": a.get("agent_version"), "main_ip": a.get("main_ip"),
                             "ips": a.get("ips") or [], "group": a.get("group"), "last_seen": a.get("last_seen"),
                             "runtimes": h.runtimes or [], "absent": h.absent or {}, "k8s_cluster": h.k8s_cluster,
                             "k8s_node": h.k8s_node, "k8s": h.k8s, "agent_container": h.agent_container,
                             "containers_total": h.containers_total, "containers_running": h.containers_running,
                             "inventory_at": _iso(h.inventory_at), "stats_at": _iso(h.stats_at), "stale": _stale(h.inventory_at),
                             "known_agent": h.agent_name in agents}
    return out


def _like(v: str) -> str:
    return "%" + v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


async def list_containers(db, *, p=None, agent: Optional[str] = None, runtime: Optional[str] = None,
                          state: Optional[str] = None, image: Optional[str] = None, namespace: Optional[str] = None,
                          pod: Optional[str] = None, k8s_cluster: Optional[str] = None, q: Optional[str] = None,
                          include_gone: bool = False, limit: int = 2000) -> dict:
    hosts = await hosts_index(db)
    cond = []
    clause = _clause(p, Containers.agent_name)
    if clause is not None:
        cond.append(clause)
    if agent:
        cond.append(Containers.agent_name == agent)
    if runtime:
        cond.append(Containers.runtime == runtime)
    if state == "gone":
        cond.append(Containers.gone_at.isnot(None))
    else:
        if state:
            cond.append(Containers.state == state)
        if not include_gone:
            cond.append(Containers.gone_at.is_(None))
    if image:
        cond.append(Containers.image.ilike(_like(image)))
    if namespace:
        cond.append(Containers.k8s_namespace == namespace)
    if pod:
        cond.append(Containers.k8s_pod == pod)
    if k8s_cluster:
        cond.append(Containers.k8s_cluster == k8s_cluster)
    if q:
        like = _like(q)
        cond.append(or_(Containers.name.ilike(like), Containers.image.ilike(like), Containers.container_id.ilike(q.lower() + "%"),
                        Containers.agent_name.ilike(like), Containers.k8s_pod.ilike(like), Containers.k8s_namespace.ilike(like)))
    rows = (await db.execute(select(Containers).where(*cond).order_by(Containers.agent_name, Containers.k8s_namespace.nullsfirst(),
                                                                      Containers.name).limit(min(limit, MAX_ROWS) + 1))).scalars().all()
    truncated = len(rows) > min(limit, MAX_ROWS)
    rows = rows[:min(limit, MAX_ROWS)]
    items = [row_json(c, hosts.get(c.agent_name)) for c in rows]
    by_state: dict[str, int] = {}
    by_runtime: dict[str, int] = {}
    for it in items:
        by_state[it["state"] or "unknown"] = by_state.get(it["state"] or "unknown", 0) + 1
        by_runtime[it["runtime"]] = by_runtime.get(it["runtime"], 0) + 1
    # filter choices (from every live container the caller may see, not only the filtered ones)
    base = [clause] if clause is not None else []
    opts_rows = (await db.execute(select(Containers.agent_name, Containers.runtime, Containers.k8s_cluster, Containers.k8s_namespace,
                                         Containers.state).where(Containers.gone_at.is_(None), *base))).all()
    return {"containers": items, "total": len(items), "truncated": truncated,
            "summary": {"by_state": by_state, "by_runtime": by_runtime,
                        "privileged": sum(1 for i in items if i["privileged"]),
                        "restarting": sum(1 for i in items if (i["restart_count"] or 0) > 0),
                        "stale_hosts": sorted({i["agent_name"] for i in items if i["stale"]})},
            "options": {"agents": sorted({r[0] for r in opts_rows}), "runtimes": sorted({r[1] for r in opts_rows if r[1]}),
                        "clusters": sorted({r[2] for r in opts_rows if r[2]}), "namespaces": sorted({r[3] for r in opts_rows if r[3]}),
                        "states": sorted({r[4] for r in opts_rows if r[4]})}}


async def get_container(db, agent: str, cid: str) -> Optional[Containers]:
    cid = (cid or "").lower()
    if len(cid) == 64:
        return (await db.execute(select(Containers).where(Containers.agent_name == agent, Containers.container_id == cid))).scalars().first()
    rows = (await db.execute(select(Containers).where(Containers.agent_name == agent, Containers.container_id.like(cid + "%"))
                             .order_by(Containers.gone_at.nullsfirst(), Containers.last_seen.desc()).limit(2))).scalars().all()
    return rows[0] if rows else None


def _step(hours: int) -> int:
    return 60 if hours <= 6 else 300 if hours <= 48 else 1800


async def stats_series(db, agent: str, cid: str, hours: int) -> list[dict]:
    step = _step(hours)
    rows = (await db.execute(text(
        "SELECT to_timestamp(floor(extract(epoch from ts) / :step) * :step) AS b, avg(cpu_percent), max(mem_bytes), max(mem_limit), "
        "avg(rx_rate), avg(tx_rate), max(pids) FROM container_stats WHERE agent_name = :a AND container_id = :c AND ts >= :since "
        "GROUP BY b ORDER BY b"), {"step": step, "a": agent, "c": cid, "since": _now() - timedelta(hours=hours)})).all()
    return [{"ts": _iso(r[0]), "cpu": round(float(r[1]), 2) if r[1] is not None else None, "mem": int(r[2]) if r[2] is not None else None,
             "lim": int(r[3]) if r[3] is not None else None, "rx": round(float(r[4]), 1) if r[4] is not None else None,
             "tx": round(float(r[5]), 1) if r[5] is not None else None, "pids": r[6]} for r in rows]


async def container_detail(db, c: Containers, hours: int) -> dict:
    hosts = await hosts_index(db)
    host = hosts.get(c.agent_name)
    since = _now() - timedelta(hours=hours)
    events = (await db.execute(select(ContainerEvents).where(ContainerEvents.agent_name == c.agent_name,
                                                             ContainerEvents.container_id == c.container_id)
                               .order_by(ContainerEvents.ts.desc()).limit(300))).scalars().all()
    from containers.rules import entity_of
    ent = entity_of(c.name, c.container_id, {"namespace": c.k8s_namespace, "pod": c.k8s_pod, "container": c.k8s_container})
    alerts = (await db.execute(select(SecurityAlerts).where(
        SecurityAlerts.agent_name == c.agent_name,
        or_(SecurityAlerts.entity == ent, and_(SecurityAlerts.category == "container", SecurityAlerts.entity.like(f"%{c.name or c.container_id[:12]}%"))))
        .order_by(SecurityAlerts.last_seen.desc()).limit(100))).scalars().all()
    procs = (await db.execute(select(ProcessEvents.process_name, ProcessEvents.process_executable, ProcessEvents.process_pid,
                                     ProcessEvents.process_user, ProcessEvents.process_command_line, ProcessEvents.action,
                                     ProcessEvents.timestamp, ProcessEvents.process_sha256)
                              .where(ProcessEvents.container_id == c.container_id, ProcessEvents.agent_name == c.agent_name,
                                     ProcessEvents.timestamp >= since)
                              .order_by(ProcessEvents.timestamp.desc()).limit(500))).all()
    return {
        "container": row_json(c, host), "host": host,
        "events": [{"ts": _iso(e.ts), "kind": e.kind, "detail": e.detail or {}, "actor": e.actor, "name": e.name} for e in events],
        "alerts": [{"id": a.id, "rule_id": a.rule_id, "severity": a.severity, "entity": a.entity, "detail": a.detail, "status": a.status,
                    "first_seen": _iso(a.first_seen), "last_seen": _iso(a.last_seen), "event_count": a.event_count,
                    "category": a.category, "muted": bool(a.muted)} for a in alerts],
        "process_history": [{"process_name": p[0], "process_executable": p[1], "pid": p[2], "user": p[3], "cmdline": p[4],
                             "action": p[5], "ts": _iso(p[6]), "sha256": p[7]} for p in procs],
        "stats": await stats_series(db, c.agent_name, c.container_id, min(hours, 48)),
        "hours": hours,
    }


# ── who is at an address ────────────────────────────────────────────────────
def _valid_ip(v) -> bool:
    try:
        ipaddress.ip_address(str(v))
        return True
    except ValueError:
        return False


def _clause(p, column):
    if p is None:
        return None
    from auth import rbac
    return rbac.agent_clause(p, column)


async def address_book(db, p=None) -> dict[str, dict]:
    """ip -> {kind: container|host, ...}: container addresses (reported networks / pod IP) and agent addresses,
    limited to the agents the principal `p` may see."""
    book: dict[str, dict] = {}
    cond = []
    cl = _clause(p, Containers.agent_name)
    if cl is not None:
        cond.append(cl)
    # live containers first; a container that is gone still names its old address (the connections shown go back
    # `hours`), unless a live container has the address now. Gone ones newest first, at most the last 7 days.
    gone_since = _now() - timedelta(days=7)
    rows = (await db.execute(select(Containers).where(*cond, or_(Containers.gone_at.is_(None), Containers.gone_at >= gone_since))
                             .order_by(Containers.gone_at.is_not(None), Containers.gone_at.desc()))).scalars().all()
    for c in rows:
        for ip in c.ips or []:
            if _valid_ip(ip) and not ipaddress.ip_address(ip).is_loopback:
                book.setdefault(ip, {"kind": "container", "agent_name": c.agent_name, "container_id": c.container_id,
                                     "name": c.name, "namespace": c.k8s_namespace, "pod": c.k8s_pod, "gone": c.gone_at is not None,
                                     "workload": (c.k8s or {}).get("owner_name"), "workload_kind": (c.k8s or {}).get("owner_kind")})
    from xdr.drill import agent_table
    from auth import rbac
    for a in await agent_table(db):
        if p is not None and not rbac.can_see_agent(p, a["agent_name"]):
            continue
        for ip in a["ips"]:
            book.setdefault(ip, {"kind": "host", "agent_name": a["agent_name"], "host_name": a["host_name"]})
    return book


def _orient(r) -> tuple:
    """(peer ip, peer port, local ip, local port, inbound) of a network event seen inside a container."""
    inbound = (r.network_direction or "") == "inbound"
    return r.network_dst_ip, r.network_dst_port, r.network_src_ip, r.network_src_port, inbound


async def container_network(db, c: Containers, hours: int, p=None) -> dict:
    since = _now() - timedelta(hours=hours)
    rows = (await db.execute(select(NetworkEvents).where(NetworkEvents.agent_name == c.agent_name,
                                                         NetworkEvents.container_id == c.container_id,
                                                         NetworkEvents.timestamp >= since)
                             .order_by(NetworkEvents.timestamp.desc()).limit(5000))).scalars().all()
    book = await address_book(db, p)
    own_ips = set(c.ips or [])
    listening, groups = {}, {}
    for r in rows:
        if (r.network_connection_status or "") == "LISTEN" or r.action == "listen":
            key = (r.network_transport, r.network_src_port)
            listening.setdefault(key, {"transport": r.network_transport, "ip": r.network_src_ip, "port": r.network_src_port,
                                       "process_name": r.process_name, "pid": r.process_pid, "last_seen": _iso(r.timestamp)})
            continue
        peer_ip, peer_port, lip, lport, inbound = _orient(r)
        if not peer_ip:
            continue
        if lip and _valid_ip(lip) and not ipaddress.ip_address(lip).is_loopback and lip not in ("0.0.0.0", "::"):
            own_ips.add(lip)
        port = lport if inbound else peer_port
        key = ("in" if inbound else "out", peer_ip, port, r.network_transport, r.process_name)
        g = groups.get(key)
        if g is None:
            peer = book.get(peer_ip)
            if peer and peer.get("kind") == "container" and peer.get("container_id") == c.container_id:
                peer = {"kind": "self"}
            g = groups[key] = {"direction": "inbound" if inbound else "outbound", "peer_ip": peer_ip, "peer_port": None if inbound else peer_port,
                               "local_ip": lip, "local_port": lport if inbound else None, "port": port, "transport": r.network_transport,
                               "process_name": r.process_name, "pid": r.process_pid, "connections": 0, "first_seen": _iso(r.timestamp),
                               "last_seen": _iso(r.timestamp), "peer": peer, "external": bool(_valid_ip(peer_ip) and ipaddress.ip_address(peer_ip).is_global)}
        g["connections"] += 1
        g["first_seen"] = _iso(r.timestamp)
    return {"listening": sorted(listening.values(), key=lambda x: (x["port"] or 0)), "connections": sorted(groups.values(), key=lambda g: -g["connections"]),
            "own_ips": sorted(own_ips), "hours": hours, "events": len(rows), "truncated": len(rows) >= 5000}


# ── flow map ────────────────────────────────────────────────────────────────
async def flow_map(db, *, p=None, agent: Optional[str] = None, k8s_cluster: Optional[str] = None,
                   namespace: Optional[str] = None, at: Optional[datetime] = None, window: int = 15,
                   group_by: str = "container") -> dict:
    """Nodes (containers / pods / workloads, hosts, external addresses) and edges (who connected to whom) from the
    attributed network events in [at - window, at]. A connection seen from both ends (A's outbound and B's
    inbound) counts once (same 4-tuple)."""
    end = at or _now()
    start = end - timedelta(minutes=window)
    cond = [NetworkEvents.container_id.isnot(None), NetworkEvents.timestamp >= start, NetworkEvents.timestamp <= end]
    cl = _clause(p, NetworkEvents.agent_name)
    if cl is not None:
        cond.append(cl)
    if agent:
        cond.append(NetworkEvents.agent_name == agent)
    if namespace:
        cond.append(NetworkEvents.k8s_namespace == namespace)
    rows = (await db.execute(select(NetworkEvents.agent_name, NetworkEvents.container_id, NetworkEvents.container_name,
                                    NetworkEvents.k8s_namespace, NetworkEvents.k8s_pod, NetworkEvents.network_direction,
                                    NetworkEvents.network_src_ip, NetworkEvents.network_src_port, NetworkEvents.network_dst_ip,
                                    NetworkEvents.network_dst_port, NetworkEvents.network_transport, NetworkEvents.network_connection_status,
                                    NetworkEvents.action, NetworkEvents.timestamp)
                             .where(*cond).order_by(NetworkEvents.timestamp.desc()).limit(20000))).all()
    ccond = [Containers.agent_name == agent] if agent else []
    ccl = _clause(p, Containers.agent_name)
    if ccl is not None:
        ccond.append(ccl)
    crow = {(c.agent_name, c.container_id): c for c in (await db.execute(select(Containers).where(*ccond))).scalars().all()}
    if k8s_cluster:
        rows = [r for r in rows if (crow.get((r[0], r[1])) and crow[(r[0], r[1])].k8s_cluster == k8s_cluster)]
    book = await address_book(db, p)

    def node_of_container(agent_name, cid, name, ns, pod) -> dict:
        c = crow.get((agent_name, cid))
        wl = (c.k8s or {}).get("owner_name") if c else None
        wk = (c.k8s or {}).get("owner_kind") if c else None
        if group_by == "workload" and ns and (wl or pod):
            return {"id": f"wl:{ns}/{wk or 'Pod'}/{wl or pod}", "type": "workload", "label": wl or pod, "namespace": ns, "kind": wk or "Pod"}
        if group_by in ("pod", "workload") and ns and pod:
            return {"id": f"pod:{ns}/{pod}", "type": "pod", "label": pod, "namespace": ns, "workload": wl}
        return {"id": f"ctr:{agent_name}/{cid}", "type": "container", "label": name or (c.name if c else None) or cid[:12], "agent_name": agent_name,
                "container_id": cid, "namespace": ns, "pod": pod, "image": c.image if c else None, "state": c.state if c else None}

    def node_of_ip(ip) -> dict:
        b = book.get(ip)
        if b and b["kind"] == "container":
            return node_of_container(b["agent_name"], b["container_id"], b["name"], b["namespace"], b["pod"])
        if b and b["kind"] == "host":
            return {"id": f"host:{b['agent_name']}", "type": "host", "label": b.get("host_name") or b["agent_name"], "agent_name": b["agent_name"], "ip": ip}
        ext = _valid_ip(ip) and ipaddress.ip_address(ip).is_global
        return {"id": f"ip:{ip}", "type": "external" if ext else "address", "label": ip, "ip": ip}

    nodes: dict[str, dict] = {}
    edges: dict[tuple, dict] = {}
    seen_tuples: set = set()
    for r in rows:
        (agent_name, cid, cname, ns, pod, direction, sip, sport, dip, dport, transport, status, action, ts) = r
        if status == "LISTEN" or action == "listen" or not dip:
            continue
        if _valid_ip(dip) and ipaddress.ip_address(dip).is_loopback:
            continue                       # never leaves the container's network namespace (e.g. Docker's DNS at 127.0.0.11)
        me = node_of_container(agent_name, cid, cname, ns, pod)
        peer = node_of_ip(dip)
        inbound = direction == "inbound"
        src, dst = (peer, me) if inbound else (me, peer)
        tup = (dip, dport, sip, sport, transport) if inbound else (sip, sport, dip, dport, transport)
        svc_port = sport if inbound else dport
        nodes.setdefault(src["id"], {**src, "connections": 0})
        nodes.setdefault(dst["id"], {**dst, "connections": 0})
        if tup in seen_tuples:
            continue
        seen_tuples.add(tup)
        if src["id"] == dst["id"]:
            continue
        e = edges.get((src["id"], dst["id"]))
        if e is None:
            e = edges[(src["id"], dst["id"])] = {"source": src["id"], "target": dst["id"], "connections": 0, "ports": set(),
                                                 "transport": set(), "last_seen": _iso(ts), "external": dst["type"] == "external" or src["type"] == "external"}
        e["connections"] += 1
        if svc_port:
            e["ports"].add(int(svc_port))
        if transport:
            e["transport"].add(transport)
        nodes[src["id"]]["connections"] += 1
        nodes[dst["id"]]["connections"] += 1
    out_edges = [{**e, "ports": sorted(e["ports"])[:20], "transport": sorted(e["transport"])} for e in edges.values()]
    out_edges.sort(key=lambda e: -e["connections"])
    return {"at": _iso(end), "window": window, "group_by": group_by, "nodes": list(nodes.values()), "edges": out_edges[:1000],
            "events": len(rows), "truncated": len(rows) >= 20000}
