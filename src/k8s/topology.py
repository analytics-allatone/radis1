"""Agent-mode data and the service map.

Node agents (built by the containers area, DaemonSet) name themselves `<cluster>-<nodeName>` and report
`cluster` / `node`; their containers land in the `containers` table (k8s_cluster, k8s_namespace, k8s_pod,
k8s_container …) and their connections in `network_events`. This module reads both defensively — the tables /
columns may not exist in a build without the containers area, which is then said plainly instead of failing.

Service map (`service_map`): nodes are workloads (Deployment / StatefulSet / DaemonSet / Job / CronJob, or a bare
pod), Services, Ingresses, cluster nodes and external addresses; edges come from
  * the API inventory (static): Ingress → Service (rules' backends), Service → workload (EndpointSlice targetRefs);
  * flows (dynamic, at the clock value ?at= with a window): network_events of the cluster's node agents, both ends
    mapped through pod IPs → workload, Service cluster IPs → Service, node IPs → node; anything else is external.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select, text, or_, and_

from k8s import normalize as N

PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10")]


def _private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in PRIVATE if a.version == n.version)


async def _table_columns(db, table: str) -> set[str]:
    try:
        rows = (await db.execute(text("SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = :t"),
                                 {"t": table})).all()
    except Exception:  # noqa: BLE001
        await db.rollback()
        return set()
    return {r[0] for r in rows}


def _like_prefix(prefix: str) -> str:
    return prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


async def node_agents(db, cluster_name: str) -> list[dict]:
    """Agents named `<cluster>-<node>` (the DaemonSet's naming contract), with status and last contact. An agent whose
    name also starts with a longer cluster name ("prod-eu-node1" when clusters "prod" and "prod-eu" exist) belongs to
    that cluster; when the agents table carries the reported cluster (a `k8s_cluster` / `cluster` column), it decides."""
    from models.agent_model import Agents
    from models.k8s_model import K8sClusters
    prefix = f"{cluster_name}-"
    rows = (await db.execute(select(Agents).where(Agents.agent_name.like(_like_prefix(prefix), escape="\\")).order_by(Agents.agent_name))).scalars().all()
    longer = [f"{n}-" for (n,) in (await db.execute(select(K8sClusters.name).where(K8sClusters.name.like(_like_prefix(prefix), escape="\\")))).all()]
    cols = await _table_columns(db, "agents")
    ccol = next((c for c in ("k8s_cluster", "cluster") if c in cols), None)
    reported: dict = {}
    if ccol and rows:
        try:
            reported = {n: v for n, v in (await db.execute(text(f"SELECT agent_name, {ccol} FROM agents WHERE agent_name = ANY(:n)"),
                                                           {"n": [a.agent_name for a in rows]})).all()}
        except Exception:  # noqa: BLE001
            await db.rollback()
            reported = {}
    out = []
    for a in rows:
        rc = reported.get(a.agent_name)
        if rc and rc != cluster_name:
            continue
        if not rc and any(a.agent_name.startswith(lp) for lp in longer):
            continue
        out.append({"agent_name": a.agent_name, "node": a.agent_name[len(prefix):], "status": a.status, "is_active": bool(a.is_active),
                    "last_seen": a.last_seen_at.isoformat() if a.last_seen_at else None, "ip": a.main_ip, "agent_version": a.agent_version, "os": a.os})
    return out


async def agent_containers(db, cluster_name: str, namespace: Optional[str] = None, pod: Optional[str] = None) -> dict:
    """{available, note, containers: [...]} from the containers table of the node-agent area, if present."""
    cols = await _table_columns(db, "containers")
    need = {"k8s_cluster", "k8s_namespace", "k8s_pod"}
    if not need <= cols:
        return {"available": False, "containers": [],
                "note": "The node-agent container inventory (Containers page) is not part of this build yet — pods are shown from the API only."}
    want = [c for c in ("agent_name", "runtime", "container_id", "name", "image", "state", "k8s_namespace", "k8s_pod", "k8s_container", "pid", "last_seen", "gone_at") if c in cols]
    where = ["k8s_cluster = :c"]
    params: dict = {"c": cluster_name}
    if "gone_at" in cols:
        where.append("gone_at IS NULL")
    if namespace:
        where.append("k8s_namespace = :ns")
        params["ns"] = namespace
    if pod:
        where.append("k8s_pod = :pod")
        params["pod"] = pod
    sql = f"SELECT {', '.join(want)} FROM containers WHERE {' AND '.join(where)} ORDER BY k8s_namespace, k8s_pod LIMIT 5000"
    try:
        rows = (await db.execute(text(sql), params)).mappings().all()
    except Exception as e:  # noqa: BLE001
        await db.rollback()
        return {"available": False, "containers": [], "note": f"container inventory unreadable: {str(e).splitlines()[0][:160]}"}
    out = []
    for r in rows:
        d = {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in dict(r).items()}
        out.append(d)
    return {"available": True, "containers": out, "note": None}


def agent_pods(containers: list[dict]) -> list[dict]:
    """Pods as the node agents see them (agent mode without API access): grouped containers."""
    pods: dict[tuple, dict] = {}
    for c in containers:
        k = (c.get("k8s_namespace"), c.get("k8s_pod"))
        p = pods.setdefault(k, {"namespace": k[0], "name": k[1], "node_agent": c.get("agent_name"), "containers": [], "states": set()})
        p["containers"].append({"name": c.get("k8s_container") or c.get("name"), "image": c.get("image"), "state": c.get("state"), "runtime": c.get("runtime")})
        p["states"].add((c.get("state") or "").lower())
    out = []
    for p in pods.values():
        st = p.pop("states")
        p["status"] = "Running" if st <= {"running"} else ("Exited" if "running" not in st else "Partly running")
        out.append(p)
    return sorted(out, key=lambda x: (x["namespace"] or "", x["name"] or ""))


# ── service map ──────────────────────────────────────────────────────────────
def _wl_id(ns, kind, name) -> str:
    return f"wl:{ns}/{kind}/{name}"


def index_objects(rows: list) -> dict:
    """From k8s_objects rows (kind, namespace, name, summary, owner_kind, owner_name): pod → workload, IP maps."""
    rs_owner: dict[tuple, tuple] = {}
    for r in rows:
        if r.kind in ("ReplicaSet", "Job") and r.owner_kind:
            rs_owner[(r.namespace, r.name)] = (r.owner_kind, r.owner_name)
    pod_wl: dict[tuple, str] = {}
    wl_label: dict[str, dict] = {}
    ip_map: dict[str, str] = {}
    for r in rows:
        s = r.summary or {}
        if r.kind == "Pod":
            ok, on = r.owner_kind, r.owner_name
            if (r.namespace, on) in rs_owner and ok in ("ReplicaSet", "Job"):
                ok, on = rs_owner[(r.namespace, on)]
            wid = _wl_id(r.namespace, ok, on) if ok and on else f"pod:{r.namespace}/{r.name}"
            pod_wl[(r.namespace, r.name)] = wid
            wl_label.setdefault(wid, {"id": wid, "label": on or r.name, "kind": ok or "Pod", "namespace": r.namespace, "type": "workload", "pods": 0})
            wl_label[wid]["pods"] += 1
            if not s.get("host_network"):
                for ip in set([s.get("pod_ip")] + list(s.get("pod_ips") or [])):
                    if ip:
                        ip_map[ip] = wid
        elif r.kind == "Service":
            sid = f"svc:{r.namespace}/{r.name}"
            for ip in set([s.get("cluster_ip")] + list(s.get("cluster_ips") or [])):
                if ip and ip != "None":
                    ip_map[ip] = sid
        elif r.kind == "Node":
            if s.get("internal_ip"):
                ip_map.setdefault(s["internal_ip"], f"node:{r.name}")
    return {"rs_owner": rs_owner, "pod_wl": pod_wl, "wl": wl_label, "ip_map": ip_map}


def static_edges(rows: list, idx: dict, namespace: Optional[str] = None) -> tuple[dict, list]:
    nodes: dict[str, dict] = {}
    edges: dict[tuple, dict] = {}

    def node(i, **kw):
        nodes.setdefault(i, {"id": i, "bytes": 0, "flows": 0, **kw})

    for r in rows:
        if namespace and r.namespace not in (namespace, None):
            continue
        s = r.summary or {}
        if r.kind == "EndpointSlice" and s.get("service"):
            sid = f"svc:{r.namespace}/{s['service']}"
            for e in s.get("endpoints") or []:
                wid = idx["pod_wl"].get((r.namespace, e.get("pod"))) if e.get("pod") else None
                if not wid:
                    continue
                node(sid, label=s["service"], kind="Service", namespace=r.namespace, type="service")
                w = idx["wl"].get(wid) or {"label": wid, "kind": "Pod", "namespace": r.namespace}
                node(wid, label=w["label"], kind=w["kind"], namespace=w["namespace"], type="workload")
                ed = edges.setdefault((sid, wid), {"source": sid, "target": wid, "class": "endpoints", "bytes": 0, "flows": 0, "ports": [], "ready": 0, "endpoints": 0})
                ed["endpoints"] += 1
                ed["ready"] += 1 if e.get("ready") else 0
        elif r.kind == "Ingress":
            iid = f"ing:{r.namespace}/{r.name}"
            for rule in s.get("rules") or []:
                for p in rule.get("paths") or []:
                    if not p.get("service"):
                        continue
                    sid = f"svc:{r.namespace}/{p['service']}"
                    node(iid, label=r.name, kind="Ingress", namespace=r.namespace, type="ingress", hosts=[x.get("host") for x in s.get("rules") or []])
                    node(sid, label=p["service"], kind="Service", namespace=r.namespace, type="service")
                    ed = edges.setdefault((iid, sid), {"source": iid, "target": sid, "class": "ingress", "bytes": 0, "flows": 0, "ports": [], "paths": []})
                    ed["paths"].append(f"{rule.get('host')}{p.get('path')}")
    return nodes, list(edges.values())


async def cluster_flows(db, cluster_name: str, frm: datetime, to: datetime, limit: int = 20000, agents: Optional[list[str]] = None) -> dict:
    """network_events of the cluster's node agents in [frm, to)."""
    from models.event_model import NetworkEvents as E
    if agents is None:
        agents = [a["agent_name"] for a in await node_agents(db, cluster_name)]
    if not agents:
        return {"rows": [], "attributed": {}, "agent_columns": []}
    cols = await _table_columns(db, "network_events")
    extra = [c for c in ("k8s_namespace", "k8s_pod", "container_name") if c in cols]
    sel = [E.timestamp, E.agent_name, E.network_src_ip, E.network_src_port, E.network_dst_ip, E.network_dst_port, E.network_transport,
           E.network_bytes_sent, E.network_bytes_recv, E.process_name]
    q = select(*sel).where(E.agent_name.in_(agents), E.timestamp >= frm, E.timestamp < to, E.network_dst_ip.isnot(None)).order_by(E.timestamp.desc()).limit(limit)
    rows = (await db.execute(q)).all()
    attributed = {}
    if extra:
        sql = (f"SELECT network_src_ip, network_src_port, {', '.join(extra)} FROM network_events WHERE agent_name = ANY(:p) "
               f"AND timestamp >= :f AND timestamp < :t AND {extra[0]} IS NOT NULL LIMIT :l")
        try:
            for r in (await db.execute(text(sql), {"p": agents, "f": frm, "t": to, "l": limit})).mappings().all():
                attributed[(r["network_src_ip"], r["network_src_port"])] = dict(r)
        except Exception:  # noqa: BLE001
            await db.rollback()
    return {"rows": rows, "attributed": attributed, "agent_columns": extra}


def flow_edges(flow_rows, attributed: dict, idx: dict, nodes: dict, static: list, namespace: Optional[str] = None, max_external: int = 15) -> tuple[list, list]:
    """Adds flow edges to `nodes` (in place); returns (edges incl. static, flow table rows)."""
    ip_map = idx["ip_map"]
    edges: dict[tuple, dict] = {(e["source"], e["target"]): e for e in static}
    ext_bytes: dict[str, int] = {}
    table = []

    def resolve(ip, port, side_attr=None):
        if side_attr and side_attr.get("k8s_pod"):
            wid = idx["pod_wl"].get((side_attr.get("k8s_namespace"), side_attr.get("k8s_pod")))
            if wid:
                return wid
        if ip in ip_map:
            return ip_map[ip]
        return f"ext:{ip}" if ip else None

    for r in flow_rows:
        src = resolve(r.network_src_ip, r.network_src_port, attributed.get((r.network_src_ip, r.network_src_port)))
        dst = resolve(r.network_dst_ip, r.network_dst_port)
        if not src or not dst or src == dst:
            continue
        b = int(r.network_bytes_sent or 0) + int(r.network_bytes_recv or 0)
        internal_src, internal_dst = not src.startswith("ext:"), not dst.startswith("ext:")
        if not internal_src and not internal_dst:
            continue        # host traffic of the node agent unrelated to the cluster's objects
        if namespace:
            nss = {(idx["wl"].get(x) or {}).get("namespace") or (x.split(":", 1)[1].split("/", 1)[0] if x.startswith(("svc:", "wl:", "pod:")) else None) for x in (src, dst)}
            if namespace not in nss:
                continue
        for x in (src, dst):
            if x.startswith("ext:"):
                ext_bytes[x] = ext_bytes.get(x, 0) + b
        cls = "pod_to_pod" if internal_src and internal_dst else ("egress" if internal_src else "inbound")
        if internal_src and dst.startswith("svc:"):
            cls = "to_service"
        if cls == "egress" and _private(r.network_dst_ip or ""):
            cls = "to_private"
        table.append({"at": r.timestamp.isoformat() if r.timestamp else None, "agent": r.agent_name, "src": r.network_src_ip, "src_port": r.network_src_port,
                      "dst": r.network_dst_ip, "dst_port": r.network_dst_port, "proto": r.network_transport, "bytes": b, "process": r.process_name,
                      "src_node": src, "dst_node": dst, "class": cls})
    keep_ext = {k for k, _ in sorted(ext_bytes.items(), key=lambda kv: -kv[1])[:max_external]}
    for t in table:
        s, d = t["src_node"], t["dst_node"]
        if s.startswith("ext:") and s not in keep_ext:
            s = "ext:other"
        if d.startswith("ext:") and d not in keep_ext:
            d = "ext:other"
        t["src_node"], t["dst_node"] = s, d
        for x in (s, d):
            if x not in nodes:
                if x.startswith("ext:"):
                    ip = x[4:]
                    nodes[x] = {"id": x, "label": "other external" if ip == "other" else ip, "kind": "External", "type": "external", "ip": None if ip == "other" else ip,
                                "private": _private(ip), "bytes": 0, "flows": 0}
                elif x.startswith("svc:"):
                    ns, nm = x[4:].split("/", 1)
                    nodes[x] = {"id": x, "label": nm, "kind": "Service", "namespace": ns, "type": "service", "bytes": 0, "flows": 0}
                elif x.startswith("node:"):
                    nodes[x] = {"id": x, "label": x[5:], "kind": "Node", "type": "node", "bytes": 0, "flows": 0}
                else:
                    w = idx["wl"].get(x) or {"label": x.split("/")[-1], "kind": "Pod", "namespace": None}
                    nodes[x] = {"id": x, "label": w["label"], "kind": w["kind"], "namespace": w.get("namespace"), "type": "workload", "bytes": 0, "flows": 0}
            nodes[x]["bytes"] += t["bytes"]
            nodes[x]["flows"] += 1
        e = edges.setdefault((s, d), {"source": s, "target": d, "class": t["class"], "bytes": 0, "flows": 0, "ports": []})
        if e["class"] in ("endpoints", "ingress"):
            e["observed"] = True
        e["bytes"] += t["bytes"]
        e["flows"] += 1
        if t["dst_port"] and t["dst_port"] not in e["ports"] and len(e["ports"]) < 8:
            e["ports"].append(t["dst_port"])
    return list(edges.values()), table
