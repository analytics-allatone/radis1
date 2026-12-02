"""APM process workflow (v9.4) — server side of the `apm_workflow` agent command.

build_live()    asks the agent of the workflow (one round trip, AGENT_TIMEOUT), then — in parallel,
                each with the same timeout — the agents at the other end of its connections (peer
                mode: "which process owns these sockets?") and the agents whose DB inspector
                monitors a database it talks to; joins everything into one graph:

                  process nodes   p|<agent>|<pid>     PID, user, CPU, memory, threads, open conns,
                                                     start time, container / pod when attributed
                  host nodes      h|<ip>             a remote end no agent resolved (or one the
                                                     caller's scope hides / that did not answer)
                  database nodes  d|<agent>|<svc>    an inspected database service
                  session nodes   s|<agent>|<svc>|<id>  one DB session (Oracle sid,serial# /
                                                     PostgreSQL pid / MySQL connection id), linked
                                                     (edge kind `server`) to the OS process serving it
                                                     when that process is in the graph
                  edges           protocol / port, connection count, client ports, latency p95 from
                                  the APM hops when present, and `sessions`: the DB sessions behind
                                  the connection (joined on the client port + the client host)

                A peer or DB agent that does not answer leaves the graph partial (`sources`).
diff_graphs()   new / disappeared processes and connections between two graphs.
snapshot loop   every SNAPSHOT_EVERY seconds for targets with "record workflow" on (default off),
                size-capped (per snapshot, retention, table total).
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable, Optional

from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from apm import queries as Q
from models.apm_model import ApmDbStatements, ApmSources, ApmWebRequests
from models.apm_workflow_model import ApmWorkflowSettings as WS, ApmWorkflowSnapshots as SN

AGENT_TIMEOUT = 10.0
MAX_PEERS = 8
MAX_TUPLES_PER_EDGE = 50
SNAPSHOT_EVERY = 300
LOCK_ID = 94_0944_0001
SNAPSHOT_MAX_BYTES = int(os.getenv("APM_WORKFLOW_SNAPSHOT_MAX_KB", "512")) * 1024
RETENTION_DAYS = int(os.getenv("APM_WORKFLOW_RETENTION_DAYS", "14"))
TABLE_MAX_BYTES = int(os.getenv("APM_WORKFLOW_MAX_MB", "256")) * 1024 * 1024
SCOPE_RE = re.compile(r"^(|ports:\d{1,5}(,\d{1,5}){0,19}|names:[A-Za-z0-9_.\-]{1,64}(,[A-Za-z0-9_.\-]{1,64}){0,9}"
                      r"|pids:\d{1,10}(,\d{1,10}){0,19})$")
LOOPBACK = ("127.", "::1", "localhost")
STATE = {"last_pass": None, "last_error": None, "snapshots": 0}


def now() -> datetime:
    return datetime.now(timezone.utc)


# ── scope ──────────────────────────────────────────────────────────────────
def scope_args(scope: str) -> dict:
    """"ports:80,443" → {"ports": [80, 443]}; "" → {} (every application listener)."""
    scope = (scope or "").strip()
    if not SCOPE_RE.match(scope):
        raise ValueError("scope must be '', ports:<p,...>, names:<n,...> or pids:<pid,...>")
    if not scope:
        return {}
    kind, _, vals = scope.partition(":")
    items = [v for v in vals.split(",") if v]
    if kind in ("ports", "pids"):
        return {kind: [int(v) for v in items]}
    return {"names": items}


def scope_label(scope: str) -> str:
    if not scope:
        return "every application listener"
    kind, _, vals = scope.partition(":")
    return {"ports": "listening on port", "names": "process", "pids": "pid"}.get(kind, kind) + " " + vals.replace(",", ", ")


# ── agent calls ────────────────────────────────────────────────────────────
async def ask(agent: str, args: dict, timeout: float = AGENT_TIMEOUT) -> tuple[Optional[dict], Optional[str], int]:
    """(result, error, ms). Never raises: an MQTT error, a timeout or an old agent is an error text."""
    from utils import mqtt_utils as MU
    t0 = time.monotonic()
    try:
        resp = await MU.mqtt_request(agent_name=agent, command="apm_workflow", args=args, timeout=timeout)
    except Exception as e:                                       # noqa: BLE001 — HTTPException(503) on MQTT errors
        return None, f"could not reach the agent: {getattr(e, 'detail', None) or e}", int((time.monotonic() - t0) * 1000)
    ms = int((time.monotonic() - t0) * 1000)
    res = (resp or {}).get("result") if isinstance(resp, dict) else None
    if resp is None:
        return None, f"no answer within {int(timeout)} s (offline, paused or busy)", ms
    if not isinstance(res, dict):
        return None, "unexpected answer", ms
    if res.get("success") is False or "processes" not in res:
        err = str(res.get("error") or "")
        if not err or "unsupported" in err.lower() or "unknown command" in err.lower():
            err = "the agent is older than 9.4 (no apm_workflow command): update it on Agent updates"
        return None, err[:300], ms
    return res, None, ms


# ── directory: who owns an address, which inspector watches which database ──
async def agent_ips(db: AsyncSession) -> dict[str, set]:
    from models.agent_model import Agents
    out: dict[str, set] = {}
    for name, ip, ips in (await db.execute(select(Agents.agent_name, Agents.main_ip, Agents.all_ips))).all():
        out[name] = {str(x) for x in [ip] + list(ips or []) if x}
    return out


async def db_endpoints(db: AsyncSession) -> list[dict]:
    """Every inspected database the agents reported (apm_sources, kind db): agent, engine,
    service and the host / port the inspector connects to."""
    out = []
    for a, eng, name, detail in (await db.execute(select(ApmSources.agent_name, ApmSources.engine, ApmSources.name,
                                                         ApmSources.detail).where(ApmSources.kind == "db"))).all():
        conn = (detail or {}).get("conn") or {}
        try:
            port = int(conn.get("port") or 0) or None
        except (TypeError, ValueError):
            port = None
        out.append({"agent": a, "engine": eng, "service": name, "host": str(conn.get("host") or "127.0.0.1"), "port": port})
    return out


def _is_local(ip: Optional[str]) -> bool:
    return bool(ip) and str(ip).startswith(LOOPBACK)


def _resolve(d: Q.Directory, ip: Optional[str]) -> Optional[str]:
    if not ip or _is_local(ip):
        return None
    return d.by_ip.get(str(ip)) or d.resolve(ip)


def plan_peers(agent: str, r1: dict, d: Q.Directory, endpoints: list[dict], can_see: Callable[[str], bool]) -> tuple[dict, list]:
    """{peer agent: apm_workflow args} for the second round, and notes about peers left out."""
    mine = set(r1.get("local_ips") or [])
    plan: dict[str, dict] = {}
    notes = []

    def slot(a):
        return plan.setdefault(a, {"match": [], "db_ports": [], "db_services": [], "children": False, "sample": 0.1})

    for e in r1.get("edges") or []:
        rip = e.get("remote_ip")
        if not rip or _is_local(rip) or rip in mine:
            continue
        pa = _resolve(d, rip)
        cps = (e.get("client_ports") or [])[:MAX_TUPLES_PER_EDGE]
        if e.get("direction") == "out":
            if pa and pa != agent:
                s = slot(pa)
                s["match"] += [{"local_port": e["remote_port"], "remote_ip": e["local_ip"], "remote_port": cp} for cp in cps]
                if e.get("remote_port") and e["remote_port"] not in s["db_ports"]:
                    s["db_ports"].append(e["remote_port"])
            for ep in endpoints:
                if ep["port"] and ep["port"] == e.get("remote_port") and ep["agent"] != agent and \
                        (ep["host"] == rip or (_is_local(ep["host"]) and ep["agent"] == pa) or _resolve(d, ep["host"]) == pa and pa):
                    s = slot(ep["agent"])
                    if ep["service"] not in s["db_services"]:
                        s["db_services"].append(ep["service"])
        elif pa and pa != agent:
            slot(pa)["match"] += [{"local_port": cp, "remote_ip": e["local_ip"], "remote_port": e["local_port"]} for cp in cps]
    for a in list(plan):
        if not can_see(a):
            plan.pop(a)
            notes.append(f"a connection reaches agent {a}, which your scope does not include: shown as an address only")
    if len(plan) > MAX_PEERS:
        keep = sorted(plan, key=lambda a: -len(plan[a]["match"]) - 10 * len(plan[a]["db_services"]))[:MAX_PEERS]
        notes.append(f"{len(plan) - MAX_PEERS} more peer agent(s) not asked (limit {MAX_PEERS})")
        plan = {a: plan[a] for a in keep}
    for a in plan:
        plan[a]["match"] = plan[a]["match"][:200]
        if not plan[a]["match"]:
            plan[a]["db_only"] = True                   # nothing to match: DB sessions only, no process of its own
    return plan, notes


# ── latency from the APM hops ─────────────────────────────────────────────
async def latency(db: AsyncSession, agents: Iterable[str], hours: float = 1.0) -> dict:
    """{("up", agent, "ip:port"): p95 ms of the upstream time, ("db", agent, svc): p95 of the
    statements' mean time, ("web", agent): p95 of the request time} over the last hour."""
    since = Q.now() - timedelta(hours=hours)
    agents = sorted(set(a for a in agents if a))
    out: dict = {}
    if not agents:
        return out
    W = ApmWebRequests
    for a, ups, p95 in (await db.execute(
            select(W.agent_name, W.upstream_addr, func.percentile_cont(0.95).within_group(W.urt_ms))
            .where(W.timestamp >= since, W.agent_name.in_(agents), W.upstream_addr.isnot(None), W.urt_ms.isnot(None))
            .group_by(W.agent_name, W.upstream_addr))).all():
        for one in str(ups).split(","):
            one = one.strip()
            if p95 is not None and one:
                out[("up", a, one.replace("localhost", "127.0.0.1"))] = round(float(p95), 1)
    for a, p95 in (await db.execute(
            select(W.agent_name, func.percentile_cont(0.95).within_group(W.rt_ms))
            .where(W.timestamp >= since, W.agent_name.in_(agents), W.rt_ms.isnot(None)).group_by(W.agent_name))).all():
        if p95 is not None:
            out[("web", a)] = round(float(p95), 1)
    S = ApmDbStatements
    for a, svc, p95 in (await db.execute(
            select(S.agent_name, S.service_name, func.percentile_cont(0.95).within_group(S.mean_ms))
            .where(S.timestamp >= since).group_by(S.agent_name, S.service_name))).all():
        if p95 is not None:
            out[("db", a, svc)] = round(float(p95), 1)
    return out


# ── the join ───────────────────────────────────────────────────────────────
def _pnode(agent: str, p: dict, host: Optional[str]) -> dict:
    keys = ("pid", "ppid", "name", "label", "role", "user", "exe", "cmdline", "create_time", "started_at", "cpu_percent",
            "memory_rss_mb", "threads", "connections", "listening", "container_id", "k8s_pod", "why", "agent")
    data = {k: p.get(k) for k in keys}
    data["own_agent"] = bool(data.pop("agent"))
    data["agent_name"] = agent
    data["host"] = host
    ports = ",".join(f":{s['port']}" for s in (p.get("listening") or [])[:4])
    return {"id": f"p|{agent}|{p['pid']}", "kind": "process", "agent": agent, "role": p.get("role") or "other",
            "label": p.get("label") or p.get("name") or f"pid {p['pid']}", "sub": f"pid {p['pid']}" + (f" {ports}" if ports else ""),
            "parent": f"p|{agent}|{p['ppid']}" if p.get("ppid") else None, "data": data}


def _session_matches_client(s: dict, client_agent: str, client_ips: set, client_host: Optional[str],
                            db_agent: str, edge_remote_ip: Optional[str], d: Q.Directory) -> bool:
    """Does session s come from the host of `client_agent` (the client end of the TCP edge)?"""
    addr = s.get("client_addr")
    if addr:
        a = str(addr)
        if a in client_ips:
            return True
        if _is_local(a):
            return db_agent == client_agent or _is_local(edge_remote_ip)
        return d.resolve(a) == client_agent
    mach = s.get("machine")
    if mach:
        m = str(mach).split("\\")[-1].lower()
        if client_host and (m == client_host.lower() or m.split(".")[0] == client_host.lower().split(".")[0]):
            return True
        return d.resolve(m) == client_agent
    return False


def join(agent: str, results: dict, d: Q.Directory, ips: dict[str, set], lat: dict, hidden: Iterable[str] = ()) -> dict:
    """results: {agent: (answer or None, error or None, ms, role)} → {nodes, edges}. Pure."""
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    hidden = set(hidden)
    hosts = {a: (r[0] or {}).get("host") for a, r in results.items()}
    agent_ips_all = {a: set(ips.get(a) or set()) | set(((r[0] or {}).get("local_ips") or [])) for a, r in results.items()}

    def ip_owner(ip):
        if not ip or _is_local(ip):
            return None
        for a, s in agent_ips_all.items():
            if ip in s:
                return a
        return _resolve(d, ip)

    for a, (res, _err, _ms, _role) in results.items():
        for p in (res or {}).get("processes") or []:
            nodes[f"p|{a}|{p['pid']}"] = _pnode(a, p, hosts.get(a))

    # DB services and sessions (from every agent that read some)
    sessions: list[tuple[str, dict, dict]] = []          # (db agent, service result, session)
    for a, (res, _e, _m, _r) in results.items():
        for svc in (res or {}).get("db") or []:
            did = f"d|{a}|{svc['service_name']}"
            nodes[did] = {"id": did, "kind": "db", "agent": a, "role": "db", "label": svc["service_name"],
                          "sub": f"{svc.get('engine')} {svc.get('host') or ''}:{svc.get('port') or ''}".strip(),
                          "data": {"engine": svc.get("engine"), "service_name": svc["service_name"], "host": svc.get("host"),
                                   "port": svc.get("port"), "ok": svc.get("ok"), "error": svc.get("error"),
                                   "hint": svc.get("hint"), "inspector_agent": a, "sessions": len(svc.get("sessions") or []),
                                   "truncated": bool(svc.get("truncated")), "latency_p95_ms": lat.get(("db", a, svc["service_name"]))}}
            for s in svc.get("sessions") or []:
                sessions.append((a, svc, s))

    def host_node(ip, port=None, peer_agent=None, why=None):
        hid = f"h|{ip}"
        n = nodes.get(hid)
        if n is None:
            st = "hidden" if peer_agent in hidden else why
            n = nodes[hid] = {"id": hid, "kind": "host", "agent": None if peer_agent in hidden else peer_agent, "role": "host",
                              "label": ip, "sub": "", "data": {"ip": ip, "agent_name": None if peer_agent in hidden else peer_agent,
                                                              "ports": [], "state": st}}
        if port and port not in n["data"]["ports"]:
            n["data"]["ports"].append(port)
            n["sub"] = " ".join(f":{p}" for p in sorted(n["data"]["ports"])[:4])
        return hid

    used_sessions: set = set()

    def attach_sessions(a: str, e: dict, pid: int, remote_ip: Optional[str]) -> dict:
        """{db node id: [session node ids]} of the sessions behind edge e of process pid on agent a."""
        out: dict[str, list] = {}
        cps = set(e.get("client_ports") or [])
        for dba, svc, s in sessions:
            sid = f"s|{dba}|{svc['service_name']}|{s.get('session_id')}"
            if sid in used_sessions:
                continue
            if e["direction"] == "out":
                if s.get("client_port") not in cps:
                    continue
                if svc.get("port") and e.get("remote_port") and int(svc["port"]) != int(e["remote_port"]):
                    continue
                if not _session_matches_client(s, a, agent_ips_all.get(a, set()), hosts.get(a), dba, remote_ip, d):
                    continue
            else:
                if not s.get("server_pid") or int(s["server_pid"]) != int(pid) or s.get("client_port") not in cps:
                    continue
                dbhost = ip_owner(svc.get("host")) or (dba if _is_local(svc.get("host")) else None)
                if dbhost and dbhost != a:
                    continue
            used_sessions.add(sid)
            out.setdefault(f"d|{dba}|{svc['service_name']}", []).append(sid)
        return out

    n_edge = 0
    for a, (res, _e, _m, _r) in results.items():
        matches_by_agent = {}
        for pa, (pres, _pe, _pm, _pr) in results.items():
            if pa != a:
                matches_by_agent[pa] = {(m["local_port"], m["remote_ip"], m["remote_port"]): m["pid"]
                                        for m in (pres or {}).get("matches") or []}
        role = results[a][3]
        for e in (res or {}).get("edges") or []:
            src = f"p|{a}|{e['pid']}"
            if src not in nodes:
                continue
            if role != "workflow" and ip_owner(e.get("remote_ip")) in results:
                continue                                             # drawn from the workflow agent's side
            if e["direction"] == "in" and e.get("peer_pid"):
                continue                                             # drawn once, from the client's side
            port = e.get("remote_port") if e["direction"] == "out" else e.get("local_port")
            base = {"protocol": e.get("transport") or "tcp", "port": port, "port_label": e.get("port_label"),
                    "states": e.get("states") or {}, "client_ports": e.get("client_ports") or [], "bytes": None,
                    "direction": e["direction"], "agent": a}
            rip = e.get("remote_ip")
            targets: list[tuple[str, int, str]] = []                 # (node id, count, kind)
            if e.get("peer_pid"):
                tid = f"p|{a}|{e['peer_pid']}"
                if tid not in nodes:
                    nodes[tid] = {"id": tid, "kind": "process", "agent": a, "role": "other",
                                  "label": e.get("peer_name") or f"pid {e['peer_pid']}", "sub": f"pid {e['peer_pid']}",
                                  "parent": None, "data": {"pid": e["peer_pid"], "name": e.get("peer_name"), "agent_name": a,
                                                           "why": "peer", "host": hosts.get(a)}}
                targets.append((tid, e["count"], "local"))
            else:
                pa = ip_owner(rip)
                found: dict[int, int] = {}
                if pa and pa in matches_by_agent:
                    mm = matches_by_agent[pa]
                    for cp in e.get("client_ports") or []:
                        key = (e["remote_port"], e["local_ip"], cp) if e["direction"] == "out" else (cp, e["local_ip"], e["local_port"])
                        pid2 = mm.get(key)
                        if pid2:
                            found[pid2] = found.get(pid2, 0) + 1
                for pid2, cnt in found.items():
                    if f"p|{pa}|{pid2}" in nodes:
                        targets.append((f"p|{pa}|{pid2}", cnt, "remote"))
                if not targets:
                    why = None if not pa else ("did not answer" if pa in results and results[pa][0] is None
                                               else "no matching socket" if pa in results else "not asked")
                    targets.append((host_node(rip, port, pa, why), e["count"], "external"))
            sess = attach_sessions(a, e, e["pid"], rip)
            lat_ms, lat_src = None, None
            if e["direction"] == "out":
                key = f"{'127.0.0.1' if _is_local(rip) else rip}:{port}"
                if ("up", a, key) in lat:
                    lat_ms, lat_src = lat[("up", a, key)], "web server upstream time p95 (1 h)"
            elif nodes[src]["role"] == "web" and ("web", a) in lat:
                lat_ms, lat_src = lat[("web", a)], "web server request time p95 (1 h)"
            if sess:
                for did, sids in sess.items():
                    dl = nodes[did]["data"].get("latency_p95_ms")
                    n_edge += 1
                    edges.append({"id": f"e{n_edge}", "from": src, "to": did, "kind": "db", "count": e["count"],
                                  "sessions": sids, "latency_p95_ms": lat_ms or dl,
                                  "latency_source": lat_src or ("database statements mean time p95 (1 h)" if dl is not None else None),
                                  "via": targets[0][0], **base})
                continue
            for tid, cnt, kind in targets:
                n_edge += 1
                fr, to = (src, tid) if e["direction"] == "out" else (tid, src)
                edges.append({"id": f"e{n_edge}", "from": fr, "to": to, "kind": kind, "count": cnt, "sessions": [],
                              "latency_p95_ms": lat_ms, "latency_source": lat_src, **base})
    # session nodes (and their link to the DB service)
    for dba, svc, s in sessions:
        sid = f"s|{dba}|{svc['service_name']}|{s.get('session_id')}"
        did = f"d|{dba}|{svc['service_name']}"
        spid = s.get("server_pid")
        dbhost = ip_owner(svc.get("host")) or (dba if _is_local(svc.get("host")) else None)
        server_node = f"p|{dbhost}|{spid}" if spid and dbhost and f"p|{dbhost}|{spid}" in nodes else None
        nodes[sid] = {"id": sid, "kind": "session", "agent": dba, "role": "session",
                      "label": f"{s.get('user_name') or '?'} #{s.get('session_id')}",
                      "sub": " ".join(str(x) for x in (s.get("state"), s.get("program")) if x)[:60],
                      "data": {**s, "engine": svc.get("engine"), "service_name": svc["service_name"], "inspector_agent": dba,
                               "attached": sid in used_sessions, "server_node": server_node}}
        n_edge += 1
        edges.append({"id": f"e{n_edge}", "from": did, "to": sid, "kind": "session", "count": 1, "sessions": [sid],
                      "protocol": None, "port": svc.get("port"), "port_label": None, "states": {}, "client_ports": [],
                      "bytes": None, "direction": "out", "agent": dba, "latency_p95_ms": None, "latency_source": None})
        if server_node:                                      # the OS process serving the session (PG backend, Oracle spid)
            n_edge += 1
            edges.append({"id": f"e{n_edge}", "from": sid, "to": server_node, "kind": "server", "count": 1, "sessions": [sid],
                          "protocol": None, "port": None, "port_label": None, "states": {}, "client_ports": [],
                          "bytes": None, "direction": "out", "agent": dba, "latency_p95_ms": None, "latency_source": None})
    # merge parallel edges between the same nodes (one per pre-fork worker → one edge)
    merged: dict[tuple, dict] = {}
    for e in edges:
        k = (e["from"], e["to"], e["kind"], e.get("port"))
        if k in merged:
            m = merged[k]
            m["count"] += e["count"]
            m["sessions"] = sorted(set(m["sessions"]) | set(e["sessions"]))
            m["client_ports"] = (m["client_ports"] + e["client_ports"])[:200]
            for st, c in (e.get("states") or {}).items():
                m["states"][st] = m["states"].get(st, 0) + c
        else:
            merged[k] = {**e, "states": dict(e.get("states") or {})}
    return {"nodes": list(nodes.values()), "edges": list(merged.values())}


def counts(g: dict) -> dict:
    n = g.get("nodes") or []
    return {"processes": sum(1 for x in n if x["kind"] == "process"), "hosts": sum(1 for x in n if x["kind"] == "host"),
            "databases": sum(1 for x in n if x["kind"] == "db"), "sessions": sum(1 for x in n if x["kind"] == "session"),
            "connections": sum(e.get("count") or 0 for e in g.get("edges") or [] if e["kind"] not in ("session", "server")),
            "agents": len({x["agent"] for x in n if x.get("agent") and x["kind"] != "host"})}


async def build_live(db: AsyncSession, agent: str, scope: str = "", can_see: Callable[[str], bool] = lambda _a: True,
                     timeout: float = AGENT_TIMEOUT) -> dict:
    """The live workflow of one agent (see the module docstring). Never raises for an agent
    that does not answer: `ok` false and `sources` say why."""
    args = {**scope_args(scope), "sample": 0.25}
    t0 = time.monotonic()
    r1, err, ms = await ask(agent, args, timeout)
    out = {"agent_name": agent, "scope": scope, "scope_label": scope_label(scope), "live": True, "taken_at": now().isoformat(),
           "sources": [{"agent": agent, "role": "workflow", "ok": r1 is not None, "error": err, "ms": ms,
                        "cpu_s": (r1 or {}).get("cpu_s"), "partial": (r1 or {}).get("partial") or []}],
           "notes": [], "services": (r1 or {}).get("services") or [], "nodes": [], "edges": [], "ok": r1 is not None}
    if r1 is None:
        out["partial"] = True
        out["counts"] = counts(out)
        return out
    d = await Q.directory(db)
    ips = await agent_ips(db)
    endpoints = await db_endpoints(db)
    plan, notes = plan_peers(agent, r1, d, endpoints, can_see)
    out["notes"] += notes
    results = {agent: (r1, None, ms, "workflow")}
    if plan:
        answers = await asyncio.gather(*[ask(a, args_, timeout) for a, args_ in plan.items()])
        for (a, args_), (res, e2, ms2) in zip(plan.items(), answers):
            role = "db" if args_.get("db_services") and not args_["match"] else "peer"
            results[a] = (res, e2, ms2, role)
            out["sources"].append({"agent": a, "role": role, "ok": res is not None, "error": e2, "ms": ms2,
                                   "cpu_s": (res or {}).get("cpu_s"), "partial": (res or {}).get("partial") or []})
    hidden = [a for a in {**{x: 1 for x in plan}, **{n: 1 for n in d.by_ip.values()}} if not can_see(a)]
    lat = await latency(db, results.keys())
    g = join(agent, results, d, ips, lat, hidden)
    out.update(g)
    out["partial"] = any(not s["ok"] or s["partial"] for s in out["sources"]) or bool(notes)
    out["counts"] = counts(out)
    out["elapsed_ms"] = int((time.monotonic() - t0) * 1000)
    return out


def redact(g: dict, can_see: Callable[[str], bool]) -> dict:
    """A stored snapshot for a caller limited to some agents: nodes of agents they cannot see
    become anonymous addresses / are dropped (sessions and databases), with their edges."""
    drop, keep = set(), []
    for n in g.get("nodes") or []:
        a = n.get("agent") or (n.get("data") or {}).get("agent_name")
        if a and not can_see(a):
            drop.add(n["id"])
        else:
            keep.append(n)
    if not drop:
        return g
    edges = [e for e in g.get("edges") or [] if e["from"] not in drop and e["to"] not in drop]
    return {**g, "nodes": keep, "edges": edges, "notes": (g.get("notes") or []) + [f"{len(drop)} node(s) of agents outside your scope hidden"]}


# ── diff ───────────────────────────────────────────────────────────────────
def _pkey(n: dict) -> str:
    dd = n.get("data") or {}
    return f"{n.get('agent')}|{dd.get('name') or n.get('label')}|{dd.get('pid')}|{int(float(dd.get('create_time') or 0))}"


def _ident(nodes: dict, nid: str) -> str:
    """Connection end without pids: agent + process name, an address, a database."""
    n = nodes.get(nid) or {}
    if n.get("kind") == "process":
        return f"{n.get('agent')}:{(n.get('data') or {}).get('name') or n.get('label')}"
    return nid


def diff_graphs(a: dict, b: dict) -> dict:
    """What changed from graph a (earlier) to graph b (later): processes that appeared /
    disappeared (a restarted process is both), connections that appeared / disappeared and
    connection counts that changed (connections are compared by process name, not pid)."""
    an = {n["id"]: n for n in a.get("nodes") or []}
    bn = {n["id"]: n for n in b.get("nodes") or []}
    ap = {_pkey(n): n for n in an.values() if n["kind"] == "process"}
    bp = {_pkey(n): n for n in bn.values() if n["kind"] == "process"}

    def conns(g, nodes):
        out: dict[tuple, dict] = {}
        for e in g.get("edges") or []:
            if e["kind"] in ("session", "server"):
                continue
            k = (_ident(nodes, e["from"]), _ident(nodes, e["to"]), e.get("port"))
            x = out.setdefault(k, {"from": k[0], "to": k[1], "port": k[2], "count": 0, "kind": e["kind"],
                                   "from_label": (nodes.get(e["from"]) or {}).get("label"),
                                   "to_label": (nodes.get(e["to"]) or {}).get("label")})
            x["count"] += e.get("count") or 0
        return out
    ac, bc = conns(a, an), conns(b, bn)

    def pv(n):
        dd = n.get("data") or {}
        return {"id": n["id"], "agent": n.get("agent"), "label": n.get("label"), "name": dd.get("name"), "pid": dd.get("pid"),
                "started_at": dd.get("started_at"), "user": dd.get("user")}
    return {"processes_added": [pv(bp[k]) for k in sorted(set(bp) - set(ap))],
            "processes_removed": [pv(ap[k]) for k in sorted(set(ap) - set(bp))],
            "connections_added": [bc[k] for k in sorted(set(bc) - set(ac), key=str)],
            "connections_removed": [ac[k] for k in sorted(set(ac) - set(bc), key=str)],
            "connections_changed": [{**bc[k], "before": ac[k]["count"], "after": bc[k]["count"]}
                                    for k in sorted(set(ac) & set(bc), key=str) if ac[k]["count"] != bc[k]["count"]]}


# ── snapshots ──────────────────────────────────────────────────────────────
def shrink(g: dict, max_bytes: int = None) -> tuple[dict, int]:
    """(graph, size) with the size under max_bytes: command lines, statements and client port
    lists are cut first, then session nodes beyond 100."""
    max_bytes = max_bytes or SNAPSHOT_MAX_BYTES
    raw = json.dumps(g, default=str)
    if len(raw) <= max_bytes:
        return g, len(raw)
    g = json.loads(raw)
    for n in g.get("nodes") or []:
        dd = n.get("data") or {}
        if dd.get("cmdline"):
            dd["cmdline"] = dd["cmdline"][:80]
        if dd.get("statement"):
            dd["statement"] = dd["statement"][:80]
    for e in g.get("edges") or []:
        e["client_ports"] = (e.get("client_ports") or [])[:10]
    g.setdefault("notes", []).append("snapshot trimmed to fit the size cap (command lines, statements, client ports)")
    raw = json.dumps(g, default=str)
    if len(raw) > max_bytes:
        sess = [n["id"] for n in g["nodes"] if n["kind"] == "session"][100:]
        drop = set(sess)
        g["nodes"] = [n for n in g["nodes"] if n["id"] not in drop]
        g["edges"] = [e for e in g["edges"] if e["to"] not in drop]
        for e in g["edges"]:
            e["sessions"] = [s for s in e.get("sessions") or [] if s not in drop]
        g["notes"].append(f"{len(drop)} session node(s) left out of the snapshot (size cap)")
        raw = json.dumps(g, default=str)
    return g, len(raw)


async def store_snapshot(db: AsyncSession, g: dict) -> SN:
    g2, size = shrink(g)
    row = SN(agent_name=g["agent_name"], scope=g.get("scope") or "", taken_at=now(), partial=bool(g.get("partial")),
             size_bytes=size, summary=g.get("counts") or counts(g), graph=g2)
    db.add(row)
    return row


async def prune(db: AsyncSession, retention_days: int = None, max_bytes: int = None) -> int:
    """Deletes snapshots older than the retention, then the oldest ones while the table holds
    more than max_bytes of graphs. Returns the rows deleted."""
    retention_days = retention_days or RETENTION_DAYS
    max_bytes = max_bytes or TABLE_MAX_BYTES
    n = (await db.execute(delete(SN).where(SN.taken_at < now() - timedelta(days=retention_days)))).rowcount or 0
    total = (await db.execute(select(func.coalesce(func.sum(SN.size_bytes), 0)))).scalar() or 0
    if total > max_bytes:
        cut = (await db.execute(text("""
            SELECT taken_at FROM (SELECT taken_at, SUM(size_bytes) OVER (ORDER BY taken_at DESC) AS cum
                                  FROM apm_workflow_snapshots) x
            WHERE cum > :cap ORDER BY taken_at DESC LIMIT 1"""), {"cap": max_bytes})).scalar()
        if cut is not None:
            n += (await db.execute(delete(SN).where(SN.taken_at <= cut))).rowcount or 0
    return n


async def snapshot_at(db: AsyncSession, agent: str, scope: str, at: datetime) -> Optional[SN]:
    return (await db.execute(select(SN).where(SN.agent_name == agent, SN.scope == scope, SN.taken_at <= at)
                             .order_by(SN.taken_at.desc()).limit(1))).scalars().first()


async def snapshot_list(db: AsyncSession, agent: str, scope: str, since: datetime, until: Optional[datetime] = None) -> list[dict]:
    cond = [SN.agent_name == agent, SN.scope == scope, SN.taken_at >= since]
    if until is not None:
        cond.append(SN.taken_at <= until)
    rows = (await db.execute(select(SN.taken_at, SN.partial, SN.summary, SN.size_bytes).where(*cond)
                             .order_by(SN.taken_at.desc()).limit(2000))).all()
    return [{"taken_at": t.isoformat(), "partial": p, "summary": s or {}, "size_bytes": b} for t, p, s, b in rows]


def from_snapshot(row: SN, at: Optional[datetime] = None) -> dict:
    g = dict(row.graph or {})
    g.update({"live": False, "snapshot": {"taken_at": row.taken_at.isoformat(), "partial": row.partial,
                                          "size_bytes": row.size_bytes,
                                          "age_s": int((at - row.taken_at).total_seconds()) if at else None}})
    return g


def setting_dict(s: WS) -> dict:
    return {"agent_name": s.agent_name, "scope": s.scope, "scope_label": scope_label(s.scope), "label": s.label,
            "record": bool(s.record), "updated_by": s.updated_by, "updated_at": s.updated_at.isoformat() if s.updated_at else None,
            "last_snapshot_at": s.last_snapshot_at.isoformat() if s.last_snapshot_at else None, "last_error": s.last_error}


async def snapshot_pass(force: bool = False) -> dict:
    """One pass of the recorder: every target with record on whose last snapshot is older than
    SNAPSHOT_EVERY (all of them when force). Skipped when another API process holds the lock."""
    from db.db import get_async_session
    from db.locks import advisory_lock
    done, errors = [], []
    async with advisory_lock(LOCK_ID) as got:
        if not got:
            return {"skipped": True}
        async with get_async_session() as db:
            targets = (await db.execute(select(WS).where(WS.record.is_(True)))).scalars().all()
            due_before = now() - timedelta(seconds=SNAPSHOT_EVERY - 15)
            for t in targets:
                if not force and t.last_snapshot_at and t.last_snapshot_at > due_before:
                    continue
                try:
                    g = await build_live(db, t.agent_name, t.scope)
                    if g.get("ok"):
                        await store_snapshot(db, g)
                        t.last_snapshot_at = now()
                        t.last_error = None
                        done.append(t.agent_name)
                    else:
                        t.last_error = (g["sources"][0].get("error") or "no answer")[:500]
                        errors.append(t.agent_name)
                    await db.commit()
                except Exception as e:                           # noqa: BLE001 — one target never stops the pass
                    await db.rollback()
                    errors.append(t.agent_name)
                    STATE["last_error"] = repr(e)[:300]
            removed = await prune(db)
            await db.commit()
    STATE["last_pass"] = now().isoformat()
    STATE["snapshots"] += len(done)
    return {"snapshots": done, "errors": errors, "pruned": removed}


async def run():
    """Background loop (main.py): a recorder pass every minute (each target every 5 min)."""
    await asyncio.sleep(30)
    while True:
        try:
            await snapshot_pass()
        except asyncio.CancelledError:
            raise
        except Exception as e:                                   # noqa: BLE001
            STATE["last_error"] = repr(e)[:300]
            print(f"[apm-workflow] recorder pass failed: {e!r}")
        await asyncio.sleep(60)
