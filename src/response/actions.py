"""Kill / trace (v9.1): the server half of the endpoint response actions.

kill()         sends `kill_process` to the agent, records the outcome in
               response_actions, audits it and optionally creates a software
               block so the program stays dead.
trace()        sends `trace_process` (or nothing, for an address), merges the
               live snapshot with everything stored about that process on that
               agent — process / network / file / auth events, WAF hits from the
               agent's address, enforcement events, earlier response actions —
               into one ordered timeline, saves it in response_traces.
timeline_for_* the history builders (no MQTT), also used by the file drill-down.

Every builder tolerates an offline agent: the timeline is then history only and
`live_error` says why there is no live part.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select, func, or_
from sqlalchemy.ext.asyncio import AsyncSession

from models.agent_model import Agents
from models.event_model import AuthEvents, FileEvents, NetworkEvents, ProcessEvents
from models.response_model import (IpBlockEvents, ResponseActions, ResponseTraces, SoftwareBlockEvents,
                                   SoftwareBlocks)
from models.syslog_model import FirewallEvents
from models.waf_model import WafEvents
from response import endpoint_block as eb
from response import software_block as sb

KILL_TIMEOUT = 25.0
TRACE_EXTRA_TIMEOUT = 25.0
MAX_ROWS = 400            # per source, per trace
KINDS = ("kill", "trace", "block", "deny_list", "disable")


def _iso(ts) -> Optional[str]:
    if ts is None:
        return None
    if isinstance(ts, str):
        return ts
    if isinstance(ts, (int, float)):
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    if isinstance(ts, datetime) and ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.isoformat()


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


def _unwrap(reply) -> Optional[dict]:
    """mqtt_request → the agent's inner result (the producer wraps it under `result`)."""
    if not isinstance(reply, dict):
        return None
    inner = reply.get("result")
    return inner if isinstance(inner, dict) else reply


def target_label(t: dict) -> str:
    name = t.get("process_name") or (t.get("path") or "").replace("\\", "/").rsplit("/", 1)[-1] or \
        ((t.get("sha256") or "")[:12] + "…" if t.get("sha256") else "") or t.get("ip") or "?"
    if t.get("pid"):
        return f"{name} (pid {t['pid']})"
    return name


def action_json(a: ResponseActions) -> dict:
    return {"id": a.id, "ts": _iso(a.ts), "kind": a.kind, "agent_name": a.agent_name, "actor": a.actor,
            "target": a.target or {}, "target_label": a.target_label, "reason": a.reason, "result": a.result,
            "summary": a.summary, "detail": a.detail or {}, "trace_id": a.trace_id}


async def record(db: AsyncSession, *, kind: str, agent_name: Optional[str], actor: str, target: dict,
                 reason: Optional[str], result: str, summary: str, detail: Optional[dict] = None,
                 trace_id: Optional[int] = None) -> ResponseActions:
    row = ResponseActions(kind=kind, agent_name=agent_name, actor=actor, target=target,
                          target_label=target_label(target)[:512], reason=reason, result=result,
                          summary=summary[:2000] if summary else None, detail=detail or {}, trace_id=trace_id)
    db.add(row)
    await db.flush()
    return row


async def agent_row(db: AsyncSession, agent_name: str) -> Optional[Agents]:
    return (await db.execute(select(Agents).where(Agents.agent_name == agent_name))).scalars().first()


# ── kill ─────────────────────────────────────────────────────────────────
def kill_summary(res: dict) -> tuple[str, str]:
    """(result, one-line summary) from the agent's kill reply."""
    k, f, r = len(res.get("killed") or []), len(res.get("failed") or []), len(res.get("refused") or [])
    parts = []
    if k:
        parts.append(f"killed {k}")
    if f:
        parts.append(f"failed {f}")
    if r:
        parts.append(f"refused {r}")
    if k and not f:
        state = "ok"
    elif k:
        state = "partial"
    elif r and not f:
        state = "refused"
    else:
        state = "failed"
    text = ", ".join(parts) or (res.get("error") or "nothing matched")
    if not k and res.get("error"):
        text = res["error"]
    return state, text


async def kill(db: AsyncSession, *, agent_name: str, target: dict, reason: Optional[str], actor: str,
               mqtt_request) -> tuple[ResponseActions, dict]:
    """Send kill_process and record it. Returns (action row, agent reply or {})."""
    args = {k: v for k, v in target.items() if v not in (None, "", False)}
    args["reason"] = reason
    reply = await mqtt_request(agent_name, "kill_process", args, timeout=KILL_TIMEOUT)
    res = _unwrap(reply)
    if res is None:
        row = await record(db, kind="kill", agent_name=agent_name, actor=actor, target=target, reason=reason,
                           result="offline", summary="the agent did not answer (offline, paused, or older than 9.1)")
        return row, {}
    if res.get("success") is False and res.get("error") and "unsupported" in str(res.get("error")).lower():
        row = await record(db, kind="kill", agent_name=agent_name, actor=actor, target=target, reason=reason,
                           result="failed", summary="the agent is older than 9.1 — update it to use Kill", detail=res)
        return row, res
    state, text = kill_summary(res)
    # the agent's reply names what was actually hit: keep it in the target for the lists
    hit = next((k for k in (res.get("killed") or []) + (res.get("refused") or []) + (res.get("failed") or []) if not k.get("child")), None)
    if hit:
        for k in ("process_name", "path", "sha256"):
            src = "name" if k == "process_name" else k
            if not target.get(k) and hit.get(src):
                target[k] = hit[src]
        if not target.get("pid") and hit.get("pid") and len(res.get("killed") or []) == 1:
            target["pid"] = hit["pid"]
    row = await record(db, kind="kill", agent_name=agent_name, actor=actor, target=target, reason=reason,
                       result=state, summary=text, detail=res)
    return row, res


# ── v9.27.0: disable a program for good (agent command software_disable) ──
DISABLE_TIMEOUT = 90.0
DISABLE_MIN_AGENT = "9.27.0"


def disable_summary(mode: str, res: dict) -> tuple[str, str]:
    """(result, one-line summary) from the agent's software_disable reply."""
    if not res.get("success"):
        err = str(res.get("error") or "the agent refused")
        return ("refused" if "refused" in err or "RADIS agent" in err else "failed"), err
    if mode == "scan":
        n, pr, la = len(res.get("findings") or []), len(res.get("processes") or []), len(res.get("launchers") or [])
        return "ok", f"scan: {pr} running, {la} launcher(s), {n} start entr{'y' if n == 1 else 'ies'}"
    done, failed = int(res.get("done") or 0), int(res.get("failed") or 0)
    word = "undone" if mode == "undo" else "done"
    text = f"{done} step(s) {word}" + (f", {failed} failed" if failed else "")
    if mode == "apply":
        left, run = len(res.get("remaining") or []), len(res.get("still_running") or [])
        if run:
            text += f"; {run} still running"
        if left:
            text += f"; {left} start entr{'y' if left == 1 else 'ies'} left"
    return ("ok" if not failed else "partial" if done else "failed"), text


async def disable(db: AsyncSession, *, agent_name: str, mode: str, args: dict, reason: Optional[str], actor: str,
                  mqtt_request, keep: bool = True) -> tuple[Optional[ResponseActions], dict]:
    """Send software_disable (scan | apply | undo). apply and undo are recorded; a scan only when it fails to
    reach the agent is not. Returns (action row or None, agent reply or {})."""
    reply = await mqtt_request(agent_name, "software_disable", {**args, "mode": mode}, timeout=DISABLE_TIMEOUT)
    res = _unwrap(reply)
    target = {"path": args.get("path"), "mode": mode, **({"disable_id": args.get("id")} if args.get("id") else {})}
    if res is None:
        result, text, res = "offline", "the agent did not answer (offline or paused) - nothing was changed", {}
    elif res.get("success") is None or (res.get("success") is False and any(w in str(res.get("error") or "").lower() for w in ("unsupported", "unknown command", "not supported"))):
        result, text = "failed", f"the agent is older than {DISABLE_MIN_AGENT} - update it to use Disable permanently"
        res = {"success": False, "error": text}
    else:
        result, text = disable_summary(mode, res)
        if res.get("path") and not target.get("path"):
            target["path"] = res["path"]
    row = None
    if keep and mode != "scan":
        row = await record(db, kind="disable", agent_name=agent_name, actor=actor, target=target, reason=reason, result=result,
                           summary=f"{mode}: {text}", detail=res)
    return row, {**res, "result": result, "summary": text}


# ── history builders ─────────────────────────────────────────────────────
def _ev(ts, type_: str, title: str, agent: Optional[str] = None, **detail) -> dict:
    return {"ts": _iso(ts), "type": type_, "title": title, "agent_name": agent, **{k: v for k, v in detail.items() if v is not None}}


async def _agent_ips(db, agent_name: str) -> list[str]:
    a = await agent_row(db, agent_name)
    if not a:
        return []
    ips = {a.main_ip} | set(a.all_ips or [])
    return sorted(i for i in ips if i and i not in ("127.0.0.1", "::1"))


async def _network_rows(db, since, agent_name: Optional[str], process_name: Optional[str] = None,
                        pid: Optional[int] = None, ip: Optional[str] = None):
    cond = [NetworkEvents.timestamp >= since]
    if agent_name:
        cond.append(NetworkEvents.agent_name == agent_name)
    if process_name:
        cond.append(NetworkEvents.process_name == process_name)
    if pid:
        cond.append(NetworkEvents.process_pid == pid)
    if ip:
        cond.append(or_(NetworkEvents.network_dst_ip == ip, NetworkEvents.network_src_ip == ip))
    return (await db.execute(select(NetworkEvents).where(*cond)
                             .order_by(NetworkEvents.timestamp.desc()).limit(MAX_ROWS))).scalars().all()


def _remote_of(r) -> tuple[Optional[str], Optional[int]]:
    """(remote address, the port that matters) of one endpoint network row. The network collector
    always reports the agent's own end as src (laddr) and the peer as dst (raddr), whatever the
    direction (v9.3 fix: inbound rows used to name the agent's own address as the remote). For an
    inbound connection the port that matters is the agent's service port (src_port), not the
    client's ephemeral one."""
    if (r.network_direction or "outbound") == "inbound":
        return (r.network_dst_ip or r.network_src_ip), (r.network_src_port or r.network_dst_port)
    return r.network_dst_ip, r.network_dst_port


async def network_table(db, rows, dropped: dict[tuple, int]) -> list[dict]:
    """One row per remote address: hits, bytes, denied attempts, country, ports, processes."""
    from xdr.geo import locate_many
    agg: dict[str, dict] = {}
    for r in rows:
        rip, rport = _remote_of(r)
        if not rip:
            continue
        a = agg.setdefault(rip, {"ip": rip, "hits": 0, "bytes_out": 0, "bytes_in": 0, "denied": 0, "ports": set(),
                                 "processes": set(), "agents": set(), "first_seen": r.timestamp, "last_seen": r.timestamp,
                                 "directions": set()})
        a["hits"] += 1
        a["bytes_out"] += int(r.network_bytes_sent or 0)
        a["bytes_in"] += int(r.network_bytes_recv or 0)
        if rport:
            a["ports"].add(int(rport))
        if r.process_name:
            a["processes"].add(r.process_name)
        if r.agent_name:
            a["agents"].add(r.agent_name)
        a["directions"].add(r.network_direction or "outbound")
        if (r.action or "").lower() in ("denied", "blocked", "drop", "deny") or (r.outcome or "").lower() in ("denied", "blocked", "failure"):
            a["denied"] += 1
        if r.timestamp and (a["first_seen"] is None or r.timestamp < a["first_seen"]):
            a["first_seen"] = r.timestamp
        if r.timestamp and (a["last_seen"] is None or r.timestamp > a["last_seen"]):
            a["last_seen"] = r.timestamp
    for (agent, rip, _d), n in dropped.items():
        if rip in agg:
            agg[rip]["denied"] += int(n)
    geo = await locate_many(list(agg)) if agg else {}
    marks = eb.Matcher(await eb.active_rows(db))
    out = []
    for ip, a in agg.items():
        g = geo.get(ip) or {}
        cov = marks.match(ip)
        out.append({"ip": ip, "hits": a["hits"], "bytes_out": a["bytes_out"], "bytes_in": a["bytes_in"],
                    "denied": a["denied"], "ports": sorted(a["ports"])[:12], "processes": sorted(a["processes"]),
                    "agents": sorted(a["agents"]), "directions": sorted(a["directions"]),
                    "country": g.get("country"), "city": g.get("city"),
                    "first_seen": _iso(a["first_seen"]), "last_seen": _iso(a["last_seen"]),
                    "blocked": ({"entry": cov.ip, "direction": eb.row_direction(cov), "scope_label": eb.scope_label(cov)}
                                if cov is not None else None)})
    out.sort(key=lambda x: (-x["denied"], -x["hits"]))
    return out


async def _dropped(db, since, agent_name: Optional[str], process_name: Optional[str] = None,
                   ip: Optional[str] = None) -> dict[tuple, int]:
    cond = [IpBlockEvents.timestamp >= since]
    if agent_name:
        cond.append(IpBlockEvents.agent_name == agent_name)
    if process_name:
        cond.append(IpBlockEvents.process_name == process_name)
    if ip:
        cond.append(IpBlockEvents.remote_ip == ip)
    rows = (await db.execute(select(IpBlockEvents.agent_name, IpBlockEvents.remote_ip, IpBlockEvents.direction,
                                    func.coalesce(func.sum(IpBlockEvents.attempts), 0))
                             .where(*cond).group_by(IpBlockEvents.agent_name, IpBlockEvents.remote_ip,
                                                    IpBlockEvents.direction))).all()
    return {(a, r, d): int(n) for a, r, d, n in rows}


def _net_event(r) -> dict:
    rip, rport = _remote_of(r)
    denied = (r.action or "").lower() in ("denied", "blocked", "drop", "deny")
    return _ev(r.timestamp, "network",
               f"{r.network_direction or 'outbound'} {r.network_transport or 'tcp'} → {rip or '?'}{':' + str(rport) if rport else ''}"
               + (" (denied)" if denied else ""),
               r.agent_name, process_name=r.process_name, pid=r.process_pid, remote_ip=rip, remote_port=rport,
               direction=r.network_direction, transport=r.network_transport, state=r.network_connection_status,
               bytes_out=r.network_bytes_sent, bytes_in=r.network_bytes_recv, denied=denied or None,
               dns_query=r.network_dns_query, user=r.process_user, action=r.action)


def _file_event(f, note: Optional[str] = None) -> dict:
    return _ev(f.timestamp, "file", f"{f.action} {f.file_path or f.file_name or '?'}", f.agent_name,
               action=f.action, path=f.file_path, name=f.file_name, old_path=f.file_old_path, size=f.file_size_bytes,
               sha256=f.file_sha256, user=f.user_name, note=note)


def _proc_event(p, parent_name: Optional[str] = None) -> dict:
    return _ev(p.timestamp, "process", f"{p.action} {p.process_name}" + (f" (pid {p.process_pid})" if p.process_pid else ""),
               p.agent_name, action=p.action, process_name=p.process_name, pid=p.process_pid, ppid=p.process_ppid,
               parent_name=parent_name, path=p.process_executable, cmdline=p.process_command_line, user=p.process_user,
               sha256=p.process_sha256, started_at=_iso(p.process_start_time), cpu=p.process_cpu_percent,
               memory_mb=p.process_memory_rss_mb, severity=p.severity, notes=p.notes)


async def process_history(db, agent_name: str, process_name: Optional[str], pid: Optional[int], hours: int) -> dict:
    """Everything stored about one process on one agent, as timeline + tabs."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    timeline: list[dict] = []
    pcond = [ProcessEvents.agent_name == agent_name, ProcessEvents.timestamp >= since]
    if process_name:
        pcond.append(ProcessEvents.process_name == process_name)
    if pid:
        pcond.append(ProcessEvents.process_pid == pid)
    procs = (await db.execute(select(ProcessEvents).where(*pcond)
                              .order_by(ProcessEvents.timestamp.desc()).limit(MAX_ROWS))).scalars().all()
    # one level of parent names from the same agent's telemetry
    ppids = {p.process_ppid for p in procs if p.process_ppid}
    parents = {}
    if ppids:
        rows = (await db.execute(select(ProcessEvents.process_pid, ProcessEvents.process_name, func.max(ProcessEvents.timestamp))
                                 .where(ProcessEvents.agent_name == agent_name, ProcessEvents.process_pid.in_(ppids))
                                 .group_by(ProcessEvents.process_pid, ProcessEvents.process_name))).all()
        for ppid, name, _ in rows:
            parents.setdefault(ppid, name)
    for p in procs:
        timeline.append(_proc_event(p, parents.get(p.process_ppid)))
    users = {p.process_user for p in procs if p.process_user}
    pids = {p.process_pid for p in procs if p.process_pid} | ({pid} if pid else set())

    net = await _network_rows(db, since, agent_name, process_name, pid)
    for r in net:
        timeline.append(_net_event(r))
        if r.process_user:
            users.add(r.process_user)
    dropped = await _dropped(db, since, agent_name, process_name)
    network = await network_table(db, net, dropped)

    # file telemetry carries no process: same agent, same user, inside the activity window
    lo = min((x.timestamp for x in procs + net if x.timestamp), default=None)
    hi = max((x.timestamp for x in procs + net if x.timestamp), default=None)
    files = []
    if lo and hi:
        fcond = [FileEvents.agent_name == agent_name, FileEvents.timestamp >= lo - timedelta(minutes=5),
                 FileEvents.timestamp <= hi + timedelta(minutes=5)]
        if users:
            fcond.append(or_(FileEvents.user_name.in_(sorted(users)), FileEvents.user_name.is_(None)))
        frows = (await db.execute(select(FileEvents).where(*fcond)
                                  .order_by(FileEvents.timestamp.desc()).limit(MAX_ROWS))).scalars().all()
        for f in frows:
            e = _file_event(f, "same agent and user during this process's activity — file telemetry carries no process id")
            timeline.append(e); files.append(e)

    auth = []
    if users:
        arows = (await db.execute(select(AuthEvents).where(AuthEvents.agent_name == agent_name, AuthEvents.timestamp >= since,
                                                           AuthEvents.username.in_(sorted(users)))
                                  .order_by(AuthEvents.timestamp.desc()).limit(100))).scalars().all()
        for a in arows:
            e = _ev(a.timestamp, "auth", f"{a.action} {a.outcome} {a.username or ''}", a.agent_name, user=a.username,
                    action=a.action, outcome=a.outcome, source_ip=a.auth_source_ip, method=a.auth_method,
                    reason=a.auth_failure_reason, sudo=a.auth_sudo_command)
            timeline.append(e); auth.append(e)

    agent_ips = await _agent_ips(db, agent_name)
    waf = []
    if agent_ips:
        wrows = (await db.execute(select(WafEvents).where(WafEvents.src_ip.in_(agent_ips), WafEvents.timestamp >= since)
                                  .order_by(WafEvents.timestamp.desc()).limit(100))).scalars().all()
        for w in wrows:
            e = _ev(w.timestamp, "waf", f"WAF {w.action} {w.rule_kind} {w.method or ''} {w.path or ''}", agent_name,
                    hostname=w.hostname, rule_kind=w.rule_kind, action=w.action, path=w.path, src_ip=w.src_ip,
                    severity=w.severity, status_code=w.status_code, note="from this agent's address")
            timeline.append(e); waf.append(e)

    # enforcement: software block events + firewall drops for this process
    scond = [SoftwareBlockEvents.agent_name == agent_name, SoftwareBlockEvents.timestamp >= since]
    if process_name:
        scond.append(SoftwareBlockEvents.process_name == process_name)
    for s in (await db.execute(select(SoftwareBlockEvents).where(*scond)
                               .order_by(SoftwareBlockEvents.timestamp.desc()).limit(100))).scalars().all():
        timeline.append(_ev(s.timestamp, "block", f"software block: {s.action} {s.process_name or ''}", agent_name,
                            action=s.action, rule_id=s.rule_id, pid=s.process_pid, remote_ip=s.remote_ip,
                            remote_port=s.remote_port, detail=s.detail))
    icond = [IpBlockEvents.agent_name == agent_name, IpBlockEvents.timestamp >= since]
    if process_name:
        icond.append(IpBlockEvents.process_name == process_name)
    for i in (await db.execute(select(IpBlockEvents).where(*icond)
                               .order_by(IpBlockEvents.timestamp.desc()).limit(100))).scalars().all():
        timeline.append(_ev(i.timestamp, "block", f"firewall dropped {i.direction or ''} {i.remote_ip or ''} ×{i.attempts}", agent_name,
                            remote_ip=i.remote_ip, remote_port=i.remote_port, direction=i.direction, attempts=i.attempts,
                            block_ip=i.block_ip, pid=i.process_pid))

    # earlier response actions on this process
    acond = [ResponseActions.agent_name == agent_name, ResponseActions.ts >= since]
    for a in (await db.execute(select(ResponseActions).where(*acond).order_by(ResponseActions.ts.desc()).limit(100))).scalars().all():
        t = a.target or {}
        if process_name and t.get("process_name") not in (None, process_name) and t.get("pid") not in pids:
            continue
        timeline.append(_ev(a.ts, "action", f"{a.kind} by {a.actor}: {a.summary or a.result}", agent_name,
                            kind=a.kind, result=a.result, actor=a.actor, target=t, action_id=a.id))

    timeline.sort(key=lambda e: e["ts"] or "", reverse=True)
    first = min((e["ts"] for e in timeline if e["ts"]), default=None)
    last = max((e["ts"] for e in timeline if e["ts"]), default=None)
    latest = procs[0] if procs else None
    paths = sorted({p.process_executable for p in procs if p.process_executable} | {r.process_executable for r in net if r.process_executable})
    shas = sorted({p.process_sha256 for p in procs if p.process_sha256})
    # stored tree: parents (one level) + children (processes whose ppid is one of ours)
    children = []
    if pids:
        crows = (await db.execute(select(ProcessEvents.process_pid, ProcessEvents.process_name, ProcessEvents.process_executable,
                                         ProcessEvents.process_user, ProcessEvents.process_ppid, func.max(ProcessEvents.timestamp))
                                  .where(ProcessEvents.agent_name == agent_name, ProcessEvents.process_ppid.in_(pids),
                                         ProcessEvents.timestamp >= since)
                                  .group_by(ProcessEvents.process_pid, ProcessEvents.process_name, ProcessEvents.process_executable,
                                            ProcessEvents.process_user, ProcessEvents.process_ppid).limit(100))).all()
        children = [{"pid": c[0], "name": c[1], "path": c[2], "user": c[3], "ppid": c[4], "last_seen": _iso(c[5])} for c in crows]
    return {
        "header": {"agent_name": agent_name, "process_name": process_name or (latest.process_name if latest else None),
                   "pid": pid, "paths": paths, "sha256": shas,
                   "users": sorted(users), "first_seen": first, "last_seen": last, "events": len(timeline),
                   "cmdline": latest.process_command_line if latest else None,
                   "pids": sorted(pids), "agent_ips": agent_ips},
        "timeline": timeline, "network": network, "files": files, "auth": auth, "waf": waf,
        "stored_tree": {"parents": [{"pid": k, "name": v} for k, v in parents.items()], "children": children},
        "counts": _counts(timeline),
    }


def _counts(timeline: list[dict]) -> dict:
    c: dict[str, int] = {}
    for e in timeline:
        c[e["type"]] = c.get(e["type"], 0) + 1
    return c


async def ip_history(db, ip: str, hours: int) -> dict:
    """Everything the platform saw for one address: endpoint connections per agent/process,
    WAF hits, firewall verdicts, files changed on the involved agents."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    timeline: list[dict] = []
    net = await _network_rows(db, since, None, ip=ip)
    for r in net:
        timeline.append(_net_event(r))
    dropped = await _dropped(db, since, None, ip=ip)
    network = await network_table(db, net, dropped)
    # the processes (per agent) that talked to it — the Kill / Trace targets
    procs: dict[tuple, dict] = {}
    for r in net:
        key = (r.agent_name, r.process_name or "unknown", r.process_executable)
        p = procs.setdefault(key, {"agent_name": r.agent_name, "process_name": r.process_name or "unknown",
                                   "process_executable": r.process_executable, "pid": r.process_pid, "user": r.process_user,
                                   "events": 0, "first_seen": r.timestamp, "last_seen": r.timestamp, "denied": 0})
        p["events"] += 1
        if r.timestamp and r.timestamp > p["last_seen"]:
            p["last_seen"], p["pid"] = r.timestamp, r.process_pid or p["pid"]
        if r.timestamp and r.timestamp < p["first_seen"]:
            p["first_seen"] = r.timestamp
    for (agent, _rip, _d), n in dropped.items():
        for p in procs.values():
            if p["agent_name"] == agent:
                p["denied"] += n
    processes = sorted(({**p, "first_seen": _iso(p["first_seen"]), "last_seen": _iso(p["last_seen"])} for p in procs.values()),
                       key=lambda x: -x["events"])
    agents = sorted({p["agent_name"] for p in processes if p["agent_name"]})
    waf = []
    for w in (await db.execute(select(WafEvents).where(WafEvents.src_ip == ip, WafEvents.timestamp >= since)
                               .order_by(WafEvents.timestamp.desc()).limit(MAX_ROWS))).scalars().all():
        e = _ev(w.timestamp, "waf", f"WAF {w.action} {w.rule_kind} {w.method or ''} {w.path or ''}", None,
                hostname=w.hostname, rule_kind=w.rule_kind, action=w.action, path=w.path, src_ip=w.src_ip,
                severity=w.severity, status_code=w.status_code, user_agent=w.user_agent)
        timeline.append(e); waf.append(e)
    for f in (await db.execute(select(FirewallEvents).where(FirewallEvents.timestamp >= since,
                                                            or_(FirewallEvents.src_ip == ip, FirewallEvents.dst_ip == ip))
                               .order_by(FirewallEvents.timestamp.desc()).limit(MAX_ROWS))).scalars().all():
        timeline.append(_ev(f.timestamp, "firewall", f"firewall {f.action or '?'} {f.src_ip or ''}:{f.src_port or ''} → {f.dst_ip or ''}:{f.dst_port or ''}", None,
                            device=f.device_name or f.source_ip, action=f.action, src_ip=f.src_ip, dst_ip=f.dst_ip,
                            dst_port=f.dst_port))
    files = []
    lo = min((r.timestamp for r in net if r.timestamp), default=None)
    hi = max((r.timestamp for r in net if r.timestamp), default=None)
    if agents and lo and hi:
        frows = (await db.execute(select(FileEvents).where(FileEvents.agent_name.in_(agents),
                                                           FileEvents.timestamp >= lo - timedelta(minutes=5),
                                                           FileEvents.timestamp <= hi + timedelta(minutes=5))
                                  .order_by(FileEvents.timestamp.desc()).limit(MAX_ROWS))).scalars().all()
        for f in frows:
            e = _file_event(f, "changed on an involved agent during the connection window")
            timeline.append(e); files.append(e)
    for i in (await db.execute(select(IpBlockEvents).where(IpBlockEvents.remote_ip == ip, IpBlockEvents.timestamp >= since)
                               .order_by(IpBlockEvents.timestamp.desc()).limit(100))).scalars().all():
        timeline.append(_ev(i.timestamp, "block", f"firewall dropped {i.direction or ''} {i.process_name or ''} ×{i.attempts}", i.agent_name,
                            remote_ip=i.remote_ip, remote_port=i.remote_port, direction=i.direction, attempts=i.attempts,
                            process_name=i.process_name, pid=i.process_pid))
    for a in (await db.execute(select(ResponseActions).where(ResponseActions.ts >= since)
                               .order_by(ResponseActions.ts.desc()).limit(200))).scalars().all():
        if (a.target or {}).get("ip") == ip:
            timeline.append(_ev(a.ts, "action", f"{a.kind} by {a.actor}: {a.summary or a.result}", a.agent_name,
                                kind=a.kind, result=a.result, actor=a.actor, target=a.target, action_id=a.id))
    timeline.sort(key=lambda e: e["ts"] or "", reverse=True)
    from xdr.geo import locate_many
    geo = (await locate_many([ip])).get(ip) or {}
    cov = eb.Matcher(await eb.active_rows(db)).match(ip)
    return {
        "header": {"ip": ip, "country": geo.get("country"), "city": geo.get("city"), "agents": agents,
                   "first_seen": min((e["ts"] for e in timeline if e["ts"]), default=None),
                   "last_seen": max((e["ts"] for e in timeline if e["ts"]), default=None), "events": len(timeline),
                   "blocked": ({"entry": cov.ip, "direction": eb.row_direction(cov), "scope_label": eb.scope_label(cov)}
                               if cov is not None else None)},
        "timeline": timeline, "network": network, "files": files, "waf": waf, "processes": processes,
        "counts": _counts(timeline),
    }


def merge_live(data: dict, live: Optional[dict]) -> dict:
    """Fold the agent's snapshot into the history: live connections / files / tree as
    'now' events at the top of the timeline, and the tabs' live parts."""
    data["snapshot"] = live
    if not live or not live.get("instances"):
        return data
    now = datetime.now(timezone.utc)
    for inst in live["instances"]:
        if inst.get("error"):
            continue
        pid = inst.get("pid")
        data["timeline"].insert(0, _ev(now, "process", f"live: {inst.get('name')} (pid {pid}) is running as {inst.get('user')}",
                                       data["header"].get("agent_name"), pid=pid, path=inst.get("path"), cmdline=inst.get("cmdline"),
                                       user=inst.get("user"), started_at=inst.get("started_at"), cpu=inst.get("cpu_percent"),
                                       memory_mb=inst.get("memory_rss_mb"), sha256=inst.get("sha256"), live=True))
        for c in inst.get("connections") or []:
            if c.get("remote_ip"):
                names = (inst.get("dns") or {}).get(c["remote_ip"]) or []
                data["timeline"].insert(1, _ev(now, "network", f"live {c.get('transport')} {c.get('state') or ''} → {c['remote_ip']}:{c.get('remote_port')}"
                                               + (f" ({', '.join(names)})" if names else ""), data["header"].get("agent_name"),
                                               pid=pid, remote_ip=c["remote_ip"], remote_port=c.get("remote_port"), state=c.get("state"),
                                               transport=c.get("transport"), dns_names=names or None, live=True))
        for s in inst.get("samples") or []:
            at = s.get("at")
            for c in s.get("connections_added") or []:
                data["timeline"].insert(0, _ev(at, "network", f"opened {c.get('transport')} → {c.get('remote_ip')}:{c.get('remote_port')}",
                                               data["header"].get("agent_name"), pid=pid, remote_ip=c.get("remote_ip"), remote_port=c.get("remote_port"), live=True))
            for c in s.get("connections_closed") or []:
                data["timeline"].insert(0, _ev(at, "network", f"closed {c.get('transport')} → {c.get('remote_ip')}:{c.get('remote_port')}",
                                               data["header"].get("agent_name"), pid=pid, remote_ip=c.get("remote_ip"), remote_port=c.get("remote_port"), live=True))
            for f in s.get("files_opened") or []:
                data["timeline"].insert(0, _ev(at, "file", f"opened {f}", data["header"].get("agent_name"), pid=pid, path=f, action="opened", live=True))
            for f in s.get("files_closed") or []:
                data["timeline"].insert(0, _ev(at, "file", f"closed {f}", data["header"].get("agent_name"), pid=pid, path=f, action="closed", live=True))
            if s.get("exited"):
                data["timeline"].insert(0, _ev(at, "process", f"exited while being traced (pid {pid})", data["header"].get("agent_name"), pid=pid, live=True))
        # live remote addresses not yet in the stored network table
        known = {n["ip"] for n in data["network"]}
        for c in inst.get("connections") or []:
            rip = c.get("remote_ip")
            if rip and rip not in known:
                known.add(rip)
                data["network"].append({"ip": rip, "hits": 0, "bytes_out": 0, "bytes_in": 0, "denied": 0,
                                        "ports": [c.get("remote_port")] if c.get("remote_port") else [], "processes": [inst.get("name")],
                                        "agents": [data["header"].get("agent_name")], "directions": ["live"], "country": None, "city": None,
                                        "first_seen": None, "last_seen": _iso(now), "blocked": None, "live": True,
                                        "dns_names": (inst.get("dns") or {}).get(rip) or []})
        for n in data["network"]:
            names = (inst.get("dns") or {}).get(n["ip"])
            if names:
                n["dns_names"] = names
    data["timeline"].sort(key=lambda e: e["ts"] or "", reverse=True)
    data["counts"] = _counts(data["timeline"])
    h = data["header"]
    first = live["instances"][0]
    if not first.get("error"):
        h.update({"live_pid": first.get("pid"), "live_user": first.get("user"), "live_path": first.get("path"),
                  "live_started_at": first.get("started_at"), "live_cmdline": first.get("cmdline"),
                  "live_create_time": first.get("create_time"), "live_sha256": first.get("sha256")})
        if not h.get("process_name"):
            h["process_name"] = first.get("name")
    return data


async def trace(db: AsyncSession, *, actor: str, agent_name: Optional[str], process_name: Optional[str], pid: Optional[int],
                create_time, ip: Optional[str], seconds: int, hours: int, live: bool, mqtt_request) -> ResponseTraces:
    """Run the live trace (when asked and possible), merge with history, save. Never raises for an
    offline agent — the trace is then history only with `live_error`."""
    live_data, live_error = None, None
    if ip and not agent_name:
        data = await ip_history(db, ip, hours)
        kind = "ip"
        live_error = "an address has no live part — trace one of the processes below for a live snapshot"
    else:
        data = await process_history(db, agent_name, process_name, pid, hours)
        kind = "process"
        if live:
            args = {"seconds": seconds}
            if pid:
                args["pid"] = pid
                if create_time:
                    args["create_time"] = create_time
            elif process_name:
                args["process_name"] = process_name
            else:
                live, live_error = False, "give a pid or a process name for a live snapshot"
            if live:
                try:
                    reply = await mqtt_request(agent_name, "trace_process", args, timeout=seconds + TRACE_EXTRA_TIMEOUT)
                except Exception as e:                                     # noqa: BLE001 — MQTT down: history only
                    reply, live_error = None, f"MQTT error: {e}"
                res = _unwrap(reply)
                if res is None:
                    live_error = live_error or "the agent did not answer (offline, paused, or older than 9.1)"
                elif res.get("success") is False:
                    live_error = res.get("error") or "the agent refused the trace"
                    if "unsupported" in str(live_error).lower():
                        live_error = "the agent is older than 9.1 — update it for live traces"
                else:
                    live_data = res
        else:
            live_error = "live snapshot not requested"
    data = merge_live(data, live_data)
    data["live_error"] = live_error
    row = ResponseTraces(created_by=actor, kind=kind, agent_name=agent_name,
                         process_name=(data["header"].get("process_name") or process_name) if kind == "process" else None,
                         pid=pid or data["header"].get("live_pid"), ip=ip if kind == "ip" else None, hours=hours,
                         live=live_data is not None, live_error=live_error, data=data)
    db.add(row)
    await db.flush()
    target = {"ip": ip} if kind == "ip" else {"process_name": row.process_name, "pid": row.pid, "create_time": create_time}
    await record(db, kind="trace", agent_name=agent_name, actor=actor, target=target, reason=None,
                 result="ok" if live_data is not None else ("partial" if kind == "process" else "ok"),
                 summary=(f"{len(data['timeline'])} events" + (" · live snapshot" if live_data is not None else f" · {live_error}")),
                 detail={"events": len(data["timeline"]), "counts": data["counts"]}, trace_id=row.id)
    return row


def trace_json(t: ResponseTraces) -> dict:
    return {"id": t.id, "created_at": _iso(t.created_at), "created_by": t.created_by, "kind": t.kind,
            "agent_name": t.agent_name, "process_name": t.process_name, "pid": t.pid, "ip": t.ip, "hours": t.hours,
            "live": t.live, "live_error": t.live_error, **(t.data or {})}


# ── file drill-down (SIEM) ───────────────────────────────────────────────
async def file_drilldown(db, path: Optional[str], sha256: Optional[str], agent_name: Optional[str], hours: int) -> dict:
    """One file (by path and/or sha256) across the fleet: which agents have it, who wrote /
    ran it, its event timeline, matching software blocks. `threat_verdict` is left for the
    threat area (present in the response only when its table exists)."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    sha = (sha256 or "").strip().lower() or None
    fcond = [FileEvents.timestamp >= since]
    pcond = [ProcessEvents.timestamp >= since]
    ors_f, ors_p = [], []
    if path:
        ors_f.append(FileEvents.file_path == path)
        ors_p.append(ProcessEvents.process_executable == path)
    if sha:
        ors_f.append(func.lower(FileEvents.file_sha256) == sha)
        ors_p.append(func.lower(ProcessEvents.process_sha256) == sha)
    fcond.append(or_(*ors_f)); pcond.append(or_(*ors_p))
    if agent_name:
        fcond.append(FileEvents.agent_name == agent_name); pcond.append(ProcessEvents.agent_name == agent_name)
    frows = (await db.execute(select(FileEvents).where(*fcond).order_by(FileEvents.timestamp.desc()).limit(MAX_ROWS))).scalars().all()
    prows = (await db.execute(select(ProcessEvents).where(*pcond).order_by(ProcessEvents.timestamp.desc()).limit(MAX_ROWS))).scalars().all()
    timeline = [_file_event(f) for f in frows] + [_proc_event(p) for p in prows]
    timeline.sort(key=lambda e: e["ts"] or "", reverse=True)
    agents: dict[str, dict] = {}
    for f in frows:
        a = agents.setdefault(f.agent_name, {"agent_name": f.agent_name, "file_events": 0, "runs": 0, "writers": set(), "runners": set(),
                                             "paths": set(), "sha256": set(), "last_seen": f.timestamp})
        a["file_events"] += 1
        if f.user_name:
            a["writers"].add(f.user_name)
        if f.file_path:
            a["paths"].add(f.file_path)
        if f.file_sha256:
            a["sha256"].add(f.file_sha256.lower())
        if f.timestamp and f.timestamp > a["last_seen"]:
            a["last_seen"] = f.timestamp
    for p in prows:
        a = agents.setdefault(p.agent_name, {"agent_name": p.agent_name, "file_events": 0, "runs": 0, "writers": set(), "runners": set(),
                                             "paths": set(), "sha256": set(), "last_seen": p.timestamp})
        a["runs"] += 1
        if p.process_user:
            a["runners"].add(p.process_user)
        if p.process_executable:
            a["paths"].add(p.process_executable)
        if p.process_sha256:
            a["sha256"].add(p.process_sha256.lower())
        if p.timestamp and p.timestamp > a["last_seen"]:
            a["last_seen"] = p.timestamp
    paths = sorted({x for a in agents.values() for x in a["paths"]})
    shas = sorted({x for a in agents.values() for x in a["sha256"]})
    names = sorted({p.process_name for p in prows if p.process_name})
    name = names[0] if names else (sb.base_name(path) if path else None)
    rules = [sb.row_json(r) for r in await sb.live_rules(db)
             if any(sb.rule_matches(r, name or "", pth, s) for pth in (paths or [path]) for s in (shas or [sha]))]
    out = {
        "path": path, "sha256": sha, "name": name, "hours": hours, "paths": paths, "sha256s": shas, "process_names": names,
        "agents": sorted(({**a, "writers": sorted(a["writers"]), "runners": sorted(a["runners"]), "paths": sorted(a["paths"]),
                           "sha256": sorted(a["sha256"]), "last_seen": _iso(a["last_seen"])} for a in agents.values()),
                         key=lambda x: x["last_seen"] or "", reverse=True),
        "timeline": timeline, "counts": _counts(timeline), "software_blocks": rules,
        "safety": sb.safety(name or "", paths[0] if paths else path),
        "first_seen": min((e["ts"] for e in timeline if e["ts"]), default=None),
        "last_seen": max((e["ts"] for e in timeline if e["ts"]), default=None),
    }
    verdict = await _threat_verdict(db, sha, path)
    if verdict is not None:
        out["threat_verdict"] = verdict
    return out


async def _threat_verdict(db, sha: Optional[str], path: Optional[str]):
    """The threat area (v9.1) owns indicators / verdicts; read them only when its table exists."""
    try:
        from sqlalchemy import text
        if not sha:
            return None
        r = await db.execute(text("SELECT to_jsonb(t) FROM threat_verdicts t WHERE lower(t.sha256) = :s ORDER BY t.id DESC LIMIT 1"),
                             {"s": sha})
        row = r.first()
        return row[0] if row else None
    except Exception:                                                  # noqa: BLE001 — table not there yet
        await db.rollback()
        return None


# ── agent process list (full view) ───────────────────────────────────────
async def agent_processes(db, agent_name: str, hours: int, limit: int = 200) -> list[dict]:
    """The processes seen on one agent in the window: one row per (name, path, pid, user) with
    the latest event and counts — the Kill / Trace targets of the agent page."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    rows = (await db.execute(
        select(ProcessEvents.process_name, ProcessEvents.process_executable, ProcessEvents.process_pid, ProcessEvents.process_user,
               ProcessEvents.process_sha256, func.count(), func.max(ProcessEvents.timestamp), func.min(ProcessEvents.timestamp),
               func.max(ProcessEvents.process_start_time))
        .where(ProcessEvents.agent_name == agent_name, ProcessEvents.timestamp >= since)
        .group_by(ProcessEvents.process_name, ProcessEvents.process_executable, ProcessEvents.process_pid, ProcessEvents.process_user,
                  ProcessEvents.process_sha256)
        .order_by(func.max(ProcessEvents.timestamp).desc()).limit(limit))).all()
    # last action per (pid, name) tells whether telemetry saw it stop
    stops = {}
    if rows:
        last = (await db.execute(
            select(ProcessEvents.process_pid, ProcessEvents.process_name, ProcessEvents.action, ProcessEvents.timestamp)
            .where(ProcessEvents.agent_name == agent_name, ProcessEvents.timestamp >= since,
                   ProcessEvents.process_pid.in_({r[2] for r in rows if r[2]}))
            .order_by(ProcessEvents.timestamp.desc()).limit(2000))).all()
        for pid, name, action, ts in last:
            stops.setdefault((pid, name), action)
    return [{"process_name": r[0], "process_executable": r[1], "pid": r[2], "user": r[3], "sha256": r[4], "events": int(r[5]),
             "last_seen": _iso(r[6]), "first_seen": _iso(r[7]), "started_at": _iso(r[8]),
             "create_time": (r[8].timestamp() if r[8] else None),       # for kill_process's reused-pid check
             "last_action": stops.get((r[2], r[0]))} for r in rows]
