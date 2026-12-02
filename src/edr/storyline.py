"""v9.19.0 - storyline: one picture of an alert - the process behind it, that process's tree, what it did on the
network and the files, and the response actions taken. Reads existing tables only; adds none.
"""
import re
from datetime import timedelta, timezone
from typing import Optional

from sqlalchemy import or_, select

from models.edr_model import IsolationState, QuarantinedFiles
from models.event_model import FileEvents, NetworkEvents, ProcessEvents
from models.response_model import ResponseActions
from models.security_alert_model import SecurityAlerts

UTC = timezone.utc
PAD = timedelta(minutes=30)          # look this far around the alert window for related activity
MAX = 200


def _iso(t):
    return t.isoformat() if t else None


def _pid_in(entity: Optional[str]) -> Optional[int]:
    m = re.search(r"\bpid[ :=]*(\d{1,7})\b", entity or "", re.I) or re.search(r"\((\d{1,7})\)", entity or "")
    return int(m.group(1)) if m else None


def _names_in(entity: Optional[str]) -> list[str]:
    return list({w for w in re.findall(r"[\w.\-]+\.(?:exe|dll|sh|py|ps1|bin)\b", entity or "", re.I)})


async def build(db, alert_id: int) -> Optional[dict]:
    alert = await db.get(SecurityAlerts, alert_id)
    if alert is None:
        return None
    t0 = (alert.first_seen or alert.created_at)
    t1 = (alert.last_seen or alert.created_at)
    since, until = t0 - PAD, t1 + PAD
    agent = alert.agent_name
    pid = _pid_in(alert.entity)
    names = _names_in(alert.entity)
    # ── the process(es) behind the alert ──
    P = ProcessEvents
    conds = []
    if pid is not None:
        conds.append(P.process_pid == pid)
    if names:
        conds.append(or_(*[P.process_name.ilike(n) for n in names]))
    if alert.entity and not pid and not names:
        conds.append(P.process_name.ilike(alert.entity[:120]))
    procs = []
    if agent and conds:
        rows = (await db.execute(select(P).where(P.agent_name == agent, P.timestamp >= since, P.timestamp < until, or_(*conds))
                                 .order_by(P.timestamp.desc()).limit(50))).scalars().all()
        procs = [_proc(p) for p in rows]
    root = procs[0] if procs else None
    root_pid = root["pid"] if root else pid

    # ── the tree: parent chain + children, by ppid within the window ──
    tree = {"parents": [], "process": root, "children": []}
    if agent and root_pid:
        kids = (await db.execute(select(P).where(P.agent_name == agent, P.process_ppid == root_pid, P.timestamp >= since, P.timestamp < until)
                                 .order_by(P.timestamp).limit(60))).scalars().all()
        tree["children"] = _dedup([_proc(k) for k in kids])
        ppid = root.get("ppid") if root else None
        seen = set()
        while ppid and ppid not in seen and len(tree["parents"]) < 12:
            seen.add(ppid)
            par = (await db.execute(select(P).where(P.agent_name == agent, P.process_pid == ppid, P.timestamp < until)
                                    .order_by(P.timestamp.desc()).limit(1))).scalars().first()
            if par is None:
                break
            tree["parents"].insert(0, _proc(par))
            ppid = par.process_ppid

    # ── what the process did: network + files in the window ──
    net, files = [], []
    if agent:
        nq = select(NetworkEvents).where(NetworkEvents.agent_name == agent, NetworkEvents.timestamp >= since, NetworkEvents.timestamp < until)
        fq = select(FileEvents).where(FileEvents.agent_name == agent, FileEvents.timestamp >= since, FileEvents.timestamp < until)
        if root_pid:
            nq = nq.where(NetworkEvents.process_pid == root_pid)
        elif names:
            nq = nq.where(or_(*[NetworkEvents.process_name.ilike(n) for n in names]))
        net = [_net(n) for n in (await db.execute(nq.order_by(NetworkEvents.timestamp.desc()).limit(MAX))).scalars().all()]
        # FileEvents carry no pid, so files cannot be tied to the process exactly. Show the host's file activity in
        # the window, the notable ones first (an IOC hit, an anomaly, or one whose name matches the alert), so the
        # file the process dropped or changed is surfaced without a false claim that it is pid-linked.
        rows = (await db.execute(fq.order_by(FileEvents.timestamp.desc()).limit(MAX))).scalars().all()
        rows.sort(key=lambda f: (bool(f.ioc_match) or bool(f.anomaly), (f.risk_score or 0),
                                 any((f.file_name or "").lower() == n.lower().strip("%") or n.strip("%").lower() in (f.file_path or "").lower() for n in names)), reverse=True)
        files = [_file(f) for f in rows[:60]]

    # ── the response taken on this machine around the alert ──
    responses = []
    if agent:
        ra = (await db.execute(select(ResponseActions).where(ResponseActions.agent_name == agent, ResponseActions.ts >= since,
                                                             ResponseActions.ts < until + PAD).order_by(ResponseActions.ts.desc()).limit(50))).scalars().all()
        responses = [{"ts": _iso(r.ts), "kind": r.kind, "actor": r.actor, "result": r.result, "summary": r.summary, "label": r.target_label} for r in ra]
    iso = (await db.execute(select(IsolationState).where(IsolationState.agent_name == agent))).scalars().first() if agent else None
    quar = (await db.execute(select(QuarantinedFiles).where(QuarantinedFiles.from_alert_id == alert_id))).scalars().all()

    # ── a single time-ordered trail ──
    timeline = []
    timeline.append({"ts": _iso(t0), "kind": "alert", "text": f"{alert.rule_id}: {alert.detail or alert.entity or ''}"})
    for p in procs:
        timeline.append({"ts": p["start_time"] or p["ts"], "kind": "process", "text": f"{p['name']} (pid {p['pid']}) — {p['command_line'] or ''}"})
    for n in net[:40]:
        timeline.append({"ts": n["ts"], "kind": "network", "text": f"{n['direction'] or ''} {n['dst_ip'] or ''}:{n['dst_port'] or ''} {n['dns_query'] or ''}".strip()})
    for f in files[:40]:
        timeline.append({"ts": f["ts"], "kind": "file", "text": f"{f['action'] or ''} {f['path'] or ''}".strip()})
    for r in responses:
        timeline.append({"ts": r["ts"], "kind": "response", "text": f"{r['kind']}: {r['summary'] or r['label'] or ''} (by {r['actor'] or 'system'})"})
    timeline = sorted([e for e in timeline if e["ts"]], key=lambda e: e["ts"])

    return {
        "alert": {"id": alert.id, "rule_id": alert.rule_id, "category": alert.category, "severity": alert.severity,
                  "agent_name": agent, "entity": alert.entity, "detail": alert.detail, "technique": alert.technique,
                  "first_seen": _iso(t0), "last_seen": _iso(t1), "status": alert.status, "event_count": alert.event_count},
        "matched": {"pid": root_pid, "names": names, "found_process": root is not None, "process_count": len(procs)},
        "tree": tree, "network": net, "files": files, "responses": responses,
        "isolation": {"isolated": bool(iso.isolated), "last_result": iso.last_result} if iso else {"isolated": False},
        "quarantined": [{"file_name": q.file_name, "status": q.status, "sha256": q.sha256} for q in quar],
        "timeline": timeline, "window": {"from": _iso(since), "to": _iso(until)},
    }


def _proc(p: ProcessEvents) -> dict:
    return {"id": p.id, "ts": _iso(p.timestamp), "pid": p.process_pid, "ppid": p.process_ppid, "name": p.process_name,
            "executable": p.process_executable, "command_line": p.process_command_line, "user": p.process_user,
            "sha256": p.process_sha256, "start_time": _iso(p.process_start_time), "risk_score": p.risk_score,
            "ioc_match": p.ioc_match, "technique": p.mitre_technique, "severity": p.severity}


def _dedup(items: list) -> list:
    seen, out = set(), []
    for it in items:
        k = (it.get("pid"), it.get("name"))
        if k not in seen:
            seen.add(k)
            out.append(it)
    return out


def _net(n: NetworkEvents) -> dict:
    return {"id": n.id, "ts": _iso(n.timestamp), "direction": n.network_direction, "transport": n.network_transport,
            "dst_ip": n.network_dst_ip, "dst_port": n.network_dst_port, "src_ip": n.network_src_ip,
            "dns_query": n.network_dns_query, "process_name": n.process_name, "ioc_match": n.ioc_match, "risk_score": n.risk_score}


def _file(f: FileEvents) -> dict:
    return {"id": f.id, "ts": _iso(f.timestamp), "action": f.action, "path": f.file_path, "name": f.file_name,
            "sha256": f.file_sha256, "owner": f.file_owner, "ioc_match": f.ioc_match, "risk_score": f.risk_score}
