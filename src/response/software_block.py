"""
response/software_block.py — block a program on the endpoints (v8.8).

A software block names an executable by sha256 (preferred: survives renames
and copies) and/or path, and says what to stop:

  block_network   its connections — all of them, or only to some addresses
                  (an IP, or the IPs seen for a country), in a direction
  block_run       running it at all

The rules travel to the agents inside the same `ip_block` command as the IP
blocklist (`software` key, same hash, same per-agent scope logic), and the
agent (agent/collectors/software_block.py) enforces them:

  Windows  network: Windows Firewall per-program rules (program=<exe path>)
           run:     kills running instances and terminates new ones on start
                    (sha256/path watcher); with block_by_name also the Image
                    File Execution Options "Debugger" redirect for the image
                    name, which stops every start by that FILE NAME
  Linux    network: no per-program firewall match exists — "only these
                    addresses" drops those addresses for the whole machine,
                    "all traffic" terminates the program when it opens a
                    network connection
           run:     terminates it on start (sha256/path); optionally removes
                    the execute bit (explicit opt-in, restored on unblock)

Safety: the agent itself is never blocked; system-critical programs and
anything under the Windows system folders are refused unless an admin
overrides it explicitly (allow_critical).

v9.1: a rule with a sha256 is also pushed to the antivirus connectors
(`av_fanout` → av/service.py: every enabled connector with push_blocks on
that can block a hash); releasing it asks them to remove the indicator.
"""
from __future__ import annotations

import ntpath
import posixpath
import re
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select, func, or_

from models.event_model import ProcessEvents, NetworkEvents
from models.response_model import SoftwareBlocks, SoftwareBlockEvents
from response import endpoint_block as eb

AGENT_NAMES = {"window_agent.exe", "sentinel-agent.exe", "linux_agent", "sentinel-agent", "guardlynx-agent",
               "guardlynx-agent.exe"}
CRITICAL_NAMES = {
    # Windows
    "explorer.exe", "svchost.exe", "csrss.exe", "lsass.exe", "winlogon.exe", "services.exe", "smss.exe",
    "wininit.exe", "lsaiso.exe", "dwm.exe", "logonui.exe", "userinit.exe", "fontdrvhost.exe", "sihost.exe",
    "taskhostw.exe", "conhost.exe", "msmpeng.exe", "system", "registry", "spoolsv.exe", "ntoskrnl.exe",
    # Linux
    "systemd", "init", "sshd", "systemd-journald", "systemd-logind", "systemd-udevd", "systemd-networkd",
    "systemd-resolved", "dbus-daemon", "dbus-broker", "networkmanager", "agetty", "login", "sudo", "su",
    "bash", "sh", "dash", "kthreadd", "auditd", "rsyslogd", "chronyd", "crond", "polkitd",
}
CRITICAL_PREFIXES = (r"c:\windows\system32" + "\\", r"c:\windows\syswow64" + "\\", r"c:\windows\winsxs" + "\\",
                     "/usr/lib/systemd/", "/lib/systemd/", "/sbin/init", "/usr/sbin/init", "/usr/sbin/sshd")
_SHA = re.compile(r"^[0-9a-fA-F]{64}$")


def base_name(path: Optional[str]) -> str:
    if not path:
        return ""
    p = str(path)
    return (ntpath.basename(p) if ("\\" in p or re.match(r"^[A-Za-z]:", p)) else posixpath.basename(p)).strip()


def safety(name: Optional[str], path: Optional[str]) -> dict:
    """{"agent": bool, "critical": [reasons]} — the agent itself is never blockable;
    critical programs need an explicit admin override."""
    n = (name or base_name(path) or "").strip().lower()
    p = (path or "").strip().lower()
    if re.match(r"^[a-z]:", p):
        p = p.replace("/", "\\")
    reasons = []
    is_agent = n in AGENT_NAMES or (p and base_name(p).lower() in AGENT_NAMES) or "\\sentinel-agent\\" in p
    if n in CRITICAL_NAMES or base_name(p).lower() in CRITICAL_NAMES:
        reasons.append(f"{n or base_name(p)} is a system-critical program — blocking it can make the machine unusable")
    for pre in CRITICAL_PREFIXES:
        if p.startswith(pre):
            reasons.append(f"{path} is under {pre.rstrip(chr(92)).rstrip('/')} (operating system files)")
            break
    return {"agent": bool(is_agent), "critical": reasons}


_FILE_NAME = re.compile(r"^[^\\/:*?\"<>|\x00-\x1f]{1,255}$")


def program_name(name: Optional[str]) -> Optional[str]:
    """A program FILE name (chrome.exe, firefox, AnyDesk.exe) — no folder — or None."""
    n = (name or "").strip().strip('"')
    return n if n and _FILE_NAME.match(n) and n not in (".", "..") else None


def validate_identity(sha256: Optional[str], path: Optional[str],
                      name: Optional[str] = None) -> tuple[Optional[str], Optional[str]]:
    """(sha256, path). A path without a folder ("chrome.exe") is a file NAME: it is returned as
    path=None and the rule matches by name. With neither sha256 nor path, `name` must be a program
    file name (the rule then matches every program of that name)."""
    sha = (sha256 or "").strip().lower() or None
    if sha and not _SHA.match(sha):
        raise ValueError("sha256 must be 64 hex characters")
    pth = (path or "").strip().strip('"') or None
    if pth and not re.search(r"[\\/]", pth):
        if not program_name(pth):
            raise ValueError(f"{pth!r} is not a program file name")
        pth = None
    if not sha and not pth and not program_name(name or (path or "")):
        raise ValueError("give the program's file name (e.g. chrome.exe), its sha256 and/or its full path")
    return sha, pth


def is_live(r: SoftwareBlocks, now: Optional[datetime] = None) -> bool:
    now = now or datetime.now(timezone.utc)
    return bool(r.active) and not (r.expires_at and r.expires_at <= now)


def payload(r: SoftwareBlocks) -> dict:
    """What the agent receives for one rule."""
    return {"id": r.id, "name": r.name, "sha256": r.sha256, "path": r.path,
            "network": ({"direction": r.net_direction or "both", "target": r.net_target or "all",
                         "ips": list(r.net_ips or [])} if r.block_network else None),
            "run": bool(r.block_run), "by_name": bool(r.block_by_name),
            "match_name": bool(getattr(r, "match_name", False)) or not (r.sha256 or r.path),
            "remove_exec_bit": bool(r.remove_exec_bit), "allow_critical": bool(r.allow_critical)}


async def live_rules(db) -> list[SoftwareBlocks]:
    now = datetime.now(timezone.utc)
    rows = (await db.execute(select(SoftwareBlocks).where(SoftwareBlocks.active.is_(True)))).scalars().all()
    return [r for r in rows if is_live(r, now)]


def describe(r: SoftwareBlocks) -> str:
    parts = []
    if r.block_run:
        parts.append("cannot run")
    if r.block_network:
        tgt = "all traffic" if (r.net_target or "all") == "all" else (r.net_label or f"{len(r.net_ips or [])} address(es)")
        d = r.net_direction or "both"
        parts.append(f"no {'' if d == 'both' else d + ' '}network ({tgt})")
    return ", ".join(parts) or "nothing"


def row_json(r: SoftwareBlocks) -> dict:
    return {"id": r.id, "name": r.name, "sha256": r.sha256, "path": r.path,
            "block_network": r.block_network, "net_direction": r.net_direction, "net_target": r.net_target,
            "net_ips": r.net_ips or [], "net_label": r.net_label, "block_run": r.block_run,
            "block_by_name": r.block_by_name, "remove_exec_bit": r.remove_exec_bit,
            "match_name": bool(getattr(r, "match_name", False)) or not (r.sha256 or r.path),
            "allow_critical": r.allow_critical, "scope": eb.row_scope(r), "scope_groups": r.scope_groups or [],
            "scope_agents": r.scope_agents or [], "scope_label": eb.scope_label(r), "reason": r.reason,
            "active": is_live(r), "expired": bool(r.active and r.expires_at and not is_live(r)),
            "expires_at": r.expires_at.isoformat() if r.expires_at else None,
            "created_by": r.created_by, "created_at": r.created_at.isoformat() if r.created_at else None,
            "released_at": r.released_at.isoformat() if r.released_at else None, "summary": describe(r)}


def _ident_conds(model, sha: Optional[str], path: Optional[str], name: Optional[str], match_name: bool = False):
    conds = []
    if sha and hasattr(model, "process_sha256"):
        conds.append(func.lower(model.process_sha256) == sha.lower())
    if path:
        conds.append(func.lower(model.process_executable) == path.lower())
    if (not conds or match_name) and name:
        conds.append(func.lower(model.process_name) == name.lower())
    return conds


async def impact(db, sha: Optional[str], path: Optional[str], name: Optional[str], scope: tuple,
                 hours: int = 24, match_name: bool = False) -> dict:
    """Where this program ran / talked recently, and how many of those agents the scope covers."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    agents = await eb.agent_index(db)
    in_scope = eb.agents_for_scope(scope[0], scope[1], scope[2], agents) if scope[0] != "none" else set()
    seen: dict[str, dict] = {}
    conds = _ident_conds(ProcessEvents, sha, path, name, match_name)
    if conds:
        for a, n, exe, s, last, cnt in (await db.execute(
                select(ProcessEvents.agent_name, ProcessEvents.process_name, ProcessEvents.process_executable,
                       ProcessEvents.process_sha256, func.max(ProcessEvents.timestamp), func.count())
                .where(ProcessEvents.timestamp >= since, or_(*conds))
                .group_by(ProcessEvents.agent_name, ProcessEvents.process_name, ProcessEvents.process_executable,
                          ProcessEvents.process_sha256))).all():
            x = seen.setdefault(a, {"agent_name": a, "process_events": 0, "connections": 0, "paths": set(),
                                    "sha256": set(), "last_seen": None})
            x["process_events"] += int(cnt)
            if exe:
                x["paths"].add(exe)
            if s:
                x["sha256"].add(s.lower())
            if last and (x["last_seen"] is None or last > x["last_seen"]):
                x["last_seen"] = last
    nconds = _ident_conds(NetworkEvents, None, path, name if (match_name or not path) else None, match_name)
    if sha and not path and not match_name:
        # network events carry no hash: use the paths the process events showed for it
        paths = sorted({p for v in seen.values() for p in v["paths"]})
        nconds = [func.lower(NetworkEvents.process_executable).in_([p.lower() for p in paths])] if paths else []
    if nconds:
        for a, cnt, last in (await db.execute(
                select(NetworkEvents.agent_name, func.count(), func.max(NetworkEvents.timestamp))
                .where(NetworkEvents.timestamp >= since, or_(*nconds))
                .group_by(NetworkEvents.agent_name))).all():
            x = seen.setdefault(a, {"agent_name": a, "process_events": 0, "connections": 0, "paths": set(),
                                    "sha256": set(), "last_seen": None})
            x["connections"] += int(cnt)
            if last and (x["last_seen"] is None or last > x["last_seen"]):
                x["last_seen"] = last
    rows = []
    for v in sorted(seen.values(), key=lambda v: v["agent_name"]):
        rows.append({**v, "paths": sorted(v["paths"])[:5], "sha256": sorted(v["sha256"])[:3],
                     "last_seen": v["last_seen"].isoformat() if v["last_seen"] else None,
                     "in_scope": v["agent_name"] in in_scope})
    return {"window_hours": hours, "agents_seen": len(rows), "agents_in_scope": len(in_scope),
            "running_in_scope": sum(1 for r in rows if r["in_scope"]), "agents": rows}


def agent_rule_status(agent: dict, st, rule: SoftwareBlocks, current_hash: str) -> dict:
    """One agent's enforcement of one software rule."""
    base = {"agent_name": agent["agent_name"], "host_name": agent.get("host_name"), "os": agent.get("os"),
            "online": agent.get("online"), "backend": st.backend if st else None}
    if not st or not st.reported_at:
        return {**base, "status": "pending" if agent.get("online") else "offline",
                "note": ("no report yet — the agent needs v8.8 (rebuild and redeploy)" if agent.get("online")
                         else "applies when the agent reconnects")}
    if st.applied_hash != current_hash:
        return {**base, "status": "pending" if agent.get("online") else "offline",
                "note": "the agent has not confirmed the latest policy yet" if agent.get("online")
                        else "applies when the agent reconnects"}
    d = (st.software or {}).get(str(rule.id))
    if not d:
        return {**base, "status": "pending", "note": "the agent's report does not list this rule yet"}
    out = {**base, "network": d.get("network"), "run": d.get("run"), "paths": d.get("paths") or [],
           "notes": d.get("notes") or [], "killed": d.get("killed", 0)}
    if d.get("error"):
        return {**out, "status": "error", "note": d["error"]}
    want_net, want_run = bool(rule.block_network), bool(rule.block_run)
    ok = (not want_net or d.get("network")) and (not want_run or d.get("run"))
    return {**out, "status": "enforced" if ok else "partial",
            "note": None if ok else "; ".join(d.get("notes") or []) or "not every part could be enforced"}


async def enforcement(db, rule: SoftwareBlocks, agents=None, st_map=None, rows=None, sw=None) -> list[dict]:
    agents = agents if agents is not None else await eb.agent_index(db)
    st_map = st_map if st_map is not None else await eb.states(db)
    rows = rows if rows is not None else await eb.active_rows(db)
    sw = sw if sw is not None else await live_rules(db)
    out = []
    if not is_live(rule):
        return out
    for a in agents:
        if not eb.row_applies(rule, a["agent_name"], a["group"]):
            continue
        eff = await eb.effective_list(db, a["agent_name"], rows=rows, agents=agents, software=sw)
        out.append(agent_rule_status(a, st_map.get(a["agent_name"]), rule, eff["hash"]))
    return out


async def events(db, rule_id: Optional[int] = None, since: Optional[datetime] = None, agent: Optional[str] = None,
                 limit: int = 200) -> list[dict]:
    stmt = select(SoftwareBlockEvents)
    if rule_id is not None:
        stmt = stmt.where(SoftwareBlockEvents.rule_id == rule_id)
    if since is not None:
        stmt = stmt.where(SoftwareBlockEvents.timestamp >= since)
    if agent:
        stmt = stmt.where(SoftwareBlockEvents.agent_name == agent)
    rows = (await db.execute(stmt.order_by(SoftwareBlockEvents.timestamp.desc()).limit(limit))).scalars().all()
    return [{"timestamp": e.timestamp.isoformat() if e.timestamp else None, "agent_name": e.agent_name,
             "rule_id": e.rule_id, "action": e.action, "process_name": e.process_name,
             "process_executable": e.process_executable, "process_sha256": e.process_sha256,
             "process_pid": e.process_pid, "user_name": e.user_name, "remote_ip": e.remote_ip,
             "remote_port": e.remote_port, "direction": e.direction, "attempts": e.attempts,
             "detail": e.detail} for e in rows]


def rule_matches(r: SoftwareBlocks, name: Optional[str], exe: Optional[str], sha: Optional[str]) -> bool:
    if r.sha256 and sha and r.sha256.lower() == str(sha).lower():
        return True
    if r.path and exe and r.path.lower() == str(exe).lower():
        return True
    if getattr(r, "match_name", False) or not (r.sha256 or r.path):
        want = (r.name or base_name(r.path) or "").lower()
        got = (base_name(exe) if exe else (name or "")).lower()
        if want and got == want:
            return True
    return False


def av_fanout(r: SoftwareBlocks, remove: bool = False) -> bool:
    """v9.1: push (or remove) the rule's sha256 at the antivirus connectors in the background.
    Rules without a hash (path / name only) have nothing an AV could block."""
    if not r.sha256:
        return False
    from av import service as av
    note = f"GuardLynx software block #{r.id}: {r.name}" + (f" — {r.reason}" if r.reason else "")
    return av.schedule("hash", r.sha256, note, remove=remove)


async def expire_sweep() -> int:
    """Rules past their expiry: mark them released and push the new lists."""
    from db.db import get_async_session
    now = datetime.now(timezone.utc)
    async with get_async_session() as db:
        rows = (await db.execute(select(SoftwareBlocks).where(SoftwareBlocks.active.is_(True),
                                                              SoftwareBlocks.expires_at.isnot(None),
                                                              SoftwareBlocks.expires_at <= now))).scalars().all()
        if not rows:
            return 0
        agents = await eb.agent_index(db)
        names: set[str] = set()
        for r in rows:
            names |= set(eb.agents_for_row(r, agents))
            r.active = False; r.released_at = now; r.released_by = "expiry"
        await db.commit()
    eb.schedule_push(names)
    for r in rows:
        av_fanout(r, remove=True)
    return len(rows)
