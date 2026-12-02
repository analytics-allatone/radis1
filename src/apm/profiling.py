"""APM code-level profiling (v9.6.2): which functions an application spends its time in.

The agent samples the call stacks of a running Java, Python, Node.js, PHP or .NET process
with the profiler of that runtime (agent/collectors/profiler) and hands the server *slices*:
a start, an end and folded stacks {"root;caller;...;leaf": samples}. Two modes, per
application, chosen in the console:

  on demand   an admin starts a session for 10 s .. 1 h (`start_session`); the loop below reads
              the agent's slices every few seconds until the session is done.
  always on   a row in apm_profile_targets; once a minute the loop sends each agent the list of
              its always-on applications (`apm_profile_pull`) and stores what it sampled since
              (by default 10 s of every minute at a low rate). The agent keeps no state: when the
              server stops asking, it stops profiling.

Everything a flame graph needs is computed here from the stored slices (pure functions:
`merge`, `tree`, `top_functions`, `timeline`), in milliseconds of thread time: a sample
counts for the sampling interval of the tool that took it.
"""
from __future__ import annotations

import asyncio
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from fastapi import HTTPException
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from models.agent_model import Agents
from models.apm_profile_model import ApmProfileSessions as S, ApmProfileSlices as L, ApmProfileTargets as T

LANGUAGES = ("java", "python", "nodejs", "php", "dotnet")
LANGUAGE_NAMES = {"java": "Java", "python": "Python", "nodejs": "Node.js", "php": "PHP", "dotnet": ".NET"}
AGENT_MIN = (9, 6, 2)                    # the first agent with the apm_profile_* commands
MIN_DURATION, MAX_DURATION = 10, 3600
MAX_ALWAYS_PER_AGENT = 12
LOOP_SECONDS = 5
PULL_SECONDS = 60                        # always-on: one pull per agent per minute
LOST_AFTER = timedelta(minutes=3)        # a running session whose agent stopped answering
KEEP_ALWAYS_DAYS = 14                    # always-on slices
KEEP_SESSION_DAYS = 90                   # on-demand sessions and their slices
MAX_NODES = 2500                         # flame graph nodes sent to the console
OTHER = "(other stacks)"
LEADER_LOCK = 0x6C79_6E78_0962           # advisory lock: one profiling loop per database
SEND: dict = {}                          # tests: SEND["fn"] = fake mqtt_request
STATS: dict = {"leader": False, "last_error": None, "last_pull": {}}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(d: Optional[datetime]) -> Optional[str]:
    return d.isoformat() if d else None


def agent_too_old(version: Optional[str]) -> bool:
    """True when the agent's reported version is older than 9.6.2 (unknown version: not judged)."""
    if not version:
        return False
    nums = re.findall(r"\d+", str(version))[:3]
    return bool(nums) and tuple(int(x) for x in nums) < AGENT_MIN


async def _send(agent: str, command: str, args: dict, timeout: float = 30.0) -> Optional[dict]:
    """The agent's result dict, or None when it did not answer."""
    fn = SEND.get("fn")
    if fn is None:
        from utils.mqtt_utils import mqtt_request as fn
    try:
        resp = await fn(agent_name=agent, command=command, args=args, timeout=timeout)
    except HTTPException:
        return None
    res = (resp or {}).get("result") if isinstance(resp, dict) else None
    return res if isinstance(res, dict) else None


def _unsupported(res: Optional[dict]) -> bool:
    return bool(res) and "unsupported command" in str(res.get("error") or "")


# ── pure: folded stacks → what the console draws ─────────────────────────────
def merge(slices: Iterable[dict]) -> tuple[dict, dict]:
    """Slices ({stacks, samples, interval_ms, seconds, tool}) → ({stack: milliseconds}, totals).
    A sample counts for its slice's sampling interval, so slices taken at different rates add up."""
    out: dict = {}
    tot = {"samples": 0, "ms": 0.0, "slices": 0, "seconds": 0.0, "tools": {}, "truncated": False}
    for s in slices:
        iv = float(s.get("interval_ms") or 0) or 10.0
        for k, n in (s.get("stacks") or {}).items():
            out[k] = out.get(k, 0.0) + n * iv
        tot["samples"] += int(s.get("samples") or 0)
        tot["ms"] += sum((s.get("stacks") or {}).values()) * iv
        tot["slices"] += 1
        tot["seconds"] += float(s.get("seconds") or 0)
        if s.get("tool"):
            tot["tools"][s["tool"]] = tot["tools"].get(s["tool"], 0) + 1
        tot["truncated"] = tot["truncated"] or bool(s.get("truncated"))
    return out, tot


def tree(stacks: dict, max_nodes: int = MAX_NODES) -> dict:
    """{name, value, self, children: [...]} with children sorted heaviest first. When the tree has
    more than `max_nodes` nodes the lightest ones are folded into one "(other stacks)" child per
    parent, so the total never changes."""
    root = {"name": "all", "value": 0.0, "self": 0.0, "c": {}}
    for k, v in stacks.items():
        node = root
        node["value"] += v
        for f in k.split(";"):
            ch = node["c"].get(f)
            if ch is None:
                ch = node["c"][f] = {"name": f, "value": 0.0, "self": 0.0, "c": {}}
            ch["value"] += v
            node = ch
        node["self"] += v

    # the value below which nodes are folded: the max_nodes-th heaviest node's value
    vals = []
    stack = [root]
    while stack:
        n = stack.pop()
        vals.append(n["value"])
        stack.extend(n["c"].values())
    cut = 0.0
    if len(vals) > max_nodes:
        vals.sort(reverse=True)
        cut = vals[max_nodes - 1]

    def out(n: dict) -> dict:
        kids, other = [], 0.0
        for ch in sorted(n["c"].values(), key=lambda x: (-x["value"], x["name"])):
            if cut and ch["value"] <= cut and ch["name"] != OTHER:
                other += ch["value"]
            else:
                kids.append(out(ch))
        if other:
            kids.append({"name": OTHER, "value": round(other, 1), "self": round(other, 1), "children": []})
        return {"name": n["name"], "value": round(n["value"], 1), "self": round(n["self"], 1), "children": kids}

    return out(root)


def top_functions(stacks: dict, limit: int = 100) -> list[dict]:
    """Per function: self time (it was the leaf) and total time (it was anywhere on the stack; counted
    once per stack, so recursion does not inflate it), heaviest self time first."""
    total = sum(stacks.values()) or 1.0
    self_ms: dict = {}
    tot_ms: dict = {}
    for k, v in stacks.items():
        fr = k.split(";")
        self_ms[fr[-1]] = self_ms.get(fr[-1], 0.0) + v
        for f in set(fr):
            tot_ms[f] = tot_ms.get(f, 0.0) + v
    rows = [{"name": f, "self_ms": round(self_ms.get(f, 0.0), 1), "total_ms": round(t, 1),
             "self_pct": round(100.0 * self_ms.get(f, 0.0) / total, 2), "total_pct": round(100.0 * t / total, 2)}
            for f, t in tot_ms.items()]
    rows.sort(key=lambda r: (-r["self_ms"], -r["total_ms"], r["name"]))
    return rows[:limit]


def timeline(slices: list[dict], points: int = 60) -> list[dict]:
    """Thread time per time bucket: how busy the application was over the range (one row per slice
    when there are few, otherwise merged into at most `points` buckets)."""
    rows = sorted(({"t": s["start"], "end": s["end"], "ms": sum((s.get("stacks") or {}).values()) * (float(s.get("interval_ms") or 0) or 10.0),
                    "seconds": float(s.get("seconds") or 0), "samples": int(s.get("samples") or 0)} for s in slices), key=lambda r: r["t"])
    if len(rows) > points:
        size = -(-len(rows) // points)
        merged = []
        for i in range(0, len(rows), size):
            grp = rows[i:i + size]
            merged.append({"t": grp[0]["t"], "end": grp[-1]["end"], "ms": sum(g["ms"] for g in grp),
                           "seconds": sum(g["seconds"] for g in grp), "samples": sum(g["samples"] for g in grp)})
        rows = merged
    for r in rows:
        # busy threads on average while the profiler was looking: 1.0 = one thread working the whole time
        r["busy"] = round(r["ms"] / 1000.0 / r["seconds"], 3) if r["seconds"] else None
        r["ms"] = round(r["ms"], 1)
        r["t"] = r["t"].isoformat() if isinstance(r["t"], datetime) else r["t"]
        r["end"] = r["end"].isoformat() if isinstance(r["end"], datetime) else r["end"]
    return rows


# ── views ────────────────────────────────────────────────────────────────────
def target_dict(t: T) -> dict:
    return {"id": t.id, "agent_name": t.agent_name, "key": t.key, "language": t.language, "label": t.label, "enabled": t.enabled,
            "hz": t.hz, "every_s": t.every_s, "slice_s": t.slice_s, "status": t.status if t.enabled else "off", "error": t.error,
            "hint": t.hint, "tool": t.tool, "last_pull_at": _iso(t.last_pull_at), "last_slice_at": _iso(t.last_slice_at),
            "created_by": t.created_by, "created_at": _iso(t.created_at), "updated_at": _iso(t.updated_at)}


def session_dict(s: S) -> dict:
    return {"id": s.id, "agent_name": s.agent_name, "key": s.key, "language": s.language, "label": s.label,
            "duration_s": s.duration_s, "hz": s.hz, "state": s.state, "progress": s.progress, "samples": int(s.samples or 0),
            "slices": s.slices, "tool": s.tool, "pids": s.pids or [], "notes": s.notes or [], "error": s.error, "hint": s.hint,
            "requested_by": s.requested_by, "created_at": _iso(s.created_at), "started_at": _iso(s.started_at),
            "finished_at": _iso(s.finished_at), "active": s.state in ("starting", "running")}


async def agents(db: AsyncSession) -> list[dict]:
    """Agents with their version and whether they can profile (9.6.2+)."""
    rows = (await db.execute(select(Agents).order_by(Agents.agent_name))).scalars().all()
    always = dict((await db.execute(select(T.agent_name, func.count()).where(T.enabled.is_(True)).group_by(T.agent_name))).all())
    return [{"agent_name": a.agent_name, "host_name": a.host_name, "os": a.os, "online": bool(a.is_active),
             "agent_version": a.agent_version, "too_old": agent_too_old(a.agent_version), "always_on": int(always.get(a.agent_name, 0))}
            for a in rows]


async def agent_targets(db: AsyncSession, agent: str) -> dict:
    """The applications the agent sees right now, joined with their always-on setting."""
    a = (await db.execute(select(Agents).where(Agents.agent_name == agent))).scalars().first()
    if a is None:
        raise HTTPException(404, "agent not found")
    if agent_too_old(a.agent_version):
        raise HTTPException(409, f"agent {agent} runs {a.agent_version}; code-level profiling needs agent 9.6.2 "
                                 "(Administration -> Agent updates)")
    res = await _send(agent, "apm_profile_targets", {"sample": 0.3}, timeout=30)
    if res is None:
        raise HTTPException(504, f"agent {agent} did not answer (is it online?)")
    if _unsupported(res):
        raise HTTPException(409, f"agent {agent} is older than 9.6.2 and cannot profile; update it under Administration -> Agent updates")
    if not res.get("success"):
        raise HTTPException(502, str(res.get("error") or "the agent could not list its applications"))
    conf = {t.key: t for t in (await db.execute(select(T).where(T.agent_name == agent))).scalars().all()}
    running = {s.key: s for s in (await db.execute(select(S).where(S.agent_name == agent, S.state.in_(("starting", "running"))))).scalars().all()}
    rows = []
    seen = set()
    for t in res.get("targets") or []:
        if t.get("language") not in LANGUAGES or not t.get("key"):
            continue
        seen.add(t["key"])
        c = conf.get(t["key"])
        rows.append({**t, "language_name": LANGUAGE_NAMES[t["language"]], "running": True,
                     "always": target_dict(c) if c else None,
                     "session": session_dict(running[t["key"]]) if t["key"] in running else None})
    for k, c in conf.items():                                 # configured but not running right now
        if k not in seen:
            rows.append({"key": k, "language": c.language, "label": c.label, "language_name": LANGUAGE_NAMES.get(c.language, c.language),
                         "pids": [], "processes": 0, "running": False, "tool": {"name": c.tool, "ready": None, "hint": ""},
                         "always": target_dict(c), "session": None})
    return {"agent_name": agent, "os": res.get("os"), "agent_version": a.agent_version, "targets": rows,
            "max_pids": res.get("max_pids"), "limits": {"min_duration_s": MIN_DURATION, "max_duration_s": MAX_DURATION,
                                                         "max_always": MAX_ALWAYS_PER_AGENT}}


# ── always on ────────────────────────────────────────────────────────────────
def _want(rows: list[T]) -> list[dict]:
    return [{"key": t.key, "hz": t.hz, "every_s": t.every_s, "slice_s": t.slice_s} for t in rows if t.enabled][:MAX_ALWAYS_PER_AGENT]


async def set_always(db: AsyncSession, agent: str, key: str, enabled: bool, hz: Optional[int], every_s: int, slice_s: int,
                     user: Optional[str]) -> T:
    lang, _, label = key.partition(":")
    if lang not in LANGUAGES or not label:
        raise HTTPException(400, "key must be <language>:<application> as listed for the agent")
    if slice_s > every_s * 0.8:
        raise HTTPException(400, "the slice must be at most 80 % of the interval (the profiler needs a pause)")
    a = (await db.execute(select(Agents).where(Agents.agent_name == agent))).scalars().first()
    if a is None:
        raise HTTPException(404, "agent not found")
    if enabled and agent_too_old(a.agent_version):
        raise HTTPException(409, f"agent {agent} runs {a.agent_version}; code-level profiling needs agent 9.6.2")
    t = (await db.execute(select(T).where(T.agent_name == agent, T.key == key))).scalars().first()
    if t is None:
        if enabled:
            n = (await db.execute(select(func.count()).select_from(T).where(T.agent_name == agent, T.enabled.is_(True)))).scalar() or 0
            if n >= MAX_ALWAYS_PER_AGENT:
                raise HTTPException(409, f"at most {MAX_ALWAYS_PER_AGENT} applications can be profiled all the time on one agent")
        t = T(agent_name=agent, key=key, language=lang, label=label[:280], created_by=user)
        db.add(t)
    t.enabled, t.hz, t.every_s, t.slice_s = enabled, hz, every_s, slice_s
    t.status = "waiting" if enabled else "off"
    if not enabled:
        t.error = t.hint = None
    await db.commit()
    await db.refresh(t)
    STATS["last_pull"].pop(agent, None)
    return t


async def delete_always(db: AsyncSession, tid: int) -> Optional[T]:
    t = await db.get(T, tid)
    if t is None:
        return None
    agent = t.agent_name
    await db.delete(t)
    await db.commit()
    STATS["last_pull"].pop(agent, None)
    return t


def _parse_ts(v) -> Optional[datetime]:
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _slice_row(agent: str, key: str, sl: dict, kind: str, session_id: Optional[str] = None, target_id: Optional[int] = None) -> Optional[L]:
    start, end = _parse_ts(sl.get("start")), _parse_ts(sl.get("end"))
    stacks = sl.get("stacks")
    if start is None or end is None or not isinstance(stacks, dict):
        return None
    clean = {}
    for k, n in list(stacks.items())[:5000]:
        try:
            n = int(n)
        except (TypeError, ValueError):
            continue
        if n > 0 and isinstance(k, str) and k:
            clean[k[:24000]] = n
    lang, _, label = key.partition(":")
    return L(agent_name=agent, key=key, language=str(sl.get("language") or lang)[:16], label=str(sl.get("label") or label)[:280],
             kind=kind, session_id=session_id, target_id=target_id, seq=int(sl.get("seq") or 0), start=start, end=end,
             seconds=float(sl.get("seconds") or 0), samples=int(sl.get("samples") or 0),
             interval_ms=float(sl.get("interval_ms") or 0) or None, tool=str(sl.get("tool") or "")[:40] or None,
             truncated=bool(sl.get("truncated")), notes=[str(x)[:300] for x in (sl.get("notes") or [])][:20], stacks=clean)


async def pull_agent(db: AsyncSession, agent: str) -> dict:
    """One always-on round with one agent: send the list, store the slices, record each target's state."""
    rows = (await db.execute(select(T).where(T.agent_name == agent))).scalars().all()
    on = [t for t in rows if t.enabled]
    after = {t.key: int(t.last_seq or 0) for t in on}
    stored = 0
    for _ in range(4):                                        # "more": the reply was cut at its size limit
        res = await _send(agent, "apm_profile_pull", {"targets": _want(rows), "after": after}, timeout=25)
        now = _now()
        if res is None or not res.get("success"):
            for t in on:
                t.status = "offline" if res is None else "error"
                t.error = ("the agent did not answer" if res is None else
                           "the agent is older than 9.6.2 and cannot profile" if _unsupported(res) else str(res.get("error") or "pull failed")[:500])
                t.hint = "Update the agent under Administration -> Agent updates." if _unsupported(res) else None
            await db.commit()
            return {"agent": agent, "ok": False, "stored": stored}
        by = {t.key: t for t in on}
        more = False
        for item in res.get("targets") or []:
            t = by.get(item.get("key"))
            if t is None:
                continue
            t.last_pull_at = now
            last = int(item.get("last_seq") or 0)
            if last < int(t.last_seq or 0):                   # the agent restarted: its numbering began again
                t.last_seq = 0
            for sl in item.get("slices") or []:
                row = _slice_row(agent, t.key, sl, "always", target_id=t.id)
                if row is not None and row.seq > int(t.last_seq or 0):
                    db.add(row)
                    stored += 1
                    t.last_seq = row.seq
                    t.last_slice_at = row.end
            after[t.key] = int(t.last_seq or 0)
            t.tool = item.get("tool") or t.tool
            if item.get("error"):
                t.status, t.error, t.hint = "error", str(item["error"])[:500], (str(item.get("hint") or "")[:600] or None)
            elif t.last_slice_at:
                t.status, t.error, t.hint = "ok", None, None
            else:
                t.status = "waiting"
            more = more or bool(item.get("more"))
        await db.commit()
        if not more:
            break
    return {"agent": agent, "ok": True, "stored": stored}


# ── on demand ────────────────────────────────────────────────────────────────
async def start_session(db: AsyncSession, agent: str, key: str, duration_s: int, hz: Optional[int], user: Optional[str]) -> S:
    lang, _, label = key.partition(":")
    if lang not in LANGUAGES or not label:
        raise HTTPException(400, "key must be <language>:<application> as listed for the agent")
    a = (await db.execute(select(Agents).where(Agents.agent_name == agent))).scalars().first()
    if a is None:
        raise HTTPException(404, "agent not found")
    if agent_too_old(a.agent_version):
        raise HTTPException(409, f"agent {agent} runs {a.agent_version}; code-level profiling needs agent 9.6.2 "
                                 "(Administration -> Agent updates)")
    busy = (await db.execute(select(S).where(S.agent_name == agent, S.key == key, S.state.in_(("starting", "running"))))).scalars().first()
    if busy is not None:
        raise HTTPException(409, "this application is already being profiled; open the running session or cancel it")
    s = S(id=str(uuid.uuid4()), agent_name=agent, key=key, language=lang, label=label[:280], duration_s=duration_s, hz=hz,
          state="starting", requested_by=user)
    db.add(s)
    await db.commit()
    res = await _send(agent, "apm_profile_start", {"session_id": s.id, "key": key, "duration_s": duration_s, "hz": hz}, timeout=30)
    now = _now()
    if res is None:
        s.state, s.error, s.finished_at = "failed", f"agent {agent} did not answer (is it online?)", now
    elif _unsupported(res):
        s.state, s.error, s.finished_at = "failed", "the agent is older than 9.6.2 and cannot profile", now
        s.hint = "Update the agent under Administration -> Agent updates."
    elif not res.get("success"):
        s.state, s.error, s.finished_at = "failed", str(res.get("error") or "the agent refused the profile")[:500], now
        s.hint = str(res.get("hint") or "")[:600] or None
    else:
        s.state, s.started_at, s.checked_at = "running", now, now
        s.tool, s.pids = res.get("tool"), res.get("pids")
    await db.commit()
    await db.refresh(s)
    return s


async def poll_session(db: AsyncSession, s: S) -> None:
    """Read the agent's slices of a running session and follow its state."""
    if s.cancel_requested and s.state == "running":
        await _send(s.agent_name, "apm_profile_cancel", {"session_id": s.id}, timeout=15)
    for _ in range(6):
        res = await _send(s.agent_name, "apm_profile_status", {"session_id": s.id, "after": int(s.last_seq or 0)}, timeout=20)
        now = _now()
        if res is None:
            if s.checked_at and now - s.checked_at > LOST_AFTER:
                s.state, s.finished_at = ("done" if s.slices else "lost"), now
                s.error = "the agent stopped answering; what it had sent until then is kept" if s.slices else "the agent stopped answering"
            await db.commit()
            return
        s.checked_at = now
        if res.get("state") == "lost":
            s.state, s.finished_at = ("done" if s.slices else "lost"), now
            s.error = "the agent restarted during the profile" + ("; what it had sent until then is kept" if s.slices else "")
            await db.commit()
            return
        notes = list(s.notes or [])
        for sl in res.get("slices") or []:
            row = _slice_row(s.agent_name, s.key, sl, "session", session_id=s.id)
            if row is not None and row.seq > int(s.last_seq or 0):
                db.add(row)
                s.last_seq = row.seq
                s.slices = int(s.slices or 0) + 1
                for n in row.notes or []:
                    if n not in notes:
                        notes.append(n)
        s.notes = notes[:30]
        s.samples = int(res.get("samples") or s.samples or 0)
        s.progress = int(res.get("progress") or 0)
        s.tool = res.get("tool") or s.tool
        state = res.get("state")
        if state in ("done", "failed", "cancelled") and not res.get("more"):
            s.state, s.finished_at = state, now
            s.error = str(res.get("error") or "")[:500] or None
            s.hint = str(res.get("hint") or "")[:600] or None
            if state == "done":
                s.progress = 100
        elif res.get("error"):
            s.error, s.hint = str(res["error"])[:500], str(res.get("hint") or "")[:600] or None
        await db.commit()
        if not res.get("more"):
            return


async def cancel_session(db: AsyncSession, sid: str) -> Optional[S]:
    s = await db.get(S, sid)
    if s is None:
        return None
    if s.state in ("starting", "running"):
        s.cancel_requested = True
        await db.commit()
        await _send(s.agent_name, "apm_profile_cancel", {"session_id": s.id}, timeout=15)
        await poll_session(db, s)
        await db.refresh(s)
    return s


# ── the flame graph of a session or of a time range ──────────────────────────
async def flame(db: AsyncSession, session_id: Optional[str] = None, agent: Optional[str] = None, key: Optional[str] = None,
                start: Optional[datetime] = None, end: Optional[datetime] = None, kind: Optional[str] = None,
                max_nodes: int = MAX_NODES) -> dict:
    conds = []
    sess = None
    if session_id:
        sess = await db.get(S, session_id)
        if sess is None:
            raise HTTPException(404, "session not found")
        conds.append(L.session_id == session_id)
    else:
        if not agent or not key:
            raise HTTPException(400, "give session_id, or agent and key")
        conds += [L.agent_name == agent, L.key == key]
        if kind in ("always", "session"):
            conds.append(L.kind == kind)
    if start:
        conds.append(L.end > start)
    if end:
        conds.append(L.start < end)
    rows = (await db.execute(select(L).where(*conds).order_by(L.start).limit(5000))).scalars().all()
    slices = [{"start": r.start, "end": r.end, "seconds": r.seconds, "samples": r.samples, "interval_ms": r.interval_ms,
               "tool": r.tool, "truncated": r.truncated, "stacks": r.stacks or {}} for r in rows]
    stacks, tot = merge(slices)
    notes = []
    for r in rows:
        for n in r.notes or []:
            if n not in notes:
                notes.append(n)
    first = rows[0] if rows else None
    return {"session": session_dict(sess) if sess else None,
            "agent_name": sess.agent_name if sess else agent, "key": sess.key if sess else key,
            "language": (sess.language if sess else first.language if first else (key or "").partition(":")[0]),
            "label": (sess.label if sess else first.label if first else (key or "").partition(":")[2]),
            "range": {"from": _iso(rows[0].start) if rows else _iso(start), "to": _iso(rows[-1].end) if rows else _iso(end)},
            "samples": tot["samples"], "thread_ms": round(tot["ms"], 1), "profiled_seconds": round(tot["seconds"], 1),
            "slices": tot["slices"], "tools": tot["tools"], "truncated": tot["truncated"] or len(rows) >= 5000,
            "busy": round(tot["ms"] / 1000.0 / tot["seconds"], 3) if tot["seconds"] else None,
            "stacks": len(stacks), "notes": notes[:30],
            "tree": tree(stacks, max_nodes), "top": top_functions(stacks, 100), "timeline": timeline(slices)}


async def applications(db: AsyncSession, days: int = 14) -> list[dict]:
    """Every application that has stored profiles: where a flame graph can be opened without asking an agent."""
    since = _now() - timedelta(days=days)
    rows = (await db.execute(select(L.agent_name, L.key, L.language, func.max(L.label), func.count(), func.min(L.start), func.max(L.end),
                                    func.sum(L.samples))
                             .where(L.start >= since).group_by(L.agent_name, L.key, L.language)
                             .order_by(func.max(L.end).desc()).limit(500))).all()
    return [{"agent_name": a, "key": k, "language": lang, "language_name": LANGUAGE_NAMES.get(lang, lang), "label": label,
             "slices": int(n), "from": _iso(f), "to": _iso(t), "samples": int(smp or 0)}
            for a, k, lang, label, n, f, t, smp in rows]


# ── the loop ─────────────────────────────────────────────────────────────────
async def cleanup(db: AsyncSession) -> int:
    now = _now()
    r1 = await db.execute(delete(L).where(L.kind == "always", L.start < now - timedelta(days=KEEP_ALWAYS_DAYS)))
    old = (await db.execute(select(S.id).where(S.created_at < now - timedelta(days=KEEP_SESSION_DAYS)))).scalars().all()
    n = r1.rowcount or 0
    if old:
        r2 = await db.execute(delete(L).where(L.session_id.in_(old)))
        await db.execute(delete(S).where(S.id.in_(old)))
        n += r2.rowcount or 0
    await db.commit()
    return n


async def tick() -> dict:
    from db.db import get_async_session
    done = {"sessions": 0, "pulls": 0}
    async with get_async_session() as db:
        for s in (await db.execute(select(S).where(S.state.in_(("starting", "running"))))).scalars().all():
            if s.state == "starting":                         # the start call never came back (server restarted in between)
                if _now() - s.created_at > timedelta(minutes=2):
                    s.state, s.error, s.finished_at = "failed", "the profile was never started on the agent", _now()
                    await db.commit()
                continue
            await poll_session(db, s)
            done["sessions"] += 1
        now = _now()
        names = set((await db.execute(select(T.agent_name).where(T.enabled.is_(True)))).scalars().all())
        for agent in sorted(names):
            last = STATS["last_pull"].get(agent)
            if last is not None and (now - last).total_seconds() < PULL_SECONDS:
                continue
            STATS["last_pull"][agent] = now
            await pull_agent(db, agent)
            done["pulls"] += 1
        for agent in [a for a in STATS["last_pull"] if a not in names]:
            STATS["last_pull"].pop(agent, None)               # nothing always-on there any more (the API told the agent)
        if STATS.get("cleaned_at") is None or (now - STATS["cleaned_at"]).total_seconds() > 6 * 3600:
            STATS["cleaned_at"] = now
            await cleanup(db)
    return done


async def run() -> None:
    """The loop. One API process drives profiling: it holds a session-level PostgreSQL advisory lock on a
    connection of its own; another worker waits and takes over when that connection ends."""
    from sqlalchemy import text
    from db.db import async_engine
    await asyncio.sleep(6)
    while True:
        conn = None
        try:
            conn = await async_engine.connect()
            got = (await conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": LEADER_LOCK})).scalar()
            await conn.commit()
            if not got:
                STATS["leader"] = False
                await conn.close()
                await asyncio.sleep(30)
                continue
            STATS["leader"] = True
            while True:
                try:
                    await tick()
                except asyncio.CancelledError:
                    raise
                except Exception as e:  # noqa: BLE001
                    STATS["last_error"] = f"{e!r}"
                    print(f"[apm-profiling] tick failed: {e!r}")
                await asyncio.sleep(LOOP_SECONDS)
                await conn.execute(text("SELECT 1"))
                await conn.commit()
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 - database restarted etc.: retry
            STATS["last_error"] = f"{e!r}"
            try:
                if conn is not None:
                    await conn.close()
            except Exception:  # noqa: BLE001
                pass
            await asyncio.sleep(15)
