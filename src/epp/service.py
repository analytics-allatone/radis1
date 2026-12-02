"""v9.20.0 - endpoint protection, the console side: which policy a machine gets, sending it, taking in what the
agents find, and Mitigate (several response actions on a detection in one step).

Upgrade rule: the Default policy is created with mode "off". Nothing is scanned and nothing is done on any machine
until somebody chooses Audit or Protect and saves.
"""
import asyncio
import json
import zlib
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import func, or_, select

from epp import rules as R
from models.agent_model import Agents
from models.epp_model import EppAgentState, EppDetections, EppExclusions, EppHashes, EppPolicies, EppPolicyVersions, EppRules

UTC = timezone.utc
PUSH_TIMEOUT = 25.0
MAX_FEED_HASHES = 20000
OPEN = ("new", "investigating")
SEV_NUM = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
ALERT_RULES = [
    {"rule_id": "EPP-MALWARE-FILE", "name": "Endpoint protection: malicious file", "category": "endpoint", "severity": 4, "technique": "T1204",
     "description": "An agent found a file on the hash blocklist or matching a pattern / YARA rule.", "params": {"window_minutes": 30}},
    {"rule_id": "EPP-RANSOMWARE", "name": "Endpoint protection: ransomware behaviour", "category": "endpoint", "severity": 5, "technique": "T1486",
     "description": "An agent saw ransomware behaviour: mass rename / encryption, ransom notes, a guard file touched or shadow copies deleted.",
     "params": {"window_minutes": 30}},
    {"rule_id": "EPP-SUSPICIOUS-FILE", "name": "Endpoint protection: suspicious file (heuristics)", "category": "endpoint", "severity": 3, "technique": "T1027",
     "description": "Static heuristics scored a file above the policy's threshold. Advisory: nothing was done to the file.", "params": {"window_minutes": 60}},
]


def now():
    return datetime.now(UTC)


def _iso(t):
    return t.isoformat() if t else None


# ── seed ─────────────────────────────────────────────────────────────────────
async def ensure_seed(db) -> None:
    """The Default policy (mode off) and the starter rules, once."""
    changed = False
    if (await db.execute(select(func.count()).select_from(EppPolicies))).scalar() == 0:
        db.add(EppPolicies(name="Default", description="Every machine whose group has no policy of its own", is_default=True, mode="off",
                           settings=R.clean_settings(None), group_ids=[], version=1, updated_by="system"))
        changed = True
    if (await db.execute(select(func.count()).select_from(EppRules).where(EppRules.builtin.is_(True)))).scalar() == 0:
        for b in R.BUILTIN:
            db.add(EppRules(name=b["name"], kind="pattern", severity=b["severity"], body=json.dumps(R.parse_pattern(b["body"]), indent=1),
                            enabled=True, builtin=True, source="Built-in", created_by="system"))
        changed = True
    if changed:
        await db.commit()


# ── which policy, and what the agent receives ───────────────────────────────
async def policy_for(db, agent_name: str) -> Optional[EppPolicies]:
    gid = (await db.execute(select(Agents.group_id).where(Agents.agent_name == agent_name))).scalar()
    pols = (await db.execute(select(EppPolicies).order_by(EppPolicies.id))).scalars().all()
    if gid is not None:
        for p in pols:
            if not p.is_default and gid in (p.group_ids or []):
                return p
    return next((p for p in pols if p.is_default), None)


async def _shared(db) -> dict:
    """What every policy carries: enabled rules, the blocklist (yours + malicious hashes of the threat feeds)."""
    rules = (await db.execute(select(EppRules).where(EppRules.enabled.is_(True)).order_by(EppRules.id))).scalars().all()
    hashes = [{"sha256": h.sha256, "name": h.name or "blocklisted file"} for h in
              (await db.execute(select(EppHashes).order_by(EppHashes.id))).scalars().all()]
    have = {h["sha256"] for h in hashes}
    try:
        from models.threat_model import ThreatIndicators as TI
        rows = (await db.execute(select(TI.value, TI.malware_family).where(TI.type == "sha256", TI.verdict == "malicious",
                                                                            or_(TI.expires_at.is_(None), TI.expires_at > now()))
                                 .order_by(TI.last_seen.desc()).limit(MAX_FEED_HASHES))).all()
        for value, family in rows:
            v = (value or "").lower()
            if len(v) == 64 and v not in have:
                have.add(v)
                hashes.append({"sha256": v, "name": f"threat feed: {family}" if family else "threat feed: malicious file"})
    except Exception:  # noqa: BLE001  (no threat tables yet / feed disabled)
        pass
    return {"rules": [{"id": r.id, "name": r.name, "kind": r.kind, "severity": r.severity, "body": r.body} for r in rules], "hashes": hashes}


async def _exclusions(db, policy_id: int) -> dict:
    rows = (await db.execute(select(EppExclusions).where(or_(EppExclusions.policy_id.is_(None), EppExclusions.policy_id == policy_id),
                                                         or_(EppExclusions.expires_at.is_(None), EppExclusions.expires_at > now())))).scalars().all()
    return {"paths": sorted({r.value for r in rows if r.kind == "path"}), "hashes": sorted({r.value.lower() for r in rows if r.kind == "hash"}),
            "processes": sorted({r.value.lower() for r in rows if r.kind == "process"})}


def compile_policy(pol: EppPolicies, shared: dict, excl: dict) -> dict:
    """The `epp_policy` command for an agent. off = everything disabled; audit = report only whatever the settings say."""
    s = R.clean_settings(pol.settings)
    off, audit = pol.mode == "off", pol.mode == "audit"
    out = {
        "policy_id": pol.id, "policy_name": pol.name, "mode": pol.mode,
        "scan": {"enabled": s["scan"]["enabled"] and not off, "action": "detect" if audit else s["scan"]["action"], "max_mb": s["scan"]["max_mb"],
                 "exclude_paths": excl["paths"], "exclude_hashes": excl["hashes"]},
        "heuristic": {"enabled": s["heuristic"]["enabled"] and not off, "threshold": s["heuristic"]["threshold"]},
        "ransomware": {"enabled": s["ransomware"]["enabled"] and not off, "action": "detect" if audit else s["ransomware"]["action"],
                       "files": s["ransomware"]["files"], "seconds": s["ransomware"]["seconds"], "canaries": s["ransomware"]["canaries"] and not off,
                       "isolate_minutes": s["ransomware"]["isolate_minutes"], "exclude_processes": excl["processes"]},
        "hashes": [] if off else shared["hashes"], "rules": [] if off else shared["rules"],
    }
    out["version"] = zlib.crc32(json.dumps(out, sort_keys=True).encode()) or 1
    return out


async def effective_policy(db, agent_name: str) -> Optional[dict]:
    await ensure_seed(db)
    pol = await policy_for(db, agent_name)
    if pol is None:
        return None
    return compile_policy(pol, await _shared(db), await _exclusions(db, pol.id))


async def _state(db, agent_name: str) -> EppAgentState:
    st = await db.get(EppAgentState, agent_name)
    if st is None:
        st = EppAgentState(agent_name=agent_name, status={})
        db.add(st)
        await db.flush()
    return st


async def push(db, agent_name: str, mqtt_request, eff: Optional[dict] = None) -> dict:
    """Send the machine its policy and record what the agent answered. Never raises for an offline agent."""
    eff = eff or await effective_policy(db, agent_name)
    if eff is None:
        return {"delivered": False, "error": "no policy"}
    st = await _state(db, agent_name)
    st.policy_id, st.sent_version, st.updated_at = eff["policy_id"], eff["version"], now()
    reply = await mqtt_request(agent_name, "epp_policy", eff, timeout=PUSH_TIMEOUT)
    res = reply.get("result") if isinstance(reply, dict) and isinstance(reply.get("result"), dict) else reply if isinstance(reply, dict) else None
    if not res:
        st.last_error = "the agent did not answer (offline, or older than 9.20)"
        await db.commit()
        return {"delivered": False, "error": st.last_error}
    if res.get("success") is False or "version" not in res:
        st.last_error = str(res.get("error") or "the agent does not know endpoint protection (older than 9.20)")[:500]
        await db.commit()
        return {"delivered": False, "error": st.last_error}
    st.applied_version, st.applied_at, st.status, st.last_error = res.get("version"), now(), res, None
    await db.commit()
    return {"delivered": True, "result": res}


async def push_many(agent_names: Optional[list[str]] = None) -> dict:
    """Background: send the current policy to these agents (default: every active agent), ten at a time."""
    from db.db import get_async_session
    from utils.mqtt_utils import mqtt_request
    async with get_async_session() as db:
        if agent_names is None:
            agent_names = [a for (a,) in (await db.execute(select(Agents.agent_name).where(Agents.is_active.is_(True)))).all()]
    sem, done = asyncio.Semaphore(10), {"delivered": 0, "failed": 0}

    async def one(name):
        async with sem:
            try:
                async with get_async_session() as db:
                    r = await push(db, name, mqtt_request)
                done["delivered" if r.get("delivered") else "failed"] += 1
            except Exception as e:  # noqa: BLE001
                done["failed"] += 1
                print(f"[epp] could not push the policy to {name}: {e!r}")
    await asyncio.gather(*(one(n) for n in agent_names))
    return done


_tasks: set = set()


def schedule_push(agent_names: Optional[list[str]] = None) -> None:
    """Fire-and-forget push after a change (policy, rule, blocklist, exclusion)."""
    try:
        t = asyncio.get_running_loop().create_task(push_many(agent_names))
        _tasks.add(t)
        t.add_done_callback(_tasks.discard)
    except RuntimeError:
        pass


async def handle_request(agent_name: str, event: dict) -> None:
    """Ingest hook for `epp_policy_request`: the agent started; send the policy when its version differs."""
    from db.db import get_async_session
    from utils.mqtt_utils import mqtt_request
    try:
        async with get_async_session() as db:
            eff = await effective_policy(db, agent_name)
            if eff is None or event.get("version") == eff["version"]:
                return
            if eff["mode"] == "off" and not event.get("version"):
                return                                         # nothing is on and the agent has nothing: stay silent
            await push(db, agent_name, mqtt_request, eff)
    except Exception as e:  # noqa: BLE001
        print(f"[epp] could not push the policy to {agent_name}: {e!r}")


# ── detections from the agents ───────────────────────────────────────────────
def _alert_rule(engine: str) -> dict:
    rid = "EPP-RANSOMWARE" if engine == "ransomware" else "EPP-SUSPICIOUS-FILE" if engine == "heuristic" else "EPP-MALWARE-FILE"
    return next(r for r in ALERT_RULES if r["rule_id"] == rid)


async def ingest_detections(records: list[dict]) -> int:
    """Ingest hook for category `epp_detection`: store each finding and raise its security alert."""
    from db.db import get_async_session
    from detections.engine import load_rules, raise_alert
    cols = set(EppDetections.__table__.columns.keys()) - {"id", "status", "owner", "note", "handled_by", "handled_at", "alerted"}
    n = 0
    async with get_async_session() as db:
        loaded = await load_rules(db)
        for r in records:
            if not r.get("agent_name"):
                continue
            row = EppDetections(**{k: v for k, v in r.items() if k in cols and v is not None})
            if isinstance(row.timestamp, str):
                try:
                    row.timestamp = datetime.fromisoformat(row.timestamp.replace("Z", "+00:00"))
                except ValueError:
                    row.timestamp = now()
            row.status = "new"
            db.add(row)
            n += 1
            base = _alert_rule(row.engine or "")
            rule = {**base, **(loaded.get(base["rule_id"]) or {})}
            if rule.get("enabled", True):
                rule = {**rule, "severity": max(int(rule.get("severity", 3)), SEV_NUM.get(row.severity or "", 0)) if row.engine != "heuristic" else rule.get("severity", 3)}
                entity = (row.file_name or row.file_path or row.rule_name or "endpoint")[:480]
                did = {"detected": "reported only", "quarantined": "file quarantined", "quarantine_failed": "quarantine FAILED", "killed": "process killed",
                       "isolated": "machine isolated"}.get(row.action or "", row.action or "")
                try:
                    row.alerted = bool(await raise_alert(db, base["rule_id"], rule, row.agent_name, entity,
                                                         f"{row.rule_name} [{row.engine}] - {did}. {(row.detail or '')[:600]}", category="endpoint", phase="execution"
                                                         if row.engine != "ransomware" else "impact"))
                except Exception as e:  # noqa: BLE001
                    print(f"[epp] alert for a detection on {row.agent_name} failed: {e!r}")
        await db.commit()
    return n


def detection_view(d: EppDetections) -> dict:
    return {"id": d.id, "agent_name": d.agent_name, "timestamp": _iso(d.timestamp), "engine": d.engine, "rule_id": d.rule_id, "rule_name": d.rule_name,
            "severity": d.severity, "score": d.score, "action": d.action, "file_path": d.file_path, "file_name": d.file_name, "file_sha256": d.file_sha256,
            "process_name": d.process_name, "process_pid": d.process_pid, "quarantine_id": d.quarantine_id, "isolated": bool(d.isolated), "detail": d.detail,
            "status": d.status, "owner": d.owner, "note": d.note, "handled_by": d.handled_by, "handled_at": _iso(d.handled_at)}


# ── mitigate ─────────────────────────────────────────────────────────────────
ACTIONS = ("kill", "quarantine", "blocklist", "isolate", "resolve")


async def mitigate(db, d: EppDetections, actions: list[str], reason: Optional[str], actor: str, mqtt_request, isolate_minutes: int = 240) -> list[dict]:
    """Run the chosen actions on one detection, in a fixed safe order. Each gives {action, ok, text}; one failing does
    not stop the others. Returns the list; the caller commits and audits."""
    from edr import service as edr
    from response import actions as RA
    out = []
    why = reason or f"mitigate detection #{d.id}: {d.rule_name}"
    if "kill" in actions:
        target = {"pid": d.process_pid} if d.process_pid else {k: v for k, v in (("path", d.file_path), ("sha256", d.file_sha256)) if v}
        if not target:
            out.append({"action": "kill", "ok": False, "text": "no process or file is tied to this detection"})
        else:
            row, res = await RA.kill(db, agent_name=d.agent_name, target=dict(target), reason=why, actor=actor, mqtt_request=mqtt_request)
            out.append({"action": "kill", "ok": row.result in ("ok", "partial"), "text": row.summary or row.result})
    if "quarantine" in actions:
        if d.action == "quarantined":
            out.append({"action": "quarantine", "ok": True, "text": "already quarantined by the agent"})
        elif not d.file_path:
            out.append({"action": "quarantine", "ok": False, "text": "this detection has no file"})
        else:
            row, reply = await edr.quarantine(db, agent_name=d.agent_name, path=d.file_path, sha256=d.file_sha256, reason=why, from_alert_id=None,
                                              actor=actor, mqtt_request=mqtt_request)
            if row is not None:
                d.action, d.quarantine_id = "quarantined", row.quarantine_id
            out.append({"action": "quarantine", "ok": row is not None,
                        "text": f"quarantined {row.file_name}" if row is not None else ("the agent did not answer" if reply.get("error") == "offline" else reply.get("error") or "failed")})
    if "blocklist" in actions:
        sha = (d.file_sha256 or "").lower()
        if len(sha) != 64:
            out.append({"action": "blocklist", "ok": False, "text": "this detection has no file hash"})
        elif (await db.execute(select(EppHashes.id).where(EppHashes.sha256 == sha))).scalar():
            out.append({"action": "blocklist", "ok": True, "text": "the hash is already on the blocklist"})
        else:
            db.add(EppHashes(sha256=sha, name=(d.file_name or d.rule_name or "")[:255], source="mitigate", added_by=actor))
            out.append({"action": "blocklist", "ok": True, "text": "hash added to the blocklist; it is being sent to every machine", "push": True})
    if "isolate" in actions:
        row = await edr.isolate(db, agent_name=d.agent_name, allow=[], auto_release_minutes=isolate_minutes, reason=why, actor=actor, mqtt_request=mqtt_request)
        if row.last_result == "ok":
            d.isolated = True
        out.append({"action": "isolate", "ok": row.last_result == "ok",
                    "text": f"machine isolated; it releases itself after {isolate_minutes} min" if row.last_result == "ok" else (row.last_error or "failed")})
    if "resolve" in actions:
        d.status, d.handled_by, d.handled_at = "resolved", actor, now()
        out.append({"action": "resolve", "ok": True, "text": "marked as resolved"})
    return out


# ── overview ─────────────────────────────────────────────────────────────────
async def overview(db, days: int, agents: Optional[list[str]]) -> dict:
    since = now() - timedelta(days=days)
    D = EppDetections
    scope = [D.timestamp >= since] + ([D.agent_name.in_(agents)] if agents is not None else [])
    rows = (await db.execute(select(D.timestamp, D.severity, D.engine, D.action, D.status, D.handled_at, D.agent_name).where(*scope))).all()
    per_day: dict[str, dict] = {}
    for i in range(days):
        per_day[(since + timedelta(days=i + 1)).date().isoformat()] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_engine, by_machine, auto, handled = {}, {}, 0, []
    for ts, sev, eng, act, status, hat, agent in rows:
        day = per_day.get(ts.astimezone(UTC).date().isoformat())
        if day is not None:
            day[sev if sev in ("critical", "high", "medium") else "low"] += 1
        by_engine[eng or "?"] = by_engine.get(eng or "?", 0) + 1
        if status in OPEN:
            by_machine[agent] = by_machine.get(agent, 0) + 1
        if act in ("quarantined", "killed", "isolated"):
            auto += 1
            handled.append(0.0)
        elif hat is not None:
            handled.append(max((hat - ts).total_seconds(), 0.0))
    open_q = select(func.count()).select_from(D).where(D.status.in_(OPEN), *([D.agent_name.in_(agents)] if agents is not None else []))
    open_n = (await db.execute(open_q)).scalar() or 0
    open_crit = (await db.execute(open_q.where(D.severity == "critical"))).scalar() or 0
    oldest = (await db.execute(select(func.min(D.timestamp)).where(D.status.in_(OPEN), *([D.agent_name.in_(agents)] if agents is not None else [])))).scalar()
    return {"days": days, "total": len(rows), "auto_handled": auto, "open": open_n, "open_critical": open_crit, "oldest_open": _iso(oldest),
            "mean_seconds_to_respond": round(sum(handled) / len(handled), 1) if handled else None, "responded": len(handled),
            "per_day": [{"day": k, **v} for k, v in per_day.items()],
            "by_engine": sorted(({"engine": k, "count": v} for k, v in by_engine.items()), key=lambda x: -x["count"]),
            "by_machine": sorted(({"agent_name": k, "open": v} for k, v in by_machine.items()), key=lambda x: -x["open"])[:8]}


async def machines(db, agent_names: Optional[list[str]]) -> list[dict]:
    await ensure_seed(db)
    q = select(Agents).order_by(Agents.agent_name)
    if agent_names is not None:
        q = q.where(Agents.agent_name.in_(agent_names))
    agents = (await db.execute(q)).scalars().all()
    pols = (await db.execute(select(EppPolicies).order_by(EppPolicies.id))).scalars().all()
    default = next((p for p in pols if p.is_default), None)
    states = {s.agent_name: s for s in (await db.execute(select(EppAgentState))).scalars().all()}
    opens = dict((await db.execute(select(EppDetections.agent_name, func.count()).where(EppDetections.status.in_(OPEN)).group_by(EppDetections.agent_name))).all())
    shared = await _shared(db)
    cache: dict[int, int] = {}
    out = []
    for a in agents:
        pol = next((p for p in pols if not p.is_default and a.group_id is not None and a.group_id in (p.group_ids or [])), default)
        if pol is not None and pol.id not in cache:
            cache[pol.id] = compile_policy(pol, shared, await _exclusions(db, pol.id))["version"]
        want = cache.get(pol.id) if pol is not None else None
        st = states.get(a.agent_name)
        s = (st.status or {}) if st else {}
        if pol is None or pol.mode == "off":
            state = "off"
        elif st is None or st.applied_version is None:
            state = "not_reported"
        elif st.applied_version != want:
            state = "out_of_date"
        else:
            state = pol.mode
        out.append({"agent_name": a.agent_name, "os": a.os, "agent_version": getattr(a, "agent_version", None), "active": bool(a.is_active), "group_id": a.group_id,
                    "policy_id": pol.id if pol else None, "policy_name": pol.name if pol else None, "mode": pol.mode if pol else "off", "state": state,
                    "applied_at": _iso(st.applied_at) if st else None, "last_error": st.last_error if st else None, "yara_available": s.get("yara_available"),
                    "pattern_rules": s.get("pattern_rules"), "yara_rules": s.get("yara_rules"), "hashes": s.get("hashes"), "rule_errors": s.get("rule_errors") or [],
                    "scanned": (s.get("stats") or {}).get("scanned"), "canaries": len(s.get("canaries") or []), "open": int(opens.get(a.agent_name, 0))})
    return out


def policy_view(p: EppPolicies) -> dict:
    return {"id": p.id, "name": p.name, "description": p.description, "is_default": bool(p.is_default), "mode": p.mode, "settings": R.clean_settings(p.settings),
            "group_ids": list(p.group_ids or []), "version": p.version, "updated_by": p.updated_by, "updated_at": _iso(p.updated_at)}


def describe_change(old: Optional[dict], new: dict) -> str:
    """One line for the version history: what differs between two policy views."""
    if old is None:
        return "created"
    parts = []
    if old["mode"] != new["mode"]:
        parts.append(f"mode {old['mode']} -> {new['mode']}")
    for sect, keys in new["settings"].items():
        for k, v in keys.items():
            ov = old["settings"].get(sect, {}).get(k)
            if ov != v:
                parts.append(f"{sect}.{k} {ov} -> {v}")
    if sorted(old["group_ids"]) != sorted(new["group_ids"]):
        parts.append("groups changed")
    if old["name"] != new["name"]:
        parts.append(f"renamed to {new['name']}")
    return "; ".join(parts)[:600] or "saved without changes"


async def save_version(db, p: EppPolicies, summary: str, actor: str) -> None:
    db.add(EppPolicyVersions(policy_id=p.id, version=p.version, mode=p.mode, settings=p.settings, group_ids=list(p.group_ids or []), summary=summary, changed_by=actor))
