"""Allowlist runtime (v9.3): cached matcher, ingest filter, detection check, batched
counters, preview counts and "create from an event" drafts.

Cache
  `get_matcher()` returns the compiled Matcher of every enabled entry plus the
  agent → group / site maps. It is rebuilt when an API write calls `invalidate()`
  and at the latest every CACHE_SECONDS (so a change made through another API worker
  applies within that time). A failed reload keeps the previous matcher; with no
  matcher at all the ingest is fail-open (every event is kept).

Counters
  Matches are added to an in-memory dict; `run()` flushes them every FLUSH_SECONDS
  with one UPDATE per touched entry and one multi-row upsert into the hourly buckets —
  no write per event. hits_24h is recomputed from the buckets for the touched entries
  at each flush and for every entry every few minutes (so it also decays to 0).
"""
from __future__ import annotations

import asyncio
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import select, text, func, or_

from allowlist.matcher import (Matcher, Compiled, INGEST_CATEGORIES, norm_rule, rule_keys,
                               validate_entry)

MUTE_KEY = "_allowlist_muted"      # set on an event muted at ingest (entry id); not a table column
CACHE_SECONDS = 15
FLUSH_SECONDS = 10
REFRESH_EVERY = 30                 # flush cycles between full hits_24h refreshes (≈ 5 min)
PRUNE_DAYS = 8
PREVIEW_CAP = 200_000              # newest rows read per table for a preview

STATS: dict[str, Any] = {"events_dropped": 0, "events_muted": 0, "detections_dropped": 0, "detections_muted": 0,
                         "reloads": 0, "last_reload": None, "reload_error": None, "flushes": 0, "last_flush": None,
                         "flush_error": None, "fail_open": 0}
_STATE: dict[str, Any] = {"matcher": None, "at": 0.0, "loading": False}
_PENDING: dict[int, int] = {}
_PENDING_LAST: dict[int, float] = {}


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ── cache ────────────────────────────────────────────────────────────────
def entry_dict(r) -> dict:
    return {"id": r.id, "name": r.name, "reason": r.reason, "owner": r.owner, "kind": r.kind, "action": r.action,
            "enabled": bool(r.enabled), "expires_at": r.expires_at, "scope": r.scope or "all",
            "scope_groups": list(r.scope_groups or []), "scope_sites": list(r.scope_sites or []),
            "scope_agents": list(r.scope_agents or []), "matchers": dict(r.matchers or {})}


async def agent_maps(db) -> tuple[dict, dict]:
    """(agent -> group name, agent -> site) - the site is the RBAC site of the agent or its group, else the
    Compliance asset's location (agents.sites.agent_sites)."""
    from models.agent_model import Agents, AgentGroups
    from agents.sites import agent_sites
    gname = {g.id: g.group_name for g in (await db.execute(select(AgentGroups))).scalars().all()}
    groups = {a: gname.get(gid) for a, gid in (await db.execute(select(Agents.agent_name, Agents.group_id))).all()}
    return groups, await agent_sites(db)


async def load_matcher(db) -> Matcher:
    from models.event_allowlist_model import EventAllowlist
    rows = (await db.execute(select(EventAllowlist).where(EventAllowlist.enabled.is_(True)))).scalars().all()
    groups, sites = await agent_maps(db)
    return Matcher([entry_dict(r) for r in rows], groups, sites)


def invalidate() -> None:
    """Rebuild the matcher on the next use (called after every API change)."""
    _STATE["at"] = 0.0


def set_matcher(m: Optional[Matcher]) -> None:
    """Tests / benchmark: install a matcher directly."""
    _STATE.update(matcher=m, at=time.monotonic())


async def get_matcher(force: bool = False) -> Optional[Matcher]:
    m = _STATE["matcher"]
    if not force and m is not None and time.monotonic() - _STATE["at"] < CACHE_SECONDS:
        return m
    if _STATE["loading"] and m is not None:
        return m
    _STATE["loading"] = True
    try:
        from db.db import get_async_session
        async with get_async_session() as db:
            m = await load_matcher(db)
        _STATE.update(matcher=m, at=time.monotonic())
        STATS["reloads"] += 1
        STATS["last_reload"] = _now().isoformat()
        STATS["reload_error"] = None
    except Exception as e:                                       # noqa: BLE001
        STATS["reload_error"] = str(e)[:300]
        _STATE["at"] = time.monotonic()                          # retry after CACHE_SECONDS, keep the old one
        print(f"[allowlist] reload failed, keeping the previous entries: {e!r}")
    finally:
        _STATE["loading"] = False
    return _STATE["matcher"]


# ── counters ─────────────────────────────────────────────────────────────
def hit(entry_id: Optional[int], n: int = 1) -> None:
    if entry_id is None or n <= 0:
        return
    _PENDING[entry_id] = _PENDING.get(entry_id, 0) + n
    _PENDING_LAST[entry_id] = time.time()


def pending() -> dict[int, int]:
    return dict(_PENDING)


def _hour(dt: datetime) -> datetime:
    return dt.replace(minute=0, second=0, microsecond=0)


async def flush_counters(db=None) -> int:
    """Write the accumulated hits: one UPDATE per touched entry + one bucket upsert. Returns the
    number of entries written. On failure the counts are put back for the next flush."""
    if not _PENDING:
        return 0
    batch, last = dict(_PENDING), dict(_PENDING_LAST)
    _PENDING.clear()
    _PENDING_LAST.clear()
    now = _now()
    hour = _hour(now)

    async def _write(s):
        for eid, n in batch.items():
            t = datetime.fromtimestamp(last.get(eid, time.time()), timezone.utc)
            await s.execute(text(
                "UPDATE event_allowlist SET hits_total = hits_total + :n, "
                "last_hit_at = GREATEST(COALESCE(last_hit_at, :t), :t) WHERE id = :id"), {"n": n, "t": t, "id": eid})
        await s.execute(text(
            "INSERT INTO event_allowlist_hits (entry_id, hour, count, updated_at) VALUES (:id, :h, :n, now()) "
            "ON CONFLICT (entry_id, hour) DO UPDATE SET count = event_allowlist_hits.count + EXCLUDED.count, updated_at = now()"),
            [{"id": eid, "h": hour, "n": n} for eid, n in batch.items()])
        await _refresh_24h(s, list(batch))
        await s.commit()

    try:
        if db is not None:
            await _write(db)
        else:
            from db.db import get_async_session
            async with get_async_session() as s:
                await _write(s)
    except Exception as e:                                       # noqa: BLE001
        for eid, n in batch.items():
            _PENDING[eid] = _PENDING.get(eid, 0) + n
            _PENDING_LAST[eid] = max(_PENDING_LAST.get(eid, 0), last.get(eid, 0))
        STATS["flush_error"] = str(e)[:300]
        print(f"[allowlist] counter flush failed, retrying next cycle: {e!r}")
        return 0
    STATS["flushes"] += 1
    STATS["last_flush"] = now.isoformat()
    STATS["flush_error"] = None
    return len(batch)


async def _refresh_24h(s, ids: Optional[list[int]] = None) -> None:
    since = _hour(_now()) - timedelta(hours=23)
    where = "WHERE id = ANY(:ids)" if ids is not None else ""
    params: dict = {"since": since}
    if ids is not None:
        params["ids"] = ids
    await s.execute(text(
        "UPDATE event_allowlist SET hits_24h = COALESCE((SELECT SUM(h.count) FROM event_allowlist_hits h "
        f"WHERE h.entry_id = event_allowlist.id AND h.hour >= :since), 0) {where}"), params)


async def refresh_all(db) -> None:
    """hits_24h for every entry (so it falls back to 0) and buckets older than PRUNE_DAYS removed."""
    await _refresh_24h(db, None)
    await db.execute(text("DELETE FROM event_allowlist_hits WHERE hour < :t"),
                     {"t": _now() - timedelta(days=PRUNE_DAYS)})
    await db.commit()


async def run() -> None:
    """Background loop (started in main.py): flush counters, refresh hits_24h, prune buckets."""
    from db.db import get_async_session
    print(f"[allowlist] counters flush every {FLUSH_SECONDS}s")
    cycle = 0
    while True:
        try:
            await asyncio.sleep(FLUSH_SECONDS)
            await flush_counters()
            cycle += 1
            if cycle % REFRESH_EVERY == 1:
                async with get_async_session() as db:
                    await refresh_all(db)
        except asyncio.CancelledError:
            try:
                await flush_counters()
            finally:
                raise
        except Exception as e:                                   # noqa: BLE001
            print(f"[allowlist] counter loop: {e!r}")


# ── ingest ───────────────────────────────────────────────────────────────
def filter_events(m: Optional[Matcher], agent: str, events: list[dict], now: Optional[float] = None) -> tuple[list[dict], int, int]:
    """Sync core of the ingest filter: (kept, dropped, muted). Muted events stay in `kept`
    with MUTE_KEY set to the entry id."""
    if m is None or not m.has_event_entries or not m.scoped(agent)[0]:
        return events, 0, 0
    now = now or time.time()
    kept: list[dict] = []
    dropped = muted = 0
    for ev in events:
        if ev.get("category") not in INGEST_CATEGORIES:
            kept.append(ev)
            continue
        if not ev.get("agent_name"):
            ev["agent_name"] = agent
        c = m.check_event(agent, ev, now)
        if c is None:
            kept.append(ev)
            continue
        hit(c.id)
        if c.action == "drop":
            dropped += 1
            continue
        ev[MUTE_KEY] = c.id
        muted += 1
        kept.append(ev)
    STATS["events_dropped"] += dropped
    STATS["events_muted"] += muted
    return kept, dropped, muted


async def filter_ingest(agent: str, events: list[dict]) -> tuple[list[dict], int, int]:
    """Called by the ingest consumer before the insert. Never raises: on any error every event
    is kept (an allowlist bug must not lose telemetry)."""
    try:
        m = await get_matcher()
        return filter_events(m, agent, events)
    except Exception as e:                                       # noqa: BLE001
        STATS["fail_open"] += 1
        print(f"[allowlist] ingest filter skipped (events kept): {e!r}")
        return events, 0, 0


def alerting(events: list[dict]) -> list[dict]:
    """The events that may raise alerts (muted ones removed)."""
    return [e for e in events if MUTE_KEY not in e]


# ── detections ───────────────────────────────────────────────────────────
def detection_verdict(m: Optional[Matcher], agent: Optional[str], rule_id: Optional[str], title: Optional[str],
                      severity, category: Optional[str], ev: Optional[dict] = None) -> Optional[Compiled]:
    """The entry that drops / mutes this detection (counted), or None. An event muted at ingest
    makes its detection muted by the entry that muted the event."""
    if ev is not None and ev.get(MUTE_KEY) is not None:
        eid = ev[MUTE_KEY]
        c = m.by_id.get(eid) if m else None
        STATS["detections_muted"] += 1
        return c or _Muted(eid)
    if m is None or not m.has_detection_entries:
        return None
    c = m.check_detection(agent, rule_id, title, severity, category, ev)
    if c is not None:
        hit(c.id)
        STATS["detections_dropped" if c.action == "drop" else "detections_muted"] += 1
    return c


class _Muted:
    """Stand-in when the muting entry was removed between ingest and detection."""
    action = "mute"

    def __init__(self, eid):
        self.id = eid


async def check_alert(rule_id: str, rule: dict, agent: str, entity: Optional[str], category: Optional[str]) -> Optional[Compiled]:
    """For detections.engine.raise_alert: the entry covering this alert, or None. Never raises."""
    try:
        m = await get_matcher()
        if m is None or not m.has_detection_entries:
            return None
        ev = {"entity": entity, "category": category, "agent_name": agent, "rule_id": rule_id}
        return detection_verdict(m, agent, rule_id, rule.get("name"), rule.get("severity"), category, ev)
    except Exception as e:                                       # noqa: BLE001
        STATS["fail_open"] += 1
        print(f"[allowlist] alert check skipped: {e!r}")
        return None


# ── sigma rules lookup (preview, drafts) ─────────────────────────────────
TABLE_CATEGORY = {"process_events": "process", "network_events": "network", "file_events": "file",
                  "auth_events": "authentication", "usb_events": "usb"}


def sigma_index() -> dict[str, Any]:
    """normalised id / stored id / title → compiled Sigma rule (empty when Sigma cannot load)."""
    try:
        from rule_based.sigma_rules.sigma_batch import _load_rules_grouped
        grouped = _load_rules_grouped()
    except Exception:                                            # noqa: BLE001
        return {}
    idx: dict[str, Any] = {}
    for rules in grouped.values():
        for r in rules:
            for k in rule_keys(f"SIGMA_{(r.id or r.title)[:40]}", r.title) | ({str(r.id).lower()} if r.id else set()):
                idx.setdefault(k, r)
    return idx


def _tables():
    from models.event_model import ProcessEvents, NetworkEvents, FileEvents, AuthEvents, USBEvents
    return {"process": ProcessEvents, "network": NetworkEvents, "file": FileEvents,
            "authentication": AuthEvents, "usb": USBEvents}


def _preview_categories(m: dict, sigma_cats: Optional[set]) -> list[str]:
    allc = {"process", "network", "file", "authentication", "usb"}
    if m.get("category"):
        cats = set(m["category"]) & allc
    elif sigma_cats is not None:
        cats = set(sigma_cats)
    else:
        cats = set()
        if any(k in m for k in ("process", "image", "cmdline", "parent")):
            cats |= {"process", "network"}
        if "sha256" in m:
            cats |= {"process", "file"}
        if "user" in m:
            cats |= {"process", "network", "file", "authentication"}
        if "dst_ip" in m or "dst_port" in m:
            cats |= {"network"}
        if "src_ip" in m:
            cats |= {"network", "authentication"}
        if "file_path" in m:
            cats |= {"file", "usb"}
        if not cats and "registry_key" not in m:
            cats = set(allc)
    if sigma_cats is not None:
        cats &= sigma_cats
    return sorted(cats)


def scope_agents(clean: dict, groups: dict, sites: dict, all_agents: list[str]) -> Optional[list[str]]:
    """The agents an entry's scope covers; None = every agent."""
    sc = clean.get("scope") or "all"
    if sc == "all":
        return None
    if sc == "agents":
        return list(clean.get("scope_agents") or [])
    if sc == "groups":
        want = set(clean.get("scope_groups") or [])
        return [a for a in all_agents if groups.get(a) in want]
    want = set(clean.get("scope_sites") or [])
    return [a for a in all_agents if sites.get(a) in want]


def _ts(v) -> Optional[datetime]:
    if v is None:
        return None
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


async def preview(db, body: dict, *, cap: int = PREVIEW_CAP) -> dict:
    """How many stored events of the last 24 h / 7 d this entry would have matched (and, for an
    entry with a rule, how many of that rule's detections are in scope). Read-only."""
    from models.agent_model import Agents
    from models.security_alert_model import SecurityAlerts
    from models.detection_model import DetectionRules
    b = dict(body or {})
    if not str(b.get("name") or "").strip():
        b["name"] = "preview"
    if len(str(b.get("reason") or "").strip()) < 3:
        b["reason"] = "preview"
    b["enabled"] = True
    b["expires_at"] = None
    clean = validate_entry(b)
    clean["id"] = 0
    m = clean["matchers"]
    now = _now()
    since7, since24 = now - timedelta(days=7), now - timedelta(hours=24)
    groups, sites = await agent_maps(db)
    all_agents = [a for (a,) in (await db.execute(select(Agents.agent_name))).all()]
    agents = scope_agents(clean, groups, sites, all_agents)
    comp = Compiled(clean)

    sigma_rules: list = []
    engine_ids: set[str] = set()
    if m.get("rule"):
        idx = sigma_index()
        for v in m["rule"]:
            r = idx.get(norm_rule(v)) or idx.get(str(v).strip().lower())
            if r is not None and r not in sigma_rules:
                sigma_rules.append(r)
        wanted = {str(v).strip().lower() for v in m["rule"]}
        for rid, name in (await db.execute(select(DetectionRules.rule_id, DetectionRules.name))).all():
            if rid.lower() in wanted or (name or "").lower() in wanted:
                engine_ids.add(rid)
    sigma_cats = None
    if m.get("rule"):
        sigma_cats = {TABLE_CATEGORY[t] for r in sigma_rules for t in getattr(r, "tables", [r.table]) if t in TABLE_CATEGORY}

    out: dict[str, Any] = {"events": {"24h": 0, "7d": 0}, "scanned": 0, "capped": False, "by_category": {},
                           "detections": None, "rule_found": None, "agents_in_scope": None if agents is None else len(agents),
                           "applies_to": "detections" if m.get("rule") else "events"}
    if m.get("rule"):
        out["rule_found"] = {"sigma": [{"id": r.id, "title": r.title, "severity": r.severity} for r in sigma_rules],
                             "engine": sorted(engine_ids)}
    if agents is not None and not agents:
        out["note"] = "No agent is in this scope yet."
        return out

    cats = _preview_categories(m, sigma_cats) if (not m.get("rule") or sigma_rules) else []
    tables = _tables()
    for cat in cats:
        model = tables[cat]
        t = model.__table__
        q = select(t).where(t.c.timestamp >= since7)
        if agents is not None:
            q = q.where(t.c.agent_name.in_(agents))
        if cat == "process" and m.get("sha256"):
            q = q.where(func.lower(t.c.process_sha256).in_(m["sha256"]))
        if cat == "file" and m.get("sha256"):
            q = q.where(func.lower(t.c.file_sha256).in_(m["sha256"]))
        if cat in ("process", "network") and m.get("process") and not any("*" in p or "?" in p for p in m["process"]):
            names = [p.lower() for p in m["process"]]
            q = q.where(or_(func.lower(t.c.process_name).in_(names), t.c.process_name.is_(None)))
        n24 = n7 = seen = 0
        # streamed in slices so a 200,000-row read never sits in memory at once
        stream = await db.stream(q.order_by(t.c.timestamp.desc()).limit(cap).execution_options(yield_per=5000))
        async for row in stream.mappings():
            seen += 1
            ev = dict(row)
            ev["category"] = cat
            if m.get("rule"):
                ok = False
                for r in sigma_rules:
                    if cat in {TABLE_CATEGORY.get(x) for x in getattr(r, "tables", [r.table])} and r.matches(ev):
                        if comp.detection_match(rule_keys(f"SIGMA_{(r.id or r.title)[:40]}", r.title), r.severity, cat, ev):
                            ok = True
                            break
            else:
                ok = comp.event_match(ev)
            if not ok:
                continue
            n7 += 1
            ts = _ts(ev.get("timestamp"))
            if ts is not None and ts >= since24:
                n24 += 1
        out["scanned"] += seen
        if seen >= cap:
            out["capped"] = True
        out["by_category"][cat] = {"24h": n24, "7d": n7, "scanned": seen}
        out["events"]["24h"] += n24
        out["events"]["7d"] += n7

    if m.get("rule"):
        stored = {f"sigma_{(r.id or r.title)[:40]}".lower() for r in sigma_rules} | {e.lower() for e in engine_ids}
        stored |= {str(v).strip().lower() for v in m["rule"]}
        det = {}
        for label, since in (("24h", since24), ("7d", since7)):
            q = select(func.count(), func.coalesce(func.sum(SecurityAlerts.event_count), 0)).where(
                func.lower(SecurityAlerts.rule_id).in_(stored), SecurityAlerts.last_seen >= since,
                SecurityAlerts.muted.isnot(True))
            if agents is not None:
                q = q.where(SecurityAlerts.agent_name.in_(agents))
            n, ev_sum = (await db.execute(q)).one()
            det[label] = {"alerts": int(n or 0), "occurrences": int(ev_sum or 0)}
        det["exact"] = not comp.preds and comp.categories is None and comp.sev_max is None
        out["detections"] = det
    return out


# ── create from an event ─────────────────────────────────────────────────
ENTITY_FIELD = {"process": "process_name", "network": "network_src_ip", "file": "user_name",
                "authentication": "auth_source_ip", "usb": "usb_serial_number"}
EVENT_FIELDS = ("timestamp", "category", "agent_name", "process_name", "process_executable", "process_sha256",
                "process_command_line", "process_user", "process_pid", "process_ppid", "tags", "network_dst_ip",
                "network_dst_port", "network_src_ip", "network_direction", "file_path", "file_sha256", "user_name",
                "username", "auth_source_ip", "outcome", "action", "severity", "usb_serial_number")


def _json_safe(v):
    if isinstance(v, datetime):
        return v.isoformat()
    return v


async def draft_from_alert(db, alert_id: int) -> Optional[dict]:
    """A pre-filled entry for an Events row: the rule, the source event's image path + hash
    (or process name), this agent; plus the event itself and the matchers it could add."""
    from models.security_alert_model import SecurityAlerts
    from models.detection_model import DetectionRules
    a = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.id == alert_id).limit(1))).scalars().first()
    if a is None:
        return None
    idx = sigma_index()
    rule = idx.get(norm_rule(a.rule_id or "")) or idx.get(str(a.rule_id or "").lower())
    engine = None
    if rule is None and a.rule_id:
        er = (await db.execute(select(DetectionRules).where(DetectionRules.rule_id == a.rule_id))).scalars().first()
        if er is not None:
            engine = {"rule_id": er.rule_id, "name": er.name, "severity": er.severity}
    cat = (a.category or "").lower() or None
    ev = None
    tables = _tables()
    if cat in tables and a.agent_name and a.entity and cat in ENTITY_FIELD:
        t = tables[cat].__table__
        col = t.c[ENTITY_FIELD[cat]]
        q = select(t).where(t.c.agent_name == a.agent_name, col == a.entity)
        if a.first_seen and a.last_seen:
            q = q.where(t.c.timestamp >= a.first_seen - timedelta(minutes=2), t.c.timestamp <= a.last_seen + timedelta(minutes=2))
        else:
            q = q.where(t.c.timestamp >= _now() - timedelta(days=7))
        rows = (await db.execute(q.order_by(t.c.timestamp.desc()).limit(200))).mappings().all()
        for row in rows:
            d = dict(row)
            d["category"] = cat
            if rule is None or rule.matches(d):
                ev = d
                break
    groups, sites = await agent_maps(db)
    title = (rule.title if rule is not None else (engine or {}).get("name")) or a.detail or a.rule_id
    mat: dict[str, Any] = {"rule": [a.rule_id]} if a.rule_id else {}
    suggestions: dict[str, Any] = {}
    subject = a.entity
    if ev is not None:
        exe, sha, pname = ev.get("process_executable"), ev.get("process_sha256") or ev.get("file_sha256"), ev.get("process_name")
        if exe:
            mat["image"] = [exe]
        elif pname:
            mat["process"] = [pname]
        if sha:
            mat["sha256"] = [str(sha).lower()]
        if exe and pname:
            suggestions["process"] = [pname]
        subject = pname or exe or a.entity
        for key, field in (("user", "process_user"), ("user", "user_name"), ("user", "username"),
                           ("dst_ip", "network_dst_ip"), ("dst_port", "network_dst_port"), ("src_ip", "network_src_ip"),
                           ("src_ip", "auth_source_ip"), ("file_path", "file_path")):
            v = ev.get(field)
            if v not in (None, "") and key not in suggestions:
                suggestions[key] = [str(v)]
        if ev.get("process_command_line"):
            suggestions["cmdline"] = {"op": "contains", "value": str(ev["process_command_line"])[:300]}
        from allowlist.matcher import _parent_names
        par = _parent_names(ev)
        if par:
            suggestions["parent"] = [par[0]]
    elif a.entity:
        if cat == "process":
            mat["process"] = [a.entity]
        else:
            mat["raw"] = [{"field": "entity", "op": "eq", "value": a.entity}]
    draft = {"name": f"{title} — {subject or 'activity'} on {a.agent_name or 'any agent'}"[:255],
             "reason": "", "owner": "", "kind": "allowlist", "action": "mute", "enabled": True, "expires_at": None,
             "scope": "agents" if a.agent_name else "all", "scope_agents": [a.agent_name] if a.agent_name else [],
             "scope_groups": [], "scope_sites": [], "matchers": mat}
    return {
        "draft": draft,
        "suggestions": suggestions,
        "alert": {"id": a.id, "rule_id": a.rule_id, "detail": a.detail, "category": a.category, "severity": a.severity,
                  "agent_name": a.agent_name, "agent_ip": a.agent_ip, "entity": a.entity, "event_count": a.event_count,
                  "first_seen": _json_safe(a.first_seen), "last_seen": _json_safe(a.last_seen),
                  "technique": a.technique, "muted": bool(a.muted), "allowlist_id": a.allowlist_id},
        "rule": ({"kind": "sigma", "id": rule.id, "title": rule.title, "severity": rule.severity,
                  "description": (rule.doc or {}).get("description") if hasattr(rule, "doc") else None,
                  "falsepositives": (rule.doc or {}).get("falsepositives") if hasattr(rule, "doc") else None}
                 if rule is not None else ({"kind": "engine", **engine} if engine else None)),
        "event": {k: _json_safe(ev.get(k)) for k in EVENT_FIELDS if ev.get(k) not in (None, "", [])} if ev else None,
        "agent_group": groups.get(a.agent_name),
        "agent_site": sites.get(a.agent_name),
    }
