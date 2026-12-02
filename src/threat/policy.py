"""Custom rules / policies (v9.1 §3).

A rule is conditions over the fields of one event type → actions.

    {"name": "Brute force from one IP", "event_type": "auth",
     "conditions": {"op": "and", "items": [{"field": "outcome", "op": "contains", "value": "fail"}]},
     "window": {"minutes": 5, "count": 20, "group_by": "auth_source_ip"},      # or null: every event
     "actions": [{"type": "block_ip", "field": "auth_source_ip", "direction": "inbound", "scope": "all"},
                 {"type": "alert", "severity": 4, "notify": true}],
     "priority": 100, "enabled": true, "dry_run": true,
     "scope": {"agents": [], "groups": [], "sites": []}}                        # empty = everything

Conditions nest: an item is a leaf {field, op, value} or a group {op: and|or, items}.
Ops: eq ne contains not_contains starts_with ends_with regex in not_in cidr gt lt gte lte exists not_exists.

Where it runs
  evaluate_events()   ingest path (mqtt_consumer flush) and the engine's poll of WAF /
                      firewall / email rows — rules WITHOUT a window, per event
  sweep()             the engine, every cycle — rules WITH a window ("> 20 failed logins
                      in 5 min from one IP"): the rows of the window are loaded from the
                      table, matched here, grouped and counted
  test_run()          "Test against the last 24 h": same evaluation, no action

Every action is recorded in threat_hits (kind=rule) with the rule name; dry-run
records what would have happened. Actions reuse autoblock.enforce (block lists),
POST /response/kill (the response area's endpoint; a 404 is recorded, not raised),
the geo-block helper of the Blocking dashboard and the detections alert sink.
"""
from __future__ import annotations

import ipaddress
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import select, func

from models.threat_model import ThreatRules, ThreatHits
from threat import autoblock

EVENT_TYPES = ("network", "process", "file", "auth", "waf", "firewall", "email", "dns")
OPS = ("eq", "ne", "contains", "not_contains", "starts_with", "ends_with", "regex", "in", "not_in", "cidr",
       "gt", "lt", "gte", "lte", "exists", "not_exists")
ACTION_TYPES = ("block_ip", "block_software", "kill_process", "geo_block", "waf_block", "alert", "tag")
ACTION_DEDUP_MINUTES = 10
MAX_ROWS = 50_000

# fields the editor offers per event type (the rule may still name any column of the table)
FIELDS: dict[str, list[str]] = {
    "network": ["agent_name", "network_direction", "network_transport", "network_src_ip", "network_src_port", "network_dst_ip",
                "network_dst_port", "network_connection_status", "network_is_private_ip", "network_bytes_sent", "network_bytes_recv",
                "network_dns_query", "process_name", "process_executable", "process_command_line", "process_user", "process_pid", "action", "outcome", "severity"],
    "dns": ["agent_name", "network_dns_query", "network_dns_response", "process_name", "process_executable", "process_user"],
    "process": ["agent_name", "process_name", "process_executable", "process_command_line", "process_user", "process_pid", "process_ppid",
                "process_sha256", "process_working_dir", "process_cpu_percent", "process_memory_rss_mb", "action", "outcome", "severity"],
    "file": ["agent_name", "action", "outcome", "file_path", "file_name", "file_extension", "file_directory", "file_sha256", "file_md5",
             "file_size_bytes", "user_name", "severity"],
    "auth": ["agent_name", "action", "outcome", "username", "auth_method", "auth_source_ip", "auth_source_port", "auth_failure_reason",
             "process_name", "user_terminal", "severity"],
    "waf": ["hostname", "rule_kind", "rule_name", "action", "src_ip", "src_country", "src_city", "src_asn", "src_asn_org", "method",
            "path", "user_agent", "status_code", "severity"],
    "firewall": ["source_ip", "device_name", "vendor", "event_type", "action", "direction", "protocol", "src_ip", "src_port", "dst_ip",
                 "dst_port", "src_zone", "dst_zone", "rule", "app", "user_name", "threat", "severity"],
    "email": ["connector_kind", "source", "mailbox", "direction", "sender", "sender_name", "sender_domain", "reply_to", "subject",
              "client_ip", "client_hostname", "status", "verdict", "score", "recipient_count", "size_bytes"],
}
IP_FIELD = {"network": "network_dst_ip", "dns": "network_dst_ip", "auth": "auth_source_ip", "waf": "src_ip", "firewall": "src_ip",
            "email": "client_ip", "process": None, "file": None}
HASH_FIELD = {"process": "process_sha256", "file": "file_sha256", "email": None}
COUNTRY_FIELD = {"waf": "src_country"}
ACTIONS_FOR = {
    "network": ["block_ip", "kill_process", "waf_block", "geo_block", "alert", "tag"],
    "dns": ["block_ip", "kill_process", "alert", "tag"],
    "process": ["block_software", "kill_process", "alert", "tag"],
    "file": ["block_software", "alert", "tag"],
    "auth": ["block_ip", "waf_block", "geo_block", "alert", "tag"],
    "waf": ["block_ip", "waf_block", "geo_block", "alert", "tag"],
    "firewall": ["block_ip", "waf_block", "geo_block", "alert", "tag"],
    "email": ["block_ip", "alert", "tag"],
}


def _now():
    return datetime.now(timezone.utc)


# ── validation ───────────────────────────────────────────────────────────
class RuleError(ValueError):
    pass


def _is_group(x) -> bool:
    return isinstance(x, dict) and "items" in x


def _validate_cond(node, path: str, errors: list[str]):
    if not isinstance(node, dict):
        errors.append(f"{path}: must be an object"); return
    if _is_group(node):
        op = str(node.get("op") or "and").lower()
        if op not in ("and", "or"):
            errors.append(f"{path}.op: must be 'and' or 'or' (got '{node.get('op')}')")
        items = node.get("items")
        if not isinstance(items, list) or not items:
            errors.append(f"{path}.items: a group needs at least one condition"); return
        for i, it in enumerate(items):
            _validate_cond(it, f"{path}.items[{i}]", errors)
        return
    field = str(node.get("field") or "").strip()
    op = str(node.get("op") or "").strip().lower()
    if not field or not re.match(r"^[a-z_][a-z0-9_]*$", field):
        errors.append(f"{path}.field: give the event field (letters, digits, _)")
    if op not in OPS:
        errors.append(f"{path}.op: must be one of {', '.join(OPS)} (got '{node.get('op')}')")
        return
    v = node.get("value")
    if op in ("exists", "not_exists"):
        return
    if v in (None, "") and op not in ("in", "not_in"):
        errors.append(f"{path}.value: a value is required for '{op}'")
    if op in ("in", "not_in"):
        if not isinstance(v, list) or not v:
            errors.append(f"{path}.value: '{op}' needs a non-empty list")
    if op == "regex":
        try:
            re.compile(str(v))
        except re.error as e:
            errors.append(f"{path}.value: invalid regular expression ({e})")
    if op == "cidr":
        vals = v if isinstance(v, list) else [v]
        for c in vals:
            try:
                ipaddress.ip_network(str(c), strict=False)
            except ValueError:
                errors.append(f"{path}.value: '{c}' is not an IP or CIDR range")
    if op in ("gt", "lt", "gte", "lte"):
        try:
            float(v)
        except (TypeError, ValueError):
            errors.append(f"{path}.value: '{op}' needs a number")


def validate(rule: dict) -> dict:
    """Clean and validate a rule body. Raises RuleError with every problem, one per line."""
    errors: list[str] = []
    name = str(rule.get("name") or "").strip()
    if not name:
        errors.append("name: give the rule a name")
    if len(name) > 255:
        errors.append("name: at most 255 characters")
    et = str(rule.get("event_type") or "").strip().lower()
    if et not in EVENT_TYPES:
        errors.append(f"event_type: must be one of {', '.join(EVENT_TYPES)} (got '{rule.get('event_type')}')")
    cond = rule.get("conditions")
    if isinstance(cond, list):
        cond = {"op": "and", "items": cond}
    if not cond:
        errors.append("conditions: at least one condition is required")
    else:
        _validate_cond(cond, "conditions", errors)
    win = rule.get("window")
    if win not in (None, {}, ""):
        if not isinstance(win, dict):
            errors.append("window: must be an object {minutes, count, group_by} or null")
        else:
            try:
                m = int(win.get("minutes"))
                if not 1 <= m <= 24 * 60:
                    errors.append("window.minutes: between 1 and 1440")
            except (TypeError, ValueError):
                errors.append("window.minutes: a whole number of minutes is required")
            try:
                c = int(win.get("count"))
                if c < 2:
                    errors.append("window.count: at least 2 (use no window for 'every event')")
            except (TypeError, ValueError):
                errors.append("window.count: the number of matching events is required")
            gb = str(win.get("group_by") or "").strip()
            if not gb or not re.match(r"^[a-z_][a-z0-9_]*$", gb):
                errors.append("window.group_by: the field that identifies 'one source' (e.g. auth_source_ip) is required")
            win = {"minutes": win.get("minutes"), "count": win.get("count"), "group_by": gb}
    else:
        win = None
    acts = rule.get("actions")
    if not isinstance(acts, list) or not acts:
        errors.append("actions: at least one action is required (alert is the minimum)")
        acts = []
    clean_actions = []
    for i, a in enumerate(acts):
        if not isinstance(a, dict):
            errors.append(f"actions[{i}]: must be an object"); continue
        t = str(a.get("type") or "").strip().lower()
        if t not in ACTION_TYPES:
            errors.append(f"actions[{i}].type: must be one of {', '.join(ACTION_TYPES)} (got '{a.get('type')}')"); continue
        if et in ACTIONS_FOR and t not in ACTIONS_FOR[et]:
            errors.append(f"actions[{i}]: '{t}' is not available for {et} events (allowed: {', '.join(ACTIONS_FOR[et])})")
        a = dict(a); a["type"] = t
        if t in ("block_ip", "waf_block"):
            a["field"] = str(a.get("field") or IP_FIELD.get(et) or "").strip()
            if not a["field"]:
                errors.append(f"actions[{i}].field: which field holds the address to block?")
            if t == "block_ip":
                from response import endpoint_block as eb
                try:
                    a["direction"] = eb.norm_direction(a.get("direction"))
                    sc = eb.norm_scope(a.get("scope"), a.get("scope_groups"), a.get("scope_agents"))
                    a["scope"], a["scope_groups"], a["scope_agents"] = sc
                except ValueError as e:
                    errors.append(f"actions[{i}]: {e}")
            if a.get("hours") not in (None, ""):
                try:
                    a["hours"] = int(a["hours"])
                    if not 1 <= a["hours"] <= 24 * 365:
                        errors.append(f"actions[{i}].hours: between 1 and 8760")
                except (TypeError, ValueError):
                    errors.append(f"actions[{i}].hours: a whole number of hours")
            else:
                a["hours"] = None
        elif t == "block_software":
            a["field"] = str(a.get("field") or HASH_FIELD.get(et) or "").strip()
            if not a["field"]:
                errors.append(f"actions[{i}].field: which field holds the sha256?")
            a["network"] = bool(a.get("network", True)); a["run"] = bool(a.get("run", True))
        elif t == "kill_process":
            if et not in ("process", "network", "dns"):
                errors.append(f"actions[{i}]: kill_process needs a process or network event (it carries the pid)")
        elif t == "geo_block":
            a["field"] = str(a.get("field") or COUNTRY_FIELD.get(et) or IP_FIELD.get(et) or "").strip()
            if not a["field"]:
                errors.append(f"actions[{i}].field: which field holds the country or the address to locate?")
        elif t == "alert":
            try:
                a["severity"] = int(a.get("severity", 4))
                if not 1 <= a["severity"] <= 5:
                    errors.append(f"actions[{i}].severity: 1 (info) to 5 (critical)")
            except (TypeError, ValueError):
                errors.append(f"actions[{i}].severity: 1 to 5")
            a["notify"] = bool(a.get("notify", True))
        elif t == "tag":
            tag = str(a.get("tag") or "").strip()
            if not tag or len(tag) > 64:
                errors.append(f"actions[{i}].tag: a tag of 1-64 characters")
            a["tag"] = tag
        clean_actions.append(a)
    try:
        prio = int(rule.get("priority", 100))
        if not 1 <= prio <= 1000:
            errors.append("priority: 1 (first) to 1000 (last)")
    except (TypeError, ValueError):
        prio = 100
        errors.append("priority: a whole number 1-1000")
    scope = rule.get("scope") or {}
    if not isinstance(scope, dict):
        errors.append("scope: must be an object {agents, groups, sites}")
        scope = {}
    scope = {k: sorted({str(x).strip() for x in (scope.get(k) or []) if str(x).strip()}) for k in ("agents", "groups", "sites")}
    if errors:
        raise RuleError("\n".join(errors))
    return {"name": name, "description": (str(rule.get("description") or "").strip() or None), "event_type": et,
            "conditions": cond, "window": win, "actions": clean_actions, "priority": prio,
            "enabled": bool(rule.get("enabled", True)), "dry_run": bool(rule.get("dry_run", True)), "scope": scope}


def rule_json(r: ThreatRules) -> dict:
    return {"id": r.id, "name": r.name, "description": r.description, "event_type": r.event_type, "conditions": r.conditions or {},
            "window": r.window, "actions": r.actions or [], "priority": r.priority, "enabled": r.enabled, "dry_run": r.dry_run,
            "scope": r.scope or {"agents": [], "groups": [], "sites": []}, "hits": int(r.hits or 0),
            "last_hit_at": r.last_hit_at.isoformat() if r.last_hit_at else None, "last_error": r.last_error,
            "created_by": r.created_by, "created_at": r.created_at.isoformat() if r.created_at else None,
            "updated_by": r.updated_by, "updated_at": r.updated_at.isoformat() if r.updated_at else None}


# ── evaluation ───────────────────────────────────────────────────────────
def _num(v) -> Optional[float]:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _s(v) -> str:
    if v is None:
        return ""
    if isinstance(v, (list, dict)):
        import json
        return json.dumps(v, default=str).lower()
    return str(v).lower()


def eval_leaf(c: dict, ev: dict) -> bool:
    field, op, want = c.get("field"), str(c.get("op") or "").lower(), c.get("value")
    have = ev.get(field)
    if op == "exists":
        return have not in (None, "", [], {})
    if op == "not_exists":
        return have in (None, "", [], {})
    if op in ("gt", "lt", "gte", "lte"):
        a, b = _num(have), _num(want)
        if a is None or b is None:
            return False
        return {"gt": a > b, "lt": a < b, "gte": a >= b, "lte": a <= b}[op]
    if op == "cidr":
        try:
            a = ipaddress.ip_address(str(have or "").strip())
        except ValueError:
            return False
        for c_ in (want if isinstance(want, list) else [want]):
            try:
                n = ipaddress.ip_network(str(c_), strict=False)
                if n.version == a.version and a in n:
                    return True
            except ValueError:
                continue
        return False
    hs = _s(have)
    if op in ("in", "not_in"):
        vals = {_s(x) for x in (want if isinstance(want, list) else [want])}
        return (hs in vals) if op == "in" else (hs not in vals)
    ws = _s(want)
    if op == "eq":
        return hs == ws
    if op == "ne":
        return hs != ws
    if op == "contains":
        return ws in hs
    if op == "not_contains":
        return ws not in hs
    if op == "starts_with":
        return hs.startswith(ws)
    if op == "ends_with":
        return hs.endswith(ws)
    if op == "regex":
        try:
            return re.search(str(want), str(have if have is not None else ""), re.IGNORECASE) is not None
        except re.error:
            return False
    return False


def eval_conditions(node, ev: dict) -> bool:
    if isinstance(node, list):
        return all(eval_conditions(x, ev) for x in node)
    if _is_group(node):
        items = node.get("items") or []
        if str(node.get("op") or "and").lower() == "or":
            return any(eval_conditions(x, ev) for x in items)
        return all(eval_conditions(x, ev) for x in items)
    return eval_leaf(node, ev)


def in_scope(rule: dict, ev: dict, agent_groups: dict[str, Optional[str]]) -> bool:
    sc = rule.get("scope") or {}
    agents, groups, sites = sc.get("agents") or [], sc.get("groups") or [], sc.get("sites") or []
    if not (agents or groups or sites):
        return True
    a = ev.get("agent_name")
    if a and (a in agents or (groups and agent_groups.get(a) in groups)):
        return True
    site = ev.get("hostname") or ev.get("mailbox") or ev.get("device_name")
    if site and site in sites:
        return True
    return False


def matches(rule: dict, ev: dict, agent_groups: Optional[dict] = None) -> bool:
    if rule.get("event_type") == "dns" and not ev.get("network_dns_query"):
        return False
    return in_scope(rule, ev, agent_groups or {}) and eval_conditions(rule.get("conditions") or {}, ev)


# ── rows from the tables (sweep / test-run) ──────────────────────────────
def _source(event_type: str):
    from models.event_model import NetworkEvents, ProcessEvents, FileEvents, AuthEvents
    from models.waf_model import WafEvents
    from models.syslog_model import FirewallEvents
    from models.email_model import EmailMessages
    return {"network": (NetworkEvents, NetworkEvents.timestamp), "dns": (NetworkEvents, NetworkEvents.timestamp),
            "process": (ProcessEvents, ProcessEvents.timestamp), "file": (FileEvents, FileEvents.timestamp),
            "auth": (AuthEvents, AuthEvents.timestamp), "waf": (WafEvents, WafEvents.timestamp),
            "firewall": (FirewallEvents, FirewallEvents.timestamp), "email": (EmailMessages, EmailMessages.received_at)}[event_type]


def row_dict(row) -> dict:
    d = {c.name: getattr(row, c.name) for c in row.__table__.columns}
    if "timestamp" not in d:
        d["timestamp"] = d.get("received_at")
    return d


async def load_rows(db, event_type: str, since: datetime, limit: int = MAX_ROWS) -> list[dict]:
    model, ts = _source(event_type)
    stmt = select(model).where(ts >= since)
    if event_type == "dns":
        stmt = stmt.where(model.network_dns_query.isnot(None))
    rows = (await db.execute(stmt.order_by(ts.desc()).limit(limit))).scalars().all()
    return [row_dict(r) for r in rows]


async def agent_groups(db) -> dict[str, Optional[str]]:
    from models.agent_model import Agents, AgentGroups
    g = {x.id: x.group_name for x in (await db.execute(select(AgentGroups))).scalars().all()}
    return {a.agent_name: g.get(a.group_id) for a in (await db.execute(select(Agents))).scalars().all()}


def event_ref(event_type: str, ev: dict) -> Optional[str]:
    i = ev.get("id")
    table = {"network": "network_events", "dns": "network_events", "process": "process_events", "file": "file_events",
             "auth": "auth_events", "waf": "waf_events", "firewall": "firewall_events", "email": "email_messages"}.get(event_type)
    return f"{table}:{i}" if i is not None and table else None


def site_of(ev: dict) -> Optional[str]:
    return ev.get("hostname") or ev.get("mailbox") or ev.get("device_name")


# ── actions ──────────────────────────────────────────────────────────────
_ACTION_SEEN: dict[tuple, float] = {}


def _dedup(key: tuple, minutes: int = ACTION_DEDUP_MINUTES) -> bool:
    now = time.monotonic()
    last = _ACTION_SEEN.get(key)
    if last is not None and now - last < minutes * 60:
        return False
    _ACTION_SEEN[key] = now
    if len(_ACTION_SEEN) > 50000:
        for k in list(_ACTION_SEEN)[:10000]:
            _ACTION_SEEN.pop(k, None)
    return True


def reset_dedup():
    _ACTION_SEEN.clear()


def describe_action(a: dict, ev: dict, event_type: str) -> str:
    t = a["type"]
    if t == "block_ip":
        return f"block IP {ev.get(a.get('field')) or '?'} ({a.get('direction', 'both')}, scope {a.get('scope', 'all')}" + \
               (f", {a['hours']} h)" if a.get("hours") else ")")
    if t == "waf_block":
        return f"deny {ev.get(a.get('field')) or '?'} on every WAF site"
    if t == "block_software":
        return f"block software sha256 {str(ev.get(a.get('field')) or '?')[:16]}… (network {'on' if a.get('network', True) else 'off'}, run {'on' if a.get('run', True) else 'off'})"
    if t == "kill_process":
        return f"kill {ev.get('process_name') or 'process'} pid {ev.get('process_pid') or '?'} on {ev.get('agent_name') or '?'}"
    if t == "geo_block":
        return f"geo-block the country of {ev.get(a.get('field')) or '?'}"
    if t == "alert":
        return f"alert severity {a.get('severity', 4)}" + ("" if a.get("notify", True) else " (no notification)")
    if t == "tag":
        return f"tag '{a.get('tag')}'"
    return t


async def _internal_post(path: str, body: dict) -> tuple[int, Any]:
    """Call one of our own endpoints in-process as the threat engine (for the response area's
    POST /response/kill). 404 when that area is not deployed."""
    import httpx
    from main import app
    from auth.jwt_auth import create_access_token
    tok = create_access_token({"sub": "threat-engine", "email": "threat-engine@guardlynx.local", "role": "admin", "id": None})
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://threat-engine/api/v1", timeout=20) as c:
        r = await c.post(path, json=body, headers={"Authorization": f"Bearer {tok}"})
        try:
            return r.status_code, r.json()
        except ValueError:
            return r.status_code, r.text


async def _alert(db, rule: dict, severity: int, notify: bool, agent: str, entity: str, detail: str, count: int = 1) -> bool:
    from detections.engine import load_rules, raise_alert
    rules = await load_rules(db)
    base = dict(rules.get("THREAT-POLICY-MATCH") or {"enabled": True, "params": {"window_minutes": 30}, "technique": "", "name": "Custom policy matched"})
    base = {**base, "severity": severity, "name": f"Policy: {rule['name']}"}
    if not base.get("enabled", True):
        return False
    if notify:
        return await raise_alert(db, "THREAT-POLICY-MATCH", base, agent, entity, detail, count=count, category="threat", phase="")
    # same de-duplication as raise_alert, without delivery
    from models.security_alert_model import SecurityAlerts
    now = _now()
    window = int(base.get("params", {}).get("window_minutes", 30))
    existing = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "THREAT-POLICY-MATCH", SecurityAlerts.agent_name == agent,
                                                              SecurityAlerts.entity == entity, SecurityAlerts.last_seen >= now - timedelta(minutes=max(window, 30)))
                                 .order_by(SecurityAlerts.last_seen.desc()).limit(1))).scalars().first()
    if existing:
        existing.event_count = max(int(existing.event_count or 0), count); existing.last_seen = now; existing.detail = detail
        return False
    db.add(SecurityAlerts(category="threat", rule_id="THREAT-POLICY-MATCH", severity=severity, agent_name=agent, entity=entity,
                          event_count=count, first_seen=now, last_seen=now, detail=detail, technique=None, phase="", status="new"))
    return True


async def run_actions(db, rule: dict, event_type: str, ev: dict, key: str, count: int = 1, execute: bool = True) -> list[dict]:
    """Run (or, dry-run / execute=False, describe) every action of a matched rule for one event
    (or one window group). Returns [{type, done, detail, scopes}]."""
    out = []
    dry = bool(rule.get("dry_run")) or not execute
    who = f"policy:{rule.get('id') or 'test'}"
    agent = ev.get("agent_name") or site_of(ev) or "server"
    reason = f"Custom policy '{rule['name']}'" + (f": {rule['description']}" if rule.get("description") else "") + \
             (f" ({count} events in {rule['window']['minutes']} min)" if rule.get("window") else "")
    info = {"verdict": "malicious", "score": 100, "source": f"rule:{rule.get('id') or 0}", "categories": [rule["name"]], "malware_family": None}
    for a in rule.get("actions") or []:
        t = a["type"]
        desc = describe_action(a, ev, event_type)
        res = {"type": t, "done": False, "detail": desc, "scopes": []}
        if dry:
            res["detail"] = "would " + desc
            out.append(res); continue
        try:
            if t in ("block_ip", "waf_block"):
                from threat.enrich import is_public_ip
                ip = is_public_ip(ev.get(a.get("field")))
                if not ip:
                    res["detail"] = f"{desc}: no public address in {a.get('field')}"
                else:
                    r = await autoblock.enforce(db, "ip", ip, info, who=who, dry_run=False, waf=True,
                                                endpoints=(t == "block_ip" and a.get("scope") != "none"),
                                                direction=a.get("direction") or "both", email=False,
                                                source=f"rule{rule.get('id') or 0}", reason=reason, expires_hours=a.get("hours"))
                    if t == "block_ip" and a.get("scope") in ("groups", "agents"):
                        from models.response_model import BlockedIps
                        row = (await db.execute(select(BlockedIps).where(BlockedIps.ip == ip))).scalars().first()
                        if row:
                            row.scope, row.scope_groups, row.scope_agents = a["scope"], a.get("scope_groups") or [], a.get("scope_agents") or []
                            r["scopes"].append((row.scope, row.scope_groups, row.scope_agents))
                    res.update(done=bool(r["blocked"]), detail=f"{desc} — {', '.join(r['blocked']) or r.get('skipped')}", scopes=r["scopes"])
            elif t == "block_software":
                from threat import feeds as F
                ht, h = F.norm_hash(str(ev.get(a.get("field")) or ""))
                if ht != "sha256":
                    res["detail"] = f"{desc}: no sha256 in {a.get('field')}"
                else:
                    r = await autoblock.enforce(db, "sha256", h, {**info, "malware_family": ev.get("process_name") or ev.get("file_name")},
                                                who=who, dry_run=False, waf=False, endpoints=True, direction="both", email=False,
                                                source=f"rule{rule.get('id') or 0}", reason=reason)
                    if r["blocked"] and r.get("scopes") is not None:
                        from models.response_model import SoftwareBlocks
                        sw = (await db.execute(select(SoftwareBlocks).where(SoftwareBlocks.sha256 == h, SoftwareBlocks.active.is_(True)))).scalars().first()
                        if sw:
                            sw.block_network, sw.block_run = bool(a.get("network", True)), bool(a.get("run", True))
                    res.update(done=bool(r["blocked"]), detail=f"{desc} — {', '.join(r['blocked']) or r.get('skipped')}", scopes=r["scopes"])
            elif t == "kill_process":
                pid, an = ev.get("process_pid"), ev.get("agent_name")
                if not pid or not an:
                    res["detail"] = f"{desc}: the event has no pid / agent"
                else:
                    st, body = await _internal_post("/response/kill", {"agent_name": an, "pid": int(pid), "process_name": ev.get("process_name"),
                                                                        "reason": reason})
                    if st in (404, 405):              # the SPA catch-all answers GET only; POST to a missing route is 405
                        res["detail"] = f"{desc}: POST /response/kill is not available on this server (response area not deployed)"
                    else:
                        msg = (body.get("message") or body.get("detail") if isinstance(body, dict) else body) or ""
                        res.update(done=st == 200, detail=f"{desc} — HTTP {st}: {str(msg)[:200]}")
            elif t == "geo_block":
                val = ev.get(a.get("field"))
                cc = None
                if isinstance(val, str) and len(val.strip()) == 2:
                    cc = val.strip().upper()
                else:
                    from threat.enrich import is_public_ip
                    ip = is_public_ip(val)
                    if ip:
                        from xdr import geo as xdr_geo
                        cc = ((await xdr_geo.locate_many([ip])).get(ip) or {}).get("country")
                from waf_engine.containment import ISO_COUNTRIES
                if not cc or cc not in ISO_COUNTRIES:
                    res["detail"] = f"{desc}: country unknown"
                else:
                    from response import blocking_overview as bo
                    r = await bo.reblock_one(db, {"type": "country", "value": cc, "reason": reason}, who)
                    res.update(done=r["restored"], detail=f"geo-block {cc} — {', '.join(r['where']) or 'no WAF site to apply it to'}")
            elif t == "alert":
                entity = key if rule.get("window") else (ev.get(IP_FIELD.get(event_type) or "") or ev.get(HASH_FIELD.get(event_type) or "")
                                                          or ev.get("process_name") or ev.get("sender") or ev.get("username") or rule["name"])
                raised = await _alert(db, rule, int(a.get("severity", 4)), bool(a.get("notify", True)), agent, str(entity),
                                      f"Policy '{rule['name']}' matched {event_type} event" + (f"s: {count} in {rule['window']['minutes']} min for {key}" if rule.get("window") else "")
                                      + f" — {', '.join(describe_action(x, ev, event_type) for x in rule.get('actions') or [] if x['type'] != 'alert') or 'alert only'}",
                                      count=count)
                res.update(done=True, detail=desc + (" — raised" if raised else " — merged into the open alert"))
            elif t == "tag":
                res.update(done=True, detail=f"tagged '{a.get('tag')}'")
        except Exception as e:                                    # noqa: BLE001
            res["detail"] = f"{desc}: failed — {e}"
            res["error"] = True
        out.append(res)
    return out


async def fire(db, rd: dict, event_type: str, ev: dict, key: str, count: int = 1) -> dict:
    """A rule matched (one event, or one window group): run the actions, record the hit."""
    if not _dedup((rd["id"], key)):
        return {"deduped": True}
    # once per window, surviving restarts: a hit of this rule for this entity inside the window
    win = int((rd.get("window") or {}).get("minutes") or ACTION_DEDUP_MINUTES)
    recent = (await db.execute(select(ThreatHits.id).where(ThreatHits.rule_id == rd["id"], ThreatHits.entity == key,
                                                           ThreatHits.timestamp >= _now() - timedelta(minutes=win)).limit(1))).first()
    if recent and not rd.get("_force"):
        return {"deduped": True}
    results = await run_actions(db, rd, event_type, ev, key, count=count, execute=True)
    done = [r for r in results if r["done"]]
    errors = [r for r in results if r.get("error")]
    if rd.get("dry_run"):
        action = "dry_run"
    elif errors and not done:
        action = "error"
    elif any(r["type"] in ("block_ip", "waf_block", "block_software", "geo_block") and r["done"] for r in results):
        action = "blocked"
    elif any(r["type"] == "kill_process" and r["done"] for r in results):
        action = "kill"
    elif any(r["type"] == "alert" and r["done"] for r in results):
        action = "alert"
    elif any(r["type"] == "tag" and r["done"] for r in results):
        action = "tag"
    else:
        action = "seen"
    detail = "; ".join(r["detail"] for r in results)
    await autoblock.record_hit(db, kind="rule", rule_id=rd["id"], rule_name=rd["name"], event_type=event_type, event_ref=event_ref(event_type, ev),
                               agent_name=ev.get("agent_name"), site=site_of(ev), entity=key, action=action, action_detail=detail, event=ev)
    from sqlalchemy import update
    await db.execute(update(ThreatRules).where(ThreatRules.id == rd["id"]).values(
        hits=ThreatRules.hits + 1, last_hit_at=_now(), last_error=("; ".join(r["detail"] for r in errors)[:1000] or None)))
    scopes = [s for r in results for s in (r.get("scopes") or [])]
    return {"action": action, "results": results, "scopes": scopes}


# ── entry points ─────────────────────────────────────────────────────────
_RULES: dict = {"at": 0.0, "rows": []}


async def live_rules(db, force: bool = False) -> list[dict]:
    """Enabled rules as dicts (cached 15 s; never ORM instances — they outlive the session)."""
    if not force and time.monotonic() - _RULES["at"] < 15 and _RULES["at"]:
        return _RULES["rows"]
    rows = (await db.execute(select(ThreatRules).where(ThreatRules.enabled.is_(True)).order_by(ThreatRules.priority, ThreatRules.id))).scalars().all()
    _RULES["rows"], _RULES["at"] = [rule_json(r) for r in rows], time.monotonic()
    return _RULES["rows"]


def invalidate():
    _RULES["at"] = 0.0


def group_key(rd: dict, ev: dict) -> str:
    gb = (rd.get("window") or {}).get("group_by")
    if gb:
        return str(ev.get(gb) or "?")
    return str(ev.get(IP_FIELD.get(rd["event_type"]) or "") or ev.get(HASH_FIELD.get(rd["event_type"]) or "") or ev.get("process_name")
               or ev.get("sender") or ev.get("username") or ev.get("agent_name") or "event")


async def evaluate_events(db, event_type: str, events: list[dict], agent: Optional[str] = None) -> dict:
    """Per-event rules (no window) for a batch of one type. Returns {"fired", "scopes"}."""
    rules = [r for r in await live_rules(db) if r["event_type"] == event_type and not r["window"]]
    if event_type == "network":
        rules += [r for r in await live_rules(db) if r["event_type"] == "dns" and not r["window"]]
    if not rules:
        return {"fired": 0, "scopes": []}
    groups = await agent_groups(db)
    fired, scopes = 0, []
    for ev in events:
        if agent and not ev.get("agent_name"):
            ev = {**ev, "agent_name": agent}
        for rd in rules:
            if not matches(rd, ev, groups):
                continue
            res = await fire(db, rd, rd["event_type"], ev, group_key(rd, ev))
            if not res.get("deduped"):
                fired += 1
                scopes += res.get("scopes") or []
    return {"fired": fired, "scopes": scopes}


async def evaluate_batch(agent: str, events: list[dict]) -> int:
    """Ingest hook (mqtt_consumer): agent events through the per-event rules. Never raises."""
    from db.db import get_async_session
    try:
        by_type: dict[str, list[dict]] = {}
        for ev in events:
            et = {"network": "network", "process": "process", "file": "file", "authentication": "auth"}.get(ev.get("category"))
            if et:
                by_type.setdefault(et, []).append(ev)
        if not by_type:
            return 0
        n, scopes = 0, []
        async with get_async_session() as db:
            if not await live_rules(db):
                return 0
            for et, evs in by_type.items():
                r = await evaluate_events(db, et, evs, agent=agent)
                n += r["fired"]; scopes += r["scopes"]
            await db.commit()
            if scopes:
                from waf_engine import containment
                await containment.push_scopes(db, scopes)
        return n
    except Exception as e:                                        # noqa: BLE001
        print(f"[threat] policy evaluation skipped for {agent}: {e}")
        return 0


def _windowed(rd: dict, rows: list[dict], groups: dict) -> dict[str, list[dict]]:
    by: dict[str, list[dict]] = {}
    for ev in rows:
        if matches(rd, ev, groups):
            by.setdefault(group_key(rd, ev), []).append(ev)
    return {k: v for k, v in by.items() if len(v) >= int(rd["window"]["count"])}


async def sweep(db) -> dict:
    """Windowed rules over the rows of their window. Returns {"rules", "fired", "scopes"}."""
    rules = [r for r in await live_rules(db) if r["window"]]
    if not rules:
        return {"rules": 0, "fired": 0, "scopes": []}
    groups = await agent_groups(db)
    cache: dict[tuple, list[dict]] = {}
    fired, scopes = 0, []
    for rd in rules:
        minutes = int(rd["window"]["minutes"])
        key = (rd["event_type"], minutes)
        if key not in cache:
            try:
                cache[key] = await load_rows(db, rd["event_type"], _now() - timedelta(minutes=minutes))
            except Exception as e:                                # noqa: BLE001
                from sqlalchemy import update
                await db.execute(update(ThreatRules).where(ThreatRules.id == rd["id"]).values(last_error=f"could not read {rd['event_type']} events: {e}"[:1000]))
                continue
        for k, evs in _windowed(rd, cache[key], groups).items():
            res = await fire(db, rd, rd["event_type"], evs[0], k, count=len(evs))
            if not res.get("deduped"):
                fired += 1; scopes += res.get("scopes") or []
    return {"rules": len(rules), "fired": fired, "scopes": scopes}


async def test_run(db, rule: dict, hours: int = 24, sample: int = 50) -> dict:
    """"Test against the last 24 h": which events would have matched and what each action
    would have done. Nothing is blocked, killed or alerted."""
    rd = {**validate(rule), "id": rule.get("id"), "dry_run": True}
    since = _now() - timedelta(hours=hours)
    rows = await load_rows(db, rd["event_type"], since)
    groups = await agent_groups(db)
    out = {"event_type": rd["event_type"], "hours": hours, "scanned": len(rows), "truncated": len(rows) >= MAX_ROWS,
           "matched": 0, "would_fire": 0, "groups": [], "sample": [], "actions": []}
    if rd.get("window"):
        by = _windowed(rd, rows, groups)
        matched_all = sum(1 for ev in rows if matches(rd, ev, groups))
        out["matched"] = matched_all
        out["would_fire"] = len(by)
        for k, evs in sorted(by.items(), key=lambda kv: -len(kv[1]))[:50]:
            acts = await run_actions(db, rd, rd["event_type"], evs[0], k, count=len(evs), execute=False)
            out["groups"].append({"key": k, "count": len(evs), "first": _iso(evs[-1].get("timestamp")), "last": _iso(evs[0].get("timestamp")),
                                  "sample": autoblock.trim_event(evs[0]), "actions": [a["detail"] for a in acts]})
        out["sample"] = [autoblock.trim_event(ev) for evs in list(by.values())[:5] for ev in evs[:10]]
    else:
        hits = [ev for ev in rows if matches(rd, ev, groups)]
        out["matched"] = out["would_fire"] = len(hits)
        out["sample"] = [autoblock.trim_event(ev) for ev in hits[:sample]]
        if hits:
            acts = await run_actions(db, rd, rd["event_type"], hits[0], group_key(rd, hits[0]), execute=False)
            out["actions"] = [a["detail"] for a in acts]
    return out


def _iso(v):
    return v.isoformat() if hasattr(v, "isoformat") else v


async def rule_hits(db, rule_id: int, hours: int = 24 * 7, limit: int = 100) -> list[dict]:
    from threat.store import hit_json
    rows = (await db.execute(select(ThreatHits).where(ThreatHits.rule_id == rule_id, ThreatHits.timestamp >= _now() - timedelta(hours=hours))
                             .order_by(ThreatHits.timestamp.desc()).limit(limit))).scalars().all()
    return [hit_json(h) for h in rows]


async def hit_counts(db, hours: int = 24) -> dict[int, int]:
    rows = (await db.execute(select(ThreatHits.rule_id, func.count()).where(ThreatHits.kind == "rule", ThreatHits.timestamp >= _now() - timedelta(hours=hours))
                             .group_by(ThreatHits.rule_id))).all()
    return {int(k): int(n) for k, n in rows if k is not None}
