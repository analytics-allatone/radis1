"""
response/blocking_overview.py — ONE view of everything the platform blocks (v8.9).

The customer asked for a single dashboard that lists every blocked item with
who blocked it, why, and — above all — WHERE it is actually enforced. Blocks
live in several places and are enforced by different machines:

    type        source of truth                     enforced by
    ip          blocked_ips (+ site ip_acl deny)    WAF gateways (global blocklist, every served
                                                    site in enforce mode) + endpoint agents in scope
    country     waf_rules kind=geo_block            gateways serving the site (need a GeoIP database)
    path        waf_rules kind=custom action=block  gateways serving the site
    category    waf_rules managed kinds action=block gateways serving the site (ModSecurity/CRS)
    software    software_blocks                     endpoint agents in scope
    ai_provider ai_providers.policy=block /          endpoint agents whose AI policy is in enforce mode
                ai_agent_policies.overrides
    email       email_list_entries list_type=block  the email policy server (needs an enabled connector)

Nothing here is a new source of truth: `collect()` reads those tables plus the
agents' enforcement reports (ip_block_agent_state), the gateways' served /
applied bundle versions, the attempt tables (waf_events, ip_block_events,
software_block_events, ai_block_events, email hits) and the audit log, and
derives one row per blocked item with an enforcement matrix and attempt counts.

Gateway logic: a bundle's version is a hash of the rendered configuration, so
a gateway enforces a change once it fetched a bundle AFTER the change
(served_at >= blocked_at) and applied that version (applied_version ==
served_version). A site only denies anything when its mode is `enforce`
(gateway_render puts no deny rules in monitor/off mode), and geo blocks need
the gateway's GeoIP database.

`unblock_items()` / `reblock_items()` release and restore an item everywhere
through the existing paths (containment.release_ip, software/AI/email rows,
WAF rule edits) and write one audit row per item with a snapshot the dashboard
uses for "Undo".
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from sqlalchemy import select, func, or_, and_, cast
from sqlalchemy.dialects.postgresql import INET

from models.aiflow_model import AiProviders, AiAgentPolicies, AiBlockEvents
from models.audit_log_model import AuditLogs
from models.email_model import EmailConnectors, EmailListEntries
from models.response_model import BlockedIps, IpBlockEvents, SoftwareBlocks, SoftwareBlockEvents
from models.waf_gateway_model import WafGatewayGroups
from models.waf_model import WafSites, WafRules, WafEvents, WafGateways, WafHosts
from response import endpoint_block as eb
from response import software_block as sb
from waf_engine import containment

TYPES = ("ip", "country", "path", "category", "software", "ai_provider", "email")
STATES = ("enforced", "partial", "pending", "not_enforced")
MANAGED_KINDS = {"sqli": "SQL injection", "xss": "Cross-site scripting", "rce": "Remote code execution",
                 "lfi": "File inclusion", "protocol": "HTTP protocol violations", "bot": "Bad bots & automation",
                 "scanner": "Vulnerability scanners"}
GATEWAY_ONLINE_SECONDS = 90
RECENT_UNBLOCK_HOURS = 24
UNBLOCK_ACTION = "response.blocking.unblock"
REBLOCK_ACTION = "response.blocking.reblock"
_IP_SQL_RE = r"^(([0-9]{1,3}\.){3}[0-9]{1,3}|[0-9a-fA-F:]*:[0-9a-fA-F:.]*)$"


def _src_inet():
    """waf_events.src_ip as inet, NULL for anything that is not an address (the CASE keeps
    the cast from running on malformed strings, whatever order Postgres evaluates the WHERE)."""
    from sqlalchemy import case
    return case((WafEvents.src_ip.op("~")(_IP_SQL_RE), cast(WafEvents.src_ip, INET)), else_=None)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(ts) -> Optional[str]:
    if not ts:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.isoformat()


def _aware(ts: Optional[datetime]) -> Optional[datetime]:
    if ts is None:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def item_key(kind: str, value: str) -> str:
    return f"{kind}:{value}"


def split_key(key: str) -> tuple[str, str]:
    kind, _, value = (key or "").partition(":")
    if kind not in TYPES or not value:
        raise ValueError(f"'{key}' is not a blocking item key (type:value)")
    return kind, value


def _glob_re(pattern: str):
    """A custom-rule path glob ("/admin/*") as a regex for matching event paths."""
    pat = (pattern or "").split("?")[0]
    return re.compile("^" + ".*".join(re.escape(p) for p in pat.split("*")) + ("" if pat.endswith("*") else "$"))


# ── context: everything the rows are derived from ─────────────────────────
class _Ctx:
    def __init__(self):
        self.now = _now()
        self.sites: list[WafSites] = []
        self.rules: list[WafRules] = []
        self.gateways: list[dict] = []
        self.served_site_ids: set[int] = set()       # sites some gateway bundle contains
        self.site_gateways: dict[int, list[dict]] = {}
        self.agents: list[dict] = []
        self.st_map: dict = {}
        self.hash_by_agent: dict[str, str] = {}
        self.ip_rows: list[BlockedIps] = []
        self.sw_rows: list[SoftwareBlocks] = []
        self.audit: dict[tuple, dict] = {}
        self.recent_unblocks: list[dict] = []


async def _gateways(db, ctx: _Ctx) -> None:
    groups = {g.id: g for g in (await db.execute(select(WafGatewayGroups))).scalars().all()}
    hosts = {(h.name or "").strip().lower(): h for h in (await db.execute(select(WafHosts))).scalars().all()}
    proxied_sites = set()
    for s in ctx.sites:
        rec = hosts.get((s.hostname or "").strip().lower())
        if rec is None or rec.proxied:
            proxied_sites.add(s.id)
    out = []
    for g in (await db.execute(select(WafGateways).order_by(WafGateways.name))).scalars().all():
        last_seen = _aware(g.last_seen)
        live = bool(last_seen and (ctx.now - last_seen).total_seconds() < GATEWAY_ONLINE_SECONDS)
        grp = groups.get(g.group_id)
        site_ids = set(grp.site_ids) if grp is not None and grp.site_ids is not None else None
        serves = {sid for sid in proxied_sites if site_ids is None or sid in site_ids}
        geo = g.geo or {}
        d = {"id": g.id, "name": g.name, "live": live, "status": (g.status if live or g.status == "pending" else "offline"),
             "group": grp.name if grp else None, "served_version": g.served_version, "applied_version": g.applied_version,
             "served_at": _aware(g.served_at), "applied_at": _aware(g.applied_at), "last_seen": last_seen,
             "failing": (g.sync_failures or 0) > 0 or g.status == "error", "last_error": g.last_error,
             "agent_version": g.agent_version, "geoip": bool(geo.get("loaded")) if g.geo is not None else bool(g.geoip),
             "sites": serves}
        out.append(d)
        for sid in serves:
            ctx.site_gateways.setdefault(sid, []).append(d)
    ctx.gateways = out
    ctx.served_site_ids = {sid for g in out for sid in g["sites"]}


def gateway_state(g: dict, since: Optional[datetime], needs_geo: bool = False) -> dict:
    """One gateway's enforcement of a change made at `since`."""
    base = {"id": g["id"], "name": g["name"], "group": g["group"], "status": g["status"],
            "served_version": g["served_version"], "applied_version": g["applied_version"],
            "served_at": _iso(g["served_at"]), "applied_at": _iso(g["applied_at"]), "last_seen": _iso(g["last_seen"]),
            "agent_version": g["agent_version"], "geoip": g["geoip"]}
    if g["status"] == "pending":
        return {**base, "state": "pending", "note": "gateway registered but it never synced"}
    if not g["live"]:
        return {**base, "state": "offline", "note": "gateway offline — applies the change when it reconnects"}
    if g["failing"]:
        return {**base, "state": "error", "note": g["last_error"] or "the gateway cannot apply its configuration"}
    served_after = bool(g["served_at"] and (since is None or g["served_at"] >= since))
    if not g["served_version"] or not served_after:
        return {**base, "state": "pending", "note": "the gateway has not fetched the changed configuration yet (syncs every ~10 s)"}
    if g["applied_version"] != g["served_version"]:
        return {**base, "state": "pending", "note": "configuration served, nginx reload not confirmed yet"}
    if needs_geo and not g["geoip"]:
        return {**base, "state": "no_geoip", "note": "no GeoIP database on this gateway — countries are not enforced here"}
    return {**base, "state": "applied", "note": None}


async def _agents(db, ctx: _Ctx) -> None:
    ctx.agents = await eb.agent_index(db)
    ctx.st_map = await eb.states(db)
    ctx.ip_rows = await eb.active_rows(db)
    ctx.sw_rows = await sb.live_rules(db)
    for a in ctx.agents:
        eff = await eb.effective_list(db, a["agent_name"], rows=ctx.ip_rows, agents=ctx.agents, software=ctx.sw_rows)
        ctx.hash_by_agent[a["agent_name"]] = eff["hash"]


def _agents_for(ctx: _Ctx, row, kind: str) -> list[dict]:
    out = []
    for a in ctx.agents:
        if not eb.row_applies(row, a["agent_name"], a["group"]):
            continue
        st = ctx.st_map.get(a["agent_name"])
        h = ctx.hash_by_agent.get(a["agent_name"], "")
        if kind == "ip":
            d = eb.agent_status_for(a, st, h, row.ip, eb.row_direction(row))
        else:
            d = sb.agent_rule_status(a, st, row, h)
        d["version"] = a.get("version")
        out.append(d)
    return out


# ── audit: who blocked what, and what was unblocked recently ─────────────
async def _audit(db, ctx: _Ctx) -> None:
    acts = ("waf.block", "waf.unblock", "response.block", "aiflows.workstation.policy", "aiflows.provider.policy",
            "email.list.block.add", UNBLOCK_ACTION, REBLOCK_ACTION)
    rows = (await db.execute(select(AuditLogs).where(AuditLogs.action.in_(acts), AuditLogs.outcome == "success")
                             .order_by(AuditLogs.created_at.desc()).limit(4000))).scalars().all()
    recent_since = ctx.now - timedelta(hours=RECENT_UNBLOCK_HOURS)
    for r in rows:
        d = r.detail or {}
        who, at = r.actor_email, _aware(r.created_at)
        if r.action == "waf.block":
            kind = {"ip": "ip", "country": "country", "path": "path", "kind": "category"}.get(r.target_type)
            for v in d.get("values") or []:
                ctx.audit.setdefault((kind, v), {"by": who, "at": at, "reason": d.get("reason")})
        elif r.action == REBLOCK_ACTION:
            snap = d.get("snapshot") or {}
            if snap.get("type") and snap.get("value") is not None:
                ctx.audit.setdefault((snap["type"], str(snap["value"])), {"by": who, "at": at, "reason": snap.get("reason")})
        elif r.action == "aiflows.workstation.policy":
            for prov, pol in (d.get("overrides") or {}).items():
                if pol == "block":
                    ctx.audit.setdefault(("ai_provider", f"{r.target_id}/{prov}"), {"by": who, "at": at})
        elif r.action == "email.list.block.add":
            for v in d.get("values") or []:
                ctx.audit.setdefault(("email", v), {"by": who, "at": at, "reason": d.get("note")})
        elif r.action == UNBLOCK_ACTION and at and at >= recent_since:
            snap = d.get("snapshot")
            if snap and snap.get("key"):
                ctx.recent_unblocks.append({"snapshot": snap, "by": who, "at": at, "audit_id": r.id})


# ── attempt counters ──────────────────────────────────────────────────────
def _today(ctx: _Ctx) -> datetime:
    return ctx.now.replace(hour=0, minute=0, second=0, microsecond=0)


async def _counts(db, ctx: _Ctx, model_ts, key_col, conds: list) -> dict[str, dict]:
    """{key: {"total", "today", "last"}} for events where any (key == v AND ts >= since_v)."""
    if not conds:
        return {}
    today = _today(ctx)
    rows = (await db.execute(
        select(key_col, func.count(), func.count().filter(model_ts >= today), func.max(model_ts))
        .where(or_(*conds)).group_by(key_col))).all()
    return {str(k): {"total": int(n), "today": int(t), "last": _iso(last)} for k, n, t, last in rows if k is not None}


async def _waf_counts(db, ctx: _Ctx, items: list[dict]) -> None:
    """WAF events the gateways blocked, per item (exact IPs, CIDRs, countries, paths, categories)."""
    blocked = WafEvents.action == "block"
    # exact IPs
    conds = [and_(WafEvents.src_ip == it["value"], WafEvents.timestamp >= it["_since"]) for it in items
             if it["type"] == "ip" and "/" not in it["value"]]
    by_ip = await _counts(db, ctx, WafEvents.timestamp, WafEvents.src_ip, [and_(blocked, c) for c in conds])
    for it in items:
        if it["type"] == "ip" and "/" not in it["value"]:
            it["_waf"] = by_ip.get(it["value"])
    # ranges: inet containment (strings that are not addresses are filtered first)
    for it in [x for x in items if x["type"] == "ip" and "/" in x["value"]][:200]:
        row = (await db.execute(select(func.count(), func.count().filter(WafEvents.timestamp >= _today(ctx)),
                                       func.max(WafEvents.timestamp))
                                .where(blocked, WafEvents.timestamp >= it["_since"],
                                       _src_inet().op("<<=")(cast(it["value"], INET))))).first()
        if row and row[0]:
            it["_waf"] = {"total": int(row[0]), "today": int(row[1]), "last": _iso(row[2])}
    # countries
    conds = [and_(WafEvents.src_country == it["value"], WafEvents.timestamp >= it["_since"]) for it in items if it["type"] == "country"]
    by_cc = await _counts(db, ctx, WafEvents.timestamp, WafEvents.src_country,
                          [and_(blocked, WafEvents.rule_kind == "geo_block", c) for c in conds])
    # categories
    conds = [and_(WafEvents.rule_kind == it["value"], WafEvents.timestamp >= it["_since"]) for it in items if it["type"] == "category"]
    by_kind = await _counts(db, ctx, WafEvents.timestamp, WafEvents.rule_kind, [and_(blocked, c) for c in conds])
    # paths: custom rule hits, matched on the event path against the glob
    paths = [it for it in items if it["type"] == "path"]
    by_path: dict[str, dict] = {}
    if paths:
        since = min(it["_since"] for it in paths)
        rows = (await db.execute(select(WafEvents.path, func.count(), func.count().filter(WafEvents.timestamp >= _today(ctx)),
                                        func.max(WafEvents.timestamp), func.min(WafEvents.timestamp))
                                 .where(blocked, WafEvents.rule_kind == "custom", WafEvents.timestamp >= since)
                                 .group_by(WafEvents.path).limit(5000))).all()
        for it in paths:
            rx = _glob_re(it["value"])
            tot = tod = 0
            last = None
            for p, n, t, mx, mn in rows:
                if p and rx.match(p.split("?")[0]) and _aware(mx) >= it["_since"]:
                    tot += int(n); tod += int(t)
                    last = max(last, _aware(mx)) if last else _aware(mx)
            if tot:
                by_path[it["value"]] = {"total": tot, "today": tod, "last": _iso(last)}
    for it in items:
        if it["type"] == "country":
            it["_waf"] = by_cc.get(it["value"])
        elif it["type"] == "category":
            it["_waf"] = by_kind.get(it["value"])
        elif it["type"] == "path":
            it["_waf"] = by_path.get(it["value"])


async def _endpoint_counts(db, ctx: _Ctx, items: list[dict]) -> None:
    conds = [and_(IpBlockEvents.block_ip == it["value"], IpBlockEvents.timestamp >= it["_since"]) for it in items if it["type"] == "ip"]
    if conds:
        today = _today(ctx)
        rows = (await db.execute(select(IpBlockEvents.block_ip, func.coalesce(func.sum(IpBlockEvents.attempts), 0),
                                        func.coalesce(func.sum(IpBlockEvents.attempts).filter(IpBlockEvents.timestamp >= today), 0),
                                        func.max(IpBlockEvents.timestamp))
                                 .where(or_(*conds)).group_by(IpBlockEvents.block_ip))).all()
        m = {k: {"total": int(n), "today": int(t), "last": _iso(last)} for k, n, t, last in rows}
        for it in items:
            if it["type"] == "ip":
                it["_ep"] = m.get(it["value"])
    conds = [and_(SoftwareBlockEvents.rule_id == it["_id"], SoftwareBlockEvents.timestamp >= it["_since"]) for it in items if it["type"] == "software"]
    if conds:
        today = _today(ctx)
        rows = (await db.execute(select(SoftwareBlockEvents.rule_id, func.coalesce(func.sum(SoftwareBlockEvents.attempts), 0),
                                        func.coalesce(func.sum(SoftwareBlockEvents.attempts).filter(SoftwareBlockEvents.timestamp >= today), 0),
                                        func.max(SoftwareBlockEvents.timestamp))
                                 .where(or_(*conds)).group_by(SoftwareBlockEvents.rule_id))).all()
        m = {int(k): {"total": int(n), "today": int(t), "last": _iso(last)} for k, n, t, last in rows}
        for it in items:
            if it["type"] == "software":
                it["_ep"] = m.get(it["_id"])
    ai = [it for it in items if it["type"] == "ai_provider"]
    if ai:
        today = _today(ctx)
        conds = []
        for it in ai:
            c = and_(AiBlockEvents.provider_name == it["_provider"], AiBlockEvents.timestamp >= it["_since"])
            if it["_agent"]:
                c = and_(c, AiBlockEvents.agent_name == it["_agent"])
            conds.append(c)
        rows = (await db.execute(select(AiBlockEvents.agent_name, AiBlockEvents.provider_name, func.count(),
                                        func.count().filter(AiBlockEvents.timestamp >= today), func.max(AiBlockEvents.timestamp))
                                 .where(AiBlockEvents.action == "blocked", or_(*conds))
                                 .group_by(AiBlockEvents.agent_name, AiBlockEvents.provider_name))).all()
        for it in ai:
            tot = tod = 0
            last = None
            for a, p, n, t, mx in rows:
                if p == it["_provider"] and (not it["_agent"] or a == it["_agent"]):
                    tot += int(n); tod += int(t)
                    last = max(last, _aware(mx)) if last else _aware(mx)
            if tot:
                it["_ep"] = {"total": tot, "today": tod, "last": _iso(last)}


def _merge_attempts(*parts) -> dict:
    tot = tod = 0
    last = None
    for p in parts:
        if not p:
            continue
        tot += p.get("total", 0); tod += p.get("today", 0)
        if p.get("last") and (last is None or p["last"] > last):
            last = p["last"]
    return {"total": tot, "today": tod, "last": last}


# ── enforcement verdict ───────────────────────────────────────────────────
def _verdict(gateways: list[dict], sites: list[dict], agents: list[dict], reasons: list[str],
             needs_gateways: bool, needs_agents: bool, server: Optional[dict] = None) -> dict:
    gw_ok = sum(1 for g in gateways if g["state"] == "applied")
    gw_pending = sum(1 for g in gateways if g["state"] == "pending")
    gw_offline = sum(1 for g in gateways if g["state"] == "offline")
    gw_err = sum(1 for g in gateways if g["state"] in ("error", "no_geoip"))
    site_ok = sum(1 for s in sites if s["enforced"])
    ag = eb.summarize(agents)
    ag_ok, ag_pending, ag_err = ag["enforced"], ag["pending"] + ag["offline"], ag["error"] + ag["partial"] + ag["skipped"]
    enforcing = []
    pending = []
    if needs_gateways:
        if gw_ok and site_ok:
            enforcing.append(f"{gw_ok} gateway{'s' if gw_ok != 1 else ''} · {site_ok} site{'s' if site_ok != 1 else ''}")
        elif gw_pending:
            pending.append(f"{gw_pending} gateway{'s' if gw_pending != 1 else ''} syncing")
        elif gateways and gw_offline == len(gateways):
            reasons.append("every WAF gateway is offline")
        elif gateways and gw_err and not gw_ok:
            errs = [g for g in gateways if g["state"] == "error"]
            if errs and len(errs) + gw_offline == len(gateways):
                reasons.append("the WAF gateways cannot apply their configuration: " + (errs[0].get("note") or "sync error"))
    if needs_agents:
        if ag_ok:
            enforcing.append(f"{ag_ok} agent{'s' if ag_ok != 1 else ''}")
        if ag_pending:
            pending.append(f"{ag_pending} agent{'s' if ag_pending != 1 else ''} pending")
    if server is not None:
        if server.get("enforced"):
            enforcing.append(server.get("label") or "email policy server")
        elif server.get("note"):
            reasons.append(server["note"])
    if enforcing and not pending and not gw_err and not ag_err and not reasons:
        state = "enforced"
    elif enforcing:
        state = "partial"
    elif pending and not reasons:
        state = "pending"
    else:
        state = "not_enforced"
    if state == "not_enforced" and not reasons:
        reasons.append("nothing enforces this block yet")
    gw_pending += gw_offline
    return {"state": state, "enforcing": enforcing, "pending": pending, "reasons": reasons,
            "gateways": {"total": len(gateways), "applied": gw_ok, "pending": gw_pending, "error": gw_err},
            "sites": {"total": len(sites), "enforced": site_ok}, "agents": ag}


def _site_entry(ctx: _Ctx, s: WafSites, how: str, since: Optional[datetime], needs_geo: bool = False,
                rule_enabled: bool = True) -> tuple[dict, list[dict], list[str]]:
    """(site row, gateway rows for that site, reasons) — a site enforces when it is in enforce
    mode, some gateway serves it and that gateway applied the change."""
    reasons = []
    gws = [gateway_state(g, since, needs_geo) for g in ctx.site_gateways.get(s.id, [])]
    applied = any(g["state"] == "applied" for g in gws)
    note = None
    if not rule_enabled:
        note = "rule disabled"; reasons.append(f"{s.hostname}: the rule is disabled")
    elif s.mode != "enforce":
        note = f"site in {s.mode or 'monitor'} mode — detections are logged, nothing is denied"
        reasons.append(f"{s.hostname} is in {s.mode or 'monitor'} mode")
    elif s.id not in ctx.served_site_ids:
        note = "no gateway serves this site (DNS only, or no gateway registered)"
        reasons.append(f"no gateway serves {s.hostname}")
    elif not gws:
        note = "no gateway serves this site"
        reasons.append(f"no gateway serves {s.hostname}")
    elif not applied:
        note = "waiting for the gateways to apply the change"
    return ({"site_id": s.id, "hostname": s.hostname, "mode": s.mode, "how": how, "enforced": bool(applied and note is None),
             "note": note, "gateways": [g["name"] for g in gws if g["state"] == "applied"]}, gws, reasons)


def _dedupe_gateways(lists: Iterable[list[dict]]) -> list[dict]:
    seen: dict[int, dict] = {}
    for lst in lists:
        for g in lst:
            cur = seen.get(g["id"])
            # keep the "worst" state per gateway so one bad site shows up
            rank = {"applied": 0, "no_geoip": 1, "pending": 2, "offline": 3, "error": 4}
            if cur is None or rank.get(g["state"], 2) > rank.get(cur["state"], 2):
                seen[g["id"]] = g
    return sorted(seen.values(), key=lambda g: g["name"])


# ── item builders ─────────────────────────────────────────────────────────
def _base(kind: str, value: str, label: str, **kw) -> dict:
    return {"key": item_key(kind, value), "type": kind, "value": value, "label": label, "detail": None,
            "reason": None, "blocked_by": None, "blocked_at": None, "source": None, "direction": None,
            "scope": None, "scope_groups": [], "scope_agents": [], "scope_label": None, "expires_at": None,
            "active": True, **kw}


def _ip_items(ctx: _Ctx) -> list[dict]:
    hosts = {s.id: s for s in ctx.sites}
    acl_sites: dict[str, list[WafSites]] = {}
    acl_enabled: dict[int, bool] = {}
    for r in ctx.rules:
        if r.kind != "ip_acl":
            continue
        acl_enabled[r.site_id] = bool(r.enabled)
        for d in (r.config or {}).get("deny", []):
            try:
                key = containment.norm_addr(d)
            except ValueError:
                key = d
            if r.site_id in hosts:
                acl_sites.setdefault(key, []).append(hosts[r.site_id])
    items = []
    seen = set()
    for row in ctx.ip_rows:
        since = _aware(row.blocked_at or row.created_at)
        it = _base("ip", row.ip, row.ip, reason=row.reason, blocked_by=row.created_by, blocked_at=_iso(since),
                   source=row.source, direction=eb.row_direction(row), scope=eb.row_scope(row),
                   scope_groups=list(row.scope_groups or []), scope_agents=list(row.scope_agents or []),
                   scope_label=eb.scope_label(row), expires_at=_iso(getattr(row, "expires_at", None)),
                   _since=since or ctx.now - timedelta(days=3650), _row=row)
        it["detail"] = ("range" if "/" in row.ip else None)
        # sites: every served site denies the global blocklist; ACL entries on top
        sites, gw_lists, reasons = [], [], []
        acl_for = {s.id for s in acl_sites.get(row.ip, [])}
        for s in ctx.sites:
            how = "blocklist + ip_acl" if s.id in acl_for else "blocklist"
            se, gws, rs = _site_entry(ctx, s, how, since)
            sites.append(se); gw_lists.append(gws); reasons += rs
        gateways = _dedupe_gateways(gw_lists) if ctx.sites else [gateway_state(g, since) for g in ctx.gateways]
        if not ctx.gateways:
            reasons.append("no WAF gateway registered")
        elif not ctx.sites:
            reasons.append("no WAF site protected")
        agents = _agents_for(ctx, row, "ip")
        if eb.row_scope(row) == "none":
            reasons.append("scope is perimeter only — no endpoint agent enforces it")
        elif not agents:
            reasons.append("no enrolled agent is in its scope")
        for a in agents:
            if a["status"] in ("pending", "error") and "v8.8" in (a.get("note") or ""):
                reasons.append(f"{a['agent_name']} runs an agent older than v8.8")
        it.update(sites=sites, gateways=gateways, agents=agents,
                  enforcement=_verdict(gateways, sites, agents, _uniq(reasons), needs_gateways=True,
                                       needs_agents=eb.row_scope(row) != "none"))
        items.append(it); seen.add(row.ip)
    # addresses that are only on a site's deny list (blocked from a site policy, never on the blocklist)
    for ip, slist in sorted(acl_sites.items()):
        if ip in seen:
            continue
        au = ctx.audit.get(("ip", ip)) or {}
        since = au.get("at")
        it = _base("ip", ip, ip, reason=au.get("reason") or "on the site IP deny list", blocked_by=au.get("by"),
                   blocked_at=_iso(since), source="site policy", direction="inbound", scope="none",
                   scope_label="WAF sites only", _since=since or ctx.now - timedelta(days=3650), _row=None)
        sites, gw_lists, reasons = [], [], []
        for s in slist:
            se, gws, rs = _site_entry(ctx, s, "ip_acl", since, rule_enabled=acl_enabled.get(s.id, True))
            sites.append(se); gw_lists.append(gws); reasons += rs
        gateways = _dedupe_gateways(gw_lists)
        reasons.append("not on the global blocklist — endpoint agents do not enforce it")
        it.update(sites=sites, gateways=gateways, agents=[],
                  enforcement=_verdict(gateways, sites, [], _uniq(reasons), needs_gateways=True, needs_agents=False))
        items.append(it)
    return items


def _uniq(xs: list[str]) -> list[str]:
    out = []
    for x in xs:
        if x not in out:
            out.append(x)
    return out


def _waf_rule_items(ctx: _Ctx) -> list[dict]:
    hosts = {s.id: s for s in ctx.sites}
    by_value: dict[tuple, list[tuple[WafSites, WafRules]]] = {}
    for r in ctx.rules:
        s = hosts.get(r.site_id)
        if s is None:
            continue
        if r.kind == "geo_block" and r.action == "block":
            for cc in (r.config or {}).get("countries", []):
                by_value.setdefault(("country", str(cc).upper()), []).append((s, r))
        elif r.kind == "custom" and r.action == "block" and (r.config or {}).get("match", "path") == "path":
            pat = (r.config or {}).get("pattern")
            if pat:
                by_value.setdefault(("path", pat), []).append((s, r))
        elif r.kind in MANAGED_KINDS and r.action == "block":
            by_value.setdefault(("category", r.kind), []).append((s, r))
    items = []
    for (kind, value), pairs in sorted(by_value.items()):
        au = ctx.audit.get((kind, value)) or {}
        since = au.get("at") or max((_aware(r.updated_at or r.created_at) for _, r in pairs if (r.updated_at or r.created_at)),
                                    default=None)
        label = value if kind != "category" else MANAGED_KINDS.get(value, value)
        reason = au.get("reason") or next(((r.config or {}).get("reason") for _, r in pairs if (r.config or {}).get("reason")), None)
        it = _base(kind, value, label, reason=reason, blocked_by=au.get("by"), blocked_at=_iso(since),
                   source="WAF site policy", direction="inbound", scope="none", scope_label="WAF sites",
                   _since=since or ctx.now - timedelta(days=3650))
        if kind == "category":
            it["detail"] = f"managed rule set {value}"
        elif kind == "path":
            it["detail"] = "custom path rule"
        sites, gw_lists, reasons = [], [], []
        for s, r in pairs:
            se, gws, rs = _site_entry(ctx, s, r.kind, since, needs_geo=(kind == "country"), rule_enabled=bool(r.enabled))
            sites.append(se); gw_lists.append(gws); reasons += rs
        gateways = _dedupe_gateways(gw_lists)
        if kind == "country" and gateways and all(g["state"] == "no_geoip" for g in gateways if g["state"] in ("applied", "no_geoip")):
            reasons.append("no gateway has a GeoIP database — countries cannot be matched")
        it.update(sites=sites, gateways=gateways, agents=[],
                  enforcement=_verdict(gateways, sites, [], _uniq(reasons), needs_gateways=True, needs_agents=False))
        items.append(it)
    return items


def _software_items(ctx: _Ctx) -> list[dict]:
    items = []
    for r in ctx.sw_rows:
        since = _aware(r.created_at)
        it = _base("software", str(r.id), r.name, reason=r.reason, blocked_by=r.created_by, blocked_at=_iso(since),
                   source="software block", direction=(r.net_direction if r.block_network else None), sha256=r.sha256,
                   scope=eb.row_scope(r), scope_label=eb.scope_label(r), expires_at=_iso(r.expires_at),
                   detail=sb.describe(r) + (f" · {r.path}" if r.path else "") + (f" · {r.sha256[:12]}…" if r.sha256 else ""),
                   _since=since or ctx.now - timedelta(days=3650), _id=r.id, _row=r)
        agents = _agents_for(ctx, r, "software")
        reasons = [] if agents else ["no enrolled agent is in its scope"]
        for a in agents:
            if "v8.8" in (a.get("note") or ""):
                reasons.append(f"{a['agent_name']} runs an agent older than v8.8")
        it.update(sites=[], gateways=[], agents=agents,
                  enforcement=_verdict([], [], agents, _uniq(reasons), needs_gateways=False, needs_agents=True))
        items.append(it)
    return items


async def _ai_items(db, ctx: _Ctx) -> list[dict]:
    providers = (await db.execute(select(AiProviders).order_by(AiProviders.name))).scalars().all()
    pols = {p.agent_name: p for p in (await db.execute(select(AiAgentPolicies))).scalars().all()}
    agent_by_name = {a["agent_name"]: a for a in ctx.agents}
    items = []

    def status_for(agent_name: str, pol: Optional[AiAgentPolicies]) -> dict:
        a = agent_by_name.get(agent_name) or {"agent_name": agent_name, "online": False}
        base = {"agent_name": agent_name, "host_name": a.get("host_name"), "os": a.get("os"), "online": a.get("online"),
                "version": a.get("version"), "backend": ((pol.applied_detail or {}).get("backend") if pol else None)}
        if pol is None or pol.mode != "enforce":
            return {**base, "status": "not_enforcing", "note": "workstation AI policy is in observe mode — the agent only reports"}
        det = pol.applied_detail or {}
        if pol.applied_version != pol.version:
            return {**base, "status": "pending" if a.get("online") else "offline",
                    "note": f"policy v{pol.version} not confirmed yet (agent has v{pol.applied_version or 0})"}
        if det.get("error"):
            return {**base, "status": "error", "note": det["error"]}
        return {**base, "status": "enforced", "note": None, "applied_at": _iso(pol.applied_at)}

    for p in providers:
        if p.policy == "block":
            since = _aware(p.updated_at)
            agents = [status_for(n, pols.get(n)) for n in sorted(agent_by_name)]
            reasons = []
            if not agents:
                reasons.append("no agent enrolled")
            elif not any(x["status"] != "not_enforcing" for x in agents):
                reasons.append("no workstation AI policy is in enforce mode (AI flows → Workstations)")
            it = _base("ai_provider", f"*/{p.name}", p.name, detail="AI provider — every workstation", reason=p.notes,
                       blocked_by=(ctx.audit.get(("ai_provider", f"*/{p.name}")) or {}).get("by"), blocked_at=_iso(since),
                       source="AI catalog policy", direction="outbound", scope="all", scope_label="all workstations",
                       _since=since or ctx.now - timedelta(days=3650), _provider=p.name, _agent=None)
            vis = [x for x in agents if x["status"] != "not_enforcing"]
            it.update(sites=[], gateways=[], agents=agents,
                      enforcement=_verdict([], [], vis, _uniq(reasons), needs_gateways=False, needs_agents=True))
            items.append(it)
    for name, pol in sorted(pols.items()):
        for prov, v in sorted((pol.overrides or {}).items()):
            if v != "block":
                continue
            since = _aware(pol.updated_at)
            au = ctx.audit.get(("ai_provider", f"{name}/{prov}")) or {}
            st = status_for(name, pol)
            reasons = [] if st["status"] != "not_enforcing" else [f"{name}: AI policy is in observe mode"]
            vis = [st] if st["status"] != "not_enforcing" else []
            it = _base("ai_provider", f"{name}/{prov}", prov, detail=f"AI provider — workstation {name}", reason=pol.notes,
                       blocked_by=au.get("by") or pol.updated_by, blocked_at=_iso(au.get("at") or since),
                       source="workstation AI policy", direction="outbound", scope="agents", scope_label=name,
                       _since=since or ctx.now - timedelta(days=3650), _provider=prov, _agent=name)
            it.update(sites=[], gateways=[], agents=[st],
                      enforcement=_verdict([], [], vis, _uniq(reasons), needs_gateways=False, needs_agents=True))
            items.append(it)
    return items


async def _email_items(db, ctx: _Ctx) -> list[dict]:
    conns = (await db.execute(select(EmailConnectors))).scalars().all()
    live = [c for c in conns if c.enabled and c.status != "disabled"]
    ok = [c for c in live if c.status == "ok"]
    if not conns:
        server = {"enforced": False, "note": "no email connector configured — nothing scores mail (XDR → Email security)"}
    elif not live:
        server = {"enforced": False, "note": "every email connector is disabled"}
    elif not ok:
        server = {"enforced": False, "note": "the email connector reports an error: " + (live[0].last_error or "no successful poll yet")}
    else:
        server = {"enforced": True, "label": f"email policy server ({len(ok)} connector{'s' if len(ok) != 1 else ''})"}
    items = []
    rows = (await db.execute(select(EmailListEntries).where(EmailListEntries.list_type == "block")
                             .order_by(EmailListEntries.created_at.desc()))).scalars().all()
    for e in rows:
        since = _aware(e.created_at)
        expired = bool(e.expires_at and _aware(e.expires_at) <= ctx.now)
        au = ctx.audit.get(("email", e.value)) or {}
        it = _base("email", str(e.id), e.value, detail=f"email {e.kind} block", reason=e.note or au.get("reason"),
                   blocked_by=e.created_by or au.get("by"), blocked_at=_iso(since), source="email block list",
                   direction="inbound", scope="none", scope_label="mail flow", expires_at=_iso(e.expires_at),
                   _since=since or ctx.now - timedelta(days=3650), _id=e.id)
        reasons = ["entry expired"] if expired else []
        srv = {"enforced": False, "note": None} if expired else dict(server)
        it["server"] = {"label": "email policy server", "enforced": bool(srv.get("enforced")), "note": srv.get("note"),
                        "connectors": [{"name": c.name, "kind": c.kind, "status": c.status} for c in conns]}
        it["attempts"] = {"total": int(e.hits or 0), "today": None, "last": _iso(e.last_hit_at)}
        it.update(sites=[], gateways=[], agents=[],
                  enforcement=_verdict([], [], [], reasons, needs_gateways=False, needs_agents=False, server=srv))
        items.append(it)
    return items


# ── public API ────────────────────────────────────────────────────────────
async def collect(db, include_recent: bool = True) -> dict:
    """Every blocked item with its enforcement matrix and attempt counters, plus the
    recently unblocked ones (last 24 h, from the audit log) and the agent / gateway totals."""
    ctx = _Ctx()
    ctx.sites = (await db.execute(select(WafSites).order_by(WafSites.hostname))).scalars().all()
    ctx.rules = (await db.execute(select(WafRules).where(WafRules.enabled.is_(True)))).scalars().all() + \
                (await db.execute(select(WafRules).where(WafRules.enabled.is_(False), WafRules.kind == "ip_acl"))).scalars().all()
    await _gateways(db, ctx)
    await _agents(db, ctx)
    await _audit(db, ctx)
    items = _ip_items(ctx) + _waf_rule_items(ctx) + _software_items(ctx) + await _ai_items(db, ctx) + await _email_items(db, ctx)
    await _waf_counts(db, ctx, items)
    await _endpoint_counts(db, ctx, items)
    try:
        from av import service as av                                 # v9.1: per-connector antivirus results
        await av.annotate_items(db, items)
    except Exception as e:  # noqa: BLE001 — the dashboard must not fail because of an AV table problem
        print(f"[blocking] antivirus annotation skipped: {e}")
    for it in items:
        waf, ep = it.pop("_waf", None), it.pop("_ep", None)
        if "attempts" not in it:
            it["attempts"] = _merge_attempts(waf, ep)
        it["attempts"]["sources"] = ({"email": it["attempts"]["total"]} if it["type"] == "email" else
                                     {"waf": (waf or {}).get("total", 0), "endpoint": (ep or {}).get("total", 0)})
        for k in [k for k in it if k.startswith("_")]:
            it.pop(k)
        it["state"] = it["enforcement"]["state"]
    recent = []
    if include_recent:
        active_keys = {it["key"] for it in items}
        for u in ctx.recent_unblocks:
            snap = u["snapshot"]
            if snap["key"] in active_keys or any(r["key"] == snap["key"] for r in recent):
                continue        # re-blocked since, or a duplicate unblock
            recent.append({**{k: snap.get(k) for k in ("key", "type", "value", "label", "detail", "reason", "blocked_by",
                                                       "blocked_at", "source", "direction", "scope", "scope_label")},
                           "active": False, "state": "unblocked", "unblocked_by": u["by"], "unblocked_at": _iso(u["at"]),
                           "snapshot": snap, "sites": [], "gateways": [], "agents": [],
                           "attempts": {"total": 0, "today": 0, "last": None},
                           "enforcement": {"state": "unblocked", "enforcing": [], "pending": [], "reasons": [],
                                           "gateways": {"total": 0, "applied": 0, "pending": 0, "error": 0},
                                           "sites": {"total": 0, "enforced": 0}, "agents": eb.summarize([])}})
    # agent totals for the KPIs: enforcement of the current endpoint list
    agent_rows = [eb.agent_status_for(a, ctx.st_map.get(a["agent_name"]), ctx.hash_by_agent.get(a["agent_name"], ""))
                  for a in ctx.agents]
    gws = [gateway_state(g, None) for g in ctx.gateways]
    return {"items": items, "recent": recent, "agents": eb.summarize(agent_rows), "agent_rows": agent_rows,
            "gateways": {"total": len(gws), "in_sync": sum(1 for g in gws if g["state"] == "applied"),
                         "offline": sum(1 for g in gws if g["state"] == "offline"),
                         "error": sum(1 for g in gws if g["state"] == "error"), "rows": gws},
            "sites": {"total": len(ctx.sites), "served": len(ctx.served_site_ids),
                      "enforce": sum(1 for s in ctx.sites if s.mode == "enforce")},
            "generated_at": _iso(ctx.now)}


def overview(data: dict) -> dict:
    items = data["items"]
    by_type = {t: 0 for t in TYPES}
    by_state = {s: 0 for s in STATES}
    today = 0
    for it in items:
        by_type[it["type"]] += 1
        by_state[it["state"]] += 1
        today += int(it["attempts"].get("today") or 0)
    return {"blocked": len(items), "by_type": by_type, "by_state": by_state, "attempts_today": today,
            "recently_unblocked": len(data["recent"]), "agents": data["agents"], "gateways": {k: v for k, v in data["gateways"].items() if k != "rows"},
            "sites": data["sites"], "generated_at": data["generated_at"]}


def filter_items(data: dict, type_: Optional[str] = None, q: Optional[str] = None, status: Optional[str] = None,
                 include_unblocked: bool = False) -> list[dict]:
    rows = list(data["items"]) + (list(data["recent"]) if include_unblocked or status == "unblocked" else [])
    if type_:
        rows = [r for r in rows if r["type"] == type_]
    if status:
        rows = [r for r in rows if r["state"] == status]
    if q:
        needle = q.strip().lower()
        if needle:
            def hit(r):
                hay = " ".join(str(r.get(k) or "") for k in ("value", "label", "detail", "reason", "blocked_by", "scope_label", "source"))
                hay += " " + " ".join(s["hostname"] for s in r.get("sites") or [])
                hay += " " + " ".join(a["agent_name"] for a in r.get("agents") or [])
                return needle in hay.lower()
            rows = [r for r in rows if hit(r)]
    order = {"not_enforced": 0, "partial": 1, "pending": 2, "enforced": 3, "unblocked": 4}
    rows.sort(key=lambda r: (order.get(r["state"], 9), -(r["attempts"].get("total") or 0), r["label"].lower()))
    return rows


def compact(it: dict) -> dict:
    """Table row: the matrix collapsed to counts (the drawer loads the full item)."""
    out = {k: v for k, v in it.items() if k not in ("sites", "gateways", "agents", "agent_rows")}
    out["sites_count"] = len(it.get("sites") or [])
    out["gateways_count"] = len(it.get("gateways") or [])
    out["agents_count"] = len(it.get("agents") or [])
    out["gateways_short"] = [{"name": g["name"], "state": g["state"]} for g in (it.get("gateways") or [])[:6]]
    out["agents_short"] = [{"agent_name": a["agent_name"], "status": a["status"]} for a in (it.get("agents") or [])[:6]]
    return out


def snapshot(it: dict) -> dict:
    """What `reblock_items` needs to restore the item after an unblock."""
    snap = {k: it.get(k) for k in ("key", "type", "value", "label", "detail", "reason", "blocked_by", "blocked_at",
                                   "source", "direction", "scope", "scope_groups", "scope_agents", "scope_label", "expires_at",
                                   "sha256")}
    if it["type"] in ("ip",):
        snap["site_ids"] = [s["site_id"] for s in it.get("sites") or [] if "ip_acl" in (s.get("how") or "")]
        snap["on_blocklist"] = it.get("source") != "site policy"
    elif it["type"] in ("country", "path", "category"):
        snap["site_ids"] = [s["site_id"] for s in it.get("sites") or []]
    return snap


# ── timeline for the drawer ───────────────────────────────────────────────
async def timeline(db, it: dict, hours: int = 24 * 7) -> dict:
    """Attempts over time for one item since it was blocked (at most `hours` back): hourly
    buckets (WAF + endpoint) and the latest rows."""
    since = _now() - timedelta(hours=hours)
    if it.get("blocked_at"):
        try:
            since = max(since, datetime.fromisoformat(it["blocked_at"]))
        except ValueError:
            pass
    bucket = 60 if hours <= 24 * 3 else 360
    step = bucket * 60
    buckets: dict[str, dict] = {}
    recent: list[dict] = []

    def add(ts, where, n=1):
        ts = _aware(ts)
        if not ts:
            return
        b = datetime.fromtimestamp(int(ts.timestamp()) // step * step, timezone.utc).isoformat()
        t = buckets.setdefault(b, {"t": b, "waf": 0, "endpoint": 0})
        t[where] += n

    kind, value = it["type"], it["value"]
    if kind in ("ip", "country", "path", "category"):
        conds = [WafEvents.action == "block", WafEvents.timestamp >= since]
        if kind == "ip" and "/" not in value:
            conds.append(WafEvents.src_ip == value)
        elif kind == "ip":
            conds.append(_src_inet().op("<<=")(cast(value, INET)))
        elif kind == "country":
            conds += [WafEvents.src_country == value, WafEvents.rule_kind == "geo_block"]
        elif kind == "category":
            conds.append(WafEvents.rule_kind == value)
        else:
            conds.append(WafEvents.rule_kind == "custom")
        rows = (await db.execute(select(WafEvents).where(*conds).order_by(WafEvents.timestamp.desc()).limit(5000))).scalars().all()
        rx = _glob_re(value) if kind == "path" else None
        for w in rows:
            if rx and not (w.path and rx.match(w.path.split("?")[0])):
                continue
            add(w.timestamp, "waf")
            if len(recent) < 30:
                recent.append({"timestamp": _iso(w.timestamp), "where": w.hostname or "gateway", "what": f"{w.method or ''} {w.path or ''}".strip(),
                               "who": w.src_ip, "detail": w.rule_name or w.rule_kind})
    if kind == "ip":
        rows = (await db.execute(select(IpBlockEvents).where(IpBlockEvents.block_ip == value, IpBlockEvents.timestamp >= since)
                                 .order_by(IpBlockEvents.timestamp.desc()).limit(5000))).scalars().all()
        for r in rows:
            add(r.timestamp, "endpoint", int(r.attempts or 1))
            if len(recent) < 60:
                recent.append({"timestamp": _iso(r.timestamp), "where": r.agent_name, "what": f"{r.direction or ''} {r.remote_ip or ''}:{r.remote_port or ''}".strip(),
                               "who": r.process_name, "detail": f"{r.attempts or 1} dropped"})
    elif kind == "software":
        rows = (await db.execute(select(SoftwareBlockEvents).where(SoftwareBlockEvents.rule_id == int(value), SoftwareBlockEvents.timestamp >= since)
                                 .order_by(SoftwareBlockEvents.timestamp.desc()).limit(5000))).scalars().all()
        for r in rows:
            add(r.timestamp, "endpoint", int(r.attempts or 1))
            if len(recent) < 60:
                recent.append({"timestamp": _iso(r.timestamp), "where": r.agent_name, "what": r.action, "who": r.process_name or r.process_executable,
                               "detail": r.detail})
    elif kind == "ai_provider":
        agent, _, prov = value.partition("/")
        conds = [AiBlockEvents.provider_name == prov, AiBlockEvents.action == "blocked", AiBlockEvents.timestamp >= since]
        if agent != "*":
            conds.append(AiBlockEvents.agent_name == agent)
        rows = (await db.execute(select(AiBlockEvents).where(*conds).order_by(AiBlockEvents.timestamp.desc()).limit(5000))).scalars().all()
        for r in rows:
            add(r.timestamp, "endpoint")
            if len(recent) < 60:
                recent.append({"timestamp": _iso(r.timestamp), "where": r.agent_name, "what": r.remote_host or r.remote_ip,
                               "who": r.process_name, "detail": r.user_name})
    recent.sort(key=lambda x: x["timestamp"] or "", reverse=True)
    return {"hours": hours, "bucket_minutes": bucket, "timeline": sorted(buckets.values(), key=lambda t: t["t"]),
            "recent": recent[:60]}


# ── unblock / re-block everywhere ─────────────────────────────────────────
async def _rules(db, site_ids: Optional[list[int]], kind: str) -> list[WafRules]:
    stmt = select(WafRules).where(WafRules.kind == kind)
    if site_ids:
        stmt = stmt.where(WafRules.site_id.in_(site_ids))
    return (await db.execute(stmt)).scalars().all()


async def unblock_one(db, it: dict, who: str) -> dict:
    """Release one item everywhere. Returns {"released": bool, "where": [...], "scopes": [...], "ai_agents": [...]}."""
    kind, value = it["type"], it["value"]
    where: list[str] = []
    scopes: list = []
    ai_agents: list[str] = []
    if kind == "ip":
        r = await containment.release_ip(db, value, who)
        if r["blocklist_released"]:
            where.append("global blocklist")
        where += [f"deny list of {h}" for h in r["sites"]]
        scopes.append(r["prev_scope"])
    elif kind == "country":
        for g in await _rules(db, None, "geo_block"):
            cs = (g.config or {}).get("countries", [])
            if value in cs:
                g.config = {**g.config, "countries": [c for c in cs if c != value]}
                where.append(f"geo block of site {g.site_id}")
    elif kind == "path":
        for r in await _rules(db, None, "custom"):
            if (r.config or {}).get("pattern") == value and r.action == "block":
                await db.delete(r)
                where.append(f"custom rule of site {r.site_id}")
    elif kind == "category":
        for r in await _rules(db, None, value):
            if r.action == "block":
                r.action = "alert"
                where.append(f"{value} on site {r.site_id} → alert")
    elif kind == "software":
        r = await db.get(SoftwareBlocks, int(value))
        if r and r.active:
            r.active = False; r.released_at = _now(); r.released_by = who
            scopes.append((eb.row_scope(r), list(r.scope_groups or []), list(r.scope_agents or [])))
            where.append(f"software block #{r.id}")
    elif kind == "ai_provider":
        agent, _, prov = value.partition("/")
        if agent == "*":
            p = (await db.execute(select(AiProviders).where(AiProviders.name == prov))).scalars().first()
            if p and p.policy == "block":
                p.policy = "monitor"
                from sqlalchemy import update as _upd
                await db.execute(_upd(AiAgentPolicies).values(version=AiAgentPolicies.version + 1))
                ai_agents = [x.agent_name for x in (await db.execute(select(AiAgentPolicies).where(AiAgentPolicies.mode == "enforce"))).scalars().all()]
                where.append(f"AI catalog policy of {prov} → monitor")
        else:
            pol = (await db.execute(select(AiAgentPolicies).where(AiAgentPolicies.agent_name == agent))).scalars().first()
            if pol and (pol.overrides or {}).get(prov) == "block":
                p = (await db.execute(select(AiProviders).where(AiProviders.name == prov))).scalars().first()
                ov = dict(pol.overrides or {})
                if p is not None and p.policy == "block":
                    ov[prov] = "monitor"          # the catalog still blocks it: an explicit override is needed
                else:
                    ov.pop(prov, None)
                pol.overrides = ov; pol.version = (pol.version or 0) + 1; pol.updated_by = who
                ai_agents = [agent]
                where.append(f"AI policy of {agent}")
    elif kind == "email":
        e = await db.get(EmailListEntries, int(value))
        if e and e.list_type == "block":
            await db.delete(e)
            where.append("email block list")
    return {"released": bool(where), "where": where, "scopes": scopes, "ai_agents": ai_agents}


async def reblock_one(db, snap: dict, who: str) -> dict:
    """Restore an item from an unblock snapshot (the dashboard's Undo)."""
    kind, value = snap["type"], str(snap["value"])
    where: list[str] = []
    scopes: list = []
    ai_agents: list[str] = []
    sites = (await db.execute(select(WafSites))).scalars().all()
    chosen = [s for s in sites if not snap.get("site_ids") or s.id in set(snap["site_ids"])]
    if kind == "ip":
        if snap.get("on_blocklist", True):
            r = await containment.block_ip(db, value, who, snap.get("reason") or "re-blocked (undo)", deny_on_sites=False,
                                           direction=snap.get("direction"), scope=snap.get("scope") or "all",
                                           scope_groups=snap.get("scope_groups") or [], scope_agents=snap.get("scope_agents") or [])
            scopes += [r["prev_scope"], r["scope"]]
            where.append("global blocklist")
        for s in (chosen if snap.get("site_ids") else []):
            acl = await containment._acl(db, s.id)
            if not acl:
                acl = WafRules(site_id=s.id, kind="ip_acl", name="IP allow / deny", action="block", enabled=True,
                               config={"allow": [], "deny": []}, position=950)
                db.add(acl)
            deny = list((acl.config or {}).get("deny", []))
            if value not in deny:
                deny.append(value)
            acl.config = {**(acl.config or {}), "deny": deny}; acl.enabled = True; acl.action = "block"
            where.append(f"deny list of {s.hostname}")
    elif kind == "country":
        for s in chosen:
            g = next((r for r in await _rules(db, [s.id], "geo_block")), None)
            if g is None:
                g = WafRules(site_id=s.id, kind="geo_block", name="Geo block list", action="block", enabled=True,
                             config={"countries": []}, position=950)
                db.add(g)
            cs = list((g.config or {}).get("countries", []))
            if value not in cs:
                cs.append(value)
            g.config = {**(g.config or {}), "countries": cs}; g.enabled = True; g.action = "block"
            where.append(f"geo block of {s.hostname}")
    elif kind == "path":
        for s in chosen:
            hit = next((r for r in await _rules(db, [s.id], "custom") if (r.config or {}).get("pattern") == value), None)
            if hit:
                hit.enabled = True; hit.action = "block"
            else:
                db.add(WafRules(site_id=s.id, kind="custom", name=f"Block {value[:120]}", action="block", enabled=True,
                                position=1000, config={"match": "path", "pattern": value, "reason": snap.get("reason") or "re-blocked (undo)"}))
            where.append(f"custom rule of {s.hostname}")
    elif kind == "category":
        for s in chosen:
            r = next((x for x in await _rules(db, [s.id], value)), None)
            if r:
                r.action = "block"; r.enabled = True
                where.append(f"{value} on {s.hostname} → block")
    elif kind == "software":
        r = await db.get(SoftwareBlocks, int(value))
        if r and not r.active:
            r.active = True; r.released_at = None; r.released_by = None
            scopes.append((eb.row_scope(r), list(r.scope_groups or []), list(r.scope_agents or [])))
            where.append(f"software block #{r.id}")
    elif kind == "ai_provider":
        agent, _, prov = value.partition("/")
        if agent == "*":
            p = (await db.execute(select(AiProviders).where(AiProviders.name == prov))).scalars().first()
            if p and p.policy != "block":
                p.policy = "block"
                from sqlalchemy import update as _upd
                await db.execute(_upd(AiAgentPolicies).values(version=AiAgentPolicies.version + 1))
                ai_agents = [x.agent_name for x in (await db.execute(select(AiAgentPolicies).where(AiAgentPolicies.mode == "enforce"))).scalars().all()]
                where.append(f"AI catalog policy of {prov} → block")
        else:
            pol = (await db.execute(select(AiAgentPolicies).where(AiAgentPolicies.agent_name == agent))).scalars().first()
            if pol is None:
                pol = AiAgentPolicies(agent_name=agent, mode="observe", overrides={}, allowed_processes=[], version=1)
                db.add(pol)
            ov = dict(pol.overrides or {})
            if ov.get(prov) != "block":
                ov[prov] = "block"; pol.overrides = ov; pol.version = (pol.version or 0) + 1; pol.updated_by = who
                ai_agents = [agent]
                where.append(f"AI policy of {agent}")
    elif kind == "email":
        from email_security import lists as L
        cls = L.classify(snap.get("label") or "")
        if cls:
            k, v = cls
            exists = (await db.execute(select(EmailListEntries).where(EmailListEntries.list_type == "block",
                                                                      EmailListEntries.kind == k, EmailListEntries.value == v))).scalars().first()
            if not exists:
                db.add(EmailListEntries(list_type="block", kind=k, value=v, note=snap.get("reason"), created_by=who))
            where.append("email block list")
    return {"restored": bool(where), "where": where, "scopes": scopes, "ai_agents": ai_agents}


def av_fanout_items(items: Iterable[dict], remove: bool = False) -> int:
    """v9.1: after an unblock / re-block from the dashboard, push or remove the item's indicator at the
    antivirus connectors (IP rows and software rows with a sha256). Returns how many were scheduled."""
    from av import service as av
    n = 0
    for it in items:
        if it.get("type") == "ip":
            n += bool(av.schedule("ip", it["value"], f"RADIS blocklist — {it.get('reason') or ''}".strip(" —"), remove=remove))
        elif it.get("type") == "software":
            sha = it.get("sha256")
            if sha:
                n += bool(av.schedule("hash", sha, f"GuardLynx software block #{it['value']}: {it.get('label')}", remove=remove))
    return n


def schedule_ai_push(agent_names: Iterable[str]) -> None:
    """Send changed AI policies to the agents in the background (20 s each; never blocks the API)."""
    import asyncio
    names = sorted(set(agent_names))
    if not names:
        return

    async def _run():
        from db.db import get_async_session
        from api.v1.aiflows_api import push_policy
        for n in names:
            try:
                async with get_async_session() as db:
                    await push_policy(db, n)
            except Exception as e:                                    # noqa: BLE001
                print(f"[blocking] AI policy push to {n} failed: {e}")
    try:
        asyncio.get_running_loop().create_task(_run())
    except RuntimeError:
        pass
