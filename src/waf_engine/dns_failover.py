"""waf_engine/dns_failover.py — DNS-only front door with automatic failover (v9.5).

A WAF HA group whose front door is "dns" has no load balancer: every proxied hostname of the group
resolves to the public addresses of its healthy nodes (A / AAAA records at the group's API-driven DNS
provider — Cloudflare, GoDaddy, Hostinger, waf_engine/dns_providers.py). Every CHECK_S this loop
decides which nodes are healthy and makes the records exactly that set:

  healthy = gateway reported within ONLINE_S, not draining, not a stopped standby node, serves the
            group's sites (the running configuration contains them), has a public address
  a node leaves DNS after `fail_checks` bad checks in a row and comes back after `ok_checks` good ones
  (damping — default 2 / 2, i.e. about a minute), and DNS is NEVER emptied: when no node is healthy the
  records stay as they are and WAF-DNS-FAILOVER says so.

Every change is applied with the provider API exactly like Admin → DNS node changes (recorded under
Proxy → DNS changes, revertable), audited as waf.ha.dns.failover and raises WAF-DNS-FAILOVER. A manual
provider (no API) only gets the alert with the records to set. The TTL comes from the group's
dns_failover settings (60 s by default, clamped to what the provider allows) — resolvers follow
within the old TTL.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select

CHECK_S = 30
ONLINE_S = 90
DEFAULTS = {"enabled": True, "ttl": 60, "fail_checks": 2, "ok_checks": 2}
LOCK_KEY = 0x47_4C_58_95_D1
_state: dict = {"last_error": None, "ticks": 0}


def settings_of(grp) -> dict:
    s = dict(DEFAULTS)
    s.update({k: v for k, v in (getattr(grp, "dns_failover", None) or {}).items() if k in DEFAULTS and v is not None})
    s["fail_checks"] = max(1, min(10, int(s["fail_checks"])))
    s["ok_checks"] = max(1, min(10, int(s["ok_checks"])))
    s["ttl"] = max(1, min(86400, int(s["ttl"])))
    return s


def node_health(g, site_ids: Optional[set], now: datetime) -> tuple[bool, str]:
    """(healthy, why) for one gateway of the group."""
    if getattr(g, "standby", False):
        return False, "stopped standby node"
    if g.drain:
        return False, "draining"
    if not (g.public_ips or []):
        return False, "no public address set (WAF → Gateways)"
    if not g.last_seen or (now - g.last_seen).total_seconds() > ONLINE_S:
        return False, "not reporting"
    if g.status not in ("online", "error"):
        return False, f"status {g.status}"
    serving = {int(s.get("site_id")) for s in (g.serving or []) if s.get("site_id") is not None}
    if site_ids and not site_ids <= serving:
        return False, f"serves {len(site_ids & serving)} of {len(site_ids)} site(s)"
    return True, "healthy"


def decide(members: list[dict], prev: dict, s: dict) -> dict:
    """Pure: members [{id, name, ips, healthy, why}] + the previous state → the new state
    {"addresses", "bad": {id: n}, "good": {id: n}, "in": [ids], "changed": bool, "added": [...], "removed": [...],
    "held": text|None}. A node is "in" while it has not failed fail_checks times in a row; an "out" node
    comes back after ok_checks good checks; never an empty set."""
    bad = {str(k): int(v) for k, v in (prev.get("bad") or {}).items()}
    good = {str(k): int(v) for k, v in (prev.get("good") or {}).items()}
    was_in = {str(x) for x in (prev.get("in") if prev.get("in") is not None else [m["id"] for m in members])}
    now_in, added, removed = set(), [], []
    for m in members:
        k = str(m["id"])
        if m["healthy"]:
            bad[k] = 0
            good[k] = good.get(k, 0) + 1
            if k in was_in or good[k] >= s["ok_checks"]:
                now_in.add(k)
                if k not in was_in:
                    added.append(m["name"])
        else:
            good[k] = 0
            bad[k] = bad.get(k, 0) + 1
            if k in was_in and bad[k] < s["fail_checks"]:
                now_in.add(k)                       # not yet: damping
            elif k in was_in:
                removed.append(f"{m['name']} ({m['why']})")
    held = None
    if not now_in:
        # never empty DNS: keep what was there
        now_in = {k for k in was_in if any(str(m["id"]) == k for m in members)} or was_in
        held = "no node of the group is healthy — DNS keeps the last addresses"
        added, removed = [], []
    ips: list[str] = []
    for m in members:
        if str(m["id"]) in now_in:
            ips += [ip for ip in m["ips"] if ip not in ips]
    return {"addresses": ips, "bad": bad, "good": good, "in": sorted(now_in), "added": added, "removed": removed,
            "changed": sorted(now_in) != sorted(was_in), "held": held}


async def group_members(db, grp, now: datetime) -> list[dict]:
    from models.waf_model import WafGateways
    gws = (await db.execute(select(WafGateways).where(WafGateways.group_id == grp.id).order_by(WafGateways.id))).scalars().all()
    sites = set(int(x) for x in (grp.site_ids or []))
    out = []
    for g in gws:
        if (getattr(g, "role", None) or "waf") != "waf":
            continue
        ok, why = node_health(g, sites or None, now)
        out.append({"id": g.id, "name": g.name, "ips": list(g.public_ips or []), "healthy": ok, "why": why})
    return out


async def sync_group(db, grp, now: Optional[datetime] = None, apply: bool = True) -> dict:
    """One check of one dns group: health → decision → records at the provider (when they differ).
    Returns a summary (what the console's Front door tab shows)."""
    from api.v1.waf_admin_api import _group_hosts
    from api.v1.waf_dns_api import _conn, _provider_records, _run
    from models.waf_model import WafDnsChanges, WafDnsProviders
    from waf_engine import dns_providers as DP
    from waf_engine import proxy as PX
    now = now or datetime.now(timezone.utc)
    s = settings_of(grp)
    prev = dict(grp.dns_state or {})
    members = await group_members(db, grp, now)
    dec = decide(members, prev, s)
    summary = {"at": now.isoformat(), "members": members, "addresses": dec["addresses"], "added": dec["added"],
               "removed": dec["removed"], "held": dec["held"], "changes": 0, "error": None, "provider": None}
    p = await db.get(WafDnsProviders, grp.dns_provider_id) if grp.dns_provider_id else None
    if p is None:
        summary["error"] = "link an API-driven DNS provider to the group (Front door tab)"
    else:
        summary["provider"] = p.name
        hosts = await _group_hosts(db, grp)
        zones = [z.get("name") for z in (p.zones or []) if z.get("name")]
        if not zones and p.kind != "manual":
            try:
                p.zones = await _conn(p).list_zones()
                zones = [z.get("name") for z in p.zones if z.get("name")]
            except DP.ProviderError as e:
                summary["error"] = f"cannot list the provider's zones: {e}"
        changes = []
        if not summary["error"] and dec["addresses"]:
            ttl = DP.connector(p.kind, {}).clamp_ttl(s["ttl"])
            by_zone: dict = {}
            for h in hosts:
                z = PX.zone_of(h.name, zones) if zones else None
                if z:
                    by_zone.setdefault(z, []).append({"name": h.name})
            for z, hs in sorted(by_zone.items()):
                current = [] if p.kind == "manual" else await _provider_records(p, z)
                ch, _w = DP.plan_point_to_gateway(z, hs, current, dec["addresses"], ttl)
                changes += [{**c, "zone": z} for c in ch]
        summary["changes"] = len(changes)
        if changes and apply and p.kind != "manual":
            err = None
            for z in sorted({c["zone"] for c in changes}):
                mine = [{k: v for k, v in c.items() if k != "zone"} for c in changes if c["zone"] == z]
                done, e = await _run(_conn(p), z, DP.order_for_apply(mine))
                ok = sum(1 for c in done if c["ok"])
                db.add(WafDnsChanges(provider_id=p.id, zone=z, changes=done, applied_by="system:dns-failover", error=e,
                                     status="applied" if not e else "partial" if ok else "failed"))
                if e:
                    err = e
                    break
            summary["error"] = err
            summary["applied"] = not err
        elif changes and p.kind == "manual":
            summary["error"] = "manual DNS provider: set the records by hand — " + ", ".join(
                f"{c.get('name')} {c.get('type')} {c.get('content') or ''}".strip() for c in changes[:10])
    grp.dns_state = {"addresses": dec["addresses"], "bad": dec["bad"], "good": dec["good"], "in": dec["in"],
                     "last_check": now.isoformat(), "last_change": now.isoformat() if summary.get("applied") else prev.get("last_change"),
                     "last": {k: summary[k] for k in ("added", "removed", "held", "changes", "error", "provider")}}
    return summary


async def tick(db=None, group_ids: Optional[list[int]] = None, apply: bool = True) -> list[dict]:
    """Every dns-front-door group with failover enabled; alerts + audit for changes."""
    from db.db import get_async_session
    from models.waf_gateway_model import WafGatewayGroups
    out = []

    async def run(session):
        q = select(WafGatewayGroups).where(WafGatewayGroups.front_door == "dns")
        if group_ids is not None:
            q = q.where(WafGatewayGroups.id.in_(group_ids or [-1]))
        for grp in (await session.execute(q.order_by(WafGatewayGroups.id))).scalars().all():
            if not settings_of(grp)["enabled"]:
                continue
            try:
                sm = await sync_group(session, grp, apply=apply)
            except Exception as e:  # noqa: BLE001 — one group never stops the others
                sm = {"error": f"{e.__class__.__name__}: {e}"[:400], "added": [], "removed": [], "held": None, "changes": 0}
            sm["group"] = grp.name
            if sm.get("removed") or sm.get("added") or sm.get("held") or (sm.get("changes") and sm.get("error")):
                await _report(session, grp, sm)
            out.append(sm)
        await session.commit()
    if db is not None:
        await run(db)
    else:
        async with get_async_session() as session:
            await run(session)
    return out


async def _report(db, grp, sm: dict) -> None:
    from utils.audit import audit
    from waf_engine.autoscale import alert
    parts = []
    if sm.get("removed"):
        parts.append("removed from DNS: " + ", ".join(sm["removed"]))
    if sm.get("added"):
        parts.append("back in DNS: " + ", ".join(sm["added"]))
    if sm.get("held"):
        parts.append(sm["held"])
    if sm.get("error"):
        parts.append(f"error: {sm['error']}")
    text = f"WAF group {grp.name} (DNS front door): " + "; ".join(parts) + f". Addresses now: {', '.join(sm.get('addresses') or []) or '-'}"
    await alert(db, "WAF-DNS-FAILOVER", grp.name, text)
    await audit(db, None, action="waf.ha.dns.failover", actor={"email": "system:dns-failover", "role": "system"},
                target_type="waf_gateway_group", target_id=grp.name, outcome="success" if not sm.get("error") else "failure",
                detail={k: sm.get(k) for k in ("added", "removed", "held", "changes", "error", "addresses")}, commit=False)


async def run() -> None:
    """Started at API startup (WAF_DNS_FAILOVER=0 disables it)."""
    from db.locks import advisory_lock
    await asyncio.sleep(20)
    while True:
        try:
            async with advisory_lock(LOCK_KEY) as got:
                if got:
                    await tick()
            _state["ticks"] += 1
            _state["last_error"] = None
        except Exception as e:  # noqa: BLE001
            _state["last_error"] = f"{e.__class__.__name__}: {e}"
            print(f"[dns-failover] {e.__class__.__name__}: {e}")
        await asyncio.sleep(CHECK_S)
