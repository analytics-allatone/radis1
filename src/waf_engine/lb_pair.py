"""waf_engine/lb_pair.py — the RADIS LB pair front door (v9.5).

Two small gateway nodes installed with `--role lb` share a keepalived virtual IP (the same VRRP setup
as an active-passive group, setup-waf.sh --ha-vip / --ha-priority / --ha-router-id) and run nginx as
a TCP load balancer on 80 / 443. They pass every connection, TLS untouched, to the group's serving
WAF nodes on 8080 / 8443 with the PROXY protocol, so the WAF still sees the real client address
(trusted only from the LB nodes' addresses). DNS points at the virtual IP — on any cloud or on-prem,
no cloud load balancer needed.

    upstreams   group WAF nodes that report (≤ 90 s), are not draining / stopped standby and serve the
                group's sites, at their private address (node job, else the address the node reports,
                else the address RADIS sees)
    LB bundle   waf_engine/gateway_render.render_lb (stream/lb.conf) — rebuilt whenever that set changes;
                the LB nodes pick it up on their next sync and reload gracefully
    WAF bundle  site server blocks get `listen 8080 proxy_protocol` / `listen 8443 ssl proxy_protocol`
                and `set_real_ip_from <LB addresses>; real_ip_header proxy_protocol;`
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select

ONLINE_S = 90
PP_HTTP, PP_HTTPS = 8080, 8443


def _ip(v) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(str(v).split("/")[0])) if v else None
    except ValueError:
        return None


def address_of(g, job=None) -> Optional[str]:
    return _ip(job.private_ip if job is not None and job.private_ip else None) or _ip((g.node or {}).get("host_ip")) or _ip(g.remote_ip)


def settings_of(grp) -> dict:
    s = dict(getattr(grp, "lb_pair", None) or {})
    return {"vip": _ip(s.get("vip")), "router_id": int(s.get("router_id") or 52), "interface": s.get("interface") or None,
            "pp_http": int(s.get("pp_http") or PP_HTTP), "pp_https": int(s.get("pp_https") or PP_HTTPS)}


def _online(g, now) -> bool:
    return bool(g.last_seen and (now - g.last_seen).total_seconds() <= ONLINE_S and g.status in ("online", "error"))


async def members(db, grp) -> tuple[list, list, dict]:
    """(waf gateways, lb gateways, {gateway_id: node job}) of a group."""
    from models.cloud_model import WafCloudNodes
    from models.waf_model import WafGateways
    gws = (await db.execute(select(WafGateways).where(WafGateways.group_id == grp.id).order_by(WafGateways.id))).scalars().all()
    jobs = {j.gateway_id: j for j in (await db.execute(select(WafCloudNodes).where(WafCloudNodes.group_id == grp.id,
                                                                                  WafCloudNodes.state != "removed"))).scalars().all()
            if j.gateway_id}
    return ([g for g in gws if (g.role or "waf") != "lb"], [g for g in gws if (g.role or "waf") == "lb"], jobs)


async def upstreams(db, grp, now: Optional[datetime] = None) -> list[dict]:
    now = now or datetime.now(timezone.utc)
    waf, _lb, jobs = await members(db, grp)
    sites = {int(x) for x in (grp.site_ids or [])}
    out = []
    for g in waf:
        why = None
        if g.drain:
            why = "draining"
        elif getattr(g, "standby", False):
            why = "stopped standby node"
        elif not _online(g, now):
            why = "not reporting"
        else:
            serving = {int(s.get("site_id")) for s in (g.serving or []) if s.get("site_id") is not None}
            if sites and not sites <= serving:
                why = f"serves {len(sites & serving)} of {len(sites)} site(s)"
        ip = address_of(g, jobs.get(g.id))
        if ip is None:
            why = why or "address unknown"
        out.append({"id": g.id, "name": g.name, "ip": ip, "serving": why is None, "why": why or "serving"})
    return out


async def pp_settings(db, grp) -> Optional[dict]:
    """PROXY-protocol settings for the WAF nodes' bundle: trusted sources = the LB nodes' addresses and
    the virtual IP. None while the group has no LB node yet (the WAF nodes keep plain 80 / 443)."""
    _waf, lbs, jobs = await members(db, grp)
    s = settings_of(grp)
    src = [a for a in (address_of(g, jobs.get(g.id)) for g in lbs) if a]
    if not src:
        return None
    if s["vip"] and s["vip"] not in src:
        src.append(s["vip"])
    return {"from": sorted(set(src)), "http": s["pp_http"], "https": s["pp_https"]}


async def lb_bundle(db, grp) -> dict:
    from api.v1.waf_gateway_api import builder
    from waf_engine.gateway_render import render_lb
    s = settings_of(grp) if grp is not None else settings_of(None)
    ups = [u for u in (await upstreams(db, grp) if grp is not None else []) if u["serving"]]
    b = render_lb({"group": grp.name if grp is not None else "-", "upstreams": ups, "pp_http": s["pp_http"], "pp_https": s["pp_https"]})
    if grp is None:
        b["warnings"].append("this LB node is in no gateway group: it has nothing to balance")
    b["manifest"], b["built_by"] = [], builder()
    return b


async def status(db, grp) -> dict:
    """What the console's Front door tab shows for an LB pair group."""
    now = datetime.now(timezone.utc)
    _waf, lbs, jobs = await members(db, grp)
    s = settings_of(grp)
    return {"settings": s, "upstreams": await upstreams(db, grp, now),
            "lb_nodes": [{"id": g.id, "name": g.name, "online": _online(g, now), "address": address_of(g, jobs.get(g.id)),
                          "ha_state": (g.ha or {}).get("state") or (g.node or {}).get("ha_state"), "agent_version": g.agent_version,
                          "applied_version": g.applied_version, "job_id": jobs[g.id].id if g.id in jobs else None,
                          "job_state": jobs[g.id].state if g.id in jobs else None} for g in lbs],
            "proxy_protocol": await pp_settings(db, grp)}
