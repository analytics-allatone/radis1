"""Which WAF gateways serve a site, and attaching a site to gateway groups (v9.14.0).

    GET /waf/sites/gateways               every site with the groups and nodes that serve it
    PUT /waf/sites/{site_id}/gateways     attach the site to these groups (and to no other)

A site reaches a gateway in one of two ways: the gateway is in a group that lists the site (or a
group that serves every site), or the gateway is in no group - such a node serves every site.
A site on a group with two or more nodes whose front door is "DNS only" has DNS failover: the
records follow the healthy nodes (waf_engine/dns_failover.py; Cloudflare, AWS Route 53, GoDaddy,
Hostinger).
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from db.db import get_async_db
from models.waf_gateway_model import WafGatewayGroups
from models.waf_model import WafDnsProviders, WafGateways, WafSites
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

waf_site_gateways_router = APIRouter(prefix="/waf")


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can change which gateways serve a site")


def _node(g: WafGateways, site_id: int) -> dict:
    from api.v1.waf_gateway_api import _gw_out
    st = _gw_out(g)["status"]
    live = st in ("online", "error") and any(isinstance(x, dict) and x.get("site_id") == site_id for x in (g.serving or []))
    ips = list(g.public_ips or [])
    return {"id": g.id, "name": g.name, "status": st, "live": live, "drain": bool(g.drain), "standby": bool(g.standby),
            "role": g.role or "waf", "address": ips[0] if ips else g.remote_ip}


async def build(db: AsyncSession) -> dict:
    from api.v1.waf_frontdoor_api import LABEL, effective
    from waf_engine import dns_failover as DF
    from waf_engine import dns_providers as DP
    sites = (await db.execute(select(WafSites).order_by(WafSites.hostname))).scalars().all()
    groups = (await db.execute(select(WafGatewayGroups).order_by(WafGatewayGroups.name))).scalars().all()
    nodes = [g for g in (await db.execute(select(WafGateways).order_by(WafGateways.name))).scalars().all() if (g.role or "waf") == "waf"]
    provs = {p.id: p for p in (await db.execute(select(WafDnsProviders))).scalars().all()}
    ginfo = {}
    for grp in groups:
        fd = await effective(db, grp)
        p = provs.get(grp.dns_provider_id)
        s = DF.settings_of(grp)
        members = [n for n in nodes if n.group_id == grp.id]
        on = fd == "dns" and bool(s["enabled"]) and p is not None
        if fd != "dns":
            why = f"the group's front door is '{LABEL.get(fd, fd)}', which does its own failover" if fd in ("cloud_lb", "lb_pair", "vip") \
                else "the group has no front door set"
        elif p is None:
            why = "no DNS provider is chosen for the group"
        elif not s["enabled"]:
            why = "DNS failover is switched off for the group"
        elif p.kind == "manual":
            why = "the DNS provider is manual: RADIS raises an alert with the records to set, it cannot change them"
        elif len(members) < 2:
            why = "the group has one node: there is nothing to fail over to"
        else:
            why = None
        ginfo[grp.id] = {"id": grp.id, "name": grp.name, "mode": grp.mode, "all_sites": grp.site_ids is None,
                         "site_ids": grp.site_ids, "front_door": fd, "front_door_label": LABEL.get(fd, fd), "node_count": len(members),
                         "dns_failover": {"active": on and why is None, "why_not": why, "ttl": s["ttl"],
                                          "provider": {"id": p.id, "name": p.name, "kind": p.kind,
                                                       "label": DP.KINDS.get(p.kind, {}).get("label", p.kind)} if p else None}}
    free = [n for n in nodes if not n.group_id]
    out = {}
    for s in sites:
        gs = []
        for grp in groups:
            if grp.site_ids is None or s.id in (grp.site_ids or []):
                gs.append({**{k: v for k, v in ginfo[grp.id].items() if k != "site_ids"},
                           "nodes": [_node(n, s.id) for n in nodes if n.group_id == grp.id]})
        direct = [_node(n, s.id) for n in free]
        every = [n for g in gs for n in g["nodes"]] + direct
        out[s.id] = {"site_id": s.id, "hostname": s.hostname, "groups": gs, "ungrouped_nodes": direct,
                     "node_count": len(every), "live_count": sum(1 for n in every if n["live"]),
                     "dns_failover": any(g["dns_failover"]["active"] for g in gs)}
    return {"sites": out, "groups": list(ginfo.values()),
            "ungrouped_nodes": [{"id": n.id, "name": n.name} for n in free],
            "providers": [{"id": p.id, "name": p.name, "kind": p.kind} for p in provs.values()]}


@waf_site_gateways_router.get("/sites/gateways")
async def site_gateways(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """For every protected site: the gateway groups it is attached to (name, mode, front door,
    nodes with state and whether the node's running configuration contains the site, and the
    group's DNS failover - active, or the reason it is not, the provider and TTL), the nodes that
    are in no group (they serve every site), `node_count`, `live_count` and `dns_failover`
    (true when a group of the site fails over through DNS). Also every group, for the
    attach dialog. Any signed-in user with access to the WAF."""
    return standard_success_response(data=await build(db), message="site gateways")


class AttachIn(BaseModel):
    group_ids: list[int] = Field(description="the gateway groups that serve this site; every other group stops serving it")
    acknowledged: bool = Field(False, description="needed when the change leaves the site on no gateway")


@waf_site_gateways_router.put("/sites/{site_id}/gateways")
async def attach_site(site_id: int, body: AttachIn, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_token)):
    """Attaches the site to exactly these gateway groups. A group that served every site and is
    not in the list is changed to serve every other site (its list becomes explicit). Gateways
    pick the change up with their next sync (about 10 s). When the result leaves the site on no
    gateway at all (no group and no ungrouped node) `acknowledged: true` is required (400 without
    it). Audited as waf.site.gateways. Admin only. Raises 404 for an unknown site, 400 for an
    unknown group."""
    _admin(user)
    site = await db.get(WafSites, site_id)
    if site is None:
        raise HTTPException(404, "site not found")
    groups = (await db.execute(select(WafGatewayGroups))).scalars().all()
    by = {g.id: g for g in groups}
    want = set(body.group_ids)
    bad = sorted(want - set(by))
    if bad:
        raise HTTPException(400, f"unknown gateway group(s): {', '.join(map(str, bad))}")
    all_ids = [i for (i,) in (await db.execute(select(WafSites.id))).all()]
    free = (await db.execute(select(WafGateways.id).where(WafGateways.group_id.is_(None)))).all()
    nodes_after = len(free)
    for gid in want:
        nodes_after += len((await db.execute(select(WafGateways.id).where(WafGateways.group_id == gid))).all())
    if nodes_after == 0 and not body.acknowledged:
        raise HTTPException(400, f"this leaves {site.hostname} on no gateway: nothing would serve it. Acknowledge to continue.")
    before, changed = [], []
    for g in groups:
        has = g.site_ids is None or site_id in (g.site_ids or [])
        if has:
            before.append(g.name)
        if g.id in want and not has:
            g.site_ids = sorted(set(g.site_ids or []) | {site_id})
            changed.append(f"+{g.name}")
        elif g.id not in want and has:
            g.site_ids = sorted(i for i in (all_ids if g.site_ids is None else g.site_ids) if i != site_id)
            changed.append(f"-{g.name}")
        if changed and changed[-1][1:] == g.name:
            g.updated_by = str(user.get("email") or user.get("sub") or "")[:255]
    host = site.hostname
    await audit(db, request, action="waf.site.gateways", actor=user, target_type="waf_site", target_id=site_id,
                detail={"hostname": host, "before": before, "groups": [by[i].name for i in sorted(want)], "changed": changed}, commit=False)
    await db.commit()
    data = await build(db)
    return standard_success_response(data={"site": data["sites"].get(site_id), "changed": changed},
                                     message=(f"{host}: {', '.join(changed)} - gateways follow with their next sync (about 10 s)"
                                              if changed else f"{host}: nothing to change"))
