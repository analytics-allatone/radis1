"""WAF HA group front door and clouds (v9.5) — WAF → Admin → group → Front door.

How visitors reach a group's WAF nodes, and where RADIS creates them:

  front_door  cloud_lb  a cloud load balancer: Oracle Cloud (RADIS creates the NLB, as before) or
                        your AWS / Azure / Google Cloud load balancer (RADIS registers the nodes)
              lb_pair   the RADIS LB pair: two nodes with a virtual IP proxy TCP to the WAF nodes
                        (PROXY protocol keeps the client address) — any cloud or on-prem
              dns       DNS only: the hostnames resolve to the healthy nodes' public addresses,
                        RADIS removes / re-adds a node at the DNS provider (waf_engine/dns_failover.py)
              vip       keepalived virtual IP on the WAF nodes themselves (active-passive, as before)
              none      nothing managed (you point DNS / your own LB yourself)
  cloud       provider aws | azure | gcp | linode + Cloud monitoring account + node template + RADIS URL
              (Oracle Cloud keeps WAF → Admin → Add node → Automatic and its NLB)

GET  /waf/frontdoor/groups/{gid}                 everything the tab shows
PUT  /waf/frontdoor/groups/{gid}                 save (admin; validated; audited)
POST /waf/frontdoor/groups/{gid}/test            provider preflight with the saved template (admin)
POST /waf/frontdoor/groups/{gid}/nodes           add AWS / Azure / Google Cloud node(s) now (admin, confirm)
POST /waf/frontdoor/groups/{gid}/lb-nodes        register an LB pair node, returns its one-line installer (admin)
POST /waf/frontdoor/groups/{gid}/dns/check       DNS failover dry run: health per node and the record changes
GET  /waf/frontdoor/options                      what the Enable HA window needs for AWS / Azure / Google Cloud (v9.5.1)
GET  /waf/frontdoor/cloud-options?account_id=    Linode: live regions, plans, images, firewalls, NodeBalancers, SSH keys (v9.7.2)
POST /waf/frontdoor/enable-ha                    new group with AWS / Azure / Google Cloud nodes + its front door (v9.5.1)
"""
from __future__ import annotations

import ipaddress
import re
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from cloud import bootstrap as BS
from cloud import multicloud as MC
from db.db import get_async_db
from models.waf_gateway_model import WafGatewayGroups
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

waf_frontdoor_router = APIRouter(prefix="/waf/frontdoor")

FRONT_DOORS = ("cloud_lb", "lb_pair", "dns", "vip", "none")
LABEL = {"cloud_lb": "Cloud load balancer", "lb_pair": "RADIS LB pair (nginx, virtual IP)", "dns": "DNS only (automatic failover)",
         "vip": "Virtual IP on the WAF nodes (keepalived)", "none": "Not managed"}


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can change a WAF group's front door")


async def _group(db, gid: int) -> WafGatewayGroups:
    g = await db.get(WafGatewayGroups, gid)
    if g is None:
        raise HTTPException(404, "no such gateway group")
    return g


async def effective(db, grp) -> str:
    """The saved front door, or what a pre-9.5 group effectively uses."""
    from models.cloud_model import WafCloudLbs
    if grp.front_door in FRONT_DOORS:
        return grp.front_door
    lb = (await db.execute(select(WafCloudLbs).where(WafCloudLbs.group_id == grp.id, WafCloudLbs.state != "DELETED"))).scalars().first()
    if lb is not None:
        return "cloud_lb"
    if grp.mode == "active_passive":
        return "vip"
    return "dns" if grp.dns_provider_id else "none"


def _url_ok(u: Optional[str]) -> bool:
    return bool(u and re.match(r"^https?://[A-Za-z0-9.\-:\[\]]+(/[A-Za-z0-9._~/-]*)?$", u))


@waf_frontdoor_router.get("/groups/{gid}")
async def get_front_door(gid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """A group's front door: the saved / effective mode, the cloud (provider, account, template —
    nothing secret: templates hold ids and an SSH public key only), the accounts it can use (Cloud
    monitoring accounts of AWS / Azure / Google Cloud), the template fields per provider, the DNS
    provider + failover settings and last state, the LB pair status (LB nodes, upstream WAF nodes,
    PROXY-protocol sources) and the Oracle Cloud NLB when there is one. 404 for an unknown group."""
    from models.cloud_model import WafCloudLbs, WafCloudNodes
    from models.cloudmon_model import CloudMonAccounts
    from models.waf_model import WafDnsProviders
    from waf_engine import dns_failover as DF
    from waf_engine import lb_pair as LBP
    grp = await _group(db, gid)
    eff = await effective(db, grp)
    accts = (await db.execute(select(CloudMonAccounts).where(CloudMonAccounts.provider.in_(MC.PROVIDERS))
                              .order_by(CloudMonAccounts.name))).scalars().all()
    dns = (await db.execute(select(WafDnsProviders).order_by(WafDnsProviders.name))).scalars().all()
    lb = (await db.execute(select(WafCloudLbs).where(WafCloudLbs.group_id == grp.id, WafCloudLbs.state != "DELETED"))).scalars().first()
    jobs = (await db.execute(select(WafCloudNodes).where(WafCloudNodes.group_id == grp.id, WafCloudNodes.state != "removed")
                             .order_by(WafCloudNodes.id.desc()).limit(50))).scalars().all()
    cloud = dict(grp.cloud or {})
    data = {
        "group": {"id": grp.id, "name": grp.name, "mode": grp.mode, "virtual_ip": grp.virtual_ip},
        "front_door": grp.front_door, "effective": eff, "labels": LABEL, "front_doors": list(FRONT_DOORS),
        "cloud": {"provider": cloud.get("provider"), "account_id": cloud.get("account_id"), "template": cloud.get("template") or {},
                  "control_url": cloud.get("control_url")},
        "fields": {p: [{"key": k, "required": r, "help": h} for k, r, h in MC.FIELDS[p]] for p in MC.PROVIDERS},
        "provider_labels": MC.LABEL,
        "accounts": [{"id": a.id, "name": a.name, "provider": a.provider, "last_test_ok": a.last_test_ok} for a in accts],
        "dns_providers": [{"id": p.id, "name": p.name, "kind": p.kind} for p in dns], "dns_provider_id": grp.dns_provider_id,
        "dns_failover": DF.settings_of(grp), "dns_state": grp.dns_state or None,
        "lb_pair": await LBP.status(db, grp) if eff == "lb_pair" else {"settings": LBP.settings_of(grp)},
        "oci_nlb": {"state": lb.state, "public_ip": lb.public_ip, "backends": len(lb.backends or [])} if lb else None,
        "jobs": [{"id": j.id, "gateway_name": j.gateway_name, "provider": j.provider or "oci", "state": j.state, "step": j.step,
                  "error": j.error, "private_ip": j.private_ip, "public_ip": j.public_ip, "instance": j.instance_ocid,
                  "role": "lb" if (j.setup_args and "--role" in (j.setup_args or [])) else "waf",
                  "updated_at": j.updated_at.isoformat() if j.updated_at else None} for j in jobs],
    }
    return standard_success_response(data=data, message=f"front door of {grp.name}: {LABEL[eff]}")


class CloudIn(BaseModel):
    provider: Optional[str] = Field(None, description="aws | azure | gcp | linode (null = Oracle Cloud / none)")
    account_id: Optional[int] = None
    template: Optional[dict] = None
    control_url: Optional[str] = Field(None, max_length=300)


class FrontDoorIn(BaseModel):
    front_door: str = Field(..., description="cloud_lb | lb_pair | dns | vip | none")
    cloud: Optional[CloudIn] = None
    dns_provider_id: Optional[int] = Field(None, description="0 = none")
    dns_failover: Optional[dict] = Field(None, description='{"enabled": true, "ttl": 60, "fail_checks": 2, "ok_checks": 2}')
    lb_pair: Optional[dict] = Field(None, description='{"vip": "10.0.0.100", "router_id": 52, "interface": "ens3"}')


async def apply_front_door(db, grp, body: "FrontDoorIn") -> dict:
    """Validates a front door and writes it to the group (no commit). Returns the settings before the
    change. Raises 400 with the field and the reason. Shared by PUT /groups/{gid} and both Enable HA
    paths (POST /waf/frontdoor/enable-ha, POST /waf/admin/enable-ha)."""
    from models.cloudmon_model import CloudMonAccounts
    from models.waf_model import WafDnsProviders
    if body.front_door not in FRONT_DOORS:
        raise HTTPException(400, f"front_door must be one of {', '.join(FRONT_DOORS)}")
    before = {"front_door": grp.front_door, "cloud": grp.cloud, "dns_provider_id": grp.dns_provider_id,
              "dns_failover": grp.dns_failover, "lb_pair": grp.lb_pair}
    if body.cloud is not None:
        pv = (body.cloud.provider or "").strip() or None
        if pv is None:
            grp.cloud = None
        else:
            if pv not in MC.PROVIDERS:
                raise HTTPException(400, f"cloud provider must be one of {', '.join(MC.PROVIDERS)} (Oracle Cloud uses Add node → Automatic)")
            acct = await db.get(CloudMonAccounts, body.cloud.account_id) if body.cloud.account_id else None
            if acct is None or acct.provider != pv:
                raise HTTPException(400, f"pick an existing {MC.LABEL[pv]} account (Cloud monitoring → Accounts)")
            try:
                t = MC.validate_template(pv, body.cloud.template)
            except MC.TemplateError as e:
                raise HTTPException(400, f"{MC.LABEL[pv]} template: {e}")
            if not _url_ok(body.cloud.control_url):
                raise HTTPException(400, "control_url: the RADIS address the new VMs reach, e.g. https://guardlynx.example.com")
            prev = grp.cloud or {}
            meta = prev.get("nodebalancer") if (prev.get("provider") == pv and prev.get("account_id") == acct.id) else None
            if pv == "linode":                              # v9.7.2: PROXY protocol belongs to the NodeBalancer RADIS created
                mine = bool(meta and meta.get("created_by_guardlynx") and str(meta.get("id")) == str(t.get("nodebalancer_id") or ""))
                t["proxy_protocol"] = mine
                if not mine:
                    meta = None
            grp.cloud = {"provider": pv, "account_id": acct.id, "template": t, "control_url": body.cloud.control_url.rstrip("/")}
            if meta:
                grp.cloud["nodebalancer"] = meta
    if body.dns_provider_id is not None:
        if body.dns_provider_id and not await db.get(WafDnsProviders, body.dns_provider_id):
            raise HTTPException(400, "the DNS provider does not exist")
        grp.dns_provider_id = body.dns_provider_id or None
    if body.dns_failover is not None:
        d = body.dns_failover
        try:
            ttl, fc, oc = int(d.get("ttl", 60)), int(d.get("fail_checks", 2)), int(d.get("ok_checks", 2))
        except (TypeError, ValueError):
            raise HTTPException(400, "dns_failover: ttl, fail_checks and ok_checks must be numbers")
        if not 1 <= ttl <= 86400 or not 1 <= fc <= 10 or not 1 <= oc <= 10:
            raise HTTPException(400, "dns_failover: ttl 1-86400 s, fail_checks and ok_checks 1-10")
        grp.dns_failover = {"enabled": bool(d.get("enabled", True)), "ttl": ttl, "fail_checks": fc, "ok_checks": oc}
    if body.lb_pair is not None:
        lp = body.lb_pair
        vip = str(lp.get("vip") or "").strip()
        try:
            vip = str(ipaddress.ip_address(vip)) if vip else ""
        except ValueError:
            raise HTTPException(400, "lb_pair.vip must be an IP address (the virtual IP the two LB nodes share)")
        try:
            rid = int(lp.get("router_id") or 52)
        except (TypeError, ValueError):
            raise HTTPException(400, "lb_pair.router_id must be a number 1-255")
        if not 1 <= rid <= 255 or rid == (grp.ha_router_id or 51):
            raise HTTPException(400, "lb_pair.router_id must be 1-255 and differ from the WAF nodes' VRRP router id")
        iface = str(lp.get("interface") or "").strip() or None
        if iface and not re.match(r"^[A-Za-z0-9_.:-]{1,32}$", iface):
            raise HTTPException(400, "lb_pair.interface: a network interface name, e.g. ens3")
        grp.lb_pair = {"vip": vip or None, "router_id": rid, "interface": iface, "pp_http": 8080, "pp_https": 8443}
    if body.front_door == "dns" and not grp.dns_provider_id:
        raise HTTPException(400, "the DNS front door needs a DNS provider (WAF → Proxy → DNS providers), linked here")
    if body.front_door == "lb_pair" and not (grp.lb_pair or {}).get("vip"):
        raise HTTPException(400, "the LB pair needs its virtual IP (lb_pair.vip): DNS points at it")
    grp.front_door = body.front_door
    if body.front_door == "dns" and grp.mode != "active_active":
        grp.mode = "active_active"
    await _create_linode_lb(db, grp)                # last: everything else is valid, so nothing is created for a refused save
    return before


async def _create_linode_lb(db, grp) -> None:
    """v9.7.2 - Linode, front door "cloud load balancer", template says create_nodebalancer and names none:
    RADIS creates the NodeBalancer (TCP 80 and 443, PROXY protocol) with the group's account and writes its
    id, config ids and address into the group. 400 with Linode's reason when it cannot."""
    from models.cloudmon_model import CloudMonAccounts
    cloud = grp.cloud or {}
    t = dict(cloud.get("template") or {})
    if not (grp.front_door == "cloud_lb" and cloud.get("provider") == "linode" and t.get("create_nodebalancer") and not t.get("nodebalancer_id")):
        return
    acct = await db.get(CloudMonAccounts, cloud.get("account_id"))
    c = await MC.client_for(acct)
    try:
        nb = await MC.linode_create_nodebalancer(c, t, grp.name)
    except Exception as e:                                       # noqa: BLE001
        raise HTTPException(400, f"Linode could not create the NodeBalancer: {getattr(e, 'message', None) or e}"[:600]) from None
    finally:
        await c.__aexit__(None, None, None)
    t.update(nodebalancer_id=nb["nodebalancer_id"], config_ids=nb["config_ids"], create_nodebalancer=False, proxy_protocol=True, private_ip=True)
    grp.cloud = {**cloud, "template": t, "nodebalancer": {"id": nb["nodebalancer_id"], "label": nb["label"], "ipv4": nb.get("ipv4"),
                                                         "hostname": nb.get("hostname"), "ports": [80, 443], "created_by_guardlynx": True}}
    grp._created_nodebalancer = (acct, nb["nodebalancer_id"])    # for the caller: delete it again if the rest of the request fails


async def _undo_linode_lb(grp) -> None:
    made = getattr(grp, "_created_nodebalancer", None)
    if not made:
        return
    try:
        c = await MC.client_for(made[0])
        try:
            await MC.linode_delete_nodebalancer(c, made[1])
        finally:
            await c.__aexit__(None, None, None)
    except Exception as e:                                       # noqa: BLE001
        print(f"[waf] NodeBalancer {made[1]} could not be deleted after a failed request: {e!r}"[:300])


@waf_frontdoor_router.put("/groups/{gid}")
async def save_front_door(gid: int, body: FrontDoorIn, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token)):
    """Saves the front door (admin). Validates: the mode; for an AWS / Azure / Google Cloud cloud the
    account (must exist and be of that provider), the full node template (cloudmon field rules in
    cloud/multicloud.validate_template) and the RADIS URL the VMs reach; dns needs an existing
    DNS provider, failover TTL 1-86400 s and 1-10 checks; lb_pair a virtual IP and a VRRP router id
    1-255. Switching to lb_pair answers which WAF nodes must be re-run with --proxy-protocol. Audited
    as waf.frontdoor.save. 400 with the field and the reason, 404 for an unknown group."""
    _admin(user)
    grp = await _group(db, gid)
    before = await apply_front_door(db, grp, body)
    after = {"front_door": grp.front_door, "cloud": grp.cloud, "dns_provider_id": grp.dns_provider_id,
             "dns_failover": grp.dns_failover, "lb_pair": grp.lb_pair}
    changed = {k: {"from": before[k], "to": after[k]} for k in after if before[k] != after[k]}
    await audit(db, request, action="waf.frontdoor.save", actor=user, target_type="waf_gateway_group", target_id=grp.name,
                detail={"changed": changed}, commit=False)
    await db.commit()
    msg = f"front door of {grp.name}: {LABEL[grp.front_door]}"
    if body.front_door == "lb_pair" and before["front_door"] != "lb_pair":
        msg += (" — re-run setup on every WAF node of the group with --proxy-protocol (sudo bash setup-waf.sh --reuse-config "
                "--proxy-protocol, in /opt/guardlynx-waf/gateway); new nodes get it automatically")
    return standard_success_response(data={"front_door": grp.front_door, "changed": sorted(changed)}, message=msg)


@waf_frontdoor_router.post("/groups/{gid}/test")
async def test_cloud(gid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Preflight of the saved AWS / Azure / Google Cloud template with its account (admin): read-only
    calls that the subnet, image / pools / instance group are visible. Returns the checks
    (level ok | warn | error). 400 when the group has no such cloud."""
    from models.cloudmon_model import CloudMonAccounts
    _admin(user)
    grp = await _group(db, gid)
    cloud = grp.cloud or {}
    if cloud.get("provider") not in MC.PROVIDERS:
        raise HTTPException(400, "the group has no AWS / Azure / Google Cloud template")
    acct = await db.get(CloudMonAccounts, cloud.get("account_id"))
    if acct is None:
        raise HTTPException(400, "the group's cloud account no longer exists")
    c = await MC.client_for(acct)
    try:
        checks = await MC.preflight(c, cloud["provider"], cloud.get("template") or {})
    finally:
        await c.__aexit__(None, None, None)
    bad = sum(1 for x in checks if x["level"] == "error")
    return standard_success_response(data={"checks": checks}, message="ready" if not bad else f"{bad} problem(s)")


class NodesIn(BaseModel):
    count: int = Field(1, ge=1, le=4)
    confirm: bool = False


@waf_frontdoor_router.post("/groups/{gid}/nodes", status_code=201)
async def add_cloud_nodes(gid: int, body: NodesIn, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token)):
    """Creates 1-4 AWS / Azure / Google Cloud node jobs from the group's template (admin; confirm=true
    because the provider bills the VMs). The jobs run in the background (WAF → Admin → Node jobs):
    preflight → VM → bootstrap → gateway online → your load balancer → done. 400 without confirm or
    a usable template / account / URL. Audited as waf.frontdoor.nodes."""
    from cloud import provision as PV
    from models.cloudmon_model import CloudMonAccounts
    from waf_engine import autoscale as AS
    _admin(user)
    if not body.confirm:
        raise HTTPException(400, "confirm=true is required: the cloud bills these VMs until they are removed")
    grp = await _group(db, gid)
    st = await AS.cloud_state(db, grp, grp.cloud or {}) if (grp.cloud or {}).get("provider") in MC.PROVIDERS else None
    if st is None:
        raise HTTPException(400, "the group has no AWS / Azure / Google Cloud template (Front door tab)")
    if not st["ready"]:
        raise HTTPException(400, st["reason"])
    acct = await db.get(CloudMonAccounts, (grp.cloud or {}).get("account_id"))
    who = user.get("email") or "console"
    jobs = await PV.create_cloud_jobs(db, grp, st["provider"], acct, st["spec"], body.count, st["control_url"], who)
    await audit(db, request, action="waf.frontdoor.nodes", actor=user, target_type="waf_gateway_group", target_id=grp.name,
                detail={"provider": st["provider"], "count": body.count, "nodes": [j.gateway_name for j in jobs]}, commit=False)
    await db.commit()
    return standard_success_response(data={"jobs": [{"id": j.id, "gateway_name": j.gateway_name} for j in jobs]},
                                     message=f"{len(jobs)} {st['provider_label']} node job(s) started")


async def register_lb_node(db, grp, priority: str, url: str, hours: float, who: str, lbs: list):
    """Registers one LB pair node of the group (role lb) and its manual node job with a one-time
    installer code. Returns (name, job, code). Names are <group>-lb1, -lb2; 400 when that gateway name
    is already taken. The caller checks the front door, the virtual IP and the 2-node limit."""
    from cloud import provision as PV
    from models.waf_model import WafGateways
    from waf_engine import lb_pair as LBP
    s = LBP.settings_of(grp)
    taken = {g.name for g in lbs}
    base = grp.name.replace(" ", "-")
    name = next(f"{base}-lb{i}" for i in range(1, 10) if f"{base}-lb{i}" not in taken)
    if (await db.execute(select(WafGateways).where(WafGateways.name == name))).scalars().first():
        raise HTTPException(400, f"a gateway named {name} already exists")
    g = await PV.register_gateway(db, grp, name, who)
    g.role = "lb"
    args = ["--role", "lb", "--open-firewall", "--ha-vip", s["vip"], "--ha-priority", "150" if priority == "primary" else "100",
            "--ha-router-id", str(s["router_id"])]
    if s.get("interface"):
        args += ["--ha-interface", s["interface"]]
    job, code = await PV.create_manual_job(db, grp, g, args, url, hours, who, lb_backend=False)
    return name, job, code


class LbNodeIn(BaseModel):
    priority: str = Field("primary", description="primary | backup")
    hours: float = Field(24, ge=1, le=168)
    control_url: Optional[str] = Field(None, max_length=300)


@waf_frontdoor_router.post("/groups/{gid}/lb-nodes", status_code=201)
async def add_lb_node(gid: int, body: LbNodeIn, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_token)):
    """Registers one RADIS LB pair node of the group (admin) and returns its one-line installer:
    any Linux server (2 vCPU / 2 GB is plenty) in the same network as the WAF nodes, run as root with
    the shared VRRP password in WAF_HA_AUTH_PASS. It installs the gateway with --role lb and the
    group's virtual IP (priority 150 primary / 100 backup, router id from the group's LB pair
    settings). 400 when the group's front door is not lb_pair or has no virtual IP; at most 2 LB nodes."""
    from waf_engine import lb_pair as LBP
    _admin(user)
    grp = await _group(db, gid)
    if grp.front_door != "lb_pair":
        raise HTTPException(400, "set the group's front door to the RADIS LB pair first")
    s = LBP.settings_of(grp)
    if not s["vip"]:
        raise HTTPException(400, "set the LB pair's virtual IP first")
    _waf, lbs, _jobs = await LBP.members(db, grp)
    if len(lbs) >= 2:
        raise HTTPException(400, f"the group already has {len(lbs)} LB nodes ({', '.join(g.name for g in lbs)}); remove one first")
    if body.priority not in ("primary", "backup"):
        raise HTTPException(400, "priority must be primary or backup")
    url = (body.control_url or str(request.base_url)).rstrip("/")
    if not _url_ok(url):
        raise HTTPException(400, "control_url: the RADIS address the LB node reaches")
    who = user.get("email") or "console"
    name, job, code = await register_lb_node(db, grp, body.priority, url, body.hours, who, lbs)
    await audit(db, request, action="waf.frontdoor.lb_node", actor=user, target_type="waf_gateway_group", target_id=grp.name,
                detail={"node": name, "priority": body.priority, "vip": s["vip"]}, commit=False)
    await db.commit()
    return standard_success_response(
        data={"gateway": name, "job_id": job.id, "command": BS.one_liner(url, code, True), "vip": s["vip"],
              "expires_hours": body.hours},
        message=f"LB node {name} registered — run the command on the server (bash, as root) within {body.hours:g} h")


@waf_frontdoor_router.post("/groups/{gid}/dns/check")
async def dns_check(gid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """DNS failover dry run for a dns-front-door group: each WAF node's health (why not), the
    addresses DNS would hold and how many records would change at the provider — nothing is applied
    and the failover counters are not advanced. 400 when the group's front door is not dns."""
    from waf_engine import dns_failover as DF
    grp = await _group(db, gid)
    if grp.front_door != "dns":
        raise HTTPException(400, "the group's front door is not DNS")
    keep = dict(grp.dns_state or {})
    sm = await DF.sync_group(db, grp, apply=False)
    grp.dns_state = keep                       # a dry run does not move the damping counters
    await db.rollback()
    return standard_success_response(data=sm, message=f"{sm['changes']} record change(s) would be made" if sm.get("changes") else "DNS matches")


@waf_frontdoor_router.get("/options")
async def front_door_options(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """What WAF → Admin → Enable HA shows for AWS / Azure / Google Cloud before a group exists: the
    Cloud monitoring accounts of those clouds (id, name, provider, last test), the node template
    fields per provider (key, required, help), the provider and front door labels and the DNS
    providers. Nothing secret (accounts are listed by name only)."""
    from models.cloudmon_model import CloudMonAccounts
    from models.waf_model import WafDnsProviders
    accts = (await db.execute(select(CloudMonAccounts).where(CloudMonAccounts.provider.in_(MC.PROVIDERS))
                              .order_by(CloudMonAccounts.name))).scalars().all()
    dns = (await db.execute(select(WafDnsProviders).order_by(WafDnsProviders.name))).scalars().all()
    data = {"providers": list(MC.PROVIDERS), "provider_labels": MC.LABEL, "labels": LABEL,
            "fields": {p: [{"key": k, "required": r, "help": h} for k, r, h in MC.FIELDS[p]] for p in MC.PROVIDERS},
            "accounts": [{"id": a.id, "name": a.name, "provider": a.provider, "last_test_ok": a.last_test_ok} for a in accts],
            "dns_providers": [{"id": p.id, "name": p.name, "kind": p.kind} for p in dns]}
    return standard_success_response(data=data, message=f"{len(accts)} AWS / Azure / Google Cloud account(s)")


@waf_frontdoor_router.get("/cloud-options")
async def cloud_options(account_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """v9.7.2 - the live lists of one cloud account for the node template, so the form offers choices instead
    of asking for ids (admin). Linode: `regions` (id, label, whether the Metadata service and NodeBalancers
    are available there), `types` (plans with at least 2 vCPU / 4 GB, with the monthly price), `images` (with
    cloud-init), `firewalls`, `nodebalancers` (each with its port configs) and `ssh_keys` of the token's
    user; a list the token may not read is empty and its reason is in `errors`. Other providers answer
    `supported: false` (their fields stay text). Read-only calls with the account's stored credential;
    nothing secret is returned. 404 for an unknown account."""
    from models.cloudmon_model import CloudMonAccounts
    _admin(user)
    acct = await db.get(CloudMonAccounts, account_id)
    if acct is None or acct.provider not in MC.PROVIDERS:
        raise HTTPException(404, "no such cloud account")
    if acct.provider != "linode":
        return standard_success_response(data={"provider": acct.provider, "supported": False}, message="lists are offered for Linode accounts")
    c = await MC.client_for(acct)
    try:
        data = await MC.linode_options(c)
    finally:
        await c.__aexit__(None, None, None)
    n = sum(len(data[k]) for k in ("regions", "types", "images"))
    return standard_success_response(data={"provider": "linode", "supported": True, **data},
                                     message=f"{n} choice(s) read from Linode" if n else "Linode returned no list: check the account's token")


class CloudEnableIn(BaseModel):
    name: str = Field(min_length=2, max_length=120, pattern=r"^[A-Za-z0-9 _.-]+$")
    description: Optional[str] = Field(None, max_length=1000)
    all_sites: bool = True
    site_ids: Optional[list[int]] = None
    front_door: str = Field("cloud_lb", description="cloud_lb | lb_pair | dns")
    cloud: CloudIn
    dns_provider_id: Optional[int] = None
    dns_failover: Optional[dict] = None
    lb_pair: Optional[dict] = None
    count: int = Field(2, ge=0, le=4, description="WAF node VMs to create now")
    confirm: bool = Field(False, description="required when count > 0: the cloud bills the VMs")
    lb_nodes: bool = Field(False, description="lb_pair: also register the primary and backup LB nodes (one-line installers)")
    installer_hours: float = Field(24, ge=1, le=168)


ENABLE_DOORS = ("cloud_lb", "lb_pair", "dns")


@waf_frontdoor_router.post("/enable-ha", status_code=201)
async def enable_ha_cloud(body: CloudEnableIn, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token)):
    """Enable HA with AWS / Azure / Google Cloud nodes in one step (admin): creates an active-active
    group, saves its front door (your cloud load balancer, the RADIS LB pair or DNS only) and the
    node template with the same rules as the Front door tab, starts `count` node jobs (confirm=true —
    the cloud bills the VMs) and, for the LB pair with lb_nodes=true, registers the primary and backup
    LB nodes and returns their one-line installers. All or nothing: on any 400 / 409 nothing is
    created. Audited as waf.ha.enable. 409 for a duplicate group name, 404 for unknown sites."""
    from cloud import provision as PV
    from models.cloudmon_model import CloudMonAccounts
    from models.waf_model import WafSites
    from waf_engine import autoscale as AS
    from waf_engine import lb_pair as LBP
    _admin(user)
    if body.front_door not in ENABLE_DOORS:
        raise HTTPException(400, f"front_door must be one of {', '.join(ENABLE_DOORS)}")
    if (body.cloud.provider or "") not in MC.PROVIDERS:
        raise HTTPException(400, f"cloud provider must be one of {', '.join(MC.PROVIDERS)} (Oracle Cloud: Automatic in Oracle Cloud)")
    if body.count and not body.confirm:
        raise HTTPException(400, "confirm=true is required: the cloud bills these VMs until they are removed")
    if body.lb_nodes and body.front_door != "lb_pair":
        raise HTTPException(400, "lb_nodes applies to the RADIS LB pair front door only")
    name = body.name.strip()
    if (await db.execute(select(WafGatewayGroups).where(WafGatewayGroups.name == name))).scalars().first():
        raise HTTPException(409, "a gateway group with this name already exists")
    site_ids = None
    if not body.all_sites and body.site_ids is not None:
        have = {x for (x,) in (await db.execute(select(WafSites.id))).all()}
        bad = [i for i in body.site_ids if i not in have]
        if bad:
            raise HTTPException(404, f"unknown site id(s): {', '.join(map(str, bad))}")
        site_ids = sorted(set(body.site_ids))
    url = (body.cloud.control_url or "").strip()
    if body.lb_nodes and not _url_ok(url):
        raise HTTPException(400, "control_url: the RADIS address the nodes reach, e.g. https://guardlynx.example.com")
    who = user.get("email") or "console"
    grp = WafGatewayGroups(name=name, description=(body.description or "").strip() or None, mode="active_active",
                           site_ids=site_ids, ha_router_id=51, created_by=who, updated_by=who)
    db.add(grp)
    jobs, lb_out = [], []
    try:
        await db.flush()
        await apply_front_door(db, grp, FrontDoorIn(front_door=body.front_door, cloud=body.cloud, dns_provider_id=body.dns_provider_id,
                                                     dns_failover=body.dns_failover, lb_pair=body.lb_pair))
        pv = grp.cloud["provider"]
        if body.count:
            st = await AS.cloud_state(db, grp, grp.cloud)
            if not st["ready"]:
                raise HTTPException(400, st["reason"])
            acct = await db.get(CloudMonAccounts, grp.cloud["account_id"])
            jobs = await PV.create_cloud_jobs(db, grp, pv, acct, st["spec"], body.count, st["control_url"], who)
        if body.lb_nodes:
            lbs = []
            for prio in ("primary", "backup"):
                n, job, code = await register_lb_node(db, grp, prio, url.rstrip("/"), body.installer_hours, who, lbs)
                lbs.append(type("N", (), {"name": n})())
                lb_out.append({"gateway": n, "priority": prio, "job_id": job.id, "command": BS.one_liner(url.rstrip("/"), code, True)})
    except HTTPException:
        await _undo_linode_lb(grp)                   # v9.7.2: a NodeBalancer made for a group that is not created is removed
        await db.rollback()
        raise
    await audit(db, request, action="waf.ha.enable", actor=user, target_type="waf_gateway_group", target_id=grp.name,
                detail={"provider": pv, "front_door": grp.front_door, "count": body.count, "nodes": [j.gateway_name for j in jobs],
                        "lb_nodes": [x["gateway"] for x in lb_out]}, commit=False)
    await db.commit()
    lab = MC.LABEL[pv]
    notes = []
    nbm = (grp.cloud or {}).get("nodebalancer")
    if nbm and nbm.get("created_by_guardlynx"):
        notes.append(f"NodeBalancer {nbm.get('label')} created (ports 80 and 443): point the sites' DNS at {nbm.get('ipv4') or nbm.get('hostname')}. "
                     f"Linode bills it until you delete it in Linode's Cloud Manager.")
    if jobs:
        notes.append(f"RADIS now creates {len(jobs)} {lab} VM(s): follow WAF → Admin → Node jobs (a few minutes each).")
    else:
        notes.append(f"No VM created yet: open the group's Scaling → Front door & clouds → Add node when you are ready.")
    if grp.front_door == "cloud_lb":
        notes.append(f"Each node joins your {lab} load balancer once it serves the group's sites; point DNS at that load balancer."
                     if MC.has_lb(pv, grp.cloud["template"]) else
                     f"The template names no {lab} load balancer (target groups / backend pool / instance group): add it on the "
                     "Front door & clouds tab, or the nodes are not registered anywhere.")
    elif grp.front_door == "lb_pair":
        vip = LBP.settings_of(grp)["vip"]
        notes.append(f"Point DNS at the virtual IP {vip}. The WAF nodes listen on 8080 / 8443 with the PROXY protocol for the LB nodes.")
        notes.append("Run each LB node command on its own small Linux server (bash, as root) with the SAME VRRP password (1-8 characters) "
                     "on both; the commands are shown only now." if lb_out else
                     "Add the two LB nodes on the group's Scaling → Front door & clouds tab.")
    else:
        notes.append("Every 30 s RADIS keeps the hostnames' A records at the healthy nodes' public addresses (Front door & clouds → Check now).")
    return standard_success_response(
        data={"group": {"id": grp.id, "name": grp.name, "mode": grp.mode, "front_door": grp.front_door, "provider": pv},
              "jobs": [{"id": j.id, "gateway_name": j.gateway_name} for j in jobs], "lb_nodes": lb_out, "notes": notes},
        message=f"group {grp.name} created — {lab}, {LABEL[grp.front_door]}")
