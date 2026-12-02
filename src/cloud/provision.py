"""Gateway node provisioning (v9.0): a persistent state machine for adding WAF gateway nodes
to a group — automatically in Oracle Cloud or manually on any server — plus the OCI Network
Load Balancer in front of the group and load-based automatic node creation.

Every node is a WafCloudNodes row (a "job") with a step timeline. A background loop started
at API startup (`run`, every ~10 s) advances the jobs; it takes a PostgreSQL advisory lock so
only one API process drives them, and because every step is stored it resumes after a
restart where it stopped. Nothing is created silently: every failure leaves a visible job with
Retry (from the failed step) and Remove node (NLB backend → terminate VM → unregister).

Automatic node   register → preflight → launch → instance → gateway → load_balancer → done
Manual node      register → installer → gateway → [load_balancer] → done
Remove           lb_remove → terminate (automatic) → unregister → removed

v9.4: nodes created by the autoscaler (waf_engine/autoscale.py, autoscale=True) join the load
balancer only after the gateway serves the group's sites; scale-in drains a node in the NLB and
then uses the Remove path above. With a v9.4 scaling policy enabled on a group, the v9.0
scaling.auto_create path below leaves that group alone.

v9.5 faster scale-out:
  * the loop runs every FAST_INTERVAL_S (2 s) while any job is active, INTERVAL_S otherwise;
  * an autoscaler node is registered in both NLB backend sets as isOffline=true as soon as its VM has
    a private IP — in parallel with the install — and only switched online once it serves the sites;
  * warm pool: a node built for the pool (pool="building") parks after it served once: backends
    isOffline=true, SOFTSTOP, state "standby" (a stopped VM.Standard instance is billed for its boot
    volume only). Waking: START → RUNNING → the same gateway comes back and syncs → backends online.
    Park   park (offline → stop → standby)        Wake   wake (start → running → gateway → online) → done
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import json
import secrets
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

from sqlalchemy import select, text

from cloud import bootstrap as BS
from cloud import oci
from cloudmon.base import CloudError

LOCK_KEY = 0x47_4C_58_90_C1                   # pg advisory lock id of the provisioning loop
INTERVAL_S = 10
FAST_INTERVAL_S = 2                            # v9.5: while any job is running
POOL_TIMEOUTS = {"park": 15 * 60, "wake": 15 * 60}
AUTOSCALE_EVERY_S = 60
TIMEOUTS = {"instance": 15 * 60, "gateway": 25 * 60, "load_balancer": 20 * 60, "lb_remove": 15 * 60}
ACTIVE_STATES = ("running", "waiting", "removing")

AUTO_STEPS = [("register", "Register the gateway in RADIS"), ("preflight", "Preflight checks in Oracle Cloud"),
              ("launch", "Create the VM in Oracle Cloud"), ("instance", "Wait until the VM is running"),
              ("gateway", "Install the gateway and wait until it reports"),
              ("load_balancer", "Network Load Balancer"), ("done", "Done")]
MANUAL_STEPS = [("register", "Register the gateway in RADIS"), ("installer", "Waiting for the installer on your server"),
                ("gateway", "Install the gateway and wait until it reports"),
                ("load_balancer", "Network Load Balancer"), ("done", "Done")]
REMOVE_STEPS = [("lb_remove", "Remove from the load balancer"), ("terminate", "Terminate the VM"),
                ("unregister", "Unregister the gateway")]
_state = {"last_autoscale": None}


def now() -> datetime:
    return datetime.now(timezone.utc)


def provider_of(node) -> str:
    return (getattr(node, "provider", None) or "oci")


def steps_for(node) -> list[tuple[str, str]]:
    s = AUTO_STEPS if node.mode == "automatic" else MANUAL_STEPS
    pv = provider_of(node)
    if node.mode == "automatic" and pv != "oci":
        from cloud.multicloud import LABEL
        s = [(k, v.replace("Oracle Cloud", LABEL[pv]).replace("Network Load Balancer", "your load balancer")) for k, v in s]
    return [x for x in s if x[0] != "load_balancer" or node.lb_backend]


# ── timeline helpers ─────────────────────────────────────────────────────────
def note(node, step: str, message: str, ok: Optional[bool] = True) -> None:
    """Append to the timeline; a repeat of the last entry only refreshes its time."""
    tl = list(node.steps or [])
    ts = now().isoformat()
    if tl and tl[-1].get("step") == step and tl[-1].get("message") == message and tl[-1].get("ok") == ok:
        tl[-1] = {**tl[-1], "ts": ts, "repeat": int(tl[-1].get("repeat") or 1) + 1}
    else:
        tl.append({"ts": ts, "step": step, "ok": ok, "message": message[:2000]})
    node.steps = tl[-120:]


def advance(node, step: str, message: str, nxt: str) -> None:
    note(node, step, message, True)
    node.step = nxt
    node.step_started_at = now()
    node.work_request_id = None
    node.state = "running"
    node.error = None


def fail(node, step: str, message: str) -> None:
    note(node, step, message, False)
    node.state = "remove_failed" if node.state == "removing" else "failed"
    node.step = step
    node.error = message[:4000]


def finish(node, message: str) -> None:
    note(node, "done", message, True)
    node.step = "done"
    node.state = "done"
    node.error = None
    node.bootstrap_enc = None
    node.finished_at = now()


def elapsed(node) -> float:
    return (now() - (node.step_started_at or node.created_at or now())).total_seconds()


# ── names, gateways, hosts ───────────────────────────────────────────────────
async def next_names(db, group, count: int) -> list[str]:
    from models.waf_model import WafGateways
    taken = {n for (n,) in (await db.execute(select(WafGateways.name))).all()}
    out, i = [], 1
    while len(out) < count:
        n = f"{group.name}-{i:02d}".replace(" ", "-")
        if n not in taken and n not in out:
            out.append(n)
        i += 1
    return out


def gateway_online(g) -> bool:
    from api.v1.waf_gateway_api import ONLINE_SECONDS
    return bool(g and g.last_seen and (now() - g.last_seen).total_seconds() < ONLINE_SECONDS
                and g.status in ("online", "error"))


async def group_hostnames(db, group) -> list[str]:
    from models.waf_model import WafSites
    q = select(WafSites.hostname).order_by(WafSites.hostname)
    if group.site_ids is not None:
        q = q.where(WafSites.id.in_(group.site_ids or [-1]))
    return [h for (h,) in (await db.execute(q)).all() if h]


async def register_gateway(db, group, name: str, who: str):
    """A gateway row in the group with a random token nobody sees — the node receives its own
    token at bootstrap (the code exchange issues a new one)."""
    from api.v1.waf_gateway_api import _sha
    from models.waf_model import WafGateways
    token = "gwt_" + secrets.token_urlsafe(32)
    g = WafGateways(name=name, token_sha256=_sha(token), token_hint=token[-6:], group_id=group.id, created_by=who)
    db.add(g)
    await db.flush()
    return g


async def cloud_blockers(db, group_id: int) -> Optional[str]:
    """What stops deleting a group: its OCI load balancer or node jobs in flight (text), else None."""
    from models.cloud_model import WafCloudLbs, WafCloudNodes
    lb = (await db.execute(select(WafCloudLbs).where(WafCloudLbs.group_id == group_id, WafCloudLbs.state != "DELETED"))).scalars().first()
    if lb:
        return f"an OCI Network Load Balancer ({lb.state}{', ' + lb.public_ip if lb.public_ip else ''})"
    n = len((await db.execute(select(WafCloudNodes.id).where(WafCloudNodes.group_id == group_id,
                                                             WafCloudNodes.state.in_(("running", "removing"))))).all())
    return f"{n} node job(s) in progress" if n else None


# ── job creation (used by the API and the autoscaler) ───────────────────────
AUTO_FIELDS = ("shape", "ocpus", "memory_gb", "boot_volume_gb", "availability_domain", "subnet_id", "image_id",
               "assign_public_ip")


async def create_automatic_jobs(db, group, account, spec: dict, count: int, control_url: str, who: str,
                                lb_backend: bool, autoscale: bool = False) -> list:
    from models.cloud_model import WafCloudNodes
    jobs = []
    for name in await next_names(db, group, count):
        g = await register_gateway(db, group, name, who)
        n = WafCloudNodes(mode="automatic", account_id=account.id, group_id=group.id, gateway_id=g.id, gateway_name=name,
                          display_name=name, state="running", step="preflight", control_url=control_url,
                          ssh_key_ids=list(spec.get("ssh_key_ids") or []), lb_backend=lb_backend, autoscale=autoscale,
                          created_by=who, steps=[], attempts=0, step_started_at=now(),
                          **{k: spec.get(k) for k in AUTO_FIELDS})
        note(n, "register", f"gateway {name} registered in group {group.name}" + (" (autoscale)" if autoscale else ""))
        db.add(n)
        jobs.append(n)
    await db.flush()
    return jobs


async def create_cloud_jobs(db, group, provider: str, cm_account, template: dict, count: int, control_url: str, who: str,
                            autoscale: bool = False) -> list:
    """v9.5: node jobs on AWS / Azure / Google Cloud from the group's validated template; they join
    your load balancer when the template names one."""
    from cloud import multicloud as MC
    from models.cloud_model import WafCloudNodes
    jobs = []
    for name in await next_names(db, group, count):
        g = await register_gateway(db, group, name, who)
        n = WafCloudNodes(mode="automatic", provider=provider, cm_account_id=cm_account.id, provider_spec=dict(template),
                          provider_state={}, group_id=group.id, gateway_id=g.id, gateway_name=name, display_name=name,
                          state="running", step="preflight", control_url=control_url, ssh_key_ids=[],
                          lb_backend=MC.has_lb(provider, template), autoscale=autoscale, created_by=who, steps=[], attempts=0,
                          step_started_at=now(), shape=template.get("instance_type") or template.get("vm_size") or template.get("machine_type") or template.get("type"),
                          subnet_id=template.get("subnet_id") or template.get("subnetwork"),
                          image_id=template.get("image_id") or template.get("image"))
        note(n, "register", f"gateway {name} registered in group {group.name} — {MC.LABEL[provider]} node"
                            + (" (autoscale)" if autoscale else ""))
        db.add(n)
        jobs.append(n)
    await db.flush()
    return jobs


async def create_manual_job(db, group, gateway, setup_args: list[str], control_url: str, hours: float, who: str,
                            lb_backend: bool = False, private_ip: Optional[str] = None, with_code: bool = True):
    """Job for a manual node whose gateway is already registered; returns (job, code). Without
    a code (an existing gateway moved behind the load balancer) the job waits for the gateway
    to be online and then adds it to the NLB."""
    from models.cloud_model import WafCloudNodes
    n = WafCloudNodes(mode="manual", group_id=group.id, gateway_id=gateway.id, gateway_name=gateway.name,
                      display_name=gateway.name, state="waiting" if with_code else "running",
                      step="installer" if with_code else "gateway", control_url=control_url,
                      setup_args=BS.safe_args(setup_args), lb_backend=lb_backend, private_ip=private_ip,
                      created_by=who, steps=[], attempts=0, step_started_at=now())
    code = BS.issue_code(n, hours) if with_code else None
    note(n, "register", f"gateway {gateway.name} in group {group.name}"
         + (f"; one-line installer valid for {hours:g} h" if with_code else "; it joins the load balancer once online"))
    db.add(n)
    await db.flush()
    return n, code


async def ensure_lb(db, group, account_id: int, subnet_id: str, existing_ips: list[dict], who: str):
    """The group's planned / existing NLB row; existing gateway nodes become planned backends."""
    from models.cloud_model import WafCloudLbs
    lb = (await db.execute(select(WafCloudLbs).where(WafCloudLbs.group_id == group.id))).scalars().first()
    if lb is None or lb.state == "DELETED":
        if lb is None:
            lb = WafCloudLbs(group_id=group.id)
            db.add(lb)
        lb.account_id, lb.subnet_id, lb.state, lb.nlb_ocid, lb.public_ip = account_id, subnet_id, "planned", None, None
        lb.display_name = f"guardlynx-{group.name}".replace(" ", "-")[:120]
        lb.backends, lb.last_error, lb.created_by = [], None, who
    bl = list(lb.backends or [])
    for e in existing_ips:
        if e.get("ip") and not any(b["ip"] == e["ip"] for b in bl):
            bl.append({"ip": e["ip"], "source": "existing", "gateway_id": e.get("gateway_id"), "node_id": None,
                       "instance_ocid": e.get("instance_ocid"), "http": "planned", "https": "planned"})
    lb.backends = bl
    await db.flush()
    return lb


# ── preflight ────────────────────────────────────────────────────────────────
def _c(check: str, level: str, message: str, fix: Optional[str] = None) -> dict:
    return {"check": check, "level": level, "message": message, "fix": fix}


def url_host(control_url: str) -> tuple[str, int]:
    u = urlparse(control_url)
    return (u.hostname or ""), (u.port or (443 if u.scheme == "https" else 80))


def control_url_checks(control_url: str) -> list[dict]:
    host, port = url_host(control_url)
    if not host:
        return [_c("guardlynx_url", "error", f"'{control_url}' is not a URL", "use http(s)://<address>:8000")]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if host == "localhost" or (ip and ip.is_loopback):
        return [_c("guardlynx_url", "error", f"new nodes would call RADIS at {control_url} — that is the VM itself",
                   "open the console through RADIS's public or private address (or set PUBLIC_BASE_URL) and use that URL")]
    return [_c("guardlynx_url", "ok", f"new nodes call RADIS at {control_url}")]


async def preflight(client: oci.OciClient, account, spec: dict, control_url: str, nlb_subnet_id: Optional[str] = None,
                    ssh_keys: int = 1) -> list[dict]:
    """Checks before anything is created; each {check, level ok|warn|error, message, fix}."""
    out = control_url_checks(control_url)
    host, port = url_host(control_url)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    try:
        u = await client.get_user(account.user_ocid)
        out.append(_c("credentials", "ok", f"API key accepted (user {u.get('name') or account.user_ocid})"))
    except oci.OciError as e:
        out.append(_c("credentials", "error", str(e), "fix the account under Cloud & SSH keys and run Test"))
        return out
    subnet = None
    try:
        subnet = await client.get_subnet(spec["subnet_id"])
    except oci.OciError as e:
        out.append(_c("subnet", "error", str(e), "pick a subnet of the account's compartment"))
    if subnet:
        if subnet.get("lifecycleState") not in (None, "AVAILABLE"):
            out.append(_c("subnet", "error", f"subnet {subnet.get('displayName')} is {subnet.get('lifecycleState')}"))
        elif spec.get("assign_public_ip") and subnet.get("prohibitPublicIpOnVnic"):
            out.append(_c("subnet", "error", f"subnet {subnet.get('displayName')} is private (it prohibits public IPs on VNICs)",
                          "untick 'Assign a public IP' (the node then needs a NAT gateway route to reach RADIS) or pick a public subnet"))
        else:
            out.append(_c("subnet", "ok", f"subnet {subnet.get('displayName')} ({subnet.get('cidrBlock')})"))
        inside_vcn = False
        if ip and ip.is_private:
            try:
                vcn = await client.get_vcn(subnet["vcnId"])
                nets = [ipaddress.ip_network(c) for c in (vcn.get("cidrBlocks") or [vcn.get("cidrBlock")]) if c]
                inside_vcn = any(ip in n for n in nets)
                if not inside_vcn:
                    out.append(_c("guardlynx_url", "warn",
                                  f"RADIS's address {host} is private and outside VCN {vcn.get('displayName')} "
                                  f"({', '.join(map(str, nets))}) — the new VM reaches it only through a DRG / peering / VPN route",
                                  "use RADIS's public address, or make sure the subnet's route table reaches that network"))
            except oci.OciError as e:
                out.append(_c("guardlynx_url", "warn", f"could not read the VCN: {e}"))
        try:
            rt = await client.get_route_table(subnet["routeTableId"]) if subnet.get("routeTableId") else {}
            ent = oci.default_route(rt.get("routeRules") or [])
            if not ent:
                lvl = "warn" if inside_vcn else "error"
                out.append(_c("route", lvl, f"route table {rt.get('displayName') or ''} has no 0.0.0.0/0 route — the VM cannot "
                                           "reach RADIS or the package repositories",
                              "add a route 0.0.0.0/0 → NAT gateway (private subnet) or internet gateway (public subnet)"))
            elif ent.startswith("ocid1.internetgateway") and not spec.get("assign_public_ip"):
                out.append(_c("route", "error", "the subnet routes the internet through an internet gateway, which only works "
                                                "for VMs with a public IP", "tick 'Assign a public IP' or use a subnet with a NAT gateway"))
            else:
                kind = ent.split(".")[1] if ent.count(".") > 1 else ent
                out.append(_c("route", "ok", f"default route via {kind}"))
        except oci.OciError as e:
            out.append(_c("route", "warn", f"could not read the route table: {e}"))
        ingress, egress, names = [], [], []
        for sl in subnet.get("securityListIds") or []:
            try:
                s = await client.get_security_list(sl)
                ingress += s.get("ingressSecurityRules") or []
                egress += s.get("egressSecurityRules") or []
                names.append(s.get("displayName") or sl)
            except oci.OciError as e:
                out.append(_c("security_list", "warn", f"could not read security list {sl}: {e}"))
        missing = [p for p in (80, 443) if not oci.ingress_allows(ingress, p)]
        if missing:
            out.append(_c("security_list", "error",
                          f"security list(s) {', '.join(names) or '—'} of the gateway subnet do not allow TCP "
                          f"{' and '.join(map(str, missing))} from 0.0.0.0/0 — the load balancer keeps the client address, so "
                          "the gateways must accept the internet on 80/443",
                          "Networking → Virtual cloud networks → the VCN → Security lists → Add ingress rules: source 0.0.0.0/0, "
                          f"IP protocol TCP, destination port {', '.join(map(str, missing))}"))
        else:
            out.append(_c("security_list", "ok", "TCP 80 and 443 allowed from 0.0.0.0/0"))
        if not oci.egress_allows(egress, str(ip) if ip else None, port):
            out.append(_c("egress", "error", f"no egress rule lets the VM reach RADIS on TCP {port}",
                          f"add an egress rule: destination 0.0.0.0/0 (or {host}/32), TCP, destination port {port}"))
    # v9.1: the image — a platform / custom image of the region, or a Marketplace image whose
    # terms were accepted in the compartment (otherwise the launch fails with NotAuthorizedOrNotFound)
    image_ok = True
    if spec.get("image_id"):
        try:
            img = await client.get_image(spec["image_id"])
            os_name = f"{img.get('operatingSystem') or ''} {img.get('operatingSystemVersion') or ''}".strip()
            if re.search(r"windows|solaris", os_name, re.I):
                image_ok = False
                out.append(_c("image", "error", f"{img.get('displayName')} is {os_name} — the gateway installer needs Linux",
                              "pick Oracle Linux, Ubuntu, Rocky / AlmaLinux or CentOS Stream"))
            else:
                out.append(_c("image", "ok", f"image {img.get('displayName') or spec['image_id']} ({os_name or 'custom'})"))
        except oci.OciError as e:
            if e.status in (404, 400):
                try:
                    subs = await client.list_app_catalog_subscriptions(account.compartment_ocid)
                except oci.OciError:
                    subs = []
                hit = next((x for x in subs if x.get("listingResourceId") == spec["image_id"]), None)
                if hit:
                    out.append(_c("image", "ok", f"Marketplace image {hit.get('displayName')} {hit.get('listingResourceVersion')} — terms accepted"))
                else:
                    image_ok = False
                    out.append(_c("image", "error", f"image {spec['image_id']} is not available to this compartment",
                                  "a Marketplace image (CentOS Stream / Rocky / AlmaLinux) needs its terms accepted first: Cloud & SSH keys → "
                                  "Launch defaults → pick the image → Accept terms; otherwise pick a platform image"))
            else:
                out.append(_c("image", "warn", f"could not check the image: {e}"))
    try:
        shapes = await client.list_shapes(account.compartment_ocid, spec.get("availability_domain"), spec.get("image_id") if image_ok else None)
        sh = next((s for s in shapes if s.get("shape") == spec.get("shape")), None)
        if not sh:
            names_ = ", ".join(sorted({s.get("shape") for s in shapes if s.get("shape")})[:12])
            out.append(_c("shape", "error", f"shape {spec.get('shape')} is not offered in {spec.get('availability_domain')} for the "
                                            f"chosen image", f"pick one of: {names_ or 'none — try another availability domain'}"))
        else:
            o, m = sh.get("ocpuOptions") or {}, sh.get("memoryOptions") or {}
            if sh.get("isFlexible") and spec.get("ocpus") and o and not (o.get("min", 0) <= float(spec["ocpus"]) <= o.get("max", 1e9)):
                out.append(_c("shape", "error", f"{sh['shape']} takes {o.get('min')}–{o.get('max')} OCPUs"))
            elif sh.get("isFlexible") and spec.get("memory_gb") and m and not (
                    m.get("minInGBs", 0) <= float(spec["memory_gb"]) <= m.get("maxInGBs", 1e9)):
                out.append(_c("shape", "error", f"{sh['shape']} takes {m.get('minInGBs')}–{m.get('maxInGBs')} GB memory"))
            else:
                out.append(_c("shape", "ok", f"{sh['shape']} available in {spec.get('availability_domain')}"))
    except oci.OciError as e:
        out.append(_c("shape", "error", str(e), "check the image and availability domain"))
    if nlb_subnet_id:
        try:
            ns = subnet if subnet and subnet.get("id") == nlb_subnet_id else await client.get_subnet(nlb_subnet_id)
            if ns.get("prohibitPublicIpOnVnic"):
                out.append(_c("nlb_subnet", "error", f"subnet {ns.get('displayName')} is private — a public Network Load Balancer "
                                                     "needs a public subnet (internet gateway route)", "pick a public subnet for the load balancer"))
            else:
                ing = []
                for sl in ns.get("securityListIds") or []:
                    ing += (await client.get_security_list(sl)).get("ingressSecurityRules") or []
                miss = [p for p in (80, 443) if not oci.ingress_allows(ing, p)]
                if miss:
                    out.append(_c("nlb_subnet", "error", f"the load balancer subnet {ns.get('displayName')} does not allow TCP "
                                                         f"{' and '.join(map(str, miss))} from 0.0.0.0/0",
                                  f"add ingress rules to its security list: source 0.0.0.0/0, TCP, destination port {', '.join(map(str, miss))}"))
                else:
                    out.append(_c("nlb_subnet", "ok", f"load balancer subnet {ns.get('displayName')} is public and open on 80/443"))
        except oci.OciError as e:
            out.append(_c("nlb_subnet", "error", str(e)))
    if not ssh_keys:
        out.append(_c("ssh_keys", "warn", "no SSH key selected — you will not be able to log in to the VM",
                      "add a key under Cloud & SSH keys"))
    return out


# ── the step handlers ────────────────────────────────────────────────────────
class Ctx:
    def __init__(self, db, transport=None, sleep=None):
        self.db, self.transport, self.sleep = db, transport, sleep
        self._clients: dict = {}
        self._accounts: dict = {}

    async def account(self, account_id):
        from models.cloud_model import CloudAccounts
        if account_id not in self._accounts:
            self._accounts[account_id] = await self.db.get(CloudAccounts, account_id) if account_id else None
        return self._accounts[account_id]

    async def client(self, account_id) -> oci.OciClient:
        if account_id not in self._clients:
            acct = await self.account(account_id)
            if not acct:
                raise oci.OciError(None, "AccountMissing", "the Oracle Cloud account of this job was deleted — add it again "
                                                           "under Cloud & SSH keys")
            try:
                self._clients[account_id] = oci.client_for(acct, self.transport, self.sleep)
            except (oci.KeyError_, RuntimeError, ValueError) as e:
                raise oci.OciError(None, "KeyUnusable", f"the stored API key cannot be used: {e}") from None
        return self._clients[account_id]

    async def close(self):
        for c in self._clients.values():
            if hasattr(c, "__aexit__"):
                await c.__aexit__(None, None, None)       # every provider client closes its HTTP session there
            elif hasattr(c, "aclose"):
                await c.aclose()


def transient(e: oci.OciError) -> bool:
    return e.status is None and e.code in ("Timeout", "NetworkError") or (e.status or 0) >= 500 or e.status == 429


async def _gateway(ctx, node):
    from models.waf_model import WafGateways
    return await ctx.db.get(WafGateways, node.gateway_id) if node.gateway_id else None


async def _group(ctx, node):
    from models.waf_gateway_model import WafGatewayGroups
    return await ctx.db.get(WafGatewayGroups, node.group_id) if node.group_id else None


async def _lb(ctx, group_id):
    from models.cloud_model import WafCloudLbs
    return (await ctx.db.execute(select(WafCloudLbs).where(WafCloudLbs.group_id == group_id))).scalars().first()


async def step_preflight(ctx, node):
    acct = await ctx.account(node.account_id)
    if not acct:
        return fail(node, "preflight", "the Oracle Cloud account of this job was deleted")
    lb = await _lb(ctx, node.group_id) if node.lb_backend else None
    checks = await preflight(await ctx.client(node.account_id), acct, _spec(node), node.control_url,
                             lb.subnet_id if lb and lb.state == "planned" else None, ssh_keys=len(node.ssh_key_ids or []))
    errs = [c for c in checks if c["level"] == "error"]
    for w in (c for c in checks if c["level"] == "warn"):
        note(node, "preflight", f"warning: {w['message']}" + (f" — {w['fix']}" if w.get("fix") else ""), None)
    if errs:
        return fail(node, "preflight", "; ".join(f"{c['message']}" + (f" (fix: {c['fix']})" if c.get("fix") else "") for c in errs))
    advance(node, "preflight", "credentials, subnet, route, security lists and shape checked", "launch")


def _spec(node) -> dict:
    return {k: getattr(node, k) for k in AUTO_FIELDS} | {"ssh_key_ids": node.ssh_key_ids or []}


async def step_launch(ctx, node):
    from models.cloud_model import SshKeys
    from utils.crypto import decrypt, encrypt
    if node.instance_ocid:
        return advance(node, "launch", f"VM {node.instance_ocid} exists", "instance")
    acct = await ctx.account(node.account_id)
    if node.bootstrap_enc and BS.code_state(node) == "valid":
        code = decrypt(node.bootstrap_enc)
    else:
        code = BS.issue_code(node, BS.AUTOMATIC_HOURS)
        node.bootstrap_enc = encrypt(code)
        node.attempts = (node.attempts or 0) + 1
        await ctx.db.commit()                     # the same code (and retry token) survives a restart
    keys = []
    if node.ssh_key_ids:
        keys = [k.public_key for k in (await ctx.db.execute(select(SshKeys).where(SshKeys.id.in_(node.ssh_key_ids)))).scalars().all()]
    grp = await _group(ctx, node)
    body = oci.launch_instance_body(
        compartment_id=acct.compartment_ocid, availability_domain=node.availability_domain, subnet_id=node.subnet_id,
        shape=node.shape, image_id=node.image_id, display_name=node.display_name, ocpus=node.ocpus, memory_gb=node.memory_gb,
        boot_volume_gb=node.boot_volume_gb, assign_public_ip=bool(node.assign_public_ip), ssh_public_keys=keys,
        user_data=BS.cloud_init(node.control_url, code),
        tags=oci.freeform_tags(group=grp.name if grp else node.group_id, node=node.id, gateway=node.gateway_name))
    inst = await (await ctx.client(node.account_id)).launch_instance(body, retry_token=f"guardlynx-node-{node.id}-{node.attempts}")
    node.instance_ocid, node.instance_state = inst.get("id"), inst.get("lifecycleState")
    advance(node, "launch", f"VM {node.display_name} created ({node.shape}, {inst.get('lifecycleState') or 'PROVISIONING'})",
            "instance")


async def step_instance(ctx, node):
    c = await ctx.client(node.account_id)
    inst = await c.get_instance(node.instance_ocid)
    st = inst.get("lifecycleState")
    node.instance_state = st
    if st == "RUNNING":
        acct = await ctx.account(node.account_id)
        ips = await c.primary_ips(acct.compartment_ocid, node.instance_ocid)
        if not ips.get("private_ip"):
            note(node, "instance", "VM running — waiting for its network interface")
            return
        node.private_ip, node.public_ip = ips.get("private_ip"), ips.get("public_ip")
        g = await _gateway(ctx, node)
        if g and node.public_ip and not g.public_ips:
            g.public_ips = [node.public_ip]
        return advance(node, "instance", f"VM running — private IP {node.private_ip}"
                                         + (f", public IP {node.public_ip}" if node.public_ip else "")
                                         + "; cloud-init installs the gateway now", "gateway")
    if st in ("TERMINATING", "TERMINATED", "STOPPING", "STOPPED"):
        return fail(node, "instance", f"the VM is {st} in Oracle Cloud")
    if elapsed(node) > TIMEOUTS["instance"]:
        return fail(node, "instance", f"the VM did not reach RUNNING within {TIMEOUTS['instance'] // 60} min (state {st})")
    note(node, "instance", f"VM {st or 'PROVISIONING'}")


async def step_installer(ctx, node):
    """Manual: waiting for the one-liner (or the setup-waf.sh command) on the admin's server."""
    g = await _gateway(ctx, node)
    if gateway_online(g):
        node.bootstrap_sha256, node.bootstrap_enc = None, None       # the classic command was used: the code is void
        return await _gateway_ready(ctx, node, g, "installer", "the gateway came online (set up with the setup-waf.sh command)")
    st = BS.code_state(node)
    if st == "used":
        return advance(node, "installer", "installer started", "gateway")
    if st == "expired":
        return fail(node, "installer", "the one-time installer code expired unused — use Regenerate for a new one-line installer "
                                       "(or run the setup-waf.sh command)")
    node.state = "waiting"


async def _gateway_ready(ctx, node, g, step: str, msg: str):
    node.bootstrap_enc = None
    if node.lb_backend:
        if not node.private_ip:
            return fail(node, step, f"{msg} — but its private IP is unknown, so it cannot be added to the load balancer "
                                    "(remove the job and add the node again with its private IP)")
        if node.autoscale and node.mode == "automatic":
            # v9.4: an autoscaler node joins the load balancer only once it serves the group's sites
            from waf_engine.autoscale import sites_ready
            ready, detail = await sites_ready(ctx.db, g)
            if not ready:
                if elapsed(node) > TIMEOUTS["gateway"]:
                    return fail(node, step, f"{msg}, but the group's sites were not deployed on it within "
                                            f"{TIMEOUTS['gateway'] // 60} min: {detail}")
                return note(node, step, f"{msg} — waiting for the group's sites to be deployed on it ({detail})")
            msg = f"{msg}; {detail}"
        return advance(node, step, msg, "load_balancer")
    advance(node, step, msg, "done")
    await step_done(ctx, node)


async def _prereg_offline(ctx, node) -> None:
    """v9.5: while an autoscaler node installs, register it in the NLB as isOffline=true (one work
    request at a time); best effort — a failure here only means the normal add runs later."""
    if not (node.autoscale and node.mode == "automatic" and node.lb_backend and node.private_ip) or provider_of(node) != "oci":
        return
    lb = await _lb(ctx, node.group_id)
    if lb is None or lb.state != "ACTIVE" or not lb.nlb_ocid:
        return
    try:
        await _offline_sync(ctx, node, lb, node.private_ip, True, "gateway", create=True)
    except oci.OciError as e:
        note(node, "gateway", f"early load balancer registration skipped: {e}"[:400], None)
        node.work_request_id = None


async def step_gateway(ctx, node):
    g = await _gateway(ctx, node)
    if g is None:
        return fail(node, "gateway", "the gateway registration was deleted (WAF → Gateways)")
    await _prereg_offline(ctx, node)
    if node.state == "failed":
        return
    if gateway_online(g):
        extra = f" — status {g.status}: {g.last_error}" if g.status == "error" and g.last_error else ""
        return await _gateway_ready(ctx, node, g, "gateway", f"gateway {g.name} is online (agent {g.agent_version or '?'}){extra}")
    limit = TIMEOUTS["gateway"]
    if elapsed(node) > limit:
        if not node.bootstrap_used_at:
            why = (f"the VM never contacted RADIS at {node.control_url} within {limit // 60} min — check that the subnet's "
                   "route table (NAT / internet gateway), security list egress and RADIS's own firewall allow it; the VM log "
                   "is /var/log/guardlynx-bootstrap.log (OCI console → Instance → Console connection)") if node.mode == "automatic" else \
                  f"the gateway did not come online within {limit // 60} min"
        elif node.phase != "done":
            why = f"the installer stopped after phase '{node.phase or 'token'}' — see /var/log/guardlynx-bootstrap.log on the node"
        else:
            why = ("setup-waf.sh finished but the gateway never reported: the container cannot reach RADIS — on the node run "
                   "`sudo bash diagnose-waf.sh` in /opt/guardlynx-waf/gateway (host firewall forwarding / NAT for the container)")
        return fail(node, "gateway", why)
    msg = (f"installer phase: {node.phase}" if node.phase else
           "waiting for the VM to fetch the installer" if node.mode == "automatic" else "waiting for the gateway")
    note(node, "gateway", msg)


async def _lb_backend_sync(ctx, node, lb, ip: str, want: bool, step: str) -> bool:
    """Make `ip` present (want) / absent in both backend sets, one work request at a time.
    Returns True when done."""
    c = await ctx.client(lb.account_id)
    bl = [dict(b) for b in (lb.backends or [])]
    e = next((b for b in bl if b["ip"] == ip), None)
    if node.work_request_id:
        wr = await c.get_work_request(node.work_request_id)
        if wr.get("status") in ("ACCEPTED", "IN_PROGRESS"):
            note(node, step, f"load balancer work request {wr.get('status')} ({wr.get('percentComplete') or 0}%)")
            return False
        if wr.get("status") != "SUCCEEDED":
            fail(node, step, f"load balancer work request {wr.get('status')} for {ip}")
            return False
        node.work_request_id = None
        if e:
            for s in oci.LISTENER_PORTS:
                if e.get(s) == ("adding" if want else "removing"):
                    e[s] = "added" if want else "removed"
    nlb = await c.get_nlb(lb.nlb_ocid)
    lb.state = nlb.get("lifecycleState")
    if lb.state != "ACTIVE":
        note(node, step, f"load balancer is {lb.state} — waiting")
        lb.backends = bl
        return False
    if want and e is None:
        e = {"ip": ip, "source": "node", "gateway_id": node.gateway_id, "node_id": node.id, "http": "planned", "https": "planned"}
        bl.append(e)
    for s, port in oci.LISTENER_PORTS.items():
        if e is None:
            break
        if want and e.get(s) != "added":
            node.work_request_id = await c.create_backend(lb.nlb_ocid, s, ip, port, retry_token=f"guardlynx-be-{lb.id}-{s}-{ip}-{node.id}")
            e[s] = "adding"
            note(node, step, f"adding {ip}:{port} to backend set {s}")
            lb.backends = bl
            return False
        if not want and e.get(s) not in ("removed", "planned", None):
            try:
                node.work_request_id = await c.delete_backend(lb.nlb_ocid, s, ip, port)
                e[s] = "removing"
                note(node, step, f"removing {ip}:{port} from backend set {s}")
                lb.backends = bl
                return False
            except oci.OciError as er:
                if er.status != 404:
                    raise
                e[s] = "removed"
    if not want:
        bl = [b for b in bl if b["ip"] != ip]
    lb.backends = bl
    return True


OFFLINE_DONE = ("offline", "added")


async def _offline_sync(ctx, node, lb, ip: str, offline: bool, step: str, create: bool = False,
                        undrain: bool = False) -> bool:
    """v9.5: make `ip` registered in both backend sets with isOffline=`offline` (create=True adds a
    missing backend as offline). Per-set state in lb.backends: adding_offline → offline,
    onlining → added, offlining → offline. One work request at a time (node.work_request_id).
    Returns True when both sets are in the wanted state."""
    c = await ctx.client(lb.account_id)
    bl = [dict(b) for b in (lb.backends or [])]
    e = next((b for b in bl if b["ip"] == ip), None)
    if node.work_request_id:
        wr = await c.get_work_request(node.work_request_id)
        if wr.get("status") in ("ACCEPTED", "IN_PROGRESS"):
            note(node, step, f"load balancer work request {wr.get('status')} ({wr.get('percentComplete') or 0}%)")
            return False
        node.work_request_id = None
        if wr.get("status") != "SUCCEEDED":
            fail(node, step, f"load balancer work request {wr.get('status')} for {ip}")
            return False
        if e:
            for s_ in oci.LISTENER_PORTS:
                e[s_] = {"adding_offline": "offline", "onlining": "added", "offlining": "offline",
                         "adding": "added"}.get(e.get(s_), e.get(s_))
    if e is None:
        if not create:
            lb.backends = bl
            return True
        e = {"ip": ip, "source": "node", "gateway_id": node.gateway_id, "node_id": node.id, "http": "planned", "https": "planned"}
        bl.append(e)
    want = "offline" if offline else "added"
    for s_, port in oci.LISTENER_PORTS.items():
        cur = e.get(s_)
        if cur == want:
            continue
        if cur in (None, "planned", "removed"):
            if not offline and not create and not any(e.get(x) not in (None, "planned", "removed") for x in oci.LISTENER_PORTS):
                lb.backends = bl
                return True                    # never registered: nothing to switch on (the normal add path does it)
            node.work_request_id = await c.create_backend(lb.nlb_ocid, s_, ip, port, is_offline=offline,
                                                          retry_token=f"guardlynx-be{'off' if offline else ''}-{lb.id}-{s_}-{ip}-{node.id}")
            e[s_] = "adding_offline" if offline else "adding"
            note(node, step, f"registering {ip}:{port} in backend set {s_}" + (" as offline (no traffic until it serves)" if offline else ""))
        else:
            node.work_request_id = await c.update_backend(lb.nlb_ocid, s_, ip, port, is_offline=offline,
                                                          is_drain=False if (undrain or not offline) else None,
                                                          retry_token=f"guardlynx-beupd-{lb.id}-{s_}-{ip}-{node.id}-{int(offline)}-{node.attempts or 0}")
            e[s_] = "offlining" if offline else "onlining"
            note(node, step, f"{ip}:{port} in backend set {s_}: " + ("offline" if offline else "online (taking traffic)"))
        lb.backends = bl
        return False
    lb.backends = bl
    return all(e.get(s_) == want for s_ in oci.LISTENER_PORTS)


async def step_load_balancer(ctx, node):
    lb = await _lb(ctx, node.group_id)
    if lb is None or lb.state in ("DELETING", "DELETED"):
        return fail(node, "load_balancer", "the group has no Network Load Balancer (it was deleted)")
    c = await ctx.client(lb.account_id)
    ip = node.private_ip
    if lb.state == "planned":
        acct = await ctx.account(lb.account_id)
        from models.cloud_model import WafCloudNodes
        others = (await ctx.db.execute(select(WafCloudNodes).where(
            WafCloudNodes.group_id == node.group_id, WafCloudNodes.lb_backend.is_(True),
            WafCloudNodes.step.in_(("load_balancer", "done")), WafCloudNodes.state.in_(("running", "waiting", "done")),
            WafCloudNodes.private_ip.isnot(None)))).scalars().all()
        bl = [dict(b) for b in (lb.backends or [])]
        for o in [node] + [o for o in others if o.id != node.id]:
            if not any(b["ip"] == o.private_ip for b in bl):
                bl.append({"ip": o.private_ip, "source": "node", "gateway_id": o.gateway_id, "node_id": o.id,
                           "http": "planned", "https": "planned"})
        grp = await _group(ctx, node)
        body = oci.nlb_body(compartment_id=acct.compartment_ocid, display_name=lb.display_name, subnet_id=lb.subnet_id,
                            backend_ips=[b["ip"] for b in bl], tags=oci.freeform_tags(group=grp.name if grp else node.group_id))
        nlb, wr = await c.create_nlb(body, retry_token=f"guardlynx-nlb-{lb.id}-{node.id}")
        lb.nlb_ocid, lb.state, lb.work_request_id = nlb.get("id"), nlb.get("lifecycleState") or "CREATING", wr
        for b in bl:
            b["http"] = b["https"] = "adding"
        lb.backends, lb.last_error = bl, None
        return note(node, "load_balancer", f"creating the Network Load Balancer with {len(bl)} backend(s): "
                                           + ", ".join(b["ip"] for b in bl))
    if lb.state in ("CREATING", "UPDATING") and not node.work_request_id:
        nlb = await c.get_nlb(lb.nlb_ocid)
        lb.state = nlb.get("lifecycleState")
        if lb.state == "ACTIVE":
            lb.public_ip = oci.nlb_public_ip(nlb)
            bl = [dict(b) for b in (lb.backends or [])]
            for b in bl:
                for s in oci.LISTENER_PORTS:
                    if b.get(s) == "adding":
                        b[s] = "added"
            lb.backends = bl
            note(node, "load_balancer", f"Network Load Balancer active — public IP {lb.public_ip}")
        elif lb.state == "FAILED":
            lb.last_error = nlb.get("lifecycleDetails") or "creation failed"
            return fail(node, "load_balancer", f"the Network Load Balancer failed: {lb.last_error}")
        else:
            if elapsed(node) > TIMEOUTS["load_balancer"]:
                return fail(node, "load_balancer", f"the Network Load Balancer stayed {lb.state} for {TIMEOUTS['load_balancer'] // 60} min")
            return note(node, "load_balancer", f"Network Load Balancer {lb.state}")
    if lb.state == "FAILED":
        return fail(node, "load_balancer", f"the Network Load Balancer is FAILED: {lb.last_error or ''}")
    e = next((b for b in (lb.backends or []) if b["ip"] == ip), None)
    if e and any(e.get(s_) in ("adding_offline", "offline", "onlining", "offlining") for s_ in oci.LISTENER_PORTS):
        # v9.5: registered offline during the install — only switch it online
        if not await _offline_sync(ctx, node, lb, ip, False, "load_balancer"):
            if node.state != "failed" and elapsed(node) > TIMEOUTS["load_balancer"]:
                fail(node, "load_balancer", f"switching {ip} online in the load balancer did not finish within "
                                            f"{TIMEOUTS['load_balancer'] // 60} min")
            return
        e = next((b for b in (lb.backends or []) if b["ip"] == ip), None)
    if e and all(e.get(s) == "added" for s in oci.LISTENER_PORTS) and not node.work_request_id:
        if not lb.public_ip:
            lb.public_ip = oci.nlb_public_ip(await c.get_nlb(lb.nlb_ocid))
        advance(node, "load_balancer", f"{ip} serves behind the Network Load Balancer {lb.public_ip or ''}".strip(), "done")
        return await step_done(ctx, node)
    if elapsed(node) > TIMEOUTS["load_balancer"]:
        return fail(node, "load_balancer", f"adding {ip} to the load balancer did not finish within {TIMEOUTS['load_balancer'] // 60} min")
    await _lb_backend_sync(ctx, node, lb, ip, True, "load_balancer")


async def step_done(ctx, node):
    if node.pool == "building":
        # v9.5 warm pool: it served once (sites deployed, behind the NLB) — park it now
        node.pool, node.pool_state = "parking", {}
        return advance(node, "done", f"{node.gateway_name} is ready — parking it in the warm pool "
                                     "(offline in the load balancer, then stopped)", "park")
    grp = await _group(ctx, node)
    lb = await _lb(ctx, node.group_id) if node.lb_backend else None
    msg = f"{node.gateway_name} is serving in group {grp.name if grp else ''}".strip()
    if lb and lb.public_ip:
        hosts = await group_hostnames(ctx.db, grp) if grp else []
        msg += f". Point {', '.join(hosts[:6]) + (' …' if len(hosts) > 6 else '') if hosts else 'your hostnames'} at {lb.public_ip}"
    finish(node, msg)


async def step_remove(ctx, node):
    from models.waf_model import WafGateways
    step = node.step
    if step == "lb_remove":
        lb = await _lb(ctx, node.group_id)
        if lb and lb.nlb_ocid and node.private_ip and any(b["ip"] == node.private_ip for b in (lb.backends or [])) \
                and lb.state not in ("DELETING", "DELETED"):
            done = await _lb_backend_sync(ctx, node, lb, node.private_ip, False, "lb_remove")
            if not done:
                if node.state == "remove_failed":
                    return
                if elapsed(node) > TIMEOUTS["lb_remove"]:
                    return fail(node, "lb_remove", "removing the node from the load balancer did not finish")
                return
        elif lb and node.private_ip and lb.state == "planned":
            lb.backends = [b for b in (lb.backends or []) if b["ip"] != node.private_ip]
        note(node, "lb_remove", "not behind the load balancer any more")
        node.step, node.step_started_at, node.work_request_id = "terminate", now(), None
        return
    if step == "terminate":
        if node.mode == "automatic" and not node.instance_ocid and (node.attempts or 0) > 0:
            # a launch may have been accepted by OCI without its id reaching us: find it by our tag
            acct = await ctx.account(node.account_id)
            for i in await (await ctx.client(node.account_id)).list_instances(acct.compartment_ocid, None):
                if (i.get("freeformTags") or {}).get(f"{oci.TAG}-node") == str(node.id) and i.get("lifecycleState") != "TERMINATED":
                    node.instance_ocid = i.get("id")
                    break
        if node.mode == "automatic" and node.instance_ocid:
            try:
                await (await ctx.client(node.account_id)).terminate_instance(node.instance_ocid)
                note(node, "terminate", f"VM {node.instance_ocid} terminated (boot volume deleted)")
            except oci.OciError as e:
                if e.status != 404:
                    raise
                note(node, "terminate", "the VM no longer exists in Oracle Cloud")
            node.instance_state = "TERMINATING"
        node.step, node.step_started_at = "unregister", now()
        return
    if step == "unregister":
        g = await ctx.db.get(WafGateways, node.gateway_id) if node.gateway_id else None
        if g:
            await ctx.db.delete(g)
        note(node, "unregister", f"gateway {node.gateway_name} unregistered")
        node.state, node.step, node.finished_at, node.error = "removed", "removed", now(), None
        node.bootstrap_sha256 = node.bootstrap_enc = node.bootstrap_key_sha256 = None
        return
    node.step = "lb_remove"


async def _set_standby(ctx, node, on: bool) -> None:
    g = await _gateway(ctx, node)
    if g is not None:
        g.standby = on
        if on:
            g.drain = False


async def step_park(ctx, node):
    """v9.5 warm pool: backends offline (and no longer draining) → SOFTSTOP → STOPPED → standby."""
    ps = dict(node.pool_state or {})
    node.pool = "parking"
    if elapsed(node) > POOL_TIMEOUTS["park"]:
        return fail(node, "park", f"parking did not finish within {POOL_TIMEOUTS['park'] // 60} min "
                                  f"(instance {node.instance_state or '?'}) — use Remove node, or Retry")
    lb = await _lb(ctx, node.group_id) if node.lb_backend else None
    if lb is not None and lb.nlb_ocid and lb.state == "ACTIVE" and node.private_ip and not ps.get("offline"):
        if not await _offline_sync(ctx, node, lb, node.private_ip, True, "park", undrain=True):
            node.pool_state = ps
            return
        ps["offline"] = True
        note(node, "park", f"{node.private_ip} is offline in the load balancer")
    c = await ctx.client(node.account_id)
    if not ps.get("stop_sent"):
        await c.instance_action(node.instance_ocid, "SOFTSTOP", retry_token=f"guardlynx-park-{node.id}-{node.attempts or 0}-{int(now().timestamp()) // 600}")
        ps["stop_sent"] = now().isoformat()
        node.pool_state = ps
        return note(node, "park", f"stopping VM {node.display_name} (SOFTSTOP: the OS shuts down cleanly)")
    inst = await c.get_instance(node.instance_ocid)
    node.instance_state = st = inst.get("lifecycleState")
    node.pool_state = ps
    if st == "STOPPED":
        await _set_standby(ctx, node, True)
        node.pool, node.state, node.step, node.error = "standby", "standby", "standby", None
        node.finished_at = now()
        return note(node, "standby", f"{node.gateway_name} is a stopped standby node (boot volume kept; a scale-out starts it "
                                     "in about a minute)")
    if st in ("TERMINATING", "TERMINATED"):
        return fail(node, "park", f"the VM is {st} in Oracle Cloud")
    note(node, "park", f"VM {st}")


async def step_wake(ctx, node):
    """v9.5 warm pool: START → RUNNING → the gateway reports again and serves the sites → backends online."""
    ps = dict(node.pool_state or {})
    node.pool = "waking"
    if elapsed(node) > POOL_TIMEOUTS["wake"]:
        return fail(node, "wake", f"the standby node did not come back within {POOL_TIMEOUTS['wake'] // 60} min "
                                  f"(instance {node.instance_state or '?'}, gateway not serving) — use Remove node, or Retry")
    c = await ctx.client(node.account_id)
    if not ps.get("start_sent"):
        await c.instance_action(node.instance_ocid, "START", retry_token=f"guardlynx-wake-{node.id}-{int(now().timestamp()) // 600}")
        ps["start_sent"] = now().isoformat()
        node.pool_state = ps
        return note(node, "wake", f"starting standby VM {node.display_name}")
    if not ps.get("running"):
        inst = await c.get_instance(node.instance_ocid)
        node.instance_state = st = inst.get("lifecycleState")
        if st != "RUNNING":
            node.pool_state = ps
            if st in ("TERMINATING", "TERMINATED"):
                return fail(node, "wake", f"the standby VM is {st} in Oracle Cloud")
            return note(node, "wake", f"VM {st}")
        ps["running"] = now().isoformat()
        note(node, "wake", "VM running — waiting for the gateway to report and sync its sites")
    g = await _gateway(ctx, node)
    since = datetime.fromisoformat(ps["start_sent"])
    if g is None:
        return fail(node, "wake", "the gateway registration was deleted (WAF → Gateways)")
    if not (gateway_online(g) and g.last_seen and g.last_seen >= since):
        node.pool_state = ps
        return note(node, "wake", "waiting for the gateway to report after the start")
    from waf_engine.autoscale import sites_ready
    ready, detail = await sites_ready(ctx.db, g)
    if not ready:
        node.pool_state = ps
        return note(node, "wake", f"gateway online — waiting until it serves the group's sites ({detail})")
    lb = await _lb(ctx, node.group_id) if node.lb_backend else None
    if lb is not None and lb.nlb_ocid and node.private_ip:
        if lb.state != "ACTIVE":
            node.pool_state = ps
            return note(node, "wake", f"load balancer is {lb.state} — waiting")
        if not await _offline_sync(ctx, node, lb, node.private_ip, False, "wake", undrain=True):
            node.pool_state = ps
            return
    await _set_standby(ctx, node, False)
    node.pool, node.pool_state = None, {}
    advance(node, "wake", f"{node.gateway_name} woke from the warm pool and serves ({detail})", "done")
    await step_done(ctx, node)


# ── v9.5: AWS / Azure / Google Cloud nodes (cloud/multicloud.py) ─────────────
async def _mc(ctx, node):
    from cloud import multicloud as MC
    from models.cloudmon_model import CloudMonAccounts
    acct = await ctx.db.get(CloudMonAccounts, node.cm_account_id) if node.cm_account_id else None
    if acct is None:
        raise MC.CloudError(provider_of(node), None, "AccountMissing",
                            "the cloud account of this node job was deleted (Cloud monitoring → Accounts) — add it again")
    key = ("mc", acct.id)
    if key not in ctx._clients:
        ctx._clients[key] = await MC.client_for(acct)
    return ctx._clients[key]


async def mc_step_preflight(ctx, node):
    from cloud import multicloud as MC
    checks = await MC.preflight(await _mc(ctx, node), provider_of(node), node.provider_spec or {})
    for w in (c for c in checks if c["level"] == "warn"):
        note(node, "preflight", f"warning: {w['message']}", None)
    errs = [c for c in checks if c["level"] == "error"]
    if errs:
        return fail(node, "preflight", "; ".join(c["message"] + (f" (fix: {c['fix']})" if c.get("fix") else "") for c in errs))
    advance(node, "preflight", f"{MC.LABEL[provider_of(node)]} credentials and template resources checked", "launch")


async def mc_step_launch(ctx, node):
    from cloud import multicloud as MC
    from utils.crypto import decrypt, encrypt
    if node.instance_ocid:
        return advance(node, "launch", f"VM {node.instance_ocid} exists", "instance")
    if node.bootstrap_enc and BS.code_state(node) == "valid":
        code = decrypt(node.bootstrap_enc)
    else:
        code = BS.issue_code(node, BS.AUTOMATIC_HOURS)
        node.bootstrap_enc = encrypt(code)
        node.attempts = (node.attempts or 0) + 1
        await ctx.db.commit()
    grp = await _group(ctx, node)
    pv = provider_of(node)
    name = MC.vm_name(pv, node.display_name or node.gateway_name, node.id)
    res = await MC.launch(await _mc(ctx, node), pv, node.provider_spec or {}, name, BS.cloud_init(node.control_url, code),
                          node.id, node.attempts or 1,
                          {"guardlynx-group": str(grp.name if grp else node.group_id), "guardlynx-node": str(node.id),
                           "guardlynx-gateway": node.gateway_name})
    node.instance_ocid, node.instance_state = res["id"], res["state"]
    node.provider_state = {**(node.provider_state or {}), **res.get("extra", {}), "young": True, "vm_name": name}
    advance(node, "launch", f"{MC.LABEL[pv]} VM {name} created ({node.shape})", "instance")


async def mc_step_instance(ctx, node):
    from cloud import multicloud as MC
    pv = provider_of(node)
    d = await MC.describe(await _mc(ctx, node), pv, node.provider_spec or {}, node.instance_ocid, node.provider_state or {})
    node.instance_state = st = d["state"]
    if st == "RUNNING" and d.get("private_ip"):
        node.private_ip, node.public_ip = d["private_ip"], d.get("public_ip")
        ps = dict(node.provider_state or {})
        ps.pop("young", None)
        if d.get("self_link"):
            ps["self_link"] = d["self_link"]
        node.provider_state = ps
        g = await _gateway(ctx, node)
        if g and node.public_ip and not g.public_ips:
            g.public_ips = [node.public_ip]
        return advance(node, "instance", f"VM running — private IP {node.private_ip}"
                                         + (f", public IP {node.public_ip}" if node.public_ip else "") + "; cloud-init installs the gateway now",
                       "gateway")
    if st in ("FAILED", "TERMINATING", "TERMINATED", "STOPPED"):
        return fail(node, "instance", f"the VM is {st} in {MC.LABEL[pv]}")
    if elapsed(node) > TIMEOUTS["instance"]:
        return fail(node, "instance", f"the VM did not reach RUNNING within {TIMEOUTS['instance'] // 60} min (state {st})")
    note(node, "instance", f"VM {st}" + (" — waiting for its private IP" if st == "RUNNING" else ""))


async def mc_step_load_balancer(ctx, node):
    from cloud import multicloud as MC
    notes = await MC.lb_set(await _mc(ctx, node), provider_of(node), node.provider_spec or {}, node.instance_ocid, node.private_ip,
                            node.provider_state or {}, True)
    advance(node, "load_balancer", f"{node.private_ip}: " + ("; ".join(notes) or "no load balancer configured"), "done")
    await step_done(ctx, node)


async def mc_step_remove(ctx, node):
    from cloud import multicloud as MC
    from models.waf_model import WafGateways
    pv, t, ps = provider_of(node), node.provider_spec or {}, node.provider_state or {}
    if node.step == "lb_remove":
        if node.lb_backend and node.instance_ocid and node.private_ip:
            for m in await MC.lb_set(await _mc(ctx, node), pv, t, node.instance_ocid, node.private_ip, ps, False):
                note(node, "lb_remove", m)
        note(node, "lb_remove", "not behind the load balancer any more")
        node.step, node.step_started_at = "terminate", now()
        return
    if node.step == "terminate":
        if node.instance_ocid:
            for m in await MC.terminate(await _mc(ctx, node), pv, t, node.instance_ocid, ps):
                note(node, "terminate", m)
            node.instance_state = "TERMINATING"
        node.step, node.step_started_at = "unregister", now()
        return
    if node.step == "unregister":
        g = await ctx.db.get(WafGateways, node.gateway_id) if node.gateway_id else None
        if g:
            await ctx.db.delete(g)
        note(node, "unregister", f"gateway {node.gateway_name} unregistered")
        node.state, node.step, node.finished_at, node.error = "removed", "removed", now(), None
        node.bootstrap_sha256 = node.bootstrap_enc = node.bootstrap_key_sha256 = None
        return
    node.step = "lb_remove"


MC_HANDLERS = {"preflight": mc_step_preflight, "launch": mc_step_launch, "instance": mc_step_instance,
               "load_balancer": mc_step_load_balancer}

HANDLERS = {"preflight": step_preflight, "launch": step_launch, "instance": step_instance, "installer": step_installer,
            "gateway": step_gateway, "load_balancer": step_load_balancer, "done": step_done,
            "park": step_park, "wake": step_wake}


async def advance_job(ctx, node) -> None:
    """One step of one job; OCI errors fail the job with OCI's message, transient ones are
    retried on the next tick (until the step's timeout)."""
    try:
        if node.state != "removing" and node.gateway_id and await _gateway(ctx, node) is None:
            # the registration was deleted elsewhere (WAF → Gateways, group deleted, …)
            if node.mode == "manual" or not node.instance_ocid:
                note(node, node.step or "gateway", "the gateway registration was deleted under WAF → Gateways — job closed")
                node.state, node.step, node.finished_at = "removed", "removed", now()
                node.bootstrap_sha256 = node.bootstrap_enc = node.bootstrap_key_sha256 = None
                return
            if node.state != "failed":
                return fail(node, node.step, "the gateway registration was deleted under WAF → Gateways, but its VM still runs in "
                                             "Oracle Cloud — use Remove node to terminate it")
            return
        mc = node.mode == "automatic" and provider_of(node) != "oci"
        if node.state == "removing":
            await (mc_step_remove(ctx, node) if mc else step_remove(ctx, node))
        else:
            h = (MC_HANDLERS.get(node.step) if mc else None) or HANDLERS.get(node.step)
            if h is None:
                return fail(node, node.step or "?", f"unknown step {node.step}")
            if node.state == "waiting" and node.step != "installer":
                node.state = "running"
            await h(ctx, node)
    except oci.OciError as e:
        if transient(e) and elapsed(node) < TIMEOUTS.get(node.step, 15 * 60):
            note(node, node.step, f"retrying: {e}", None)
        else:
            fail(node, node.step, str(e))
    except CloudError as e:                                  # v9.5: AWS / Azure / Google Cloud
        if (e.status is None or (e.status or 0) >= 500 or e.throttled) and elapsed(node) < TIMEOUTS.get(node.step, 15 * 60):
            note(node, node.step, f"retrying: {e}", None)
        else:
            fail(node, node.step, str(e))
    except Exception as e:  # noqa: BLE001 — every failure ends visibly on the job
        fail(node, node.step or "?", f"{e.__class__.__name__}: {e}"[:2000])


async def process_lb_deletes(ctx) -> None:
    from models.cloud_model import WafCloudLbs
    for lb in (await ctx.db.execute(select(WafCloudLbs).where(WafCloudLbs.state == "DELETING"))).scalars().all():
        try:
            c = await ctx.client(lb.account_id)
            if not lb.nlb_ocid:
                await ctx.db.delete(lb)
                continue
            if not lb.work_request_id:
                try:
                    lb.work_request_id = await c.delete_nlb(lb.nlb_ocid) or "none"
                except oci.OciError as e:
                    if e.status != 404:
                        raise
                    await ctx.db.delete(lb)
                continue
            try:
                n = await c.get_nlb(lb.nlb_ocid)
                if n.get("lifecycleState") == "DELETED":
                    await ctx.db.delete(lb)
            except oci.OciError as e:
                if e.status != 404:
                    raise
                await ctx.db.delete(lb)
        except oci.OciError as e:
            lb.last_error = str(e)
            if not transient(e):
                lb.state = "FAILED"


# ── autoscale ────────────────────────────────────────────────────────────────
async def autoscale_plan(db, grp) -> dict:
    """Whether automatic node creation can act for a group, and with what: {ready, reason,
    account, spec, control_url, in_flight, nodes, max_nodes, cooldown_left_s}. Used by the loop
    and shown in the console (so the UI says exactly why it would not act)."""
    from models.cloud_model import CloudAccounts, WafCloudLbs, WafCloudNodes
    from models.waf_model import WafGateways
    ac = (grp.scaling or {}).get("auto_create") or {}
    lb = (await db.execute(select(WafCloudLbs).where(WafCloudLbs.group_id == grp.id))).scalars().first()
    acct = await db.get(CloudAccounts, ac.get("account_id") or (lb.account_id if lb else 0) or 0)
    jobs = (await db.execute(select(WafCloudNodes).where(WafCloudNodes.group_id == grp.id)
                             .order_by(WafCloudNodes.id.desc()))).scalars().all()
    members = (await db.execute(select(WafGateways.id).where(WafGateways.group_id == grp.id))).all()
    last_auto = next((j for j in jobs if j.autoscale), None)
    template = next((j for j in jobs if j.mode == "automatic" and j.state == "done"), None) or \
        next((j for j in jobs if j.mode == "automatic"), None)
    d = (acct.defaults or {}) if acct else {}
    spec = {k: (getattr(template, k) if template and getattr(template, k) is not None else d.get(k)) for k in AUTO_FIELDS}
    spec["ssh_key_ids"] = (template.ssh_key_ids if template else None) or []
    url = (template.control_url if template else None) or d.get("control_url")
    cooldown = 60 * int(ac.get("cooldown_minutes") or 30)
    left = max(0, int(cooldown - (now() - last_auto.created_at).total_seconds())) if last_auto and last_auto.created_at else 0
    out = {"enabled": bool(ac.get("enabled")), "ready": False, "account": acct, "spec": spec, "control_url": url,
           "in_flight": sum(1 for j in jobs if j.state in ACTIVE_STATES), "nodes": len(members),
           "max_nodes": int(ac.get("max_nodes") or 4), "cooldown_left_s": left, "lb_state": lb.state if lb else None}
    if not acct:
        out["reason"] = "no Oracle Cloud account — add one under Cloud & SSH keys (until then WAF-SCALE-UP shows the manual one-liner)"
    elif not lb or lb.state != "ACTIVE":
        out["reason"] = "the group has no active OCI Network Load Balancer — add a node automatically with the load balancer option first"
    elif not all(spec.get(k) for k in ("shape", "availability_domain", "subnet_id", "image_id")) or not url:
        out["reason"] = "no node template — add one node automatically (new nodes copy its settings) or set the account defaults"
    elif out["in_flight"]:
        out["reason"] = "a node job is in flight"
    elif out["nodes"] >= out["max_nodes"]:
        out["reason"] = f"the group already has {out['nodes']} node(s) (max {out['max_nodes']})"
    elif left:
        out["reason"] = f"cooldown: {left // 60 + 1} min left"
    else:
        out["ready"], out["reason"] = True, "ready — a node is created when the thresholds stay exceeded"
    return out


async def autoscale(db) -> list[dict]:
    """For every group with scaling.auto_create.enabled whose thresholds are breached: when it
    has an Oracle Cloud account and an ACTIVE NLB, no job in flight, fewer than max_nodes nodes
    and the cooldown has passed, create one automatic node (audited as system)."""
    from api.v1.waf_admin_api import evaluate_groups
    from utils.audit import audit
    out = []
    for ev in await evaluate_groups(db):
        grp = ev["group"]
        ac = (grp.scaling or {}).get("auto_create") or {}
        if not ac.get("enabled") or not ev.get("breached"):
            continue
        from waf_engine.autoscale import policy_active
        if await policy_active(db, grp.id):
            # v9.4: the group's scaling policy (waf_engine/autoscale.py) decides — never two drivers
            out.append({"group": grp.name, "action": "skipped: the group's v9.4 scaling policy is active"})
            continue
        plan = await autoscale_plan(db, grp)
        if not plan["ready"]:
            out.append({"group": grp.name, "action": f"skipped: {plan['reason']}"})
            continue
        acct = plan["account"]
        new = await create_automatic_jobs(db, grp, acct, plan["spec"], 1, plan["control_url"], "system:autoscale", True,
                                          autoscale=True)
        await audit(db, None, action="waf.cloud.autoscale", actor={"email": "system:autoscale", "role": "system"},
                    target_type="waf_gateway_group", target_id=grp.name,
                    detail={"reasons": ev.get("reasons"), "node": new[0].gateway_name, "account": acct.name}, commit=False)
        out.append({"group": grp.name, "action": f"created {new[0].gateway_name}"})
    return out


# ── the loop ─────────────────────────────────────────────────────────────────
async def tick(transport=None, sleep=None, do_autoscale: Optional[bool] = None, lock: bool = True,
               job_ids: Optional[list[int]] = None) -> dict:
    """One pass over every active job (and NLB deletions, and — every minute — autoscale)
    under the advisory lock. Returns counts (skipped=True when another process holds the lock).
    `job_ids` limits the pass to those jobs (tests)."""
    from db.db import async_engine, get_async_session
    from models.cloud_model import WafCloudNodes
    stats = {"jobs": 0, "skipped": False, "autoscale": None}
    conn = await async_engine.connect() if lock else None
    try:
        if conn is not None:
            got = (await conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": LOCK_KEY})).scalar()
            if not got:
                stats["skipped"] = True
                return stats
        async with get_async_session() as db:
            q = select(WafCloudNodes.id).where(WafCloudNodes.state.in_(ACTIVE_STATES)).order_by(WafCloudNodes.id)
            if job_ids is not None:
                q = q.where(WafCloudNodes.id.in_(job_ids or [-1]))
            ids = [i for (i,) in (await db.execute(q)).all()]
        for jid in ids:
            async with get_async_session() as db:
                ctx = Ctx(db, transport, sleep)
                try:
                    node = await db.get(WafCloudNodes, jid)
                    if node is None or node.state not in ACTIVE_STATES:
                        continue
                    await advance_job(ctx, node)
                    await db.commit()
                    stats["jobs"] += 1
                finally:
                    await ctx.close()
        async with get_async_session() as db:
            ctx = Ctx(db, transport, sleep)
            try:
                await process_lb_deletes(ctx)
                await db.commit()
                due = do_autoscale if do_autoscale is not None else (
                    _state["last_autoscale"] is None or (now() - _state["last_autoscale"]).total_seconds() >= AUTOSCALE_EVERY_S)
                if due:
                    _state["last_autoscale"] = now()
                    stats["autoscale"] = await autoscale(db)
                    await db.commit()
            finally:
                await ctx.close()
        return stats
    finally:
        if conn is not None:
            try:
                await conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": LOCK_KEY})
            finally:
                await conn.close()


async def run() -> None:
    """Started at API startup: drives the node jobs every ~10 s."""
    await asyncio.sleep(12)
    while True:
        try:
            st = await tick()
            if st.get("autoscale"):
                acts = [a for a in st["autoscale"] if a.get("action", "").startswith("created")]
                if acts:
                    print(f"[cloud] autoscale: {json.dumps(acts)}")
        except Exception as e:  # noqa: BLE001
            print(f"[cloud] provisioning loop: {e.__class__.__name__}: {e}")
            st = {}
        # v9.5: every 2 s while a node is being created / woken / parked, else every 10 s
        await asyncio.sleep(FAST_INTERVAL_S if (st or {}).get("jobs") else INTERVAL_S)
