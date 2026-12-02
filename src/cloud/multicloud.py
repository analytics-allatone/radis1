"""cloud/multicloud.py — WAF gateway nodes on AWS, Azure, Google Cloud (v9.5) and Linode / Akamai Cloud (v9.6.6).

Oracle Cloud keeps its own path (cloud/oci.py + cloud/provision.py, RADIS also creates the NLB).
For the other three clouds RADIS creates and removes the VMs and registers them in a load
balancer YOU created in that cloud ("bring your own load balancer"); the credentials are a Cloud
monitoring account of that provider (Cloud monitoring → Accounts) that ALSO has the write permissions
listed in UPGRADE-v9.5-waf-ha.md. Every node is still a WafCloudNodes job (provider aws | azure | gcp)
with the usual timeline, Retry and Remove node; the VM boots with the same cloud-init bootstrap
(RADIS URL + one-time code, nothing else).

Per provider (template = WafGatewayGroups.cloud["template"], validated by validate_template):

  aws    EC2 Query API 2016-11-15 (RunInstances / DescribeInstances / TerminateInstances) and ELBv2
         2015-12-01 (RegisterTargets / DeregisterTargets on your NLB / ALB target groups; target type
         instance or ip). Deregistration = drain (the target group's deregistration delay).
         https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RunInstances.html
         https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_RegisterTargets.html
  azure  ARM: a public IP (optional) and a NIC (Microsoft.Network 2023-09-01), then the VM
         (Microsoft.Compute 2023-09-01, cloud-init in osProfile.customData, NIC and OS disk deleteOption
         Delete). Load balancer: the NIC's ipConfiguration joins your Standard LB backend pool(s).
         https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/create-or-update
         https://learn.microsoft.com/en-us/rest/api/virtualnetwork/network-interfaces/create-or-update
  gcp    Compute Engine v1 (instances.insert / get / delete; the bootstrap is the startup-script,
         guarded so it runs once) and your unmanaged instance group (addInstances / removeInstances)
         behind your load balancer's backend service.
         https://cloud.google.com/compute/docs/reference/rest/v1/instances/insert
         https://cloud.google.com/compute/docs/reference/rest/v1/instanceGroups/addInstances

  linode Linode API v4 (v9.6.6): POST /linode/instances (the bootstrap goes in metadata.user_data, base64;
         the image must support cloud-init and the region the Metadata service; a random root password is
         sent because the API wants one way in and is never stored - use ssh_public_key to log in),
         GET / DELETE /linode/instances/{id}; your NodeBalancer: POST / DELETE
         /nodebalancers/{id}/configs/{config}/nodes with "<private IP>:<the config's port>".
         Token scopes: Linodes Read/Write and NodeBalancers Read/Write (plus what Cloud monitoring reads).
         https://techdocs.akamai.com/linode-api/reference/post-linode-instance
         https://techdocs.akamai.com/linode-api/reference/post-node-balancer-node

Nothing here was run against a real AWS / Azure / Google / Linode account from the build environment; the
request shapes are unit-tested against the documented APIs with fakes (tests/test_waf_multicloud.py).
"""
from __future__ import annotations

import base64
import re
import uuid
from typing import Any, Optional
from urllib.parse import urlencode

from cloudmon.base import Budget, CloudError

PROVIDERS = ("aws", "azure", "gcp", "linode")
LABEL = {"oci": "Oracle Cloud", "aws": "AWS", "azure": "Azure", "gcp": "Google Cloud", "linode": "Linode (Akamai Cloud)", "manual": "any cloud / on-prem"}
LINODE_API = "https://api.linode.com/v4"
EC2_VERSION = "2016-11-15"
ELB_VERSION = "2015-12-01"
AZ_NET = "2023-09-01"
AZ_COMPUTE = "2023-09-01"
GCE = "https://compute.googleapis.com/compute/v1"
TRANSPORT: dict = {}                      # tests: {"aws": MockTransport, "azure": ..., "gcp": ...}

_ID = re.compile(r"^[A-Za-z0-9._:/=+@-]{1,600}$")
_GCP_NAME = re.compile(r"^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$")


class TemplateError(ValueError):
    """The node template is incomplete or invalid (message names the field)."""


# ── templates ────────────────────────────────────────────────────────────────
FIELDS = {
    "aws": [("region", True, "AWS region, e.g. ap-south-1"), ("image_id", True, "AMI id (ami-…): Oracle Linux 9, Ubuntu 22.04 / 24.04, "
             "Amazon Linux 2023, Rocky / Alma 9"), ("instance_type", True, "e.g. t3.medium (2 vCPU / 4 GB is the minimum)"),
            ("subnet_id", True, "subnet-…"), ("security_group_ids", True, "sg-… (comma separated): 80, 443 in; RADIS out"),
            ("key_name", False, "EC2 key pair for SSH (optional)"), ("assign_public_ip", False, "true for a public subnet"),
            ("volume_gb", False, "root volume size (with root_device)"), ("root_device", False, "e.g. /dev/xvda or /dev/sda1"),
            ("target_group_arns", False, "your NLB / ALB target groups for port 80 and 443 (comma separated)"),
            ("target_type", False, "instance (default) or ip — as the target groups were created")],
    "azure": [("subscription_id", True, "subscription GUID"), ("resource_group", True, "resource group of the VMs"),
              ("location", True, "e.g. centralindia"), ("vm_size", True, "e.g. Standard_B2s"),
              ("subnet_id", True, "/subscriptions/…/virtualNetworks/…/subnets/…"),
              ("image", True, "publisher:offer:sku:version, e.g. Canonical:ubuntu-24_04-lts:server:latest"),
              ("admin_username", True, "Linux admin user"), ("ssh_public_key", True, "ssh-rsa / ssh-ed25519 public key (Azure requires one)"),
              ("public_ip", False, "true: a Standard static public IP per node"), ("nsg_id", False, "network security group id (optional)"),
              ("disk_gb", False, "OS disk size"), ("backend_pool_ids", False, "your Standard Load Balancer backend pool id(s)")],
    "gcp": [("project", True, "project id"), ("zone", True, "e.g. asia-south1-a"), ("machine_type", True, "e.g. e2-standard-2"),
            ("subnetwork", True, "projects/…/regions/…/subnetworks/…"),
            ("image", True, "e.g. projects/ubuntu-os-cloud/global/images/family/ubuntu-2404-lts-amd64"),
            ("external_ip", False, "true: an ephemeral external IP"), ("network_tags", False, "firewall tags (comma separated)"),
            ("disk_gb", False, "boot disk size"), ("instance_group", False, "your unmanaged instance group in the same zone "
                                                                             "(name), the backend of your load balancer")],
    "linode": [("region", True, "Linode region id, e.g. in-maa, ap-west, in-bom-2"), ("type", True, "plan, e.g. g6-standard-2 (2 vCPU / 4 GB is the minimum)"),
               ("image", True, "an image with cloud-init, e.g. linode/ubuntu24.04, linode/rocky9, linode/almalinux9"),
               ("ssh_public_key", False, "ssh-ed25519 / ssh-rsa public key for root (optional; without it nobody can log in to the node)"),
               ("firewall_id", False, "Cloud Firewall id (number): 80, 443 in; RADIS out"),
               ("private_ip", False, "true: a private IPv4 (always added when a NodeBalancer is set)"),
               ("nodebalancer_id", False, "your NodeBalancer's id (number), in the same region"),
               ("config_ids", False, "that NodeBalancer's config ids for port 80 and 443 (comma separated numbers)"),
               ("create_nodebalancer", False, "true: RADIS creates the NodeBalancer (ports 80 and 443) when the group is saved"),
               ("proxy_protocol", False, "set by RADIS for a NodeBalancer it created: the nodes get the visitor's address "
                                         "through PROXY protocol on 8080 / 8443")],
}
_BOOL = {"assign_public_ip", "public_ip", "external_ip", "private_ip", "create_nodebalancer", "proxy_protocol"}
_LIST = {"security_group_ids", "target_group_arns", "backend_pool_ids", "network_tags", "config_ids"}
_INT = {"volume_gb": (8, 2048), "disk_gb": (10, 2048)}


def _list(v) -> list[str]:
    if v is None or v == "":
        return []
    if isinstance(v, str):
        v = [x for x in re.split(r"[,\s]+", v) if x]
    if not isinstance(v, list):
        raise TemplateError("expected a list")
    return [str(x).strip() for x in v if str(x).strip()]


def validate_template(provider: str, d: Optional[dict]) -> dict:
    """The normalised node template of a provider; TemplateError names the first bad field."""
    if provider not in FIELDS:
        raise TemplateError(f"provider must be one of {', '.join(PROVIDERS)}")
    d = dict(d or {})
    out: dict = {}
    for key, required, help_ in FIELDS[provider]:
        v = d.get(key)
        if key in _BOOL:
            out[key] = v is True or str(v).strip().lower() in ("1", "true", "yes", "on")
            continue
        if key in _LIST:
            vals = _list(v)
            for x in vals:
                if not _ID.match(x):
                    raise TemplateError(f"{key}: invalid value {x!r}")
            if required and not vals:
                raise TemplateError(f"{key} is required ({help_})")
            out[key] = vals
            continue
        if key in _INT:
            if v in (None, ""):
                out[key] = None
                continue
            try:
                n = int(v)
            except (TypeError, ValueError):
                raise TemplateError(f"{key} must be a number") from None
            lo, hi = _INT[key]
            if not lo <= n <= hi:
                raise TemplateError(f"{key} must be {lo}-{hi}")
            out[key] = n
            continue
        s = str(v or "").strip()
        if required and not s:
            raise TemplateError(f"{key} is required ({help_})")
        if s and key != "ssh_public_key" and not _ID.match(s):
            raise TemplateError(f"{key}: invalid value")
        out[key] = s or None
    if provider == "aws":
        if out["target_type"] not in (None, "instance", "ip"):
            raise TemplateError("target_type must be instance or ip")
        out["target_type"] = out["target_type"] or "instance"
        if out["volume_gb"] and not out["root_device"]:
            raise TemplateError("root_device is needed with volume_gb (the AMI's root device name, e.g. /dev/xvda)")
        if not re.match(r"^[a-z]{2}(-[a-z]+)+-\d$", out["region"]):
            raise TemplateError("region must look like ap-south-1")
    if provider == "azure":
        parts = out["image"].split(":")
        if len(parts) != 4 or not all(parts):
            raise TemplateError("image must be publisher:offer:sku:version")
        if not re.match(r"^(ssh-(rsa|ed25519)|ecdsa-sha2-nistp\d+) [A-Za-z0-9+/=]+( .*)?$", out["ssh_public_key"] or ""):
            raise TemplateError("ssh_public_key must be an OpenSSH public key (ssh-rsa / ssh-ed25519 …)")
        if not re.match(r"^[a-z_][a-z0-9_-]{0,31}$", out["admin_username"]) or out["admin_username"] in ("root", "admin", "administrator"):
            raise TemplateError("admin_username: lowercase letters / digits, not root / admin / administrator")
    if provider == "gcp" and out["instance_group"] and not _GCP_NAME.match(out["instance_group"]):
        raise TemplateError("instance_group must be the group's name (lowercase, digits, -)")
    if provider == "linode":
        for k in ("firewall_id", "nodebalancer_id"):
            if out[k] and not out[k].isdigit():
                raise TemplateError(f"{k} must be the numeric id")
        if any(not x.isdigit() for x in out["config_ids"]):
            raise TemplateError("config_ids must be numeric NodeBalancer config ids")
        if bool(out["nodebalancer_id"]) != bool(out["config_ids"]):
            raise TemplateError("nodebalancer_id and config_ids go together (the NodeBalancer and its port 80 / 443 configs)")
        if out["ssh_public_key"] and not re.match(r"^(ssh-(rsa|ed25519)|ecdsa-sha2-nistp\d+) [A-Za-z0-9+/=]+( .*)?$", out["ssh_public_key"]):
            raise TemplateError("ssh_public_key must be an OpenSSH public key (ssh-rsa / ssh-ed25519 …)")
        if not re.match(r"^[a-z]{2}-[a-z0-9-]{2,20}$", out["region"]):
            raise TemplateError("region must be a Linode region id such as in-maa or ap-west")
        if "/" not in out["image"]:
            raise TemplateError("image must look like linode/ubuntu24.04 (or private/<id>)")
        if out["proxy_protocol"] and not out["nodebalancer_id"]:
            out["proxy_protocol"] = False          # only with a NodeBalancer
        if out["nodebalancer_id"]:
            out["create_nodebalancer"] = False     # it exists
        if out["nodebalancer_id"] or out["create_nodebalancer"]:
            out["private_ip"] = True               # a NodeBalancer reaches its nodes over the private address
    return out


def has_lb(provider: str, t: dict) -> bool:
    if provider == "linode":
        return bool(t.get("nodebalancer_id") and t.get("config_ids"))
    return bool((t.get("target_group_arns") if provider == "aws" else t.get("backend_pool_ids") if provider == "azure"
                 else t.get("instance_group")) or None)


def vm_name(provider: str, gateway_name: str, node_id: int) -> str:
    """A name every provider accepts: GCP needs [a-z]([-a-z0-9]*[a-z0-9])?, at most 63 characters."""
    base = re.sub(r"[^a-z0-9-]+", "-", (gateway_name or "glx").lower()).strip("-") or "glx"
    if not base[0].isalpha():
        base = "glx-" + base
    if provider == "linode":                     # label: 3-64 of [A-Za-z0-9-_.], no doubled separators, unique in the account
        lab = re.sub(r"([-_.])[-_.]+", r"\1", re.sub(r"[^A-Za-z0-9._-]+", "-", gateway_name or "glx")).strip("-_.") or "glx"
        return (lab[:52] + f"-{node_id}")[:64]
    return (base[:50] + f"-{node_id}").strip("-")[:63] if provider == "gcp" else gateway_name[:64]


# ── clients ──────────────────────────────────────────────────────────────────
async def client_for(acct):
    """The provider client for a Cloud monitoring account (credentials decrypted here, never logged)."""
    from cloudmon import azure, gcp
    from cloudmon.collector import _aws_client, decrypt_credentials
    if acct.provider == "aws":
        c = await _aws_client(acct, Budget("aws", 120))
        if TRANSPORT.get("aws") is not None:
            await c.aclose()
            from cloudmon import aws
            cred = decrypt_credentials(acct)
            c = aws.AwsClient(aws.AwsCredentials(cred.get("access_key_id") or "", cred.get("secret_access_key") or ""),
                              budget=Budget("aws", 120), transport=TRANSPORT["aws"])
        return c
    cred = decrypt_credentials(acct)
    if acct.provider == "azure":
        return azure.AzureClient(cred.get("tenant_id") or "", cred.get("client_id") or "", cred.get("client_secret") or "",
                                 budget=Budget("azure", 120), transport=TRANSPORT.get("azure"))
    if acct.provider == "gcp":
        return gcp.GcpClient(cred.get("service_account") or {}, budget=Budget("gcp", 120), transport=TRANSPORT.get("gcp"))
    if acct.provider == "linode":
        from cloudmon import linode
        return linode.LinodeClient(cred.get("token") or "", budget=Budget("linode", 120), transport=TRANSPORT.get("linode"))
    raise CloudError(acct.provider, None, "Provider", f"{acct.provider} accounts cannot create WAF nodes")


async def _close(c):
    for m in ("aclose", "close"):
        f = getattr(c, m, None)
        if f:
            r = f()
            if hasattr(r, "__await__"):
                await r
            return
    if hasattr(c, "_http"):
        await c._http.aclose()


# ── AWS ──────────────────────────────────────────────────────────────────────
async def _aws(c, service: str, region: str, action: str, params: dict, version: str):
    from cloudmon import aws as A
    body = urlencode({"Action": action, "Version": version, **params}).encode()
    r = await c.request("POST", c.endpoint(service, region), service=service, region=region, body=body, op=action,
                        headers={"content-type": "application/x-www-form-urlencoded; charset=utf-8"})
    return A.parse_xml(r.text)


def aws_run_params(t: dict, name: str, user_data: str, token: str, tags: dict) -> dict:
    p: dict = {"ImageId": t["image_id"], "InstanceType": t["instance_type"], "MinCount": "1", "MaxCount": "1",
               "UserData": base64.b64encode(user_data.encode()).decode(), "ClientToken": token[:64],
               "TagSpecification.1.ResourceType": "instance"}
    allt = {"Name": name, **tags}
    for i, (k, v) in enumerate(allt.items(), 1):
        p[f"TagSpecification.1.Tag.{i}.Key"], p[f"TagSpecification.1.Tag.{i}.Value"] = k, str(v)
    if t.get("assign_public_ip"):
        p.update({"NetworkInterface.1.DeviceIndex": "0", "NetworkInterface.1.SubnetId": t["subnet_id"],
                  "NetworkInterface.1.AssociatePublicIpAddress": "true", "NetworkInterface.1.DeleteOnTermination": "true"})
        for i, sg in enumerate(t["security_group_ids"], 1):
            p[f"NetworkInterface.1.SecurityGroupId.{i}"] = sg
    else:
        p["SubnetId"] = t["subnet_id"]
        for i, sg in enumerate(t["security_group_ids"], 1):
            p[f"SecurityGroupId.{i}"] = sg
    if t.get("key_name"):
        p["KeyName"] = t["key_name"]
    if t.get("volume_gb"):
        p.update({"BlockDeviceMapping.1.DeviceName": t["root_device"], "BlockDeviceMapping.1.Ebs.VolumeSize": str(t["volume_gb"]),
                  "BlockDeviceMapping.1.Ebs.VolumeType": "gp3", "BlockDeviceMapping.1.Ebs.DeleteOnTermination": "true"})
    return p


AWS_STATE = {"pending": "PROVISIONING", "running": "RUNNING", "stopping": "STOPPING", "stopped": "STOPPED",
             "shutting-down": "TERMINATING", "terminated": "TERMINATED"}


# ── Azure ────────────────────────────────────────────────────────────────────
def az_base(t: dict) -> str:
    return f"https://management.azure.com/subscriptions/{t['subscription_id']}/resourceGroups/{t['resource_group']}/providers"


def az_nic_body(t: dict, pip_id: Optional[str], pools: list[str], tags: dict) -> dict:
    ipc: dict = {"subnet": {"id": t["subnet_id"]}, "privateIPAllocationMethod": "Dynamic", "primary": True}
    if pip_id:
        ipc["publicIPAddress"] = {"id": pip_id}
    if pools:
        ipc["loadBalancerBackendAddressPools"] = [{"id": p} for p in pools]
    props: dict = {"ipConfigurations": [{"name": "ipconfig1", "properties": ipc}]}
    if t.get("nsg_id"):
        props["networkSecurityGroup"] = {"id": t["nsg_id"]}
    return {"location": t["location"], "tags": tags, "properties": props}


def az_vm_body(t: dict, name: str, nic_id: str, user_data: str, tags: dict) -> dict:
    pub, offer, sku, ver = t["image"].split(":")
    disk: dict = {"createOption": "FromImage", "deleteOption": "Delete", "managedDisk": {"storageAccountType": "StandardSSD_LRS"}}
    if t.get("disk_gb"):
        disk["diskSizeGB"] = t["disk_gb"]
    u = t["admin_username"]
    return {"location": t["location"], "tags": tags, "properties": {
        "hardwareProfile": {"vmSize": t["vm_size"]},
        "storageProfile": {"imageReference": {"publisher": pub, "offer": offer, "sku": sku, "version": ver}, "osDisk": disk},
        "osProfile": {"computerName": re.sub(r"[^A-Za-z0-9-]", "-", name)[:63], "adminUsername": u,
                      "customData": base64.b64encode(user_data.encode()).decode(),
                      "linuxConfiguration": {"disablePasswordAuthentication": True,
                                             "ssh": {"publicKeys": [{"path": f"/home/{u}/.ssh/authorized_keys", "keyData": t["ssh_public_key"]}]}}},
        "networkProfile": {"networkInterfaces": [{"id": nic_id, "properties": {"primary": True, "deleteOption": "Delete"}}]}}}


# ── Google Cloud ─────────────────────────────────────────────────────────────
def gcp_startup(user_data: str) -> str:
    """startup-script runs at every boot: run the one-time bootstrap only once."""
    body = user_data.split("\n", 1)[1] if user_data.startswith("#!") else user_data
    return ("#!/bin/bash\n# RADIS: the bootstrap runs once (startup-script runs at every boot)\n"
            "[ -f /var/lib/guardlynx-bootstrap.done ] && exit 0\nmkdir -p /var/lib && touch /var/lib/guardlynx-bootstrap.done\n" + body)


def gcp_insert_body(t: dict, name: str, user_data: str, labels: dict) -> dict:
    disk_init: dict = {"sourceImage": t["image"]}
    if t.get("disk_gb"):
        disk_init["diskSizeGb"] = str(t["disk_gb"])
    nic: dict = {"subnetwork": t["subnetwork"]}
    if t.get("external_ip"):
        nic["accessConfigs"] = [{"name": "External NAT", "type": "ONE_TO_ONE_NAT"}]
    body = {"name": name, "machineType": f"zones/{t['zone']}/machineTypes/{t['machine_type']}",
            "disks": [{"boot": True, "autoDelete": True, "initializeParams": disk_init}], "networkInterfaces": [nic],
            "metadata": {"items": [{"key": "startup-script", "value": gcp_startup(user_data)}]},
            "labels": {re.sub(r"[^a-z0-9_-]", "-", k.lower())[:63]: re.sub(r"[^a-z0-9_-]", "-", str(v).lower())[:63] for k, v in labels.items()}}
    if t.get("network_tags"):
        body["tags"] = {"items": t["network_tags"]}
    return body


GCP_STATE = {"PROVISIONING": "PROVISIONING", "STAGING": "PROVISIONING", "RUNNING": "RUNNING", "STOPPING": "STOPPING",
             "SUSPENDING": "STOPPING", "SUSPENDED": "STOPPED", "TERMINATED": "STOPPED", "REPAIRING": "PROVISIONING"}


# ── Linode ───────────────────────────────────────────────────────────────────
LINODE_STATE = {"running": "RUNNING", "offline": "STOPPED", "stopped": "STOPPED", "shutting_down": "STOPPING", "deleting": "TERMINATING",
                "provisioning": "PROVISIONING", "booting": "PROVISIONING", "rebooting": "PROVISIONING", "rebuilding": "PROVISIONING",
                "migrating": "PROVISIONING", "restoring": "PROVISIONING", "cloning": "PROVISIONING", "resizing": "PROVISIONING"}
LINODE_WRITE_SCOPES = "the token needs Linodes: Read/Write and NodeBalancers: Read/Write (Linode Cloud Manager → API Tokens)"


async def _linode(c, method: str, path: str, body: Optional[dict] = None, op: str = "", x_filter: Optional[dict] = None) -> Any:
    """One Linode API v4 call with the account's token (the Cloud monitoring client only reads)."""
    import json as _json
    import httpx
    await c.budget.take()
    headers = {"x-filter": _json.dumps(x_filter)} if x_filter else None
    try:
        r = await c._http.request(method, LINODE_API + path, json=body, headers=headers)
    except httpx.HTTPError as e:
        raise CloudError("linode", None, "NetworkError", f"{e.__class__.__name__}: {e}"[:300], operation=op) from None
    if r.status_code in (200, 201, 202, 204):
        try:
            return r.json() if r.content else {}
        except ValueError:
            return {}
    code, msg = f"HTTP{r.status_code}", r.text[:300]
    try:
        errs = r.json().get("errors") or []
        if errs:
            code, msg = errs[0].get("field") or code, errs[0].get("reason") or msg
    except ValueError:
        pass
    denied = r.status_code == 403 or (r.status_code == 401 and "scope" in msg.lower())
    raise CloudError("linode", r.status_code, code, msg + (f" - {LINODE_WRITE_SCOPES}" if denied else ""), operation=op,
                     permission=denied, auth=r.status_code == 401 and not denied, throttled=r.status_code == 429)


# ── Linode: what the Enable HA form offers, and the NodeBalancer RADIS creates (v9.7.2) ───────────────
LINODE_NB_RANGE = "192.168.255.0/24"        # a NodeBalancer with private-IPv4 backends connects to its nodes from this range
PP_PORTS = {80: 8080, 443: 8443}            # NodeBalancer port -> the node's PROXY-protocol port (gateway/setup-waf.sh --proxy-protocol)


async def _linode_all(c, path: str, op: str, x_filter: Optional[dict] = None, pages: int = 5) -> list:
    out, page = [], 1
    while page <= pages:
        r = await _linode(c, "GET", f"{path}{'&' if '?' in path else '?'}page={page}&page_size=200", op=op, x_filter=x_filter)
        out += r.get("data") or []
        if page >= int(r.get("pages") or 1):
            break
        page += 1
    return out


async def linode_options(c) -> dict:
    """The live lists of one Linode account for the node template: regions that can run a gateway, plans with
    at least 2 vCPU / 4 GB, images with cloud-init, Cloud Firewalls, NodeBalancers with their port configs and
    the SSH keys of the token's user. Each list is read on its own: one that the token may not read comes
    back empty with the reason in `errors`, the others are still offered."""
    out: dict = {"regions": [], "types": [], "images": [], "firewalls": [], "nodebalancers": [], "ssh_keys": [], "errors": {}}

    async def part(key, fn):
        try:
            out[key] = await fn()
        except CloudError as e:
            out["errors"][key] = (e.message or str(e))[:300]

    async def regions():
        rows = await _linode_all(c, "/regions", "list regions")
        return sorted(({"id": r.get("id"), "label": r.get("label") or r.get("id"), "country": (r.get("country") or "").upper(),
                        "metadata": "Metadata" in (r.get("capabilities") or []), "nodebalancers": "NodeBalancers" in (r.get("capabilities") or []),
                        "ok": r.get("status") in (None, "ok")} for r in rows if r.get("id")), key=lambda x: (x["country"] != "IN", x["label"]))

    async def types():
        rows = await _linode_all(c, "/linode/types", "list plans")
        keep = [r for r in rows if (r.get("vcpus") or 0) >= 2 and (r.get("memory") or 0) >= 4096 and r.get("class") in ("standard", "dedicated", "premium")]
        return sorted(({"id": r.get("id"), "label": r.get("label") or r.get("id"), "vcpus": r.get("vcpus"), "memory_mb": r.get("memory"),
                        "disk_mb": r.get("disk"), "class": r.get("class"), "monthly": (r.get("price") or {}).get("monthly")} for r in keep),
                      key=lambda x: (x["monthly"] or 0, x["id"]))

    async def images():
        rows = await _linode_all(c, "/images", "list images")
        keep = [r for r in rows if "cloud-init" in (r.get("capabilities") or []) and not r.get("deprecated") and r.get("status") in (None, "available")]
        return sorted(({"id": r.get("id"), "label": r.get("label") or r.get("id"), "public": bool(r.get("is_public")), "vendor": r.get("vendor")}
                       for r in keep), key=lambda x: (not x["public"], x["label"]))

    async def firewalls():
        rows = await _linode_all(c, "/networking/firewalls", "list firewalls")
        return [{"id": str(r.get("id")), "label": r.get("label"), "enabled": r.get("status") == "enabled"} for r in rows if r.get("id") is not None]

    async def nodebalancers():
        res = []
        for nb in (await _linode_all(c, "/nodebalancers", "list NodeBalancers"))[:50]:
            cfgs = await _linode_all(c, f"/nodebalancers/{nb['id']}/configs", "list NodeBalancer configs")
            res.append({"id": str(nb["id"]), "label": nb.get("label"), "region": nb.get("region"), "ipv4": nb.get("ipv4"), "hostname": nb.get("hostname"),
                        "configs": [{"id": str(x.get("id")), "port": x.get("port"), "protocol": x.get("protocol")} for x in cfgs]})
        return res

    async def ssh_keys():
        rows = await _linode_all(c, "/profile/sshkeys", "list SSH keys")
        return [{"label": r.get("label"), "ssh_key": r.get("ssh_key")} for r in rows if r.get("ssh_key")]

    for key, fn in (("regions", regions), ("types", types), ("images", images), ("firewalls", firewalls),
                    ("nodebalancers", nodebalancers), ("ssh_keys", ssh_keys)):
        await part(key, fn)
    return out


def linode_label(name: str) -> str:
    """A NodeBalancer label: 3-32 of [A-Za-z0-9-_], no doubled separators, starts and ends with a letter or digit."""
    lab = re.sub(r"[-_]{2,}", "-", re.sub(r"[^A-Za-z0-9_-]", "-", f"glx-{name}")).strip("-_")[:32].strip("-_")
    return lab if len(lab) >= 3 else "glx-waf"


async def linode_create_nodebalancer(c, t: dict, group_name: str) -> dict:
    """Creates the group's NodeBalancer in the template's region with a TCP config for port 80 and one for 443
    (round robin, connection health check, PROXY protocol v1 so the nodes see the visitor's address).
    -> {nodebalancer_id, config_ids, ipv4, hostname, label}. If a config cannot be created the NodeBalancer
    is deleted again, so nothing half-made is billed."""
    body: dict = {"region": t["region"], "label": linode_label(group_name), "client_conn_throttle": 0, "backend_connectivity": "legacy"}
    if t.get("firewall_id"):
        body["firewall_id"] = int(t["firewall_id"])
    try:
        nb = await _linode(c, "POST", "/nodebalancers", body, op="create NodeBalancer")
    except CloudError as e:
        if e.status == 400 and "backend_connectivity" in f"{e.code} {e.message}":     # an API version before it existed
            body.pop("backend_connectivity")
            nb = await _linode(c, "POST", "/nodebalancers", body, op="create NodeBalancer")
        else:
            raise
    nid = nb.get("id")
    if not nid:
        raise CloudError("linode", None, "NoNodeBalancer", "the create call returned no NodeBalancer id")
    cfgs = []
    try:
        for port in (80, 443):
            cf = await _linode(c, "POST", f"/nodebalancers/{nid}/configs",
                               {"port": port, "protocol": "tcp", "algorithm": "roundrobin", "stickiness": "none", "check": "connection",
                                "check_interval": 10, "check_timeout": 5, "check_attempts": 3, "proxy_protocol": "v1"},
                               op=f"create NodeBalancer config for port {port}")
            if not cf.get("id"):
                raise CloudError("linode", None, "NoConfig", f"the config for port {port} came back without an id")
            cfgs.append(str(cf["id"]))
    except CloudError:
        try:
            await _linode(c, "DELETE", f"/nodebalancers/{nid}", op="delete NodeBalancer")
        except CloudError:
            pass
        raise
    return {"nodebalancer_id": str(nid), "config_ids": cfgs, "ipv4": nb.get("ipv4"), "hostname": nb.get("hostname"), "label": body["label"]}


async def linode_delete_nodebalancer(c, nodebalancer_id: str) -> None:
    try:
        await _linode(c, "DELETE", f"/nodebalancers/{int(nodebalancer_id)}", op="delete NodeBalancer")
    except CloudError as e:
        if e.status != 404:
            raise


def group_proxy_protocol(grp) -> Optional[dict]:
    """PROXY-protocol settings of a group whose NodeBalancer RADIS created: the gateways listen on
    8080 / 8443 and trust the header only from the NodeBalancer's range. None for every other group."""
    cloud = getattr(grp, "cloud", None) or {}
    t = cloud.get("template") or {}
    if getattr(grp, "front_door", None) == "cloud_lb" and cloud.get("provider") == "linode" and t.get("proxy_protocol") and t.get("nodebalancer_id"):
        return {"from": [LINODE_NB_RANGE], "http": PP_PORTS[80], "https": PP_PORTS[443]}
    return None


def linode_create_body(t: dict, name: str, user_data: str, root_pass: str, tags: dict) -> dict:
    body: dict = {"label": name, "region": t["region"], "type": t["type"], "image": t["image"], "root_pass": root_pass, "booted": True,
                  "private_ip": bool(t.get("private_ip")), "metadata": {"user_data": base64.b64encode(user_data.encode()).decode()},
                  "tags": sorted({"guardlynx"} | {re.sub(r"[^A-Za-z0-9:_.-]", "-", f"{k}:{v}")[:50] for k, v in (tags or {}).items()})}
    if t.get("ssh_public_key"):
        body["authorized_keys"] = [t["ssh_public_key"]]
    if t.get("firewall_id"):
        body["firewall_id"] = int(t["firewall_id"])
    return body


def linode_ips(ipv4: Optional[list]) -> tuple[Optional[str], Optional[str]]:
    """(private, public) from a Linode's ipv4 list: 192.168.128.0/17 is Linode's private range."""
    import ipaddress
    priv = pub = None
    for ip in ipv4 or []:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.is_private:
            priv = priv or ip
        else:
            pub = pub or ip
    return priv, pub


# ── the operations the provisioning steps call ───────────────────────────────
async def launch(c, provider: str, t: dict, name: str, user_data: str, node_id: int, attempt: int, tags: dict) -> dict:
    """Create the VM. Returns {"id", "state", "extra"} — extra is stored in the job's pool_state
    (Azure NIC / public IP ids). Idempotent per (node, attempt) where the provider allows it."""
    if provider == "aws":
        x = await _aws(c, "ec2", t["region"], "RunInstances",
                       aws_run_params(t, name, user_data, f"guardlynx-node-{node_id}-{attempt}", tags), EC2_VERSION)
        from cloudmon import aws as A
        it = A.xlist(x, "instancesSet/item")
        if not it:
            raise CloudError("aws", None, "NoInstance", "RunInstances returned no instance")
        return {"id": A.xt(it[0], "instanceId"), "state": AWS_STATE.get(A.xt(it[0], "instanceState/name") or "", "PROVISIONING"), "extra": {}}
    if provider == "azure":
        base = az_base(t)
        extra: dict = {}
        pip_id = None
        if t.get("public_ip"):
            pip_id = f"/subscriptions/{t['subscription_id']}/resourceGroups/{t['resource_group']}/providers/Microsoft.Network/publicIPAddresses/{name}-pip"
            await c.request("PUT", f"{base}/Microsoft.Network/publicIPAddresses/{name}-pip?api-version={AZ_NET}",
                            body={"location": t["location"], "tags": tags, "sku": {"name": "Standard"},
                                  "properties": {"publicIPAllocationMethod": "Static"}}, op="create public IP")
            extra["pip_id"] = pip_id
        nic_id = f"/subscriptions/{t['subscription_id']}/resourceGroups/{t['resource_group']}/providers/Microsoft.Network/networkInterfaces/{name}-nic"
        # the NIC joins the backend pool later (when the gateway serves): created without pools here
        await c.request("PUT", f"{base}/Microsoft.Network/networkInterfaces/{name}-nic?api-version={AZ_NET}",
                        body=az_nic_body(t, pip_id, [], tags), op="create network interface")
        extra["nic_id"] = nic_id
        vm = await c.request("PUT", f"{base}/Microsoft.Compute/virtualMachines/{name}?api-version={AZ_COMPUTE}",
                             body=az_vm_body(t, name, nic_id, user_data, tags), op="create virtual machine") or {}
        vid = vm.get("id") or f"/subscriptions/{t['subscription_id']}/resourceGroups/{t['resource_group']}/providers/Microsoft.Compute/virtualMachines/{name}"
        return {"id": vid, "state": "PROVISIONING", "extra": extra}
    if provider == "gcp":
        url = f"{GCE}/projects/{t['project']}/zones/{t['zone']}/instances?requestId={uuid.uuid5(uuid.NAMESPACE_URL, f'glx-{node_id}-{attempt}')}"
        await c.request("POST", url, body=gcp_insert_body(t, name, user_data, tags), op="instances.insert")
        return {"id": name, "state": "PROVISIONING", "extra": {}}
    if provider == "linode":
        # a label is unique in the account: a retry after a lost answer finds the Linode it already made
        have = (await _linode(c, "GET", "/linode/instances", op="find instance", x_filter={"label": name})).get("data") or []
        if have:
            return {"id": str(have[0]["id"]), "state": LINODE_STATE.get(have[0].get("status") or "", "PROVISIONING"), "extra": {}}
        import secrets
        i = await _linode(c, "POST", "/linode/instances", linode_create_body(t, name, user_data, secrets.token_urlsafe(36), tags), op="create Linode")
        if not i.get("id"):
            raise CloudError("linode", None, "NoInstance", "the create call returned no Linode id")
        return {"id": str(i["id"]), "state": LINODE_STATE.get(i.get("status") or "", "PROVISIONING"), "extra": {}}
    raise CloudError(provider, None, "Provider", "unknown provider")


async def describe(c, provider: str, t: dict, iid: str, extra: dict) -> dict:
    """{"state": PROVISIONING | RUNNING | STOPPING | STOPPED | TERMINATING | TERMINATED, "private_ip", "public_ip"}."""
    if provider == "aws":
        from cloudmon import aws as A
        x = await _aws(c, "ec2", t["region"], "DescribeInstances", {"InstanceId.1": iid}, EC2_VERSION)
        it = A.xlist(x, "reservationSet/item/instancesSet/item")
        if not it:
            return {"state": "TERMINATED", "private_ip": None, "public_ip": None}
        return {"state": AWS_STATE.get(A.xt(it[0], "instanceState/name") or "", "PROVISIONING"),
                "private_ip": A.xt(it[0], "privateIpAddress"), "public_ip": A.xt(it[0], "ipAddress")}
    if provider == "azure":
        vm = await c.request("GET", f"https://management.azure.com{iid}?$expand=instanceView&api-version={AZ_COMPUTE}", op="get VM") or {}
        props = vm.get("properties") or {}
        codes = [s.get("code", "") for s in ((props.get("instanceView") or {}).get("statuses") or [])]
        ps = next((x.split("/", 1)[1] for x in codes if x.startswith("PowerState/")), None)
        prov = props.get("provisioningState")
        state = ("RUNNING" if ps == "running" and prov == "Succeeded" else "STOPPED" if ps in ("stopped", "deallocated")
                 else "TERMINATING" if prov == "Deleting" else "PROVISIONING")
        if prov == "Failed":
            state = "FAILED"
        priv = pub = None
        if extra.get("nic_id"):
            nic = await c.request("GET", f"https://management.azure.com{extra['nic_id']}?api-version={AZ_NET}", op="get NIC") or {}
            ipc = (((nic.get("properties") or {}).get("ipConfigurations") or [{}])[0].get("properties") or {})
            priv = ipc.get("privateIPAddress")
        if extra.get("pip_id"):
            pip = await c.request("GET", f"https://management.azure.com{extra['pip_id']}?api-version={AZ_NET}", op="get public IP") or {}
            pub = (pip.get("properties") or {}).get("ipAddress")
        return {"state": state, "private_ip": priv, "public_ip": pub}
    if provider == "gcp":
        try:
            i = await c.request("GET", f"{GCE}/projects/{t['project']}/zones/{t['zone']}/instances/{iid}", op="instances.get") or {}
        except CloudError as e:
            if e.status == 404:
                return {"state": "PROVISIONING" if extra.get("young") else "TERMINATED", "private_ip": None, "public_ip": None}
            raise
        nic = (i.get("networkInterfaces") or [{}])[0]
        ac = (nic.get("accessConfigs") or [{}])[0]
        return {"state": GCP_STATE.get(i.get("status") or "", "PROVISIONING"), "private_ip": nic.get("networkIP"),
                "public_ip": ac.get("natIP"), "self_link": i.get("selfLink")}
    if provider == "linode":
        try:
            i = await _linode(c, "GET", f"/linode/instances/{iid}", op="get Linode")
        except CloudError as e:
            if e.status == 404:
                return {"state": "TERMINATED", "private_ip": None, "public_ip": None}
            raise
        priv, pub = linode_ips(i.get("ipv4"))
        # without a private IPv4 (no NodeBalancer) the node's own address is its public one
        return {"state": LINODE_STATE.get(i.get("status") or "", "PROVISIONING"), "private_ip": priv or pub, "public_ip": pub}
    raise CloudError(provider, None, "Provider", "unknown provider")


REBOOT_LABEL = {"oci": "Oracle Cloud instance soft reset (the operating system shuts down and starts again)",
                "aws": "EC2 RebootInstances", "azure": "Azure virtual machine restart", "gcp": "Compute Engine instance reset",
                "linode": "Linode reboot"}


async def reboot(c, provider: str, t: dict, iid: str, extra: dict) -> str:
    """v9.13.0: restart the VM of a gateway node through its cloud. Returns what was asked of the provider.
    AWS RebootInstances, Azure virtualMachines/restart, GCP instances.reset (a hard reset: GCP has no
    guest-friendly reboot call), Linode /reboot."""
    if provider == "aws":
        await _aws(c, "ec2", t["region"], "RebootInstances", {"InstanceId.1": iid}, EC2_VERSION)
        return f"asked EC2 to reboot instance {iid}"
    if provider == "azure":
        await c.request("POST", f"https://management.azure.com{iid}/restart?api-version={AZ_COMPUTE}", op="restart VM")
        return "asked Azure to restart the virtual machine"
    if provider == "gcp":
        await c.request("POST", f"{GCE}/projects/{t['project']}/zones/{t['zone']}/instances/{iid}/reset", op="instances.reset")
        return f"asked Compute Engine to reset instance {iid}"
    if provider == "linode":
        await _linode(c, "POST", f"/linode/instances/{iid}/reboot", body={}, op="reboot Linode")
        return f"asked Linode to reboot Linode {iid}"
    raise CloudError(provider, None, "Provider", "unknown provider")


async def power(c, provider: str, t: dict, iid: str, extra: dict, op: str) -> str:
    """v9.14: stop / start / reboot of a gateway node's VM. `op` is a call name from
    waf_engine.node_restart.CLOUD_OPS for this provider. Returns what was asked of the provider."""
    if op in ("reboot", "restart", "reset") and (provider, op) in (("aws", "reboot"), ("azure", "restart"), ("gcp", "reset"), ("linode", "reboot")):
        return await reboot(c, provider, t, iid, extra)
    if provider == "aws" and op in ("stop", "stop_force", "start"):
        p = {"InstanceId.1": iid, **({"Force": "true"} if op == "stop_force" else {})}
        await _aws(c, "ec2", t["region"], "StartInstances" if op == "start" else "StopInstances", p, EC2_VERSION)
        return f"asked EC2 to {'start' if op == 'start' else 'stop'} instance {iid}" + (" (forced)" if op == "stop_force" else "")
    if provider == "azure" and op in ("poweroff", "poweroff_hard", "start"):
        if op == "start":
            await c.request("POST", f"https://management.azure.com{iid}/start?api-version={AZ_COMPUTE}", op="start VM")
            return "asked Azure to start the virtual machine"
        skip = "true" if op == "poweroff_hard" else "false"
        await c.request("POST", f"https://management.azure.com{iid}/powerOff?api-version={AZ_COMPUTE}&skipShutdown={skip}", op="power off VM")
        return "asked Azure to power the virtual machine off" + (" without a clean shutdown" if op == "poweroff_hard" else "")
    if provider == "gcp" and op in ("stop", "start"):
        await c.request("POST", f"{GCE}/projects/{t['project']}/zones/{t['zone']}/instances/{iid}/{op}", op=f"instances.{op}")
        return f"asked Compute Engine to {op} instance {iid}"
    if provider == "linode" and op in ("shutdown", "boot"):
        await _linode(c, "POST", f"/linode/instances/{iid}/{op}", body={}, op=f"{op} Linode")
        return f"asked Linode to {'shut down' if op == 'shutdown' else 'boot'} Linode {iid}"
    raise CloudError(provider, None, "Provider", f"{provider} has no call '{op}'")


async def terminate(c, provider: str, t: dict, iid: str, extra: dict) -> list[str]:
    """Delete the VM (and, on Azure, the NIC / public IP when the VM delete left them). Returns notes;
    a resource that no longer exists is not an error."""
    notes = []
    if provider == "aws":
        await _aws(c, "ec2", t["region"], "TerminateInstances", {"InstanceId.1": iid}, EC2_VERSION)
        return [f"instance {iid} terminated (root volume deleted on termination)"]

    async def gone(method, url, op):
        try:
            await c.request(method, url, op=op)
            return True
        except CloudError as e:
            if e.status == 404:
                return False
            raise
    if provider == "azure":
        if await gone("DELETE", f"https://management.azure.com{iid}?api-version={AZ_COMPUTE}", "delete VM"):
            notes.append("VM deleted (OS disk and NIC with it: deleteOption Delete)")
        for k, what in (("nic_id", "network interface"), ("pip_id", "public IP")):
            if extra.get(k) and await gone("DELETE", f"https://management.azure.com{extra[k]}?api-version={AZ_NET}", f"delete {what}"):
                notes.append(f"{what} deleted")
        return notes or ["the VM no longer exists"]
    if provider == "gcp":
        if await gone("DELETE", f"{GCE}/projects/{t['project']}/zones/{t['zone']}/instances/{iid}", "instances.delete"):
            return [f"instance {iid} deleted (boot disk auto-deleted)"]
        return ["the instance no longer exists"]
    if provider == "linode":
        try:
            await _linode(c, "DELETE", f"/linode/instances/{iid}", op="delete Linode")
        except CloudError as e:
            if e.status == 404:
                return ["the Linode no longer exists"]
            raise
        return [f"Linode {iid} deleted (its disks with it)"]
    raise CloudError(provider, None, "Provider", "unknown provider")


async def lb_set(c, provider: str, t: dict, iid: str, ip: str, extra: dict, member: bool) -> list[str]:
    """Register (member=True) / deregister the node in your load balancer. Returns notes."""
    if not has_lb(provider, t):
        return []
    if provider == "aws":
        out = []
        for arn in t["target_group_arns"]:
            p = {"TargetGroupArn": arn, "Targets.member.1.Id": iid if t.get("target_type", "instance") == "instance" else ip}
            await _aws(c, "elasticloadbalancing", t["region"], "RegisterTargets" if member else "DeregisterTargets", p, ELB_VERSION)
            out.append(f"{'registered in' if member else 'deregistered from (draining)'} target group {arn.rsplit('/', 2)[-2] if '/' in arn else arn}")
        return out
    if provider == "azure":
        url = f"https://management.azure.com{extra['nic_id']}?api-version={AZ_NET}"
        nic = await c.request("GET", url, op="get NIC") or {}
        ipc = ((nic.get("properties") or {}).get("ipConfigurations") or [{}])[0].setdefault("properties", {})
        cur = [p.get("id") for p in ipc.get("loadBalancerBackendAddressPools") or []]
        want = sorted(set(cur) | set(t["backend_pool_ids"])) if member else [p for p in cur if p not in t["backend_pool_ids"]]
        if sorted(cur) == sorted(want):
            return ["backend pool membership already as wanted"]
        ipc["loadBalancerBackendAddressPools"] = [{"id": p} for p in want]
        await c.request("PUT", url, body={"location": nic.get("location") or t["location"], "tags": nic.get("tags") or {},
                                          "properties": nic.get("properties")}, op="update NIC backend pools")
        return [f"{'joined' if member else 'left'} {len(t['backend_pool_ids'])} backend pool(s)"]
    if provider == "gcp":
        self_link = extra.get("self_link") or f"{GCE}/projects/{t['project']}/zones/{t['zone']}/instances/{iid}"
        verb = "addInstances" if member else "removeInstances"
        try:
            await c.request("POST", f"{GCE}/projects/{t['project']}/zones/{t['zone']}/instanceGroups/{t['instance_group']}/{verb}",
                            body={"instances": [{"instance": self_link}]}, op=f"instanceGroups.{verb}")
        except CloudError as e:
            if not (e.status == 400 and re.search(r"already|not a member|memberAlreadyExists|resourceNotFound", e.message or "", re.I)):
                raise
        return [f"{'added to' if member else 'removed from'} instance group {t['instance_group']}"]
    if provider == "linode":
        if not ip:
            raise CloudError("linode", None, "NoPrivateIp", "the Linode has no private IPv4 yet - a NodeBalancer reaches its nodes over the private address")
        nb, out = t["nodebalancer_id"], []
        for cfg in t["config_ids"]:
            base = f"/nodebalancers/{nb}/configs/{cfg}"
            port = (await _linode(c, "GET", base, op="get NodeBalancer config")).get("port")
            nodes = (await _linode(c, "GET", base + "/nodes", op="list NodeBalancer nodes")).get("data") or []
            mine = [n for n in nodes if str(n.get("address") or "").rsplit(":", 1)[0] == ip]
            if t.get("proxy_protocol"):                      # v9.7.2: a NodeBalancer RADIS created sends PROXY protocol
                port_to = PP_PORTS.get(int(port or 0), port)  # to the nodes' 8080 / 8443 (the visitor's address is kept)
            else:
                port_to = port
            if member and not mine:
                await _linode(c, "POST", base + "/nodes", {"address": f"{ip}:{port_to}", "label": re.sub(r"[^A-Za-z0-9_.-]", "-", f"glx-{iid}")[:32],
                                                         "weight": 100, "mode": "accept"}, op="add NodeBalancer node")
                out.append(f"added to NodeBalancer {nb} port {port} as {ip}:{port_to}")
            elif not member and mine:
                for n in mine:
                    await _linode(c, "DELETE", f"{base}/nodes/{n['id']}", op="remove NodeBalancer node")
                out.append(f"removed from NodeBalancer {nb} port {port}")
            else:
                out.append(f"NodeBalancer {nb} port {port}: already {'a node' if member else 'not a node'}")
        return out
    return []


async def preflight(c, provider: str, t: dict) -> list[dict]:
    """Read-only checks that the credentials reach the provider and see the template's resources."""
    out = []

    def ck(level, msg, fix=None):
        out.append({"check": provider, "level": level, "message": msg, "fix": fix})
    try:
        if provider == "aws":
            from cloudmon import aws as A
            x = await _aws(c, "ec2", t["region"], "DescribeSubnets", {"SubnetId.1": t["subnet_id"]}, EC2_VERSION)
            if not A.xlist(x, "subnetSet/item"):
                ck("error", f"subnet {t['subnet_id']} not found in {t['region']}")
            else:
                ck("ok", f"subnet {t['subnet_id']} visible in {t['region']}")
            x = await _aws(c, "ec2", t["region"], "DescribeImages", {"ImageId.1": t["image_id"]}, EC2_VERSION)
            ck("ok" if A.xlist(x, "imagesSet/item") else "error", f"image {t['image_id']}" + (" found" if A.xlist(x, "imagesSet/item") else " not found"))
        elif provider == "azure":
            await c.request("GET", f"https://management.azure.com{t['subnet_id']}?api-version={AZ_NET}", op="get subnet")
            ck("ok", "subnet visible")
            for p in t.get("backend_pool_ids") or []:
                await c.request("GET", f"https://management.azure.com{p}?api-version={AZ_NET}", op="get backend pool")
            if t.get("backend_pool_ids"):
                ck("ok", f"{len(t['backend_pool_ids'])} backend pool(s) visible")
        elif provider == "gcp":
            await c.request("GET", f"{GCE}/projects/{t['project']}/zones/{t['zone']}", op="zones.get")
            ck("ok", f"zone {t['zone']} visible")
            if t.get("instance_group"):
                await c.request("GET", f"{GCE}/projects/{t['project']}/zones/{t['zone']}/instanceGroups/{t['instance_group']}", op="instanceGroups.get")
                ck("ok", f"instance group {t['instance_group']} visible")
        elif provider == "linode":
            reg = await _linode(c, "GET", f"/regions/{t['region']}", op="get region")
            caps = reg.get("capabilities") or []
            ck("ok" if "Metadata" in caps else "error", f"region {t['region']} " + ("has the Metadata service (the node installs itself from user data)" if "Metadata" in caps
               else "has no Metadata service: a node cannot receive its bootstrap there"), None if "Metadata" in caps else "choose a region that lists Metadata, or add the node manually")
            await _linode(c, "GET", f"/linode/types/{t['type']}", op="get plan")
            ck("ok", f"plan {t['type']} exists")
            img = await _linode(c, "GET", f"/images/{t['image']}", op="get image")
            ci = "cloud-init" in (img.get("capabilities") or [])
            ck("ok" if ci else "error", f"image {t['image']} " + ("supports cloud-init" if ci else "does not support cloud-init: the node would boot without installing the gateway"),
               None if ci else "use an image marked cloud-init, e.g. linode/ubuntu24.04")
            if t.get("nodebalancer_id"):
                nb = await _linode(c, "GET", f"/nodebalancers/{t['nodebalancer_id']}", op="get NodeBalancer")
                same = nb.get("region") == t["region"]
                ck("ok" if same else "error", f"NodeBalancer {t['nodebalancer_id']} ({nb.get('label')}) is in {nb.get('region')}" + ("" if same else f", the nodes in {t['region']}: both must be in one region"))
                for cfg in t["config_ids"]:
                    cf = await _linode(c, "GET", f"/nodebalancers/{t['nodebalancer_id']}/configs/{cfg}", op="get NodeBalancer config")
                    ck("ok", f"NodeBalancer config {cfg}: port {cf.get('port')} {cf.get('protocol')}")
            # a write scope cannot be proven with a read: say so instead of guessing
            ck("warn", "write access is checked when the first node is created: " + LINODE_WRITE_SCOPES)
    except CloudError as e:
        ck("error", str(e), (LINODE_WRITE_SCOPES if provider == "linode" else "give the account the write permissions listed in UPGRADE-v9.5-waf-ha.md")
           if e.permission or e.status in (401, 403) else None)
    if not has_lb(provider, t):
        ck("warn", "no load balancer reference: nodes are created and enrolled but not put behind a load balancer "
                   "(use the DNS or RADIS LB pair front door, or add your load balancer's target groups / pools"
                   + (" - on Linode: nodebalancer_id and config_ids" if provider == "linode" else "") + ")")
    return out
