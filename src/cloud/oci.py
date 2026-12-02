"""Oracle Cloud Infrastructure (OCI) REST client without the OCI SDK — httpx + cryptography.

Request signing follows "Request Signatures"
(https://docs.oracle.com/en-us/iaas/Content/API/Concepts/signingrequests.htm): draft-cavage HTTP
signatures, version="1", algorithm rsa-sha256, keyId "<tenancy OCID>/<user OCID>/<key fingerprint>".
Signed headers: `date (request-target) host` for GET / DELETE / HEAD, plus `content-length
content-type x-content-sha256` for POST / PUT / PATCH (x-content-sha256 = base64 SHA-256 of the body,
sent and signed even for an empty body). The unit tests reproduce Oracle's published test vectors.

Service endpoints (region e.g. "ap-mumbai-1"):
    core (compute + networking)  https://iaas.{region}.oraclecloud.com/20160918
    identity                     https://identity.{region}.oci.oraclecloud.com/20160918
    network load balancer        https://network-load-balancer-api.{region}.oci.oraclecloud.com/20200501

Request bodies were checked field by field against the OCI API reference / SDK models:
    LaunchInstanceDetails            https://docs.oracle.com/en-us/iaas/api/#/en/iaas/20160918/datatypes/LaunchInstanceDetails
    LaunchInstanceShapeConfigDetails https://docs.oracle.com/en-us/iaas/api/#/en/iaas/20160918/datatypes/LaunchInstanceShapeConfigDetails
    InstanceSourceViaImageDetails    https://docs.oracle.com/en-us/iaas/api/#/en/iaas/20160918/datatypes/InstanceSourceViaImageDetails
    CreateVnicDetails                https://docs.oracle.com/en-us/iaas/api/#/en/iaas/20160918/datatypes/CreateVnicDetails
    CreateNetworkLoadBalancerDetails https://docs.oracle.com/en-us/iaas/api/#/en/networkloadbalancer/20200501/datatypes/CreateNetworkLoadBalancerDetails
    ListenerDetails                  https://docs.oracle.com/en-us/iaas/api/#/en/networkloadbalancer/20200501/datatypes/ListenerDetails
    BackendSetDetails                https://docs.oracle.com/en-us/iaas/tools/python/latest/api/network_load_balancer/models/oci.network_load_balancer.models.BackendSetDetails.html
    HealthCheckerDetails             https://docs.oracle.com/en-us/iaas/api/#/en/networkloadbalancer/20200501/datatypes/HealthCheckerDetails
    CreateBackendDetails             https://docs.oracle.com/en-us/iaas/api/#/en/networkloadbalancer/20200501/datatypes/CreateBackendDetails
    UpdateBackendDetails (v9.4)      https://docs.oracle.com/en-us/iaas/tools/python/latest/api/network_load_balancer/models/oci.network_load_balancer.models.UpdateBackendDetails.html
                                     (JSON keys: https://docs.oracle.com/en-us/iaas/tools/ruby/latest/OCI/NetworkLoadBalancer/Models/UpdateBackendDetails.html)
    TerminateInstance                DELETE /instances/{instanceId}?preserveBootVolume=false (boot volume deleted)
                                     https://docs.oracle.com/en-us/iaas/tools/dotnet/latest/api/Oci.CoreService.Requests.TerminateInstanceRequest.html
Errors: https://docs.oracle.com/en-us/iaas/Content/API/References/apierrors.htm — the body is
{"code", "message"}, the `opc-request-id` header identifies the request for Oracle support;
429 / 500 / 503 (and 409 IncorrectState) are retried with backoff, everything else is not.

Nothing here was run against a real tenancy by RADIS: the tests use a fake OCI service.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import random
import re
from dataclasses import dataclass
from email.utils import formatdate
from typing import Any, Awaitable, Callable, Optional
from urllib.parse import quote

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

API_CORE = "https://iaas.{region}.oraclecloud.com/20160918"
API_IDENTITY = "https://identity.{region}.oci.oraclecloud.com/20160918"
API_NLB = "https://network-load-balancer-api.{region}.oci.oraclecloud.com/20200501"
SERVICES = {"core": API_CORE, "identity": API_IDENTITY, "nlb": API_NLB}

BODY_METHODS = ("POST", "PUT", "PATCH")
RETRY_STATUS = {429, 500, 502, 503, 504}
REGION_RE = re.compile(r"^[a-z]{2,}(-[a-z0-9]+)+-\d+$")
OCID_RE = re.compile(r"^ocid1\.([a-z0-9]+)\.[a-z0-9-]*\.[a-z0-9-]*\.[A-Za-z0-9._-]+$")
FPR_RE = re.compile(r"^([0-9a-f]{2}:){15}[0-9a-f]{2}$")
TAG = "guardlynx"                                    # freeform tag key prefix on everything RADIS creates

# Plain-language advice for the error codes an admin can act on.
HINTS = {
    "NotAuthenticated": ("OCI rejected the API key signature: check the tenancy OCID, user OCID and fingerprint, that the "
                         "public key is uploaded to that user (Identity → Users → API keys) and that this server's clock is "
                         "correct (more than 5 minutes off is refused)."),
    "NotAuthorizedOrNotFound": ("the resource does not exist or the user's groups lack an IAM policy for it — e.g. "
                                "'Allow group RADIS to manage instance-family in compartment <c>', "
                                "'… to use virtual-network-family …', '… to manage network-load-balancers …'."),
    "NotAuthorized": "the user's groups lack an IAM policy for this action.",
    "LimitExceeded": "a service limit of the tenancy is reached (Governance → Limits, Quotas and Usage).",
    "QuotaExceeded": "a compartment quota is reached (Governance → Quota policies).",
    "TooManyRequests": "OCI throttled the requests; RADIS retried with backoff.",
}


class OciError(Exception):
    """An OCI API call failed. `status` is the HTTP status (None for network errors), `code`
    OCI's error code (e.g. LimitExceeded), `message` OCI's message verbatim."""

    def __init__(self, status: Optional[int], code: str, message: str, request_id: Optional[str] = None,
                 operation: str = ""):
        self.status, self.code, self.message, self.request_id, self.operation = status, code, message, request_id, operation
        super().__init__(str(self))

    def __str__(self) -> str:
        where = f"{self.operation}: " if self.operation else ""
        head = f"OCI {self.status} {self.code}" if self.status else f"OCI {self.code}"
        hint = HINTS.get(self.code)
        rid = f" (opc-request-id {self.request_id})" if self.request_id else ""
        return f"{where}{head}: {self.message}{rid}" + (f" — {hint}" if hint and hint not in self.message else "")

    @property
    def quota(self) -> bool:
        return self.code in ("LimitExceeded", "QuotaExceeded")


# ── keys ─────────────────────────────────────────────────────────────────────
class KeyError_(ValueError):
    """The private key or its passphrase / fingerprint is not usable (message says why)."""


def load_private_key(pem: str, passphrase: Optional[str] = None):
    """Load an RSA private key in PEM (PKCS#1 'RSA PRIVATE KEY' or PKCS#8 'PRIVATE KEY' /
    'ENCRYPTED PRIVATE KEY'). Raises KeyError_ with a precise reason."""
    text = (pem or "").strip()
    if "-----BEGIN" not in text or "PRIVATE KEY-----" not in text:
        if "PUBLIC KEY" in text or text.startswith("ssh-"):
            raise KeyError_("this is a public key — paste the PRIVATE key (oci_api_key.pem) that belongs to the API key")
        raise KeyError_("not a PEM private key — it must start with -----BEGIN PRIVATE KEY----- or -----BEGIN RSA PRIVATE KEY-----")
    pw = passphrase.encode() if passphrase else None
    try:
        key = serialization.load_pem_private_key(text.encode(), password=pw)
    except TypeError as e:
        if "encrypted" in str(e).lower() and not pw:
            raise KeyError_("the private key is encrypted — enter its passphrase") from None
        if pw:
            raise KeyError_("the private key is not encrypted — leave the passphrase empty") from None
        raise KeyError_("the private key could not be read") from None
    except ValueError as e:
        if pw and ("decrypt" in str(e).lower() or "password" in str(e).lower() or "bad" in str(e).lower()):
            raise KeyError_("the passphrase is wrong for this private key") from None
        raise KeyError_("the private key could not be read (damaged or not PEM)") from None
    except Exception:  # noqa: BLE001 — never echo key material
        raise KeyError_("the private key could not be read") from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise KeyError_("OCI API keys are RSA keys — this is a different key type")
    if key.key_size < 2048:
        raise KeyError_(f"the key has {key.key_size} bits — OCI API keys must be RSA 2048 bits or more")
    return key


def fingerprint(key) -> str:
    """OCI API key fingerprint: MD5 of the DER SubjectPublicKeyInfo, colon-separated hex
    (same as `openssl rsa -pubout -outform DER -in key.pem | openssl md5 -c`)."""
    pub = key.public_key() if hasattr(key, "public_key") else key
    der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return ":".join(f"{b:02x}" for b in hashlib.md5(der).digest())   # noqa: S324 — OCI's defined fingerprint


def normalize_fingerprint(f: str) -> str:
    return (f or "").strip().lower().replace("-", ":")


# ── signing ──────────────────────────────────────────────────────────────────
@dataclass
class Credentials:
    tenancy: str
    user: str
    fingerprint: str
    key: Any                       # cryptography RSAPrivateKey
    region: str

    @property
    def key_id(self) -> str:
        return f"{self.tenancy}/{self.user}/{self.fingerprint}"


def body_sha256(body: bytes) -> str:
    return base64.b64encode(hashlib.sha256(body or b"").digest()).decode()


def signing_string(method: str, request_target: str, headers: dict, names: list[str]) -> str:
    lines = []
    for n in names:
        if n == "(request-target)":
            lines.append(f"(request-target): {method.lower()} {request_target}")
        else:
            lines.append(f"{n}: {headers[n]}")
    return "\n".join(lines)


def sign(key, key_id: str, method: str, request_target: str, headers: dict) -> str:
    """Authorization header value for a request. `headers` holds lower-case names: date, host
    and — for POST/PUT/PATCH — content-length, content-type, x-content-sha256."""
    names = ["date", "(request-target)", "host"]
    if method.upper() in BODY_METHODS:
        names += ["content-length", "content-type", "x-content-sha256"]
    s = signing_string(method, request_target, headers, names)
    sig = base64.b64encode(key.sign(s.encode(), padding.PKCS1v15(), hashes.SHA256())).decode()
    return (f'Signature version="1",headers="{" ".join(names)}",keyId="{key_id}",'
            f'algorithm="rsa-sha256",signature="{sig}"')


def sign_request(req: httpx.Request, creds: Credentials, date: Optional[str] = None) -> httpx.Request:
    """Adds date / x-content-sha256 / content-* and Authorization to an httpx request. The
    request target is taken from the URL exactly as it goes on the wire (raw path + query)."""
    method = req.method.upper()
    req.headers["date"] = date or req.headers.get("date") or formatdate(usegmt=True)
    hdr = {"date": req.headers["date"], "host": req.headers.get("host") or req.url.netloc.decode()}
    if method in BODY_METHODS:
        body = req.content or b""
        req.headers["content-type"] = req.headers.get("content-type") or "application/json"
        req.headers["content-length"] = str(len(body))
        req.headers["x-content-sha256"] = body_sha256(body)
        hdr.update({"content-length": req.headers["content-length"], "content-type": req.headers["content-type"],
                    "x-content-sha256": req.headers["x-content-sha256"]})
    target = req.url.raw_path.decode()
    req.headers["authorization"] = sign(creds.key, creds.key_id, method, target, hdr)
    return req


def qs(params: Optional[dict]) -> str:
    """RFC 3986 query string in the given order (None values dropped) — signed as sent."""
    if not params:
        return ""
    parts = [f"{quote(str(k), safe='')}={quote(str(v).lower() if isinstance(v, bool) else str(v), safe='')}"
             for k, v in params.items() if v is not None]
    return ("?" + "&".join(parts)) if parts else ""


# ── request bodies (pure, unit-tested) ───────────────────────────────────────
def freeform_tags(**kv) -> dict:
    return {f"{TAG}-{k.replace('_', '-')}": str(v) for k, v in kv.items() if v is not None}


def launch_instance_body(*, compartment_id: str, availability_domain: str, subnet_id: str, shape: str,
                         image_id: str, display_name: str, ocpus: Optional[float] = None,
                         memory_gb: Optional[float] = None, boot_volume_gb: Optional[int] = None,
                         assign_public_ip: bool = True, ssh_public_keys: Optional[list[str]] = None,
                         user_data: Optional[str] = None, tags: Optional[dict] = None) -> dict:
    """LaunchInstanceDetails. shapeConfig only for Flex shapes (ocpus + memoryInGBs);
    sourceDetails {sourceType: "image", imageId, bootVolumeSizeInGBs}; createVnicDetails
    {subnetId, assignPublicIp, displayName}; metadata {ssh_authorized_keys (newline-separated),
    user_data (base64 cloud-init)}; freeformTags guardlynx-*."""
    body: dict = {"compartmentId": compartment_id, "availabilityDomain": availability_domain,
                  "displayName": display_name, "shape": shape,
                  "sourceDetails": {"sourceType": "image", "imageId": image_id},
                  "createVnicDetails": {"subnetId": subnet_id, "assignPublicIp": bool(assign_public_ip),
                                        "displayName": f"{display_name}-vnic"},
                  "metadata": {}, "freeformTags": dict(tags or {})}
    if boot_volume_gb:
        body["sourceDetails"]["bootVolumeSizeInGBs"] = int(boot_volume_gb)
    if shape.endswith(".Flex"):
        sc: dict = {}
        if ocpus:
            sc["ocpus"] = float(ocpus)
        if memory_gb:
            sc["memoryInGBs"] = float(memory_gb)
        if sc:
            body["shapeConfig"] = sc
    if ssh_public_keys:
        body["metadata"]["ssh_authorized_keys"] = "\n".join(k.strip() for k in ssh_public_keys if k.strip())
    if user_data:
        body["metadata"]["user_data"] = base64.b64encode(user_data.encode()).decode()
    return body


HC_INTERVAL_MS, HC_TIMEOUT_MS, HC_RETRIES = 10000, 3000, 3
LISTENER_PORTS = {"http": 80, "https": 443}


def backend_body(ip: str, port: int, is_offline: bool = False) -> dict:
    """CreateBackendDetails / Backend: ipAddress + port (name defaults to "<ip>:<port>"); v9.5
    isOffline=true registers it without sending it traffic (a node that is still installing)."""
    body = {"ipAddress": ip, "port": int(port), "weight": 1}
    if is_offline:
        body["isOffline"] = True
    return body


def backend_name(ip: str, port: int) -> str:
    return f"{ip}:{int(port)}"


def update_backend_body(is_drain: Optional[bool] = None, is_offline: Optional[bool] = None) -> dict:
    """v9.4 UpdateBackendDetails: only the fields being changed (all are optional in the API)."""
    body: dict = {}
    if is_drain is not None:
        body["isDrain"] = bool(is_drain)
    if is_offline is not None:
        body["isOffline"] = bool(is_offline)
    return body


def nlb_body(*, compartment_id: str, display_name: str, subnet_id: str, backend_ips: list[str],
             is_private: bool = False, tags: Optional[dict] = None) -> dict:
    """CreateNetworkLoadBalancerDetails: a public (isPrivate false) NLB with two TCP listeners
    — "http" :80 and "https" :443 — each to its own backend set (FIVE_TUPLE hashing,
    isPreserveSource true so the WAF sees the client IP, TCP health check on the same port
    every 10 s, 3 s timeout, 3 retries) holding every gateway's private IP. Listeners and
    backendSets are maps keyed by name."""
    listeners, sets = {}, {}
    for name, port in LISTENER_PORTS.items():
        listeners[name] = {"name": name, "defaultBackendSetName": name, "port": port, "protocol": "TCP"}
        sets[name] = {"policy": "FIVE_TUPLE", "isPreserveSource": True,
                      "backends": [backend_body(ip, port) for ip in backend_ips],
                      "healthChecker": {"protocol": "TCP", "port": port, "intervalInMillis": HC_INTERVAL_MS,
                                        "timeoutInMillis": HC_TIMEOUT_MS, "retries": HC_RETRIES}}
    return {"compartmentId": compartment_id, "displayName": display_name, "subnetId": subnet_id,
            "isPrivate": bool(is_private), "isPreserveSourceDestination": False,
            "listeners": listeners, "backendSets": sets, "freeformTags": dict(tags or {})}


def nlb_public_ip(nlb: dict) -> Optional[str]:
    for a in nlb.get("ipAddresses") or []:
        if a.get("isPublic") and a.get("ipAddress"):
            return a["ipAddress"]
    return None


# ── security list / route table evaluation (preflight) ───────────────────────
def _port_in(opts: Optional[dict], port: int) -> bool:
    rng = (opts or {}).get("destinationPortRange")
    if not rng:
        return True
    return int(rng.get("min", 0)) <= port <= int(rng.get("max", 65535))


def ingress_allows(rules: list[dict], port: int, source: str = "0.0.0.0/0") -> bool:
    """True when an ingress rule admits TCP `port` from `source` (protocol all or 6; a CIDR
    that contains the source)."""
    import ipaddress
    want = ipaddress.ip_network(source)
    for r in rules or []:
        if str(r.get("protocol")) not in ("all", "6"):
            continue
        if (r.get("sourceType") or "CIDR_BLOCK") != "CIDR_BLOCK":
            continue
        try:
            net = ipaddress.ip_network(r.get("source") or "", strict=False)
        except ValueError:
            continue
        if net.version != want.version or not want.subnet_of(net):
            continue
        if str(r.get("protocol")) == "6" and not _port_in(r.get("tcpOptions"), port):
            continue
        return True
    return False


def egress_allows(rules: list[dict], ip: Optional[str], port: int) -> bool:
    import ipaddress
    for r in rules or []:
        if str(r.get("protocol")) not in ("all", "6"):
            continue
        try:
            net = ipaddress.ip_network(r.get("destination") or "", strict=False)
        except ValueError:
            continue
        if ip:
            try:
                if ipaddress.ip_address(ip) not in net:
                    continue
            except ValueError:
                pass
        elif net.prefixlen != 0:
            continue
        if str(r.get("protocol")) == "6" and not _port_in(r.get("tcpOptions"), port):
            continue
        return True
    return False


def default_route(route_rules: list[dict]) -> Optional[str]:
    """networkEntityId of the 0.0.0.0/0 route (internet / NAT / DRG …), None when absent."""
    for r in route_rules or []:
        if (r.get("destination") or r.get("cidrBlock")) == "0.0.0.0/0":
            return r.get("networkEntityId")
    return None


# ── the client ───────────────────────────────────────────────────────────────
class OciClient:
    """Async OCI REST client. `transport` lets tests plug in httpx.MockTransport; `sleep`
    is the backoff sleeper (tests pass a no-op)."""

    def __init__(self, creds: Credentials, transport: Optional[httpx.AsyncBaseTransport] = None,
                 timeout: float = 30.0, max_retries: int = 4,
                 sleep: Optional[Callable[[float], Awaitable[None]]] = None):
        self.creds = creds
        self.max_retries = max_retries
        self._sleep = sleep or asyncio.sleep
        self._http = httpx.AsyncClient(transport=transport, timeout=httpx.Timeout(timeout, connect=10.0),
                                       headers={"accept": "application/json", "user-agent": "GuardLynx-OCI/9.0"})

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        await self.aclose()

    async def aclose(self):
        await self._http.aclose()

    def url(self, service: str, path: str, params: Optional[dict] = None) -> str:
        return SERVICES[service].format(region=self.creds.region) + path + qs(params)

    async def call(self, service: str, method: str, path: str, *, params: Optional[dict] = None,
                   body: Optional[dict] = None, op: str = "", retry_token: Optional[str] = None,
                   ok: tuple = (200, 201, 202, 204)) -> tuple[Any, httpx.Headers]:
        """One signed request with retries (429 / 5xx / 409 IncorrectState / network errors,
        exponential backoff honouring Retry-After). Returns (parsed JSON or None, headers);
        raises OciError."""
        url = self.url(service, path, params)
        content = json.dumps(body, separators=(",", ":")).encode() if body is not None else (
            b"" if method.upper() in BODY_METHODS else None)
        attempt = 0
        while True:
            req = self._http.build_request(method, url, content=content)
            if retry_token:
                req.headers["opc-retry-token"] = retry_token
            sign_request(req, self.creds)
            try:
                resp = await self._http.send(req)
            except httpx.TimeoutException:
                err = OciError(None, "Timeout", f"no answer from {req.url.host} within the timeout", operation=op)
                retryable = method.upper() in ("GET", "DELETE") or bool(retry_token)
            except httpx.TransportError as e:
                err = OciError(None, "NetworkError", f"cannot reach {req.url.host}: {e.__class__.__name__}: {e}"[:400],
                               operation=op)
                retryable = method.upper() in ("GET", "DELETE") or bool(retry_token)
            else:
                if resp.status_code in ok:
                    data = None
                    if resp.content:
                        try:
                            data = resp.json()
                        except ValueError:
                            data = None
                    return data, resp.headers
                code, msg = "Error", resp.text[:500] or resp.reason_phrase
                try:
                    j = resp.json()
                    code, msg = j.get("code") or code, j.get("message") or msg
                except ValueError:
                    pass
                err = OciError(resp.status_code, code, msg, resp.headers.get("opc-request-id"), op)
                retryable = resp.status_code in RETRY_STATUS or (resp.status_code == 409 and code == "IncorrectState")
                if retryable and attempt < self.max_retries:
                    ra = resp.headers.get("retry-after")
                    delay = float(ra) if ra and ra.replace(".", "", 1).isdigit() else None
                    attempt += 1
                    await self._sleep(min(30.0, delay if delay is not None else (2 ** attempt) + random.random()))
                    continue
                raise err
            if retryable and attempt < self.max_retries:
                attempt += 1
                await self._sleep(min(30.0, (2 ** attempt) + random.random()))
                continue
            raise err

    async def list_all(self, service: str, path: str, params: dict, op: str, max_pages: int = 20) -> list:
        """GET a list endpoint following opc-next-page."""
        out: list = []
        page = None
        for _ in range(max_pages):
            p = dict(params)
            if page:
                p["page"] = page
            data, h = await self.call(service, "GET", path, params=p, op=op)
            out.extend(data or [])
            page = h.get("opc-next-page")
            if not page:
                break
        return out

    # identity
    async def get_user(self, user_id: str) -> dict:
        return (await self.call("identity", "GET", f"/users/{user_id}", op="get user"))[0]

    async def list_availability_domains(self, compartment_id: str) -> list:
        return (await self.call("identity", "GET", "/availabilityDomains", params={"compartmentId": compartment_id},
                                op="list availability domains"))[0] or []

    async def list_compartments(self, tenancy_id: str) -> list:
        return await self.list_all("identity", "/compartments", {"compartmentId": tenancy_id, "compartmentIdInSubtree": True,
                                                                 "accessLevel": "ACCESSIBLE", "lifecycleState": "ACTIVE",
                                                                 "limit": 100}, "list compartments")

    # networking
    async def list_vcns(self, compartment_id: str) -> list:
        return await self.list_all("core", "/vcns", {"compartmentId": compartment_id, "lifecycleState": "AVAILABLE", "limit": 100},
                                   "list VCNs")

    async def get_vcn(self, vcn_id: str) -> dict:
        return (await self.call("core", "GET", f"/vcns/{vcn_id}", op="get VCN"))[0]

    async def list_subnets(self, compartment_id: str, vcn_id: Optional[str] = None) -> list:
        return await self.list_all("core", "/subnets", {"compartmentId": compartment_id, "vcnId": vcn_id,
                                                         "lifecycleState": "AVAILABLE", "limit": 100}, "list subnets")

    async def get_subnet(self, subnet_id: str) -> dict:
        return (await self.call("core", "GET", f"/subnets/{subnet_id}", op="get subnet"))[0]

    async def get_security_list(self, sl_id: str) -> dict:
        return (await self.call("core", "GET", f"/securityLists/{sl_id}", op="get security list"))[0]

    async def get_route_table(self, rt_id: str) -> dict:
        return (await self.call("core", "GET", f"/routeTables/{rt_id}", op="get route table"))[0]

    async def get_vnic(self, vnic_id: str) -> dict:
        return (await self.call("core", "GET", f"/vnics/{vnic_id}", op="get VNIC"))[0]

    # compute
    async def list_images(self, compartment_id: str, shape: Optional[str] = None,
                          operating_system: Optional[str] = None, operating_system_version: Optional[str] = None,
                          max_pages: int = 10) -> list:
        """v9.1: EVERY platform image (Oracle Linux 7/8/9, Ubuntu 22.04/24.04, Windows … whatever the
        region offers) plus the compartment's custom images, compatible with the shape, newest
        first. `operating_system` / `operating_system_version` narrow the list (OCI filters are exact
        matches: "Oracle Linux", "Canonical Ubuntu" + "24.04")."""
        return await self.list_all("core", "/images", {"compartmentId": compartment_id, "operatingSystem": operating_system,
                                                        "operatingSystemVersion": operating_system_version, "shape": shape,
                                                        "sortBy": "TIMECREATED", "sortOrder": "DESC", "lifecycleState": "AVAILABLE",
                                                        "limit": 100}, "list images", max_pages=max_pages)

    async def get_image(self, image_id: str) -> dict:
        return (await self.call("core", "GET", f"/images/{image_id}", op="get image"))[0]

    # Marketplace / App Catalog (Partner Image Catalog): listings → resource versions → the image
    # OCID (listingResourceId). Launching one needs a subscription in the compartment, which is
    # created with the agreement signature (GET …/agreements → POST /appCatalogSubscriptions).
    async def list_app_catalog_listings(self, publisher_name: Optional[str] = None, max_pages: int = 30) -> list:
        """Every App Catalog listing visible to the tenancy (paged; display name, publisher, summary)."""
        return await self.list_all("core", "/appCatalogListings", {"publisherName": publisher_name, "limit": 100,
                                                                   "sortOrder": "DESC"}, "list app catalog listings", max_pages=max_pages)

    async def list_app_catalog_listing_versions(self, listing_id: str) -> list:
        """The listing's resource versions, newest first: {listingResourceVersion, listingResourceId (image OCID), timePublished}."""
        rows = await self.list_all("core", f"/appCatalogListings/{listing_id}/resourceVersions", {"limit": 100},
                                   "list app catalog listing versions", max_pages=3)
        return sorted(rows, key=lambda r: r.get("timePublished") or "", reverse=True)

    async def get_app_catalog_listing_version(self, listing_id: str, version: str) -> dict:
        """One resource version with its compatibleShapes / availableRegions / allowedActions."""
        return (await self.call("core", "GET", f"/appCatalogListings/{listing_id}/resourceVersions/{version}",
                                op="get app catalog listing version"))[0]

    async def get_app_catalog_agreements(self, listing_id: str, version: str) -> dict:
        """The EULA / Oracle terms links and the signature to pass to create_app_catalog_subscription."""
        return (await self.call("core", "GET", f"/appCatalogListings/{listing_id}/resourceVersions/{version}/agreements",
                                op="get app catalog agreements"))[0]

    async def list_app_catalog_subscriptions(self, compartment_id: str, listing_id: Optional[str] = None) -> list:
        """Subscriptions of the compartment: {listingId, listingResourceVersion, listingResourceId, displayName, …}."""
        return await self.list_all("core", "/appCatalogSubscriptions", {"compartmentId": compartment_id, "listingId": listing_id,
                                                                        "limit": 100}, "list app catalog subscriptions", max_pages=10)

    async def create_app_catalog_subscription(self, compartment_id: str, listing_id: str, version: str, agreements: dict) -> dict:
        """Accept the agreements (as returned by get_app_catalog_agreements) for the compartment."""
        body = {"compartmentId": compartment_id, "listingId": listing_id, "listingResourceVersion": version,
                "oracleTermsOfUseLink": agreements.get("oracleTermsOfUseLink"), "eulaLink": agreements.get("eulaLink"),
                "timeRetrieved": agreements.get("timeRetrieved"), "signature": agreements.get("signature")}
        return (await self.call("core", "POST", "/appCatalogSubscriptions", body=body, op="create app catalog subscription"))[0]

    async def list_shapes(self, compartment_id: str, availability_domain: Optional[str] = None,
                          image_id: Optional[str] = None) -> list:
        return await self.list_all("core", "/shapes", {"availabilityDomain": availability_domain, "compartmentId": compartment_id,
                                                        "imageId": image_id, "limit": 100}, "list shapes")

    async def list_instances(self, compartment_id: str, lifecycle_state: Optional[str] = "RUNNING") -> list:
        return await self.list_all("core", "/instances", {"compartmentId": compartment_id, "lifecycleState": lifecycle_state,
                                                           "limit": 100}, "list instances")

    async def list_vnic_attachments(self, compartment_id: str, instance_id: Optional[str] = None) -> list:
        return await self.list_all("core", "/vnicAttachments", {"compartmentId": compartment_id, "instanceId": instance_id,
                                                                 "limit": 100}, "list VNIC attachments")

    async def primary_ips(self, compartment_id: str, instance_id: str) -> dict:
        """{private_ip, public_ip, subnet_id, vnic_id} of the instance's primary VNIC (empty while
        the VNIC is still attaching)."""
        first = None
        for a in await self.list_vnic_attachments(compartment_id, instance_id):
            if a.get("lifecycleState") != "ATTACHED" or not a.get("vnicId"):
                continue
            v = await self.get_vnic(a["vnicId"])
            out = {"private_ip": v.get("privateIp"), "public_ip": v.get("publicIp"), "subnet_id": v.get("subnetId"),
                   "vnic_id": v.get("id")}
            if v.get("isPrimary"):
                return out
            first = first or out
        return first or {}

    async def launch_instance(self, body: dict, retry_token: str) -> dict:
        return (await self.call("core", "POST", "/instances", body=body, op="launch instance", retry_token=retry_token))[0]

    async def get_instance(self, instance_id: str) -> dict:
        return (await self.call("core", "GET", f"/instances/{instance_id}", op="get instance"))[0]

    async def terminate_instance(self, instance_id: str) -> None:
        await self.call("core", "DELETE", f"/instances/{instance_id}", params={"preserveBootVolume": False},
                        op="terminate instance")

    # network load balancer
    async def create_nlb(self, body: dict, retry_token: str) -> tuple[dict, Optional[str]]:
        data, h = await self.call("nlb", "POST", "/networkLoadBalancers", body=body, op="create network load balancer",
                                  retry_token=retry_token)
        return data or {}, h.get("opc-work-request-id")

    async def get_nlb(self, nlb_id: str) -> dict:
        return (await self.call("nlb", "GET", f"/networkLoadBalancers/{nlb_id}", op="get network load balancer"))[0]

    async def create_backend(self, nlb_id: str, backend_set: str, ip: str, port: int, retry_token: str,
                             is_offline: bool = False) -> Optional[str]:
        _, h = await self.call("nlb", "POST", f"/networkLoadBalancers/{nlb_id}/backendSets/{backend_set}/backends",
                               body=backend_body(ip, port, is_offline), op=f"add backend {ip}:{port}", retry_token=retry_token)
        return h.get("opc-work-request-id")

    async def instance_action(self, instance_id: str, action: str, retry_token: Optional[str] = None) -> dict:
        """v9.5 InstanceAction: POST /instances/{id}?action=START | SOFTSTOP | STOP (warm pool). A
        stopped VM.Standard.* instance is not billed for OCPU / memory, only for its boot volume.
        https://docs.oracle.com/en-us/iaas/api/#/en/iaas/20160918/Instance/InstanceAction"""
        if action not in ("START", "SOFTSTOP", "STOP", "SOFTRESET", "RESET"):      # v9.13.0: SOFTRESET / RESET (console restart)
            raise ValueError("action must be START, SOFTSTOP, STOP, SOFTRESET or RESET")
        d, _ = await self.call("core", "POST", f"/instances/{instance_id}", params={"action": action},
                               op=f"instance {action.lower()}", retry_token=retry_token)
        return d or {}

    async def delete_backend(self, nlb_id: str, backend_set: str, ip: str, port: int) -> Optional[str]:
        name = quote(backend_name(ip, port), safe="")
        _, h = await self.call("nlb", "DELETE", f"/networkLoadBalancers/{nlb_id}/backendSets/{backend_set}/backends/{name}",
                               op=f"remove backend {ip}:{port}")
        return h.get("opc-work-request-id")

    async def update_backend(self, nlb_id: str, backend_set: str, ip: str, port: int, *, is_drain: Optional[bool] = None,
                             is_offline: Optional[bool] = None, retry_token: Optional[str] = None) -> Optional[str]:
        """v9.4 UpdateBackend: PUT /networkLoadBalancers/{id}/backendSets/{set}/backends/{ip:port} with
        UpdateBackendDetails {isDrain, isOffline} (every field optional; weight / isBackup are left
        as they are). isDrain=true: the NLB stops sending NEW connections to the backend, existing
        ones continue until closed / timed out; isOffline=true: no traffic at all. Returns the
        opc-work-request-id. Verified against Oracle's SDK reference (UpdateBackendDetails
        attribute_map weight / isBackup / isDrain / isOffline; UpdateBackendResponse header
        opc-work-request-id) — see UPGRADE-v9.4-autoscale.md for the links."""
        body = update_backend_body(is_drain=is_drain, is_offline=is_offline)
        name = quote(backend_name(ip, port), safe="")
        _, h = await self.call("nlb", "PUT", f"/networkLoadBalancers/{nlb_id}/backendSets/{backend_set}/backends/{name}",
                               body=body, op=f"update backend {ip}:{port}", retry_token=retry_token)
        return h.get("opc-work-request-id")

    async def delete_nlb(self, nlb_id: str) -> Optional[str]:
        _, h = await self.call("nlb", "DELETE", f"/networkLoadBalancers/{nlb_id}", op="delete network load balancer")
        return h.get("opc-work-request-id")

    async def get_work_request(self, wr_id: str) -> dict:
        return (await self.call("nlb", "GET", f"/workRequests/{wr_id}", op="get work request"))[0]


def client_for(account_row, transport=None, sleep=None, interactive: bool = False) -> OciClient:
    """OciClient for a CloudAccounts row (decrypts the key; raises KeyError_ / RuntimeError).
    interactive=True (console lookups, Test, preflight): one retry and a 15 s timeout, so the
    page answers within seconds; the background jobs use the full retry budget."""
    from utils.crypto import decrypt
    secret = json.loads(decrypt(account_row.key_enc) or "{}")
    key = load_private_key(secret.get("private_key") or "", secret.get("passphrase") or None)
    creds = Credentials(account_row.tenancy_ocid, account_row.user_ocid, account_row.fingerprint, key, account_row.region)
    kw = {"max_retries": 1, "timeout": 15.0} if interactive else {}
    return OciClient(creds, transport=transport or TRANSPORT.get("t"), sleep=sleep or TRANSPORT.get("sleep"), **kw)


# test hook: tests put an httpx.MockTransport here so every client_for() uses the fake OCI
TRANSPORT: dict = {}
