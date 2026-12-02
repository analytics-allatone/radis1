"""A fake Oracle Cloud for the provisioning tests (httpx.MockTransport): identity, compute,
networking and Network Load Balancer endpoints with realistic lifecycles —
instances PROVISIONING → RUNNING, NLBs CREATING → ACTIVE, work requests ACCEPTED →
IN_PROGRESS → SUCCEEDED, a one-off 429, quota errors on demand, opc-retry-token idempotency.
Every request is checked for an OCI signature and recorded (method, path, query, JSON body)."""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qs, unquote

import httpx

COMP = "ocid1.compartment.oc1..aaaafakecompartment"
TENANCY = "ocid1.tenancy.oc1..aaaafaketenancy"
USER = "ocid1.user.oc1..aaaafakeuser"
VCN = "ocid1.vcn.oc1.ap-mumbai-1.fakevcn"
SUBNET = "ocid1.subnet.oc1.ap-mumbai-1.fakesubnetpub"
SUBNET_PRIV = "ocid1.subnet.oc1.ap-mumbai-1.fakesubnetpriv"
SL = "ocid1.securitylist.oc1.ap-mumbai-1.fakesl"
RT = "ocid1.routetable.oc1.ap-mumbai-1.fakert"
IMAGE = "ocid1.image.oc1.ap-mumbai-1.fakeol9"
AD = "Uocm:AP-MUMBAI-1-AD-1"
IMAGE_OL8 = "ocid1.image.oc1.ap-mumbai-1.fakeol8"
IMAGE_UB24 = "ocid1.image.oc1.ap-mumbai-1.fakeub24"
IMAGE_UB22 = "ocid1.image.oc1.ap-mumbai-1.fakeub22"
IMAGE_WIN = "ocid1.image.oc1.ap-mumbai-1.fakewin"
IMAGE_CUSTOM = "ocid1.image.oc1.ap-mumbai-1.fakecustom"
IMAGE_ROCKY = "ocid1.image.oc1.ap-mumbai-1.fakerocky94"
IMAGE_ROCKY_OLD = "ocid1.image.oc1.ap-mumbai-1.fakerocky93"
IMAGE_ALMA = "ocid1.image.oc1.ap-mumbai-1.fakealma9"
LISTING_ROCKY = "ocid1.appcataloglisting.oc1..rocky"
LISTING_ALMA = "ocid1.appcataloglisting.oc1..alma"
_ALL = ["VM.Standard.E4.Flex", "VM.Standard.E2.1.Micro", "VM.Standard.A1.Flex"]
IMAGES = [   # the region's platform images (+ one custom image of the compartment), as GET /images lists them
    {"id": IMAGE, "displayName": "Oracle-Linux-9.4-2024.09.30-0", "operatingSystem": "Oracle Linux", "operatingSystemVersion": "9",
     "timeCreated": "2024-10-01T00:00:00Z", "lifecycleState": "AVAILABLE", "compartmentId": None, "_shapes": _ALL},
    {"id": IMAGE + "old", "displayName": "Oracle-Linux-9.3-2024.03.01-0", "operatingSystem": "Oracle Linux", "operatingSystemVersion": "9",
     "timeCreated": "2024-03-01T00:00:00Z", "lifecycleState": "AVAILABLE", "compartmentId": None, "_shapes": _ALL},
    {"id": IMAGE_OL8, "displayName": "Oracle-Linux-8.10-2024.09.30-0", "operatingSystem": "Oracle Linux", "operatingSystemVersion": "8",
     "timeCreated": "2024-09-30T00:00:00Z", "lifecycleState": "AVAILABLE", "compartmentId": None, "_shapes": _ALL},
    {"id": IMAGE_UB24, "displayName": "Canonical-Ubuntu-24.04-2024.10.04-0", "operatingSystem": "Canonical Ubuntu", "operatingSystemVersion": "24.04",
     "timeCreated": "2024-10-04T00:00:00Z", "lifecycleState": "AVAILABLE", "compartmentId": None, "_shapes": _ALL},
    {"id": IMAGE_UB22, "displayName": "Canonical-Ubuntu-22.04-2024.10.04-0", "operatingSystem": "Canonical Ubuntu", "operatingSystemVersion": "22.04",
     "timeCreated": "2024-10-04T00:00:00Z", "lifecycleState": "AVAILABLE", "compartmentId": None, "_shapes": ["VM.Standard.E4.Flex"]},
    {"id": IMAGE_WIN, "displayName": "Windows-Server-2022-Standard-Edition-VM-2024.09.10-0", "operatingSystem": "Windows",
     "operatingSystemVersion": "Server 2022 Standard", "timeCreated": "2024-09-10T00:00:00Z", "lifecycleState": "AVAILABLE", "compartmentId": None, "_shapes": _ALL},
    {"id": IMAGE_CUSTOM, "displayName": "waf-golden-2024", "operatingSystem": "Oracle Linux", "operatingSystemVersion": "9",
     "timeCreated": "2024-11-01T00:00:00Z", "lifecycleState": "AVAILABLE", "compartmentId": COMP, "_shapes": _ALL},
]
LISTINGS = {   # the App Catalog: two CentOS-family listings among others
    "ocid1.appcataloglisting.oc1..nginxplus": {"name": "NGINX Plus", "publisher": "F5", "summary": "lb", "versions": []},
    LISTING_ROCKY: {"name": "Rocky Linux 9", "publisher": "Rocky Enterprise Software Foundation", "summary": "Rocky Linux 9 official image",
                    "versions": [{"version": "9.4-2024.09.30", "image": IMAGE_ROCKY, "published": "2024-09-30T00:00:00Z", "shapes": _ALL},
                                 {"version": "9.3-2024.03.01", "image": IMAGE_ROCKY_OLD, "published": "2024-03-01T00:00:00Z", "shapes": ["VM.Standard.E2.1.Micro"]}]},
    LISTING_ALMA: {"name": "AlmaLinux OS 9", "publisher": "AlmaLinux OS Foundation", "summary": "AlmaLinux 9",
                   "versions": [{"version": "9.4-20240805", "image": IMAGE_ALMA, "published": "2024-08-05T00:00:00Z", "shapes": _ALL}]},
    "ocid1.appcataloglisting.oc1..winthing": {"name": "CentOS Windows Tools", "publisher": "x", "summary": "", "versions": []},
}
EXISTING = "ocid1.instance.oc1.ap-mumbai-1.existinggw"


class FakeOci:
    def __init__(self):
        self.log: list[dict] = []
        self.calls: dict[str, int] = {}
        self.throttle_once = {"launch"}          # first launch answers 429
        self.quota = False                       # launch → 400 LimitExceeded
        self.polls_to_running = 2
        self.polls_to_active = 2
        self.ingress = [{"protocol": "6", "source": "0.0.0.0/0", "tcpOptions": {"destinationPortRange": {"min": 80, "max": 80}}},
                        {"protocol": "6", "source": "0.0.0.0/0", "tcpOptions": {"destinationPortRange": {"min": 443, "max": 443}}},
                        {"protocol": "6", "source": "0.0.0.0/0", "tcpOptions": {"destinationPortRange": {"min": 22, "max": 22}}}]
        self.egress = [{"protocol": "all", "destination": "0.0.0.0/0"}]
        self.instances: dict[str, dict] = {EXISTING: {"id": EXISTING, "displayName": "waf-existing", "lifecycleState": "RUNNING",
                                                      "shape": "VM.Standard.E4.Flex", "availabilityDomain": AD,
                                                      "compartmentId": COMP, "freeformTags": {}, "_polls": 99,
                                                      "_ip": "192.168.1.38", "_pub": None}}
        self.tokens: dict[str, str] = {}
        self.subscriptions: list[dict] = []     # App Catalog subscriptions created through the fake
        self.catalog_forbidden = False           # no "read app-catalog-listing" policy
        self.nlbs: dict[str, dict] = {}
        self.fail_wr_ops: set = set()            # work request operation types that end FAILED
        self.wrs: dict[str, dict] = {}
        self.n = 0

    # ── helpers ──
    def _id(self, kind):
        self.n += 1
        return f"ocid1.{kind}.oc1.ap-mumbai-1.fake{self.n:04d}"

    def _wr(self, op):
        w = self._id("nlbworkrequest")
        self.wrs[w] = {"id": w, "operationType": op, "status": "ACCEPTED", "percentComplete": 0, "_polls": 0}
        return w

    def requests(self, method=None, path_re=None):
        return [r for r in self.log if (method is None or r["method"] == method) and (path_re is None or re.search(path_re, r["path"]))]

    @staticmethod
    def err(status, code, msg):
        return httpx.Response(status, json={"code": code, "message": msg}, headers={"opc-request-id": f"fake-{code}"})

    # ── the transport ──
    def handler(self, req: httpx.Request) -> httpx.Response:
        auth = req.headers.get("authorization", "")
        assert auth.startswith('Signature version="1"') and 'algorithm="rsa-sha256"' in auth, auth
        if req.method in ("POST", "PUT"):
            assert req.headers.get("x-content-sha256") and req.headers.get("content-length") is not None
            assert "x-content-sha256" in auth
        body = json.loads(req.content) if req.content else None
        path = req.url.path
        q = {k: v[0] for k, v in parse_qs(req.url.query.decode() if isinstance(req.url.query, bytes) else req.url.query).items()}
        self.log.append({"method": req.method, "path": path, "raw": req.url.raw_path.decode(), "query": q, "body": body, "host": req.url.host,
                         "retry_token": req.headers.get("opc-retry-token")})
        m, p = req.method, path
        if req.url.host.startswith("identity."):
            if m == "GET" and p.startswith("/20160918/users/"):
                return httpx.Response(200, json={"id": USER, "name": "guardlynx-api", "lifecycleState": "ACTIVE"})
            if m == "GET" and p == "/20160918/availabilityDomains":
                return httpx.Response(200, json=[{"name": AD, "id": "ocid1.availabilitydomain.oc1..ad1", "compartmentId": TENANCY}])
        if req.url.host.startswith("iaas."):
            return self.core(m, p, q, body, req)
        if req.url.host.startswith("network-load-balancer-api."):
            return self.nlb(m, p, q, body, req)
        return self.err(404, "NotAuthorizedOrNotFound", f"no fake for {m} {req.url}")

    def core(self, m, p, q, body, req):
        P = "/20160918"
        if m == "GET" and p == f"{P}/vcns":
            return httpx.Response(200, json=[{"id": VCN, "displayName": "prod-vcn", "cidrBlocks": ["192.168.1.0/24"],
                                              "cidrBlock": "192.168.1.0/24", "lifecycleState": "AVAILABLE"}])
        if m == "GET" and p == f"{P}/vcns/{VCN}":
            return httpx.Response(200, json={"id": VCN, "displayName": "prod-vcn", "cidrBlocks": ["192.168.1.0/24"]})
        subnets = {SUBNET: {"id": SUBNET, "displayName": "waf-public", "cidrBlock": "192.168.1.0/26", "vcnId": VCN,
                            "prohibitPublicIpOnVnic": False, "securityListIds": [SL], "routeTableId": RT, "lifecycleState": "AVAILABLE"},
                   SUBNET_PRIV: {"id": SUBNET_PRIV, "displayName": "app-private", "cidrBlock": "192.168.1.64/26", "vcnId": VCN,
                                 "prohibitPublicIpOnVnic": True, "securityListIds": [SL], "routeTableId": RT, "lifecycleState": "AVAILABLE"}}
        if m == "GET" and p == f"{P}/subnets":
            return httpx.Response(200, json=list(subnets.values()), headers={})
        if m == "GET" and p.startswith(f"{P}/subnets/"):
            s = subnets.get(p.rsplit("/", 1)[1])
            return httpx.Response(200, json=s) if s else self.err(404, "NotAuthorizedOrNotFound", "subnet not found")
        if m == "GET" and p == f"{P}/securityLists/{SL}":
            return httpx.Response(200, json={"id": SL, "displayName": "Default Security List", "ingressSecurityRules": self.ingress,
                                             "egressSecurityRules": self.egress})
        if m == "GET" and p == f"{P}/routeTables/{RT}":
            return httpx.Response(200, json={"id": RT, "displayName": "Default Route Table", "routeRules": [
                {"destination": "0.0.0.0/0", "destinationType": "CIDR_BLOCK", "networkEntityId": "ocid1.internetgateway.oc1..ig"}]})
        if m == "GET" and p == f"{P}/images":
            rows = [i for i in IMAGES if (not q.get("operatingSystem") or i["operatingSystem"] == q["operatingSystem"])
                    and (not q.get("operatingSystemVersion") or i["operatingSystemVersion"] == q["operatingSystemVersion"])
                    and (not q.get("shape") or q["shape"] in i["_shapes"])]
            rows = [{k: v for k, v in i.items() if not k.startswith("_")} for i in rows]
            # two pages, like the real catalogue
            if q.get("page") == "p2":
                return httpx.Response(200, json=rows[3:], headers={})
            return httpx.Response(200, json=rows[:3], headers={"opc-next-page": "p2"} if len(rows) > 3 else {})
        if m == "GET" and p.startswith(f"{P}/images/"):
            iid = p.rsplit("/", 1)[1]
            img = next((i for i in IMAGES if i["id"] == iid), None)
            if img:
                return httpx.Response(200, json={k: v for k, v in img.items() if not k.startswith("_")})
            return self.err(404, "NotAuthorizedOrNotFound", "image not found or not authorized")
        # ── App Catalog (Marketplace) ──
        if m == "GET" and p == f"{P}/appCatalogListings":
            if self.catalog_forbidden:
                return self.err(404, "NotAuthorizedOrNotFound", "Authorization failed or requested resource not found")
            rows = [{"listingId": lid, "displayName": x["name"], "publisherName": x["publisher"], "summary": x["summary"]}
                    for lid, x in LISTINGS.items()]
            if q.get("page") == "c2":
                return httpx.Response(200, json=rows[2:])
            return httpx.Response(200, json=rows[:2], headers={"opc-next-page": "c2"})
        mm = re.match(rf"{P}/appCatalogListings/([^/]+)/resourceVersions$", p)
        if m == "GET" and mm:
            lst = LISTINGS.get(mm.group(1))
            if not lst:
                return self.err(404, "NotAuthorizedOrNotFound", "listing not found")
            return httpx.Response(200, json=[{"listingId": mm.group(1), "listingResourceVersion": v["version"], "listingResourceId": v["image"],
                                              "timePublished": v["published"]} for v in lst["versions"]])
        mm = re.match(rf"{P}/appCatalogListings/([^/]+)/resourceVersions/([^/]+)/agreements$", p)
        if m == "GET" and mm:
            return httpx.Response(200, json={"listingId": mm.group(1), "listingResourceVersion": unquote(mm.group(2)),
                                             "oracleTermsOfUseLink": "https://example.invalid/oracle-tou", "eulaLink": "https://example.invalid/eula",
                                             "timeRetrieved": "2026-11-04T10:00:00.000Z", "signature": "sig-" + unquote(mm.group(2))})
        mm = re.match(rf"{P}/appCatalogListings/([^/]+)/resourceVersions/([^/]+)$", p)
        if m == "GET" and mm:
            lst = LISTINGS.get(mm.group(1))
            v = next((x for x in (lst or {}).get("versions", []) if x["version"] == unquote(mm.group(2))), None)
            if not v:
                return self.err(404, "NotAuthorizedOrNotFound", "version not found")
            return httpx.Response(200, json={"listingId": mm.group(1), "listingResourceVersion": v["version"], "listingResourceId": v["image"],
                                             "timePublished": v["published"], "compatibleShapes": v["shapes"], "availableRegions": ["ap-mumbai-1"],
                                             "allowedActions": ["SNAPSHOT"]})
        if m == "GET" and p == f"{P}/appCatalogSubscriptions":
            return httpx.Response(200, json=[x for x in self.subscriptions if x["compartmentId"] == q.get("compartmentId")
                                             and (not q.get("listingId") or x["listingId"] == q["listingId"])])
        if m == "POST" and p == f"{P}/appCatalogSubscriptions":
            self.calls["subscribe"] = self.calls.get("subscribe", 0) + 1
            lst = LISTINGS.get(body.get("listingId"))
            v = next((x for x in (lst or {}).get("versions", []) if x["version"] == body.get("listingResourceVersion")), None)
            if not v or body.get("signature") != "sig-" + v["version"] or not body.get("eulaLink") or not body.get("timeRetrieved"):
                return self.err(400, "InvalidParameter", "signature / agreements missing or wrong")
            row = {"listingId": body["listingId"], "listingResourceVersion": v["version"], "listingResourceId": v["image"],
                   "displayName": lst["name"], "publisherName": lst["publisher"], "compartmentId": body["compartmentId"],
                   "timeCreated": "2026-11-04T10:00:01.000Z"}
            self.subscriptions.append(row)
            return httpx.Response(200, json=row)
        if m == "GET" and p == f"{P}/shapes":
            return httpx.Response(200, json=[{"shape": "VM.Standard.E4.Flex", "isFlexible": True, "ocpuOptions": {"min": 1, "max": 64},
                                              "memoryOptions": {"minInGBs": 1, "maxInGBs": 1024}, "processorDescription": "AMD EPYC"},
                                             {"shape": "VM.Standard.E2.1.Micro", "isFlexible": False, "ocpus": 1, "memoryInGBs": 1}])
        if m == "GET" and p == f"{P}/instances":
            return httpx.Response(200, json=[self._pub(i) for i in self.instances.values()
                                             if not q.get("lifecycleState") or i["lifecycleState"] == q["lifecycleState"]])
        if m == "POST" and p == f"{P}/instances":
            self.calls["launch"] = self.calls.get("launch", 0) + 1
            if "launch" in self.throttle_once:
                self.throttle_once.discard("launch")
                return httpx.Response(429, json={"code": "TooManyRequests", "message": "Too many requests for the tenancy"},
                                      headers={"retry-after": "1"})
            if self.quota:
                return self.err(400, "LimitExceeded", "The following service limits were exceeded: standard-e4-core-count. "
                                                      "Request a service limit increase from the service limits page in the console.")
            tok = req.headers.get("opc-retry-token")
            if tok in self.tokens:
                return httpx.Response(200, json=self._pub(self.instances[self.tokens[tok]]))
            iid = self._id("instance")
            ip = f"192.168.1.{10 + len(self.instances)}"
            self.instances[iid] = {"id": iid, "displayName": body["displayName"], "lifecycleState": "PROVISIONING",
                                   "shape": body["shape"], "availabilityDomain": body["availabilityDomain"], "compartmentId": COMP,
                                   "freeformTags": body.get("freeformTags") or {}, "_polls": 0, "_ip": ip, "_pub": f"140.238.0.{len(self.instances)}",
                                   "_body": body}
            self.tokens[tok] = iid
            return httpx.Response(200, json=self._pub(self.instances[iid]))
        if p.startswith(f"{P}/instances/"):
            iid = p.rsplit("/", 1)[1]
            i = self.instances.get(iid)
            if not i:
                return self.err(404, "NotAuthorizedOrNotFound", "instance not found")
            if m == "GET":
                i["_polls"] += 1
                if i["lifecycleState"] in ("PROVISIONING", "STARTING") and i["_polls"] >= self.polls_to_running:
                    i["lifecycleState"] = "RUNNING"
                if i["lifecycleState"] == "STOPPING" and i["_polls"] >= self.polls_to_running:
                    i["lifecycleState"] = "STOPPED"
                return httpx.Response(200, json=self._pub(i))
            if m == "POST":                     # v9.5 InstanceAction (warm pool)
                act = q.get("action")
                self.calls[f"action:{act}"] = self.calls.get(f"action:{act}", 0) + 1
                if act == "START" and i["lifecycleState"] in ("STOPPED", "STOPPING"):
                    i["lifecycleState"], i["_polls"] = "STARTING", 0
                elif act in ("SOFTSTOP", "STOP") and i["lifecycleState"] in ("RUNNING", "STARTING"):
                    i["lifecycleState"], i["_polls"] = "STOPPING", 0
                elif act not in ("START", "SOFTSTOP", "STOP"):
                    return self.err(400, "InvalidParameter", f"unknown action {act}")
                return httpx.Response(200, json=self._pub(i))
            if m == "DELETE":
                assert q.get("preserveBootVolume") == "false"
                i["lifecycleState"] = "TERMINATING"
                return httpx.Response(204)
        if m == "GET" and p == f"{P}/vnicAttachments":
            out = [{"id": f"att-{iid}", "instanceId": iid, "vnicId": f"vnic-{iid}", "lifecycleState": "ATTACHED"}
                   for iid, i in self.instances.items() if i["lifecycleState"] == "RUNNING"
                   and (not q.get("instanceId") or q["instanceId"] == iid)]
            return httpx.Response(200, json=out)
        if m == "GET" and p.startswith(f"{P}/vnics/vnic-"):
            i = self.instances[p.rsplit("/", 1)[1][5:]]
            return httpx.Response(200, json={"id": f"vnic-{i['id']}", "isPrimary": True, "privateIp": i["_ip"], "publicIp": i["_pub"],
                                             "subnetId": SUBNET})
        return self.err(404, "NotAuthorizedOrNotFound", f"no fake for {m} {p}")

    @staticmethod
    def _pub(i):
        return {k: v for k, v in i.items() if not k.startswith("_")}

    def nlb(self, m, p, q, body, req):
        P = "/20200501"
        if m == "POST" and p == f"{P}/networkLoadBalancers":
            nid = self._id("networkloadbalancer")
            self.nlbs[nid] = {"id": nid, "displayName": body["displayName"], "lifecycleState": "CREATING", "_polls": 0,
                              "ipAddresses": [{"ipAddress": "192.168.1.60", "isPublic": False},
                                              {"ipAddress": "158.101.20.30", "isPublic": True}],
                              "backendSets": {k: {"backends": [dict(b, name=f"{b['ipAddress']}:{b['port']}") for b in v["backends"]]}
                                              for k, v in body["backendSets"].items()}, "_body": body}
            return httpx.Response(200, json=self._pub(self.nlbs[nid]), headers={"opc-work-request-id": self._wr("CREATE_NETWORK_LOAD_BALANCER")})
        mm = re.match(rf"{P}/networkLoadBalancers/([^/]+)(/backendSets/([^/]+)/backends(/([^/]+))?)?$", p)
        if mm:
            n = self.nlbs.get(mm.group(1))
            if not n or n["lifecycleState"] == "DELETED":
                return self.err(404, "NotAuthorizedOrNotFound", "nlb not found")
            if mm.group(2) is None:
                if m == "GET":
                    n["_polls"] += 1
                    if n["lifecycleState"] in ("CREATING", "UPDATING") and n["_polls"] >= self.polls_to_active:
                        n["lifecycleState"] = "ACTIVE"
                    if n["lifecycleState"] == "DELETING" and n["_polls"] >= 1:
                        n["lifecycleState"] = "DELETED"
                    return httpx.Response(200, json=self._pub(n))
                if m == "DELETE":
                    n["lifecycleState"], n["_polls"] = "DELETING", 0
                    return httpx.Response(204, headers={"opc-work-request-id": self._wr("DELETE_NETWORK_LOAD_BALANCER")})
            bs = n["backendSets"][mm.group(3)]
            if n["lifecycleState"] != "ACTIVE":
                return self.err(409, "IncorrectState", "the network load balancer is updating")
            if m == "POST":
                assert set(body) <= {"ipAddress", "port", "weight", "isOffline", "isDrain", "isBackup", "name"}, body
                bs["backends"].append(dict(body, name=f"{body['ipAddress']}:{body['port']}"))
                return httpx.Response(204, headers={"opc-work-request-id": self._wr("CREATE_BACKEND")})
            if m == "PUT" and mm.group(5):          # v9.4 UpdateBackend (isDrain / isOffline / weight / isBackup)
                name = unquote(mm.group(5))
                b = next((b for b in bs["backends"] if b["name"] == name), None)
                if b is None:
                    return self.err(404, "NotAuthorizedOrNotFound", "backend not found")
                assert set(body) <= {"weight", "isBackup", "isDrain", "isOffline"}, body
                b.update(body)
                return httpx.Response(204, headers={"opc-work-request-id": self._wr("UPDATE_BACKEND")})
            if m == "DELETE":
                name = unquote(mm.group(5))
                if not any(b["name"] == name for b in bs["backends"]):
                    return self.err(404, "NotAuthorizedOrNotFound", "backend not found")
                bs["backends"] = [b for b in bs["backends"] if b["name"] != name]
                return httpx.Response(204, headers={"opc-work-request-id": self._wr("DELETE_BACKEND")})
        mm = re.match(rf"{P}/workRequests/([^/]+)$", p)
        if mm and m == "GET":
            w = self.wrs[mm.group(1)]
            w["_polls"] += 1
            w["status"], w["percentComplete"] = (("IN_PROGRESS", 50) if w["_polls"] == 1 else ("SUCCEEDED", 100))
            if w["status"] == "SUCCEEDED" and w["operationType"] in self.fail_wr_ops:
                w["status"] = "FAILED"            # v9.4: a work request that fails (e.g. UPDATE_BACKEND)
            return httpx.Response(200, json=self._pub(w))
        return self.err(404, "NotAuthorizedOrNotFound", f"no fake for {m} {p}")

    def transport(self):
        return httpx.MockTransport(self.handler)
