"""Fake cloud providers for the cloud monitoring tests (httpx.MockTransport): every request is checked for the
right signature / token, logged, and answered with realistic shapes — paging, a one-off 429, permission errors
on demand. No real cloud is reached anywhere in the suite.

    FakeOciMon   identity + core (instances / volumes / security lists / NSGs), object storage, LB / NLB, database
                 (Autonomous + DB systems), MySQL, OKE, Functions, Queue, Cache, Monitoring summarizeMetricsData
                 (MQL parsed for namespace / metric), Audit, Cloud Guard, Usage API, Logging search
    FakeAws      STS / EC2 / RDS / ELBv2 / S3 / Lambda / CloudWatch / CloudTrail / GuardDuty / Security Hub / CE /
                 CloudWatch Logs (flow logs + RDS log files)
    FakeAzure    OAuth2 token, ARM subscriptions / resources / VMs, Monitor metrics, Activity Log, Cost Management,
                 Log Analytics
    FakeGcp      OAuth2 token (JWT checked), Compute instances / disks, Cloud Monitoring timeSeries:list, Logging
                 entries:list, Cloud SQL
    FakeLinode   profile / account / instances / stats / volumes / nodebalancers / databases / lke / firewalls /
                 events / account/transfer / invoices
"""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs

import httpx

from tests import fake_oci as F

COMP = F.COMP
TENANCY = F.TENANCY
USER = F.USER
INST1 = "ocid1.instance.oc1.ap-mumbai-1.erpapp01"
INST2 = "ocid1.instance.oc1.ap-mumbai-1.batch07"
VOL1 = "ocid1.volume.oc1.ap-mumbai-1.vol1"
VOL2 = "ocid1.volume.oc1.ap-mumbai-1.vol2unattached"
ADB = "ocid1.autonomousdatabase.oc1.ap-mumbai-1.erpadb"
LB1 = "ocid1.loadbalancer.oc1.ap-mumbai-1.erplb"
NLB1 = "ocid1.networkloadbalancer.oc1.ap-mumbai-1.wafnlb"
QUEUE = "ocid1.queue.oc1.ap-mumbai-1.orders"
OKE = "ocid1.cluster.oc1.ap-mumbai-1.okeprod"
FN = "ocid1.fnfunc.oc1.ap-mumbai-1.invoicefn"
REDIS = "ocid1.rediscluster.oc1.ap-mumbai-1.sessioncache"
NS = "tenancyns"


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _q(req) -> dict:
    raw = req.url.query.decode() if isinstance(req.url.query, bytes) else req.url.query
    return {k: v[0] for k, v in parse_qs(raw).items()}


class FakeOciMon:
    def __init__(self):
        self.base = F.FakeOci()
        self.base.instances = {INST1: {"id": INST1, "lifecycleState": "RUNNING", "_ip": "10.0.1.21", "_pub": "161.118.171.14"},
                               INST2: {"id": INST2, "lifecycleState": "RUNNING", "_ip": "10.0.1.22", "_pub": None}}
        self.log: list[dict] = []
        self.throttle_once = set()        # {"monitoring"} → first summarize answers 429
        self.forbid = set()               # {"usage", "audit", "objectstorage"} → 404 NotAuthorizedOrNotFound
        self.instance_state = {INST1: "RUNNING", INST2: "RUNNING"}
        self.cpu = {INST1: 91.0, INST2: 3.0}
        self.audit_extra: list[dict] = []
        self.adb_lag = 2
        self.bucket_public = True
        self.n = 0

    def transport(self):
        return httpx.MockTransport(self.handler)

    def requests(self, path_re=None):
        return [r for r in self.log if path_re is None or re.search(path_re, r["path"])]

    def handler(self, req: httpx.Request) -> httpx.Response:
        auth = req.headers.get("authorization", "")
        assert auth.startswith('Signature version="1"') and 'algorithm="rsa-sha256"' in auth, auth
        host, p, m = req.url.host, req.url.path, req.method
        q = _q(req)
        body = json.loads(req.content) if req.content else None
        self.log.append({"host": host, "method": m, "path": p, "query": q, "body": body})
        now = datetime.now(timezone.utc)
        if host.startswith("identity.") or (host.startswith("iaas.") and p.startswith("/20160918/") and not self._mine(p)):
            return self.base.handler(req)
        if host.startswith("iaas.") and p.startswith("/20160918/"):
            return self.core(m, p, q)
        if host.startswith("iaas.") and p.startswith("/20170115/"):
            if p == "/20170115/loadBalancers":
                return httpx.Response(200, json=[{"id": LB1, "displayName": "erp-lb", "lifecycleState": "ACTIVE", "shapeName": "flexible", "isPrivate": False,
                                                  "ipAddresses": [{"ipAddress": "161.118.171.9", "isPublic": True}], "freeformTags": {"app": "erp"}}])
            if p == f"/20170115/loadBalancers/{LB1}/health":
                return httpx.Response(200, json={"status": "WARNING", "totalBackendSetCount": 2, "criticalStateBackendSetNamesCount": 0, "warningStateBackendSetNamesCount": 1,
                                                 "okStateBackendSetNamesCount": 1})
        if host.startswith("network-load-balancer-api."):
            if p == "/20200501/networkLoadBalancers":
                return httpx.Response(200, json=[{"id": NLB1, "displayName": "waf-nlb", "lifecycleState": "ACTIVE", "isPrivate": False,
                                                  "ipAddresses": [{"ipAddress": "161.118.171.3", "isPublic": True}], "freeformTags": {}}])
        if host.startswith("objectstorage."):
            if "objectstorage" in self.forbid:
                return F.FakeOci.err(404, "NotAuthorizedOrNotFound", "Authorization failed or requested resource not found.")
            if p == "/n":
                return httpx.Response(200, json=NS)
            if p == f"/n/{NS}/b":
                return httpx.Response(200, json=[{"name": "reports-bucket", "timeCreated": "2025-01-01T00:00:00Z", "freeformTags": {"app": "reports"}},
                                                 {"name": "backups", "timeCreated": "2025-01-01T00:00:00Z"}])
            if p == f"/n/{NS}/b/reports-bucket":
                return httpx.Response(200, json={"name": "reports-bucket", "publicAccessType": "ObjectRead" if self.bucket_public else "NoPublicAccess"})
            if p == f"/n/{NS}/b/backups":
                return httpx.Response(200, json={"name": "backups", "publicAccessType": "NoPublicAccess"})
        if host.startswith("database."):
            if p == "/20160918/autonomousDatabases":
                return httpx.Response(200, json=[{"id": ADB, "dbName": "erpadb", "displayName": "erp-adb", "lifecycleState": "AVAILABLE", "dbVersion": "19c", "dbWorkload": "OLTP",
                                                  "cpuCoreCount": 2, "dataStorageSizeInTBs": 1, "isDataGuardEnabled": True, "role": "PRIMARY",
                                                  "standbyDb": {"lagTimeInSeconds": self.adb_lag, "lifecycleState": "AVAILABLE"}, "connectionStrings": {"high": "adb.ap-mumbai-1.oraclecloud.com"},
                                                  "isAutoScalingEnabled": True, "freeformTags": {"env": "prod"}}])
            if p == "/20160918/autonomousDatabaseBackups":
                return httpx.Response(200, json=[{"id": "bk1", "lifecycleState": "ACTIVE", "timeEnded": _iso(now - timedelta(hours=5))}])
            if p == "/20160918/dbSystems":
                return httpx.Response(200, json=[])
        if host.startswith("mysql."):
            if p == "/20190415/dbSystems":
                return httpx.Response(200, json=[{"id": "ocid1.mysqldbsystem.oc1.ap-mumbai-1.billing", "displayName": "billing-mysql", "lifecycleState": "ACTIVE", "mysqlVersion": "8.0.39",
                                                  "shapeName": "MySQL.VM.Standard.E4.2.32GB", "dataStorageSizeInGBs": 100, "isHighlyAvailable": True,
                                                  "endpoints": [{"hostname": "billing.mysql.ap-mumbai-1.oci.oraclecloud.com", "port": 3306}]}])
        if host.startswith("containerengine."):
            if p == "/20180222/clusters":
                return httpx.Response(200, json=[{"id": OKE, "name": "oke-prod", "lifecycleState": "ACTIVE", "kubernetesVersion": "v1.30.1"}])
            if p == "/20180222/nodePools":
                return httpx.Response(200, json=[{"id": "np1", "nodeConfigDetails": {"size": 3}}])
        if host.startswith("functions."):
            if p == "/20181201/applications":
                return httpx.Response(200, json=[{"id": "app1", "displayName": "erp"}])
            if p == "/20181201/functions":
                return httpx.Response(200, json=[{"id": FN, "displayName": "invoice-fn", "lifecycleState": "ACTIVE", "memoryInMBs": 256, "timeoutInSeconds": 30}])
        if host.startswith("messaging."):
            if p == "/20210201/queues":
                return httpx.Response(200, json={"items": [{"id": QUEUE, "displayName": "orders-queue", "lifecycleState": "ACTIVE", "deadLetterQueueDeliveryCount": 3, "retentionInSeconds": 86400}]})
        if host.startswith("redis."):
            if p == "/20220315/redisClusters":
                return httpx.Response(200, json={"items": [{"id": REDIS, "displayName": "session-cache", "lifecycleState": "ACTIVE", "softwareVersion": "V7_0_5", "nodeCount": 1,
                                                            "nodeMemoryInGBs": 8, "primaryFqdn": "session-cache.redis.ap-mumbai-1.oci.oraclecloud.com"}]})
        if host.startswith("cloudguard-cp-api."):
            if p == "/20200131/problems":
                return httpx.Response(200, json={"items": [{"id": "ocid1.cloudguardproblem.oc1..p1", "riskLevel": "HIGH", "detectorRuleId": "BUCKET_PUBLIC", "resourceName": "reports-bucket",
                                                            "resourceType": "Bucket", "lifecycleDetail": "OPEN", "timeFirstDetected": _iso(now - timedelta(hours=6)),
                                                            "timeLastDetected": _iso(now), "labels": ["ObjectStorage"], "description": "Bucket is publicly accessible", "region": "ap-mumbai-1"}]})
        if host.startswith("telemetry."):
            if "monitoring" in self.throttle_once:
                self.throttle_once.discard("monitoring")
                return httpx.Response(429, json={"code": "TooManyRequests", "message": "slow down"}, headers={"retry-after": "0"})
            return self.monitoring(body, q)
        if host.startswith("audit."):
            if "audit" in self.forbid:
                return F.FakeOci.err(404, "NotAuthorizedOrNotFound", "no audit policy")
            assert q.get("startTime", "").endswith(":00Z") and q.get("endTime", "").endswith(":00Z"), q      # minute granularity
            if q.get("page") == "a2":
                return httpx.Response(200, json=self.audit_extra)
            evs = [{"eventId": "ev-updateshape-1", "eventTime": _iso(now - timedelta(minutes=30)), "eventType": "com.oraclecloud.computeapi.updateinstance", "source": "ComputeApi",
                    "data": {"eventName": "UpdateInstance", "resourceName": "erp-app-01", "resourceId": INST1, "compartmentName": "prod",
                             "identity": {"principalName": "naresh@allatone.in", "ipAddress": "203.0.113.50"}, "request": {"action": "PUT", "path": f"/20160918/instances/{INST1}"},
                             "response": {"status": "200"}}},
                   {"eventId": "ev-policy-1", "eventTime": _iso(now - timedelta(minutes=20)), "eventType": "com.oraclecloud.identitycontrolplane.updatepolicy", "source": "IdentityControlPlane",
                    "data": {"eventName": "UpdatePolicy", "resourceName": "guardlynx-provisioner", "identity": {"principalName": "naresh@allatone.in", "ipAddress": "203.0.113.50"},
                             "request": {"action": "PUT", "path": "/20160918/policies/x"}, "response": {"status": "200"}}},
                   {"eventId": "ev-list-1", "eventTime": _iso(now - timedelta(minutes=10)), "eventType": "com.oraclecloud.computeapi.listinstances", "source": "ComputeApi",
                    "data": {"eventName": "ListInstances", "identity": {"principalName": "guardlynx-api"}, "request": {"action": "GET"}, "response": {"status": "200"}}}]
            return httpx.Response(200, json=evs, headers={"opc-next-page": "a2"} if self.audit_extra and q.get("page") != "a2" else {})
        if host.startswith("usageapi."):
            if "usage" in self.forbid:
                return F.FakeOci.err(404, "NotAuthorizedOrNotFound", "no usage-reports policy")
            assert body["tenantId"] == TENANCY and body["granularity"] == "DAILY" and body["queryType"] == "COST", body
            items = []
            start = datetime.fromisoformat(body["timeUsageStarted"].replace("Z", "+00:00")).date()
            end = datetime.fromisoformat(body["timeUsageEnded"].replace("Z", "+00:00")).date()
            d = start
            while d < end:
                for svc, amt, rid in (("Compute", 1200.0 + (10.0 if d >= now.date() - timedelta(days=3) else 0), INST1), ("Object Storage", 300.0, ""), ("Database", 900.0, ADB)):
                    items.append({"timeUsageStarted": f"{d.isoformat()}T00:00:00Z", "service": svc, "region": "ap-mumbai-1", "resourceId": rid, "computedAmount": amt, "currency": "INR"})
                d += timedelta(days=1)
            return httpx.Response(200, json={"items": items})
        if host.startswith("loggingsearch."):
            assert body["searchQuery"] and body["timeStart"] and body["timeEnd"]
            lines = []
            if "flow" in body["searchQuery"] or "vcn" in body["searchQuery"].lower():
                for i, (src, dst, port, act, b) in enumerate((("10.0.1.21", "10.0.2.31", 1521, "ACCEPT", 61000000), ("198.51.100.7", "161.118.171.3", 22, "REJECT", 0),
                                                              ("198.51.100.7", "161.118.171.3", 3389, "REJECT", 0), ("10.0.2.31", "203.0.113.9", 443, "ACCEPT", 2400000),
                                                              ("10.0.1.21", "10.0.3.5", 6379, "ACCEPT", 12000000))):
                    lines.append({"data": {"datetime": int((now - timedelta(minutes=2 + i)).timestamp() * 1000), "logContent": {"data": {
                        "sourceAddress": src, "destinationAddress": dst, "sourcePort": 40000 + i, "destinationPort": port, "protocol": 6, "action": act, "bytesOut": b,
                        "packets": b // 1400 + 1, "startTime": int((now - timedelta(minutes=2 + i)).timestamp())}, "oracle": {"vnicsubnetocid": F.SUBNET, "vcnocid": F.VCN}}}})
            else:
                for i, msg in enumerate(("ORA-00060: deadlock detected while waiting for resource", "checkpoint complete", "FATAL: remaining connection slots are reserved")):
                    lines.append({"data": {"datetime": int((now - timedelta(minutes=i)).timestamp() * 1000), "logContent": {"data": {"message": msg, "level": "ERROR" if "ORA-" in msg or "FATAL" in msg else "INFO"}}}})
            return httpx.Response(200, json={"results": lines})
        return F.FakeOci.err(404, "NotAuthorizedOrNotFound", f"no fake for {m} {req.url}")

    @staticmethod
    def _mine(p: str) -> bool:
        return p in ("/20160918/instances", "/20160918/volumes", "/20160918/volumeAttachments", "/20160918/securityLists", "/20160918/networkSecurityGroups")

    def core(self, m, p, q):
        if p == "/20160918/instances":
            rows = [{"id": INST1, "displayName": "erp-app-01", "lifecycleState": self.instance_state[INST1], "shape": "VM.Standard.E4.Flex", "shapeConfig": {"ocpus": 4, "memoryInGBs": 32},
                     "availabilityDomain": F.AD, "freeformTags": {"env": "prod", "app": "erp"}, "timeCreated": "2025-02-01T00:00:00Z"},
                    {"id": INST2, "displayName": "batch-7", "lifecycleState": self.instance_state[INST2], "shape": "VM.Standard.E2.1.Micro",
                     "availabilityDomain": F.AD, "freeformTags": {"team": "data"}, "timeCreated": "2025-03-01T00:00:00Z"}]
            # two pages
            if q.get("page") == "i2":
                return httpx.Response(200, json=rows[1:])
            return httpx.Response(200, json=rows[:1], headers={"opc-next-page": "i2"})
        if p == "/20160918/volumes":
            return httpx.Response(200, json=[{"id": VOL1, "displayName": "erp-data", "lifecycleState": "AVAILABLE", "sizeInGBs": 200, "vpusPerGB": 10},
                                             {"id": VOL2, "displayName": "old-data", "lifecycleState": "AVAILABLE", "sizeInGBs": 500, "vpusPerGB": 0}])
        if p == "/20160918/volumeAttachments":
            return httpx.Response(200, json=[{"volumeId": VOL1, "instanceId": INST1, "lifecycleState": "ATTACHED"}])
        if p == "/20160918/securityLists":
            return httpx.Response(200, json=[{"id": F.SL, "displayName": "sl-db-subnet", "lifecycleState": "AVAILABLE", "vcnId": F.VCN,
                                              "ingressSecurityRules": [{"protocol": "6", "source": "0.0.0.0/0", "tcpOptions": {"destinationPortRange": {"min": 3306, "max": 3306}}},
                                                                       {"protocol": "6", "source": "10.0.0.0/8", "tcpOptions": {"destinationPortRange": {"min": 22, "max": 22}}}]}])
        if p == "/20160918/networkSecurityGroups":
            return httpx.Response(200, json=[])
        return F.FakeOci.err(404, "NotAuthorizedOrNotFound", f"no fake for {m} {p}")

    def monitoring(self, body, q):
        assert q.get("compartmentId") == COMP, q
        ns, query = body["namespace"], body["query"]
        start = datetime.fromisoformat(body["startTime"].replace("Z", "+00:00"))
        end = datetime.fromisoformat(body["endTime"].replace("Z", "+00:00"))
        metric = query.split("[", 1)[0]
        pts = []
        t = start.replace(second=0, microsecond=0)
        while t < end:
            pts.append(t)
            t += timedelta(minutes=5)

        def series(dims, fn):
            return {"namespace": ns, "name": metric, "dimensions": dims, "aggregatedDatapoints": [{"timestamp": _iso(x), "value": fn(i)} for i, x in enumerate(pts)]}
        out = []
        if ns == "oci_computeagent":
            for rid, nm in ((INST1, "erp-app-01"), (INST2, "batch-7")):
                if metric == "CpuUtilization":
                    out.append(series({"resourceId": rid, "resourceDisplayName": nm, "shape": "VM.Standard.E4.Flex"}, lambda i, r=rid: self.cpu[r]))
                elif metric == "MemoryUtilization":
                    out.append(series({"resourceId": rid, "resourceDisplayName": nm}, lambda i: 72.0))
                elif metric in ("NetworksBytesIn", "NetworksBytesOut", "DiskBytesRead", "DiskBytesWritten", "DiskIopsRead"):
                    out.append(series({"resourceId": rid, "resourceDisplayName": nm}, lambda i: 1000.0))
        elif ns == "oci_objectstorage":
            out.append(series({"resourceID": "ocid1.bucket..x", "resourceDisplayName": "reports-bucket", "tier": "Standard"}, lambda i: 1.2e12 if metric == "StoredBytes" else 40000))
        elif ns == "oci_lbaas":
            val = {"httpRequests": 2400.0, "httpResponses5xx": 22.0, "responseTimeHttpHeader": 420.0, "unhealthyBackendServers": 2.0, "bytesReceived": 1.8e9}.get(metric, 1.0)
            out.append(series({"resourceId": LB1, "lbName": "erp-lb", "lbComponent": "backendSet" if "backendSet" in query else "loadBalancer"}, lambda i: val))
        elif ns == "oci_nlb":
            out.append(series({"resourceId": NLB1, "resourceDisplayName": "waf-nlb"}, lambda i: 1.0e9 if metric == "ProcessedBytes" else 0.0 if "Unhealthy" in metric else 2.0))
        elif ns == "oci_autonomous_database":
            val = {"CpuUtilization": 42.0, "StorageUtilization": 61.0, "Sessions": 184.0, "FailedConnections": 0.0}.get(metric, 0.0)
            out.append(series({"RESOURCEID": ADB, "RESOURCENAME": "erpadb", "deploymentType": "Shared"}, lambda i: val))
        elif ns == "oci_mysql_database":
            val = {"CPUUtilization": 18.0, "MemoryUtilization": 40.0, "CurrentConnections": 40.0, "DbVolumeUtilization": 22.0}.get(metric, 0.0)
            out.append(series({"resourceId": "ocid1.mysqldbsystem.oc1.ap-mumbai-1.billing", "resourceName": "billing-mysql"}, lambda i: val))
        elif ns == "oci_queue":
            out.append(series({"resourceId": QUEUE, "queueName": "orders-queue"}, lambda i: 1240.0 if metric == "MessagesInQueueCount" else 4.0))
        elif ns == "oci_faas":
            val = {"FunctionInvocationCount": 12000.0, "FunctionExecutionDuration": 820.0}.get(metric, 230.0 if "Error" in query else 3.0)
            out.append(series({"resourceId": FN, "resourceDisplayName": "erp.invoice-fn"}, lambda i: val))
        elif ns == "oci_redis":
            out.append(series({"resourceId": REDIS, "resourceDisplayName": "session-cache"}, lambda i: 61.0 if "Memory" in metric else 0.97 if "Hit" in metric else 0.0))
        elif ns == "oci_oke":
            out.append(series({"resourceId": OKE, "resourceDisplayName": "oke-prod"}, lambda i: 1.0 if "Unschedulable" in metric else 0.0))
        return httpx.Response(200, json=out)


# ═══════════════════════════════════════════════════════════════════════════════
# AWS
# ═══════════════════════════════════════════════════════════════════════════════
def _xml(root: str, inner: str) -> httpx.Response:
    return httpx.Response(200, text=f'<?xml version="1.0"?><{root} xmlns="http://x/">{inner}</{root}>', headers={"content-type": "text/xml"})


class FakeAws:
    """Query / JSON 1.1 / REST answers for the AWS client. Every request must carry a SigV4 Authorization header for the
    right service; the fake records (service, action) so tests can assert what was called."""

    def __init__(self):
        self.log: list[tuple[str, str]] = []
        self.throttle_once = set()      # {"DescribeInstances"} → first call 429 Throttling
        self.deny = set()               # {"guardduty", "ce", "iam", "sqs"} → 403 AccessDenied
        self.instance_state = "running"
        self.bucket_public = True
        self.cpu = 91.0
        self.n = 0

    def transport(self):
        return httpx.MockTransport(self.handler)

    def handler(self, req: httpx.Request) -> httpx.Response:
        auth = req.headers.get("authorization", "")
        assert auth.startswith("AWS4-HMAC-SHA256 Credential=") and "SignedHeaders=" in auth and "x-amz-date" in auth, auth
        host = req.url.host
        service = host.split(".")[0] if not host.endswith("s3.ap-south-1.amazonaws.com") or host.startswith("s3.") else "s3"
        if ".s3." in host:
            service = "s3"
        body = req.content.decode() if req.content else ""
        params = {k: v[0] for k, v in parse_qs(body).items()} if "x-www-form-urlencoded" in req.headers.get("content-type", "") else {}
        action = params.get("Action") or req.headers.get("x-amz-target", "").split(".")[-1] or f"{req.method} {req.url.path}"
        self.log.append((service, action))
        assert f"/{service}/aws4_request" in auth or (service == "s3" and "/s3/aws4_request" in auth) or (service == "iam"), (service, auth)
        if action in self.throttle_once:
            self.throttle_once.discard(action)
            return httpx.Response(400, text='<ErrorResponse><Error><Code>Throttling</Code><Message>Rate exceeded</Message></Error></ErrorResponse>')
        if service in self.deny:
            if service in ("guardduty", "securityhub", "lambda", "eks"):
                return httpx.Response(403, json={"__type": "AccessDeniedException", "message": "not authorized"})
            return httpx.Response(403, text='<ErrorResponse><Error><Code>AccessDenied</Code><Message>User is not authorized</Message></Error></ErrorResponse>')
        now = datetime.now(timezone.utc)
        if service == "sts" and action == "GetCallerIdentity":
            return _xml("GetCallerIdentityResponse", "<GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/guardlynx</Arn><UserId>AIDAX</UserId><Account>123456789012</Account></GetCallerIdentityResult>")
        if service == "sts" and action == "AssumeRole":
            assert params.get("RoleArn") and params.get("ExternalId") == "ext-1"
            return _xml("AssumeRoleResponse", "<AssumeRoleResult><Credentials><AccessKeyId>ASIAASSUMED000000001</AccessKeyId><SecretAccessKey>assumedsecret</SecretAccessKey><SessionToken>tok</SessionToken><Expiration>2030-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult>")
        if service == "ec2" and action == "DescribeInstances":
            if params.get("NextToken") == "p2":
                return _xml("DescribeInstancesResponse", "<reservationSet><item><instancesSet><item><instanceId>i-0batch7</instanceId><instanceType>t3.large</instanceType><instanceState><name>stopped</name></instanceState><placement><availabilityZone>ap-south-1b</availabilityZone></placement><privateIpAddress>10.1.2.7</privateIpAddress><vpcId>vpc-1</vpcId><subnetId>subnet-2</subnetId><tagSet><item><key>Name</key><value>batch-7</value></item></tagSet></item></instancesSet></item></reservationSet>")
            return _xml("DescribeInstancesResponse", f"<reservationSet><item><instancesSet><item><instanceId>i-0erp01</instanceId><instanceType>m5.xlarge</instanceType><instanceState><name>{self.instance_state}</name></instanceState><placement><availabilityZone>ap-south-1a</availabilityZone></placement><privateIpAddress>10.1.1.14</privateIpAddress><ipAddress>13.233.1.1</ipAddress><launchTime>2025-02-01T00:00:00Z</launchTime><vpcId>vpc-1</vpcId><subnetId>subnet-1</subnetId><groupSet><item><groupId>sg-0a1b2c</groupId></item></groupSet><tagSet><item><key>Name</key><value>erp-app-01</value></item><item><key>env</key><value>prod</value></item></tagSet></item></instancesSet></item></reservationSet><nextToken>p2</nextToken>")
        if service == "ec2" and action == "DescribeSecurityGroups":
            return _xml("DescribeSecurityGroupsResponse", "<securityGroupInfo><item><groupId>sg-0a1b2c</groupId><groupName>web-sg</groupName><vpcId>vpc-1</vpcId><ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item><item><ipProtocol>tcp</ipProtocol><fromPort>443</fromPort><toPort>443</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item></ipPermissions></item></securityGroupInfo>")
        if service == "rds" and action == "DescribeDBInstances":
            return _xml("DescribeDBInstancesResponse", "<DescribeDBInstancesResult><DBInstances><DBInstance><DBInstanceIdentifier>reports-pg</DBInstanceIdentifier><DBInstanceArn>arn:aws:rds:ap-south-1:123456789012:db:reports-pg</DBInstanceArn><Engine>postgres</Engine><DBInstanceClass>db.r6g.large</DBInstanceClass><DBInstanceStatus>available</DBInstanceStatus><AllocatedStorage>400</AllocatedStorage><AvailabilityZone>ap-south-1a</AvailabilityZone><Endpoint><Address>reports-pg.x.ap-south-1.rds.amazonaws.com</Address><Port>5432</Port></Endpoint><PubliclyAccessible>false</PubliclyAccessible></DBInstance></DBInstances></DescribeDBInstancesResult>")
        if service == "rds" and action == "DescribeDBLogFiles":
            return _xml("DescribeDBLogFilesResponse", "<DescribeDBLogFilesResult><DescribeDBLogFiles><DescribeDBLogFilesDetails><LogFileName>error/postgresql.log.2026-11-05-16</LogFileName><LastWritten>1</LastWritten><Size>100</Size></DescribeDBLogFilesDetails></DescribeDBLogFiles></DescribeDBLogFilesResult>")
        if service == "rds" and action == "DownloadDBLogFilePortion":
            return _xml("DownloadDBLogFilePortionResponse", "<DownloadDBLogFilePortionResult><LogFileData>2026-11-05 16:20:58 UTC::@:[1]:ERROR:  canceling statement due to conflict with recovery\n2026-11-05 16:15:12 UTC::@:[1]:LOG:  checkpoint complete\n2026-11-05 14:02:11 UTC::@:[1]:FATAL:  remaining connection slots are reserved</LogFileData></DownloadDBLogFilePortionResult>")
        if service == "elasticloadbalancing" and action == "DescribeLoadBalancers":
            return _xml("DescribeLoadBalancersResponse", "<DescribeLoadBalancersResult><LoadBalancers><member><LoadBalancerArn>arn:aws:elasticloadbalancing:ap-south-1:123456789012:loadbalancer/app/web-alb/abc</LoadBalancerArn><LoadBalancerName>web-alb</LoadBalancerName><DNSName>web-alb.elb</DNSName><Type>application</Type><Scheme>internet-facing</Scheme><State><Code>active</Code></State><VpcId>vpc-1</VpcId></member></LoadBalancers></DescribeLoadBalancersResult>")
        if service == "elasticloadbalancing" and action == "DescribeTargetGroups":
            return _xml("DescribeTargetGroupsResponse", "<DescribeTargetGroupsResult><TargetGroups><member><TargetGroupArn>arn:tg</TargetGroupArn><TargetGroupName>web</TargetGroupName></member></TargetGroups></DescribeTargetGroupsResult>")
        if service == "elasticloadbalancing" and action == "DescribeTargetHealth":
            return _xml("DescribeTargetHealthResponse", "<DescribeTargetHealthResult><TargetHealthDescriptions><member><Target><Id>i-0erp01</Id><Port>80</Port></Target><TargetHealth><State>healthy</State></TargetHealth></member><member><Target><Id>i-0batch7</Id><Port>80</Port></Target><TargetHealth><State>unhealthy</State><Reason>Target.Timeout</Reason></TargetHealth></member></TargetHealthDescriptions></DescribeTargetHealthResult>")
        if service == "s3" and req.method == "GET" and req.url.host == "s3.ap-south-1.amazonaws.com":
            return _xml("ListAllMyBucketsResult", "<Buckets><Bucket><Name>reports-bucket</Name><CreationDate>2025-01-01T00:00:00Z</CreationDate><BucketRegion>ap-south-1</BucketRegion></Bucket></Buckets>")
        if service == "s3" and "policyStatus" in str(req.url):
            return _xml("PolicyStatus", f"<IsPublic>{'true' if self.bucket_public else 'false'}</IsPublic>")
        if service == "s3" and "acl" in str(req.url):
            return _xml("AccessControlPolicy", "<AccessControlList></AccessControlList>")
        if service == "lambda":
            return httpx.Response(200, json={"Functions": [{"FunctionName": "invoice-fn", "FunctionArn": "arn:aws:lambda:ap-south-1:123456789012:function:invoice-fn", "Runtime": "python3.12", "MemorySize": 256, "Timeout": 30}]})
        if service == "sqs" and action == "ListQueues":
            return _xml("ListQueuesResponse", "<ListQueuesResult><QueueUrl>https://sqs.ap-south-1.amazonaws.com/123456789012/orders-queue</QueueUrl></ListQueuesResult>")
        if service == "sqs" and action == "GetQueueAttributes":
            return _xml("GetQueueAttributesResponse", "<GetQueueAttributesResult><Attribute><Name>QueueArn</Name><Value>arn:aws:sqs:ap-south-1:123456789012:orders-queue</Value></Attribute><Attribute><Name>ApproximateNumberOfMessages</Name><Value>1240</Value></Attribute><Attribute><Name>RedrivePolicy</Name><Value>{}</Value></Attribute></GetQueueAttributesResult>")
        if service == "elasticache":
            return _xml("DescribeCacheClustersResponse", "<DescribeCacheClustersResult><CacheClusters><CacheCluster><CacheClusterId>session-cache</CacheClusterId><Engine>redis</Engine><EngineVersion>7.1</EngineVersion><CacheNodeType>cache.t4g.small</CacheNodeType><CacheClusterStatus>available</CacheClusterStatus><NumCacheNodes>1</NumCacheNodes></CacheCluster></CacheClusters></DescribeCacheClustersResult>")
        if service == "eks" and req.url.path == "/clusters":
            return httpx.Response(200, json={"clusters": ["eks-prod"]})
        if service == "eks":
            return httpx.Response(200, json={"cluster": {"name": "eks-prod", "arn": "arn:aws:eks:ap-south-1:123456789012:cluster/eks-prod", "version": "1.30", "status": "ACTIVE", "endpoint": "https://x.eks"}})
        if service == "iam" and action == "ListUsers":
            return _xml("ListUsersResponse", "<ListUsersResult><Users><member><UserName>ci-user</UserName></member></Users><IsTruncated>false</IsTruncated></ListUsersResult>")
        if service == "iam" and action == "ListAccessKeys":
            return _xml("ListAccessKeysResponse", "<ListAccessKeysResult><AccessKeyMetadata><member><UserName>ci-user</UserName><AccessKeyId>AKIAOLDKEY0000007Q</AccessKeyId><Status>Active</Status><CreateDate>2025-01-01T00:00:00Z</CreateDate></member></AccessKeyMetadata></ListAccessKeysResult>")
        if service == "monitoring" and action == "GetMetricData":
            ids = sorted({k.split(".")[2] for k in params if k.startswith("MetricDataQueries.member.") and k.endswith(".Id")}, key=int)
            start = datetime.strptime(params["StartTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            end = datetime.strptime(params["EndTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            members = []
            for i in ids:
                qid = params[f"MetricDataQueries.member.{i}.Id"]
                name = params[f"MetricDataQueries.member.{i}.MetricStat.Metric.MetricName"]
                val = {"CPUUtilization": self.cpu, "DatabaseConnections": 210.0, "FreeStorageSpace": 2.6e11, "UnHealthyHostCount": 1.0, "RequestCount": 1200.0, "HTTPCode_ELB_5XX_Count": 1.0,
                       "TargetResponseTime": 0.18, "Invocations": 12000.0, "Errors": 230.0, "Duration": 820.0, "ApproximateAgeOfOldestMessage": 240.0, "BucketSizeBytes": 1.2e12, "NumberOfObjects": 40000.0}.get(name, 1.0)
                t = start.replace(second=0, microsecond=0)
                ts, vs = [], []
                while t < end and len(ts) < 500:
                    ts.append(f"<member>{t.strftime('%Y-%m-%dT%H:%M:%SZ')}</member>"); vs.append(f"<member>{val}</member>")
                    t += timedelta(minutes=5 if name not in ("BucketSizeBytes", "NumberOfObjects") else 1440)
                members.append(f"<member><Id>{qid}</Id><Timestamps>{''.join(ts)}</Timestamps><Values>{''.join(vs)}</Values></member>")
            return _xml("GetMetricDataResponse", f"<GetMetricDataResult><MetricDataResults>{''.join(members)}</MetricDataResults></GetMetricDataResult>")
        if service == "cloudtrail":
            j = json.loads(body)
            if j.get("NextToken") == "t2":
                return httpx.Response(200, json={"Events": []})
            ev = {"eventVersion": "1.08", "userIdentity": {"type": "IAMUser", "userName": "ci-user"}, "eventName": "AuthorizeSecurityGroupIngress", "eventSource": "ec2.amazonaws.com", "sourceIPAddress": "203.0.113.50", "awsRegion": "ap-south-1",
                  "requestParameters": {"groupId": "sg-0a1b2c"}}
            login = {"eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com", "userIdentity": {"type": "Root"}, "responseElements": {"ConsoleLogin": "Success"}, "additionalEventData": {"MFAUsed": "No"}, "sourceIPAddress": "198.51.100.9"}
            return httpx.Response(200, json={"Events": [{"EventId": "ev-sg-1", "EventName": "AuthorizeSecurityGroupIngress", "EventSource": "ec2.amazonaws.com", "EventTime": (now - timedelta(minutes=20)).timestamp(), "Username": "ci-user", "CloudTrailEvent": json.dumps(ev), "Resources": [{"ResourceType": "AWS::EC2::SecurityGroup", "ResourceName": "sg-0a1b2c"}]},
                                                       {"EventId": "ev-login-1", "EventName": "ConsoleLogin", "EventSource": "signin.amazonaws.com", "EventTime": (now - timedelta(minutes=10)).timestamp(), "Username": "root", "CloudTrailEvent": json.dumps(login)}], "NextToken": "t2"})
        if service == "guardduty" and req.url.path == "/detector":
            return httpx.Response(200, json={"detectorIds": ["det-1"]})
        if service == "guardduty" and req.url.path.endswith("/findings"):
            return httpx.Response(200, json={"findingIds": ["f-1"]})
        if service == "guardduty" and req.url.path.endswith("/findings/get"):
            return httpx.Response(200, json={"findings": [{"Id": "f-1", "Severity": 8, "Title": "EC2 instance querying a known C2", "Description": "x", "Type": "Backdoor:EC2/C&CActivity.B", "Region": "ap-south-1",
                                                           "Resource": {"ResourceType": "Instance", "InstanceDetails": {"InstanceId": "i-0erp01"}}, "Service": {"Archived": False, "Count": 3, "EventFirstSeen": _iso(now - timedelta(hours=2)), "EventLastSeen": _iso(now)}}]})
        if service == "securityhub":
            return httpx.Response(403, json={"__type": "InvalidAccessException", "message": "Account is not subscribed to AWS Security Hub"})
        if service == "ce":
            j = json.loads(body)
            start = datetime.fromisoformat(j["TimePeriod"]["Start"]).date(); end = datetime.fromisoformat(j["TimePeriod"]["End"]).date()
            out = []
            d = start
            while d < end:
                out.append({"TimePeriod": {"Start": d.isoformat(), "End": (d + timedelta(days=1)).isoformat()}, "Estimated": d >= now.date() - timedelta(days=1),
                            "Groups": [{"Keys": ["Amazon Elastic Compute Cloud - Compute"], "Metrics": {"UnblendedCost": {"Amount": "88.5", "Unit": "USD"}}}, {"Keys": ["Amazon Relational Database Service"], "Metrics": {"UnblendedCost": {"Amount": "64.0", "Unit": "USD"}}}]})
                d += timedelta(days=1)
            return httpx.Response(200, json={"ResultsByTime": out})
        if service == "logs":
            j = json.loads(body)
            t0 = int((now - timedelta(minutes=3)).timestamp())
            msgs = [f"2 123456789012 eni-1 10.1.1.14 10.1.3.5 44000 5432 6 20 61000000 {t0} {t0 + 60} ACCEPT OK", f"2 123456789012 eni-1 198.51.100.7 13.233.1.1 55000 22 6 1 0 {t0} {t0 + 10} REJECT OK",
                    f"2 123456789012 eni-1 10.1.1.14 203.0.113.9 44001 443 6 30 2400000 {t0} {t0 + 60} ACCEPT OK", "garbage line"]
            return httpx.Response(200, json={"events": [{"timestamp": t0 * 1000, "message": m, "logStreamName": "eni-1-all"} for m in msgs]})
        return httpx.Response(400, text=f'<ErrorResponse><Error><Code>InvalidAction</Code><Message>no fake for {service} {action}</Message></Error></ErrorResponse>')


# ═══════════════════════════════════════════════════════════════════════════════
# Azure
# ═══════════════════════════════════════════════════════════════════════════════
SUB = "11111111-2222-3333-4444-555555555555"
VM_ID = f"/subscriptions/{SUB}/resourceGroups/prod/providers/Microsoft.Compute/virtualMachines/vm-reports"
PG_ID = f"/subscriptions/{SUB}/resourceGroups/prod/providers/Microsoft.DBforPostgreSQL/flexibleServers/crm-pg"
NSG_ID = f"/subscriptions/{SUB}/resourceGroups/prod/providers/Microsoft.Network/networkSecurityGroups/web-nsg"


class FakeAzure:
    def __init__(self):
        self.log: list[str] = []
        self.tokens = 0
        self.throttle_once = False
        self.bad_secret = False
        self.n = 0

    def transport(self):
        return httpx.MockTransport(self.handler)

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.log.append(f"{req.method} {req.url.host}{req.url.path}")
        now = datetime.now(timezone.utc)
        if req.url.host == "login.microsoftonline.com":
            form = {k: v[0] for k, v in parse_qs(req.content.decode()).items()}
            assert form["grant_type"] == "client_credentials" and form["scope"].endswith("/.default") and form["client_secret"]
            if self.bad_secret:
                return httpx.Response(401, json={"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."})
            self.tokens += 1
            return httpx.Response(200, json={"access_token": f"tok{self.tokens}-{form['scope'][8:12]}", "expires_in": 3600, "token_type": "Bearer"})
        assert req.headers.get("authorization", "").startswith("Bearer tok"), req.headers.get("authorization")
        p = req.url.path
        q = _q(req)
        assert q.get("api-version") or req.url.host == "api.loganalytics.io", req.url
        if self.throttle_once:
            self.throttle_once = False
            return httpx.Response(429, json={"error": {"code": "TooManyRequests", "message": "slow down"}}, headers={"retry-after": "0"})
        if p == "/subscriptions":
            return httpx.Response(200, json={"value": [{"subscriptionId": SUB, "displayName": "prod"}]})
        if p == f"/subscriptions/{SUB}/resources":
            if q.get("page") == "2":
                return httpx.Response(200, json={"value": [{"id": PG_ID, "name": "crm-pg", "type": "Microsoft.DBforPostgreSQL/flexibleServers", "location": "eastus", "tags": {"env": "prod"}, "sku": {"name": "Standard_D2ds_v4"}}]})
            return httpx.Response(200, json={"value": [{"id": VM_ID, "name": "vm-reports", "type": "Microsoft.Compute/virtualMachines", "location": "eastus", "tags": {"env": "prod"}}],
                                             "nextLink": f"https://management.azure.com/subscriptions/{SUB}/resources?api-version=2021-04-01&page=2"})
        if p == f"/subscriptions/{SUB}/providers/Microsoft.Compute/virtualMachines":
            return httpx.Response(200, json={"value": [{"id": VM_ID, "name": "vm-reports", "properties": {"hardwareProfile": {"vmSize": "Standard_D4s_v5"}, "instanceView": {"statuses": [{"code": "ProvisioningState/succeeded"}, {"code": "PowerState/running"}]}}}]})
        if p == f"/subscriptions/{SUB}/providers/Microsoft.Network/networkSecurityGroups":
            return httpx.Response(200, json={"value": [{"id": NSG_ID, "name": "web-nsg", "location": "eastus", "properties": {"securityRules": [
                {"name": "rdp", "properties": {"direction": "Inbound", "access": "Allow", "sourceAddressPrefix": "*", "destinationPortRange": "3389", "protocol": "Tcp"}},
                {"name": "web", "properties": {"direction": "Inbound", "access": "Allow", "sourceAddressPrefix": "Internet", "destinationPortRanges": ["80", "443"], "protocol": "Tcp"}}]}}]})
        if p.endswith("/providers/Microsoft.Insights/metrics"):
            names = q["metricnames"].split(",")
            agg = q["aggregation"]
            assert q["interval"] == "PT5M" and "/" in q["timespan"]
            start, end = (datetime.fromisoformat(x.replace("Z", "+00:00")) for x in q["timespan"].split("/"))
            vals = {"Percentage CPU": 23.0, "cpu_percent": 27.0, "active_connections": 45.0, "storage_percent": 48.0, "physical_replication_delay_in_seconds": 0.0}
            out = []
            for n in names:
                pts = []
                t = start
                while t < end:
                    pts.append({"timeStamp": t.strftime("%Y-%m-%dT%H:%M:%SZ"), agg: vals.get(n, 100.0)})
                    t += timedelta(minutes=5)
                out.append({"name": {"value": n, "localizedValue": n}, "unit": "Percent", "timeseries": [{"data": pts}]})
            return httpx.Response(200, json={"value": out})
        if p.endswith("/eventtypes/management/values"):
            assert "eventTimestamp ge" in q.get("$filter", "")
            return httpx.Response(200, json={"value": [{"eventDataId": "az-ev-1", "eventTimestamp": _iso(now - timedelta(minutes=30)), "operationName": {"value": "Microsoft.Authorization/roleAssignments/write"}, "caller": "ops@allatone.in",
                                                        "status": {"value": "Succeeded"}, "resourceId": VM_ID, "category": {"value": "Administrative"}, "level": "Informational", "httpRequest": {"clientIpAddress": "203.0.113.60"}},
                                                       {"eventDataId": "az-ev-2", "eventTimestamp": _iso(now - timedelta(minutes=20)), "operationName": {"value": "Microsoft.Compute/virtualMachines/restart/action"}, "caller": "ops@allatone.in", "status": {"value": "Succeeded"}, "resourceId": VM_ID, "level": "Informational"}]})
        if p.endswith("/providers/Microsoft.CostManagement/query"):
            body = json.loads(req.content)
            assert body["type"] == "ActualCost" and body["dataset"]["granularity"] == "Daily"
            d = now.date() - timedelta(days=2)
            return httpx.Response(200, json={"properties": {"columns": [{"name": "Cost"}, {"name": "UsageDate"}, {"name": "ServiceName"}, {"name": "ResourceLocation"}, {"name": "ResourceId"}, {"name": "Currency"}],
                                                            "rows": [[31.2, int(d.strftime("%Y%m%d")), "Virtual Machines", "eastus", VM_ID.lower(), "INR"], [21.0, int(d.strftime("%Y%m%d")), "Storage", "eastus", "", "INR"]]}})
        if p.endswith("/providers/Microsoft.Security/alerts"):
            return httpx.Response(200, json={"value": [{"id": "/alerts/a1", "name": "a1", "properties": {"severity": "High", "alertDisplayName": "Suspicious process", "description": "x", "alertType": "VM_SuspiciousProcess", "status": "Active", "compromisedEntity": "vm-reports", "startTimeUtc": _iso(now), "timeGeneratedUtc": _iso(now), "resourceIdentifiers": [{"type": "AzureResource"}]}}]})
        if req.url.host == "api.loganalytics.io":
            body = json.loads(req.content)
            assert "query" in body and body["timespan"].startswith("PT")
            if "AzureNetworkAnalytics_CL" in body["query"]:
                return httpx.Response(200, json={"tables": [{"columns": [{"name": "TimeGenerated"}, {"name": "SrcIP_s"}, {"name": "DestIP_s"}, {"name": "DestPort_d"}, {"name": "L4Protocol_s"}, {"name": "FlowStatus_s"}, {"name": "OutboundBytes_d"}, {"name": "InboundBytes_d"}, {"name": "InboundPackets_d"}, {"name": "NSGList_s"}, {"name": "Subnet_s"}],
                                                             "rows": [[_iso(now - timedelta(minutes=2)), "10.2.0.4", "10.2.1.5", 5432, "T", "A", 1000, 50000, 40, "web-nsg", "app"], [_iso(now - timedelta(minutes=1)), "198.51.100.7", "20.1.1.1", 3389, "T", "D", 0, 0, 1, "web-nsg", "web"]]}]})
            return httpx.Response(200, json={"tables": [{"columns": [{"name": "TimeGenerated"}, {"name": "Category"}, {"name": "Level"}, {"name": "Message"}], "rows": [[_iso(now), "PostgreSQLLogs", "ERROR", "FATAL: too many connections"], [_iso(now), "PostgreSQLLogs", "LOG", "checkpoint complete"]]}]})
        return httpx.Response(404, json={"error": {"code": "NotFound", "message": f"no fake for {p}"}})


# ═══════════════════════════════════════════════════════════════════════════════
# Google Cloud
# ═══════════════════════════════════════════════════════════════════════════════
PROJECT = "erp-apps"


def gcp_service_account() -> dict:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return {"type": "service_account", "project_id": PROJECT, "private_key": pem, "client_email": f"guardlynx@{PROJECT}.iam.gserviceaccount.com", "token_uri": "https://oauth2.googleapis.com/token",
            "_public": key.public_key()}


class FakeGcp:
    def __init__(self, sa: dict):
        self.sa = sa
        self.log: list[str] = []
        self.jwts: list[str] = []
        self.deny_sql = False
        self.n = 0

    def transport(self):
        return httpx.MockTransport(self.handler)

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.log.append(f"{req.method} {req.url.host}{req.url.path}")
        now = datetime.now(timezone.utc)
        if req.url.host == "oauth2.googleapis.com":
            form = {k: v[0] for k, v in parse_qs(req.content.decode()).items()}
            assert form["grant_type"] == "urn:ietf:params:oauth:grant-type:jwt-bearer"
            self.jwts.append(form["assertion"])
            return httpx.Response(200, json={"access_token": "ya29.fake", "expires_in": 3600, "token_type": "Bearer"})
        assert req.headers.get("authorization") == "Bearer ya29.fake"
        p, q = req.url.path, _q(req)
        if p.endswith("/aggregated/instances"):
            if q.get("pageToken") == "n2":
                return httpx.Response(200, json={"items": {"zones/asia-south1-b": {"instances": [{"id": "222", "name": "batch-7", "status": "TERMINATED", "zone": "https://x/zones/asia-south1-b", "machineType": "https://x/machineTypes/e2-standard-4", "labels": {"team": "data"}, "networkInterfaces": [{"networkIP": "10.3.0.7"}]}]}}})
            return httpx.Response(200, json={"items": {"zones/asia-south1-a": {"instances": [{"id": "111", "name": "web-01", "status": "RUNNING", "zone": "https://x/zones/asia-south1-a", "machineType": "https://x/machineTypes/e2-standard-2", "labels": {"env": "prod"},
                                                                                              "networkInterfaces": [{"networkIP": "10.3.0.2", "subnetwork": "https://x/subnetworks/apps", "accessConfigs": [{"natIP": "34.1.1.1"}]}], "creationTimestamp": "2025-01-01T00:00:00Z"}]},
                                                       "zones/asia-south1-c": {"warning": {"code": "NO_RESULTS_ON_PAGE"}}}, "nextPageToken": "n2"})
        if p.endswith("/aggregated/disks"):
            return httpx.Response(200, json={"items": {"zones/asia-south1-a": {"disks": [{"id": "d1", "name": "web-01-disk", "sizeGb": "50", "zone": "https://x/zones/asia-south1-a", "type": "https://x/diskTypes/pd-balanced", "users": ["https://x/instances/web-01"], "resourcePolicies": ["snap-daily"]}]}}})
        if p.endswith("/global/firewalls"):
            return httpx.Response(200, json={"items": [{"id": "fw1", "name": "allow-ssh-all", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22", "8000-8100"]}], "network": "https://x/networks/default"}]})
        if p.endswith("/instances") and "sqladmin" in req.url.host:
            if self.deny_sql:
                return httpx.Response(403, json={"error": {"code": 403, "status": "PERMISSION_DENIED", "message": "Cloud SQL Admin API has not been used"}})
            return httpx.Response(200, json={"items": [{"name": "apps-pg", "databaseVersion": "POSTGRES_15", "region": "asia-south1", "state": "RUNNABLE", "settings": {"tier": "db-custom-2-8192", "dataDiskSizeGb": "100", "availabilityType": "REGIONAL",
                                                                                                                                                                                           "backupConfiguration": {"enabled": True}, "ipConfiguration": {"ipv4Enabled": False}}, "ipAddresses": [{"type": "PRIVATE", "ipAddress": "10.3.5.5"}], "replicaNames": ["apps-pg-replica"]}]})
        if req.url.host == "storage.googleapis.com":
            return httpx.Response(200, json={"items": [{"id": "reports-bucket", "name": "reports-bucket", "location": "ASIA-SOUTH1", "storageClass": "STANDARD", "iamConfiguration": {"publicAccessPrevention": "enforced"}}]})
        if "container.googleapis.com" in req.url.host:
            return httpx.Response(200, json={"clusters": [{"id": "gke1", "name": "gke-prod", "location": "asia-south1", "status": "RUNNING", "currentMasterVersion": "1.30.3", "currentNodeCount": 3}]})
        if "monitoring.googleapis.com" in req.url.host:
            f = q["filter"]
            assert q["aggregation.alignmentPeriod"] == "300s" and q["aggregation.perSeriesAligner"]
            start = datetime.fromisoformat(q["interval.startTime"].replace("Z", "+00:00")); end = datetime.fromisoformat(q["interval.endTime"].replace("Z", "+00:00"))
            pts = []
            t = start
            while t < end:
                pts.append({"interval": {"endTime": t.strftime("%Y-%m-%dT%H:%M:%SZ")}, "value": {"doubleValue": 0.23 if "cpu/utilization" in f and "compute" in f else 12.0 if "cloudsql" in f and "connections" in f else 0.12 if "cloudsql" in f else 1000.0}})
                t += timedelta(minutes=5)
            if "compute.googleapis.com" in f:
                series = [{"metric": {"type": f.split('"')[1], "labels": {"instance_name": "web-01"}}, "resource": {"type": "gce_instance", "labels": {"instance_id": "111", "zone": "asia-south1-a", "project_id": PROJECT}}, "points": pts}]
            elif "cloudsql" in f:
                series = [{"metric": {"type": f.split('"')[1]}, "resource": {"type": "cloudsql_database", "labels": {"database_id": f"{PROJECT}:apps-pg", "region": "asia-south1"}}, "points": pts}]
            else:
                series = []
            return httpx.Response(200, json={"timeSeries": series})
        if p == "/v2/entries:list":
            body = json.loads(req.content)
            assert body["resourceNames"] == [f"projects/{PROJECT}"] and "timestamp >=" in body["filter"]
            if "vpc_flows" in body["filter"]:
                return httpx.Response(200, json={"entries": [{"insertId": "fl1", "timestamp": _iso(now - timedelta(minutes=2)), "jsonPayload": {"connection": {"src_ip": "10.3.0.2", "dest_ip": "10.3.5.5", "src_port": 40000, "dest_port": 5432, "protocol": 6}, "bytes_sent": "4096", "packets_sent": "10", "src_vpc": {"vpc_name": "default", "subnetwork_name": "apps"}, "start_time": _iso(now - timedelta(minutes=2))}}]})
            if "cloudaudit" in body["filter"]:
                return httpx.Response(200, json={"entries": [{"insertId": "au1", "timestamp": _iso(now - timedelta(minutes=15)), "protoPayload": {"methodName": "v1.compute.instances.delete", "serviceName": "compute.googleapis.com", "resourceName": f"projects/{PROJECT}/zones/asia-south1-b/instances/batch-7",
                                                                                                                                                        "authenticationInfo": {"principalEmail": f"svc-pipeline@{PROJECT}.iam.gserviceaccount.com"}, "requestMetadata": {"callerIp": "34.1.1.9"}}, "resource": {"labels": {"zone": "asia-south1-b"}}}]})
            return httpx.Response(200, json={"entries": [{"insertId": "l1", "timestamp": _iso(now), "severity": "ERROR", "textPayload": "FATAL: remaining connection slots are reserved", "logName": f"projects/{PROJECT}/logs/cloudsql.googleapis.com%2Fpostgres.log"}]})
        if "bigquery" in req.url.host:
            return httpx.Response(403, json={"error": {"code": 403, "status": "PERMISSION_DENIED", "message": "Access Denied: Table billing_export"}})
        return httpx.Response(404, json={"error": {"code": 404, "status": "NOT_FOUND", "message": f"no fake for {req.url}"}})


# ═══════════════════════════════════════════════════════════════════════════════
# Linode
# ═══════════════════════════════════════════════════════════════════════════════
class FakeLinode:
    def __init__(self):
        self.log: list[str] = []
        self.throttle_once = False
        self.bad_token = False
        self.missing_scopes: set = set()      # path prefixes the token has no scope for, e.g. {"/linode/", "/account/events"}

    def transport(self):
        return httpx.MockTransport(self.handler)

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.log.append(f"{req.method} {req.url.path}?{req.url.query.decode() if isinstance(req.url.query, bytes) else req.url.query}")
        if req.headers.get("authorization") != "Bearer lin-token-1234" or self.bad_token:
            return httpx.Response(401, json={"errors": [{"reason": "Invalid Token"}]})
        # v9.5.4: a valid token without the endpoint's scope gets 401 with this reason (the real API's answer)
        if any(req.url.path.startswith("/v4" + pre) and not (pre == "/account" and req.url.path.startswith("/v4/account/events") and "/account/events" not in self.missing_scopes)
               for pre in self.missing_scopes):
            return httpx.Response(401, json={"errors": [{"reason": "Your OAuth token is not authorized to use this endpoint."}]})
        if self.throttle_once:
            self.throttle_once = False
            return httpx.Response(429, json={"errors": [{"reason": "Too many requests"}]}, headers={"retry-after": "0"})
        p, q = req.url.path, _q(req)
        now = datetime.now(timezone.utc)
        ms = lambda d: int(d.timestamp() * 1000)  # noqa: E731
        if p == "/v4/profile":
            return httpx.Response(200, json={"username": "guardlynx-ro", "email": "ops@allatone.in"})
        if p == "/v4/account":
            return httpx.Response(200, json={"company": "Allatone", "email": "billing@allatone.in"})
        if p == "/v4/linode/instances":
            page = int(q.get("page", 1))
            if page == 2:
                return httpx.Response(200, json={"data": [{"id": 2, "label": "lab-01", "status": "offline", "region": "ap-south", "type": "g6-nanode-1", "ipv4": ["172.105.1.2"], "specs": {"vcpus": 1, "memory": 1024, "disk": 25600}, "tags": [], "backups": {"enabled": False}}], "page": 2, "pages": 2})
            return httpx.Response(200, json={"data": [{"id": 1, "label": "web-sg-01", "status": "running", "region": "ap-south", "type": "g6-standard-2", "ipv4": ["172.105.1.1", "192.168.129.5"], "specs": {"vcpus": 2, "memory": 4096, "disk": 81920}, "tags": ["prod"], "backups": {"enabled": True}, "created": "2025-01-01T00:00:00"}], "page": 1, "pages": 2})
        if p == "/v4/linode/instances/1/stats":
            pts = [[ms(now - timedelta(minutes=5 * i)), 12.0 + i] for i in range(12)]
            return httpx.Response(200, json={"title": "stats", "cpu": pts, "io": {"io": pts, "swap": pts}, "netv4": {"in": [[t, 8.0e6] for t, _ in pts], "out": [[t, 1.0e6] for t, _ in pts], "private_in": [], "private_out": []}, "netv6": {}})
        if p == "/v4/volumes":
            return httpx.Response(200, json={"data": [{"id": 10, "label": "data-vol", "status": "active", "region": "ap-south", "size": 100, "linode_id": 1, "tags": []}, {"id": 11, "label": "old-vol", "status": "active", "region": "ap-south", "size": 50, "linode_id": None, "tags": []}], "page": 1, "pages": 1})
        if p == "/v4/nodebalancers":
            return httpx.Response(200, json={"data": [{"id": 20, "label": "web-nb", "region": "ap-south", "ipv4": "172.105.2.2", "tags": []}], "page": 1, "pages": 1})
        if p == "/v4/nodebalancers/20/stats":
            return httpx.Response(200, json={"data": {"connections": [[ms(now - timedelta(minutes=5)), 300.0]], "traffic": {"in": [[ms(now - timedelta(minutes=5)), 4.0e6]], "out": []}}})
        if p == "/v4/databases/instances":
            return httpx.Response(200, json={"data": [{"id": 30, "label": "billing-pg", "engine": "postgresql", "version": "16", "status": "active", "region": "ap-south", "type": "g6-dedicated-2", "cluster_size": 3, "replication_type": "asynch",
                                                        "hosts": {"primary": "lin-30-pgsql-primary.servers.linodedb.net"}, "port": 5432, "allow_list": ["0.0.0.0/0"], "updates": {"frequency": "weekly", "day_of_week": 1}}], "page": 1, "pages": 1})
        if p == "/v4/object-storage/buckets":
            return httpx.Response(200, json={"data": [{"label": "backups", "cluster": "ap-south-1", "region": "ap-south", "size": 5.0e11, "objects": 1200, "created": "2025-01-01T00:00:00"}], "page": 1, "pages": 1})
        if p == "/v4/lke/clusters":
            return httpx.Response(200, json={"data": [{"id": 40, "label": "lke-prod", "region": "ap-south", "k8s_version": "1.30", "tags": []}], "page": 1, "pages": 1})
        if p == "/v4/lke/clusters/40/pools":
            return httpx.Response(200, json={"data": [{"id": 41, "nodes": [{"id": "a", "status": "ready"}, {"id": "b", "status": "ready"}, {"id": "c", "status": "not_ready"}]}], "page": 1, "pages": 1})
        if p == "/v4/networking/firewalls":
            return httpx.Response(200, json={"data": [{"id": 50, "label": "web-fw", "status": "enabled", "tags": [], "rules": {"inbound": [{"action": "ACCEPT", "protocol": "TCP", "ports": "22,443", "addresses": {"ipv4": ["0.0.0.0/0"]}}]}, "devices": [{"entity": {"label": "web-sg-01"}}]}], "page": 1, "pages": 1})
        if p == "/v4/account/events":
            return httpx.Response(200, json={"data": [{"id": 900, "action": "linode_resize", "username": "ops", "status": "finished", "created": (now - timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%S"), "entity": {"type": "linode", "id": 1, "label": "web-sg-01"}},
                                                      {"id": 901, "action": "token_create", "username": "ops", "status": "finished", "created": (now - timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%S"), "entity": {"type": "token", "id": 5, "label": "ci"}},
                                                      {"id": 800, "action": "linode_boot", "username": "ops", "status": "finished", "created": "2020-01-01T00:00:00", "entity": {"type": "linode", "id": 1, "label": "web-sg-01"}}], "page": 1, "pages": 1})
        if p == "/v4/account/invoices":
            return httpx.Response(200, json={"data": [{"id": 70, "date": (now - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%S"), "total": 184.5, "label": "Invoice"}], "page": 1, "pages": 1})
        if p == "/v4/account/transfer":
            return httpx.Response(200, json={"used": 812, "quota": 4000, "billable": 0})
        return httpx.Response(404, json={"errors": [{"reason": f"Not found: {p}"}]})
