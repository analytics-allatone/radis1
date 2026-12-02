"""Oracle Cloud monitoring on top of cloud/oci.py's signer and client (the API key of the v9.0
"Cloud & SSH keys" page is reused; nothing is stored twice).

Services (region e.g. ap-mumbai-1; every endpoint signed exactly like the provisioning calls):
    core           https://iaas.{r}.oraclecloud.com/20160918          instances, volumes, VCNs, subnets, security lists
    monitoring     https://telemetry.{r}.oraclecloud.com/20180401     POST /metrics/actions/summarizeMetricsData?compartmentId=
    objectstorage  https://objectstorage.{r}.oraclecloud.com          GET /n (namespace), GET /n/{ns}/b?compartmentId=, GET /n/{ns}/b/{b}
    lb             https://iaas.{r}.oraclecloud.com/20170115          GET /loadBalancers?compartmentId=, /loadBalancers/{id}/health
    nlb            https://network-load-balancer-api.{r}.oci.oraclecloud.com/20200501  GET /networkLoadBalancers?compartmentId=
    database       https://database.{r}.oraclecloud.com/20160918      GET /autonomousDatabases, /dbSystems
    mysql          https://mysql.{r}.ocp.oraclecloud.com/20190415     GET /dbSystems?compartmentId=
    audit          https://audit.{r}.oraclecloud.com/20190901         GET /auditEvents?compartmentId=&startTime=&endTime= (opc-next-page)
    usage          https://usageapi.{r}.oci.oraclecloud.com/20200107  POST /usage (RequestSummarizedUsagesDetails)
    logsearch      https://loggingsearch.{r}.oci.oraclecloud.com/20190909  POST /search (SearchLogsDetails)
    oke            https://containerengine.{r}.oci.oraclecloud.com/20180222  GET /clusters?compartmentId=, /nodePools
    functions      https://functions.{r}.oci.oraclecloud.com/20181201 GET /applications?compartmentId=, /functions?applicationId=
    queue          https://messaging.{r}.oci.oraclecloud.com/20210201 GET /queues?compartmentId=, /queues/{id}/stats (data plane)
    redis          https://redis.{r}.oci.oraclecloud.com/20220315     GET /redisClusters?compartmentId=
    cloudguard     https://cloudguard-cp-api.{r}.oci.oraclecloud.com/20200131  GET /problems?compartmentId=

Verified against docs.oracle.com in this build (field names quoted from the pages):
  * SummarizeMetricsDataDetails {namespace, query (MQL), startTime, endTime, resolution 1m-60m/1h-24h/1d, resourceGroup}
    https://docs.oracle.com/en-us/iaas/tools/python/latest/api/monitoring/models/oci.monitoring.models.SummarizeMetricsDataDetails.html
  * oci_computeagent: CpuUtilization, MemoryUtilization, DiskBytesRead, DiskBytesWritten, DiskIopsRead, DiskIopsWritten,
    NetworksBytesIn, NetworksBytesOut (cumulative counters → .rate()), dims resourceId / resourceDisplayName / shape
    https://docs.oracle.com/iaas/Content/Compute/References/computemetrics.htm
  * oci_objectstorage: StoredBytes, ObjectCount (hourly; dims resourceID, resourceDisplayName = bucket name, tier)
    https://docs.oracle.com/en-us/iaas/Content/Object/Reference/objectstoragemetrics.htm
  * oci_lbaas: httpRequests, httpResponses5xx, responseTimeHttpHeader, backendServers, unhealthyBackendServers, bytesReceived,
    bytesSent; dims resourceId, lbName, lbComponent (backendSet / loadBalancer / listener)
    https://docs.oracle.com/iaas/Content/Balance/Reference/loadbalancermetrics.htm
  * oci_queue: MessagesInQueueCount (isVisible), ConsumerLag (minutes), QueueSize; dead-letter count comes from queue stats
    https://docs.oracle.com/iaas/Content/queue/metrics.htm
  * oci_faas: FunctionInvocationCount, FunctionExecutionDuration (ms), FunctionResponseCount{responseType = Error|Throttled}
    https://docs.oracle.com/iaas/Content/Functions/Reference/functionsmetrics.htm
  * oci_autonomous_database: CpuUtilization, StorageUtilization, Sessions, CurrentLogons, FailedConnections; dims RESOURCEID,
    RESOURCENAME, deploymentType   https://docs.oracle.com/iaas/autonomous-database-serverless/doc/autonomous-monitor-metrics-list.html
  * Audit ListEvents: compartmentId, startTime, endTime (RFC 3339, minute granularity), page ← opc-next-page
    https://docs.oracle.com/en-us/iaas/tools/dotnet/latest/api/Oci.AuditService.Requests.ListEventsRequest.html
  * RequestSummarizedUsagesDetails {tenantId, timeUsageStarted, timeUsageEnded, granularity DAILY, queryType COST, groupBy
    [service, region, resourceId, …], groupByTag}  https://docs.oracle.com/en-us/iaas/tools/python/latest/api/usage_api/models/oci.usage_api.models.RequestSummarizedUsagesDetails.html
Not fetched in this build (names from the OCI metric references as remembered — flagged in the report): oci_nlb
(ProcessedBytes, HealthyBackendsPerNlb, UnhealthyBackendsPerNlb), oci_mysql_database (CPUUtilization, MemoryUtilization,
CurrentConnections, DbVolumeUtilization), oci_database (CpuUtilization, StorageUtilization, CurrentLogons), oci_redis
(CacheHitRatio? → we read MemoryUsagePercent / ConnectedClients / Evictions names cautiously), oci_oke
(UnschedulablePods, NodeStateFailed) and oci_blockstore (VolumeReadThroughput, VolumeWriteThroughput).
Nothing here was run against a real tenancy: tests use an httpx.MockTransport fake.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone, date
from typing import Any, Optional

import httpx

from cloud import oci
from cloudmon.base import (Budget, BudgetExhausted, CloudError, Collected, Cost, Event, Finding, Flow, Metric, Resource, parse_ts, now,
                           cidr_is_world, port_range_hits_sensitive, sev_name)

EXTRA_SERVICES = {
    "monitoring": "https://telemetry.{region}.oraclecloud.com/20180401",
    "objectstorage": "https://objectstorage.{region}.oraclecloud.com",
    "lb": "https://iaas.{region}.oraclecloud.com/20170115",
    "database": "https://database.{region}.oraclecloud.com/20160918",
    "mysql": "https://mysql.{region}.ocp.oraclecloud.com/20190415",
    "audit": "https://audit.{region}.oraclecloud.com/20190901",
    "usage": "https://usageapi.{region}.oci.oraclecloud.com/20200107",
    "logsearch": "https://loggingsearch.{region}.oci.oraclecloud.com/20190909",
    "oke": "https://containerengine.{region}.oci.oraclecloud.com/20180222",
    "functions": "https://functions.{region}.oci.oraclecloud.com/20181201",
    "queue": "https://messaging.{region}.oci.oraclecloud.com/20210201",
    "redis": "https://redis.{region}.oci.oraclecloud.com/20220315",
    "cloudguard": "https://cloudguard-cp-api.{region}.oci.oraclecloud.com/20200131",
    "network_firewall": "https://network-firewall.{region}.oci.oraclecloud.com/20230501",   # v9.28.0 traffic lists
}
RESOLUTION = "5m"
STEP_S = 300

# namespace → [(MQL metric expression, normalised name, unit, multiply-by)]; one query per metric for the whole
# compartment → every resource comes back as its own dimension set (resourceId).
NS_QUERIES: dict[str, list[tuple[str, str, str, float]]] = {
    "oci_computeagent": [("CpuUtilization[5m].mean()", "cpu_percent", "%", 1), ("MemoryUtilization[5m].mean()", "mem_percent", "%", 1),
                         ("NetworksBytesIn[5m].rate()", "net_in_bytes", "bytes", STEP_S), ("NetworksBytesOut[5m].rate()", "net_out_bytes", "bytes", STEP_S),
                         ("DiskBytesRead[5m].rate()", "disk_read_bytes", "bytes", STEP_S), ("DiskBytesWritten[5m].rate()", "disk_write_bytes", "bytes", STEP_S),
                         ("DiskIopsRead[5m].rate()", "disk_iops", "", 1)],
    "oci_lbaas": [("httpRequests[5m]{lbComponent = \"loadBalancer\"}.sum()", "lb_requests", "", 1),
                  ("httpResponses5xx[5m]{lbComponent = \"backendSet\"}.sum()", "lb_5xx", "", 1),
                  ("responseTimeHttpHeader[5m]{lbComponent = \"backendSet\"}.mean()", "lb_latency_ms", "ms", 1),
                  ("unhealthyBackendServers[5m]{lbComponent = \"backendSet\"}.max()", "lb_unhealthy_hosts", "", 1),
                  ("bytesReceived[5m]{lbComponent = \"loadBalancer\"}.sum()", "lb_bytes", "bytes", 1)],
    "oci_nlb": [("ProcessedBytes[5m].sum()", "lb_bytes", "bytes", 1), ("UnhealthyBackendsPerNlb[5m].max()", "lb_unhealthy_hosts", "", 1),
                ("HealthyBackendsPerNlb[5m].max()", "lb_healthy_hosts", "", 1)],
    "oci_objectstorage": [("StoredBytes[1h].max()", "bucket_size_bytes", "bytes", 1), ("ObjectCount[1h].max()", "bucket_objects", "", 1)],
    "oci_autonomous_database": [("CpuUtilization[5m].mean()", "db_cpu_percent", "%", 1), ("StorageUtilization[1h].mean()", "db_storage_percent", "%", 1),
                                ("Sessions[5m].max()", "db_connections", "", 1), ("FailedConnections[5m].sum()", "db_failed_connections", "", 1)],
    "oci_database": [("CpuUtilization[5m].mean()", "db_cpu_percent", "%", 1), ("StorageUtilization[1h].mean()", "db_storage_percent", "%", 1),
                     ("CurrentLogons[5m].max()", "db_connections", "", 1)],
    "oci_mysql_database": [("CPUUtilization[5m].mean()", "db_cpu_percent", "%", 1), ("MemoryUtilization[5m].mean()", "db_mem_percent", "%", 1),
                           ("CurrentConnections[5m].max()", "db_connections", "", 1), ("DbVolumeUtilization[5m].mean()", "db_storage_percent", "%", 1)],
    "oci_queue": [("MessagesInQueueCount[5m]{isVisible = \"true\"}.max()", "queue_depth", "", 1), ("ConsumerLag[5m].max()", "queue_oldest_s", "s", 60)],
    "oci_faas": [("FunctionInvocationCount[5m].sum()", "function_invocations", "", 1),
                 ("FunctionResponseCount[5m]{responseType = \"Error\"}.sum()", "function_errors", "", 1),
                 ("FunctionResponseCount[5m]{responseType = \"Throttled\"}.sum()", "function_throttles", "", 1),
                 ("FunctionExecutionDuration[5m].mean()", "function_duration_ms", "ms", 1)],
    "oci_redis": [("MemoryUsagePercent[5m].mean()", "cache_mem_percent", "%", 1), ("ConnectedClients[5m].max()", "cache_connections", "", 1),
                  ("EvictedKeys[5m].sum()", "cache_evictions", "", 1), ("KeyspaceHitRatio[5m].mean()", "cache_hit_percent", "%", 100)],
    "oci_oke": [("UnschedulablePods[5m].max()", "k8s_pods_pending", "", 1), ("NodeStateFailed[5m].max()", "k8s_nodes_failed", "", 1)],
}
NS_TYPE = {"oci_computeagent": "instance", "oci_lbaas": "lb", "oci_nlb": "lb", "oci_objectstorage": "bucket", "oci_autonomous_database": "db",
           "oci_database": "db", "oci_mysql_database": "db", "oci_queue": "queue", "oci_faas": "function", "oci_redis": "cache", "oci_oke": "k8s"}

SENSITIVE_AUDIT = {"CreateUser", "DeleteUser", "UpdateUser", "CreateGroup", "DeleteGroup", "AddUserToGroup", "RemoveUserFromGroup",
                   "CreatePolicy", "UpdatePolicy", "DeletePolicy", "UploadApiKey", "DeleteApiKey", "CreateAuthToken", "DeleteAuthToken",
                   "CreateCustomerSecretKey", "DeleteCustomerSecretKey", "CreateDynamicGroup", "UpdateDynamicGroup", "DeleteDynamicGroup",
                   "TerminateInstance", "DeleteBucket", "UpdateBucket", "UpdateSecurityList", "CreateSecurityList", "DeleteSecurityList",
                   "UpdateNetworkSecurityGroupSecurityRules", "AddNetworkSecurityGroupSecurityRules", "DeleteAutonomousDatabase",
                   "TerminateDbSystem", "DeleteDbSystem", "DeleteMysqlDbSystem", "UpdateInstance", "UpdateAutonomousDatabase"}
IAM_PREFIXES = ("CreateUser", "DeleteUser", "UpdateUser", "CreateGroup", "DeleteGroup", "AddUserToGroup", "RemoveUserFromGroup", "CreatePolicy",
                "UpdatePolicy", "DeletePolicy", "UploadApiKey", "DeleteApiKey", "CreateAuthToken", "DeleteAuthToken", "CreateCustomerSecretKey",
                "DeleteCustomerSecretKey", "CreateDynamicGroup", "UpdateDynamicGroup", "DeleteDynamicGroup", "UpdateAuthenticationPolicy")


class OciMonClient(oci.OciClient):
    """The provisioning client plus the monitoring / audit / usage / database / storage services and a Budget."""

    def __init__(self, creds: oci.Credentials, budget: Optional[Budget] = None, max_retries: int = 4, **kw):
        super().__init__(creds, max_retries=0, **kw)      # retries are driven by the Budget below (counted, backoff, Retry-After)
        self.budget = budget or Budget("oci")
        self.max_attempts = max_retries

    def url(self, service: str, path: str, params: Optional[dict] = None) -> str:
        base = EXTRA_SERVICES.get(service)
        if base:
            return base.format(region=self.creds.region) + path + oci.qs(params)
        return super().url(service, path, params)

    async def list_all(self, service: str, path: str, params: dict, op: str, max_pages: int = 20) -> list:
        """GET a list endpoint following opc-next-page; collection answers ({items: [...]}: Queue, Cache, Cloud Guard) are unwrapped."""
        out: list = []
        page = None
        for _ in range(max_pages):
            p = dict(params)
            if page:
                p["page"] = page
            data, h = await self.call(service, "GET", path, params=p, op=op)
            if isinstance(data, dict):
                data = data.get("items") or []
            out.extend(data or [])
            page = h.get("opc-next-page")
            if not page:
                break
        return out

    async def call(self, service: str, method: str, path: str, **kw):
        attempt = 0
        while True:
            await self.budget.take()
            try:
                return await super().call(service, method, path, **kw)
            except oci.OciError as e:
                throttled = e.status == 429 or e.code == "TooManyRequests"
                err = CloudError("oci", e.status, e.code, e.message, operation=e.operation, throttled=throttled,
                                 permission=e.code in ("NotAuthorizedOrNotFound", "NotAuthorized"), auth=e.code == "NotAuthenticated")
                retry = throttled or (e.status is not None and e.status >= 500) or (e.status is None and method.upper() == "GET")
                if retry and attempt < self.max_attempts:
                    attempt += 1
                    if await self.budget.backoff(attempt, None, throttled=throttled):
                        continue
                raise err from None

    # ── monitoring ────────────────────────────────────────────────────────────
    async def summarize(self, compartment_id: str, namespace: str, query: str, start: datetime, end: datetime, resolution: str = RESOLUTION) -> list[dict]:
        """POST /metrics/actions/summarizeMetricsData?compartmentId= with SummarizeMetricsDataDetails → [MetricData
        {namespace, name, dimensions, aggregatedDatapoints [{timestamp, value}]}]."""
        body = {"namespace": namespace, "query": query, "startTime": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "endTime": end.strftime("%Y-%m-%dT%H:%M:%SZ"), "resolution": resolution}
        data, _ = await self.call("monitoring", "POST", "/metrics/actions/summarizeMetricsData", params={"compartmentId": compartment_id},
                                  body=body, op=f"summarizeMetricsData {namespace}")
        return data or []

    # ── inventory ─────────────────────────────────────────────────────────────
    async def list_all_instances(self, compartment_id: str) -> list:
        return await self.list_all("core", "/instances", {"compartmentId": compartment_id, "limit": 100}, "list instances")

    async def list_volumes(self, compartment_id: str) -> list:
        return await self.list_all("core", "/volumes", {"compartmentId": compartment_id, "limit": 100}, "list volumes")

    async def list_volume_attachments(self, compartment_id: str) -> list:
        return await self.list_all("core", "/volumeAttachments", {"compartmentId": compartment_id, "limit": 100}, "list volume attachments")

    async def list_security_lists(self, compartment_id: str) -> list:
        return await self.list_all("core", "/securityLists", {"compartmentId": compartment_id, "limit": 100}, "list security lists")

    async def list_nsg_rules(self, nsg_id: str) -> list:
        return await self.list_all("core", f"/networkSecurityGroups/{nsg_id}/securityRules", {"direction": "INGRESS", "limit": 100}, "list NSG rules")

    async def list_nsgs(self, compartment_id: str) -> list:
        return await self.list_all("core", "/networkSecurityGroups", {"compartmentId": compartment_id, "limit": 100}, "list NSGs")

    async def os_namespace(self) -> str:
        return (await self.call("objectstorage", "GET", "/n", op="get object storage namespace"))[0]

    async def list_buckets(self, ns: str, compartment_id: str) -> list:
        return await self.list_all("objectstorage", f"/n/{ns}/b", {"compartmentId": compartment_id, "limit": 100}, "list buckets")

    async def get_bucket(self, ns: str, name: str) -> dict:
        return (await self.call("objectstorage", "GET", f"/n/{ns}/b/{name}", op=f"get bucket {name}"))[0] or {}

    async def list_lbs(self, compartment_id: str) -> list:
        return await self.list_all("lb", "/loadBalancers", {"compartmentId": compartment_id, "limit": 100}, "list load balancers")

    async def lb_health(self, lb_id: str) -> dict:
        return (await self.call("lb", "GET", f"/loadBalancers/{lb_id}/health", op="get load balancer health"))[0] or {}

    async def list_nlbs(self, compartment_id: str) -> list:
        return await self.list_all("nlb", "/networkLoadBalancers", {"compartmentId": compartment_id, "limit": 100}, "list network load balancers")

    async def list_adbs(self, compartment_id: str) -> list:
        return await self.list_all("database", "/autonomousDatabases", {"compartmentId": compartment_id, "limit": 100}, "list autonomous databases")

    async def list_db_systems(self, compartment_id: str) -> list:
        return await self.list_all("database", "/dbSystems", {"compartmentId": compartment_id, "limit": 100}, "list DB systems")

    async def list_mysql(self, compartment_id: str) -> list:
        return await self.list_all("mysql", "/dbSystems", {"compartmentId": compartment_id, "limit": 100}, "list MySQL DB systems")

    async def list_adb_backups(self, adb_id: str) -> list:
        return await self.list_all("database", "/autonomousDatabaseBackups", {"autonomousDatabaseId": adb_id, "limit": 20, "sortBy": "TIMECREATED",
                                                                              "sortOrder": "DESC"}, "list autonomous database backups", max_pages=1)

    async def list_oke(self, compartment_id: str) -> list:
        return await self.list_all("oke", "/clusters", {"compartmentId": compartment_id, "limit": 100}, "list OKE clusters")

    async def list_node_pools(self, compartment_id: str, cluster_id: str) -> list:
        return await self.list_all("oke", "/nodePools", {"compartmentId": compartment_id, "clusterId": cluster_id, "limit": 100}, "list node pools")

    async def list_functions(self, compartment_id: str) -> list:
        out = []
        for app in await self.list_all("functions", "/applications", {"compartmentId": compartment_id, "limit": 50}, "list function applications"):
            for f in await self.list_all("functions", "/functions", {"applicationId": app["id"], "limit": 50}, "list functions"):
                f["_app"] = app.get("displayName")
                out.append(f)
        return out

    async def list_queues(self, compartment_id: str) -> list:
        return await self.list_all("queue", "/queues", {"compartmentId": compartment_id, "limit": 100}, "list queues")

    async def list_redis(self, compartment_id: str) -> list:
        return await self.list_all("redis", "/redisClusters", {"compartmentId": compartment_id, "limit": 100}, "list OCI Cache clusters")

    async def list_problems(self, compartment_id: str, since: datetime) -> list:
        return await self.list_all("cloudguard", "/problems", {"compartmentId": compartment_id, "lifecycleState": "ACTIVE", "limit": 100,
                                                               "timeFirstDetectedGreaterThanOrEqualTo": since.strftime("%Y-%m-%dT%H:%M:%SZ")},
                                   "list Cloud Guard problems", max_pages=5)

    # ── audit / usage / logs ──────────────────────────────────────────────────
    async def audit_events(self, compartment_id: str, start: datetime, end: datetime, max_pages: int = 20) -> list:
        """GET /auditEvents?compartmentId&startTime&endTime (minute granularity), paged with opc-next-page."""
        s = start.replace(second=0, microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
        e = end.replace(second=0, microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
        return await self.list_all("audit", "/auditEvents", {"compartmentId": compartment_id, "startTime": s, "endTime": e}, "list audit events",
                                   max_pages=max_pages)

    async def usage(self, tenancy: str, start: date, end: date, group_by: list[str]) -> list[dict]:
        """POST /usage RequestSummarizedUsagesDetails (DAILY, COST) → {items: [UsageSummary {timeUsageStarted, service, region,
        resourceId, computedAmount, currency, …}]}; nextPage header `opc-next-page`."""
        body = {"tenantId": tenancy, "timeUsageStarted": f"{start.isoformat()}T00:00:00Z", "timeUsageEnded": f"{end.isoformat()}T00:00:00Z",
                "granularity": "DAILY", "queryType": "COST", "groupBy": group_by}
        out, page = [], None
        for _ in range(10):
            data, h = await self.call("usage", "POST", "/usage", params={"page": page, "limit": 500} if page else {"limit": 500}, body=body,
                                      op="request summarized usages")
            out.extend((data or {}).get("items") or [])
            page = h.get("opc-next-page")
            if not page:
                break
        return out

    async def search_logs(self, query: str, start: datetime, end: datetime, limit: int = 200) -> list[dict]:
        """POST /search SearchLogsDetails {searchQuery, timeStart, timeEnd, isReturnFieldInfo} → {results: [{data: {...}}]}."""
        body = {"searchQuery": query, "timeStart": start.strftime("%Y-%m-%dT%H:%M:%SZ"), "timeEnd": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "isReturnFieldInfo": False}
        data, _ = await self.call("logsearch", "POST", "/search", params={"limit": limit}, body=body, op="search logs")
        return [r.get("data") or r for r in ((data or {}).get("results") or [])]


def client_for(account_row, budget: Optional[Budget] = None, transport=None, sleep=None, interactive: bool = False) -> OciMonClient:
    """OciMonClient for a CloudAccounts row (the v9.0 OCI key) — same decryption as cloud.oci.client_for."""
    from utils.crypto import decrypt
    secret = json.loads(decrypt(account_row.key_enc) or "{}")
    key = oci.load_private_key(secret.get("private_key") or "", secret.get("passphrase") or None)
    creds = oci.Credentials(account_row.tenancy_ocid, account_row.user_ocid, account_row.fingerprint, key, account_row.region)
    kw = {"max_retries": 1, "timeout": 15.0} if interactive else {}
    return OciMonClient(creds, budget=budget, transport=transport or oci.TRANSPORT.get("t"), sleep=sleep or oci.TRANSPORT.get("sleep"), **kw)


# ── classification ───────────────────────────────────────────────────────────
def classify_audit(ev: dict) -> tuple[str, int, str, Optional[str], Optional[str], Optional[str], Optional[str]]:
    """(category, severity, outcome, actor, action, resource, source_ip) for an OCI audit event (data.{eventName,
    identity.principalName, request.action, response.status, resourceName, identity.ipAddress})."""
    d = ev.get("data") or {}
    name = d.get("eventName") or ev.get("eventType") or ""
    ident = d.get("identity") or {}
    resp = d.get("response") or {}
    status = str(resp.get("status") or "")
    outcome = "failure" if status and not status.startswith("2") else "success" if status else "unknown"
    cat, sev = "other", 1
    if name.startswith(IAM_PREFIXES):
        cat, sev = "iam", 3
    elif name in ("TerminateInstance", "DeleteBucket", "DeleteAutonomousDatabase", "TerminateDbSystem", "DeleteDbSystem", "DeleteMysqlDbSystem"):
        cat, sev = "compute" if "Instance" in name else "database" if "Db" in name or "Database" in name else "storage", 3
    elif "SecurityList" in name or "NetworkSecurityGroup" in name:
        cat, sev = "network", 3
    elif name in ("UpdateBucket",):
        cat, sev = "storage", 2
    elif name in ("UpdateInstance", "LaunchInstance", "InstanceAction", "UpdateAutonomousDatabase", "UpdateDbSystem"):
        cat, sev = "compute" if "Instance" in name else "database", 2
    elif name.startswith(("Get", "List", "Head")):
        cat, sev = "other", 0
    if outcome == "failure" and sev < 2:
        sev = 2
    return cat, sev, outcome, ident.get("principalName") or ident.get("principalId"), name, d.get("resourceName") or d.get("resourceId"), ident.get("ipAddress")


def _open_ports(rules: list[dict]) -> list[int]:
    out: list[int] = []
    for r in rules or []:
        if not cidr_is_world(r.get("source")):
            continue
        proto = str(r.get("protocol"))
        if proto == "all":
            out += port_range_hits_sensitive(None, None)
        elif proto == "6":
            rng = (r.get("tcpOptions") or {}).get("destinationPortRange")
            out += port_range_hits_sensitive(rng.get("min") if rng else None, rng.get("max") if rng else None)
    return sorted(set(out))


def _tags(x: dict) -> dict:
    t = dict(x.get("freeformTags") or {})
    for ns, kv in (x.get("definedTags") or {}).items():
        for k, v in (kv or {}).items():
            t[f"{ns}.{k}"] = str(v)
    return t


# ── collection ───────────────────────────────────────────────────────────────
FLOW_QUERY = "search \"{comp}\" | where type = 'com.oraclecloud.vcn.flowlogs.DataEvent'"


def parse_flow(row: dict) -> Optional[Flow]:
    """One VCN flow log record (Logging search result `data`): logContent.data {sourceAddress, destinationAddress,
    sourcePort, destinationPort, protocol (6/17), action ACCEPT|REJECT, bytesOut, packets, startTime (epoch s)};
    logContent.oracle {vcnocid, vnicsubnetocid}."""
    lc = row.get("logContent") or row
    d = lc.get("data") or {}
    o = lc.get("oracle") or {}
    if not d.get("sourceAddress") or not d.get("destinationAddress"):
        return None
    ts = parse_ts(d.get("startTime")) or parse_ts((row.get("datetime") or 0) / 1000 if row.get("datetime") else None) or now()
    proto = {6: "tcp", 17: "udp", 1: "icmp"}.get(d.get("protocol"), str(d.get("protocol") or ""))
    return Flow(ts, d.get("sourceAddress"), d.get("destinationAddress"), int(d.get("destinationPort") or 0) or None, proto, int(d.get("bytesOut") or 0),
                (d.get("action") or "ACCEPT").upper(), int(d.get("packets") or 0) or None, int(d.get("sourcePort") or 0) or None, o.get("vcnocid"), o.get("vnicsubnetocid"),
                "vcn_flow", {})


async def logs(client: OciMonClient, acct, resource, *, q: Optional[str], level: str, hours: float, source: Optional[str], limit: int) -> dict:
    """Service logs through OCI Logging search: the compartment's logs whose `source` / resource matches the
    resource name or OCID (Autonomous DB, MySQL, OKE, Functions, LB access / error logs — whatever has a Logging
    log configured). `source` narrows to one log type (listed in the answer)."""
    from cloudmon.collector import filter_lines
    comp = (resource.attributes or {}).get("compartment") or (acct.config or {}).get("compartments", [None])[0]
    if not comp:
        return {"lines": [], "sources": [], "note": "no compartment known for this resource"}
    rid, name = resource.resource_id, resource.name or ""
    end = now()
    start = end - timedelta(hours=hours)
    query = f"search \"{comp}\" | where logContent.oracle.resourceid = '{rid}' or logContent.oracle.resourceId = '{rid}'"
    if source:
        query += f" | where type = '{source}'"
    rows = await client.search_logs(query, start, end, limit=min(limit, 1000))
    lines, types = [], set()
    for r in rows:
        lc = r.get("logContent") or r
        d = lc.get("data") or {}
        types.add(lc.get("type") or "")
        msg = d.get("message") or d.get("msg") or json.dumps(d)[:400]
        lvl = str(d.get("level") or d.get("severity") or ("error" if re.search(r"\b(ORA-\d+|ERROR|FATAL|PANIC)\b", msg) else "warning" if "WARN" in msg.upper() else "info")).lower()
        ts = parse_ts((r.get("datetime") or 0) / 1000 if r.get("datetime") else lc.get("time"))
        lines.append({"at": ts.isoformat() if ts else None, "level": lvl, "message": msg, "source": lc.get("type")})
    out = filter_lines(lines, q, level, limit)
    return {"lines": out, "sources": sorted(t for t in types if t), "note": None if rows else
            f"OCI Logging returned nothing for {name or rid} in the last {hours:g} h — enable a service log (Logging → Logs) for this resource."}


async def collect(client: OciMonClient, tenancy: str, compartments: list[str], state: dict, *, events_since: datetime, events_until: datetime,
                  metrics_since: datetime, cost_days: int = 7, feeds: Optional[set] = None, region: str = "", flows_since: Optional[datetime] = None) -> Collected:
    """One OCI sync for the given compartments: inventory (compute, block volumes, security lists / NSGs, object
    storage, LB / NLB, Autonomous DB, DB systems, MySQL HeatWave, OKE, Functions, Queue, OCI Cache) → Monitoring
    (one MQL query per metric and namespace per compartment) → Audit → Cloud Guard → Usage API; bounded by the
    client's Budget (BudgetExhausted keeps what was collected and sets `partial`)."""
    feeds = feeds or {"inventory", "metrics", "events", "findings", "cost"}
    c = Collected()
    end = now().replace(microsecond=0)
    end = end - timedelta(seconds=(end.minute * 60 + end.second) % STEP_S)
    names: dict[str, str] = {}
    try:
        ns = None
        for comp in compartments:
            if "inventory" in feeds:
                vnics: dict[str, str] = {}
                try:
                    for a in await client.list_vnic_attachments(comp):
                        if a.get("lifecycleState") == "ATTACHED" and a.get("vnicId") and a.get("instanceId") not in vnics:
                            vnics[a["instanceId"]] = a["vnicId"]
                except CloudError as e:
                    if not e.permission:
                        raise
                for i in await client.list_all_instances(comp):
                    sc = i.get("shapeConfig") or {}
                    ips: dict = {}
                    if vnics.get(i["id"]) and len(vnics) <= 60:
                        try:
                            v = await client.get_vnic(vnics[i["id"]])
                            ips = {"private_ip": v.get("privateIp"), "public_ip": v.get("publicIp"), "subnet": v.get("subnetId")}
                        except CloudError as e:
                            if not e.permission:
                                raise
                    c.resources.append(Resource("instance", i["id"], i.get("displayName"), region, (i.get("lifecycleState") or "").lower(), _tags(i),
                                                {"shape": i.get("shape"), "ocpus": sc.get("ocpus"), "memory_gb": sc.get("memoryInGBs"),
                                                 "availability_domain": i.get("availabilityDomain"), "compartment": comp, "launched": i.get("timeCreated"),
                                                 "fault_domain": i.get("faultDomain"), "public": bool(ips.get("public_ip")), **ips}))
                att = {}
                for a in await client.list_volume_attachments(comp):
                    if a.get("lifecycleState") == "ATTACHED":
                        att[a.get("volumeId")] = a.get("instanceId")
                for v in await client.list_volumes(comp):
                    c.resources.append(Resource("volume", v["id"], v.get("displayName"), region, (v.get("lifecycleState") or "").lower(), _tags(v),
                                                {"size_gb": v.get("sizeInGBs"), "vpus_per_gb": v.get("vpusPerGB"), "attached_to": att.get(v["id"]),
                                                 "compartment": comp, "backup_policy": v.get("backupPolicyId") or (v.get("volumeBackupPolicyAssignment") or {}).get("policyId")}))
                for sl in await client.list_security_lists(comp):
                    ports = _open_ports(sl.get("ingressSecurityRules") or [])
                    c.resources.append(Resource("sg", sl["id"], sl.get("displayName"), region, "open-to-world" if ports else "ok", _tags(sl),
                                                {"kind": "security_list", "vcn": sl.get("vcnId"), "world_open_sensitive_ports": ports,
                                                 "ingress": sl.get("ingressSecurityRules"), "compartment": comp}))
                for g in await client.list_nsgs(comp):
                    try:
                        rules = await client.list_nsg_rules(g["id"])
                    except CloudError as e:
                        if e.permission:
                            rules = []
                        else:
                            raise
                    ports = _open_ports(rules)
                    c.resources.append(Resource("sg", g["id"], g.get("displayName"), region, "open-to-world" if ports else "ok", _tags(g),
                                                {"kind": "nsg", "vcn": g.get("vcnId"), "world_open_sensitive_ports": ports, "ingress": rules, "compartment": comp}))
                try:
                    ns = ns or await client.os_namespace()
                    for b in await client.list_buckets(ns, comp):
                        public = None
                        try:
                            det = await client.get_bucket(ns, b["name"])
                            public = (det.get("publicAccessType") or "NoPublicAccess") != "NoPublicAccess"
                        except CloudError as e:
                            if not e.permission:
                                raise
                        c.resources.append(Resource("bucket", f"{ns}/{b['name']}", b["name"], region, "available", _tags(b),
                                                    {"namespace": ns, "public": public, "created": b.get("timeCreated"), "compartment": comp}))
                except CloudError as e:
                    if e.permission:
                        c.notes.append(f"object storage not readable ({e.code}) — allow group … to read buckets in compartment")
                    else:
                        raise
                for lb in await client.list_lbs(comp):
                    unhealthy, total = 0, 0
                    try:
                        h = await client.lb_health(lb["id"])
                        unhealthy = int(h.get("criticalStateBackendSetNamesCount") or 0) + int(h.get("warningStateBackendSetNamesCount") or 0)
                        total = int(h.get("totalBackendSetCount") or 0)
                    except CloudError as e:
                        if not e.permission:
                            raise
                    c.resources.append(Resource("lb", lb["id"], lb.get("displayName"), region, (lb.get("lifecycleState") or "").lower(), _tags(lb),
                                                {"kind": "lb", "shape": lb.get("shapeName"), "public": not lb.get("isPrivate"),
                                                 "ips": [a.get("ipAddress") for a in lb.get("ipAddresses") or []], "backend_sets": total,
                                                 "unhealthy_backend_sets": unhealthy, "compartment": comp}))
                for n in await client.list_nlbs(comp):
                    c.resources.append(Resource("lb", n["id"], n.get("displayName"), region, (n.get("lifecycleState") or "").lower(), _tags(n),
                                                {"kind": "nlb", "public": not n.get("isPrivate"), "ips": [a.get("ipAddress") for a in n.get("ipAddresses") or []],
                                                 "compartment": comp}))
                for d in await client.list_adbs(comp):
                    backup_age_h = None
                    try:
                        bk = await client.list_adb_backups(d["id"])
                        ok = [b for b in bk if b.get("lifecycleState") == "ACTIVE" and b.get("timeEnded")]
                        if ok:
                            t = parse_ts(ok[0]["timeEnded"])
                            backup_age_h = round((now() - t).total_seconds() / 3600, 1) if t else None
                    except CloudError as e:
                        if not e.permission:
                            raise
                    c.resources.append(Resource("db", d["id"], d.get("dbName") or d.get("displayName"), region, (d.get("lifecycleState") or "").lower(), _tags(d),
                                                {"engine": "oracle-autonomous", "version": d.get("dbVersion"), "workload": d.get("dbWorkload"),
                                                 "ocpus": d.get("cpuCoreCount") or d.get("computeCount"), "storage_tb": d.get("dataStorageSizeInTBs"),
                                                 "storage_gb": d.get("dataStorageSizeInGBs"), "connections_limit": None, "endpoint": (d.get("connectionStrings") or {}).get("high"),
                                                 "data_guard": d.get("isDataGuardEnabled"), "dg_role": d.get("role"), "standby_lag_s": (d.get("standbyDb") or {}).get("lagTimeInSeconds"),
                                                 "backup_age_h": backup_age_h, "auto_scaling": d.get("isAutoScalingEnabled"), "compartment": comp,
                                                 "maintenance": (d.get("nextMaintenanceRunId") or None), "ns": "oci_autonomous_database"}))
                    if backup_age_h is not None:
                        c.metrics.append(Metric(end, "db", d["id"], "db_backup_age_h", float(backup_age_h), "h", region, d.get("dbName"), {"raw": "ListAutonomousDatabaseBackups"}))
                    lag = (d.get("standbyDb") or {}).get("lagTimeInSeconds")
                    if lag is not None:
                        c.metrics.append(Metric(end, "db", d["id"], "db_replica_lag_s", float(lag), "s", region, d.get("dbName"), {"raw": "standbyDb.lagTimeInSeconds"}))
                for s in await client.list_db_systems(comp):
                    c.resources.append(Resource("db", s["id"], s.get("displayName"), region, (s.get("lifecycleState") or "").lower(), _tags(s),
                                                {"engine": "oracle-dbsystem", "version": s.get("version"), "shape": s.get("shape"), "cpu_cores": s.get("cpuCoreCount"),
                                                 "storage_gb": s.get("dataStoragePercentage"), "endpoint": s.get("hostname"), "nodes": s.get("nodeCount"),
                                                 "compartment": comp, "ns": "oci_database"}))
                try:
                    for m in await client.list_mysql(comp):
                        c.resources.append(Resource("db", m["id"], m.get("displayName"), region, (m.get("lifecycleState") or "").lower(), _tags(m),
                                                    {"engine": "mysql-heatwave", "version": m.get("mysqlVersion"), "shape": m.get("shapeName"),
                                                     "storage_gb": m.get("dataStorageSizeInGBs"), "endpoint": (m.get("endpoints") or [{}])[0].get("hostname"),
                                                     "port": (m.get("endpoints") or [{}])[0].get("port"), "ha": m.get("isHighlyAvailable"),
                                                     "heatwave": m.get("isHeatWaveClusterAttached"), "compartment": comp, "ns": "oci_mysql_database"}))
                except CloudError as e:
                    if not e.permission:
                        raise
                for k in await client.list_oke(comp):
                    nodes = 0
                    try:
                        for np_ in await client.list_node_pools(comp, k["id"]):
                            nodes += int((np_.get("nodeConfigDetails") or {}).get("size") or len(np_.get("nodes") or []))
                    except CloudError as e:
                        if not e.permission:
                            raise
                    c.resources.append(Resource("k8s", k["id"], k.get("name"), region, (k.get("lifecycleState") or "").lower(), _tags(k),
                                                {"version": k.get("kubernetesVersion"), "nodes": nodes, "compartment": comp, "ns": "oci_oke"}))
                    c.metrics.append(Metric(end, "k8s", k["id"], "k8s_nodes_total", float(nodes), "", region, k.get("name"), {"raw": "ListNodePools"}))
                try:
                    for f in await client.list_functions(comp):
                        c.resources.append(Resource("function", f["id"], f"{f.get('_app')}.{f.get('displayName')}", region, (f.get("lifecycleState") or "").lower(), _tags(f),
                                                    {"memory_mb": f.get("memoryInMBs"), "timeout_s": f.get("timeoutInSeconds"), "application": f.get("_app"), "compartment": comp, "ns": "oci_faas"}))
                except CloudError as e:
                    if not e.permission:
                        raise
                try:
                    for q in await client.list_queues(comp):
                        c.resources.append(Resource("queue", q["id"], q.get("displayName"), region, (q.get("lifecycleState") or "").lower(), _tags(q),
                                                    {"dead_letter_queue": bool(q.get("deadLetterQueueDeliveryCount")), "retention_s": q.get("retentionInSeconds"), "compartment": comp, "ns": "oci_queue"}))
                except CloudError as e:
                    if not e.permission:
                        raise
                try:
                    for r in await client.list_redis(comp):
                        c.resources.append(Resource("cache", r["id"], r.get("displayName"), region, (r.get("lifecycleState") or "").lower(), _tags(r),
                                                    {"engine": "redis", "version": r.get("softwareVersion"), "nodes": r.get("nodeCount"), "memory_gb": r.get("nodeMemoryInGBs"),
                                                     "endpoint": r.get("primaryFqdn"), "compartment": comp, "ns": "oci_redis"}))
                except CloudError as e:
                    if not e.permission:
                        raise
                names.update({r.resource_id: r.name for r in c.resources if r.name})
            # metrics — one MQL per namespace & metric for this compartment
            if "metrics" in feeds:
                present = {r.attributes.get("ns") or {"instance": "oci_computeagent", "bucket": "oci_objectstorage"}.get(r.resource_type)
                           for r in c.resources if r.attributes.get("compartment") == comp}
                lbs = [r for r in c.resources if r.resource_type == "lb" and r.attributes.get("compartment") == comp]
                if any(r.attributes.get("kind") == "lb" for r in lbs):
                    present.add("oci_lbaas")
                if any(r.attributes.get("kind") == "nlb" for r in lbs):
                    present.add("oci_nlb")
                if "inventory" not in feeds:
                    present = set(NS_QUERIES)
                for nsname, queries in NS_QUERIES.items():
                    if nsname not in present:
                        continue
                    rtype = NS_TYPE[nsname]
                    for q, norm, unit, mult in queries:
                        try:
                            series = await client.summarize(comp, nsname, q, metrics_since, end)
                        except CloudError as e:
                            if e.permission:
                                c.notes.append(f"{nsname}: metrics not readable ({e.code}) — allow group … to read metrics in compartment")
                                break
                            if e.status == 404 or e.code in ("InvalidParameter",):
                                c.notes.append(f"{nsname} {q.split('[')[0]}: {e.message[:120]}")
                                continue
                            raise
                        for md in series:
                            dims = md.get("dimensions") or {}
                            rid = dims.get("resourceId") or dims.get("RESOURCEID") or dims.get("resourceID") or ""
                            if nsname == "oci_objectstorage":
                                bname = dims.get("resourceDisplayName") or ""
                                rid = f"{ns}/{bname}" if ns else bname
                            if not rid:
                                continue
                            rname = names.get(rid) or dims.get("resourceDisplayName") or dims.get("RESOURCENAME") or dims.get("lbName") or dims.get("queueName")
                            for p in md.get("aggregatedDatapoints") or []:
                                ts = parse_ts(p.get("timestamp"))
                                if ts is None or ts <= metrics_since or p.get("value") is None:
                                    continue
                                c.metrics.append(Metric(ts, rtype, rid, norm, float(p["value"]) * mult, unit, region, rname, {"raw": md.get("name"), "namespace": nsname}))
            # audit
            if "events" in feeds:
                for ev in await client.audit_events(comp, events_since, events_until):
                    cat, sev, outcome, actor, action, res, ip = classify_audit(ev)
                    if sev == 0:
                        continue            # read-only Get/List calls are noise
                    c.events.append(Event(parse_ts(ev.get("eventTime")) or now(), ev.get("eventId"), actor, action, ev.get("source"), res, region, ip, outcome, None,
                                          {"category": cat, "severity": sev, "compartment": (ev.get("data") or {}).get("compartmentName"),
                                           "request": {k: (ev.get("data") or {}).get("request", {}).get(k) for k in ("action", "path")},
                                           "status": ((ev.get("data") or {}).get("response") or {}).get("status"), "eventType": ev.get("eventType")}))
            if "flows" in feeds:
                try:
                    for row in await client.search_logs(FLOW_QUERY.format(comp=comp), flows_since or (events_until - timedelta(minutes=15)), events_until, limit=1000):
                        fl = parse_flow(row)
                        if fl:
                            c.flows.append(fl)
                except CloudError as e:
                    if e.permission or e.status in (400, 404):
                        c.notes.append(f"VCN flow logs not readable in {comp[-12:]} ({e.code}) — enable VCN flow logs into Logging and allow read log-content")
                    else:
                        raise
            if "findings" in feeds:
                try:
                    since = parse_ts(state.get("findings_since")) or (now() - timedelta(days=30))
                    for p in await client.list_problems(comp, since):
                        c.findings.append(Finding("CloudGuard", p["id"], sev_name(p.get("riskLevel")), p.get("detectorRuleId") or p.get("labels"),
                                                  p.get("description"), p.get("detectorRuleId"), p.get("resourceName") or p.get("resourceId"), p.get("resourceType"),
                                                  p.get("region") or region, "active" if p.get("lifecycleDetail") == "OPEN" else "resolved",
                                                  parse_ts(p.get("timeFirstDetected")), parse_ts(p.get("timeLastDetected")), {"labels": p.get("labels")}))
                except CloudError as e:
                    if e.permission or e.status == 404:
                        c.notes.append(f"Cloud Guard not readable in {comp[-12:]} ({e.code})")
                    else:
                        raise
        if "cost" in feeds:
            today = now().date()
            try:
                for u in await client.usage(tenancy, today - timedelta(days=cost_days), today + timedelta(days=1), ["service", "region", "resourceId"]):
                    day = parse_ts(u.get("timeUsageStarted"))
                    amt = u.get("computedAmount")
                    if day is None or amt is None:
                        continue
                    c.costs.append(Cost(day.date(), (u.get("service") or "?")[:250], float(amt), u.get("currency"), False,
                                        region=u.get("region") or "", resource_id=u.get("resourceId") or ""))
            except CloudError as e:
                if e.permission:
                    c.notes.append(f"cost not readable ({e.code}) — allow group … to read usage-reports in tenancy")
                else:
                    raise
    except BudgetExhausted as e:
        c.partial = True
        c.notes.append(str(e))
    return c
