"""Azure through a service principal (tenant / client / secret → OAuth2 client-credentials token for
https://management.azure.com/.default) and Azure Resource Manager:

    GET  /subscriptions?api-version=2022-12-01                                             the principal's subscriptions
    GET  /subscriptions/{s}/resources?api-version=2021-04-01[&$filter]                     the resource list (nextLink paging)
    GET  /subscriptions/{s}/providers/Microsoft.Compute/virtualMachines?api-version=2024-03-01&statusOnly=true  VMs + power state
    GET  {resourceId}/providers/Microsoft.Insights/metrics?api-version=2023-10-01&timespan=&interval=PT5M&metricnames=&aggregation=
         Azure Monitor metrics (verified: https://learn.microsoft.com/rest/api/monitor/Metrics/List — timespan "start/end",
         interval ISO 8601, metricnames comma list ≤ 20, aggregation average|total|maximum|minimum; response value[].name.value,
         value[].unit, value[].timeseries[].data[] {timeStamp, average, total, maximum, minimum})
    GET  /subscriptions/{s}/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter=eventTimestamp ge '…' and eventTimestamp le '…'
         Activity Log (verified: https://learn.microsoft.com/en-us/rest/api/monitor/activitylogs/list — value[] {eventTimestamp,
         operationName.value, caller, status.value, resourceId, category.value, level, httpRequest.clientIpAddress}, nextLink)
    POST /subscriptions/{s}/providers/Microsoft.CostManagement/query?api-version=2023-11-01   Cost Management (ActualCost, Daily,
         grouping ServiceName / ResourceLocation / ResourceId; columns + rows answer) — field names from the Cost Management
         Query API reference as remembered; not fetched in this build
    GET  /subscriptions/{s}/providers/Microsoft.Security/alerts?api-version=2022-01-01       Defender for Cloud alerts
    GET  /subscriptions/{s}/providers/Microsoft.Network/networkSecurityGroups?api-version=2023-09-01   NSG rules (open to Internet)
    POST https://api.loganalytics.io/v1/workspaces/{id}/query {query, timespan}            NSG / VNet flow logs and diagnostics logs
         (Log Analytics; the workspace id comes from config.log_analytics_workspace)
Metric names per resource type (Azure Monitor supported metrics): VMs Percentage CPU, Available Memory Bytes, Network In Total,
Network Out Total, Disk Read Bytes, Disk Write Bytes; Azure Database for PostgreSQL / MySQL flexible servers cpu_percent,
memory_percent, active_connections, storage_percent, replication_lag_in_seconds (PostgreSQL: physical_replication_delay_in_seconds);
Azure SQL cpu_percent, storage_percent, connection_successful; Load balancer (standard) DipAvailability; Application Gateway
TotalRequests, ResponseStatus, BackendResponseLatency, UnhealthyHostCount; Azure Cache for Redis cachehits/cachemisses,
usedmemorypercentage, connectedclients, evictedkeys; Service Bus ActiveMessages, DeadletteredMessages; Functions FunctionExecutionCount;
AKS kube_pod_status_phase / kube_node_status_condition. Nothing here was run against a real tenant.
"""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone, date
from typing import Any, Optional
from urllib.parse import quote

import httpx

from cloudmon.base import (Budget, BudgetExhausted, CloudError, Collected, Cost, Event, Finding, Flow, Metric, Resource, parse_ts, now,
                           cidr_is_world, port_range_hits_sensitive, sev_name)

ARM = "https://management.azure.com"
LOGIN = "https://login.microsoftonline.com"
LOGS = "https://api.loganalytics.io"
INTERVAL = "PT5M"
STEP_S = 300

# ARM resource type → (our type, [(metric name, normalised, aggregation, unit, multiplier)])
TYPE_METRICS: dict[str, tuple[str, list]] = {
    "microsoft.compute/virtualmachines": ("instance", [("Percentage CPU", "cpu_percent", "average", "%", 1), ("Available Memory Bytes", "mem_available_bytes", "average", "bytes", 1),
                                                       ("Network In Total", "net_in_bytes", "total", "bytes", 1), ("Network Out Total", "net_out_bytes", "total", "bytes", 1),
                                                       ("Disk Read Bytes", "disk_read_bytes", "total", "bytes", 1), ("Disk Write Bytes", "disk_write_bytes", "total", "bytes", 1)]),
    "microsoft.dbforpostgresql/flexibleservers": ("db", [("cpu_percent", "db_cpu_percent", "average", "%", 1), ("memory_percent", "db_mem_percent", "average", "%", 1),
                                                         ("active_connections", "db_connections", "average", "", 1), ("storage_percent", "db_storage_percent", "average", "%", 1),
                                                         ("physical_replication_delay_in_seconds", "db_replica_lag_s", "maximum", "s", 1)]),
    "microsoft.dbformysql/flexibleservers": ("db", [("cpu_percent", "db_cpu_percent", "average", "%", 1), ("memory_percent", "db_mem_percent", "average", "%", 1),
                                                    ("active_connections", "db_connections", "average", "", 1), ("storage_percent", "db_storage_percent", "average", "%", 1),
                                                    ("replication_lag", "db_replica_lag_s", "maximum", "s", 1)]),
    "microsoft.sql/servers/databases": ("db", [("cpu_percent", "db_cpu_percent", "average", "%", 1), ("storage_percent", "db_storage_percent", "average", "%", 1),
                                               ("sessions_count", "db_connections", "average", "", 1), ("dtu_consumption_percent", "db_dtu_percent", "average", "%", 1)]),
    "microsoft.network/applicationgateways": ("lb", [("TotalRequests", "lb_requests", "total", "", 1), ("ResponseStatus", "lb_5xx", "total", "", 1),
                                                     ("BackendResponseLatency", "lb_latency_ms", "average", "ms", 1), ("UnhealthyHostCount", "lb_unhealthy_hosts", "maximum", "", 1),
                                                     ("HealthyHostCount", "lb_healthy_hosts", "maximum", "", 1)]),
    "microsoft.network/loadbalancers": ("lb", [("ByteCount", "lb_bytes", "total", "bytes", 1), ("DipAvailability", "lb_backend_availability", "average", "%", 1)]),
    "microsoft.cache/redis": ("cache", [("usedmemorypercentage", "cache_mem_percent", "average", "%", 1), ("connectedclients", "cache_connections", "maximum", "", 1),
                                        ("evictedkeys", "cache_evictions", "total", "", 1), ("cachehits", "cache_hits", "total", "", 1), ("cachemisses", "cache_misses", "total", "", 1)]),
    "microsoft.servicebus/namespaces": ("queue", [("ActiveMessages", "queue_depth", "average", "", 1), ("DeadletteredMessages", "queue_dlq", "average", "", 1)]),
    "microsoft.web/sites": ("function", [("FunctionExecutionCount", "function_invocations", "total", "", 1), ("Http5xx", "function_errors", "total", "", 1),
                                         ("HttpResponseTime", "function_duration_ms", "average", "ms", 1000)]),
    "microsoft.containerservice/managedclusters": ("k8s", [("kube_node_status_condition", "k8s_nodes_ready", "average", "", 1), ("kube_pod_status_phase", "k8s_pods_running", "average", "", 1)]),
    "microsoft.storage/storageaccounts": ("bucket", [("UsedCapacity", "bucket_size_bytes", "average", "bytes", 1)]),
}
SENSITIVE_OPS = re.compile(r"microsoft\.authorization/(roleassignments|roledefinitions|policyassignments)/(write|delete)|microsoft\.compute/virtualmachines/delete|"
                           r"microsoft\.network/networksecuritygroups/(securityrules/)?(write|delete)|microsoft\.storage/storageaccounts/(write|delete|listkeys/action)|"
                           r"microsoft\.keyvault/vaults/(write|delete)|microsoft\.sql/servers/(databases/)?delete|microsoft\.dbfor\w+/flexibleservers/delete", re.I)


class AzureClient:
    """ARM + Azure Monitor + Log Analytics over httpx; `transport` plugs httpx.MockTransport in tests."""

    def __init__(self, tenant_id: str, client_id: str, client_secret: str, budget: Optional[Budget] = None, transport=None, timeout: float = 30.0, max_attempts: int = 4):
        self.tenant, self.client_id, self.secret = tenant_id, client_id, client_secret
        self.budget = budget or Budget("azure")
        self.max_attempts = max_attempts
        self._http = httpx.AsyncClient(transport=transport, timeout=httpx.Timeout(timeout, connect=10.0), headers={"user-agent": "GuardLynx-CloudMon/9.2"})
        self._tokens: dict[str, tuple[str, float]] = {}

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        await self._http.aclose()

    async def token(self, scope: str = "https://management.azure.com/.default") -> str:
        """OAuth2 client credentials: POST {LOGIN}/{tenant}/oauth2/v2.0/token grant_type=client_credentials&client_id&client_secret&scope."""
        tok = self._tokens.get(scope)
        if tok and tok[1] > time.monotonic() + 60:
            return tok[0]
        await self.budget.take()
        try:
            r = await self._http.post(f"{LOGIN}/{self.tenant}/oauth2/v2.0/token", data={"grant_type": "client_credentials", "client_id": self.client_id, "client_secret": self.secret, "scope": scope})
        except httpx.TransportError as e:
            raise CloudError("azure", None, "NetworkError", f"cannot reach {LOGIN}: {e.__class__.__name__}") from None
        if r.status_code != 200:
            try:
                j = r.json()
                code, msg = j.get("error", "auth"), j.get("error_description", r.text[:200])
            except ValueError:
                code, msg = "auth", r.text[:200]
            raise CloudError("azure", r.status_code, code, f"token request refused: {msg[:300]}", auth=True)
        j = r.json()
        self._tokens[scope] = (j["access_token"], time.monotonic() + float(j.get("expires_in", 3600)))
        return j["access_token"]

    async def request(self, method: str, url: str, *, body: Optional[dict] = None, scope: str = "https://management.azure.com/.default", op: str = "") -> Any:
        attempt = 0
        while True:
            await self.budget.take()
            tok = await self.token(scope)
            try:
                r = await self._http.request(method, url, json=body, headers={"authorization": f"Bearer {tok}", "accept": "application/json"})
            except httpx.TimeoutException:
                err, retry = CloudError("azure", None, "Timeout", f"no answer within the timeout ({op})", operation=op), True
            except httpx.TransportError as e:
                err, retry = CloudError("azure", None, "NetworkError", f"{e.__class__.__name__}: {e}"[:300], operation=op), True
            else:
                if r.status_code in (200, 201, 202, 204):
                    try:
                        return r.json() if r.content else {}
                    except ValueError:
                        return {}
                code, msg = "Error", r.text[:300]
                try:
                    j = r.json()
                    e = j.get("error") or j
                    code, msg = str(e.get("code") or code), str(e.get("message") or msg)
                except ValueError:
                    pass
                throttled = r.status_code == 429 or code in ("TooManyRequests", "ResponseThrottled")
                err = CloudError("azure", r.status_code, code, msg, operation=op, throttled=throttled, permission=r.status_code == 403 or code in ("AuthorizationFailed",),
                                 auth=r.status_code == 401 or code in ("InvalidAuthenticationToken", "ExpiredAuthenticationToken"))
                retry = throttled or r.status_code >= 500
                if retry and attempt < self.max_attempts:
                    ra = r.headers.get("retry-after")
                    attempt += 1
                    if await self.budget.backoff(attempt, float(ra) if ra and ra.isdigit() else None, throttled=throttled):
                        continue
                raise err
            if retry and attempt < self.max_attempts:
                attempt += 1
                if await self.budget.backoff(attempt, None, throttled=False):
                    continue
            raise err

    async def paged(self, url: str, op: str, max_pages: int = 20) -> list:
        out = []
        for _ in range(max_pages):
            j = await self.request("GET", url, op=op)
            out.extend(j.get("value") or [])
            url = j.get("nextLink")
            if not url:
                break
        return out

    async def list_subscriptions(self) -> list[dict]:
        return await self.paged(f"{ARM}/subscriptions?api-version=2022-12-01", "list subscriptions")

    async def list_resources(self, sub: str) -> list[dict]:
        return await self.paged(f"{ARM}/subscriptions/{sub}/resources?api-version=2021-04-01", "list resources")

    async def list_vms(self, sub: str) -> list[dict]:
        return await self.paged(f"{ARM}/subscriptions/{sub}/providers/Microsoft.Compute/virtualMachines?api-version=2024-03-01&statusOnly=true", "list virtual machines")

    async def list_nsgs(self, sub: str) -> list[dict]:
        return await self.paged(f"{ARM}/subscriptions/{sub}/providers/Microsoft.Network/networkSecurityGroups?api-version=2023-09-01", "list network security groups")

    async def metrics(self, resource_id: str, names: list[str], agg: str, start: datetime, end: datetime, namespace: Optional[str] = None) -> list[dict]:
        ts = f"{start.strftime('%Y-%m-%dT%H:%M:%SZ')}/{end.strftime('%Y-%m-%dT%H:%M:%SZ')}"
        url = (f"{ARM}{resource_id}/providers/Microsoft.Insights/metrics?api-version=2023-10-01&timespan={ts}&interval={INTERVAL}"
               f"&metricnames={quote(','.join(names), safe=',')}&aggregation={agg}" + (f"&metricnamespace={quote(namespace, safe='')}" if namespace else ""))
        return (await self.request("GET", url, op=f"metrics {resource_id.rsplit('/', 1)[-1]}")).get("value") or []

    async def activity_log(self, sub: str, start: datetime, end: datetime, max_pages: int = 10) -> list[dict]:
        f = quote(f"eventTimestamp ge '{start.strftime('%Y-%m-%dT%H:%M:%SZ')}' and eventTimestamp le '{end.strftime('%Y-%m-%dT%H:%M:%SZ')}'", safe="")
        return await self.paged(f"{ARM}/subscriptions/{sub}/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter={f}", "activity log", max_pages)

    async def cost_query(self, sub: str, start: date, end: date) -> dict:
        body = {"type": "ActualCost", "timeframe": "Custom", "timePeriod": {"from": f"{start.isoformat()}T00:00:00Z", "to": f"{end.isoformat()}T23:59:59Z"},
                "dataset": {"granularity": "Daily", "aggregation": {"totalCost": {"name": "Cost", "function": "Sum"}},
                            "grouping": [{"type": "Dimension", "name": "ServiceName"}, {"type": "Dimension", "name": "ResourceLocation"}, {"type": "Dimension", "name": "ResourceId"}]}}
        return await self.request("POST", f"{ARM}/subscriptions/{sub}/providers/Microsoft.CostManagement/query?api-version=2023-11-01", body=body, op="cost query")

    async def defender_alerts(self, sub: str) -> list[dict]:
        return await self.paged(f"{ARM}/subscriptions/{sub}/providers/Microsoft.Security/alerts?api-version=2022-01-01", "defender alerts", 5)

    async def log_query(self, workspace: str, query: str, timespan: str) -> dict:
        return await self.request("POST", f"{LOGS}/v1/workspaces/{workspace}/query", body={"query": query, "timespan": timespan}, scope="https://api.loganalytics.io/.default", op="log analytics query")


def _rg(resource_id: str) -> Optional[str]:
    m = re.search(r"/resourceGroups/([^/]+)/", resource_id or "", re.I)
    return m.group(1) if m else None


def classify_event(ev: dict) -> tuple[str, int]:
    op = ((ev.get("operationName") or {}).get("value") or "").lower()
    status = ((ev.get("status") or {}).get("value") or "").lower()
    if SENSITIVE_OPS.search(op):
        cat = "iam" if "authorization" in op else "network" if "networksecuritygroups" in op else "storage" if "storage" in op or "keyvault" in op else "compute" if "virtualmachines" in op else "database"
        return cat, 3
    if "/delete" in op:
        return "compute" if "compute" in op else "other", 2
    if status == "failed":
        return "other", 2
    if "/write" in op or "/action" in op:
        return "compute" if "compute" in op else "database" if "sql" in op or "dbfor" in op else "other", 1
    return "other", 0


def _rows(answer: dict) -> list[dict]:
    """Log Analytics / Cost Management table answers ({tables:[{columns,rows}]} or {properties:{columns,rows}}) → dicts."""
    tables = answer.get("tables") or ([answer.get("properties")] if answer.get("properties") else [])
    out = []
    for t in tables:
        cols = [c.get("name") for c in (t or {}).get("columns") or []]
        for r in (t or {}).get("rows") or []:
            out.append(dict(zip(cols, r)))
    return out


async def logs(client: AzureClient, acct, resource, *, q: Optional[str], level: str, hours: float, source: Optional[str], limit: int) -> dict:
    """Diagnostic logs of a resource from the Log Analytics workspace in config.log_analytics_workspace (AzureDiagnostics
    / resource-specific tables filtered by ResourceId); `source` picks the Category."""
    from cloudmon.collector import filter_lines
    ws = (acct.config or {}).get("log_analytics_workspace")
    if not ws:
        return {"lines": [], "sources": [], "note": "no Log Analytics workspace configured — add config.log_analytics_workspace (workspace id) and send the resource's diagnostic settings there."}
    kql = (f"AzureDiagnostics | where ResourceId =~ '{resource.resource_id}'" + (f" | where Category == '{source}'" if source else "")
           + " | project TimeGenerated, Category, Level=column_ifexists('Level', ''), Message=coalesce(column_ifexists('Message', ''), column_ifexists('message_s', ''), tostring(column_ifexists('properties_s', '')))"
           f" | order by TimeGenerated desc | take {min(limit, 1000)}")
    ans = await client.log_query(ws, kql, f"PT{int(hours)}H")
    rows = _rows(ans)
    lines = [{"at": r.get("TimeGenerated"), "level": str(r.get("Level") or "info").lower(), "message": str(r.get("Message") or ""), "source": r.get("Category")} for r in rows]
    return {"lines": filter_lines(lines, q, level, limit), "sources": sorted({r.get("Category") for r in rows if r.get("Category")}),
            "note": None if rows else "Log Analytics returned nothing for this resource — enable its diagnostic settings to the workspace."}


async def collect(client: AzureClient, subscriptions: list[str], state: dict, *, events_since: datetime, events_until: datetime, metrics_since: datetime, cost_days: int = 7,
                  feeds: Optional[set] = None, flows_since: Optional[datetime] = None, workspace: Optional[str] = None) -> Collected:
    """One Azure sync per subscription: resource list → VMs with power state → NSGs (rules open to Internet) → Azure
    Monitor metrics per known resource type → Activity Log → Defender alerts → Cost Management → NSG / VNet flow logs
    (Log Analytics, when a workspace is configured)."""
    feeds = feeds or {"inventory", "metrics", "events", "findings", "cost"}
    c = Collected()
    end = now().replace(microsecond=0)
    end = end - timedelta(seconds=(end.minute * 60 + end.second) % STEP_S)
    try:
        for sub in subscriptions:
            typed: list[tuple[str, str, str, dict]] = []     # (our type, resource id, name, attributes)
            if "inventory" in feeds:
                vms = {v["id"].lower(): v for v in await client.list_vms(sub)}
                for r in await client.list_resources(sub):
                    t = (r.get("type") or "").lower()
                    rid, name, loc, tags = r.get("id"), r.get("name"), r.get("location"), r.get("tags") or {}
                    if t == "microsoft.compute/virtualmachines":
                        v = vms.get(rid.lower(), {})
                        statuses = [s.get("code", "") for s in ((v.get("properties") or {}).get("instanceView") or {}).get("statuses") or []]
                        power = next((s.split("/", 1)[1] for s in statuses if s.startswith("PowerState/")), "unknown")
                        attrs = {"size": ((v.get("properties") or {}).get("hardwareProfile") or {}).get("vmSize"), "resource_group": _rg(rid), "subscription": sub,
                                 "os": (((v.get("properties") or {}).get("storageProfile") or {}).get("osDisk") or {}).get("osType")}
                        c.resources.append(Resource("instance", rid, name, loc, "stopped" if power == "deallocated" else power, tags, attrs))
                        typed.append(("instance", rid, name, attrs))
                    elif t in TYPE_METRICS:
                        our = TYPE_METRICS[t][0]
                        attrs = {"azure_type": r.get("type"), "resource_group": _rg(rid), "subscription": sub, "kind": r.get("kind"), "sku": (r.get("sku") or {}).get("name"),
                                 "engine": "postgresql" if "postgresql" in t else "mysql" if "mysql" in t else "sqlserver" if "sql" in t else "redis" if "redis" in t else None,
                                 "endpoint": f"{name}.{'postgres' if 'postgresql' in t else 'mysql' if 'mysql' in t else 'database.windows.net' if 'sql' in t else 'redis.cache.windows.net'}.database.azure.com" if our == "db" else None}
                        c.resources.append(Resource(our, rid, name, loc, "available" if our != "instance" else "running", tags, attrs))
                        typed.append((our, rid, name, attrs))
                    elif t in ("microsoft.network/virtualnetworks",):
                        c.resources.append(Resource("vcn", rid, name, loc, "available", tags, {"resource_group": _rg(rid), "subscription": sub}))
                    elif t in ("microsoft.compute/disks",):
                        c.resources.append(Resource("volume", rid, name, loc, "available", tags, {"resource_group": _rg(rid), "subscription": sub, "attached_to": (r.get("managedBy") or None)}))
                for g in await client.list_nsgs(sub):
                    ports = []
                    for rule in ((g.get("properties") or {}).get("securityRules") or []):
                        p = rule.get("properties") or {}
                        if p.get("direction") != "Inbound" or p.get("access") != "Allow":
                            continue
                        srcs = [p.get("sourceAddressPrefix")] + list(p.get("sourceAddressPrefixes") or [])
                        if not any(cidr_is_world(s) for s in srcs):
                            continue
                        rngs = [p.get("destinationPortRange")] + list(p.get("destinationPortRanges") or [])
                        for rg in rngs:
                            if not rg:
                                continue
                            if rg == "*":
                                ports += port_range_hits_sensitive(None, None)
                            elif "-" in rg:
                                lo, hi = rg.split("-", 1)
                                ports += port_range_hits_sensitive(int(lo), int(hi))
                            elif rg.isdigit():
                                ports += port_range_hits_sensitive(int(rg), int(rg))
                    ports = sorted(set(ports))
                    c.resources.append(Resource("sg", g["id"], g.get("name"), g.get("location"), "open-to-world" if ports else "ok", g.get("tags") or {},
                                                {"kind": "nsg", "world_open_sensitive_ports": ports, "resource_group": _rg(g["id"]), "subscription": sub}))
            if "metrics" in feeds:
                for our, rid, name, attrs in typed[:300]:
                    t = (attrs.get("azure_type") or "Microsoft.Compute/virtualMachines").lower()
                    spec = TYPE_METRICS.get(t)
                    if not spec:
                        continue
                    by_agg: dict[str, list] = {}
                    for raw, norm, agg, unit, mult in spec[1]:
                        by_agg.setdefault(agg, []).append((raw, norm, unit, mult))
                    for agg, items in by_agg.items():
                        try:
                            vals = await client.metrics(rid, [i[0] for i in items], agg, metrics_since, end)
                        except CloudError as e:
                            if e.permission:
                                c.notes.append(f"{name}: metrics not readable ({e.code}) — grant Monitoring Reader")
                                break
                            if e.status == 400:
                                c.notes.append(f"{name}: {e.message[:120]}")
                                continue
                            raise
                        for m in vals:
                            raw = (m.get("name") or {}).get("value")
                            spec_i = next((i for i in items if i[0] == raw), None)
                            if not spec_i:
                                continue
                            _, norm, unit, mult = spec_i
                            for ts_ in m.get("timeseries") or []:
                                for p in ts_.get("data") or []:
                                    v = p.get(agg)
                                    ts = parse_ts(p.get("timeStamp"))
                                    if v is None or ts is None or ts <= metrics_since:
                                        continue
                                    if norm == "lb_5xx" and raw == "ResponseStatus":
                                        continue        # needs a HttpStatusGroup = 5xx dimension filter; skipped without $filter
                                    c.metrics.append(Metric(ts, our, rid, norm, float(v) * mult, unit, None, name, {"raw": raw, "aggregation": agg, "azure_unit": m.get("unit")}))
            if "events" in feeds:
                for ev in await client.activity_log(sub, events_since, events_until):
                    cat, sev = classify_event(ev)
                    if sev == 0:
                        continue
                    c.events.append(Event(parse_ts(ev.get("eventTimestamp")) or now(), ev.get("eventDataId") or ev.get("id"), ev.get("caller"), (ev.get("operationName") or {}).get("value"),
                                          ev.get("resourceProviderName", {}).get("value") if isinstance(ev.get("resourceProviderName"), dict) else ev.get("resourceProviderName"),
                                          (ev.get("resourceId") or "").rsplit("/", 1)[-1] or ev.get("resourceId"), None, (ev.get("httpRequest") or {}).get("clientIpAddress"),
                                          "failure" if ((ev.get("status") or {}).get("value") or "").lower() == "failed" else "success", None,
                                          {"category": cat, "severity": sev, "level": ev.get("level"), "subscription": sub, "resourceId": ev.get("resourceId"),
                                           "subStatus": (ev.get("subStatus") or {}).get("value")}))
            if "findings" in feeds:
                try:
                    for a in await client.defender_alerts(sub):
                        p = a.get("properties") or {}
                        c.findings.append(Finding("Defender", a.get("id") or a.get("name"), sev_name(p.get("severity")), p.get("alertDisplayName"), p.get("description"),
                                                  p.get("alertType"), p.get("compromisedEntity"), (p.get("resourceIdentifiers") or [{}])[0].get("type"), None,
                                                  "active" if p.get("status") == "Active" else "resolved", parse_ts(p.get("startTimeUtc")), parse_ts(p.get("timeGeneratedUtc")), {"intent": p.get("intent")}))
                except CloudError as e:
                    if e.permission or e.status == 404:
                        c.notes.append(f"Defender for Cloud alerts not readable in {sub[-8:]} ({e.code})")
                    else:
                        raise
            if "cost" in feeds:
                today = now().date()
                try:
                    ans = await client.cost_query(sub, today - timedelta(days=cost_days), today)
                    for row in _rows(ans):
                        day = row.get("UsageDate")
                        d = date(int(str(day)[:4]), int(str(day)[4:6]), int(str(day)[6:8])) if day and str(day).isdigit() else parse_ts(day)
                        if isinstance(d, datetime):
                            d = d.date()
                        if not d or row.get("Cost") is None:
                            continue
                        c.costs.append(Cost(d, str(row.get("ServiceName") or "?")[:250], float(row["Cost"]), row.get("Currency"), False, region=str(row.get("ResourceLocation") or ""),
                                            resource_id=str(row.get("ResourceId") or "")))
                except CloudError as e:
                    if e.permission:
                        c.notes.append(f"cost not readable in {sub[-8:]} ({e.code}) — grant Cost Management Reader")
                    else:
                        raise
            if "flows" in feeds and workspace:
                start = (flows_since or (events_until - timedelta(minutes=15))).strftime("%Y-%m-%dT%H:%M:%SZ")
                kql = (f"AzureNetworkAnalytics_CL | where TimeGenerated > datetime({start}) | where SubType_s == 'FlowLog' "
                       "| project TimeGenerated, SrcIP_s, DestIP_s, DestPort_d, L4Protocol_s, FlowStatus_s, OutboundBytes_d, InboundBytes_d, InboundPackets_d, NSGList_s, Subnet_s | take 5000")
                try:
                    for r in _rows(await client.log_query(workspace, kql, "PT1H")):
                        c.flows.append(Flow(parse_ts(r.get("TimeGenerated")) or now(), r.get("SrcIP_s"), r.get("DestIP_s"), int(r.get("DestPort_d") or 0) or None,
                                            {"T": "tcp", "U": "udp"}.get(str(r.get("L4Protocol_s") or ""), str(r.get("L4Protocol_s") or "")),
                                            int((r.get("OutboundBytes_d") or 0) + (r.get("InboundBytes_d") or 0)), "REJECT" if str(r.get("FlowStatus_s") or "A").startswith("D") else "ACCEPT",
                                            int(r.get("InboundPackets_d") or 0) or None, None, r.get("NSGList_s"), r.get("Subnet_s"), "nsg_flow", {}))
                except CloudError as e:
                    if e.permission or e.status in (400, 404):
                        c.notes.append(f"NSG flow logs not readable ({e.code}) — enable Traffic Analytics into the workspace and grant Log Analytics Reader")
                    else:
                        raise
            elif "flows" in feeds:
                c.notes.append("flows: set config.log_analytics_workspace (workspace id with NSG / VNet flow logs via Traffic Analytics) to build the Network flows tab")
    except BudgetExhausted as e:
        c.partial = True
        c.notes.append(str(e))
    return c
