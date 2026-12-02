"""Google Cloud through a service-account JSON key: a signed JWT (RS256 with `cryptography`, aud = token_uri,
scope cloud-platform.read-only) exchanged at token_uri for an OAuth2 access token
(https://developers.google.com/identity/protocols/oauth2/service-account#jwt-auth — grant_type
urn:ietf:params:oauth:grant-type:jwt-bearer), then the REST APIs:

    GET  https://compute.googleapis.com/compute/v1/projects/{p}/aggregated/instances       instances (items.{zone}.instances[], nextPageToken)
    GET  https://compute.googleapis.com/compute/v1/projects/{p}/aggregated/disks           disks (users[] = attached instances)
    GET  https://compute.googleapis.com/compute/v1/projects/{p}/global/firewalls            firewall rules (sourceRanges 0.0.0.0/0, allowed[].ports)
    GET  https://sqladmin.googleapis.com/v1/projects/{p}/instances                          Cloud SQL (databaseVersion, settings.tier, state, ipAddresses)
    GET  https://storage.googleapis.com/storage/v1/b?project={p}                           buckets (+ iamConfiguration.publicAccessPrevention)
    GET  https://container.googleapis.com/v1/projects/{p}/locations/-/clusters              GKE clusters (currentNodeCount, status)
    GET  https://monitoring.googleapis.com/v3/projects/{p}/timeSeries?filter=metric.type="…"&interval.startTime&interval.endTime
         &aggregation.alignmentPeriod=300s&aggregation.perSeriesAligner=ALIGN_MEAN|ALIGN_RATE|ALIGN_MAX
         Cloud Monitoring (verified: https://docs.cloud.google.com/monitoring/api/ref_v3/mcp/list_timeseries — filter must name one
         metric.type; interval.startTime/endTime RFC 3339; alignmentPeriod ≥ 60 s; timeSeries[].metric.type, resource.labels
         {instance_id, zone, project_id}, metric.labels {instance_name}, points[].interval.endTime, points[].value.doubleValue|int64Value;
         nextPageToken)
    POST https://logging.googleapis.com/v2/entries:list {resourceNames, filter, orderBy, pageSize, pageToken}   audit entries
         (logName:"cloudaudit.googleapis.com%2Factivity") and VPC flow logs (logName:"compute.googleapis.com%2Fvpc_flows")
    Billing: the Cloud Billing export to BigQuery is required for cost; without config.billing_table the cost feed reports
         "not configured" (no rows are invented). With it: POST https://bigquery.googleapis.com/bigquery/v2/projects/{p}/queries
         {query, useLegacySql: false} over the export table (service.description, cost, currency, usage_start_time, location.region).
Metric types: compute.googleapis.com/instance/cpu/utilization (fraction), …/network/received_bytes_count, …/network/sent_bytes_count,
…/disk/read_bytes_count, …/disk/write_bytes_count (DELTA → ALIGN_RATE × 300), cloudsql.googleapis.com/database/cpu/utilization,
…/database/memory/utilization, …/database/network/connections, …/database/disk/utilization, …/database/replication/replica_lag,
loadbalancing.googleapis.com/https/request_count, …/https/backend_latencies, …/https/response_count. Nothing here was run
against a real project.
"""
from __future__ import annotations

import base64
import json
import time
from datetime import datetime, timedelta, timezone, date
from typing import Any, Optional
from urllib.parse import quote

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from cloudmon.base import (Budget, BudgetExhausted, CloudError, Collected, Cost, Event, Finding, Flow, Metric, Resource, parse_ts, now,
                           cidr_is_world, port_range_hits_sensitive, sev_name)

SCOPE = "https://www.googleapis.com/auth/cloud-platform.read-only"
STEP_S = 300
INSTANCE_METRICS = [("compute.googleapis.com/instance/cpu/utilization", "cpu_percent", "ALIGN_MEAN", "%", 100.0),
                    ("compute.googleapis.com/instance/network/received_bytes_count", "net_in_bytes", "ALIGN_RATE", "bytes", STEP_S),
                    ("compute.googleapis.com/instance/network/sent_bytes_count", "net_out_bytes", "ALIGN_RATE", "bytes", STEP_S),
                    ("compute.googleapis.com/instance/disk/read_bytes_count", "disk_read_bytes", "ALIGN_RATE", "bytes", STEP_S),
                    ("compute.googleapis.com/instance/disk/write_bytes_count", "disk_write_bytes", "ALIGN_RATE", "bytes", STEP_S)]
SQL_METRICS = [("cloudsql.googleapis.com/database/cpu/utilization", "db_cpu_percent", "ALIGN_MEAN", "%", 100.0), ("cloudsql.googleapis.com/database/memory/utilization", "db_mem_percent", "ALIGN_MEAN", "%", 100.0),
               ("cloudsql.googleapis.com/database/network/connections", "db_connections", "ALIGN_MAX", "", 1.0), ("cloudsql.googleapis.com/database/disk/utilization", "db_storage_percent", "ALIGN_MEAN", "%", 100.0),
               ("cloudsql.googleapis.com/database/replication/replica_lag", "db_replica_lag_s", "ALIGN_MAX", "s", 1.0)]
LB_METRICS = [("loadbalancing.googleapis.com/https/request_count", "lb_requests", "ALIGN_RATE", "", STEP_S), ("loadbalancing.googleapis.com/https/backend_latencies", "lb_latency_ms", "ALIGN_PERCENTILE_95", "ms", 1.0)]
SENSITIVE_METHODS = ("SetIamPolicy", "google.iam.admin.v1.CreateServiceAccountKey", "google.iam.admin.v1.DeleteServiceAccountKey", "google.iam.admin.v1.CreateServiceAccount",
                     "google.iam.admin.v1.DeleteServiceAccount", "v1.compute.instances.delete", "v1.compute.firewalls.insert", "v1.compute.firewalls.patch", "v1.compute.firewalls.update",
                     "v1.compute.firewalls.delete", "storage.setIamPermissions", "storage.buckets.delete", "cloudsql.instances.delete")


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def make_jwt(sa: dict, scope: str = SCOPE, at: Optional[int] = None) -> str:
    """RS256 JWT: header {alg RS256, typ JWT}, claims {iss client_email, scope, aud token_uri, iat, exp = iat + 3600}."""
    at = at or int(time.time())
    header = _b64(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    claims = _b64(json.dumps({"iss": sa["client_email"], "scope": scope, "aud": sa.get("token_uri") or "https://oauth2.googleapis.com/token", "iat": at, "exp": at + 3600}, separators=(",", ":")).encode())
    signing = f"{header}.{claims}".encode()
    key = serialization.load_pem_private_key(sa["private_key"].encode(), password=None)
    sig = key.sign(signing, padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{claims}.{_b64(sig)}"


class GcpClient:
    def __init__(self, sa: dict, budget: Optional[Budget] = None, transport=None, timeout: float = 30.0, max_attempts: int = 4):
        self.sa = sa
        self.budget = budget or Budget("gcp")
        self.max_attempts = max_attempts
        self._http = httpx.AsyncClient(transport=transport, timeout=httpx.Timeout(timeout, connect=10.0), headers={"user-agent": "GuardLynx-CloudMon/9.2"})
        self._tok: Optional[tuple[str, float]] = None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        await self._http.aclose()

    async def token(self) -> str:
        if self._tok and self._tok[1] > time.monotonic() + 60:
            return self._tok[0]
        if not self.sa.get("private_key") or not self.sa.get("client_email"):
            raise CloudError("gcp", None, "Credentials", "the service-account JSON lacks client_email / private_key", auth=True)
        await self.budget.take()
        try:
            r = await self._http.post(self.sa.get("token_uri") or "https://oauth2.googleapis.com/token",
                                      data={"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": make_jwt(self.sa)})
        except httpx.TransportError as e:
            raise CloudError("gcp", None, "NetworkError", f"cannot reach the token endpoint: {e.__class__.__name__}") from None
        if r.status_code != 200:
            try:
                j = r.json()
                msg = f"{j.get('error')}: {j.get('error_description', '')}"
            except ValueError:
                msg = r.text[:200]
            raise CloudError("gcp", r.status_code, "auth", f"token request refused: {msg[:300]}", auth=True)
        j = r.json()
        self._tok = (j["access_token"], time.monotonic() + float(j.get("expires_in", 3600)))
        return j["access_token"]

    async def request(self, method: str, url: str, *, body: Optional[dict] = None, op: str = "") -> Any:
        attempt = 0
        while True:
            await self.budget.take()
            tok = await self.token()
            try:
                r = await self._http.request(method, url, json=body, headers={"authorization": f"Bearer {tok}"})
            except httpx.TimeoutException:
                err, retry = CloudError("gcp", None, "Timeout", f"no answer within the timeout ({op})", operation=op), True
            except httpx.TransportError as e:
                err, retry = CloudError("gcp", None, "NetworkError", f"{e.__class__.__name__}: {e}"[:300], operation=op), True
            else:
                if r.status_code in (200, 201, 204):
                    try:
                        return r.json() if r.content else {}
                    except ValueError:
                        return {}
                code, msg = "Error", r.text[:300]
                try:
                    e = (r.json().get("error") or {})
                    code, msg = str(e.get("status") or e.get("code") or code), str(e.get("message") or msg)
                except (ValueError, AttributeError):
                    pass
                throttled = r.status_code == 429 or code == "RESOURCE_EXHAUSTED"
                err = CloudError("gcp", r.status_code, code, msg, operation=op, throttled=throttled, permission=r.status_code == 403 or code == "PERMISSION_DENIED",
                                 auth=r.status_code == 401 or code == "UNAUTHENTICATED")
                retry = throttled or r.status_code >= 500
                if retry and attempt < self.max_attempts:
                    attempt += 1
                    if await self.budget.backoff(attempt, None, throttled=throttled):
                        continue
                raise err
            if retry and attempt < self.max_attempts:
                attempt += 1
                if await self.budget.backoff(attempt, None, throttled=False):
                    continue
            raise err

    async def paged(self, url: str, key: str, op: str, max_pages: int = 20) -> list:
        out, token = [], None
        for _ in range(max_pages):
            j = await self.request("GET", url + (f"&pageToken={quote(token, safe='')}" if token else ""), op=op)
            if key == "aggregated":
                for scope in (j.get("items") or {}).values():
                    out.extend(scope.get("instances") or scope.get("disks") or [])
            else:
                out.extend(j.get(key) or [])
            token = j.get("nextPageToken")
            if not token:
                break
        return out

    async def instances(self, project: str) -> list[dict]:
        return await self.paged(f"https://compute.googleapis.com/compute/v1/projects/{project}/aggregated/instances?maxResults=500", "aggregated", "list instances")

    async def count_instances(self, project: str) -> int:
        return len(await self.instances(project))

    async def disks(self, project: str) -> list[dict]:
        return await self.paged(f"https://compute.googleapis.com/compute/v1/projects/{project}/aggregated/disks?maxResults=500", "aggregated", "list disks")

    async def firewalls(self, project: str) -> list[dict]:
        return await self.paged(f"https://compute.googleapis.com/compute/v1/projects/{project}/global/firewalls?maxResults=500", "items", "list firewalls")

    async def sql_instances(self, project: str) -> list[dict]:
        return await self.paged(f"https://sqladmin.googleapis.com/v1/projects/{project}/instances?maxResults=100", "items", "list Cloud SQL instances")

    async def buckets(self, project: str) -> list[dict]:
        return await self.paged(f"https://storage.googleapis.com/storage/v1/b?project={project}&maxResults=200", "items", "list buckets")

    async def gke(self, project: str) -> list[dict]:
        return (await self.request("GET", f"https://container.googleapis.com/v1/projects/{project}/locations/-/clusters", op="list GKE clusters")).get("clusters") or []

    async def time_series(self, project: str, metric_type: str, start: datetime, end: datetime, aligner: str) -> list[dict]:
        url = (f"https://monitoring.googleapis.com/v3/projects/{project}/timeSeries?filter={quote(f'metric.type = \"{metric_type}\"', safe='')}"
               f"&interval.startTime={start.strftime('%Y-%m-%dT%H:%M:%SZ')}&interval.endTime={end.strftime('%Y-%m-%dT%H:%M:%SZ')}"
               f"&aggregation.alignmentPeriod={STEP_S}s&aggregation.perSeriesAligner={aligner}&view=FULL&pageSize=10000")
        return await self.paged(url, "timeSeries", f"timeSeries {metric_type.rsplit('/', 1)[-1]}", 5)

    async def entries(self, project: str, filter_: str, max_pages: int = 10) -> list[dict]:
        out, token = [], None
        for _ in range(max_pages):
            body = {"resourceNames": [f"projects/{project}"], "filter": filter_, "orderBy": "timestamp desc", "pageSize": 1000}
            if token:
                body["pageToken"] = token
            j = await self.request("POST", "https://logging.googleapis.com/v2/entries:list", body=body, op="entries list")
            out.extend(j.get("entries") or [])
            token = j.get("nextPageToken")
            if not token:
                break
        return out

    async def bigquery(self, project: str, sql: str) -> list[dict]:
        j = await self.request("POST", f"https://bigquery.googleapis.com/bigquery/v2/projects/{project}/queries", body={"query": sql, "useLegacySql": False, "maxResults": 10000}, op="billing export query")
        cols = [f.get("name") for f in ((j.get("schema") or {}).get("fields") or [])]
        return [dict(zip(cols, [c.get("v") for c in (r.get("f") or [])])) for r in (j.get("rows") or [])]


def _pv(p: dict) -> Optional[float]:
    v = p.get("value") or {}
    for k in ("doubleValue", "int64Value", "distributionValue"):
        if k in v:
            if k == "distributionValue":
                return float((v[k] or {}).get("mean") or 0)
            return float(v[k])
    return None


async def logs(client: GcpClient, acct, resource, *, q: Optional[str], level: str, hours: float, source: Optional[str], limit: int) -> dict:
    """Cloud Logging entries for the resource (Cloud SQL: resource.type="cloudsql_database" AND resource.labels.database_id;
    GCE: resource.labels.instance_id; GKE: resource.labels.cluster_name); `source` narrows to one logName."""
    from cloudmon.collector import filter_lines
    a = resource.attributes or {}
    project = a.get("project") or (acct.config or {}).get("projects", [None])[0]
    if resource.resource_type == "db":
        sel = f'resource.type="cloudsql_database" AND resource.labels.database_id="{project}:{resource.name}"'
    elif resource.resource_type == "k8s":
        sel = f'resource.labels.cluster_name="{resource.name}"'
    else:
        sel = f'resource.labels.instance_id="{resource.resource_id.rsplit("/", 1)[-1]}"'
    since = (now() - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    f = f'{sel} AND timestamp >= "{since}"' + (f' AND logName="{source}"' if source else "")
    rows = await client.entries(project, f, max_pages=2)
    lines = []
    for e in rows:
        msg = e.get("textPayload") or (e.get("jsonPayload") or {}).get("message") or json.dumps(e.get("jsonPayload") or e.get("protoPayload") or {})[:400]
        lines.append({"at": e.get("timestamp"), "level": str(e.get("severity") or "info").lower().replace("default", "info"), "message": msg, "source": e.get("logName")})
    return {"lines": filter_lines(lines, q, level, limit), "sources": sorted({e.get("logName") for e in rows if e.get("logName")}),
            "note": None if rows else "Cloud Logging has no entries for this resource in the window — check the Logs Viewer role and that logging is on."}


async def collect(client: GcpClient, projects: list[str], state: dict, *, events_since: datetime, events_until: datetime, metrics_since: datetime, cost_days: int = 7,
                  feeds: Optional[set] = None, flows_since: Optional[datetime] = None, billing_table: Optional[str] = None) -> Collected:
    """One Google Cloud sync per project: instances / disks / firewalls / Cloud SQL / buckets / GKE → Cloud Monitoring
    time series → audit entries → VPC flow logs → billing export (only when config.billing_table names the BigQuery export)."""
    feeds = feeds or {"inventory", "metrics", "events", "findings", "cost"}
    c = Collected()
    end = now().replace(microsecond=0)
    end = end - timedelta(seconds=(end.minute * 60 + end.second) % STEP_S)
    try:
        for project in projects:
            names: dict[str, str] = {}
            sql_names: dict[str, str] = {}
            if "inventory" in feeds:
                for i in await client.instances(project):
                    zone = (i.get("zone") or "").rsplit("/", 1)[-1]
                    nics = i.get("networkInterfaces") or []
                    priv = nics[0].get("networkIP") if nics else None
                    pub = next((ac.get("natIP") for n in nics for ac in (n.get("accessConfigs") or []) if ac.get("natIP")), None)
                    rid = str(i.get("id"))
                    names[rid] = i.get("name")
                    c.resources.append(Resource("instance", rid, i.get("name"), zone[:-2] if zone[-2:-1] == "-" else zone, (i.get("status") or "").lower(), i.get("labels") or {},
                                                {"machine_type": (i.get("machineType") or "").rsplit("/", 1)[-1], "zone": zone, "private_ip": priv, "public_ip": pub, "public": bool(pub),
                                                 "project": project, "launched": i.get("creationTimestamp"), "subnet": (nics[0].get("subnetwork") or "").rsplit("/", 1)[-1] if nics else None}))
                for d in await client.disks(project):
                    zone = (d.get("zone") or "").rsplit("/", 1)[-1]
                    users = [u.rsplit("/", 1)[-1] for u in (d.get("users") or [])]
                    c.resources.append(Resource("volume", str(d.get("id")), d.get("name"), zone, "in-use" if users else "available", d.get("labels") or {},
                                                {"size_gb": int(d.get("sizeGb") or 0), "type": (d.get("type") or "").rsplit("/", 1)[-1], "attached_to": users[0] if users else None, "project": project,
                                                 "backup_policy": bool(d.get("resourcePolicies"))}))
                for fw in await client.firewalls(project):
                    ports = []
                    if fw.get("direction", "INGRESS") == "INGRESS" and not fw.get("disabled") and any(cidr_is_world(s) for s in (fw.get("sourceRanges") or [])):
                        for al in fw.get("allowed") or []:
                            proto = al.get("IPProtocol")
                            if proto in ("all",):
                                ports += port_range_hits_sensitive(None, None)
                            elif proto == "tcp":
                                if not al.get("ports"):
                                    ports += port_range_hits_sensitive(None, None)
                                for pr in al.get("ports") or []:
                                    lo, _, hi = str(pr).partition("-")
                                    ports += port_range_hits_sensitive(int(lo), int(hi or lo))
                    ports = sorted(set(ports))
                    c.resources.append(Resource("sg", str(fw.get("id")), fw.get("name"), None, "open-to-world" if ports else "ok", {}, {"kind": "firewall", "world_open_sensitive_ports": ports,
                                                                                                                                   "network": (fw.get("network") or "").rsplit("/", 1)[-1], "project": project}))
                try:
                    for s in await client.sql_instances(project):
                        st = s.get("settings") or {}
                        ips = s.get("ipAddresses") or []
                        rid = f"{project}:{s.get('name')}"
                        sql_names[s.get("name")] = rid
                        c.resources.append(Resource("db", rid, s.get("name"), s.get("region"), (s.get("state") or "").lower(), st.get("userLabels") or {},
                                                    {"engine": "mysql" if "MYSQL" in (s.get("databaseVersion") or "") else "postgresql" if "POSTGRES" in (s.get("databaseVersion") or "") else "sqlserver",
                                                     "version": s.get("databaseVersion"), "tier": st.get("tier"), "storage_gb": int(st.get("dataDiskSizeGb") or 0),
                                                     "endpoint": next((ip.get("ipAddress") for ip in ips if ip.get("type") == "PRIVATE"), None) or (ips[0].get("ipAddress") if ips else None),
                                                     "public": any(ip.get("type") == "PRIMARY" for ip in ips) and bool((st.get("ipConfiguration") or {}).get("ipv4Enabled")),
                                                     "ha": st.get("availabilityType") == "REGIONAL", "backup_policy": bool((st.get("backupConfiguration") or {}).get("enabled")),
                                                     "replicas": s.get("replicaNames") or [], "project": project}))
                except CloudError as e:
                    if e.permission or e.status == 403:
                        c.notes.append(f"{project}: Cloud SQL not readable ({e.code}) — enable the Cloud SQL Admin API and grant roles/cloudsql.viewer")
                    else:
                        raise
                try:
                    for b in await client.buckets(project):
                        pap = ((b.get("iamConfiguration") or {}).get("publicAccessPrevention") or "inherited")
                        c.resources.append(Resource("bucket", b.get("id") or b.get("name"), b.get("name"), (b.get("location") or "").lower(), "available", b.get("labels") or {},
                                                    {"storage_class": b.get("storageClass"), "public": None if pap == "inherited" else pap != "enforced", "project": project, "created": b.get("timeCreated")}))
                except CloudError as e:
                    if e.permission:
                        c.notes.append(f"{project}: buckets not readable ({e.code})")
                    else:
                        raise
                try:
                    for k in await client.gke(project):
                        c.resources.append(Resource("k8s", k.get("id") or k.get("name"), k.get("name"), k.get("location"), (k.get("status") or "").lower(), k.get("resourceLabels") or {},
                                                    {"version": k.get("currentMasterVersion"), "nodes": k.get("currentNodeCount"), "project": project}))
                        if k.get("currentNodeCount") is not None:
                            c.metrics.append(Metric(end, "k8s", k.get("id") or k.get("name"), "k8s_nodes_total", float(k["currentNodeCount"]), "", k.get("location"), k.get("name"), {"raw": "currentNodeCount"}))
                except CloudError as e:
                    if e.permission or e.status == 403:
                        c.notes.append(f"{project}: GKE not readable ({e.code})")
                    else:
                        raise
            if "metrics" in feeds:
                for metric_type, norm, aligner, unit, mult in INSTANCE_METRICS + SQL_METRICS + LB_METRICS:
                    try:
                        series = await client.time_series(project, metric_type, metrics_since, end, aligner)
                    except CloudError as e:
                        if e.permission:
                            c.notes.append(f"{project}: Cloud Monitoring not readable ({e.code}) — grant roles/monitoring.viewer")
                            break
                        if e.status == 400:
                            c.notes.append(f"{project}: {metric_type.rsplit('/', 1)[-1]}: {e.message[:120]}")
                            continue
                        raise
                    for s in series:
                        rl = (s.get("resource") or {}).get("labels") or {}
                        ml = (s.get("metric") or {}).get("labels") or {}
                        if metric_type.startswith("compute."):
                            rtype, rid, rname = "instance", str(rl.get("instance_id")), ml.get("instance_name") or names.get(str(rl.get("instance_id")))
                        elif metric_type.startswith("cloudsql."):
                            rtype, rid, rname = "db", rl.get("database_id") or f"{project}:{rl.get('database_id')}", (rl.get("database_id") or "").split(":")[-1]
                        else:
                            rtype, rid, rname = "lb", rl.get("url_map_name") or rl.get("forwarding_rule_name") or "lb", rl.get("url_map_name") or rl.get("forwarding_rule_name")
                        for p in s.get("points") or []:
                            ts = parse_ts((p.get("interval") or {}).get("endTime"))
                            v = _pv(p)
                            if ts is None or v is None or ts <= metrics_since:
                                continue
                            c.metrics.append(Metric(ts, rtype, rid, norm, v * mult, unit, (rl.get("zone") or rl.get("region") or "")[:64] or None, rname, {"raw": metric_type, "aligner": aligner}))
            if "events" in feeds:
                f = (f'logName="projects/{project}/logs/cloudaudit.googleapis.com%2Factivity" AND timestamp >= "{events_since.strftime("%Y-%m-%dT%H:%M:%SZ")}" '
                     f'AND timestamp < "{events_until.strftime("%Y-%m-%dT%H:%M:%SZ")}"')
                for e in await client.entries(project, f):
                    pp = e.get("protoPayload") or {}
                    method = pp.get("methodName") or ""
                    sev = 3 if any(m.lower() in method.lower() for m in SENSITIVE_METHODS) else 2 if ".delete" in method or (pp.get("status") or {}).get("code") else 1
                    cat = "iam" if "iam" in method.lower() or "SetIamPolicy" in method else "network" if "firewall" in method.lower() else "storage" if "storage" in method.lower() else "compute" if "compute" in method.lower() else "database" if "sql" in method.lower() else "other"
                    c.events.append(Event(parse_ts(e.get("timestamp")) or now(), e.get("insertId"), (pp.get("authenticationInfo") or {}).get("principalEmail"), method, pp.get("serviceName"),
                                          (pp.get("resourceName") or "").rsplit("/", 1)[-1] or pp.get("resourceName"), ((e.get("resource") or {}).get("labels") or {}).get("zone"),
                                          (pp.get("requestMetadata") or {}).get("callerIp"), "failure" if (pp.get("status") or {}).get("code") else "success", None,
                                          {"category": cat, "severity": sev, "resourceName": pp.get("resourceName"), "project": project}))
            if "flows" in feeds:
                f = (f'logName="projects/{project}/logs/compute.googleapis.com%2Fvpc_flows" AND timestamp >= "{(flows_since or (events_until - timedelta(minutes=15))).strftime("%Y-%m-%dT%H:%M:%SZ")}"')
                try:
                    for e in await client.entries(project, f, max_pages=3):
                        jp = e.get("jsonPayload") or {}
                        conn = jp.get("connection") or {}
                        c.flows.append(Flow(parse_ts(jp.get("start_time") or e.get("timestamp")) or now(), conn.get("src_ip"), conn.get("dest_ip"), int(conn.get("dest_port") or 0) or None,
                                            {6: "tcp", 17: "udp"}.get(conn.get("protocol"), str(conn.get("protocol") or "")), int(jp.get("bytes_sent") or 0), "ACCEPT",
                                            int(jp.get("packets_sent") or 0) or None, int(conn.get("src_port") or 0) or None, (jp.get("src_vpc") or {}).get("vpc_name"),
                                            (jp.get("src_vpc") or {}).get("subnetwork_name"), "vpc_flow", {}))
                except CloudError as e:
                    if e.permission:
                        c.notes.append(f"{project}: VPC flow logs not readable ({e.code}) — enable flow logs on the subnets and grant roles/logging.viewer")
                    else:
                        raise
            if "cost" in feeds:
                if not billing_table:
                    c.notes.append("cost: Billing export to BigQuery is not configured — set config.billing_table (project.dataset.table) after enabling the export in Google Cloud")
                else:
                    today = now().date()
                    sql = (f"SELECT DATE(usage_start_time) AS day, service.description AS service, location.region AS region, resource.name AS resource_id, SUM(cost) AS cost, currency "
                           f"FROM `{billing_table}` WHERE DATE(usage_start_time) >= '{(today - timedelta(days=cost_days)).isoformat()}' GROUP BY 1, 2, 3, 4, 6")
                    try:
                        for r in await client.bigquery(project, sql):
                            d = date.fromisoformat(str(r.get("day"))[:10]) if r.get("day") else None
                            if d and r.get("cost") is not None:
                                c.costs.append(Cost(d, str(r.get("service") or "?")[:250], float(r["cost"]), r.get("currency"), False, region=str(r.get("region") or ""), resource_id=str(r.get("resource_id") or "")))
                    except CloudError as e:
                        if e.permission or e.status == 404:
                            c.notes.append(f"cost: billing export table not readable ({e.code}) — grant roles/bigquery.jobUser + dataViewer on {billing_table}")
                        else:
                            raise
    except BudgetExhausted as e:
        c.partial = True
        c.notes.append(str(e))
    return c
