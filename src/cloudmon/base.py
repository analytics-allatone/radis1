"""Shared pieces of the cloud collectors: the error type, the per-provider API budget with
backoff on throttling, metric normalisation and the plain data types every provider module
returns (so the collector loop stores them the same way whatever the cloud).

Normalised metric names (the contract with the dashboards area and the rules):
    cpu_percent mem_percent disk_read_bytes disk_write_bytes net_in_bytes net_out_bytes
    status_check_failed lb_requests lb_5xx lb_latency_ms lb_unhealthy_hosts db_connections
    db_cpu_percent db_free_storage_bytes db_read_iops db_write_iops bucket_size_bytes bucket_objects
    function_invocations function_errors function_duration_ms
The provider's own metric name stays in dims["raw"] (plus namespace / statistic where relevant).
"""
from __future__ import annotations

import asyncio
import random
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone, date
from typing import Any, Awaitable, Callable, Optional

PROVIDERS = ("oci", "aws", "azure", "gcp", "linode")
PROVIDER_LABEL = {"oci": "Oracle Cloud", "aws": "AWS", "azure": "Azure", "gcp": "Google Cloud", "linode": "Linode (Akamai)"}

METRICS: dict[str, dict] = {
    # compute
    "cpu_percent": {"label": "CPU", "unit": "%"},
    "mem_percent": {"label": "Memory", "unit": "%"},
    "disk_read_bytes": {"label": "Disk read", "unit": "bytes"},
    "disk_write_bytes": {"label": "Disk write", "unit": "bytes"},
    "disk_iops": {"label": "Disk IOPS", "unit": ""},
    "net_in_bytes": {"label": "Network in", "unit": "bytes"},
    "net_out_bytes": {"label": "Network out", "unit": "bytes"},
    "status_check_failed": {"label": "Status check failed", "unit": ""},
    # volumes
    "volume_read_bytes": {"label": "Volume read", "unit": "bytes"},
    "volume_write_bytes": {"label": "Volume write", "unit": "bytes"},
    # load balancers
    "lb_requests": {"label": "LB requests", "unit": ""},
    "lb_5xx": {"label": "LB 5xx", "unit": ""},
    "lb_latency_ms": {"label": "LB latency", "unit": "ms"},
    "lb_unhealthy_hosts": {"label": "LB unhealthy backends", "unit": ""},
    "lb_healthy_hosts": {"label": "LB healthy backends", "unit": ""},
    "lb_bytes": {"label": "LB bytes", "unit": "bytes"},
    # managed databases
    "db_cpu_percent": {"label": "DB CPU", "unit": "%"},
    "db_mem_percent": {"label": "DB memory", "unit": "%"},
    "db_connections": {"label": "DB connections", "unit": ""},
    "db_connections_limit": {"label": "DB connection limit", "unit": ""},
    "db_free_storage_bytes": {"label": "DB free storage", "unit": "bytes"},
    "db_storage_percent": {"label": "DB storage used", "unit": "%"},
    "db_read_iops": {"label": "DB read IOPS", "unit": ""},
    "db_write_iops": {"label": "DB write IOPS", "unit": ""},
    "db_read_latency_ms": {"label": "DB read latency", "unit": "ms"},
    "db_write_latency_ms": {"label": "DB write latency", "unit": "ms"},
    "db_replica_lag_s": {"label": "DB replica lag", "unit": "s"},
    "db_backup_age_h": {"label": "DB backup age", "unit": "h"},
    # object storage
    "bucket_size_bytes": {"label": "Bucket size", "unit": "bytes"},
    "bucket_objects": {"label": "Bucket objects", "unit": ""},
    # serverless
    "function_invocations": {"label": "Invocations", "unit": ""},
    "function_errors": {"label": "Function errors", "unit": ""},
    "function_throttles": {"label": "Function throttles", "unit": ""},
    "function_duration_ms": {"label": "Function duration", "unit": "ms"},
    # caches
    "cache_hit_percent": {"label": "Cache hit", "unit": "%"},
    "cache_mem_percent": {"label": "Cache memory", "unit": "%"},
    "cache_evictions": {"label": "Cache evictions", "unit": ""},
    "cache_connections": {"label": "Cache connections", "unit": ""},
    # queues
    "queue_depth": {"label": "Queue depth", "unit": ""},
    "queue_oldest_s": {"label": "Oldest message age", "unit": "s"},
    "queue_dlq": {"label": "Dead-letter messages", "unit": ""},
    # kubernetes
    "k8s_nodes_ready": {"label": "Nodes ready", "unit": ""},
    "k8s_nodes_total": {"label": "Nodes", "unit": ""},
    "k8s_pods_running": {"label": "Pods running", "unit": ""},
    "k8s_pods_pending": {"label": "Pods pending", "unit": ""},
    "k8s_pods_crashloop": {"label": "Pods crash-looping", "unit": ""},
    "k8s_restarts": {"label": "Container restarts", "unit": ""},
    "k8s_cpu_percent": {"label": "Cluster CPU", "unit": "%"},
    "k8s_mem_percent": {"label": "Cluster memory", "unit": "%"},
}

# which normalised metrics each resource type can carry (the catalog for the dashboard pickers)
TYPE_METRICS: dict[str, list[str]] = {
    "instance": ["cpu_percent", "mem_percent", "disk_read_bytes", "disk_write_bytes", "disk_iops", "net_in_bytes", "net_out_bytes", "status_check_failed"],
    "volume": ["volume_read_bytes", "volume_write_bytes"],
    "lb": ["lb_requests", "lb_5xx", "lb_latency_ms", "lb_unhealthy_hosts", "lb_healthy_hosts", "lb_bytes"],
    "db": ["db_cpu_percent", "db_mem_percent", "db_connections", "db_connections_limit", "db_free_storage_bytes", "db_storage_percent",
           "db_read_iops", "db_write_iops", "db_read_latency_ms", "db_write_latency_ms", "db_replica_lag_s", "db_backup_age_h"],
    "bucket": ["bucket_size_bytes", "bucket_objects"],
    "function": ["function_invocations", "function_errors", "function_throttles", "function_duration_ms"],
    "cache": ["cache_hit_percent", "cache_mem_percent", "cache_evictions", "cache_connections"],
    "queue": ["queue_depth", "queue_oldest_s", "queue_dlq"],
    "k8s": ["k8s_nodes_ready", "k8s_nodes_total", "k8s_pods_running", "k8s_pods_pending", "k8s_pods_crashloop", "k8s_restarts", "k8s_cpu_percent", "k8s_mem_percent"],
    "sg": [], "vcn": [], "subnet": [], "key": [],
}
RESOURCE_TYPES = {"instance": "Compute instances", "volume": "Volumes", "lb": "Load balancers", "db": "Managed databases",
                  "bucket": "Object storage", "function": "Serverless functions", "cache": "Caches", "queue": "Queues",
                  "k8s": "Kubernetes clusters", "sg": "Security groups / lists / firewalls", "vcn": "Networks (VCN / VPC / VNet)",
                  "subnet": "Subnets", "key": "Access keys"}
SERVICE_TYPES = ("db", "cache", "queue", "lb", "k8s", "function")           # the "Managed databases & services" tab

SENSITIVE_PORTS = {22, 3389, 3306, 5432, 1521, 1433, 6379, 27017, 9200, 5900, 445, 139, 23, 21}


class CloudError(Exception):
    """A provider call failed. status = HTTP status (None for network errors), code = the provider's
    error code, message verbatim, throttled = the provider asked to slow down (429 / Throttling /
    TooManyRequests), permission = the credentials lack a permission (the UI says which policy)."""

    def __init__(self, provider: str, status: Optional[int], code: str, message: str, *, operation: str = "",
                 throttled: bool = False, permission: bool = False, auth: bool = False):
        self.provider, self.status, self.code, self.message, self.operation = provider, status, code, message, operation
        self.throttled, self.permission, self.auth = throttled, permission, auth
        super().__init__(str(self))

    def __str__(self) -> str:
        where = f"{self.operation}: " if self.operation else ""
        head = f"{PROVIDER_LABEL.get(self.provider, self.provider)} {self.status} {self.code}" if self.status else \
            f"{PROVIDER_LABEL.get(self.provider, self.provider)} {self.code}"
        return f"{where}{head}: {self.message}"[:900]


class BudgetExhausted(CloudError):
    """The per-run API budget of a provider is used up: the sync stops here and resumes next run."""

    def __init__(self, provider: str, calls: int):
        super().__init__(provider, None, "BudgetExhausted", f"API budget of {calls} calls for this run is used up — the rest "
                                                               "is collected on the next run", throttled=False)


class Budget:
    """Per-provider API quota for one collector run: at most `calls` requests, at most
    `max_throttles` throttled responses before giving up (each throttle sleeps with exponential
    backoff honouring Retry-After, capped). Every provider client takes one of these."""

    def __init__(self, provider: str, calls: int = 400, max_throttles: int = 8,
                 sleep: Optional[Callable[[float], Awaitable[None]]] = None, min_gap_s: float = 0.0):
        self.provider, self.calls, self.max_throttles = provider, calls, max_throttles
        self.used = 0
        self.throttled = 0
        self.retries = 0
        self._sleep = sleep or asyncio.sleep
        self.min_gap_s = min_gap_s
        self._last = 0.0

    async def take(self) -> None:
        if self.used >= self.calls:
            raise BudgetExhausted(self.provider, self.calls)
        self.used += 1
        if self.min_gap_s:
            gap = self.min_gap_s - (time.monotonic() - self._last)
            if gap > 0:
                await self._sleep(gap)
            self._last = time.monotonic()

    async def backoff(self, attempt: int, retry_after: Optional[float] = None, throttled: bool = True) -> bool:
        """Sleep before a retry; False when the retry budget is exhausted (caller raises)."""
        if throttled:
            self.throttled += 1
            if self.throttled > self.max_throttles:
                return False
        else:
            self.retries += 1
            if self.retries > self.max_throttles:
                return False
        delay = retry_after if retry_after is not None else min(30.0, (2 ** attempt) + random.random())
        await self._sleep(min(60.0, max(0.0, delay)))
        return True

    def summary(self) -> dict:
        return {"calls": self.used, "throttled": self.throttled, "retries": self.retries, "budget": self.calls}


# ── collected data ───────────────────────────────────────────────────────────
@dataclass
class Resource:
    resource_type: str
    resource_id: str
    name: Optional[str] = None
    region: Optional[str] = None
    state: Optional[str] = None
    tags: dict = field(default_factory=dict)
    attributes: dict = field(default_factory=dict)


@dataclass
class Metric:
    ts: datetime
    resource_type: str
    resource_id: str
    metric: str
    value: float
    unit: Optional[str] = None
    region: Optional[str] = None
    resource_name: Optional[str] = None
    dims: dict = field(default_factory=dict)


@dataclass
class Event:
    timestamp: datetime
    event_id: Optional[str]
    actor: Optional[str]
    action: Optional[str]
    service: Optional[str] = None
    resource: Optional[str] = None
    region: Optional[str] = None
    source_ip: Optional[str] = None
    outcome: str = "unknown"
    mfa: Optional[bool] = None
    raw: dict = field(default_factory=dict)


@dataclass
class Finding:
    source: str
    finding_id: str
    severity: str
    title: Optional[str]
    description: Optional[str] = None
    category: Optional[str] = None
    resource: Optional[str] = None
    resource_type: Optional[str] = None
    region: Optional[str] = None
    status: str = "active"
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    raw: dict = field(default_factory=dict)


@dataclass
class Cost:
    day: date
    service: str
    amount: float
    currency: Optional[str] = None
    estimated: Optional[bool] = None
    region: str = ""
    resource_id: str = ""
    tags: dict = field(default_factory=dict)


@dataclass
class Flow:
    ts: datetime
    src_ip: Optional[str]
    dst_ip: Optional[str]
    dst_port: Optional[int]
    protocol: Optional[str]
    bytes: int
    action: str = "ACCEPT"
    packets: Optional[int] = None
    src_port: Optional[int] = None
    network: Optional[str] = None
    subnet: Optional[str] = None
    source: str = "vcn_flow"
    raw: dict = field(default_factory=dict)


@dataclass
class Collected:
    resources: list[Resource] = field(default_factory=list)
    metrics: list[Metric] = field(default_factory=list)
    events: list[Event] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    costs: list[Cost] = field(default_factory=list)
    flows: list[Flow] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)       # "GuardDuty not enabled in eu-west-1", budget stops …
    partial: bool = False                                 # True when the budget stopped the run early
    identity: Optional[str] = None                        # what the credentials are (Test)


SEV_NUM = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "informational": 1, "minor": 2}


def sev_name(n: Any) -> str:
    """Provider severity → critical/high/medium/low/info (GuardDuty 0-10, Security Hub label, Azure
    High/Medium/Low/Informational, SCC CRITICAL…LOW, Cloud Guard CRITICAL/HIGH/MEDIUM/LOW/MINOR)."""
    if n is None:
        return "info"
    if isinstance(n, (int, float)):
        return "critical" if n >= 9 else "high" if n >= 7 else "medium" if n >= 4 else "low" if n >= 1 else "info"
    s = str(n).strip().lower()
    if s in SEV_NUM:
        return "info" if s == "informational" else "low" if s == "minor" else s
    try:
        return sev_name(float(s))
    except ValueError:
        return "info"


def utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def parse_ts(v: Any) -> Optional[datetime]:
    """ISO-8601 / RFC 3339 string (Z or offset, any fractional precision) or epoch seconds → aware UTC."""
    if v is None or v == "":
        return None
    if isinstance(v, datetime):
        return utc(v)
    if isinstance(v, (int, float)):
        return datetime.fromtimestamp(float(v), tz=timezone.utc)
    s = str(v).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    if "." in s:                                   # trim > 6 fractional digits (Azure sends 7)
        head, _, rest = s.partition(".")
        frac = ""
        tz = ""
        for i, ch in enumerate(rest):
            if ch.isdigit():
                frac += ch
            else:
                tz = rest[i:]
                break
        s = f"{head}.{(frac + '000000')[:6]}{tz}"
    try:
        return utc(datetime.fromisoformat(s))
    except ValueError:
        return None


def now() -> datetime:
    return datetime.now(timezone.utc)


def cidr_is_world(v: Optional[str]) -> bool:
    return (v or "").strip() in ("0.0.0.0/0", "::/0", "*", "Internet", "internet", "any", "Any")


def port_range_hits_sensitive(lo: Optional[int], hi: Optional[int]) -> list[int]:
    """Sensitive ports inside [lo, hi] (None = all ports)."""
    if lo is None and hi is None:
        return sorted(SENSITIVE_PORTS)
    lo = 0 if lo is None else int(lo)
    hi = 65535 if hi is None else int(hi)
    return sorted(p for p in SENSITIVE_PORTS if lo <= p <= hi)
