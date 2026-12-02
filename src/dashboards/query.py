"""The dashboard query engine: one request → bucketed series from the allow-listed sources, built as SQL
(date_trunc floored to the step, GROUP BY in the database) with a cap on points per series, variables
substituted, 10-second result cache, and an admin-only read-only SQL mode.

    POST /dashboards/query  {range: {from, to} | last: "6h", step: "auto" | "1m" | …, max_points: 300,
                             variables: {"account": "oci-prod", …},
                             queries: [{ref: "A", source: "cloud", metric: "cpu_percent", filters: {...}, group_by: ["resource"],
                                        agg: "avg", limit: 8, legend: "{{resource}}"}]}
    →                       {results: {A: {series: [{name, labels, points: [[iso, value], …]}], unit, step, truncated}}}

Sources (see SOURCES): cloud (cloud_metrics), cloud_cost (cloud_costs, daily), agents (capacity_monitoring_events),
db (the engine tables through db_series_api.metric_specs), waf (waf_traffic_rollups), apm (apm_web_rollups),
alerts (security_alerts counts), cloud_events (counts), sql (advanced).
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import select, func, and_, or_, cast, Float, text, String, case
from sqlalchemy.ext.asyncio import AsyncSession

from cloudmon.base import METRICS as CLOUD_METRICS, TYPE_METRICS, RESOURCE_TYPES, PROVIDER_LABEL
from k8s.normalize import METRICS as K8S_METRICS   # v9.4 Kubernetes source

STEPS = {"1m": 60, "5m": 300, "15m": 900, "30m": 1800, "1h": 3600, "3h": 10800, "6h": 21600, "12h": 43200, "1d": 86400, "1w": 604800}
LAST = {"5m": 300, "15m": 900, "30m": 1800, "1h": 3600, "3h": 10800, "6h": 21600, "12h": 43200, "24h": 86400, "2d": 172800, "7d": 604800,
        "30d": 2592000, "90d": 7776000, "1y": 31536000}
AGGS = ("avg", "max", "min", "sum", "count", "p95", "last")
CACHE_TTL = 10.0
_CACHE: dict[str, tuple[float, dict]] = {}
MAX_SERIES = 50


class QueryError(ValueError):
    pass


# ── time helpers ─────────────────────────────────────────────────────────────
def resolve_range(body: dict) -> tuple[datetime, datetime]:
    now = datetime.now(timezone.utc)
    rng = body.get("range") or {}
    if rng.get("from") and rng.get("to"):
        try:
            f = datetime.fromisoformat(str(rng["from"]).replace("Z", "+00:00"))
            t = datetime.fromisoformat(str(rng["to"]).replace("Z", "+00:00"))
        except ValueError:
            raise QueryError("range.from / range.to must be ISO-8601 timestamps") from None
        if f.tzinfo is None:
            f = f.replace(tzinfo=timezone.utc)
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        if t <= f:
            raise QueryError("range.to must be after range.from")
        return f, min(t, now + timedelta(days=366))
    last = str(body.get("last") or "6h")
    if last not in LAST:
        raise QueryError(f"last must be one of {', '.join(LAST)}")
    return now - timedelta(seconds=LAST[last]), now


def pick_step(frm: datetime, to: datetime, step: Optional[str], max_points: int) -> str:
    span = (to - frm).total_seconds()
    minimum = span / max(10, min(max_points, 2000))
    if step and step != "auto":
        if step not in STEPS:
            raise QueryError(f"step must be auto or one of {', '.join(STEPS)}")
        if STEPS[step] >= minimum:
            return step
    for k, s in STEPS.items():
        if s >= minimum:
            return k
    return "1w"


def bucket_expr(col, step: str):
    width = STEPS[step]
    return func.to_timestamp(func.floor(func.extract("epoch", col) / width) * width)


# ── sources ──────────────────────────────────────────────────────────────────
def _ratio(num, den):
    return cast(func.sum(num), Float) / func.nullif(cast(func.sum(den), Float), 0.0)


def _agg(agg: str, expr):
    if agg == "p95":
        return func.percentile_cont(0.95).within_group(expr)
    if agg == "count":
        return func.count(expr)
    if agg == "last":
        return func.max(expr)       # per bucket the newest ≈ max for monotonic counters; the UI shows the last bucket
    return {"avg": func.avg, "max": func.max, "min": func.min, "sum": func.sum}[agg](expr)


def source_catalog() -> dict:
    """Static part of the catalogue (metrics, filters, group-bys per source); values are filled from the live
    schema by `catalog_values`."""
    return {
        "cloud": {"label": "Cloud metrics", "time": "ts", "metrics": [{"id": m, **CLOUD_METRICS[m]} for m in CLOUD_METRICS],
                  "filters": ["provider", "account", "resource_type", "resource", "region", "tag"], "group_by": ["resource", "region", "account", "provider", "resource_type"],
                  "default_agg": "avg", "resource_types": [{"id": t, "label": RESOURCE_TYPES[t], "metrics": TYPE_METRICS[t]} for t in RESOURCE_TYPES]},
        "cloud_cost": {"label": "Cloud costs (daily)", "time": "day", "metrics": [{"id": "amount", "label": "Cost", "unit": "currency"}],
                       "filters": ["provider", "account", "service", "region"], "group_by": ["service", "account", "provider", "region", "category"], "default_agg": "sum"},
        "agents": {"label": "Agent metrics (CPU / memory / disk / network)", "time": "timestamp",
                   "metrics": [{"id": "cpu_percent", "label": "CPU", "unit": "%"}, {"id": "memory_percent", "label": "Memory", "unit": "%"},
                               {"id": "disk_percent", "label": "Disk used (max partition)", "unit": "%"}, {"id": "swap_percent", "label": "Swap", "unit": "%"},
                               {"id": "bandwidth_mbps", "label": "Network bandwidth", "unit": "Mb/s"}, {"id": "active_connections", "label": "Connections", "unit": ""},
                               {"id": "disk_read_mbps", "label": "Disk read", "unit": "MB/s"}, {"id": "agent_cpu_percent", "label": "Agent CPU", "unit": "%"},
                               {"id": "memory_used_mb", "label": "Memory used", "unit": "MB"}, {"id": "disk_free_gb", "label": "Disk free", "unit": "GB"}],
                   "filters": ["agent", "group"], "group_by": ["agent", "group"], "default_agg": "avg"},
        "db": {"label": "Database health series", "time": "timestamp", "metrics": [], "filters": ["engine", "agent", "service"], "group_by": ["agent", "service"], "default_agg": "avg",
               "note": "pick the engine first; its metrics come from /api/db/series' specs"},
        "waf": {"label": "WAF rollups", "time": "timestamp",
                "metrics": [{"id": "requests", "label": "Requests", "unit": ""}, {"id": "blocked", "label": "Blocked", "unit": ""}, {"id": "monitored", "label": "Monitored", "unit": ""},
                            {"id": "rate_limited", "label": "Rate limited", "unit": ""}, {"id": "s4xx", "label": "4xx", "unit": ""}, {"id": "s5xx", "label": "5xx", "unit": ""},
                            {"id": "bytes_in", "label": "Bytes in", "unit": "bytes"}, {"id": "bytes_out", "label": "Bytes out", "unit": "bytes"},
                            {"id": "latency_ms", "label": "Response time", "unit": "ms"}, {"id": "upstream_ms", "label": "Upstream time", "unit": "ms"},
                            {"id": "bots_good", "label": "Good bots", "unit": ""}, {"id": "bots_automation", "label": "Automation", "unit": ""}],
                "filters": ["site", "gateway"], "group_by": ["site", "gateway"], "default_agg": "sum"},
        "apm": {"label": "APM rollups", "time": "timestamp",
                "metrics": [{"id": "requests", "label": "Requests", "unit": ""}, {"id": "errors_5xx", "label": "5xx", "unit": ""}, {"id": "errors_4xx", "label": "4xx", "unit": ""},
                            {"id": "latency_ms", "label": "Response time (avg)", "unit": "ms"}, {"id": "latency_p95", "label": "Response time p95", "unit": "ms"},
                            {"id": "upstream_ms", "label": "Upstream time (avg)", "unit": "ms"}],
                "filters": ["agent", "site", "route"], "group_by": ["agent", "site", "route"], "default_agg": "sum"},
        "alerts": {"label": "Alerts", "time": "first_seen", "metrics": [{"id": "count", "label": "Alerts", "unit": ""}],
                   "filters": ["rule", "agent", "min_severity", "category"], "group_by": ["rule", "severity", "agent", "category"], "default_agg": "count"},
        "cloud_events": {"label": "Cloud audit events", "time": "timestamp", "metrics": [{"id": "count", "label": "Events", "unit": ""}],
                         "filters": ["account", "category", "actor", "outcome"], "group_by": ["category", "actor", "action", "account", "outcome"], "default_agg": "count"},
        "cloud_inventory": {"label": "Cloud inventory (counts / status)", "time": None, "metrics": [{"id": "count", "label": "Resources", "unit": ""}, {"id": "state", "label": "Status rows", "unit": ""}],
                            "filters": ["provider", "account", "resource_type", "state", "region"], "group_by": ["provider", "account", "region", "resource_type", "state"], "default_agg": "count"},
        "alerts_list": {"label": "Alerts (list)", "time": None, "metrics": [], "filters": ["rule", "agent", "min_severity"], "group_by": [], "default_agg": "count"},
        "waf_mix": {"label": "WAF blocked / allowed mix", "time": None, "metrics": [], "filters": ["site"], "group_by": [], "default_agg": "sum"},
        "k8s": {"label": "Kubernetes (pods by status, restarts, CPU / RAM per namespace)", "time": "ts",   # v9.4 (k8s_metrics)
                "metrics": [{"id": m, "label": l, "unit": u} for m, (l, u) in K8S_METRICS.items()],
                "filters": ["cluster", "namespace", "scope", "name"], "group_by": ["cluster", "namespace", "name", "container", "scope"], "default_agg": "avg",
                "scopes": ["cluster", "namespace", "node", "pod", "container"],
                "note": "scope cluster: pods_* / restarts / nodes_* / cpu / memory totals; namespace: the same per namespace; node / pod / container: cpu_cores, memory_bytes"},
        "sql": {"label": "Advanced SQL (read-only, admin)", "time": None, "metrics": [], "filters": [], "group_by": [], "default_agg": "avg",
                "note": "SELECT only over the whitelisted tables; :from, :to and :step_seconds are bound; 10 s timeout; columns ts + value [+ series]"},
    }


SQL_TABLES = {"cloud_metrics", "cloud_resources", "cloud_events", "cloud_costs", "cloud_findings", "cloud_flows", "cloud_mon_accounts", "capacity_monitoring_events",
              "security_alerts", "agents", "agent_groups", "waf_traffic_rollups", "waf_sites", "apm_web_rollups", "postgres_db_events", "mysql_db_events", "oracle_db_events",
              "redis_db_events", "mongo_db_events", "appserver_events", "web_server_events", "network_events", "auth_events", "firewall_events", "waf_node_metrics",
              "patch_inventory", "os_compliance_results", "db_replication_samples", "detection_rules"}
SQL_TABLES |= {"k8s_objects", "k8s_events", "k8s_metrics"}   # v9.4 Kubernetes (k8s_clusters holds credentials: never)
SQL_FORBIDDEN = re.compile(r"\b(insert|update|delete|drop|alter|create|grant|revoke|truncate|copy|vacuum|analyze|set|reset|call|do|execute|prepare|listen|notify|lock|refresh|"
                           r"pg_sleep|pg_read_file|pg_ls_dir|lo_import|lo_export|dblink|information_schema|pg_catalog|pg_shadow|pg_authid|users|user_sessions|audit_logs|"
                           r"db_credentials|cloud_accounts|ssh_keys|threat_sources|integrations|vpn_connections)\b", re.I)


_CATALOG_CACHE: dict = {"at": 0.0, "data": None}
CATALOG_TTL = 120.0      # seconds: the query builder's value lists change rarely


async def catalog_values(db: AsyncSession) -> dict:
    """Filter values from the live schema, cached for CATALOG_TTL seconds (v9.5.5: the lists scanned large
    event tables on every open of the dashboards page; they are now bounded to recent data and cached)."""
    import time as _t
    if _CATALOG_CACHE["data"] is not None and _t.monotonic() - _CATALOG_CACHE["at"] < CATALOG_TTL:
        return _CATALOG_CACHE["data"]
    data = await _catalog_values(db)
    _CATALOG_CACHE.update(at=_t.monotonic(), data=data)
    return data


async def _catalog_values(db: AsyncSession) -> dict:
    """Filter values from the live schema (bounded): accounts, providers, regions, resource types / names, agents,
    groups, engines + services, WAF sites / gateways, APM sites, rule ids."""
    from models.cloudmon_model import CloudMonAccounts, CloudResources, CloudCosts
    from models.agent_model import Agents, AgentGroups
    from models.waf_model import WafSites
    from models.security_alert_model import SecurityAlerts
    from models.cloud_metrics_model import CloudMetrics
    out: dict = {}
    out["account"] = [{"id": a.id, "label": a.name, "provider": a.provider} for a in (await db.execute(select(CloudMonAccounts).order_by(CloudMonAccounts.name))).scalars().all()]
    out["provider"] = [{"id": p, "label": PROVIDER_LABEL[p]} for p in sorted({a["provider"] for a in out["account"]})]
    out["region"] = sorted({r for (r,) in (await db.execute(select(CloudResources.region).where(CloudResources.gone_at.is_(None)).distinct())).all() if r})
    out["resource_type"] = sorted({t for (t,) in (await db.execute(select(CloudResources.resource_type).where(CloudResources.gone_at.is_(None)).distinct())).all()})
    out["resource"] = [{"id": r.resource_id, "label": r.name or r.resource_id, "type": r.resource_type, "account": r.account_id}
                       for r in (await db.execute(select(CloudResources).where(CloudResources.gone_at.is_(None)).order_by(CloudResources.name).limit(2000))).scalars().all()]
    from models.event_model import CapacityMonitoringEvents
    since = datetime.now(timezone.utc) - timedelta(days=30)
    out["cloud_metric_present"] = sorted({m for (m,) in (await db.execute(select(CloudMetrics.metric).where(CloudMetrics.ts >= since).distinct())).all()})
    out["service"] = sorted({s for (s,) in (await db.execute(select(CloudCosts.service).where(CloudCosts.day >= (since - timedelta(days=60)).date())
                                                            .distinct().limit(500))).all()})
    out["agent"] = sorted({a for (a,) in (await db.execute(select(Agents.agent_name))).all()}
                          | {a for (a,) in (await db.execute(select(CapacityMonitoringEvents.agent_name).where(CapacityMonitoringEvents.timestamp >= since).distinct())).all()})
    out["group"] = [{"id": g.id, "label": g.group_name} for g in (await db.execute(select(AgentGroups).order_by(AgentGroups.group_name))).scalars().all()]
    out["site"] = [{"id": s.id, "label": s.hostname} for s in (await db.execute(select(WafSites).order_by(WafSites.hostname))).scalars().all()]
    out["rule"] = sorted({r for (r,) in (await db.execute(select(SecurityAlerts.rule_id).where(SecurityAlerts.last_seen >= since)
                                                          .distinct().limit(500))).all() if r})
    try:                                                   # v9.4 Kubernetes clusters / namespaces for the k8s source
        from models.k8s_model import K8sClusters, K8sObjects
        out["cluster"] = [{"id": c.id, "label": c.name} for c in (await db.execute(select(K8sClusters).order_by(K8sClusters.name))).scalars().all()]
        out["namespace"] = sorted({n for (n,) in (await db.execute(select(K8sObjects.name).where(K8sObjects.kind == "Namespace", K8sObjects.deleted_at.is_(None)).distinct().limit(1000))).all() if n})
    except Exception:  # noqa: BLE001
        await db.rollback()
        out["cluster"], out["namespace"] = [], []
    try:
        from api.v1.db_data_read import ENGINE_MODEL, _service_col
        engines = {}
        for eng, m in ENGINE_MODEL.items():
            if eng in engines:
                continue
            svc = _service_col(m)
            cols = [m.agent_name] + ([svc] if svc is not None else [])
            rows = (await db.execute(select(*cols).where(m.timestamp >= since).distinct().limit(200))).all()
            if rows:
                engines[eng] = [{"agent": r[0], "service": r[1] if len(r) > 1 else None} for r in rows]
        out["engine"] = engines
    except Exception:  # noqa: BLE001
        out["engine"] = {}
    return out


def db_metric_specs(engine: str) -> list[dict]:
    from api.v1.db_data_read import ENGINE_MODEL, _canon
    from api.v1.db_series_api import metric_specs
    eng = _canon(engine)
    m = ENGINE_MODEL.get(eng)
    if m is None:
        raise QueryError(f"unknown engine '{engine}'")
    return metric_specs(eng, m)


def _subst(v: Any, variables: dict) -> Any:
    """$var → value (lists stay lists; "$all" / "" → no filter)."""
    if isinstance(v, str) and v.startswith("$"):
        val = variables.get(v[1:])
        if val in (None, "", "all", "$all", "*"):
            return None
        return val
    if isinstance(v, list):
        out = [_subst(x, variables) for x in v]
        return [x for x in out if x is not None] or None
    return v


def _in_or_eq(col, v):
    if isinstance(v, (list, tuple, set)):
        return col.in_(list(v))
    return col == v


# ── per-source builders ──────────────────────────────────────────────────────
def _build(q: dict, variables: dict, frm: datetime, to: datetime, step: str):
    """(select statement, group labels order, unit) for one query."""
    source = q.get("source")
    metric = q.get("metric")
    agg = q.get("agg") or source_catalog()[source]["default_agg"]
    if agg not in AGGS:
        raise QueryError(f"agg must be one of {', '.join(AGGS)}")
    filters = {k: _subst(v, variables) for k, v in (q.get("filters") or {}).items()}
    filters = {k: v for k, v in filters.items() if v not in (None, "", [])}
    group_by = [g for g in (q.get("group_by") or []) if g]
    unit = ""
    if source == "cloud":
        from models.cloud_metrics_model import CloudMetrics as M
        if metric not in CLOUD_METRICS:
            raise QueryError(f"unknown cloud metric '{metric}'")
        unit = CLOUD_METRICS[metric]["unit"]
        conds = [M.metric == metric, M.ts >= frm, M.ts < to]
        if "provider" in filters:
            conds.append(_in_or_eq(M.provider, filters["provider"]))
        if "account" in filters:
            conds.append(_in_or_eq(M.account_id, [int(x) for x in (filters["account"] if isinstance(filters["account"], list) else [filters["account"]])]))
        if "resource_type" in filters:
            conds.append(_in_or_eq(M.resource_type, filters["resource_type"]))
        if "region" in filters:
            conds.append(_in_or_eq(M.region, filters["region"]))
        if "resource" in filters:
            conds.append(_resource_match(M, filters["resource"]))
        if "tag" in filters:
            conds.append(_tag_match(M, filters["tag"]))
        cols = {"resource": func.coalesce(M.resource_name, M.resource_id), "region": M.region, "account": cast(M.account_id, String), "provider": M.provider,
                "resource_type": M.resource_type}
        return _series_stmt(M.ts, M.value, conds, cols, group_by, agg, step), group_by, unit
    if source == "cloud_cost":
        from models.cloudmon_model import CloudCosts as M
        unit = "currency"
        conds = [M.day >= frm.date(), M.day <= to.date()]
        if "provider" in filters:
            conds.append(_in_or_eq(M.provider, filters["provider"]))
        if "account" in filters:
            conds.append(_in_or_eq(M.account_id, [int(x) for x in (filters["account"] if isinstance(filters["account"], list) else [filters["account"]])]))
        if "service" in filters:
            conds.append(_in_or_eq(M.service, filters["service"]))
        if "region" in filters:
            conds.append(_in_or_eq(M.region, filters["region"]))
        cols = {"service": M.service, "account": cast(M.account_id, String), "provider": M.provider, "region": M.region, "category": M.service}
        day_ts = cast(M.day, type_=__import__("sqlalchemy").TIMESTAMP(timezone=True))
        return _series_stmt(day_ts, M.amount, conds, cols, group_by, "sum" if agg in ("avg", "sum", "last") else agg, "1d" if STEPS[step] < 86400 else step), group_by, unit
    if source == "agents":
        from models.event_model import CapacityMonitoringEvents as M
        from models.agent_model import Agents
        allowed = {"cpu_percent": M.cpu_percent, "memory_percent": M.memory_percent, "disk_percent": func.coalesce(M.disk_percent_max, M.disk_percent), "swap_percent": M.swap_percent,
                   "bandwidth_mbps": M.bandwidth_mbps, "active_connections": M.active_connections, "disk_read_mbps": M.disk_read_mbps, "agent_cpu_percent": M.agent_cpu_percent,
                   "memory_used_mb": M.memory_used_mb, "disk_free_gb": M.disk_free_gb}
        if metric not in allowed:
            raise QueryError(f"unknown agent metric '{metric}'")
        unit = next((m["unit"] for m in source_catalog()["agents"]["metrics"] if m["id"] == metric), "")
        conds = [M.timestamp >= frm, M.timestamp < to]
        if "agent" in filters:
            conds.append(_in_or_eq(M.agent_name, filters["agent"]))
        if "group" in filters:
            gids = [int(x) for x in (filters["group"] if isinstance(filters["group"], list) else [filters["group"]])]
            conds.append(M.agent_name.in_(select(Agents.agent_name).where(Agents.group_id.in_(gids))))
        cols = {"agent": M.agent_name, "group": cast(select(Agents.group_id).where(Agents.agent_name == M.agent_name).scalar_subquery(), String)}
        return _series_stmt(M.timestamp, cast(allowed[metric], Float), conds, cols, group_by, agg, step), group_by, unit
    if source == "db":
        engine = filters.get("engine") or q.get("engine")
        if not engine:
            raise QueryError("db source needs filters.engine")
        from api.v1.db_data_read import ENGINE_MODEL, _canon, _service_col
        specs = {s["key"]: s for s in db_metric_specs(engine)}
        if metric not in specs:
            raise QueryError(f"unknown {engine} metric '{metric}' (one of {', '.join(specs)})")
        M = ENGINE_MODEL[_canon(engine)]
        unit = specs[metric]["unit"]
        conds = [M.timestamp >= frm, M.timestamp < to]
        if "agent" in filters:
            conds.append(_in_or_eq(M.agent_name, filters["agent"]))
        svc = _service_col(M)
        if "service" in filters and svc is not None:
            conds.append(_in_or_eq(svc, filters["service"]))
        if hasattr(M, "server") and _canon(engine) in ("wildfly", "jboss", "tomcat", "nginx", "apache", "httpd"):
            conds.append(M.server == _canon(engine))
        cols = {"agent": M.agent_name, "service": svc if svc is not None else M.agent_name}
        a = agg if q.get("agg") else specs[metric]["agg"]
        return _series_stmt(M.timestamp, specs[metric]["expr"], conds, cols, group_by, a, step), group_by, unit
    if source == "waf":
        from models.waf_gateway_model import WafTrafficRollups as M
        exprs = {"requests": func.sum(M.requests), "blocked": func.sum(M.blocked), "monitored": func.sum(M.monitored), "rate_limited": func.sum(M.rate_limited),
                 "s4xx": func.sum(M.s4xx), "s5xx": func.sum(M.s5xx), "bytes_in": func.sum(M.bytes_in), "bytes_out": func.sum(M.bytes_out),
                 "latency_ms": _ratio(M.rt_sum, M.rt_n), "upstream_ms": _ratio(M.up_sum, M.up_n), "bots_good": func.sum(M.bots_good), "bots_automation": func.sum(M.bots_automation)}
        if metric not in exprs:
            raise QueryError(f"unknown waf metric '{metric}'")
        unit = next((m["unit"] for m in source_catalog()["waf"]["metrics"] if m["id"] == metric), "")
        conds = [M.timestamp >= frm, M.timestamp < to]
        if "site" in filters:
            v = filters["site"]
            vs = v if isinstance(v, list) else [v]
            conds.append(or_(M.hostname.in_([str(x) for x in vs]), M.site_id.in_([int(x) for x in vs if str(x).isdigit()] or [-1])))
        if "gateway" in filters:
            conds.append(_in_or_eq(M.gateway_id, [int(x) for x in (filters["gateway"] if isinstance(filters["gateway"], list) else [filters["gateway"]])]))
        cols = {"site": M.hostname, "gateway": cast(M.gateway_id, String)}
        return _agg_stmt(M.timestamp, exprs[metric], conds, cols, group_by, step), group_by, unit
    if source == "apm":
        from models.apm_model import ApmWebRollups as M
        exprs = {"requests": func.sum(M.count), "errors_5xx": func.sum(M.errors_5xx), "errors_4xx": func.sum(M.errors_4xx), "latency_ms": _ratio(M.rt_sum, M.rt_n),
                 "latency_p95": func.max(M.rt_p95), "upstream_ms": _ratio(M.up_sum, M.up_n)}
        if metric not in exprs:
            raise QueryError(f"unknown apm metric '{metric}'")
        unit = next((m["unit"] for m in source_catalog()["apm"]["metrics"] if m["id"] == metric), "")
        conds = [M.timestamp >= frm, M.timestamp < to]
        for k, col in (("agent", M.agent_name), ("site", M.site), ("route", M.route)):
            if k in filters:
                conds.append(_in_or_eq(col, filters[k]))
        cols = {"agent": M.agent_name, "site": M.site, "route": M.route}
        return _agg_stmt(M.timestamp, exprs[metric], conds, cols, group_by, step), group_by, unit
    if source == "alerts":
        from models.security_alert_model import SecurityAlerts as M
        conds = [M.first_seen >= frm, M.first_seen < to]
        if "rule" in filters:
            v = filters["rule"]
            conds.append(or_(*[M.rule_id.like(x.replace("*", "%")) for x in (v if isinstance(v, list) else [v])]))
        if "agent" in filters:
            conds.append(_in_or_eq(M.agent_name, filters["agent"]))
        if "category" in filters:
            conds.append(_in_or_eq(M.category, filters["category"]))
        if "min_severity" in filters:
            conds.append(M.severity >= int(filters["min_severity"]))
        cols = {"rule": M.rule_id, "severity": cast(M.severity, String), "agent": M.agent_name, "category": M.category}
        return _agg_stmt(M.first_seen, func.count(), conds, cols, group_by, step), group_by, ""
    if source == "cloud_events":
        from models.cloudmon_model import CloudEvents as M
        conds = [M.timestamp >= frm, M.timestamp < to]
        if "account" in filters:
            conds.append(_in_or_eq(M.account_id, [int(x) for x in (filters["account"] if isinstance(filters["account"], list) else [filters["account"]])]))
        for k, col in (("category", M.category), ("actor", M.actor), ("outcome", M.outcome)):
            if k in filters:
                conds.append(_in_or_eq(col, filters[k]))
        cols = {"category": M.category, "actor": M.actor, "action": M.action, "account": cast(M.account_id, String), "outcome": M.outcome}
        return _agg_stmt(M.timestamp, func.count(), conds, cols, group_by, step), group_by, ""
    if source == "k8s":                                   # v9.4 Kubernetes metrics + inventory roll-ups (k8s_metrics)
        from models.k8s_model import K8sMetrics as M
        if metric not in K8S_METRICS:
            raise QueryError(f"unknown kubernetes metric '{metric}'")
        unit = K8S_METRICS[metric][1]
        scope = filters.get("scope") or ("namespace" if "namespace" in group_by or "namespace" in filters else "cluster")
        conds = [M.metric == metric, M.ts >= frm, M.ts < to, _in_or_eq(M.scope, scope)]
        if "cluster" in filters:
            conds.append(_in_or_eq(M.cluster_id, [int(x) for x in (filters["cluster"] if isinstance(filters["cluster"], list) else [filters["cluster"]])]))
        if "namespace" in filters:
            conds.append(_in_or_eq(M.namespace, filters["namespace"]))
        if "name" in filters:
            conds.append(_in_or_eq(M.name, filters["name"]))
        cols = {"cluster": cast(M.cluster_id, String), "namespace": M.namespace, "name": M.name, "container": M.container, "scope": M.scope}
        return _series_stmt(M.ts, M.value, conds, cols, group_by, agg, step), group_by, unit
    raise QueryError(f"unknown source '{source}'")


def _resource_match(M, v):
    """Resource filter: a list of ids, a name, a regex (/re/) or tag:k=v (tag matches resolve through cloud_resources)."""
    from models.cloudmon_model import CloudResources
    vals = v if isinstance(v, list) else [v]
    conds = []
    for x in vals:
        x = str(x)
        if x.startswith("tag:") and "=" in x:
            k, val = x[4:].split("=", 1)
            conds.append(M.resource_id.in_(select(CloudResources.resource_id).where(CloudResources.tags[k].astext == val)))
        elif len(x) > 2 and x.startswith("/") and x.endswith("/"):
            conds.append(or_(M.resource_name.op("~*")(x[1:-1]), M.resource_id.op("~*")(x[1:-1])))
        else:
            conds.append(or_(M.resource_id == x, M.resource_name == x))
    return or_(*conds)


def _tag_match(M, v):
    from models.cloudmon_model import CloudResources
    vals = v if isinstance(v, list) else [v]
    conds = []
    for x in vals:
        if "=" in str(x):
            k, val = str(x).split("=", 1)
            conds.append(M.resource_id.in_(select(CloudResources.resource_id).where(CloudResources.tags[k].astext == val)))
    return or_(*conds) if conds else text("true")


def _series_stmt(tcol, vexpr, conds, cols, group_by, agg, step):
    b = bucket_expr(tcol, step).label("b")
    gcols = [cols[g].label(f"g{i}") for i, g in enumerate(group_by) if g in cols]
    stmt = select(b, *gcols, _agg(agg, vexpr).label("v")).where(*conds).group_by(b, *[c for c in gcols]).order_by(b)
    return stmt


def _agg_stmt(tcol, aggexpr, conds, cols, group_by, step):
    b = bucket_expr(tcol, step).label("b")
    gcols = [cols[g].label(f"g{i}") for i, g in enumerate(group_by) if g in cols]
    return select(b, *gcols, aggexpr.label("v")).where(*conds).group_by(b, *gcols).order_by(b)


# ── execution ────────────────────────────────────────────────────────────────
def _legend(template: Optional[str], labels: dict, metric: str) -> str:
    if template:
        out = template
        for k, v in labels.items():
            out = out.replace("{{" + k + "}}", str(v))
        return out
    if labels:
        return " · ".join(str(v) for v in labels.values())
    return metric


async def run_query(db: AsyncSession, q: dict, variables: dict, frm: datetime, to: datetime, step: str, max_points: int) -> dict:
    stmt, group_by, unit = _build(q, variables, frm, to, step)
    try:
        rows = (await db.execute(stmt)).all()
    except Exception as e:  # noqa: BLE001
        await db.rollback()
        raise QueryError(f"query failed: {str(e).splitlines()[0][:200]}")
    series: dict[tuple, dict] = {}
    for row in rows:
        key = tuple(row[1:1 + len(group_by)])
        labels = {g: (row[1 + i] if row[1 + i] is not None else "(none)") for i, g in enumerate(group_by)}
        s = series.setdefault(key, {"labels": labels, "points": [], "sum": 0.0})
        v = None if row.v is None else round(float(row.v), 4)
        s["points"].append([row.b.isoformat(), v])
        s["sum"] += abs(v or 0)
    out = sorted(series.values(), key=lambda s: -s["sum"])
    limit = int(q.get("limit") or 0) or MAX_SERIES
    truncated = len(out) > limit
    out = out[:limit]
    for s in out:
        s["name"] = _legend(q.get("legend"), s["labels"], q.get("metric") or "")
        s.pop("sum", None)
    return {"series": out, "unit": unit, "step": step, "truncated": truncated, "points_per_series": max((len(s["points"]) for s in out), default=0)}


SPECIAL = ("cloud_inventory", "alerts_list", "waf_mix")


async def run_special(db: AsyncSession, q: dict, variables: dict, frm: datetime, to: datetime) -> dict:
    """Non-bucketed sources: cloud_inventory (counts / status rows from the inventory, with the latest CPU),
    alerts_list (rows for a table panel), waf_mix (blocked / monitored / allowed totals for a pie)."""
    filters = {k: _subst(v, variables) for k, v in (q.get("filters") or {}).items()}
    filters = {k: v for k, v in filters.items() if v not in (None, "", [])}
    group_by = [g for g in (q.get("group_by") or []) if g]
    now = datetime.now(timezone.utc)
    if q.get("source") == "cloud_inventory":
        from models.cloudmon_model import CloudResources as R, CloudMonAccounts
        from models.cloud_metrics_model import CloudMetrics
        conds = [R.gone_at.is_(None)]
        if "resource_type" in filters:
            conds.append(_in_or_eq(R.resource_type, filters["resource_type"]))
        if "state" in filters:
            conds.append(_in_or_eq(R.state, filters["state"]))
        if "account" in filters:
            conds.append(_in_or_eq(R.account_id, [int(x) for x in (filters["account"] if isinstance(filters["account"], list) else [filters["account"]])]))
        if "provider" in filters:
            conds.append(_in_or_eq(R.provider, filters["provider"]))
        if "region" in filters:
            conds.append(_in_or_eq(R.region, filters["region"]))
        rows = (await db.execute(select(R).where(*conds).order_by(R.name).limit(2000))).scalars().all()
        names = {a.id: a.name for a in (await db.execute(select(CloudMonAccounts))).scalars().all()}
        cpu = {}
        for rid, v in (await db.execute(select(CloudMetrics.resource_id, func.avg(CloudMetrics.value)).where(CloudMetrics.metric == "cpu_percent", CloudMetrics.ts >= now - timedelta(minutes=15),
                                                                                                           CloudMetrics.resource_id.in_([r.resource_id for r in rows][:2000]))
                                         .group_by(CloudMetrics.resource_id))).all():
            cpu[rid] = float(v)
        if (q.get("metric") or "count") == "state":
            items = [{"id": r.id, "resource_id": r.resource_id, "name": r.name or r.resource_id, "state": r.state, "cpu": cpu.get(r.resource_id), "provider": r.provider,
                      "account": names.get(r.account_id), "region": r.region, "prev_state": r.prev_state, "changed_at": r.state_changed_at.isoformat() if r.state_changed_at else None,
                      "tone": "danger" if (r.state or "") in ("terminated", "failed") or ((r.state or "") in ("stopped", "deallocated") and (r.prev_state or "") in ("running", "available"))
                      else "warning" if (cpu.get(r.resource_id) or 0) >= 80 else "success" if (r.state or "") in ("running", "available", "active", "ok") else "muted"} for r in rows]
            return {"series": [], "rows": items, "unit": "", "step": "now", "truncated": False}
        counts: dict = {}
        for r in rows:
            key = tuple({"provider": r.provider, "account": names.get(r.account_id), "region": r.region, "resource_type": r.resource_type, "state": r.state}.get(g, "?") for g in group_by)
            counts[key] = counts.get(key, 0) + 1
        series = [{"name": _legend(q.get("legend"), dict(zip(group_by, k)), "count"), "labels": dict(zip(group_by, k)), "points": [[now.isoformat(), float(v)]]} for k, v in counts.items()]
        return {"series": sorted(series, key=lambda s: -s["points"][0][1]), "unit": "", "step": "now", "truncated": False, "total": len(rows)}
    if q.get("source") == "alerts_list":
        from models.security_alert_model import SecurityAlerts as A
        conds = [A.last_seen >= frm, A.last_seen < to]
        if "rule" in filters:
            v = filters["rule"]
            conds.append(or_(*[A.rule_id.like(str(x).replace("*", "%")) for x in (v if isinstance(v, list) else [v])]))
        if "agent" in filters:
            conds.append(_in_or_eq(A.agent_name, filters["agent"]))
        if "min_severity" in filters:
            conds.append(A.severity >= int(filters["min_severity"]))
        rows = (await db.execute(select(A).where(*conds).order_by(A.last_seen.desc()).limit(int(q.get("limit") or 50)))).scalars().all()
        return {"series": [], "rows": [{"id": a.id, "last_seen": a.last_seen.isoformat() if a.last_seen else None, "rule_id": a.rule_id, "agent_name": a.agent_name, "entity": a.entity,
                                        "severity": a.severity, "detail": a.detail, "status": a.status} for a in rows], "unit": "", "step": "list", "truncated": False}
    if q.get("source") == "waf_mix":
        from models.waf_gateway_model import WafTrafficRollups as M
        conds = [M.timestamp >= frm, M.timestamp < to]
        if "site" in filters:
            v = filters["site"]
            vs = v if isinstance(v, list) else [v]
            conds.append(or_(M.hostname.in_([str(x) for x in vs]), M.site_id.in_([int(x) for x in vs if str(x).isdigit()] or [-1])))
        row = (await db.execute(select(func.sum(M.requests), func.sum(M.blocked), func.sum(M.monitored), func.sum(M.rate_limited)).where(*conds))).one()
        req, bl, mo, rl = (float(x or 0) for x in row)
        series = [{"name": n, "labels": {"kind": n}, "points": [[now.isoformat(), v]]} for n, v in (("allowed", max(0.0, req - bl - rl)), ("blocked", bl), ("rate limited", rl), ("monitored", mo)) if v > 0]
        return {"series": series, "unit": "", "step": "total", "truncated": False}
    raise QueryError(f"unknown source '{q.get('source')}'")


def check_sql(sql: str) -> str:
    """Read-only SQL guard: one SELECT / WITH statement, no forbidden words, every table in the whitelist."""
    s = (sql or "").strip().rstrip(";").strip()
    if not s or ";" in s:
        raise QueryError("one SELECT statement, without semicolons")
    if not re.match(r"^(select|with)\b", s, re.I):
        raise QueryError("only SELECT (or WITH … SELECT) is allowed")
    if SQL_FORBIDDEN.search(s):
        raise QueryError("the statement uses a forbidden keyword or table")
    tables = set(re.findall(r"(?<![:\w])(?:from|join)\s+([a-zA-Z_][a-zA-Z0-9_.]*)", s, re.I))
    ctes = set(re.findall(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s+as\s*\(", s, re.I))
    for t in tables:
        if t.lower() in ctes:
            continue
        if t.lower() not in SQL_TABLES:
            raise QueryError(f"table '{t}' is not in the whitelist ({', '.join(sorted(SQL_TABLES)[:8])} …)")
    return s


async def run_sql(db: AsyncSession, sql: str, frm: datetime, to: datetime, step: str, max_rows: int = 5000) -> dict:
    s = check_sql(sql)
    try:
        await db.execute(text("SET LOCAL statement_timeout = 10000"))
        rows = (await db.execute(text(s), {"from": frm, "to": to, "step_seconds": STEPS[step]})).mappings().all()
    except Exception as e:  # noqa: BLE001
        await db.rollback()
        raise QueryError(f"SQL failed: {str(e).splitlines()[0][:200]}")
    rows = rows[:max_rows]
    cols = list(rows[0].keys()) if rows else []
    tcol = next((c for c in cols if c.lower() in ("ts", "time", "timestamp", "b", "bucket", "day")), None)
    vcol = next((c for c in cols if c.lower() in ("value", "v", "amount", "count", "n")), None)
    scol = next((c for c in cols if c.lower() in ("series", "name", "label", "group")), None)
    if tcol and vcol:
        series: dict = {}
        for r in rows:
            key = str(r[scol]) if scol else "value"
            t = r[tcol]
            t = t.isoformat() if hasattr(t, "isoformat") else str(t)
            series.setdefault(key, {"name": key, "labels": {scol or "series": key} if scol else {}, "points": []})["points"].append([t, None if r[vcol] is None else float(r[vcol])])
        return {"series": list(series.values())[:MAX_SERIES], "unit": "", "step": step, "truncated": False, "columns": cols}
    return {"series": [], "rows": [dict(r) for r in rows[:1000]], "columns": cols, "unit": "", "step": step, "truncated": len(rows) >= max_rows}


async def execute(db: AsyncSession, body: dict, *, is_admin: bool) -> dict:
    """The whole request: range, step, variables, every query (cached 10 s)."""
    frm, to = resolve_range(body)
    max_points = int(body.get("max_points") or 300)
    step = pick_step(frm, to, body.get("step"), max_points)
    variables = {k: v for k, v in (body.get("variables") or {}).items() if isinstance(k, str)}
    queries = body.get("queries") or []
    if not isinstance(queries, list) or len(queries) > 20:
        raise QueryError("queries must be a list of at most 20")
    results: dict = {}
    errors: dict = {}
    for i, q in enumerate(queries):
        ref = str(q.get("ref") or chr(65 + i))
        key = hashlib.sha256(json.dumps({"q": q, "v": variables, "f": frm.replace(second=0, microsecond=0).isoformat(), "t": to.replace(second=0, microsecond=0).isoformat(),
                                         "s": step}, sort_keys=True, default=str).encode()).hexdigest()
        hit = _CACHE.get(key)
        if hit and hit[0] > time.monotonic():
            results[ref] = {**hit[1], "cached": True}
            continue
        try:
            if q.get("source") == "sql":
                if not is_admin:
                    raise QueryError("advanced SQL panels are admin only")
                res = await run_sql(db, q.get("sql") or "", frm, to, step)
            elif q.get("source") in SPECIAL:
                res = await run_special(db, q, variables, frm, to)
            else:
                res = await run_query(db, q, variables, frm, to, step, max_points)
            results[ref] = res
            _CACHE[key] = (time.monotonic() + CACHE_TTL, res)
            if len(_CACHE) > 500:
                for k in [k for k, (exp, _) in _CACHE.items() if exp < time.monotonic()]:
                    _CACHE.pop(k, None)
        except QueryError as e:
            errors[ref] = str(e)
            results[ref] = {"series": [], "unit": "", "step": step, "error": str(e)}
    return {"from": frm.isoformat(), "to": to.isoformat(), "step": step, "results": results, "errors": errors}
