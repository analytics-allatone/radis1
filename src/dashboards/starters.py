"""Starter dashboards, generated from the data that is really configured (never sample data): on the first
visit, for every source with rows — cloud (cloud_metrics), agents (capacity_monitoring_events), waf
(waf_traffic_rollups), db (an engine table) — one shared dashboard marked `starter`, editable like any other.
Nothing is created for a source without data; the console's empty state says what to connect."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, func, exists


def _p(ptype: str, title: str, query: dict, options: dict | None = None, w: int = 6, h: int = 6) -> tuple[dict, dict]:
    pid = f"p-{uuid.uuid4().hex[:8]}"
    return ({"id": pid, "type": ptype, "title": title, "query": query, "options": options or {}}, {"i": pid, "w": w, "h": h})


def _place(items: list[tuple[dict, dict]]) -> tuple[list[dict], list[dict]]:
    """Flow the panels into 12 columns, left to right, top to bottom."""
    panels, layout = [], []
    x = y = row_h = 0
    for p, l in items:
        if x + l["w"] > 12:
            x, y, row_h = 0, y + row_h, 0
        layout.append({**l, "x": x, "y": y})
        panels.append(p)
        x += l["w"]
        row_h = max(row_h, l["h"])
    return panels, layout


async def sources_with_data(db) -> dict[str, bool]:
    from models.cloud_metrics_model import CloudMetrics
    from models.cloudmon_model import CloudMonAccounts
    from models.event_model import CapacityMonitoringEvents
    from models.waf_gateway_model import WafTrafficRollups
    from api.v1.db_data_read import ENGINE_MODEL
    since = datetime.now(timezone.utc) - timedelta(days=7)
    out = {}
    out["cloud"] = bool((await db.execute(select(exists().where(CloudMonAccounts.id > 0)))).scalar())
    out["agents"] = bool((await db.execute(select(exists().where(CapacityMonitoringEvents.timestamp >= since)))).scalar())
    out["waf"] = bool((await db.execute(select(exists().where(WafTrafficRollups.timestamp >= since)))).scalar())
    engines = []
    seen = set()
    for eng, m in ENGINE_MODEL.items():
        if m in seen:
            continue
        seen.add(m)
        try:
            if (await db.execute(select(exists().where(m.timestamp >= since)))).scalar():
                engines.append(eng)
        except Exception:  # noqa: BLE001
            await db.rollback()
    out["db"] = bool(engines)
    out["_engines"] = engines
    return out


def cloud_overview() -> dict:
    items = [
        _p("stat", "Running instances", {"source": "cloud_inventory", "metric": "count", "filters": {"resource_type": "instance", "state": "running"}, "group_by": ["provider"]},
           {"unit": "", "sparkline": False, "sub": "by provider"}, 3, 3),
        _p("stat", "Avg CPU (fleet)", {"source": "cloud", "metric": "cpu_percent", "agg": "avg", "filters": {"account": "$account", "region": "$region"}},
           {"unit": "%", "decimals": 0, "thresholds": [{"value": 60, "color": "warning"}, {"value": 80, "color": "danger"}], "sparkline": True}, 3, 3),
        _p("stat", "Spend, last 30 days", {"source": "cloud_cost", "metric": "amount", "agg": "sum", "filters": {"account": "$account"}},
           {"unit": "currency", "decimals": 0, "reduce": "sum", "sparkline": True}, 3, 3),
        _p("stat", "Cloud alerts in window", {"source": "alerts", "metric": "count", "filters": {"rule": "CLOUD-*"}}, {"unit": "", "reduce": "sum", "thresholds": [{"value": 1, "color": "danger"}]}, 3, 3),
        _p("timeseries", "CPU utilisation by instance — top 8", {"source": "cloud", "metric": "cpu_percent", "agg": "avg", "group_by": ["resource"], "limit": 8,
                                                                   "filters": {"resource_type": "instance", "account": "$account", "region": "$region"}, "legend": "{{resource}}"},
           {"unit": "%", "min": 0, "max": 100, "thresholds": [{"value": 80, "color": "danger"}], "legend": True}, 8, 7),
        _p("status", "Instance status", {"source": "cloud_inventory", "metric": "state", "filters": {"resource_type": "instance", "account": "$account"}, "group_by": ["resource"]},
           {"legend": "green running · amber CPU > 80% · red stopped unexpectedly · grey stopped"}, 4, 7),
        _p("bars", "Daily cost by service", {"source": "cloud_cost", "metric": "amount", "agg": "sum", "group_by": ["service"], "limit": 6, "filters": {"account": "$account"}},
           {"unit": "currency", "stack": True, "legend": True}, 6, 6),
        _p("table", "Alerts in window", {"source": "alerts_list", "filters": {"rule": "CLOUD-*"}, "limit": 20}, {"columns": ["last_seen", "rule_id", "agent_name", "entity", "severity"]}, 6, 6),
    ]
    panels, layout = _place(items)
    return {"name": "Cloud overview", "description": "Starter dashboard generated from the connected cloud accounts — edit it like any other.",
            "panels": panels, "layout": layout, "refresh": "30s", "time_range": {"last": "6h"}, "tags": ["starter", "cloud"],
            "variables": [{"name": "account", "label": "$account", "type": "account", "current": "", "multi": False},
                          {"name": "region", "label": "$region", "type": "region", "current": "", "multi": False}]}


def agents_overview() -> dict:
    items = [
        _p("stat", "Avg CPU (agents)", {"source": "agents", "metric": "cpu_percent", "agg": "avg", "filters": {"group": "$group"}}, {"unit": "%", "decimals": 0, "thresholds": [{"value": 80, "color": "danger"}], "sparkline": True}, 3, 3),
        _p("stat", "Avg memory", {"source": "agents", "metric": "memory_percent", "agg": "avg", "filters": {"group": "$group"}}, {"unit": "%", "decimals": 0, "thresholds": [{"value": 85, "color": "danger"}], "sparkline": True}, 3, 3),
        _p("stat", "Max disk used", {"source": "agents", "metric": "disk_percent", "agg": "max", "filters": {"group": "$group"}}, {"unit": "%", "decimals": 0, "thresholds": [{"value": 90, "color": "danger"}]}, 3, 3),
        _p("stat", "Alerts in window", {"source": "alerts", "metric": "count"}, {"unit": "", "reduce": "sum"}, 3, 3),
        _p("timeseries", "CPU by agent — top 8", {"source": "agents", "metric": "cpu_percent", "agg": "avg", "group_by": ["agent"], "limit": 8, "filters": {"agent": "$agent", "group": "$group"}, "legend": "{{agent}}"},
           {"unit": "%", "min": 0, "max": 100, "thresholds": [{"value": 80, "color": "danger"}], "legend": True}, 8, 7),
        _p("gauge", "Memory (fleet)", {"source": "agents", "metric": "memory_percent", "agg": "avg", "filters": {"group": "$group"}}, {"unit": "%", "min": 0, "max": 100, "thresholds": [{"value": 70, "color": "warning"}, {"value": 85, "color": "danger"}]}, 4, 7),
        _p("timeseries", "Disk used by agent", {"source": "agents", "metric": "disk_percent", "agg": "max", "group_by": ["agent"], "limit": 8, "filters": {"agent": "$agent", "group": "$group"}, "legend": "{{agent}}"}, {"unit": "%", "legend": True}, 6, 6),
        _p("bars", "Alerts by severity", {"source": "alerts", "metric": "count", "group_by": ["severity"]}, {"stack": True, "legend": True}, 6, 6),
    ]
    panels, layout = _place(items)
    return {"name": "Agents overview", "description": "Starter dashboard from the agents' capacity metrics.", "panels": panels, "layout": layout, "refresh": "1m",
            "time_range": {"last": "6h"}, "tags": ["starter", "agents"],
            "variables": [{"name": "agent", "label": "$agent", "type": "agent", "current": "", "multi": True}, {"name": "group", "label": "$group", "type": "group", "current": "", "multi": False}]}


def waf_overview() -> dict:
    items = [
        _p("stat", "Requests", {"source": "waf", "metric": "requests", "filters": {"site": "$site"}}, {"reduce": "sum", "sparkline": True}, 3, 3),
        _p("stat", "Blocked", {"source": "waf", "metric": "blocked", "filters": {"site": "$site"}}, {"reduce": "sum", "thresholds": [{"value": 1, "color": "warning"}], "sparkline": True}, 3, 3),
        _p("stat", "5xx", {"source": "waf", "metric": "s5xx", "filters": {"site": "$site"}}, {"reduce": "sum", "thresholds": [{"value": 1, "color": "danger"}], "sparkline": True}, 3, 3),
        _p("stat", "Response time", {"source": "waf", "metric": "latency_ms", "filters": {"site": "$site"}}, {"unit": "ms", "decimals": 0, "reduce": "avg"}, 3, 3),
        _p("timeseries", "Requests by site", {"source": "waf", "metric": "requests", "group_by": ["site"], "limit": 8, "filters": {"site": "$site"}, "legend": "{{site}}"}, {"legend": True, "area": True}, 8, 7),
        _p("pie", "Blocked vs allowed", {"source": "waf_mix", "filters": {"site": "$site"}}, {}, 4, 7),
        _p("timeseries", "Response time (avg) by site", {"source": "waf", "metric": "latency_ms", "group_by": ["site"], "limit": 8, "filters": {"site": "$site"}, "legend": "{{site}}"}, {"unit": "ms", "legend": True}, 6, 6),
        _p("bars", "4xx / 5xx", {"source": "waf", "metric": "s5xx", "filters": {"site": "$site"}, "legend": "5xx"}, {"legend": True}, 6, 6),
    ]
    panels, layout = _place(items)
    return {"name": "WAF overview", "description": "Starter dashboard from the WAF gateways' traffic rollups.", "panels": panels, "layout": layout, "refresh": "30s",
            "time_range": {"last": "6h"}, "tags": ["starter", "waf"], "variables": [{"name": "site", "label": "$site", "type": "site", "current": "", "multi": True}]}


def db_overview(engines: list[str]) -> dict:
    items = []
    for eng in engines[:3]:
        items.append(_p("timeseries", f"{eng}: sessions", {"source": "db", "metric": "sessions", "filters": {"engine": eng}, "group_by": ["agent"], "legend": "{{agent}}"}, {"legend": True}, 6, 6))
        items.append(_p("timeseries", f"{eng}: storage used", {"source": "db", "metric": "size" if eng != "redis" else "memory", "filters": {"engine": eng}, "group_by": ["agent"], "legend": "{{agent}}"}, {"unit": "bytes", "legend": True}, 6, 6))
        items.append(_p("timeseries", f"{eng}: cache hit", {"source": "db", "metric": "cache", "filters": {"engine": eng}, "group_by": ["agent"], "legend": "{{agent}}"}, {"unit": "%", "min": 0, "max": 100, "legend": True}, 6, 6))
        items.append(_p("stat", f"{eng}: healthy samples", {"source": "db", "metric": "availability", "filters": {"engine": eng}}, {"unit": "%", "decimals": 2, "thresholds": [{"value": 97, "color": "warning"}, {"value": 99.5, "color": "success"}]}, 6, 6))
    panels, layout = _place(items)
    return {"name": "Database health", "description": "Starter dashboard from the Database health series of the inspected engines.", "panels": panels, "layout": layout, "refresh": "1m",
            "time_range": {"last": "24h"}, "tags": ["starter", "database"], "variables": []}


async def ensure_starters(db, who: str) -> list[int]:
    """Creates the missing starter dashboards for the sources that have data; returns the ids created."""
    from models.dashboard_model import Dashboards
    have = {d.starter for d in (await db.execute(select(Dashboards).where(Dashboards.starter.isnot(None)))).scalars().all()}
    data = await sources_with_data(db)
    created = []
    for kind, maker in (("cloud", cloud_overview), ("agents", agents_overview), ("waf", waf_overview)):
        if data.get(kind) and kind not in have:
            doc = maker()
            d = Dashboards(**doc, owner="system", shared=True, starter=kind, version=1, created_by=who, updated_by=who)
            db.add(d)
            await db.flush()
            created.append(d.id)
    if data.get("db") and "db" not in have:
        doc = db_overview(data["_engines"])
        d = Dashboards(**doc, owner="system", shared=True, starter="db", version=1, created_by=who, updated_by=who)
        db.add(d)
        await db.flush()
        created.append(d.id)
    return created
