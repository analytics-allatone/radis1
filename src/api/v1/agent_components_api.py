"""Attached components of an agent — databases, caches, app/web servers —
with their last known health, served from STORED telemetry so the full view
works even while the agent is offline (unlike /available-services, which asks
the agent over MQTT and 504s when it cannot answer).

GET /agent-components?agent_name=…
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from db.db import get_async_db
from models.credential_model import CredentialStorage, WebInspectConfig
from models.db_events_models import (PostgresDbEvents, MysqlDbEvents, OracleDbEvents,
                                     RedisDbEvents, MongoDbEvents)
from models.appserver_events_model import AppServerEvents
from models.web_server_events_model import WebServerEvents
from schemas.v1.standard_schema import standard_success_response
from utils.crypto import canon_engine

agent_components_router = APIRouter()

DB_ENGINES = {"postgresql": PostgresDbEvents, "mysql": MysqlDbEvents,
              "mariadb": MysqlDbEvents, "oracle": OracleDbEvents,
              "redis": RedisDbEvents, "mongodb": MongoDbEvents}
APP_ENGINES = {"jboss", "wildfly", "tomcat"}
WEB_ENGINES = {"nginx", "apache", "httpd", "nginx.exe"}

HEALTH_MAP = {"healthy": "healthy", "ok": "healthy", "warning": "degraded",
              "degraded": "degraded", "critical": "critical", "error": "critical",
              "down": "critical", "unreachable": "critical"}


def _status(latest, is_active: bool) -> str:
    if not is_active:
        return "paused"
    if latest is None:
        return "unknown"
    running = getattr(latest, "running", None)
    if running is False:
        return "stopped"
    hs = str(getattr(latest, "health_status", "") or "").lower()
    return HEALTH_MAP.get(hs, "healthy" if running else "unknown")


def _iso(ts):
    return ts.isoformat() if ts else None


def _db_metrics(engine: str, r) -> list[dict]:
    """A handful of headline metrics per engine, shaped for widget rows."""
    m: list[dict] = []
    if r is None:
        return m
    hs = getattr(r, "health_summary", None) or {}
    if engine == "redis":
        if r.connected_clients is not None:
            m.append({"label": "Clients", "value": r.connected_clients})
        if r.used_memory_bytes is not None:
            m.append({"label": "Memory", "value": r.used_memory_bytes, "unit": "bytes"})
        if r.hit_ratio_pct is not None:
            m.append({"label": "Hit ratio", "value": r.hit_ratio_pct, "unit": "%"})
        if r.role:
            m.append({"label": "Role", "value": r.role})
        if r.uptime_seconds is not None:
            m.append({"label": "Uptime", "value": r.uptime_seconds, "unit": "s"})
    else:
        if getattr(r, "database_count", None) is not None:
            m.append({"label": "Databases", "value": r.database_count})
        if getattr(r, "table_count", None) is not None:
            m.append({"label": "Tables", "value": r.table_count})
        if getattr(r, "total_size_bytes", None) is not None:
            m.append({"label": "Size", "value": r.total_size_bytes, "unit": "bytes"})
        if hs.get("total_sessions") is not None:
            m.append({"label": "Sessions", "value": hs.get("total_sessions")})
        if hs.get("blocked_sessions"):
            m.append({"label": "Blocked", "value": hs.get("blocked_sessions"), "tone": "danger"})
    return m[:5]


def _app_metrics(r) -> list[dict]:
    m: list[dict] = []
    if r is None:
        return m
    if r.heap_pct is not None:
        m.append({"label": "Heap", "value": round(r.heap_pct, 1), "unit": "%",
                  "tone": "danger" if r.heap_pct >= 90 else ("warn" if r.heap_pct >= 75 else None)})
    if r.thread_count is not None:
        m.append({"label": "Threads", "value": r.thread_count})
    if r.deployments_total is not None:
        m.append({"label": "Deployments",
                  "value": f"{r.deployments_ok or 0}/{r.deployments_total}",
                  "tone": "warn" if (r.deployments_ok or 0) < (r.deployments_total or 0) else None})
    if r.gc_time_ms is not None:
        m.append({"label": "GC time", "value": r.gc_time_ms, "unit": "ms"})
    if r.uptime_ms is not None:
        m.append({"label": "Uptime", "value": int(r.uptime_ms / 1000), "unit": "s"})
    return m[:5]


def _web_metrics(r) -> list[dict]:
    m: list[dict] = []
    if r is None:
        return m
    if r.active_connections is not None:
        m.append({"label": "Connections", "value": r.active_connections})
    if r.req_per_sec is not None:
        m.append({"label": "Req/s", "value": round(r.req_per_sec, 1)})
    if r.error_rate_pct is not None:
        m.append({"label": "Error rate", "value": round(r.error_rate_pct, 2), "unit": "%",
                  "tone": "danger" if r.error_rate_pct >= 5 else ("warn" if r.error_rate_pct >= 1 else None)})
    if r.busy_workers is not None and r.idle_workers is not None:
        m.append({"label": "Workers", "value": f"{r.busy_workers} busy / {r.idle_workers} idle"})
    if r.uptime_seconds is not None:
        m.append({"label": "Uptime", "value": r.uptime_seconds, "unit": "s"})
    return m[:5]


async def _latest(db: AsyncSession, model, agent_name: str, service_name: str | None,
                  server: str | None = None):
    stmt = select(model).where(model.agent_name == agent_name)
    if service_name is not None and hasattr(model, "service_name"):
        stmt = stmt.where(model.service_name == service_name)
    if server and hasattr(model, "server"):
        stmt = stmt.where(model.server == server)
    stmt = stmt.order_by(model.timestamp.desc()).limit(1)
    try:
        return (await db.execute(stmt)).scalars().first()
    except Exception:                                        # noqa: BLE001
        await db.rollback()
        return None


@agent_components_router.get("/agent-components")
async def agent_components(agent_name: str = Query(...),
                           db: AsyncSession = Depends(get_async_db)):
    """Lists the databases, caches, app servers and web servers attached to an agent (from its stored
    credentials and web-inspect configs) with each one's status (healthy/degraded/critical/stopped/paused/
    unknown), version, headline metrics, top issues and last-seen time, read from stored telemetry so it works while the agent is offline."""
    agent_name = agent_name.strip()
    components: list[dict] = []

    creds = (await db.execute(
        select(CredentialStorage).where(CredentialStorage.agent_name == agent_name)
    )).scalars().all()

    for c in creds:
        engine = canon_engine(c.engine)
        if engine in DB_ENGINES:
            latest = await _latest(db, DB_ENGINES[engine], agent_name, c.service_name)
            category, metrics = "database", _db_metrics(engine, latest)
            version = getattr(latest, "db_version", None) if latest else None
            issues = list(getattr(latest, "issues", None) or []) if latest else []
        elif engine in APP_ENGINES:
            latest = await _latest(db, AppServerEvents, agent_name, c.service_name,
                                   server=engine)
            if latest is None:  # some agents key app servers by target_name only
                latest = await _latest(db, AppServerEvents, agent_name, None, server=engine)
            category, metrics = "app_server", _app_metrics(latest)
            version = getattr(latest, "app_version", None) if latest else None
            issues = list(getattr(latest, "issues", None) or []) if latest else []
        elif engine in WEB_ENGINES:
            latest = await _latest(db, WebServerEvents, agent_name, c.service_name,
                                   server=engine)
            category, metrics = "web_server", _web_metrics(latest)
            version = getattr(latest, "db_version", None) if latest else None
            issues = []
        else:
            latest, category, metrics, version, issues = None, "other", [], None, []

        components.append({
            "engine": engine, "category": category,
            "service_name": c.service_name, "dbname": c.dbname,
            "host": c.host, "port": c.port,
            "is_active": bool(c.is_active),
            "status": _status(latest, bool(c.is_active)),
            "version": version,
            "metrics": metrics,
            "issues": issues[:3],
            "issue_count": len(issues),
            "last_seen": _iso(getattr(latest, "timestamp", None) if latest else None),
        })

    # web servers configured through web_inspect_config (no credential row)
    webcfg = (await db.execute(
        select(WebInspectConfig).where(WebInspectConfig.agent_name == agent_name)
    )).scalars().all()
    seen_web = {(c["engine"], c["service_name"]) for c in components}
    for w in webcfg:
        key = (canon_engine(w.server), w.target_name or w.server)
        if key in seen_web:
            continue
        latest = await _latest(db, WebServerEvents, agent_name,
                               w.target_name, server=canon_engine(w.server))
        if latest is None:
            latest = await _latest(db, WebServerEvents, agent_name, None,
                                   server=canon_engine(w.server))
        components.append({
            "engine": canon_engine(w.server), "category": "web_server",
            "service_name": w.target_name or w.server, "dbname": None,
            "host": w.host, "port": w.port,
            "is_active": bool(w.is_active),
            "status": _status(latest, bool(w.is_active)),
            "version": getattr(latest, "db_version", None) if latest else None,
            "metrics": _web_metrics(latest),
            "issues": [], "issue_count": 0,
            "last_seen": _iso(getattr(latest, "timestamp", None) if latest else None),
        })

    order = {"database": 0, "app_server": 1, "web_server": 2, "other": 3}
    components.sort(key=lambda c: (order.get(c["category"], 9), c["engine"], c["service_name"]))

    summary = {"total": len(components)}
    for c in components:
        summary[c["status"]] = summary.get(c["status"], 0) + 1

    return standard_success_response(
        data={"agent_name": agent_name, "summary": summary, "components": components},
        message="agent components")
