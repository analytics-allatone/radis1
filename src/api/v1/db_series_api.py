"""Time-series + live vitals for one monitored component.

GET /api/db/series?agent_name&engine&service_name&days=365&step=1d
    → bucketed metrics for the Trends widgets (storage growth, sessions,
      cache hit, blocked sessions, availability, engine-specific extras),
      plus a linear growth forecast on the primary storage series.

GET /api/db/live?agent_name&engine&service_name
    → the latest sample's vitals with deltas against the previous sample,
      for the auto-refreshing Real-time tab.

Metrics are declared per engine as SQL expressions over the engine's event
table, so bucketing happens in PostgreSQL (date_trunc + avg/max) and a year
of five-minute samples never has to leave the database.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select, func, cast, Float, case, literal_column
from sqlalchemy.ext.asyncio import AsyncSession

from db.db import get_async_db
from api.v1.db_data_read import ENGINE_MODEL, _canon, _service_col
from schemas.v1.standard_schema import standard_success_response

db_series_router = APIRouter(prefix="/api/db")

STEPS = {"5m": ("minute", 5), "15m": ("minute", 15), "1h": ("hour", 1),
         "6h": ("hour", 6), "1d": ("day", 1), "1w": ("week", 1)}


def _j(col, key):
    """JSONB text path → float (NULL when missing / non-numeric)."""
    return cast(func.nullif(func.regexp_replace(col[key].astext, r"[^0-9.\-]", "", "g"), ""), Float)


def metric_specs(engine: str, m) -> list[dict]:
    """[{key,label,unit,expr,agg}] — the series a component can draw."""
    common = []
    if hasattr(m, "total_size_bytes"):
        common.append({"key": "size", "label": "Storage used", "unit": "bytes",
                       "expr": cast(m.total_size_bytes, Float), "agg": "max", "primary": True})
    if hasattr(m, "table_count"):
        common.append({"key": "tables", "label": "Tables", "unit": "", "expr": cast(m.table_count, Float), "agg": "max"})
    if hasattr(m, "health_summary"):
        common += [
            {"key": "sessions", "label": "Sessions", "unit": "", "expr": _j(m.health_summary, "total_sessions"), "agg": "avg"},
            {"key": "active", "label": "Active sessions", "unit": "", "expr": _j(m.health_summary, "active_sessions"), "agg": "avg"},
            {"key": "blocked", "label": "Blocked sessions", "unit": "", "expr": _j(m.health_summary, "blocked_sessions"), "agg": "max"},
        ]
    if hasattr(m, "system_resources"):
        common += [
            {"key": "cpu", "label": "Host CPU", "unit": "%", "expr": _j(m.system_resources, "cpu_percent"), "agg": "avg"},
            {"key": "mem", "label": "Host memory", "unit": "%", "expr": _j(m.system_resources, "memory_percent"), "agg": "avg"},
        ]
    # availability: share of samples the inspector judged healthy
    common.append({"key": "availability", "label": "Healthy samples", "unit": "%",
                   "expr": case((func.lower(m.health_status).in_(["healthy", "ok"]), 100.0), else_=0.0),
                   "agg": "avg"})

    extra = []
    if engine == "postgresql":
        extra = [{"key": "cache", "label": "Buffer cache hit", "unit": "%", "expr": _j(m.cache_hit_ratio, "buffer_cache_hit_ratio"), "agg": "avg"},
                 {"key": "lag", "label": "Replica lag", "unit": "s", "expr": _j(m.replication_delay, "max_lag_seconds"), "agg": "max"}]
    elif engine in ("mysql", "mariadb"):
        extra = [{"key": "cache", "label": "Buffer pool hit", "unit": "%", "expr": _j(m.cache_hit_ratio, "innodb_buffer_pool_hit_ratio"), "agg": "avg"},
                 {"key": "lag", "label": "Replica lag", "unit": "s", "expr": _j(m.replication_delay, "seconds_behind_source"), "agg": "max"}]
    elif engine == "oracle":
        extra = [{"key": "cache", "label": "Buffer cache hit", "unit": "%", "expr": cast(m.cache_hit_pct, Float), "agg": "avg"},
                 {"key": "library", "label": "Library cache hit", "unit": "%", "expr": cast(m.library_hit_pct, Float), "agg": "avg"},
                 {"key": "sessions", "label": "Sessions", "unit": "", "expr": cast(m.sessions_current, Float), "agg": "avg"},
                 {"key": "active", "label": "Active sessions", "unit": "", "expr": cast(m.sessions_active, Float), "agg": "avg"},
                 {"key": "blocked", "label": "Blocked sessions", "unit": "", "expr": cast(m.sessions_blocked, Float), "agg": "max"}]
    elif engine == "redis":
        extra = [{"key": "clients", "label": "Connected clients", "unit": "", "expr": cast(m.connected_clients, Float), "agg": "avg"},
                 {"key": "memory", "label": "Memory used", "unit": "bytes", "expr": cast(m.used_memory_bytes, Float), "agg": "max", "primary": True},
                 {"key": "cache", "label": "Hit ratio", "unit": "%", "expr": cast(m.hit_ratio_pct, Float), "agg": "avg"}]
    elif engine == "mongodb":
        extra = [{"key": "cache", "label": "WiredTiger cache hit", "unit": "%", "expr": _j(m.cache_hit_ratio, "wiredtiger_cache_hit_ratio"), "agg": "avg"},
                 {"key": "lag", "label": "Replica lag", "unit": "s", "expr": _j(m.replication_delay, "max_lag_seconds"), "agg": "max"}]
    elif engine in ("wildfly", "jboss", "tomcat", "weblogic"):
        extra = [{"key": "heap", "label": "Heap used", "unit": "%", "expr": cast(m.heap_pct, Float), "agg": "avg", "primary": True},
                 {"key": "threads", "label": "Threads", "unit": "", "expr": cast(m.thread_count, Float), "agg": "avg"},
                 {"key": "gc", "label": "GC time", "unit": "ms", "expr": cast(m.gc_time_ms, Float), "agg": "max"},
                 {"key": "deploy_ok", "label": "Deployments OK", "unit": "", "expr": cast(m.deployments_ok, Float), "agg": "min"}]
    elif engine in ("nginx", "apache", "httpd"):
        extra = [{"key": "rps", "label": "Requests / s", "unit": "", "expr": cast(m.req_per_sec, Float), "agg": "avg", "primary": True},
                 {"key": "conns", "label": "Active connections", "unit": "", "expr": cast(m.active_connections, Float), "agg": "avg"},
                 {"key": "errors", "label": "Error rate", "unit": "%", "expr": cast(m.error_rate_pct, Float), "agg": "avg"}]

    # engine-specific keys override common ones of the same name
    by_key = {s["key"]: s for s in common}
    for s in extra:
        by_key[s["key"]] = s
    return list(by_key.values())


def _base_filter(m, agent_name: str, service_name: Optional[str], engine: str):
    conds = [m.agent_name == agent_name]
    svc = _service_col(m)
    if svc is not None and service_name:
        conds.append(svc == service_name)
    if hasattr(m, "server") and engine in ("wildfly", "jboss", "tomcat", "weblogic", "nginx", "apache", "httpd"):
        conds.append(m.server == engine)
    return conds


@db_series_router.get("/series")
async def series(agent_name: str = Query(...), engine: str = Query(...),
                 service_name: Optional[str] = Query(None),
                 days: float = Query(365, gt=0, le=1100),
                 step: str = Query("1d"),
                 db: AsyncSession = Depends(get_async_db)):
    """Returns bucketed time-series metrics for one component identified by agent_name, engine and service_name: storage, sessions, cache hit, availability and engine-specific extras aggregated in the database, plus a linear growth forecast on the primary series. Query parameters days (default 365) and step (5m, 15m, 1h, 6h, 1d, 1w) set the window and bucket size; raises 400 for an unknown engine or step."""
    eng = _canon(engine)
    m = ENGINE_MODEL.get(eng)
    if m is None:
        raise HTTPException(400, f"unknown engine '{engine}'")
    if step not in STEPS:
        raise HTTPException(400, f"step must be one of {sorted(STEPS)}")
    unit, n = STEPS[step]
    since = datetime.now(timezone.utc) - timedelta(days=days)

    specs = metric_specs(eng, m)
    # bucket: date_trunc to the unit, then floor to multiples of n
    trunc = func.date_trunc(unit, m.timestamp)
    if n > 1:
        epoch = func.extract("epoch", trunc)
        width = {"minute": 60, "hour": 3600, "day": 86400, "week": 604800}[unit] * n
        bucket = func.to_timestamp(func.floor(epoch / width) * width)
    else:
        bucket = trunc

    aggs = []
    for s in specs:
        f = {"avg": func.avg, "max": func.max, "min": func.min}[s["agg"]]
        aggs.append(f(s["expr"]).label(s["key"]))

    stmt = (select(bucket.label("b"), func.count().label("n"), *aggs)
            .where(*_base_filter(m, agent_name, service_name, eng), m.timestamp >= since)
            .group_by("b").order_by("b"))
    try:
        rows = (await db.execute(stmt)).all()
    except Exception as ex:                                  # noqa: BLE001
        await db.rollback()
        raise HTTPException(500, f"series query failed: {ex}")

    buckets = [r.b.isoformat() for r in rows]
    out = {}
    for s in specs:
        vals = [getattr(r, s["key"]) for r in rows]
        vals = [None if v is None else round(float(v), 3) for v in vals]
        if any(v is not None for v in vals):
            out[s["key"]] = vals
    samples = [int(r.n) for r in rows]

    # linear forecast on the primary series (storage for DBs, heap/rps for servers)
    primary = next((s["key"] for s in specs if s.get("primary") and s["key"] in out), None)
    forecast = None
    if primary:
        pts = [(i, v) for i, v in enumerate(out[primary]) if v is not None]
        if len(pts) >= 5:
            xs = [p[0] for p in pts]; ys = [p[1] for p in pts]
            mx = sum(xs) / len(xs); my = sum(ys) / len(ys)
            den = sum((x - mx) ** 2 for x in xs) or 1.0
            slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den
            per_bucket_seconds = {"minute": 60, "hour": 3600, "day": 86400, "week": 604800}[unit] * n
            per_day = slope * 86400 / per_bucket_seconds
            first, last = ys[0], ys[-1]
            growth_pct = ((last - first) / first * 100) if first else None
            forecast = {"key": primary, "per_day": round(per_day, 3),
                        "per_month": round(per_day * 30, 3),
                        "growth_pct": None if growth_pct is None else round(growth_pct, 1),
                        "projected_90d": round(last + per_day * 90, 3),
                        "projected_365d": round(last + per_day * 365, 3)}

    return standard_success_response(data={
        "engine": eng, "service_name": service_name, "agent_name": agent_name,
        "days": days, "step": step, "buckets": buckets, "samples": samples,
        "series": out,
        "meta": {s["key"]: {"label": s["label"], "unit": s["unit"], "agg": s["agg"]}
                 for s in specs if s["key"] in out},
        "forecast": forecast,
    }, message="component time series")


@db_series_router.get("/live")
async def live(agent_name: str = Query(...), engine: str = Query(...),
               service_name: Optional[str] = Query(None),
               db: AsyncSession = Depends(get_async_db)):
    """Returns the latest sample's vitals for one component identified by agent_name, engine and service_name, with each value's delta against the previous sample and the current health_status. Raises 400 for an unknown engine and 404 when no samples are stored yet."""
    eng = _canon(engine)
    m = ENGINE_MODEL.get(eng)
    if m is None:
        raise HTTPException(400, f"unknown engine '{engine}'")
    specs = metric_specs(eng, m)
    stmt = (select(m.timestamp.label("ts"), m.health_status.label("hs"),
                   *[s["expr"].label(s["key"]) for s in specs])
            .where(*_base_filter(m, agent_name, service_name, eng))
            .order_by(m.timestamp.desc()).limit(2))
    try:
        rows = (await db.execute(stmt)).all()
    except Exception as ex:                                  # noqa: BLE001
        await db.rollback()
        raise HTTPException(500, f"live query failed: {ex}")
    if not rows:
        raise HTTPException(404, "no samples stored for this component yet")
    now, prev = rows[0], (rows[1] if len(rows) > 1 else None)
    vitals = []
    for s in specs:
        v = getattr(now, s["key"])
        if v is None:
            continue
        pv = getattr(prev, s["key"]) if prev is not None else None
        vitals.append({"key": s["key"], "label": s["label"], "unit": s["unit"],
                       "value": round(float(v), 3),
                       "delta": None if pv is None else round(float(v) - float(pv), 3)})
    return standard_success_response(data={
        "engine": eng, "service_name": service_name, "agent_name": agent_name,
        "timestamp": now.ts.isoformat() if now.ts else None,
        "previous_timestamp": prev.ts.isoformat() if prev is not None and prev.ts else None,
        "health_status": now.hs, "vitals": vitals,
    }, message="latest vitals")
