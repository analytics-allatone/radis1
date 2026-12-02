"""SAMPLE history for the seeded components (demo mode only).

One year of daily inspections plus 24 h of five-minute samples for every
component seed_components.py creates — with the shapes real estates show:
steady storage growth with a weekly rhythm, business-hours session load,
the occasional blocked-session incident, cache dips, a Redis eviction
sawtooth, JVM heap climbing between GCs, diurnal web traffic. Idempotent:
skipped when prod-core already has more than 50 samples.
"""
from __future__ import annotations

import math
import random
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, func, insert
from sqlalchemy.ext.asyncio import AsyncSession

from models.appserver_events_model import AppServerEvents
from models.db_events_models import (PostgresDbEvents, MysqlDbEvents, RedisDbEvents,
                                     OracleDbEvents, MongoDbEvents)
from models.web_server_events_model import WebServerEvents

A1, A2 = "app-server-01", "win-branch-07"
rng = random.Random(7)


def _times():
    """365 daily points (02:30 UTC) + the last 24 h every 5 min."""
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    daily = [(now - timedelta(days=d)).replace(hour=2, minute=30) for d in range(365, 0, -1)]
    fine = [now - timedelta(minutes=5 * i) for i in range(287, -1, -1)]
    return daily, fine


def _load(ts: datetime, base: float, amp: float = 0.45) -> float:
    """Business-hours × weekday shape in IST, 0..1 scaled to base ± amp."""
    ist = ts + timedelta(hours=5, minutes=30)
    hour = ist.hour + ist.minute / 60
    day = 1.0 if ist.weekday() < 5 else 0.45
    diurnal = 0.5 + 0.5 * math.sin((hour - 9.5) / 24 * 2 * math.pi) if 7 <= hour <= 22 else 0.15
    return base * (1 - amp + 2 * amp * diurnal * day) * rng.uniform(0.95, 1.05)


def _growth(ts: datetime, start: float, end: float, t0: datetime, t1: datetime) -> float:
    f = (ts - t0).total_seconds() / max(1.0, (t1 - t0).total_seconds())
    f = min(1.0, max(0.0, f))
    weekly = 0.01 * math.sin(f * 365 / 7 * 2 * math.pi)
    return start + (end - start) * f * (1 + weekly) + (end - start) * 0.006 * rng.uniform(-1, 1)


def _incident(ts: datetime, days: tuple[int, ...]) -> bool:
    return ts.timetuple().tm_yday % 97 in days


async def seed_history(db: AsyncSession) -> dict:
    n = (await db.execute(select(func.count()).select_from(PostgresDbEvents)
                          .where(PostgresDbEvents.service_name == "prod-core"))).scalar() or 0
    if n > 50:
        return {"seeded": False}

    daily, fine = _times()
    t0, t1 = daily[0], fine[-1]
    pts = daily + fine
    base = dict(action="db_health", outcome="success", collector="db_discovery", inspected=True)
    rows: dict = {PostgresDbEvents: [], MysqlDbEvents: [], RedisDbEvents: [], OracleDbEvents: [],
                  MongoDbEvents: [], AppServerEvents: [], WebServerEvents: []}

    for ts in pts:
        inc = _incident(ts, (13, 41))
        warn = inc or rng.random() < 0.02
        # ── PostgreSQL prod-core: 31 → 45 GB, 60-120 sessions ─────────────
        size = _growth(ts, 31e9, 45.1e9, t0, t1)
        sess = int(_load(ts, 80))
        rows[PostgresDbEvents].append(dict(
            **base, agent_name=A1, service_name="prod-core", engine="postgresql",
            severity="warning" if warn else "info", health_status="warning" if warn else "healthy",
            db_host="10.20.0.11", db_port=5432, db_version="16.3",
            database_count=4, table_count=int(_growth(ts, 268, 312, t0, t1)),
            total_size_bytes=int(size),
            cache_hit_ratio={"buffer_cache_hit_ratio": round(rng.uniform(93.5, 96.5) if warn else rng.uniform(98.6, 99.6), 2)},
            replication_delay={"max_lag_seconds": round(rng.uniform(4, 40) if warn else rng.uniform(0.2, 1.5), 2)},
            system_resources={"cpu_percent": round(_load(ts, 24), 1), "memory_percent": round(_growth(ts, 52, 61, t0, t1), 1)},
            health_summary={"total_sessions": sess, "active_sessions": max(1, int(sess * rng.uniform(0.1, 0.2))),
                            "blocked_sessions": rng.randint(2, 6) if inc else 0, "total_size_bytes": int(size)},
            timestamp=ts))
        # ── MySQL billing-db: 6.4 → 9.6 GB ────────────────────────────────
        size = _growth(ts, 6.4e9, 9.66e9, t0, t1); sess = int(_load(ts, 28))
        rows[MysqlDbEvents].append(dict(
            **base, agent_name=A2, service_name="billing-db", engine="mysql",
            severity="info", health_status="healthy" if not warn else "warning",
            db_host="192.168.40.23", db_port=3306, db_version="8.0.36",
            database_count=2, table_count=int(_growth(ts, 88, 96, t0, t1)), total_size_bytes=int(size),
            cache_hit_ratio={"innodb_buffer_pool_hit_ratio": round(rng.uniform(99.0, 99.8), 2)},
            replication_delay={"seconds_behind_source": rng.randint(5, 60) if inc else 0},
            system_resources={"cpu_percent": round(_load(ts, 13), 1), "memory_percent": round(_growth(ts, 41, 48, t0, t1), 1)},
            health_summary={"total_sessions": sess, "active_sessions": max(1, sess // 5),
                            "blocked_sessions": 0, "total_size_bytes": int(size)}, timestamp=ts))
        # ── Redis cache-01: memory sawtooth under allkeys-lru ─────────────
        f = (ts - t0).total_seconds() / 86400
        saw = (f % 11) / 11
        mem = int(2.4e9 + 1.6e9 * saw + 0.3e9 * _load(ts, 1, 0.3))
        clients = int(_load(ts, 190))
        rows[RedisDbEvents].append(dict(
            **base, agent_name=A1, service_name="cache-01", engine="redis",
            severity="info", health_status="healthy",
            db_host="10.20.0.11", db_port=6379, db_version="7.2.4",
            uptime_seconds=int((ts - t0).total_seconds()) % (45 * 86400),
            connected_clients=clients, used_memory_bytes=mem,
            hit_ratio_pct=round(rng.uniform(95.5, 98.4), 2), role="master", connected_slaves=1,
            system_resources={"cpu_percent": round(_load(ts, 9), 1), "memory_percent": round(mem / 8.59e9 * 100, 1)},
            health_summary={"total_sessions": clients, "hit_ratio_pct": 97.4, "used_memory_bytes": mem}, timestamp=ts))
        # ── Oracle ERPPDB1: 158 → 200 GB, 150-260 sessions, lock incidents ─
        size = _growth(ts, 158e9, 214.7e9, t0, t1); sess = int(_load(ts, 190, 0.35))
        blocked = rng.randint(1, 4) if inc else (1 if rng.random() < 0.05 else 0)
        rows[OracleDbEvents].append(dict(
            **base, agent_name=A1, service_name="ERPPDB1", engine="oracle",
            severity="warning" if (warn or blocked) else "info",
            health_status="warning" if (warn or blocked) else "healthy",
            db_host="10.20.0.15", db_port=1521, db_version="19.21.0.0.0",
            database_count=1, table_count=int(_growth(ts, 4_640, 4_812, t0, t1)), total_size_bytes=int(size),
            sessions_current=sess, sessions_active=max(2, int(sess * rng.uniform(0.12, 0.22))),
            sessions_blocked=blocked, is_cdb=True, database_role="PRIMARY", open_mode="READ WRITE",
            cache_hit_pct=round(rng.uniform(96.8, 98.6), 2), library_hit_pct=round(rng.uniform(95.0, 97.0), 2),
            dict_hit_pct=round(rng.uniform(93.5, 95.5), 2),
            health_summary={"total_sessions": sess, "blocked_sessions": blocked, "total_size_bytes": int(size)},
            timestamp=ts))
        # ── MongoDB docs-mongo: 8.1 → 12.9 GB ─────────────────────────────
        size = _growth(ts, 8.1e9, 12.88e9, t0, t1); sess = int(_load(ts, 130))
        rows[MongoDbEvents].append(dict(
            **base, agent_name=A2, service_name="docs-mongo", engine="mongodb",
            severity="info", health_status="healthy",
            db_host="192.168.40.23", db_port=27017, db_version="7.0.12",
            database_count=3, table_count=int(_growth(ts, 36, 41, t0, t1)), total_size_bytes=int(size),
            cache_hit_ratio={"wiredtiger_cache_hit_ratio": round(rng.uniform(98.8, 99.7), 2)},
            replication_delay={"max_lag_seconds": rng.randint(0, 2)},
            system_resources={"cpu_percent": round(_load(ts, 18), 1), "memory_percent": round(_growth(ts, 47, 55, t0, t1), 1)},
            health_summary={"total_sessions": sess, "active_sessions": max(1, sess // 7),
                            "blocked_sessions": 0, "total_size_bytes": int(size)}, timestamp=ts))
        # ── app servers: heap climbs through the day, GC resets ──────────
        ist_hour = (ts + timedelta(hours=5, minutes=30)).hour
        for svc, server, port, hb, tb, ok_dep, tot_dep in (
                ("erp-portal", "wildfly", 8080, 48, 148, 6, 6),
                ("legacy-billing", "jboss", 8180, 72, 203, 3 if ts > t1 - timedelta(days=9) else 4, 4)):
            heap = min(97.0, hb + (ist_hour % 6) * 5.5 + _load(ts, 6, 0.5))
            if server == "jboss":
                heap = min(98.0, heap + 12)
            rows[AppServerEvents].append(dict(
                agent_name=A1, service_name=svc, category="app_servers", engine="appserver",
                server=server, backend="api", action="appserver_health", outcome="success",
                severity="warning" if heap > 90 else "info", collector="appserver_inspect",
                inspected=True, health_status="warning" if heap > 90 else "healthy",
                detected=True, running=True, target_name=svc, app_host="10.20.0.11", app_port=port,
                server_state="running", heap_pct=round(heap, 1), thread_count=int(_load(ts, tb, 0.25)),
                gc_time_ms=int(300 + heap * 40 + rng.uniform(0, 400)),
                deployments_ok=ok_dep, deployments_total=tot_dep,
                uptime_ms=int(((ts - t0).total_seconds() % (30 * 86400)) * 1000), timestamp=ts))
        # ── nginx edge: diurnal traffic ───────────────────────────────────
        rps = _load(ts, 110, 0.6)
        rows[WebServerEvents].append(dict(
            agent_name=A1, service_name="edge", engine="webserver", server="nginx",
            category="web_servers", action="web_health", outcome="success", severity="info",
            collector="web_inspect", inspected=True, health_status="healthy", detected=True, running=True,
            target_name="edge", db_host="10.20.0.11", db_port=80, db_version="1.24.0",
            active_connections=int(rps * 2.6), req_per_sec=round(rps, 1),
            busy_workers=int(rps / 10) + 2, idle_workers=max(2, 48 - int(rps / 10)),
            uptime_seconds=int((ts - t0).total_seconds()) % (14 * 86400),
            error_rate_pct=round(rng.uniform(0.05, 0.6) if not inc else rng.uniform(1.5, 4.0), 2),
            config_ok=True, timestamp=ts))

    total = 0
    for model, data in rows.items():
        for i in range(0, len(data), 500):
            await db.execute(insert(model), data[i:i + 500])
            total += len(data[i:i + 500])
    await db.commit()
    return {"seeded": True, "rows": total, "components": 8, "days": 365}
