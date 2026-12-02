"""
db/indexes.py — v9.5.3: the indexes the console's queries need, and the builder that makes sure
every index the application declares exists in the live database.

Why this exists
  * `metadata.create_all` creates the indexes of a table only when it creates the table. An index
    added to a model in a later version was therefore never built on an installation that upgraded
    (db/migrate.py adds missing columns, not indexes). The builder below compares every declared
    index with the live database and builds what is missing.
  * Several busy tables had no index for the way the console reads them: the endpoint event tables
    and the database / web / app-server monitoring tables had no index on their time column (on plain
    PostgreSQL every "last 24 hours" query, the detection sweeps and the SOC2 evidence read the whole
    table), and "the latest rows of this agent / service" had no (agent, service, time) index.
    PERF_INDEXES lists them, each with the query it serves (found by reading the code and by
    recording every statement the test suite runs, then measured on a loaded database).

How indexes are built
  * Fresh database: create_all creates them with the tables.
  * Existing database: `run()` starts in the background a little after the API, takes a
    PostgreSQL advisory lock (one builder per database even with several API processes) and builds
    the missing ones one at a time with CREATE INDEX CONCURRENTLY — reads and writes continue while
    it runs. TimescaleDB hypertables do not support CONCURRENTLY; they are built per chunk
    (WITH (timescaledb.transaction_per_chunk)), which locks one chunk at a time.
  * An index left INVALID by an interrupted build is dropped and built again.
  * An index whose columns already exist under another name (TimescaleDB's own time index, an
    older model index) is not built twice.
  * Every attempt is recorded in db_index_builds; Administration -> Database shows the state.
  * Installations that manage their schema themselves (AUTO_CREATE_TABLES=false) build nothing
    automatically unless DB_AUTO_INDEXES=true: they run `alembic upgrade head` (revision 0016) or
    upgrade-v9.5.3.sql, or press Build on the Database page.

Nothing here drops or rewrites data; the only DROP is of an INVALID index (a failed build, which
PostgreSQL never uses) right before it is built again.
"""
from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import Index, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.schema import CreateIndex

LOCK_KEY = 0x6C79_6E78_0953        # advisory lock: one index builder per database


@dataclass(frozen=True)
class PerfIndex:
    name: str
    table: str
    columns: tuple            # column names; "col DESC" for a descending key
    why: str                  # the query it serves, shown on the Database page
    where: Optional[str] = None
    unique: bool = False


def _mon(table: str, label: str) -> list[PerfIndex]:
    """The three indexes every monitoring table (one row per service per poll) needs."""
    short = table.replace("_events", "")
    return [
        PerfIndex(f"ix_{short}_ev_agent_svc_ts", table, ("agent_name", "service_name", "timestamp DESC"),
                  f"{label}: latest status, history and trend charts of one service (DB Health, agent components, /api/db/series)"),
        PerfIndex(f"ix_{short}_ev_agent_ts", table, ("agent_name", "timestamp DESC"),
                  f"{label}: latest rows of one agent (started databases / servers, service lookup)"),
        PerfIndex(f"ix_{short}_ev_ts", table, ("timestamp DESC",),
                  f"{label}: time-range reads across agents (dashboards, SOC2 evidence, APM discovery)"),
    ]


PERF_INDEXES: list[PerfIndex] = [
    # ── endpoint events (XDR) ───────────────────────────────────────────────
    PerfIndex("ix_auth_events_ts", "auth_events", ("timestamp DESC",),
              "Logins in a time range across agents: detection sweep, Identity logon series, SOC2 evidence, Events page"),
    PerfIndex("ix_file_events_ts", "file_events", ("timestamp DESC",),
              "File events in a time range across agents: Events page, response history"),
    PerfIndex("ix_network_events_ts", "network_events", ("timestamp DESC",),
              "Connections in a time range across agents: AI & data flows scan, flow map, IP drill-down, Events page"),
    PerfIndex("ix_network_events_dst_ip_ts", "network_events", ("network_dst_ip", "timestamp DESC"),
              "Who talked to this IP: IP drill-down, AI provider classification, blocking overview"),
    PerfIndex("ix_network_events_src_ip_ts", "network_events", ("network_src_ip", "timestamp DESC"),
              "Connections from one IP: WAF drill-down endpoint pivot, IP drill-down (v9.5.5)"),
    PerfIndex("ix_process_events_ts", "process_events", ("timestamp DESC",),
              "Processes in a time range across agents: process drill-down, Events page, SOC2 evidence"),
    PerfIndex("ix_process_events_agent_pid_ts", "process_events", ("agent_name", "process_pid", "timestamp DESC"),
              "One process on one agent: process tree / history, kill, phishing check"),
    PerfIndex("ix_process_events_name_agent_ts", "process_events", ("process_name", "agent_name", "timestamp DESC"),
              "One program across agents or on one agent: process drill-down, WAF endpoint activity, IP drill-down"),
    PerfIndex("ix_usb_events_ts", "usb_events", ("timestamp DESC",),
              "USB activity in a time range: SOC2 evidence, Events page"),
    PerfIndex("ix_capacity_events_ts", "capacity_monitoring_events", ("timestamp DESC",),
              "CPU / memory / disk samples in a time range: dashboards, capacity report, SOC2 evidence"),
    # ── database / web / app-server monitoring ──────────────────────────────
    *_mon("postgres_db_events", "PostgreSQL"),
    *_mon("mysql_db_events", "MySQL / MariaDB"),
    *_mon("oracle_db_events", "Oracle"),
    *_mon("redis_db_events", "Redis"),
    *_mon("mongo_db_events", "MongoDB"),
    *_mon("web_server_events", "Web servers"),
    *_mon("appserver_events", "Application servers"),
    *_mon("fly_events", "Fly / proxy servers"),
    # ── identity ────────────────────────────────────────────────────────────
    PerfIndex("ix_ad_events_event_id_ts", "ad_events", ("event_id", "timestamp DESC"),
              "Active Directory events of one kind (logon, lockout, group change) in a time range: Identity overview, detections"),
    PerfIndex("ix_entra_signins_conn_ts", "entra_signins", ("connector_id", "ts DESC"),
              "Entra sign-ins of one tenant in a time range: Identity overview and report"),
    PerfIndex("ix_entra_audit_conn_ts", "entra_audit", ("connector_id", "ts DESC"),
              "Entra directory audit of one tenant in a time range"),
    # ── cloud monitoring ────────────────────────────────────────────────────
    PerfIndex("ix_cloud_metrics_metric_ts", "cloud_metrics", ("metric", "ts DESC"),
              "One metric across resources in a time range: cloud overview, trends, detections"),
    PerfIndex("ix_cloud_metrics_acct_metric_ts", "cloud_metrics", ("account_id", "metric", "ts DESC"),
              "One account's metric in a time range: account charts, dashboards"),
    PerfIndex("ix_cloud_events_acct_ts", "cloud_events", ("account_id", "timestamp DESC"),
              "One account's cloud events in a time range: events tab, resource detail, resource-down check"),
    PerfIndex("ix_cloud_flows_acct_ts", "cloud_flows", ("account_id", "ts DESC"),
              "One account's flow logs in a time range: flows tab, account delete"),
    PerfIndex("ix_cloud_costs_by_day", "cloud_costs", ("day",),
              "Costs in a date range: cost summary, trends"),
    PerfIndex("ix_cloud_costs_acct_day", "cloud_costs", ("account_id", "day"),
              "One account's costs in a date range: resource detail, idle resources"),
    PerfIndex("ix_cloud_resources_acct_type", "cloud_resources", ("account_id", "resource_type"),
              "One account's inventory: inventory tab, counts, account delete"),
    PerfIndex("ix_cloud_findings_acct_status", "cloud_findings", ("account_id", "status"),
              "One account's open findings: findings tab, account delete"),
    # ── Kubernetes, WAF gateways, APM ───────────────────────────────────────
    PerfIndex("ix_k8s_events_ts", "k8s_events", ("ts DESC",),
              "Kubernetes events in a time range across clusters: events tab, retention"),
    PerfIndex("ix_k8s_metrics_ts", "k8s_metrics", ("ts DESC",),
              "Kubernetes metric retention (delete older than N days)"),
    PerfIndex("ix_waf_node_metrics_ts", "waf_node_metrics", ("ts DESC",),
              "WAF gateway node metric retention and fleet charts"),
    PerfIndex("ix_apm_forms_reports_ts", "apm_forms_reports", ("timestamp DESC",),
              "Oracle Forms & Reports samples in a time range"),
    PerfIndex("ix_apm_workflow_snapshots_taken", "apm_workflow_snapshots", ("taken_at",),
              "APM workflow snapshot retention"),
    PerfIndex("ix_waf_events_src_ip_ts", "waf_events", ("src_ip", "timestamp DESC"),
              "WAF drill-down of one IP and the event detail's 30-day history of that IP (v9.5.5)"),
    PerfIndex("ix_waf_events_country_ts", "waf_events", ("src_country", "timestamp DESC"),
              "WAF drill-down of one country (v9.5.5)"),
    # ── alerts, threat intelligence, audit, patching, compliance ───────────
    PerfIndex("ix_security_alerts_last_seen", "security_alerts", ("last_seen DESC",),
              "Newest alerts across agents: SOC Center, Overview, Identity alerts, reports"),
    PerfIndex("ix_threat_hits_rule_entity_ts", "threat_hits", ("rule_id", "entity", "timestamp DESC"),
              "Threat rule throttling (was this entity hit recently) and per-rule counts"),
    PerfIndex("ix_audit_logs_action_created", "audit_logs", ("action", "created_at DESC"),
              "Activity log filtered by action; blocking overview history"),
    PerfIndex("ix_patch_items_agent_kind", "patch_items", ("agent_name", "kind"),
              "Missing / installed patches of one agent: patch rollback options, compliance checks"),
    PerfIndex("ix_compliance_deviations_asset", "compliance_deviations", ("asset_id",),
              "Deviations of one asset (foreign key without an index)"),
]


def _timescale_indexes() -> list[PerfIndex]:
    """db/timescale.py's composite indexes, built so far only when TIMESCALE_ENABLED=true; listed
    here too so they exist with Timescale off as well (same names, so never built twice)."""
    from db import timescale as ts
    out = []
    for name, table, spec in ts.INDEXES:
        cols, _, where = spec.partition(" WHERE ")
        out.append(PerfIndex(name, table, tuple(c.strip() for c in cols.strip()[1:-1].split(",")),
                             "Composite index used by the dashboards and SOC2 reports", where.strip() or None))
    for name, table, spec in ts.UNIQUE_INDEXES:
        out.append(PerfIndex(name, table, tuple(c.strip() for c in spec.strip()[1:-1].split(",")),
                             "Alert de-duplication (Sigma batch ON CONFLICT)", unique=True))
    return out


_REGISTERED = False
_WHY: dict[str, str] = {}


def register(metadata=None) -> int:
    """Attach PERF_INDEXES (and the Timescale composites) to the model tables as SQLAlchemy Index
    objects, so create_all, Alembic and tools/upgrade-sql.py see them like any model index.
    Idempotent; returns how many were attached."""
    global _REGISTERED
    if metadata is None:
        from db.base import Base
        metadata = Base.metadata
    n = 0
    for p in PERF_INDEXES + _timescale_indexes():
        _WHY.setdefault(p.name, p.why)
        t = metadata.tables.get(p.table)
        if t is None:
            continue
        same = [ix for ix in t.indexes if ix.name == p.name]
        if same:
            have = [c.name for c in same[0].columns]
            if have != [c.partition(" ")[0] for c in p.columns]:
                # a model already uses this name for other columns: the performance index would silently not exist
                raise ValueError(f"index name {p.name} is used by the model of {p.table} for {have}")
            continue
        exprs = []
        for c in p.columns:
            col, _, direction = c.partition(" ")
            if col not in t.c:
                exprs = None
                break
            exprs.append(t.c[col].desc() if direction.upper() == "DESC" else t.c[col])
        if not exprs:
            continue
        kw = {"postgresql_where": text(p.where)} if p.where else {}
        Index(p.name, *exprs, unique=p.unique, **kw)        # binds itself to the table
        n += 1
    _REGISTERED = True
    return n


# ── comparing declared and live indexes ───────────────────────────────────────

_DIALECT = postgresql.dialect()


def _key(definition: str) -> str:
    """Normalised key part of an index definition, for equivalence: columns and predicate, without
    quotes, parentheses, spaces, ASC/DESC (a b-tree is read in both directions) or the default
    method. 'CREATE INDEX x ON public.t USING btree (a, "timestamp" DESC) WHERE (c IS NOT NULL)' and
    'CREATE INDEX y ON t (a, timestamp DESC) WHERE c IS NOT NULL' give the same key."""
    m = re.search(r"\sON\s+(?:ONLY\s+)?\S+\s+(.*)$", definition, re.S | re.I)
    body = m.group(1) if m else definition
    body = re.sub(r"^USING\s+btree\s+", "", body.strip(), flags=re.I)
    body = re.sub(r"\s+(ASC|DESC)\b", "", body, flags=re.I)
    body = re.sub(r"\s+NULLS\s+(FIRST|LAST)\b", "", body, flags=re.I)
    return re.sub(r'[\s"()]', "", body).lower()


def declared(metadata=None) -> list[dict]:
    """Every index the models declare (PERF_INDEXES included), in build order: the performance
    indexes first in the order listed, then the model indexes."""
    if metadata is None:
        from db.base import Base
        metadata = Base.metadata
    if not _REGISTERED:
        register(metadata)
    order = {p.name: i for i, p in enumerate(PERF_INDEXES + _timescale_indexes())}
    out = []
    for t in metadata.sorted_tables:
        for ix in t.indexes:
            if not ix.name:
                continue
            sql = str(CreateIndex(ix).compile(dialect=_DIALECT)).strip()
            out.append({"name": ix.name, "table": t.name, "sql": sql, "key": _key(sql), "unique": bool(ix.unique),
                        "perf": ix.name in order, "why": _WHY.get(ix.name),
                        "columns": ", ".join(re.sub(r"\s+", " ", str(e.compile(dialect=_DIALECT))).replace(f"{t.name}.", "")
                                             for e in ix.expressions)})
    out.sort(key=lambda d: (0, order[d["name"]]) if d["perf"] else (1, d["table"], d["name"]))
    return out


def live(conn) -> dict:
    """What the database has now (sync connection): indexes by name, tables, hypertables, builds in
    progress."""
    idx = {}
    for name, table, valid, ready, unique, definition, oid in conn.execute(text("""
            SELECT c.relname, t.relname, i.indisvalid, i.indisready, i.indisunique, pg_get_indexdef(i.indexrelid), i.indexrelid
            FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid JOIN pg_class t ON t.oid = i.indrelid
            WHERE t.relnamespace = current_schema()::regnamespace""")):
        idx[name] = {"table": table, "valid": bool(valid and ready), "unique": bool(unique), "key": _key(definition),
                     "oid": int(oid), "definition": definition}
    tables = {}
    for name, rows, size in conn.execute(text("""
            SELECT c.relname, GREATEST(c.reltuples, 0)::bigint, pg_total_relation_size(c.oid)
            FROM pg_class c WHERE c.relkind IN ('r', 'p') AND c.relnamespace = current_schema()::regnamespace""")):
        tables[name] = {"rows": int(rows), "bytes": int(size)}
    hyper: set[str] = set()
    if conn.execute(text("SELECT 1 FROM pg_extension WHERE extname = 'timescaledb'")).scalar():
        try:
            hyper = {r[0] for r in conn.execute(text(
                "SELECT hypertable_name FROM timescaledb_information.hypertables WHERE hypertable_schema = current_schema()"))}
            # hypertable chunks: count their rows / size into the parent
            for name, rows, size in conn.execute(text("""
                    SELECT h.hypertable_name, COALESCE(SUM(GREATEST(c.reltuples, 0)), 0)::bigint,
                           COALESCE(SUM(pg_total_relation_size(c.oid)), 0)
                    FROM timescaledb_information.chunks h
                    JOIN pg_class c ON c.relname = h.chunk_name
                    JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = h.chunk_schema
                    WHERE h.hypertable_schema = current_schema() GROUP BY h.hypertable_name""")):
                if name in tables:
                    tables[name]["rows"] += int(rows)
                    tables[name]["bytes"] += int(size)
        except Exception:                                     # noqa: BLE001  older Timescale: no detail
            pass
    progress = {}
    for row in conn.execute(text("""
            SELECT p.index_relid, p.relid::regclass::text, p.phase, p.blocks_total, p.blocks_done,
                   p.tuples_total, p.tuples_done, p.lockers_total, p.lockers_done, p.pid,
                   now() - a.query_start
            FROM pg_stat_progress_create_index p LEFT JOIN pg_stat_activity a ON a.pid = p.pid
            WHERE p.datid = (SELECT oid FROM pg_database WHERE datname = current_database())""")):
        index_oid, table, phase, bt, bd, tt, td, lt, ld, pid, elapsed = row
        pct = None
        if bt:
            pct = round(100.0 * (bd or 0) / bt, 1)
        elif tt:
            pct = round(100.0 * (td or 0) / tt, 1)
        progress[int(index_oid or 0)] = {"table": table, "phase": phase, "percent": pct, "pid": pid,
                                         "seconds": elapsed.total_seconds() if elapsed else None,
                                         "waiting_for": (lt - ld) if lt and phase and "wait" in phase else 0}
    return {"indexes": idx, "tables": tables, "hyper": hyper, "progress": progress}


def plan(conn, metadata=None) -> list[dict]:
    """Every declared index with its state in the live database (sync connection):
    ready | covered (same columns under another name) | building | invalid | missing | no_table."""
    lv = live(conn)
    by_key: dict[tuple, list] = {}
    for n, i in lv["indexes"].items():
        by_key.setdefault((i["table"], i["key"]), []).append((n, i))
    out = []
    for d in declared(metadata):
        item = dict(d)
        t = lv["tables"].get(d["table"])
        item["table_rows"] = t["rows"] if t else None
        item["table_bytes"] = t["bytes"] if t else None
        item["hypertable"] = d["table"] in lv["hyper"]
        mine = lv["indexes"].get(d["name"])
        if t is None:
            item["state"] = "no_table"
        elif mine and mine["table"] == d["table"] and mine["valid"]:
            item["state"] = "ready"
        elif mine and mine["oid"] in lv["progress"]:
            item["state"] = "building"
            item["progress"] = lv["progress"][mine["oid"]]
        elif mine:
            item["state"] = "invalid"
        else:
            twin = [n for n, i in by_key.get((d["table"], d["key"]), []) if i["valid"] and (i["unique"] or not d["unique"])]
            if twin:
                item["state"], item["covered_by"] = "covered", twin[0]
            else:
                building_here = [p for o, p in lv["progress"].items() if p["table"] in (d["table"], f'"{d["table"]}"')]
                item["state"] = "missing"
                if building_here:
                    item["table_busy"] = True
        out.append(item)
    return out


def create_sql(item: dict, hypertable: bool, concurrently: bool = True) -> tuple[str, str]:
    """(statement, method) that builds one declared index without blocking the table."""
    sql = item["sql"]
    sql = re.sub(r"^CREATE (UNIQUE )?INDEX ", lambda m: f"CREATE {m.group(1) or ''}INDEX IF NOT EXISTS ", sql)
    if hypertable:
        # TimescaleDB: no CONCURRENTLY on hypertables; one transaction per chunk instead
        if " WHERE " in sql:
            head, _, where = sql.partition(" WHERE ")
            return f"{head} WITH (timescaledb.transaction_per_chunk) WHERE {where}", "per_chunk"
        return f"{sql} WITH (timescaledb.transaction_per_chunk)", "per_chunk"
    if concurrently:
        return re.sub(r"^CREATE (UNIQUE )?INDEX ", lambda m: f"CREATE {m.group(1) or ''}INDEX CONCURRENTLY ", sql), "concurrently"
    return sql, "plain"


def missing_sync(conn, metadata=None) -> list[dict]:
    """Declared indexes that have to be built (missing or left invalid), for Alembic and the SQL tool."""
    return [p for p in plan(conn, metadata) if p["state"] in ("missing", "invalid")]


# ── the builder ───────────────────────────────────────────────────────────────

_state: dict = {"running": False, "started_at": None, "started_by": None, "current": None, "done": 0, "failed": 0,
                "finished_at": None, "last_error": None}
_task: Optional[asyncio.Task] = None


def builder_state() -> dict:
    return dict(_state)


def auto_enabled() -> bool:
    from core.settings import settings
    v = getattr(settings, "db_auto_indexes", None)
    return settings.auto_create_tables if v is None else bool(v)


async def _record(**kw) -> Optional[int]:
    from db.db import get_async_session
    from models.db_index_model import DbIndexBuilds
    try:
        async with get_async_session() as db:
            if kw.get("id"):
                row = await db.get(DbIndexBuilds, kw.pop("id"))
                if row is None:
                    return None
                for k, v in kw.items():
                    setattr(row, k, v)
            else:
                row = DbIndexBuilds(**kw)
                db.add(row)
            await db.commit()
            return row.id
    except Exception as e:                                    # noqa: BLE001  the table may not exist yet (Alembic installs)
        print(f"[db-indexes] could not record the build ({e.__class__.__name__}: {str(e)[:160]})")
        return None


async def build_missing(started_by: str = "startup", names: Optional[list[str]] = None) -> dict:
    """Build every missing / invalid declared index, one at a time, without blocking the tables.
    Returns {built, failed, skipped, locked}. Only one builder per database (advisory lock)."""
    from core.settings import settings
    from db.db import async_engine
    from db.locks import advisory_lock
    result = {"built": [], "failed": [], "skipped": [], "locked": False}
    async with advisory_lock(LOCK_KEY) as got:
        if not got:
            result["locked"] = True
            return result
        _state.update(running=True, started_at=datetime.now(timezone.utc), started_by=started_by, done=0, failed=0,
                      current=None, finished_at=None, last_error=None)
        conn = await async_engine.connect()
        try:
            conn = await conn.execution_options(isolation_level="AUTOCOMMIT")
            await conn.execute(text("SET statement_timeout = 0"))
            await conn.execute(text("SET lock_timeout = 0"))
            try:
                await conn.execute(text(f"SET maintenance_work_mem = '{_mem(settings)}'"))
            except Exception:                                 # noqa: BLE001  keep the server default
                pass
            todo = [p for p in await conn.run_sync(plan) if p["state"] in ("missing", "invalid")]
            if names:
                todo = [p for p in todo if p["name"] in names]
            for item in todo:
                stmt, method = create_sql(item, item["hypertable"])
                _state["current"] = {"name": item["name"], "table": item["table"], "started": time.time()}
                rid = await _record(index_name=item["name"], table_name=item["table"], state="building", method=method,
                                    rows_estimate=item.get("table_rows"), started_by=started_by)
                t0 = time.monotonic()
                try:
                    if item["state"] == "invalid":
                        await conn.execute(text(f'DROP INDEX {"" if item["hypertable"] else "CONCURRENTLY "}IF EXISTS "{item["name"]}"'))
                    await conn.execute(text(stmt))
                    await conn.execute(text(f'ANALYZE "{item["table"]}"'))
                    secs = round(time.monotonic() - t0, 2)
                    await _record(id=rid, state="done", finished_at=datetime.now(timezone.utc), seconds=secs)
                    result["built"].append(item["name"])
                    _state["done"] += 1
                    print(f"[db-indexes] built {item['name']} on {item['table']} ({method}, {secs}s)")
                except Exception as e:                        # noqa: BLE001  record and go on with the next one
                    msg = str(getattr(e, "orig", e)).strip().splitlines()[0][:500] if str(e) else e.__class__.__name__
                    secs = round(time.monotonic() - t0, 2)
                    # CONCURRENTLY leaves an INVALID index behind on failure: remove it (PostgreSQL never uses it)
                    try:
                        await conn.execute(text(f'DROP INDEX {"" if item["hypertable"] else "CONCURRENTLY "}IF EXISTS "{item["name"]}"'))
                    except Exception:                         # noqa: BLE001
                        pass
                    await _record(id=rid, state="failed", finished_at=datetime.now(timezone.utc), seconds=secs, error=msg)
                    result["failed"].append({"name": item["name"], "error": msg})
                    _state["failed"] += 1
                    _state["last_error"] = f"{item['name']}: {msg}"
                    print(f"[db-indexes] could not build {item['name']} on {item['table']}: {msg}")
        finally:
            _state.update(running=False, current=None, finished_at=datetime.now(timezone.utc))
            await conn.close()
    return result


def _mem(settings) -> str:
    v = str(getattr(settings, "db_index_build_mem", "256MB") or "256MB").strip()
    return v if re.fullmatch(r"\d{1,6}\s?(kB|MB|GB)", v) else "256MB"


def start(started_by: str, names: Optional[list[str]] = None) -> bool:
    """Start a build in the background of this process; False when one is already running here."""
    global _task
    if _state["running"] or (_task is not None and not _task.done()):
        return False
    _state.update(running=True, started_at=datetime.now(timezone.utc), started_by=started_by, done=0, failed=0, current=None)

    async def go():
        try:
            res = await build_missing(started_by, names)
            if res["locked"]:
                _state.update(running=False, last_error="another index build is already running on this database "
                                                         "(the one started with the API, or another RADIS process)")
        except Exception as e:                                # noqa: BLE001
            _state.update(running=False, last_error=f"{e.__class__.__name__}: {str(e)[:300]}")
            print(f"[db-indexes] builder stopped: {e!r}")
    _task = asyncio.create_task(go(), name="db-index-builder")
    return True


async def run() -> None:
    """Startup task: build what is missing shortly after the API starts (when automatic builds are on)."""
    from core.settings import settings
    if not auto_enabled():
        print("[db-indexes] automatic index builds off (AUTO_CREATE_TABLES=false and DB_AUTO_INDEXES not true): "
              "run alembic upgrade head / upgrade-v9.5.3.sql, or press Build on Administration -> Database")
        return
    await asyncio.sleep(max(0, int(getattr(settings, "db_index_build_delay_seconds", 20) or 0)))
    try:
        res = await build_missing("startup")
    except asyncio.CancelledError:
        raise
    except Exception as e:                                    # noqa: BLE001
        print(f"[db-indexes] builder stopped: {e!r}")
        return
    if res["locked"]:
        print("[db-indexes] another RADIS process is building indexes on this database")
    elif res["built"] or res["failed"]:
        print(f"[db-indexes] {len(res['built'])} index(es) built, {len(res['failed'])} failed")
