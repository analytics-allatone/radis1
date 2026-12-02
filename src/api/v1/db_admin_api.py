"""Administration -> Database (v9.5.3): the indexes RADIS needs, their state in the live database,
the largest tables and the slowest queries.

/admin/database                       GET   indexes (ready / building with progress / missing / failed),
                                            the largest tables, the slowest statements (pg_stat_statements),
                                            builder state, PostgreSQL / TimescaleDB facts
/admin/database/indexes/build         POST  build the missing indexes now (CONCURRENTLY, one at a time,
                                            in the background; audited)

RBAC module "database": read to look, write to build. Organization-limited principals are refused by
the guard (server-wide data). Nothing here returns credentials, row contents or bind values:
pg_stat_statements keeps statements with their constants replaced by $1, $2 ...
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from auth.rbac import Principal, require
from db import indexes as IX
from db.db import async_engine, get_async_db
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

db_admin_router = APIRouter(prefix="/admin/database")

SLOW_LIMIT = 15
TABLE_LIMIT = 20


def _iso(d):
    return d.isoformat() if d else None


async def _last_builds(db: AsyncSession) -> dict:
    try:
        rows = (await db.execute(text("""
            SELECT DISTINCT ON (index_name) index_name, state, method, started_at, finished_at, seconds, error, started_by
            FROM db_index_builds ORDER BY index_name, started_at DESC"""))).all()
    except Exception:                                         # noqa: BLE001  table not created yet (Alembic not run)
        await db.rollback()
        return {}
    return {r[0]: {"state": r[1], "method": r[2], "started_at": _iso(r[3]), "finished_at": _iso(r[4]),
                   "seconds": r[5], "error": r[6], "started_by": r[7]} for r in rows}


def _facts(conn) -> dict:
    v = conn.execute(text("SHOW server_version")).scalar()
    exts = {r[0]: r[1] for r in conn.execute(text("SELECT extname, extversion FROM pg_extension"))}
    preload = conn.execute(text("SHOW shared_preload_libraries")).scalar() or ""
    size = conn.execute(text("SELECT pg_database_size(current_database())")).scalar()
    return {"postgres_version": v, "timescaledb": exts.get("timescaledb"), "pg_stat_statements": exts.get("pg_stat_statements"),
            "pg_stat_statements_loaded": "pg_stat_statements" in preload, "shared_preload_libraries": preload,
            "database_bytes": int(size or 0),
            "work_mem": conn.execute(text("SHOW work_mem")).scalar(),
            "shared_buffers": conn.execute(text("SHOW shared_buffers")).scalar()}


def _tables(conn, hyper: set, sizes: dict) -> list[dict]:
    rows = conn.execute(text("""
        SELECT relname, seq_scan, seq_tup_read, idx_scan, n_live_tup, n_dead_tup,
               last_autovacuum, last_autoanalyze, last_analyze
        FROM pg_stat_user_tables WHERE schemaname = current_schema()""")).all()
    stats = {r[0]: r for r in rows}
    names = sorted(sizes, key=lambda n: sizes[n]["bytes"], reverse=True)[:TABLE_LIMIT]
    out = []
    for n in names:
        st = stats.get(n)
        out.append({"table": n, "bytes": sizes[n]["bytes"], "rows": sizes[n]["rows"],
                    "seq_scan": int(st[1] or 0) if st else None, "seq_rows_read": int(st[2] or 0) if st else None,
                    "idx_scan": int(st[3] or 0) if st and st[3] is not None else None,
                    "dead_rows": int(st[5] or 0) if st else None,
                    "last_vacuum": _iso(st[6]) if st else None,
                    "last_analyze": _iso(max([d for d in (st[7], st[8]) if d], default=None)) if st else None,
                    "hypertable": n in hyper})
    return out


def _slow(conn, facts: dict) -> dict:
    if not facts.get("pg_stat_statements"):
        return {"available": False, "reason": "extension", "rows": []}
    try:
        rows = conn.execute(text("""
            SELECT s.query, s.calls, s.mean_exec_time, s.total_exec_time, s.rows
            FROM pg_stat_statements s
            WHERE s.dbid = (SELECT oid FROM pg_database WHERE datname = current_database())
              AND s.calls >= 3
              AND s.query !~* '^\\s*(BEGIN|COMMIT|ROLLBACK|SET|SHOW|CREATE|DROP|ALTER|ANALYZE|VACUUM)'
              AND s.query !~* 'pg_stat_statements|pg_stat_progress_create_index|pg_catalog\\.|pg_class'
            ORDER BY s.mean_exec_time DESC LIMIT :n"""), {"n": SLOW_LIMIT}).all()
    except Exception as e:                                    # noqa: BLE001  not preloaded, or no privilege
        return {"available": False, "reason": "not_loaded" if "shared_preload_libraries" in str(e) else "error",
                "error": str(getattr(e, "orig", e)).splitlines()[0][:300], "rows": []}
    return {"available": True, "rows": [{"query": " ".join((r[0] or "").split())[:600], "calls": int(r[1]),
                                         "mean_ms": round(float(r[2]), 2), "total_ms": round(float(r[3]), 1),
                                         "rows": int(r[4])} for r in rows]}


@db_admin_router.get("")
async def database_overview(db: AsyncSession = Depends(get_async_db), p: Principal = Depends(require("database"))):
    """Returns the state of the application's database: every index RADIS declares (performance
    indexes first, each with the query it serves) and whether it is ready, building (with phase and
    percent from pg_stat_progress_create_index), covered by an equivalent index, missing or failed
    (last error from db_index_builds); the builder's state; the 20 largest tables with rows, size,
    sequential / index scans and last vacuum / analyze; the 15 slowest statements by mean time when
    pg_stat_statements is installed (constants are already replaced by $n); PostgreSQL version,
    TimescaleDB, database size. Read only."""
    async with async_engine.connect() as conn:
        items = await conn.run_sync(IX.plan)
        lv = await conn.run_sync(IX.live)
        facts = await conn.run_sync(_facts)
        tables = await conn.run_sync(lambda c: _tables(c, lv["hyper"], lv["tables"]))
        slow = await conn.run_sync(lambda c: _slow(c, facts))
    last = await _last_builds(db)
    out = []
    for it in items:
        if it["state"] == "no_table":
            continue
        lb = last.get(it["name"])
        state = it["state"]
        if state in ("missing", "invalid") and lb and lb["state"] == "failed":
            state = "failed"
        out.append({"name": it["name"], "table": it["table"], "columns": it["columns"], "unique": it["unique"],
                    "performance": it["perf"], "why": it["why"], "state": state, "covered_by": it.get("covered_by"),
                    "progress": it.get("progress"), "table_rows": it.get("table_rows"), "table_bytes": it.get("table_bytes"),
                    "hypertable": it.get("hypertable", False), "last_build": lb})
    summary = {k: sum(1 for i in out if i["state"] == k) for k in ("ready", "covered", "building", "missing", "invalid", "failed")}
    summary["total"] = len(out)
    summary["to_build"] = summary["missing"] + summary["invalid"] + summary["failed"]
    st = IX.builder_state()
    st["started_at"], st["finished_at"] = _iso(st.get("started_at")), _iso(st.get("finished_at"))
    building_elsewhere = summary["building"] > 0 and not st["running"]
    return standard_success_response(data={
        "facts": facts, "summary": summary, "indexes": out, "tables": tables, "slow_queries": slow,
        "builder": {**st, "auto": IX.auto_enabled(), "building_elsewhere": building_elsewhere},
        "can_build": p.can("database", "write")}, message="ok")


class BuildIn(BaseModel):
    names: Optional[list[str]] = Field(None, max_length=500, description="only these indexes (default: every missing one)")


@db_admin_router.post("/indexes/build")
async def build_indexes(body: BuildIn, request: Request, db: AsyncSession = Depends(get_async_db),
                        p: Principal = Depends(require("database", "write"))):
    """Starts building the missing (or failed / invalid) indexes now, in the background of this API
    process: CREATE INDEX CONCURRENTLY one at a time (per chunk on TimescaleDB hypertables), so reads
    and writes continue; ANALYZE after each. One builder per database (advisory lock). Returns
    started=false when a build is already running here. Audited."""
    async with async_engine.connect() as conn:
        todo = [i for i in await conn.run_sync(IX.plan) if i["state"] in ("missing", "invalid")]
    if body.names:
        wanted = set(body.names)
        todo = [i for i in todo if i["name"] in wanted]
    if not todo:
        return standard_success_response(data={"started": False, "count": 0, "reason": "nothing to build"},
                                         message="Every index is in place")
    started = IX.start(p.email or "console", [i["name"] for i in todo])
    await audit(db, request, action="database.indexes.build", actor={"id": p.user_id, "email": p.email, "role": p.tier},
                target_type="database", target_id="indexes", outcome="success" if started else "skipped",
                detail={"count": len(todo), "names": [i["name"] for i in todo][:50], "started": started})
    return standard_success_response(data={"started": started, "count": len(todo),
                                           "reason": None if started else "a build is already running"},
                                     message=f"Building {len(todo)} index(es)" if started else "A build is already running")
