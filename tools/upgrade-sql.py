#!/usr/bin/env python3
"""
tools/upgrade-sql.py — write the SQL that brings an existing RADIS database
up to this version's schema, for DBAs who apply changes by hand.

    python tools/upgrade-sql.py                       # uses DB_* / DATABASE_URL from .env
    python tools/upgrade-sql.py --out upgrade-v8.7.sql
    python tools/upgrade-sql.py --all                 # full schema (fresh database)

What it produces is additive only:
  * CREATE TABLE IF NOT EXISTS for every table the models define,
  * CREATE INDEX CONCURRENTLY IF NOT EXISTS for their indexes, after the COMMIT, one at a time
    (v9.5.3: reads and writes continue while a large table is indexed; TimescaleDB hypertables
    are indexed per chunk instead, chosen at run time with psql's \\if),
  * ALTER TABLE … ADD COLUMN IF NOT EXISTS for columns new in this version,
  * TimescaleDB hypertable/retention calls, each guarded so they are skipped
    when the extension is absent.
Nothing is dropped, renamed or rewritten. Safe to run more than once.

With a reachable database the script compares against what exists and emits
only what is missing (plus the always-safe IF NOT EXISTS guards). Without a
database (or with --all) it emits the whole schema.

The API runs the same logic at startup when AUTO_CREATE_TABLES=true, so this
file is for installations that keep AUTO_CREATE_TABLES=false and apply schema
changes through their own change process.
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CWD = os.getcwd()
sys.path.insert(0, os.path.join(ROOT, "src"))
os.chdir(os.path.join(ROOT, "src"))


def _index_section(items: list, ts, IX) -> list[str]:
    """Indexes after the COMMIT: CREATE INDEX CONCURRENTLY (one at a time, the table stays writable);
    on TimescaleDB hypertables CONCURRENTLY is not allowed, so psql picks per table at run time:
    \\if the table is a hypertable, WITH (timescaledb.transaction_per_chunk)."""
    if not items:
        return ["-- indexes: nothing to build", ""]
    candidates = set(getattr(ts, "EVENT_TABLES", {})) | set(getattr(ts, "METRIC_TABLES", {}))
    names = ", ".join("'" + i["name"] + "'" for i in items)
    out = ["-- ---------------------------------------------------------------------------------------------",
           f"-- {len(items)} index(es), built OUTSIDE the transaction above with CREATE INDEX CONCURRENTLY:",
           "-- reads and writes continue while a large table is indexed. Run this file with psql (it uses",
           "-- \\gset / \\if / \\gexec) and WITHOUT -1 / --single-transaction. Safe to run again: existing",
           "-- indexes are skipped, and an index an interrupted run left INVALID is dropped and built again.",
           "-- ---------------------------------------------------------------------------------------------",
           "SET maintenance_work_mem = '256MB';",
           "SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'timescaledb') AS gl_ts \\gset",
           "SELECT format('DROP INDEX CONCURRENTLY IF EXISTS %I', c.relname) FROM pg_index i "
           "JOIN pg_class c ON c.oid = i.indexrelid WHERE NOT i.indisvalid "
           f"AND c.relnamespace = current_schema()::regnamespace AND c.relname IN ({names}) \\gexec", ""]
    by_table: dict[str, list] = {}
    for i in items:
        by_table.setdefault(i["table"], []).append(i)
    for table, its in by_table.items():
        if table in candidates:
            out += [f"-- {table} (a hypertable on TimescaleDB installations)",
                    "\\if :gl_ts",
                    f"SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = '{table}') AS gl_h \\gset",
                    "\\else", "\\set gl_h false", "\\endif", "\\if :gl_h"]
            out += [IX.create_sql(i, True)[0] + ";" for i in its]
            out += ["\\else"] + [IX.create_sql(i, False)[0] + ";" for i in its] + ["\\endif", ""]
        else:
            out += [f"-- {table}"] + [IX.create_sql(i, False)[0] + ";" for i in its] + [""]
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=None, help="file to write (default: stdout)")
    ap.add_argument("--all", action="store_true", help="emit the full schema instead of only what is missing")
    ap.add_argument("--no-db", action="store_true", help="do not connect; same as --all")
    args = ap.parse_args()

    from sqlalchemy import create_engine, inspect
    from sqlalchemy.schema import CreateTable
    from sqlalchemy.dialects import postgresql

    from core.settings import settings
    from db.base import Base
    import db.db  # noqa: F401  registers every model
    from db.migrate import missing_columns, all_columns
    from db import timescale as ts

    dialect = postgresql.dialect()
    version = open(os.path.join(ROOT, "VERSION")).read().strip() if os.path.exists(os.path.join(ROOT, "VERSION")) else "?"
    out: list[str] = [
        f"-- RADIS schema upgrade to v{version} — generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC",
        "-- Additive only: creates missing tables/indexes/columns. Never drops or rewrites data. Safe to run twice.",
        f"-- Apply as the application's database user:  psql -U {settings.db_user} -d {settings.db_name} -f upgrade-v{version}.sql",
        "", "BEGIN;", "",
    ]

    existing_tables: set[str] = set()
    existing_idx: dict[str, set[str]] = {}
    from db import indexes as IX
    todo_idx: list[dict] | None = None             # declared indexes the live database lacks (connected mode)
    col_stmts: list[tuple[str, str]] = []
    connected = False
    if not (args.all or args.no_db):
        try:
            eng = create_engine(settings.sync_database_url)
            with eng.connect() as conn:
                insp = inspect(conn)
                existing_tables = set(insp.get_table_names())
                for t in existing_tables:
                    existing_idx[t] = {i["name"] for i in insp.get_indexes(t)}
                col_stmts = missing_columns(conn)
                todo_idx = IX.missing_sync(conn)
                connected = True
        except Exception as e:  # noqa: BLE001
            out.append(f"-- (could not read the live database: {e}; emitting the full schema — IF NOT EXISTS keeps it safe)")
    if not connected:
        col_stmts = all_columns()          # columns added in any version: no-ops where they already exist

    tables = Base.metadata.sorted_tables
    new_tables = [t for t in tables if t.name not in existing_tables]
    out.append(f"-- {'Compared with the live database: ' if connected else ''}{len(new_tables)} table(s) to create, "
               f"{len(col_stmts)} column(s) to add" + ("" if connected else " (full schema)"))
    out.append("")
    for t in tables:
        if t.name in existing_tables and not args.all:
            continue
        ddl = str(CreateTable(t, if_not_exists=True).compile(dialect=dialect)).strip()
        out.append(f"-- table {t.name}")
        out.append(ddl + ";")
        out.append("")
    # v9.5.3: indexes are built after the COMMIT, CONCURRENTLY (see _index_section)
    decl = IX.declared()
    if connected:
        names = {d["name"] for d in (todo_idx or [])}
        idx_items = [d for d in decl if d["name"] in names or d["table"] not in existing_tables]
    else:
        idx_items = decl
    if col_stmts:
        out += ["", "-- columns added in this version to tables that already exist" if connected else
                "", "-- every model column as ADD COLUMN IF NOT EXISTS: no-op where present, fills gaps from any older version"]
        out += [stmt for _, stmt in col_stmts]
    # timescale (optional)
    hyper = []
    for group in ("EVENT_TABLES", "METRIC_TABLES"):
        d = getattr(ts, group, None) or {}
        hyper += [(name, (v.get("time_column") if isinstance(v, dict) else v) or "timestamp") if isinstance(v, (dict, str)) else (name, "timestamp")
                  for name, v in (d.items() if isinstance(d, dict) else [(x, "timestamp") for x in d])]
    if hyper:
        out += ["", "-- TimescaleDB (skipped automatically when the extension is not installed)", "DO $$", "BEGIN",
                "  IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'timescaledb') THEN"]
        for spec in hyper:
            name, col = (spec[0], spec[1]) if isinstance(spec, (tuple, list)) else (spec, "timestamp")
            out.append(f"    PERFORM create_hypertable('{name}', '{col}', if_not_exists => TRUE, migrate_data => TRUE);")
        out += ["  END IF;", "END $$;"]
    out += ["", "COMMIT;", ""]
    out += _index_section(idx_items, ts, IX)
    text = "\n".join(out)
    if args.out:
        args.out = os.path.join(CWD, args.out)          # relative to where the user ran it, not src/
        with open(args.out, "w") as f:
            f.write(text)
        print(f"wrote {args.out}: {len(new_tables)} table(s), {len(col_stmts)} column(s)")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
