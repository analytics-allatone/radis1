"""
db/migrate.py — additive schema changes for existing databases.

`metadata.create_all` creates tables that are missing but never alters tables
that exist, so a column added to a model in a new version would be missing on
every installation that upgrades. This runs at startup after create_all and
adds exactly those columns (ADD COLUMN IF NOT EXISTS: safe to run repeatedly,
never drops or rewrites anything).

`sql()` prints the same statements, which is what tools/upgrade-sql.py uses to
produce upgrade-<version>.sql for DBAs who apply schema changes by hand.
"""
from __future__ import annotations

from sqlalchemy import inspect

from db.base import Base


def _coltype(col) -> str:
    from sqlalchemy.dialects import postgresql
    return col.type.compile(dialect=postgresql.dialect())


def _default(col) -> str:
    d = col.server_default
    if d is not None and getattr(d, "arg", None) is not None:
        arg = d.arg
        return f" DEFAULT {arg.text if hasattr(arg, 'text') else arg}"
    if col.default is not None and getattr(col.default, "arg", None) is not None and not callable(col.default.arg):
        v = col.default.arg
        if isinstance(v, bool):
            return f" DEFAULT {'true' if v else 'false'}"
        if isinstance(v, (int, float)):
            return f" DEFAULT {v}"
        if isinstance(v, str):
            return " DEFAULT '" + v.replace("'", "''") + "'"
        if isinstance(v, (list, dict)):
            import json
            return " DEFAULT '" + json.dumps(v).replace("'", "''") + "'::jsonb"
    return ""


def _add_column_stmt(table, col) -> str:
    null = "" if col.nullable or col.primary_key else " NOT NULL"
    default = _default(col)
    if null and not default:
        # a NOT NULL column with no default would fail on a table with rows
        null = ""
    return f'ALTER TABLE "{table.name}" ADD COLUMN IF NOT EXISTS "{col.name}" {_coltype(col)}{default}{null};'


def all_columns() -> list[tuple[str, str]]:
    """Every column of every model as ADD COLUMN IF NOT EXISTS — no-ops where the
    column exists. Used when no database is reachable, so the generated SQL still
    brings any older schema up to date."""
    return [(t.name, _add_column_stmt(t, c)) for t in Base.metadata.sorted_tables for c in t.columns
            if not c.primary_key]


def missing_columns(conn) -> list[tuple[str, str]]:
    """[(table, 'ALTER TABLE … ADD COLUMN IF NOT EXISTS …')] for every model
    column absent from the live database. Call with a sync connection."""
    insp = inspect(conn)
    existing_tables = set(insp.get_table_names())
    out: list[tuple[str, str]] = []
    for table in Base.metadata.sorted_tables:
        if table.name not in existing_tables:
            continue                                  # create_all handles new tables
        have = {c["name"] for c in insp.get_columns(table.name)}
        for col in table.columns:
            if col.name in have:
                continue
            out.append((table.name, _add_column_stmt(table, col)))
    return out


def apply_sync(conn) -> list[str]:
    from sqlalchemy import text
    done = []
    for table, stmt in missing_columns(conn):
        conn.execute(text(stmt))
        done.append(f"{table}: {stmt.split('ADD COLUMN IF NOT EXISTS')[1].strip().rstrip(';')}")
    return done


def sql(conn) -> str:
    return "\n".join(stmt for _, stmt in missing_columns(conn))
