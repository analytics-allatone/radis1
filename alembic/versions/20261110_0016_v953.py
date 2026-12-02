"""v9.5.3 - indexes for the console's queries (db/indexes.py) and the index build log.

  * new table db_index_builds (Administration -> Database shows the last build of every index)
  * every index the models declare that the database lacks: the v9.5.3 performance indexes (time
    columns of the event / monitoring tables, agent + service + time on the monitoring tables, ...)
    and any model index added in an earlier version to a table that already existed
    (create_all never added those). Built CONCURRENTLY outside the migration's transaction, one at
    a time, so the tables stay readable and writable; TimescaleDB hypertables per chunk.

Nothing is dropped on upgrade except an index an interrupted build left INVALID (never used by
PostgreSQL), right before it is built again.

Revision ID: 0016_v953
Revises: 0015_v95
"""
from alembic import op

import db.db  # noqa: F401  (registers all models and the performance indexes)
from db import indexes as IX
from db.base import Base
from db.migrate import missing_columns

revision = "0016_v953"
down_revision = "0015_v95"
branch_labels = None
depends_on = None

NEW = ("db_index_builds",)


def upgrade() -> None:
    bind = op.get_bind()
    for name in NEW:
        table = Base.metadata.tables.get(name)
        if table is not None:
            table.create(bind=bind, checkfirst=True)
    for _, stmt in missing_columns(bind):
        op.execute(stmt)
    todo = IX.missing_sync(bind)
    if not todo:
        return
    # CREATE INDEX CONCURRENTLY (and Timescale's per-chunk build) cannot run inside a transaction
    with op.get_context().autocommit_block():
        op.execute("SET maintenance_work_mem = '256MB'")
        for item in todo:
            if item["state"] == "invalid":
                op.execute(f'DROP INDEX {"" if item["hypertable"] else "CONCURRENTLY "}IF EXISTS "{item["name"]}"')
            stmt, _ = IX.create_sql(item, item["hypertable"])
            op.execute(stmt)


def downgrade() -> None:
    for p in IX.PERF_INDEXES:
        op.execute(f'DROP INDEX IF EXISTS "{p.name}"')
    for name in reversed(NEW):
        op.execute(f'DROP TABLE IF EXISTS "{name}"')
