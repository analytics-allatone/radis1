"""v9.6.2 - APM code-level profiling.

  * new tables apm_profile_targets (always-on list), apm_profile_sessions (on-demand profiles),
    apm_profile_slices (the folded call stacks, one row per tool run)

Additive only.

Revision ID: 0018_v962
Revises: 0017_v960
"""
from alembic import op

import db.db  # noqa: F401  (registers all models)
from db import indexes as IX
from db.base import Base
from db.migrate import missing_columns

revision = "0018_v962"
down_revision = "0017_v960"
branch_labels = None
depends_on = None

NEW = ("apm_profile_targets", "apm_profile_sessions", "apm_profile_slices")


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
    with op.get_context().autocommit_block():          # CREATE INDEX CONCURRENTLY cannot run inside a transaction
        for item in todo:
            if item["state"] == "invalid":
                op.execute(f'DROP INDEX {"" if item["hypertable"] else "CONCURRENTLY "}IF EXISTS "{item["name"]}"')
            stmt, _ = IX.create_sql(item, item["hypertable"])
            op.execute(stmt)


def downgrade() -> None:
    for name in reversed(NEW):
        op.execute(f'DROP TABLE IF EXISTS "{name}"')
