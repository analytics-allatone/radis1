"""v9.6.0 - backup chains (full / incremental / log) and restores to a point in time.

  * new table backup_restores (one restore: plan, target folder / port, state, step log, result)
  * backup_runs: backup_type, requested_type, chain_id, parent_run_id, position, covers_from, covers_to,
    source_bytes, flags; index ix_backup_runs_chain (policy_id, chain_id, id)
  * backup_policies: protect (retention freeze after a ransomware suspicion, last integrity check),
    next_log_at, verified_at

Additive only. Runs made before 9.6.0 keep NULL in the new columns: each is a full backup and a chain of
its own, which is how the code reads NULL.

Revision ID: 0017_v960
Revises: 0016_v953
"""
from alembic import op

import db.db  # noqa: F401  (registers all models)
from db import indexes as IX
from db.base import Base
from db.migrate import missing_columns

revision = "0017_v960"
down_revision = "0016_v953"
branch_labels = None
depends_on = None

NEW = ("backup_restores",)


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
    op.execute('DROP INDEX IF EXISTS "ix_backup_runs_chain"')
    for name in reversed(NEW):
        op.execute(f'DROP TABLE IF EXISTS "{name}"')
