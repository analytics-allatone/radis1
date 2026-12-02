"""v8.9.1 — software blocking by program file name: software_blocks.match_name.

Additive, idempotent (db.migrate adds missing columns with ADD COLUMN IF NOT EXISTS).

Revision ID: 0008_v891
Revises: 0007_v89
"""
from alembic import op

import db.db  # noqa: F401  (registers all models)
from db.migrate import missing_columns

revision = "0008_v891"
down_revision = "0007_v89"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for _, stmt in missing_columns(op.get_bind()):      # software_blocks.match_name
        op.execute(stmt)


def downgrade() -> None:
    op.execute("ALTER TABLE software_blocks DROP COLUMN IF EXISTS match_name")
