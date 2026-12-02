"""v9.6.3 - CAPTCHA.

  * new table auth_settings (one row: the CAPTCHA on the console login page)

Additive only.

Revision ID: 0019_v963
Revises: 0018_v962
"""
from alembic import op

import db.db  # noqa: F401  (registers all models)
from db import indexes as IX
from db.base import Base
from db.migrate import missing_columns

revision = "0019_v963"
down_revision = "0018_v962"
branch_labels = None
depends_on = None

NEW = ("auth_settings",)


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
