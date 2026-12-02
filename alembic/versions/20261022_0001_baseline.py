"""baseline — create every table from the SQLAlchemy metadata

Revision ID: 0001_baseline
Revises:
Create Date: 2026-10-22

This is the schema as it existed when migrations were introduced. It is
idempotent (checkfirst=True) so it can be stamped onto a database that was
previously created with metadata.create_all().

    alembic stamp 0001_baseline     # existing DB
    alembic upgrade head            # fresh DB
"""
from alembic import op

from db.base import Base
import db.db  # noqa: F401  (registers all models)

revision = "0001_baseline"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind, checkfirst=True)


def downgrade() -> None:
    bind = op.get_bind()
    Base.metadata.drop_all(bind=bind)
