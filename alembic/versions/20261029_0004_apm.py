"""APM: request samples and rollups, WAF gateway timings, DB statement stats,
live statements, collector status, plan cache, SLOs, business transactions (v8.7)

Revision ID: 0004_apm
Revises: 0003_waf_gateway
Create Date: 2026-10-29

Creates only the APM tables (checkfirst). Hypertables + retention for the time
series are applied at startup by db/timescale.py when TIMESCALE_ENABLED=true.
"""
from alembic import op

from db.base import Base
import db.db  # noqa: F401  (registers all models)
from models.apm_model import ALL_TABLES

revision = "0004_apm"
down_revision = "0003_waf_gateway"
branch_labels = None
depends_on = None


def upgrade() -> None:
    tables = [Base.metadata.tables[n] for n in ALL_TABLES]
    Base.metadata.create_all(bind=op.get_bind(), tables=tables, checkfirst=True)


def downgrade() -> None:
    bind = op.get_bind()
    for name in reversed(ALL_TABLES):
        table = Base.metadata.tables.get(name)
        if table is not None:
            table.drop(bind=bind, checkfirst=True)
