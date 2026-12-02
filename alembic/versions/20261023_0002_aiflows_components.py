"""ai_providers + ai_flows + waf_* tables (v5: components, AI flows, WAF)

Revision ID: 0002_aiflows
Revises: 0001_baseline
Create Date: 2026-10-23

Uses the same idempotent metadata approach as the baseline: create_all with
checkfirst picks up exactly the tables that don't exist yet (ai_providers,
ai_flows) and leaves everything else untouched.
"""
from alembic import op

from db.base import Base
import db.db  # noqa: F401  (registers all models, incl. models.aiflow_model)

revision = "0002_aiflows"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind, checkfirst=True)


def downgrade() -> None:
    bind = op.get_bind()
    for name in ("blocked_ips", "response_policy",
                 "waf_url_checks", "waf_events", "waf_rules", "waf_sites",
                 "ai_flows", "ai_providers"):
        table = Base.metadata.tables.get(name)
        if table is not None:
            table.drop(bind=bind, checkfirst=True)
