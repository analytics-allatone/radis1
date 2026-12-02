"""WAF gateway: certificates, ACME challenges, routing pools/routes, gateways,
detection rules (v8.3)

Revision ID: 0003_waf_gateway
Revises: 0002_aiflows
Create Date: 2026-10-26

Same idempotent approach as earlier revisions: create_all(checkfirst) adds
exactly the tables that don't exist yet.
"""
from alembic import op

from db.base import Base
import db.db  # noqa: F401  (registers all models)

revision = "0003_waf_gateway"
down_revision = "0002_aiflows"
branch_labels = None
depends_on = None

NEW = ("waf_gateways", "waf_routes", "waf_pools", "acme_challenges", "waf_certificates", "detection_rules")


def upgrade() -> None:
    Base.metadata.create_all(bind=op.get_bind(), checkfirst=True)


def downgrade() -> None:
    bind = op.get_bind()
    for name in NEW:
        table = Base.metadata.tables.get(name)
        if table is not None:
            table.drop(bind=bind, checkfirst=True)
