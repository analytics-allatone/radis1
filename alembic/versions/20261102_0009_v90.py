"""v9.0 — enterprise WAF operations: per-site deployment truth (waf_site_deploy_state,
waf_gateways.served_manifest / serving / connectivity), Cloud & SSH keys (cloud_accounts,
ssh_keys), gateway node jobs for automatic (Oracle Cloud) and manual nodes
(waf_cloud_nodes) and the OCI Network Load Balancer of a group (waf_cloud_lbs).

Same idempotent approach as earlier revisions: create_all(checkfirst) adds the tables
that are missing, db.migrate adds the new columns (ADD COLUMN IF NOT EXISTS). Nothing is
dropped on upgrade.

Revision ID: 0009_v90
Revises: 0008_v891
"""
from alembic import op

from db.base import Base
import db.db  # noqa: F401  (registers all models)
from db.migrate import missing_columns

revision = "0009_v90"
down_revision = "0008_v891"
branch_labels = None
depends_on = None

NEW = ["waf_site_deploy_state", "cloud_accounts", "ssh_keys", "waf_cloud_nodes", "waf_cloud_lbs"]
COLUMNS = ["served_manifest", "served_manifest_version", "serving", "serving_version", "serving_at", "connectivity"]


def upgrade() -> None:
    bind = op.get_bind()
    for name in NEW:
        table = Base.metadata.tables.get(name)
        if table is not None:
            table.create(bind=bind, checkfirst=True)
    for _, stmt in missing_columns(bind):          # waf_gateways.served_manifest / serving / connectivity …
        op.execute(stmt)


def downgrade() -> None:
    bind = op.get_bind()
    for name in reversed(NEW):
        table = Base.metadata.tables.get(name)
        if table is not None:
            table.drop(bind=bind, checkfirst=True)
    for c in COLUMNS:
        op.execute(f"ALTER TABLE waf_gateways DROP COLUMN IF EXISTS {c}")
    op.execute("DELETE FROM detection_rules WHERE rule_id = 'WAF-SITE-NOT-LIVE'")
