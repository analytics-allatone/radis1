"""v8.9 — WAF analytics (City/ASN dimensions, cache), WAF admin (load, HA, scaling,
DNS scale-out checks), domain-based backend groups with load balancing + health
probes, blocking dashboard, agent self-profiling (capacity_monitoring_events
columns); plus columns added to existing tables.

Same idempotent approach as earlier revisions: create_all(checkfirst) adds the
tables that are missing, and db.migrate adds the new columns (ADD COLUMN IF NOT
EXISTS). Nothing is dropped on upgrade.

Revision ID: 0007_v89
Revises: 0006_v88
"""
from alembic import op

from db.base import Base
import db.db  # noqa: F401  (registers all models)
from db.migrate import missing_columns

revision = "0007_v89"
down_revision = "0006_v88"
branch_labels = None
depends_on = None

NEW = ["waf_dns_checks", "waf_node_metrics", "waf_backend_groups"]


def upgrade() -> None:
    bind = op.get_bind()
    for name in NEW:
        table = Base.metadata.tables.get(name)
        if table is not None:
            table.create(bind=bind, checkfirst=True)
    for _, stmt in missing_columns(bind):          # waf_sites.cache_*, waf_requests.src_city/asn, waf_backends.*, waf_gateways.load/ha/…, capacity_monitoring_events.*
        op.execute(stmt)


def downgrade() -> None:
    bind = op.get_bind()
    for name in reversed(NEW):
        table = Base.metadata.tables.get(name)
        if table is not None:
            table.drop(bind=bind, checkfirst=True)
    op.execute("DELETE FROM detection_rules WHERE rule_id = 'WAF-SCALE-UP'")
