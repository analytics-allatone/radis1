"""v8.8 — WAF gateway HA/logs/traffic, DNS providers, VAPT, endpoint IP/software
blocking, AI provider IPs + DNS observations, compliance posture/attestations,
scheduled report runs, APM region geo cache; plus columns added to existing tables.

Same idempotent approach as earlier revisions: create_all(checkfirst) adds the
tables that are missing, and db.migrate adds the new columns (ADD COLUMN IF NOT
EXISTS). Nothing is dropped on upgrade.

Revision ID: 0006_v88
Revises: 0005_email
"""
from alembic import op

from db.base import Base
import db.db  # noqa: F401  (registers all models)
from db.migrate import missing_columns

revision = "0006_v88"
down_revision = "0005_email"
branch_labels = None
depends_on = None

NEW = ["waf_gateway_groups", "waf_gateway_logs", "waf_traffic_rollups", "waf_dns_providers", "waf_dns_changes",
       "vapt_targets", "vapt_verifications", "vapt_scans", "vapt_findings", "vapt_checks", "vapt_screenshots", "report_branding",
       "ip_block_agent_state", "ip_block_events", "software_blocks", "software_block_events",
       "ai_provider_ips", "dns_observations", "agent_posture", "compliance_attestations",
       "scheduled_report_runs", "apm_ip_geo"]

NEW_RULES = ("WAF-GATEWAY-DOWN", "WAF-GATEWAY-SYNC")


def upgrade() -> None:
    bind = op.get_bind()
    for name in NEW:
        table = Base.metadata.tables.get(name)
        if table is not None:
            table.create(bind=bind, checkfirst=True)
    for _, stmt in missing_columns(bind):          # blocked_ips.direction/scope…, waf_gateways.*, users.timezone, …
        op.execute(stmt)


def downgrade() -> None:
    bind = op.get_bind()
    for name in reversed(NEW):
        table = Base.metadata.tables.get(name)
        if table is not None:
            table.drop(bind=bind, checkfirst=True)
    op.execute("DELETE FROM detection_rules WHERE rule_id IN ('WAF-GATEWAY-DOWN','WAF-GATEWAY-SYNC')")
