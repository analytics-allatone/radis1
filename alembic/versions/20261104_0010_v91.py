"""v9.1 — kill/trace (response_actions, response_traces), threat intelligence (threat_*),
patches + OS compliance (patch_inventory, patch_items, windows_builds, os_compliance_results),
APM config changes / Forms & Reports / DR replication (apm_config_changes, apm_forms_reports,
db_replication_*), VPN (vpn_*), antivirus connectors (av_*); plus columns added to existing
tables (blocked_ips.expires_at, *_db_events.replication, …).

Same idempotent approach as earlier revisions: create_all(checkfirst) adds the tables that
are missing, db.migrate adds the new columns (ADD COLUMN IF NOT EXISTS). Nothing is dropped
on upgrade.

Revision ID: 0010_v91
Revises: 0009_v90
"""
from alembic import op

from db.base import Base
import db.db  # noqa: F401  (registers all models)
from db.migrate import missing_columns

revision = "0010_v91"
down_revision = "0009_v90"
branch_labels = None
depends_on = None

NEW = ["response_actions", "response_traces",
       "threat_sources", "threat_indicators", "threat_lookups", "threat_hits", "threat_policy", "threat_blocks",
       "threat_allowlist", "threat_rules",
       "patch_inventory", "patch_items", "windows_builds", "os_compliance_results",
       "apm_config_changes", "apm_forms_reports", "db_replication_pairs", "db_replication_samples",
       "vpn_connections", "vpn_events",
       "av_connectors", "av_detections", "av_host_map", "av_push_results"]
RULES = ("THREAT-INTEL-MATCH", "THREAT-INTEL-BLOCK", "THREAT-POLICY-MATCH", "PATCH-OVERDUE", "PATCH-REBOOT-PENDING",
         "OS-COMPLIANCE-DROP", "DB-REPLICATION-LAG", "DB-REPLICATION-BROKEN", "DB-ROLE-CHANGE", "VPN-DOWN", "AV-DETECTION")


def upgrade() -> None:
    bind = op.get_bind()
    for name in NEW:
        table = Base.metadata.tables.get(name)
        if table is not None:
            table.create(bind=bind, checkfirst=True)
    for _, stmt in missing_columns(bind):
        op.execute(stmt)


def downgrade() -> None:
    bind = op.get_bind()
    for name in reversed(NEW):
        table = Base.metadata.tables.get(name)
        if table is not None:
            table.drop(bind=bind, checkfirst=True)
    op.execute("ALTER TABLE blocked_ips DROP COLUMN IF EXISTS expires_at")
    for t in ("postgres_db_events", "mysql_db_events", "oracle_db_events"):
        op.execute(f"ALTER TABLE {t} DROP COLUMN IF EXISTS replication")
    op.execute("DELETE FROM detection_rules WHERE rule_id IN (" + ",".join(f"'{r}'" for r in RULES) + ")")
