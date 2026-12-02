"""v9.3 - organizations / roles / scopes (RBAC), server addresses for installs, XDR desktops,
events allowlist, vulnerabilities, patch jobs, backups to cloud buckets.

Same idempotent approach as earlier revisions: create_all(checkfirst) adds the tables that are
missing, db.migrate adds the new columns (org_id on org-owned tables, site_id on agents/groups,
security_alerts.muted / allowlist_id, credential_storage.extra / secrets_enc / last_test /
updated_by, agent_enrollments.mqtt_host, agents.decommission ...). Nothing is dropped on upgrade.
The Default organization and the built-in roles are created by auth/rbac_bootstrap.py at start.

Revision ID: 0013_v93
Revises: 0012_v92
"""
from alembic import op

from db.base import Base
import db.db  # noqa: F401  (registers all models)
from db.migrate import missing_columns

revision = "0013_v93"
down_revision = "0012_v92"
branch_labels = None
depends_on = None

NEW = ["organizations", "org_sites", "roles", "user_scopes", "install_addresses",
       "desktop_software", "desktop_inventory_state", "event_allowlist", "event_allowlist_hits",
       "vuln_inventory", "vuln_findings", "vuln_cve_cache", "vuln_source_cache", "vuln_settings",
       "patch_job_batches", "patch_jobs", "patch_schedules",
       "backup_destinations", "backup_policies", "backup_runs"]
RULES = ("VULN-KEV-PRESENT", "VULN-CRITICAL-NEW", "PATCH-INSTALL-FAILED", "PATCH-REBOOT-OVERDUE", "OS-UPGRADE-FAILED",
         "BACKUP-FAILED", "BACKUP-MISSED", "BACKUP-RETENTION-ERROR")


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
    op.execute("DELETE FROM detection_rules WHERE rule_id IN (" + ",".join(f"'{r}'" for r in RULES) + ")")
