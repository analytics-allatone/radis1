"""v9.2 — identity monitoring (ad_*, pam_*, entra_*), cloud monitoring (cloud_mon_accounts,
cloud_resources, cloud_events, cloud_findings, cloud_costs, cloud_flows, cloud_flow_baselines) and
the dashboard builder (dashboards, dashboard_versions, dashboard_homes).

Same idempotent approach as earlier revisions: create_all(checkfirst) adds the tables that
are missing, db.migrate adds the new columns (ADD COLUMN IF NOT EXISTS). Nothing is dropped
on upgrade.

Revision ID: 0012_v92
Revises: 0011_v911
"""
from alembic import op

from db.base import Base
import db.db  # noqa: F401  (registers all models)
from db.migrate import missing_columns

revision = "0012_v92"
down_revision = "0011_v911"
branch_labels = None
depends_on = None

NEW = ["ad_events", "ad_inventory", "ad_objects_snapshot", "pam_events", "pam_inventory",
       "entra_connectors", "entra_signins", "entra_audit", "entra_inventory",
       "cloud_mon_accounts", "cloud_resources", "cloud_events", "cloud_findings", "cloud_costs", "cloud_flows",
       "cloud_flow_baselines", "dashboards", "dashboard_versions", "dashboard_homes"]
RULES = ("AD-PRIV-GROUP-CHANGE", "AD-NEW-ADMIN", "AD-PASSWORD-SPRAY", "AD-BRUTE-FORCE", "AD-LOCKOUT-BURST",
         "AD-KERBEROS-PREAUTH-BURST", "AD-REPLICATION-FAIL", "AD-GPO-CHANGE", "AD-STALE-PRIVILEGED", "AD-DCSYNC",
         "AD-AUDIT-TAMPER", "PAM-CONFIG-CHANGE", "PAM-SUDOERS-CHANGE", "PAM-SSH-KEY-ADDED", "PAM-UID0-ADDED",
         "PAM-ROOT-NEW-SOURCE", "PAM-BRUTE-FORCE", "PAM-OFFHOURS-ADMIN", "ENTRA-RISKY-SIGNIN", "ENTRA-IMPOSSIBLE-TRAVEL",
         "ENTRA-LEGACY-AUTH", "ENTRA-NEW-GLOBAL-ADMIN", "ENTRA-CA-POLICY-CHANGE",
         "CLOUD-RESOURCE-DOWN", "CLOUD-CPU-HIGH", "CLOUD-DISK-FULL", "CLOUD-SECURITY-GROUP-OPEN", "CLOUD-AUDIT-SENSITIVE",
         "CLOUD-COST-SPIKE", "CLOUD-SYNC-FAILED", "CLOUD-DB-REPLICA-LAG", "CLOUD-DB-STORAGE", "CLOUD-DB-CONNECTIONS",
         "CLOUD-DB-BACKUP-MISSED", "CLOUD-DB-FAILOVER", "CLOUD-LB-UNHEALTHY", "CLOUD-QUEUE-BACKLOG", "CLOUD-FUNCTION-ERRORS",
         "CLOUD-K8S-PODS", "CLOUD-FLOW-UNEXPECTED", "CLOUD-CAPACITY-FORECAST", "DASHBOARD-THRESHOLD")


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
