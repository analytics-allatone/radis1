"""v9.4 - WAF HA group autoscaling, Kubernetes monitoring (API mode), containers (Docker / Podman /
containerd / CRI-O and the Kubernetes node agent), APM process workflow.

Same idempotent approach as earlier revisions: create_all(checkfirst) adds the tables that are
missing, db.migrate adds the new columns (agents.k8s_cluster / k8s_node, container_id /
container_name / k8s_namespace / k8s_pod on process_events and network_events). Hypertables are
converted by db/timescale.py at start. Nothing is dropped on upgrade.

Revision ID: 0014_v94
Revises: 0013_v93
"""
from alembic import op

from db.base import Base
import db.db  # noqa: F401  (registers all models)
from db.migrate import missing_columns

revision = "0014_v94"
down_revision = "0013_v93"
branch_labels = None
depends_on = None

NEW = ["waf_scaling_policies", "waf_scaling_actions",
       "k8s_clusters", "k8s_objects", "k8s_events", "k8s_metrics",
       "container_hosts", "containers", "container_stats", "container_events", "k8s_node_enrollments",
       "apm_workflow_settings", "apm_workflow_snapshots"]
RULES = ("WAF-AUTOSCALE-FAILED", "WAF-AUTOSCALE-RECOMMEND",
         "K8S-POD-CRASHLOOP", "K8S-NODE-NOTREADY", "K8S-DEPLOY-UNAVAILABLE", "K8S-OOMKILLED", "K8S-PRIVILEGED-POD",
         "K8S-HOSTPATH-MOUNT", "K8S-CLUSTER-ADMIN-BINDING", "K8S-API-UNREACHABLE",
         "CONTAINER-RESTART-LOOP", "CONTAINER-PRIVILEGED-NEW", "CONTAINER-OOM")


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
    op.execute("ALTER TABLE agents DROP COLUMN IF EXISTS k8s_cluster")
    op.execute("ALTER TABLE agents DROP COLUMN IF EXISTS k8s_node")
    for t in ("process_events", "network_events"):
        for c in ("container_id", "container_name", "k8s_namespace", "k8s_pod"):
            op.execute(f"ALTER TABLE {t} DROP COLUMN IF EXISTS {c}")
    op.execute("DELETE FROM detection_rules WHERE rule_id IN (" + ",".join(f"'{r}'" for r in RULES) + ")")
