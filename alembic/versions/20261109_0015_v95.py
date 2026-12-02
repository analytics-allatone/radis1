"""v9.5 - WAF HA front doors (AWS / Azure / Google Cloud nodes, RADIS LB pair, DNS failover),
autoscaling warm pool. No new table; new columns only (added idempotently by db.migrate):

  waf_gateway_groups   front_door, cloud, dns_failover, dns_state, lb_pair
  waf_gateways         standby, role
  waf_cloud_nodes      pool, pool_state, provider, cm_account_id, provider_spec, provider_state
  waf_scaling_policies warm_pool

Rule WAF-DNS-FAILOVER is seeded at start like every built-in rule. Nothing is dropped on upgrade.

Revision ID: 0015_v95
Revises: 0014_v94
"""
from alembic import op

import db.db  # noqa: F401  (registers all models)
from db.migrate import missing_columns

revision = "0015_v95"
down_revision = "0014_v94"
branch_labels = None
depends_on = None

COLUMNS = {
    "waf_gateway_groups": ("front_door", "cloud", "dns_failover", "dns_state", "lb_pair"),
    "waf_gateways": ("standby", "role"),
    "waf_cloud_nodes": ("pool", "pool_state", "provider", "cm_account_id", "provider_spec", "provider_state"),
    "waf_scaling_policies": ("warm_pool",),
}
RULES = ("WAF-DNS-FAILOVER",)


def upgrade() -> None:
    bind = op.get_bind()
    for _, stmt in missing_columns(bind):
        op.execute(stmt)


def downgrade() -> None:
    for t, cols in COLUMNS.items():
        for c in cols:
            op.execute(f"ALTER TABLE {t} DROP COLUMN IF EXISTS {c}")
    op.execute("DELETE FROM detection_rules WHERE rule_id IN (" + ",".join(f"'{r}'" for r in RULES) + ")")
