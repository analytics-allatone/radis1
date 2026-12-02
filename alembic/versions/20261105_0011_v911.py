"""v9.1.1 — one-click agent upgrades (agent_releases, agent_update_batches, agent_update_jobs,
agent_download_tokens; agents.agent_version / agents.update_report) and the remote-access VPN
server (vpn_server, vpn_profiles, vpn_server_events).

Same idempotent approach as earlier revisions: create_all(checkfirst) adds the tables that
are missing, db.migrate adds the new columns (ADD COLUMN IF NOT EXISTS). Nothing is dropped
on upgrade.

Revision ID: 0011_v911
Revises: 0010_v91
"""
from alembic import op

from db.base import Base
import db.db  # noqa: F401  (registers all models)
from db.migrate import missing_columns

revision = "0011_v911"
down_revision = "0010_v91"
branch_labels = None
depends_on = None

NEW = ["agent_releases", "agent_update_batches", "agent_update_jobs", "agent_download_tokens",
       "vpn_server", "vpn_profiles", "vpn_server_events"]
RULES = ("AGENT-UPDATE-FAILED", "VPN-PEER-DOWN")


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
    op.execute("ALTER TABLE agents DROP COLUMN IF EXISTS agent_version")
    op.execute("ALTER TABLE agents DROP COLUMN IF EXISTS update_report")
    op.execute("DELETE FROM detection_rules WHERE rule_id IN (" + ",".join(f"'{r}'" for r in RULES) + ")")
