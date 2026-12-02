"""Email security: connectors, message records, policy, allow/block lists,
sender reputation (v8.7)

Revision ID: 0005_email
Revises: 0004_apm
Create Date: 2026-10-29

Same idempotent approach as earlier revisions: create_all(checkfirst) adds
exactly the tables that don't exist yet. email_messages becomes a TimescaleDB
hypertable (with the event retention policy) at startup — see db/timescale.py.
The EMAIL-* detection rules are added to detection_rules by
detections.engine.load_rules on first use.
"""
from alembic import op

from db.base import Base
import db.db  # noqa: F401  (registers all models)

revision = "0005_email"
down_revision = "0004_apm"
branch_labels = None
depends_on = None

NEW = ("email_senders", "email_list_entries", "email_policy", "email_messages", "email_connectors")


def upgrade() -> None:
    bind = op.get_bind()
    for name in reversed(NEW):
        table = Base.metadata.tables.get(name)
        if table is not None:
            table.create(bind=bind, checkfirst=True)


def downgrade() -> None:
    bind = op.get_bind()
    for name in NEW:
        table = Base.metadata.tables.get(name)
        if table is not None:
            table.drop(bind=bind, checkfirst=True)
    op.execute("DELETE FROM detection_rules WHERE rule_id IN ('EMAIL-PHISH','EMAIL-MALWARE','EMAIL-SPOOF','EMAIL-BEC')")
