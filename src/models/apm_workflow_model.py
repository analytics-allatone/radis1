"""APM process workflow (v9.4) — state tables (not time-series hypertables).

    apm_workflow_settings   one row per recorded workflow target (agent + scope): "record workflow"
                            on / off (default off), who changed it, the last snapshot and its error
    apm_workflow_snapshots  the joined workflow graph every 5 minutes for targets with record on;
                            size-capped (per-snapshot bytes, retention days, table total) by
                            apm/workflow.py prune()

`scope` is the workflow's service selector: "" (every application listener of the host),
"ports:80,443", "names:java" or "pids:1234".
"""
from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, Index, Integer, String, Text, TIMESTAMP, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


def _now():
    return datetime.now(timezone.utc)


class ApmWorkflowSettings(Base):
    __tablename__ = "apm_workflow_settings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, index=True)
    scope = Column(String(255), nullable=False, default="")
    label = Column(String(160))
    record = Column(Boolean, nullable=False, default=False)
    updated_by = Column(String(255))
    updated_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)
    last_snapshot_at = Column(TIMESTAMP(timezone=True))
    last_error = Column(Text)

    __table_args__ = (UniqueConstraint("agent_name", "scope", name="uq_apm_workflow_target"),)


class ApmWorkflowSnapshots(Base):
    __tablename__ = "apm_workflow_snapshots"

    id = Column(Integer, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False)
    scope = Column(String(255), nullable=False, default="")
    taken_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)
    partial = Column(Boolean, nullable=False, default=False)
    size_bytes = Column(Integer, nullable=False, default=0)
    summary = Column(JSONB)                     # {processes, connections, sessions, agents}
    graph = Column(JSONB)                       # the /apm/workflow answer (nodes, edges, sources, notes)

    __table_args__ = (Index("ix_apm_workflow_snap_target_ts", "agent_name", "scope", "taken_at"),)
