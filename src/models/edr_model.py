"""v9.19.0 - EDR: host isolation, file quarantine, and saved hunt queries.

  isolation_state    one row per agent that is (or was) isolated: all its traffic cut except the RADIS management
                     channel. The agent keeps its own state too; this is the console's record and the audit trail.
  quarantined_files  a file moved to the agent's protected vault, with where it came from and its hash, so it can be
                     restored exactly. The file itself stays on the endpoint, in the vault - never uploaded here.
  hunt_queries       a saved threat-hunting query (which telemetry, which conditions).

No secret or file content lives in these tables. The storyline / incident view adds no table: it reads the
existing events, alerts and response_actions.
"""
from datetime import datetime, timezone

from sqlalchemy import BigInteger, Boolean, Column, DateTime, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


def _now():
    return datetime.now(timezone.utc)


class IsolationState(Base):
    __tablename__ = "isolation_state"
    id = Column(BigInteger, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, unique=True, index=True)
    isolated = Column(Boolean, nullable=False, default=False, index=True)
    reason = Column(Text, nullable=True)
    allow = Column(JSONB, nullable=False, default=list)          # extra addresses the operator allowed through
    allowed_effective = Column(JSONB, nullable=True)             # what the agent reported it let through (broker, etc.)
    auto_release_at = Column(DateTime(timezone=True), nullable=True)   # the host releases itself then (a safety net)
    isolated_by = Column(String(255), nullable=True)
    isolated_at = Column(DateTime(timezone=True), nullable=True)
    released_by = Column(String(255), nullable=True)
    released_at = Column(DateTime(timezone=True), nullable=True)
    last_result = Column(String(16), nullable=True)             # ok | failed | offline | pending
    last_error = Column(Text, nullable=True)
    last_detail = Column(JSONB, nullable=True)                  # the agent's full reply
    updated_at = Column(DateTime(timezone=True), nullable=False, default=_now, onupdate=_now)


class QuarantinedFiles(Base):
    __tablename__ = "quarantined_files"
    id = Column(BigInteger, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, index=True)
    quarantine_id = Column(String(40), nullable=False, index=True)     # the id the agent keeps the vault entry under
    original_path = Column(Text, nullable=False)
    file_name = Column(String(512), nullable=True)
    sha256 = Column(String(64), nullable=True, index=True)
    size_bytes = Column(BigInteger, nullable=True)
    permissions = Column(String(16), nullable=True)            # the mode the agent saved, to restore it
    owner = Column(String(128), nullable=True)
    status = Column(String(16), nullable=False, default="quarantined", index=True)   # quarantined | restored | failed | deleted
    reason = Column(Text, nullable=True)
    from_alert_id = Column(BigInteger, nullable=True)          # if it came from a storyline / alert
    quarantined_by = Column(String(255), nullable=True)
    quarantined_at = Column(DateTime(timezone=True), nullable=False, default=_now)
    restored_by = Column(String(255), nullable=True)
    restored_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(Text, nullable=True)
    detail = Column(JSONB, nullable=True)
    __table_args__ = (UniqueConstraint("agent_name", "quarantine_id", name="uq_quarantine_agent_id"),)


class HuntQueries(Base):
    __tablename__ = "hunt_queries"
    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(160), nullable=False)
    description = Column(String(400), nullable=True)
    source = Column(String(24), nullable=False)               # process | network | file | usb | auth
    conditions = Column(JSONB, nullable=False, default=list)  # [{field, op, value}]
    match = Column(String(4), nullable=False, default="all")  # all | any
    shared = Column(Boolean, nullable=False, default=True)
    created_by = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_now)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=_now, onupdate=_now)
