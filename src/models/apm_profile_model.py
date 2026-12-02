"""APM code-level profiling (v9.6.2).

    apm_profile_targets   the applications profiled all the time ("always on"): one row per agent +
                          application key ("java:orders-service.jar"); the server sends this list
                          to the agent with every pull, the agent stores nothing
    apm_profile_sessions  on-demand profiles for a chosen length of time, with their state
    apm_profile_slices    the profiles themselves: one row per tool run (a few seconds to 30 s) with
                          its start / end and folded call stacks {"root;...;leaf": samples}

A slice belongs to a session (kind = session) or to an always-on target (kind = always).
"""
from datetime import datetime, timezone

from sqlalchemy import (Column, Integer, BigInteger, String, Float, Boolean, Text, TIMESTAMP,
                        Index, UniqueConstraint)
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


def _now():
    return datetime.now(timezone.utc)


class ApmProfileTargets(Base):
    __tablename__ = "apm_profile_targets"
    __table_args__ = (UniqueConstraint("agent_name", "key", name="uq_apm_profile_target"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, index=True)
    key = Column(String(300), nullable=False)                 # "<language>:<label>" as the agent names the application
    language = Column(String(16), nullable=False)             # java | python | nodejs | php | dotnet
    label = Column(String(280), nullable=False)
    enabled = Column(Boolean, nullable=False, default=True)
    hz = Column(Integer)                                      # samples per second (None = the agent's default for the language)
    every_s = Column(Integer, nullable=False, default=60)     # one slice every ... seconds
    slice_s = Column(Integer, nullable=False, default=10)     # ... of this length
    last_seq = Column(BigInteger, nullable=False, default=0)  # the agent's slice number stored last (acknowledged on the next pull)
    last_pull_at = Column(TIMESTAMP(timezone=True))
    last_slice_at = Column(TIMESTAMP(timezone=True))
    status = Column(String(16), nullable=False, default="waiting")   # waiting | ok | error | offline
    error = Column(Text)
    hint = Column(Text)
    tool = Column(String(40))
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)
    updated_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now, onupdate=_now)


class ApmProfileSessions(Base):
    __tablename__ = "apm_profile_sessions"
    __table_args__ = (Index("ix_apm_profile_sessions_agent", "agent_name", "created_at"),)

    id = Column(String(36), primary_key=True)                 # uuid, also the agent's session id
    agent_name = Column(String(255), nullable=False)
    key = Column(String(300), nullable=False)
    language = Column(String(16), nullable=False)
    label = Column(String(280), nullable=False)
    duration_s = Column(Integer, nullable=False)
    hz = Column(Integer)
    state = Column(String(16), nullable=False, default="starting")   # starting | running | done | failed | cancelled | lost
    progress = Column(Integer, nullable=False, default=0)
    samples = Column(BigInteger, nullable=False, default=0)
    slices = Column(Integer, nullable=False, default=0)
    last_seq = Column(BigInteger, nullable=False, default=0)
    tool = Column(String(40))
    pids = Column(JSONB)
    notes = Column(JSONB)
    error = Column(Text)
    hint = Column(Text)
    requested_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)
    started_at = Column(TIMESTAMP(timezone=True))
    finished_at = Column(TIMESTAMP(timezone=True))
    checked_at = Column(TIMESTAMP(timezone=True))             # the agent answered a status call last
    cancel_requested = Column(Boolean, nullable=False, default=False)


class ApmProfileSlices(Base):
    __tablename__ = "apm_profile_slices"
    __table_args__ = (Index("ix_apm_profile_slices_app", "agent_name", "key", "start"),
                      Index("ix_apm_profile_slices_session", "session_id"),
                      Index("ix_apm_profile_slices_start", "start"))

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False)
    key = Column(String(300), nullable=False)
    language = Column(String(16), nullable=False)
    label = Column(String(280), nullable=False)
    kind = Column(String(8), nullable=False)                  # session | always
    session_id = Column(String(36))
    target_id = Column(Integer)
    seq = Column(BigInteger, nullable=False, default=0)       # the agent's number of this slice
    start = Column(TIMESTAMP(timezone=True), nullable=False)
    end = Column(TIMESTAMP(timezone=True), nullable=False)
    seconds = Column(Float, nullable=False, default=0.0)
    samples = Column(Integer, nullable=False, default=0)
    interval_ms = Column(Float)                               # one sample stands for this much thread time
    tool = Column(String(40))
    truncated = Column(Boolean, nullable=False, default=False)
    notes = Column(JSONB)
    stacks = Column(JSONB, nullable=False)                    # {"root;caller;leaf": samples}
    ingested_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)
