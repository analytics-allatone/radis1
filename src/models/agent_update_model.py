"""Agent releases and one-click upgrades (v9.1).

AgentReleases      one row per agent build the server can hand out: the Linux
                   binary (src/binaries/linux_agent, registered automatically at
                   API start) and the Windows exes the admin uploads from the
                   build PC (src/binaries/releases/windows/<version>/). Exactly
                   one row per OS is `is_current`: that is what "Update
                   available" and the upgrade batches use.
AgentUpdateBatches one upgrade order: which agents (explicit list, groups or the
                   whole fleet, optionally one OS), which release per OS, how
                   many agents at a time, when to stop, an optional start time;
                   state + counters for the console.
AgentUpdateJobs    one row per agent per batch, driven by agent_updates/service.py:
                   queued → sent → downloading → installing → restarting →
                   verifying → done, or failed / rolled_back / offline / skipped /
                   cancelled. `steps` holds what the agent reported, `helper_log`
                   the apply.log tail it sent in its next status ping.
AgentDownloadTokens one-time tokens for GET /agent-releases/{id}/download: minted
                   per job, consumed on first use, short-lived.
"""
from __future__ import annotations

from sqlalchemy import (Column, Integer, BigInteger, String, Boolean, Text, TIMESTAMP, func, Index)
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class AgentReleases(Base):
    __tablename__ = "agent_releases"

    id = Column(Integer, primary_key=True, autoincrement=True)
    os = Column(String(16), nullable=False, index=True)                 # linux | windows
    version = Column(String(32), nullable=False)
    file_name = Column(String(255), nullable=False)                     # linux_agent | window_agent.exe
    path = Column(Text, nullable=False)                                 # absolute path on the server
    sha256 = Column(String(64), nullable=False)
    size = Column(BigInteger, nullable=False, default=0)
    min_from_version = Column(String(32))                               # optional: agents older than this must install by hand
    notes = Column(Text)
    source = Column(String(16), nullable=False, default="upload")       # bundled | upload
    uploaded_by = Column(String(255))
    uploaded_at = Column(TIMESTAMP(timezone=True), nullable=False, server_default=func.now())
    is_current = Column(Boolean, nullable=False, default=False)

    __table_args__ = (Index("ix_agent_releases_os_version", "os", "version", unique=True),)


class AgentUpdateBatches(Base):
    __tablename__ = "agent_update_batches"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), nullable=False)
    scope = Column(JSONB, nullable=False, default=dict)                 # {kind: agents|groups|all, agents: [...], group_ids: [...], os: linux|windows|null}
    releases = Column(JSONB, nullable=False, default=dict)              # {linux: release_id, windows: release_id}
    concurrency = Column(Integer, nullable=False, default=5)
    stop_after_failures = Column(Integer, nullable=False, default=3)
    start_at = Column(TIMESTAMP(timezone=True))                         # maintenance window: do not send before
    state = Column(String(16), nullable=False, default="queued", index=True)   # queued | running | paused | done | cancelled | stopped
    counts = Column(JSONB, nullable=False, default=dict)                # {total, done, failed, rolled_back, offline, skipped, active, queued}
    error = Column(Text)                                                # why it stopped (stop_after_failures)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, server_default=func.now())
    started_at = Column(TIMESTAMP(timezone=True))
    finished_at = Column(TIMESTAMP(timezone=True))


class AgentUpdateJobs(Base):
    __tablename__ = "agent_update_jobs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    batch_id = Column(Integer, nullable=False, index=True)
    agent_name = Column(String(200), nullable=False, index=True)
    os = Column(String(16))
    from_version = Column(String(32))
    to_version = Column(String(32))
    release_id = Column(Integer)
    state = Column(String(16), nullable=False, default="queued", index=True)
    steps = Column(JSONB, nullable=False, default=list)                 # [{t, step, detail}]
    error = Column(Text)
    helper_log = Column(Text)                                           # apply.log tail the agent sent after the restart
    attempts = Column(Integer, nullable=False, default=0)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, server_default=func.now())
    sent_at = Column(TIMESTAMP(timezone=True))
    started_at = Column(TIMESTAMP(timezone=True))
    finished_at = Column(TIMESTAMP(timezone=True))
    last_event_at = Column(TIMESTAMP(timezone=True))


class AgentDownloadTokens(Base):
    __tablename__ = "agent_download_tokens"

    id = Column(Integer, primary_key=True, autoincrement=True)
    token_hash = Column(String(64), nullable=False, unique=True)        # sha256 of the token
    release_id = Column(Integer, nullable=False)
    job_id = Column(Integer)
    agent_name = Column(String(200))
    expires_at = Column(TIMESTAMP(timezone=True), nullable=False)
    used_at = Column(TIMESTAMP(timezone=True))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, server_default=func.now())
