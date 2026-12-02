"""Primary / DR monitoring (v9.1).

    db_replication_pairs    a "DR pair": the primary and the standby of one database, each a
                            monitored instance (agent + service of an attached credential),
                            with the lag thresholds the DB-REPLICATION-* rules use
    db_replication_samples  the normalised `replication` section of every DB health event
                            (role, health, lag, gap, apply state), one row per inspection —
                            the history behind the Replication page's chart and the rules
"""
from datetime import datetime, timezone

from sqlalchemy import Column, Integer, BigInteger, String, Float, Boolean, Text, TIMESTAMP, Index, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


def _now():
    return datetime.now(timezone.utc)


class DbReplicationPairs(Base):
    __tablename__ = "db_replication_pairs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    name = Column(String(160), nullable=False)
    engine = Column(String(16), nullable=False)                          # oracle | postgresql | mysql | mariadb
    primary_agent = Column(String(255), nullable=False)
    primary_service = Column(String(255), nullable=False)
    standby_agent = Column(String(255), nullable=False)
    standby_service = Column(String(255), nullable=False)
    lag_warn_s = Column(Float, nullable=False, default=60.0)
    lag_crit_s = Column(Float, nullable=False, default=300.0)
    enabled = Column(Boolean, nullable=False, default=True)
    notes = Column(Text)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())

    __table_args__ = (UniqueConstraint("name", name="uq_db_replication_pair_name"),)


class DbReplicationSamples(Base):
    __tablename__ = "db_replication_samples"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    timestamp = Column(TIMESTAMP(timezone=True), nullable=False)
    agent_name = Column(String(255), nullable=False)
    engine = Column(String(16))
    service_name = Column(String(255), nullable=False)
    role = Column(String(16))                                            # primary | standby | standalone | unknown
    health = Column(String(16))                                          # ok | warn | broken | unknown
    apply_lag_s = Column(Float)
    transport_lag_s = Column(Float)
    lag_bytes = Column(Float)
    gap = Column(Boolean)
    apply_running = Column(Boolean)
    transport_running = Column(Boolean)
    switchover_status = Column(String(64))
    errors = Column(JSONB)
    detail = Column(JSONB)                                               # mode + peers (engine specific)
    ingested_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)

    __table_args__ = (Index("ix_db_repl_samples_svc_ts", "agent_name", "service_name", "timestamp"),
                      Index("ix_db_repl_samples_ts", "timestamp"))
