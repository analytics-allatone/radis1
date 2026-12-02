"""Antivirus integrations (v9.1): connectors, synced detections, host mapping
and the per-connector result of every indicator RADIS pushed.

AvConnectors   one row per vendor connection (Microsoft Defender local via the
               agents, Defender for Endpoint, CrowdStrike Falcon, Trend Vision
               One, Sophos Central, Kaspersky Security Center, ESET PROTECT).
               Credentials are a Fernet-encrypted JSON object (CRED_ENC_KEY),
               never returned by the API and never logged.
AvDetections   detections synced from the vendors (unique per connector +
               vendor id); they raise the SOC alert AV-DETECTION (dedup per
               host/hash) and are listed on the Integrations and agent pages.
AvHostMap      manual mapping of an AV host to a RADIS-Agent, used when the
               automatic match (hostname / MAC / agent id) is wrong or missing.
AvPushResults  what happened when a block (hash / ip / domain / url) was pushed
               to a connector: ok, the vendor's reference (needed to remove it
               again), the error — shown on the Blocking dashboard.
"""
from __future__ import annotations

from sqlalchemy import (Column, Integer, BigInteger, String, Boolean, Text, TIMESTAMP, func,
                        UniqueConstraint, Index)
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class AvConnectors(Base):
    __tablename__ = "av_connectors"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    vendor = Column(String(32), nullable=False)                       # defender_local | mde | crowdstrike | trendmicro | sophos | kaspersky | eset
    name = Column(String(120), nullable=False, unique=True)
    config = Column(JSONB, nullable=False, default=dict)              # non-secret options (base_url, region, push_blocks, sync_minutes …)
    credentials_enc = Column(Text)                                    # Fernet(JSON) — never returned
    credential_hint = Column(String(32))
    enabled = Column(Boolean, nullable=False, default=True)
    last_test = Column(TIMESTAMP(timezone=True))
    last_test_ok = Column(Boolean)
    last_sync = Column(TIMESTAMP(timezone=True))
    last_sync_count = Column(Integer, nullable=False, default=0)      # detections upserted in the last sync
    error = Column(Text)                                              # last test / sync error (vendor text, no secrets)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class AvDetections(Base):
    __tablename__ = "av_detections"
    __table_args__ = (UniqueConstraint("connector_id", "vendor_id", name="uq_av_detections_connector_vendor_id"),
                      Index("ix_av_detections_ts", "ts"), Index("ix_av_detections_host", "host"))

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    connector_id = Column(Integer, nullable=False, index=True)
    vendor = Column(String(32), nullable=False)
    vendor_id = Column(String(255), nullable=False)                   # the vendor's own detection / alert id
    host = Column(String(255))                                        # hostname as the vendor reports it
    host_id = Column(String(255))                                     # the vendor's host / device / machine id
    agent_name = Column(String(255), index=True)                      # matched RADIS-Agent (hostname / MAC / manual map)
    user = Column(String(255))
    file = Column(Text)
    hash = Column(String(64), index=True)                             # sha256 when the vendor gives one
    hash_sha1 = Column(String(40))
    threat = Column(String(255))
    severity = Column(Integer, nullable=False, default=3)             # 1 info … 5 critical (RADIS scale)
    action = Column(String(64))                                       # what the AV did: quarantined, blocked, detected, cleaned …
    status = Column(String(32))                                       # vendor status: new / in_progress / resolved …
    ts = Column(TIMESTAMP(timezone=True), nullable=False)
    raw = Column(JSONB, nullable=False, default=dict)                 # the vendor's record (trimmed)
    alerted = Column(Boolean, nullable=False, default=False)
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())


class AvHostMap(Base):
    __tablename__ = "av_host_map"
    __table_args__ = (UniqueConstraint("connector_id", "av_host_id", name="uq_av_host_map"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    connector_id = Column(Integer, nullable=False, index=True)
    av_host_id = Column(String(255), nullable=False)                  # the vendor's host id
    av_hostname = Column(String(255))
    agent_name = Column(String(255), nullable=False)                  # RADIS-Agent
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())


class AvPushResults(Base):
    __tablename__ = "av_push_results"
    __table_args__ = (UniqueConstraint("connector_id", "kind", "value", name="uq_av_push_results"),)

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    connector_id = Column(Integer, nullable=False, index=True)
    kind = Column(String(16), nullable=False)                         # hash | ip | domain | url
    value = Column(String(2048), nullable=False)
    active = Column(Boolean, nullable=False, default=True)            # False once RADIS asked the vendor to remove it
    ok = Column(Boolean)                                              # last push / removal succeeded
    error = Column(Text)
    vendor_ref = Column(String(255))                                  # the vendor's indicator id (used to delete it)
    note = Column(Text)
    pushed_at = Column(TIMESTAMP(timezone=True))
    removed_at = Column(TIMESTAMP(timezone=True))
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())
