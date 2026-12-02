"""Identity monitoring (v9.1.1): Active Directory, Linux PAM and Microsoft Entra ID.

AdEvents           normalised Security-log events from the domain controllers' agents (`ad_event`
                   on the wire): account / group / kerberos / object / policy / dc categories with
                   subject, target, source IP and the named EventData under `detail`. Hypertable.
AdInventory        one row per directory snapshot an agent sent (`ad_inventory`): the summary
                   (counts, FSMO, policy, replication, dcdiag, krbtgt, GPOs …) and the diff against
                   the previous snapshot of the same domain (privileged-group changes, new findings).
AdObjectsSnapshot  the objects with findings of one inventory: users, computers, privileged groups
                   (with members), DCs, trusts, GPOs — what the drill-downs and the report read.
PamEvents          normalised PAM events from the Linux agents (`pam_event`): pam_auth / pam_session /
                   sudo / su / passwd / account / config with the facility in detail.service. Hypertable.
PamInventory       one row per PAM snapshot (`pam_inventory`): config findings and hashes, account
                   facts (never a hash), sudoers, authorized_keys per user, wtmp / btmp / lastlog view,
                   faillock counters, and the diff against the host's previous snapshot.
EntraConnectors    Microsoft Graph app registrations (tenant id in config, client secret Fernet-
                   encrypted in credentials_enc — never returned, never logged).
EntraSignins       sign-in logs synced from Graph (unique per connector + Graph id). Hypertable.
EntraAudit         directory audit logs (unique per connector + Graph id). Hypertable.
EntraInventory     one row per sync: directory roles and members, risky users, risk detections,
                   conditional-access policies, with the diff against the previous sync.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (Column, Integer, BigInteger, String, Boolean, Text, TIMESTAMP, func,
                        UniqueConstraint, Index)
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


def _now():
    return datetime.now(timezone.utc)


class AdEvents(Base):
    __tablename__ = "ad_events"
    __table_args__ = (Index("ix_ad_events_domain_ts", "domain", "timestamp"),
                      Index("ix_ad_events_target_ts", "target_user", "timestamp"),
                      Index("ix_ad_events_cat_ts", "identity_category", "timestamp"))

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, index=True)
    agent_ip = Column(String(64))
    timestamp = Column(TIMESTAMP(timezone=True), nullable=False, index=True)
    event_id = Column(Integer, nullable=False)
    identity_category = Column(String(16), nullable=False)        # account | group | kerberos | object | policy | dc
    action = Column(String(64), nullable=False)
    outcome = Column(String(16), nullable=False, default="success")
    severity = Column(String(16), nullable=False, default="info")
    description = Column(Text)
    record_number = Column(BigInteger)
    computer = Column(String(255))                                 # the DC that logged it
    domain = Column(String(255))
    subject_user = Column(String(255))
    subject_sid = Column(String(128))
    subject_domain = Column(String(255))
    target_user = Column(String(512))
    target_sid = Column(String(128))
    target_domain = Column(String(255))
    target_group = Column(String(255))
    target_object = Column(Text)
    source_ip = Column(String(64))
    privileged = Column(Boolean)
    detail = Column(JSONB, nullable=False, default=dict)
    ingested_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)


class AdInventory(Base):
    __tablename__ = "ad_inventory"
    __table_args__ = (Index("ix_ad_inventory_domain_taken", "domain", "taken_at"),)

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, index=True)
    domain = Column(String(255), index=True)
    role = Column(String(32))                                      # dc | member_rsat | member_no_rsat
    collected_on = Column(String(255))
    taken_at = Column(TIMESTAMP(timezone=True), nullable=False)
    source = Column(String(32))                                    # ActiveDirectory | ADSI
    summary = Column(JSONB, nullable=False, default=dict)
    errors = Column(JSONB, nullable=False, default=dict)
    diff = Column(JSONB, nullable=False, default=dict)             # vs the previous inventory of the domain
    objects_count = Column(Integer, nullable=False, default=0)
    duration_ms = Column(Integer)
    agent_version = Column(String(32))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())


class AdObjectsSnapshot(Base):
    __tablename__ = "ad_objects_snapshot"
    __table_args__ = (Index("ix_ad_objects_inv_kind", "inventory_id", "kind"),
                      Index("ix_ad_objects_domain_name", "domain", "kind", "name"))

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    inventory_id = Column(BigInteger, nullable=False)
    domain = Column(String(255))
    kind = Column(String(16), nullable=False)                      # user | computer | group | dc | trust | gpo
    name = Column(String(512))
    sid = Column(String(128))
    guid = Column(String(64))
    attributes = Column(JSONB, nullable=False, default=dict)
    findings = Column(JSONB, nullable=False, default=list)
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())


class PamEvents(Base):
    __tablename__ = "pam_events"
    __table_args__ = (Index("ix_pam_events_agent_ts", "agent_name", "timestamp"),
                      Index("ix_pam_events_cat_ts", "identity_category", "timestamp"),
                      Index("ix_pam_events_user_ts", "target_user", "timestamp"))

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False)
    agent_ip = Column(String(64))
    timestamp = Column(TIMESTAMP(timezone=True), nullable=False, index=True)
    identity_category = Column(String(16), nullable=False)        # pam_auth | pam_session | sudo | su | passwd | account | config
    action = Column(String(64), nullable=False)
    outcome = Column(String(16), nullable=False, default="success")
    severity = Column(String(16), nullable=False, default="info")
    computer = Column(String(255))
    service = Column(String(64))                                   # the PAM facility: sshd, sudo, su, cron, gdm-password, polkit-1 …
    subject_user = Column(String(255))
    target_user = Column(String(255))
    target_group = Column(String(255))
    target_object = Column(Text)
    source_ip = Column(String(64))
    process_name = Column(String(128))
    process_pid = Column(Integer)
    detail = Column(JSONB, nullable=False, default=dict)
    ingested_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)


class PamInventory(Base):
    __tablename__ = "pam_inventory"
    __table_args__ = (Index("ix_pam_inventory_agent_taken", "agent_name", "taken_at"),)

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, index=True)
    host = Column(String(255))
    taken_at = Column(TIMESTAMP(timezone=True), nullable=False)
    os = Column(String(255))
    summary = Column(JSONB, nullable=False, default=dict)
    findings = Column(JSONB, nullable=False, default=list)
    facts = Column(JSONB, nullable=False, default=dict)            # /etc/passwd + shadow facts, never a hash
    sudoers = Column(JSONB, nullable=False, default=dict)
    ssh_keys = Column(JSONB, nullable=False, default=dict)
    logins = Column(JSONB, nullable=False, default=dict)           # last / lastb / lastlog
    faillock = Column(JSONB, nullable=False, default=dict)
    config_hashes = Column(JSONB, nullable=False, default=dict)
    config_errors = Column(JSONB, nullable=False, default=dict)
    diff = Column(JSONB, nullable=False, default=dict)             # vs the host's previous inventory
    agent_version = Column(String(32))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())


class EntraConnectors(Base):
    __tablename__ = "entra_connectors"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    name = Column(String(120), nullable=False, unique=True)
    tenant_id = Column(String(128), nullable=False)
    tenant_domain = Column(String(255))                            # verified domain reported by Graph (organization)
    config = Column(JSONB, nullable=False, default=dict)           # sync_minutes, signin_hours, graph_url, login_url
    credentials_enc = Column(Text)                                 # Fernet(JSON {client_id, client_secret}) — never returned
    credential_hint = Column(String(32))
    enabled = Column(Boolean, nullable=False, default=True)
    last_test = Column(TIMESTAMP(timezone=True))
    last_test_ok = Column(Boolean)
    last_test_detail = Column(JSONB)                               # permissions that answered / failed
    last_sync = Column(TIMESTAMP(timezone=True))
    last_sync_count = Column(Integer, nullable=False, default=0)
    error = Column(Text)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class EntraSignins(Base):
    __tablename__ = "entra_signins"
    __table_args__ = (UniqueConstraint("connector_id", "graph_id", "ts", name="uq_entra_signins"),
                      Index("ix_entra_signins_upn_ts", "user_principal_name", "ts"))

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    connector_id = Column(Integer, nullable=False, index=True)
    graph_id = Column(String(64), nullable=False)
    ts = Column(TIMESTAMP(timezone=True), nullable=False, index=True)
    user_principal_name = Column(String(255))
    user_display_name = Column(String(255))
    user_id = Column(String(64))
    app = Column(String(255))
    client_app = Column(String(64))                                # Browser, Mobile Apps and Desktop clients, IMAP, SMTP, Exchange ActiveSync …
    ip = Column(String(64))
    city = Column(String(128))
    country = Column(String(16))
    status_code = Column(Integer)
    failure_reason = Column(Text)
    success = Column(Boolean, nullable=False, default=True)
    interactive = Column(Boolean)
    risk_level = Column(String(16))                                # riskLevelDuringSignIn: none | low | medium | high | hidden
    risk_state = Column(String(32))
    risk_events = Column(JSONB, nullable=False, default=list)      # riskEventTypes_v2
    conditional_access = Column(String(32))
    legacy_auth = Column(Boolean, nullable=False, default=False)
    raw = Column(JSONB, nullable=False, default=dict)
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())


class EntraAudit(Base):
    __tablename__ = "entra_audit"
    __table_args__ = (UniqueConstraint("connector_id", "graph_id", "ts", name="uq_entra_audit"),)

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    connector_id = Column(Integer, nullable=False, index=True)
    graph_id = Column(String(64), nullable=False)
    ts = Column(TIMESTAMP(timezone=True), nullable=False, index=True)
    activity = Column(String(255))
    category = Column(String(64))
    result = Column(String(32))
    initiated_by = Column(String(255))
    targets = Column(JSONB, nullable=False, default=list)
    service = Column(String(64))
    raw = Column(JSONB, nullable=False, default=dict)
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())


class EntraInventory(Base):
    __tablename__ = "entra_inventory"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    connector_id = Column(Integer, nullable=False, index=True)
    taken_at = Column(TIMESTAMP(timezone=True), nullable=False)
    summary = Column(JSONB, nullable=False, default=dict)
    roles = Column(JSONB, nullable=False, default=list)            # [{id, name, template, members: [{upn, name, id, mfa?}], eligible: [...]}]
    risky_users = Column(JSONB, nullable=False, default=list)
    risk_detections = Column(JSONB, nullable=False, default=list)
    ca_policies = Column(JSONB, nullable=False, default=list)
    errors = Column(JSONB, nullable=False, default=dict)
    diff = Column(JSONB, nullable=False, default=dict)
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
