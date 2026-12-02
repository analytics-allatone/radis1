"""v9.20.0 - endpoint protection: policies, rules, hash blocklist, exclusions, detections, per-agent state."""
from sqlalchemy import BigInteger, Boolean, Column, DateTime, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class EppPolicies(Base):
    """What the agents of some groups check and may do by themselves. One row is the default (every machine whose
    group has no policy of its own). mode: audit = report only, protect = act as `settings` says."""
    __tablename__ = "epp_policies"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(120), nullable=False, unique=True)
    description = Column(String(400))
    is_default = Column(Boolean, nullable=False, default=False)
    mode = Column(String(8), nullable=False, default="audit")
    settings = Column(JSONB, nullable=False, default=dict)
    group_ids = Column(JSONB, nullable=False, default=list)        # agent_groups.id this policy applies to
    version = Column(Integer, nullable=False, default=1)
    updated_by = Column(String(255))
    updated_at = Column(DateTime(timezone=True), server_default=func.now())
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class EppPolicyVersions(Base):
    """Every saved version of a policy: who changed it, what it was. Any version can be put back."""
    __tablename__ = "epp_policy_versions"
    __table_args__ = (UniqueConstraint("policy_id", "version", name="uq_epp_policy_version"),)

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    policy_id = Column(Integer, nullable=False, index=True)
    version = Column(Integer, nullable=False)
    mode = Column(String(8), nullable=False)
    settings = Column(JSONB, nullable=False, default=dict)
    group_ids = Column(JSONB, nullable=False, default=list)
    summary = Column(String(600))
    changed_by = Column(String(255))
    changed_at = Column(DateTime(timezone=True), server_default=func.now())


class EppRules(Base):
    """A scan rule: kind pattern (RADIS strings rule, JSON body, runs in every agent) or yara (YARA source)."""
    __tablename__ = "epp_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), nullable=False)
    kind = Column(String(8), nullable=False)
    severity = Column(Integer, nullable=False, default=4)
    body = Column(Text, nullable=False)
    enabled = Column(Boolean, nullable=False, default=True)
    builtin = Column(Boolean, nullable=False, default=False)
    source = Column(String(200))
    created_by = Column(String(255))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now())


class EppHashes(Base):
    """The hash blocklist: a file with this SHA-256 is a detection (and quarantined in Protect mode)."""
    __tablename__ = "epp_hashes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    sha256 = Column(String(64), nullable=False, unique=True)
    name = Column(String(255))
    source = Column(String(16), nullable=False, default="manual")      # manual | mitigate | import
    added_by = Column(String(255))
    added_at = Column(DateTime(timezone=True), server_default=func.now())


class EppExclusions(Base):
    """What the agents must not scan or act on. kind: path (folder prefix) | hash | process (name never killed)."""
    __tablename__ = "epp_exclusions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    kind = Column(String(8), nullable=False)
    value = Column(String(1024), nullable=False)
    policy_id = Column(Integer, index=True)                            # NULL = every policy
    reason = Column(String(500), nullable=False)
    added_by = Column(String(255))
    added_at = Column(DateTime(timezone=True), server_default=func.now())
    expires_at = Column(DateTime(timezone=True))


class EppDetections(Base):
    """One finding of an agent (event category `epp_detection`) plus its handling in the console."""
    __tablename__ = "epp_detections"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, index=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, server_default=func.now(), index=True)
    engine = Column(String(16), index=True)                # hash | pattern | yara | heuristic | ransomware
    rule_id = Column(String(64), index=True)
    rule_name = Column(String(255))
    severity = Column(String(16))
    score = Column(Integer)
    action = Column(String(24))                            # detected | quarantined | quarantine_failed | killed | isolated
    file_path = Column(String(2048))
    file_name = Column(String(512))
    file_sha256 = Column(String(64), index=True)
    process_name = Column(String(255))
    process_pid = Column(Integer)
    quarantine_id = Column(String(64))
    isolated = Column(Boolean)
    policy_version = Column(BigInteger)
    detail = Column(Text)
    # handling
    status = Column(String(16), nullable=False, server_default="new", index=True)   # new | investigating | resolved | false_positive
    owner = Column(String(255))
    note = Column(Text)
    handled_by = Column(String(255))
    handled_at = Column(DateTime(timezone=True))
    alerted = Column(Boolean, nullable=False, server_default="false")              # a security alert was raised for it


class EppAgentState(Base):
    """What each agent last reported about its protection (answer to epp_policy / epp_status)."""
    __tablename__ = "epp_agent_state"

    agent_name = Column(String(255), primary_key=True)
    policy_id = Column(Integer)
    sent_version = Column(BigInteger)
    applied_version = Column(BigInteger)
    applied_at = Column(DateTime(timezone=True))
    status = Column(JSONB, nullable=False, default=dict)
    last_error = Column(String(500))
    updated_at = Column(DateTime(timezone=True), server_default=func.now())
