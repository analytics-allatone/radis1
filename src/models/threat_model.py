"""Threat intelligence (v9.1): sources, the local indicator database, lookup cache,
indicator × event hits, the automatic-blocking policy, what it blocked, custom
rules and the allow list.

Hypertable-friendly: TimescaleDB drops the id primary key of hypertables, so
nothing here relies on id uniqueness for the high-volume tables (threat_hits);
indicators are addressed by (type, value, source).
"""
from datetime import datetime, timezone

from sqlalchemy import (Column, Integer, BigInteger, String, Boolean, Text,
                        TIMESTAMP, func, Index)
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


def _now():
    return datetime.now(timezone.utc)


class ThreatSources(Base):
    """One configured source: Google Threat Intelligence (kind gti), Google Safe
    Browsing (safe_browsing) or a free public feed (feed). API keys live in
    `credentials_enc` (Fernet, CRED_ENC_KEY) and are never returned."""
    __tablename__ = "threat_sources"

    id = Column(Integer, primary_key=True, autoincrement=True)
    kind = Column(String(16), nullable=False, index=True)        # gti | safe_browsing | feed
    source_id = Column(String(32), nullable=False, unique=True)  # gti | gsb | urlhaus | feodo | …  (≤9 chars for feeds)
    name = Column(String(120), nullable=False)
    url = Column(String(1024))                                   # feed download URL / API base
    config = Column(JSONB, nullable=False, default=dict)         # {rate_per_minute, rate_per_day, cache_ttl_*, ioc_stream, …}
    credentials_enc = Column(Text)                               # {"api_key": …} encrypted; never returned
    credential_hint = Column(String(16))                         # "…1a2b"
    enabled = Column(Boolean, nullable=False, default=True)
    schedule_minutes = Column(Integer, nullable=False, default=60)   # feeds / IoC stream poll
    last_run = Column(TIMESTAMP(timezone=True))
    last_ok = Column(TIMESTAMP(timezone=True))
    last_error = Column(Text)
    last_test_at = Column(TIMESTAMP(timezone=True))
    last_test_ok = Column(Boolean)
    indicators_count = Column(Integer, nullable=False, default=0)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class ThreatIndicators(Base):
    """The threat database: one row per (type, value, source). The same value from
    several sources gives several rows; `verdict_for` merges them (worst wins,
    allow list overrides everything)."""
    __tablename__ = "threat_indicators"
    __table_args__ = (Index("ix_threat_indicators_type_value", "type", "value"),
                      Index("ix_threat_indicators_source", "source"),
                      Index("ix_threat_indicators_expires", "expires_at"))

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    type = Column(String(8), nullable=False)                     # ip | cidr | domain | url | sha256 | md5 | path
    value = Column(String(2048), nullable=False)                 # canonical (lower-case, no trailing dot, cidr normalised)
    source = Column(String(32), nullable=False)                  # source_id of threat_sources, or manual
    verdict = Column(String(12), nullable=False, default="unknown")   # malicious | suspicious | clean | unknown
    score = Column(Integer, nullable=False, default=0)           # 0-100
    categories = Column(JSONB, nullable=False, default=list)     # ["c2", "malware_download", …]
    tags = Column(JSONB, nullable=False, default=list)
    malware_family = Column(String(255))
    note = Column(Text)                                          # manual indicators: the analyst's note
    first_seen = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)
    last_seen = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)
    expires_at = Column(TIMESTAMP(timezone=True))                # None = never (manual)
    raw = Column(JSONB, nullable=False, default=dict)            # the source's own view (trimmed)
    created_by = Column(String(255))


class ThreatLookups(Base):
    """Cache of on-demand GTI / Safe Browsing lookups with a TTL by verdict, so a
    busy indicator is asked once, not on every event."""
    __tablename__ = "threat_lookups"
    __table_args__ = (Index("ix_threat_lookups_key", "type", "value", "source"),)

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    type = Column(String(8), nullable=False)
    value = Column(String(2048), nullable=False)
    source = Column(String(32), nullable=False)                  # gti | gsb
    verdict = Column(String(12), nullable=False, default="unknown")
    score = Column(Integer, nullable=False, default=0)
    categories = Column(JSONB, nullable=False, default=list)
    malware_family = Column(String(255))
    raw = Column(JSONB, nullable=False, default=dict)
    error = Column(Text)                                         # quota / HTTP error — negative cache
    looked_up_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)
    expires_at = Column(TIMESTAMP(timezone=True), nullable=False, index=True)


class ThreatHits(Base):
    """An indicator (or a custom rule) matched an event: where, what, and what was
    done about it. One row per match; hypertable-friendly (no reliance on id)."""
    __tablename__ = "threat_hits"
    __table_args__ = (Index("ix_threat_hits_indicator", "indicator_type", "indicator_value"),
                      Index("ix_threat_hits_rule", "rule_id"))

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    timestamp = Column(TIMESTAMP(timezone=True), nullable=False, default=_now, index=True)
    kind = Column(String(12), nullable=False, default="indicator")   # indicator | rule
    indicator_type = Column(String(8))
    indicator_value = Column(String(2048))
    source = Column(String(32))                                  # which source's verdict
    verdict = Column(String(12))
    score = Column(Integer)
    rule_id = Column(Integer)                                    # custom rule (kind=rule)
    rule_name = Column(String(255))
    event_type = Column(String(16))                              # network | process | file | auth | waf | firewall | email | dns
    event_ref = Column(String(64))                               # table:id when known
    agent_name = Column(String(255), index=True)
    site = Column(String(255))                                   # WAF hostname / mailbox
    entity = Column(String(512))                                 # what matched (ip, hash, "user@ip")
    action = Column(String(32), nullable=False, default="seen")  # seen | alert | blocked | dry_run | kill | tag | error
    action_detail = Column(Text)
    event = Column(JSONB, nullable=False, default=dict)          # the trimmed event for the drill-down


class ThreatPolicy(Base):
    """One row (id=1): automatic blocking from the threat database."""
    __tablename__ = "threat_policy"

    id = Column(Integer, primary_key=True, default=1)
    enabled = Column(Boolean, nullable=False, default=False)
    dry_run = Column(Boolean, nullable=False, default=True)      # alert only, never block
    block_malicious = Column(Boolean, nullable=False, default=True)
    block_suspicious = Column(Boolean, nullable=False, default=False)
    min_score = Column(Integer, nullable=False, default=70)      # indicator score threshold
    types = Column(JSONB, nullable=False, default=lambda: ["ip", "cidr", "domain", "url", "sha256"])
    scope_waf = Column(Boolean, nullable=False, default=True)    # WAF gateways / site deny lists
    scope_endpoints = Column(Boolean, nullable=False, default=True)
    endpoint_direction = Column(String(8), nullable=False, default="both")   # inbound | outbound | both
    scope_email = Column(Boolean, nullable=False, default=True)
    sources = Column(JSONB, nullable=False, default=list)        # [] = every source
    exceptions = Column(JSONB, nullable=False, default=list)     # ["10.0.0.0/8", "example.com", "<sha256>"] never blocked
    unblock_on_clean = Column(Boolean, nullable=False, default=True)
    raise_alerts = Column(Boolean, nullable=False, default=True)
    updated_by = Column(String(255))
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class ThreatBlocks(Base):
    """What automatic blocking (or a custom rule) put on a block list, so it can be
    lifted again when the indicator ages out or turns clean — unless an admin kept it."""
    __tablename__ = "threat_blocks"
    __table_args__ = (Index("ix_threat_blocks_indicator", "indicator_type", "indicator_value"),)

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    indicator_type = Column(String(8), nullable=False)
    indicator_value = Column(String(2048), nullable=False)
    source = Column(String(32), nullable=False)                  # threat source id, or rule:<id>
    verdict = Column(String(12))
    score = Column(Integer)
    reason = Column(Text)
    target = Column(String(16), nullable=False)                  # blocklist | software | email | waf
    target_ref = Column(String(64))                              # software rule id / email entry id
    active = Column(Boolean, nullable=False, default=True, index=True)
    kept_by_admin = Column(Boolean, nullable=False, default=False)
    kept_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)
    released_at = Column(TIMESTAMP(timezone=True))
    release_reason = Column(Text)


class ThreatAllowList(Base):
    """Indicators that are never flagged or blocked whatever the feeds say."""
    __tablename__ = "threat_allowlist"

    id = Column(Integer, primary_key=True, autoincrement=True)
    type = Column(String(8), nullable=False)                     # ip | cidr | domain | url | sha256 | md5 | path
    value = Column(String(2048), nullable=False)
    note = Column(Text)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)


class ThreatRules(Base):
    """A custom policy: conditions over event fields → actions (v9.1 §3)."""
    __tablename__ = "threat_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(255), nullable=False)
    description = Column(Text)
    event_type = Column(String(16), nullable=False)              # network | process | file | auth | waf | firewall | email | dns
    conditions = Column(JSONB, nullable=False, default=dict)     # {"op": "and", "items": [{"field","op","value"}, …]}
    window = Column(JSONB)                                       # {"minutes": 5, "count": 20, "group_by": "auth_source_ip"} or null
    actions = Column(JSONB, nullable=False, default=list)        # [{"type": "block_ip", …}, {"type": "alert", …}]
    priority = Column(Integer, nullable=False, default=100)      # lower runs first
    enabled = Column(Boolean, nullable=False, default=True)
    dry_run = Column(Boolean, nullable=False, default=True)
    scope = Column(JSONB, nullable=False, default=dict)          # {"agents": [], "groups": [], "sites": []}  empty = everything
    hits = Column(BigInteger, nullable=False, default=0)
    last_hit_at = Column(TIMESTAMP(timezone=True))
    last_error = Column(Text)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)
    updated_by = Column(String(255))
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())
