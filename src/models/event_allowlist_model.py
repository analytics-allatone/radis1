"""Events allowlist / suppression (v9.3).

An entry says "this activity is known-good": its matchers (AND) describe the
events or detections it covers, its scope the agents it applies to, and its
action what happens to what it matches:

  drop  the event (or, for an entry with a rule matcher, the detection) is not
        stored; only the entry's counters grow
  mute  the event is stored, never raises an alert or a notification, and any
        detection it produces is stored muted (hidden from Events unless
        "Show muted" is on)

Counters are written in batches by allowlist/service.py (hits are accumulated
in memory and flushed every few seconds), never once per event. Hourly buckets
in event_allowlist_hits feed hits_24h, the sparkline and the 7-day figures;
rows older than 8 days are pruned. Neither table is a hypertable.
"""
from datetime import datetime, timezone

from sqlalchemy import Column, Integer, BigInteger, String, Boolean, Text, TIMESTAMP, func, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


def _now():
    return datetime.now(timezone.utc)


class EventAllowlist(Base):
    """One allowlist entry (kind `allowlist`) or one per-rule exception
    ("Disable this rule on…", kind `rule_disable`: matchers hold only `rule`)."""
    __tablename__ = "event_allowlist"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(255), nullable=False)
    reason = Column(Text)                                         # why this is known-good (required in the console)
    owner = Column(String(255))                                   # team / person accountable for the exception
    kind = Column(String(16), nullable=False, default="allowlist")   # allowlist | rule_disable
    action = Column(String(8), nullable=False, default="mute")    # drop | mute
    enabled = Column(Boolean, nullable=False, default=True)
    expires_at = Column(TIMESTAMP(timezone=True))                 # null = no expiry
    scope = Column(String(8), nullable=False, default="all")      # all | groups | sites | agents
    scope_groups = Column(JSONB, nullable=False, default=list)    # agent group names
    scope_sites = Column(JSONB, nullable=False, default=list)     # asset locations (Compliance → Assets "location")
    scope_agents = Column(JSONB, nullable=False, default=list)    # agent names
    # {"rule": [...], "category": [...], "severity_max": 3, "process": [...], "image": [...], "sha256": [...],
    #  "parent": [...], "cmdline": {"op": "contains"|"regex", "value": "..."}, "user": [...], "dst_ip": [...],
    #  "dst_port": [...], "src_ip": [...], "file_path": [...], "registry_key": [...],
    #  "raw": [{"field": "...", "op": "...", "value": ...}]}
    matchers = Column(JSONB, nullable=False, default=dict)
    hits_total = Column(BigInteger, nullable=False, default=0)
    hits_24h = Column(BigInteger, nullable=False, default=0)
    last_hit_at = Column(TIMESTAMP(timezone=True))
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)
    updated_by = Column(String(255))
    updated_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)


class EventAllowlistHits(Base):
    """Matches per entry per UTC hour (drop + mute together)."""
    __tablename__ = "event_allowlist_hits"
    __table_args__ = (UniqueConstraint("entry_id", "hour", name="uq_event_allowlist_hits_entry_hour"),)

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    entry_id = Column(Integer, nullable=False, index=True)
    hour = Column(TIMESTAMP(timezone=True), nullable=False, index=True)
    count = Column(BigInteger, nullable=False, default=0)
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())
