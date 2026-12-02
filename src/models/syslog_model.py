from datetime import datetime, timezone

from sqlalchemy import Column, Integer, BigInteger, String, Boolean, DateTime, Text, func
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class SyslogSources(Base):
    """A device allowed to send syslog. Unknown senders are auto-registered as
    `pending` so an admin can approve (enable) or ignore them."""
    __tablename__ = "syslog_sources"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    name = Column(String(128), nullable=False)
    vendor = Column(String(32), nullable=False, index=True)        # cisco_asa | cisco_ftd | paloalto | fortigate | checkpoint | sonicwall | generic
    ip = Column(String(64), nullable=False, unique=True, index=True)
    site = Column(String(128), nullable=True)
    # where the device sits, so the map can draw it even for private addresses
    lat = Column(String(32), nullable=True)
    lng = Column(String(32), nullable=True)
    enabled = Column(Boolean, nullable=False, default=True)
    status = Column(String(16), nullable=False, default="pending")  # pending | active | silent
    last_seen = Column(DateTime(timezone=True), nullable=True)
    events_total = Column(BigInteger, nullable=False, default=0)
    parse_errors = Column(BigInteger, nullable=False, default=0)
    notes = Column(Text, nullable=True)
    # IANA zone the device writes its (zone-less RFC 3164) timestamps in, e.g. "Asia/Kolkata";
    # empty = inferred per line (see syslog_ingest.parsers._parse_3164_ts)
    timezone = Column(String(64), nullable=True)
    rejected = Column(BigInteger, nullable=False, default=0)        # lines the database refused (after cleaning)
    created_by = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class FirewallEvents(Base):
    """Normalised firewall/syslog event. Every vendor parser maps into these
    columns; what it could not map stays in `fields` and `raw`."""
    __tablename__ = "firewall_events"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    received_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    source_ip = Column(String(64), nullable=False, index=True)      # the device that sent it
    device_name = Column(String(128), nullable=True)
    vendor = Column(String(32), nullable=False, index=True)
    facility = Column(Integer, nullable=True)
    severity = Column(Integer, nullable=True)                        # syslog severity 0-7
    event_type = Column(String(32), nullable=False, index=True)      # traffic | threat | deny | auth | vpn | system | raw
    action = Column(String(16), nullable=True, index=True)           # allow | deny | drop | reset | alert | login | logout
    direction = Column(String(16), nullable=True)                    # inbound | outbound | internal | unknown
    protocol = Column(String(16), nullable=True)
    src_ip = Column(String(64), nullable=True, index=True)
    src_port = Column(Integer, nullable=True)
    dst_ip = Column(String(64), nullable=True, index=True)
    dst_port = Column(Integer, nullable=True)
    nat_src_ip = Column(String(64), nullable=True)
    nat_dst_ip = Column(String(64), nullable=True)
    src_zone = Column(String(64), nullable=True)
    dst_zone = Column(String(64), nullable=True)
    rule = Column(String(128), nullable=True)
    app = Column(String(64), nullable=True)
    user_name = Column(String(128), nullable=True)
    bytes_sent = Column(BigInteger, nullable=True)
    bytes_recv = Column(BigInteger, nullable=True)
    threat = Column(String(255), nullable=True)                      # signature / category when event_type = threat
    threat_severity = Column(String(16), nullable=True)
    message_id = Column(String(32), nullable=True)                   # e.g. ASA-6-302013, PAN TRAFFIC, Forti logid
    fields = Column(JSONB, nullable=True)
    raw = Column(Text, nullable=True)
