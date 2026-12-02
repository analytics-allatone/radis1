from datetime import datetime, timezone

from sqlalchemy import (Column, Integer, BigInteger, String, Boolean, Float, DateTime, Text,
                        ForeignKey, func, UniqueConstraint)
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class NetworkDevices(Base):
    """A router/switch monitored over SNMP (metrics) and optionally SSH
    (configuration backup). Credentials are Fernet-encrypted at rest."""
    __tablename__ = "network_devices"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    name = Column(String(128), nullable=False)
    host = Column(String(128), nullable=False, unique=True)
    vendor = Column(String(32), nullable=False, default="cisco_ios")  # cisco_ios | cisco_nxos | juniper | arista | mikrotik | fortigate | generic
    role = Column(String(32), nullable=True)                           # core | edge | access | wan
    site = Column(String(128), nullable=True)
    lat = Column(String(32), nullable=True)
    lng = Column(String(32), nullable=True)

    # SNMP
    snmp_version = Column(String(8), nullable=False, default="2c")     # 2c | 3
    snmp_port = Column(Integer, nullable=False, default=161)
    snmp_community_enc = Column(Text, nullable=True)                   # v2c community (encrypted)
    snmp_user = Column(String(64), nullable=True)                      # v3
    snmp_auth_key_enc = Column(Text, nullable=True)
    snmp_priv_key_enc = Column(Text, nullable=True)
    snmp_auth_proto = Column(String(16), nullable=True, default="sha") # sha | md5
    snmp_priv_proto = Column(String(16), nullable=True, default="aes") # aes | des

    # SSH (config backup)
    ssh_enabled = Column(Boolean, nullable=False, default=False)
    ssh_port = Column(Integer, nullable=False, default=22)
    ssh_user = Column(String(64), nullable=True)
    ssh_password_enc = Column(Text, nullable=True)

    enabled = Column(Boolean, nullable=False, default=True)
    status = Column(String(16), nullable=False, default="unknown")     # up | down | degraded | unknown
    last_polled = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(String(255), nullable=True)
    sys_descr = Column(Text, nullable=True)
    sys_name = Column(String(128), nullable=True)
    uptime_seconds = Column(BigInteger, nullable=True)
    created_by = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class DeviceMetrics(Base):
    """One poll sample per device: CPU/memory plus per-interface counters
    turned into rates by the poller (it keeps the previous sample)."""
    __tablename__ = "device_metrics"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("network_devices.id", ondelete="CASCADE"), nullable=False, index=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc), index=True)
    reachable = Column(Boolean, nullable=False, default=True)
    latency_ms = Column(Float, nullable=True)
    cpu_percent = Column(Float, nullable=True)
    memory_percent = Column(Float, nullable=True)
    uptime_seconds = Column(BigInteger, nullable=True)
    if_up = Column(Integer, nullable=True)
    if_down = Column(Integer, nullable=True)
    # [{"index","name","oper","speed_bps","in_bps","out_bps","in_errors_s","out_errors_s","in_discards_s"}]
    interfaces = Column(JSONB, nullable=True)


class DeviceConfigs(Base):
    """Configuration snapshots. A new row is stored only when the config hash
    changes, so the table is the change history and diffs come free."""
    __tablename__ = "device_configs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("network_devices.id", ondelete="CASCADE"), nullable=False, index=True)
    taken_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc), index=True)
    sha256 = Column(String(64), nullable=False)
    size_bytes = Column(Integer, nullable=False, default=0)
    config_text = Column(Text, nullable=False)
    trigger = Column(String(16), nullable=False, default="scheduled")  # scheduled | manual
    taken_by = Column(String(255), nullable=True)

    __table_args__ = (UniqueConstraint("device_id", "sha256", name="uq_device_config_hash"),)
