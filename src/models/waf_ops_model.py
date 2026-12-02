"""v9.13.0 - WAF gateway node operations: the console's own SSH identity, how each node is reached
over SSH, and the restarts asked for from the console."""
from sqlalchemy import BigInteger, Boolean, Column, Index, Integer, String, Text, TIMESTAMP
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql import func

from db.base import Base


class WafSshIdentity(Base):
    """The key pair the console signs in to gateway hosts with (one row). The private key is
    Fernet-encrypted, never returned by the API and never logged."""
    __tablename__ = "waf_ssh_identity"

    id = Column(Integer, primary_key=True, autoincrement=True)
    public_key = Column(Text, nullable=False)            # one OpenSSH line
    fingerprint = Column(String(80), nullable=False)     # SHA256:...
    private_enc = Column(Text, nullable=False)           # Fernet(OpenSSH private key)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())


class WafNodeAccess(Base):
    """How the console reaches one gateway host over SSH."""
    __tablename__ = "waf_node_access"

    id = Column(Integer, primary_key=True, autoincrement=True)
    gateway_id = Column(Integer, nullable=False, unique=True)
    host = Column(String(255), nullable=False)
    port = Column(Integer, nullable=False, default=22)
    username = Column(String(64), nullable=False)
    use_sudo = Column(Boolean, nullable=False, default=True)
    runtime = Column(String(8))                          # docker | podman (found by Test)
    container = Column(String(128), nullable=False, default="sentinel-waf")
    host_key = Column(Text)                              # the host's public key, stored at the first Test
    host_key_fp = Column(String(80))
    host_key_at = Column(TIMESTAMP(timezone=True))
    last_test_at = Column(TIMESTAMP(timezone=True))
    last_test_ok = Column(Boolean)
    last_test_error = Column(Text)
    ssh_key_id = Column(Integer)                         # v9.15.1: sign in with this stored key (ssh_keys.id); empty = the console's own key
    updated_by = Column(String(255))
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class WafNodeRestarts(Base):
    """One restart asked for from the console, with the route used and how it ended."""
    __tablename__ = "waf_node_restarts"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    gateway_id = Column(Integer, nullable=False)
    gateway_name = Column(String(120))
    route = Column(String(12), nullable=False)           # sync | cloud | ssh
    state = Column(String(12), nullable=False, default="sent")   # sent | back | not_back | failed | stopped | not_stopped
    action = Column(String(8))                           # v9.14: restart | stop | start (NULL = restart)
    hard = Column(Boolean)                               # v9.14: forced, without a clean shutdown
    actor = Column(String(255))
    acknowledged = Column(Boolean, nullable=False, default=False)
    last_healthy = Column(Boolean, nullable=False, default=False)   # it was the last healthy node of its group
    status_before = Column(String(16))
    error_before = Column(Text)                          # the node's last error before the restart (outage cause)
    detail = Column(JSONB)                               # {"command_id", "provider", "action", "output", ...}
    error = Column(Text)
    requested_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    back_at = Column(TIMESTAMP(timezone=True))

    __table_args__ = (Index("ix_waf_node_restarts_gw", "gateway_id", "requested_at"),)


class WafGatewayUpdateJobs(Base):
    """v9.15.0 - gateway nodes updated from the console, one after the other."""
    __tablename__ = "waf_gateway_update_jobs"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    state = Column(String(12), nullable=False, default="running")   # running | done | failed | stopped | interrupted
    actor = Column(String(255))
    target_version = Column(String(32))
    allow_last = Column(Boolean, nullable=False, default=False)     # may update the last healthy node of a group
    stop_requested = Column(Boolean, nullable=False, default=False)
    nodes = Column(JSONB, nullable=False)                           # [{id, name, state, from, to, message, log, started_at, ended_at}] in order
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    heartbeat_at = Column(TIMESTAMP(timezone=True))                 # written while the job runs: another server process sees it is alive
    ended_at = Column(TIMESTAMP(timezone=True))
