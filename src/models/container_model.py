"""v9.4 containers: Docker / Podman / containerd / CRI-O on agents, and the Kubernetes node agent.

  container_hosts        one row per agent that runs a container runtime (or is a Kubernetes node agent):
                         runtimes found / absent, Kubernetes cluster + node, last inventory and stats times
  containers             one row per container ever seen on an agent (agent_name + container_id unique);
                         gone_at is set when it disappears from the agent's inventory
  container_stats        per-container samples every 30 s (TimescaleDB hypertable on `ts`; the id column is
                         dropped there - never GROUP BY container_stats.id)
  container_events       lifecycle seen by the server (created, started, stopped, restarted, OOM killed,
                         privileged, gone) and console actions on containers (hypertable on `ts` too)
  k8s_node_enrollments   one enrollment token per cluster for the DaemonSet (agents name themselves
                         <cluster>-<nodeName>); the token is stored hashed AND Fernet-encrypted (so the
                         same DaemonSet YAML can be rendered again), never listed
"""
from datetime import datetime, timezone

from sqlalchemy import (BigInteger, Boolean, Column, DateTime, Float, Index, Integer, String, Text, UniqueConstraint)
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


def _now():
    return datetime.now(timezone.utc)


class ContainerHosts(Base):
    __tablename__ = "container_hosts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, unique=True, index=True)
    runtimes = Column(JSONB, nullable=True)               # [{runtime, label, endpoint, kind, version, api_version, ok, count, error}]
    absent = Column(JSONB, nullable=True)                 # {candidate: why it is not used}
    k8s_cluster = Column(String(128), nullable=True, index=True)
    k8s_node = Column(String(255), nullable=True)
    k8s = Column(JSONB, nullable=True)                    # in-cluster identity + node info + api_error
    agent_container = Column(String(64), nullable=True)   # the agent's own container (DaemonSet)
    containers_total = Column(Integer, nullable=True)
    containers_running = Column(Integer, nullable=True)
    inventory_at = Column(DateTime(timezone=True), nullable=True)
    stats_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=_now)


class Containers(Base):
    __tablename__ = "containers"
    __table_args__ = (UniqueConstraint("agent_name", "container_id", name="uq_containers_agent_cid"),
                      Index("ix_containers_k8s", "k8s_cluster", "k8s_namespace", "k8s_pod"))

    id = Column(Integer, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, index=True)
    runtime = Column(String(32), nullable=False)
    container_id = Column(String(64), nullable=False, index=True)
    name = Column(String(255), nullable=True)
    image = Column(String(512), nullable=True)
    image_id = Column(String(160), nullable=True)
    image_digest = Column(String(160), nullable=True)
    state = Column(String(32), nullable=True, index=True)
    status_text = Column(String(255), nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)
    created = Column(DateTime(timezone=True), nullable=True)
    exit_code = Column(Integer, nullable=True)
    oom_killed = Column(Boolean, nullable=True)
    reason = Column(String(300), nullable=True)
    restart_count = Column(Integer, nullable=True)
    privileged = Column(Boolean, nullable=True)
    labels = Column(JSONB, nullable=True)
    ports = Column(JSONB, nullable=True)
    mounts = Column(JSONB, nullable=True)
    networks = Column(JSONB, nullable=True)
    ips = Column(JSONB, nullable=True)                    # the container's own addresses (networks / pod IP)
    network_mode = Column(String(128), nullable=True)
    command = Column(String(500), nullable=True)
    actions = Column(JSONB, nullable=True)                # what the runtime can do (stop, start, ...)
    endpoint = Column(String(255), nullable=True)
    k8s_cluster = Column(String(128), nullable=True)
    k8s_namespace = Column(String(255), nullable=True)
    k8s_pod = Column(String(255), nullable=True)
    k8s_container = Column(String(255), nullable=True)
    k8s_pod_uid = Column(String(64), nullable=True)
    k8s = Column(JSONB, nullable=True)                    # owner workload, phase, service account, pod IP ...
    pid = Column(Integer, nullable=True)
    # last stats sample (the list shows it without touching the hypertable)
    cpu_percent = Column(Float, nullable=True)
    mem_bytes = Column(BigInteger, nullable=True)
    mem_limit = Column(BigInteger, nullable=True)
    rx_rate = Column(Float, nullable=True)
    tx_rate = Column(Float, nullable=True)
    stats_at = Column(DateTime(timezone=True), nullable=True)
    first_seen = Column(DateTime(timezone=True), nullable=False, default=_now)
    last_seen = Column(DateTime(timezone=True), nullable=False, default=_now)
    gone_at = Column(DateTime(timezone=True), nullable=True, index=True)


class ContainerStats(Base):
    __tablename__ = "container_stats"
    __table_args__ = (Index("ix_container_stats_cid_ts", "agent_name", "container_id", "ts"),)

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    ts = Column(DateTime(timezone=True), nullable=False, default=_now, index=True)
    agent_name = Column(String(255), nullable=False)
    container_id = Column(String(64), nullable=False)
    cpu_percent = Column(Float, nullable=True)            # % of one CPU core
    mem_bytes = Column(BigInteger, nullable=True)
    mem_limit = Column(BigInteger, nullable=True)
    rx_bytes = Column(BigInteger, nullable=True)          # cumulative counters of the container's network namespace
    tx_bytes = Column(BigInteger, nullable=True)
    rx_rate = Column(Float, nullable=True)                # bytes / s since the previous sample
    tx_rate = Column(Float, nullable=True)
    pids = Column(Integer, nullable=True)


class ContainerEvents(Base):
    __tablename__ = "container_events"
    __table_args__ = (Index("ix_container_events_cid_ts", "agent_name", "container_id", "ts"),)

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    ts = Column(DateTime(timezone=True), nullable=False, default=_now, index=True)
    agent_name = Column(String(255), nullable=False)
    container_id = Column(String(64), nullable=False)
    name = Column(String(255), nullable=True)
    kind = Column(String(32), nullable=False)             # seen | started | stopped | restarted | oom | privileged | gone | action
    detail = Column(JSONB, nullable=True)
    actor = Column(String(255), nullable=True)            # console user for actions


class K8sNodeEnrollments(Base):
    __tablename__ = "k8s_node_enrollments"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # organization of the admin who created it (NULL = Default)
    cluster = Column(String(128), nullable=False, unique=True, index=True)
    token_hash = Column(String(64), nullable=False, unique=True)
    token_enc = Column(Text, nullable=True)               # 9.4.0 only (Fernet copy); since 9.4.1 always NULL - never stored
    token_hashes = Column(JSONB, nullable=True)           # 9.4.1: sha256 of every token issued since the last rotate (all valid)
    group_name = Column(String(255), nullable=True)       # agent group the node agents join
    mqtt_host = Column(String(253), nullable=True)
    server_url = Column(String(512), nullable=True)
    created_by = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_now)
    rotated_at = Column(DateTime(timezone=True), nullable=True)
    revoked = Column(Boolean, nullable=False, default=False)
    uses = Column(Integer, nullable=False, default=0)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    last_node = Column(String(255), nullable=True)
    nodes = Column(JSONB, nullable=True)                  # {nodeName: {agent_name, enrolled_at, ip}}
