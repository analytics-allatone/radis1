"""v9.4 Kubernetes monitoring — clusters watched through the Kubernetes API and / or the RADIS node agent
(DaemonSet, built by the containers area). Written by `k8s/collector.py`, read by `api/v1/k8s_api.py`.

K8sClusters  — one monitored cluster per row: `name` (a DNS label: node agents name themselves
               `<name>-<nodeName>` and report `cluster=<name>`), `mode` api | agent | both, the API server
               URL, TLS verify (on by default), optional proxy, the namespaces to watch (empty = all) and the
               credentials Fernet-encrypted in `credentials_enc` (CRED_ENC_KEY; never returned, never logged):
               {"token"} for a service-account bearer token, or {"client_cert_pem", "client_key_pem"} from a
               kubeconfig, plus "ca_pem" (the cluster CA bundle). `credential_hint` says which, never the value.
               `state` JSONB holds the resumable cursors: list resourceVersions per kind, the events watch
               resourceVersion, the metrics API version, next-run times. Last sync / test outcome on the row.
K8sObjects   — inventory: one row per (cluster, kind, uid); `summary` is the normalised spec + status the
               console shows (k8s/normalize.py), `resource_version` lets a pass skip unchanged objects,
               `deleted_at` is set when a full list no longer contains the object (kept for history).
K8sEvents    — Kubernetes Events (core/v1), one row per (event uid, count) so a repeating event is stored
               once per increment. Hypertable on `ts` (db/timescale.py).
K8sMetrics   — metrics.k8s.io node / pod / container CPU (cores) and memory (bytes) every 60 s, plus the
               namespace / cluster roll-ups the collector derives from the inventory (pods by phase,
               restarts, nodes ready). Hypertable on `ts`.
TimescaleDB drops the id primary key of hypertables — never rely on id uniqueness there.
"""
from sqlalchemy import Column, Integer, BigInteger, String, Text, Boolean, Float, TIMESTAMP, Index, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class K8sClusters(Base):
    __tablename__ = "k8s_clusters"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)            # v9.3 rbac: owning organization (NULL = Default)
    name = Column(String(40), nullable=False, unique=True)         # DNS label; node agents are "<name>-<nodeName>"
    mode = Column(String(8), nullable=False, default="api")        # api | agent | both
    auth_kind = Column(String(16))                                 # token | kubeconfig | none (agent only)
    api_server = Column(String(512))                               # https://host:6443
    kube_context = Column(String(255))                             # the kubeconfig context picked (informational)
    credentials_enc = Column(Text)                                 # Fernet JSON — never returned, never logged
    credential_hint = Column(String(200))                          # "service-account token …abcd", "client certificate CN=…"
    verify_tls = Column(Boolean, nullable=False, default=True)
    proxy_url = Column(String(512))                                # http(s):// proxy for the API server, optional
    namespaces = Column(JSONB)                                     # [] = every namespace
    enabled = Column(Boolean, nullable=False, default=True)
    server_version = Column(String(64))                            # gitVersion from /version
    last_sync = Column(TIMESTAMP(timezone=True))
    last_sync_ok = Column(Boolean)
    last_error = Column(Text)
    last_ok_at = Column(TIMESTAMP(timezone=True))                  # last successful API pass (K8S-API-UNREACHABLE)
    last_summary = Column(JSONB)                                   # {"objects": n, "changed": n, "events": n, "metrics": n, "notes": [...]}
    last_test_at = Column(TIMESTAMP(timezone=True))
    last_test_ok = Column(Boolean)
    last_test_error = Column(Text)
    last_test_detail = Column(JSONB)                               # {"version", "checks": [{resource, verb, allowed}], "rules": [...], "incomplete"}
    state = Column(JSONB)                                          # cursors (see module docstring)
    created_by = Column(String(255))
    updated_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class K8sObjects(Base):
    __tablename__ = "k8s_objects"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    cluster_id = Column(Integer, nullable=False)
    kind = Column(String(40), nullable=False)                      # Node | Namespace | Pod | Deployment | … (see k8s/collector.KINDS)
    namespace = Column(String(253))                                # NULL for cluster-scoped kinds
    name = Column(String(253), nullable=False)
    uid = Column(String(64), nullable=False)
    resource_version = Column(String(32))
    summary = Column(JSONB)                                        # normalised spec / status (k8s/normalize.summarize)
    labels = Column(JSONB)
    owner_kind = Column(String(40))
    owner_name = Column(String(253))
    created = Column(TIMESTAMP(timezone=True))                     # metadata.creationTimestamp
    first_seen = Column(TIMESTAMP(timezone=True), server_default=func.now())
    last_seen = Column(TIMESTAMP(timezone=True), server_default=func.now())
    deleted_at = Column(TIMESTAMP(timezone=True))

    __table_args__ = (
        UniqueConstraint("cluster_id", "kind", "uid", name="uq_k8s_objects_uid"),
        Index("ix_k8s_objects_lookup", "cluster_id", "kind", "namespace", "deleted_at"),
        Index("ix_k8s_objects_name", "cluster_id", "kind", "name"),
    )


class K8sEvents(Base):
    __tablename__ = "k8s_events"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    cluster_id = Column(Integer, nullable=False)
    ts = Column(TIMESTAMP(timezone=True), nullable=False)          # lastTimestamp / eventTime / firstTimestamp
    first_ts = Column(TIMESTAMP(timezone=True))
    uid = Column(String(64))
    count = Column(Integer, nullable=False, default=1)
    type = Column(String(16))                                      # Normal | Warning
    reason = Column(String(128))
    message = Column(Text)
    namespace = Column(String(253))
    kind = Column(String(40))                                      # involvedObject.kind
    name = Column(String(253))                                     # involvedObject.name
    source = Column(String(255))                                   # reportingComponent / source.component (+ host)

    __table_args__ = (
        Index("ix_k8s_events_cluster_ts", "cluster_id", "ts"),
        Index("ix_k8s_events_obj", "cluster_id", "kind", "namespace", "name"),
        Index("ix_k8s_events_uid", "cluster_id", "uid"),
    )


class K8sMetrics(Base):
    __tablename__ = "k8s_metrics"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    ts = Column(TIMESTAMP(timezone=True), nullable=False)
    cluster_id = Column(Integer, nullable=False)
    scope = Column(String(16), nullable=False)                     # node | pod | container | namespace | cluster
    namespace = Column(String(253))
    name = Column(String(253))                                     # node / pod / namespace name ("" for cluster)
    container = Column(String(253))
    metric = Column(String(48), nullable=False)                    # cpu_cores | memory_bytes | pods_running | … (k8s/normalize.METRICS)
    value = Column(Float, nullable=False)

    __table_args__ = (
        Index("ix_k8s_metrics_lookup", "cluster_id", "scope", "metric", "ts"),
        Index("ix_k8s_metrics_obj", "cluster_id", "namespace", "name", "ts"),
    )
