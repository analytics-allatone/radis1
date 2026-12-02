"""v9.2 cloud monitoring (OCI / AWS / Azure / Google Cloud / Linode) — accounts, inventory, audit
events, security findings, daily cost and network flows. Metrics go to the shared `cloud_metrics`
table (cloud_metrics_model.py). Everything here is written by `cloudmon/collector.py` and read by
`api/v1/cloudmon_api.py`.

CloudMonAccounts  — one monitored account per row: provider, credentials Fernet-encrypted in
                    credentials_enc (CRED_ENC_KEY; never returned by the API, never logged), config
                    JSONB with the non-secret part (AWS role ARN / account id, Azure tenant / client /
                    subscription ids, GCP project ids / client email, OCI compartments, Linode
                    account label), regions, the sync schedules (minutes per feed), the API budget
                    (requests per minute), the last sync / test and their errors, `state` JSONB with
                    the resumable cursors (per-feed watermarks + next-run times). OCI accounts of
                    the v9.0 "Cloud & SSH keys" page (cloud_accounts) are monitored through a row
                    here that references them (oci_account_id) so the private key is stored once.
CloudResources    — inventory: one row per (provider, account, resource id); gone_at is set when a
                    sync no longer sees the resource (kept for history, hidden by default).
CloudEvents       — audit / activity events (OCI Audit, CloudTrail, Azure Activity Log, GCP admin
                    activity, Linode account events); `event_id` de-duplicates re-reads of the same
                    window. Hypertable on `timestamp` (db/timescale.py).
CloudFindings     — security findings: derived by RADIS from the inventory (security group /
                    security list / firewall open to 0.0.0.0/0 on a sensitive port, public bucket,
                    access key older than 90 days, no backup policy) and the providers' own
                    (GuardDuty, Security Hub, Defender, SCC, Cloud Guard) keyed by (provider,
                    account, source, finding_id); status active / resolved.
CloudCosts        — daily cost per service (and region / resource where the API groups by them)
                    from Cost Explorer / Cost Management / OCI Usage API / Linode invoices
                    (GCP: billing export to BigQuery is not assumed — no rows unless configured).
CloudFlows        — network flows (VCN / VPC / NSG flow logs via the providers' log APIs) + load
                    balancer and DB connection samples; one row per (window, src, dst, port, action)
                    with bytes, classified north-south / app→db / cache-queue / rejected / egress and
                    `unexpected` for a first-ever destination of a resource. Hypertable on `ts`.
TimescaleDB drops the id primary key of hypertables — never rely on id uniqueness there.
"""
from sqlalchemy import Column, Integer, BigInteger, String, Text, Boolean, Float, TIMESTAMP, Date, Index, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class CloudMonAccounts(Base):
    __tablename__ = "cloud_mon_accounts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    provider = Column(String(16), nullable=False)                  # oci | aws | azure | gcp | linode
    name = Column(String(120), nullable=False, unique=True)
    credentials_enc = Column(Text)                                 # Fernet JSON — never returned, never logged
    credential_hint = Column(String(160))                          # "access key AKIA…MPLE", "client …1234", never the secret
    config = Column(JSONB)                                         # non-secret identifiers (see module docstring)
    regions = Column(JSONB)                                        # ["ap-mumbai-1", …]; [] = provider default / all found
    oci_account_id = Column(Integer)                               # cloud_accounts.id when provider = oci (key lives there)
    enabled = Column(Boolean, nullable=False, default=True)
    schedules = Column(JSONB)                                      # {"inventory_min": 10, "metrics_min": 5, "events_min": 5, "cost_hours": 24}
    budget_per_min = Column(Integer, nullable=False, default=60)   # provider API requests per minute this account may use
    retention_days = Column(Integer)                               # per-account override of the metrics / events retention (None = global)
    last_sync = Column(TIMESTAMP(timezone=True))
    last_sync_ok = Column(Boolean)
    last_error = Column(Text)
    last_summary = Column(JSONB)                                   # {"resources": n, "metrics": n, "events": n, "findings": n, "costs": n, "calls": n, "throttled": n, "notes": [...]}
    last_test_at = Column(TIMESTAMP(timezone=True))
    last_test_ok = Column(Boolean)
    last_test_error = Column(Text)
    last_test_detail = Column(JSONB)                               # {"identity": "...", "account": "..."}
    state = Column(JSONB)                                          # cursors: {"events_since": iso, "cost_day": "YYYY-MM-DD", "next": {"inventory": iso, ...}, "throttled_until": iso}
    created_by = Column(String(255))
    updated_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class CloudResources(Base):
    __tablename__ = "cloud_resources"

    id = Column(Integer, primary_key=True, autoincrement=True)
    provider = Column(String(16), nullable=False)
    account_id = Column(Integer, nullable=False)                   # cloud_mon_accounts.id
    region = Column(String(64))
    resource_type = Column(String(64), nullable=False)             # instance | volume | lb | db | bucket | function | sg | vcn | subnet | cache | queue | k8s | …
    resource_id = Column(String(512), nullable=False)              # OCID / ARN / resource id / resource URI
    name = Column(String(256))
    state = Column(String(64))                                     # running | stopped | available | active | …
    prev_state = Column(String(64))                                # the state before the last change (CLOUD-RESOURCE-DOWN)
    state_changed_at = Column(TIMESTAMP(timezone=True))
    tags = Column(JSONB)
    attributes = Column(JSONB)                                     # provider-specific details (instance type, engine, public, endpoint, …)
    first_seen = Column(TIMESTAMP(timezone=True), server_default=func.now())
    last_seen = Column(TIMESTAMP(timezone=True), server_default=func.now())
    gone_at = Column(TIMESTAMP(timezone=True))

    __table_args__ = (
        UniqueConstraint("provider", "account_id", "resource_id", name="uq_cloud_resources_id"),
        Index("ix_cloud_resources_lookup", "provider", "account_id", "resource_type", "gone_at"),
    )


class CloudEvents(Base):
    __tablename__ = "cloud_events"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    provider = Column(String(16), nullable=False)
    account_id = Column(Integer, nullable=False)
    event_id = Column(String(256))                                 # provider id (CloudTrail EventId, OCI eventId, …)
    timestamp = Column(TIMESTAMP(timezone=True), nullable=False)
    actor = Column(String(256))                                    # user / principal / caller
    action = Column(String(256))                                   # eventName / operationName / methodName
    service = Column(String(128))                                  # eventSource / resource provider / service
    resource = Column(String(512))
    region = Column(String(64))
    source_ip = Column(String(64))
    outcome = Column(String(32))                                   # success | failure | unknown
    severity = Column(Integer, nullable=False, default=1)          # 1 info … 5 critical (classification, see collector)
    category = Column(String(32))                                  # login | iam | network | storage | compute | database | other
    mfa = Column(Boolean)                                          # console logins: MFA used (None = unknown)
    raw = Column(JSONB)

    __table_args__ = (
        Index("ix_cloud_events_ts", "timestamp"),
        Index("ix_cloud_events_account_ts", "provider", "account_id", "timestamp"),
        Index("ix_cloud_events_eid", "provider", "account_id", "event_id"),
    )


class CloudFindings(Base):
    __tablename__ = "cloud_findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    provider = Column(String(16), nullable=False)
    account_id = Column(Integer, nullable=False)
    source = Column(String(32), nullable=False)                    # RADIS | GuardDuty | SecurityHub | Defender | SCC | CloudGuard
    finding_id = Column(String(512), nullable=False)
    severity = Column(String(16))                                  # critical | high | medium | low | info
    severity_num = Column(Integer)                                 # 5 … 1
    title = Column(String(512))
    description = Column(Text)
    category = Column(String(256))                                 # open-port | public-bucket | old-key | no-backup | finding type …
    resource = Column(String(512))
    resource_type = Column(String(128))
    region = Column(String(64))
    status = Column(String(32))                                    # active | resolved | archived | suppressed
    first_seen = Column(TIMESTAMP(timezone=True))
    last_seen = Column(TIMESTAMP(timezone=True))
    alerted_at = Column(TIMESTAMP(timezone=True))
    raw = Column(JSONB)

    __table_args__ = (
        UniqueConstraint("provider", "account_id", "source", "finding_id", name="uq_cloud_findings_id"),
        Index("ix_cloud_findings_lookup", "provider", "account_id", "status", "severity_num"),
    )


class CloudCosts(Base):
    __tablename__ = "cloud_costs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    provider = Column(String(16), nullable=False)
    account_id = Column(Integer, nullable=False)
    day = Column(Date, nullable=False)
    service = Column(String(256), nullable=False)
    region = Column(String(64), nullable=False, default="")        # "" when the API does not group by region
    resource_id = Column(String(512), nullable=False, default="")  # "" when the API does not group by resource
    amount = Column(Float, nullable=False)
    currency = Column(String(8))
    estimated = Column(Boolean)
    tags = Column(JSONB)
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())

    __table_args__ = (
        UniqueConstraint("provider", "account_id", "day", "service", "region", "resource_id", name="uq_cloud_costs_day"),
        Index("ix_cloud_costs_day", "provider", "account_id", "day"),
    )


class CloudFlows(Base):
    __tablename__ = "cloud_flows"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    ts = Column(TIMESTAMP(timezone=True), nullable=False)          # start of the flow window
    provider = Column(String(16), nullable=False)
    account_id = Column(Integer, nullable=False)
    network = Column(String(256))                                  # VCN / VPC / VNet id
    subnet = Column(String(256))
    src_ip = Column(String(64))
    dst_ip = Column(String(64))
    src_port = Column(Integer)
    dst_port = Column(Integer)
    protocol = Column(String(16))
    bytes = Column(BigInteger, nullable=False, default=0)
    packets = Column(BigInteger)
    action = Column(String(16))                                    # ACCEPT | REJECT
    src_resource = Column(String(512))                             # resource id the src ip belongs to (inventory match)
    dst_resource = Column(String(512))
    flow_class = Column(String(24))                                # north_south | app_db | cache_queue | rejected | egress | internal
    unexpected = Column(Boolean, nullable=False, default=False)    # first-ever destination for src_resource
    source = Column(String(32))                                    # vcn_flow | vpc_flow | nsg_flow | lb | db
    raw = Column(JSONB)

    __table_args__ = (
        Index("ix_cloud_flows_ts", "ts"),
        Index("ix_cloud_flows_account_ts", "provider", "account_id", "ts"),
        Index("ix_cloud_flows_src", "src_resource", "ts"),
    )


class CloudFlowBaselines(Base):
    """Destinations each resource has been seen talking to (for `unexpected egress`)."""
    __tablename__ = "cloud_flow_baselines"

    id = Column(Integer, primary_key=True, autoincrement=True)
    provider = Column(String(16), nullable=False)
    account_id = Column(Integer, nullable=False)
    src_resource = Column(String(512), nullable=False)
    dst_ip = Column(String(64), nullable=False)
    dst_port = Column(Integer, nullable=False, default=0)
    first_seen = Column(TIMESTAMP(timezone=True), server_default=func.now())
    last_seen = Column(TIMESTAMP(timezone=True), server_default=func.now())
    bytes = Column(BigInteger, nullable=False, default=0)

    __table_args__ = (
        UniqueConstraint("provider", "account_id", "src_resource", "dst_ip", "dst_port", name="uq_cloud_flow_baseline"),
    )
