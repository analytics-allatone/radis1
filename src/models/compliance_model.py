"""
models/compliance_model.py — asset inventory, patch posture, regulatory
sources, controls with evidence, deviation diffs and scheduled reports.

These back the /app/compliance dashboard. Since v8.8 the evidence engine
(compliance/evidence.py) produces sources, controls, runs and deviations from
live data (agent posture, events, detections, configuration); the demo seeder
(compliance/seed.py) only runs on an explicit dev flag and its rows are never
shown next to engine results.
"""
from datetime import datetime, timezone

from sqlalchemy import (Column, Integer, BigInteger, String, Boolean, Float,
                        DateTime, Text, ForeignKey, func, UniqueConstraint, LargeBinary)
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


def _now():
    return datetime.now(timezone.utc)


class Assets(Base):
    """Everything the organisation owns that the programme must cover —
    whether or not a Sentinel agent is installed on it."""
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    asset_key = Column(String(128), nullable=False, unique=True)      # hostname / CMDB id
    display_name = Column(String(255), nullable=False)
    asset_class = Column(String(64), nullable=False, index=True)      # server | workstation | database | network | cloud | container
    environment = Column(String(32), nullable=True)                   # prod | uat | dev
    owner = Column(String(128), nullable=True, index=True)            # team / person
    location = Column(String(128), nullable=True)
    criticality = Column(String(16), nullable=True)                   # critical | high | medium | low
    os_family = Column(String(64), nullable=True)                     # Windows Server | RHEL | Ubuntu | macOS
    os_version = Column(String(64), nullable=True)
    agent_name = Column(String, nullable=True, index=True)            # Sentinel agent on it, if any
    managed = Column(Boolean, nullable=False, default=False)          # under management (agent or integration)
    discovered_via = Column(String(64), nullable=True)                # agent | network-scan | cmdb | cloud-api | manual
    first_seen = Column(DateTime(timezone=True), default=_now)
    last_seen = Column(DateTime(timezone=True), default=_now)
    tags = Column(JSONB, nullable=True, default=list)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class PatchStatus(Base):
    """One row per (asset, component). N-1 policy: installed version must be
    the current (N) or the previous (N-1) supported release."""
    __tablename__ = "patch_status"

    id = Column(Integer, primary_key=True, autoincrement=True)
    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    component_type = Column(String(16), nullable=False, index=True)    # os | db
    family = Column(String(64), nullable=False, index=True)            # e.g. "Windows Server", "PostgreSQL"
    installed_version = Column(String(64), nullable=True)
    current_version = Column(String(64), nullable=True)                # N
    previous_version = Column(String(64), nullable=True)               # N-1
    level = Column(String(16), nullable=False, index=True)             # N | N-1 | older | eos | unknown
    compliant = Column(Boolean, nullable=False, default=False)
    end_of_support = Column(Boolean, nullable=False, default=False)
    eos_date = Column(DateTime(timezone=True), nullable=True)
    exception_reason = Column(Text, nullable=True)                     # approved deviation
    exception_until = Column(DateTime(timezone=True), nullable=True)
    sla_due = Column(DateTime(timezone=True), nullable=True)
    sla_breached = Column(Boolean, nullable=False, default=False)
    last_checked = Column(DateTime(timezone=True), default=_now)

    __table_args__ = (UniqueConstraint("asset_id", "component_type", "family", name="uq_patch_asset_component"),)


class RegulatorySources(Base):
    """Where control requirements come from."""
    __tablename__ = "regulatory_sources"

    id = Column(Integer, primary_key=True, autoincrement=True)
    code = Column(String(64), nullable=False, unique=True)             # RBI-ITGOV-2023, DPDP-2023, CUST-PDF-xxx
    name = Column(String(255), nullable=False)
    kind = Column(String(32), nullable=False, index=True)              # rbi_portal | statute | customer_pdf | framework
    issuer = Column(String(128), nullable=True)                        # RBI, MeitY, customer
    version = Column(String(64), nullable=True)
    effective_from = Column(DateTime(timezone=True), nullable=True)
    source_url = Column(String(1024), nullable=True)
    document_name = Column(String(255), nullable=True)                 # uploaded PDF file name
    document_sha256 = Column(String(64), nullable=True)
    last_sync_at = Column(DateTime(timezone=True), nullable=True)
    sync_status = Column(String(32), nullable=True)                    # ok | stale | failed | manual
    sync_detail = Column(String(255), nullable=True)
    controls_total = Column(Integer, nullable=False, default=0)
    enabled = Column(Boolean, nullable=False, default=True)
    uploaded_by = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class ComplianceControls(Base):
    """A requirement traced to its origin clause, with the evidence facts the
    engine gathered and the verdict it reached."""
    __tablename__ = "compliance_controls"

    id = Column(Integer, primary_key=True, autoincrement=True)
    control_id = Column(String(64), nullable=False, unique=True)       # RBI-CSF-7.4
    source_code = Column(String(64), ForeignKey("regulatory_sources.code", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    category = Column(String(64), nullable=True, index=True)           # Access control, Logging, Patching, ...
    requirement = Column(Text, nullable=False)                         # what must be true, in plain words
    origin_clause = Column(String(255), nullable=True)                 # "Master Direction §7.4(b)"
    origin_excerpt = Column(Text, nullable=True)                       # the clause text
    severity = Column(String(16), nullable=False, default="medium")    # critical | high | medium | low
    verdict = Column(String(16), nullable=False, default="not_assessed", index=True)  # pass | fail | partial | not_assessed
    verdict_reason = Column(Text, nullable=True)
    evidence = Column(JSONB, nullable=True, default=list)
    # evidence item: {"type": "waf_rule|gateway_policy|synthetic_test|live_observation|config|log",
    #                 "label": "...", "value": "...", "status": "pass|fail|info", "observed_at": iso}
    owner = Column(String(128), nullable=True)
    assets_in_scope = Column(Integer, nullable=True)
    assets_compliant = Column(Integer, nullable=True)
    last_assessed_at = Column(DateTime(timezone=True), nullable=True)
    next_review_at = Column(DateTime(timezone=True), nullable=True)
    # v8.8 evidence engine
    engine = Column(String(32), nullable=True, index=True)              # "evidence-v1" for engine rows; NULL = seeded/legacy
    automation = Column(String(16), nullable=True)                      # automated | manual
    evidence_sources = Column(JSONB, nullable=True, default=list)       # ["agent posture: firewall", ...]
    agent_results = Column(JSONB, nullable=True, default=list)          # [{"agent","status","detail","observed_at"}]
    coverage_gaps = Column(JSONB, nullable=True, default=list)          # ["3 agents have not reported posture", ...]
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class ComplianceReportRuns(Base):
    """Each run of the compliance engine. Deviations diff against the previous run."""
    __tablename__ = "compliance_report_runs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    run_at = Column(DateTime(timezone=True), nullable=False, default=_now, index=True)
    trigger = Column(String(32), nullable=True)                        # scheduled | manual | seed
    summary = Column(JSONB, nullable=True)                             # counts snapshot
    duration_ms = Column(Integer, nullable=True)
    status = Column(String(16), nullable=False, default="ok")


class ComplianceDeviations(Base):
    __tablename__ = "compliance_deviations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    deviation_key = Column(String(255), nullable=False, index=True)    # control_id[:asset_key] — stable across runs
    control_id = Column(String(64), ForeignKey("compliance_controls.control_id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="SET NULL"), nullable=True)
    severity = Column(String(16), nullable=False, default="medium", index=True)
    state = Column(String(16), nullable=False, default="open", index=True)   # open | closed
    change = Column(String(16), nullable=True, index=True)             # NEW | CLOSED | REOPENED | UNCHANGED (vs previous run)
    run_id = Column(Integer, ForeignKey("compliance_report_runs.id", ondelete="SET NULL"), nullable=True, index=True)
    first_seen_run_id = Column(Integer, nullable=True)
    opened_at = Column(DateTime(timezone=True), default=_now)
    closed_at = Column(DateTime(timezone=True), nullable=True)
    reopened_count = Column(Integer, nullable=False, default=0)
    detail = Column(Text, nullable=True)
    routed_to = Column(JSONB, nullable=True, default=list)             # [{"channel":"email","target":"...","rule":"..."}]
    acknowledged_by = Column(String(255), nullable=True)
    acknowledged_at = Column(DateTime(timezone=True), nullable=True)


class AlertRoutingRules(Base):
    """Which deviations go where."""
    __tablename__ = "alert_routing_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    name = Column(String(128), nullable=False)
    enabled = Column(Boolean, nullable=False, default=True)
    match_severity = Column(JSONB, nullable=True)                      # ["critical","high"]
    match_change = Column(JSONB, nullable=True)                        # ["NEW","REOPENED"]
    match_source = Column(JSONB, nullable=True)                        # ["RBI-CSF"]
    match_category = Column(JSONB, nullable=True)
    channels = Column(JSONB, nullable=False, default=list)             # [{"type":"email","target":"soc@x"}, {"type":"slack","target":"#sec"}]
    escalate_after_minutes = Column(Integer, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class ScheduledReports(Base):
    __tablename__ = "scheduled_reports"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    name = Column(String(128), nullable=False)
    report_type = Column(String(32), nullable=False, default="compliance")   # compliance | patching | inventory | soc2
    cadence = Column(String(16), nullable=False)                       # daily | weekly | monthly
    cron = Column(String(64), nullable=True)                            # e.g. "0 7 * * 1"
    timezone = Column(String(64), nullable=False, default="Asia/Kolkata")
    format = Column(String(16), nullable=False, default="pdf")         # pdf | xlsx | html
    recipients = Column(JSONB, nullable=False, default=list)           # ["ciso@bank.in"]
    channels = Column(JSONB, nullable=True, default=list)              # ["email","slack"]
    filters = Column(JSONB, nullable=True)                              # {"sources":["RBI-CSF"], "environment":"prod"}
    enabled = Column(Boolean, nullable=False, default=True)
    last_run_at = Column(DateTime(timezone=True), nullable=True)
    last_status = Column(String(16), nullable=True)                    # ok | failed | skipped
    last_error = Column(String(255), nullable=True)
    next_run_at = Column(DateTime(timezone=True), nullable=True)
    # v8.8 schedule editor (Administration → Policies)
    run_time = Column(String(5), nullable=True)                         # "07:30" in `timezone`
    day_of_week = Column(Integer, nullable=True)                        # weekly: 0=Mon … 6=Sun
    day_of_month = Column(Integer, nullable=True)                       # monthly: 1…28
    channel_ids = Column(JSONB, nullable=True, default=list)           # communication_channels ids (Slack/Teams/email rows)
    sender_account_id = Column(Integer, nullable=True)                 # channel_accounts id (gmail/outlook365/teams); NULL = server .env sender
    created_by = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class AgentPosture(Base):
    """v8.8 — the latest endpoint security posture each agent reported
    (agent/collectors/posture.py, every 6 h and on start)."""
    __tablename__ = "agent_posture"

    agent_name = Column(String(255), primary_key=True)
    os_family = Column(String(16), nullable=True)                       # windows | linux
    collected_at = Column(DateTime(timezone=True), nullable=True)       # on the machine
    received_at = Column(DateTime(timezone=True), nullable=False, default=_now)
    agent_version = Column(String(32), nullable=True)
    posture = Column(JSONB, nullable=False, default=dict)
    errors = Column(JSONB, nullable=True, default=dict)


class ComplianceAttestations(Base):
    """v8.8 — evidence a person attached to a control that has no automatic source.
    An attestation never makes a control pass; the report shows it as attested."""
    __tablename__ = "compliance_attestations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    control_id = Column(String(64), nullable=False, index=True)
    statement = Column(Text, nullable=False)
    evidence_date = Column(DateTime(timezone=True), nullable=True)      # date of the drill / review / test
    valid_until = Column(DateTime(timezone=True), nullable=True)
    file_name = Column(String(255), nullable=True)
    file_type = Column(String(128), nullable=True)
    file_size = Column(Integer, nullable=True)
    file_sha256 = Column(String(64), nullable=True)
    file_data = Column(LargeBinary, nullable=True)
    attested_by = Column(String(255), nullable=False)
    attested_at = Column(DateTime(timezone=True), nullable=False, default=_now)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    revoked_by = Column(String(255), nullable=True)


class ScheduledReportRuns(Base):
    """v8.8 — every execution of a scheduled report (by the runner or Run now)."""
    __tablename__ = "scheduled_report_runs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    schedule_id = Column(Integer, ForeignKey("scheduled_reports.id", ondelete="CASCADE"), nullable=False, index=True)
    trigger = Column(String(16), nullable=False, default="scheduled")   # scheduled | manual
    started_at = Column(DateTime(timezone=True), nullable=False, default=_now, index=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)
    status = Column(String(16), nullable=False, default="running")     # running | ok | partial | failed
    error = Column(Text, nullable=True)
    deliveries = Column(JSONB, nullable=True, default=list)            # [{"channel","target","status","error"}]
    file_name = Column(String(255), nullable=True)
    file_size = Column(Integer, nullable=True)
    file_data = Column(LargeBinary, nullable=True)
    triggered_by = Column(String(255), nullable=True)


# ═══════════════════════ v9.1 patch inventory + OS benchmark ═══════════════════
class PatchInventory(Base):
    """v9.1 — the latest patch level inventory each agent reported
    (agent/collectors/patch_collector.py, every 6 h and on `patch_scan`)."""
    __tablename__ = "patch_inventory"

    agent_name = Column(String(255), primary_key=True)
    os_family = Column(String(16), nullable=True)                       # windows | linux
    os_name = Column(String(255), nullable=True)
    os_version = Column(String(64), nullable=True)                      # 24H2 / VERSION_ID
    os_build = Column(String(64), nullable=True)                        # 26100.4652 / kernel release
    installed_count = Column(Integer, nullable=True)
    pending_total = Column(Integer, nullable=True)                      # NULL = the agent could not read it
    pending_security = Column(Integer, nullable=True)
    pending_critical = Column(Integer, nullable=True)
    last_install_at = Column(DateTime(timezone=True), nullable=True)
    reboot_pending = Column(Boolean, nullable=True)
    reboot_since = Column(DateTime(timezone=True), nullable=True)       # first scan that reported reboot_pending (server side)
    kernel_running = Column(String(128), nullable=True)
    kernel_installed = Column(String(128), nullable=True)
    scanned_at = Column(DateTime(timezone=True), nullable=True)         # on the machine
    received_at = Column(DateTime(timezone=True), nullable=False, default=_now)
    agent_version = Column(String(32), nullable=True)
    detail = Column(JSONB, nullable=True, default=dict)                 # defender, sources, reboot_detail, errors, truncation
    errors = Column(JSONB, nullable=True, default=dict)


class PatchItems(Base):
    """v9.1 — one row per installed / pending update of an agent (bounded to
    2 000 per report; replaced on every report). `first_seen` is kept across
    reports for pending items so PATCH-OVERDUE can age Linux updates that
    carry no release date."""
    __tablename__ = "patch_items"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, index=True)
    kind = Column(String(16), nullable=False, index=True)              # installed | pending
    item_id = Column(String(128), nullable=True)                        # KB number / package name
    title = Column(String(300), nullable=True)
    severity = Column(String(16), nullable=True, index=True)           # critical | security | definition | driver | other
    date = Column(DateTime(timezone=True), nullable=True)               # installed on / released
    first_seen = Column(DateTime(timezone=True), nullable=True)
    source = Column(String(80), nullable=True)
    extra = Column(JSONB, nullable=True)                                # version, arch, repo, advisory, msrc_severity, downloaded


class WindowsBuilds(Base):
    """v9.1 — the latest known build (UBR) per Windows version, maintained by
    the admin (Compliance → Patches → Latest builds). Empty = unknown; the
    console never invents a 'behind' verdict without a row here."""
    __tablename__ = "windows_builds"

    id = Column(Integer, primary_key=True, autoincrement=True)
    build = Column(String(16), nullable=False, unique=True)            # "26100" (major build of the OS)
    label = Column(String(128), nullable=True)                          # "Windows 11 24H2"
    latest_ubr = Column(Integer, nullable=True)                         # 4652 → latest build 26100.4652
    latest_kb = Column(String(32), nullable=True)                       # the cumulative update that ships it
    released_at = Column(DateTime(timezone=True), nullable=True)
    note = Column(String(255), nullable=True)
    updated_by = Column(String(255), nullable=True)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class OsComplianceResults(Base):
    """v9.1 — every OS benchmark judgement (compliance/os_bench.py) of an agent's
    posture: a Timescale hypertable on `ts` so the score trends over time."""
    __tablename__ = "os_compliance_results"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    ts = Column(DateTime(timezone=True), nullable=False, default=_now, index=True)
    agent_name = Column(String(255), nullable=False, index=True)
    os_family = Column(String(16), nullable=True)
    benchmark = Column(String(64), nullable=True)                       # "RADIS OS benchmark (CIS L1-aligned) windows v1"
    score = Column(Float, nullable=True)                                # pass / (pass + fail) × 100; NULL when nothing judged
    passed = Column(Integer, nullable=False, default=0)
    failed = Column(Integer, nullable=False, default=0)
    unknown = Column(Integer, nullable=False, default=0)
    not_applicable = Column(Integer, nullable=False, default=0)
    results = Column(JSONB, nullable=False, default=list)               # [{id,title,reference,result,evidence,remediation,category}]
    collected_at = Column(DateTime(timezone=True), nullable=True)       # posture collected_at on the machine
