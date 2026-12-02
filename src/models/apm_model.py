"""APM — application performance monitoring tables.

Time series (TimescaleDB hypertables with retention, see db/timescale.py):
    apm_web_requests      per-request samples from agents (nginx / Apache access logs)
    apm_web_rollups       per-minute aggregates per site / method / route (exact counts)
    apm_gateway_requests  per-request timing shipped by the WAF gateway
    apm_db_statements     per-poll statement deltas (pg_stat_statements, V$SQLSTATS, …)
    apm_db_live           snapshots of statements running right now

State:
    apm_sources           what each collector can / cannot see, and what to enable
    apm_plans             execution plans fetched on request (24 h cache)
    apm_slos              service level objectives
    apm_transactions      named business transactions (path patterns)
    apm_ip_geo            client IP → country cache for the region filter (v8.8)
    apm_config_changes    one-click APM setup: every configuration change an agent applied, with its
                          backup path, diff and rollback state (v9.1)
    apm_forms_reports     Oracle Forms runtimes / Reports Server queue samples per agent (v9.1)
"""
from datetime import datetime, timezone

from sqlalchemy import (Column, Integer, BigInteger, String, Float, Boolean, Text, TIMESTAMP,
                        Index, UniqueConstraint, func)
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


def _now():
    return datetime.now(timezone.utc)


class ApmWebRequests(Base):
    __tablename__ = "apm_web_requests"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    timestamp = Column(TIMESTAMP(timezone=True), nullable=False)         # request end (log time)
    agent_name = Column(String(255), nullable=False)
    agent_ip = Column(String(64))
    server = Column(String(16))                                          # nginx | apache
    site = Column(String(255))
    log_path = Column(String(512))
    request_id = Column(String(64))
    client_ip = Column(String(64))
    method = Column(String(12))
    path = Column(String(512))                                           # query values dropped at the agent
    status = Column(Integer)
    bytes = Column(BigInteger)
    user_agent = Column(String(300))
    rt_ms = Column(Float)                                                # $request_time / %D
    urt_ms = Column(Float)                                               # $upstream_response_time
    uct_ms = Column(Float)                                               # $upstream_connect_time
    uht_ms = Column(Float)                                               # $upstream_header_time
    upstream_addr = Column(String(128))
    upstream_status = Column(String(32))
    tls = Column(String(16))
    sample_reason = Column(String(16))                                   # error | slow | sampled | client_error
    weight = Column(Float, nullable=False, default=1.0)                  # 1 / sampling probability
    ingested_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)

    __table_args__ = (
        Index("ix_apm_web_req_ts", "timestamp"),
        Index("ix_apm_web_req_agent_ts", "agent_name", "timestamp"),
        Index("ix_apm_web_req_rid", "request_id"),
        Index("ix_apm_web_req_ip_ts", "client_ip", "timestamp"),
    )


class ApmWebRollups(Base):
    __tablename__ = "apm_web_rollups"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    timestamp = Column(TIMESTAMP(timezone=True), nullable=False)         # minute start
    agent_name = Column(String(255), nullable=False)
    server = Column(String(16))
    site = Column(String(255))
    method = Column(String(12))
    route = Column(String(200))                                          # /billing/statement/{n}
    count = Column(Integer, nullable=False, default=0)
    errors_5xx = Column(Integer, nullable=False, default=0)
    errors_4xx = Column(Integer, nullable=False, default=0)
    rt_n = Column(Integer, nullable=False, default=0)                    # requests with a request time
    rt_sum = Column(Float, nullable=False, default=0.0)
    rt_max = Column(Float)
    rt_p50 = Column(Float)
    rt_p95 = Column(Float)
    up_n = Column(Integer, nullable=False, default=0)                    # requests with upstream time
    up_sum = Column(Float, nullable=False, default=0.0)
    up_max = Column(Float)
    up_p50 = Column(Float)
    up_p95 = Column(Float)
    uct_n = Column(Integer, nullable=False, default=0)
    uct_sum = Column(Float, nullable=False, default=0.0)
    bytes = Column(BigInteger, nullable=False, default=0)
    hist = Column(JSONB)                                                 # counts per HIST_BOUNDS bucket
    ingested_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)

    __table_args__ = (
        Index("ix_apm_web_roll_ts", "timestamp"),
        Index("ix_apm_web_roll_agent_ts", "agent_name", "timestamp"),
        Index("ix_apm_web_roll_site_ts", "site", "timestamp"),
    )


class ApmGatewayRequests(Base):
    __tablename__ = "apm_gateway_requests"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    timestamp = Column(TIMESTAMP(timezone=True), nullable=False)
    gateway_id = Column(Integer)
    gateway_name = Column(String(120))
    request_id = Column(String(64))
    site_id = Column(Integer)
    host = Column(String(255))
    client_ip = Column(String(64))
    country = Column(String(8))
    method = Column(String(12))
    path = Column(String(512))
    status = Column(Integer)
    rt_ms = Column(Float)
    uct_ms = Column(Float)
    uht_ms = Column(Float)
    urt_ms = Column(Float)
    upstream_addr = Column(String(128))
    tls = Column(String(16))
    bytes = Column(BigInteger)
    user_agent = Column(String(300))
    waf_verdict = Column(String(16))                                     # pass | alert | block
    waf_rules = Column(JSONB)                                            # [{"id","msg"}] (ids/messages only)
    ingested_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)

    __table_args__ = (
        Index("ix_apm_gw_req_ts", "timestamp"),
        Index("ix_apm_gw_req_rid", "request_id"),
        Index("ix_apm_gw_req_ip_ts", "client_ip", "timestamp"),
    )


class ApmDbStatements(Base):
    __tablename__ = "apm_db_statements"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    timestamp = Column(TIMESTAMP(timezone=True), nullable=False)         # end of the poll interval
    agent_name = Column(String(255), nullable=False)
    engine = Column(String(16))
    service_name = Column(String(255))
    interval_s = Column(Float)
    digest = Column(String(64))                                          # queryid / sql_id / digest / queryHash
    statement = Column(Text)                                             # normalised (literals → ?)
    db_name = Column(String(128))
    user_name = Column(String(128))
    calls = Column(BigInteger, nullable=False, default=0)
    total_ms = Column(Float, nullable=False, default=0.0)
    mean_ms = Column(Float)
    max_ms = Column(Float)
    rows = Column(BigInteger)
    extra = Column(JSONB)
    findings = Column(JSONB)
    ingested_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)

    __table_args__ = (
        Index("ix_apm_db_stmt_ts", "timestamp"),
        Index("ix_apm_db_stmt_svc_ts", "agent_name", "service_name", "timestamp"),
        Index("ix_apm_db_stmt_digest", "digest"),
    )


class ApmDbLive(Base):
    __tablename__ = "apm_db_live"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    timestamp = Column(TIMESTAMP(timezone=True), nullable=False)         # snapshot time
    agent_name = Column(String(255), nullable=False)
    engine = Column(String(16))
    service_name = Column(String(255))
    session_id = Column(String(64))
    user_name = Column(String(128))
    client_addr = Column(String(128))
    client_port = Column(Integer)
    program = Column(String(255))
    state = Column(String(64))
    wait_class = Column(String(64))
    wait_event = Column(String(255))
    elapsed_ms = Column(Float)
    digest = Column(String(64))
    statement = Column(Text)
    blocked_by = Column(String(255))
    db_name = Column(String(128))
    ingested_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)

    __table_args__ = (
        Index("ix_apm_db_live_ts", "timestamp"),
        Index("ix_apm_db_live_svc_ts", "agent_name", "service_name", "timestamp"),
    )


class ApmRequestEvidence(Base):
    """Log lines that explain why a request took its time / was blocked, per component.
    request_id is NULL for database-host lines shipped on their own (correlated by time window)."""
    __tablename__ = "apm_request_evidence"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    ts = Column(TIMESTAMP(timezone=True), nullable=False)               # time of the log line
    request_id = Column(String(64))
    agent_name = Column(String(255), nullable=False)                    # "gateway:<name>" for WAF gateways
    component = Column(String(8), nullable=False)                       # waf | web | app | db
    source = Column(String(512))                                        # log file
    line = Column(Text, nullable=False)                                 # raw line (query values / SQL literals masked)
    rule_id = Column(String(16))
    severity = Column(String(16))
    extra = Column(JSONB)
    ingested_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)

    __table_args__ = (
        Index("ix_apm_evidence_rid", "request_id"),
        Index("ix_apm_evidence_ts", "ts"),
        Index("ix_apm_evidence_agent_comp_ts", "agent_name", "component", "ts"),
    )


class ApmSources(Base):
    """Latest status per collector source: a log file, a DB service."""
    __tablename__ = "apm_sources"

    id = Column(Integer, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False)
    kind = Column(String(8), nullable=False)                             # web | db
    engine = Column(String(16))                                          # nginx | apache | postgresql | …
    name = Column(String(512), nullable=False)                           # log path / service name
    site = Column(String(255))
    status = Column(String(16))                                          # ok | partial | no_timing | unavailable | …
    detail = Column(JSONB)
    hint = Column(Text)
    updated_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)

    __table_args__ = (UniqueConstraint("agent_name", "kind", "name", name="uq_apm_source"),)


class ApmPlans(Base):
    __tablename__ = "apm_plans"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False)
    engine = Column(String(16))
    service_name = Column(String(255))
    plan_key = Column(String(64), nullable=False, index=True)            # sha of agent/engine/service/digest/statement
    digest = Column(String(64))
    statement = Column(Text)
    plan = Column(JSONB)                                                 # {tree, raw, command, notes, …}
    requested_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now, index=True)


class ApmSlos(Base):
    __tablename__ = "apm_slos"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(160), nullable=False)
    kind = Column(String(16), nullable=False)                            # availability | latency | db_latency
    site = Column(String(255))                                           # web SLOs: site filter
    path_pattern = Column(String(255))                                   # glob on route, e.g. /api/ledger/*
    agent_name = Column(String(255))
    service_name = Column(String(255))                                   # db_latency
    threshold_ms = Column(Float)                                         # latency / db_latency
    target_pct = Column(Float, nullable=False, default=99.0)
    window_days = Column(Integer, nullable=False, default=30)
    enabled = Column(Boolean, nullable=False, default=True)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class ApmTransactions(Base):
    __tablename__ = "apm_transactions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(160), nullable=False)
    site = Column(String(255))
    method = Column(String(12))
    pattern = Column(String(255), nullable=False)                        # glob on route
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())

    __table_args__ = (UniqueConstraint("name", name="uq_apm_transaction_name"),)


class ApmIpGeo(Base):
    """Client IP → country cache for the APM region filter (v8.8). Filled from the WAF gateway's
    country, the MaxMind database (GEOIP_DB_PATH) or the online lookup used by XDR; a NULL
    country is a failed lookup, retried after a day."""
    __tablename__ = "apm_ip_geo"

    ip = Column(String(64), primary_key=True)
    country = Column(String(8))                                          # ISO 3166-1 alpha-2, NULL = not resolvable
    city = Column(String(128))
    source = Column(String(16))                                          # gateway | maxmind | lookup
    resolved_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)


class ApmConfigChanges(Base):
    """v9.1 — `apm_configure` change log: what the agent changed, where the backup is, whether it was
    tested / reloaded, and whether the backup has been restored."""
    __tablename__ = "apm_config_changes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now, index=True)
    agent_name = Column(String(255), nullable=False, index=True)
    component = Column(String(16), nullable=False)                       # nginx | apache | weblogic | postgresql | …
    service_name = Column(String(255))                                   # database credential used (databases)
    file = Column(String(1024))
    backup_path = Column(String(1024))
    diff = Column(Text)
    notes = Column(JSONB)
    status = Column(String(32), nullable=False)                          # applied | applied_not_reloaded | applied_restart_required | failed_restored | rolled_back | failed
    tested = Column(JSONB)
    reloaded = Column(Boolean, nullable=False, default=False)
    restart_required = Column(Boolean, nullable=False, default=False)
    rollback_available = Column(Boolean, nullable=False, default=False)
    rolled_back_at = Column(TIMESTAMP(timezone=True))
    rolled_back_by = Column(String(255))
    applied_by = Column(String(255))
    error = Column(Text)
    result = Column(JSONB)


class ApmDbSessionSql(Base):
    """v9.10.0 - which statement a database session executed, and when (Oracle: V$OPEN_CURSOR last active time).
    Links a request to the SQL of the session that served it: by ECID, by the client process (Forms: the frmweb
    process id) or, failing both, by the seconds the request ran in."""
    __tablename__ = "apm_db_session_sql"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    timestamp = Column(TIMESTAMP(timezone=True), nullable=False)         # when the statement was last active in the session
    agent_name = Column(String(255), nullable=False)
    engine = Column(String(16))
    service_name = Column(String(255))
    session_id = Column(String(64))                                      # sid,serial#
    user_name = Column(String(128))
    client_addr = Column(String(128))                                    # v$session.machine
    client_pid = Column(String(64))                                      # v$session.process (the client's OS process id)
    program = Column(String(255))
    module = Column(String(255))
    action = Column(String(255))
    client_id = Column(String(255))
    ecid = Column(String(128))
    digest = Column(String(64))                                          # sql_id
    statement = Column(Text)
    mean_ms = Column(Float)                                              # the statement's mean time overall (V$SQLSTATS)
    ingested_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)

    __table_args__ = (
        Index("ix_apm_db_sess_sql_svc_ts", "agent_name", "service_name", "timestamp"),
        Index("ix_apm_db_sess_sql_ts", "timestamp"),
        Index("ix_apm_db_sess_sql_ecid", "ecid"),
    )


class ApmFormsReports(Base):
    """v9.1 — Oracle Forms & Reports samples (category apm_web, kind=forms)."""
    __tablename__ = "apm_forms_reports"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    timestamp = Column(TIMESTAMP(timezone=True), nullable=False)
    agent_name = Column(String(255), nullable=False)
    forms_sessions = Column(Integer)                                     # frmweb processes
    forms_cpu_pct = Column(Float)
    forms_rss_bytes = Column(BigInteger)
    forms_oldest_s = Column(Float)
    forms_by_user = Column(JSONB)
    forms_runtimes = Column(JSONB)                                       # [{pid, user, age_s, cpu_pct, rss_bytes}]
    reports_running = Column(Integer)
    reports_queued = Column(Integer)
    reports_failed = Column(Integer)
    reports_finished = Column(Integer)
    reports_engines = Column(Integer)                                    # rwEng processes
    reports = Column(JSONB)                                              # per showjobs URL: counts, jobs, error
    ingested_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)

    __table_args__ = (Index("ix_apm_forms_agent_ts", "agent_name", "timestamp"),)


TIME_SERIES = {
    "apm_web_requests": "timestamp",
    "apm_web_rollups": "timestamp",
    "apm_gateway_requests": "timestamp",
    "apm_db_statements": "timestamp",
    "apm_db_live": "timestamp",
    "apm_request_evidence": "ts",
    "apm_forms_reports": "timestamp",
}
ALL_TABLES = list(TIME_SERIES) + ["apm_sources", "apm_plans", "apm_slos", "apm_transactions", "apm_ip_geo",
                                  "apm_config_changes"]
