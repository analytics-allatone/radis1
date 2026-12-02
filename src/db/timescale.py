"""
db/timescale.py — idempotent TimescaleDB setup for the high-volume tables.

Runs on every startup when TIMESCALE_ENABLED=true. Every statement is safe to
re-run: `create_hypertable(..., if_not_exists => TRUE, migrate_data => TRUE)`
and `add_retention_policy(..., if_not_exists => TRUE)`.

If the `timescaledb` extension is not installed on the target database the
function logs once and returns — the app keeps working on plain Postgres, just
without chunking/retention.

Why hypertables: every event table grows by thousands of rows per agent per
hour. Chunking by `timestamp` keeps inserts and time-range queries fast, and
retention policies drop whole chunks instead of running DELETEs.
"""
from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from core.settings import settings

# table -> time column. All event tables partition on the agent-reported
# timestamp so that late-arriving events land in the right chunk.
EVENT_TABLES = {
    "auth_events": "timestamp",
    "file_events": "timestamp",
    "network_events": "timestamp",
    "process_events": "timestamp",
    "usb_events": "timestamp",
    "email_messages": "received_at",
    "os_compliance_results": "ts",       # v9.1 OS benchmark score history (kept event_retention_days)
    "ad_events": "timestamp",            # v9.1.1 identity: Active Directory Security-log events
    "pam_events": "timestamp",           # v9.1.1 identity: Linux PAM events
    "entra_signins": "ts",               # v9.1.1 identity: Entra ID sign-in logs
    "entra_audit": "ts",                 # v9.1.1 identity: Entra ID directory audit
}
METRIC_TABLES = {
    "firewall_events": "timestamp",
    "device_metrics": "timestamp",
    "capacity_monitoring_events": "timestamp",
    "postgres_db_events": "timestamp",
    "mysql_db_events": "timestamp",
    "oracle_db_events": "timestamp",
    "redis_db_events": "timestamp",
    "mongo_db_events": "timestamp",
    "web_server_events": "timestamp",
    "fly_events": "timestamp",
    "appserver_events": "timestamp",
    # APM (models/apm_model.py)
    "apm_web_requests": "timestamp",
    "apm_web_rollups": "timestamp",
    "apm_gateway_requests": "timestamp",
    "apm_db_statements": "timestamp",
    "apm_db_live": "timestamp",
    "apm_db_session_sql": "timestamp",
    "apm_rum_events": "timestamp",       # v9.14 browser timings
    "apm_rum_errors": "timestamp",       # v9.15 errors in the browser
    "apm_request_evidence": "ts",
    "apm_forms_reports": "timestamp",            # v9.1
    "db_replication_samples": "timestamp",       # v9.1
    # WAF gateway (models/waf_gateway_model.py, v8.8)
    "waf_traffic_rollups": "timestamp",
    "waf_gateway_logs": "ts",
    "waf_dns_checks": "ts",                       # v8.9
    "waf_node_metrics": "ts",            # v8.9 gateway node load
    # v9.2 cloud monitoring (models/cloud_metrics_model.py, models/cloudmon_model.py)
    "cloud_metrics": "ts",
    "cloud_events": "timestamp",
    "cloud_flows": "ts",
    "k8s_events": "ts",                  # v9.4 Kubernetes events (models/k8s_model.py)
    "k8s_metrics": "ts",                 # v9.4 Kubernetes node / pod metrics
    "container_stats": "ts",                     # v9.4 containers (30 s samples per container)
    "container_events": "ts",                    # v9.4 container lifecycle / actions
}

# Composite indexes the dashboards and SOC2 reports actually filter on.
INDEXES = [
    ("ix_auth_events_agent_ts", "auth_events", "(agent_name, timestamp DESC)"),
    ("ix_file_events_agent_ts", "file_events", "(agent_name, timestamp DESC)"),
    ("ix_network_events_agent_ts", "network_events", "(agent_name, timestamp DESC)"),
    ("ix_process_events_agent_ts", "process_events", "(agent_name, timestamp DESC)"),
    ("ix_usb_events_agent_ts", "usb_events", "(agent_name, timestamp DESC)"),
    ("ix_capacity_agent_ts", "capacity_monitoring_events", "(agent_name, timestamp DESC)"),
    ("ix_security_alerts_agent_last", "security_alerts", "(agent_name, last_seen DESC)"),
    ("ix_security_alerts_severity", "security_alerts", "(severity DESC, last_seen DESC)"),
    ("ix_fw_events_ts", "firewall_events", "(timestamp DESC)"),
    ("ix_fw_events_src_ts", "firewall_events", "(src_ip, timestamp DESC)"),
    ("ix_fw_events_action_ts", "firewall_events", "(action, timestamp DESC)"),
    ("ix_device_metrics_dev_ts", "device_metrics", "(device_id, timestamp DESC)"),
    # v9.4 containers: a container's processes / connections / flows (only attributed rows are indexed)
    ("ix_process_events_container_ts", "process_events", "(container_id, timestamp DESC) WHERE container_id IS NOT NULL"),
    ("ix_network_events_container_ts", "network_events", "(container_id, timestamp DESC) WHERE container_id IS NOT NULL"),
]

# sigma_batch.py relies on ON CONFLICT (rule_id, agent_name, entity, first_seen)
UNIQUE_INDEXES = [
    ("uq_security_alerts_dedupe", "security_alerts", "(rule_id, agent_name, entity, first_seen)"),
]


async def _table_exists(conn: AsyncConnection, table: str) -> bool:
    r = await conn.execute(text("SELECT to_regclass(:t)"), {"t": f"public.{table}"})
    return r.scalar() is not None


async def _column_type(conn: AsyncConnection, table: str, column: str) -> str | None:
    r = await conn.execute(text("""
        SELECT data_type FROM information_schema.columns
        WHERE table_schema='public' AND table_name=:t AND column_name=:c
    """), {"t": table, "c": column})
    return r.scalar()


async def apply_timescale(conn: AsyncConnection) -> None:
    # 1. plain indexes first — useful even without Timescale
    for name, table, cols in INDEXES:
        if await _table_exists(conn, table):
            await conn.execute(text(f"CREATE INDEX IF NOT EXISTS {name} ON {table} {cols}"))
    for name, table, cols in UNIQUE_INDEXES:
        if await _table_exists(conn, table):
            await conn.execute(text(f"CREATE UNIQUE INDEX IF NOT EXISTS {name} ON {table} {cols}"))

    # 2. extension present?
    r = await conn.execute(text("SELECT 1 FROM pg_extension WHERE extname='timescaledb'"))
    if r.scalar() is None:
        try:
            # v9.3: in a savepoint — on plain PostgreSQL the failed CREATE EXTENSION used to abort the
            # whole transaction, rolling back the indexes above (uq_security_alerts_dedupe, which the
            # Sigma batch's ON CONFLICT needs, was never created there)
            async with conn.begin_nested():
                await conn.execute(text("CREATE EXTENSION IF NOT EXISTS timescaledb"))
        except Exception as e:  # not a Timescale image, or no privilege
            print(f"[timescale] extension unavailable ({e.__class__.__name__}); "
                  f"running on plain PostgreSQL without chunking/retention")
            return

    async def _hypertable(table: str, col: str, retention_days: int):
        if not await _table_exists(conn, table):
            return
        if await _column_type(conn, table, col) is None:
            return
        # Hypertables need the time column in the primary key / unique indexes.
        # Our tables use a plain BIGSERIAL id PK; drop it to a non-unique index
        # so create_hypertable can proceed. Rows are still addressable by id.
        await conn.execute(text(f"""
            DO $$
            BEGIN
              IF EXISTS (
                SELECT 1 FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid
                WHERE t.relname = '{table}' AND c.contype = 'p'
                  AND NOT EXISTS (SELECT 1 FROM timescaledb_information.hypertables
                                  WHERE hypertable_name = '{table}')
              ) THEN
                EXECUTE format('ALTER TABLE %I DROP CONSTRAINT %I', '{table}', '{table}_pkey');
                EXECUTE format('CREATE INDEX IF NOT EXISTS %I ON %I (id)', 'ix_{table}_id', '{table}');
              END IF;
            END $$;
        """))
        # create_hypertable enforces NOT NULL on the time column
        if await _column_type(conn, table, "ingested_at"):
            await conn.execute(text(
                f"UPDATE {table} SET {col} = ingested_at WHERE {col} IS NULL"))
        await conn.execute(text(f"""
            SELECT create_hypertable('{table}', '{col}',
                                     chunk_time_interval => INTERVAL '{settings.timescale_chunk_interval}',
                                     if_not_exists => TRUE, migrate_data => TRUE)
        """))
        await conn.execute(text(f"""
            SELECT add_retention_policy('{table}', INTERVAL '{retention_days} days',
                                        if_not_exists => TRUE)
        """))

    for table, col in EVENT_TABLES.items():
        await _hypertable(table, col, settings.event_retention_days)
    for table, col in METRIC_TABLES.items():
        await _hypertable(table, col, settings.metrics_retention_days)

    print(f"[timescale] hypertables ready; retention events={settings.event_retention_days}d "
          f"metrics={settings.metrics_retention_days}d")
