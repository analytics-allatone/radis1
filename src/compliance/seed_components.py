"""SAMPLE agents + attached components + AI flows (demo mode only).

Gives the Agents full view and the Data & AI Flows page something real to
render on a fresh install: two agents, six components (PostgreSQL, Redis,
WildFly, JBoss, nginx, MySQL) with one recent health event each, and a set of
classified AI routes — some sanctioned, some shadow (with matching SOC alerts).

Idempotent: skipped entirely if the demo agent already exists.
"""
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from models.agent_model import Agents
from models.aiflow_model import AiProviders, AiFlows
from models.appserver_events_model import AppServerEvents
from models.credential_model import CredentialStorage
from models.db_events_models import (PostgresDbEvents, MysqlDbEvents, RedisDbEvents,
                                     OracleDbEvents, MongoDbEvents)
from models.security_alert_model import SecurityAlerts
from models.web_server_events_model import WebServerEvents

A1, A2 = "app-server-01", "win-branch-07"


def _now(mins: int = 0) -> datetime:
    return datetime.now(timezone.utc) - timedelta(minutes=mins)


async def seed_components(db: AsyncSession) -> dict:
    exists = (await db.execute(
        select(Agents).where(Agents.agent_name == A1))).scalars().first()
    if exists:
        return {"seeded": False}

    db.add_all([
        Agents(agent_name=A1, host_name="app-server-01", main_ip="10.20.0.11",
               all_ips=["10.20.0.11"], os="Linux", release="Ubuntu 22.04.4 LTS",
               version="5.15.0-105-generic", machine_architecture="x86_64",
               status="active", is_active=True),
        Agents(agent_name=A2, host_name="WIN-BRANCH-07", main_ip="192.168.40.23",
               all_ips=["192.168.40.23"], os="Windows", release="11 Pro 23H2",
               version="10.0.22631", machine_architecture="AMD64",
               status="active", is_active=True),
    ])

    db.add_all([
        CredentialStorage(agent_name=A1, engine="postgresql", host="10.20.0.11",
                          port=5432, user_name="sentinel_ro",
                          service_name="prod-core", dbname="core", is_active=True),
        CredentialStorage(agent_name=A1, engine="redis", host="10.20.0.11",
                          port=6379, user_name="default",
                          service_name="cache-01", is_active=True),
        CredentialStorage(agent_name=A1, engine="wildfly", host="10.20.0.11",
                          port=9990, user_name="monitor",
                          service_name="erp-portal", is_active=True),
        CredentialStorage(agent_name=A1, engine="jboss", host="10.20.0.11",
                          port=9995, user_name="monitor",
                          service_name="legacy-billing", is_active=True),
        CredentialStorage(agent_name=A1, engine="nginx", host="10.20.0.11",
                          port=80, service_name="edge", is_active=True),
        CredentialStorage(agent_name=A2, engine="mysql", host="192.168.40.23",
                          port=3306, user_name="sentinel_ro",
                          service_name="billing-db", dbname="billing", is_active=True),
        CredentialStorage(agent_name=A1, engine="oracle", host="10.20.0.15",
                          port=1521, user_name="SENTINEL_RO",
                          service_name="ERPPDB1", dbname="ERPPDB1", is_active=True),
        CredentialStorage(agent_name=A2, engine="mongodb", host="192.168.40.23",
                          port=27017, user_name="sentinel_ro",
                          service_name="docs-mongo", dbname="documents", is_active=True),
    ])

    db.add(PostgresDbEvents(
        agent_name=A1, service_name="prod-core", engine="postgresql",
        action="db_health", outcome="success", severity="info",
        collector="db_discovery", tags=["database", "inspect", "postgresql"],
        inspected=True, health_status="healthy", target_name="postgresql@10.20.0.11",
        db_host="10.20.0.11", db_port=5432, db_version="16.3", current_database="core",
        database_count=4, table_count=312, total_size_bytes=45_097_156_608,
        databases=[{"name": "core", "size_bytes": 38_654_705_664},
                   {"name": "audit", "size_bytes": 5_368_709_120},
                   {"name": "reports", "size_bytes": 1_073_741_824},
                   {"name": "postgres", "size_bytes": 8_388_608}],
        basic_connectivity={"version": "PostgreSQL 16.3", "uptime_seconds": 1_814_400,
                            "max_connections": 300, "server_host": "10.20.0.11"},
        database_size=[{"datname": "core", "size_bytes": 38_654_705_664, "pct_used": 85.7},
                       {"datname": "audit", "size_bytes": 5_368_709_120, "pct_used": 11.9},
                       {"datname": "reports", "size_bytes": 1_073_741_824, "pct_used": 2.4}],
        active_connections=[{"state": "active", "connections": 12},
                            {"state": "idle", "connections": 71},
                            {"state": "idle in transaction", "connections": 4}],
        locks_blocking={"blocked": []},
        replication_primary={"status": "primary", "replicas": [
            {"client_addr": "10.20.0.12", "state": "streaming", "sync_state": "async",
             "replay_lag_bytes": 1_204_224}]},
        replication_delay={"max_lag_seconds": 0.8},
        cache_hit_ratio={"buffer_cache_hit_ratio": 99.2, "index_hit_ratio": 98.7},
        dead_tuples_vacuum=[{"relname": "orders", "n_dead_tup": 184_220, "last_autovacuum": "2026-10-25T02:10:00"},
                            {"relname": "events", "n_dead_tup": 92_110, "last_autovacuum": "2026-10-25T03:40:00"}],
        index_usage=[{"relname": "orders", "idx_scan": 9_812_331, "seq_scan": 2_104, "idx_pct": 99.98},
                     {"relname": "customers", "idx_scan": 2_201_948, "seq_scan": 11_221, "idx_pct": 99.5}],
        transaction_wraparound={"oldest_xid_age": 48_212_104, "pct_to_wraparound": 2.2},
        wal_checkpoint={"checkpoints_timed": 1_104, "checkpoints_req": 19, "wal_bytes": 921_600_000_000},
        table_bloat=[{"relname": "orders", "bloat_pct": 14.2, "waste_bytes": 2_147_483_648},
                     {"relname": "sessions", "bloat_pct": 31.5, "waste_bytes": 734_003_200}],
        system_resources={"cpu_percent": 23.4, "memory_percent": 61.2, "disk_percent": 58.0,
                          "load_avg_1_5_15": [1.2, 1.1, 0.9]},
        health_summary={"total_sessions": 87, "active_sessions": 12,
                        "blocked_sessions": 0, "total_size_bytes": 45_097_156_608},
        timestamp=_now(7)))

    db.add(OracleDbEvents(
        agent_name=A1, service_name="ERPPDB1", engine="oracle",
        action="db_health", outcome="success", severity="warning",
        collector="db_discovery", tags=["database", "inspect", "oracle"],
        inspected=True, health_status="warning", target_name="oracle@10.20.0.15",
        db_host="10.20.0.15", db_port=1521, db_version="19.21.0.0.0",
        current_database="ERPPDB1", database_count=1, table_count=4_812,
        total_size_bytes=214_748_364_800,
        databases=[{"name": "ERPPDB1", "open_mode": "READ WRITE"}],
        sessions_current=214, sessions_active=37, sessions_blocked=2, is_cdb=True,
        uptime_seconds=3_974_400, database_role="PRIMARY", open_mode="READ WRITE",
        cache_hit_pct=97.9, library_hit_pct=96.1, dict_hit_pct=94.8,
        connectivity_version={"version": "19.21.0.0.0", "instance_name": "ERPCDB",
                              "instance_status": "OPEN", "log_mode": "ARCHIVELOG",
                              "database_role": "PRIMARY", "uptime_seconds": 3_974_400},
        database_sizes=[
            {"datname": "SYSTEM", "ts_type": "PERMANENT", "total_mb": 2_048, "used_mb": 1_911, "free_mb": 137, "pct_used": 93.3},
            {"datname": "SYSAUX", "ts_type": "PERMANENT", "total_mb": 4_096, "used_mb": 3_120, "free_mb": 976, "pct_used": 76.2},
            {"datname": "ERP_DATA", "ts_type": "PERMANENT", "total_mb": 163_840, "used_mb": 142_911, "free_mb": 20_929, "pct_used": 87.2},
            {"datname": "ERP_IDX", "ts_type": "PERMANENT", "total_mb": 40_960, "used_mb": 29_104, "free_mb": 11_856, "pct_used": 71.1},
            {"datname": "UNDOTBS1", "ts_type": "UNDO", "total_mb": 8_192, "used_mb": 2_010, "free_mb": 6_182, "pct_used": 24.5},
            {"datname": "TEMP", "ts_type": "TEMP", "total_mb": 16_384, "used_mb": 3_277, "free_mb": 13_107, "pct_used": 20.0}],
        active_connections=[{"status": "ACTIVE", "connections": 37}, {"status": "INACTIVE", "connections": 177}],
        session_summary={"total": 214, "active": 37, "blocked": 2, "inactive": 177},
        sessions_by_user=[
            {"username": "ERP_APP", "machine": "app-server-01", "program": "JDBC Thin Client", "sessions": 148},
            {"username": "BATCH", "machine": "etl-02", "program": "sqlplus@etl-02", "sessions": 22},
            {"username": "(background)", "machine": "10.20.0.15", "program": "oracle (BG)", "sessions": 41},
            {"username": "SENTINEL_RO", "machine": "app-server-01", "program": "python", "sessions": 3}],
        idle_sessions=[{"sid": 412, "serial": 9931, "username": "ERP_APP", "machine": "app-server-01",
                        "program": "JDBC Thin Client", "status": "INACTIVE", "idle_seconds": 7_240}],
        long_running_queries=[
            {"sid": 388, "username": "BATCH", "sql_id": "7h2x9k1mpq0rt", "duration_seconds": 2_911,
             "sql_text": "INSERT /*+ APPEND */ INTO gl_balances_hist SELECT * FROM gl_balances WHERE period = :1",
             "wait_class": "User I/O", "event": "direct path write"}],
        locks_blocking={"blocked": [
            {"blocked_sid": 221, "blocking_sid": 388, "username": "ERP_APP",
             "event": "enq: TX - row lock contention", "wait_class": "Application", "seconds_in_wait": 164},
            {"blocked_sid": 305, "blocking_sid": 388, "username": "ERP_APP",
             "event": "enq: TX - row lock contention", "wait_class": "Application", "seconds_in_wait": 92}]},
        cache_hit_ratio={"buffer_cache_hit_ratio": 97.9, "library_hit_ratio": 96.1, "dictionary_hit_ratio": 94.8},
        memory={"sga_total_bytes": 17_179_869_184, "buffer_cache_bytes": 10_737_418_240,
                "shared_pool_bytes": 3_221_225_472, "pga_allocated_bytes": 4_294_967_296,
                "pga_inuse_bytes": 3_006_477_107},
        resource_limits=[
            {"resource_name": "processes", "current_utilization": 231, "max_utilization": 402, "limit_value": "600"},
            {"resource_name": "sessions", "current_utilization": 214, "max_utilization": 455, "limit_value": "928"},
            {"resource_name": "transactions", "current_utilization": 9, "max_utilization": 61, "limit_value": "1020"}],
        top_sql_elapsed=[
            {"sql_id": "7h2x9k1mpq0rt", "elapsed_s": 2_911.4, "cpu_s": 812.0, "executions": 1, "avg_ms": 2_911_400,
             "parsing_schema": "BATCH", "sql_text": "INSERT /*+ APPEND */ INTO gl_balances_hist SELECT * FROM gl_balances WHERE period = :1"},
            {"sql_id": "c4dq8w0fz7yvb", "elapsed_s": 418.2, "cpu_s": 260.1, "executions": 51_204, "avg_ms": 8.2,
             "parsing_schema": "ERP_APP", "sql_text": "SELECT o.*, c.name FROM orders o JOIN customers c ON c.id = o.cust_id WHERE o.status = :1"},
            {"sql_id": "9m1kp2r5tt3ya", "elapsed_s": 201.9, "cpu_s": 188.4, "executions": 1_102_330, "avg_ms": 0.18,
             "parsing_schema": "ERP_APP", "sql_text": "SELECT 1 FROM dual"}],
        top_sql_executions=[
            {"sql_id": "9m1kp2r5tt3ya", "executions": 1_102_330, "elapsed_s": 201.9, "avg_ms": 0.18, "parsing_schema": "ERP_APP", "sql_text": "SELECT 1 FROM dual"},
            {"sql_id": "c4dq8w0fz7yvb", "executions": 51_204, "elapsed_s": 418.2, "avg_ms": 8.2, "parsing_schema": "ERP_APP", "sql_text": "SELECT o.*, c.name FROM orders o JOIN customers c ..."}],
        top_segments=[
            {"owner": "ERP_APP", "segment_name": "GL_JOURNAL_LINES", "segment_type": "TABLE", "total_size_bytes": 42_949_672_960},
            {"owner": "ERP_APP", "segment_name": "ORDERS", "segment_type": "TABLE", "total_size_bytes": 21_474_836_480},
            {"owner": "ERP_APP", "segment_name": "GL_JOURNAL_LINES_PK", "segment_type": "INDEX", "total_size_bytes": 9_663_676_416}],
        table_bloat=[{"relname": "GL_JOURNAL_LINES", "schemaname": "ERP_APP", "tablespace": "ERP_DATA", "segment_type": "TABLE", "total_size_bytes": 42_949_672_960}],
        index_usage={"unusable_indexes": [{"owner": "ERP_APP", "index_name": "IDX_ORDERS_LEGACY", "status": "UNUSABLE"}],
                     "monitoring_note": "per-index usage needs ALTER INDEX ... MONITORING USAGE"},
        dead_tuples_vacuum={"reason": "Oracle uses undo/redo, not vacuum", "not_applicable": True,
                            "stale_stats": [{"owner": "ERP_APP", "table_name": "ORDERS"}]},
        wal_checkpoint=[{"actual_redo_blks": 18_441, "target_redo_blks": 96_000, "recovery_estimated_ios": 1_204}],
        replication_primary={"status": [{"name": "transport lag", "value": "+00 00:00:02"},
                                        {"name": "apply lag", "value": "+00 00:00:04"}]},
        replication_delay={"status": [{"name": "apply lag", "value": "+00 00:00:04"}]},
        standby_destinations=[{"dest_id": 2, "destination": "service=erp_standby", "status": "VALID", "target": "STANDBY"}],
        alert_log_errors=[{"event_time": "2026-10-25T04:12:00", "level": 2, "message": "ORA-01555: snapshot too old: rollback segment number 7 too small"}],
        modified_parameters=[{"name": "sga_target", "value": "16G", "is_default": "FALSE"},
                             {"name": "processes", "value": "600", "is_default": "FALSE"},
                             {"name": "open_cursors", "value": "1500", "is_default": "FALSE"}],
        rman_backups=[{"input_type": "DB INCR", "status": "COMPLETED", "start_time": "2026-10-25T01:00:00", "end_time": "2026-10-25T01:41:12"},
                      {"input_type": "ARCHIVELOG", "status": "COMPLETED", "start_time": "2026-10-25T13:00:00", "end_time": "2026-10-25T13:04:30"}],
        health_summary={"total_sessions": 214, "active_sessions": 37, "blocked_sessions": 2,
                        "total_size_bytes": 214_748_364_800},
        issues=[{"severity": "high", "section": "locks_blocking", "message": "2 sessions blocked by SID 388 for >90 s"},
                {"severity": "medium", "section": "database_sizes", "message": "SYSTEM tablespace 93% used"},
                {"severity": "medium", "section": "alert_log_errors", "message": "ORA-01555 in the last 24h"}],
        timestamp=_now(6)))

    db.add(MongoDbEvents(
        agent_name=A2, service_name="docs-mongo", engine="mongodb",
        action="db_health", outcome="success", severity="info",
        collector="db_discovery", tags=["database", "inspect", "mongodb"],
        inspected=True, health_status="healthy", target_name="mongodb@192.168.40.23",
        db_host="192.168.40.23", db_port=27017, db_version="7.0.12",
        current_database="documents", database_count=3, table_count=41,
        total_size_bytes=12_884_901_888,
        databases=[{"name": "documents", "size_bytes": 11_811_160_064},
                   {"name": "sessions", "size_bytes": 1_040_187_392},
                   {"name": "admin", "size_bytes": 33_554_432}],
        connectivity_version={"version": "7.0.12", "replica_set": "rs0", "role": "PRIMARY",
                              "uptime_seconds": 2_246_400, "storage_engine": "wiredTiger"},
        database_sizes=[{"datname": "documents", "size_bytes": 11_811_160_064, "collections": 28, "indexes": 61},
                        {"datname": "sessions", "size_bytes": 1_040_187_392, "collections": 3, "indexes": 5}],
        active_connections=[{"state": "current", "connections": 146}, {"state": "available", "connections": 51_054}],
        session_summary={"total": 146, "active": 19, "blocked": 0, "inactive": 127},
        sessions_by_user=[{"username": "docs_app", "machine": "WIN-BRANCH-07", "program": "mongodb-driver/4.11", "sessions": 131},
                          {"username": "sentinel_ro", "machine": "WIN-BRANCH-07", "program": "pymongo", "sessions": 2}],
        long_running_queries=[{"opid": 58_221, "secs_running": 41, "ns": "documents.kyc_files", "op": "query",
                               "command": "aggregate $match status:pending $lookup customers"}],
        cache_hit_ratio={"wiredtiger_cache_hit_ratio": 99.4},
        memory={"resident_mb": 6_144, "virtual_mb": 9_980, "wiredtiger_cache_mb": 4_096},
        top_segments=[{"collection": "documents.kyc_files", "total_size_bytes": 8_589_934_592, "documents": 2_104_311},
                      {"collection": "documents.customers", "total_size_bytes": 2_147_483_648, "documents": 912_004}],
        index_usage=[{"collection": "documents.kyc_files", "index": "customer_id_1_status_1", "ops": 4_120_339},
                     {"collection": "documents.customers", "index": "_id_", "ops": 1_911_221}],
        replication_primary={"set": "rs0", "members": [
            {"name": "192.168.40.23:27017", "state": "PRIMARY", "health": 1},
            {"name": "192.168.40.24:27017", "state": "SECONDARY", "health": 1, "lag_seconds": 1}]},
        replication_delay={"max_lag_seconds": 1},
        system_resources={"cpu_percent": 18.2, "memory_percent": 54.9, "disk_percent": 44.1},
        health_summary={"total_sessions": 146, "active_sessions": 19, "blocked_sessions": 0,
                        "total_size_bytes": 12_884_901_888},
        timestamp=_now(8)))

    db.add(RedisDbEvents(
        agent_name=A1, service_name="cache-01", engine="redis",
        action="db_health", outcome="success", severity="info",
        collector="db_discovery", inspected=True, health_status="healthy",
        db_host="10.20.0.11", db_port=6379, db_version="7.2.4",
        uptime_seconds=2_592_000, connected_clients=214,
        used_memory_bytes=3_436_073_984, hit_ratio_pct=97.4,
        role="master", connected_slaves=1,
        connectivity_version={"redis_version": "7.2.4", "mode": "standalone", "role": "master",
                              "uptime_seconds": 2_592_000, "tcp_port": 6379},
        database_sizes=[{"db": "db0", "keys": 1_842_119, "expires": 1_204_330, "avg_ttl_ms": 1_740_000},
                        {"db": "db1", "keys": 20_114, "expires": 0}],
        active_connections=[{"state": "connected_clients", "connections": 214},
                            {"state": "blocked_clients", "connections": 0}],
        cache_hit_ratio={"keyspace_hits": 48_210_440, "keyspace_misses": 1_287_002, "hit_ratio_pct": 97.4},
        long_running_queries=[{"id": 9_122, "cmd": "KEYS session:*", "duration_ms": 412, "client": "10.20.0.11:50212"}],
        replication_primary={"role": "master", "connected_slaves": 1,
                             "slaves": [{"ip": "10.20.0.13", "state": "online", "offset_lag": 0}]},
        replication_delay={"max_offset_lag": 0},
        system_resources={"cpu_percent": 9.1, "memory_percent": 40.0,
                          "used_memory_bytes": 3_436_073_984, "maxmemory_bytes": 8_589_934_592,
                          "mem_fragmentation_ratio": 1.08, "evicted_keys": 0,
                          "maxmemory_policy": "allkeys-lru"},
        health_summary={"total_sessions": 214, "hit_ratio_pct": 97.4,
                        "used_memory_bytes": 3_436_073_984}, timestamp=_now(5)))

    db.add(AppServerEvents(
        agent_name=A1, service_name="erp-portal", category="app_servers",
        engine="appserver", server="wildfly", backend="api",
        action="appserver_health", outcome="success", severity="info",
        collector="appserver_inspect", inspected=True, health_status="healthy",
        detected=True, running=True, process_pid=2143,
        target_name="erp-portal", app_host="10.20.0.11", app_port=8080,
        app_version="WildFly 31.0.1.Final", server_state="running",
        heap_pct=62.8, heap_used=5_368_709_120, gc_time_ms=412,
        thread_count=148, datasource_wait_total=0,
        deployments_ok=6, deployments_total=6, uptime_ms=1_209_600_000,
        timestamp=_now(9)))

    db.add(AppServerEvents(
        agent_name=A1, service_name="legacy-billing", category="app_servers",
        engine="appserver", server="jboss", backend="cli",
        action="appserver_health", outcome="success", severity="warning",
        collector="appserver_inspect", inspected=True, health_status="warning",
        detected=True, running=True, process_pid=1877,
        target_name="legacy-billing", app_host="10.20.0.11", app_port=8180,
        app_version="JBoss EAP 7.4.14", server_state="running",
        heap_pct=91.2, heap_used=7_784_628_224, gc_time_ms=9_834,
        thread_count=203, datasource_wait_total=37,
        deployments_ok=3, deployments_total=4, uptime_ms=4_147_200_000,
        issues=[{"severity": "high", "section": "jvm",
                 "message": "Heap usage above 90% for 30 min"},
                {"severity": "medium", "section": "deployments",
                 "message": "billing-reports.war failed to deploy"}],
        timestamp=_now(4)))

    db.add(WebServerEvents(
        agent_name=A1, service_name="edge", engine="webserver", server="nginx",
        category="web_servers", action="web_health", outcome="success",
        severity="info", collector="web_inspect", inspected=True,
        health_status="healthy", detected=True, running=True, process_pid=901,
        target_name="edge", db_host="10.20.0.11", db_port=80, db_version="1.24.0",
        active_connections=342, requests_total=48_221_903, req_per_sec=128.6,
        busy_workers=12, idle_workers=36, uptime_seconds=1_209_600,
        error_rate_pct=0.21, config_ok=True, timestamp=_now(3)))

    db.add(MysqlDbEvents(
        agent_name=A2, service_name="billing-db", engine="mysql",
        action="db_health", outcome="success", severity="info",
        collector="db_discovery", inspected=True, health_status="healthy",
        db_host="192.168.40.23", db_port=3306, db_version="8.0.36", current_database="billing",
        database_count=2, table_count=96, total_size_bytes=9_663_676_416,
        databases=[{"name": "billing", "size_bytes": 8_589_934_592}, {"name": "audit", "size_bytes": 1_073_741_824}],
        basic_connectivity={"version": "8.0.36", "uptime_seconds": 864_000, "max_connections": 500,
                            "server_host": "192.168.40.23"},
        database_size=[{"datname": "billing", "size_bytes": 8_589_934_592, "tables": 84},
                       {"datname": "audit", "size_bytes": 1_073_741_824, "tables": 12}],
        active_connections=[{"state": "Query", "connections": 6}, {"state": "Sleep", "connections": 25}],
        locks_blocking={"blocked": [], "innodb_row_lock_waits": 14, "innodb_row_lock_time_avg_ms": 3.1},
        replication_primary={"role": "source", "replicas": [{"host": "192.168.40.25", "io_running": "Yes",
                                                             "sql_running": "Yes", "seconds_behind": 0}]},
        replication_delay={"seconds_behind_source": 0},
        cache_hit_ratio={"innodb_buffer_pool_hit_ratio": 99.6, "query_cache_hit_ratio": None},
        index_usage=[{"table": "invoices", "index": "idx_customer_date", "rows_read": 12_044_120},
                     {"table": "payments", "index": "PRIMARY", "rows_read": 4_902_331}],
        table_bloat=[{"table": "invoice_lines", "data_free_bytes": 402_653_184, "fragmentation_pct": 9.4}],
        system_resources={"cpu_percent": 12.7, "memory_percent": 48.3, "disk_percent": 61.0},
        health_summary={"total_sessions": 31, "active_sessions": 6,
                        "blocked_sessions": 0, "total_size_bytes": 9_663_676_416},
        timestamp=_now(11)))

    # ---- AI flows: sanction two providers, leave the rest shadow -------------
    sanctioned_names = ("Anthropic API", "Azure OpenAI")
    provs = (await db.execute(select(AiProviders)
             .where(AiProviders.name.in_(sanctioned_names)))).scalars().all()
    for p in provs:
        p.sanctioned, p.policy = True, "allow"

    flows = [
        dict(agent_name=A1, process_name="python3",
             process_executable="/opt/etl/venv/bin/python3", user_name="etl",
             provider_name="OpenAI API", category="llm_api",
             remote_host="api.openai.com", remote_ip="104.18.33.45",
             remote_port=443, hits=1240, bytes_out=18_874_368, bytes_in=52_428_800,
             sanctioned=False, status="new", first_mins=160, last_mins=6),
        dict(agent_name=A1, process_name="java", user_name="wildfly",
             process_executable="/usr/lib/jvm/java-17/bin/java",
             provider_name="Azure OpenAI", category="llm_api",
             remote_host="erp-gpt.openai.azure.com", remote_ip="20.44.10.9",
             remote_port=443, hits=8_642, bytes_out=104_857_600, bytes_in=314_572_800,
             sanctioned=True, status="seen", first_mins=60 * 24 * 21, last_mins=2),
        dict(agent_name=A1, process_name="node", user_name="svc-support",
             process_executable="/usr/bin/node",
             provider_name="Anthropic API", category="llm_api",
             remote_host="api.anthropic.com", remote_ip="160.79.104.10",
             remote_port=443, hits=3_118, bytes_out=41_943_040, bytes_in=125_829_120,
             sanctioned=True, status="seen", first_mins=60 * 24 * 9, last_mins=14),
        dict(agent_name=A2, process_name="chrome.exe", user_name="priya.n",
             process_executable=r"C:\Program Files\Google\Chrome\chrome.exe",
             provider_name="ChatGPT", category="ai_assistant",
             remote_host="chatgpt.com", remote_ip="172.64.154.211",
             remote_port=443, hits=447, bytes_out=9_437_184, bytes_in=73_400_320,
             sanctioned=False, status="new", first_mins=95, last_mins=12),
        dict(agent_name=A2, process_name="ollama.exe", user_name="dev-kiran",
             process_executable=r"C:\Users\kiran\AppData\Local\Ollama\ollama.exe",
             provider_name="Ollama (local)", category="local_runtime",
             remote_host="127.0.0.1", remote_ip="127.0.0.1",
             remote_port=11434, hits=96, bytes_out=524_288_000, bytes_in=2_147_483_648,
             sanctioned=False, status="new", first_mins=60 * 30, last_mins=41),
        dict(agent_name=A2, process_name="python.exe", user_name="dev-kiran",
             process_executable=r"C:\Python312\python.exe",
             provider_name="Hugging Face", category="ml_platform",
             remote_host="huggingface.co", remote_ip="18.172.134.24",
             remote_port=443, hits=61, bytes_out=1_048_576, bytes_in=6_442_450_944,
             sanctioned=False, status="new", first_mins=60 * 6, last_mins=73),
    ]
    for f in flows:
        first, last = _now(f.pop("first_mins")), _now(f.pop("last_mins"))
        db.add(AiFlows(**f, first_seen=first, last_seen=last))
        if not f["sanctioned"] and f["remote_host"] != "127.0.0.1":
            db.add(SecurityAlerts(
                category="network", rule_id="AI-SHADOW-ROUTE", severity=4,
                agent_name=f["agent_name"],
                entity=f'{f["process_name"]} → {f["provider_name"]}',
                event_count=f["hits"], first_seen=first, last_seen=last,
                detail=(f'Shadow AI route: {f["process_name"]} on {f["agent_name"]} '
                        f'reached {f["provider_name"]} ({f["remote_host"]}) — '
                        f'provider is not sanctioned'),
                technique="T1567", phase="Exfiltration", status="new"))

    await db.commit()
    return {"seeded": True, "agents": 2, "components": 8, "ai_flows": len(flows)}
