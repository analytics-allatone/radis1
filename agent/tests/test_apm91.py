"""v9.1 APM agent tests: WebLogic REST parsing, Forms / Reports outputs, replication normalisers,
kill-session SQL per engine, apm_configure diff + backup + rollback on real temp files (nginx -t
when nginx is installed), WebLogic ELF / server-log evidence.

    cd agent && python -m pytest tests/test_apm91.py -q
"""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors.appprobe import weblogic as WL                 # noqa: E402
from collectors import apm_forms as FR                         # noqa: E402
from collectors import db_kill as K                            # noqa: E402
from collectors import apm_configure as C                      # noqa: E402
from collectors import apm_evidence as E                       # noqa: E402
from collectors.dbprobe import replication as R                # noqa: E402

# ── fixtures (documented formats) ───────────────────────────────────────────────
WLS = {
    "root": {"name": "WLS_FORMS", "state": "RUNNING", "healthState": {"state": "HEALTH_OK", "symptoms": []},
             "weblogicVersion": "WebLogic Server 12.2.1.4.0", "listenAddress": "forms01", "listenPort": 9001,
             "adminServer": False, "openSocketsCurrentCount": 42},
    "jvm": {"heapSizeCurrent": 2147483648, "heapFreeCurrent": 536870912, "heapSizeMax": 4294967296, "heapFreePercent": 25,
            "uptime": 86400000, "javaVersion": "1.8.0_391", "OSName": "Linux"},
    "threadpool": {"executeThreadTotalCount": 32, "executeThreadIdleCount": 20, "hoggingThreadCount": 1, "stuckThreadCount": 2,
                   "queueLength": 3, "pendingUserRequestCount": 1, "throughput": 15.5, "completedRequestCount": 123456},
    "datasources": {"items": [{"name": "jdbc/hrDS", "state": "Running", "activeConnectionsCurrentCount": 12, "currCapacity": 15,
                               "waitingForConnectionCurrentCount": 2, "waitingForConnectionTotal": 40, "leakedConnectionCount": 1,
                               "failedReserveRequestCount": 0, "connectionsTotalCount": 500, "waitSecondsHighCount": 7}]},
    "jms_servers": {"items": [{"name": "JMSServer-0", "healthState": {"state": "HEALTH_OK"}, "messagesCurrentCount": 10,
                               "messagesPendingCount": 1500, "destinationsCurrentCount": 1}]},
    "jms": {"JMSServer-0": {"items": [{"name": "OrderQueue", "destinationType": "Queue", "messagesCurrentCount": 10,
                                       "messagesPendingCount": 1500, "consumersCurrentCount": 2}]}},
    "apps": [{"app": {"name": "formsapp", "applicationType": "ear", "healthState": {"state": "HEALTH_OK"}},
              "components": [{"comp": {"name": "forms01_formsapp_formsweb", "type": "WebAppComponentRuntime", "status": "DEPLOYED",
                                       "contextRoot": "/forms", "openSessionsCurrentCount": 37, "sessionsOpenedTotalCount": 9000},
                              "servlets": {"items": [{"name": "frmservlet", "invocationTotalCount": 100000, "executionTimeAverage": 180,
                                                      "executionTimeHigh": 12000, "executionTimeTotal": 18000000}]}}],
              "workmanagers": {"items": [{"name": "default", "completedRequests": 99000, "pendingRequests": 3, "stuckThreadCount": 2}]}},
             {"app": {"name": "bea_wls_internal", "internal": True, "healthState": {"state": "HEALTH_OK"}}, "components": [], "workmanagers": {}}],
}

SHOWJOBS = """<?xml version="1.0" encoding="UTF-8"?>
<jobQueue server="rep_wls_reports_forms01">
  <job id="101" queueType="current"><name>sales_summary.rdf</name><type>report</type><status code="3">Running</status><owner>hr_user</owner>
    <queued>2026-11-04T10:00:01</queued><started>2026-11-04T10:00:02</started><jobId>101</jobId></job>
  <job id="102" queueType="current"><name>payslip.rdf</name><type>report</type><status code="1">Enqueued</status><owner>pay</owner></job>
  <job id="103" queueType="current"><name>gl.rdf</name><type>report</type><status code="1">Enqueued</status><owner>fin</owner></job>
  <job id="90" queueType="past"><name>ar_aging.rdf</name><type>report</type><status code="4">Finished successfully</status><owner>fin</owner>
    <started>2026-11-04T09:50:00</started><finished>2026-11-04T09:51:30</finished></job>
  <job id="89" queueType="past"><name>inv.rdf</name><type>report</type><status code="5">Terminated with error: REP-1401</status><owner>inv</owner></job>
  <job id="88" queueType="past"><name>x.rdf</name><type>report</type><status code="6">Canceled by user</status><owner>inv</owner></job>
</jobQueue>"""


class FakeProc:
    def __init__(self, name, pid, user="oracle", cmdline=None, rss=100 * 1024 * 1024, cpu=1.5, ct=0.0):
        class MI:
            pass
        mi = MI(); mi.rss = rss
        self.info = {"name": name, "pid": pid, "username": user, "cmdline": cmdline or [name], "memory_info": mi,
                     "cpu_percent": cpu, "create_time": ct}


class WebLogicProbe(unittest.TestCase):
    def test_build_sections_and_metrics(self):
        r = WL.build(WLS)
        self.assertEqual(r["server"], "weblogic")
        self.assertEqual(r["version"], "WebLogic Server 12.2.1.4.0")
        self.assertEqual(r["server_state"], "RUNNING")
        s = r["sections"]
        self.assertEqual(s["jvm"]["heap_used"], 2147483648 - 536870912)
        self.assertAlmostEqual(s["jvm"]["heap_pct"], 37.5)
        self.assertEqual(s["threads"]["stuck"], 2)
        self.assertEqual(s["threads"]["queue_length"], 3)
        ds = s["datasources"]["datasources"][0]
        self.assertEqual((ds["name"], ds["waiting"], ds["leaked"], ds["wait_seconds_high"]), ("jdbc/hrDS", 2, 1, 7))
        self.assertEqual(s["jms"]["pending_total"], 1500)
        self.assertEqual(s["jms"]["servers"][0]["destinations"][0]["name"], "OrderQueue")
        self.assertEqual(s["deployments"]["total"], 2)              # internal app counted as deployment but no components
        self.assertEqual(s["health_summary"]["sessions_open"], 37)
        self.assertEqual(s["servlets"][0]["name"], "frmservlet")
        self.assertEqual(s["thread_pools"]["work_managers"][0]["stuck"], 2)
        self.assertEqual(r["metrics"]["datasource_wait_total"], 2)
        self.assertEqual(r["metrics"]["stuck_threads"], 2)
        self.assertTrue(r["metrics"]["reachable"])
        codes = {i["code"] for i in WL.issues(r)}
        self.assertTrue({"WLS-STUCK-THREADS", "WLS-DS-WAIT", "WLS-DS-LEAK", "WLS-JMS-PENDING", "WLS-QUEUE"} <= codes)

    def test_base_url(self):
        self.assertEqual(WL.base_url("adminhost", 7001), "http://adminhost:7001")
        self.assertEqual(WL.base_url("adminhost:7002"), "https://adminhost:7002")
        self.assertEqual(WL.base_url("https://a.example:9002/"), "https://a.example:9002")
        self.assertEqual(WL.base_url("string", None), "http://127.0.0.1:7001")

    def test_unreachable_shape(self):
        r = WL.inspect({"host": "127.0.0.1", "port": 1, "user_name": "u", "password": "p"})
        self.assertFalse(r["metrics"]["reachable"])
        self.assertIn("error", r["sections"]["connectivity_version"])


class FormsReports(unittest.TestCase):
    def test_parse_showjobs(self):
        j = FR.parse_showjobs(SHOWJOBS)
        self.assertEqual(j["server"], "rep_wls_reports_forms01")
        self.assertEqual(j["counts"], {"running": 1, "queued": 2, "finished": 1, "failed": 1, "cancelled": 1, "total": 6})
        self.assertEqual(j["by_queue"], {"current": 3, "past": 3})
        self.assertEqual(j["jobs"][0]["status"], "running")
        self.assertEqual(j["jobs"][4]["status_text"], "Terminated with error: REP-1401")

    def test_detect_forms_runtimes(self):
        procs = [FakeProc("frmweb", 10, "hr_user"), FakeProc("frmweb", 11, "hr_user", rss=300 * 1024 * 1024), FakeProc("frmweb", 12, "fin"),
                 FakeProc("rwserver", 20, cmdline=["rwserver", "server=rep_wls_reports_forms01"]), FakeProc("rwEng", 21), FakeProc("java", 30)]
        d = FR.detect(procs)
        self.assertEqual(d["forms"]["sessions"], 3)
        self.assertEqual(d["forms"]["by_user"], {"hr_user": 2, "fin": 1})
        self.assertEqual(d["forms"]["runtimes"][0]["pid"], 11)
        self.assertEqual(d["reports"]["servers"][0]["server"], "rep_wls_reports_forms01")
        self.assertEqual(d["reports"]["engines"], 1)

    def test_reports_urls_normalised(self):
        os.environ["APM_REPORTS_URL"] = "http://r:9002/reports/rwservlet?server=rep1"
        try:
            self.assertEqual(FR.reports_urls()[0], "http://r:9002/reports/rwservlet/showjobs?server=rep1&statusformat=xml")
        finally:
            del os.environ["APM_REPORTS_URL"]


class Replication(unittest.TestCase):
    def test_oracle_standby_lag_and_gap(self):
        r = R.oracle_normalize({"database_role": "PHYSICAL STANDBY", "open_mode": "READ ONLY WITH APPLY", "protection_mode": "MAXIMUM PERFORMANCE",
                                "switchover_status": "NOT ALLOWED"},
                               [{"name": "apply lag", "value": "+00 00:07:00", "unit": "day(2) to second(0) interval"},
                                {"name": "transport lag", "value": "+00 00:00:02", "unit": "…"}],
                               [{"thread#": 1, "low_sequence#": 1021, "high_sequence#": 1023}],
                               [{"process": "MRP0", "status": "WAIT_FOR_GAP", "thread#": 1, "sequence#": 1021}, {"process": "RFS", "status": "IDLE"}], [])
        self.assertEqual((r["role"], r["health"], r["apply_lag_s"], r["transport_lag_s"], r["gap"]), ("standby", "broken", 420.0, 2.0, True))
        self.assertTrue(r["apply_running"])
        self.assertIn("1021–1023", r["gap_detail"])
        self.assertEqual(r["mode"]["mrp_status"], "WAIT_FOR_GAP")

    def test_oracle_standby_mrp_down(self):
        r = R.oracle_normalize({"database_role": "PHYSICAL STANDBY"}, [{"name": "apply lag", "value": "+00 00:00:05"}], [], [], [])
        self.assertEqual(r["health"], "broken")
        self.assertFalse(r["apply_running"])
        self.assertTrue(any("MRP" in e for e in r["errors"]))

    def test_oracle_primary_with_dest_error_and_standalone(self):
        r = R.oracle_normalize({"database_role": "PRIMARY", "open_mode": "READ WRITE"}, [], [], [],
                               [{"dest_id": 2, "destination": "PRODDR", "status": "ERROR", "target": "STANDBY", "type": "PHYSICAL",
                                 "error": "ORA-12541: TNS:no listener", "gap_status": None}])
        self.assertEqual((r["role"], r["health"]), ("primary", "warn"))
        self.assertEqual(len(r["peers"]), 1)
        self.assertIn("ORA-12541", r["errors"][0])
        s = R.oracle_normalize({"database_role": "PRIMARY"}, [], [], [], [])
        self.assertEqual(s["role"], "standalone")

    def test_postgres_primary_and_standby(self):
        p = R.postgres_normalize(False, [{"application_name": "dr1", "client_addr": "10.0.0.9", "state": "streaming", "sync_state": "async",
                                          "write_lag_s": 0.1, "flush_lag_s": 0.2, "replay_lag_s": 75.0, "replay_lag_bytes": 123456}],
                                 None, None, [{"slot_name": "dr1_slot", "slot_type": "physical", "active": True}])
        self.assertEqual((p["role"], p["health"], p["apply_lag_s"], p["lag_bytes"]), ("primary", "ok", 75.0, 123456.0))
        s = R.postgres_normalize(True, None, {"status": "streaming", "sender_host": "10.0.0.1", "sender_port": 5432},
                                 {"receive_lsn": "0/5000000", "replay_lsn": "0/4FF0000", "receive_replay_lag_bytes": 65536,
                                  "replay_delay_s": 3.5, "paused": False}, None)
        self.assertEqual((s["role"], s["health"], s["apply_lag_s"], s["lag_bytes"]), ("standby", "ok", 3.5, 65536.0))
        b = R.postgres_normalize(True, None, {}, {"replay_lsn": "0/1"}, None)
        self.assertEqual(b["health"], "broken")
        self.assertIn("no WAL receiver", b["errors"][0])
        inactive = R.postgres_normalize(False, [], None, None, [{"slot_name": "dr1_slot", "slot_type": "physical", "active": False, "retained_bytes": 10}])
        self.assertEqual((inactive["role"], inactive["health"]), ("primary", "broken"))
        alone = R.postgres_normalize(False, [], None, None, [])
        self.assertEqual(alone["role"], "standalone")

    def test_mysql_replica(self):
        rs = {"Replica_IO_Running": "Yes", "Replica_SQL_Running": "No", "Seconds_Behind_Source": None, "Source_Host": "10.0.0.1",
              "Source_Port": 3306, "Source_Log_File": "binlog.000012", "Read_Source_Log_Pos": 5000, "Relay_Source_Log_File": "binlog.000012",
              "Exec_Source_Log_Pos": 4000, "Last_SQL_Error": "Error 'Duplicate entry' on query", "Retrieved_Gtid_Set": "uuid:1-500",
              "Executed_Gtid_Set": "uuid:1-480"}
        r = R.mysql_normalize(rs, [])
        self.assertEqual((r["role"], r["health"], r["lag_bytes"], r["gap"]), ("standby", "broken", 1000.0, True))
        self.assertTrue(r["transport_running"]); self.assertFalse(r["apply_running"])
        self.assertIn("SQL (applier) thread is not running", r["errors"][0])
        ok = R.mysql_normalize({"Slave_IO_Running": "Yes", "Slave_SQL_Running": "Yes", "Seconds_Behind_Master": 12, "Master_Host": "m"}, [])
        self.assertEqual((ok["health"], ok["apply_lag_s"]), ("ok", 12.0))
        prim = R.mysql_normalize({}, [{"Server_Id": 2, "Host": "r1", "Port": 3306}])
        self.assertEqual((prim["role"], prim["peers"][0]["name"]), ("primary", "r1:3306"))
        self.assertEqual(R.mysql_normalize({}, [])["role"], "standalone")

    def test_interval_parse(self):
        self.assertEqual(R._interval_s("+01 02:03:04.5"), 93784.5)
        self.assertEqual(R._interval_s(7), 7.0)
        self.assertIsNone(R._interval_s(None))


class KillSession(unittest.TestCase):
    def test_statements(self):
        self.assertEqual(K.statement("oracle", "132,4411", "kill")[0], "ALTER SYSTEM KILL SESSION '132,4411' IMMEDIATE")
        self.assertEqual(K.statement("oracle", " 132 , 4411 ", "cancel")[0], "ALTER SYSTEM CANCEL SQL '132,4411'")
        self.assertEqual(K.statement("postgresql", "9912", "kill"), ("SELECT pg_terminate_backend(%s)", (9912,)))
        self.assertEqual(K.statement("postgresql", "9912", "cancel"), ("SELECT pg_cancel_backend(%s)", (9912,)))
        self.assertEqual(K.statement("mysql", "77", "kill")[0], "KILL 77")
        self.assertEqual(K.statement("mariadb", "77", "cancel")[0], "KILL QUERY 77")
        self.assertEqual(K.statement("mongodb", "12345", "kill")[0], {"killOp": 1, "op": 12345})
        self.assertEqual(K.statement("mongodb", "shard1:42", "kill")[0], {"killOp": 1, "op": "shard1:42"})

    def test_rejects_bad_ids(self):
        for eng, sid in (("oracle", "132"), ("oracle", "1,2; DROP"), ("postgresql", "12 OR 1=1"), ("mysql", "x"), ("mongodb", "a b"), ("redis", "1")):
            with self.assertRaises(K.KillError):
                K.statement(eng, sid, "kill")
        with self.assertRaises(K.KillError):
            K.statement("postgresql", "1", "terminate")

    def test_grant_hints(self):
        self.assertIn("GRANT ALTER SYSTEM TO MON", K._grant_hint("oracle", "MON", "ORA-01031: insufficient privileges"))
        self.assertIn("pg_signal_backend", K._grant_hint("postgresql", "mon", "permission denied to terminate process"))
        self.assertIn("CONNECTION_ADMIN", K._grant_hint("mysql", "mon", "(1095, 'You are not owner of thread 77')"))
        self.assertIn("hostManager", K._grant_hint("mongodb", "mon", "not authorized on admin to execute command"))

    def test_unknown_service(self):
        r = K.db_kill_session({"engine": "oracle", "service_name": "nope", "session_id": "1,2"})
        self.assertFalse(r["success"])
        self.assertIn("not configured", r["error"])


NGINX_CONF = """worker_processes 1;
pid %(dir)s/nginx.pid;
error_log %(dir)s/error.log;
events { worker_connections 64; }
http {
    log_format main '$remote_addr - $request';
    access_log %(dir)s/access.log main buffer=16k;
    server { listen 127.0.0.1:18499; location / { proxy_pass http://127.0.0.1:1; } access_log %(dir)s/site.log; }
}
"""


class Configure(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="apmcfg")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def _w(self, name, text):
        p = os.path.join(self.d, name)
        with open(p, "w") as f:
            f.write(text)
        return p

    def test_nginx_preview_apply_rollback(self):
        p = self._w("nginx.conf", NGINX_CONF % {"dir": self.d})
        pre = C.apm_configure({"component": "nginx", "action": "preview", "file": p})
        self.assertTrue(pre["success"]); self.assertFalse(pre["applied"])
        self.assertIn("+    log_format guardlynx", pre["diff"])
        self.assertIn("+    access_log %s/access.log guardlynx buffer=16k;" % self.d, pre["diff"])
        self.assertIn("site.log guardlynx;", pre["diff"])
        self.assertEqual(open(p).read(), NGINX_CONF % {"dir": self.d})          # nothing written
        self.assertEqual(os.listdir(self.d), ["nginx.conf"])
        app = C.apm_configure({"component": "nginx", "action": "apply", "file": p, "reload": False})
        self.assertTrue(app["success"], app)
        self.assertTrue(app["applied"])
        self.assertEqual(app["status"], "applied_not_reloaded")
        self.assertTrue(app["backup_path"].startswith(p + ".guardlynx-") and app["backup_path"].endswith(".bak"))
        self.assertEqual(open(app["backup_path"]).read(), NGINX_CONF % {"dir": self.d})
        new = open(p).read()
        self.assertIn("log_format guardlynx", new)
        self.assertIn("map $http_x_request_id $guardlynx_rid", new)
        if shutil.which("nginx"):
            self.assertTrue(app["tested"]["ok"], app["tested"])
            self.assertIn("syntax is ok", app["tested"]["output"])
        # idempotent: second preview has nothing to change
        again = C.apm_configure({"component": "nginx", "action": "preview", "file": p})
        self.assertTrue(again["no_change"])
        rb = C.apm_configure({"component": "nginx", "action": "rollback", "file": p, "backup_path": app["backup_path"]})
        self.assertTrue(rb["success"], rb)
        self.assertEqual(open(p).read(), NGINX_CONF % {"dir": self.d})
        self.assertTrue(os.path.exists(rb["kept_current_as"]))
        self.assertIn("-    log_format guardlynx", rb["diff"])

    @unittest.skipUnless(shutil.which("nginx"), "nginx not installed")
    def test_nginx_failed_test_restores_backup(self):
        p = self._w("nginx.conf", NGINX_CONF % {"dir": self.d})
        orig = C.PLANNERS["nginx"]
        C.PLANNERS["nginx"] = lambda text: (text + "\nthis is not nginx syntax {{{\n", ["broken on purpose"])
        try:
            app = C.apm_configure({"component": "nginx", "action": "apply", "file": p, "reload": False})
        finally:
            C.PLANNERS["nginx"] = orig
        self.assertFalse(app["success"])
        self.assertEqual(app["status"], "failed_restored")
        self.assertEqual(open(p).read(), NGINX_CONF % {"dir": self.d})

    def test_rollback_refuses_foreign_backup(self):
        p = self._w("a.conf", "x\n")
        b = self._w("b.conf.guardlynx-20260101-000000.bak", "y\n")
        r = C.apm_configure({"component": "nginx", "action": "rollback", "file": p, "backup_path": b})
        self.assertFalse(r["success"])
        r = C.apm_configure({"component": "nginx", "action": "rollback", "file": p, "backup_path": p})
        self.assertFalse(r["success"])

    def test_postgresql_plan_and_apply(self):
        p = self._w("postgresql.conf", "#shared_preload_libraries = ''\nlog_min_duration_statement = -1\n# track_io_timing = off\n")
        pre = C.apm_configure({"component": "postgresql", "action": "preview", "file": p})
        self.assertIn("+shared_preload_libraries = 'pg_stat_statements'", pre["diff"])
        self.assertIn("+track_io_timing = on", pre["diff"])
        self.assertTrue(pre["restart_required"])
        app = C.apm_configure({"component": "postgresql", "action": "apply", "file": p, "reload": False})
        self.assertTrue(app["success"], app)
        self.assertTrue(app["tested"]["ok"], app["tested"])
        txt = open(p).read()
        self.assertIn("shared_preload_libraries = 'pg_stat_statements'", txt)
        self.assertIn("log_min_duration_statement = 1000", txt)
        self.assertNotIn("= -1", txt)
        # an existing library list is extended, not replaced
        new, _ = C.plan_postgresql("shared_preload_libraries = 'pg_cron,auto_explain'\n")
        self.assertIn("shared_preload_libraries = 'pg_cron,auto_explain,pg_stat_statements'", new)

    def test_mysql_mongodb_weblogic_plans(self):
        new, notes = C.plan_mysql("[client]\nport=3306\n[mysqld]\ndatadir=/var/lib/mysql\nperformance_schema=OFF\n")
        self.assertIn("[mysqld]\n", new)
        self.assertIn("performance_schema = ON", new)
        self.assertNotIn("performance_schema=OFF", new)
        self.assertIn("performance-schema-consumer-events-statements-current = ON", new)
        self.assertIn("slow_query_log = ON", new)
        new2, _ = C.plan_mongodb("storage:\n  dbPath: /var/lib/mongo\noperationProfiling:\n  mode: off\n")
        self.assertIn("mode: slowOp", new2); self.assertIn("slowOpThresholdMs: 100", new2); self.assertNotIn("mode: off", new2)
        self.assertTrue(C.mongo_check(new2)[0])
        xml = ("<domain><server><name>AdminServer</name></server><server><name>WLS_FORMS</name><web-server><web-server-log>"
               "<log-file-format>common</log-file-format></web-server-log></web-server></server></domain>")
        new3, n3 = C.plan_weblogic(xml, "WLS_FORMS")
        self.assertEqual(new3.count("<log-file-format>extended</log-file-format>"), 1)
        self.assertIn("<elf-fields>%s</elf-fields>" % C.WLS_ELF_FIELDS, new3)
        self.assertTrue(C.xml_check(new3)[0])
        self.assertTrue(any("RESTART" in n for n in n3))
        p = self._w("config.xml", xml)
        app = C.apm_configure({"component": "weblogic", "action": "apply", "file": p, "reload": True})
        self.assertTrue(app["success"]); self.assertTrue(app["restart_required"]); self.assertFalse(app["reloaded"])

    def test_apache_plan(self):
        new, notes = C.plan_apache('LoadModule log_config_module modules/mod_log_config.so\nCustomLog "logs/access_log" combined\n'
                                   'CustomLog "|/usr/bin/rotatelogs x" combined\n')
        self.assertIn(C.APACHE_LOG_FORMAT, new)
        self.assertIn('CustomLog "logs/access_log" guardlynx', new)
        self.assertIn('CustomLog "|/usr/bin/rotatelogs x" guardlynx', new)     # v9.6.8: a log rotator's file is followed, so it is switched
        self.assertEqual(C.apache_switch('CustomLog "|/usr/bin/logger -t httpd" combined\n')[1], 0)   # any other pipe is left alone

    def test_unknown_component_and_missing_file(self):
        self.assertFalse(C.apm_configure({"component": "iis", "action": "preview"})["success"])
        r = C.apm_configure({"component": "nginx", "action": "preview", "file": os.path.join(self.d, "nope.conf")})
        self.assertFalse(r["success"]); self.assertIn("not found", r["error"])

    def test_snippets_match_console_guide(self):
        """The agent writes exactly what src/apm/setup.py tells a human to paste."""
        import importlib.util
        src = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "src")
        spec = importlib.util.spec_from_file_location("gl_setup", os.path.join(src, "apm", "setup.py"))
        S = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(S)
        for a, b in ((C.NGINX_LOG_FORMAT, S.NGINX_LOG_FORMAT), (C.NGINX_RID_MAP, S.NGINX_RID_MAP), (C.APACHE_LOG_FORMAT, S.APACHE_LOG_FORMAT),
                     (C.APACHE_RID, S.APACHE_RID), (C.WLS_ELF_FIELDS, S.WLS_ELF_FIELDS), (C.NGINX_PROXY_HEADER, S.NGINX_PROXY_HEADER)):
            self.assertEqual(a, b)


class WebLogicEvidence(unittest.TestCase):
    def test_elf_access_log(self):
        f = E.parse_elf_fields("#Fields: date time time-taken bytes c-ip cs-method cs-uri sc-status cs(X-Request-ID)")
        r = E.parse_elf_line(f, "2026-11-04 10:15:02 2.345 512 203.0.113.9 GET /forms/frmservlet?config=hr 200 7f3a21c2aa55bb66cc77dd88ee99ff00")
        self.assertEqual((r["app_ms"], r["status"], r["path"], r["request_id"]), (2345.0, 200, "/forms/frmservlet", "7f3a21c2aa55bb66cc77dd88ee99ff00"))
        self.assertIsNone(E.parse_elf_line(f, "#Version: 1.0"))
        self.assertIsNone(E.parse_elf_line(f, "2026-11-04 10:15:02"))

    def test_server_log_line(self):
        ln = ("####<Nov 4, 2026 10:12:13,456 AM UTC> <Error> <HTTP> <forms01> <WLS_FORMS> <[ACTIVE] ExecuteThread: '5' for queue: "
              "'weblogic.kernel.Default (self-tuning)'> <<WLS Kernel>> <> <id> <1762251133456> <[severity-value: 8] [rid: 0] > "
              "<BEA-101020> <[ServletContext@1] Servlet failed with an Exception java.lang.NullPointerException")
        self.assertEqual(E.parse_ts(ln), 1762251133.456)
        x = E.extract(ln)
        self.assertEqual((x["severity"], x["subsystem"], x["rule_id"], x["exception"]), ("error", "HTTP", "BEA-101020", "java.lang.NullPointerException"))
        self.assertIn("ExecuteThread: '5'", x["thread"])
        self.assertTrue(E.APP_INTEREST.search("####<…> <Warning> <WorkManager> … STUCK"))

    def test_tail_elf_into_evidence(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "access.log")
            with open(p, "w") as f:
                f.write("#Version: 1.0\n#Fields: date time time-taken bytes c-ip cs-method cs-uri sc-status cs(X-Request-ID)\n")
            ev = E.EvidenceCollector()
            ev.tails[p] = E._Tail("app", p, "app_access")
            ev.poll(0)
            with open(p, "a") as f:
                f.write("2026-11-04 10:15:02 2.345 512 203.0.113.9 GET /forms/frmservlet 200 7f3a21c2aa55bb66cc77dd88ee99ff00\n")
                f.write("2026-11-04 10:15:03 0.010 12 203.0.113.9 GET /forms/x 200 -\n")
            ev.poll(1)
            rows = ev.take_standalone()
            self.assertEqual(len(rows), 1)                        # the slow one, joined by request id
            self.assertEqual(rows[0]["request_id"], "7f3a21c2aa55bb66cc77dd88ee99ff00")
            self.assertEqual(rows[0]["extra"]["app_ms"], 2345.0)
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
