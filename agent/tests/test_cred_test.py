"""cred_test (v9.3): the Monitor credentials "Test" command, per technology, with fake drivers and a local HTTP
server standing in for the status pages / management APIs. One real check runs against redis-server when it is
installed (ACL user without +slowlog).

    cd agent && python -m pytest tests/test_cred_test.py -q
"""
import base64
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import cred_test as CT                 # noqa: E402
from collectors.dbprobe import connect as CN           # noqa: E402
from utils import commands as REG                      # noqa: E402


def _ascii(obj):
    return all(ord(c) < 128 for c in json.dumps(obj))


# ── fake DB drivers ──────────────────────────────────────────────────────────
class Cur:
    def __init__(self, script):
        self.script, self.last = script, None

    def execute(self, sql, args=None):
        for key, res in self.script:
            if key in sql:
                if isinstance(res, Exception):
                    raise res
                self.last = res
                return
        self.last = [(None,)]

    def fetchone(self):
        return self.last[0] if self.last else None

    def fetchall(self):
        return self.last or []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def close(self):
        pass


class Conn:
    def __init__(self, script, version=None):
        self.script, self.version, self.closed, self.autocommit = script, version, False, False

    def cursor(self):
        return Cur(self.script)

    def close(self):
        self.closed = True


class Registry(unittest.TestCase):
    def test_registered(self):
        REG.load()
        self.assertIn("cred_test", REG.REGISTRY)
        r = REG.dispatch("cred_test", {"technology": "nope"})
        self.assertFalse(r["success"])
        self.assertIn("postgresql", r["error"])

    def test_aliases(self):
        with mock.patch.dict(CT.TESTERS, {"postgresql": lambda p: {"server_version": "x", "missing": [], "checks": []}}):
            self.assertTrue(CT.cred_test({"technology": "postgres"})["connected"])


class Databases(unittest.TestCase):
    def test_postgresql_missing_pg_monitor(self):
        seen = {}
        fake = types.ModuleType("psycopg2")

        def connect(**kw):
            seen.update(kw)
            return Conn([("SELECT version()", [("PostgreSQL 16.4", "mon", "appdb", False)]),
                         ("pg_has_role", [(False,)]), ("pg_extension", [(1,)])])
        fake.connect = connect
        with mock.patch.dict(sys.modules, {"psycopg2": fake}):
            r = CT.cred_test({"technology": "postgresql", "host": "db1", "port": 5433, "user_name": "mon",
                              "password": "s3cret", "dbname": "appdb", "sslmode": "require"})
        self.assertTrue(r["connected"], r)
        self.assertEqual(r["server_version"], "PostgreSQL 16.4")
        self.assertEqual(seen["sslmode"], "require")
        self.assertEqual(seen["user"], "mon")
        self.assertEqual(seen["port"], 5433)
        self.assertEqual(len(r["missing_privileges"]), 1)
        self.assertIn("GRANT pg_monitor TO mon;", r["missing_privileges"][0])
        self.assertNotIn("s3cret", json.dumps(r))
        self.assertTrue(_ascii(r))

    def test_postgresql_bad_sslmode_and_auth_error(self):
        with self.assertRaises(ValueError):
            CN.pg_kwargs({"sslmode": "sometimes"})
        fake = types.ModuleType("psycopg2")

        def connect(**kw):
            raise Exception('FATAL:  password authentication failed for user "mon"')
        fake.connect = connect
        with mock.patch.dict(sys.modules, {"psycopg2": fake}):
            r = CT.cred_test({"technology": "postgresql", "user": "mon", "password": "x"})
        self.assertFalse(r["connected"])
        self.assertIn("password authentication failed", r["error"])
        self.assertIn("Wrong user name or password", r["hint"])

    def test_mysql_grants(self):
        seen = {}
        fake = types.ModuleType("pymysql")

        def connect(**kw):
            seen.update(kw)
            return Conn([("SELECT VERSION()", [("10.11.6-MariaDB", "mon@%")]),
                         ("SHOW GRANTS", [("GRANT USAGE ON *.* TO `mon`@`%`",), ("GRANT BINLOG MONITOR ON *.* TO `mon`@`%`",)]),
                         ("performance_schema", Exception("(1142, 'SELECT command denied')")),
                         ("SCHEMATA", [])])
        fake.connect = connect
        with mock.patch.dict(sys.modules, {"pymysql": fake}):
            r = CT.cred_test({"technology": "mariadb", "host": "db2", "user": "mon", "password": "pw", "tls": "required",
                              "dbname": "erp"})
        self.assertTrue(r["connected"], r)
        self.assertIn("ssl", seen)                                 # TLS context passed to the driver
        self.assertNotIn("database", seen)                         # dbname checked separately, never selected
        miss = " | ".join(r["missing_privileges"])
        self.assertIn("GRANT PROCESS ON *.* TO 'mon'@'%';", miss)
        self.assertNotIn("REPLICATION CLIENT", miss)               # BINLOG MONITOR counts (MariaDB 10.5+)
        self.assertIn("performance_schema", miss)
        self.assertIn("access to database erp", miss)

    def test_oracle_sysdba_sid_and_missing_view(self):
        seen = {}
        fake = types.ModuleType("oracledb")
        fake.AUTH_MODE_SYSDBA = 2
        fake.makedsn = lambda h, p, service_name=None, sid=None: f"{h}:{p}/{service_name or ('SID=' + str(sid))}"

        class Err(Exception):
            pass

        def connect(**kw):
            seen.update(kw)
            return Conn([("FROM dual", [("C##MON", "ORCL", "PDB1")]),
                         ("v$sqlstats", Err("ORA-00942: table or view does not exist"))], version="19.21.0.0.0")
        fake.connect = connect
        guard = types.ModuleType("collectors.dbprobe._thin_guard")
        guard.install = lambda force=False: True
        with mock.patch.dict(sys.modules, {"oracledb": fake, "collectors.dbprobe._thin_guard": guard}):
            import collectors.dbprobe as pkg
            with mock.patch.object(pkg, "_thin_guard", guard, create=True):
                r = CT.cred_test({"technology": "oracle", "host": "ora", "port": 1522, "user": "c##mon", "password": "pw",
                                  "sid": "ORCL", "mode": "sysdba"})
        self.assertTrue(r["connected"], r)
        self.assertEqual(seen["dsn"], "ora:1522/SID=ORCL")
        self.assertEqual(seen["mode"], 2)
        self.assertEqual(seen["tcp_connect_timeout"], CT.TIMEOUT)
        self.assertEqual(r["server_version"], "Oracle Database 19.21.0.0.0")
        self.assertEqual(r["missing_privileges"], ["SELECT on V$SQLSTATS (GRANT SELECT_CATALOG_ROLE TO C##MON;)"])

    def test_oracle_connect_args_order(self):
        o = types.SimpleNamespace(AUTH_MODE_SYSDBA=2, makedsn=lambda h, p, service_name=None, sid=None: (h, p, service_name, sid))
        # 9.3 rows: oracle_service_name wins over the monitor's name in service_name
        self.assertEqual(CN.oracle_connect_args({"oracle_service_name": "PDB1", "service_name": "ora-mon"}, o)["dsn"],
                         ("127.0.0.1", 1521, "PDB1", None))
        # pre-9.3 rows: service_name is the Oracle service
        self.assertEqual(CN.oracle_connect_args({"service_name": "ORCL"}, o)["dsn"], ("127.0.0.1", 1521, "ORCL", None))
        a = CN.oracle_connect_args({"tns_alias": "PROD_HA", "config_dir": "/opt/wallet", "wallet_password": "w"}, o)
        self.assertEqual((a["dsn"], a["config_dir"], a["wallet_location"], a["wallet_password"]),
                         ("PROD_HA", "/opt/wallet", "/opt/wallet", "w"))
        self.assertNotIn("mode", a)

    def test_mongodb_missing_cluster_monitor(self):
        seen = {}
        fake = types.ModuleType("pymongo")

        class Admin:
            def command(self, c):
                if c in ("serverStatus", "listDatabases"):
                    raise Exception("not authorized on admin to execute command { serverStatus: 1 }")
                return {"ok": 1, "version": "7.0.12"}

        class Client:
            def __init__(self, *a, **kw):
                seen["args"], seen["kw"] = a, kw
                self.admin = Admin()

            def close(self):
                pass
        fake.MongoClient = Client
        with mock.patch.dict(sys.modules, {"pymongo": fake}):
            r = CT.cred_test({"technology": "mongodb", "uri": "mongodb://m1,m2/?replicaSet=rs0", "user": "mon",
                              "password": "pw", "auth_db": "admin", "tls": True})
        self.assertTrue(r["connected"], r)
        self.assertEqual(seen["args"], ("mongodb://m1,m2/?replicaSet=rs0",))
        self.assertEqual((seen["kw"]["authSource"], seen["kw"]["tls"]), ("admin", True))
        self.assertEqual(r["server_version"], "MongoDB 7.0.12")
        self.assertEqual(len(r["missing_privileges"]), 1)
        self.assertIn("clusterMonitor", r["missing_privileges"][0])
        with self.assertRaises(ValueError):
            CN.mongo_client({"uri": "http://x"})

    def test_redis_fake_acl(self):
        seen = {}
        fake = types.ModuleType("redis")

        class R:
            def __init__(self, **kw):
                seen.update(kw)

            def ping(self):
                return True

            def info(self, section=None):
                return {"redis_version": "7.2.4"}

            def slowlog_get(self, n):
                raise Exception("NOPERM User mon has no permissions to run the 'slowlog|get' command")

            def close(self):
                pass
        fake.Redis = R
        with mock.patch.dict(sys.modules, {"redis": fake}):
            r = CT.cred_test({"technology": "redis", "host": "r1", "username": "mon", "password": "pw", "tls": "true"})
        self.assertTrue(r["connected"], r)
        self.assertEqual((seen["username"], seen["ssl"]), ("mon", True))
        self.assertEqual(r["missing_privileges"], ["+slowlog (ACL SETUSER mon +slowlog)"])


@unittest.skipUnless(shutil.which("redis-server"), "redis-server not installed")
class RealRedis(unittest.TestCase):
    """A real redis-server with an ACL user that may not run SLOWLOG."""

    @classmethod
    def setUpClass(cls):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        cls.port = s.getsockname()[1]
        s.close()
        cls.proc = subprocess.Popen(["redis-server", "--port", str(cls.port), "--bind", "127.0.0.1", "--save", "",
                                     "--appendonly", "no", "--user", "mon", "on", ">monpw", "~*", "+@all", "-slowlog"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", cls.port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(5)

    def test_real(self):
        r = CT.cred_test({"technology": "redis", "host": "127.0.0.1", "port": self.port, "username": "mon", "password": "monpw"})
        self.assertTrue(r["connected"], r)
        self.assertTrue(r["server_version"].startswith("Redis "))
        self.assertEqual(r["missing_privileges"], ["+slowlog (ACL SETUSER mon +slowlog)"])
        bad = CT.cred_test({"technology": "redis", "host": "127.0.0.1", "port": self.port, "username": "mon", "password": "nope"})
        self.assertFalse(bad["connected"])
        self.assertIn("Wrong user name or password", bad["hint"])


# ── HTTP-based technologies against a local fake server ─────────────────────
SHOWJOBS = """<?xml version="1.0" encoding="UTF-8"?>
<jobQueue server="rep_wls_reports">
  <job id="101" queueType="current"><name>a.rdf</name><type>report</type><status code="3">Running</status><owner>u</owner></job>
  <job id="89" queueType="past"><name>b.rdf</name><type>report</type><status code="5">Terminated with error</status><owner>u</owner></job>
</jobQueue>"""
AUTH = "Basic " + base64.b64encode(b"mon:pw").decode()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/plain", headers=None):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):  # noqa: N802
        p = self.path
        authed = self.headers.get("Authorization") == AUTH
        if p.startswith("/server-status"):
            if "auto" not in p:
                return self._send(200, "<html>not auto</html>")
            return self._send(200, "ServerVersion: Apache/2.4.58 (Unix)\nTotal Accesses: 10\nBusyWorkers: 2\nIdleWorkers: 5\n"
                                   "Scoreboard: __W_\n")
        if p == "/nginx_status":
            return self._send(200, "Active connections: 3\nserver accepts handled requests\n 1 1 1\n"
                                   "Reading: 0 Writing: 1 Waiting: 2\n", headers={"Server": "nginx/1.24.0"})
        if p == "/locked_status":
            if not authed:
                return self._send(401, "auth", headers={"WWW-Authenticate": 'Basic realm="x"'})
            return self._send(200, "Active connections: 1\n")
        if p.startswith("/manager/status"):
            if not authed:
                return self._send(401, "auth")
            return self._send(200, "<?xml version='1.0'?><status><jvm><memory free='100' total='268435456' max='1073741824'/>"
                                   "</jvm></status>", "text/xml")
        if p == "/manager/text/serverinfo":
            return self._send(403, "manager-script required")
        if p.startswith("/management/weblogic/latest/serverRuntime"):
            if not authed:
                return self._send(401, "")
            return self._send(200, json.dumps({"name": "AdminServer", "state": "RUNNING", "weblogicVersion": "14.1.1.0.0"}),
                              "application/json")
        if p.startswith("/reports/rwservlet/showjobs"):
            assert "statusformat=xml" in p
            return self._send(200, SHOWJOBS, "text/xml")
        return self._send(404, "nope")

    def do_POST(self):  # noqa: N802
        if self.path == "/management":
            n = int(self.headers.get("Content-Length") or 0)
            json.loads(self.rfile.read(n) or b"{}")
            return self._send(200, json.dumps({"outcome": "success", "result": {
                "product-name": "WildFly", "product-version": "31.0.1.Final", "server-state": "running"}}), "application/json")
        return self._send(404, "")


class HttpTechs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_apache(self):
        r = CT.cred_test({"technology": "apache", "status_url": f"{self.base}/server-status"})
        self.assertTrue(r["connected"], r)
        self.assertEqual(r["server_version"], "Apache/2.4.58 (Unix)")
        self.assertIn("2 busy workers", r["checks"][0]["detail"])

    def test_nginx_and_basic_auth(self):
        r = CT.cred_test({"technology": "nginx", "host": "127.0.0.1", "port": self.port})
        self.assertTrue(r["connected"], r)
        self.assertEqual(r["server_version"], "nginx/1.24.0")
        bad = CT.cred_test({"technology": "nginx", "status_url": f"{self.base}/locked_status"})
        self.assertFalse(bad["connected"])
        self.assertIn("HTTP 401", bad["error"])
        ok = CT.cred_test({"technology": "nginx", "status_url": f"{self.base}/locked_status", "user": "mon", "password": "pw"})
        self.assertTrue(ok["connected"], ok)
        miss = CT.cred_test({"technology": "nginx", "status_url": f"{self.base}/nothing"})
        self.assertIn("HTTP 404", miss["error"])

    def test_web_inspector_uses_basic_auth(self):
        from collectors.webprobe import nginx as NG
        from collectors.webprobe._util import basic_auth
        self.assertIsNone(basic_auth({"user_name": "string"}))
        d = NG._stub_status(f"{self.base}/locked_status", basic_auth({"user_name": "mon", "password": "pw"}))
        self.assertTrue(d["reachable"])

    def test_tomcat(self):
        r = CT.cred_test({"technology": "tomcat", "status_url": f"{self.base}/manager/status?XML=true", "user": "mon", "password": "pw"})
        self.assertTrue(r["connected"], r)
        self.assertIn("heap 256 MB of 1024 MB", json.dumps(r["checks"]))
        bad = CT.cred_test({"technology": "tomcat", "host": "127.0.0.1", "port": self.port, "status_url": ""})
        self.assertFalse(bad["connected"])
        self.assertIn("HTTP 401", bad["error"])

    def test_weblogic(self):
        r = CT.cred_test({"technology": "weblogic", "admin_url": self.base, "user": "mon", "password": "pw"})
        self.assertTrue(r["connected"], r)
        self.assertEqual(r["server_version"], "WebLogic Server 14.1.1.0.0")
        bad = CT.cred_test({"technology": "weblogic", "admin_url": self.base, "user": "mon", "password": "no"})
        self.assertFalse(bad["connected"])
        self.assertIn("401", bad["error"])
        self.assertTrue(_ascii(bad))                       # the probe's em-dash message comes back as ASCII

    def test_wildfly(self):
        r = CT.cred_test({"technology": "jboss", "host": "127.0.0.1", "port": self.port, "user": "admin", "password": "pw"})
        self.assertTrue(r["connected"], r)
        self.assertEqual(r["server_version"], "WildFly 31.0.1.Final")

    def test_oracle_reports(self):
        r = CT.cred_test({"technology": "oracle_forms", "reports_url": f"{self.base}/reports/rwservlet/showjobs?server=rep_wls_reports"})
        self.assertTrue(r["connected"], r)
        self.assertIn("2 jobs, 1 running, 1 failed", r["checks"][0]["detail"])
        empty = CT.cred_test({"technology": "oracle_forms"})
        self.assertFalse(empty["connected"])

    def test_refused_hint(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        r = CT.cred_test({"technology": "apache", "host": "127.0.0.1", "port": port})
        self.assertFalse(r["connected"])
        self.assertIn("Nothing accepts connections", r["hint"])


class Ascii(unittest.TestCase):
    def test_ascii_text(self):
        self.assertEqual(CT.ascii_text("HTTP 401 — wrong “user” é"), 'HTTP 401 - wrong "user" ?')

    @unittest.skipIf(os.name == "nt", "IIS check is Windows-only")
    def test_iis_on_linux(self):
        r = CT.cred_test({"technology": "iis", "site_name": "Default Web Site"})
        self.assertFalse(r["connected"])
        self.assertIn("Windows only", r["error"])


if __name__ == "__main__":
    unittest.main()
