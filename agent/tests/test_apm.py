"""Unit tests for the APM collectors (stdlib unittest; pytest also runs them).

    cd agent && python -m unittest tests.test_apm -v
"""
import os
import random
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import apm_web as AW                     # noqa: E402
from collectors import apm_db as AD                      # noqa: E402

NGINX_COMBINED = ('203.0.113.9 - - [29/Oct/2026:10:15:02 +0530] "GET /api/orders?tenant=7&q=abc HTTP/1.1" '
                  '200 512 "-" "Mozilla/5.0 (X11; Linux)"')
NGINX_TIMED = ('203.0.113.9 - - [29/Oct/2026:10:15:02 +0000] "POST /api/ledger/post HTTP/1.1" 502 0 "-" '
               '"curl/8.4" 3.240 3.201, 0.010 0.001 0.150 10.0.0.5:8080, 10.0.0.6:8080 7f3a21c2aa55bb66cc77dd88ee99ff00')
NGINX_KV = ('1.2.3.4 - - [29/Oct/2026:10:15:02 +0000] "GET /x/123 HTTP/2.0" 200 5 "-" "ua" '
            'rt=0.123 uct="0.001" uht="0.050" urt="0.100" rid=abcdef0123456789abcdef')
APACHE_COMBINED = ('10.1.1.1 - bob [29/Oct/2026:10:15:02 +0000] "GET /billing/statement/88213 HTTP/1.1" 200 1843 '
                   '"https://portal/" "Chrome/130"')
APACHE_D = APACHE_COMBINED + ' 692345'
APM_NGINX_FMT = ('$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" '
                 '"$http_user_agent" $request_time $upstream_response_time $upstream_connect_time '
                 '$upstream_header_time $upstream_addr $request_id')
APM_APACHE_FMT = '%h %l %u %t \\"%r\\" %>s %b \\"%{Referer}i\\" \\"%{User-Agent}i\\" %D %{X-Request-ID}i'


def parse(parser, line, server):
    return AW.normalize(parser.parse(line), server)


class NginxParsing(unittest.TestCase):
    def test_combined_without_timing(self):
        r = parse(AW.default_parser("nginx"), NGINX_COMBINED, "nginx")
        self.assertEqual(r["method"], "GET")
        self.assertEqual(r["path"], "/api/orders?tenant&q")          # values dropped, keys kept
        self.assertEqual(r["status"], 200)
        self.assertIsNone(r["rt_ms"])
        self.assertEqual(r["client_ip"], "203.0.113.9")
        # +0530 → UTC
        self.assertEqual(AW._iso(r["ts"])[:19], "2026-10-29T04:45:02")

    def test_combined_plus_trailing_timing(self):
        r = parse(AW.default_parser("nginx"), NGINX_TIMED, "nginx")
        self.assertEqual(r["rt_ms"], 3240.0)
        self.assertEqual(r["urt_ms"], 3211.0)                         # retries are summed
        self.assertEqual(r["uct_ms"], 1.0)
        self.assertEqual(r["request_id"], "7f3a21c2aa55bb66cc77dd88ee99ff00")
        self.assertEqual(r["status"], 502)

    def test_key_value_extension(self):
        r = parse(AW.default_parser("nginx"), NGINX_KV, "nginx")
        self.assertEqual((r["rt_ms"], r["urt_ms"], r["uct_ms"], r["uht_ms"]), (123.0, 100.0, 1.0, 50.0))
        self.assertEqual(r["request_id"], "abcdef0123456789abcdef")

    def test_compiled_log_format(self):
        p = AW.compile_nginx(APM_NGINX_FMT, "apm")
        r = parse(p, NGINX_TIMED, "nginx")
        self.assertEqual(r["rt_ms"], 3240.0)
        self.assertEqual(r["urt_ms"], 3211.0)
        self.assertEqual(r["uht_ms"], 150.0)
        self.assertEqual(r["upstream_addr"], "10.0.0.6:8080")             # the one that answered
        self.assertEqual(r["request_id"], "7f3a21c2aa55bb66cc77dd88ee99ff00")
        self.assertIn("urt_s", p.fields)

    def test_compiled_format_does_not_match_other_lines(self):
        p = AW.compile_nginx(APM_NGINX_FMT, "apm")
        self.assertIsNone(p.parse(NGINX_COMBINED))

    def test_json_log_format(self):
        p = AW.compile_nginx('{"ts":"$time_iso8601","ip":"$remote_addr","m":"$request_method","u":"$request_uri",'
                             '"s":$status,"rt":$request_time,"urt":"$upstream_response_time","rid":"$request_id"}')
        r = parse(p, '{"ts":"2026-10-29T10:00:00+00:00","ip":"1.1.1.1","m":"GET","u":"/x?a=1","s":200,'
                     '"rt":0.5,"urt":"0.4","rid":"abc"}', "nginx")
        self.assertEqual((r["rt_ms"], r["urt_ms"], r["path"], r["request_id"]), (500.0, 400.0, "/x?a", "abc"))

    def test_static_file_has_no_upstream(self):
        line = NGINX_COMBINED + " 0.002 - - - - -"
        r = parse(AW.compile_nginx(APM_NGINX_FMT), line, "nginx")
        self.assertEqual(r["rt_ms"], 2.0)
        self.assertIsNone(r["urt_ms"])
        self.assertIsNone(r["upstream_addr"])
        self.assertIsNone(r["request_id"])

    def test_nginx_T_output(self):
        cfg = """
        http {
          log_format apm '$remote_addr [$time_local] "$request" $status $body_bytes_sent $request_time';
          log_format js escape=json '{"a":"$request_id"}';
          access_log /var/log/nginx/access.log apm;
          server { listen 80; server_name erp.example.in www.erp; location / { proxy_pass http://x; }
                   access_log /var/log/nginx/erp.log js; }
          server { server_name _; access_log /var/log/nginx/def.log; access_log off; }
        }"""
        formats, logs = AW.parse_nginx_config(cfg)
        self.assertIn("$request_time", formats["apm"])
        self.assertEqual([(l["path"], l["format"], l["site"]) for l in logs],
                         [("/var/log/nginx/access.log", "apm", None),
                          ("/var/log/nginx/erp.log", "js", "erp.example.in"),
                          ("/var/log/nginx/def.log", "combined", None)])


class ApacheParsing(unittest.TestCase):
    def test_combined_without_timing(self):
        r = parse(AW.default_parser("apache"), APACHE_COMBINED, "apache")
        self.assertIsNone(r["rt_ms"])
        self.assertEqual(r["path"], "/billing/statement/88213")

    def test_combined_plus_D(self):
        r = parse(AW.default_parser("apache"), APACHE_D, "apache")
        self.assertEqual(r["rt_ms"], 692.345)                         # %D is microseconds

    def test_compiled_logformat(self):
        p = AW.compile_apache(APM_APACHE_FMT)
        r = parse(p, APACHE_D + " 5d1e77b3", "apache")
        self.assertEqual((r["rt_ms"], r["request_id"], r["ua"]), (692.345, "5d1e77b3", "Chrome/130"))
        self.assertEqual(AW._iso(r["ts"])[:19], "2026-10-29T10:15:02")

    def test_T_seconds_and_ms(self):
        p = AW.compile_apache('%h %t "%r" %>s %b %{ms}T')
        r = parse(p, '1.1.1.1 [29/Oct/2026:10:15:02 +0000] "GET / HTTP/1.1" 200 10 37', "apache")
        self.assertEqual(r["rt_ms"], 37.0)
        p = AW.compile_apache('%h %t "%r" %>s %b %T')
        r = parse(p, '1.1.1.1 [29/Oct/2026:10:15:02 +0000] "GET / HTTP/1.1" 200 10 2', "apache")
        self.assertEqual(r["rt_ms"], 2000.0)

    def test_config_files(self):
        formats, logs = AW.parse_apache_config([
            'LogFormat "%h %t \\"%r\\" %>s %D" timed\n<VirtualHost *:80>\nServerName billing.example.in\n'
            'CustomLog ${APACHE_LOG_DIR}/billing.log timed\n</VirtualHost>\nCustomLog "|/usr/bin/rotatelogs x" combined'])
        self.assertIn("%D", formats["timed"])
        self.assertEqual(len(logs), 2)                                  # v9.6.8: a log rotator's file is followed ...
        self.assertEqual(logs[1]["path"], "x")
        _, other = AW.parse_apache_config(['CustomLog "|/usr/bin/logger -t httpd" combined'])
        self.assertEqual(other, [])                                     # ... any other pipe still cannot be
        self.assertEqual(logs[0]["site"], "billing.example.in")
        self.assertEqual(AW._resolve_apache_path(logs[0]["path"]), "/var/log/apache2/billing.log")


class Status(unittest.TestCase):
    def test_missing_timing_tells_what_to_add(self):
        p = AW.default_parser("nginx")
        st = AW.source_status("nginx", "/var/log/nginx/access.log", p, None, 10, 10, 0, 0, 0, None)
        self.assertEqual(st["status"], "no_timing")
        self.assertIn("$request_time $upstream_response_time", st["hint"])
        st = AW.source_status("apache", "/var/log/apache2/access.log", AW.default_parser("apache"), None,
                              10, 10, 0, 0, 0, None)
        self.assertEqual(st["status"], "no_timing")
        self.assertIn("%D", st["hint"])

    def test_partial_and_ok(self):
        p = AW.compile_nginx('$remote_addr [$time_local] "$request" $status $body_bytes_sent $request_time')
        st = AW.source_status("nginx", "/l", p, None, 10, 10, 10, 0, 0, None)
        self.assertEqual(st["status"], "partial")
        self.assertIn("$upstream_response_time", st["missing"])
        p = AW.compile_nginx(APM_NGINX_FMT)
        st = AW.source_status("nginx", "/l", p, None, 10, 10, 10, 10, 10, None)
        self.assertEqual(st["status"], "ok")

    def test_unparsed_and_unreadable(self):
        p = AW.default_parser("nginx")
        self.assertEqual(AW.source_status("nginx", "/l", p, None, 100, 3, 0, 0, 0, None)["status"], "unparsed")
        self.assertEqual(AW.source_status("nginx", "/l", p, None, 0, 0, 0, 0, 0, "permission")["status"], "unreadable")


class Aggregation(unittest.TestCase):
    def test_rollup_counts_hist_and_percentiles(self):
        p = AW.compile_nginx(APM_NGINX_FMT)
        roll = AW.Rollup()
        for i in range(20):
            line = NGINX_TIMED.replace("502", "200" if i < 19 else "500").replace("3.240", f"{0.1 * (i + 1):.3f}")
            roll.add(parse(p, line, "nginx"))
        rows = roll.flush(4102444800)
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual((r["count"], r["errors_5xx"], r["rt_n"], r["up_n"]), (20, 1, 20, 20))
        self.assertEqual(r["route"], "/api/ledger/post")
        self.assertEqual(sum(r["hist"]), 20)
        self.assertAlmostEqual(r["rt_sum"], sum(100.0 * (i + 1) for i in range(20)))
        self.assertAlmostEqual(r["rt_p95"], 1905.0)

    def test_route_normalisation(self):
        self.assertEqual(AW.route_of("/api/user/12345/doc/0f8fad5b-d9cb-469f-a165-70867728950e?x"),
                         "/api/user/{n}/doc/{uuid}")
        self.assertEqual(AW.route_of("/static/app.3f9a8b7c6d5e4f30.js"), "/static/app.3f9a8b7c6d5e4f30.js")

    def test_sampler_keeps_errors_and_slow_and_caps(self):
        s = AW.Sampler(slow_ms=1000, rate=0.0, cap=3, rng=random.Random(1))
        self.assertEqual(s.decide({"status": 500, "rt_ms": 5}, now=60), ("error", 1.0))
        self.assertEqual(s.decide({"status": 200, "rt_ms": 1500}, now=60), ("slow", 1.0))
        self.assertIsNone(s.decide({"status": 200, "rt_ms": 10}, now=60))
        s.decide({"status": 500}, now=60)
        self.assertIsNone(s.decide({"status": 500}, now=61))           # cap reached this minute
        self.assertIsNotNone(s.decide({"status": 500}, now=121))       # next minute
        s2 = AW.Sampler(rate=0.5, rng=random.Random(3))
        picked = [s2.decide({"status": 200, "rt_ms": 10}, now=1) for _ in range(200)]
        self.assertTrue(all(p is None or p[1] == 2.0 for p in picked))

    def test_tail_follows_rotation(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "access.log")
            with open(path, "w") as f:
                f.write("old line\n")
            src = AW.LogSource("nginx", path, AW.default_parser("nginx"))
            self.assertEqual(src.read(), [])                           # starts at the end
            with open(path, "a") as f:
                f.write(NGINX_COMBINED + "\npartial")
            self.assertEqual(len(src.read()), 1)                       # partial line held back
            os.rename(path, path + ".1")
            with open(path, "w") as f:
                f.write(NGINX_KV + "\n")
            self.assertEqual(len(src.read()), 1)                       # new file read from the start
            src.close()


class SetupFacts(unittest.TestCase):
    """What the agent reports so the console's setup guide can say WHERE to change what."""

    def test_nginx_dump_keeps_file_and_context(self):
        dump = ("# configuration file /etc/nginx/nginx.conf:\n"
                "http {\n  log_format main '$remote_addr [$time_local] \"$request\" $status';\n"
                "  access_log /var/log/nginx/access.log main;\n  include /etc/nginx/conf.d/*.conf;\n}\n"
                "# configuration file /etc/nginx/conf.d/hrms.conf:\n"
                "server { listen 80; server_name hrms.example.in;\n"
                "  location /api/ { access_log /var/log/nginx/api.log main; proxy_pass http://app; }\n"
                "  access_log /var/log/nginx/hrms.log; }\n")
        _, logs = AW.parse_nginx_config(dump)
        got = [(l["path"], l["file"], l["context"], l["site"], l["format_file"]) for l in logs]
        self.assertEqual(got, [
            ("/var/log/nginx/access.log", "/etc/nginx/nginx.conf", "http", None, "/etc/nginx/nginx.conf"),
            ("/var/log/nginx/api.log", "/etc/nginx/conf.d/hrms.conf", "location", "hrms.example.in", "/etc/nginx/nginx.conf"),
            ("/var/log/nginx/hrms.log", "/etc/nginx/conf.d/hrms.conf", "server", "hrms.example.in", None)])
        self.assertEqual(logs[2]["directive"], "access_log /var/log/nginx/hrms.log;")

    def test_apache_files(self):
        _, logs = AW.parse_apache_config([
            ("/etc/httpd/conf/httpd.conf", 'LogFormat "%h %t \\"%r\\" %>s %D" timed\nCustomLog logs/access_log combined'),
            ("/etc/httpd/conf.d/erp.conf", "<VirtualHost *:443>\nServerName erp.example.in\nCustomLog logs/erp_log timed\n</VirtualHost>")])
        self.assertEqual([(l["file"], l["context"], l["format_file"]) for l in logs],
                         [("/etc/httpd/conf/httpd.conf", "server", None),
                          ("/etc/httpd/conf.d/erp.conf", "VirtualHost", "/etc/httpd/conf/httpd.conf")])

    def test_status_carries_config_and_fields(self):
        p = AW.compile_nginx(AW.COMBINED_NGINX, "combined")
        p.meta = {"file": "/etc/nginx/nginx.conf", "os": "linux", "distro": "ol"}
        st = AW.source_status("nginx", "/var/log/nginx/access.log", p, None, 10, 10, 0, 0, 0, None)
        self.assertEqual(st["status"], "no_timing")
        self.assertEqual(st["config"]["file"], "/etc/nginx/nginx.conf")
        self.assertIn("status", st["fields"])
        self.assertNotIn("rt_s", st["fields"])


class CollectorLoop(unittest.TestCase):
    def test_rollups_ship_without_evidence(self):
        """v8.7 regression: complete minutes were only shipped while evidence lines were being shipped."""
        sent = []
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "access.log")
            open(path, "w").close()
            c = AW.ApmWebCollector(lambda ev, mi: sent.append(ev), {})
            c.sources[path] = AW.LogSource("nginx", path, AW.default_parser("nginx"))
            c._tick(time.time(), discover=False)                  # opens the file at its end
            with open(path, "a") as f:
                f.write(NGINX_COMBINED.replace("29/Oct/2026:10:15:02 +0530", "29/Oct/2026:04:45:02 +0000") + "\n")
            c._tick(time.time(), discover=False)
            c.sources[path].close()
        kinds = [e["kind"] for e in sent]
        self.assertIn("rollup", kinds)
        self.assertNotIn("lines", kinds)


class AppAccessEvidence(unittest.TestCase):
    def test_app_access_line_is_shipped_with_its_request_id(self):
        from collectors import apm_evidence as AE
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "access_log.log")
            open(path, "w").close()
            ec = AE.EvidenceCollector()
            ec.tails[path] = AE._Tail("app", path, "app_access")
            ec.poll()
            with open(path, "a") as f:
                f.write('10.0.0.11 - - [30/Oct/2026:10:00:00 +0000] "POST /api/ledger/post?x=1 HTTP/1.1" 500 12 '
                        'app_ms=2650 rid=7f3a21c2aa55bb66cc77dd88ee99ff00\n')
                f.write('10.0.0.11 - - [30/Oct/2026:10:00:01 +0000] "GET /fast HTTP/1.1" 200 12 app_ms=4 rid=-\n')
            ec.poll()
            rows = ec.take_standalone()
            ec.tails[path].close()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["request_id"], "7f3a21c2aa55bb66cc77dd88ee99ff00")
        self.assertEqual(rows[0]["component"], "app")
        self.assertEqual(rows[0]["extra"]["app_ms"], 2650.0)
        self.assertEqual(rows[0]["extra"]["status"], 500)
        self.assertIn("x=…", rows[0]["line"])
        self.assertEqual(AE.extract("x app_us=1500 rid=abcdefabcdefabcdef")["app_ms"], 1.5)


class Database(unittest.TestCase):
    def test_normalize_sql(self):
        self.assertEqual(AD.normalize_sql("SELECT * FROM t WHERE a = 'x''y' AND b IN (1, 2, 3) AND c=$1 AND d=:b2"),
                         "SELECT * FROM t WHERE a = ? AND b IN (...) AND c=$1 AND d=:b2")

    def test_delta_rows(self):
        prev = {"a": {"digest": "a", "statement": "s", "calls": 10, "total_ms": 100.0, "rows": 10, "extra_cum": {"r": 5}}}
        cur = {"a": {"digest": "a", "statement": "s", "calls": 15, "total_ms": 160.0, "rows": 12, "extra_cum": {"r": 9}},
               "b": {"digest": "b", "statement": "t", "calls": 3, "total_ms": 30.0, "rows": 0}}
        rows = AD.delta_rows(prev, cur, first=False)
        self.assertEqual([(r["digest"], r["calls"], r["total_ms"], r["mean_ms"]) for r in rows],
                         [("a", 5, 60.0, 12.0), ("b", 3, 30.0, 10.0)])
        self.assertEqual(rows[0]["extra"], {"r": 4})
        self.assertEqual(AD.delta_rows({}, cur, first=True), [])       # first poll is the baseline
        reset = {"a": {"digest": "a", "statement": "s", "calls": 2, "total_ms": 5.0, "rows": 0}}
        self.assertEqual(AD.delta_rows(prev, reset, first=False)[0]["calls"], 2)

    def test_mongo_shape_hides_values(self):
        txt, ns = AD.mongo_statement({"ns": "docs.attachments", "op": "query", "command": {
            "find": "attachments", "filter": {"tenant_id": 1, "kind": {"$in": ["a", "b"]}}, "sort": {"created": -1}}})
        self.assertEqual(txt, 'attachments.find({"tenant_id": "?", "kind": {"$in": ["?"]}}).sort({"created": -1})')

    def test_findings(self):
        self.assertIn("no index used", AD.findings("mysql", {"calls": 2, "rows": 2, "extra": {"no_index_used": 2}}))
        self.assertIn("COLLSCAN (no index)", AD.findings("mongodb", {"calls": 1, "rows": 1,
                                                                   "extra": {"plan_summary": "COLLSCAN"}}))


class Explain(unittest.TestCase):
    def test_refuses_unsafe_statements(self):
        from collectors import apm_explain as AE
        for bad in ("DROP TABLE x", "SELECT 1; DELETE FROM t", "", "VACUUM"):
            with self.assertRaises(AD.ApmUnavailable):
                AE._single_statement(bad)
        self.assertEqual(AE._single_statement("SELECT 1;"), "SELECT 1")

    def test_plan_trees(self):
        from collectors import apm_explain as AE
        pg = AE.pg_tree({"Node Type": "Limit", "Total Cost": 96, "Plan Rows": 50, "Plans": [
            {"Node Type": "Index Scan", "Index Name": "orders_ix", "Relation Name": "orders", "Total Cost": 42,
             "Plan Rows": 48000, "Index Cond": "(tenant_id = 'acme')"}]})
        self.assertEqual(pg["children"][0]["op"], "Index Scan using orders_ix")
        self.assertEqual(pg["children"][0]["details"], ["Index Cond: (tenant_id = '?')"])     # literals masked
        ora = AE.ora_tree([{"id": 0, "parent_id": None, "operation": "UPDATE STATEMENT", "cost": 3},
                           {"id": 1, "parent_id": 0, "operation": "UPDATE", "object_name": "GL_BALANCES", "cost": 3},
                           {"id": 2, "parent_id": 1, "operation": "INDEX", "options": "UNIQUE SCAN",
                            "object_name": "GL_BALANCES_PK", "cost": 2, "access_predicates": "LEDGER_ID=:B2"}])
        self.assertEqual(ora["children"][0]["children"][0]["op"], "INDEX UNIQUE SCAN")
        mg = AE.mongo_tree({"stage": "SORT", "sortPattern": {"created": -1},
                            "inputStage": {"stage": "COLLSCAN", "filter": {"tenant_id": {"$eq": 1}}}})
        self.assertEqual(mg["children"][0]["op"], "COLLSCAN")
        self.assertEqual(mg["children"][0]["details"], ["filter on: tenant_id"])


if __name__ == "__main__":
    unittest.main()


class Evidence(unittest.TestCase):
    """Correlation window, log-line parsing and end-to-end capture from real files."""

    def setUp(self):
        from collectors import apm_evidence as AE
        self.AE = AE

    def test_correlate_by_request_id_then_window_and_identifiers(self):
        AE = self.AE
        req = {"request_id": "abc", "start": 100.0, "end": 103.0, "client_ip": "1.2.3.4", "host": "erp.example.in",
               "path": "/api/x?a=1"}
        lines = [
            {"ts": 500.0, "request_id": "abc", "line": "has my id, any time"},
            {"ts": 101.0, "request_id": "zzz", "line": "other request id — never"},
            {"ts": 101.0, "client_ip": "1.2.3.4", "path": "/api/x", "line": "same client+path"},
            {"ts": 101.0, "client_ip": "9.9.9.9", "path": "/api/x", "line": "other client"},
            {"ts": 101.0, "client_ip": "1.2.3.4", "path": "/api/y", "line": "other path"},
            {"ts": 101.0, "host": "other.example.in", "line": "other host"},
            {"ts": 98.5, "line": "no identifiers, 1.5 s before start"},
            {"ts": 105.5, "line": "no identifiers, 2.5 s after end"},
        ]
        got = [x["line"] for x in AE.correlate(lines, req)]
        self.assertEqual(got, ["no identifiers, 1.5 s before start", "same client+path", "has my id, any time"])
        got = [x["line"] for x in AE.correlate(lines, req, require_ids=True)]
        self.assertEqual(got, ["same client+path", "has my id, any time"])
        self.assertEqual(len(AE.correlate([{"ts": 101.0, "line": str(i)} for i in range(80)], req)), 50)   # cap

    def test_parse_ts_formats(self):
        AE = self.AE
        self.assertEqual(AE.parse_ts("2026-10-29T10:15:02.500Z app started"), 1793268902.5)
        self.assertEqual(AE.parse_ts("2026-10-29 10:15:02.000 UTC [77] LOG:  duration: 1.0 ms"), 1793268902.0)
        self.assertEqual(AE.parse_ts('1.1.1.1 - - [29/Oct/2026:10:15:02 +0000] "GET / HTTP/1.1" 200 1'), 1793268902.0)
        self.assertEqual(AE.parse_ts("SET timestamp=1793268902;"), 1793268902.0)
        local = AE.parse_ts("2026/10/29 10:15:02 [error] 7#7: *1 x")
        self.assertAlmostEqual(local, time.mktime((2026, 10, 29, 10, 15, 2, 0, 0, -1)))
        self.assertIsNotNone(AE.parse_ts("[Thu Oct 29 10:15:02.123456 2026] [proxy:error] [pid 1] x"))
        self.assertIsNotNone(AE.parse_ts("29-Oct-2026 10:15:02.123 SEVERE [main] x"))
        self.assertIsNone(AE.parse_ts("no time here"))

    def test_extract_measurements(self):
        AE = self.AE
        x = AE.extract('2026/10/29 10:15:02 [error] 7#7: *12 upstream timed out, client: 1.2.3.4, server: erp, '
                       'request: "GET /api/x?a=1 HTTP/1.1", host: "erp.example.in:443"')
        self.assertEqual((x["client_ip"], x["path"], x["host"], x["severity"]), ("1.2.3.4", "/api/x?a=1", "erp.example.in", "error"))
        x = AE.extract("# Query_time: 3.900000  Lock_time: 0.500000 Rows_sent: 1  Rows_examined: 1200000")
        self.assertEqual((x["duration_ms"], x["lock_ms"], x["rows_examined"]), (3900.0, 500.0, 1200000))
        x = AE.extract("2026-10-29 10:15:02 ERROR [c.x.Ledger] (default task-27) javax.persistence.LockTimeoutException: x")
        self.assertEqual(x["exception"], "javax.persistence.LockTimeoutException")
        self.assertEqual(AE.mask_query_values('GET /a?user=bob&x=1 HTTP/1.1'), 'GET /a?user=…&x=… HTTP/1.1')

    def test_capture_from_real_files(self):
        AE = self.AE
        with tempfile.TemporaryDirectory() as d:
            err, app, slow = (os.path.join(d, n) for n in ("error.log", "server.log", "mysql-slow.log"))
            for p in (err, app, slow):
                open(p, "w").close()
            ec = AE.EvidenceCollector()
            ec.tails = {err: AE._Tail("web", err, "web_error"), app: AE._Tail("app", app, "app"),
                        slow: AE._Tail("db", slow, "mysql_slow")}
            ec.poll(now=1000.0)                                      # open at end
            t = time.localtime(1793268902)
            ngx = time.strftime("%Y/%m/%d %H:%M:%S", t)
            iso = time.strftime("%Y-%m-%d %H:%M:%S", t)
            with open(err, "a") as f:
                f.write(f'{ngx} [error] 7#7: *1 upstream timed out (110) while reading response header from upstream, '
                        f'client: 203.0.113.9, server: erp, request: "POST /api/ledger/post?x=secret HTTP/1.1", host: "erp.example.in"\n')
                f.write(f'{ngx} [error] 7#7: *2 open() failed, client: 9.9.9.9, server: erp, request: "GET /other HTTP/1.1"\n')
            with open(app, "a") as f:
                f.write(f"{iso},120 INFO  [c.x] (task-1) fine\n")
                f.write(f"{iso},300 ERROR [c.x.Ledger] (default task-27) javax.persistence.LockTimeoutException: lock\n")
                f.write("\tat com.x.Ledger.post(Ledger.java:42)\n")
            with open(slow, "a") as f:
                f.write(f"# Time: {time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(1793268902))}.000000Z\n")
                f.write("# User@Host: app[app] @ localhost []\n")
                f.write("# Query_time: 3.900000  Lock_time: 0.500000 Rows_sent: 1  Rows_examined: 1200000\n")
                f.write("SET timestamp=1793268902;\n")
                f.write("UPDATE gl_balances SET amount = amount + 10 WHERE ledger_id = 4411;\n")
            ec.poll(now=1001.0)
            sample = {"ts_epoch": 1793268903.0, "rt_ms": 3240.0, "urt_ms": 3201.0, "status": 504, "client_ip": "203.0.113.9",
                      "site": "erp.example.in", "path": "/api/ledger/post"}
            ec.note(sample, '203.0.113.9 - - [x] "POST /api/ledger/post?x=secret HTTP/1.1" 504 0', "/var/log/nginx/access.log",
                    "rid-1", now=1001.0)
            self.assertEqual(ec.due(now=1002.0), [])                # waits for late lines
            rows = ec.due(now=1004.0)
            by = {}
            for r in rows:
                by.setdefault(r["component"], []).append(r)
            self.assertEqual(len(by["web"]), 2)                     # access line + the matching error line only
            self.assertTrue(all("secret" not in r["line"] for r in by["web"]))
            self.assertIn("upstream timed out", by["web"][1]["line"])
            self.assertEqual(len(by["app"]), 1)                     # INFO line is not evidence
            self.assertIn("\tat com.x.Ledger.post", by["app"][0]["line"])   # stack trace kept with its line
            self.assertEqual(by["app"][0]["extra"]["exception"], "javax.persistence.LockTimeoutException")
            self.assertEqual(len(by["db"]), 1)
            self.assertEqual(by["db"][0]["extra"]["rows_examined"], 1200000)
            self.assertIn("WHERE ledger_id = ?", by["db"][0]["line"])       # SQL literals normalised
            self.assertTrue(all(r["request_id"] == "rid-1" for r in rows))
            self.assertEqual(len(ec.take_standalone()), 1)           # DB line also shipped on its own
            ec.close()

    def test_unreadable_and_missing_sources_are_reported(self):
        AE = self.AE
        ec = AE.EvidenceCollector()
        ec.tails = {"/nope/server.log": AE._Tail("app", "/nope/server.log", "app")}
        ec.looked_for = {"db": ["/var/log/postgresql/*.log"]}
        ec.poll(now=1.0)
        st = {s["component"]: s for s in ec.sources()}
        self.assertEqual(st["app"]["status"], "missing")
        self.assertEqual(st["db"]["status"], "not_found")
        self.assertIn("/var/log/postgresql/*.log", st["db"]["hint"])
