"""Server-side evidence: time-window correlation and the reason derived only from data.

    cd src && python -m unittest tests.test_apm_evidence -v
"""
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from apm.evidence import correlate, derive_reason, cause_rule, waf_category   # noqa: E402

T0 = datetime(2026, 10, 29, 10, 15, 0, tzinfo=timezone.utc)


def at(s):
    return T0 + timedelta(seconds=s)


class Correlate(unittest.TestCase):
    def test_window_and_identifiers(self):
        req = {"request_id": "r1", "start": at(0), "end": at(3), "client_ip": "1.2.3.4", "path": "/a?x", "host": "h"}
        lines = [
            {"ts": at(-1.9), "line": "in window, no ids", "extra": {}},
            {"ts": at(5.1), "line": "too late", "extra": {}},
            {"ts": at(1), "line": "other client", "extra": {"client_ip": "5.6.7.8"}},
            {"ts": at(1), "line": "same client", "extra": {"client_ip": "1.2.3.4", "path": "/a"}},
            {"ts": at(99), "request_id": "r1", "line": "same id", "extra": {}},
            {"ts": at(1), "request_id": "r2", "line": "other id", "extra": {}},
        ]
        self.assertEqual([x["line"] for x in correlate(lines, req)], ["in window, no ids", "same client", "same id"])


class Reasons(unittest.TestCase):
    def test_waf_block_names_rule_variable_and_status(self):
        msg = {"message": "SQL Injection Attack Detected via libinjection",
               "details": {"ruleId": "942100", "data": "Matched Data: s&sos found within ARGS:user: admin'--"}}
        lines = [{"rule_id": "949110", "line": json.dumps({"message": "Inbound Anomaly Score Exceeded"}), "extra": {}},
                 {"rule_id": "942100", "line": json.dumps(msg), "extra": {"data": msg["details"]["data"]}}]
        req = {"status": 403, "gateway": {"verdict": "block", "status": 403, "rt_ms": 6, "rules": []}}
        self.assertEqual(derive_reason("waf", req, lines),
                         "ModSecurity rule 942100 (SQL Injection Attack Detected via libinjection) matched on ARGS:user → 403")
        self.assertEqual(cause_rule(lines, [])["id"], "942100")          # the score total is not the cause
        self.assertEqual(waf_category("942100"), "sqli")

    def test_waf_block_by_policy_and_pass(self):
        req = {"gateway": {"verdict": "block", "status": 403, "rules": [{"id": "gateway", "msg": "ip_blocklist (block)"}]}}
        self.assertEqual(derive_reason("waf", req, []), "gateway policy ip_blocklist (block) → 403")
        req = {"gateway": {"verdict": "pass", "rt_ms": 3012, "urt_ms": 3002, "rules": []}}
        self.assertEqual(derive_reason("waf", req, []),
                         "WAF / edge time 10 ms of 3.01 s total (gateway request_time − upstream_response_time)")
        self.assertIsNone(derive_reason("waf", {}, []))

    def test_web_upstream_dominates(self):
        req = {"web": {"rt_ms": 5000, "urt_ms": 4800, "upstream_status": "504"}}
        err = [{"source": "/var/log/nginx/error.log", "severity": "error", "extra": {},
                "line": '2026/10/29 10:15:02 [error] 7#7: *12 upstream timed out (110: Connection timed out) while '
                        'reading response header from upstream, client: 1.2.3.4'}]
        self.assertEqual(derive_reason("web", req, err),
                         "upstream_response_time 4.80 s of 5.00 s total → app server (upstream status 504); "
                         "error log: upstream timed out (110: Connection timed out) while reading response header from upstream")
        self.assertEqual(derive_reason("web", {"web": {"rt_ms": 900, "urt_ms": 100}}, []),
                         "web server own time 800 ms of 900 ms (request_time − upstream_response_time)")

    def test_app_exceptions_and_split(self):
        lines = [{"source": "/opt/wildfly/standalone/log/server.log", "severity": "error", "line": "ERROR x",
                  "extra": {"exception": "javax.persistence.LockTimeoutException"}},
                 {"source": "/opt/wildfly/standalone/log/server.log", "severity": "warn", "line": "WARN GC overhead", "extra": {}}]
        req = {"web": {"rt_ms": 3000, "urt_ms": 2900}, "db": {"est_ms": 2500}}
        self.assertEqual(derive_reason("app", req, lines),
                         "1 error/exception line(s) in server.log during the request (first: javax.persistence.LockTimeoutException); "
                         "1 GC / thread-pool warning(s); app time 400 ms = upstream_response_time 2.90 s − DB time 2.50 s")

    def test_db_from_slow_log_then_live_then_stats(self):
        lines = [{"extra": {"duration_ms": 3900.0, "rows_examined": 1200000, "lock_ms": 0}, "line": "x"},
                 {"extra": {"duration_ms": 10.0, "lock_wait": True}, "line": "y"}]
        self.assertEqual(derive_reason("db", {}, lines), "query took 3.90 s, 1.2M rows scanned, waited on lock")
        self.assertEqual(derive_reason("db", {}, [{"extra": {"duration_ms": 1200.0, "lock_ms": 500.0}, "line": "z"}]),
                         "query took 1.20 s, waited 500 ms on lock")
        req = {"db": {"live": [{"wait_class": "Lock", "wait_event": "transactionid", "blocked_by": "4242", "elapsed_ms": 2500}]}}
        self.assertEqual(derive_reason("db", req, []),
                         "statement waited on Lock · transactionid, blocked by session 4242 for 2.50 s")
        req = {"db": {"statements": [{"mean_ms": 2500, "calls": 10}]}}
        self.assertTrue(derive_reason("db", req, []).startswith("top statement in the same minute: mean 2.50 s over 10 call(s)"))
        self.assertIsNone(derive_reason("db", {}, []))


if __name__ == "__main__":
    unittest.main()
