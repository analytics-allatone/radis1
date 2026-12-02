"""Endpoint IP blocking + software blocking: server-side rules (no database needed).

    cd src && python -m pytest tests/test_endpoint_block.py -q
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from response import endpoint_block as eb          # noqa: E402
from response import software_block as sb          # noqa: E402


def row(ip="203.0.113.7", direction="both", scope="all", groups=(), agents=(), active=True, **kw):
    return NS(ip=ip, direction=direction, scope=scope, scope_groups=list(groups), scope_agents=list(agents),
              active=active, blocked_at=None, created_at=None, **kw)


AGENTS = [{"agent_name": "pc-1", "group": "finance", "online": True},
          {"agent_name": "pc-2", "group": None, "online": False},
          {"agent_name": "srv-1", "group": "servers", "online": True}]


class Validation(unittest.TestCase):
    def test_direction_aliases(self):
        self.assertEqual(eb.norm_direction("in"), "inbound")
        self.assertEqual(eb.norm_direction("Outgoing"), "outbound")
        self.assertEqual(eb.norm_direction(None), "both")
        with self.assertRaises(ValueError):
            eb.norm_direction("sideways")

    def test_scope(self):
        self.assertEqual(eb.norm_scope(None), ("all", [], []))
        self.assertEqual(eb.norm_scope("group", ["finance", "finance"]), ("groups", ["finance"], []))
        self.assertEqual(eb.norm_scope("agents", None, ["pc-2", "pc-1"]), ("agents", [], ["pc-1", "pc-2"]))
        self.assertEqual(eb.norm_scope("none", ["x"]), ("none", [], []))
        for bad in (("groups", None, None), ("agents", None, []), ("planet", None, None)):
            with self.assertRaises(ValueError):
                eb.norm_scope(*bad)


class Scope(unittest.TestCase):
    def test_row_applies_and_targets(self):
        self.assertEqual(eb.agents_for_row(row(), AGENTS), ["pc-1", "pc-2", "srv-1"])
        self.assertEqual(eb.agents_for_row(row(scope="groups", groups=["finance"]), AGENTS), ["pc-1"])
        self.assertEqual(eb.agents_for_row(row(scope="agents", agents=["srv-1"]), AGENTS), ["srv-1"])
        self.assertEqual(eb.agents_for_row(row(scope="none"), AGENTS), [])
        self.assertEqual(eb.agents_for_row(row(active=False), AGENTS), [])
        self.assertEqual(eb.agents_for_scope("groups", ["servers"], [], AGENTS), {"srv-1"})

    def test_pre_v88_rows_default_to_both_and_all(self):
        old = NS(ip="10.9.0.0/16", direction=None, scope=None, scope_groups=None, scope_agents=None, active=True)
        self.assertEqual(eb.row_direction(old), "both")
        self.assertTrue(eb.row_applies(old, "pc-2", None))
        self.assertEqual(eb.scope_label(old), "all agents")

    def test_directions(self):
        self.assertEqual(eb.directions_of("both"), {"inbound", "outbound"})
        self.assertEqual(eb.directions_of("inbound"), {"inbound"})


class Matching(unittest.TestCase):
    def test_most_specific_wins_and_families_do_not_mix(self):
        m = eb.Matcher([row("203.0.113.0/24", "inbound"), row("203.0.113.7", "outbound"), row("2001:db8::/32")])
        self.assertEqual(m.match("203.0.113.7").direction, "outbound")
        self.assertEqual(m.match("203.0.113.9").ip, "203.0.113.0/24")
        self.assertEqual(m.match("2001:db8::5").ip, "2001:db8::/32")
        self.assertIsNone(m.match("198.51.100.1"))
        self.assertIsNone(m.match("not-an-ip"))

    def test_hash_is_order_independent_and_includes_software(self):
        a = [{"ip": "1.1.1.1", "direction": "both"}, {"ip": "2.2.2.2", "direction": "inbound"}]
        self.assertEqual(eb.list_hash(a), eb.list_hash(list(reversed(a))))
        self.assertNotEqual(eb.list_hash(a), eb.list_hash([{**a[0], "direction": "outbound"}, a[1]]))
        sw = [{"id": 3, "name": "x.exe", "run": True}]
        self.assertNotEqual(eb.list_hash(a), eb.list_hash(a, sw))


class Status(unittest.TestCase):
    def st(self, **kw):
        base = dict(backend="nftables", error=None, applied_at=datetime.now(timezone.utc),
                    reported_at=datetime.now(timezone.utc), rules=2, warnings=[], skipped=[], enforced=True,
                    applied_hash="h", detail={"203.0.113.7": {"inbound": True, "outbound": True}}, software={})
        base.update(kw)
        return NS(**base)

    def test_states(self):
        a = AGENTS[0]
        self.assertEqual(eb.agent_status_for(a, None, "h")["status"], "pending")          # online, never reported
        self.assertIn("v8.8", eb.agent_status_for(a, None, "h")["note"])
        self.assertEqual(eb.agent_status_for(AGENTS[1], None, "h")["status"], "offline")
        self.assertEqual(eb.agent_status_for(a, self.st(), "h", "203.0.113.7", "both")["status"], "enforced")
        self.assertEqual(eb.agent_status_for(a, self.st(applied_hash="old"), "h", "203.0.113.7", "both")["status"], "pending")
        off = eb.agent_status_for(a, self.st(error="Windows Firewall is turned OFF on every profile"), "h", "203.0.113.7")
        self.assertEqual(off["status"], "error")
        self.assertIn("OFF", off["note"])
        part = eb.agent_status_for(a, self.st(detail={"203.0.113.7": {"inbound": True, "outbound": False}}), "h",
                                   "203.0.113.7", "both")
        self.assertEqual(part["status"], "partial")
        sk = eb.agent_status_for(a, self.st(skipped=[{"ip": "10.0.0.0/8", "reason": "covers the server"}]), "h", "10.0.0.0/8")
        self.assertEqual(sk["status"], "skipped")

    def test_summary(self):
        s = eb.summarize([{"status": "enforced"}, {"status": "offline"}, {"status": "enforced"}])
        self.assertEqual((s["targeted"], s["enforced"], s["offline"]), (3, 2, 1))


class Software(unittest.TestCase):
    def rule(self, **kw):
        base = dict(id=4, name="updater.exe", sha256="ab" * 32, path=r"C:\Temp\updater.exe", block_network=True,
                    net_direction="outbound", net_target="ips", net_ips=["203.0.113.7"], net_label="203.0.113.7",
                    block_run=True, block_by_name=True, remove_exec_bit=False, allow_critical=False, scope="all",
                    scope_groups=[], scope_agents=[], active=True, expires_at=None)
        base.update(kw)
        return NS(**base)

    def test_safety(self):
        self.assertTrue(sb.safety("window_agent.exe", None)["agent"])
        self.assertTrue(sb.safety(None, r"C:\sentinel-agent\sentinel-agent.exe")["agent"])
        self.assertTrue(sb.safety("lsass.exe", None)["critical"])
        self.assertTrue(sb.safety("tool.exe", r"C:\Windows\System32\tool.exe")["critical"])
        self.assertTrue(sb.safety("sshd", "/usr/sbin/sshd")["critical"])
        self.assertEqual(sb.safety("chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
                         {"agent": False, "critical": []})

    def test_identity(self):
        self.assertEqual(sb.validate_identity("AB" * 32, None), ("ab" * 32, None))
        with self.assertRaises(ValueError):
            sb.validate_identity(None, " ")
        with self.assertRaises(ValueError):
            sb.validate_identity("xyz", None)

    def test_identity_by_program_name(self):
        # v8.9.1: Chrome by name — "chrome.exe" in the path box is a file name, not a path
        self.assertEqual(sb.validate_identity(None, "chrome.exe"), (None, None))
        self.assertEqual(sb.validate_identity(None, None, "chrome.exe"), (None, None))
        self.assertEqual(sb.validate_identity(None, r"C:\Apps\chrome.exe"), (None, r"C:\Apps\chrome.exe"))
        for bad in ("a:b", "x*y.exe", ""):
            with self.assertRaises(ValueError):
                sb.validate_identity(None, None, bad)

    def test_name_rule_payload_and_matching(self):
        r = self.rule(sha256=None, path=None, name="chrome.exe", match_name=False)
        p = sb.payload(r)
        self.assertTrue(p["match_name"])                     # name-only rules always match by name
        self.assertTrue(sb.rule_matches(r, "chrome.exe", r"C:\Users\a\AppData\Local\Google\Chrome\Application\chrome.exe", None))
        self.assertTrue(sb.rule_matches(r, "CHROME.EXE", None, None))
        self.assertFalse(sb.rule_matches(r, "firefox.exe", r"C:\Program Files\Mozilla Firefox\firefox.exe", None))
        r2 = self.rule(name="updater.exe", match_name=True)
        self.assertTrue(sb.payload(r2)["match_name"])
        self.assertTrue(sb.rule_matches(r2, "updater.exe", r"D:\other\updater.exe", None))

    def test_payload_and_description(self):
        r = self.rule()
        p = sb.payload(r)
        self.assertEqual(p["network"], {"direction": "outbound", "target": "ips", "ips": ["203.0.113.7"]})
        self.assertTrue(p["run"])
        self.assertEqual(sb.describe(r), "cannot run, no outbound network (203.0.113.7)")
        self.assertIsNone(sb.payload(self.rule(block_network=False))["network"])

    def test_expiry_and_matching(self):
        self.assertFalse(sb.is_live(self.rule(expires_at=datetime.now(timezone.utc) - timedelta(minutes=1))))
        self.assertTrue(sb.is_live(self.rule(expires_at=datetime.now(timezone.utc) + timedelta(hours=1))))
        r = self.rule()
        self.assertTrue(sb.rule_matches(r, "x", None, "AB" * 32))
        self.assertTrue(sb.rule_matches(r, "x", r"c:\temp\UPDATER.exe", None))
        self.assertFalse(sb.rule_matches(r, "updater.exe", r"D:\other\updater.exe", None))

    def test_agent_rule_status(self):
        a = AGENTS[0]
        st = NS(reported_at=datetime.now(timezone.utc), applied_hash="h", backend="windows-firewall",
                software={"4": {"network": True, "run": True, "paths": [r"C:\Temp\updater.exe"], "notes": []}})
        self.assertEqual(sb.agent_rule_status(a, st, self.rule(), "h")["status"], "enforced")
        st.software = {"4": {"network": False, "run": True, "notes": ["no program path known yet"]}}
        self.assertEqual(sb.agent_rule_status(a, st, self.rule(), "h")["status"], "partial")
        st.software = {"4": {"error": "refused: lsass.exe is a system-critical program"}}
        self.assertEqual(sb.agent_rule_status(a, st, self.rule(), "h")["status"], "error")
        self.assertEqual(sb.agent_rule_status(a, st, self.rule(), "other")["status"], "pending")


if __name__ == "__main__":
    unittest.main()
