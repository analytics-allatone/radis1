"""v9.29.0 - wildcard hosts of the URL lists on the agent (collectors/ip_block.py).

    cd agent && python -m pytest tests/test_wildcards9290.py -q

The firewall is a recording stand-in and the DNS cache is supplied by the test.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import dns_cache as DC   # noqa: E402
from collectors import ip_block as IB    # noqa: E402


class Backend:
    name = "fake"

    def __init__(self):
        self.applied, self.applies = None, 0

    def available(self):
        return None, [], False

    def apply(self, entries):
        self.applied, self.applies = entries, self.applies + 1
        return len(entries), {e["ip"]: {"inbound": True, "outbound": True} for e in entries}, []

    def clear(self):
        self.applied = []

    def counters(self):
        return {}

    def present(self):
        return True


class Wildcards(unittest.TestCase):
    def enforcer(self, cache):
        self.cache, self.evs, self.be = cache, [], Backend()
        p = mock.patch.object(DC, "read_cache", lambda: (self.cache, "ipconfig") if self.cache is not None else (None, "none"))
        p.start(); self.addCleanup(p.stop)
        p = mock.patch.object(IB, "_resolve_name", lambda host: set())
        p.start(); self.addCleanup(p.stop)
        enf = IB.IpBlockEnforcer(lambda e, mi: self.evs.append(e), {"agent_name": "a"}, backend=self.be)
        enf._klog = None
        return enf

    def test_pattern_semantics(self):
        rx = IB.pattern_regex
        self.assertTrue(rx("*.example.com").match("a.example.com") and rx("*.example.com").match("a.b.example.com"))
        self.assertFalse(rx("*.example.com").match("example.com") or rx("*.example.com").match("badexample.com"))
        self.assertTrue(rx("www.^.example").match("www.x.example"))
        self.assertFalse(rx("www.^.example").match("www.x.y.example"))
        self.assertFalse(rx("*.example.com").match("a.example.com.evil.test"))
        self.assertEqual([p for p, _r, _d in IB.compile_patterns([{"pattern": "*.A.example."}, {"pattern": "*.a.example"}, {"pattern": "***"}, {}])], ["*.a.example"])

    def test_names_the_machine_looked_up_are_blocked(self):
        enf = self.enforcer({"cdn1.ads.example": {"198.51.100.20", "2001:db8::20"}, "www.other.example": {"198.51.100.99"}, "ads.example": {"198.51.100.1"}})
        res = enf.apply_list({"entries": [], "hash": "h", "software": [], "patterns": [{"pattern": "*.ads.example", "direction": "outbound"}]})
        self.assertTrue(res["enforced"])
        self.assertEqual({e["ip"]: e["dom"] for e in self.be.applied}, {"198.51.100.20": "cdn1.ads.example", "2001:db8::20": "cdn1.ads.example"})
        st = res["domains"]["*.ads.example"]
        self.assertTrue(st["pattern"])
        self.assertEqual(st["matches"], {"cdn1.ads.example": ["198.51.100.20", "2001:db8::20"]})
        self.assertIsNone(st["error"])

    def test_a_later_lookup_is_picked_up_and_reported(self):
        enf = self.enforcer({})
        enf.apply_list({"entries": [], "hash": "h", "software": [], "patterns": [{"pattern": "*.ads.example", "direction": "outbound"}]})
        self.assertEqual(self.be.applied, [])
        self.assertFalse(enf._scan_dns())                                     # nothing looked up: nothing to do
        self.cache["x.ads.example"] = {"198.51.100.30"}
        self.assertTrue(enf._scan_dns())
        enf.apply_list(enf._last_args)
        self.assertEqual([e["ip"] for e in self.be.applied], ["198.51.100.30"])
        self.assertFalse(enf._scan_dns())                                     # same answer again: no re-apply
        self.cache["x.ads.example"] = {"198.51.100.31"}                       # the name moved
        self.assertTrue(enf._scan_dns())
        enf.apply_list(enf._last_args)
        self.assertEqual(sorted(e["ip"] for e in self.be.applied), ["198.51.100.30", "198.51.100.31"])   # the old address stays blocked
        del self.cache["x.ads.example"]                                       # left the cache: still blocked (PATTERN_KEEP)
        self.assertFalse(enf._scan_dns())
        self.assertIn("x.ads.example", enf._pat_hits)

    def test_expiry_and_removed_pattern(self):
        enf = self.enforcer({"x.ads.example": {"198.51.100.30"}})
        enf.apply_list({"entries": [], "hash": "h", "software": [], "patterns": [{"pattern": "*.ads.example", "direction": "outbound"}]})
        self.cache.clear()
        enf._pat_hits["x.ads.example"]["seen"] -= IB.PATTERN_KEEP + 10
        self.assertTrue(enf._scan_dns())
        self.assertEqual(enf._pat_hits, {})
        self.cache["x.ads.example"] = {"198.51.100.30"}
        enf.apply_list({"entries": [], "hash": "h2", "software": []})         # the list no longer has the wildcard
        self.assertEqual(self.be.applied, [])
        self.assertEqual(enf._pat_hits, {})

    def test_a_machine_without_a_dns_cache_says_so(self):
        enf = self.enforcer(None)
        res = enf.apply_list({"entries": [{"ip": "203.0.113.7", "direction": "both"}], "hash": "h", "software": [],
                              "patterns": [{"pattern": "*.ads.example", "direction": "outbound"}]})
        self.assertEqual([e["ip"] for e in self.be.applied], ["203.0.113.7"])   # the rest of the list is enforced
        self.assertIn("no readable DNS cache", res["domains"]["*.ads.example"]["error"])
        self.assertEqual(res["domains"]["*.ads.example"]["matches"], {})

    def test_loopback_and_junk_answers_are_ignored(self):
        enf = self.enforcer({"x.ads.example": {"127.0.0.1", "0.0.0.0", "not-an-ip", "198.51.100.30"}})
        enf.apply_list({"entries": [], "hash": "h", "software": [], "patterns": [{"pattern": "*.ads.example", "direction": "both"}]})
        self.assertEqual([(e["ip"], e["direction"]) for e in self.be.applied], [("198.51.100.30", "both")])


if __name__ == "__main__":
    unittest.main()
