"""v9.28.0 - host names from the traffic lists in the agent's blocklist (collectors/ip_block.py).

    cd agent && python -m pytest tests/test_domains9280.py -q

The firewall is a recording stand-in and name look-ups are answered by the test: nothing is installed or resolved.
"""
import ipaddress
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import ip_block as IB   # noqa: E402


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


def names(table):
    return lambda host: {ipaddress.ip_address(a) for a in table.get(host, [])}


class Domains(unittest.TestCase):
    def enforcer(self, table):
        self.evs, self.be, self.table = [], Backend(), table
        p = mock.patch.object(IB, "_resolve_name", lambda host: names(self.table)(host))
        p.start(); self.addCleanup(p.stop)
        enf = IB.IpBlockEnforcer(lambda e, mi: self.evs.append(e), {"agent_name": "a"}, backend=self.be)
        enf._klog = None
        return enf

    def test_a_name_becomes_its_addresses_and_is_reported(self):
        enf = self.enforcer({"tracker.example.net": ["198.51.100.4", "2001:db8::4"], "gone.example.net": []})
        res = enf.apply_list({"entries": [{"ip": "203.0.113.7", "direction": "both"}], "hash": "h1", "software": [],
                              "domains": [{"domain": "Tracker.Example.net.", "direction": "outbound"}, {"domain": "gone.example.net", "direction": "outbound"}]})
        self.assertTrue(res["success"] and res["enforced"])
        self.assertEqual(res["hash"], "h1")                                   # the server's hash is echoed: no re-push loop
        got = {e["ip"]: (e["direction"], e.get("dom")) for e in self.be.applied}
        self.assertEqual(got, {"203.0.113.7": ("both", None), "198.51.100.4": ("outbound", "tracker.example.net"), "2001:db8::4": ("outbound", "tracker.example.net")})
        self.assertEqual(res["domains"]["tracker.example.net"], {"addresses": ["198.51.100.4", "2001:db8::4"], "error": None})
        self.assertEqual(res["domains"]["gone.example.net"]["addresses"], [])
        self.assertIn("did not resolve", res["domains"]["gone.example.net"]["error"])
        self.assertEqual(enf.status()["entries"], [{"ip": "203.0.113.7", "direction": "both"}])   # list entries only, not the resolved ones
        enf.request_list()
        self.assertEqual(self.evs[-1]["domains"]["tracker.example.net"]["addresses"], ["198.51.100.4", "2001:db8::4"])

    def test_an_address_listed_twice_keeps_one_rule(self):
        enf = self.enforcer({"x.example.net": ["203.0.113.7"]})
        enf.apply_list({"entries": [{"ip": "203.0.113.7", "direction": "inbound"}], "hash": "h", "software": [], "domains": [{"domain": "x.example.net", "direction": "outbound"}]})
        self.assertEqual([e["ip"] for e in self.be.applied], ["203.0.113.7"])

    def test_refresh_reapplies_only_when_an_address_changed(self):
        enf = self.enforcer({"cdn.example.net": ["198.51.100.4"]})
        enf.apply_list({"entries": [], "hash": "h", "software": [], "domains": [{"domain": "cdn.example.net", "direction": "outbound"}]})
        self.assertEqual(self.be.applies, 1)
        enf._refresh_domains()
        self.assertEqual(self.be.applies, 1)                                   # same addresses: nothing done
        self.table["cdn.example.net"] = []
        enf._refresh_domains()
        self.assertEqual(self.be.applies, 1)                                   # a failed look-up keeps the rules we have
        self.assertEqual([e["ip"] for e in self.be.applied], ["198.51.100.4"])
        self.table["cdn.example.net"] = ["198.51.100.9"]
        enf._refresh_domains()
        self.assertEqual(self.be.applies, 2)
        self.assertEqual([e["ip"] for e in self.be.applied], ["198.51.100.9"])
        self.assertEqual(self.evs[-1]["category"], "ip_block_request")        # the console is told at once

    def test_the_server_and_this_machine_are_never_blocked_through_a_name(self):
        enf = self.enforcer({"radis.example.net": ["192.0.2.10"]})
        res = enf.apply_list({"entries": [], "hash": "h", "software": [], "protect": ["192.0.2.10"], "domains": [{"domain": "radis.example.net", "direction": "both"}]})
        self.assertEqual(self.be.applied, [])
        self.assertEqual([s["ip"] for s in res["skipped"]], ["192.0.2.10"])

    def test_no_domains_is_what_it_was(self):
        enf = self.enforcer({})
        res = enf.apply_list({"entries": [{"ip": "203.0.113.7", "direction": "both"}], "hash": "h", "software": []})
        self.assertEqual(res["domains"], {})
        self.assertEqual(len(self.be.applied), 1)

    def test_loopback_answers_are_ignored(self):
        with mock.patch.object(IB, "_resolve", lambda host: {ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("0.0.0.0"), ipaddress.ip_address("198.51.100.4")}):
            self.assertEqual(IB._resolve_name("x"), {ipaddress.ip_address("198.51.100.4")})


if __name__ == "__main__":
    unittest.main()
