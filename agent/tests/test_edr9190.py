"""v9.19.0 EDR agent actions: host isolation (collectors/host_isolation.py) and file quarantine
(collectors/file_quarantine.py).

    cd agent && python -m pytest tests/test_edr9190.py -q

The firewall is never touched: every command goes to a recording fake. Quarantine runs for real on temporary files.
"""
import ipaddress
import os
import stat
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import file_quarantine as FQ      # noqa: E402
from collectors import host_isolation as HI       # noqa: E402
from utils import commands                         # noqa: E402


class Fake:
    """Records every command; `nft` decides whether nft exists; `fail` makes commands containing that word fail."""
    def __init__(self, nft=True, fail=None, outputs=None):
        self.calls, self.inputs, self.nft, self.fail, self.outputs = [], [], nft, fail, outputs or {}

    def __call__(self, cmd, timeout=None, input_text=None):
        self.calls.append(cmd)
        if input_text:
            self.inputs.append(input_text)
        line = " ".join(cmd)
        for k, v in self.outputs.items():
            if k in line:
                return v
        if cmd[:2] == ["nft", "--version"]:
            return (0, "nftables v1") if self.nft else (127, "nft: not found")
        if self.fail and self.fail in line:
            return 1, "refused"
        return 0, ""


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        for p in (mock.patch.object(HI, "_state_path", lambda: os.path.join(self.tmp, "state.json")),
                  mock.patch.object(HI, "_broker_ips", lambda: {"10.9.9.9"}),
                  mock.patch.object(HI, "_dns_ips", lambda: {"10.0.0.2"})):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(lambda: HI._arm_auto_release(None))


class LinuxIsolation(Base):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(HI, "IS_WIN", False)
        p.start()
        self.addCleanup(p.stop)

    def test_commands_are_registered(self):
        commands.load()
        self.assertIs(commands.REGISTRY.get("isolate_host"), HI.isolate_host)
        self.assertIs(commands.REGISTRY.get("quarantine_file"), FQ.quarantine_file)

    def test_nft_ruleset_keeps_the_server_and_drops_the_rest(self):
        f = Fake()
        r = HI.isolate_host({"mode": "isolate", "allow": ["192.168.5.0/24", "fd00::5", "not-an-ip"], "reason": "x"}, f)
        self.assertTrue(r["isolated"] and r["ok"], r)
        rules = f.inputs[0]
        self.assertEqual(rules.count("policy drop"), 3)                       # input, output, forward
        self.assertIn("ip daddr { 10.0.0.2, 10.9.9.9, 192.168.5.0/24 } accept;", rules)
        self.assertIn("ip saddr { 10.0.0.2, 10.9.9.9, 192.168.5.0/24 } accept;", rules)
        self.assertIn("ip6 daddr { fd00::5 } accept;", rules)
        self.assertNotIn("established", rules)                                # open attacker connections must die
        self.assertNotIn("not-an-ip", rules)
        self.assertEqual(r["allowed"]["broker"], ["10.9.9.9"])
        self.assertTrue(os.path.exists(HI._state_path()))

    def test_refuses_when_the_server_address_is_unknown(self):
        f = Fake()
        with mock.patch.object(HI, "_broker_ips", lambda: set()):
            r = HI.isolate_host({"mode": "isolate"}, f)
        self.assertFalse(r["ok"])
        self.assertIn("lock the console out", r["error"])
        self.assertFalse(f.inputs)                                            # no ruleset was loaded
        self.assertFalse(os.path.exists(HI._state_path()))

    def test_a_refused_ruleset_is_reported_and_not_recorded(self):
        r = HI.isolate_host({"mode": "isolate"}, Fake(fail="nft -f"))
        self.assertFalse(r["isolated"])
        self.assertEqual(r["error"], "refused")
        self.assertFalse(os.path.exists(HI._state_path()))

    def test_release_deletes_the_table_and_the_state(self):
        f = Fake()
        HI.isolate_host({"mode": "isolate", "auto_release_minutes": 60}, f)
        self.assertIsNotNone(HI._timer)
        r = HI.isolate_host({"mode": "release"}, f)
        self.assertFalse(r["isolated"])
        self.assertIn(["nft", "delete", "table", "inet", HI.TABLE], f.calls)
        self.assertIsNone(HI._timer)
        self.assertFalse(os.path.exists(HI._state_path()))

    def test_iptables_fallback_hooks_three_chains_and_releases_them(self):
        f = Fake(nft=False)
        r = HI.isolate_host({"mode": "isolate"}, f)
        self.assertTrue(r["isolated"], r)
        for chain in ("INPUT", "OUTPUT", "FORWARD"):
            self.assertIn(["iptables", "-I", chain, "1", "-j", HI.TABLE], f.calls)
        self.assertIn(["iptables", "-A", HI.TABLE, "-d", "10.9.9.9", "-j", "ACCEPT"], f.calls)
        self.assertEqual(f.calls[-1][-2:], ["-j", HI.TABLE])
        self.assertFalse(any("ESTABLISHED" in " ".join(c) for c in f.calls))
        drop = f.calls.index(["iptables", "-A", HI.TABLE, "-j", "DROP"])
        self.assertGreater(drop, f.calls.index(["iptables", "-A", HI.TABLE, "-d", "10.9.9.9", "-j", "ACCEPT"]))
        f2 = Fake(nft=False)
        HI.isolate_host({"mode": "release"}, f2)
        self.assertIn(["iptables", "-X", HI.TABLE], f2.calls)
        self.assertIn(["ip6tables", "-D", "FORWARD", "-j", HI.TABLE], f2.calls)

    def test_restart_reapplies_or_releases_by_the_auto_release_time(self):
        f = Fake()
        HI.isolate_host({"mode": "isolate", "auto_release_minutes": 30}, f)
        HI._arm_auto_release(None)
        f2 = Fake()
        HI.reapply_on_start(f2)                                               # 30 min left: re-applied + timer armed
        self.assertTrue(f2.inputs)
        self.assertIsNotNone(HI._timer)
        st = HI._read_state()
        st["auto_release_at"] = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
        HI._write_state(st)
        f3 = Fake()
        HI.reapply_on_start(f3)                                               # time passed while down: released
        self.assertFalse(f3.inputs)
        self.assertIn(["nft", "delete", "table", "inet", HI.TABLE], f3.calls)
        self.assertFalse(os.path.exists(HI._state_path()))

    def test_unknown_mode(self):
        self.assertFalse(HI.isolate_host({"mode": "explode"}, Fake())["ok"])


class WindowsIsolation(Base):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(HI, "IS_WIN", True)
        p.start()
        self.addCleanup(p.stop)

    def test_complement_covers_everything_but_the_kept_addresses_and_loopback(self):
        ranges = HI.complement_ranges(["10.9.9.9", "192.168.5.0/24"], 4)
        self.assertEqual(ranges, ["0.0.0.0-10.9.9.8", "10.9.9.10-126.255.255.255", "128.0.0.0-192.168.4.255", "192.168.6.0-255.255.255.255"])

        def inside(ip):
            n = int(ipaddress.ip_address(ip))
            return any(int(ipaddress.ip_address(a)) <= n <= int(ipaddress.ip_address(b)) for a, b in (r.split("-") for r in ranges))
        self.assertTrue(inside("8.8.8.8") and inside("10.9.9.10"))
        self.assertFalse(inside("10.9.9.9") or inside("127.0.0.1") or inside("192.168.5.77"))
        self.assertEqual(HI.complement_ranges([], 6), ["::-::", "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"])

    def test_block_rules_in_both_directions_and_policy_untouched(self):
        f = Fake()
        r = HI.isolate_host({"mode": "isolate"}, f)
        self.assertTrue(r["isolated"], r)
        adds = [c for c in f.calls if "add" in c]
        self.assertEqual(len(adds), 10)                                       # (TCP, UDP, GRE, ESP, AH) x (in, out)
        self.assertTrue(all("action=block" in c for c in adds))
        self.assertTrue(all("10.9.9.9" not in c[-2] + c[-1] or "10.9.9.8" in " ".join(c) for c in adds))
        udp = [c for c in adds if "protocol=UDP" in c]
        self.assertTrue(all("remoteport=0-52,54-66,69-65535" in c for c in udp))   # DNS + DHCP stay open
        self.assertFalse(any("firewallpolicy" in " ".join(c) for c in f.calls))

    def test_refused_when_the_firewall_is_off(self):
        f = Fake(outputs={"show allprofiles state": (0, "Domain Profile Settings:\nState   OFF\n")})
        r = HI.isolate_host({"mode": "isolate"}, f)
        self.assertFalse(r["isolated"])
        self.assertIn("turned off", r["error"])
        self.assertFalse(any("add" in c for c in f.calls))

    def test_a_failed_rule_rolls_everything_back(self):
        f = Fake(fail="protocol=UDP")
        r = HI.isolate_host({"mode": "isolate"}, f)
        self.assertFalse(r["isolated"])
        self.assertEqual(f.calls[-1], ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={HI.WIN_RULE_PREFIX}"])

    def test_release_deletes_the_rules(self):
        f = Fake(outputs={"show rule": (1, "No rules match the specified criteria.")})
        r = HI.isolate_host({"mode": "release"}, f)
        self.assertTrue(r["ok"])
        self.assertFalse(r["isolated"])
        self.assertIn(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={HI.WIN_RULE_PREFIX}"], f.calls)


@unittest.skipIf(sys.platform == "win32", "runs real file moves with POSIX permissions")
class Quarantine(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.vault = os.path.join(self.dir, "vault")
        self.path = os.path.join(self.dir, "evil.sh")
        with open(self.path, "w") as f:
            f.write("#!/bin/sh\necho hi\n")
        os.chmod(self.path, 0o755)

    def q(self, **a):
        return FQ.quarantine_file(a, vault=self.vault)

    def test_quarantine_then_restore_round_trip(self):
        sha = FQ._sha256(self.path)
        r = self.q(mode="quarantine", path=self.path, sha256=sha.upper(), reason="test")
        self.assertTrue(r["ok"], r)
        self.assertFalse(os.path.exists(self.path))
        blob = os.path.join(self.vault, r["quarantine_id"], "blob")
        self.assertEqual(stat.S_IMODE(os.stat(blob).st_mode), 0o600)          # cannot run from the vault
        self.assertEqual(stat.S_IMODE(os.stat(self.vault).st_mode), 0o700)
        self.assertEqual(r["sha256"], sha)
        self.assertEqual([e["status"] for e in self.q(mode="list")["entries"]], ["quarantined"])
        back = self.q(mode="restore", quarantine_id=r["quarantine_id"])
        self.assertTrue(back["ok"], back)
        self.assertEqual(back["sha256_after"], sha)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o755)     # original permissions are back
        self.assertFalse(self.q(mode="restore", quarantine_id=r["quarantine_id"])["ok"])   # not twice

    def test_restore_does_not_replace_a_file_without_overwrite(self):
        r = self.q(mode="quarantine", path=self.path)
        with open(self.path, "w") as f:
            f.write("new")
        no = self.q(mode="restore", quarantine_id=r["quarantine_id"])
        self.assertFalse(no["ok"])
        self.assertIn("already at", no["error"])
        self.assertTrue(self.q(mode="restore", quarantine_id=r["quarantine_id"], overwrite=True)["ok"])
        self.assertIn("echo hi", open(self.path).read())

    def test_refusals(self):
        self.assertIn("hash", self.q(mode="quarantine", path=self.path, sha256="0" * 64)["error"])
        self.assertTrue(os.path.exists(self.path))                            # a changed file is left alone
        self.assertIn("directory", self.q(mode="quarantine", path=self.dir)["error"])
        link = os.path.join(self.dir, "link")
        os.symlink(self.path, link)
        self.assertIn("symlink", self.q(mode="quarantine", path=link)["error"])
        self.assertFalse(self.q(mode="quarantine", path="/bin/sh")["ok"])
        self.assertTrue(os.path.exists("/bin/sh"))
        with mock.patch.object(FQ, "CRITICAL", {self.path}):
            self.assertIn("refused: a system-critical file", self.q(mode="quarantine", path=self.path)["error"])
        self.assertTrue(os.path.exists(self.path))
        self.assertIn("no file", self.q(mode="quarantine", path=os.path.join(self.dir, "nope"))["error"])
        r = self.q(mode="quarantine", path=self.path)
        blob = os.path.join(self.vault, r["quarantine_id"], "blob")
        self.assertIn("already inside", self.q(mode="quarantine", path=blob)["error"])

    def test_an_id_that_is_a_path_never_leaves_the_vault(self):
        outside = os.path.join(self.dir, "outside")
        os.makedirs(outside)
        with open(os.path.join(outside, "entry.json"), "w") as f:
            f.write('{"status": "quarantined", "original_path": "/tmp/x"}')
        os.makedirs(self.vault)
        for mode in ("delete", "restore"):
            r = self.q(mode=mode, quarantine_id="../outside")
            self.assertFalse(r["ok"], r)
        self.assertTrue(os.path.exists(os.path.join(outside, "entry.json")))

    def test_delete_removes_the_vault_copy(self):
        r = self.q(mode="quarantine", path=self.path)
        self.assertTrue(self.q(mode="delete", quarantine_id=r["quarantine_id"])["deleted"])
        self.assertEqual(self.q(mode="list")["entries"], [])


if __name__ == "__main__":
    unittest.main()
