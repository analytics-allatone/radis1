"""Endpoint IP blocking (collectors/ip_block.py).

    cd agent && python -m unittest tests.test_ip_block -v

The pure tests run everywhere. The real-firewall tests need root, nftables
and/or iptables and `GL_FIREWALL_TESTS=1`: they build a network namespace with
a veth pair (198.18.77.1 here, 198.18.77.2 "remote"), open real TCP sockets in
both directions, check what each direction's rule drops, then remove
everything they created.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import ip_block as IB          # noqa: E402


class FakeRun:
    def __init__(self, rc=0, out=""):
        self.calls, self.rc, self.out = [], rc, out

    def __call__(self, cmd, timeout=20, input_text=None):
        self.calls.append((cmd, input_text))
        return (self.rc(cmd) if callable(self.rc) else self.rc), self.out


def ents(*pairs):
    e, bad = IB.normalize([{"ip": ip, "direction": d} for ip, d in pairs])
    assert not bad
    return e


class ListLogic(unittest.TestCase):
    def test_normalize_merges_duplicates_and_reports_invalid(self):
        e, bad = IB.normalize([{"ip": "203.0.113.7", "direction": "inbound"}, {"ip": "203.0.113.7", "direction": "outbound"},
                               {"ip": "x.y", "direction": "both"}, {"ip": "10.9.0.0/16"}])
        self.assertEqual([(x["ip"], x["direction"]) for x in e], [("203.0.113.7", "both"), ("10.9.0.0/16", "both")])
        self.assertEqual(bad[0]["ip"], "x.y")

    def test_hash_matches_server(self):
        srv = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "src")
        sys.path.insert(0, srv)
        try:
            from response.endpoint_block import list_hash as server_hash
        except Exception as e:                       # server deps not installed on an agent build box
            self.skipTest(f"server package not importable: {e}")
        lst = [{"ip": "203.0.113.7", "direction": "both"}, {"ip": "10.9.0.0/16", "direction": "inbound"}]
        self.assertEqual(IB.list_hash(lst), server_hash(lst))

    def test_protection_skips_server_self_and_loopback(self):
        import ipaddress
        e = ents(("10.0.0.0/8", "both"), ("127.0.0.1", "both"), ("0.0.0.0/0", "outbound"), ("203.0.113.7", "both"))
        keep, skipped = IB.split_protected(e, {ipaddress.ip_address("10.1.2.3")})
        self.assertEqual([x["ip"] for x in keep], ["203.0.113.7"])
        self.assertEqual({s["ip"] for s in skipped}, {"10.0.0.0/8", "127.0.0.1", "0.0.0.0/0"})

    def test_matcher_most_specific(self):
        m = IB.Matcher(ents(("203.0.113.0/24", "inbound"), ("203.0.113.7", "outbound")))
        self.assertEqual(m.match("203.0.113.7")["direction"], "outbound")
        self.assertEqual(m.match("203.0.113.9")["ip"], "203.0.113.0/24")
        self.assertIsNone(m.match("198.51.100.1"))


class WindowsCommands(unittest.TestCase):
    def test_rules_per_direction_family_and_chunk(self):
        w = IB.WindowsFirewall(runner=FakeRun())
        e = ents(("203.0.113.7", "both"), ("198.51.100.0/24", "inbound"), ("2001:db8::1", "outbound"))
        cmds = w.add_cmds(e)
        got = {(d, tuple(chunk)) for d, chunk, _ in cmds}
        self.assertEqual(got, {("inbound", ("203.0.113.7", "198.51.100.0/24")), ("outbound", ("203.0.113.7",)),
                               ("outbound", ("2001:db8::1",))})
        argv = next(c for d, ch, c in cmds if d == "inbound")
        self.assertEqual(argv[:5], ["netsh", "advfirewall", "firewall", "add", "rule"])
        self.assertIn("name=GuardLynx IP block - inbound", argv)
        self.assertIn("dir=in", argv)
        self.assertIn("action=block", argv)
        self.assertIn("remoteip=203.0.113.7,198.51.100.0/24", argv)
        out = next(c for d, ch, c in cmds if d == "outbound" and "2001" not in ch[0])
        self.assertIn("dir=out", out)

    def test_chunks_stay_under_command_line_limit(self):
        addrs = [f"2001:db8:{i:x}::/48" for i in range(600)]
        chunks = IB.WindowsFirewall.chunks(addrs)
        self.assertGreater(len(chunks), 1)
        self.assertTrue(all(len(",".join(c)) <= IB.WIN_CHUNK_CHARS for c in chunks))
        self.assertEqual(sum(len(c) for c in chunks), 600)

    def test_apply_clears_first_and_reports_detail(self):
        run = FakeRun()
        w = IB.WindowsFirewall(runner=run)
        n, detail, warn = w.apply(ents(("203.0.113.7", "outbound")))
        cmds = [c for c, _ in run.calls]
        self.assertEqual(cmds[0], ["netsh", "advfirewall", "firewall", "delete", "rule", "name=GuardLynx IP block - inbound"])
        self.assertEqual(cmds[1][-1], "name=GuardLynx IP block - outbound")
        self.assertEqual(n, 1)
        self.assertEqual(detail, {"203.0.113.7": {"inbound": False, "outbound": True}})
        self.assertIn(["netsh", "advfirewall", "set", "allprofiles", "logging", "droppedconnections", "enable"], cmds)

    def test_firewall_off_is_reported_not_fatal(self):
        w = IB.WindowsFirewall(runner=FakeRun(0, "Public Profile Settings:\nState                                 OFF\n"))
        w.profile_states = lambda: {"Domain": False, "Private": False, "Public": False}
        err, warn, fatal = w.available()
        self.assertIn("OFF", err)
        self.assertFalse(fatal)
        w.profile_states = lambda: {"Domain": True, "Private": True, "Public": False}
        err, warn, fatal = w.available()
        self.assertIsNone(err)
        self.assertIn("Public", warn[0])

    def test_unreachable_firewall_is_fatal(self):
        w = IB.WindowsFirewall(runner=FakeRun(1, "The service has not been started."))
        err, _, fatal = w.available()
        self.assertTrue(fatal)

    def test_pfirewall_log_lines(self):
        send = "2026-10-30 10:01:02 DROP TCP 10.0.0.5 203.0.113.7 51544 443 0 - 0 0 0 - - - SEND 4120"
        recv = "2026-10-30 10:01:03 DROP TCP 203.0.113.7 10.0.0.5 40000 3389 60 S 1 0 64240 - - - RECEIVE"
        a, b = IB.WindowsFirewall.parse_log_line(send), IB.WindowsFirewall.parse_log_line(recv)
        self.assertEqual((a["direction"], a["remote_ip"], a["remote_port"], a["local_port"], a["pid"]),
                         ("outbound", "203.0.113.7", 443, 51544, 4120))
        self.assertEqual((b["direction"], b["remote_ip"], b["local_port"], b["pid"]), ("inbound", "203.0.113.7", 3389, None))
        self.assertIsNone(IB.WindowsFirewall.parse_log_line("2026-10-30 10:01:02 ALLOW TCP a b 1 2 0 - 0 0 0 - - - SEND"))

    def test_log_reader_counts_only_new_lines(self):
        d = tempfile.mkdtemp()
        try:
            log = os.path.join(d, "pfirewall.log")
            with open(log, "w") as f:
                f.write("#Fields: date time action\n2026-10-30 10:00:00 DROP TCP 10.0.0.5 203.0.113.7 1 443 0 - 0 0 0 - - - SEND\n")
            w = IB.WindowsFirewall(runner=FakeRun())
            w.LOG = log
            self.assertEqual(w.read_hits(), [])                  # first call: positioned at the end
            with open(log, "a") as f:
                f.write("2026-10-30 10:00:05 DROP TCP 10.0.0.5 203.0.113.7 2 443 0 - 0 0 0 - - - SEND\n")
            self.assertEqual(len(w.read_hits()), 1)
        finally:
            shutil.rmtree(d)


class LinuxRules(unittest.TestCase):
    def test_nft_script(self):
        s = IB.Nftables.script(ents(("203.0.113.7", "inbound"), ("2001:db8::/32", "both"), ("198.51.100.9", "outbound")))
        self.assertTrue(s.startswith("table inet guardlynx_ipblock {}\ndelete table inet guardlynx_ipblock\n"))
        self.assertIn('ip saddr 203.0.113.7 ct direction original counter drop comment "GLIPB|in|203.0.113.7"', s)
        self.assertIn('ip6 saddr 2001:db8::/32 counter drop comment "GLIPB|in|2001:db8::/32"', s)
        self.assertIn('ip6 daddr 2001:db8::/32 counter drop comment "GLIPB|out|2001:db8::/32"', s)
        self.assertIn('ip daddr 198.51.100.9 ct direction original counter drop', s)
        self.assertNotIn("ip daddr 203.0.113.7", s)              # inbound only
        self.assertIn('log prefix "GLIPB-OUT " level info flags skuid', s)

    def test_nft_counters(self):
        out = ('table inet guardlynx_ipblock {\n chain input {\n'
               '  ip saddr 203.0.113.7 counter packets 4 bytes 240 drop comment "GLIPB|in|203.0.113.7"\n'
               '  ip daddr 203.0.113.0/24 counter packets 9 bytes 540 drop comment "GLIPB|out|203.0.113.0/24"\n }\n}')
        n = IB.Nftables(runner=FakeRun(0, out))
        self.assertEqual(n.counters(), {("203.0.113.7", "inbound"): 4, ("203.0.113.0/24", "outbound"): 9})
        self.assertIsNone(IB.Nftables(runner=FakeRun(1, "no such table")).counters())

    def test_iptables_commands(self):
        ipt = IB.Iptables(runner=FakeRun())
        cmds = ipt.rule_cmds("iptables", 4, ents(("203.0.113.7", "outbound"), ("198.51.100.0/24", "both")))
        drops = [c for ip, d, c in cmds if d != "log"]
        self.assertEqual(drops[0], ["iptables", "-A", "GUARDLYNX_IPB_OUT", "-d", "203.0.113.7", "-m", "conntrack", "--ctdir",
                                    "ORIGINAL", "-m", "comment", "--comment", "GLIPB|out|203.0.113.7", "-j", "DROP"])
        both = [c for c in drops if "198.51.100.0/24" in c]
        self.assertEqual({c[2] for c in both}, {"GUARDLYNX_IPB_IN", "GUARDLYNX_IPB_OUT"})
        self.assertTrue(all("conntrack" not in c for c in both))
        logs = [c for ip, d, c in cmds if d == "log"]
        self.assertIn("--log-uid", next(c for c in logs if "GUARDLYNX_IPB_OUT" in c))

    def test_iptables_counters(self):
        out = ("Chain GUARDLYNX_IPB_IN (1 references)\n    pkts      bytes target     prot opt in     out     source               destination\n"
               "       3      180 LOG        all  --  *      *       203.0.113.7          0.0.0.0/0  limit: avg 10/sec LOG flags 0 level 6 prefix \"GLIPB-IN \"\n"
               "       7      420 DROP       all  --  *      *       203.0.113.7          0.0.0.0/0            /* GLIPB|in|203.0.113.7 */\n")
        ipt = IB.Iptables(runner=lambda cmd, timeout=20, input_text=None: (0, out if "GUARDLYNX_IPB_IN" in cmd else ""))
        ipt.tools = lambda: [("iptables", 4)]
        c = ipt.counters()
        self.assertEqual(c[("203.0.113.7", "inbound")], 7)

    def test_kernel_log_parsing(self):
        out = IB.parse_klog("6,1234,5678,-;GLIPB-OUT IN= OUT=eth0 SRC=10.0.0.5 DST=203.0.113.7 LEN=60 TOS=0x00 PREC=0x00 "
                            "TTL=64 ID=1 DF PROTO=TCP SPT=51000 DPT=443 WINDOW=64240 RES=0x00 SYN URGP=0 UID=1000 GID=1000")
        self.assertEqual((out["direction"], out["remote_ip"], out["remote_port"], out["local_port"], out["uid"]),
                         ("outbound", "203.0.113.7", 443, 51000, 1000))
        inn = IB.parse_klog("GLIPB-IN IN=eth0 OUT= SRC=203.0.113.7 DST=10.0.0.5 LEN=60 PROTO=TCP SPT=40000 DPT=22 SYN")
        self.assertEqual((inn["direction"], inn["remote_ip"], inn["local_port"]), ("inbound", "203.0.113.7", 22))
        self.assertIsNone(IB.parse_klog("unrelated kernel line"))


class EnforcerWithFakeBackend(unittest.TestCase):
    class Backend:
        name = "fake"

        def __init__(self):
            self.applied, self.cnt = None, {}

        def available(self):
            return None, [], False

        def apply(self, entries):
            self.applied = entries
            return len(entries), {e["ip"]: {"inbound": True, "outbound": True} for e in entries}, []

        def clear(self):
            self.applied = []

        def counters(self):
            return dict(self.cnt)

        def present(self):
            return True

    def test_apply_reply_and_attempt_events(self):
        evs = []
        be = self.Backend()
        enf = IB.IpBlockEnforcer(lambda e, mi: evs.append(e), {"agent_name": "a"}, backend=be)
        enf._klog = None
        res = enf.apply_list({"entries": [{"ip": "203.0.113.7", "direction": "both"}], "hash": "abc", "software": []})
        self.assertTrue(res["success"] and res["enforced"])
        self.assertEqual(res["hash"], "abc")
        self.assertEqual(res["rules"], 1)
        be.cnt = {("203.0.113.7", "outbound"): 5}
        out = enf.collect()
        self.assertEqual(len(out), 1)
        self.assertEqual((out[0]["category"], out[0]["direction"], out[0]["attempts"], out[0]["block_ip"]),
                         ("ip_block_hit", "outbound", 5, "203.0.113.7"))
        self.assertEqual(enf.collect(), [])                       # no new drops → nothing
        enf.request_list()
        self.assertEqual(evs[-1]["category"], "ip_block_request")
        self.assertEqual(evs[-1]["hash"], "abc")

    def test_flushed_rules_are_reinstalled_with_the_whole_policy(self):
        be = self.Backend()
        enf = IB.IpBlockEnforcer(lambda e, mi: None, {}, backend=be)
        enf._klog = None
        seen = []
        enf._sw.apply = lambda rules: (seen.append(list(rules)), {})[1]
        pol = {"entries": [{"ip": "203.0.113.7", "direction": "both"}], "hash": "h",
               "software": [{"id": 9, "name": "x.exe", "path": "/opt/x", "run": True}]}
        enf.apply_list(pol)
        be.present = lambda: False                                 # someone ran `nft flush ruleset`
        enf._verify()
        self.assertEqual(seen[-1], pol["software"])                # software rules survive the re-install
        self.assertEqual([e["ip"] for e in be.applied], ["203.0.113.7"])

    def test_fatal_backend_reports_error(self):
        be = self.Backend()
        be.available = lambda: ("nft cannot run — the agent must run as root", [], True)
        enf = IB.IpBlockEnforcer(lambda e, mi: None, {}, backend=be)
        res = enf.apply_list({"entries": [{"ip": "203.0.113.7", "direction": "both"}], "hash": "h"})
        self.assertFalse(res["success"])
        self.assertIn("root", res["error"])


# ── real firewall, real sockets ─────────────────────────────────────────
H = os.path.dirname(os.path.abspath(__file__))
SRV = "import socket,sys\ns=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind((sys.argv[1],int(sys.argv[2])));s.listen(50)\nwhile True:\n c,_=s.accept();c.close()\n"
CLI = "import socket,sys\ns=socket.socket();s.settimeout(1.5)\ntry:\n s.connect((sys.argv[1],int(sys.argv[2])));print('ok')\nexcept Exception as e:\n print('blocked',type(e).__name__)\n"
NS, VA, VB = "gliptestns", "gliptv0", "gliptv1"


def _sh(*cmd):
    return subprocess.run(list(cmd), capture_output=True, text=True)


@unittest.skipUnless(os.environ.get("GL_FIREWALL_TESTS") == "1" and hasattr(os, "geteuid") and os.geteuid() == 0,
                     "set GL_FIREWALL_TESTS=1 and run as root for the real-firewall tests")
class RealFirewall(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.srv, cls.cli = os.path.join(cls.tmp, "srv.py"), os.path.join(cls.tmp, "cli.py")
        open(cls.srv, "w").write(SRV); open(cls.cli, "w").write(CLI)
        _sh("ip", "netns", "del", NS); _sh("ip", "link", "del", VA)
        for c in (["ip", "netns", "add", NS], ["ip", "link", "add", VA, "type", "veth", "peer", "name", VB],
                  ["ip", "link", "set", VB, "netns", NS], ["ip", "addr", "add", "198.18.77.1/24", "dev", VA],
                  ["ip", "link", "set", VA, "up"], ["ip", "netns", "exec", NS, "ip", "addr", "add", "198.18.77.2/24", "dev", VB],
                  ["ip", "netns", "exec", NS, "ip", "link", "set", VB, "up"]):
            r = _sh(*c)
            if r.returncode != 0:
                raise unittest.SkipTest(f"cannot build the test network ({' '.join(c)}: {r.stderr.strip()})")
        cls.p1 = subprocess.Popen([sys.executable, "-I", cls.srv, "198.18.77.1", "47101"])
        cls.p2 = subprocess.Popen(["ip", "netns", "exec", NS, sys.executable, "-I", cls.srv, "198.18.77.2", "47102"])
        time.sleep(0.8)

    @classmethod
    def tearDownClass(cls):
        for p in (cls.p1, cls.p2):
            p.kill(); p.wait()
        _sh("ip", "link", "del", VA); _sh("ip", "netns", "del", NS)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def outbound(self):     # this machine → remote
        return subprocess.run([sys.executable, "-I", self.cli, "198.18.77.2", "47102"], capture_output=True, text=True).stdout.strip()

    def inbound(self):      # remote → this machine
        return subprocess.run(["ip", "netns", "exec", NS, sys.executable, "-I", self.cli, "198.18.77.1", "47101"],
                              capture_output=True, text=True).stdout.strip()

    def _directions(self, be):
        self.assertEqual((self.outbound(), self.inbound()), ("ok", "ok"))
        try:
            for d, ip, want in (("outbound", "198.18.77.2", ("blocked", "ok")), ("inbound", "198.18.77.2", ("ok", "blocked")),
                                ("both", "198.18.77.0/30", ("blocked", "blocked"))):
                n, detail, warn = be.apply(ents((ip, d)))
                self.assertGreater(n, 0, warn)
                got = (self.outbound().split()[0], self.inbound().split()[0])
                self.assertEqual(got, want, f"{be.name} {d}")
                cnt = be.counters()
                for x in IB.dirs_of(d):
                    self.assertGreater(cnt.get((ip, x), 0), 0, f"{be.name} {d} counter {x}")
        finally:
            be.clear()
        self.assertFalse(be.present())
        self.assertEqual((self.outbound(), self.inbound()), ("ok", "ok"))

    @unittest.skipUnless(shutil.which("nft"), "nft missing")
    def test_nftables(self):
        self._directions(IB.Nftables())

    @unittest.skipUnless(shutil.which("iptables"), "iptables missing")
    def test_iptables(self):
        self._directions(IB.Iptables())

    @unittest.skipUnless(shutil.which("nft"), "nft missing")
    def test_enforcer_attributes_attempts_to_processes(self):
        evs = []
        enf = IB.IpBlockEnforcer(lambda e, mi: evs.append(e), {}, backend=IB.Nftables())
        try:
            r = enf.apply_list({"entries": [{"ip": "198.18.77.2", "direction": "both"},
                                            {"ip": "198.18.77.1", "direction": "both"}], "hash": "t"})
            self.assertTrue(r["enforced"])
            self.assertIn("198.18.77.1", {s["ip"] for s in r["skipped"]})       # own address: never blocked
            c = subprocess.Popen([sys.executable, "-I", self.cli, "198.18.77.2", "47102"], stdout=subprocess.DEVNULL)
            self.inbound()
            time.sleep(0.6)
            hits = enf.collect()
            c.wait()
            dirs = {h["direction"] for h in hits}
            self.assertEqual(dirs, {"inbound", "outbound"})
            self.assertTrue(all(h["block_ip"] == "198.18.77.2" and h["attempts"] >= 1 for h in hits))
        finally:
            enf.stop()
        self.assertFalse(IB.Nftables().present())


if __name__ == "__main__":
    unittest.main()
