"""Software blocking (collectors/software_block.py).

    cd agent && python -m unittest tests.test_software_block -v

Windows firewall commands and the IFEO registry plan are tested with fakes;
on Linux the process tests start real copies of /bin/sleep and python and check
they are terminated (on start, and when they open a network connection).
"""
import hashlib
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import software_block as SB        # noqa: E402


class FakeReg:
    def __init__(self):
        self.keys = {}

    def get(self, sub, value):
        return self.keys.get(sub, {}).get(value)

    def set(self, sub, value, data):
        self.keys.setdefault(sub, {})[value] = data

    def delete(self, sub, value):
        self.keys.get(sub, {}).pop(value, None)

    def delete_key_if_empty(self, sub):
        if sub in self.keys and not self.keys[sub]:
            del self.keys[sub]


class FakeRun:
    def __init__(self):
        self.calls = []

    def __call__(self, cmd, timeout=30):
        self.calls.append(cmd)
        return 0, ""


def rule(**kw):
    base = {"id": 7, "name": "chrome.exe", "sha256": None, "path": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "run": False, "network": None}
    base.update(kw)
    return SB.normalize_rules([base])[0]


class WindowsPlan(unittest.TestCase):
    def test_firewall_per_program_rules(self):
        r = rule(network={"direction": "both", "target": "all", "ips": []})
        cmds = SB.win_firewall_cmds(r, [r["path"]])
        self.assertEqual([d for d, _ in cmds], ["inbound", "outbound"])
        argv = cmds[1][1]
        self.assertEqual(argv[:5], ["netsh", "advfirewall", "firewall", "add", "rule"])
        self.assertIn("name=GuardLynx software block 7 - outbound", argv)
        self.assertIn("dir=out", argv)
        self.assertIn("action=block", argv)
        self.assertIn(r"program=C:\Program Files\Google\Chrome\Application\chrome.exe", argv)
        self.assertFalse(any(a.startswith("remoteip=") for a in argv))

    def test_firewall_only_some_addresses(self):
        r = rule(network={"direction": "outbound", "target": "ips", "ips": ["203.0.113.7", "198.51.100.0/24"]})
        cmds = SB.win_firewall_cmds(r, [r["path"], r"D:\portable\chrome.exe"])
        self.assertEqual(len(cmds), 2)                                   # one per path, outbound only
        self.assertTrue(all("remoteip=203.0.113.7,198.51.100.0/24" in c for _, c in cmds))
        self.assertEqual(SB.win_delete_cmds(7)[0][-1], "name=GuardLynx software block 7 - inbound")

    def test_ifeo_set_and_clear_only_ours(self):
        reg = FakeReg()
        ok, note = SB.ifeo_set(reg, "chrome.exe", 7)
        sub = SB.IFEO_KEY + "\\chrome.exe"
        self.assertTrue(ok)
        self.assertTrue(reg.get(sub, "Debugger").lower().endswith("systray.exe"))
        self.assertEqual(reg.get(sub, SB.IFEO_MARK), "7")
        self.assertTrue(SB.ifeo_clear(reg, "chrome.exe"))
        self.assertNotIn(sub, reg.keys)
        # someone else's debugger (e.g. a real debugger setup) is never overwritten or removed
        reg.set(SB.IFEO_KEY + "\\app.exe", "Debugger", "vsjitdebugger.exe")
        ok, note = SB.ifeo_set(reg, "app.exe", 8)
        self.assertFalse(ok)
        self.assertIn("left untouched", note)
        self.assertFalse(SB.ifeo_clear(reg, "app.exe"))
        self.assertEqual(reg.get(SB.IFEO_KEY + "\\app.exe", "Debugger"), "vsjitdebugger.exe")

    def test_ifeo_image_needs_a_file_name(self):
        self.assertEqual(SB.ifeo_image(rule()), "chrome.exe")
        self.assertIsNone(SB.ifeo_image(rule(path=None, name="abc123…", sha256="a" * 64)))

    def test_windows_apply_and_unblock(self):
        run, reg = FakeRun(), FakeReg()
        d = tempfile.mkdtemp()
        try:
            b = SB.SoftwareBlocker(lambda e, mi: None, {}, windows=True, runner=run, registry=reg,
                                   state_file=os.path.join(d, "s.json"))
            b.scan = lambda initial=False: 0                              # no live processes in this test
            b.start = lambda: None
            st = b.apply([{"id": 7, "name": "chrome.exe", "path": r"C:\Apps\chrome.exe", "run": True, "by_name": True,
                           "network": {"direction": "outbound", "target": "all", "ips": []}}])
            self.assertTrue(st["7"]["run"] and st["7"]["network"])
            self.assertIn(SB.IFEO_KEY + "\\chrome.exe", reg.keys)
            self.assertTrue(any("program=C:\\Apps\\chrome.exe" in c for c in run.calls))
            b.apply([])                                                   # unblock: everything removed
            self.assertNotIn(SB.IFEO_KEY + "\\chrome.exe", reg.keys)
            self.assertIn(["netsh", "advfirewall", "firewall", "delete", "rule", "name=GuardLynx software block 7 - outbound"],
                          run.calls)
        finally:
            shutil.rmtree(d)


class ByName(unittest.TestCase):
    """v8.9.1: Chrome — self-updating (new sha256) and installed per user in AppData."""

    def _blocker(self, reg=None, run=None):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        b = SB.SoftwareBlocker(lambda e, mi: None, {}, windows=True, runner=run or FakeRun(), registry=reg or FakeReg(),
                               state_file=os.path.join(self.d, "s.json"))
        b.scan = lambda initial=False: 0
        b.start = lambda: None
        return b

    def test_name_typed_as_path_matches_by_name(self):
        r = SB.normalize_rules([{"id": 1, "name": "chrome.exe", "path": "chrome.exe", "network": {"direction": "both"}}],
                               windows=True)[0]
        self.assertIsNone(r["npath"])
        self.assertEqual(r["image"], "chrome.exe")
        self.assertTrue(SB.matches(r, r"C:\Users\david\AppData\Local\Google\Chrome\Application\chrome.exe", None))
        self.assertTrue(SB.matches(r, r"C:\Program Files\Google\Chrome\Application\CHROME.EXE", None))
        self.assertFalse(SB.matches(r, r"C:\Program Files\Mozilla Firefox\firefox.exe", None))

    def test_run_by_name_matches_other_installs_and_versions(self):
        r = SB.normalize_rules([{"id": 2, "name": "chrome.exe", "sha256": "ab" * 32,
                                 "path": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                                 "run": True, "by_name": True}], windows=True)[0]
        # updated Chrome (other hash) in a per-user folder on another machine
        self.assertTrue(SB.matches(r, r"C:\Users\asha\AppData\Local\Google\Chrome\Application\chrome.exe", "cd" * 32))

    def test_no_name_spread_on_linux_without_explicit_match_name(self):
        r = SB.normalize_rules([{"id": 3, "name": "python3", "path": "/tmp/x/python3", "run": True, "by_name": True}],
                               windows=False)[0]
        self.assertIsNone(r["image"])
        r2 = SB.normalize_rules([{"id": 4, "name": "chrome", "path": "/opt/google/chrome/chrome", "run": True,
                                  "match_name": True}], windows=False)[0]
        self.assertEqual(r2["image"], "chrome")

    def test_critical_names_never_match_by_name(self):
        r = SB.normalize_rules([{"id": 5, "name": "explorer.exe", "path": "explorer.exe", "run": True}], windows=True)[0]
        self.assertIsNone(r["image"])

    def test_network_rule_gets_app_paths_and_never_a_bare_program(self):
        exe = None
        reg, run = FakeReg(), FakeRun()
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        exe = os.path.join(d, "chrome.exe")
        open(exe, "w").close()
        win_exe = "C:\\fake\\chrome.exe"
        reg.app_paths = lambda image: [win_exe, "chrome.exe"]
        b = self._blocker(reg, run)
        SB.os.path.isfile, orig = (lambda p: p == win_exe), SB.os.path.isfile
        try:
            st = b.apply([{"id": 6, "name": "chrome.exe", "path": "chrome.exe",
                           "network": {"direction": "outbound", "target": "all", "ips": []}}])
        finally:
            SB.os.path.isfile = orig
        progs = [a for c in run.calls for a in c if a.startswith("program=")]
        self.assertEqual(progs, ["program=" + win_exe])
        self.assertTrue(st["6"]["network"])
        self.assertIn(win_exe, st["6"]["paths"])

    def test_firewall_off_is_reported_on_the_network_part(self):
        b = self._blocker()
        b.firewall_check = lambda: "Windows Firewall is turned OFF for the current profile — the block rules have no effect"
        st = b.apply([{"id": 8, "name": "chrome.exe", "path": r"C:\Apps\chrome.exe",
                       "network": {"direction": "outbound", "target": "all", "ips": []}}])
        self.assertFalse(st["8"]["network"])
        self.assertTrue(any("turned OFF" in n for n in st["8"]["notes"]))

    def test_ifeo_for_name_only_rule(self):
        reg = FakeReg()
        b = self._blocker(reg)
        b.apply([{"id": 9, "name": "chrome.exe", "path": "chrome.exe", "run": True}])
        self.assertEqual(reg.get(SB.IFEO_KEY + "\\chrome.exe", SB.IFEO_MARK), "9")


class Safety(unittest.TestCase):
    def test_critical_refused_without_override(self):
        d = tempfile.mkdtemp()
        try:
            b = SB.SoftwareBlocker(lambda e, mi: None, {}, windows=True, runner=FakeRun(), registry=FakeReg(),
                                   state_file=os.path.join(d, "s.json"))
            b.scan = lambda initial=False: 0
            b.start = lambda: None
            st = b.apply([{"id": 1, "name": "lsass.exe", "path": r"C:\Windows\System32\lsass.exe", "run": True},
                          {"id": 2, "name": "tool.exe", "path": r"C:\Windows\System32\tool.exe", "run": True},
                          {"id": 3, "name": "notepad.exe", "path": r"C:\Windows\System32\notepad.exe", "run": True,
                           "allow_critical": True}])
            self.assertIn("system-critical", st["1"]["error"])
            self.assertIn("operating-system file", st["2"]["error"])
            self.assertIsNone(st["3"]["error"])
        finally:
            shutil.rmtree(d)

    def test_matching(self):
        r = rule(sha256="AB" * 32)
        self.assertTrue(SB.matches(r, None, "ab" * 32))
        self.assertTrue(SB.matches(r, r"c:\program files\google\chrome\application\CHROME.exe", None) if os.name == "nt"
                        else SB.matches(r, r["path"], None))
        self.assertFalse(SB.matches(r, r"C:\other.exe", "cd" * 32))


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux process tests")
class LinuxProcesses(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.sleep = os.path.join(self.d, "glsleep")
        shutil.copy("/bin/sleep", self.sleep)
        with open(self.sleep, "ab") as f:          # unique sha256: never match the system's own sleep
            f.write(os.urandom(32))
        self.py = os.path.join(self.d, "glpy")
        shutil.copy(os.path.realpath(sys.executable), self.py)
        self.evs = []
        self.b = SB.SoftwareBlocker(lambda e, mi: self.evs.append(e), {}, windows=False,
                                    state_file=os.path.join(self.d, "state.json"))

    def tearDown(self):
        self.b.stop()
        shutil.rmtree(self.d, ignore_errors=True)

    def test_run_block_by_sha256_kills_running_and_new(self):
        sha = hashlib.sha256(open(self.sleep, "rb").read()).hexdigest()
        before = subprocess.Popen([self.sleep, "30"])
        time.sleep(0.2)
        st = self.b.apply([{"id": 1, "name": "glsleep", "sha256": sha, "run": True}])
        self.assertTrue(st["1"]["run"])
        before.wait(3)
        self.assertIsNotNone(before.returncode)
        p = subprocess.Popen([self.sleep, "30"])
        p.wait(4)                                                         # watcher terminates it on start
        self.assertEqual([e["action"] for e in self.evs], ["killed", "blocked_start"])
        self.assertEqual(self.evs[1]["process_sha256"], sha)

    def test_match_name_kills_every_copy_wherever_it_is(self):
        other = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other, True)
        copy2 = os.path.join(other, "glsleep")
        shutil.copy(self.sleep, copy2)
        with open(copy2, "ab") as f:                                       # another "version": other hash
            f.write(os.urandom(8))
        a = subprocess.Popen([self.sleep, "30"])
        b = subprocess.Popen([copy2, "30"])
        time.sleep(0.3)
        st = self.b.apply([{"id": 11, "name": "glsleep", "path": "glsleep", "run": True}])
        self.assertTrue(st["11"]["run"])
        a.wait(3); b.wait(3)
        self.assertIsNotNone(a.returncode)
        self.assertIsNotNone(b.returncode)
        c = subprocess.Popen([copy2, "30"])
        c.wait(4)
        self.assertEqual(sorted(e["action"] for e in self.evs), ["blocked_start", "killed", "killed"])

    def test_exec_bit_removed_and_restored(self):
        mode = stat.S_IMODE(os.stat(self.sleep).st_mode)
        self.b.apply([{"id": 2, "name": "glsleep", "path": self.sleep, "run": True, "remove_exec_bit": True}])
        self.assertEqual(stat.S_IMODE(os.stat(self.sleep).st_mode) & 0o111, 0)
        self.b.apply([])
        self.assertEqual(stat.S_IMODE(os.stat(self.sleep).st_mode), mode)

    def test_network_all_terminates_on_connection(self):
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5)
        port = srv.getsockname()[1]
        threading.Thread(target=lambda: [srv.accept() for _ in range(3)], daemon=True).start()
        # loopback is exempt (local IPC), so the program must reach a non-loopback address: listen on one
        ext = next((a for a in self._own_v4() if not a.startswith("127.")), None)
        if not ext:
            self.skipTest("no non-loopback IPv4 address")
        srv2 = socket.socket(); srv2.bind((ext, 0)); srv2.listen(5)
        port2 = srv2.getsockname()[1]
        keep = []
        threading.Thread(target=lambda: [keep.append(srv2.accept()) for _ in range(3)], daemon=True).start()
        self.b.apply([{"id": 3, "name": "glpy", "path": self.py, "network": {"direction": "outbound", "target": "all", "ips": []}}])
        idle = subprocess.Popen([self.py, "-I", "-c", "import time; time.sleep(20)"])
        talk = subprocess.Popen([self.py, "-I", "-c", f"import socket,time; s=socket.create_connection(('{ext}',{port2})); time.sleep(20)"])
        local = subprocess.Popen([self.py, "-I", "-c", f"import socket,time; s=socket.create_connection(('127.0.0.1',{port})); time.sleep(20)"])
        t = time.time()
        while talk.poll() is None and time.time() - t < 6:
            time.sleep(0.1)
        self.assertIsNotNone(talk.poll(), "the program using the network was not terminated")
        self.assertIsNone(idle.poll())
        self.assertIsNone(local.poll())
        idle.kill(); local.kill(); idle.wait(); local.wait()
        ev = [e for e in self.evs if e["action"] == "blocked_connection"]
        self.assertEqual(ev[0]["remote_ip"], ext)

    @staticmethod
    def _own_v4():
        import psutil
        return [a.address for lst in psutil.net_if_addrs().values() for a in lst if a.family == socket.AF_INET]


if __name__ == "__main__":
    unittest.main()
