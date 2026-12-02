"""Kill / trace commands (collectors/response_actions.py) with real child processes.

    cd agent && python -m pytest tests/test_response_actions.py -q

Linux only for the process parts (the Windows TerminateProcess path is the same
psutil call; it is not exercised here — see the v9.1 report).
"""
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import response_actions as RA      # noqa: E402
from utils import commands as REG                   # noqa: E402

LINUX = sys.platform.startswith("linux")


def _sleep(seconds="600"):
    p = subprocess.Popen(["sleep", seconds], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.2)                       # past exec(), so name / cmdline are the final ones
    return p


class Registry(unittest.TestCase):
    def test_commands_are_registered_through_the_registry(self):
        REG.load()
        self.assertIn("kill_process", REG.REGISTRY)
        self.assertIn("trace_process", REG.REGISTRY)
        r = REG.dispatch("kill_process", {})
        self.assertFalse(r["success"])
        self.assertIn("give pid", r["error"])
        self.assertIsNone(REG.dispatch("no_such_command", {}))


class Safety(unittest.TestCase):
    def test_own_process_is_refused(self):
        r = RA.kill_process({"pid": os.getpid()})
        self.assertFalse(r["success"])
        self.assertEqual(r["killed"], [])
        self.assertEqual(len(r["refused"]), 1)
        self.assertIn("RADIS-Agent", r["refused"][0]["reason"])
        self.assertIn("nothing was killed", r["error"])

    def test_pid_1_and_critical_names_are_refused(self):
        r = RA.kill_process({"pid": 1})
        self.assertFalse(r["success"])
        self.assertTrue(r["refused"] or r["error"])        # refused, or no pid 1 visible in the sandbox
        import psutil
        p = psutil.Process(os.getpid())
        self.assertIsNotNone(RA.refusal(p, RA.own_pids()))

    def test_unknown_pid_and_reused_pid(self):
        r = RA.kill_process({"pid": 2_000_000_000})
        self.assertFalse(r["success"])
        self.assertIn("no process", r["error"])
        if LINUX:
            p = _sleep()
            try:
                r = RA.kill_process({"pid": p.pid, "create_time": 12345.0})     # not the same process
                self.assertFalse(r["success"])
                self.assertIn("another process", r["error"])
                self.assertIsNone(p.poll())                                     # still alive
            finally:
                p.kill(); p.wait()


@unittest.skipUnless(LINUX, "real processes: Linux only")
class Kill(unittest.TestCase):
    def test_kill_by_pid_with_create_time(self):
        import psutil
        p = _sleep()
        try:
            ct = psutil.Process(p.pid).create_time()
            r = RA.kill_process({"pid": p.pid, "create_time": ct, "reason": "test"})
            self.assertTrue(r["success"], r)
            k = r["killed"][0]
            self.assertEqual(k["pid"], p.pid)
            self.assertEqual(k["name"], "sleep")
            self.assertEqual(k["signal"], "SIGTERM")
            self.assertTrue(k["path"].endswith("sleep"))
            self.assertEqual(len(k["sha256"]), 64)
            self.assertIsNotNone(k["user"])
            self.assertEqual(r["reason"], "test")
            p.wait(5)
            self.assertIsNotNone(p.poll())
        finally:
            if p.poll() is None:
                p.kill(); p.wait()

    def test_kill_every_instance_by_name(self):
        a, b = _sleep("601"), _sleep("602")
        try:
            r = RA.kill_process({"process_name": "sleep"})
            pids = {k["pid"] for k in r["killed"]}
            self.assertTrue({a.pid, b.pid} <= pids, r)
            a.wait(5); b.wait(5)
        finally:
            for p in (a, b):
                if p.poll() is None:
                    p.kill(); p.wait()

    def test_tree_kill_takes_the_children_too(self):
        # bash parent that starts a sleep child
        parent = subprocess.Popen(["bash", "-c", "sleep 603 & wait"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            import psutil
            deadline = time.time() + 5
            kids = []
            while time.time() < deadline and not kids:
                kids = psutil.Process(parent.pid).children(recursive=True)
                time.sleep(0.1)
            self.assertTrue(kids, "sleep child did not start")
            child_pid = kids[0].pid
            # bash is on the safety list: the parent itself is refused but the children go
            r = RA.kill_process({"pid": parent.pid, "tree": True})
            killed = {k["pid"] for k in r["killed"]}
            self.assertIn(child_pid, killed)
            self.assertTrue(any(k["child"] for k in r["killed"]))
            self.assertEqual(r["refused"][0]["pid"], parent.pid)
            self.assertIn("system-critical", r["refused"][0]["reason"])
            self.assertFalse(psutil.pid_exists(child_pid) and psutil.Process(child_pid).is_running()
                             and psutil.Process(child_pid).status() != psutil.STATUS_ZOMBIE)
        finally:
            if parent.poll() is None:
                parent.kill(); parent.wait()

    def test_sigkill_after_grace_when_sigterm_is_ignored(self):
        RA.TERM_GRACE = 0.5
        try:
            p = subprocess.Popen(["bash", "-c", "trap '' TERM; exec sleep 604"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.3)
            r = RA.kill_process({"pid": p.pid})
            self.assertTrue(r["success"], r)
            self.assertEqual(r["killed"][0]["signal"], "SIGKILL")
            p.wait(5)
        finally:
            RA.TERM_GRACE = 3.0
            if p.poll() is None:
                p.kill(); p.wait()


@unittest.skipUnless(LINUX, "real processes: Linux only")
class Trace(unittest.TestCase):
    def test_snapshot_structure(self):
        p = _sleep()
        try:
            r = RA.trace_process({"pid": p.pid})
            self.assertTrue(r["success"], r)
            self.assertEqual(r["matched"], 1)
            inst = r["instances"][0]
            for k in ("pid", "ppid", "name", "path", "cmdline", "user", "create_time", "started_at", "sha256",
                      "cpu_percent", "memory_rss_mb", "threads", "connections", "open_files", "modules", "dns", "tree"):
                self.assertIn(k, inst, k)
            self.assertEqual(inst["name"], "sleep")
            self.assertEqual(inst["cmdline"], "sleep 600")
            self.assertEqual(inst["tree"]["parents"][0]["pid"], os.getpid())
            self.assertTrue(any("libc" in m for m in inst["modules"]), inst["modules"][:5])
            self.assertNotIn("samples", inst)
        finally:
            p.kill(); p.wait()

    def test_trace_by_name_lists_instances_and_children(self):
        parent = subprocess.Popen(["bash", "-c", "sleep 605 & wait"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(0.5)
            r = RA.trace_process({"pid": parent.pid})
            inst = r["instances"][0]
            self.assertEqual(inst["name"], "bash")
            self.assertEqual([c["name"] for c in inst["tree"]["children"]], ["sleep"])
            r = RA.trace_process({"process_name": "sleep"})
            self.assertTrue(r["success"])
            self.assertGreaterEqual(r["matched"], 1)
        finally:
            parent.kill(); parent.wait()

    def test_deltas_see_a_connection_and_a_file_appear(self):
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
        port = srv.getsockname()[1]
        tmp = tempfile.NamedTemporaryFile(delete=False); tmp.close()
        code = ("import socket,time,sys\n"
                "time.sleep(1.2)\n"
                f"s=socket.create_connection(('127.0.0.1',{port}))\n"
                f"f=open({tmp.name!r},'rb')\n"
                "time.sleep(10)\n")
        p = subprocess.Popen([sys.executable, "-c", code])
        try:
            r = RA.trace_process({"pid": p.pid, "seconds": 4})
            inst = r["instances"][0]
            self.assertEqual(inst["sampled_seconds"], 4)
            added = [c for s in inst["samples"] for c in s.get("connections_added", [])]
            self.assertTrue(any(c["remote_port"] == port for c in added), inst["samples"])
            opened = [f for s in inst["samples"] for f in s.get("files_opened", [])]
            self.assertIn(tmp.name, opened)
        finally:
            p.kill(); p.wait(); srv.close(); os.unlink(tmp.name)

    def test_seconds_are_capped_and_exit_is_reported(self):
        self.assertEqual(RA.trace_process({"pid": 2_000_000_000})["error"], "no process with pid 2000000000")
        p = _sleep("1")
        try:
            r = RA.trace_process({"pid": p.pid, "seconds": 3})
            inst = r["instances"][0]
            self.assertTrue(any(s.get("exited") for s in inst["samples"]), inst["samples"])
        finally:
            if p.poll() is None:
                p.kill()
            p.wait()

    def test_dns_names_inverted_from_the_cache(self):
        out = RA.dns_names_for({"1.2.3.4", "9.9.9.9"},
                               reader=lambda: ({"api.example.com": {"1.2.3.4"}, "x.test": {"5.5.5.5", "1.2.3.4"}}, "fake"))
        self.assertEqual(out, {"1.2.3.4": ["api.example.com", "x.test"]})
        self.assertEqual(RA.dns_names_for(set()), {})
        self.assertEqual(RA.dns_names_for({"1.1.1.1"}, reader=lambda: (None, "none")), {})


if __name__ == "__main__":
    unittest.main()
