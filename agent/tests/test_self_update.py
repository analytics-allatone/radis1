"""Agent self-update (collectors/self_update.py).

    cd agent && python -m pytest tests/test_self_update.py -q

Download + sha256 verification against a local HTTP server, every refusal case,
the Linux helper executed for real against a fake binary and a fake `systemctl`
on PATH (success → marker → .bak kept; failure → rollback + failed marker), the
Windows helper generator (argument escaping, structure — no PowerShell here) and
the command registry.
"""
import hashlib
import http.server
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import self_update as SU      # noqa: E402
from utils import commands as REG             # noqa: E402

LINUX = sys.platform.startswith("linux")
PAYLOAD = b"#!/bin/bash\necho new-agent\n" + os.urandom(50_000)
SHA = hashlib.sha256(PAYLOAD).hexdigest()
TOKEN = "one-time-token-123"


class _Handler(http.server.BaseHTTPRequestHandler):
    hits = []
    fail_first = 0

    def log_message(self, *a):  # quiet
        pass

    def do_GET(self):
        _Handler.hits.append(self.headers.get("X-Update-Token"))
        if self.headers.get("X-Update-Token") != TOKEN:
            self.send_response(401); self.end_headers(); self.wfile.write(b"bad token"); return
        if _Handler.fail_first > 0:
            _Handler.fail_first -= 1
            self.send_response(500); self.end_headers(); return
        body = PAYLOAD[:-10] if self.path.endswith("/short") else PAYLOAD
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Download(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        _Handler.hits.clear(); _Handler.fail_first = 0

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def url(self, path="/release"):
        return f"http://127.0.0.1:{self.port}{path}"

    def test_streams_verifies_and_sends_the_token(self):
        dest = os.path.join(self.tmp, "update", "9.9.9", "agent.new")
        r = SU.download(self.url(), TOKEN, dest, len(PAYLOAD), SHA)
        self.assertTrue(r["success"], r)
        self.assertEqual(r["bytes"], len(PAYLOAD))
        self.assertEqual(open(dest, "rb").read(), PAYLOAD)
        self.assertEqual(_Handler.hits, [TOKEN])

    def test_sha256_mismatch_deletes_the_file(self):
        dest = os.path.join(self.tmp, "agent.new")
        r = SU.download(self.url(), TOKEN, dest, len(PAYLOAD), "0" * 64)
        self.assertFalse(r["success"])
        self.assertIn("sha256 mismatch", r["error"])
        self.assertFalse(os.path.exists(dest))

    def test_size_mismatch_deletes_the_file(self):
        dest = os.path.join(self.tmp, "agent.new")
        r = SU.download(self.url("/short"), TOKEN, dest, len(PAYLOAD), SHA)
        self.assertFalse(r["success"])
        self.assertIn("size mismatch", r["error"])
        self.assertFalse(os.path.exists(dest))

    def test_retries_three_times(self):
        _Handler.fail_first = 2
        dest = os.path.join(self.tmp, "agent.new")
        with mock.patch.object(SU.time, "sleep", lambda *_: None):      # no waiting between attempts
            r = SU.download(self.url(), TOKEN, dest, len(PAYLOAD), SHA)
        self.assertTrue(r["success"], r)
        self.assertEqual(len(_Handler.hits), 3)

    def test_bad_token_fails_after_retries(self):
        dest = os.path.join(self.tmp, "agent.new")
        with mock.patch.object(SU.time, "sleep", lambda *_: None):
            r = SU.download(self.url(), "wrong", dest, len(PAYLOAD), SHA)
        self.assertFalse(r["success"])
        self.assertIn("download failed after 3 attempts", r["error"])
        self.assertFalse(os.path.exists(dest))


class Refusals(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        open(os.path.join(self.tmp, ".env"), "w").write("AGENT_NAME=x\n")
        self.args = {"url": "http://x/", "sha256": SHA, "version": "9.9.9", "size": 1000}
        SU.STATE["in_progress"] = False

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)
        SU.STATE["in_progress"] = False

    def test_source_run_is_refused(self):
        self.assertEqual(SU.check_preconditions(self.args, base=self.tmp, frozen=False, current="9.1.0"),
                         "not an installed binary - update from the package")
        # through the command too: this test process is not frozen
        r = REG.dispatch("agent_update", self.args)
        self.assertFalse(r["success"]); self.assertTrue(r["refused"]); self.assertIn("not an installed binary", r["error"])

    def test_downgrade_needs_allow_downgrade(self):
        a = {**self.args, "version": "9.0.5"}
        self.assertIn("refusing downgrade", SU.check_preconditions(a, base=self.tmp, frozen=True, current="9.1.0"))
        self.assertIsNone(SU.check_preconditions({**a, "allow_downgrade": True}, base=self.tmp, frozen=True, current="9.1.0"))

    def test_same_version_and_missing_fields(self):
        self.assertIn("already on", SU.check_preconditions({**self.args, "version": "9.1.0"}, base=self.tmp, frozen=True, current="9.1.0"))
        self.assertIn("required", SU.check_preconditions({"version": "9.9.9"}, base=self.tmp, frozen=True, current="9.1.0"))

    def test_env_missing(self):
        os.remove(os.path.join(self.tmp, ".env"))
        self.assertIn(".env is missing", SU.check_preconditions(self.args, base=self.tmp, frozen=True, current="9.1.0"))

    def test_disk_space(self):
        free = shutil.disk_usage(self.tmp).free
        a = {**self.args, "size": free}                  # 3× free can never fit
        self.assertIn("not enough free disk space", SU.check_preconditions(a, base=self.tmp, frozen=True, current="9.1.0"))

    def test_in_progress(self):
        SU.STATE["in_progress"] = True
        self.assertEqual(SU.check_preconditions(self.args, base=self.tmp, frozen=True, current="9.1.0"), "another update is in progress")

    def test_version_tuple(self):
        self.assertEqual(SU.version_tuple("9.1.0"), (9, 1, 0))
        self.assertEqual(SU.version_tuple("9.1"), (9, 1, 0))
        self.assertEqual(SU.version_tuple("9.1.2-rc1"), (9, 1, 2))
        self.assertLess(SU.version_tuple("9.1.0"), SU.version_tuple("9.10.0"))


@unittest.skipUnless(LINUX, "the bash helper runs on Linux only")
class LinuxHelper(unittest.TestCase):
    """The helper runs for real: a fake agent binary (bash script that writes the
    health marker when told to), a fake `systemctl` on PATH that re-launches it."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.bindir = os.path.join(self.tmp, "install"); os.makedirs(self.bindir)
        self.upd = os.path.join(self.bindir, "update"); os.makedirs(os.path.join(self.upd, "9.9.9"))
        self.binary = os.path.join(self.bindir, "sentinel-agent")
        with open(self.binary, "w") as fh:
            fh.write("#!/bin/bash\necho old-agent\n")
        os.chmod(self.binary, 0o755)
        self.fakebin = os.path.join(self.tmp, "fakebin"); os.makedirs(self.fakebin)
        self.calls = os.path.join(self.tmp, "systemctl.calls")
        with open(os.path.join(self.fakebin, "systemctl"), "w") as fh:
            fh.write(f"""#!/bin/bash
echo "$@" >> {self.calls}
case "$1" in
  cat) exit 0 ;;
  restart) ( nohup {self.binary} >/dev/null 2>&1 & ) ; exit 0 ;;
esac
exit 0
""")
        os.chmod(os.path.join(self.fakebin, "systemctl"), 0o755)
        self.env = {**os.environ, "PATH": self.fakebin + os.pathsep + os.environ.get("PATH", "")}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _new_binary(self, writes_marker: bool):
        new = os.path.join(self.upd, "9.9.9", "sentinel-agent.new")
        body = "#!/bin/bash\necho new-agent\n"
        if writes_marker:
            body += f"sleep 0.3; echo connected > {self.upd}/ok-9.9.9\n"
        with open(new, "w") as fh:
            fh.write(body)
        os.chmod(new, 0o644)                # the helper must chmod 755 it
        return new

    def _run(self, new, health_wait=5):
        sleeper = subprocess.Popen(["sleep", "30"])
        script = os.path.join(self.upd, "apply.sh")
        with open(script, "w") as fh:
            fh.write(SU.linux_helper(pid=sleeper.pid, binary=self.binary, new_file=new, version="9.9.9", upd=self.upd,
                                     stop_wait=3, health_wait=health_wait))
        os.chmod(script, 0o700)
        sleeper.terminate()                 # the "agent" exits by itself, like the real one
        rc = subprocess.call(["bash", script], env=self.env, timeout=60)
        sleeper.wait()
        return rc, open(os.path.join(self.upd, "apply.log")).read()

    def test_success_installs_keeps_bak_and_restarts_via_systemd(self):
        new = self._new_binary(writes_marker=True)
        rc, log = self._run(new)
        self.assertEqual(rc, 0, log)
        self.assertIn("health marker found", log)
        self.assertIn("new-agent", open(self.binary).read())
        self.assertIn("old-agent", open(self.binary + ".bak").read())
        self.assertTrue(stat.S_IMODE(os.stat(self.binary).st_mode) & 0o111)
        self.assertFalse(os.path.exists(new))
        calls = open(self.calls).read()
        self.assertIn("cat sentinel-agent", calls)
        self.assertIn("restart sentinel-agent", calls)
        self.assertTrue(os.path.exists(os.path.join(self.upd, "ok-9.9.9")))
        self.assertFalse(os.path.exists(os.path.join(self.upd, "failed-9.9.9")))
        m = SU.markers(self.bindir)
        self.assertEqual(m["ok"], "9.9.9"); self.assertIsNone(m["reason"]); self.assertIn("health marker found", m["log"])

    def test_no_health_marker_rolls_back(self):
        new = self._new_binary(writes_marker=False)
        rc, log = self._run(new, health_wait=2)
        self.assertEqual(rc, 1)
        self.assertIn("rolling back", log)
        self.assertIn("old-agent", open(self.binary).read())            # restored
        self.assertTrue(os.path.exists(os.path.join(self.upd, "failed-9.9.9")))
        self.assertIn("did not connect within 2s", open(os.path.join(self.upd, "failed-9.9.9")).read())
        self.assertEqual(open(self.calls).read().count("restart sentinel-agent"), 2)   # install + after rollback
        m = SU.markers(self.bindir)
        self.assertEqual(m["failed"], "9.9.9"); self.assertIn("rolled back", m["reason"])
        # the restored agent rewrites its own ok marker at start: the reason must survive that
        SU.write_health_marker("9.9.8", base=self.bindir)
        m = SU.markers(self.bindir)
        self.assertEqual(m["ok"], "9.9.8"); self.assertEqual(m["failed"], "9.9.9"); self.assertIn("did not connect", m["reason"])

    def test_kills_an_agent_that_does_not_exit(self):
        new = self._new_binary(writes_marker=True)
        stubborn = subprocess.Popen(["sleep", "300"])
        script = os.path.join(self.upd, "apply.sh")
        with open(script, "w") as fh:
            fh.write(SU.linux_helper(pid=stubborn.pid, binary=self.binary, new_file=new, version="9.9.9", upd=self.upd,
                                     stop_wait=2, health_wait=5))
        rc = subprocess.call(["bash", script], env=self.env, timeout=60)
        stubborn.wait()
        self.assertEqual(rc, 0)
        self.assertIn("SIGKILL", open(os.path.join(self.upd, "apply.log")).read())

    def test_without_systemd_the_binary_is_started_the_way_it_ran(self):
        os.remove(os.path.join(self.fakebin, "systemctl"))
        new = self._new_binary(writes_marker=True)
        rc, log = self._run(new)
        self.assertEqual(rc, 0, log)
        self.assertIn("systemd unit sentinel-agent: no", log)
        self.assertIn("new-agent", open(self.binary).read())

    def test_values_are_shell_quoted(self):
        s = SU.linux_helper(pid=1, binary="/opt/it's here/agent", new_file="/tmp/a b.new", version="9.9.9", upd="/tmp/u p",
                            argv=["/opt/it's here/agent", "--flag=x y"])
        self.assertIn("BIN='/opt/it'\"'\"'s here/agent'", s)
        self.assertIn("'--flag=x y'", s)
        subprocess.check_call(["bash", "-n", "-c", s])           # syntax check only

    def test_health_marker_helpers(self):
        self.assertIsNone(SU.write_health_marker("1.2.3", base=self.tmp))       # no update dir: nothing to say
        open(os.path.join(self.upd, "failed-9.9.9"), "w").write("x")
        p = SU.write_health_marker("9.9.9", base=self.bindir)
        self.assertTrue(os.path.exists(p))
        self.assertFalse(os.path.exists(os.path.join(self.upd, "failed-9.9.9")))


class HelperEnvironment(unittest.TestCase):
    def test_pyinstaller_child_variables_are_stripped(self):
        env = {"PATH": "/bin", "_PYI_ARCHIVE_FILE": "/opt/agent", "_PYI_PARENT_PROCESS_LEVEL": "1", "_PYI_APPLICATION_HOME_DIR": "/tmp/_MEIx",
               "_MEIPASS2": "/tmp/_MEIx", "LD_LIBRARY_PATH": "/tmp/_MEIx", "LD_LIBRARY_PATH_ORIG": "/opt/lib", "AGENT_NAME": "x"}
        out = SU.clean_env(env)
        self.assertEqual(out["PATH"], "/bin"); self.assertEqual(out["AGENT_NAME"], "x")
        self.assertFalse(any(k.startswith("_PYI_") or k.startswith("_MEIPASS") for k in out))
        self.assertNotIn("LD_LIBRARY_PATH_ORIG", out)
        # not frozen (this test process): LD_LIBRARY_PATH is left as it is
        self.assertEqual(out["LD_LIBRARY_PATH"], "/tmp/_MEIx")
        old = sys.frozen if hasattr(sys, "frozen") else None
        sys.frozen = True
        try:
            out = SU.clean_env(env)
            self.assertEqual(out["LD_LIBRARY_PATH"], "/opt/lib")               # restored from _ORIG
            e2 = dict(env); del e2["LD_LIBRARY_PATH_ORIG"]
            self.assertNotIn("LD_LIBRARY_PATH", SU.clean_env(e2))               # or dropped
        finally:
            if old is None:
                del sys.frozen
            else:
                sys.frozen = old


class WindowsHelper(unittest.TestCase):
    def test_generated_script_quotes_and_structure(self):
        s = SU.windows_helper(pid=4242, binary=r"C:\sentinel-agent\sentinel-agent.exe", new_file=r"C:\sentinel-agent\update\9.9.9\it's.new",
                              version="9.9.9", upd=r"C:\sentinel-agent\update")
        self.assertIn("$Bin = 'C:\\sentinel-agent\\sentinel-agent.exe'", s)
        self.assertIn("it''s.new", s)                            # single quotes doubled
        self.assertIn("$AgentPid = 4242", s)
        for must in ("Stop-Service -Name $Service", "Start-Service -Name $Service", "Copy-Item -Path $Bin -Destination $Bak",
                     "Move-Item -Path $New -Destination $Bin", "rolling back", "ok-' + $Ver", "failed-' + $Ver", "apply.log"):
            self.assertIn(must, s)
        self.assertIn("$i -le 10", s)                             # locked exe: 10 retries
        self.assertIn("Start-Sleep -Seconds 2", s)                # … every 2 s
        self.assertEqual(s.count("{"), s.count("}"))              # balanced blocks
        self.assertEqual(s.count("("), s.count(")"))
        # no stray Python format braces survived
        self.assertNotIn("{stop_wait}", s); self.assertNotIn("{p(", s)
        self.assertTrue(s.strip().endswith("Done 0"))   # v9.3.4: Done deletes the scheduled task, then exits

    def test_ps_quote(self):
        self.assertEqual(SU._ps_quote("a'b"), "'a''b'")


class Registry(unittest.TestCase):
    def test_commands_registered(self):
        REG.load()
        for c in ("agent_update", "agent_update_status", "active_test"):
            self.assertIn(c, REG.REGISTRY)
        st = REG.dispatch("active_test", {})
        self.assertTrue(st["success"]); self.assertEqual(st["agent_version"], SU.AGENT_VERSION); self.assertIn("status", st)
        r = REG.dispatch("agent_update_status", {})
        self.assertTrue(r["success"]); self.assertFalse(r["frozen"]); self.assertEqual(r["agent_version"], SU.AGENT_VERSION)


if __name__ == "__main__":
    unittest.main()


def test_agent_uninstall_writes_the_script_sent_by_the_server(tmp_path, monkeypatch):
    """v9.3: no saved uninstaller → the script text from the command is written and started (detached)."""
    import collectors.self_update as SU
    monkeypatch.setattr(SU, "uninstaller_path", lambda: None)
    monkeypatch.setattr(SU, "update_dir", lambda base=None: str(tmp_path))
    started = {}

    class P:
        pid = 4321

    def fake_popen(cmd, **kw):
        started["cmd"] = cmd
        return P()
    monkeypatch.setattr(SU.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(SU, "_emit", lambda *a, **k: None)
    monkeypatch.setattr(SU, "run_outside_service_linux", lambda *a, **k: False)
    res = SU.agent_uninstall({"script": "#!/bin/bash\necho bye\n", "keep_config": True})
    assert res["success"] is True and res["pid"] == 4321
    written = tmp_path / ("uninstall.ps1" if SU.sys.platform == "win32" else "uninstall.sh")
    assert written.read_text().startswith("#!/bin/bash") and res["uninstaller"] == str(written)
    assert "--keep-config" in " ".join(started["cmd"])
    monkeypatch.setattr(SU, "uninstaller_path", lambda: None)
    assert SU.agent_uninstall({})["success"] is False
    # v9.3.5: a saved (older) uninstaller exists -> the server's current script is still the one started
    saved = tmp_path / "saved-uninstall.sh"
    saved.write_text("#!/bin/bash\necho old\n")
    monkeypatch.setattr(SU, "uninstaller_path", lambda: str(saved))
    res = SU.agent_uninstall({"script": "#!/bin/bash\necho new\n"})
    assert res["success"] is True and res["uninstaller"] == str(written) and "new" in written.read_text()
    # no script from the server -> the saved one
    res = SU.agent_uninstall({})
    assert res["success"] is True and res["uninstaller"] == str(saved)


def test_windows_helper_runs_outside_the_service_tree(monkeypatch, tmp_path):
    """v9.3.4: on Windows the helper is started by a one-off scheduled task (SYSTEM), not as our child -
    NSSM kills the agent's process tree when the helper stops the service. v9.4.2: registered from XML that
    allows battery power (schtasks /SC ONCE defaults left it 'Queued' on a laptop); /SC ONCE only as fallback."""
    import collectors.self_update as SU
    import xml.etree.ElementTree as ET
    calls, xmls = [], []
    script = str(tmp_path / "apply.ps1")

    class R:
        def __init__(self, rc=0, out=""):
            self.returncode, self.stdout, self.stderr = rc, out, ""

    def runner(cmd, **kw):
        calls.append(cmd)
        if "/XML" in cmd:
            xp = cmd[cmd.index("/XML") + 1]
            raw = open(xp, "rb").read()
            assert raw[:2] == b"\xff\xfe"                       # UTF-16 LE with BOM, as schtasks /XML wants
            xmls.append(raw.decode("utf-16"))
        return R(0)
    assert SU.run_outside_service(script, "GuardLynx-Update-9.4.1", runner=runner) is True
    create, run = calls
    assert create[:3] == ["schtasks.exe", "/Create", "/F"] and "GuardLynx-Update-9.4.1" in create and "/XML" in create
    assert run == ["schtasks.exe", "/Run", "/TN", "GuardLynx-Update-9.4.1"]
    assert not (tmp_path / "GuardLynx-Update-9.4.1.xml").exists()          # removed after registering
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    root = ET.fromstring(xmls[0].split("?>", 1)[1])
    assert root.find("t:Principals/t:Principal/t:UserId", ns).text == "S-1-5-18"
    assert root.find("t:Principals/t:Principal/t:RunLevel", ns).text == "HighestAvailable"
    assert root.find("t:Settings/t:DisallowStartIfOnBatteries", ns).text == "false"
    assert root.find("t:Settings/t:StopIfGoingOnBatteries", ns).text == "false"
    assert root.find("t:Triggers", ns) is None                             # started on demand only
    args = root.find("t:Actions/t:Exec/t:Arguments", ns).text
    assert root.find("t:Actions/t:Exec/t:Command", ns).text == "powershell.exe" and f'-File "{script}"' in args
    assert SU.LAST_TASK_NOTE["text"] == ""
    # XML refused -> schtasks /SC ONCE fallback, noted
    calls.clear()

    def runner2(cmd, **kw):
        calls.append(cmd)
        return R(1) if "/XML" in cmd else R(0)
    assert SU.run_outside_service(script, "n", runner=runner2) is True
    assert "/SC" in calls[1] and "SYSTEM" in calls[1] and "battery" in SU.LAST_TASK_NOTE["text"]
    tr = calls[1][calls[1].index("/TR") + 1]
    assert tr.startswith("powershell.exe") and f'-File "{script}"' in tr and len(tr) < 261
    # schtasks refused entirely -> False (the caller falls back to a detached Popen)
    assert SU.run_outside_service(script, "n", runner=lambda c, **k: R(1)) is False

    def boom(c, **k):
        raise OSError("no schtasks")
    assert SU.run_outside_service(script, "n", runner=boom) is False


def test_task_xml_escapes_paths():
    import collectors.self_update as SU
    import xml.etree.ElementTree as ET
    x = SU.task_xml(r"C:\A&B <x>\apply.ps1")
    root = ET.fromstring(x.split("?>", 1)[1])
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    assert r'"C:\A&B <x>\apply.ps1"' in root.find("t:Actions/t:Exec/t:Arguments", ns).text
    assert all(ord(ch) < 128 for ch in x)


def test_update_fails_cleanly_when_the_scheduled_helper_never_starts(monkeypatch, tmp_path):
    """v9.4.2: Task Scheduler accepted /Run but the helper never ran (9.4.0: 'Queued' on battery) -> the agent
    says so with the task status, deletes the task and keeps running; nothing was replaced."""
    import collectors.self_update as SU
    monkeypatch.setattr(SU.sys, "platform", "win32")
    monkeypatch.setattr(SU, "check_preconditions", lambda a: None)
    monkeypatch.setattr(SU, "bindir", lambda: str(tmp_path))
    monkeypatch.setattr(SU, "binary_path", lambda: str(tmp_path / "sentinel-agent.exe"))
    monkeypatch.setattr(SU, "download", lambda url, tok, dest, size, sha, job_id=None: {"success": True, "bytes": 10})
    monkeypatch.setattr(SU, "launch_helper", lambda script, name=None: 0)
    monkeypatch.setattr(SU, "wait_for_file", lambda path, timeout, **k: False)
    monkeypatch.setattr(SU, "task_status", lambda name, runner=None: "Status: Queued; Power Management: No Start On Batteries")
    deleted = []
    monkeypatch.setattr(SU.subprocess, "run", lambda cmd, **k: deleted.append(cmd))
    monkeypatch.setattr(SU, "_emit", lambda *a, **k: None)
    res = SU.agent_update({"version": "9.4.1", "url": "http://x/y", "sha256": "0" * 64, "token": "t"})
    assert res["success"] is False and "did not start within" in res["error"] and "Queued" in res["error"]
    assert "nothing was changed" in res["error"] and deleted and deleted[0][:2] == ["schtasks.exe", "/Delete"]
    assert SU.STATE["in_progress"] is False
    # the helper starts -> success as before
    monkeypatch.setattr(SU, "wait_for_file", lambda path, timeout, **k: True)
    res = SU.agent_update({"version": "9.4.1", "url": "http://x/y", "sha256": "0" * 64, "token": "t"})
    assert res["success"] is True and res["step"] == "installing"


def test_windows_helper_writes_started_marker_and_lets_the_reply_leave():
    import collectors.self_update as SU
    text = SU.windows_helper(pid=1, binary=r"C:\sentinel-agent\sentinel-agent.exe", new_file=r"C:\x.new",
                             version="9.4.1", upd=r"C:\sentinel-agent\update")
    i_mark, i_sleep, i_stop = text.index("('started-' + $Ver)"), text.index("Start-Sleep -Seconds 5"), text.index("Stop-Service")
    assert i_mark < i_sleep < i_stop


def test_windows_helper_deletes_its_task_on_every_exit():
    import collectors.self_update as SU
    text = SU.windows_helper(pid=1, binary=r"C:\sentinel-agent\window_agent.exe", new_file=r"C:\x.new",
                             version="9.3.4", upd=r"C:\sentinel-agent\update")
    assert "$Task = 'GuardLynx-Update-9.3.4'" in text and "schtasks.exe /Delete /TN $Task" in text
    body = text.split("function Done", 1)[1]
    assert "exit 1" not in body.replace("exit $code", "") and "\nexit 0" not in body
    assert body.count("Done 1") == 3 and "Done 0" in body
    assert all(ord(c) < 128 for c in text)
    assert SU.task_name("Update", "9.3.4 beta/1") == "GuardLynx-Update-9.3.4-beta-1"


def test_linux_helpers_leave_the_service_cgroup():
    """v9.3.5: with systemd the uninstaller / update helper run as a transient unit (systemd-run), not in the
    agent service's cgroup that `systemctl stop sentinel-agent` kills."""
    import collectors.self_update as SU
    calls = []

    class R:
        returncode = 0

    def runner(cmd, **kw):
        calls.append(cmd)
        return R()
    assert SU.run_outside_service_linux(["/bin/bash", "-c", "sleep 8; exec bash /etc/sentinel-agent/uninstall.sh"], "uninstall",
                                        runner=runner, has_systemd=True) is True
    cmd = calls[0]
    assert cmd[0] == "systemd-run" and "--collect" in cmd and cmd[cmd.index("--unit") + 1].startswith("guardlynx-uninstall-")
    assert cmd[-3:] == ["/bin/bash", "-c", "sleep 8; exec bash /etc/sentinel-agent/uninstall.sh"]
    assert SU.run_outside_service_linux(["x"], "update", runner=runner, has_systemd=False) is False

    class Bad:
        returncode = 1
    assert SU.run_outside_service_linux(["x"], "update", runner=lambda c, **k: Bad(), has_systemd=True) is False
