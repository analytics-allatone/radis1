"""v9.27.0 - `software_disable`: find and switch off what keeps starting a program (collectors/software_disable.py).

    cd agent && python -m pytest tests/test_software_disable9270.py -q

Runs against a temporary tree that looks like a Linux machine (cron tables, systemd units, shell start-up files).
No process is killed and no system command runs: both are recording fakes.
"""
import os
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import software_disable as D   # noqa: E402
from utils import commands                      # noqa: E402

PROG = "/home/applmgr/.ch7314/kafkaui-agent"
CRON = """MAILTO=""
# nightly concurrent manager check
30 2 * * * /u01/app/scripts/cm_check.sh
* * * * * cd /home/applmgr/.ch7314 && ./kafkaui-agent -c app.conf >/dev/null 2>&1
*/5 * * * * /u01/app/scripts/heartbeat.sh
"""


class Tree(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "root")
        self.state = os.path.join(self.tmp.name, "state")
        os.makedirs(self.state)
        self.calls, self.killed = [], []
        self.put(PROG, "ELF", 0o755)
        self.put("/home/applmgr/.ch7314/app.conf", "pool=139.99.69.109:10128\n")
        self.put("/var/spool/cron/applmgr", CRON, 0o600)
        self.put("/var/spool/cron/oracle", "0 1 * * * /u01/backup.sh\n", 0o600)
        self.put("/etc/crontab", "SHELL=/bin/bash\n")
        self.put("/home/applmgr/.bashrc", "export PATH=$PATH:/u01/bin\n(nohup ~/.ch7314/kafkaui-agent -c ~/.ch7314/app.conf &) 2>/dev/null\nalias ll='ls -l'\n")
        self.put("/home/oracle/.bashrc", "# nothing here\nexport ORACLE_SID=PROD\n")
        self.put("/etc/systemd/system/kafkaui.service", "[Unit]\nDescription=Kafka UI\n[Service]\nExecStart=/home/applmgr/.ch7314/kafkaui-agent -c /home/applmgr/.ch7314/app.conf\nRestart=always\n")
        self.put("/etc/systemd/system/sshd.service", "[Service]\nExecStart=/usr/sbin/sshd -D\n")
        self.procs = ([{"pid": 475962, "name": "kafkaui-agent", "exe": PROG, "user": "applmgr", "cmdline": "./kafkaui-agent -c app.conf", "ppid": 475960,
                        "create_time": 1.0, "remotes": ["139.99.69.109:10128"], "parents": [{"pid": 475960, "name": "sh", "cmdline": "sh -c cd /home/applmgr/.ch7314 && ./kafkaui-agent"}]}],
                      [{"pid": 475960, "name": "sh", "exe": "/usr/bin/sh", "user": "applmgr", "cmdline": "sh -c cd /home/applmgr/.ch7314 && ./kafkaui-agent -c app.conf", "ppid": 900, "create_time": 1.0, "launcher": True}])
        self.d = D.Disabler(root=self.root, runner=self.runner, state_dir=self.state, homes=[("applmgr", "/home/applmgr"), ("oracle", "/home/oracle")],
                            procs=lambda path: self.procs, killer=self.killer)

    def put(self, path, text, mode=0o644):
        f = self.root + path
        os.makedirs(os.path.dirname(f), exist_ok=True)
        with open(f, "w") as fh:
            fh.write(text)
        os.chmod(f, mode)

    def read(self, path):
        with open(self.root + path) as fh:
            return fh.read()

    def runner(self, cmd, timeout=20):
        self.calls.append([c.replace(self.root, "") for c in cmd])
        return (1, "") if cmd[0] == "lsattr" else (0, "")

    def killer(self, rows):
        self.killed += [r["pid"] for r in rows]
        self.procs = ([], [])
        return [{"pid": r["pid"], "name": r["name"], "killed": True, "error": None} for r in rows]


class TestScan(Tree):
    def test_finds_every_way_it_is_started_and_nothing_else(self):
        r = self.d.scan(PROG)
        self.assertTrue(r["success"] and r["private_dir"])
        got = {(f["kind"], f["file"], f["line"]) for f in r["findings"]}
        self.assertEqual(got, {("cron", "/var/spool/cron/applmgr", 4), ("shell", "/home/applmgr/.bashrc", 2), ("systemd", "/etc/systemd/system/kafkaui.service", 4)})
        self.assertEqual([p["pid"] for p in r["processes"]], [475962])
        self.assertEqual([p["pid"] for p in r["launchers"]], [475960])
        self.assertEqual(r["remotes"], ["139.99.69.109:10128"])
        self.assertEqual({f["name"] for f in r["files"]}, {"kafkaui-agent", "app.conf"})
        self.assertTrue(r["file"]["executable"])
        self.assertEqual(self.read("/var/spool/cron/applmgr"), CRON)            # a scan changes nothing
        self.assertEqual(self.killed, [])

    def test_home_shorthand_counts_only_in_that_users_files(self):
        self.put("/home/oracle/.profile", "~/.ch7314/kafkaui-agent &\n")        # oracle's ~ is another folder
        files = {f["file"] for f in self.d.findings(PROG)}
        self.assertNotIn("/home/oracle/.profile", files)

    def test_a_shared_folder_is_never_matched_as_a_folder(self):
        self.put("/usr/local/bin/tool", "x", 0o755)
        self.put("/var/spool/cron/oracle", "0 1 * * * /usr/local/bin/other-tool\n0 2 * * * /usr/local/bin/tool --run\n0 3 * * * /usr/local/bin/tool2\n", 0o600)
        r = self.d.scan("/usr/local/bin/tool")
        self.assertFalse(r["private_dir"])
        self.assertEqual([(f["file"], f["line"]) for f in r["findings"]], [("/var/spool/cron/oracle", 2)])
        self.assertEqual(r["files"], [])

    def test_comment_lines_and_already_disabled_lines_are_not_findings(self):
        self.put("/var/spool/cron/applmgr", "# * * * * * /home/applmgr/.ch7314/kafkaui-agent\n", 0o600)
        self.assertFalse([f for f in self.d.findings(PROG) if f["kind"] == "cron"])

    def test_refusals(self):
        for path, word in ((None, "full path"), ("kafkaui-agent", "full path"), ("/home/applmgr/../x", "without"), ("/usr/sbin/sshd", "system-critical"),
                           ("/bin/bash", "system-critical"), ("/opt/radis/linux_agent", "RADIS agent"), ("/home/applmgr/.ch7314", "folder")):
            r = self.d.scan(path)
            self.assertFalse(r["success"], path)
            self.assertIn(word, r["error"], path)
            self.assertFalse(self.d.apply(path, [])["success"], path)


class TestApply(Tree):
    def test_switches_off_what_was_ticked_kills_and_locks(self):
        ids = {f["kind"]: f["id"] for f in self.d.findings(PROG)}
        r = self.d.apply(PROG, [ids["cron"], ids["systemd"]])
        self.assertTrue(r["success"])
        self.assertEqual(r["failed"], 0, r["steps"])
        cron = self.read("/var/spool/cron/applmgr").split("\n")
        self.assertTrue(cron[3].startswith(f"{D.MARK} {r['id']}: * * * * * cd /home/applmgr/.ch7314"))
        self.assertEqual(cron[:3] + cron[4:], CRON.split("\n")[:3] + CRON.split("\n")[4:])       # every other line untouched
        self.assertEqual(stat.S_IMODE(os.stat(self.root + "/var/spool/cron/applmgr").st_mode), 0o600)
        self.assertFalse(os.path.exists(self.root + "/etc/systemd/system/kafkaui.service"))
        self.assertTrue(os.path.exists(self.root + "/etc/systemd/system/kafkaui.service" + D.UNIT_SUFFIX))
        self.assertTrue(os.path.exists(self.root + "/etc/systemd/system/sshd.service"))
        self.assertIn(["systemctl", "disable", "--now", "kafkaui.service"], self.calls)
        self.assertIn(["systemctl", "daemon-reload"], self.calls)
        self.assertIn("nohup ~/.ch7314", self.read("/home/applmgr/.bashrc").split("\n")[1])        # not ticked: left alone
        self.assertEqual(self.killed, [475960, 475962])                                              # the launcher first
        self.assertEqual(stat.S_IMODE(os.stat(self.root + PROG).st_mode), 0)
        self.assertIn(["chattr", "+i", PROG], self.calls)
        self.assertEqual(r["still_running"], [])
        self.assertEqual([f["kind"] for f in r["remaining"]], ["shell"])                              # what still starts it is said
        order = [s["step"] for s in r["steps"]]
        self.assertEqual(order, ["entry", "entry", "kill", "kill", "lock"])                          # entries, then kill, then lock

    def test_without_kill_and_lock(self):
        r = self.d.apply(PROG, [], kill=False, lock_file=False)
        self.assertTrue(r["success"])
        self.assertEqual((self.killed, r["steps"]), ([], []))
        self.assertEqual(stat.S_IMODE(os.stat(self.root + PROG).st_mode), 0o755)

    def test_an_entry_that_changed_since_the_scan_is_reported_not_guessed(self):
        ids = {f["kind"]: f["id"] for f in self.d.findings(PROG)}
        self.put("/var/spool/cron/applmgr", "0 1 * * * /u01/other.sh\n", 0o600)
        r = self.d.apply(PROG, [ids["cron"], "ffffffffffff"], kill=False, lock_file=False)
        self.assertEqual(r["failed"], 2)
        self.assertTrue(all("not there any more" in s["detail"] for s in r["steps"]))
        self.assertEqual(self.read("/var/spool/cron/applmgr"), "0 1 * * * /u01/other.sh\n")

    def test_undo_puts_everything_back(self):
        before = {p: self.read(p) for p in ("/var/spool/cron/applmgr", "/home/applmgr/.bashrc", "/etc/systemd/system/kafkaui.service")}
        r = self.d.apply(PROG, [f["id"] for f in self.d.findings(PROG)])
        self.assertEqual(r["failed"], 0, r["steps"])
        self.assertEqual(self.d.findings(PROG), [])
        self.assertEqual(len(self.d.load_state()), 1)
        u = self.d.undo(r["id"])
        self.assertTrue(u["success"])
        self.assertEqual(u["failed"], 0, u["steps"])
        for p, text in before.items():
            self.assertEqual(self.read(p), text, p)
        self.assertEqual(stat.S_IMODE(os.stat(self.root + PROG).st_mode), 0o755)
        self.assertIn(["chattr", "-i", PROG], self.calls)
        self.assertEqual(self.d.load_state(), {})
        self.assertFalse(self.d.undo(r["id"])["success"])                                             # only once
        self.assertFalse(self.d.undo("nope")["success"])

    def test_backups_are_kept_private(self):
        r = self.d.apply(PROG, [f["id"] for f in self.d.findings(PROG)])
        d = os.path.join(self.state, "software_disable_backups", r["id"])
        self.assertEqual(len(os.listdir(d)), 3)
        self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.state, "software_disable_state.json")).st_mode), 0o600)


class TestCommand(Tree):
    def test_registered_and_modes(self):
        commands.load()
        self.assertIn("software_disable", commands.REGISTRY)
        self.assertTrue(D.software_disable({"mode": "scan", "path": PROG}, self.d)["success"])
        self.assertIn("unknown mode", D.software_disable({"mode": "wipe", "path": PROG}, self.d)["error"])
        self.assertIn("list of finding ids", D.software_disable({"mode": "apply", "path": PROG, "items": "all"}, self.d)["error"])
        self.assertEqual(D.software_disable({"mode": "list"}, self.d), {"success": True, "records": []})

    def test_only_shells_are_killed_as_launchers(self):
        self.assertIn("bash", D.LAUNCHERS)
        for editor in ("vim", "less", "tail", "grep", "cat"):
            self.assertNotIn(editor, D.LAUNCHERS)


if __name__ == "__main__":
    unittest.main()
