"""Patch inventory collector (v9.1): Windows / Linux parsers from documented
output formats, bounded item list, unknown handling, the patch_scan command,
and the v9.1 OS-benchmark facts the posture collector adds.

    cd agent && python -m pytest tests/test_patch_collector.py -q
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import patch_collector as PC          # noqa: E402
from collectors import posture as P                   # noqa: E402

WIN_RAW = {
    "errors": {},
    "os": {"caption": "Microsoft Windows 11 Pro", "version": "10.0.26100", "build": "26100", "ubr": 4652, "display_version": "24H2"},
    "hotfixes": [{"id": "KB5062553", "description": "Security Update", "installed_on": "2026-10-10T00:00:00Z"},
                 {"id": "KB5041065", "description": "Update", "installed_on": "2026-08-01T00:00:00Z"}],
    "history": [
        {"title": "2026-10 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5062553)",
         "date": "2026-10-10T03:00:00Z", "result": 2, "kb": "KB5062553", "categories": ["Security Updates", "Windows 11"]},
        {"title": "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.431.0.0)",
         "date": "2026-10-12T03:00:00Z", "result": 2, "kb": "KB2267602", "categories": ["Definition Updates"]},
        {"title": "2026-09 .NET Framework update (KB5055555)", "date": "2026-09-14T03:00:00Z", "result": 4, "kb": "KB5055555", "categories": ["Updates"]},
    ],
    "pending": [
        {"title": "2026-11 Cumulative Update for Windows 11 Version 24H2 (KB5070000)", "kb": "KB5070000", "severity": "Critical",
         "categories": ["Security Updates"], "category_ids": ["0fa1201d-4330-4fa8-8ae9-b877473b6441"], "downloaded": False,
         "mandatory": False, "reboot_required": False, "released": "2026-10-28T17:00:00Z"},
        {"title": "Intel - Display - 31.0.101.5592", "kb": None, "severity": "", "categories": ["Drivers"],
         "category_ids": ["ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0"], "downloaded": False, "mandatory": False, "reboot_required": True, "released": "2026-06-01T00:00:00Z"},
    ],
    "pending_source": "Microsoft.Update.Searcher (online)",
    "reboot": {"cbs": False, "wu": True, "file_rename": False},
    "defender": {"signature_version": "1.431.0.0", "signature_updated": "2026-10-12T03:00:00Z", "signature_age_days": 1, "engine_version": "1.1.25080.5", "enabled": True},
}


class WindowsNormalize(unittest.TestCase):
    def test_counts_lists_and_reboot(self):
        d = PC.normalize_windows(WIN_RAW)
        self.assertEqual(d["os"]["build"], "26100.4652")
        self.assertEqual(d["os"]["version"], "24H2")
        # history: 2 successes (one is the Defender definition), 1 failed; hotfix KB5041065 adds one more
        self.assertEqual(d["installed_count"], 3)
        self.assertEqual(d["failed_installs"], 1)
        self.assertEqual(d["pending_total"], 2)
        self.assertEqual(d["pending_security"], 1)
        self.assertEqual(d["pending_critical"], 1)
        self.assertTrue(d["reboot_pending"])
        self.assertEqual(d["reboot_detail"], "wu")
        self.assertEqual(d["last_install_at"], "2026-10-12T03:00:00Z")
        self.assertEqual(d["defender"]["signature_version"], "1.431.0.0")
        kinds = [i["kind"] for i in d["items"]]
        self.assertEqual(kinds[:2], ["pending", "pending"])                 # pending first
        self.assertEqual(d["items"][0]["id"], "KB5070000")                   # critical security first
        self.assertEqual(d["items"][1]["severity"], "driver")
        installed = [i for i in d["items"] if i["kind"] == "installed"]
        self.assertEqual(installed[0]["id"], "KB2267602")                    # newest first
        self.assertEqual([i["source"] for i in installed if i["id"] == "KB5041065"], ["Get-HotFix"])
        # the KB5062553 history row wins over the hotfix row of the same KB
        self.assertEqual(sum(1 for i in installed if i["id"] == "KB5062553"), 1)
        self.assertEqual([i for i in installed if i["id"] == "KB5062553"][0]["severity"], "security")

    def test_unknown_when_a_source_failed(self):
        raw = {"errors": {"pending": "Exception from HRESULT: 0x80240438", "reboot": "denied"}, "os": WIN_RAW["os"],
               "hotfixes": WIN_RAW["hotfixes"], "history": None}
        d = PC.normalize_windows(raw)
        self.assertIsNone(d["pending_total"])
        self.assertIsNone(d["pending_security"])
        self.assertIsNone(d["reboot_pending"])
        self.assertEqual(d["reboot_detail"], "denied")
        self.assertEqual(d["installed_count"], 2)
        self.assertEqual(d["errors"]["pending"], "Exception from HRESULT: 0x80240438")

    def test_items_bounded(self):
        raw = {"os": WIN_RAW["os"], "hotfixes": [{"id": f"KB{100000 + i}", "description": "Update", "installed_on": f"2026-01-{(i % 28) + 1:02d}T00:00:00Z"}
                                                 for i in range(2300)], "pending": [], "history": []}
        d = PC.normalize_windows(raw)
        self.assertEqual(len(d["items"]), PC.MAX_ITEMS)
        self.assertEqual(d["items_truncated"], 300)
        self.assertEqual(d["installed_count"], 2300)


RPM_OUT = "openssl\t1:3.0.7-27.el9\tx86_64\t1760000000\nkernel\t5.14.0-503.14.1.el9_5\tx86_64\t1761000000\nbash\t5.1.8-9.el9\tx86_64\t1700000000\n"
DNF_CHECK = """Last metadata expiration check: 0:12:01 ago on Tue 03 Nov 2026 10:00:00 AM UTC.

openssl.x86_64                  1:3.0.7-28.el9_5         rhel-9-appstream-rpms
kernel.x86_64                   5.14.0-503.16.1.el9_5    rhel-9-baseos-rpms
vim-minimal.x86_64              2:8.2.2637-21.el9        rhel-9-baseos-rpms
Obsoleting Packages
foo.x86_64                      1.0-1                    repo
    foo.x86_64                  0.9-1                    @System
"""
DNF_SEC = """Updates Information Summary: available
RHSA-2026:1234 Important/Sec. openssl-1:3.0.7-28.el9_5.x86_64
RHSA-2026:2222 Moderate/Sec.  kernel-5.14.0-503.16.1.el9_5.x86_64
RHBA-2026:3333 bugfix         vim-minimal-2:8.2.2637-21.el9.x86_64
"""
APT_SIM = """Reading package lists...
Inst libssl3 [3.0.2-0ubuntu1.15] (3.0.2-0ubuntu1.18 Ubuntu:22.04/jammy-security [amd64])
Inst vim [2:8.2.3995-1ubuntu2.15] (2:8.2.3995-1ubuntu2.17 Ubuntu:22.04/jammy-updates [amd64])
Conf libssl3 (3.0.2-0ubuntu1.18 Ubuntu:22.04/jammy-security [amd64])
"""
DPKG_LOG = """2026-10-20 09:12:33 install libssl3:amd64 <none> 3.0.2-0ubuntu1.15
2026-10-21 10:00:00 upgrade vim:amd64 2:8.2.3995-1ubuntu2.14 2:8.2.3995-1ubuntu2.15
2026-10-21 10:00:01 status installed vim:amd64 2:8.2.3995-1ubuntu2.15
"""


class LinuxParsers(unittest.TestCase):
    def test_rpm_installed(self):
        rows = PC.parse_rpm_installed(RPM_OUT)
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[1]["id"], "kernel")
        self.assertTrue(rows[1]["date"].startswith("2025-10-20"))

    def test_dnf_check_update_and_security(self):
        pend = PC.parse_dnf_check_update(DNF_CHECK)
        self.assertEqual([p["id"] for p in pend], ["openssl", "kernel", "vim-minimal"])
        self.assertEqual(pend[0]["arch"], "x86_64")
        sec = PC.parse_dnf_updateinfo_security(DNF_SEC)
        self.assertEqual(sec["openssl"]["severity"], "critical")
        self.assertEqual(sec["openssl"]["advisory"], "RHSA-2026:1234")
        self.assertEqual(sec["kernel"]["severity"], "security")
        self.assertNotIn("vim-minimal", sec)

    def test_apt_simulate(self):
        pend = PC.parse_apt_simulate(APT_SIM)
        self.assertEqual(len(pend), 2)
        self.assertEqual(pend[0]["severity"], "security")
        self.assertEqual(pend[1]["severity"], "other")
        self.assertEqual(pend[0]["version"], "3.0.2-0ubuntu1.18")

    def test_dpkg_log_dates(self):
        d = PC.parse_dpkg_log([DPKG_LOG])
        self.assertEqual(d["vim"], "2026-10-21T10:00:00+00:00")
        rows = PC.parse_dpkg_query("vim\t2:8.2.3995-1ubuntu2.15\tamd64\nnano\t6.2-1\tamd64\n", d)
        self.assertEqual(rows[0]["date"], "2026-10-21T10:00:00+00:00")
        self.assertIsNone(rows[1]["date"])

    def test_collect_linux_never_raises(self):
        if sys.platform == "win32":
            self.skipTest("linux only")
        d = PC.collect()
        self.assertEqual(d["schema"], 1)
        self.assertEqual(d["os_family"], "linux")
        self.assertIn("items", d)
        self.assertLessEqual(len(d["items"]), PC.MAX_ITEMS)
        self.assertIn("kernel_running", d)


class Command(unittest.TestCase):
    def test_patch_scan_registered_and_reports(self):
        from utils import commands
        commands.load()
        self.assertIn("patch_scan", commands.REGISTRY)
        PC._INSTANCE = None
        self.assertFalse(commands.dispatch("patch_scan", {})["success"])
        sent = []
        PC._INSTANCE = PC.PatchCollector(lambda ev, mi: sent.append(ev), {"agent_name": "x"})
        real = PC.collect
        PC.collect = lambda: {"os_family": "linux", "items": [], "installed_count": 1, "pending_total": 0, "errors": {}, "scanned_at": "t"}
        try:
            r = commands.dispatch("patch_scan", {})
        finally:
            PC.collect = real
        self.assertTrue(r["success"])
        self.assertEqual(sent[0]["category"], "patch_inventory")
        self.assertEqual(sent[0]["patch"]["installed_count"], 1)


class BenchFacts(unittest.TestCase):
    def test_windows_bench_normalize(self):
        raw = {"errors": {"auditpol": "access denied"},
               "uac": {"enable_lua": 1, "consent_admin": 5, "secure_desktop": 1},
               "auto_update": {"policy_no_auto_update": 0, "policy_au_options": 4, "service_start": "Manual", "service_status": "Running"},
               "name_resolution": {"llmnr_policy": 0, "netbios_interfaces": [{"name": "Tcpip_{A}", "option": 2}, {"name": "Tcpip_{B}", "option": 0}]},
               "powershell_logging": {"script_block": 1, "module": None, "transcription": 0}}
        b = P.normalize_windows_bench(raw)
        self.assertTrue(b["uac"]["enabled"])
        self.assertTrue(b["auto_update"]["enabled"])
        self.assertTrue(b["name_resolution"]["llmnr_disabled"])
        self.assertFalse(b["name_resolution"]["netbios_disabled_all"])
        self.assertEqual(b["name_resolution"]["netbios_enabled_count"], 1)
        self.assertTrue(b["powershell_logging"]["script_block"])
        self.assertFalse(b["powershell_logging"]["module"])
        self.assertNotIn("audit_policy", b)
        self.assertEqual(b["errors"]["auditpol"], "access denied")

    def test_auditpol_parse(self):
        txt = ("System audit policy\nCategory/Subcategory                      Setting\nLogon/Logoff\n"
               "  Logon                                   Success and Failure\n  Logoff                                  Success\n"
               "Account Logon\n  Credential Validation                   No Auditing\n")
        a = P.parse_auditpol(txt)
        self.assertEqual(a["Logon"], "Success and Failure")
        self.assertEqual(a["Credential Validation"], "No Auditing")

    def test_ss_listen_parse(self):
        txt = ('tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=900,fd=3))\n'
               'tcp   LISTEN 0      128        127.0.0.1:5432      0.0.0.0:*    users:(("postgres",pid=1,fd=5))\n'
               'udp   UNCONN 0      0            0.0.0.0:69        0.0.0.0:*\n'
               'tcp   LISTEN 0      511             [::]:23           [::]:*\n')
        rows = P.parse_ss_listen(txt)
        self.assertEqual([(r["proto"], r["port"], r["process"]) for r in rows],
                         [("tcp", 22, "sshd"), ("tcp", 5432, "postgres"), ("udp", 69, None), ("tcp", 23, None)])

    def test_linux_bench_runs(self):
        if sys.platform == "win32":
            self.skipTest("linux only")
        b = P.linux_bench()
        for k in ("sudo_nopasswd", "path_writable", "unattended_upgrades", "core_dumps", "umask", "apparmor", "listening"):
            self.assertTrue(k in b or k in b["errors"], k)


if __name__ == "__main__":
    unittest.main()
