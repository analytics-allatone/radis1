"""Vulnerability inventory collector (v9.3): rpm / dpkg / updateinfo / registry parsers
from the documented output formats, the OS facts (Windows 11 from the build), the
order-independent hash, collect_linux() against fake rpm / dnf / dpkg-query binaries
on PATH, the bounded list and the vuln_scan command.

    cd agent && python -m pytest tests/test_vuln_inventory.py -q
"""
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import vuln_inventory as V          # noqa: E402

# rpm -qa --qf '%{NAME}\t%|EPOCH?{%{EPOCH}}:{0}|\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{VENDOR}\t%{SOURCERPM}\n'
RPM_OUT = (
    "openssl-libs\t1\t3.0.7\t24.el9\tx86_64\tAlmaLinux\topenssl-3.0.7-24.el9.src.rpm\n"
    "bash\t0\t5.1.8\t6.el9_1\tx86_64\tAlmaLinux\tbash-5.1.8-6.el9_1.src.rpm\n"
    "gpg-pubkey\t0\tb86b3716\t61e69f29\t(none)\t(none)\t(none)\n"
    "kernel-uek\t0\t5.15.0\t200.131.27.el8uek\tx86_64\tOracle America\tkernel-uek-5.15.0-200.131.27.el8uek.src.rpm\n"
    "broken line\n"
)

# dpkg-query -W -f '${Package}\t${Version}\t${Architecture}\t${Source}\t${Maintainer}\t${Status}\n'
DPKG_OUT = (
    "libssl3\t3.0.2-0ubuntu1.15\tamd64\topenssl\tUbuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\tinstall ok installed\n"
    "openssl\t3.0.2-0ubuntu1.15\tamd64\t\tUbuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\tinstall ok installed\n"
    "libc6\t2.35-0ubuntu3.6+b1\tamd64\tglibc (2.35-0ubuntu3.6)\tUbuntu Developers\tinstall ok installed\n"
    "oldpkg\t1.0\tall\t\tSomeone\tdeinstall ok config-files\n"
)

# dnf updateinfo list --with-cve (dnf 4) and yum updateinfo list cves (EL7)
DNF_CVES = (
    "Last metadata expiration check: 0:10:00 ago.\n"
    "CVE-2023-0286 Important/Sec. openssl-libs-1:3.0.7-25.el9_3.x86_64\n"
    "CVE-2023-0215 Moderate/Sec.  openssl-libs-1:3.0.7-25.el9_3.x86_64\n"
    "CVE-2023-0286 Important/Sec. openssl-libs-1:3.0.7-25.el9_3.x86_64\n"
    "CVE-2022-4899 Low/Sec.       zstd-1.5.1-2.el9.x86_64\n"
    "CVE-2020-0001 bugfix         foo-1.0-1.el9.noarch\n"
)
YUM_CVES = (
    "Loaded plugins: ulninfo\n"
    " CVE-2023-0286 important/Sec. openssl-libs-1:1.0.2k-26.el7_9.x86_64\n"
    " CVE-2021-3999 moderate/Sec.  glibc-2.17-326.0.5.el7_9.x86_64\n"
    "updateinfo list done\n"
)

REG = [
    {"DisplayName": "Google Chrome", "DisplayVersion": "130.0.6723.70", "Publisher": "Google LLC", "_arch": "x64", "_scope": "machine"},
    {"DisplayName": "7-Zip 23.01 (x64)", "DisplayVersion": "23.01", "Publisher": "Igor Pavlov", "_arch": "x64", "_scope": "machine"},
    {"DisplayName": "Microsoft Visual C++ 2015-2022 Redistributable (x64)", "DisplayVersion": "14.40.33810.0", "Publisher": "Microsoft Corporation",
     "SystemComponent": 1, "_arch": "x64"},
    {"DisplayName": "Security Update for Microsoft Office (KB5002619)", "DisplayVersion": "", "ParentKeyName": "Office16.PROPLUS", "_arch": "x86"},
    {"DisplayName": "Update for Something", "ReleaseType": "Update", "_arch": "x86"},
    {"DisplayName": "KB5034441", "_arch": "x64"},
    {"DisplayName": "", "DisplayVersion": "1.0"},
    {"DisplayName": "Notepad++ (64-bit x64)", "DisplayVersion": "8.6.2", "Publisher": "Notepad++ Team", "_arch": "x64", "_scope": "user"},
    {"DisplayName": "Google Chrome", "DisplayVersion": "130.0.6723.70", "Publisher": "Google LLC", "_arch": "x64", "_scope": "machine"},
]


class Parsers(unittest.TestCase):
    def test_rpm(self):
        items = V.parse_rpm(RPM_OUT)
        self.assertEqual([i["name"] for i in items], ["openssl-libs", "bash", "kernel-uek"])
        o = items[0]
        self.assertEqual((o["epoch"], o["version"], o["release"], o["arch"], o["vendor"], o["source"]),
                         ("1", "3.0.7", "24.el9", "x86_64", "AlmaLinux", "openssl"))
        self.assertNotIn("source", items[1])                              # bash's source rpm is bash
        self.assertEqual(V._srpm_name("kernel-uek-5.15.0-200.131.27.el8uek.src.rpm"), ("kernel-uek", "5.15.0-200.131.27.el8uek"))
        self.assertEqual(V._srpm_name("(none)"), ("", ""))

    def test_dpkg(self):
        items = V.parse_dpkg(DPKG_OUT)
        self.assertEqual([i["name"] for i in items], ["libssl3", "openssl", "libc6"])   # config-files only: skipped
        self.assertEqual(items[0]["source"], "openssl")
        self.assertNotIn("source", items[1])
        self.assertEqual((items[2]["source"], items[2]["source_version"]), ("glibc", "2.35-0ubuntu3.6"))

    def test_updateinfo_dnf_and_yum(self):
        a = V.parse_updateinfo_cves(DNF_CVES)
        self.assertEqual([(x["cve"], x["name"], x["fixed"], x["severity"]) for x in a], [
            ("CVE-2023-0286", "openssl-libs", "1:3.0.7-25.el9_3", "important"),
            ("CVE-2023-0215", "openssl-libs", "1:3.0.7-25.el9_3", "moderate"),
            ("CVE-2022-4899", "zstd", "1.5.1-2.el9", "low")])               # duplicate and bugfix lines dropped
        b = V.parse_updateinfo_cves(YUM_CVES)
        self.assertEqual([(x["cve"], x["name"], x["fixed"]) for x in b],
                         [("CVE-2023-0286", "openssl-libs", "1:1.0.2k-26.el7_9"), ("CVE-2021-3999", "glibc", "2.17-326.0.5.el7_9")])

    def test_split_nevra(self):
        self.assertEqual(V.split_nevra("openssl-libs-1:3.0.7-25.el9_3.x86_64"),
                         {"name": "openssl-libs", "epoch": "1", "version": "3.0.7", "release": "25.el9_3", "arch": "x86_64"})
        self.assertEqual(V.split_nevra("tzdata-2024a-1.el9.noarch")["epoch"], "0")
        self.assertIsNone(V.split_nevra("garbage"))

    def test_registry_programs(self):
        items = V.normalize_programs(REG)
        self.assertEqual([i["name"] for i in items], ["Google Chrome", "7-Zip 23.01 (x64)", "Notepad++ (64-bit x64)"])
        self.assertEqual(items[0], {"name": "Google Chrome", "version": "130.0.6723.70", "arch": "x64", "vendor": "Google LLC"})
        self.assertEqual(items[2]["scope"], "user")

    def test_windows_os_facts(self):
        f = V.windows_os_facts({"ProductName": "Windows 10 Pro", "DisplayVersion": "23H2", "CurrentBuild": "22631", "UBR": 4317,
                                "EditionID": "Professional", "InstallationType": "Client"}, "AMD64")
        self.assertEqual((f["name"], f["generation"], f["build"], f["ubr"], f["arch"]), ("Windows 11 Pro", "11", "22631", 4317, "x64"))
        s = V.windows_os_facts({"ProductName": "Windows Server 2022 Standard", "CurrentBuild": "20348", "UBR": 2700,
                                "InstallationType": "Server", "ReleaseId": "2009"}, "AMD64")
        self.assertEqual((s["name"], s["generation"], s["display_version"]), ("Windows Server 2022 Standard", None, "2009"))
        self.assertIsNone(V.windows_os_facts({}, "x86")["build"])

    def test_hash_is_order_independent(self):
        a = [{"name": "a", "version": "1"}, {"name": "b", "version": "2"}]
        self.assertEqual(V.items_hash(a), V.items_hash(list(reversed(a))))
        self.assertNotEqual(V.items_hash(a), V.items_hash(a + [{"name": "c", "version": "3"}]))
        self.assertNotEqual(V.items_hash(a), V.items_hash(a, [{"cve": "CVE-2024-0001"}]))

    def test_runtime_strings_are_ascii(self):
        src = open(V.__file__, encoding="utf-8").read()
        for line in src.splitlines():
            s = line.strip()
            if s.startswith("print(") or "errors[" in s and "=" in s:
                self.assertTrue(all(ord(c) < 128 for c in s), s)


def _fake_bin(d, name, body):
    p = os.path.join(d, name)
    with open(p, "w") as fh:
        fh.write("#!/bin/sh\n" + body)
    os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)


@unittest.skipIf(sys.platform == "win32", "fake binaries are POSIX shell scripts")
class CollectLinux(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        with open(os.path.join(self.d, "rpm.out"), "w") as fh:
            fh.write(RPM_OUT)
        with open(os.path.join(self.d, "dnf.out"), "w") as fh:
            fh.write(DNF_CVES)

    def _env(self):
        return mock.patch.dict(os.environ, {"PATH": self.d})

    def test_rpm_and_dnf(self):
        _fake_bin(self.d, "rpm", f'/bin/cat "{self.d}/rpm.out"\n')
        _fake_bin(self.d, "dnf", f'echo "$@" > "{self.d}/dnf.args"; /bin/cat "{self.d}/dnf.out"\n')
        with self._env(), mock.patch.object(V, "_read", side_effect=lambda p: 'ID="almalinux"\nVERSION_ID="9.3"\nPRETTY_NAME="AlmaLinux 9.3"\n' if p == "/etc/os-release" else ""):
            d = V.collect_linux()
        self.assertEqual(d["pkg_format"], "rpm")
        self.assertEqual((d["os"]["id"], d["os"]["version_id"]), ("almalinux", "9.3"))
        self.assertEqual(len(d["items"]), 3)
        self.assertEqual(len(d["advisories"]), 3)
        self.assertEqual(open(os.path.join(self.d, "dnf.args")).read().split(), ["-C", "-q", "updateinfo", "list", "--with-cve"])  # cache only
        self.assertEqual(d["errors"], {})

    def test_yum_without_cache_reports_error(self):
        _fake_bin(self.d, "rpm", f'/bin/cat "{self.d}/rpm.out"\n')
        _fake_bin(self.d, "yum", 'echo "Error: Cache-only enabled but no cache for base" >&2; exit 1\n')
        with self._env(), mock.patch.object(V, "_read", return_value='ID="ol"\nVERSION_ID="7.9"\n'):
            d = V.collect_linux()
        self.assertEqual(d["advisories"], [])
        self.assertIn("yum makecache", d["errors"]["advisories"])

    def test_dpkg(self):
        with open(os.path.join(self.d, "dpkg.out"), "w") as fh:
            fh.write(DPKG_OUT)
        _fake_bin(self.d, "dpkg-query", f'/bin/cat "{self.d}/dpkg.out"\n')
        with self._env(), mock.patch.object(V, "_read", return_value='ID=ubuntu\nVERSION_ID="22.04"\nVERSION="22.04.4 LTS (Jammy Jellyfish)"\n'):
            d = V.collect_linux()
        self.assertEqual(d["pkg_format"], "dpkg")
        self.assertEqual(len(d["items"]), 3)
        self.assertIn("LTS", d["os"]["version"])

    def test_nothing_found(self):
        with self._env(), mock.patch.object(V, "_read", return_value=""):
            d = V.collect_linux()
        self.assertIn("neither rpm nor dpkg-query", d["errors"]["packages"])


class Command(unittest.TestCase):
    def test_scan_without_instance(self):
        V._INSTANCE = None
        self.assertFalse(V.scan_now({})["success"])

    def test_scan_sends_one_event_bounded(self):
        sent = []
        many = [{"name": f"p{i}", "version": "1", "arch": "x86_64"} for i in range(V.MAX_ITEMS + 5)]
        with mock.patch.object(V, "collect_linux", return_value={"os": {"family": "linux"}, "items": many, "advisories": [], "errors": {}}), \
                mock.patch.object(V.sys, "platform", "linux"):
            V.create(lambda ev, mi: sent.append(ev), {"agent_name": "a1"})
            r = V.scan_now({})
        self.assertTrue(r["success"])
        self.assertEqual(r["item_count"], V.MAX_ITEMS + 5)
        self.assertEqual(len(sent), 1)
        inv = sent[0]["inventory"]
        self.assertEqual(sent[0]["category"], "vuln_inventory")
        self.assertEqual((len(inv["items"]), inv["truncated"], inv["part"], inv["parts"]), (V.MAX_ITEMS, 5, 1, 1))
        self.assertEqual(inv["items"][0], ["p0", "1", "x86_64"])            # rows under `fields`, trailing nulls dropped
        self.assertEqual(len(inv["items_hash"]), 64)

    def test_encode_splits_large_inventories_below_the_producer_limit(self):
        import json
        items = [{"name": f"package-number-{i}", "version": "1.2.3", "arch": "x86_64", "vendor": f"Vendor {i % 3}",
                  "epoch": "0", "release": "1.el9", "source": f"src-{i}"} for i in range(6000)]
        adv = [{"cve": f"CVE-2024-{i:05d}", "severity": "important", "name": f"package-number-{i}", "fixed": "1.2.4-1.el9", "arch": "x86_64"}
               for i in range(3000)]
        data = {"items": items, "advisories": adv, "items_hash": "f" * 64, "os": {"family": "linux"}}
        parts = V.encode(data, part_bytes=200_000)
        self.assertGreater(len(parts), 1)
        self.assertTrue(all(len(json.dumps(p)) < 900_000 for p in parts))
        self.assertEqual({p["parts"] for p in parts}, {len(parts)})
        self.assertEqual(len({p["scan_id"] for p in parts}), 1)
        self.assertEqual(sum(len(p["items"]) for p in parts), 6000)
        self.assertEqual(sum(len(p["advisories"]) for p in parts), 3000)
        self.assertEqual(parts[0]["vendors"], ["Vendor 0", "Vendor 1", "Vendor 2"])
        self.assertEqual(parts[0]["items"][1][3], 1)                           # vendor as an index
        self.assertNotIn("vendors", parts[1])                                  # the head travels once

    def test_registered_in_command_registry(self):
        from utils import commands
        self.assertIn("collectors.vuln_inventory", commands.EXTRA_COMMAND_MODULES)
        import importlib
        importlib.reload(V)
        self.assertIs(commands.REGISTRY.get("vuln_scan"), V.scan_now)


if __name__ == "__main__":
    unittest.main()
