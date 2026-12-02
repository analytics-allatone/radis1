"""Desktop inventory commands (v9.3): process_list on this machine, software_list parsers and the
Windows registry walk against a fake winreg, registry dispatch, ASCII-only errors.

    cd agent && python -m pytest tests/test_desktop_inventory.py -q
"""
import os
import socket
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest  # noqa: E402

from collectors import desktop_inventory as DI     # noqa: E402
from utils import commands                         # noqa: E402


def test_process_list_sees_this_process_and_its_listening_socket():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    port = s.getsockname()[1]
    try:
        res = DI.process_list({"sample": 0.1}, own={os.getpid()}, sleep=lambda _x: None)
    finally:
        s.close()
    assert res["success"] and res["os"] == "linux"
    me = [p for p in res["processes"] if p["pid"] == os.getpid()]
    assert me and me[0]["agent"] is True and me[0]["create_time"] and me[0]["started_at"]
    assert me[0]["memory_rss_mb"] and me[0]["name"]
    if "connections" not in res["errors"]:          # a non-root sandbox may not read the socket table
        assert {"ip": "127.0.0.1", "port": port, "transport": "tcp"} in me[0]["listening"]
    assert isinstance(res["users"], list)
    assert len(res["processes"]) > 1


def test_dispatch_through_the_registry():
    commands.load()
    assert "process_list" in commands.REGISTRY and "software_list" in commands.REGISTRY
    out = commands.dispatch("process_list", {"sample": 0})
    assert out["success"] and out["processes"]


class FakeReg:
    """Just enough of winreg: keys are dict paths, values are dicts."""
    HKEY_LOCAL_MACHINE, HKEY_USERS = "HKLM", "HKU"
    KEY_READ, KEY_WOW64_64KEY, KEY_WOW64_32KEY = 0x20019, 0x100, 0x200

    def __init__(self, tree):
        self.tree = tree           # {(root, view, path): {subkey: {value: data}}}

    def OpenKey(self, root, path, reserved=0, access=0):
        if isinstance(root, tuple):                  # a subkey of an opened key
            parent, sub = root, path
            return ("sub", parent, sub)
        view = 64 if access & self.KEY_WOW64_64KEY else 32 if access & self.KEY_WOW64_32KEY else 0
        if (root, view, path) not in self.tree and (root, 0, path) not in self.tree:
            raise FileNotFoundError(path)
        return (root, view if (root, view, path) in self.tree else 0, path)

    def _children(self, key):
        return self.tree[key]

    def QueryInfoKey(self, key):
        return (len(self._children(key)), 0, 0)

    def EnumKey(self, key, i):
        return sorted(self._children(key))[i]

    def QueryValueEx(self, key, name):
        _, parent, sub = key
        vals = self.tree[parent][sub]
        if name not in vals:
            raise FileNotFoundError(name)
        return vals[name], 1

    def CloseKey(self, key):
        pass


def test_windows_registry_walk():
    U = DI.UNINSTALL
    tree = {
        ("HKLM", 64, U): {
            "{CHROME}": {"DisplayName": "Google Chrome", "DisplayVersion": "130.0.1", "Publisher": "Google LLC",
                         "InstallLocation": r"C:\Program Files\Google\Chrome\Application", "InstallDate": "20261001",
                         "DisplayIcon": r"C:\Program Files\Google\Chrome\Application\chrome.exe,0"},
            "KB5070000": {"DisplayName": "Security Update for X (KB5070000)", "ReleaseType": "Security Update"},
            "{SYS}": {"DisplayName": "Some driver", "SystemComponent": 1},
            "{NONAME}": {"Publisher": "nobody"},
            "{CHILD}": {"DisplayName": "Update for Office", "ParentKeyName": "Office16"},
        },
        ("HKLM", 32, U): {
            "7-Zip": {"DisplayName": "7-Zip 23.01", "DisplayVersion": "23.01", "InstallLocation": '"C:\\Program Files (x86)\\7-Zip\\"',
                      "DisplayIcon": '"C:\\Program Files (x86)\\7-Zip\\Uninstall.exe"'},
            "{CHROME}": {"DisplayName": "Google Chrome", "DisplayVersion": "130.0.1"},       # same name+version: once
        },
        ("HKU", 0, ""): {"S-1-5-21-1-2-3-1001": {}, "S-1-5-21-1-2-3-1001_Classes": {}, "S-1-5-18": {}},
        ("HKU", 0, "S-1-5-21-1-2-3-1001\\" + U): {
            "Zoom": {"DisplayName": "Zoom", "DisplayVersion": "6.2", "DisplayIcon": r"C:\Users\anita\AppData\Roaming\Zoom\bin\Zoom.exe"}},
    }
    folders = {r"C:\Program Files\Google\Chrome\Application": ["chrome.exe", "chrome_proxy.exe", "130.0.1", "setup.exe"],
               "C:\\Program Files (x86)\\7-Zip\\": ["7z.exe", "7zFM.exe", "Uninstall.exe", "readme.txt"]}
    items, errors = DI.windows_software(FakeReg(tree), listdir=lambda f: folders[f], isdir=lambda f: f in folders)
    by = {i["name"]: i for i in items}
    assert set(by) == {"Google Chrome", "7-Zip 23.01", "Zoom"}
    ch = by["Google Chrome"]
    assert ch["install_date"] == "2026-10-01" and ch["arch"] == "x64" and ch["source"] == "hklm" and ch["publisher"] == "Google LLC"
    assert ch["executables"] == [r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                                 r"C:\Program Files\Google\Chrome\Application\chrome_proxy.exe"]
    z = by["7-Zip 23.01"]
    assert z["source"] == "hklm-wow64" and z["arch"] == "x86" and z["install_location"] == "C:\\Program Files (x86)\\7-Zip\\"
    assert all("Uninstall" not in e for e in z["executables"]) and len(z["executables"]) == 2
    assert by["Zoom"]["source"] == "hku" and by["Zoom"]["executables"][0].endswith("Zoom.exe")
    assert errors == {}


def test_rpm_and_dpkg_parsers_and_linux_inventory():
    rpm = ("bash\t4.2.46-35.el7_9\tx86_64\t1700000000\tCentOS\n"
           "gpg-pubkey\tf4a80eb5-53a7ff4b\t(none)\t1700000000\t(none)\n"
           "openssl\t1.0.2k-26.el7\tx86_64\tnotanumber\t(none)\n")
    items = DI.parse_rpm(rpm)
    assert [i["name"] for i in items] == ["bash", "openssl"]
    assert items[0]["install_date"] == "2023-11-14" and items[0]["publisher"] == "CentOS" and items[1]["install_date"] is None
    files = "bash\t/usr/bin/bash\nbash\t/usr/share/doc/bash/README\nopenssl\t/usr/bin/openssl\njava\t/opt/jdk/bin/java\n"
    ex = DI.parse_rpm_files(files)
    assert ex == {"bash": ["/usr/bin/bash"], "openssl": ["/usr/bin/openssl"], "java": ["/opt/jdk/bin/java"]}

    calls = []

    def run(cmd, timeout=180.0):
        calls.append(cmd)
        return (0, rpm) if "--qf" in cmd and "FILENAMES" not in cmd[-1] else (0, files)
    got, errs = DI.linux_software(which=lambda b: "/usr/bin/rpm" if b == "rpm" else None, run=run)
    assert [g["name"] for g in got] == ["bash", "openssl"] and got[0]["executables"] == ["/usr/bin/bash"] and errs == {}

    deb = ("curl\t7.88.1-10\tamd64\tDebian Curl Maintainers <x@y>\tii \n"
           "removed\t1.0\tamd64\tX\trc \n")
    assert [d["name"] for d in DI.parse_dpkg(deb)] == ["curl"]
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "curl.list"), "w") as f:
            f.write("/.\n/usr\n/usr/bin\n/usr/bin/curl\n/usr/share/man/man1/curl.1.gz\n")
        got, errs = DI.linux_software(which=lambda b: "/usr/bin/dpkg-query" if b == "dpkg-query" else None,
                                      run=lambda cmd, timeout=180.0: (0, deb), info_dir=d)
        # /usr/bin is a directory, not a program; /usr/bin/curl may not exist in the sandbox
        assert got[0]["name"] == "curl" and all(e.startswith("/usr/bin/") for e in got[0]["executables"])
        assert "/usr/bin" not in got[0]["executables"]
    got, errs = DI.linux_software(which=lambda b: None)
    assert got == [] and "rpm nor dpkg" in errs["package_manager"]


def test_software_list_errors_are_ascii(monkeypatch):
    monkeypatch.setattr(DI, "IS_MAC", True)
    assert DI.software_list({}) == {"success": False, "error": "macOS is not supported"}
    monkeypatch.setattr(DI, "IS_MAC", False)

    def boom():
        raise RuntimeError("caf\u00e9 \u2014 broken")
    monkeypatch.setattr(DI, "linux_software", boom)
    res = DI.software_list({})
    assert res["success"] is False and res["error"].isascii() and "RuntimeError" in res["error"]


def test_icon_and_dates():
    assert DI._exe_from_icon('"C:\\A B\\x.exe",0') == "C:\\A B\\x.exe"
    assert DI._exe_from_icon("C:\\x\\y.exe,1") == "C:\\x\\y.exe"
    assert DI._exe_from_icon("C:\\x\\y.ico") is None
    assert DI._windows_date("20240210") == "2024-02-10" and DI._windows_date("2/10/2024") is None
