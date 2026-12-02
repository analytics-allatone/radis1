"""
collectors/vuln_inventory.py - software inventory for vulnerability matching (v9.3).

Once a day (after START_DELAY) and on the console command `vuln_scan` the
collector sends ONE `vuln_inventory` event with the complete, compact list of
what is installed, which the server matches against OSV.dev, the NVD, the MSRC
security updates and the CISA KEV catalog (src/vuln/):

  Linux (rpm):   rpm -qa  -> name, epoch, version, release, arch, vendor, source rpm
                 + the distribution's own security advisories for the installed
                 packages: `dnf updateinfo list --with-cve` / `yum updateinfo list
                 cves` from the local metadata cache (-C; never a repository refresh)
  Linux (dpkg):  dpkg-query -W -> package, version, arch, source package + version,
                 maintainer (installed packages only)
  Windows:       the registry Uninstall keys (HKLM 64-bit and WOW6432Node, and the
                 loaded user hives under HKEY_USERS) -> DisplayName, DisplayVersion,
                 Publisher; system components and updates are skipped; plus the OS
                 facts (ProductName, DisplayVersion, CurrentBuild, UBR, EditionID,
                 InstallationType, architecture) read with winreg - no PowerShell.

Nothing is changed on the machine. Everything runs at low priority. Each list is
bounded (MAX_ITEMS) and hashed (`items_hash`), so the server re-queries the
vulnerability sources only when the inventory really changed. Facts the
collector could not read land under `errors` - never guessed.

Every string this module prints is ASCII (the Windows service log is cp1252).
posture.create() starts this collector, so agent.py needs no change; the
command is registered through utils.commands.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Callable, Optional

INTERVAL = 24 * 3600.0
START_DELAY = 600.0          # after the posture / patch collectors, so start-up stays light
SCHEMA = 1
MAX_ITEMS = 6000
MAX_ADVISORIES = 6000


def _nice():
    try:
        os.nice(19)
    except OSError:
        pass


def _run(cmd: list, timeout: float = 180.0) -> tuple:
    """Run a command at low priority; (rc, text). Never raises."""
    try:
        kw = {}
        if sys.platform == "win32":
            kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0x4000)
        else:
            kw["preexec_fn"] = _nice
        env = dict(os.environ, LC_ALL="C", LANG="C")
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env, **kw)
        raw = (p.stdout or b"") + (b"\n" + p.stderr if p.returncode and p.stderr else b"")
        return p.returncode, raw.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _clip(v, n: int = 160) -> str:
    return str(v if v is not None else "").strip()[:n]


def items_hash(items: list, advisories: list | None = None) -> str:
    """Order-independent sha256 of the inventory (what the server compares)."""
    keys = sorted(json.dumps(i, sort_keys=True, separators=(",", ":")) for i in items)
    adv = sorted(json.dumps(a, sort_keys=True, separators=(",", ":")) for a in (advisories or []))
    return hashlib.sha256(("\n".join(keys) + "\n--\n" + "\n".join(adv)).encode("utf-8")).hexdigest()


# ══════════════════════════════════ Linux ═════════════════════════════════════
def parse_os_release(text: str) -> dict:
    d = {}
    for line in (text or "").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            d[k.strip()] = v.strip().strip('"').strip("'")
    return d


RPM_QF = "%{NAME}\\t%|EPOCH?{%{EPOCH}}:{0}|\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{VENDOR}\\t%{SOURCERPM}\\n"


def _srpm_name(srpm: str) -> tuple:
    """'openssl-3.0.7-27.el9.src.rpm' -> ('openssl', '3.0.7-27.el9'); ('', '') when unknown."""
    s = (srpm or "").strip()
    if not s or s == "(none)":
        return "", ""
    s = re.sub(r"\.(no)?src\.rpm$", "", s)
    name_ver, _, rel = s.rpartition("-")
    name, _, ver = name_ver.rpartition("-")
    if not name or not ver:
        return "", ""
    return name, f"{ver}-{rel}"


def parse_rpm(text: str) -> list:
    """rpm -qa --qf RPM_QF -> [{name, epoch, version, release, arch, vendor, source}] (gpg-pubkey skipped)."""
    out = []
    for line in (text or "").splitlines():
        p = line.rstrip("\r\n").split("\t")
        if len(p) < 5 or not p[0] or p[0] == "gpg-pubkey":
            continue
        epoch = p[1] if p[1] not in ("", "(none)") else "0"
        it = {"name": p[0], "epoch": epoch, "version": p[2], "release": p[3], "arch": p[4]}
        if len(p) > 5 and p[5] and p[5] != "(none)":
            it["vendor"] = _clip(p[5], 80)
        if len(p) > 6:
            sname, _ = _srpm_name(p[6])
            if sname and sname != p[0]:
                it["source"] = sname
        out.append(it)
    return out


DPKG_FMT = "${Package}\\t${Version}\\t${Architecture}\\t${Source}\\t${Maintainer}\\t${Status}\\n"


def parse_dpkg(text: str) -> list:
    """dpkg-query -W -f DPKG_FMT -> [{name, version, arch, source, source_version, vendor}] (installed only).
    `Source` is empty (source = package), `name` or `name (version)` (binNMU / different source version)."""
    out = []
    for line in (text or "").splitlines():
        p = line.rstrip("\r\n").split("\t")
        if len(p) < 3 or not p[0]:
            continue
        status = p[5] if len(p) > 5 else "install ok installed"
        if not status.strip().endswith(" installed"):
            continue
        it = {"name": p[0], "version": p[1], "arch": p[2]}
        src = (p[3] if len(p) > 3 else "").strip()
        if src:
            m = re.match(r"^(\S+)(?:\s+\(([^)]+)\))?$", src)
            if m:
                if m.group(1) != p[0]:
                    it["source"] = m.group(1)
                if m.group(2) and m.group(2) != p[1]:
                    it["source_version"] = m.group(2)
        if len(p) > 4 and p[4].strip():
            it["vendor"] = _clip(p[4], 80)
        out.append(it)
    return out


CVE_LINE = re.compile(r"^(?P<cve>CVE-\d{4}-\d{4,})\s+(?:(?P<sev>[A-Za-z]+)/)?(?P<kind>Sec\.|Bug\.|Enh\.|security|bugfix|enhancement)?\s*(?P<nevra>\S+)\s*$")


def split_nevra(nevra: str) -> Optional[dict]:
    """'openssl-libs-1:1.0.2k-26.el7_9.x86_64' -> {name, epoch, version, release, arch}."""
    s = (nevra or "").strip()
    m = re.match(r"^(?P<name>.+)-(?:(?P<epoch>\d+):)?(?P<version>[^-:]+)-(?P<release>[^-]+)\.(?P<arch>[^.]+)$", s)
    if not m:
        return None
    return {"name": m.group("name"), "epoch": m.group("epoch") or "0", "version": m.group("version"),
            "release": m.group("release"), "arch": m.group("arch")}


def parse_updateinfo_cves(text: str) -> list:
    """`dnf updateinfo list --with-cve` / `yum updateinfo list cves`:
    'CVE-2023-0286 Important/Sec. openssl-libs-1:1.0.2k-26.el7_9.x86_64' -> [{cve, severity, name, fixed, arch}].
    Only security entries; the fixed version is [epoch:]version-release of the update."""
    out, seen = [], set()
    for line in (text or "").splitlines():
        m = CVE_LINE.match(line.strip())
        if not m:
            continue
        kind = (m.group("kind") or "").lower()
        if kind and not kind.startswith("sec"):
            continue
        n = split_nevra(m.group("nevra"))
        if not n:
            continue
        fixed = (f"{n['epoch']}:" if n["epoch"] not in ("0", "") else "") + f"{n['version']}-{n['release']}"
        key = (m.group("cve"), n["name"], n["arch"])
        if key in seen:
            continue
        seen.add(key)
        out.append({"cve": m.group("cve"), "severity": (m.group("sev") or "").lower() or None, "name": n["name"],
                    "fixed": fixed, "arch": n["arch"]})
    return out


def collect_linux() -> dict:
    rel = parse_os_release(_read("/etc/os-release"))
    out: dict = {"errors": {}, "items": [], "advisories": []}
    out["os"] = {"family": "linux", "id": rel.get("ID") or None, "id_like": rel.get("ID_LIKE") or None,
                 "version_id": rel.get("VERSION_ID") or None, "version": rel.get("VERSION") or None,
                 "name": rel.get("PRETTY_NAME") or _read("/etc/redhat-release").strip() or platform.platform(),
                 "codename": rel.get("VERSION_CODENAME") or rel.get("UBUNTU_CODENAME") or None,
                 "kernel": platform.release(), "arch": platform.machine()}
    if shutil.which("rpm"):
        out["pkg_format"] = "rpm"
        rc, txt = _run(["rpm", "-qa", "--qf", RPM_QF.replace("\\t", "\t").replace("\\n", "\n")], 300)
        if rc == 0:
            out["items"] = parse_rpm(txt)
        else:
            out["errors"]["packages"] = _clip(txt, 200)
        tool = shutil.which("dnf") or shutil.which("yum")
        if tool:
            is_yum = os.path.basename(tool).startswith("yum")
            cmd = [tool, "-C", "-q", "updateinfo", "list", "cves"] if is_yum else [tool, "-C", "-q", "updateinfo", "list", "--with-cve"]
            rc, txt = _run(cmd, 300)
            if rc == 0:
                out["advisories"] = parse_updateinfo_cves(txt)[:MAX_ADVISORIES]
                out["advisory_source"] = f"{os.path.basename(tool)} updateinfo (local metadata cache)"
            else:
                out["errors"]["advisories"] = ("no usable local repository metadata (run '%s makecache' as root) - %s"
                                               % (os.path.basename(tool), _clip(txt, 160)))
        else:
            out["errors"]["advisories"] = "neither dnf nor yum found - vendor advisories not read"
    elif shutil.which("dpkg-query"):
        out["pkg_format"] = "dpkg"
        rc, txt = _run(["dpkg-query", "-W", "-f", DPKG_FMT.replace("\\t", "\t").replace("\\n", "\n")], 180)
        if rc == 0:
            out["items"] = parse_dpkg(txt)
        else:
            out["errors"]["packages"] = _clip(txt, 200)
    else:
        out["pkg_format"] = None
        out["errors"]["packages"] = "neither rpm nor dpkg-query found"
    return out


# ═════════════════════════════════ Windows ════════════════════════════════════
UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
UNINSTALL_WOW = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
SKIP_RELEASE_TYPES = {"update", "hotfix", "security update", "service pack"}


def normalize_programs(entries: list) -> list:
    """Raw Uninstall-key values -> [{name, version, arch, vendor}] (pure; unit-tested).

    Skipped: no DisplayName, SystemComponent=1, a ParentKeyName (an update of another
    entry), ReleaseType Update/Hotfix/Security Update, and KBnnnnnnn entries (Windows
    updates are the patch inventory's job). Duplicates (same name, version, arch) once."""
    out, seen = [], set()
    for e in entries or []:
        name = _clip(e.get("DisplayName"), 200)
        if not name:
            continue
        if str(e.get("SystemComponent") or "0").strip() == "1":
            continue
        if e.get("ParentKeyName"):
            continue
        if str(e.get("ReleaseType") or "").strip().lower() in SKIP_RELEASE_TYPES:
            continue
        if re.search(r"\(KB\d{6,8}\)\s*$|^KB\d{6,8}$", name):
            continue
        it = {"name": name, "version": _clip(e.get("DisplayVersion"), 64), "arch": e.get("_arch") or ""}
        if e.get("Publisher"):
            it["vendor"] = _clip(e.get("Publisher"), 120)
        if e.get("_scope") == "user":
            it["scope"] = "user"
        key = (it["name"].lower(), it["version"], it["arch"])
        if key in seen:
            continue
        seen.add(key)
        out.append(it)
    return out


def windows_os_facts(cv: dict, machine: str) -> dict:
    """HKLM\\...\\Windows NT\\CurrentVersion values -> OS facts (pure). ProductName still says
    'Windows 10' on Windows 11, so the generation comes from the build (>= 22000 = Windows 11)."""
    build = str(cv.get("CurrentBuild") or cv.get("CurrentBuildNumber") or "").strip()
    ubr = cv.get("UBR")
    product = _clip(cv.get("ProductName"), 120)
    itype = _clip(cv.get("InstallationType"), 40)          # Client | Server | Server Core
    try:
        b = int(build)
    except ValueError:
        b = 0
    if itype.lower().startswith("server"):
        generation = None
    elif b >= 22000:
        generation = "11"
        product = product.replace("Windows 10", "Windows 11")
    elif b >= 10240:
        generation = "10"
    else:
        generation = None
    m = (machine or "").upper()
    arch = "x64" if m in ("AMD64", "X86_64") else "arm64" if m == "ARM64" else "x86" if m in ("X86", "I386", "I686") else m.lower()
    return {"family": "windows", "name": product or None, "display_version": _clip(cv.get("DisplayVersion") or cv.get("ReleaseId"), 16) or None,
            "build": build or None, "ubr": int(ubr) if isinstance(ubr, int) or str(ubr or "").isdigit() else None,
            "edition": _clip(cv.get("EditionID"), 40) or None, "installation_type": itype or None,
            "generation": generation, "arch": arch}


def _reg_values(winreg, root, path: str, names: tuple) -> dict:
    out = {}
    try:
        k = winreg.OpenKey(root, path, 0, winreg.KEY_READ)
    except OSError:
        return out
    try:
        for n in names:
            try:
                out[n] = winreg.QueryValueEx(k, n)[0]
            except OSError:
                pass
    finally:
        winreg.CloseKey(k)
    return out


def _reg_uninstall(winreg, root, path: str, arch: str, scope: str, errors: dict, label: str) -> list:
    fields = ("DisplayName", "DisplayVersion", "Publisher", "SystemComponent", "ParentKeyName", "ReleaseType")
    rows = []
    try:
        k = winreg.OpenKey(root, path, 0, winreg.KEY_READ)
    except FileNotFoundError:
        return rows
    except OSError as e:
        errors[label] = _clip(e, 160)
        return rows
    try:
        i = 0
        while True:
            try:
                sub = winreg.EnumKey(k, i)
            except OSError:
                break
            i += 1
            v = _reg_values(winreg, root, f"{path}\\{sub}", fields)
            if v:
                v["_arch"], v["_scope"] = arch, scope
                rows.append(v)
    finally:
        winreg.CloseKey(k)
    return rows


def collect_windows() -> dict:
    import winreg                                                  # noqa: PLC0415 - Windows only
    out: dict = {"errors": {}, "items": [], "advisories": [], "pkg_format": "windows"}
    cv = _reg_values(winreg, winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                     ("ProductName", "DisplayVersion", "ReleaseId", "CurrentBuild", "CurrentBuildNumber", "UBR",
                      "EditionID", "InstallationType"))
    if not cv:
        out["errors"]["os"] = "CurrentVersion registry key not readable"
    machine = os.environ.get("PROCESSOR_ARCHITEW6432") or os.environ.get("PROCESSOR_ARCHITECTURE") or platform.machine()
    out["os"] = windows_os_facts(cv, machine)
    native = "x64" if out["os"]["arch"] == "x64" else out["os"]["arch"]
    raw = _reg_uninstall(winreg, winreg.HKEY_LOCAL_MACHINE, UNINSTALL, native, "machine", out["errors"], "uninstall")
    if out["os"]["arch"] in ("x64", "arm64"):
        raw += _reg_uninstall(winreg, winreg.HKEY_LOCAL_MACHINE, UNINSTALL_WOW, "x86", "machine", out["errors"], "uninstall_wow64")
    try:                                                           # loaded user hives (signed-in users)
        hk = winreg.OpenKey(winreg.HKEY_USERS, "", 0, winreg.KEY_READ)
        i = 0
        sids = []
        while True:
            try:
                sid = winreg.EnumKey(hk, i)
            except OSError:
                break
            i += 1
            if sid.startswith("S-1-5-21-") and not sid.endswith("_Classes"):
                sids.append(sid)
        winreg.CloseKey(hk)
        for sid in sids:
            raw += _reg_uninstall(winreg, winreg.HKEY_USERS, f"{sid}\\{UNINSTALL}", native, "user", out["errors"], f"user_{sid[-6:]}")
    except OSError as e:
        out["errors"]["user_hives"] = _clip(e, 160)
    out["items"] = normalize_programs(raw)
    return out


# ══════════════════════════════════ common ════════════════════════════════════
def collect() -> dict:
    t0 = time.monotonic()
    try:
        data = collect_windows() if sys.platform == "win32" else collect_linux()
    except Exception as e:                                       # noqa: BLE001
        data = {"os": {"family": "windows" if sys.platform == "win32" else "linux"}, "items": [], "advisories": [],
                "errors": {"collector": _clip(e, 300)}}
    items = data.get("items") or []
    data["item_count"] = len(items)
    data["truncated"] = max(0, len(items) - MAX_ITEMS)
    data["items"] = items[:MAX_ITEMS]
    data["items_hash"] = items_hash(data["items"], data.get("advisories"))
    try:
        from version import AGENT_VERSION
    except Exception:                                            # noqa: BLE001
        AGENT_VERSION = None
    data.update({"schema": SCHEMA, "scanned_at": datetime.now(timezone.utc).isoformat(),
                 "duration_ms": int((time.monotonic() - t0) * 1000), "agent_version": AGENT_VERSION})
    return data


ITEM_FIELDS = ("name", "version", "arch", "vendor", "epoch", "release", "source", "source_version", "scope")
ADV_FIELDS = ("cve", "severity", "name", "fixed", "arch")
PART_BYTES = 600_000          # the MQTT producer drops events above 900 KB (broker limit 1 MiB)


def _rows(dicts: list, fields: tuple, vendors: dict | None = None) -> list:
    out = []
    for d in dicts:
        row = []
        for f in fields:
            v = d.get(f)
            if f == "vendor" and vendors is not None and v:
                v = vendors.setdefault(v, len(vendors))
            row.append(v if v not in ("",) else None)
        while row and row[-1] is None:
            row.pop()
        out.append(row)
    return out


def encode(data: dict, part_bytes: int = PART_BYTES) -> list:
    """The inventory as one or more compact event payloads: items / advisories as rows under `fields`,
    vendor strings indexed once, split into parts (part / parts / scan_id) so no event reaches the
    producer's 900 KB limit. The server (vuln/inventory.py) reassembles the parts."""
    vendors: dict = {}
    items = _rows(data.get("items") or [], ITEM_FIELDS, vendors)
    advisories = _rows(data.get("advisories") or [], ADV_FIELDS)
    head = {k: v for k, v in data.items() if k not in ("items", "advisories")}
    head.update({"encoding": "rows-1", "fields": list(ITEM_FIELDS), "adv_fields": list(ADV_FIELDS),
                 "vendors": [v for v, _ in sorted(vendors.items(), key=lambda kv: kv[1])],
                 "scan_id": data.get("items_hash", "")[:16] + "-" + str(int(time.time()))})
    size = len(json.dumps(head)) + len(json.dumps(items)) + len(json.dumps(advisories))
    n = max(1, -(-size // part_bytes))
    per_i = -(-len(items) // n) if items else 0
    per_a = -(-len(advisories) // n) if advisories else 0
    parts = []
    for k in range(n):
        p = dict(head) if k == 0 else {"encoding": "rows-1", "scan_id": head["scan_id"], "items_hash": head.get("items_hash")}
        p.update({"part": k + 1, "parts": n,
                  "items": items[k * per_i:(k + 1) * per_i] if per_i else [],
                  "advisories": advisories[k * per_a:(k + 1) * per_a] if per_a else []})
        parts.append(p)
    return parts


class VulnInventoryCollector:
    def __init__(self, dispatch: Callable, machine_info: dict, interval: float = INTERVAL, start_delay: float = START_DELAY):
        self._dispatch = dispatch
        self._mi = machine_info
        self._interval = max(3600.0, float(interval))
        self._delay = float(start_delay)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self.last: Optional[dict] = None

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="vuln-inventory")
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        if self._stop.wait(self._delay):
            return
        while not self._stop.is_set():
            self.report()
            self._stop.wait(self._interval)

    def report(self) -> dict:
        """Collect now and send one vuln_inventory event; returns the inventory."""
        with self._lock:
            data = collect()
            self.last = data
            parts = encode(data)
            for p in parts:
                ev = {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                      "category": "vuln_inventory", "action": "vuln_inventory", "outcome": "success",
                      "severity": "info", "collector": "vuln", "inventory": p}
                try:
                    self._dispatch(ev, self._mi)
                except Exception as e:                           # noqa: BLE001
                    print("[vuln] dispatch failed: %s" % (str(e).encode("ascii", "replace").decode("ascii"),))
            n_err = len(data.get("errors") or {})
            print("[vuln] inventory sent: %s item(s), %s vendor advisory CVE(s), %d part(s) (%s ms%s)"
                  % (data.get("item_count"), len(data.get("advisories") or []), len(parts), data.get("duration_ms"),
                     ", %d check(s) failed" % n_err if n_err else ""))
            return data


_INSTANCE: Optional[VulnInventoryCollector] = None


def create(dispatch: Callable, machine_info: dict) -> VulnInventoryCollector:
    global _INSTANCE
    _INSTANCE = VulnInventoryCollector(dispatch, machine_info)
    return _INSTANCE


def scan_now(args: dict | None = None) -> dict:
    """`vuln_scan` command: collect and send the software inventory immediately."""
    if _INSTANCE is None:
        return {"success": False, "error": "vulnerability inventory collector is not running (agent older than 9.3?)"}
    data = _INSTANCE.report()
    return {"success": True, "scanned_at": data.get("scanned_at"), "item_count": data.get("item_count"),
            "advisories": len(data.get("advisories") or []), "items_hash": data.get("items_hash"),
            "errors": data.get("errors") or {}}


try:                                                             # console command (utils/commands.py registry)
    from utils.commands import register as _register
    _register("vuln_scan", scan_now)
except Exception:                                                # noqa: BLE001 - unit tests import this module standalone
    pass
