"""Desktop inventory answered on the endpoint (v9.3): the XDR Desktops drill-down.

Console -> agent commands (registered in utils/commands.py):

  process_list   args: sample (seconds of CPU sampling, 0-2, default 0.5)
                 Every running process: pid, ppid, name, exe, user, create_time (epoch,
                 for kill_process's reused-pid check), started_at, cpu_percent (over the
                 sample), memory_rss_mb, status, cmdline (max 1000 chars), the addresses
                 it listens on (`listening`: ip, port, transport) and its open connection
                 count, `agent` = true for this agent's own processes; plus `users`
                 logged on to the machine right now (psutil.users(): name, terminal,
                 host, started). Bounded to MAX_PROCESSES rows (`truncated`).
                 Windows: psutil over the Win32 APIs; processes of other sessions show
                 user None when the service account may not read them. Linux: /proc;
                 run as root to see every process's connections.

  software_list  args: none
                 Installed software.
                 Windows: the Uninstall registry keys - HKLM 64-bit view (source hklm,
                 arch x64), HKLM 32-bit view (hklm-wow64, x86) and every loaded user hive
                 HKEY_USERS\\<SID> (hku). Entries without DisplayName, system components
                 (SystemComponent=1) and updates (ParentKeyName / ReleaseType hotfix,
                 security update, update rollup) are skipped. Per entry: name, version,
                 publisher, install_location, install_date (YYYY-MM-DD when the entry has
                 InstallDate), arch, source and up to 10 `executables` (DisplayIcon .exe,
                 then .exe files directly in InstallLocation, uninstallers left out).
                 Linux: rpm (`rpm -qa`, install time, vendor; executables from the package
                 file lists in bin / sbin folders) or dpkg (`dpkg-query -W`, installed
                 packages only; executables from /var/lib/dpkg/info/<pkg>.list; dpkg
                 records no install date, so install_date is empty).
                 macOS is not supported.

Every string this module logs or returns as an error is ASCII (the Windows service log
is cp1252). Nothing here changes the machine.
"""
from __future__ import annotations

import ntpath
import os
import shutil
import socket
import sys
import time
from datetime import datetime, timezone
from typing import Callable, Optional

import psutil

from utils.commands import register

IS_WIN = sys.platform == "win32"
IS_MAC = sys.platform == "darwin"
MAX_PROCESSES = 3000
MAX_ITEMS = 5000
MAX_EXES = 10
UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
SKIP_RELEASE_TYPES = {"hotfix", "security update", "update rollup", "update"}
BIN_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/", "/usr/local/sbin/", "/usr/libexec/")


def _iso(ts) -> Optional[str]:
    if not ts:
        return None
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError, TypeError):
        return None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── processes ────────────────────────────────────────────────────────────
def _sockets() -> tuple[dict, dict, Optional[str]]:
    """{pid: [listening sockets]}, {pid: open connection count}, error text."""
    listening: dict[int, list] = {}
    conns: dict[int, int] = {}
    try:
        table = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError, OSError) as e:
        return listening, conns, f"connections not readable: {type(e).__name__} (run the agent as root / LocalSystem)"
    for c in table:
        if not c.pid:
            continue
        laddr = c.laddr if c.laddr else None
        transport = "tcp" if c.type == socket.SOCK_STREAM else "udp"
        if laddr and ((transport == "tcp" and c.status == psutil.CONN_LISTEN) or (transport == "udp" and not c.raddr)):
            item = {"ip": laddr.ip, "port": laddr.port, "transport": transport}
            if item not in listening.setdefault(c.pid, []):
                listening[c.pid].append(item)
        elif c.raddr:
            conns[c.pid] = conns.get(c.pid, 0) + 1
    return listening, conns, None


def _users() -> list[dict]:
    out = []
    try:
        for u in psutil.users():
            out.append({"name": u.name, "terminal": u.terminal or None, "host": u.host or None, "started": _iso(u.started)})
    except (psutil.Error, OSError):
        pass
    return out


def process_list(args: dict, own: Optional[set] = None, sleep: Callable = time.sleep) -> dict:
    try:
        sample = float((args or {}).get("sample", 0.5))
    except (TypeError, ValueError):
        sample = 0.5
    sample = max(0.0, min(sample, 2.0))
    if own is None:
        try:
            from collectors.response_actions import own_pids
            own = own_pids()
        except Exception:                                   # noqa: BLE001 - informative only
            own = {os.getpid()}
    errors: dict[str, str] = {}
    procs = []
    for p in psutil.process_iter():
        procs.append(p)
        if sample:
            try:
                p.cpu_percent(None)
            except psutil.Error:
                pass
    if sample:
        sleep(sample)
    listening, conns, err = _sockets()
    if err:
        errors["connections"] = err
    rows = []
    denied = 0
    for p in procs:
        try:
            with p.oneshot():
                info = p.as_dict(attrs=["pid", "ppid", "name", "exe", "username", "create_time", "status", "cmdline"], ad_value=None)
                try:
                    mem = p.memory_info().rss / (1024 * 1024)
                except psutil.Error:
                    mem = None
                try:
                    cpu = p.cpu_percent(None) if sample else None
                except psutil.Error:
                    cpu = None
        except psutil.NoSuchProcess:
            continue
        except psutil.AccessDenied:
            denied += 1
            continue
        cmd = " ".join(info.get("cmdline") or [])[:1000]
        rows.append({"pid": info["pid"], "ppid": info.get("ppid"), "name": info.get("name"), "exe": info.get("exe") or None,
                     "user": info.get("username"), "create_time": info.get("create_time"), "started_at": _iso(info.get("create_time")),
                     "cpu_percent": round(cpu, 1) if cpu is not None else None,
                     "memory_rss_mb": round(mem, 1) if mem is not None else None, "status": info.get("status"),
                     "cmdline": cmd or None, "listening": listening.get(info["pid"], []), "connections": conns.get(info["pid"], 0),
                     "agent": info["pid"] in own})
    if denied:
        errors["access_denied"] = f"{denied} process(es) could not be read (access denied)"
    rows.sort(key=lambda r: (-(r["cpu_percent"] or 0), -(r["memory_rss_mb"] or 0)))
    return {"success": True, "os": "windows" if IS_WIN else "linux", "collected_at": _now(), "processes": rows[:MAX_PROCESSES],
            "truncated": len(rows) > MAX_PROCESSES, "users": _users(), "errors": errors}


# ── installed software: Windows ──────────────────────────────────────────
def _exe_from_icon(icon: Optional[str]) -> Optional[str]:
    """DisplayIcon '"C:\\Program Files\\App\\app.exe",0' -> the .exe path, else None."""
    if not icon:
        return None
    v = str(icon).strip()
    if v.startswith('"'):
        v = v[1:].split('"', 1)[0]
    else:
        v = v.split(",", 1)[0].strip()
    return v if v.lower().endswith(".exe") else None


def _is_uninstaller(path: str) -> bool:
    n = ntpath.basename(path).lower()
    return n.startswith("unins") or "uninstall" in n or n in ("setup.exe", "update.exe")


def _windows_date(v) -> Optional[str]:
    s = str(v or "").strip()
    if len(s) == 8 and s.isdigit():
        return f"{s[:4]}-{s[4:6]}-{s[6:]}"
    return None


def _top_exes(folder: Optional[str], listdir: Callable = os.listdir, isdir: Callable = os.path.isdir) -> list[str]:
    if not folder:
        return []
    f = str(folder).strip().strip('"')
    try:
        if not isdir(f):
            return []
        names = sorted(listdir(f))
    except OSError:
        return []
    return [ntpath.join(f, n) for n in names if n.lower().endswith(".exe") and not _is_uninstaller(n)][:MAX_EXES]


def _reg_entries(reg, root, path: str, flags: int) -> tuple[list[dict], Optional[str]]:
    """Every subkey of an Uninstall key as {value name: data}."""
    out = []
    try:
        key = reg.OpenKey(root, path, 0, reg.KEY_READ | flags)
    except OSError as e:
        return out, f"{path}: {e.__class__.__name__}"
    try:
        n = reg.QueryInfoKey(key)[0]
        for i in range(n):
            try:
                sub = reg.EnumKey(key, i)
                sk = reg.OpenKey(key, sub)
            except OSError:
                continue
            vals = {"_key": sub}
            for name in ("DisplayName", "DisplayVersion", "Publisher", "InstallLocation", "InstallDate", "DisplayIcon",
                         "SystemComponent", "ParentKeyName", "ReleaseType"):
                try:
                    vals[name] = reg.QueryValueEx(sk, name)[0]
                except OSError:
                    pass
            try:
                reg.CloseKey(sk)
            except OSError:
                pass
            out.append(vals)
    finally:
        try:
            reg.CloseKey(key)
        except OSError:
            pass
    return out, None


def _user_hives(reg) -> list[str]:
    sids = []
    try:
        key = reg.OpenKey(reg.HKEY_USERS, "", 0, reg.KEY_READ)
    except OSError:
        return sids
    try:
        for i in range(reg.QueryInfoKey(key)[0]):
            try:
                sid = reg.EnumKey(key, i)
            except OSError:
                continue
            if (sid.startswith("S-1-5-21-") or sid.startswith("S-1-12-1-")) and not sid.endswith("_Classes"):
                sids.append(sid)
    finally:
        try:
            reg.CloseKey(key)
        except OSError:
            pass
    return sids


def windows_software(reg=None, listdir: Callable = os.listdir, isdir: Callable = os.path.isdir) -> tuple[list[dict], dict]:
    if reg is None:
        import winreg as reg                                # noqa: N813 - Windows only
    errors: dict[str, str] = {}
    sources = [(reg.HKEY_LOCAL_MACHINE, UNINSTALL, getattr(reg, "KEY_WOW64_64KEY", 0x0100), "hklm", "x64"),
               (reg.HKEY_LOCAL_MACHINE, UNINSTALL, getattr(reg, "KEY_WOW64_32KEY", 0x0200), "hklm-wow64", "x86")]
    for sid in _user_hives(reg):
        sources.append((reg.HKEY_USERS, sid + "\\" + UNINSTALL, 0, "hku", None))
    items, seen = [], set()
    for root, path, flags, source, arch in sources:
        entries, err = _reg_entries(reg, root, path, flags)
        if err and source != "hku":
            errors[source] = err
        for v in entries:
            name = str(v.get("DisplayName") or "").strip()
            if not name or str(v.get("SystemComponent") or "0") == "1" or v.get("ParentKeyName"):
                continue
            if str(v.get("ReleaseType") or "").strip().lower() in SKIP_RELEASE_TYPES:
                continue
            version = str(v.get("DisplayVersion") or "").strip() or None
            if (name.lower(), version) in seen:
                continue
            seen.add((name.lower(), version))
            exes = []
            icon = _exe_from_icon(v.get("DisplayIcon"))
            if icon and not _is_uninstaller(icon):
                exes.append(icon)
            for e in _top_exes(v.get("InstallLocation"), listdir, isdir):
                if e.lower() not in {x.lower() for x in exes}:
                    exes.append(e)
            items.append({"name": name, "version": version, "publisher": (str(v.get("Publisher") or "").strip() or None),
                          "install_location": (str(v.get("InstallLocation") or "").strip().strip('"') or None),
                          "install_date": _windows_date(v.get("InstallDate")), "arch": arch, "source": source,
                          "executables": exes[:MAX_EXES]})
    items.sort(key=lambda x: x["name"].lower())
    return items, errors


# ── installed software: Linux ────────────────────────────────────────────
def _run(cmd: list[str], timeout: float = 180.0) -> tuple[int, str]:
    from collectors.patch_collector import _run as run       # low priority, never raises
    return run(cmd, timeout)


def _bin(path: str) -> bool:
    return path.startswith(BIN_DIRS) or ("/opt/" in path and "/bin/" in path)


def parse_rpm(text: str) -> list[dict]:
    """`rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{INSTALLTIME}\\t%{VENDOR}\\n'`."""
    out = []
    for line in text.splitlines():
        p = line.split("\t")
        if len(p) < 4 or not p[0] or p[0].startswith("gpg-pubkey"):
            continue
        try:
            date = datetime.fromtimestamp(int(p[3]), tz=timezone.utc).date().isoformat()
        except (ValueError, OverflowError, OSError):
            date = None
        vendor = p[4].strip() if len(p) > 4 and p[4].strip() not in ("", "(none)") else None
        out.append({"name": p[0], "version": p[1] or None, "arch": (p[2] if p[2] not in ("", "(none)") else None),
                    "install_date": date, "publisher": vendor, "install_location": None, "source": "rpm", "executables": []})
    return out


def parse_rpm_files(text: str) -> dict[str, list[str]]:
    """`rpm -qa --qf '[%{=NAME}\\t%{FILENAMES}\\n]'` -> {package: [executables in bin folders]}."""
    out: dict[str, list[str]] = {}
    for line in text.splitlines():
        name, _, path = line.partition("\t")
        if path and _bin(path):
            lst = out.setdefault(name, [])
            if len(lst) < MAX_EXES:
                lst.append(path)
    return out


def parse_dpkg(text: str) -> list[dict]:
    """`dpkg-query -W -f '${Package}\\t${Version}\\t${Architecture}\\t${Maintainer}\\t${db:Status-Abbrev}\\n'`."""
    out = []
    for line in text.splitlines():
        p = line.split("\t")
        if len(p) < 5 or not p[0] or not p[4].startswith("ii"):
            continue
        out.append({"name": p[0], "version": p[1] or None, "arch": p[2] or None, "install_date": None,
                    "publisher": p[3].strip() or None, "install_location": None, "source": "dpkg", "executables": []})
    return out


def dpkg_executables(pkg: str, arch: Optional[str], info_dir: str = "/var/lib/dpkg/info", isfile: Callable = os.path.isfile) -> list[str]:
    for cand in ([f"{pkg}:{arch}.list"] if arch else []) + [f"{pkg}.list"]:
        path = os.path.join(info_dir, cand)
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                return [ln.strip() for ln in f if _bin(ln.strip()) and isfile(ln.strip())][:MAX_EXES]
        except OSError:
            continue
    return []


def linux_software(which: Callable = shutil.which, run: Callable = None, info_dir: str = "/var/lib/dpkg/info") -> tuple[list[dict], dict]:
    run = run or _run
    errors: dict[str, str] = {}
    if which("rpm"):
        rc, text = run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{INSTALLTIME}\t%{VENDOR}\n"])
        if rc != 0:
            errors["rpm"] = (text or "rpm -qa failed")[:300]
        items = parse_rpm(text if rc == 0 else "")
        if items:
            rc2, files = run(["rpm", "-qa", "--qf", "[%{=NAME}\t%{FILENAMES}\n]"], 300.0)
            if rc2 == 0:
                exes = parse_rpm_files(files)
                for it in items:
                    it["executables"] = exes.get(it["name"], [])
            else:
                errors["rpm_files"] = (files or "rpm file list failed")[:300]
    elif which("dpkg-query"):
        rc, text = run(["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Architecture}\t${Maintainer}\t${db:Status-Abbrev}\n"])
        if rc != 0:
            errors["dpkg"] = (text or "dpkg-query failed")[:300]
        items = parse_dpkg(text if rc == 0 else "")
        for it in items:
            it["executables"] = dpkg_executables(it["name"], it["arch"], info_dir)
    else:
        items = []
        errors["package_manager"] = "neither rpm nor dpkg-query is on PATH"
    seen, out = set(), []
    for it in sorted(items, key=lambda x: x["name"].lower()):
        k = (it["name"], it["version"], it["arch"])
        if k not in seen:
            seen.add(k)
            out.append(it)
    return out, errors


def software_list(args: dict) -> dict:
    if IS_MAC:
        return {"success": False, "error": "macOS is not supported"}
    try:
        items, errors = windows_software() if IS_WIN else linux_software()
    except Exception as e:                                  # noqa: BLE001 - report, never raise
        return {"success": False, "error": f"software inventory failed: {type(e).__name__}: {str(e)[:200]}".encode("ascii", "replace").decode()}
    return {"success": True, "os": "windows" if IS_WIN else "linux", "collected_at": _now(), "items": items[:MAX_ITEMS],
            "truncated": len(items) > MAX_ITEMS, "errors": errors}


register("process_list", process_list)
register("software_list", software_list)
