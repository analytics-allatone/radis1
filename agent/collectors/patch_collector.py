"""
collectors/patch_collector.py — patch level inventory (v9.1).

Every INTERVAL (6 h, after START_DELAY) and on the console command `patch_scan`
the collector sends ONE `patch_inventory` event describing where the machine
stands with OS patching:

  Windows:  installed updates (Get-HotFix + Windows Update history through the
            Microsoft.Update.Session COM API — KB, title, date, result), pending
            updates (Microsoft.Update.Searcher "IsInstalled=0", with their
            classification and MSRC severity), last successful install, reboot
            pending (CBS / Windows Update / PendingFileRenameOperations registry
            keys), Defender signature version & date, OS build + UBR.
  Linux:    pending updates (dnf/yum check-update + updateinfo list security, or
            apt-get -s dist-upgrade), installed packages with install dates (rpm
            query / dpkg logs), running kernel vs newest installed kernel,
            needs-restarting / reboot-required.

Everything runs at low priority (nice 19 / BELOW_NORMAL_PRIORITY_CLASS) and
there is no polling between runs. The item list is bounded to MAX_ITEMS rows
(pending first, then the newest installed). Facts the collector could not read
land under `errors` — they are never guessed.

The posture collector (collectors/posture.py) starts this one, so agent.py
needs no change; the command is registered through utils.commands.
"""
from __future__ import annotations

import base64
import glob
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

INTERVAL = 6 * 3600.0
START_DELAY = 90.0
SCHEMA = 1
MAX_ITEMS = 2000

# Windows Update classification GUIDs → names (UpdateClassificationTitle is not always filled)
WU_CLASS = {
    "0fa1201d-4330-4fa8-8ae9-b877473b6441": "Security Updates",
    "e6cf1350-c01b-414d-a61f-263d14d133b4": "Critical Updates",
    "28bc880e-0592-4cbf-8f95-c79b17911d5f": "Update Rollups",
    "cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83": "Updates",
    "e0789628-ce08-4437-be74-2495b842f43b": "Definition Updates",
    "b54e7d24-7add-428f-8b75-90a396e3f0c2": "Feature Packs",
    "68c5b0a3-d1a6-4553-ae49-01d3a7827828": "Service Packs",
    "b4832bd8-e735-4761-8daf-37f882276dab": "Tools",
    "ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0": "Drivers",
    "3689bdc8-b205-4af4-8d4a-a63924c5e9d5": "Upgrades",
}


def _run(cmd: list[str], timeout: float = 120.0) -> tuple[int, str]:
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
        for enc in ("utf-8", "cp437", "latin-1"):
            try:
                return p.returncode, raw.decode(enc)
            except UnicodeDecodeError:
                continue
        return p.returncode, raw.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)


def _nice():
    try:
        os.nice(19)
    except OSError:
        pass


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _iso(ts) -> Optional[str]:
    if ts is None or ts == "":
        return None
    try:
        return datetime.fromtimestamp(float(ts), timezone.utc).isoformat()
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def _int(v) -> Optional[int]:
    try:
        return int(str(v).strip().split()[0])
    except (TypeError, ValueError, IndexError):
        return None


def _kb(text: str) -> Optional[str]:
    m = re.search(r"\bKB\s?(\d{5,8})\b", str(text or ""), re.I)
    return f"KB{m.group(1)}" if m else None


# ═════════════════════════════════ Windows ════════════════════════════════════
# One PowerShell run. The WU searcher contacts Windows Update / WSUS, which can
# take a minute or two on a slow link; that is why the collector runs on its
# own thread at low priority and only every 6 h.
WIN_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$r = [ordered]@{ errors = @{} }
function D($v) { if ($v -is [datetime]) { return $v.ToUniversalTime().ToString('o') } ; return $v }
try { $os = Get-CimInstance Win32_OperatingSystem; $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  $r.os = @{ caption=$os.Caption; version=$os.Version; build=$os.BuildNumber; ubr=$cv.UBR; display_version=$cv.DisplayVersion; last_boot=(D $os.LastBootUpTime) } } catch { $r.errors.os = $_.Exception.Message }
try { $r.hotfixes = @(Get-HotFix | ForEach-Object { @{ id=$_.HotFixID; description=$_.Description; installed_on=(D $_.InstalledOn) } }) } catch { $r.errors.hotfixes = $_.Exception.Message }
try { $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $n = $s.GetTotalHistoryCount()
  $r.history = @($s.QueryHistory(0, [Math]::Min($n, 500)) | Where-Object { $_.Operation -eq 1 } | ForEach-Object {
     @{ title=$_.Title; date=(D $_.Date); result=[int]$_.ResultCode; kb=$(if ($_.Title -match 'KB\s?(\d{5,8})') { 'KB' + $matches[1] });
        categories=@($_.Categories | ForEach-Object { $_.Name }) } }) } catch { $r.errors.history = $_.Exception.Message }
try { if (-not $s) { $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher() }
  $s.Online = $true
  $res = $s.Search('IsInstalled=0 and IsHidden=0 and Type=''Software''')
  $r.pending = @($res.Updates | ForEach-Object {
     $u = $_; @{ title=$u.Title; kb=$(if ($u.KBArticleIDs.Count) { 'KB' + $u.KBArticleIDs.Item(0) } elseif ($u.Title -match 'KB\s?(\d{5,8})') { 'KB' + $matches[1] });
        severity=[string]$u.MsrcSeverity; categories=@($u.Categories | ForEach-Object { $_.Name }); category_ids=@($u.Categories | ForEach-Object { [string]$_.CategoryID });
        downloaded=[bool]$u.IsDownloaded; mandatory=[bool]$u.IsMandatory; reboot_required=[bool]$u.RebootRequired;
        released=(D $u.LastDeploymentChangeTime) } })
  $r.pending_source = 'Microsoft.Update.Searcher (online)' } catch { $r.errors.pending = $_.Exception.Message }
try { $rb = @{}
  $rb.cbs = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
  $rb.wu = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
  $pf = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction SilentlyContinue).PendingFileRenameOperations
  $rb.file_rename = [bool]($pf -and $pf.Count -gt 0)
  $r.reboot = $rb } catch { $r.errors.reboot = $_.Exception.Message }
try { $mp = Get-MpComputerStatus
  $r.defender = @{ signature_version=[string]$mp.AntivirusSignatureVersion; signature_updated=(D $mp.AntivirusSignatureLastUpdated);
                   signature_age_days=$mp.AntivirusSignatureAge; engine_version=[string]$mp.AMEngineVersion; enabled=$mp.AntivirusEnabled } } catch { $r.errors.defender = $_.Exception.Message }
try { $au = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install' -ErrorAction SilentlyContinue
  if ($au) { $r.last_install_result = @{ success_time=$au.LastSuccessTime; code=$au.LastError } } } catch { $r.errors.last_install_result = $_.Exception.Message }
$r | ConvertTo-Json -Depth 6 -Compress
"""


def _ps(script: str, timeout: float = 900.0) -> tuple[int, str]:
    enc = base64.b64encode(script.encode("utf-16-le")).decode()
    return _run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                 "-EncodedCommand", enc], timeout)


def _sev_from_categories(cats: list, ids: list) -> str:
    names = {str(c).lower() for c in (cats or [])}
    names |= {WU_CLASS.get(str(i).lower(), "").lower() for i in (ids or [])}
    if "critical updates" in names:
        return "critical"
    if "security updates" in names:
        return "security"
    if "definition updates" in names:
        return "definition"
    if "drivers" in names:
        return "driver"
    return "other"


def normalize_windows(raw: dict) -> dict:
    """Raw PowerShell JSON → the patch inventory document (pure; unit-tested)."""
    errors = dict(raw.get("errors") or {})
    osr = raw.get("os") or {}
    build = f"{osr.get('build')}.{osr.get('ubr')}" if osr.get("build") and osr.get("ubr") is not None else osr.get("build")
    out: dict = {"os_family": "windows", "errors": errors,
                 "os": {"name": osr.get("caption"), "version": osr.get("display_version") or osr.get("version"),
                        "build": build, "last_boot": osr.get("last_boot")}}
    items: list[dict] = []
    seen = set()
    # installed: WU history (successful installs) first — it has titles and classifications — then hotfixes
    hist_ok, hist_fail = 0, 0
    for h in raw.get("history") or []:
        res = _int(h.get("result"))
        kb = h.get("kb") or _kb(h.get("title"))
        key = (kb or str(h.get("title"))).lower()
        if res == 2:                                            # orcSucceeded
            hist_ok += 1
            if key in seen:
                continue
            seen.add(key)
            items.append({"kind": "installed", "id": kb or "", "title": str(h.get("title") or "")[:300],
                          "severity": _sev_from_categories(h.get("categories"), []), "date": h.get("date"),
                          "source": "Windows Update history"})
        elif res in (4, 5):                                     # failed / aborted
            hist_fail += 1
    for hf in raw.get("hotfixes") or []:
        key = str(hf.get("id") or "").lower()
        if not key or key in seen:
            continue
        seen.add(key)
        items.append({"kind": "installed", "id": hf.get("id"), "title": str(hf.get("description") or hf.get("id") or "")[:300],
                      "severity": "security" if "security" in str(hf.get("description") or "").lower() else "other",
                      "date": hf.get("installed_on"), "source": "Get-HotFix"})
    installed = [i for i in items if i["kind"] == "installed"]
    installed.sort(key=lambda i: i.get("date") or "", reverse=True)
    pending = []
    for p in raw.get("pending") or []:
        sev = _sev_from_categories(p.get("categories"), p.get("category_ids"))
        msrc = str(p.get("severity") or "").lower()
        pending.append({"kind": "pending", "id": p.get("kb") or _kb(p.get("title")) or "", "title": str(p.get("title") or "")[:300],
                        "severity": sev, "msrc_severity": msrc or None, "date": p.get("released"),
                        "downloaded": p.get("downloaded"), "reboot_required": p.get("reboot_required"),
                        "source": raw.get("pending_source") or "Microsoft.Update.Searcher"})
    pending.sort(key=lambda i: ({"critical": 0, "security": 1}.get(i["severity"], 2), i.get("date") or ""))
    rb = raw.get("reboot")
    reboot = None if rb is None else bool(rb.get("cbs") or rb.get("wu") or rb.get("file_rename"))
    last_install = max((i["date"] for i in installed if i.get("date")), default=None)
    d = raw.get("defender") or {}
    out.update({
        "installed_count": len(installed) if raw.get("hotfixes") is not None or raw.get("history") is not None else None,
        "pending_total": len(pending) if raw.get("pending") is not None else None,
        "pending_security": sum(1 for i in pending if i["severity"] in ("security", "critical")) if raw.get("pending") is not None else None,
        "pending_critical": sum(1 for i in pending if i["severity"] == "critical" or i.get("msrc_severity") == "critical") if raw.get("pending") is not None else None,
        "last_install_at": last_install,
        "reboot_pending": reboot,
        "reboot_detail": (", ".join(k for k, v in (rb or {}).items() if v) or "no reboot flag set") if rb is not None else errors.get("reboot"),
        "failed_installs": hist_fail,
        "kernel_running": None, "kernel_installed": None,
        "defender": {"signature_version": d.get("signature_version"), "signature_updated": d.get("signature_updated"),
                     "signature_age_days": _int(d.get("signature_age_days")), "engine_version": d.get("engine_version")} if d else None,
        "sources": {"installed": "Windows Update history + Get-HotFix", "pending": raw.get("pending_source")},
    })
    out["items"] = (pending + installed)[:MAX_ITEMS]
    out["items_truncated"] = max(0, len(pending) + len(installed) - MAX_ITEMS)
    return out


def collect_windows() -> dict:
    rc, out = _ps(WIN_SCRIPT)
    start = out.find("{")
    try:
        raw = json.loads(out[start:]) if start >= 0 else {}
    except ValueError:
        raw = {}
    if not raw:
        return {"os_family": "windows", "errors": {"powershell": f"exit {rc}: {out.strip()[:300]}"}, "items": []}
    return normalize_windows(raw)


# ══════════════════════════════════ Linux ═════════════════════════════════════
def _os_release() -> dict:
    d = {}
    for line in _read("/etc/os-release").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            d[k.strip()] = v.strip().strip('"')
    if not d:
        rel = _read("/etc/redhat-release").strip()
        if rel:
            d = {"PRETTY_NAME": rel}
    return d


def parse_rpm_installed(text: str) -> list[dict]:
    """`rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{INSTALLTIME}\\n'`."""
    out = []
    for line in text.splitlines():
        p = line.rstrip("\n").split("\t")
        if len(p) < 4 or not p[0]:
            continue
        out.append({"kind": "installed", "id": p[0], "title": f"{p[0]}-{p[1]}.{p[2]}", "version": p[1], "arch": p[2],
                    "severity": "other", "date": _iso(p[3]), "source": "rpm"})
    return out


def parse_dpkg_log(texts: list[str]) -> dict[str, str]:
    """dpkg.log lines `2026-10-20 09:12:33 install|upgrade pkg:arch old new` → {pkg: last iso date}."""
    last: dict[str, str] = {}
    for text in texts:
        for line in text.splitlines():
            p = line.split()
            if len(p) >= 4 and p[2] in ("install", "upgrade"):
                try:
                    dt = datetime.strptime(f"{p[0]} {p[1]}", "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                except ValueError:
                    continue
                name = p[3].split(":")[0]
                iso = dt.isoformat()
                if name not in last or iso > last[name]:
                    last[name] = iso
    return last


def parse_dpkg_query(text: str, dates: dict[str, str]) -> list[dict]:
    out = []
    for line in text.splitlines():
        p = line.rstrip("\n").split("\t")
        if len(p) < 3 or not p[0]:
            continue
        out.append({"kind": "installed", "id": p[0], "title": f"{p[0]} {p[1]} ({p[2]})", "version": p[1], "arch": p[2],
                    "severity": "other", "date": dates.get(p[0]), "source": "dpkg"})
    return out


def parse_dnf_check_update(text: str) -> list[dict]:
    """`dnf check-update` body: `name.arch   version   repo` lines (headers / obsoleting block ignored)."""
    out, obsoleting = [], False
    for line in text.splitlines():
        s = line.rstrip()
        if not s.strip():
            continue
        if s.lower().startswith("obsoleting"):
            obsoleting = True
            continue
        if obsoleting or s.startswith((" ", "\t")) or s.lower().startswith(("last metadata", "security:", "loaded plugins")):
            continue
        p = s.split()
        if len(p) >= 3 and "." in p[0]:
            name, _, arch = p[0].rpartition(".")
            out.append({"kind": "pending", "id": name, "title": f"{p[0]} {p[1]} ({p[2]})", "version": p[1], "arch": arch,
                        "repo": p[2], "severity": "other", "date": None, "source": "dnf check-update"})
    return out


SEC_LINE = re.compile(r"^(?P<adv>\S+SA-\S+|\S+-\d{4}-\S+)\s+(?P<sev>Critical|Important|Moderate|Low)?/?(?P<kind>Sec\.|Bug\.|Enh\.)?\s*(?P<pkg>\S+)", re.I)


def parse_dnf_updateinfo_security(text: str) -> dict[str, dict]:
    """`dnf updateinfo list --security` / `yum updateinfo list security`:
    `RHSA-2026:1234 Important/Sec. openssl-1:3.0.7-27.el9.x86_64` → {pkg name: {advisory, severity}}."""
    out: dict[str, dict] = {}
    for line in text.splitlines():
        m = SEC_LINE.match(line.strip())
        if not m:
            continue
        kind = (m.group("kind") or "").lower()
        if kind and not kind.startswith("sec"):
            continue
        pkg = m.group("pkg")
        # strip version: name-[epoch:]ver-rel.arch → name
        name = re.sub(r"-\d[^-]*-[^-]+$", "", pkg)
        sev = (m.group("sev") or "").lower()
        out[name] = {"advisory": m.group("adv"), "severity": "critical" if sev in ("critical", "important") else "security",
                     "advisory_severity": sev or None}
    return out


def parse_apt_simulate(text: str) -> list[dict]:
    """`apt-get -s dist-upgrade`: `Inst pkg [old] (new repo [arch])`."""
    out = []
    for line in text.splitlines():
        if not line.startswith("Inst "):
            continue
        m = re.match(r"Inst (\S+)(?: \[([^\]]*)\])? \(([^ ]+) ([^)]*)\)", line)
        if not m:
            continue
        pkg, old, new, repos = m.group(1), m.group(2), m.group(3), m.group(4)
        sec = "-security" in repos or "Debian-Security" in repos or "security" in repos.lower()
        out.append({"kind": "pending", "id": pkg, "title": f"{pkg} {old or '?'} → {new}", "version": new, "repo": repos[:120],
                    "severity": "security" if sec else "other", "date": None, "source": "apt-get -s dist-upgrade"})
    return out


def _kernel_newest_rpm() -> tuple[Optional[str], Optional[str]]:
    rc, out = _run(["rpm", "-q", "kernel", "kernel-core", "kernel-uek", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}.%{ARCH}\t%{INSTALLTIME}\n"], 60)
    best = None
    for line in out.splitlines():
        p = line.split("\t")
        if len(p) == 3 and p[2].isdigit():
            if best is None or int(p[2]) > best[1]:
                best = (p[1], int(p[2]))
    return (best[0], _iso(best[1])) if best else (None, None)


def _kernel_newest_deb() -> tuple[Optional[str], Optional[str]]:
    vers = []
    for f in glob.glob("/boot/vmlinuz-*"):
        v = os.path.basename(f)[len("vmlinuz-"):]
        try:
            vers.append((tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-]", v)[:4]), v, os.stat(f).st_mtime))
        except OSError:
            continue
    if not vers:
        return None, None
    vers.sort()
    return vers[-1][1], _iso(vers[-1][2])


def linux_kernel() -> dict:
    running = platform.release()
    if shutil.which("rpm"):
        newest, at = _kernel_newest_rpm()
    else:
        newest, at = _kernel_newest_deb()
    reboot = None
    if newest and running:
        reboot = newest != running and not running.startswith(newest) and not newest.startswith(running)
    return {"kernel_running": running, "kernel_installed": newest, "kernel_installed_at": at, "kernel_reboot_needed": reboot}


def linux_needs_restarting() -> dict:
    out: dict = {}
    if shutil.which("needs-restarting"):
        rc, txt = _run(["needs-restarting", "-r"], 60)
        if rc in (0, 1):
            out["reboot_required_hint"] = rc == 1
        rc, txt = _run(["needs-restarting"], 120)
        if rc == 0:
            out["services_need_restart"] = sum(1 for l in txt.splitlines() if re.match(r"^\d+\s*:", l))
    elif os.path.exists("/var/run/reboot-required"):
        out["reboot_required_hint"] = True
        pk = _read("/var/run/reboot-required.pkgs").split()
        out["reboot_required_pkgs"] = pk[:50]
    elif os.path.exists("/var/run") and (shutil.which("apt-get") or shutil.which("dpkg")):
        out["reboot_required_hint"] = False
    return out


def collect_linux() -> dict:
    out: dict = {"os_family": "linux", "errors": {}}
    rel = _os_release()
    out["os"] = {"name": rel.get("PRETTY_NAME") or platform.platform(), "version": rel.get("VERSION_ID"),
                 "id": rel.get("ID"), "build": platform.release()}
    installed: list[dict] = []
    pending: list[dict] = []
    sources: dict = {}
    try:
        if shutil.which("rpm"):
            rc, txt = _run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{INSTALLTIME}\n"], 180)
            if rc == 0:
                installed = parse_rpm_installed(txt)
                sources["installed"] = "rpm"
            else:
                out["errors"]["installed"] = txt.strip()[:200]
        elif shutil.which("dpkg-query"):
            logs = [_read(f) for f in sorted(glob.glob("/var/log/dpkg.log*")) if not f.endswith(".gz")]
            dates = parse_dpkg_log(logs)
            rc, txt = _run(["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Architecture}\n"], 120)
            if rc == 0:
                installed = parse_dpkg_query(txt, dates)
                for it in installed:                   # fall back to the package list's mtime
                    if not it["date"]:
                        try:
                            it["date"] = _iso(os.stat(f"/var/lib/dpkg/info/{it['id']}.list").st_mtime)
                        except OSError:
                            pass
                sources["installed"] = "dpkg-query + dpkg.log"
            else:
                out["errors"]["installed"] = txt.strip()[:200]
        else:
            out["errors"]["installed"] = "neither rpm nor dpkg found"
    except Exception as e:                                       # noqa: BLE001
        out["errors"]["installed"] = str(e)[:200]
    try:
        tool = shutil.which("dnf") or shutil.which("yum")
        if tool:
            rc, txt = _run([tool, "-C", "-q", "check-update"], 300)
            src = f"{os.path.basename(tool)} check-update (local cache)"
            if rc not in (0, 100):                               # no usable cache: one real refresh, low priority
                rc, txt = _run([tool, "-q", "check-update"], 900)
                src = f"{os.path.basename(tool)} check-update (repository refresh)"
            if rc in (0, 100):
                pending = parse_dnf_check_update(txt)
                sources["pending"] = src
                cmd = [tool, "-C", "-q", "updateinfo", "list", "security"] if "yum" in tool \
                    else [tool, "-C", "-q", "updateinfo", "list", "--security"]
                rc2, txt2 = _run(cmd, 300)
                if rc2 != 0:
                    rc2, txt2 = _run([c for c in cmd if c != "-C"], 600)
                if rc2 == 0:
                    sec = parse_dnf_updateinfo_security(txt2)
                    for it in pending:
                        s = sec.get(it["id"])
                        if s:
                            it.update({"severity": s["severity"], "advisory": s["advisory"], "advisory_severity": s["advisory_severity"]})
                    sources["security"] = "updateinfo list security"
                else:
                    out["errors"]["security"] = txt2.strip()[:200]
            else:
                out["errors"]["pending"] = txt.strip()[:200]
        elif shutil.which("apt-get"):
            rc, txt = _run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade"], 300)
            if rc == 0:
                pending = parse_apt_simulate(txt)
                sources["pending"] = "apt-get -s dist-upgrade (local lists; run apt-get update to refresh)"
            else:
                out["errors"]["pending"] = txt.strip()[:200]
        else:
            out["errors"]["pending"] = "no package manager found (dnf, yum, apt-get)"
    except Exception as e:                                       # noqa: BLE001
        out["errors"]["pending"] = str(e)[:200]
    k = {}
    try:
        k = linux_kernel()
    except Exception as e:                                       # noqa: BLE001
        out["errors"]["kernel"] = str(e)[:200]
    nr = {}
    try:
        nr = linux_needs_restarting()
    except Exception as e:                                       # noqa: BLE001
        out["errors"]["needs_restarting"] = str(e)[:200]
    installed.sort(key=lambda i: i.get("date") or "", reverse=True)
    pending.sort(key=lambda i: ({"critical": 0, "security": 1}.get(i["severity"], 2), i["id"]))
    reboot = None
    if k.get("kernel_reboot_needed") is not None or nr.get("reboot_required_hint") is not None:
        reboot = bool(k.get("kernel_reboot_needed")) or bool(nr.get("reboot_required_hint"))
    detail = []
    if k.get("kernel_reboot_needed"):
        detail.append(f"kernel {k.get('kernel_installed')} installed, {k.get('kernel_running')} running")
    if nr.get("reboot_required_hint"):
        detail.append("needs-restarting -r / reboot-required says a reboot is required")
    if nr.get("services_need_restart"):
        detail.append(f"{nr['services_need_restart']} process(es) run outdated libraries")
    out.update({
        "installed_count": len(installed) if "installed" in sources else None,
        "pending_total": len(pending) if "pending" in sources else None,
        "pending_security": sum(1 for i in pending if i["severity"] in ("security", "critical")) if "pending" in sources else None,
        "pending_critical": sum(1 for i in pending if i["severity"] == "critical") if "pending" in sources else None,
        "last_install_at": max((i["date"] for i in installed if i.get("date")), default=None),
        "reboot_pending": reboot, "reboot_detail": "; ".join(detail) or ("no reboot needed" if reboot is False else None),
        "kernel_running": k.get("kernel_running"), "kernel_installed": k.get("kernel_installed"),
        "services_need_restart": nr.get("services_need_restart"),
        "defender": None, "sources": sources,
        "items": (pending + installed)[:MAX_ITEMS], "items_truncated": max(0, len(pending) + len(installed) - MAX_ITEMS),
    })
    return out


def collect() -> dict:
    t0 = time.monotonic()
    try:
        data = collect_windows() if sys.platform == "win32" else collect_linux()
    except Exception as e:                                       # noqa: BLE001
        data = {"os_family": "windows" if sys.platform == "win32" else "linux", "errors": {"collector": str(e)[:300]}, "items": []}
    try:
        from version import AGENT_VERSION
    except Exception:                                            # noqa: BLE001
        AGENT_VERSION = None
    data.update({"schema": SCHEMA, "scanned_at": datetime.now(timezone.utc).isoformat(),
                 "duration_ms": int((time.monotonic() - t0) * 1000), "agent_version": AGENT_VERSION})
    return data


class PatchCollector:
    def __init__(self, dispatch: Callable, machine_info: dict, interval: float = INTERVAL, start_delay: float = START_DELAY):
        self._dispatch = dispatch
        self._mi = machine_info
        self._interval = max(900.0, float(interval))
        self._delay = float(start_delay)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self.last: Optional[dict] = None

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="patch-inventory")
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
        """Collect now and send one patch_inventory event; returns the inventory."""
        with self._lock:
            data = collect()
            self.last = data
            ev = {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                  "category": "patch_inventory", "action": "patch_inventory", "outcome": "success",
                  "severity": "info", "collector": "patch", "patch": data}
            try:
                self._dispatch(ev, self._mi)
            except Exception as e:                               # noqa: BLE001
                print(f"[patch] dispatch failed: {e}")
            n_err = len(data.get("errors") or {})
            print(f"[patch] inventory sent: {data.get('installed_count')} installed, {data.get('pending_total')} pending "
                  f"({data.get('duration_ms')} ms{f', {n_err} check(s) failed' if n_err else ''})")
            return data


_INSTANCE: Optional[PatchCollector] = None


def create(dispatch: Callable, machine_info: dict) -> PatchCollector:
    global _INSTANCE
    _INSTANCE = PatchCollector(dispatch, machine_info)
    return _INSTANCE


def scan_now(args: dict | None = None) -> dict:
    """`patch_scan` command: collect and send the inventory immediately."""
    if _INSTANCE is None:
        return {"success": False, "error": "patch collector is not running"}
    data = _INSTANCE.report()
    return {"success": True, "scanned_at": data.get("scanned_at"), "installed_count": data.get("installed_count"),
            "pending_total": data.get("pending_total"), "pending_security": data.get("pending_security"),
            "reboot_pending": data.get("reboot_pending"), "errors": data.get("errors") or {}}


try:                                                             # console command (utils/commands.py registry)
    from utils.commands import register as _register
    _register("patch_scan", scan_now)
except Exception:                                                # noqa: BLE001 — unit tests import this module standalone
    pass
