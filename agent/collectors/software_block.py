"""
collectors/software_block.py — block a program on this endpoint (v8.8).

The server sends software rules inside the `ip_block` command (key
`software`); collectors/ip_block.py hands them to `SoftwareBlocker.apply`.
A rule names the program by sha256 and/or path and blocks

  network   all its traffic, or only to some addresses, in a direction
  run       running it at all

How, per platform (stated the same way in the console):

  Windows  network  Windows Firewall per-program rules (program=<exe path>),
                    named "GuardLynx software block <id> - inbound|outbound";
                    for a sha256-only rule the paths are the ones the agent
                    finds that hash running at.
           run      running instances are killed; new ones are terminated on
                    start (sha256/path watcher, ~1 s); with by_name also the
                    Image File Execution Options "Debugger" redirect for the
                    image name, which stops every start of that FILE NAME
                    before it runs (marked with a GuardLynxBlock value and
                    removed only when it is ours; written in the 64- and the
                    32-bit registry view).
           name     v8.9.1: with by_name (run) or match_name the watcher also
                    matches running processes by FILE NAME (chrome.exe), so a
                    program that updates itself (new sha256) or is installed
                    per user (AppData) in a different folder on each machine
                    is still found; network rules get a firewall rule for
                    every path it runs from plus the install paths Windows
                    registers for it (App Paths, machine and every signed-in
                    user). A Windows Firewall that is turned off is reported
                    against the network part (the rules have no effect).
  Linux    network  no per-program firewall match exists: "only these
                    addresses" drops them for the whole machine (nftables /
                    iptables, through the IP-block backend); "all traffic"
                    terminates the program when it holds a network socket.
           run      terminated on start (sha256/path); remove_exec_bit also
                    clears the execute permission (restored on unblock; the
                    original mode is kept in software_block_state.json).

Never blocked, whatever the rule says: this agent, PID 1 / the kernel
threads; system-critical programs only with the rule's allow_critical flag.
Every action is reported as a `software_block_hit` event.
"""
from __future__ import annotations

import hashlib
import json
import ntpath
import os
import posixpath
import re
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Callable, Optional

WIN_PREFIX = "GuardLynx software block"
IFEO_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
IFEO_MARK = "GuardLynxBlock"
SCAN_SECONDS = 1.0                 # PID-list diff only (one syscall / one /proc listing); new PIDs are opened
FULL_SCAN_SECONDS = 30.0           # create-time reconciliation of every PID (catches a reused PID)
MAX_HASH_BYTES = 1024 * 1024 * 1024
CRITICAL = {
    "explorer.exe", "svchost.exe", "csrss.exe", "lsass.exe", "winlogon.exe", "services.exe", "smss.exe",
    "wininit.exe", "lsaiso.exe", "dwm.exe", "logonui.exe", "userinit.exe", "fontdrvhost.exe", "sihost.exe",
    "taskhostw.exe", "conhost.exe", "msmpeng.exe", "system", "registry", "spoolsv.exe", "ntoskrnl.exe",
    "systemd", "init", "sshd", "systemd-journald", "systemd-logind", "systemd-udevd", "systemd-networkd",
    "systemd-resolved", "dbus-daemon", "dbus-broker", "networkmanager", "agetty", "login", "sudo", "su",
    "bash", "sh", "dash", "kthreadd", "auditd", "rsyslogd", "chronyd", "crond", "polkitd",
}
CRITICAL_PREFIXES = ("c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\windows\\winsxs\\",
                     "/usr/lib/systemd/", "/lib/systemd/", "/sbin/init", "/usr/sbin/init", "/usr/sbin/sshd")
IS_WIN = sys.platform == "win32"


def _run(cmd: list[str], timeout: float = 30) -> tuple[int, str]:
    try:
        kw = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if IS_WIN else {}
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def base_name(path: Optional[str]) -> str:
    if not path:
        return ""
    p = str(path)
    return ntpath.basename(p) if ("\\" in p or re.match(r"^[A-Za-z]:", p)) else posixpath.basename(p)


def norm_path(path: Optional[str], windows: bool = IS_WIN) -> Optional[str]:
    if not path:
        return None
    p = str(path).strip().strip('"')
    if windows:
        p = os.path.expandvars(p).replace("/", "\\").lower()
    return p


def critical_reason(name: str, path: Optional[str]) -> Optional[str]:
    n = (name or base_name(path) or "").lower()
    if n in CRITICAL or base_name(path or "").lower() in CRITICAL:
        return f"{n} is a system-critical program"
    p = (path or "").lower().replace("/", "\\") if re.match(r"^[A-Za-z]:", path or "") else (path or "").lower()
    for pre in CRITICAL_PREFIXES:
        if p.startswith(pre):
            return f"{path} is an operating-system file"
    return None


def own_executables() -> set:
    """This agent's own program (never blocked). Under plain python only the frozen
    exe counts — blocking python itself is decided by the rule, not refused here."""
    own = set()
    if getattr(sys, "frozen", False):
        own.add(norm_path(sys.executable))
    return own


def normalize_rules(rules: list[dict], windows: bool = IS_WIN) -> list[dict]:
    out = []
    for r in rules or []:
        try:
            rid = int(r.get("id"))
        except (TypeError, ValueError):
            continue
        net = r.get("network") or None
        path = (r.get("path") or "").strip() or None
        bare = bool(path) and not re.search(r"[\\/]", path)       # "chrome.exe" typed as a path: a file NAME
        out.append({"id": rid, "name": str(r.get("name") or base_name(path) or rid),
                    "sha256": (r.get("sha256") or "").lower() or None, "path": None if bare else path,
                    "npath": None if bare else norm_path(path),
                    "match_name": bool(r.get("match_name")) or bare,
                    "network": ({"direction": (net.get("direction") or "both"), "target": net.get("target") or "all",
                                 "ips": list(net.get("ips") or [])} if net else None),
                    "run": bool(r.get("run")), "by_name": bool(r.get("by_name", True)),
                    "remove_exec_bit": bool(r.get("remove_exec_bit")),
                    "allow_critical": bool(r.get("allow_critical"))})
        x = out[-1]
        x["image"] = image_name(x, path, windows)
    return out


def image_name(rule: dict, path: Optional[str] = None, windows: bool = IS_WIN) -> Optional[str]:
    """The file name the rule matches by (lower case), or None when it does not match by name.
    Windows: by_name on a run rule, or match_name; elsewhere only an explicit match_name
    (a Linux path rule must never spread to every program with the same base name)."""
    want = rule.get("match_name") or (windows and rule.get("run") and rule.get("by_name"))
    if not want:
        return None
    n = (base_name(path or rule.get("path")) or rule.get("name") or "").strip()
    if not n or "\\" in n or "/" in n or n.lower() in CRITICAL:
        return None
    return n.lower()


def is_abs_win(p: Optional[str]) -> bool:
    return bool(p) and bool(re.match(r"^([A-Za-z]:\\|\\\\)", str(p)))


class HashCache:
    def __init__(self):
        self._c: dict[tuple, Optional[str]] = {}

    def sha256(self, path: Optional[str]) -> Optional[str]:
        if not path:
            return None
        try:
            st = os.stat(path)
        except OSError:
            return None
        key = (path, st.st_size, int(st.st_mtime))
        if key in self._c:
            return self._c[key]
        val = None
        if st.st_size <= MAX_HASH_BYTES:
            h = hashlib.sha256()
            try:
                with open(path, "rb") as f:
                    for chunk in iter(lambda: f.read(1024 * 1024), b""):
                        h.update(chunk)
                val = h.hexdigest()
            except OSError:
                val = None
        if len(self._c) > 5000:
            self._c.clear()
        self._c[key] = val
        return val


def matches(rule: dict, exe: Optional[str], sha: Optional[str]) -> bool:
    if rule.get("image") and exe and base_name(exe).lower() == rule["image"]:
        return True
    if rule["npath"] and exe and norm_path(exe) == rule["npath"]:
        return True
    if rule["sha256"] and sha and sha.lower() == rule["sha256"]:
        return True
    return False


# ── Windows specifics (pure functions are unit-tested on Linux) ─────────
def win_rule_name(rule_id: int, direction: str) -> str:
    return f"{WIN_PREFIX} {rule_id} - {direction}"


def win_firewall_cmds(rule: dict, paths: list[str]) -> list[tuple[str, list[str]]]:
    """netsh argv per (direction, program path) for a rule's network part."""
    net = rule.get("network")
    if not net:
        return []
    dirs = ("inbound", "outbound") if net["direction"] == "both" else (net["direction"],)
    ips = [i for i in net.get("ips") or []] if net.get("target") == "ips" else []
    cmds = []
    for d in dirs:
        for p in paths:
            argv = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={win_rule_name(rule['id'], d)}",
                    f"dir={'in' if d == 'inbound' else 'out'}", "action=block", f"program={p}",
                    "enable=yes", "profile=any"]
            if ips:
                argv.append(f"remoteip={','.join(ips)}")
            argv.append(f"description={WIN_PREFIX}: {rule['name']} ({d}) blocked by GuardLynx")
            cmds.append((d, argv))
    return cmds


def win_delete_cmds(rule_id: int) -> list[list[str]]:
    return [["netsh", "advfirewall", "firewall", "delete", "rule", f"name={win_rule_name(rule_id, d)}"]
            for d in ("inbound", "outbound")]


def ifeo_debugger() -> str:
    """A harmless stand-in the IFEO redirect launches instead of the blocked program
    (systray.exe exits at once and ignores its arguments)."""
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "systray.exe")


APP_PATHS = r"Software\Microsoft\Windows\CurrentVersion\App Paths"


class WinRegistry:
    """Minimal winreg wrapper (HKLM); tests replace it with a dict fake. Writes go to the
    64-bit AND the 32-bit view: a 32-bit launcher reads the WOW6432Node copy of IFEO."""

    @staticmethod
    def _views():
        import winreg
        return (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY)

    def get(self, sub: str, value: str):
        import winreg
        for view in self._views():
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub, 0, winreg.KEY_READ | view) as k:
                    return winreg.QueryValueEx(k, value)[0]
            except OSError:
                continue
        return None

    def set(self, sub: str, value: str, data: str) -> None:
        import winreg
        err = None
        for view in self._views():
            try:
                with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, sub, 0, winreg.KEY_SET_VALUE | view) as k:
                    winreg.SetValueEx(k, value, 0, winreg.REG_SZ, data)
            except OSError as e:
                err = err or e
        if err is not None and self.get(sub, value) != data:
            raise err

    def delete(self, sub: str, value: str) -> None:
        import winreg
        for view in self._views():
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub, 0, winreg.KEY_SET_VALUE | view) as k:
                    winreg.DeleteValue(k, value)
            except OSError:
                pass

    def delete_key_if_empty(self, sub: str) -> None:
        import winreg
        for view in self._views():
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub, 0, winreg.KEY_READ | view) as k:
                    n_sub, n_val, _ = winreg.QueryInfoKey(k)
                if n_sub == 0 and n_val == 0:
                    winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, sub, view, 0)
            except OSError:
                pass

    def app_paths(self, image: str) -> list[str]:
        """Where Windows says `image` is installed: App Paths of the machine (both views)
        and of every loaded user hive (per-user installs such as Chrome in AppData)."""
        import winreg
        found = []

        def read(root, sub, flags=0):
            try:
                with winreg.OpenKey(root, f"{sub}\\{image}", 0, winreg.KEY_READ | flags) as k:
                    v = winreg.QueryValueEx(k, "")[0]
                    if v:
                        found.append(os.path.expandvars(str(v).strip().strip('"')))
            except OSError:
                pass

        for view in self._views():
            read(winreg.HKEY_LOCAL_MACHINE, APP_PATHS, view)
        try:
            i = 0
            while True:
                sid = winreg.EnumKey(winreg.HKEY_USERS, i)
                i += 1
                if sid.endswith("_Classes"):
                    continue
                read(winreg.HKEY_USERS, f"{sid}\\{APP_PATHS}")
        except OSError:
            pass
        return found


def ifeo_set(reg, image: str, rule_id: int) -> tuple[bool, Optional[str]]:
    """Install the IFEO redirect for `image` unless someone else's Debugger is there."""
    sub = f"{IFEO_KEY}\\{image}"
    cur, mark = reg.get(sub, "Debugger"), reg.get(sub, IFEO_MARK)
    if cur and not mark:
        return False, f"IFEO Debugger for {image} already set by something else ({cur}) — left untouched"
    reg.set(sub, "Debugger", ifeo_debugger())
    reg.set(sub, IFEO_MARK, str(rule_id))
    return True, None


def ifeo_clear(reg, image: str) -> bool:
    """Remove the redirect only when it is ours."""
    sub = f"{IFEO_KEY}\\{image}"
    if reg.get(sub, IFEO_MARK) is None:
        return False
    reg.delete(sub, "Debugger")
    reg.delete(sub, IFEO_MARK)
    reg.delete_key_if_empty(sub)
    return True


def ifeo_image(rule: dict) -> Optional[str]:
    n = base_name(rule.get("path")) or (rule.get("name") or "")
    n = n.strip()
    return n if n.lower().endswith(".exe") and "\\" not in n and "/" not in n else None


# ── the blocker ──────────────────────────────────────────────────────────
class SoftwareBlocker:
    def __init__(self, dispatch: Callable, machine_info: dict, windows: bool = IS_WIN, runner: Callable = _run,
                 registry=None, state_file: Optional[str] = None):
        self._dispatch = dispatch
        self._mi = machine_info
        self.windows = windows
        self.run = runner
        self.reg = registry if registry is not None else (WinRegistry() if windows else None)
        self.rules: list[dict] = []
        self.status: dict = {}
        self._hash = HashCache()
        self._seen: set = set()                  # (pid, create_time) already checked
        self._seen_pids: dict = {}               # pid -> create_time of the process checked under that PID
        self._last_full = 0.0
        self._net_watch: dict[int, int] = {}     # pid -> rule id (Linux, network "all")
        self._paths: dict[int, set] = {}         # rule id -> exe paths found (Windows network rules)
        self._fw_paths: dict[int, set] = {}      # rule id -> paths that have firewall rules
        self._ifeo: dict[str, int] = {}          # image -> rule id we set
        self.firewall_check: Optional[Callable] = None   # () -> error text when Windows Firewall cannot enforce
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._own = own_executables()
        self._state_file = state_file or os.path.join(
            os.path.dirname(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__)),
            "software_block_state.json")
        self._restore_exec_bits(keep=set())      # a crash may have left permissions changed

    # helpers ---------------------------------------------------------------
    def _event(self, rule: dict, action: str, **kw):
        ev = {"category": "software_block_hit", "action": action, "severity": "high" if action != "exec_bit_restored" else "info",
              "timestamp": _now(), "rule_id": rule["id"], "attempts": kw.pop("attempts", 1)}
        ev.update({k: v for k, v in kw.items() if v not in (None, "")})
        try:
            self._dispatch(ev, self._mi)
        except Exception:                                            # noqa: BLE001
            pass

    def _load_state(self) -> dict:
        try:
            with open(self._state_file, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _save_state(self, st: dict) -> None:
        try:
            with open(self._state_file, "w", encoding="utf-8") as f:
                json.dump(st, f)
        except OSError:
            pass

    def _restore_exec_bits(self, keep: set) -> None:
        if self.windows:
            return
        st = self._load_state()
        modes = st.get("exec_bits", {})
        for path, info in list(modes.items()):
            if path in keep:
                continue
            try:
                os.chmod(path, int(info["mode"]))
            except (OSError, KeyError, ValueError):
                pass
            modes.pop(path, None)
        st["exec_bits"] = modes
        self._save_state(st)

    def _refused(self, rule: dict) -> Optional[str]:
        if rule["npath"] and rule["npath"] in self._own:
            return "this is the RADIS-Agent itself — never blocked"
        if not rule["allow_critical"]:
            why = critical_reason(rule["name"], rule["path"])
            if why:
                return f"refused: {why} (needs the admin override)"
        return None

    # apply ------------------------------------------------------------------
    def apply(self, rules: list[dict]) -> dict:
        """Install exactly these rules (remove what is no longer listed). Returns
        {rule id: {"network", "run", "paths", "error", "notes", "killed"}}."""
        with self._lock:
            new = normalize_rules(rules, self.windows)
            new_ids = {r["id"] for r in new}
            for old in self.rules:                                       # unblock what disappeared
                if old["id"] not in new_ids:
                    self._remove(old)
            self.rules = new
            self._seen.clear()
            self._seen_pids.clear()
            status: dict = {}
            keep_exec = set()
            for r in new:
                s = {"network": False, "run": False, "paths": [], "error": None, "notes": [], "killed": 0}
                why = self._refused(r)
                if why:
                    s["error"] = why
                    status[str(r["id"])] = s
                    continue
                if r["run"]:
                    s["run"] = True
                    if self.windows and (r["by_name"] or r.get("match_name")):
                        img = ifeo_image(r)
                        if img:
                            ok, note = ifeo_set(self.reg, img, r["id"])
                            if ok:
                                self._ifeo[img.lower()] = r["id"]
                                s["notes"].append(f"IFEO: every start of {img} is redirected (blocks by file name)")
                            elif note:
                                s["notes"].append(note)
                        else:
                            s["notes"].append("no image file name known (sha256 only): blocked by the process watcher")
                    if not self.windows and r["remove_exec_bit"] and r["path"]:
                        if self._clear_exec_bit(r):
                            keep_exec.add(r["path"])
                            s["notes"].append("execute permission removed")
                        else:
                            s["notes"].append("could not remove the execute permission")
                if r.get("image"):
                    s["notes"].append(f"matches every program named {r['image']} (any folder, any version)")
                if r["network"]:
                    if self.windows:
                        s["network"] = True
                        if r.get("image"):
                            for p in self._known_paths(r["image"]):
                                self._paths.setdefault(r["id"], set()).add(p)
                    else:
                        if r["network"]["target"] == "ips":
                            s["network"] = True              # merged into the IP-block backend by ip_block.py
                            s["notes"].append("Linux: these addresses are dropped for every program on this machine "
                                              "while the rule is active (no per-program firewall on Linux)")
                        else:
                            s["network"] = True
                            s["notes"].append("Linux: no per-program firewall — the program is terminated when it "
                                              "opens a network connection")
                status[str(r["id"])] = s
            # keep exec bits only for rules that still want them
            st = self._load_state()
            for path in list((st.get("exec_bits") or {}).keys()):
                if path not in keep_exec:
                    self._restore_one(path, st)
            self._save_state(st)
            self.status = status
            # first pass over what is running now: kill / collect paths / firewall rules
            self.scan(initial=True)
            for r in self.rules:
                if r["network"] and self.windows and not self._refused(r):
                    self._sync_win_firewall(r)
            fw_err = None
            if self.windows and any(r["network"] for r in self.rules) and self.firewall_check:
                try:
                    fw_err = self.firewall_check()
                except Exception:                                    # noqa: BLE001
                    fw_err = None
            for r in self.rules:
                s = self.status.get(str(r["id"]))
                if s is not None:
                    s["paths"] = sorted(self._paths.get(r["id"], set()) | ({r["path"]} if r["path"] else set()))[:10]
                    if self.windows and r["network"] and not self._fw_paths.get(r["id"]):
                        s["network"] = False
                        s["notes"].append("no program path known yet — the firewall rule is added when the agent "
                                          "sees it run" + (" (sha256-only rule)" if not r.get("image") else ""))
                    if self.windows and r["network"] and fw_err and not s.get("error"):
                        s["network"] = False
                        s["notes"].append(fw_err + (" — 'Running it' still works" if r["run"] else
                                                    " — also block 'Running it', or switch the firewall on"))
            if self.rules and (self._thread is None or not self._thread.is_alive()):
                self.start()
            return self.status

    def linux_ip_entries(self) -> list[dict]:
        """Linux network rules limited to addresses → IP-block entries (tagged with the rule)."""
        if self.windows:
            return []
        out = []
        for r in self.rules:
            if r["network"] and r["network"]["target"] == "ips" and not (self.status.get(str(r["id"])) or {}).get("error"):
                for ip in r["network"]["ips"]:
                    out.append({"ip": ip, "direction": r["network"]["direction"], "sw": r["id"], "sw_name": r["name"]})
        return out

    def _clear_exec_bit(self, r: dict) -> bool:
        st = self._load_state()
        bits = st.setdefault("exec_bits", {})
        try:
            mode = os.stat(r["path"]).st_mode
            if r["path"] not in bits:
                bits[r["path"]] = {"mode": stat.S_IMODE(mode), "rule": r["id"]}
            os.chmod(r["path"], stat.S_IMODE(mode) & ~0o111)
            self._save_state(st)
            self._event(r, "exec_bit_removed", process_executable=r["path"])
            return True
        except OSError:
            return False

    def _restore_one(self, path: str, st: dict) -> None:
        info = (st.get("exec_bits") or {}).pop(path, None)
        if info:
            try:
                os.chmod(path, int(info["mode"]))
            except (OSError, ValueError):
                pass

    def _remove(self, r: dict) -> None:
        if self.windows:
            for c in win_delete_cmds(r["id"]):
                self.run(c, 30)
            img = ifeo_image(r)
            if img and self._ifeo.get(img.lower()) == r["id"]:
                ifeo_clear(self.reg, img)
                self._ifeo.pop(img.lower(), None)
        self._paths.pop(r["id"], None)
        self._fw_paths.pop(r["id"], None)
        for pid in [p for p, rid in self._net_watch.items() if rid == r["id"]]:
            self._net_watch.pop(pid, None)

    def _known_paths(self, image: str) -> list[str]:
        """Install locations Windows registers for `image` (App Paths), existing files only."""
        getter = getattr(self.reg, "app_paths", None)
        if not getter:
            return []
        try:
            out = []
            for p in getter(image) or []:
                if is_abs_win(p) and base_name(p).lower() == image.lower() and os.path.isfile(p) and p not in out:
                    out.append(p)
            return out
        except Exception:                                            # noqa: BLE001
            return []

    def _sync_win_firewall(self, r: dict) -> None:
        paths = set(self._paths.get(r["id"], set()))
        if r["path"]:
            paths.add(r["path"])
        paths = {p for p in paths if is_abs_win(p)}                 # netsh program= needs a full path
        have = self._fw_paths.get(r["id"], set())
        if not paths or paths == have:
            return
        for c in win_delete_cmds(r["id"]):
            self.run(c, 30)
        ok = set()
        for _d, argv in win_firewall_cmds(r, sorted(paths)):
            rc, out = self.run(argv, 30)
            if rc == 0:
                ok.add(argv[[a.startswith("program=") for a in argv].index(True)][len("program="):])
            else:
                s = self.status.get(str(r["id"]))
                if s is not None:
                    s["notes"].append(f"firewall rule failed: {out.strip()[:120]}")
        self._fw_paths[r["id"]] = ok
        s = self.status.get(str(r["id"]))
        if s is not None and ok:
            s["network"] = True

    # watching ---------------------------------------------------------------
    def _kill(self, proc, r: dict, action: str, **kw) -> bool:
        try:
            info = {"process_name": proc.name(), "process_executable": kw.pop("exe", None), "process_pid": proc.pid}
            try:
                info["user_name"] = proc.username()
            except Exception:                                        # noqa: BLE001
                pass
            proc.terminate()
            try:
                proc.wait(2)
            except Exception:                                        # noqa: BLE001
                proc.kill()
            s = self.status.get(str(r["id"]))
            if s is not None:
                s["killed"] = s.get("killed", 0) + 1
            self._event(r, action, **info, **kw)
            return True
        except Exception as e:                                       # noqa: BLE001
            self._event(r, "kill_failed", detail=str(e)[:200], process_pid=getattr(proc, "pid", None))
            return False

    def scan(self, initial: bool = False) -> int:
        """Check new processes against the rules; returns how many were acted on."""
        active = [r for r in self.rules if not (self.status.get(str(r["id"])) or {}).get("error")]
        if not active:
            return 0
        want_hash = any(r["sha256"] for r in active)
        acted = 0
        try:
            import psutil
        except ImportError:
            return 0
        me = os.getpid()
        # v8.9: the PID list is diffed every tick (psutil.pids() is one syscall / one /proc
        # listing); only PIDs not seen before are opened for their exe. Every FULL_SCAN_SECONDS
        # the create time of every PID is reconciled, so a PID reused between two ticks is
        # still checked. (Before: process_iter(["create_time"]) opened every process every second
        # — on Windows that is an OpenProcess, or a full enumeration, per PID per second.)
        now = time.monotonic()
        full = initial or (now - self._last_full >= FULL_SCAN_SECONDS)
        candidates = []                                           # (psutil.Process, create_time)
        if full:
            self._last_full = now
            table = None
            try:
                from utils import winproc
                table = winproc.scan()
            except Exception:                                    # noqa: BLE001
                table = None
            if table is not None:
                live = {}
                for pid, info in table.items():
                    live[pid] = info.create_time
                    if self._seen_pids.get(pid) != info.create_time:
                        candidates.append((psutil.Process(pid), info.create_time))
            else:
                live = {}
                for p in psutil.process_iter(["create_time"]):
                    ct = p.info.get("create_time")
                    live[p.pid] = ct
                    if self._seen_pids.get(p.pid) != ct:
                        candidates.append((p, ct))
            self._seen_pids = {pid: ct for pid, ct in live.items() if pid in self._seen_pids and self._seen_pids[pid] == ct}
            self._seen = {k for k in self._seen if k[0] in live and live[k[0]] == k[1]}
        else:
            current = set(psutil.pids())
            for pid in [q for q in self._seen_pids if q not in current]:
                del self._seen_pids[pid]
            for pid in current:
                if pid in self._seen_pids:
                    continue
                try:
                    pr = psutil.Process(pid)
                    candidates.append((pr, pr.create_time()))
                except Exception:                                # noqa: BLE001  gone already
                    continue
        candidates.sort(key=lambda c: c[1] or 0)                 # parents (the browser process) first
        for p, ct in candidates:
            try:
                pid = p.pid
                key = (pid, ct)
                if pid in (0, 1, me) or key in self._seen:
                    self._seen_pids[pid] = ct
                    continue
                self._seen.add(key)
                self._seen_pids[pid] = ct
                try:
                    exe = p.exe()
                except Exception:                                    # noqa: BLE001  access denied / zombie
                    exe = None
                if not exe or norm_path(exe) in self._own:
                    continue
                sha = None
                for r in active:
                    hit = bool(r["npath"] and norm_path(exe) == r["npath"]) or \
                        bool(r.get("image") and base_name(exe).lower() == r["image"])
                    if not hit and r["sha256"] and want_hash:
                        sha = sha or self._hash.sha256(exe)
                        hit = sha == r["sha256"]
                    if not hit:
                        continue
                    sha = sha or (self._hash.sha256(exe) if want_hash else None)
                    self._paths.setdefault(r["id"], set()).add(exe)
                    if r["run"]:
                        if self._kill(p, r, "killed" if initial else "blocked_start", exe=exe, process_sha256=sha):
                            acted += 1
                        break
                    if r["network"] and self.windows:
                        self._sync_win_firewall(r)
                    if r["network"] and not self.windows and r["network"]["target"] == "all":
                        self._net_watch[pid] = r["id"]
            except Exception:                                        # noqa: BLE001  process vanished
                continue
        if len(self._seen) > 20000:
            live = {(p.pid, p.info.get("create_time")) for p in psutil.process_iter(["create_time"])}
            self._seen &= live
        acted += self._check_net_watch()
        return acted

    def _check_net_watch(self) -> int:
        """Linux "all traffic": terminate a watched program that holds a network socket."""
        if not self._net_watch:
            return 0
        import psutil
        acted = 0
        byid = {r["id"]: r for r in self.rules}
        for pid, rid in list(self._net_watch.items()):
            r = byid.get(rid)
            try:
                proc = psutil.Process(pid)
                conns = proc.net_connections(kind="inet") if hasattr(proc, "net_connections") else proc.connections(kind="inet")
            except Exception:                                        # noqa: BLE001  gone
                self._net_watch.pop(pid, None)
                continue
            if not r:
                self._net_watch.pop(pid, None)
                continue
            d = r["network"]["direction"]
            hit = None
            for c in conns:
                rip = c.raddr.ip if c.raddr else None
                if rip and (rip.startswith("127.") or rip == "::1"):
                    continue
                outbound = bool(c.raddr) and c.status in ("SYN_SENT", "ESTABLISHED")
                inbound = c.status == "LISTEN" and c.laddr and not str(c.laddr.ip).startswith("127.")
                if (outbound and d in ("outbound", "both")) or (inbound and d in ("inbound", "both")):
                    hit = c
                    break
            if hit is not None:
                self._net_watch.pop(pid, None)
                if self._kill(proc, r, "blocked_connection", exe=proc.exe(),
                              remote_ip=hit.raddr.ip if hit.raddr else None,
                              remote_port=hit.raddr.port if hit.raddr else None,
                              direction="outbound" if hit.raddr else "inbound",
                              detail="terminated: network use is blocked for this program (Linux has no per-program firewall)"):
                    acted += 1
        return acted

    def _watch(self):
        while not self._stop.is_set():
            try:
                with self._lock:
                    if self.rules:
                        self.scan()
            except Exception as e:                                   # noqa: BLE001
                print(f"[software-block] watch error: {e}")
            self._stop.wait(SCAN_SECONDS)

    def start(self):
        self._stop.clear()
        self._thread = threading.Thread(target=self._watch, daemon=True, name="software-block")
        self._thread.start()

    def has_network_rules(self) -> bool:
        return any(r["network"] for r in self.rules)

    def connection_drop(self, rec: dict) -> list[dict]:
        """Windows: a dropped-packet log line carrying a pid — was it one of our program rules?"""
        out = []
        pid = rec.get("pid")
        if not pid or not self.has_network_rules():
            return out
        try:
            import psutil
            proc = psutil.Process(pid)
            exe = proc.exe()
        except Exception:                                            # noqa: BLE001
            return out
        for r in self.rules:
            if r["network"] and norm_path(exe) in {norm_path(p) for p in self._fw_paths.get(r["id"], set())}:
                net = r["network"]
                if net["direction"] != "both" and net["direction"] != rec["direction"]:
                    continue
                out.append({"category": "software_block_hit", "action": "blocked_connection", "severity": "high",
                            "timestamp": _now(), "rule_id": r["id"], "remote_ip": rec.get("remote_ip"),
                            "remote_port": rec.get("remote_port"), "direction": rec["direction"], "attempts": 1,
                            "process_name": proc.name(), "process_executable": exe, "process_pid": pid})
                break
        return out

    def cleanup_leftovers(self) -> None:
        """At start: remove rules / IFEO entries a killed previous run left behind."""
        self._restore_exec_bits(keep=set())
        if not self.windows:
            return
        rc, out = self.run(["netsh", "advfirewall", "firewall", "show", "rule", "name=all"], 90)
        names = set()
        for ln in out.splitlines():
            if WIN_PREFIX in ln and ":" in ln:
                names.add(ln.split(":", 1)[1].strip())
        for n in names:
            if n.startswith(WIN_PREFIX):
                self.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={n}"], 30)
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, IFEO_KEY, 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                i, images = 0, []
                while True:
                    try:
                        images.append(winreg.EnumKey(k, i)); i += 1
                    except OSError:
                        break
            for img in images:
                ifeo_clear(self.reg, img)
        except (ImportError, OSError):
            pass

    def clear_all(self):
        with self._lock:
            for r in self.rules:
                self._remove(r)
            self.rules = []
            self.status = {}
            self._restore_exec_bits(keep=set())

    def stop(self):
        self._stop.set()
        try:
            self.clear_all()
        except Exception:                                            # noqa: BLE001
            pass
