"""v9.27.0 - console command `software_disable`: stop a program for good on this machine (Linux).

A software block (collectors/software_block.py) terminates a blocked program each time it starts. That is not the
end of it when something keeps starting it again - a cron line, a systemd unit, a line in a shell start-up file,
a shell loop: the program still runs for a moment each time, and may reach the network in that moment. This
command finds what starts it and switches that off.

  mode "scan"   nothing is changed. Returns the running instances, the processes that launch it, every entry
                that would start it again (`findings`), the files next to it and the addresses it talks to.
  mode "apply"  for the findings the operator ticked (`items` = their ids), in this order:
                  1. the start entries are switched off  - a cron / shell line is commented out with a marker,
                     a systemd unit is stopped, disabled and its file renamed (a copy of each file is kept);
                  2. the launchers and the running instances are killed;
                  3. with `lock_file` the program file loses every permission and is made immutable (chattr +i),
                     so it cannot be started, replaced or made executable again. It is NOT deleted: evidence.
                Everything done is written to software_disable_state.json next to the agent.
  mode "undo"   puts back what one apply (`id`) changed.

Which lines count: a line that names the program's full path, or - only when the program lies in a private
folder (inside a home folder, /tmp, /var/tmp or /dev/shm) - that folder. Only the lines found are touched,
never the rest of a file. Refused: this agent, system-critical programs, a path that is not absolute.
"""
from __future__ import annotations

import hashlib
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from typing import Callable, Optional

from utils.commands import register

MARK = "# RADIS-DISABLED"
MAX_FILE = 1024 * 1024
MAX_FINDINGS = 200
UNIT_SUFFIX = ".radis-disabled"
PRIVATE_BASES = ("/tmp", "/var/tmp", "/dev/shm")
SHELL_FILES = (".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".kshrc", ".cshrc", ".login")
UNIT_EXT = (".service", ".timer", ".path", ".socket")
# a process that merely NAMES the program on its command line is killed only when it is one of these (a shell loop
# or a script that restarts it) - never an editor, a pager or a tool somebody is looking at the files with
LAUNCHERS = {"sh", "bash", "dash", "ash", "zsh", "ksh", "csh", "tcsh", "nohup", "setsid", "timeout", "watch", "env", "nice", "ionice"}


def _run(cmd: list, timeout: float = 20) -> tuple:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr).strip()
    except (OSError, subprocess.SubprocessError) as e:
        return 1, str(e)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _state_dir() -> str:
    return os.path.dirname(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__))


class Disabler:
    """`root` lets the tests run against a temporary tree; on a real machine it is "/"."""

    def __init__(self, root: str = "/", runner: Callable = _run, state_dir: Optional[str] = None, homes: Optional[list] = None,
                 procs: Optional[Callable] = None, killer: Optional[Callable] = None):
        self.root = root.rstrip("/") or ""
        self.run = runner
        self.state_dir = state_dir or _state_dir()
        self._homes = homes
        self._procs = procs
        self._killer = killer

    # ---- paths --------------------------------------------------------------
    def real(self, path: str) -> str:
        """A path of the machine -> where it is on disk (the tests' temporary tree)."""
        return self.root + path

    def homes(self) -> list:
        """[(user, home)] of the accounts that have a home folder."""
        if self._homes is not None:
            return self._homes
        out, seen = [], set()
        try:
            for p in pwd.getpwall():
                if p.pw_dir and p.pw_dir not in seen and p.pw_dir != "/" and os.path.isdir(p.pw_dir):
                    seen.add(p.pw_dir)
                    out.append((p.pw_name, p.pw_dir))
        except Exception:  # noqa: BLE001
            pass
        return out[:500]

    def private_dir(self, d: str) -> bool:
        """True when the folder belongs to this program alone, as far as a path can tell: below a home folder,
        /tmp, /var/tmp or /dev/shm - and not one of those folders itself."""
        d = d.rstrip("/")
        for base in PRIVATE_BASES + tuple(h.rstrip("/") for _, h in self.homes()):
            if d != base and d.startswith(base + "/"):
                return True
        return False

    def needles(self, path: str) -> list:
        """[(regex, only_for_user | None)] - what a line must contain to count as starting this program."""
        out = [(re.compile(re.escape(path) + r"(?![\w.\-])"), None)]
        d = os.path.dirname(path)
        if self.private_dir(d):
            out.append((re.compile(re.escape(d) + r"(?![\w.\-])"), None))
            for user, home in self.homes():
                h = home.rstrip("/")
                if d.startswith(h + "/"):
                    rel = re.escape(d[len(h) + 1:])
                    out.append((re.compile(r"(?:~|\$HOME|\$\{HOME\})/" + rel + r"(?![\w.\-])"), user))
        return out

    # ---- where programs are started from -------------------------------------
    def sources(self) -> list:
        """[(kind, file, user | None)] of every file that can start a program by itself."""
        out = []

        def each(kind, d, user=None, ext=None, deep=False):
            rd = self.real(d)
            if not os.path.isdir(rd):
                return
            walker = os.walk(rd) if deep else [(rd, [], os.listdir(rd))]
            for base, _dirs, names in walker:
                for n in sorted(names):
                    if n.endswith(UNIT_SUFFIX) or (ext and not n.endswith(ext)):
                        continue
                    f = os.path.join(base, n)
                    if os.path.isfile(f) and not os.path.islink(f):
                        out.append((kind, f[len(self.root):], user if user is not None else (n if kind == "cron" and d.startswith("/var/spool") else None)))

        for d in ("/var/spool/cron", "/var/spool/cron/crontabs", "/var/spool/cron/tabs"):
            each("cron", d)
        for f in ("/etc/crontab", "/etc/anacrontab"):
            if os.path.isfile(self.real(f)):
                out.append(("cron", f, None))
        for d in ("/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"):
            each("cron", d, user="")
        for d in ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system"):
            each("systemd", d, user="", ext=UNIT_EXT, deep=True)
        for f in ("/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/rc.local", "/etc/rc.d/rc.local"):
            if os.path.isfile(self.real(f)):
                out.append(("shell", f, None))
        each("shell", "/etc/profile.d", user="")
        each("initscript", "/etc/init.d", user="")
        for user, home in self.homes():
            for n in SHELL_FILES:
                if os.path.isfile(self.real(os.path.join(home, n))):
                    out.append(("shell", os.path.join(home, n), user))
            each("systemd", os.path.join(home, ".config/systemd/user"), user=user, ext=UNIT_EXT, deep=True)
            each("autostart", os.path.join(home, ".config/autostart"), user=user, ext=".desktop")
        return [(k, f, (u or None)) for k, f, u in out]

    def findings(self, path: str) -> list:
        needles = self.needles(path)
        out = []
        for kind, f, user in self.sources():
            try:
                if os.path.getsize(self.real(f)) > MAX_FILE:
                    continue
                with open(self.real(f), "r", encoding="utf-8", errors="replace") as fh:
                    lines = fh.read().split("\n")
            except OSError:
                continue
            hits = []
            for i, text in enumerate(lines, 1):
                s = text.strip()
                if not s or s.startswith("#"):
                    continue
                if any(rx.search(text) and (only is None or only == user) for rx, only in needles):
                    hits.append((i, text))
            if not hits:
                continue
            if kind in ("systemd", "autostart"):          # the whole unit / entry is switched off, not one line
                fid = hashlib.sha1(f"{kind}|{f}".encode()).hexdigest()[:12]
                out.append({"id": fid, "kind": kind, "file": f, "line": hits[0][0], "text": hits[0][1].strip()[:300], "user": user,
                            "unit": os.path.basename(f), "action": "stop, disable and rename the unit file" if kind == "systemd" else "rename the autostart file"})
            else:
                for i, text in hits:
                    fid = hashlib.sha1(f"{kind}|{f}|{text}".encode()).hexdigest()[:12]
                    out.append({"id": fid, "kind": kind, "file": f, "line": i, "text": text.strip()[:300], "user": user,
                                "action": "comment the line out"})
            if len(out) >= MAX_FINDINGS:
                break
        return out[:MAX_FINDINGS]

    # ---- processes ----------------------------------------------------------
    def processes(self, path: str) -> tuple:
        """(instances, launchers): what runs the program, and what else names it on its command line."""
        if self._procs is not None:
            return self._procs(path)
        import psutil
        d = os.path.dirname(path)
        private = self.private_dir(d)
        needles = [rx for rx, _ in self.needles(path)]
        me = os.getpid()
        inst, launch = [], []
        for p in psutil.process_iter(["pid", "name", "exe", "cmdline", "username", "ppid", "create_time"]):
            i = p.info
            if i["pid"] in (0, 1, me):
                continue
            exe = (i.get("exe") or "").replace(" (deleted)", "")
            cmd = " ".join(i.get("cmdline") or [])
            row = {"pid": i["pid"], "name": i.get("name"), "exe": exe or None, "user": i.get("username"), "cmdline": cmd[:400],
                   "ppid": i.get("ppid"), "create_time": i.get("create_time")}
            if exe and (exe == path or (private and exe.startswith(d + "/"))):
                parents, cur = [], p
                for _ in range(5):
                    try:
                        cur = cur.parent()
                        if cur is None or cur.pid <= 1:
                            break
                        parents.append({"pid": cur.pid, "name": cur.name(), "cmdline": " ".join(cur.cmdline())[:200]})
                    except Exception:  # noqa: BLE001
                        break
                row["parents"] = parents
                try:
                    row["remotes"] = sorted({f"{c.raddr.ip}:{c.raddr.port}" for c in p.net_connections(kind="inet") if c.raddr})[:20]
                except Exception:  # noqa: BLE001
                    row["remotes"] = []
                inst.append(row)
            elif cmd and any(rx.search(cmd) for rx in needles):
                row["launcher"] = True
                launch.append(row)
        return inst, launch

    def kill(self, rows: list) -> list:
        if self._killer is not None:
            return self._killer(rows)
        import psutil
        from collectors import response_actions as RA
        from collectors import software_block as SB
        own, mine = RA.own_pids(), SB.own_executables()
        out = []
        for r in rows:
            res = {"pid": r["pid"], "name": r.get("name"), "killed": False, "error": None}
            try:
                p = psutil.Process(r["pid"])
                name = (p.name() or "").lower()
                exe = r.get("exe") or ""
                if r.get("create_time") and abs(p.create_time() - r["create_time"]) > 1:
                    res["error"] = "the pid belongs to another process now"
                elif p.pid in RA.PROTECTED_PIDS or p.pid in own or (exe and SB.norm_path(exe) in mine):
                    res["error"] = "this is the operating system or the RADIS agent"
                elif r.get("launcher") and not (name in LAUNCHERS or name.startswith(("python", "perl"))):
                    res["error"] = "left running: it only names the program on its command line and is not a shell or a script interpreter"
                elif not r.get("launcher") and SB.critical_reason(name, exe):
                    res["error"] = SB.critical_reason(name, exe)
                else:
                    p.kill()
                    p.wait(timeout=5)
                    res["killed"] = True
            except psutil.NoSuchProcess:
                res["killed"] = True
            except Exception as e:  # noqa: BLE001
                res["error"] = f"{type(e).__name__}: {e}"
            out.append(res)
        return out

    # ---- refusals -----------------------------------------------------------
    def refused(self, path) -> Optional[str]:
        if not isinstance(path, str) or not path.startswith("/") or "\x00" in path or "\n" in path or len(path) > 4096:
            return "give the program's full path (it starts with /)"
        if os.path.normpath(path) != path or path.endswith("/"):
            return "the path must be the program file itself, written without . or .. parts"
        from collectors import software_block as SB
        if path in SB.own_executables() or os.path.basename(path) in ("linux_agent", "sentinel-agent"):
            return "this is the RADIS agent itself"
        why = SB.critical_reason(os.path.basename(path), path)
        if why:
            return f"refused: {why}"
        if os.path.isdir(self.real(path)):
            return "this is a folder, not a program file"
        return None

    # ---- scan ---------------------------------------------------------------
    def file_state(self, path: str) -> dict:
        rp = self.real(path)
        if not os.path.lexists(rp):
            return {"exists": False}
        st = os.lstat(rp)
        rc, out = self.run(["lsattr", "-d", rp])
        return {"exists": True, "mode": oct(stat.S_IMODE(st.st_mode)), "size": st.st_size, "mtime": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
                "immutable": bool(rc == 0 and out and "i" in out.split()[0]), "executable": bool(st.st_mode & 0o111)}

    def scan(self, path: str) -> dict:
        why = self.refused(path)
        if why:
            return {"success": False, "error": why}
        d = os.path.dirname(path)
        private = self.private_dir(d)
        inst, launch = self.processes(path)
        files = []
        if private and os.path.isdir(self.real(d)):
            for n in sorted(os.listdir(self.real(d)))[:50]:
                try:
                    st = os.lstat(os.path.join(self.real(d), n))
                    files.append({"name": n, "size": st.st_size, "mode": oct(stat.S_IMODE(st.st_mode)), "mtime": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat()})
                except OSError:
                    continue
        return {"success": True, "path": path, "dir": d, "private_dir": private, "file": self.file_state(path), "processes": inst, "launchers": launch,
                "findings": self.findings(path), "files": files, "remotes": sorted({r for p in inst for r in p.get("remotes", [])}),
                "sources_checked": len(self.sources())}

    # ---- state --------------------------------------------------------------
    def _state_file(self) -> str:
        return os.path.join(self.state_dir, "software_disable_state.json")

    def load_state(self) -> dict:
        try:
            with open(self._state_file(), "r", encoding="utf-8") as fh:
                d = json.load(fh)
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def save_state(self, st: dict) -> None:
        tmp = self._state_file() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(st, fh, indent=1)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self._state_file())

    def _backup(self, did: str, f: str) -> Optional[str]:
        d = os.path.join(self.state_dir, "software_disable_backups", did)
        os.makedirs(d, mode=0o700, exist_ok=True)
        dst = os.path.join(d, hashlib.sha1(f.encode()).hexdigest()[:16])
        if not os.path.exists(dst):
            shutil.copy2(self.real(f), dst)
            os.chmod(dst, 0o600)
        return dst

    # ---- apply --------------------------------------------------------------
    def _comment_line(self, f: str, text: str, did: str) -> Optional[str]:
        """Comments out the line with exactly this text. Written in place: owner, mode and inode stay."""
        rf = self.real(f)
        with open(rf, "r", encoding="utf-8", errors="surrogateescape") as fh:
            lines = fh.read().split("\n")
        for i, line in enumerate(lines):
            if line.strip()[:300] == text and not line.lstrip().startswith("#"):
                lines[i] = f"{MARK} {did}: {line}"
                with open(rf, "r+", encoding="utf-8", errors="surrogateescape") as fh:
                    fh.seek(0)
                    fh.write("\n".join(lines))
                    fh.truncate()
                try:                                   # cron re-reads a table when its folder changes
                    os.utime(os.path.dirname(rf), None)
                except OSError:
                    pass
                return None
        return "the line is not there any more (the file changed since the scan)"

    def _disable_unit(self, f: str, user: Optional[str]) -> tuple:
        unit, rf, notes = os.path.basename(f), self.real(f), []
        if not user:
            for cmd in (["systemctl", "disable", "--now", unit], ["systemctl", "kill", unit]):
                rc, out = self.run(cmd)
                if rc != 0 and cmd[1] == "disable":
                    notes.append(f"systemctl disable --now: {out[:160] or 'failed'}")
        os.rename(rf, rf + UNIT_SUFFIX)
        if not user:
            self.run(["systemctl", "daemon-reload"])
        return None, notes

    def apply(self, path: str, items: list, kill: bool = True, lock_file: bool = True) -> dict:
        why = self.refused(path)
        if why:
            return {"success": False, "error": why}
        did = uuid.uuid4().hex[:10]
        wanted = set(items or [])
        found = {f["id"]: f for f in self.findings(path)}
        steps, entries = [], []
        for fid in sorted(wanted):
            f = found.get(fid)
            if not f:
                steps.append({"step": "entry", "id": fid, "ok": False, "detail": "this entry is not there any more - scan again"})
                continue
            label = f"{f['file']}" + ("" if f["kind"] in ("systemd", "autostart") else f" line {f['line']}")
            try:
                backup = self._backup(did, f["file"])
                if f["kind"] in ("systemd", "autostart"):
                    err, notes = (self._disable_unit(f["file"], f.get("user")) if f["kind"] == "systemd" else (os.rename(self.real(f["file"]), self.real(f["file"]) + UNIT_SUFFIX), []))
                    err = None
                    entries.append({"kind": f["kind"], "file": f["file"], "renamed": f["file"] + UNIT_SUFFIX, "user": f.get("user"), "backup": backup})
                    steps.append({"step": "entry", "id": fid, "ok": True, "detail": f"{label}: switched off and renamed to {os.path.basename(f['file'])}{UNIT_SUFFIX}" + ("; " + "; ".join(notes) if notes else "")})
                else:
                    err = self._comment_line(f["file"], f["text"], did)
                    if err:
                        steps.append({"step": "entry", "id": fid, "ok": False, "detail": f"{label}: {err}"})
                        continue
                    entries.append({"kind": f["kind"], "file": f["file"], "text": f["text"], "backup": backup})
                    steps.append({"step": "entry", "id": fid, "ok": True, "detail": f"{label}: commented out"})
            except OSError as e:
                steps.append({"step": "entry", "id": fid, "ok": False, "detail": f"{label}: {e.strerror or e}"})
        killed = []
        if kill:
            inst, launch = self.processes(path)
            killed = self.kill(launch + inst)
            for k in killed:
                steps.append({"step": "kill", "ok": bool(k["killed"]), "detail": f"{k.get('name') or 'process'} (pid {k['pid']}): " + ("killed" if k["killed"] else f"not killed - {k['error']}")})
        lock = None
        rp = self.real(path)
        if lock_file and os.path.isfile(rp) and not os.path.islink(rp):
            try:
                mode = stat.S_IMODE(os.lstat(rp).st_mode)
                before = self.file_state(path)
                os.chmod(rp, 0)
                rc, out = self.run(["chattr", "+i", rp])
                lock = {"mode": mode, "immutable_set": rc == 0 and not before.get("immutable"), "was_immutable": bool(before.get("immutable"))}
                steps.append({"step": "lock", "ok": True, "detail": f"{path}: all permissions removed" + (", made immutable (chattr +i)" if rc == 0 else f"; chattr +i did not work ({out[:120] or 'not available on this file system'}) - the owner could give the permissions back")})
            except OSError as e:
                steps.append({"step": "lock", "ok": False, "detail": f"{path}: {e.strerror or e}"})
        elif lock_file:
            steps.append({"step": "lock", "ok": False, "detail": f"{path}: no such file now - nothing to lock"})
        st = self.load_state()
        st[did] = {"id": did, "path": path, "at": _now(), "entries": entries, "lock": lock}
        try:
            self.save_state(st)
        except OSError as e:
            steps.append({"step": "state", "ok": False, "detail": f"could not save the undo information: {e.strerror or e}"})
        time.sleep(0.2)
        inst, launch = self.processes(path)
        return {"success": True, "id": did, "path": path, "steps": steps, "done": sum(1 for s in steps if s["ok"]), "failed": sum(1 for s in steps if not s["ok"]),
                "still_running": [{"pid": r["pid"], "name": r.get("name")} for r in inst], "remaining": self.findings(path), "file": self.file_state(path)}

    # ---- undo ---------------------------------------------------------------
    def undo(self, did) -> dict:
        st = self.load_state()
        rec = st.get(did) if isinstance(did, str) else None
        if not rec:
            return {"success": False, "error": "nothing is recorded under this id on this agent"}
        steps = []
        lock = rec.get("lock")
        rp = self.real(rec["path"])
        if lock and os.path.lexists(rp):
            if lock.get("immutable_set"):
                rc, out = self.run(["chattr", "-i", rp])
                if rc != 0:
                    steps.append({"step": "lock", "ok": False, "detail": f"chattr -i: {out[:160]}"})
            try:
                os.chmod(rp, int(lock.get("mode") or 0))
                steps.append({"step": "lock", "ok": True, "detail": f"{rec['path']}: permissions put back ({oct(int(lock.get('mode') or 0))})"})
            except OSError as e:
                steps.append({"step": "lock", "ok": False, "detail": f"{rec['path']}: {e.strerror or e}"})
        for e in rec.get("entries") or []:
            try:
                if e.get("renamed"):
                    os.rename(self.real(e["renamed"]), self.real(e["file"]))
                    if e["kind"] == "systemd" and not e.get("user"):
                        self.run(["systemctl", "daemon-reload"])
                    steps.append({"step": "entry", "ok": True, "detail": f"{e['file']}: put back (not started and not enabled - do that yourself if you want it)"})
                    continue
                rf = self.real(e["file"])
                with open(rf, "r", encoding="utf-8", errors="surrogateescape") as fh:
                    lines = fh.read().split("\n")
                prefix, hit = f"{MARK} {did}: ", False
                for i, line in enumerate(lines):
                    if line.startswith(prefix):
                        lines[i], hit = line[len(prefix):], True
                if hit:
                    with open(rf, "r+", encoding="utf-8", errors="surrogateescape") as fh:
                        fh.seek(0)
                        fh.write("\n".join(lines))
                        fh.truncate()
                    try:
                        os.utime(os.path.dirname(rf), None)
                    except OSError:
                        pass
                steps.append({"step": "entry", "ok": hit, "detail": f"{e['file']}: " + ("line put back" if hit else "the commented line is not there any more")})
            except OSError as x:
                steps.append({"step": "entry", "ok": False, "detail": f"{e['file']}: {x.strerror or x}"})
        if all(s["ok"] for s in steps):
            st.pop(did, None)
            try:
                self.save_state(st)
            except OSError:
                pass
        return {"success": True, "id": did, "path": rec["path"], "steps": steps, "done": sum(1 for s in steps if s["ok"]), "failed": sum(1 for s in steps if not s["ok"])}


def software_disable(args: Optional[dict] = None, disabler: Optional[Disabler] = None) -> dict:
    args = args or {}
    if sys.platform != "linux" and disabler is None:
        return {"success": False, "error": "Disable permanently works on Linux agents in this release. On Windows use Block software (it stops every start of the program)."}
    d = disabler or Disabler()
    mode = args.get("mode") or "scan"
    try:
        if mode == "scan":
            return d.scan(args.get("path"))
        if mode == "apply":
            items = args.get("items")
            if items is not None and not (isinstance(items, list) and all(isinstance(x, str) for x in items)):
                return {"success": False, "error": "items must be a list of finding ids"}
            return d.apply(args.get("path"), items or [], kill=args.get("kill", True) is not False, lock_file=args.get("lock_file", True) is not False)
        if mode == "undo":
            return d.undo(args.get("id"))
        if mode == "list":
            return {"success": True, "records": list(d.load_state().values())}
    except Exception as e:  # noqa: BLE001 - the console gets the reason, the agent keeps running
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    return {"success": False, "error": f"unknown mode {mode!r}"}


register("software_disable", software_disable)
