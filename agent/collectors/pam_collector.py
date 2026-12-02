"""
collectors/pam_collector.py — Linux PAM monitoring (v9.1.1).

Started by auth_collector.create_auth_collector on Linux (agent.py needs no new
line). auth_collector keeps sending the plain `authentication` events; this
collector produces the richer `pam_event` stream the Identity page and the
PAM-* rules work on (every facility of /etc/pam.d: login, sshd, su, sudo,
cron, gdm / sddm / lightdm, polkit, vsftpd, cockpit … — the service name of
the pam_*(service:type) prefix is kept in detail.service):

  pam_auth      sshd Accepted / Failed (auth method: publickey, password,
                keyboard-interactive, gssapi), pam_unix / pam_sss authentication
                failures of any service, login FAILED LOGIN, pam_faillock /
                pam_tally2 lockouts
  pam_session   session opened / closed (pam_unix, systemd-logind) paired by
                (service, user, pid) → the close event carries duration_s;
                root logins are flagged
  sudo          command, target user, tty, pwd, result (ok / not allowed / not
                in sudoers / N incorrect password attempts / pam auth failure)
  su            Successful / FAILED su (Debian and RHEL wording)
  passwd        pam_unix(passwd:chauthtok) password changed / failures, chage
  account       useradd / userdel / usermod / gpasswd / groupadd, account or
                password expiry messages, sudoers grants added or removed and
                new UID-0 accounts found by the snapshot
  config        PAM configuration drift: /etc/pam.d/*, /etc/security/{limits,
                access,faillock,pwquality}.conf, /etc/login.defs, /etc/sudoers +
                /etc/sudoers.d — hashed at start, re-checked within seconds
                (watchdog when available, a 60 s poll otherwise) and every 6 h;
                a change produces one event with a sanitised unified diff
                (lines with passwords / keys / tokens are redacted)

Sources: /var/log/auth.log (Debian) or /var/log/secure (RHEL) tailed with
utils.tailer; when neither exists, `journalctl -o json -f` on the auth /
authpriv facilities (systemd-only hosts). Syslog, RFC 3339 and journald JSON
timestamps are all understood.

Every 6 h (and on the `pam_snapshot` command) one `pam_inventory` event:
findings from the configuration (no faillock, nullok, pam_permit in auth,
minlen < 12, PASS_MAX_DAYS > 365, NOPASSWD sudo, …), /etc/passwd + /etc/shadow
facts (UID-0 accounts beyond root, empty passwords, password aging as `chage
-l` reports it — last change, max days, expiry —, shells on system accounts;
NEVER a hash), sudoers grants, SSH authorized_keys per user (type, fingerprint,
comment, options such as command= / from=; a key not seen in the previous
snapshot raises an `ssh_key_added` account event), the wtmp / btmp / lastlog
view (`last -F`, `lastb -F`, `lastlog`: last logins, failed logins, never-
logged-in accounts), the faillock / pam_tally2 counters and the config hashes.
"""
from __future__ import annotations

import difflib
import glob
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

SNAPSHOT_INTERVAL = 6 * 3600.0
SNAPSHOT_START_DELAY = 90.0
DRIFT_POLL_SECONDS = 60.0
FAILLOCK_POLL_SECONDS = 300.0
SCHEMA = 1
MAX_FILE_BYTES = 256 * 1024
MAX_DIFF_LINES = 400
MAX_ACCOUNTS = 5000

LOG_CANDIDATES = ["/var/log/auth.log", "/var/log/secure"]
CONFIG_GLOBS = ["/etc/pam.d/*", "/etc/security/limits.conf", "/etc/security/access.conf",
                "/etc/security/faillock.conf", "/etc/security/pwquality.conf", "/etc/login.defs",
                "/etc/sudoers", "/etc/sudoers.d/*"]
MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
SYSTEM_SHELLS = {"/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/usr/bin/false", "/bin/sync", "/sbin/halt",
                 "/sbin/shutdown", "/usr/sbin/halt", "/usr/sbin/shutdown", "/bin/nologin", "/usr/bin/nologin"}
INTERACTIVE_SERVICES = {"sshd", "login", "gdm", "gdm-password", "lightdm", "sddm", "xdm", "kdm", "cockpit", "vsftpd", "ftp"}
NON_INTERACTIVE = {"cron", "crond", "systemd-user", "runuser", "runuser-l", "atd", "polkit-1", "sudo-i"}
REDACT = re.compile(r"(password|passwd|secret|token|api[_-]?key|private[_-]?key|credential|auth[_-]?key)\s*[=:]\s*\S+", re.I)

# ── line parsing ──────────────────────────────────────────────────────────
SYSLOG_RE = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>\S+)\s+(?P<prog>[^\[\]:\s]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")
PAM_RE = re.compile(r"(?P<module>pam_\w+)\((?P<service>[\w.-]+):(?P<type>auth|account|session|password|chauthtok)\):\s*(?P<rest>.*)")
KV_RE = re.compile(r"(\w+)=(\S*)")

PATTERNS = {
    "ssh_accept": re.compile(r"^Accepted (?P<method>[\w-]+(?:/[\w-]+)?) for (?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+) port (?P<port>\d+)"),
    "ssh_fail": re.compile(r"^Failed (?P<method>[\w-]+(?:/[\w-]+)?) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+) port (?P<port>\d+)"),
    "ssh_invalid": re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>[\d.a-fA-F:]+)(?: port (?P<port>\d+))?"),
    "ssh_maxauth": re.compile(r"^(?:error: )?maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+)"),
    "sudo_cmd": re.compile(r"^\s*(?P<user>\S+)\s*:\s*(?:(?P<reason>[^;]*?)\s*;\s*)?TTY=(?P<tty>\S+)\s*;\s*PWD=(?P<pwd>\S+)\s*;\s*USER=(?P<target>\S+)\s*;(?:\s*GROUP=\S+\s*;)?\s*COMMAND=(?P<cmd>.*)$"),
    "sudo_fail": re.compile(r"^\s*(?P<user>\S+)\s*:\s*(?P<n>\d+) incorrect password attempts?\s*;\s*TTY=(?P<tty>\S+)\s*;\s*PWD=(?P<pwd>\S+)\s*;\s*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.*)$"),
    "sudo_notallowed": re.compile(r"^\s*(?P<user>\S+)\s*:\s*(?P<reason>command not allowed|user NOT in sudoers|user NOT authorized on host|a password is required|3 incorrect password attempts)\s*;\s*TTY=(?P<tty>\S+)\s*;\s*PWD=(?P<pwd>\S+)\s*;\s*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.*)$"),
    "su_ok_deb": re.compile(r"^(?:\(to (?P<target2>\S+)\) (?P<user2>\S+) on (?P<tty2>\S+)|Successful su for (?P<target>\S+) by (?P<user>\S+))"),
    "su_fail": re.compile(r"^FAILED (?:su|SU) (?:for (?P<target>\S+) by (?P<user>\S+)|\(to (?P<target2>\S+)\) (?P<user2>\S+) on (?P<tty2>\S+))"),
    "login_fail": re.compile(r"^FAILED LOGIN(?: \((?P<n>\d+)\))?(?: SESSION)? (?:on|FROM) '?(?P<tty>[^']+)'? FOR '?(?P<user>[^',]+)'?,?\s*(?P<reason>.*)$"),
    "login_ok": re.compile(r"^(?:ROOT LOGIN(?: ON (?P<tty0>\S+))?|LOGIN ON (?P<tty>\S+) BY (?P<user>\S+))"),
    "logind_new": re.compile(r"^New session (?P<sid>\S+) of user (?P<user>\S+)\.?$"),
    "logind_removed": re.compile(r"^Removed session (?P<sid>\S+)\.?$"),
    "useradd": re.compile(r"^new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+), GID=(?P<gid>\d+), home=(?P<home>[^,]+), shell=(?P<shell>\S+)"),
    "userdel": re.compile(r"^delete user '(?P<user>[^']+)'"),
    "usermod_group": re.compile(r"^add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'"),
    "usermod_shell": re.compile(r"^change user '(?P<user>[^']+)' shell from '(?P<old>[^']*)' to '(?P<new>[^']*)'"),
    "gpasswd": re.compile(r"^user (?P<user>\S+) added by (?P<by>\S+) to group (?P<group>\S+)"),
    "gpasswd_rm": re.compile(r"^user (?P<user>\S+) removed by (?P<by>\S+) from group (?P<group>\S+)"),
    "groupadd": re.compile(r"^new group: name=(?P<group>[^,]+), GID=(?P<gid>\d+)"),
    "passwd_changed": re.compile(r"^password changed for (?P<user>\S+)"),
    "chage": re.compile(r"^changed password expiry for (?P<user>\S+)"),
    "faillock_lock": re.compile(r"^Consecutive login failures for user (?P<user>\S+) account temporarily locked"),
    "tally2": re.compile(r"^user (?P<user>\S+) \((?P<uid>\d+)\) tally (?P<n>\d+), deny (?P<deny>\d+)"),
    "tally2_lock": re.compile(r"^user (?P<user>\S+) \((?P<uid>\d+)\) has (?P<n>\d+) failed logins? - account is locked"),
    "account_expired": re.compile(r"^(?:account (?P<user>\S+) has expired|expired password for user (?P<user2>\S+)|account (?P<user3>\S+) has password changed in future|password for user (?P<user4>\S+) will expire in (?P<days>\d+) days?)"),
    "session_open": re.compile(r"^session opened for user (?P<user>[^\s(]+)(?:\(uid=(?P<uid>\d+)\))? by (?:(?P<by>[^\s(]*))?\(uid=(?P<byuid>\d+)\)"),
    "session_close": re.compile(r"^session closed for user (?P<user>\S+)"),
    "auth_failure": re.compile(r"^authentication failure;"),
    "auth_error": re.compile(r"^auth could not identify password for \[(?P<user>[^\]]+)\]"),
    "check_pass": re.compile(r"^check pass; user unknown"),
    "bad_user": re.compile(r"^bad username \[(?P<user>[^\]]+)\]"),
}


def _local_to_utc(dt_naive: datetime) -> datetime:
    try:
        return dt_naive.astimezone().astimezone(timezone.utc)      # naive = local time
    except (ValueError, OverflowError):
        return dt_naive.replace(tzinfo=timezone.utc)


def parse_timestamp(ts: str, now: Optional[datetime] = None) -> datetime:
    """'Nov  5 10:01:02' (local, no year), '2026-11-05T10:01:02.123+05:30' or journald µs epoch → aware UTC."""
    now = now or datetime.now(timezone.utc)
    ts = (ts or "").strip()
    if ts.isdigit() and len(ts) >= 15:
        return datetime.fromtimestamp(int(ts) / 1_000_000, tz=timezone.utc)
    m = re.match(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$", ts)
    if m:
        mon = MONTHS.get(m.group(1), now.month)
        try:
            dt = datetime(now.year, mon, int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)))
        except ValueError:
            return now
        dt = _local_to_utc(dt)
        if dt > now + timedelta(days=2):                              # December lines read in January
            dt = _local_to_utc(dt.replace(year=now.year - 1, tzinfo=None))
        return dt
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else _local_to_utc(dt)
    except ValueError:
        return now


def parse_journal_json(line: str) -> Optional[dict]:
    """One `journalctl -o json` line → {"ts", "host", "prog", "pid", "msg"} or None."""
    try:
        j = json.loads(line)
    except ValueError:
        return None
    if not isinstance(j, dict):
        return None
    msg = j.get("MESSAGE")
    if isinstance(msg, list):                                         # binary / non-UTF8 messages come as byte arrays
        try:
            msg = bytes(msg).decode("utf-8", "replace")
        except (TypeError, ValueError):
            msg = ""
    prog = j.get("SYSLOG_IDENTIFIER") or j.get("_COMM") or ""
    pid = j.get("SYSLOG_PID") or j.get("_PID")
    ts = j.get("__REALTIME_TIMESTAMP") or j.get("_SOURCE_REALTIME_TIMESTAMP") or ""
    return {"ts": str(ts), "host": j.get("_HOSTNAME"), "prog": str(prog), "pid": str(pid) if pid else None, "msg": str(msg or "")}


def split_line(line: str) -> Optional[dict]:
    """A syslog / RFC 3339 auth log line or a journald JSON line → {"ts", "host", "prog", "pid", "msg"}."""
    line = (line or "").strip()
    if not line:
        return None
    if line.startswith("{"):
        return parse_journal_json(line)
    m = SYSLOG_RE.match(line)
    if not m:
        return {"ts": "", "host": None, "prog": "", "pid": None, "msg": line}
    return {"ts": m.group("ts"), "host": m.group("host"), "prog": m.group("prog"), "pid": m.group("pid"), "msg": m.group("msg")}


def _kv(rest: str) -> dict:
    return {k: v for k, v in KV_RE.findall(rest or "")}


class SessionTracker:
    """Pairs `session opened` with `session closed` by (service, user, pid) so the close event carries the
    duration; a session never closed is forgotten after MAX_AGE."""
    MAX_AGE = 30 * 86400

    def __init__(self):
        self.open: dict[tuple, dict] = {}

    def opened(self, key: tuple, ts: datetime, info: dict):
        self.open[key] = {"ts": ts, **info}
        if len(self.open) > 5000:
            cutoff = ts - timedelta(seconds=self.MAX_AGE)
            self.open = {k: v for k, v in self.open.items() if v["ts"] >= cutoff}

    def closed(self, key: tuple, ts: datetime) -> Optional[dict]:
        o = self.open.pop(key, None)
        if o is None:                                                 # try without the pid (logind style)
            for k in list(self.open):
                if k[:2] == key[:2]:
                    o = self.open.pop(k)
                    break
        if o is None:
            return None
        return {**o, "duration_s": max(0, int((ts - o["ts"]).total_seconds()))}


def _base(cat: str, action: str, outcome: str, severity: str, ts: datetime, parts: dict, **fields) -> dict:
    ev = {"category": "pam_event", "type": "identity", "source": "linux_pam", "collector": "pam",
          "identity_category": cat, "action": action, "outcome": outcome, "severity": severity,
          "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "computer": parts.get("host"),
          "process_name": parts.get("prog") or None, "process_pid": int(parts["pid"]) if (parts.get("pid") or "").isdigit() else None,
          "detail": {}}
    for k, v in fields.items():
        if k == "detail":
            ev["detail"].update({kk: vv for kk, vv in v.items() if vv not in (None, "")})
        elif v not in (None, ""):
            ev[k] = v
    # flat aliases for the threat policy engine
    ev.setdefault("username", ev.get("target_user") or ev.get("subject_user"))
    if ev.get("source_ip"):
        ev["auth_source_ip"] = ev["source_ip"]
    return ev


def parse_pam_line(line: str, tracker: Optional[SessionTracker] = None, now: Optional[datetime] = None) -> list[dict]:
    """One log line → zero or more identity events (dicts ready for dispatch)."""
    parts = split_line(line)
    if not parts or not parts.get("msg"):
        return []
    now = now or datetime.now(timezone.utc)
    ts = parse_timestamp(parts["ts"], now)
    prog = (parts.get("prog") or "").lower()
    msg = parts["msg"].strip()
    out: list[dict] = []
    tracker = tracker or SessionTracker()

    # sudo messages carry the pam prefix too: route "pam_*(service:type)" first
    pm = PAM_RE.search(msg)
    if pm:
        module, service, ptype, rest = pm.group("module"), pm.group("service"), pm.group("type"), pm.group("rest").strip()
        if ptype == "chauthtok":                                       # pam_unix(passwd:chauthtok): password changed for …
            ptype = "password"
        svc = service.lower()
        if ptype == "session":
            m = PATTERNS["session_open"].match(rest)
            if m:
                user = m.group("user")
                key = (svc, user, parts.get("pid"))
                tracker.opened(key, ts, {"by": m.group("by"), "by_uid": m.group("byuid")})
                interactive = svc in INTERACTIVE_SERVICES
                out.append(_base("pam_session", "session_opened", "success", "medium" if (user == "root" and interactive) else "info", ts, parts,
                                 target_user=user, subject_user=(m.group("by") or None),
                                 detail={"service": svc, "module": module, "uid": m.group("uid"), "by_uid": m.group("byuid"),
                                         "root": user == "root", "interactive": interactive, "non_interactive": svc in NON_INTERACTIVE}))
                return out
            m = PATTERNS["session_close"].match(rest)
            if m:
                user = m.group("user")
                o = tracker.closed((svc, user, parts.get("pid")), ts)
                out.append(_base("pam_session", "session_closed", "success", "info", ts, parts, target_user=user,
                                 subject_user=(o or {}).get("by") or None,
                                 detail={"service": svc, "module": module, "duration_s": (o or {}).get("duration_s"),
                                         "opened_at": o["ts"].isoformat() if o else None, "root": user == "root",
                                         "interactive": svc in INTERACTIVE_SERVICES}))
                return out
        if ptype == "auth" and PATTERNS["auth_failure"].match(rest):
            kv = _kv(rest)
            user = kv.get("user") or None
            ip = kv.get("rhost") or None
            cat = "sudo" if svc.startswith("sudo") else "su" if svc.startswith("su") else "pam_auth"
            action = {"sudo": "sudo_auth_failed", "su": "su_auth_failed"}.get(cat, "auth_failed")
            out.append(_base(cat, action, "failure", "medium" if cat == "pam_auth" else "high", ts, parts,
                             target_user=user, subject_user=(kv.get("logname") or kv.get("ruser") or None), source_ip=ip,
                             detail={"service": svc, "module": module, "tty": kv.get("tty"), "uid": kv.get("uid"), "reason": "authentication failure"}))
            return out
        if ptype == "auth":
            m = PATTERNS["faillock_lock"].match(rest)
            if m:
                out.append(_base("pam_auth", "account_locked", "failure", "high", ts, parts, target_user=m.group("user"),
                                 detail={"service": svc, "module": module, "lockout": True, "reason": "faillock: consecutive failures"}))
                return out
            m = PATTERNS["tally2_lock"].match(rest) or PATTERNS["tally2"].match(rest)
            if m:
                locked = "locked" in rest or (m.groupdict().get("deny") and int(m.group("n")) >= int(m.group("deny")))
                out.append(_base("pam_auth", "account_locked" if locked else "tally", "failure" if locked else "info",
                                 "high" if locked else "low", ts, parts, target_user=m.group("user"),
                                 detail={"service": svc, "module": module, "lockout": bool(locked), "failures": int(m.group("n")),
                                         "deny": int(m.groupdict().get("deny") or 0) or None}))
                return out
            m = PATTERNS["auth_error"].match(rest) or PATTERNS["bad_user"].match(rest)
            if m:
                out.append(_base("pam_auth", "auth_failed", "failure", "medium", ts, parts, target_user=m.group("user"),
                                 detail={"service": svc, "module": module, "reason": rest[:120]}))
                return out
            if PATTERNS["check_pass"].match(rest):
                out.append(_base("pam_auth", "auth_failed", "failure", "low", ts, parts,
                                 detail={"service": svc, "module": module, "reason": "user unknown"}))
                return out
        if ptype == "account":
            m = PATTERNS["account_expired"].match(rest)
            if m:
                g = m.groupdict()
                user = g.get("user") or g.get("user2") or g.get("user3") or g.get("user4")
                warn = bool(g.get("days"))
                out.append(_base("account", "expiry_warning" if warn else "account_expired", "success" if warn else "failure",
                                 "low" if warn else "medium", ts, parts, target_user=user,
                                 detail={"service": svc, "module": module, "message": rest[:160], "days": int(g["days"]) if g.get("days") else None}))
                return out
        if ptype == "password":
            m = PATTERNS["passwd_changed"].match(rest)
            if m:
                out.append(_base("passwd", "password_changed", "success", "medium", ts, parts, target_user=m.group("user"),
                                 detail={"service": svc, "module": module}))
                return out
            if PATTERNS["auth_failure"].match(rest):
                kv = _kv(rest)
                out.append(_base("passwd", "password_change_failed", "failure", "medium", ts, parts, target_user=kv.get("user"),
                                 detail={"service": svc, "module": module, "tty": kv.get("tty")}))
                return out
        # other pam_* lines (pam_exec, pam_lastlog, …) are not events

    if prog == "sshd":
        m = PATTERNS["ssh_accept"].match(msg)
        if m:
            user = m.group("user")
            out.append(_base("pam_auth", "login", "success", "medium" if user == "root" else "info", ts, parts,
                             target_user=user, source_ip=m.group("ip"),
                             detail={"service": "sshd", "method": m.group("method").lower(), "port": int(m.group("port")), "root": user == "root"}))
            return out
        m = PATTERNS["ssh_fail"].match(msg)
        if m:
            out.append(_base("pam_auth", "auth_failed", "failure", "medium", ts, parts, target_user=m.group("user"), source_ip=m.group("ip"),
                             detail={"service": "sshd", "method": m.group("method").lower(), "port": int(m.group("port")),
                                     "invalid_user": "invalid user" in msg, "reason": "bad credentials"}))
            return out
        m = PATTERNS["ssh_invalid"].match(msg)
        if m:
            out.append(_base("pam_auth", "auth_failed", "failure", "medium", ts, parts, target_user=m.group("user") or None, source_ip=m.group("ip"),
                             detail={"service": "sshd", "invalid_user": True, "reason": "invalid user", "port": int(m.group("port")) if m.group("port") else None}))
            return out
        m = PATTERNS["ssh_maxauth"].match(msg)
        if m:
            out.append(_base("pam_auth", "auth_failed", "failure", "high", ts, parts, target_user=m.group("user"), source_ip=m.group("ip"),
                             detail={"service": "sshd", "reason": "maximum authentication attempts exceeded"}))
            return out
        return out

    if prog == "sudo":
        m = PATTERNS["sudo_fail"].match(msg)
        if m:
            out.append(_base("sudo", "sudo_failed", "failure", "high", ts, parts, subject_user=m.group("user"), target_user=m.group("target"),
                             detail={"tty": m.group("tty"), "pwd": m.group("pwd"), "command": m.group("cmd").strip()[:500],
                                     "reason": f"{m.group('n')} incorrect password attempts", "attempts": int(m.group("n"))}))
            return out
        m = PATTERNS["sudo_notallowed"].match(msg)
        if m:
            out.append(_base("sudo", "sudo_denied", "failure", "high", ts, parts, subject_user=m.group("user"), target_user=m.group("target"),
                             detail={"tty": m.group("tty"), "pwd": m.group("pwd"), "command": m.group("cmd").strip()[:500], "reason": m.group("reason")}))
            return out
        m = PATTERNS["sudo_cmd"].match(msg)
        if m:
            reason = (m.group("reason") or "").strip()
            ok = not reason
            out.append(_base("sudo", "sudo" if ok else "sudo_denied", "success" if ok else "failure", "medium" if ok else "high", ts, parts,
                             subject_user=m.group("user"), target_user=m.group("target"),
                             detail={"tty": m.group("tty"), "pwd": m.group("pwd"), "command": m.group("cmd").strip()[:500],
                                     "reason": reason or None, "to_root": m.group("target") == "root"}))
            return out
        return out

    if prog in ("su", "su-l"):
        m = PATTERNS["su_fail"].match(msg)
        if m:
            g = m.groupdict()
            out.append(_base("su", "su_failed", "failure", "high", ts, parts, subject_user=g.get("user") or g.get("user2"),
                             target_user=g.get("target") or g.get("target2"), detail={"tty": g.get("tty2")}))
            return out
        m = PATTERNS["su_ok_deb"].match(msg)
        if m:
            g = m.groupdict()
            target = g.get("target") or g.get("target2")
            out.append(_base("su", "su", "success", "medium" if target == "root" else "low", ts, parts,
                             subject_user=g.get("user") or g.get("user2"), target_user=target,
                             detail={"tty": g.get("tty2"), "to_root": target == "root"}))
            return out
        return out

    if prog == "login":
        m = PATTERNS["login_fail"].match(msg)
        if m:
            out.append(_base("pam_auth", "auth_failed", "failure", "medium", ts, parts, target_user=m.group("user").strip(),
                             detail={"service": "login", "tty": m.group("tty"), "attempt": int(m.group("n")) if m.group("n") else None,
                                     "reason": (m.group("reason") or "").strip() or None}))
            return out
        m = PATTERNS["login_ok"].match(msg)
        if m:
            user = m.group("user") or "root"
            out.append(_base("pam_auth", "login", "success", "medium" if user == "root" else "info", ts, parts, target_user=user,
                             detail={"service": "login", "tty": m.group("tty") or m.group("tty0"), "root": user == "root", "method": "console"}))
            return out
        return out

    if prog == "systemd-logind":
        m = PATTERNS["logind_new"].match(msg)
        if m:
            tracker.opened(("logind", m.group("user"), m.group("sid")), ts, {})
            return out                                                 # pam_unix already reported the open
        m = PATTERNS["logind_removed"].match(msg)
        if m:
            for k in list(tracker.open):
                if k[0] == "logind" and k[2] == m.group("sid"):
                    tracker.open.pop(k)
            return out
        return out

    if prog in ("useradd", "userdel", "usermod", "gpasswd", "groupadd", "groupdel", "chage", "passwd", "chpasswd"):
        m = PATTERNS["useradd"].match(msg)
        if m:
            uid = int(m.group("uid"))
            out.append(_base("account", "user_added", "success", "critical" if uid == 0 else "high", ts, parts, target_user=m.group("user"),
                             detail={"uid": uid, "gid": int(m.group("gid")), "home": m.group("home"), "shell": m.group("shell"), "uid0": uid == 0}))
            return out
        m = PATTERNS["userdel"].match(msg)
        if m:
            out.append(_base("account", "user_deleted", "success", "high", ts, parts, target_user=m.group("user"), detail={}))
            return out
        m = PATTERNS["usermod_group"].match(msg) or PATTERNS["gpasswd"].match(msg)
        if m:
            grp = m.group("group")
            sudo_grp = grp in ("sudo", "wheel", "admin", "root")
            out.append(_base("account", "group_member_added", "success", "high" if sudo_grp else "medium", ts, parts,
                             target_user=m.group("user"), target_group=grp, subject_user=m.groupdict().get("by"),
                             detail={"sudo_group": sudo_grp, "privileged": sudo_grp}))
            return out
        m = PATTERNS["gpasswd_rm"].match(msg)
        if m:
            out.append(_base("account", "group_member_removed", "success", "medium", ts, parts, target_user=m.group("user"),
                             target_group=m.group("group"), subject_user=m.group("by"), detail={"sudo_group": m.group("group") in ("sudo", "wheel")}))
            return out
        m = PATTERNS["usermod_shell"].match(msg)
        if m:
            out.append(_base("account", "shell_changed", "success", "medium", ts, parts, target_user=m.group("user"),
                             detail={"old": m.group("old"), "new": m.group("new")}))
            return out
        m = PATTERNS["groupadd"].match(msg)
        if m:
            out.append(_base("account", "group_added", "success", "low", ts, parts, target_group=m.group("group"), detail={"gid": int(m.group("gid"))}))
            return out
        m = PATTERNS["chage"].match(msg)
        if m:
            out.append(_base("account", "expiry_changed", "success", "low", ts, parts, target_user=m.group("user"), detail={}))
            return out
    return out


# ── faillock / pam_tally2 ─────────────────────────────────────────────────
def parse_faillock(text: str) -> dict[str, list[dict]]:
    """`faillock` (all users) or `faillock --user X` output → {user: [{when, type, source, valid}]}."""
    out: dict[str, list[dict]] = {}
    user = None
    for ln in (text or "").splitlines():
        s = ln.rstrip()
        if not s.strip():
            continue
        m = re.match(r"^(\S+):\s*$", s)
        if m:
            user = m.group(1)
            out.setdefault(user, [])
            continue
        if s.startswith("When") or user is None:
            continue
        m = re.match(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S*)\s+(V|I)\s*$", s.strip())
        if m:
            out[user].append({"when": m.group(1), "type": m.group(2), "source": m.group(3) or None, "valid": m.group(4) == "V"})
    return out


def parse_tally2(text: str) -> dict[str, dict]:
    """`pam_tally2` output → {user: {failures, latest, from}}."""
    out = {}
    for ln in (text or "").splitlines()[1:]:
        m = re.match(r"^(\S+)\s+(\d+)\s+(\d{2}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})?\s*(\S+)?", ln.strip())
        if m and m.group(1).lower() != "login":
            out[m.group(1)] = {"failures": int(m.group(2)), "latest": m.group(3), "from": m.group(4)}
    return out


def _run(cmd: list[str], timeout: float = 30.0) -> tuple[int, str]:
    try:
        env = dict(os.environ, LC_ALL="C", LANG="C")
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env)
        return p.returncode, (p.stdout or b"").decode("utf-8", "replace") + ((p.stderr or b"").decode("utf-8", "replace") if p.returncode else "")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, f"{type(e).__name__}: {e}"


def collect_faillock(deny_default: int = 3) -> dict:
    """Current faillock / pam_tally2 counters: {"tool", "users": {user: {failures, locked, latest, source}}, "deny"}."""
    res: dict = {"tool": None, "users": {}, "deny": None, "errors": {}}
    deny = deny_default
    try:
        with open("/etc/security/faillock.conf", "r", errors="replace") as f:
            for ln in f:
                m = re.match(r"^\s*deny\s*=\s*(\d+)", ln)
                if m:
                    deny = int(m.group(1))
    except OSError:
        pass
    res["deny"] = deny
    if shutil.which("faillock"):
        res["tool"] = "faillock"
        rc, out = _run(["faillock"])
        if rc == 0:
            for user, entries in parse_faillock(out).items():
                valid = [e for e in entries if e.get("valid")]
                if not valid:
                    continue
                res["users"][user] = {"failures": len(valid), "locked": len(valid) >= deny, "latest": valid[-1]["when"],
                                      "source": valid[-1].get("source")}
        else:
            res["errors"]["faillock"] = out.strip()[:200]
        try:
            for p in glob.glob("/var/run/faillock/*"):
                u = os.path.basename(p)
                if u not in res["users"] and os.path.getsize(p) > 0:
                    res["users"][u] = {"failures": None, "locked": None, "latest": None, "source": None, "file_only": True}
        except OSError:
            pass
    elif shutil.which("pam_tally2"):
        res["tool"] = "pam_tally2"
        rc, out = _run(["pam_tally2"])
        if rc == 0:
            for user, t in parse_tally2(out).items():
                res["users"][user] = {"failures": t["failures"], "locked": t["failures"] >= deny, "latest": t["latest"], "source": t["from"]}
        else:
            res["errors"]["pam_tally2"] = out.strip()[:200]
    return res


# ── configuration: hashes, diff, weak settings ─────────────────────────────
def config_files() -> list[str]:
    files: list[str] = []
    for pat in CONFIG_GLOBS:
        for p in sorted(glob.glob(pat)):
            if os.path.isfile(p):
                files.append(p)
    return files


def read_config(paths: Optional[list[str]] = None) -> tuple[dict[str, str], dict[str, str]]:
    """{path: text} and {path: error} for every config file (text capped at MAX_FILE_BYTES)."""
    contents, errors = {}, {}
    for p in (paths if paths is not None else config_files()):
        try:
            with open(p, "rb") as f:
                contents[p] = f.read(MAX_FILE_BYTES).decode("utf-8", "replace")
        except PermissionError:
            errors[p] = "permission denied"
        except OSError as e:
            errors[p] = str(e)[:100]
    return contents, errors


def hash_config(contents: dict[str, str]) -> dict[str, str]:
    return {p: hashlib.sha256(t.encode("utf-8", "replace")).hexdigest() for p, t in contents.items()}


def redact(text: str) -> str:
    """'password=hunter2' / 'api_key: abc' → the value replaced by <redacted>."""
    return REDACT.sub(lambda m: re.sub(r"([=:]\s*)\S+$", r"\1<redacted>", m.group(0)), text or "")


def diff_config(old: dict[str, str], new: dict[str, str]) -> list[dict]:
    """Per changed / added / removed file: a sanitised unified diff (capped at MAX_DIFF_LINES lines)."""
    changes = []
    for p in sorted(set(old) | set(new)):
        a, b = old.get(p), new.get(p)
        if a == b:
            continue
        kind = "added" if a is None else "removed" if b is None else "modified"
        diff = list(difflib.unified_diff((a or "").splitlines(), (b or "").splitlines(), fromfile=f"{p} (before)", tofile=f"{p} (after)", lineterm="", n=2))
        truncated = len(diff) > MAX_DIFF_LINES
        diff = [redact(ln) for ln in diff[:MAX_DIFF_LINES]]
        changes.append({"path": p, "kind": kind, "diff": "\n".join(diff), "truncated": truncated,
                        "added_lines": sum(1 for ln in diff if ln.startswith("+") and not ln.startswith("+++")),
                        "removed_lines": sum(1 for ln in diff if ln.startswith("-") and not ln.startswith("---"))})
    return changes


def _uncommented(text: str) -> list[str]:
    out = []
    for ln in (text or "").splitlines():
        s = ln.split("#", 1)[0].strip()
        if s:
            out.append(s)
    return out


def parse_sudoers(contents: dict[str, str]) -> dict:
    """Grants and NOPASSWD lines of /etc/sudoers + sudoers.d (aliases and Defaults skipped)."""
    grants, nopasswd, includes = [], [], []
    for p, t in contents.items():
        if not (os.path.basename(p) == "sudoers" or os.path.basename(os.path.dirname(p)) == "sudoers.d"):
            continue
        for s in _uncommented(t):
            if s.startswith(("Defaults", "Cmnd_Alias", "User_Alias", "Host_Alias", "Runas_Alias")):
                continue
            if s.startswith(("#include", "@include")) or s.startswith("#includedir") or s.startswith("@includedir"):
                includes.append(s)
                continue
            m = re.match(r"^(\S+)\s+(\S+)\s*=\s*(.*)$", s)
            if not m:
                continue
            who, host, spec = m.group(1), m.group(2), m.group(3)
            entry = {"who": who, "host": host, "spec": spec[:300], "file": p, "nopasswd": "NOPASSWD:" in spec.upper() or "!authenticate" in spec}
            grants.append(entry)
            if entry["nopasswd"]:
                nopasswd.append(f"{os.path.basename(p)}: {s}"[:300])
    return {"grants": grants[:500], "nopasswd": nopasswd[:100], "who": sorted({g["who"] for g in grants})}


def analyse_config(contents: dict[str, str]) -> list[dict]:
    """Weak PAM / login / sudo settings → [{id, severity, file, detail}]."""
    findings: list[dict] = []
    pam = {p: t for p, t in contents.items() if p.startswith("/etc/pam.d/")}
    stacks = {p: t for p, t in pam.items() if os.path.basename(p) in ("system-auth", "password-auth", "common-auth", "common-password", "sshd", "login", "sudo", "su")}
    pam_all = "\n".join("\n".join(_uncommented(t)) for t in pam.values())
    has_lockout = bool(re.search(r"pam_(faillock|tally2|tally)\.so", pam_all))
    if pam and not has_lockout:
        findings.append({"id": "no_faillock", "severity": "high", "file": "/etc/pam.d",
                         "detail": "no pam_faillock / pam_tally2 in any PAM stack — failed logins are never locked out"})
    for p, t in pam.items():
        lines = _uncommented(t)
        seen_deny = False
        for s in lines:
            parts = s.split()
            if len(parts) < 3:
                continue
            ptype, ctrl, mod = parts[0].lower(), parts[1].lower(), parts[2].lower()
            if ptype == "auth" and "pam_unix.so" in mod and "nullok" in s:
                findings.append({"id": "nullok", "severity": "high", "file": p, "detail": f"empty passwords accepted: {s}"})
            if ptype == "auth" and "pam_deny.so" in mod:
                seen_deny = True
            if ptype == "auth" and "pam_permit.so" in mod and (ctrl == "sufficient" or not seen_deny):
                findings.append({"id": "pam_permit_in_auth", "severity": "critical", "file": p, "detail": f"pam_permit grants authentication: {s}"})
            if ptype == "password" and ("pam_pwquality.so" in mod or "pam_cracklib.so" in mod):
                m = re.search(r"minlen=(\d+)", s)
                if m and int(m.group(1)) < 12:
                    findings.append({"id": "minlen_below_12", "severity": "medium", "file": p, "detail": f"minlen={m.group(1)}"})
            if "pam_exec.so" in mod:
                findings.append({"id": "pam_exec", "severity": "info", "file": p, "detail": f"pam_exec runs: {' '.join(parts[3:])[:200]}"})
    pwq = contents.get("/etc/security/pwquality.conf")
    if pwq is not None:
        m = re.search(r"^\s*minlen\s*=\s*(\d+)", pwq, re.M)
        if m and int(m.group(1)) < 12:
            findings.append({"id": "minlen_below_12", "severity": "medium", "file": "/etc/security/pwquality.conf", "detail": f"minlen = {m.group(1)}"})
        elif not m and not any(f["id"] == "minlen_below_12" for f in findings) and not re.search(r"minlen=\d+", pam_all):
            findings.append({"id": "minlen_not_set", "severity": "low", "file": "/etc/security/pwquality.conf", "detail": "minlen not set (library default 8)"})
    ld = contents.get("/etc/login.defs")
    if ld is not None:
        m = re.search(r"^\s*PASS_MAX_DAYS\s+(\d+)", ld, re.M)
        if m and int(m.group(1)) > 365:
            findings.append({"id": "pass_max_days_over_365", "severity": "medium", "file": "/etc/login.defs", "detail": f"PASS_MAX_DAYS {m.group(1)}"})
        m = re.search(r"^\s*PASS_MIN_LEN\s+(\d+)", ld, re.M)
        if m and int(m.group(1)) < 12 and pwq is None and not re.search(r"minlen=\d+", pam_all):
            findings.append({"id": "minlen_below_12", "severity": "medium", "file": "/etc/login.defs", "detail": f"PASS_MIN_LEN {m.group(1)}"})
        m = re.search(r"^\s*ENCRYPT_METHOD\s+(\S+)", ld, re.M)
        if m and m.group(1).upper() in ("DES", "MD5"):
            findings.append({"id": "weak_hash", "severity": "high", "file": "/etc/login.defs", "detail": f"ENCRYPT_METHOD {m.group(1)}"})
    fl = contents.get("/etc/security/faillock.conf")
    if fl is not None and has_lockout:
        m = re.search(r"^\s*deny\s*=\s*(\d+)", fl, re.M)
        if m and int(m.group(1)) > 10:
            findings.append({"id": "faillock_deny_high", "severity": "low", "file": "/etc/security/faillock.conf", "detail": f"deny = {m.group(1)}"})
    sud = parse_sudoers(contents)
    for s in sud["nopasswd"]:
        findings.append({"id": "nopasswd_sudo", "severity": "high", "file": s.split(":")[0], "detail": s})
    for p, t in contents.items():
        if "sudoers" in p and "!authenticate" in t:
            findings.append({"id": "sudo_no_authenticate", "severity": "high", "file": p, "detail": "Defaults !authenticate"})
    ac = contents.get("/etc/security/access.conf")
    if ac is not None and re.search(r"^\s*\+\s*:\s*ALL\s*:\s*ALL", ac, re.M):
        findings.append({"id": "access_conf_allow_all", "severity": "info", "file": "/etc/security/access.conf", "detail": "+ : ALL : ALL"})
    return findings


# ── /etc/passwd + /etc/shadow facts (never a hash) ─────────────────────────
def account_facts(passwd_text: str, shadow_text: Optional[str], now: Optional[datetime] = None, uid_min: int = 1000) -> dict:
    now = now or datetime.now(timezone.utc)
    today = int(now.timestamp() // 86400)
    shadow: dict[str, list[str]] = {}
    for ln in (shadow_text or "").splitlines():
        f = ln.split(":")
        if len(f) >= 2:
            shadow[f[0]] = f
    accounts, uid0, empty_pw, no_expiry, sys_shell = [], [], [], [], []
    users_total = 0
    for ln in (passwd_text or "").splitlines():
        f = ln.split(":")
        if len(f) < 7:
            continue
        users_total += 1
        name, uid, gid, shell = f[0], f[2], f[3], f[6]
        try:
            uid_i = int(uid)
        except ValueError:
            continue
        sh = shadow.get(name)
        pw = sh[1] if sh else f[1]
        locked = pw.startswith(("!", "*")) or pw in ("!!", "*LK*")
        has_pw = bool(pw) and not locked
        last_change_days = None
        max_days = None
        if sh:
            try:
                last_change_days = today - int(sh[2]) if sh[2] else None
            except ValueError:
                pass
            try:
                max_days = int(sh[4]) if len(sh) > 4 and sh[4] else None
            except ValueError:
                pass
        a = {"name": name, "uid": uid_i, "gid": gid, "shell": shell, "login_shell": shell not in SYSTEM_SHELLS and not shell.endswith(("nologin", "false")),
             "has_password": has_pw, "locked": locked, "empty_password": pw == "", "last_password_change_days": last_change_days,
             "max_days": max_days, "no_expiry": bool(has_pw and (max_days is None or max_days >= 99999)), "system": uid_i < uid_min and uid_i != 0}
        if uid_i == 0 and name != "root":
            uid0.append(name)
        if a["empty_password"]:
            empty_pw.append(name)
        if a["no_expiry"] and a["login_shell"]:
            no_expiry.append(name)
        if a["system"] and a["login_shell"]:
            sys_shell.append(name)
        if len(accounts) < MAX_ACCOUNTS:
            accounts.append(a)
    return {"users_total": users_total, "listed": len(accounts), "shadow_readable": shadow_text is not None,
            "uid0_extra": uid0, "empty_password": empty_pw, "no_expiry": no_expiry, "system_with_shell": sys_shell,
            "accounts": [a for a in accounts if a["login_shell"] or a["uid"] == 0 or a["empty_password"] or a["system"] and a["login_shell"]][:MAX_ACCOUNTS]}


def _read(path: str) -> Optional[str]:
    try:
        with open(path, "r", errors="replace") as f:
            return f.read(4 * 1024 * 1024)
    except OSError:
        return None


def sudo_group_members(group_text: Optional[str]) -> dict[str, list[str]]:
    out = {}
    for ln in (group_text or "").splitlines():
        f = ln.split(":")
        if len(f) >= 4 and f[0] in ("sudo", "wheel", "admin"):
            out[f[0]] = [m for m in f[3].split(",") if m]
    return out


# ── SSH authorized_keys per user ───────────────────────────────────────────
KEY_TYPES = ("ssh-rsa", "ssh-ed25519", "ssh-dss", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
             "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "ssh-ed25519-cert-v01@openssh.com",
             "ssh-rsa-cert-v01@openssh.com")


def key_fingerprint(b64: str) -> Optional[str]:
    """OpenSSH-style SHA256 fingerprint of a base64 public key blob (SHA256:…, unpadded)."""
    import base64 as _b64
    try:
        raw = _b64.b64decode(b64 + "=" * (-len(b64) % 4))
    except (ValueError, TypeError):
        return None
    return "SHA256:" + _b64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def parse_authorized_keys(text: str) -> list[dict]:
    """authorized_keys lines → [{type, fingerprint, comment, options, bits?}] (the key material itself is not kept)."""
    out = []
    for ln in (text or "").splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        options = None
        if parts[0] not in KEY_TYPES:                         # options come first: from="…",command="…" ssh-ed25519 AAAA…
            m = re.match(r'^((?:[^\s"]+|"[^"]*")+)\s+(.*)$', s)
            if not m:
                continue
            options, rest = m.group(1), m.group(2)
            parts = rest.split()
        if len(parts) < 2 or parts[0] not in KEY_TYPES:
            continue
        ktype, blob = parts[0], parts[1]
        comment = " ".join(parts[2:])[:120] if len(parts) > 2 else ""
        fp = key_fingerprint(blob)
        if not fp:
            continue
        entry = {"type": ktype, "fingerprint": fp, "comment": comment}
        if options:
            entry["options"] = options[:300]
            entry["restricted"] = ("command=" in options) or ("from=" in options) or ("restrict" in options)
        if ktype == "ssh-rsa":
            try:
                import base64 as _b64
                raw = _b64.b64decode(blob + "=" * (-len(blob) % 4))
                # ssh-rsa blob: string "ssh-rsa", mpint e, mpint n → bits of n
                i = 4 + int.from_bytes(raw[0:4], "big"); i += 4 + int.from_bytes(raw[i:i + 4], "big")
                nlen = int.from_bytes(raw[i:i + 4], "big"); n = raw[i + 4:i + 4 + nlen].lstrip(b"\x00")
                entry["bits"] = len(n) * 8
            except Exception:                                   # noqa: BLE001
                pass
        out.append(entry)
    return out


def collect_authorized_keys(passwd_text: str) -> dict:
    """{user: {"path", "keys": [...]}} for every account with a home directory and an authorized_keys
    (or authorized_keys2) file. Never raises; unreadable files land in `errors`."""
    out: dict = {"users": {}, "errors": {}}
    for ln in (passwd_text or "").splitlines():
        f = ln.split(":")
        if len(f) < 7:
            continue
        name, home, shell = f[0], f[5], f[6]
        if not home or home in ("/", "/nonexistent", "/dev/null"):
            continue
        for fname in ("authorized_keys", "authorized_keys2"):
            path = os.path.join(home, ".ssh", fname)
            if not os.path.isfile(path):
                continue
            try:
                with open(path, "r", errors="replace") as fh:
                    keys = parse_authorized_keys(fh.read(MAX_FILE_BYTES))
            except PermissionError:
                out["errors"][path] = "permission denied"
                continue
            except OSError as e:
                out["errors"][path] = str(e)[:100]
                continue
            if keys:
                u = out["users"].setdefault(name, {"path": path, "keys": [], "shell": shell})
                u["keys"].extend(keys)
    return out


def diff_authorized_keys(old: Optional[dict], new: dict) -> list[dict]:
    """Keys present now that were not in the previous snapshot → [{user, fingerprint, type, comment, options}]."""
    if old is None:
        return []
    added = []
    for user, info in (new.get("users") or {}).items():
        before = {k["fingerprint"] for k in ((old.get("users") or {}).get(user) or {}).get("keys", [])}
        for k in info.get("keys", []):
            if k["fingerprint"] not in before:
                added.append({"user": user, **k})
    return added


# ── wtmp / btmp / lastlog ──────────────────────────────────────────────────
LAST_RE = re.compile(r"^(?P<user>\S+)\s+(?P<tty>\S+)\s+(?P<host>\S*)\s+(?P<when>[A-Z][a-z]{2} [A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2} \d{4})"
                     r"(?:\s+(?:-|gone)?\s*(?:(?P<end>[A-Z][a-z]{2} [A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2} \d{4})|still logged in|no logout|crash|down)?\s*(?:\((?P<dur>[^)]*)\))?)?")


def _last_dt(s: str) -> Optional[str]:
    try:
        return _local_to_utc(datetime.strptime(s, "%a %b %d %H:%M:%S %Y")).isoformat()
    except ValueError:
        return None


def parse_last(text: str, limit: int = 200) -> list[dict]:
    """`last -F -w -n N` / `lastb -F -w -n N` output → [{user, tty, host, at, end?, duration?, still_logged_in}]."""
    out = []
    for ln in (text or "").splitlines():
        if not ln.strip() or ln.startswith(("wtmp begins", "btmp begins", "reboot ", "shutdown ")):
            continue
        m = LAST_RE.match(ln)
        if not m:
            continue
        g = m.groupdict()
        host = g.get("host") or ""
        if host in ("", "-"):
            host = None
        out.append({"user": g["user"], "tty": g["tty"], "host": host, "at": _last_dt(g["when"]),
                    "end": _last_dt(g["end"]) if g.get("end") else None, "duration": g.get("dur"),
                    "still_logged_in": "still logged in" in ln})
        if len(out) >= limit:
            break
    return out


def parse_lastlog(text: str) -> list[dict]:
    """`lastlog` output → [{user, port, host, at (iso or None = never)}]."""
    out = []
    for ln in (text or "").splitlines()[1:]:
        if not ln.strip():
            continue
        if "**Never logged in**" in ln:
            out.append({"user": ln.split()[0], "port": None, "host": None, "at": None})
            continue
        m = re.match(r"^(?P<user>\S+)\s+(?P<port>\S+)?\s*(?P<host>\S+)?\s*(?P<when>[A-Z][a-z]{2} [A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2} [+-]\d{4} \d{4})$", ln)
        if not m:
            m2 = re.match(r"^(?P<user>\S+)\s+(?P<rest>.*)$", ln)
            if m2:
                out.append({"user": m2.group("user"), "port": None, "host": None, "at": None, "raw": m2.group("rest")[:80]})
            continue
        g = m.groupdict()
        try:
            at = datetime.strptime(g["when"], "%a %b %d %H:%M:%S %z %Y").astimezone(timezone.utc).isoformat()
        except ValueError:
            at = None
        out.append({"user": g["user"], "port": g.get("port"), "host": g.get("host"), "at": at})
    return out


def collect_logins(limit: int = 200) -> dict:
    """The wtmp / btmp / lastlog view: last logins, failed logins (btmp needs root), lastlog per account."""
    res: dict = {"last": [], "failed": [], "lastlog": [], "errors": {}}
    if shutil.which("last"):
        rc, out = _run(["last", "-F", "-w", "-n", str(limit)], timeout=20)
        if rc == 0:
            res["last"] = parse_last(out, limit)
        else:
            res["errors"]["last"] = out.strip()[:160]
    if shutil.which("lastb"):
        rc, out = _run(["lastb", "-F", "-w", "-n", str(limit)], timeout=20)
        if rc == 0:
            res["failed"] = parse_last(out, limit)
        else:
            res["errors"]["lastb"] = out.strip()[:160] or "needs root (btmp is 0600)"
    if shutil.which("lastlog"):
        rc, out = _run(["lastlog"], timeout=20)
        if rc == 0:
            res["lastlog"] = parse_lastlog(out)[:MAX_ACCOUNTS]
        else:
            res["errors"]["lastlog"] = out.strip()[:160]
    by_user: dict = {}
    for r in res["failed"]:
        by_user[r["user"]] = by_user.get(r["user"], 0) + 1
    res["failed_by_user"] = dict(sorted(by_user.items(), key=lambda kv: -kv[1])[:50])
    res["never_logged_in"] = [r["user"] for r in res["lastlog"] if r.get("at") is None and "raw" not in r][:200]
    return res


def build_snapshot(contents: dict[str, str], errors: dict[str, str], passwd_text: Optional[str], shadow_text: Optional[str],
                   group_text: Optional[str], faillock: dict, now: Optional[datetime] = None,
                   ssh_keys: Optional[dict] = None, logins: Optional[dict] = None) -> dict:
    now = now or datetime.now(timezone.utc)
    findings = analyse_config(contents)
    facts = account_facts(passwd_text or "", shadow_text, now)
    ssh_keys = ssh_keys or {"users": {}, "errors": {}}
    logins = logins or {"last": [], "failed": [], "lastlog": [], "errors": {}}
    for user, info in (ssh_keys.get("users") or {}).items():
        for k in info.get("keys", []):
            if k.get("type") == "ssh-dss":
                findings.append({"id": "ssh_dsa_key", "severity": "medium", "file": info["path"], "detail": f"{user}: DSA key {k['fingerprint']}"})
            elif k.get("type") == "ssh-rsa" and (k.get("bits") or 4096) < 2048:
                findings.append({"id": "ssh_weak_rsa_key", "severity": "medium", "file": info["path"], "detail": f"{user}: RSA {k.get('bits')} bit {k['fingerprint']}"})
        if user == "root" and info.get("keys"):
            findings.append({"id": "root_authorized_keys", "severity": "low", "file": info["path"], "detail": f"root has {len(info['keys'])} authorized key(s)"})
    for u in facts["uid0_extra"]:
        findings.append({"id": "extra_uid0", "severity": "critical", "file": "/etc/passwd", "detail": f"{u} has UID 0"})
    for u in facts["empty_password"]:
        findings.append({"id": "empty_password", "severity": "critical", "file": "/etc/shadow", "detail": f"{u} has an empty password"})
    for u in facts["no_expiry"][:50]:
        findings.append({"id": "password_never_expires", "severity": "low", "file": "/etc/shadow", "detail": f"{u}: no maximum password age"})
    for u in facts["system_with_shell"][:50]:
        findings.append({"id": "system_account_with_shell", "severity": "medium", "file": "/etc/passwd", "detail": f"{u} (system account) has a login shell"})
    if not facts["shadow_readable"]:
        findings.append({"id": "shadow_unreadable", "severity": "info", "file": "/etc/shadow", "detail": "agent cannot read /etc/shadow (run as root for password facts)"})
    sud = parse_sudoers(contents)
    groups = sudo_group_members(group_text)
    locked = [u for u, v in (faillock.get("users") or {}).items() if v.get("locked")]
    key_count = sum(len(v.get("keys", [])) for v in (ssh_keys.get("users") or {}).values())
    return {"schema": SCHEMA, "taken_at": now.isoformat(), "os": platform.platform(), "findings": findings,
            "config_hashes": hash_config(contents), "config_errors": errors, "facts": facts,
            "ssh_keys": {"users": ssh_keys.get("users") or {}, "errors": ssh_keys.get("errors") or {}, "total": key_count},
            "logins": {"last": (logins.get("last") or [])[:100], "failed": (logins.get("failed") or [])[:100],
                       "failed_by_user": logins.get("failed_by_user") or {}, "never_logged_in": logins.get("never_logged_in") or [],
                       "lastlog": [r for r in (logins.get("lastlog") or []) if r.get("at")][:500], "errors": logins.get("errors") or {}},
            "sudoers": {"grants": sud["grants"], "who": sud["who"], "nopasswd": sud["nopasswd"], "groups": groups},
            "faillock": {"tool": faillock.get("tool"), "deny": faillock.get("deny"), "users": faillock.get("users") or {}, "locked": locked,
                         "errors": faillock.get("errors") or {}},
            "summary": {"findings": len(findings), "by_severity": _count(findings, "severity"), "by_id": _count(findings, "id"),
                        "users_total": facts["users_total"], "uid0_extra": len(facts["uid0_extra"]), "empty_password": len(facts["empty_password"]),
                        "no_expiry": len(facts["no_expiry"]), "sudoers": len(sud["who"]), "nopasswd": len(sud["nopasswd"]),
                        "sudo_group_members": sum(len(v) for v in groups.values()), "locked_out": len(locked), "config_files": len(contents),
                        "ssh_keys": key_count, "ssh_key_users": len(ssh_keys.get("users") or {}),
                        "failed_logins_btmp": len(logins.get("failed") or []), "last_logins": len(logins.get("last") or [])}}


def _count(items: list[dict], key: str) -> dict:
    out: dict = {}
    for it in items:
        out[it.get(key)] = out.get(it.get(key), 0) + 1
    return out


def collect_snapshot(now: Optional[datetime] = None) -> dict:
    contents, errors = read_config()
    passwd = _read("/etc/passwd")
    snap = build_snapshot(contents, errors, passwd, _read("/etc/shadow"), _read("/etc/group"), collect_faillock(), now,
                          ssh_keys=collect_authorized_keys(passwd or ""), logins=collect_logins())
    try:
        from version import AGENT_VERSION
        snap["agent_version"] = AGENT_VERSION
    except Exception:                                               # noqa: BLE001
        pass
    return snap


# ── collector ──────────────────────────────────────────────────────────────
class PamCollector:
    def __init__(self, dispatch: Callable, machine_info: dict, log_path: Optional[str] = None,
                 snapshot_interval: float = SNAPSHOT_INTERVAL, start_delay: float = SNAPSHOT_START_DELAY,
                 tail_interval: float = 0.5):
        self._dispatch = dispatch
        self._mi = machine_info
        self._log_path = log_path if log_path is not None else self._find_log()
        self._interval = max(600.0, float(snapshot_interval))
        self._delay = float(start_delay)
        self._tail_interval = float(tail_interval)
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._lock = threading.Lock()
        self._tracker = SessionTracker()
        self._contents: dict[str, str] = {}
        self._hashes: dict[str, str] = {}
        self._sudoers_who: Optional[set] = None
        self._sudo_groups: Optional[dict] = None
        self._uid0: Optional[set] = None
        self._ssh_keys: Optional[dict] = None
        self._dirty = threading.Event()
        self._observer = None
        self.last_snapshot: Optional[dict] = None
        self.stats = {"lines": 0, "events": 0, "snapshots": 0, "drift_events": 0, "source": None}

    @staticmethod
    def _find_log() -> Optional[str]:
        for p in LOG_CANDIDATES:
            if os.path.exists(p):
                return p
        return None                                                  # journald

    # -- log tail --
    def _emit_line(self, line: str):
        self.stats["lines"] += 1
        try:
            for ev in parse_pam_line(line, self._tracker):
                self._dispatch(ev, self._mi)
                self.stats["events"] += 1
        except Exception as e:                                          # noqa: BLE001
            print(f"[pam] parse error: {e}")

    def _tail_file(self):
        from utils.tailer import Tailer
        t = Tailer(self._log_path, start_at_end=True)
        self.stats["source"] = self._log_path
        warned = None
        while not self._stop.is_set():
            lines = t.read()
            for ln in lines:
                self._emit_line(ln)
            if t.error and t.error != warned:
                print(f"[pam] {self._log_path}: {t.error}")
                warned = t.error
            try:
                from utils import agent_perf
                wait = agent_perf.knob("AUTH_TAIL_SECONDS", self._tail_interval)
            except Exception:                                           # noqa: BLE001
                wait = self._tail_interval
            self._stop.wait(wait if not lines else 0.05)
        t.close()

    def _tail_journal(self):
        self.stats["source"] = "journald"
        if not shutil.which("journalctl"):
            print("[pam] no auth log and no journalctl — PAM event monitoring off (config drift and snapshots still run)")
            return
        cmd = ["journalctl", "-f", "-o", "json", "-n", "0", "--no-pager", "SYSLOG_FACILITY=4", "+", "SYSLOG_FACILITY=10"]
        while not self._stop.is_set():
            try:
                p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=dict(os.environ, LC_ALL="C"))
            except OSError as e:
                print(f"[pam] journalctl failed: {e}")
                return
            try:
                for raw in iter(p.stdout.readline, b""):
                    if self._stop.is_set():
                        break
                    self._emit_line(raw.decode("utf-8", "replace"))
            finally:
                try:
                    p.terminate()
                    p.wait(timeout=5)
                except Exception:                                       # noqa: BLE001
                    pass
            if not self._stop.is_set():
                self._stop.wait(5.0)                                    # journald restarted: reattach

    # -- config drift --
    def _start_observer(self):
        try:
            from watchdog.observers import Observer
            from watchdog.events import FileSystemEventHandler
        except ImportError:
            return
        col = self

        class H(FileSystemEventHandler):
            def on_any_event(self, event):
                p = getattr(event, "src_path", "") or ""
                d = getattr(event, "dest_path", "") or ""
                for x in (p, d):
                    if x.startswith(("/etc/pam.d", "/etc/security", "/etc/sudoers", "/etc/login.defs")):
                        col._dirty.set()
                        return
        try:
            obs = Observer()
            for d in ("/etc/pam.d", "/etc/security", "/etc/sudoers.d", "/etc"):
                if os.path.isdir(d):
                    obs.schedule(H(), d, recursive=False)
            obs.daemon = True
            obs.start()
            self._observer = obs
        except Exception as e:                                          # noqa: BLE001
            print(f"[pam] watchdog unavailable ({e}); polling the PAM config every {int(DRIFT_POLL_SECONDS)} s")
            self._observer = None

    def check_drift(self, now: Optional[datetime] = None) -> list[dict]:
        """Re-read the config files; on a change send one `config` identity event with the diff. Returns the changes."""
        now = now or datetime.now(timezone.utc)
        contents, errors = read_config()
        hashes = hash_config(contents)
        if not self._hashes:
            self._contents, self._hashes = contents, hashes
            return []
        if hashes == self._hashes:
            return []
        changes = diff_config(self._contents, contents)
        old_contents = self._contents
        self._contents, self._hashes = contents, hashes
        if not changes:
            return []
        findings_before = {(f["id"], f["file"], f["detail"]) for f in analyse_config(old_contents)}
        findings_after = analyse_config(contents)
        new_weak = [f for f in findings_after if (f["id"], f["file"], f["detail"]) not in findings_before]
        sud_before, sud_after = parse_sudoers(old_contents), parse_sudoers(contents)
        before_keys = {(g["who"], g["host"], g["spec"]) for g in sud_before["grants"]}
        after_keys = {(g["who"], g["host"], g["spec"]) for g in sud_after["grants"]}
        sudoers_added = [g for g in sud_after["grants"] if (g["who"], g["host"], g["spec"]) not in before_keys]
        sudoers_removed = [g for g in sud_before["grants"] if (g["who"], g["host"], g["spec"]) not in after_keys]
        sev = "critical" if any(f["severity"] == "critical" for f in new_weak) or sudoers_added else "high" if new_weak else "medium"
        ev = {"category": "pam_event", "type": "identity", "source": "linux_pam", "collector": "pam", "identity_category": "config",
              "action": "config_changed", "outcome": "success", "severity": sev,
              "timestamp": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "computer": (self._mi or {}).get("host_name"),
              "target_object": ", ".join(c["path"] for c in changes)[:300],
              "detail": {"files": [c["path"] for c in changes], "changes": changes, "new_findings": new_weak,
                         "sudoers_added": sudoers_added, "sudoers_removed": sudoers_removed, "config_errors": errors}}
        try:
            self._dispatch(ev, self._mi)
            self.stats["drift_events"] += 1
        except Exception as e:                                          # noqa: BLE001
            print(f"[pam] dispatch failed: {e}")
        if sudoers_added:
            for g in sudoers_added:
                self._dispatch_account("sudoer_added", g["who"].lstrip("%"), {"grant": g, "via": "sudoers"}, "critical" if g.get("nopasswd") else "high", now)
        return changes

    def _dispatch_account(self, action: str, user: str, detail: dict, severity: str, now: datetime):
        ev = {"category": "pam_event", "type": "identity", "source": "linux_pam", "collector": "pam", "identity_category": "account",
              "action": action, "outcome": "success", "severity": severity, "timestamp": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
              "computer": (self._mi or {}).get("host_name"), "target_user": user, "username": user, "detail": detail}
        try:
            self._dispatch(ev, self._mi)
        except Exception as e:                                          # noqa: BLE001
            print(f"[pam] dispatch failed: {e}")

    def _drift_loop(self):
        self.check_drift()                                              # baseline
        self._start_observer()
        last_faillock = 0.0
        while not self._stop.is_set():
            if self._dirty.wait(timeout=2.0):
                self._stop.wait(1.0)                                    # editors write in several steps
                self._dirty.clear()
                self.check_drift()
                continue
            now = time.monotonic()
            if now - getattr(self, "_last_poll", 0.0) >= DRIFT_POLL_SECONDS:
                self._last_poll = now
                self.check_drift()
            if now - last_faillock >= FAILLOCK_POLL_SECONDS:
                last_faillock = now
                self._faillock_tick()

    def _faillock_tick(self):
        """Lockouts that appeared since the last tick (faillock / pam_tally2 counters) → pam_auth events."""
        try:
            fl = collect_faillock()
        except Exception:                                               # noqa: BLE001
            return
        now = datetime.now(timezone.utc)
        prev = getattr(self, "_locked_users", set())
        cur = {u for u, v in (fl.get("users") or {}).items() if v.get("locked")}
        for u in sorted(cur - prev):
            v = fl["users"][u]
            ev = {"category": "pam_event", "type": "identity", "source": "linux_pam", "collector": "pam", "identity_category": "pam_auth",
                  "action": "account_locked", "outcome": "failure", "severity": "high", "timestamp": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                  "computer": (self._mi or {}).get("host_name"), "target_user": u, "username": u, "source_ip": v.get("source"),
                  "detail": {"lockout": True, "tool": fl.get("tool"), "failures": v.get("failures"), "deny": fl.get("deny"), "latest": v.get("latest")}}
            if v.get("source"):
                ev["auth_source_ip"] = v["source"]
            try:
                self._dispatch(ev, self._mi)
            except Exception:                                           # noqa: BLE001
                pass
        self._locked_users = cur

    # -- snapshot --
    def _snapshot_loop(self):
        if self._stop.wait(self._delay):
            return
        while not self._stop.is_set():
            self.report()
            self._stop.wait(self._interval)

    def report(self) -> dict:
        """Collect the PAM snapshot now, send one `pam_snapshot` event (+ account events for new UID-0 /
        sudo-group members since the previous snapshot); returns the snapshot."""
        with self._lock:
            snap = collect_snapshot()
            now = datetime.now(timezone.utc)
            uid0 = set(snap["facts"]["uid0_extra"])
            if self._uid0 is not None:
                for u in sorted(uid0 - self._uid0):
                    self._dispatch_account("uid0_added", u, {"uid": 0, "uid0": True, "via": "snapshot"}, "critical", now)
            self._uid0 = uid0
            groups = snap["sudoers"]["groups"]
            if self._sudo_groups is not None:
                for g, members in groups.items():
                    for m in sorted(set(members) - set(self._sudo_groups.get(g, []))):
                        self._dispatch_account("sudoer_added", m, {"group": g, "via": "group"}, "high", now)
            self._sudo_groups = groups
            who = set(snap["sudoers"]["who"])
            if self._sudoers_who is not None and not self._hashes:      # drift loop not running: fall back to snapshot diff
                for w in sorted(who - self._sudoers_who):
                    self._dispatch_account("sudoer_added", w.lstrip("%"), {"via": "sudoers"}, "high", now)
            self._sudoers_who = who
            keys = snap.get("ssh_keys") or {}
            for k in diff_authorized_keys(self._ssh_keys, keys):
                self._dispatch_account("ssh_key_added", k["user"], {"fingerprint": k["fingerprint"], "key_type": k.get("type"),
                                                                     "comment": k.get("comment"), "options": k.get("options"),
                                                                     "path": (keys["users"].get(k["user"]) or {}).get("path"), "via": "snapshot"},
                                       "high" if k["user"] == "root" else "medium", now)
            self._ssh_keys = keys
            self.last_snapshot = snap
            ev = {"timestamp": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "category": "pam_inventory", "action": "pam_inventory",
                  "outcome": "success", "severity": "info", "collector": "pam", "snapshot": snap}
            try:
                self._dispatch(ev, self._mi)
                self.stats["snapshots"] += 1
            except Exception as e:                                      # noqa: BLE001
                print(f"[pam] dispatch failed: {e}")
            s = snap["summary"]
            print(f"[pam] snapshot sent: {s['findings']} finding(s), {s['users_total']} accounts, {s['config_files']} config files")
            return snap

    def start(self):
        if any(t.is_alive() for t in self._threads):
            return
        self._stop = threading.Event()
        tail = self._tail_file if self._log_path else self._tail_journal
        self._threads = [threading.Thread(target=tail, daemon=True, name="pam-tail"),
                         threading.Thread(target=self._drift_loop, daemon=True, name="pam-drift"),
                         threading.Thread(target=self._snapshot_loop, daemon=True, name="pam-snapshot")]
        for t in self._threads:
            t.start()

    def stop(self):
        self._stop.set()
        self._dirty.set()
        if self._observer is not None:
            try:
                self._observer.stop()
            except Exception:                                           # noqa: BLE001
                pass
            self._observer = None


_INSTANCE: Optional[PamCollector] = None


def create(dispatch: Callable, machine_info: dict) -> Optional[PamCollector]:
    global _INSTANCE
    if platform.system() != "Linux":
        return None
    _INSTANCE = PamCollector(dispatch, machine_info)
    return _INSTANCE


def snapshot_now(args: Optional[dict] = None) -> dict:
    """`pam_snapshot` command: collect and send the PAM snapshot immediately."""
    if _INSTANCE is None:
        return {"success": False, "error": "PAM monitoring is not running on this agent (Linux only)"}
    snap = _INSTANCE.report()
    return {"success": True, "taken_at": snap.get("taken_at"), "findings": snap["summary"]["findings"],
            "users_total": snap["summary"]["users_total"], "locked_out": snap["summary"]["locked_out"],
            "config_errors": snap.get("config_errors") or {}}


def status() -> dict:
    if _INSTANCE is None:
        return {"running": False}
    return {"running": True, "stats": dict(_INSTANCE.stats), "last_snapshot_at": (_INSTANCE.last_snapshot or {}).get("taken_at"),
            "config_files": len(_INSTANCE._hashes)}
