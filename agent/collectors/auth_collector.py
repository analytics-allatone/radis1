import re
import os
import time
import platform
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from utils import agent_perf

import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

# Import our updated completely flattened schema
from schema.auth_schema import (
    AuthEvent, EventCategory, EventAction, EventOutcome, Severity
)

# ─────────────────────────────────────────────
#  LINUX AUTH LOG PARSER (FLATTENED)
# ─────────────────────────────────────────────

PATTERNS = {
    "ssh_accept": re.compile(
        r"sshd\[(\d+)\]: Accepted (\S+) for (\S+) from ([\d.a-fA-F:]+) port (\d+)"
    ),
    "ssh_fail": re.compile(
        r"sshd\[(\d+)\]: Failed (\S+) for (?:invalid user )?(\S+) from ([\d.a-fA-F:]+) port (\d+)"
    ),
   "ssh_invalid": re.compile(
        r"sshd\[(\d+)\]: Invalid user (\S+) from ([\d.a-fA-F:]+)(?:\s+port\s+(\d+))?"
    ),
    "ssh_disconnect": re.compile(
        r"sshd\[(\d+)\]: Disconnected from (?:authenticating user )?(?:\s+)?(\S+)?\s+([\d.a-fA-F:]+) port (\d+)"
    ),
    "ssh_recv_disconnect": re.compile(
        r"sshd\[(\d+)\]: Received disconnect from ([\d.a-fA-F:]+) port (\d+)"
    ),

#    "ssh_invalid": re.compile(
#        r"sshd\[(\d+)\]: Invalid user (\S+) from ([\d.a-fA-F:]+)"
#    ),
#   "ssh_disconnect": re.compile(
#    r"sshd\[(\d+)\]: Disconnected from (?:(?:authenticating|invalid) user )?(\S+) ([\d.a-fA-F:]+) port (\d+)"
#    ),
    "sudo": re.compile(
        r"sudo:\s+(\S+)\s*:\s*TTY=(\S+)\s*;\s*PWD=(\S+)\s*;\s*USER=(\S+)\s*;\s*COMMAND=(.*)"
    ),
    "sudo_fail": re.compile(
        r"sudo:\s+(\S+)\s*:\s*(\d+) incorrect password attempt"
    ),
    "pam_open": re.compile(
        r"(pam_unix|pam_sss)\((\S+):session\): session opened for user (\S+)"
    ),
    "pam_close": re.compile(
        r"(pam_unix|pam_sss)\((\S+):session\): session closed for user (\S+)"
    ),
    "pam_fail": re.compile(
        r"(pam_unix|pam_sss)\((\S+):auth\): authentication failure.*user=(\S+)"
    ),
    "su_success": re.compile(
        r"su\[(\d+)\]: Successful su for (\S+) by (\S+)"
    ),
    "su_fail": re.compile(
        r"su\[(\d+)\]: FAILED su for (\S+) by (\S+)"
    ),
    "useradd": re.compile(r"useradd\[(\d+)\]: new user: name=(\S+)"),
    "userdel":  re.compile(r"userdel\[(\d+)\]: delete user '(\S+)'"),
    "passwd": re.compile(r"passwd\[(\d+)\]: password changed for (\S+)"),
    "login_success": re.compile(r"login\[(\d+)\]: ROOT LOGIN|login\[(\d+)\]: LOGIN ON \S+ BY (\S+)"),
    "logind_login":  re.compile(r"systemd-logind\[(\d+)\]: New session (\S+) of user (\S+)"),
    "logind_logout": re.compile(r"systemd-logind\[(\d+)\]: Removed session (\S+)"),
    "cron": re.compile(r"CRON\[(\d+)\]: \((\S+)\) CMD \((.*)\)"),
}

MONTH_MAP = {
    "Jan":1,"Feb":2,"Mar":3,"Apr":4,"May":5,"Jun":6,
    "Jul":7,"Aug":8,"Sep":9,"Oct":10,"Nov":11,"Dec":12
}

def _parse_timestamp(ts_str: str) -> str:
    """Parse syslog timestamp like 'Jun 15 14:32:01' to ISO8601."""
    try:
        parts = ts_str.split()
        month = MONTH_MAP.get(parts[0], 1)
        day   = int(parts[1])
        t     = parts[2]
        year  = datetime.now().year
        h, m, s = map(int, t.split(":"))
        dt = datetime(year, month, day, h, m, s, tzinfo=timezone.utc)
        return dt.isoformat()
    except Exception:
        return datetime.now(timezone.utc).isoformat()


def parse_auth_line(line: str, dispatch: Callable, machine_info):
    """Parse a single auth log line and emit a AuthEvent if matched."""
#    print(f"[RAW AUTH LOG] {line.rstrip()}")
    line = line.strip()
    if not line:
        return

    syslog_re = re.match(
        r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)", line
    )
    timestamp = datetime.now(timezone.utc).isoformat()
    if syslog_re:
        timestamp = _parse_timestamp(syslog_re.group(1))
        msg       = syslog_re.group(3)
    else:
        msg = line

    event = None

    # ── SSH ACCEPT ──────────────────────────────
    m = PATTERNS["ssh_accept"].search(msg)
    if m:
        event = AuthEvent(
            timestamp = timestamp,
            action    = EventAction.SSH_ACCEPT,
            outcome   = EventOutcome.SUCCESS,
            severity  = Severity.INFO,
            collector = "auth_log",
            tags      = ["ssh", "authentication"],
            user_name = m.group(3),
            auth_method  = m.group(2),  # password|publickey
            auth_source_ip   = m.group(4),
            auth_source_port = int(m.group(5)),
            auth_session_type= "ssh",
            process_pid  = int(m.group(1)),
            process_name = "sshd"
        )
    
    # ── SSH FAIL ────────────────────────────────
    m = PATTERNS["ssh_fail"].search(msg)
    if m and not event:
        event = AuthEvent(
            timestamp = timestamp,
            action    = EventAction.SSH_FAIL,
            outcome   = EventOutcome.FAILURE,
            severity  = Severity.HIGH,
            collector = "auth_log",
            tags      = ["ssh", "authentication", "brute_force_candidate"],
            user_name = m.group(3),
            auth_method    = m.group(2),
            auth_source_ip     = m.group(4),
            auth_source_port   = int(m.group(5)),
            auth_session_type   = "ssh",
            auth_failure_reason = "bad credentials",
            process_pid    = int(m.group(1)),
            process_name   = "sshd",
            mitre_tactic   = "Credential Access",
            mitre_technique = "T1110"
        )
    # ── SSH INVALID USER ────────────────────────
    m = PATTERNS["ssh_invalid"].search(msg)
    if m and not event:
        event = AuthEvent(
            timestamp = timestamp,
            action    = EventAction.SSH_FAIL,      # invalid user = failed auth
            outcome   = EventOutcome.FAILURE,
            severity  = Severity.HIGH,
            collector = "auth_log",
            tags      = ["ssh", "authentication", "invalid_user", "brute_force_candidate"],
            user_name = m.group(2),
            auth_source_ip = m.group(3),
            auth_session_type = "ssh",
            auth_failure_reason = "invalid user",
            process_pid  = int(m.group(1)),
            process_name = "sshd",
            mitre_tactic    = "Credential Access",
            mitre_technique = "T1110"
        )
    # ── SSH DISCONNECT (pre-auth) ───────────────
    m = PATTERNS["ssh_disconnect"].search(msg)
    if m and not event:
        event = AuthEvent(
            timestamp = timestamp,
            action    = EventAction.SSH_FAIL,
            outcome   = EventOutcome.FAILURE,
            severity  = Severity.LOW,
            collector = "auth_log",
            tags      = ["ssh", "disconnect", "brute_force_candidate"],
            user_name = m.group(2),
            auth_source_ip   = m.group(3),
            auth_source_port = int(m.group(4)),
            auth_session_type = "ssh",
            process_pid  = int(m.group(1)),
            process_name = "sshd",
        )
    m = PATTERNS["ssh_recv_disconnect"].search(msg)
    if m and not event:
         event = AuthEvent(
	     timestamp = timestamp,
	     action    = EventAction.SSH_FAIL,
	     outcome   = EventOutcome.FAILURE,
	     severity  = Severity.LOW,
	     tags      = ["ssh", "disconnect", "brute_force_candidate"],
	     auth_source_ip   = m.group(2),
	     auth_source_port = int(m.group(3)),
	     auth_session_type = "ssh",
	     process_pid  = int(m.group(1)),
	     process_name = "sshd",
	     )
    # ── SUDO EXECUTION ──────────────────────────
    m = PATTERNS["sudo"].search(msg)
    if m and not event:
        event = AuthEvent(
            timestamp = timestamp,
            action    = EventAction.SUDO,
            outcome   = EventOutcome.SUCCESS,
            severity  = Severity.MEDIUM,
            collector = "auth_log",
            tags      = ["sudo", "privilege_escalation"],
            user_name     = m.group(1),
            user_terminal = m.group(2),
            auth_sudo_command = m.group(5).strip(),
            auth_method       = "sudo",
            mitre_tactic    = "Privilege Escalation",
            mitre_technique = "T1548.003"
        )

    # ── PAM FAILURE ─────────────────────────────
    m = PATTERNS["pam_fail"].search(msg)
    if m and not event:
        event = AuthEvent(
            timestamp = timestamp,
            action    = EventAction.LOGIN_FAIL,
            outcome   = EventOutcome.FAILURE,
            severity  = Severity.MEDIUM,
            collector = "auth_log",
            tags      = ["pam", "authentication"],
            user_name = m.group(3),
            auth_method         = "pam",
            auth_pam_module     = m.group(1),
            auth_session_type   = m.group(2),
            auth_failure_reason = "authentication failure"
        )

    # ── USER ADD ────────────────────────────────
    m = PATTERNS["useradd"].search(msg)
    if m and not event:
        event = AuthEvent(
            timestamp = timestamp,
            action    = EventAction.USER_ADD,
            outcome   = EventOutcome.SUCCESS,
            severity  = Severity.HIGH,
            collector = "auth_log",
            tags      = ["user_management", "persistence_candidate"],
            user_name    = m.group(2),
            process_pid  = int(m.group(1)),
            process_name = "useradd",
            mitre_tactic    = "Persistence",
            mitre_technique = "T1136"
        )

    # ── USER DELETE ─────────────────────────────
    m = PATTERNS["userdel"].search(msg)
    if m and not event:
        event = AuthEvent(
            timestamp = timestamp,
            action    = EventAction.USER_DEL,
            outcome   = EventOutcome.SUCCESS,
            severity  = Severity.HIGH,
            collector = "auth_log",
            tags      = ["user_management"],
            user_name    = m.group(2),
            process_pid  = int(m.group(1)),
            process_name = "userdel"
        )

    # ── PASSWORD CHANGE ─────────────────────────
    m = PATTERNS["passwd"].search(msg)
    if m and not event:
        event = AuthEvent(
            timestamp = timestamp,
            action    = EventAction.PASSWD_CHG,
            outcome   = EventOutcome.SUCCESS,
            severity  = Severity.MEDIUM,
            collector = "auth_log",
            tags      = ["credential_change"],
            user_name    = m.group(2),
            process_pid  = int(m.group(1)),
            process_name = "passwd"
        )
    # ── SSH DISCONNECT (pre-auth probe) ─────────
    m = PATTERNS["ssh_disconnect"].search(msg)
    if m and not event:
        event = AuthEvent(
            timestamp = timestamp,
	        action    = EventAction.SSH_FAIL,
	        outcome   = EventOutcome.FAILURE,
	        severity  = Severity.LOW,
	        collector = "auth_log",
	        tags      = ["ssh", "disconnect", "preauth", "brute_force_candidate"],
	        user_name = m.group(2),
	        auth_source_ip   = m.group(3),
	        auth_source_port = int(m.group(4)),
	        auth_session_type   = "ssh",
	        auth_failure_reason = "pre-auth disconnect",
	        process_pid  = int(m.group(1)),
	        process_name = "sshd",
	        mitre_tactic    = "Credential Access",
	        mitre_technique = "T1110"
	    )
    if event:
        try:
        #print(f"[MATCHED] {line}")   # only prints when something matched
            dispatch(event.to_dict(), machine_info)
        except Exception as e:
            print(f"[AUTH] dispatch/build error: {e}")
   
# ─────────────────────────────────────────────
#  COLLECTORS LAYER
# ─────────────────────────────────────────────

class LinuxAuthCollector:
    """Tails /var/log/auth.log (or /var/log/secure) in real time."""

    AUTH_LOG_CANDIDATES = [
        "/var/log/auth.log",
        "/var/log/secure",
        "/var/log/messages",
    ]

    def __init__(self, dispatch: Callable, machine_info: dict, log_path: str = None, parse_history: bool = False,
                 tail_interval: float = 0.25):
        self._dispatch = dispatch
        self._tail_interval = tail_interval
        self._log_path = log_path or self._find_log()
        self._parse_history = parse_history
        self._stop = threading.Event()
        self._thread = None
        self._machine_info = machine_info

    def _find_log(self) -> str:
        for p in self.AUTH_LOG_CANDIDATES:
            if Path(p).exists():
                return p
        print("No auth log found. Checked: " + str(self.AUTH_LOG_CANDIDATES))
        return self.AUTH_LOG_CANDIDATES[0]

    def _tail(self):
        """Follow the auth log; reopen it after rotation, and wait for it to
        appear if it does not exist yet (instead of crashing the thread)."""
        first = True
        warned = False
        while not self._stop.is_set():
            try:
                with open(self._log_path, "r", errors="replace") as f:
                    print(f"Tailing auth log: {self._log_path}")
                    warned = False
                    if first and not self._parse_history:
                        f.seek(0, 2)          # first open: only new lines; after rotation: whole new file
                    first = False
                    idle_ticks = 0
                    while not self._stop.is_set():
                        line = f.readline()
                        if line:
                            try:
                                parse_auth_line(line, self._dispatch, self._machine_info)
                            except Exception as e:
                                print(f"[AUTH] parse error: {e}")
                            continue
                        if self._stop.wait(agent_perf.knob("AUTH_TAIL_SECONDS", self._tail_interval)):
                            break
                        # rotation check: a stat every few seconds is plenty (it was one per idle tick)
                        idle_ticks += 1
                        if idle_ticks % 8:
                            continue
                        try:
                            if Path(self._log_path).stat().st_ino != os.fstat(f.fileno()).st_ino:
                                print("Auth log rotated, reopening...")
                                break
                        except FileNotFoundError:
                            break             # rotated away; reopen when it reappears
            except PermissionError:
                if not warned:
                    print(f"Permission denied reading {self._log_path}. Run as root.")
                    warned = True
            except FileNotFoundError:
                if not warned:
                    print(f"Auth log not found: {self._log_path} — will keep checking")
                    warned = True
            self._stop.wait(5.0)

    def start(self):
        self._thread = threading.Thread(target=self._tail, daemon=True, name="auth-tail")
        self._thread.start()

    def stop(self):
        self._stop.set()


class WindowsAuthCollector:
    """Reads Windows Security Event Log for auth events."""

    LOGON_TYPES = {
        2: "interactive", 3: "network", 4: "batch", 5: "service",
        7: "unlock", 8: "network_cleartext", 9: "new_credentials",
        10: "remote_interactive", 11: "cached_interactive",
    }

    EVENT_MAP = {
        4624: (EventAction.LOGIN,      EventOutcome.SUCCESS, Severity.INFO,   "logon"),
        4625: (EventAction.LOGIN_FAIL, EventOutcome.FAILURE, Severity.HIGH,   "logon_failed"),
        4634: (EventAction.LOGOUT,     EventOutcome.SUCCESS, Severity.INFO,   "logoff"),
        4648: (EventAction.LOGIN,      EventOutcome.SUCCESS, Severity.MEDIUM, "explicit_credential"),
        4720: (EventAction.USER_ADD,   EventOutcome.SUCCESS, Severity.HIGH,   "user_created"),
        4726: (EventAction.USER_DEL,   EventOutcome.SUCCESS, Severity.HIGH,   "user_deleted"),
        4738: (EventAction.PASSWD_CHG, EventOutcome.SUCCESS, Severity.MEDIUM, "account_changed"),
    }

    # at most this many records are read per poll (a burst, or the agent was
    # paused for a long time); the newest ones win
    MAX_RECORDS_PER_POLL = 5000

    def __init__(self, dispatch: Callable, machine_info: dict, poll_interval: float = 5):
        self._dispatch      = dispatch
        self._poll_interval = poll_interval
        self._stop          = threading.Event()
        self._last_record   = 0
        self._thread        = None
        self._machine_info  = machine_info

    @staticmethod
    def _newest_record(evt, hand) -> int:
        return evt.GetOldestEventLogRecord(hand) + evt.GetNumberOfEventLogRecords(hand) - 1

    def poll_once(self, evt, log_type: str = "Security") -> int:
        """Read the records written since the last poll and process them oldest
        first. Returns how many records were read.

        A fresh handle each poll, read backwards from the newest record until the
        last one already seen: the cost is proportional to what is new. (The old
        loop kept one handle reading backwards sequentially: after the first
        chunks it walked the whole existing log toward the oldest record and then
        never saw a new record again.)"""
        hand = evt.OpenEventLog(None, log_type)
        try:
            newest = self._newest_record(evt, hand)
            if newest < self._last_record:          # log was cleared: start over
                self._last_record = 0
            if newest <= self._last_record:
                return 0
            flags = evt.EVENTLOG_BACKWARDS_READ | evt.EVENTLOG_SEQUENTIAL_READ
            fresh = []
            done = False
            while not done and not self._stop.is_set():
                chunk = evt.ReadEventLog(hand, flags, 0)
                if not chunk:
                    break
                for ev in chunk:
                    if ev.RecordNumber <= self._last_record or len(fresh) >= self.MAX_RECORDS_PER_POLL:
                        done = True
                        break
                    fresh.append(ev)
        finally:
            try:
                evt.CloseEventLog(hand)
            except Exception:
                pass
        # records written while we read are already in `fresh`: never read them twice
        self._last_record = max([self._last_record, newest] + [ev.RecordNumber for ev in fresh[:1]])
        for ev in reversed(fresh):
            eid = ev.EventID & 0xFFFF
            if eid in self.EVENT_MAP:
                self._process_event(ev, eid)
        return len(fresh)

    def _read_events(self):
        try:
            import win32evtlog
        except ImportError:
            print("pywin32 not installed. Run: pip install pywin32")
            return

        # start at the newest record: history is not replayed (as on Linux)
        try:
            hand = win32evtlog.OpenEventLog(None, "Security")
            try:
                self._last_record = self._newest_record(win32evtlog, hand)
            finally:
                win32evtlog.CloseEventLog(hand)
        except Exception as ex:
            print(f"Windows event log not readable: {ex}")

        warned = False
        while not self._stop.is_set():
            try:
                self.poll_once(win32evtlog)
                warned = False
            except Exception as ex:
                if not warned:                       # once per failure streak, not every poll
                    print(f"Windows event read: {ex}")
                    warned = True
            self._stop.wait(agent_perf.knob("AUTH_POLL_SECONDS", self._poll_interval))

    def _process_event(self, ev, eid: int):
        try:
            action, outcome, severity, tag = self.EVENT_MAP[eid]
            strings = ev.StringInserts or []

            user_name  = strings[5] if len(strings) > 5 else None
            src_ip     = strings[18] if len(strings) > 18 else None
            logon_type = int(strings[8]) if len(strings) > 8 and strings[8].isdigit() else None

            ts = ev.TimeGenerated.isoformat()

            event = AuthEvent(
                timestamp = ts,
                action    = action,
                outcome   = outcome,
                severity  = severity,
                collector = "windows_eventlog",
                tags      = ["windows", "authentication", tag],
                user_name = user_name,
                auth_source_ip   = src_ip,
                auth_session_type= self.LOGON_TYPES.get(logon_type, str(logon_type)) if logon_type else None,
                auth_method      = "password"
            )
            
            if eid == 4625:
                event.mitre_tactic    = "Credential Access"
                event.mitre_technique = "T1110"
            self._dispatch(event.to_dict(), self._machine_info)
        except Exception as ex:
            print(f"Event parse error: {ex}")

    def start(self):
        self._stop.clear()
        self._thread = threading.Thread(target=self._read_events, daemon=True, name="win-evtlog")
        self._thread.start()

    def stop(self):
        self._stop.set()


class _AuthBundle:
    """v9.1.1: the auth collector plus the identity collectors (AD on Windows DCs,
    PAM on Linux) under one start/stop, so agent.py needs no new line."""

    def __init__(self, auth, extra):
        self._auth = auth
        self._extra = [c for c in extra if c is not None]

    def start(self):
        self._auth.start()
        for c in self._extra:
            try:
                c.start()
            except Exception as e:                       # noqa: BLE001 — never take the auth collector down
                print(f"[auth] identity collector failed to start: {e}")

    def stop(self):
        self._auth.stop()
        for c in self._extra:
            try:
                c.stop()
            except Exception:                            # noqa: BLE001
                pass

    def __getattr__(self, name):                          # poll_once etc. of the wrapped collector
        return getattr(self._auth, name)


def create_auth_collector(dispatch: Callable, machine_info, poll_interval: float = 5.0,
                          tail_interval: float = 0.25):
    if platform.system() == "Windows":
        auth = WindowsAuthCollector(dispatch, machine_info, poll_interval=poll_interval)
    else:
        auth = LinuxAuthCollector(dispatch, machine_info, tail_interval=tail_interval)
    extra = []
    try:                                                  # v9.1.1 identity: AD (Windows DC) / PAM (Linux) monitoring
        from collectors import identity_commands
        extra = identity_commands.create_collectors(dispatch, machine_info)
    except Exception as e:                                # noqa: BLE001
        print(f"[auth] identity collectors unavailable: {e}")
    return _AuthBundle(auth, extra)