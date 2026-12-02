import platform
import threading
from datetime import datetime, timezone
from typing import Callable, Dict, Optional

import psutil

# Importing custom flat schema variables
from schema.process_schema import ProcessEvent, EventCategory, EventOutcome, Severity
from utils.sysview import PROCESSES, HASHES, PROCSCAN
from utils import agent_perf, winproc

_IS_WINDOWS = platform.system() == "Windows"

# Living-off-the-Land Binaries (LOLBins)
LOLBINS_LINUX = {
    "python", "python3", "perl", "ruby", "php", "node",
    "curl", "wget", "nc", "ncat", "netcat", "socat",
    "base64", "xxd", "dd", "bash", "sh", "zsh",
    "awk", "sed", "xargs", "find", "tar", "gzip",
    "openssl", "gpg", "ssh", "scp", "sftp", "rsync",
    "nmap", "tcpdump", "wireshark", "tshark", "strace",
    "gdb", "ltrace", "at", "crontab", "screen", "tmux",
}

LOLBINS_WINDOWS = {
    "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "regsvcs.exe",
    "msiexec.exe", "wmic.exe", "certutil.exe", "bitsadmin.exe",
    "forfiles.exe", "schtasks.exe", "at.exe", "sc.exe",
    "net.exe", "net1.exe", "nltest.exe", "whoami.exe",
    "mimikatz.exe", "psexec.exe", "wevtutil.exe",
    "bcdedit.exe", "vssadmin.exe", "reg.exe",
}

SUSPICIOUS_NAMES = {
    "mimikatz", "meterpreter", "empire", "cobalt", "cobaltstrike",
    "msf", "shellcode", "exploit", "payload", "backdoor", "trojan",
    "ransomware", "cryptominer", "xmrig", "minerd", "kthreadd2",
}

SUSPICIOUS_ARGS = [
    "-enc", "-encodedcommand", "frombase64string", "invoke-expression",
    "iex(", "downloadstring", "bypass", "hidden", "-windowstyle hidden",
    "/c powershell", "cmd /c", "certutil -decode", "bitsadmin /transfer",
    "echo.*|.*base64", "wget.*|.*bash", "curl.*|.*bash",
]

HIGH_CPU_THRESHOLD    = 80.0   # %
HIGH_MEMORY_MB        = 1024   # MB


def _assess_process(name: str, exe: str, cmdline: str) -> tuple:
    """Returns (severity, tags, mitre_technique)."""
    name_lower    = (name or "").lower()
    cmdline_lower = (cmdline or "").lower()
    tags = ["process"]

    lolbins = LOLBINS_WINDOWS if platform.system() == "Windows" else LOLBINS_LINUX
    is_lolbin = name_lower in lolbins or name_lower.rstrip(".exe") in lolbins

    for sus_name in SUSPICIOUS_NAMES:
        if sus_name in name_lower or sus_name in (exe or "").lower():
            return Severity.CRITICAL, tags + ["malware_name"], "T1059"

    for sus_arg in SUSPICIOUS_ARGS:
        if sus_arg in cmdline_lower:
            if is_lolbin:
                return Severity.HIGH, tags + ["lolbin", "suspicious_args"], "T1059"
            return Severity.HIGH, tags + ["suspicious_args"], "T1059"

    if is_lolbin:
        return Severity.MEDIUM, tags + ["lolbin"], None

    return Severity.INFO, tags, None


def _snapshot_process(p: psutil.Process, hint=None) -> Optional[dict]:
    """Build a process snapshot dict.

    `hint` is a utils.winproc.ProcInfo (Windows): parent, name, create time and
    status come from the one system-wide enumeration already made for this poll
    instead of psutil's per-PID ppid_map() / proc_info() — each of those is a
    full enumeration of every process on the machine."""
    try:
        with p.oneshot():
            try:
                exe = p.exe()
            except (psutil.AccessDenied, psutil.ZombieProcess):
                exe = ""
            try:
                cmdline = " ".join(p.cmdline())
            except (psutil.AccessDenied, psutil.ZombieProcess):
                cmdline = ""
            try:
                username = p.username()
            except (psutil.AccessDenied, psutil.ZombieProcess):
                username = ""
            try:
                cwd = p.cwd()
            except (psutil.AccessDenied, psutil.ZombieProcess):
                cwd = ""
            try:
                created = hint.create_time if hint is not None and hint.create_time else p.create_time()
                create_ts = datetime.fromtimestamp(created, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            except Exception:
                create_ts = ""
            if hint is not None:
                ppid, name, status = hint.ppid, hint.name or (exe.rsplit("\\", 1)[-1] if exe else ""), "running"
            else:
                ppid, name, status = p.ppid(), p.name(), p.status()

            return {
                "pid":        p.pid,
                "ppid":       ppid,
                "name":       name,
                "exe":        exe,
                "cmdline":    cmdline,
                "username":   username,
                "cwd":        cwd,
                "created_at": create_ts,
                "status":     status,
            }
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return None


class ProcessCollector:
    """
    Detects new and exited processes and reports them as flat ProcessEvents.

    Incremental: every poll reads only the PID list (EnumProcesses on Windows,
    /proc on Linux) and compares it with the PIDs it already knows. Only a NEW
    PID is opened to read its exe, cmdline, user, cwd and start time; an exited
    PID is reported from the facts remembered when it started. (The old loop
    opened every running process on every poll — on Windows that is an
    OpenProcess, a PEB read for cmdline/cwd and an LSA account lookup per
    process, several hundred times every 1.5 s.)

    Facts are shared through utils.sysview.PROCESSES (network collector and AI
    policy observer enrich their events from it) and executable hashes through
    utils.sysview.HASHES (re-hashed only when size/mtime change).
    """

    # a PID whose facts cannot be read (it vanished between listing and opening,
    # or the OS refuses) is retried this many polls, then left alone until it exits
    MAX_SNAPSHOT_TRIES = 3

    def __init__(
        self,
        dispatch:          Callable,
        machine_info: dict,
        poll_interval:     float = 1.5,
        resource_interval: float = 30.0,
        hash_executables:  bool  = True,
        process_cache=None,
        hash_cache=None,
        list_pids: Callable = None,
        snapshot: Callable = None,
    ):
        self._dispatch          = dispatch
        self._interval          = poll_interval
        self._resource_interval = resource_interval
        self._hash_exe          = hash_executables
        self._stop              = threading.Event()
        self._known_pids: Dict[int, dict] = {}
        self._failed: Dict[int, int] = {}
        self._threads           = []
        self._machine_info =  machine_info
        self._cache  = process_cache if process_cache is not None else PROCESSES
        self._hashes = hash_cache if hash_cache is not None else HASHES
        self._list_pids = list_pids or psutil.pids
        self._snapshot  = snapshot or (lambda pid, hint=None: _snapshot_process(psutil.Process(pid), hint))
        self._custom_snapshot = snapshot is not None
        self._scan = PROCSCAN

    def _get_exe_hash(self, exe_path: str) -> Optional[str]:
        if not exe_path:
            return None
        return self._hashes.get(exe_path).get("sha256")

    def _parent_name(self, ppid, table=None) -> Optional[str]:
        known = self._known_pids.get(ppid)
        if known and known.get("name"):
            return known["name"]
        if table is not None and ppid in table and table[ppid].name:
            return table[ppid].name
        try:
            return psutil.Process(ppid).name()
        except Exception:
            return None

    def _emit_process_event(self, snap: dict, action: str, table=None):
        severity, tags, mitre_tech = _assess_process(
            snap["name"], snap["exe"], snap["cmdline"]
        )

        exe_hash = None
        if self._hash_exe and action == "start":
            exe_hash = self._get_exe_hash(snap["exe"])

        # Parent name for tag context enrichment
        parent_name = self._parent_name(snap["ppid"], table)
        if parent_name:
            tags.append(f"parent:{parent_name}")

        # Populate flat event properties natively
        event = ProcessEvent(
            action                = action,
            outcome               = EventOutcome.SUCCESS,
            severity              = severity,
            tags                  = tags,
            mitre_technique       = mitre_tech,
            mitre_tactic          = "Execution" if mitre_tech else None,
            # Assign flattened processing values directly
            process_pid           = snap["pid"],
            process_ppid          = snap["ppid"],
            process_name          = snap["name"],
            process_executable    = snap["exe"],
            process_command_line  = snap["cmdline"],
            process_working_dir   = snap.get("cwd"),
            process_start_time    = snap.get("created_at"),
            process_user          = snap.get("username"),
            process_sha256        = exe_hash,
        )
        self._dispatch(event.to_dict(), self._machine_info)

    def poll_once(self):
        """One pass: emit start for new PIDs, stop for exited ones."""
        current = set(self._list_pids())
        known = self._known_pids

        # Exited processes first: their PID may already be in use again below
        gone = [pid for pid in known if pid not in current]
        for pid in gone:
            snap = known.pop(pid)
            self._emit_process_event(snap, "stop")
        if gone:
            self._cache.evict(gone)
        for pid in [p for p in self._failed if p not in current]:
            del self._failed[pid]

        # New processes
        new = [pid for pid in sorted(current) if pid not in known and self._failed.get(pid, 0) < self.MAX_SNAPSHOT_TRIES]
        table = None
        if new and _IS_WINDOWS and not self._custom_snapshot:
            table = winproc.scan()                    # one enumeration for every new PID of this poll
        for pid in new:
            tries = self._failed.get(pid, 0)
            try:
                hint = table.get(pid) if table else None
                snap = self._snapshot(pid, hint) if hint is not None else self._snapshot(pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, ValueError):
                snap = None
            if not snap:
                self._failed[pid] = tries + 1
                continue
            self._failed.pop(pid, None)
            known[snap["pid"]] = snap
            self._cache.put(snap["pid"], {"pid": snap["pid"], "ppid": snap["ppid"], "name": snap["name"],
                                          "exe": snap["exe"], "cmdline": snap["cmdline"],
                                          "username": snap["username"]})
            self._emit_process_event(snap, "start", table)

    def _poll_processes(self):
        print("ProcessCollector polling started")
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception as ex:
                print(f"Process poll error: {ex}")
            self._stop.wait(agent_perf.knob("PROCESS_POLL_SECONDS", self._interval))

    def spike_scan(self) -> int:
        """One pass of the shared process scan (utils.sysview.PROCSCAN): CPU% and
        RSS of every process in one walk — Windows: one NtQuerySystemInformation
        — emitting resource_spike for the few that cross a threshold. The same
        scan feeds the resource snapshot's top-process fields. Returns the
        number of spikes emitted."""
        n = 0
        for pid, name, cpu, rss, _mem_pct in self._scan.get(max_age=self._resource_interval / 2):
            mem = rss / (1024 * 1024)
            if cpu > HIGH_CPU_THRESHOLD or mem > HIGH_MEMORY_MB:
                snap = self._known_pids.get(pid)
                if not snap:
                    try:
                        snap = _snapshot_process(psutil.Process(pid))
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                        snap = None
                if not snap:
                    continue
                self._emit_spike(snap, cpu, mem)
                n += 1
        return n

    def _emit_spike(self, snap: dict, cpu: float, mem: float):
        severity = Severity.MEDIUM
        tags = ["process", "resource_spike"]
        if cpu > 95 or mem > 4096:
            severity = Severity.HIGH
            tags.append("potential_cryptominer")
        event = ProcessEvent(
            action                = "resource_spike",
            outcome               = EventOutcome.UNKNOWN,
            severity              = severity,
            tags                  = tags,
            notes                 = f"CPU={cpu:.1f}% MEM={mem:.1f}MB",
            mitre_technique       = "T1496" if cpu > 90 else None,
            mitre_tactic          = "Impact" if cpu > 90 else None,
            process_pid           = snap["pid"],
            process_name          = snap["name"],
            process_executable    = snap["exe"],
            process_user          = snap.get("username"),
            process_cpu_percent   = cpu,
            process_memory_rss_mb = mem,
        )
        self._dispatch(event.to_dict(), self._machine_info)

    def _poll_resources(self):
        """Separately monitor resource usage spikes using flat events."""
        while not self._stop.is_set():
            try:
                self.spike_scan()
            except Exception as ex:
                print(f"Resource poll error: {ex}")
            self._stop.wait(agent_perf.knob("PROCESS_RESOURCE_SECONDS", self._resource_interval))

    def start(self):
        self._stop.clear()
        t1 = threading.Thread(target=self._poll_processes, daemon=True, name="proc-lifecycle")
        t2 = threading.Thread(target=self._poll_resources, daemon=True, name="proc-resources")
        self._threads = [t1, t2]
        for t in self._threads:
            t.start()

    def stop(self):
        self._stop.set()
