import fnmatch
import os
import re
import stat
import time
import platform
import threading
from collections import OrderedDict
from pathlib import Path
from datetime import datetime, timezone
from typing import List, Optional, Callable

try:
    from watchdog.observers import Observer
    from watchdog.observers.polling import PollingObserver
    from watchdog.events import (
        FileSystemEventHandler, FileCreatedEvent, FileDeletedEvent,
        FileModifiedEvent, FileMovedEvent, DirCreatedEvent,
        DirDeletedEvent, DirModifiedEvent, DirMovedEvent
    )
    WATCHDOG_AVAILABLE = True
except ImportError:
    WATCHDOG_AVAILABLE = False

import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

# Import the new flat file schema components
from schema.file_schema import FileEvent, EventCategory, EventOutcome, Severity, EventAction
from utils.sysview import HASHES
from utils import agent_perf

_IS_WINDOWS = platform.system() == "Windows"

# ─────────────────────────────────────────────
#  COST POLICY (v8.9)
# ─────────────────────────────────────────────
# Folders that only ever churn and never carry a detection: browser/app caches,
# temp, sync-client stores, UWP package state, thumbnails, registry hive logs.
# Matched with fnmatch against the full path (case-insensitive on Windows), so a
# pattern applies to every user profile. FILE_IGNORE_PATTERNS in .env adds more.
DEFAULT_IGNORE_PATTERNS_WINDOWS = [
    r"*\AppData\Local\Temp", r"*\AppData\Local\Temp\*",
    r"*\AppData\Local\*\Cache", r"*\AppData\Local\*\Cache\*",
    r"*\AppData\Local\*\*Cache*\*", r"*\AppData\Local\*\Code Cache\*", r"*\AppData\Local\*\GPUCache\*",
    r"*\AppData\Local\Google\Chrome\User Data\*", r"*\AppData\Local\Microsoft\Edge\User Data\*",
    r"*\AppData\Local\BraveSoftware\*\User Data\*", r"*\AppData\Local\Mozilla\Firefox\Profiles\*\cache2\*",
    r"*\AppData\Roaming\Mozilla\Firefox\Profiles\*\storage\*",
    r"*\AppData\Local\Microsoft\Windows\INetCache\*", r"*\AppData\Local\Microsoft\Windows\WebCache\*",
    r"*\AppData\Local\Microsoft\Windows\Explorer\*", r"*\AppData\Local\Microsoft\Windows\Notifications\*",
    r"*\AppData\Local\Microsoft\Windows\Caches\*", r"*\AppData\Local\Microsoft\Windows\History\*",
    r"*\AppData\Local\Microsoft\Windows\PowerShell\*", r"*\AppData\Local\Microsoft\Windows\WER\*",
    r"*\AppData\Local\Microsoft\Outlook\*", r"*\AppData\Local\Microsoft\OneDrive\*",
    r"*\AppData\Local\Microsoft\Teams\*", r"*\AppData\Roaming\Microsoft\Teams\*",
    r"*\AppData\Local\Packages\*", r"*\AppData\Local\ConnectedDevicesPlatform\*",
    r"*\AppData\Local\Microsoft\Windows\UsrClass.dat*", r"*\AppData\Local\CrashDumps\*",
    r"*\AppData\Local\D3DSCache\*", r"*\AppData\Local\NVIDIA\*", r"*\AppData\Local\Comms\*",
    r"*\AppData\Local\Microsoft\Windows\SettingSync\*", r"*\AppData\Local\Microsoft\TokenBroker\*",
    r"*\AppData\Local\Microsoft\Windows\CloudStore\*", r"*\AppData\Local\Microsoft\Windows\Explorer\*",
    r"*\AppData\Local\Microsoft\Windows\ActionCenterCache\*", r"*\AppData\Local\Microsoft\Windows\SchCache\*",
    r"*\AppData\Roaming\Microsoft\Windows\Recent\*", r"*\AppData\Roaming\Code\*",
    r"*\AppData\Roaming\Slack\*", r"*\AppData\Roaming\Zoom\*", r"*\AppData\Roaming\discord\*",
    r"*\OneDrive*\*", r"*\OneDrive*", r"*\Dropbox\.dropbox.cache\*", r"*\iCloudDrive\*",
    r"*\node_modules\*", r"*\.vscode\*", r"*\.git\objects\*",
    r"*\ProgramData\Microsoft\Windows Defender\*", r"*\ProgramData\Microsoft\Diagnosis\*",
    r"*\ProgramData\Microsoft\Windows\WER\*", r"*\ProgramData\Microsoft\Search\*",
    r"*\ProgramData\Microsoft\Network\Downloader\*", r"*\ProgramData\USOShared\*",
    r"*\ProgramData\Microsoft\Windows\AppRepository\*", r"*\ProgramData\Package Cache\*",
    r"*\ProgramData\NVIDIA*\*", r"*\ProgramData\Intel\*", r"*\ProgramData\Microsoft\EdgeUpdate\*",
    r"*\ProgramData\Microsoft\Windows\Caches\*",
    r"C:\Windows\System32\winevt\*", r"C:\Windows\System32\config\*", r"C:\Windows\System32\LogFiles\*",
    r"C:\Windows\System32\SleepStudy\*", r"C:\Windows\System32\sru\*", r"C:\Windows\System32\spp\*",
    r"C:\Windows\System32\wbem\Repository\*", r"C:\Windows\System32\Tasks\Microsoft\*",
    r"C:\Windows\System32\catroot2\*", r"C:\Windows\System32\WDI\*", r"C:\Windows\System32\Microsoft\Protect\*",
]
DEFAULT_IGNORE_PATTERNS_LINUX = [
    "/home/*/.cache/*", "/root/.cache/*", "/home/*/.local/share/Trash/*", "/home/*/.mozilla/firefox/*/cache2/*",
    "/home/*/.config/*/Cache/*", "/home/*/.config/*/Code Cache/*", "/home/*/.config/*/GPUCache/*",
    "/home/*/.config/google-chrome/*", "/home/*/.config/chromium/*", "/home/*/.config/microsoft-edge/*",
    "/home/*/.vscode-server/*", "/home/*/.vscode/*", "/home/*/snap/*/common/.cache/*", "/home/*/.npm/_cacache/*",
    "/home/*/.local/share/containers/*", "/home/*/.docker/*", "/root/.npm/_cacache/*",
    "*/node_modules/*", "*/.git/objects/*", "*/__pycache__/*",
    "/var/log/journal/*", "/var/log/sa/*", "/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog", "/var/log/faillog",
    "/var/log/audit/*", "/var/log/sysstat/*", "/var/log/pcp/*", "/var/log/httpd/*_log.*", "/var/log/nginx/*.gz",
    "/tmp/systemd-private-*", "/tmp/systemd-private-*/*", "/tmp/.X11-unix/*", "/tmp/.ICE-unix/*", "/tmp/snap-private-tmp/*",
    "/tmp/*.sock", "/tmp/.s.PGSQL*",
]
# basename patterns: churn files inside otherwise-watched folders
DEFAULT_IGNORE_NAMES_WINDOWS = [
    "ntuser.dat*", "usrclass.dat*", "*.log1", "*.log2", "*.blf", "*.regtrans-ms", "*.tmp", "*.temp", "*.etl", "*.pf",
    "*.ldb", "*.lock", "~$*", "*.crdownload", "*.partial", "*.part", "thumbs.db", "desktop.ini", "*.ost", "*.pst",
    "*.nst", "*.evtx", "*.chk", "*.jrs", "*.edb", "*.sqlite-wal", "*.sqlite-journal", "*.db-wal", "*.db-shm",
    "*.ldf", "*.mdf", "*.vhdx", "*.vmdk", "*.iso", "*.dmp", "*.cab", "*.msp.tmp",
]
DEFAULT_IGNORE_NAMES_LINUX = [
    "*.swp", "*.swx", "*~", ".~lock.*", "*.tmp", "*.temp", "*.part", "*.crdownload", "*.sqlite-wal", "*.sqlite-journal",
    "*.db-wal", "*.db-shm", "*.lock", "*.pid", "*.sock", "*.journal", "*.journal~", "*.pyc", "core", "core.*",
    "*.qcow2", "*.img", "*.iso", "*.vmdk",
]

# Which files get sha256/sha1/md5 (a detection can act on them); everything else
# is reported without hashes and change-detected by size + mtime instead. Logs,
# databases, caches, media are never read.
DEFAULT_HASH_EXTENSIONS = {
    # executables / libraries / drivers / installers
    ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".drv", ".efi", ".msi", ".msp", ".mst", ".msix", ".appx",
    ".so", ".ko", ".bin", ".run", ".deb", ".rpm", ".apk", ".dmg", ".pkg", ".jar", ".war", ".ear", ".class", ".pyc", ".pyd",
    # scripts / macros / shortcuts
    ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".sct", ".inf", ".reg",
    ".lnk", ".url", ".sh", ".bash", ".zsh", ".py", ".pyw", ".pl", ".rb", ".php", ".lua", ".ts", ".mjs", ".cjs", ".elf",
    # documents (macro carriers, phishing payloads)
    ".doc", ".docx", ".docm", ".dot", ".dotm", ".xls", ".xlsx", ".xlsm", ".xlsb", ".xlam", ".ppt", ".pptx", ".pptm", ".pps",
    ".ppsm", ".rtf", ".pdf", ".one", ".pub", ".vsd", ".vsdx", ".odt", ".ods", ".odp", ".chm", ".xml", ".svg",
    # archives / disk images
    ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".cab", ".iso", ".img", ".vhd", ".vhdx", ".ace", ".arj",
    # credentials / certificates / config
    ".pem", ".key", ".crt", ".cer", ".pfx", ".p12", ".ppk", ".kdbx", ".env", ".conf", ".cfg", ".ini", ".yaml", ".yml",
    ".json", ".toml", ".plist", ".service", ".timer", ".cron", ".sudoers", ".rules", ".policy", ".profile",
}
# no extension (binaries in /usr/bin, dot-files, /etc entries): hashed when under these roots
HASH_NOEXT_ROOTS_LINUX = ("/etc", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/bin", "/sbin",
                          "/boot", "/root", "/home", "/opt", "/tmp", "/var/tmp", "/dev/shm")

# ─────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────

_resolved_dirs: "OrderedDict[str, str]" = OrderedDict()      # parent dir → resolved parent dir
_owner_names: dict = {}                                        # uid → name, ("g", gid) → name
_RESOLVED_MAX = 4096


def _resolve_path(path: str) -> str:
    """Path(path).resolve() was called twice per event — on Windows that opens
    the file (GetFinalPathNameByHandle), on Linux it is an lstat per component.
    Directories rarely move, so resolve the parent once and cache it."""
    d, name = os.path.split(path)
    r = _resolved_dirs.get(d)
    if r is None:
        try:
            r = str(Path(d).resolve())
        except OSError:
            r = os.path.abspath(d)
        _resolved_dirs[d] = r
        if len(_resolved_dirs) > _RESOLVED_MAX:
            _resolved_dirs.popitem(last=False)
    else:
        _resolved_dirs.move_to_end(d)
    return os.path.join(r, name)


def _owner(uid, gid):
    u = _owner_names.get(uid)
    g = _owner_names.get(("g", gid))
    if u is None or g is None:
        import pwd, grp
        try:
            u = pwd.getpwuid(uid).pw_name
        except Exception:                                      # noqa: BLE001
            u = str(uid)
        try:
            g = grp.getgrgid(gid).gr_name
        except Exception:                                      # noqa: BLE001
            g = str(gid)
        if len(_owner_names) > 2000:
            _owner_names.clear()
        _owner_names[uid], _owner_names[("g", gid)] = u, g
    return u, g


def should_hash(path: str, ext: str, hash_exts=None) -> bool:
    """Hash policy: by extension (DEFAULT_HASH_EXTENSIONS / FILE_HASH_EXTENSIONS);
    files without an extension are hashed under the system/user roots on Linux
    and never on Windows (there every program file has one)."""
    exts = DEFAULT_HASH_EXTENSIONS if hash_exts is None else hash_exts
    if ext:
        return ext in exts
    if _IS_WINDOWS:
        return False
    return path.startswith(HASH_NOEXT_ROOTS_LINUX)


def _populate_file_fields(event_obj: FileEvent, path: str, old_path: str = None, old_sha256: str = None,
                          hash_max_bytes: int = 0, hash_cache=None, hash_exts=None, hash_enabled: bool = True):
    """Enriches the FileEvent instance with file-level attributes directly.

    Hashes come from the shared HashCache (a file is read again only when its
    size/mtime changed), only for the extensions in the hash policy, and are
    skipped for files larger than `hash_max_bytes` (> 0). Returns the stat
    result (or None)."""
    name = os.path.basename(path)
    _, ext = os.path.splitext(name)
    ext = ext.lower()
    event_obj.file_path = _resolve_path(path)
    event_obj.file_name = name
    event_obj.file_extension = ext
    event_obj.file_directory = os.path.dirname(path)
    event_obj.file_old_path = old_path
    event_obj.file_old_sha256 = old_sha256

    st = None
    try:
        st = os.stat(path)
        event_obj.file_size_bytes = st.st_size
        event_obj.file_inode = st.st_ino if not _IS_WINDOWS else None
        event_obj.file_modified_at = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
        event_obj.file_created_at = datetime.fromtimestamp(st.st_ctime, tz=timezone.utc).isoformat()
        event_obj.file_permissions = stat.filemode(st.st_mode)
        if not _IS_WINDOWS:
            event_obj.file_owner, event_obj.file_group = _owner(st.st_uid, st.st_gid)
    except (FileNotFoundError, PermissionError, OSError):
        st = None

    if st is not None and stat.S_ISREG(st.st_mode) and hash_enabled and should_hash(path, ext, hash_exts):
        hashes = (hash_cache or HASHES).get(path, max_bytes=hash_max_bytes, st=st)
        event_obj.file_sha256 = hashes["sha256"]
        event_obj.file_sha1 = hashes["sha1"]
        event_obj.file_md5 = hashes["md5"]
    return st


def _populate_user_fields(event_obj: FileEvent):
    """Enriches the FileEvent instance with user metrics directly."""
    try:
        if platform.system() != "Windows":
            import pwd
            pw = pwd.getpwuid(os.getuid())
            event_obj.user_name = pw.pw_name
            event_obj.user_uid = os.getuid()
            event_obj.user_gid = os.getgid()
            event_obj.user_effective_uid = os.geteuid()
            event_obj.user_effective_gid = os.getegid()
            event_obj.user_home_dir = pw.pw_dir
            event_obj.user_shell = pw.pw_shell
        else:
            import getpass
            event_obj.user_name = getpass.getuser()
    except Exception:
        pass


def _severity_for_path(path: str) -> Severity:
    """Assign severity based on path sensitivity."""
    path_lower = path.lower()
    critical_patterns = [
        "/etc/passwd", "/etc/shadow", "/etc/sudoers",
        "c:\\windows\\system32", "/boot/", "/usr/bin/",
        "/.ssh/", ".bashrc", ".bash_profile", ".profile",
        "c:\\users\\administrator", "/root/",
    ]
    high_patterns = [
        "/etc/", "/usr/", "/bin/", "/sbin/",
        "c:\\windows\\", "c:\\program files\\",
        ".env", "id_rsa", "authorized_keys",
    ]
    for pat in critical_patterns:
        if pat in path_lower:
            return Severity.CRITICAL
    for pat in high_patterns:
        if pat in path_lower:
            return Severity.HIGH
    return Severity.INFO


# ─────────────────────────────────────────────
#  WATCHDOG HANDLER
# ─────────────────────────────────────────────

class SentinelFileHandler(FileSystemEventHandler):
    """Turns watchdog events into FileEvents.

    Cost controls (all keep the event schema unchanged):
      * `debounce` > 0: "modified" notifications for one file are coalesced —
        at most one update event per file per `debounce` seconds, emitted with
        the file's state at the end of the window. (Windows and inotify send a
        notification for every write; a file appended 50 times a second used to
        be fully re-hashed 50 times a second.) create/delete/rename are never
        delayed; a pending update of the same file is emitted first, so the
        order of events per file is unchanged.
      * hashes come from the shared HashCache; files above `hash_max_bytes`
        are reported without hashes.
      * the agent's own data folders are ignored, so writing the retry cache
        or the agent log can never feed back into more events.
    """

    MAX_REMEMBERED_HASHES = 50000
    MAX_DIR_DECISIONS = 8192

    def __init__(self, dispatch: Callable, machine_info, ignore_dirs: List[str] = None,
                 debounce: float = 0.0, hash_max_bytes: int = 0, hash_cache=None,
                 clock: Callable = time.monotonic, ignore_patterns: List[str] = None,
                 ignore_names: List[str] = None, hash_exts=None, hash_enabled: bool = True):
        super().__init__()
        self._dispatch    = dispatch
        self.machine_info = machine_info
        self._ignore_dirs = []
        for d in (ignore_dirs or []):
            try:
                self._ignore_dirs.append(self._norm(str(Path(d).resolve())))
            except OSError:
                self._ignore_dirs.append(self._norm(os.path.abspath(d)))
        self._ignore_prefixes = tuple(d.rstrip(os.sep) + os.sep for d in self._ignore_dirs)
        pats = [self._norm(p) for p in (ignore_patterns or [])]
        self._ignore_rx = re.compile("|".join(fnmatch.translate(p) for p in pats)) if pats else None
        names = [n.lower() for n in (ignore_names or [])]
        self._ignore_name_rx = re.compile("|".join(fnmatch.translate(n) for n in names)) if names else None
        self._dir_decision: "OrderedDict[str, bool]" = OrderedDict()   # directory → ignored?
        self._hash_cache: "OrderedDict[str, str]" = OrderedDict()  # path → sha256, for detecting actual content changes
        self._sig_cache: "OrderedDict[str, tuple]" = OrderedDict()  # path → (size, mtime_ns) for files not hashed
        self._debounce    = max(0.0, float(debounce or 0))
        self._hash_max    = int(hash_max_bytes or 0)
        self._hash_exts   = set(hash_exts) if hash_exts else None
        self._hash_enabled = bool(hash_enabled)
        self._hashes      = hash_cache
        self._clock       = clock
        self._pending: "OrderedDict[str, float]" = OrderedDict()   # path → due (monotonic)
        self._plock       = threading.Lock()
        self._emit_lock   = threading.Lock()
        self._kick        = threading.Event()
        self._user        = None
        self.ignored = 0                                            # counters for diagnostics / tests
        self.suppressed = 0

    @staticmethod
    def _norm(p: str) -> str:
        return os.path.normcase(os.path.normpath(p))

    def _dir_ignored(self, d: str) -> bool:
        """Ignore decision per directory, cached: prefix of an ignored folder or a
        pattern match on the directory itself."""
        r = self._dir_decision.get(d)
        if r is not None:
            self._dir_decision.move_to_end(d)
            return r
        r = (d + os.sep).startswith(self._ignore_prefixes) or d in self._ignore_dirs
        if not r and self._ignore_rx is not None:
            r = bool(self._ignore_rx.match(d) or self._ignore_rx.match(d + os.sep + "x"))
        self._dir_decision[d] = r
        if len(self._dir_decision) > self.MAX_DIR_DECISIONS:
            self._dir_decision.popitem(last=False)
        return r

    def _is_ignored(self, path: str) -> bool:
        try:
            n = self._norm(path)
            d, name = os.path.split(n)
            if self._dir_ignored(d):
                return True
            if self._ignore_name_rx is not None and self._ignore_name_rx.match(name.lower()):
                return True
            if self._ignore_rx is not None and self._ignore_rx.match(n):
                return True
            return False
        except Exception:
            return False

    # live knobs (the CPU budget can lower them while the agent runs)
    def _debounce_now(self) -> float:
        return agent_perf.knob("FILE_DEBOUNCE_SECONDS", self._debounce)

    def _hash_max_now(self) -> int:
        mb = agent_perf.knob("FILE_HASH_MAX_MB", self._hash_max / (1024 * 1024) if self._hash_max else 0)
        return int(mb * 1024 * 1024) if mb else 0

    def _hash_enabled_now(self) -> bool:
        return bool(agent_perf.knob("FILE_HASH_ENABLED", 1 if self._hash_enabled else 0))

    def _user_fields(self, event_obj: FileEvent):
        """The agent's own account never changes while it runs: look it up once."""
        if self._user is None:
            probe = FileEvent()
            _populate_user_fields(probe)
            self._user = {k: getattr(probe, k) for k in (
                "user_name", "user_uid", "user_gid", "user_effective_uid", "user_effective_gid",
                "user_home_dir", "user_shell") if hasattr(probe, k)}
        for k, v in self._user.items():
            setattr(event_obj, k, v)

    def _remember(self, cache: OrderedDict, path: str, value):
        cache[path] = value
        cache.move_to_end(path)
        while len(cache) > self.MAX_REMEMBERED_HASHES:
            cache.popitem(last=False)

    def _emit(self, action: EventAction, src_path: str, dst_path: str = None):
        if self._is_ignored(src_path):
            self.ignored += 1
            return

        with self._emit_lock:            # watchdog thread and the debounce flusher
            old_sha = self._hash_cache.get(src_path)

            # Base structural initialization
            event = FileEvent(
                action=action,
                outcome=EventOutcome.SUCCESS,
                severity=_severity_for_path(src_path),
                tags=["filesystem"],
            )

            # Direct attribution populations without sub-object allocations
            st = _populate_file_fields(
                event,
                src_path,
                old_path=dst_path if action == EventAction.RENAME else None,
                old_sha256=old_sha if action == EventAction.UPDATE else None,
                hash_max_bytes=self._hash_max_now(),
                hash_cache=self._hashes,
                hash_exts=self._hash_exts,
                hash_enabled=self._hash_enabled_now(),
            )
            self._user_fields(event)

            if event.file_sha256:
                self._remember(self._hash_cache, src_path, event.file_sha256)
                # Skip modify events where hash didn't change (metadata-only touch)
                if action == EventAction.UPDATE and old_sha and old_sha == event.file_sha256:
                    self.suppressed += 1
                    return
            elif st is not None:
                # not hashed (policy / size): the same size and mtime means the same content
                sig = (st.st_size, st.st_mtime_ns)
                old_sig = self._sig_cache.get(src_path)
                self._remember(self._sig_cache, src_path, sig)
                if action == EventAction.UPDATE and old_sig is not None and old_sig == sig:
                    self.suppressed += 1
                    return
        self._dispatch(event.to_dict(), self.machine_info)

    # ---- coalescing ---------------------------------------------------------
    def _take_pending(self, path: str) -> bool:
        with self._plock:
            return self._pending.pop(path, None) is not None

    def flush_due(self, everything: bool = False) -> int:
        """Emit the coalesced updates whose window has ended (all if `everything`)."""
        now = self._clock()
        due = []
        with self._plock:
            while self._pending:
                path, at = next(iter(self._pending.items()))
                if not everything and at > now:
                    break
                self._pending.popitem(last=False)
                due.append(path)
        for path in due:
            self._emit(EventAction.UPDATE, path)
        return len(due)

    def next_due_in(self) -> float | None:
        with self._plock:
            if not self._pending:
                return None
            return max(0.0, next(iter(self._pending.values())) - self._clock())

    def run_flusher(self, stop: threading.Event):
        while not stop.is_set():
            wait = self.next_due_in()
            if wait is None:
                self._kick.wait(1.0)
                self._kick.clear()
                continue
            if wait > 0:
                stop.wait(min(wait, 1.0))
                continue
            try:
                self.flush_due()
            except Exception as e:                       # noqa: BLE001
                print(f"[file] flush error: {e}")
        self.flush_due(everything=True)

    # ---- watchdog callbacks ---------------------------------------------------
    def on_created(self, event):
        if not event.is_directory:
            if self._take_pending(event.src_path):
                self._emit(EventAction.UPDATE, event.src_path)
            self._emit(EventAction.CREATE, event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            if self._take_pending(event.src_path):
                self._emit(EventAction.UPDATE, event.src_path)
            self._hash_cache.pop(event.src_path, None)
            self._sig_cache.pop(event.src_path, None)
            self._emit(EventAction.DELETE, event.src_path)

    def on_modified(self, event):
        if event.is_directory:
            return
        debounce = self._debounce_now()
        if debounce <= 0:
            self._emit(EventAction.UPDATE, event.src_path)
            return
        with self._plock:
            if event.src_path in self._pending:
                return                               # already scheduled in this window
            if self._is_ignored(event.src_path):     # decided once here, not again at flush time
                self.ignored += 1
                return
            first = not self._pending
            self._pending[event.src_path] = self._clock() + debounce
        if first:
            self._kick.set()

    def on_moved(self, event):
        if not event.is_directory:
            if self._take_pending(event.src_path):
                self._emit(EventAction.UPDATE, event.src_path)
            self._emit(EventAction.RENAME, event.src_path, event.dest_path)


# ─────────────────────────────────────────────
#  COLLECTOR CLASS
# ─────────────────────────────────────────────

class FileCollector:
    """
    Watches one or more directories for file system changes.
    Uses watchdog's native engine, passing telemetry up through structural flat models.
    """

    def __init__(
        self,
        dispatch:    Callable,
        machine_info: dict,
        watch_paths: List[str] = None,
        ignore_dirs: List[str] = None,
        recursive:   bool      = True,
        use_polling: bool      = False,
        debounce:    float     = 0.0,
        hash_max_bytes: int    = 0,
        extra_ignore_dirs: List[str] = None,
        extra_ignore_patterns: List[str] = None,
        hash_exts=None,
        hash_enabled: bool = True,
        default_patterns: bool = True,
    ):
        if not WATCHDOG_AVAILABLE:
            raise ImportError("watchdog not installed. Run: pip install watchdog")

        self._dispatch    = dispatch
        self._watch_paths = watch_paths or self._default_paths()
        self._ignore_dirs = (ignore_dirs or self._default_ignores()) + self._agent_dirs() + list(extra_ignore_dirs or [])
        self._recursive   = recursive
        self._observer    = None
        self._use_polling = use_polling
        self._machine_info =  machine_info
        self._debounce    = debounce
        self._hash_max    = hash_max_bytes
        self._hash_exts   = hash_exts
        self._hash_enabled = hash_enabled
        self._ignore_patterns = (self._default_patterns() if default_patterns else []) + list(extra_ignore_patterns or [])
        self._ignore_names = self._default_names() if default_patterns else []
        self._handler     = None
        self._flusher     = None
        self._flush_stop  = threading.Event()

        print(f"FileCollector watching: {self._watch_paths}")

    @staticmethod
    def _default_paths() -> List[str]:
        if platform.system() == "Windows":
            return ["C:\\Users", "C:\\Windows\\System32", "C:\\ProgramData"]
        return ["/etc", "/home", "/root", "/tmp", "/var/log", "/usr/bin", "/usr/sbin"]

    @staticmethod
    def _default_ignores() -> List[str]:
        if platform.system() == "Windows":
            return ["C:\\Windows\\Temp"]
        return ["/proc", "/sys", "/dev", "/run"]

    @staticmethod
    def _default_patterns() -> List[str]:
        return list(DEFAULT_IGNORE_PATTERNS_WINDOWS if _IS_WINDOWS else DEFAULT_IGNORE_PATTERNS_LINUX)

    @staticmethod
    def _default_names() -> List[str]:
        return list(DEFAULT_IGNORE_NAMES_WINDOWS if _IS_WINDOWS else DEFAULT_IGNORE_NAMES_LINUX)

    @staticmethod
    def _agent_dirs() -> List[str]:
        """The agent's own data folders (retry cache, logs): never reported,
        otherwise every cached event or log line would produce another event."""
        try:
            from config.unique_info import app_dir
            base = app_dir()
        except Exception:
            return []
        dirs = [os.path.join(base, "retry_cache"), os.path.join(base, "output", "retry_cache"),
                os.path.join(base, "logs")]
        if platform.system() != "Windows":
            dirs.append("/var/log/sentinel-agent")
        return dirs

    def start(self):
        handler  = SentinelFileHandler(self._dispatch, self._machine_info, self._ignore_dirs,
                                       debounce=self._debounce, hash_max_bytes=self._hash_max,
                                       ignore_patterns=self._ignore_patterns, ignore_names=self._ignore_names,
                                       hash_exts=self._hash_exts, hash_enabled=self._hash_enabled)
        self._handler = handler
        ObsClass = PollingObserver if self._use_polling else Observer
        self._observer = ObsClass()
        # v8.9: subscribe only to the events we report. watchdog's default inotify
        # mask also includes IN_OPEN / IN_CLOSE_NOWRITE / IN_CLOSE_WRITE, so every
        # program start (reads /usr/bin/*, /etc/ld.so.cache …) and every config
        # read in /etc woke the watcher for nothing — the bulk of its CPU on a
        # busy server. With the filter the kernel never delivers those.
        event_filter = [FileCreatedEvent, FileDeletedEvent, FileModifiedEvent, FileMovedEvent,
                        DirCreatedEvent, DirDeletedEvent, DirMovedEvent]
        for path in self._watch_paths:
            if Path(path).exists():
                try:
                    self._observer.schedule(handler, path, recursive=self._recursive, event_filter=event_filter)
                except TypeError:                      # watchdog < 4: no event_filter
                    self._observer.schedule(handler, path, recursive=self._recursive)
                print(f"Watching {path}")
            else:
                print(f"Path not found, skipping: {path}")
        self._observer.start()
        if self._debounce > 0:
            self._flush_stop.clear()
            self._flusher = threading.Thread(target=handler.run_flusher, args=(self._flush_stop,),
                                             daemon=True, name="file-debounce")
            self._flusher.start()
        print("FileCollector started")

    def stop(self):
        if self._observer:
            self._observer.stop()
            self._observer.join()
        if self._flusher:
            self._flush_stop.set()
            if self._handler:
                self._handler._kick.set()
            self._flusher.join(timeout=5)
        print("FileCollector stopped")