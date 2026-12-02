"""
utils/sysview.py — system views shared by the collectors, so expensive OS calls
happen once instead of once per collector.

  CONNECTIONS  one psutil.net_connections("inet") snapshot, reused by every
               caller that accepts data up to `max_age` seconds old (network
               collector, AI-policy observer, resource collector). On Windows
               each call walks the TCP/UDP tables; on Linux it scans every
               /proc/<pid>/fd. Two collectors polling every 2 s used to do it twice.
  PROCESSES    per-PID facts (name, exe, cmdline, user, ppid). The process
               collector fills it when it first sees a PID and evicts it when the
               PID exits; other collectors read it instead of opening the process
               again (on Windows username() is a token + LSA lookup per call).
  HASHES       file hashes keyed by (path, size, mtime[, ctime]): a file is read
               again only when it changed. Used for executables and watched files.
  PROCSCAN     (v8.9) one pass over every process' CPU time and RSS, shared by
               the process collector's spike detector and the resource snapshot's
               top-process fields. Windows: a single NtQuerySystemInformation
               (utils.winproc) instead of OpenProcess + fallbacks per PID.
  THREADS      (v8.9) this process' per-thread CPU times (Linux /proc/self/task,
               Windows winproc) — the agent's own CPU accounting per collector.

v8.9 also replaces psutil.net_connections on Linux (`linux_net_connections`):
the socket tables (/proc/net/tcp*, udp*) are read every poll — that is cheap —
but the expensive part, walking /proc/<pid>/fd of every process to map socket
inodes to PIDs, now runs only when the table gained sockets whose owner is not
known yet, and stops as soon as they are all found. An unchanged table returns
the previous list without any per-process work.

Thread-safe; no background threads.
"""
from __future__ import annotations

import os
import socket
import sys
import threading
import time
from collections import OrderedDict
from typing import Callable, Optional, Tuple

import psutil

from schema.event_schema import hash_file

_IS_WINDOWS = sys.platform == "win32"
_EMPTY_HASHES = {"sha256": None, "sha1": None, "md5": None}


class ConnectionSnapshot:
    """Shared, rate-limited psutil.net_connections(kind="inet")."""

    def __init__(self, fetch: Optional[Callable[[], list]] = None, clock: Callable[[], float] = time.monotonic):
        self._fetch = fetch or (lambda: psutil.net_connections(kind="inet"))
        self._clock = clock
        self._lock = threading.Lock()
        self._at = None
        self._conns: list = []
        self.refreshes = 0              # how many real OS calls were made (tests / diagnostics)
        self.hits = 0

    def get(self, max_age: float = 1.0) -> list:
        """Connections no older than `max_age` seconds. Callers must not mutate
        the returned list. Raises what psutil raises (AccessDenied …)."""
        with self._lock:
            now = self._clock()
            if self._at is not None and now - self._at <= max_age:
                self.hits += 1
                return self._conns
            conns = self._fetch()
            self._conns = conns
            self._at = self._clock()
            self.refreshes += 1
            return conns

    def age(self) -> Optional[float]:
        with self._lock:
            return None if self._at is None else self._clock() - self._at


def _proc_facts(pid: int) -> Optional[dict]:
    """name/exe/cmdline/username/ppid of a PID, "" for what access denies.
    None if the process is gone."""
    try:
        p = psutil.Process(pid)
        with p.oneshot():
            out = {"pid": pid, "ppid": None, "name": "", "exe": "", "cmdline": "", "username": ""}
            out["name"] = p.name()
            out["ppid"] = p.ppid()
            for k, fn in (("exe", p.exe), ("cmdline", lambda: " ".join(p.cmdline())), ("username", p.username)):
                try:
                    out[k] = fn() or ""
                except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                    out[k] = ""
            return out
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, ValueError, OSError):
        return None


class ProcessInfoCache:
    """PID -> facts. Owned (put/evict) by the process collector; read by others.

    Entries the owner put are valid until it evicts them (the PID exited).
    Entries fetched on a miss expire after `ttl` seconds, so a PID that is
    reused while the process collector is stopped cannot keep stale facts."""

    def __init__(self, ttl: float = 120.0, max_entries: int = 20000,
                 fetch: Callable[[int], Optional[dict]] = _proc_facts, clock: Callable[[], float] = time.monotonic):
        self._ttl = ttl
        self._max = max_entries
        self._fetch = fetch
        self._clock = clock
        self._lock = threading.Lock()
        self._d: "OrderedDict[int, Tuple[float, bool, dict]]" = OrderedDict()   # pid -> (at, owned, info)
        self.fetches = 0

    def put(self, pid: int, info: dict) -> None:
        with self._lock:
            self._d[pid] = (self._clock(), True, info)
            self._d.move_to_end(pid)
            self._trim()

    def evict(self, pids) -> None:
        with self._lock:
            for pid in pids:
                self._d.pop(pid, None)

    def peek(self, pid: int) -> Optional[dict]:
        with self._lock:
            e = self._d.get(pid)
            return e[2] if e else None

    def get(self, pid: int) -> Optional[dict]:
        """Facts for `pid` (cached, else read from the OS once)."""
        if not pid:
            return None
        with self._lock:
            e = self._d.get(pid)
            if e and (e[1] or self._clock() - e[0] < self._ttl):
                return e[2]
        info = self._fetch(pid)
        self.fetches += 1
        if info is not None:
            with self._lock:
                cur = self._d.get(pid)
                if not (cur and cur[1]):            # never overwrite what the owner put
                    self._d[pid] = (self._clock(), False, info)
                    self._trim()
                else:
                    info = cur[2]
        return info

    def _trim(self):
        while len(self._d) > self._max:
            self._d.popitem(last=False)

    def __len__(self):
        return len(self._d)


class HashCache:
    """sha256/sha1/md5 of files, recomputed only when the file changed."""

    def __init__(self, max_entries: int = 20000, hasher: Callable[[str], dict] = hash_file):
        self._max = max_entries
        self._hasher = hasher
        self._lock = threading.Lock()
        self._d: "OrderedDict[str, Tuple[tuple, dict]]" = OrderedDict()
        self.computed = 0
        self.hits = 0

    @staticmethod
    def _sig(st) -> tuple:
        # ctime on POSIX is the inode-change time: it moves on every write and on
        # utime(), so restoring mtime cannot hide a change. (Windows: creation time.)
        if _IS_WINDOWS:
            return (st.st_size, st.st_mtime_ns)
        return (st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino)

    def get(self, path: str, max_bytes: int = 0, st=None) -> dict:
        """{"sha256", "sha1", "md5"} (values None when unreadable, or when the
        file is larger than `max_bytes` > 0)."""
        if not path:
            return dict(_EMPTY_HASHES)
        try:
            st = st or os.stat(path)
        except OSError:
            return dict(_EMPTY_HASHES)
        if max_bytes and st.st_size > max_bytes:
            return dict(_EMPTY_HASHES)
        sig = self._sig(st)
        with self._lock:
            e = self._d.get(path)
            if e and e[0] == sig:
                self._d.move_to_end(path)
                self.hits += 1
                return dict(e[1])
        h = self._hasher(path)
        self.computed += 1
        if h.get("sha256"):
            with self._lock:
                self._d[path] = (sig, dict(h))
                self._d.move_to_end(path)
                while len(self._d) > self._max:
                    self._d.popitem(last=False)
        return h

    def forget(self, path: str) -> None:
        with self._lock:
            self._d.pop(path, None)



# ── Linux: connection table with an inode → pid cache ─────────────────────
class LinuxConnections:
    """psutil.net_connections("inet") for Linux with two short cuts:
    (1) the /proc/net tables are compared with the previous read and an
    unchanged table returns the previous list; (2) socket inode → pid is
    cached, so /proc/<pid>/fd is walked only for new inodes, newest PIDs first,
    until every new inode is found."""

    _FILES = (("tcp", socket.AF_INET, socket.SOCK_STREAM), ("tcp6", socket.AF_INET6, socket.SOCK_STREAM),
              ("udp", socket.AF_INET, socket.SOCK_DGRAM), ("udp6", socket.AF_INET6, socket.SOCK_DGRAM))

    def __init__(self, procfs: str = "/proc"):
        from psutil import _pslinux as _pl                       # same decoders psutil uses
        from psutil._common import CONN_NONE
        try:
            from psutil._ntuples import sconn                    # psutil >= 7.1
        except ImportError:                                      # older psutil
            from psutil._common import sconn
        self._pl = _pl
        self._sconn, self._conn_none = sconn, CONN_NONE
        self._procfs = procfs
        self._inode_pid: dict = {}                               # inode (str) -> pid
        self._owners: "OrderedDict[int, None]" = OrderedDict()   # pids that owned sockets recently (walked first)
        self._unresolved: dict = {}                              # inode -> monotonic time of the last full walk
        self._prev_rows = None
        self._prev_result: list = []
        self.table_reads = 0
        self.fd_walks = 0                                        # how many /proc/<pid>/fd were listed
        self.unchanged = 0

    def _read_rows(self):
        rows = []
        for name, fam, typ in self._FILES:
            path = f"{self._procfs}/net/{name}"
            try:
                with open(path, "rb") as f:
                    data = f.read()
            except OSError:
                continue
            for line in data.split(b"\n")[1:]:
                parts = line.split()
                if len(parts) < 10:
                    continue
                rows.append((fam, typ, parts[1], parts[2], parts[3], parts[9]))   # laddr raddr status inode
        return rows

    def _walk_fds(self, pid: int) -> dict:
        found = {}
        base = f"{self._procfs}/{pid}/fd"
        try:
            fds = os.listdir(base)
        except OSError:
            return found
        self.fd_walks += 1
        for fd in fds:
            try:
                target = os.readlink(f"{base}/{fd}")
            except OSError:
                continue
            if target.startswith("socket:["):
                found[target[8:-1]] = pid
        return found

    UNRESOLVED_RETRY = 2.0           # an inode no process owns yet (listen backlog, or closed meanwhile) is not searched again for this long

    def _resolve(self, want: set) -> None:
        """Find the owners of the socket inodes in `want`: the processes that
        owned sockets recently first (a browser or server opens most of the new
        ones), then every other PID newest first, stopping as soon as all are
        found. Inodes nobody owns after a full walk are left alone for a while."""
        now = time.monotonic()
        want = {i for i in want if now - self._unresolved.get(i, -1e9) > self.UNRESOLVED_RETRY}
        if not want:
            return
        try:
            pids = sorted((int(p) for p in os.listdir(self._procfs) if p.isdigit()), reverse=True)
        except OSError:
            return
        order = [p for p in reversed(self._owners) if p in set(pids)]
        seen = set(order)
        order += [p for p in pids if p not in seen]
        for pid in order:
            if not want:
                return
            found = self._walk_fds(pid)
            if found:
                self._owners[pid] = None
                self._owners.move_to_end(pid)
                while len(self._owners) > 64:
                    self._owners.popitem(last=False)
            for ino, owner in found.items():
                self._inode_pid[ino] = owner
                want.discard(ino)
        for ino in want:                                         # nobody owns these right now
            self._unresolved[ino] = now
        if len(self._unresolved) > 10000:
            self._unresolved = {i: t for i, t in self._unresolved.items() if now - t <= self.UNRESOLVED_RETRY}

    def fetch(self) -> list:
        sconn, CONN_NONE = self._sconn, self._conn_none
        rows = self._read_rows()
        self.table_reads += 1
        if rows == self._prev_rows:
            self.unchanged += 1
            return self._prev_result
        live = {r[5] for r in rows}
        for ino in [i for i in self._inode_pid if i not in live]:      # closed sockets
            del self._inode_pid[ino]
        if self._unresolved:
            live_s = {i.decode() for i in live}
            for ino in [i for i in self._unresolved if i not in live_s]:
                del self._unresolved[ino]
        want = {i for i in live if i != b"0" and i not in self._inode_pid}
        if want:
            self._resolve({i.decode() for i in want})
        out = []
        dec = self._pl.NetConnections.decode_address
        statuses = self._pl.TCP_STATUSES
        for fam, typ, laddr, raddr, status, ino in rows:
            try:
                la = dec(laddr.decode(), fam)
                ra = dec(raddr.decode(), fam)
            except Exception:                                        # noqa: BLE001  (IPv6 unsupported …)
                continue
            st = statuses.get(status.decode(), CONN_NONE) if typ == socket.SOCK_STREAM else CONN_NONE
            pid = self._inode_pid.get(ino.decode()) if ino != b"0" else None
            out.append(sconn(-1, fam, typ, la, ra, st, pid))
        self._prev_rows, self._prev_result = rows, out
        return out


def _default_connection_fetch():
    if sys.platform.startswith("linux") and os.path.isdir("/proc/net"):
        try:
            lc = LinuxConnections()
            lc.fetch()                                               # self-check: parse once
            return lc.fetch
        except Exception as e:                                       # noqa: BLE001
            print(f"[sysview] fast connection table unavailable ({e}); using psutil")
    return lambda: psutil.net_connections(kind="inet")


# ── shared process scan: CPU% and RSS of every process ─────────────────────
class ProcessScan:
    """One pass over all processes → [(pid, name, cpu_percent, rss_bytes, mem_percent)].
    CPU% is relative to one core since the previous scan (first scan: 0).
    Windows uses utils.winproc (one syscall); elsewhere psutil.process_iter
    with the two attributes needed, nothing else."""

    def __init__(self, clock: Callable[[], float] = time.monotonic, source: Callable = None):
        self._clock = clock
        self._lock = threading.Lock()
        self._prev: dict = {}                                        # pid -> (create_time, cpu_seconds)
        self._at = None
        self._result: list = []
        self._source = source                                        # tests: () -> [(pid, name, create, cpu_s, rss)]
        self._total_mem = psutil.virtual_memory().total or 1
        self.scans = 0

    def _rows(self) -> list:
        if self._source is not None:
            return self._source()
        if _IS_WINDOWS:
            from utils import winproc
            res = winproc.scan()
            if res is not None:
                return [(p.pid, p.name, p.create_time, p.kernel_time + p.user_time, p.rss) for p in res.values()]
        rows = []
        for p in psutil.process_iter(["name", "create_time", "cpu_times", "memory_info"]):
            i = p.info
            ct, mi = i.get("cpu_times"), i.get("memory_info")
            if ct is None or mi is None:
                continue
            rows.append((p.pid, i.get("name") or "", i.get("create_time") or 0.0, ct.user + ct.system, mi.rss))
        return rows

    def get(self, max_age: float = 5.0) -> list:
        with self._lock:
            now = self._clock()
            if self._at is not None and now - self._at <= max_age:
                return self._result
            rows = self._rows()
            elapsed = (now - self._at) if self._at is not None else None
            out, prev = [], {}
            for pid, name, created, cpu_s, rss in rows:
                key = (pid, created)
                pct = 0.0
                if elapsed and key in self._prev:
                    pct = max(0.0, (cpu_s - self._prev[key]) / elapsed * 100.0)
                prev[key] = cpu_s
                out.append((pid, name, round(pct, 1), rss, round(rss / self._total_mem * 100.0, 2)))
            self._prev, self._at, self._result = prev, now, out
            self.scans += 1
            return out

    def age(self) -> Optional[float]:
        with self._lock:
            return None if self._at is None else self._clock() - self._at


# ── this process' per-thread CPU times ──────────────────────────────────────
def own_thread_times() -> dict:
    """{native_thread_id: cpu_seconds} for every thread of this process."""
    out = {}
    if _IS_WINDOWS:
        from utils import winproc
        lst = winproc.own_threads()
        if lst is not None:
            return {tid: k + u for tid, k, u in lst}
    if sys.platform.startswith("linux"):
        try:
            tick = os.sysconf("SC_CLK_TCK")
            for tid in os.listdir("/proc/self/task"):
                try:
                    with open(f"/proc/self/task/{tid}/stat", "rb") as f:
                        s = f.read()
                    parts = s[s.rindex(b")") + 2:].split()
                    out[int(tid)] = (int(parts[11]) + int(parts[12])) / tick
                except (OSError, ValueError):
                    continue
            return out
        except (OSError, ValueError):
            pass
    try:
        for t in psutil.Process().threads():
            out[t.id] = t.user_time + t.system_time
    except (psutil.Error, OSError):
        pass
    return out


CONNECTIONS = ConnectionSnapshot(fetch=_default_connection_fetch())
PROCESSES = ProcessInfoCache()
HASHES = HashCache()
PROCSCAN = ProcessScan()


__all__ = ["CONNECTIONS", "PROCESSES", "HASHES", "PROCSCAN", "ConnectionSnapshot", "ProcessInfoCache",
           "HashCache", "ProcessScan", "LinuxConnections", "own_thread_times"]
