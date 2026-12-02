"""
utils/winproc.py — one NtQuerySystemInformation(SystemProcessInformation) call
instead of a syscall storm per process (Windows only; `available()` is False
elsewhere and the collectors fall back to psutil).

Why: on Windows psutil answers every per-process question with its own kernel
round trip — `ppid()` enumerates ALL processes (ppid_map) for each call,
`cpu_times()` / `memory_info()` open a handle (OpenProcess) per PID and, for
protected processes (System, csrss, services, AV …), fall back to a FULL
process enumeration per PID. A scan of 300 processes therefore costs hundreds
of OpenProcess calls plus dozens of complete enumerations every time. Task
Manager does what this module does: a single NtQuerySystemInformation that
returns name, parent, create time, CPU times, working set, handle count and
every thread (id + CPU times) of every process in one buffer.

Used by: the shared process scan (CPU/RAM spikes + top process), the process
collector's PID list / parent names, the software-block scan (create times) and
the agent's own per-thread CPU accounting.

The structure layouts are the ones psutil itself uses (arch/windows/ntextapi.h);
`available()` runs a self-check at first use (our own PID must be in the result
with at least one thread) and otherwise disables the module for this run.
"""
from __future__ import annotations

import os
import sys
import threading
import time
from typing import Dict, List, NamedTuple, Optional

_IS_WINDOWS = sys.platform == "win32"
_EPOCH_DELTA_100NS = 116444736000000000          # 1601-01-01 → 1970-01-01 in 100 ns units
_lock = threading.Lock()
_state = {"checked": False, "ok": False, "why": ""}


class ProcInfo(NamedTuple):
    pid: int
    ppid: int
    name: str
    create_time: float       # epoch seconds
    kernel_time: float       # seconds
    user_time: float         # seconds
    rss: int                 # WorkingSetSize, bytes
    num_threads: int
    handle_count: int
    threads: tuple           # ((thread_id, kernel_s, user_s), ...)


if _IS_WINDOWS:                                                   # pragma: no cover (Linux CI)
    import ctypes
    from ctypes import wintypes

    class _UNICODE_STRING(ctypes.Structure):
        _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT),
                    ("Buffer", ctypes.c_void_p)]

    class _CLIENT_ID(ctypes.Structure):
        _fields_ = [("UniqueProcess", ctypes.c_void_p), ("UniqueThread", ctypes.c_void_p)]

    class _SYSTEM_THREAD_INFORMATION(ctypes.Structure):
        _fields_ = [("KernelTime", ctypes.c_longlong), ("UserTime", ctypes.c_longlong),
                    ("CreateTime", ctypes.c_longlong), ("WaitTime", wintypes.ULONG),
                    ("StartAddress", ctypes.c_void_p), ("ClientId", _CLIENT_ID),
                    ("Priority", wintypes.LONG), ("BasePriority", wintypes.LONG),
                    ("ContextSwitches", wintypes.ULONG), ("ThreadState", wintypes.ULONG),
                    ("WaitReason", wintypes.ULONG)]

    class _SYSTEM_PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [("NextEntryOffset", wintypes.ULONG), ("NumberOfThreads", wintypes.ULONG),
                    ("WorkingSetPrivateSize", ctypes.c_longlong), ("HardFaultCount", wintypes.ULONG),
                    ("NumberOfThreadsHighWatermark", wintypes.ULONG), ("CycleTime", ctypes.c_ulonglong),
                    ("CreateTime", ctypes.c_longlong), ("UserTime", ctypes.c_longlong),
                    ("KernelTime", ctypes.c_longlong), ("ImageName", _UNICODE_STRING),
                    ("BasePriority", wintypes.LONG), ("UniqueProcessId", ctypes.c_void_p),
                    ("InheritedFromUniqueProcessId", ctypes.c_void_p), ("HandleCount", wintypes.ULONG),
                    ("SessionId", wintypes.ULONG), ("UniqueProcessKey", ctypes.c_size_t),
                    ("PeakVirtualSize", ctypes.c_size_t), ("VirtualSize", ctypes.c_size_t),
                    ("PageFaultCount", wintypes.ULONG), ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t), ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t), ("PrivatePageCount", ctypes.c_size_t),
                    ("ReadOperationCount", ctypes.c_longlong), ("WriteOperationCount", ctypes.c_longlong),
                    ("OtherOperationCount", ctypes.c_longlong), ("ReadTransferCount", ctypes.c_longlong),
                    ("WriteTransferCount", ctypes.c_longlong), ("OtherTransferCount", ctypes.c_longlong)]

    _SystemProcessInformation = 5
    _STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
    _ntdll = ctypes.WinDLL("ntdll")
    _NtQuerySystemInformation = _ntdll.NtQuerySystemInformation
    _NtQuerySystemInformation.restype = wintypes.LONG
    _NtQuerySystemInformation.argtypes = [wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG,
                                          ctypes.POINTER(wintypes.ULONG)]
    _buf = {"mem": None, "size": 0}

    def _query() -> bytes:
        size = _buf["size"] or 1 << 20
        for _ in range(8):
            if _buf["mem"] is None or _buf["size"] < size:
                _buf["mem"] = ctypes.create_string_buffer(size)
                _buf["size"] = size
            needed = wintypes.ULONG(0)
            st = _NtQuerySystemInformation(_SystemProcessInformation, _buf["mem"], size, ctypes.byref(needed))
            if st == 0:
                return _buf["mem"]
            if st & 0xFFFFFFFF == _STATUS_INFO_LENGTH_MISMATCH:
                size = max(needed.value + (256 << 10), size * 2)
                continue
            raise OSError(f"NtQuerySystemInformation failed: 0x{st & 0xFFFFFFFF:08X}")
        raise OSError("NtQuerySystemInformation: buffer never large enough")

    def _t(v100ns: int) -> float:
        return v100ns / 1e7

    def _raw_scan(with_threads: Optional[int]) -> Dict[int, ProcInfo]:
        """{pid: ProcInfo}. Thread entries are decoded only for `with_threads`
        (a PID), or for all PIDs when it is -1, never when None."""
        mem = _query()
        base = ctypes.addressof(mem)
        hdr = ctypes.sizeof(_SYSTEM_PROCESS_INFORMATION)
        tsz = ctypes.sizeof(_SYSTEM_THREAD_INFORMATION)
        out: Dict[int, ProcInfo] = {}
        off = 0
        while True:
            p = _SYSTEM_PROCESS_INFORMATION.from_address(base + off)
            pid = int(p.UniqueProcessId or 0)
            ppid = int(p.InheritedFromUniqueProcessId or 0)
            name = ""
            if p.ImageName.Buffer and p.ImageName.Length:
                name = ctypes.wstring_at(p.ImageName.Buffer, p.ImageName.Length // 2)
            elif pid == 0:
                name = "System Idle Process"
            elif pid == 4:
                name = "System"
            threads = ()
            if with_threads is not None and (with_threads == -1 or with_threads == pid):
                lst = []
                for i in range(int(p.NumberOfThreads)):
                    t = _SYSTEM_THREAD_INFORMATION.from_address(base + off + hdr + i * tsz)
                    lst.append((int(t.ClientId.UniqueThread or 0), _t(t.KernelTime), _t(t.UserTime)))
                threads = tuple(lst)
            ct = (p.CreateTime - _EPOCH_DELTA_100NS) / 1e7 if p.CreateTime else 0.0
            out[pid] = ProcInfo(pid, ppid, name, ct, _t(p.KernelTime), _t(p.UserTime),
                                int(p.WorkingSetSize), int(p.NumberOfThreads), int(p.HandleCount), threads)
            if not p.NextEntryOffset:
                break
            off += p.NextEntryOffset
        return out
else:
    def _raw_scan(with_threads):                                  # noqa: D103
        raise OSError("not Windows")


def available() -> bool:
    """True on Windows when the fast enumeration works (self-checked once)."""
    if not _IS_WINDOWS:
        return False
    with _lock:
        if not _state["checked"]:
            _state["checked"] = True
            try:
                me = _raw_scan(os.getpid()).get(os.getpid())
                _state["ok"] = bool(me and me.num_threads >= 1 and len(me.threads) == me.num_threads
                                    and me.name.lower().endswith((".exe", "python", "pythonw")))
                if not _state["ok"]:
                    _state["why"] = f"self-check failed ({me!r})"
            except Exception as e:                                   # noqa: BLE001
                _state["ok"] = False
                _state["why"] = f"{type(e).__name__}: {e}"
            if not _state["ok"]:
                print(f"[winproc] fast process enumeration unavailable — {_state['why']}; using psutil")
        return _state["ok"]


_cache = {"key": None, "at": 0.0, "res": None}


def scan(threads_for: Optional[int] = None, max_age: float = 0.5) -> Optional[Dict[int, ProcInfo]]:
    """All processes in one call, or None when unavailable. A result younger
    than `max_age` seconds (same `threads_for`) is returned again, so the
    process collector, the spike scan and the thread accounting share one
    enumeration when they wake up together."""
    if not available():
        return None
    try:
        with _lock:
            now = time.monotonic()
            if (_cache["res"] is not None and _cache["key"] == threads_for and now - _cache["at"] <= max_age):
                return _cache["res"]
            res = _raw_scan(threads_for)
            _cache.update(key=threads_for, at=now, res=res)
            return res
    except Exception as e:                                           # noqa: BLE001
        print(f"[winproc] enumeration failed: {e}")
        return None


def own_threads() -> Optional[List[tuple]]:
    """[(thread_id, kernel_s, user_s)] of this process, or None."""
    res = scan(os.getpid())
    if not res:
        return None
    me = res.get(os.getpid())
    return list(me.threads) if me else None


__all__ = ["ProcInfo", "available", "scan", "own_threads"]
