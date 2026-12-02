"""
collectors/profiler/dotnetipc.py - profile a running .NET process through its own EventPipe.

Every .NET (Core 3.1, 5+) runtime listens on a diagnostic IPC channel (a Unix socket
/tmp/dotnet-diagnostic-<pid>-<key>-socket, on Windows the named pipe \\\\.\\pipe\\dotnet-diagnostic-<pid>).
It is what dotnet-trace uses; the agent speaks the same protocol itself, so nothing has to be
installed:

    1. CollectTracing2 with the sample-profiler provider -> the runtime streams a "nettrace"
       file on the connection: a stack sample of every managed thread about every millisecond.
    2. after `seconds`, StopTracing on a second connection; the runtime finishes the stream
       with the *rundown* (the address range and name of every compiled method).
    3. parse(): samples -> stacks of instruction pointers -> method names -> folded stacks.

Samples taken while a thread runs managed code are counted as they are. Samples of a thread
that is outside managed code ("external": inside a native call such as a socket read or a
crypto routine, or stopped by the runtime) are counted on the managed function that was
running, unless the thread is simply parked (thread pool waiting for work, timers, sleeps) -
so time spent waiting for a database or an HTTP call is visible under the function that
waits, and idle threads are not counted.

.NET Framework (the classic CLR, w3wp with a .NET 4.x pool) has no EventPipe and cannot be
profiled this way. The nettrace reader handles format version 4 (.NET Core 3.1 - .NET 9).
"""
from __future__ import annotations

import glob
import os
import re
import socket
import struct
import sys
import threading
import time
from bisect import bisect_right
from typing import Callable, Dict, List, Optional, Tuple

from collectors.profiler import fold

IS_WIN = sys.platform == "win32"
MAGIC = b"DOTNET_IPC_V1\x00"
SAMPLE_PROVIDER = "Microsoft-DotNETCore-SampleProfiler"
RUNDOWN_PROVIDER = "Microsoft-Windows-DotNETRuntimeRundown"
RUNTIME_PROVIDER = "Microsoft-Windows-DotNETRuntime"
MAX_BYTES = 256 * 1024 * 1024          # of trace kept per slice; the rest of the stream is read and dropped
IDLE_LEAF = re.compile(r"(?:WaitHandle\.Wait|Monitor\.Wait|Thread\.Sleep|SemaphoreSlim\.Wait|LowLevelLifoSemaphore\.Wait|"
                       r"ManualResetEventSlim\.Wait|LowLevelMonitor\.Wait|WaitSubsystem|PortableThreadPool|TimerQueue|GateThread|"
                       r"SocketAsyncEngine\.EventLoop|Interop\+Sys\.WaitForSocketEvents|ConsolePal|Console\.Read|"
                       r"Thread\.Join|Task\.Wait|Task\.SpinThenBlockingWait|TaskAwaiter\.HandleNonSuccessAndDebuggerNotification|"
                       r"WaitForSignal|Interop\+Kernel32\.WaitForSingleObject|ThreadPoolWorkQueue|WorkerThread\.WorkerThreadStart)")


class IpcError(RuntimeError):
    pass


def endpoint(pid: int) -> Optional[str]:
    if IS_WIN:
        return rf"\\.\pipe\dotnet-diagnostic-{int(pid)}"
    for root in (os.environ.get("TMPDIR") or "/tmp", "/tmp", f"/proc/{int(pid)}/root/tmp"):
        hits = sorted(glob.glob(os.path.join(root, f"dotnet-diagnostic-{int(pid)}-*-socket")))
        if hits:
            return hits[-1]
    return None


class _Conn:
    """One connection to the runtime (Unix socket or Windows named pipe) with the same read / write calls."""

    def __init__(self, path: str, timeout: float = 15.0):
        self.sock = None
        self.f = None
        if IS_WIN:
            try:
                self.f = open(path, "r+b", buffering=0)
            except OSError as e:
                raise IpcError(f"cannot open the diagnostic pipe of the process: {e}")
        else:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(timeout)
            try:
                self.sock.connect(path)
            except OSError as e:
                raise IpcError(f"cannot connect to the diagnostic socket {path}: {e}")

    def send(self, data: bytes):
        if self.sock is not None:
            self.sock.sendall(data)
        else:
            self.f.write(data)

    def recv(self, n: int) -> bytes:
        try:
            return self.sock.recv(n) if self.sock is not None else self.f.read(n)
        except socket.timeout:
            raise IpcError("the runtime stopped sending trace data")
        except OSError as e:
            raise IpcError(f"reading from the runtime failed: {e}")

    def exact(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            c = self.recv(n - len(buf))
            if not c:
                raise IpcError("the runtime closed the diagnostic connection")
            buf += c
        return buf

    def settimeout(self, t: float):
        if self.sock is not None:
            self.sock.settimeout(t)

    def close(self):
        try:
            (self.sock or self.f).close()
        except OSError:
            pass


def _str(s: str) -> bytes:
    b = (s + "\x00").encode("utf-16-le")
    return struct.pack("<I", len(s) + 1) + b


def _message(cmdset: int, cmd: int, payload: bytes) -> bytes:
    return MAGIC + struct.pack("<HBBH", 20 + len(payload), cmdset, cmd, 0) + payload


def _response(c: _Conn) -> bytes:
    head = c.exact(20)
    if head[:14] != MAGIC:
        raise IpcError("unexpected answer from the diagnostic channel")
    size, cmdset, cmd, _ = struct.unpack("<HBBH", head[14:20])
    body = c.exact(size - 20) if size > 20 else b""
    if cmdset == 0xFF and cmd == 0xFF:                    # server error: uint32 HRESULT
        code = struct.unpack("<I", body[:4])[0] if len(body) >= 4 else 0
        raise IpcError(f"the runtime refused the request (0x{code:08X})")
    return body


def collect(pid: int, seconds: float, stop: Optional[Callable[[], bool]] = None, interval_ms: Optional[float] = None) -> bytes:
    """The nettrace stream of a `seconds` long CPU-sampling session of process `pid`."""
    path = endpoint(pid)
    if not path:
        raise IpcError("this process has no .NET diagnostic channel (not .NET Core 3.1 / .NET 5+, started with "
                       "DOTNET_EnableDiagnostics=0, or it runs in a container whose /tmp the agent cannot see)")
    providers = [(SAMPLE_PROVIDER, 0, 5, ""),
                 # loader + JIT at informational level: methods compiled while the session runs
                 (RUNTIME_PROVIDER, 0x8 | 0x10 | 0x20000, 4, "")]
    payload = struct.pack("<II", 256, 1) + struct.pack("<?", True) + struct.pack("<I", len(providers))
    for name, kw, level, flt in providers:
        payload += struct.pack("<QI", kw, level) + _str(name) + _str(flt)
    c = _Conn(path)
    chunks: List[bytes] = []
    size = 0
    err: List[str] = []
    try:
        c.send(_message(0x02, 0x03, payload))             # EventPipe / CollectTracing2
        body = _response(c)
        if len(body) < 8:
            raise IpcError("the runtime did not start a trace session")
        session = struct.unpack("<Q", body[:8])[0]

        def reader():
            nonlocal size
            c.settimeout(60.0)
            try:
                while True:
                    b = c.recv(1 << 16)
                    if not b:
                        return
                    if size < MAX_BYTES:
                        chunks.append(b)
                    size += len(b)
            except IpcError as e:
                err.append(str(e))

        th = threading.Thread(target=reader, name="dotnet-trace-read", daemon=True)
        th.start()
        end = time.time() + seconds
        while time.time() < end and th.is_alive():
            if stop and stop():
                break
            time.sleep(min(0.25, max(0.0, end - time.time())))
        c2 = _Conn(path)
        try:
            c2.send(_message(0x02, 0x01, struct.pack("<Q", session)))   # EventPipe / StopTracing
            _response(c2)
        finally:
            c2.close()
        th.join(timeout=120)                              # the rundown follows the stop
        if th.is_alive():
            raise IpcError("the runtime did not finish the trace within two minutes after the stop")
    finally:
        c.close()
    if not chunks:
        raise IpcError(err[0] if err else "the runtime sent no trace data")
    return b"".join(chunks)


# -- nettrace (format 4) ---------------------------------------------------------------------
class _R:
    def __init__(self, data: bytes, pos: int = 0, end: Optional[int] = None):
        self.d, self.p, self.e = data, pos, len(data) if end is None else end

    def left(self) -> int:
        return self.e - self.p

    def u8(self) -> int:
        v = self.d[self.p]
        self.p += 1
        return v

    def fmt(self, f: str):
        n = struct.calcsize(f)
        if self.p + n > self.e:
            raise ValueError("truncated trace")
        v = struct.unpack_from(f, self.d, self.p)
        self.p += n
        return v[0] if len(v) == 1 else v

    def var(self) -> int:
        v, shift = 0, 0
        while True:
            if self.p >= self.e:
                raise ValueError("truncated trace")
            b = self.d[self.p]
            self.p += 1
            v |= (b & 0x7F) << shift
            if not b & 0x80:
                return v
            shift += 7

    def utf16z(self) -> str:
        start = self.p
        while self.p + 1 < self.e and (self.d[self.p] or self.d[self.p + 1]):
            self.p += 2
        s = self.d[start:self.p].decode("utf-16-le", "replace")
        self.p += 2
        return s

    def skip(self, n: int):
        self.p += n


def _events(block: bytes):
    """(metadata_id, thread_id, stack_id, payload) of every event blob of an EventBlock / MetadataBlock."""
    r = _R(block)
    hsize, flags = r.fmt("<HH")
    compressed = bool(flags & 1)
    r.p = hsize
    meta = seq = cap_thread = proc = thread = stack = 0
    ts = 0
    psize = 0
    while r.left() > 0:
        if compressed:
            f = r.u8()
            if f & 0x01:
                meta = r.var()
            if f & 0x02:
                seq += r.var() - 1
                cap_thread = r.var()
                proc = r.var()
            elif meta != 0:
                seq += 1
            if f & 0x04:
                thread = r.var()
            if f & 0x08:
                stack = r.var()
            ts += r.var()
            if f & 0x10:
                r.skip(16)
            if f & 0x20:
                r.skip(16)
            if f & 0x80:
                psize = r.var()
            pay = r.d[r.p:r.p + psize]
            r.skip(psize)
            yield meta & 0x7FFFFFFF, thread, stack, pay
        else:
            # uncompressed header: size, metadataId, seq, threadId, captureThreadId, procNumber, stackId, timestamp,
            # activity id, related activity id, payload size - then the payload, padded to 4 bytes
            start = r.p
            esize, mid, _seq, tid, _cap, _proc, sid, _ts = r.fmt("<iiiqqiiq")
            r.skip(32)
            ps = r.fmt("<i")
            pay = r.d[r.p:r.p + ps]
            r.p = start + 4 + esize
            if (r.p - 0) % 4:
                r.p += 4 - (r.p % 4)
            yield mid & 0x7FFFFFFF, tid, sid, pay


def parse(data: bytes) -> Tuple[fold.Stacks, int, Dict[str, int]]:
    """nettrace bytes -> (folded stacks, samples counted, info {samples_total, managed, external, methods, unresolved})."""
    if data[:8] != b"Nettrace":
        raise ValueError("not a nettrace stream")
    r = _R(data, 8)
    n = r.fmt("<i")
    if r.d[r.p:r.p + n] != b"!FastSerialization.1":
        raise ValueError("unexpected trace header")
    r.skip(n)
    pointer = 8
    meta: Dict[int, Tuple[str, int]] = {}
    stacks: Dict[int, bytes] = {}
    samples: List[Tuple[int, int]] = []          # (stack id, type)
    methods: List[Tuple[int, int, str]] = []     # (start, size, name)

    def method_event(pay: bytes):
        p = _R(pay)
        try:
            _mid, _mod, start = p.fmt("<QQQ")
            size, _tok, _flags = p.fmt("<III")
            ns, name = p.utf16z(), p.utf16z()
        except (ValueError, struct.error, IndexError):
            return
        if size and name:
            methods.append((start, size, f"{ns}.{name}" if ns else name))

    while r.left() > 0:
        tag = r.u8()
        if tag == 1:                               # NullReference: end of the stream
            break
        if tag != 5:                               # BeginPrivateObject
            raise ValueError("unexpected object tag in the trace")
        if r.u8() != 5 or r.u8() != 1:
            raise ValueError("unexpected type object in the trace")
        _ver, _minver, ln = r.fmt("<iii")
        tname = r.d[r.p:r.p + ln].decode("ascii", "replace")
        r.skip(ln)
        if r.u8() != 6:
            raise ValueError("unterminated type object in the trace")
        if tname == "Trace":
            r.skip(16)                             # date + time
            _sync, _freq = r.fmt("<qq")
            pointer, _pid, _ncpu, _rate = r.fmt("<iiii")
        else:
            size = r.fmt("<i")
            if r.p % 4:
                r.p += 4 - (r.p % 4)
            if r.p + size > r.e:
                size = max(0, r.e - r.p)           # a stream cut at MAX_BYTES: use what is whole
                block = None
            else:
                block = r.d[r.p:r.p + size]
            r.skip(size)
            if block is not None:
                try:
                    if tname == "MetadataBlock":
                        for _m, _t, _s, pay in _events(block):
                            p = _R(pay)
                            mid = p.fmt("<i")
                            prov = p.utf16z()
                            eid = p.fmt("<i")
                            meta[mid] = (prov, eid)
                    elif tname == "StackBlock":
                        b = _R(block)
                        first, count = b.fmt("<II")
                        for i in range(count):
                            sz = b.fmt("<I")
                            stacks[first + i] = b.d[b.p:b.p + sz]
                            b.skip(sz)
                    elif tname == "EventBlock":
                        for mid, _tid, sid, pay in _events(block):
                            prov, eid = meta.get(mid, ("", -1))
                            if prov == SAMPLE_PROVIDER and eid == 0:
                                samples.append((sid, struct.unpack_from("<i", pay, 0)[0] if len(pay) >= 4 else 2))
                            elif (prov == RUNDOWN_PROVIDER and eid == 144) or (prov == RUNTIME_PROVIDER and eid == 143):
                                method_event(pay)
                except (ValueError, struct.error, IndexError):
                    pass                            # one damaged block does not lose the rest
            if r.left() <= 0:
                break
        if r.left() > 0 and r.u8() != 6:
            raise ValueError("unterminated object in the trace")

    methods.sort()
    starts = [m[0] for m in methods]
    fmt = "<Q" if pointer == 8 else "<I"
    names: Dict[int, Optional[str]] = {}

    def name_of(ip: int) -> Optional[str]:
        if ip in names:
            return names[ip]
        i = bisect_right(starts, ip) - 1
        nm = None
        if i >= 0 and ip < methods[i][0] + methods[i][1]:
            nm = methods[i][2]
        names[ip] = nm
        return nm

    out: fold.Stacks = {}
    counted = managed = external = unresolved = 0
    cache: Dict[int, List[str]] = {}
    for sid, typ in samples:
        if typ not in (1, 2):
            continue
        fr = cache.get(sid)
        if fr is None:
            raw = stacks.get(sid, b"")
            fr = []
            for off in range(0, len(raw) - pointer + 1, pointer):
                nm = name_of(struct.unpack_from(fmt, raw, off)[0])
                if nm:
                    fr.append(nm)
            fr.reverse()                           # the trace lists the leaf first
            cache[sid] = fr
        if not fr:
            unresolved += 1
            continue
        if typ == 2:
            fold.add(out, fr)
            managed += 1
            counted += 1
        else:
            if IDLE_LEAF.search(fr[-1]) or any(IDLE_LEAF.search(f) for f in fr[-3:]):
                continue
            fold.add(out, fr)
            external += 1
            counted += 1
    return out, counted, {"samples_total": len(samples), "managed": managed, "external": external,
                          "methods": len(methods), "unresolved": unresolved}
