"""
collectors/profiler/fold.py - folded call stacks (v9.6.2 code-level profiling).

Every sampler ends in the same shape: {"root;caller;...;leaf": samples}. A frame is a short
ASCII string, "function (file)" where the tool knows the file; line numbers are dropped so
that the same function is one box in the flame graph. This module is pure (no I/O): it turns
the output of each tool into that shape and is unit-tested with real tool output.

    parse_pyspy_raw     py-spy record -f raw             (Python)
    parse_jfr_text      jfr print --events ...           (Java, JDK Flight Recorder)
    parse_thread_dump   jcmd Thread.print / jstack       (Java without JFR; one dump = one sample)
    parse_cpuprofile    V8 inspector Profiler.stop       (Node.js)
    parse_phpspy        phpspy                           (PHP)
(.NET needs no text parser: dotnetipc.py reads the runtime's own trace stream.)
"""
from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional, Tuple

MAX_FRAME = 180          # characters per frame
MAX_DEPTH = 128          # frames per stack (the root side is kept, then "...", then the leaf side)
MAX_STACKS = 3000        # distinct stacks per result; the rest is summed into OTHER
OTHER = "(other stacks)"

Stacks = Dict[str, int]

_BAD = re.compile(r"[;\r\n\t]")
_NONASCII = re.compile(r"[^\x20-\x7e]")


def clean(frame: str) -> str:
    """One frame as stored: ASCII, no separators, bounded length."""
    f = _NONASCII.sub("?", _BAD.sub(" ", str(frame))).strip()
    return f[:MAX_FRAME] if f else "(unknown)"


def key(frames: Iterable[str]) -> str:
    """root-first frames -> the folded key."""
    fr = [clean(f) for f in frames]
    if len(fr) > MAX_DEPTH:
        half = MAX_DEPTH // 2
        fr = fr[:half] + ["..."] + fr[-(half - 1):]
    return ";".join(fr)


def add(stacks: Stacks, frames: Iterable[str], n: int = 1):
    k = key(frames)
    if k:
        stacks[k] = stacks.get(k, 0) + int(n)


def merge(into: Stacks, other: Stacks) -> Stacks:
    for k, n in other.items():
        into[k] = into.get(k, 0) + int(n)
    return into


def total(stacks: Stacks) -> int:
    return sum(stacks.values())


def cap(stacks: Stacks, limit: int = MAX_STACKS) -> Tuple[Stacks, bool]:
    """The `limit` heaviest stacks; what is cut is summed into OTHER. Returns (stacks, truncated)."""
    if len(stacks) <= limit:
        return stacks, False
    rows = sorted(stacks.items(), key=lambda kv: (-kv[1], kv[0]))
    out = dict(rows[:limit - 1])
    out[OTHER] = out.get(OTHER, 0) + sum(n for _, n in rows[limit - 1:])
    return out, True


def _short_path(path: str) -> str:
    """The last two parts of a path ("json/encoder.py") - enough to recognise, short enough to read."""
    p = str(path).replace("\\", "/").rstrip("/")
    parts = [x for x in p.split("/") if x]
    return "/".join(parts[-2:]) if parts else p


# -- Python: py-spy record -f raw ------------------------------------------------------------
_PY_FRAME = re.compile(r"^(?P<fn>.*?) \((?P<file>[^()]*?)(?::\d+)?\)$")


def parse_pyspy_raw(text: str) -> Stacks:
    """Lines "frame;frame;frame N"; a frame is "func (file.py:LINE)". With --subprocesses py-spy
    prefixes "process PID:"<cmd>"" as the first frame - kept, it separates the workers."""
    out: Stacks = {}
    for ln in text.splitlines():
        ln = ln.rstrip()
        if not ln or " " not in ln:
            continue
        body, _, n = ln.rpartition(" ")
        if not n.isdigit():
            continue
        frames = []
        for f in body.split(";"):
            m = _PY_FRAME.match(f.strip())
            if m:
                frames.append(f"{m.group('fn')} ({_short_path(m.group('file'))})")
            else:
                frames.append(f.strip())
        add(out, frames, int(n))
    return out


# -- Java: jfr print (text) ------------------------------------------------------------------
_JFR_FRAME = re.compile(r"^\s+(?P<m>[^\s(][^(]*)\(.*?\)?\s+line:\s*-?\d+\s*$")


def _java_frame(method: str) -> str:
    return method.strip()


def parse_jfr_text(text: str) -> Tuple[Stacks, int]:
    """`jfr print --stack-depth N --events jdk.ExecutionSample,jdk.NativeMethodSample file`.
    Each event lists its frames leaf first; returns (stacks, events)."""
    out: Stacks = {}
    events = 0
    frames: Optional[List[str]] = None
    truncated = False
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith("stackTrace = ["):
            frames, truncated = [], False
            continue
        if frames is not None:
            if s == "]":
                if frames:
                    fr = list(reversed(frames))
                    if truncated:
                        fr = ["..."] + fr
                    add(out, fr)
                    events += 1
                frames = None
                continue
            if s == "...":
                truncated = True
                continue
            m = _JFR_FRAME.match(ln)
            if m:
                frames.append(_java_frame(m.group("m")))
            elif s:
                frames.append(s.split(" line:")[0])
    return out, events


# -- Java: thread dumps ----------------------------------------------------------------------
_TD_HEAD = re.compile(r'^"(?P<name>.*)" (?:#\d+ )?.*$')
_TD_STATE = re.compile(r"^\s+java\.lang\.Thread\.State: (?P<state>[A-Z_]+)")
_TD_AT = re.compile(r"^\s+at (?P<m>[^\s(]+)\((?P<src>[^)]*)\)")
# the leaf frames of threads that are parked doing nothing: pool workers waiting for work, acceptors,
# selectors, the JVM's own housekeeping. A request waiting for the database (socketRead0) is NOT here.
IDLE_LEAF = re.compile(
    r"(?:Unsafe\.park|Object\.wait0?|Thread\.sleep0?|Thread\.sleepNanos0?|Reference\.waitForReferencePendingList|"
    r"EPoll\.wait|EPollArrayWrapper\.epollWait|KQueue\.poll|WEPoll\.wait|PollArrayWrapper\.poll0|"
    r"ServerSocketChannelImpl\.accept0|Net\.accept|PlainSocketImpl\.socketAccept|NioSocketImpl\.accept|"
    r"SocketDispatcher\.read0.*never|sun\.misc\.Unsafe\.park|jdk\.internal\.misc\.Unsafe\.park|"
    r"Signal\.waitForSignal|UNIXProcess\.waitForProcessExit0|ProcessHandleImpl\.waitForProcessExit0)$")


def parse_thread_dump(text: str, include_idle: bool = False) -> Tuple[Stacks, int]:
    """One jcmd Thread.print / jstack dump -> one sample per thread that is doing something:
    RUNNABLE threads (minus idle leaves) and BLOCKED threads (leaf frame "[blocked on a lock]").
    Returns (stacks, threads counted)."""
    out: Stacks = {}
    counted = 0
    state: Optional[str] = None
    frames: List[str] = []
    in_thread = False

    def flush():
        nonlocal counted
        if not in_thread or not frames:
            return
        leaf = frames[0]
        if state == "BLOCKED":
            add(out, list(reversed(frames)) + ["[blocked on a lock]"])
            counted += 1
        elif state == "RUNNABLE" and (include_idle or not IDLE_LEAF.search(leaf)):
            add(out, list(reversed(frames)))
            counted += 1
        elif include_idle and state:
            add(out, list(reversed(frames)) + [f"[{state.lower()}]"])
            counted += 1

    for ln in text.splitlines():
        if ln.startswith('"'):
            flush()
            in_thread, state, frames = bool(_TD_HEAD.match(ln)), None, []
            continue
        if not in_thread:
            continue
        m = _TD_STATE.match(ln)
        if m:
            state = m.group("state")
            continue
        m = _TD_AT.match(ln)
        if m:
            meth = m.group("m")
            if "/" in meth:                      # "java.base@21/java.lang.Object.wait" style
                meth = meth.split("/")[-1]
            frames.append(meth)
            continue
        if not ln.strip():
            flush()
            in_thread, state, frames = False, None, []
    flush()
    return out, counted


# -- Node.js: V8 .cpuprofile -----------------------------------------------------------------
_NODE_SKIP = {"(idle)", "(root)"}


def parse_cpuprofile(profile: dict) -> Tuple[Stacks, int, float]:
    """The object returned by the inspector's Profiler.stop. Returns (stacks, samples, interval_ms).
    "(idle)" samples are not counted (the event loop waiting); "(program)" and
    "(garbage collector)" are kept."""
    nodes = {n["id"]: n for n in profile.get("nodes") or []}
    parent: Dict[int, int] = {}
    for n in nodes.values():
        for c in n.get("children") or []:
            parent[c] = n["id"]

    def name(n: dict) -> str:
        cf = n.get("callFrame") or {}
        fn = cf.get("functionName") or "(anonymous)"
        url = cf.get("url") or ""
        if url:
            url = url.replace("file://", "")
            return f"{fn} ({_short_path(url)})"
        return fn

    cache: Dict[int, Optional[List[str]]] = {}

    def stack_of(nid: int) -> Optional[List[str]]:
        if nid in cache:
            return cache[nid]
        chain, cur, guard = [], nid, 0
        while cur in nodes and guard < 2000:
            n = nodes[cur]
            fn = (n.get("callFrame") or {}).get("functionName") or ""
            if fn == "(idle)":
                cache[nid] = None
                return None
            if fn not in _NODE_SKIP:
                chain.append(name(n))
            cur = parent.get(cur, -1)
            guard += 1
        chain.reverse()
        cache[nid] = chain
        return chain

    out: Stacks = {}
    samples = profile.get("samples") or []
    counted = 0
    if samples:
        for nid in samples:
            st = stack_of(nid)
            if st:
                add(out, st)
                counted += 1
    else:                                         # old format: hitCount per node
        for n in nodes.values():
            hc = int(n.get("hitCount") or 0)
            st = stack_of(n["id"]) if hc else None
            if st:
                add(out, st, hc)
                counted += hc
    deltas = profile.get("timeDeltas") or []
    interval_ms = (sum(deltas) / len(deltas) / 1000.0) if deltas else 0.0
    return out, counted, round(interval_ms, 3)


# -- PHP: phpspy ------------------------------------------------------------------------------
_PHP_FRAME = re.compile(r"^(?P<depth>\d+) (?P<fn>\S.*?) (?P<file>\S+):(?P<line>-?\d+)$")


def parse_phpspy(text: str) -> Tuple[Stacks, int]:
    """Blocks of "DEPTH function file:line" lines (depth 0 = leaf), separated by blank lines or
    "# ..." records. Returns (stacks, traces)."""
    out: Stacks = {}
    traces = 0
    cur: List[str] = []

    def flush():
        nonlocal traces, cur
        if cur:
            add(out, list(reversed(cur)))
            traces += 1
        cur = []

    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            flush()
            continue
        m = _PHP_FRAME.match(s)
        if not m:
            continue
        if m.group("depth") == "0":
            flush()
        f = m.group("file")
        cur.append(m.group("fn") if f.startswith("<internal>") else f"{m.group('fn')} ({_short_path(f)})")
    flush()
    return out, traces
