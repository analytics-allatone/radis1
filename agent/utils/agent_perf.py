"""
utils/agent_perf.py — the agent watches its own CPU (v8.9).

Three things live here:

1. ThreadAccounting: CPU seconds per thread of THIS process (utils.sysview.
   own_thread_times: /proc/self/task on Linux, NtQuerySystemInformation on
   Windows), mapped to collector names through the thread names the collectors
   give their threads (proc-lifecycle → "process", net-monitor → "network",
   watchdog's Emitter/Observer/InotifyBuffer → "file", …). `sample()` returns
   the breakdown since the previous sample as % of one core, plus the total
   (`core_percent`) and `machine_percent` (= core / cpu_count, the number the
   snapshot always had as `agent_cpu_percent`). Threads that exited between two
   samples are charged to "other" from the process total.

2. Budget: AGENT_CPU_BUDGET_PERCENT (default 4, % of ONE core, measured as the
   mean over the last 60 s). When the mean is above the budget the agent steps
   its collectors down one notch (longer intervals, hashing off for larger
   files, network back-off ceiling up, …), logs it and reports it in the
   resource snapshot as `agent_throttled`; after 10 quiet minutes under
   70 % of the budget it steps back up one notch. The notches are the
   `STEPS` table: each one overrides performance-profile keys, cumulatively.
   Collectors read their intervals through `knob(key, base)` every loop, so a
   step takes effect at their next wake-up. A key is only ever moved towards
   "cheaper" (a longer interval, a smaller hash limit): a profile that is
   already more conservative than a step is left alone.

3. profile(seconds): the `agent_profile` command — the per-collector breakdown
   over `seconds` plus the 30 hottest functions of the hottest thread. CPython's
   cProfile is per-thread and cannot be attached to a thread that is already
   running its loop, so the hot list comes from a sampler: every 5 ms the
   stacks of all threads (sys._current_frames) are recorded and the samples
   of the thread that used the most CPU are aggregated into a cProfile-style
   table (function, file:line, self samples, total samples, % of that thread).
   Samples taken while the thread sat in a wait (Event.wait, queue.get,
   select, inotify poll …) are not counted, so the table shows what the thread
   does when it runs. The sampler's own thread is excluded from the numbers.
"""
from __future__ import annotations

import collections
import os
import sys
import threading
import time
from typing import Callable, Dict, List, Optional

import psutil

from utils.sysview import own_thread_times

# thread name (prefix / substring) → collector shown in the console
_GROUPS = [
    ("process", ("proc-lifecycle", "proc-resources")),
    ("network", ("net-monitor",)),
    ("file", ("Emitter", "Observer", "InotifyBuffer", "watchdog", "file-debounce", "ReadDirectoryChanges")),
    ("usb", ("usb-monitor", "usb-raw")),
    ("resource", ("resource-collector",)),
    ("auth", ("auth-tail", "win-evtlog")),
    ("ai_policy", ("ai-policy",)),
    ("ip_block", ("ip-block", "software-block")),
    ("dns_cache", ("dns-cache",)),
    ("posture", ("posture",)),
    ("apm", ("apm-web", "apm-db")),
    ("inspectors", ("inspect-", "webinspect-", "appinspect-", "disk-")),
    ("writer", ("sentinel-dispatcher", "asyncio_", "ThreadPoolExecutor")),
    ("commands", ("call-", "shutdown", "Timer")),
    ("profiler", ("agent-profile",)),
    ("main", ("MainThread",)),
]

# a sample whose innermost frame is one of these (in the standard library / watchdog)
# is a thread waiting, not running — the sampler does not know the OS thread state
_IDLE_LEAVES = {"wait", "sleep", "select", "poll", "acquire", "get", "accept", "recv", "recv_into", "read",
                "readline", "readinto", "_run_once", "run_forever", "run_until_complete", "join", "_worker",
                "_wait_for_tstate_lock", "do_poll", "do_select", "read_event", "read_events", "communicate",
                "_try_wait", "waitpid", "pread", "wait_for", "epoll", "select_wait"}
_IDLE_FILES = ("threading.py", "queue.py", "selectors.py", "socket.py", "subprocess.py", "ssl.py", "base_events.py",
               "thread.py", "inotify_c.py", "inotify_buffer.py", "delayed_queue.py", "api.py", "read_directory_changes.py",
               "winapi.py", "time", "<built-in>")


def collector_of(thread_name: str) -> str:
    for group, keys in _GROUPS:
        for k in keys:
            if thread_name.startswith(k) or k in thread_name:
                return group
    return "other"


def _thread_names() -> Dict[int, str]:
    """native thread id → a name that collector_of() understands."""
    out = {}
    for t in threading.enumerate():
        tid = t.native_id
        if tid is None:
            continue
        name = t.name
        if name.startswith("Thread-"):            # watchdog threads: the class says what they are
            name = f"{type(t).__name__}:{name}"
        out[tid] = name
    return out


class ThreadAccounting:
    """Per-collector CPU since the previous sample."""

    def __init__(self, clock: Callable[[], float] = time.monotonic, times: Callable[[], dict] = own_thread_times,
                 names: Callable[[], Dict[int, str]] = _thread_names, process_cpu: Callable = None):
        self._clock = clock
        self._times = times
        self._names = names
        self._proc = psutil.Process(os.getpid())
        self._process_cpu = process_cpu or self._own_cpu_seconds
        self._cpu_count = psutil.cpu_count() or 1
        self._prev: dict = {}
        self._prev_names: Dict[int, str] = {}
        self._prev_total: Optional[float] = None
        self._prev_at: Optional[float] = None
        self._lock = threading.Lock()

    def _own_cpu_seconds(self) -> float:
        t = self._proc.cpu_times()
        return t.user + t.system

    def sample(self) -> dict:
        """{"core_percent", "machine_percent", "breakdown": {collector: pct}, "threads": {name: pct},
        "elapsed"}; the first call only primes and returns zeros."""
        with self._lock:
            now = self._clock()
            cur = self._times()
            total = self._process_cpu()
            names = self._names()
            out = {"core_percent": 0.0, "machine_percent": 0.0, "breakdown": {}, "threads": {}, "elapsed": 0.0}
            if self._prev_at is not None:
                elapsed = max(now - self._prev_at, 1e-3)
                per_group: Dict[str, float] = collections.defaultdict(float)
                per_thread: Dict[str, float] = collections.defaultdict(float)
                accounted = 0.0
                for tid, secs in cur.items():
                    d = secs - self._prev.get(tid, 0.0)
                    if d <= 0:
                        continue
                    accounted += d
                    name = names.get(tid, f"tid-{tid}")
                    per_group[collector_of(name)] += d
                    per_thread[name] += d
                rest = (total - (self._prev_total or 0.0)) - accounted      # threads that exited
                exited = [self._prev_names.get(tid, f"tid-{tid}") for tid in self._prev if tid not in cur]
                if rest > 0.0005:
                    # the threads that were alive at the previous sample and are gone now carry
                    # this CPU; their names are known, so charge their collectors (equal split).
                    # Threads born and gone between two samples (e.g. a command handler) are "other".
                    if exited:
                        share = rest / len(exited)
                        for name in exited:
                            per_group[collector_of(name)] += share
                            per_thread[name + " (exited)"] += share
                    else:
                        per_group["other"] += rest
                pct = lambda s: round(s / elapsed * 100.0, 2)              # noqa: E731
                core = pct(max(total - (self._prev_total or 0.0), 0.0))
                out = {"core_percent": core, "machine_percent": round(core / self._cpu_count, 2),
                       "breakdown": {g: pct(v) for g, v in sorted(per_group.items(), key=lambda kv: -kv[1]) if pct(v) > 0},
                       "threads": {n: pct(v) for n, v in sorted(per_thread.items(), key=lambda kv: -kv[1])[:40] if pct(v) > 0},
                       "elapsed": round(elapsed, 2), "exited_threads": exited[:20]}
            self._prev, self._prev_names, self._prev_total, self._prev_at = cur, names, total, now
            return out


# ── the budget ────────────────────────────────────────────────────────────────
# Each step overrides perf keys (cumulative with the steps before it). Values are
# "at least this" for intervals and "at most this" for hash limits.
STEPS: List[dict] = [
    {"name": "network back-off ceiling 30 s, process poll 3 s, hashes only below 8 MB",
     "set": {"NETWORK_IDLE_MAX_SECONDS": 30, "PROCESS_POLL_SECONDS": 3.0, "FILE_HASH_MAX_MB": 8}},
    {"name": "network poll 5 s, USB 20 s, resource heavy scan every 3rd snapshot, AI-policy watch 5 s, hashes below 1 MB",
     "set": {"NETWORK_POLL_SECONDS": 5.0, "USB_POLL_SECONDS": 20, "RESOURCE_HEAVY_EVERY": 3,
             "AI_POLICY_WATCH_SECONDS": 5.0, "FILE_HASH_MAX_MB": 1, "APM_WEB_POLL_SECONDS": 2.0}},
    {"name": "process poll 5 s, spike scan 120 s, network 10 s (idle up to 60 s), file debounce 5 s, file hashing off",
     "set": {"PROCESS_POLL_SECONDS": 5.0, "PROCESS_RESOURCE_SECONDS": 120, "NETWORK_POLL_SECONDS": 10.0,
             "NETWORK_IDLE_MAX_SECONDS": 60, "FILE_DEBOUNCE_SECONDS": 5.0, "FILE_HASH_ENABLED": 0}},
    {"name": "auth poll 15 s, APM log poll 5 s, resource snapshot 30 s, USB 60 s",
     "set": {"AUTH_POLL_SECONDS": 15, "APM_WEB_POLL_SECONDS": 5.0, "RESOURCE_POLL_SECONDS": 30, "USB_POLL_SECONDS": 60,
             "AUTH_TAIL_SECONDS": 2.0}},
]
_SMALLER_IS_CHEAPER = {"FILE_HASH_MAX_MB", "FILE_HASH_ENABLED"}

WINDOW_SECONDS = 60.0            # the budget is judged on the mean over this window
STEP_DOWN_EVERY = 60.0           # at most one notch down per window
QUIET_SECONDS = 600.0            # ten quiet minutes before one notch back up
QUIET_FRACTION = 0.7             # "quiet" = mean below 70 % of the budget
GRACE_SECONDS = 120.0            # start-up (initial scans, watch set-up, posture) is not judged


class Budget:
    """State machine: level 0 (nothing reduced) … len(STEPS)."""

    def __init__(self, percent: float = 4.0, clock: Callable[[], float] = time.monotonic,
                 log: Callable[[str], None] = print, steps: List[dict] = None):
        self.percent = float(percent)
        self.enabled = self.percent > 0
        self._clock = clock
        self._log = log
        self._steps = steps if steps is not None else STEPS
        self._samples: collections.deque = collections.deque()    # (at, core_percent)
        self.level = 0
        self._changed_at: Optional[float] = None
        self._quiet_since: Optional[float] = None
        self._lock = threading.Lock()
        self._overrides: dict = {}
        self.since: Optional[float] = None                        # epoch of the first step down
        self._born = self._clock()

    # -- what the collectors read -------------------------------------------
    def knob(self, key: str, base):
        """`base` (from the profile / constructor) adjusted by the current level."""
        o = self._overrides.get(key)
        if o is None:
            return base
        if key in _SMALLER_IS_CHEAPER:
            if key == "FILE_HASH_MAX_MB":
                b = float("inf") if not base else base               # 0 = no limit
                return min(b, o) if min(b, o) != float("inf") else 0
            return min(base, o)
        return max(base, o)

    def _rebuild(self):
        ov: dict = {}
        for st in self._steps[:self.level]:
            ov.update(st["set"])
        self._overrides = ov

    def reduced(self) -> List[str]:
        return [st["name"] for st in self._steps[:self.level]]

    def state(self) -> Optional[dict]:
        """For the snapshot: None when nothing is reduced."""
        if self.level == 0:
            return None
        mean = self.mean()
        return {"level": self.level, "max_level": len(self._steps), "budget_percent": self.percent,
                "mean_core_percent_60s": None if mean is None else round(mean, 2),
                "reduced": self.reduced(), "since": self.since}

    def mean(self) -> Optional[float]:
        if not self._samples:
            return None
        return sum(v for _, v in self._samples) / len(self._samples)

    # -- feeding -------------------------------------------------------------
    def observe(self, core_percent: float, now: Optional[float] = None) -> Optional[str]:
        """Record one sample of the agent's CPU (% of one core). Returns a log
        line when the level changed."""
        if not self.enabled:
            return None
        with self._lock:
            now = self._clock() if now is None else now
            if now - self._born < GRACE_SECONDS:
                return None
            self._samples.append((now, float(core_percent)))
            while self._samples and now - self._samples[0][0] > WINDOW_SECONDS:
                self._samples.popleft()
            span = now - self._samples[0][0]
            if span < WINDOW_SECONDS * 0.8 or len(self._samples) < 3:
                return None                                       # not a full window yet
            mean = self.mean()
            if mean > self.percent:
                self._quiet_since = None
                if self.level < len(self._steps) and (self._changed_at is None or now - self._changed_at >= STEP_DOWN_EVERY):
                    self.level += 1
                    self._changed_at = now
                    self.since = self.since or time.time()
                    self._rebuild()
                    self._samples.clear()                        # judge the new level on fresh data
                    msg = (f"[agent] CPU {mean:.1f}% of one core over the last minute is above the budget "
                           f"of {self.percent:g}% — reducing collectors (step {self.level}/{len(self._steps)}: "
                           f"{self._steps[self.level - 1]['name']})")
                    self._log(msg)
                    return msg
                return None
            if mean < self.percent * QUIET_FRACTION and self.level > 0:
                if self._quiet_since is None:
                    self._quiet_since = now
                elif now - self._quiet_since >= QUIET_SECONDS:
                    self.level -= 1
                    self._changed_at = now
                    self._quiet_since = now
                    self._rebuild()
                    if self.level == 0:
                        self.since = None
                    msg = (f"[agent] CPU {mean:.1f}% of one core for {QUIET_SECONDS / 60:.0f} min — restoring collectors "
                           f"(step {self.level}/{len(self._steps)})")
                    self._log(msg)
                    return msg
            else:
                self._quiet_since = None
            return None


# ── module state: one accounting + one budget per process ─────────────────────
ACCOUNTING = ThreadAccounting()
BUDGET = Budget(percent=4.0)
_last: dict = {"sample": None, "at": None}
_events = {"count": 0, "at": time.monotonic()}


def configure(budget_percent: float) -> None:
    global BUDGET
    BUDGET = Budget(percent=budget_percent)


def knob(key: str, base):
    """Effective value of a performance key right now (see Budget.knob)."""
    return BUDGET.knob(key, base)


def count_event() -> None:
    """Called by the dispatcher for every event it queues (for the event rate)."""
    _events["count"] += 1


def events_per_minute() -> float:
    now = time.monotonic()
    el = max(now - _events["at"], 1e-3)
    rate = _events["count"] / el * 60.0
    _events["count"], _events["at"] = 0, now
    return round(rate, 1)


def tick() -> dict:
    """Called by the resource collector every snapshot: sample, feed the budget,
    return the fields to add to the snapshot."""
    s = ACCOUNTING.sample()
    BUDGET.observe(s["core_percent"])
    _last["sample"], _last["at"] = s, time.time()
    return {"agent_cpu_core_percent": s["core_percent"], "agent_cpu_breakdown": s["breakdown"],
            "agent_throttled": BUDGET.state(), "agent_events_per_min": events_per_minute(),
            "agent_cpu_budget_percent": BUDGET.percent if BUDGET.enabled else None}


def last_breakdown() -> Optional[dict]:
    return _last["sample"]


# ── agent_profile command ──────────────────────────────────────────────────────
def _sampler(stop: threading.Event, interval: float, out: Dict[int, collections.Counter],
             inclusive: Dict[int, collections.Counter], counts: collections.Counter, own_cost: dict = None):
    try:
        _sample_loop(stop, interval, out, inclusive, counts)
    finally:
        if own_cost is not None:
            own_cost["seconds"] = time.thread_time()                # what the sampler itself burned


def _sample_loop(stop, interval, out, inclusive, counts):
    while not stop.is_set():
        try:
            frames = sys._current_frames()
        except Exception:                                      # noqa: BLE001
            break
        me = threading.get_ident()
        for ident, frame in frames.items():
            if ident == me:
                continue
            f = frame
            leaf = (f.f_code.co_name, f.f_code.co_filename, f.f_lineno)
            if leaf[0] in _IDLE_LEAVES and leaf[1].replace("\\", "/").endswith(_IDLE_FILES):
                continue                                       # waiting, not running
            counts[ident] += 1
            out[ident][leaf] += 1
            seen = set()
            while f is not None:
                key = (f.f_code.co_name, f.f_code.co_filename, f.f_lineno)
                if key not in seen:
                    seen.add(key)
                    inclusive[ident][key] += 1
                f = f.f_back
        stop.wait(interval)


def _short(path: str) -> str:
    for marker in ("collectors", "utils", "output", "schema", "config", "site-packages", "dist-packages"):
        i = path.replace("\\", "/").rfind("/" + marker + "/")
        if i >= 0:
            return path.replace("\\", "/")[i + 1:]
    return os.path.basename(path)


def profile(seconds: float = 10.0, interval: float = 0.01) -> dict:
    """Breakdown over `seconds` + top-30 functions of the hottest thread."""
    seconds = max(2.0, min(float(seconds or 10.0), 60.0))
    acct = ThreadAccounting()
    acct.sample()
    stop = threading.Event()
    leaf: Dict[int, collections.Counter] = collections.defaultdict(collections.Counter)
    incl: Dict[int, collections.Counter] = collections.defaultdict(collections.Counter)
    counts: collections.Counter = collections.Counter()
    own_cost = {"seconds": 0.0}
    t = threading.Thread(target=_sampler, args=(stop, interval, leaf, incl, counts, own_cost), daemon=True,
                         name="agent-profile")
    t.start()
    time.sleep(seconds)
    stop.set()
    t.join(2.0)
    s = acct.sample()
    # the sampler's own thread is not the agent's cost: take it out of what is reported. It has
    # exited by now, so its CPU sits in "other" (exited threads) — subtract what it measured itself.
    own_pct = round(own_cost["seconds"] / max(s["elapsed"], 1e-3) * 100.0, 2)
    s["threads"].pop("agent-profile", None)
    s["breakdown"].pop("profiler", None)
    if "other" in s["breakdown"]:
        rest = round(s["breakdown"]["other"] - own_pct, 2)
        if rest > 0:
            s["breakdown"]["other"] = rest
        else:
            del s["breakdown"]["other"]
    s["core_percent"] = round(max(s["core_percent"] - own_pct, 0.0), 2)
    s["machine_percent"] = round(s["core_percent"] / (psutil.cpu_count() or 1), 2)
    s["profiler_percent"] = own_pct
    # hottest thread = most CPU seconds; py idents → native ids through threading.enumerate()
    ident_to_native = {th.ident: th.native_id for th in threading.enumerate()}
    native_to_name = _thread_names()
    hottest_name = next(iter(s["threads"]), None)
    hot_ident = None
    for ident, native in ident_to_native.items():
        if native_to_name.get(native) == hottest_name:
            hot_ident = ident
            break
    top = []
    if hot_ident is not None and counts.get(hot_ident):
        n = counts[hot_ident]
        for (fn, path, line), self_n in leaf[hot_ident].most_common(30):
            top.append({"function": fn, "where": f"{_short(path)}:{line}", "self_samples": self_n,
                        "total_samples": incl[hot_ident].get((fn, path, line), self_n),
                        "self_percent": round(self_n / n * 100.0, 1)})
    return {"success": True, "seconds": round(s["elapsed"], 2), "agent_cpu_core_percent": s["core_percent"],
            "agent_cpu_percent": s["machine_percent"], "agent_cpu_breakdown": s["breakdown"],
            "threads": s["threads"], "hottest_thread": hottest_name,
            "hottest_collector": collector_of(hottest_name) if hottest_name else None,
            "samples": counts.get(hot_ident, 0) if hot_ident is not None else 0, "top": top,
            "profiler_percent": s["profiler_percent"], "exited_threads": s.get("exited_threads", []),
            "throttled": BUDGET.state(), "cpu_count": psutil.cpu_count() or 1,
            "note": "sampling profile (10 ms) of the hottest thread while it was running; cProfile cannot attach to a running thread"}


__all__ = ["ThreadAccounting", "Budget", "STEPS", "ACCOUNTING", "BUDGET", "configure", "knob", "tick",
           "count_event", "last_breakdown", "profile", "collector_of"]
