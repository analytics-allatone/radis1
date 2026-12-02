"""
collectors/profiler/runtime.py - profiling sessions and the always-on sampler on the agent.

Two ways to profile, both in *slices* (a slice is one run of the tool, SLICE_SECONDS at most,
with its own start / end time and folded stacks), so a long profile shows progress, survives
a tool hiccup and has a time axis:

  on demand   start(session_id, key, duration_s, hz) -> a thread takes slices back to back
              until the duration is over (or cancel()). The console reads them with
              status(session_id, after=<last seq it has>).
  always on   pull(targets=[{key, hz, every_s, slice_s}], after={key: seq}) is called by the
              server about once a minute with the list it wants profiled. The agent keeps one
              thread per key that takes `slice_s` seconds of profile every `every_s` seconds
              (default 10 s per minute) and hands the buffered slices back on the next pull.
              Nothing is stored on the agent: when the server stops asking (no pull for
              IDLE_STOP seconds) the threads end, so an agent never profiles on its own.

Only one profile runs per target at a time (an on-demand session has priority), and only
one Node.js profile per host (they share the inspector port).
"""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

from collectors.profiler import detect, samplers

SLICE_SECONDS = 30            # one tool run of an on-demand session
MIN_SLICE = 1.0               # a rest shorter than this is not worth another tool run
MIN_DURATION, MAX_DURATION = 5, 3600
KEEP_DONE = 1800              # seconds a finished session's result stays readable
MAX_SESSIONS = 4              # running at the same time on one agent
MAX_ALWAYS = 12               # always-on targets on one agent
BUFFER_SLICES = 30            # per always-on target; older slices are dropped (and counted)
IDLE_STOP = 600               # always-on stops when the server has not pulled for this long
REPLY_BYTES = 700_000         # slices per reply are cut at about this size
ALWAYS_DEFAULT = {"every_s": 60, "slice_s": 10}
ALWAYS_HZ = {"python": 20, "java": 20, "nodejs": 100, "php": 20, "dotnet": 100}


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat()


def _log(msg: str):
    print(f"[profiler] {msg}")


class Worker:
    """One target being profiled: slices land in self.slices with a rising seq."""

    def __init__(self, key: str, hz: Optional[int]):
        self.key, self.hz = key, hz
        self.slices: List[dict] = []
        self.seq = 0
        self.total_samples = 0
        self.dropped = 0
        self.error: Optional[str] = None
        self.hint: Optional[str] = None
        self.tool: Optional[str] = None
        self.stop_flag = threading.Event()
        self.lock = threading.Lock()
        self.thread: Optional[threading.Thread] = None

    def stopped(self) -> bool:
        return self.stop_flag.is_set()

    def take_slice(self, seconds: float, rt: "Runtime", wait: bool) -> bool:
        """Profile for `seconds`; True when a slice was stored."""
        t = detect.find(self.key)
        if t is None:
            self.error, self.hint = "no running process matches this application any more", ""
            return False
        gate = rt.target_lock(self.key)
        node = rt.node_lock if t["language"] == "nodejs" else None
        if not gate.acquire(blocking=wait, timeout=120 if wait else -1):
            return False                               # an on-demand session is profiling this target right now
        try:
            if node is not None and not node.acquire(timeout=180 if wait else 0.01):
                self.error, self.hint = "another Node.js profile is running on this machine (they share the inspector port)", ""
                return False
            try:
                start = time.time()
                res = samplers.run(t, seconds, self.hz, self.stopped, _log)
                end = time.time()
            finally:
                if node is not None:
                    node.release()
        except samplers.ProfError as e:
            self.error, self.hint = str(e)[:500], (e.hint or "")[:600]
            return False
        except Exception as e:  # noqa: BLE001 - a broken tool must not end the thread
            self.error, self.hint = f"profiler error: {e}"[:500], ""
            return False
        finally:
            gate.release()
        self.error = self.hint = None
        self.tool = res.get("tool")
        with self.lock:
            self.seq += 1
            self.total_samples += int(res.get("samples") or 0)
            self.slices.append({"seq": self.seq, "start": _iso(start), "end": _iso(end), "seconds": round(end - start, 2),
                                "samples": int(res.get("samples") or 0), "interval_ms": res.get("interval_ms"), "tool": res.get("tool"),
                                "language": t["language"], "label": t["label"], "pids": res.get("pids") or [],
                                "notes": res.get("notes") or [], "truncated": bool(res.get("truncated")), "stacks": res.get("stacks") or {}})
        return True

    def read(self, after: int, limit_bytes: int = REPLY_BYTES) -> List[dict]:
        out, size = [], 0
        with self.lock:
            for s in self.slices:
                if s["seq"] <= after:
                    continue
                n = len(json.dumps(s["stacks"]))
                if out and size + n > limit_bytes:
                    break
                out.append(s)
                size += n
        return out

    def forget(self, upto: int):
        with self.lock:
            self.slices = [s for s in self.slices if s["seq"] > upto]


class Session(Worker):
    def __init__(self, sid: str, key: str, duration: float, hz: Optional[int]):
        super().__init__(key, hz)
        self.id, self.duration = sid, duration
        self.state = "running"
        self.started = time.time()
        self.finished: Optional[float] = None
        self.failures = 0

    def run(self, rt: "Runtime"):
        end = self.started + self.duration
        try:
            while not self.stopped():
                left = end - time.time()
                if left < MIN_SLICE:
                    break
                ok = self.take_slice(min(SLICE_SECONDS, left), rt, wait=True)
                if ok:
                    self.failures = 0
                else:
                    self.failures += 1
                    if (not self.seq and self.failures >= 2) or self.failures >= 5:
                        self.state = "failed"
                        return
                    self.stop_flag.wait(2)
            if self.stopped():
                self.state = "cancelled"
            elif not self.seq:
                self.state = "failed"
                self.error = self.error or "no sample could be taken"
            else:
                self.state = "done"
        finally:
            self.finished = time.time()

    def view(self, after: int) -> dict:
        slices = self.read(after)
        with self.lock:
            last = self.seq
            taken = self.total_samples
        sent = slices[-1]["seq"] if slices else after
        el = (self.finished or time.time()) - self.started
        return {"success": True, "session_id": self.id, "key": self.key, "state": self.state, "error": self.error, "hint": self.hint,
                "tool": self.tool, "elapsed_s": round(el, 1), "duration_s": self.duration,
                "progress": 100 if self.state == "done" else min(99, int(100 * el / max(1.0, self.duration))),
                "samples": taken, "slices": slices, "last_seq": last, "more": sent < last}


class Always(Worker):
    def __init__(self, key: str, hz: Optional[int], every_s: float, slice_s: float):
        super().__init__(key, hz)
        self.every_s, self.slice_s = every_s, slice_s
        self.last_ok: Optional[float] = None

    def run(self, rt: "Runtime"):
        while not self.stopped():
            t0 = time.time()
            if time.time() - rt.last_pull > IDLE_STOP:
                _log(f"always-on {self.key}: the server stopped asking, ending")
                rt.drop_always(self.key)
                return
            if self.take_slice(self.slice_s, rt, wait=False):
                self.last_ok = time.time()
                with self.lock:
                    if len(self.slices) > BUFFER_SLICES:
                        self.dropped += len(self.slices) - BUFFER_SLICES
                        self.slices = self.slices[-BUFFER_SLICES:]
            self.stop_flag.wait(max(1.0, self.every_s - (time.time() - t0)))


class Runtime:
    def __init__(self):
        self.sessions: Dict[str, Session] = {}
        self.always: Dict[str, Always] = {}
        self.locks: Dict[str, threading.Lock] = {}
        self.node_lock = threading.Lock()
        self.guard = threading.RLock()
        self.last_pull = 0.0

    def target_lock(self, key: str) -> threading.Lock:
        with self.guard:
            return self.locks.setdefault(key, threading.Lock())

    def _gc(self):
        now = time.time()
        with self.guard:
            for sid in [s for s, x in self.sessions.items() if x.finished and now - x.finished > KEEP_DONE]:
                self.sessions.pop(sid, None)

    # -- on demand ---------------------------------------------------------------------------
    def start(self, args: dict) -> dict:
        sid = str(args.get("session_id") or "").strip()
        key = str(args.get("key") or "").strip()
        if not sid or not key:
            return {"success": False, "error": "session_id and key are required"}
        try:
            duration = float(args.get("duration_s") or 60)
        except (TypeError, ValueError):
            return {"success": False, "error": "duration_s must be a number"}
        duration = max(MIN_DURATION, min(MAX_DURATION, duration))
        hz = args.get("hz")
        self._gc()
        with self.guard:
            if sid in self.sessions:
                return {"success": True, "session_id": sid, "state": self.sessions[sid].state, "already": True}
            if sum(1 for s in self.sessions.values() if s.state == "running") >= MAX_SESSIONS:
                return {"success": False, "error": f"{MAX_SESSIONS} profiles are already running on this agent"}
            if any(s.state == "running" and s.key == key for s in self.sessions.values()):
                return {"success": False, "error": "this application is already being profiled"}
            t = detect.find(key)
            if t is None:
                return {"success": False, "error": "no running process matches this application", "key": key}
            if not t["tool"].get("ready"):
                return {"success": False, "error": f"{t['tool'].get('name')} is not available on this machine", "hint": t["tool"].get("hint")}
            s = Session(sid, key, duration, int(hz) if hz else None)
            self.sessions[sid] = s
            s.thread = threading.Thread(target=s.run, args=(self,), name=f"profile-{sid[:8]}", daemon=True)
            s.thread.start()
        _log(f"session {sid}: {key} for {int(duration)} s")
        return {"success": True, "session_id": sid, "state": "running", "key": key, "language": t["language"], "label": t["label"],
                "pids": t["pids"][:detect.MAX_PIDS], "tool": t["tool"].get("name"), "duration_s": duration}

    def status(self, args: dict) -> dict:
        s = self.sessions.get(str(args.get("session_id") or ""))
        if s is None:
            return {"success": False, "error": "unknown session (the agent restarted, or the result expired)", "state": "lost"}
        try:
            after = int(args.get("after") or 0)
        except (TypeError, ValueError):
            after = 0
        s.forget(after)                                # what the server confirmed is not needed again
        return s.view(after)

    def cancel(self, args: dict) -> dict:
        s = self.sessions.get(str(args.get("session_id") or ""))
        if s is None:
            return {"success": False, "error": "unknown session", "state": "lost"}
        s.stop_flag.set()
        return {"success": True, "session_id": s.id, "state": "cancelling" if s.state == "running" else s.state}

    # -- always on ---------------------------------------------------------------------------
    def drop_always(self, key: str):
        with self.guard:
            w = self.always.pop(key, None)
        if w is not None:
            w.stop_flag.set()

    def pull(self, args: dict) -> dict:
        want = args.get("targets")
        after = args.get("after") or {}
        self.last_pull = time.time()
        out = []
        with self.guard:
            if isinstance(want, list):
                keys = {}
                for x in want[:MAX_ALWAYS]:
                    if isinstance(x, dict) and x.get("key"):
                        keys[str(x["key"])] = x
                for k in [k for k in self.always if k not in keys]:
                    self.always.pop(k).stop_flag.set()
                for k, x in keys.items():
                    lang = k.split(":", 1)[0]
                    hz = int(x.get("hz") or ALWAYS_HZ.get(lang, 20))
                    every = max(20.0, min(3600.0, float(x.get("every_s") or ALWAYS_DEFAULT["every_s"])))
                    sl = max(2.0, min(every * 0.8, float(x.get("slice_s") or ALWAYS_DEFAULT["slice_s"]), 60.0))
                    w = self.always.get(k)
                    if w is not None and (w.hz, w.every_s, w.slice_s) != (hz, every, sl):
                        w.stop_flag.set()
                        w = None
                    if w is None or not (w.thread and w.thread.is_alive()):
                        prev = self.always.get(k)
                        w = Always(k, hz, every, sl)
                        if prev is not None:                 # keep the numbering and what was not pulled yet
                            w.seq, w.slices, w.dropped = prev.seq, prev.slices, prev.dropped
                        self.always[k] = w
                        w.thread = threading.Thread(target=w.run, args=(self,), name=f"profile-always-{k[:24]}", daemon=True)
                        w.thread.start()
                        _log(f"always-on {k}: {sl:.0f} s every {every:.0f} s")
            workers = list(self.always.values())
        for w in workers:
            try:
                a = int(after.get(w.key) or 0)
            except (TypeError, ValueError, AttributeError):
                a = 0
            if a > w.seq:
                a = 0                                    # the agent restarted: its numbering began again
            w.forget(a)
            sl = w.read(a, REPLY_BYTES // max(1, len(workers)))
            out.append({"key": w.key, "slices": sl, "last_seq": w.seq, "dropped": w.dropped, "error": w.error, "hint": w.hint,
                        "tool": w.tool, "last_ok": _iso(w.last_ok) if w.last_ok else None,
                        "more": bool(sl) and sl[-1]["seq"] < w.seq})
            w.dropped = 0
        return {"success": True, "targets": out, "at": _iso(time.time())}


RT = Runtime()
