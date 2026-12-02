"""
collectors/profiler/samplers.py - take one profile of one target with the tool for its language.

    run(target, seconds, hz, stop, log) -> {stacks, samples, interval_ms, tool, notes, pids, truncated}

`target` comes from detect.targets(). `stop()` returns True when the session was cancelled;
every sampler checks it at least once a second and ends its tool. `seconds` is one *slice*
(runtime.py cuts long sessions into slices so progress and partial results exist).

Nothing is installed and nothing in the application is changed or restarted:
  Python   py-spy reads the interpreter's memory from outside (ptrace);
  Java     JDK Flight Recorder is started and stopped through jcmd in the running JVM
           (or, without the `jfr` tool, thread dumps are sampled);
  Node.js  the built-in V8 CPU profiler, through the inspector on 127.0.0.1 (opened for the
           slice, closed after it);
  PHP      phpspy reads the PHP process's memory from outside;
  .NET     the runtime's own EventPipe sample profiler, through its diagnostic socket
           (dotnetipc.py; no tool needed).
All strings are ASCII.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from typing import Callable, Dict, List, Optional

import psutil

from collectors.profiler import detect, dotnetipc, fold, nodecdp

IS_WIN = sys.platform == "win32"
_ASCII = re.compile(r"[^\x20-\x7e\n]")


class ProfError(RuntimeError):
    """A profile could not be taken; `hint` says what to do about it."""

    def __init__(self, msg: str, hint: str = ""):
        super().__init__(msg)
        self.hint = hint


def _a(s) -> str:
    return _ASCII.sub("?", str(s or ""))


def _last(txt, default: str = "no output") -> str:
    """The last non-empty line of a tool's output, ASCII, bounded."""
    lines = [ln for ln in str(txt or "").strip().splitlines() if ln.strip()]
    return _a(lines[-1] if lines else default)[:240]


def _as_user(cmd: List[str], user: Optional[str]) -> List[str]:
    """Run as the application's OS user when the agent is root (attach APIs want the same user)."""
    if IS_WIN or not user or not hasattr(os, "geteuid") or os.geteuid() != 0 or user in ("root",):
        return cmd
    ru = shutil.which("runuser")
    if ru:
        return [ru, "-u", user, "--"] + cmd
    return ["su", "-s", "/bin/sh", user, "-c", " ".join("'" + c.replace("'", "'\\''") + "'" for c in cmd)]


def _env() -> Dict[str, str]:
    """A clean environment for the tools: no PyInstaller library path, no JVM options of the agent's shell."""
    env = dict(os.environ)
    for k in list(env):
        if k.startswith("_PYI_") or k.startswith("_MEIPASS") or k in ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"):
            env.pop(k, None)
    orig = env.pop("LD_LIBRARY_PATH_ORIG", None)
    if orig is not None:
        env["LD_LIBRARY_PATH"] = orig
    elif getattr(sys, "frozen", False):
        env.pop("LD_LIBRARY_PATH", None)
    return env


def _run(cmd: List[str], timeout: float, stop: Optional[Callable[[], bool]] = None) -> subprocess.CompletedProcess:
    """Run a tool to its end, or end it when stop() says so / the timeout passes."""
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace", env=_env())
    end = time.time() + timeout
    while True:
        try:
            out, err = p.communicate(timeout=0.5)
            return subprocess.CompletedProcess(cmd, p.returncode, out, err)
        except subprocess.TimeoutExpired:
            if (stop and stop()) or time.time() > end:
                p.terminate()
                try:
                    out, err = p.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    out, err = p.communicate()
                return subprocess.CompletedProcess(cmd, -15, out, err + ("\n(stopped)" if stop and stop() else "\n(timed out)"))


def _alive(pids: List[int]) -> List[int]:
    return [p for p in pids if psutil.pid_exists(p)]


def _tmp(suffix: str) -> str:
    return os.path.join(tempfile.gettempdir(), f"glx-prof-{uuid.uuid4().hex[:12]}{suffix}")


def _rm(path: str):
    try:
        os.remove(path)
    except OSError:
        pass


# -- Python ----------------------------------------------------------------------------------
def python(t: dict, seconds: float, hz: int, stop, log) -> dict:
    tool = t["tool"]
    if not tool.get("ready"):
        raise ProfError("py-spy is not installed", tool.get("hint") or "")
    stacks: fold.Stacks = {}
    notes: List[str] = []
    done = []
    pids = _alive(t["pids"])[:detect.MAX_PIDS]
    procs = []
    for pid in pids:
        out = _tmp(".raw")
        cmd = [tool["path"], "record", "-p", str(pid), "-d", str(max(1, int(round(seconds)))), "-r", str(hz),
               "-f", "raw", "-o", out, "--function"]
        procs.append((pid, out, subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace", env=_env())))
    end = time.time() + seconds + 20
    for pid, out, p in procs:
        while p.poll() is None:
            if (stop and stop()) or time.time() > end:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                break
            time.sleep(0.3)
        err = ""
        try:
            err = (p.communicate(timeout=5)[1] or "")
        except (subprocess.TimeoutExpired, OSError, ValueError):
            pass
        try:
            with open(out, "r", errors="replace") as f:
                got = fold.parse_pyspy_raw(f.read())
            fold.merge(stacks, got)
            done.append(pid)
        except OSError:
            low = err.lower()
            if "permission" in low or "operation not permitted" in low:
                notes.append(f"pid {pid}: py-spy was not allowed to read the process (run the agent as root; in a container add SYS_PTRACE)")
            elif "no such process" in low or not psutil.pid_exists(pid):
                notes.append(f"pid {pid}: the process ended")
            else:
                notes.append(f"pid {pid}: " + _a(err.strip().splitlines()[-1] if err.strip() else "py-spy wrote no samples")[:240])
        finally:
            _rm(out)
    if not done:
        raise ProfError("py-spy could not profile the process: " + "; ".join(notes)[:400],
                        "py-spy needs to run as root (or the application's user with ptrace allowed: sysctl kernel.yama.ptrace_scope=0).")
    return {"stacks": stacks, "samples": fold.total(stacks), "interval_ms": round(1000.0 / hz, 3), "tool": "py-spy", "notes": notes, "pids": done}


# -- Java ------------------------------------------------------------------------------------
def _jcmd(tool_path: str, user: str, pid: int, *args: str, timeout: float = 30.0, stop=None) -> subprocess.CompletedProcess:
    r = _run(_as_user([tool_path, str(pid), *args], user), timeout, stop)
    r.stdout = "\n".join(ln for ln in (r.stdout or "").splitlines() if not ln.startswith("Picked up "))
    return r


def _jvm_path(pid: int, path: str) -> str:
    """Where a file the JVM wrote is for the agent (a service with PrivateTmp has its own /tmp)."""
    if IS_WIN or os.path.exists(path):
        return path
    alt = f"/proc/{pid}/root{path}"
    return alt if os.path.exists(alt) else path


def java(t: dict, seconds: float, hz: int, stop, log) -> dict:
    tool = t["tool"]
    if not tool.get("ready"):
        raise ProfError("no jcmd / jstack for this JVM", tool.get("hint") or "")
    pids = _alive(t["pids"])[:detect.MAX_PIDS]
    if not pids:
        raise ProfError("the process ended")
    if tool["name"] == "JDK Flight Recorder":
        try:
            return _java_jfr(t, pids, seconds, hz, stop, log)
        except ProfError as e:
            if "attach" in str(e).lower() or "permission" in str(e).lower():
                raise
            log(f"JFR not usable ({e}); sampling thread dumps instead")
            res = _java_dumps(t, pids, seconds, stop, log)
            res["notes"].insert(0, _a(f"JFR could not be used ({e}); thread dumps were sampled instead"))
            return res
    return _java_dumps(t, pids, seconds, stop, log)


def _attach_hint(err: str, user: str) -> str:
    low = err.lower()
    if "unable to open socket file" in low or "attachnotsupported" in low or "not responding" in low:
        return (f"jcmd could not attach to the JVM. It must run as the JVM's user ({user or 'unknown'}) and see the JVM's /tmp; "
                "a JVM started with -XX:+DisableAttachMechanism or in another container cannot be profiled from the host.")
    if "permission" in low or "operation not permitted" in low:
        return "Run the agent as root (or as the JVM's user)."
    return ""


def _java_jfr(t: dict, pids: List[int], seconds: float, hz: int, stop, log) -> dict:
    jcmd = t["tool"]["path"]
    jfr = detect.which("jfr", near=jcmd)
    user = t.get("user") or ""
    settings = "profile" if hz >= 50 else "default"          # execution samples every 10 ms / 20 ms
    recs = []
    notes: List[str] = []
    for pid in pids:
        name = f"glx{uuid.uuid4().hex[:8]}"
        out = _tmp(".jfr")
        r = _jcmd(jcmd, user, pid, "JFR.start", f"name={name}", f"duration={max(1, int(round(seconds)))}s", f"filename={out}",
                  f"settings={settings}", timeout=40)
        txt = (r.stdout or "") + (r.stderr or "")
        if r.returncode != 0 or "Started recording" not in txt:
            if len(pids) == 1 or not recs and pid == pids[-1]:
                raise ProfError("JFR.start failed: " + _a(txt.strip().splitlines()[-1] if txt.strip() else "no output")[:300],
                                _attach_hint(txt, user))
            notes.append(f"pid {pid}: " + _a(txt.strip().splitlines()[-1] if txt.strip() else "JFR.start failed")[:200])
            continue
        recs.append((pid, name, out))
    if not recs:
        raise ProfError("JFR could not be started on any process of this application")
    end = time.time() + seconds
    while time.time() < end:
        if stop and stop():
            break
        time.sleep(min(0.5, max(0.0, end - time.time())))
    stacks: fold.Stacks = {}
    events = 0
    done = []
    for pid, name, out in recs:
        if stop and stop():
            _jcmd(jcmd, user, pid, "JFR.stop", f"name={name}", timeout=30)
        path = _jvm_path(pid, out)
        for _ in range(40):                                # the JVM writes the file when the recording ends
            if os.path.exists(path) and os.path.getsize(path) > 0:
                chk = _jcmd(jcmd, user, pid, "JFR.check", f"name={name}", timeout=20)
                if "running" not in (chk.stdout or ""):
                    break
            time.sleep(0.5)
            path = _jvm_path(pid, out)
        if not os.path.exists(path):
            _jcmd(jcmd, user, pid, "JFR.stop", f"name={name}", timeout=30)
            path = _jvm_path(pid, out)
        if not os.path.exists(path):
            notes.append(f"pid {pid}: the JVM wrote no recording file ({out})")
            continue
        r = _run([jfr, "print", "--stack-depth", str(fold.MAX_DEPTH), "--events", "jdk.ExecutionSample,jdk.NativeMethodSample", path], 180)
        _rm(path)
        if r.returncode != 0:
            notes.append(f"pid {pid}: jfr print failed: " + _last(r.stderr or r.stdout, ""))
            continue
        got, n = fold.parse_jfr_text(r.stdout or "")
        fold.merge(stacks, got)
        events += n
        done.append(pid)
    if not done:
        raise ProfError("no JFR recording could be read: " + "; ".join(notes)[:400])
    return {"stacks": stacks, "samples": events, "interval_ms": 10.0 if settings == "profile" else 20.0,
            "tool": "JDK Flight Recorder", "notes": notes, "pids": done}


def _java_dumps(t: dict, pids: List[int], seconds: float, stop, log) -> dict:
    tool = t["tool"]["path"]
    user = t.get("user") or ""
    is_jcmd = os.path.basename(tool).lower().startswith("jcmd")
    stacks: fold.Stacks = {}
    dumps = 0
    notes: List[str] = []
    done = set()
    end = time.time() + seconds
    started = time.time()
    while time.time() < end and not (stop and stop()):
        t0 = time.time()
        for pid in pids:
            r = _jcmd(tool, user, pid, "Thread.print", timeout=30) if is_jcmd else _run(_as_user([tool, str(pid)], user), 30)
            txt = r.stdout or ""
            if r.returncode != 0 or "Full thread dump" not in txt:
                err = _last((r.stderr or "") + txt)
                if not dumps:
                    raise ProfError("thread dump failed: " + err, _attach_hint((r.stderr or "") + txt, user))
                notes.append(f"pid {pid}: {err}")
                continue
            got, _n = fold.parse_thread_dump(txt)
            fold.merge(stacks, got)
            done.add(pid)
        dumps += 1
        time.sleep(max(0.0, 1.0 - (time.time() - t0)))
    took = max(0.001, time.time() - started)
    return {"stacks": stacks, "samples": fold.total(stacks), "interval_ms": round(1000.0 * took / max(1, dumps), 1),
            "tool": "thread dumps", "notes": notes + [f"{dumps} thread dumps; each active thread in a dump is one sample"], "pids": sorted(done)}


# -- Node.js ---------------------------------------------------------------------------------
def nodejs(t: dict, seconds: float, hz: int, stop, log) -> dict:
    pids = _alive(t["pids"])[:detect.MAX_PIDS]
    if not pids:
        raise ProfError("the process ended")
    stacks: fold.Stacks = {}
    notes: List[str] = []
    samples = 0
    interval = 0.0
    done = []
    # one process at a time: they would all open the same inspector port
    share = max(1.0, seconds / len(pids))
    for pid in pids:
        if stop and stop():
            break
        try:
            prof = nodecdp.profile(pid, share, interval_us=max(1000, int(1e6 / max(1, hz))), node_exe=t.get("exe") or None, stop=stop)
        except (nodecdp.InspectorError, OSError, ValueError) as e:
            notes.append(f"pid {pid}: " + _a(e)[:240])
            continue
        got, n, iv = fold.parse_cpuprofile(prof)
        fold.merge(stacks, got)
        samples += n
        interval = interval or iv
        done.append(pid)
    if not done:
        raise ProfError("the V8 inspector could not be used: " + "; ".join(notes)[:400],
                        "Node opens its inspector on SIGUSR1 unless it was started with --disable-sigusr1, and the port 9229 must be free.")
    if len(pids) > 1:
        notes.append(f"{len(done)} processes profiled one after the other, {share:.0f} s each")
    return {"stacks": stacks, "samples": samples, "interval_ms": interval or round(1000.0 / hz, 3), "tool": "V8 inspector", "notes": notes, "pids": done}


# -- PHP -------------------------------------------------------------------------------------
def php(t: dict, seconds: float, hz: int, stop, log) -> dict:
    tool = t["tool"]
    if not tool.get("ready"):
        raise ProfError("phpspy is not installed", tool.get("hint") or "")
    pids = _alive(t["pids"])[:detect.MAX_PIDS]
    if not pids:
        raise ProfError("the process ended")
    procs = []
    for pid in pids:
        out = _tmp(".phpspy")
        cmd = [tool["path"], "-p", str(pid), "-H", str(hz), "-i", str(int(seconds * 1000)), "-o", out]
        procs.append((pid, out, subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace", env=_env())))
    stacks: fold.Stacks = {}
    notes: List[str] = []
    traces = 0
    done = []
    end = time.time() + seconds + 15
    for pid, out, p in procs:
        while p.poll() is None:
            if (stop and stop()) or time.time() > end:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                break
            time.sleep(0.3)
        err = ""
        try:
            err = p.communicate(timeout=5)[1] or ""
        except (subprocess.TimeoutExpired, OSError, ValueError):
            pass
        try:
            with open(out, "r", errors="replace") as f:
                got, n = fold.parse_phpspy(f.read())
            fold.merge(stacks, got)
            traces += n
            done.append(pid)
            if not n and err.strip():
                notes.append(f"pid {pid}: " + _a(err.strip().splitlines()[-1])[:200])
        except OSError:
            notes.append(f"pid {pid}: " + _a(err.strip().splitlines()[-1] if err.strip() else "phpspy wrote no output")[:200])
        finally:
            _rm(out)
    if not done:
        raise ProfError("phpspy could not read the PHP process: " + "; ".join(notes)[:400],
                        "phpspy needs root (ptrace) and a PHP 7.0 - 8.x build it can read; in a container add SYS_PTRACE.")
    if not traces:
        notes.append("no PHP code was running while the profile was taken (idle workers are not sampled)")
    return {"stacks": stacks, "samples": traces, "interval_ms": round(1000.0 / hz, 3), "tool": "phpspy", "notes": notes, "pids": done}


# -- .NET ------------------------------------------------------------------------------------
def dotnet(t: dict, seconds: float, hz: int, stop, log) -> dict:
    pids = _alive(t["pids"])[:detect.MAX_PIDS]
    if not pids:
        raise ProfError("the process ended")
    stacks: fold.Stacks = {}
    notes: List[str] = []
    samples = 0
    done = []
    results: Dict[int, object] = {}

    def one(pid: int):
        try:
            results[pid] = dotnetipc.parse(dotnetipc.collect(pid, seconds, stop))
        except (dotnetipc.IpcError, ValueError, OSError) as e:
            results[pid] = e

    threads = [threading.Thread(target=one, args=(pid,), daemon=True) for pid in pids]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=seconds + 200)
    for pid in pids:
        r = results.get(pid)
        if r is None or isinstance(r, Exception):
            notes.append(f"pid {pid}: " + _a(r if r is not None else "no answer from the runtime")[:240])
            continue
        got, n, info = r
        fold.merge(stacks, got)
        samples += n
        done.append(pid)
        if info.get("unresolved"):
            notes.append(f"pid {pid}: {info['unresolved']} samples had only native frames and are not shown")
    if not done:
        raise ProfError("the .NET runtime could not be profiled: " + "; ".join(notes)[:400],
                        "The agent must run as root or as the application's user to reach the diagnostic socket in /tmp. "
                        ".NET Framework 4.x (classic CLR) has no EventPipe; only .NET Core 3.1 and .NET 5+ can be profiled.")
    return {"stacks": stacks, "samples": samples, "interval_ms": 1.0, "tool": "EventPipe", "notes": notes, "pids": done}


SAMPLERS = {"python": python, "java": java, "nodejs": nodejs, "php": php, "dotnet": dotnet}
# highest useful rate per tool: beyond it the tool costs more than it tells
MAX_HZ = {"python": 200, "java": 100, "nodejs": 1000, "php": 200, "dotnet": 100}
DEFAULT_HZ = {"python": 50, "java": 100, "nodejs": 100, "php": 50, "dotnet": 100}


def run(t: dict, seconds: float, hz: Optional[int] = None, stop: Optional[Callable[[], bool]] = None,
        log: Callable[[str], None] = lambda s: None) -> dict:
    lang = t["language"]
    fn = SAMPLERS.get(lang)
    if fn is None:
        raise ProfError(f"unknown language {lang}")
    rate = max(1, min(int(hz or DEFAULT_HZ[lang]), MAX_HZ[lang]))
    res = fn(t, float(seconds), rate, stop, log)
    res["stacks"], res["truncated"] = fold.cap(res["stacks"])
    res["notes"] = [_a(n) for n in res.get("notes") or []]
    return res
