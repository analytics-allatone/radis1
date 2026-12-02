"""Response actions answered on the endpoint (v9.1): kill a process, trace a process.

Console -> agent commands (registered in utils/commands.py):

  kill_process   args: agent_name (ignored here), ONE of
                       pid (+ create_time: only killed when it is still the same process),
                       process_name (every running instance, file name, any folder),
                       sha256 (every process whose executable has that hash),
                       path (every process started from that executable);
                       tree: also the children (deepest first); reason: for the reply only.
                 Windows: TerminateProcess through psutil, then verify it is gone.
                 Linux:   SIGTERM, SIGKILL after 3 s when it is still alive.
                 Refuses the agent's own process (and its parent service wrapper), PID 0/1/4
                 and the system-critical list software_block.py uses - those are reported
                 under `refused`, never touched.
                 Reply: {success, matched, killed: [{pid, name, user, path, sha256, runtime_s,
                         create_time, signal}], failed: [{pid, name, error}], refused: [...]}

  trace_process  args: pid (+ create_time) or process_name (first N instances);
                       seconds (0-60): sample once a second and return what connections
                       and files appeared / disappeared while watching.
                 Reply per instance: identity (pid, ppid, name, exe, sha256, cmdline, user,
                 create_time, status, cpu_percent, memory_rss_mb, threads), tree (parents up
                 to PID 1 / System, children recursively), connections (local, remote, state,
                 bytes when the OS gives them), open_files, modules (Windows loaded modules /
                 Linux shared objects from /proc/<pid>/maps), dns (names in the OS resolver
                 cache that answered the remote addresses), and `samples` deltas.

Everything here is best effort on a live system: a process may exit between the
listing and the inspection; such races are reported, never raised.
"""
from __future__ import annotations

import hashlib
import os
import sys
import time
from datetime import datetime, timezone
from typing import Callable, Optional

import psutil

from collectors import software_block as SB
from utils.commands import register

IS_WIN = sys.platform == "win32"
TERM_GRACE = 3.0                    # seconds between SIGTERM and SIGKILL (Linux) / terminate and report
MAX_TRACE_INSTANCES = 5
MAX_TRACE_SECONDS = 60
MAX_HASH_BYTES = 256 * 1024 * 1024
PROTECTED_PIDS = {0, 1, 4}          # kernel / init / Windows System

_hash_cache: dict[tuple, str] = {}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _iso(ts: Optional[float]) -> Optional[str]:
    if not ts:
        return None
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def own_pids() -> set:
    """This agent's process and its parents (the service wrapper / launcher): never killed."""
    pids = {os.getpid()}
    try:
        p = psutil.Process(os.getpid())
        for parent in p.parents():
            # the launcher chain (pyinstaller bootloader, service wrapper) is protected; the
            # chain stops at the first system process (services.exe, systemd, a shell …)
            if parent.pid in PROTECTED_PIDS or parent.pid <= 1:
                break
            try:
                if parent.name().lower() in SB.CRITICAL:
                    break
            except psutil.Error:
                break
            pids.add(parent.pid)
    except psutil.Error:
        pass
    return pids


def sha256_of(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    try:
        st = os.stat(path)
    except OSError:
        return None
    if st.st_size > MAX_HASH_BYTES:
        return None
    key = (path, st.st_size, int(st.st_mtime))
    if key in _hash_cache:
        return _hash_cache[key]
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError:
        return None
    _hash_cache[key] = h.hexdigest()
    if len(_hash_cache) > 512:
        _hash_cache.pop(next(iter(_hash_cache)))
    return _hash_cache[key]


def _safe(fn: Callable, default=None):
    try:
        return fn()
    except (psutil.Error, OSError, ValueError, RuntimeError):
        return default


def describe(p: psutil.Process) -> dict:
    """What the console shows for a process: identity + runtime."""
    with p.oneshot():
        exe = _safe(p.exe)
        ct = _safe(p.create_time)
        info = {
            "pid": p.pid, "ppid": _safe(p.ppid), "name": _safe(p.name), "path": exe,
            "cmdline": " ".join(_safe(p.cmdline, []) or []), "user": _safe(p.username),
            "create_time": ct, "started_at": _iso(ct),
            "runtime_s": round(time.time() - ct, 1) if ct else None,
            "status": _safe(p.status),
        }
    info["sha256"] = sha256_of(exe)
    return info


def _same(p: psutil.Process, create_time) -> bool:
    """The PID still belongs to the process the console looked at (create_time tolerance 1 s)."""
    if create_time in (None, "", 0):
        return True
    try:
        return abs(float(p.create_time()) - float(create_time)) < 1.0
    except (psutil.Error, TypeError, ValueError):
        return False


def _norm(p: Optional[str]) -> str:
    return (SB.norm_path(p) or "") if IS_WIN else (p or "")


def find_targets(args: dict) -> tuple[list, Optional[str]]:
    """Resolve the selector in `args` to live psutil.Process objects. (processes, error)."""
    pid = args.get("pid")
    name = (args.get("process_name") or "").strip()
    sha = (args.get("sha256") or "").strip().lower()
    path = (args.get("path") or "").strip()
    if pid not in (None, ""):
        try:
            p = psutil.Process(int(pid))
        except (psutil.NoSuchProcess, ValueError, TypeError):
            return [], f"no process with pid {pid}"
        if not _same(p, args.get("create_time")):
            return [], f"pid {pid} now belongs to another process (it was restarted or the pid was reused)"
        return [p], None          # without create_time the caller accepts the pid as it is now
    if not (name or sha or path):
        return [], "give pid, process_name, sha256 or path"
    out = []
    want_name = SB.base_name(name).lower() if name else ""
    want_path = _norm(path).lower() if path else ""
    for p in psutil.process_iter(["pid", "name", "exe"]):
        try:
            pn = (p.info.get("name") or "").lower()
            exe = p.info.get("exe") or ""
            if want_name and (pn == want_name or SB.base_name(exe).lower() == want_name):
                out.append(p); continue
            if want_path and exe and _norm(exe).lower() == want_path:
                out.append(p); continue
            if sha and exe and sha256_of(exe) == sha:
                out.append(p); continue
        except psutil.Error:
            continue
    if not out:
        what = name or path or sha[:12]
        return [], f"{what} is not running on this endpoint"
    return out, None


def refusal(p: psutil.Process, own: set) -> Optional[str]:
    if p.pid in PROTECTED_PIDS:
        return f"pid {p.pid} is the operating system"
    if p.pid in own:
        return "this is the RADIS-Agent itself"
    name, exe = _safe(p.name, ""), _safe(p.exe)
    if exe and SB.norm_path(exe) in SB.own_executables():
        return "this is the RADIS-Agent itself"
    reason = SB.critical_reason(name, exe)
    return reason


def _terminate(p: psutil.Process, info: dict) -> dict:
    """Terminate one process and verify. Returns the killed/failed record."""
    try:
        if IS_WIN:
            p.terminate()                        # TerminateProcess
            signal = "TerminateProcess"
        else:
            p.terminate()                        # SIGTERM
            signal = "SIGTERM"
        try:
            p.wait(TERM_GRACE)
        except psutil.TimeoutExpired:
            p.kill()                             # SIGKILL / TerminateProcess again
            signal = "SIGKILL" if not IS_WIN else "TerminateProcess (forced)"
            try:
                p.wait(TERM_GRACE)
            except psutil.TimeoutExpired:
                return {**info, "ok": False, "error": "still running after kill - protected or stuck in the kernel"}
    except psutil.NoSuchProcess:
        return {**info, "ok": True, "signal": "exited"}
    except psutil.AccessDenied:
        return {**info, "ok": False, "error": "access denied - the agent needs to run as administrator / root"}
    except psutil.Error as e:
        return {**info, "ok": False, "error": str(e)[:200]}
    return {**info, "ok": True, "signal": signal}


def kill_process(args: dict) -> dict:
    """Console command `kill_process` (see the module docstring)."""
    targets, err = find_targets(args or {})
    if err:
        return {"success": False, "error": err, "matched": 0, "killed": [], "failed": [], "refused": []}
    own = own_pids()
    tree = bool(args.get("tree"))
    plan = []                                   # (process, is_child)
    seen = set()
    for t in targets:
        kids = _safe(lambda: t.children(recursive=True), []) if tree else []
        for k in reversed(kids):                # deepest first
            if k.pid not in seen:
                seen.add(k.pid); plan.append((k, True))
        if t.pid not in seen:
            seen.add(t.pid); plan.append((t, False))
    killed, failed, refused = [], [], []
    for p, is_child in plan:
        info = describe(p)
        info["child"] = is_child
        why = refusal(p, own)
        if why:
            refused.append({**info, "reason": why})
            continue
        r = _terminate(p, info)
        (killed if r.pop("ok") else failed).append(r)
    return {"success": bool(killed) and not failed, "matched": len(plan), "killed": killed, "failed": failed,
            "refused": refused, "reason": args.get("reason"), "tree": tree, "at": _now_iso(),
            "error": (None if killed or failed else "nothing was killed: " + "; ".join(r["reason"] for r in refused))}


# ── trace ────────────────────────────────────────────────────────────────
def _conn_key(c) -> tuple:
    return (c.fd if hasattr(c, "fd") else None, c.type, c.laddr, c.raddr, c.status)


def _conn_json(c) -> dict:
    la = c.laddr if c.laddr else None
    ra = c.raddr if c.raddr else None
    return {"transport": "udp" if c.type == 2 else "tcp", "family": "ipv6" if c.family == 10 or c.family == 23 else "ipv4",
            "local_ip": la[0] if la else None, "local_port": la[1] if la else None,
            "remote_ip": ra[0] if ra else None, "remote_port": ra[1] if ra else None, "state": c.status}


def connections_of(p: psutil.Process) -> list[dict]:
    try:
        conns = p.net_connections(kind="inet") if hasattr(p, "net_connections") else p.connections(kind="inet")
    except psutil.Error:
        return []
    out = [_conn_json(c) for c in conns]
    _attach_bytes(p, out)
    return out


def _attach_bytes(p: psutil.Process, conns: list[dict]) -> None:
    """Per-connection byte counters only exist per socket on Linux (/proc/net/tcp has none);
    the process-wide io counters are attached once so the console can show a rate."""
    io = _safe(p.io_counters)
    if io is not None and conns:
        conns[0]["process_io"] = {"read_bytes": getattr(io, "read_bytes", None), "write_bytes": getattr(io, "write_bytes", None)}


def open_files_of(p: psutil.Process) -> list[dict]:
    try:
        return [{"path": f.path, "fd": getattr(f, "fd", None)} for f in p.open_files()]
    except psutil.Error:
        return []


def modules_of(p: psutil.Process) -> list[str]:
    """Loaded modules (Windows) / shared objects (Linux, from /proc/<pid>/maps)."""
    if not IS_WIN:
        try:
            with open(f"/proc/{p.pid}/maps", "r", encoding="utf-8", errors="replace") as f:
                libs = {ln.split(None, 5)[5].strip() for ln in f if ln.count(" ") >= 5 and "/" in ln}
            return sorted(x for x in libs if not x.startswith("[") and (".so" in x or x.endswith((".bin", ".dll"))))[:300]
        except OSError:
            return []
    try:
        return sorted({m.path for m in p.memory_maps(grouped=True) if m.path})[:300]
    except psutil.Error:
        return []


def dns_names_for(ips: set, reader: Callable = None) -> dict:
    """{remote ip: [names]} from the OS resolver cache (dns_cache.read_cache)."""
    if not ips:
        return {}
    try:
        from collectors import dns_cache
        entries, _src = (reader or dns_cache.read_cache)()
    except Exception:                                            # noqa: BLE001
        return {}
    if not entries:
        return {}
    out: dict[str, list] = {}
    for name, addrs in entries.items():
        for a in addrs:
            if a in ips:
                out.setdefault(a, []).append(name)
    return {k: sorted(v) for k, v in out.items()}


def tree_of(p: psutil.Process) -> dict:
    parents = []
    for par in _safe(p.parents, []) or []:
        parents.append(describe(par))
        if par.pid <= 1:
            break
    children = []
    for c in _safe(lambda: p.children(recursive=False), []) or []:
        node = describe(c)
        node["children"] = [describe(g) for g in (_safe(lambda: c.children(recursive=True), []) or [])][:50]
        children.append(node)
    return {"parents": parents, "children": children[:50]}


def snapshot(p: psutil.Process) -> dict:
    with p.oneshot():
        info = describe(p)
        info.update({"cpu_percent": _safe(lambda: p.cpu_percent(interval=0.1)),
                     "memory_rss_mb": round((_safe(p.memory_info).rss / 1048576.0), 1) if _safe(p.memory_info) else None,
                     "threads": _safe(p.num_threads), "cwd": _safe(p.cwd)})
    conns = connections_of(p)
    files = open_files_of(p)
    ips = {c["remote_ip"] for c in conns if c.get("remote_ip")}
    return {**info, "connections": conns, "open_files": files, "modules": modules_of(p),
            "dns": dns_names_for(ips), "tree": tree_of(p)}


def sample_deltas(p: psutil.Process, seconds: int) -> list[dict]:
    """Once a second for `seconds`: connections and files that appeared / disappeared."""
    out = []
    prev_c = {(c["local_port"], c["remote_ip"], c["remote_port"], c["state"]): c for c in connections_of(p)}
    prev_f = {f["path"] for f in open_files_of(p)}
    end = time.time() + seconds
    t = 0
    while time.time() < end:
        time.sleep(1.0)
        t += 1
        if not p.is_running() or _safe(p.status) in (psutil.STATUS_ZOMBIE, psutil.STATUS_DEAD, None):
            out.append({"t": t, "at": _now_iso(), "exited": True})
            break
        cur_c = {(c["local_port"], c["remote_ip"], c["remote_port"], c["state"]): c for c in connections_of(p)}
        cur_f = {f["path"] for f in open_files_of(p)}
        added_c = [cur_c[k] for k in cur_c.keys() - prev_c.keys()]
        gone_c = [prev_c[k] for k in prev_c.keys() - cur_c.keys()]
        added_f = sorted(cur_f - prev_f)
        gone_f = sorted(prev_f - cur_f)
        if added_c or gone_c or added_f or gone_f:
            out.append({"t": t, "at": _now_iso(), "connections_added": added_c, "connections_closed": gone_c,
                        "files_opened": added_f, "files_closed": gone_f,
                        "cpu_percent": _safe(lambda: p.cpu_percent(interval=None))})
        prev_c, prev_f = cur_c, cur_f
    return out


def trace_process(args: dict) -> dict:
    """Console command `trace_process` (see the module docstring)."""
    args = args or {}
    targets, err = find_targets(args)
    if err:
        return {"success": False, "error": err, "instances": []}
    try:
        seconds = max(0, min(MAX_TRACE_SECONDS, int(args.get("seconds") or 0)))
    except (TypeError, ValueError):
        seconds = 0
    instances = []
    for p in targets[:MAX_TRACE_INSTANCES]:
        try:
            snap = snapshot(p)
        except psutil.NoSuchProcess:
            instances.append({"pid": p.pid, "error": "exited before it could be inspected"})
            continue
        if seconds:
            snap["samples"] = sample_deltas(p, seconds)
            snap["sampled_seconds"] = seconds
        instances.append(snap)
    return {"success": True, "instances": instances, "truncated": len(targets) > MAX_TRACE_INSTANCES,
            "matched": len(targets), "os": "windows" if IS_WIN else "linux", "at": _now_iso()}


register("kill_process", kill_process)
register("trace_process", trace_process)
