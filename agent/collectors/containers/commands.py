"""Console -> agent container commands (v9.4), registered in utils/commands.py.

  container_list          args: none. Fresh inventory of every runtime: {runtimes, absent, containers, k8s}.
  container_inspect       args: container_id (full or a unique prefix of 6+ characters).
                          {container (normalised record), inspect: user, working dir, restart policy, caps,
                          env variable NAMES (never values), health, addresses ...}.
  container_processes     args: container_id. Processes of the container with HOST PIDs (what Kill and Trace
                          use): Linux reads /proc/<pid>/cgroup of every process (works for Docker, Podman and
                          CRI alike) and adds pid inside the container (NSpid); elsewhere the runtime's `top`.
  container_logs          args: container_id, tail (1-5000, default 200), since (epoch, ISO or 15m / 2h / 1d),
                          timestamps (default true), q (keep lines containing it, case-insensitive),
                          max_bytes (default 512 KB, at most 2 MB). Lines {ts, stream, text}: ANSI colours and
                          control characters removed, invalid UTF-8 replaced; `truncated` when capped.
  container_action        args: container_id, action stop|start|restart|kill|pause|unpause (Docker / Podman)
                          or stop|kill|remove (CRI: crictl stop / stop --timeout 0 / rm - the kubelet
                          recreates a pod's containers), timeout (stop / restart grace, 1-120 s, default 10).
                          Refuses the agent's own container. Reply: state before / after, note.
  container_kill_process  args: container_id, pid (host PID), create_time, tree, reason. Checks the PID is in
                          that container (/proc/<pid>/cgroup) and then runs response_actions.kill_process with
                          its usual safety checks (never the agent itself or a system-critical process).

Errors are ASCII, never raised.
"""
from __future__ import annotations

import os
import re
import sys
import time
from datetime import datetime, timezone
from typing import Optional

from collectors.containers import adapters as A
from collectors.containers import cgroups
from collectors.containers import collector as C
from utils.commands import register

IS_LINUX = sys.platform.startswith("linux")
MAX_TAIL = 5000
MAX_LOG_BYTES = 2 * 1024 * 1024
DEFAULT_LOG_BYTES = 512 * 1024
MAX_PROCS = 2000


def _fail(msg: str, **extra) -> dict:
    return {"success": False, "error": A._a(msg, 500), **extra}


def _adapters(refresh: bool = False) -> tuple[list, dict]:
    c = C.instance()
    if c is not None and c.adapters and not refresh:
        return list(c.adapters), dict(c.absent)
    return A.detect()


def _norm_id(cid) -> Optional[str]:
    s = str(cid or "").strip().lower()
    for p in ("docker://", "containerd://", "cri-o://", "podman://"):
        if s.startswith(p):
            s = s[len(p):]
    return s if re.fullmatch(r"[0-9a-f]{6,64}", s) else None


def find(cid, runtime: Optional[str] = None) -> tuple[Optional[object], Optional[dict], Optional[str]]:
    """(adapter, record, error) for a container id or unique prefix."""
    want = _norm_id(cid)
    if not want:
        return None, None, "container_id must be 6 to 64 hexadecimal characters"
    for attempt in (0, 1):
        ads, _absent = _adapters(refresh=attempt == 1)
        if not ads:
            return None, None, "no container runtime answers on this machine (Docker, Podman, containerd, CRI-O)"
        c = C.instance()
        pool = []
        if attempt == 0 and c is not None and c.records:
            pool = [(next((a for a in ads if a.runtime == r.get("runtime") and a.endpoint == r.get("endpoint")), None), r) for r in c.records]
        else:
            for ad in ads:
                try:
                    pool += [(ad, r) for r in ad.list(inspect=False)]
                except Exception:  # noqa: BLE001
                    continue
        hits = [(a, r) for a, r in pool if a is not None and (r.get("id") or "").startswith(want)
                and (not runtime or r.get("runtime") == runtime)]
        if len(hits) == 1:
            return hits[0][0], hits[0][1], None
        if len(hits) > 1:
            return None, None, f"{want} matches {len(hits)} containers - give more of the id"
    return None, None, f"no container {want[:12]} on this machine (removed?)"


def own_container() -> Optional[str]:
    if not IS_LINUX:
        return None
    return (cgroups.container_of_pid(os.getpid()) or {}).get("container_id")


# ── container_list / inspect ────────────────────────────────────────────────
def container_list(args: dict) -> dict:
    ads, absent = _adapters(refresh=True)
    c = C.instance()
    if c is not None and ads:
        c.detect()
        records, runtimes = c.collect()
        k8s = c.k8s_payload()
    else:
        tmp = C.ContainersCollector(lambda *_a, **_k: None, {}, detect_fn=lambda: (ads, absent))
        tmp.detect()
        records, runtimes = tmp.collect()
        k8s = tmp.k8s_payload()
    return {"success": True, "collected_at": datetime.now(timezone.utc).isoformat(), "runtimes": runtimes, "absent": absent,
            "containers": records, "k8s": k8s, "agent_container": own_container()}


def container_inspect(args: dict) -> dict:
    ad, rec, err = find(args.get("container_id"), args.get("runtime"))
    if err:
        return _fail(err)
    try:
        full, raw = ad.inspect(rec["id"])
    except Exception as e:  # noqa: BLE001
        return _fail(f"{ad.label} inspect failed: {e.detail() if isinstance(e, A.H.HttpError) else e}")
    for k in ("k8s",):
        if rec.get(k) and full.get(k):
            full[k] = {**full[k], **{kk: vv for kk, vv in rec[k].items() if vv is not None}}
    return {"success": True, "container": full, "inspect": raw, "runtime": ad.label}


# ── processes ────────────────────────────────────────────────────────────────
def _ns_pid(pid: int) -> Optional[int]:
    try:
        with open(f"{cgroups.PROC}/{pid}/status", encoding="ascii", errors="replace") as fh:
            for ln in fh:
                if ln.startswith("NSpid:"):
                    parts = ln.split()[1:]
                    return int(parts[-1]) if parts else None
    except (OSError, ValueError):
        return None
    return None


def _describe(pid: int) -> Optional[dict]:
    import psutil
    try:
        p = psutil.Process(pid)
        with p.oneshot():
            ct = p.create_time()
            mem = p.memory_info().rss
            row = {"pid": pid, "ppid": p.ppid(), "name": p.name(), "status": p.status(), "create_time": ct,
                   "started_at": datetime.fromtimestamp(ct, tz=timezone.utc).isoformat(),
                   "memory_rss_mb": round(mem / 1048576, 1), "threads": p.num_threads()}
            for k, fn in (("exe", p.exe), ("user", p.username)):
                try:
                    row[k] = fn() or None
                except (psutil.AccessDenied, OSError):
                    row[k] = None
            try:
                row["cmdline"] = " ".join(p.cmdline())[:1000]
            except (psutil.AccessDenied, OSError):
                row["cmdline"] = None
        row["ns_pid"] = _ns_pid(pid)
        return row
    except psutil.Error:
        return None


def container_processes(args: dict) -> dict:
    ad, rec, err = find(args.get("container_id"), args.get("runtime"))
    if err:
        return _fail(err)
    cid = rec["id"]
    if IS_LINUX:
        pids = cgroups.scan().get(cid, [])
        if pids:
            import psutil
            rows = [r for r in (_describe(p) for p in sorted(pids)[:MAX_PROCS]) if r]
            # CPU over a short sample, like the desktop process list
            procs = {}
            for r in rows:
                try:
                    procs[r["pid"]] = psutil.Process(r["pid"])
                    procs[r["pid"]].cpu_percent(None)
                except psutil.Error:
                    pass
            time.sleep(0.3)
            for r in rows:
                try:
                    r["cpu_percent"] = round(procs[r["pid"]].cpu_percent(None), 1) if r["pid"] in procs else None
                except psutil.Error:
                    r["cpu_percent"] = None
                r["main"] = r["pid"] == rec.get("pid")
            return {"success": True, "container_id": cid, "name": rec.get("name"), "runtime": rec.get("runtime"), "source": "cgroup",
                    "host_pids": True, "processes": rows, "truncated": len(pids) > MAX_PROCS}
        if rec.get("state") != "running":
            return {"success": True, "container_id": cid, "name": rec.get("name"), "runtime": rec.get("runtime"), "source": "cgroup",
                    "host_pids": True, "processes": [], "truncated": False, "note": f"the container is {rec.get('state')}"}
    try:
        rows = ad.top(cid)
    except Exception as e:  # noqa: BLE001
        return _fail(f"process list of {rec.get('name') or cid[:12]}: {e}")
    return {"success": True, "container_id": cid, "name": rec.get("name"), "runtime": rec.get("runtime"), "source": "runtime-top",
            "host_pids": ad.kind == "api" and not sys.platform == "win32", "processes": rows, "truncated": False}


# ── logs ─────────────────────────────────────────────────────────────────────
def container_logs(args: dict) -> dict:
    ad, rec, err = find(args.get("container_id"), args.get("runtime"))
    if err:
        return _fail(err)
    try:
        tail = max(1, min(MAX_TAIL, int(args.get("tail") or 200)))
        max_bytes = max(16384, min(MAX_LOG_BYTES, int(args.get("max_bytes") or DEFAULT_LOG_BYTES)))
        since = A.since_epoch(args.get("since"))
    except (TypeError, ValueError) as e:
        return _fail(str(e))
    ts = args.get("timestamps")
    ts = True if ts is None else bool(ts)
    try:
        lines, truncated = ad.logs(rec["id"], tail, since, ts, max_bytes)
    except Exception as e:  # noqa: BLE001
        return _fail(f"logs of {rec.get('name') or rec['id'][:12]}: {e.detail() if isinstance(e, A.H.HttpError) else e}")
    q = str(args.get("q") or "").strip().lower()
    matched = None
    if q:
        lines = [ln for ln in lines if q in ln["text"].lower()]
        matched = len(lines)
    return {"success": True, "container_id": rec["id"], "name": rec.get("name"), "runtime": rec.get("runtime"),
            "tail": tail, "since": since, "lines": lines, "truncated": truncated, "matched": matched,
            "collected_at": datetime.now(timezone.utc).isoformat()}


# ── actions ──────────────────────────────────────────────────────────────────
def container_action(args: dict) -> dict:
    action = str(args.get("action") or "").strip().lower()
    ad, rec, err = find(args.get("container_id"), args.get("runtime"))
    if err:
        return _fail(err, action=action)
    if rec["id"] == own_container():
        return _fail("this is the RADIS-Agent's own container - it is not stopped from the console", action=action)
    if action not in (rec.get("actions") or []):
        return _fail(f"{action or '(none)'} is not possible for a {rec.get('runtime')} container in state {rec.get('state')} "
                     f"(possible: {', '.join(rec.get('actions') or []) or 'none'})", action=action)
    try:
        timeout = max(1, min(120, int(args.get("timeout") or 10)))
    except (TypeError, ValueError):
        timeout = 10
    before = rec.get("state")
    try:
        res = ad.action(rec["id"], action, timeout)
    except Exception as e:  # noqa: BLE001
        return _fail(f"{action} {rec.get('name') or rec['id'][:12]}: {e}", action=action, container_id=rec["id"], before=before)
    after = None
    if action != "remove":
        try:
            after = (ad.inspect(rec["id"])[0] or {}).get("state")
        except Exception:  # noqa: BLE001
            after = None
    else:
        after = "removed"
    c = C.instance()
    if c is not None:
        try:
            c.inventory_cycle()            # the server sees the new state at once
        except Exception:  # noqa: BLE001
            pass
    note = res.get("note")
    if rec.get("k8s") and ad.kind == "api":
        note = A.KUBELET_NOTE
    return {"success": True, "action": action, "container_id": rec["id"], "name": rec.get("name"), "runtime": rec.get("runtime"),
            "before": before, "after": after, "changed": res.get("changed", True), "note": note}


def container_kill_process(args: dict) -> dict:
    if not IS_LINUX:
        return _fail("killing a process inside a container needs a Linux host (Docker Desktop on Windows runs containers in a VM)")
    want = _norm_id(args.get("container_id"))
    if not want:
        return _fail("container_id must be 6 to 64 hexadecimal characters")
    try:
        pid = int(args.get("pid"))
    except (TypeError, ValueError):
        return _fail("give the host pid of the process")
    info = cgroups.container_of_pid(pid)
    if not info:
        return _fail(f"pid {pid} is not running in a container (it exited, or the pid was reused)", matched=0, killed=[], failed=[], refused=[])
    if not info["container_id"].startswith(want):
        return _fail(f"pid {pid} belongs to container {info['container_id'][:12]}, not {want[:12]} - refresh the process list",
                     matched=0, killed=[], failed=[], refused=[])
    if info["container_id"] == own_container():
        return _fail("this is the RADIS-Agent's own container", matched=0, killed=[], failed=[], refused=[])
    from collectors import response_actions
    res = response_actions.kill_process({"pid": pid, "create_time": args.get("create_time"), "tree": bool(args.get("tree")),
                                         "reason": args.get("reason")})
    res["container_id"] = info["container_id"]
    return res


register("container_list", container_list)
register("container_inspect", container_inspect)
register("container_processes", container_processes)
register("container_logs", container_logs)
register("container_action", container_action)
register("container_kill_process", container_kill_process)
