"""Attribute process and network events to containers (v9.4).

output/writer.py calls `annotate(event)` for every event before it is queued. For a `process` or
`network` event with a `process_pid` it looks up the container of that PID (/proc/<pid>/cgroup ->
container id, cached for TTL seconds) and adds

    container_id, container_name, container_runtime, k8s_namespace, k8s_pod, k8s_container

so the server stores them with the event and the console can show a container's processes,
connections and flows. Names come from the last inventory (`set_known`); a container that started
after it still gets its id. Off (a no-op) until the containers collector found a runtime on this
Linux machine; never raises.
"""
from __future__ import annotations

import sys
import threading
import time
from typing import Optional

from collectors.containers import cgroups

IS_LINUX = sys.platform.startswith("linux")
TTL = 60.0
MAX_CACHE = 20000

ENABLED = False
KNOWN: dict[str, dict] = {}                  # full container id -> {name, runtime, k8s_*}
_CACHE: dict[int, tuple[float, Optional[dict]]] = {}
_LOCK = threading.Lock()


def enable(on: bool = True) -> None:
    global ENABLED
    ENABLED = bool(on) and IS_LINUX


def set_known(records: list[dict]) -> None:
    """Names / Kubernetes identity of the containers from the last inventory."""
    known = {}
    for r in records:
        cid = r.get("id")
        if not cid:
            continue
        k = r.get("k8s") or {}
        known[cid] = {"container_name": r.get("name"), "container_runtime": r.get("runtime"),
                      "k8s_namespace": k.get("namespace"), "k8s_pod": k.get("pod"), "k8s_container": k.get("container")}
    global KNOWN
    KNOWN = known


def lookup(pid, fresh: bool = False, now: Optional[float] = None) -> Optional[dict]:
    """{container_id, container_name, ...} for a host PID, or None (not in a container / unknown)."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return None
    if pid <= 0:
        return None
    now = time.monotonic() if now is None else now
    hit = _CACHE.get(pid)
    if hit and not fresh and now - hit[0] < TTL:
        info = hit[1]
    else:
        parsed = cgroups.container_of_pid(pid)
        if parsed is None and hit and not fresh:
            info = hit[1]                    # process gone (a stop event): keep what we knew
        else:
            info = {"container_id": parsed["container_id"], "runtime_hint": parsed.get("runtime")} if parsed else None
        with _LOCK:
            if len(_CACHE) >= MAX_CACHE:
                for k in [k for k, v in _CACHE.items() if now - v[0] >= TTL][:MAX_CACHE // 2] or list(_CACHE)[:MAX_CACHE // 4]:
                    _CACHE.pop(k, None)
            _CACHE[pid] = (now, info)
    if not info:
        return None
    cid = info["container_id"]
    meta = KNOWN.get(cid) or {}
    out = {"container_id": cid, "container_name": meta.get("container_name"),
           "container_runtime": meta.get("container_runtime") or info.get("runtime_hint"),
           "k8s_namespace": meta.get("k8s_namespace"), "k8s_pod": meta.get("k8s_pod"), "k8s_container": meta.get("k8s_container")}
    return out


def annotate(event: dict) -> dict:
    """Adds the container fields to a process / network event in place (returns it)."""
    if not ENABLED or not isinstance(event, dict):
        return event
    try:
        if event.get("category") not in ("process", "network") or event.get("container_id"):
            return event
        pid = event.get("process_pid")
        if not pid:
            return event
        info = lookup(pid, fresh=(event.get("category") == "process" and event.get("action") == "start"))
        if info:
            for k, v in info.items():
                if v is not None:
                    event[k] = v
    except Exception:  # noqa: BLE001 - attribution must never lose an event
        pass
    return event


def reset() -> None:
    """Tests: forget everything."""
    global KNOWN
    _CACHE.clear()
    KNOWN = {}
    enable(False)
