"""One container record for every runtime (v9.4).

Every adapter (Docker Engine API, Podman API / CLI, CRI through crictl) turns its own answer into
this shape, which is what the agent sends (`container_inventory`) and the console shows:

    runtime            docker | podman | containerd | cri-o
    id                 full 64-hex id;  short = first 12
    name               container name (Docker "/web" -> "web"; CRI metadata.name)
    image              image reference as given (nginx:1.27, registry/app@sha256:...)
    image_id           image id (sha256:...) when the runtime reports it
    image_digest       repo digest (sha256:...) when known
    state              created | running | paused | restarting | exited | dead | unknown
    status_text        the runtime's human status ("Up 3 minutes"), when it has one
    created / started_at / finished_at   ISO-8601 UTC
    exit_code, oom_killed, reason        last exit (CRI reason "OOMKilled", "Error", "Completed")
    restart_count      Docker/Podman RestartCount; CRI: annotation io.kubernetes.container.restartCount,
                       else metadata.attempt
    privileged         HostConfig.Privileged / CRI security_context.privileged
    labels             at most 64 labels, values cut at 256 characters
    ports              [{ip, container_port, host_port, protocol}]
    mounts             [{source, destination, rw}] - paths only, never contents
    pid                host PID of the main process (0 / None when not running)
    ips                the container's own addresses (Docker / Podman networks, the pod IP in Kubernetes)
    k8s                {namespace, pod, container, pod_uid} from the io.kubernetes.* labels
    actions            what this runtime can do to the container from the console

Environment variables are never part of the record (they often hold secrets).
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional

_RFC3339 = re.compile(r"^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)?$")

K8S_POD = "io.kubernetes.pod.name"
K8S_NS = "io.kubernetes.pod.namespace"
K8S_CONTAINER = "io.kubernetes.container.name"
K8S_UID = "io.kubernetes.pod.uid"
K8S_RESTARTS = "io.kubernetes.container.restartCount"
MAX_LABELS = 64
MAX_LABEL_VALUE = 256

STATES = ("created", "running", "paused", "restarting", "removing", "exited", "dead", "unknown")
API_ACTIONS = ["stop", "start", "restart", "kill", "pause", "unpause"]
CRI_ACTIONS = ["stop", "kill", "remove"]


def iso(v) -> Optional[str]:
    """ISO-8601 UTC from epoch seconds / nanoseconds / an RFC 3339 string; None for zero values."""
    if v in (None, "", 0, "0"):
        return None
    if isinstance(v, str):
        s = v.strip()
        if s.isdigit():
            v = int(s)
        else:
            if s.startswith("0001-01-01"):
                return None
            # Docker / Podman give nanosecond precision ("2026-11-07T10:00:00.123456789Z", "...+05:30")
            m = _RFC3339.match(s)
            if not m:
                return None
            frac = (m.group(2) or "")[:7]
            tz = m.group(3) or "+00:00"
            try:
                dt = datetime.fromisoformat(m.group(1) + frac + ("+00:00" if tz == "Z" else tz))
            except ValueError:
                return None
            return dt.astimezone(timezone.utc).isoformat()
    try:
        n = float(v)
    except (TypeError, ValueError):
        return None
    if n <= 0:
        return None
    if n > 1e17:          # nanoseconds (CRI)
        n /= 1e9
    elif n > 1e14:        # microseconds
        n /= 1e6
    elif n > 1e11:        # milliseconds
        n /= 1e3
    try:
        return datetime.fromtimestamp(n, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def clean_labels(labels: Optional[dict]) -> dict:
    out = {}
    for k in sorted((labels or {}).keys())[:MAX_LABELS]:
        v = labels.get(k)
        out[str(k)[:200]] = (str(v) if v is not None else "")[:MAX_LABEL_VALUE]
    return out


def k8s_of(labels: Optional[dict], annotations: Optional[dict] = None) -> Optional[dict]:
    lb = dict(annotations or {})
    lb.update(labels or {})
    if not (lb.get(K8S_POD) or lb.get(K8S_NS)):
        return None
    return {"namespace": lb.get(K8S_NS), "pod": lb.get(K8S_POD), "container": lb.get(K8S_CONTAINER),
            "pod_uid": lb.get(K8S_UID)}


def norm_state(s) -> str:
    v = str(s or "").strip().lower()
    if v.startswith("container_"):
        v = v[len("container_"):]
    if v in ("up",):
        return "running"
    if v in ("stopped", "configured", "initialized"):
        return "exited" if v == "stopped" else "created"
    return v if v in STATES else ("unknown" if not v else v)


def short(cid: Optional[str]) -> str:
    return (cid or "")[:12]


def digest_of(image: Optional[str], repo_digests=None, image_ref: Optional[str] = None) -> Optional[str]:
    for cand in list(repo_digests or []) + [image_ref or "", image or ""]:
        if cand and "@sha256:" in cand:
            return cand.split("@", 1)[1]
        if cand and cand.startswith("sha256:") and cand is image_ref:
            return cand
    return None


def record(**kw) -> dict:
    """A record with every key present (None when unknown)."""
    base = {"runtime": None, "endpoint": None, "id": None, "name": None, "image": None, "image_id": None, "image_digest": None,
            "state": "unknown", "status_text": None, "created": None, "started_at": None, "finished_at": None,
            "exit_code": None, "oom_killed": None, "reason": None, "restart_count": None, "privileged": None,
            "labels": {}, "ports": [], "mounts": [], "pid": None, "k8s": None, "actions": [], "command": None,
            "networks": [], "network_mode": None, "ips": []}
    base.update({k: v for k, v in kw.items() if k in base})
    return base
