"""Pure helpers: Kubernetes quantities, the per-kind summary the console shows, pod status like `kubectl get pods`,
workload resolution and the posture findings (Security tab + K8S-PRIVILEGED-POD / K8S-HOSTPATH-MOUNT /
K8S-CLUSTER-ADMIN-BINDING). No I/O here — tested in tests/test_k8s_unit.py.

Field names follow the Kubernetes API reference (core/v1 Pod, Node, Service, Event; apps/v1; batch/v1;
networking.k8s.io/v1; discovery.k8s.io/v1 EndpointSlice; autoscaling/v2; rbac.authorization.k8s.io/v1).
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Optional

# ── quantities (https://kubernetes.io/docs/reference/kubernetes-api/common-definitions/quantity/) ─────────────
_BIN = {"Ki": 1024, "Mi": 1024 ** 2, "Gi": 1024 ** 3, "Ti": 1024 ** 4, "Pi": 1024 ** 5, "Ei": 1024 ** 6}
_DEC = {"n": 1e-9, "u": 1e-6, "m": 1e-3, "": 1.0, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15, "E": 1e18}
_QRX = re.compile(r"^([+-]?[0-9.]+(?:[eE][+-]?[0-9]+)?)([a-zA-Z]{0,2})$")


def quantity(q: Any) -> Optional[float]:
    """'250m' → 0.25, '1' → 1.0, '123456n' → 0.000123456, '128Mi' → 134217728, '1G' → 1e9; None when unparsable."""
    if q is None:
        return None
    if isinstance(q, (int, float)):
        return float(q)
    m = _QRX.match(str(q).strip())
    if not m:
        return None
    num, suf = m.groups()
    try:
        v = float(num)
    except ValueError:
        return None
    if suf in _BIN:
        return v * _BIN[suf]
    if suf in _DEC:
        return v * _DEC[suf]
    return None


def ts(v: Any) -> Optional[datetime]:
    """RFC 3339 (with or without fractional seconds / Z) → aware datetime."""
    if not v:
        return None
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    s = str(v).strip().replace("Z", "+00:00")
    m = re.match(r"^(.*T\d\d:\d\d:\d\d)(\.\d+)?(.*)$", s)
    if m:     # Python < 3.11 cannot parse 9-digit fractions
        frac = (m.group(2) or "")[:7]
        s = m.group(1) + frac + (m.group(3) or "")
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def iso(d: Optional[datetime]) -> Optional[str]:
    return d.isoformat() if d else None


# ── kinds ─────────────────────────────────────────────────────────────────────
# (kind, list path, namespaced, readable name) — paths from the API reference; listed cluster-wide
KINDS: list[tuple[str, str, bool, str]] = [
    ("Node", "/api/v1/nodes", False, "nodes"),
    ("Namespace", "/api/v1/namespaces", False, "namespaces"),
    ("Pod", "/api/v1/pods", True, "pods"),
    ("Service", "/api/v1/services", True, "services"),
    ("EndpointSlice", "/apis/discovery.k8s.io/v1/endpointslices", True, "endpointslices"),
    ("Deployment", "/apis/apps/v1/deployments", True, "deployments"),
    ("ReplicaSet", "/apis/apps/v1/replicasets", True, "replicasets"),
    ("StatefulSet", "/apis/apps/v1/statefulsets", True, "statefulsets"),
    ("DaemonSet", "/apis/apps/v1/daemonsets", True, "daemonsets"),
    ("Job", "/apis/batch/v1/jobs", True, "jobs"),
    ("CronJob", "/apis/batch/v1/cronjobs", True, "cronjobs"),
    ("Ingress", "/apis/networking.k8s.io/v1/ingresses", True, "ingresses"),
    ("NetworkPolicy", "/apis/networking.k8s.io/v1/networkpolicies", True, "networkpolicies"),
    ("HorizontalPodAutoscaler", "/apis/autoscaling/v2/horizontalpodautoscalers", True, "horizontalpodautoscalers"),
    ("PersistentVolumeClaim", "/api/v1/persistentvolumeclaims", True, "persistentvolumeclaims"),
    ("PersistentVolume", "/api/v1/persistentvolumes", False, "persistentvolumes"),
    ("ClusterRoleBinding", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", False, "clusterrolebindings"),
]
KIND_PATH = {k: p for k, p, _, _ in KINDS}
NAMESPACED = {k for k, _, n, _ in KINDS if n}
WORKLOAD_KINDS = ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob")

# metric name → (label, unit)
METRICS = {
    "cpu_cores": ("CPU", "cores"), "memory_bytes": ("Memory (working set)", "bytes"),
    "cpu_percent": ("CPU of allocatable", "%"), "memory_percent": ("Memory of allocatable", "%"),
    "pods_running": ("Pods running", ""), "pods_pending": ("Pods pending", ""), "pods_failed": ("Pods failed", ""),
    "pods_succeeded": ("Pods succeeded", ""), "pods_crashloop": ("Pods crash-looping", ""), "restarts": ("Container restarts (total)", ""),
    "nodes_ready": ("Nodes ready", ""), "nodes_total": ("Nodes", ""),
}

SECRETISH = re.compile(r"(pass(word)?|passwd|secret|token|api[_-]?key|private[_-]?key|credential|pwd|auth)", re.I)


def owner_of(meta: dict) -> tuple[Optional[str], Optional[str]]:
    for o in meta.get("ownerReferences") or []:
        if o.get("controller", True):
            return o.get("kind"), o.get("name")
    return None, None


def _images(pod_spec: dict) -> list[str]:
    return [c.get("image") for c in (pod_spec.get("containers") or []) if c.get("image")]


def _resources(c: dict) -> dict:
    r = c.get("resources") or {}
    out = {}
    for k in ("requests", "limits"):
        v = r.get(k) or {}
        out[k] = {"cpu": quantity(v.get("cpu")), "memory": quantity(v.get("memory"))}
    return out


def _cond(conds: list, typ: str) -> dict:
    for c in conds or []:
        if c.get("type") == typ:
            return c
    return {}


def _state(st: dict) -> tuple[str, Optional[str], dict]:
    """ContainerState → (running | waiting | terminated | unknown, reason, detail)."""
    st = st or {}
    if "running" in st:
        return "running", None, {"started_at": (st["running"] or {}).get("startedAt")}
    if "waiting" in st:
        w = st["waiting"] or {}
        return "waiting", w.get("reason"), {"message": (w.get("message") or "")[:300]}
    if "terminated" in st:
        t = st["terminated"] or {}
        return "terminated", t.get("reason"), {"exit_code": t.get("exitCode"), "finished_at": t.get("finishedAt"), "started_at": t.get("startedAt"),
                                               "message": (t.get("message") or "")[:300]}
    return "unknown", None, {}


def pod_status(obj: dict) -> str:
    """The STATUS column of `kubectl get pods`: Terminating, Init:<reason>, the waiting / terminated reason of a
    container (CrashLoopBackOff, ImagePullBackOff, OOMKilled, Error, Completed), else the phase."""
    meta, st = obj.get("metadata") or {}, obj.get("status") or {}
    if meta.get("deletionTimestamp"):
        return "Terminating"
    reason = st.get("reason")          # Evicted, NodeLost …
    for c in st.get("initContainerStatuses") or []:
        s, r, d = _state(c.get("state"))
        if s == "terminated" and d.get("exit_code") == 0:
            continue
        if s == "waiting" and r and r != "PodInitializing":
            return f"Init:{r}"
        if s == "terminated":
            return f"Init:{r or 'Error'}"
        if s in ("running", "waiting"):
            return "Init:Running" if s == "running" else "PodInitializing"
    ready_running = False
    for c in st.get("containerStatuses") or []:
        s, r, _ = _state(c.get("state"))
        if s == "waiting" and r:
            reason = r
        elif s == "terminated" and r:
            reason = r
        elif s == "running":
            ready_running = True
    if reason and not (ready_running and reason == "Completed"):
        return reason
    return st.get("phase") or "Unknown"


def summarize(kind: str, obj: dict) -> dict:
    """The compact spec / status the console and the rules need. Never includes Secret data, env values or the
    last-applied annotation."""
    spec, st, meta = obj.get("spec") or {}, obj.get("status") or {}, obj.get("metadata") or {}
    if kind == "Node":
        ready = _cond(st.get("conditions"), "Ready")
        info = st.get("nodeInfo") or {}
        addrs = {a.get("type"): a.get("address") for a in st.get("addresses") or []}
        roles = sorted(k.split("/", 1)[1] for k in (meta.get("labels") or {}) if k.startswith("node-role.kubernetes.io/") and "/" in k) or ["worker"]
        cap, alloc = st.get("capacity") or {}, st.get("allocatable") or {}
        problems = [c.get("type") for c in st.get("conditions") or [] if c.get("type") != "Ready" and c.get("status") == "True"]
        return {"ready": ready.get("status") == "True", "ready_status": ready.get("status") or "Unknown", "ready_since": ready.get("lastTransitionTime"),
                "ready_reason": ready.get("reason"), "unschedulable": bool(spec.get("unschedulable")), "roles": roles,
                "kubelet": info.get("kubeletVersion"), "os_image": info.get("osImage"), "kernel": info.get("kernelVersion"), "runtime": info.get("containerRuntimeVersion"),
                "arch": info.get("architecture"), "internal_ip": addrs.get("InternalIP"), "external_ip": addrs.get("ExternalIP"), "hostname": addrs.get("Hostname"),
                "cpu_capacity": quantity(cap.get("cpu")), "memory_capacity": quantity(cap.get("memory")), "pods_capacity": quantity(cap.get("pods")),
                "cpu_allocatable": quantity(alloc.get("cpu")), "memory_allocatable": quantity(alloc.get("memory")), "pods_allocatable": quantity(alloc.get("pods")),
                "taints": [f"{t.get('key')}{'=' + t['value'] if t.get('value') else ''}:{t.get('effect')}" for t in spec.get("taints") or []],
                "pressure": problems, "provider_id": spec.get("providerID")}
    if kind == "Namespace":
        return {"phase": st.get("phase")}
    if kind == "Pod":
        containers = []
        statuses = {c.get("name"): c for c in st.get("containerStatuses") or []}
        restarts = 0
        priv = False
        for c in spec.get("containers") or []:
            cs = statuses.get(c.get("name")) or {}
            s, r, d = _state(cs.get("state"))
            ls, lr, ld = _state(cs.get("lastState"))
            sc = c.get("securityContext") or {}
            p = bool(sc.get("privileged"))
            priv = priv or p
            restarts += int(cs.get("restartCount") or 0)
            containers.append({"name": c.get("name"), "image": c.get("image"), "image_id": cs.get("imageID"), "ready": bool(cs.get("ready")),
                               "restarts": int(cs.get("restartCount") or 0), "state": s, "reason": r, "detail": d,
                               "last_state": ls if cs.get("lastState") else None, "last_reason": lr, "last_exit_code": ld.get("exit_code"),
                               "last_finished": ld.get("finished_at"), "resources": _resources(c), "privileged": p,
                               "run_as_non_root": sc.get("runAsNonRoot", (spec.get("securityContext") or {}).get("runAsNonRoot")),
                               "run_as_user": sc.get("runAsUser", (spec.get("securityContext") or {}).get("runAsUser")),
                               "allow_privilege_escalation": sc.get("allowPrivilegeEscalation"),
                               "added_caps": ((sc.get("capabilities") or {}).get("add") or []),
                               "ports": [{"port": pt.get("containerPort"), "protocol": pt.get("protocol") or "TCP", "name": pt.get("name")} for pt in c.get("ports") or []]})
        init = [{"name": c.get("name"), "image": c.get("image")} for c in spec.get("initContainers") or []]
        hostpaths = [{"volume": v.get("name"), "path": (v.get("hostPath") or {}).get("path")} for v in spec.get("volumes") or [] if v.get("hostPath")]
        ok, on = owner_of(meta)
        return {"phase": st.get("phase"), "status": pod_status(obj), "node": spec.get("nodeName"), "pod_ip": st.get("podIP"),
                "pod_ips": [p.get("ip") for p in st.get("podIPs") or [] if p.get("ip")], "host_ip": st.get("hostIP"), "qos": st.get("qosClass"),
                "start_time": st.get("startTime"), "host_network": bool(spec.get("hostNetwork")), "host_pid": bool(spec.get("hostPID")),
                "host_ipc": bool(spec.get("hostIPC")), "service_account": spec.get("serviceAccountName"), "containers": containers, "init_containers": init,
                "restarts": restarts, "privileged": priv, "hostpaths": hostpaths, "ready": f"{sum(1 for c in containers if c['ready'])}/{len(containers)}",
                "terminating": bool(meta.get("deletionTimestamp")), "reason": st.get("reason"), "owner": {"kind": ok, "name": on},
                "conditions": {c.get("type"): c.get("status") for c in st.get("conditions") or []}}
    if kind == "Service":
        lb = [i.get("ip") or i.get("hostname") for i in ((st.get("loadBalancer") or {}).get("ingress") or [])]
        return {"type": spec.get("type") or "ClusterIP", "cluster_ip": spec.get("clusterIP"), "cluster_ips": spec.get("clusterIPs") or [],
                "external_ips": (spec.get("externalIPs") or []) + [x for x in lb if x], "external_name": spec.get("externalName"),
                "ports": [{"port": p.get("port"), "target": p.get("targetPort"), "node_port": p.get("nodePort"), "protocol": p.get("protocol") or "TCP", "name": p.get("name")}
                          for p in spec.get("ports") or []], "selector": spec.get("selector") or {}}
    if kind == "EndpointSlice":
        eps = []
        for e in obj.get("endpoints") or []:
            ref = e.get("targetRef") or {}
            eps.append({"ips": e.get("addresses") or [], "ready": (e.get("conditions") or {}).get("ready") is not False,
                        "pod": ref.get("name") if ref.get("kind") == "Pod" else None, "node": e.get("nodeName")})
        return {"service": (meta.get("labels") or {}).get("kubernetes.io/service-name"), "address_type": obj.get("addressType"), "endpoints": eps,
                "ports": [{"port": p.get("port"), "protocol": p.get("protocol") or "TCP", "name": p.get("name")} for p in obj.get("ports") or []]}
    if kind in ("Deployment", "StatefulSet", "ReplicaSet"):
        tpl = ((spec.get("template") or {}).get("spec")) or {}
        desired = spec.get("replicas", 1)
        out = {"desired": desired, "ready": st.get("readyReplicas") or 0, "available": st.get("availableReplicas") or 0,
               "updated": st.get("updatedReplicas") or 0, "current": st.get("currentReplicas") or st.get("replicas") or 0,
               "unavailable": st.get("unavailableReplicas") or 0, "images": _images(tpl), "selector": (spec.get("selector") or {}).get("matchLabels") or {},
               "paused": bool(spec.get("paused")), "observed_generation": st.get("observedGeneration"), "generation": meta.get("generation"),
               "restarted_at": ((((spec.get("template") or {}).get("metadata") or {}).get("annotations")) or {}).get("kubectl.kubernetes.io/restartedAt")}
        if kind == "Deployment":
            av = _cond(st.get("conditions"), "Available")
            pr = _cond(st.get("conditions"), "Progressing")
            out.update({"strategy": (spec.get("strategy") or {}).get("type"), "available_status": av.get("status"), "available_since": av.get("lastTransitionTime"),
                        "available_reason": av.get("reason"), "progressing_reason": pr.get("reason"), "progressing_message": (pr.get("message") or "")[:300]})
        if kind == "StatefulSet":
            out["service_name"] = spec.get("serviceName")
        return out
    if kind == "DaemonSet":
        tpl = ((spec.get("template") or {}).get("spec")) or {}
        return {"desired": st.get("desiredNumberScheduled") or 0, "current": st.get("currentNumberScheduled") or 0, "ready": st.get("numberReady") or 0,
                "available": st.get("numberAvailable") or 0, "unavailable": st.get("numberUnavailable") or 0, "misscheduled": st.get("numberMisscheduled") or 0,
                "updated": st.get("updatedNumberScheduled") or 0, "images": _images(tpl), "selector": (spec.get("selector") or {}).get("matchLabels") or {}}
    if kind == "Job":
        tpl = ((spec.get("template") or {}).get("spec")) or {}
        cond = next((c.get("type") for c in st.get("conditions") or [] if c.get("status") == "True" and c.get("type") in ("Complete", "Failed")), None)
        return {"completions": spec.get("completions"), "parallelism": spec.get("parallelism"), "succeeded": st.get("succeeded") or 0, "failed": st.get("failed") or 0,
                "active": st.get("active") or 0, "start_time": st.get("startTime"), "completion_time": st.get("completionTime"), "images": _images(tpl), "result": cond}
    if kind == "CronJob":
        tpl = ((((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec")) or {}
        return {"schedule": spec.get("schedule"), "suspend": bool(spec.get("suspend")), "last_schedule": st.get("lastScheduleTime"),
                "last_success": st.get("lastSuccessfulTime"), "active": len(st.get("active") or []), "images": _images(tpl)}
    if kind == "Ingress":
        rules = []
        for r in spec.get("rules") or []:
            paths = []
            for p in ((r.get("http") or {}).get("paths") or []):
                svc = ((p.get("backend") or {}).get("service")) or {}
                port = svc.get("port") or {}
                paths.append({"path": p.get("path") or "/", "service": svc.get("name"), "port": port.get("number") or port.get("name")})
            rules.append({"host": r.get("host") or "*", "paths": paths})
        dflt = ((spec.get("defaultBackend") or {}).get("service")) or {}
        lb = [i.get("ip") or i.get("hostname") for i in (((st.get("loadBalancer") or {}).get("ingress")) or [])]
        return {"class": spec.get("ingressClassName"), "rules": rules, "default_service": dflt.get("name"),
                "tls_hosts": sorted({h for t in spec.get("tls") or [] for h in t.get("hosts") or []}), "addresses": [x for x in lb if x]}
    if kind == "NetworkPolicy":
        return {"pod_selector": (spec.get("podSelector") or {}).get("matchLabels") or {}, "policy_types": spec.get("policyTypes") or [],
                "ingress_rules": len(spec.get("ingress") or []), "egress_rules": len(spec.get("egress") or [])}
    if kind == "HorizontalPodAutoscaler":
        ref = spec.get("scaleTargetRef") or {}
        return {"target": f"{ref.get('kind')}/{ref.get('name')}", "target_kind": ref.get("kind"), "target_name": ref.get("name"), "min": spec.get("minReplicas", 1),
                "max": spec.get("maxReplicas"), "current": st.get("currentReplicas"), "desired": st.get("desiredReplicas"),
                "metrics": [m.get("type") for m in spec.get("metrics") or []]}
    if kind == "PersistentVolumeClaim":
        return {"phase": st.get("phase"), "storage_class": spec.get("storageClassName"), "volume": spec.get("volumeName"),
                "capacity": quantity((st.get("capacity") or {}).get("storage")), "requested": quantity(((spec.get("resources") or {}).get("requests") or {}).get("storage")),
                "access_modes": spec.get("accessModes") or []}
    if kind == "PersistentVolume":
        claim = spec.get("claimRef") or {}
        return {"phase": st.get("phase"), "storage_class": spec.get("storageClassName"), "capacity": quantity((spec.get("capacity") or {}).get("storage")),
                "claim": f"{claim.get('namespace')}/{claim.get('name')}" if claim else None, "reclaim": spec.get("persistentVolumeReclaimPolicy"),
                "host_path": (spec.get("hostPath") or {}).get("path"), "access_modes": spec.get("accessModes") or []}
    if kind == "ClusterRoleBinding":
        ref = obj.get("roleRef") or {}
        return {"role": ref.get("name"), "role_kind": ref.get("kind"),
                "subjects": [{"kind": s.get("kind"), "name": s.get("name"), "namespace": s.get("namespace")} for s in obj.get("subjects") or []]}
    return {}


def labels_of(obj: dict) -> dict:
    return dict(((obj.get("metadata") or {}).get("labels")) or {})


# ── workloads ─────────────────────────────────────────────────────────────────
def workload_of(owner_kind: Optional[str], owner_name: Optional[str], rs_owner: dict) -> tuple[Optional[str], Optional[str]]:
    """A pod's workload: ReplicaSet → its Deployment (rs_owner {(ns, rs name): (kind, name)} is looked up by the
    caller per namespace), Job → its CronJob, otherwise the controller itself (StatefulSet, DaemonSet, Job)."""
    if owner_kind in ("ReplicaSet", "Job") and owner_name in rs_owner:
        k, n = rs_owner[owner_name]
        if k:
            return k, n
    return owner_kind, owner_name


# ── posture ──────────────────────────────────────────────────────────────────
SYSTEM_SUBJECTS = ("system:masters", "system:kube-controller-manager", "system:kube-scheduler", "system:apiserver", "system:node")
DEFAULT_SYSTEM_NAMESPACES = ("kube-system",)


def posture(objects: list[dict], ignore_namespaces: tuple = DEFAULT_SYSTEM_NAMESPACES) -> list[dict]:
    """Findings from stored rows ({kind, namespace, name, summary}): privileged containers, hostPath mounts,
    host network / PID, cluster-admin bindings to non-system subjects, namespaces without any NetworkPolicy,
    containers without limits, `:latest` / untagged images. Each: {id, rule, severity, title, namespace, name,
    kind, detail}. `rule` is set for the findings that raise an alert."""
    out: list[dict] = []
    np_ns = {o["namespace"] for o in objects if o["kind"] == "NetworkPolicy"}
    pod_ns = set()
    for o in objects:
        s = o.get("summary") or {}
        ns, nm = o.get("namespace"), o.get("name")
        if o["kind"] == "Pod":
            pod_ns.add(ns)
            sys_ns = ns in ignore_namespaces
            if s.get("privileged"):
                cs = [c["name"] for c in s.get("containers") or [] if c.get("privileged")]
                out.append({"id": f"priv:{ns}/{nm}", "rule": None if sys_ns else "K8S-PRIVILEGED-POD", "severity": "low" if sys_ns else "high",
                            "title": "Privileged container", "kind": "Pod", "namespace": ns, "name": nm,
                            "detail": f"container(s) {', '.join(cs)} run with securityContext.privileged=true (full access to the node)"})
            if s.get("hostpaths"):
                out.append({"id": f"hostpath:{ns}/{nm}", "rule": None if sys_ns else "K8S-HOSTPATH-MOUNT", "severity": "low" if sys_ns else "medium",
                            "title": "hostPath volume", "kind": "Pod", "namespace": ns, "name": nm,
                            "detail": "mounts " + ", ".join(sorted({h.get('path') or '?' for h in s['hostpaths']})) + " from the node"})
            if (s.get("host_network") or s.get("host_pid")) and not sys_ns:
                out.append({"id": f"hostns:{ns}/{nm}", "rule": None, "severity": "medium", "title": "Host namespaces", "kind": "Pod", "namespace": ns, "name": nm,
                            "detail": ", ".join(x for x, f in (("hostNetwork", s.get("host_network")), ("hostPID", s.get("host_pid"))) if f)})
            if not sys_ns:
                nolim = [c["name"] for c in s.get("containers") or [] if not ((c.get("resources") or {}).get("limits") or {}).get("memory")]
                if nolim:
                    out.append({"id": f"nolimit:{ns}/{nm}", "rule": None, "severity": "low", "title": "No memory limit", "kind": "Pod", "namespace": ns, "name": nm,
                                "detail": f"container(s) {', '.join(nolim)} have no memory limit (one pod can starve its node)"})
                latest = [c["image"] for c in s.get("containers") or [] if c.get("image") and (c["image"].endswith(":latest") or (":" not in c["image"].rsplit("/", 1)[-1] and "@" not in c["image"]))]
                if latest:
                    out.append({"id": f"latest:{ns}/{nm}", "rule": None, "severity": "low", "title": "Mutable image tag", "kind": "Pod", "namespace": ns, "name": nm,
                                "detail": f"{', '.join(sorted(set(latest)))} — pin a version or digest"})
                root = [c["name"] for c in s.get("containers") or [] if c.get("run_as_non_root") is not True and c.get("run_as_user") in (None, 0)]
                if root:
                    out.append({"id": f"root:{ns}/{nm}", "rule": None, "severity": "low", "title": "May run as root", "kind": "Pod", "namespace": ns, "name": nm,
                                "detail": f"container(s) {', '.join(root)} set neither runAsNonRoot nor a non-zero runAsUser"})
        elif o["kind"] == "ClusterRoleBinding" and s.get("role") == "cluster-admin":
            subs = [x for x in s.get("subjects") or [] if not str(x.get("name") or "").startswith(SYSTEM_SUBJECTS)
                    and not (x.get("kind") == "ServiceAccount" and x.get("namespace") == "kube-system")]
            if subs:
                out.append({"id": f"crb:{nm}", "rule": "K8S-CLUSTER-ADMIN-BINDING", "severity": "high", "title": "cluster-admin granted",
                            "kind": "ClusterRoleBinding", "namespace": None, "name": nm,
                            "detail": "binds cluster-admin to " + ", ".join(f"{x.get('kind')} {(x.get('namespace') + '/') if x.get('namespace') else ''}{x.get('name')}" for x in subs)})
    for ns in sorted(n for n in pod_ns - np_ns if n and n not in ignore_namespaces):
        out.append({"id": f"nonetpol:{ns}", "rule": None, "severity": "low", "title": "No NetworkPolicy", "kind": "Namespace", "namespace": ns, "name": ns,
                    "detail": "pods in this namespace accept traffic from every pod in the cluster"})
    sev = {"high": 0, "medium": 1, "low": 2}
    return sorted(out, key=lambda f: (sev.get(f["severity"], 3), f["namespace"] or "", f["name"] or ""))


# ── YAML view ─────────────────────────────────────────────────────────────────
def redact(obj: Any, _key: str = "") -> Any:
    """Copy of an API object for the read-only YAML view: managedFields and the last-applied annotation removed,
    env values whose name looks secret replaced, any `data` / `stringData` map (Secrets, ConfigMaps) emptied."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k == "managedFields":
                continue
            if k == "annotations" and isinstance(v, dict):
                out[k] = {ak: ("(redacted)" if ak == "kubectl.kubernetes.io/last-applied-configuration" or SECRETISH.search(ak) else av) for ak, av in v.items()}
                continue
            if k in ("data", "stringData", "binaryData") and isinstance(v, dict):
                out[k] = {dk: "(redacted)" for dk in v}
                continue
            if k == "env" and isinstance(v, list):
                env = []
                for e in v:
                    e = dict(e or {})
                    if "value" in e and SECRETISH.search(str(e.get("name") or "")):
                        e["value"] = "(redacted)"
                    env.append(redact(e))
                out[k] = env
                continue
            out[k] = redact(v, k)
        return out
    if isinstance(obj, list):
        return [redact(x, _key) for x in obj]
    return obj
