"""Kubernetes rules (v9.4), evaluated by detections.engine.sweep() over what k8s/collector.py stored. Alerts carry
agent_name "k8s:<cluster name>" and "<namespace>/<object>" as entity; raise_alert de-duplicates per entity and window,
so a crash-looping pod raises one alert per window, not one per sweep.

    K8S-POD-CRASHLOOP         a pod is in CrashLoopBackOff with ≥ `restarts` restarts
    K8S-NODE-NOTREADY         a node's Ready condition is not True for ≥ `minutes`
    K8S-DEPLOY-UNAVAILABLE    a Deployment has fewer available replicas than desired for ≥ `minutes`
    K8S-OOMKILLED             a container was OOMKilled (last termination reason, or a node OOMKilling event) in the window
    K8S-PRIVILEGED-POD        a pod runs a privileged container (outside `ignore_namespaces`)
    K8S-HOSTPATH-MOUNT        a pod mounts a hostPath volume (outside `ignore_namespaces`)
    K8S-CLUSTER-ADMIN-BINDING posture: cluster-admin bound to a user / group / service account that is not a system one
    K8S-API-UNREACHABLE       the API server of an API-mode cluster has not answered for ≥ `minutes`
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select

K8S_RULES = [
    {"rule_id": "K8S-POD-CRASHLOOP", "name": "Kubernetes pod crash-looping", "category": "kubernetes", "severity": 3, "technique": None,
     "description": "A pod's container is in CrashLoopBackOff (it keeps exiting and the kubelet backs off restarting it) with at least the given restarts.",
     "params": {"restarts": 3, "window_minutes": 60, "ignore_namespaces": []}},
    {"rule_id": "K8S-NODE-NOTREADY", "name": "Kubernetes node not ready", "category": "kubernetes", "severity": 4, "technique": "T1499",
     "description": "A node's Ready condition has been False / Unknown for the given minutes (kubelet down, network partition, resource pressure).",
     "params": {"minutes": 5, "window_minutes": 60}},
    {"rule_id": "K8S-DEPLOY-UNAVAILABLE", "name": "Kubernetes deployment unavailable", "category": "kubernetes", "severity": 3, "technique": "T1489",
     "description": "A Deployment has fewer available replicas than desired (Available condition not True) for the given minutes.",
     "params": {"minutes": 10, "window_minutes": 60}},
    {"rule_id": "K8S-OOMKILLED", "name": "Kubernetes container OOMKilled", "category": "kubernetes", "severity": 3, "technique": None,
     "description": "A container was killed for exceeding its memory limit (last termination reason OOMKilled) or the node reported an OOM kill.",
     "params": {"window_minutes": 60}},
    {"rule_id": "K8S-PRIVILEGED-POD", "name": "Privileged pod", "category": "kubernetes", "severity": 4, "technique": "T1611",
     "description": "A pod runs a container with securityContext.privileged=true — it has full access to the node (container escape).",
     "params": {"window_minutes": 1440, "ignore_namespaces": ["kube-system"]}},
    {"rule_id": "K8S-HOSTPATH-MOUNT", "name": "Pod mounts a hostPath volume", "category": "kubernetes", "severity": 3, "technique": "T1611",
     "description": "A pod mounts a directory of the node (hostPath) — it can read or change node files.",
     "params": {"window_minutes": 1440, "ignore_namespaces": ["kube-system"]}},
    {"rule_id": "K8S-CLUSTER-ADMIN-BINDING", "name": "cluster-admin granted to a non-system subject", "category": "kubernetes", "severity": 4, "technique": "T1098",
     "description": "A ClusterRoleBinding gives cluster-admin to a user, group or service account that is not a Kubernetes system identity.",
     "params": {"window_minutes": 1440}},
    {"rule_id": "K8S-API-UNREACHABLE", "name": "Kubernetes API unreachable", "category": "kubernetes", "severity": 4, "technique": None,
     "description": "RADIS could not read the cluster's API server for the given minutes (network, certificate, expired or revoked token).",
     "params": {"minutes": 5, "window_minutes": 240}},
]


def _now():
    return datetime.now(timezone.utc)


def _on(rules: dict, rid: str):
    r = rules.get(rid)
    return r if r and r.get("enabled") else None


async def check_k8s(db, rules: dict, raise_alert) -> int:
    """Entry point for the sweep. Never raises for a missing table (returns 0)."""
    from models.k8s_model import K8sClusters, K8sObjects, K8sEvents
    from k8s import normalize as N
    try:
        clusters = (await db.execute(select(K8sClusters).where(K8sClusters.enabled.is_(True)))).scalars().all()
    except Exception:  # noqa: BLE001 — table not created yet
        await db.rollback()
        return 0
    n = 0
    now = _now()
    for cl in clusters:
        who = f"k8s:{cl.name}"
        api = (cl.mode or "api") in ("api", "both") and bool(cl.api_server)
        # API unreachable
        r = _on(rules, "K8S-API-UNREACHABLE")
        if r and api and cl.last_sync_ok is False:
            mins = int(r["params"].get("minutes", 5))
            since = cl.last_ok_at or cl.created_at
            if since is None or now - since >= timedelta(minutes=mins):
                down = f"since {cl.last_ok_at.isoformat(timespec='minutes')}" if cl.last_ok_at else "since it was added"
                if await raise_alert(db, "K8S-API-UNREACHABLE", r, who, cl.api_server or cl.name, f"{cl.name}: API server not answering {down} — {cl.last_error or 'unknown error'}",
                                     category="kubernetes", phase="Impact"):
                    n += 1
        rows = (await db.execute(select(K8sObjects.kind, K8sObjects.namespace, K8sObjects.name, K8sObjects.summary, K8sObjects.created)
                                 .where(K8sObjects.cluster_id == cl.id, K8sObjects.deleted_at.is_(None),
                                        K8sObjects.kind.in_(["Pod", "Node", "Deployment", "ClusterRoleBinding", "NetworkPolicy"])))).all()
        pods = [x for x in rows if x.kind == "Pod"]
        # crash loop
        r = _on(rules, "K8S-POD-CRASHLOOP")
        if r:
            ign = set(r["params"].get("ignore_namespaces") or [])
            need = int(r["params"].get("restarts", 3))
            for p in pods:
                s = p.summary or {}
                if p.namespace in ign:
                    continue
                cs = [c for c in s.get("containers") or [] if c.get("reason") == "CrashLoopBackOff" and int(c.get("restarts") or 0) >= need]
                if cs:
                    c = cs[0]
                    why = f"last exit {c.get('last_reason') or '?'}" + (f" (code {c['last_exit_code']})" if c.get("last_exit_code") is not None else "")
                    if await raise_alert(db, "K8S-POD-CRASHLOOP", r, who, f"{p.namespace}/{p.name}",
                                         f"{cl.name}: pod {p.namespace}/{p.name} container {c.get('name')} is crash-looping — {c.get('restarts')} restarts, {why}",
                                         count=int(c.get("restarts") or 1), category="kubernetes", phase="Impact"):
                        n += 1
        # node not ready
        r = _on(rules, "K8S-NODE-NOTREADY")
        if r:
            mins = int(r["params"].get("minutes", 5))
            for x in rows:
                if x.kind != "Node":
                    continue
                s = x.summary or {}
                if s.get("ready"):
                    continue
                since = N.ts(s.get("ready_since")) or x.created
                if since and now - since < timedelta(minutes=mins):
                    continue
                if await raise_alert(db, "K8S-NODE-NOTREADY", r, who, x.name,
                                     f"{cl.name}: node {x.name} Ready={s.get('ready_status')} ({s.get('ready_reason') or 'no reason'}) since {s.get('ready_since') or '?'}",
                                     category="kubernetes", phase="Impact"):
                    n += 1
        # deployment unavailable
        r = _on(rules, "K8S-DEPLOY-UNAVAILABLE")
        if r:
            mins = int(r["params"].get("minutes", 10))
            for x in rows:
                if x.kind != "Deployment":
                    continue
                s = x.summary or {}
                desired, avail = int(s.get("desired") or 0), int(s.get("available") or 0)
                if desired <= 0 or avail >= desired or s.get("paused"):
                    continue
                if s.get("available_status") == "True" and avail > 0:
                    continue           # a rolling update within maxUnavailable
                since = N.ts(s.get("available_since")) or x.created
                if since and now - since < timedelta(minutes=mins):
                    continue
                if await raise_alert(db, "K8S-DEPLOY-UNAVAILABLE", r, who, f"{x.namespace}/{x.name}",
                                     f"{cl.name}: deployment {x.namespace}/{x.name} has {avail}/{desired} replicas available"
                                     + (f" — {s.get('available_reason') or s.get('progressing_reason')}" if s.get("available_reason") or s.get("progressing_reason") else ""), category="kubernetes", phase="Impact"):
                    n += 1
        # OOMKilled
        r = _on(rules, "K8S-OOMKILLED")
        if r:
            win = timedelta(minutes=int(r["params"].get("window_minutes", 60)))
            for p in pods:
                for c in (p.summary or {}).get("containers") or []:
                    when = N.ts(c.get("last_finished")) if c.get("last_reason") == "OOMKilled" else None
                    if c.get("reason") == "OOMKilled":
                        when = N.ts((c.get("detail") or {}).get("finished_at")) or now
                    if when and now - when <= win:
                        lim = ((c.get("resources") or {}).get("limits") or {}).get("memory")
                        if await raise_alert(db, "K8S-OOMKILLED", r, who, f"{p.namespace}/{p.name}/{c.get('name')}",
                                             f"{cl.name}: container {c.get('name')} of {p.namespace}/{p.name} was OOMKilled"
                                             + (f" (memory limit {int(lim / 1048576)} MiB)" if lim else " (no memory limit — the node ran out)"),
                                             category="kubernetes", phase="Impact"):
                            n += 1
            evs = (await db.execute(select(K8sEvents).where(K8sEvents.cluster_id == cl.id, K8sEvents.reason.in_(["OOMKilling", "SystemOOM"]),
                                                            K8sEvents.ts >= now - win).limit(200))).scalars().all()
            for e in evs:
                if await raise_alert(db, "K8S-OOMKILLED", r, who, f"{e.namespace or ''}/{e.name or ''}".strip("/") or "node",
                                     f"{cl.name}: {e.reason} on {e.kind} {e.name}: {(e.message or '')[:240]}", category="kubernetes", phase="Impact"):
                    n += 1
        # posture
        rp, rh, rc = _on(rules, "K8S-PRIVILEGED-POD"), _on(rules, "K8S-HOSTPATH-MOUNT"), _on(rules, "K8S-CLUSTER-ADMIN-BINDING")
        if rp or rh or rc:
            ign = tuple((rp or rh or {"params": {}})["params"].get("ignore_namespaces") or ["kube-system"])
            objs = [{"kind": x.kind, "namespace": x.namespace, "name": x.name, "summary": x.summary} for x in rows]
            for f in N.posture(objs, ignore_namespaces=ign):
                rule = {"K8S-PRIVILEGED-POD": rp, "K8S-HOSTPATH-MOUNT": rh, "K8S-CLUSTER-ADMIN-BINDING": rc}.get(f.get("rule") or "")
                if not rule:
                    continue
                if f["rule"] == "K8S-HOSTPATH-MOUNT" and f.get("namespace") in tuple(rh["params"].get("ignore_namespaces") or ["kube-system"]):
                    continue
                ent = f"{f['namespace']}/{f['name']}" if f.get("namespace") else f["name"]
                if await raise_alert(db, f["rule"], rule, who, ent, f"{cl.name}: {f['title']} — {ent}: {f['detail']}", category="kubernetes",
                                     phase="Privilege Escalation"):
                    n += 1
    return n
