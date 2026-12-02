"""The Linux agent as a Kubernetes node agent (DaemonSet, v9.4).

In a pod the kubelet sets KUBERNETES_SERVICE_HOST / KUBERNETES_SERVICE_PORT; the RADIS DaemonSet
(GET /api/v1/containers/k8s/daemonset.yaml) also passes

    NODE_NAME                 spec.nodeName through the downward API
    GUARDLYNX_K8S_CLUSTER     the cluster name chosen in the console
    POD_NAME / POD_NAMESPACE  the agent's own pod (downward API)

`identity()` turns them into {in_cluster, cluster, node, ...}; the collector puts `k8s_cluster` and
`k8s_node` into machine_info, so every event (the agent's heartbeat to the server) carries them.

With the pod's service-account token the agent reads, read-only and only for its own node:
GET /api/v1/nodes/<node> (kubelet / runtime version, OS image, addresses, Ready) and
GET /api/v1/pods?fieldSelector=spec.nodeName=<node> (each pod's owner workload - Deployment,
StatefulSet, DaemonSet, Job - phase and service account) - the minimal ClusterRole in the YAML
grants get / list on nodes and pods and nothing else.
"""
from __future__ import annotations

import json
import os
import ssl
import urllib.parse
import urllib.request
from typing import Optional

SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"


def identity(env: Optional[dict] = None) -> dict:
    env = os.environ if env is None else env
    in_cluster = bool(env.get("KUBERNETES_SERVICE_HOST"))
    return {"in_cluster": in_cluster, "cluster": (env.get("GUARDLYNX_K8S_CLUSTER") or "").strip() or None,
            "node": (env.get("NODE_NAME") or "").strip() or None, "pod": env.get("POD_NAME") or None,
            "namespace": env.get("POD_NAMESPACE") or None}


class KubeApi:
    def __init__(self, env: Optional[dict] = None, sa_dir: str = SA_DIR, opener=None):
        env = os.environ if env is None else env
        host = env.get("KUBERNETES_SERVICE_HOST")
        port = env.get("KUBERNETES_SERVICE_PORT") or "443"
        if not host:
            raise ValueError("not inside a Kubernetes pod")
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        self.base = f"https://{host}:{port}"
        with open(os.path.join(sa_dir, "token"), encoding="ascii", errors="replace") as fh:
            self._token = fh.read().strip()
        ca = os.path.join(sa_dir, "ca.crt")
        self._ctx = ssl.create_default_context(cafile=ca if os.path.exists(ca) else None)
        self._open = opener or (lambda req, timeout: urllib.request.urlopen(req, timeout=timeout, context=self._ctx))

    def get(self, path: str, query: Optional[dict] = None, timeout: float = 10.0):
        url = self.base + path + (("?" + urllib.parse.urlencode(query)) if query else "")
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {self._token}", "Accept": "application/json",
                                                   "User-Agent": "guardlynx-agent"})
        with self._open(req, timeout) as resp:
            return json.loads(resp.read(16 * 1024 * 1024).decode("utf-8", "replace"))


def node_info(api: KubeApi, node: str) -> dict:
    n = api.get(f"/api/v1/nodes/{urllib.parse.quote(node)}")
    st = n.get("status") or {}
    ni = st.get("nodeInfo") or {}
    labels = (n.get("metadata") or {}).get("labels") or {}
    ready = next((c.get("status") for c in st.get("conditions") or [] if c.get("type") == "Ready"), None)
    return {"kubelet_version": ni.get("kubeletVersion"), "container_runtime": ni.get("containerRuntimeVersion"),
            "os_image": ni.get("osImage"), "kernel": ni.get("kernelVersion"), "architecture": ni.get("architecture"),
            "ready": ready == "True" if ready is not None else None,
            "addresses": [{"type": a.get("type"), "address": a.get("address")} for a in st.get("addresses") or []][:8],
            "zone": labels.get("topology.kubernetes.io/zone"), "region": labels.get("topology.kubernetes.io/region"),
            "instance_type": labels.get("node.kubernetes.io/instance-type"),
            "unschedulable": bool((n.get("spec") or {}).get("unschedulable"))}


def owner_of(meta: dict) -> tuple[Optional[str], Optional[str]]:
    """(kind, name) of the workload that owns a pod; a ReplicaSet made by a Deployment counts as the Deployment."""
    refs = meta.get("ownerReferences") or []
    ref = next((r for r in refs if r.get("controller")), refs[0] if refs else None)
    if not ref:
        return None, None
    kind, name = ref.get("kind"), ref.get("name")
    h = ((meta.get("labels") or {}).get("pod-template-hash"))
    if kind == "ReplicaSet" and h and name and name.endswith("-" + h):
        return "Deployment", name[: -len(h) - 1]
    return kind, name


def pods_on_node(api: KubeApi, node: str) -> dict[str, dict]:
    d = api.get("/api/v1/pods", {"fieldSelector": f"spec.nodeName={node}", "limit": "1000"})
    out = {}
    for p in d.get("items") or []:
        meta = p.get("metadata") or {}
        kind, name = owner_of(meta)
        out[meta.get("uid")] = {"namespace": meta.get("namespace"), "pod": meta.get("name"), "owner_kind": kind, "owner_name": name,
                                "phase": (p.get("status") or {}).get("phase"),
                                "service_account": (p.get("spec") or {}).get("serviceAccountName"),
                                "host_network": bool((p.get("spec") or {}).get("hostNetwork")),
                                "pod_ip": (p.get("status") or {}).get("podIP")}
    return out
