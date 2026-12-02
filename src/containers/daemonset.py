"""The RADIS node agent for Kubernetes (v9.4): DaemonSet YAML and the per-cluster enrollment token.

`render()` produces one multi-document YAML (validated by the tests with PyYAML):

  Namespace           guardlynx
  ServiceAccount      guardlynx-node-agent
  ClusterRole         get nodes; get / list pods - the agent reads its own node and the pods on it (owner
                      workload, pod IP); nothing else, no write verbs
  ClusterRoleBinding
  Secret              GUARDLYNX_ENROLL_TOKEN (one token per cluster) + GUARDLYNX_SERVER_URL
  DaemonSet           one agent per node: hostPID (sees every process of the node), hostNetwork (the node's
                      connections; ClusterFirstWithHostNet DNS), tolerations for every taint, read-only hostPath
                      mounts of /proc, /sys/fs/cgroup, /var/log/pods, /var/log/containers and the runtime socket.
                      Linux capabilities: drop ALL, add SYS_PTRACE (read other processes' /proc entries: fds,
                      network namespaces), DAC_READ_SEARCH (read root-only files such as pod logs) and KILL (Kill
                      from the console); `privileged=true` renders privileged: true instead for clusters whose
                      policies need it. SELinux type spc_t and AppArmor unconfined so the reads are not blocked
                      on SELinux / AppArmor nodes. Runs as root (uid 0), like the agent's systemd service.

The entrypoint of the image (k8s/entrypoint.sh) enrolls with POST /api/v1/containers/k8s/enroll using
the token, cluster and node name, writes the agent's .env and starts the agent as `<cluster>-<nodeName>`.

v9.4.1: every manifest carries a NEW token, which exists only in that manifest - the server stores sha256 hashes
only and never returns a token again (9.4.0 kept a Fernet copy to render the same YAML again). Tokens issued
earlier stay valid until Rotate, so node pods that restart with an older Secret still enroll. Rotate invalidates
every earlier token (download the manifest again and apply it); Revoke stops all enrollment for the cluster.
Already running agents keep their MQTT account either way.
"""
from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime, timezone
from typing import Optional

import yaml

NAMESPACE = "guardlynx"
APP = "guardlynx-node-agent"
CLUSTER_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$")
RUNTIME_SOCKETS = {
    "containerd": ("/run/containerd/containerd.sock", "unix:///run/containerd/containerd.sock"),
    "cri-o": ("/run/crio/crio.sock", "unix:///run/crio/crio.sock"),
    "k3s": ("/run/k3s/containerd/containerd.sock", "unix:///run/k3s/containerd/containerd.sock"),
    "docker": ("/var/run/docker.sock", None),
}
DEFAULT_IMAGE = "REPLACE-WITH-YOUR-REGISTRY/guardlynx-node-agent:9.4.0"


def valid_cluster(name: str) -> str:
    n = (name or "").strip().lower()
    if not CLUSTER_RE.match(n):
        raise ValueError("cluster: 1-40 characters, lower-case letters, digits and '-', starting and ending with a letter or digit")
    return n


NODE_RE = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")


def node_agent_name(cluster: str, node: str) -> str:
    """`<cluster>-<nodeName>` (a Kubernetes node name is a DNS subdomain: lower-case letters, digits, '-' and '.');
    anything else is refused. At most 128 characters."""
    n = (node or "").strip().lower()
    if not NODE_RE.match(n) or ".." in n:
        raise ValueError("node: a Kubernetes node name (lower-case letters, digits, '-' and '.')")
    return f"{cluster}-{n}"[:128]


def token_hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def new_token() -> str:
    return "glk8s_" + secrets.token_urlsafe(32)


def valid_hashes(row) -> list[str]:
    """Hashes of every token of this cluster that may enroll (the latest one plus the earlier ones still valid)."""
    if row.token_hashes is None:                  # a 9.4.0 row: one token (its encrypted copy is dropped on the next manifest)
        return [row.token_hash] if row.token_hash else []
    return [h for h in row.token_hashes if isinstance(h, str)]


async def ensure_enrollment(db, *, cluster: str, created_by: Optional[str], org_id: Optional[int], server_url: Optional[str],
                            mqtt_host: Optional[str], group_name: Optional[str] = None) -> tuple[object, str, bool]:
    """(row, raw token, created_row). v9.4.1: every call issues a NEW token - the raw token exists only in this
    response (the manifest); the server keeps its sha256 only. Tokens issued earlier for the cluster stay valid (a
    node pod enrolls again at every restart with the Secret it was given) until Rotate (all earlier ones invalid) or
    Revoke. A 9.4.0 row's encrypted copy is dropped here."""
    from sqlalchemy import select
    from models.container_model import K8sNodeEnrollments
    row = (await db.execute(select(K8sNodeEnrollments).where(K8sNodeEnrollments.cluster == cluster))).scalars().first()
    created = row is None
    if row is None:
        row = K8sNodeEnrollments(cluster=cluster, org_id=org_id, created_by=created_by)
        db.add(row)
        hashes: list[str] = []
    elif row.revoked:
        hashes = []                                # a revoked cluster starts again with only the new token
        row.revoked = False
        row.rotated_at = datetime.now(timezone.utc)
    else:
        hashes = valid_hashes(row)
    raw = new_token()
    h = token_hash(raw)
    row.token_hash = h
    row.token_hashes = hashes + [h]
    row.token_enc = None
    row.created_by = created_by or row.created_by
    row.server_url = server_url or row.server_url
    row.mqtt_host = mqtt_host or row.mqtt_host
    if group_name is not None:
        row.group_name = group_name or None
    await db.flush()
    return row, raw, created


def _doc(d: dict) -> str:
    return yaml.safe_dump(d, sort_keys=False, default_flow_style=False, width=120)


def render(*, cluster: str, server_url: str, token: str, image: Optional[str] = None, runtime: str = "containerd",
           privileged: bool = False, namespace: str = NAMESPACE, agent_version: str = "9.4.0") -> str:
    if runtime not in RUNTIME_SOCKETS:
        raise ValueError(f"runtime: one of {', '.join(RUNTIME_SOCKETS)}")
    img = (image or "").strip() or DEFAULT_IMAGE
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$", img):
        raise ValueError("image: a container image reference such as registry.example.com/guardlynx/node-agent:9.4.0")
    sock_path, cri_ep = RUNTIME_SOCKETS[runtime]
    labels = {"app.kubernetes.io/name": APP, "app.kubernetes.io/part-of": "guardlynx", "guardlynx.io/cluster": cluster}
    env = [
        {"name": "GUARDLYNX_K8S_CLUSTER", "value": cluster},
        {"name": "NODE_NAME", "valueFrom": {"fieldRef": {"fieldPath": "spec.nodeName"}}},
        {"name": "POD_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}},
        {"name": "POD_NAMESPACE", "valueFrom": {"fieldRef": {"fieldPath": "metadata.namespace"}}},
        {"name": "HOST_PROC", "value": "/host/proc"},
        {"name": "HOST_CGROUP_ROOT", "value": "/host/sys/fs/cgroup"},
    ]
    if cri_ep:
        env.append({"name": "CONTAINER_RUNTIME_ENDPOINT", "value": cri_ep})
    else:
        env.append({"name": "DOCKER_HOST", "value": f"unix://{sock_path}"})
    mounts = [
        {"name": "host-proc", "mountPath": "/host/proc", "readOnly": True},
        {"name": "host-cgroup", "mountPath": "/host/sys/fs/cgroup", "readOnly": True},
        {"name": "pod-logs", "mountPath": "/var/log/pods", "readOnly": True},
        {"name": "container-logs", "mountPath": "/var/log/containers", "readOnly": True},
        # a socket is never "read-only" for connect(); readOnly only stops changes to the file itself
        {"name": "runtime-socket", "mountPath": sock_path, "readOnly": True},
        {"name": "agent-state", "mountPath": "/opt/guardlynx/state"},
    ]
    volumes = [
        {"name": "host-proc", "hostPath": {"path": "/proc", "type": "Directory"}},
        {"name": "host-cgroup", "hostPath": {"path": "/sys/fs/cgroup", "type": "Directory"}},
        {"name": "pod-logs", "hostPath": {"path": "/var/log/pods", "type": "DirectoryOrCreate"}},
        {"name": "container-logs", "hostPath": {"path": "/var/log/containers", "type": "DirectoryOrCreate"}},
        {"name": "runtime-socket", "hostPath": {"path": sock_path, "type": "Socket"}},
        {"name": "agent-state", "emptyDir": {}},
    ]
    if privileged:
        sec = {"privileged": True, "runAsUser": 0}
    else:
        sec = {"privileged": False, "runAsUser": 0, "allowPrivilegeEscalation": False,
               "capabilities": {"drop": ["ALL"], "add": ["SYS_PTRACE", "DAC_READ_SEARCH", "KILL"]},
               "seLinuxOptions": {"type": "spc_t"}}
    docs = [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": namespace, "labels": {"app.kubernetes.io/part-of": "guardlynx"}}},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": APP, "namespace": namespace, "labels": labels}},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": APP, "labels": labels},
         "rules": [{"apiGroups": [""], "resources": ["nodes"], "verbs": ["get"]},
                   {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]}]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": APP, "labels": labels},
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": APP},
         "subjects": [{"kind": "ServiceAccount", "name": APP, "namespace": namespace}]},
        {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": APP, "namespace": namespace, "labels": labels}, "type": "Opaque",
         "stringData": {"GUARDLYNX_ENROLL_TOKEN": token, "GUARDLYNX_SERVER_URL": server_url}},
        {"apiVersion": "apps/v1", "kind": "DaemonSet", "metadata": {"name": APP, "namespace": namespace, "labels": labels},
         "spec": {
             "selector": {"matchLabels": {"app.kubernetes.io/name": APP}},
             "updateStrategy": {"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": 1}},
             "template": {
                 "metadata": {"labels": labels,
                              "annotations": {f"container.apparmor.security.beta.kubernetes.io/{APP}": "unconfined"}},
                 "spec": {
                     "serviceAccountName": APP, "automountServiceAccountToken": True,
                     "hostPID": True, "hostNetwork": True, "dnsPolicy": "ClusterFirstWithHostNet",
                     "tolerations": [{"operator": "Exists"}],
                     "nodeSelector": {"kubernetes.io/os": "linux"},
                     "terminationGracePeriodSeconds": 30,
                     "containers": [{
                         "name": APP, "image": img, "imagePullPolicy": "IfNotPresent",
                         "envFrom": [{"secretRef": {"name": APP}}], "env": env,
                         "securityContext": sec,
                         "resources": {"requests": {"cpu": "50m", "memory": "128Mi"}, "limits": {"cpu": "500m", "memory": "512Mi"}},
                         "volumeMounts": mounts,
                     }],
                     "volumes": volumes,
                 },
             },
         }},
    ]
    head = (f"# RADIS node agent {agent_version} for Kubernetes cluster '{cluster}' - generated "
            f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}\n"
            "# 1. Build and push the image (k8s/Dockerfile, see UPGRADE-v9.4-containers.md) and put its name in `image:` below"
            + (" - it is still the placeholder.\n" if img == DEFAULT_IMAGE else ".\n") +
            "# 2. Linux - bash (a machine with kubectl for this cluster): kubectl apply -f guardlynx-node-agent.yaml\n"
            "# 3. Every node's agent enrolls as <cluster>-<nodeName> and appears under Containers -> Hosts.\n"
            "# The Secret holds this cluster's enrollment token: keep the file private. Runtime socket: " + sock_path + "\n")
    return head + "---\n" + "---\n".join(_doc(d) for d in docs)
