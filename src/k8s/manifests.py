"""What the customer applies in a cluster for API mode: a namespace, a ServiceAccount, the read-only ClusterRole
(+ binding), a long-lived token Secret, and the optional "operator" ClusterRole for the console's actions — plus the
commands (kubectl, run from an admin workstation) that create them and print the token / CA / server URL, and the
per-provider notes (OKE / EKS / AKS / GKE / self-managed).

Long-lived token: a Secret of type kubernetes.io/service-account-token annotated with
kubernetes.io/service-account.name (kubernetes.io, "Configure Service Accounts for Pods" → "Manually create a
long-lived API token for a ServiceAccount"). The docs prefer the time-limited TokenRequest (`kubectl create token
--duration`); that is offered too, with the note that it must be renewed before it expires.
Every command is ASCII and names its shell (the console's CommandCards check them again).
"""
from __future__ import annotations

import yaml

NS = "guardlynx"
SA = "guardlynx-reader"
READ_ROLE = "guardlynx-readonly"
OP_ROLE = "guardlynx-operator"
TOKEN_SECRET = "guardlynx-reader-token"
RO = ["get", "list", "watch"]

READ_RULES = [
    {"apiGroups": [""], "resources": ["nodes", "namespaces", "pods", "services", "endpoints", "events", "persistentvolumeclaims", "persistentvolumes"], "verbs": RO},
    {"apiGroups": [""], "resources": ["pods/log"], "verbs": ["get"]},
    {"apiGroups": ["discovery.k8s.io"], "resources": ["endpointslices"], "verbs": RO},
    {"apiGroups": ["apps"], "resources": ["deployments", "replicasets", "statefulsets", "daemonsets"], "verbs": RO},
    {"apiGroups": ["batch"], "resources": ["jobs", "cronjobs"], "verbs": RO},
    {"apiGroups": ["networking.k8s.io"], "resources": ["ingresses", "networkpolicies"], "verbs": RO},
    {"apiGroups": ["autoscaling"], "resources": ["horizontalpodautoscalers"], "verbs": RO},
    {"apiGroups": ["events.k8s.io"], "resources": ["events"], "verbs": RO},
    # posture check K8S-CLUSTER-ADMIN-BINDING reads who is bound to cluster-admin (no Secrets are ever read)
    {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterrolebindings", "rolebindings"], "verbs": RO},
    {"apiGroups": ["metrics.k8s.io"], "resources": ["nodes", "pods"], "verbs": ["get", "list"]},
]
OPERATOR_RULES = [
    {"apiGroups": [""], "resources": ["pods"], "verbs": ["delete"]},
    {"apiGroups": ["apps"], "resources": ["deployments", "statefulsets", "daemonsets"], "verbs": ["get", "patch"]},
    {"apiGroups": ["apps"], "resources": ["deployments/scale", "statefulsets/scale"], "verbs": ["get", "patch", "update"]},
    {"apiGroups": [""], "resources": ["nodes"], "verbs": ["patch"]},
]

# (resource, group, verb, subresource, label, needed for) — checked one by one with SelfSubjectAccessReview on Test
CHECKS = [
    ("nodes", "", "list", None, "list nodes", "read"), ("namespaces", "", "list", None, "list namespaces", "read"),
    ("pods", "", "list", None, "list pods", "read"), ("pods", "", "watch", None, "watch pods", "read"),
    ("pods", "", "get", "log", "read pod logs", "read"), ("services", "", "list", None, "list services", "read"),
    ("endpoints", "", "list", None, "list endpoints", "read"), ("endpointslices", "discovery.k8s.io", "list", None, "list endpointslices", "read"),
    ("deployments", "apps", "list", None, "list deployments", "read"), ("replicasets", "apps", "list", None, "list replicasets", "read"),
    ("statefulsets", "apps", "list", None, "list statefulsets", "read"), ("daemonsets", "apps", "list", None, "list daemonsets", "read"),
    ("jobs", "batch", "list", None, "list jobs", "read"), ("cronjobs", "batch", "list", None, "list cronjobs", "read"),
    ("events", "", "list", None, "list events", "read"), ("events", "", "watch", None, "watch events", "read"),
    ("ingresses", "networking.k8s.io", "list", None, "list ingresses", "read"), ("networkpolicies", "networking.k8s.io", "list", None, "list networkpolicies", "read"),
    ("horizontalpodautoscalers", "autoscaling", "list", None, "list HPAs", "read"),
    ("persistentvolumeclaims", "", "list", None, "list PVCs", "read"), ("persistentvolumes", "", "list", None, "list PVs", "read"),
    ("clusterrolebindings", "rbac.authorization.k8s.io", "list", None, "list clusterrolebindings (posture)", "read"),
    ("pods", "metrics.k8s.io", "list", None, "pod metrics (metrics.k8s.io)", "read"), ("nodes", "metrics.k8s.io", "list", None, "node metrics (metrics.k8s.io)", "read"),
    ("secrets", "", "list", None, "list secrets (should be DENIED for a read-only account)", "never"),
    ("pods", "", "delete", None, "delete pods (restart)", "operator"),
    ("deployments", "apps", "patch", None, "rollout restart deployments", "operator"),
    ("deployments", "apps", "patch", "scale", "scale deployments", "operator"),
    ("statefulsets", "apps", "patch", "scale", "scale statefulsets", "operator"),
    ("nodes", "", "patch", None, "cordon / uncordon nodes", "operator"),
]


def _dump(docs: list[dict]) -> str:
    return "---\n".join(yaml.safe_dump(d, sort_keys=False, default_flow_style=False) for d in docs)


def readonly_yaml() -> str:
    """Namespace + ServiceAccount + read-only ClusterRole + ClusterRoleBinding + long-lived token Secret."""
    return _dump([
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": SA, "namespace": NS}},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": READ_ROLE, "labels": {"app.kubernetes.io/part-of": "guardlynx"}},
         "rules": READ_RULES},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": READ_ROLE},
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": READ_ROLE},
         "subjects": [{"kind": "ServiceAccount", "name": SA, "namespace": NS}]},
        {"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/service-account-token",
         "metadata": {"name": TOKEN_SECRET, "namespace": NS, "annotations": {"kubernetes.io/service-account.name": SA}}},
    ])


def operator_yaml() -> str:
    """Optional: lets the same ServiceAccount delete pods, restart / scale workloads and cordon nodes."""
    return _dump([
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": OP_ROLE, "labels": {"app.kubernetes.io/part-of": "guardlynx"}},
         "rules": OPERATOR_RULES},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": OP_ROLE},
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": OP_ROLE},
         "subjects": [{"kind": "ServiceAccount", "name": SA, "namespace": NS}]},
    ])


def _bash(i: str, label: str, cmd: str, what: str) -> dict:
    return {"id": i, "os": "linux", "shell": "bash", "label": label, "command": cmd, "what": what}


def _ps(i: str, label: str, cmd: str, what: str) -> dict:
    return {"id": i, "os": "windows", "shell": "powershell", "label": label, "command": cmd, "what": what}


def setup_commands() -> list[dict]:
    """kubectl commands for an admin workstation with cluster-admin access (Linux - bash, Windows - PowerShell)."""
    jp_token = "'{.data.token}'"
    jp_ca = "'{.data.ca\\.crt}'"
    jp_server = "'{.clusters[0].cluster.server}'"
    sh, pw = "Linux - bash (admin workstation with kubectl)", "Windows - PowerShell (admin workstation with kubectl)"
    return [
        _bash("ro-apply", f"{sh}: create the read-only account", "kubectl apply -f guardlynx-k8s-readonly.yaml",
              "Creates namespace guardlynx, ServiceAccount guardlynx-reader, ClusterRole guardlynx-readonly (get/list/watch, no Secrets) and its token Secret."),
        _bash("ro-token", f"{sh}: print the token", f"kubectl -n {NS} get secret {TOKEN_SECRET} -o jsonpath={jp_token} | base64 -d; echo",
              "Paste it into Bearer token. It does not expire; delete the Secret to revoke it."),
        _bash("ro-ca", f"{sh}: print the cluster CA", f"kubectl -n {NS} get secret {TOKEN_SECRET} -o jsonpath={jp_ca} | base64 -d",
              "Paste it into CA bundle (PEM)."),
        _bash("ro-server", f"{sh}: print the API server URL", f"kubectl config view --minify -o jsonpath={jp_server}; echo",
              "Paste it into API server URL. The RADIS server must reach this address (private endpoints: same VCN / VPC or a proxy)."),
        _bash("ro-short", f"{sh}: (alternative) time-limited token", f"kubectl -n {NS} create token {SA} --duration=8760h",
              "TokenRequest token, preferred by the Kubernetes docs; the cluster may shorten the duration. Edit the cluster and paste a new one before it expires."),
        _bash("op-apply", f"{sh}: (optional) allow actions", "kubectl apply -f guardlynx-k8s-operator.yaml",
              "Adds ClusterRole guardlynx-operator: delete pods, rollout restart / scale workloads, cordon / uncordon nodes. Without it the console's actions are refused by the cluster."),
        _ps("ro-apply-w", f"{pw}: create the read-only account", "kubectl apply -f guardlynx-k8s-readonly.yaml", "Same as the Linux card."),
        _ps("ro-token-w", f"{pw}: print the token",
            f"[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String((kubectl -n {NS} get secret {TOKEN_SECRET} -o jsonpath={jp_token})))",
            "Paste it into Bearer token."),
        _ps("ro-ca-w", f"{pw}: print the cluster CA",
            f"[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String((kubectl -n {NS} get secret {TOKEN_SECRET} -o jsonpath={jp_ca})))",
            "Paste it into CA bundle (PEM)."),
        _ps("ro-server-w", f"{pw}: print the API server URL", f"kubectl config view --minify -o jsonpath={jp_server}", "Paste it into API server URL."),
        _ps("op-apply-w", f"{pw}: (optional) allow actions", "kubectl apply -f guardlynx-k8s-operator.yaml", "Same as the Linux card."),
    ]


PROVIDERS = [
    {"id": "oke", "label": "Oracle OKE",
     "kubeconfig": "oci ce cluster create-kubeconfig --cluster-id <cluster OCID> --file $HOME/.kube/config --region <region> --token-version 2.0.0 --kube-endpoint PUBLIC_ENDPOINT",
     "note": "The OKE kubeconfig authenticates with the exec plugin 'oci ce cluster generate-token' - not usable from the RADIS server. "
             "Get the kubeconfig once on an admin workstation, run the read-only commands, and use the service-account token. "
             "For a private API endpoint the RADIS VM must be in (or peered with) the cluster VCN, with an NSG rule allowing it to port 6443."},
    {"id": "eks", "label": "Amazon EKS",
     "kubeconfig": "aws eks update-kubeconfig --region <region> --name <cluster>",
     "note": "The EKS kubeconfig uses the exec plugin 'aws eks get-token' - not usable from the server. Service-account tokens are accepted by EKS; "
             "for a private endpoint allow the RADIS server in the cluster security group (443)."},
    {"id": "aks", "label": "Azure AKS",
     "kubeconfig": "az aks get-credentials --resource-group <rg> --name <cluster>",
     "note": "With Microsoft Entra ID integration the kubeconfig uses kubelogin (exec) - use the service-account token. "
             "A local-account kubeconfig (client certificate) can be uploaded as is, but a read-only token is preferred. "
             "If 'authorized IP ranges' is on, add the RADIS server's public IP."},
    {"id": "gke", "label": "Google GKE",
     "kubeconfig": "gcloud container clusters get-credentials <cluster> --region <region>",
     "note": "GKE kubeconfigs use the exec plugin gke-gcloud-auth-plugin - use the service-account token. "
             "With 'control plane authorized networks' add the RADIS server's address."},
    {"id": "self", "label": "Self-managed (kubeadm, k3s, RKE2, OpenShift)",
     "kubeconfig": "kubectl config view --raw --flatten --minify",
     "note": "A flattened kubeconfig with a client certificate or token can be uploaded directly (pick the context). "
             "Do not upload admin.conf (cluster-admin): create the read-only account and use its token."},
]

EXEC_NOTE = ("exec and auth-provider plugins (aws eks get-token, gke-gcloud-auth-plugin, kubelogin, oci ce cluster generate-token) are not "
             "supported: the RADIS server cannot run the cloud CLIs. Use a read-only service-account token.")


def help_payload() -> dict:
    return {"readonly_yaml": readonly_yaml(), "operator_yaml": operator_yaml(), "commands": setup_commands(), "providers": PROVIDERS,
            "exec_note": EXEC_NOTE, "checks": [{"resource": r, "group": g, "verb": v, "subresource": s, "label": l, "for": f} for r, g, v, s, l, f in CHECKS],
            "namespace": NS, "service_account": SA,
            "agent_note": "Agent on each node: the RADIS Linux agent runs as a DaemonSet (hostPID, read-only /proc, cgroups, pod logs and the CRI socket) "
                          "and reports processes, network flows and container logs per pod. Nodes appear as agents named <cluster>-<nodeName>. "
                          "Use it with API mode ('both') for the full picture: the API gives workloads, events and metrics, the agent what happens inside the pods.",
            "macos": "macOS is not supported (no RADIS-Agent and no kubectl instructions for macOS here)."}
