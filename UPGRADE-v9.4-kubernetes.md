# RADIS v9.4 — Kubernetes monitoring

New page under **Monitoring → Kubernetes** (`/app/kubernetes`). Every cluster is monitored in one of three modes,
chosen per cluster and changeable later (Edit):

| Mode | What it needs | What it gives |
|---|---|---|
| **API** | a read-only service-account token (or a kubeconfig context with a token / client certificate) and network access from the RADIS server to the API server | nodes, namespaces, workloads, pods, services, ingresses, network policies, HPAs, PVCs, events, CPU / memory (metrics.k8s.io), live pod logs, posture, actions |
| **Agent on each node** | the RADIS Linux agent deployed as a DaemonSet (built by the Containers area in 9.4) | processes, network flows and container logs **inside** the pods; nodes appear as agents named `<cluster>-<nodeName>` |
| **Both** (recommended) | both of the above | everything; the service map then shows observed flows between workloads |

## What is new
* **Clusters** — cards with mode, Kubernetes version, nodes ready, pods by phase, crash-looping pods, warnings in the
  last hour and node agents online; Test / Sync / Edit / Delete (in-page confirmation).
* **Add cluster** wizard (Save / Cancel): name (a DNS label — node agents name themselves `<name>-<node>`), mode,
  API server URL + CA bundle + bearer token, **or** an uploaded kubeconfig (Read contexts → pick one), TLS verification
  (on by default; turning it off shows a warning), optional HTTP(S) proxy, namespaces to watch. *Agent on each node*
  shows the DaemonSet YAML from `GET /api/v1/containers/k8s/daemonset.yaml?cluster=&server=` (Containers area) with
  Copy / Download and the `kubectl apply -f` command card (Linux - bash). If that endpoint is not on the server yet the
  panel says so (HTTP 404) instead of failing.
* **Test** runs one `SelfSubjectAccessReview` per permission the monitoring needs, the operator permissions, and
  `list secrets` (must be **denied** for a read-only account), plus the `SelfSubjectRulesReview` of the first
  namespace and metrics.k8s.io discovery, and shows which permissions work.
* **Cluster views**: Overview (KPIs, CPU / memory / pods-by-status charts with *Add to dashboard*, problem pods,
  unhealthy workloads, most restarts, namespaces, latest warnings), Nodes (usage vs allocatable, pods, pressure,
  node agent; cordon / uncordon), Workloads (Deployments, StatefulSets, DaemonSets, Jobs, CronJobs with replicas,
  status, restarts, images, age; HPAs and PVCs; rollout restart / scale), Pods (filters in the URL: namespace,
  status incl. "problems only", node, workload, search), Services & Ingress (endpoints ready / total, ingress rules,
  network policies), Events, Security (posture findings), **Service map** (Ingress → Service → workload from
  EndpointSlices, plus the node agents' flows; clock `?at=` with day / minute slider, play and a 1 / 5 / 15 / 60 min
  window).
* **Pod drill-down** (drawer): containers (image, state, restarts, last termination reason / exit code, requests /
  limits vs usage), **Logs** (container, tail, since, previous container, regex search, follow, download), Events,
  **YAML** (read-only, live from the API; `managedFields`, the last-applied annotation and env values whose name looks
  secret are redacted), Metrics, and **Processes, network & container logs (node agent)** →
  `/app/containers?k8s_cluster=&namespace=&pod=` (Containers page).
* **Actions** (admin / analyst with write access to Kubernetes, the cluster's **operator** ClusterRole, in-page
  confirmation by typing the object name, audited): delete pod (its controller recreates it), rollout restart
  (Deployment / StatefulSet / DaemonSet), scale (Deployment / StatefulSet), cordon / uncordon node.
* **Detection rules** (Policies → Detection rules; installed on the first sweep): `K8S-POD-CRASHLOOP`,
  `K8S-NODE-NOTREADY`, `K8S-DEPLOY-UNAVAILABLE`, `K8S-OOMKILLED`, `K8S-PRIVILEGED-POD`, `K8S-HOSTPATH-MOUNT`,
  `K8S-CLUSTER-ADMIN-BINDING` (posture), `K8S-API-UNREACHABLE`. Alerts carry agent `k8s:<cluster>` and
  `<namespace>/<object>` as entity; one alert per entity and window. `ignore_namespaces` (default `kube-system`)
  keeps system DaemonSets that legitimately use privileged / hostPath out of the alerts (still listed, low severity).
* **Dashboards**: new source `k8s` (pods by status, restarts, nodes ready, CPU / memory per cluster / namespace /
  node / pod / container); panels are created from the Kubernetes page (*Add to dashboard*) and can be edited in the
  builder (metric, aggregation, group-by). The read-only SQL mode may read `k8s_objects`, `k8s_events`, `k8s_metrics`
  (never `k8s_clusters`, which holds the encrypted credentials).
* **RBAC**: new module `kubernetes` ("Kubernetes (clusters, pods, logs, actions)"), routes `/api/v1/k8s/*`. Built-in
  roles get it automatically (admin / analyst: write; operator / read-only / auditor: read). Custom roles saved before
  9.4 have it as *none* until edited on Users → Roles. Like the other agent-data pages it is not yet filtered by
  agent scope, so users limited to some sites / groups / agents cannot open it.

## Server
* New tables (created at startup; `tools/upgrade-sql.py` generates the SQL for DBAs): `k8s_clusters`, `k8s_objects`,
  `k8s_events`, `k8s_metrics`. With TimescaleDB, `k8s_events` and `k8s_metrics` become hypertables with the events /
  metrics retention. No column is added to existing tables.
* New env key: `K8S_ENABLED=0` disables the API collector loop (default on). Retention follows
  `METRICS_RETENTION_DAYS` / `EVENT_RETENTION_DAYS`; deleted inventory rows are purged after 30 days.
* The collector runs inside the API process under a PostgreSQL advisory lock (one replica collects): every 15 s,
  inventory every 60 s (list with `limit` / `continue`, diffed by `metadata.resourceVersion`), events every pass (watch
  from the stored resourceVersion; `410 Gone` → list again), metrics.k8s.io every 60 s, logs only on demand (≤ 5000
  lines / 2 MB per read).
* Outbound HTTPS from the RADIS server to each cluster's API server (usually TCP 6443 or 443). Private API
  endpoints (OKE / EKS / AKS / GKE) need the RADIS VM in a peered network or an HTTP(S) proxy (per cluster).
* Credentials (token, client certificate + key, CA) are Fernet-encrypted with `CRED_ENC_KEY`, never returned by the
  API, never logged and never written to the audit log. Log reads, Test, Sync, edits and every action are audited.

## What to prepare in each cluster (API mode)
Run from an admin workstation where `kubectl` already works (the console's Help shows the same, with Copy buttons):

* **Linux - bash (admin workstation with kubectl)**: `kubectl apply -f guardlynx-k8s-readonly.yaml`
  (download it in the wizard) — creates namespace `guardlynx`, ServiceAccount `guardlynx-reader`, ClusterRole
  `guardlynx-readonly` (get / list / watch on nodes, namespaces, pods, pods/log, services, endpoints, endpointslices,
  deployments, replicasets, statefulsets, daemonsets, jobs, cronjobs, events, ingresses, networkpolicies, HPAs,
  PVCs, PVs, clusterrolebindings / rolebindings for the posture check, metrics.k8s.io; **no Secrets**) and a long-lived
  token Secret.
* Print the token: `kubectl -n guardlynx get secret guardlynx-reader-token -o jsonpath='{.data.token}' | base64 -d`
* Print the CA: `kubectl -n guardlynx get secret guardlynx-reader-token -o jsonpath='{.data.ca\.crt}' | base64 -d`
* Print the API server URL: `kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'`
* Optional, for the console's actions: `kubectl apply -f guardlynx-k8s-operator.yaml` (ClusterRole
  `guardlynx-operator`: delete pods, patch deployments / statefulsets / daemonsets and their `scale`, patch nodes).
* Windows - PowerShell variants are in the wizard. macOS is not supported (no instructions for it here).

The Kubernetes docs prefer short-lived TokenRequest tokens (`kubectl -n guardlynx create token guardlynx-reader
--duration=8760h`); that works too, but the cluster may shorten the duration and the token must be pasted again
(Edit) before it expires — `K8S-API-UNREACHABLE` fires when it does.

### kubeconfig and managed clusters
A kubeconfig with an embedded token or client certificate (`kubectl config view --raw --flatten --minify`) can be
uploaded and a context picked. **exec and auth-provider plugins are not supported** — the RADIS server cannot run
the cloud CLIs — and file references (`certificate-authority`, `client-certificate`, `client-key`, `tokenFile`) are
refused with the export command. That is the case for the default kubeconfigs of:
* **Oracle OKE** (`oci ce cluster generate-token`), **Amazon EKS** (`aws eks get-token`), **Google GKE**
  (`gke-gcloud-auth-plugin`), **Azure AKS** with Entra ID (`kubelogin`) → use the service-account token above.
  AKS local-account kubeconfigs (client certificate) work as uploaded, but a read-only token is preferred.
* **Self-managed** (kubeadm, k3s, RKE2, OpenShift): do not upload `admin.conf` (cluster-admin); create the read-only
  account.
* Firewalls: OKE private endpoint → NSG rule from the RADIS VM to 6443; EKS → cluster security group 443; AKS
  "authorized IP ranges" / GKE "authorized networks" → add the RADIS server's address.

## Agent on each node
Deploy the DaemonSet from the wizard (Containers area, see `UPGRADE-v9.4-containers.md` for the image build / push to
OCIR / ECR / ACR / GCR and its permissions). Nodes then appear on the Agents page as `<cluster>-<nodeName>` and on the
cluster's Nodes tab; the pod drill-down links to the Containers page for processes, network and container logs; the
service map adds the observed flows (pod and service IPs from the API inventory are mapped to workloads; with agent
mode only, the map shows what the agents report).

## Kubernetes API behaviour relied on (kubernetes.io)
* List chunking with `limit` / `continue`, constant list `resourceVersion`, expired continue token → `410 Gone` and
  restart the list; watch with `resourceVersion`, `allowWatchBookmarks`, `410 Gone` → clear, list, watch again —
  "Kubernetes API Concepts" (kubernetes.io/docs/reference/using-api/api-concepts).
* `SelfSubjectAccessReview` / `SelfSubjectRulesReview` (`authorization.k8s.io/v1`; the rules review "should NOT be
  used ... to drive authorization decisions" — Test shows it for information) — kubernetes.io/docs/reference/kubernetes-api/authorization-resources/.
* Pod log: `GET /api/v1/namespaces/{namespace}/pods/{name}/log` with `container`, `limitBytes`, `previous`,
  `sinceSeconds`, `tailLines`, `timestamps`; `DELETE /api/v1/namespaces/{namespace}/pods/{name}`; ContainerStatus
  `restartCount`, `state`, `lastState` (terminated `reason`, `exitCode`) — kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1.
* kubeconfig v1 fields (`certificate-authority-data`, `insecure-skip-tls-verify`, `proxy-url` with http / https /
  socks5, `token`, `client-certificate-data`, `client-key-data`, `exec`, `auth-provider`) —
  kubernetes.io/docs/reference/config-api/kubeconfig.v1. socks5 proxies are refused by RADIS (HTTP(S) only).
* Long-lived token Secret (`type: kubernetes.io/service-account-token`, annotation
  `kubernetes.io/service-account.name`) and `kubectl create token --duration` — kubernetes.io/docs/tasks/configure-pod-container/configure-service-account.
* Metrics API: node / pod usage (`usage.cpu`, `usage.memory`, pod `containers[].usage`), needs metrics-server; the
  current docs show `metrics.k8s.io/v1`, most clusters serve `v1beta1` — RADIS uses the group's preferred version
  from discovery — kubernetes.io/docs/tasks/debug/debug-cluster/resource-metrics-pipeline.
* `kubectl.kubernetes.io/restartedAt` on the pod template (what `kubectl rollout restart` patches),
  `node.kubernetes.io/unschedulable` — kubernetes.io/docs/reference/labels-annotations-taints; cordon / uncordon
  set `spec.unschedulable` like `kubectl cordon` (kubernetes.io/docs/tasks/administer-cluster/safely-drain-node).

## Limits
* Tested against a fake API server (unit / integration tests and the sandbox screenshots) — no `kind` / `k3s` /
  real managed cluster was available in the build sandbox.
* `tls-server-name` from a kubeconfig is not honoured (the URL's host name must match the API server certificate).
* Watches are short (2 s per pass, every 15 s) rather than long-lived streams: events arrive within ~15 s.
* Very large clusters: one inventory pass lists every kind every 60 s (paged, 500 per page, unchanged objects are not
  rewritten); limit the namespaces on the cluster if needed.
