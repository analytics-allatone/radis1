# RADIS v9.4 — Containers (Docker, Podman, containerd, CRI-O) and the Kubernetes node agent

Customer request: *"add docker and containers"*, *"monitor kubernetes and inside pods and its workflow with processes,
logs, flow"*. v9.4 adds **Monitoring → Containers** (`/app/containers`) and the agent's container layer. Kubernetes is
monitored two ways that work together: the **agent on every node** (this guide, a DaemonSet) and the **Kubernetes API**
(Monitoring → Kubernetes, `UPGRADE-v9.4-kubernetes.md`). The Kubernetes page links to this page for a pod's processes,
logs and network.

| Where | What |
|---|---|
| Containers → **Containers** | every container the agents report: runtime, image + digest, state, restarts, privileged, CPU / memory / network, Kubernetes namespace / pod / workload; filters in the URL (`agent`, `runtime`, `state`, `image`, `namespace`, `pod`, `k8s_cluster`, `q`) |
| a container | **Overview** (ports, mounts, addresses, labels, CPU / memory / network charts) · **Processes** (host PIDs, Kill, Trace) · **Logs** (tail, follow, search, download) · **Network** (listening sockets, connections, peers resolved to other containers / hosts / internet) · **Events** (lifecycle + CONTAINER-* alerts + process starts) · **Actions** (stop, start, restart, kill, pause, unpause; CRI: stop, kill, remove) |
| Containers → **Hosts** | agents with a runtime: runtimes found (version, endpoint) and why the others are absent, Kubernetes cluster / node, Refresh |
| Containers → **Flow map** | container ↔ container ↔ outside, per host / cluster / namespace, grouped by container, pod or workload, on the console clock (`?at=`, the same clock as Cloud monitoring flows) |
| Containers → **Kubernetes nodes** | the DaemonSet manifest (a new enrollment token in each one, never stored), build / apply command cards, clusters with their node agents, Rotate / Revoke token |
| XDR → Desktops → a desktop → **Containers** | the containers of that machine |

Nothing is sample data: a host without a container runtime sends nothing and every empty state says what to enable.

## 1. Upgrade

**Server** (Linux - bash, in the RADIS folder): the usual `bash update.sh ~/sentinel-agent-v9.4.zip --yes`. No new
Python package. `AUTO_CREATE_TABLES=true` creates the new tables and columns at start (section 6); by hand, apply the
release's `upgrade-v9.4.sql`.

**Agents → 9.4.** Containers need agents 9.4 (Linux and Windows). Upgrade from Administration → Agent updates. Older
agents keep working; the container commands answer "the agent is older than 9.4 … upgrade it".

## 2. Container runtimes on a host (agent service)

The agent finds what exists on the machine every 10 minutes and **never requires, installs or starts anything**:

| Runtime | How the agent talks to it | Verified against |
|---|---|---|
| Docker Engine | Docker Engine API v1.43 over `unix:///var/run/docker.sock` (Linux) / `npipe:////./pipe/docker_engine` (Windows); `DOCKER_HOST` (unix / npipe) is honoured | Docker Engine API v1.43 reference (moby `api/swagger.yaml` of Docker 24.0, basePath `/v1.43`); a real Docker 29.9 daemon in the build sandbox |
| Podman | the Docker-compatible API on `/run/podman/podman.sock` (rootful) and every `/run/user/<uid>/podman/podman.sock` (rootless); without a socket `podman ps -a --format json`, `podman inspect`, `podman logs` | `podman-system-service(1)` and `podman-ps(1)` (docs.podman.io) |
| containerd, CRI-O | `crictl --runtime-endpoint …` (`ps -a -o json`, `inspect -o json`, `stats -o json`, `logs`, `stop`, `rm`); endpoint from `CONTAINER_RUNTIME_ENDPOINT`, `/etc/crictl.yaml`, else `/run/containerd/containerd.sock`, `/run/crio/crio.sock`, `/run/k3s/containerd/containerd.sock` | kubernetes-sigs/cri-tools `docs/crictl.md` and source, CRI `api.proto` (k8s.io/cri-api) |

What the agent sends (`.env` keys in brackets, defaults shown):

* **Inventory** every 60 s (`CONTAINER_INVENTORY_SECONDS`) — sent only when something changed (state, restart count,
  image, …) or every 15 minutes as a keep-alive. Environment variables are never sent (only their names, on Inspect).
* **Stats** every 30 s (`CONTAINER_STATS_SECONDS`): CPU % of one core, memory in use (without inactive page cache, like
  `docker stats`) and limit, network bytes/s, PIDs — from the container's cgroup (v1 and v2) and
  `/proc/<pid>/net/dev` on Linux, else from the runtime (Docker stats one-shot, `crictl stats`).
* **Flows** every 10 s (`CONTAINER_NET_SECONDS`, at most `CONTAINER_NET_MAX_EVENTS`=500 per pass), Linux: the sockets of
  each container network namespace (`/proc/<pid>/net/tcp|tcp6|udp|udp6`; the host-wide table does not show them) — new
  connections and listening sockets become ordinary network events with the process and the container.
* **Attribution**: every process and network event of a process inside a container carries `container_id`,
  `container_name`, `k8s_namespace`, `k8s_pod` (PID → `/proc/<pid>/cgroup` → container id; Docker, Podman, containerd and
  CRI-O layouts, cgroup v1 and v2, private cgroup namespaces).
* `CONTAINERS_ENABLED=0` turns all of it off on one agent.

**Permissions.** The agent already runs as **root** (Linux systemd service) / **LocalSystem** (Windows) and needs nothing
more. Do **not** run it as a normal user in the `docker` group instead: membership of `docker` (or access to any
runtime socket) is root-equivalent — whoever can talk to the socket can start a privileged container that mounts `/`.

**Podman.** The API needs the socket unit: Linux - bash as root: `systemctl enable --now podman.socket`. Rootless
Podman of a user: as that user `systemctl --user enable --now podman.socket` and, as root, `loginctl enable-linger
<user>` so the socket exists without a login session; the agent then finds `/run/user/<uid>/podman/podman.sock`.
Without any socket the agent falls back to the `podman` command, which only sees root's containers. **SELinux**
(RHEL / Oracle Linux, enforcing): the agent runs as a root systemd service (`unconfined_service_t`) and may connect to
`container_runtime_t` sockets — nothing to change. If you confine the agent with your own policy, allow it
`connectto` on `container_runtime_t` / `container_var_run_t` and read access to `/proc` and `/sys/fs/cgroup`; check
with `ausearch -m avc -ts recent` after enabling.

**containerd / CRI-O hosts** need `crictl` on the PATH (it ships with kubeadm / OKE / EKS node images; else install
the cri-tools package or the release binary). The Hosts tab says "… exists but crictl is not installed" otherwise.

**Windows.** Docker Engine / Docker Desktop through the named pipe: inventory, stats, logs, actions. Docker Desktop runs
Linux containers in a VM, so their PIDs are not host PIDs: Processes uses the runtime's `top`, Kill inside a container
and flows are Linux only. macOS is not supported.

## 3. Kubernetes: the agent on every node (DaemonSet)

The Linux agent runs as a DaemonSet: `hostPID` (every process of the node), `hostNetwork` (the node's connections),
read-only mounts of `/proc`, `/sys/fs/cgroup`, `/var/log/pods`, `/var/log/containers` and the runtime socket,
tolerations for every taint, a ServiceAccount whose ClusterRole may only **get nodes** and **get / list pods** (its own
node's info and the owner workload of the pods on it). Linux capabilities: drop ALL, add `SYS_PTRACE` (read other
processes' `/proc` entries — file descriptors and network namespaces), `DAC_READ_SEARCH` (root-only files such as pod
logs) and `KILL` (Kill from the console); SELinux type `spc_t` and AppArmor `unconfined` so the reads are not blocked.
Clusters whose policy (Pod Security Admission, Gatekeeper, OpenShift SCC) refuses this need the namespace labelled
`pod-security.kubernetes.io/enforce=privileged` (or the SCC `privileged` for the service account); tick *privileged*
only if even the minimal capabilities are refused.

1. **Build and push the image once per agent version** (Linux - bash, in the RADIS folder, Docker or Podman):

   ```bash
   cd k8s && cp ../src/binaries/linux_agent . 
   docker build -t <registry>/guardlynx/node-agent:9.4.0 . && docker push <registry>/guardlynx/node-agent:9.4.0
   ```

   `k8s/Dockerfile` (base `oraclelinux:8-slim`, the glibc-2.17 Linux agent binary, `crictl` v1.31.1 with its published
   sha256, curl) and `k8s/entrypoint.sh`. Registries: OCIR `<region>.ocir.io/<tenancy-namespace>/…` (`docker login
   <region>.ocir.io` with an auth token), ECR `<account>.dkr.ecr.<region>.amazonaws.com/…`, ACR `<name>.azurecr.io/…`,
   Artifact Registry `<region>-docker.pkg.dev/<project>/<repo>/…`. Private registries need an `imagePullSecrets` entry
   added to the DaemonSet.
2. **Containers → Kubernetes nodes**: cluster name (lower-case, `prod-oke`), the RADIS address the nodes reach
   (same rules as the Installation page), the image, the runtime (containerd — OKE / EKS / AKS / GKE / kubeadm; CRI-O —
   OpenShift / OLCNE; k3s; Docker), optional agent group → **Show manifest** → Copy / Download. Or
   `GET /api/v1/containers/k8s/daemonset.yaml?cluster=prod-oke&server=siem.example.com&image=…` (admin). Setting
   `CONTAINERS_NODE_AGENT_IMAGE` on the server makes that image the default.
3. Linux - bash (or Windows - PowerShell) on a machine with kubectl for the cluster:
   `kubectl apply -f guardlynx-node-agent.yaml && kubectl -n guardlynx rollout status daemonset/guardlynx-node-agent`.
4. Each pod enrolls with `POST /api/v1/containers/k8s/enroll` (token from the Secret, node name from the downward
   API) as **`<cluster>-<nodeName>`**, writes the agent's `.env` and starts the agent. A pod restart enrolls again (the
   broker password is renewed); nothing is kept on the node. The agents appear under Hosts with cluster and node; every
   event they send carries `k8s_cluster` / `k8s_node` (stored on the agent row).

The manifest contains an enrollment token — keep it private. Since 9.4.1 every manifest carries a **new** token that
RADIS does not keep (only its SHA-256) and cannot show again, so save the file when you create it. Tokens in
manifests made earlier keep working, because node pods enroll again at every restart with the Secret they have.
**Rotate** invalidates every token of the cluster (running agents keep reporting; a node pod that restarts needs a
new Secret, so create the manifest again and apply it); **Revoke** stops all enrollments. A node name already used by a machine
that is not a node of that cluster is refused (409). HTTPS with a private CA: mount the CA file and set
`GUARDLYNX_CA_FILE`; MQTT over TLS with a private CA: `MQTT_CA_FILE` (both are passed through to the agent).

## 4. Rules

| Rule | Fires when | Default |
|---|---|---|
| `CONTAINER-RESTART-LOOP` | a container restarted `restarts` times within `window_minutes` (Docker / Podman RestartCount; Kubernetes restartCount, counted across the new container ids the kubelet creates) | 3 in 15 min, severity 3 |
| `CONTAINER-PRIVILEGED-NEW` | a privileged container appears (new, or became privileged) | severity 4 |
| `CONTAINER-OOM` | a container was killed out of memory (`State.OOMKilled` / CRI reason `OOMKilled`) — once per kill | severity 3 |

Tunable on the Detections page like every rule; the Events allowlist applies.

## 5. Who may do what

New RBAC module **Containers** (`containers`, Monitoring, agent data). Built-in roles get it like every module; custom
roles saved before 9.4 fall back to their **XDR Desktops** level (server and console). Reading lists, drill-downs,
processes and logs needs read; actions, Kill in a container and Refresh need write **and** the admin or analyst role;
Kill also needs write on Response actions; the DaemonSet manifest, Rotate and Revoke are admin-only. Users limited to
some sites / groups / agents see only their agents' containers, hosts and flows. Audited: `containers.logs` (every
log read — logs can hold personal or secret data), `containers.action`, `containers.kill_process` (also in the
Response action history), `containers.refresh`, `containers.k8s.daemonset`, `.rotate`, `.revoke`, `.enroll`.

## 6. Reference

**New settings (optional):** server `CONTAINERS_NODE_AGENT_IMAGE`; agent `.env` `CONTAINERS_ENABLED`,
`CONTAINER_INVENTORY_SECONDS`, `CONTAINER_STATS_SECONDS`, `CONTAINER_NET_SECONDS`, `CONTAINER_NET_MAX_EVENTS`,
`HOST_PROC`, `HOST_CGROUP_ROOT` (set by the DaemonSet); DaemonSet env `GUARDLYNX_SERVER_URL`, `GUARDLYNX_ENROLL_TOKEN`,
`GUARDLYNX_K8S_CLUSTER`, `NODE_NAME`, `GUARDLYNX_CA_FILE`.

**Tables:** `container_hosts`, `containers`, `container_stats` (hypertable on `ts`), `container_events` (hypertable on
`ts`), `k8s_node_enrollments`. **Columns:** `agents.k8s_cluster`, `agents.k8s_node`; `process_events` and
`network_events`: `container_id`, `container_name`, `k8s_namespace`, `k8s_pod` (partial indexes
`ix_process_events_container_ts`, `ix_network_events_container_ts`).

**Endpoints** (`/api/v1`): `GET /containers` (data.containers, summary, options; `?k8s_cluster=&namespace=&pod=` is the
Kubernetes page's link), `GET /containers/hosts`, `GET /containers/flow-map`, `GET /containers/agent/{agent}/{id}`,
`…/stats`, `…/network`, `…/inspect`, `…/processes`, `…/logs` (`format=text` downloads), `POST …/action`,
`POST …/kill-process`, `POST /containers/agent/{agent}/refresh`, `GET /containers/k8s/daemonset.yaml`,
`GET /containers/k8s/clusters`, `POST /containers/k8s/clusters/{cluster}/rotate|revoke`, `POST /containers/k8s/enroll`
(no login; the cluster token).

**Agent commands:** `container_list`, `container_inspect`, `container_processes`, `container_logs` (tail ≤ 5000 lines,
≤ 2 MB, ANSI / control characters removed), `container_action`, `container_kill_process` (checks the PID is in that
container, then the Response kill with its safety checks — the agent and system-critical programs such as `sh` are
refused).

## 7. Not tested against real systems

Run for real in the build sandbox: a Docker 29.9 daemon (private socket) with real containers — inventory, stats,
logs, inspect, pause / unpause / restart / stop / start, Kill inside a container, a crash-looping container
(CONTAINER-RESTART-LOOP), an OOM-killed container (CONTAINER-OOM), a privileged container (CONTAINER-PRIVILEGED-NEW),
container ↔ container HTTP flows on a bridge network (flow map), all through a real 9.4 Linux agent process, a
Mosquitto broker and the API; the node-agent entrypoint against the real enroll endpoint. **Not** run against real
systems (built from the documentation above and tested with recorded answers / fake binaries): Podman (API and CLI),
containerd / CRI-O through crictl, a Kubernetes cluster (the DaemonSet YAML is validated with PyYAML, not applied),
building the node-agent image (no registry access from the sandbox), Docker on Windows (named pipe), rootless Podman,
SELinux-enforcing hosts. Pilot the DaemonSet on one non-production cluster first.
