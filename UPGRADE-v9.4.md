# GuardLynx v9.4 — what changed and how to upgrade

v9.4 answers the list of 7 Nov 2026 (WAF autoscaling, Docker and containers, Kubernetes, APM process workflow).
Each part has its own guide next to this file; read the one for a feature before you switch it on:

| Part | Where in the console | Guide |
|---|---|---|
| **WAF autoscaling**: HA groups scale out / in on load (CPU, memory, requests/s, connections, origin p95); scale-in drains and terminates the extra OCI nodes GuardLynx created | WAF → group card → **Scaling** | `UPGRADE-v9.4-autoscale.md` |
| **Containers**: Docker, Podman, containerd / CRI-O on every agent host — inventory, stats, processes (Kill / Trace), logs, network peers, flow map, actions; Kubernetes node agent (DaemonSet) | Monitoring → **Containers**; XDR → Desktops → Containers tab | `UPGRADE-v9.4-containers.md` |
| **Kubernetes**: clusters through the **API** (service-account token / kubeconfig), through the **agent on each node**, or **both** — nodes, workloads, pods, logs, events, metrics, posture, service map, actions | Monitoring → **Kubernetes** | `UPGRADE-v9.4-kubernetes.md` |
| **APM process workflow**: the processes behind a service, who they talk to and the database sessions behind each connection; Kill process, Cancel query / Kill session; recorded snapshots with "What changed" | APM → **Process workflow** | `UPGRADE-v9.4-apm-workflow.md` |

Also in 9.4: everything from 9.3.1 – 9.3.5 (see `UPGRADE-v9.3.md`), including Remove agent that really uninstalls.
`API-REFERENCE.md` (759 endpoints, 54 modules) and `upgrade-v9.4.sql` are regenerated from the code.

## 1. Upgrade — server, then agents

Linux - bash on the GuardLynx server:
```bash
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.4.2.zip --yes
```
or unzip `guardlynx-server-update-v9.4.2.zip` over the folder (from 9.3.x), then
`docker compose up -d --build`. No new Python packages, no compose changes.

* **Database.** `AUTO_CREATE_TABLES=true` creates the 13 new tables and the new columns at start (TimescaleDB
  hypertables `k8s_events`, `k8s_metrics`, `container_stats`, `container_events`). By hand:
  `psql -U <user> -d <db> -f upgrade-v9.4.sql` (additive, idempotent; applied twice to a 9.3 copy, rc 0 both times);
  Alembic `alembic upgrade head` (revision `0014_v94`).
* **Agents → 9.4.2.** Needed for containers, the APM process workflow and the Kubernetes node agent. Linux agents
  upgrade from Administration → Agent updates (Linux 9.4.2 is bundled). Windows: build the exe from
  `guardlynx-agent-9.4.2-windows.zip` with `build-and-install.ps1 -BuildOnly` and upload it; Windows agents on 9.3.4+
  then upgrade from the console, **older Windows agents need one install by hand** (they cannot replace themselves).
* **Nothing changes on WAF gateways** (the gateway package stays on its 9.3 version).

## 2. WAF autoscaling (summary)

Per group: mode **Off / Recommend only / Automatic**, min / max nodes, scheduled minimums, thresholds with windows,
cooldowns (out 5 min, in 15 min), step, max changes per hour. Automatic needs an OCI account on the group, an ACTIVE
network load balancer and one node added with Add node → Automatic (the template for new nodes); otherwise it
behaves as Recommend only and says what is missing. Scale-in only ever removes nodes the autoscaler created:
drain in the load balancer → wait for connections → remove backends → terminate the VM with its boot volume →
unregister. Any failure stops, undoes a drain, raises `WAF-AUTOSCALE-FAILED` and pauses the group. **Oracle bills
every VM until it is terminated — start in Recommend only for a day or two.** `WAF_AUTOSCALE=0` turns the loop off.

## 3. Containers and Kubernetes (summary)

* Hosts: Docker works as is (agent as root). Podman: `systemctl enable --now podman.socket` (rootless users also
  `loginctl enable-linger <user>`). containerd / CRI-O: `crictl` on the PATH.
* Kubernetes **API mode**: Kubernetes → + Add cluster → download `guardlynx-k8s-readonly.yaml`, apply it, paste the
  server URL, CA and token (or upload a kubeconfig); optional `guardlynx-k8s-operator.yaml` for the actions
  (restart / scale / cordon / delete pod). metrics-server for CPU / memory. The server needs HTTPS to the API server
  (OKE NSG 6443, EKS security group 443, AKS / GKE authorized ranges).
* Kubernetes **agent mode**: build and push the node-agent image from `k8s/` to your registry, then Containers →
  Kubernetes nodes (or the cluster wizard) gives the DaemonSet YAML and the `kubectl apply -f` command. Each node
  enrolls as `<cluster>-<node>`. Each manifest carries a new enrollment token that GuardLynx does not keep (SHA-256
  only) and cannot show again - save the file; earlier tokens keep working until Rotate.
* Rules: `CONTAINER-RESTART-LOOP`, `CONTAINER-PRIVILEGED-NEW`, `CONTAINER-OOM`, `K8S-POD-CRASHLOOP`,
  `K8S-NODE-NOTREADY`, `K8S-DEPLOY-UNAVAILABLE`, `K8S-OOMKILLED`, `K8S-PRIVILEGED-POD`, `K8S-HOSTPATH-MOUNT`,
  `K8S-CLUSTER-ADMIN-BINDING`, `K8S-API-UNREACHABLE`. `K8S_ENABLED=0` turns the API collector off.

## 4. APM process workflow (summary)

APM → Process workflow → pick the agent and the service. One request asks the agent (10 s) and, in parallel, the
peer and database agents; agents that do not answer, are older than 9.4 or are outside your scope are named and the
graph says it is partial. Kill process (analyst / admin), Cancel query / Kill session (admin). Database grants:

| Engine | See other users' sessions | Cancel / kill |
|---|---|---|
| PostgreSQL | `pg_read_all_stats` | `pg_signal_backend` |
| MySQL / MariaDB | `PROCESS` | `CONNECTION_ADMIN` (MySQL 8) / `SUPER` |
| Oracle | `SELECT` on `V_$SESSION`, `V_$PROCESS`, `V_$SQLSTATS` | `ALTER SYSTEM` |
| MongoDB | `clusterMonitor` | `hostManager` |

## 5. New settings (all optional)

Server: `WAF_AUTOSCALE`, `K8S_ENABLED`, `CONTAINERS_NODE_AGENT_IMAGE`, `APM_WORKFLOW_RECORDER`,
`APM_WORKFLOW_SNAPSHOT_MAX_KB`, `APM_WORKFLOW_RETENTION_DAYS`, `APM_WORKFLOW_MAX_MB`.
Agent: `CONTAINERS_ENABLED`, `CONTAINER_INVENTORY_SECONDS`, `CONTAINER_STATS_SECONDS`, `CONTAINER_NET_SECONDS`,
`CONTAINER_NET_MAX_EVENTS`, `HOST_PROC`, `HOST_CGROUP_ROOT`.

## 6. Database changes (additive)

Tables: `waf_scaling_policies`, `waf_scaling_actions`, `k8s_clusters`, `k8s_objects`, `k8s_events`, `k8s_metrics`,
`container_hosts`, `containers`, `container_stats`, `container_events`, `k8s_node_enrollments`,
`apm_workflow_settings`, `apm_workflow_snapshots`. Columns: `agents.k8s_cluster`, `agents.k8s_node`;
`container_id`, `container_name`, `k8s_namespace`, `k8s_pod` on `process_events` and `network_events`.
RBAC modules: `kubernetes`, `containers` (give existing custom roles read access if they should see the pages).

## 7. Fixed while integrating

* Container network peers now also resolve containers that exited in the last 7 days (a client that connected and
  then stopped was shown as an unknown address).

## 8. Not tested against real systems (pilot with the console open)

Real OCI scaling (all OCI calls ran against a simulator — start with Recommend only), a real Kubernetes cluster
(API mode ran against a simulated API server over TLS; the DaemonSet YAML is only parsed), the node-agent image
build, Podman, containerd / CRI-O, Windows containers, Oracle / MySQL / MongoDB session kill. Docker was tested for
real (inventory, stats, logs, actions, kill inside a container, flows, the three rules); the APM workflow was
tested for real on Linux with PostgreSQL.

## 9.4.1 — Kubernetes node-agent tokens are never stored or shown again (server only)

* 9.4.0 kept the cluster's enrollment token encrypted so the console could show the same DaemonSet manifest again.
  Now every manifest gets a **new** token; the server stores only SHA-256 hashes and never returns a token after the
  manifest that carries it. Earlier tokens stay valid (node pods re-enroll at every restart with their Secret) until
  **Rotate**, which invalidates all of them, or **Revoke**. The clusters list shows how many tokens are valid.
* Database: one new column `k8s_node_enrollments.token_hashes` (created at start; also in `upgrade-v9.4.sql`).
  Upgrading from 9.4.0: an existing token keeps working; its encrypted copy is deleted the next time a manifest is
  made for that cluster. Agents: no change (9.4.0).

## 9.4.2 — Windows upgrades on battery power, NSSM out of %TEMP%, two fixes (server + agents 9.4.2)

* **Windows upgrade "did not report version 9.4.0 within 10 minutes (it reports 9.3.4)"**: the update helper was
  registered with `schtasks /Create /SC ONCE`, whose defaults are "do not start on battery power". On a laptop
  running on battery the task stayed **Queued** (`schtasks /Query /TN GuardLynx-Update-<version> /V /FO LIST`), the
  agent had already answered "installing" and nothing happened. 9.4.2 agents register the task from XML that allows
  battery power, wait up to 45 s for the helper to start (it writes `update\started-<version>`) and otherwise fail
  the job with the Task Scheduler status and remove the task - nothing is changed. The helper also waits 5 s before
  stopping the service, so the agent's answer reaches the console first. The remote uninstaller's scheduled task gets
  the same settings. Windows agents 9.3.4 – 9.4.1 still have the old helper: plug the machine in (the queued task
  then runs and the update completes) or install 9.4.2 once by hand; the failed job now says so.
* Windows installer: the service ran `nssm.exe` from the installing user's `%TEMP%` folder (cleaning the temp folder
  breaks the service). New installs (9.4.2) keep `nssm.exe` in `C:\sentinel-agent`; `build-and-install.ps1` moves an existing
  service's NSSM there (`sc.exe config sentinel-agent binPath= C:\sentinel-agent\nssm.exe`).
* Vulnerabilities overview: the 30-day trend's newest day was empty between local midnight and UTC midnight when the
  database runs in a local time zone (days are now UTC on both sides).
* Containers on Kubernetes nodes: node information (kubelet / runtime version, Ready) was not read during the first
  10 minutes after the node booted.
* Agents: Linux 9.4.2 bundled; Windows: build from `guardlynx-agent-9.4.2-windows.zip`. No database changes.
