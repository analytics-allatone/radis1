# RADIS v9.4 — WAF HA groups scale out / in automatically on load

New: **WAF → Admin → HA groups → a group → Scaling** (`/app/waf?tab=admin&scalegroup=<id>`). Each HA group gets a
scaling policy. RADIS can add WAF gateway nodes in Oracle Cloud under load and **terminate** the extra nodes it
created when the load drops. A group without an OCI Network Load Balancer (a manual group) gets recommendations and
the install command instead.

## What is new
* **Scaling policy per HA group** (`waf_scaling_policies`): enabled; mode **Off / Recommend only / Automatic**;
  minimum and maximum nodes (1-32); thresholds per metric, each with a scale-out value and an optional scale-in value:

  | Metric | Source (already reported, no gateway change) |
  |---|---|
  | average CPU % | gateway status report every ~10 s (`waf_node_metrics`), averaged over the nodes that are not draining |
  | average memory % | same |
  | requests/s per node | same (traffic rollups for agents older than 8.9) |
  | active connections per node | nginx `stub_status` active connections, same report |
  | upstream p95 latency | `waf_traffic_rollups.up_hist` (origin response time of all of the group's nodes) |

  * **scale out** when ANY scale-out threshold held for the whole out window (default 5 min), or when the group has
    fewer nodes than its minimum or the **scheduled minimum** in force;
  * **scale in** when ALL configured scale-in thresholds held for the whole in window (default 15 min);
  * step +1 or +2 (out), -1 (in); cooldowns after any action: out 5 min, in 15 min (defaults);
  * **scheduled minimums**: days + HH:MM-HH:MM + minimum, in an IANA time zone (e.g. weekdays 09:00-19:00
    `Asia/Kolkata` minimum 3). An end before the start runs past midnight. Daylight saving follows the local clock;
  * **max node changes per hour** (nodes added + removed in any 60 min, default 4);
  * **never scale in below the nodes RADIS did not create** (default on). Only RADIS-created Oracle Cloud
    nodes are ever removed. By default only the nodes the autoscaler created are removed; the alternative is any
    RADIS-created OCI node. The node removed is the **newest** or the **least loaded**;
  * drain: done when the node reports <= `drain_connections` open connections (default 1, because nginx counts its
    own status probe), otherwise after `drain_timeout_s` (default 300 s).

  Decisions use completed minutes only, and a minute without data breaks a window. The loop evaluates every 30 s.
  Explicit Save / Cancel; validation names the field and the reason. Every save, pause / resume and "scale now" is
  audited (`waf.autoscale.*`).
* **Scale out (automatic or "Scale out now")** reuses the v9.0 provisioning flow. RADIS launches one VM per node
  from the group's template, which is the last finished automatic node of the group (shape, OCPUs / memory, image,
  AD, subnet, public IP, SSH keys, RADIS URL), or else the account's launch defaults. The VM runs the cloud-init
  bootstrap, and the gateway enrolls and comes online. **New in 9.4:** the node waits until it serves every site of
  the group (deployment truth, `waf_engine/deployment.py`). Only then is it added to both NLB backend sets (http :80,
  https :443). Every step of the node job is copied into the action's step log.
* **Scale in (automatic or "Scale in now")** runs these steps:
  1. Pick the node to remove.
  2. Drain it with OCI **UpdateBackend `isDrain=true`** on both backend sets, and set the gateway's drain flag (it
     leaves DNS plans and gets a low VRRP priority).
  3. Wait for its connections to close, or for the drain timeout.
  4. Run the v9.0 removal: delete both backends, **terminate the VM with `preserveBootVolume=false`** (the boot
     volume is deleted) and unregister the gateway.
* **Failures** stop the action and raise **WAF-AUTOSCALE-FAILED** (severity 4). A failed drain is rolled back
  (`isDrain=false`, drain flag cleared). An automatic failure also **pauses** automatic scaling of the group until an
  admin presses *Resume*. The group keeps serving with its other nodes. A failed scale-out leaves its node job under
  Node jobs with Retry / Remove node. Its gateway registration still counts against max nodes, so nothing launches
  again and again in a loop.
* **Never two actions per group at once**: a running scaling action, or any node job of the group in flight (for
  example an admin adding a node), blocks new actions.
* **Recommend only**, and every manual group, records each decision as a *recommended* action (at most once per
  cooldown) and raises **WAF-AUTOSCALE-RECOMMEND** (severity 2) with the reasons. For manual groups the alert also
  carries the exact `setup-waf.sh` command for the next node, or names the least loaded node to drain and remove.
* **v9.0 `scaling.auto_create`** (WAF → Admin → Scaling & DNS → automatic node creation) stays as it was for groups
  without a v9.4 policy. Once a group's v9.4 policy is enabled (recommend or automatic), the old path skips that
  group, so only one driver acts on it.
* **Console**: the Scaling tab shows:
  * the decision now, and why RADIS does not act (cooldown, paused, max reached, action in flight, OCI not ready);
  * the next evaluation and the scheduled minimum in force;
  * live metrics of the last hour against the thresholds (small charts with dashed out / in lines);
  * the nodes, each as *manual*, *auto-created (console)* or *auto-created (autoscaler)*;
  * *Scale out now* (+1 / +2), *Scale in now* (choose the node), *Pause / Resume automatic scaling*. Every one is
    confirmed in the page;
  * the running action's steps, the policy summary and editor, and a **History** tab with every action and its full
    step log.

  It works at 390 px and in the three themes.

## Endpoints (RBAC module `waf`; reads for any WAF reader, changes admin only)
| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/waf/autoscale/groups` | every group with its policy mode and last action |
| GET | `/api/v1/waf/autoscale/groups/{id}` | the Scaling tab: policy, nodes, series, evaluation, decision, OCI readiness |
| PUT | `/api/v1/waf/autoscale/groups/{id}/policy` | save the policy |
| POST | `/api/v1/waf/autoscale/groups/{id}/pause` | `{paused, reason}` |
| POST | `/api/v1/waf/autoscale/groups/{id}/scale-out` | `{count: 1\|2, confirm: true}` |
| POST | `/api/v1/waf/autoscale/groups/{id}/scale-in` | `{gateway_id?, confirm: true}` |
| GET | `/api/v1/waf/autoscale/groups/{id}/actions` | history (kind / state filters, paged) |
| GET | `/api/v1/waf/autoscale/actions/{id}` | one action with its step log |

## Schema (additive; created at startup by `create_all`)
* `waf_scaling_policies` (one row per group) and `waf_scaling_actions` (decisions / actions with `steps` JSONB).
  Neither is a hypertable.
* No new column on existing tables. `waf_cloud_nodes.autoscale` (v9.0) marks the autoscaler's nodes.

## Settings
* `WAF_AUTOSCALE=0` disables the loop (default on). It runs in every API process and acts only while it holds a
  PostgreSQL advisory lock (`db/locks.advisory_lock`, key `0x474C5894A5`).
* The detection rules `WAF-AUTOSCALE-FAILED` and `WAF-AUTOSCALE-RECOMMEND` appear under SOC → Detection rules and can
  be disabled or re-graded there.
* The gateway package does not change (it stays at the 9.3 version). Nodes need the 8.9+ gateway for the load
  report. Older nodes give requests/s from the rollups only.

## What the customer must do
1. **Server**: deploy 9.4 (update.sh). No SQL to run.
2. **The OCI group**: the group needs the v9.0 automatic setup: an account under *Cloud & SSH keys*, an **ACTIVE OCI
   Network Load Balancer** on the group and at least one node added with *Add node → Automatic*, which becomes the
   template. Without these, *Automatic* acts as *Recommend only* and the Scaling tab says what is missing.
3. **IAM policy** for the RADIS API user's group. These are the v9.0 statements and they cover 9.4:
   ```
   Allow group RADIS to manage instance-family in compartment <c>
   Allow group RADIS to use virtual-network-family in compartment <c>
   Allow group RADIS to manage network-load-balancers in compartment <c>
   Allow group RADIS to read app-catalog-listing in compartment <c>
   ```
   What 9.4 calls, per Oracle's policy reference:
   * NLB **UpdateBackend** (drain) needs `NETWORK_LOAD_BALANCER_UPDATE`. That is the *use* verb on
     `network-load-balancers`. CreateBackend / DeleteBackend are listed under *manage*, so keep *manage*.
   * GetWorkRequest needs `NETWORK_LOAD_BALANCER_READ`.
   * **TerminateInstance** needs `INSTANCE_DELETE` and `VNIC_DELETE` and `SUBNET_DETACH`. These come from
     *manage instance-family* and *use virtual-network-family*. With attached volumes it also needs
     `VOLUME_ATTACHMENT_DELETE`, `VOLUME_WRITE` and `INSTANCE_DETACH_VOLUME` (RADIS attaches none).
4. **Quotas**: every scale-out launches VMs of the template's shape. Check *Governance → Limits, Quotas and Usage*
   for the shape's core / memory count, for example `standard-e4-core-count`, with room for `max_nodes`. A quota error
   fails the action with OCI's message (`LimitExceeded` / `QuotaExceeded`) and pauses automatic scaling.
5. **Cost warning**: Oracle bills every VM RADIS creates until it is terminated. Set **max nodes** and **max node
   changes per hour** to what you are willing to pay for. A failed scale-out can leave a VM running. The alert and the
   node job say so: use *Remove node* on that node job.
6. **Test safely**:
   1. Save the policy in **Recommend only** and watch the History tab and the WAF-AUTOSCALE-RECOMMEND alerts for a day
      or two. Nothing is created or terminated in that mode.
   2. Switch to **Automatic** with a small max (current nodes + 1).
   3. Try *Scale out now*, then *Scale in now* on the node it created, and read both step logs.
   4. Keep **protect manual nodes** on.

## How the drain works
OCI's `UpdateBackend` with `isDrain: true` makes the NLB stop sending **new** connections to the backend, while
existing connections continue until they are closed or time out. `isOffline: true` would cut all traffic at once;
RADIS does not use it. RADIS drains the node's `ip:80` backend in set `http` and its `ip:443` backend in set
`https`, one work request at a time. It then waits until the node's own load report shows the connections gone,
up to the drain timeout. Only then are the backends deleted and the VM terminated. Requests that are still open when
the timeout ends are cut, so raise the drain timeout for long downloads or websockets.

## Verified against Oracle's documentation (no real OCI call was made in development or tests)
* UpdateBackendDetails `weight` / `isBackup` / `isDrain` / `isOffline`, isDrain semantics:
  <https://docs.oracle.com/en-us/iaas/tools/python/latest/api/network_load_balancer/models/oci.network_load_balancer.models.UpdateBackendDetails.html>,
  JSON names <https://docs.oracle.com/en-us/iaas/tools/ruby/latest/OCI/NetworkLoadBalancer/Models/UpdateBackendDetails.html>
* UpdateBackend operation, backend name `<ip>:<port>`, opc-retry-token / if-match:
  <https://docs.oracle.com/en-us/iaas/tools/powershell/61.0.0/articles/Update-OCINetworkloadbalancerBackend.html>,
  example <https://docs.oracle.com/en-us/iaas/tools/python-sdk-examples/latest/networkloadbalancer/update_backend.py.html>,
  console / drain behaviour <https://docs.oracle.com/de-de/iaas/Content/NetworkLoadBalancer/BackendServers/update-backend-server.htm>
* REST method and path `PUT /networkLoadBalancers/{id}/backendSets/{set}/backends/{name}` and the
  `opc-work-request-id` response header: Oracle's SDK sources
  (`oracle/oci-python-sdk` `network_load_balancer_client.py` `update_backend`; `oracle/oci-go-sdk`
  `networkloadbalancer/update_backend_request_response.go`)
* TerminateInstance `DELETE /instances/{id}?preserveBootVolume=false` (default false: the boot volume is deleted):
  <https://docs.oracle.com/en-us/iaas/tools/dotnet/latest/api/Oci.CoreService.Requests.TerminateInstanceRequest.html>,
  `oracle/oci-python-sdk` `compute_client.py` `terminate_instance`
* IAM: <https://docs.oracle.com/en-us/iaas/Content/Identity/policyreference/nlbpolicyreference.htm>,
  <https://docs.oracle.com/en-us/iaas/Content/Identity/policyreference/corepolicyreference_topic-Permissions_Required_for_Each_API_Operation.htm>
