# GuardLynx 9.6.6 — cost report by account and service, APM for containers, Linode gateways, releases kept across updates

9.6.6 needs the new **server** and, for the APM part, **agent 9.6.6** on the machines that run
Docker / Podman or the Kubernetes nodes. WAF gateways stay on 9.6.3. 9.6.6 contains 9.6.5.

## What you asked for, and what it does

| You asked | 9.6.6 |
|---|---|
| The cost delta report must filter the database by cloud account | Cloud monitoring → Cost → **Cost delta report** has two new filters: **Cloud account** and **Service**. Choose the account and the service *Database* to see only that account's database bill. CSV and PDF export what is on screen. |
| Last-day cost | New period **Yesterday vs the day before** (the earlier ask). Today is left out because a day's bill is not complete until it ends. |
| Send the report from Scheduled reports | Policies → **Scheduled reports** → report *Cloud cost delta*: choose the cloud account, tick the services, choose "compare by". **Schedule report** on the Cost tab opens that form with the filters of the report you are looking at. Daily = yesterday vs the day before, weekly = 7 days, monthly = this month vs last. |
| 1. How to make changes permanent inside pods / containers | Answered below, and APM → Setup now shows the permanent steps for every web server it finds in a container or pod. |
| 2. On the server we lose releases at a reboot or an update | A real fault, fixed: see "Agent releases" below. |
| 3. APM gets no input from Docker / Kubernetes | The agent now reads the access logs of nginx and Apache that run in containers and pods. |
| 4. Linode in the gateway deployment, on a button, like OCI / AWS / Azure | WAF → Admin → **Enable HA** → **Automatic in Linode**; also on the group's Front door tab. |

## 1 and 2 — what is permanent in a container, and what is not

A container is created from an image. Everything you change **inside a running container** (a
file edited with `docker exec` / `kubectl exec`, a package installed there) lives in that one
container and is thrown away when the container is **recreated** — at an image update, a
`docker compose up` after a change, a pod reschedule or a rollout. A plain restart keeps it; a
recreate does not. That is how containers work, on every platform.

A change is permanent only when it lives **outside** the container:

| Platform | Permanent way |
|---|---|
| Docker / Podman | A file or folder **mounted** from the host (`-v ./nginx.conf:/etc/nginx/nginx.conf:ro`, or `volumes:` in the compose file), or your **own image** (`COPY nginx.conf /etc/nginx/nginx.conf` in a Dockerfile). Data: a named volume. |
| Kubernetes | Configuration in a **ConfigMap** (or Secret) mounted into the pod; data on a **PersistentVolumeClaim**; anything else baked into the image. Change the Deployment, not the pod: a pod is replaced, never repaired. |

**The GuardLynx server itself** (containers `sentinel`, `sentinelpg`, `sentinelmqtt`) keeps
these across a reboot and across `update.sh`:

| Kept | Where it lives |
|---|---|
| All data (events, settings, users, policies, reports) | Docker volume `postgres-data` |
| Broker accounts of the agents | Docker volumes `mosquitto-config`, `mosquitto-data` |
| Your settings | `.env` in the GuardLynx folder (update.sh never overwrites it) |
| Agent builds you uploaded | `src/binaries/` in the GuardLynx folder |
| GeoIP databases, TLS files, VPN configuration | `gateway/geoip/`, `src/infra/certs/`, `vpn/` in the GuardLynx folder |

Not kept: anything changed by hand **inside** the `sentinel` container (a file edited or a
package installed with `docker exec`), because `update.sh` builds a new image and recreates the
container. If you need such a change, tell me what it is — it belongs in `.env`, in a mounted
file or in the product.

### Agent releases (the fault behind point 2)

Administration → Agent updates keeps every uploaded build under `src/binaries/releases/`.
`update.sh` copies the Linux agent shipped with the new server over `src/binaries/linux_agent`.
When you had uploaded **your own Linux build with the same version number** as the shipped one,
the server, at its first start after the update, rewrote your release to the shipped file: your
upload was gone from the list and new installs got the shipped build. 9.6.6 never replaces an
uploaded release — it stays listed with its own file, stays current if it was, and is published
again as the download. A shipped agent with a **newer** version still becomes the current one,
as before; your uploads stay in the list. Windows builds were not affected.

If what you lost was something else, send me the Agent updates page before and after a reboot.

## 3 — APM for nginx and Apache in Docker, Podman and Kubernetes

**Why there was no input.** A web server in a container is an ordinary process for the agent,
but its configuration is in the container's file system and its access log normally goes to the
container's output, not to `/var/log/nginx` on the host. The agent looked on the host.

**What agent 9.6.6 does** — with nothing installed in the container and nothing changed in it:

* finds every nginx / Apache process and the container it belongs to;
* reads that server's configuration through the container's file system as the kernel shows it
  (`/proc/<pid>/root`), so it knows each access log and its format;
* reads the lines where they really are:

| The access log goes to | Read from |
|---|---|
| the container's output (`/dev/stdout`, the default of the official images) on Docker | Docker's log file `<data-root>/containers/<id>/<id>-json.log` (log driver **json-file**, Docker's default) |
| the same, on Kubernetes (containerd, CRI-O) | `/var/log/containers/<pod>_<namespace>_<container>-<id>.log` |
| the same, on Podman | the container's `ctr.log` (log driver **k8s-file**) |
| a file inside the container | that file, through the container's file system |

The log appears under APM → Setup as `container <name>: <path>` (on Kubernetes
`container <namespace>/<pod> (<container>): <path>`), with the container, image and runtime.
When a container is recreated the agent finds it again within about 30 seconds and keeps the
same log entry.

**Timing still needs the log format.** The default formats of the images have no request time,
so such a log shows `no_timing` until the format is changed — the same as on a host. APM → Setup
gives the exact lines, wrapped in the permanent steps: copy the configuration out, change the
copy, give it back as a mounted file (Docker / Podman) or a ConfigMap (Kubernetes), test it with
the same image, recreate / roll out. **Configure now** is not offered for a container, because a
file changed inside it would be lost.

**What you need:** the agent on the Docker / Podman host running as root; on Kubernetes the
GuardLynx node agent (Kubernetes → Add cluster → Agent on each node), which already mounts the
node's `/proc` and pod logs. If Docker uses another log driver (journald, syslog, local) the log
is listed as *unreadable* with the reason and what to change.

**Not covered yet:** application-server logs and error logs inside containers (the evidence
panel), and code profiling of Java / .NET inside containers (Python and PHP usually work from
the host; the 9.6.2 note still applies). Databases in containers are monitored over the network
as before.

## 4 — WAF gateways on Linode (Akamai Cloud)

WAF → Admin → **Enable HA** → **Automatic in Linode**. GuardLynx creates the Linodes from a
template, installs the gateway on them (cloud-init user data) and adds them as nodes of **your
NodeBalancer**. It uses the same node jobs as AWS / Azure / Google Cloud (Add node, Remove
node, Retry).

| Template field | Meaning |
|---|---|
| region * | e.g. `in-maa`, `ap-west`, `in-bom-2` — must offer the *Metadata* service |
| type * | plan, e.g. `g6-standard-2` (2 vCPU / 4 GB is the minimum) |
| image * | an image with cloud-init, e.g. `linode/ubuntu24.04`, `linode/rocky9` |
| ssh public key | optional, for root; without it nobody can log in to the node |
| firewall id | optional Cloud Firewall (80, 443 in; GuardLynx out) |
| nodebalancer id + config ids | your NodeBalancer and its port 80 / 443 configs, in the same region |

**The account** is a Linode account under Cloud monitoring → Accounts. Its API token needs
**Linodes: Read/Write** and **NodeBalancers: Read/Write**; a read-only monitoring token cannot
create nodes (the error says so). The node preflight checks the region, plan, image and
NodeBalancer before anything is created. Linode bills the Linodes it creates.

Limits: NodeBalancers with VPC backends are not supported (the node is added by its private
IPv4); GuardLynx does not create the NodeBalancer itself.

## What you need to do

1. **Update the server.**

   ```bash
   # bash, on the GuardLynx server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.6.6.zip --yes
   ```

   Windows server (PowerShell, as Administrator): `Expand-Archive ..\guardlynx-server-update-v9.6.6.zip`
   as in `WINDOWS.md`. No database change.

2. **Update the agents** on the Docker / Podman hosts to 9.6.6 (Administration → Agent updates).
   On Kubernetes update the node agents the way they were installed (Kubernetes → the cluster →
   Agent on each node shows the manifest).

3. APM → Setup: each containerised web server is listed; follow its steps once for timing.

## New in the API

`GET /cloudmon/costs/services`; `account`, `service` and period `1d` on `GET /cloudmon/costs/delta`,
`/costs/export.csv`, `/costs/export.pdf`; scheduled report `cloud_cost` takes
`filters {account, services, by, period}`; `linode` in `GET /waf/frontdoor/options` and the
front-door / Enable HA calls. See `API-REFERENCE.md`.

## What was tested, and what was not

**Run for real**

* Cost report: PostgreSQL 16 with two accounts and several services — by account, by service,
  both, day over day, CSV, PDF, and a daily schedule generating that account's Database report.
* APM: a **real Docker container** (Docker 29, json-file driver) running nginx that logs to its
  output like the official image: found, read, shown as `no_timing`; then the documented change
  (copy out, edit, mount, recreate) → `ok` with request time and request id; a restart keeps it;
  removing the container removes the log.
* Releases: the upload-with-the-same-version case fails on 9.6.5 and passes on 9.6.6, through
  restart, update and a newer shipped agent.

**Not run here — please treat as untested until you try them**

* **Kubernetes**: the pod-log format and the lookup under `/var/log/containers` are tested with
  files in that format, not on a cluster. The node agent's access to `/proc/<pid>/root` of other
  pods depends on the cluster's security settings; if it is refused the log is listed as
  unreadable.
* **Podman**, Docker with a non-default data-root, rootless Docker, Docker Desktop.
* **Apache in a container** (configuration and log lookup are tested with files, not a running
  httpd container).
* **Linode**: no call was made to the real Linode API; the requests follow Akamai's API
  documentation and are tested against a stand-in. Try one node first.
* A Windows GuardLynx server.
