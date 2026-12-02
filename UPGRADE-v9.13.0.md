# GuardLynx 9.13.0 — restart a WAF gateway node from the console; containers and logs of the host over SSH

9.13.0 needs the new **server**. To restart a *connected* node through its own connection the
**gateway must be updated to 9.13.0** too (it was 9.6.3); the other two routes and the host logs work
with any gateway version. Agents on servers do not change. Three new tables are added
(`waf_ssh_identity`, `waf_node_access`, `waf_node_restarts`); nothing existing is changed.
9.13.0 contains 9.12.1.

## Why

Allatone-WAF-Cloud-01 went offline on 18 Nov 2026 at 22:15 IST ("no contact", last error "refused")
while the console was down, and the console had no way to restart a node afterwards. The plan
(`gateway-restart-plan`) asked for a restart button, and for the containers and logs of the host,
read-only first.

## Two things the plan assumed that the code did not have

* **There was no restart at all.** The architecture notes mention "drain / failover / restart"; the
  code had drain, failover, priority and probe — no restart. All three routes below are new.
* **The keys under Cloud & SSH keys cannot sign in anywhere.** They are administrators' *public*
  keys (the page refuses private keys, by design). So the console now has **its own key pair**: the
  private key is created on the server, stored encrypted, never shown, never downloadable. You put
  its *public* key on a gateway host once (the page gives the lines).

## What it does

| Asked in the plan | 9.13.0 |
|---|---|
| Restart button per node on WAF → Gateways and WAF → Admin | **Restart** on every node of both pages. It first shows which route applies and why the others do not. |
| Acknowledgement, as for OHS | A tick box with the sentence — *"Restarting X drops the connections it is serving now. The sites of group G are served by Y until it is back."* The button stays off until it is ticked; the server refuses the call without it. |
| Route by what is reachable | **Through the gateway** (connected node), **Restart the virtual machine** (a VM GuardLynx created: OCI, AWS, Azure, GCP, Linode), **Over SSH** (any host the console can reach). The suggested one is preselected; you may pick another that is available. |
| Offline self-managed node, or console down | Over SSH when access is set up. Always shown as well: the exact commands for the host, with a Copy button. |
| Safety: the last healthy node | Detected. The tick box then reads *"X is the only healthy node serving … While it restarts NOTHING serves them"* on a red panel, and the audit entry records it. A stopped warm-pool standby is not restarted at all. |
| Audit and WAF → Logs | Audit action `waf.gateway.restart` with route, who, acknowledgement, last-healthy and the state before. One line in WAF → Logs for the node. A refused restart is audited as a failure. |
| Outcome | **Restarts asked from the console** (WAF → Admin, and in the Restart panel): *back after 34 s*, *waiting*, *NOT back*, or *failed*, with the node's last error before the restart. |
| Containers and logs of the host | **Host logs** on every node: Containers, Container log, Inspect, System journal — read-only, over SSH. |
| Allowlisted, no free-form command | Four fixed read actions and the container restart. Nothing typed reaches a shell: names are checked and quoted, anything else is refused before a connection is made. |
| Keys never in the browser | The connection is made by the server. The API returns the public key and fingerprints only. |
| Unprivileged user, no root shell | Signing in as root is refused. The setup lines create a user whose sudo is limited to exactly those commands. |
| Interactive login | **Not built**, as the plan's "read-only first" says. Decided for later: only a super admin may switch it on per host. |

### The three routes

| Route | When it is suggested | What happens | Back in |
|---|---|---|---|
| Through the gateway | the node is connected and runs 9.13.0 | The gateway is told with its next report (≤ 10 s), answers, stops nginx, and starts itself and nginx again **inside its container**. The container keeps running. | 20–40 s |
| Restart the virtual machine | the node is offline and is a VM GuardLynx created | OCI soft reset · EC2 reboot · Azure restart · GCP reset · Linode reboot, with the cloud account already stored. | 1–3 min |
| Over SSH | the node is offline and SSH access is ready; or connected but on an older gateway | `podman restart sentinel-waf` (or docker) on the host. Restarts the **container**. | 20–60 s |

"Back" means: the node reports again **and** its gateway has a start time it did not have before.
A restart that is not back after 4 minutes (15 for a virtual machine) is shown as NOT back.

## Set up SSH access to a gateway host (once per host)

WAF → Gateways (or Admin) → the node → **Host logs** → **SSH access**.

1. Enter the address the *console* can reach, the port and a user name (default `guardlynx`).
   **Save.**
2. The page now shows lines for the host. Run them there:

   ```bash
   # bash, as root, on the gateway host - once   (copy the real lines from the page: they hold the console's key)
   id guardlynx >/dev/null 2>&1 || useradd -m -s /bin/bash guardlynx
   install -d -m 700 -o guardlynx -g guardlynx /home/guardlynx/.ssh
   echo 'ssh-ed25519 AAAA... guardlynx-console' >> /home/guardlynx/.ssh/authorized_keys
   chown guardlynx:guardlynx /home/guardlynx/.ssh/authorized_keys && chmod 600 /home/guardlynx/.ssh/authorized_keys
   RT=$(command -v podman || command -v docker); JC=$(command -v journalctl)
   echo "guardlynx ALL=(root) NOPASSWD: $RT ps *, $RT logs *, $RT inspect *, $RT restart sentinel-waf, $JC -u *, /usr/bin/true, /bin/true" > /etc/sudoers.d/guardlynx-console
   chmod 440 /etc/sudoers.d/guardlynx-console && visudo -cf /etc/sudoers.d/guardlynx-console
   ```

3. Open port 22 of the host **for the console's address only** (security list / firewall).
4. **Test.** The first Test stores the host's key and finds whether podman or docker holds the
   gateway container. From then on a host that presents another key is refused, until you press
   *Forget the host key* (for a reinstalled host).

Things to know:

* The user can read every container's log and `inspect` on that host. `inspect` output contains
  environment variables; values whose name looks like a secret (TOKEN, PASSWORD, SECRET, KEY …) are
  replaced by `***` on the server before anything is shown — the gateway token included.
* Every read is in the audit log (`waf.gateway.remote`: who, node, action, container / unit) —
  not the output.
* Replacing the console's key: `POST /waf/admin/ssh-identity {replace, acknowledged}`, super admin
  only. Every host then needs the new public key. There is no button for it in this release.

## Limits — please read

* **If the console is down, this is down too.** It runs from the console. The Allatone outage of
  18 Nov would not have been solved by this button *while* the console was down; it shortens what
  comes after. A gateway keeps serving its last configuration while the console is away, so the
  first thing to fix in that case is the console's own host.
* **"Through the gateway" restarts nginx and the gateway program, not the container.** To restart
  the container use SSH; to restart the machine use the cloud route.
* **A virtual-machine restart is only offered for VMs GuardLynx created** (it knows their instance
  id and account). A VM you created yourself is a self-managed host: use SSH.
* GCP has no guest-friendly reboot call; its route is a hard reset.

## What you need to do

1. **Update the server.**

   ```bash
   # bash, on the GuardLynx server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.13.0.zip --yes
   ```

2. **Update the gateways to 9.13.0**, one node at a time (needed only for the route "Through the
   gateway"; each node restarts for 10–30 s).

   ```bash
   # bash, on each gateway host, in the gateway folder
   sudo bash update-gateway.sh
   ```

3. Set up SSH access for the gateway hosts you want to read or restart over SSH (above).
4. Try it on a node of a group that has a second healthy node first.

## New in the API

All under `/api/v1/waf/admin`, admin only — see `API-REFERENCE.md`.

* `GET /nodes/{id}/restart-plan` · `POST /nodes/{id}/restart {acknowledged, route?}` · `GET /restarts`
* `GET | PUT | DELETE /nodes/{id}/access` · `POST /nodes/{id}/access/test` · `POST /nodes/{id}/access/forget-host-key {acknowledged}`
* `POST /nodes/{id}/remote {action: ps|logs|inspect|journal, container?, unit?, tail?}`
* `GET | POST /ssh-identity`
* Gateway command `restart` (sync channel, gateway 9.13.0).

## What was tested, and what was not

**Run here**

* **A real SSH connection**: an SSH server started inside the test, the console's generated key,
  the host key stored at the first Test and a changed host key refused, a wrong key refused, a
  closed port, sudo asking for a password — each ending in a sentence.
* The command lines: every action's exact line; shell characters in a container or unit name
  refused; no action outside the list; root refused.
* Secrets replaced in logs and in `inspect` (the gateway token never reaches the answer or the
  audit log).
* The gateway's `restart`: it answers first, waits until the console has the answer, stops nginx,
  starts the program again — with nginx and the program start replaced by stand-ins.
* Server (PostgreSQL 16): the plan for a connected, an old, an offline cloud (Linode, OCI), an
  offline self-managed and a standby node; the acknowledgement refused / accepted; the last healthy
  node; a second restart while one is under way; outcome back / not back / failed; a cloud that
  refuses; audit; the read actions and the SSH restart through the API against the SSH server.
* Console: the Restart panel and Host logs in a browser test; both at 1440 and 390 px, light and dark.

**Not run here — please treat as untested until you try them**

* **A real gateway host.** podman / docker, sudoers and journalctl were answered by a stand-in. Not
  confirmed: the sudoers line on your distribution (paths of podman / journalctl, and whether your
  sudo accepts the wildcard form), and the output format of `podman ps` on your version.
* **The gateway restarting itself in a real container** (nginx really stopping, the program really
  starting again under tini). If the program cannot start again the process ends and podman /
  docker restarts the container — also not run here.
* **The live cloud calls** (OCI SOFTRESET, EC2 RebootInstances, Azure restart, GCP reset, Linode
  reboot): the request each one sends was checked, not sent to a cloud.
* **Reaching your hosts from your console**: firewalls and security lists are yours.

**Try the first restart on a node that has a healthy partner. If Restart, Test or Host logs shows an
error, send me the text.**
