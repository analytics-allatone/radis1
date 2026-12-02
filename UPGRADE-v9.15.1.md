# RADIS 9.15.1 — the gateway update on a host that systemd runs, and SSH with the key the machine was created with

9.15.1 needs the new **server** only. The gateway package is still **9.14.0** (its `update-gateway.sh`
and `setup-waf.sh` are corrected; the program is unchanged). New columns are added
(`ssh_keys.private_enc / private_by / private_at`, `waf_node_access.ssh_key_id`,
`waf_gateway_update_jobs.heartbeat_at`); nothing existing is changed. The server needs one more Python
library, `bcrypt` (in `requirements.txt`; `update.sh` installs it). 9.15.1 contains 9.15.0.

## What you reported, and what it does

| You reported | 9.15.1 |
|---|---|
| `bash update-gateway.sh` built 9.14.0 and then ended with *Error: no container with name or ID "sentinel-waf" found* / *could not stop the running gateway* | Fixed in `update-gateway.sh`. See section 1 — including **what state that node is in now** and the one command that updates it. |
| SSH access to the gateway must use the private key that was attached when the HA gateway was created | New. Store the **private half** of that key once (Administration → Cloud & SSH keys → **Add private key**). The console then signs in to the machines created with it — **nothing has to be run on the gateway hosts**. Section 2. |

## 1. `update-gateway.sh` on a gateway that systemd runs

**The cause.** `setup-waf.sh` enables the unit `container-sentinel-waf.service` so that the gateway
starts at boot. Until the first reboot the container runs as installed; **after a reboot systemd runs
it**, and systemd creates that container with `--rm`. The old script stopped the container and then
renamed it to keep it for roll-back — but stopping a `--rm` container **removes** it, so the rename
found nothing and the script ended. Your node had been rebooted (the restart tests), so it hit this.

**The state of your node `allatone-waf-cloud-01` now.** The script stopped at the stop step. The unit has
`Restart=always`, so systemd should have started the gateway again within seconds, **on 9.13.0**.
Please check:

```bash
# bash, as root, on the gateway host
podman ps --format '{{.Names}}  {{.Image}}  {{.Status}}'
systemctl is-active container-sentinel-waf.service
```

If `sentinel-waf` is not listed:

```bash
# bash, as root, on the gateway host
systemctl start container-sentinel-waf.service
```

**The fix.** `update-gateway.sh` now sees that systemd runs the gateway, stops it through the unit, and
keeps the old version as its **image and unit file** instead of as a stopped container. If the new
version does not come up healthy it starts the unit again with the old unit file; if that fails too,
it starts the old image with the host's own `setup-waf.sh`; if even that fails it prints the exact
command to run. A gateway that is not run by systemd is updated as before.

Two more corrections found while testing this with the real script:

* The script **replaces its own file** near the end. bash reads a script while it runs, so when the new
  file had a different length the last steps could fail with a syntax error *after* a successful
  switch. The script is now read completely before it runs.
* `setup-waf.sh`, run again on such a host, stops the unit first (before: the unit could start the old
  container again while it was being replaced).
* `update-gateway.sh --help` works when the script is called with a relative path.

**To update your node now** — the host still has the old script, so take the new one from the console
first (after the server is on 9.15.1):

```bash
# bash, as root, on the gateway host, in the gateway folder
. /etc/sentinel-waf/gateway.env && curl -fsS -H "X-Gateway-Token: $TOKEN" "$URL/api/v1/waf-gateway/update-script" -o update-gateway.sh && bash update-gateway.sh
```

(If your console is reached over https with its own certificate, add `-k` or `--cacert "$CA"` to `curl`.)
The **Update gateways** button does this by itself: the script it starts on the host always takes the
console's current `update-gateway.sh` first.

## 2. SSH with the key the machine was created with

RADIS stored only the **public** half of your SSH keys (it puts that on the machines it creates). To
sign in with that key the console needs the private half, which only you have.

1. **Administration → Cloud & SSH keys** → the key that was attached at HA gateway creation →
   **Add private key**. Paste the private key file (or choose the file); enter its passphrase if it has one. **Save.**
   The console checks that it is the pair of the stored public key and refuses any other.
2. **WAF → Gateways → Update gateways**: a node created with that key shows **Set up with the creation
   key**. One click stores the access (the machine's address, the image's user — `opc` on Oracle
   Linux, `ubuntu` on Ubuntu, `root` on Linode) and tests it. The same button is on the node's
   *Host logs → SSH access*.
3. Tick the nodes, acknowledge, **Update**. The console writes the small update script on the host
   itself each time; you run nothing on the host.

Also:

* *Host logs → SSH access* has **Sign in with**: the console's own key (as in 9.13.0, with the setup
  lines), or any stored key whose private half is stored. Use this for a machine RADIS did not
  create, or when the user name differs.
* Restart / stop over SSH and Host logs use the chosen key too.
* **Remove** (next to *stored*) deletes the private half again; the hosts reached with it then say so.

**What you should know before storing it**

* The private key is stored **encrypted** (the same key as the other secrets), without its passphrase.
  It is **never returned** by any page or API, and never written to a log or the audit log — the audit
  log records who stored or removed it, with the fingerprint.
* On the machines, this key belongs to a user with **full administrator rights** (`opc`, `ubuntu`) or to
  **root**. The console still runs only its fixed commands and never opens a shell — but whoever
  controls the RADIS server controls those machines. The console's own key with the setup lines
  (9.13.0) is the narrower option and stays available.
* **Root** is accepted only together with such a key (Linode puts the creation key on root). With the
  console's own key root stays refused.
* The host's key is stored at the first contact and checked afterwards, as before.

## What you need to do

1. Update the server:

   ```bash
   # bash, on the RADIS server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.15.1.zip --yes
   ```

2. Reload the console (Ctrl + F5).
3. Check the node from section 1, then update it — with the one command there, or:
4. Cloud & SSH keys → **Add private key** → WAF → Gateways → **Set up with the creation key** → **Update**.

Agents and the gateway program need no update.

## New in the API

* `PUT | DELETE /cloud/ssh-keys/{id}/private-key` · `GET /cloud/ssh-keys`: `has_private_key`, `private_by`, `private_at`
* `POST /waf/admin/nodes/{id}/access/creation-key {username?, ssh_key_id?, port?}`
* `PUT /waf/admin/nodes/{id}/access`: `ssh_key_id` · `GET …/access`: `keys`, `creation_key`, `attached_without_private`, `suggested_user`, `cloud`
* `GET /waf/admin/gateway-updates`: `creation_key` per node
* `GET /waf-gateway/update-script` (gateway token)

## What was tested, and what was not

**Run here**

* **The real `update-gateway.sh`, by bash**, against stand-ins for podman and systemctl that behave
  like your host (stopping the container removes it): the update goes through; a new version that does
  not start is rolled back through the unit; when the unit does not start, the old image is started;
  when that fails too the command is printed; a gateway not run by systemd updates and rolls back as
  before. The self-replacement error was found by this test and is covered by it.
* **The host script, by bash, against a real HTTP server:** it takes the console's script first, and
  runs the host's own when the console refuses or cannot be reached.
* **A real SSH connection** to an SSH server that knows *only* the creation key: one-step setup, host
  logs, the update with the console writing the host script first, a user without sudo rights,
  root only with such a key, the private half removed.
* The private key: a wrong pair, a public key, a damaged key, a PuTTY file, a passphrase missing or
  wrong — each refused with its reason and without echoing key text; stored encrypted and without
  passphrase; absent from every answer.
* Console: the new forms and buttons in browser tests.

**Not run here — please treat as untested until you try them**

* **A real podman host with a real systemd unit.** The behaviour that broke your update (`--rm` under
  systemd) is taken from podman's documentation and from your output, and the stand-ins copy it; the
  corrected script was not run on a real gateway host. **Update one node that has a healthy partner
  first** and watch its output.
* **Signing in to your real machines with your key** — which user your images put the key on. If the
  test says the host refused the key, choose the other user name under *Host logs → SSH access*.
* A machine created in **manual** mode (your own VM): RADIS does not know which key it has; choose it
  under *Sign in with*.
