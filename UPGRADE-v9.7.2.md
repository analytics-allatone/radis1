# GuardLynx 9.7.2 — Linode WAF-HA without typing ids, and the VPN server from one button

9.7.2 needs only the new **server**. Agents stay on 9.7.0, WAF gateways on 9.6.3. No database
change. 9.7.2 contains 9.7.1.

I read "WAF-HA configuration in …" as the **Linode** form (WAF → Admin → Enable HA → Automatic in
Linode, and the group's Front door tab): its fields are the ones you list. AWS / Azure / Google
Cloud forms are unchanged in this release — tell me if you meant those too.

## What you asked for, and what it does

| You asked | 9.7.2 |
|---|---|
| 1. Region must be loaded automatically — also shape, firewall, image | After you pick the Linode account, **Region, Plan, Image and Cloud Firewall are lists read from that account**. Only usable entries are offered: regions with the Metadata service, plans with at least 2 vCPU / 4 GB (with the monthly price), images that support cloud-init. A new form starts with the first Indian region, the 4 GB plan and Ubuntu 24.04 chosen. |
| 2. The key must have a browse option to select and upload | **SSH key for root**: pick one of the keys stored in the Linode account, or **Choose File** to read a public key file (`id_ed25519.pub`) from your computer. A private key or a file that is not a key is refused with the reason. |
| 3. Load balancer id and port must be populated / created automatically, as in OCI | **Load balancer (NodeBalancer)** has three choices. *GuardLynx creates it* (default): a NodeBalancer with port 80 and 443 is created when you save, every node is added to both ports, and its address is shown for your DNS. *Use one of this account*: pick it from a list — its port 80 / 443 are found by themselves. *None*. |
| VPN: the server must start from a button and be enabled automatically | Administration → VPN → Remote access → **Start VPN server**. One press sets it up (WireGuard) and starts it; it stays on across restarts and updates until you press Stop. No command, with one exception on this first update — see below. |

## Linode — details you should know

* **Lists come from the account's token.** If a list cannot be read (the token lacks a
  permission) that list is empty with the reason shown, the others still work; if nothing can be
  read the old text fields appear with the reason. The token still needs **Linodes: Read/Write**
  and **NodeBalancers: Read/Write** to create anything.
* **The NodeBalancer GuardLynx creates keeps the visitor's address.** A NodeBalancer hides the
  visitor's IP from the servers behind it unless it sends *PROXY protocol*. GuardLynx creates its
  two ports that way and tells the group's gateways to expect it on ports 8080 and 8443 and to
  trust it only from the NodeBalancer's range (`192.168.255.0/24`). Without this every WAF rule
  that looks at the client address (rate limits, IP blocks, geo) would see the NodeBalancer.
  * If you use a **Cloud Firewall** on the nodes it must allow **8080 and 8443 from
    192.168.255.0/24**, besides 80 and 443. The form says so next to the firewall list.
  * Nodes GuardLynx creates open those ports by themselves.
* **An existing NodeBalancer of yours** is used as it is, as in 9.6.6: GuardLynx adds the nodes on
  its port 80 / 443 and does not change its settings — so with it the gateways see the
  NodeBalancer's address, not the visitor's, unless you set that up yourself.
* **Billing and removal.** Linode bills a NodeBalancer monthly. If saving fails after the
  NodeBalancer was made, GuardLynx deletes it again. It does **not** delete it when you later
  delete the group or change the front door: remove it in Linode's Cloud Manager.
* Changing the region of a saved group that already has a NodeBalancer drops that choice (a
  NodeBalancer serves one region); a new one is created on Save.

## VPN — what changed underneath

Starting the VPN needed two commands on the server before (`setup-vpn.sh --server`, then
Configure and Start). Now:

* The VPN's UDP port (**51820**, or `VPN_SERVER_PORT` in `.env`) is published by the normal
  `docker-compose.yml`, and `update.sh` starts the VPN container after every update. Nothing
  listens on the port until you press the button.
* **Start VPN server** on a server that was never configured saves these values and starts it:
  WireGuard, that UDP port, client network `10.88.0.0/24`, public address = the host name or IP
  you opened the console with. Use **Configure** first for OpenVPN, another port, network or
  address. If you open the console as `localhost` the button says it needs a public address.
* Started means enabled: GuardLynx starts it again after a restart of the server or an update.
* **The cloud firewall is still yours**: allow UDP 51820 to the GuardLynx server (Oracle Cloud:
  an ingress rule in the subnet's security list or the network security group). The page says so.
* The VPN image builds again (9.7.1: Alpine 3.22 with `wireguard-go`).

### One command, once

The update to 9.7.2 is run by the `update.sh` you have **now**, which does not know the VPN step
yet. So after this update, run once:

```bash
# bash, on the GuardLynx server (Linux), in the GuardLynx folder
bash update.sh --enable-vpn
```

It writes `VPN_CONTROL_TOKEN` and `VPN_SERVER_PORT` to `.env` if they are missing, restarts the
API so it reads them, and starts the VPN container. From the next update on this happens by
itself. Until then the VPN page shows the button greyed out with this command.

If your `.env` already has `VPN_SERVER_PORT=1194` from the old setup script, it is kept; the
button then uses 1194.

## What you need to do

```bash
# bash, on the GuardLynx server (Linux)
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.7.2.zip --yes
bash update.sh --enable-vpn
```

Windows server (PowerShell, as Administrator): `Expand-Archive ..\guardlynx-server-update-v9.7.2.zip`
as in `WINDOWS.md`; the VPN container is for Linux servers.

Then: WAF → Admin → **Enable HA** → Automatic in Linode → pick the account. And Administration →
VPN → Remote access → **Start VPN server**.

## New in the API

`GET /waf/frontdoor/cloud-options?account_id=` (Linode lists). Linode template fields
`create_nodebalancer` and `proxy_protocol` (set by GuardLynx). `POST /vpn/server/quick-start`.
See `API-REFERENCE.md`.

## What was tested, and what was not

**Run**

* Linode against a stand-in for its API (the documented paths): the lists and their filtering,
  creating the NodeBalancer with both ports, removing it when a port or the rest of the request
  fails, nodes joining on 8080 / 8443, a second Save not creating a second one, switching to your
  own NodeBalancer. The form in a browser test and at 1440 and 390 px, light and dark (sample
  lists).
* VPN: the one-button start through the API with a stand-in for the VPN container (first start
  with defaults, start after Stop, `localhost` refused); `update.sh --enable-vpn` in a sandbox
  with a stand-in `docker` (settings written once, a failing VPN container does not fail it).

**Not run here — please treat as untested until you try them**

* **The real Linode API.** No call reached Linode. Akamai changed the NodeBalancer API on
  30 Sep 2026 (a `backend_connectivity` setting); GuardLynx asks for the classic private-IPv4 mode
  and falls back if the field is refused, but I could not confirm either against the real
  service. **Create a group with "WAF nodes to create now: none" first** and check the
  NodeBalancer in Cloud Manager before creating nodes.
* **A visitor's address really arriving** through a NodeBalancer with PROXY protocol at a
  gateway — the gateway side is the same mechanism the GuardLynx LB pair uses since 9.5, but this
  pairing was not run.
* **The VPN container itself**: this environment cannot download images, so the image was not
  built and no tunnel was brought up. If `bash update.sh --enable-vpn` prints an error, send it.
* Docker with `net.ipv4.ip_forward` set on the API container on your host, and a host where UDP
  51820 is already used by something else (the API container would then not start: set another
  `VPN_SERVER_PORT` in `.env`).
