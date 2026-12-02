# RADIS site-to-site VPN (v9.1) — how it works and how to deploy it

## What it is

RADIS runs in Oracle Cloud; the databases, servers and network devices it should watch sit
inside the customer's LAN. **VPN connections** (Administration → VPN connections) make the
RADIS server a *client* of the customer's existing VPN gateway, so the server itself can reach
those LAN addresses: database inspection from the server, SNMP polling of routers and switches,
syslog targets, APM REST calls, WebLogic admin ports, OCI private subnets behind an IPsec gateway.

Three tunnel types, chosen per connection:

| Type | What you paste / fill in | Typical gateway |
|---|---|---|
| **WireGuard** | a wg-quick file (`[Interface]` / `[Peer]`) or the fields (private key, address, peer public key, endpoint, preshared key, keepalive, MTU) | WireGuard server, pfSense/OPNsense, MikroTik, Ubiquiti |
| **OpenVPN** | the exported `.ovpn` client profile with inline `<ca>` / `<cert>` / `<key>` / `<tls-crypt>`, plus user name / password when the profile uses `auth-user-pass` | OpenVPN Access Server, pfSense/OPNsense, Fortinet SSL-VPN in OpenVPN mode |
| **IPsec IKEv2** | remote gateway, pre-shared key *or* client certificate + key + CA, local/remote IDs, IKE/ESP proposals, traffic selectors | Cisco ASA/FTD, Fortinet, Palo Alto, Check Point, strongSwan, OCI Site-to-Site VPN |

Every connection has **routes** — the LAN networks (CIDR) sent through the tunnel — optional
**DNS servers**, and **auto-connect** (bring it up at start and after every restart, alert
`VPN-DOWN` when it stays down).

## How it is built — and why

```
 ┌────────────────────────── one network namespace ──────────────────────────┐
 │  sentinel-api (FastAPI, non-root)          sentinel-vpn (alpine, NET_ADMIN) │
 │   ports 8000 / 514 / 10040 published ◄──── network_mode: service:sentinel-api│
 │   routes 10.10.0.0/16 via gl1 ◄─────────── wg-quick / openvpn / strongSwan   │
 │   127.0.0.1:8470 ──token──► control daemon (vpn/control.py)                  │
 └────────────────────────────────────────────────────────────────────────────┘
```

The brief asked to evaluate two designs. Both were rejected for the same reason — they change
`docker compose up -d` for every installation, including the ones that never use a VPN:

* **(a) the API joins the VPN container's namespace** (`network_mode: "service:sentinel-vpn"` on
  the API). Docker forbids `ports:` on a container that borrows another's namespace, so the
  8000/514/10040 mappings would have to move to the VPN service. Every customer would then run the
  VPN container (or a compose override file), and `update.sh`, the healthchecks and the Podman
  notes would all change.
* **(b) the VPN container as a router** (`ip route add <LAN> via <vpn-container>` in the API).
  The API container runs as the unprivileged `sentinel` user without `NET_ADMIN`; adding routes
  would need a privileged API container or a sidecar that edits the API's routing table from
  outside — plus IP forwarding and MASQUERADE in the VPN container and a fixed container IP.

The chosen design is the mirror image of (a): **the VPN container joins the API container's
namespace** (`network_mode: "service:sentinel-api"`, profile `vpn`). The tunnel interfaces
(`gl<id>`), the routes and the IPsec policies that the sidecar creates live in the shared
namespace, so the API process uses them without any privilege of its own, and the API service in
`docker-compose.yml` is byte-for-byte unchanged. Without `--profile vpn` nothing is different from
v9.0. Podman supports the same `network_mode` (`podman-compose --profile vpn up -d --build`).

One consequence: the sidecar must *follow* the API container. When `sentinel-api` is re-created
(an update, a compose change), run `docker compose --profile vpn up -d` again — the console shows
"sidecar not reachable" with that command until you do.

The control endpoint listens on **127.0.0.1:8470 inside the shared namespace** — reachable from
the API container and from nothing else — and every request carries `VPN_CONTROL_TOKEN` from
`.env`. Configurations arrive over that endpoint at connect time, are written `0600` into a
tmpfs (`/run/vpn`) and deleted on disconnect; nothing is mounted from disk and nothing is logged.

In the database the whole secret (keys, PSK, certificates, the profile, user/password) is one
Fernet-encrypted JSON in `vpn_connections.config_enc` (`CRED_ENC_KEY`, like DNS providers and
cloud accounts). The API never returns it; `config_summary` holds only the endpoint, tunnel
address, key fingerprints, IDs and proposals. The WireGuard *public* key of the server is shown
in Edit so you can add it on the peer.

Safety checks on save (400 with the reason): a route of `0.0.0.0/0`, loopback/link-local, or one
that overlaps a network the API is attached to (the Docker/Podman bridge, the host LAN —
detected live, plus `VPN_LOCAL_CIDRS`) is refused, because it would cut the API off from its
database, broker and console. Overlaps between two connections are refused (409). `PreUp` /
`PostUp` in wg-quick files and `up` / `down` / `plugin` / `script-security` in `.ovpn` profiles
are refused (they would run commands inside the container); routes pushed by an OpenVPN server
are ignored (`route-nopull`) — only the Routes you list go through the tunnel.

## Deploy

On the RADIS server, in the RADIS folder:

```bash
sudo bash vpn/setup-vpn.sh          # or: sudo bash vpn/setup-vpn.sh --check  (report only)
```

It makes sure `/dev/net/tun` exists (persistent `modprobe tun`), looks for the kernel WireGuard
module (Oracle Linux 8/9 UEK and RHEL 9 kernels have it; RHEL 8 needs ELRepo `kmod-wireguard` —
the script prints the exact command; without it the sidecar falls back to **wireguard-go**
automatically, which works but is slower), writes `VPN_CONTROL_TOKEN` into `.env` when missing,
and runs `docker compose --profile vpn up -d --build sentinel-api sentinel-vpn`. The API picks the
token up when it is re-created by that command.

Then in the console: Administration → **VPN connections** → **Add connection**, paste the
configuration, list the LAN networks as routes, Save (auto-connect brings it up), and **Test**
with a database or device address inside the LAN (ping, TCP port, traceroute, and which
interface the kernel uses). Point database credentials, network devices and syslog targets at
those LAN addresses afterwards.

Firewall / cloud: the RADIS VM needs *egress* to the gateway — UDP 51820 (or the port in the
WireGuard endpoint), UDP/TCP 1194 for OpenVPN, UDP 500 + 4500 for IPsec. No inbound rule is
needed; the gateway must allow the RADIS peer to reach the routed LAN networks.

## Operating it

* **Status** (every 15 s): state (connected / connecting / error / disconnected), up since,
  handshake age (WireGuard), bytes in/out, endpoint, tunnel address, last error **and what to
  do** (the sidecar's output is matched against known causes: wrong credentials, TLS/CA
  mismatch, proposals rejected, traffic selectors refused, no answer on the port, missing
  NET_ADMIN/tun, no WireGuard module …). Event log per connection.
* **Disconnect** sets the connection to *wanted down*: auto-connect leaves it alone until you
  press Connect. Connect / Disconnect / Test / Delete are admin-only and audited.
* **Edit** while connected keeps the running tunnel on the old settings; the page says
  "Disconnect, then Connect to apply".
* **`VPN-DOWN`** (Detections, severity 4, default 5 minutes): an auto-connect connection that
  should be up is not. The alert names the connection, the routes that are unreachable, the last
  error and the fix.
* **Where the tunnel state shows up elsewhere**: the DB health page shows a banner when the
  monitored host's address is inside a tunnel route whose connection is down; network-device poll
  errors (Network devices → last error) say the same; Administration → Integrations has a VPN
  section; `GET /api/v1/vpn/status?host=<ip>` answers it for anything else.
* **Logs**: `docker compose logs sentinel-vpn` (the daemon prints connection ids, kinds and tool
  errors — never configuration contents); the API log prefixes `[vpn]`.
* **DNS**: the DNS servers of a connection are applied inside the sidecar (used by Test). The API
  container keeps Docker's resolver, so enter monitored hosts by **IP address**, or add `dns:` to
  the `sentinel-api` service in a compose override if you need LAN names from the API.

## Limits

* One tunnel per LAN network (overlapping routes between connections are refused).
* IPv4 routes are the tested path; IPv6 routes are accepted by the validators but the sidecar's
  test and status parsing are IPv4-only.
* Full-tunnel (`0.0.0.0/0`) is deliberately refused.
* Endpoint agents are not involved: an agent-side inspector still connects from the endpoint it
  runs on. The VPN serves what the *server* reaches directly (server-side inspection, SNMP, syslog
  targets, APM, WAF backend checks).

---

# Remote access (v9.1.x) — RADIS as the VPN **server**

Site-to-site above makes RADIS a *client* of your gateway. **Remote access** (Administration →
VPN → **Remote access** tab, `/app/vpn?tab=remote`) is the other direction: RADIS runs an
**OpenVPN** or **WireGuard** server and branch offices, laptops, admins and endpoint agents on the
internet connect *into* it. Through the tunnel they reach, at the server's tunnel address
(`10.88.0.1` by default):

| What | Where | How |
|---|---|---|
| Console / API | `10.88.0.1:8000` | the API listens in the shared namespace |
| MQTT broker | `10.88.0.1:1883` / `:8883` | DNAT in the sidecar to the `sentinelmqtt` container |
| Syslog | `10.88.0.1:514` | redirected to the API's 5514 listener |
| Everything else (Docker network, pushed networks, other clients) | — | only with **Full access** ticked |

## How it is built

Same sidecar (`vpn/control.py`, server mode, `POST /server/start|stop|peer`, `GET /server/status`),
same namespace trick: the OpenVPN/WireGuard server interface `glsrv`, the NAT and the firewall
rules live in the API container's namespace. Two things cannot be set on a container that shares
a namespace — the published UDP port and `net.ipv4.ip_forward` — so they go on **sentinel-api**
through the override `vpn/docker-compose.vpn-server.yml`, activated by `COMPOSE_FILE=…` in `.env`
(`sudo bash vpn/setup-vpn.sh --server --port 1194` writes it, opens firewalld/ufw, prints the OCI
security-list rule and the public endpoint). Installations without a VPN never load the override:
`docker compose up -d` is unchanged for them.

* **OpenVPN**: own CA (EC P-256) + server certificate + `tls-crypt` key generated with
  `cryptography` on the first Save; `dh none` / `ecdh-curve prime256v1`, AES-GCM, TLS 1.2+,
  `remote-cert-tls client`, `topology subnet`, fixed address per client through
  `client-config-dir`, `crl-verify crl.pem` (rebuilt on every revocation and pushed live; a connected
  revoked client is killed through the management unix socket), `status-version 2` for the peer list.
* **WireGuard**: server key pair; one key pair + preshared key per profile; `AllowedIPs <ip>/32`;
  peers added / removed live with `wg set`. Client files are QR-able (WireGuard mobile apps).
* **Firewall** (iptables in the sidecar, chains `GLX_SRV_*`, removed on stop): tunnel INPUT limited
  to the allowed ports (`VPN_SERVER_ALLOW_PORTS`, default `8000,5514`), the control port is
  dropped, FORWARD only to the broker DNAT (or everything with Full access), MASQUERADE out.
* **Keys**: everything is Fernet-encrypted (`vpn_server.secrets_enc`, `vpn_profiles.secret_enc`).
  A profile's key leaves the server **once** — in the `.ovpn` / `.conf` the admin downloads (or the
  installer fetches); after that it is erased and the row says who took it and when. Lost file =
  revoke + new profile. WireGuard preshared keys stay (encrypted) in the server material because
  the server side needs them.

## Deploy

```bash
sudo bash vpn/setup-vpn.sh --server --port 1194     # sidecar + UDP port + ip_forward + firewall + OCI reminder
```
Then **Remote access → Configure**: protocol, public endpoint (the VM's public IP / DNS name), UDP
port, client subnet (private, /16–/29), optional pushed networks and DNS, Full access → **Save**
(generates the keys) → **Start**. The page warns when the configured port is not the one
docker-compose publishes (`VPN_SERVER_PORT` in `.env`): change `.env`, `docker compose up -d`,
`docker compose --profile vpn up -d`.

**Profiles**: *Add profile* (user / site / agent) → **Get file** once (download, copy, QR for
WireGuard). Rename, **Revoke** (in-page confirm; applied live), Delete (revoked only). Live
facts per profile: connected, real address, handshake age, bytes; event log for the server.

**Agents through the VPN**: Installation page → *Enroll through VPN* (shown once the server is
configured; needs it running) → the command carries a one-time token bound to a per-agent profile.
* Linux `setup.sh --vpn`: fetches the profile with the token (`POST /api/v1/vpn/server/profile-by-token`,
  *before* enrollment burns the token), installs `wireguard-tools` / `openvpn` with dnf / yum /
  apt-get / zypper, writes `/etc/wireguard/guardlynx.conf` or `/etc/openvpn/client/guardlynx.conf`
  (0600), `systemctl enable --now wg-quick@guardlynx` / `openvpn-client@guardlynx`, waits for a
  ping of the server's tunnel address and writes `SERVER_IP=<tunnel address>` into the agent's `.env`.
  RHEL/Oracle Linux 8 need EPEL (+ ELRepo `kmod-wireguard` for WireGuard) — the script says so.
* Windows `windows_install.ps1` with `$env:VPN='wireguard'`: installs WireGuard silently from the
  official MSI (`https://download.wireguard.com/windows-client/wireguard-amd64-0.5.3.msi`; copy it to
  `C:\sentinel-agent\wireguard-amd64.msi` first on a PC without internet), installs the profile as the
  tunnel service `guardlynx`, then enrolls with `SERVER_IP` = tunnel address.
  `$env:VPN='openvpn'`: **not automated** — the script drops `guardlynx.ovpn` into OpenVPN
  community's `config-auto` and restarts `OpenVPNService` when OpenVPN 2.6 is already installed,
  otherwise it stops with the instructions (install OpenVPN / OpenVPN Connect, import the file,
  generate a new command).

## Operating it

* The manager loop (`VPN_POLL_SECONDS`) refreshes the peer list into the profiles, writes
  `peer_up` / `peer_down` events and restarts the server with back-off when it is wanted up and the
  sidecar lost it (container restart). **Stop** sets *wanted down*.
* **`VPN-PEER-DOWN`** (Detections, severity 3, **off by default**): an agent that enrolled through
  the VPN is online but its peer has not handshaked for N minutes — it reaches RADIS outside
  the tunnel or its VPN client stopped. The alert names the agent, the profile and the fix.
* Audit: `vpn.server.save|start|stop`, `vpn.profile.create|download|rename|revoke|delete|fetch`.
* Logs: `docker compose logs sentinel-vpn` prints `server start/stop/peer …` lines, never keys.

## Limits

* One server, one protocol at a time (switching needs the active profiles of the old protocol
  revoked; both key sets are kept). IPv4 only.
* Clients see the server's tunnel address only (plus pushed networks with Full access); the broker
  is reached through DNAT, so `MQTT_HOST` must resolve from the API namespace (the bundled
  `sentinelmqtt` does). With an external broker on the same host the DNAT targets that address.
* Changing the UDP port or the subnet needs Stop + Start (and the `.env` port).
