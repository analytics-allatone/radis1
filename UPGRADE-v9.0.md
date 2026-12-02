# GuardLynx v9.0 — what changed and how to upgrade

v9.0 answers the `allatone.tech` incident of 2 Nov 2026: the console listed the site as protected
while nginx on the gateway did not serve it (`ERR_SSL_UNRECOGNIZED_NAME_ALERT`). Two causes were
found and both are fixed:

1. **The gateway container could not reach GuardLynx for 19 hours** although the gateway host
   could (`telnet <server> 8000` worked). A firewalld reload removes the rules Podman adds for
   container traffic, and `waf-firewall.sh` only opened incoming 80/443. Its own `apply` even
   ran `firewall-cmd --reload`, and `PartOf=firewalld.service` never fires on a reload. The
   gateway kept serving its last saved configuration, without the new site.
2. **Delete + re-create left the site "DNS only".** Deleting a site turns its Proxy record into
   a DNS-only record; re-creating the same hostname kept it DNS only, so the configuration
   bundle skipped the site (`served: false, reason: DNS only`) while the console still listed it.

On top of the fixes, v9.0 makes the console show what each gateway *really* serves, puts the
gateway's container output in the console, adds editing of protected sites, brings certificates
back automatically after a re-create, and adds gateway nodes either **automatically in Oracle
Cloud** (VM + OCI Network Load Balancer) or **manually on any server** with a one-line installer.

`API-REFERENCE.md` and `upgrade-v9.0.sql` are regenerated from the code. Endpoint agents stay
8.9.1 (no change); the WAF gateway package is 9.0.0.

## 9.0.1 (4 Nov 2026) — console fixes

Server-only update (console + one API field); no database change, gateways and agents unchanged.

* **Admin menu** (top right): "My profile & time zone", "Settings" and "Logout" were invisible in
  every theme — the menu items inherited the header button's light text colour. They now use the
  page text colour (Logout in red), with a visible hover.
* **Page padding**: every console page (Overview, Groups, XDR, Firewall Logs, Activity Logs, WAF,
  AI & Data Flows, APM, VAPT, Compliance, Policies, Settings, Cloud & SSH keys, SOC2, Integrations,
  Dashboard, Agents) now sits exactly 20 px from the sidebar, the header and the right edge — set
  once in the layout; pages that added their own inset (SOC2, Integrations, Dashboard) no longer
  double it.
* **Groups**: agents were missing from their groups — `/get-agents` sent only the group *name*
  while the page matched on the group *id*, so every group showed "No agents". `/get-agents` now
  also returns `group_id`; the page matches on id (or name for older servers), lists every group
  (also empty ones), shows group tags with counts to filter, and puts agents without a group in a
  separate **Ungrouped agents** list.
* **SOC2 report**: the summary cards are locked to 120 px (a global 225 px card height leaked in
  from the dashboard styles); two columns on phones. Every **Key activity** field (Failed auths,
  Privileged actions, Anomalous changes, High severity, CPU …) is now clickable and opens its
  evidence: count and share, what it counts, the related trend, breakdowns (by user, source IP,
  reason, MITRE …), evidence rows and events, with **Copy summary**.
* **XDR map**: Remote endpoints and Top countries are separate blocks with spacing and their own
  scroll, long IPs/cities wrap, and the map card and the connection-flow section below no longer
  run into each other.
* **APM → SLOs & business**: the Service level objective and Business transaction forms were
  stacked in a right-aligned column with large gaps (a `form` style of the login page leaked into
  every console form). Login/Register/Forgot styles are now scoped to their pages, and the forms
  use a responsive grid with aligned labels, inputs and the Add button.
* **Overview → Customise**: the **Done** button (and every primary button) turned its label
  invisible on hover — the generic hover background overrode the primary colour. Primary buttons
  now keep their colours and get the theme's hover shade.
* **Phone / tablet header**: on phones the top bar's icons dropped under the bar and covered the page
  title (a dashboard style leaked in), and between 769 and 987 px the page started 20 px under the
  header. Both fixed.
* **Activity Logs**: long details (JSON, URLs, tokens) no longer overflow the table: shown as
  `key: value` lines that wrap inside the column, clamped to four lines with **Show all / Show less**.

Upgrade: `bash update.sh ~/sentinel-agent-v9.0.1.zip --yes`, or unzip
`guardlynx-server-update-v9.0.1.zip` over the folder and `docker compose build sentinel-api && docker compose up -d`.

## 1. Fix today, before upgrading (8.9.1)

On the **gateway host**:
```bash
podman network reload --all
firewall-cmd --permanent --zone=trusted --add-interface=podman2 && firewall-cmd --reload && podman network reload --all
podman exec sentinel-waf curl -sS -m 5 http://<guardlynx-ip>:8000/api/health; echo     # must print "status":"Success"
```
In the **console**: WAF → Proxy → `allatone.tech` → switch **DNS only** to **Proxied**.
Within a minute the gateway downloads the configuration with the site.

## 2. Upgrade — server first, then gateways

```bash
scp sentinel-agent-v9.0.zip opc@<server>:~/
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.0.zip --yes
```
or unzip `guardlynx-server-update-v9.0.zip` over the folder (works from 8.8, 8.9.0 or 8.9.1),
then `docker compose build sentinel-api && docker compose up -d`.

* **Database.** `AUTO_CREATE_TABLES=true` creates the 5 new tables and the 6 new columns at
  start. By hand: `psql -U <user> -d <db> -f upgrade-v9.0.sql` (additive, idempotent). Alembic:
  `alembic upgrade head` (revision `0009_v90`).
* **docker-compose.yml** now mounts `./gateway/geoip` into the API container so new gateway
  nodes can receive the GeoLite2 files. Copy your `.mmdb` files into `gateway/geoip` on the
  GuardLynx server (they are already on the gateway host in
  `/u01/sentinel-agent-main/gateway/geoip`). `update.sh` takes the new compose file.
* **After the upgrade, open WAF → Overview once**: sites left DNS-only by an earlier
  delete/re-create are re-linked and set back to Proxied.
* **Gateways → 9.0.0** (on every gateway host):
  ```bash
  cd /u01/sentinel-agent-main/gateway
  sudo bash update-gateway.sh --zip ~/guardlynx-gateway-v9.0.zip
  sudo bash waf-firewall.sh status        # "container → GuardLynx: OK"
  ```
  This reinstalls `waf-firewall.sh` with outbound rules for the container and two systemd
  units: `sentinel-waf-firewall.service` (re-applied on firewalld reload) and
  `sentinel-waf-firewall-watch.service` (checks every 10 s and re-applies when a reload or
  netavark removed the rules). `setup-waf.sh` now refuses to finish when the container cannot
  reach GuardLynx and prints the cause and fix.

## 3. Sites: the console shows what is really live

* **Live column** in WAF → Overview → Protected applications: *Live 2/2*, *Partial 1/2*,
  *Not live*, *HTTP only* (TLS on, no certificate), *No gateway*. Click it for every gateway:
  state, reason, since when, and the fix with links to Gateways, Logs and Certificates.
  A 9.0 gateway reports the server blocks nginx really loaded (`serving`); older gateways are
  judged from the configuration GuardLynx last sent them.
* **Banner** at the top of the WAF page when a gateway is offline or stuck: which one, since
  when, how many sites are not live there, and the fix.
* **Deploy progress** after saving a new site, an edit or a policy: "Waiting for gateways… live
  on 1 of 2", then success or the reason.
* **Alert `WAF-SITE-NOT-LIVE`**: a site not live on any online gateway (or HTTP-only while TLS
  is on) for 10 minutes. Set under detection rules like the others.
* **Edit** button per site: name, hostname, origin, mode, TLS, owner, notes and certificate,
  with a preview of the changes, Save / Cancel. A hostname change renames the Proxy record;
  an origin change updates the default pool while it still mirrors the origin, and is refused
  (with the reason) once Routing owns it. Policy shows these fields and opens the editor, so
  there is one place to change them. Creating and editing sites is admin-only and audited.
* **Certificates after delete and re-create** come back on their own: creating a site (or
  renaming one) attaches the best unbound certificate in the library that covers the name.
  The create and edit forms show which certificate will be used, let you pick another one, or
  request a new one. WAF → Certificates has **Attach to site** for unbound certificates. A
  certificate serving another TLS site is never taken away; a wildcard or multi-domain one is
  shared.

## 4. Gateways: logs, outages and the firewall

* **WAF → Logs → Container output**: everything `podman logs sentinel-waf` shows (agent lines,
  nginx stderr, tracebacks), folded (×count, first–last time) so a long outage is a handful of
  lines. Gateway selector, search, level, time, and a **Live** toggle (every 5 s). The gateway
  keeps unsent lines on disk (`/var/lib/sentinel-waf/logspool.json`, up to 20 000 entries / 10 MB)
  through restarts and outages and uploads them when it reconnects.
* **Outage records**: when the gateway reaches GuardLynx again it sends one entry, e.g.
  "GuardLynx was unreachable from 1 Nov 19:12 to 2 Nov 14:20 (1783 attempts: timeout 1750, no
  route 15, refused 18)", with the diagnosis and the exact fix. WAF → Gateways shows the last
  outage per node and a **Logs** button.
* **`diagnose-waf.sh`** has a new section *Outbound from the container* (host vs container
  reachability, FORWARD policy, NAT, firewalld zone).

## 5. Adding gateway nodes: automatic (Oracle Cloud) or manual (any server)

WAF → Admin → **Enable HA** and **Add node** offer both paths. Every node, automatic or
manual, appears under **Node jobs** with a step timeline, Retry and Remove node.

**Automatic in Oracle Cloud** — GuardLynx creates the VM, installs the gateway and puts an
**OCI Network Load Balancer** in front of all nodes of the group (TCP 80/443, client IP
preserved, health checks); point your hostnames at the NLB's public IP. A preflight checks
the subnet, routes, security lists, the shape and that new VMs can reach GuardLynx before
anything is created. Optional **automatic node creation** when the group stays over its load
thresholds (WAF → Admin → Scaling), with a node limit and cooldown; off by default.

What you set up once in Oracle Cloud:
1. A user (or group) with these policies on the compartment: `manage instance-family`,
   `use virtual-network-family`, `manage network-load-balancers`, `read app-catalog-listing`.
2. An API key for that user (Profile → API keys → Add API key). Enter tenancy OCID, user OCID,
   fingerprint, private key, region and compartment under **Administration → Cloud & SSH
   keys** and press **Test**. The key is checked against its fingerprint, stored encrypted and
   never shown again.
3. Gateway subnet security list: TCP 80 and 443 in from 0.0.0.0/0, and out to GuardLynx port
   8000. The NLB subnet must be public.
4. Optional: SSH public keys under **Cloud & SSH keys** — they are added to every VM GuardLynx
   creates.

**Manual on your own server** (another cloud, on-premises, VMware, an existing VM): GuardLynx
shows one command with a one-time code (no token to copy):
```bash
curl -fsSL http://<guardlynx>:8000/api/v1/waf-cloud/bootstrap.sh?code=<one-time code> | sudo bash
```
It installs Podman/Docker if missing (dnf, yum or apt), exchanges the code for the gateway
token once, downloads the gateway package and GeoIP files, runs `setup-waf.sh` and reports each
phase to the console. The code expires (24 h by default) and can be regenerated. Traffic choices
for manual groups are unchanged: keepalived virtual IP (active-passive) or your own load
balancer / DNS round-robin (active-active); manual nodes can also join an OCI NLB by private IP.
Without an Oracle Cloud account the automatic option is shown greyed out, and the load alert
`WAF-SCALE-UP` carries the manual command.

## 6. New settings (all optional)

Server: `CLOUD_PROVISIONING=0` stops the node-job loop (default on); `WAF_GEOIP_DIR` — where
the API finds GeoLite2 files for new nodes (default `gateway/geoip`).
Gateway agent: `LOG_BUFFER` (20000), `LOG_SPOOL_MB` (10), `LOG_SPOOL_SAVE_SECONDS` (30),
`WAF_CAPTURE_OUTPUT` (1), `CONTAINER_LOG_FOLD_SECONDS` (300), `CONNECTIVITY_DIAG_SECONDS` (600).
Gateway host: `WAF_FW_WATCH_SECONDS` (10).

## 7. Database changes (additive)

New tables: `waf_site_deploy_state`, `cloud_accounts`, `ssh_keys`, `waf_cloud_nodes`,
`waf_cloud_lbs`. New columns on `waf_gateways`: `served_manifest`, `served_manifest_version`,
`serving`, `serving_version`, `serving_at`, `connectivity`. New log kinds in `waf_gateway_logs`:
`container`, `connectivity`. New detection rule `WAF-SITE-NOT-LIVE`.

## 8. Not tested against real systems (please check on a pilot)

* **Oracle Cloud**: nothing ran against a real tenancy. Request signing matches Oracle's
  published test vectors byte for byte, and every request body was checked against the OCI API
  reference and a simulated OCI service (lifecycles, retries, quota errors, restart resume). Do
  the first automatic node with someone watching WAF → Admin → Node jobs. The preflight checks
  security lists, not network security groups (NSGs).
* **Gateway firewall**: the egress rules, the `trusted` zone and both systemd units were tested
  with fake `iptables`/`firewall-cmd`/`podman` and, for the failure itself, inside a Linux network
  namespace (REJECT → "No route to host", DROP → timeouts, recovery). Run
  `sudo bash waf-firewall.sh status` on your Oracle Linux gateway after the update, then
  `sudo firewall-cmd --reload` and `status` again: it must still say OK within ~10 s.
* The one-line installer and the token travel over HTTP when the console is on
  `http://…:8000`, as `setup-waf.sh` did before; serve the console over HTTPS for production.
