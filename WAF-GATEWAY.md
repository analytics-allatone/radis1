# RADIS WAF gateway — how it works and how to deploy it

## What it is

A **gateway** is a small server running **nginx + ModSecurity v3 + OWASP Core Rule Set 3.3**.
Every request to a protected site passes through it. RADIS is the control console: it
holds the policy, certificates and routing, and the gateway pulls them from RADIS.

```
 Internet ──► WAF gateway ──────────────► your web servers (origins)
   :80/:443     │  ▲   inspect, block or route
                │  └── config bundle every ~10 s (policy, routes, certificates, blocklist)
                └────► detections back to RADIS (attack log, drill-downs, auto-block)
```

For each request the gateway, in order:

1. skips all checks for the site's **IP allow list**;
2. denies the RADIS **blocklist**, the **IP deny list**, **geo-blocked countries**, **custom
   path rules** and **bad-bot user agents** (each with its own block/alert action);
3. applies the site's **rate limit** (`429`);
4. runs **ModSecurity + OWASP CRS** (SQL injection, XSS, RCE, file inclusion, protocol attacks,
   scanners) with per-category **block / alert / off**;
5. **routes** the request: first matching rule wins → forward to a backend pool, redirect,
   fixed response, or maintenance page; otherwise the site's default pool.

Site mode: **Enforcing** blocks; **Monitor** records what *would* have been blocked but lets
everything through (start new sites here for 1–2 weeks); **Off** passes traffic and only routes.

## Deploy

### 1. Register the gateway
WAF → **Gateways** → *Register gateway*. Copy the token (shown once).

### 2a. Pilot on the RADIS server
```bash
# .env in the RADIS folder
WAF_GATEWAY_TOKEN=gwt_xxxxxxxx
WAF_HTTP_PORT=80          # change if 80/443 are taken on this machine
WAF_HTTPS_PORT=443

docker compose --profile waf up -d --build
docker compose logs -f sentinel-waf        # "applied configuration <version>"
```

### 2b. Production: a dedicated DMZ server (recommended)
Small Linux VM (2 vCPU / 4 GB to start; run two for redundancy — see *High availability*),
Docker installed, able to reach RADIS over HTTPS. Copy the `gateway/` folder there:
```bash
sudo bash setup-waf.sh --url https://guardlynx.bank.local:8000 --token gwt_xxxxxxxx
#   --ca /path/internal-ca.pem   if RADIS uses an internal CA
#   --http-port / --https-port   to change the published ports
#   --geoip /path/file.mmdb      GeoIP database (found automatically under /u01, /opt, … otherwise)
#   --ha-vip …                   active-passive pair, see "High availability"
#   --help                       every option
```
The gateway shows **online** under WAF → Gateways within ~10 s.

### 3. Put the gateway in the traffic path (per site)
The domain name does **not** change — only where it points:
- **DNS**: change the site's A/AAAA record to the gateway's public IP (lower the TTL to
  5 minutes the day before so you can switch back quickly), or
- **Firewall/NAT**: forward public 80/443 to the gateway instead of the web server, or
- point your **load balancer** pool at the gateway.

Then **lock the origins down**: web servers accept 80/443 only from the gateway's IP,
otherwise attackers can bypass the WAF by calling the server directly. The gateway passes
the visitor's address in `X-Forwarded-For` / `X-Real-IP` — log that on the web servers.

### 4. Certificates (WAF → Certificates → Add certificate)
- **Let's Encrypt, HTTP-01** — automatic once DNS points at the gateway and port 80 is open
  from the internet (every gateway answers the challenge itself and forwards unknown tokens to RADIS).
  Press *Check reachability* first: failed attempts count towards Let's Encrypt rate limits.
  Use *Let's Encrypt — staging* for trial runs.
- **Let's Encrypt, DNS-01** — for wildcards (`*.bank.in`) or sites not reachable from the
  internet: add the TXT records shown, then press *Verify*.
- **Other ACME CA** — internal PKI with ACME (step-ca, enterprise CAs): give its directory URL;
  set `ACME_CA_BUNDLE=/path/ca.pem` in RADIS's `.env` if that CA uses a private root.
- **Upload certificate** (from your CA) — either
  - **Certificate + Private key + CA bundle**: three file slots (or paste the text). Accepts PEM
    `.crt/.pem`, binary DER `.cer/.der`, CA bundles as `.ca-bundle/.crt/.pem/.p7b` in any order,
    an encrypted key with its passphrase, a full-chain file, or one PEM holding key + certificate; or
  - **PFX / P12** (`.pfx/.p12` exported from Windows/IIS or your CA) + its password.
  Press **Check** first: it confirms the key matches, the certificate covers the site, it is not
  expired, RSA ≥ 2048, shows issuer / validity / chain / fingerprint, and warns about a missing CA
  bundle, unrelated certificates or SHA-1. Then **Save & activate** — gateways serve it on their
  next sync. The root CA is never served (clients already trust it).
- **Self-signed** — internal/test only.

ACME certificates renew automatically 30 days before expiry (sweep every 6 h, or *Check
renewals now*). Any certificate within 14 days of expiry raises a `WAF-CERT-EXPIRY` alert in
the SOC feed. Private keys are encrypted with `CRED_ENC_KEY` and are never downloadable.

### 5. Backends of a hostname (sites table → Routing, Proxy tab → Backends) — v8.9
Every hostname the WAF serves has a **Backends** panel: its origins, how they are balanced, an
active health check, and the routing rules — domain-centric, with the same panel reachable from
the protected-sites table and from each proxied record.

- **Origins** — any number, as `https://10.20.0.21:8443`, `http://app01.bank.local:8080` or
  `10.0.0.5` (http, port 80): IP or DNS name, http or https (one scheme per set), **weight**,
  **backup** (used only when every primary is down), **down** (disabled), and per origin
  **max_fails / fail_timeout** (nginx's passive check; empty = the set's defaults). The panel
  shows the resulting **failover order**.
- **Load balancing** — *round robin (weighted)*, *least connections*, *sticky by client IP*
  (`ip_hash`), *sticky by cookie* (consistent hash on a cookie `glx_<upstream>` the gateway sets on
  the first response; survives node changes better than ip_hash behind NAT), *random (two choices,
  least connections)*. nginx does not allow backup origins with the hash / random methods — the
  console refuses the combination instead of shipping a configuration nginx rejects.
- **Active health check** — nginx OSS has none, so the **8.9 gateway agent** probes every origin
  (`GET <path>` with a Host header, timeout, expected status such as `200` or `200-399`, *fall* /
  *rise* counts). After *fall* failures the origin is marked `down` **on that node** and nginx stops
  sending it traffic; after *rise* successes it is back. Up/down changes are in WAF → Logs
  (kind *upstream*). Implementation: the bundle carries `upstreams.json` (deterministic, the same on
  every node) and the pool's `upstream` block says `include /etc/nginx/sentinel-node/upstreams/<name>.conf`;
  the agent writes that file from `upstreams.json` plus its probe results, runs `nginx -t` and
  reloads. Health therefore never changes the bundle version. When every origin fails its probe
  none is marked down (nginx would answer 502 "no live upstreams"); passive `max_fails` still
  applies. Gateways older than 8.9 get the origins inline and a warning: no active checks until
  they are updated.
- **Live per origin** — health on every gateway (up / down / partly down / no probe), probe
  latency, **request share** and **5xx rate** of the last 5 minutes (the agent counts
  `$upstream_addr` / `$upstream_status` from its access log), average upstream time.
- **Shared backend groups** — a named set of origins + method + health check that any number of
  hostnames use (a hostname's pool *links* to the group). One upstream `bg<id>` is rendered for all
  of them; editing the group updates every hostname on the next sync. A group cannot be deleted
  while a pool links to it.
- **Routes** — unchanged: match on path prefix or regex, methods, a header, a query parameter,
  client IP ranges; forward to a pool (strip/replace prefix, add headers, N% to a canary pool),
  redirect, respond, maintenance page. **Test a request** shows which rule matches.
- **Test through the gateway** — a gateway node requests the hostname through its own nginx and
  reports the status, time, request id, route and **the origin that answered** (needs 8.9).

Validated against real nginx 1.24 + ModSecurity in `src/tests/test_waf_backends_nginx.py`:
weighted round robin (3:1), least_conn, ip_hash, sticky cookie, backup taking over when the primary
dies, and the probe marking an origin down (nginx stops using it) and up again.

### 6. Proxy records (WAF → Proxy) — v8.8
The Proxy tab is the Cloudflare-style view of the same sites: one record per hostname.
- **Name**: `app.example.com`, the zone apex `example.com` (type the bare domain for `@`) or a
  wildcard `*.example.com` (one leading label; a more specific record wins in nginx).
- **Content** = the **origin** (the server behind the WAF): A (IPv4), AAAA (IPv6) or one CNAME.
  Several A/AAAA values for one name = several origins, balanced by the gateway. A CNAME cannot be
  combined with other values. A gateway address on port 80/443 is refused (it would loop).
- **Proxied** (orange cloud): the record owns a protected site; its hostname, default pool and
  (for https origins) SNI follow the record — editing the origin, renaming or adding values reaches
  the gateway on its next sync. Servers added by hand under Routing are kept.
  **DNS only**: the gateways stop serving the name; the policy is kept for when it is proxied again.
  **Delete** removes the site (policy, routing, its redirect rules); attack history and
  certificates stay. Deleting a site under Sites keeps its record as DNS only.
- Every record shows its **state** in words: *Proxied — served by gateway X, origin Y*, whether
  public DNS already points at the gateway (*DNS still points at the origin — set the A record to
  203.0.113.10*), and which certificate serves HTTPS. *Needs action* lists the ones not finished.
- **HTTPS certificate**: *Automatic* uses the site's active certificate, else the valid library
  certificate covering the name that expires last (one wildcard can serve many hosts); or pin one.
- **Import**: BIND zone files (registrar / Cloudflare exports incl. `cf-proxied:true|false`,
  `$ORIGIN`, `$TTL`, `@`, relative, owner-less and multi-line records; give the *Zone* when the file
  has no `$ORIGIN`) or this page's CSV. Values that are gateway addresses are not taken as origins.
- **Check DNS** states: ok · partial (some answers bypass) · bypass (origin) · elsewhere ·
  unresolved · no gateway address. Set each gateway's **public IP** under Gateways first.
- An origin hostname the gateway cannot resolve no longer blocks the whole configuration: the
  gateway reports `host not found in upstream`, RADIS leaves that server out (warning; the host
  answers 502) until the record is saved again or 24 h pass.
- `GET /waf/gateway/preview` → `manifest` lists every site as served / not served with the reason
  (DNS only, invalid name) plus origins and certificate; `built_by` names the API instance. The
  bundle version is a hash of the rendered files and changes only when the configuration does.

#### Pointing DNS at the gateway — any registrar
1. Add the hostname as Proxied with the origin as content; the gateway serves it within ~10 s.
2. A day before, lower the record's TTL at your DNS provider to 300 s (GoDaddy minimum: 600 s).
3. At the DNS provider: **A** → the gateway's public IPv4 (one record per address); **AAAA** → the
   gateway's IPv6, or delete the AAAA (otherwise IPv6 visitors bypass the WAF); replace a CNAME on
   the name by the A record; for Cloudflare set the record to *DNS only* (grey cloud).
4. Press **Check DNS** until it says *DNS points at the WAF* (caches keep old answers for the old TTL).
5. Issue the certificate (Let's Encrypt HTTP-01 works now), lock the origin to the gateway's IP,
   raise the TTL again. Undo = A record back to the origin and the record to DNS only.

#### DNS providers (WAF → Proxy → DNS providers, admin only)
Connect **GoDaddy** (API key + secret, Domains API v1 `sso-key`; optional OTE test environment),
**Hostinger** (API token from hPanel, `developers.hostinger.com/api/dns/v1/zones`), **Cloudflare**
(API token with Zone → DNS → Edit and Zone → Read) or **Other registrar (manual)**. Credentials are
encrypted with `CRED_ENC_KEY` and never shown again. Per zone:
- **Show records** / **Import into Proxy** (preview → Import), same rules as the zone-file import.
- **Point proxied records to the gateway**: a preview of every change (A = gateway IPv4, AAAA =
  gateway IPv6 or deleted, CNAME on the name removed), then **Apply…** → **Apply now**. The previous
  values are stored; **Revert** puts them back (refused if someone changed those records at the
  provider since, unless *Revert anyway*). The manual provider shows the same list to do by hand,
  with "now" = today's public DNS answer.
- GoDaddy restricts its management/DNS API: per GoDaddy's April 2026 update an account qualifies
  with 1+ domains at GoDaddy, an active Discount Domain Club Pro membership, or $20+/month of
  eligible purchases (earlier: 10+ domains or a paid plan); otherwise the API answers
  403 ACCESS_DENIED. GoDaddy documents the key + secret as legacy for Domains v1 (v3 needs a
  personal access token, not supported here yet). 60 requests/minute.
- **Not tested against live provider accounts** (no credentials were available when building it):
  the HTTP calls follow the providers' published APIs and are unit-tested with recorded response
  shapes. Use *Test connection* and the preview first; the revert is there for a reason.

### Countries in the attack log
The country comes from the gateway's GeoLite2 database. When an event arrives without a valid ISO
code (no database, `-`, empty), RADIS fills it with its own lookup — cache, then a local
GeoLite2-City database when `GEOIP_DB_PATH` is set on the server, then freeipapi.com (at most 25
new addresses per batch, in the background; ingest never waits). Private / reserved addresses
stay **Unknown** (tooltip says why; drill into *Unknown* to see them). Existing events:
WAF API `POST /api/v1/waf/events/geo-backfill?limit=500` (admin; repeat until `ips_remaining` is 0)
or on the server `docker compose exec sentinel python -m waf_engine.geo_fill --backfill`.
`GET /api/v1/waf/geo/status` shows the source and the queue. Without a server database the
online fallback sends attacker IPs to freeipapi.com — set `GEOIP_DB_PATH` to avoid that.

### Optional: country blocking
Download the free **GeoLite2-Country.mmdb** from MaxMind into `gateway/geoip/` (compose) or
the `geoip/` folder next to `setup-waf.sh`, then restart the gateway. Until then the console
says geo rules are "not enforced".
### Country blocking (GeoIP)
The gateway needs a MaxMind-format database: **GeoLite2-Country.mmdb** or **GeoLite2-City.mmdb**
(free MaxMind account), GeoIP2 Country/City, or DB-IP **dbip-country-lite** — all work, the
country is read from `country.iso_code` (or a flat `country_code` field, detected automatically).

`setup-waf.sh` finds the file by itself in: the `geoip/` folder next to it, the folder **above** the
gateway folder (e.g. `/u01/sentinel-agent-main`), **`/u01` (any depth)**, `/opt`, `/srv`, `/data`,
`/usr/share/GeoIP`, `/usr/local/share/GeoIP`, `/var/lib/GeoIP`, `/etc/GeoIP` and `$HOME` — or take
it explicitly:
```bash
sudo bash setup-waf.sh --url … --token … --geoip /u01/geo/GeoLite2-City.mmdb   # file or folder
sudo bash setup-waf.sh --url … --token … --require-geoip                        # stop if none is usable
```
It proves the database with a real lookup before and after starting the container, mounts it
read-only (the folder when it holds only GeoIP files, so `geoipupdate` refreshes are picked up live;
otherwise just the file — `/u01` itself is never mounted or relabelled), and the agent writes the
`geoip2` include for nginx. WAF → Gateways shows per gateway which database is loaded and its build
date, and a red **no GeoIP** warning when geo blocking is configured but that node has no database.
With GeoIP loaded, the country is also in every event and in the traffic dashboard.

*Why a database in /u01 was ignored before 8.8:* only `<gateway folder>/geoip/GeoLite2-Country.mmdb`
was mounted into the container (fixed folder, fixed file name, Country only) and the agent checked for
it once at start.

For the compose pilot set `WAF_GEOIP_DIR=/path/to/folder` in `.env`.

## Operating it
- **Change policy** in the console → every gateway applies it on its next sync (~10 s).
- **Bad change?** RADIS first checks the generated configuration itself (every nginx variable
  referenced must be defined) and does not hand out a configuration that fails; the gateway then
  validates with `nginx -t`; if that fails it keeps running the previous configuration. Either way
  the console shows it: WAF → Gateways (status *error*, the nginx -t output and the site the failing
  line belongs to), a banner on the overview and in the site's policy editor, WAF → Logs, and after
  5 minutes a `WAF-GATEWAY-SYNC` alert.
- **Custom rules** match a path (`/admin/*`, `/x/*.php`) or a path with a query
  (`/?file=../../../../etc/shadow`, `*?id=*'*` — matched against the raw request URI, case-insensitive;
  the parameter may appear anywhere in the query; `*` is the only wildcard). Invalid patterns are
  refused in the rule editor.
- **Block an attacker** from any drill-down → it reaches every gateway on the next sync.
- **View what runs**: WAF → Gateways → *View generated configuration* (per group: *Configuration*).
- **A gateway restarts while RADIS is unreachable**: it serves the last configuration that passed
  `nginx -t` (kept in the `sentinel-waf-state` volume) and buffers events, traffic and logs.

### Traffic dashboard (WAF → Traffic)
Every request — not only attacks — is aggregated by the gateway into per-minute rollups per site:
requests, blocked (gateway rule, ModSecurity, rate limit), monitored (would have been blocked),
declared crawlers vs automation (curl, scripts, scanners, empty user agent) vs humans, 2xx–5xx,
bytes received/sent, response-time and origin-time histograms (p50/p95/p99), top paths (query
strings removed), countries and status codes. *Live* refreshes every 10 s over the last 15/60 min;
history 1 h / 24 h / 7 d / 30 d or a custom range; each KPI shows the change against the previous
period of the same length; filter by site and gateway. Stored in `waf_traffic_rollups`
(TimescaleDB hypertable, metrics retention).

### Logs (WAF → Logs)
- **Gateway logs**: nginx error-log lines (origin errors such as `connect() failed`, TLS/certificate
  errors, worker problems — identical lines folded with a count, at most 120 distinct lines a minute
  per gateway, attack lines excluded because they are events), every configuration result
  (applied / rejected with the full `nginx -t` output / reload failed / RADIS unreachable, repeats
  folded per 5 minutes), skipped rules and other bundle warnings, sites not served, certificates that
  do not load or expire within 14 days, GeoIP database state, available updates. Filter by gateway,
  kind, level and time; full-text search. Buffered on the gateway (5 000 entries) while RADIS is
  unreachable and kept across a restart.
- **Admin audit**: who changed what in the WAF — every create / update / delete / deploy / rotate /
  block request under `/api/v1/waf/` with user, role, source IP, target, outcome and the request fields
  (keys, passwords and certificates redacted).

### High availability — WAF → Admin (v8.9)
**WAF → Admin** is the dashboard for the gateway fleet: every node with its **role** (active /
standby / standalone / draining / fault), group and virtual IP, **load** (requests/s, CPU %,
memory, open connections, load average — reported by the 8.9 agent every sync), live traffic of the
last 5 minutes (req/s, latency p95, 5xx rate, bandwidth), configuration version and sync state,
*update available*, GeoIP state, last error, keepalived state / priority; per node **Load** opens
the history charts (1 h / 6 h / 24 h). Groups show their status, members and the scaling
thresholds with the current values.

**Enable HA** (one click): name the group, pick the mode, list the nodes → RADIS creates the
group, registers every node and prints **the exact `setup-waf.sh` command per node** (URL, token,
node name, virtual IP, VRRP priority 150 / 100 / 90…, router id, `--ha-peer` for every other node,
`--open-firewall`). Tokens are shown once. **Add node** does the same for one more node of an
existing group (a registered, ungrouped gateway can be moved in; *rotate* issues a fresh token so
the command is complete). RADIS does **not** create the servers: prepare a Linux VM (Docker or
Podman) per node and run the command there.

Every node of a group gets the same configuration — byte-identical, so the console can show
*consistent*; per-node files (GeoIP database, ACME forwarding, trusted proxies, health-check
upstream includes) live in the node's own `/etc/nginx/sentinel-node/`. A group can serve every
proxied site or a chosen set. A node that stops syncing for 3 minutes raises `WAF-GATEWAY-DOWN`
(naming the nodes that still serve); thresholds are in Detections → Rules.

Certificates, the blocklist and policies come from RADIS, so they are identical on every node.
**ACME HTTP-01 works on whichever node the CA reaches**: outstanding tokens are in the bundle and every
node answers them itself; RADIS waits (up to `ACME_GATEWAY_WAIT_SECONDS`, default 45) for online
nodes to apply them before asking the CA, and a node that has not synced yet forwards the request to
RADIS.

**Active-passive (floating IP, keepalived/VRRP)** — both nodes in one L2 network; DNS points at the
virtual IP:
```bash
# node 1 (primary)                                   # node 2 (standby)
export WAF_HA_AUTH_PASS='Gl8Vrrp1'                   export WAF_HA_AUTH_PASS='Gl8Vrrp1'
sudo -E bash setup-waf.sh --url … --token <tok1> \   sudo -E bash setup-waf.sh --url … --token <tok2> \
  --ha-vip 10.20.0.50/24 --ha-priority 150 \           --ha-vip 10.20.0.50/24 --ha-priority 100 \
  --ha-peer 10.20.0.12 --open-firewall                 --ha-peer 10.20.0.11 --open-firewall
```
`setup-waf.sh` installs keepalived (dnf/yum/apt), writes `/etc/keepalived/keepalived.conf`
(validated with `keepalived -t`), a health check (`docker`/`podman exec sentinel-waf` → nginx health
endpoint, every 2 s, 2 failures = fault) and a notify script that tells the gateway its role. The
VIP moves in ~3 s when the container or server fails. Options: `--ha-interface` (default: the
default-route NIC), `--ha-router-id` (1-255, same on both, unique in the LAN; default 51),
`--ha-peer` for unicast VRRP (needed where multicast is filtered: most clouds, many firewalls), and
`--bind <VIP>` to publish only on the virtual IP (sets `net.ipv4.ip_nonlocal_bind=1`). Preview the
file without changing anything: `WAF_HA_AUTH_PASS=… bash setup-waf.sh --ha-print --ha-vip … --ha-priority …`.
In clouds (OCI/AWS/Azure) a VRRP address is not routed by the provider: use active-active behind the
provider's load balancer instead, or the provider's secondary-IP failover.

**Console control of keepalived (8.9).** With `--ha-vip`, `setup-waf.sh` also installs
`sentinel-waf-ha.service` on the host (`ha/sentinel-waf-ha-helper.sh`) and mounts
`/var/lib/sentinel-waf-ha` read-write into the container. The helper shares the keepalived state
and priority with the agent and executes requests the agent leaves there:
- **Failover now** (Admin, on the node holding the VIP) — lowers this node's VRRP priority to 10
  (`keepalived -t`, then `systemctl reload keepalived`); the standby takes the virtual IP within
  ~3 s. **Restore priority** puts the value from `gateway.env` back (keepalived then preempts).
- **Drain** — takes a node out of its group gracefully: it is left out of DNS plans, its priority
  is lowered to 10 so the VIP moves, the console shows *draining*; it keeps syncing and serving
  whatever still reaches it. **Undrain** restores the priority.
- Every command is logged in WAF → Logs (kind *ha*). Without the helper (older setup) the node
  reports "no host helper" and the buttons explain what to run. Nothing here was run against a real
  two-node keepalived pair — `keepalived -t` validation and the helper's file protocol are tested.

**Active-active** — all nodes serve at the same time:
- **DNS**: publish one A record per node for each site (round robin). With an **API DNS provider**
  linked to the group (Proxy → DNS providers; GoDaddy / Hostinger / Cloudflare), Admin → *DNS
  nodes* previews and applies **add node to DNS / remove node from DNS**: every hostname the group
  serves gets exactly the public addresses of the non-draining nodes ± the chosen node (recorded
  under Proxy → DNS changes, revertable; never leaves a name without an address). Set each node's
  public IP under WAF → Gateways first. Use a short TTL (60–300 s).
- **Load balancer** (F5, HAProxy, cloud LB) in front: TCP pass-through on 80/443 to every node,
  health check `GET /` with a protected `Host` — or HTTP mode, then start each node with
  `--trusted-proxies <LB addresses>` so the gateway uses the visitor's address from
  `X-Forwarded-For` for blocks, rate limits and GeoIP.
- Rate limits are counted per node (a client spread over N nodes gets up to N × the limit).

### Load-based scaling (WAF → Admin → group → Scaling & DNS) — v8.9
Per group: thresholds for **requests/s, CPU %, memory %, open connections, latency p95 (ms) and
5xx rate (%)** with a **sustain window** (minutes). Requests/s and connections are summed over the
nodes, CPU and memory averaged (adding a node lowers them), latency and 5xx come from the traffic
rollups of all nodes. When a threshold stays exceeded for every minute of the window:
- the detection **`WAF-SCALE-UP`** is raised in the SOC feed (one per group per hour by default),
- Admin shows the banner *capacity threshold exceeded — add a node* with the ready-made
  `setup-waf.sh` command for the next node (and *Add node* to register it so the command carries
  its token), plus *Add node to DNS* for active-active groups with an API provider.

The minute in progress is ignored and a minute without data never counts as exceeded, so an
offline group cannot trigger the alert. v9.0: with **automatic node creation** on (same editor,
needs an Oracle Cloud account and an OCI Network Load Balancer on the group) RADIS also
creates one VM per breach — see below; without an account the banner stays the manual path
(one-line installer for any server).

### Adding nodes: Automatic (Oracle Cloud) or Manual (any server) — v9.0
Enable HA, a group's **Add node** and automatic scaling offer the same two paths:

**Manual on my own server** (any cloud, on-prem, VMware, an existing VM). Each new node gets
- a **one-line installer** — `curl -fsSL 'http://<RADIS>:8000/api/v1/waf-cloud/bootstrap.sh?code=<code>' | sudo bash`
  (active-passive: `| sudo WAF_HA_AUTH_PASS='<VRRP password>' bash`). The code is single-use,
  valid 2 h – 7 days (default 24 h), shown once, **Regenerate** gives a new one. The script
  installs Podman (dnf / yum / apt) when neither Podman nor Docker is present, exchanges the code
  for this node's token (no token is pasted by hand), downloads the gateway package and the
  server's GeoIP databases, runs `setup-waf.sh --url … --token … --node-name … <group options>
  --open-firewall` and reports every phase (log: `/var/log/guardlynx-bootstrap.log`);
- and, as before, the `setup-waf.sh` command for the copied gateway folder.
Traffic for manual groups stays as before (keepalived VIP, or your LB / DNS round-robin). When a
group has an OCI load balancer, a manual node can join it with its private IP.

**Automatic in Oracle Cloud** (WAF → Admin → Enable HA / Add node → *Automatic*; needs an account
under **Cloud & SSH keys**). Choose account, 1–3 nodes, shape / OCPUs / memory, Oracle Linux image,
availability domain, subnet, SSH keys and *Put an OCI Network Load Balancer in front*. A
**preflight** checks first and refuses with the exact fix: API key, subnet (public IP allowed?),
default route (NAT / internet gateway), the subnet's security lists (TCP 80 and 443 from
0.0.0.0/0 — the NLB keeps the client address — and egress to RADIS), the RADIS URL the VM
will call (not localhost; warning for a private address outside the VCN), shape / OCPU / memory in
the AD for the image, the NLB subnet (public, 80/443 open). Then, per node, a job runs:
register gateway → preflight → **launch** (cloud-init carries only the RADIS URL and a one-time
code, valid 2 h) → VM running (private / public IP) → the VM fetches the installer and the gateway
reports (≤ 25 min) → **Network Load Balancer**: created with the existing node(s) (pick their OCI
instance or type the private IP) and the new VM(s) — listeners TCP 80 and 443, five-tuple hashing,
client IP preserved, TCP health checks every 10 s — or the new VM is added to both backend sets →
done: *Point allatone.tech, … at <NLB IP>* (with an API DNS provider on the group: preview + apply
from the group's *Load balancer* panel). The group becomes active-active: both nodes serve, a failed
node drops out by health check.

**Node jobs** (WAF → Admin) show every node being added — automatic and manual alike — with the
step list, timeline, elapsed time and error, **Retry** (from the failed step; a failed launch gets a
new code and OCI retry token) and **Remove node** (NLB backends → terminate the VM, boot volume
deleted → unregister; a manual server keeps its container). OCI errors (quota / service limits,
IAM) are shown verbatim with the `opc-request-id`. The jobs are driven by a background loop in the
API (every ~10 s, PostgreSQL advisory lock, resumes after a restart); `CLOUD_PROVISIONING=0`
turns it off. A group with an NLB cannot be deleted until the NLB is deleted (group → Load balancer).

**Automatic scaling** (group → Scaling & DNS → *Automatic node creation*): off by default; on a
breach RADIS creates one node (copying the group's last automatic node, else the account
defaults), at most `max_nodes` in the group, one job at a time, not again within the cooldown;
audited as `system:autoscale`. The editor says why it would not act (no account, no active NLB,
cooldown …).

**Oracle Cloud account** (Cloud & SSH keys): an API key of a user whose group has, in the
compartment, `manage instance-family`, `use virtual-network-family`, `manage network-load-balancers`
and `read app-catalog-listing`. The private key (and passphrase) is stored Fernet-encrypted with
`CRED_ENC_KEY`, never returned or logged; the form checks the key against the fingerprint.
**GeoIP for new nodes**: the server hands its `.mmdb` files to installers — in docker compose mount
the folder into the API container (`./gateway/geoip:/app/gateway/geoip:ro`) or set `WAF_GEOIP_DIR`.
Not tested against a real tenancy by RADIS: requests follow the OCI API reference and were
verified against a simulated OCI service.

### Updating the gateway software
WAF → Gateways shows the version of every node and **update available** when it is older than the
gateway package of this RADIS. On each gateway server (one node at a time in an HA pair):
```bash
sudo bash update-gateway.sh            # downloads the package from RADIS (gateway token)
sudo bash update-gateway.sh --check    # only compare versions
sudo bash update-gateway.sh --zip guardlynx-gateway-8.9.0.tar.gz   # offline: from WAF → Gateways → Download gateway package
```
**8.9 needs the gateway update** for: load reporting (CPU / memory / connections / req/s in Admin),
active health checks and per-origin traffic (Backends), the Test button, and console commands
(failover, drain, probe now). Nodes on 8.8 keep working with inline origins and passive checks;
the console says *needs gateway 8.9* where a feature is missing. For the keepalived controls on
an HA pair also rerun `sudo -E bash setup-waf.sh --reuse-config` once (installs the host helper
and remounts the HA directory read-write); `update-gateway.sh` does this too when the package's
`setup-waf.sh` runs with the saved settings.
It builds the new image, stops the running container (kept as `sentinel-waf-previous`), starts the new
one with the saved settings (`/etc/sentinel-waf/gateway.env`: token, ports, CA, GeoIP path, trusted
proxies, HA), waits up to 60 s for nginx to answer and a configuration to be applied, and otherwise
**rolls back** to the previous container automatically. Certificates come from RADIS, the last
configuration and buffers are in the `sentinel-waf-state` volume, keepalived is left untouched. The
first update of a pre-8.8 gateway takes the settings from the running container.

### Logs on the gateway
`/var/log/sentinel-waf/{access.json,modsec_audit.json,error.log}` (volume `sentinel-waf-logs`).


## Podman hosts (Oracle Linux / RHEL) and the host firewall

`setup-waf.sh` detects Podman automatically (`docker` may be the podman shim) and must
be run with **sudo** (ports 80/443, firewall rules, a systemd unit so the container
starts at boot). The gateway runs on its own network `sentinel-waf-net` with a
**fixed address** (`10.89.250.10` by default; `--net-subnet` / `--container-ip` to
change) so host firewall rules survive every rebuild.

Podman — and Docker on hosts whose FORWARD policy is DROP or that run firewalld —
publishes the ports but the kernel still refuses to forward internet traffic to the
container: the WAF then "sees nothing". The same host firewall can also cut the
container's **outbound** traffic: after a firewalld reload Podman's forwarding / NAT rules
are gone and firewalld's FORWARD chain rejects the container (`[Errno 113] No route to host`
or `timed out` in `podman logs sentinel-waf`) while `telnet <guardlynx> 8000` from the host
still works — the gateway keeps serving its last configuration but never receives new sites
(v8.9 production incident, 19 h). `setup-waf.sh` therefore installs `waf-firewall.sh` as
`sentinel-waf-firewall.service` plus `sentinel-waf-firewall-watch.service`, which keep
(idempotently, tagged `sentinel-waf`):

```
# inbound: internet → container (FORWARD sees the container ports after DNAT; INPUT the published ports)
iptables -I FORWARD -i <ext> -o <bridge> -d 10.89.250.10 -p tcp -m multiport --dports 80,443 -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT
iptables -I FORWARD -i <bridge> -o <ext> -s 10.89.250.10 -p tcp -m multiport --sports 80,443 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -I INPUT   -i <ext> -p tcp -m multiport --dports 80,443 -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT
# v9.0 outbound: container → RADIS / origins (also via the NIC that routes to RADIS, if different)
iptables -I FORWARD -i <bridge> -o <ext> -s 10.89.250.0/24 -m conntrack --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT
iptables -I FORWARD -i <ext> -o <bridge> -d 10.89.250.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -t nat -A POSTROUTING -s 10.89.250.0/24 ! -d 10.89.250.0/24 -j MASQUERADE   # only when no MASQUERADE exists
# firewalld: the bridge in zone trusted (runtime + permanent), ports + masquerade runtime + permanent
firewall-cmd --zone=trusted --change-interface=<bridge>; firewall-cmd --permanent --zone=trusted --add-interface=<bridge>
# Podman: when its own rules are missing
podman network reload sentinel-waf
```

The script never runs `firewall-cmd --reload` itself (that is what removes Podman's rules).
`PartOf=firewalld.service` only follows a *restart* of firewalld; `firewall-cmd --reload` is a
D-Bus call systemd never sees, so the watcher checks every 10 s and re-applies within seconds
after any reload. Commands: `sudo bash waf-firewall.sh status|apply|install|remove`
(`status` also opens a TCP connection to RADIS from inside the container and prints the
fix), `--external-if enp0s5` when the default-route interface is not the public one.
`setup-waf.sh` verifies from inside the container that RADIS answers and, when only the
host can reach it, applies the rules once and stops with a red error if that does not help.
`diagnose-waf.sh` has a section "Outbound from the container" (host vs container
reachability, FORWARD policy, MASQUERADE, firewalld zone of the bridge).

## Troubleshooting
| Symptom | Cause / fix |
|---|---|
| Gateway stays *pending* | It never reached RADIS — check URL, firewall, token (`docker logs sentinel-waf`). |
| Gateway *error* "host not found in upstream" | A pool uses a DNS name the gateway cannot resolve; fix the name or the gateway's DNS. Traffic keeps flowing on the previous config. |
| HTTPS site served over HTTP only | TLS is on but no active certificate — add one under Certificates. |
| Let's Encrypt HTTP-01 fails | DNS not yet pointing at the gateway, or port 80 closed from the internet. Use *Check reachability*, or DNS-01. |
| Legitimate requests blocked | Put the site in Monitor, look at the attack log drill-down for the rule, set that category to *alert*, or add the source to the site's IP allow list. |
| Too many 429s | Raise the site's rate limit (Policy → Traffic controls). |
| Gateway applies "new" configurations every few minutes with nobody editing | Fixed in v8.8 (the bundle was built from unordered queries). Each applied bundle's last log line names the API instance and served sites — two different API hostnames mean two RADIS APIs answer the gateway. |
| A proxied host is missing on the gateway | Its row on the Proxy tab says why; or `GET /api/v1/waf/gateway/preview` → `manifest`: "DNS only" (switch it to Proxied) or "invalid hostname". |
| Source country "Unknown" | No GeoLite2 database on the gateway and no answer from the server lookup yet, or a private address; run the geo backfill once. |
| *error* `unknown "s5_custom_hit0" variable` (8.7) | Fixed in 8.8 (variables are now written as `${name}` and RADIS checks the configuration before sending it). Update RADIS; the gateways recover on their next sync. |
| `Invalid cross-device link` in `docker logs` (8.7 agent) | The 8.7 agent renamed `/etc/nginx/sentinel`, which fails on Docker overlayfs without `redirect_dir`; 8.8 replaces the contents instead — run `update-gateway.sh`. |
| Gateway *offline*, `WAF-GATEWAY-DOWN` | Container stopped, server down or RADIS unreachable (`docker logs sentinel-waf`). The other nodes of its group keep serving. |
| *no GeoIP* on a gateway | No database found/usable: rerun `setup-waf.sh --reuse-config --geoip /path/GeoLite2-Country.mmdb`. |
| Traffic dashboard empty | Gateways older than 8.8 only send attacks — `sudo bash update-gateway.sh`. |
| Group shows two MASTER nodes | VRRP packets do not pass between the nodes (multicast filtered): use `--ha-peer`, allow protocol 112 (VRRP) in firewalld (`--open-firewall`). |

Notes: blocks by ModSecurity return a plain 403 (no internal redirect, so the audit record
stays complete); gateway-level blocks return a branded page with the request ID that also
appears in the attack log. "Challenge" actions are enforced as block in this version.
Paths starting with `/__s<N>_` are reserved for internal routing.
