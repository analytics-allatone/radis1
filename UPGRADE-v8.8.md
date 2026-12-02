# GuardLynx v8.8 — what changed and how to upgrade

v8.8 answers the test findings of 30 Oct 2026: WAF (gateway HA, logs, traffic
dashboard, GeoIP from /u01, gateway updates, proxy, DNS providers, drill-down 500s,
"??" countries), XDR (direction-aware IP blocking enforced on endpoints, software
blocking, country drill-down, Email security under XDR, map layers), APM (setup
guide, complete request flow, drill-down, region filter), a built-in VAPT scanner
with branded per-check report, AI & Data-Flow collection from real agents, RBI
compliance from endpoint posture, scheduled reports under Administration →
Policies, the Firewall Logs page, the console shell (sidebar, drawers, Back, filters,
time zone), and a much lighter agent (about 40–75 % less CPU here).

`API-REFERENCE.md` (318 endpoints) and `upgrade-v8.8.sql` are regenerated from the
code. Linux: this file. Windows: `WINDOWS.md`.

## 1. Upgrade — server first, then agents, then the gateway

```bash
cd ~/sentinel-agent-main
bash update.sh ~/sentinel-agent-v8.8.zip --yes      # backup, unzip, .env merge, rebuild, health check, rollback
```
or by hand: unzip the full package (or `guardlynx-server-update-v8.8.0.zip`) over
the folder, `docker compose build sentinel-api && docker compose up -d`.

1. **Database.** `AUTO_CREATE_TABLES=true` (your setting) creates the 22 new tables and
   adds the new columns at start. To apply SQL yourself instead:
   `psql -U <user> -d <db> -f upgrade-v8.8.sql` — additive, idempotent; verified on a
   v8.7 copy twice (72 → 92 tables) and the API then boots with auto-create off.
   Alembic users: `alembic upgrade head` (revision `0006_v88`).
2. **`.env`.** All new keys are optional (listed in section 9); `update.sh` adds them
   from `.env.example`. Set `GRAFANA_URL` if you use Grafana.
3. **Agents → 8.8.0** (section 3). Without this, blocking, software blocking,
   posture/RBI, AI-flow hostnames and the APM fixes stay inactive and the console
   says "the agent needs v8.8".
4. **WAF gateway** (section 4). Even before you update the gateway, the server stops
   sending the configuration nginx rejected (`unknown "s5_custom_hit0" variable`).
5. **Review the blocklist before agents connect** (section 3, important).
6. **Remove old sample data**: Settings → *Sample data from earlier versions* (section 7).

## 2. Fixes to the problems you reported (where to look)

| You reported | What was wrong | Now |
|---|---|---|
| Attack categories / third IP → 500 | drill-down grouped `file_events` by `id`, which TimescaleDB drops as primary key | fixed; works with and without Timescale |
| Source countries show `??` | the gateway had no GeoIP DB, events arrived without a country, UI printed `??` | server fills the country itself (cache → local DB → online); shows **Unknown** with the reason; `POST /waf/events/geo-backfill` once |
| Geo not working with files in /u01 | only `<gateway>/geoip/GeoLite2-Country.mmdb` was mounted | `setup-waf.sh --reuse-config` finds Country/City/DB-IP under /u01 and the gateway folder, verifies with a real lookup; status shown per gateway |
| Updates not working on the gateway | renderer wrote `$s5_custom_hit`+`0` → nginx rejected every config; in Docker the agent's folder rename failed (overlayfs) | both fixed; a self-check refuses to ship an invalid config; rejected configs, `nginx -t` output and skipped rules appear in **WAF → Logs** and on the site |
| Proxy not as expected | 15 defects (origin edits never reached the gateway, AAAA → 502, rename made a second site, delete left the site served, unordered queries changed the config every sync…) | all fixed; every record explains its state; bundle is deterministic with a manifest naming the API that built it |
| Firewall Logs: no events, parse errors | IST timestamps read as UTC → stored one year back; a NUL byte lost whole batches; sshd/sudo lines counted as errors; setup showed port 5514 | fixed; rows re-dated at start; per-device time zone; port 514 in setup; unknown senders stay "pending approval" |
| APM shows only Browser + Database, 0 ms | per-minute counts were only sent together with log evidence (mis-indented line); untimed logs drawn as "not reached" | every tier always drawn: measured / reached-not-timed / not on path, with the reason and a link to **APM → Setup** |
| APM drill-down broken, nginx page crash | engine links without service name → 422 rendered as text → crash | fixed; links only when a record exists; URL carries the drill state |
| Sidebar duplicates, stuck highlight, dead links, badge | links were full page reloads; merge left two sections; no routes for Agents/Endpoints/Integrations | router links, one copy of each section, Agents/Integrations pages, Endpoints merged into Agents, no badge |
| Drawers under the top bar | mixed z-indexes | shared Drawer at z-index 1000 with Close top and bottom, Esc |
| Filter reset went to the dashboard | the reload | filters live in the address bar; reset clears in place |
| Map Street/Dark layers fail | API sent `Referrer-Policy: same-origin` (OSM needs a Referer); CARTO now needs an API key | header fixed; Dark on Esri; automatic fallback chain |
| AI & Data-Flow collects nothing | agents send IPs, catalog only had domains, DNS collector never started | server resolves provider IPs every 30 min; agent reports the OS DNS cache; routes show how they matched |
| RBI report from sample data | nothing evaluated real data | posture collector + evidence engine: 25 RBI controls automated, 15 manual with attestation upload |
| Scheduled reports missing | no UI/runner | Administration → Policies → Scheduled reports; runner sends PDF by email, summary to Slack/Teams |

## 3. Agents (8.8.0) — rebuild and roll out

* Windows: `agent\build-and-install.ps1` on a Windows PC → `dist\window_agent.exe` →
  `src/binaries/window_agent.exe` on the server. Linux: `bash agent/build-linux.sh
  --publish` (glibc 2.17 build; ships pre-built in this package).
* Agents must run as LocalSystem / root with the host firewall on: blocking is done in
  Windows Firewall (rule group *GuardLynx IP block*), nftables or iptables.
* **Before 8.8 agents connect:** every row on Response → blocklist gets
  `direction=both, scope=all agents` and is then enforced on every endpoint. Review the
  list and remove entries that were only meant for the WAF.
* New per-agent settings in `.env`: `AGENT_PERF_PROFILE=balanced|low|max-visibility`
  (default balanced; every interval can be overridden, see `agent/config/perf.py`),
  `APM_APP_ACCESS_LOGS`. The agent prints its profile at start.
* New collectors: DNS cache (AI flows), posture (compliance, every 6 h + `posture_scan`
  command), IP block enforcer, software block enforcer. Check `agent_cpu_percent` in the
  console on a pilot machine: Windows CPU was reasoned from the code, not measured.

## 4. WAF gateway — update, GeoIP, HA

```bash
cd /u01/sentinel-agent-main/gateway
sudo bash update-gateway.sh                      # fetches the 8.8 package from GuardLynx, rebuilds, health-checks, rolls back on failure
sudo bash setup-waf.sh --reuse-config            # finds GeoLite2 under /u01 automatically (or --geoip <file>)
```
**Podman / Oracle Linux:** run the scripts with `sudo`; the gateway now has a fixed IP (10.89.250.10 on network `sentinel-waf-net`) and `waf-firewall.sh` installs the FORWARD/INPUT rules as a systemd unit (see WAF-GATEWAY.md → Podman hosts). `diagnose-waf.sh https://<site>` tells you where a request stops.

Gateways tab shows version, "update available", GeoIP file and build date, last sync
result, served vs applied configuration, HA role. **WAF → Logs** shows gateway errors,
`nginx -t` output and the admin audit; **WAF → Traffic** shows requests, bots, status
classes, bandwidth, latency, live and history.

**HA.** Register one gateway per server, put them in a *gateway group* (same bundle on
every node; certificates/ACME/blocklists node-independent). Active-passive with a
floating IP: on each node `export WAF_HA_AUTH_PASS='<8 chars>'; sudo -E bash
setup-waf.sh --url … --token <node token> --ha-vip <VIP>/24 --ha-priority 150|100
--ha-peer <other node IP> --open-firewall` (installs keepalived; `keepalived -t`
validated here, failover itself not run). Active-active = several A records or a load
balancer with `--trusted-proxies`; rate limits count per node. Details in
`WAF-GATEWAY.md`. A node that stops syncing raises `WAF-GATEWAY-DOWN`; one that cannot
apply configuration for 5 min raises `WAF-GATEWAY-SYNC`.

**Proxy & DNS providers.** Set each gateway's public IPs (Gateways tab). Proxy tab:
Proxied/DNS-only records, "point to gateway" guidance, CSV/BIND import. DNS providers
(admin): GoDaddy (key+secret; GoDaddy limits API access — the UI states the current
rule), Hostinger (token), Cloudflare (token), manual: test, import zone, preview →
Apply "point to gateway", revert. Live provider calls were not possible here — try
with one record first.

## 5. XDR — blocking, software, countries, email

* Every block has a **direction** (inbound / outbound / both) and **scope** (all agents,
  group, specific agents, perimeter only). Blocks are pushed to agents over MQTT
  (`ip_block`), agents report rules installed, errors and **blocked attempts** per
  direction with the process; XDR marks connections to blocked IPs.
* **Block software** on any process card: block its network (all, or only this
  IP/country) or block it from running (sha256/path match; Windows adds an IFEO
  redirect, Linux terminates on start, optional execute-bit removal). The agent itself,
  system binaries and `C:\Windows\System32` need an admin override. Impact (agents
  running it) is shown before Apply. Linux has no per-program firewall: "all traffic"
  terminates the program when it opens a connection.
* Country drill-down (connections, agents, processes, remote IPs, ports, timeline) with
  *Block country* (IPs seen from it on endpoints + optional WAF geo-block).
* Email security is a tab of XDR (`/app/xdr/email`; `/app/email` redirects).

## 6. APM, VAPT, compliance, reports

* **APM → Setup**: one card per detected component with what it logs now, the exact
  lines to add, the file/block, validate + reload commands and how to confirm;
  nginx/Apache snippets tested against real servers; WildFly/Tomcat/gunicorn/Node and
  DB grants written from vendor docs. **Region** filter (country / region groups,
  Internal, Unknown) on the overview and requests; set `GEOIP_DB_PATH` to a GeoLite2-City
  file for offline lookups.
* **VAPT** (`/app/vapt`): scans only hostnames you own (in WAF/Proxy, verified by token
  file or DNS TXT, or with a recorded written authorisation); GET/HEAD/OPTIONS only;
  TLS, headers, cookies, CORS, methods, version/EOL, exposed paths, mixed content,
  open redirect, reflected input, WAF presence, optional ports. **Report**: cover with
  your logo (upload it on the *Report branding* tab; wordmark until then), summary,
  **one page per check with the captured request/response and a screenshot** of what
  the test saw, findings with remediation, compare runs. The API image now includes
  Chromium for the screenshots (`--build-arg VAPT_BROWSER=0` to leave it out).
* **Compliance**: RBI CSF 2016 / IT Governance 2023 / DPDP controls judged on real
  posture; manual controls take an attestation file; report + PDF at
  `/compliance/report`. Clause texts are summaries — check them against the RBI documents.
  `EVENT_RETENTION_DAYS` must be ≥ 180 for the retention control.
* **Scheduled reports**: Administration → Policies; set up a Gmail/Outlook sender under
  Messages (or `GMAIL_*`/`OUTLOOK_*`) for email delivery.

## 7. Firewall Logs and sample data

* Set each device's **time zone** (Review/Configure) when it sends classic syslog; RFC
  5424 senders need nothing. Devices send to **UDP/TCP 514** (`SYSLOG_PUBLIC_PORT` to
  override). Unknown senders stay *pending approval* — your 45.82.78.100 and
  66.228.53.157 look like scanners; allow 514 only from your devices in the Oracle
  security list. Rows stored with the wrong year are re-dated at start
  (`POST /syslog/repair-timestamps` to re-run).
* **Settings → Sample data from earlier versions** removes the demo rows older
  versions seeded (SAMPLE firewalls, network devices, demo agents and their history,
  compliance samples). Demo WAF sites (netbanking/otp/partners.guardlynx.in pointing
  at 10.20.0.x) are listed only — repoint or delete them under WAF → Sites.

## 8. Console shell

Sidebar: one Monitoring and one Protection section; XDR is a group (Map, Blocking,
Email security); Protection = WAF, AI & Data Flows, APM, VAPT; Agents/Integrations
pages; no Events badge; active item follows the page. Back on every standalone page.
Drawers above the header with Close top and bottom. Filters persist in the URL. Time
zone: Overview header or Settings → Profile (default: browser zone), shown next to
times on the main pages (Email, Compliance, DB health/trends and reports still show
browser time).

## 9. New settings (all optional)

Server: `GRAFANA_URL`, `SYSLOG_PUBLIC_PORT`, `ACME_GATEWAY_WAIT_SECONDS`,
`WAF_GATEWAY_PACKAGE_DIR`, `WAF_GEOIP_DIR` (compose), `APM_GEO_ONLINE`,
`APM_GEO_LOOKUP_SECONDS`, `AI_IP_REFRESH_MINUTES`, `AI_IP_TTL_DAYS`,
`COMPLIANCE_EVAL_MINUTES`, `COMPLIANCE_POSTURE_STALE_DAYS`,
`COMPLIANCE_PATCH_MAX_AGE_DAYS`, `COMPLIANCE_MIN_PASSWORD_LENGTH`,
`COMPLIANCE_MAX_PASSWORD_AGE_DAYS`, `COMPLIANCE_LOCKOUT_MAX_ATTEMPTS`,
`COMPLIANCE_SESSION_LOCK_MAX_SECONDS`, `COMPLIANCE_LOG_RETENTION_MIN_DAYS`,
`SCHEDULED_REPORTS_ENABLED`, `SCHEDULED_REPORTS_POLL_SECONDS`, `VAPT_MAX_RPS`,
`VAPT_MAX_REQUESTS`, `VAPT_MAX_SCAN_SECONDS`, `VAPT_MAX_CONCURRENT_SCANS`,
`VAPT_SCAN_COOLDOWN_SECONDS`, `VAPT_REQUEST_TIMEOUT`, `VAPT_VERIFY_TTL_DAYS`,
`VAPT_EXTRA_CA_FILE`, `VAPT_SCREENSHOTS`, `VAPT_CHROMIUM_PATH`, `VAPT_SCREENSHOT_MAX_KB`.
Gateway: `WAF_GEOIP_PATH`, `WAF_TRUSTED_PROXIES`, `WAF_NODE_NAME`, `WAF_HA_VIP`,
`WAF_HA_AUTH_PASS`, `ROLLUP_SECONDS`, `LOG_BUFFER`, `ROLLUP_BUFFER`,
`ERROR_LOG_MAX_PER_MIN`. Agent: `AGENT_PERF_PROFILE` and the per-collector intervals,
`APM_APP_ACCESS_LOGS`.

## 10. Database changes

New tables (22): `waf_gateway_groups`, `waf_gateway_logs`, `waf_traffic_rollups`,
`waf_dns_providers`, `waf_dns_changes`, `vapt_targets`, `vapt_verifications`,
`vapt_scans`, `vapt_findings`, `vapt_checks`, `vapt_screenshots`, `report_branding`,
`ip_block_agent_state`, `ip_block_events`, `software_blocks`, `software_block_events`,
`ai_provider_ips`, `dns_observations`, `agent_posture`, `compliance_attestations`,
`scheduled_report_runs`, `apm_ip_geo`. New columns on `blocked_ips`, `waf_gateways`,
`waf_hosts`, `syslog_sources`, `users`, `agents`, `ai_flows`, `compliance_controls`,
`scheduled_reports` (all in `upgrade-v8.8.sql`). New detection rules
`WAF-GATEWAY-DOWN`, `WAF-GATEWAY-SYNC`.

## 11. Not tested against real systems (please check on a pilot)

Windows: netsh/IFEO software blocking, Windows Firewall IP blocks, posture script, DNS
cache, Security-log fix, CPU figures. Keepalived failover. A real GeoLite2 file and a
real Let's Encrypt issuance on the gateway. Live GoDaddy/Hostinger/Cloudflare calls.
Map tiles from a networked browser. Real email/Slack/Teams delivery of scheduled
reports. WildFly/Tomcat/gunicorn/Node and DB config snippets in APM → Setup.
