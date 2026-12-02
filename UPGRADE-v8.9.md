# GuardLynx v8.9 — what changed and how to upgrade

v8.9 answers the second test round: WAF analytics dashboards in the style of the
Cloudflare screenshots (Requests, Visitors, Performance, Security, Cache, Origin, DNS)
with City/ASN GeoIP, one Blocking dashboard shared by WAF and XDR (blocked items
turn green with an *Unblocked* label when released), a WAF → Admin page (node load,
HA enablement based on load, scaling thresholds, DNS scale-out), domain-based
backends with several origins per domain, load-balancing methods and active health
probes, every console page in Desktop mode, the gateway on Podman/Oracle Linux
with a fixed container IP and host-firewall rules, a one-command "WAF not blocking"
diagnosis, and an agent that measures and limits its own CPU (below 5 % of one core
in every case measured here; see section 6).

`API-REFERENCE.md` (352 endpoints, 34 modules) and `upgrade-v8.9.1.sql` are
regenerated from the code. Linux: this file. Windows: `WINDOWS.md`.
The v8.8 guide (`UPGRADE-v8.8.md`) still applies if you come from 8.7.

## 8.9.1 (1 Nov 2026) — software blocking that works for Chrome

Reported: "Chrome / software is not blocked". Causes, all fixed:

* The agent matched a running program **only by exact path or SHA-256**. Chrome updates
  itself every few weeks (new SHA-256) and installs per user
  (`C:\Users\<name>\AppData\Local\Google\Chrome\…`) or in `Program Files (x86)`, so a
  rule made from one PC matched nothing on the others, or nothing after the next update.
  → New option **Match every program named chrome.exe** (on by default in *Block software*):
  the agent kills and blocks every process with that file name in any folder and any
  version. You can now also block by **name alone** — type `chrome.exe` in *Name* and leave
  Path / SHA-256 empty.
* "Stop it by file name before it starts" (IFEO) stopped **new** starts but never killed a
  Chrome that was **already running** (also in background mode). → Running copies are now
  terminated by name too (browser process first). IFEO is written to the 64- and 32-bit
  registry views.
* `chrome.exe` typed into *Path* was taken as a path that never matched, and produced an
  invalid `program=chrome.exe` firewall rule. → It is now treated as a file name; firewall
  rules are only created for full paths: every folder the program is seen running from,
  plus the install paths Windows registers for it (App Paths of the machine and of every
  signed-in user).
* A **network-only** block uses Windows Firewall rules. With Windows Firewall **off** (as on
  DESKTOP-AGENT) they do nothing, but the rule was shown as enforced. → The agent now
  reports it ("Windows Firewall is turned OFF … — also block 'Running it', or switch the
  firewall on") and the rule shows **partial** for that agent. To stop Chrome completely,
  tick **Running it**.

To block Chrome: XDR → Blocking (or WAF → Blocking) → *Block software* → Name `chrome.exe`,
keep *Match every program named chrome.exe* ticked, tick **Running it** (and *Its network
access* if you want), choose the agents → Apply. Each agent's row then lists the copies it
killed and the paths it found. Needs **agent 8.9.1** (older agents keep matching by exact
path / SHA-256 only); database change: one column `software_blocks.match_name`
(added automatically; also in `upgrade-v8.9.1.sql`, alembic `0008_v891`).

## 1. Upgrade — server first, then gateways, then agents

```bash
cd ~/sentinel-agent-main
bash update.sh ~/sentinel-agent-v8.9.zip --yes      # backup, unzip, .env merge, rebuild, health check, rollback
```
or by hand: unzip the full package (or `guardlynx-server-update-v8.9.1.zip`) over
the folder, `docker compose build sentinel-api && docker compose up -d`.

1. **Database.** `AUTO_CREATE_TABLES=true` creates the 3 new tables and adds the new
   columns at start. To apply SQL yourself: `psql -U <user> -d <db> -f upgrade-v8.9.1.sql`
   — additive, idempotent; verified twice on a v8.8 copy (94 → 97 tables, nothing
   left missing afterwards). Alembic users: `alembic upgrade head` (revision `0008_v891`).
2. **`.env`.** No new server key is required. Optional keys are in section 8.
3. **WAF gateways → 8.9.0** (section 2). Until a gateway runs 8.9 the server keeps
   sending it the 8.8 configuration (no City/ASN columns, no health probes, no load
   report), so the new dashboards show data only from updated nodes.
4. **Agents → 8.9.1** (section 6). Blocking needs 8.8 or later; the CPU budget, the
   per-collector breakdown and the Agent health panel need 8.9.

## 2. WAF gateway — update, City/ASN, health probes, load

On each gateway host (`/u01/sentinel-agent-main/gateway` on yours):

```bash
cd /u01/sentinel-agent-main/gateway
sudo bash update-gateway.sh --zip ~/guardlynx-gateway-v8.9.zip      # keeps gateway.env, rebuilds, health-checks, rolls back on failure
sudo bash diagnose-waf.sh https://one-of-your-sites           # verify: 403 on the three test attacks
```

* **GeoIP City + ASN.** Put `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` next to
  `GeoLite2-Country.mmdb` in `/u01/sentinel-agent-main/gateway/geoip` (the folder
  `setup-waf.sh` already mounts). The 8.9 gateway agent finds all three, proves each
  with a lookup and writes the `geoip2` blocks; city, AS number and AS organisation
  then appear in WAF → Analytics (Visitors), in the traffic logs and in the gateways'
  list (WAF → Gateways shows which databases each node has). Nothing changes for
  country blocking if only the Country file is present.
* **Health probes and load.** The 8.9 agent probes every configured origin (interval,
  path, expected status and fail/rise counts are set per backend group) and marks
  servers down in nginx before clients notice; it reports CPU, memory, connections and
  req/s every rollup interval (`ROLLUP_SECONDS`, 60 s). Both feed WAF → Admin.
* **HA helper (optional).** On hosts set up with `--ha-vip`, re-run
  `sudo bash setup-waf.sh --reuse-config` once: it installs `sentinel-waf-ha.service`,
  which lets the console change this node's VRRP priority (*Failover now*, *Drain*)
  and shows the keepalived state under WAF → Admin.
* **Podman / Oracle Linux (your gateway).** `setup-waf.sh` detects Podman, creates the
  `sentinel-waf-net` network (10.89.250.0/24), gives the container the fixed IP
  10.89.250.10, installs a systemd unit for the container and
  `sentinel-waf-firewall.service` (your FORWARD/INPUT rules, re-applied at boot, after
  firewalld reloads and after every rebuild). The rules are tagged `sentinel-waf`,
  never duplicated and removable with `waf-firewall.sh remove`. Pass
  `--external-if enp0s5` if the default-route interface is not the public one.
  Details: `WAF-GATEWAY.md` → *Podman hosts*.
* **"WAF not blocking"** — `diagnose-waf.sh` walks the chain (container, who owns
  :80/:443, host firewall rules, running nginx config and `SecRuleEngine`, last sync
  result, GuardLynx reachability, traffic actually seen, audit log) and fires three
  test attacks when given a site URL. Each step says what to fix.

## 3. WAF → Analytics, Blocking, Admin, Backends (console)

* **Analytics** (`WAF → Analytics`): Requests, Visitors, Performance, Security, Cache,
  Origin and DNS views; filters by site, gateway, country, city, ASN, host, path,
  status, method, protocol, content type, cache status, bot/browser, source; offline
  world map; any row → filter, block or drill-down. KPI tiles that ignore the active
  dimension filter are marked. Percentiles and byte totals come from the per-minute
  rollups the gateways send (`waf_traffic_rollups`), so they need 8.9 gateways; the
  8.8 rollups still fill the Requests/Security views.
* **Cache** (opt-in, per site): static-asset cache on the gateways — TTL, extension
  list, purge (bumps the cache generation, no restart). Off by default; nothing is
  cached until you enable it on a site.
* **Blocking** (`WAF → Blocking` and `XDR → Blocking` are the same dashboard): every
  blocked item — IPs/CIDRs, countries, paths, categories, software — with *where* it
  is enforced (Agent / IP / ALL, gateway sites, endpoint agents), expiry, who blocked
  it and why; unblock everywhere or in one place, with Undo; released items stay in
  the list in green with the label *Unblocked* until their row ages out.
* **Admin** (`WAF → Admin`): per-node dashboard (load history, req/s, connections,
  sync state, keepalived state, origin health per upstream), *Enable HA* wizard that
  prints the exact `setup-waf.sh` command for each node (VIP, peers, priorities),
  drain / failover / restart commands (sent over the gateway's sync channel, so they
  work behind NAT), **scaling thresholds** (CPU %, connections, req/s over N minutes)
  that raise `WAF-SCALE-UP` with the command for the new node, and for
  active-active groups a DNS scale-out that adds/removes the node's A record through
  the configured DNS provider and checks it (`waf_dns_checks`).
* **Backends** (`WAF → Backends`): a backend group is a domain with several origins,
  a balancing method (`round_robin`, `least_conn`, `ip_hash`, `sticky_cookie`,
  `random`), per-origin weight / max_fails / fail_timeout / backup, and a health
  probe. Sites and routes point at a group instead of a single origin; the same group
  can serve several sites. Rendered into one shared nginx `upstream` per group and
  verified with real nginx in the tests.

## 4. Desktop mode

Every console page is now an app in Desktop mode (Start menu → catalogue), including
the pages added in 8.8 and 8.9 (WAF Analytics/Blocking/Admin/Backends, VAPT, AI &
Data-Flow, Email, Firewall Logs, Agent health, Scheduled reports, Settings). Each
window has its own router and history (Back works inside the window), drawers open
inside their window, and the window layout survives a reload.

## 5. XDR / endpoint blocking — the "unsupported command" message

If an agent is older than 8.8 the server now says so in the block result:
*"this agent is older than v8.8 and cannot block — rebuild the agent
(build-and-install.ps1 / build-linux.sh) and redeploy it, then Re-send"*. The list
you sent (`unsupported command 'ip_block'`) is exactly that case: those endpoints run
8.7 agents. Roll out 8.9 agents (section 6); the pending blocks are re-sent
automatically when the agent reconnects.

## 6. Agents (8.9.1) — CPU under 5 %, self-profiling, rebuild

What changed in the agent:

* **CPU budget.** `AGENT_CPU_BUDGET_PERCENT` (default 4, `low` profile 3, 0 = off) is
  the mean CPU of one core over 60 s above which the agent steps its collectors down
  (longer polls, coalesced file events, hashing deferred) and back up when it is
  under budget again. The step it is at and what it reduced are shown in the console.
* **Cheaper collectors.** Windows process/network enumeration through one
  `NtQuerySystemInformation` call instead of per-process WMI/psutil walks; a shared
  connection table (also used by `ip_block` on hits); Linux socket owners resolved
  from recent sockets first; log files tailed from the last offset instead of
  re-read; inotify event filtering; hashing by extension (executables, scripts,
  installers, documents, archives, keys, configs — other files by size+mtime);
  built-in ignore list for folders that only churn (browser/app caches, Temp,
  OneDrive/Teams stores, thumbnails, crash dumps).
* **Self-profiling.** The agent measures each collector's CPU and reports it with
  every resource snapshot; `Agent health` (agent dashboard → *Agent health* panel,
  `GET /api/v1/agent-health`) shows the breakdown, history and throttling state;
  *Profile for N seconds* asks the agent (over MQTT) for a per-thread/per-function
  profile, so a hot spot on one machine can be identified without a debugger.

Measured here, 8.7 / 8.8 / 8.9 side by side on the same load, 120 s windows, Linux
(% of **one core**; in brackets % of the whole 2-vCPU machine):

| scenario | 8.7 | 8.8 | 8.9 |
|---|---:|---:|---:|
| idle | 3.45 (1.73) | 1.38 (0.69) | **0.30 (0.15)** |
| desktop (browser with 40 connections, document saves, a program every 15 s) | 3.94 (1.97) | 1.64 (0.82) | **0.42 (0.21)** |
| busy (16 processes/s, 2 connections/s, 2 files/s) | 6.48 (3.24) | 3.96 (1.98) | **1.86 (0.93)** |
| busy + an application log growing 4 KB every 50 ms (your 15–20 % server) | 35.15 (17.57) | 6.56 (3.28) | **2.16 (1.08)** |
| server (nginx log 20 lines/s + syslog, APM tailing, 60 held connections, cron) | 5.12 (2.56) | 2.45 (1.23) | **0.75 (0.38)** |
| built `linux_agent` binary, busy | — | — | **1.95** |

The 8.7 server number is the file watcher re-hashing a growing log on every write
plus inotify open/close events for every program start; 8.9 never hashes logs and
only subscribes to create/modify/delete/move.

Detections, blocking and APM evidence are unchanged (same tests, same rows).

Rebuild and roll out:

* Windows (`WINDOWS.md` §3): unzip `guardlynx-agent-8.9.1-windows.zip`, run
  `build-and-install.ps1` (or `-BuildOnly`); the first log line must read
  `GuardLynx agent 8.9.1`.
* Linux: `src/binaries/linux_agent` in this package is 8.9.1 (built against glibc
  2.17, runs on RHEL 7-family and newer); the installer script served by the console
  picks it up immediately. To rebuild: `bash agent/build-linux.sh --publish`.
* After the roll-out, open an agent's *Agent health* panel: it should show a
  breakdown (not "agent older than 8.9") and a core percentage under the budget.

## 7. Fixes since 8.8 (from your reports)

* Gateway on Podman: the container got a new IP after every rebuild and the FORWARD
  rules stopped matching → fixed IP + `waf-firewall.sh` (your script, made
  idempotent and installed as a unit) + `setup-waf.sh` runtime detection.
* "WAF not blocking anything" → `diagnose-waf.sh` (section 2) plus the clear
  "SecRuleEngine Monitor" / "no sites loaded" / "configuration rejected" verdicts.
* Agents answering `unsupported command 'ip_block'` → the clear server message
  (section 5).
* Desktop mode missing pages → section 4.
* Agent 15–20 % CPU → section 6.

## 8. New settings (all optional)

Server: none required. Agent: `AGENT_CPU_BUDGET_PERCENT`, `FILE_DEFAULT_IGNORES`,
`FILE_IGNORE_DIRS`, `FILE_IGNORE_PATTERNS`, `FILE_HASH_EXTENSIONS` (all documented
in `agent/config/perf.py`). Gateway: `HEALTH_PROBE_WORKERS`, `VISIT_CLIENTS`,
`WAF_CACHE_DIR`, `WAF_HA_STATE_FILE` (defaults are fine).

## 9. Database changes

New tables (3): `waf_dns_checks`, `waf_node_metrics`, `waf_backend_groups`. New
columns on `waf_sites` (cache_*), `waf_events` (src_city, src_asn, src_asn_org),
`waf_pools` (lb_method, health, backend_group_id), `waf_gateways` (drain, load, ha,
origin_health, origin_traffic), `capacity_monitoring_events` (agent CPU breakdown
and throttling) — all in `upgrade-v8.9.1.sql`. New detection rule `WAF-SCALE-UP`.
`waf_node_metrics` is pruned to 30 days (Timescale retention where available,
otherwise by the API).

## 10. Not tested against real systems (please check on a pilot)

Real GeoLite2 City/ASN files on your gateway (the tests use small databases built
with the same format). Keepalived priority changes through the HA helper on a real
VRRP pair. DNS scale-out against a live GoDaddy/Hostinger/Cloudflare zone. The
Windows agent could not be run here: its savings (one `NtQuerySystemInformation`
enumeration instead of per-process WMI/psutil walks, firewall rule state from the
registry instead of `netsh` every minute, PID-diff software blocking, incremental
`pfirewall.log`, no hashing of browser caches/OST files) are from reading the code,
not from a measurement. Please check Task Manager on one of the desktops that showed
15–20 %, and if any machine stays above 5 % open its *Agent health* panel and send
the breakdown / a 10 s profile — it names the collector and the function.
