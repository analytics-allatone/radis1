# GuardLynx v9.1 — what changed and how to upgrade

v9.1 answers the feature list of 4 Nov 2026: kill and trace from every drill-down, a threat
database fed by Google Threat Intelligence with automatic blocking and custom policies, multi-line
allow/deny lists, patch-level data and an OS compliance report, WebLogic / Oracle Forms & Reports in
APM, kill at request and database level, one-click APM setup with backup, Primary/DR database
monitoring, a site-to-site VPN from the server, and antivirus integrations.

`API-REFERENCE.md` (488 endpoints, 40 modules) and `upgrade-v9.1.sql` are regenerated from the code.
Endpoint agents are **9.1.0** (needed for kill/trace, patches, OS checks, DB kill, APM setup,
replication, Defender); the WAF gateway package stays 9.0.0.

## 1. Upgrade — server, then agents

```bash
scp sentinel-agent-v9.1.zip opc@<server>:~/
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.1.zip --yes
```
or unzip `guardlynx-server-update-v9.1.zip` over the folder (works from 9.0.x), then
`docker compose build sentinel-api && docker compose up -d`.

* **Database.** `AUTO_CREATE_TABLES=true` creates the 24 new tables and the new columns at start. By
  hand: `psql -U <user> -d <db> -f upgrade-v9.1.sql` (additive, idempotent; applied twice to a v9.0
  copy: 102 → 126 tables). Alembic: `alembic upgrade head` (revision `0010_v91`).
* **Agents → 9.1.0**: rebuild the Windows exe on your build PC from `guardlynx-agent-9.1.0-windows.zip`
  (`WINDOWS.md`), install `linux_agent` from the package on Linux. Kill, Trace, patch scans and
  Defender need the agent to run as administrator / root (it does as a service). Older agents keep
  working; the console says "agent older than 9.1" where a feature needs it.
* **Gateways**: nothing.

## 2. XDR / SIEM / WAF — Kill, Trace, drill-down everywhere

* **Kill** a process from the Process drill-down, the IP drill-down, the agent page's process list and
  an APM request hop: by PID (with a check that it is still the same process), by name (every
  instance), by hash or path, optionally with its children and **"also block it"** so it stays dead
  (software block scoped to that agent). The agent refuses its own process and critical system
  processes. Every kill is recorded under Blocking → History and audited.
* **Trace** a process or an address: a live snapshot from the agent (tree, open connections, files,
  loaded modules, DNS names; optional 0–60 s watch with deltas) merged with everything stored about it
  (process starts/stops, connections per remote IP with denied counts, files, logins of the same user,
  WAF hits). Tabs Timeline / Network / Files / Tree / Processes / Live; Block IP, Kill and Drill from
  inside; Export JSON. Saved traces reopen from the history.
* Every process name, file path, hash and IP in **Events, Firewall Logs and SOC** is a link to the
  Process, File or IP drill-down. The new **File drill-down** shows which agents have the file, who
  wrote or ran it, its timeline and threat verdict, with Kill / Block / Trace / **Add to deny list**.

## 3. Threat intelligence — `Protection → Threat intelligence`

* **Sources**: paste your **Google Threat Intelligence** API key (a plain VirusTotal key works with
  the engine vote; a GTI key adds Google's score and verdict) and a **Google Safe Browsing** key, set
  the quotas of your plan, press Test; "Add all feeds" enables the free feeds (abuse.ch URLhaus /
  Feodo / ThreatFox / SSL blacklist, Spamhaus DROP, CINS, blocklist.de, Tor exits, ET compromised;
  abuse.ch may need a free Auth-Key). The server must reach `www.virustotal.com`,
  `safebrowsing.googleapis.com` and the feed hosts over HTTPS.
* Every event's IPs, domains, URLs and hashes are checked against the local database at ingest;
  unknowns are looked up within the quota. Drill-downs show the verdict and sources.
* **Automatic blocking**: by verdict and score, per indicator type and scope (WAF gateways, endpoint
  agents in/out, email), with **dry run** (alert only) and exceptions. Blocks appear on the Blocking
  dashboard with the reason ("Malicious per Google Threat Intelligence: Cobalt Strike, score 92") and
  are released when the indicator ages out unless you press Keep. Alerts `THREAT-INTEL-MATCH`,
  `THREAT-INTEL-BLOCK`.
* **Policies**: your own rules — conditions on event fields (=, ≠, contains, regex, in list, CIDR,
  >, <, AND/OR groups, "more than N in M minutes per IP/user") → block IP, block software, kill
  process, geo-block, WAF block, alert, tag; priority, scope, dry run. Save / Apply / Cancel and
  **Test against the last 24 h** before applying. Start with dry run on.

## 4. Lists — multi-line everywhere

Every allow / deny list (WAF policy, Response & blocklist, XDR Blocking, bulk software blocks) has
**Edit as text**: one entry per line, paste from Excel, ranges `10.0.0.1-10.0.0.50`, **Import file**,
per-line validation with the reason, duplicates and covered entries flagged, Export, Save / Cancel.
Blocks can **expire** (1 h … 30 d). Bulk software blocks take names, paths and hashes together. Large
lists are tested up to 10 000 entries and render correctly on the gateway.

## 5. Compliance — patches and OS report

* **Compliance → Patches**: per agent installed updates, pending (security / critical), last install,
  reboot pending, kernel running vs installed; Scan now; CSV; alerts `PATCH-OVERDUE` (30 days) and
  `PATCH-REBOOT-PENDING` (7 days). Windows pending updates need reachability to Windows Update or
  WSUS. Enter the latest Windows builds under "Latest known Windows builds" once; until then the
  build column says "unknown". RBI patch-management controls now use this data.
* **Compliance → OS compliance**: 30 Windows and 20 Linux CIS-style checks per agent (Defender,
  firewall, BitLocker, UAC, SMBv1, RDP NLA, password policy, audit policy, SSH, SELinux/AppArmor,
  auditd, sudo NOPASSWD, NTP, …) with evidence and fix, fleet and per-OS score, trend, **PDF**
  (also schedulable under Policies); alert `OS-COMPLIANCE-DROP`.

## 6. APM and databases

* **WebLogic**: attach a credential of category `weblogic` (admin URL, a user in the Monitor group,
  REST management enabled). JVM, thread pool (stuck threads), JDBC pools, JMS, deployments and
  servlet times appear as the App tier; its access log (ELF with time-taken — the Setup guide shows
  the fields) and server log are the evidence.
* **Oracle Forms & Reports**: Forms runtimes (sessions, per-user CPU/memory) and the Reports server
  queue (`APM_REPORTS_URL` in the agent environment, `WEBCOMMAND_ACCESS=L2`).
* **Kill from drill-downs**: a request hop's process (Kill / Trace), and at database level **Cancel
  query / Kill session** from the DB console (Sessions view) or "Kill the sessions running this
  statement" from an APM statement — Oracle, PostgreSQL, MySQL/MariaDB, MongoDB; the exact GRANT is
  shown when the monitoring user lacks it.
* **Configure now** (APM → Setup): per component the agent shows the diff, backs the file up as
  `<file>.guardlynx-<timestamp>.bak`, tests the syntax, applies, reloads only when ticked, and keeps
  **Rollback** in the Configuration changes history. WebLogic / PostgreSQL / MySQL changes that need
  a restart say so.
* **Primary / DR**: attach the credentials of both instances, add the pair under Databases →
  Replication: role, apply/transport lag, archive gap, thread state, switchover readiness, history;
  alerts `DB-REPLICATION-LAG`, `DB-REPLICATION-BROKEN`, `DB-ROLE-CHANGE`. Oracle Data Guard,
  PostgreSQL streaming replication, MySQL/MariaDB replication. Required grants are listed in the UI.

## 7. VPN — `Administration → VPN connections`

A side container (`sentinel-vpn`, compose profile `vpn`) joins the API's network and connects
**site-to-site** into your LAN: WireGuard, OpenVPN or IPsec IKEv2, config by paste or file, routes to
send through the tunnel, auto-connect, Connect / Disconnect / **Test** (ping / TCP / traceroute from
inside the tunnel), live status and event log, alert `VPN-DOWN`. Setup: `sudo bash vpn/setup-vpn.sh`
(or add `VPN_CONTROL_TOKEN` to `.env` and `docker compose --profile vpn up -d --build`); open UDP
51820 / 1194 / 500+4500 out of the server; re-run the profile command whenever `sentinel-api` is
re-created. Details and the design choice in `VPN.md`.

## 8. Antivirus — `Integrations → Antivirus`

Connectors for **Microsoft Defender** (on the agents, and Defender for Endpoint), **CrowdStrike
Falcon**, **Trend Micro Vision One**, **Sophos Central**, **Kaspersky Security Center** and **ESET
PROTECT**. Blocking a hash, IP or domain in GuardLynx is pushed to every enabled connector that
supports it, and the Blocking dashboard shows the result per product; detections are synced into
alerts (`AV-DETECTION`); hosts can be isolated or scanned from the agent page. What each vendor's API
cannot do is shown in the console rather than guessed. Credentials and setup per vendor:
`UPGRADE-v9.1-antivirus.md`.

## 9. New settings (all optional)

Server: `COMPLIANCE_OS_BENCH_MIN_SCORE` (80), `VPN_CONTROL_TOKEN` (required only for VPN),
`VPN_CONTROL_URL`, `VPN_POLL_SECONDS` (15), `VPN_LOCAL_CIDRS`. Agent: `APM_REPORTS_URL`,
`APM_FORMS_INTERVAL`. Per connector/source settings live in the console.

## 10. Database changes (additive)

24 new tables: `response_actions`, `response_traces`, `threat_sources`, `threat_indicators`,
`threat_lookups`, `threat_hits`, `threat_policy`, `threat_blocks`, `threat_allowlist`,
`threat_rules`, `patch_inventory`, `patch_items`, `windows_builds`, `os_compliance_results`,
`apm_config_changes`, `apm_forms_reports`, `db_replication_pairs`, `db_replication_samples`,
`vpn_connections`, `vpn_events`, `av_connectors`, `av_detections`, `av_host_map`,
`av_push_results`. New columns: `blocked_ips.expires_at`, `replication` on the Oracle / PostgreSQL /
MySQL health event tables. 11 new detection rules (section 2–8). New agent commands: `kill_process`,
`trace_process`, `patch_scan`, `db_kill_session`, `apm_configure`, `av_defender_*`.

## 11. Not tested against real systems (please pilot with the console open)

Nothing in this release could reach Google, the antivirus vendors, WebLogic, Oracle Data Guard,
Forms/Reports, a VPN gateway, Windows or a real Oracle Cloud tenancy from the build environment.
Every one of those was built from the vendor's documentation and tested against simulated services
and recorded output formats; the parts that could run for real did (kill/trace with a real agent,
`nginx -t` for the APM setup, PostgreSQL replication queries, the full ingest → block path). Pilot
each integration with its own console open, and start the threat auto-block and policies in dry run.


# v9.1.1 — one-click agent upgrades, remote-access VPN server, uninstall scripts

Upgrade exactly like 9.1 (`bash update.sh ~/sentinel-agent-v9.1.1.zip --yes`, or unzip
`guardlynx-server-update-v9.1.1.zip` over the folder). Works from 9.0.x and 9.1.0; `upgrade-v9.1.1.sql`
replaces `upgrade-v9.1.sql` (additive, idempotent, 126 → 134 tables from 9.1; alembic `0011_v911`).
`API-REFERENCE.md` now lists 514 endpoints. **Agents are 9.1.1** — the first version that can update
itself; the WAF gateway package stays 9.0.0.

## A. One-click agent upgrades — `Administration → Agent updates`

* The server ships the Linux agent 9.1.1 and registers it as a **release** at start. Windows: build
  `window_agent.exe` once on your build PC (`build-and-install.ps1` now writes `dist\version.txt`),
  then upload exe + version.txt under Agent updates → Upload (drag-drop, ≤ 200 MB, Save / Cancel).
* Agents report their own version; the Agents page shows a **version chip**, "Update available" and an
  **Upgrade** button per agent, a banner "Agent 9.1.1 is available · N agents are older" with **Upgrade
  all outdated / Choose…**, and Groups has **Upgrade group** (confirm shows count, OS, from → to).
  Batches run with a concurrency limit, stop after N failures, optional start time, pause / resume /
  cancel, per-agent steps and helper log, Retry; alert `AGENT-UPDATE-FAILED` once per batch.
* On the agent: one-time download token, size + SHA-256 verified, the old binary kept as
  `sentinel-agent.bak`, service restarted, and **automatic rollback** when the new agent does not come
  up within 90 s. Offline agents are updated when they reconnect (24 h window).
* **This only works for agents that are already 9.1.1.** 9.0.x / 9.1.0 agents have no self-update
  command: install 9.1.1 on them once by hand (Installation page, `UNINSTALL.md` for a clean
  reinstall) — every later version is then one click.

## B. Remote-access VPN server (GuardLynx as OpenVPN / WireGuard server)

Nothing changes for installations that do not use it. New tables `vpn_server`, `vpn_profiles`,
`vpn_server_events`; optional `.env` keys `VPN_SERVER_PORT`, `VPN_SERVER_ALLOW_PORTS`; detection rule
`VPN-PEER-DOWN` (off by default). Enable: `sudo bash vpn/setup-vpn.sh --server --port 1194`, then
Administration → VPN → **Remote access** → Configure (protocol OpenVPN / WireGuard, port, subnet,
pushed routes, DNS) → Save → Start. Profiles (agent / user / site): Add → download `.ovpn` or `.conf`
(+ QR for the WireGuard mobile apps) once; Revoke applies live (CRL / peer removal); connected peers,
bytes and handshake age per profile. Agents: Installation page → **Enroll through VPN** gives an
install command that bundles the profile (`setup.sh --vpn` installs openvpn / wireguard-tools from the
distro repo; Windows: WireGuard MSI). Open the UDP port on the server firewall / OCI security list.
Details, limits and what was not run against real clients in `VPN.md`.

## C. Uninstall — `UNINSTALL.md`

Paste-only one-liners for Windows and Linux that read the server from the agent's `.env`
(`SERVER_URL` / `SERVER_IP`), fall back to the copy installed with the agent, and finally to a built-in
script, so they also work offline: stop the service, kill processes, remove firewall rules (nft
`guardlynx_*` / iptables `GUARDLYNX_*` / Windows `GuardLynx*` and IFEO blocks), delete files
(`--keep-config` / `-KeepConfig` to keep `.env`). Installers now save the uninstaller next to the agent.

## 9.1.2 — fixes from the first 9.1.1 deployment (server only; agents stay 9.1.1)

* **Upload Windows build → "Request failed with status code 500"**: in docker-compose `src/binaries` is
  mounted read-only, so the upload store could not be written. Uploads now go to the new `agent-releases`
  volume (`AGENT_RELEASES_DIR=/app/data/agent-releases` in `docker-compose.yml`); a store that cannot be
  written answers 507 with the reason instead of 500. Upgrade: `bash update.sh ~/sentinel-agent-v9.1.2.zip --yes`
  (the compose file changed, so `docker compose up -d` recreates `sentinel-api` with the volume).
* **Upgrade batch fails with "unsupported command 'agent_update'"**: that is an agent older than 9.1.1 (the
  Fleet versions panel shows them as "unknown"). The message now says so and what to do — install 9.1.1 on
  that machine once by hand (Installation page; `UNINSTALL.md` for a clean reinstall); the New upgrade
  preview warns before you start. All later versions are then one click.
* Antivirus sync loop: one connector failing (e.g. 403 from the vendor) stopped the whole pass
  ("greenlet_spawn has not been called"); the failure is now recorded on that connector and the others sync.
