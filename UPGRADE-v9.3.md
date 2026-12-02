# GuardLynx v9.3 — what changed and how to upgrade

v9.3 answers the list of 6 Nov 2026 (agents, compliance & patches, events, XDR, user management, vulnerabilities,
backups). Each part has its own guide next to this file; read the one for a feature before you switch it on:

| Part | Where in the console | Guide |
|---|---|---|
| Server address dropdown, commands labelled by shell, credentials per technology with **Test** | Agents → Installation; agent → services → + Add credential | this file, section 2 |
| Patch install / roll back / OS version upgrade, schedules, reboot policy | Compliance → Patches → Install updates…, Patch operations | `UPGRADE-v9.3-patching.md` |
| Events **allowlist** (drop / mute known-good activity) + two Sigma matcher fixes | Events → Allowlist; ⋯ on every event | `UPGRADE-v9.3-allowlist.md` |
| XDR: every IP / port / subnet drills down; **Desktops** list → processes / software → Block; trace export PDF / CSV / JSON / HTML | XDR → Desktops; any IP / port link | this file, section 4 |
| Organizations, roles with read / write per menu, site / group / agent scope | Administration → Users | `UPGRADE-v9.3-rbac.md` |
| **Vulnerabilities** (replaces the VAPT menu; web scans stay as a tab) | Protection → Vulnerabilities | `UPGRADE-v9.3-vulnerabilities.md` |
| **Backups** of database servers, application servers and GuardLynx itself to OCI / AWS / Azure / GCS / S3-compatible buckets | Administration → Backups | `UPGRADE-v9.3-backup.md` |

Also in 9.3 (and already in 9.2.4): Remove agent uninstalls the machine (pending until it reconnects), OS-aware APM
log paths on Windows, the upgrade log in time order. `API-REFERENCE.md` (703 endpoints, 51 modules) and
`upgrade-v9.3.sql` are regenerated from the code.

## 1. Upgrade — server, then agents

Linux - bash on the GuardLynx server:
```bash
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.3.zip --yes
```
or unzip `guardlynx-server-update-v9.3.zip` over the folder (from 9.0.x – 9.2.x), then
`docker compose build sentinel-api && docker compose up -d`. **The image must be rebuilt** this time (new Python
package `tzdata`, PostgreSQL client tools for the GuardLynx self-backup, new compose volume `backup-staging` and a
read-only mount of the config files at `/app/hostcfg`).

* **Database.** `AUTO_CREATE_TABLES=true` creates the 20 new tables and the new columns at start and puts every
  existing user, agent, group and setting into the **Default** organization (existing users keep their access:
  super_admin → Super admin, admin → Org admin, analyst → Security analyst, view_only → Read-only). By hand:
  `psql -U <user> -d <db> -f upgrade-v9.3.sql` (additive, idempotent; applied twice to a 9.2 copy: 153 → 173
  tables); Alembic `alembic upgrade head` (revision `0013_v93`).
* **Agents → 9.3.0.** Needed for: credential Test, Desktops live processes / software inventory, vulnerability
  inventory, patch jobs, backups. Agents on 9.1.1+ (Linux) or 9.2.1+ (Windows) upgrade from Administration → Agent
  updates in one click (Linux 9.3.0 is bundled; build the Windows exe from `guardlynx-agent-9.3.0-windows.zip` with
  `build-and-install.ps1 -BuildOnly` and upload `dist\window_agent.exe` + `dist\version.txt`). Older agents: install
  once from the Installation page — it now serves the uploaded current release.
* **Gateways**: nothing (package stays 9.0.0).
* **Outbound HTTPS from the server** (production): `api.osv.dev`, `services.nvd.nist.gov`, `api.msrc.microsoft.com`,
  `www.cisa.gov` (or `raw.githubusercontent.com`), `api.first.org` (vulnerabilities) and your bucket endpoints
  (backups). Agents need HTTPS to the bucket endpoint for backups.

## 2. Installation page and monitor credentials

* **Server address** dropdown at the top of the Installation page: the configured public URL / MQTT host, the
  address your browser used, the server's own addresses (container addresses are labelled and never preselected),
  the names on the MQTT TLS certificate and addresses you saved ("Add address…", "Set default"). Warnings appear when
  the address is not on the MQTT certificate or is a private / container address. The choice is carried into the
  agent's `.env` (`SERVER_IP`) through enrollment.
* Every command is a card that says where to run it: **Windows - PowerShell (Run as Administrator)**, **Windows -
  Command Prompt (cmd.exe, as Administrator)**, **Linux - bash as root (sudo)**; macOS shows "not supported yet". The
  same cards are used for enrolling through the VPN, uninstalling and manual upgrades.
* **+ Add credential** asks for the technology first and then shows that technology's fields (Oracle: service name /
  SID / TNS alias, SYSDBA; PostgreSQL: database, sslmode; MySQL / MariaDB; MongoDB host or URI; Redis ACL user;
  WebLogic; WildFly / JBoss; Tomcat; Apache; nginx; IIS; Oracle Forms / Reports), the minimum grants (copy button),
  and **Test** — run from the selected agent before you save (connected, version, latency, missing privileges with
  the grant that fixes each one, the exact error). Microsoft SQL Server is not offered (the agent has no probe).
  **Credentials saved before 9.3 must be entered again once**: they were stored as a one-way hash the agent could
  never use; the list marks them.

## 3. Events

The 194,812 events / day you saw were mostly two server-side Sigma matcher bugs, fixed in 9.3: "Process Launched
Without Image Name" matched every `*.exe` (java.exe, oracle.exe, svchost.exe…), and `|contains|all` was treated as
"any" ("ETW Trace Evasion Activity" fired on `oracle.exe ORCL`). After the upgrade those detections stop; old rows
stay in history. Use the **Allowlist** for real exceptions — see `UPGRADE-v9.3-allowlist.md`.

## 4. XDR

* IPs, ports (`10.0.1.237:7001`) and subnets (a `/24` link after every private IP) are links everywhere (XDR,
  Events, Firewall logs, SOC, process / IP / country drill-downs, traces).
* **Port** drill-down: listeners, who connects, timeline, alerts; Block options (block the sources on the listeners,
  block the listening program, or copy-paste firewall commands per shell — the agent firewall blocks addresses, not
  single ports).
* **Subnet** drill-down: hosts (agents and unknown), traffic in / out / internal, top talkers / ports, outside peers
  with country, alerts; Block subnet with a preview of what is inside.
* **Desktops** (XDR → Desktops): every agent with machine name, logged-on users, OS, IPs, online, version, alerts,
  risk, group; CSV. A desktop opens processes (live from the agent), process history, listening ports,
  connections, installed software, logins, alerts, patches — Kill / Trace / Block software (this agent / its group /
  all agents) / Add hash or path to the deny list on every process, Block on every software row.
* **Trace export**: PDF, CSV (ZIP with one CSV per section), JSON, HTML.

## 5. New settings (all optional)

`RBAC_DEFAULT_ORG_UNSEPARATED` (`deny` default; see the RBAC guide), `MQTT_TLS_PORT` (8883), `MQTT_TLS_CERT_FILE`,
`VULN_MATCHING_ENABLED` (1), `BACKUP_ENABLED` (1), `BACKUP_MAX_CONCURRENT` (3), `BACKUP_HOST_CONFIG_DIR`,
`BACKUP_STAGING_DIR`, `BACKUP_PG_DUMP`; docker build arg `PG_CLIENT_MAJOR` (16).

## 6. Database changes (additive)

20 new tables: `organizations`, `org_sites`, `roles`, `user_scopes`, `install_addresses`, `desktop_software`,
`desktop_inventory_state`, `event_allowlist`, `event_allowlist_hits`, `vuln_inventory`, `vuln_findings`,
`vuln_cve_cache`, `vuln_source_cache`, `vuln_settings`, `patch_job_batches`, `patch_jobs`, `patch_schedules`,
`backup_destinations`, `backup_policies`, `backup_runs`. New columns: `org_id` on 22 organization-owned tables,
`site_id` on agents and agent groups, `security_alerts.muted` / `allowlist_id`, `credential_storage.extra` /
`secrets_enc` / `last_test` / `updated_by`, `agent_enrollments.mqtt_host`, `agents.decommission`. New rules:
`VULN-KEV-PRESENT`, `VULN-CRITICAL-NEW`, `PATCH-INSTALL-FAILED`, `PATCH-REBOOT-OVERDUE`, `OS-UPGRADE-FAILED`,
`BACKUP-FAILED`, `BACKUP-MISSED`, `BACKUP-RETENTION-ERROR`. New agent commands: `cred_test`, `process_list`,
`software_list`, `vuln_scan`, `patch_precheck`, `patch_install`, `patch_rollback`, `patch_history`,
`os_upgrade_check`, `os_upgrade`, `patch_job_status`, `backup_run`, `backup_upload`, `backup_status`,
`backup_cancel`.

## 7. Bugs fixed while integrating

* The vulnerability and cloud-monitoring background services took their PostgreSQL lock on one pooled connection
  and released it on another after a commit: the lock stayed held and every later scheduled pass was skipped
  (cloud monitoring since 9.2). Locks now live on a dedicated connection (`db/locks.py`).
* One meaning of "site" everywhere: the site set on the Users page (agent or its group), else the asset Location.

## 8. Not tested against real systems (pilot with the console open)

Nothing here could reach real Windows machines, Windows Update, dnf / apt repositories or leapp, OSV / NVD / MSRC,
real cloud buckets, Oracle / MySQL / MongoDB / WebLogic, or a TLS broker from the build environment; each was built
from the vendor's documentation and tested against fakes. What did run for real: PostgreSQL credential Test and
monitor, nginx status, Redis ACL Test, pg_dump backups through a Linux agent over MQTT to a local S3 stand-in, the
console upgrade 9.2.1 → 9.3.0 and its automatic rollback on a live Linux agent, Kill on a live agent. Take a VM
snapshot before the first patch job or OS upgrade, start allowlist entries as **mute**, and test each backup
destination with its Test button before scheduling.

## 9.3.1 — one folder for agent builds: `src/binaries` (server only)

Uploaded agent builds used to go into a hidden docker volume while `src/binaries` on the server kept an old
`window_agent.exe`, so what you saw on disk was not what installs and upgrades used. Now everything is in
**`/home/opc/sentinel-agent-main/src/binaries`** (your GuardLynx folder):

| File | What it is |
|---|---|
| `src/binaries/window_agent.exe`, `src/binaries/linux_agent` | the **current** release of each OS — what the Installation page and manual commands download, replaced automatically when you upload a build with "Set as current" or press "Set current" |
| `src/binaries/releases/<os>/<version>/<file>` | every uploaded build (history; one-click upgrades download from here) |

* At start, builds uploaded before 9.3.1 are moved from the docker volume into `src/binaries/releases` and the
  current ones are copied to `src/binaries/`. The startup log line `[agent-updates] release store ...` says what moved.
* `docker-compose.yml` now mounts `./src/binaries` read-write. The API container runs as uid 10001, so the
  folder must be writable for it: `update.sh` runs `tools/fix-binaries-perms.sh` (ACLs with `setfacl`; without
  it, ownership is fixed from inside the container). **When you update from 9.3.0 the old update.sh is the one
  running, so run it once yourself after the update** (Linux - bash, in the GuardLynx folder):
  ```bash
  bash tools/fix-binaries-perms.sh && docker compose restart sentinel-api
  ```
* An upload that cannot be written now answers with the folder and this command instead of an error code. The
  Releases table shows where each build is stored on the server.

## 9.3.2 — missing release files can be replaced; update.sh fixes (server only)

* A release whose file is gone (uploads kept only inside a pre-9.3.1 container were lost when the container was
  recreated) shows "file missing": uploading the **same version again now replaces it** (same row, stays current),
  and a current release whose file is missing can be deleted.
* `update.sh`: the package check no longer fails at random ("is not a GuardLynx package" on a good zip), and the
  script runs from a private copy of itself, so replacing it during step 3 can no longer stop it with
  "syntax error near unexpected token". **The update.sh already on your server is the old one** - replace it first
  (Linux - bash, in the GuardLynx folder): `unzip -o -j ~/sentinel-agent-v9.3.2.zip sentinel-agent-main/update.sh -d .`
  then `bash update.sh ~/sentinel-agent-v9.3.2.zip --yes`.

## 9.3.3 — XDR → Desktops "403 Access Denied" (server only)

The Desktops page was added under its own menu id while the role matrix (Users → Roles) did not contain it, so
nobody - not even a super admin - had "read access to Desktops". It is now a module of its own ("XDR Desktops";
every built-in role gets the same level as XDR Map; for custom roles set it in the Roles matrix), and the console
falls back to the XDR Map permission for any page the server does not list yet. A test now fails the build if a
sidebar page has no permission module.

## 9.3.4 — Windows one-click upgrade and remote uninstall (server + agents 9.3.4)

* **Windows upgrade ended with "the agent did not report version 9.3.0 within 10 minutes (it reports 9.2.1)"**: the
  agent started its update helper as its own child process; the helper stops the service to replace the exe, and
  NSSM stops a service by killing the agent's whole process tree - including the helper. The old agent came back,
  nothing was replaced. 9.3.4 agents start the helper (and the remote uninstaller) through a one-off scheduled task
  running as SYSTEM, outside the service's process tree; the task deletes itself. **Windows agents before 9.3.4
  still have the old code**, so they need one install of 9.3.4 by hand; after that, upgrades work from the console.
  The failed job now says so. Linux agents were not affected.
* Vulnerabilities -> Scan now on an agent older than 9.3 says that it must be upgraded instead of
  "unsupported command 'vuln_scan'".

## 9.3.5 — Remove agent really uninstalls (server + agents 9.3.5)

* **After Remove, the agent service kept running on Windows and Linux**: the uninstaller stops the agent's service,
  and stopping the service also killed the uninstaller (Windows: NSSM kills the service's process tree; Linux:
  systemd kills everything in the service's cgroup, `setsid` does not leave it). The server, meanwhile, deleted the
  agent as soon as the agent said "uninstaller started".
  * Agents 9.3.5 (Linux) start the uninstaller and the update helper with `systemd-run` as their own transient unit,
    outside the service (Windows has used a SYSTEM scheduled task since 9.3.4).
  * The uninstall scripts the server sends now leave the agent service themselves before stopping it
    (`systemd-run` on Linux, a one-off scheduled task `GuardLynx-Uninstall` on Windows), and 9.3.5 agents always use
    the server's current script rather than the copy saved at install time.
  * The server no longer deletes the agent on "uninstaller started": the agent shows **Uninstalling** until it stops
    answering, then the removal completes (audit `agent.remove.completed`). If it still answers after 5 minutes the
    agent stays listed as **Removal needs you** with the reason; nothing is deleted.
* **Agents older than 9.3.5 (Linux) / 9.3.4 (Windows) cannot remove themselves.** Either upgrade them from the console
  first (Linux; Windows needs one install of 9.3.5 by hand) and press Remove, or run the command from
  `src/scripts/UNINSTALL.md` on the machine and then press **Remove now (server only)**.
