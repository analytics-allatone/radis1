# GuardLynx v9.2 — Identity monitoring, Cloud monitoring and Dashboards

v9.2 answers the request of 5 Nov 2026: "Windows Active Directory monitoring, Linux PAM monitoring, OCI / AWS /
other cloud monitoring dashboard with configuration like Grafana" — built from the HTML preview you approved
(trends, managed databases and services, cost deltas, service drill-down with usage / CPU / RAM / logs,
network data-flow diagram with a clock, and Linode).

Two guides describe the new parts in full — read them before enabling anything:

* **`UPGRADE-v9.2-identity.md`** — `Monitoring → Identity`: Active Directory (agent on every domain
  controller as LOCAL SYSTEM, member-server mode with RSAT, directory snapshots with diffs, 11 rules),
  Linux PAM (every facility, sudoers / authorized_keys / PAM config drift, 7 rules), Entra ID (Microsoft
  Graph app registration with the listed permissions, 5 rules), user / computer drill-down with Disable /
  Reset actions, PDF report (schedulable). The DC audit policy you must enable is listed there.
* **`UPGRADE-v9.2-cloudmon.md`** — `Monitoring → Cloud monitoring` (OCI, AWS, Azure, Google Cloud, Linode:
  accounts, inventory, service drill-down, managed databases & services, network flows with the `?at=` clock,
  security findings, cost summary / delta report / thresholds / 12-month trend, trends & forecasts, events,
  18 `CLOUD-*` rules, scheduled `cloud_cost` report) and `Monitoring → Dashboards` (Grafana-like builder with
  panels over cloud, agent, database, WAF, APM, alert and cost data; `DASHBOARD-THRESHOLD`). The read-only
  IAM policies per cloud are in the console's help panel and in that guide.

`API-REFERENCE.md` (580 endpoints, 44 modules) and `upgrade-v9.2.sql` are regenerated from the code.

## 1. Upgrade — server, then agents

```bash
scp sentinel-agent-v9.2.zip opc@<server>:~/
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.2.zip --yes
```
or unzip `guardlynx-server-update-v9.2.zip` over the folder (works from 9.0.x, 9.1.x), then
`docker compose build sentinel-api && docker compose up -d`.

* **Database.** `AUTO_CREATE_TABLES=true` creates the 19 new tables at start. By hand:
  `psql -U <user> -d <db> -f upgrade-v9.2.sql` (additive, idempotent; applied twice to a 9.1.1 copy: 134 → 153
  tables). Alembic: `alembic upgrade head` (revision `0012_v92`). Nothing is dropped or rewritten.
* **Agents → 9.2.1** (needed for Active Directory and the extended PAM collection; everything else works with
  9.1.1). Agents already on **9.1.1** upgrade with one click: Administration → Agent updates → New upgrade
  (Linux 9.2.1 is bundled; build the Windows exe once with `build-and-install.ps1 -BuildOnly` and upload
  `dist\window_agent.exe` + `dist\version.txt`). Agents older than 9.1.1 have no self-update command: install
  by hand once (Installation page).
* **Gateways**: nothing (package stays 9.0.0).
* New optional `.env` key: `CLOUDMON_ENABLED` (default `1`; `0` stops the cloud collector).

## 2. Database changes (additive)

19 new tables: `ad_events`, `ad_inventory`, `ad_objects_snapshot`, `pam_events`, `pam_inventory`,
`entra_connectors`, `entra_signins`, `entra_audit`, `entra_inventory`, `cloud_mon_accounts`, `cloud_resources`,
`cloud_events`, `cloud_findings`, `cloud_costs`, `cloud_flows`, `cloud_flow_baselines`, `dashboards`,
`dashboard_versions`, `dashboard_homes` (hypertables where TimescaleDB is present). 42 new detection rules
(listed in the two guides). New agent commands: `ad_snapshot`, `pam_snapshot`, `identity_status`,
`ad_disable_user`, `ad_enable_user`, `ad_unlock_user`, `ad_reset_password`.

## 3. Not tested against real systems (pilot with the console open)

No real Active Directory domain, Entra tenant or cloud tenancy could be reached from the build environment:
the AD collector was built against Microsoft's documented event XML and cmdlet output, the Graph client and
every cloud provider against the vendors' API documentation with recorded response shapes, and the full
ingest → rules → console path ran on those. Start with one domain controller and one cloud account, watch
`docker compose logs -f sentinel-api` for `[identity]` / `[cloudmon]` lines, and send me what the first real
sync says if anything is refused — the account's "Test" button shows the exact permission that is missing.

## 9.2.1 — fixes from the first 9.2.0 agent upgrade, and Remove agent

* **Windows upgrade failed with `'charmap' codec can't encode character '\u2192'`**: the agent's service log
  is written in the Windows ANSI code page and a progress line contained an arrow. The agent (9.2.1) never
  raises on console output again, and the messages are ASCII. Agents already on 9.1.1 / 9.2.0 **Windows**
  fail the same way at the next upgrade: rebuild the exe once from `guardlynx-agent-9.2.1-windows.zip` and
  install it by hand on those machines (Linux agents are not affected and upgrade from the console).
* **Remove agent** — Agents → open an agent → **Remove** (admins): in-page confirm with "also uninstall the
  agent on the machine" (agents 9.2.1+, when online; otherwise the `UNINSTALL.md` one-liner) and "also delete
  its event and metric history" (kept by default for forensics). The broker account and enrollment tokens are
  revoked, every inventory / settings / block / report row of the agent is deleted, the action is audited
  and the per-table report is shown. `DELETE /api/v1/agents/{name}`; new agent command `agent_uninstall`.

## 9.2.2 — upgrade logs, and the Windows 9.1.1 → 9.2.1 case (server only)

* **"still failing with 'charmap' codec…"** when upgrading a Windows agent **from 9.1.1 / 9.2.0**: the crash is in
  the *old* agent that is running on that machine (its first progress line), so no server-side fix can make
  that upgrade succeed. The console now says so **before** sending anything: Windows agents older than 9.2.1 are
  skipped with the exact reason and the batch does not count them as failures. The way out, once per Windows
  machine: install the 9.2.1 exe by hand (`build-and-install.ps1` without `-BuildOnly` on the build PC itself, or
  copy `dist\window_agent.exe` and run the Installation-page command). From 9.2.1 on, Windows upgrades are one click.
* **Complete upgrade logs on the console** — Agent updates → batch → **Full log** on every job: the server's steps
  (release and token issued, command sent, the agent fetching the binary, the agent's raw answer), the agent's
  progress events, the update helper's `apply.log` and the agent's last update report, as one text with **Copy**
  and **Download .log**; **Fetch from agent** asks the running agent for its live status and `apply.log` tail.
  `GET /api/v1/agent-updates/jobs/{id}/log`, `POST …/fetch-log`.

## 9.2.3 — new installs get the uploaded build (server only)

* **"Uploaded the latest agent but new installs / `src/binaries` still show the old one."** Uploads are stored in
  the `agent-releases` docker volume (`/app/data/agent-releases/<os>/<version>/` inside `sentinel-api`; the
  Releases table now shows the path), not in `src/binaries`, which is read-only in the container and is only
  the copy shipped with the package. Until 9.2.3 the Installation page served `src/binaries/window_agent.exe`
  — i.e. whatever exe you had copied there by hand — so a **fresh install got the old agent** even after the
  upload. Now `GET /api/v1/binaries/{linux_agent|window_agent.exe}` serves the release marked **current**
  (falling back to the bundled copy), so new installs and console upgrades install the same build.
  To check what the server holds: `docker compose exec sentinel-api ls -lR /app/data/agent-releases`.
* Uploading alone never changes an installed agent: start an upgrade (Linux 9.1.1+, Windows 9.2.1+) or
  reinstall older agents by hand; the Installation page command now downloads the current release.

## 9.2.4 — Remove agent uninstalls the machine; Windows APM log paths (server + agents 9.2.4)

* **Remove agent only removed it from the server.** Now, when the machine cannot be reached (offline) or its agent
  is too old to uninstall itself, the agent is **not** deleted: it shows "Removal pending" and keeps its broker
  account, and the moment it reconnects the server sends the uninstall (with the uninstaller script itself, for
  machines installed before the installer saved one) and then finishes the removal. "Keep the agent" cancels;
  "Remove now (server only)" forces it. Agents older than 9.2.1 cannot run the uninstall command at all: upgrade
  them (Linux 9.1.1+ from the console) or use `UNINSTALL.md` on the machine. New column `agents.decommission`
  (added automatically at start; `upgrade-v9.2.4.sql` if you apply by hand). `DELETE /api/v1/agents/{name}?force=`,
  `DELETE /api/v1/agents/{name}/removal`.
* **Windows servers looked for /var/log/nginx/error.log.** APM log discovery is OS-aware: nginx/Apache error logs
  are found next to the running `nginx.exe` / `bin\httpd.exe` (then C:\nginx, C:\Apache24, XAMPP, Program Files),
  Tomcat/WildFly/PostgreSQL/MySQL/MongoDB logs in their Windows install folders; Linux paths are never suggested on
  Windows. Needs agent 9.2.4 on the Windows server.
* Verified end to end on a live Linux agent: console upgrade 9.2.1 -> 9.3.0 test build in 16 s with the full log; a
  broken build rolled back automatically after 90 s; Kill on a running process.
