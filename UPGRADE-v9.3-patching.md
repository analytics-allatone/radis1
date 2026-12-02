# RADIS v9.3 — Patch jobs: install updates, roll back, OS version upgrade

The customer asked: *"Compliance & patch posture — agent can upgrade OS based on upgraded/degrade with
schedule with reboot option"*. v9.3 turns **Compliance → Patches** from a read-only inventory into
patch operations, all three of them:

* **Install updates** — tick agents in the Patches table (or pick groups / all, one OS) and click
  **Install updates…**: security only | critical + important | all | specific KBs / packages picked
  from the latest inventory; a **reboot policy** (never | if required | always) with a delay and, on
  Windows, the message signed-in users see; **run now**, **at a time** (optionally limited to a
  window) or as a **recurring schedule** (daily / weekly, a maintenance window HH:MM in an IANA time
  zone and its length — DST-aware; agents not started inside the window are skipped; a window missed
  while the server was down is skipped, never run late); agents at a time and stop after N failures
  (like agent upgrades). **Run pre-checks** asks every online agent before anything starts and shows
  per agent: runs as SYSTEM / root, free disk, pending reboot, laptop on battery / AC, package manager
  present and not locked (Windows: installer busy). Agents with a failed check are left out unless
  the admin ticks them; the agent checks again when the job arrives.
* **Live progress and a full log** (Patch operations → Patch jobs): per agent searching,
  downloading n/m, installing n/m with the update's name, reboot scheduled / started, back online,
  re-scan, verified. After the restart the agent collects the inventory again and the job verifies
  that the installed updates are no longer pending (Windows: also in the installed list). **Full
  log** shows everything the server and the agent recorded plus the agent's own log with the
  package manager / Windows Update output — Copy, Download .log, Fetch from agent. Pause / resume /
  cancel (cancel is confirmed in the page), Retry per agent.
* **Roll back** (admin only, confirmed in the page, audited) from the agent's patch drawer:
  * Windows: per installed KB, `wusa.exe /uninstall /kb:<n> /quiet /norestart`. Servicing stack
    updates are refused before anything runs (Windows never removes them); a combined servicing
    stack + cumulative update that wusa cannot remove fails with the exit code explained and the
    DISM alternative.
  * Oracle Linux / RHEL / Alma / Rocky: the machine's `dnf history list` (`yum` on EL7) — pick a
    transaction, see its packages (`history info`), **Undo transaction** (`dnf -y history undo <id>`).
    When the previous versions are no longer in an enabled repository or the cache, the job fails
    and says so.
  * Debian / Ubuntu: the previous version of a package from `/var/log/dpkg.log`;
    `apt-get install pkg=<previous>` only when that version is still in the repository (or the
    `.deb` is still in `/var/cache/apt/archives`), otherwise refused with the reason.
* **OS version upgrade** (admin only, two steps, never one click) — Patch operations → OS upgrade:
  1. **Pre-check** (changes nothing but installs leapp): Oracle Linux / RHEL / Alma / Rocky 7→8 and
     8→9 with `leapp preupgrade` (installs `leapp-upgrade` from the vendor repository when missing;
     Oracle Linux runs it with `--oraclelinux`, RHEL without subscription-manager with `--no-rhsm`;
     an optional target such as 9.4). The inhibitors of `/var/log/leapp/leapp-report.json` are listed
     with leapp's hints and the commands to fix them ("Linux - bash as root"). Ubuntu:
     `do-release-upgrade -c` plus pending reboot / pending updates. Windows: the feature update that
     Windows Update offers in the *Upgrades* category, or `setup.exe /auto upgrade /quiet /noreboot
     /compat scanonly` from an ISO path the admin enters (an `.iso` is mounted; the compatibility
     blockers from `CompatData_*.xml` are listed).
  2. **Upgrade** — only when that agent's pre-check passed within 24 h, the admin ticks *a snapshot /
     backup was taken* and types the machine's host name. The console lists what can go wrong, says
     the machine is offline for a long time, and the job verifies the new OS version when the agent
     comes back.
* **Rules** (Detections → Rules; raised once): `PATCH-INSTALL-FAILED` (an install or rollback batch
  finished with failed agents — one alert per batch), `PATCH-REBOOT-OVERDUE` (updates that need a
  reboot were installed with policy *never* or the reboot failed, and the agent still reports a
  pending reboot `hours` later, default 24 — one alert per job), `OS-UPGRADE-FAILED` (one per job).

macOS is not supported for patch jobs (those agents are skipped and the wizard says so).

## Before you start: take a snapshot

Installing updates and, much more, upgrading the OS version can leave a machine unbootable. Take a VM
snapshot or a backup first (the **Backup** feature, your hypervisor, or an Oracle Cloud boot-volume
backup). What can go wrong:

* **OS upgrade (leapp)** — the machine reboots into a special initramfs and is offline for the whole
  upgrade (30–90 min, longer on slow disks). Packages that do not exist in the new release (third-party
  repositories, custom RPMs, old kernels) are removed or left behind; services built on them may not
  start. A failed upgrade may need the VM / server console (Oracle Cloud serial console, iLO) or the
  snapshot. Oracle Database / WebLogic / Forms & Reports certify specific OS versions — check first.
* **Windows feature update** — several restarts, 1–2 hours offline; Windows rolls back by itself when
  it fails (another hour); incompatible drivers or applications can block or break it.
* **Rollback** — removing a security update re-opens the vulnerability until it is installed again.
* **Installs** — a laptop on battery, a full disk or a running package manager can break the
  installation; the pre-checks catch these, but cannot catch everything.

## What the customer must do

### Server
1. `git pull`, `docker compose up -d --build sentinel`. New tables `patch_job_batches`, `patch_jobs`,
   `patch_schedules` are created at startup (or by the release's upgrade SQL). No new environment key.
2. `requirements.txt` adds **`tzdata`**: the API image (python:3.12-slim) has no system time-zone
   database, and schedules must run in the zone the admin picks. Rebuilding the image installs it.
3. The three rules appear in Detections → Rules (enabled). `PATCH-REBOOT-OVERDUE` has the parameter
   `hours` (default 24).

### Agents (Windows and Linux) — 9.3 needed
Patch jobs need the 9.3 agent (new commands `patch_precheck`, `patch_install`, `patch_rollback`,
`patch_history`, `os_upgrade_check`, `os_upgrade`, `patch_job_status`). Upgrade the agents from
Administration → Agent updates (Windows agents ≥ 9.2.1 and Linux agents ≥ 9.1.1 upgrade in one click).
An older agent answers *unsupported command*; the job then says "this agent is older than 9.3 …".

* **Windows**: the agent service must run as **LOCAL SYSTEM** (the installer does that). It uses the
  Windows Update Agent COM API (`Microsoft.Update.Session` → searcher / downloader / installer)
  through pywin32 — no PSWindowsUpdate module. A WSUS-managed machine installs what WSUS approved
  for it. Group Policy *"No auto-restart with logged on users"* does not stop a restart the job
  schedules with `shutdown /r /t <s> /c "<message>" /d p:2:17`.
* **Linux**: the agent runs as **root** (systemd unit). It uses `dnf` / `yum` (EL) or `apt-get`
  (Debian / Ubuntu). For *security only* / *critical + important* on EL7, `yum` needs the updateinfo
  metadata of the vendor repository (Oracle Linux and RHEL ship it). Debian / Ubuntu have no severity
  in apt: *critical + important* installs the updates from the security pocket. The reboot is
  `systemctl reboot` (no delay) or `shutdown -r +<minutes> "<message>"`.
* **OS upgrade (EL)**: the vendor repository for leapp must be reachable from the machine —
  Oracle Linux: `ol7_leapp` + `ol7_latest` / `ol8_leapp` + `ol8_appstream` + `ol8_baseos_latest`;
  RHEL 7: `rhel-7-server-extras-rpms` (registered system) or local repositories; Alma / Rocky: the
  ELevate release RPM from `repo.almalinux.org` (internet access). Answer the inhibitors the pre-check
  lists (for example `leapp answer --section remove_pam_pkcs11_module_check.confirm=True` — Linux - bash
  as root) and run the pre-check again.
* **OS upgrade (Windows, ISO)**: copy the ISO (same edition, language and architecture as the
  installed Windows) to a local path or share the machine's SYSTEM account can read, e.g.
  `D:\ISO\Win11_25H2_English_x64.iso`; enter that path in the pre-check.

The agent keeps every job in `<agent folder>\patch-jobs\` (Windows, e.g. `C:\sentinel-agent\patch-jobs`)
or `<agent folder>/patch-jobs/` (Linux, e.g. `/opt/sentinel-agent/patch-jobs`): `<job>.json` (state,
result) and `<job>.log` (ASCII text log). A second command with the same job id answers the stored
state instead of running again; only one job runs at a time; a job the agent was running when it
restarted is reported as *interrupted*. Finished job records older than 90 days are deleted on the machine (the
server keeps its own copy of every job).

### What the admin does
1. Compliance → Patches: tick agents → **Install updates…** → choose updates, reboot policy, when →
   **Run pre-checks** → **Start** (or **Save schedule**).
2. Watch Patch operations → Patch jobs; open **Full log** for any agent.
3. Roll back from the agent's patch drawer (**Roll back…** next to an installed KB, or **Roll back…**
   in the drawer header on Linux for the transaction list).
4. OS upgrade: Patch operations → OS upgrade → **Pre-check** → read the inhibitors → fix → pre-check
   again → **Upgrade…** (snapshot taken, host name typed).

## Roles
* Viewer: sees everything (jobs, logs, schedules, OS upgrade state).
* Analyst: plans (pre-checks) and starts / pauses / cancels / retries **install** jobs.
* Admin / super admin: everything, plus schedules, rollback and OS upgrade (pre-check and upgrade).
Every action is in the audit log (`patching.install`, `patching.rollback`, `patching.os_check`,
`patching.os_upgrade`, `patching.batch_pause|resume|cancel`, `patching.retry`, `patching.fetch_log`,
`patching.schedule_create|update|delete`).

## API (all under `/api/v1`, login required)
| Method | Path | What |
|---|---|---|
| POST | `/patching/plan` | per-agent plan + the agents' pre-checks (analyst) |
| POST | `/patching/batches` | install updates now / at a time (analyst) |
| GET | `/patching/batches`, `/patching/batches/{id}` | batches; one batch with jobs, steps, progress |
| POST | `/patching/batches/{id}/{pause\|resume\|cancel}` | control (install: analyst; others: admin) |
| GET | `/patching/jobs/{id}`, `/patching/jobs/{id}/log` | one job; its full text log |
| POST | `/patching/jobs/{id}/fetch`, `/patching/jobs/{id}/retry` | ask the agent now; run again |
| GET | `/patching/agents/{name}/jobs`, `/patching/agents/{name}/rollback-options` | history; what can be rolled back |
| POST | `/patching/rollback` | roll back one KB / transaction / package (admin) |
| GET | `/patching/os-upgrade` | per agent: pre-check, upgrade, may it be upgraded now |
| POST | `/patching/os-upgrade/check`, `/patching/os-upgrade/upgrade` | step 1 / step 2 (admin) |
| GET, POST, PUT, DELETE | `/patching/schedules[/{id}]` | schedules (changes: admin) |
| POST | `/patching/schedules/preview` | next windows of a definition in its time zone |
| GET | `/patching/timezones` | the IANA zones the server knows |

## Agent commands (MQTT `server/command/<agent>`)
`patch_precheck {kind}`, `patch_install {job_id, scope, items, reboot}`, `patch_rollback {job_id, kb |
transaction_id | package, reboot}`, `patch_history {transaction_id | package}`, `os_upgrade_check
{job_id, method, iso_path, target}`, `os_upgrade {job_id, precheck_job_id, method, iso_path, target,
reboot}`, `patch_job_status {job_id, verify}`. Progress events: category `patch_job_progress`
(not stored as events; they drive the job).

## Tables
`patch_job_batches` (kind, scope, params, concurrency, stop_after_failures, start_at, window_end,
schedule_id, state, counts, alerted), `patch_jobs` (agent_job_id, state, phase, progress, steps,
result, reboot, os_before / os_after, log, alerts, timestamps), `patch_schedules` (scope, params,
frequency, weekdays, window_start, window_minutes, timezone, next_run_at, last_run_at, last_batch_id,
last_result).

## Limits (honest)
* Tested in the build sandbox only against fakes: a fake Windows Update COM object tree, fake `dnf` /
  `yum` / `apt-get` / `apt-cache` / `leapp` / `do-release-upgrade` / `wusa.exe` scripts and a simulated
  reboot, end to end over a real mosquitto broker with the real API. No real Windows, no real package
  manager, no real leapp run. Run the first jobs on a test VM with a snapshot.
* `wusa` cannot remove every update; servicing stack updates never. The DISM route is explained, not run.
* `dnf history undo` needs the old packages; repositories often keep only the latest few versions.
* An OS upgrade cannot be retried from the console (run the pre-check and confirm again), and
  RADIS does not roll it back — the snapshot does.
* Windows feature updates through Windows Update are only offered when the machine is eligible and no
  policy (TargetReleaseVersion, WSUS) holds them back; use the ISO path otherwise.
* Agent *sites* (scope by site) arrive with the multi-organization work; patch jobs target agents,
  groups or the whole fleet.
