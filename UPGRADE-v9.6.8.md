# GuardLynx 9.6.8 — APM for a whole WebLogic domain with the WebLogic user and password

9.6.8 needs the new **server** and **agent 9.6.8** on the WebLogic machine. WAF gateways stay on
9.6.3. No database change. 9.6.8 contains 9.6.7.

## What you asked for, and what it does

| You asked | 9.6.8 |
|---|---|
| The WebLogic APM configuration for all components must be automatic, using the WebLogic user name and password | One button, **Set up APM for this domain**. The agent signs in to the Administration Server, lists every server of the domain and switches on the request time in the HTTP access log of **all of them** in one step. No file is edited by hand, no WLST script, the Administration Server keeps running. |
| For Oracle Forms and Reports and other components | Forms and Reports run inside the managed servers **WLS_FORMS** and **WLS_REPORTS**: they are servers of the domain and get the same change, like any other managed server. The Reports job queue is now found without a setting (see below). |
| The OHS server | Oracle HTTP Server on the same machine is part of the same Apply: its access-log format is changed in the configuration it runs with **and** in its master copy in the domain, tested, and reloaded gracefully. The agent now also reads the OHS access log by itself — no `APM_WEB_LOGS` line in the agent's `.env` any more. |

## Where to press

Either place opens the same window:

* the WebLogic page of the agent (where you pressed **Connect WebLogic** in 9.6.7) → card
  **Request times for the whole WebLogic domain** → **Set up APM for this domain**;
* APM → **Setup** → the WebLogic component → **Set up APM for this domain**.

The window first shows what the Administration Server reports — nothing is written yet:

| Shown | Meaning |
|---|---|
| Every server (AdminServer, WLS_FORMS, WLS_REPORTS, …) with its state | *request time logged* or *no request time* |
| System components (ohs1) | OHS is set up through its files, listed below the servers |
| The change | per server: `logFileFormat common → extended`, the field list with `time-taken`; for OHS the exact diff of `httpd.conf` / `ssl.conf` |

**Apply to the whole domain** then does this:

1. **WebLogic servers** — one edit session on the Administration Server (the same thing the
   Administration Console does with *Lock & Edit* → *Activate Changes*): every server's HTTP log
   gets Format = Extended and the fields
   `date time time-taken bytes c-ip cs-method cs-uri sc-status cs(X-Request-ID)`. If anything
   fails the session is cancelled, so nothing half-done is left in the Change Center.
2. **Oracle HTTP Server** (when it runs on the agent's machine) — `LogFormat guardlynx` with the
   request time and the request-id header, every `CustomLog` switched to it (also the ones written
   through `odl_rotatelogs`), `mod_unique_id` switched on. Each file is backed up first; `httpd -t`
   must pass or the backups are restored at once. With the box **reload Oracle HTTP Server
   gracefully** ticked (default) it is reloaded without dropping connections.
3. The earlier settings are kept on the agent. The change is listed under APM → Setup →
   **Configuration changes** with **Rollback**, which puts every server and the OHS files back.

## Things you must know before pressing Apply

* **The user needs the right to change the domain.** The monitoring user from 9.6.7 (group
  *Monitors*) can read everything in the window but cannot change the log format. When that is the
  case the window asks for a **WebLogic administrator, for this change only** (a user in the group
  *Administrators*, e.g. `weblogic`). It is sent to the agent for that one call and is **not
  stored** — not in the database, not in the change list, not in the audit log. If you prefer,
  save an administrator as the WebLogic sign-in instead; then nothing is asked.
* **No server is restarted — by design.** Restarting WLS_FORMS ends every user's Forms session.
  After Apply the window lists the servers that WebLogic itself marks as *restart required*. From
  what I know of WebLogic, a **running managed server usually starts writing the new format only
  after its restart**; the Administration Server takes it at once. So plan one restart of
  WLS_FORMS / WLS_REPORTS in a maintenance window (Administration Console → Servers → Control, or
  Fusion Middleware Control), as you do today. Until then APM → Setup keeps showing that server
  without timing.
* **Changes of somebody else are never activated.** If the Change Center holds changes that wait
  for activation, or another administrator holds the lock, Apply stops and says so. Activate or
  undo them in the Administration Console, then press Apply again.
* **A wrong password counts in WebLogic.** A wrong administrator password typed in the window is a
  failed sign-in on your domain, like one typed in the Administration Console (WebLogic locks a
  user after repeated failures).
* **OHS in a WebLogic domain has two copies of its configuration.** Oracle's rule is that the
  master copy (`…/config/fmwconfig/components/OHS/ohs1/`) is copied over the running copy
  (`…/OHS/instances/ohs1/`), and that a later change in **Fusion Middleware Control can overwrite
  a file edited on disk**. GuardLynx therefore writes the same change to both copies. If someone
  later edits `httpd.conf` in Fusion Middleware Control's *Advanced Configuration* from a page
  that was opened before the change, the old text can come back; APM → Setup then shows the OHS
  log without timing again and the button puts it back.
* **OHS on another machine** than the agent: the window says so. Install the agent on that machine
  and use APM → Setup there (Apache / Oracle HTTP Server → Configure now does the same OHS part).

## Also in this release

* **OHS access log is found by itself.** The agent reads the configuration the running `httpd` was
  started with (`-d` / `-f`), understands `${ORACLE_INSTANCE}`, `${COMPONENT_NAME}`,
  `${PRODUCT_HOME}` and follows the file behind `odl_rotatelogs` / `rotatelogs`. Remove the
  `APM_WEB_LOGS=apache:…` line from the agent's `.env` if you added it (it still works, but is no
  longer needed). The same applies to IBM HTTP Server and any Apache started with its own `-f`.
* **Reports job queue without a setting.** When a WebLogic server with *report* in its name runs on
  the machine, the agent asks `http://127.0.0.1:<its port>/reports/rwservlet/showjobs` by itself.
  `APM_REPORTS_URL` is only needed when the default Reports server is not the one you want. The
  servlet still has to allow it (`WEBCOMMAND_ACCESS` in `rwservlet.properties`); the Setup page
  shows the servlet's answer if it refuses.
* The old WebLogic way (config.xml with the Administration Server stopped) is still there for a
  WebLogic that has no sign-in saved.

## What you need to do

1. **Update the server.**

   ```bash
   # bash, on the GuardLynx server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.6.8.zip --yes
   ```

   Windows server (PowerShell, as Administrator): `Expand-Archive ..\guardlynx-server-update-v9.6.8.zip`
   as in `WINDOWS.md`.

2. **Update the agent on the WebLogic machine to 9.6.8** (Administration → Agent updates). Where
   you run your own Windows build, build 9.6.8 the way you built 9.6.6 and upload it there —

   ```powershell
   # PowerShell, as Administrator, on the build machine, in the unzipped guardlynx-agent folder
   Set-ExecutionPolicy -Scope Process Bypass
   .\build-and-install.ps1
   ```

   An agent older than 9.6.8 answers the button with "This agent is older than 9.6.8".

3. Open the WebLogic page of ARYANFOOD → **Set up APM for this domain** → read the list → **Apply
   to the whole domain**. Restart WLS_FORMS / WLS_REPORTS when it suits you.

## New in the API

`POST /apm/configure` takes component `wls_domain` with `service_name` (the WebLogic sign-in) and,
optionally, `admin_user` + `admin_password` for that call; the answer has `components`,
`restart_servers`, `needs_admin`. `POST /apm/configure/changes/{id}/rollback` takes the same two
fields. See `API-REFERENCE.md`.

## What was tested, and what was not

**Run for real**

* **Oracle HTTP Server part, on a real Apache 2.4.58** laid out and started exactly like OHS in a
  domain (`httpd -d …/OHS/instances/ohs1 -f …/httpd.conf`, paths written with `${ORACLE_INSTANCE}` /
  `${COMPONENT_NAME}` / `${PRODUCT_HOME}`, access logs through a rotator, a master copy next to
  the running copy): the agent found both access logs, changed `httpd.conf` and `ssl.conf` in both
  copies, `httpd -t` passed, the graceful reload worked, the next requests were logged with their
  time and the agent read it; Rollback restored all four files and reloaded.
* **WebLogic part against a stand-in for the Administration Server** over real HTTP (basic
  authentication, the documented REST paths): preview, apply for three servers in one edit
  session, a Monitors user refused and an administrator accepted, a wrong password, a held lock,
  pending changes of somebody else, a refused field, servers marked restart-required, rollback.
* Server: the administrator password reaches the agent and is in neither the change list, the
  audit log nor any answer (PostgreSQL 16). Console: the window in a browser test, 1440 and 390 px,
  light and dark.

**Not run here — please treat as untested until you try them**

* **A real WebLogic Server.** There is none in this environment. The REST paths and property names
  follow Oracle's REST reference for 12.2.1.4 / 14.1.1; the stand-in only proves that GuardLynx
  sends what that reference describes. In particular I could not confirm on a real domain
  (a) whether your version accepts the field `cs(X-Request-ID)` — if it refuses it, GuardLynx
  repeats the change without that field and says so; (b) which servers WebLogic marks
  restart-required. **Press the button once and read the preview before Apply; if the preview or
  Apply shows an error, send me the text.**
* **A real Oracle HTTP Server binary** (the test used Apache httpd with OHS's layout; OHS's own
  log field `%E` and its `odl_rotatelogs` were not available), and how Fusion Middleware Control
  treats the edited master copy.
* **Windows** for all of the above: the runs were on Linux. If your WebLogic machine is Windows,
  the OHS part (paths with backslashes, `httpd.exe`) has not been run at all.
* The request id in the OHS log line (the test requests were refused with 403 before the header is
  added; the time was logged).
* A real Reports servlet for the automatic job-queue address.
