# GuardLynx 9.9.0 — Microsoft IIS in APM

9.9.0 needs the new **server** and **agent 9.9.0** on the Windows machine that runs IIS. WAF gateways
stay on 9.6.3. No database change. 9.9.0 contains 9.8.0 (WebLogic start / stop / restart, the queries
of a request, chart click, top 10 slowest, network use per tenancy — see `UPGRADE-v9.8.0.md`).

## What you asked for, and what it does

| You asked | 9.9.0 |
|---|---|
| Include the IIS web server in APM | The agent on a Windows server finds every IIS site by itself, reads each site's log and sends the requests with their time. IIS then appears in APM like nginx and Apache: Overview, Request flow, the request page, Components, the service map, SLOs, top 10 slowest, the chart click. APM → Setup shows each site with what it logs and a **Configure now** button. |

## How it works

* **Nothing to enter.** IIS keeps its sites in
  `C:\Windows\System32\inetsrv\config\applicationHost.config`. The agent reads that file every
  5 minutes: the sites, the folder each one logs to (also when you moved the logs to another drive)
  and the fields it logs.
* **One log per site.** A site writes `…\LogFiles\W3SVC<id>\u_ex<date>.log` and starts a new file
  every day (or hour, or by size). The agent follows the newest file of the folder and moves to the
  next one by itself; the new file is read from its first line, so nothing is lost at midnight. In
  APM the log is named by its folder, and the **site** is the IIS site name (Default Web Site, …).
* **The time comes from IIS's own field `time-taken`** (milliseconds). IIS logs it by default, so a
  site whose logging was never changed needs no setup at all.
* **Requests appear up to a minute late.** IIS collects log lines in memory and writes them to the
  file about once a minute. That is IIS, not the agent.
* **Web server and application are one number.** An ASP.NET application runs inside IIS's worker
  process (`w3wp.exe`), and IIS logs one time for both. On the request page the time is on the
  **Web server** hop; the App server hop says that it is not a separate step. Database time is
  attributed as for any other web server, when a database of that application is monitored.
* **Central logging** (one log for all sites, W3C) is read too; the site then comes from each line.
  **Central binary logging**, the **IIS** and **NCSA** formats and a site with **logging switched
  off** cannot give a request time: APM → Setup shows that site in red with the sentence saying what
  to change.

## Setup when a site does not log the time

APM → **Setup** → the IIS site → **Configure now** (or *Configure another server* → Microsoft IIS).

The window first shows every site with what it logs now and the exact change — nothing is written.
**Apply** then:

1. makes an IIS restore point (`appcmd add backup guardlynx-apm-<time>`);
2. sets, with IIS's own `appcmd.exe`, the **W3C** format and the fields that are missing —
   `Date, Time, ClientIP, Method, UriStem, UriQuery, HttpStatus, TimeTaken, BytesSent, UserAgent, Host`.
   **Only missing fields are added; nothing a site logs today is removed.** A site that takes its
   logging from the server's defaults is changed there, so every site that inherits gets the fields;
3. reads the configuration back and shows whether every changed site now logs the time.

Things you must know:

* **No iisreset, no site restart.** IIS applies a logging change at once; requests in progress are
  not affected.
* **A refused step puts back what was already changed.** The earlier values are kept on the agent;
  the change is in APM → Setup → **Configuration changes** with **Rollback**.
* **The box "also log the X-Request-ID header" is off by default.** It adds the header as an IIS
  custom field so an IIS request can be joined to the same request at the GuardLynx WAF gateway. It
  needs IIS 8.5 (Windows Server 2012 R2) or newer, and **IIS then names the log files
  `u_ex<date>_x.log`**. If another tool reads your IIS logs by file name, leave it unticked. On an
  older IIS the box is refused by IIS; the time is still set up and the result says so.
* **The agent service needs the right to change IIS** (Local System, the default of the installer,
  has it). Without it the restore point fails and nothing is changed.
* A site that changes from the IIS / NCSA format to W3C starts a new log file next to its old ones.
* No **Kill** button on an IIS request: ending `w3wp.exe` would end every request of its application
  pool. Recycle the pool in IIS Manager when it is needed.

Prefer to do it by hand? APM → Setup → Reference → **Microsoft IIS** has the IIS Manager steps and
the `appcmd` lines (prompt: **cmd, as Administrator**).

## What you need to do

1. **Update the server.**

   ```bash
   # bash, on the GuardLynx server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.9.0.zip --yes
   ```

   Windows server (PowerShell, as Administrator): `Expand-Archive ..\guardlynx-server-update-v9.9.0.zip`
   as in `WINDOWS.md`.

2. **Install or update the agent on the IIS machine to 9.9.0.**

   ```powershell
   # PowerShell, as Administrator, on the IIS server, in the unzipped guardlynx-agent-9.9.0-windows folder
   Set-ExecutionPolicy -Scope Process Bypass
   .\build-and-install.ps1
   ```

3. Wait about five minutes, open the site once in a browser, then look at APM → **Setup**: one
   *Microsoft IIS · <agent> · <site>* card per site. Green or amber = requests are timed (amber only
   means the request id is not logged). Red = read the sentence on the card, or press **Configure now**.

4. To see in the agent's log what it found:

   ```powershell
   # PowerShell, on the IIS server
   Select-String -Path C:\sentinel-agent\logs\agent.log -Pattern "tailing iis log" | Select-Object -Last 10
   ```

## New in the API

* `POST /apm/configure` takes component `iis`, with `sites` (a list of site names; absent = all) and
  `request_id` (true = also log the X-Request-ID header). The answer lists each site under
  `components` (`ok`, `format`, `enabled`, `fields`, `folder`, `request_id`).
* Requests, rollups and log sources carry `server: "iis"`; `GET /apm/setup` has the IIS guide under
  `reference` and one component per IIS site.

See `API-REFERENCE.md`.

## What was tested, and what was not

**Run here**

* Agent: reading `applicationHost.config` samples (site folders, moved log directory, inherited and
  own field lists, IIS / NCSA format, logging off, central W3C and central binary logging); parsing
  W3C lines (time in milliseconds, UTC time, user agent, custom fields, a field list that changes in
  the middle of a file); moving from one day's file to the next without losing or repeating a line;
  a site whose folder has no file yet; and **the real collector loop end to end** — site found, lines
  appended to its log, rollup, slow sample and log status shipped with server = iis.
* Agent, setup: preview, apply, a second apply (nothing to change), rollback, only some sites, the
  request-id field, an IIS that refuses custom fields, a refused step putting back what was changed,
  no rights, no appcmd — against a **stand-in for appcmd.exe** that changes the sample file.
* Server (PostgreSQL 16): IIS requests through ingest, Overview, Components, Request flow with the
  hops, the request page, Setup with the IIS component and guide, Configure / Rollback with `sites`
  and `request_id` reaching the agent call. Console: the setup window in a browser test.

**Not run here — please treat as untested until you try them**

* **A real IIS.** This environment is Linux; there is no IIS and no Windows. Not confirmed on a real
  server: the exact `appcmd` spelling for the custom field and for a site name with unusual
  characters; that your IIS version writes the `#Fields` line the way the samples do; the file names
  for hourly / size-based rollover (the agent takes the newest `*.log` of the folder, whatever its
  name); and reading the log folder with the rights of the agent service.
  **Press Configure now once and read the preview before Apply. If the preview, Apply or a site card
  shows an error, send me the text.**
* **Windows paths in the agent** for this feature were exercised with Windows-style strings on Linux,
  not on a Windows file system.
* IIS error logging (`HTTPERR`) and Failed Request Tracing are **not** read in this release: the
  evidence under a slow or failed IIS request is its access-log line only.
* FTP-only sites of IIS are left out (they serve no HTTP request); this was checked with a sample
  configuration only.
