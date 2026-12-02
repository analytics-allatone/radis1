# GuardLynx 9.7.0 — WebLogic requests in APM, a WebLogic dashboard, wildcards in backup paths

9.7.0 needs the new **server** and **agent 9.7.0** on the WebLogic machine (and on any machine
whose backup paths use wildcards). WAF gateways stay on 9.6.3. No database change. 9.7.0 contains
9.6.9.

## What you reported, and what 9.7.0 does

| You reported | Cause | 9.7.0 |
|---|---|---|
| 1. The WebLogic configuration works now | — | Nothing to do. |
| 2. After the configuration there is still no time value and no request (APM → Request flow, agent ARYANFOOD: 0 requests) | **A gap in the product, not in your setup.** Up to 9.6.9 GuardLynx counted requests only from a web server's log (nginx, Apache, Oracle HTTP Server). WebLogic's own access log was read only to explain a slow request that a web server had already reported — so a machine where the requests are in WebLogic's log showed nothing, whatever the log format was. | The agent now reads the HTTP access log of **every WebLogic server** (AdminServer, WLS_FORMS, WLS_REPORTS, …) as requests: count, time, status, path, per server. They appear in APM → Overview and Request flow and on the new WebLogic dashboard. |
| 3. No database statistics | Two different things, see "Database" below. | The JDBC data sources of WebLogic are on the new dashboard. Statement statistics of the database itself need the database connected. |
| At WebLogic level there must be a separate dashboard for WebLogic / requests / logs / other errors | — | APM → new tab **WebLogic**. |
| Backup: the directory `C:\D_Drive\Projects\gateway\*` cannot be given | The agent looked for a folder literally named `*` and found none ("none of the paths exists on this machine"). | Backup paths may hold wildcards. `C:\D_Drive\Projects\gateway\*` backs up everything in that folder. |

## The WebLogic dashboard (APM → WebLogic)

One page per agent that runs WebLogic; the box **WebLogic on** switches between them.

| Part | What it shows | Where it comes from |
|---|---|---|
| **Server health** | State, version, JVM heap, threads with *hogging* and *stuck*, queue length, deployments ok; heap / threads / JDBC waiting over time; findings (stuck threads, leaked connections …) | The WebLogic sign-in (Connect WebLogic). It reads the server it is connected to — normally the AdminServer. |
| **Requests** | Requests, average, 95th percentile, slowest, failed (5xx); the same **per server**; the paths that took most time; the slow (over 1 s) and failed requests with client and time | WebLogic's `servers/<name>/logs/access.log` on the agent's machine |
| **JDBC data sources** | In use, free, pool size, waiting now, most waiting, leaked, failed reserve — per data source | The WebLogic sign-in |
| **Deployments** | Each application: health, state, open sessions | The WebLogic sign-in |
| **Logs and errors** | Each access log: *request time read* / *no request time* / *cannot be read*, with what to do. The **Error, Critical and STUCK-thread lines** of the WebLogic server logs, counted per message code (BEA-…); press a line to read it in full | The agent, from `servers/<name>/logs/<name>.log` |

**Set up APM for this domain** and the link to the component page are at the top. Every part that
is empty says why in words.

### Why you may still see "no request time" on a server

The dashboard's *Access logs* table tells you per server. If a server shows **no request time —
format common**, that server has not taken the new log format: WebLogic reads the access-log
format when a server **starts**. Restart that server (Administration Console → Servers → Control).
Until then its requests are counted and listed, without a time. This is the restart I described
in 9.6.8; GuardLynx still does not restart servers by itself.

WebLogic writes its access log in blocks, so on a quiet server a request can appear up to a
minute late.

### One request is not counted twice

Where Oracle HTTP Server (or nginx / Apache) on the **same agent** logs the same requests that
WebLogic logs behind it, the APM totals (Overview, SLOs) count the web server's entries only, and
the WebLogic dashboard shows WebLogic's side. Where WebLogic is the agent's only source — your
case today — its requests are the totals. Limits: in **Request flow** both entries of such a
request are listed (the *Web server* column says which); and if OHS runs on **another machine**
than WebLogic, both machines' requests are added in an "all agents" total.

## Database

* **Connections from WebLogic to the database** (pool in use, waiting, leaked) are in **JDBC data
  sources** on the dashboard — nothing to set up beyond the WebLogic sign-in. Only the data
  sources of the server the sign-in reads are listed; data sources that exist only on WLS_FORMS /
  WLS_REPORTS are not, when the sign-in points at the AdminServer.
* **Statement statistics of the Oracle database** (slow SQL, sessions, locks) come from the
  database, not from WebLogic. They need the database connected: the Oracle component page of the
  agent that can reach it → **Connect Oracle** (host, service name, a monitoring user), then APM →
  Setup → the Oracle entry → Configure now for the grants. If you did that and it is still empty,
  send me a screenshot of APM → Setup for that agent — it shows which step is missing.

## Backup paths

Backups → Policies → an application policy → **Paths**:

| You write | Backed up |
|---|---|
| `C:\D_Drive\Projects\gateway` | the folder with everything in it (as before) |
| `C:\D_Drive\Projects\gateway\*` | the same — everything in the folder, hidden files included |
| `D:\apps\*\conf` | the `conf` folder of every folder under `D:\apps` |
| `D:\deploy\*.war` | every `.war` file in `D:\deploy` |
| `C:/D_Drive/Projects/gateway` | forward slashes are accepted for a Windows agent |

A pattern that matches nothing is skipped with a warning in the job log; the backup fails only
when no path at all exists. Exclude patterns work as before. The agent on that machine must be
9.7.0 — an older agent still treats `*` as a folder name.

If the console refused the path when you **saved** the policy (a red message under the form), that
is something else — send me that message.

## What you need to do

1. **Update the server.**

   ```bash
   # bash, on the GuardLynx server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.7.0.zip --yes
   ```

   Windows server (PowerShell, as Administrator): `Expand-Archive ..\guardlynx-server-update-v9.7.0.zip`
   as in `WINDOWS.md`.

2. **Update the agent on ARYANFOOD to 9.7.0** — build `guardlynx-agent-9.7.0-windows.zip` and
   install it the way you did for 9.6.9.

3. Open **APM → WebLogic**. Look at *Logs and errors → Access logs*: restart the servers that
   show *no request time*.

## New in the API

`GET /apm/weblogic` (hours, agent). Rollups and samples of WebLogic have `server` = `weblogic`
and `site` = the WebLogic server name. See `API-REFERENCE.md`.

## What was tested, and what was not

**Run for real**

* Agent: access logs in WebLogic's extended format and in the common format, written while the
  collector tails them — requests, time, status, per server; a server that switches format while
  running; local-time and GMT logs; error and STUCK lines of a server log; backup paths with
  wildcards (folder contents incl. hidden files, `*\conf`, `*.war`, nothing matching).
* Server on PostgreSQL 16: ingest, the dashboard's numbers, the once-only counting, and every
  other APM page with WebLogic data present.
* Console: the dashboard in a browser at 1440 and 390 px, light and dark, with sample data
  (the screenshot is sample data, not your server).

**Not run here — please treat as untested until you try them**

* **A real WebLogic server**: the log lines used are written in the format WebLogic documents,
  not taken from a live server. If the dashboard shows requests but wrong times or paths, send me
  five lines of `servers\WLS_FORMS\logs\access.log` including the `#Fields` line.
* **Windows**: finding the domain folder from the running WebLogic process and reading its logs
  was run on Linux only. If *Access logs* stays empty on ARYANFOOD with agent 9.7.0, tell me the
  domain folder (e.g. `C:\Oracle\Middleware\user_projects\domains\...`).
* A backup of a real Windows folder with a wildcard path.
