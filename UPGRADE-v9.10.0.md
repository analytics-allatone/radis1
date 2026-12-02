# GuardLynx 9.10.0 — the SQL of a request, a trace on one time axis, and what to do about slowness

9.10.0 needs the new **server** and **agent 9.10.0** on the machine whose agent monitors the Oracle
database (ARYANFOOD) and on the WebLogic / Forms machine (the same one for you). WAF gateways stay on
9.6.3. One new table is added (`apm_db_session_sql`); nothing existing is changed. 9.10.0 contains
9.9.0 (IIS) and 9.8.0.

## What you asked for, and what it does

| You asked | 9.10.0 |
|---|---|
| On a click on the web server / database we cannot get the SQL that is linked to the request | The agent now records **which statement each database session executed, and at which second**. The request page shows **SQL of the session that served this request** — on the Database page in full, and a short list on the Web server and App server pages. |
| The list showed statements that are not the application's (the tablespace query, `dbms_auto_report` …) | Those are GuardLynx's own monitoring query and Oracle's internal jobs. They are now **left out** of a request's queries (the page says how many were left out). |
| End-to-end trace: a waterfall from the browser through the web server down to the SQL | The request page has a **Trace** card: every hop as a bar on one time axis, and under the database the statements of the session at the second they ran. A click on a row opens that hop. |
| Expected solutions based on the slowness | The request page opens with **What made it slow, and what to do**: findings from this request's own numbers, each with the reason and the steps. |

## How a request is tied to its SQL — and how sure it is

A database does not know which web request a statement belongs to. What it does know is which
**session** ran it. So GuardLynx ties the request to a session, and says on the page how:

| Badge on the page | How the session was found | How sure |
|---|---|---|
| **this request's own session (same ECID)** | WebLogic writes the request's ECID in its access log; the database session carried the same ECID. | The request's own SQL. |
| **the Forms session of this client** | The request's client address → the Forms runtime (`frmweb`) started for that client → the database session of that process. | The SQL of that user's Forms session in the seconds the request ran. |
| **matched by time only** | No session could be singled out: the statements that application sessions ran in the request's seconds, **each session shown separately**. | May include other users' statements of the same seconds. The page says so. |
| **nothing recorded** | — | The page gives the reason (grant missing, agent too old, or nothing ran). |

Two things about your installation, so the result does not surprise you:

* **Your request in the picture came from `0:0:0:0:0:0:0:1`.** That is the machine itself: Oracle HTTP
  Server passes the request to WLS_FORMS, and WebLogic logs the proxy as the client. With that
  address the request cannot be tied to one user's Forms session, so you will see **matched by time
  only** (Forms sessions, one block per session). To get **the Forms session of this client**,
  WebLogic must log the real client: Administration Console → the server (or the domain) →
  Configuration → General → Advanced → tick **WebLogic Plug-In Enabled**, then restart the server.
  It then takes the client address from the header Oracle HTTP Server sends.
* **A statement's time inside one request is not known.** Oracle keeps a statement's totals over all
  executions, not per execution per session. The page shows the statement's **mean time** and says
  that it is the mean. Exact per-statement time for one request needs SQL trace or an application
  agent; GuardLynx does neither.

### What the agent reads

Oracle only, every 20 seconds: `V$OPEN_CURSOR` joined to `V$SESSION` — the cursors each user session
holds and when each was last active. No Diagnostics Pack view (`V$ACTIVE_SESSION_HISTORY`) is read,
so no extra Oracle licence is involved. Literals in the SQL are masked at the agent, as before.

**Grant.** The monitoring user needs to read `V$OPEN_CURSOR`. `SELECT_CATALOG_ROLE` (the grant in
APM → Setup → Oracle) already includes it. If it is missing, the Database page of a request shows
the exact line:

```sql
-- SQL*Plus, as a DBA, on the database ALLATONE
GRANT SELECT ON V_$OPEN_CURSOR TO <your monitoring user>;
```

PostgreSQL, MySQL and MongoDB are not read per session in this release; for them the request page
keeps the list of the minute (now without the database's own statements).

## Trace

Request flow → a request. Under the circles:

* **Trace** — Network, WAF gateway, Web server, App server, Database as bars from the request's
  first to its last millisecond. A hop without a measured time says *not timed*.
* Under them, one line per statement of the session: the statement, the second it ran, the session
  and the form (module). Its bar starts at that second and is as long as the statement's mean time
  (marked ≈).
* The database's clock for "last active" has one-second steps, so a statement's place on the axis
  is right to the second, not to the millisecond.

Hop times are the measured ones, as before. GuardLynx does not invent spans: there is no method-level
timing of the application's code (that needs an application agent such as OpenTelemetry).

## What made it slow, and what to do

The card reads the request's own numbers and lists what they point to, most likely first. Examples:

* most of the time is database time → the slowest linked statement, *Show execution plan*, index /
  statistics, a statement called in a loop;
* a session of the request waited for a lock → who blocked it and what to do;
* the time is on the App server hop of a `/forms/lservlet` request → the time is the form's own work
  in its runtime (triggers, PL/SQL, its SQL), with the slowest statement of the Forms session;
* heap nearly full, stuck or hogging threads, requests waiting for a JDBC connection;
* a failed request (5xx) and every known error code in its log lines (the catalogue of 9.8.0);
* a request that was not slow (under 500 ms) is said to be not slow, instead of being explained.

It is a first reading from the measurements, not a diagnosis; every finding names the number it
rests on.

Also changed: the line `BEA-002959 Self-tuning thread pool contains …` that your picture shows under
"2 GC / thread-pool warning(s)" is an **informational** message of WebLogic, not a cause. The advice
card does not treat it as one.

## What you need to do

1. **Update the server.**

   ```bash
   # bash, on the GuardLynx server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.10.0.zip --yes
   ```

2. **Update the agent on ARYANFOOD to 9.10.0.**

   ```powershell
   # PowerShell, as Administrator, on ARYANFOOD, in the unzipped guardlynx-agent-9.10.0-windows folder
   Set-ExecutionPolicy -Scope Process Bypass
   .\build-and-install.ps1
   ```

3. Use a form for a minute, then open a **new** slow request (Request flow → Order → Slowest first).
   Requests from before the update have no session statements.

4. To see that the agent sends them:

   ```powershell
   # PowerShell, on ARYANFOOD
   Select-String -Path C:\sentinel-agent\logs\agent.log -Pattern "session sql" | Select-Object -Last 5
   ```

   No line is the good case (errors only are logged). If the Database page says *No per-session
   statements have been received*, send me that sentence and the result of this command.

## New in the API

`GET /apm/request` → `db.session_sql` {match, note, sessions[…statements]}, `db.statements_internal`,
`trace` {total_ms, spans, sql, sql_match, note}, `advice` [{area, title, why, do}]. Agents send
`apm_db` events of kind `session_sql`. See `API-REFERENCE.md`.

## What was tested, and what was not

**Run here**

* Agent: the per-session query against a **stand-in database cursor** — rows of application sessions
  kept, SYS / the monitor's own user left out, literals masked, an older database without the ECID
  column, a missing grant reported once with the GRANT line, each execution shipped once across looks;
  the schema of each statement and the marking of internal ones; the client address from a Forms
  runtime's command line.
* Server (PostgreSQL 16): storing the rows; a request tied by ECID, by the Forms runtime of its
  client, by time only (seen from the proxy), and nothing recorded with the reason; internal
  statements left out and counted; the trace and the advice for Forms, database-heavy, locked,
  failed, fast and untimed requests.
* Console: the three new parts in a browser test; the pages at 1440 and 390 px, light and dark.

**Not run here — please treat as untested until you try them**

* **A real Oracle database.** There is none here. Not confirmed on ALLATONE: that `V$OPEN_CURSOR`
  keeps a Forms session's cursors long enough to be seen at a 20-second look (Forms normally keeps
  its cursors open; a cursor closed and aged out within 20 seconds is missed); the cost of the query
  on a database with very many open cursors (it reads at most 3,000 rows per look); and the exact
  form of `V$SESSION.PROCESS` for `frmweb.exe` on Windows (the agent takes the part before `:` as
  the process id).
* **Whether Forms passes the ECID to its database session.** I could not verify it; if it does not,
  Forms requests use the client link or the time link, never the ECID link. JDBC applications on
  WebLogic usually do pass it.
* **The Forms runtime's command line.** The client address is taken from `webfile=HTTP-…,<address>`,
  the form I know from Forms 11g / 12c. If your `frmweb.exe` is started differently, the client link
  will not be found and the page falls back to time. Send me the output of this, and I will adapt it:

  ```powershell
  # PowerShell, as Administrator, on ARYANFOOD
  Get-CimInstance Win32_Process -Filter "name='frmweb.exe'" | Select-Object -First 3 ProcessId, CommandLine | Format-List
  ```

* The advice texts are written from how these components behave in general, not from slow requests
  reproduced on your system.
