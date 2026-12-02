# GuardLynx 9.8.0 — WebLogic start / stop / restart with error drill-down, the queries of a request, chart click, top 10 slowest, network use per tenancy

9.8.0 needs the new **server** and, for the WebLogic buttons, **agent 9.8.0** on the WebLogic machine.
WAF gateways stay on 9.6.3. No database change. 9.8.0 contains 9.7.4.

## What you asked for, and what it does

| You asked | 9.8.0 |
|---|---|
| Start / stop / restart a server with its status from WebLogic | APM → **WebLogic** → new section **Servers**: every server of the domain with its state now (RUNNING, SHUTDOWN, STARTING …), health, machine and port, and the buttons **Start**, **Stop**, **Restart**, **Force stop**. |
| If an error is faced, drill down to the exact error and the expected solution | A failed action shows its steps, the **exact error** (the innermost `Caused by` / WebLogic's task error), **why** it happens and **what usually solves it**, and the error lines the agent read in the server's own output. The same explanation opens under every error line in **Logs and errors**. |
| Clicking Database on a request does not show the queries of that request | The Database page of a request now has **Queries that ran with this request**: the statements the database executed in the collection interval that contains the request, each with calls, mean and total time, **Show execution plan** and **Kill the sessions**. |
| In the graph, requests must be filtered by a click on the graph | Click a point of **Latency by tier** (APM → Overview) or a bar of **Requests over time** (APM → WebLogic): Request flow opens with only the requests of that time. A chip shows the time range, with **Show the whole period**. |
| Top 10 slowest requests | APM → Overview: **Top 10 slowest requests**; APM → WebLogic: **Top 10 slowest requests** per agent; Request flow: Order → **Slowest first** / **Top 10 slowest**. A row opens the request. |
| Total bandwidth / network use by tenancy, ingress and egress, in Cloud monitoring | Cloud monitoring → new tab **Network use**: received and sent bytes per account / tenancy, average and peak rate, **Internet in / Internet out**, load balancers, the chart over time and the instances that moved most. |

I read "top 10 lowest request" as the **10 slowest** requests. If you meant the 10 fastest, tell me.

## 1. WebLogic servers: Start, Stop, Restart

APM → **WebLogic** → **Servers**.

* The list is asked from the Administration Server at that moment (through the agent, with the WebLogic
  sign-in you saved with *Connect WebLogic*), and again every 30 seconds — every 4 seconds while a
  server is changing state.
* A press opens a question **in the page** ("Restart WLS_FORMS?") with what it means for the users.
  Nothing is sent before **Restart WLS_FORMS now**; **Cancel** closes it.
* **Stop** is WebLogic's graceful shutdown: the domain's own settings decide how long it waits for
  open sessions. If the server has not stopped after 5 minutes the action fails and says so —
  **Force stop** then ends it at once.
* **Restart** = stop, wait for SHUTDOWN, start, wait for RUNNING (up to 15 minutes). Each step is
  listed with its time under **Actions**.
* **The WebLogic user needs the right to do it.** A user in the group *Monitors* can read the list
  but not start or stop. The first action then fails with "HTTP 403" and the next question shows two
  fields: **a WebLogic user in the group Operators or Administrators, for this action only**. It is
  sent to the agent for that action, kept in memory until the action has finished, and **not
  stored** — not in the database, not in the audit log, not in any answer.
* Only an **administrator of GuardLynx** sees the buttons. Every action is in the audit log
  (`apm.weblogic.start` / `stop` / `force_stop` / `restart`) with the server, who pressed and the outcome.

Things you must know:

* **Start needs Node Manager.** WebLogic starts a managed server through Node Manager on that
  server's machine — the same as the Start button of the Administration Console. If Node Manager is
  not running, or the server is not assigned to a machine, the start fails and the explanation says
  so. A server without a machine shows that under its Start button.
* **The Administration Server itself has no buttons.** These actions go through it: it cannot stop
  itself and be started again this way. Stop and start it on its machine, as today.
* **Restarting WLS_FORMS ends every open Forms session.** GuardLynx still never starts or stops a
  server by itself — only when someone presses the button and confirms.
* The list of actions is kept by the agent in memory; it is empty again after the agent restarts.

### The drill-down of an error

When an action fails, its box under **Actions** shows, in this order:

1. what GuardLynx saw ("WLS_REPORTS did not reach RUNNING (it is FAILED_NOT_RESTARTABLE)");
2. **Exact error** — the innermost `Caused by:` or `Reason:` found in WebLogic's answer and in the
   server's output;
3. for every known code in it: **why** and **what usually solves it**, as numbered steps;
4. **The error lines the agent read** — from `<domain>\servers\<server>\logs\<server>.out`,
   `<server>.log` and `<domain>\nodemanager\nodemanager.log`, only lines written since the action began.

The catalogue knows the usual WebLogic start-up and runtime errors (BEA-090402 boot identity,
BEA-141281 file lock, port in use, BEA-000337 stuck thread, BEA-001129 data source, out of memory …),
the Oracle database errors a data source meets (ORA-01017, ORA-28000, ORA-28001, ORA-12541,
ORA-12514, ORA-12170, ORA-00020, tablespace full …), Forms (FRM-93652, FRM-92101, FRM-92102,
FRM-40735), Reports (REP-51002, REP-52266) and Node Manager problems. An error that is not in the
catalogue still shows its exact text, and says that it is not in the catalogue.

The same explanation opens when you click a line under **Logs and errors**.

## 2. The queries of a request

Request flow → a request → **Database**.

* **Queries that ran with this request** lists the statements with calls, mean and total time.
* Read the sentence above the table. A database counts **per statement, not per request**, and the
  agent collects those counts once per interval (about a minute). So the list is *everything the
  database executed in the interval that contains the request* — on a busy server that includes
  statements of other requests in the same minute. It cannot be narrower than that with what Oracle
  reports; I do not want to show it as more exact than it is.
* When the interval of the request is not stored yet (a request of the last minute) the nearest
  collection is shown and the sentence says "nearest collection, N s after the request".
* When nothing is stored within 15 minutes the page says so and points to APM → Setup for the
  database, instead of showing an empty space as before.
* **Caught while running** (below it) are sessions seen in the middle of a statement during the
  request. Running sessions are looked at every few seconds, so a request with 2 ms in the database
  — like the one in your picture — is normally not caught there; the first table is where its
  queries are.

For ARYANFOOD this needs the Oracle database ALLATONE to send statement statistics (DB health →
*Connect Oracle*). If the table stays empty, send me the sentence shown above it.

## 3. A click on a chart filters the requests

* APM → Overview → **Latency by tier**: click a point. Below the chart there is also a small list
  **pick the time** that does the same (for keyboard and touch).
* APM → WebLogic → **Requests over time**: click a bar.

Request flow opens with the chip "Showing the requests of 19 Nov, 12:40 - 12:45". The list then holds
completed requests only (a running one has no place in a past time range). **Show the whole period**
removes the filter. The link in the address bar keeps the range, so it can be sent to someone.

Slow and failed requests are always stored; of the fast ones the agent keeps a sample. A quiet time
range can therefore show fewer rows than the bar counted — the page says so when it is empty.

## 4. Network use per tenancy

Cloud monitoring → **Network use**. Range 24 hours / 7 days / 30 days, all accounts or one.

| Column | What it is |
|---|---|
| Received / Sent | Bytes through the network interfaces of **all instances** of the account, from the provider's own metrics (the 5-minute points GuardLynx already stores). |
| Average rate / Peak rate | bit/s over the range; the peak is the busiest bucket (1 hour, 6 hours or 1 day wide) with its time. |
| Internet in / Internet out | The external part — see below. |
| Load balancers | Bytes through the account's load balancers, where the provider reports them. |
| Details | The five instances that moved most; a name opens the instance. |

**Internet in / out is only shown where it can be told apart.** An interface counter also counts
traffic between your own machines. So:

* an account with **flow logs** collected: Internet in = accepted flows from a public to a private
  address, Internet out = private to public;
* **Linode**: the provider reports the public IPv4 traffic itself, so its numbers are used directly;
* any other account without flow logs shows **not known** (hover for the reason) rather than a
  guess. Switch on flow logs for that account to fill it.

## What you need to do

1. **Update the server.**

   ```bash
   # bash, on the GuardLynx server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.8.0.zip --yes
   ```

   Windows server (PowerShell, as Administrator): `Expand-Archive ..\guardlynx-server-update-v9.8.0.zip`
   as in `WINDOWS.md`.

2. **Update the agent on ARYANFOOD to 9.8.0** — build it the way you built 9.7.4 and install it:

   ```powershell
   # PowerShell, as Administrator, on ARYANFOOD, in the unzipped guardlynx-agent-9.8.0-windows folder
   Set-ExecutionPolicy -Scope Process Bypass
   .\build-and-install.ps1
   ```

   With an older agent the **Servers** section says "agent … did not answer. Is it online, and is it
   9.8.0 or newer?". Everything else in this release works with the agent you have.

3. APM → WebLogic → **Servers**: check the list matches the Administration Console. Try **Restart**
   first on a server nobody uses (WLS_REPORTS outside office hours), not on WLS_FORMS.

## New in the API

* `GET /apm/weblogic/servers?agent=&service_name=` — servers with state, health, `can`, and `jobs`
  with steps and `diagnosis`.
* `POST /apm/weblogic/control` `{agent_name, server, action: start | stop | force_stop | restart,
  service_name?, admin_user?, admin_password?}` — admin only, audited.
* `POST /apm/weblogic/explain` `{text}` — the exact error and the explanations for any error text.
* `GET /apm/requests` takes `from` and `to` (ISO times); `order=slowest&limit=10` is the top 10.
* `GET /apm/request` → `db.statements` are the request's interval, with `statements_match`
  (`covering` | `nearest` | `none`), `statements_note`, `collected_at`.
* `GET /apm/weblogic` → `requests.slowest`; every error line has `diagnosis`.
* `GET /cloudmon/network?range=24h|7d|30d&account=`.

See `API-REFERENCE.md`.

## What was tested, and what was not

**Run here**

* Agent: start, stop, force stop and restart against a **stand-in for the Administration Server**
  (the REST paths and answers of Oracle's reference): the order of the calls, waiting for each
  state, a start that fails with WebLogic's task error, a graceful stop that hangs on sessions, a
  Monitors user refused and a typed administrator used and not reported, the Administration Server
  refused, a busy server refused, and reading the error lines from real files written by the action.
* Server (PostgreSQL 16): the control and status routes with the administrator password reaching the
  agent call and being in neither the answer nor the audit log; the error catalogue; the statements
  of a request's interval, the nearest-collection case; the time-range filter; the slowest lists;
  network use per account with flow logs, Linode and an account without data.
* Console: every new screen in a browser test; the pages at 1440 and 390 px, light and dark.

**Not run here — please treat as untested until you try them**

* **A real WebLogic Server.** There is none in this environment. In particular I could not confirm on
  a real domain: the exact wording of a failed start in WebLogic's task (the agent reads `taskError`
  or `error`, and the server's output as well); how your domain's graceful-shutdown settings behave
  for WLS_FORMS with open sessions; and that your Node Manager accepts the start. **Use Restart first
  on WLS_REPORTS in a quiet moment. If an action fails with something the page does not explain,
  send me the "Exact error" text and the lines below it.**
* **Windows paths for the error lines** (`C:\Oracle\…\servers\WLS_FORMS\logs\WLS_FORMS.out`): the
  reading was run on Linux files. If "The error lines the agent read" stays empty after a failure on
  ARYANFOOD, tell me.
* **The error catalogue is written from the published meaning of the codes**, not from failures
  reproduced here. Treat "what usually solves it" as the first thing to check, not as a certain cure.
* **A real Oracle database** for the queries of a request: the selection was tested with stored
  statement rows, not with a live ALLATONE.
* **Live cloud accounts** for Network use: the sums were tested with stored metric and flow rows. The
  per-provider meaning of a stored point (bytes per 5-minute period) is what the collector has
  written since 9.2; I did not compare a total with a provider's own console here. Compare one
  account's 24-hour total with the OCI console once and tell me if it differs.
