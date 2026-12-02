# GuardLynx 9.11.0 — WebLogic operations: OHS buttons, acknowledgement, thread dumps, statement drill-down, alerts and daily report; Linode load balancer address

9.11.0 needs the new **server** and **agent 9.11.0** on the WebLogic machine (ARYANFOOD). WAF gateways
stay on 9.6.3. No database change. 9.11.0 contains 9.10.0, 9.9.0 and 9.8.0.

## What you asked for, and what it does

| You asked | 9.11.0 |
|---|---|
| A start / stop button for OHS as well | APM → WebLogic → **Servers** now lists the domain's Oracle HTTP Server (ohs1 …) under the WebLogic servers, with **Start**, **Stop** and **Restart** and its state. |
| A click on start / stop must ask for an acknowledgement | Stop, Force stop and Restart show a tick box — *"I understand that the users of WLS_FORMS are disconnected, and I want to restart it now."* The button stays off until it is ticked. The server refuses the call without it, and the audit log records that it was acknowledged. |
| Drill down from the trace to the SQL: execution plan, total executions, elapsed time per execution, session, kill | Click a statement in the **Trace** (or **Details** on the Database page). A panel opens with executions, total elapsed, **time per execution**, rows, buffer gets, disk reads, the sessions running it now, every session that ran it, **Show execution plan** and **Kill the sessions running this statement now**. |
| Drill down to the module / program / code that causes the time | The Trace has **Where the database time comes from**: per module and program the sessions, statements, the sum of their times and the slowest statement. For Oracle Forms the module is the form (STOCK_PRINT, MARKTING_MAST …). The statement panel shows which modules run a statement. See the limit below. |
| A stuck thread → an option to take a thread dump and drill down to the lines that cause it | **Thread dump** button on every running server. The dump is read for you: each stuck thread with **the line of the application it waits in**, what it waits for (database, another system, a lock, a file), which thread holds a lock others wait for, and where the working threads are — each with what to do. *Show the raw dump* gives the text. |
| An error must have an option to send | **Send this error to someone** under every explained error (a failed start / stop, a log line) and **Send this summary** under a thread dump: choose the sender account and the recipient, edit the text, Send. |
| WebLogic-level daily report and alerts on errors / stuck threads and other best practices | APM → WebLogic → **Alerts and daily report**: six alert rules (below) with their thresholds, and **Schedule a report** — a PDF by email every day, week or month. |
| WAF: the Linode load balancer IP is not shown the way the OCI one is | The HA group card now shows *Linode NodeBalancer **<address>** · name · ports — Point your hostnames at <address>*. |

Also fixed, from your picture: a request whose web-server line says **0 ms** was explained as "This
request has no time — its access log does not record the request time". That was wrong: the time *was*
logged, as zero. The page now says that this hop measured under a millisecond and that for a request
passed on to WebLogic the time is on the WebLogic line.

## 1. Oracle HTTP Server and the acknowledgement

* OHS is started and stopped through the Administration Server and Node Manager, the same way the
  WebLogic servers are. It has no *Force stop* (WebLogic offers none for a system component).
* **Stopping OHS takes every site behind it offline** until it is started again; the tick box says so.
* **Start** asks to confirm but has no tick box — starting disconnects nobody.
* The WebLogic user needs the group *Operators* or *Administrators*, as for the servers; a one-time
  user can be typed for the action and is not stored.

## 2. The statement panel

Opened from a statement in the Trace, or **Details** in *SQL of the session that served this request*.

| Shown | Where it comes from |
|---|---|
| Executions, total elapsed, **per execution**, worst interval, rows, buffer gets, disk reads | The database's own counters (Oracle `V$SQLSTATS`), summed over the period you choose: 1 hour, 24 hours, 7 days. |
| Running it now | Sessions seen executing it in the last 90 seconds, with wait event and blocker. |
| Which program and module run it | The 20-second looks at each session (9.10.0). |
| Sessions that ran it | Session, user, program, module, client machine and client process, first and last time. |
| Show execution plan / Kill | The existing actions; Kill asks the database again and confirms before it ends anything. |

**What it cannot show: the line of code inside a form.** The database knows the *module* a program
reports (for Forms: the form name) and the statement. Which trigger or PL/SQL line inside the form
sent it is not visible from outside — that needs Forms tracing or SQL trace on the session. So
"module → statement" is as deep as this goes for Forms; the page says so under the table.

## 3. Thread dump

Servers → **Thread dump** on a RUNNING server. Taking a dump does not stop the server.

1. **Findings first** — e.g. *2 stuck thread(s): waits for the database*, *3 threads wait for the
   same lock, held by ExecuteThread '12', which waits for the database in
   `com.aryan.orders.OrderDao.findOpen(OrderDao.java:88)`* — each with the steps.
2. **Stuck threads** — open one: the line of the application, the frame that shows what it waits
   for, and its stack.
3. **Locks threads wait for** — how many wait, who holds the lock, what the holder is doing.
4. **Where the working threads are** — threads grouped by the same top of the stack.

For WLS_FORMS, remember that the form's own work runs in the `frmweb` process, not in a Java thread:
a slow form shows in the dump as a servlet thread waiting for its Forms runtime, not as the PL/SQL.

## 4. Alerts and the daily report

APM → WebLogic → **Alerts and daily report**. **Change the alerts** opens the form; nothing is stored
before **Save**.

| Alert | Raised when (default) |
|---|---|
| WebLogic server down or failed | no healthy reading for 5 minutes, a state other than RUNNING, or failed health |
| WebLogic stuck threads | 1 or more stuck threads |
| WebLogic JVM heap nearly full | heap at or above 90 % in every reading of 10 minutes |
| WebLogic JDBC data source problem | a data source not Running, or requests waiting for a connection (leak counting is off by default: WebLogic counts leaks since the server started) |
| WebLogic deployment not active | an application or library not Active |
| WebLogic server-log errors | 20 error lines in 15 minutes, or one critical line (out of memory, deadlock, boot identity, file lock, subsystem failed) |

Alerts appear in the SOC Center and go to the people and channels of your existing alert routing.
Each alert text carries the numbers and what usually solves it. One alert per server (or data source)
per window, so a lasting problem does not repeat every minute.

**Schedule a report** — name, how often, time, time zone, email addresses, this machine only or every
WebLogic machine. The PDF holds: what needs attention, the servers now, requests per server, the 10
slowest requests, server-log errors by code with their meaning, and the alerts raised. It is then
listed under Administration → Scheduled reports, where it can be changed, run now or removed, and
where a sender account and Slack / Teams channels can be chosen.

The alerts read the health the WebLogic sign-in already collects and the server-log lines the agent
already ships. They cover the server the sign-in is connected to and the logs on the agent's machine.

## 5. Linode NodeBalancer address

WAF → Admin → the group card. For a NodeBalancer GuardLynx created, the address was stored at
creation. For one you picked, GuardLynx asks Linode for it (and keeps the answer 10 minutes); if
Linode does not answer, the card says "address not known" with Linode's reason.

## What you need to do

1. **Update the server.**

   ```bash
   # bash, on the GuardLynx server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.11.0.zip --yes
   ```

2. **Update the agent on ARYANFOOD to 9.11.0** (needed for the OHS buttons and the thread dump).

   ```powershell
   # PowerShell, as Administrator, on ARYANFOOD, in the unzipped guardlynx-agent-9.11.0-windows folder
   Set-ExecutionPolicy -Scope Process Bypass
   .\build-and-install.ps1
   ```

3. APM → WebLogic: check that **ohs1** is listed with its state; take a **Thread dump** of WLS_FORMS;
   open **Alerts and daily report**, set the thresholds and schedule the report.

## New in the API

* `POST /apm/weblogic/control` — `kind: "component"` for Oracle HTTP Server; `acknowledged: true` is
  required for stop, force_stop and restart (400 without it).
* `GET /apm/weblogic/servers` — `components` (name, type, state, machine, `can`).
* `POST /apm/weblogic/thread-dump` `{agent_name, server, raw?}` — `analysis`, `text`, optionally `dump`.
* `GET /apm/sql?agent=&service=&digest=&hours=` — one statement in full.
* `GET /apm/request` — `trace.modules`.
* `GET /waf-cloud/overview` — `cloud_load_balancers`.
* Detection rules `WLS-SERVER-DOWN`, `WLS-STUCK-THREADS`, `WLS-HEAP-HIGH`, `WLS-DATASOURCE`,
  `WLS-DEPLOYMENT-FAILED`, `WLS-ERROR-BURST` (category `weblogic`); scheduled report type `weblogic`.

## What was tested, and what was not

**Run here**

* Agent: OHS listed, stopped, started and restarted, and a thread dump fetched, against the
  **stand-in for the Administration Server**; a Monitors user refused; an unknown component.
* Server (PostgreSQL 16): reading a HotSpot thread dump with stuck threads, a lock chain and idle
  threads, a JRockit-style line, a deadlock, a text that is no dump; the six alert rules against
  stored readings and log lines (each raised with the right numbers, none when switched off); the
  report as data, text and PDF and through the report scheduler; the statement panel's numbers; the
  acknowledgement refused / accepted and audited; the Linode address stored, fetched, cached and
  failing.
* Console: every new part in a browser test; the pages at 1440 and 390 px, light and dark.

**Not run here — please treat as untested until you try them**

* **A real WebLogic Server and Oracle HTTP Server.** Not confirmed on your domain: that
  `systemComponentLifeCycleRuntimes` starts and stops ohs1 over REST in your version (the path is
  from Oracle's REST reference for 12.2.1); that `JVMRuntime.threadStackDump` is readable with your
  monitoring user; and the exact layout of your JVM's dump — the reader was tested on HotSpot and
  JRockit samples. **If Stop / Start of ohs1 or a thread dump shows an error, send me the text. Try
  the OHS buttons outside office hours first.**
* **The alert rules on live data.** They were tested against stored rows of the shape the agent
  sends. The first days may need the thresholds adjusted (error lines per 15 minutes in particular).
* **Sending** an error by email, and the scheduled report's email, were tested up to the provider
  call — no real mailbox here.
* **The live Linode API** for the NodeBalancer address (tested with a stand-in for the call).
* Thread dumps do not explain time spent inside a Forms runtime (`frmweb`); see section 3.
