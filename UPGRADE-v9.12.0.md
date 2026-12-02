# GuardLynx 9.12.0 — Oracle HTTP Server found and explained, threads grouped by request, thread files, end a stuck request, WebLogic operations report

9.12.0 needs the new **server** and **agent 9.12.0** on the WebLogic machine (ARYANFOOD). WAF gateways
stay on 9.6.3. No database change. 9.12.0 contains 9.11.0, 9.10.0, 9.9.0 and 9.8.0, and the fix for the
Windows "Enroll through VPN" installer.

## What you asked for, and what it does

| You asked | 9.12.0 |
|---|---|
| The OHS server is still not showing | The agent now looks in two places: what WebLogic lists, and — when WebLogic lists nothing — the domain's own `config.xml` and OHS instance folders on its machine. **When no Oracle HTTP Server is listed, the page says why**, with a Refresh button (see section 1). |
| A click on stuck / hogging threads must show all threads grouped by similar request, with drill-down | Thread dump → **Stuck**, **Hogging**, **Blocked**, **All working**. The threads come grouped by the request they work on (`POST /orders/open/*`), each group with its count, how many are stuck, what they wait for and the longest running time. Open a group → its threads → the stack, the line of the application, the user. |
| A thread dump per group / per thread | **New dump of this group** / **of this thread**: a new dump is taken and the page is narrowed to those threads. |
| Kill a stuck thread's request | **End these requests…** on every group and thread (see section 3 — read it, it has a limit). |
| Download the complete thread request logs and thread dump | **Download its dump** and **Download its log records** per group and per thread; **Download the complete thread dump**, **the analysis** and **the stuck-thread log records** for the server. |
| An enterprise-level report for WebLogic | APM → WebLogic → **Operations report**: on screen and as PDF, for 24 hours, 7 days or 30 days (section 4). The scheduled WebLogic report is now this report. |
| Windows agent: "Enroll through VPN" stops with *The specified service does not exist* | Fixed in `windows_install.ps1`: the earlier tunnel is removed only when it exists. Generate a **new** Enroll-through-VPN command after the update. |

## 1. Oracle HTTP Server

After the update the Servers table shows one of these:

| What you see | What it means | What to do |
|---|---|---|
| ohs1 with Start / Stop / Restart | WebLogic lists it. | Nothing. |
| ohs1, with the line *"read from the domain's config.xml"* | WebLogic did not list it over REST; the agent found it in the domain folder. Its state comes from the running `httpd` processes; Start / Stop run the domain's `startComponent` / `stopComponent` script through Node Manager. | The script needs the **Node Manager password**. GuardLynx gives it the password of the WebLogic sign-in; when Node Manager refuses it, the action asks for another user — type one whose password is the Node Manager password. |
| *"The agent on this machine is older than 9.11.0 …"* | The agent was not updated. | Update the agent on ARYANFOOD (below), press Refresh. |
| *"WebLogic lists no system component … not registered in this domain"* | This OHS is standalone (its own domain) or an 11g one run by OPMN. | It cannot be controlled from here. Tell me which it is — the page names the config.xml it read. |

## 2. Threads grouped by request

* The request of a thread comes from WebLogic's thread pool (`ThreadPoolRuntime.executeThreads`) or from
  WebLogic's own stuck-thread record in the server log (BEA-000337: *"has been busy for 612 seconds
  working on the request …"*). Numbers and ids in the path are replaced by `*`, so
  `/orders/open/4411` and `/orders/open/4398` are one group.
* When WebLogic gives neither, the threads are grouped by **the line of the application they are in**
  and the page says so.
* A JVM dump is always of the whole server. A group's or thread's dump is a new whole dump, of which
  only that part is shown and saved. A thread that finished in between is no longer in it; the page
  says how many of the threads asked for were found.
* Log records are read by the agent from `<domain>/servers/<server>/logs/<server>.log` (the current and
  the previous file) and `<server>.out`: every record that names the thread, whole, with its stack
  trace — the newest 800 KB.

## 3. End a stuck request — what is really possible

**WebLogic and Java have no supported way to end one thread.** A thread is freed when what it waits
for answers, or when the server is restarted. So the panel offers what does work:

* **The thread waits for the database** → choose the database, **Show the sessions running now**: the
  sessions, longest running first, with wait event and blocker, each with *Cancel query* / *Kill
  session* (the existing action, with its own confirm). Ending the session makes the statement fail,
  the thread gets the error and is free.
  GuardLynx cannot tell with certainty *which* session belongs to *which* thread; the list shows
  program, machine, running time and statement so you can match it.
* **The thread waits for a lock, another system, a file or runs code** → the panel says what to check,
  and points to **Restart** on the server's line (with the acknowledgement).

## 4. WebLogic operations report

APM → WebLogic → **Operations report** → period → **Show the report** / **Download as PDF**.

| Part | What it holds |
|---|---|
| Executive summary | Overall status (Healthy / Needs attention / Critical), health score, availability against the target, average and 95th-percentile response, failed requests, highest heap. |
| Health score | Starts at 100; loses points for what was found, listed line by line: a server down (40), availability under 99.9 % (10–20), stuck threads (15), heap ≥ 90 % (15), ≥ 2 % failed requests (10), data source problem (10), deployment not active (10), alerts raised (5 each, at most 15). 85+ Healthy, 60–84 Needs attention, under 60 Critical. |
| Availability | Per WebLogic sign-in: the share of health readings in which the Administration Server answered and reported RUNNING, outages, restarts seen. |
| Capacity | Heap average and highest, most threads, most requests waiting for a database connection. |
| Trend | Requests, failed and average per day (per hour up to 48 hours). |
| Recommendations | What to do, why (with this period's numbers), how. |
| Operations log | Who started / stopped / restarted / dumped what from GuardLynx, from the audit log. |
| PDF only, as before | Servers now, requests per server, 10 slowest requests, server-log errors by code with their meaning, alerts raised. |

The availability target (99.9 %) and the score weights are fixed in this release.

## What you need to do

1. **Update the server.**

   ```bash
   # bash, on the GuardLynx server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.12.0.zip --yes
   ```

2. **Update the agent on ARYANFOOD to 9.12.0.**

   ```powershell
   # PowerShell, as Administrator, on ARYANFOOD, in the unzipped guardlynx-agent-9.12.0-windows folder
   Set-ExecutionPolicy -Scope Process Bypass
   .\build-and-install.ps1
   ```

3. APM → WebLogic → Servers: read the Oracle HTTP Server line. Take a **Thread dump** of WLS_FORMS.
   Open **Operations report**.

## New in the API

* `GET /apm/weblogic/servers` — `components_note`, `components_old_agent`; a component carries `source` (rest | local).
* `POST /apm/weblogic/thread-dump` — `groups`, `requests_known`; `threads: [names]` narrows the answer (`scope`).
* `POST /apm/weblogic/thread-logs` `{agent_name, server, threads?}` — `text`, `count`, `files`, `truncated`, `note`.
* `GET /apm/weblogic/databases` — the monitored databases.
* `GET /apm/weblogic/report?agent=&hours=&format=json|pdf`.

## What was tested, and what was not

**Run here**

* Agent: OHS read from a sample `config.xml` and instance folder, its state from a sample process
  list; start / stop / restart through a **stand-in for the scripts** (password given, never kept in
  the job; refused password; missing script); the log records of a thread from a sample server log;
  the thread pool's requests from a stand-in Administration Server.
* Server (PostgreSQL 16): grouping by request from the pool and from the log record, by code without
  either; the dump of some threads; the three Oracle HTTP Server notes; thread logs; the report's
  availability, restarts, capacity, score, recommendations, operations log, and the PDF.
* Console: every new part in a browser test; the pages at 1440 and 390 px, light and dark; the
  preview page you checked.

**Not run here — please treat as untested until you try them**

* **A real WebLogic, Oracle HTTP Server and Node Manager.** Not confirmed on your domain: that
  WebLogic's REST gives `executeThreads` with the request of each thread (when it does not, groups
  fall back to the log record or the code line); the layout of `config.xml` and the OHS folders of
  your version; the `httpd` command line the state is read from; that `startComponent.cmd` accepts
  the password on standard input. **Try Stop / Start of ohs1 outside office hours first, and send me
  the text of any error.**
* **Windows**: the script calls and paths were exercised on Linux with stand-ins.
* The Windows VPN installer fix was checked by a test of the script text, not on Windows.
* Sending the report by email goes through the unchanged scheduler; no real mailbox here.
