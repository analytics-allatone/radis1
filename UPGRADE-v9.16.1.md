# RADIS 9.16.1 — APM component page: requests per second, CPU and memory, one click changes every chart, drill-down to the request, block a client address

9.16.1 needs the new **server** only. Agents and gateways are not changed (the agent's version number
moves with the release). No table or column is added. 9.16.1 contains 9.16.0.

Everything is on the page that opens when you click a web server, app server or database tile in
**APM** (the page of your screenshot, *Apache httpd · aryanfood*).

## What you asked for, and what it does

| # | You asked | 9.16.1 |
|---|---|---|
| 1 | Requests per second graph | First chart of the page: **Requests per second**, one point per minute. A minute without requests is drawn as 0, not left out. For a database: statements per second. |
| 2 | Memory usage | Chart **Memory of the machine** (percent, with the machine's total) and the tiles *Machine memory avg / max* and *Memory used now*. |
| 3 | CPU usage | Chart **CPU of the machine** (percent, with the number of CPUs) and the tile *Machine CPU avg / max*. |
| 4 | A click on a graph changes all graphs | Click a point on **any** of the four charts: all four charts, the tiles, the routes and the request list change to that time. The charts then show the 15 minutes before and after it at one point per minute, with the chosen minute marked. **Back to the last 24 h** returns. Moving the pointer over one chart shows the same moment on the other three. |
| 5 | Drill down to the request, then to the time taken by each component, then to a component | Under the charts: **Requests of this web server**. Click a request → its page with the time of each component (browser, gateway, web server, app server, database). Click a component there → its details (log lines, statements, the reason). Esc or Back closes one level at a time and ends on the component page again. |
| 6 | Block a request's client by clicking its IP address | Every client IP in APM (request lists, the request page, the WebLogic tab) is now a link. A click opens **Block the address** — see section 2 for what it blocks and what it cannot. |
| 7 | A click on a tile ("snapshot") filters the requests | The tiles **Requests**, **Avg total**, **5xx** and **4xx** are buttons: all requests, slowest first, only 5xx, only 4xx. A click on a **route** shows that route's requests. The tile in force is outlined; **Show all requests** clears it. |

Also fixed, both visible in your screenshot:

* **Routes split per visitor.** `/forms/lservlet;jsessionid=…` was a route of its own for every
  session. The session id is no longer part of a route — for the data already stored (added up when
  read) and for new data (removed when stored).
* **"Configure now" shown twice** for the same component.

## 1. CPU and memory: what the numbers are

They are the CPU and memory of the **whole machine** the component runs on, from the capacity
samples its agent already sends — every program on that machine is in them, not only Apache or
WebLogic. The page says so under the charts. A minute without a sample is a gap in the line, and a
machine that sent none says *"sent no CPU / memory samples in this time"* instead of a flat line.

For an **app server** tile (WebLogic behind a web server) the requests and the machine are those of
the machine whose web server passed the requests on. WebLogic's own heap, threads and GC stay on its
tiles and on its engine page.

## 2. Block a client address

Click a client IP → the box shows first, without changing anything:

* in which web server's log the address was seen in the last 24 hours and how often, and how many
  requests the WAF gateways saw from it;
* whether it is **already blocked**, by whom, why, where and until when — with **Release the block**;
* a warning when it is an address **inside your network** (it may be a load balancer: blocking it
  blocks everyone behind it) or the address of **a machine with a RADIS agent**. Both need a tick
  before Block is enabled.

Then you choose:

* **On the WAF gateways** — a deny entry on the protected sites;
* **Firewall of the web server machine(s) that saw it** (default), **of every machine with an
  agent**, or **no machine firewall**;
* **For how long** — 1 hour, 24 hours (default), 7 days, 30 days, until released;
* the **reason**, kept in the audit log.

**Block this address** uses the console's existing blocking (the same as Response → Blocking):
incoming connections from the address are dropped, the block is in the audit log, and it is listed
and released under Response → Blocking as well.

**What it does not do — please read.**

* **WebLogic itself is not changed.** No connection filter or deny rule is written into WebLogic or
  Oracle HTTP Server. Behind a web server WebLogic sees the web server as its client, never the
  visitor; the places that can stop a visitor are in front of it, and that is where the block goes.
* A machine's firewall stops the address **only where the visitor connects to that machine
  directly**. If your visitors reach Apache through a load balancer or the WAF gateway, the firewall
  on the Apache machine sees the load balancer, not the visitor — then only the gateway's deny list
  (or the load balancer's own rules) stops it.
* The block option is **not offered** where APM shows *web server's address* instead of the
  visitor's (WebLogic Plug-In not enabled): blocking that address would cut the application off.

If you want the block enforced by Apache / OHS itself (a `Require not ip` list the agent maintains,
with a reload), say so — it needs a new agent and is not in this release.

## What you need to do

1. Update the server:

   ```bash
   # bash, on the RADIS server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.16.1.zip --yes
   ```

2. Reload the console (Ctrl + F5).
3. APM → click a web server tile.

## New in the API

* `GET /apm/component`: `series` has one point per step with `count`, `rps`, `errors`, `errors_4xx`,
  `cpu`, `mem`, `step_seconds`; `host {cpu_avg, cpu_max, mem_avg, mem_max, cpu_count, memory_total_mb,
  memory_used_mb, last_at, samples, note}`; `range`; `stats.errors_5xx`, `stats.errors_4xx`;
  `from` + `to` select a time.
* `GET /apm/client-block?ip=` — what the block box shows. The block itself is the existing
  `POST /response/block` and `POST /response/unblock`.

## What was tested, and what was not

**Run here**

* On PostgreSQL 16 through the real API: requests per second per minute with empty minutes as 0; CPU
  and memory on the same points and a gap where no sample arrived; a selected minute (totals, routes,
  charts 15 minutes around it, the machine's values of that minute); session ids merged into one
  route; refused selections; a machine without samples. The block box's state before, after a block
  with the values the box sends (inbound, the web server's machine, 24 hours, audit entry) and after
  the release — with a stand-in for the channel to the agents.
* **A real Chromium against the real server** with demo data: a mouse click on a point of the CPU
  chart selected that minute for the whole page; Back returned; the 5xx tile filtered the list to
  5xx requests; a click on a client IP opened the box without opening the request under it; Esc
  closed only the box; a request opened above the component page and Esc returned to it. Screenshots
  at 1440 and 390 px, light and dark, with no horizontal overflow.
* Console tests for the charts, the selection, the tiles, the route click, the block box (own
  machine, nothing chosen, already blocked, release) and the order in which Esc closes the pages.
* Full suites on a fresh PostgreSQL 16: console 1,326 passed; server 762 passed, 7 failed (the same seven as in
  every release since 9.11), 17 skipped; agent 541 passed, 2 failed (the two software-block process-kill tests
  that also failed in the 9.16.0 build of this workspace; the agent's code is unchanged), 5 skipped. The three
  Windows-installer tests that need PowerShell were skipped, as in 9.16.0.

**Not run here — please treat as untested until you try them**

* **A real block from this box on your machines.** The request it sends is the one Response →
  Blocking has sent since 8.8; no agent applied a firewall rule in these tests. Try it first with an
  address of your own that you can release again, for 1 hour.
* **Your real traffic path.** Whether the Apache machine's firewall or only the gateway can stop a
  visitor depends on whether a load balancer stands in front — the box cannot find that out.
* **Charts over 7 and 30 days with real data volumes** (one point per 15 minutes / per hour); the
  logic was tested, the speed on a large database was not measured.
* The demo data of the screenshots has no response-time histogram, so *p95* is empty there; with
  your agents' data it is filled as before.
