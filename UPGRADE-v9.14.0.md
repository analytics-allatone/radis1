# RADIS 9.14.0 (was GuardLynx) — new name, one Dashboard, desktop mode, WAF gateways per site, stop / start, WebLogic client address and own alerts, browser timing, geography, per-minute charts

9.14.0 needs the new **server**. The **gateways must be updated to 9.14.0** for browser timing and a
hard restart through the gateway. The **agent 9.14.0** only carries the new name; nothing else in it
changed. New tables and columns are added (`apm_rum_events`, `apm_rum_sites`, `apm_wls_custom_alerts`,
`waf_sites.rum_enabled`, `waf_node_restarts.action / hard`); nothing existing is changed.
9.14.0 contains 9.13.0.

## What you asked for, and what it does

| You asked | 9.14.0 |
|---|---|
| The product is named RADIS, the agent RADIS-Agent | Every name a person sees — console, sign-in, reports and PDFs, emails, alerts, installer messages, documents — says **RADIS** / **RADIS-Agent**. See "The new name" for what deliberately keeps the old name. |
| Dashboard comes twice; it must be under a single Dashboard | One menu entry **Dashboard** with two pages under it: **Agents and services** (the old Dashboard) and **Custom dashboards** (the builder). |
| No separate Agents menu; a click on active / inactive / Windows / Linux filters the agents | The Agents menu is gone. On *Agents and services* the tiles **Total, Active, Disconnected, Pending, Never connected** and every entry of the status and operating-system legends are buttons: a click filters the agent list under them and scrolls to it. Old `/app/agents` links still open the list. |
| Desktop mode: a click takes the whole screen, Escape closes, Tab shows the open windows | An app always opens over the **whole screen**. **Esc** closes the window in front (before: minimised). **Tab** — when no field or button has the focus — shows **every open window** to pick one (Tab / arrows move, Enter opens, Esc closes the list); the same list is the new taskbar button. The wallpaper's zoom without limit is unchanged. |
| WebLogic shows the web server's local address, not the client's | For a request WebLogic logged with the web server as client (127.0.0.1, 0:0:0:0:0:0:0:1, the machine's own address) RADIS finds the same request in the **web server's** access log and shows the visitor's address, marked *via web server*. When there is no such line it says so and what to tick in WebLogic. |
| Custom alerts, and alerts the moment an issue is detected | **Your own alerts** under APM → WebLogic → Alerts and daily report: text in the server log, slow requests, HTTP 5xx, heap. Every WebLogic alert — built-in and your own — is now checked **when the agent's WebLogic data arrives**, not on the 60-second timer. **Check all alerts now** runs them on demand. |
| Download the complete thread / request logs and the thread dump | New: **Download the request log of this period (CSV)**. The complete thread dump, its analysis and the thread log records have been downloads under Servers → Threads since 9.12.0. |
| WAF: a site does not show which gateway it is attached to | *Protected applications* has a **Gateways** column: the groups, each node with its state, how many serve the site now, and *DNS failover* when it applies. |
| WAF: attach a site to more than one gateway, with DNS failover | Click the Gateways cell: tick the gateway groups that serve the site, **Save**. A group whose front door is *DNS only* fails over through DNS. **AWS Route 53** is a new DNS provider next to Cloudflare. |
| WAF: restart / stop a gateway from a button, not only a command | The node button is now **Restart / stop**: **Restart, Stop, Start**, each **Soft** or **Hard**. |
| Keep both and add hard / soft | Both the container and the virtual-machine routes stay; each now has a soft and a hard form where the platform has one. |
| APM: time spent in the browser, with drill-down | New tab **Browser**: each phase of a page load as the visitor's browser measured it, with drill-down by page, browser and country. |
| APM: geography with colour by time, and network breaks | New tab **Geography**: a map coloured by average time or by the share of requests that broke on the network, with the numbers in a table. |
| APM: line graph, one point per minute, a click filters that minute; the same for heap | Every APM chart has **one point per minute** for windows up to 24 hours. The request chart and the WebLogic heap chart are lines; a click on a point opens the requests of that minute. |

## 1. The new name

Changed: the console (menu, pages, sign-in, browser tab), reports and PDFs, alert and email texts,
installer and update messages, the version line of the agent (`RADIS-Agent 9.14.0`), README and
WINDOWS.md.

**Deliberately not changed, so that every installed machine keeps working and updating:**

* Service names, install folders and file names (`sentinel-agent`, `C:\sentinel-agent`,
  `guardlynx-agent-…-windows.zip`, `C:\ProgramData\GuardLynx\…`).
* Names the agent created on endpoints and finds again by name: the Windows Firewall rules
  *GuardLynx IP block*, *GuardLynx software block*, *GuardLynx AI policy*; scheduled tasks
  `GuardLynx-Update-…`; the registry mark `GuardLynxBlock`.
* Names in other systems: Gmail labels `GuardLynx-Quarantine` / `GuardLynx-Flagged`, the Outlook
  category, the mail header `X-GuardLynx-Score`, IAM policy names in the cloud setup guides, the
  WAF rule messages (`GuardLynx: …`) and the comment line of the generated nginx files.
* Environment variables (`GUARDLYNX_URL`), the WireGuard tunnel name, database names.
* The older `UPGRADE-v….md` files (history).

So an endpoint's firewall list, a mailbox label or a command you copy may still say GuardLynx. Those
are identifiers, not the product name. Renaming them needs a migration of every installed machine;
say so if you want it and I will plan it as its own release.

## 2. Dashboard and agents

* Menu: **Dashboard → Agents and services | Custom dashboards**. Someone whose role may read
  agents but not the dashboard still sees *Agents and services*.
* The filter of a tile is the same filter as *Filters* above the list, and is kept in the address
  (`?status=active`, `?os=windows`), so the view can be bookmarked or sent.

## 3. Desktop mode

| Key | Does |
|---|---|
| click on an app | opens it over the whole screen |
| Esc | leaves the browser's full screen → closes the window in front → with nothing open, leaves the desktop |
| Tab (no field in focus) | shows the open windows; Tab / arrows move, Enter opens, Esc closes the list |

Inside a form Tab still moves from field to field. The window's own button gives a window its size
back; the taskbar still minimises.

## 4. WebLogic

**Client address.** WebLogic behind Oracle HTTP Server logs OHS as the client. RADIS matches the
WebLogic line to the OHS line by request id when both log one, else by the same path on the same
machine within 3 seconds, and shows the OHS line's client. Hover the address to see how it was
matched. Two requests to the same path in the same second can be swapped — it is a match by time.
The clean fix is still *WebLogic Plug-In Enabled* (Administration Console → the domain or the
server → Configuration → General → Advanced), after which WebLogic logs the visitor itself.

**Your own alerts.**

| Kind | Raised when |
|---|---|
| Text in the server log | N or more lines containing a text or a BEA / ORA code within the window |
| Slow requests | N or more requests took X ms or longer (optionally: a path containing …) |
| HTTP 5xx answers | N or more within the window (optionally: a path containing …) |
| JVM heap | the latest reading is at or above X % |

Each has a severity, an optional *what to do* text that goes into the alert, and can be limited to
one machine. They land in the SOC Center and follow your alert routing like every other alert; one
alert per machine per window.

**The moment it is detected.** "The moment" means: when the agent's next batch of WebLogic data
reaches the server (the agent sends about every 10 to 60 seconds), the rules run at once — at most
every 5 seconds. Before, they waited for the next 60-second sweep on top of that.

## 5. WAF

**Gateways of a site.** A site is served by every node of the groups it is attached to, and by
nodes that are in no group (those serve every site). Unticking a group that "serves every site"
turns that group's list into every *other* site. Leaving a site on no gateway needs a tick box.
For automatic failover between gateways the group needs a front door (load balancer, virtual IP,
or *DNS only*): that is set per group in WAF → Admin, as before; the panel shows for each group
whether DNS failover is active and, if not, why.

**AWS Route 53.** WAF → Proxy → DNS providers → AWS Route 53: access key ID and secret access key
of an IAM user allowed `route53:ListHostedZones`, `ListResourceRecordSets` and
`ChangeResourceRecordSets`. Alias records and routing-policy records are left alone.

**Restart, stop, start — soft or hard.**

| | Soft | Hard |
|---|---|---|
| Through the gateway (restart only) | nginx finishes the requests in progress (15 s at most) | nginx stops at once — gateway 9.14.0 |
| Over SSH (the container) | `restart` / `stop` / `start` | `restart -t 0` / `kill` |
| OCI | soft reset / soft stop / start | reset / stop |
| AWS | reboot / stop / start | forced stop (no hard reboot) |
| Azure | restart / power off / start | power off without shutdown (no hard restart) |
| GCP | stop / start (no soft restart) | reset |
| Linode | reboot / shut down / boot | none |

Where a platform has no such call the panel says so and offers the other form. Stop and start are
not possible through the gateway's own connection — a stopped gateway could not be told to start.
Restart and stop need the tick box; start asks without one. A stopped node is shown as *stopped*
in "Restarts asked from the console".

**If you set up SSH access in 9.13.0:** stop, start and the hard forms need a longer sudoers line.
Open Host logs → SSH access, copy the lines again and run them on the host.

## 6. APM → Browser

The page runs a small script; after the page has loaded it sends one request with the browser's
own timings. Only times in milliseconds and the page path are sent — no cookies, no page content,
no query values.

| Phase | What it is |
|---|---|
| Redirects, DNS lookup, Connection | before the request: the network between the visitor and the site |
| Waiting for the server | request sent until the first byte: WAF, web server, application, database |
| Download | receiving the page |
| Building the page | the browser parses the HTML and runs the scripts |
| Images and late scripts | everything the page loads after its HTML |

The page names the phase that takes most of the time, and every table row (page, browser, country,
site) is a filter — click to drill down; the slowest loads show their own phases.

**Switching it on**

* **A site behind the WAF:** APM → Browser → *Sites behind the WAF* → **Switch on**. The gateways
  add one script tag before `</head>` of the site's HTML pages; the application is not changed. To
  find `</head>` the gateway asks the application for uncompressed pages and compresses them
  itself.
* **An application not behind the WAF:** enter its host name → **Make its script line** → paste
  the line before `</head>`. The script then loads from the console, so visitors' browsers must
  reach the console — over https when the application is on https. Your console is on
  `http://80.225.239.163:8000`; for an https application use the WAF switch instead.

## 7. APM → Geography

From the WAF gateways' request timings (the gateway knows the visitor's country).

* **Time taken:** green under 1 s, amber up to 3 s, red from 3 s — average per country.
* **Network breaks:** the share of requests that ended because the connection between the visitor
  and the site broke (status 499 and 408), not because the application failed. A country is marked
  *high* from 5 % when that is also at least twice the share of all countries.
* The table has every number, and *What stands out* names the countries in words.

Requests that reach a web server without passing a gateway carry no country and are not on the map.

## 8. One point per minute

Up to 24 hours every APM chart has one point per minute (1,440 points for a day); up to 7 days one
per 15 minutes; beyond that one per hour. Click a point — or pick the time in the list under the
chart — to open the requests of that minute. On the WebLogic page the heap chart does the same:
the requests that ran while the heap was at that level.

## What you need to do

1. **Update the server.**

   ```bash
   # bash, on the RADIS server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.14.0.zip --yes
   ```

2. **Update the gateways to 9.14.0**, one node at a time.

   ```bash
   # bash, on each gateway host, in the gateway folder
   sudo bash update-gateway.sh
   ```

3. Agents: update when convenient (name only).

   ```powershell
   # PowerShell, as Administrator, on the Windows machine, in the unzipped guardlynx-agent-9.14.0-windows folder
   Set-ExecutionPolicy -Scope Process Bypass
   .\build-and-install.ps1
   ```

4. Reload the console in the browser (Ctrl + F5) to get the new menu.

## New in the API

* `GET /waf/sites/gateways` · `PUT /waf/sites/{id}/gateways {group_ids, acknowledged}`
* `GET /waf/admin/nodes/{id}/restart-plan?action=&hard=` · `POST …/restart {action, hard, acknowledged, route}`
* DNS provider kind `route53`
* `GET | POST /apm/weblogic/custom-alerts` · `PUT | DELETE /apm/weblogic/custom-alerts/{id}` · `POST /apm/weblogic/alerts/check-now`
* `GET /apm/weblogic/requests-export?agent=&hours=` (CSV)
* `GET /apm/browser` · `GET /apm/browser/setup` · `PUT /apm/browser/waf-sites/{id}` · `POST | DELETE /apm/browser/sites`
* `GET /apm/geo`
* Not signed in, called by pages: `GET /apm-rum/rum.js?k=` · `GET /apm-rum/collect?k=`
* Request lists and the WebLogic page: `client_via`, `client_matched`, `client_note`

## What was tested, and what was not

**Run here**

* **A real nginx with the rendered gateway configuration:** the script tag is added once before
  `</head>` — also when the application would have compressed the page —, a non-HTML answer is left
  alone, the gateway answers the script and the beacon itself, and the access-log line becomes the
  record the gateway forwards.
* Server (PostgreSQL 16): browser timings through the gateway path and the snippet path (without
  sign-in, invalid numbers and unknown keys dropped, more than 120 a minute not stored), the summary
  and drill-down; countries with time bands and network breaks; the visitor's address by request id
  and by time; your own alerts of every kind raised with the right numbers, not raised twice, and
  checked on arrival of data; the request log as CSV; a site attached to and removed from groups;
  stop / start / hard through each route; Route 53 against recorded answers.
* Console: every new part in a browser test.

**Not run here — please treat as untested until you try them**

* **Browser timing on a real site with real browsers.** The script was not run in a browser here:
  that it reads the timings in your visitors' browsers, and that your application's pages keep
  working with the tag added, is unconfirmed. **Switch it on for one site first and look at its
  pages.** Old browsers without Navigation Timing 2 send nothing.
* **Oracle Forms pages.** A Forms applet page loads once and then talks over its own channel: the
  browser timing covers the page that starts the form, not what happens inside the form.
* **Stop / start / hard on a real host and in a real cloud**, and the new sudoers line — the calls
  were checked, not sent. Try on a node that has a healthy partner.
* **AWS Route 53** against a live account.
* **The visitor's address on your OHS + WebLogic** — tested with stored lines of that shape.
* **Desktop mode keys** in a real browser's full-screen mode (the browser takes the first Esc itself).
* The rename was checked by the test suites and by reading what was left; a text that still says
  GuardLynx on a page (outside the identifiers listed above) is a miss — send me where.
