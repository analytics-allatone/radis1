# RADIS 9.15.0 — update gateways from a button, stop / start no longer refused, Groups under Users & access, browser errors and a check that says why no browser times arrive

9.15.0 needs the new **server** only. The gateway package is still **9.14.0** and the agent is
unchanged apart from its version number. New tables are added (`waf_gateway_update_jobs`,
`apm_rum_errors`); nothing existing is changed. 9.15.0 contains 9.14.0.

## What you asked for, and what it does

| You asked | 9.15.0 |
|---|---|
| WAF → Gateways: update the gateway from a button, node by node, by selecting the nodes | New card **Update gateways** under the gateway list (WAF → Gateways, and under the node list of WAF → HA). Tick the nodes — the order you tick them is the order they are updated —, tick the acknowledgement, press **Update n node(s)**. The console updates **one node, waits until that node reports the new version, then starts the next**. A node that fails stops the rest. See section 1 for the one-time preparation of each host. |
| WAF → Gateways: start / stop answers 409 | Fixed. The 409 came from an **earlier action for the same node that had not ended** (a restart through the cloud waits up to 15 minutes for the node to report again); it blocked every later action, also a stop. Now a different action is accepted at once and the earlier one is shown as *replaced by a later action*. Only the **same** action sent again within 60 seconds is refused, so a double click does not send it twice — and the message says how long to wait. |
| Move the Groups menu under Users & access | Menu **Administration → Users & access** with **Users** and **Groups** under it. Groups is no longer under Overview. The addresses of both pages are unchanged. |
| APM: still no time taken by the browser | Two additions to find and fix the reason. **Check** next to each site on APM → Browser asks the site's page through each gateway node and says which step is broken (section 3). The most likely reason on your installation: gateway nodes that run a version before 9.14.0 add the script to the pages but **do not forward the numbers** — the new update button is the way to bring them to 9.14.0. |
| APM: errors we get at browser level | APM → Browser has a new card **Errors in the browser**: script errors, promises nobody handled, and images / scripts / style sheets that did not load — grouped, with file and line, how often, how many visitors, which pages and browsers (section 2). |

## 1. Update gateways from the console

**How it works.** A gateway cannot replace its own container, so the console signs in to the gateway
**host** over SSH — the same access as *Host logs → SSH access* since 9.13.0 — and starts the host's
own `update-gateway.sh` through one root-owned script. `update-gateway.sh` is unchanged: it downloads
the gateway package from this server, builds the image, switches, and **rolls back by itself** when
the new version does not come up healthy.

**One-time preparation of each gateway host.** The setup lines of *Host logs → SSH access* have two
new parts: they create `/usr/local/sbin/radis-gateway-update` and allow the console's user to run
exactly that script. **A host you prepared in 9.13.0 or 9.14.0 needs the lines once more**; a host
without them is refused with that sentence, nothing else happens on it.

1. WAF → Gateways → the node → **Host logs** → **SSH access**: copy the setup lines.

   ```bash
   # bash, as root, on the gateway host - once per host
   # (paste the lines the console shows; they are made for this host's user and the console's key)
   ```

2. Press **Test** on the same page.
3. WAF → Gateways → **Update gateways**.

**The card**

* Every node with its version. A node that cannot be updated from here says why: *SSH access is not
  set up*, *its last Test did not succeed*, *already on 9.14.0*, *a stopped standby*, *never connected*.
* **Tick every node that can be updated** ticks all of them except a node that is the only healthy
  one of its group.
* A node that is the **only healthy node of its group** needs its own tick box: while it restarts
  nothing serves that group's sites.
* While a job runs: each node's state (*waiting, updating now, updated, failed, not started*), the
  current line of `update-gateway.sh`, its output on request (secrets replaced by `***`), and **Stop
  after the node in progress** — the node being updated always finishes; an update is never cut in
  the middle.
* A node counts as updated only when `update-gateway.sh` ended with success **and** the node itself
  reported the new version to the console (waits up to 4 minutes). Otherwise the job stops there.
* Each node restarts for about 10 to 30 seconds. Every job is in the audit log
  (`waf.gateway.update`) and each node's result in WAF → Logs.
* Only one job runs at a time. With several server processes, the job is seen as running by all of them.
* If the RADIS server itself is restarted during a job, the job is shown as *interrupted*; the
  host's `update-gateway.sh` finishes or rolls back by itself. Check that node's version.

The command on the host still works as before:

```bash
# bash, on the gateway host, in the gateway folder
sudo bash update-gateway.sh
```

## 2. Errors in the browser

The page script (the one the gateways add, and the snippet) now also reports:

| Kind | What it is |
|---|---|
| Script error | an exception no code caught — message, file, line |
| Failed promise | a rejected promise nobody handled — message |
| File that did not load | an image, script or style sheet the browser could not load — its address |

* At most **5 errors per page load**, the same error once.
* **Sent:** the message, the file's address **without its query string**, line, column, and the page
  path. **Not sent:** cookies, page content, form values, the page's query string, a stack trace.
* The drill-down of the Browser page (site, page, browser, country) filters the errors too.
* **Limits you should know.** The script loads without delaying the page (`async`). A *script
  error* thrown in the first moments of a page, before the script has loaded, is not seen; a *file
  that did not load* before that is found after the load event. A script from **another site** that
  fails reports only "Script error" without file or line — the browser hides the details unless
  that script is loaded with `crossorigin` and served with CORS headers.
* No gateway update is needed for this: the console writes the script, and gateway 9.14.0 forwards
  error reports like timings.

## 3. Check: why no browser times arrive

APM → Browser → *Where the browser script runs* → **Check** next to a site (admin). The console
requests the page through each connected gateway node of the site and shows every step as *ok*,
*problem* (with **What to do**) or *not checked*:

1. The script is switched on for the site.
2. Gateway nodes serve the site and are connected.
3. Every connected node runs **9.14.0 or newer**. Older nodes add the script but do not forward the
   numbers.
4. Per node: the page contains the script tag. If not, the reason: the page has no `</head>`, the
   application sent it compressed although asked not to, or the node has not applied the change yet.
5. Per node: the page's **Content-Security-Policy** allows a script and an image from its own
   address (`script-src` / `img-src` need `'self'`).
6. Per node: the node answers `/__radis/rum.js` itself.
7. What arrived from the site in the last 24 hours.

The first line says the first thing to fix. `/` often redirects to a sign-in page: type the path of a
real page into **Page to check** and press **Check this page**. The check uses the address the
console knows each node by; when the console cannot reach a node that way, the step says *not
checked* — that says nothing about visitors.

## What you need to do

1. **Update the server.**

   ```bash
   # bash, on the RADIS server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.15.0.zip --yes
   ```

2. Reload the console in the browser (Ctrl + F5) to get the new menu.
3. For the update button: run the setup lines once on each gateway host and press **Test** (section 1).
4. Bring every gateway node to 9.14.0 with **Update gateways** (or `sudo bash update-gateway.sh` on the host).
5. APM → Browser → **Check** for the site whose browser times are missing.

Agents need no update for this release.

## New in the API

* `GET /waf/admin/gateway-updates` · `POST /waf/admin/gateway-updates {node_ids, acknowledged, allow_last}` · `POST /waf/admin/gateway-updates/{job_id}/stop`
* `POST /waf/admin/nodes/{id}/restart`: 409 only for the same action within 60 s; restart records have the state `superseded`
* `GET /apm/browser/check?site_id=&path=`
* `GET /apm/browser`: `errors {total, by_kind, groups, by_path, series, note}`
* `GET /apm-rum/collect?k=` and the gateway timing batch also accept error reports (`e=script|promise|resource`)

## What was tested, and what was not

**Run here**

* **A real Chromium through a real nginx with the rendered gateway configuration:** the page gets
  the script tag; the browser sends one timing report with its phases, and one report each for a
  script error (the same error twice is sent once), an unhandled promise and an image that did not
  load — also the image that failed *before* the script had loaded. Nothing of the page's or the
  file's query string is in any report. The 9.14.0 gateway program turns the error line of the
  access log into the record it forwards. *This is the first time the page script ran in a real
  browser here; 9.14.0 said it had not.*
* **A real SSH connection** to an SSH server inside the test: nodes updated in the order given, the
  second started only after the first reported the new version; a failing node stops the rest; a
  script that ends well while the node never reports the version; a host without the update script;
  an update already running; stop after the node in progress; the only healthy node refused unless
  allowed; a job left by a server restart shown as interrupted; audit and log entries; secrets
  removed from the shown output.
* **The host's update script, by a real bash** against a stand-in `update-gateway.sh`: runs in the
  recorded gateway folder, passes the exit code on, says when the folder is not found.
* The 409: the exact request of your report (`action: stop, route: cloud`) while an earlier restart
  had not ended is accepted; the same action twice within a minute is refused; after a minute accepted.
* Server (PostgreSQL 16): error reports through the gateway path and the snippet path, invalid ones
  dropped, grouping and drill-down; every answer of the check with stored pages.
* Console: the update card, the errors card, the check and the menu in browser tests.

**Not run here — please treat as untested until you try them**

* **The update button against a real gateway host.** `update-gateway.sh` itself was not run by this
  path here (no podman / docker host in this environment): the sudoers line, the script under
  `/usr/local/sbin`, a real image build and switch are unconfirmed. **Try it first on one node that
  has a healthy partner.** If the script says the gateway folder was not found, run
  `sudo bash update-gateway.sh` once by hand in that folder — it records the folder — and press the
  button again.
* **Stop / start in a real cloud.** The refusal is fixed and tested; the cloud call itself was
  checked against stand-ins, as in 9.14.0.
* **The check against your real gateways** — whether the console reaches each node on the address
  it knows it by depends on your network.
* **Browsers other than Chromium**, and your application's real pages. Old browsers without
  Navigation Timing 2 send no times; errors are still reported.
* **Oracle Forms pages:** as before, the page that starts the form is covered, not what happens
  inside the applet.
