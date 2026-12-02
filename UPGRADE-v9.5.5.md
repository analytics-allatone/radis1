# GuardLynx 9.5.5 — fast WAF drill-down, slow pages, Desktop scrolling, uninstall

9.5.5 fixes four things reported from a live installation. It changes only the **server** (console + API +
the install / uninstall scripts the server hands out): agents stay on 9.5.2, WAF gateways on 9.5.0. There is no
table or column change; three indexes are added and built in the background. 9.5.5 contains 9.5.3 and 9.5.4.

## 1. WAF: clicking an IP took 1.5 to 6 minutes

**Cause.** The drill-down page asked one API call for everything. Its last part looks for the attacker's IP in the
network events of your own machines ("What these attackers did on your endpoints"). That search ran over a
7-day window with no index on the *source* address and then scanned file events for every match — on a large
`network_events` table this is what took minutes, and the whole page showed "Loading..." until it finished.

**Now.**

* The WAF figures (requests, rules, paths, timeline, recent events) load on their own and no longer wait for
  the endpoint search.
* The endpoint search is a second call (`GET /api/v1/waf/drilldown/endpoint`) shown in its own panel with
  "Looking for this traffic on your endpoints...". It uses index lookups in both directions (new indexes on
  `network_events (network_src_ip, timestamp)` and `waf_events (src_ip, timestamp)` /
  `(src_country, timestamp)`), looks at the 500 busiest attacker addresses at most, reads file changes only
  inside the minutes around a matching connection, and stops after 20 seconds with a clear message
  ("narrow the time range") instead of keeping the page waiting.
* Measured on a 3.2 GB test database (1.5 million network events, 1 million WAF events), 7-day window:
  WAF part 0.02 s, endpoint part 0.13 s for one IP; country and rule-kind drill-downs about 1 s.

The three indexes are built after the update, in the background, without blocking the console
(Administration → Database shows the progress). Until they are ready the endpoint panel can still be slow or
show the time-limit message; the WAF part is fast at once.

## 2. Some APIs were slow

Every GET endpoint (278) was timed on the test database. The slow ones that were the server's fault:

* **Cloud monitoring → Cost** (overview, by service, savings): the rows were added up in Python, one query per
  resource for the usage signals. Now the database adds them up and the signals come from three queries.
* **Dashboards → data sources / field values**: ran `SELECT DISTINCT` over whole event tables on every open.
  Now bounded to recent data and cached for two minutes.

If pages are still slow on your server after this update, please open **Administration → Database → Slow
queries** and send the list (it needs `pg_stat_statements`; the page says how to switch it on). That list shows
exactly which queries are slow on your data, which a test database cannot.

## 3. Desktop: the mouse wheel zoomed instead of scrolling

On the Desktop page (and the fleet view) the wheel now **scrolls** the canvas up and down, Shift + wheel
scrolls sideways, and lists inside a card scroll normally. **Ctrl + wheel** (or a pinch on a touchpad) zooms,
as in a browser or a map. The + / − / 0 / F keys and the zoom buttons work as before; the hint under the
canvas says so.

## 4. Uninstalling the agent by hand

What was wrong, and what changed:

| Problem | Now |
|---|---|
| The Windows installer's closing "To uninstall" hint (stop the service, remove it, delete the folder) left the firewall rules and the blocked-program redirects — blocked programs stayed blocked. | The installer points to the complete uninstaller, `C:\sentinel-agent\uninstall.ps1`. |
| `setup.sh --uninstall` on Linux only stopped the service and deleted the binary. | It runs the complete uninstaller (saved copy, else the server's). `--keep-config` keeps the enrollment. |
| The GuardLynx VPN tunnel set up by the installer stayed (`wg-quick@guardlynx` / `openvpn-client@guardlynx`; Windows: WireGuard tunnel service `guardlynx`, OpenVPN `config-auto\guardlynx.ovpn`). | Removed by both uninstallers. WireGuard / OpenVPN themselves stay installed. |
| Windows one-line command: failed quietly in a PowerShell window that was not "Run as administrator"; printed a red execution-policy error on machines with a Group Policy; could not download from an HTTPS server on older Windows (TLS 1.0); could not delete `C:\sentinel-agent` when the window was opened in that folder; had no keep-config form. | Says clearly when it is not elevated; does not depend on the execution policy; switches on TLS 1.2; leaves the folder first; `$GLKeep=1; ` in front keeps the enrollment. |
| Linux one-line command: a `SERVER_URL` in quotes or with Windows line endings in `.env` broke the download; needed `curl`; `--keep-config` printed "WARNING: still present: /etc/sentinel-agent". | Value cleaned up; falls back to `wget`; the download is checked; no false warning. |

Copy the new command from the **Installation** page → *Uninstall or upgrade an agent by hand* after the update (or from
`src/scripts/UNINSTALL.md`). Machines keep the uninstaller they saved at install time; the one-line command
prefers the server's newer copy whenever the server can be reached.

The changes made with **APM → Configure** to web / app / database servers are not undone by an uninstall
(they work without the agent). Roll them back on the APM page first if you want them gone.

## Upgrade the server

```bash
# bash, on the GuardLynx server (Linux)
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.5.5.zip --yes
```

Windows server (PowerShell, as Administrator): see `WINDOWS.md` — `Expand-Archive ..\guardlynx-server-update-v9.5.5.zip`.

Then press Ctrl + F5 once in the browser so the new console is loaded.

## What was tested, and what was not

* WAF drill-down: API tests on PostgreSQL 16 (WAF figures without the endpoint part; the endpoint call finds
  the processes and the file changed next to a connection, and ignores one changed hours earlier; a query that
  runs out of time is reported, not an error), console tests, and timings on the 3.2 GB database.
* Desktop wheel: console tests for scroll, Shift + wheel, Ctrl + wheel and inner lists.
* Uninstall, Linux: the one-line command run for real on a stand-in install in five situations (server copy,
  keep-config, server down → saved copy, nothing saved → built-in, run twice), plus `setup.sh --uninstall`.
* Uninstall, Windows: **not run on a real Windows machine** (none in the build environment). The command and
  the script were parsed by PowerShell 7.4 and their logic was run with stand-ins for the Windows-only commands
  in four situations. Please run it once on a test PC and send the output if anything is left behind.
* Not measured on your database. The timings above are from a synthetic one of similar shape.
