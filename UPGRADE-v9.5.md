# GuardLynx v9.5 — what changed and how to upgrade

v9.5 answers the list of 9 Nov 2026.

| Item | What you get | Where |
|---|---|---|
| **Agent events grouped** | The agent's activity grouped by kind — processes, network connections, DNS lookups, files, logins, USB devices — and inside each kind the same events folded into one group (same process, same remote address + port, same DNS name, same file, same user + source, same device). Click a group: counts per action / user / pid / process and its newest events; click an event: every field. **Allow…** (allowlist entry for this agent, counted before Save) and **Block** (software on this agent / group / all, IP with direction / scope / expiry, domain or file to the deny list) on every group; Kill / Trace on process events | Agents → an agent → full view → **Activity** (replaces the flat process list) |
| **Oracle sessions / Kill session** | Fixed: "DPY-6001 Service "aryanfood" is not registered with the listener". Sessions, Kill / Cancel, Explain, the process workflow and Oracle backups connected with the monitor's **name** as the Oracle service; they now connect exactly like the DB inspector (Oracle service name / SID / TNS alias, SYSDBA, wallet). A listener error now says which field to change | DB health → Sessions, APM |
| **APM one-click configure** | Fixed: the nginx change inserted a blank line after every line, and postgresql.conf / my.cnf edits removed the blank line next to a setting (the regular expressions crossed line ends). **Configure now** is also on the component itself (click a web server / database on the overview or service map) | APM → component, APM → Setup |
| **WAF HA on other clouds** | AWS, Azure, Google Cloud nodes (GuardLynx creates the VMs, registers them in your load balancer, removes them), the **GuardLynx LB pair** (nginx TCP + virtual IP, PROXY protocol — any cloud / on-prem), **DNS only** with automatic failover. See `UPGRADE-v9.5-waf-ha.md` | WAF → Admin → group → **Front door & clouds** |
| **Scale-out in 1-1.5 min** | Warm pool of stopped standby nodes (Oracle Cloud), offline NLB registration during the install, 2 s loops, slimmer Podman install | WAF → Admin → group → Scaling → Edit policy → Warm pool |
| **Desktop** | The desktop goes **full screen** on the first click (Esc leaves full screen; Esc again with nothing open closes the desktop); the wallpaper is an **infinite pan / zoom canvas** (wheel / pinch / drag, + − 0 F keys, toolbar); livelier look. The *Fleet at a glance* widget opens **full screen** (agents, detections by severity, events by kind with timeline, compliance, latest detections; Esc closes). XDR → Desktops → a machine opens **full screen** with a new **Map** tab: a zoomable network map (machine → processes → addresses) | Desktop, XDR → Desktops |

`API-REFERENCE.md` (767 endpoints, 56 modules) and `upgrade-v9.5.sql` are regenerated from the code.

## 1. Upgrade — server, then gateways and agents

Linux - bash on the GuardLynx server:
```bash
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.5.0.zip --yes
```
or unzip `guardlynx-server-update-v9.5.0.zip` over the folder (from 9.4.x), then `docker compose up -d --build`.
No new Python packages, no compose changes.

* **Database.** `AUTO_CREATE_TABLES=true` adds the new columns at start. By hand:
  `psql -U <user> -d <db> -f upgrade-v9.5.sql` (additive, idempotent; applied twice to a 9.4 copy, rc 0 both times);
  Alembic `alembic upgrade head` (revision `0015_v95`). No new table.
* **Agents → 9.5.0.** Needed for the Oracle sessions / kill fix and the configure fix (both run on the agent). Linux:
  Administration → Agent updates (Linux 9.5.0 bundled). Windows: build from `guardlynx-agent-9.5.0-windows.zip` with
  `build-and-install.ps1 -BuildOnly` and upload; agents 9.4.2+ upgrade from the console (9.3.4–9.4.1: plug a laptop in or
  install by hand once, see 9.4.2). The Activity view works with every agent version (it reads the events already stored).
* **WAF gateways → 9.5.0** only for the GuardLynx LB pair (stream module + `--role lb` / `--proxy-protocol`). WAF →
  Gateways shows *update available → 9.5.0*; there is no console button — on each gateway server, one node at a time
  (bash, as root, in the gateway folder, e.g. `/opt/guardlynx-waf/gateway`): `sudo bash update-gateway.sh`
  (`--check` only compares; `--zip FILE` with the package from WAF → Gateways → Download gateway package when the
  gateway cannot reach GuardLynx). Other groups can stay on their version.

## 2. New settings (all optional)

Server: `WAF_DNS_FAILOVER` (0 = DNS failover loop off). Scaling policy: `warm_pool`. Group: front door, cloud, DNS failover, LB pair (Front door tab).

## 3. Database changes (additive)

Columns: `waf_gateway_groups.front_door / cloud / dns_failover / dns_state / lb_pair`, `waf_gateways.standby / role`,
`waf_cloud_nodes.pool / pool_state / provider / cm_account_id / provider_spec / provider_state`,
`waf_scaling_policies.warm_pool`. Rule: `WAF-DNS-FAILOVER`.

## 4. Not tested against real systems

AWS / Azure / Google Cloud and the OCI instance start / stop ran against fakes; keepalived failover of the LB pair and live
DNS provider APIs were not exercised; the Oracle fix was tested with the driver's connect arguments (no Oracle database
here); full screen was checked in Chromium (iPhone Safari has no Fullscreen API: the button hides). Details in
`UPGRADE-v9.5-waf-ha.md` § 6.
