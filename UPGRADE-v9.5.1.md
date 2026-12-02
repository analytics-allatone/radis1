# GuardLynx v9.5.1 — what changed and how to upgrade

v9.5.1 answers the reports of 10 Nov 2026 after the 9.5.0 upgrade.

| Report | What changed | Where |
|---|---|---|
| **Enable HA has no AWS / Azure / Google Cloud** | The Enable HA window now asks *where the WAF nodes run*: Oracle Cloud, **AWS**, **Azure**, **Google Cloud** or your own servers. For AWS / Azure / Google Cloud: the account (Cloud monitoring → Accounts), the GuardLynx address, the node template, how many nodes to create now (0-4) and how visitors reach them — **your cloud load balancer**, the **GuardLynx LB pair** (virtual IP + both LB node installers at once) or **DNS only** with automatic failover. The VMs are confirmed in the page first (the cloud bills them); nothing is created when any field is wrong. **Manual** active-active groups can now also start behind the GuardLynx LB pair or DNS only (their setup-waf.sh commands carry `--proxy-protocol` for the LB pair). Existing groups: Scaling → **Front door & clouds** as in 9.5.0 | WAF → Admin → **Enable HA** |
| **Oracle: cannot list / kill sessions — "the agent has no running inspector for ALLATONE"** | The agent keeps its database inspectors in memory; an agent restart (the 9.5.0 upgrade, a reboot) stopped them until the credential was saved again. GuardLynx now checks every minute and starts every active inspector an online agent is missing (hand-paused ones stay paused; a failing start is retried after 10 min; audited `monitor.inspector.restore`). DB health → Sessions explains it and has **Start the inspector now**; a Kill that fails for this reason says what to do | DB health → Sessions; automatic |
| **How to update a gateway from the console** | There is no console button: WAF → Gateways shows *update available*, the update runs on the gateway server (`sudo bash update-gateway.sh`, one node at a time). `UPGRADE-v9.5.md` said "WAF → Gateways → Update" — corrected | `UPGRADE-v9.5.md` § 1 |

New endpoints (`API-REFERENCE.md`, 770 endpoints): `GET /waf/frontdoor/options`, `POST /waf/frontdoor/enable-ha`,
`POST /monitor-credentials/restore`; `POST /waf/admin/enable-ha` accepts `front_door` (lb_pair | dns), `lb_pair`,
`dns_failover`, `lb_nodes`.

## Upgrade — server only

Linux - bash on the GuardLynx server:
```bash
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.5.1.zip --yes
```
or unzip `guardlynx-server-update-v9.5.1.zip` over the folder (from 9.4.x / 9.5.0), then `docker compose up -d --build`.

* No database change (no SQL to run), no new Python package, no compose change.
* Agents and WAF gateways stay on 9.5.0 (unchanged). The inspector restart works with every agent version.
* New setting: `MONITOR_KEEPER=0` turns the automatic inspector restart off.

## After the upgrade

* Within a minute of the server start, ARYANFOOD's ALLATONE inspector starts again by itself (or DB health → Sessions →
  **Start the inspector now**). If it does not start, Agents → ARYANFOOD → services → ALLATONE → Edit → **Test** shows why.

## Not tested against real systems

The AWS / Azure / Google Cloud calls ran against fakes of their APIs (as in 9.5.0); the inspector restart against a
stand-in agent.
