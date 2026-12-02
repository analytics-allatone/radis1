# RBAC coverage (v9.3 rbac area)

This file lists, for every `/api/v1` endpoint on the rbac branch, what the v9.3 access control does with it.
The release step finishes the "no" rows on the merged tree (other areas changed API files in parallel; this
branch only added a dependency and a filter call where it filtered data).

## Two layers

1. **Module permission — every endpoint (`auth/rbac.py: rbac_guard`, one middleware, no endpoint edits).**
   Each path maps to a module (= sidebar id, `ROUTES`); GET/HEAD = read, other methods = write, with
   `LEVEL_OVERRIDES` for GETs that change something (`/toggle_status`, `/pause-service`, `/restart-service`,
   `/agent-installation-command`, `/vpn/server/enroll-command`) and POST/PUT/DELETEs that only read or touch the
   caller's own workspace (`/dashboards/query`, personal dashboards, `/soc2-report/fleet-pdf`,
   `/response/software/preview`, `/agent-health/profile`, `/agent-updates/jobs/{id}/fetch-log`, WAF checks).
   403 with a clear message when the role lacks the level ("Read-only access: your role 'X' can view WAF but not
   change it." / "Your role 'X' has no access to WAF."). Write denials are audited (`rbac.denied`).
   The guard also refuses any request that **names an agent** the caller cannot see: query `agent_name` /
   `agent` / `agent_names`, paths `/agents/{name}`, `/agent-updates/agents/{name}`,
   `/compliance/posture/{name}/scan`, JSON body `agent_name` / `agent_names` / `agents`.
   The pre-9.3 checks inside endpoints (`verify_admin_token`, `_admin(user)`, …) still apply on top.

2. **Organization + agent-scope data filtering — the "yes" rows (`require()` + `scope_query` / `agent_clause` /
   `keep_row` / `org_clause` in the endpoint).** Principals limited to part of the data — users of a
   non-Default organization, users with a sites / groups / agents scope, and (once another organization owns
   agents) users of the Default organization unless `RBAC_DEFAULT_ORG_UNSEPARATED=allow` — can only call
   "yes" endpoints of modules holding agent data; every "no" endpoint of such a module answers 403
   ("… is not separated per organization yet" / "… is not filtered by agent scope yet"). For tenants every
   "no" endpoint answers 403, whatever the module. Super admins working across all organizations are never
   limited. The console hides modules that would answer 403 (`effective_permissions` in `/me`).

Public / self-authenticating routes (login, 2FA, signup, refresh, `/agent-enroll`, `/scripts/*`, `/binaries/*`,
`/nssm`, WAF gateway link with X-Gateway-Token, one-time-token downloads, VPN profile by token, WAF node bootstrap)
carry no user bearer token and pass the guard untouched (their own authentication applies). `/me*` and `/2fa/*`
are self-service (no module).

## Data-filtered endpoints (done here)

| Endpoint | How |
|---|---|
| `GET /get-agents` | `scope_query(select(Agents))` — list and all counts |
| `GET /existing-groups` | organization of the group + scoped users see only groups in / holding their agents |
| `GET /get-alerts`, `GET /alerts-summary` | `agent_clause(SecurityAlerts.agent_name)`; alerts without an agent only for whole-Default users |
| `GET /overview/summary` | agents, alerts, event timeline (raw SQL `sql_agent_filter`), capacity, deviations / patch rows via the asset's agent; fleet control verdicts empty for limited users |
| `GET /xdr/connections`, `/xdr/flows`, `/xdr/country/{cc}` | rows of the caller's agents; firewall rows only for whole-Default users (Python filter after the existing SQL — the LIMIT applies before the filter) |
| `GET /xdr/summary` | counts with `sql_agent_filter`; firewall counts 0 for limited users |
| `GET /xdr/process` | `ensure_agent`; "other agents ran it" counts visible agents only |
| `GET /xdr/file` | agents and timeline filtered, counts recomputed |
| `GET /compliance/posture` | `scope_query(Agents)` |
| `GET /compliance/inventory` | assets of the caller's agents (assets without an agent: whole-Default only), agent counts |
| `GET /soc2-report/{file,network,process,auth,usb}` | `agent_clause` added to every query's filter list |
| `GET /soc2-report/{category}/events` | `agent_clause` |
| `GET /response/actions`, `GET /response/traces` | `scope_query` (counts too) |
| `GET /response/trace/{id}` | 404 for a trace of an invisible agent / address traces for limited users |
| `POST /response/kill` | `ensure_agent`; limited users cannot scope the follow-up block to all / groups |
| `POST /response/trace` | `ensure_agent`; address (`ip`) traces refused for limited users |
| `GET /response/processes`, `/agent-health`, `POST /agent-health/profile`, `/toggle_status`, `/available-services`, `/pause-service`, `/restart-service`, `DELETE /agents/{name}`, `DELETE /agents/{name}/removal`, `GET /agent-updates/agents/{name}`, `POST /compliance/posture/{name}/scan` | one named agent — checked by the guard |
| `GET /agent-installation-command` | the enrollment token carries the caller's organization; the agent joins it at `/agent-enroll`; 409 for another organization's group name |
| `GET /agent-enroll/pending` | `org_clause(AgentEnrollments.org_id)` |
| `GET /audit-logs` | needs read on Activity Logs (was admin-only) + `org_clause(AuditLogs.org_id)`; every audit entry now carries `org_id` |
| `GET /get-users` | `org_clause(Users.org_id)` |
| `/rbac/*` | organization-aware by design (new) |

## Not reached (module permission only; refused to limited principals until filtered)

Agent-data modules (scoped users and tenants get 403; whole-Default users too once another organization owns
agents, unless `RBAC_DEFAULT_ORG_UNSEPARATED=allow`):
- **Dashboard**: `/api/db/*`, `/db/replication/*`, `/capacity-monitoring/overview`, `/agent-components` — filter by `agent_name`.
- **Identity**: `/identity/*` (AD / PAM per agent; Entra connectors need `entra_connectors.org_id`, column added).
- **Blocking**: `/response/blocking/*`, `/response/blocklist`, `/response/block`, `/response/unblock`, `/response/software*`, `/response/endpoint*`, `/response/policy`, `/response/firewall-commands`, `/response/ip/{ip}`, `/response/deny-list`, `/xdr/country/{cc}/(un)block` — blocklists are fleet-wide today; `blocked_ips.org_id` / `software_blocks.org_id` columns are added and backfilled.
- **APM** `/apm/*`, **AI & data flows** `/aiflows/*`, **Threat intelligence** `/threat/*` (hits per agent), **Integrations / antivirus** `/integrations/*`, `/av/*` (host map per agent), **Agent updates** `/agent-releases*`, `/agent-updates/*` (except the per-agent history), **Dashboards builder** `/dashboards*` (`/dashboards/query` reads any allow-listed table), **Compliance** (everything except posture / inventory: controls, deviations, sources, report, patches, OS benchmark — fleet-wide evaluations), **SOC** `/detections/*` (rules are global).

Organization-level modules (no per-agent data; open to scoped users by their role, refused to tenants):
WAF (`/waf*`), Email security (`/email/*`), Firewall logs (`/syslog/*`, `syslog_sources.org_id` added), Network devices
(`/netmon/*`, `network_devices.org_id` added), Cloud monitoring (`/cloudmon/*`, `cloud_mon_accounts.org_id` added),
Messages (`/channel-accounts*`, `/communication*`, `/teams-login/*`), VAPT (`/vapt/*`), Cloud & SSH keys (`/cloud/*`,
`cloud_accounts.org_id` added), VPN (`/vpn/*`, `vpn_connections.org_id` added), Settings (`/admin/*`), Policies
(`/compliance/routing-rules`, `/compliance/sources`).

Rows created by code that does not set `org_id` (all of the above) land in the Default organization
(`org_id` NULL = Default), which is consistent because tenants cannot reach those endpoints yet.

### Console pages
Read-only rendering is generic (`Access/ReadOnlyScope.js`, applied by `ProtectedRoute` to every page whose
module is "read"): controls whose label starts with a change verb (Save, Delete, Block, Kill, Upgrade, …) are
greyed out with the tooltip "read-only access". Pages owned by other areas still carry their own pre-9.3 role
checks (`me.role === "admin"` …); `me.role` keeps the pre-9.3 role name, so they keep working. Moving them to
`useCan(module)` is part of the release step. Known example: the agent card's **Upgrade** button shows for a
tenant's Org admin but the server answers 403 (Agent updates is not separated yet).

## Every endpoint

Level = what the role needs on the module ("-" = no module: self-service or public). "Org + scope filtered"
= the endpoint narrows its data (or acts on one named agent the guard checks).

| Module | Method | Path | Level | Org + scope filtered |
|---|---|---|---|---|
| (not mapped) | POST | `/agent-enroll` | - | no |
| (not mapped) | GET | `/binaries/{name}` | - | no |
| (not mapped) | GET | `/nssm` | - | no |
| (not mapped) | GET | `/scripts/{name}` | - | no |
| (self / public) | POST | `/2fa/disable` | - | no |
| (self / public) | POST | `/2fa/enable` | - | no |
| (self / public) | POST | `/2fa/setup` | - | no |
| (self / public) | POST | `/login` | - | no |
| (self / public) | POST | `/login/2fa` | - | no |
| (self / public) | GET | `/me` | - | no |
| (self / public) | PUT | `/me` | - | no |
| (self / public) | GET | `/me/dashboard` | - | no |
| (self / public) | PUT | `/me/dashboard` | - | no |
| (self / public) | PUT | `/me/password` | - | no |
| (self / public) | GET | `/rbac/context` | - | yes |
| (self / public) | POST | `/refresh-access-token` | - | no |
| (self / public) | POST | `/signup` | - | no |
| * | GET | `/existing-groups` | read | yes |
| * | GET | `/get-agents` | read | yes |
| * | GET | `/is-valid-agent-name` | read | yes |
| activity | GET | `/audit-logs` | read | yes |
| agent-updates | GET | `/agent-releases` | read | no |
| agent-updates | GET | `/agent-releases/fleet` | read | no |
| agent-updates | GET | `/agent-releases/latest` | read | no |
| agent-updates | POST | `/agent-releases/upload` | write | no |
| agent-updates | DELETE | `/agent-releases/{rid}` | write | no |
| agent-updates | POST | `/agent-releases/{rid}/current` | write | no |
| agent-updates | GET | `/agent-releases/{rid}/download` | read | no |
| agent-updates | GET | `/agent-updates/agents/{name}` | read | yes |
| agent-updates | POST | `/agent-updates/agents/{name}/retry` | write | no |
| agent-updates | GET | `/agent-updates/batches` | read | no |
| agent-updates | POST | `/agent-updates/batches` | write | no |
| agent-updates | GET | `/agent-updates/batches/{bid}` | read | no |
| agent-updates | POST | `/agent-updates/batches/{bid}/{action}` | write | no |
| agent-updates | POST | `/agent-updates/jobs/{job_id}/fetch-log` | read | no |
| agent-updates | GET | `/agent-updates/jobs/{job_id}/log` | read | no |
| agents | POST | `/add-credential` | write | no |
| agents | GET | `/agent-enroll/pending` | read | yes |
| agents | POST | `/agent-enroll/revoke` | write | no |
| agents | GET | `/agent-health` | read | yes |
| agents | POST | `/agent-health/profile` | read | yes |
| agents | GET | `/agent-installation-command` | write | yes |
| agents | DELETE | `/agents/{agent_name}` | write | yes |
| agents | DELETE | `/agents/{agent_name}/removal` | write | yes |
| agents | GET | `/available-services` | read | yes |
| agents | DELETE | `/delete-credential` | write | no |
| agents | GET | `/pause-service` | write | yes |
| agents | GET | `/restart-service` | write | yes |
| agents | GET | `/running_threads` | read | no |
| agents | GET | `/toggle_status` | write | yes |
| aiflows | GET | `/aiflows/blocks` | read | no |
| aiflows | GET | `/aiflows/data-access` | read | no |
| aiflows | GET | `/aiflows/flows` | read | no |
| aiflows | GET | `/aiflows/overview` | read | no |
| aiflows | GET | `/aiflows/providers` | read | no |
| aiflows | PATCH | `/aiflows/providers/{provider_id}` | write | no |
| aiflows | POST | `/aiflows/resolve` | write | no |
| aiflows | POST | `/aiflows/scan` | write | no |
| aiflows | GET | `/aiflows/software-flow` | read | no |
| aiflows | GET | `/aiflows/workstations` | read | no |
| aiflows | GET | `/aiflows/workstations/{agent_name}` | read | no |
| aiflows | PUT | `/aiflows/workstations/{agent_name}` | write | no |
| aiflows | POST | `/aiflows/workstations/{agent_name}/push` | write | no |
| apm | GET | `/apm/alerts` | read | no |
| apm | GET | `/apm/anomalies` | read | no |
| apm | GET | `/apm/capacity` | read | no |
| apm | GET | `/apm/component` | read | no |
| apm | GET | `/apm/components` | read | no |
| apm | POST | `/apm/configure` | write | no |
| apm | GET | `/apm/configure/changes` | read | no |
| apm | POST | `/apm/configure/changes/{change_id}/rollback` | write | no |
| apm | POST | `/apm/db/kill-session` | write | no |
| apm | GET | `/apm/db/sessions` | read | no |
| apm | GET | `/apm/filters` | read | no |
| apm | GET | `/apm/forms` | read | no |
| apm | GET | `/apm/overview` | read | no |
| apm | POST | `/apm/plan` | write | no |
| apm | GET | `/apm/regions` | read | no |
| apm | GET | `/apm/request` | read | no |
| apm | GET | `/apm/requests` | read | no |
| apm | GET | `/apm/requests/{request_id}/evidence` | read | no |
| apm | GET | `/apm/service-map` | read | no |
| apm | GET | `/apm/setup` | read | no |
| apm | GET | `/apm/slos` | read | no |
| apm | POST | `/apm/slos` | write | no |
| apm | DELETE | `/apm/slos/{sid}` | write | no |
| apm | PUT | `/apm/slos/{sid}` | write | no |
| apm | GET | `/apm/slow-queries` | read | no |
| apm | GET | `/apm/sources` | read | no |
| apm | GET | `/apm/transactions` | read | no |
| apm | POST | `/apm/transactions` | write | no |
| apm | DELETE | `/apm/transactions/{tid}` | write | no |
| cloud | GET | `/cloud/accounts` | read | no |
| cloud | POST | `/cloud/accounts` | write | no |
| cloud | DELETE | `/cloud/accounts/{aid}` | write | no |
| cloud | PATCH | `/cloud/accounts/{aid}` | write | no |
| cloud | GET | `/cloud/accounts/{aid}/availability-domains` | read | no |
| cloud | GET | `/cloud/accounts/{aid}/images` | read | no |
| cloud | GET | `/cloud/accounts/{aid}/images/agreements` | read | no |
| cloud | POST | `/cloud/accounts/{aid}/images/subscribe` | write | no |
| cloud | GET | `/cloud/accounts/{aid}/instances` | read | no |
| cloud | GET | `/cloud/accounts/{aid}/shapes` | read | no |
| cloud | GET | `/cloud/accounts/{aid}/subnets` | read | no |
| cloud | POST | `/cloud/accounts/{aid}/test` | write | no |
| cloud | GET | `/cloud/ssh-keys` | read | no |
| cloud | POST | `/cloud/ssh-keys` | write | no |
| cloud | DELETE | `/cloud/ssh-keys/{kid}` | write | no |
| cloud | PATCH | `/cloud/ssh-keys/{kid}` | write | no |
| cloudmon | GET | `/cloudmon/accounts` | read | no |
| cloudmon | POST | `/cloudmon/accounts` | write | no |
| cloudmon | GET | `/cloudmon/accounts/help` | read | no |
| cloudmon | DELETE | `/cloudmon/accounts/{aid}` | write | no |
| cloudmon | PATCH | `/cloudmon/accounts/{aid}` | write | no |
| cloudmon | POST | `/cloudmon/accounts/{aid}/sync` | write | no |
| cloudmon | POST | `/cloudmon/accounts/{aid}/test` | write | no |
| cloudmon | GET | `/cloudmon/catalog` | read | no |
| cloudmon | GET | `/cloudmon/costs/delta` | read | no |
| cloudmon | GET | `/cloudmon/costs/export.csv` | read | no |
| cloudmon | GET | `/cloudmon/costs/export.pdf` | read | no |
| cloudmon | GET | `/cloudmon/costs/summary` | read | no |
| cloudmon | GET | `/cloudmon/costs/thresholds` | read | no |
| cloudmon | PUT | `/cloudmon/costs/thresholds` | write | no |
| cloudmon | GET | `/cloudmon/costs/trend` | read | no |
| cloudmon | GET | `/cloudmon/events` | read | no |
| cloudmon | GET | `/cloudmon/findings` | read | no |
| cloudmon | GET | `/cloudmon/flows` | read | no |
| cloudmon | GET | `/cloudmon/flows/export.csv` | read | no |
| cloudmon | GET | `/cloudmon/inventory` | read | no |
| cloudmon | GET | `/cloudmon/overview` | read | no |
| cloudmon | GET | `/cloudmon/resources/{rid}` | read | no |
| cloudmon | GET | `/cloudmon/resources/{rid}/logs` | read | no |
| cloudmon | GET | `/cloudmon/resources/{rid}/series` | read | no |
| cloudmon | GET | `/cloudmon/services` | read | no |
| cloudmon | GET | `/cloudmon/status` | read | no |
| cloudmon | GET | `/cloudmon/trends` | read | no |
| compliance | DELETE | `/compliance/attestations/{attestation_id}` | write | no |
| compliance | GET | `/compliance/attestations/{attestation_id}/file` | read | no |
| compliance | GET | `/compliance/controls` | read | no |
| compliance | GET | `/compliance/controls/{control_id}` | read | no |
| compliance | GET | `/compliance/controls/{control_id}/attestations` | read | no |
| compliance | POST | `/compliance/controls/{control_id}/attestations` | write | no |
| compliance | GET | `/compliance/dashboard` | read | no |
| compliance | GET | `/compliance/dataflow` | read | no |
| compliance | GET | `/compliance/deviations` | read | no |
| compliance | POST | `/compliance/deviations/{deviation_id}/acknowledge` | write | no |
| compliance | POST | `/compliance/evaluate` | write | no |
| compliance | GET | `/compliance/inventory` | read | yes |
| compliance | GET | `/compliance/os` | read | no |
| compliance | GET | `/compliance/os/report` | read | no |
| compliance | GET | `/compliance/os/report.pdf` | read | no |
| compliance | GET | `/compliance/os/trend` | read | no |
| compliance | GET | `/compliance/os/{agent_name}` | read | no |
| compliance | GET | `/compliance/overview` | read | no |
| compliance | GET | `/compliance/patches` | read | no |
| compliance | GET | `/compliance/patches/builds` | read | no |
| compliance | PUT | `/compliance/patches/builds` | write | no |
| compliance | GET | `/compliance/patches/{agent_name}` | read | no |
| compliance | GET | `/compliance/patches/{agent_name}/export.csv` | read | no |
| compliance | POST | `/compliance/patches/{agent_name}/scan` | write | no |
| compliance | GET | `/compliance/patching` | read | no |
| compliance | GET | `/compliance/posture` | read | yes |
| compliance | POST | `/compliance/posture/{agent_name}/scan` | write | yes |
| compliance | GET | `/compliance/report` | read | no |
| compliance | GET | `/compliance/report-types` | read | no |
| compliance | GET | `/compliance/report.pdf` | read | no |
| compliance | GET | `/compliance/scheduled-report-runs/{run_id}/file` | read | no |
| compliance | GET | `/compliance/scheduled-reports` | read | no |
| compliance | POST | `/compliance/scheduled-reports` | write | no |
| compliance | DELETE | `/compliance/scheduled-reports/{report_id}` | write | no |
| compliance | PUT | `/compliance/scheduled-reports/{report_id}` | write | no |
| compliance | POST | `/compliance/scheduled-reports/{report_id}/run` | write | no |
| compliance | GET | `/compliance/scheduled-reports/{report_id}/runs` | read | no |
| compliance | POST | `/compliance/seed-demo` | write | no |
| compliance | POST | `/compliance/sources/upload-pdf` | write | no |
| compliance / policies | GET | `/compliance/routing-rules` | read | no |
| compliance / policies | GET | `/compliance/sources` | read | no |
| dashboard | GET | `/api/db/data` | read | no |
| dashboard | GET | `/api/db/live` | read | no |
| dashboard | GET | `/api/db/series` | read | no |
| dashboard | GET | `/api/db/started` | read | no |
| dashboard | GET | `/db/replication/candidates` | read | no |
| dashboard | GET | `/db/replication/instance` | read | no |
| dashboard | GET | `/db/replication/pairs` | read | no |
| dashboard | POST | `/db/replication/pairs` | write | no |
| dashboard | DELETE | `/db/replication/pairs/{pid}` | write | no |
| dashboard | PUT | `/db/replication/pairs/{pid}` | write | no |
| dashboard | GET | `/db/replication/pairs/{pid}/history` | read | no |
| dashboard | GET | `/db/replication/summary` | read | no |
| dashboard / agents | GET | `/agent-components` | read | no |
| dashboard / reports | GET | `/capacity-monitoring/overview` | read | no |
| events / soc / overview | GET | `/alerts-summary` | read | yes |
| events / soc / overview | GET | `/get-alerts` | read | yes |
| grafana | GET | `/dashboards` | read | no |
| grafana | POST | `/dashboards` | read | no |
| grafana | GET | `/dashboards/home` | read | no |
| grafana | POST | `/dashboards/import` | read | no |
| grafana | POST | `/dashboards/query` | read | no |
| grafana | GET | `/dashboards/sources` | read | no |
| grafana | DELETE | `/dashboards/{did}` | read | no |
| grafana | GET | `/dashboards/{did}` | read | no |
| grafana | PUT | `/dashboards/{did}` | read | no |
| grafana | POST | `/dashboards/{did}/duplicate` | read | no |
| grafana | GET | `/dashboards/{did}/export` | read | no |
| grafana | PUT | `/dashboards/{did}/home` | read | no |
| grafana | DELETE | `/dashboards/{did}/panels/{pid}/alert` | write | no |
| grafana | POST | `/dashboards/{did}/panels/{pid}/alert` | write | no |
| grafana | GET | `/dashboards/{did}/versions` | read | no |
| grafana | POST | `/dashboards/{did}/versions/{ver}/restore` | read | no |
| identity | POST | `/identity/ad/action` | write | no |
| identity | GET | `/identity/ad/events` | read | no |
| identity | GET | `/identity/ad/inventories` | read | no |
| identity | GET | `/identity/ad/objects` | read | no |
| identity | GET | `/identity/ad/overview` | read | no |
| identity | GET | `/identity/entity/{name}` | read | no |
| identity | GET | `/identity/entra/audit` | read | no |
| identity | GET | `/identity/entra/connectors` | read | no |
| identity | POST | `/identity/entra/connectors` | write | no |
| identity | DELETE | `/identity/entra/connectors/{cid}` | write | no |
| identity | PATCH | `/identity/entra/connectors/{cid}` | write | no |
| identity | POST | `/identity/entra/connectors/{cid}/sync` | write | no |
| identity | POST | `/identity/entra/connectors/{cid}/test` | write | no |
| identity | GET | `/identity/entra/overview` | read | no |
| identity | GET | `/identity/entra/signins` | read | no |
| identity | GET | `/identity/pam/events` | read | no |
| identity | GET | `/identity/pam/inventory/{agent_name}` | read | no |
| identity | GET | `/identity/pam/overview` | read | no |
| identity | GET | `/identity/report` | read | no |
| identity | GET | `/identity/report.pdf` | read | no |
| identity | GET | `/identity/rules` | read | no |
| identity | POST | `/identity/scan` | write | no |
| identity | GET | `/identity/summary` | read | no |
| integrations | GET | `/av/agent/{agent_name}` | read | no |
| integrations | GET | `/av/connectors` | read | no |
| integrations | POST | `/av/connectors` | write | no |
| integrations | DELETE | `/av/connectors/{cid}` | write | no |
| integrations | PATCH | `/av/connectors/{cid}` | write | no |
| integrations | POST | `/av/connectors/{cid}/exclusions` | write | no |
| integrations | GET | `/av/connectors/{cid}/hosts` | read | no |
| integrations | POST | `/av/connectors/{cid}/isolate` | write | no |
| integrations | GET | `/av/connectors/{cid}/policies` | read | no |
| integrations | GET | `/av/connectors/{cid}/quarantine` | read | no |
| integrations | POST | `/av/connectors/{cid}/scan` | write | no |
| integrations | POST | `/av/connectors/{cid}/sync` | write | no |
| integrations | POST | `/av/connectors/{cid}/test` | write | no |
| integrations | POST | `/av/connectors/{cid}/threat-action` | write | no |
| integrations | GET | `/av/detections` | read | no |
| integrations | GET | `/av/hosts/map` | read | no |
| integrations | PUT | `/av/hosts/map` | write | no |
| integrations | DELETE | `/av/hosts/map/{mid}` | write | no |
| integrations | POST | `/av/push` | write | no |
| integrations | GET | `/av/push-results` | read | no |
| integrations | POST | `/av/unpush` | write | no |
| integrations | GET | `/av/vendors` | read | no |
| integrations | GET | `/integrations/summary` | read | no |
| messages | POST | `/add-communication-channels` | write | no |
| messages | GET | `/channel-accounts` | read | no |
| messages | POST | `/channel-accounts` | write | no |
| messages | DELETE | `/channel-accounts/{account_id}` | write | no |
| messages | POST | `/channel-accounts/{account_id}/send` | write | no |
| messages | POST | `/channel-accounts/{account_id}/send-file` | write | no |
| messages | GET | `/communication-channels` | read | no |
| messages | POST | `/communication-channels/{channel_id}/send-webhook` | write | no |
| messages | POST | `/communication/send` | write | no |
| messages | GET | `/communication/test-config` | read | no |
| messages | DELETE | `/delete-communicaiton-channel` | write | no |
| messages | POST | `/teams-login/complete` | write | no |
| messages | POST | `/teams-login/start` | write | no |
| network | GET | `/netmon/devices` | read | no |
| network | POST | `/netmon/devices` | write | no |
| network | DELETE | `/netmon/devices/{device_id}` | write | no |
| network | PUT | `/netmon/devices/{device_id}` | write | no |
| network | POST | `/netmon/devices/{device_id}/backup` | write | no |
| network | GET | `/netmon/devices/{device_id}/config-diff` | read | no |
| network | GET | `/netmon/devices/{device_id}/configs` | read | no |
| network | GET | `/netmon/devices/{device_id}/configs/{config_id}` | read | no |
| network | GET | `/netmon/devices/{device_id}/metrics` | read | no |
| network | POST | `/netmon/devices/{device_id}/poll` | write | no |
| network | GET | `/netmon/overview` | read | no |
| overview / desktop / dashboard | GET | `/overview/summary` | read | yes |
| reports | GET | `/soc2-report/auth` | read | yes |
| reports | GET | `/soc2-report/file` | read | yes |
| reports | POST | `/soc2-report/fleet-pdf` | read | no |
| reports | GET | `/soc2-report/network` | read | yes |
| reports | GET | `/soc2-report/process` | read | yes |
| reports | GET | `/soc2-report/usb` | read | yes |
| reports | GET | `/soc2-report/{category}/events` | read | yes |
| response | POST | `/response/deny-list` | write | no |
| response | POST | `/response/kill` | write | yes |
| response | GET | `/response/processes` | read | yes |
| response | POST | `/response/trace` | write | yes |
| response | GET | `/response/trace/{trace_id}` | read | yes |
| response | GET | `/response/traces` | read | yes |
| response / xdr-blocking | GET | `/response/actions` | read | yes |
| settings | GET | `/admin/sample-data` | read | no |
| settings | POST | `/admin/sample-data/purge` | write | no |
| soc / events | GET | `/detections/rules` | read | no |
| soc / events | PATCH | `/detections/rules/{rule_id}` | write | no |
| soc / events | GET | `/detections/status` | read | no |
| soc / events | POST | `/detections/test` | write | no |
| syslog | GET | `/syslog/events` | read | no |
| syslog | GET | `/syslog/overview` | read | no |
| syslog | POST | `/syslog/repair-timestamps` | write | no |
| syslog | GET | `/syslog/setup/{vendor}` | read | no |
| syslog | GET | `/syslog/sources` | read | no |
| syslog | POST | `/syslog/sources` | write | no |
| syslog | DELETE | `/syslog/sources/{source_id}` | write | no |
| syslog | PUT | `/syslog/sources/{source_id}` | write | no |
| syslog | GET | `/syslog/sources/{source_id}/lines` | read | no |
| syslog | GET | `/syslog/status` | read | no |
| syslog | POST | `/syslog/test` | write | no |
| threat | GET | `/threat/allowlist` | read | no |
| threat | POST | `/threat/allowlist` | write | no |
| threat | DELETE | `/threat/allowlist/{aid}` | write | no |
| threat | POST | `/threat/block` | write | no |
| threat | GET | `/threat/blocks` | read | no |
| threat | POST | `/threat/blocks/{bid}/keep` | write | no |
| threat | POST | `/threat/blocks/{bid}/release` | write | no |
| threat | GET | `/threat/hits` | read | no |
| threat | POST | `/threat/indicators` | write | no |
| threat | DELETE | `/threat/indicators/{iid}` | write | no |
| threat | GET | `/threat/policy` | read | no |
| threat | PUT | `/threat/policy` | write | no |
| threat | GET | `/threat/rules` | read | no |
| threat | POST | `/threat/rules` | write | no |
| threat | GET | `/threat/rules/schema` | read | no |
| threat | POST | `/threat/rules/test` | write | no |
| threat | DELETE | `/threat/rules/{rid}` | write | no |
| threat | PUT | `/threat/rules/{rid}` | write | no |
| threat | GET | `/threat/rules/{rid}/hits` | read | no |
| threat | GET | `/threat/search` | read | no |
| threat | GET | `/threat/sources` | read | no |
| threat | POST | `/threat/sources` | write | no |
| threat | POST | `/threat/sources/feeds` | write | no |
| threat | DELETE | `/threat/sources/{sid}` | write | no |
| threat | PATCH | `/threat/sources/{sid}` | write | no |
| threat | POST | `/threat/sources/{sid}/run` | write | no |
| threat | POST | `/threat/sources/{sid}/test` | write | no |
| threat | GET | `/threat/stats` | read | no |
| threat | GET | `/threat/status` | read | no |
| threat | GET | `/threat/verdict` | read | no |
| users | POST | `/create-user` | write | yes |
| users | DELETE | `/delete-user` | write | yes |
| users | GET | `/get-users` | read | yes |
| users | GET | `/rbac/agents` | read | yes |
| users | GET | `/rbac/catalog` | read | yes |
| users | GET | `/rbac/organizations` | read | yes |
| users | POST | `/rbac/organizations` | write | yes |
| users | DELETE | `/rbac/organizations/{oid}` | write | yes |
| users | PUT | `/rbac/organizations/{oid}` | write | yes |
| users | PUT | `/rbac/organizations/{oid}/agents` | write | yes |
| users | GET | `/rbac/roles` | read | yes |
| users | POST | `/rbac/roles` | write | yes |
| users | DELETE | `/rbac/roles/{rid}` | write | yes |
| users | PUT | `/rbac/roles/{rid}` | write | yes |
| users | GET | `/rbac/scope-options` | read | yes |
| users | GET | `/rbac/sites` | read | yes |
| users | POST | `/rbac/sites` | write | yes |
| users | DELETE | `/rbac/sites/{sid}` | write | yes |
| users | PUT | `/rbac/sites/{sid}` | write | yes |
| users | PUT | `/rbac/sites/{sid}/members` | write | yes |
| users | GET | `/rbac/users` | read | yes |
| users | POST | `/rbac/users` | write | yes |
| users | DELETE | `/rbac/users/{uid}` | write | yes |
| users | PUT | `/rbac/users/{uid}` | write | yes |
| users | POST | `/rbac/users/{uid}/password` | write | yes |
| users | POST | `/rbac/users/{uid}/reset-2fa` | write | yes |
| users | PUT | `/update-user` | write | yes |
| vapt | GET | `/vapt/branding` | read | no |
| vapt | PUT | `/vapt/branding` | write | no |
| vapt | GET | `/vapt/branding/logo` | read | no |
| vapt | GET | `/vapt/overview` | read | no |
| vapt | GET | `/vapt/scans` | read | no |
| vapt | POST | `/vapt/scans` | write | no |
| vapt | GET | `/vapt/scans/{scan_id}` | read | no |
| vapt | POST | `/vapt/scans/{scan_id}/cancel` | write | no |
| vapt | GET | `/vapt/scans/{scan_id}/compare` | read | no |
| vapt | GET | `/vapt/scans/{scan_id}/report` | read | no |
| vapt | GET | `/vapt/scans/{scan_id}/report.pdf` | read | no |
| vapt | GET | `/vapt/screenshots/{shot_id}` | read | no |
| vapt | POST | `/vapt/targets` | write | no |
| vapt | DELETE | `/vapt/targets/{target_id}` | write | no |
| vapt | GET | `/vapt/targets/{target_id}` | read | no |
| vapt | POST | `/vapt/targets/{target_id}/authorisation` | write | no |
| vapt | POST | `/vapt/targets/{target_id}/verify` | write | no |
| vpn | GET | `/vpn/connections` | read | no |
| vpn | POST | `/vpn/connections` | write | no |
| vpn | DELETE | `/vpn/connections/{cid}` | write | no |
| vpn | GET | `/vpn/connections/{cid}` | read | no |
| vpn | PATCH | `/vpn/connections/{cid}` | write | no |
| vpn | POST | `/vpn/connections/{cid}/connect` | write | no |
| vpn | POST | `/vpn/connections/{cid}/disconnect` | write | no |
| vpn | GET | `/vpn/connections/{cid}/events` | read | no |
| vpn | POST | `/vpn/connections/{cid}/test` | write | no |
| vpn | GET | `/vpn/server` | read | no |
| vpn | PUT | `/vpn/server` | write | no |
| vpn | GET | `/vpn/server/enroll-command` | write | no |
| vpn | GET | `/vpn/server/events` | read | no |
| vpn | POST | `/vpn/server/profile-by-token` | write | no |
| vpn | GET | `/vpn/server/profiles` | read | no |
| vpn | POST | `/vpn/server/profiles` | write | no |
| vpn | DELETE | `/vpn/server/profiles/{pid}` | write | no |
| vpn | PATCH | `/vpn/server/profiles/{pid}` | write | no |
| vpn | GET | `/vpn/server/profiles/{pid}/download` | read | no |
| vpn | POST | `/vpn/server/profiles/{pid}/revoke` | write | no |
| vpn | POST | `/vpn/server/start` | write | no |
| vpn | POST | `/vpn/server/stop` | write | no |
| vpn | POST | `/vpn/sidecar/check` | write | no |
| vpn | GET | `/vpn/status` | read | no |
| waf | POST | `/waf-cloud/bootstrap` | write | no |
| waf | GET | `/waf-cloud/bootstrap.sh` | read | no |
| waf | GET | `/waf-cloud/bootstrap/geoip` | read | no |
| waf | GET | `/waf-cloud/bootstrap/geoip/{name}` | read | no |
| waf | POST | `/waf-cloud/bootstrap/progress` | write | no |
| waf | POST | `/waf-cloud/enable-ha` | write | no |
| waf | DELETE | `/waf-cloud/groups/{gid}/lb` | write | no |
| waf | GET | `/waf-cloud/groups/{gid}/lb` | read | no |
| waf | POST | `/waf-cloud/groups/{gid}/lb/dns/apply` | write | no |
| waf | POST | `/waf-cloud/groups/{gid}/lb/dns/plan` | write | no |
| waf | POST | `/waf-cloud/groups/{gid}/nodes` | write | no |
| waf | GET | `/waf-cloud/jobs` | read | no |
| waf | DELETE | `/waf-cloud/jobs/{jid}` | write | no |
| waf | GET | `/waf-cloud/jobs/{jid}` | read | no |
| waf | POST | `/waf-cloud/jobs/{jid}/installer` | write | no |
| waf | POST | `/waf-cloud/jobs/{jid}/remove` | write | no |
| waf | POST | `/waf-cloud/jobs/{jid}/retry` | write | no |
| waf | GET | `/waf-cloud/overview` | read | no |
| waf | POST | `/waf-cloud/preflight` | write | no |
| waf | GET | `/waf-gateway/bundle` | read | no |
| waf | POST | `/waf-gateway/events` | write | no |
| waf | POST | `/waf-gateway/logs` | write | no |
| waf | GET | `/waf-gateway/package` | read | no |
| waf | POST | `/waf-gateway/rollups` | write | no |
| waf | POST | `/waf-gateway/status` | write | no |
| waf | POST | `/waf-gateway/timings` | write | no |
| waf | GET | `/waf-gateway/version` | read | no |
| waf | GET | `/waf/acme/preflight` | read | no |
| waf | POST | `/waf/admin/enable-ha` | write | no |
| waf | POST | `/waf/admin/groups/{gid}/dns/apply` | write | no |
| waf | POST | `/waf/admin/groups/{gid}/dns/plan` | write | no |
| waf | POST | `/waf/admin/groups/{gid}/join-command` | write | no |
| waf | GET | `/waf/admin/groups/{gid}/load` | read | no |
| waf | PATCH | `/waf/admin/groups/{gid}/scaling` | write | no |
| waf | GET | `/waf/admin/nodes` | read | no |
| waf | GET | `/waf/admin/nodes/{nid}/commands` | read | no |
| waf | POST | `/waf/admin/nodes/{nid}/commands` | write | no |
| waf | POST | `/waf/admin/nodes/{nid}/drain` | write | no |
| waf | GET | `/waf/admin/nodes/{nid}/load` | read | no |
| waf | GET | `/waf/admin/scaling` | read | no |
| waf | GET | `/waf/analytics/cache` | read | no |
| waf | GET | `/waf/analytics/dns` | read | no |
| waf | GET | `/waf/analytics/origin` | read | no |
| waf | GET | `/waf/analytics/performance` | read | no |
| waf | GET | `/waf/analytics/requests` | read | no |
| waf | GET | `/waf/analytics/security` | read | no |
| waf | GET | `/waf/analytics/visitors` | read | no |
| waf | GET | `/waf/audit` | read | no |
| waf | GET | `/waf/backend-groups` | read | no |
| waf | POST | `/waf/backend-groups` | write | no |
| waf | DELETE | `/waf/backend-groups/{bid}` | write | no |
| waf | PATCH | `/waf/backend-groups/{bid}` | write | no |
| waf | GET | `/waf/backends` | read | no |
| waf | POST | `/waf/block` | write | no |
| waf | GET | `/waf/certificates` | read | no |
| waf | POST | `/waf/certificates/acme` | write | no |
| waf | POST | `/waf/certificates/self-signed` | write | no |
| waf | POST | `/waf/certificates/sweep` | write | no |
| waf | POST | `/waf/certificates/upload` | write | no |
| waf | DELETE | `/waf/certificates/{cert_id}` | write | no |
| waf | GET | `/waf/certificates/{cert_id}` | read | no |
| waf | PATCH | `/waf/certificates/{cert_id}` | write | no |
| waf | POST | `/waf/certificates/{cert_id}/activate` | write | no |
| waf | GET | `/waf/certificates/{cert_id}/download` | read | no |
| waf | POST | `/waf/certificates/{cert_id}/renew` | write | no |
| waf | POST | `/waf/certificates/{cert_id}/retry` | write | no |
| waf | POST | `/waf/certificates/{cert_id}/verify-dns` | write | no |
| waf | GET | `/waf/config-warnings` | read | no |
| waf | GET | `/waf/dns/changes` | read | no |
| waf | POST | `/waf/dns/changes/{cid}/revert` | write | no |
| waf | GET | `/waf/dns/kinds` | read | no |
| waf | GET | `/waf/dns/providers` | read | no |
| waf | POST | `/waf/dns/providers` | write | no |
| waf | DELETE | `/waf/dns/providers/{pid}` | write | no |
| waf | PATCH | `/waf/dns/providers/{pid}` | write | no |
| waf | POST | `/waf/dns/providers/{pid}/test` | write | no |
| waf | GET | `/waf/dns/providers/{pid}/zones` | read | no |
| waf | POST | `/waf/dns/providers/{pid}/zones/{zone}/apply` | write | no |
| waf | POST | `/waf/dns/providers/{pid}/zones/{zone}/import` | write | no |
| waf | POST | `/waf/dns/providers/{pid}/zones/{zone}/plan` | write | no |
| waf | GET | `/waf/dns/providers/{pid}/zones/{zone}/records` | read | no |
| waf | GET | `/waf/drilldown` | read | no |
| waf | GET | `/waf/events` | read | no |
| waf | POST | `/waf/events/geo-backfill` | write | no |
| waf | GET | `/waf/events/{event_id}` | read | no |
| waf | GET | `/waf/gateway-groups` | read | no |
| waf | POST | `/waf/gateway-groups` | write | no |
| waf | DELETE | `/waf/gateway-groups/{gid}` | write | no |
| waf | PATCH | `/waf/gateway-groups/{gid}` | write | no |
| waf | GET | `/waf/gateway-logs` | read | no |
| waf | GET | `/waf/gateway/package` | read | no |
| waf | GET | `/waf/gateway/preview` | read | no |
| waf | GET | `/waf/gateways` | read | no |
| waf | POST | `/waf/gateways` | write | no |
| waf | DELETE | `/waf/gateways/{gid}` | write | no |
| waf | PATCH | `/waf/gateways/{gid}` | write | no |
| waf | GET | `/waf/gateways/{gid}/logs/tail` | read | no |
| waf | POST | `/waf/gateways/{gid}/rotate` | write | no |
| waf | GET | `/waf/geo/status` | read | no |
| waf | GET | `/waf/hosts` | read | no |
| waf | POST | `/waf/hosts` | write | no |
| waf | POST | `/waf/hosts/dns-check` | read | no |
| waf | GET | `/waf/hosts/export` | read | no |
| waf | POST | `/waf/hosts/import` | write | no |
| waf | DELETE | `/waf/hosts/{hid}` | write | no |
| waf | PATCH | `/waf/hosts/{hid}` | write | no |
| waf | GET | `/waf/hosts/{hid}/certificates` | read | no |
| waf | GET | `/waf/overview` | read | no |
| waf | DELETE | `/waf/pools/{pool_id}` | write | no |
| waf | PATCH | `/waf/pools/{pool_id}` | write | no |
| waf | GET | `/waf/redirects` | read | no |
| waf | POST | `/waf/redirects` | write | no |
| waf | POST | `/waf/redirects/reorder` | write | no |
| waf | GET | `/waf/redirects/templates` | read | no |
| waf | POST | `/waf/redirects/test` | read | no |
| waf | DELETE | `/waf/redirects/{rid}` | write | no |
| waf | PATCH | `/waf/redirects/{rid}` | write | no |
| waf | POST | `/waf/redirects/{rid}/deploy` | write | no |
| waf | POST | `/waf/redirects/{rid}/undeploy` | write | no |
| waf | DELETE | `/waf/routes/{route_id}` | write | no |
| waf | PATCH | `/waf/routes/{route_id}` | write | no |
| waf | DELETE | `/waf/rules/{rule_id}` | write | no |
| waf | PATCH | `/waf/rules/{rule_id}` | write | no |
| waf | GET | `/waf/sites` | read | no |
| waf | POST | `/waf/sites` | write | no |
| waf | GET | `/waf/sites/cert-candidates` | read | no |
| waf | GET | `/waf/sites/deployment` | read | no |
| waf | DELETE | `/waf/sites/{site_id}` | write | no |
| waf | PATCH | `/waf/sites/{site_id}` | write | no |
| waf | GET | `/waf/sites/{site_id}/backends` | read | no |
| waf | POST | `/waf/sites/{site_id}/backends/test` | write | no |
| waf | POST | `/waf/sites/{site_id}/cache/purge` | write | no |
| waf | GET | `/waf/sites/{site_id}/deployment` | read | no |
| waf | PUT | `/waf/sites/{site_id}/policy` | write | no |
| waf | POST | `/waf/sites/{site_id}/pools` | write | no |
| waf | POST | `/waf/sites/{site_id}/routes` | write | no |
| waf | POST | `/waf/sites/{site_id}/routes/reorder` | write | no |
| waf | GET | `/waf/sites/{site_id}/routing` | read | no |
| waf | POST | `/waf/sites/{site_id}/routing/test` | read | no |
| waf | GET | `/waf/sites/{site_id}/rules` | read | no |
| waf | POST | `/waf/sites/{site_id}/rules` | write | no |
| waf | GET | `/waf/traffic` | read | no |
| waf | POST | `/waf/unblock` | write | no |
| waf | POST | `/waf/url-check` | read | no |
| waf | DELETE | `/waf/url-checks` | write | no |
| waf | GET | `/waf/url-checks` | read | no |
| waf | DELETE | `/waf/url-checks/{check_id}` | write | no |
| xdr-blocking | POST | `/response/block` | write | no |
| xdr-blocking | GET | `/response/blocking/item` | read | no |
| xdr-blocking | GET | `/response/blocking/items` | read | no |
| xdr-blocking | GET | `/response/blocking/overview` | read | no |
| xdr-blocking | POST | `/response/blocking/reblock` | write | no |
| xdr-blocking | POST | `/response/blocking/unblock` | write | no |
| xdr-blocking | GET | `/response/blocklist` | read | no |
| xdr-blocking | GET | `/response/endpoint` | read | no |
| xdr-blocking | POST | `/response/endpoint/push` | write | no |
| xdr-blocking | GET | `/response/firewall-commands` | read | no |
| xdr-blocking | GET | `/response/ip/{ip}` | read | no |
| xdr-blocking | GET | `/response/policy` | read | no |
| xdr-blocking | PUT | `/response/policy` | write | no |
| xdr-blocking | GET | `/response/software` | read | no |
| xdr-blocking | POST | `/response/software-blocks/bulk` | write | no |
| xdr-blocking | POST | `/response/software/block` | write | no |
| xdr-blocking | POST | `/response/software/preview` | read | no |
| xdr-blocking | GET | `/response/software/{rule_id}` | read | no |
| xdr-blocking | POST | `/response/software/{rule_id}/unblock` | write | no |
| xdr-blocking | POST | `/response/unblock` | write | no |
| xdr-blocking | POST | `/xdr/country/{cc}/block` | write | no |
| xdr-blocking | POST | `/xdr/country/{cc}/unblock` | write | no |
| xdr-email | GET | `/email/connectors` | read | no |
| xdr-email | POST | `/email/connectors` | write | no |
| xdr-email | POST | `/email/connectors/test` | write | no |
| xdr-email | DELETE | `/email/connectors/{cid}` | write | no |
| xdr-email | PUT | `/email/connectors/{cid}` | write | no |
| xdr-email | POST | `/email/connectors/{cid}/poll` | write | no |
| xdr-email | POST | `/email/connectors/{cid}/test` | write | no |
| xdr-email | GET | `/email/lists` | read | no |
| xdr-email | POST | `/email/lists` | write | no |
| xdr-email | POST | `/email/lists/delete` | write | no |
| xdr-email | DELETE | `/email/lists/{eid}` | write | no |
| xdr-email | PATCH | `/email/lists/{eid}` | write | no |
| xdr-email | GET | `/email/messages` | read | no |
| xdr-email | GET | `/email/messages/{mid}` | read | no |
| xdr-email | POST | `/email/messages/{mid}/action` | write | no |
| xdr-email | GET | `/email/overview` | read | no |
| xdr-email | GET | `/email/policy` | read | no |
| xdr-email | PUT | `/email/policy` | write | no |
| xdr-email | GET | `/email/quarantine` | read | no |
| xdr-email | POST | `/email/quarantine/bulk` | write | no |
| xdr-email | GET | `/email/setup` | read | no |
| xdr-email | GET | `/email/status` | read | no |
| xdr-email | GET | `/email/top` | read | no |
| xdr-map | GET | `/xdr/connections` | read | yes |
| xdr-map | GET | `/xdr/country/{cc}` | read | yes |
| xdr-map | GET | `/xdr/file` | read | yes |
| xdr-map | GET | `/xdr/flows` | read | yes |
| xdr-map | GET | `/xdr/process` | read | yes |
| xdr-map | GET | `/xdr/summary` | read | yes |
