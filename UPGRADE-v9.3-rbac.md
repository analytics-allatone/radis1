# RADIS 9.3 — organizations, roles and scopes (RBAC)

Administration → **Users** (`/app/access`) now manages real accounts with enterprise access control:

* **Organizations** — isolated tenants. Each has its own agents, agent groups, sites, users, custom roles and
  audit trail; its users never see another organization's data. Everything that existed before 9.3 is in the
  **Default** organization.
* **Roles** — a permission per console menu: *none*, *read* or *write*. Six built-in roles (below) plus custom
  roles per organization (start empty or "copy from" any role).
* **Scope** — which agents a user sees inside their organization: *all*, or only some **sites**, **groups** or
  **agents**. A site is a location (branch, data centre) holding agents directly or through their group.
* **Super admins** see every organization, create organizations and switch between them with the
  organization picker in the header ("All organizations" or one of them).

## What happens at upgrade (automatic, at the first start)

`auth/rbac_bootstrap.py` runs at every start and is idempotent:

1. creates the **Default** organization (`organizations.is_default = true`);
2. creates / refreshes the six built-in roles;
3. puts every existing row of the organization-owned tables in Default (`org_id` filled where NULL);
4. gives every user a role and the scope "all agents":

| Pre-9.3 role (`users.role`) | 9.3 role |
|---|---|
| super_admin | Super admin |
| admin | Org admin (of Default) |
| analyst | Security analyst |
| view_only / viewer | Read-only |

Nothing else changes for existing users: they keep their accounts, passwords, 2FA and sessions. Tokens issued
before the upgrade keep working (the role is re-read from the database on every request). `/me` still returns the
old `role` value, so pages that check it keep working.

Two intentional tightenings: **Read-only** users can no longer call the few endpoints that only checked "signed in"
for changes (they get "Read-only access …"); personal dashboards and widget layouts stay theirs to edit.
**Activity Logs** is readable by Org admins, Auditors and Super admins (it was admin-only; Auditor is new).

## Built-in roles

| Module | Super admin | Org admin | Security analyst | Operator | Read-only | Auditor |
|---|---|---|---|---|---|---|
| Desktop (`desktop`) | write | write | write | read | read | read |
| Overview (`overview`) | write | write | write | read | read | read |
| Dashboard (services, DB health, capacity) (`dashboard`) | write | write | write | write | read | read |
| Agents & installation (`agents`) | write | write | write | write | read | read |
| Groups (`groups`) | write | write | write | write | read | read |
| SOC Center (`soc`) | write | write | write | read | read | read |
| Identity (AD / PAM / Entra) (`identity`) | write | write | write | read | read | read |
| XDR Map (`xdr-map`) | write | write | write | read | read | read |
| Blocking (IP / software / country) (`xdr-blocking`) | write | write | write | read | read | read |
| Email security (`xdr-email`) | write | write | write | none | read | read |
| Response actions (kill, trace, deny-list) (`response`) | write | write | write | none | read | read |
| Firewall Logs (`syslog`) | write | write | write | read | read | read |
| Network Devices (`network`) | write | write | write | write | read | read |
| Events (detections) (`events`) | write | write | write | read | read | read |
| Cloud monitoring (`cloudmon`) | write | write | write | read | read | read |
| Dashboards (builder) (`grafana`) | write | write | write | read | read | read |
| Messages & channels (`messages`) | write | write | write | write | read | read |
| Activity Logs (audit trail) (`activity`) | write | write | none | none | none | read |
| WAF (`waf`) | write | write | write | read | read | read |
| AI & Data Flows (`aiflows`) | write | write | write | read | read | read |
| APM (`apm`) | write | write | write | write | read | read |
| VAPT (`vapt`) | write | write | write | read | read | read |
| Threat intelligence (`threat`) | write | write | write | read | read | read |
| Compliance (`compliance`) | write | write | write | read | read | read |
| SOC2 Reports (`reports`) | write | write | write | read | read | read |
| Policies (`policies`) | write | write | read | read | read | read |
| Integrations & antivirus (`integrations`) | write | write | write | read | read | read |
| Users, roles & organizations (`users`) | write | write | none | none | none | read |
| Settings (administration) (`settings`) | write | write | read | none | none | read |
| Cloud & SSH keys (`cloud`) | write | write | read | read | read | read |
| VPN connections (`vpn`) | write | write | read | read | read | read |
| Agent updates (`agent-updates`) | write | write | read | write | read | read |

* **Super admin** — all of the above in every organization; organizations; switching organization.
* **Org admin** — everything inside their organization, including its users, roles and sites.
* **Security analyst** — investigates and responds (kill, block, trace, acknowledge, antivirus actions); no user
  management or audit log; reads cloud / VPN / agent-update configuration.
* **Operator** — runs the fleet (agents, groups, services, APM, network devices, agent upgrades); reads the rest; no
  response actions.
* **Read-only** — reads every monitoring page, changes nothing; no users, settings or audit log.
* **Auditor** — reads everything including users, roles and the audit trail; changes nothing.

Built-in roles cannot be edited (they are kept current by RADIS); use **Copy into a new role**.

Each role also carries a pre-9.3 *tier* (super_admin / admin / analyst / view_only) that the token's `role` claim
uses for the older admin checks inside endpoints. Custom roles get it automatically: **admin** when the role may
write *Users, roles & organizations*, **analyst** when it may write anything else, **view_only** otherwise. A
token never grants more than its claim: lowering someone's role applies within seconds; raising it applies to
the older checks at their next token refresh (or sign-in).

## How to …

**Create an organization** (super admin): Users → Organizations → *Add organization* (name, optional short id /
slug, contact). Then either
* *Move agents here* — pick agents from other organizations (they leave their site, and their group when it
  belongs to the old organization; their history moves with them), or
* pick the organization in the header switcher and install agents as usual (Agents → Deploy new agent): the
  install command's one-time token carries the organization and the agent joins it when it enrolls.

Then add its users (Users → *Add user*, organization = the new one), typically one **Org admin** who manages the
rest. Deleting an organization is possible once it has no users and no agents.

**Add a user**: Users → *Add user*: name, email, initial password (the server's password policy applies), role,
scope. Users change their password in Settings and turn on 2FA from the sidebar. Admins can *Set password*,
*Reset 2FA* (lost authenticator), *Disable* (sessions stop within seconds) and *Delete* — each confirmed in the page
and written to the activity log.

**Limit a user to some agents**: edit the user → Scope → *Sites*, *Groups* or *Agents*, tick the entries (lists are
searchable). Sites are managed on the Sites tab (name, description, member groups and agents).

**Make a custom role**: Roles → *New role* (or *Copy into a new role* on a built-in) → name, description, set each
menu to none / read / write (section "all" links set a whole section) → *Create role*. *Save role* / *Cancel* while
editing; a role can be deleted when nobody holds it.

## What users see

* The sidebar shows only menus the role can read. A page opened by URL without read access goes to the 403 page.
* A page the role can only read shows a "Read-only access" banner; buttons that change something are greyed out with
  the tooltip "read-only access" (and the server refuses the change with 403 anyway).
* Lists of agents, alerts, XDR connections, posture, SOC2 events, response history, enrollments, users and the audit
  log contain only the caller's organization and scope.
* Modules whose data is **not separated per organization yet** (see RBAC-COVERAGE.md) are hidden for users of other
  organizations and for users limited to some sites / groups / agents, and answer 403 with an explanation. Once a
  second organization owns agents, the Default organization's users are limited the same way unless the server sets
  `RBAC_DEFAULT_ORG_UNSEPARATED=allow` (then Default users keep opening those modules and see every organization's
  agents there, as before 9.3). Super admins on "All organizations" are never limited.

## Server / operations

* **New setting** (optional, `.env` of the `sentinel` container): `RBAC_DEFAULT_ORG_UNSEPARATED` = `deny` (default) | `allow`.
* **Header** `X-Org: <organization id or slug>` selects the organization for super admins (API clients can use
  it too; it is ignored for everyone else; unknown values answer 400). Behind a reverse proxy on another origin,
  allow the `X-Org` request header in CORS (same-origin deployments need nothing).
* Tokens issued from 9.3 on carry an `org` claim (the user's organization).
* **Schema** (additive; created at start with `AUTO_CREATE_TABLES=true`, otherwise by the release SQL):
  * new tables `organizations`, `org_sites`, `roles`, `user_scopes`;
  * new column `org_id` (integer, NULL = Default, indexed) on `users`, `agents`, `agent_groups`,
    `services_credentials`, `agent_enrollments`, `credential_storage`, `waf_sites`, `syslog_sources`,
    `network_devices`, `cloud_accounts`, `cloud_mon_accounts`, `vpn_connections`, `av_connectors`,
    `entra_connectors`, `email_connectors`, `dashboards`, `scheduled_reports`, `alert_routing_rules`,
    `blocked_ips`, `software_blocks`, `db_replication_pairs`, `audit_logs` (audit rows are not backfilled:
    NULL = Default);
  * new column `site_id` on `agents` and `agent_groups`.
* **Known limit**: agent group names are still unique across all organizations (pre-9.3 unique constraint); an
  install command naming another organization's group answers 409 — pick another name.
* Endpoint coverage and what the release step still has to filter: **RBAC-COVERAGE.md**.

## API (all under `/api/v1`, need "Users, roles & organizations": read for GET, write otherwise)

`GET /rbac/catalog` · `GET /rbac/context` (any user) · `GET|POST /rbac/organizations` · `PUT|DELETE /rbac/organizations/{id}`
· `PUT /rbac/organizations/{id}/agents` · `GET /rbac/agents` (super admin) · `GET|POST /rbac/sites` ·
`PUT|DELETE /rbac/sites/{id}` · `PUT /rbac/sites/{id}/members` · `GET|POST /rbac/roles` · `PUT|DELETE /rbac/roles/{id}` ·
`GET|POST /rbac/users` · `PUT|DELETE /rbac/users/{id}` · `POST /rbac/users/{id}/reset-2fa` ·
`POST /rbac/users/{id}/password` · `GET /rbac/scope-options`. `GET /me` adds `role_id`, `role_name`, `role_key`,
`is_super_admin`, `organization`, `home_organization`, `organizations`, `permissions`, `effective_permissions`,
`scope`, `limited`. Every change writes an `rbac.*` audit entry; refused writes write `rbac.denied`.
