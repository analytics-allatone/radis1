# RADIS v9.3 — Events allowlist / suppression

The customer's Events page showed **194,812 events in 24 hours**, almost all *Process Launched
Without Image Name* on `java.exe`, `oracle.exe`, `sppsvc.exe`, `svchost.exe` (ARYANFOOD /
primary01), and asked for "an allowlist so that known-good activity stops flooding Events and
alerts". v9.3 does two things:

1. **Fixes the two Sigma matcher bugs behind most of that noise** (server, `rule_based/sigma_rules/sigma_compiler.py`):
   * `Image|endswith: '\.exe'` (the *Process Launched Without Image Name* rule) was compared on the
     file name with "ends with", so **every** `*.exe` matched. A value that starts with a path
     separator now anchors the file name: only a file literally named `.exe` matches; `\cmd.exe`
     still matches a bare `cmd.exe`, never `xcmd.exe`.
   * `|contains|all` was evaluated as *any of*, so `oracle.exe ORCL` matched *ETW Trace Evasion
     Activity* (it contains "cl"). `|all` now requires every value (in memory and in SQL).

   After the upgrade `java.exe`, `oracle.exe`, `sppsvc.exe` no longer raise those detections at all.
   Detections already stored stay in the history (they age out of the default 24-hour view).

2. Adds the **Events allowlist** (Events → **Allowlist** tab, `/app/events?tab=allowlist`) for
   activity that a rule legitimately flags but that is known-good in this environment
   (`svchost.exe` *Uncommon Svchost Parent Process* on a host whose collector reports no parent,
   the DBA team's scheduled RMAN task, a vendor agent, …).

## How it works

An **entry** has a name, a reason (required), an owner, an optional expiry, enabled / disabled,
a **scope** (all agents · agent groups · sites · chosen agents) and **matchers** — all given
matchers must match (AND); a list matches when any of its values does:

| Matcher | Compared with |
|---|---|
| rule | the detection's rule: stored id (`SIGMA_f208d6d8-…`, `AUTH-BRUTE-FORCE`), bare Sigma id or title, any case |
| category | process · network · file · authentication · usb · ad_event · pam_event |
| severity ≤ | the event's severity (or, with a rule, the detection's) |
| process name | `process_name` and the file name of `process_executable`, any case, globs allowed |
| image path (glob) | `process_executable`. Windows paths (`C:\…`, `\`, `%VAR%`) ignore case and treat `\` and `/` alike; `*` = within one folder, `**` = any depth, `?` = one character; a pattern without a folder compares with the file name |
| sha256 | `process_sha256` / `file_sha256` |
| parent process | `process_parent_name` or the agent's `parent:<name>` tag |
| command line | contains a text, or matches a regular expression (case-insensitive) |
| user | `process_user` / `user_name` / `username`; `svc_oracle` also matches `CORP\svc_oracle` |
| destination IP / CIDR, destination port (`1521`, `8000-8100`), source IP / CIDR | network / authentication fields |
| file path (glob) | `file_path` |
| registry key (glob, any case) | `registry_key` / `registry_path` / `target_object` (when an agent reports them) |
| any field | `field op value` over any event field — the ops of the Threat → Policies editor |

A matcher whose field the event does not carry does not match: an entry for `java.exe` never
silences a network event without a process.

**Action**

* **mute** (default) — stored, hidden from Events (the **Show muted** toggle reveals them, marked
  *muted*), never raises an alert or a notification.
* **drop** — not stored at all; only the entry's counters grow.

**Where it applies**

* Entries **without** a rule matcher act on the **event** at ingest, before the insert
  (`bots/mqtt_consumer.py`): *drop* → the event is not stored; *mute* → stored, but kept out of
  the detection engine, threat-intelligence enrichment and custom policies; a Sigma detection it
  produces is stored muted.
* Entries **with** a rule matcher act on **that rule's detections** (the event is always kept,
  other rules still see it): in the Sigma batch and in `detections.engine.raise_alert` (every
  engine rule: brute force, threat intel, AV, VPN, cloud, …). *drop* → the detection is not
  stored; *mute* → stored with `muted = true`, never notified. Muted Sigma detections are rolled up
  into one row per rule / agent / process per hour, so muted noise does not grow the table.
* **Disable this rule on…** (row menu, or *Disable a rule…* on the tab) is an entry that matches
  only the rule id — for a Sigma rule that is wrong for some agents or groups.

**Counters** — hits are counted in memory and written every 10 seconds (one UPDATE per entry +
one hourly bucket upsert, never one write per event): `hits_total`, `hits_24h`, `last_hit_at`,
the 24-hour sparkline and the 7-day figure on the tab. A hit can take ~10 s to show.

**Changes** apply at once (the API rebuilds the cached matcher; other API workers reload within
15 s). Expired entries stop by themselves. If the allowlist cannot be read, ingest is
**fail-open**: every event is kept.

**Throughput** — the matcher indexes entries by hash and exact process name; the unit benchmark
(`src/tests/test_allowlist_matcher.py::test_benchmark_10k_events_per_second`, 61 entries, 50,000
mixed events, one core) runs at ~45,000 events/s; the test fails below 10,000.

## Creating entries

* **From an event** — on Events, every row has a **⋯** menu (*Details*, *Allowlist…*, *Disable this
  rule on…*); the row title opens the drill-down. *Allowlist…* pre-fills the rule, the source
  event's **image path + SHA-256** (process name when the agent sent no path) and **only this
  agent**; one click switches to *this agent's group* or *all agents*, and *Narrow it with* adds
  the user, parent, command line or addresses of that event. Before Save the drawer shows how many
  stored events of the **last 24 h and 7 days** it would have matched (and, with a rule, that
  rule's detections in scope). The count reads the newest 200,000 events per table; beyond that it
  says "≥".
* **On the Allowlist tab** — *New entry*, *Edit*, enable / disable, delete (confirmed in the page),
  filters (text, drop / mute, active / disabled / expired) kept in the URL.
* **As text** — *Import / export*: one entry per line,
  `name=…; reason=…; action=mute|drop; scope=all|agents:a,b|groups:g|sites:s; rule=…; image=…; sha256=…; expires=YYYY-MM-DD`
  (lists comma-separated, a literal `;` written `\;`, `#` comment lines, keys: name reason owner
  action enabled expires scope kind rule category severity_max process image sha256 parent cmdline
  cmdline_re user dst_ip dst_port src_ip file_path registry_key field). Lines are checked as you
  type; **Check** shows the exact plan (new / changed / unchanged / removed); *Replace the whole
  list* removes entries not in the text after an in-page confirmation. Entries are matched by name;
  an unchanged entry keeps its counters.

Admins and analysts change the allowlist; every other role reads it. Every change is audited:
`events.allowlist.create | update | enable | disable | delete | import` (Administration → Activity
logs) with the entry's matchers, scope and the changed fields.

## Guidance

* **Prefer image path + SHA-256 over a bare process name.** `java.exe` is any file named java.exe
  anywhere; `C:\Oracle\Middleware\jdk\bin\java.exe` + its hash is that one binary. Malware that
  names itself `svchost.exe` is exactly what a name-only entry would hide.
* **Prefer mute over drop.** Muted activity is still stored (investigations, retention, *Show
  muted*); drop only for pure volume (a service that restarts every few seconds).
* **Scope as narrowly as the reason allows** — only this agent, then a group; "all agents" only for
  something true of every host.
* **Use an expiry for temporary exceptions** (a migration, a load test, a vendor upgrade window):
  the entry stops by itself at the end of that day (UTC).
* **Write the reason** a colleague can verify (ticket, team, what was checked). Review the
  *Hits* column: an entry with no hits for weeks is no longer needed; one with a sudden spike
  deserves a look.
* Category or severity alone is refused — it would silence a whole class of activity.
* A rule entry for a windowed engine rule (brute force) is matched on what the alert carries:
  rule, category, severity, agent and the alert's entity (`field entity starts_with svc_backup@`).

## What the customer must do

### Server
1. `git pull`, `docker compose up -d --build sentinel`.
2. Schema (additive, created at startup with `AUTO_CREATE_TABLES=true`, or by the release's
   upgrade SQL — `python tools/upgrade-sql.py`):
   * new tables `event_allowlist`, `event_allowlist_hits` (neither is a hypertable);
   * new columns `security_alerts.muted` (boolean, default false) and
     `security_alerts.allowlist_id` (integer).
3. No new environment key, no new setting.
4. On **plain PostgreSQL** (not TimescaleDB) installations: the startup now creates
   `uq_security_alerts_dedupe` (the failed `CREATE EXTENSION timescaledb` used to roll the index
   back, and without it no Sigma detection was stored). TimescaleDB installations are unaffected.

### Agents, gateway, third-party accounts
Nothing. The allowlist runs on the server; agents keep sending what they send.

## API (all under `/api/v1`, signed in; writes need admin / analyst)

| Method | Path | |
|---|---|---|
| GET | `/events/allowlist` | entries (filters `q`, `action`, `state`, `kind`, `agent`) + counters, sparkline, runtime |
| GET | `/events/allowlist/options` | agents, groups, sites, matcher catalogue, raw ops |
| GET | `/events/allowlist/draft?alert_id=` | pre-filled entry + the detection, its rule and the source event |
| POST | `/events/allowlist/preview` | events of 24 h / 7 d an entry would match (nothing saved) |
| GET | `/events/allowlist/export` | the text lines |
| POST | `/events/allowlist/import` | `{text, mode: merge|sync, dry_run}` → plan, or applied all-or-nothing |
| GET / PUT / PATCH / DELETE | `/events/allowlist/{id}` | read, replace, enable/disable, delete |
| POST | `/events/allowlist` | create (201; 400 lists every problem; 409 duplicate name) |
| GET | `/get-alerts` | new `show_muted`, `muted_only`; rows carry `muted`, `allowlist_id`, `status` |
| GET | `/alerts-summary` | muted detections are not counted; `muted` gives their number |
| GET | `/overview/summary`, `/xdr/summary` | alert counts without muted detections |

## Limits (honest)

* Applies to agent events (process, network, file, authentication, usb, AD, PAM) and to every
  detection; WAF, firewall-syslog and email events are not filtered by it (their own allow lists
  stay where they are).
* Pushing drop rules to the agents (to save bandwidth) is **not** in 9.3: the agent's send path is
  in files this release does not change. Planned as `event_allowlist_sync` (rule-less drop entries
  with image path + hash) in a later version.
* Detections stored before an entry existed are not re-muted retroactively.
* Muted detections are left out of Events, the SOC centre and Overview widgets (`/get-alerts`,
  `/alerts-summary`, `/overview/summary`), the XDR header count and the correlation engine's Sigma
  signals. Custom **Dashboards** (v9.2, *alerts* source and SQL panels) read `security_alerts` as it
  is and still count them — add `muted IS NOT TRUE` to such a panel when it should not.
* The Sigma rule *Uncommon Svchost Parent Process* (and other parent-image rules) still fires when
  the process collector reports no parent — that is what *Disable this rule on…* is for on those
  hosts.
* Not run against the customer's Windows / Oracle hosts: verified with the server test suite,
  events pushed through the real ingest path in the sandbox, and the console in Chromium.
