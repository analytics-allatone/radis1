# GuardLynx 9.5.3 — indexes for the console's queries, and Administration → Database

9.5.3 fixes **slow pages on a database that has grown**. It changes only the **server**: agents stay on 9.5.2
and WAF gateways on 9.5.0. 9.5.3 contains 9.5.1 and 9.5.2.

## What was wrong

| Problem | Effect | Now |
|---|---|---|
| The endpoint event tables (`network_events`, `process_events`, `auth_events`, `file_events`, `usb_events`, `capacity_monitoring_events`) had **no index on `timestamp`**, only on `(agent_name, timestamp)` | Every "last N hours" query across agents read the **whole table**: the Events pages, the detection sweep (every few seconds), the SOC2 evidence, the overview counters | `(timestamp)` index on each |
| The database / web / app-server monitoring tables (`postgres_db_events`, `mysql_db_events`, `oracle_db_events`, `redis_db_events`, `mongo_db_events`, `web_server_events`, `appserver_events`, `fly_events`) had only single-column indexes (`agent_name`, `service_name`, `severity` …) | "Latest status of this service" (DB Health, agent components, trend charts) read every row of the agent and sorted them | `(agent_name, service_name, timestamp)`, `(agent_name, timestamp)` and `(timestamp)` on each |
| IP drill-down, process history (one PID), process drill-down (one program), newest alerts, Kubernetes / WAF node-metric retention, cloud accounts, AD event kinds, Entra tenants, threat-rule throttling, activity log by action, patches of one agent | Full table reads | One index each, listed on the Database page with the query it serves |
| An index added to a model in a later version was **never built on an upgraded installation** (the startup step adds missing columns, not indexes) | Indexes that exist on a fresh install were missing on yours | The server compares every index the application declares with your database and builds what is missing |
| The composite indexes in `db/timescale.py` were built only with `TIMESCALE_ENABLED=true` | Missing when Timescale was switched off | Built either way |

54 new indexes in total. On the test database (1.5 million connections and processes, 600 000 logins, 300 000 rows per
monitoring table — 3.2 GB), the same statements the console runs:

| Query (as the console runs it) | 9.5.2 | 9.5.3 | 8 KB pages read |
|---|---|---|---|
| Events page: newest connections, all agents | 166 ms | 0.11 ms | 37 780 → 7 |
| Events page: newest processes, all agents | 160 ms | 0.08 ms | 31 991 → 6 |
| Detection sweep: logins of the last 5 minutes | 44 ms | 0.06 ms | 9 076 → 5 |
| IP drill-down: ports used to one IP (7 days) | 157 ms | 0.08 ms | 37 704 → 4 |
| Process history: one PID on one agent | 128 ms | 0.08 ms | 30 026 → 51 |
| Process drill-down: one program on all agents | 90 ms | 1.2 ms | 31 991 → 33 |
| SOC2 evidence: last process event per agent (1 day) | 188 ms | 26 ms | 31 931 → 5 704 |
| DB Health: latest Oracle status of one service | 6.8 ms | 0.08 ms | 3 067 → 4 |
| APM discovery: latest app-server row per service | 26 ms | 0.5 ms | 4 971 → 261 |
| SOC Center: newest alerts | 35 ms | 0.04 ms | 4 687 → 4 |
| Kubernetes event retention | 20 ms | 1.0 ms | 2 667 → 22 |

The 9.5.2 times grow with the table (they read all of it); the 9.5.3 times do not. On a server with tens of millions of
rows that is the difference between seconds per page and milliseconds — and between reading gigabytes and reading a few pages.

The price is on writes: each new index is updated on every insert. Measured on `process_events` (3 new indexes):
inserting 100 000 rows took 0.7–0.8 s before and 1.7–2.0 s after, about 12 microseconds more per row. At 1 000 process
events per second that is about 1 % of one CPU core.

## 1. Upgrade the server

```bash
# bash, on the GuardLynx server (Linux)
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.5.3.zip --yes
```

Windows server (PowerShell, as Administrator): see `WINDOWS.md` — `Expand-Archive ..\guardlynx-server-update-v9.5.3.zip`.

**Nothing else to do.** About 20 seconds after the API starts it builds the missing indexes in the background, one at a
time, with `CREATE INDEX CONCURRENTLY`: the console and the agents keep reading and writing while it runs (no table is
locked; TimescaleDB hypertables are indexed one chunk at a time). Follow it on **Administration → Database**.

How long: on the test database all 54 indexes took 34 seconds, while a writer kept inserting into four of the busiest
tables (slowest insert 56 ms). Expect roughly a minute per 10 million rows of the largest tables, plus some extra disk
(each index is about 10–30 % of its table — check free space first on a nearly full disk).

If you run several API processes, only one builds (PostgreSQL advisory lock). If a build is interrupted (restart,
disk full), the half-built index is dropped and built again at the next start or when you press **Build missing indexes**.

## 2. Installations that manage the schema themselves (`AUTO_CREATE_TABLES=false`)

The server does not build indexes on its own there. Choose one:

* **Alembic** (revision `0016_v953`, builds them `CONCURRENTLY` outside the migration's transaction):

```bash
# bash, on the GuardLynx server
cd ~/sentinel-agent-main && docker compose exec -w /app sentinel-api alembic upgrade head
```

* **SQL for your DBA** — `upgrade-v9.5.3.sql`. Run it with **psql** (it uses `\gset` / `\if` / `\gexec`) and **without**
  `-1` / `--single-transaction` (CREATE INDEX CONCURRENTLY cannot run inside a transaction). Safe to run twice.

```bash
# bash, any machine with psql that reaches the database
psql -h <db host> -U <db user> -d <db name> -f upgrade-v9.5.3.sql
```

* Or press **Build missing indexes** on Administration → Database.
* Or let the server do it: add `DB_AUTO_INDEXES=true` to `.env` and restart.

## 3. Administration → Database (new)

* **Indexes** — every index GuardLynx declares, with the query it serves: Ready, Building (phase and percent, from
  `pg_stat_progress_create_index`), Missing, Failed (with PostgreSQL's error), or Ready under another name (an
  equivalent index, e.g. TimescaleDB's own time index, so it is not built twice). **Build missing indexes** asks for
  confirmation in the page, starts the build in the background and is recorded in the Activity log.
* **Largest tables** — rows, size, sequential vs index scans, dead rows, last vacuum / analyze.
* **Slow queries** — the 15 slowest statements by average time, when `pg_stat_statements` is on (values are shown as
  `$1`, `$2` …). When it is off, the page shows the two steps to turn it on, keeping the libraries already loaded
  (e.g. `timescaledb`).

Who sees it: super admins and org admins (and can build), analysts, operators and auditors (read only). Read-only
users do not see it. A custom role sees it only after you give it Database (read or write) in Users → Roles.

## 4. Settings (optional, `.env`)

| Setting | Default | Meaning |
|---|---|---|
| `DB_AUTO_INDEXES` | follows `AUTO_CREATE_TABLES` | `true` / `false`: build missing indexes automatically after start |
| `DB_INDEX_BUILD_MEM` | `256MB` | `maintenance_work_mem` of the builder's own session (faster builds with more) |
| `DB_INDEX_BUILD_DELAY_SECONDS` | `20` | wait after start before building |

## 5. One more thing the Database page will show you

On plain PostgreSQL (the `setup-all.sh` installation uses `postgres:16`), **the event and metric tables keep every
row**: the 90 / 30-day retention (`EVENT_RETENTION_DAYS`, `METRICS_RETENTION_DAYS`) runs only on TimescaleDB, so these
tables grow without limit. The indexes keep the console fast as they grow, but disk use keeps rising. The Database page
says so and lists the largest tables. Automatic deletion of old rows on plain PostgreSQL is not part of 9.5.3 — it deletes
data, so it will come only when you ask for it.

## 6. What was tested

* The query shapes were taken from the code and from every statement the server test suite runs (2 453 distinct
  statements recorded with `pg_stat_statements`), checked against the existing indexes, then measured with
  `EXPLAIN ANALYZE` on the 3.2 GB test database before and after (table above; 33 statements).
* The upgrade path: a 9.5.2 database with that data, the 9.5.3 start step, then the builder with a writer inserting
  into four busy tables during the build (54 built, 0 failed, 34 s, no blocked insert).
* The builder: a missing index is built, an index left INVALID by an interrupted build is dropped and rebuilt, an
  equivalent index under another name is not duplicated, a second builder waits for the first (advisory lock).
* `upgrade-v9.5.3.sql` run twice with psql on a copy of a 9.5.2 database; Alembic revision syntax.
* The console page at 1440 px (light, zg) and 390 px (dark).

Not tested here: TimescaleDB (the extension is not available in the build environment). The per-chunk statement
(`WITH (timescaledb.transaction_per_chunk)`) follows the TimescaleDB documentation; on Timescale the time-only indexes
already exist (Timescale creates them) and are recognised as such.
