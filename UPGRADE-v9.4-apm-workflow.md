# RADIS v9.4 — APM process workflow (who calls whom, down to OS processes and DB sessions, with Kill)

New tab **APM → Process workflow** (`/app/apm?tab=workflow&agent=<agent>&wf=<service>`): a live graph of the processes
that make up an application on one host — listener processes (web server, app server / JVM, Forms runtime, DB listener,
database), their children, the connections between them and to other hosts, and on the database side the **DB session**
each connection belongs to — with **Kill** on processes and **Cancel query / Kill session** on DB sessions.

## What is new
* **Graph and list.** Pick the host (agent) and the service: *Every application listener* or one of the TCP listener
  groups the agent discovered (`nginx :80 :443`, `WebLogic (java) :7001`, `Forms runtime`, `PostgreSQL :5432` …).
  Columns: callers → web tier → application → databases / peers → DB services (the inspector's view) → DB sessions →
  the OS processes serving those sessions (PostgreSQL backends, Oracle server processes). Pre-fork workers / backends
  of one parent collapse into one node from 4 on. The **List** view (`view=list`) shows the same data as tables
  (processes, connections, DB sessions) — keyboard and screen-reader friendly; the graph nodes and edges are buttons too.
  * Process node: PID, parent, user, CPU % (sampled 0.25 s), memory (RSS), threads, open connections, listening ports,
    start time, executable, command line, container id / Kubernetes pod uid when the process runs in one (from
    `/proc/<pid>/cgroup` on Linux; the containers area's `container_id` / `k8s_pod` event fields are not required).
  * Edge: protocol / port (with the well-known service name), connection count, TCP states, the client ports,
    **latency p95 from the APM hops when present** (web server upstream time to that `ip:port`, or the database's
    statement mean time for DB edges, last hour) and the **DB sessions behind the connection**. Bytes per connection are
    shown as "not measured" — the OS does not count them per socket.
* **How the join works.**
  * Same host: process ↔ process through the 4-tuple (the other end of `127.0.0.1:50000 → 127.0.0.1:8080` is the
    process owning `127.0.0.1:8080 ← 127.0.0.1:50000`).
  * Host ↔ host: the server resolves the remote address to an agent (agent IPs) and asks **that agent** in peer mode
    "which process owns these sockets" — so `nginx (web01) → java (app01)` is drawn process to process.
  * Process → database: the inspector agent of that database (the agent with a DB credential on Agents → Add
    credential, matched by its host / port) reads **every client session** — idle ones too — and the server attaches
    each session to the connection it belongs to:
    PostgreSQL `pg_stat_activity.client_addr / client_port / pid`, MySQL / MariaDB `PROCESSLIST.HOST` (`ip:port`),
    Oracle `v$session.machine + port` (+ `process` = client OS pid, `v$process.spid` = server process), MongoDB
    `$currentOp` client (running operations only — killOp works on operations, not idle connections).
    `apm_db.ora_live` now also returns `v$session.port` as the client port (it was empty).
  * Timeouts: the workflow agent answers within **10 s**; the peer / DB agents are then asked **in parallel**, 10 s
    each, at most 8. An agent that does not answer, an agent older than 9.4 and an agent outside the caller's RBAC
    scope leave the graph **partial**: a banner names them, their end is drawn as an address.
* **Actions** (every one confirms in the page, nothing on a click alone; disabled on recorded snapshots):
  * Process → **Kill**: the agent's `kill_process` with its safety rules — with the start time the graph showed, the
    agent refuses when the pid now belongs to another process; it never kills itself, PID 0 / 1 / 4 or a
    system-critical program (shown as *refused*); options *also its child processes* and *also block it* (a software
    block on this agent, needs write on Blocking); reason. Recorded in `response_actions` like a console kill, audited
    as `apm.workflow.kill`. Analyst / admin with **write on APM**.
  * Process → **Trace**: the Response area's trace drawer (needs write on Response actions, as before).
  * DB session → **Cancel query** / **Kill session**; DB node → the same for this workflow's sessions on that
    database; connection → **Kill the sessions behind this connection**. Through the inspector's `db_kill_session`
    (ALTER SYSTEM CANCEL SQL / KILL SESSION … IMMEDIATE, pg_cancel_backend / pg_terminate_backend, KILL QUERY / KILL,
    killOp). When the database refuses, the page shows **the exact GRANT** the monitoring user needs. Each session is
    audited (`apm.workflow.db_kill` / `apm.workflow.db_cancel`, with the connection and the reason). **Admin** with
    **write on APM and on DB health (Dashboard module)** — the same admin-only rule as the existing DB Health kill.
* **Record workflow / clock / diff.** *Record workflow* (default **off**, per agent + service, Save / Cancel,
  audited `apm.workflow.settings`) stores the joined graph every **5 minutes** in `apm_workflow_snapshots`. **Recorded**
  + the time picker (`?at=<ISO time>`) shows the workflow as it was at an incident time (the snapshot at or before it);
  **What changed** compares a snapshot with the live workflow now: new / disappeared processes (a restarted process is
  both — new pid and start time) and new / disappeared connections and changed connection counts (compared by process
  name and endpoint, not pid).

## What the customer must do
* **Server**: nothing beyond the release upgrade. The new tables are created at start (additive); for DBAs applying
  schema by hand:
  ```sql
  CREATE TABLE IF NOT EXISTS apm_workflow_settings (id SERIAL PRIMARY KEY, agent_name VARCHAR(255) NOT NULL,
    scope VARCHAR(255) NOT NULL DEFAULT '', label VARCHAR(160), record BOOLEAN NOT NULL DEFAULT false,
    updated_by VARCHAR(255), updated_at TIMESTAMPTZ NOT NULL, last_snapshot_at TIMESTAMPTZ, last_error TEXT,
    CONSTRAINT uq_apm_workflow_target UNIQUE (agent_name, scope));
  CREATE INDEX IF NOT EXISTS ix_apm_workflow_settings_agent_name ON apm_workflow_settings (agent_name);
  CREATE TABLE IF NOT EXISTS apm_workflow_snapshots (id SERIAL PRIMARY KEY, agent_name VARCHAR(255) NOT NULL,
    scope VARCHAR(255) NOT NULL DEFAULT '', taken_at TIMESTAMPTZ NOT NULL, partial BOOLEAN NOT NULL DEFAULT false,
    size_bytes INTEGER NOT NULL DEFAULT 0, summary JSONB, graph JSONB);
  CREATE INDEX IF NOT EXISTS ix_apm_workflow_snap_target_ts ON apm_workflow_snapshots (agent_name, scope, taken_at);
  ```
  `apm_workflow_snapshots` is a plain table (not a hypertable): its size is capped by the recorder itself.
* **Agents**: update to **9.4** on every host of the application (web, app, database servers) — the workflow needs
  the `apm_workflow` command on the agent asked and on the peers; older agents are shown as "older than 9.4".
  Run the agent as root (Linux) / LocalSystem (Windows, the default service account) so it can read every process's
  sockets; otherwise the reply says what was not readable (Linux falls back to `/proc/net/tcp`, Windows to
  `netstat -ano`).
* **Databases** — the sessions come from the DB inspector's own credential (Agents → Add credential). To see the
  client address / port of *other* users' sessions and to kill them:

  | Engine | Read every session (client addr / port) | Cancel / kill |
  |---|---|---|
  | PostgreSQL | `GRANT pg_read_all_stats TO <mon>;` | `GRANT pg_signal_backend TO <mon>;` (superuser sessions: superuser only) |
  | MySQL / MariaDB | `GRANT PROCESS ON *.* TO '<mon>'@'%';` | MySQL 8 `GRANT CONNECTION_ADMIN ON *.* TO '<mon>'@'%';` · 5.7 / MariaDB `GRANT SUPER …` |
  | Oracle (as SYS) | `GRANT SELECT ON V_$SESSION TO <mon>; GRANT SELECT ON V_$PROCESS TO <mon>; GRANT SELECT ON V_$SQLSTATS TO <mon>;` | `GRANT ALTER SYSTEM TO <mon>;` (CANCEL SQL needs 12.1+) |
  | MongoDB | `clusterMonitor` role | `hostManager` (or `killAnySession`) |

  The page shows the exact statement for the user it connects as when the database refuses.

## Settings (environment, optional)
| Key | Default | Meaning |
|---|---|---|
| `APM_WORKFLOW_RECORDER` | `1` | `0` turns the 5-minute recorder off on this API process (the loop also takes an advisory lock, so several API replicas record once) |
| `APM_WORKFLOW_SNAPSHOT_MAX_KB` | `512` | one snapshot's size cap: command lines, statements and client-port lists are cut first, then session nodes beyond 100 |
| `APM_WORKFLOW_RETENTION_DAYS` | `14` | snapshots older than this are deleted |
| `APM_WORKFLOW_MAX_MB` | `256` | total size of all snapshots; the oldest are deleted beyond it |

## API (all under `/api/v1`, RBAC module `apm`; listed in API-REFERENCE.md from the docstrings)
| Method | Path | Who |
|---|---|---|
| GET | `/apm/workflow/targets` | read on APM — agents the caller sees + recorded targets |
| GET | `/apm/workflow?agent_name=&scope=&at=` | read on APM — live graph, or the snapshot at / before `at` |
| GET | `/apm/workflow/snapshots?agent_name=&scope=&hours=` | read on APM |
| GET | `/apm/workflow/diff?agent_name=&scope=&from=&to=now` | read on APM |
| PUT | `/apm/workflow/settings` | analyst / admin, write on APM, audited |
| POST | `/apm/workflow/kill-process` | analyst / admin, write on APM, audited (+ Blocking write for *also block it*) |
| POST | `/apm/workflow/db-kill` | admin, write on APM **and** Dashboard (DB health), audited per session |

`scope` is `''` (every application listener), `ports:80,443`, `names:java,frmweb` or `pids:1234`. The endpoints act on
one named agent and filter the peers by the caller's scope, so they are in RBAC `COVERED` (usable by principals limited
to some sites / groups / agents; agents outside the scope appear as addresses). Agent command: `apm_workflow`
(`agent/collectors/apm_workflow.py`, registered in `collectors/apm_commands.py`); it reads the socket table once,
details only the selected processes (≤ 200), stops detailing at **2 s of CPU** (`partial` says what was skipped) and
reads DB sessions within a 7 s wall budget (≤ 6 services, ≤ 300 sessions each). Every string it returns as an error is
ASCII.

## Limits (honest)
* Tested in the sandbox on Linux only: the real agent command on this host (its own processes, a real PostgreSQL with
  real sessions, a real kill of a client process and a real `pg_cancel_backend`) through MQTT end to end. **Windows**
  (psutil on Win32, `netstat -ano` fallback), **Oracle** (v$session / v$process), **MySQL**, **MongoDB** and
  multi-host joins were verified with fixtures only — no Windows host or Oracle / MySQL / MongoDB server in the sandbox.
* Hosts behind NAT / a load balancer: a connection to a VIP is drawn to the address, not to the backend agent (the
  4-tuple differs on both ends). Kubernetes pods are shown by pod uid (the name needs the containers area).
* Peers are asked one level deep (the agents at the other end of the workflow agent's connections), not recursively.
* Bytes per connection are not measured (the OS keeps no per-socket counters); Redis sessions are not read.
* Recorded snapshots are taken only while *Record workflow* is on; the clock cannot show times before that.
