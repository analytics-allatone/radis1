# GuardLynx 9.6.0 — incremental backups, restore to any second, protection from ransomware

9.6.0 changes **Administration → Backups**. It needs the new **server** and the new **agent 9.6.0** on every
machine that should take incremental / log backups or run a restore. Agents on 9.5 keep taking full backups
as before. WAF gateways stay on 9.5.0. 9.6.0 contains 9.5.3, 9.5.4 and 9.5.5.

## What you asked for, and what it does now

| You asked | 9.6.0 |
|---|---|
| First backup full, then incremental | Policy → **Backup type → Full first, then incremental**. A new full backup starts every N days (default 7). |
| Compressed backups | Every backup is compressed (gzip, or the tool's own compression). History shows the size before and after, e.g. *85.8% smaller than 30 MB*. |
| Time-based restore | New **Restore** tab: pick a date and time **to the second**; GuardLynx works out which backups are needed and builds the copy. |
| Protection from malware | Ransomware detection on file backups with a retention freeze, checksums checked before every restore, a daily check that no backup was deleted or changed in the bucket, and encryption (as before). Details below. |

## Which backups can do what

| Source / method | Incremental | Restore to any second | Restore from the console |
|---|---|---|---|
| PostgreSQL — `pg_basebackup` | Yes: PostgreSQL 17+ incremental base backups; on 16 and older the changes are copied as WAL (needs log backup on) | Yes | Yes |
| MariaDB — `mariabackup` | Yes (changed pages) | Yes (binary logs) | Yes |
| MySQL 8 — `xtrabackup` (new method) | Yes | Yes | Yes |
| Oracle — RMAN | Yes (level 0 / level 1) | Archived logs are backed up | No — restore with RMAN by hand |
| MongoDB — `mongodump` | No | Oplog backups (replica set) | No — by hand |
| Application-server folders | Yes (new and changed files; deleted files are recorded) | No — to any backup | Yes |
| `pg_dump`, `mysqldump`, Data Pump | No — a logical dump is always full | No | By hand (History → run → Restore steps) |
| GuardLynx itself | No | No | By hand |

The policy form only offers what the chosen method can do and says why otherwise. **To get incremental backups
and a restore to any second for a database that is backed up with `pg_dump` or `mysqldump` today, change the
policy's method to `pg_basebackup` / `mariabackup`.**

## How it works

* **Chains.** A full backup, the incremental backups after it and the log backups between them form a chain.
  History shows the type of every run and the chain it belongs to.
* **Log backups** (policy → *Continuous log backup — restore to any second*, every 5 minutes by default) copy
  only the database's own change log: PostgreSQL WAL through a replication slot, MariaDB / MySQL binary logs.
  They are small (about 20 KB each on an idle test database), do not wait for a long backup to finish, and are
  hidden in History unless you tick **Show log backups**. If they fall behind, `BACKUP-LOG-GAP` is raised.
* **Retention** removes whole chains only: a full backup is never deleted while an incremental or log backup
  that needs it is kept. *Keep the last N* counts full + incremental backups.
* **Restore** never overwrites anything. The agent builds a copy in a **new folder**; for a database it starts
  a second instance on **another port** (reachable from the machine itself only), recovered to the second you
  chose. You check it, then take what you need from it. The result lists the exact next steps.

## Protection from malware

1. **Ransomware signals.** Each incremental file backup is compared with the previous one: a large share of
   files changed at once (default 30 %, set per policy), known ransomware file extensions, ransom-note file
   names, text files that suddenly look encrypted. On a hit the backup is still kept (as evidence),
   `BACKUP-RANSOMWARE` (severity 5) is raised and **retention is frozen** — no older, clean backup is deleted
   until an admin presses **Release** on the policy. The Restore tab warns when a plan includes a flagged backup.
2. **Tamper check before restore.** Every object is checked against the size and SHA-256 GuardLynx recorded
   when the backup was taken (kept in GuardLynx's database, not in the bucket). A changed object is refused.
3. **Daily integrity check** of every kept backup in the bucket (**Check the bucket now** does it on demand):
   a missing object or one with another size raises `BACKUP-TAMPERED`.
4. **Encryption** (AES-256-GCM, unchanged) keeps the content unreadable in the bucket.

**Recommended, on the bucket itself:** switch on *versioning* and *object lock / immutability* at your cloud
provider with a lock period no longer than the policy's retention. GuardLynx cannot stop someone who holds the
bucket's own credentials from deleting objects; the bucket can. 9.6.0 does not set object lock for you.

## What you need to do

1. **Update the server.**

   ```bash
   # bash, on the GuardLynx server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.6.0.zip --yes
   ```

   Windows server (PowerShell, as Administrator): see `WINDOWS.md` — `Expand-Archive ..\guardlynx-server-update-v9.6.0.zip`.
   The database gains one table (`backup_restores`) and new columns on `backup_runs` / `backup_policies`
   (added automatically at start; Alembic `0017_v960`; nothing is dropped or rewritten). Existing backups stay
   valid: each is a full backup.

2. **Update the agents** that run backups to 9.6.0: Administration → Agent updates (Linux build included;
   Windows: build `guardlynx-agent-9.6.0-windows.zip` as described in `WINDOWS.md`). A policy whose agent is
   older shows *"Agent 9.5.2 takes full backups only"*; no log backups are queued for it.

3. **Prepare the database** (only for a restore to any second):

   * PostgreSQL — the backup user needs `REPLICATION` and a `replication` line in `pg_hba.conf` (as for
     `pg_basebackup` before); `wal_level = replica` and `max_wal_senders >= 2` (the defaults). GuardLynx
     creates a replication slot named `glx_<policy id>`; PostgreSQL keeps WAL until the agent has copied it.
     Set `max_slot_wal_keep_size` (e.g. `10GB`) so a stopped agent can never fill the disk. Deleting a policy
     does not drop its slot: `SELECT pg_drop_replication_slot('glx_<id>');` (SQL, as a superuser).
   * MariaDB / MySQL — binary logging on (`log_bin`, `server_id`). Backup user: `RELOAD, PROCESS, LOCK TABLES,
     REPLICATION CLIENT` (MariaDB: `BINLOG MONITOR`), `REPLICATION SLAVE`.
   * The machine that restores needs the same major version of the database server installed (it starts the copy).

4. **Edit the policies**: Backup type → *Full first, then incremental*; tick *Continuous log backup* where offered.

## New in the API

`GET /backups/policies/{id}/restore-points`, `POST …/restore-plan`, `POST …/restore`, `GET /backups/restores`,
`GET /backups/restores/{id}`, `POST /backups/restores/{id}/cancel`, `POST /backups/policies/{id}/release-freeze`,
`POST /backups/policies/{id}/verify`; `POST /backups/policies/{id}/run` takes `backup_type`; runs carry
`backup_type`, `chain_id`, `covers_to`, `source_bytes`, `saved_pct`, `flags`. See `API-REFERENCE.md`.

## What was tested, and what was not

**Run for real** on PostgreSQL 16 and MariaDB 10.11 with the real agent code, the real API and an S3-compatible
test bucket: encrypted full backup → changes → log backup → more changes → incremental → log backup; restore to
a second *between* two changes and check that exactly the earlier rows are there (both engines, two moments
each); the original untouched; a modified object refused; a deleted / truncated object found by the integrity
check; whole-chain retention. File backups: full, incremental, a simulated ransomware change (alert, freeze,
nothing deleted, release), restore of the clean state.

**Not run here — please treat as untested until you try them on a test machine:**

* PostgreSQL 17 incremental base backups and `pg_combinebackup` (only PostgreSQL 16 was available; on 16 the
  WAL path is used, which is tested).
* MySQL 8 with Percona XtraBackup; Oracle RMAN level 0 / 1; MongoDB oplog backups.
* Everything on **Windows** agents (the code is written for it; no Windows machine in the build environment).
* PostgreSQL clusters with tablespaces outside the data folder: the console restore refuses them and points
  to the by-hand steps.
* Large databases: the biggest test database was about 30 MB. Restore time grows with the amount of log to replay.
