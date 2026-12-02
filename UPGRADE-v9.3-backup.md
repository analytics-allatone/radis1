# RADIS v9.3 — Backups to cloud buckets

New page **Administration → Backups** (`/app/backups`, admin only): backups of the customer's **databases**
(through the agent on / next to the database server), **application-server folders** and **RADIS itself**,
uploaded to **Oracle Cloud Object Storage, Amazon S3, Azure Blob Storage, Google Cloud Storage** or an
**S3-compatible** store (Linode Object Storage, Wasabi, MinIO), with **Backup now** and schedules.

## What is new
* **Destinations** — bucket / container, folder (prefix), region, endpoint + path-style (S3-compatible), storage
  class / tier, server-side encryption (S3 `AES256` / `aws:kms` + key, GCS CMEK, OCI Vault key). Credentials are
  Fernet-encrypted (`CRED_ENC_KEY`), never returned, never logged, **never sent to an agent**. An OCI destination
  can reuse the API key of a *Cloud & SSH keys* account. **Test** writes, reads back and deletes a small object under
  `<prefix>/.guardlynx-test/` and shows every step with the provider's exact error and the permission it needs.
  **Permissions** shows the least-privilege policy for that bucket (below).
* **Uploads with short-lived signed URLs** — the server makes one URL per object / part (S3 SigV4 presigned PUT,
  Google V4 signed URL, Azure service SAS limited to one blob, OCI object-scoped pre-authenticated request) valid for
  the policy's *signed URL lifetime* (default 120 min). Large files go multipart: the server creates the upload, signs
  the parts in batches of 16 (`backup_upload`), re-signs a part the provider refused / that expired (up to 3 times),
  completes it (S3 / GCS CompleteMultipartUpload, Azure Put Block List, OCI PAR commit), checks the object size with
  HEAD, writes `<object>.manifest.json` (sha256, size, tool, key id) and deletes the OCI PAR. The agent streams each
  byte range with `Content-MD5` (checked by S3, S3-compatible, Azure and OCI), 3 tries per part.
* **Policies** — what / where / when / keep:
  * **Database** on an agent, using the credential its DB inspector already holds (Agents → Add credential) or a
    dedicated backup user entered on the policy (encrypted, sent with the command, kept in memory only):
    PostgreSQL `pg_dump -Fc` (one or more databases) or `pg_basebackup -Ft -z -X fetch`; MySQL / MariaDB
    `mysqldump --single-transaction --quick --routines --triggers --events` (gzip) or `mariabackup --backup`;
    MongoDB `mongodump --archive --gzip`; Oracle **RMAN** `BACKUP AS COMPRESSED BACKUPSET DATABASE PLUS ARCHIVELOG`
    (+ control file, spfile) with OS authentication `rman target /`, or **Data Pump** `expdp` (full or schemas).
    Passwords never appear on a command line: a 0600 `PGPASSFILE`, a 0600 `--defaults-extra-file`, a 0600
    `mongodump --config` YAML, a 0600 `expdp parfile` (Windows: ACL reduced to SYSTEM + Administrators with
    `icacls`), deleted as soon as the tool exits. Staging folder (default `/var/tmp/guardlynx-backup` on Linux,
    `C:\ProgramData\GuardLynx\backup-staging` on Windows) with a free-space pre-check (source size from
    `pg_database_size` / `information_schema` / `dbStats` / `dba_segments` × a factor per method, 1 GB minimum,
    ×2 with encryption; *Minimum free GB* on the policy replaces the estimate); a dump is stopped when the staging
    disk falls below 256 MB; the staging folder is deleted after the upload.
  * **Application server**: `.tar.gz` (Linux) / `.zip` (Windows) of chosen paths with exclude patterns; presets for
    WebLogic domain, Tomcat conf + webapps, nginx, Apache httpd, IIS (`appcmd add backup` + `applicationHost.config`,
    Windows only) and custom paths; optional quiesce command before / after (Linux `sh -c`, Windows PowerShell; ASCII).
  * **RADIS itself** (runs in the API, no agent): `pg_dump -Fc` of its database + `.env`, `docker-compose.yml`,
    certificates, `mosquitto.conf`, the `vpn/` folder and a `MANIFEST.txt` with sha256 of every member. WAF gateway
    and VPN connection settings live in the database. **Turn encryption on** — `.env` holds `CRED_ENC_KEY`, the JWT
    secret and the DB / MQTT passwords.
  * **Options**: compression (gzip level), **client-side AES-256-GCM** (format `GLXENC1`, chunked, authenticated per
    chunk and against truncation), checksum manifest, part size, upload threads, URL lifetime.
    The key is generated per policy, **shown once** (Download key file / Copy) and kept by RADIS Fernet-encrypted
    to run the backups; *New key* rotates it for future runs (old keys stay for old backups).
    **If this server (or its `CRED_ENC_KEY`) is lost and you have no copy of the key, the encrypted backups cannot be read.**
* **Schedule** — manual, hourly (every N h at minute M), daily, weekly (weekdays), monthly (day; 31 = last day) at a
  time in a **timezone** (DST handled: a time inside the skipped hour runs at the old offset, a time inside the repeated
  hour runs once; hourly runs in both), or **cron** (5 fields); optional **run window** (overnight windows wrap
  midnight); the form previews the next runs. One run per policy at a time, one per agent, `BACKUP_MAX_CONCURRENT`
  in total. **Retention**: keep the last N successful backups and / or everything younger than N days (either rule
  keeps a backup; the newest good backup is never deleted; only objects RADIS wrote are deleted).
* **History** — per run: state, live progress, size, duration, object keys, sha256, the full step log (server +
  agent steps; Copy / Download .log), **Retry**, **Cancel** (in-page confirm; the agent stops and cleans up, the
  multipart upload is aborted), **Get download link** (signed GET, 15 min) and **written restore steps** per type and
  OS. **Restore is manual by design** — RADIS never overwrites a database or a server.
* **Detection rules** (installed with the defaults): `BACKUP-FAILED` (every failed run), `BACKUP-MISSED` (a schedule
  produced no successful backup for more than one interval), `BACKUP-RETENTION-ERROR` (old objects could not be deleted).

## Server
* **New tables** (created at startup; `tools/upgrade-sql.py` prints the SQL for DBAs): `backup_destinations`,
  `backup_policies`, `backup_runs`. No column changes to existing tables.
* **API image**: the Dockerfile installs `postgresql-client-16` from the PostgreSQL apt repository (the bundled
  TimescaleDB is PostgreSQL 16 and `pg_dump` must be at least the server's version). Using another PostgreSQL major
  for RADIS: `docker compose build --build-arg PG_CLIENT_MAJOR=<major> sentinel-api`. The self-backup refuses
  an older pg_dump with that message.
* **docker-compose.yml** mounts, read-only, `./.env`, `./docker-compose.yml`, `./src/infra/certs`,
  `./src/infra/mosquitto/mosquitto.conf` and `./vpn` at `/app/hostcfg` (what the self-backup archives) and a
  `backup-staging` volume at `/app/data/backup-staging`. The API runs as uid 10001: a host file it cannot read (e.g.
  `.env` with mode 600) is skipped with a warning in the run log — Linux - bash as root:
  `setfacl -m u:10001:r .env` (or `chmod 644 .env` if that is acceptable to you).
* **New env keys** (`.env.example`, added by `update.sh`): `BACKUP_ENABLED=1` (0 = no backup loop),
  `BACKUP_MAX_CONCURRENT=3`; optional `BACKUP_HOST_CONFIG_DIR`, `BACKUP_STAGING_DIR`, `BACKUP_PG_DUMP`.
* The loop runs inside the API; with several workers / replicas one process holds a PostgreSQL advisory lock and
  drives all backups, another takes over when it stops. A self-backup interrupted by a restart fails with that
  reason; agent runs are resumed (polling continues) after a server restart.
* **Outbound HTTPS 443** from the server *and* from every agent that backs up, to the bucket's endpoint:
  `objectstorage.<region>.oraclecloud.com`, `<bucket>.s3.<region>.amazonaws.com` (or `s3.<region>.amazonaws.com`),
  `<account>.blob.core.windows.net`, `storage.googleapis.com`, or the S3-compatible endpoint.

Update: Linux - bash as root, in the RADIS folder: `bash update.sh` (it rebuilds the image), then
`docker compose up -d`.

## Agents
* Agent **9.3** has the commands `backup_run`, `backup_upload`, `backup_status`, `backup_cancel`
  (`agent/collectors/backup_agent.py`, registered in `agent/utils/commands.py`). Upgrade agents from Administration →
  Agent updates (Windows: rebuild `window_agent.exe` on the build PC — `cryptography` is already a dependency of
  `oracledb`; it is now listed in `agent/requirements.txt` too). Older agents answer "unsupported command"; the policy
  form flags them.
* The database client tools must be installed **on the agent's machine** (found on PATH, in the policy's *tool folder*,
  `ORACLE_HOME\bin`, or the usual folders: `/usr/pgsql-*/bin`, `/usr/lib/postgresql/*/bin`,
  `C:\Program Files\PostgreSQL\*\bin`, `C:\Program Files\MySQL\MySQL Server *\bin`, `C:\Program Files\MariaDB *\bin`,
  `C:\Program Files\MongoDB\Tools\*\bin`; for PostgreSQL the newest installed version wins over PATH).
  * PostgreSQL: `pg_dump` / `pg_basebackup` of the server's major version or newer. `pg_basebackup` needs a role with
    `REPLICATION` and a `replication` line in `pg_hba.conf` for the agent's address.
  * MySQL / MariaDB: `mysqldump` (or `mariadb-dump`); the user needs `SELECT, SHOW VIEW, TRIGGER, EVENT, LOCK TABLES`
    (+ `PROCESS` on 8.0). `mariabackup` runs only on the database server (it copies data files) and needs `RELOAD,
    PROCESS, LOCK TABLES, BINLOG MONITOR` (MariaDB 10.5+).
  * MongoDB: MongoDB Database Tools (`mongodump` 100.x); role `backup` on `admin`.
  * Oracle **RMAN**: the agent must run on the database server; Linux agents (root) run RMAN as the OS user
    `oracle` (`runuser -u oracle`; change it on the policy), so the staging folder is handed to that user; Windows:
    the agent service account (LocalSystem) must be in the `ORA_DBA` group. The database must be in **ARCHIVELOG**
    mode for `PLUS ARCHIVELOG`. Set `ORACLE_SID` (and `ORACLE_HOME` if the agent's environment lacks it) on the policy.
  * Oracle **Data Pump**: `expdp` writes into a DIRECTORY object (default `DATA_PUMP_DIR`) on the database server; the
    agent reads its path from `ALL_DIRECTORIES` (or the policy's path) and moves the files into staging. The user needs
    `DATAPUMP_EXP_FULL_DATABASE` (full) or owns the schemas, plus `READ, WRITE` on the directory.
* macOS is not supported.

## Least privilege per cloud (also on Destinations → Permissions)
Written from the providers' IAM references; **not applied to a real account in this build** — check in your account.

**AWS S3** (IAM user whose access key you enter; `PREFIX` = the destination's folder):
```json
{"Version": "2012-10-17", "Statement": [
  {"Sid": "GuardLynxBackupList", "Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": "arn:aws:s3:::BUCKET",
   "Condition": {"StringLike": {"s3:prefix": ["PREFIX/*", "PREFIX/"]}}},
  {"Sid": "GuardLynxBackupObjects", "Effect": "Allow",
   "Action": ["s3:PutObject", "s3:GetObject", "s3:DeleteObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"],
   "Resource": "arn:aws:s3:::BUCKET/PREFIX/*"}]}
```
With `aws:kms` add `kms:GenerateDataKey`, `kms:Decrypt` on the key. Consider S3 Object Lock / versioning on the
bucket so a stolen key cannot erase backups (retention then only adds delete markers).

**S3-compatible**: MinIO and Wasabi accept the same policy for the access key's user; Linode Object Storage: a
*limited* access key with Read/Write on this bucket only.

**Google Cloud Storage** (service account key JSON; signing is done locally, no extra permission):
`gcloud storage buckets add-iam-policy-binding gs://BUCKET --member=serviceAccount:SA_EMAIL --role=roles/storage.objectUser`
(or a custom role: `storage.objects.create/get/delete/list`, `storage.multipartUploads.create/abort/listParts`).
CMEK: the project's Cloud Storage service agent needs `roles/cloudkms.cryptoKeyEncrypterDecrypter` on the key.

**Azure Blob**: a storage account key cannot be narrowed — use a storage account dedicated to backups. RADIS
hands out SAS for one blob (create/write, read or delete) for minutes. Entra ID user-delegation SAS is not supported
in 9.3.

**Oracle Cloud** (the API key's user in group `GuardLynxBackup`):
```
Allow group GuardLynxBackup to read buckets in compartment <c> where target.bucket.name = 'BUCKET'
Allow group GuardLynxBackup to manage objects in compartment <c> where target.bucket.name = 'BUCKET'
Allow group GuardLynxBackup to manage buckets in compartment <c> where all {target.bucket.name = 'BUCKET', request.permission = 'PAR_MANAGE'}
Allow group GuardLynxBackup to read objectstorage-namespaces in tenancy   # only when the namespace field is blank
```
PARs are object-scoped (`ObjectWrite` / `ObjectRead`), expire after the signed-URL lifetime (24 h for a multipart
upload, whose parts are sent through the PAR) and are deleted by RADIS right after the upload.

## Restore (manual)
Every finished run has **Get download link** and **Restore steps** (per type and OS, each command names its shell).
In short:
1. Download: Linux - bash: `curl -fSL -o backup.dump '<link>'` / Windows - PowerShell: `Invoke-WebRequest -Uri '<link>' -OutFile backup.dump`.
2. Check: `sha256sum backup.dump` / `(Get-FileHash -Algorithm SHA256 backup.dump).Hash` = the run's sha256.
3. Encrypted (`.enc`): `python3 tools/backup-decrypt.py decrypt --key-file policy-<id>.key backup.dump.enc backup.dump`
   (needs `pip install cryptography`; the key file you downloaded when encryption was enabled).
4. Then: `pg_restore --create --clean --if-exists -d postgres backup.dump`; `gunzip -c mysqldump.sql.gz | mysql`;
   `mariabackup --prepare` + `--copy-back`; `mongorestore --archive=… --gzip --drop`; RMAN `CATALOG START WITH …;
   RESTORE DATABASE; RECOVER DATABASE;` (as oracle); `impdp … dumpfile=…_%U.dmp`; unpack app archives next to the
   original and copy back what you need; RADIS: restore `.env` (with its `CRED_ENC_KEY`), compose file and
   certificates, then `timescaledb_pre_restore()` → `pg_restore --no-owner` → `timescaledb_post_restore()`.

## Endpoints (all `/api/v1`, admin)
`GET /backups/catalog`, `GET /backups/overview`, `GET /backups/agents`, `GET /backups/sources?agent_name=`,
`GET|POST /backups/destinations`, `PATCH|DELETE /backups/destinations/{id}`, `POST /backups/destinations/{id}/test`,
`POST /backups/schedule/preview`, `GET|POST /backups/policies`, `GET|PATCH|DELETE /backups/policies/{id}`,
`POST /backups/policies/{id}/run`, `POST /backups/policies/{id}/rotate-key`, `GET /backups/runs`,
`GET /backups/runs/{id}`, `GET /backups/runs/{id}/log`, `POST /backups/runs/{id}/retry`, `POST /backups/runs/{id}/cancel`,
`POST /backups/runs/{id}/download-link`, `GET /backups/runs/{id}/restore`. Audit actions `backup.destination.*`,
`backup.policy.*`, `backup.run.*`.

## How the signing formats were checked
* S3 SigV4 presign reproduces the worked example of AWS's *Authenticating Requests: Using Query Parameters*
  (signature `aeeed9bb…d404`) and equals botocore's `S3SigV4QueryAuth` for a PUT with a signed SSE header and
  multipart parameters; a local fake S3 re-verifies every presigned request with independent code.
* Google V4 signed URLs: canonical request / string-to-sign per *V4 signing process with your own program*,
  signature verified with the public half of a generated RSA key.
* Azure service SAS: the 16-field string-to-sign of version 2020-12-06+ per *Create a service SAS*; equal to
  `azure-storage-blob`'s `generate_blob_sas` string-to-sign and signature.
* OCI PAR: `CreatePreauthenticatedRequestDetails` fields and the PAR multipart flow (`opc-multipart: true`, PUT
  `<accessUri><n>`, POST commit, DELETE abort) per Oracle's *Pre-Authenticated Request* documentation.

## Not run against real systems in this build
No real AWS / Azure / Google / Oracle / Linode / Wasabi bucket, no Windows agent, no Oracle, MySQL, MariaDB or
MongoDB server was available: those paths are covered by the documented formats, SDK cross-checks, fake services
and fake tools on PATH. Run end to end in the sandbox: PostgreSQL 16 `pg_dump` through a Linux agent over MQTT and
the RADIS self-backup, both to a local S3-compatible fake (multipart, encryption, retention, download, decrypt).
