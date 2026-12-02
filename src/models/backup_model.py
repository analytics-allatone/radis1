"""v9.3 backups to cloud buckets (Administration -> Backups): destinations, policies, runs.

BackupDestinations  one bucket / container: provider oci | s3 | azure | gcs | s3compat (Linode Object
                    Storage, Wasabi, MinIO ...), bucket, prefix, region, endpoint + path-style for
                    S3-compatible stores, storage class and server-side encryption options. Cloud
                    credentials are Fernet-encrypted in credentials_enc (CRED_ENC_KEY) and never
                    returned by the API, never logged, never sent to an agent: agents upload with
                    short-lived signed URLs the server makes (S3 / GCS V4 presigned URLs, Azure SAS,
                    OCI pre-authenticated requests). An OCI destination may reuse the API key of a
                    "Cloud & SSH keys" account (oci_account_id) instead of its own.
BackupPolicies      what / where / when / keep: kind database (an agent's DB service: pg_dump,
                    pg_basebackup, mysqldump, mariabackup, mongodump, RMAN, Data Pump), app (paths of
                    an application server, presets, excludes, quiesce commands) or guardlynx (this
                    server: its database + .env, certificates, compose file, VPN config). Schedule
                    (hourly / daily / weekly / monthly at a time + timezone, or cron), run window,
                    retention (keep last N and/or N days), options (compression, client-side
                    AES-256-GCM, checksum manifest, part size, upload threads). The encryption keys
                    are Fernet-encrypted in encryption_keys_enc ({key_id: key}); a key is shown once.
BackupRuns          one execution: state machine driven by backup/service.py, step log, progress,
                    the objects written (key, size, sha256), the multipart state and retention result.

v9.6.0  A policy's backups form chains: a FULL backup, the INCREMENTAL backups after it and (databases
        with continuous log backup) the LOG backups taken every few minutes. backup_type / chain_id /
        parent_run_id / position / covers_from / covers_to describe a run's place in its chain;
        source_bytes is the size before compression; flags carries what the agent noticed (ransomware
        signals). BackupPolicies.protect holds the retention freeze after a ransomware suspicion.
BackupRestores      one restore to a point in time: the runs it needs (plan), where it is restored to
                    (always beside the original, never over it), state, step log.
"""
from sqlalchemy import Column, Integer, BigInteger, String, Text, Boolean, Float, TIMESTAMP, Index, func
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class BackupDestinations(Base):
    __tablename__ = "backup_destinations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(120), nullable=False, unique=True)
    provider = Column(String(16), nullable=False)                 # oci | s3 | azure | gcs | s3compat
    bucket = Column(String(255), nullable=False)                  # bucket / container
    prefix = Column(String(512))                                  # folder inside the bucket ("guardlynx/")
    region = Column(String(64))                                   # aws / oci / s3compat region
    endpoint = Column(String(512))                                # s3compat: https://us-east-1.linodeobjects.com ...
    path_style = Column(Boolean, nullable=False, default=False)   # s3compat: https://endpoint/bucket/key
    storage_class = Column(String(40))                            # STANDARD_IA / Cool / NEARLINE / InfrequentAccess ...
    sse = Column(String(40))                                      # none | AES256 | aws:kms | kms (provider-specific, see backup/stores.py)
    kms_key_id = Column(String(512))                              # KMS key ARN / OCID / GCS key name
    oci_namespace = Column(String(128))                           # Object Storage namespace (read with the key when blank)
    oci_account_id = Column(Integer)                              # cloud_accounts.id whose API key is reused (oci)
    account_name = Column(String(128))                            # azure storage account / gcs service account e-mail
    config = Column(JSONB)                                        # other non-secret settings
    credentials_enc = Column(Text)                                # Fernet(JSON) - never returned, never logged
    credential_hint = Column(String(160))                         # "access key AKIA...MPLE" - never the secret
    enabled = Column(Boolean, nullable=False, default=True)
    last_test_at = Column(TIMESTAMP(timezone=True))
    last_test_ok = Column(Boolean)
    last_test_error = Column(Text)
    last_test_detail = Column(JSONB)                              # [{step, ok, detail}]
    created_by = Column(String(255))
    updated_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class BackupPolicies(Base):
    __tablename__ = "backup_policies"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(120), nullable=False, unique=True)
    kind = Column(String(16), nullable=False)                     # database | app | guardlynx
    agent_name = Column(String(255))                              # database / app: the agent that runs it
    destination_id = Column(Integer, nullable=False)
    enabled = Column(Boolean, nullable=False, default=True)
    # database: {engine, service_name, method, databases[], schemas[], expdp_mode, oracle_directory, oracle_os_user,
    #            staging_dir, min_free_gb, tool_path}
    # app:      {preset, paths[], excludes[], quiesce_before, quiesce_after, staging_dir, min_free_gb}
    # guardlynx:{include: ["database", "env", "certs", "compose", "vpn"]}
    source = Column(JSONB)
    backup_cred_enc = Column(Text)                                # optional dedicated DB backup user (Fernet JSON {user, password})
    backup_cred_hint = Column(String(160))
    # {mode: manual|hourly|daily|weekly|monthly|cron, minute, time "HH:MM", weekdays [0..6 Mon..Sun], day 1..31, cron, timezone}
    schedule = Column(JSONB)
    run_window = Column(JSONB)                                    # {start: "HH:MM", end: "HH:MM"} in the schedule's timezone
    keep_last = Column(Integer)                                   # keep the newest N successful backups
    keep_days = Column(Integer)                                   # and / or everything younger than N days
    # {compression: "gzip"|"none", level, encrypt: bool, manifest: bool, part_size_mb, upload_threads, url_ttl_minutes}
    options = Column(JSONB)
    encryption_keys_enc = Column(Text)                            # Fernet(JSON {key_id: base64 key}) - never returned after creation
    encryption_key_id = Column(String(32))                        # the key new runs use
    next_run_at = Column(TIMESTAMP(timezone=True))
    last_run_at = Column(TIMESTAMP(timezone=True))
    last_run_state = Column(String(20))
    last_success_at = Column(TIMESTAMP(timezone=True))
    missed_alerted_at = Column(TIMESTAMP(timezone=True))          # BACKUP-MISSED raised for the current gap
    # v9.6.0: {frozen: bool, reason, run_id, at, released_by, released_at} - retention deletes nothing while frozen
    protect = Column(JSONB)
    next_log_at = Column(TIMESTAMP(timezone=True))                # v9.6.0: when the next log backup is due
    verified_at = Column(TIMESTAMP(timezone=True))                # v9.6.0: last integrity check of the objects in the bucket
    created_by = Column(String(255))
    updated_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class BackupRuns(Base):
    __tablename__ = "backup_runs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    policy_id = Column(Integer, nullable=False)
    policy_name = Column(String(120))
    kind = Column(String(16))
    agent_name = Column(String(255))
    destination_id = Column(Integer)
    trigger = Column(String(16), nullable=False, default="manual")   # manual | schedule | retry
    retry_of = Column(Integer)
    # queued | sent | dumping | ready | uploading | completing | verifying | retention | done | failed | cancelled
    state = Column(String(20), nullable=False, default="queued")
    started_at = Column(TIMESTAMP(timezone=True))
    finished_at = Column(TIMESTAMP(timezone=True))
    size_bytes = Column(BigInteger)
    duration_s = Column(Float)
    objects = Column(JSONB)                                       # [{key, size, sha256, role: "backup"|"manifest"}]
    checksum = Column(String(64))                                 # sha256 of the uploaded backup object
    encrypted = Column(Boolean, nullable=False, default=False)
    key_id = Column(String(32))
    artifact = Column(JSONB)                                      # what the agent produced {name, size, sha256, format, tool, ...}
    upload = Column(JSONB)                                        # multipart state {mode, upload_id, part_size, parts {n: etag}, ...}
    progress = Column(JSONB)                                      # {phase, bytes_done, bytes_total, parts_done, parts_total}
    steps = Column(JSONB)                                         # [{t, step, detail}]
    retention = Column(JSONB)                                     # {deleted: [keys], errors: [...]}
    error = Column(Text)
    last_poll_at = Column(TIMESTAMP(timezone=True))
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())
    # v9.6.0 chains (NULL on runs made before 9.6.0: each of those is a full backup and its own chain)
    backup_type = Column(String(12))                              # full | incremental | log
    requested_type = Column(String(12))                           # what the schedule asked for (the agent may fall back to full)
    chain_id = Column(Integer)                                    # id of the chain's full run
    parent_run_id = Column(Integer)                               # the backup this one continues from
    position = Column(JSONB)                                      # engine position: LSN / WAL segments / binary logs / oplog ts / file counts
    covers_from = Column(TIMESTAMP(timezone=True))                # log backups: start of the time range they add
    covers_to = Column(TIMESTAMP(timezone=True))                  # the newest moment this backup can restore to
    source_bytes = Column(BigInteger)                             # size before compression
    flags = Column(JSONB)                                         # {ransomware: {suspected, reasons[], ...}, type_reason}

    __table_args__ = (
        Index("ix_backup_runs_policy", "policy_id", "created_at"),
        Index("ix_backup_runs_state", "state"),
        Index("ix_backup_runs_chain", "policy_id", "chain_id", "id"),
    )


class BackupRestores(Base):
    """v9.6.0: one restore to a point in time, run by an agent beside the original (never over it)."""
    __tablename__ = "backup_restores"

    id = Column(Integer, primary_key=True, autoincrement=True)
    policy_id = Column(Integer, nullable=False)
    policy_name = Column(String(120))
    kind = Column(String(16))
    agent_name = Column(String(255))                              # the agent that restores (may differ from the backup's agent)
    target_time = Column(TIMESTAMP(timezone=True), nullable=False)
    restored_to = Column(TIMESTAMP(timezone=True))                # what the restored copy really contains up to
    plan = Column(JSONB)                                          # {chain_id, runs: [{id, type, key, size, sha256, ...}], engine, method}
    target = Column(JSONB)                                        # {dir, port, start: bool}
    state = Column(String(20), nullable=False, default="queued")  # queued | running | done | failed | cancelled
    progress = Column(JSONB)
    steps = Column(JSONB)
    result = Column(JSONB)                                        # {data_dir, port, socket, connect, next_steps[]}
    error = Column(Text)
    started_at = Column(TIMESTAMP(timezone=True))
    finished_at = Column(TIMESTAMP(timezone=True))
    last_poll_at = Column(TIMESTAMP(timezone=True))
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())

    __table_args__ = (
        Index("ix_backup_restores_policy", "policy_id", "created_at"),
        Index("ix_backup_restores_state", "state"),
    )
