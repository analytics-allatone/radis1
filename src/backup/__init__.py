"""v9.3 backups to cloud buckets (Administration -> Backups).

    signing.py     S3 / GCS V4 presigned URLs, Azure service SAS, OCI PAR bodies (pure, tested against the docs)
    stores.py      per-provider bucket operations the server performs (multipart, verify, list, delete, test)
    schedule.py    next / previous run in a timezone (DST), cron, run window, missed detection
    retention.py   which old backups to delete
    cryptfile.py   AES-256-GCM chunked file format GLXENC1 (same file as agent/collectors/backup_crypt.py
                   and tools/backup-decrypt.py)
    selfbackup.py  RADIS's own backup (pg_dump + .env, certificates, compose file, VPN folder)
    uploader.py    server-side upload of a plan (self-backup)
    restore.py     written restore steps per type (restore is manual)
    service.py     the loop: schedules, the run state machine, alerts
"""
