"""v9.3 backup rules. They are raised by backup/service.py (not by a sweep):

    BACKUP-FAILED            a backup run failed (agent error, dump error, upload / verify error)
    BACKUP-MISSED            a scheduled policy produced no successful backup for more than one interval
                             (agent offline, outside the run window, server down, or failing runs)
    BACKUP-RETENTION-ERROR   old backups selected by the retention rule could not be deleted from the bucket
    BACKUP-RANSOMWARE        (v9.6.0) an incremental file backup shows ransomware signals on the source; the policy's
                             retention is frozen so that the clean older backups are not deleted
    BACKUP-TAMPERED          (v9.6.0) the daily check found a backup object missing or with another size in the bucket
    BACKUP-LOG-GAP           (v9.6.0) continuous log backup is behind: the newest restorable moment is too old
"""
BACKUP_RULES = [
    {"rule_id": "BACKUP-FAILED", "name": "Backup failed", "category": "backup", "severity": 4, "technique": "",
     "description": "A database, application-server or RADIS backup run failed; the run's step log in Administration -> Backups -> History has the exact error.",
     "params": {"window_minutes": 60}},
    {"rule_id": "BACKUP-MISSED", "name": "Scheduled backup missed", "category": "backup", "severity": 4, "technique": "",
     "description": "A backup policy's schedule produced no successful backup for more than one interval (agent offline, outside the run window, RADIS down, or every run failing).",
     "params": {"window_minutes": 1440}},
    {"rule_id": "BACKUP-RETENTION-ERROR", "name": "Backup retention error", "category": "backup", "severity": 3, "technique": "",
     "description": "Old backups selected by a policy's retention rule could not be deleted from the bucket (missing delete permission, network).",
     "params": {"window_minutes": 1440}},
    {"rule_id": "BACKUP-RANSOMWARE", "name": "Backup: ransomware suspected on the source", "category": "backup", "severity": 5, "technique": "T1486",
     "description": "An incremental file backup found ransomware signals on the source (a large share of files changed, ransomware file extensions, ransom notes, text files that look encrypted). The backup was kept as evidence and the policy's retention is frozen so the clean older backups stay; release it in Administration -> Backups after checking the machine.",
     "params": {"window_minutes": 60}},
    {"rule_id": "BACKUP-TAMPERED", "name": "Backup object missing or changed in the bucket", "category": "backup", "severity": 5, "technique": "T1490",
     "description": "The daily integrity check found a backup object that RADIS wrote missing from the bucket or with a different size - deleted or overwritten outside RADIS.",
     "params": {"window_minutes": 1440}},
    {"rule_id": "BACKUP-LOG-GAP", "name": "Continuous log backup is behind", "category": "backup", "severity": 4, "technique": "",
     "description": "A policy with continuous log backup has no successful log backup for more than three intervals: a restore could not reach the last minutes.",
     "params": {"window_minutes": 60}},
]
