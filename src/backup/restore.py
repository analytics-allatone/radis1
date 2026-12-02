"""Written restore steps per backup type. Restore is MANUAL by design: RADIS never overwrites a
database or a server by itself. Every command names the shell it runs in."""
from __future__ import annotations

from typing import Optional

LINUX = "Linux - bash as root"
WIN = "Windows - PowerShell (Run as Administrator)"


def _dl(win: bool, key: str, fname: str) -> dict:
    if win:
        return {"title": "Download the backup", "shell": WIN,
                "commands": [f'Invoke-WebRequest -Uri "<download link>" -OutFile "C:\\restore\\{fname}"'],
                "note": f"Get a download link for {key} (valid a few minutes) from this run, then download it on the target machine."}
    return {"title": "Download the backup", "shell": LINUX,
            "commands": ["mkdir -p /restore && cd /restore", f"curl -fSL -o '{fname}' '<download link>'"],
            "note": f"Get a download link for {key} (valid a few minutes) from this run, then download it on the target machine."}


def _verify(win: bool, fname: str, sha: Optional[str]) -> dict:
    if win:
        return {"title": "Check the checksum", "shell": WIN,
                "commands": [f'(Get-FileHash -Algorithm SHA256 "C:\\restore\\{fname}").Hash.ToLower()'],
                "note": f"Must print {sha or 'the sha256 shown on this run'}."}
    return {"title": "Check the checksum", "shell": LINUX, "commands": [f"sha256sum '/restore/{fname}'"],
            "note": f"Must print {sha or 'the sha256 shown on this run'}."}


def _decrypt(win: bool, fname: str, out: str, policy_id: int, key_id: Optional[str]) -> dict:
    if win:
        return {"title": "Decrypt (AES-256-GCM)", "shell": WIN,
                "commands": ["py -m pip install cryptography",
                             f'py backup-decrypt.py decrypt --key-file "C:\\restore\\policy-{policy_id}.key" "C:\\restore\\{fname}" "C:\\restore\\{out}"'],
                "note": f"backup-decrypt.py is tools/backup-decrypt.py of the RADIS package. Needs the key file of key id {key_id} "
                        "you downloaded when encryption was enabled; without it the backup cannot be read."}
    return {"title": "Decrypt (AES-256-GCM)", "shell": LINUX,
            "commands": ["python3 -m pip install cryptography",
                         f"python3 backup-decrypt.py decrypt --key-file /restore/policy-{policy_id}.key '/restore/{fname}' '/restore/{out}'"],
            "note": f"backup-decrypt.py is tools/backup-decrypt.py of the RADIS package. Needs the key file of key id {key_id} "
                    "you downloaded when encryption was enabled; without it the backup cannot be read."}


def steps(*, kind: str, source: dict, artifact: dict, key: str, os_key: Optional[str], encrypted: bool, key_id: Optional[str],
          policy_id: int, sha256: Optional[str]) -> list[dict]:
    win = os_key == "windows"
    fname = key.rsplit("/", 1)[-1]
    plain = fname[:-4] if encrypted and fname.endswith(".enc") else fname
    out = [_dl(win, key, fname), _verify(win, fname, sha256)]
    if encrypted:
        out.append(_decrypt(win, fname, plain, policy_id, key_id))
    rdir = "C:\\restore" if win else "/restore"
    p = f"C:\\restore\\{plain}" if win else f"/restore/{plain}"
    sh = WIN if win else LINUX
    engine, method = (source.get("engine") or "").lower(), (source.get("method") or "").lower()
    if kind == "guardlynx":
        out += [{"title": "Unpack", "shell": LINUX, "commands": [f"mkdir -p /restore/gl && tar -xf '/restore/{plain}' -C /restore/gl",
                                                                  "cat /restore/gl/MANIFEST.txt"]},
                {"title": "Restore the settings", "shell": LINUX,
                 "commands": ["cd /path/to/guardlynx   # the folder with docker-compose.yml",
                              "cp /restore/gl/config/.env .env && cp /restore/gl/config/docker-compose.yml docker-compose.yml",
                              "cp -r /restore/gl/config/certs/. src/infra/certs/"],
                 "note": ".env holds CRED_ENC_KEY: without the original value no stored secret (cloud keys, DB passwords) can be decrypted."},
                {"title": "Restore the database (TimescaleDB)", "shell": LINUX,
                 "commands": ["docker compose up -d sentinelpg",
                              "docker compose cp /restore/gl/guardlynx-db.dump sentinelpg:/tmp/guardlynx-db.dump",
                              "docker compose exec sentinelpg psql -U \"$DB_USER\" -d postgres -c \"DROP DATABASE IF EXISTS \\\"$DB_NAME\\\"\" -c \"CREATE DATABASE \\\"$DB_NAME\\\"\"",
                              "docker compose exec sentinelpg psql -U \"$DB_USER\" -d \"$DB_NAME\" -c 'CREATE EXTENSION IF NOT EXISTS timescaledb' -c 'SELECT timescaledb_pre_restore()'",
                              "docker compose exec sentinelpg pg_restore -U \"$DB_USER\" -d \"$DB_NAME\" --no-owner /tmp/guardlynx-db.dump",
                              "docker compose exec sentinelpg psql -U \"$DB_USER\" -d \"$DB_NAME\" -c 'SELECT timescaledb_post_restore()'",
                              "docker compose up -d"],
                 "note": "Run `set -a; . ./.env; set +a` first so $DB_USER / $DB_NAME are set. TimescaleDB needs pre/post restore around pg_restore."}]
        return out
    if kind == "app":
        if win:
            out.append({"title": "Unpack next to the original (compare before replacing)", "shell": WIN,
                        "commands": [f'Expand-Archive -Path "{p}" -DestinationPath "C:\\restore\\files"'],
                        "note": "Paths are stored without the drive colon (C/inetpub/...). Stop the service, copy the files you need back, start it."
                                + (" IIS: copy the backup folder to %windir%\\system32\\inetsrv\\backup and run "
                                   "%windir%\\system32\\inetsrv\\appcmd.exe restore backup <name>." if source.get("iis_appcmd") else "")})
        else:
            out.append({"title": "Unpack next to the original (compare before replacing)", "shell": LINUX,
                        "commands": ["mkdir -p /restore/files", f"tar -xpf '{p}' -C /restore/files", "ls -R /restore/files | head"],
                        "note": "Archive names are the absolute paths without the leading '/'. Stop the service, copy back, start it."})
        return out
    if engine == "postgresql" and method == "pg_dump":
        tool = "pg_restore" + (".exe" if win else "")
        many = plain.endswith(".tar")
        cmds = ([f'tar -xf "{p}" -C "{rdir}"'] if many else []) + [
            f'{tool} -h <host> -p 5432 -U <user> -d postgres --create --clean --if-exists "{p if not many else "<one>.dump"}"']
        out.append({"title": "Restore with pg_restore", "shell": sh, "commands": cmds,
                    "note": "--create recreates the database; to restore into an existing empty database use -d <dbname> without --create. "
                            "Use pg_restore of the same or a newer major version."})
    elif engine == "postgresql":
        out.append({"title": "Restore a base backup", "shell": LINUX,
                    "commands": ["systemctl stop postgresql   # the service name differs per install", "mv $PGDATA $PGDATA.old && mkdir -m 700 $PGDATA",
                                 f"tar -xf '{p}' -C /restore && tar -xzf /restore/basebackup/base.tar.gz -C $PGDATA",
                                 "chown -R postgres:postgres $PGDATA && systemctl start postgresql"],
                    "note": "Same PostgreSQL major version and platform as the source."})
    elif engine in ("mysql", "mariadb") and method == "mysqldump":
        if win:
            out.append({"title": "Load the dump", "shell": WIN,
                        "commands": [f'& "C:\\Program Files\\7-Zip\\7z.exe" e "{p}" -oC:\\restore', 'cmd /c "mysql -u root -p < C:\\restore\\mysqldump.sql"']})
        else:
            out.append({"title": "Load the dump", "shell": LINUX, "commands": [f"gunzip -c '{p}' | mysql -u root -p"]})
    elif engine in ("mysql", "mariadb"):
        out.append({"title": "Prepare and copy back (mariabackup)", "shell": LINUX,
                    "commands": [f"mkdir -p /restore/mb && tar -xzf '{p}' -C /restore", "mariabackup --prepare --target-dir=/restore/<path>/mariabackup",
                                 "systemctl stop mariadb && mv /var/lib/mysql /var/lib/mysql.old",
                                 "mariabackup --copy-back --target-dir=/restore/<path>/mariabackup && chown -R mysql:mysql /var/lib/mysql && systemctl start mariadb"]})
    elif engine == "mongodb":
        out.append({"title": "Restore with mongorestore", "shell": sh,
                    "commands": [f'mongorestore --host <host> --port 27017 --username <user> --authenticationDatabase admin --archive="{p}" --gzip --drop']})
    elif engine == "oracle" and method == "rman":
        out.append({"title": "Restore with RMAN (as the oracle OS user)", "shell": sh if win else "Linux - bash as the oracle user",
                    "commands": [f'tar -xf "{p}" -C "{rdir}"', "rman target /",
                                 "RMAN> STARTUP NOMOUNT; RESTORE SPFILE FROM '<restore>/rman/spf_<piece>';",
                                 "RMAN> STARTUP FORCE NOMOUNT; RESTORE CONTROLFILE FROM '<restore>/rman/ctl_<piece>'; ALTER DATABASE MOUNT;",
                                 "RMAN> CATALOG START WITH '<restore>/rman/'; RESTORE DATABASE; RECOVER DATABASE; ALTER DATABASE OPEN RESETLOGS;"],
                    "note": "Follow your DBA runbook; the steps assume the same DBID / host layout."})
    elif engine == "oracle":
        out.append({"title": "Import with Data Pump", "shell": sh,
                    "commands": [f'tar -xzf "{p}" -C "{rdir}"',
                                 "copy the .dmp files into the DATA_PUMP_DIR directory of the target database",
                                 "impdp <user> directory=DATA_PUMP_DIR dumpfile=<name>_%U.dmp full=y logfile=impdp.log"],
                    "note": "impdp prompts for the password (do not put it on the command line)."})
    return out
