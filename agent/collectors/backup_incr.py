"""Incremental and continuous-log backups on the agent (v9.6.0), used by backup_agent.py.

A policy's backups form chains: a FULL backup, then INCREMENTAL backups (only what changed since the
previous backup of the chain) and, for databases with "continuous log backup" on, LOG backups taken
every few minutes. LOG backups are what makes a restore to any second possible.

    engine / method          full                               incremental                         log (point in time)
    PostgreSQL pg_basebackup pg_basebackup -Ft -z -X fetch      PostgreSQL 17+: pg_basebackup       WAL through a replication slot
                                                                --incremental=<previous manifest>   (pg_receivewal --endpos <flushed
                                                                (summarize_wal=on); older versions  position>; the segment still being
                                                                take log backups only               written is shipped as it is)
    MariaDB  mariabackup     mariabackup --backup               --incremental-lsn=<previous to_lsn> closed binary logs (FLUSH BINARY
    MySQL    xtrabackup      xtrabackup --backup                --incremental-lsn=<previous to_lsn> LOGS, then the files)
    Oracle   rman            INCREMENTAL LEVEL 0 + archive logs INCREMENTAL LEVEL 1                 BACKUP ARCHIVELOG ALL NOT
                                                                                                    BACKED UP (after ARCHIVE LOG
                                                                                                    CURRENT)
    MongoDB  mongodump       mongodump --oplog                  -                                   oplog entries after the last
                                                                                                    one (replica set)
    files    (app)           every file                         new / changed files + the list of   -
                                                                deleted files

Everything here is compressed (gzip, or the tool's own compression). `source_bytes` is the size before
compression where it is known, so the console can show how much was saved.

Small per-policy state lives in <staging>/glxstate/<policy>.json (last run, file manifest of an app
backup, PostgreSQL backup_manifest, last shipped binary log). When it does not match the previous
backup the server names, the agent takes a FULL backup instead and says why.

File backups also look for ransomware: a large share of files changed since the previous backup,
known ransomware file extensions, ransom-note file names, or text files that suddenly look encrypted
(high entropy). The backup is still taken (it is evidence); the server raises an alert and stops
deleting older backups until an admin confirms.

Every string printed or logged here is ASCII.
"""
from __future__ import annotations

import glob
import gzip
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import tarfile
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

IS_WIN = os.name == "nt"
STATE_DIR = "glxstate"          # not "glx-...": the staging cleanup removes old glx-* job folders
WAL_DIR = "glxwal"
MANIFEST_NAME = ".glx-manifest.json"
SEG_RE = re.compile(r"^[0-9A-F]{24}$")

RANSOM_EXT = {".locked", ".lock", ".encrypted", ".enc", ".crypt", ".crypted", ".cry", ".crypto", ".crinf", ".r5a", ".xrtn",
              ".xtbl", ".locky", ".zepto", ".odin", ".cerber", ".cerber3", ".wallet", ".wncry", ".wnry", ".wcry", ".onion",
              ".aaa", ".abc", ".ecc", ".ezz", ".exx", ".vvv", ".ttt", ".micro", ".mp3x", ".zzz", ".rdm", ".rrk", ".encr",
              ".kraken", ".darkness", ".nochance", ".oops", ".locked1", ".lockbit", ".conti", ".ryk", ".ryuk", ".phobos",
              ".djvu", ".stop", ".makop", ".dharma", ".medusa", ".akira", ".blackcat", ".royal", ".hive", ".play"}
RANSOM_NOTES = re.compile(r"(read[_ -]?me.*(decrypt|restore|files)|how[_ -]?to[_ -]?(decrypt|restore|recover)|decrypt[_ -]?(instructions|files)"
                          r"|restore[_ -]?my[_ -]?files|recover[_ -]?files|your[_ -]?files[_ -]?are[_ -]?encrypted|!!!.*readme)", re.I)
TEXT_EXT = {".txt", ".csv", ".xml", ".json", ".html", ".htm", ".conf", ".cfg", ".ini", ".log", ".sql", ".php", ".js", ".ts",
            ".py", ".java", ".properties", ".yml", ".yaml", ".md", ".css", ".jsp", ".sh", ".ps1", ".bat", ".config"}


def _ascii(s: Any) -> str:
    return str(s).encode("ascii", "replace").decode("ascii")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(d: Optional[datetime]) -> Optional[str]:
    return d.isoformat() if d else None


# -- per-policy state ----------------------------------------------------------
def _state_path(root: str, policy: str) -> str:
    d = os.path.join(root, STATE_DIR)
    os.makedirs(d, exist_ok=True)
    if not IS_WIN:
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    return os.path.join(d, re.sub(r"[^A-Za-z0-9_.-]", "_", str(policy))[:80] + ".json")


def load_state(root: str, policy: str) -> dict:
    try:
        with open(_state_path(root, policy), "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_state(root: str, policy: str, state: dict) -> None:
    p = _state_path(root, policy)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh)
    os.replace(tmp, p)


def wal_dir(root: str, policy: str) -> str:
    d = os.path.join(root, WAL_DIR, re.sub(r"[^A-Za-z0-9_.-]", "_", str(policy))[:80])
    os.makedirs(d, exist_ok=True)
    return d


def slot_name(policy: str) -> str:
    """Replication slot of a policy: lower-case letters, digits and _ only, at most 63."""
    return ("glx_" + re.sub(r"[^a-z0-9_]", "_", str(policy).lower()))[:63]


# -- archives --------------------------------------------------------------------
def tar_gz(members: List[Tuple[str, str]], out: str, level: int = 6, cancel=None) -> int:
    """tar.gz of [(path, arcname)] (files or folders). Returns the bytes before compression."""
    total = [0]

    def add(tf, path, arc):
        if cancel is not None and cancel.is_set():
            raise RuntimeError("cancelled")
        if os.path.isdir(path) and not os.path.islink(path):
            tf.add(path, arcname=arc, recursive=False)
            for n in sorted(os.listdir(path)):
                add(tf, os.path.join(path, n), arc + "/" + n)
        else:
            tf.add(path, arcname=arc, recursive=False)
            try:
                total[0] += os.path.getsize(path)
            except OSError:
                pass
    with tarfile.open(out, "w:gz", compresslevel=level) as tf:
        for path, arc in members:
            add(tf, path, arc)
    return total[0]


def dir_bytes(path: str) -> int:
    n = 0
    for dp, _dn, fn in os.walk(path):
        for f in fn:
            try:
                n += os.path.getsize(os.path.join(dp, f))
            except OSError:
                pass
    return n


# -- PostgreSQL --------------------------------------------------------------------
def pg_connect(p: dict):
    import psycopg2
    kw = dict(host=p.get("host") or "127.0.0.1", port=int(p.get("port") or 5432), user=p.get("user"), password=p.get("password") or None,
              dbname=p.get("dbname") or "postgres", connect_timeout=15, application_name="guardlynx-backup")
    c = psycopg2.connect(**kw)
    c.autocommit = True
    return c


def pg_facts(p: dict) -> dict:
    """Server version, WAL / summarize settings and the user's replication right."""
    c = pg_connect(p)
    try:
        cur = c.cursor()
        cur.execute("SELECT current_setting('server_version_num')::int, current_setting('wal_level'), "
                    "current_setting('max_wal_senders')::int, (SELECT rolreplication OR rolsuper FROM pg_roles WHERE rolname = current_user)")
        ver, wal_level, senders, repl = cur.fetchone()
        summarize = None
        if ver >= 170000:
            cur.execute("SELECT current_setting('summarize_wal')")
            summarize = cur.fetchone()[0] == "on"
        try:
            cur.execute("SELECT current_setting('max_slot_wal_keep_size')")
            keep = cur.fetchone()[0]
        except Exception:  # noqa: BLE001
            keep = None
        return {"version_num": ver, "major": ver // 10000, "wal_level": wal_level, "max_wal_senders": senders, "replication": bool(repl),
                "summarize_wal": summarize, "max_slot_wal_keep_size": keep}
    finally:
        c.close()


def pg_check_pitr(f: dict) -> None:
    if f["wal_level"] not in ("replica", "logical"):
        raise RuntimeError(f"wal_level is {f['wal_level']} - continuous log backup needs wal_level = replica (the default): set it in "
                           "postgresql.conf and restart PostgreSQL")
    if not f["max_wal_senders"]:
        raise RuntimeError("max_wal_senders is 0 - continuous log backup needs at least 2: set it in postgresql.conf and restart PostgreSQL")
    if not f["replication"]:
        raise RuntimeError("the backup user has no REPLICATION right - run (SQL, as a superuser): ALTER ROLE <user> REPLICATION; "
                           "and allow a 'replication' line for it in pg_hba.conf")


def pg_ensure_slot(p: dict, slot: str) -> bool:
    """Create the physical replication slot that keeps WAL for log backups. True when created now."""
    c = pg_connect(p)
    try:
        cur = c.cursor()
        cur.execute("SELECT 1 FROM pg_replication_slots WHERE slot_name = %s", (slot,))
        if cur.fetchone():
            return False
        cur.execute("SELECT pg_create_physical_replication_slot(%s, true)", (slot,))
        return True
    finally:
        c.close()


def pg_drop_slot(p: dict, slot: str) -> bool:
    c = pg_connect(p)
    try:
        cur = c.cursor()
        cur.execute("SELECT active_pid FROM pg_replication_slots WHERE slot_name = %s", (slot,))
        row = cur.fetchone()
        if not row:
            return False
        if row[0]:
            cur.execute("SELECT pg_terminate_backend(%s)", (row[0],))
            time.sleep(1)
        cur.execute("SELECT pg_drop_replication_slot(%s)", (slot,))
        return True
    finally:
        c.close()


def pg_flush_lsn(p: dict) -> str:
    """The position WAL is flushed to right now. Needs no special right (pg_switch_wal() would need superuser,
    and would start a new 16 MB segment at every log backup)."""
    c = pg_connect(p)
    try:
        cur = c.cursor()
        cur.execute("SELECT pg_current_wal_flush_lsn()")
        return str(cur.fetchone()[0])
    finally:
        c.close()


def pg_nudge(p: dict) -> str:
    """Write one tiny WAL record. pg_receivewal --endpos stops only when it receives WAL PAST that position, so on a
    database nobody is writing to it would wait for the next checkpoint. Any user may do this. Returns how."""
    c = pg_connect(p)
    try:
        cur = c.cursor()
        try:
            cur.execute("SELECT pg_logical_emit_message(false, 'guardlynx', 'log backup')")
            return "pg_logical_emit_message"
        except Exception:  # noqa: BLE001 - execute right revoked: an empty transaction with an id writes a commit record
            cur.execute("SELECT txid_current()")
            return "txid_current"
    finally:
        c.close()


def wal_partials(d: str) -> List[str]:
    """Segments pg_receivewal is still writing (<segment>.partial), oldest first."""
    try:
        return sorted(n for n in os.listdir(d) if n.endswith(".partial") and SEG_RE.match(n[:-8]))
    except OSError:
        return []


def seg_number(name: str, seg_size: int = 16 * 1024 * 1024) -> int:
    """Position of a WAL segment file name within its timeline (to see whether two segments follow each other)."""
    log, seg = int(name[8:16], 16), int(name[16:24], 16)
    return log * (0x100000000 // seg_size) + seg


def pg_slot_lag(p: dict, slot: str) -> Optional[int]:
    """Bytes of WAL the slot keeps on the database server (None when there is no slot)."""
    c = pg_connect(p)
    try:
        cur = c.cursor()
        cur.execute("SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)::bigint FROM pg_replication_slots WHERE slot_name = %s", (slot,))
        row = cur.fetchone()
        return int(row[0]) if row and row[0] is not None else None
    finally:
        c.close()


def build_pg_basebackup(tool: str, p: dict, out_dir: str, label: str, incremental_manifest: Optional[str] = None) -> List[str]:
    cmd = [tool, "-h", str(p.get("host") or "127.0.0.1"), "-p", str(p.get("port") or 5432), "-U", str(p.get("user") or "postgres"),
           "-D", out_dir, "-Ft", "-z", "-X", "fetch", "--checkpoint=fast", "-l", label, "-w", "--no-password"]
    if incremental_manifest:
        cmd.append(f"--incremental={incremental_manifest}")
    return cmd


def build_pg_receivewal(tool: str, p: dict, out_dir: str, slot: str, endpos: str) -> List[str]:
    return [tool, "-h", str(p.get("host") or "127.0.0.1"), "-p", str(p.get("port") or 5432), "-U", str(p.get("user") or "postgres"),
            "-D", out_dir, "-S", slot, "-E", endpos, "-n", "-w", "--no-password"]


def pg_manifest_info(manifest_path: str) -> dict:
    """WAL range and data size of a backup from its backup_manifest (JSON)."""
    with open(manifest_path, "r", encoding="utf-8") as fh:
        m = json.load(fh)
    ranges = m.get("WAL-Ranges") or []
    size = sum(int(f.get("Size") or 0) for f in m.get("Files") or [])
    return {"timeline": ranges[0].get("Timeline") if ranges else None, "start_lsn": ranges[0].get("Start-LSN") if ranges else None,
            "end_lsn": ranges[-1].get("End-LSN") if ranges else None, "data_bytes": size, "manifest_version": m.get("PostgreSQL-Backup-Manifest-Version")}


def wal_segments(d: str) -> List[str]:
    """Complete WAL segment files in a pg_receivewal folder (no .partial), oldest first."""
    try:
        return sorted(n for n in os.listdir(d) if SEG_RE.match(n))
    except OSError:
        return []


# -- MariaDB / MySQL ----------------------------------------------------------------
def my_connect(p: dict):
    import pymysql
    kw = dict(user=p.get("user"), password=p.get("password") or "", connect_timeout=15, autocommit=True)
    if p.get("socket"):
        kw["unix_socket"] = p["socket"]
    else:
        kw.update(host=p.get("host") or "127.0.0.1", port=int(p.get("port") or 3306))
    return pymysql.connect(**kw)


def my_binlogs(p: dict, flush: bool) -> dict:
    """FLUSH BINARY LOGS (closes the current one), then the list. Raises when binary logging is off."""
    c = my_connect(p)
    try:
        cur = c.cursor()
        cur.execute("SELECT @@log_bin, @@log_bin_basename, @@binlog_format")
        on, base, fmt = cur.fetchone()
        if not int(on or 0):
            raise RuntimeError("binary logging is off (log_bin) - continuous log backup needs it: add log_bin and server_id to the "
                               "[mysqld] / [mariadb] section of the configuration and restart the server")
        if flush:
            cur.execute("FLUSH BINARY LOGS")
        cur.execute("SHOW BINARY LOGS")
        files = [r[0] for r in cur.fetchall()]
        return {"files": files, "basename": base, "format": fmt}
    finally:
        c.close()


def read_kv(path: str) -> dict:
    out = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if "=" in line:
                    k, _, v = line.partition("=")
                    out[k.strip()] = v.strip()
    except OSError:
        pass
    return out


def mariabackup_position(target: str) -> dict:
    """to_lsn (for the next incremental) and the binary log file / position at the end of the backup."""
    ck = read_kv(os.path.join(target, "xtrabackup_checkpoints"))
    pos = {"backup_type": ck.get("backup_type"), "from_lsn": ck.get("from_lsn"), "to_lsn": ck.get("to_lsn"), "last_lsn": ck.get("last_lsn")}
    for name in ("mariadb_backup_binlog_info", "xtrabackup_binlog_info"):
        f = os.path.join(target, name)
        if os.path.exists(f):
            with open(f, "r", encoding="utf-8", errors="replace") as fh:
                parts = fh.read().split()
            if parts:
                pos["binlog_file"] = parts[0]
                pos["binlog_pos"] = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
                pos["gtid"] = parts[2] if len(parts) > 2 else None
            break
    return pos


def build_mariabackup(tool: str, cnf: str, target: str, incremental_lsn: Optional[str] = None) -> List[str]:
    cmd = [tool, f"--defaults-extra-file={cnf}", "--backup", f"--target-dir={target}"]
    if incremental_lsn:
        cmd.append(f"--incremental-lsn={incremental_lsn}")
    return cmd


def binlog_after(files: List[str], after: Optional[str], start: Optional[str]) -> List[str]:
    """Closed binary logs to ship: those after the last shipped one (or from the full backup's file)."""
    closed = files[:-1]
    if after:
        return [f for f in closed if f > after]
    if start:
        return [f for f in closed if f >= start]
    return closed


# -- Oracle RMAN ----------------------------------------------------------------------
def rman_script(kind: str, out_dir: str) -> str:
    fmt = out_dir.rstrip("/\\")
    sep = "\\" if IS_WIN else "/"
    head = "RUN {\n  CONFIGURE CONTROLFILE AUTOBACKUP ON;\n"
    if kind == "full":
        body = (f"  BACKUP AS COMPRESSED BACKUPSET INCREMENTAL LEVEL 0 DATABASE FORMAT '{fmt}{sep}db_%U' PLUS ARCHIVELOG FORMAT '{fmt}{sep}arc_%U';\n")
    elif kind == "incremental":
        body = f"  BACKUP AS COMPRESSED BACKUPSET INCREMENTAL LEVEL 1 DATABASE FORMAT '{fmt}{sep}inc_%U';\n"
    else:
        body = ("  SQL 'ALTER SYSTEM ARCHIVE LOG CURRENT';\n"
                f"  BACKUP AS COMPRESSED BACKUPSET ARCHIVELOG ALL NOT BACKED UP 1 TIMES FORMAT '{fmt}{sep}arc_%U';\n")
    tail = (f"  BACKUP CURRENT CONTROLFILE FORMAT '{fmt}{sep}cf_%U';\n"
            + (f"  BACKUP SPFILE FORMAT '{fmt}{sep}spf_%U';\n" if kind == "full" else "") + "}\nEXIT;\n")
    return head + body + tail


# -- MongoDB ----------------------------------------------------------------------------
def mongo_last_ts(p: dict) -> Optional[dict]:
    import pymongo
    uri = p.get("uri")
    cli = pymongo.MongoClient(uri) if uri else pymongo.MongoClient(host=p.get("host") or "127.0.0.1", port=int(p.get("port") or 27017),
                                                                      username=p.get("user") or None, password=p.get("password") or None,
                                                                      serverSelectionTimeoutMS=15000)
    try:
        doc = cli["local"]["oplog.rs"].find({}, {"ts": 1}).sort("$natural", -1).limit(1)
        for d in doc:
            ts = d["ts"]
            return {"t": int(ts.time), "i": int(ts.inc)}
        return None
    finally:
        cli.close()


def build_mongodump_oplog(tool: str, p: dict, cfg: str, out: str, after: dict) -> List[str]:
    q = json.dumps({"ts": {"$gt": {"$timestamp": {"t": int(after["t"]), "i": int(after["i"])}}}})
    cmd = [tool, f"--host={p.get('host') or '127.0.0.1'}", f"--port={p.get('port') or 27017}", "-d", "local", "-c", "oplog.rs",
           f"--query={q}", f"--archive={out}", "--gzip"]
    if p.get("user"):
        cmd += [f"--username={p.get('user')}", f"--config={cfg}", "--authenticationDatabase=admin"]
    return cmd


# -- files ------------------------------------------------------------------------------
def file_manifest(paths: List[str], walk: Callable) -> Dict[str, list]:
    """{absolute path: [size, mtime_ns]} of every file the backup would contain."""
    out = {}
    for path, _arc in walk(paths):
        try:
            st = os.stat(path)
            out[path] = [st.st_size, st.st_mtime_ns]
        except OSError:
            continue
    return out


def manifest_diff(prev: Dict[str, list], cur: Dict[str, list]) -> dict:
    changed = [p for p, v in cur.items() if p in prev and list(prev[p]) != list(v)]
    new = [p for p in cur if p not in prev]
    deleted = [p for p in prev if p not in cur]
    return {"changed": changed, "new": new, "deleted": deleted}


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def ransomware_signals(diff: dict, total_prev: int, threshold_pct: float = 30.0, sample: int = 200) -> dict:
    """What looks like ransomware in the files of an incremental backup. suspected=True when any signal fires."""
    touched = diff["changed"] + diff["new"]
    reasons = []
    pct = round(100.0 * len(diff["changed"]) / total_prev, 1) if total_prev else 0.0
    if total_prev >= 20 and pct >= threshold_pct:
        reasons.append(f"{pct}% of the files changed since the previous backup ({len(diff['changed'])} of {total_prev})")
    ext = [p for p in touched if os.path.splitext(p)[1].lower() in RANSOM_EXT]
    if len(ext) >= 3:
        reasons.append(f"{len(ext)} files with ransomware extensions, e.g. {', '.join(os.path.basename(x) for x in ext[:3])}")
    notes = [p for p in diff["new"] if RANSOM_NOTES.search(os.path.basename(p))]
    if notes:
        reasons.append(f"ransom-note file names: {', '.join(os.path.basename(x) for x in notes[:3])}")
    hi, checked = [], 0
    for p in [x for x in diff["changed"] if os.path.splitext(x)[1].lower() in TEXT_EXT][:sample]:
        try:
            with open(p, "rb") as fh:
                data = fh.read(65536)
        except OSError:
            continue
        if len(data) < 512:
            continue
        checked += 1
        if entropy(data) > 7.5:
            hi.append(p)
    if checked >= 5 and len(hi) >= max(3, int(0.5 * checked)):
        reasons.append(f"{len(hi)} of {checked} changed text files look encrypted (entropy above 7.5 bits per byte), "
                       f"e.g. {', '.join(os.path.basename(x) for x in hi[:3])}")
    return {"suspected": bool(reasons), "reasons": reasons, "changed_pct": pct, "changed": len(diff["changed"]), "new": len(diff["new"]),
            "deleted": len(diff["deleted"]), "ransom_ext": len(ext), "notes": len(notes), "high_entropy": len(hi), "entropy_checked": checked}


def write_manifest_file(directory: str, data: dict) -> str:
    p = os.path.join(directory, MANIFEST_NAME)
    with open(p, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    return p


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def gzip_file(src: str, dst: str, level: int = 6) -> int:
    n = 0
    with open(src, "rb") as fi, gzip.open(dst, "wb", compresslevel=level) as fo:
        while True:
            b = fi.read(1024 * 1024)
            if not b:
                break
            n += len(b)
            fo.write(b)
    return n


def copy_tree(src: str, dst: str) -> None:
    shutil.copytree(src, dst, dirs_exist_ok=True)


def glob_one(pattern: str) -> Optional[str]:
    m = sorted(glob.glob(pattern))
    return m[-1] if m else None


def run(cmd: List[str], timeout: float = 120, env: Optional[dict] = None) -> subprocess.CompletedProcess:
    e = dict(os.environ)
    e.update(env or {})
    return subprocess.run(cmd, capture_output=True, timeout=timeout, env=e)
