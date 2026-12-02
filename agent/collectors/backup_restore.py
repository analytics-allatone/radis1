"""Restore to a point in time on the agent (v9.6.0): `backup_restore`, `backup_restore_status`,
`backup_restore_cancel`.

A restore NEVER touches the original database or folder. It builds a copy BESIDE it, in the target
folder the admin chose (which must be new or empty), and for databases starts that copy on another
port so it can be checked before anything is switched over by hand.

    args = {job_id, kind: database | app, engine, method, major?,
            items: [{role: full | incremental | log, run_id, name, url, size, sha256, encrypted, position}],
            target_time: ISO 8601 (UTC), any_second: bool,
            target: {dir, port, start: bool, os_user?},
            key_b64?: AES key when the backups are encrypted, tool_path?}

    PostgreSQL (pg_basebackup)   base backup unpacked into <dir>/data (PostgreSQL 17+ incrementals are merged with
                                 pg_combinebackup), WAL from the log backups in <dir>/wal, recovery.signal +
                                 restore_command + recovery_target_time, started on `port`, promoted at the moment.
    MariaDB / MySQL (mariabackup / xtrabackup)
                                 full backup prepared, incrementals applied, copy in <dir>/data, started on a
                                 private socket, binary logs replayed up to the moment (--stop-datetime), then
                                 restarted on `port` (127.0.0.1 only).
    files (app)                  full archive unpacked into <dir>/files, every incremental over it, files the
                                 incremental lists as deleted removed: the tree as it was at that backup.

Every downloaded object is checked against the size and SHA-256 the server recorded when the backup was
taken, before it is used: a backup changed in the bucket is refused.

Every string printed or logged here is ASCII.
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from utils.commands import register

IS_WIN = os.name == "nt"
JOB_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
JOBS: Dict[str, dict] = {}
_lock = threading.Lock()
MANIFEST_NAME = ".glx-manifest.json"
START_TIMEOUT = 3600            # seconds a database copy may take to replay its logs


def _ascii(s: Any) -> str:
    return str(s).encode("ascii", "replace").decode("ascii")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _log(job: dict, step: str, detail: str = "") -> None:
    job["log"].append({"t": _now(), "step": _ascii(step), "detail": _ascii(detail)[:4000]})
    job["log"] = job["log"][-400:]


class Cancelled(RuntimeError):
    pass


def _check(job: dict) -> None:
    if job["cancel"].is_set():
        raise Cancelled("cancelled")


# -- helpers (pure, unit-tested) --------------------------------------------------------------
def parse_time(s: str) -> datetime:
    d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def pg_time(d: datetime) -> str:
    """recovery_target_time value: UTC with an explicit offset, microseconds kept."""
    return d.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f+00")


def local_datetime(d: datetime) -> str:
    """--stop-datetime of mysqlbinlog / mariadb-binlog is read in the local time zone of the machine."""
    return d.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def target_problem(path: str) -> Optional[str]:
    """Why a folder cannot be the restore target (None: fine)."""
    if not path or not os.path.isabs(path):
        return "the restore folder must be an absolute path"
    p = os.path.normpath(path)
    if p in (os.path.abspath(os.sep), os.path.normpath(os.path.expanduser("~"))) or len(p.strip("\\/").split(os.sep)) < 2 and not IS_WIN:
        return f"{p} is too close to the root of the disk - choose a folder of its own, for example /var/restore/orders"
    if os.path.isfile(p):
        return f"{p} is a file"
    if os.path.isdir(p) and os.listdir(p):
        return f"{p} is not empty - a restore never writes into an existing folder; choose a new one"
    return None


def safe_members(tf: tarfile.TarFile, dest: str):
    """Members of a tar that stay inside dest (no absolute names, no .., no links pointing outside, no devices)."""
    root = os.path.realpath(dest)
    for m in tf:
        name = m.name.replace("\\", "/")
        if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ".." in name.split("/"):
            raise RuntimeError(f"unsafe path in the archive: {_ascii(m.name)}")
        full = os.path.realpath(os.path.join(root, name))
        if full != root and not full.startswith(root + os.sep):
            raise RuntimeError(f"unsafe path in the archive: {_ascii(m.name)}")
        if m.isdev() or m.isfifo():
            continue
        if m.issym() or m.islnk():
            tgt = m.linkname.replace("\\", "/")
            if m.islnk() and (tgt.startswith("/") or ".." in tgt.split("/")):
                raise RuntimeError(f"unsafe link in the archive: {_ascii(m.name)}")
        yield m


def extract(path: str, dest: str, job: Optional[dict] = None) -> int:
    """Unpack a tar / tar.gz into dest. Returns the number of entries."""
    os.makedirs(dest, exist_ok=True)
    n = 0
    with tarfile.open(path, "r:*") as tf:
        for m in safe_members(tf, dest):
            if job is not None and n % 200 == 0:
                _check(job)
            try:
                tf.extract(m, dest, filter="tar")            # Python 3.12+: refuses what safe_members refuses, keeps modes
            except TypeError:
                tf.extract(m, dest)
            n += 1
    return n


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


def pg_conf_lines(wal_dir: str, when: Optional[datetime], port: int, sock_dir: Optional[str]) -> List[str]:
    """Settings appended to postgresql.auto.conf of the restored copy (they win over postgresql.conf)."""
    if IS_WIN:
        rc = 'copy "' + wal_dir.replace("\\", "\\\\") + '\\\\%f" "%p"'
    else:
        rc = f'cp "{wal_dir}/%f" "%p"'
    out = ["# added by the RADIS restore", f"restore_command = '{rc}'", "recovery_target_action = 'promote'",
           "recovery_target_timeline = 'current'", f"port = {int(port)}", "listen_addresses = 'localhost'", "archive_mode = off",
           "ssl = off", "hot_standby = on", "primary_conninfo = ''", "primary_slot_name = ''", "shared_preload_libraries = ''",
           "logging_collector = off", "log_destination = 'stderr'"]
    if when is not None:
        out.insert(2, f"recovery_target_time = '{pg_time(when)}'")
        out.insert(3, "recovery_target_inclusive = on")
    if sock_dir and not IS_WIN:
        out.append(f"unix_socket_directories = '{sock_dir}'")
    return out


MIN_PG_CONF = ("# written by the RADIS restore: the original postgresql.conf is kept outside the data folder\n"
               "max_connections = 100\nshared_buffers = 128MB\ndynamic_shared_memory_type = posix\n")
MIN_PG_HBA = ("# written by the RADIS restore\nlocal all all peer\nhost all all 127.0.0.1/32 scram-sha-256\n"
              "host all all ::1/128 scram-sha-256\n")


def pg_bin(major: Optional[int], name: str, tool_path: Optional[str] = None) -> Optional[str]:
    """pg_ctl / pg_combinebackup of the backup's major version (the copy must be started by the same major)."""
    exe = name + (".exe" if IS_WIN else "")
    cands: List[str] = []
    if tool_path:
        cands.append(tool_path if os.path.isdir(tool_path) else os.path.dirname(tool_path))
    if IS_WIN:
        pf = os.environ.get("ProgramFiles") or "C:\\Program Files"
        pats = [os.path.join(pf, "PostgreSQL", str(major) if major else "*", "bin")]
    else:
        m = str(major) if major else "*"
        pats = [f"/usr/lib/postgresql/{m}/bin", f"/usr/pgsql-{m}/bin", f"/opt/PostgreSQL/{m}/bin", "/usr/local/pgsql/bin", "/usr/bin"]
    for p in pats:
        cands.extend(sorted(glob.glob(p), reverse=True))
    for d in cands:
        if os.path.isfile(os.path.join(d, exe)):
            return os.path.join(d, exe)
    return shutil.which(exe)


def as_user(cmd: List[str], user: Optional[str]) -> List[str]:
    """Run a command as the database's OS user when the agent is root (Linux / Unix)."""
    if IS_WIN or not user or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return cmd
    ru = shutil.which("runuser")
    if ru:
        return [ru, "-u", user, "--"] + cmd
    return ["su", "-s", "/bin/sh", user, "-c", " ".join("'" + c.replace("'", "'\\''") + "'" for c in cmd)]


def chown_tree(path: str, user: Optional[str]) -> None:
    if IS_WIN or not user or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    import pwd
    pw = pwd.getpwnam(user)
    if os.path.isfile(path):
        os.chown(path, pw.pw_uid, pw.pw_gid)
        return
    for dp, dn, fn in os.walk(path):
        os.chown(dp, pw.pw_uid, pw.pw_gid)
        for f in fn:
            try:
                os.chown(os.path.join(dp, f), pw.pw_uid, pw.pw_gid, follow_symlinks=False)
            except OSError:
                pass


def _tail(path: str, n: int = 3000) -> str:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - n))
            return _ascii(fh.read().decode("utf-8", "replace"))
    except OSError:
        return ""


def _run(job: dict, cmd: List[str], timeout: float = 3600, env: Optional[dict] = None, stdin=None, cwd: Optional[str] = None) -> str:
    """Run a tool; raise with the end of its output when it fails. Returns its output (ASCII)."""
    _check(job)
    e = dict(os.environ)
    e.update(env or {})
    shown = " ".join(c if not c.startswith("--password") else "--password=***" for c in cmd)
    _log(job, "run", shown[:1500])
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=stdin, env=e, cwd=cwd)
    except OSError as ex:
        raise RuntimeError(f"cannot start {cmd[0]}: {ex}")
    job["proc"] = p
    try:
        out, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        raise RuntimeError(f"{os.path.basename(cmd[0])} ran longer than {int(timeout)} s and was stopped")
    finally:
        job["proc"] = None
    text = _ascii((out or b"").decode("utf-8", "replace"))
    if job["cancel"].is_set():
        raise Cancelled("cancelled")
    if p.returncode != 0:
        raise RuntimeError(f"{os.path.basename(cmd[0])} failed (exit {p.returncode}): {text[-1500:]}")
    return text


# -- download -----------------------------------------------------------------------------------
def download(job: dict, item: dict, dest_dir: str, http=None) -> str:
    """GET one backup object, check size and SHA-256, decrypt it when it is encrypted. Returns the usable file."""
    import requests
    http = http or requests
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", str(item.get("name") or f"run{item.get('run_id')}"))[:150]
    path = os.path.join(dest_dir, f"{int(item.get('run_id') or 0)}-{name}")
    last = None
    for attempt in (1, 2, 3):
        _check(job)
        try:
            h = hashlib.sha256()
            size = 0
            with http.get(item["url"], stream=True, timeout=(20, 600)) as r:
                if r.status_code != 200:
                    raise RuntimeError(f"HTTP {r.status_code}: {_ascii(r.text[:200])}")
                with open(path, "wb") as fh:
                    for chunk in r.iter_content(1024 * 1024):
                        if job["cancel"].is_set():
                            raise Cancelled("cancelled")
                        fh.write(chunk)
                        h.update(chunk)
                        size += len(chunk)
                        with _lock:
                            job["bytes_done"] = job.get("bytes_done", 0) + len(chunk)
            if item.get("size") is not None and size != int(item["size"]):
                raise RuntimeError(f"{size} bytes downloaded, the backup has {item['size']}")
            if item.get("sha256") and h.hexdigest() != item["sha256"]:
                raise ValueError(f"CHECKSUM MISMATCH for backup #{item.get('run_id')} ({name}): the object in the bucket is not the "
                                 f"one RADIS wrote (sha256 {h.hexdigest()}, expected {item['sha256']}) - it was changed or replaced")
            break
        except Cancelled:
            raise
        except ValueError:
            raise                                             # a changed object is not retried
        except Exception as ex:  # noqa: BLE001
            last = ex
            with _lock:
                job["bytes_done"] = max(0, job.get("bytes_done", 0) - (os.path.getsize(path) if os.path.exists(path) else 0))
            if attempt == 3:
                raise RuntimeError(f"download of backup #{item.get('run_id')} failed 3 times: {_ascii(last)}")
            time.sleep(3 * attempt)
    if item.get("encrypted"):
        from collectors import backup_crypt as C
        key = C.load_key(job.get("key_b64") or "")
        out = path[:-4] if path.endswith(".enc") else path + ".dec"
        C.decrypt_file(path, out, key)
        os.remove(path)
        path = out
    _log(job, "downloaded", f"backup #{item.get('run_id')} ({item.get('role')}): {os.path.basename(path)} {item.get('size')} bytes, "
                            "size and SHA-256 match the record" + (", decrypted" if item.get("encrypted") else ""))
    return path


# -- PostgreSQL -----------------------------------------------------------------------------------
def restore_postgresql(job: dict, files: List[dict]) -> dict:
    t = job["target"]
    root, port = t["dir"], int(t.get("port") or 5433)
    user = t.get("os_user") or ("postgres" if not IS_WIN else None)
    major = job.get("major")
    data, wal = os.path.join(root, "data"), os.path.join(root, "wal")
    os.makedirs(wal, exist_ok=True)
    bases = [f for f in files if f["role"] in ("full", "incremental")]
    logs = [f for f in files if f["role"] == "log"]

    def unpack_base(f: dict, dest: str) -> None:
        outer = os.path.join(root, "work", f"b{f['run_id']}")
        extract(f["path"], outer, job)
        names = sorted(os.listdir(outer))
        extra = [n for n in names if re.match(r"^\d+\.tar(\.gz)?$", n)]
        if extra:
            raise RuntimeError("this base backup has tablespaces outside the data folder (" + ", ".join(extra) + ") - restore it by "
                               "hand with the run's Restore steps: the tablespace folders must be chosen on the target machine")
        base = next((n for n in names if n.startswith("base.tar")), None)
        if not base:
            raise RuntimeError(f"backup #{f['run_id']} has no base.tar - it is not a pg_basebackup tar backup")
        extract(os.path.join(outer, base), dest, job)
        pw = next((n for n in names if n.startswith("pg_wal.tar")), None)
        if pw:
            extract(os.path.join(outer, pw), os.path.join(dest, "pg_wal"), job)
        if os.path.exists(os.path.join(outer, "backup_manifest")):
            shutil.copyfile(os.path.join(outer, "backup_manifest"), os.path.join(dest, "backup_manifest"))
        shutil.rmtree(outer, ignore_errors=True)

    if len(bases) == 1:
        unpack_base(bases[0], data)
        _log(job, "unpacked", f"full backup #{bases[0]['run_id']} into {data}")
    else:
        comb = pg_bin(major, "pg_combinebackup", job.get("tool_path"))
        if not comb:
            raise RuntimeError(f"pg_combinebackup of PostgreSQL {major} not found - it merges incremental base backups (PostgreSQL 17+)")
        dirs = []
        for f in bases:
            d = os.path.join(root, "work", f"pg{f['run_id']}")
            unpack_base(f, d)
            dirs.append(d)
        _run(job, [comb] + dirs + ["-o", data])
        for d in dirs:
            shutil.rmtree(d, ignore_errors=True)
        _log(job, "combined", f"full backup #{bases[0]['run_id']} + {len(bases) - 1} incremental backup(s) into {data}")
    segs = 0
    for f in logs:
        segs += extract(f["path"], wal, job)
    if logs:
        _log(job, "wal", f"{segs} WAL segment(s) from {len(logs)} log backup(s) in {wal}")
    when = parse_time(job["target_time"]) if (logs and job.get("any_second")) else None
    for stale in ("standby.signal", "postmaster.pid", "postmaster.opts"):
        try:
            os.remove(os.path.join(data, stale))
        except OSError:
            pass
    wrote = []
    if not os.path.exists(os.path.join(data, "postgresql.conf")):
        with open(os.path.join(data, "postgresql.conf"), "w", encoding="ascii") as fh:
            fh.write(MIN_PG_CONF if not IS_WIN else MIN_PG_CONF.replace("posix", "windows"))
        wrote.append("postgresql.conf")
    if not os.path.exists(os.path.join(data, "pg_hba.conf")):
        with open(os.path.join(data, "pg_hba.conf"), "w", encoding="ascii") as fh:
            fh.write(MIN_PG_HBA if not IS_WIN else MIN_PG_HBA.replace("local all all peer\n", ""))
        wrote.append("pg_hba.conf")
    if not os.path.exists(os.path.join(data, "pg_ident.conf")):
        open(os.path.join(data, "pg_ident.conf"), "w").close()
    if wrote:
        _log(job, "configuration", f"{', '.join(wrote)} written (the original keeps them outside the data folder, e.g. /etc/postgresql): "
                                   "default settings - copy your tuned settings in before real use")
    with open(os.path.join(data, "postgresql.auto.conf"), "a", encoding="ascii") as fh:
        fh.write("\n" + "\n".join(pg_conf_lines(wal, when, port, root)) + "\n")
    open(os.path.join(data, "recovery.signal"), "w").close()
    if not IS_WIN:
        os.chmod(data, 0o700)
        os.chmod(root, 0o755)
    chown_tree(root, user)
    shutil.rmtree(os.path.join(root, "work"), ignore_errors=True)
    res = {"data_dir": data, "port": port, "wal_dir": wal, "started": False, "os_user": user,
           "restored_to": pg_time(when) if when else None}
    ctl = pg_bin(major, "pg_ctl", job.get("tool_path"))
    logf = os.path.join(root, "restore.log")
    res["log"] = logf
    start_cmd = as_user([ctl or "pg_ctl", "-D", data, "-l", logf, "-w", "-t", str(START_TIMEOUT), "start"], user)
    res["start_command"] = " ".join(start_cmd)
    if not t.get("start", True):
        _log(job, "prepared", f"not started (as asked). Start it with: {res['start_command']}")
        return res
    if not ctl:
        raise RuntimeError(f"pg_ctl of PostgreSQL {major} not found on this machine - install the PostgreSQL {major} server "
                           f"package, then start the copy with: {res['start_command']}")
    open(logf, "a").close()
    chown_tree(logf, user)
    try:
        _run(job, start_cmd, timeout=START_TIMEOUT + 60)
    except Cancelled:
        raise
    except RuntimeError as ex:
        if when is not None and "recovery ended before configured recovery target was reached" in _tail(logf, 20000):
            # no transaction was committed between the moment asked for and the end of the last log backup: the end
            # of the copied WAL IS the state at that moment. Recover to the end instead.
            _log(job, "recovery", "nothing was committed between the chosen moment and the end of the last log backup - "
                                  "recovering to the end of the copied WAL, which is the same state")
            with open(os.path.join(data, "postgresql.auto.conf"), "r", encoding="ascii", errors="replace") as fh:
                lines = [ln for ln in fh.read().splitlines() if not ln.startswith(("recovery_target_time =", "recovery_target_inclusive"))]
            with open(os.path.join(data, "postgresql.auto.conf"), "w", encoding="ascii") as fh:
                fh.write("\n".join(lines) + "\n")
            open(os.path.join(data, "recovery.signal"), "w").close()
            for stale in ("postmaster.pid",):
                try:
                    os.remove(os.path.join(data, stale))
                except OSError:
                    pass
            chown_tree(data, user)
            try:
                _run(job, start_cmd, timeout=START_TIMEOUT + 60)
            except RuntimeError as ex2:
                raise RuntimeError(f"the restored PostgreSQL did not start: {ex2}\n--- {logf} ---\n{_tail(logf)}")
        else:
            raise RuntimeError(f"the restored PostgreSQL did not start: {ex}\n--- {logf} ---\n{_tail(logf)}")
    deadline = time.time() + START_TIMEOUT
    while os.path.exists(os.path.join(data, "recovery.signal")):
        _check(job)
        if not os.path.exists(os.path.join(data, "postmaster.pid")):
            raise RuntimeError(f"PostgreSQL stopped during recovery:\n{_tail(logf)}")
        if time.time() > deadline:
            raise RuntimeError(f"recovery did not finish within {START_TIMEOUT // 60} min:\n{_tail(logf)}")
        time.sleep(1)
    tail = _tail(logf, 20000)
    m = re.findall(r"last completed transaction was at log time ([^\n]+)", tail)
    res.update(started=True, last_transaction=m[-1].strip() if m else None,
               connect=(f"psql -h {root} -p {port} -U postgres" if not IS_WIN else f"psql -h localhost -p {port} -U postgres"),
               stop_command=" ".join(as_user([ctl, "-D", data, "-m", "fast", "stop"], user)))
    _log(job, "recovered", f"PostgreSQL copy is running on port {port}" + (f"; last transaction replayed: {res['last_transaction']}" if m else "")
         + (f"; recovery target {res['restored_to']}" if when else "; recovered to the end of the base backup"))
    return res


# -- MariaDB / MySQL ----------------------------------------------------------------------------------
def _find(names: List[str], tool_path: Optional[str]) -> Optional[str]:
    for n in names:
        exe = n + (".exe" if IS_WIN else "")
        if tool_path:
            d = tool_path if os.path.isdir(tool_path) else os.path.dirname(tool_path)
            if os.path.isfile(os.path.join(d, exe)):
                return os.path.join(d, exe)
        w = shutil.which(exe)
        if w:
            return w
        for d in ("/usr/sbin", "/usr/libexec", "/usr/local/mysql/bin", "/opt/mysql/bin"):
            if os.path.isfile(os.path.join(d, exe)):
                return os.path.join(d, exe)
    return None


def binlog_start(position: dict) -> tuple:
    """(file, pos) where the replay starts: the binary log position the last applied backup ended at."""
    return position.get("binlog_file"), int(position.get("binlog_pos") or 4)


def restore_mysql(job: dict, files: List[dict]) -> dict:
    t = job["target"]
    root, port = t["dir"], int(t.get("port") or 3307)
    user = t.get("os_user") or ("mysql" if not IS_WIN else None)
    tp = job.get("tool_path")
    xtra = (job.get("method") or "") == "xtrabackup" and (job.get("engine") or "") == "mysql"
    tool = _find(["xtrabackup"] if xtra else ["mariabackup", "mariadb-backup", "xtrabackup"], tp)
    if not tool:
        raise RuntimeError("mariabackup / xtrabackup not found on this machine - it prepares the backup for use")
    bases = [f for f in files if f["role"] in ("full", "incremental")]
    logs = [f for f in files if f["role"] == "log"]
    work = os.path.join(root, "work")
    base = os.path.join(work, "base")
    extract(bases[0]["path"], base, job)
    bdir = os.path.join(base, "xbackup")
    if not os.path.isdir(bdir):
        raise RuntimeError(f"backup #{bases[0]['run_id']} is not a mariabackup / xtrabackup folder backup")
    incs = []
    for f in bases[1:]:
        d = os.path.join(work, f"inc{f['run_id']}")
        extract(f["path"], d, job)
        incs.append(os.path.join(d, "xbackup"))
    if xtra:
        _run(job, [tool, "--prepare", "--apply-log-only", f"--target-dir={bdir}"])
        for i, d in enumerate(incs):
            _run(job, [tool, "--prepare"] + ([] if i == len(incs) - 1 else ["--apply-log-only"]) + [f"--target-dir={bdir}", f"--incremental-dir={d}"])
        if not incs:
            _run(job, [tool, "--prepare", f"--target-dir={bdir}"])
    else:
        _run(job, [tool, "--prepare", f"--target-dir={bdir}"])
        for d in incs:
            _run(job, [tool, "--prepare", f"--target-dir={bdir}", f"--incremental-dir={d}"])
    _log(job, "prepared", f"full backup #{bases[0]['run_id']}" + (f" + {len(incs)} incremental backup(s)" if incs else "") + " made consistent")
    data = os.path.join(root, "data")
    shutil.move(bdir, data)
    for d in incs:
        shutil.rmtree(os.path.dirname(d), ignore_errors=True)
    bl = os.path.join(root, "binlogs")
    names: List[str] = []
    for f in logs:
        os.makedirs(bl, exist_ok=True)
        extract(f["path"], bl, job)
        names.extend((f.get("position") or {}).get("binlog_files") or [])
    shutil.rmtree(work, ignore_errors=True)
    if not IS_WIN:
        os.chmod(root, 0o755)
    chown_tree(root, user)
    sock = os.path.join(root, "mysql.sock")
    logf = os.path.join(root, "restore.log")
    pidf = os.path.join(root, "restore.pid")
    server = _find(["mariadbd", "mysqld"], tp)
    cnf = os.path.join(data, "backup-my.cnf")
    common = ([f"--defaults-file={cnf}"] if os.path.exists(cnf) else ["--no-defaults"]) + [
        f"--datadir={data}", f"--socket={sock}", f"--pid-file={pidf}", f"--log-error={logf}", "--skip-slave-start", "--skip-log-bin"]
    if user and not IS_WIN and hasattr(os, "geteuid") and os.geteuid() == 0:
        common.append(f"--user={user}")
    final = [server or "mariadbd"] + common + [f"--port={port}", "--bind-address=127.0.0.1"]
    res = {"data_dir": data, "port": port, "socket": sock, "log": logf, "started": False, "os_user": user,
           "start_command": " ".join(final), "restored_to": None}
    when = parse_time(job["target_time"])
    last_pos = (bases[-1].get("position") or {})
    replay = bool(logs and job.get("any_second"))
    if not t.get("start", True) and not replay:
        _log(job, "prepared", f"not started (as asked). Start it with: {res['start_command']}")
        return res
    if not server:
        raise RuntimeError("mariadbd / mysqld not found on this machine - install the same server version, then start the copy with: "
                           + res["start_command"])
    client = _find(["mariadb", "mysql"], tp)
    admin = _find(["mariadb-admin", "mysqladmin"], tp)

    def start(extra: List[str]) -> subprocess.Popen:
        cmd = [server] + common + extra
        _log(job, "run", " ".join(cmd)[:1500])
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 600
        while time.time() < deadline:
            _check(job)
            if p.poll() is not None:
                raise RuntimeError(f"the restored server stopped at once (exit {p.returncode}):\n{_tail(logf)}")
            if os.path.exists(sock):
                r = subprocess.run([admin or "mariadb-admin", f"--socket={sock}", "-uroot", "ping"], capture_output=True)
                if r.returncode == 0 or b"Access denied" in (r.stdout + r.stderr):
                    return p
            time.sleep(1)
        p.kill()
        raise RuntimeError(f"the restored server did not accept connections within 10 min:\n{_tail(logf)}")

    def stop(p: subprocess.Popen) -> None:
        subprocess.run([admin or "mariadb-admin", f"--socket={sock}", "-uroot", "shutdown"], capture_output=True)
        try:
            p.wait(timeout=120)
        except subprocess.TimeoutExpired:
            p.terminate()
            try:
                p.wait(timeout=60)
            except subprocess.TimeoutExpired:
                p.kill()

    if replay:
        binlog = _find(["mariadb-binlog", "mysqlbinlog"], tp)
        if not binlog or not client:
            raise RuntimeError("mariadb-binlog / mysqlbinlog and the mariadb / mysql client are needed to replay the binary logs")
        first, pos = binlog_start(last_pos)
        if not first:
            raise RuntimeError("the backup did not record a binary log position - the binary logs cannot be replayed onto it")
        have = sorted(n for n in os.listdir(bl) if n >= first and re.search(r"\.\d+$", n))
        if not have or have[0] != first:
            raise RuntimeError(f"the binary log {first} the backup ended in is not among the log backups ({', '.join(sorted(os.listdir(bl))[:5])}...) "
                               "- the restore cannot go past the backup itself")
        # private phase: no network, no privilege checks (the replay runs as whoever wrote each change)
        p = start(["--skip-networking", "--skip-grant-tables"])
        try:
            cmd = [binlog, f"--start-position={pos}", f"--stop-datetime={local_datetime(when)}"] + [os.path.join(bl, n) for n in have]
            _log(job, "run", " ".join(cmd)[:1500] + f" | {client} --socket={sock}")
            b = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            c = subprocess.Popen([client, f"--socket={sock}", "-uroot", "--binary-mode"], stdin=b.stdout, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            b.stdout.close()
            job["proc"] = c
            cout, _ = c.communicate(timeout=START_TIMEOUT)
            berr = b.stderr.read()
            b.wait(timeout=60)
            job["proc"] = None
            if b.returncode != 0:
                raise RuntimeError(f"{os.path.basename(binlog)} failed: {_ascii(berr.decode('utf-8', 'replace'))[-1200:]}")
            if c.returncode != 0:
                raise RuntimeError(f"replaying the binary logs failed: {_ascii((cout or b'').decode('utf-8', 'replace'))[-1200:]}")
            _log(job, "replayed", f"{len(have)} binary log(s) from {first} position {pos} up to {local_datetime(when)} (local time of this machine)")
            res["restored_to"] = when.astimezone(timezone.utc).isoformat()
        finally:
            job["proc"] = None
            stop(p)
    if not t.get("start", True):
        _log(job, "prepared", f"stopped (as asked). Start it with: {res['start_command']}")
        return res
    start([f"--port={port}", "--bind-address=127.0.0.1"])
    res.update(started=True, connect=f"{os.path.basename(client or 'mariadb')} --socket={sock} -u root   (or -h 127.0.0.1 -P {port})",
               stop_command=f"{os.path.basename(admin or 'mariadb-admin')} --socket={sock} -u root shutdown")
    _log(job, "started", f"the copy is running on 127.0.0.1:{port} (socket {sock})")
    return res


# -- files ------------------------------------------------------------------------------------------
def restore_files(job: dict, files: List[dict]) -> dict:
    root = job["target"]["dir"]
    dest = os.path.join(root, "files")
    os.makedirs(dest, exist_ok=True)
    total, removed = 0, 0
    for i, f in enumerate([x for x in files if x["role"] in ("full", "incremental")]):
        path = f["path"]
        if path.endswith(".zip"):
            import zipfile
            with zipfile.ZipFile(path) as z:
                rootp = os.path.realpath(dest)
                for n in z.namelist():
                    full = os.path.realpath(os.path.join(rootp, n))
                    if full != rootp and not full.startswith(rootp + os.sep):
                        raise RuntimeError(f"unsafe path in the archive: {_ascii(n)}")
                z.extractall(dest)
                total += len(z.namelist())
            continue
        total += extract(path, dest, job)
        mf = os.path.join(dest, MANIFEST_NAME)
        if os.path.exists(mf):
            try:
                with open(mf, "r", encoding="utf-8") as fh:
                    man = json.load(fh)
            except (OSError, ValueError):
                man = {}
            for p in man.get("deleted") or []:
                drive, rest = os.path.splitdrive(os.path.abspath(p)) if IS_WIN else ("", p)
                arc = ((drive.rstrip(":") + rest) if drive else rest).replace("\\", "/").lstrip("/")
                full = os.path.realpath(os.path.join(dest, arc))
                if full.startswith(os.path.realpath(dest) + os.sep) and os.path.lexists(full):
                    try:
                        os.remove(full)
                        removed += 1
                    except OSError:
                        pass
            os.remove(mf)
        _log(job, "unpacked", f"{f['role']} backup #{f['run_id']} ({i + 1} of {len(files)})")
    for dp, dn, fn in os.walk(dest, topdown=False):
        if dp != dest and not dn and not fn:
            try:
                os.rmdir(dp)
            except OSError:
                pass
    _log(job, "restored", f"{total} entr(ies) unpacked, {removed} file(s) that had been deleted by then removed; the tree is in {dest}")
    return {"files_dir": dest, "entries": total, "removed": removed, "started": False}


# -- worker / commands ---------------------------------------------------------------------------------
def _worker(job: dict) -> None:
    root = job["target"]["dir"]
    dl = os.path.join(root, "download")
    try:
        os.makedirs(dl, exist_ok=True)
        if not IS_WIN:
            os.chmod(root, 0o700)
        files = []
        for it in job["items"]:
            files.append({**it, "path": download(job, it, dl)})
        job["state"] = "restoring"
        engine = (job.get("engine") or "").lower()
        if job["kind"] == "app":
            res = restore_files(job, files)
        elif engine == "postgresql":
            res = restore_postgresql(job, files)
        elif engine in ("mysql", "mariadb"):
            res = restore_mysql(job, files)
        else:
            raise RuntimeError(f"an automatic restore of {engine} backups is not available - use the run's Restore steps")
        shutil.rmtree(dl, ignore_errors=True)
        job["result"] = res
        job["state"] = "done"
        _log(job, "done", f"restored into {root}; the original was not touched")
    except Cancelled:
        job["state"], job["error"] = "cancelled", "cancelled"
        _log(job, "cancelled", "stopped; the restore folder was left as it is for inspection - delete it by hand")
    except Exception as e:  # noqa: BLE001
        job["state"], job["error"] = "failed", _ascii(e)[:3000]
        _log(job, "failed", job["error"])
    finally:
        job.pop("key_b64", None)
        for it in job.get("items") or []:
            it.pop("url", None)


def backup_restore(args: dict) -> dict:
    """Start a restore beside the original. See the module docstring for args."""
    job_id = str(args.get("job_id") or "")
    if not JOB_RE.match(job_id):
        return {"success": False, "error": "job_id must be 1-64 characters A-Z a-z 0-9 _ -"}
    kind = args.get("kind")
    if kind not in ("database", "app"):
        return {"success": False, "error": "kind must be database or app"}
    items = [dict(x) for x in (args.get("items") or []) if isinstance(x, dict) and x.get("url")]
    if not items or items[0].get("role") != "full":
        return {"success": False, "error": "the first item must be the full backup"}
    target = dict(args.get("target") or {})
    why = target_problem(str(target.get("dir") or ""))
    if why:
        return {"success": False, "error": why}
    try:
        parse_time(args.get("target_time"))
    except (TypeError, ValueError):
        return {"success": False, "error": "target_time must be an ISO 8601 time"}
    with _lock:
        cur = JOBS.get(job_id)
        if cur and cur.get("state") in ("downloading", "restoring"):
            return {"success": True, "job_id": job_id, "state": cur["state"], "already_running": True}
        if any(j.get("state") in ("downloading", "restoring") for j in JOBS.values()):
            return {"success": False, "error": "another restore is running on this agent; one at a time"}
    root = os.path.normpath(target["dir"])
    target["dir"] = root
    need = int(sum(int(x.get("size") or 0) for x in items) * float(args.get("space_factor") or 4)) + 512 * 1024 * 1024
    try:
        os.makedirs(root, exist_ok=True)
        free = shutil.disk_usage(root).free
    except OSError as e:
        return {"success": False, "error": _ascii(f"cannot create the restore folder {root}: {e}")}
    job = {"id": job_id, "kind": kind, "engine": args.get("engine"), "method": args.get("method"), "major": args.get("major"),
           "items": items, "target": target, "target_time": args.get("target_time"), "any_second": bool(args.get("any_second")),
           "key_b64": args.get("key_b64"), "tool_path": args.get("tool_path"), "state": "downloading", "log": [], "error": None,
           "result": None, "bytes_done": 0, "bytes_total": sum(int(x.get("size") or 0) for x in items), "started_at": _now(),
           "cancel": threading.Event(), "proc": None}
    _log(job, "precheck", f"restore folder {root}: {free // (1024 * 1024)} MB free, about {need // (1024 * 1024)} MB needed "
                          f"({len(items)} backup object(s), {job['bytes_total']} bytes compressed)")
    if free < need:
        try:
            os.rmdir(root)
        except OSError:
            pass
        return {"success": False, "error": f"not enough free space in {root}: {free // (1024 * 1024)} MB free, about "
                                           f"{need // (1024 * 1024)} MB needed - choose a folder on a larger disk", "log": job["log"]}
    with _lock:
        JOBS[job_id] = job
    th = threading.Thread(target=_worker, args=(job,), name=f"restore-{job_id}", daemon=True)
    job["thread"] = th
    th.start()
    return {"success": True, "job_id": job_id, "state": "downloading", "dir": root, "log": job["log"][-20:]}


def backup_restore_status(args: dict) -> dict:
    job_id = str(args.get("job_id") or "")
    with _lock:
        job = JOBS.get(job_id)
    if not job:
        return {"success": False, "job_id": job_id, "state": "unknown", "error": f"unknown restore job {job_id} (the agent restarted?)"}
    return {"success": True, "job_id": job_id, "state": job["state"], "error": job.get("error"), "result": job.get("result"),
            "bytes_done": job.get("bytes_done", 0), "bytes_total": job.get("bytes_total", 0), "log": job["log"][-80:],
            "started_at": job.get("started_at")}


def backup_restore_cancel(args: dict) -> dict:
    """Stop a running restore (the folder stays for inspection), or forget a finished one."""
    job_id = str(args.get("job_id") or "")
    with _lock:
        job = JOBS.get(job_id)
    if not job:
        return {"success": True, "job_id": job_id, "state": "unknown"}
    if job["state"] in ("downloading", "restoring"):
        job["cancel"].set()
        p = job.get("proc")
        if p is not None:
            try:
                p.kill()
            except Exception:  # noqa: BLE001
                pass
        th = job.get("thread")
        if th is not None and th.is_alive():
            th.join(timeout=30)
    else:
        with _lock:
            JOBS.pop(job_id, None)
    return {"success": True, "job_id": job_id, "state": job["state"]}


register("backup_restore", backup_restore)
register("backup_restore_status", backup_restore_status)
register("backup_restore_cancel", backup_restore_cancel)
