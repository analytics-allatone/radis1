"""Backups on the agent (v9.3): `backup_run`, `backup_upload`, `backup_status`, `backup_cancel`.

The console (server) drives a run; this module only produces the backup file and uploads it with
the short-lived signed URLs the server hands out - no cloud credential ever reaches the agent.

    backup_run     {job_id, kind: database|app, source, options, credential?}
                   checks the tool / paths, the staging folder and its free space, then starts a
                   worker thread that dumps (database) or archives (app) into
                   <staging>/<job_id>/, optionally encrypts it (AES-256-GCM, backup_crypt.py) and
                   computes size + sha256. Answers at once ("dumping").
    backup_upload  {job_id, parts: [{n, offset, length, method, url, headers}], threads, md5}
                   uploads those byte ranges of the file in parallel threads, streaming, with
                   Content-MD5 where the provider checks it, 3 tries per part (network errors, 5xx,
                   408, 429); an expired / refused URL (403) is reported for the server to re-sign.
    backup_status  {job_id, staging_dir?} -> state, artifact, per-part results, progress, log tail.
    backup_cancel  {job_id, cleanup_only?} stops the dump / upload and deletes the staging folder
                   (the server also calls it with cleanup_only after a successful upload).

Database tools (found on PATH or in the usual install folders of the OS):
    PostgreSQL   pg_dump -Fc (per database; several -> a tar of .dump files) | pg_basebackup -Ft -z -X fetch
    MySQL/Maria  mysqldump / mariadb-dump --single-transaction --quick --routines --triggers --events -> gzip
                 | mariabackup --backup --target-dir (then tar.gz)
    MongoDB      mongodump --archive --gzip
    Oracle       RMAN (OS authentication "target /", as the oracle OS user on Linux):
                 BACKUP AS COMPRESSED BACKUPSET DATABASE PLUS ARCHIVELOG (+ control file, spfile)
                 | Data Pump expdp (full or schemas) into a DIRECTORY object, files moved to staging
Passwords are never on a command line: PostgreSQL gets a 0600 PGPASSFILE, MySQL / MariaDB a 0600
--defaults-extra-file, mongodump a 0600 --config YAML, expdp a 0600 parfile (Windows: the file's ACL
is reduced to SYSTEM + Administrators with icacls). The files are deleted as soon as the tool exits.
The credential is the one the DB inspector already holds for the service (or a dedicated backup user
sent with the command, kept in memory only).

Application servers: tar.gz (Linux) / zip (Windows) of the chosen paths with exclude patterns, IIS
configuration through `appcmd add backup`, optional quiesce commands before / after.

Every string printed or logged here is ASCII (the Windows service log is cp1252).
"""
from __future__ import annotations

import fnmatch
import glob
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import time
import zipfile
from datetime import datetime, timezone
from typing import Tuple, Any, Callable, Dict, List, Optional

from utils.commands import register

IS_WIN = os.name == "nt"
LOG_KEEP = 400
FLOOR_FREE = 256 * 1024 * 1024          # a dump is stopped when the staging disk gets below this
MIN_FREE_DEFAULT = 1024 * 1024 * 1024   # never start with less than 1 GB free (unless min_free_gb says otherwise)
PART_TRIES = 3
JOB_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
# space needed in the staging folder = estimated source size x factor (the policy's min_free_gb replaces it)
SPACE_FACTOR = {"pg_dump": 0.6, "pg_basebackup": 0.7, "mysqldump": 0.6, "mariabackup": 2.2, "mongodump": 0.6,
                "rman": 0.7, "expdp": 2.0, "archive": 1.0}

JOBS: Dict[str, dict] = {}
_lock = threading.Lock()


# ── helpers ─────────────────────────────────────────────────────────────────
def _ascii(s: Any) -> str:
    return str(s).encode("ascii", "replace").decode("ascii")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def default_staging() -> str:
    if IS_WIN:
        base = os.environ.get("ProgramData") or "C:\\ProgramData"
        return os.path.join(base, "GuardLynx", "backup-staging")
    return "/var/tmp/guardlynx-backup"


def _log(job: dict, step: str, detail: str = "") -> None:
    entry = {"t": _now(), "step": _ascii(step), "detail": _ascii(detail)[:2000]}
    job["log"].append(entry)
    if len(job["log"]) > LOG_KEEP:
        del job["log"][: len(job["log"]) - LOG_KEEP]
    try:
        print(f"[backup] {job['id']} {entry['step']}: {entry['detail'][:300]}")
    except Exception:  # noqa: BLE001
        pass
    _save(job)


def _save(job: dict) -> None:
    """status.json next to the files, so a restarted agent can say what happened."""
    try:
        d = job.get("dir")
        if d and os.path.isdir(d):
            keep = {k: v for k, v in job.items() if k not in ("proc", "cancel", "options", "credential", "source", "thread")}
            with open(os.path.join(d, "status.json"), "w", encoding="ascii") as fh:
                json.dump(keep, fh, default=str)
    except Exception:  # noqa: BLE001
        pass


def secret_file(directory: str, name: str, content: str) -> str:
    """A file only the agent's account can read: created 0600 on POSIX; on Windows its ACL is reduced
    to SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544)."""
    path = os.path.join(directory, name)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(content.encode("utf-8"))
    if IS_WIN:
        subprocess.run(["icacls", path, "/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F"],
                       capture_output=True, timeout=30, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    else:
        os.chmod(path, 0o600)
    return path


def _rm(path: Optional[str]) -> None:
    if not path:
        return
    try:
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
        elif os.path.exists(path):
            os.remove(path)
    except OSError:
        pass


def tool_dirs(name: str, source: dict) -> List[str]:
    """Folders searched for a tool, OS-aware, newest versions first."""
    out: List[str] = []
    tp = (source or {}).get("tool_path")
    if tp:
        out.append(tp if os.path.isdir(tp) else os.path.dirname(tp))
    oh = (source or {}).get("oracle_home") or os.environ.get("ORACLE_HOME")
    if oh:
        out.append(os.path.join(oh, "bin"))
    if IS_WIN:
        pf = [os.environ.get("ProgramFiles") or "C:\\Program Files", os.environ.get("ProgramFiles(x86)") or "C:\\Program Files (x86)"]
        pats = {"pg": ["PostgreSQL\\*\\bin"], "my": ["MySQL\\MySQL Server *\\bin", "MariaDB *\\bin"],
                "mongo": ["MongoDB\\Tools\\*\\bin", "MongoDB\\Server\\*\\bin"]}
    else:
        pf = ["/"]
        pats = {"pg": ["usr/pgsql-*/bin", "usr/lib/postgresql/*/bin", "usr/local/pgsql/bin", "opt/PostgreSQL/*/bin"],
                "my": ["usr/local/mysql/bin", "opt/mysql/bin"], "mongo": ["opt/mongodb*/bin", "usr/local/mongodb/bin"]}
    fam = "pg" if name.startswith("pg_") else "my" if ("mysql" in name or "maria" in name) else "mongo" if name.startswith("mongo") else ""
    for base in pf:
        for p in pats.get(fam, []):
            found = glob.glob(os.path.join(base, p))
            found.sort(key=_version_key, reverse=True)
            out.extend(found)
    return out


def _version_key(path: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", path)[:3]) or (0,)


def find_tool(names: List[str], source: dict) -> Optional[str]:
    """Absolute path of the first tool found, in this order: the policy's tool_path / ORACLE_HOME\bin; for
    PostgreSQL the newest versioned install folder (pg_dump must be at least the server's major version and
    PATH often holds an older distribution copy); PATH; the usual install folders of the OS."""
    explicit = []
    tp = (source or {}).get("tool_path")
    if tp:
        explicit.append(tp if os.path.isdir(tp) else os.path.dirname(tp))
    oh = (source or {}).get("oracle_home") or os.environ.get("ORACLE_HOME")
    if oh:
        explicit.append(os.path.join(oh, "bin"))
    for name in names:
        exe = name + (".exe" if IS_WIN and not name.endswith(".exe") else "")
        if tp and os.path.isfile(tp) and os.path.basename(tp).lower() == exe.lower():
            return tp
        for d in explicit:
            if os.path.isfile(os.path.join(d, exe)):
                return os.path.join(d, exe)
        found = [d for d in tool_dirs(name, {}) if os.path.isfile(os.path.join(d, exe))]
        if name.startswith("pg_") and found:
            return os.path.join(found[0], exe)
        w = shutil.which(exe)
        if w:
            return w
        if found:
            return os.path.join(found[0], exe)
    return None


def _creationflags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0) if IS_WIN else 0


def _free(path: str) -> int:
    return shutil.disk_usage(path).free


def _gb(n: Optional[float]) -> str:
    return "unknown" if n is None else f"{n / 1024 ** 3:.2f} GB"


# ── command lines (pure, unit-tested) ───────────────────────────────────────
def pgpass_line(host: str, port: Any, db: str, user: str, password: str) -> str:
    esc = lambda s: str(s or "").replace("\\", "\\\\").replace(":", "\\:")   # noqa: E731
    return f"{esc(host or '*')}:{esc(port or '*')}:*:{esc(user)}:{esc(password)}\n"


def mysql_cnf(host: str, port: Any, user: str, password: str) -> str:
    q = lambda s: '"' + str(s or "").replace("\\", "\\\\").replace('"', '\\"') + '"'   # noqa: E731
    lines = ["[client]", f"user={q(user)}", f"password={q(password)}"]
    if host:
        lines.append(f"host={q(host)}")
    if port:
        lines.append(f"port={int(port)}")
    return "\n".join(lines) + "\n"


def build_pg_dump(tool: str, p: dict, db: str, out: str, level: int = 6) -> List[str]:
    return [tool, "-Fc", f"-Z{int(level)}", "-h", str(p.get("host") or "127.0.0.1"), "-p", str(p.get("port") or 5432),
            "-U", str(p.get("user") or "postgres"), "-d", db, "-f", out, "--no-password"]


def build_pg_basebackup(tool: str, p: dict, out_dir: str) -> List[str]:
    return [tool, "-h", str(p.get("host") or "127.0.0.1"), "-p", str(p.get("port") or 5432), "-U", str(p.get("user") or "postgres"),
            "-D", out_dir, "-Ft", "-z", "-X", "fetch", "--checkpoint=fast", "--no-password", "--progress"]


def build_mysqldump(tool: str, cnf: str, databases: List[str]) -> List[str]:
    cmd = [tool, f"--defaults-extra-file={cnf}", "--single-transaction", "--quick", "--routines", "--triggers",
           "--events", "--hex-blob", "--set-gtid-purged=OFF"]
    if os.path.basename(tool).lower().startswith("mariadb"):
        cmd.remove("--set-gtid-purged=OFF")              # MariaDB's dump has no such option
    return cmd + (["--databases", *databases] if databases else ["--all-databases"])


def build_mariabackup(tool: str, cnf: str, target: str) -> List[str]:
    return [tool, f"--defaults-extra-file={cnf}", "--backup", f"--target-dir={target}"]


def mongo_config(password: str) -> str:
    return "password: " + json.dumps(str(password or "")) + "\n"


def build_mongodump(tool: str, p: dict, cfg: str, out: str, databases: List[str]) -> List[str]:
    cmd = [tool, "--host", str(p.get("host") or "127.0.0.1"), "--port", str(p.get("port") or 27017),
           f"--archive={out}", "--gzip"]
    if p.get("user"):
        cmd += ["--username", str(p["user"]), f"--config={cfg}",
                "--authenticationDatabase", str(p.get("auth_source") or p.get("authSource") or "admin")]
    if databases and len(databases) == 1:
        cmd += ["--db", databases[0]]
    return cmd


def rman_script(out_dir: str) -> str:
    fmt = out_dir.rstrip("/\\") + ("\\" if IS_WIN else "/")
    return ("RUN {\n"
            f"  ALLOCATE CHANNEL c1 DEVICE TYPE DISK FORMAT '{fmt}%U';\n"
            "  BACKUP AS COMPRESSED BACKUPSET DATABASE PLUS ARCHIVELOG;\n"
            f"  BACKUP CURRENT CONTROLFILE FORMAT '{fmt}ctl_%U';\n"
            f"  BACKUP SPFILE FORMAT '{fmt}spf_%U';\n"
            "  RELEASE CHANNEL c1;\n"
            "}\nEXIT;\n")


def build_rman(tool: str, cmdfile: str, logfile: str, os_user: Optional[str]) -> List[str]:
    cmd = [tool, "target", "/", f"cmdfile={cmdfile}", f"log={logfile}"]
    if not IS_WIN and os_user and hasattr(os, "geteuid") and os.geteuid() == 0:
        runuser = shutil.which("runuser") or "/sbin/runuser"
        cmd = [runuser, "-u", os_user, "--", *cmd]
    return cmd


def expdp_parfile(p: dict, directory: str, job: str, mode: str, schemas: List[str]) -> str:
    svc = p.get("service_name") or p.get("dbname") or ""
    pw = str(p.get("password") or "").replace('"', "")
    lines = [f"userid='{p.get('user')}/\"{pw}\"@//{p.get('host') or '127.0.0.1'}:{p.get('port') or 1521}/{svc}'",
             f"directory={directory}", f"dumpfile={job}_%U.dmp", f"logfile={job}.log", "reuse_dumpfiles=y"]
    if mode == "schemas" and schemas:
        lines.append("schemas=" + ",".join(s.strip().upper() for s in schemas if s.strip()))
    else:
        lines.append("full=y")
    return "\n".join(lines) + "\n"


# ── archives ────────────────────────────────────────────────────────────────
def _excluded(rel: str, patterns: List[str]) -> bool:
    rel = rel.replace("\\", "/")
    base = rel.rsplit("/", 1)[-1]
    for pat in patterns or []:
        pat = pat.replace("\\", "/").strip()
        if not pat:
            continue
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(base, pat) or fnmatch.fnmatch(rel, "*/" + pat) \
                or rel.startswith(pat.rstrip("/*") + "/") and pat.endswith("/*"):
            return True
    return False


def _arcname(path: str) -> str:
    p = os.path.abspath(path)
    drive, rest = os.path.splitdrive(p)
    name = (drive.rstrip(":") + rest) if drive else rest
    return name.replace("\\", "/").lstrip("/")


def expand_paths(paths: List[str]) -> Tuple[List[str], List[str]]:
    """Backup paths as written in the policy -> (what exists on this machine, what was not found).

    v9.7.0: a path may hold wildcards - C:\\D_Drive\\Projects\\gateway\\* (everything in that folder),
    D:\\apps\\*\\conf, /srv/app/*.war. A folder is taken whole, as before; `folder\\*` is the same folder
    (so a policy written either way backs up the same files, and hidden entries are not lost the way a
    plain wildcard would lose them). Each match is listed once, in the order written."""
    out, missing, seen = [], [], set()

    def add(x):
        k = os.path.normcase(os.path.normpath(x))
        if k not in seen:
            seen.add(k)
            out.append(x)
    for raw in paths or []:
        x = str(raw or "").strip().strip('"')
        if not x:
            continue
        if not any(c in x for c in "*?["):
            (add(x) if os.path.exists(x) else missing.append(x))
            continue
        head, tail = os.path.split(x.rstrip("\\/") if x.rstrip("\\/") else x)
        if tail in ("*", "*.*", "**") and not any(c in head for c in "*?[") and os.path.isdir(head):
            add(head)                                             # "folder\\*" = the folder
            continue
        found = sorted(glob.glob(x, recursive=True))
        if not found:
            missing.append(x)
        for f in found:
            add(f)
    return out, missing


def walk_files(paths: List[str], excludes: List[str]):
    """(absolute path, archive name) of every file under `paths`, minus the excludes (glob patterns
    matched against the path relative to each root, the full archive name and the file name)."""
    for root in paths:
        if os.path.isfile(root):
            if not _excluded(os.path.basename(root), excludes):
                yield root, _arcname(root)
            continue
        for d, dirs, files in os.walk(root):
            reld = os.path.relpath(d, root)
            dirs[:] = [x for x in dirs if not _excluded(os.path.normpath(os.path.join(reld, x)) if reld != "." else x, excludes)]
            for f in files:
                full = os.path.join(d, f)
                rel = os.path.normpath(os.path.join(reld, f)) if reld != "." else f
                if _excluded(rel, excludes) or _excluded(_arcname(full), excludes):
                    continue
                yield full, _arcname(full)


def make_archive(paths: List[str], excludes: List[str], out_base: str, fmt: str, level: int = 6,
                 cancel: Optional[threading.Event] = None) -> dict:
    """tar.gz (fmt "tar.gz"), plain tar ("tar") or zip. Returns {path, files, skipped: [unreadable]}."""
    files, skipped = 0, []
    if fmt == "zip":
        out = out_base + ".zip"
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=level, allowZip64=True) as z:
            for full, arc in walk_files(paths, excludes):
                if cancel is not None and cancel.is_set():
                    raise RuntimeError("cancelled")
                try:
                    z.write(full, arc)
                    files += 1
                except OSError as e:
                    skipped.append(f"{full}: {e.strerror or e}")
        return {"path": out, "files": files, "skipped": skipped}
    out = out_base + (".tar.gz" if fmt == "tar.gz" else ".tar")
    mode = "w:gz" if fmt == "tar.gz" else "w"
    kw = {"compresslevel": level} if fmt == "tar.gz" else {}
    with tarfile.open(out, mode, **kw) as t:
        for full, arc in walk_files(paths, excludes):
            if cancel is not None and cancel.is_set():
                raise RuntimeError("cancelled")
            try:
                t.add(full, arcname=arc, recursive=False)
                files += 1
            except OSError as e:
                skipped.append(f"{full}: {e.strerror or e}")
    return {"path": out, "files": files, "skipped": skipped}


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


def _dir_size(paths: List[str], excludes: List[str]) -> int:
    total = 0
    for full, _ in walk_files(paths, excludes):
        try:
            total += os.path.getsize(full)
        except OSError:
            pass
    return total


# ── running tools ───────────────────────────────────────────────────────────
def run_tool(job: dict, cmd: List[str], env: Optional[dict] = None, stdout_path: Optional[str] = None,
             gzip_stdout: Optional[str] = None, level: int = 6, timeout: float = 24 * 3600, cwd: Optional[str] = None) -> str:
    """Runs a tool; stderr (and stdout unless redirected) go to a log file whose tail is returned.
    Watches the staging disk: below 256 MB free the tool is stopped. Raises RuntimeError on failure."""
    errlog = os.path.join(job["dir"], f"tool-{len(job.get('tools_run', []))}.log")
    job.setdefault("tools_run", []).append(os.path.basename(cmd[0]))
    shown = " ".join(_mask(c) for c in cmd)
    _log(job, "exec", shown)
    full_env = {**os.environ, **(env or {})}
    with open(errlog, "wb") as ef:
        out_fh = open(stdout_path, "wb") if stdout_path else None
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE if gzip_stdout else (out_fh or ef), stderr=ef, stdin=subprocess.DEVNULL,
                                    env=full_env, cwd=cwd, creationflags=_creationflags())
            job["proc"] = proc
            start, last_check = time.time(), 0.0
            if gzip_stdout:
                with gzip.open(gzip_stdout, "wb", compresslevel=level) as gz:
                    for chunk in iter(lambda: proc.stdout.read(1024 * 1024), b""):
                        gz.write(chunk)
                        job["stdout_bytes"] = job.get("stdout_bytes", 0) + len(chunk)
                        now = time.time()
                        if now - last_check > 5:
                            last_check = now
                            _watch(job, proc)
            while proc.poll() is None:
                time.sleep(0.5)
                _watch(job, proc)
                if time.time() - start > timeout:
                    proc.kill()
                    raise RuntimeError(f"{os.path.basename(cmd[0])} ran longer than {int(timeout)} s and was stopped")
            rc = proc.returncode
        finally:
            job["proc"] = None
            if out_fh:
                out_fh.close()
    tail = _tail(errlog)
    if job["cancel"].is_set():
        raise RuntimeError("cancelled")
    if job.get("disk_full"):
        raise RuntimeError(f"the staging disk {job['dir']} fell below {_gb(FLOOR_FREE)} free - the dump was stopped to protect the server")
    if rc != 0:
        raise RuntimeError(f"{os.path.basename(cmd[0])} exited with code {rc}: {tail[-1500:] or 'no output'}")
    if tail.strip():
        _log(job, "tool output", tail[-1500:])
    return tail


def _watch(job: dict, proc) -> None:
    if job["cancel"].is_set():
        proc.kill()
        return
    try:
        if _free(job["dir"]) < FLOOR_FREE:
            job["disk_full"] = True
            proc.kill()
    except OSError:
        pass


def _tail(path: str, n: int = 4000) -> str:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - n))
            return _ascii(fh.read().decode("utf-8", "replace"))
    except OSError:
        return ""


def _mask(arg: str) -> str:
    return re.sub(r"(?i)(password=)[^ ]+", r"\1***", str(arg))


# ── database estimates ──────────────────────────────────────────────────────
def estimate_db(engine: str, method: str, p: dict, databases: List[str]) -> Optional[int]:
    """Bytes the source holds (pg_database_size, information_schema, dbStats, dba_segments); None when the
    monitoring user cannot read it."""
    try:
        from collectors import apm_db as AD
    except Exception:  # noqa: BLE001
        return None
    try:
        if engine == "postgresql":
            conn = AD.pg_connect(p)
            try:
                cur = conn.cursor()
                if method == "pg_basebackup" or not databases:
                    cur.execute("SELECT COALESCE(SUM(pg_database_size(datname)),0) FROM pg_database WHERE datallowconn")
                else:
                    cur.execute("SELECT COALESCE(SUM(pg_database_size(datname)),0) FROM pg_database WHERE datname = ANY(%s)", (databases,))
                return int(cur.fetchone()[0])
            finally:
                conn.close()
        if engine in ("mysql", "mariadb"):
            conn = AD.my_connect(p)
            try:
                with conn.cursor() as c:
                    if databases:
                        c.execute("SELECT COALESCE(SUM(data_length+index_length),0) FROM information_schema.tables WHERE table_schema IN %s",
                                  (tuple(databases),))
                    else:
                        c.execute("SELECT COALESCE(SUM(data_length+index_length),0) FROM information_schema.tables")
                    row = c.fetchone()
                    return int((list(row.values())[0] if isinstance(row, dict) else row[0]) or 0)
            finally:
                conn.close()
        if engine == "mongodb":
            cli = AD.mongo_client(p)
            try:
                names = databases or [d["name"] for d in cli.admin.command("listDatabases").get("databases", [])]
                return int(sum((cli[n].command("dbStats").get("dataSize") or 0) + (cli[n].command("dbStats").get("indexSize") or 0) for n in names))
            finally:
                cli.close()
        if engine == "oracle":
            conn = AD.ora_connect(p)
            try:
                cur = conn.cursor()
                cur.execute("SELECT NVL(SUM(bytes),0) FROM dba_segments")
                return int(cur.fetchone()[0])
            finally:
                conn.close()
    except Exception as e:  # noqa: BLE001
        print(f"[backup] size estimate not available: {_ascii(e)[:200]}")
    return None


def _oracle_dir_path(p: dict, name: str) -> Optional[str]:
    try:
        from collectors import apm_db as AD
        conn = AD.ora_connect(p)
        try:
            cur = conn.cursor()
            cur.execute("SELECT directory_path FROM all_directories WHERE directory_name = :d", d=name.upper())
            r = cur.fetchone()
            return r[0] if r else None
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        return None


def connection_params(source: dict, credential: Optional[dict]) -> Optional[dict]:
    """The DB inspector's connection params for the service (+ the dedicated backup user when given)."""
    params = None
    try:
        from collectors.apm_db import find_service
        svc = find_service(str(source.get("service_name") or ""), source.get("engine"))
        if svc:
            params = dict(svc[2])
    except Exception:  # noqa: BLE001
        params = None
    if params is None and source.get("host"):
        params = {"host": source.get("host"), "port": source.get("port"), "dbname": source.get("dbname"),
                  "service_name": source.get("service_name")}
    if params is not None and credential and credential.get("user"):
        params["user"] = credential.get("user")
        params["password"] = credential.get("password")
    return params


# ── the work ────────────────────────────────────────────────────────────────
def _dump_database(job: dict) -> str:
    s, o = job["source"], job["options"]
    engine, method = (s.get("engine") or "").lower(), (s.get("method") or "").lower()
    p = job["params"]
    dbs = [d for d in (s.get("databases") or []) if d] or ([p.get("dbname")] if p.get("dbname") and engine != "oracle" else [])
    level = int(o.get("level") or 6)
    d = job["dir"]
    tool = job["tool"]
    if engine == "postgresql" and method == "pg_dump":
        pf = secret_file(d, "pgpass", pgpass_line(p.get("host"), p.get("port"), "*", p.get("user"), p.get("password") or ""))
        try:
            outs = []
            for db in (dbs or ["postgres"]):
                out = os.path.join(d, f"{_safe(db)}.dump")
                run_tool(job, build_pg_dump(tool, p, db, out, level), env={"PGPASSFILE": pf, "PGCONNECT_TIMEOUT": "15"})
                outs.append(out)
        finally:
            _rm(pf)
        if len(outs) == 1:
            return outs[0]
        return make_archive(outs, [], os.path.join(d, "postgresql-dumps"), "tar")["path"]
    if engine == "postgresql" and method == "pg_basebackup":
        pf = secret_file(d, "pgpass", pgpass_line(p.get("host"), p.get("port"), "*", p.get("user"), p.get("password") or ""))
        target = os.path.join(d, "basebackup")
        try:
            run_tool(job, build_pg_basebackup(tool, p, target), env={"PGPASSFILE": pf, "PGCONNECT_TIMEOUT": "15"})
        finally:
            _rm(pf)
        return make_archive([target], [], os.path.join(d, "pg_basebackup"), "tar")["path"]
    if engine in ("mysql", "mariadb") and method in ("mysqldump", "mariabackup"):
        cnf = secret_file(d, "client.cnf", mysql_cnf(p.get("host"), p.get("port"), p.get("user"), p.get("password") or ""))
        try:
            if method == "mysqldump":
                out = os.path.join(d, "mysqldump.sql.gz")
                run_tool(job, build_mysqldump(tool, cnf, dbs), gzip_stdout=out, level=level)
                return out
            target = os.path.join(d, "mariabackup")
            run_tool(job, build_mariabackup(tool, cnf, target))
        finally:
            _rm(cnf)
        return make_archive([target], [], os.path.join(d, "mariabackup"), "tar.gz", level, job["cancel"])["path"]
    if engine == "mongodb" and method == "mongodump":
        cfg = secret_file(d, "mongodump.yaml", mongo_config(p.get("password") or "")) if p.get("user") else ""
        out = os.path.join(d, "mongodump.archive.gz")
        try:
            run_tool(job, build_mongodump(tool, p, cfg, out, dbs))
        finally:
            _rm(cfg)
        return out
    if engine == "oracle" and method == "rman":
        rdir = os.path.join(d, "rman")
        os.makedirs(rdir, exist_ok=True)
        os_user = s.get("oracle_os_user") or "oracle"
        cmdfile = os.path.join(d, "backup.rman")
        with open(cmdfile, "w", encoding="ascii") as fh:
            fh.write(rman_script(rdir))
        if not IS_WIN and hasattr(os, "geteuid") and os.geteuid() == 0:
            try:
                import pwd
                pw = pwd.getpwnam(os_user)
                for x in (d, rdir, cmdfile):
                    os.chown(x, pw.pw_uid, pw.pw_gid)
            except (KeyError, ImportError, OSError) as e:
                raise RuntimeError(f"OS user {os_user!r} for RMAN not usable: {e}")
        env = {"ORACLE_SID": s.get("oracle_sid") or os.environ.get("ORACLE_SID", "")}
        if s.get("oracle_home"):
            env["ORACLE_HOME"] = s["oracle_home"]
        if not env["ORACLE_SID"]:
            raise RuntimeError("RMAN needs the ORACLE_SID of the database (policy source: oracle_sid)")
        run_tool(job, build_rman(tool, cmdfile, os.path.join(d, "rman.log"), os_user), env=env)
        return make_archive([rdir, os.path.join(d, "rman.log")], [], os.path.join(d, "rman-backup"), "tar")["path"]
    if engine == "oracle" and method == "expdp":
        directory = (s.get("oracle_directory") or "DATA_PUMP_DIR").upper()
        dpath = s.get("oracle_directory_path") or _oracle_dir_path(p, directory)
        if not dpath:
            raise RuntimeError(f"cannot find the path of Oracle directory {directory} (grant READ on it or set oracle_directory_path)")
        base = f"glx_{_safe(job['id'])}"
        par = secret_file(d, "expdp.par", expdp_parfile(p, directory, base, s.get("expdp_mode") or "full", s.get("schemas") or []))
        env = {}
        if s.get("oracle_home"):
            env["ORACLE_HOME"] = s["oracle_home"]
        try:
            run_tool(job, [tool, f"parfile={par}"], env=env)
        finally:
            _rm(par)
        moved = []
        for f in sorted(glob.glob(os.path.join(dpath, base + "*"))):
            dst = os.path.join(d, os.path.basename(f))
            shutil.move(f, dst)
            moved.append(dst)
        if not moved:
            raise RuntimeError(f"expdp finished but no {base}*.dmp was found in {dpath} (is the agent on the database server?)")
        return make_archive(moved, [], os.path.join(d, "expdp"), "tar.gz", level, job["cancel"])["path"]
    raise RuntimeError(f"unsupported backup method {method!r} for engine {engine!r}")


def _safe(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", str(s))[:80] or "db"


def run_shell(job: dict, label: str, command: str, timeout: float = 600) -> None:
    if IS_WIN:
        cmd = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command]
    else:
        cmd = ["/bin/sh", "-c", command]
    _log(job, label, f"{'Windows - PowerShell' if IS_WIN else 'Linux - sh'}: {command}")
    r = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=_creationflags())
    out = _ascii((r.stdout or b"").decode("utf-8", "replace") + (r.stderr or b"").decode("utf-8", "replace")).strip()
    if r.returncode != 0:
        raise RuntimeError(f"{label} command exited with code {r.returncode}: {out[-800:]}")
    if out:
        _log(job, f"{label} output", out[-800:])


def _archive_app(job: dict) -> str:
    s, o = job["source"], job["options"]
    paths = [x for x in (s.get("paths") or []) if x]
    excludes = list(s.get("excludes") or [])
    iis_name = None
    if s.get("iis_appcmd") and IS_WIN:
        appcmd = os.path.join(os.environ.get("windir") or "C:\\Windows", "system32", "inetsrv", "appcmd.exe")
        iis_name = f"guardlynx-{_safe(job['id'])}"
        run_tool(job, [appcmd, "add", "backup", iis_name])
        paths.append(os.path.join(os.environ.get("windir") or "C:\\Windows", "system32", "inetsrv", "backup", iis_name))
    present, missing = expand_paths(paths)
    for x in missing:
        _log(job, "warning", f"path not found, skipped: {x}")
    if not present:
        raise RuntimeError("none of the paths exists on this machine: " + ", ".join(paths))
    fmt = "zip" if IS_WIN else ("tar.gz" if (o.get("compression") or "gzip") != "none" else "tar")
    if fmt != "tar" and job.get("typed"):
        try:
            return _app_incremental(job, present, excludes)
        finally:
            if iis_name:
                try:
                    run_tool(job, [os.path.join(os.environ.get("windir") or "C:\\Windows", "system32", "inetsrv", "appcmd.exe"),
                                   "delete", "backup", iis_name])
                except RuntimeError as e:
                    _log(job, "warning", f"appcmd delete backup failed: {e}")
    try:
        r = make_archive(present, excludes, os.path.join(job["dir"], "app-backup"), fmt, int(o.get("level") or 6), job["cancel"])
    finally:
        if iis_name:
            try:
                run_tool(job, [os.path.join(os.environ.get("windir") or "C:\\Windows", "system32", "inetsrv", "appcmd.exe"),
                               "delete", "backup", iis_name])
            except RuntimeError as e:
                _log(job, "warning", f"appcmd delete backup failed: {e}")
    _log(job, "archived", f"{r['files']} files" + (f", {len(r['skipped'])} unreadable: {'; '.join(r['skipped'][:5])}" if r["skipped"] else ""))
    job["artifact_extra"] = {"files": r["files"], "skipped": len(r["skipped"])}
    return r["path"]


# -- v9.6.0: full / incremental / log backups ----------------------------------------------
def _typed(job: dict) -> Optional[str]:
    """A database backup of the type the server asked for (full | incremental | log). Returns the artifact
    path, or None to fall back to the plain full dump of _dump_database. Sets job["artifact_extra"] with
    backup_type (what was really done), position, covers_from / covers_to, source_bytes, and
    job["commit"] (state saved on the agent once the server confirms the upload)."""
    from collectors import backup_incr as BI
    s, o = job["source"], job["options"]
    engine, method = (s.get("engine") or "").lower(), (s.get("method") or "").lower()
    want = job.get("backup_type") or "full"
    prev = job.get("previous") or {}
    ppos = prev.get("position") or {}
    pitr = bool(job.get("pitr"))
    p, d, tool = job["params"], job["dir"], job["tool"]
    level = int(o.get("level") or 6)
    policy = str(job.get("policy") or job["id"])
    extra = job.setdefault("artifact_extra", {})
    started = BI.utcnow()

    def done(kind: str, position: dict, source_bytes: Optional[int], covers_from=None, covers_to=None, reason: Optional[str] = None):
        extra.update({"backup_type": kind, "position": position, "source_bytes": source_bytes,
                      "covers_from": BI.iso(covers_from), "covers_to": BI.iso(covers_to or BI.utcnow())})
        if reason:
            extra["type_reason"] = reason
            _log(job, "backup type", f"{kind} instead of {want}: {reason}")
        else:
            _log(job, "backup type", kind)

    if (engine, method) not in POINT_IN_TIME or (want == "full" and not pitr):
        if want != "full":
            extra["type_reason"] = f"{engine} {method} cannot take incremental backups - full backup taken"
            _log(job, "backup type", "full: " + extra["type_reason"])
        extra["backup_type"] = "full"
        return None

    # -- PostgreSQL ------------------------------------------------------------------------
    if engine == "postgresql":
        facts = BI.pg_facts(p)
        _log(job, "postgresql", f"version {facts['major']} ({facts['version_num']}), wal_level {facts['wal_level']}, "
                                f"max_wal_senders {facts['max_wal_senders']}, replication right {facts['replication']}"
                                + (f", summarize_wal {facts['summarize_wal']}" if facts["summarize_wal"] is not None else ""))
        slot = BI.slot_name(policy)
        pf = secret_file(d, "pgpass", pgpass_line(p.get("host"), p.get("port"), "*", p.get("user"), p.get("password") or ""))
        env = {"PGPASSFILE": pf, "PGCONNECT_TIMEOUT": "15"}
        try:
            if pitr:
                BI.pg_check_pitr(facts)
                if BI.pg_ensure_slot(p, slot):
                    _log(job, "replication slot", f"created {slot}: WAL from now on is kept on the database server until RADIS "
                                                  f"has copied it (max_slot_wal_keep_size = {facts.get('max_slot_wal_keep_size')})")
            st = BI.load_state(job["root"], policy)
            kind, reason = want, None
            if want == "incremental":
                if facts["major"] >= 17 and facts["summarize_wal"] and st.get("pg_manifest") and st.get("run_id") == prev.get("run_id") \
                        and os.path.exists(st["pg_manifest"]):
                    kind = "incremental"
                elif pitr and prev:
                    kind, reason = "log", (f"PostgreSQL {facts['major']} has no incremental base backup" if facts["major"] < 17 else
                                           "summarize_wal is off" if not facts["summarize_wal"] else "the previous backup_manifest is not on this agent")
                    reason += " - the changes since the last backup are copied as WAL instead"
                else:
                    kind, reason = "full", (f"PostgreSQL {facts['major']} has no incremental base backup (17 and newer with "
                                            "summarize_wal = on do) - turn on continuous log backup to copy only the changes")
            if want == "log" and not prev:
                kind, reason = "full", "no full backup yet"
            if kind == "log":
                if not pitr:
                    raise RuntimeError("log backup asked but continuous log backup is off for this policy")
                return _pg_log(job, BI, p, env, slot, ppos, prev, reason)
            if pitr:
                # start (or continue) the WAL stream BEFORE the base backup: every change from here on reaches a log backup
                wd, at = _pg_receive(job, BI, p, env, slot)
                _log(job, "wal stream", f"WAL is being collected in {wd} from before this backup (up to {at} so far)")
            target = os.path.join(d, "basebackup")
            inc = st.get("pg_manifest") if kind == "incremental" else None
            run_tool(job, BI.build_pg_basebackup(tool, p, target, f"guardlynx {job['id']}", inc), env=env)
        finally:
            _rm(pf)
        t_end = BI.utcnow()                          # the moment this backup restores to (before packing)
        mf = os.path.join(target, "backup_manifest")
        info = BI.pg_manifest_info(mf) if os.path.exists(mf) else {}
        keep = os.path.join(BI.wal_dir(job["root"], policy), f"backup_manifest.{job['id']}")
        shutil.copyfile(mf, keep + ".new") if os.path.exists(mf) else None
        out = os.path.join(d, "pg_basebackup.tar")
        members = [(os.path.join(target, n), n) for n in sorted(os.listdir(target))]
        with tarfile.open(out, "w") as tf:            # base.tar.gz / pg_wal.tar.gz are already gzip-compressed
            for path, arc in members:
                tf.add(path, arcname=arc)
        pos = {**info, "major": facts["major"], "slot": slot if pitr else None, "label": f"guardlynx {job['id']}"}
        job["commit"] = {"policy": policy, "state": {"run_id": job.get("run_id"), "pg_manifest": keep},
                         "rename": [(keep + ".new", keep)]}
        done(kind, pos, info.get("data_bytes"), covers_to=t_end, reason=reason)
        return out

    # -- MariaDB / MySQL (mariabackup / xtrabackup) -------------------------------------------
    if engine in ("mysql", "mariadb"):
        cnf = secret_file(d, "client.cnf", mysql_cnf(p.get("host"), p.get("port"), p.get("user"), p.get("password") or ""))
        try:
            kind, reason = want, None
            if want == "log" and not prev:
                kind, reason = "full", "no full backup yet"
            if kind == "incremental" and not ppos.get("to_lsn"):
                kind, reason = "full", "the previous backup has no LSN to continue from"
            if kind == "log":
                return _my_log(job, BI, p, ppos, prev, reason)
            target = os.path.join(d, "xbackup")
            run_tool(job, BI.build_mariabackup(tool, cnf, target, ppos.get("to_lsn") if kind == "incremental" else None))
        finally:
            _rm(cnf)
        t_end = BI.utcnow()
        pos = BI.mariabackup_position(target)
        raw = BI.dir_bytes(target)
        out = os.path.join(d, f"{method}-{kind}.tar.gz")
        BI.tar_gz([(target, "xbackup")], out, level, job["cancel"])
        if pitr:
            try:
                bl = BI.my_binlogs(p, flush=False)
                pos["binlog_basename"] = bl["basename"]
            except RuntimeError as e:
                raise RuntimeError(str(e))
        done(kind, pos, raw, covers_to=t_end, reason=reason)
        return out

    # -- Oracle RMAN --------------------------------------------------------------------------
    if engine == "oracle":
        kind = want if prev or want == "full" else "full"
        rdir = os.path.join(d, "rman")
        os.makedirs(rdir, exist_ok=True)
        os_user = s.get("oracle_os_user") or "oracle"
        cmdfile = os.path.join(d, "backup.rman")
        with open(cmdfile, "w", encoding="ascii") as fh:
            fh.write(BI.rman_script(kind, rdir))
        if not IS_WIN and hasattr(os, "geteuid") and os.geteuid() == 0:
            try:
                import pwd
                pw = pwd.getpwnam(os_user)
                for x in (d, rdir, cmdfile):
                    os.chown(x, pw.pw_uid, pw.pw_gid)
            except (KeyError, ImportError, OSError) as e:
                raise RuntimeError(f"OS user {os_user!r} for RMAN not usable: {e}")
        env = {"ORACLE_SID": s.get("oracle_sid") or os.environ.get("ORACLE_SID", "")}
        if s.get("oracle_home"):
            env["ORACLE_HOME"] = s["oracle_home"]
        if not env["ORACLE_SID"]:
            raise RuntimeError("RMAN needs the ORACLE_SID of the database (policy source: oracle_sid)")
        t0 = BI.utcnow()
        run_tool(job, build_rman(tool, cmdfile, os.path.join(d, "rman.log"), os_user), env=env)
        raw = BI.dir_bytes(rdir)
        out = os.path.join(d, f"rman-{kind}.tar")
        with tarfile.open(out, "w") as tf:            # RMAN pieces are already compressed (AS COMPRESSED BACKUPSET)
            tf.add(rdir, arcname="rman")
            tf.add(os.path.join(d, "rman.log"), arcname="rman.log")
        done(kind, {"rman": kind}, raw, covers_from=(prev.get("covers_to") and None) or None, covers_to=BI.utcnow(),
             reason=None if kind == want else "no full backup yet")
        if kind == "log":
            extra["covers_from"] = prev.get("covers_to") or BI.iso(t0)
        return out

    # -- MongoDB (oplog) ---------------------------------------------------------------------------
    if engine == "mongodb":
        cfg = secret_file(d, "mongodump.yaml", mongo_config(p.get("password") or "")) if p.get("user") else ""
        try:
            if want == "full" or not ppos.get("oplog_ts"):
                out = os.path.join(d, "mongodump-full.archive.gz")
                cmd = build_mongodump(tool, p, cfg, out, [])
                cmd.append("--oplog")
                run_tool(job, cmd)
                ts = BI.mongo_last_ts(p)
                done("full", {"oplog_ts": ts}, None, covers_to=BI.utcnow(),
                     reason=None if want == "full" else "no oplog position yet")
                return out
            ts_before = BI.mongo_last_ts(p)
            out = os.path.join(d, "oplog.archive.gz")
            run_tool(job, BI.build_mongodump_oplog(tool, p, cfg, out, ppos["oplog_ts"]))
            done("log", {"oplog_ts": ts_before or ppos["oplog_ts"], "from_ts": ppos["oplog_ts"]}, None,
                 covers_from=prev.get("covers_to"), covers_to=BI.utcnow())
            return out
        finally:
            _rm(cfg)
    return None


def _pg_receive(job: dict, BI, p: dict, env: dict, slot: str) -> Tuple[str, str]:
    """Stream WAL through the slot into the policy's WAL folder up to what is flushed now. Returns (folder, LSN).
    pg_receivewal continues where the folder ends (its .partial segment), so nothing is skipped between two calls."""
    tool = find_tool(["pg_receivewal"], job["source"])
    if not tool:
        raise RuntimeError("pg_receivewal not found next to pg_basebackup - install the PostgreSQL client tools")
    wdir = BI.wal_dir(job["root"], str(job.get("policy") or job["id"]))
    lsn = BI.pg_flush_lsn(p)
    BI.pg_nudge(p)                               # the receive stops once it has passed lsn: make sure something follows it
    run_tool(job, BI.build_pg_receivewal(tool, p, wdir, slot, lsn), env=env, timeout=1800)
    return wdir, lsn


def _pg_log(job: dict, BI, p: dict, env: dict, slot: str, ppos: dict, prev: dict, reason: Optional[str]) -> str:
    """Copy the WAL written since the last log backup: receive up to the flushed position through the replication
    slot and pack the complete segments plus the one still being written (under its final name; the next log
    backup carries it again, complete). Complete segments are deleted on the agent once the server has them."""
    t_cover = BI.utcnow()                        # everything committed before this moment is in the WAL received next
    wdir, lsn = _pg_receive(job, BI, p, env, slot)
    segs = BI.wal_segments(wdir)
    part = BI.wal_partials(wdir)
    names = segs + [x[:-8] for x in part[-1:]]
    if not names:
        raise RuntimeError(f"pg_receivewal finished but no WAL segment is in {wdir}")
    exp = ppos.get("last_segment") if prev.get("backup_type") == "log" else None
    if exp and names[0][:8] == exp[:8] and BI.seg_number(names[0]) > BI.seg_number(exp) + (0 if ppos.get("partial") else 1):
        raise RuntimeError(f"WAL continuity lost: the previous log backup ended in segment {exp}, this one starts at {names[0]} "
                           f"(the agent's WAL folder {wdir} was emptied, or the replication slot was dropped). Segments in between "
                           "are gone - take a new full backup now; restores are possible up to the previous log backup")
    out = os.path.join(job["dir"], f"wal-{names[0]}-{names[-1]}.tar.gz")
    members = [(os.path.join(wdir, x), x) for x in segs] + [(os.path.join(wdir, x), x[:-8]) for x in part[-1:]]
    raw = BI.tar_gz(members, out, int(job["options"].get("level") or 6), job["cancel"])
    lag = BI.pg_slot_lag(p, slot)
    _log(job, "wal", f"{len(segs)} complete segment(s)" + (f" + the open one {part[-1][:-8]}" if part else "")
         + f" up to {lsn}; the slot keeps {lag} bytes on the database server")
    job["commit"] = {"policy": str(job.get("policy") or job["id"]), "delete": [os.path.join(wdir, x) for x in segs]}
    extra = job["artifact_extra"]
    extra.update({"backup_type": "log", "position": {"first_segment": names[0], "last_segment": names[-1], "end_lsn": lsn,
                                                     "partial": bool(part), "segments": len(names), "slot": slot, "slot_lag_bytes": lag},
                  "source_bytes": raw, "covers_from": prev.get("covers_to"), "covers_to": BI.iso(t_cover)})
    if reason:
        extra["type_reason"] = reason
        _log(job, "backup type", f"log instead of {job.get('backup_type')}: {reason}")
    return out


def _my_log(job: dict, BI, p: dict, ppos: dict, prev: dict, reason: Optional[str]) -> str:
    """Copy the binary logs closed since the last log backup (FLUSH BINARY LOGS closes the current one)."""
    t_cover = BI.utcnow()                        # everything committed before this moment is in the logs closed next
    bl = BI.my_binlogs(p, flush=True)
    start = ppos.get("binlog_last") or None
    base = (job.get("chain") or {}).get("base_position") or {}
    files = BI.binlog_after(bl["files"], start, None if start else base.get("binlog_file"))
    if not files:
        raise RuntimeError("no closed binary log to copy (FLUSH BINARY LOGS did not rotate?)")
    out_dir = os.path.join(job["dir"], "binlogs")
    os.makedirs(out_dir, exist_ok=True)
    src_dir = os.path.dirname(bl["basename"] or "")
    local = bool(src_dir) and all(os.path.exists(os.path.join(src_dir, f)) for f in files)
    if local:
        for f in files:
            shutil.copyfile(os.path.join(src_dir, f), os.path.join(out_dir, f))
        _log(job, "binlogs", f"copied {len(files)} file(s) from {src_dir}: {files[0]} .. {files[-1]}")
    else:
        tool = find_tool(["mariadb-binlog", "mysqlbinlog"], job["source"])
        if not tool:
            raise RuntimeError("the binary logs are not readable on this machine and mysqlbinlog / mariadb-binlog is not installed")
        cnf = secret_file(job["dir"], "binlog.cnf", mysql_cnf(p.get("host"), p.get("port"), p.get("user"), p.get("password") or ""))
        try:
            for f in files:
                run_tool(job, [tool, f"--defaults-extra-file={cnf}", "--read-from-remote-server", "--raw",
                               f"--result-file={out_dir}{os.sep}", f], timeout=3600)
        finally:
            _rm(cnf)
        _log(job, "binlogs", f"read {len(files)} file(s) from the server: {files[0]} .. {files[-1]}")
    out = os.path.join(job["dir"], f"binlog-{files[0]}-{files[-1]}.tar.gz")
    raw = BI.tar_gz([(os.path.join(out_dir, f), f) for f in files], out, int(job["options"].get("level") or 6), job["cancel"])
    extra = job["artifact_extra"]
    extra.update({"backup_type": "log", "position": {"binlog_first": files[0], "binlog_last": files[-1], "binlog_files": files},
                  "source_bytes": raw, "covers_from": prev.get("covers_to"), "covers_to": BI.iso(t_cover)})
    if reason:
        extra["type_reason"] = reason
    return out


def _app_incremental(job: dict, present: List[str], excludes: List[str]) -> Optional[str]:
    """Files: full (every file + manifest) or incremental (new / changed files + manifest with the deleted ones).
    Returns the archive path, or None for the plain full archive of _archive_app (Windows zip)."""
    from collectors import backup_incr as BI
    o = job["options"]
    want = job.get("backup_type") or "full"
    prev = job.get("previous") or {}
    policy = str(job.get("policy") or job["id"])
    st = BI.load_state(job["root"], policy)
    cur = BI.file_manifest(present, lambda paths: walk_files(paths, excludes))
    kind, reason = want, None
    old = None
    if want == "incremental":
        if st.get("run_id") and st.get("run_id") == prev.get("run_id") and st.get("manifest"):
            try:
                with open(st["manifest"], "r", encoding="utf-8") as fh:
                    old = json.load(fh).get("files")          # {path: [size, mtime_ns]} of the previous backup
            except (OSError, ValueError, AttributeError):
                old = None
            if not isinstance(old, dict):
                old = None
        if old is None:
            kind, reason = "full", "the file list of the previous backup is not on this agent (agent reinstalled or state deleted)"
    extra = job.setdefault("artifact_extra", {})
    level = int(o.get("level") or 6)
    if kind == "incremental":
        diff = BI.manifest_diff(old, cur)
        sig = BI.ransomware_signals(diff, len(old), float(job.get("ransomware_threshold") or 30))
        take = diff["changed"] + diff["new"]
        _log(job, "incremental", f"{len(diff['changed'])} changed, {len(diff['new'])} new, {len(diff['deleted'])} deleted of {len(cur)} file(s)")
        if sig["suspected"]:
            _log(job, "RANSOMWARE SUSPECTED", "; ".join(sig["reasons"]))
        extra["ransomware"] = sig
    else:
        diff, take = None, list(cur)
    mf = BI.write_manifest_file(job["dir"], {"format": "guardlynx-files/1", "type": kind, "files": {p: v for p, v in cur.items()},
                                             "deleted": diff["deleted"] if diff else [], "roots": present})
    out = os.path.join(job["dir"], f"app-{kind}.tar.gz")
    members = [(x, _arcname(x)) for x in take] + [(mf, BI.MANIFEST_NAME)]
    raw = 0
    skipped = []
    with tarfile.open(out, "w:gz", compresslevel=level) as tf:
        for path, arc in members:
            if job["cancel"].is_set():
                raise RuntimeError("cancelled")
            try:
                tf.add(path, arcname=arc, recursive=False)
                raw += os.path.getsize(path)
            except OSError as e:
                skipped.append(f"{path}: {e.strerror or e}")
    keep = os.path.join(job["root"], BI.STATE_DIR, f"{BI.re.sub(r'[^A-Za-z0-9_.-]', '_', policy)[:80]}.files.json")
    shutil.copyfile(mf, keep + ".new")
    job["commit"] = {"policy": policy, "state": {"run_id": job.get("run_id"), "manifest": keep}, "rename": [(keep + ".new", keep)]}
    extra.update({"backup_type": kind, "files": len(take), "files_total": len(cur), "skipped": len(skipped), "source_bytes": raw,
                  "position": {"files_total": len(cur), "deleted": len(diff["deleted"]) if diff else 0}, "covers_to": BI.iso(BI.utcnow())})
    if reason:
        extra["type_reason"] = reason
        _log(job, "backup type", f"full instead of incremental: {reason}")
    _log(job, "archived", f"{len(take)} file(s)" + (f", {len(skipped)} unreadable: {'; '.join(skipped[:5])}" if skipped else ""))
    return out


def commit_state(job: dict) -> None:
    """After the server confirmed the upload: save the policy state, delete WAL segments that are now in the bucket."""
    from collectors import backup_incr as BI
    c = job.get("commit") or {}
    for a, b in c.get("rename") or []:
        try:
            os.replace(a, b)
        except OSError:
            pass
    if c.get("state") is not None:
        st = BI.load_state(job["root"], c["policy"])
        st.update(c["state"])
        BI.save_state(job["root"], c["policy"], st)
    for f in c.get("delete") or []:
        try:
            os.remove(f)
        except OSError:
            pass


def _worker(job: dict) -> None:
    started = time.time()
    try:
        s, o = job["source"], job["options"]
        if job["kind"] == "app" and s.get("quiesce_before"):
            run_shell(job, "quiesce before", s["quiesce_before"])
        try:
            if job["kind"] == "database":
                path = _typed(job) or _dump_database(job)
            else:
                path = _archive_app(job)
        finally:
            if job["kind"] == "app" and s.get("quiesce_after"):
                try:
                    run_shell(job, "quiesce after", s["quiesce_after"])
                except Exception as e:  # noqa: BLE001
                    _log(job, "warning", f"quiesce after failed: {e}")
        size = os.path.getsize(path)
        _log(job, "dumped", f"{os.path.basename(path)} {size} bytes in {int(time.time() - started)} s")
        ex = job.setdefault("artifact_extra", {})
        ex.setdefault("backup_type", "full")
        if ex.get("source_bytes") is None and job.get("stdout_bytes"):
            ex["source_bytes"] = job["stdout_bytes"]
        if ex.get("source_bytes"):
            _log(job, "compressed", f"{ex['source_bytes']} bytes before compression, {size} after "
                                    f"({max(0, round(100 - 100.0 * size / ex['source_bytes'], 1))}% smaller)")
        fmt = _fmt(path)
        if o.get("encrypt"):
            from collectors import backup_crypt as C
            key = C.load_key(o.get("key_b64") or "")
            enc = path + ".enc"
            r = C.encrypt_file(path, enc, key)
            _rm(path)
            path, sha = enc, r["sha256"]
            _log(job, "encrypted", f"AES-256-GCM, key id {C.key_id(key)}, {r['bytes_out']} bytes")
        else:
            sha = sha256_file(path)
        job["artifact"] = {"name": os.path.basename(path), "path": path, "size": os.path.getsize(path), "sha256": sha,
                           "format": fmt, "encrypted": bool(o.get("encrypt")), "tool": job.get("tool_version"),
                           "seconds": round(time.time() - started, 1), **(job.get("artifact_extra") or {})}
        job["state"] = "ready"
        _log(job, "ready", f"{job['artifact']['name']} {job['artifact']['size']} bytes sha256 {sha}")
    except Exception as e:  # noqa: BLE001
        job["state"] = "cancelled" if job["cancel"].is_set() else "failed"
        job["error"] = _ascii(e)[:2000]
        _log(job, job["state"], job["error"])
    finally:
        job.pop("credential", None)
        job.pop("params", None)
        o = job.get("options") or {}
        o.pop("key_b64", None)
        _save(job)


def _fmt(path: str) -> str:
    for ext, f in ((".tar.gz", "tar.gz"), (".zip", "zip"), (".tar", "tar"), (".dump", "pg_dump custom"),
                   (".sql.gz", "sql.gz"), (".archive.gz", "mongodump archive (gzip)")):
        if path.endswith(ext):
            return f
    return "file"


def _tool_version(tool: str) -> Optional[str]:
    if os.path.basename(tool).lower().startswith(("rman", "expdp")):
        return os.path.basename(tool)
    try:
        r = subprocess.run([tool, "--version"], capture_output=True, timeout=20, creationflags=_creationflags())
        return _ascii((r.stdout or r.stderr or b"").decode("utf-8", "replace").strip().splitlines()[0])[:120]
    except Exception:  # noqa: BLE001
        return None


TOOLS = {("postgresql", "pg_dump"): ["pg_dump"], ("postgresql", "pg_basebackup"): ["pg_basebackup"],
         ("mysql", "mysqldump"): ["mysqldump", "mariadb-dump"], ("mariadb", "mysqldump"): ["mariadb-dump", "mysqldump"],
         ("mysql", "mariabackup"): ["mariabackup", "mariadb-backup"], ("mariadb", "mariabackup"): ["mariabackup", "mariadb-backup"],
         ("mongodb", "mongodump"): ["mongodump"], ("oracle", "rman"): ["rman"], ("oracle", "expdp"): ["expdp"],
         ("mysql", "xtrabackup"): ["xtrabackup"], ("mariadb", "xtrabackup"): ["mariabackup", "mariadb-backup"]}
# v9.6.0: which methods take incremental / log (point-in-time) backups
INCREMENTAL = {("postgresql", "pg_basebackup"), ("mysql", "mariabackup"), ("mariadb", "mariabackup"), ("mysql", "xtrabackup"),
               ("mariadb", "xtrabackup"), ("oracle", "rman")}
POINT_IN_TIME = INCREMENTAL | {("mongodb", "mongodump")}


def _cleanup_stale(root: str, keep: str) -> None:
    try:
        for n in os.listdir(root):
            p = os.path.join(root, n)
            if n != keep and n.startswith("glx-") and os.path.isdir(p) and time.time() - os.path.getmtime(p) > 48 * 3600:
                with _lock:
                    busy = n in JOBS and JOBS[n].get("state") in ("dumping", "uploading")
                if not busy:
                    _rm(p)
    except OSError:
        pass


# ── commands ────────────────────────────────────────────────────────────────
def backup_run(args: dict) -> dict:
    """Start a backup. args: {job_id, kind, source, options, credential?}."""
    job_id = str(args.get("job_id") or "")
    if not JOB_RE.match(job_id):
        return {"success": False, "error": "job_id must be 1-64 characters A-Z a-z 0-9 _ -"}
    kind = args.get("kind")
    if kind not in ("database", "app"):
        return {"success": False, "error": "kind must be database or app"}
    source, options = dict(args.get("source") or {}), dict(args.get("options") or {})
    btype = args.get("backup_type")                       # v9.6.0: full | incremental | log (None: a plain full, as before)
    if btype not in (None, "full", "incremental", "log"):
        return {"success": False, "error": "backup_type must be full, incremental or log"}
    is_log = btype == "log"
    with _lock:
        cur = JOBS.get(job_id)
        if cur and cur.get("state") in ("dumping", "uploading"):
            return {"success": True, "job_id": job_id, "state": cur["state"], "already_running": True}
        # a log backup (a few minutes of WAL / binary logs) may run while a long dump runs; one per policy
        busy = [j for j in JOBS.values() if j.get("state") == "dumping" and (not is_log) and not j.get("log_job")]

        if is_log:
            busy = [j for j in JOBS.values() if j.get("state") in ("dumping", "uploading", "ready", "batch_done") and j.get("log_job")
                    and str(j.get("policy")) == str(args.get("policy"))]
    if busy:
        return {"success": False, "error": f"another backup is running on this agent ({busy[0]['id']}); one at a time"}
    root = source.get("staging_dir") or default_staging()
    try:
        os.makedirs(root, exist_ok=True)
        if not IS_WIN:
            os.chmod(root, 0o700)
    except OSError as e:
        return {"success": False, "error": _ascii(f"cannot create the staging folder {root}: {e}")}
    _cleanup_stale(root, job_id)
    d = os.path.join(root, job_id)
    _rm(d)
    os.makedirs(d, exist_ok=True)
    job = {"id": job_id, "kind": kind, "state": "dumping", "dir": d, "root": root, "log": [], "error": None,
           "artifact": None, "parts": {}, "bytes_done": 0, "started_at": _now(), "cancel": threading.Event(),
           "source": source, "options": options, "credential": args.get("credential"), "proc": None,
           # v9.6.0 typed backups
           "typed": btype is not None, "backup_type": btype or "full", "log_job": is_log, "policy": args.get("policy"),
           "run_id": args.get("run_id"), "previous": args.get("previous") or {}, "chain": args.get("chain") or {},
           "pitr": bool(args.get("pitr")), "ransomware_threshold": args.get("ransomware_threshold")}
    try:
        estimate, factor, method = None, SPACE_FACTOR["archive"], "archive"
        if kind == "database":
            engine, method = (source.get("engine") or "").lower(), (source.get("method") or "").lower()
            names = TOOLS.get((engine, method))
            if not names:
                raise RuntimeError(f"unsupported backup method {method!r} for engine {engine!r}")
            tool = find_tool(names, source)
            if not tool:
                where = "ORACLE_HOME\\bin" if engine == "oracle" and IS_WIN else "$ORACLE_HOME/bin" if engine == "oracle" else "PATH"
                raise RuntimeError(f"{' / '.join(names)} not found on this machine ({where} and the usual install folders) - "
                                   f"install the client tools or set the tool path in the policy")
            job["tool"] = tool
            job["tool_version"] = _tool_version(tool)
            params = connection_params(source, args.get("credential"))
            if params is None and method != "rman":
                raise RuntimeError(f"service {source.get('service_name')!r} is not configured on this agent - attach its database "
                                   f"credential on the Agents page (the backup uses the credential the inspector holds)")
            job["params"] = params or {}
            if source.get("min_free_gb") in (None, ""):
                estimate = estimate_db(engine, method, params or {}, [x for x in (source.get("databases") or []) if x])
            factor = SPACE_FACTOR.get(method, 1.0)
        else:
            if source.get("min_free_gb") in (None, ""):
                estimate = _dir_size(expand_paths(source.get("paths") or [])[0], source.get("excludes") or [])
        if options.get("encrypt"):
            factor *= 2
        if is_log:
            estimate, factor = 256 * 1024 * 1024, 1.0
        free = _free(d)
        if source.get("min_free_gb") not in (None, ""):
            need = int(float(source["min_free_gb"]) * 1024 ** 3)
            why = f"min_free_gb {source['min_free_gb']}"
        else:
            need = max(MIN_FREE_DEFAULT if not is_log else FLOOR_FREE, int((estimate or 0) * factor))
            why = (f"source size {_gb(estimate)} x {factor:g} ({method}{', encrypted copy' if options.get('encrypt') else ''})"
                   if estimate is not None else "size unknown - 1 GB minimum")
        _log(job, "precheck", f"staging {d}: {_gb(free)} free, needs about {_gb(need)} ({why})"
             + (f"; tool {job.get('tool')} ({job.get('tool_version') or 'version unknown'})" if job.get("tool") else ""))
        if free < need:
            raise RuntimeError(f"not enough free space in {root}: {_gb(free)} free, about {_gb(need)} needed ({why}) - "
                               f"choose another staging folder or set 'minimum free GB' in the policy")
    except Exception as e:  # noqa: BLE001
        job["state"], job["error"] = "failed", _ascii(e)[:2000]
        _log(job, "failed", job["error"])
        job.pop("credential", None)
        job.pop("params", None)
        with _lock:
            JOBS[job_id] = job
        return {"success": False, "job_id": job_id, "error": job["error"], "log": job["log"][-20:]}
    with _lock:
        JOBS[job_id] = job
    t = threading.Thread(target=_worker, args=(job,), name=f"backup-{job_id}", daemon=True)
    job["thread"] = t
    t.start()
    return {"success": True, "job_id": job_id, "state": "dumping", "staging": d, "tool": job.get("tool"),
            "tool_version": job.get("tool_version"), "log": job["log"][-20:]}


class _Slice:
    """A file range for requests: has a length (Content-Length, never chunked encoding) and reports progress."""

    def __init__(self, path: str, offset: int, length: int, progress: Callable[[int], None], cancel: threading.Event):
        self._fh = open(path, "rb")
        self._fh.seek(offset)
        self._left = length
        self._len = length
        self._progress = progress
        self._cancel = cancel

    def __len__(self):
        return self._len

    def read(self, n: int = -1) -> bytes:
        if self._cancel.is_set():
            raise IOError("cancelled")
        if self._left <= 0:
            return b""
        n = self._left if n is None or n < 0 else min(n, self._left)
        b = self._fh.read(n)
        self._left -= len(b)
        self._progress(len(b))
        return b

    def close(self):
        self._fh.close()


def _part_md5(path: str, offset: int, length: int) -> str:
    import base64
    h = hashlib.md5()   # noqa: S324 - Content-MD5 is what the providers check
    with open(path, "rb") as fh:
        fh.seek(offset)
        left = length
        while left > 0:
            b = fh.read(min(left, 1024 * 1024))
            if not b:
                break
            h.update(b)
            left -= len(b)
    return base64.b64encode(h.digest()).decode()


def upload_part(job: dict, part: dict, path: str, md5: bool, http=None, sleep=time.sleep) -> dict:
    """PUT one byte range; 3 tries on network errors / 5xx / 408 / 429. Returns {n, ok, etag, status, error, attempts}."""
    import requests
    http = http or requests
    n, off, ln = int(part["n"]), int(part.get("offset") or 0), int(part.get("length") or 0)
    headers = {k: str(v) for k, v in (part.get("headers") or {}).items()}
    headers["Content-Length"] = str(ln)
    if md5:
        headers["Content-MD5"] = _part_md5(path, off, ln)
    res = {"n": n, "ok": False, "etag": None, "status": None, "error": None, "attempts": 0}
    for attempt in range(1, PART_TRIES + 1):
        res["attempts"] = attempt
        done = [0]

        def prog(k, done=done):
            done[0] += k
            with _lock:
                job["bytes_done"] = job.get("bytes_done", 0) + k
        body = _Slice(path, off, ln, prog, job["cancel"])
        try:
            r = http.request(part.get("method") or "PUT", part["url"], data=body, headers=headers, timeout=(20, 600))
            res["status"] = r.status_code
            if 200 <= r.status_code < 300:
                res.update(ok=True, etag=r.headers.get("ETag") or r.headers.get("etag"), error=None)
                return res
            res["error"] = _ascii(f"HTTP {r.status_code}: {(r.text or '')[:300]}")
            retry = r.status_code >= 500 or r.status_code in (408, 429)
        except Exception as e:  # noqa: BLE001
            res["error"] = _ascii(f"{e.__class__.__name__}: {e}")[:300]
            retry = not job["cancel"].is_set()
        finally:
            body.close()
        with _lock:
            job["bytes_done"] = max(0, job.get("bytes_done", 0) - done[0])
        if not retry or attempt == PART_TRIES:
            break
        sleep(2 ** attempt)
    return res


def _upload_worker(job: dict, parts: List[dict], threads: int, md5: bool) -> None:
    from concurrent.futures import ThreadPoolExecutor
    path = job["artifact"]["path"]
    _log(job, "uploading", f"{len(parts)} part(s), {threads} thread(s)")
    try:
        with ThreadPoolExecutor(max_workers=max(1, min(int(threads), 8))) as ex:
            for r in ex.map(lambda p: upload_part(job, p, path, md5), parts):
                with _lock:
                    job["parts"][str(r["n"])] = r
                if not r["ok"]:
                    _log(job, "part failed", f"part {r['n']}: {r['error']} after {r['attempts']} tries")
        ok = sum(1 for p in parts if job["parts"].get(str(p["n"]), {}).get("ok"))
        _log(job, "batch done", f"{ok}/{len(parts)} part(s) uploaded")
        job["state"] = "cancelled" if job["cancel"].is_set() else "batch_done"
    except Exception as e:  # noqa: BLE001
        job["state"], job["error"] = "failed", _ascii(e)[:1000]
        _log(job, "failed", job["error"])
    _save(job)


def backup_upload(args: dict) -> dict:
    """Upload byte ranges with signed URLs. args: {job_id, parts, threads, md5}."""
    job_id = str(args.get("job_id") or "")
    with _lock:
        job = JOBS.get(job_id)
    if not job:
        return {"success": False, "error": f"unknown backup job {job_id} (the agent restarted?)"}
    if job.get("state") not in ("ready", "batch_done"):
        return {"success": False, "error": f"job {job_id} is {job.get('state')}, not ready to upload"}
    parts = list(args.get("parts") or [])
    if not parts:
        return {"success": False, "error": "no parts to upload"}
    size = int(job["artifact"]["size"])
    for p in parts:
        if int(p.get("offset", 0)) < 0 or int(p.get("offset", 0)) + int(p.get("length", 0)) > size or not p.get("url"):
            return {"success": False, "error": f"part {p.get('n')} is outside the file or has no URL"}
    job["state"] = "uploading"
    job["batch"] = [str(int(p["n"])) for p in parts]
    t = threading.Thread(target=_upload_worker, args=(job, parts, int(args.get("threads") or 2), bool(args.get("md5"))),
                         name=f"backup-up-{job_id}", daemon=True)
    t.start()
    return {"success": True, "job_id": job_id, "state": "uploading", "parts": len(parts)}


def _public(job: dict) -> dict:
    a = dict(job.get("artifact") or {}) or None
    if a:
        a.pop("path", None)
    return {"success": True, "job_id": job["id"], "state": job.get("state"), "error": job.get("error"), "artifact": a,
            "parts": {n: r for n, r in (job.get("parts") or {}).items() if n in (job.get("batch") or [])}, "bytes_done": job.get("bytes_done", 0), "log": (job.get("log") or [])[-60:],
            "started_at": job.get("started_at")}


def backup_status(args: dict) -> dict:
    """args: {job_id, staging_dir?}. Unknown in memory -> the status.json a previous agent process left."""
    job_id = str(args.get("job_id") or "")
    with _lock:
        job = JOBS.get(job_id)
    if job:
        return _public(job)
    root = (args.get("staging_dir") or default_staging())
    if JOB_RE.match(job_id):
        f = os.path.join(root, job_id, "status.json")
        try:
            with open(f, "r", encoding="ascii") as fh:
                old = json.load(fh)
            st = old.get("state")
            if st in ("dumping", "uploading", "ready", "batch_done"):
                old["state"], old["error"] = "failed", f"interrupted: the agent restarted while the job was {st}"
            return _public({**old, "id": job_id})
        except (OSError, ValueError):
            pass
    return {"success": False, "job_id": job_id, "state": "unknown", "error": f"unknown backup job {job_id} (the agent restarted?)"}


def backup_cancel(args: dict) -> dict:
    """args: {job_id, cleanup_only?, staging_dir?}: stop the work and delete the staging folder."""
    job_id = str(args.get("job_id") or "")
    with _lock:
        job = JOBS.get(job_id)
    if job:
        if args.get("cleanup_only") and job.get("commit") and job.get("state") in ("ready", "batch_done"):
            try:
                commit_state(job)
            except Exception as e:  # noqa: BLE001 - the backup is safe in the bucket; the next one is full
                print(f"[backup] {job_id}: could not save the backup state: {_ascii(e)}")
        job["cancel"].set()
        proc = job.get("proc")
        if proc is not None:
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass
        if not args.get("cleanup_only") and job.get("state") in ("dumping", "uploading", "ready", "batch_done"):
            job["state"] = "cancelled"
        th = job.get("thread")
        if th is not None and th.is_alive():
            th.join(timeout=20)
        _rm(job.get("dir"))
        with _lock:
            JOBS.pop(job_id, None)
        return {"success": True, "job_id": job_id, "state": "cleaned" if args.get("cleanup_only") else "cancelled"}
    if JOB_RE.match(job_id):
        _rm(os.path.join(args.get("staging_dir") or default_staging(), job_id))
    return {"success": True, "job_id": job_id, "state": "cleaned"}


register("backup_run", backup_run)
register("backup_upload", backup_upload)
register("backup_status", backup_status)
register("backup_cancel", backup_cancel)
