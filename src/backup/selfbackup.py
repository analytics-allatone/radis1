"""Backup of RADIS itself (runs in the API process, not through an agent).

The archive (a plain tar: the dump inside is already compressed) holds
    guardlynx-db.dump        pg_dump -Fc of RADIS's own database (the TimescaleDB of docker compose or
                             DATABASE_URL); the password goes through a 0600 PGPASSFILE, never argv
    config/.env              the settings (CRED_ENC_KEY, JWT secret, DB / MQTT passwords - encrypt the backup!)
    config/docker-compose.yml
    config/certs/            the broker / API certificates (src/infra/certs)
    config/mosquitto.conf
    config/vpn/              the VPN sidecar folder (the tunnels' own settings are in the database)
    MANIFEST.txt             what is inside, pg_dump / server versions, sizes and sha256 of every member
In the container these files come from the read-only mount BACKUP_HOST_CONFIG_DIR (docker-compose.yml
mounts them at /app/hostcfg); outside Docker the project folder is used. The WAF gateways' and VPN
connections' configuration lives in the database, so the dump carries it.

pg_dump must be at least the server's major version (TimescaleDB pg16 -> postgresql-client-16, which
the Dockerfile installs from the PostgreSQL apt repository); an older pg_dump is refused with that
message instead of producing a failed dump.
"""
from __future__ import annotations

import asyncio
import glob
import hashlib
import os
import re
import shutil
import tarfile
import tempfile
from datetime import datetime, timezone
from typing import Callable, Optional

CONFIG_ITEMS = {"env": [".env"], "compose": ["docker-compose.yml"], "certs": ["certs", "src/infra/certs"],
                "mosquitto": ["mosquitto.conf", "src/infra/mosquitto/mosquitto.conf"], "vpn": ["vpn"]}
INCLUDE_DEFAULT = ["database", "env", "compose", "certs", "mosquitto", "vpn"]


def project_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def host_config_dir() -> str:
    d = os.environ.get("BACKUP_HOST_CONFIG_DIR")
    if d:
        return d
    return "/app/hostcfg" if os.path.isdir("/app/hostcfg") else project_root()


def staging_root() -> str:
    d = os.environ.get("BACKUP_STAGING_DIR") or ("/app/data/backup-staging" if os.path.isdir("/app/data") else
                                                  os.path.join(tempfile.gettempdir(), "guardlynx-backup"))
    os.makedirs(d, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def find_pg_dump() -> Optional[str]:
    if os.environ.get("BACKUP_PG_DUMP"):
        return os.environ["BACKUP_PG_DUMP"]
    cands = sorted(glob.glob("/usr/lib/postgresql/*/bin/pg_dump") + glob.glob("/usr/pgsql-*/bin/pg_dump"),
                   key=lambda p: [int(x) for x in re.findall(r"\d+", p)[:1]] or [0], reverse=True)
    return cands[0] if cands else shutil.which("pg_dump")


def pgpass_line(host, port, user, password) -> str:
    esc = lambda s: str(s or "").replace("\\", "\\\\").replace(":", "\\:")   # noqa: E731
    return f"{esc(host or '*')}:{esc(port or '*')}:*:{esc(user)}:{esc(password)}\n"


def db_target(url: Optional[str] = None) -> dict:
    """host / port / user / password / database / sslmode of RADIS's own database."""
    from sqlalchemy.engine import make_url
    if url is None:
        from core.settings import settings
        url = settings.sync_database_url
    u = make_url(url)
    return {"host": u.host or "127.0.0.1", "port": u.port or 5432, "user": u.username, "password": u.password,
            "database": u.database, "sslmode": (u.query or {}).get("sslmode")}


def _major(text: str) -> Optional[int]:
    m = re.search(r"(\d+)(?:\.\d+)?", text or "")
    return int(m.group(1)) if m else None


async def _run(cmd: list[str], env: dict, log: Callable[[str, str], None], timeout: float = 6 * 3600) -> str:
    proc = await asyncio.create_subprocess_exec(*cmd, env={**os.environ, **env}, stdout=asyncio.subprocess.PIPE,
                                                stderr=asyncio.subprocess.STDOUT)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout)
    except asyncio.TimeoutError:
        proc.kill()
        raise RuntimeError(f"{os.path.basename(cmd[0])} ran longer than {int(timeout)} s")
    text = (out or b"").decode("utf-8", "replace").strip()
    if proc.returncode != 0:
        raise RuntimeError(f"{os.path.basename(cmd[0])} exited with code {proc.returncode}: {text[-1500:]}")
    return text


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


async def build(job_id: str, include: list[str], log: Callable[[str, str], None], *, server_major: Optional[int] = None,
                url: Optional[str] = None, config_dir: Optional[str] = None, level: int = 6) -> dict:
    """Builds the archive in <staging>/<job_id>/. Returns {path, size, sha256, format, members}."""
    include = list(include or INCLUDE_DEFAULT)
    d = os.path.join(staging_root(), job_id)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d, mode=0o700)
    members: list[tuple[str, str]] = []            # (path on disk, name in archive)
    manifest = [f"RADIS self-backup {job_id}", f"created {datetime.now(timezone.utc).isoformat()}"]
    if "database" in include:
        tool = find_pg_dump()
        if not tool:
            raise RuntimeError("pg_dump is not installed in this container - rebuild the API image (the v9.3 Dockerfile installs "
                               "postgresql-client-16): Linux - bash as root: docker compose build sentinel-api && docker compose up -d")
        ver = await _run([tool, "--version"], {}, log)
        tmaj = _major(ver.split(")")[-1] if ")" in ver else ver)
        if server_major and tmaj and tmaj < server_major:
            raise RuntimeError(f"{ver.strip()} cannot dump a PostgreSQL {server_major} server - install postgresql-client-{server_major} "
                               f"(the v9.3 Dockerfile does: rebuild the API image)")
        t = db_target(url)
        pf = os.path.join(d, ".pgpass")
        fd = os.open(pf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(pgpass_line(t["host"], t["port"], t["user"], t["password"] or ""))
        out = os.path.join(d, "guardlynx-db.dump")
        env = {"PGPASSFILE": pf, "PGCONNECT_TIMEOUT": "15"}
        if t.get("sslmode"):
            env["PGSSLMODE"] = str(t["sslmode"])
        cmd = [tool, "-Fc", f"-Z{int(level)}", "-h", t["host"], "-p", str(t["port"]), "-U", t["user"] or "postgres",
               "-d", t["database"], "-f", out, "--no-password"]
        log("exec", " ".join(cmd))
        try:
            text = await _run(cmd, env, log)
        finally:
            try:
                os.remove(pf)
            except OSError:
                pass
        if text:
            log("pg_dump output", text[-1500:])
        log("dumped", f"database {t['database']} on {t['host']}:{t['port']} -> {os.path.getsize(out)} bytes ({ver.strip()})")
        members.append((out, "guardlynx-db.dump"))
        manifest.append(f"database: {t['database']}@{t['host']}:{t['port']} with {ver.strip()} (server major {server_major or '?'})")
    base = config_dir or host_config_dir()
    for item in include:
        if item == "database":
            continue
        found = None
        for rel in CONFIG_ITEMS.get(item, []):
            p = os.path.join(base, rel)
            if os.path.exists(p):
                found = p
                break
        if not found:
            log("warning", f"{item}: none of {', '.join(CONFIG_ITEMS.get(item, []))} under {base} - not in this backup")
            manifest.append(f"{item}: not found under {base}")
            continue
        members.append((found, "config/" + os.path.basename(found.rstrip('/'))))
    if not members:
        raise RuntimeError("nothing to back up: no database selected and no configuration file found")
    out = os.path.join(d, "guardlynx-backup.tar")
    files: list[tuple[str, str]] = []
    for path, arc in members:
        if os.path.isfile(path):
            files.append((path, arc))
        else:
            for f in sorted(glob.glob(os.path.join(path, "**", "*"), recursive=True)):
                if os.path.isfile(f):
                    files.append((f, f"{arc}/{os.path.relpath(f, path).replace(os.sep, '/')}"))
    sums, skipped = [], []
    with tarfile.open(out, "w") as tf:
        for path, arc in files:
            try:
                sha = _sha(path)
                tf.add(path, arcname=arc, recursive=False)
                sums.append(f"{sha}  {arc}  {os.path.getsize(path)}")
            except OSError as e:
                skipped.append(arc)
                log("warning", f"{arc}: cannot be read ({e.strerror or e}) - not in this backup. In Docker the API runs as uid 10001: "
                               f"make the file readable for it (Linux - bash as root: chmod 644 <file>, or setfacl -m u:10001:r <file>)")
        mf = os.path.join(d, "MANIFEST.txt")
        with open(mf, "w", encoding="utf-8") as fh:
            fh.write("\n".join(manifest + [f"unreadable, not included: {', '.join(skipped)}" if skipped else "",
                                           "", "sha256  member  bytes", *sums]) + "\n")
        tf.add(mf, arcname="MANIFEST.txt")
    for path, arc in members:
        if path.startswith(d):
            os.remove(path)
    log("archived", f"{len(members)} item(s), {len(sums)} file(s): {', '.join(a for _, a in members)}"
        + (f"; {len(skipped)} unreadable file(s) skipped" if skipped else ""))
    return {"path": out, "dir": d, "size": os.path.getsize(out), "format": "tar", "members": [a for _, a in members]}


def cleanup(job_id: str) -> None:
    shutil.rmtree(os.path.join(staging_root(), job_id), ignore_errors=True)
