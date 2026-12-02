"""Wait for the database at startup and explain any problem in one line.

Instead of crashing with a long traceback (and Docker restarting the API in a
loop), the API keeps retrying with back-off and prints *why* it cannot connect
and what to change. A missing database is created when the user is allowed to.
"""
from __future__ import annotations

import asyncio
import socket
import time

import asyncpg
from sqlalchemy.engine import make_url

from core.settings import settings


def _params() -> dict:
    u = make_url(settings.async_database_url)
    p = {"user": u.username, "password": u.password, "host": u.host or "localhost",
         "port": u.port or 5432, "database": u.database}
    if u.query.get("ssl"):
        p["ssl"] = u.query["ssl"]
    return p


def _where(p: dict) -> str:
    t = settings.db_target
    kind = "bundled database (container sentinelpg)" if t["bundled"] else f"database from {t['via']}"
    return f"{kind} {p['user']}@{p['host']}:{p['port']}/{p['database']}"


def diagnose(exc: BaseException, p: dict) -> tuple[str, bool]:
    """(message, retry_makes_sense)"""
    bundled = settings.db_target["bundled"]
    if isinstance(exc, asyncpg.InvalidPasswordError):
        fix = ("the sentinelpg container creates/updates DB_USER with DB_PASSWORD from .env each time it starts — "
               "restart it: docker compose up -d sentinelpg  (then check: docker compose logs sentinelpg)"
               if bundled else "set DB_USER/DB_PASSWORD (or DATABASE_URL) to that server's login")
        # PostgreSQL deliberately gives the same answer for an unknown user
        return f"login refused for user '{p['user']}' (wrong password, or no such user on that server) — {fix}", True
    if isinstance(exc, asyncpg.InvalidAuthorizationSpecificationError):
        fix = ("restart the database container so it creates the user from .env: docker compose up -d sentinelpg"
               if bundled else f"create the user on that server or use an existing one: CREATE ROLE \"{p['user']}\" LOGIN PASSWORD '…';")
        return f"user '{p['user']}' does not exist on the server — {fix}", True
    text = str(exc).lower()
    if "rejected ssl upgrade" in text:
        return ("the server does not support SSL but DB_SSLMODE asks for it — set DB_SSLMODE=prefer "
                "(or disable) in .env"), True
    if "no pg_hba.conf entry" in text and "no encryption" in text or "ssl" in text and "required" in text:
        return "the server requires an encrypted (SSL) connection — set DB_SSLMODE=require in .env", True
    if "no pg_hba.conf entry" in text:
        return (f"the server's pg_hba.conf does not allow user '{p['user']}' from this machine — add a host line "
                "for this IP on the database server"), True
    if isinstance(exc, asyncpg.CannotConnectNowError):
        return "the database is still starting up", True
    if isinstance(exc, (socket.gaierror,)):
        fix = ("the sentinelpg container is not running — docker compose up -d sentinelpg" if bundled else
               "check DB_ENDPOINT / DATABASE_URL; from inside Docker a database on this PC is 'host.docker.internal'")
        return f"host '{p['host']}' cannot be found — {fix}", True
    if isinstance(exc, (ConnectionRefusedError, OSError, asyncio.TimeoutError)):
        fix = ("is the sentinelpg container running? docker compose ps" if bundled else
               "is PostgreSQL running and listening on that address/port, and does its firewall / "
               "pg_hba.conf allow this machine? From inside Docker a database on this PC is 'host.docker.internal'")
        return f"cannot reach {p['host']}:{p['port']} ({type(exc).__name__}) — {fix}", True
    if isinstance(exc, asyncpg.InsufficientPrivilegeError):
        return f"user '{p['user']}' is not allowed to connect to '{p['database']}' — GRANT CONNECT or use another user", True
    return f"{type(exc).__name__}: {exc}", True


async def _create_database(p: dict) -> str | None:
    """Database missing: create it if this user may. Returns an error text or None."""
    try:
        conn = await asyncpg.connect(**{**p, "database": "postgres"}, timeout=5)
    except Exception as e:                                   # noqa: BLE001
        return f"could not connect to the 'postgres' database to create '{p['database']}': {e}"
    try:
        ident = '"' + p["database"].replace('"', '""') + '"'
        await conn.execute(f"CREATE DATABASE {ident}")
        return None
    except asyncpg.DuplicateDatabaseError:
        return None
    except asyncpg.InsufficientPrivilegeError:
        return (f"database '{p['database']}' does not exist and user '{p['user']}' may not create it — "
                f"create it on the server (CREATE DATABASE \"{p['database']}\" OWNER \"{p['user']}\";) or set DB_NAME to an existing one")
    finally:
        await conn.close()


async def wait_for_database() -> None:
    for note in settings.startup_notes:
        print(f"[db] note: {note}")
    p = _params()
    print(f"[db] connecting to {_where(p)}")
    limit = settings.db_wait_seconds
    start, delay, last_msg, last_print = time.monotonic(), 2.0, None, 0.0
    while True:
        try:
            conn = await asyncpg.connect(**p, timeout=5)
            await conn.close()
            if last_msg:
                print("[db] connected — database is reachable now")
            return
        except asyncpg.InvalidCatalogNameError:
            err = await _create_database(p)
            if err is None:
                print(f"[db] database '{p['database']}' did not exist — created it")
                continue
            msg = err
        except Exception as e:                               # noqa: BLE001
            msg, _ = diagnose(e, p)
        now = time.monotonic()
        if msg != last_msg or now - last_print > 60:
            print(f"[db] waiting for the database: {msg}", flush=True)
            last_msg, last_print = msg, now
        if limit and now - start > limit:
            raise RuntimeError(f"database not available after {limit}s: {msg}")
        await asyncio.sleep(delay)
        delay = min(delay * 1.6, 15.0)
