"""v9.17.0 - SaaS mode: creating and running one RADIS per customer.

Every customer gets a COMPLETE RADIS of its own: the same program as this server, started by this server as a
separate process, with
  * its own PostgreSQL database (radis_<company>),
  * its own JWT key and credential key (a token or a stored secret of one customer means nothing in another),
  * its own message broker for its agents (slot N -> agent port SAAS_MQTT_PORT_BASE + N),
  * a loopback HTTP port only this server can reach (SAAS_HTTP_PORT_BASE + N); saas/proxy.py passes requests on.
Nothing is shared in memory between two customers, because they are different processes.

One process of this server looks after the customer processes (a PostgreSQL advisory lock decides which, when the
server runs with several workers). A customer process that exits is started again; one whose account is suspended
is stopped.
"""
import asyncio
import os
import re
import sys
import time
from datetime import timedelta
from typing import Optional

from sqlalchemy import select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from core.settings import settings
from models.saas_model import RUNNING, SaasAccounts
from saas import core as C

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_DIR = os.environ.get("SAAS_LOG_DIR") or os.path.join(SRC, "saas-logs")
DB_NAME_RE = re.compile(r"^radis_[a-z0-9_]{1,57}$")
LOCK_KEY = 917_000_001
START_WAIT = 180            # seconds a new RADIS may take to answer its health check
HEALTH_PATH = "/api/health"

PROCS: dict[str, dict] = {}        # slug -> {proc, port, started, restarts, last_exit}
ROUTES: dict[str, dict] = {}       # slug -> {port, status, company, email, up}; what saas/proxy.py routes by
IS_KEEPER = False                  # this process holds the lock and runs the customer processes
_keeper_conn = None


def http_port(slot: int) -> int:
    return settings.saas_http_port_base + slot


def mqtt_port(slot: int) -> int:
    return settings.saas_mqtt_port_base + slot


def tenant_db_url(db_name: str) -> str:
    if not DB_NAME_RE.match(db_name or ""):
        raise ValueError("not a customer database name")
    return make_url(settings.async_database_url).set(database=db_name).render_as_string(hide_password=False)


def admin_db_url() -> str:
    return (settings.saas_db_admin_url or settings.async_database_url).replace("postgresql+psycopg2", "postgresql+asyncpg")


def tenant_engine(db_name: str):
    """A short-lived engine on a customer's database (no pool: the customer's own RADIS holds the real connections)."""
    return create_async_engine(tenant_db_url(db_name), poolclass=NullPool)


def child_env(a: SaasAccounts) -> dict:
    """The environment of a customer's RADIS. Secrets are in the environment of that one process only."""
    s = C.unseal(a)
    base = C.public_base()
    host = settings.mqtt_public_host or (make_url(base).host if "://" in base else None) or settings.mqtt_host
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("SAAS_", "DATABASE_URL", "GMAIL_", "OUTLOOK_", "SMTP_", "TWILIO_"))}
    env.update({
        "DEPLOY_MODE": "tenant", "TENANT_SLUG": a.slug, "TENANT_PUBLIC_BASE": f"{base}/t/{a.slug}",
        # v9.25.1: a customer RADIS has no mail account; its password-reset codes are mailed by this server
        "TENANT_CONTROL_URL": settings.saas_control_url or "http://127.0.0.1:8000", "PUBLIC_BASE_URL": f"{base}/t/{a.slug}",
        "DATABASE_URL": tenant_db_url(a.db_name), "DB_NAME": a.db_name, "DB_POOL_SIZE": "3", "DB_MAX_OVERFLOW": "12",
        "AUTO_CREATE_TABLES": "true",
        "JWT_SECRET_KEY": s["jwt"], "CRED_ENC_KEY": s["cred"],
        "MQTT_HOST": settings.saas_mqtt_host, "MQTT_PORT": str(mqtt_port(a.slot)), "MQTT_TLS": "false",
        "MQTT_ADMIN_USER": "sentinel-admin", "MQTT_ADMIN_PASS": C.broker_admin_password(a.slot),
        "MQTT_USER": "sentinel-server", "MQTT_PASS": s["mqtt_server"], "MQTT_CLIENT_ID": f"radis-{a.slug}",
        "MQTT_PUBLIC_HOST": host, "MQTT_PUBLIC_PORT": str(mqtt_port(a.slot)),
        # one machine, one listener: these belong to the operator's RADIS, a customer RADIS must not bind them
        "SYSLOG_ENABLED": "false", "EMAIL_POLICY_PORT": "0", "EMAIL_LOG_PORT": "0", "VPN_ENABLED": "false",
        "PYTHONUNBUFFERED": "1",
    })
    return env


# ── creating a customer's RADIS ──────────────────────────────────────────────
async def _admin_exec(sql: str) -> None:
    eng = create_async_engine(admin_db_url(), poolclass=NullPool, isolation_level="AUTOCOMMIT")
    try:
        async with eng.connect() as conn:
            await conn.execute(text(sql))
    finally:
        await eng.dispose()


async def database_exists(db_name: str) -> bool:
    eng = create_async_engine(admin_db_url(), poolclass=NullPool)
    try:
        async with eng.connect() as conn:
            return bool((await conn.execute(text("select 1 from pg_database where datname = :n"), {"n": db_name})).scalar())
    finally:
        await eng.dispose()


async def create_database(db_name: str) -> None:
    if not DB_NAME_RE.match(db_name):
        raise ValueError("not a customer database name")
    await _admin_exec(f'CREATE DATABASE "{db_name}"')        # the name is checked against DB_NAME_RE above


async def drop_database(db_name: str) -> None:
    """Deletes a customer's database with everything in it. Only called for a creation that failed half-way, or
    by the operator's Delete with the company name typed."""
    if not DB_NAME_RE.match(db_name) or db_name == make_url(settings.async_database_url).database:
        raise ValueError("not a customer database name")
    await _admin_exec(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)')


async def install_schema_and_owner(a: SaasAccounts) -> None:
    """The RADIS tables in the new database, and the person who signed up as its super admin."""
    from db.base import Base
    from models.user_model import Users
    eng = tenant_engine(a.db_name)
    try:
        tables = [t for t in Base.metadata.sorted_tables if not t.name.startswith("saas_")]
        async with eng.begin() as conn:
            await conn.run_sync(lambda c: Base.metadata.create_all(c, tables=tables))
            n = (await conn.execute(select(Users.id).where(Users.email == a.email))).first()
            if n is None:
                await conn.execute(Users.__table__.insert().values(
                    name=f"{a.first_name} {a.last_name}".strip(), email=a.email, password=a.password_hash, role="super_admin",
                    is_active=True, two_fa_enabled=False))
    finally:
        await eng.dispose()


async def healthy(port: int, timeout: float = 3.0) -> bool:
    import httpx
    try:
        async with httpx.AsyncClient(timeout=timeout) as c:
            return (await c.get(f"http://127.0.0.1:{port}{HEALTH_PATH}")).status_code == 200
    except Exception:  # noqa: BLE001
        return False


async def start(a: SaasAccounts) -> dict:
    """Starts the customer's RADIS (does nothing when it runs). Its output goes to saas-logs/<slug>.log."""
    cur = PROCS.get(a.slug)
    if cur and cur["proc"].returncode is None:
        return cur
    os.makedirs(LOG_DIR, exist_ok=True)
    path = os.path.join(LOG_DIR, f"{a.slug}.log")
    if os.path.exists(path) and os.path.getsize(path) > 5_000_000:
        os.replace(path, path + ".1")
    log = open(path, "ab")
    port = http_port(a.slot)
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", str(port),
        "--proxy-headers", "--forwarded-allow-ips=127.0.0.1", "--no-access-log",
        cwd=SRC, env=child_env(a), stdout=log, stderr=log, start_new_session=True)
    log.close()
    PROCS[a.slug] = {"proc": proc, "port": port, "started": time.time(), "restarts": (cur or {}).get("restarts", -1) + 1,
                     "last_exit": (cur or {}).get("last_exit")}
    print(f"[saas] started RADIS of {a.slug} (pid {proc.pid}, port {port})")
    return PROCS[a.slug]


async def stop(slug: str) -> None:
    cur = PROCS.pop(slug, None)
    if not cur or cur["proc"].returncode is not None:
        return
    p = cur["proc"]
    p.terminate()
    try:
        await asyncio.wait_for(p.wait(), 20)
    except asyncio.TimeoutError:
        p.kill()
        await p.wait()
    print(f"[saas] stopped RADIS of {slug}")


async def wait_up(slug: str, seconds: int = START_WAIT) -> Optional[str]:
    """None when it answers; else why not, in words (with the end of its log)."""
    end = time.time() + seconds
    while time.time() < end:
        cur = PROCS.get(slug)
        if not cur:
            return "it was stopped"
        if cur["proc"].returncode is not None:
            return f"it ended with code {cur['proc'].returncode}: {log_tail(slug)}"
        if await healthy(cur["port"]):
            return None
        await asyncio.sleep(1.5)
    return f"it did not answer within {seconds} seconds: {log_tail(slug)}"


def log_tail(slug: str, lines: int = 12, most: int = 700) -> str:
    try:
        with open(os.path.join(LOG_DIR, f"{slug}.log"), "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 6000))
            out = " | ".join(f.read().decode("utf-8", "replace").strip().splitlines()[-lines:])
    except OSError:
        return "(no log)"
    # a log line can carry a connection string: never show a password
    return re.sub(r"(://[^:/@\s]+:)[^@\s]+@", r"\1***@", out)[-most:]


async def provision(account_id: int) -> None:
    """Database -> tables and owner -> start -> trial. Every step is written to the account, so the customer's page
    and the operator's page show where it is. A failure undoes what THIS run made and says why."""
    from db.db import get_async_session

    async def step(name: str, **more):
        async with get_async_session() as db:
            a = await db.get(SaasAccounts, account_id)
            a.provision_step = name
            for k, v in more.items():
                setattr(a, k, v)
            await db.commit()

    made_db = None
    slug = None
    try:
        async with get_async_session() as db:
            a = (await db.execute(select(SaasAccounts).where(SaasAccounts.id == account_id).with_for_update())).scalars().first()
            if a is None or a.status not in ("provisioning", "failed"):
                return
            if not C.public_base():
                raise RuntimeError("PUBLIC_BASE_URL is not set on this server (the address customers and their agents use)")
            C.broker_admin_password(1)                               # refuses early when SAAS_MQTT_SECRET is missing
            slot = a.slot or await C.free_slot(db)
            if slot is None:
                raise RuntimeError(f"all {settings.saas_max_accounts} places are taken (SAAS_MAX_ACCOUNTS)")
            a.slot, a.status, a.provision_error, a.provision_step = slot, "provisioning", None, "database"
            a.db_name = a.db_name or C.db_name_for(a.slug)
            a.secrets_enc = a.secrets_enc or C.seal(C.new_secrets())
            slug, db_name = a.slug, a.db_name
            await db.commit()
        if await database_exists(db_name):
            raise RuntimeError(f"a database named {db_name} already exists; it was not touched")
        await create_database(db_name)
        made_db = db_name
        await step("tables")
        async with get_async_session() as db:
            a = await db.get(SaasAccounts, account_id)
            await install_schema_and_owner(a)
        await step("starting")
        async with get_async_session() as db:
            a = await db.get(SaasAccounts, account_id)
            await start(a)
        why = await wait_up(slug)
        if why:
            raise RuntimeError(f"the new RADIS did not start: {why}")
        async with get_async_session() as db:
            a = await db.get(SaasAccounts, account_id)
            t0 = C.now()
            a.status, a.provision_step, a.provisioned_at = "trial", "ready", t0
            a.trial_start, a.trial_end = t0, t0 + timedelta(days=settings.saas_trial_days)
            a.password_hash = None                                   # it lives in the customer's own database now
            await C.event(db, a.id, "radis.created", database=a.db_name, slot=a.slot, trial_end=a.trial_end.isoformat())
            await db.commit()
            mail = (a.email, a.first_name, a.company, a.trial_end)
        await refresh_routes()
        await C.send_mail(mail[0], f"Your RADIS for {mail[2]} is ready",
                          f"Hello {mail[1]},\n\nyour RADIS is ready. Sign in at {C.public_base()}/app/login with this email address.\n\n"
                          f"The trial runs for {settings.saas_trial_days} days, until {mail[3]:%d %B %Y}. On day {settings.saas_confirm_day} "
                          f"we ask you to confirm billing or send a purchase order.\n\n{settings.saas_operator_name}\n")
        await C.tell_operator(f"new trial: {mail[2]}", f"{mail[2]} ({mail[0]}) started a trial until {mail[3]:%d %B %Y}.")
    except Exception as e:  # noqa: BLE001
        msg = f"{type(e).__name__}: {e}"[:900]
        print(f"[saas] creating the RADIS of account {account_id} failed: {msg}")
        if slug:
            await stop(slug)
        if made_db:
            try:
                await drop_database(made_db)
            except Exception as e2:  # noqa: BLE001
                msg += f" (and the half-made database {made_db} could not be removed: {e2})"[:90]
        async with get_async_session() as db:
            a = await db.get(SaasAccounts, account_id)
            if a is not None:
                a.status, a.provision_error, a.slot = "failed", msg, None
                await C.event(db, a.id, "radis.create_failed", error=msg[:300])
                await db.commit()
        await C.tell_operator(f"creating a RADIS failed (account {account_id})", msg)


# ── keeping them running ─────────────────────────────────────────────────────
async def refresh_routes() -> None:
    from db.db import get_async_session
    async with get_async_session() as db:
        rows = (await db.execute(select(SaasAccounts).where(SaasAccounts.slot.is_not(None)))).scalars().all()
    seen = {}
    for a in rows:
        seen[a.slug] = {"port": http_port(a.slot), "status": a.status, "company": a.company, "email": a.email, "id": a.id, "db": a.db_name,
                        "trial_end": a.trial_end}
    ROUTES.clear()
    ROUTES.update(seen)


async def _become_keeper() -> bool:
    """One server process runs the customer processes: the one that holds the advisory lock."""
    global _keeper_conn, IS_KEEPER
    if IS_KEEPER:
        return True
    from db.db import async_engine
    conn = await async_engine.connect()
    got = (await conn.execute(text("select pg_try_advisory_lock(:k)"), {"k": LOCK_KEY})).scalar()
    if not got:
        await conn.close()
        return False
    _keeper_conn, IS_KEEPER = conn, True       # the lock lives as long as this connection
    return True


async def keep_once() -> None:
    from db.db import get_async_session
    await refresh_routes()
    if not await _become_keeper():
        return
    async with get_async_session() as db:
        rows = (await db.execute(select(SaasAccounts).where(SaasAccounts.slot.is_not(None)))).scalars().all()
    want = {a.slug: a for a in rows if a.status in RUNNING}
    for slug in list(PROCS):
        cur = PROCS[slug]
        if slug not in want and not any(a.slug == slug and a.status == "provisioning" for a in rows):
            await stop(slug)
        elif cur["proc"].returncode is not None:
            cur["last_exit"] = {"code": cur["proc"].returncode, "at": time.time()}
    for slug, a in want.items():
        cur = PROCS.get(slug)
        if cur and cur["proc"].returncode is None:
            continue
        # started again at once the first time, then no faster than once a minute (a RADIS that cannot start must
        # not spin)
        if cur and cur.get("restarts", 0) >= 1 and time.time() - cur["started"] < 60:
            continue
        try:
            await start(a)
        except Exception as e:  # noqa: BLE001
            print(f"[saas] could not start RADIS of {slug}: {e!r}")


async def run() -> None:
    """The keeper loop of the SaaS server."""
    print(f"[saas] SaaS mode: up to {settings.saas_max_accounts} customer RADIS; http {settings.saas_http_port_base + 1}.., "
          f"agents {settings.saas_mqtt_port_base + 1}..")
    while True:
        try:
            await keep_once()
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            print(f"[saas] keeper: {e!r}")
        await asyncio.sleep(5)


async def shutdown() -> None:
    for slug in list(PROCS):
        await stop(slug)
    global _keeper_conn, IS_KEEPER
    if _keeper_conn is not None:
        try:
            await _keeper_conn.close()
        except Exception:  # noqa: BLE001
            pass
    _keeper_conn, IS_KEEPER = None, False


def process_view(slug: str) -> dict:
    cur = PROCS.get(slug)
    if not cur:
        return {"running": False}
    out = {"running": cur["proc"].returncode is None, "pid": cur["proc"].pid, "port": cur["port"], "restarts": cur.get("restarts", 0),
           "since": cur["started"]}
    try:
        with open(f"/proc/{cur['proc'].pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    out["memory_mb"] = round(int(line.split()[1]) / 1024)
    except OSError:
        pass
    return out
