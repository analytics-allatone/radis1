"""Session-level PostgreSQL advisory locks held on ONE dedicated connection (v9.3).

A session-level advisory lock belongs to the database connection that took it. An ORM session
(`get_async_session`) hands its connection back to the pool at every commit/rollback, so a lock taken
with `db.execute("SELECT pg_try_advisory_lock")` and released after a commit is unlocked on whatever
connection the session got next: the unlock fails silently, the lock stays held by an idle pooled
connection, and every later pass of that loop is skipped. This helper keeps one connection checked
out for the whole critical section.

    async with advisory_lock(LOCK_ID) as got:
        if not got:
            return            # another API process holds it
        ...                   # use get_async_session() freely here
"""
from __future__ import annotations

from contextlib import asynccontextmanager

from sqlalchemy import text


@asynccontextmanager
async def advisory_lock(key: int):
    """Try the lock on a dedicated connection; yields True when taken. Released on exit (and by
    PostgreSQL if the connection dies)."""
    from db.db import async_engine
    conn = await async_engine.connect()
    got = False
    try:
        got = bool((await conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": key})).scalar())
        await conn.commit()
        yield got
    finally:
        try:
            if got:
                await conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": key})
                await conn.commit()
        finally:
            await conn.close()
