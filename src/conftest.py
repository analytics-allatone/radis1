"""Shared pytest setup for the API test suites (src/tests, vapt/tests, email_security/tests).

The async SQLAlchemy engine in db.db keeps a connection pool; asyncpg connections are
bound to the event loop that opened them. Tests drive coroutines with asyncio.run(),
which creates a fresh loop each time, so a pooled connection left by one test makes
the next one fail with "attached to a different loop". Dispose the pool around every
test so each asyncio.run() starts clean.
"""
import asyncio
import os

import pytest

# v9.32.0: the license gate (main.py) is app-wide. Tests must not be subject to it, so enforcement is off by
# default for the suite; test_licensing9320.py turns it back on for itself to test real enforcement.
os.environ.setdefault("RADIS_LICENSE_ENFORCE", "0")


def _dispose():
    try:
        from db.db import async_engine
    except Exception:  # noqa: BLE001 — settings not importable in pure-unit runs
        return
    try:
        asyncio.run(async_engine.dispose())
    except Exception:  # noqa: BLE001
        pass


@pytest.fixture(autouse=True)
def _fresh_db_pool():
    _dispose()
    yield
    _dispose()
