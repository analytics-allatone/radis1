"""v9.3: advisory locks survive commits/rollbacks of the work session and are always released (WAF_IT_DB=1)."""
import asyncio
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
pytestmark = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")

KEY = 0x93_10C4


def test_lock_is_released_even_after_the_session_changed_connections():
    from sqlalchemy import text
    from db.db import get_async_session
    from db.locks import advisory_lock

    async def held() -> int:
        async with get_async_session() as db:
            return (await db.execute(text("SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND objid=:k "
                                          "AND database=(SELECT oid FROM pg_database WHERE datname=current_database())"),
                                     {"k": KEY})).scalar()

    async def go():
        async with advisory_lock(KEY) as got:
            assert got
            async with advisory_lock(KEY) as second:      # another "replica"
                assert second is False
            # work that commits and rolls back several times (each may return the connection to the pool)
            for _ in range(5):
                async with get_async_session() as db:
                    await db.execute(text("SELECT 1"))
                    await db.commit()
                    await db.execute(text("SELECT 1"))
                    await db.rollback()
            assert await held() == 1
        assert await held() == 0
        async with advisory_lock(KEY) as again:
            assert again
        try:
            async with advisory_lock(KEY) as got:
                assert got
                raise RuntimeError("boom")
        except RuntimeError:
            pass
        assert await held() == 0

    asyncio.new_event_loop().run_until_complete(go())
