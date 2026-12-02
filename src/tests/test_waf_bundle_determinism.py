"""Gateway bundle determinism (v8.8 regression for "proxy is not working as expected":
the gateway applied a new configuration every few minutes with nobody editing).

Root cause: build_bundle read rules, pools and routes without ORDER BY, so any
UPDATE that moved a row in the heap (a no-op save, a containment click, a DNS
check touching rows) changed the rendered order and the version hash; with two
rules of a single-instance kind (e.g. two geo-block rules) the renderer even
picked a different rule — and a different warning set — from one build to the next.

Needs a scratch PostgreSQL (the developer database of this clone):
    cd src && set -a && . ../../wafproxy.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_waf_bundle_determinism.py -v
"""
import asyncio
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")

HOST = "determinism-apex.test"
N = 8


async def _scenario():
    from sqlalchemy import delete, select, update, text
    from db.db import get_async_session, create_db_and_tables
    from models.waf_model import WafSites, WafRules, WafHosts, WafPools
    from api.v1.waf_api import baseline_rules
    from api.v1.waf_gateway_api import build_bundle

    await create_db_and_tables()
    async with get_async_session() as db:
        old = (await db.execute(select(WafSites).where(WafSites.hostname == HOST))).scalars().all()
        for s in old:
            await db.execute(delete(WafRules).where(WafRules.site_id == s.id))
            await db.execute(delete(WafPools).where(WafPools.site_id == s.id))
            await db.execute(delete(WafSites).where(WafSites.id == s.id))
        await db.execute(delete(WafHosts).where(WafHosts.name == HOST))
        # an allatone.tech-like site: apex, proxied, TLS on, no certificate
        s = WafSites(name=HOST, hostname=HOST, upstream="https://203.0.113.50:443", mode="monitor", tls=True)
        db.add(s)
        await db.flush()
        for r in baseline_rules(s.id):
            db.add(r)
        # duplicates of a single-instance kind + two custom rules (order matters to the maps)
        db.add(WafRules(site_id=s.id, kind="geo_block", name="geo dup", action="block", enabled=True,
                        config={"countries": ["CN"]}, position=910))
        db.add(WafRules(site_id=s.id, kind="custom", name="c1", action="block", enabled=True,
                        config={"pattern": "/admin/*"}, position=100))
        db.add(WafRules(site_id=s.id, kind="custom", name="c2", action="block", enabled=True,
                        config={"pattern": "/wp-login.php"}, position=100))
        db.add(WafHosts(name=HOST, record_type="A", content="203.0.113.50", origin_scheme="https",
                        proxied=True, ttl="auto", tags=[], extra_values=[], site_id=s.id))
        await db.commit()
        sid = s.id

    versions, warnings, served = set(), set(), set()
    try:
        for i in range(N):
            async with get_async_session() as db:
                b = await build_bundle(db, "https://guardlynx.example", geoip=False)
                versions.add(b["version"])
                warnings.add(tuple(b["warnings"]))
                served.add(any(m["hostname"] == HOST and m["served"] for m in b["manifest"]))
                # between builds: no-op UPDATEs move rows in the heap (what a save, a
                # containment click or a DNS check does to the physical row order)
                await db.execute(update(WafRules).where(WafRules.site_id == sid,
                                                        WafRules.id == (await db.execute(text(
                                                            f"select id from waf_rules where site_id={sid} "
                                                            f"order by {'id' if i % 2 else 'id desc'} limit 1"))).scalar())
                                 .values(enabled=WafRules.enabled))
                await db.execute(update(WafPools).where(WafPools.site_id == sid).values(max_fails=WafPools.max_fails))
                await db.execute(update(WafHosts).where(WafHosts.name == HOST).values(dns_status="unresolved"))
                await db.commit()
    finally:
        async with get_async_session() as db:
            await db.execute(delete(WafRules).where(WafRules.site_id == sid))
            await db.execute(delete(WafPools).where(WafPools.site_id == sid))
            await db.execute(delete(WafSites).where(WafSites.id == sid))
            await db.execute(delete(WafHosts).where(WafHosts.name == HOST))
            await db.commit()
        from db.db import async_engine
        await async_engine.dispose()                # the pool belongs to this event loop
    return versions, warnings, served


def test_bundle_hash_is_stable_across_builds_and_no_op_updates():
    versions, warnings, served = asyncio.run(_scenario())
    assert len(versions) == 1, f"bundle version changed with nothing edited: {versions}"
    assert len(warnings) == 1, "warnings changed between identical builds"
    assert served == {True}, "the proxied apex site must be served in every build"
    w = list(warnings)[0]
    assert any(HOST in x and "TLS is on but no active certificate" in x for x in w)
    assert any(HOST in x and "'geo_block' rules" in x for x in w), "duplicate single-instance rules are reported"
