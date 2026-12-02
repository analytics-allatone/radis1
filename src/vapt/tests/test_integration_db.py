"""Background runner against PostgreSQL (skipped unless VAPT_IT_DB=1 and DB_* point at a
scratch database). A mocked site is scanned twice; between the runs one issue is fixed and
one appears, so the second scan's findings carry new / unchanged and the comparison lists
the fixed one. Also: a scan left 'running' by a dead process is reconciled to 'interrupted'.

    VAPT_IT_DB=1 DB_NAME=s88_vapt ... python -m pytest vapt/tests/test_integration_db.py
"""
import asyncio
import os

import httpx
import pytest

from vapt.tests import helpers  # noqa: F401  (sys.path)

pytestmark = pytest.mark.skipif(os.getenv("VAPT_IT_DB") != "1", reason="needs a scratch PostgreSQL (VAPT_IT_DB=1)")

STATE = {"git": True, "cors": False}


def site(req: httpx.Request) -> httpx.Response:
    p = req.url.path
    if p == "/.git/HEAD" and STATE["git"]:
        return httpx.Response(200, text="ref: refs/heads/main\n", headers={"content-type": "text/plain"})
    if p == "/":
        h = {"content-type": "text/html", "strict-transport-security": "max-age=31536000",
             "x-frame-options": "DENY", "x-content-type-options": "nosniff",
             "content-security-policy": "default-src 'self'; object-src 'none'",
             "referrer-policy": "no-referrer", "permissions-policy": "camera=()"}
        if STATE["cors"] and req.headers.get("origin"):
            h.update({"access-control-allow-origin": req.headers["origin"], "access-control-allow-credentials": "true"})
        return httpx.Response(200, text="<html><title>it</title></html>", headers=h)
    return httpx.Response(404, text="nope", headers={"content-type": "text/plain"})


def test_scan_rescan_compare_and_reconcile(monkeypatch):
    from sqlalchemy import delete, select
    from db.db import async_engine, create_db_and_tables, get_async_session
    from models.vapt_model import VaptChecks, VaptFindings, VaptScans, VaptScreenshots, VaptTargets
    from vapt.checks import tls as tls_check
    from vapt.runner import reconcile, runner

    async def no_tls(ctx):                      # the mocked site has no TLS listener
        ctx.summary["tls"] = {"skipped": "test"}
    monkeypatch.setattr(tls_check, "run", no_tls)
    from vapt import engine
    monkeypatch.setattr(engine, "STEPS", [s if s[0] != "tls" else (s[0], s[1], s[2], no_tls) for s in engine.STEPS])
    monkeypatch.setenv("VAPT_MAX_RPS", "20")
    monkeypatch.setenv("VAPT_SCREENSHOTS", "false")          # the mocked site has no real listener
    runner.transport = httpx.MockTransport(site)

    async def scan(tid):
        async with get_async_session() as db:
            s = VaptScans(target_id=tid, base_url="https://it-vapt.example.in/", hostname="it-vapt.example.in",
                          status="queued", options={"port_scan": False}, authorisation={"method": "written"},
                          resolved_ips=["203.0.113.5"], requested_by="it@test")
            db.add(s)
            await db.commit()
            sid = s.id
        runner.start(sid)
        await runner.tasks[sid]
        async with get_async_session() as db:
            s = await db.get(VaptScans, sid)
            f = (await db.execute(select(VaptFindings).where(VaptFindings.scan_id == sid))).scalars().all()
            return s, f

    async def go():
        await create_db_and_tables()
        async with get_async_session() as db:
            old = (await db.execute(select(VaptTargets).where(VaptTargets.base_url == "https://it-vapt.example.in/"))).scalars().first()
            if old:
                sids = (await db.execute(select(VaptScans.id).where(VaptScans.target_id == old.id))).scalars().all()
                if sids:
                    await db.execute(delete(VaptChecks).where(VaptChecks.scan_id.in_(sids)))
                    await db.execute(delete(VaptScreenshots).where(VaptScreenshots.scan_id.in_(sids)))
                await db.execute(delete(VaptFindings).where(VaptFindings.target_id == old.id))
                await db.execute(delete(VaptScans).where(VaptScans.target_id == old.id))
                await db.delete(old)
                await db.flush()            # the DELETE must reach the database before the INSERT below (unique base_url)
            t = VaptTargets(base_url="https://it-vapt.example.in/", hostname="it-vapt.example.in", verify_token="x" * 32,
                            auth_method="written", authorised=True)
            db.add(t)
            await db.commit()
            tid = t.id
        s1, f1 = await scan(tid)
        assert s1.status == "completed" and s1.counts["critical"] == 1 and s1.risk_rating == "Critical"
        async with get_async_session() as db:
            checks = (await db.execute(select(VaptChecks).where(VaptChecks.scan_id == s1.id)
                                       .order_by(VaptChecks.position))).scalars().all()
            assert [c.check_id for c in checks][:2] == ["baseline", "tls"] and len(checks) == 15
            paths = next(c for c in checks if c.check_id == "paths")
            assert paths.status == "finding" and paths.worst_severity == "critical" and paths.requests > 10
            assert any("/.git/HEAD" in p["request"] and "ref: refs/heads/main" in p["response"] for p in paths.probes)
            assert next(c for c in checks if c.check_id == "ports").status == "not_applicable"
            assert (await db.execute(select(VaptScreenshots).where(VaptScreenshots.scan_id == s1.id))).scalars().all() == []
        assert all(f.change is None for f in f1)
        STATE.update(git=False, cors=True)
        await asyncio.sleep(0)
        s2, f2 = await scan(tid)
        by = {f.check_id: f for f in f2}
        assert s2.previous_scan_id == s1.id and s2.risk_rating == "High"
        assert by["cors.origin"].change == "new" and by["waf.presence"].change == "unchanged"
        assert "paths.source" not in by and s2.summary["vs_previous"]["fixed"] == 1
        # reconcile: a scan the runner does not know is marked interrupted
        async with get_async_session() as db:
            ghost = VaptScans(target_id=tid, base_url="https://it-vapt.example.in/", hostname="it-vapt.example.in",
                              status="running", options={}, authorisation={}, resolved_ips=[])
            db.add(ghost)
            await db.commit()
            assert await reconcile(db) >= 1
            await db.refresh(ghost)
            assert ghost.status == "interrupted"
        await async_engine.dispose()

    try:
        asyncio.run(go())
    finally:
        runner.transport = None
