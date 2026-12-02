"""v9.22.0 - SentinelOne through the RADIS API, against a fake SentinelOne console and real PostgreSQL:
the token is never returned, Test and Sync work, threats become detections and SOC alerts on the matching
RADIS agent (once), and isolation reaches SentinelOne as a network disconnect of the right agent id.
No live SentinelOne console is called.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_sentinelone9220.py -q
"""
import asyncio
import os
import sys

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DB = os.getenv("WAF_IT_DB") == "1"


@pytest.mark.skipif(not DB, reason="needs PostgreSQL (WAF_IT_DB=1)")
def test_sentinelone_connector_through_the_api(monkeypatch):
    from tests import fake_av as F
    from tests.test_av_api import _clean, _token
    from av import service as S
    from av import vendors as V
    s1 = F.FakeSentinelOne()
    real = V.connector
    monkeypatch.setattr(S.V, "connector", lambda vendor, creds, cfg, client=None: real(vendor, creds, cfg, client or s1.client()))
    h = {"Authorization": f"Bearer {_token()}"}

    async def go():
        from main import app
        from db.db import get_async_session
        from sqlalchemy import select
        from models.security_alert_model import SecurityAlerts
        from models.av_model import AvDetections
        await _clean()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            cat = {v["vendor"]: v for v in (await c.get("/av/vendors", headers=h)).json()["data"]}
            assert cat["sentinelone"]["label"] == "SentinelOne Singularity" and "isolate" in cat["sentinelone"]["caps"]

            r = await c.post("/av/connectors", headers=h, json={"vendor": "sentinelone", "name": "it-av-s1"})
            assert r.status_code == 400 and "api token is required" in r.text.lower()
            r = await c.post("/av/connectors", headers=h, json={"vendor": "sentinelone", "name": "it-av-s1",
                                                               "credentials": {"api_token": "s1-token"}, "config": {}})
            assert r.status_code == 201, r.text
            cid = r.json()["data"]["id"]
            assert "s1-token" not in r.text                                    # the token never comes back
            # no console URL yet: Test says so in words and calls nobody
            r = await c.post(f"/av/connectors/{cid}/test", headers=h)
            assert r.json()["data"]["ok"] is False and "console URL is required" in r.json()["data"]["error"] and s1.calls == []
            r = await c.patch(f"/av/connectors/{cid}", headers=h, json={"config": {"base_url": "https://acme.sentinelone.net"}})
            assert r.status_code == 200 and "s1-token" not in r.text
            r = await c.post(f"/av/connectors/{cid}/test", headers=h)
            assert r.json()["data"]["ok"] is True and "1 agent" in r.json()["message"], r.text

            r = await c.post(f"/av/connectors/{cid}/sync", headers=h)
            d = r.json()["data"]
            assert d["ok"] and d["detections"] == 2 and d["new"] == 2, r.text
            r = await c.post(f"/av/connectors/{cid}/sync", headers=h)           # the same threat ids again: nothing new
            assert r.json()["data"]["new"] == 0 and r.json()["data"]["alerts"] == 0
            async with get_async_session() as db:
                dets = (await db.execute(select(AvDetections).where(AvDetections.connector_id == cid))).scalars().all()
                assert {x.vendor for x in dets} == {"sentinelone"} and {x.agent_name for x in dets} == {"it-av-ws01"}   # matched to the RADIS agent
                alerts = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "AV-DETECTION"))).scalars().all()
                assert alerts and {a.agent_name for a in alerts} == {"it-av-ws01"} and max(a.severity for a in alerts) == 5

            r = await c.post(f"/av/connectors/{cid}/isolate", headers=h, json={"agent_name": "it-av-ws01", "confirm": True})
            assert r.status_code == 200 and r.json()["data"]["host_id"] == "1001" and "disconnected" in r.json()["data"]["detail"], r.text
            assert s1.actions[-1] == {"action": "disconnect", "ids": ["1001"]}
        finally:
            await _clean()
            await c.aclose()

    asyncio.run(go())
