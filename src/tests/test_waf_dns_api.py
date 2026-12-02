"""DNS provider API end to end (v8.8): connect → test → import → plan → apply →
revert through the FastAPI routes and the real database, with the GoDaddy HTTP API
replaced by the fake from test_dns_providers (no live call).

    cd src && set -a && . ../../wafproxy.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_waf_dns_api.py -v
"""
import asyncio
import os
import sys
import time

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")

ZONE = "dnsapi-test.example"


def test_connect_plan_apply_revert(monkeypatch):
    import jwt
    from core.settings import settings
    from waf_engine import dns_providers as DP
    from tests.test_dns_providers import FakeGoDaddy

    fake = FakeGoDaddy()
    fake.rr = {("A", "@"): [("198.51.100.5", 3600)], ("A", "www"): [("198.51.100.5", 3600)],
               ("CNAME", "shop"): [("shops.myshopify.com", 3600)]}

    def handler(req):                                       # FakeGoDaddy serves example.com — map the test zone onto it
        req.url = req.url.copy_with(path=req.url.path.replace(ZONE, "example.com"))
        resp = fake.handler(req)
        if req.url.path == "/v1/domains":
            return httpx.Response(200, json=[{"domain": ZONE, "status": "ACTIVE"}])
        return resp
    real = DP.connector
    monkeypatch.setattr(DP, "connector", lambda kind, c, o=None, client=None:
                        real(kind, c, o, httpx.AsyncClient(transport=httpx.MockTransport(handler))))

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete, select
        from models.waf_model import WafDnsProviders, WafDnsChanges, WafHosts, WafGateways, WafSites
        await create_db_and_tables()
        tok = jwt.encode({"sub": "t", "email": "dns-test@example.com", "role": "super_admin", "type": "access",
                          "exp": int(time.time()) + 600}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
        h = {"Authorization": f"Bearer {tok}"}
        async with get_async_session() as db:
            await db.execute(delete(WafDnsProviders).where(WafDnsProviders.name == "it-godaddy"))
            g = (await db.execute(select(WafGateways).where(WafGateways.name == "it-dns-gw"))).scalars().first()
            if not g:
                db.add(WafGateways(name="it-dns-gw", token_sha256="it-dns-" + "0" * 57, public_ips=["203.0.113.10"]))
            await db.commit()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            r = await c.post("/waf/dns/providers", headers=h, json={"name": "it-godaddy", "kind": "godaddy",
                                                                    "credentials": {"api_key": "KEY", "api_secret": "SECRET"}})
            assert r.status_code == 201, r.text
            pid = r.json()["data"]["id"]
            assert "SECRET" not in r.text
            r = await c.post(f"/waf/dns/providers/{pid}/test", headers=h)
            assert r.json()["data"]["ok"] is True, r.text
            # import the zone: apex + www as proxied, shop (CNAME) too
            r = await c.post(f"/waf/dns/providers/{pid}/zones/{ZONE}/import", headers=h, json={"proxied_default": True})
            assert {p["name"] for p in r.json()["data"]["preview"]} == {ZONE, f"www.{ZONE}", f"shop.{ZONE}"}
            r = await c.post(f"/waf/dns/providers/{pid}/zones/{ZONE}/import", headers=h, json={"proxied_default": True, "apply": True})
            assert r.json()["data"]["added"] == 3, r.text
            # plan: A → gateway, CNAME removed
            r = await c.post(f"/waf/dns/providers/{pid}/zones/{ZONE}/plan", headers=h, json={"ttl": 300})
            plan = r.json()["data"]
            assert plan["ttl"] == 600                                       # clamped to GoDaddy's minimum
            got = {(x["name"], x["type"]): x["after"] for x in plan["changes"]}
            gw4 = sorted(ip for ip in plan["gateway_ips"] if ":" not in ip)       # every registered gateway's public IPv4
            assert "203.0.113.10" in gw4 and sorted(got[(ZONE, "A")]) == gw4 and got[(f"shop.{ZONE}", "CNAME")] == []
            r = await c.post(f"/waf/dns/providers/{pid}/zones/{ZONE}/apply", headers=h, json={"ttl": 300, "plan_hash": "deadbeefdeadbeef"})
            assert r.status_code == 409                                     # stale / wrong preview
            r = await c.post(f"/waf/dns/providers/{pid}/zones/{ZONE}/apply", headers=h, json={"ttl": 300, "plan_hash": plan["plan_hash"]})
            assert r.status_code == 200 and r.json()["data"]["status"] == "applied", r.text
            cid = r.json()["data"]["id"]
            assert sorted(v for v, _ in fake.rr[("A", "@")]) == gw4 and ("CNAME", "shop") not in fake.rr
            r = await c.post(f"/waf/dns/providers/{pid}/zones/{ZONE}/plan", headers=h, json={"ttl": 300})
            assert r.json()["data"]["changes"] == []
            # drift → 409 unless forced
            fake.rr[("A", "www")] = [("192.0.2.99", 600)]
            r = await c.post(f"/waf/dns/changes/{cid}/revert", headers=h, json={})
            assert r.status_code == 409 and f"www.{ZONE} A" in r.json()["detail"]
            r = await c.post(f"/waf/dns/changes/{cid}/revert", headers=h, json={"force": True})
            assert r.status_code == 200 and r.json()["data"]["status"] == "reverted", r.text
            assert fake.rr[("CNAME", "shop")] == [("shops.myshopify.com", 3600)]
            assert fake.rr[("A", "@")] == [("198.51.100.5", 3600)] and ("A", "shop") not in fake.rr
            # analysts cannot use the connectors
            atok = jwt.encode({"sub": "a", "email": "a@example.com", "role": "analyst", "type": "access",
                               "exp": int(time.time()) + 600}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
            assert (await c.get("/waf/dns/providers", headers={"Authorization": f"Bearer {atok}"})).status_code == 403
        finally:
            await c.aclose()
            async with get_async_session() as db:
                await db.execute(delete(WafDnsChanges).where(WafDnsChanges.zone == ZONE))
                await db.execute(delete(WafDnsProviders).where(WafDnsProviders.name == "it-godaddy"))
                await db.execute(delete(WafGateways).where(WafGateways.name == "it-dns-gw"))
                for n in (ZONE, f"www.{ZONE}", f"shop.{ZONE}"):
                    s = (await db.execute(select(WafSites).where(WafSites.hostname == n))).scalars().first()
                    if s:
                        from api.v1.waf_proxy_api import remove_site
                        await remove_site(db, s.id)
                    await db.execute(delete(WafHosts).where(WafHosts.name == n))
                await db.commit()
            from db.db import async_engine
            await async_engine.dispose()            # the pool belongs to this event loop
    asyncio.run(go())
