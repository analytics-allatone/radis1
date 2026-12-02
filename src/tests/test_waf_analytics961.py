"""v9.6.1 WAF analytics: requests per second on every dashboard, and the click-through
endpoints behind the dashboard tiles and lists (/waf/analytics/metric, /waf/analytics/detail).

    cd src && WAF_IT_DB=1 python -m pytest tests/test_waf_analytics961.py -q
"""
import asyncio
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DB = os.getenv("WAF_IT_DB") == "1"


def test_with_rps():
    from api.v1.waf_analytics_api import with_rps
    pts = [{"t": "a", "requests": 120}, {"t": "b", "requests": 600}, {"t": "c", "requests": 0}]
    k = with_rps({"requests": 720}, 3600, pts, 60)
    assert k["rps"] == 0.2 and k["rps_peak"] == 10.0 and k["rps_peak_at"] == "b" and pts[0]["rps"] == 2.0
    assert with_rps({"requests": 5}, 0)["rps"] is None


def test_metric_table_is_consistent():
    from api.v1.waf_analytics_api import METRICS, METRIC_ALIASES, DETAIL_DIMS, COUNTERS, EVENT_COLS
    for m, (label, counter, how, lists) in METRICS.items():
        assert counter in COUNTERS and how in ("count", "rate", "bytes") and all(x in DETAIL_DIMS for x in lists), m
    assert all(v in METRICS for v in METRIC_ALIASES.values())
    assert set(EVENT_COLS) <= set(DETAIL_DIMS)


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_rps_and_click_through():
    import httpx

    tag = uuid.uuid4().hex[:6]
    ip = f"198.51.100.{int(tag[:2], 16) % 200 + 20}"
    host = f"a{tag}.example"

    async def go():
        from main import app
        from auth.jwt_auth import create_access_token
        from db.db import create_db_and_tables, get_async_session
        from models.waf_model import WafEvents, WafSites, WafGateways
        from models.waf_gateway_model import WafTrafficRollups as T
        await create_db_and_tables()
        now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
        H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': f'it-{tag}@bank.in', 'role': 'super_admin'})}"}
        async with get_async_session() as db:
            site = WafSites(name=host, hostname=host, mode="enforce")
            gw = WafGateways(name=f"gw-{tag}", token_sha256=uuid.uuid4().hex * 2, agent_version="9.6.0", last_seen=now)
            db.add_all([site, gw]); await db.flush()
            sid, gid = site.id, gw.id
            # 30 minutes of traffic: 120 requests a minute (2 rps), 300 in the busiest minute; the IP sends 10 a minute
            for i in range(30):
                n = 300 if i == 5 else 120
                db.add(T(timestamp=now - timedelta(minutes=30 - i), gateway_id=gid, site_id=sid, hostname=host, requests=n, blocked=4,
                         s2xx=n - 6, s4xx=4, s5xx=2, bytes_out=n * 1000, served_origin=n - 10, served_cache=6, served_waf=4,
                         rt_n=n, rt_sum=n * 20.0, rt_max=90.0, hist=[0] * 12, up_hist=[0] * 12,
                         top_paths={"/login": 10, "/": n - 10}, top_countries={"IN": n - 10, "RU": 10}, top_status={"200": n - 6, "404": 4, "500": 2},
                         dims={"ips": {ip: 10, "203.0.113.9": n - 10}, "mit_ips": {ip: 4}, "mit_paths": {"/login": 4}, "mit_countries": {"RU": 4},
                               "paths_bytes": {"/": n * 900, "/login": n * 100}, "content_types": {"text/html": n}}))
            for i in range(6):
                db.add(WafEvents(site_id=sid, hostname=host, rule_kind="sqli" if i % 2 else "rce", action="block", src_ip=ip, src_country="RU",
                                 path="/login", status_code=403, timestamp=now - timedelta(minutes=20 + i)))
            await db.commit()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            P = {"site_id": sid, "hours": 1}
            r = await c.get("/waf/analytics/requests", params=P, headers=H)
            k = r.json()["data"]["kpis"]
            assert r.status_code == 200, r.text
            total = 29 * 120 + 300
            assert k["requests"] == total and k["rps"] == round(total / 3600, 3) and k["rps_peak"] == 5.0, k   # 300 / 60 s
            assert r.json()["data"]["series"][0]["rps"] is not None
            # filtered: the rps follows the filtered count
            r = await c.get("/waf/analytics/requests", params={**P, "filter": "ip", "value": ip}, headers=H)
            k2 = r.json()["data"]["kpis"]
            assert k2["requests"] == 300 and k2["rps"] == round(300 / 3600, 3) and k2["rps_peak"] == round(10 / 60, 3), k2
            # a KPI tile → metric detail with previous period, peak, split, lists
            r = await c.get("/waf/analytics/metric", params={**P, "metric": "mitigated"}, headers=H)
            m = r.json()["data"]
            assert r.status_code == 200 and m["metric"] == "blocked" and m["kpis"]["total"] == 120 and m["kpis"]["previous"] == 0, r.text
            assert m["by_site"] == [{"key": host, "count": 120}] and m["by_gateway"][0]["key"] == f"gw-{tag}"
            assert {x["key"] for x in m["top"]["mitigated_ip"]} == {ip} and m["lists"] == ["mitigated_path", "mitigated_ip", "mitigated_country"]
            assert len(m["series"]) in (60, 61) and all("previous" in p for p in m["series"]) and len(m["hour_profile"]) == 24
            r = await c.get("/waf/analytics/metric", params={**P, "metric": "rps"}, headers=H)
            assert r.json()["data"]["kpis"]["total"] == round(total / 3600, 3) and r.json()["data"]["kpis"]["peak"] == 5.0
            assert (await c.get("/waf/analytics/metric", params={**P, "metric": "nope"}, headers=H)).status_code == 400
            # a list row → dimension detail: own series, share, first / last seen, WAF events, blocklist state
            r = await c.get("/waf/analytics/detail", params={**P, "dim": "ip", "key": ip}, headers=H)
            d = r.json()["data"]
            assert r.status_code == 200, r.text
            assert d["kpis"]["requests"] == 300 and d["kpis"]["requests_all"] == total and d["kpis"]["share_pct"] == round(100 * 300 / total, 2)
            assert d["kpis"]["peak"] == 10 and d["kpis"]["first_seen"] and d["kpis"]["last_seen"] > d["kpis"]["first_seen"]
            assert d["by_site"] == [{"key": host, "count": 300}] and sum(p["requests"] for p in d["series"]) == 300
            assert d["events"]["total"] == 6 and d["events"]["blocked"] == 6 and {x["key"] for x in d["events"]["kinds"]} == {"sqli", "rce"}
            assert d["events"]["paths"] == [{"key": "/login", "count": 6}] and d["events"]["last"]["kind"] in ("sqli", "rce")
            assert d["blocked_now"] is False
            r = await c.get("/waf/analytics/detail", params={**P, "dim": "mitigated_path", "key": "/login"}, headers=H)
            d = r.json()["data"]
            assert d["kpis"]["requests"] == 120 and d["events"]["total"] == 6 and d["events"]["ips"] == [{"key": ip, "count": 6}]
            r = await c.get("/waf/analytics/detail", params={**P, "dim": "country", "key": "IN"}, headers=H)
            assert r.json()["data"]["kpis"]["requests"] == total - 300 and r.json()["data"]["events"]["total"] == 0
            assert (await c.get("/waf/analytics/detail", params={**P, "dim": "nope", "key": "x"}, headers=H)).status_code == 400
        finally:
            await c.aclose()
            async with get_async_session() as db:
                from sqlalchemy import delete
                await db.execute(delete(T).where(T.site_id == sid))
                await db.execute(delete(WafEvents).where(WafEvents.site_id == sid))
                await db.execute(delete(WafSites).where(WafSites.id == sid))
                await db.execute(delete(WafGateways).where(WafGateways.id == gid))
                await db.commit()

    asyncio.run(go())
