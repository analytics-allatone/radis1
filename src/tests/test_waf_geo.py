"""WAF event countries (v8.8): normalisation and the server-side fallback.

    cd src && python -m pytest tests/test_waf_geo.py -v
"""
import asyncio
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from waf_engine import geo_fill as G     # noqa: E402
from xdr import geo                       # noqa: E402


@pytest.mark.parametrize("raw,want", [("in", "IN"), (" DE ", "DE"), ("-", None), ("", None), (None, None),
                                      ("??", None), ("XX", None), ("N/A", None), ("USA", None)])
def test_normalise(raw, want):
    assert G.normalise(raw) == want


def test_first_ip():
    assert G.first_ip("45.155.205.233, 172.70.1.2") == "45.155.205.233"
    assert G.first_ip("2A01:4F8::1") == "2a01:4f8::1"
    assert G.first_ip("unknown, 10.0.0.1") == "10.0.0.1"
    assert G.first_ip("garbage") is None


def test_country_now_never_uses_the_network(monkeypatch):
    monkeypatch.setattr(geo, "_db_locate", lambda ip: None)
    monkeypatch.setattr(geo, "_api_locate", lambda *a, **k: pytest.fail("network used at ingest"))
    geo._cache.clear()
    assert G.country_now("10.0.0.1") == (True, None)                 # private: known, no country
    assert G.country_now("8.8.8.8") == (False, None)                 # unknown yet → background
    geo._put("8.8.8.8", {"lat": 1, "lng": 1, "country": "US"})
    assert G.country_now("8.8.8.8") == (True, "US")


def test_background_worker_resolves_and_updates(monkeypatch):
    geo._cache.clear()
    G._pending.clear()
    calls, updates = [], {}

    async def fake_locate_many(ips):
        calls.append(list(ips))
        out = {}
        for ip in ips:
            v = {"lat": 1.0, "lng": 1.0, "country": "SG"} if ip == "1.1.1.1" else None
            geo._put(ip, v)                       # what locate_sync does: cache positive and negative answers
            out[ip] = v
        return out

    async def fake_update(db, mapping, since):
        updates.update(mapping)
        return len(mapping)

    class FakeSession:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def commit(self):
            pass

    import db.db as dbmod
    monkeypatch.setattr(geo, "locate_many", fake_locate_many)
    monkeypatch.setattr(geo, "_db_reader", lambda: None)
    monkeypatch.setattr(G, "_update", fake_update)
    monkeypatch.setattr(dbmod, "get_async_session", lambda: FakeSession())

    async def go():
        G.schedule(["1.1.1.1", "9.9.9.9", "10.0.0.5", "1.1.1.1"])
        assert set(G._pending) == {"1.1.1.1", "9.9.9.9"}               # private never queued, no duplicates
        await asyncio.wait_for(G._worker, 10)
    asyncio.run(go())
    assert updates == {"1.1.1.1": "SG"} and not G._pending and len(calls) == 1


def test_queue_is_bounded(monkeypatch):
    G._pending.clear()
    monkeypatch.setattr(G, "MAX_PENDING", 3)
    before = G.STATS["dropped"]
    G.schedule([f"8.8.8.{i}" for i in range(1, 6)])                    # no running loop: only queued
    assert len(G._pending) == 3 and G.STATS["dropped"] - before == 2
    G._pending.clear()


def test_unknown_reason_mentions_the_cause(monkeypatch):
    monkeypatch.setattr(geo, "_db_reader", lambda: None)
    r = G.unknown_reason(False)
    assert "gateway has no GeoLite2" in r and "GEOIP_DB_PATH" in r and "private" in r
    assert "gateway" not in G.unknown_reason(True).split(";")[0]
