"""GTI and Safe Browsing clients (v9.1) against httpx.MockTransport: endpoint paths and headers,
the GTI assessment vs the engine-vote fallback, 429 backoff, per-minute / per-day quota,
URL ids, the IoC Stream, Safe Browsing matches. No live call.

    cd src && python -m pytest tests/test_threat_clients.py -q
"""
import asyncio
import os
import sys

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from threat import gti as G  # noqa: E402
from threat import safe_browsing as SB  # noqa: E402


def _gti_obj(ident, typ, attrs):
    return {"data": {"id": ident, "type": typ, "attributes": attrs}}


class FakeGti:
    def __init__(self):
        self.calls = []
        self.rate_limit_next = 0

    def handler(self, req):
        self.calls.append((req.method, req.url.path, dict(req.url.params), req.headers.get("x-apikey"), req.headers.get("x-tool")))
        if not str(req.headers.get("x-apikey") or "").startswith("KEY"):
            return httpx.Response(401, json={"error": {"code": "WrongCredentialsError", "message": "Wrong API key"}})
        if self.rate_limit_next:
            self.rate_limit_next -= 1
            return httpx.Response(429, headers={"Retry-After": "7"}, json={"error": {"code": "QuotaExceededError"}})
        p = req.url.path
        if p == "/api/v3/ip_addresses/203.0.113.7":
            return httpx.Response(200, json=_gti_obj("203.0.113.7", "ip_address", {
                "last_analysis_stats": {"harmless": 60, "malicious": 12, "suspicious": 1, "undetected": 20, "timeout": 0},
                "gti_assessment": {"verdict": {"value": "VERDICT_MALICIOUS"}, "severity": {"value": "SEVERITY_HIGH"},
                                   "threat_score": {"value": 92}, "description": "Cobalt Strike C2 observed by Mandiant"},
                "reputation": -40, "as_owner": "EXAMPLE-AS", "country": "NL", "tags": ["c2"], "threat_names": ["Cobalt Strike"]}))
        if p == "/api/v3/ip_addresses/8.8.8.8":
            return httpx.Response(200, json=_gti_obj("8.8.8.8", "ip_address", {
                "last_analysis_stats": {"harmless": 80, "malicious": 0, "suspicious": 0, "undetected": 10, "timeout": 0},
                "gti_assessment": {"verdict": {"value": "VERDICT_BENIGN"}, "severity": {"value": "SEVERITY_NONE"}, "threat_score": 0}}))
        if p == "/api/v3/ip_addresses/198.51.100.1":                     # plain VT key: no gti_assessment
            return httpx.Response(200, json=_gti_obj("198.51.100.1", "ip_address", {
                "last_analysis_stats": {"harmless": 70, "malicious": 4, "suspicious": 0, "undetected": 15, "timeout": 0}}))
        if p == "/api/v3/domains/evil.example":
            return httpx.Response(200, json=_gti_obj("evil.example", "domain", {
                "last_analysis_stats": {"harmless": 70, "malicious": 1, "suspicious": 1, "undetected": 15, "timeout": 0},
                "categories": {"Forcepoint ThreatSeeker": "phishing and other frauds"}}))
        if p.startswith("/api/v3/urls/"):
            return httpx.Response(200, json=_gti_obj(p.rsplit("/", 1)[1], "url", {
                "url": "http://evil.example/login", "last_analysis_stats": {"harmless": 0, "malicious": 9, "suspicious": 0, "undetected": 60, "timeout": 0},
                "gti_assessment": {"verdict": {"value": "VERDICT_MALICIOUS"}, "severity": {"value": "SEVERITY_MEDIUM"}},
                "threat_names": ["Phishing"]}))
        if p.startswith("/api/v3/files/"):
            if p.endswith("0" * 64):
                return httpx.Response(404, json={"error": {"code": "NotFoundError"}})
            return httpx.Response(200, json=_gti_obj(p.rsplit("/", 1)[1], "file", {
                "last_analysis_stats": {"harmless": 0, "malicious": 55, "suspicious": 0, "undetected": 10, "timeout": 0},
                "popular_threat_classification": {"suggested_threat_label": "trojan.emotet/krypt"}, "meaningful_name": "invoice.exe"}))
        if p == "/api/v3/ioc_stream":
            if req.url.params.get("cursor") == "c2":
                return httpx.Response(200, json={"data": [], "meta": {}})
            return httpx.Response(200, json={"data": [
                {"id": "203.0.113.99", "type": "ip_address", "attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 0, "suspicious": 0, "undetected": 0}},
                 "context_attributes": {"origin": "hunting", "notification_date": 1762243200, "sources": [{"id": "r1", "label": "my ruleset"}], "tags": ["beacon"]}},
                {"id": "a" * 64, "type": "file", "attributes": {"sha256": "a" * 64, "last_analysis_stats": {"malicious": 30, "harmless": 0, "suspicious": 0, "undetected": 5},
                                                                   "popular_threat_classification": {"suggested_threat_label": "trojan.agent"}},
                 "context_attributes": {"origin": "subscriptions", "sources": []}}], "meta": {"cursor": "c2"}})
        return httpx.Response(404, json={"error": {"code": "NotFoundError"}})


def _client(fake, **kw):
    lim = G.RateLimiter(per_minute=kw.pop("per_minute", 100), per_day=kw.pop("per_day", 1000))
    return G.GtiClient(kw.pop("key", "KEY"), limiter=lim, client=httpx.AsyncClient(transport=httpx.MockTransport(fake.handler))), lim


def test_gti_lookups_use_documented_paths_headers_and_assessment():
    fake = FakeGti()
    cl, _ = _client(fake)

    async def go():
        ip = await cl.lookup("ip", "203.0.113.7")
        assert ip["verdict"] == "malicious" and ip["score"] == 92 and ip["severity"] == "high" and ip["gti_assessment"]
        assert ip["malware_family"] == "Cobalt Strike" and ip["raw"]["as_owner"] == "EXAMPLE-AS" and ip["found"]
        clean = await cl.lookup("ip", "8.8.8.8")
        assert clean["verdict"] == "clean" and clean["score"] == 0
        vt = await cl.lookup("ip", "198.51.100.1")
        assert not vt["gti_assessment"] and vt["verdict"] == "malicious" and vt["score"] == 70   # 4 engines → vote fallback
        d = await cl.lookup("domain", "evil.example")
        assert d["verdict"] == "suspicious" and "phishing and other frauds" in d["categories"]
        u = await cl.lookup("url", "http://evil.example/login")
        assert u["verdict"] == "malicious" and u["score"] == 70 and u["malware_family"] == "Phishing"   # SEVERITY_MEDIUM, no score
        f = await cl.lookup("sha256", "b" * 64)
        assert f["verdict"] == "malicious" and f["malware_family"] == "trojan.emotet/krypt"
        nf = await cl.lookup("sha256", "0" * 64)
        assert nf["found"] is False and nf["verdict"] == "unknown"
        with pytest.raises(G.GtiError):
            await cl.lookup("path", "C:\\x.exe")
    asyncio.run(go())
    paths = [c[1] for c in fake.calls]
    assert paths[0] == "/api/v3/ip_addresses/203.0.113.7" and paths[3] == "/api/v3/domains/evil.example"
    assert paths[4] == "/api/v3/urls/" + G.url_id("http://evil.example/login") and paths[5] == "/api/v3/files/" + "b" * 64
    assert all(c[3] == "KEY" and c[4] == "RADIS" for c in fake.calls)       # x-apikey + x-tool on every call
    assert G.url_id("http://evil.example/login") == "aHR0cDovL2V2aWwuZXhhbXBsZS9sb2dpbg"


def test_gti_429_backoff_quota_and_bad_key():
    fake = FakeGti()
    cl, lim = _client(fake, per_minute=2, per_day=100)

    async def go():
        await cl.lookup("ip", "8.8.8.8")
        await cl.lookup("ip", "8.8.8.8")
        with pytest.raises(G.GtiError) as e:                        # third call within the minute: quota, no HTTP call
            await cl.lookup("ip", "8.8.8.8")
        assert e.value.quota and "quota" in str(e.value)
        assert len(fake.calls) == 2
        lim.per_minute = 100
        fake.rate_limit_next = 1
        with pytest.raises(G.GtiError) as e:                        # HTTP 429 → Retry-After honoured
            await cl.lookup("ip", "8.8.8.8")
        assert e.value.status == 429 and e.value.quota and e.value.retry_after == 7
        assert lim.wait_seconds() > 5
        with pytest.raises(G.GtiError) as e:                        # still backing off: no call made
            await cl.lookup("ip", "8.8.8.8")
        assert e.value.quota and len(fake.calls) == 3
        lim.blocked_until = 0
        bad, _ = _client(fake, key="WRONG")
        with pytest.raises(G.GtiError) as e:
            await bad.lookup("ip", "8.8.8.8")
        assert e.value.status == 401
    asyncio.run(go())


def test_gti_test_and_ioc_stream():
    fake = FakeGti()
    cl, _ = _client(fake)

    async def go():
        t = await cl.test()
        assert t["ok"] and t["gti_assessment"]
        page = await cl.ioc_stream(limit=40)
        assert page["cursor"] == "c2" and len(page["indicators"]) == 2
        ip = next(i for i in page["indicators"] if i["type"] == "ip")
        assert ip["value"] == "203.0.113.99" and ip["verdict"] == "suspicious" and ip["raw"]["ioc_stream"]["sources"] == ["my ruleset"]
        f = next(i for i in page["indicators"] if i["type"] == "sha256")
        assert f["value"] == "a" * 64 and f["verdict"] == "malicious" and f["malware_family"] == "trojan.agent"
        page2 = await cl.ioc_stream(cursor="c2")
        assert page2["cursor"] is None and page2["indicators"] == []
    asyncio.run(go())
    stream_calls = [c for c in fake.calls if c[1] == "/api/v3/ioc_stream"]
    assert stream_calls[0][2]["limit"] == "40" and stream_calls[0][2]["order"] == "date-" and stream_calls[1][2]["cursor"] == "c2"


def test_safe_browsing_find_and_errors():
    seen = []

    def handler(req):
        seen.append((req.method, str(req.url), req.read().decode()))
        if req.url.params.get("key") != "GKEY":
            return httpx.Response(400, json={"error": {"message": "API key not valid. Please pass a valid API key.", "status": "INVALID_ARGUMENT"}})
        import json
        body = json.loads(seen[-1][2])
        urls = [e["url"] for e in body["threatInfo"]["threatEntries"]]
        matches = []
        for u in urls:
            if "malware" in u:
                matches.append({"threatType": "MALWARE", "platformType": "ANY_PLATFORM", "threatEntryType": "URL", "threat": {"url": u},
                                "threatEntryMetadata": {"entries": [{"key": "malware_threat_type", "value": "landing"}]}, "cacheDuration": "300.000s"})
            if "phish" in u:
                matches.append({"threatType": "SOCIAL_ENGINEERING", "platformType": "ANY_PLATFORM", "threatEntryType": "URL", "threat": {"url": u}, "cacheDuration": "300.000s"})
        return httpx.Response(200, json={"matches": matches} if matches else {})

    async def go():
        cl = SB.SafeBrowsingClient("GKEY", client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
        res = await cl.find(["http://testsafebrowsing.appspot.com/s/malware.html", "http://phish.example/", "http://clean.example/"])
        assert set(res) == {"http://testsafebrowsing.appspot.com/s/malware.html", "http://phish.example/"}
        assert res["http://phish.example/"]["categories"] == ["phishing"] and res["http://phish.example/"]["score"] == 85
        assert res["http://testsafebrowsing.appspot.com/s/malware.html"]["raw"]["matches"][0]["cacheDuration"] == "300.000s"
        assert await cl.find([]) == {}
        t = await cl.test()
        assert t["ok"] and t["flagged_probe"]
        bad = SB.SafeBrowsingClient("NOPE", client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
        with pytest.raises(SB.SafeBrowsingError) as e:
            await bad.find(["http://x.example/"])
        assert e.value.status == 400 and "API key" in str(e.value)
    asyncio.run(go())
    m, url, body = seen[0]
    assert m == "POST" and url.startswith("https://safebrowsing.googleapis.com/v4/threatMatches:find?key=GKEY")
    assert '"clientId":"guardlynx"' in body and '"threatEntryTypes":["URL"]' in body and "SOCIAL_ENGINEERING" in body
    assert SB.as_url("domain", "evil.example") == "http://evil.example/" and SB.as_url("ip", "1.2.3.4") is None


def test_rate_limiter_windows():
    lim = G.RateLimiter(per_minute=2, per_day=3)
    now = 1000.0
    assert lim.wait_seconds(now) == 0
    lim.record(now); lim.record(now + 1)
    assert 58 <= lim.wait_seconds(now + 1) <= 60
    assert lim.wait_seconds(now + 61) == 0
    lim.record(now + 61)
    assert lim.wait_seconds(now + 200) > 80000                       # day quota (3) used up
    lim.backoff(10, now)
    assert lim.snapshot()["per_day"] == 3
