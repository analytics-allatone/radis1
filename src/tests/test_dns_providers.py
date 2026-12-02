"""DNS provider connectors (v8.8): the HTTP layer against fake GoDaddy / Hostinger /
Cloudflare APIs (httpx.MockTransport), plus the point-to-gateway plan and revert.

No live call is made — there are no real credentials in the build environment.

    cd src && python -m pytest tests/test_dns_providers.py -v
"""
import asyncio
import json
import os
import sys

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from waf_engine import dns_providers as DP   # noqa: E402

GW = ["203.0.113.10"]


def run(c):
    return asyncio.run(c)


# ── fakes ────────────────────────────────────────────────────────────────
class FakeGoDaddy:
    """Domains v1: records keyed by (type, relative name)."""
    def __init__(self, eligible=True):
        self.rr = {("A", "@"): [("198.51.100.5", 3600)], ("A", "www"): [("198.51.100.5", 600)],
                   ("CNAME", "shop"): [("shops.myshopify.com", 3600)], ("MX", "@"): [("mx.example.com", 3600)]}
        self.calls = []
        self.eligible = eligible

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.calls.append((req.method, req.url.path, req.url.params, req.content))
        assert req.headers["Authorization"] == "sso-key KEY:SECRET"
        assert req.url.host in ("api.godaddy.com", "api.ote-godaddy.com")
        if not self.eligible:
            return httpx.Response(403, json={"code": "ACCESS_DENIED", "message": "Authenticated user is not allowed access"})
        p = req.url.path
        if p == "/v1/domains" and req.method == "GET":
            assert req.url.params["statuses"] == "ACTIVE"
            return httpx.Response(200, json=[{"domain": "example.com", "status": "ACTIVE"}])
        if p == "/v1/domains/example.com/records" and req.method == "GET":
            return httpx.Response(200, json=[{"type": t, "name": n, "data": d, "ttl": ttl}
                                             for (t, n), vs in self.rr.items() for d, ttl in vs])
        parts = p.split("/")
        if len(parts) == 7 and parts[4] == "records":
            t, n = parts[5], parts[6]
            if req.method == "PUT":
                body = json.loads(req.content)
                assert all(set(x) == {"data", "ttl"} and x["ttl"] >= 600 for x in body)
                self.rr[(t, n)] = [(x["data"], x["ttl"]) for x in body]
                return httpx.Response(200)
            if req.method == "DELETE":
                if (t, n) not in self.rr:
                    return httpx.Response(404, json={"code": "NOT_FOUND"})
                del self.rr[(t, n)]
                return httpx.Response(204)
        return httpx.Response(404, json={"code": "NOT_FOUND", "message": p})


class FakeHostinger:
    def __init__(self):
        self.zone = [{"name": "@", "type": "A", "ttl": 3600, "records": [{"content": "198.51.100.5", "is_disabled": False}]},
                     {"name": "www", "type": "CNAME", "ttl": 300, "records": [{"content": "example.com.", "is_disabled": False}]},
                     {"name": "old", "type": "A", "ttl": 300, "records": [{"content": "198.51.100.9", "is_disabled": True}]},
                     {"name": "@", "type": "TXT", "ttl": 300, "records": [{"content": "v=spf1 -all", "is_disabled": False}]}]
        self.calls = []

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.calls.append((req.method, req.url.path, req.content))
        assert req.headers["Authorization"] == "Bearer HTOKEN"
        assert req.url.host == "developers.hostinger.com"
        p = req.url.path
        if p == "/api/domains/v1/portfolio":
            return httpx.Response(200, json=[{"id": 1, "domain": "example.com", "type": "domain", "status": "active"}])
        if p == "/api/dns/v1/zones/example.com":
            if req.method == "GET":
                return httpx.Response(200, json=self.zone)
            body = json.loads(req.content)
            if req.method == "PUT":
                assert body["overwrite"] is True
                for z in body["zone"]:
                    self.zone = [r for r in self.zone if not (r["name"] == z["name"] and r["type"] == z["type"])]
                    self.zone.append({**z, "records": [{**x, "is_disabled": False} for x in z["records"]]})
                return httpx.Response(200, json={"message": "Request accepted"})
            if req.method == "DELETE":
                for f in body["filters"]:
                    self.zone = [r for r in self.zone if not (r["name"] == f["name"] and r["type"] == f["type"])]
                return httpx.Response(200, json={"message": "Request accepted"})
        return httpx.Response(404, json={"message": "not found"})


class FakeCloudflare:
    def __init__(self):
        self.recs = {"r1": {"id": "r1", "type": "A", "name": "example.com", "content": "198.51.100.5", "ttl": 1, "proxied": True},
                     "r2": {"id": "r2", "type": "A", "name": "example.com", "content": "198.51.100.6", "ttl": 1, "proxied": True},
                     "r3": {"id": "r3", "type": "CNAME", "name": "www.example.com", "content": "example.com", "ttl": 1, "proxied": True}}
        self.n = 3
        self.calls = []

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.calls.append((req.method, req.url.path, dict(req.url.params), req.content))
        assert req.headers["Authorization"] == "Bearer CFTOKEN"
        p = req.url.path.replace("/client/v4", "")
        ok = lambda result, pages=1: httpx.Response(200, json={"success": True, "errors": [], "result": result,  # noqa: E731
                                                               "result_info": {"page": 1, "total_pages": pages}})
        if p == "/user/tokens/verify":
            return ok({"id": "t", "status": "active"})
        if p == "/zones":
            return ok([{"id": "Z1", "name": "example.com"}])
        if p == "/zones/Z1/dns_records":
            if req.method == "GET":
                rs = list(self.recs.values())
                if "type" in req.url.params:
                    rs = [r for r in rs if r["type"] == req.url.params["type"]]
                if "name.exact" in req.url.params:
                    rs = [r for r in rs if r["name"] == req.url.params["name.exact"]]
                return ok(rs)
            if req.method == "POST":
                self.n += 1
                b = json.loads(req.content)
                self.recs[f"r{self.n}"] = {"id": f"r{self.n}", **b}
                return ok(self.recs[f"r{self.n}"])
        if p.startswith("/zones/Z1/dns_records/"):
            rid = p.rsplit("/", 1)[1]
            if req.method == "PATCH":
                self.recs[rid].update(json.loads(req.content))
                return ok(self.recs[rid])
            if req.method == "DELETE":
                self.recs.pop(rid)
                return ok({"id": rid})
        return httpx.Response(404, json={"success": False, "errors": [{"code": 7003, "message": "Could not route"}]})


def client(fake):
    return httpx.AsyncClient(transport=httpx.MockTransport(fake.handler))


# ── GoDaddy ──────────────────────────────────────────────────────────────
def test_godaddy_zones_records_and_rrset():
    f = FakeGoDaddy()
    gd = DP.connector("godaddy", {"api_key": "KEY", "api_secret": "SECRET"}, {}, client(f))
    assert run(gd.list_zones()) == [{"name": "example.com", "id": "example.com"}]
    recs = run(gd.list_records("example.com"))
    assert {"name": "shop.example.com", "type": "CNAME", "content": "shops.myshopify.com", "ttl": 3600} in recs
    assert all(r["type"] in ("A", "AAAA", "CNAME") for r in recs)          # MX not touched
    run(gd.set_rrset("example.com", "www.example.com", "A", GW, 300))       # TTL clamped to 600
    assert f.rr[("A", "www")] == [("203.0.113.10", 600)]
    assert ("PUT", "/v1/domains/example.com/records/A/www") in [(m, p) for m, p, *_ in f.calls]
    run(gd.set_rrset("example.com", "example.com", "AAAA", [], 600))       # delete of a missing rrset is fine (404)
    run(gd.set_rrset("example.com", "shop.example.com", "CNAME", [], 600))
    assert ("CNAME", "shop") not in f.rr


def test_godaddy_ote_and_ineligible_account():
    f = FakeGoDaddy(eligible=False)
    gd = DP.connector("godaddy", {"api_key": "KEY", "api_secret": "SECRET"}, {"ote": True}, client(f))
    with pytest.raises(DP.ProviderError) as e:
        run(gd.test())
    assert "403" in str(e.value) and "ACCESS_DENIED" in str(e.value) and "not allowed to use the API" in str(e.value)
    assert f.calls[0][1] == "/v1/domains"


def test_godaddy_requires_both_credentials():
    with pytest.raises(DP.ProviderError):
        run(DP.connector("godaddy", {"api_key": "KEY"}, {}, client(FakeGoDaddy())).list_zones())


# ── Hostinger ────────────────────────────────────────────────────────────
def test_hostinger_records_put_overwrite_and_delete_filters():
    f = FakeHostinger()
    h = DP.connector("hostinger", {"token": "HTOKEN"}, {}, client(f))
    assert run(h.list_zones()) == [{"name": "example.com", "id": "example.com"}]
    recs = run(h.list_records("example.com"))
    assert {"name": "www.example.com", "type": "CNAME", "content": "example.com", "ttl": 300} in recs
    assert not any(r["name"] == "old.example.com" for r in recs)           # disabled records ignored
    run(h.set_rrset("example.com", "example.com", "A", GW, 300))
    put = json.loads([c for c in f.calls if c[0] == "PUT"][0][2])
    assert put == {"overwrite": True, "zone": [{"name": "@", "type": "A", "ttl": 300, "records": [{"content": "203.0.113.10"}]}]}
    run(h.set_rrset("example.com", "www.example.com", "CNAME", [], 300))
    dele = json.loads([c for c in f.calls if c[0] == "DELETE"][0][2])
    assert dele == {"filters": [{"name": "www", "type": "CNAME"}]}


# ── Cloudflare ───────────────────────────────────────────────────────────
def test_cloudflare_verify_patch_post_delete():
    f = FakeCloudflare()
    cf = DP.connector("cloudflare", {"token": "CFTOKEN"}, {}, client(f))
    assert "active" in run(cf.test())
    # two A records → one gateway address: one PATCHed (content + DNS only), one DELETEd
    run(cf.set_rrset("example.com", "example.com", "A", GW, 300))
    a = [r for r in f.recs.values() if r["type"] == "A"]
    assert len(a) == 1 and a[0]["content"] == "203.0.113.10" and a[0]["proxied"] is False and a[0]["ttl"] == 300
    run(cf.set_rrset("example.com", "www.example.com", "CNAME", [], 300))
    run(cf.set_rrset("example.com", "www.example.com", "A", GW, 300))
    assert {(r["type"], r["name"]) for r in f.recs.values()} == {("A", "example.com"), ("A", "www.example.com")}
    lookups = [c for c in f.calls if c[0] == "GET" and c[1].endswith("/dns_records")]
    assert any(c[2].get("name.exact") == "www.example.com" and c[2].get("type") == "A" for c in lookups)


def test_cloudflare_error_text():
    class Bad(FakeCloudflare):
        def handler(self, req):
            return httpx.Response(403, json={"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]})
    with pytest.raises(DP.ProviderError) as e:
        run(DP.connector("cloudflare", {"token": "CFTOKEN"}, {}, client(Bad())).test())
    assert "Authentication error" in str(e.value) and "permission" in str(e.value)


def test_network_error_is_a_provider_error():
    def boom(req):
        raise httpx.ConnectError("no route")
    with pytest.raises(DP.ProviderError) as e:
        run(DP.connector("hostinger", {"token": "HTOKEN"}, {}, httpx.AsyncClient(transport=httpx.MockTransport(boom))).list_zones())
    assert "unreachable" in str(e.value)


# ── plan / apply / revert ────────────────────────────────────────────────
def test_plan_apply_revert_roundtrip_on_godaddy():
    f = FakeGoDaddy()
    gd = DP.connector("godaddy", {"api_key": "KEY", "api_secret": "SECRET"}, {}, client(f))
    hosts = [{"name": "example.com"}, {"name": "www.example.com"}, {"name": "shop.example.com"}, {"name": "other.org"}]
    before = run(gd.list_records("example.com"))
    changes, warn = DP.plan_point_to_gateway("example.com", hosts, before, GW + ["2001:db8::10"], 600)
    kinds = {(c["name"], c["type"]): c for c in changes}
    assert kinds[("example.com", "A")]["after"] == ["203.0.113.10"]
    assert kinds[("example.com", "AAAA")]["after"] == ["2001:db8::10"]
    assert kinds[("shop.example.com", "CNAME")]["after"] == [] and kinds[("shop.example.com", "A")]["before"] == []
    assert not any(c["name"] == "other.org" for c in changes) and warn == []
    ordered = DP.order_for_apply(changes)
    assert ordered[0]["type"] == "CNAME"                                   # CNAME removed before A is created
    for c in ordered:
        run(gd.set_rrset("example.com", c["name"], c["type"], c["after"], c["ttl_after"] or 600))
    after = run(gd.list_records("example.com"))
    assert DP.plan_point_to_gateway("example.com", hosts, after, GW + ["2001:db8::10"], 600)[0] == []
    for c in DP.revert_changes([{**c, "ok": True} for c in changes]):
        run(gd.set_rrset("example.com", c["name"], c["type"], c["after"], c["ttl_after"] or 600))
    restored = DP.rrsets(run(gd.list_records("example.com")))
    assert restored[("shop.example.com", "CNAME")]["values"] == ["shops.myshopify.com"]
    assert restored[("example.com", "A")]["values"] == ["198.51.100.5"]
    assert ("example.com", "AAAA") not in restored and ("shop.example.com", "A") not in restored


def test_plan_without_ipv6_gateway_deletes_aaaa_and_needs_an_address():
    recs = [{"name": "a.example.com", "type": "AAAA", "content": "2001:db8::5", "ttl": 300},
            {"name": "a.example.com", "type": "A", "content": "203.0.113.10", "ttl": 300}]
    changes, _ = DP.plan_point_to_gateway("example.com", [{"name": "a.example.com"}], recs, GW, 300)
    assert changes == [{"name": "a.example.com", "type": "AAAA", "before": ["2001:db8::5"], "after": [],
                        "ttl_before": 300, "ttl_after": None}]
    assert DP.plan_point_to_gateway("example.com", [{"name": "a.example.com"}], recs, [], 300)[1]
