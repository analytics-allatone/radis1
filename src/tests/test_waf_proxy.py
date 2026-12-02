"""Proxy records: names, values, zone import, DNS verdicts, redirect compilation (v8.8).

    cd src && python -m pytest tests/test_waf_proxy.py -v
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from waf_engine import proxy as PX          # noqa: E402
from waf_engine import redirects as RD      # noqa: E402


# ── names & values ───────────────────────────────────────────────────────
@pytest.mark.parametrize("raw,want", [("App.Example.com.", "app.example.com"), ("example.com", "example.com"),
                                      ("*.Example.com", "*.example.com"), ("_dmarc.example.com", "_dmarc.example.com")])
def test_names(raw, want):
    assert PX.normalize_name(raw) == want


@pytest.mark.parametrize("raw", ["@", "", "localhost", "a.*.example.com", "*.com", "bad host.com", "x..com"])
def test_bad_names(raw):
    with pytest.raises(PX.ProxyError):
        PX.normalize_name(raw)


def test_values_and_types():
    assert PX.normalize_value("", "2001:DB8::10") == {"type": "AAAA", "content": "2001:db8::10"}
    assert PX.normalize_value("cname", "Origin.Example.NET.") == {"type": "CNAME", "content": "origin.example.net"}
    with pytest.raises(PX.ProxyError):
        PX.normalize_value("A", "2001:db8::1")
    with pytest.raises(PX.ProxyError):
        PX.normalize_values([{"type": "CNAME", "content": "a.example.net"}, {"type": "A", "content": "10.0.0.1"}])
    vals = PX.normalize_values([{"type": "A", "content": "10.0.0.1"}, {"type": "A", "content": "10.0.0.1"},
                                {"type": "AAAA", "content": "2001:db8::1"}])
    assert len(vals) == 2


def test_origin_urls_bracket_ipv6_and_default_ports():
    vals = [{"type": "AAAA", "content": "2001:db8::10"}, {"type": "A", "content": "10.0.0.5"}]
    assert PX.origin_urls(vals, "https", None) == ["https://[2001:db8::10]:443", "https://10.0.0.5:443"]
    assert PX.origin_urls(vals, "http", 8080) == ["http://[2001:db8::10]:8080", "http://10.0.0.5:8080"]


def test_origin_urls_parse_back_for_the_gateway_pool():
    from waf_engine import routing as R
    vals = [{"type": "AAAA", "content": "2001:db8::10"}, {"type": "CNAME", "content": "origin.example.net"}][:1]
    servers = R.normalize_servers(PX.origin_urls(vals, "http", None))
    assert servers[0]["host"] == "2001:db8::10" and servers[0]["port"] == 80


# ── DNS verdicts ─────────────────────────────────────────────────────────
GW = {"203.0.113.10"}


@pytest.mark.parametrize("proxied,answers,origin,status", [
    (True, ["203.0.113.10"], {"10.0.0.5"}, "ok"),
    (True, ["203.0.113.10", "198.51.100.9"], {"198.51.100.9"}, "partial"),
    (True, ["198.51.100.9"], {"198.51.100.9"}, "bypass"),
    (True, ["192.0.2.77"], {"198.51.100.9"}, "elsewhere"),
    (True, [], {"198.51.100.9"}, "unresolved"),
    (False, ["198.51.100.9"], {"198.51.100.9"}, "dns_only"),
])
def test_dns_verdict(proxied, answers, origin, status):
    s, text = PX.dns_verdict(proxied, answers, GW, origin)
    assert s == status
    if status in ("bypass", "elsewhere"):
        assert "203.0.113.10" in text                     # tells the user exactly what to set


def test_dns_verdict_without_gateway_address():
    assert PX.dns_verdict(True, ["1.2.3.4"], set(), {"1.2.3.4"})[0] == "no_gateway"


def test_wildcard_check_name():
    assert PX.check_name("*.dev.example.com") == "guardlynx-check.dev.example.com"
    assert PX.check_name("www.example.com") == "www.example.com"


# ── zone import ──────────────────────────────────────────────────────────
ZONE = """$ORIGIN example.com.
$TTL 3600
@   IN SOA ns1.example.com. hostmaster.example.com. (
        2024010101 ; serial
        7200 3600 1209600 3600 )
@        IN NS   ns1.example.com.
@       300 IN A 203.0.113.5
        300 IN AAAA 2001:db8::5
www         IN CNAME example.com.
api     IN 300 A 10.0.0.1
api     300 IN A 10.0.0.2
mail        IN MX 10 mx.example.com.
txt         IN TXT "v=spf1 include:x ; not a comment"
shop.example.com. 1 IN A 10.0.0.3 ; cf_tags=cf-proxied:false
blog.example.com. 1 IN A 10.0.0.4 ; cf_tags=cf-proxied:true
legacy  IN A 10.0.0.9 ; dns only
*.dev   IN A 10.0.0.7
"""


def test_bind_zone():
    recs, errs = PX.parse_zone(ZONE, proxied_default=True)
    by = {r["name"]: r for r in recs}
    assert errs == []
    assert set(by) == {"example.com", "www.example.com", "api.example.com", "shop.example.com",
                       "blog.example.com", "legacy.example.com", "*.dev.example.com"}
    assert by["example.com"]["values"] == [{"type": "A", "content": "203.0.113.5"}, {"type": "AAAA", "content": "2001:db8::5"}]
    assert by["example.com"]["ttl"] == "300"
    assert [v["content"] for v in by["api.example.com"]["values"]] == ["10.0.0.1", "10.0.0.2"]
    assert by["www.example.com"]["values"] == [{"type": "CNAME", "content": "example.com"}]
    assert by["shop.example.com"]["proxied"] is False and by["blog.example.com"]["proxied"] is True
    assert by["legacy.example.com"]["proxied"] is False
    assert by["api.example.com"]["proxied"] is True          # proxied_default


def test_zone_without_origin_uses_zone_field():
    recs, errs = PX.parse_zone("@ 300 IN A 10.0.0.1\nwww IN A 10.0.0.2\n", zone="example.org")
    assert {r["name"] for r in recs} == {"example.org", "www.example.org"} and not errs
    recs, errs = PX.parse_zone("@ 300 IN A 10.0.0.1\n")
    assert not recs and "'@' needs the zone" in errs[0]


def test_cname_mixed_with_a_is_reported():
    recs, errs = PX.parse_zone("$ORIGIN e.com.\nx IN CNAME y.e.com.\nx IN A 10.0.0.1\n")
    assert not recs and "CNAME cannot be combined" in errs[0]


def test_csv_roundtrip_merges_rows_per_name():
    csv_text = ("name,type,content,origin_scheme,origin_port,proxied,ttl,tags,comment\n"
                "a.example.com,A,10.0.0.1,https,8443,true,300,prod web,hi\n"
                "a.example.com,A,10.0.0.2,https,8443,true,300,prod web,hi\n"
                "b.example.com,CNAME,origin.example.net,http,,false,auto,,\n"
                "bad,A,x,http,,true,auto,,\n")
    recs, errs = PX.parse_zone(csv_text)
    by = {r["name"]: r for r in recs}
    assert len(by["a.example.com"]["values"]) == 2 and by["a.example.com"]["origin_port"] == 8443
    assert by["a.example.com"]["tags"] == ["prod", "web"] and by["b.example.com"]["proxied"] is False
    assert len(errs) == 1


def test_zone_helpers():
    assert PX.zone_of("www.shop.example.co.uk", ["example.co.uk", "shop.example.co.uk"]) == "shop.example.co.uk"
    assert PX.zone_of("*.dev.example.com", ["example.com"]) == "example.com"
    assert PX.relative("example.com", "example.com") == "@"
    assert PX.relative("*.dev.example.com", "example.com") == "*.dev"


# ── redirects: capture followed by text ──────────────────────────────────
def test_redirect_capture_uses_braces_in_nginx():
    rule = RD.validate({"name": "r", "match_type": "wildcard", "request_url": "*://a.example.com/old/*",
                        "target_url": "https://a.example.com/new/${2}x", "status_code": 301})
    http, srv, _ = RD.compile_nginx([rule], "s1", False)
    line = [ln for ln in http if "new/" in ln][0]
    assert "${s1r1c2}x" in line, line
    assert RD.evaluate([rule], {"url": "http://a.example.com/old/abc"})["location"] == "https://a.example.com/new/abcx"
