"""Findings rubric / risk score, the read-only client guarantees, the authorisation guard
and the end-of-life table."""
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import pytest

from vapt.tests.helpers import ctx_for, run
from vapt import authz, eol
from vapt.client import BudgetExceeded, OffTarget
from vapt.findings import Finding, counts, risk_score


def F(sev, disc="x"):
    return Finding("t.x", "T", sev, "A05", "https://h/", "i", "r", discriminator=disc)


# ── findings ────────────────────────────────────────────────────────────────
def test_risk_score_and_rating():
    assert risk_score(counts([])) == (0, "Minimal")
    assert risk_score(counts([F("info")])) == (0, "Minimal")
    assert risk_score(counts([F("low"), F("low")])) == (4, "Low")
    assert risk_score(counts([F("medium"), F("low")])) == (9, "Medium")
    assert risk_score(counts([F("critical")])) == (40, "Critical")
    assert risk_score(counts([F("critical")] * 3 + [F("high")] * 2)) == (100, "Critical")


def test_finding_key_is_stable_and_validated():
    assert F("low", "a").key == F("high", "a").key           # severity change ≠ new finding
    assert F("low", "a").key != F("low", "b").key
    with pytest.raises(ValueError):
        Finding("t", "T", "severe", "A05", "l", "i", "r")
    with pytest.raises(ValueError):
        Finding("t", "T", "low", "A11", "l", "i", "r")
    assert any("owasp.org/Top10/A05" in r for r in F("low").references)


# ── client ──────────────────────────────────────────────────────────────────
def test_client_is_read_only_and_on_target():
    ctx = ctx_for(lambda r: httpx.Response(200, text="ok"))

    async def go():
        with pytest.raises(ValueError):
            await ctx.client.request("POST", "/")
        with pytest.raises(ValueError):
            await ctx.client.request("TRACE", "/")
        with pytest.raises(OffTarget):
            await ctx.client.request("GET", "https://evil.example.net/")
        r = await ctx.client.request("HEAD", "/")
        assert r.status == 200 and r.body == b""

    run(go())


def test_client_follows_only_same_host_redirects():
    def h(req):
        if req.url.path == "/":
            return httpx.Response(302, headers={"location": "/home"})
        if req.url.path == "/home":
            return httpx.Response(302, headers={"location": "https://other.example.net/x"})
        return httpx.Response(200)
    ctx = ctx_for(h)
    r = run(ctx.client.request("GET", "/", follow=True))
    assert r.status == 302 and r.url.endswith("/home") and r.chain == [(302, "https://app.example.in/")]
    assert all("other.example.net" not in x["url"] for x in ctx.client.log)


def test_client_request_cap():
    ctx = ctx_for(lambda r: httpx.Response(200), max_requests=50)

    async def go():
        for _ in range(50):
            await ctx.client.request("GET", "/")
        with pytest.raises(BudgetExceeded):
            await ctx.client.request("GET", "/")
    run(go())


def test_client_redacts_cookie_values_in_evidence():
    ctx = ctx_for(lambda r: httpx.Response(200, headers={"set-cookie": "sid=SECRET123; Path=/"}))
    r = run(ctx.client.request("GET", "/"))
    assert "SECRET123" not in r.response_text() and "sid=<redacted>" in r.response_text()


# ── authorisation guard ─────────────────────────────────────────────────────
def test_normalize_url():
    assert authz.normalize_url("App.Example.in") == ("https://app.example.in/", "app.example.in")
    assert authz.normalize_url("http://h.in:80/shop?x=1#y") == ("http://h.in/shop/", "h.in")
    assert authz.normalize_url("https://h.in:8443/a/b.php")[0] == "https://h.in:8443/a/b.php"
    for bad in ("", "ftp://h.in/", "https://u:p@h.in/", "https://:99999/"):
        with pytest.raises(authz.TargetError):
            authz.normalize_url(bad)


def test_address_policy(monkeypatch):
    monkeypatch.delenv("VAPT_ALLOW_LOOPBACK", raising=False)
    assert authz.address_policy(["8.8.8.8"], "dns_txt")[0]
    assert not authz.address_policy([], "waf")[0]
    for blocked in ("127.0.0.1", "::1", "169.254.169.254", "0.0.0.0"):
        assert not authz.address_policy([blocked], "written")[0], blocked
    assert not authz.address_policy(["10.1.2.3"], "dns_txt")[0]
    assert not authz.address_policy(["192.168.1.5"], "http_token")[0]
    assert authz.address_policy(["10.1.2.3"], "waf")[0]
    assert authz.address_policy(["172.16.0.9"], "written")[0]
    assert not authz.address_policy(["8.8.8.8", "127.0.0.1"], "waf")[0]   # any bad address refuses
    monkeypatch.setenv("VAPT_ALLOW_LOOPBACK", "true")
    assert authz.address_policy(["127.0.0.1"], "http_token")[0]


def test_effective_authorisation():
    now = datetime.now(timezone.utc)
    T = lambda **kw: SimpleNamespace(**{"authorised": True, "auth_method": "dns_txt", "auth_expires_at": None, **kw})  # noqa: E731
    assert not authz.effective(T(authorised=False, auth_method="none"))[0]
    assert authz.effective(T(auth_expires_at=now + timedelta(days=1)))[0]
    ok, why = authz.effective(T(auth_expires_at=now - timedelta(days=1)))
    assert not ok and "expired" in why
    w = SimpleNamespace(valid_until=date.today() - timedelta(days=1))
    assert not authz.effective(T(auth_method="written"), w)[0]
    assert authz.effective(T(auth_method="written"), SimpleNamespace(valid_until=None))[0]
    assert authz.effective(T(auth_method="waf"))[0]


def test_http_token_verification():
    tok = "a" * 32

    def h(req):
        if req.url.path == f"/.well-known/guardlynx-verify-{tok}.txt":
            return httpx.Response(200, text=tok + "\n")
        return httpx.Response(404)
    import vapt.authz as A
    orig = A.ScanClient

    class C(orig):
        def __init__(self, *a, **kw):
            kw["transport"] = httpx.MockTransport(h)
            super().__init__(*a, **kw)
    A.ScanClient = C
    try:
        assert run(A.check_http_token("https://app.example.in/", tok))[0]
        good, detail = run(A.check_http_token("https://app.example.in/", "b" * 32))
        assert not good and "404" in detail
    finally:
        A.ScanClient = orig


# ── end-of-life table ───────────────────────────────────────────────────────
def test_eol_lookup_only_for_listed_expired_branches():
    d = date(2026, 10, 30)
    assert eol.lookup("nginx", "1.18.0", d)["branch"] == "1.18"
    assert eol.lookup("nginx", "1.29.3", d)["eol"] == "2026-05-13"
    assert eol.lookup("nginx", "1.30.0", d) is None                     # supported / unknown → never "outdated"
    assert eol.lookup("PHP", "8.1.2", d) and eol.lookup("PHP", "8.2.0", d) is None
    assert eol.lookup("PHP", "8.1.2", date(2025, 6, 1)) is None          # not yet EOL on that date
    assert eol.lookup("Apache", "2.2.15", d) and eol.lookup("Apache", "2.4.41", d) is None
    assert eol.lookup("OpenSSL", "1.0.2k", d)["branch"] == "1.0.2"
    assert eol.lookup("OpenSSL", "3.5.1", d) is None
    assert eol.lookup("Microsoft-IIS", "8.5", d) and eol.lookup("Microsoft-IIS", "10.0", d) is None
    assert eol.lookup("Python", "3.8.10", d) and eol.lookup("Python", "3.12.1", d) is None
    assert eol.lookup("Werkzeug", "2.0.1", d) is None                   # not in the table
    for key, (_, sources, _) in eol.EOL.items():
        assert sources and all(s.startswith("https://") for s in sources), key


def test_version_extraction_and_distro_hint():
    v = eol.extract_versions("Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/7.4.33 nginx/1.18.0")
    assert ("Apache", "2.4.6") in v and ("OpenSSL", "1.0.2k") in v and ("PHP", "7.4.33") in v
    assert eol.has_distro_hint("Apache/2.4.6 (CentOS)") and eol.has_distro_hint("OpenSSL/1.0.2k-fips")
    assert not eol.has_distro_hint("Apache/2.2.15 (Unix)")


def test_dns_txt_verification(monkeypatch):
    import dns.asyncresolver
    import dns.resolver

    class Rec:
        def __init__(self, v):
            self.strings = [v.encode()]

    async def fake(self, name, rtype):
        if name == "_guardlynx-verify.app.example.in":
            return [Rec("v=spf1 -all"), Rec("guardlynx-verify=tok123")]
        raise dns.resolver.NXDOMAIN()
    monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", fake)
    assert run(authz.check_dns_txt("app.example.in", "tok123"))[0]
    good, detail = run(authz.check_dns_txt("app.example.in", "other"))
    assert not good and "none equal" in detail
    assert not run(authz.check_dns_txt("10.0.0.1", "tok123"))[0]
