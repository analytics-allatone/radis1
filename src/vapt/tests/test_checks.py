"""One test group per check: it finds what it should on a weak response and stays silent on a
hardened one (no network: canned responses / httpx.MockTransport)."""
import asyncio
import os
import socket
from datetime import datetime, timedelta, timezone

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from vapt.tests.helpers import HTML, ctx_for, resp, run
from vapt.checks import (content, cookies, cors, disclosure, headers, methods, paths, ports, redirect, reflection,
                         tls, transport, waf)

HERE = os.path.dirname(os.path.abspath(__file__))
GOOD_HEADERS = {**HTML, "content-security-policy": "default-src 'self'; object-src 'none'; frame-ancestors 'self'",
                "x-frame-options": "SAMEORIGIN", "x-content-type-options": "nosniff",
                "referrer-policy": "strict-origin-when-cross-origin", "permissions-policy": "camera=()",
                "strict-transport-security": "max-age=31536000; includeSubDomains"}


def checks_of(findings):
    return {f.check for f in findings}


# ── headers ─────────────────────────────────────────────────────────────────
def test_headers_weak_page():
    fs = headers.analyse(resp(headers=HTML, body="<html></html>"))
    by = {f.check: f for f in fs}
    assert by["headers.csp"].severity == "low"
    assert by["headers.clickjacking"].severity == "medium"
    assert by["headers.nosniff"].severity == "low"
    assert by["headers.referrer"].severity == "info" and by["headers.permissions"].severity == "info"
    assert all(f.owasp == "A05" for f in fs) and all(f.snippets.get("nginx") for f in fs)


def test_headers_hardened_page_is_clean():
    assert headers.analyse(resp(headers=GOOD_HEADERS, body="<html></html>")) == []


def test_headers_weak_csp_and_frame_variants():
    r = resp(headers={**GOOD_HEADERS, "content-security-policy": "default-src * 'unsafe-inline' 'unsafe-eval'"},
             body="<html>")
    fs = {f.check: f for f in headers.analyse(r)}
    assert "headers.csp_weak" in fs and "unsafe-eval" in fs["headers.csp_weak"].impact
    assert "headers.clickjacking" not in fs                         # X-Frame-Options still protects
    r = resp(headers={**HTML, "x-frame-options": "ALLOW-FROM https://x", "content-security-policy":
                      "script-src 'self' 'nonce-abc' 'unsafe-inline'; object-src 'none'"}, body="<html>")
    fs = {f.check: f for f in headers.analyse(r)}
    assert "headers.clickjacking" in fs and "headers.csp_weak" not in fs   # nonce neutralises unsafe-inline


def test_headers_json_api_skips_html_only_checks():
    fs = checks_of(headers.analyse(resp(headers={"content-type": "application/json"}, body="{}")))
    assert fs == {"headers.nosniff"}


# ── transport ───────────────────────────────────────────────────────────────
def test_hsts_rules():
    assert transport.analyse_hsts(None)[0] == "medium"
    assert transport.analyse_hsts("max-age=0")[0] == "medium"
    assert transport.analyse_hsts("max-age=86400")[0] == "low"
    assert transport.analyse_hsts("max-age=31536000; includeSubDomains")[0] is None


def test_http_not_redirected_and_redirected():
    def weak(req):
        return httpx.Response(200, headers=HTML, text="<html>plain</html>")

    def good(req):
        if req.url.scheme == "http":
            return httpx.Response(301, headers={"location": f"https://{req.url.host}{req.url.path}"})
        return httpx.Response(200, headers=GOOD_HEADERS)
    for handler, expect in ((weak, {"transport.no_redirect", "transport.hsts"}), (good, set())):
        ctx = ctx_for(handler)
        ctx.home = run(ctx.client.request("GET", "/"))
        run(transport.run(ctx))
        assert checks_of(ctx.findings) == expect


# ── cookies ─────────────────────────────────────────────────────────────────
def test_cookie_flags():
    c = cookies.parse_set_cookie("PHPSESSID=abc; path=/")
    sev, probs = cookies.analyse_cookie(c, https=True)
    assert sev == "medium" and len(probs) == 3
    sev, _ = cookies.analyse_cookie(cookies.parse_set_cookie("theme=dark; Path=/"), https=True)
    assert sev == "low"
    assert cookies.analyse_cookie(cookies.parse_set_cookie("sid=x; Secure; HttpOnly; SameSite=Lax"), True) == (None, [])
    # deletion cookie and JS-readable CSRF token are not problems
    assert cookies.analyse_cookie(cookies.parse_set_cookie("sid=; Max-Age=0"), True)[0] is None
    assert cookies.analyse_cookie(cookies.parse_set_cookie("XSRF-TOKEN=t; Secure; SameSite=Strict"), True)[0] is None
    # plain-HTTP site: Secure cannot be expected
    assert "no Secure flag (sent over plain HTTP too)" not in cookies.analyse_cookie(
        cookies.parse_set_cookie("sid=x; HttpOnly; SameSite=Lax"), https=False)[1]


def test_cookie_check_collects_all_responses_and_redacts():
    ctx = ctx_for(lambda r: httpx.Response(200, headers=[("set-cookie", "PHPSESSID=s3cret; path=/"),
                                                         ("set-cookie", "ok=1; Secure; HttpOnly; SameSite=Strict")]))
    run(ctx.client.request("GET", "/"))
    run(cookies.run(ctx))
    assert len(ctx.findings) == 1 and "PHPSESSID" in ctx.findings[0].title
    assert "s3cret" not in str(ctx.findings[0].evidence)


# ── CORS ────────────────────────────────────────────────────────────────────
def _cors_ctx(mode):
    def h(req):
        o = req.headers.get("origin")
        if mode == "reflect_creds":
            return httpx.Response(200, headers={"access-control-allow-origin": o,
                                                "access-control-allow-credentials": "true"})
        if mode == "reflect":
            return httpx.Response(200, headers={"access-control-allow-origin": o})
        if mode == "star":
            return httpx.Response(200, headers={"access-control-allow-origin": "*"})
        if mode == "null_creds":
            ok = o == "null"
            return httpx.Response(200, headers={"access-control-allow-origin": "null",
                                                "access-control-allow-credentials": "true"} if ok else {})
        return httpx.Response(200, headers={"access-control-allow-origin": "https://app.example.in"})
    return ctx_for(h)


def test_cors_variants():
    expect = {"reflect_creds": ("high", "any origin with credentials"), "reflect": ("low", "reflects"),
              "star": ("info", "(*)"), "null_creds": ("high", "'null'")}
    for mode, (sev, words) in expect.items():
        ctx = _cors_ctx(mode)
        run(cors.run(ctx))
        assert len(ctx.findings) == 1, mode
        assert ctx.findings[0].severity == sev and words in ctx.findings[0].title, (mode, ctx.findings[0].title)
        assert ctx.findings[0].owasp == "A01"
    ctx = _cors_ctx("fixed")
    run(cors.run(ctx))
    assert ctx.findings == []


# ── methods ─────────────────────────────────────────────────────────────────
def test_methods_only_options_sent():
    sent = []

    def h(req):
        sent.append(req.method)
        return httpx.Response(200, headers={"allow": "GET, POST, OPTIONS, TRACE, PUT, DELETE"})
    ctx = ctx_for(h)
    run(methods.run(ctx))
    assert sent == ["OPTIONS"]
    f = ctx.findings[0]
    assert f.severity == "low" and f.confidence == "tentative" and "TRACE" in f.title and "PUT" in f.title
    ctx = ctx_for(lambda r: httpx.Response(204, headers={"allow": "GET, HEAD, POST, OPTIONS"}))
    run(methods.run(ctx))
    assert ctx.findings == []


# ── disclosure / EOL / debug ────────────────────────────────────────────────
def test_disclosure_banner_eol_and_debug():
    def h(req):
        if req.url.path == "/":
            return httpx.Response(200, headers={**HTML, "server": "nginx/1.18.0", "x-powered-by": "PHP/7.4.3"})
        return httpx.Response(404, headers=HTML, text="<pre>Traceback (most recent call last):\n  File x</pre>"
                                                      "<address>Apache/2.2.15 (Unix) Server</address>")
    ctx = ctx_for(h)
    ctx.home = run(ctx.client.request("GET", "/"))
    ctx.not_found = run(ctx.client.request("GET", "/missing"))
    run(disclosure.run(ctx))
    by = {}
    for f in ctx.findings:
        by.setdefault(f.check, []).append(f)
    assert by["disclosure.version"][0].severity == "low"
    titles = " | ".join(f.title for f in by["disclosure.eol"])
    assert "nginx 1.18.0" in titles and "PHP 7.4.3" in titles and "Apache HTTP Server 2.2.15" in titles
    assert all(f.severity == "high" and f.owasp == "A06" for f in by["disclosure.eol"])
    assert by["disclosure.debug"][0].severity == "medium"


def test_disclosure_distro_lowers_eol_and_hardened_is_clean():
    ev = {"request": "", "response": ""}
    fs = disclosure.eol_findings("Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips", "u", ev)
    assert [f.severity for f in fs] == ["medium"] and "backport" in fs[0].impact
    ctx = ctx_for(lambda r: httpx.Response(404 if r.url.path != "/" else 200,
                                           headers={**HTML, "server": "nginx"}, text="<h1>Not found</h1>"))
    ctx.home = run(ctx.client.request("GET", "/"))
    ctx.not_found = run(ctx.client.request("GET", "/x"))
    run(disclosure.run(ctx))
    assert ctx.findings == []


# ── sensitive paths ─────────────────────────────────────────────────────────
WEAK_FILES = {
    "/.git/HEAD": ("ref: refs/heads/main\n", "text/plain"),
    "/.env": ("APP_KEY=base64:abc\nDB_PASSWORD=hunter2\n", "text/plain"),
    "/backup.zip": (b"PK\x03\x04" + b"\0" * 64, "application/zip"),
    "/db.sql": ("-- MySQL dump 10.13\nCREATE TABLE `users` (id int);", "text/plain"),
    "/phpinfo.php": ("<title>phpinfo()</title>PHP Version 8.3", "text/html"),
    "/server-status": ("<h1>Apache Server Status for x</h1>", "text/html"),
    "/swagger.json": ('{"swagger": "2.0", "paths": {}}', "application/json"),
    "/admin/": ('<form><input type="password" name="p"></form>', "text/html"),
    "/uploads/": ("<title>Index of /uploads</title>", "text/html"),
}


def test_paths_found_by_content_signature():
    def h(req):
        if req.url.path in WEAK_FILES:
            body, ct = WEAK_FILES[req.url.path]
            return httpx.Response(200, headers={"content-type": ct}, content=body if isinstance(body, bytes)
                                  else body.encode())
        return httpx.Response(404)
    ctx = ctx_for(h)
    run(paths.run(ctx))
    by = {f.discriminator: f for f in ctx.findings}
    assert by["/.git/HEAD"].severity == "critical" and by["/.env"].severity == "critical"
    assert by["/backup.zip"].severity == "critical" and by["/db.sql"].severity == "critical"
    assert by["/phpinfo.php"].severity == "medium" and by["/server-status"].severity == "medium"
    assert by["/swagger.json"].severity == "low" and by["/admin/"].severity == "low"
    assert by["dirlist"].severity == "medium"
    assert "hunter2" not in str(by["/.env"].evidence) and "<redacted>" in by["/.env"].evidence["response"]


def test_paths_soft_404_spa_produces_nothing():
    """Every path answers 200 with the same HTML shell — the classic false-positive trap."""
    shell = '<!doctype html><html><head><title>App</title></head><body><div id="root"></div></body></html>'
    ctx = ctx_for(lambda r: httpx.Response(200, headers=HTML, text=shell))
    run(paths.run(ctx))
    assert ctx.findings == []


def test_signature_negatives():
    assert not paths.sig_env(resp(headers=HTML, body="<html>APP_KEY=1\nB=2</html>"))
    assert not paths.sig_git_head(resp(body="<html>ref: refs/heads/main</html>"))
    assert not paths.sig_archive(resp(body="<html>zip</html>"))
    assert not paths.sig_openapi(resp(body='{"openapi_like": true}'))


# ── content: mixed content, robots ──────────────────────────────────────────
def test_mixed_content_and_robots():
    page = ('<html><script src="http://cdn.x/a.js"></script><img src="http://cdn.x/i.png">'
            '<link rel="stylesheet" href="https://ok/a.css"></html>')

    def h(req):
        if req.url.path == "/robots.txt":
            return httpx.Response(200, headers={"content-type": "text/plain"},
                                  text="User-agent: *\nDisallow: /admin/\nDisallow: /img/\n")
        return httpx.Response(404)
    ctx = ctx_for(h)
    ctx.pages = [resp(headers=HTML, body=page)]
    run(content.run(ctx))
    by = {f.check: f for f in ctx.findings}
    assert by["content.mixed"].severity == "medium"
    assert by["content.robots"].severity == "info" and "/admin/" in by["content.robots"].impact
    ctx = ctx_for(lambda r: httpx.Response(404))
    ctx.pages = [resp(headers=HTML, body='<img src="http://cdn.x/i.png">')]
    run(content.run(ctx))
    assert [f.severity for f in ctx.findings] == ["low"]
    ctx = ctx_for(lambda r: httpx.Response(200, headers=HTML, text="<html>soft404</html>"))
    ctx.pages = [resp(headers=HTML, body='<script src="https://cdn/a.js"></script>')]
    run(content.run(ctx))
    assert ctx.findings == []


# ── open redirect ───────────────────────────────────────────────────────────
def test_open_redirect_detected_with_marker_only_inspected():
    hosts = []

    def h(req):
        hosts.append(req.url.host)
        if req.url.path == "/go" and "next" in req.url.params:
            return httpx.Response(302, headers={"location": req.url.params["next"]})
        return httpx.Response(200, headers=HTML, text="<html></html>")
    ctx = ctx_for(h)
    ctx.home = resp(headers=HTML, body='<a href="/go?next=/home">x</a>')
    ctx.pages = [ctx.home]
    run(redirect.run(ctx))
    assert len(ctx.findings) == 1 and ctx.findings[0].severity == "medium" and "'next'" in ctx.findings[0].title
    assert set(hosts) == {"app.example.in"}                          # the marker host is never contacted


def test_open_redirect_safe_app():
    def h(req):
        if req.url.path == "/login":
            return httpx.Response(302, headers={"location": "/"})
        return httpx.Response(200, headers=HTML, text="<html></html>")
    ctx = ctx_for(h)
    ctx.home = resp(headers=HTML, body='<a href="/login?next=/account">x</a>')
    ctx.pages = [ctx.home]
    run(redirect.run(ctx))
    assert ctx.findings == []


# ── reflection ──────────────────────────────────────────────────────────────
def test_reflection_unencoded_vs_encoded():
    import html as H

    def weak(req):
        return httpx.Response(200, headers=HTML, text=f"<p>{req.url.params.get('q', '')}</p>")

    def good(req):
        return httpx.Response(200, headers=HTML, text=f"<p>{H.escape(req.url.params.get('q', ''))}</p>")
    ctx = ctx_for(weak)
    ctx.home = resp(headers=HTML, body="<html></html>")
    run(reflection.run(ctx))
    assert ctx.findings and ctx.findings[0].confidence == "tentative" and ctx.findings[0].owasp == "A03"
    assert "verify manually" in ctx.findings[0].title and "did NOT" in ctx.findings[0].impact
    ctx = ctx_for(good)
    ctx.home = resp(headers=HTML, body="<html></html>")
    run(reflection.run(ctx))
    assert ctx.findings == []
    # JSON echo is not an HTML sink
    ctx = ctx_for(lambda r: httpx.Response(200, headers={"content-type": "application/json"},
                                           text=str(dict(r.url.params))))
    run(reflection.run(ctx))
    assert ctx.findings == []


def test_reflection_uses_get_forms_only():
    page = resp(headers=HTML, body='<form method="get" action="/search"><input name="term"></form>'
                                   '<form method="post" action="/buy"><input name="qty"></form>'
                                   '<form><input name="u"><input type="password" name="p"></form>')
    probes = reflection.form_probes(type("C", (), {"pages": [page], "host": "app.example.in"})(), "V")
    assert len(probes) == 1 and probes[0][0].startswith("https://app.example.in/search?term=V")


# ── WAF ─────────────────────────────────────────────────────────────────────
def test_waf_detection():
    assert waf.detect([resp(headers={"server": "cloudflare", "cf-ray": "x"})]) == ["Cloudflare"]
    assert "Imperva / Incapsula" in waf.detect([resp(headers=[("set-cookie", "incap_ses_1=a")])])
    assert waf.detect([resp(headers={"server": "nginx"})]) == []
    ctx = ctx_for(lambda r: httpx.Response(200))
    ctx.waf_match = {"name": "app", "mode": "monitor"}
    run(waf.run(ctx))
    assert ctx.findings[0].title == "Web application firewall detected" and "monitor" in ctx.findings[0].impact


# ── ports ───────────────────────────────────────────────────────────────────
def test_ports_connect_only(monkeypatch):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]
    monkeypatch.setitem(ports.PORTS, port, ("Test DB", "medium"))
    try:
        ctx = ctx_for(lambda r: httpx.Response(200), base="https://127.0.0.1/", options={"port_scan": True})
        monkeypatch.setattr(ports, "PORTS", {port: ("Test DB", "medium"), 1: ("closed", "medium")})
        run(ports.run(ctx))
        assert [f.discriminator for f in ctx.findings] == [f"port:{port}"]
        ctx = ctx_for(lambda r: httpx.Response(200), base="https://127.0.0.1/")
        run(ports.run(ctx))
        assert ctx.findings == [] and ctx.summary["ports"] == {"tested": False}
    finally:
        srv.close()


# ── TLS certificate analysis ────────────────────────────────────────────────
def _cert(cn="app.example.in", sans=("app.example.in",), days=(-1, 200), key=None, issuer_cn=None):
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    iss = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]) if issuer_cn else name
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(iss).public_key(key.public_key())
         .serial_number(1).not_valid_before(now + timedelta(days=days[0])).not_valid_after(now + timedelta(days=days[1])))
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    return b.sign(key, hashes.SHA256())


def _an(cert, host="app.example.in", trusted=True, code=None, err=None):
    return {f.check: f for f in tls.analyse_certificate(cert, host, f"{host}:443", trusted=trusted,
                                                         verify_error=err, verify_code=code)}


def test_tls_good_certificate_is_clean():
    assert _an(_cert(issuer_cn="Some CA")) == {}
    assert _an(_cert(sans=("*.example.in",), issuer_cn="CA")) == {}           # wildcard covers one label


def test_tls_certificate_problems():
    assert _an(_cert(days=(-30, -1)))["tls.cert_expired"].severity == "high"
    assert _an(_cert(days=(5, 50)))["tls.cert_not_yet_valid"].severity == "high"
    assert _an(_cert(days=(-1, 20), issuer_cn="CA"))["tls.cert_expiring"].severity == "low"
    assert _an(_cert(days=(-1, 3), issuer_cn="CA"))["tls.cert_expiring"].severity == "medium"
    assert _an(_cert(sans=("other.example.in",), issuer_cn="CA"))["tls.hostname_mismatch"].severity == "high"
    assert _an(_cert(sans=("*.example.in",), issuer_cn="CA"), host="a.b.example.in").get("tls.hostname_mismatch")
    weak = _an(_cert(key=rsa.generate_private_key(public_exponent=65537, key_size=1024), issuer_cn="CA"))
    assert weak["tls.weak_key"].severity == "medium"
    assert not _an(_cert(key=ec.generate_private_key(ec.SECP256R1()), issuer_cn="CA"))
    ss = _an(_cert(), trusted=False, code=18, err="self-signed certificate")
    assert ss["tls.cert_untrusted"].title == "TLS certificate is self-signed"
    chain = _an(_cert(issuer_cn="Intermediate"), trusted=False, code=20, err="unable to get local issuer")
    assert "incomplete" in chain["tls.cert_untrusted"].title
    # expired + untrusted-because-expired is one finding, not two
    assert "tls.cert_untrusted" not in _an(_cert(days=(-30, -1)), trusted=False, code=10, err="expired")


def test_tls_sha1_signature_fixture():
    """SHA-1 signed leaf from the lab's rogue CA (cryptography cannot sign SHA-1, so it is a fixture)."""
    cert = x509.load_pem_x509_certificate(open(os.path.join(HERE, "fixtures", "sha1_leaf.pem"), "rb").read())
    fs = _an(cert, host="wrong.example", trusted=False, code=20, err="unable to get local issuer certificate")
    assert fs["tls.weak_signature"].severity == "medium" and fs["tls.weak_key"].severity == "medium"
    assert fs["tls.cert_expired"].severity == "high" and "tls.cert_untrusted" in fs


def test_tls_probe_against_local_server(tmp_path):
    """Real handshakes: a local TLS 1.2+1.3 server is reported as offering exactly those."""
    import ssl
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = _cert(cn="localhost", sans=("localhost",), key=key)
    from cryptography.hazmat.primitives import serialization
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                       serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    sctx.minimum_version = ssl.TLSVersion.TLSv1_2

    async def go():
        async def handle(r, w):
            w.close()
        srv = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=sctx)
        port = srv.sockets[0].getsockname()[1]
        try:
            res = {n: await tls.probe_version("127.0.0.1", port, v, 3) for n, v in tls.VERSIONS}
            trusted, err, code = await tls.verified_handshake("127.0.0.1", port, 3)
        finally:
            srv.close()
        return res, trusted, code
    res, trusted, code = run(go())
    assert res["TLSv1.2"] == "offered" and res["TLSv1.3"] == "offered"
    assert res["TLSv1.0"] in ("not_offered", "untestable") and res["TLSv1.1"] in ("not_offered", "untestable")
    assert trusted is False and code == 18                          # self-signed
