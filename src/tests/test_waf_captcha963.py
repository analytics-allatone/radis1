"""v9.6.3 — CAPTCHA for websites behind the WAF.

Part 1: the CAPTCHA core (picture, signed challenge, the pass nginx checks, provider check).
Part 2: the rendered gateway configuration.
Part 3: REAL nginx (secure_link) + the gateway's verifier + a fake origin: a visitor without
        a pass is sent to the challenge, a wrong answer is refused, the right answer gives the
        pass and the page; a forged or expired pass asks again. Skipped without nginx.

    cd src && python -m pytest tests/test_waf_captcha963.py -q
"""
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
GATEWAY = os.path.abspath(os.path.join(HERE, "..", "..", "gateway"))
sys.path.insert(0, GATEWAY)

from utils import glx_captcha as C                                   # noqa: E402
import glx_captcha_server as V                                       # noqa: E402  (gateway/)
from waf_engine.gateway_render import render, CAPTCHA_PATH           # noqa: E402
from api.v1.waf_api import MANAGED_BASELINE                          # noqa: E402
from tests.nginx_harness import nginx_available, nginx_test, GATEWAY_NGINX, NODE_HTTP_89   # noqa: E402

SECRET = "s3cret-of-site-1"


# ── part 1: the core ─────────────────────────────────────────────────────────
def test_the_two_copies_are_identical():
    a = open(os.path.join(GATEWAY, "glx_captcha.py"), "rb").read()
    b = open(os.path.join(HERE, "..", "utils", "glx_captcha.py"), "rb").read()
    assert a == b, "gateway/glx_captcha.py and src/utils/glx_captcha.py must be the same file"


def test_code_and_picture():
    codes = {C.new_code() for _ in range(200)}
    assert len(codes) > 190 and all(len(c) == C.LENGTH and set(c) <= set(C.ALPHABET) for c in codes)
    assert not set("0O1I2Z5S6G8BQ") & set(C.ALPHABET)                # no look-alikes
    s = C.svg("ACDEF")
    assert s.startswith("<svg") and "<text" not in s and "ACDEF" not in s and "tspan" not in s
    assert not re.search(r">[A-Z0-9]{2,}<", s)                         # no characters as text anywhere
    assert C.svg("ACDEF", seed=1) == C.svg("ACDEF", seed=1) != C.svg("ACDEF", seed=2)
    assert len(re.findall(r"<path ", s)) > 50 and len(s) < 40000
    assert C.data_uri(s).startswith("data:image/svg+xml;base64,")


def test_signed_challenge():
    t = C.make_token(SECRET, "ACDEF", "203.0.113.9", now=1000)
    assert "ACDEF" not in t and t.count(".") == 2
    assert C.check_token(SECRET, t, "acdef", "203.0.113.9", now=1100)[:2] == (True, "")        # case does not matter
    assert C.check_token(SECRET, t, " a c d e f ", "203.0.113.9", now=1100)[0] is True
    assert C.check_token(SECRET, t, "ACDEX", "203.0.113.9", now=1100)[:2] == (False, "wrong")
    assert C.check_token(SECRET, t, "", "203.0.113.9", now=1100)[:2] == (False, "wrong")
    assert C.check_token(SECRET, t, "ACDEF", "198.51.100.1", now=1100)[:2] == (False, "wrong")  # another client
    assert C.check_token("other", t, "ACDEF", "203.0.113.9", now=1100)[:2] == (False, "wrong")
    assert C.check_token(SECRET, t, "ACDEF", "203.0.113.9", now=1000 + C.CHALLENGE_TTL + 1)[:2] == (False, "expired")
    assert C.check_token(SECRET, "garbage", "ACDEF", "203.0.113.9")[:2] == (False, "bad")
    exp, nonce, sig = t.split(".")
    forged = f"{int(exp) + 9999}.{nonce}.{sig}"                         # a longer life needs a new signature
    assert C.check_token(SECRET, forged, "ACDEF", "203.0.113.9", now=1100)[:2] == (False, "wrong")
    u = C.Used(keep=60)
    assert u.take("n1", now=10) is True and u.take("n1", now=20) is False and u.take("n2", now=20) is True
    assert u.take("n1", now=100) is True                                # after its time it could not be answered anyway


def test_pass_and_return_target():
    sig, exp = C.pass_values(SECRET, "203.0.113.9", "shop.test", 1800, now=5000)
    assert exp == "6800" and re.fullmatch(r"[A-Za-z0-9_-]{22}", sig)
    assert C.pass_ok(SECRET, sig, exp, "203.0.113.9", "shop.test", now=6000)
    assert not C.pass_ok(SECRET, sig, exp, "203.0.113.10", "shop.test", now=6000)
    assert not C.pass_ok(SECRET, sig, exp, "203.0.113.9", "other.test", now=6000)
    assert not C.pass_ok(SECRET, sig, exp, "203.0.113.9", "shop.test", now=6801)
    assert not C.pass_ok(SECRET, sig, "9999999999", "203.0.113.9", "shop.test", now=6000)
    s2, e2 = C.pass_values(SECRET, "203.0.113.9", "shop.test", 1800, bind_ip=False, now=5000)
    assert C.pass_ok(SECRET, s2, e2, "198.51.100.77", "shop.test", bind_ip=False, now=6000)
    assert C.pass_expression(SECRET) == f"$secure_link_expires$remote_addr$host {SECRET}"
    assert C.pass_expression(SECRET, bind_ip=False) == f"$secure_link_expires$host {SECRET}"
    for bad in ("https://evil.example/", "//evil.example/x", "evil", "/a\\b", "/x\r\nSet-Cookie: a=b", ""):
        assert C.safe_return(bad) == "/"
    assert C.safe_return("/login?next=/account&x=1") == "/login?next=/account&x=1"


def test_page_and_provider_check():
    p = C.page("/.glx/captcha", "/login?a=1&b=<x>", token="T", picture="data:image/svg+xml;base64,AAAA", host="shop.test", error="Wrong <b>")
    assert 'name="r" value="/login?a=1&amp;b=&lt;x&gt;"' in p and "Wrong &lt;b&gt;" in p and 'name="token" value="T"' in p
    assert "shop.test asks for a quick check" in p and "prefers-color-scheme:dark" in p and "<script" not in p
    t = C.page("/.glx/captcha", "/", "turnstile", site_key='k"1')
    assert 'src="https://challenges.cloudflare.com/turnstile/v0/api.js"' in t and 'class="cf-turnstile" data-sitekey="k&quot;1"' in t

    class R:
        def __init__(self, body):
            self.body = body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return self.body
    seen = {}

    def opener(req, timeout=None):
        seen["url"], seen["data"] = req.full_url, urllib.parse.parse_qs(req.data.decode())
        return R(json.dumps({"success": seen["data"]["response"] == ["good"], "error-codes": ["invalid-input-response"]}).encode())
    assert C.verify_provider("hcaptcha", "sec", "good", "203.0.113.9", opener=opener) == (True, "")
    assert seen["url"] == "https://api.hcaptcha.com/siteverify" and seen["data"] == {"secret": ["sec"], "response": ["good"], "remoteip": ["203.0.113.9"]}
    assert C.verify_provider("recaptcha", "sec", "bad", opener=opener) == (False, "invalid-input-response")
    assert C.verify_provider("turnstile", "sec", "", opener=opener) == (False, "the challenge was not completed")
    assert C.verify_provider("nope", "sec", "x")[0] is False

    def down(req, timeout=None):
        raise OSError("no route")
    assert C.verify_provider("turnstile", "sec", "x", opener=down) == (False, "the provider could not be reached (OSError)")


# ── part 2: the gateway configuration ────────────────────────────────────────
def _site(rules, mode="enforce", port=9):
    return {"id": 1, "name": "t", "hostname": "t.test", "mode": mode, "tls": False, "rules": rules, "routes": [],
            "default_pool_id": 1, "cert": None,
            "pools": [{"id": 1, "name": "default", "lb_method": "round_robin",
                       "servers": [{"scheme": "http", "host": "127.0.0.1", "port": port, "is_ip": True, "weight": 1, "backup": False, "enabled": True}]}]}


def _rules(captcha=None, _extra=(), **cfg):
    rules = [{"kind": k, "name": n, "action": a, "enabled": True, "config": {}} for k, n, a in MANAGED_BASELINE] + list(_extra)
    if captcha is not False:
        rules.append({"kind": "captcha", "name": "CAPTCHA", "action": "challenge", "enabled": True,
                      "config": {"paths": ["/login", "/account/*"], "ttl_s": 1800, "bind_ip": True, "provider": "builtin", "secret": SECRET, **cfg}})
    return rules


def test_render_captcha():
    out = render({"sites": [_site(_rules())], "blocklist": [], "settings": {"node_local": True, "captcha": True}})
    f = out["files"]
    http, site = f["http.conf"], f["sites.conf"] if "sites.conf" in f else "\n".join(v for k, v in f.items() if k.endswith(".conf"))
    assert "limit_req_zone $binary_remote_addr zone=glx_cap:10m rate=30r/m;" in http
    assert "map $uri $s1_cap_path {" in http and r'"~^\\/login$" 1;' in http and r'"~^\\/account\\/" 1;' in http and "acme-challenge" in http
    assert 'map "$s1_allow:$s1_cap_path:$secure_link" $s1_cap_go {' in http and '"~^0:1:0?$" 1;' in http
    assert "secure_link $cookie_glxc_s,$cookie_glxc_e;" in site
    assert f'secure_link_md5 "$secure_link_expires$remote_addr$host {SECRET}";' in site
    assert f"location = {CAPTCHA_PATH} {{" in site and "proxy_pass http://127.0.0.1:8082;" in site and "proxy_set_header X-Glx-Site 1;" in site
    # v9.6.4: the redirect is decided in location / but made after ModSecurity (access phase)
    assert f"if ($s1_cap_go) {{ return 302" not in site and "set $s1_cap $s1_cap_go;" in site
    assert "auth_request /__s1_capq;" in site and "error_page 401 = @s1_capgo;" in site
    assert "if ($s1_cap) { return 401; }" in site and f"return 302 {CAPTCHA_PATH}?r=$request_uri;" in site
    cj = json.loads(f["captcha.json"])
    assert cj == {"sites": {"1": {"host": "t.test", "secret": SECRET, "ttl_s": 1800, "bind_ip": True, "provider": "builtin",
                                  "site_key": "", "provider_secret": "", "title": "", "text": ""}}}
    assert not any("CAPTCHA" in w for w in out["warnings"])
    # a gateway older than 9.6.3: nothing rendered, a warning that says what to do
    old = render({"sites": [_site(_rules())], "blocklist": [], "settings": {"node_local": True}})
    assert "captcha.json" not in old["files"] and "cap_go" not in "".join(old["files"].values())
    assert any("needs gateway 9.6.3" in w and "update-gateway.sh" in w for w in old["warnings"])
    # monitor mode: not asked, said so
    mon = render({"sites": [_site(_rules(), mode="monitor")], "blocklist": [], "settings": {"node_local": True, "captcha": True}})
    assert "cap_go" not in mon["files"]["http.conf"] and any("monitor mode" in w for w in mon["warnings"])
    assert json.loads(mon["files"]["captcha.json"]) == {"sites": {}}
    # no rule: the file is still written (empty) so a removed rule disappears from the gateway
    none = render({"sites": [_site(_rules(captcha=False))], "blocklist": [], "settings": {"node_local": True, "captcha": True}})
    assert json.loads(none["files"]["captcha.json"]) == {"sites": {}} and "glx_cap" not in none["files"]["http.conf"]
    # the whole site, without binding the pass to the client address
    allp = render({"sites": [_site(_rules(paths=["/*"], bind_ip=False))], "blocklist": [], "settings": {"node_local": True, "captcha": True, "captcha_port": 9911}})
    assert '"~^/" 1;' in allp["files"]["http.conf"]
    txt = "".join(allp["files"].values())
    assert f'secure_link_md5 "$secure_link_expires$host {SECRET}";' in txt and "proxy_pass http://127.0.0.1:9911;" in txt


@pytest.mark.skipif(not nginx_available(), reason="nginx with ModSecurity + CRS not installed")
def test_bundle_with_captcha_passes_nginx_t():
    out = render({"sites": [_site(_rules())], "blocklist": [], "settings": {"node_local": True, "captcha": True}})
    rc, msg = nginx_test(out["files"])
    assert rc == 0, msg


# ── part 3: real nginx + the verifier ────────────────────────────────────────
class _Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _ok(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        b = ("origin " + self.path).encode()
        self.send_response(200); self.send_header("Content-Type", "text/plain"); self.send_header("Content-Length", str(len(b)))
        self.end_headers(); self.wfile.write(b)
    do_GET = do_POST = _ok

    def log_message(self, *a):
        pass


def _free():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


@pytest.fixture(scope="module")
def gw():
    if not nginx_available():
        pytest.skip("nginx with ModSecurity + CRS not installed")
    origin = ThreadingHTTPServer(("127.0.0.1", 0), _Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    d = tempfile.mkdtemp(prefix="gw963-")
    conf, node, logs = os.path.join(d, "sentinel"), os.path.join(d, "node"), os.path.join(d, "logs")
    for x in (conf, node, logs):
        os.makedirs(x)
    answers = []
    real_new = C_GW.new_code

    def known():
        answers.append(real_new())
        return answers[-1]
    C_GW.new_code = known
    provider_calls = []

    def fake_verify(provider, secret, response, ip="", **kw):
        provider_calls.append((provider, secret, response, ip))
        if response == "down":
            return False, "the provider could not be reached (OSError)"
        return (response == "solved"), ("" if response == "solved" else "invalid-input-response")
    ver = ThreadingHTTPServer(("127.0.0.1", 0), V.make_handler(V.Config(os.path.join(conf, "captcha.json")), verify=fake_verify))
    ver.daemon_threads = True
    threading.Thread(target=ver.serve_forever, daemon=True).start()
    port, status = _free(), _free()
    st = {"port": port, "answers": answers, "logs": logs, "provider_calls": provider_calls, "proc": None}

    def fix(t):
        return t.replace("/etc/nginx/sentinel-node", node).replace("/etc/nginx/sentinel", conf).replace("/var/log/sentinel-waf", logs)

    def apply(**cfg):
        """Render with this CAPTCHA config and (re)load nginx - as a bundle sync does."""
        out = render({"sites": [_site(_rules(**cfg), port=origin.server_address[1])], "blocklist": [],
                      "settings": {"node_local": True, "listen_http": port, "captcha": True, "captcha_port": ver.server_address[1]}})
        for rel, c in out["files"].items():
            p = os.path.join(conf, rel); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(fix(c))
        if st["proc"] is None:
            open(os.path.join(node, "http.conf"), "w").write(NODE_HTTP_89)
            open(os.path.join(node, "acme.conf"), "w").write("proxy_pass http://127.0.0.1:9;\n")
            main = fix(open(GATEWAY_NGINX).read()).replace("/run/nginx.pid", os.path.join(d, "nginx.pid")).replace("user www-data;", "")
            main = main.replace("listen 80 default_server;", f"listen {_free()} default_server;").replace(
                "listen 443 ssl default_server;", f"listen {_free()} ssl default_server;").replace("127.0.0.1:8081", f"127.0.0.1:{status}")
            st["main"] = os.path.join(d, "nginx.conf"); open(st["main"], "w").write(main)
            st["proc"] = subprocess.Popen(["nginx", "-c", st["main"], "-g", "daemon off;", "-e", os.path.join(logs, "e.log")],
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            for _ in range(50):
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=0.2).close(); break
                except OSError:
                    time.sleep(0.1)
            assert st["proc"].poll() is None, st["proc"].stderr.read().decode()
        else:
            r = subprocess.run(["nginx", "-c", st["main"], "-s", "reload", "-e", os.path.join(logs, "e.log")], capture_output=True, text=True)
            assert r.returncode == 0, r.stderr
            time.sleep(0.6)
    st["apply"] = apply
    apply()
    yield st
    C_GW.new_code = real_new
    st["proc"].terminate(); st["proc"].wait(timeout=10); origin.shutdown(); ver.shutdown(); shutil.rmtree(d, ignore_errors=True)


import glx_captcha as C_GW                                           # noqa: E402  the copy the verifier uses


def _req(port, method="GET", path="/", body=None, cookies=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    h = {"Host": "t.test", "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0", **(headers or {})}
    if cookies:
        h["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    if body is not None:
        body = urllib.parse.urlencode(body)
        h["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        text = r.read().decode("utf-8", "replace")
        ck = {}
        for k, v in r.getheaders():
            if k.lower() == "set-cookie":
                name, _, rest = v.partition("=")
                ck[name] = rest.split(";")[0]
                ck["_attrs"] = v
        return r.status, text, dict((k.lower(), v) for k, v in r.getheaders()), ck
    finally:
        c.close()


def _token(html):
    return re.search(r'name="token" value="([^"]+)"', html).group(1)


def test_visitor_flow_on_real_nginx(gw):
    port = gw["port"]
    # pages outside the protected paths are served as before
    assert _req(port, path="/")[:2] == (200, "origin /")
    assert _req(port, path="/products?id=7")[0] == 200
    # a protected page without a pass: sent to the challenge, the wanted page (with its query) kept
    code, _, h, _ = _req(port, path="/login?next=/account&x=1")
    assert code == 302 and h["location"].endswith("/.glx/captcha?r=/login?next=/account&x=1")
    assert _req(port, method="POST", path="/login", body={"user": "a", "password": "b"})[0] == 302   # a script posting the form directly
    assert _req(port, path="/account/orders")[0] == 302 and _req(port, path="/accounting")[0] == 200
    # the challenge page
    code, page, h, _ = _req(port, path="/.glx/captcha?r=/login?next=/account&x=1")
    assert code == 200 and "Type the 5 characters you see" in page and h["cache-control"] == "no-store"
    assert 'name="r" value="/login?next=/account&amp;x=1"' in page and "t.test asks for a quick check" in page
    answer = gw["answers"][-1]
    assert answer not in page                                           # the answer is nowhere in the page
    tok = _token(page)
    # a wrong answer: refused, a new picture
    code, page2, _, ck = _req(port, method="POST", path="/.glx/captcha", body={"r": "/login?next=/account&x=1", "token": tok, "answer": "WRONG"})
    assert code == 403 and "not the characters" in page2 and not ck and _token(page2) != tok
    # the right answer for the NEW picture: the pass and the way back
    code, _, h, ck = _req(port, method="POST", path="/.glx/captcha",
                          body={"r": "/login?next=/account&x=1", "token": _token(page2), "answer": gw["answers"][-1].lower()})
    assert code == 303 and h["location"] == "/login?next=/account&x=1" and set(ck) >= {"glxc_s", "glxc_e"}
    assert "HttpOnly" in ck["_attrs"] and "SameSite=Lax" in ck["_attrs"] and "Max-Age=1800" in ck["_attrs"]
    cookies = {"glxc_s": ck["glxc_s"], "glxc_e": ck["glxc_e"]}
    assert _req(port, path="/login?next=/account&x=1", cookies=cookies)[:2] == (200, "origin /login?next=/account&x=1")
    assert _req(port, method="POST", path="/login", body={"user": "a"}, cookies=cookies)[0] == 200
    assert _req(port, path="/account/orders", cookies=cookies)[0] == 200
    # the same solved picture again: one picture, one pass
    code, page3, _, ck3 = _req(port, method="POST", path="/.glx/captcha", body={"r": "/login", "token": _token(page2), "answer": gw["answers"][-1]})
    assert code == 403 and "already used" in page3 and not ck3
    # a forged pass, a longer life, somebody else's signature: asked again
    assert _req(port, path="/login", cookies={"glxc_s": "AAAAAAAAAAAAAAAAAAAAAA", "glxc_e": cookies["glxc_e"]})[0] == 302
    assert _req(port, path="/login", cookies={"glxc_s": cookies["glxc_s"], "glxc_e": str(int(cookies["glxc_e"]) + 86400)})[0] == 302
    assert _req(port, path="/login", cookies={"glxc_s": cookies["glxc_s"]})[0] == 302
    # an open redirect is not possible through r
    code, page4, _, _ = _req(port, path="/.glx/captcha?r=//evil-site.com/x")
    assert code == 200 and 'name="r" value="/"' in page4
    assert _req(port, path="/.glx/captcha?r=https://evil.example/")[0] == 403           # the WAF's own rules see the URL first
    code, _, h, _ = _req(port, method="POST", path="/.glx/captcha", body={"r": "//evil-site.com/", "token": _token(page4), "answer": gw["answers"][-1]})
    assert code == 303 and h["location"] == "/"
    # an attack on a protected path is blocked by the WAF, pass or not (v9.6.4: also without a pass -
    # the WAF looks at the request first, the challenge comes after it)
    assert _req(port, path="/login?q=" + urllib.parse.quote("' OR 1=1-- -"))[0] == 403
    assert _req(port, path="/login?q=" + urllib.parse.quote("<script>alert(1)</script>"))[0] == 403
    assert _req(port, method="POST", path="/login", body={"user": "' OR 1=1-- -"})[0] == 403
    assert _req(port, path="/account/.git/config")[0] == 403
    assert _req(port, path="/login", headers={"User-Agent": "sqlmap/1.8#stable (https://sqlmap.org)"})[0] == 403
    assert _req(port, path="/login?q=" + urllib.parse.quote("' OR 1=1-- -"), cookies=cookies)[0] == 403


def test_pass_expires_on_real_nginx(gw):
    gw["apply"](ttl_s=2)
    try:
        port = gw["port"]
        _, page, _, _ = _req(port, path="/.glx/captcha?r=/login")
        code, _, _, ck = _req(port, method="POST", path="/.glx/captcha", body={"r": "/login", "token": _token(page), "answer": gw["answers"][-1]})
        assert code == 303 and "Max-Age=2" in ck["_attrs"]
        cookies = {"glxc_s": ck["glxc_s"], "glxc_e": ck["glxc_e"]}
        assert _req(port, path="/login", cookies=cookies)[0] == 200
        time.sleep(3.2)
        assert _req(port, path="/login", cookies=cookies)[0] == 302          # nginx itself sees that it expired
    finally:
        gw["apply"]()


def test_provider_mode_and_whole_site_on_real_nginx(gw):
    gw["apply"](provider="turnstile", site_key="site-key-1", provider_secret="prov-secret", paths=["/*"])
    try:
        port = gw["port"]
        assert _req(port, path="/")[0] == 302 and _req(port, path="/anything")[0] == 302       # the whole site asks
        code, page, _, _ = _req(port, path="/.glx/captcha?r=/")                                  # ... but not the challenge itself
        assert code == 200 and 'class="cf-turnstile" data-sitekey="site-key-1"' in page and "name=\"token\"" not in page
        code, page, _, ck = _req(port, method="POST", path="/.glx/captcha", body={"r": "/", "cf-turnstile-response": "nope"})
        assert code == 403 and "not completed" in page and not ck
        code, page, _, ck = _req(port, method="POST", path="/.glx/captcha", body={"r": "/", "cf-turnstile-response": "down"})
        assert code == 403 and "could not be verified right now" in page
        code, _, h, ck = _req(port, method="POST", path="/.glx/captcha", body={"r": "/", "cf-turnstile-response": "solved"})
        assert code == 303 and h["location"] == "/" and "glxc_s" in ck
        assert gw["provider_calls"][-1] == ("turnstile", "prov-secret", "solved", "127.0.0.1")
        assert _req(port, path="/", cookies={"glxc_s": ck["glxc_s"], "glxc_e": ck["glxc_e"]})[:2] == (200, "origin /")
        n = V.counters()
        assert n["solved"] >= 2 and n["failed"] >= 3 and n["shown"] >= 5 and n["errors"] >= 1
    finally:
        gw["apply"]()


def test_pass_is_bound_to_the_address_and_allow_list_is_not_asked_on_real_nginx(gw):
    port = gw["port"]
    # a pass that was given to another address (same site key, still valid) is not accepted here ...
    s, e = C.pass_values(SECRET, "203.0.113.9", "t.test", 1800, True)
    assert _req(port, path="/login", cookies={"glxc_s": s, "glxc_e": e})[0] == 302
    s, e = C.pass_values(SECRET, "127.0.0.1", "t.test", 1800, True)
    assert _req(port, path="/login", cookies={"glxc_s": s, "glxc_e": e})[0] == 200
    # ... and a pass of another site (another host) is not accepted either
    s, e = C.pass_values(SECRET, "127.0.0.1", "other.test", 1800, True)
    assert _req(port, path="/login", cookies={"glxc_s": s, "glxc_e": e})[0] == 302
    # with "ask again when the address changes" off, the address is not part of the pass
    gw["apply"](bind_ip=False)
    try:
        s, e = C.pass_values(SECRET, "203.0.113.9", "t.test", 1800, False)
        assert _req(port, path="/login", cookies={"glxc_s": s, "glxc_e": e})[0] == 200
    finally:
        gw["apply"]()
    # a client on the site's allow list is never asked
    gw["apply"](_extra=[{"kind": "ip_acl", "name": "IP allow / deny", "action": "block", "enabled": True, "config": {"allow": ["127.0.0.1"], "deny": []}}])
    try:
        assert _req(port, path="/login")[:2] == (200, "origin /login")
    finally:
        gw["apply"]()
    assert _req(port, path="/login")[0] == 302


def test_challenge_page_is_rate_limited_on_real_nginx(gw):
    codes = [_req(gw["port"], path="/.glx/captcha?r=/login")[0] for _ in range(40)]
    assert codes[0] == 200 and 429 in codes and codes.count(200) <= 25           # 30 a minute, burst 20


# ── part 4: the rule through the API and into the bundle ─────────────────────
@pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_captcha_rule_api_and_bundle():
    import asyncio
    import uuid
    import httpx

    async def go():
        from main import app
        from auth.jwt_auth import create_access_token
        from db.db import create_db_and_tables, get_async_session
        from models.waf_model import WafSites, WafRules
        from api.v1.waf_api import baseline_rules
        from api.v1.waf_gateway_api import build_bundle, captcha_site_secret
        from sqlalchemy import delete, select
        await create_db_and_tables()
        tag = uuid.uuid4().hex[:6]
        H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': f'it-{tag}@bank.in', 'role': 'super_admin'})}"}
        async with get_async_session() as db:
            s = WafSites(name=f"cap-{tag}", hostname=f"cap-{tag}.example", mode="enforce", upstream="http://127.0.0.1:9")
            db.add(s); await db.flush()
            for r in baseline_rules(s.id):
                if r.kind != "captcha":                       # a site created before 9.6.3
                    db.add(r)
            await db.commit()
            sid = s.id
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            # the rule appears (off) on an existing site
            tr = (await c.get(f"/waf/sites/{sid}/rules", headers=H)).json()["data"]["rules"]["traffic"]
            cap = next(x for x in tr if x["kind"] == "captcha")
            assert cap["enabled"] is False and cap["action"] == "challenge" and cap["config"]["paths"] == ["/login"]
            assert cap["config"]["has_provider_secret"] is False and cap["config"]["provider"] == "builtin"
            rid = cap["id"]
            # validation
            bad = await c.patch(f"/waf/rules/{rid}", json={"config": {"paths": [], "ttl_minutes": 0, "provider": "magic"}}, headers=H)
            assert bad.status_code == 400 and "at least one path" in bad.text and "1 to 1440" in bad.text and "provider must be" in bad.text
            bad = await c.patch(f"/waf/rules/{rid}", json={"config": {"paths": ["/login"], "provider": "turnstile"}}, headers=H)
            assert bad.status_code == 400 and "site key" in bad.text and "secret key" in bad.text
            # switch it on for two paths (given as text), built-in picture
            r = await c.patch(f"/waf/rules/{rid}", json={"enabled": True, "config": {"paths": "/login\n/account/*", "ttl_minutes": 45, "bind_ip": False}}, headers=H)
            assert r.status_code == 200 and r.json()["data"]["config"]["paths"] == ["/login", "/account/*"], r.text
            async with get_async_session() as db:
                new = await build_bundle(db, None, False, node_local=True, site_ids=[sid], captcha=True)
                old = await build_bundle(db, None, False, node_local=True, site_ids=[sid], captcha=False)
            cj = json.loads(new["files"]["captcha.json"])["sites"][str(sid)]
            assert cj["ttl_s"] == 2700 and cj["bind_ip"] is False and cj["provider"] == "builtin" and cj["secret"] == captcha_site_secret(sid)
            assert len(cj["secret"]) == 40 and captcha_site_secret(sid) != captcha_site_secret(sid + 1)
            assert f"$s{sid}_cap_go" in new["files"]["http.conf"]
            assert "captcha.json" not in old["files"] and any("needs gateway 9.6.3" in w for w in old["warnings"])
            # a provider: the secret is stored encrypted, never returned, kept on the next change, and reaches the gateway
            r = await c.patch(f"/waf/rules/{rid}", json={"config": {"paths": ["/*"], "ttl_minutes": 30, "provider": "turnstile",
                                                                 "site_key": "0x4AAA", "provider_secret": "prov-secret-9"}}, headers=H)
            cfg = r.json()["data"]["config"]
            assert r.status_code == 200 and cfg["has_provider_secret"] is True and "prov-secret-9" not in r.text and "provider_secret_enc" not in cfg
            async with get_async_session() as db:
                row = (await db.execute(select(WafRules).where(WafRules.id == rid))).scalars().first()
                assert row.config["provider_secret_enc"] and "prov-secret-9" not in json.dumps(row.config)
            r = await c.patch(f"/waf/rules/{rid}", json={"config": {"paths": ["/*"], "ttl_minutes": 30, "provider": "turnstile", "site_key": "0x4BBB"}}, headers=H)
            assert r.status_code == 200 and r.json()["data"]["config"]["has_provider_secret"] is True
            tr = (await c.get(f"/waf/sites/{sid}/rules", headers=H)).json()["data"]["rules"]["traffic"]
            assert "prov-secret-9" not in json.dumps(tr) and "provider_secret_enc" not in json.dumps(tr)
            async with get_async_session() as db:
                new = await build_bundle(db, None, False, node_local=True, site_ids=[sid], captcha=True)
            cj = json.loads(new["files"]["captcha.json"])["sites"][str(sid)]
            assert cj["provider"] == "turnstile" and cj["site_key"] == "0x4BBB" and cj["provider_secret"] == "prov-secret-9"
            # a gateway that is too old for it is named on the site's banner; an updated one is not
            from models.waf_model import WafGateways
            async with get_async_session() as db:
                db.add(WafGateways(name=f"gw-old-{tag}", token_sha256=uuid.uuid4().hex * 2, agent_version="9.5.0", status="online"))
                db.add(WafGateways(name=f"gw-new-{tag}", token_sha256=uuid.uuid4().hex * 2, agent_version="9.6.3", status="online"))
                await db.commit()
            cw = (await c.get("/waf/config-warnings", headers=H)).json()["data"]["sites"]
            mine = " | ".join(next(x for x in cw if x["site_id"] == sid)["warnings"])
            assert f"the CAPTCHA is not asked on gateway gw-old-{tag} (it runs 9.5.0; 9.6.3 is needed)" in mine and f"gw-new-{tag}" not in mine
            # a second CAPTCHA rule is refused; switched off, it leaves the bundle
            dup = await c.post(f"/waf/sites/{sid}/rules", json={"kind": "captcha", "name": "again", "config": {"paths": ["/x"]}}, headers=H)
            assert dup.status_code == 409
            await c.patch(f"/waf/rules/{rid}", json={"enabled": False}, headers=H)
            async with get_async_session() as db:
                off = await build_bundle(db, None, False, node_local=True, site_ids=[sid], captcha=True)
            assert json.loads(off["files"]["captcha.json"]) == {"sites": {}}
        finally:
            await c.aclose()
            async with get_async_session() as db:
                await db.execute(delete(WafRules).where(WafRules.site_id == sid))
                await db.execute(delete(WafSites).where(WafSites.id == sid))
                from models.waf_model import WafGateways as _G
                await db.execute(delete(_G).where(_G.name.in_([f"gw-old-{tag}", f"gw-new-{tag}"])))
                await db.commit()

    asyncio.run(go())


# ── the gateway agent: starts the verifier, keeps the secrets file private, reports counts ──
def test_gateway_agent_runs_the_verifier(tmp_path, monkeypatch):
    import importlib
    import urllib.request
    gw = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "gateway")
    monkeypatch.syspath_prepend(gw)
    for k, d in (("CONF_DIR", "sentinel"), ("STATE_DIR", "state"), ("LOG_DIR", "logs"), ("NODE_DIR", "node")):
        monkeypatch.setenv(k, str(tmp_path / d))
    monkeypatch.setenv("GUARDLYNX_URL", "https://gl.bank.local:8000/console")
    for m in ("agent", "glx_captcha_server"):
        sys.modules.pop(m, None)
    a = importlib.import_module("agent")
    a.LOGBUF.clear()
    assert a.AGENT_VERSION == "9.14.0" and a.captcha_server is not None
    monkeypatch.setattr(a.captcha_server, "PORT", 0)
    monkeypatch.setattr(a, "nginx", lambda *x: (0, ""))
    monkeypatch.setattr(a, "nginx_running", lambda: True)

    # a bundle with captcha.json: written 0600 (it holds the signing secrets)
    conf = {"sites": {"7": {"host": "shop.bank.in", "secret": "s" * 40, "ttl_s": 600, "bind_ip": True, "provider": "builtin"}}}
    res, err = a.apply_bundle({"version": "v1", "files": {"http.conf": "", "sites/7.conf": "", "captcha.json": json.dumps(conf)}})
    assert (res, err) == ("applied", "")
    f = os.path.join(a.CONF, "captcha.json")
    assert os.stat(f).st_mode & 0o777 == 0o600

    a.start_captcha()
    port = a.STATE["captcha_port"]
    req = urllib.request.Request(f"http://127.0.0.1:{port}/.glx/captcha?r=/login", headers={"X-Glx-Site": "7", "Host": "shop.bank.in", "X-Real-IP": "1.2.3.4"})
    with urllib.request.urlopen(req, timeout=5) as r:
        page = r.read().decode()
    assert r.status == 200 and 'name="token"' in page and 'value="/login"' in page

    # while the agent swaps the folder the file is missing for a moment: the challenge still works
    os.remove(f)
    with urllib.request.urlopen(req, timeout=5) as r:
        assert r.status == 200

    # the counts go to WAF -> Logs (kind "captcha"), once per change
    a._CAPTCHA_SEEN.update(at=0.0, n={})
    a.captcha_report()
    logs = [e for e in a.LOGBUF if e["kind"] == "captcha"]
    assert len(logs) == 1 and logs[0]["message"] == "CAPTCHA: 2 shown, 0 solved, 0 failed" and logs[0]["level"] == "info"
    a._CAPTCHA_SEEN["at"] = 0.0
    a.captcha_report()
    assert len([e for e in a.LOGBUF if e["kind"] == "captcha"]) == 1
