"""v9.14.0 - time spent in the browser (APM -> Browser) and requests by country (APM -> Geography).

  * the page script and the beacon: numbers checked, browser family from the User-Agent
  * a REAL nginx with the rendered gateway configuration: the script tag is added to an HTML page (also when
    the application would have sent it compressed), /__radis/rum.js is the script, /__radis/rum answers 204 and
    the access log line becomes the record the gateway forwards
  * the console: gateway timings carry browser timings; the snippet path without sign-in; the summary and
    drill-down; the switch per WAF site; by country with network breaks

    cd src && WAF_IT_DB=1 python -m pytest tests/test_rum9140.py -q
"""
import asyncio
import gzip
import http.client
import http.server
import importlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)
sys.path.insert(0, os.path.join(SRC, "tests"))
DB = os.getenv("WAF_IT_DB") == "1"

from apm import geomap as GM  # noqa: E402
from apm import rum as RUM  # noqa: E402
from nginx_harness import GATEWAY_NGINX, NODE_HTTP_89, nginx_available  # noqa: E402
from waf_engine.gateway_render import render  # noqa: E402

QS = "v=1&p=/shop/cart&rd=0&dns=3&tcp=40&tls=25&req=310&res=22&dom=480&load=900&ttfb=380&t=1790&fcp=620&lcp=1100"
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"


def test_the_beacon_is_checked_and_the_browser_named():
    d = RUM.parse(QS)
    assert d == {"redirect_ms": 0.0, "dns_ms": 3.0, "connect_ms": 40.0, "tls_ms": 25.0, "wait_ms": 310.0, "download_ms": 22.0, "dom_ms": 480.0,
                 "load_ms": 900.0, "ttfb_ms": 380.0, "fcp_ms": 620.0, "lcp_ms": 1100.0, "total_ms": 1790.0, "path": "/shop/cart"}
    assert RUM.parse("v=1&t=900")["dns_ms"] is None and RUM.parse("v=1&t=900")["path"] == "/"
    for bad in (None, "", "v=2&t=5", "v=1", "v=1&t=0", "v=1&t=-5", "v=1&t=abc", "v=1&t=5&dns=9999999", "v=1&t=5&" + "x=1&" * 40, "v=1&t=5&p=" + "a" * 3000):
        assert RUM.parse(bad) is None, bad
    assert RUM.parse("v=1&t=5&p=<script>")["path"] == "/" and RUM.parse("v=1&t=5&p=/a b")["path"] == "/"
    for ua, want in ((CHROME, ("Chrome", "desktop")), (CHROME + " Edg/130.0", ("Edge", "desktop")), (CHROME + " OPR/114.0", ("Opera", "desktop")),
                     ("Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0", ("Firefox", "desktop")),
                     ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1", ("Safari", "mobile")),
                     ("Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36", ("Chrome", "mobile")),
                     ("Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko", ("Internet Explorer", "desktop")), ("curl/8.5", ("Other", "desktop")), (None, ("Other", "desktop"))):
        assert RUM.browser_of(ua) == want, ua
    r = RUM.row("gateway", "Shop.Example.IN", 5, QS, "203.0.113.9", CHROME, "in")
    assert r["site"] == "shop.example.in" and r["country"] == "IN" and r["browser"] == "Chrome" and r["source"] == "gateway" and r["total_ms"] == 1790.0
    assert RUM.row("gateway", "x", 1, "v=1&t=abc", "1.2.3.4", CHROME) is None
    js = RUM.script(RUM.RUM_PATH)
    assert js.startswith("(function(){try{") and "getEntriesByType('navigation')" in js and "var u='/__radis/rum'" in js and "cookie" not in js
    assert "location.pathname" in js and "location.search" not in js and "location.href" not in js      # the path only: no query values leave the page
    assert "';alert(1);'" not in RUM.script("/x';alert(1);'") and len(RUM.new_key()) == 35 and RUM.new_key() != RUM.new_key()
    assert [GM.band(v) for v in (None, 200, 1000, 2999, 3000)] == ["none", "fast", "slow", "slow", "very_slow"]


def test_gateway_reads_a_beacon_from_its_access_log(tmp_path, monkeypatch):
    sys.path.insert(0, os.path.join(os.path.dirname(SRC), "gateway"))
    for k, v in (("CONF_DIR", "sentinel"), ("STATE_DIR", "state"), ("LOG_DIR", "logs"), ("NODE_DIR", "node")):
        monkeypatch.setenv(k, str(tmp_path / v))
    monkeypatch.setenv("GUARDLYNX_URL", "http://10.0.0.20:8000")
    sys.modules.pop("agent", None)
    a = importlib.import_module("agent")
    line = {"ts": "2026-11-20T10:00:00+00:00", "site_id": "5", "host": "shop.example.in", "client_ip": "203.0.113.9", "country": "IN", "ua": CHROME,
            "uri": f"/__radis/rum?{QS}", "status": 204}
    rec = a.rum_beacon(line)
    assert rec == {"ts": line["ts"], "site_id": 5, "host": "shop.example.in", "client_ip": "203.0.113.9", "country": "IN", "ua": CHROME, "rum": QS}
    assert RUM.row("gateway", rec["host"], rec["site_id"], rec["rum"], rec["client_ip"], rec["ua"], rec["country"])["wait_ms"] == 310.0
    for other in ({**line, "uri": "/__radis/rum.js"}, {**line, "uri": "/__radis/rum"}, {**line, "status": 403}, {**line, "uri": "/__radis/rumx?v=1"}):
        assert a.rum_beacon(other) is None
    sys.modules.pop("agent", None)


def _site(rum, port):
    return {"id": 1, "name": "t", "hostname": "t.test", "mode": "monitor", "tls": False, "rules": [], "routes": [], "default_pool_id": 1, "cert": None, "rum": rum,
            "pools": [{"id": 1, "name": "default", "lb_method": "round_robin",
                       "servers": [{"scheme": "http", "host": "127.0.0.1", "port": port, "is_ip": True, "weight": 1, "backup": False, "enabled": True}]}]}


def test_the_script_is_only_rendered_for_a_site_that_has_it_on():
    off = render({"sites": [_site(False, 9)], "blocklist": [], "settings": {"node_local": True}})["files"]
    on = render({"sites": [_site(True, 9)], "blocklist": [], "settings": {"node_local": True}})["files"]
    assert "__radis" not in json.dumps(off) and "sub_filter" not in json.dumps(off)
    conf = "\n".join(v for k, v in on.items() if k.endswith(".conf"))
    assert "location = /__radis/rum.js {" in conf and "location = /__radis/rum {" in conf and "return 204;" in conf
    assert """sub_filter '</head>' '<script async src="/__radis/rum.js"></script></head>';""" in conf and 'proxy_set_header Accept-Encoding "";' in conf


def _port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
    return p


@pytest.mark.skipif(not nginx_available(), reason="nginx with ModSecurity + CRS not installed")
def test_real_nginx_adds_the_script_answers_the_beacon_and_logs_it():
    PAGE = b"<html><head><title>Shop</title></head><body>" + b"<p>cart</p>" * 300 + b"</body></html>"
    seen = []

    class Origin(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get("Accept-Encoding")))
            if self.path.endswith(".json"):
                body, ct = b'{"a": "</head>"}', "application/json"
            else:
                body, ct = PAGE, "text/html"
            if "gzip" in (self.headers.get("Accept-Encoding") or ""):      # an application that compresses when asked
                body = gzip.compress(body)
                self.send_response(200); self.send_header("Content-Encoding", "gzip")
            else:
                self.send_response(200)
            self.send_header("Content-Type", ct); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

        def log_message(self, *a):
            pass
    origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    port = _port()
    d = tempfile.mkdtemp(prefix="gwrum-")
    conf, node, logs = os.path.join(d, "sentinel"), os.path.join(d, "node"), os.path.join(d, "logs")
    for x in (conf, node, logs):
        os.makedirs(x)
    out = render({"sites": [_site(True, origin.server_address[1])], "blocklist": [], "settings": {"node_local": True, "listen_http": port}})

    def fix(t):
        return t.replace("/etc/nginx/sentinel-node", node).replace("/etc/nginx/sentinel", conf).replace("/var/log/sentinel-waf", logs)
    for rel, content in out["files"].items():
        p = os.path.join(conf, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w").write(fix(content))
    open(os.path.join(node, "http.conf"), "w").write(NODE_HTTP_89)
    open(os.path.join(node, "acme.conf"), "w").write("proxy_pass http://127.0.0.1:9;\n")
    main = fix(open(GATEWAY_NGINX).read()).replace("/run/nginx.pid", os.path.join(d, "nginx.pid")).replace("user www-data;", "")
    main = main.replace("listen 80 default_server;", f"listen {_port()} default_server;").replace(
        "listen 443 ssl default_server;", f"listen {_port()} ssl default_server;").replace("127.0.0.1:8081", f"127.0.0.1:{_port()}")
    mp = os.path.join(d, "nginx.conf")
    open(mp, "w").write(main)
    proc = subprocess.Popen(["nginx", "-c", mp, "-g", "daemon off;", "-e", os.path.join(logs, "e.log")], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for _ in range(60):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close(); break
            except OSError:
                time.sleep(0.1)
        assert proc.poll() is None, proc.stderr.read().decode()

        def get(path, headers=None):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("GET", path, headers={"Host": "t.test", "User-Agent": CHROME, **(headers or {})})
            r = c.getresponse()
            body = r.read()
            h = {k.lower(): v for k, v in r.getheaders()}
            c.close()
            return r.status, h, body
        # the page: script tag added once, right before </head>; the application was asked for an uncompressed page
        st, h, body = get("/shop/cart")
        assert st == 200 and body.count(b'<script async src="/__radis/rum.js"></script></head>') == 1 and b"<p>cart</p>" in body
        assert seen[-1] == ("/shop/cart", None) or not seen[-1][1]
        # a browser that accepts gzip gets it compressed by the gateway, with the tag inside
        st, h, body = get("/shop/cart", {"Accept-Encoding": "gzip"})
        assert st == 200 and h.get("content-encoding") == "gzip" and b"/__radis/rum.js" in gzip.decompress(body)
        # something that is not HTML is left alone
        st, h, body = get("/data.json")
        assert st == 200 and body == b'{"a": "</head>"}'
        # the script and the beacon are answered by the gateway itself, never by the application
        n = len(seen)
        st, h, body = get("/__radis/rum.js")
        assert st == 200 and h["content-type"].startswith("application/javascript") and body.decode() == RUM.script(RUM.RUM_PATH)
        st, h, body = get(f"/__radis/rum?{QS}")
        assert st == 204 and body == b"" and len(seen) == n
        # the access log holds the beacon with its numbers; the gateway turns it into the record it forwards
        time.sleep(0.4)
        lines = [json.loads(x) for x in open(os.path.join(logs, "access.json")) if x.strip()]
        beacon = next(x for x in lines if str(x.get("uri", "")).startswith("/__radis/rum?"))
        assert beacon["uri"] == f"/__radis/rum?{QS}" and int(beacon["status"]) == 204 and str(beacon.get("site_id")) == "1"
        sys.path.insert(0, os.path.join(os.path.dirname(SRC), "gateway"))
        os.environ.update(CONF_DIR=conf, NODE_DIR=node, LOG_DIR=logs, STATE_DIR=os.path.join(d, "state"), GUARDLYNX_URL="http://127.0.0.1:1")
        sys.modules.pop("agent", None)
        agent = importlib.import_module("agent")
        rec = agent.rum_beacon(beacon)
        row = RUM.row("gateway", rec["host"], rec["site_id"], rec["rum"], rec["client_ip"], rec["ua"], rec["country"])
        assert row["site"] == "t.test" and row["path"] == "/shop/cart" and row["total_ms"] == 1790.0 and row["browser"] == "Chrome"
        assert agent.rum_beacon(next(x for x in lines if x.get("uri") == "/__radis/rum.js")) is None
        sys.modules.pop("agent", None)
    finally:
        proc.terminate(); proc.wait(timeout=10)
        origin.shutdown()
        shutil.rmtree(d, ignore_errors=True)


def _tok(role="super_admin"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": f"{role}@v9140.test", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_console_stores_shows_and_drills_browser_timings_and_countries():
    tag = uuid.uuid4().hex[:6]
    host, app_host = f"shop-{tag}.example.in", f"erp-{tag}.example.in"
    now = datetime.now(timezone.utc)

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete, select
        from api.v1 import apm_browser_api as BA
        from models.apm_model import ApmGatewayRequests as G
        from models.rum_model import ApmRumEvents as U, ApmRumSites
        from models.waf_model import WafGateways as W, WafSites
        await create_db_and_tables()
        token = "gw" + uuid.uuid4().hex
        import hashlib
        async with get_async_session() as db:
            s = WafSites(name="shop", hostname=host, upstream="10.0.0.5:80")
            g = W(name=f"gw-{tag}", token_sha256=hashlib.sha256(token.encode()).hexdigest(), status="online", last_seen=now, agent_version="9.14.0")
            db.add_all([s, g])
            await db.commit()
            sid, gid = s.id, g.id
            # requests by country at the gateway: IN fast, AE slow with many network breaks, US very slow
            rows = []
            for i in range(40):
                rows.append(G(timestamp=now - timedelta(minutes=5), gateway_id=gid, gateway_name=g.name, site_id=sid, host=host, client_ip=f"203.0.113.{i % 9}",
                              country="IN", method="GET", path="/", status=200, rt_ms=180.0, waf_verdict="pass"))
            for i in range(30):
                rows.append(G(timestamp=now - timedelta(minutes=5), gateway_id=gid, gateway_name=g.name, site_id=sid, host=host, client_ip=f"198.51.100.{i % 5}",
                              country="AE", method="GET", path="/", status=499 if i < 9 else 200, rt_ms=1500.0, waf_verdict="pass"))
            for i in range(25):
                rows.append(G(timestamp=now - timedelta(minutes=5), gateway_id=gid, gateway_name=g.name, site_id=sid, host=host, client_ip="192.0.2.7",
                              country="US", method="GET", path="/", status=200, rt_ms=4200.0, waf_verdict="pass"))
            db.add_all(rows)
            await db.commit()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        A_, V = _tok(), _tok("viewer")
        try:
            # ---- the switch per WAF site, and what the gateways are given
            assert (await c.put(f"/apm/browser/waf-sites/{sid}", headers=V, json={"enabled": True})).status_code == 403
            assert (await c.put("/apm/browser/waf-sites/999999999", headers=A_, json={"enabled": True})).status_code == 404
            r = await c.put(f"/apm/browser/waf-sites/{sid}", headers=A_, json={"enabled": True})
            assert r.status_code == 200 and "next sync" in r.json()["message"]
            setup = (await c.get("/apm/browser/setup", headers=A_)).json()["data"]
            mine = next(x for x in setup["waf_sites"] if x["id"] == sid)
            assert mine["enabled"] is True and mine["loads_24h"] == 0 and "No cookies" in setup["what_is_sent"]
            from api.v1.waf_gateway_api import build_bundle
            async with get_async_session() as db:
                b = await build_bundle(db, None, False)
                files = b["files"] if isinstance(b, dict) and "files" in b else b[0]["files"] if isinstance(b, (list, tuple)) else {}
                assert any("/__radis/rum.js" in v for v in files.values() if isinstance(v, str))

            # ---- timings arrive from the gateway, mixed with ordinary request timings
            batch = [{"ts": now.isoformat(), "site_id": sid, "host": host, "client_ip": "203.0.113.9", "country": "IN", "ua": CHROME, "rum": QS},
                     {"ts": now.isoformat(), "site_id": sid, "host": host, "client_ip": "203.0.113.9", "country": "IN", "ua": CHROME + " Edg/130.0",
                      "rum": "v=1&p=/shop/cart&dns=2&tcp=30&req=2400&res=40&dom=300&load=200&ttfb=2440&t=2980"},
                     {"ts": now.isoformat(), "site_id": sid, "host": host, "client_ip": "198.51.100.3", "country": "AE", "ua": CHROME,
                      "rum": "v=1&p=/&dns=120&tcp=600&req=500&res=30&dom=200&load=100&t=1560"},
                     {"ts": now.isoformat(), "site_id": sid, "host": host, "client_ip": "198.51.100.3", "country": "AE", "ua": CHROME, "rum": "v=1&t=notanumber"},
                     {"ts": now.isoformat(), "request_id": f"r{tag}", "site_id": sid, "host": host, "client_ip": "203.0.113.9", "country": "IN", "method": "GET",
                      "uri": "/shop/cart", "status": 200, "rt": "0.120"}]
            r = await c.post("/waf-gateway/timings", headers={"X-Gateway-Token": token}, json=batch)
            assert r.status_code == 200 and r.json() == {"received": 4, "stored": 4}, r.text     # 3 browser timings + 1 request; the bad beacon is dropped
            async with get_async_session() as db:
                assert len((await db.execute(select(U).where(U.site == host))).scalars().all()) == 3
                assert not (await db.execute(select(G).where(G.host == host, G.path.like("/__radis%")))).scalars().all()

            # ---- the snippet path, without sign-in
            assert (await c.post("/apm/browser/sites", headers=V, json={"name": app_host})).status_code == 403
            assert (await c.post("/apm/browser/sites", headers=A_, json={"name": "not a host"})).status_code == 400
            made = (await c.post("/apm/browser/sites", headers=A_, json={"name": app_host.upper()})).json()["data"]
            assert made["name"] == app_host and made["snippet"].startswith('<script async src="http') and "/api/v1/apm-rum/rum.js?k=rk_" in made["snippet"]
            assert (await c.post("/apm/browser/sites", headers=A_, json={"name": app_host})).status_code == 400
            key = made["snippet"].split("k=")[1].split('"')[0]
            js = await c.get("/apm-rum/rum.js", params={"k": key})                                  # no Authorization header
            assert js.status_code == 200 and js.headers["content-type"].startswith("application/javascript") and f"/api/v1/apm-rum/collect?k={key}" in js.text
            assert (await c.get("/apm-rum/rum.js", params={"k": "rk_unknown"})).text == "/* unknown key */"
            r = await c.get(f"/apm-rum/collect?k={key}&v=1&p=/erp/home&dns=5&tcp=20&req=900&res=50&dom=2500&load=1400&ttfb=930&t=4900", headers={"User-Agent": CHROME})
            assert r.status_code == 200 and r.headers["content-type"] == "image/gif" and r.content.startswith(b"GIF89a")
            await c.get(f"/apm-rum/collect?k={key}&v=1&t=abc")                                         # invalid numbers: answered, not stored
            await c.get("/apm-rum/collect?k=rk_unknown&v=1&t=900")                                     # unknown key: answered, not stored
            async with get_async_session() as db:
                got = (await db.execute(select(U).where(U.site == app_host))).scalars().all()
                assert len(got) == 1 and got[0].source == "snippet" and got[0].dom_ms == 2500.0 and got[0].path == "/erp/home"
            # more than 120 a minute from one address are answered but not stored
            BA._RATE.clear()
            for _ in range(BA.RATE_PER_MIN + 5):
                await c.get(f"/apm-rum/collect?k={key}&v=1&t=700")
            async with get_async_session() as db:
                assert len((await db.execute(select(U).where(U.site == app_host))).scalars().all()) == 1 + BA.RATE_PER_MIN
                await db.execute(delete(U).where(U.site == app_host, U.total_ms == 700.0))
                await db.commit()

            # ---- the summary and the drill-down
            d = (await c.get("/apm/browser", headers=A_, params={"hours": 1, "site": host})).json()["data"]
            assert d["loads"] == 3 and d["avg_ms"] == round((1790 + 2980 + 1560) / 3, 1)
            ph = {p["key"]: p for p in d["phases"]}
            assert ph["wait_ms"]["avg_ms"] == round((310 + 2400 + 500) / 3, 1) and ph["wait_ms"]["label"] == "Waiting for the server"
            assert "the server side" in d["finding"] and {b["browser"] for b in d["by_browser"]} == {"Chrome", "Edge"}
            assert {x["path"]: x["loads"] for x in d["by_path"]} == {"/shop/cart": 2, "/": 1} and {x["country"] for x in d["by_country"]} == {"IN", "AE"}
            assert d["slowest"][0]["total_ms"] == 2980.0 and d["slowest"][0]["phases"]["wait_ms"] == 2400.0 and len(d["series"]) >= 1
            edge = (await c.get("/apm/browser", headers=A_, params={"hours": 1, "site": host, "browser": "Edge"})).json()["data"]
            assert edge["loads"] == 1 and edge["by_path"][0]["server_ms"] == 2400.0
            ae = (await c.get("/apm/browser", headers=A_, params={"hours": 1, "site": host, "country": "ae", "path": "/"})).json()["data"]
            assert ae["loads"] == 1 and ae["by_browser"][0]["network_ms"] == 720.0
            erp = (await c.get("/apm/browser", headers=A_, params={"hours": 1, "site": app_host})).json()["data"]
            assert erp["loads"] == 1 and "the browser, building the page" in erp["finding"]
            none = (await c.get("/apm/browser", headers=A_, params={"hours": 1, "site": "nobody.example"})).json()["data"]
            assert none["loads"] == 0 and none["finding"] is None and none["slowest"] == []

            # ---- by country: time and network breaks
            geo = (await c.get("/apm/geo", headers=A_, params={"hours": 1, "host": host})).json()["data"]
            by = {x["country"]: x for x in geo["countries"]}
            assert by["IN"]["band"] == "fast" and by["IN"]["requests"] == 41 and by["IN"]["breaks"] == 0 and by["IN"]["page_loads"] == 2
            assert by["AE"]["breaks"] == 9 and by["AE"]["break_pct"] == 30.0 and by["AE"]["break_high"] is True and by["AE"]["band"] == "slow"
            assert by["AE"]["browser_network_ms"] == 720.0 and by["US"]["band"] == "very_slow" and by["US"]["break_high"] is False
            assert geo["breaks"] == 9 and geo["legend"]["break_statuses"] == [499, 408] and geo["empty_why"] is None
            kinds = {(f["country"], f["kind"]) for f in geo["findings"]}
            assert ("AE", "network") in kinds and ("US", "slow") in kinds and ("IN", "network") not in kinds
            assert "30.0 % of the requests from AE broke on the network" in next(f["text"] for f in geo["findings"] if f["kind"] == "network")
            empty = (await c.get("/apm/geo", headers=A_, params={"hours": 1, "host": "nobody.example"})).json()["data"]
            assert empty["requests"] == 0 and "No request passed a WAF gateway" in empty["empty_why"]

            # ---- switching off and removing
            await c.put(f"/apm/browser/waf-sites/{sid}", headers=A_, json={"enabled": False})
            setup = (await c.get("/apm/browser/setup", headers=A_)).json()["data"]
            assert next(x for x in setup["waf_sites"] if x["id"] == sid)["enabled"] is False
            app_row = next(x for x in setup["sites"] if x["name"] == app_host)
            assert app_row["loads_24h"] == 1 and (await c.delete(f"/apm/browser/sites/{app_row['id']}", headers=A_)).status_code == 200
            await c.get(f"/apm-rum/collect?k={key}&v=1&t=800")
            async with get_async_session() as db:
                assert len((await db.execute(select(U).where(U.site == app_host))).scalars().all()) == 1     # the removed key stores nothing
        finally:
            await c.aclose()
            async with get_async_session() as db:
                await db.execute(delete(U).where(U.site.in_([host, app_host])))
                await db.execute(delete(G).where(G.host == host))
                await db.execute(delete(ApmRumSites).where(ApmRumSites.name == app_host))
                await db.execute(delete(W).where(W.id == gid))
                await db.execute(delete(WafSites).where(WafSites.id == sid))
                await db.commit()
    asyncio.run(go())
