"""v9.15.0
  * a stop / start / restart is no longer refused (409) because an earlier action has not ended
  * WAF > Gateways > Update gateways: the chosen nodes, one after the other, over a REAL SSH connection to an
    SSH server inside the test; a node that fails stops the rest; stop after the node in progress
  * the root-owned update script of the setup lines, run by a REAL bash against a stand-in update-gateway.sh
  * errors in the visitors' browsers: parsed, stored (gateway and snippet), shown
  * /apm/browser/check: which step of the chain is broken
  * a REAL Chromium opens a page through a REAL nginx with the rendered gateway configuration: the page
    load's times and three kinds of error arrive as beacons in the access log. (The script is loaded
    async so it never delays a page; an error thrown before it has loaded is not seen - the errors of
    the test page happen after the load event.)

    cd src && WAF_IT_DB=1 python -m pytest tests/test_v9150.py -q
"""
import asyncio
import hashlib
import http.server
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
from urllib.parse import unquote

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
DB = os.getenv("WAF_IT_DB") == "1"

from apm import rum as RUM  # noqa: E402
from waf_engine import gateway_update as GU  # noqa: E402
from waf_engine import node_ssh as SSH  # noqa: E402
from nginx_harness import GATEWAY_NGINX, NODE_HTTP_89, nginx_available  # noqa: E402
from test_node_ops9130 import Host, acc  # noqa: E402

CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"


def _tok(role="super_admin"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": f"{role}@v9150.test", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}


# ── the update: command lines, the host's script, reading its output ─────────
def test_update_command_lines_are_fixed_and_the_setup_allows_only_the_script():
    a = acc()
    u = SSH.build("update", a)
    assert u.startswith("test -x /usr/local/sbin/radis-gateway-update ||") and "sudo -n /usr/local/sbin/radis-gateway-update" in u
    assert "setsid nohup" in u and u.endswith("echo radis-update:started") and "'[u]pdate-gateway.sh'" in u
    assert SSH.build("update", a, container="x; id") == u and SSH.build("update", acc(container="other")) == u     # nothing typed reaches it
    assert SSH.build("update_log", a) == 'tail -n 80 "$HOME/radis-gateway-update.log" 2>&1'
    assert "update" not in SSH.READ_ACTIONS and "update_log" not in SSH.READ_ACTIONS       # not reachable through the read-only endpoint
    lines = SSH.setup_lines("guardlynx", "ssh-ed25519 AAAA c")
    sudo = next(x for x in lines.splitlines() if "NOPASSWD" in x)
    assert "/usr/local/sbin/radis-gateway-update," in sudo and "update-gateway.sh" not in sudo and "ALL=(ALL)" not in lines and "bash *" not in sudo
    assert "chown root:root /usr/local/sbin/radis-gateway-update && chmod 755" in lines
    assert all(ord(ch) < 128 for ch in lines)


def test_reading_the_output_of_update_gateway():
    ok = "\x1b[32m✔\x1b[0m image built\n   ✔ healthy\nUpdated 9.13.0 → 9.14.0\nRADIS-UPDATE-EXIT=0\n"
    assert GU.exit_code(ok) == 0 and GU.exit_code("building...\n") is None and GU.exit_code("") is None
    bad = ("step 1\n\x1b[31mThe new version did not come up healthy: nginx -t failed — rolling back to 9.13.0\x1b[0m\n"
           "   ✔ back on 9.13.0\nRADIS-UPDATE-EXIT=1\n")
    assert GU.exit_code(bad) == 1 and "did not come up healthy: nginx -t failed" in GU.reason(bad) and "\x1b" not in GU.reason(bad)
    assert GU.reason("x\n   \x1b[31m✘\x1b[0m cannot reach the console (https://c:8000)\nRADIS-UPDATE-EXIT=1\n") == "cannot reach the console (https://c:8000)"
    assert "was not found" in GU.reason("the gateway folder with update-gateway.sh was not found: run ...\nRADIS-UPDATE-EXIT=2\n")
    assert GU.exit_code("RADIS-UPDATE-EXIT=1\nlater\nRADIS-UPDATE-EXIT=0\n") == 0             # the last one counts
    assert GU.reason("") == "update-gateway.sh ended without a message"


def test_the_hosts_update_script_runs_update_gateway_and_reports_its_exit_code(tmp_path):
    """The script the setup lines write to /usr/local/sbin, run by a real bash."""
    lines = SSH.setup_lines("guardlynx", "ssh-ed25519 AAAA c")
    body = lines.split("<<'RADIS_EOF'\n", 1)[1].split("\nRADIS_EOF", 1)[0]
    assert body.startswith("#!/bin/bash")
    gw = tmp_path / "gateway"
    gw.mkdir()
    env = tmp_path / "gateway.env"
    script = tmp_path / "radis-gateway-update"
    script.write_text(body.replace("/etc/sentinel-waf/gateway.env", str(env)))
    assert subprocess.run(["bash", "-n", str(script)]).returncode == 0

    def run():
        return subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=20)
    # the folder is recorded by update-gateway.sh in gateway.env
    env.write_text(f"GATEWAY_DIR={gw}\n")
    (gw / "update-gateway.sh").write_text('echo "in $(pwd)"; echo "Updated 9.13.0 to 9.14.0"; exit 0\n')
    r = run()
    assert r.returncode == 0 and f"in {gw}" in r.stdout and r.stdout.strip().endswith("RADIS-UPDATE-EXIT=0") and GU.exit_code(r.stdout) == 0
    # a failing update: the exit code is passed on
    (gw / "update-gateway.sh").write_text('echo "The new version did not come up healthy: x - rolling back to 9.13.0"; exit 1\n')
    r = run()
    assert r.returncode == 1 and GU.exit_code(r.stdout) == 1 and "rolling back" in GU.reason(r.stdout)
    # no gateway folder: said so, exit 2
    env.write_text("GATEWAY_DIR=/nonexistent/gateway\n")
    r = run()
    if r.returncode == 2:                                  # (a machine with a gateway folder in one of the usual places finds that one)
        assert "was not found" in r.stdout and GU.exit_code(r.stdout) == 2


# ── errors in the browser: the beacon ────────────────────────────────────────
def test_error_beacons_are_checked():
    qs = "v=1&e=script&m=Uncaught%20TypeError%3A%20x%20is%20undefined&s=https%3A%2F%2Fshop.example.in%2Fstatic%2Fapp.js&l=42&c=17&p=%2Fcart"
    assert RUM.is_error(qs) and not RUM.is_error("v=1&p=/&t=900") and not RUM.is_error("") and not RUM.is_error(None)
    assert RUM.parse_error(qs) == {"kind": "script", "message": "Uncaught TypeError: x is undefined", "src": "https://shop.example.in/static/app.js",
                                   "line": 42, "col": 17, "path": "/cart"}
    # the query of a file's address is never kept (it may carry a token), unprintable characters are removed
    d = RUM.parse_error("v=1&e=resource&m=img%20did%20not%20load%00%07&s=https%3A%2F%2Fx.test%2Fa.png%3Ftoken%3Dabc%23frag&l=0&c=0&p=/")
    assert d["src"] == "https://x.test/a.png" and d["message"] == "img did not load" and d["line"] is None and d["col"] is None
    assert RUM.parse_error("v=1&e=promise&m=" + "x" * 900 + "&p=/")["message"] == "x" * 300
    for bad in ("v=1&e=other&m=x", "v=2&e=script&m=x", "v=1&e=script", "v=1&e=script&m=%20", "", None, "v=1&e=script&m=x&" + "&".join(f"a{i}=1" for i in range(40)),
                "v=1&e=script&m=" + "y" * 2100):
        assert RUM.parse_error(bad) is None
    assert RUM.parse_error("v=1&e=script&m=x&p=no-slash&l=abc")["path"] == "/" and RUM.parse_error("v=1&e=script&m=x&l=abc")["line"] is None
    r = RUM.error_row("gateway", "Shop.Example.IN", 3, qs, "203.0.113.9", CHROME + " Edg/130.0", "in")
    assert r["site"] == "shop.example.in" and r["site_id"] == 3 and r["browser"] == "Edge" and r["device"] == "desktop" and r["country"] == "IN" and r["kind"] == "script"
    assert RUM.error_row("gateway", "s", 1, "v=1&p=/&t=900", None, None) is None
    js = RUM.script(RUM.RUM_PATH)
    assert "addEventListener('error'" in js and "unhandledrejection" in js and "document.cookie" not in js and "location.search" not in js and "innerHTML" not in js
    assert len(js) < 3000 and "\n" not in js and all(ord(c) < 128 for c in js)
    assert "'" not in RUM.script("/x'y<z")[:120].split("var u=")[1].split(",J=")[0].strip("'")


def test_what_a_content_security_policy_blocks():
    from api.v1.apm_browser_api import csp_blocks
    assert csp_blocks(None) is None and csp_blocks("") is None
    assert csp_blocks("default-src 'self'; img-src 'self' data:") is None and csp_blocks("frame-ancestors 'none'") is None
    assert "script-src needs 'self'" in csp_blocks("default-src 'none'; img-src 'self'")
    assert "script-src needs 'self'" in csp_blocks("script-src https://cdn.example.com 'nonce-abc'")
    assert "img-src needs 'self'" in csp_blocks("script-src 'self'; img-src https://img.example.com")
    assert csp_blocks("default-src https:") is None


# ── a real browser through a real nginx ──────────────────────────────────────
def _port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def _chromium():
    try:
        import playwright.sync_api  # noqa: F401
        return True
    except Exception:                                      # noqa: BLE001
        return False


@pytest.mark.skipif(not (nginx_available() and _chromium()), reason="needs nginx with ModSecurity and a Chromium (playwright)")
def test_a_real_browser_sends_its_times_and_its_errors_through_a_real_gateway_nginx():
    from playwright.sync_api import sync_playwright
    from test_rum9140 import _site
    from waf_engine.gateway_render import render
    PAGE = (b"<html><head><title>Shop</title></head><body><h1>Cart</h1>"
            b"<img src=\"/static/missing.png?token=secret123\" alt=\"\">"
            b"<script>window.addEventListener('load', function(){"
            b"setTimeout(function(){ notDefinedAnywhere.call(); }, 50);"
            b"setTimeout(function(){ Promise.reject(new Error('payment service said no')); }, 60);"
            b"setTimeout(function(){ notDefinedAnywhere.call(); }, 80); });</script>"
            b"</body></html>")

    class Origin(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.startswith("/static/"):
                self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers(); return
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(PAGE)))
            self.end_headers(); self.wfile.write(PAGE)

        def log_message(self, *a):
            pass
    origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    port = _port()
    d = tempfile.mkdtemp(prefix="gwrum15-")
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
        console = []
        with sync_playwright() as pw:
            b = pw.chromium.launch(args=["--host-resolver-rules=MAP t.test 127.0.0.1", "--no-proxy-server"])
            pg = b.new_page()
            pg.on("pageerror", lambda e: console.append(str(e)))
            pg.goto(f"http://t.test:{port}/shop/cart?session=abc123", wait_until="load")
            assert pg.content().count("/__radis/rum.js") == 1
            pg.wait_for_timeout(1500)
            b.close()
        assert any("notDefinedAnywhere" in x for x in console)            # the page's own errors still reach the browser's console
        time.sleep(0.4)
        lines = [json.loads(x) for x in open(os.path.join(logs, "access.json")) if x.strip()]
        beacons = [x["uri"].split("?", 1)[1] for x in lines if str(x.get("uri", "")).startswith("/__radis/rum?") and int(x["status"]) == 204]
        times = [RUM.parse(q) for q in beacons if not RUM.is_error(q)]
        errs = [RUM.parse_error(q) for q in beacons if RUM.is_error(q)]
        assert len(times) == 1 and times[0] and times[0]["path"] == "/shop/cart" and 0 < times[0]["total_ms"] < 60000, beacons
        assert times[0]["wait_ms"] is not None and times[0]["dom_ms"] is not None
        assert all(errs), beacons
        by = {}
        for e in errs:
            by.setdefault(e["kind"], []).append(e)
        # the same script error twice is reported once
        assert len(by["script"]) == 1 and "notDefinedAnywhere is not defined" in by["script"][0]["message"]
        assert by["script"][0]["src"] == f"http://t.test:{port}/shop/cart" and by["script"][0]["line"] and by["script"][0]["path"] == "/shop/cart"
        assert len(by["promise"]) == 1 and by["promise"][0]["message"] == "payment service said no"
        assert len(by["resource"]) == 1 and by["resource"][0]["message"] == "img did not load" and by["resource"][0]["src"] == f"http://t.test:{port}/static/missing.png"
        # nothing of the page's query string or of a file's query string leaves the browser
        assert not any("abc123" in unquote(q) or "secret123" in unquote(q) for q in beacons)
        # and the 9.14.0 gateway program forwards the error beacon like a timing
        import importlib
        sys.path.insert(0, os.path.join(os.path.dirname(SRC), "gateway"))
        os.environ.update(CONF_DIR=conf, NODE_DIR=node, LOG_DIR=logs, STATE_DIR=os.path.join(d, "state"), GUARDLYNX_URL="http://127.0.0.1:1")
        sys.modules.pop("agent", None)
        agent = importlib.import_module("agent")
        rec = agent.rum_beacon(next(x for x in lines if "e=script" in str(x.get("uri"))))
        row = RUM.error_row("gateway", rec["host"], rec["site_id"], rec["rum"], rec["client_ip"], rec["ua"], rec["country"])
        assert row["site"] == "t.test" and row["kind"] == "script" and row["browser"] == "Chrome"
        sys.modules.pop("agent", None)
    finally:
        proc.terminate(); proc.wait(timeout=10)
        origin.shutdown()
        shutil.rmtree(d, ignore_errors=True)


# ── the console ──────────────────────────────────────────────────────────────
class UpdHost(Host):
    """The SSH stand-in of a gateway host, with the update script. `mode`: ok | fail | no-wrapper | not-allowed | busy."""

    def __init__(self, mode="ok", polls=2, on_done=None):
        super().__init__()
        self.mode, self.polls, self.on_done, self.n, self.started = mode, polls, on_done, 0, 0

    def answer(self, cmd):
        if cmd == SSH.build("update", acc()):
            self.commands.append(cmd)
            word = {"no-wrapper": "no-wrapper", "not-allowed": "not-allowed", "busy": "already-running"}.get(self.mode)
            if word:
                return f"radis-update:{word}\n", "", 3
            self.started += 1
            self.n = 0
            return "radis-update:started\n", "", 0
        if cmd == SSH.build("update_log", acc()):
            self.commands.append(cmd)
            self.n += 1
            if self.n < self.polls:
                return "== 1. download ==\n   \x1b[32m✔\x1b[0m package 9.99.0\n== 2. build the image == GATEWAY_TOKEN=glx_gw_SECRETSECRET\n", "", 0
            if self.mode == "fail":
                return ("== 3. switch ==\n\x1b[31mThe new version did not come up healthy: nginx -t failed — rolling back to 9.13.0\x1b[0m\n"
                        "   ✔ back on 9.13.0\nRADIS-UPDATE-EXIT=1\n"), "", 0
            if self.on_done and self.n == self.polls:
                self.on_done()
            return "== 3. switch ==\n   ✔ healthy\nUpdated 9.13.0 → 9.99.0\nRADIS-UPDATE-EXIT=0\n", "", 0
        return super().answer(cmd)


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_gateways_are_updated_one_after_the_other_and_a_failure_stops_the_rest(monkeypatch):
    import httpx
    from api.v1 import waf_gateway_api as GA
    tag = uuid.uuid4().hex[:6]
    now = datetime.now(timezone.utc)
    monkeypatch.setattr(GA, "package_version", lambda: "9.99.0")
    real_start = GU.start
    monkeypatch.setattr(GU, "start", lambda job_id: real_start(job_id, poll_s=0.05, script_max=20, report_max=1.0))

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete, select
        from models.audit_log_model import AuditLogs
        from models.waf_gateway_model import WafGatewayGroups as G, WafGatewayLogs
        from models.waf_model import WafGateways as W
        from models.waf_ops_model import WafGatewayUpdateJobs as J, WafNodeAccess
        await create_db_and_tables()
        A, V = _tok(), _tok("viewer")
        async with get_async_session() as db:
            grp, solo = G(name=f"upd-{tag}", mode="active_active"), G(name=f"usolo-{tag}", mode="active_active")
            db.add_all([grp, solo])
            await db.commit()

            def gw(name, g, version="9.13.0", **kw):
                return W(name=f"{name}-{tag}", token_sha256=uuid.uuid4().hex + uuid.uuid4().hex, status="online", group_id=g, agent_version=version,
                         last_seen=now + timedelta(minutes=30), node={}, **kw)
            rows = dict(a=gw("a", grp.id), b=gw("b", grp.id), c=gw("c", grp.id), new=gw("new", grp.id, version="9.99.0"), nossh=gw("nossh", grp.id),
                        only=gw("only", solo.id), parked=gw("parked", grp.id, standby=True))
            db.add_all(rows.values())
            await db.commit()
            ids = {k: g.id for k, g in rows.items()}
            names = {k: g.name for k, g in rows.items()}
            await db.execute(delete(J))                    # a job left by an earlier run would be "the last job"
            await db.commit()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        hosts = {}

        def bump(k, version="9.99.0"):
            async def do():
                async with get_async_session() as db:
                    g = await db.get(W, ids[k]); g.agent_version = version
                    await db.commit()
            return lambda: asyncio.get_event_loop().create_task(do())

        async def wait():
            for _ in range(400):
                d = (await c.get("/waf/admin/gateway-updates", headers=A)).json()["data"]
                if not d["running"]:
                    return d
                await asyncio.sleep(0.05)
            raise AssertionError("the job did not end")
        try:
            assert (await c.get("/waf/admin/gateway-updates", headers=V)).status_code == 403
            assert (await c.post("/waf/admin/gateway-updates", headers=V, json={"node_ids": [ids["a"]], "acknowledged": True})).status_code == 403
            idn = (await c.post("/waf/admin/ssh-identity", headers=A, json={})).json()["data"]["identity"]
            for k, mode in (("a", "ok"), ("b", "ok"), ("c", "ok"), ("new", "ok"), ("only", "ok")):
                hosts[k] = await UpdHost(mode, on_done=bump(k)).start(idn["public_key"])
                r = await c.put(f"/waf/admin/nodes/{ids[k]}/access", headers=A, json={"host": "127.0.0.1", "port": hosts[k].port, "username": "guardlynx"})
                assert r.status_code == 200, r.text
                assert (await c.post(f"/waf/admin/nodes/{ids[k]}/access/test", headers=A)).json()["data"]["ok"] is True
            # the setup lines the page shows now prepare the update button
            ac = (await c.get(f"/waf/admin/nodes/{ids['a']}/access", headers=A)).json()["data"]
            assert "/usr/local/sbin/radis-gateway-update" in ac["setup"]

            # ---- what the button is told
            d = (await c.get("/waf/admin/gateway-updates", headers=A)).json()["data"]
            by = {n["id"]: n for n in d["nodes"]}
            assert d["latest_version"] == "9.99.0" and d["running"] is False and d["job"] is None
            assert by[ids["a"]]["can_update"] and by[ids["a"]]["needs_update"] and by[ids["a"]]["last_healthy"] is False and by[ids["a"]]["group"] == f"upd-{tag}"
            assert not by[ids["new"]]["can_update"] and by[ids["new"]]["why_not"] == "already on 9.99.0"
            assert not by[ids["nossh"]]["can_update"] and "SSH access to its host is not set up" in by[ids["nossh"]]["why_not"] and by[ids["nossh"]]["needs_update"]
            assert not by[ids["parked"]]["can_update"] and "standby" in by[ids["parked"]]["why_not"]
            assert by[ids["only"]]["can_update"] and by[ids["only"]]["last_healthy"] is True

            # ---- refusals: nothing is started
            r = await c.post("/waf/admin/gateway-updates", headers=A, json={"node_ids": [ids["a"]]})
            assert r.status_code == 400 and "acknowledged" in r.text
            r = await c.post("/waf/admin/gateway-updates", headers=A, json={"node_ids": [ids["a"], ids["nossh"], 999999999], "acknowledged": True})
            assert r.status_code == 400 and "SSH access" in r.text and "node 999999999: not found" in r.text
            r = await c.post("/waf/admin/gateway-updates", headers=A, json={"node_ids": [ids["only"]], "acknowledged": True})
            assert r.status_code == 400 and "only healthy node of its group" in r.text
            assert (await c.post("/waf/admin/gateway-updates", headers=A, json={"node_ids": [], "acknowledged": True})).status_code == 422
            assert all(h.started == 0 for h in hosts.values())

            # ---- b, then a: in the order given, the second only after the first reports the new version
            r = await c.post("/waf/admin/gateway-updates", headers=A, json={"node_ids": [ids["b"], ids["a"], ids["b"]], "acknowledged": True})
            assert r.status_code == 202, r.text
            j = r.json()["data"]["job"]
            assert [n["id"] for n in j["nodes"]] == [ids["b"], ids["a"]] and j["state"] == "running" and j["target_version"] == "9.99.0"
            assert "one after the other" in r.json()["message"]
            r = await c.post("/waf/admin/gateway-updates", headers=A, json={"node_ids": [ids["c"]], "acknowledged": True})
            assert r.status_code == 409 and "is running" in r.text
            d = await wait()
            j = d["job"]
            assert j["state"] == "done" and j["done"] == 2 and [n["state"] for n in j["nodes"]] == ["done", "done"], j
            nb, na = j["nodes"]
            assert nb["from"] == "9.13.0" and nb["to"] == "9.99.0" and "runs 9.99.0 and reports" in nb["message"]
            assert nb["ended_at"] <= na["started_at"]                                    # strictly one after the other
            assert "RADIS-UPDATE-EXIT=0" in nb["log"] and "SECRETSECRET" not in json.dumps(j) and "\x1b" not in nb["log"]
            assert hosts["b"].started == 1 and hosts["a"].started == 1 and hosts["c"].started == 0
            by = {n["id"]: n for n in d["nodes"]}
            assert by[ids["a"]]["why_not"] == "already on 9.99.0" and by[ids["c"]]["can_update"]
            async with get_async_session() as db:
                au = (await db.execute(select(AuditLogs).where(AuditLogs.action == "waf.gateway.update").order_by(AuditLogs.id.desc()))).scalars().first()
                assert au.detail["nodes"] == [names["b"], names["a"]] and au.detail["to"] == "9.99.0" and au.detail["acknowledged"] is True
                lg = (await db.execute(select(WafGatewayLogs).where(WafGatewayLogs.gateway_id == ids["b"]))).scalars().all()
                assert any("update from the console by super_admin@v9150.test: done" in x.message for x in lg)

            # ---- a node whose update fails stops the job: the node after it is not touched
            async with get_async_session() as db:
                for k in ("a", "b"):
                    (await db.get(W, ids[k])).agent_version = "9.13.0"
                await db.commit()
            hosts["a"].mode = "fail"
            r = await c.post("/waf/admin/gateway-updates", headers=A, json={"node_ids": [ids["a"], ids["b"], ids["c"]], "acknowledged": True})
            assert r.status_code == 202
            j = (await wait())["job"]
            assert j["state"] == "failed" and [n["state"] for n in j["nodes"]] == ["failed", "not_started", "not_started"], j
            assert "did not come up healthy: nginx -t failed" in j["nodes"][0]["message"] and "an earlier node failed" in j["nodes"][1]["message"]
            assert hosts["b"].started == 1 and hosts["c"].started == 0
            hosts["a"].mode = "ok"

            # ---- the script ends well but the node never reports the new version: failed, said so
            hosts["c"].on_done = None
            r = await c.post("/waf/admin/gateway-updates", headers=A, json={"node_ids": [ids["c"], ids["b"]], "acknowledged": True})
            j = (await wait())["job"]
            assert j["state"] == "failed" and j["nodes"][0]["state"] == "failed" and "did not report 9.99.0" in j["nodes"][0]["message"] and "it reports 9.13.0" in j["nodes"][0]["message"]
            assert j["nodes"][1]["state"] == "not_started"
            hosts["c"].on_done = bump("c")

            # ---- a host that was set up before 9.15 (no update script), and one that is already updating
            for mode, text in (("no-wrapper", "run the setup lines"), ("not-allowed", "run the setup lines"), ("busy", "already running")):
                hosts["b"].mode = mode
                await c.post("/waf/admin/gateway-updates", headers=A, json={"node_ids": [ids["b"]], "acknowledged": True})
                j = (await wait())["job"]
                assert j["state"] == "failed" and text in j["nodes"][0]["message"], j
            hosts["b"].mode = "ok"

            # ---- stop after the node in progress
            hosts["b"].polls = 12
            r = await c.post("/waf/admin/gateway-updates", headers=A, json={"node_ids": [ids["b"], ids["a"]], "acknowledged": True})
            jid = r.json()["data"]["job"]["id"]
            assert (await c.post("/waf/admin/gateway-updates/999999999/stop", headers=A)).status_code == 404
            assert (await c.post(f"/waf/admin/gateway-updates/{jid}/stop", headers=V)).status_code == 403
            await asyncio.sleep(0.15)
            r = await c.post(f"/waf/admin/gateway-updates/{jid}/stop", headers=A)
            assert r.status_code == 200, r.text
            j = (await wait())["job"]
            assert j["state"] == "stopped" and j["nodes"][0]["state"] == "done" and j["nodes"][1]["state"] == "not_started" and "the job was stopped" in j["nodes"][1]["message"]
            assert (await c.post(f"/waf/admin/gateway-updates/{jid}/stop", headers=A)).status_code == 400
            hosts["b"].polls = 2

            # ---- the only healthy node of a group: only when that is allowed explicitly
            r = await c.post("/waf/admin/gateway-updates", headers=A, json={"node_ids": [ids["only"]], "acknowledged": True, "allow_last": True})
            assert r.status_code == 202
            j = (await wait())["job"]
            assert j["state"] == "done" and hosts["only"].started == 1

            # ---- a job that was running when the server restarted is shown as interrupted, and does not block
            async with get_async_session() as db:
                # (a job another server process works on has a fresh heartbeat and counts as running)
                db.add(J(state="running", actor="x", target_version="9.99.0", allow_last=False, heartbeat_at=datetime.now(timezone.utc) - timedelta(seconds=30),
                         nodes=[{"id": ids["c"], "name": names["c"], "state": "running", "from": "9.13.0", "to": None, "message": None}]))
                await db.commit()
            d = (await c.get("/waf/admin/gateway-updates", headers=A)).json()["data"]
            assert d["running"] is True and d["job"]["state"] == "running"
            assert (await c.post("/waf/admin/gateway-updates", headers=A, json={"node_ids": [ids["a"]], "acknowledged": True})).status_code == 409
            async with get_async_session() as db:
                await db.execute(delete(J))
                db.add(J(state="running", actor="x", target_version="9.99.0", allow_last=False, heartbeat_at=datetime.now(timezone.utc) - timedelta(minutes=10),
                         nodes=[{"id": ids["a"], "name": names["a"], "state": "running", "from": "9.13.0", "to": None, "message": None},
                                {"id": ids["c"], "name": names["c"], "state": "waiting", "from": "9.13.0", "to": None, "message": None}]))
                await db.commit()
            d = (await c.get("/waf/admin/gateway-updates", headers=A)).json()["data"]
            assert d["running"] is False and d["job"]["state"] == "interrupted" and [n["state"] for n in d["job"]["nodes"]] == ["failed", "not_started"]
            assert "server restarted" in d["job"]["nodes"][0]["message"]
        finally:
            for h in hosts.values():
                h.srv.close()
            await c.aclose()
            for t in list(GU._TASKS.values()):
                t.cancel()
            async with get_async_session() as db:
                gids = list(ids.values())
                await db.execute(delete(J))
                await db.execute(delete(WafNodeAccess).where(WafNodeAccess.gateway_id.in_(gids)))
                await db.execute(delete(W).where(W.id.in_(gids)))
                await db.execute(delete(G).where(G.name.in_([f"upd-{tag}", f"usolo-{tag}"])))
                await db.commit()
    asyncio.run(go())


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_a_stop_is_not_refused_because_an_earlier_action_has_not_ended(monkeypatch):
    """The report: POST /waf/admin/nodes/16/restart {"hard": false, "route": "cloud", "action": "stop",
    "acknowledged": true} answered 409, because an earlier action for the node was still waiting."""
    import httpx
    from cloud import multicloud as MC
    tag = uuid.uuid4().hex[:6]
    now = datetime.now(timezone.utc)
    calls = []

    async def linode(c, method, path, body=None, op="", x_filter=None):
        calls.append((method, path))
        return {}

    async def client_for(acct):
        return object()
    monkeypatch.setattr(MC, "_linode", linode)
    monkeypatch.setattr(MC, "client_for", client_for)

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete, select
        from models.cloud_model import WafCloudNodes
        from models.cloudmon_model import CloudMonAccounts
        from models.waf_gateway_model import WafGatewayGroups as G
        from models.waf_model import WafGateways as W
        from models.waf_ops_model import WafNodeRestarts as R
        await create_db_and_tables()
        A = _tok()
        async with get_async_session() as db:
            grp, acct = G(name=f"sup-{tag}", mode="active_active"), CloudMonAccounts(provider="linode", name=f"lin15-{tag}")
            db.add_all([grp, acct])
            await db.commit()
            g1 = W(name=f"s1-{tag}", token_sha256=uuid.uuid4().hex + uuid.uuid4().hex, status="online", group_id=grp.id, agent_version="9.14.0",
                   last_seen=now - timedelta(hours=2), node={"started_at": "2026-11-20T10:00:00Z"})
            db.add(g1)
            await db.commit()
            db.add(WafCloudNodes(mode="automatic", gateway_id=g1.id, state="done", instance_ocid="4715", provider="linode", cm_account_id=acct.id,
                                 provider_spec={"region": "in-maa"}, public_ip="172.105.1.15"))
            await db.commit()
            nid, aid = g1.id, acct.id
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            r = await c.post(f"/waf/admin/nodes/{nid}/restart", headers=A, json={"action": "restart", "route": "cloud", "acknowledged": True})
            assert r.status_code == 202, r.text
            first = r.json()["data"]["restart"]["id"]
            # the same action at once (a double click) is still refused, and says for how long
            r = await c.post(f"/waf/admin/nodes/{nid}/restart", headers=A, json={"action": "restart", "route": "cloud", "acknowledged": True})
            assert r.status_code == 409 and "the same restart" in r.text and "wait" in r.text
            # the body of the report, while the restart has not ended: accepted
            r = await c.post(f"/waf/admin/nodes/{nid}/restart", headers=A, json={"hard": False, "route": "cloud", "action": "stop", "acknowledged": True})
            assert r.status_code == 202, r.text
            assert r.json()["data"]["restart"]["action"] == "stop" and r.json()["data"]["restart"]["route"] == "cloud"
            lst = (await c.get("/waf/admin/restarts", headers=A, params={"node_id": nid})).json()["data"]
            old = next(x for x in lst if x["id"] == first)
            assert old["state"] == "superseded" and old["outcome"] == "replaced by a later action" and "replaced by a later stop" in old["error"]
            assert lst[0]["action"] == "stop" and lst[0]["state"] in ("sent", "stopped")      # a node that does not report counts as stopped
            # the start after it is a different action too
            r = await c.post(f"/waf/admin/nodes/{nid}/restart", headers=A, json={"route": "cloud", "action": "start"})
            assert r.status_code == 202, r.text
            # the same action again after a minute: accepted (the first never came back)
            async with get_async_session() as db:
                last = (await db.execute(select(R).where(R.gateway_id == nid).order_by(R.id.desc()))).scalars().first()
                last.requested_at = datetime.now(timezone.utc) - timedelta(seconds=75)
                await db.commit()
            r = await c.post(f"/waf/admin/nodes/{nid}/restart", headers=A, json={"route": "cloud", "action": "start"})
            assert r.status_code == 202, r.text
            async with get_async_session() as db:
                states = [x.state for x in (await db.execute(select(R).where(R.gateway_id == nid).order_by(R.id))).scalars().all()]
                assert states[0] == "superseded" and states[-2:] == ["superseded", "sent"] and len(states) == 4, states
            assert len(calls) == 4 and all("4715" in p for _, p in calls), calls           # every accepted action reached the cloud, the refused one did not
        finally:
            await c.aclose()
            async with get_async_session() as db:
                await db.execute(delete(R).where(R.gateway_id == nid))
                await db.execute(delete(WafCloudNodes).where(WafCloudNodes.gateway_id == nid))
                await db.execute(delete(W).where(W.id == nid))
                await db.execute(delete(G).where(G.name == f"sup-{tag}"))
                await db.execute(delete(CloudMonAccounts).where(CloudMonAccounts.id == aid))
                await db.commit()
    asyncio.run(go())


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_browser_errors_are_stored_and_shown_and_the_check_names_the_broken_step(monkeypatch):
    import httpx
    from api.v1 import apm_browser_api as BA
    tag = uuid.uuid4().hex[:6]
    host, app_host = f"shop15-{tag}.example.in", f"erp15-{tag}.example.in"
    now = datetime.now(timezone.utc)
    pages = {}
    a1, a2 = "192.0.2.11", "192.0.2.12"

    async def fetch(address, h, path, tls):
        pages.setdefault("calls", []).append((address, h, path, tls))
        if address not in pages:
            return {"error": "ConnectError: refused"}
        if path == "/__radis/rum.js":
            return pages[address].get("js", {"status": 200, "headers": {"content-type": "application/javascript"}, "text": "(function(){})()"})
        return pages[address]["page"]
    monkeypatch.setattr(BA, "FETCH", fetch)

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete, select
        from models.rum_model import ApmRumErrors as X, ApmRumEvents as U, ApmRumSites
        from models.waf_gateway_model import WafGatewayGroups as G
        from models.waf_model import WafGateways as W, WafSites
        await create_db_and_tables()
        token = "gw" + uuid.uuid4().hex
        A, V = _tok(), _tok("viewer")
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        async with get_async_session() as db:
            s = WafSites(name="shop15", hostname=host, upstream="10.0.0.5:80")
            db.add(s)
            await db.commit()
            sid = s.id
        gids, grp_id = [], None
        try:
            # ---- the check, step by step ----
            assert (await c.get("/apm/browser/check", headers=V, params={"site_id": sid})).status_code == 403
            assert (await c.get("/apm/browser/check", headers=A, params={"site_id": 999999999})).status_code == 404
            assert (await c.get("/apm/browser/check", headers=A, params={"site_id": sid, "path": "cart"})).status_code == 400
            d = (await c.get("/apm/browser/check", headers=A, params={"site_id": sid})).json()["data"]
            st = {x["step"]: x for x in d["steps"]}
            assert d["ok"] is False and st["switch"]["ok"] is False and st["switch"]["fix"] == "Press Switch on." and d["verdict"].startswith("First fix this: The browser script is switched off")
            assert st["received"]["ok"] is False and "0 page load(s) and 0 browser error(s)" in st["received"]["text"]
            await c.put(f"/apm/browser/waf-sites/{sid}", headers=A, json={"enabled": True})
            # a gateway group that serves the site: one node before 9.14, one on it
            async with get_async_session() as db:
                grp = G(name=f"rum15-{tag}", mode="active_active")
                db.add(grp)
                await db.commit()
                grp_id = grp.id
                old = W(name=f"old-{tag}", token_sha256=uuid.uuid4().hex * 2, status="online", last_seen=now + timedelta(minutes=30), agent_version="9.13.0",
                        group_id=grp.id, node={})
                new = W(name=f"new-{tag}", token_sha256=hashlib.sha256(token.encode()).hexdigest(), status="online", last_seen=now + timedelta(minutes=30),
                        agent_version="9.14.0", group_id=grp.id, node={})
                db.add_all([old, new])
                await db.commit()
                gids[:] = [old.id, new.id]
            cur = (await c.get("/waf/sites/gateways", headers=A)).json()["data"]
            mine = cur["sites"].get(str(sid)) or cur["sites"].get(sid) or {"groups": []}
            r = await c.put(f"/waf/sites/{sid}/gateways", headers=A, json={"group_ids": [g["id"] for g in mine["groups"]] + [grp_id]})
            assert r.status_code == 200, r.text
            d = (await c.get("/apm/browser/check", headers=A, params={"site_id": sid})).json()["data"]
            st = {x["step"]: x for x in d["steps"]}
            assert st["switch"]["ok"] and st["gateways"]["ok"] and st["gateway_version"]["ok"] is False
            assert f"old-{tag} (9.13.0)" in st["gateway_version"]["text"] and "do not forward the numbers" in st["gateway_version"]["text"]
            assert st["gateway_version"]["fix"] == "Update them: WAF, Gateways, Update gateways." and "First fix this" in d["verdict"] and "9.14.0" in d["verdict"]
            async with get_async_session() as db:
                o = await db.get(W, gids[0]); o.agent_version = "9.14.0"
                for gid, ip in zip(gids, (a1, a2)):
                    (await db.get(W, gid)).remote_ip = ip
                await db.commit()
            html = {"status": 200, "headers": {"content-type": "text/html; charset=utf-8"}, "text": "<html><head><script async src=\"/__radis/rum.js\"></script></head></html>"}

            async def check(path="/"):
                d = (await c.get("/apm/browser/check", headers=A, params={"site_id": sid, "path": path})).json()["data"]
                return d, {(x["step"].split(":")[0] + (":1" if f"old-{tag}" in x["step"] else ":2")) if ":" in x["step"] else x["step"]: x for x in d["steps"]}
            # everything in place, nothing received yet
            pages[a1], pages[a2] = {"page": html}, {"page": html}
            d, st = await check("/login")
            assert st["page:1"]["ok"] and st["page:2"]["ok"] and st["script:1"]["ok"] and st["script:2"]["ok"] and d["ok"] is True
            assert "no number has arrived yet" in d["verdict"] and st["received"]["ok"] is False
            assert (a1, host, "/login", True) in pages["calls"] and (a1, host, "/__radis/rum.js", True) in pages["calls"]      # the site is served with TLS
            # the application's Content-Security-Policy keeps the script out
            pages[a1] = {"page": {**html, "headers": {**html["headers"], "content-security-policy": "default-src 'none'; img-src 'self'"}}}
            d, st = await check()
            assert st["page:1"]["ok"] is False and "script-src needs 'self'" in st["page:1"]["text"] and "Content-Security-Policy" in st["page:1"]["fix"] and d["ok"] is False
            # a page without </head>; a compressed page; a redirect; not HTML; a node that does not answer
            pages[a1] = {"page": {"status": 200, "headers": {"content-type": "text/html"}, "text": "<html><body>x</body></html>"}}
            assert "has no </head>" in (await check())[1]["page:1"]["text"]
            pages[a1] = {"page": {"status": 200, "headers": {"content-type": "text/html", "content-encoding": "br"}, "text": "<html><head></head></html>"}}
            d, st = await check()
            assert st["page:1"]["ok"] is False and "compressed (br)" in st["page:1"]["text"]
            pages[a1] = {"page": {"status": 302, "headers": {"location": "/login", "content-type": "text/html"}, "text": ""}}
            d, st = await check()
            assert st["page:1"]["ok"] is None and "redirect to /login" in st["page:1"]["text"] and d["ok"] is True
            pages[a1] = {"page": {"status": 200, "headers": {"content-type": "application/json"}, "text": "{}"}}
            assert "is not an HTML page" in (await check())[1]["page:1"]["text"]
            pages[a1] = {"page": {"status": 200, "headers": {"content-type": "text/html"}, "text": "<html><head></head></html>"}}
            d, st = await check()
            assert st["page:1"]["ok"] is False and "does not contain the script tag" in st["page:1"]["text"]
            pages[a1] = {"page": html, "js": {"status": 404, "headers": {"content-type": "text/html"}, "text": ""}}
            d, st = await check()
            assert st["script:1"]["ok"] is False and "status 404" in st["script:1"]["text"] and "/__radis/" in st["script:1"]["fix"]
            del pages[a1]
            d, st = await check()
            assert st["page:1"]["ok"] is None and "could not request the page" in st["page:1"]["text"] and d["ok"] is True
            pages[a1] = {"page": html}

            # ---- errors arrive from the gateway, mixed with a timing and a request ----
            E1 = "v=1&e=script&m=Uncaught%20TypeError%3A%20cart%20is%20undefined&s=https%3A%2F%2F" + host + "%2Fstatic%2Fapp.js&l=42&c=17&p=%2Fcart"
            batch = [{"ts": now.isoformat(), "site_id": sid, "host": host, "client_ip": "203.0.113.9", "country": "IN", "ua": CHROME, "rum": E1},
                     {"ts": now.isoformat(), "site_id": sid, "host": host, "client_ip": "203.0.113.10", "country": "IN", "ua": CHROME + " Edg/130.0", "rum": E1},
                     {"ts": now.isoformat(), "site_id": sid, "host": host, "client_ip": "198.51.100.3", "country": "AE", "ua": CHROME,
                      "rum": "v=1&e=resource&m=img%20did%20not%20load&s=https%3A%2F%2Fcdn.example.com%2Flogo.png%3Fv%3D9&p=%2F"},
                     {"ts": now.isoformat(), "site_id": sid, "host": host, "client_ip": "198.51.100.3", "country": "AE", "ua": CHROME,
                      "rum": "v=1&e=promise&m=payment%20service%20said%20no&p=%2Fcheckout"},
                     {"ts": now.isoformat(), "site_id": sid, "host": host, "client_ip": "198.51.100.3", "country": "AE", "ua": CHROME, "rum": "v=1&e=nonsense&m=x"},
                     {"ts": now.isoformat(), "site_id": sid, "host": host, "client_ip": "203.0.113.9", "country": "IN", "ua": CHROME,
                      "rum": "v=1&p=/cart&dns=2&tcp=30&req=400&res=40&dom=300&load=200&ttfb=440&t=980"},
                     {"ts": now.isoformat(), "request_id": f"r15{tag}", "site_id": sid, "host": host, "client_ip": "203.0.113.9", "country": "IN", "method": "GET",
                      "uri": "/cart", "status": 200, "rt": "0.120"}]
            r = await c.post("/waf-gateway/timings", headers={"X-Gateway-Token": token}, json=batch)
            assert r.status_code == 200 and r.json() == {"received": 6, "stored": 6}, r.text     # 4 errors + 1 timing + 1 request; the invalid one is dropped
            async with get_async_session() as db:
                got = (await db.execute(select(X).where(X.site == host).order_by(X.id))).scalars().all()
                assert [x.kind for x in got] == ["script", "script", "resource", "promise"] and got[0].line == 42 and got[0].source == "gateway"
                assert got[2].src == "https://cdn.example.com/logo.png" and got[1].browser == "Edge" and got[0].country == "IN"
                assert len((await db.execute(select(U).where(U.site == host))).scalars().all()) == 1
            d = (await c.get("/apm/browser", headers=A, params={"hours": 1, "site": host})).json()["data"]
            e = d["errors"]
            assert d["loads"] == 1 and e["total"] == 4 and e["by_kind"] == {"script": 2, "promise": 1, "resource": 1}
            top = e["groups"][0]
            assert top["message"] == "Uncaught TypeError: cart is undefined" and top["count"] == 2 and top["visitors"] == 2 and top["line"] == 42
            assert top["src"].endswith("/static/app.js") and top["browsers"] == ["Chrome", "Edge"] and top["example_page"] == "/cart" and top["first"] and top["last"]
            assert {p["path"]: p["errors"] for p in e["by_path"]} == {"/cart": 2, "/": 1, "/checkout": 1} and "Script error" in e["note"] and e["series"]
            # the drill-down filters the errors too
            e = (await c.get("/apm/browser", headers=A, params={"hours": 1, "site": host, "path": "/checkout"})).json()["data"]["errors"]
            assert e["total"] == 1 and e["groups"][0]["kind"] == "promise"
            e = (await c.get("/apm/browser", headers=A, params={"hours": 1, "site": host, "browser": "Edge"})).json()["data"]["errors"]
            assert e["total"] == 1 and e["by_kind"]["script"] == 1
            e = (await c.get("/apm/browser", headers=A, params={"hours": 1, "site": host, "country": "AE"})).json()["data"]["errors"]
            assert e["total"] == 2
            # the check now says that numbers arrive
            d, st = await check()
            assert st["received"]["ok"] is True and "1 page load(s) and 4 browser error(s)" in st["received"]["text"] and d["verdict"].endswith("numbers arrive.")

            # ---- the snippet path ----
            made = (await c.post("/apm/browser/sites", headers=A, json={"name": app_host})).json()["data"]
            key = made["snippet"].split("k=")[1].split('"')[0]
            js = (await c.get("/apm-rum/rum.js", params={"k": key})).text
            assert "unhandledrejection" in js and f"collect?k={key}" in js
            BA._RATE.clear()
            r = await c.get(f"/apm-rum/collect?k={key}&v=1&e=script&m=ReferenceError%3A%20x&s=https%3A%2F%2F{app_host}%2Fa.js&l=7&c=1&p=%2Fhome", headers={"User-Agent": CHROME})
            assert r.status_code == 200 and r.content.startswith(b"GIF89a")
            await c.get(f"/apm-rum/collect?k={key}&v=1&e=bogus&m=x")
            await c.get("/apm-rum/collect?k=rk_unknown&v=1&e=script&m=x")
            async with get_async_session() as db:
                got = (await db.execute(select(X).where(X.site == app_host))).scalars().all()
                assert len(got) == 1 and got[0].source == "snippet" and got[0].message == "ReferenceError: x" and got[0].line == 7 and got[0].path == "/home"
                assert not (await db.execute(select(U).where(U.site == app_host))).scalars().all()
            # errors without a single page load are still shown
            d = (await c.get("/apm/browser", headers=A, params={"hours": 1, "site": app_host})).json()["data"]
            assert d["loads"] == 0 and d["errors"]["total"] == 1
        finally:
            async with get_async_session() as db:
                await db.execute(delete(X).where(X.site.in_([host, app_host])))
                await db.execute(delete(U).where(U.site.in_([host, app_host])))
                await db.execute(delete(ApmRumSites).where(ApmRumSites.name == app_host))
                await db.commit()
            if grp_id:                                     # detach, then remove what the test made
                cur = (await c.get("/waf/sites/gateways", headers=A)).json()["data"]
                mine = cur["sites"].get(str(sid)) or {"groups": []}
                await c.put(f"/waf/sites/{sid}/gateways", headers=A, json={"group_ids": [g["id"] for g in mine["groups"] if g["id"] != grp_id]})
            await c.aclose()
            async with get_async_session() as db:
                if gids:
                    await db.execute(delete(W).where(W.id.in_(gids)))
                if grp_id:
                    await db.execute(delete(G).where(G.id == grp_id))
                await db.execute(delete(WafSites).where(WafSites.id == sid))
                await db.commit()
    asyncio.run(go())
