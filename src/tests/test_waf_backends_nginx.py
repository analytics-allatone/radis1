"""Domain-based backends against REAL nginx 1.24 + fake origins (v8.9).

Renders a bundle with one hostname per balancing method, starts nginx on high ports with
that bundle (ModSecurity + CRS included, as on the gateway), runs fake origins on
127.0.0.1 and checks: weighted round robin distribution, least_conn, ip_hash stickiness,
sticky cookie, backup failover when the primary is down, and the gateway agent's health
probe marking an origin `down` (node include rewritten + reload) and up again. Skipped
without nginx + ModSecurity CRS (the gateway image has them).

    cd src && python -m pytest tests/test_waf_backends_nginx.py -q
"""
from __future__ import annotations

import http.client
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
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
GW = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "gateway")
sys.path.insert(0, GW)

from nginx_harness import nginx_available, GATEWAY_NGINX  # noqa: E402
from waf_engine.gateway_render import render  # noqa: E402

pytestmark = pytest.mark.skipif(not nginx_available(), reason="nginx with ModSecurity + CRS not installed")


# ── fake origins ─────────────────────────────────────────────────────────────
class Origin:
    def __init__(self):
        self.healthy = True
        self.hits = 0
        self.port = None
        self.srv = None

    def start(self):
        origin = self

        class H(BaseHTTPRequestHandler):
            def do_GET(self):                                         # noqa: N802
                origin.hits += 1
                if self.path.startswith("/h"):
                    code = 200 if origin.healthy else 503
                    self.send_response(code); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
                    return
                if self.path.startswith("/slow"):
                    time.sleep(0.4)
                body = f"origin:{origin.port}".encode()
                self.send_response(200); self.send_header("Content-Type", "text/plain"); self.send_header("Content-Length", str(len(body)))
                self.end_headers(); self.wfile.write(body)

            def log_message(self, *a):
                pass
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        return self

    def stop(self):
        if self.srv is not None:
            self.srv.shutdown()
            self.srv.server_close()                                    # a dead origin refuses connections
            self.srv = None


def free_port() -> int:
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def srv(port, **kw):
    return {"scheme": "http", "host": "127.0.0.1", "port": port, "is_ip": True, "weight": 1, "backup": False, "enabled": True, **kw}


def site(sid, host, pool):
    return {"id": sid, "name": host, "hostname": host, "mode": "monitor", "tls": False, "rules": [], "routes": [],
            "default_pool_id": 1, "cert": None, "pools": [{"id": 1, "name": "default", **pool}]}


@pytest.fixture(scope="module")
def stack():
    yield from build_stack()


def build_stack():
    """nginx on high ports with a rendered bundle + 6 fake origins + the agent module."""
    o = [Origin().start() for _ in range(6)]
    http_port, status_port = free_port(), free_port()
    d = tempfile.mkdtemp(prefix="gwlive-")
    conf, node, logs = os.path.join(d, "sentinel"), os.path.join(d, "node"), os.path.join(d, "logs")
    for x in (conf, node, logs, os.path.join(node, "upstreams")):
        os.makedirs(x, exist_ok=True)
    sites = [
        site(1, "rr.test", {"lb_method": "round_robin", "servers": [srv(o[0].port, weight=3), srv(o[1].port, weight=1)]}),
        site(2, "lc.test", {"lb_method": "least_conn", "servers": [srv(o[0].port), srv(o[1].port)]}),
        site(3, "ih.test", {"lb_method": "ip_hash", "servers": [srv(o[0].port), srv(o[1].port), srv(o[2].port)]}),
        site(4, "bk.test", {"lb_method": "round_robin", "servers": [srv(o[3].port, max_fails=1, fail_timeout_s=2), srv(o[4].port, backup=True)]}),
        site(5, "hc.test", {"lb_method": "round_robin", "servers": [srv(o[0].port), srv(o[5].port)],
                            "health": {"enabled": True, "path": "/h", "interval_s": 2, "timeout_s": 1, "expected": "200-399", "rise": 1, "fall": 1}}),
        site(6, "sc.test", {"lb_method": "sticky_cookie", "servers": [srv(o[0].port), srv(o[1].port), srv(o[2].port)]}),
    ]
    out = render({"sites": sites, "blocklist": [], "settings": {"node_local": True, "upstream_includes": True, "listen_http": http_port}})

    def fix(t: str) -> str:
        return (t.replace("/etc/nginx/sentinel-node", node).replace("/etc/nginx/sentinel", conf)
                .replace("/var/log/sentinel-waf", logs))
    for rel, content in out["files"].items():
        p = os.path.join(conf, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w").write(fix(content))
    from tests.nginx_harness import NODE_HTTP_89
    open(os.path.join(node, "http.conf"), "w").write(NODE_HTTP_89)   # what a v8.9 node writes (country/city/ASN maps)
    open(os.path.join(node, "acme.conf"), "w").write("proxy_pass http://127.0.0.1:9;\n")
    main = fix(open(GATEWAY_NGINX).read()).replace("/run/nginx.pid", os.path.join(d, "nginx.pid")).replace("user www-data;", "")
    main = main.replace("listen 80 default_server;", f"listen {free_port()} default_server;").replace(
        "listen 443 ssl default_server;", f"listen {free_port()} ssl default_server;").replace("127.0.0.1:8081", f"127.0.0.1:{status_port}")
    main_path = os.path.join(d, "nginx.conf")
    open(main_path, "w").write(main)
    # the agent writes the node include files (health) — import it against this layout
    os.environ.update(CONF_DIR=conf, NODE_DIR=node, LOG_DIR=logs, STATE_DIR=os.path.join(d, "state"), NGINX_CONF=main_path,
                      NGINX_PID=os.path.join(d, "nginx.pid"), NGINX_STATUS_URL=f"http://127.0.0.1:{status_port}/__sentinel/status",
                      GUARDLYNX_URL="http://127.0.0.1:1")
    sys.modules.pop("agent", None)
    agent = importlib.import_module("agent")
    agent.PROBER.load_bundle(out["files"]["upstreams.json"])      # include files exist before nginx starts
    proc = subprocess.Popen(["nginx", "-c", main_path, "-g", "daemon off;", "-e", os.path.join(logs, "e.log")],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", http_port), timeout=0.2).close(); break
        except OSError:
            time.sleep(0.1)
    assert proc.poll() is None, proc.stderr.read().decode()
    agent.STATE["version"] = out["version"]
    yield {"origins": o, "port": http_port, "agent": agent, "dir": d, "logs": logs, "upstreams": json.loads(out["files"]["upstreams.json"])}
    proc.terminate(); proc.wait(timeout=10)
    for x in o:
        x.stop()
    shutil.rmtree(d, ignore_errors=True)


def get(port, host, path="/", headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("GET", path, headers={"Host": host, **(headers or {})})
    r = c.getresponse()
    body = r.read().decode()
    hdrs = {k.lower(): v for k, v in r.getheaders()}
    c.close()
    return r.status, body, hdrs


def dist(port, host, n=40, **kw) -> Counter:
    return Counter(get(port, host, **kw)[1] for _ in range(n))


def wait_for(cond, seconds: float = 10.0) -> bool:
    """nginx reloads with ModSecurity + CRS take about a second: poll instead of sleeping."""
    end = time.time() + seconds
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.3)
    return cond()


def test_weighted_round_robin(stack):
    o, p = stack["origins"], stack["port"]
    c = dist(p, "rr.test", 40)
    a, b = c[f"origin:{o[0].port}"], c[f"origin:{o[1].port}"]
    assert a + b == 40 and 27 <= a <= 33, c          # weight 3 : 1 (each nginx worker keeps its own round-robin position)


def test_least_connections_spreads(stack):
    o, p = stack["origins"], stack["port"]
    c = dist(p, "lc.test", 20)
    assert set(c) == {f"origin:{o[0].port}", f"origin:{o[1].port}"} and min(c.values()) >= 5


def test_ip_hash_is_sticky_per_client(stack):
    o, p = stack["origins"], stack["port"]
    c = dist(p, "ih.test", 15)
    assert len(c) == 1 and sum(c.values()) == 15                                       # one client → one origin


def test_sticky_cookie(stack):
    o, p = stack["origins"], stack["port"]
    first = [get(p, "sc.test") for _ in range(12)]
    cookies = [h.get("set-cookie", "") for _, _, h in first]
    assert all(ck.startswith("glx_s6_p1=") for ck in cookies)                          # first visit sets the cookie
    for st, body, h in first:
        ck = h["set-cookie"].split(";")[0]
        again = Counter(get(p, "sc.test", headers={"Cookie": ck})[1] for _ in range(6))
        assert again == Counter({body: 6})                                             # the cookie pins the origin
        assert "set-cookie" not in get(p, "sc.test", headers={"Cookie": ck})[2]       # not re-set when present
    assert len({b for _, b, _ in first}) >= 2                                          # different keys spread


def test_backup_takes_over_when_primary_is_down(stack):
    o, p = stack["origins"], stack["port"]
    assert dist(p, "bk.test", 5) == Counter({f"origin:{o[3].port}": 5})
    o[3].stop()                                                                        # primary dies
    c = dist(p, "bk.test", 6)
    assert c[f"origin:{o[4].port}"] == 6 and all(s == 200 for s in [get(p, "bk.test")[0] for _ in range(3)])


def test_health_probe_marks_origin_down_and_up(stack):
    o, p, agent = stack["origins"], stack["port"], stack["agent"]
    inc = os.path.join(agent.UPSTREAM_DIR, "s5_p1.conf")
    assert os.path.exists(inc) and "down" not in open(inc).read()
    assert set(dist(p, "hc.test", 10)) == {f"origin:{o[0].port}", f"origin:{o[5].port}"}
    # probe once: both up
    agent.PROBER.wake()
    for n, a, e, s in agent.PROBER._due(time.time()):
        agent.PROBER._apply(n, a, agent.probe_origin(e, s), time.time())
    rep = {r["addr"]: r for r in agent.PROBER.report()}
    assert rep[f"127.0.0.1:{o[5].port}"]["up"] is True and rep[f"127.0.0.1:{o[5].port}"]["status"] == 200
    # origin 5 starts failing its health check (its pages still work — nginx alone would keep sending traffic)
    o[5].healthy = False
    agent.PROBER.wake()
    flipped = False
    for n, a, e, s in agent.PROBER._due(time.time()):
        flipped |= agent.PROBER._apply(n, a, agent.probe_origin(e, s), time.time())
    assert flipped
    agent.PROBER.reload_if_changed()
    assert [ln for ln in open(inc).read().splitlines() if f":{o[5].port}" in ln][0].endswith("down;")
    assert wait_for(lambda: dist(p, "hc.test", 12) == Counter({f"origin:{o[0].port}": 12}))   # nginx stopped using it
    assert any("DOWN" in e["message"] for e in agent.LOGBUF)
    # and back
    o[5].healthy = True
    agent.PROBER.wake()
    for n, a, e, s in agent.PROBER._due(time.time()):
        agent.PROBER._apply(n, a, agent.probe_origin(e, s), time.time())
    agent.PROBER.reload_if_changed()
    assert "down" not in open(inc).read()
    assert wait_for(lambda: set(dist(p, "hc.test", 10)) == {f"origin:{o[0].port}", f"origin:{o[5].port}"})


def test_all_origins_down_marks_none(stack):
    agent = stack["agent"]
    e = {"name": "x", "max_fails": 3, "fail_timeout_s": 30, "servers": [{"addr": "10.0.0.1:80", "host": "10.0.0.1", "port": 80, "weight": 1, "backup": False, "enabled": True},
                                                                         {"addr": "10.0.0.2:80", "host": "10.0.0.2", "port": 80, "weight": 2, "backup": False, "enabled": True}]}
    t = agent.include_text(e, {"10.0.0.1:80", "10.0.0.2:80"})
    assert not any(ln.endswith("down;") for ln in t.splitlines()) and "every origin fails" in t
    t = agent.include_text(e, {"10.0.0.1:80"})
    assert "server 10.0.0.1:80 weight=1 max_fails=3 fail_timeout=30s down;" in t and t.count("down") == 1
    from waf_engine.gateway_render import render_upstream_include
    assert render_upstream_include(e, {"10.0.0.1:80"}) == t                            # server and agent agree


def test_origin_traffic_counter_and_fetch(stack):
    o, p, agent = stack["origins"], stack["port"], stack["agent"]
    agent.PROBER.tail.lines()                                                          # start at the end of the log
    for _ in range(6):
        get(p, "rr.test", "/x")
    time.sleep(0.3)
    agent.PROBER.count_traffic(time.time())
    t = agent.PROBER.traffic()
    assert sum(v["n"] for k, v in t.items() if k.startswith("127.0.0.1:")) == 6
    # the console's Test button: fetch through this node and name the origin that answered
    agent.LOCAL_HTTP = p
    res = agent.run_fetch({"host": "rr.test", "path": "/test-fetch", "scheme": "http"})
    assert res["status"] == 200 and res["request_id"] and res["upstream"].startswith("127.0.0.1:") and res["ms"] >= 0
    assert res["body_head"].startswith("origin:") and res["route"] == "default"
    # command plumbing: results are queued for the next status report
    agent.run_command({"id": "c1", "cmd": "fetch", "host": "rr.test", "path": "/", "scheme": "http"})
    r = [x for x in agent.CMD_RESULTS if x["id"] == "c1"][0]
    assert r["ok"] and r["result"]["status"] == 200 and "via 127.0.0.1:" in r["output"]
    agent.run_command({"id": "c1", "cmd": "fetch", "host": "rr.test", "path": "/"})      # resent id: not run twice
    assert len([x for x in agent.CMD_RESULTS if x["id"] == "c1"]) == 1
    agent.run_command({"id": "c2", "cmd": "ha_priority", "priority": 10})
    r = [x for x in agent.CMD_RESULTS if x["id"] == "c2"][0]
    assert not r["ok"] and "helper" in r["output"]                                     # no keepalived helper here: honest failure
