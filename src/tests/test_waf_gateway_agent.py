"""WAF gateway agent (gateway/agent.py, gateway/mmdb.py): traffic rollups, bot classes,
error-log folding, sync-result logging, manifest / info lines, config swap without
renaming the directory, nginx -t error attribution, and the stdlib MaxMind DB reader
against a database written by this test.

    cd src && python -m pytest tests/test_waf_gateway_agent.py -q
"""
import importlib
import json
import os
import struct
import sys

import pytest

GW = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "gateway")
sys.path.insert(0, GW)


@pytest.fixture()
def agent(tmp_path, monkeypatch):
    monkeypatch.setenv("CONF_DIR", str(tmp_path / "sentinel"))
    monkeypatch.setenv("STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("NODE_DIR", str(tmp_path / "node"))
    monkeypatch.setenv("GUARDLYNX_URL", "https://gl.bank.local:8000/console")
    if "agent" in sys.modules:
        del sys.modules["agent"]
    a = importlib.import_module("agent")
    a.LOGBUF.clear()
    return a


def line(**kw):
    d = {"ts": "2026-10-30T17:06:40+05:30", "request_id": "r", "site_id": "13", "host": "shop.bank.in", "client_ip": "1.2.3.4",
         "method": "GET", "uri": "/a?x=1", "status": 200, "bytes": 100, "bytes_in": 300, "bytes_out": 400, "ua": "Mozilla/5.0 Chrome/120",
         "hit": "", "hit_action": "", "upstream": "10.0.0.5:80", "rt": 0.020, "urt": "0.015", "rate_limit": "", "country": "IN"}
    d.update(kw)
    return d


def test_rollups(agent):
    r = agent.Rollups()
    now = 1793358900.0
    r.add(line(), [], now)
    r.add(line(status=403, hit="geo_block", hit_action="block", upstream="", urt="-", country="GB"), [], now)
    r.add(line(status=403, upstream="", rt=0.001, urt=""), [{"id": "942100", "msg": "SQLi"}], now)        # ModSecurity block
    r.add(line(status=200, hit="bot", hit_action="alert", ua="curl/8.5.0"), [], now)                     # monitored automation
    r.add(line(status=429, rate_limit="REJECTED", upstream="", ua=""), [], now)
    r.add(line(status=502, urt="0.010, 0.020", ua="Mozilla/5.0 (compatible; Googlebot/2.1)", uri="/b"), [], now)
    r.add(line(status=403, upstream="10.0.0.5:80"), [], now)          # the ORIGIN answered 403: not a WAF block
    r.add(line(site_id=""), [], now)                                   # not a protected site: ignored
    [b] = r.drain()
    assert b["ts"] == "2026-10-30T11:36:00Z" and b["site_id"] == 13
    assert (b["requests"], b["blocked"], b["monitored"], b["rate_limited"]) == (7, 3, 1, 1)
    assert (b["bots_good"], b["bots_automation"]) == (1, 2)
    assert (b["s2xx"], b["s4xx"], b["s5xx"]) == (2, 4, 1)
    assert b["bytes_out"] == 7 * 400 and b["bytes_in"] == 7 * 300
    assert b["up_n"] == 5 and abs(b["up_max"] - 30.0) < 1e-6           # retries are summed: 10 + 20 ms
    assert sum(b["hist"]) == 7 and b["hist"][1] == 6                  # 20 ms → (10, 25] bucket; 1 ms → ≤ 10
    assert b["top_paths"] == {"/a": 6, "/b": 1} and b["top_countries"]["GB"] == 1 and b["top_status"]["403"] == 3
    assert r.drain() == []


def test_bot_classes(agent):
    assert agent.bot_class("") == "automation"
    assert agent.bot_class("python-requests/2.31") == "automation"
    assert agent.bot_class("Mozilla/5.0 (compatible; bingbot/2.0)") == "good"
    assert agent.bot_class("SomeCrawler/1.0") == "automation"
    assert agent.bot_class("Mozilla/5.0 (Windows NT 10.0) Chrome/120") == "human"


def test_error_log_folding_and_limits(agent):
    s = agent.ErrorLogShipper()
    up = ('2026/10/30 17:07:44 [error] 19804#19804: *{n} connect() failed (111: Connection refused) while connecting to upstream, '
          'client: 10.200.0.{n}, server: shop, request: "GET /{n} HTTP/1.1", upstream: "http://127.0.0.1:8099/{n}", host: "shop"')
    for i in range(5):
        s.add(up.format(n=i), 1000.0)
    s.add('2026/10/30 17:07:45 [warn] 1#1: *9 ModSecurity: Warning. Matched "Operator ...', 1000.0)
    s.add('2026/10/30 17:07:46 [crit] 1#1: *9 SSL_do_handshake() failed (SSL: error:0A00006C:SSL routines::bad key share)', 1000.0)
    s.flush()
    logs = list(agent.LOGBUF)
    assert [(e["kind"], e["level"], e["count"]) for e in logs] == [("upstream", "error", 5), ("cert", "crit", 1)]
    assert s.attack_lines == 1
    s.MAX_PER_MIN = 2
    agent.LOGBUF.clear()
    for i in range(4):
        s.add(f"2026/10/30 17:08:0{i} [error] 1#1: distinct problem {i}", 1060.0 + i)
    s.flush()
    assert len(agent.LOGBUF) == 3 and "2 more error-log line(s)" in agent.LOGBUF[-1]["message"]


def test_sync_logger_folds_repeats_and_never_logs_unchanged(agent):
    sl = agent.SyncLogger()
    for _ in range(4):
        sl.result("rejected", "host not found in upstream", {"version": "v2"})
    sl.result("unchanged")
    sl.result("unchanged")
    agent.STATE["version"] = "v3"
    sl.result("applied", "", {"version": "v3", "sites_summary": "serving 2 site(s): a, b", "sites_not_served": ["not served: c — DNS only"]})
    msgs = [(e["level"], e["message"], e["count"]) for e in agent.LOGBUF]
    assert msgs[0][0] == "error" and msgs[0][2] == 1
    assert "repeated 4×" in msgs[1][1] and msgs[1][2] == 4
    assert msgs[2] == ("info", "applied configuration v3 — serving 2 site(s): a, b", 1)
    assert msgs[3] == ("warn", "not served: c — DNS only", 1)
    assert len(msgs) == 4


def test_info_lines_and_manifest(agent):
    w, i = agent.split_warnings(["a.in: TLS is on but no active certificate", "info: built by RADIS API api-1 (pid 7)"])
    assert w == ["a.in: TLS is on but no active certificate"] and i == ["info: built by RADIS API api-1 (pid 7)"]
    summary, lines, compact = agent.manifest_summary({"sites": [
        {"hostname": "a.in", "served": True, "certificate": {"name": "LE"}, "origins": [{"url": "http://10.0.0.5"}]},
        {"hostname": "allatone.tech", "served": False, "reason": "DNS only (not proxied)"}]})
    assert summary == "serving 1 site(s): a.in"
    assert lines == ["not served: allatone.tech — DNS only (not proxied)"]
    assert compact[0]["certificate"] == "LE" and compact[0]["origins"] == ["http://10.0.0.5"]
    assert agent.manifest_summary(None) is None


def test_contents_swap_keeps_the_directory_and_restores_on_reject(agent, tmp_path, monkeypatch):
    conf = tmp_path / "sentinel"
    (conf / "sites").mkdir(parents=True)
    (conf / "http.conf").write_text("old\n")
    (conf / "sites" / "site-1.conf").write_text("old site\n")
    ino = os.stat(conf).st_ino
    calls = []

    def fake_nginx(*args):
        calls.append(args)
        return (1, f"nginx: [emerg] host not found in upstream \"x.invalid\" in {conf}/http.conf:3") if args == ("-t",) else (0, "")
    monkeypatch.setattr(agent, "nginx", fake_nginx)
    monkeypatch.setattr(agent, "nginx_running", lambda: True)
    bundle = {"version": "v2", "files": {"http.conf": "# ── site 7: shop.bank.in (enforce) ───\nupstream x {\n    server x.invalid:80;\n}\n",
                                         "sites/site-7.conf": "new\n"}}
    res, err = agent.apply_bundle(bundle)
    assert res == "rejected" and "belongs to site shop.bank.in" in err and "line 3: server x.invalid:80;" in err
    assert (conf / "http.conf").read_text() == "old\n" and (conf / "sites" / "site-1.conf").exists()
    assert not (conf / "sites" / "site-7.conf").exists()
    assert os.stat(conf).st_ino == ino                    # never renamed (EXDEV on overlayfs)
    monkeypatch.setattr(agent, "nginx", lambda *a: (0, ""))
    assert agent.apply_bundle(bundle) == ("applied", "")
    assert (conf / "sites" / "site-7.conf").read_text() == "new\n" and not (conf / "sites" / "site-1.conf").exists()
    assert os.stat(conf).st_ino == ino


def test_node_include_and_acme_upstream(agent):
    assert agent._acme_upstream() == "https://gl.bank.local:8000"          # never a path: it would rewrite the URI
    geo = {"loaded": True, "file": "/etc/nginx/geoip/GeoLite2-City.mmdb", "schema": ["country", "iso_code"]}
    assert "geoip2 /etc/nginx/geoip/GeoLite2-City.mmdb {\n    $sentinel_geo_country source=$remote_addr country iso_code;" in agent.node_http_conf(geo)
    assert 'map $remote_addr $sentinel_geo_country { default ""; }' in agent.node_http_conf(None)


# ── MaxMind DB: write a small real database and read it back ────────────────
def _enc(v) -> bytes:
    def ctrl(t, size):
        ext = b""
        if size >= 29:                                   # 29..284: one extra size byte
            ext, size = bytes([size - 29]), 29
        if t <= 7:
            return bytes([(t << 5) | size]) + ext
        return bytes([size, t - 7]) + ext
    if isinstance(v, str):
        b = v.encode()
        return ctrl(2, len(b)) + b
    if isinstance(v, dict):
        return ctrl(7, len(v)) + b"".join(_enc(k) + _enc(x) for k, x in v.items())
    if isinstance(v, int):
        b = v.to_bytes(4, "big").lstrip(b"\0") or b""
        return ctrl(6, len(b)) + b
    raise TypeError(v)


def write_mmdb(path, networks, meta):
    """IPv4 tree, 24-bit records. networks: [("81.2.69.0", 24, record)]"""
    nodes = [[None, None]]
    data, offsets = b"", []
    for ip, plen, rec in networks:
        offsets.append(len(data))
        data += _enc(rec)
    for idx, (ip, plen, _) in enumerate(networks):
        bits = int.from_bytes(bytes(int(x) for x in ip.split(".")), "big")
        n = 0
        for i in range(plen):
            bit = (bits >> (31 - i)) & 1
            if i == plen - 1:
                nodes[n][bit] = ("data", offsets[idx])
            else:
                if nodes[n][bit] is None:
                    nodes.append([None, None])
                    nodes[n][bit] = ("node", len(nodes) - 1)
                n = nodes[n][bit][1]
    count = len(nodes)

    def val(x):
        if x is None:
            return count
        return x[1] if x[0] == "node" else count + 16 + x[1]
    tree = b"".join(val(a).to_bytes(3, "big") + val(b).to_bytes(3, "big") for a, b in nodes)
    md = dict(meta, node_count=count, record_size=24, ip_version=4)
    with open(path, "wb") as f:
        f.write(tree + b"\0" * 16 + data + b"\xab\xcd\xefMaxMind.com" + _enc(md))


def test_mmdb_reader_country_and_flat_schemas(tmp_path):
    import mmdb
    p = tmp_path / "GeoLite2-City.mmdb"
    write_mmdb(p, [("81.2.69.0", 24, {"country": {"iso_code": "GB"}, "city": {"names": {"en": "London"}}}),
                   ("8.8.8.0", 24, {"country": {"iso_code": "US"}})],
               {"database_type": "GeoLite2-City", "build_epoch": 1792695177})
    rep = mmdb.inspect(str(p), ["81.2.69.142"])
    assert rep["ok"] and rep["type"] == "GeoLite2-City" and rep["build_date"] == "2026-10-22"
    assert rep["schema"] == ["country", "iso_code"] and rep["probe"]["81.2.69.142"] == "GB"
    assert rep["kind"] == "city" and rep["city_schema"] == ["city", "names", "en"] and rep["city_probe"]["81.2.69.142"] == "London"
    r = mmdb.Reader(str(p))
    assert r.lookup("8.8.8.8") == {"country": {"iso_code": "US"}} and r.lookup("9.9.9.9") is None
    flat = tmp_path / "dbip-country.mmdb"
    write_mmdb(flat, [("1.0.0.0", 8, {"country_code": "AU"})], {"database_type": "countryipv4", "build_epoch": 1780345978})
    rep = mmdb.inspect(str(flat))
    assert rep["ok"] and rep["schema"] == ["country_code"]
    asn = tmp_path / "GeoLite2-ASN.mmdb"
    write_mmdb(asn, [("1.0.0.0", 8, {"autonomous_system_number": 13335})], {"database_type": "GeoLite2-ASN", "build_epoch": 1})
    arep = mmdb.inspect(str(asn), ["1.2.3.4"])
    assert arep["ok"] and arep["kind"] == "asn" and arep["probe"]["1.2.3.4"] == "AS13335"      # v8.9: ASN databases are usable
    assert arep["asn_schema"] == {"number": ["autonomous_system_number"], "org": ["autonomous_system_organization"]}
    junk = tmp_path / "junk.mmdb"
    junk.write_bytes(b"not a database" * 100)
    assert "not a MaxMind DB" in mmdb.inspect(str(junk))["error"]
    assert mmdb.find([str(tmp_path)]) == str(p)                     # preferred names first
    assert json.loads(json.dumps(rep))                               # report is JSON-serialisable


def test_mmdb_find_prefers_country(tmp_path):
    import mmdb
    for n in ("dbip-country-lite-2026-10.mmdb", "GeoLite2-Country.mmdb"):
        (tmp_path / n).write_bytes(b"x")
    assert mmdb.find([str(tmp_path)]).endswith("GeoLite2-Country.mmdb")
    assert struct.calcsize(">I") == 4
