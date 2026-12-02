"""WAF analytics (v8.9): the gateway's rollup dimensions parsed from REAL access.json lines
written by nginx with the v8.9 log_format (city / ASN from the MaxMind test databases,
proxy_cache statuses), the built-in user-agent classifier, visits, the cache render,
the server-side merge of dims / endpoints and the percentile / KPI math.

    cd src && python -m pytest tests/test_waf_analytics.py -q
"""
import importlib
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
GW = os.path.join(os.path.dirname(os.path.dirname(HERE)), "gateway")
sys.path.insert(0, GW)
sys.path.insert(0, os.path.dirname(HERE))

# lines produced by nginx 1.24 + ngx_http_geoip2 + the v8.9 bundle in the test harness (GeoLite2 test databases)
LINES = [
    '{"ts":"2026-10-31T14:32:01+05:30","request_id":"b6f6","site_id":"1","host":"shop.test","client_ip":"89.160.20.112","method":"GET","uri":"/","status":200,"bytes":1586,"ua":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36","referer":"https://www.google.com/","hit":"","hit_action":"","route":"default","upstream":"127.0.0.1:9101","upstream_status":"200","rt":0.004,"rate_limit":"","uct":"0.003","uht":"0.004","urt":"0.004","tls":"","bytes_in":201,"bytes_out":1820,"proto":"HTTP/1.1","cache":"","ct":"text/html; charset=utf-8","ubytes":"1770","city":"Linköping","asn":"29518","asn_org":"Bredband2 AB","country":"SE"}',
    '{"ts":"2026-10-31T14:32:01+05:30","request_id":"e980","site_id":"1","host":"shop.test","client_ip":"89.160.20.112","method":"GET","uri":"/common/assets/css/theme.css","status":200,"bytes":1440,"ua":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36","referer":"","hit":"","hit_action":"","route":"default","upstream":"127.0.0.1:9101","upstream_status":"200","rt":0.003,"rate_limit":"","uct":"0.002","uht":"0.003","urt":"0.003","tls":"","bytes_in":143,"bytes_out":1687,"proto":"HTTP/1.1","cache":"MISS","ct":"text/css","ubytes":"1637","city":"Linköping","asn":"29518","asn_org":"Bredband2 AB","country":"SE"}',
    '{"ts":"2026-10-31T14:32:01+05:30","request_id":"50d6","site_id":"1","host":"shop.test","client_ip":"216.160.83.56","method":"GET","uri":"/common/assets/css/theme.css","status":200,"bytes":1440,"ua":"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1","referer":"","hit":"","hit_action":"","route":"default","upstream":"","upstream_status":"","rt":0.000,"rate_limit":"","uct":"","uht":"","urt":"","tls":"","bytes_in":143,"bytes_out":1687,"proto":"HTTP/1.1","cache":"HIT","ct":"text/css","ubytes":"","city":"Milton","asn":"209","asn_org":"","country":"US"}',
    '{"ts":"2026-10-31T14:32:05+05:30","request_id":"9bec","site_id":"1","host":"shop.test","client_ip":"127.0.0.1","method":"GET","uri":"/","status":403,"bytes":828,"ua":"curl/8.5.0","referer":"","hit":"bot","hit_action":"block","route":"default","upstream":"","upstream_status":"","rt":0.000,"rate_limit":"","uct":"","uht":"","urt":"","tls":"","bytes_in":72,"bytes_out":1024,"proto":"HTTP/1.1","cache":"","ct":"text/html","ubytes":"","city":"","asn":"","asn_org":"","country":""}',
    '{"ts":"2026-10-31T14:32:40+05:30","request_id":"dead","site_id":"2","host":"api.test","client_ip":"81.2.69.142","method":"GET","uri":"/v1/items","status":502,"bytes":157,"ua":"Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0","referer":"","hit":"","hit_action":"","route":"default","upstream":"127.0.0.1:9109","upstream_status":"502","rt":0.000,"rate_limit":"","uct":"-","uht":"-","urt":"0.000","tls":"","bytes_in":180,"bytes_out":320,"proto":"HTTP/1.1","cache":"","ct":"text/html","ubytes":"0","city":"London","asn":"","asn_org":"","country":"GB"}',
    '{"ts":"2026-10-31T14:32:41+05:30","request_id":"sqli","site_id":"1","host":"shop.test","client_ip":"149.101.100.7","method":"GET","uri":"/search/?q=1%27%20OR%201%3D1--","status":403,"bytes":828,"ua":"sqlmap/1.8 (https://sqlmap.org)","referer":"","hit":"","hit_action":"","route":"default","upstream":"","upstream_status":"","rt":0.001,"rate_limit":"","uct":"","uht":"","urt":"","tls":"","bytes_in":120,"bytes_out":1024,"proto":"HTTP/1.1","cache":"","ct":"text/html","ubytes":"","city":"","asn":"6167","asn_org":"CELLCO-PART","country":""}',
]
RULES = {"sqli": [{"id": "942100", "msg": "SQL Injection Attack Detected via libinjection"}, {"id": "949110", "msg": "Inbound Anomaly Score Exceeded"}]}


@pytest.fixture()
def agent(tmp_path, monkeypatch):
    monkeypatch.setenv("CONF_DIR", str(tmp_path / "sentinel"))
    monkeypatch.setenv("STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("NODE_DIR", str(tmp_path / "node"))
    monkeypatch.setenv("GUARDLYNX_URL", "https://gl.bank.local:8000")
    if "agent" in sys.modules:
        del sys.modules["agent"]
    return importlib.import_module("agent")


def test_rollup_dimensions_from_real_lines(agent):
    r = agent.Rollups()
    now = 1793358900.0
    for ln in LINES:
        d = json.loads(ln)
        r.add(d, RULES.get(d["request_id"], []), now)
    out = {b["site_id"]: b for b in r.drain()}
    s = out[1]
    assert s["requests"] == 5 and s["blocked"] == 2 and s["served_waf"] == 2 and s["served_cache"] == 1 and s["served_origin"] == 2
    assert s["cache_hit"] == 1 and s["cache_miss"] == 1 and s["cache_dynamic"] == 1 and s["cache_none"] == 2
    assert s["bytes_cached"] == 1687 and s["origin_requests"] == 2 and s["origin_failed"] == 0 and s["origin_bytes"] == 1770 + 1637
    assert s["uct_n"] == 2 and abs(s["uct_sum"] - 5.0) < 1e-6 and abs(s["uht_sum"] - 7.0) < 1e-6
    assert s["pageviews"] == 1 and s["html_2xx"] == 1 and s["visits"] == 2          # Chrome@89.160.20.112 and Safari@216.160.83.56
    D = s["dims"]
    assert D["cities"] == {"Linköping, SE": 2, "Milton, US": 1}
    assert D["asns"] == {"Bredband2 AB (29518)": 2, "AS209": 1, "CELLCO-PART (6167)": 1}
    assert D["cache"] == {"Dynamic": 1, "Miss": 1, "Hit": 1, "None": 2}
    assert D["content_types"] == {"html": 3, "css": 2}
    assert D["referers"] == {"www.google.com": 1, "None": 4}
    assert D["browsers"] == {"Chrome": 2, "MobileSafari": 1, "curl": 1, "sqlmap": 1}
    assert D["os"]["Windows"] == 2 and D["os"]["iOS"] == 1 and D["devices"] == {"Desktop": 2, "Mobile": 1, "Bot": 2}
    assert D["http_versions"] == {"HTTP/1.1": 5} and D["tls"] == {"none": 5} and D["methods"] == {"GET": 5}
    assert D["ips"]["89.160.20.112"] == 2 and D["hosts"] == {"shop.test": 5}
    assert D["origin_status"] == {"200": 2} and D["origin_ips"] == {"127.0.0.1": 2}
    assert D["mit_paths"] == {"/": 1, "/search/": 1} and D["mit_ips"] == {"127.0.0.1": 1, "149.101.100.7": 1}
    assert D["cached_paths"] == {"/common/assets/css/theme.css": 1} and D["cached_ct"] == {"css": 1}
    assert D["uncached_ct"] == {"html": 3, "css": 1}
    assert D["paths_bytes"]["/common/assets/css/theme.css"] == 1687 * 2
    assert D["products"] == {"bot": 1, "managed": 1} and D["actions"] == {"block": 2}
    ep = s["endpoints"]["/common/assets/css/theme.css"]
    assert ep[0] == 2 and ep[1] == 1 and ep[6] == 1687 * 2 and abs(ep[2] - 3.0) < 1e-6
    # api.test: origin connection failed (connect time "-", upstream 502)
    a = out[2]
    assert a["origin_requests"] == 1 and a["origin_failed"] == 1 and a["served_origin"] == 1 and a["s5xx"] == 1
    assert a["dims"]["origin_status"] == {"failed": 1} and a["dims"]["cities"] == {"London, GB": 1}
    assert a["endpoints"]["/v1/items"][5] == 1
    assert json.loads(json.dumps(out))                                # ships as JSON


def test_user_agent_classifier(agent):
    p = agent.parse_ua
    assert p("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0") == ("Edge", "Windows", "Desktop")
    assert p("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36") == ("ChromeMobile", "Android", "Mobile")
    assert p("Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1") == ("MobileSafari", "iOS", "Tablet")
    assert p("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15") == ("Safari", "MacOSX", "Desktop")
    assert p("Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36") == ("Chrome", "ChromeOS", "Desktop")
    assert p("Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0") == ("Firefox", "Linux", "Desktop")
    assert p("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)") == ("GoogleBot", agent.UNKNOWN, "Bot")
    assert p("Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)") == ("BingBot", agent.UNKNOWN, "Bot")
    assert p("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/147.0 Safari/537.36") == ("ChromeHeadless", "Linux", "Bot")
    assert p("python-requests/2.32.3") == ("python-requests", agent.UNKNOWN, "Bot")
    assert p("SomeCrawler/1.0") == ("SomeCrawler", agent.UNKNOWN, "Bot")
    assert p("") == (agent.UNKNOWN, agent.UNKNOWN, "Bot") and p("-") == (agent.UNKNOWN, agent.UNKNOWN, "Bot")
    assert p("Opera/9.80 (Windows NT 6.1) Presto/2.12 Version/12.16") == ("Opera", "Windows", "Desktop")
    assert p("Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko") == ("IE", "Windows", "Desktop")


def test_helpers(agent):
    assert agent.content_type_key("text/html; charset=utf-8") == "html"
    assert agent.content_type_key("application/javascript") == "js" and agent.content_type_key("image/svg+xml") == "svg"
    assert agent.content_type_key("") == "Empty" and agent.content_type_key("application/x-protobuf") == "protobuf"
    assert agent.referer_host("https://www.google.com/search?q=x") == "www.google.com"
    assert agent.referer_host("") == "None" and agent.referer_host("-") == "None"
    assert agent.cache_status_key("HIT", False) == "Hit" and agent.cache_status_key("-", True) == "Dynamic"
    assert agent.cache_status_key("", False) == "None" and agent.cache_status_key("REVALIDATED", True) == "Revalidated"
    v = agent.Visits()
    assert v.is_new("1.2.3.4", "ua", 1000.0) and not v.is_new("1.2.3.4", "ua", 1500.0)
    assert not v.is_new("1.2.3.4", "ua", 1500.0 + 1700) and v.is_new("1.2.3.4", "ua", 1500.0 + 1700 + 1900)
    assert v.is_new("1.2.3.4", "other-ua", 1000.0)
    assert agent._last_time("0.010, -") is None and agent._last_time("0.010, 0.020") == 0.020


def test_node_include_with_city_and_asn(agent):
    geo = {"loaded": True, "file": "/etc/nginx/geoip/GeoLite2-Country.mmdb", "schema": ["country", "iso_code"],
           "databases": {"country": {"file": "/etc/nginx/geoip/GeoLite2-Country.mmdb"},
                         "city": {"file": "/etc/nginx/geoip/GeoLite2-City.mmdb", "city_schema": ["city", "names", "en"]},
                         "asn": {"file": "/etc/nginx/geoip/GeoLite2-ASN.mmdb",
                                 "asn_schema": {"number": ["autonomous_system_number"], "org": ["autonomous_system_organization"]}}}}
    conf = agent.node_http_conf(geo)
    assert "geoip2 /etc/nginx/geoip/GeoLite2-City.mmdb {\n    $sentinel_geo_city source=$remote_addr city names en;" in conf
    assert "$sentinel_geo_asn source=$remote_addr autonomous_system_number;" in conf
    assert "$sentinel_geo_asn_org source=$remote_addr autonomous_system_organization;" in conf
    # a City database alone gives country + city from one file; no ASN → empty maps
    geo2 = {"loaded": True, "file": "/g/GeoLite2-City.mmdb", "schema": ["country", "iso_code"],
            "databases": {"country": None, "city": {"file": "/g/GeoLite2-City.mmdb", "city_schema": ["city", "names", "en"]}, "asn": None}}
    conf2 = agent.node_http_conf(geo2)
    assert conf2.count("geoip2 ") == 1 and "$sentinel_geo_city source=$remote_addr city names en;" in conf2
    assert 'map $remote_addr $sentinel_geo_asn { default ""; }' in conf2
    none = agent.node_http_conf(None)
    for v in ("sentinel_geo_country", "sentinel_geo_city", "sentinel_geo_asn", "sentinel_geo_asn_org"):
        assert f"${v} {{ default \"\"; }}" in none


def test_mmdb_find_all_kinds(tmp_path):
    import mmdb
    from tests.test_waf_gateway_agent import write_mmdb
    write_mmdb(tmp_path / "GeoLite2-City.mmdb", [("81.2.69.0", 24, {"country": {"iso_code": "GB"}, "city": {"names": {"en": "London"}}})],
               {"database_type": "GeoLite2-City", "build_epoch": 1792695177})
    write_mmdb(tmp_path / "GeoLite2-ASN.mmdb", [("81.2.69.0", 24, {"autonomous_system_number": 20712, "autonomous_system_organization": "Andrews & Arnold"})],
               {"database_type": "GeoLite2-ASN", "build_epoch": 1792695177})
    found = mmdb.find_all([str(tmp_path / "GeoLite2-City.mmdb")])         # a file brings its folder's siblings
    assert found["country"] is None and found["city"]["kind"] == "city" and found["asn"]["kind"] == "asn"
    assert mmdb.inspect(str(tmp_path / "GeoLite2-ASN.mmdb"), ["81.2.69.142"])["probe"] == {"81.2.69.142": "AS20712 Andrews & Arnold"}


def test_cache_render_and_real_nginx():
    from waf_engine import gateway_render as G, cache_render as CR
    from tests.nginx_harness import nginx_test
    site = {"id": 7, "name": "s", "hostname": "shop.test", "mode": "enforce", "tls": False, "rules": [], "routes": [],
            "pools": [{"id": 1, "name": "default", "servers": [{"host": "127.0.0.1", "port": 9101, "scheme": "http"}]}],
            "default_pool_id": 1, "cert": None, "redirects": [], "acme": {},
            "cache": {"enabled": True, "ttl_s": 120, "extensions": ["css", "js", "png"], "generation": 3}}
    out = G.render({"sites": [site], "blocklist": [], "settings": {"node_local": True}})
    http, srv = out["files"]["http.conf"], out["files"]["sites/site-7.conf"]
    assert "proxy_cache_path /var/cache/sentinel-waf levels=1:2 keys_zone=sentinel_cache:64m max_size=2g" in http
    assert 'map $uri $s7_cache {\n    default off;\n    "~*\\.(css|js|png)$" sentinel_cache;\n}' in http
    assert "proxy_cache $s7_cache;" in srv and 'proxy_cache_key "g3|$scheme|$host|$request_uri";' in srv
    assert "proxy_cache_valid 200 301 302 120s;" in srv and "proxy_cache_revalidate on;" in srv
    assert '"city":"$sentinel_city","asn":"$sentinel_asn","asn_org":"$sentinel_asn_org"' in http
    assert '"proto":"$server_protocol","cache":"$upstream_cache_status","ct":"$sent_http_content_type"' in http
    assert "map $sentinel_geo_city $sentinel_city { default $sentinel_geo_city; }" in http
    # cache off → no zone, no directives; older node (geo_dims false) defines the vars itself
    site2 = {**site, "cache": {"enabled": False}}
    out2 = G.render({"sites": [site2], "blocklist": [], "settings": {"node_local": True, "geo_dims": False}})
    assert "proxy_cache_path" not in out2["files"]["http.conf"] and "proxy_cache" not in out2["files"]["sites/site-7.conf"]
    assert 'map $remote_addr $sentinel_city { default ""; }' in out2["files"]["http.conf"]
    assert CR.clean_extensions(".CSS, js  woff2") == ["css", "js", "woff2"]
    with pytest.raises(ValueError):
        CR.clean_extensions(["c s"])
    with pytest.raises(ValueError):
        CR.clean_ttl(5)
    if not os.path.exists("/usr/sbin/nginx") and not os.path.exists("/usr/bin/nginx"):
        pytest.skip("nginx not installed")
    rc, text = nginx_test(out["files"])
    assert rc == 0, text
    rc, text = nginx_test(out2["files"], node_http="map $remote_addr $sentinel_geo_country { default \"\"; }\n")   # v8.8 node include
    assert rc == 0, text


def test_server_merge_and_kpis():
    from api.v1 import waf_gateway_api as W, waf_analytics_api as A
    d = W.merge_dims({"cities": {"a": 1}, "junk": {"x": 1}}, {"cities": {"a": 2, "b": 1}, "asns": {"AS1": 3}})
    assert d == {"cities": {"a": 3, "b": 1}, "asns": {"AS1": 3}}
    e = W.merge_endpoints({"/": [1, 1, 10.0, 0, 0, 0, 100, 5.0, 10.0]}, {"/": [2, 1, 20.0, 1, 0, 1, 50, 6.0, 20.0], "/x": [1, 0, 0, 0, 0, 0, 9, 1.0, 0]})
    assert e["/"] == [3, 2, 30.0, 1, 0, 1, 150, 11.0, 20.0] and e["/x"][6] == 9

    class Row:
        def __init__(self, **kw):
            self.__dict__.update(kw)

        def __getattr__(self, n):
            return 0
    hist = [0] * A.NB
    hist[3] = 50                      # 50 requests in (50, 100] ms
    hist[5] = 50                      # 50 in (250, 500]
    row = Row(requests=100, served_cache=30, served_origin=60, served_waf=10, blocked=4, s5xx=2, origin_requests=60, origin_failed=3,
              rt_n=100, rt_sum=20000.0, rt_max=480.0, up_n=60, up_sum=6000.0, up_max=400.0, uct_n=60, uct_sum=120.0, uht_n=60, uht_sum=3000.0,
              **{f"h{i}": hist[i] for i in range(A.NB)}, **{f"u{i}": 0 for i in range(A.NB)})
    k = A.kpis_of(row)
    assert k["rt_p50"] == 100.0 and k["rt_p95"] == 475.0 and k["rt_p99"] == 495.0 and k["rt_avg"] == 200.0
    assert k["cache_hit_rate"] == round(100 * 30 / 90, 2) and k["mitigation_rate"] == 4.0 and k["s5xx_rate"] == 2.0
    assert k["origin_reachability"] == 95.0 and k["served_edge"] == 6
    assert (k["origin_connect_ms"], k["origin_wait_ms"], k["origin_transfer_ms"]) == (2.0, 48.0, 50.0)
    assert A.kpis_of(A._Zero())["rt_p50"] is None
