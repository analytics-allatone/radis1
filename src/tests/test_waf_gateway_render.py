"""WAF gateway configuration rendering (v8.8): variable concatenation, custom rules with a
query part, the undefined-variable self-check, node-independent bundles, ACME tokens —
checked with the real `nginx -t` when nginx + ModSecurity + CRS are installed.

    cd src && python -m pytest tests/test_waf_gateway_render.py -q
"""
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from waf_engine import gateway_render as G  # noqa: E402
from nginx_harness import nginx_available, nginx_test  # noqa: E402

needs_nginx = pytest.mark.skipif(not nginx_available(), reason="nginx with ModSecurity + CRS not installed")

POOL = {"id": 1, "name": "default", "servers": [{"host": "127.0.0.1", "port": 8099, "scheme": "http"}]}


def site(rules=(), routes=(), sid=5, host="netbanking.bank.in", acme=None, mode="enforce"):
    return {"id": sid, "name": host, "hostname": host, "mode": mode, "tls": False, "rules": list(rules),
            "pools": [POOL], "routes": list(routes), "default_pool_id": 1, "cert": None, "redirects": [],
            "acme": acme or {}}


def custom(pattern, name=None, action="block"):
    return {"kind": "custom", "name": name or pattern, "action": action, "enabled": True, "config": {"pattern": pattern}}


QUERY_PATTERNS = ["/?file=../../../../etc/shadow", "*?id=*'*", "/search?q=*<script>*", "/a.b/c?x=(1)[2]{3}|$^+.*",
                  "/x?y=\"q\";z=#1\\2", "/login.php?user=admin&pass=*"]


def test_validate_custom_pattern():
    for ok in QUERY_PATTERNS + ["/admin/*", "/x/*.php", "/"]:
        assert G.validate_custom_pattern(ok) == ok
    for bad, why in (("", "empty"), ("admin", "start with"), ("/a b", "spaces"), ("*.php", "path pattern must start"),
                     ("/" + "a" * 600, "longer")):
        with pytest.raises(ValueError, match=why):
            G.validate_custom_pattern(bad)
    with pytest.raises(ValueError, match="query"):
        G.validate_path_glob("/a?b=1")


def test_query_pattern_semantics():
    rx = re.compile(G._query_glob_to_regex("/?file=../../../../etc/shadow"), re.I)
    assert rx.match("/?file=../../../../etc/shadow")
    assert not rx.match("/?file=../../../../etc/shadow&x=1")      # anchored unless it ends with *
    assert rx.match("/?lang=en&file=../../../../etc/shadow")     # the parameter may come later in the query
    assert not rx.match("/?file=readme")
    rx = re.compile(G._query_glob_to_regex("*?id=*'*"), re.I)
    assert rx.match("/products?id=1'") and rx.match("/a/b?x=1&id=2' or 1=1")
    assert not rx.match("/products?id=1")


def test_variables_are_braced_when_concatenated():
    assert G._cat("$a", "0", "$b", "${c}") == "${a}0${b}${c}"


def test_regression_custom_rule_with_bot_rule_disabled():
    """v8.7 rendered "$s5_custom_hit0" (custom rule on, bot rule off) → nginx -t failed forever."""
    out = G.render({"sites": [site([custom("/admin/*")])], "blocklist": [], "settings": {}})
    http = out["files"]["http.conf"]
    assert "$s5_custom_hit0" not in http and "${s5_custom_hit}0" in http
    assert G.undefined_variables(out["files"]) == []


def test_unconditional_route_after_conditional_one():
    routes = [{"id": 2, "position": 1, "name": "api", "enabled": True, "match": {"path_prefix": "/api/"}, "action": "forward",
               "pool_id": 1, "options": {}},
              {"id": 3, "position": 2, "name": "all", "enabled": True, "match": {}, "action": "forward", "pool_id": 1, "options": {}}]
    out = G.render({"sites": [site(routes=routes)], "blocklist": [], "settings": {}})
    assert 'map "${s5_r2}1" $s5_route {' in out["files"]["http.conf"]


def test_self_check_finds_undefined_variables():
    files = {"http.conf": 'map $remote_addr $known {\n    default 0;\n    "~^/a$" 1;\n}\n'
                          'map "$known$unknown_x" $y {\n    default $also_missing;\n    "~(?<cap>x)" $cap;\n}\n'
                          'geoip2 /x.mmdb {\n    $geo_c source=$remote_addr country iso_code;\n}\nset $s $geo_c$arg_id$1;\n',
             "modsec/site-1.conf": "SecAction \"id:1,setvar:tx.$nothing\"\n"}
    missing = G.undefined_variables(files)
    assert missing == ["$unknown_x (in http.conf)", "$also_missing (in http.conf)"]


def test_render_refuses_a_config_with_undefined_variables(monkeypatch):
    real = G.undefined_variables
    monkeypatch.setattr(G, "undefined_variables", lambda f, extra=(): real({**f, "x.conf": "set $a $nope;\n"}, extra))
    with pytest.raises(G.RenderError, match=r"\$nope"):
        G.render({"sites": [site()], "blocklist": [], "settings": {}})


def test_invalid_stored_pattern_is_skipped_consistently():
    out = G.render({"sites": [site([custom("admin bad"), custom("/ok/*")])], "blocklist": [], "settings": {}})
    assert any("custom rule 'admin bad' skipped" in w for w in out["warnings"])
    http = out["files"]["http.conf"]
    assert r'"~^\\/ok\\/" 1;' in http and G.undefined_variables(out["files"]) == []


def test_node_local_bundle_is_node_independent_and_carries_acme_tokens():
    s = site([custom(p) for p in QUERY_PATTERNS] + [{"kind": "geo_block", "name": "geo", "action": "block", "enabled": True,
                                                     "config": {"countries": ["KP", "RU"]}}],
             acme={"tokABCDEFGH_123-x": "tokABCDEFGH_123-x.thumbPRINT_-9", "bad token!": "x"})
    a = G.render({"sites": [s], "blocklist": [], "settings": {"node_local": True, "control_url": "http://10.0.0.1:8000"}})
    b = G.render({"sites": [s], "blocklist": [], "settings": {"node_local": True, "control_url": "https://gl.bank.local"}})
    assert a["version"] == b["version"]                       # every node of a group runs the same bundle
    http, srv = a["files"]["http.conf"], a["files"]["sites/site-5.conf"]
    assert "include /etc/nginx/sentinel-node/http.conf;" in http
    assert "    KP 1;" in http and not any("GeoLite2" in w for w in a["warnings"])
    assert 'return 200 "tokABCDEFGH_123-x.thumbPRINT_-9";' in srv and "bad token" not in srv
    assert "include /etc/nginx/sentinel-node/acme.conf;" in srv
    assert "map $request_uri $s5_custom {" in http


@needs_nginx
@pytest.mark.parametrize("node_local", [True, False])
def test_real_nginx_accepts_query_patterns_metacharacters_and_acme(node_local):
    routes = [{"id": 2, "position": 1, "name": "api", "enabled": True, "match": {"path_prefix": "/api/", "methods": ["POST"]},
               "action": "forward", "pool_id": 1, "options": {}},
              {"id": 3, "position": 2, "name": "all", "enabled": True, "match": {}, "action": "forward", "pool_id": 1, "options": {}}]
    rules = [custom(p) for p in QUERY_PATTERNS + ["/admin/*", "/x/*.php"]] + [
        {"kind": "geo_block", "name": "geo", "action": "block", "enabled": True, "config": {"countries": ["GB"]}},
        {"kind": "rate_limit", "name": "rl", "action": "block", "enabled": True, "config": {"requests": 10, "per_seconds": 60, "path": "/login.php"}},
        {"kind": "bot", "name": "bot", "action": "off", "enabled": True, "config": {}}]
    out = G.render({"sites": [site(rules, routes, acme={"tokABCDEFGH_123-x": "tokABCDEFGH_123-x.thumb_-1"})],
                    "blocklist": ["1.2.3.4"], "settings": {"node_local": node_local, "control_url": "http://127.0.0.1:9"}})
    rc, text = nginx_test(out["files"])
    assert rc == 0, text


@needs_nginx
def test_real_nginx_rejected_the_v87_concatenation():
    """The harness itself is able to see the customer's failure."""
    out = G.render({"sites": [site([custom("/admin/*")])], "blocklist": [], "settings": {"node_local": True}})
    files = dict(out["files"])
    files["http.conf"] = files["http.conf"].replace("${s5_custom_hit}0", "$s5_custom_hit0")
    rc, text = nginx_test(files)
    assert rc != 0 and 'unknown "s5_custom_hit0" variable' in text
