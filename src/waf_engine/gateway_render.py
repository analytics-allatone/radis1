"""Render the WAF gateway configuration (nginx + ModSecurity/OWASP CRS) from
RADIS policy. Pure function: data in, {relative path: file content} out.

Layout written by the gateway agent under /etc/nginx/sentinel/:
    http.conf               log format, global maps (bot UAs, blocklist), zones, upstreams, per-site maps
    sites/site-<id>.conf    server blocks (port 80 + 443) with routing
    modsec/base.conf        ModSecurity engine settings shared by all sites
    modsec/site-<id>.conf   per-site engine mode + CRS with per-category actions
    modsec/glx-<cat>.conf   v9.6.1: RADIS's own rules per category (waf_engine/extra_rules.py)
    certs/site-<id>.pem     fullchain;  certs/site-<id>.key  private key
    (block page is returned inline with the request id)

Decisions per request, in order:
  1. IP allow list (site)        → skips every check below (and ModSecurity)
  2. RADIS blocklist (global), IP deny list, geo block, custom path rule, bad-bot UA
                                  → 403 when the site enforces and that rule's action is block/challenge
  3. rate limit                   → 429 (dry-run when monitoring / action alert)
  4. ModSecurity + OWASP CRS      → 403 by anomaly score; per-category block / alert / off
  5. routing                      → first matching route: forward / redirect / respond / maintenance
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Optional

from waf_engine import routing as R
from waf_engine import extra_rules as XR
from utils import glx_captcha as CAP

CAPTCHA_PATH = "/.glx/captcha"

CRS_RULES = "/usr/share/modsecurity-crs/rules"
ALLOW_INLINE_MAX = 200          # v9.1: longer site allow lists are rendered as a @ipMatchFromFile file
CRS_SETUP_DEFAULTS = "/etc/modsecurity/crs/crs-setup.conf"

# managed category → CRS rule files (by family number) and id ranges
# v9.6.1: "glx-<category>" is RADIS's own rule file for the category (waf_engine/extra_rules.py),
# included right after the category's CRS families so the per-category action applies to it too
CATEGORY_FAMILIES = {
    "scanner": ["913", "glx-scanner"],
    "protocol": ["920", "921", "943", "glx-protocol"],
    "lfi": ["930", "931", "glx-lfi"],
    "rce": ["932", "933", "934", "944", "glx-rce"],
    "xss": ["941", "glx-xss"],
    "sqli": ["942", "glx-sqli"],
    "ssrf": ["glx-ssrf"],
}
FAMILY_FILES = {
    "901": "REQUEST-901-INITIALIZATION.conf", "905": "REQUEST-905-COMMON-EXCEPTIONS.conf",
    "910": "REQUEST-910-IP-REPUTATION.conf", "911": "REQUEST-911-METHOD-ENFORCEMENT.conf",
    "912": "REQUEST-912-DOS-PROTECTION.conf", "913": "REQUEST-913-SCANNER-DETECTION.conf",
    "920": "REQUEST-920-PROTOCOL-ENFORCEMENT.conf", "921": "REQUEST-921-PROTOCOL-ATTACK.conf",
    "930": "REQUEST-930-APPLICATION-ATTACK-LFI.conf", "931": "REQUEST-931-APPLICATION-ATTACK-RFI.conf",
    "932": "REQUEST-932-APPLICATION-ATTACK-RCE.conf", "933": "REQUEST-933-APPLICATION-ATTACK-PHP.conf",
    "934": "REQUEST-934-APPLICATION-ATTACK-NODEJS.conf", "941": "REQUEST-941-APPLICATION-ATTACK-XSS.conf",
    "942": "REQUEST-942-APPLICATION-ATTACK-SQLI.conf", "943": "REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf",
    "944": "REQUEST-944-APPLICATION-ATTACK-JAVA.conf", "949": "REQUEST-949-BLOCKING-EVALUATION.conf",
    "950": "RESPONSE-950-DATA-LEAKAGES.conf", "951": "RESPONSE-951-DATA-LEAKAGES-SQL.conf",
    "952": "RESPONSE-952-DATA-LEAKAGES-JAVA.conf", "953": "RESPONSE-953-DATA-LEAKAGES-PHP.conf",
    "954": "RESPONSE-954-DATA-LEAKAGES-IIS.conf", "959": "RESPONSE-959-BLOCKING-EVALUATION.conf",
    "980": "RESPONSE-980-CORRELATION.conf",
}
REQUEST_ORDER = ["901", "905", "910", "911", "912", "913", "glx-scanner", "920", "921", "glx-protocol", "930", "931",
                 "glx-lfi", "932", "933", "934", "941", "glx-xss", "942", "glx-sqli", "943", "944", "glx-rce", "glx-ssrf"]
FAMILY_CATEGORY = {f: c for c, fs in CATEGORY_FAMILIES.items() for f in fs}

# User agents of automation tooling treated as "bad bots" (the bot category)
BOT_UA = [r"python-requests", r"python-urllib", r"aiohttp", r"httpx", r"go-http-client", r"curl/",
          r"wget/", r"libwww-perl", r"java/\d", r"okhttp", r"scrapy", r"headlesschrome", r"phantomjs",
          r"zgrab", r"masscan", r"httpclient", r"node-fetch", r"axios/"]


_ACME_TOKEN = re.compile(r"^[A-Za-z0-9_-]{8,256}$")


class RenderError(ValueError):
    """The rendered configuration failed the self-check — never ship it to a gateway."""


def _cat(*items: str) -> str:
    """Concatenate variables and literals for a map source. Variables are written as
    ${name}: "$a" + "0" would otherwise read as the unknown variable $a0 (the
    `unknown "s5_custom_hit0" variable` that made gateways reject every update)."""
    return "".join("${" + x[1:] + "}" if x.startswith("$") and not x.startswith("${") else x for x in items)


CUSTOM_MAX = 512
_PATTERN_OK = re.compile(r"^[\x21-\x7e]+$")       # printable ASCII, no spaces / control characters


def validate_custom_pattern(pat) -> str:
    """A custom rule pattern: a path glob ("/admin/*", "/x/*.php") optionally with a
    query part ("/?file=../../etc/shadow", "*?id=*'*"). '*' is the only wildcard; every
    other character is literal. Returns the pattern; raises ValueError with the reason."""
    pat = str(pat or "").strip()
    if not pat:
        raise ValueError("the pattern is empty")
    if len(pat) > CUSTOM_MAX:
        raise ValueError(f"the pattern is longer than {CUSTOM_MAX} characters")
    if not _PATTERN_OK.match(pat):
        raise ValueError("the pattern may not contain spaces or control characters (write a space as %20)")
    if pat[0] not in "/*":
        raise ValueError("the pattern must start with / (or * for any path)")
    if "?" not in pat and pat.startswith("*"):
        raise ValueError("a path pattern must start with / — use *?name=value to match a query on any path")
    return pat


def validate_path_glob(pat) -> str:
    """Path-only glob (rate-limit path): like a custom pattern without a query part."""
    pat = validate_custom_pattern(pat)
    if "?" in pat:
        raise ValueError("a rate-limit path cannot contain a query string")
    return pat


def _query_glob_to_regex(p: str) -> str:
    """Pattern with a query part → regex over the raw $request_uri. '*' matches anything
    (slashes included); the query part may start at any parameter ("*?id=*" also matches
    "/x?a=1&id=2"); anchored at both ends unless the pattern ends with '*'."""
    path, query = p.split("?", 1)
    glob = lambda t: "".join(".*" if c == "*" else _esc_regex(c) for c in t)   # noqa: E731
    return "^" + glob(path) + r"\?(?:[^#]*&)?" + glob(query) + ("$" if not p.endswith("*") else "")


# ── self-check: every variable referenced must be defined ───────────────────
BUILTIN_VARS = {
    "args", "binary_remote_addr", "body_bytes_sent", "bytes_sent", "connection", "connection_requests",
    "upstream_cache_status",
    "content_length", "content_type", "document_root", "document_uri", "host", "hostname", "https", "is_args",
    "limit_req_status", "secure_link", "secure_link_expires", "msec", "nginx_version", "pid", "proxy_add_x_forwarded_for", "proxy_host", "proxy_port",
    "query_string", "realip_remote_addr", "remote_addr", "remote_port", "remote_user", "request", "request_body",
    "request_id", "request_length", "request_method", "request_time", "request_uri", "scheme", "server_addr",
    "server_name", "server_port", "server_protocol", "ssl_protocol", "ssl_cipher", "ssl_server_name", "status",
    "time_iso8601", "time_local", "uri", "upstream_addr", "upstream_status", "upstream_connect_time",
    "upstream_header_time", "upstream_response_time", "upstream_response_length", "upstream_bytes_received",
    "proxy_protocol_addr", "realpath_root", "limit_rate", "geoip2_data_country_code",
}
BUILTIN_PREFIXES = ("arg_", "http_", "sent_http_", "sent_trailer_", "cookie_", "upstream_http_",
                    "upstream_cookie_", "upstream_trailer_")
_REF = re.compile(r"(?<!\\)\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")


def undefined_variables(files: dict, extra_defined=()) -> list[str]:
    """nginx variables referenced in the rendered *.conf files (ModSecurity files
    excluded) that nothing defines — nginx -t would reject the configuration with
    `unknown "<name>" variable`. Map / geo keys are patterns, so only their values
    are checked."""
    defined = set(BUILTIN_VARS) | set(extra_defined)
    refs: list[tuple[str, str]] = []
    for path, content in files.items():
        if not path.endswith(".conf") or path.startswith("modsec/"):
            continue
        in_block = None                                   # "map" | "geo" | "geoip2"
        for raw in content.splitlines():
            ln = raw.strip()
            if not ln or ln.startswith("#"):
                continue
            m = re.match(r"^(map|geo)\s+(?:(\S+)\s+)?\$([A-Za-z_][A-Za-z0-9_]*)\s*\{(.*)\}$", ln)
            if m:                                         # one-line block: map $a $b { default $a; }
                defined.add(m.group(3))
                for chunk in [m.group(2) or ""] + [" ".join(_tokens(x)[1:]) for x in m.group(4).split(";")]:
                    refs += [(path, a or b) for a, b in _REF.findall(chunk)]
                continue
            m = re.match(r"^(map|geo)\s+(?:(\S+)\s+)?\$([A-Za-z_][A-Za-z0-9_]*)\s*\{$", ln)
            if m:
                defined.add(m.group(3))
                if m.group(2):
                    refs += [(path, a or b) for a, b in _REF.findall(m.group(2))]
                in_block = m.group(1)
                continue
            if re.match(r"^geoip2\s+\S+\s*\{$", ln):
                in_block = "geoip2"
                continue
            if in_block and ln == "}":
                in_block = None
                continue
            if in_block == "geoip2":
                m = re.match(r"^\$([A-Za-z_][A-Za-z0-9_]*)", ln)
                if m:
                    defined.add(m.group(1))
                continue
            if in_block in ("map", "geo"):
                parts = _tokens(ln.rstrip(";"))
                value = " ".join(parts[1:]) if len(parts) > 1 else ""
                if parts and parts[0] in ("default", "hostnames", "include", "volatile", "ranges", "proxy", "proxy_recursive"):
                    value = " ".join(parts[1:])
                refs += [(path, a or b) for a, b in _REF.findall(value)]
                for key in parts[:1]:                     # named captures in regex keys define variables
                    defined.update(re.findall(r"\(\?P?<([A-Za-z_][A-Za-z0-9_]*)>", key))
                continue
            m = re.match(r"^set\s+\$([A-Za-z_][A-Za-z0-9_]*)\s", ln)
            if m:
                defined.add(m.group(1))
            defined.update(re.findall(r"\(\?P?<([A-Za-z_][A-Za-z0-9_]*)>", ln))
            if ln.startswith(("log_format", "'")):
                pass
            refs += [(path, a or b) for a, b in _REF.findall(ln)]
    missing = []
    for path, name in refs:
        if name in defined or name.isdigit() or name.startswith(BUILTIN_PREFIXES) or re.match(r"^\d", name):
            continue
        item = f"${name} (in {path})"
        if item not in missing:
            missing.append(item)
    return missing


def _tokens(ln: str) -> list[str]:
    out, cur, q = [], "", None
    i = 0
    while i < len(ln):
        c = ln[i]
        if q:
            if c == "\\" and i + 1 < len(ln):
                cur += ln[i:i + 2]; i += 2; continue
            if c == q:
                q = None
            cur += c
        elif c in "\"'":
            q = c; cur += c
        elif c.isspace():
            if cur:
                out.append(cur); cur = ""
        else:
            cur += c
        i += 1
    if cur:
        out.append(cur)
    return out


def _esc_regex(s: str) -> str:
    return re.sub(r"([.^$*+?()\[\]{}|\\/])", r"\\\1", s)


def _glob_to_regex(p: str) -> str:
    """'/admin/*' → '^/admin/' ; '/x/*.php' → '^/x/[^/]*\\.php$'"""
    if p.endswith("/*") and "*" not in p[:-2]:
        return "^" + _esc_regex(p[:-1])
    out = "".join("[^/]*" if c == "*" else _esc_regex(c) for c in p)
    return "^" + out + ("$" if not p.endswith("*") else "")


def _q(s: str) -> str:
    """nginx double-quoted string."""
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _hvar(name: str) -> str:
    return "$http_" + name.lower().replace("-", "_")


def _rate(requests: int, per_seconds: int) -> str:
    per_min = max(1, round(requests * 60 / max(1, per_seconds)))
    return f"{per_min}r/m" if per_min < 600 else f"{max(1, round(per_min / 60))}r/s"


def server_addr(s: dict) -> str:
    host = f"[{s['host']}]" if ":" in s["host"] else s["host"]
    return f"{host}:{s['port']}"


def _server_line(s: dict, weight_mult: int = 1, max_fails: int = 3, fail_timeout: int = 30,
                 allow_backup: bool = True, down: bool = False) -> str:
    """One `server` directive. Per-server max_fails / fail_timeout_s (v8.9) override the
    pool's; `down` adds the flag the agent sets from a failed health probe."""
    parts = [f"server {server_addr(s)}", f"weight={max(1, s.get('weight', 1) * weight_mult)}",
             f"max_fails={int(s.get('max_fails', max_fails))}", f"fail_timeout={int(s.get('fail_timeout_s', fail_timeout))}s"]
    if s.get("backup") and allow_backup:
        parts.append("backup")
    if not s.get("enabled", True) or down:
        parts.append("down")
    return "    " + " ".join(parts) + ";"


UPSTREAM_INCLUDE_DIR = "/etc/nginx/sentinel-node/upstreams"


def upstream_name(site_prefix: str, pool: dict) -> str:
    """Pools linked to a shared backend group render ONE upstream (bg<id>) that every
    site using the group references; a site's own pool is s<site>_p<pool>."""
    if pool.get("backend_group_id"):
        return f"bg{int(pool['backend_group_id'])}"
    return f"{site_prefix}_p{pool['id']}"


def upstream_lines(name: str, pool: dict, include: bool, warnings: list, where: str) -> tuple[list[str], dict]:
    """The `upstream` block for a pool and its entry for upstreams.json (what the gateway
    agent needs to probe the origins and to write the node include file when `include`).
    Balancing: round_robin (weights) | least_conn | ip_hash | sticky_cookie (consistent hash
    on a cookie the gateway sets on the first response) | random (two choices, least_conn).
    Backup servers are not allowed by nginx with hash / random methods and are skipped."""
    servers = pool.get("servers") or []
    lb = pool.get("lb_method", "round_robin")
    if lb not in R.LB_METHODS:
        lb = "round_robin"
    backup_ok = lb not in R.LB_NO_BACKUP
    if not backup_ok and any(s.get("backup") for s in servers):
        warnings.append(f"{where}: backup servers are ignored with {R.LB_LABEL.get(lb, lb)}")
    used = [s for s in servers if not (s.get("backup") and not backup_ok)]
    out = []
    if lb == "sticky_cookie":
        # key = the cookie when the visitor has one, else a fresh random key the response sets
        out += [f"map $cookie_glx_{name} ${name}_sk {{", f"    default $cookie_glx_{name};",
                "    \"\" \"$remote_addr-$msec-$connection\";", "}",
                f"map $cookie_glx_{name} ${name}_sc {{", "    default \"\";",
                f"    \"\" \"glx_{name}=${name}_sk; Path=/; HttpOnly; SameSite=Lax\";", "}"]
    out.append(f"upstream {name} {{")
    if lb in ("least_conn", "ip_hash"):
        out.append(f"    {lb};")
    elif lb == "sticky_cookie":
        out.append(f"    hash ${name}_sk consistent;")
    elif lb == "random":
        out.append("    random two least_conn;")
    health = pool.get("health") or {}
    if include:
        out.append(f"    include {UPSTREAM_INCLUDE_DIR}/{name}.conf;    # server lines written by the node from its health probes")
    else:
        out += [_server_line(s, 1, pool.get("max_fails", 3), pool.get("fail_timeout_s", 30), backup_ok) for s in used]
    out += ["    keepalive 16;", "}"]
    entry = {"name": name, "scheme": R.pool_scheme(servers), "lb_method": lb, "include": include,
             "max_fails": int(pool.get("max_fails", 3)), "fail_timeout_s": int(pool.get("fail_timeout_s", 30)),
             "servers": [{"addr": server_addr(s), "host": s["host"], "port": s["port"], "weight": int(s.get("weight", 1)),
                          "backup": bool(s.get("backup")) and backup_ok, "enabled": bool(s.get("enabled", True)),
                          **({"max_fails": int(s["max_fails"])} if s.get("max_fails") is not None else {}),
                          **({"fail_timeout_s": int(s["fail_timeout_s"])} if s.get("fail_timeout_s") is not None else {})}
                         for s in used],
             "health": {**R.HEALTH_DEFAULTS, **health, "host": health.get("host") or pool.get("host_header_value")
                        if pool.get("host_header") == "custom" else health.get("host")} if health.get("enabled") else None,
             "sni_name": pool.get("sni_name"), "verify_origin_cert": bool(pool.get("verify_origin_cert"))}
    return out, entry


def render_upstream_include(entry: dict, down_addrs: set | frozenset = frozenset()) -> str:
    """The node include file for one upstream (written by the gateway agent): the server
    lines with `down` added for origins whose health probe failed. When EVERY usable
    origin failed, none is marked down — nginx would answer 502 for "no live upstreams",
    so the origins keep getting requests and nginx's own passive checks decide."""
    lines = ["# written by the RADIS gateway agent from the bundle's upstreams.json + this node's health probes"]
    servers = entry.get("servers") or []
    primaries = [s for s in servers if s.get("enabled", True) and not s.get("backup")]
    downs = {a for a in down_addrs if any(x["addr"] == a for x in servers)}
    if primaries and all(s["addr"] in downs for s in primaries) and not any(
            s.get("enabled", True) and s.get("backup") and s["addr"] not in downs for s in servers):
        lines.append("# every origin fails its health probe — none marked down so requests still reach them")
        downs = set()
    for s in servers:
        sd = {"host": s["host"], "port": s["port"], "weight": s.get("weight", 1), "backup": s.get("backup"),
              "enabled": s.get("enabled", True), **{k: s[k] for k in ("max_fails", "fail_timeout_s") if k in s}}
        lines.append(_server_line(sd, 1, entry.get("max_fails", 3), entry.get("fail_timeout_s", 30), True,
                                  down=s["addr"] in downs))
    return "\n".join(lines) + "\n"


def _rule_action(rules: list[dict], kind: str) -> Optional[str]:
    """effective action of a site rule kind: None when disabled/absent (a category added after
    the site was created, e.g. ssrf in v9.6.1, uses its default until the site has a rule row)."""
    r = next((x for x in rules if x["kind"] == kind), None)
    if r is None:
        return XR.CATEGORY_DEFAULT.get(kind)
    if not r.get("enabled") or r.get("action") == "off":
        return None
    return r["action"]


def _family_include(fam: str) -> str:
    if fam.startswith("glx-"):
        return XR.include_line(fam[4:])
    return f"Include {CRS_RULES}/{FAMILY_FILES[fam]}"


def _family_ids(fam: str) -> str:
    return XR.id_range(fam[4:]) if fam.startswith("glx-") else f"{fam}000-{fam}999"


_ADDR = __import__("re").compile(r"^[0-9A-Fa-f:.]+(/\d{1,3})?$")


def pp_lines(st: dict, https: bool) -> list[str]:
    """v9.5 LB pair: the extra PROXY-protocol listener of a site server block and the real client
    address from the PROXY header — trusted ONLY from the LB pair's addresses (server level, so it
    replaces the node's X-Forwarded-For trust for these sites)."""
    pp = st.get("proxy_protocol") or {}
    srcs = [a for a in (pp.get("from") or []) if _ADDR.match(str(a))]
    if not pp or not srcs:
        return []
    port = int(pp.get("https" if https else "http") or (8443 if https else 8080))
    return ([f"    listen {port} ssl proxy_protocol;" if https else f"    listen {port} proxy_protocol;"]
            + [f"    set_real_ip_from {a};" for a in srcs] + ["    real_ip_header proxy_protocol;"])


def render_lb(data: dict) -> dict:
    """v9.5: the bundle of a RADIS LB pair node — nginx stream (TCP) proxy on 80 / 443 to the
    group's serving WAF nodes on their PROXY-protocol ports (8080 / 8443), client address kept in the
    PROXY header, the same client to the same node (hash $remote_addr consistent), passive health
    (max_fails / fail_timeout). data = {"group", "upstreams": [{"name", "ip"}], "pp_http", "pp_https",
    "listen_http", "listen_https"}."""
    ups = [u for u in (data.get("upstreams") or []) if _ADDR.match(str(u.get("ip") or ""))]
    ph, ps = int(data.get("pp_http") or 8080), int(data.get("pp_https") or 8443)
    warnings = []
    lines = [f"# generated by GuardLynx — LB pair of WAF group {data.get('group')} (v9.5)",
             "# TCP pass-through: TLS ends on the WAF nodes; the client address travels in the PROXY protocol header"]
    for name, port in (("glx_http", ph), ("glx_https", ps)):
        lines += [f"upstream {name} {{", "    hash $remote_addr consistent;"]
        if ups:
            lines += [f"    server {u['ip']}:{port} max_fails=2 fail_timeout=10s;    # {str(u.get('name') or '')[:60]}" for u in ups]
        else:
            lines += ["    server 127.0.0.1:9 down;    # no WAF node is serving"]
        lines.append("}")
    if not ups:
        warnings.append("no WAF node of the group is serving: the LB pair refuses connections until one is")
    for port, name in ((int(data.get("listen_http") or 80), "glx_http"), (int(data.get("listen_https") or 443), "glx_https")):
        lines += ["server {", f"    listen {port};", f"    proxy_pass {name};", "    proxy_protocol on;",
                  "    proxy_connect_timeout 3s;", "    proxy_timeout 600s;", "    proxy_next_upstream on;",
                  "    proxy_next_upstream_tries 2;", "}"]
    files = {"stream/lb.conf": "\n".join(lines) + "\n", "http.conf": "# LB pair node: no HTTP sites\n"}
    version = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()[:16]
    return {"files": files, "warnings": warnings, "version": version}


def render(data: dict) -> dict[str, str]:
    """data = {
        "sites": [{id, name, hostname, mode, tls, rules: [...], pools: [...], routes: [...],
                   default_pool_id, cert: {fullchain, key} | None}],
        "blocklist": ["1.2.3.4", ...],
        "settings": {listen_http, listen_https, control_url, geoip_db (path|None), version,
                     node_local (v8.8 gateways: GeoIP + ACME forwarding come from the node's
                     /etc/nginx/sentinel-node/{http,acme}.conf, so the bundle is node-independent),
                     geo_dims (v8.9 nodes, default true: city / ASN come from the node include)}
    }
    A site may carry "cache": {enabled, ttl_s, extensions, generation} — the static-asset
    cache (waf_engine/cache_render.py).
                     upstream_includes (v8.9 gateways: pools with an active health check take their
                     server lines from /etc/nginx/sentinel-node/upstreams/<name>.conf, which the
                     node writes from upstreams.json + its probes — health never enters the bundle)}
    }
    Pools may carry backend_group_id (shared backend group → one upstream bg<id> for every
    site using it) and health (active probe settings, see routing.validate_health).
    A site may carry "acme": {token: key_authorization} — outstanding HTTP-01 challenges
    answered by every node itself (node_local only)."""
    st = {"listen_http": 80, "listen_https": 443, "control_url": None, "geoip_db": None,
          "paranoia": 1, "inbound_threshold": 5, **(data.get("settings") or {})}
    files: dict[str, str] = {}
    warnings: list[str] = []
    upstream_includes = bool(st.get("upstream_includes"))
    captcha_ok = bool(st.get("captcha"))                  # v9.6.3: the gateway runs the CAPTCHA verifier
    captcha_port = int(st.get("captcha_port") or 8082)
    captcha_sites: dict = {}
    upstreams: dict[str, dict] = {}                     # name → upstreams.json entry (shared ones once)

    http = [
        "# generated by GuardLynx — do not edit; changes are overwritten on the next sync",
        "# per-request fields set inside each site's server block; defined here with empty",
        "# defaults so the log_format is valid even when this node serves no site",
        "map $host $sentinel_site { default \"\"; }",
        "map $host $sentinel_hit { default \"\"; }",
        "map $host $sentinel_hit_action { default \"\"; }",
        "map $host $sentinel_route { default \"\"; }",
        "log_format sentinel_json escape=json '{'",
        "  '\"ts\":\"$time_iso8601\",\"request_id\":\"$request_id\",\"site_id\":\"$sentinel_site\",'",
        "  '\"host\":\"$host\",\"client_ip\":\"$remote_addr\",\"method\":\"$request_method\",'",
        "  '\"uri\":\"$request_uri\",\"status\":$status,\"bytes\":$body_bytes_sent,'",
        "  '\"ua\":\"$http_user_agent\",\"referer\":\"$http_referer\",\"hit\":\"$sentinel_hit\",'",
        "  '\"hit_action\":\"$sentinel_hit_action\",\"route\":\"$sentinel_route\",\"upstream\":\"$upstream_addr\",'",
        "  '\"upstream_status\":\"$upstream_status\",\"rt\":$request_time,\"rate_limit\":\"$limit_req_status\",'",
        "  '\"uct\":\"$upstream_connect_time\",\"uht\":\"$upstream_header_time\",\"urt\":\"$upstream_response_time\",\"tls\":\"$ssl_protocol\",'",
        "  '\"bytes_in\":$request_length,\"bytes_out\":$bytes_sent,'",
        # v8.9 analytics dimensions: HTTP version, cache status, content type, origin bytes, city, ASN
        "  '\"proto\":\"$server_protocol\",\"cache\":\"$upstream_cache_status\",\"ct\":\"$sent_http_content_type\",'",
        "  '\"ubytes\":\"$upstream_bytes_received\",\"city\":\"$sentinel_city\",\"asn\":\"$sentinel_asn\",\"asn_org\":\"$sentinel_asn_org\",'",
        "  '\"country\":\"$sentinel_country\"'",
        "'}';",
        "",
        "# RADIS global blocklist (Response → Block IP, drill-down Block buttons)",
        "geo $sentinel_blocklisted {",
        "    default 0;",
    ]
    for ip in sorted(set(data.get("blocklist") or [])):
        http.append(f"    {ip} 1;")
    http += ["}", "",
             "# automation tooling (bad-bot category)",
             "map $http_user_agent $sentinel_bad_ua {",
             "    default 0;",
             "    \"\" 1;"]
    for ua in BOT_UA:
        http.append(f"    {_q('~*' + ua)} 1;")
    http += ["}", ""]
    node_local = bool(st.get("node_local"))
    # v8.9 nodes define $sentinel_geo_city / _asn / _asn_org in their include (City + ASN
    # databases); for older nodes (geo_dims false) the bundle defines them empty itself.
    geo_dims = node_local and bool(st.get("geo_dims", True))
    if node_local:
        # v8.8 gateways: the node writes /etc/nginx/sentinel-node/http.conf itself — its GeoIP
        # database (any path, Country or City, $sentinel_geo_country) and trusted proxies — so
        # every node of a group runs a byte-identical bundle whatever its local files are.
        http = http[:1] + ["include /etc/nginx/sentinel-node/http.conf;"] + http[1:]
        http += ["map $sentinel_geo_country $sentinel_country { default $sentinel_geo_country; }"]
    elif st["geoip_db"]:
        http += [f"geoip2 {st['geoip_db']} {{",
                 "    $sentinel_geo_country country iso_code;",
                 "}",
                 "map $sentinel_geo_country $sentinel_country { default $sentinel_geo_country; }"]
    else:
        http += ["map $remote_addr $sentinel_country { default \"\"; }"]
    if geo_dims:
        http += ["map $sentinel_geo_city $sentinel_city { default $sentinel_geo_city; }",
                 "map $sentinel_geo_asn $sentinel_asn { default $sentinel_geo_asn; }",
                 "map $sentinel_geo_asn_org $sentinel_asn_org { default $sentinel_geo_asn_org; }", ""]
    else:
        http += ["# city / ASN need a v8.9 gateway (City + ASN databases in its node include)",
                 "map $remote_addr $sentinel_city { default \"\"; }",
                 "map $remote_addr $sentinel_asn { default \"\"; }",
                 "map $remote_addr $sentinel_asn_org { default \"\"; }", ""]
    from waf_engine import cache_render as CR
    http += CR.zone_lines(data.get("sites") or [])

    for site in data.get("sites") or []:
        sid = site["id"]
        p = f"s{sid}"
        rules = site.get("rules") or []
        mode = site.get("mode", "monitor")
        enforce = mode == "enforce"
        pools = {x["id"]: x for x in site.get("pools") or []}
        http.append(f"# ── site {sid}: {site['hostname']} ({mode}) " + "─" * 20)

        # 1. allow list (bypass) / deny list
        acl = next((r for r in rules if r["kind"] == "ip_acl" and r.get("enabled")), None)
        allow = (acl or {}).get("config", {}).get("allow") or []
        deny = (acl or {}).get("config", {}).get("deny") or []
        http += [f"geo ${p}_allow {{", "    default 0;"] + [f"    {c} 1;" for c in allow] + ["}"]
        http += [f"geo ${p}_denylist {{", "    default 0;"] + [f"    {c} 1;" for c in deny] + ["}"]

        # 2. geo block
        geo_act = _rule_action(rules, "geo_block")
        countries = next((r for r in rules if r["kind"] == "geo_block"), {}).get("config", {}).get("countries") or []
        geo_on = node_local or bool(st["geoip_db"])
        if geo_act and countries and not geo_on:
            warnings.append(f"{site['hostname']}: geo block for {', '.join(countries)} needs a GeoLite2 "
                            "country database on the gateway — not enforced")
        http += [f"map $sentinel_country ${p}_geo {{", "    default 0;"]
        if geo_act and geo_on:
            http += [f"    {c.upper()} 1;" for c in countries]
        http.append("}")

        # 3. custom path rules (block action → deny; alert → flag)
        # One filtered list feeds BOTH the maps and every reference to them, so a skipped
        # rule can never leave a dangling variable behind. Path patterns match the
        # normalised $uri; patterns with a query part ("/?file=../../etc/passwd",
        # "*?id=*'*") match the raw $request_uri, case-insensitively.
        customs = []
        for r in rules:
            if r["kind"] != "custom" or not r.get("enabled") or r.get("action") == "off":
                continue
            try:
                validate_custom_pattern((r.get("config") or {}).get("pattern"))
            except ValueError as e:
                warnings.append(f"{site['hostname']}: custom rule '{r.get('name')}' skipped — {e}")
                continue
            customs.append(r)
        path_rules = [(i, r) for i, r in enumerate(customs) if "?" not in r["config"]["pattern"]]
        query_rules = [(i, r) for i, r in enumerate(customs) if "?" in r["config"]["pattern"]]
        http += [f"map $uri ${p}_custom_p {{", "    default 0;"]
        for i, r in path_rules:
            http.append(f"    {_q('~' + _glob_to_regex(r['config']['pattern']))} {i + 1};")
        http.append("}")
        http += [f"map $request_uri ${p}_custom {{", f"    default ${p}_custom_p;"]
        for i, r in query_rules:
            http.append(f"    {_q('~*' + _query_glob_to_regex(r['config']['pattern']))} {i + 1};")
        http.append("}")
        exempt = []
        for r in customs:
            cond = str((r.get("config") or {}).get("condition") or "")
            m = re.match(r"src not in ([0-9a-fA-F:./]+)$", cond.strip())
            exempt += (r.get("config") or {}).get("exempt_cidrs") or ([m.group(1)] if m else [])
        http += [f"geo ${p}_custom_exempt {{", "    default 0;"] + [f"    {c} 1;" for c in sorted(set(exempt))] + ["}"]

        # combine nginx-level checks → hit kind + whether to deny
        bot_act = _rule_action(rules, "bot")
        checks = [("ip_blocklist", "$sentinel_blocklisted", "block"),
                  ("ip_acl", f"${p}_denylist", "block" if acl else None),
                  ("geo_block", f"${p}_geo", geo_act),
                  ("custom", f"${p}_custom_hit", "block" if customs else None),
                  ("bot", "$sentinel_bad_ua" if bot_act else "0", bot_act)]
        http += [f"map \"${{{p}_custom}}:${{{p}_custom_exempt}}\" ${p}_custom_hit {{",
                 "    default 0;", "    \"~^[1-9][0-9]*:0$\" 1;", "}"]
        key = _cat(f"${p}_allow", *(c[1] for c in checks))
        http.append(f"map \"{key}\" ${p}_hit {{")
        http.append("    default \"\";")
        http.append("    \"~^1\" \"\";")
        for i, (name, _, act) in enumerate(checks):
            if act:
                http.append(f"    \"~^0{'.' * i}1\" {name};")
        http.append("}")
        deny_names = [n for n, _, a in checks if a in ("block", "challenge")] if enforce else []
        http += [f"map ${p}_hit ${p}_deny {{", "    default 0;"] + [f"    {n} 1;" for n in deny_names] + ["}"]
        http += [f"map ${p}_hit ${p}_hit_action {{", "    default \"\";"]
        for n, _, a in checks:
            if a:
                http.append(f"    {n} {('block' if a == 'challenge' else a) if enforce else 'alert'};")
        http.append("}")

        # 4. rate limit
        rl = next((r for r in rules if r["kind"] == "rate_limit" and r.get("enabled") and r.get("action") != "off"), None)
        if rl:
            cfg = rl.get("config") or {}
            req, per = int(cfg.get("requests") or 100), int(cfg.get("per_seconds") or 60)
            path = cfg.get("path") or "/*"
            rx = _glob_to_regex(path) if path not in ("/*", "*", "/") else "^/"
            http += [f"map \"${p}_allow|$uri\" ${p}_rl_key {{", "    default \"\";",
                     f"    {_q('~^0' + chr(92) + '|' + rx[1:])} $binary_remote_addr;", "}",
                     f"limit_req_zone ${p}_rl_key zone={p}_rl:10m rate={_rate(req, per)};"]

        # 4b. CAPTCHA (v9.6.3): which paths ask for the pass, and whether this request has a valid one
        cap = next((r for r in rules if r["kind"] == "captcha" and r.get("enabled") and r.get("action") != "off"), None)
        if cap and not captcha_ok:
            warnings.append(f"{site['hostname']}: the CAPTCHA needs gateway 9.6.3 - this node does not ask for it until it is updated "
                            "(sudo bash update-gateway.sh on the gateway)")
            cap = None
        if cap and not enforce:
            warnings.append(f"{site['hostname']}: the CAPTCHA is not shown while the site is in {site.get('mode')} mode (it asks only in enforce mode)")
            cap = None
        if cap:
            ccfg = cap.get("config") or {}
            http += [f"map $uri ${p}_cap_path {{", "    default 0;",
                     f"    {_q('~^' + _esc_regex(CAPTCHA_PATH) + '$')} 0;",
                     "    \"~^/\\.well-known/acme-challenge/\" 0;"]
            for pat in ccfg.get("paths") or ["/*"]:
                rx = _glob_to_regex(pat) if pat not in ("/*", "*", "/") else "^/"
                http.append(f"    {_q('~' + rx)} 1;")
            http.append("}")
            # allow-listed clients are never asked; "" = no / bad pass, "0" = expired, "1" = valid
            http += [f"map \"${p}_allow:${p}_cap_path:$secure_link\" ${p}_cap_go {{", "    default 0;", "    \"~^0:1:0?$\" 1;", "}"]
            captcha_sites[str(sid)] = {"host": site["hostname"], "secret": ccfg["secret"], "ttl_s": int(ccfg.get("ttl_s") or 1800),
                                       "bind_ip": bool(ccfg.get("bind_ip", True)), "provider": ccfg.get("provider") or "builtin",
                                       "site_key": ccfg.get("site_key") or "", "provider_secret": ccfg.get("provider_secret") or "",
                                       "title": ccfg.get("title") or "", "text": ccfg.get("text") or ""}

        # 5. upstreams (a shared backend group is rendered once, on its first use)
        up_names: dict[int, str] = {}
        for pid, pool in pools.items():
            servers = pool.get("servers") or []
            if not servers:
                continue
            name = upstream_name(p, pool)
            up_names[pid] = name
            if name in upstreams:
                continue
            health_on = bool((pool.get("health") or {}).get("enabled"))
            if health_on and not upstream_includes:
                warnings.append(f"{site['hostname']} pool {pool['name']}: active health checks need gateway 8.9 — "
                                "this node only uses nginx's passive checks (max_fails) until it is updated")
            lines, entry = upstream_lines(name, pool, upstream_includes and health_on, warnings,
                                          f"{site['hostname']} pool {pool['name']}")
            http += lines
            upstreams[name] = entry
        for r in site.get("routes") or []:
            o = r.get("options") or {}
            if r.get("enabled") and r["action"] == "forward" and o.get("canary_pool_id"):
                prim, can = pools.get(r["pool_id"]), pools.get(o["canary_pool_id"])
                if prim and can and prim.get("servers") and can.get("servers"):
                    pct = int(o["canary_percent"])
                    http.append(f"upstream {p}_r{r['id']}_canary {{")
                    http += [_server_line(s, 100 - pct, prim.get("max_fails", 3), prim.get("fail_timeout_s", 30), False)
                             for s in prim["servers"] if not s.get("backup")]
                    http += [_server_line(s, pct, can.get("max_fails", 3), can.get("fail_timeout_s", 30), False)
                             for s in can["servers"] if not s.get("backup")]
                    http += ["    keepalive 16;", "}"]

        # 6. routing: per-route condition flags, first match wins
        active = [r for r in sorted(site.get("routes") or [], key=lambda x: (x["position"], x["id"])) if r.get("enabled")]
        flags = []
        for r in active:
            m = r.get("match") or {}
            rid = f"{p}_r{r['id']}"
            parts = []
            if m.get("path_prefix") or m.get("path_regex"):
                rx = "^" + _esc_regex(m["path_prefix"]) if m.get("path_prefix") else m["path_regex"]
                http += [f"map $uri ${rid}_p {{", "    default 0;", f"    {_q('~' + rx)} 1;", "}"]
                if m.get("path_prefix") and m.get("path_regex"):
                    http += [f"map $uri ${rid}_px {{", "    default 0;", f"    {_q('~' + m['path_regex'])} 1;", "}"]
                    parts.append(f"${rid}_px")
                parts.append(f"${rid}_p")
            if m.get("methods"):
                http += [f"map $request_method ${rid}_m {{", "    default 0;"] + [f"    {x} 1;" for x in m["methods"]] + ["}"]
                parts.append(f"${rid}_m")
            h = m.get("header")
            if h:
                hv = _hvar(h["name"])
                if h["mode"] == "present":
                    http += [f"map {hv} ${rid}_h {{", "    default 1;", "    \"\" 0;", "}"]
                elif h["mode"] == "regex":
                    http += [f"map {hv} ${rid}_h {{", "    default 0;", f"    {_q('~' + h['value'])} 1;", "}"]
                else:
                    http += [f"map {hv} ${rid}_h {{", "    default 0;", f"    {_q(h['value'])} 1;", "}"]
                parts.append(f"${rid}_h")
            q = m.get("query")
            if q:
                av = "$arg_" + q["name"]
                if q.get("value"):
                    http += [f"map {av} ${rid}_q {{", "    default 0;", f"    {_q(q['value'])} 1;", "}"]
                else:
                    http += [f"map {av} ${rid}_q {{", "    default 1;", "    \"\" 0;", "}"]
                parts.append(f"${rid}_q")
            if m.get("client_cidrs"):
                http += [f"geo ${rid}_c {{", "    default 0;"] + [f"    {c} 1;" for c in m["client_cidrs"]] + ["}"]
                parts.append(f"${rid}_c")
            if parts:
                http += [f"map \"{_cat(*parts)}\" ${rid} {{", "    default 0;", f"    {_q('1' * len(parts))} 1;", "}"]
                flags.append(f"${rid}")
            else:
                flags.append("1")                        # unconditional route
        http.append(f"map \"{_cat(*flags) or '0'}\" ${p}_route {{")
        http.append("    default \"default\";")
        for i, r in enumerate(active):
            http.append(f"    \"~^{'.' * i}1\" r{r['id']};")
        http += ["}", ""]

        # ── redirect rules (v8.7) ────────────────────────────────────────
        from waf_engine import redirects as RD
        rd_http, rd_srv, rd_warn = RD.compile_nginx(site.get("redirects") or [], p, node_local or bool(st["geoip_db"]))
        http += rd_http + ([""] if rd_http else [])
        warnings += [f"{site['hostname']}: {w}" for w in rd_warn]
        http += CR.http_lines(site, p)                       # static-asset cache maps (v8.9)

        # ── server blocks ───────────────────────────────────────────────
        cert = site.get("cert")
        tls = bool(site.get("tls")) and bool(cert)
        if site.get("tls") and not cert:
            warnings.append(f"{site['hostname']}: TLS is on but no active certificate — serving HTTP only")
        if cert:
            files[f"certs/site-{sid}.pem"] = cert["fullchain"]
            files[f"certs/site-{sid}.key"] = cert["key"]

        def common(srv: list[str]):
            srv += [f"    set $sentinel_site {sid};",
                    f"    set $sentinel_hit ${p}_hit;",
                    f"    set $sentinel_hit_action ${p}_hit_action;",
                    f"    set $sentinel_route ${p}_route;",
                    "    access_log /var/log/sentinel-waf/access.json sentinel_json;",
                    "    modsecurity on;",
                    f"    modsecurity_rules_file /etc/nginx/sentinel/modsec/site-{sid}.conf;",
                    "    modsecurity_transaction_id $request_id;",
                    "    add_header X-Request-ID $request_id always;"]
            # no error_page for 403: an internal redirect would make the ModSecurity
            # connector log the redirected request instead of the blocked one
            if rl:
                # first request + (n-1) burst = exactly n per window, then the refill rate
                srv.append(f"    limit_req zone={p}_rl burst={max(1, int((rl.get('config') or {}).get('requests') or 100) - 1)} nodelay;")
                srv.append("    limit_req_status 429;")
                if not enforce or rl.get("action") == "alert":
                    srv.append("    limit_req_dry_run on;")
            if cap:
                ccfg = cap.get("config") or {}
                # the pass: two cookies nginx verifies itself (expiry + client IP + host + the site's secret)
                srv += ["    secure_link $cookie_glxc_s,$cookie_glxc_e;",
                        f"    secure_link_md5 {_q(CAP.pass_expression(ccfg['secret'], bool(ccfg.get('bind_ip', True))))};",
                        f"    location = {CAPTCHA_PATH} {{",
                        "        limit_req zone=glx_cap burst=20 nodelay;",
                        "        limit_req_status 429;",
                        f"        proxy_pass http://127.0.0.1:{captcha_port};",
                        "        proxy_http_version 1.1;",
                        "        proxy_set_header Connection \"\";",
                        "        proxy_set_header Host $host;",
                        "        proxy_set_header X-Real-IP $remote_addr;",
                        "        proxy_set_header X-Forwarded-Proto $scheme;",
                        f"        proxy_set_header X-Glx-Site {sid};",
                        "        proxy_connect_timeout 3s;",
                        "        proxy_read_timeout 15s;",
                        "    }",
                        # asked by auth_request from the forwarding locations: 401 = no valid pass for a protected page
                        f"    location = /__{p}_capq {{",
                        "        internal;",
                        "        modsecurity off;",
                        "        access_log off;",
                        f"        if (${p}_cap) {{ return 401; }}",
                        "        return 204;",
                        "    }",
                        f"    location @{p}_capgo {{",
                        f"        return 302 {CAPTCHA_PATH}?r=$request_uri;",
                        "    }"]
            # v9.14.0 browser timing: the page script and the address it reports to, answered by nginx itself.
            # The beacon is one GET whose query string holds the times; the gateway agent reads it from the
            # access log and forwards it. The script is added before </head> of HTML answers (sub_filter in the
            # forwarding locations, which ask the origin for an uncompressed page so that it can be found).
            rum = bool(site.get("rum"))
            if rum:
                from apm import rum as RUM
                srv += [f"    location = {RUM.RUM_JS_PATH} {{",
                        "        modsecurity off;",
                        "        default_type application/javascript;",
                        "        add_header Cache-Control \"public, max-age=3600\" always;",
                        f"        return 200 {_q(RUM.script(RUM.RUM_PATH))};",
                        "    }",
                        f"    location = {RUM.RUM_PATH} {{",
                        "        modsecurity off;",
                        "        add_header Cache-Control \"no-store\" always;",
                        "        return 204;",
                        "    }"]
            # route dispatch
            srv.append("    location / {")
            srv.append("        default_type text/html;")
            srv.append(f"        if (${p}_deny) {{ return 403 {_q(BLOCK_INLINE)}; }}")
            if cap:
                # v9.6.4: only remembered here (while $uri is still the page that was asked for). The
                # redirect itself happens in the access phase of the forwarding location - after
                # ModSecurity and the rate limit - so an attack without a pass is blocked and
                # logged like any other instead of being answered with the challenge.
                srv.append(f"        set ${p}_cap ${p}_cap_go;")
            srv += ["    " + ln for ln in rd_srv]                 # redirect rules, after the deny check
            for r in active:
                o = r.get("options") or {}
                if r["action"] == "forward":
                    srv.append(f"        if (${p}_route = r{r['id']}) {{ rewrite ^ /__{p}_r{r['id']}$uri last; }}")
                elif r["action"] == "redirect":
                    tgt = o["url"].rstrip("/") + "$request_uri" if o.get("keep_path") else o["url"]
                    srv.append(f"        if (${p}_route = r{r['id']}) {{ return {o['code']} {tgt}; }}")
                else:
                    srv.append(f"        if (${p}_route = r{r['id']}) {{ rewrite ^ /__{p}_r{r['id']}$uri last; }}")
            srv += [f"        rewrite ^ /__{p}_default$uri last;", "    }"]

            def fwd(srv: list, name: str, upstream: Optional[str], pool: Optional[dict], r: Optional[dict]):
                # internal-only: reached by "rewrite ^ /__<name>$uri last" from location /
                srv += [f"    location ^~ /__{name}/ {{", "        internal;"]
                if cap:
                    srv += [f"        auth_request /__{p}_capq;", f"        error_page 401 = @{p}_capgo;"]
                if not upstream or not pool or not pool.get("servers"):
                    srv += ["        return 502 \"no backend servers configured for this route\";", "    }"]
                    return
                o = (r or {}).get("options") or {}
                pre = ((r or {}).get("match") or {}).get("path_prefix")
                tag = _esc_regex(f"/__{name}")
                if pre and o.get("rewrite_prefix"):
                    srv.append(f"        rewrite {_q('^' + tag + _esc_regex(pre) + '/?(.*)$')} {_q(o['rewrite_prefix'].rstrip('/') + '/$1')} break;")
                elif pre and o.get("strip_prefix"):
                    srv.append(f"        rewrite {_q('^' + tag + _esc_regex(pre) + '/?(.*)$')} /$1 break;")
                else:
                    srv.append(f"        rewrite {_q('^' + tag + '(/.*)$')} $1 break;")
                scheme = R.pool_scheme(pool["servers"])
                hh = pool.get("host_header", "client")
                first = pool["servers"][0]
                host_val = ("$host" if hh == "client" else pool.get("host_header_value") if hh == "custom"
                            else first["host"] + ("" if first["port"] in (80, 443) else f":{first['port']}"))
                srv += CR.location_lines(site, p)                  # static-asset cache (v8.9)
                if rum:                                            # v9.14.0 browser timing
                    from apm import rum as RUM
                    srv += ["        proxy_set_header Accept-Encoding \"\";",
                            "        sub_filter_types text/html;",
                            "        sub_filter_once on;",
                            f"        sub_filter '</head>' '<script async src=\"{RUM.RUM_JS_PATH}\"></script></head>';",
                            "        gzip on;", "        gzip_proxied any;", "        gzip_min_length 1024;"]
                srv += [f"        proxy_pass {scheme}://{upstream};",
                        "        proxy_http_version 1.1;",
                        "        proxy_set_header Connection \"\";",
                        f"        proxy_set_header Host {host_val};",
                        "        proxy_set_header X-Real-IP $remote_addr;",
                        "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
                        "        proxy_set_header X-Forwarded-Proto $scheme;",
                        "        proxy_set_header X-Request-ID $request_id;",
                        f"        proxy_connect_timeout {pool.get('connect_timeout_s', 5)}s;",
                        f"        proxy_read_timeout {pool.get('read_timeout_s', 60)}s;",
                        "        proxy_next_upstream error timeout http_502 http_503 http_504;"]
                for k, v in (o.get("add_headers") or {}).items():
                    srv.append(f"        proxy_set_header {k} {_q(v)};")
                if pool.get("lb_method") == "sticky_cookie" and upstream in upstreams and not upstream.endswith("_canary"):
                    srv.append(f"        add_header Set-Cookie ${upstream}_sc;")
                if scheme == "https":
                    sni = pool.get("sni_name") or (first["host"] if not first.get("is_ip") else None)
                    srv.append("        proxy_ssl_server_name on;")
                    if sni:
                        srv.append(f"        proxy_ssl_name {sni};")
                    if pool.get("verify_origin_cert"):
                        srv += ["        proxy_ssl_verify on;",
                                "        proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;",
                                "        proxy_ssl_verify_depth 3;"]
                    else:
                        srv.append("        proxy_ssl_verify off;")
                srv.append("    }")

            for r in active:
                if r["action"] in ("respond", "maintenance"):
                    o = r.get("options") or {}
                    srv += [f"    location ^~ /__{p}_r{r['id']}/ {{", "        internal;",
                            f"        default_type {o.get('content_type', 'text/html')};",
                            *(["        add_header Retry-After 600 always;"] if r["action"] == "maintenance" else []),
                            f"        return {o['status']} {_q(o.get('body') or '')};", "    }"]
                if r["action"] != "forward":
                    continue
                o = r.get("options") or {}
                pool = pools.get(r["pool_id"])
                up = (f"{p}_r{r['id']}_canary" if o.get("canary_pool_id") and pools.get(o["canary_pool_id"], {}).get("servers")
                      else up_names.get(r["pool_id"]))
                fwd(srv, f"{p}_r{r['id']}", up if pool and pool.get("servers") else None, pool, r)
            dp = pools.get(site.get("default_pool_id"))
            fwd(srv, f"{p}_default", up_names.get(dp["id"]) if dp and dp.get("servers") else None, dp, None)

        srv = [f"# generated by GuardLynx — site {sid} {site['hostname']} (mode: {mode})"]
        srv += ["server {", f"    listen {st['listen_http']};"] + pp_lines(st, False) + [f"    server_name {site['hostname']};"]
        if tls:   # the redirect-only listener still logs with the same fields
            srv += [f"    set $sentinel_site {sid};", "    set $sentinel_hit \"\";", "    set $sentinel_hit_action \"\";",
                    "    set $sentinel_route redirect-https;",
                    "    access_log /var/log/sentinel-waf/access.json sentinel_json;"]
        if node_local:
            # ACME HTTP-01 works on whichever node the CA reaches: outstanding tokens are in the
            # bundle (answered locally), anything else is forwarded to RADIS by the node's
            # own acme.conf (its CONTROL_URL)
            srv += ["    location ^~ /.well-known/acme-challenge/ {",
                    "        modsecurity off;"]
            for tok, ka in sorted((site.get("acme") or {}).items()):
                if _ACME_TOKEN.match(tok) and _ACME_TOKEN.match(ka.replace(".", "")):
                    srv += [f"        location = /.well-known/acme-challenge/{tok} {{",
                            "            default_type text/plain;",
                            f"            return 200 \"{ka}\";", "        }"]
            srv += ["        include /etc/nginx/sentinel-node/acme.conf;", "    }"]
        elif st["control_url"]:
            srv += ["    location ^~ /.well-known/acme-challenge/ {",
                    "        modsecurity off;",
                    f"        proxy_pass {st['control_url'].rstrip('/')};",
                    "        proxy_set_header Host $host;",
                    "    }"]
        if tls:
            srv += ["    location / {"] + ["    " + ln for ln in rd_srv] + ["        return 301 https://$host$request_uri;", "    }", "}"]
            h2 = st.get("nginx_http2_directive")          # nginx ≥ 1.25.1 uses "http2 on;"
            srv += ["server {", f"    listen {st['listen_https']} ssl{'' if h2 else ' http2'};"] + pp_lines(st, True) + ["    http2 on;" if h2 else "",
                    f"    server_name {site['hostname']};",
                    f"    ssl_certificate /etc/nginx/sentinel/certs/site-{sid}.pem;",
                    f"    ssl_certificate_key /etc/nginx/sentinel/certs/site-{sid}.key;",
                    "    ssl_protocols TLSv1.2 TLSv1.3;",
                    "    ssl_prefer_server_ciphers off;",
                    "    ssl_session_cache shared:sentinel_ssl:10m;",
                    "    add_header Strict-Transport-Security \"max-age=31536000\" always;"]
            common(srv)
            srv.append("}")
        else:
            common(srv)
            srv.append("}")
        files[f"sites/site-{sid}.conf"] = "\n".join(x for x in srv if x != "") + "\n"

        # ── ModSecurity per site ─────────────────────────────────────────
        cat_action = {}
        for cat in CATEGORY_FAMILIES:
            a = _rule_action(rules, cat)
            cat_action[cat] = "off" if a is None else ("block" if a == "challenge" else a)
        engine = {"enforce": "On", "monitor": "DetectionOnly"}.get(mode, "Off")
        ms = [f"# generated by GuardLynx — site {sid} {site['hostname']}",
              "Include /etc/nginx/sentinel/modsec/base.conf",
              f"SecRuleEngine {engine}",
              f"SecAction \"id:9100001,phase:1,pass,nolog,t:none,setvar:tx.sentinel_site={sid}\"",
              "Include /etc/nginx/sentinel/modsec/crs-setup.conf"]
        if len(allow) > ALLOW_INLINE_MAX:
            # v9.1: big allow lists (thousands of entries pasted at once) go to a file of their
            # own in the bundle — one address per line — instead of a kilometre-long rule
            files[f"modsec/site-{sid}-allow.txt"] = "\n".join(allow) + "\n"
            ms.append(f"SecRule REMOTE_ADDR \"@ipMatchFromFile /etc/nginx/sentinel/modsec/site-{sid}-allow.txt\" "
                      "\"id:9100002,phase:1,pass,nolog,t:none,ctl:ruleEngine=Off\"")
        elif allow:
            ms.append(f"SecRule REMOTE_ADDR \"@ipMatch {','.join(allow)}\" "
                      "\"id:9100002,phase:1,pass,nolog,t:none,ctl:ruleEngine=Off\"")
        n = 9100100
        for fam in REQUEST_ORDER:
            cat = FAMILY_CATEGORY.get(fam)
            fv = fam.replace("-", "_")                      # tx variable names take no dash
            wrap = cat is not None and cat_action.get(cat) == "alert"
            if wrap:   # measure this family's score contribution in phases 1 and 2
                for ph in (1, 2):
                    ms.append(f"SecAction \"id:{n},phase:{ph},pass,nolog,t:none,setvar:tx.snap_{fv}=0,"
                              + ",".join(f"setvar:tx.snap_{fv}=+%{{tx.anomaly_score_pl{i}}}" for i in (1, 2, 3, 4)) + "\"")
                    n += 1
            ms.append(_family_include(fam))
            if wrap:
                for ph in (1, 2):
                    ms.append(f"SecAction \"id:{n},phase:{ph},pass,nolog,t:none,"
                              + ",".join(f"setvar:tx.alert_score=+%{{tx.anomaly_score_pl{i}}}" for i in (1, 2, 3, 4))
                              + f",setvar:tx.alert_score=-%{{tx.snap_{fv}}}\"")
                    n += 1
        if any(a == "alert" for a in cat_action.values()):
            ms.append("# alert-only categories: detections stay in the audit log but do not count towards blocking")
            ms.append(f"SecAction \"id:{n},phase:2,pass,nolog,t:none,setvar:tx.anomaly_score_pl1=-%{{tx.alert_score}}\"")
            n += 1
        for fam in ("949", "950", "951", "952", "953", "954", "959", "980"):
            ms.append(f"Include {CRS_RULES}/{FAMILY_FILES[fam]}")
        for cat, act in cat_action.items():
            if act == "off":
                for fam in CATEGORY_FAMILIES[cat]:
                    ms.append(f"SecRuleRemoveById {_family_ids(fam)}")
        files[f"modsec/site-{sid}.conf"] = "\n".join(ms) + "\n"

    if pp_lines(st, False):
        # v9.5: unknown hostnames on the PROXY-protocol ports are refused like on 80 / 443
        pp = st["proxy_protocol"]
        http += ["server {", f"    listen {int(pp.get('http') or 8080)} proxy_protocol default_server;",
                 f"    listen {int(pp.get('https') or 8443)} ssl proxy_protocol default_server;",
                 "    ssl_reject_handshake on;", "    server_name _;", "    access_log off;", "    return 444;", "}"]
    if captcha_sites:
        http.insert(0, "limit_req_zone $binary_remote_addr zone=glx_cap:10m rate=30r/m;   # CAPTCHA page: 30 a minute per client")
    if captcha_ok:                                        # always written for a 9.6.3 gateway, so a removed rule is removed there too
        files["captcha.json"] = json.dumps({"sites": captcha_sites}, sort_keys=True, indent=1) + "\n"
    files["http.conf"] = "\n".join(http) + "\n"
    # every upstream of the bundle (name, servers, method, health probe) — the gateway agent
    # probes the origins from this and writes the node include files for `include: true`
    files["upstreams.json"] = json.dumps({"upstreams": [upstreams[k] for k in sorted(upstreams)]}, sort_keys=True, indent=1) + "\n"
    files["modsec/base.conf"] = "\n".join([
        "# generated by GuardLynx",
        "SecRequestBodyAccess On",
        "SecRequestBodyLimit 13107200",
        "SecRequestBodyNoFilesLimit 131072",
        "SecRequestBodyLimitAction Reject",
        "SecResponseBodyAccess Off",
        "SecArgumentSeparator &",
        "SecCookieFormat 0",
        "SecTmpDir /tmp/",
        "SecDataDir /tmp/",
        "SecAuditEngine RelevantOnly",
        "SecAuditLogRelevantStatus \"^(?:5|4(?!04))\"",
        "SecAuditLogParts ABHZ",
        "SecAuditLogType Serial",
        "SecAuditLogFormat JSON",
        "SecAuditLog /var/log/sentinel-waf/modsec_audit.json",
        "SecDebugLogLevel 0",
        "SecStatusEngine Off",
        "# v9.6.1: JSON and XML bodies are parsed so the rules see their values",
        *XR.BODY_PROCESSORS,
    ]) + "\n"
    files.update(XR.files())                              # v9.6.1: RADIS's own rules, one file per category
    files["modsec/crs-setup.conf"] = "\n".join([
        "# generated by GuardLynx (CRS 3.x setup)",
        "SecDefaultAction \"phase:1,log,auditlog,pass\"",
        "SecDefaultAction \"phase:2,log,auditlog,pass\"",
        f"SecAction \"id:900000,phase:1,nolog,pass,t:none,setvar:tx.paranoia_level={int(st['paranoia'])}\"",
        f"SecAction \"id:900110,phase:1,nolog,pass,t:none,setvar:tx.inbound_anomaly_score_threshold={int(st['inbound_threshold'])},setvar:tx.outbound_anomaly_score_threshold=4\"",
        "SecAction \"id:900990,phase:1,nolog,pass,t:none,setvar:tx.crs_setup_version=335\"",
    ]) + "\n"
    missing = undefined_variables(files, (("sentinel_geo_country",) if node_local else ())
                                  + (("sentinel_geo_city", "sentinel_geo_asn", "sentinel_geo_asn_org") if geo_dims else ()))
    if missing:
        raise RenderError("the generated configuration references undefined nginx variable(s): "
                          + ", ".join(missing[:10]) + " — not sent to the gateways (please report this)")
    version = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()[:16]
    files["VERSION"] = version + "\n"
    return {"files": files, "warnings": warnings, "version": version}


BLOCK_INLINE = ("<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
                "<title>Request blocked</title><style>body{font-family:system-ui,sans-serif;background:#f5f6f8;color:#1c2333;"
                "display:grid;place-items:center;min-height:100vh;margin:0}main{background:#fff;border:1px solid #e1e4ea;"
                "border-radius:12px;padding:32px;max-width:520px;margin:16px}p{color:#4a5468;line-height:1.5}"
                "code{background:#f0f2f5;padding:2px 6px;border-radius:4px}</style></head><body><main>"
                "<h1>This request was blocked</h1><p>The web application firewall protecting this site stopped your request "
                "because it matched a security policy.</p><p>If you believe this is a mistake, contact the site's support "
                "team and quote this reference:</p><p><code>$request_id</code></p></main></body></html>")
