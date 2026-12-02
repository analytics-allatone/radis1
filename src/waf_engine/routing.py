"""WAF traffic routing: backend parsing, rule validation and a request
simulator that mirrors the gateway's first-match semantics.

A site has backend pools and an ordered list of routes. For each request the
first enabled route whose every condition matches decides what happens:
    forward     → a pool (optional prefix strip/rewrite, extra headers, canary %)
    redirect    → 301/302/307/308 to a URL
    respond     → fixed status + body
    maintenance → 503 page
No match → the site's "default" pool.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Optional
from urllib.parse import urlsplit, parse_qsl

METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
ACTIONS = ("forward", "redirect", "respond", "maintenance")
LB_METHODS = ("round_robin", "least_conn", "ip_hash", "sticky_cookie", "random")
# methods nginx balances with a hash ring / random pick: "backup" servers are not allowed there
LB_NO_BACKUP = ("ip_hash", "sticky_cookie", "random")
LB_LABEL = {"round_robin": "round robin (weighted)", "least_conn": "least connections",
            "ip_hash": "sticky by client IP (ip_hash)", "sticky_cookie": "sticky by cookie (consistent hash)",
            "random": "random (two choices, least connections)"}
HEALTH_DEFAULTS = {"enabled": False, "path": "/", "interval_s": 10, "timeout_s": 3, "expected": "200-399",
                   "rise": 2, "fall": 3, "host": None}
_STATUS_RANGE = re.compile(r"^[1-5]\d\d(-[1-5]\d\d)?$")
_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
_HEADER_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_ARG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


class RoutingError(ValueError):
    pass


# ── backends ────────────────────────────────────────────────────────────────
def parse_backend(text: str) -> dict:
    """'https://10.0.0.5:8443', '10.0.0.5', 'app01.bank.local:8080',
    'http://[2001:db8::7]:8080' → {scheme, host, port, is_ip}. Without a
    scheme, port 443/8443 means https, anything else http."""
    raw = (text or "").strip()
    if not raw:
        raise RoutingError("backend address is empty")
    has_scheme = "://" in raw
    parts = urlsplit(raw if has_scheme else f"//{raw}")
    scheme = (parts.scheme or "").lower()
    if has_scheme and scheme not in ("http", "https"):
        raise RoutingError(f"{raw}: scheme must be http or https")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise RoutingError(f"{raw}: give only scheme://host:port — paths belong in routing rules")
    if parts.username or parts.password:
        raise RoutingError(f"{raw}: credentials in backend URLs are not allowed")
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        raise RoutingError(f"{raw}: invalid port") from None
    if not host:
        raise RoutingError(f"{raw}: missing host")
    is_ip = True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        is_ip = False
        if not _HOST_RE.match(host):
            raise RoutingError(f"{raw}: '{host}' is neither an IP address nor a valid domain name")
    if not scheme:
        scheme = "https" if port in (443, 8443) else "http"
    port = port or (443 if scheme == "https" else 80)
    if not 1 <= port <= 65535:
        raise RoutingError(f"{raw}: port out of range")
    return {"scheme": scheme, "host": host, "port": port, "is_ip": is_ip}


def backend_url(s: dict) -> str:
    h = f"[{s['host']}]" if ":" in s["host"] else s["host"]
    return f"{s['scheme']}://{h}:{s['port']}"


def normalize_servers(items: list) -> list[dict]:
    """Accepts strings or dicts with 'url' (or scheme/host/port) + weight,
    backup, enabled (false = nginx `down`), and optional per-server max_fails /
    fail_timeout_s overriding the pool's (v8.9). Enforces one scheme per pool."""
    out = []
    for it in items or []:
        if isinstance(it, str):
            it = {"url": it}
        if it.get("url"):
            b = parse_backend(it["url"])
        elif it.get("host"):
            hp = f"[{it['host']}]" if ":" in str(it["host"]) else str(it["host"])
            b = parse_backend(f"{it.get('scheme') or 'http'}://{hp}" + (f":{it['port']}" if it.get("port") else ""))
        else:
            raise RoutingError("each backend needs a URL such as https://10.0.0.5:8443 or http://app01.local")
        w = int(it.get("weight", 1) or 1)
        if not 1 <= w <= 100:
            raise RoutingError(f"{backend_url(b)}: weight must be 1–100")
        srv = {**b, "weight": w, "backup": bool(it.get("backup", False)),
               "enabled": bool(it.get("enabled", True)) and not it.get("down", False)}
        for k, lo, hi in (("max_fails", 0, 100), ("fail_timeout_s", 1, 3600)):
            v = it.get(k)
            if v in (None, ""):
                continue
            try:
                v = int(v)
            except (TypeError, ValueError):
                raise RoutingError(f"{backend_url(b)}: {k} must be a number") from None
            if not lo <= v <= hi:
                raise RoutingError(f"{backend_url(b)}: {k} must be {lo}–{hi}")
            srv[k] = v
        out.append(srv)
    if not out:
        raise RoutingError("a pool needs at least one backend server")
    seen = set()
    for s in out:
        k = (s["host"], s["port"])
        if k in seen:
            raise RoutingError(f"{backend_url(s)} is listed twice")
        seen.add(k)
    schemes = {s["scheme"] for s in out}
    if len(schemes) > 1:
        raise RoutingError("all servers in one pool must use the same scheme (http or https) — "
                           "put HTTP and HTTPS backends in separate pools and route between them")
    if not any(s["enabled"] and not s["backup"] for s in out):
        raise RoutingError("at least one enabled, non-backup server is required")
    return out


def pool_scheme(servers: list[dict]) -> str:
    return servers[0]["scheme"] if servers else "http"


def validate_health(h: dict | None) -> dict:
    """Active health check settings (v8.9) → normalised dict with every key of
    HEALTH_DEFAULTS. `expected` is a status or range such as "200" or "200-399"."""
    out = dict(HEALTH_DEFAULTS)
    h = dict(h or {})
    out["enabled"] = bool(h.get("enabled", False))
    path = str(h.get("path") or "/").strip()
    if not path.startswith("/") or any(c in path for c in " \"'`{};$\\"):
        raise RoutingError("health path must start with / and contain no spaces or special characters")
    out["path"] = path[:255]
    for k, lo, hi in (("interval_s", 2, 3600), ("timeout_s", 1, 60), ("rise", 1, 10), ("fall", 1, 10)):
        v = h.get(k, HEALTH_DEFAULTS[k])
        try:
            v = int(v)
        except (TypeError, ValueError):
            raise RoutingError(f"health {k} must be a number") from None
        if not lo <= v <= hi:
            raise RoutingError(f"health {k} must be {lo}–{hi}")
        out[k] = v
    if out["timeout_s"] >= out["interval_s"]:
        raise RoutingError("health timeout must be shorter than the interval")
    exp = str(h.get("expected") or "200-399").replace(" ", "")
    if not _STATUS_RANGE.match(exp):
        raise RoutingError("expected status must be a code (200) or a range (200-399)")
    lo_hi = [int(x) for x in exp.split("-")]
    if len(lo_hi) == 2 and lo_hi[0] > lo_hi[1]:
        raise RoutingError("expected status range is reversed")
    out["expected"] = exp
    host = str(h.get("host") or "").strip().lower()
    if host and not _HOST_RE.match(host.split(":")[0]):
        raise RoutingError("health Host header must be a valid host name")
    out["host"] = host or None
    return out


def status_expected(expected: str, status: int) -> bool:
    """Does an HTTP status satisfy an `expected` value ("200", "200-399")?"""
    parts = [int(x) for x in str(expected or "200-399").split("-")]
    return parts[0] <= int(status) <= parts[-1]


# ── routes ──────────────────────────────────────────────────────────────────
def validate_match(m: dict) -> dict:
    m = dict(m or {})
    out: dict = {}
    if m.get("path_prefix"):
        p = str(m["path_prefix"]).strip()
        if not p.startswith("/") or any(c in p for c in " \"'`{};$\\"):
            raise RoutingError("path prefix must start with / and contain no spaces, quotes or { } ; $ \\")
        out["path_prefix"] = p
    if m.get("path_regex"):
        rx = str(m["path_regex"]).strip()
        if any(c in rx for c in "\"'`;") or "{" in rx and "}" not in rx:
            raise RoutingError("path regex contains characters the gateway cannot use (quotes or ;)")
        try:
            re.compile(rx)
        except re.error as e:
            raise RoutingError(f"path regex: {e}") from None
        out["path_regex"] = rx
    if m.get("methods"):
        ms = sorted({x.strip().upper() for x in m["methods"] if x.strip()})
        bad = [x for x in ms if x not in METHODS]
        if bad:
            raise RoutingError(f"unknown method(s): {', '.join(bad)}")
        out["methods"] = ms
    if m.get("header") and (m["header"].get("name") or "").strip():
        h = m["header"]
        name = h["name"].strip()
        if not _HEADER_RE.match(name):
            raise RoutingError("header name may contain only letters, digits and -")
        mode = h.get("mode") or ("present" if not h.get("value") else "equals")
        if mode not in ("equals", "present", "regex"):
            raise RoutingError("header mode must be equals, present or regex")
        val = str(h.get("value") or "")
        if mode != "present" and not val:
            raise RoutingError("header value is required")
        if any(c in val for c in "\"'`;"):
            raise RoutingError("header value contains quotes or ;")
        if mode == "regex":
            try:
                re.compile(val)
            except re.error as e:
                raise RoutingError(f"header regex: {e}") from None
        out["header"] = {"name": name, "mode": mode, "value": val}
    if m.get("query") and (m["query"].get("name") or "").strip():
        q = m["query"]
        name = q["name"].strip()
        if not _ARG_RE.match(name):
            raise RoutingError("query parameter name may contain only letters, digits, _ . -")
        val = str(q.get("value") or "")
        if any(c in val for c in "\"'`;&"):
            raise RoutingError("query value contains quotes, ; or &")
        out["query"] = {"name": name, "value": val}
    if m.get("client_cidrs"):
        nets = []
        for c in m["client_cidrs"]:
            c = str(c).strip()
            if not c:
                continue
            try:
                nets.append(str(ipaddress.ip_network(c, strict=False)))
            except ValueError:
                raise RoutingError(f"'{c}' is not an IP address or CIDR") from None
        if nets:
            out["client_cidrs"] = nets
    return out


def validate_options(action: str, opts: dict, pool_ids: set[int], pool_id: Optional[int],
                     pools: dict[int, list] | None = None, match: dict | None = None) -> dict:
    o = dict(opts or {})
    if action not in ACTIONS:
        raise RoutingError(f"action must be one of {', '.join(ACTIONS)}")
    if action == "forward":
        if pool_id not in pool_ids:
            raise RoutingError("choose the backend pool this route forwards to")
        out = {}
        if o.get("strip_prefix"):
            if not (match or {}).get("path_prefix"):
                raise RoutingError("strip prefix needs a path-prefix condition")
            out["strip_prefix"] = True
        if o.get("rewrite_prefix"):
            rp = str(o["rewrite_prefix"]).strip()
            if not rp.startswith("/") or any(c in rp for c in " \"'`{};$\\"):
                raise RoutingError("rewrite prefix must start with / and contain no spaces or special characters")
            if not (match or {}).get("path_prefix"):
                raise RoutingError("rewrite prefix needs a path-prefix condition")
            out["rewrite_prefix"] = rp
        hdrs = {}
        for k, v in (o.get("add_headers") or {}).items():
            if not _HEADER_RE.match(str(k)) or any(c in str(v) for c in "\"'`;\n\r"):
                raise RoutingError(f"invalid header {k}")
            hdrs[str(k)] = str(v)
        if hdrs:
            out["add_headers"] = hdrs
        if o.get("canary_pool_id"):
            cp = int(o["canary_pool_id"])
            pct = int(o.get("canary_percent") or 0)
            if cp not in pool_ids or cp == pool_id:
                raise RoutingError("canary pool must be a different pool of this site")
            if not 1 <= pct <= 99:
                raise RoutingError("canary percent must be 1–99")
            if pools and pool_scheme(pools[cp]) != pool_scheme(pools[pool_id]):
                raise RoutingError("canary and primary pools must use the same scheme (http/https)")
            out["canary_pool_id"], out["canary_percent"] = cp, pct
        return out
    if action == "redirect":
        url = str(o.get("url") or "").strip()
        if not url or not (url.startswith("/") or url.startswith("https://") or url.startswith("http://")):
            raise RoutingError("redirect URL must be absolute (https://…) or a path (/…)")
        if any(c in url for c in " \"'`;{}\\"):
            raise RoutingError("redirect URL contains spaces or special characters")
        code = int(o.get("code") or 301)
        if code not in (301, 302, 307, 308):
            raise RoutingError("redirect code must be 301, 302, 307 or 308")
        return {"url": url, "code": code, "keep_path": bool(o.get("keep_path", False))}
    status = int(o.get("status") or (503 if action == "maintenance" else 200))
    if not 200 <= status <= 599:
        raise RoutingError("status must be 200–599")
    body = str(o.get("body") or ("We are performing scheduled maintenance. Please try again shortly."
                                 if action == "maintenance" else ""))
    if len(body) > 4000:
        raise RoutingError("body is limited to 4000 characters")
    ctype = str(o.get("content_type") or "text/html")
    if not re.match(r"^[a-z]+/[a-z0-9.+-]+$", ctype):
        raise RoutingError("invalid content type")
    return {"status": status, "body": body, "content_type": ctype}


# ── simulator (mirrors the generated nginx config) ─────────────────────────
def _matches(m: dict, method: str, path: str, args: dict, headers: dict, client_ip: Optional[str]) -> bool:
    if m.get("path_prefix") and not path.startswith(m["path_prefix"]):
        return False
    if m.get("path_regex") and not re.search(m["path_regex"], path):
        return False
    if m.get("methods") and method.upper() not in m["methods"]:
        return False
    h = m.get("header")
    if h:
        v = headers.get(h["name"].lower())
        if h["mode"] == "present" and not v:
            return False
        if h["mode"] == "equals" and v != h["value"]:
            return False
        if h["mode"] == "regex" and (v is None or not re.search(h["value"], v)):
            return False
    q = m.get("query")
    if q:
        v = args.get(q["name"])
        if v is None or (q["value"] and v != q["value"]):
            return False
    if m.get("client_cidrs"):
        if not client_ip:
            return False
        ip = ipaddress.ip_address(client_ip)
        if not any(ip in ipaddress.ip_network(n) for n in m["client_cidrs"]):
            return False
    return True


def upstream_uri(route_opts: dict, match: dict, path: str, query: str) -> str:
    p = path
    pre = match.get("path_prefix")
    if pre and route_opts.get("rewrite_prefix"):
        p = route_opts["rewrite_prefix"].rstrip("/") + "/" + p[len(pre):].lstrip("/") if p.startswith(pre) else p
    elif pre and route_opts.get("strip_prefix") and p.startswith(pre):
        p = "/" + p[len(pre):].lstrip("/")
    return p + (f"?{query}" if query else "")


def simulate(routes: list[dict], pools: dict[int, dict], default_pool_id: Optional[int],
             method: str, url: str, headers: dict | None = None, client_ip: Optional[str] = None) -> dict:
    sp = urlsplit(url) if "://" in url else urlsplit("http://x" + (url if url.startswith("/") else "/" + url))
    path, query = sp.path or "/", sp.query
    args = dict(parse_qsl(query, keep_blank_values=True))
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    for r in sorted(routes, key=lambda r: (r["position"], r["id"])):
        if not r["enabled"] or not _matches(r["match"], method, path, args, hdrs, client_ip):
            continue
        res = {"matched": True, "route_id": r["id"], "route": r["name"], "action": r["action"]}
        if r["action"] == "forward":
            pool = pools.get(r["pool_id"])
            res.update(pool=pool["name"] if pool else None,
                       servers=[backend_url(s) for s in (pool or {}).get("servers", []) if s["enabled"]],
                       upstream_uri=upstream_uri(r["options"], r["match"], path, query),
                       add_headers=r["options"].get("add_headers") or {})
            if r["options"].get("canary_pool_id"):
                cp = pools.get(r["options"]["canary_pool_id"])
                res["canary"] = {"pool": cp["name"] if cp else None, "percent": r["options"]["canary_percent"]}
        elif r["action"] == "redirect":
            o = r["options"]
            res.update(status=o["code"], location=o["url"].rstrip("/") + path + (f"?{query}" if query else "")
                       if o.get("keep_path") else o["url"])
        else:
            res.update(status=r["options"]["status"])
        return res
    pool = pools.get(default_pool_id)
    return {"matched": False, "route": "default", "action": "forward",
            "pool": pool["name"] if pool else None,
            "servers": [backend_url(s) for s in (pool or {}).get("servers", []) if s["enabled"]],
            "upstream_uri": path + (f"?{query}" if query else "")}
