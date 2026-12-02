"""
waf_engine/redirects.py — Redirect rules (Cloudflare "Single Redirects" style).

One module does three things so they can never disagree:
  validate(rule)            → clean dict or RedirectError
  evaluate(rules, request)  → which rule fires and the Location it returns
                               (powers the "Test a URL" simulator in the console)
  compile_nginx(rules, p)   → http-level maps + server-level `if … return` lines
                               rendered into each gateway site

Semantics
  * Rules are checked in order; the first one that matches redirects.
  * wildcard   : the pattern is matched against  scheme://host/path  (no query
                 string). `*` matches any run of characters; each `*` becomes a
                 capture usable in the target as ${1} … ${9}.
  * expression : conditions on host / path / query / full URL / method / scheme /
                 user agent / country / client IP, joined by AND or OR.
  * all        : every request.
  * The ACME HTTP-01 path (/.well-known/acme-challenge/) is never redirected, so
    certificate issuance keeps working.
  * preserve_query appends the original query string (with & when the target
    already has one).
"""
from __future__ import annotations

import ipaddress
import re
from typing import Optional
from urllib.parse import urlsplit

CODES = (301, 302, 307, 308)
MATCH_TYPES = ("wildcard", "expression", "all")
FIELDS = {
    # field         nginx variable                         label
    "host":       ("$host", "Hostname"),
    "path":       ("$uri", "URI path"),
    "query":      ("$args", "Query string"),
    "full_url":   ("$scheme://$host$request_uri", "Full URL"),
    "method":     ("$request_method", "Request method"),
    "scheme":     ("$scheme", "Scheme"),
    "user_agent": ("$http_user_agent", "User agent"),
    "country":    ("$sentinel_country", "Country"),
    "ip":         ("$remote_addr", "Client IP"),
}
OPS = ("eq", "ne", "contains", "not_contains", "starts_with", "ends_with", "matches", "in", "not_in")
IP_OPS = ("eq", "ne", "in", "not_in")
ACME = "/.well-known/acme-challenge/"
_TOKEN = re.compile(r"\$\{([1-9])\}")
_BAD = re.compile(r"[\s\"'\\;{}`]")


class RedirectError(ValueError):
    pass


# ── validation ───────────────────────────────────────────────────────────
def _check_value(v: str, what: str) -> str:
    v = str(v if v is not None else "")
    if "\n" in v or '"' in v or "\\" in v and what != "regex":
        raise RedirectError(f"{what}: quotes, backslashes and new lines are not allowed")
    if len(v) > 512:
        raise RedirectError(f"{what}: too long (max 512 characters)")
    return v


def validate(rule: dict) -> dict:
    """Return a cleaned copy or raise RedirectError with a readable message."""
    r = dict(rule)
    mt = r.get("match_type") or "wildcard"
    if mt not in MATCH_TYPES:
        raise RedirectError(f"match type must be one of {', '.join(MATCH_TYPES)}")
    code = int(r.get("status_code") or 301)
    if code not in CODES:
        raise RedirectError("status code must be 301, 302, 307 or 308")
    target = str(r.get("target_url") or "").strip()
    if not target:
        raise RedirectError("target URL is required")
    if _BAD.search(_TOKEN.sub("", target)) or "$" in _TOKEN.sub("", target):
        raise RedirectError("target URL may not contain spaces, quotes, ; { } or $ (other than ${1}…${9})")
    if not (target.startswith("/") or re.match(r"^https?://[^/\s]+", target)):
        raise RedirectError("target URL must start with http://, https:// or /")
    stars = 0
    pattern = None
    conds: list[dict] = []
    if mt == "wildcard":
        pattern = str(r.get("request_url") or "").strip()
        if not pattern:
            raise RedirectError("request URL pattern is required, e.g. https://*.example.com/files/*")
        if _BAD.search(pattern) or "$" in pattern:
            raise RedirectError("request URL may not contain spaces, quotes, ; { } or $")
        if "?" in pattern:
            raise RedirectError("request URL patterns match scheme://host/path — leave the query string out "
                                "(use 'Preserve query string' to keep it)")
        if not re.match(r"^(\*|https?|https?\*|\*?)://", pattern):
            raise RedirectError("request URL must look like https://example.com/path or *://*.example.com/*")
        stars = pattern.count("*")
        if stars > 9:
            raise RedirectError("at most 9 wildcards (*) per pattern")
    elif mt == "expression":
        raw = r.get("conditions") or []
        if not raw:
            raise RedirectError("add at least one condition")
        if len(raw) > 10:
            raise RedirectError("at most 10 conditions per rule")
        for i, c in enumerate(raw, 1):
            f, op = c.get("field"), c.get("op")
            if f not in FIELDS:
                raise RedirectError(f"condition {i}: unknown field '{f}'")
            if op not in OPS:
                raise RedirectError(f"condition {i}: unknown operator '{op}'")
            if f == "ip" and op not in IP_OPS:
                raise RedirectError(f"condition {i}: client IP supports equals / not equals / in list / not in list")
            val = c.get("value")
            if op in ("in", "not_in"):
                vals = [str(x).strip() for x in (val if isinstance(val, list) else re.split(r"[\s,]+", str(val or ""))) if str(x).strip()]
                if not vals:
                    raise RedirectError(f"condition {i}: list is empty")
                vals = [_check_value(x, f"condition {i}") for x in vals]
            else:
                vals = [_check_value(val, "regex" if op == "matches" else f"condition {i}")]
                if vals[0] == "":
                    raise RedirectError(f"condition {i}: value is empty")
            if f == "ip":
                try:
                    vals = [str(ipaddress.ip_network(v, strict=False)) for v in vals]
                except ValueError as e:
                    raise RedirectError(f"condition {i}: {e}")
            if f == "country":
                vals = [v.upper() for v in vals]
            if op == "matches":
                try:
                    re.compile(vals[0])
                except re.error as e:
                    raise RedirectError(f"condition {i}: invalid regular expression ({e})")
            if f == "method":
                vals = [v.upper() for v in vals]
            conds.append({"field": f, "op": op, "value": vals if op in ("in", "not_in") else vals[0]})
    used = {int(n) for n in _TOKEN.findall(target)}
    if used and (mt != "wildcard" or max(used) > stars):
        raise RedirectError(f"target uses ${{{max(used)}}} but the pattern has only {stars if mt == 'wildcard' else 0} wildcard(s)")
    joiner = (r.get("joiner") or "and").lower()
    if joiner not in ("and", "or"):
        raise RedirectError("join must be and / or")
    name = str(r.get("name") or "").strip()
    if not name:
        raise RedirectError("rule name is required")
    return {**r, "name": name[:160], "match_type": mt, "request_url": pattern, "conditions": conds,
            "joiner": joiner, "target_url": target, "status_code": code,
            "preserve_query": bool(r.get("preserve_query"))}


# ── Python evaluator (simulator) ─────────────────────────────────────────
def wildcard_regex(pattern: str, name: Optional[callable] = None) -> str:
    """https://*.example.com/files/* → ^https://(.*)\\.example\\.com/files/(.*)$ ."""
    out, n = [], 0
    parts = re.split(r"(\*)", pattern)
    for i, part in enumerate(parts):
        if part == "*":
            n += 1
            # a wildcard inside the scheme/host part never crosses "://" or "/";
            # the last wildcard of the path matches the rest including slashes
            before = "".join(parts[:i])
            in_authority = "://" not in before or "/" not in before.split("://", 1)[1]
            body = "[^/]*" if in_authority else (".*" if i == len(parts) - 1 or all(x == "" for x in parts[i + 1:]) else "[^/]*")
            out.append(f"(?<{name(n)}>{body})" if name else f"({body})")
        else:
            out.append(_esc(part))
    return "^" + "".join(out) + "$"


def _cond_true(c: dict, req: dict) -> bool:
    f, op, v = c["field"], c["op"], c["value"]
    if f == "ip":
        try:
            ip = ipaddress.ip_address(req.get("ip") or "0.0.0.0")
        except ValueError:
            return False
        nets = [ipaddress.ip_network(x, strict=False) for x in (v if isinstance(v, list) else [v])]
        hit = any(ip.version == n.version and ip in n for n in nets)
        return hit if op in ("eq", "in") else not hit
    s = urlsplit(req["url"])
    actual = {
        "host": (s.hostname or "").lower(), "path": s.path or "/", "query": s.query,
        "full_url": req["url"], "method": (req.get("method") or "GET").upper(), "scheme": s.scheme,
        "user_agent": req.get("user_agent") or "", "country": (req.get("country") or "").upper(),
    }[f]
    if op == "eq":
        return actual == v
    if op == "ne":
        return actual != v
    if op == "contains":
        return v in actual
    if op == "not_contains":
        return v not in actual
    if op == "starts_with":
        return actual.startswith(v)
    if op == "ends_with":
        return actual.endswith(v)
    if op == "matches":
        return re.search(v, actual) is not None
    if op == "in":
        return actual in v
    if op == "not_in":
        return actual not in v
    return False


def _append_query(loc: str, query: str) -> str:
    if not query:
        return loc
    return f"{loc}{'&' if '?' in loc else '?'}{query}"


def evaluate(rules: list[dict], req: dict) -> dict:
    """req: {url, method, ip, country, user_agent}. Returns {matched, rule_id, name,
    status_code, location, checked}."""
    s = urlsplit(req["url"])
    if not s.scheme or not s.netloc:
        raise RedirectError("enter a full URL, e.g. https://www.example.com/path?x=1")
    key = f"{s.scheme}://{(s.hostname or '').lower()}{(':' + str(s.port)) if s.port else ''}{s.path or '/'}"
    key_noport = f"{s.scheme}://{(s.hostname or '').lower()}{s.path or '/'}"
    checked = []
    if (s.path or "").startswith(ACME):
        return {"matched": False, "reason": "ACME challenge paths are never redirected", "checked": checked}
    for r in rules:
        hit, caps = False, []
        if r["match_type"] == "all":
            hit = True
        elif r["match_type"] == "wildcard":
            m = re.match(wildcard_regex(r["request_url"]).replace("(?<", "(?P<"), key_noport) or \
                re.match(wildcard_regex(r["request_url"]).replace("(?<", "(?P<"), key)
            if m:
                hit, caps = True, list(m.groups())
        else:
            res = [_cond_true(c, req) for c in r["conditions"]]
            hit = all(res) if r["joiner"] == "and" else any(res)
        checked.append({"id": r.get("id"), "name": r["name"], "matched": hit})
        if hit:
            loc = _TOKEN.sub(lambda m_: caps[int(m_.group(1)) - 1] if int(m_.group(1)) <= len(caps) else "", r["target_url"])
            if r["preserve_query"]:
                loc = _append_query(loc, s.query)
            return {"matched": True, "rule_id": r.get("id"), "name": r["name"], "status_code": r["status_code"],
                    "location": loc, "checked": checked}
    return {"matched": False, "checked": checked}


# ── nginx compiler ───────────────────────────────────────────────────────
def _q(s: str) -> str:
    # inside an nginx "…" string only \" needs escaping; backslashes pass through to the regex
    return '"' + str(s).replace('"', '\\"') + '"'


def _esc(s: str) -> str:
    """Escape for a PCRE inside an nginx double-quoted string. The string is
    re-escaped when written, so one backslash here is what the regex engine sees."""
    return re.sub(r"([.^$*+?()\[\]{}|\\])", r"\\\1", s)


def compile_nginx(rules: list[dict], p: str, geoip: bool) -> tuple[list[str], list[str], list[str]]:
    """Returns (http_lines, server_lines, warnings) for one site.

    Every rule k gets a variable ${p}_rd{k} holding its Location (empty when it
    does not match); the server block returns on the first non-empty one."""
    http: list[str] = []
    srv: list[str] = []
    warn: list[str] = []
    if not rules:
        return http, srv, warn
    http += [f"map $uri ${p}_rdok {{", f"    default 1;", f"    {_q('~^' + _esc(ACME))} 0;", "}"]
    http += [f"map $args ${p}_rdqa {{", '    "" "";', '    default "&$args";', "}"]
    for k, r in enumerate(rules, 1):
        v = f"${p}_rd{k}"
        tgt = r["target_url"]
        if r["match_type"] == "wildcard":
            cap = lambda n, k=k: f"{p}r{k}c{n}"                              # noqa: E731
            rx = wildcard_regex(r["request_url"], cap)
            # ${name} (braces) so a capture followed by letters/digits is not read as a longer variable name
            loc = _TOKEN.sub(lambda m: "${" + cap(int(m.group(1))) + "}", tgt)
            # host may carry a :port when a non-default port is used — match both
            http += [f"map \"$rd_ok_{p}$scheme://$host$uri\" {v} {{", '    default "";',
                     f"    {_q('~^1' + rx[1:])} {_q(loc)};", "}"]
        elif r["match_type"] == "all":
            http += [f"map $rd_ok_{p} {v} {{", '    default "";', f"    1 {_q(tgt)};", "}"]
        else:
            flags = []
            for i, c in enumerate(r["conditions"], 1):
                fv = f"${p}_rd{k}c{i}"
                f, op, val = c["field"], c["op"], c["value"]
                if f == "country" and not geoip:
                    warn.append(f"redirect '{r['name']}': country conditions need the GeoLite2 database — the condition never matches")
                if f == "ip":
                    hit, miss = ("1", "0") if op in ("eq", "in") else ("0", "1")
                    nets = val if isinstance(val, list) else [val]
                    http += [f"geo {fv} {{", f"    default {miss};"] + [f"    {n} {hit};" for n in nets] + ["}"]
                else:
                    src = FIELDS[f][0]
                    hit, miss = ("0", "1") if op in ("ne", "not_contains", "not_in") else ("1", "0")
                    lines = [f"map \"{src}\" {fv} {{", f"    default {miss};"]
                    if op in ("eq", "ne"):
                        lines.append(f"    {_q('~^' + _esc(val) + '$')} {hit};")
                    elif op in ("in", "not_in"):
                        lines += [f"    {_q('~^' + _esc(x) + '$')} {hit};" for x in val]
                    elif op in ("contains", "not_contains"):
                        lines.append(f"    {_q('~' + _esc(val))} {hit};")
                    elif op == "starts_with":
                        lines.append(f"    {_q('~^' + _esc(val))} {hit};")
                    elif op == "ends_with":
                        lines.append(f"    {_q('~' + _esc(val) + '$')} {hit};")
                    elif op == "matches":
                        lines.append(f"    {_q('~' + val)} {hit};")
                    http += lines + ["}"]
                flags.append(fv)
            key = f"$rd_ok_{p}" + "".join(flags)
            match = ("1" * (len(flags) + 1)) if r["joiner"] == "and" else "~^1.*1"
            http += [f"map \"{key}\" {v} {{", '    default "";', f"    {_q(match)} {_q(tgt)};", "}"]
        q = ""
        if r["preserve_query"]:
            q = f"${p}_rdqa" if "?" in tgt else "$is_args$args"
        srv.append(f"    if ({v}) {{ return {r['status_code']} {v}{q}; }}")
    # the ACME guard is shared by every rule of the site
    http = [ln.replace(f"$rd_ok_{p}", f"${p}_rdok") for ln in http]
    return http, srv, warn
