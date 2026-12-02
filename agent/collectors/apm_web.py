"""
collectors/apm_web.py — per-request timing from nginx / Apache access logs.

What it does
------------
* finds the web servers on this host (collectors/webprobe/detect.py) and their
  access logs (nginx -T / Apache config files, then well-known paths),
* compiles each log's format (nginx `log_format`, Apache `LogFormat`) into a
  parser, falling back to "combined + whatever timing fields follow",
* tails the logs and turns every line into a timing record:
      nginx  $request_time, $upstream_response_time, $upstream_connect_time,
             $upstream_header_time, $upstream_addr, $request_id/X-Request-ID
      Apache %D (µs) / %T (s) / %{ms}T, %{X-Request-ID}i
  plus client IP, method, path (query VALUES dropped, keys kept), status,
  bytes and user agent,
* emits category `apm_web` events:
      kind=samples  every slow or 5xx request + a weighted sample of the rest
      kind=rollup   per minute per (site, method, route): count, errors,
                    sum/max/p50/p95 of each timing and a latency histogram
      kind=status   per log: which timing fields are present, and what to add
                    to the log format when they are not.

Every failure is caught and logged: this collector must never take the agent
down. Standard library only.
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import random
import re
import threading

from utils import agent_perf
from utils.tailer import Tailer
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

# latency histogram bucket upper bounds (ms); the last bucket is "> 10 s".
# 500 / 2000 are the Apdex T / 4T boundaries, so Apdex is exact.
HIST_BOUNDS = [10, 25, 50, 100, 250, 500, 1000, 2000, 5000, 10000]

SLOW_MS = float(os.environ.get("APM_SLOW_MS", "1000"))
SAMPLE_RATE = float(os.environ.get("APM_SAMPLE_RATE", "0.05"))        # normal requests
MAX_SAMPLES_PER_MIN = int(os.environ.get("APM_MAX_SAMPLES_PER_MIN", "600"))
MAX_ROUTES_PER_MIN = 500

# ── field names ─────────────────────────────────────────────────────────────
# canonical names used by the parser:
#   client_ip xff time_local time_iso msec request method uri path_only query
#   status bytes ua referer rt_s rt_us rt_ms urt_s uct_s uht_s upstream_addr
#   upstream_status request_id site tls proto
NGINX_VARS = {
    "remote_addr": "client_ip", "binary_remote_addr": None, "realip_remote_addr": "client_ip",
    "http_x_forwarded_for": "xff", "proxy_add_x_forwarded_for": "xff",
    "time_local": "time_local", "time_iso8601": "time_iso", "msec": "msec",
    "request": "request", "request_method": "method", "request_uri": "uri", "uri": "path_only",
    "document_uri": "path_only", "args": "query", "query_string": "query",
    "status": "status", "body_bytes_sent": "bytes", "bytes_sent": "bytes",
    "http_user_agent": "ua", "http_referer": "referer",
    "request_time": "rt_s", "upstream_response_time": "urt_s",
    "upstream_connect_time": "uct_s", "upstream_header_time": "uht_s",
    "upstream_addr": "upstream_addr", "upstream_status": "upstream_status",
    "request_id": "request_id", "http_x_request_id": "request_id",
    # the console's setup guide: map $http_x_request_id $guardlynx_rid { default $http_x_request_id; "" $request_id; }
    "guardlynx_rid": "request_id",
    "host": "site", "server_name": "site", "http_host": "site",
    "ssl_protocol": "tls", "server_protocol": "proto",
}

APACHE_DIRECTIVES = {
    "h": "client_ip", "a": "client_ip", "t": "time_bracket", "r": "request", "s": "status",
    "b": "bytes", "B": "bytes", "O": "bytes", "D": "rt_us", "T": "rt_s_int", "m": "method",
    "U": "path_only", "q": "query", "H": "proto", "v": "site", "V": "site",
}
APACHE_BRACED = {
    ("referer", "i"): "referer", ("user-agent", "i"): "ua", ("x-request-id", "i"): "request_id",
    ("x-forwarded-for", "i"): "xff", ("host", "i"): "site", ("ms", "T"): "rt_ms",
    ("us", "T"): "rt_us", ("s", "T"): "rt_s_int", ("balancer_worker_name", "e"): "upstream_addr",
    ("ssl_protocol", "x"): "tls", ("c", "a"): "client_ip",
}

# common key=value / JSON key aliases used in hand-written formats
KEY_ALIASES = {
    "rt": "rt_s", "request_time": "rt_s", "reqtime": "rt_s", "duration": "rt_s",
    "urt": "urt_s", "upstream_response_time": "urt_s", "upstream_time": "urt_s", "ut": "urt_s",
    "uct": "uct_s", "upstream_connect_time": "uct_s",
    "uht": "uht_s", "upstream_header_time": "uht_s",
    "upstream": "upstream_addr", "upstream_addr": "upstream_addr", "us": "upstream_status",
    "upstream_status": "upstream_status",
    "rid": "request_id", "request_id": "request_id", "req_id": "request_id",
    "x_request_id": "request_id", "requestid": "request_id",
    "host": "site", "vhost": "site", "server_name": "site", "site": "site",
    "d": "rt_us", "duration_us": "rt_us", "time_us": "rt_us", "ms": "rt_ms", "duration_ms": "rt_ms",
    "remote_addr": "client_ip", "client_ip": "client_ip", "client": "client_ip", "ip": "client_ip",
    "method": "method", "request_method": "method", "uri": "uri", "request_uri": "uri",
    "path": "uri", "url": "uri", "request": "request", "status": "status", "bytes": "bytes",
    "body_bytes_sent": "bytes", "user_agent": "ua", "http_user_agent": "ua", "agent": "ua",
    "time": "time_iso", "time_iso8601": "time_iso", "ts": "time_iso", "timestamp": "time_iso",
    "time_local": "time_local", "msec": "msec", "ssl_protocol": "tls", "tls": "tls",
    "referer": "referer", "http_referer": "referer",
}

COMBINED_NGINX = ('$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent '
                  '"$http_referer" "$http_user_agent"')
COMBINED_APACHE = '%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i"'
COMMON_APACHE = '%h %l %u %t "%r" %>s %b'

_MONTHS = {m: i + 1 for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"])}


def log(*a):
    print("[apm-web]", *a, flush=True)


# ── format compilers ───────────────────────────────────────────────────────
_MULTI_T = r"-|[\d.]+(?:\s*[,:]\s*(?:[\d.]+|-))*"          # "0.010, 0.020 : 0.001"
_FIELD_RE = {
    "status": r"\d{3}|-", "bytes": r"\d+|-", "rt_s": r"[\d.]+|-", "rt_us": r"\d+|-",
    "rt_ms": r"\d+|-", "rt_s_int": r"\d+|-", "msec": r"[\d.]+|-",
    "time_local": r"[^\]]+", "time_bracket": r"\[[^\]]+\]", "client_ip": r"[^\s\"]+",
    "urt_s": _MULTI_T, "uct_s": _MULTI_T, "uht_s": _MULTI_T,
    "upstream_addr": r"-|[^\s,\"]+(?:(?:, | : )[^\s,\"]+)*",
    "upstream_status": r"-|\d{3}(?:(?:, | : )(?:\d{3}|-))*",
    "request_id": r"[^\s\"]*", "method": r"[A-Za-z]+|-",
}


class Parser:
    """A compiled log format. `parse(line)` → dict of canonical fields or None."""

    def __init__(self, server: str, name: str, regex: Optional[re.Pattern] = None,
                 groups: Optional[Dict[str, str]] = None, json_keys: Optional[Dict[str, str]] = None,
                 fields: Optional[set] = None, fallback: bool = False):
        self.server, self.name = server, name
        self.regex, self.groups = regex, groups or {}
        self.json_keys = json_keys            # JSON log: key -> canonical field
        self.fields = fields or set()          # canonical fields the format declares
        self.fallback = fallback

    def parse(self, line: str) -> Optional[Dict[str, Any]]:
        line = line.rstrip("\r\n")
        if not line:
            return None
        if line.lstrip().startswith("{"):
            return _parse_json_line(line, self.json_keys)
        if self.regex is not None:
            m = self.regex.match(line)
            if m:
                out: Dict[str, Any] = {}
                for g, field in self.groups.items():
                    v = m.group(g)
                    if v is not None and field not in out:
                        out[field] = v
                return out
        if self.fallback or self.regex is None:
            return parse_heuristic(line, self.server)
        return None


def _group_name(field: str, used: Dict[str, str]) -> str:
    base = re.sub(r"[^A-Za-z0-9_]", "_", field)
    name, i = base, 1
    while name in used:
        i += 1
        name = f"{base}_{i}"
    return name


def _finish_regex(parts: List[Tuple[str, Optional[str]]]) -> Tuple[re.Pattern, Dict[str, str]]:
    """parts = [(literal, None) | (None, field)] → compiled regex + group→field."""
    rx, groups = ["^"], {}
    for i, (lit, field) in enumerate(parts):
        if lit is not None:
            rx.append(re.escape(lit))
            continue
        nxt = parts[i + 1][0] if i + 1 < len(parts) else None
        if field is None:
            pat = r".*?"
            rx.append(f"(?:{pat})" if nxt is not None else r".*")
            continue
        g = _group_name(field, groups)
        groups[g] = field
        pat = _FIELD_RE.get(field)
        if pat is None:
            # a quoted value stops at the quote; anything else at the next literal
            if nxt is not None and nxt.startswith('"'):
                pat = r'(?:[^"\\]|\\.)*?'
            else:
                pat = r".*?" if nxt is not None else r".*"
        rx.append(f"(?P<{g}>{pat})")
    rx.append(r"\s*$")
    return re.compile("".join(rx)), groups


def compile_nginx(fmt: str, name: str = "custom") -> Parser:
    """nginx log_format → Parser. JSON formats map their keys to variables."""
    fmt = fmt.strip()
    fields = {NGINX_VARS.get(v) for v in re.findall(r"\$\{?([a-z0-9_]+)\}?", fmt)} - {None}
    if fmt.lstrip().startswith("{"):
        keys = {}
        for k, var in re.findall(r'"([A-Za-z0-9_@.\-]+)"\s*:\s*"?\$\{?([a-z0-9_]+)', fmt):
            field = NGINX_VARS.get(var)
            if field:
                keys[k] = field
        return Parser("nginx", name, json_keys=keys, fields=fields)
    parts: List[Tuple[Optional[str], Optional[str]]] = []
    pos = 0
    for m in re.finditer(r"\$\{?([a-zA-Z0-9_]+)\}?", fmt):
        if m.start() > pos:
            parts.append((fmt[pos:m.start()], None))
        parts.append((None, NGINX_VARS.get(m.group(1))))
        pos = m.end()
    if pos < len(fmt):
        parts.append((fmt[pos:], None))
    rx, groups = _finish_regex(parts)
    return Parser("nginx", name, rx, groups, fields=fields, fallback=False)


def compile_apache(fmt: str, name: str = "custom") -> Parser:
    """Apache LogFormat → Parser (%h %t "%r" %>s %b %D %{X-Request-ID}i …)."""
    fmt = fmt.replace('\\"', '"')
    parts: List[Tuple[Optional[str], Optional[str]]] = []
    fields = set()
    pos = 0
    for m in re.finditer(r"%(?:[<>!,0-9]*)(?:\{([^}]*)\})?([a-zA-Z%])", fmt):
        if m.start() > pos:
            parts.append((fmt[pos:m.start()], None))
        arg, d = m.group(1), m.group(2)
        if d == "%":
            parts.append(("%", None))
        else:
            field = APACHE_BRACED.get(((arg or "").lower(), d)) if arg is not None else APACHE_DIRECTIVES.get(d)
            if field:
                fields.add(field)
            parts.append((None, field))
        pos = m.end()
    if pos < len(fmt):
        parts.append((fmt[pos:], None))
    rx, groups = _finish_regex(parts)
    return Parser("apache", name, rx, groups, fields=fields, fallback=False)


class ElfParser(Parser):
    """WebLogic's own HTTP access log (v9.7.0): servers/<name>/logs/access.log, in the extended format
    (#Fields: date time time-taken bytes c-ip cs-method cs-uri sc-status ...) or, until the server has
    taken the new format, the common format. The field list comes from the #Fields line - the last one
    in the file when the tail starts, and any that arrives later (a server that switches format while
    running). WebLogic writes date/time in local time unless LogTimeInGMT is set: the reading closest to
    the clock decides, once, which one this file uses."""

    def __init__(self, path: Optional[str] = None):
        super().__init__("weblogic", "common", fallback=True)
        self.elf: Optional[List[str]] = None
        self.gmt: Optional[bool] = None
        self.meta = {"file": path, "weblogic": True}
        if path:
            try:
                size = os.path.getsize(path)
                with open(path, "rb") as f:
                    chunks = [f.read(8192)]
                    if size > 8192:
                        f.seek(max(8192, size - 262144))
                        chunks.append(f.read())
                for ln in b"\n".join(chunks).decode("utf-8", "replace").splitlines():
                    if ln.startswith("#"):
                        self._header(ln)
            except OSError:
                pass

    def _header(self, line: str) -> None:
        from collectors.apm_evidence import parse_elf_fields
        f = parse_elf_fields(line.rstrip("\r\n"))
        if f:
            self.elf = f
            self.name = "extended"
            self.meta["elf_fields"] = " ".join(str(x) for x in f)[:400]        # v9.7.3: shown on the WebLogic dashboard
            low = [x.lower() for x in f]
            self.fields = ({"rt_s"} if "time-taken" in low else set()) | \
                          ({"request_id"} if any(x.startswith("cs(x-request") or x.startswith("cs(x-correlation") or x == "ctx-ecid"
                                                 for x in low) else set())

    def _epoch(self, date: str, tm: str) -> Optional[float]:
        m = re.match(r"(\d{4})-(\d{2})-(\d{2})", date or "")
        t = re.match(r"(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?", tm or "")
        if not (m and t):
            return None
        y, mo, d, hh, mi, ss = (int(x) for x in (*m.groups(), *t.groups()[:3]))
        frac = float("0." + t.group(4)) if t.group(4) else 0.0
        utc = datetime(y, mo, d, hh, mi, ss, tzinfo=timezone.utc).timestamp() + frac
        loc = time.mktime((y, mo, d, hh, mi, ss, 0, 0, -1)) + frac
        if self.gmt is None and abs(utc - loc) > 60:
            now = time.time()
            if min(abs(now - utc), abs(now - loc)) < 900:          # a fresh line: it says which clock the file uses
                self.gmt = abs(now - utc) < abs(now - loc)
        return utc if self.gmt else loc

    def parse(self, line: str) -> Optional[Dict[str, Any]]:
        line = line.rstrip("\r\n")
        if not line:
            return None
        if line.startswith("#"):
            self._header(line)
            return None
        if not self.elf:
            return parse_heuristic(line, "weblogic")              # common format: requests without their time
        from collectors.apm_evidence import _elf_split
        vals = _elf_split(line)
        if len(vals) < len(self.elf):
            return None
        rec = {k.lower(): v for k, v in zip(self.elf, vals)}
        uri = rec.get("cs-uri") or rec.get("cs-uri-stem")
        if uri and rec.get("cs-uri-query") not in (None, "-", "") and "?" not in uri:
            uri += "?" + rec["cs-uri-query"]
        out: Dict[str, Any] = {"method": rec.get("cs-method"), "uri": uri, "status": rec.get("sc-status"), "bytes": rec.get("bytes"),
                               "client_ip": rec.get("c-ip"), "rt_s": rec.get("time-taken"), "ua": rec.get("cs(user-agent)")}
        ts = self._epoch(rec.get("date", ""), rec.get("time", ""))
        if ts is not None:
            out["msec"] = ts
        for k in ("cs(x-request-id)", "cs(x-requestid)", "cs(x-correlation-id)", "ctx-ecid"):     # ctx-ecid: Oracle's own request id (v9.7.4)
            if rec.get(k) not in (None, "-", ""):
                out["request_id"] = rec[k]
                break
        return {k: v for k, v in out.items() if v not in (None, "-", "")}


def discover_wls_logs(domain_homes) -> List[Tuple[str, str, Parser, Optional[str]]]:
    """(server "weblogic", access.log, parser, WebLogic server name) for every server of the domains on this machine."""
    from collectors.apm_evidence import wls_domain_logs
    out = []
    for p in wls_domain_logs(domain_homes)["access"]:
        out.append(("weblogic", p, ElfParser(p), os.path.basename(os.path.dirname(os.path.dirname(p)))))
    return out


def default_parser(server: str) -> Parser:
    """No format known: try combined, then heuristics for the trailing fields."""
    p = compile_nginx(COMBINED_NGINX, "combined") if server == "nginx" else compile_apache(COMBINED_APACHE, "combined")
    p.fallback = True
    p.regex = None                       # heuristics handle combined + extensions
    p.fields = set()
    p.name = "auto"
    return p


# ── heuristic / JSON parsing ───────────────────────────────────────────────
_COMBINED_RE = re.compile(
    r'^(?P<client_ip>\S+) \S+ \S+ \[(?P<time_local>[^\]]+)\] "(?P<request>(?:[^"\\]|\\.)*)" '
    r'(?P<status>\d{3}|-) (?P<bytes>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?(?P<rest>.*)$')
_KV_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_.\-]*)=("(?:[^"\\]|\\.)*"|\S+)')
_HEX_ID = re.compile(r"^[0-9a-f]{16,64}$|^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_NUM = re.compile(r"^\d+(?:\.\d+)?$")


def parse_heuristic(line: str, server: str = "nginx") -> Optional[Dict[str, Any]]:
    m = _COMBINED_RE.match(line.rstrip("\r\n"))
    if not m:
        return None
    out = {k: v for k, v in m.groupdict().items() if v is not None and k != "rest"}
    rest = (m.group("rest") or "").strip()
    if not rest:
        return out
    for k, v in _KV_RE.findall(rest):
        field = KEY_ALIASES.get(k.lower().replace("-", "_"))
        if field and field not in out:
            out[field] = v.strip('"')
    rest_wo_kv = _KV_RE.sub(" ", rest)
    # "0.010, 0.020" (retries) and "a : b" (internal redirects) are one value
    rest_wo_kv = re.sub(r"\s+:\s+", ":", re.sub(r"\s*,\s+", ",", rest_wo_kv))
    tokens = [t.strip('"') for t in re.findall(r'"[^"]*"|\S+', rest_wo_kv)]
    bare_nums = []
    for t in tokens:
        if not t or t == "-":
            bare_nums.append(None)
            continue
        if _HEX_ID.match(t) and "request_id" not in out:
            out["request_id"] = t
        elif _NUM.match(t) or re.match(r"^[\d.]+(?:\s*[,:]\s*[\d.]+)+$", t):
            bare_nums.append(t)
        elif re.match(r"^[\w.\-]+:\d+(?:,[\w.\-]+:\d+)*$|^unix:", t) and "upstream_addr" not in out:
            out["upstream_addr"] = t
    nums = [n for n in bare_nums]
    if server == "apache":
        for n in nums:
            if n and "." not in n and "rt_us" not in out and "rt_ms" not in out:
                out["rt_us"] = n
                break
    else:
        # nginx convention: "$request_time $upstream_response_time [$upstream_connect_time …]"
        order = ["rt_s", "urt_s", "uct_s", "uht_s"]
        i = 0
        for n in nums:
            while i < len(order) and order[i] in out:
                i += 1
            if i >= len(order):
                break
            if n is not None and ("." in n or "," in n or ":" in n):
                out[order[i]] = n
            elif n is None and order[i] != "rt_s":
                pass                          # "-" upstream (static file)
            elif n is not None:
                out[order[i]] = n
            i += 1
    return out


def _parse_json_line(line: str, json_keys: Optional[Dict[str, str]]) -> Optional[Dict[str, Any]]:
    try:
        d = json.loads(line)
    except ValueError:
        return None
    if not isinstance(d, dict):
        return None
    out: Dict[str, Any] = {}
    for k, v in d.items():
        field = (json_keys or {}).get(k) or KEY_ALIASES.get(k.lower())
        if field and field not in out and v not in (None, ""):
            out[field] = str(v)
    return out


# ── value helpers ──────────────────────────────────────────────────────────
def seconds_to_ms(v: Any) -> Optional[float]:
    """'0.012' → 12.0 ; '0.010, 0.020' (retries) and '0.01 : 0.02' (redirects) are summed;
    '-' → None."""
    if v is None:
        return None
    nums = re.findall(r"\d+(?:\.\d+)?", str(v))
    if not nums:
        return None
    return round(sum(float(n) for n in nums) * 1000.0, 3)


def _num(v: Any) -> Optional[float]:
    try:
        return float(str(v).split(",")[0].strip())
    except (TypeError, ValueError):
        return None


def sanitize_path(uri: str) -> str:
    """Drop query VALUES (PII), keep keys: /a?x=1&y=2 → /a?x&y. Fragment removed."""
    if not uri:
        return "/"
    uri = uri.split("#", 1)[0]
    if "?" not in uri:
        return uri[:512]
    path, q = uri.split("?", 1)
    keys: List[str] = []
    for part in q.split("&"):
        k = part.split("=", 1)[0]
        if k and k not in keys:
            keys.append(k[:40])
        if len(keys) >= 20:
            break
    return (path[:480] + ("?" + "&".join(keys) if keys else ""))[:512]


_SEG_RULES = [
    (re.compile(r"^\d+$"), "{n}"),
    (re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I), "{uuid}"),
    (re.compile(r"^[0-9a-f]{12,}$", re.I), "{hex}"),
    (re.compile(r"^[^@/]+@[^@/]+\.[a-z]{2,}$", re.I), "{email}"),
    (re.compile(r"^(?=.*\d)[A-Za-z0-9_\-]{16,}$"), "{id}"),
]


def route_of(path: str) -> str:
    """/billing/statement/88213?x → /billing/statement/{n} (cardinality control)."""
    p = (path or "/").split("?", 1)[0]
    segs = p.split("/")
    out = []
    for s in segs[:9]:
        for rx, rep in _SEG_RULES:
            if s and rx.match(s):
                s = rep
                break
        out.append(s)
    r = "/".join(out)
    if len(segs) > 9:
        r += "/…"
    return r[:200] or "/"


def parse_time(rec: Dict[str, Any]) -> float:
    """epoch seconds from time_local / time_iso / msec; now() when absent."""
    try:
        if rec.get("msec"):
            return float(rec["msec"])
        if rec.get("time_iso"):
            s = str(rec["time_iso"]).replace("Z", "+00:00")
            return datetime.fromisoformat(s).timestamp()
        tl = rec.get("time_local") or (rec.get("time_bracket") or "").strip("[]")
        if tl:
            # 10/Oct/2026:13:55:36 +0530
            m = re.match(r"(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?\s*([+-]\d{4})?", tl)
            if m:
                d, mon, y, hh, mm, ss, tz = m.groups()
                dt = datetime(int(y), _MONTHS[mon.lower()], int(d), int(hh), int(mm), int(ss), tzinfo=timezone.utc)
                ts = dt.timestamp()
                if tz:
                    sign = 1 if tz[0] == "+" else -1
                    ts -= sign * (int(tz[1:3]) * 3600 + int(tz[3:5]) * 60)
                return ts
    except (ValueError, KeyError, TypeError):
        pass
    return time.time()


def normalize(rec: Dict[str, Any], server: str, default_site: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Parser output → the timing record we ship. None when it is not a request line."""
    method, uri = rec.get("method"), rec.get("uri")
    if rec.get("request") and (not method or not uri):
        parts = str(rec["request"]).split(" ")
        if len(parts) >= 2:
            method = method or parts[0]
            uri = uri or parts[1]
    if not uri and rec.get("path_only"):
        uri = rec["path_only"] + (("?" + rec["query"]) if rec.get("query") and rec["query"] != "-" else "")
    if not method or not uri:
        return None
    status = _num(rec.get("status"))
    rt = None
    if rec.get("rt_s") not in (None, "-"):
        rt = seconds_to_ms(rec["rt_s"])
    elif rec.get("rt_us") not in (None, "-"):
        v = _num(rec["rt_us"]); rt = None if v is None else round(v / 1000.0, 3)
    elif rec.get("rt_ms") not in (None, "-"):
        rt = _num(rec["rt_ms"])
    elif rec.get("rt_s_int") not in (None, "-"):
        v = _num(rec["rt_s_int"]); rt = None if v is None else v * 1000.0
    client = rec.get("client_ip") or ""
    xff = (rec.get("xff") or "").split(",")[0].strip()
    if xff and xff != "-" and (not client or client.startswith(("10.", "127.", "192.168.", "172.")) ):
        client = xff
    rid = rec.get("request_id")
    if rid in ("-", ""):
        rid = None
    ups = rec.get("upstream_addr")
    if ups in ("-", ""):
        ups = None
    site = rec.get("site")
    if site in (None, "-", "", "_"):
        site = default_site
    if site:
        site = str(site).split(":")[0].lower()[:255]
    bytes_ = _num(rec.get("bytes"))
    ua = rec.get("ua")
    return {
        "ts": parse_time(rec),
        "server": server,
        "site": site or "default",
        "client_ip": client[:64] or None,
        "method": str(method)[:12].upper(),
        "path": sanitize_path(str(uri)),
        "status": int(status) if status is not None else None,
        "bytes": int(bytes_) if bytes_ is not None else None,
        "ua": (None if ua in (None, "-") else str(ua)[:300]),
        "rt_ms": rt,
        "urt_ms": seconds_to_ms(rec.get("urt_s")),
        "uct_ms": seconds_to_ms(rec.get("uct_s")),
        "uht_ms": seconds_to_ms(rec.get("uht_s")),
        "upstream_addr": (str(ups).split(",")[-1].strip()[:128] if ups else None),
        "upstream_status": (str(rec.get("upstream_status"))[:32] if rec.get("upstream_status") not in (None, "-") else None),
        "request_id": (str(rid)[:64] if rid else None),
        "tls": (None if rec.get("tls") in (None, "-", "") else str(rec["tls"])[:16]),
    }


# ── aggregation ────────────────────────────────────────────────────────────
def percentile(vals: List[float], q: float) -> Optional[float]:
    if not vals:
        return None
    s = sorted(vals)
    k = (len(s) - 1) * q
    f = int(k)
    c = min(f + 1, len(s) - 1)
    return round(s[f] + (s[c] - s[f]) * (k - f), 3)


def hist_index(ms: float) -> int:
    for i, b in enumerate(HIST_BOUNDS):
        if ms <= b:
            return i
    return len(HIST_BOUNDS)


class _Reservoir:
    __slots__ = ("vals", "n", "cap")

    def __init__(self, cap=2000):
        self.vals: List[float] = []
        self.n = 0
        self.cap = cap

    def add(self, v: float):
        self.n += 1
        if len(self.vals) < self.cap:
            self.vals.append(v)
        else:
            j = random.randrange(self.n)
            if j < self.cap:
                self.vals[j] = v


class Rollup:
    """Per-minute aggregation keyed by (server, site, method, route)."""

    def __init__(self):
        self.buckets: Dict[int, Dict[tuple, dict]] = {}

    def add(self, r: Dict[str, Any]):
        minute = int(r["ts"] // 60) * 60
        b = self.buckets.setdefault(minute, {})
        key = (r["server"], r["site"], r["method"], route_of(r["path"]))
        if key not in b and len(b) >= MAX_ROUTES_PER_MIN:
            key = (r["server"], r["site"], r["method"], "{other}")
        s = b.get(key)
        if s is None:
            s = b[key] = {"count": 0, "e5": 0, "e4": 0, "rt_n": 0, "rt_sum": 0.0, "rt_max": 0.0,
                          "rt": _Reservoir(), "up_n": 0, "up_sum": 0.0, "up_max": 0.0, "up": _Reservoir(),
                          "uct_sum": 0.0, "uct_n": 0, "bytes": 0, "hist": [0] * (len(HIST_BOUNDS) + 1)}
        s["count"] += 1
        st = r.get("status") or 0
        if st >= 500:
            s["e5"] += 1
        elif st >= 400:
            s["e4"] += 1
        if r.get("rt_ms") is not None:
            v = float(r["rt_ms"])
            s["rt_n"] += 1; s["rt_sum"] += v; s["rt_max"] = max(s["rt_max"], v); s["rt"].add(v)
            s["hist"][hist_index(v)] += 1
        if r.get("urt_ms") is not None:
            v = float(r["urt_ms"])
            s["up_n"] += 1; s["up_sum"] += v; s["up_max"] = max(s["up_max"], v); s["up"].add(v)
        if r.get("uct_ms") is not None:
            s["uct_n"] += 1; s["uct_sum"] += float(r["uct_ms"])
        s["bytes"] += int(r.get("bytes") or 0)

    def flush(self, before_epoch: float) -> List[Dict[str, Any]]:
        """Rows for every minute that ended before `before_epoch`."""
        rows = []
        for minute in sorted(m for m in self.buckets if m + 60 <= before_epoch):
            for (server, site, method, route), s in self.buckets.pop(minute).items():
                rows.append({
                    "ts": _iso(minute), "server": server, "site": site, "method": method, "route": route,
                    "count": s["count"], "errors_5xx": s["e5"], "errors_4xx": s["e4"],
                    "rt_n": s["rt_n"], "rt_sum": round(s["rt_sum"], 3), "rt_max": round(s["rt_max"], 3),
                    "rt_p50": percentile(s["rt"].vals, 0.5), "rt_p95": percentile(s["rt"].vals, 0.95),
                    "up_n": s["up_n"], "up_sum": round(s["up_sum"], 3), "up_max": round(s["up_max"], 3),
                    "up_p50": percentile(s["up"].vals, 0.5), "up_p95": percentile(s["up"].vals, 0.95),
                    "uct_n": s["uct_n"], "uct_sum": round(s["uct_sum"], 3), "bytes": s["bytes"],
                    "hist": s["hist"],
                })
        return rows


class Sampler:
    """Every 5xx and every slow request, plus SAMPLE_RATE of the rest (weight 1/rate);
    hard cap per minute so a flood cannot swamp the uplink (rollups still count all)."""

    def __init__(self, slow_ms=SLOW_MS, rate=SAMPLE_RATE, cap=MAX_SAMPLES_PER_MIN, rng=None):
        self.slow_ms, self.rate, self.cap = slow_ms, max(0.0, min(rate, 1.0)), cap
        self.rng = rng or random.Random()
        self.window, self.used = 0, 0

    def decide(self, r: Dict[str, Any], now: Optional[float] = None) -> Optional[Tuple[str, float]]:
        now = time.time() if now is None else now
        w = int(now // 60)
        if w != self.window:
            self.window, self.used = w, 0
        st = r.get("status") or 0
        rt = r.get("rt_ms")
        if st >= 500:
            reason, weight = "error", 1.0
        elif rt is not None and rt >= self.slow_ms:
            reason, weight = "slow", 1.0
        elif self.rate > 0 and self.rng.random() < self.rate:
            reason, weight = ("client_error" if st >= 400 else "sampled"), round(1.0 / self.rate, 3)
        else:
            return None
        if self.used >= self.cap:
            return None
        self.used += 1
        return reason, weight


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# ── per-log state & status ─────────────────────────────────────────────────
class LogSource:
    def __init__(self, server: str, path: str, parser: Parser, site: Optional[str] = None,
                 file: Optional[str] = None, decoder: Optional[Callable[[str], Optional[str]]] = None, fixed_error: Optional[str] = None):
        # v9.6.6: `path` is what the log is called (for a container: "container <name>: <path in it>"), `file` where
        # its lines are on this host (a file under /proc/<pid>/root, or the runtime's log of the container's
        # stdout) and `decoder` turns one runtime log line into the server's line. fixed_error: why no file.
        self.server, self.path, self.parser, self.site = server, path, parser, site
        self.file, self.decoder, self.fixed_error = file or path, decoder, fixed_error
        self._tail = Tailer(self.file)          # binary chunk reader (utils/tailer.py)
        self.lines = self.parsed = self.with_rt = self.with_urt = self.with_rid = 0
        self.last_status_key = None

    @property
    def error(self) -> Optional[str]:
        return self.fixed_error or self._tail.error

    @error.setter
    def error(self, v):
        self._tail.error = v

    @property
    def started(self) -> bool:
        return self._tail.started

    # tail -F semantics: start at the end on first open, follow rotation
    def read(self, max_lines=20000) -> List[str]:
        # bounded by bytes per call (Tailer), never dropping lines: a burst is read over several ticks
        if self.fixed_error:
            return []
        if self.decoder is None:
            return [ln + "\n" for ln in self._tail.read()]
        return [d + "\n" for d in map(self.decoder, self._tail.read()) if d is not None]

    def close(self):
        self._tail.close()

    def status(self) -> Dict[str, Any]:
        return source_status(self.server, self.path, self.parser, self.site, self.lines, self.parsed,
                             self.with_rt, self.with_urt, self.with_rid, self.error)


def source_status(server, path, parser, site, lines, parsed, with_rt, with_urt, with_rid, error) -> Dict[str, Any]:
    """What the UI shows for a log: ok / partial / no_timing / unparsed / unreadable / waiting,
    with the exact log-format change to make."""
    missing: List[str] = []
    declared = parser.fields if parser else set()
    if server == "nginx":
        need = [("rt_s", "$request_time"), ("urt_s", "$upstream_response_time"),
                ("uct_s", "$upstream_connect_time"), ("request_id", "$request_id (or $http_x_request_id)")]
    elif server == "weblogic":
        need = [("rt_s", "time-taken"), ("request_id", "cs(X-Request-ID)")]
    else:
        need = [("rt_us", "%D"), ("request_id", '%{X-Request-ID}i')]
    have_rt = with_rt > 0 or bool(declared & {"rt_s", "rt_us", "rt_ms", "rt_s_int"})
    for field, label in need:
        seen = {"rt_s": have_rt, "rt_us": have_rt, "urt_s": with_urt > 0 or "urt_s" in declared,
                "uct_s": "uct_s" in declared, "request_id": with_rid > 0 or "request_id" in declared}[field]
        if not seen:
            missing.append(label)
    if error == "permission":
        status = "unreadable"
        hint = (f"The agent cannot read {path}. Run the agent as root/SYSTEM or add its user to the "
                f"group that owns the log (often 'adm').")
    elif error == "missing":
        status, hint = "missing", f"{path} does not exist (yet)."
    elif error:                                              # v9.6.6: why a container's log cannot be read (plain words)
        status, hint = "unreadable", str(error)
    elif lines == 0:
        status, hint = "waiting", "No requests logged since the agent started."
    elif parsed < max(1, lines // 2):
        status = "unparsed"
        hint = ("The log format is not recognised. Use the combined format followed by the timing fields, e.g. "
                + ("log_format apm '$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent "
                   "\"$http_referer\" \"$http_user_agent\" $request_time $upstream_response_time "
                   "$upstream_connect_time $upstream_header_time $upstream_addr $request_id';"
                   if server == "nginx" else
                   'LogFormat "%h %l %u %t \\"%r\\" %>s %b \\"%{Referer}i\\" \\"%{User-Agent}i\\" %D %{X-Request-ID}i" apm'))
    elif not have_rt and server == "weblogic":
        status = "no_timing"
        ef = (getattr(parser, "meta", None) or {}).get("elf_fields")
        hint = ((f"This log is written with the fields \"{ef}\" - there is no time-taken among them. " if ef else
                 "This log is written in the common format, which has no request time. ")
                + "The field list is fixed when the WebLogic server starts: after Set up APM for this domain, restart this server "
                  "and the log gets time-taken. (If the server was restarted and the fields above are still the old ones, the "
                  "change did not reach this server: open Set up APM for this domain again and look at this server's row.)")
    elif missing and server == "weblogic":
        status = "partial"
        hint = ("Request times are read. The request id is not in this log, so a WebLogic request cannot be joined to the "
                "same request in Oracle HTTP Server / the WAF gateway.")
    elif not have_rt:
        status = "no_timing"
        meta = getattr(parser, "meta", None) or {}
        fmt = parser.name if parser and parser.name not in ("auto", "inline") else None
        where = (f" (access_log in {meta['file']}" + (f", log_format {fmt} in {meta.get('format_file')}" if
                                                      fmt and meta.get("format_file") else "") + ")") if meta.get("file") else ""
        hint = (f"This log has no request time{where}: add $request_time $upstream_response_time $upstream_addr and a "
                f"request id to its log_format, then nginx -t and reload. APM → Setup shows the exact lines, where they go "
                f"and how to confirm." if server == "nginx" else
                f"This log has no request time{where}: add %D and %{{X-Request-ID}}i to the LogFormat of this CustomLog, "
                f"then configtest and reload. APM → Setup shows the exact lines, where they go and how to confirm.")
    elif missing:
        status = "partial"
        if server == "nginx":
            hint = ("Timing works. For the full web → app split and the WAF join also log: "
                    + ", ".join(missing) + ".")
        else:
            hint = ("Timing works. Apache does not log backend time, so web and app time are shown together"
                    + ("; add %{X-Request-ID}i to join with the WAF gateway." if "%{X-Request-ID}i" in missing else "."))
    else:
        status, hint = "ok", None
    cont = (getattr(parser, "meta", None) or {}).get("container")
    if cont and status in ("no_timing", "unparsed", "partial") and hint:
        hint += (f" This server runs in a container ({cont.get('label')}): put the change in the image, in a mounted configuration "
                 f"file or in the pod's ConfigMap and recreate the container - a change typed inside the running container "
                 f"({'kubectl exec' if cont.get('kubernetes') else 'docker exec'}) is lost at its next restart.")
    return {"server": server, "log_path": path, "site": site, "format": parser.name if parser else None,
            "status": status, "missing": missing, "hint": hint, "lines": lines, "parsed": parsed,
            "with_request_time": with_rt, "with_upstream": with_urt, "with_request_id": with_rid,
            "fields": sorted(declared), "config": dict(getattr(parser, "meta", None) or {})}


# ── discovery ──────────────────────────────────────────────────────────────
def _run(args: List[str], timeout=8.0) -> str:
    import subprocess
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return (p.stdout or "") + ("\n" + p.stderr if p.returncode and p.stderr else "")
    except (OSError, ValueError, Exception):              # noqa: BLE001
        return ""


def _run_all(args: List[str], timeout=8.0) -> str:
    """stdout + stderr whatever the exit code (nginx -V and httpd -V print to stderr)."""
    import subprocess
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return (p.stdout or "") + "\n" + (p.stderr or "")
    except (OSError, ValueError, Exception):              # noqa: BLE001
        return ""


def os_info() -> Dict[str, Any]:
    """{"os": linux|windows|…, "distro", "distro_like", "os_version", "os_name"} — picks the paths the
    console's setup guide shows (RHEL family vs Debian family vs Windows)."""
    import platform
    out: Dict[str, Any] = {"os": platform.system().lower() or None}
    if out["os"] == "linux":
        try:
            with open("/etc/os-release", "r", errors="replace") as fh:
                kv = dict(re.findall(r'(?m)^([A-Z_]+)="?([^"\n]*)"?$', fh.read()))
            out.update({"distro": (kv.get("ID") or "").lower() or None, "distro_like": (kv.get("ID_LIKE") or "").lower() or None,
                        "os_version": kv.get("VERSION_ID"), "os_name": kv.get("PRETTY_NAME")})
        except OSError:
            pass
    elif out["os"] == "windows":
        out["os_name"] = f"Windows {platform.release()}"
    return out


def nginx_info(exe: Optional[str]) -> Dict[str, Any]:
    """Version, binary and main configuration file from `nginx -V`."""
    args = [exe or "nginx"]
    if os.name == "nt" and exe:
        args += ["-p", os.path.dirname(exe) + os.sep]
    txt = _run_all(args + ["-V"])
    out: Dict[str, Any] = {"exe": exe}
    m = re.search(r"nginx/([\d.]+)", txt)
    out["version"] = m.group(1) if m else None
    m = re.search(r"--conf-path=(\S+)", txt)
    conf = m.group(1) if m else None
    if conf and not os.path.isabs(conf):
        pre = re.search(r"--prefix=(\S+)", txt)
        base = pre.group(1) if pre and pre.group(1) not in (".", "./") else (os.path.dirname(exe) if exe else "")
        conf = os.path.normpath(os.path.join(base, conf))
    out["conf_path"] = conf
    return out


def apache_info(exe: Optional[str]) -> Dict[str, Any]:
    """Version, main configuration file and the modules the setup guide needs (unique_id, headers)."""
    out: Dict[str, Any] = {"exe": exe}
    cands = ["apache2ctl", "apachectl"] + ([exe] if exe else []) + ["httpd"]
    txt, ctl = "", None
    for c in cands:
        txt = _run_all([c, "-V"])
        if "Server version" in txt:
            ctl = c
            break
    m = re.search(r"Server version:\s*Apache/([\d.]+)", txt)
    out["version"] = m.group(1) if m else None
    root = re.search(r'HTTPD_ROOT="([^"]+)"', txt)
    conf = re.search(r'SERVER_CONFIG_FILE="([^"]+)"', txt)
    if conf:
        c = conf.group(1)
        out["conf_path"] = c if os.path.isabs(c) or not root else os.path.join(root.group(1), c)
    out["ctl"] = ctl
    if ctl:
        mods = _run_all([ctl, "-M"])
        out["modules"] = {"unique_id": "unique_id_module" in mods, "headers": "headers_module" in mods,
                          "log_config": "log_config_module" in mods or not mods.strip()}
    return out


_NGX_FILE_MARK = re.compile(r"(?m)^# configuration file (.+?):\s*$")


def _split_nginx_dump(text: str) -> List[Tuple[Optional[str], str]]:
    """`nginx -T` prints every file after "# configuration file <path>:" → [(path, text)]."""
    marks = list(_NGX_FILE_MARK.finditer(text))
    if not marks:
        return [(None, text)]
    out: List[Tuple[Optional[str], str]] = []
    if text[:marks[0].start()].strip():
        out.append((None, text[:marks[0].start()]))
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        out.append((m.group(1).strip(), text[m.end():end]))
    return out


def parse_nginx_config(text: str) -> Tuple[Dict[str, str], List[Dict[str, Any]]]:
    """`nginx -T` output → ({format_name: format}, [{path, format, site, file, context, directive, format_file}]).

    `file` is the configuration file holding the access_log directive, `context` the block it
    sits in (http / server / location), `format_file` the file that defines its log_format."""
    formats = {"combined": COMBINED_NGINX}
    format_files: Dict[str, str] = {}
    logs: List[Dict[str, Any]] = []
    lf = re.compile(r"log_format\s+(\S+)\s+(?:escape=\S+\s+)?((?:'[^']*'|\"[^\"]*\"|\s)+);")
    for fname, seg in _split_nginx_dump(text):
        seg = re.sub(r"(?m)#.*$", "", seg)                      # strip comments
        for m in lf.finditer(seg):
            name, body = m.group(1), m.group(2)
            formats[name] = "".join(a or b for a, b in re.findall(r"'([^']*)'|\"([^\"]*)\"", body))
            if fname:
                format_files[name] = fname
        seg = lf.sub(" ", seg)          # formats may contain braces (JSON) — drop them before tracking blocks
        stack: List[Dict[str, Any]] = []                        # open blocks: {"name", "server_names"}
        for tok in re.finditer(r"([a-z_]+)(?:\s+[^;{}]*)?\{|\}|([a-z_]+)\s+([^;{}]*);", seg):
            t = tok.group(0)
            if t == "}":
                if stack:
                    stack.pop()
                continue
            if t.endswith("{"):
                stack.append({"name": tok.group(1), "server_names": None})
                continue
            name, args = tok.group(2), (tok.group(3) or "").split()
            srv = next((b for b in reversed(stack) if b["name"] == "server"), None)
            if name == "server_name" and srv is not None and args:
                srv["server_names"] = [a for a in args if a != "_"] or None
            elif name == "access_log" and args and args[0] != "off" and not args[0].startswith("syslog:"):
                fmt = args[1] if len(args) > 1 and "=" not in args[1] else "combined"
                ctx = stack[-1]["name"] if stack else "main"
                names = srv["server_names"] if srv is not None else None
                logs.append({"path": args[0], "format": fmt, "site": names[0] if names else None,
                             "file": fname, "context": ctx, "directive": "access_log " + " ".join(args) + ";"})
    for lg in logs:
        lg["format_file"] = format_files.get(lg["format"])
    return formats, logs


def parse_apache_config(texts: List[Any], env: Optional[dict] = None) -> Tuple[Dict[str, str], List[Dict[str, Any]]]:
    """Apache config files (text, or (path, text)) → ({format_name: format}, [{path, format, inline, site,
    file, context, directive, format_file}])."""
    formats = {"combined": COMBINED_APACHE, "common": COMMON_APACHE}
    format_files: Dict[str, str] = {}
    logs = []
    for item in texts:
        fname, text = item if isinstance(item, tuple) else (None, item)
        site, in_vhost = None, False
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            low = line.lower()
            if low.startswith("<virtualhost"):
                site, in_vhost = None, True
            elif low.startswith("</virtualhost"):
                site, in_vhost = None, False
            elif low.startswith("servername "):
                site = line.split(None, 1)[1].strip().split(":")[0]
            elif low.startswith("logformat "):
                m = re.match(r'LogFormat\s+"((?:[^"\\]|\\.)*)"\s+(\S+)', line, re.I)
                if m:
                    formats[m.group(2)] = m.group(1)
                    if fname:
                        format_files[m.group(2)] = fname
            elif low.startswith("customlog ") or low.startswith("transferlog "):
                m = re.match(r'(?:CustomLog|TransferLog)\s+("[^"]+"|\S+)\s*(.*)$', line, re.I)
                if m:
                    path = m.group(1).strip('"')
                    piped = path.startswith("|")
                    if piped:                           # v9.6.8: a log rotator's file is followed; any other pipe cannot be
                        from collectors import apm_configure_web as _W
                        path = _W.piped_log_file(path, env)
                        if not path:
                            continue
                        path = _W.rotated_current(path)
                    elif env:
                        from collectors import apm_configure_web as _W
                        path = _W.expand_vars(path, env)
                    fmt = (m.group(2) or "combined").strip()
                    fmt = re.sub(r"\s+env=\S+$", "", fmt)
                    logs.append({"path": path, "format": fmt.strip('"') if fmt.startswith('"') else fmt,
                                 "inline": fmt.startswith('"'), "site": site, "file": fname,
                                 "context": "VirtualHost" if in_vhost else "server", "directive": line[:400]})
    for lg in logs:
        lg["format_file"] = None if lg.get("inline") else format_files.get(lg["format"])
    return formats, logs


def _apache_conf_texts() -> List[Tuple[str, str]]:
    """[(path, text)] of the Apache configuration files in the usual places (Debian, RHEL, source, Windows)."""
    files = []
    for pat in ("/etc/apache2/apache2.conf", "/etc/apache2/sites-enabled/*", "/etc/apache2/conf-enabled/*",
                "/etc/httpd/conf/httpd.conf", "/etc/httpd/conf.d/*.conf", "/usr/local/apache2/conf/httpd.conf",
                "/usr/local/apache2/conf/extra/*.conf", "C:/Apache24/conf/httpd.conf", "C:/Apache24/conf/extra/*.conf"):
        files.extend(glob.glob(pat))
    out = []
    for f in files[:200]:
        try:
            with open(f, "r", errors="replace") as fh:
                out.append((f, fh.read()))
        except OSError:
            continue
    return out


def _resolve_apache_path(p: str) -> str:
    p = p.replace("${APACHE_LOG_DIR}", "/var/log/apache2")
    if not os.path.isabs(p):
        for root in ("/etc/httpd", "/usr/local/apache2", "C:/Apache24"):
            cand = os.path.join(root, p)
            if os.path.exists(cand):
                return cand
    return p


def discover_logs(servers: Optional[List[Dict[str, Any]]] = None) -> List[Tuple[str, str, Parser, Optional[str]]]:
    """[(server, path, parser, site)] for every access log we can find."""
    out: List[Tuple[str, str, Parser, Optional[str]]] = []
    seen = set()

    def add(server, path, parser, site=None):
        key = os.path.realpath(path) if os.path.exists(path) else path
        if key in seen:
            return
        seen.add(key)
        out.append((server, path, parser, site))

    # explicit configuration wins: APM_WEB_LOGS="nginx:/var/log/nginx/a.log,apache:/x/access_log"
    for item in filter(None, (os.environ.get("APM_WEB_LOGS") or "").split(",")):
        srv, _, p = item.partition(":")
        if p:
            add("apache" if srv.strip().lower() in ("apache", "httpd") else "nginx", p.strip(), default_parser(srv.strip()))

    if servers is None:
        try:
            from collectors.webprobe.detect import detect_servers
            servers = detect_servers(include_docker=False)
        except Exception as e:                                # noqa: BLE001
            log("server detection failed:", e)
            servers = []
    kinds = {s.get("engine") for s in servers}

    host = os_info()

    def meta(p: Parser, srv_info: Dict[str, Any], lg: Optional[Dict[str, Any]] = None, fmt: Optional[str] = None):
        p.meta = {**host, **{k: v for k, v in srv_info.items() if v is not None}}
        if lg:
            p.meta.update({k: lg.get(k) for k in ("file", "context", "directive", "format_file") if lg.get(k)})
        if fmt:
            p.meta["format_def"] = fmt[:1500]
        return p

    if "nginx" in kinds:
        exe = next((s.get("exe_path") for s in servers if s.get("engine") == "nginx" and s.get("exe_path")), None)
        info = nginx_info(exe)
        args = [exe or "nginx"]
        if os.name == "nt" and exe:
            args += ["-p", os.path.dirname(exe) + os.sep]      # relative conf/ paths resolve against the exe dir
        text = _run(args + ["-T"])
        formats, logs = parse_nginx_config(text) if "http" in text else ({}, [])
        for lg in logs:
            fmt = formats.get(lg["format"]) or COMBINED_NGINX
            p = compile_nginx(fmt, lg["format"])
            if lg["format"] == "combined":
                p.fallback = True                  # combined + appended fields (heuristic)
            path = lg["path"]
            if not os.path.isabs(path) and info.get("conf_path"):
                path = os.path.normpath(os.path.join(os.path.dirname(os.path.dirname(info["conf_path"])), path))
            add("nginx", path, meta(p, info, lg, fmt), lg.get("site"))
        if not logs:
            cands = glob.glob("/var/log/nginx/*access*.log")
            if exe:
                cands.append(os.path.join(os.path.dirname(exe), "logs", "access.log"))
            for c in cands or ["/var/log/nginx/access.log"]:
                add("nginx", c, meta(default_parser("nginx"), info))

    if "apache" in kinds:
        exe = next((s.get("exe_path") for s in servers if s.get("engine") == "apache" and s.get("exe_path")), None)
        info = apache_info(exe)
        texts, penv, proot, pset = _apache_conf_texts(), None, None, set()
        try:                                               # v9.6.8: the configuration the running server was started with
            from collectors import apm_configure_web as _W  # (-f / -d: Oracle HTTP Server, IBM HTTP Server, a custom build)
            ctx = _W.apache_locate()
            if ctx.get("main") and os.path.isfile(ctx["main"]):
                penv, proot = dict(ctx.get("env") or {}), ctx.get("root")
                pfiles, _ = _W.apache_files(_W.real(ctx["main"]), proot, penv)
                for t in pfiles.values():
                    penv.update(_W.apache_defines(t))
                pset = set(pfiles)
                if ctx.get("running") and (ctx.get("env") is not None):
                    texts = []                             # started with its own -f / -d: the files in the usual places are not its
                have = {os.path.realpath(f) for f, _ in texts}
                texts += [(f, t) for f, t in pfiles.items() if os.path.realpath(f) not in have]
        except Exception as e:                             # noqa: BLE001
            log("apache process configuration not read:", e)
        formats, logs = parse_apache_config(texts, penv)
        for lg in logs:
            if proot and "${" not in proot and lg.get("file") in pset and not os.path.isabs(lg["path"]) and "${" not in lg["path"]:
                lg["path"] = os.path.normpath(os.path.join(proot, lg["path"]))
            fmt = lg["format"] if lg.get("inline") else formats.get(lg["format"], COMBINED_APACHE)
            p = compile_apache(fmt, "inline" if lg.get("inline") else lg["format"])
            if lg["format"] in ("combined", "common"):
                p.fallback = True
            add("apache", _resolve_apache_path(lg["path"]), meta(p, info, lg, fmt), lg.get("site"))
        if not logs:
            cands = (glob.glob("/var/log/apache2/*access*.log") + glob.glob("/var/log/httpd/*access_log*"))
            if exe:
                cands.append(os.path.join(os.path.dirname(os.path.dirname(exe)), "logs", "access.log"))
            for c in [c for c in cands if not c.endswith((".gz", ".1"))] or ["/var/log/apache2/access.log"]:
                add("apache", c, meta(default_parser("apache"), info))
    return out


# ── the collector ──────────────────────────────────────────────────────────
class ApmWebCollector:
    """Always-on collector (start/stop). Emits nothing when no web server runs here."""

    def __init__(self, dispatch: Callable, machine_info: dict, poll_interval: float = 1.0,
                 rediscover_seconds: float = 300.0, status_seconds: float = 300.0):
        self._dispatch = dispatch
        self._mi = machine_info
        self._poll = poll_interval
        self._rediscover = rediscover_seconds
        self._status_every = status_seconds
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.sources: Dict[str, LogSource] = {}
        self.rollup = Rollup()
        self.sampler = Sampler()
        self.samples: List[Dict[str, Any]] = []
        self._last_disc = self._last_sample = self._last_status = 0.0
        from collectors.apm_evidence import EvidenceCollector
        self.evidence = EvidenceCollector()
        try:                                                     # v9.1: Oracle Forms & Reports
            from collectors.apm_forms import FormsCollector
            self.forms = FormsCollector()
        except Exception:                                       # noqa: BLE001
            self.forms = None

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="apm-web", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=4)
        for s in self.sources.values():
            s.close()
        self.evidence.close()

    # ---------------------------------------------------------------- loop --
    def _run(self):
        while not self._stop.is_set():
            try:
                self._tick(time.time())
            except Exception as e:                              # noqa: BLE001
                log("loop error:", repr(e)[:300])
            self._stop.wait(agent_perf.knob("APM_WEB_POLL_SECONDS", self._poll))

    def _tick(self, now: float, discover: bool = True):
        """One loop iteration: read the logs, ship evidence, samples, complete-minute rollups, status."""
        # v9.6.6: a container that was recreated leaves its old log behind - look again after 30 s, not 5 min
        lost = any(s.decoder is not None or s.path.startswith("container ") for s in self.sources.values() if s.error == "missing")
        if discover and now - self._last_disc >= (min(30.0, self._rediscover) if lost else self._rediscover):
            self._last_disc = now
            self._discover()
        for src in list(self.sources.values()):
            self._consume(src, src.read())
        self.evidence.poll(now)
        ev = self.evidence.due(now)
        if now - self._last_sample >= 10:
            self._last_sample = now
            self._flush_samples()
            ev += self.evidence.take_standalone()
        for i in range(0, len(ev), 200):
            self._emit("lines", {"rows": ev[i:i + 200]}, category="apm_evidence")
        # complete minutes, every iteration — independent of evidence (v8.7 only flushed them
        # while evidence lines were being shipped, so the overview lost most minutes)
        rows = self.rollup.flush(now - 5)
        for i in range(0, len(rows), 200):
            self._emit("rollup", {"rows": rows[i:i + 200]})
        if now - self._last_status >= 30:
            self._last_status = now
            self._emit_status(force=(now % self._status_every) < 30)
        if self.forms is not None and self.forms.due(now):
            try:
                body = self.forms.collect(now)
            except Exception as e:                              # noqa: BLE001
                log("forms/reports:", repr(e)[:200])
                body = None
            if body:
                self._emit("forms", body)

    def _discover(self):
        servers, homes = [], []
        try:
            from collectors.webprobe.detect import detect_servers
            servers = detect_servers(include_docker=False)
        except Exception as e:                                  # noqa: BLE001
            log("server detection failed:", e)
        domains = []
        try:
            from collectors.appprobe.detect import detect_appservers
            apps = detect_appservers()
            homes = [a.get("jboss_home") for a in apps if a.get("jboss_home")]
            domains = [a.get("domain_home") for a in apps if a.get("domain_home")]      # v9.1: WebLogic
        except Exception:                                       # noqa: BLE001
            homes = []
        try:
            self.evidence.rediscover([s for s in servers if s.get("engine")], homes, domains)   # v9.3: full info (exe path) for OS-aware log paths
        except Exception as e:                                  # noqa: BLE001
            log("evidence log discovery failed:", e)
        # v9.6.6: a server in a container is not a host server (its paths are the container's)
        procs = None
        if os.name != "nt":
            try:
                from collectors import apm_containers as AC
                procs = AC.web_processes()
                servers = AC.host_servers(servers, procs)
            except Exception as e:                              # noqa: BLE001
                log("container detection failed:", e)
        try:
            found = discover_logs(servers)
        except Exception as e:                                  # noqa: BLE001
            log("log discovery failed:", e)
            return
        try:                                                    # v9.7.0: WebLogic's own access logs are a request source
            found += discover_wls_logs(domains)
        except Exception as e:                                  # noqa: BLE001
            log("WebLogic access-log discovery failed:", e)
        for server, path, parser, site in found:
            if path in self.sources and isinstance(self.sources[path].parser, ElfParser):
                continue                                        # keeps the field list it has learned
            if path not in self.sources:
                self.sources[path] = LogSource(server, path, parser, site)
                log(f"tailing {server} log {path} (format {parser.name})")
            else:
                self.sources[path].parser = parser
        if os.name == "nt" or os.environ.get("APM_IIS_CONFIG"):   # v9.9.0: Microsoft IIS - one log per site
            try:
                from collectors import apm_iis
                apm_iis.sources(self.sources, log=log)
            except Exception as e:                              # noqa: BLE001
                log("IIS log discovery failed:", repr(e)[:300])
        if procs is not None:
            self._discover_containers(procs)

    def _discover_containers(self, procs):
        """Access logs of nginx / Apache in containers and pods (collectors/apm_containers.py). A container that
        was recreated keeps its log's name; its lines are read from the new place."""
        from collectors import apm_containers as AC
        try:
            found = AC.discover(procs)
        except Exception as e:                                  # noqa: BLE001
            log("container log discovery failed:", repr(e)[:300])
            return
        keys = set()
        for d in found:
            key = d["key"]
            keys.add(key)
            cur = self.sources.get(key)
            file = d["file"] or key
            if cur is None or cur.file != file or cur.fixed_error != d["error"]:
                if cur is not None:
                    cur.close()
                src = LogSource(d["server"], key, d["parser"], d["site"], file=file, decoder=AC.decoder_for(d["decoder"], d["stream"] or "stdout"),
                                fixed_error=d["error"])
                if cur is not None:                             # the same log after a restart: keep its counters
                    src.lines, src.parsed, src.with_rt, src.with_urt, src.with_rid = cur.lines, cur.parsed, cur.with_rt, cur.with_urt, cur.with_rid
                self.sources[key] = src
                log(f"tailing {d['server']} log {key} via {d['file'] or 'nothing: ' + str(d['error'])[:80]} (format {d['parser'].name})")
            else:
                cur.parser = d["parser"]
        for key in [k for k in self.sources if k.startswith("container ") and k not in keys]:
            self.sources.pop(key).close()                       # the container is gone

    def _consume(self, src: LogSource, lines: List[str]):
        for ln in lines:
            src.lines += 1
            try:
                rec = src.parser.parse(ln)
                r = normalize(rec, src.server, src.site) if rec else None
            except Exception:                                   # noqa: BLE001
                r = None
            if not r:
                continue
            src.parsed += 1
            if r["rt_ms"] is not None:
                src.with_rt += 1
            if r["urt_ms"] is not None:
                src.with_urt += 1
            if r["request_id"]:
                src.with_rid += 1
            self.rollup.add(r)
            d = self.sampler.decide(r)
            if d:
                reason, weight = d
                if reason in ("error", "slow"):
                    # evidence needs an id to hang on: the logged request id, else a stable synthetic one
                    if not r["request_id"]:
                        r["request_id"] = "apm-" + hashlib.sha1(
                            f"{src.path}|{r['ts']}|{r['client_ip']}|{r['method']}|{r['path']}".encode()).hexdigest()[:24]
                    try:
                        self.evidence.note(dict(r, ts_epoch=r["ts"]), ln.rstrip("\r\n"), src.path, r["request_id"])
                    except Exception:                           # noqa: BLE001
                        pass
                row = dict(r)
                row["ts"] = _iso(r["ts"])
                row["log_path"] = src.path
                row["sample_reason"] = reason
                row["weight"] = weight
                self.samples.append(row)
                if len(self.samples) >= 100:
                    self._flush_samples()

    def _flush_samples(self):
        if self.samples:
            rows, self.samples = self.samples, []
            self._emit("samples", {"rows": rows})

    def _emit_status(self, force=False):
        ev_sources = self.evidence.sources()
        if not self.sources and not ev_sources:
            return
        out = []
        ev_key = tuple((e["log_path"], e["status"]) for e in ev_sources)
        changed = force or ev_key != getattr(self, "_ev_key", None)
        self._ev_key = ev_key
        for src in self.sources.values():
            st = src.status()
            key = (st["status"], tuple(st["missing"]))
            if key != src.last_status_key:
                changed = True
                src.last_status_key = key
            out.append(st)
        if changed:
            worst = "low" if any(s["status"] in ("unreadable", "unparsed", "no_timing") for s in out) else "info"
            self._emit("status", {"sources": out, "evidence_sources": ev_sources}, severity=worst)

    def _emit(self, kind: str, body: dict, severity: str = "info", category: str = "apm_web"):
        ev = {"category": category, "kind": kind, "action": f"apm_{kind}", "severity": severity,
              "outcome": "success", "collector": "apm_web",
              "timestamp": _iso(time.time()), **body}
        try:
            self._dispatch(ev, self._mi)
        except Exception as e:                                  # noqa: BLE001
            log("dispatch failed:", e)
