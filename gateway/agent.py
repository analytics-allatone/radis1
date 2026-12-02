#!/usr/bin/env python3
"""RADIS WAF gateway agent (runs inside the gateway container).

  * pulls the configuration bundle from RADIS every SYNC_SECONDS
  * stages it, validates with `nginx -t`, swaps it in and reloads —
    and rolls back to the previous config if validation fails
  * keeps the last good bundle on disk and serves it at start-up, so a node
    that boots while RADIS is unreachable still protects its sites
  * keeps nginx running (restarts it if it exits)
  * finds the GeoIP databases (Country or City for the country, City for city names,
    ASN for AS number + organisation; any path), proves them with lookups and writes the
    node's own nginx include (/etc/nginx/sentinel-node/http.conf)
  * tails the access log + ModSecurity audit log, joins them on the request id
    and ships attack events back to RADIS (buffered if it is unreachable)
  * aggregates ALL traffic into per-minute rollups per site (requests, blocks, bots,
    status classes, bytes, latency histograms, top paths/countries/status — and since
    v8.9 every analytics dimension: city, ASN, client IP, cache status, content type,
    referrer, browser / OS / device, HTTP + TLS version, method, origin status / address /
    connection failures, served by WAF vs cache vs origin, mitigations by action and
    product, visits and pageviews; see Rollups)
  * ships nginx error-log lines and every configuration sync result (with the
    nginx -t output of a rejected configuration) to RADIS → WAF → Logs
  * v8.9: reports the node's load (CPU, memory, connections, requests/s) with every
    status; probes the origins of every upstream that has an active health check
    (bundle file upstreams.json) and writes /etc/nginx/sentinel-node/upstreams/<name>.conf
    with `down` on failed origins (the bundle itself never changes); counts requests
    and 5xx per origin; runs commands from the console (keepalived priority / failover
    through the host helper sentinel-waf-ha.service, test fetch, probe now)
  * v9.0: every line the agent prints (and everything else on the container's stdout /
    stderr, nginx start-up output included) also reaches WAF → Logs as kind "container",
    repeats folded into one entry with a count and the first / last time; the unsent log
    queue is kept in STATE_DIR/logspool.json (bounded, written atomically) so nothing is
    lost across restarts or long outages; every failed call to RADIS is classified
    (timeout, refused, no route, DNS, TLS, HTTP 401, HTTP 502/503/504) and an outage is
    reported once — with the diagnosis and the exact fix — on the first success after it
    (kind "connectivity", and in /status); /status carries `serving`, the sites the
    RUNNING nginx serves (also after restoring the last good configuration at start-up)

Environment:
  GUARDLYNX_URL        e.g. https://guardlynx.bank.local:8000   (required)
  GATEWAY_TOKEN        token from WAF → Gateways → Register      (required)
  CONTROL_URL          address the gateway forwards ACME HTTP-01 checks to (default GUARDLYNX_URL)
  GUARDLYNX_CA         CA bundle to trust for GUARDLYNX_URL (internal PKI); GUARDLYNX_INSECURE=1 to skip
  SYNC_SECONDS         default 10
  WAF_GEOIP_PATH       GeoIP database file, or a directory searched for GeoLite2-Country/City/ASN.mmdb,
                       dbip-country(-lite).mmdb … (default /etc/nginx/geoip); a file also brings the
                       City / ASN databases that sit next to it
  WAF_TRUSTED_PROXIES  comma-separated load balancer addresses/CIDRs whose X-Forwarded-For is trusted
  WAF_NODE_NAME        name shown in the console (default: container host name)
  WAF_HA_VIP           keepalived virtual IP of this node's group (informational)
  LOG_BUFFER           unsent WAF → Logs entries kept (default 20000; oldest dropped and counted)
  LOG_SPOOL_MB         size limit of the persisted log queue STATE_DIR/logspool.json (default 10)
  WAF_CAPTURE_OUTPUT   0 = do not route the container's stdout/stderr into WAF → Logs (default 1)
Standard library only.
"""
from __future__ import annotations

import errno
import http.client
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict, deque

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mmdb  # noqa: E402  (gateway/mmdb.py, shipped next to this file)
try:                                  # v9.6.3: the CAPTCHA verifier (glx_captcha.py + glx_captcha_server.py next to this file)
    import glx_captcha_server as captcha_server  # noqa: E402
except Exception as _e:               # noqa: BLE001 - an incomplete copy must not stop the gateway
    captcha_server = None
    _CAPTCHA_IMPORT_ERROR = repr(_e)

AGENT_VERSION = "9.14.0"

URL = os.environ.get("GUARDLYNX_URL", "").rstrip("/")
TOKEN = os.environ.get("GATEWAY_TOKEN", "")
CONTROL_URL = os.environ.get("CONTROL_URL", URL).rstrip("/")
SYNC = int(os.environ.get("SYNC_SECONDS", "10"))
CONF = os.environ.get("CONF_DIR", "/etc/nginx/sentinel")
NODE_DIR = os.environ.get("NODE_DIR", "/etc/nginx/sentinel-node")
STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/sentinel-waf")
LOGS = os.environ.get("LOG_DIR", "/var/log/sentinel-waf")
NGINX_CONF = os.environ.get("NGINX_CONF", "/etc/nginx/nginx.conf")
NGINX_PID = os.environ.get("NGINX_PID", "/run/nginx.pid")
STATUS_URL = os.environ.get("NGINX_STATUS_URL", "http://127.0.0.1:8081/__sentinel/status")
GEOIP_PATH = os.environ.get("WAF_GEOIP_PATH") or os.environ.get("GEOIP_DB") or "/etc/nginx/geoip"
TRUSTED_PROXIES = [x.strip() for x in os.environ.get("WAF_TRUSTED_PROXIES", "").split(",") if x.strip()]
REAL_IP_HEADER = os.environ.get("WAF_REAL_IP_HEADER", "X-Forwarded-For")
NODE_NAME = os.environ.get("WAF_NODE_NAME") or socket.gethostname()
ROLE = (os.environ.get("WAF_ROLE") or "waf").strip().lower()      # v9.5: waf | lb (RADIS LB pair node)
HOST_IP = (os.environ.get("WAF_HOST_IP") or "").strip()            # v9.5: the host's primary address (set by setup-waf.sh)

# v9.5: an LB pair node runs nginx as a TCP (stream) load balancer on 80 / 443 — no HTTP sites, so the
# main configuration has no :80 / :443 http servers (they would collide with the stream listeners)
LB_NGINX_CONF = """# RADIS LB pair node (v9.5) - written by the gateway agent at start (WAF_ROLE=lb)
include /etc/nginx/modules-enabled/*.conf;
user www-data;
worker_processes auto;
pid /run/nginx.pid;
error_log /var/log/sentinel-waf/error.log warn;
events { worker_connections 8192; }
http {
    access_log off;
    server {
        listen 127.0.0.1:8081;
        location = /__sentinel/health { return 200 "ok\\n"; }
        location = /__sentinel/status { stub_status; }
    }
    include /etc/nginx/sentinel/http.conf;
}
stream {
    include /etc/nginx/sentinel/stream/*.conf;
}
"""


def write_lb_main_conf() -> None:
    """WAF_ROLE=lb: the stream-only main configuration (the image's nginx.conf serves WAF nodes)."""
    os.makedirs("/etc/nginx/sentinel/stream", exist_ok=True)
    cur = ""
    try:
        with open(NGINX_CONF, encoding="utf-8") as f:
            cur = f.read()
    except OSError:
        pass
    if cur != LB_NGINX_CONF:
        with open(NGINX_CONF, "w", encoding="utf-8") as f:
            f.write(LB_NGINX_CONF)
        log("LB pair node: stream (TCP) load-balancer configuration written to " + NGINX_CONF)
HA_STATE_FILE = os.environ.get("WAF_HA_STATE_FILE", "/run/sentinel-waf-ha/state")
HA_DIR = os.path.dirname(HA_STATE_FILE)
HA_VIP = os.environ.get("WAF_HA_VIP", "")
HELPER_MAX_AGE = 30                                      # s since the host helper's last heartbeat
LOCAL_HTTP = int(os.environ.get("WAF_LOCAL_HTTP_PORT", "80"))     # nginx inside the container (test fetch)
LOCAL_HTTPS = int(os.environ.get("WAF_LOCAL_HTTPS_PORT", "443"))
MAX_LOG_BYTES = int(os.environ.get("MAX_LOG_MB", "200")) * 1024 * 1024
ROLLUP_SECONDS = int(os.environ.get("ROLLUP_SECONDS", "15"))
CACHE_DIR = os.environ.get("WAF_CACHE_DIR", "/var/cache/sentinel-waf")   # nginx proxy_cache (v8.9 static-asset cache)
API = f"{URL}/api/v1/waf-gateway"

STATE = {"version": None, "stop": False, "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
         "failures": 0, "last_result": None, "geo": None, "geo_sig": None, "update_logged": 0,
         "dropped_logs": 0, "dropped_reported": 0, "node_mode": None,
         "serving": None, "serving_version": None,      # v9.0: sites the RUNNING nginx serves
         "spool_dirty": False, "logs_posted_at": 0.0}
QUEUE: deque = deque(maxlen=20000)                     # attack events
# APM: per-request timing for every proxied request (oldest dropped if RADIS is unreachable)
RUM_PATH = "/__radis/rum"                                # v9.14.0 browser-timing beacons (and /__radis/rum.js)
TIMINGS: deque = deque(maxlen=int(os.environ.get("APM_TIMING_BUFFER", "50000")))
APM_TIMINGS = os.environ.get("APM_TIMINGS", "1") != "0"
# gateway log entries for WAF → Logs; v9.0: persisted in STATE_DIR/logspool.json (bounded by
# count here and by LOG_SPOOL_MAX_BYTES on disk; the oldest are dropped and counted)
LOGBUF: deque = deque(maxlen=int(os.environ.get("LOG_BUFFER", "20000")))
LOG_SPOOL = "logspool.json"
LOG_SPOOL_MAX_BYTES = int(float(os.environ.get("LOG_SPOOL_MB", "10")) * 1024 * 1024)
SPOOL_SAVE_SECONDS = int(os.environ.get("LOG_SPOOL_SAVE_SECONDS", "30"))
INFLIGHT: list = []        # the log batch being uploaded right now (kept in the spool too: at-least-once)
ROLLQ: deque = deque(maxlen=int(os.environ.get("ROLLUP_BUFFER", "20000")))    # traffic rollups (≈ 2 weeks of 1 site)
FEATURES = {"logs": True, "rollups": True}
LOCK = threading.RLock()                                # re-entrant: log() may run while a buffer is locked
CMD_RESULTS: deque = deque(maxlen=50)                   # results of console commands, shipped with the next status
CMD_SEEN: deque = deque(maxlen=200)                     # command ids already executed (the server resends until acked)
OUT_FD: int | None = None       # the container's real stdout once capture_output() routed fd 1/2 through a pipe


def _emit(text: str) -> None:
    """Write to the container's stdout (what `podman logs` shows), bypassing the capture pipe."""
    if OUT_FD is None:
        try:
            sys.stdout.write(text)
            sys.stdout.flush()
        except (OSError, ValueError):
            pass
        return
    data = text.encode("utf-8", errors="replace")
    while data:
        try:
            n = os.write(OUT_FD, data)
        except InterruptedError:
            continue
        except OSError:
            return
        data = data[n:]


def log(*a):
    """One line on stdout (`podman logs sentinel-waf`) — and, folded, in WAF → Logs as kind container."""
    msg = " ".join(str(x) for x in a)
    _emit(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} [waf-gateway] {msg}\n")
    try:
        CONTAINER.add(msg, source="agent")
    except Exception:                                    # noqa: BLE001 — logging must never break the caller
        pass


def _iso(t: float | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t if t is not None else time.time()))


def _enqueue_log(e: dict) -> None:
    """Append one entry to the upload queue; when full the oldest is dropped and counted."""
    with LOCK:
        if len(LOGBUF) == LOGBUF.maxlen:
            STATE["dropped_logs"] += 1
            LOGBUF[0]["_q"] = False                     # evicted: a repeat must not be folded into it
        e["_q"] = True                                   # waiting in the upload queue (merge target)
        LOGBUF.append(e)
        STATE["spool_dirty"] = True


def glog(kind: str, level: str, message: str, detail: dict | None = None, ts: float | None = None, count: int = 1):
    """Queue one entry for WAF → Logs (bounded; the oldest is dropped when full)."""
    e = {"ts": _iso(ts), "kind": kind, "level": level, "message": message[:4000], "detail": detail, "count": count}
    _enqueue_log(e)
    return e


# ── v9.0: container output → WAF → Logs (kind "container"), folded ───────────
_TS_RX = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?|\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}")
_HEX_RX = re.compile(r"\b[0-9a-fA-F]{12,}\b")
_NUM_RX = re.compile(r"\d+(?:\.\d+)?")
_ERR_RX = re.compile(r"\b(failed|failure|fails|error|errors|unreachable|rejected|refused|traceback|exception|"
                     r"emerg|crit|alert|fatal)\b|\[(?:emerg|alert|crit|error)\]")
_WARN_RX = re.compile(r"\b(paused|warning|warnings|warn|retry|retrying|retries|still unreachable)\b|\[warn\]")


def container_key(text: str) -> str:
    """Lines that differ only in numbers, timestamps or long hex ids fold together."""
    s = _TS_RX.sub("<ts>", text.strip())
    s = _HEX_RX.sub("<id>", s)
    return _NUM_RX.sub("#", s)[:400]


def container_level(text: str) -> str:
    """failed / error / unreachable / rejected → error; paused / warning / retry → warn; else info."""
    low = text.lower()
    if _ERR_RX.search(low):
        return "error"
    if _WARN_RX.search(low):
        return "warn"
    return "info"


def _merge(e: dict, n: int, t: float, text: str) -> None:
    e["count"] = min(int(e.get("count") or 1) + n, 10 ** 7)
    det = e.get("detail") if isinstance(e.get("detail"), dict) else {}
    det["last_ts"] = _iso(t)
    if text != e.get("message"):
        det["last"] = text[:1000]                        # e.g. the latest "logs=221" of a folded line
    e["detail"] = det


class ContainerLog:
    """Lines the agent prints — and everything else on the container's stdout/stderr — as
    WAF → Logs entries of kind "container". Lines that are identical after numbers and
    timestamps are normalised fold into one entry with `count`, detail.first_ts and
    detail.last_ts:
      * the first occurrence is queued at once, so the console sees it live;
      * a repeat is added to that entry while it still waits in the upload queue — an
        outage of any length (nothing can be uploaded) leaves ONE entry per distinct line;
      * after the entry was uploaded, repeats are held and queued as one entry per
        FOLD_SECONDS (a line repeating every 10 s while RADIS answers → 1 entry / 5 min);
      * while the entry is being uploaded (_f) repeats are held without a new entry — a failed
        upload (a timeout takes 20 s) folds them back into it."""
    FOLD_SECONDS = int(os.environ.get("CONTAINER_LOG_FOLD_SECONDS", "300"))
    MAX_GROUPS = 2000

    def __init__(self):
        self.groups: OrderedDict = OrderedDict()        # key → group

    @staticmethod
    def _entry(text: str, level: str, source: str, first: float, last: float, n: int, key: str) -> dict:
        return {"ts": _iso(first), "kind": "container", "level": level, "message": text[:4000],
                "detail": {"first_ts": _iso(first), "last_ts": _iso(last), "source": source}, "count": n, "_k": key}

    def _queue(self, key: str, g: dict, now: float) -> None:
        e = self._entry(g["ptext"], g["level"], g["source"], g["pfirst"], g["plast"], g["pending"], key)
        g.update(entry=e, queued_at=now, pending=0, pfirst=None, plast=None, ptext=None)
        _enqueue_log(e)

    def add(self, text: str, ts: float | None = None, source: str = "agent", level: str | None = None) -> None:
        text = (text or "").rstrip()
        if not text.strip():
            return
        now = ts if ts is not None else time.time()
        key = container_key(text)
        with LOCK:
            g = self.groups.get(key)
            if g is None:
                g = self.groups[key] = {"entry": None, "queued_at": 0.0, "last": now, "pending": 0, "pfirst": None,
                                        "plast": None, "ptext": None, "level": level or container_level(text), "source": source}
            else:
                self.groups.move_to_end(key)
            g["last"] = now
            e = g["entry"]
            if e is not None and e.get("_q"):
                _merge(e, 1, now, text)
                STATE["spool_dirty"] = True
                return
            g["pending"] += 1
            g["pfirst"] = g["pfirst"] or now
            g["plast"], g["ptext"] = now, text
            # while its entry is being uploaded the repeats wait: a failed upload folds them back into it
            if now - g["queued_at"] >= self.FOLD_SECONDS and not (e or {}).get("_f"):
                self._queue(key, g, now)
            while len(self.groups) > self.MAX_GROUPS:
                k, old = self.groups.popitem(last=False)
                if old["pending"]:
                    self._queue(k, old, now)

    def flush(self, now: float | None = None, force: bool = False) -> None:
        """Queue held repeats whose window ended (all of them with force); forget idle lines."""
        now = now if now is not None else time.time()
        with LOCK:
            for key, g in list(self.groups.items()):
                if g["pending"] and (force or (now - g["queued_at"] >= self.FOLD_SECONDS and not (g["entry"] or {}).get("_f"))):
                    self._queue(key, g, now)
                elif not g["pending"] and now - g["last"] > self.FOLD_SECONDS and not (g["entry"] or {}).get("_q"):
                    self.groups.pop(key, None)

    def reconcile(self, batch: list) -> None:
        """A failed upload put `batch` back in the queue: fold the repeats held meanwhile into it."""
        with LOCK:
            for e in batch:
                g = self.groups.get(e.get("_k")) if e.get("_k") else None
                if g is not None and g["entry"] is e and g["pending"]:
                    _merge(e, g["pending"], g["plast"], g["ptext"])
                    g.update(pending=0, pfirst=None, plast=None, ptext=None)

    def adopt(self, entries) -> None:
        """After a restart: entries restored from the spool are merge targets again."""
        with LOCK:
            for e in entries:
                k = e.get("_k")
                if e.get("kind") != "container" or not k or not e.get("_q"):
                    continue
                last = _epoch((e.get("detail") or {}).get("last_ts")) or time.time()
                self.groups[k] = {"entry": e, "queued_at": _epoch(e.get("ts")) or last, "last": last, "pending": 0,
                                  "pfirst": None, "plast": None, "ptext": None, "level": e.get("level") or "info",
                                  "source": (e.get("detail") or {}).get("source") or "agent"}


CONTAINER = ContainerLog()


def _output_line(text: str) -> None:
    CONTAINER.add(text, source="output")


def _pump_output(r: int, orig: int) -> None:
    """Copy the captured stdout/stderr to the real stdout and ship each line (kind container).
    A Python traceback becomes one entry. If this thread ever fails, fd 1/2 go back to the
    real stdout so a full pipe can never block the agent."""
    buf, tb = b"", []
    try:
        while True:
            try:
                chunk = os.read(r, 65536)
            except InterruptedError:
                continue
            if not chunk:
                break
            data = chunk
            while data:
                try:
                    data = data[os.write(orig, data):]
                except InterruptedError:
                    continue
                except OSError:
                    break
            buf += chunk
            while b"\n" in buf or len(buf) > 8192:
                if b"\n" in buf:
                    raw, buf = buf.split(b"\n", 1)
                else:
                    raw, buf = buf[:8192], buf[8192:]
                line = raw.decode("utf-8", errors="replace").rstrip("\r")
                if tb:
                    tb.append(line)
                    if line and not line[:1].isspace() and not line.startswith(("Traceback", "During handling")):
                        _output_line("\n".join(tb))     # the exception line ends the traceback
                        tb = []
                    elif len(tb) > 200:
                        _output_line("\n".join(tb)); tb = []
                    continue
                if line.startswith(("Traceback (most recent call last)", "Exception in thread")):
                    tb = [line]
                    continue
                _output_line(line)
    except Exception:                                    # noqa: BLE001
        pass
    try:                                                 # never leave fd 1/2 on a pipe nobody reads
        os.dup2(orig, 1)
        os.dup2(orig, 2)
    except OSError:
        pass


def capture_output() -> bool:
    """Route this process's stdout/stderr — and that of every child it starts — through a
    pipe: each line is still written to the container's stdout and also shipped to
    WAF → Logs (kind container). log() writes to the real stdout directly (it ships its own
    lines), so nothing is shipped twice."""
    global OUT_FD
    if OUT_FD is not None or os.environ.get("WAF_CAPTURE_OUTPUT", "1") == "0":
        return False
    try:
        sys.stdout.flush()
        sys.stderr.flush()
        orig = os.dup(1)
        r, w = os.pipe()
        os.dup2(w, 1)
        os.dup2(w, 2)
        os.close(w)
    except OSError:
        return False
    OUT_FD = orig
    threading.Thread(target=_pump_output, args=(r, orig), daemon=True, name="output-capture").start()
    return True


def _ctx():
    if os.environ.get("GUARDLYNX_INSECURE") == "1":
        c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
        return c
    ca = os.environ.get("GUARDLYNX_CA")
    return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()


CTX = _ctx()


def call(method: str, path: str, body=None, timeout=20):
    """(status, parsed body). Raises on network errors (callers use safe_call)."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, method=method,
                                 headers={"X-Gateway-Token": TOKEN, "Content-Type": "application/json",
                                          "User-Agent": f"GuardLynx-WAF-Gateway/{AGENT_VERSION}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=CTX if URL.startswith("https") else None) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return 304, None
        return e.code, e.read()[:2000].decode(errors="replace")


def safe_call(method: str, path: str, body=None, timeout=20):
    """Like call() but a network failure is (0, reason) instead of an exception — an
    unreachable RADIS must never kill a shipping thread. v9.0: every result feeds the
    outage tracker (CONN): a network failure, HTTP 401/403 or HTTP 502/503/504 is a failed
    attempt, any other answer means RADIS is reachable."""
    try:
        code, resp = call(method, path, body, timeout)
    except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as e:
        reason = str(getattr(e, "reason", e))[:500] or e.__class__.__name__
        CONN.failure(classify_error(e), reason, path)
        return 0, reason
    if code in (401, 403):
        CONN.failure("http_401", f"HTTP {code}: {str(resp)[:300]}", path)
    elif code in (502, 503, 504):
        CONN.failure("http_5xx", f"HTTP {code}: {str(resp)[:300]}", path)
    else:
        CONN.success()
    return code, resp


# ── v9.0: why RADIS cannot be reached, and outage records ────────────────
CONN_LABELS = {"timeout": "timeout", "no_route": "no route to host", "refused": "connection refused",
               "dns": "DNS failure", "tls": "TLS error", "http_401": "HTTP 401/403", "http_5xx": "HTTP 502/503/504",
               "reset": "connection reset", "other": "other error"}
_CAUSE_ORDER = ("no_route", "timeout", "refused", "http_401", "dns", "tls", "http_5xx", "reset", "other")


def classify_error(e: BaseException) -> str:
    """A failed call to RADIS → timeout | no_route | refused | dns | tls | reset | other."""
    r = getattr(e, "reason", None)
    r = r if isinstance(r, BaseException) else e
    s = str(r).lower()
    if isinstance(r, ssl.SSLError) or "certificate verify failed" in s or "wrong version number" in s:
        return "tls"
    if isinstance(r, socket.gaierror) or "name or service not known" in s or "temporary failure in name resolution" in s \
            or "nodename nor servname" in s or "no address associated" in s:
        return "dns"
    if isinstance(r, (socket.timeout, TimeoutError)) or "timed out" in s:
        return "timeout"
    en = getattr(r, "errno", None)
    if isinstance(r, ConnectionRefusedError) or en == errno.ECONNREFUSED or "connection refused" in s:
        return "refused"
    if en in (errno.EHOSTUNREACH, errno.ENETUNREACH) or "no route to host" in s or "network is unreachable" in s:
        return "no_route"
    if isinstance(r, (ConnectionResetError, BrokenPipeError, ConnectionAbortedError)) or "reset by peer" in s \
            or "remote end closed" in s:
        return "reset"
    return "other"


def _target() -> tuple[str, int]:
    u = urllib.parse.urlsplit(URL)
    try:
        port = u.port
    except ValueError:
        port = None
    return (u.hostname or "?"), (port or (443 if u.scheme == "https" else 80))


def diagnose(cause: str) -> tuple[str, str]:
    """(diagnosis, exact fix) for the dominant failure class of an outage."""
    host, port = _target()
    if cause in ("timeout", "no_route"):
        what = ("connections to RADIS are rejected with 'no route to host' (errno 113)" if cause == "no_route"
                else "connections to RADIS time out")
        diag = (f"{what} — the gateway host's firewall drops the container's outbound traffic "
                "(a firewalld reload removes Podman's forwarding / NAT rules)")
        fix = (f"on the gateway host run `sudo bash waf-firewall.sh apply` (then `sudo bash waf-firewall.sh status` "
               f"tests {host}:{port} from inside the container)")
        if cause == "timeout":
            fix += (f"; if the gateway HOST cannot reach {host}:{port} either (`curl -m 5 {URL}`), allow TCP {port} "
                    "from this gateway in the OCI security list / NSG and in the RADIS server's firewall")
        return diag, fix
    if cause == "refused":
        return (f"nothing listens on {host}:{port} — RADIS is down or restarting",
                "on the RADIS server: `docker compose ps` and `docker logs sentinel`; start it with "
                f"`docker compose up -d`; check that GUARDLYNX_URL uses the console port ({port})")
    if cause == "http_401":
        return ("RADIS rejects this gateway's token (wrong, or rotated in the console)",
                "WAF → Gateways → Rotate token, then on the gateway host: "
                "`sudo bash setup-waf.sh --reuse-config --token <new token>`")
    if cause == "dns":
        return (f"the gateway cannot resolve {host}",
                "use RADIS's IP address in --url, or fix DNS on the gateway host (/etc/resolv.conf — "
                "the container uses the host's resolvers)")
    if cause == "tls":
        return (f"TLS to {host}:{port} fails — the certificate is not trusted or does not match the name",
                "rerun setup-waf.sh with --ca /path/to/internal-ca.pem (or a --url whose name matches the "
                "certificate); --insecure only in a lab")
    if cause == "http_5xx":
        return ("a proxy / load balancer in front of RADIS answers 502/503/504 — the RADIS API behind it "
                "is down or overloaded", "check the RADIS API container (`docker logs sentinel`) and the proxy in front of it")
    if cause == "reset":
        return ("the connection is reset — RADIS restarted, or a proxy / IPS / firewall between the gateway "
                "and RADIS closes it", f"if it persists, check the devices between the gateway and {host}:{port}")
    return ("RADIS could not be reached",
            "on the gateway host run `sudo bash diagnose-waf.sh` (section 'Outbound from the container')")


def _dur(s: float) -> str:
    s = int(max(0, s))
    if s < 120:
        return f"{s} s"
    if s < 7200:
        return f"{s // 60} min"
    return f"{s // 3600} h {s % 3600 // 60} min"


class Connectivity:
    """Tracks an outage from the first failed call to RADIS until the next success
    (attempts, count per failure class, last error, URL). The diagnosis is printed at the
    first failure and every DIAG_SECONDS during the outage — not on every attempt; on the
    first success ONE "connectivity" entry goes to WAF → Logs (error, or warn when the
    outage lasted less than 2 min) and becomes `last_outage` in /status."""
    DIAG_SECONDS = int(os.environ.get("CONNECTIVITY_DIAG_SECONDS", "600"))

    def __init__(self):
        self.lock = threading.Lock()
        self.cur: dict | None = None
        self.last_outage: dict | None = None
        self.ends: list[float] = []                       # ends of the outages of the last 24 h

    @staticmethod
    def cause(errors: dict) -> str:
        if not errors:
            return "other"
        top = max(errors.values())
        return next(c for c in _CAUSE_ORDER if errors.get(c) == top)

    @staticmethod
    def summary(errors: dict) -> str:
        return ", ".join(f"{n} {CONN_LABELS.get(c, c)}" for c, n in sorted(errors.items(), key=lambda kv: -kv[1]))

    def failure(self, cls: str, err: str, path: str = "") -> None:
        now = time.time()
        with self.lock:
            first = self.cur is None
            if first:
                self.cur = {"from": now, "attempts": 0, "errors": {}, "last_error": "", "url": API, "diag_at": 0.0}
            c = self.cur
            c["attempts"] += 1
            c["errors"][cls] = c["errors"].get(cls, 0) + 1
            c["last_error"], c["last_at"] = f"{CONN_LABELS.get(cls, cls)}: {err}"[:500], now
            c["url"] = API + (path.split("?", 1)[0] if path else "")
            due = now - c["diag_at"] >= self.DIAG_SECONDS
            if due:
                c["diag_at"] = now
            snap = dict(c, errors=dict(c["errors"]))
        STATE["spool_dirty"] = True
        if due:
            diag, fix = diagnose(self.cause(snap["errors"]))
            if first:
                log(f"cannot reach RADIS at {snap['url']} ({snap['last_error']}) — {diag}. Fix: {fix}")
            else:
                log(f"RADIS still unreachable for {int((now - snap['from']) // 60)} min "
                    f"({snap['attempts']} attempts: {self.summary(snap['errors'])}) — {diag}. Fix: {fix}")

    def success(self) -> None:
        if self.cur is None:                              # cheap check first: the common case
            return
        now = time.time()
        with self.lock:
            c, self.cur = self.cur, None
            if c is None:
                return
            cause = self.cause(c["errors"])
            diag, fix = diagnose(cause)
            dur = now - c["from"]
            rec = {"from": _iso(c["from"]), "to": _iso(now), "duration_s": int(dur), "attempts": c["attempts"],
                   "errors": dict(c["errors"]), "cause": cause, "last_error": c["last_error"], "url": c["url"],
                   "diagnosis": diag, "fix": fix}
            self.last_outage = rec
            self.ends = [t for t in self.ends if t > now - 86400] + [now]
        STATE["spool_dirty"] = True
        msg = (f"RADIS was unreachable from {rec['from']} to {rec['to']} ({_dur(dur)}; {c['attempts']} attempt(s): "
               f"{self.summary(c['errors'])}) — {diag}. Fix: {fix}")
        log(msg)
        glog("connectivity", "warn" if dur < 120 else "error", msg, rec)

    def report(self) -> dict:
        now = time.time()
        with self.lock:
            c = self.cur
            out = {"last_outage": self.last_outage, "outages_24h": len([t for t in self.ends if t > now - 86400]),
                   "current_failure_s": int(now - c["from"]) if c else 0}
            if c:
                out["current"] = {"from": _iso(c["from"]), "attempts": c["attempts"], "errors": dict(c["errors"]),
                                  "cause": self.cause(c["errors"]), "last_error": c["last_error"]}
            return out

    def state(self) -> dict:
        with self.lock:
            return {"cur": dict(self.cur, errors=dict(self.cur["errors"])) if self.cur else None,
                    "last_outage": self.last_outage, "ends": list(self.ends)}

    def load(self, st: dict | None) -> None:
        if not isinstance(st, dict):
            return
        with self.lock:
            cur = st.get("cur")
            if isinstance(cur, dict) and isinstance(cur.get("from"), (int, float)) and isinstance(cur.get("errors"), dict):
                cur.setdefault("attempts", 0)
                cur.setdefault("last_error", "")
                cur.setdefault("url", API)
                cur["diag_at"] = 0.0                      # print the diagnosis again after a restart
                self.cur = cur
            if isinstance(st.get("last_outage"), dict):
                self.last_outage = st["last_outage"]
            self.ends = [float(t) for t in st.get("ends") or [] if isinstance(t, (int, float))][-1000:]


CONN = Connectivity()


# ── nginx ────────────────────────────────────────────────────────────────
_NGX_NOTE = re.compile(r"\[(emerg|alert|crit|error|warn)\]")


def nginx(*args) -> tuple[int, str]:
    """Run nginx -c NGINX_CONF <args> → (rc, output). v9.0: nginx's own stderr lines with a
    severity ([warn] … [emerg]) are also printed, so they show in `podman logs` and in
    WAF → Logs (kind container); callers still get the full output."""
    p = subprocess.run(["nginx", "-c", NGINX_CONF, *args], capture_output=True, text=True)
    out = (p.stdout + p.stderr).strip()
    for ln in out.splitlines()[:50]:
        if _NGX_NOTE.search(ln):
            log(f"nginx {' '.join(args) or 'start'}: {ln.strip()[:1000]}")
    return p.returncode, out


def nginx_running() -> bool:
    try:
        pid = int(open(NGINX_PID).read().strip())
        os.kill(pid, 0)
        return True
    except (OSError, ValueError):
        return False


def nginx_version() -> str:
    p = subprocess.run(["nginx", "-v"], capture_output=True, text=True)
    return (p.stderr or p.stdout).strip().split("/")[-1][:60]


def ensure_nginx():
    if not nginx_running():
        rc, out = nginx()
        if rc == 0:
            log("nginx started")
        else:
            log(f"nginx failed to start: {out[-400:]}")
            glog("nginx", "crit", "nginx failed to start", {"output": out[-3000:]})


# ── node-local include files (GeoIP, trusted proxies, ACME forwarding) ────
def _write_if_changed(path: str, content: str) -> bool:
    try:
        if open(path).read() == content:
            return False
    except OSError:
        pass
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(content)
    os.replace(tmp, path)
    return True


def _acme_upstream() -> str:
    u = urllib.parse.urlsplit(CONTROL_URL or URL)
    return f"{u.scheme or 'http'}://{u.netloc}"


def node_http_conf(geo: dict | None) -> str:
    """The node's own include: geoip2 blocks for the Country (or City) database, the City
    database (city name) and the ASN database (number + organisation) that exist on this
    node, with empty defaults for whatever is missing — so a bundle may always reference
    $sentinel_geo_country / _city / _asn / _asn_org."""
    lines = ["# written by the RADIS gateway agent for THIS node — GeoIP databases and trusted proxies"]
    dbs = (geo or {}).get("databases") or {}
    city = dbs.get("city") if isinstance(dbs.get("city"), dict) else None
    asn = dbs.get("asn") if isinstance(dbs.get("asn"), dict) else None
    city_done = False
    if geo and geo.get("loaded"):
        lines.append(f"geoip2 {geo['file']} {{")
        lines.append(f"    $sentinel_geo_country source=$remote_addr {' '.join(geo['schema'])};")
        if city and city.get("file") == geo["file"] and city.get("city_schema"):
            lines.append(f"    $sentinel_geo_city source=$remote_addr {' '.join(city['city_schema'])};")
            city_done = True
        lines.append("}")
    else:
        lines.append("map $remote_addr $sentinel_geo_country { default \"\"; }    # no GeoIP database on this node")
    if city and not city_done and city.get("file") and city.get("city_schema"):
        lines += [f"geoip2 {city['file']} {{",
                  f"    $sentinel_geo_city source=$remote_addr {' '.join(city['city_schema'])};", "}"]
        city_done = True
    if not city_done:
        lines.append("map $remote_addr $sentinel_geo_city { default \"\"; }    # no City database on this node")
    if asn and asn.get("file") and asn.get("asn_schema"):
        s = asn["asn_schema"]
        lines += [f"geoip2 {asn['file']} {{",
                  f"    $sentinel_geo_asn source=$remote_addr {' '.join(s['number'])};",
                  f"    $sentinel_geo_asn_org source=$remote_addr {' '.join(s['org'])};", "}"]
    else:
        lines += ["map $remote_addr $sentinel_geo_asn { default \"\"; }    # no ASN database on this node",
                  "map $remote_addr $sentinel_geo_asn_org { default \"\"; }"]
    for cidr in TRUSTED_PROXIES:
        if re.match(r"^[0-9A-Fa-f:.]+(/\d{1,3})?$", cidr):
            lines.append(f"set_real_ip_from {cidr};")
    if TRUSTED_PROXIES:
        hdr = REAL_IP_HEADER if re.match(r"^[A-Za-z0-9-]{1,64}$", REAL_IP_HEADER) else "X-Forwarded-For"
        lines += [f"real_ip_header {hdr};", "real_ip_recursive on;"]
    return "\n".join(lines) + "\n"


def write_node_files(geo: dict | None) -> bool:
    a = _write_if_changed(os.path.join(NODE_DIR, "http.conf"), node_http_conf(geo))
    b = _write_if_changed(os.path.join(NODE_DIR, "acme.conf"),
                          "# written by the RADIS gateway agent: unknown ACME tokens are answered by GuardLynx\n"
                          f"proxy_pass {_acme_upstream()};\nproxy_set_header Host $host;\nproxy_ssl_server_name on;\n")
    return a or b


def find_geo() -> str | None:
    p = GEOIP_PATH
    if os.path.isdir(p):
        return mmdb.find([p])
    return p if os.path.isfile(p) else None


def _geo_sig() -> tuple:
    sig = []
    for f in mmdb._candidates([GEOIP_PATH]):
        try:
            sig.append((f, os.path.getmtime(f), os.path.getsize(f)))
        except OSError:
            continue
    return tuple(sig) or (None,)


def _db_summary(rep: dict | None) -> dict | None:
    if not rep:
        return None
    return {k: rep.get(k) for k in ("file", "type", "build_date", "build_epoch", "schema", "city_schema",
                                    "asn_schema", "probe", "city_probe", "size")}


def detect_geo() -> dict:
    """What this node can load (v8.9): the Country database (or the City database when
    there is no Country one) for the country code, the City database for city names and
    the ASN database for AS number + organisation. `loaded`/`file`/`schema`/`probe` keep
    the v8.8 meaning (the country source) so older consoles still read them."""
    found = mmdb.find_all([GEOIP_PATH])
    country = found["country"] or found["city"]
    geo: dict = {"loaded": bool(country), "configured": GEOIP_PATH, "file": None,
                 "databases": {"country": _db_summary(found["country"]), "city": _db_summary(found["city"]),
                               "asn": _db_summary(found["asn"])}}
    if country:
        geo.update(file=country["file"], type=country.get("type"), build_date=country.get("build_date"),
                   build_epoch=country.get("build_epoch"), schema=country.get("schema"), probe=country.get("probe"),
                   size=country.get("size"), error=None)
    else:
        f = find_geo()
        rep = mmdb.inspect(f) if f else None
        geo["error"] = (f"{f}: {rep.get('error')}" if rep and rep.get("error") else
                        f"no GeoIP database at {GEOIP_PATH} (looked for GeoLite2-Country.mmdb, GeoLite2-City.mmdb, "
                        "dbip-country-lite.mmdb, any *.mmdb)")
    geo["city"] = bool(found["city"])
    geo["asn"] = bool(found["asn"])
    return geo


def refresh_geo(force: bool = False) -> bool:
    """Re-detect the GeoIP databases (cheap stat); returns True when the node include changed."""
    sig = _geo_sig()
    if sig == STATE["geo_sig"] and not force:
        return False
    STATE["geo_sig"] = sig
    geo = detect_geo()
    prev = STATE["geo"]
    STATE["geo"] = geo
    dbs = geo.get("databases") or {}
    if geo["loaded"]:
        msg = (f"GeoIP database loaded: {geo['file']} ({geo['type']}, built {geo['build_date']}, "
               f"country path {'.'.join(geo['schema'])}, test lookups {geo['probe']})")
        if dbs.get("city"):
            msg += f"; city names from {dbs['city']['file']} (built {dbs['city']['build_date']})"
        else:
            msg += "; no City database (cities stay empty)"
        if dbs.get("asn"):
            msg += f"; ASN from {dbs['asn']['file']} (built {dbs['asn']['build_date']}, test lookups {dbs['asn']['probe']})"
        else:
            msg += "; no ASN database (ASNs stay empty — put GeoLite2-ASN.mmdb next to the country database)"
        lvl = "info"
    else:
        msg = "GeoIP database NOT loaded — geo blocking and countries in events are off on this node: " + str(geo["error"])
        lvl = "warn"
    key = lambda g: ((g or {}).get("loaded"), (g or {}).get("file"), (g or {}).get("build_epoch"),   # noqa: E731
                     json.dumps((g or {}).get("databases"), sort_keys=True, default=str))
    if not prev or key(prev) != key(geo):
        log(msg)
        glog("geo", lvl, msg, {k: geo.get(k) for k in ("file", "type", "build_date", "schema", "probe", "error", "databases")})
    return write_node_files(geo)


# ── configuration bundle ─────────────────────────────────────────────────
def check_certs(base: str) -> list[dict]:
    """Every certificate + key of the bundle: loadable as a pair, expiry. Problems only."""
    out = []
    certs = os.path.join(base, "certs")
    if not os.path.isdir(certs):
        return out
    for n in sorted(os.listdir(certs)):
        if not n.endswith(".pem"):
            continue
        pem, key = os.path.join(certs, n), os.path.join(certs, n[:-4] + ".key")
        site = n[:-4]
        try:
            ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(pem, key)
        except (ssl.SSLError, OSError) as e:
            out.append({"level": "error", "message": f"{site}: certificate and key cannot be loaded together ({e})"})
            continue
        try:
            info = ssl._ssl._test_decode_cert(pem)                 # noqa: SLF001 — stdlib-only X.509 parse
            exp = ssl.cert_time_to_seconds(info["notAfter"])
            days = int((exp - time.time()) // 86400)
            subj = dict(x[0] for x in info.get("subject", ()) if x)
            name = subj.get("commonName") or site
            if days < 0:
                out.append({"level": "error", "message": f"{site}: certificate for {name} EXPIRED {-days} day(s) ago ({info['notAfter']})"})
            elif days <= 14:
                out.append({"level": "warn", "message": f"{site}: certificate for {name} expires in {days} day(s) ({info['notAfter']})"})
        except (ValueError, KeyError, ssl.SSLError, OSError):
            pass
    return out


def explain_nginx_error(out: str) -> str:
    """'… in /etc/nginx/sentinel/http.conf:277' → which protected site that line belongs to
    and the line itself, so the console can point at the site to fix."""
    m = re.search(r" in (/\S+?):(\d+)", out)
    if not m or not m.group(1).startswith(CONF):
        return ""
    try:
        lines = open(m.group(1), errors="replace").read().splitlines()
    except OSError:
        return ""
    n = int(m.group(2))
    site = None
    for ln in reversed(lines[:n]):
        h = re.match(r"#\s*(?:──\s*site|generated by GuardLynx — site)\s+(\d+):?\s+(\S+)", ln)
        if h:
            site = h.group(2)
            break
    rel = os.path.relpath(m.group(1), CONF)
    bad = lines[n - 1].strip()[:300] if 0 < n <= len(lines) else ""
    return (f"\n→ {rel} line {n}: {bad}" + (f"\n→ belongs to site {site}" if site else ""))


_SITE_HDR = re.compile(r"^#\s*generated by GuardLynx — site (\d+) (\S+)", re.M)
_SITE_FILE = re.compile(r"^sites/site-\d+\.conf$")


def serving_from_files(files: dict) -> list[dict]:
    """The sites a configuration really serves, read from its own server-block files
    (sites/site-<id>.conf: header "# generated by GuardLynx — site <id> <host>", HTTPS when
    the file carries ssl_certificate) → [{"site_id", "hostname", "https"}]."""
    out = []
    for rel in sorted(files or {}):
        if not _SITE_FILE.match(rel):
            continue
        content = files[rel] or ""
        m = _SITE_HDR.search(content)
        if m:
            out.append({"site_id": int(m.group(1)), "hostname": m.group(2)[:255],
                        "https": "ssl_certificate " in content})
    return sorted(out, key=lambda x: x["site_id"])[:2000]


def serving_from_manifest(manifest) -> list[dict] | None:
    """Fallback for a configuration without readable site files: the bundle manifest's served items."""
    items = manifest.get("sites") if isinstance(manifest, dict) else manifest
    if not isinstance(items, list):
        return None
    return [{"site_id": it.get("site_id"), "hostname": str(it.get("hostname") or "")[:255], "https": bool(it.get("https"))}
            for it in items[:2000] if isinstance(it, dict) and it.get("served")]


def bundle_serving(b: dict) -> list[dict]:
    s = serving_from_files(b.get("files") or {})
    if s or not b.get("manifest"):
        return s
    return serving_from_manifest(b.get("manifest")) or []


def serving_from_dir(base: str) -> list[dict]:
    """The sites of the configuration on disk in `base` (what nginx loaded)."""
    files = {}
    d = os.path.join(base, "sites")
    try:
        names = os.listdir(d)
    except OSError:
        return []
    for n in names:
        if n.endswith(".conf"):
            files[f"sites/{n}"] = _read(os.path.join(d, n)) or ""
    return serving_from_files(files)


def _set_serving(version: str | None, sites: list | None) -> None:
    STATE["serving"], STATE["serving_version"] = sites, version


def _save_last_good(b: dict):
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        tmp = os.path.join(STATE_DIR, "last-bundle.json.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            # v9.0: `serving` (the sites this configuration serves) travels with it, so a restart
            # that restores it reports the truth without RADIS
            json.dump({"version": b["version"], "files": b["files"], "node_mode": STATE["node_mode"],
                       "serving": bundle_serving(b)}, f)
        os.replace(tmp, os.path.join(STATE_DIR, "last-bundle.json"))
    except OSError as e:
        log("could not keep the last good configuration on disk:", e)


def apply_bundle(b: dict) -> tuple[str, str]:
    """→ (result, error). result: applied | rejected | reload_failed."""
    new, prev = CONF + ".new", CONF + ".prev"
    shutil.rmtree(new, ignore_errors=True)
    for rel, content in b["files"].items():
        if rel.startswith("/") or ".." in rel.split("/"):
            return "rejected", f"refusing unsafe path {rel}"
        full = os.path.join(new, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as f:
            f.write(content)
        os.chmod(full, 0o600 if rel.endswith(".key") or rel == "captcha.json" else 0o644)   # captcha.json holds signing secrets
    for p in check_certs(new):
        glog("cert", p["level"], p["message"], {"version": b.get("version")})
    PROBER.load_bundle(b["files"].get("upstreams.json"))   # node include files must exist before nginx -t
    # Swap the CONTENTS of CONF, never CONF itself: /etc/nginx/sentinel is created by the
    # image, and renaming a directory of a lower image layer fails on Docker's overlayfs
    # with EXDEV ("Invalid cross-device link") — the v8.7 agent then never applied any
    # configuration and stopped reporting status.
    shutil.rmtree(prev, ignore_errors=True)
    os.makedirs(CONF, exist_ok=True)
    shutil.copytree(CONF, prev, symlinks=True)
    _replace_contents(new, CONF)
    shutil.rmtree(new, ignore_errors=True)
    rc, out = nginx("-t")
    if rc != 0:
        out = out[-3500:] + explain_nginx_error(out)
        _replace_contents(prev, CONF)
        if not os.path.isfile(os.path.join(CONF, "http.conf")):
            os.makedirs(os.path.join(CONF, "sites"), exist_ok=True)
            open(os.path.join(CONF, "http.conf"), "a").close()
        return "rejected", out[-4000:]
    if nginx_running():
        rc, out2 = nginx("-s", "reload")
        if rc != 0:
            return "reload_failed", out2[-2000:]
    else:
        ensure_nginx()
    return "applied", ""


def _replace_contents(src: str, dst: str):
    """Make dst hold exactly src's entries (src is consumed when it is a staging dir,
    copied when it is the backup)."""
    for n in os.listdir(dst):
        p = os.path.join(dst, n)
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p)
        else:
            os.remove(p)
    for n in os.listdir(src):
        a, b = os.path.join(src, n), os.path.join(dst, n)
        if src.endswith(".prev"):
            (shutil.copytree(a, b, symlinks=True) if os.path.isdir(a) and not os.path.islink(a) else shutil.copy2(a, b))
        else:
            shutil.move(a, b)


def restore_last_good():
    """At start-up: serve the last configuration that passed nginx -t on this node."""
    try:
        with open(os.path.join(STATE_DIR, "last-bundle.json")) as f:
            b = json.load(f)
    except (OSError, ValueError):
        b = None
    try:
        running = open(os.path.join(CONF, "VERSION")).read().strip() or None
    except OSError:
        running = None
    if running:                                   # container restarted: the configuration is still in place
        STATE["version"] = running
        if b and b.get("version") == running:
            STATE["node_mode"] = b.get("node_mode")
        # v9.0: the sites of the configuration nginx runs (saved with it, else read from its files)
        saved = b.get("serving") if b and b.get("version") == running and isinstance(b.get("serving"), list) else None
        _set_serving(running, saved if saved is not None else serving_from_dir(CONF))
        PROBER.load_bundle(_read(os.path.join(CONF, "upstreams.json")))   # resume the health probes + include files
        return
    if not b:
        return
    STATE["node_mode"] = b.get("node_mode")
    res, err = apply_bundle(b)
    if res == "applied":
        STATE["version"] = b["version"]
        _set_serving(b["version"], b["serving"] if isinstance(b.get("serving"), list) else bundle_serving(b))
        msg = (f"restored the last good configuration {b['version']} from disk (RADIS not needed to serve): "
               f"{len(STATE['serving'])} site(s)")
        log(msg)
        glog("sync", "info", msg, {"version": b["version"], "result": "restored",
                                   "serving": [s["hostname"] for s in STATE["serving"]][:200]})
    else:
        _set_serving((_read(os.path.join(CONF, "VERSION")) or "").strip() or None, serving_from_dir(CONF))
        glog("sync", "error", "the saved configuration could not be restored", {"nginx_test": err})


class SyncLogger:
    """Every sync attempt result goes to WAF → Logs, except repeated identical
    results: "unchanged" is never logged (it is visible as last sync time), and a
    repeated failure is folded into one entry per 5 minutes with its count."""
    FOLD_SECONDS = 300

    def __init__(self):
        self.key, self.first, self.count, self.entry = None, 0.0, 0, None

    def flush(self):
        if self.entry and self.count > 1:
            e = self.entry
            glog(e["kind"], e["level"], e["message"] + f" (repeated {self.count}× since {_iso(self.first)})",
                 e["detail"], count=self.count)
        self.key, self.count, self.entry = None, 0, None

    def result(self, result: str, error: str = "", detail: dict | None = None):
        now = time.time()
        if result == "unchanged":
            if self.key and self.key[0] != "unchanged":
                self.flush()
                if STATE["failures"] == 0 and STATE["last_result"] in ("fetch_failed", "rejected", "reload_failed"):
                    glog("sync", "info", "configuration sync recovered", {"version": STATE["version"]})
            self.key = ("unchanged", "")
            return
        if result in ("applied", "restored"):
            self.flush()
            glog("sync", "info", f"applied configuration {STATE['version']}"
                 + (f" — {detail['sites_summary']}" if (detail or {}).get("sites_summary") else ""), detail)
            for ln in (detail or {}).get("sites_not_served") or []:
                glog("sync", "warn", ln, {"version": STATE["version"]})
            self.key = (result, "")
            return
        msg = {"rejected": "configuration rejected by nginx -t — the previous configuration keeps running",
               "reload_failed": "nginx reload failed after a valid configuration test",
               "fetch_failed": "could not fetch the configuration from RADIS",
               "apply_error": "could not write the configuration on the gateway"}.get(result, result)
        key = (result, error[-300:])
        if key == self.key and now - self.first < self.FOLD_SECONDS:
            self.count += 1
            return
        self.flush()
        self.key, self.first, self.count = key, now, 1
        if (detail or {}).get("sites_summary"):
            msg += f" (bundle: {detail['sites_summary'][:300]})"
        self.entry = {"kind": "sync", "level": "error", "message": msg, "detail": {**(detail or {}), "error": error[-4000:]}}
        glog("sync", "error", msg, self.entry["detail"])


SYNCLOG = SyncLogger()


def stub_stats() -> dict:
    try:
        with urllib.request.urlopen(STATUS_URL, timeout=2) as r:
            t = r.read().decode().split()
        return {"active_connections": int(t[2]), "requests_total": int(t[9])}
    except Exception:                                   # noqa: BLE001
        return {}


def ha_state() -> str | None:
    try:
        v = open(HA_STATE_FILE).read().strip().upper()[:16]
        return v if v in ("MASTER", "BACKUP", "FAULT", "STOP") else None
    except OSError:
        return None


# ── v8.9: node load ──────────────────────────────────────────────────────
def _read(path: str) -> str | None:
    try:
        return open(path).read()
    except OSError:
        return None


def cpu_usage_us() -> float | None:
    """CPU time consumed by this container (cgroup v2 / v1), else the whole host (/proc/stat), in µs."""
    t = _read("/sys/fs/cgroup/cpu.stat")
    if t:
        m = re.search(r"^usage_usec (\d+)", t, re.M)
        if m:
            return float(m.group(1))
    t = _read("/sys/fs/cgroup/cpu/cpuacct.usage") or _read("/sys/fs/cgroup/cpuacct/cpuacct.usage")
    if t and t.strip().isdigit():
        return int(t.strip()) / 1000.0
    t = _read("/proc/stat")
    if t:
        parts = t.splitlines()[0].split()
        if parts and parts[0] == "cpu":
            vals = [int(x) for x in parts[1:8]]
            busy = sum(vals) - vals[3] - (vals[4] if len(vals) > 4 else 0)       # minus idle, iowait
            return busy * 1_000_000.0 / (os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100)
    return None


def memory_mb() -> tuple[float | None, float | None]:
    """(used, total) MB — the container's limit when it has one, else the host."""
    cur, mx = _read("/sys/fs/cgroup/memory.current"), _read("/sys/fs/cgroup/memory.max")
    if cur is None:
        cur, mx = _read("/sys/fs/cgroup/memory/memory.usage_in_bytes"), _read("/sys/fs/cgroup/memory/memory.limit_in_bytes")
    total = None
    mi = _read("/proc/meminfo") or ""
    m = re.search(r"^MemTotal:\s+(\d+) kB", mi, re.M)
    if m:
        total = int(m.group(1)) / 1024.0
    if mx and mx.strip().isdigit() and int(mx.strip()) < (1 << 60):
        total = int(mx.strip()) / 1048576.0
    if cur and cur.strip().isdigit():
        used = int(cur.strip()) / 1048576.0
    else:
        a = re.search(r"^MemAvailable:\s+(\d+) kB", mi, re.M)
        used = (total - int(a.group(1)) / 1024.0) if (a and total) else None
    return (round(used, 1) if used is not None else None, round(total, 1) if total else None)


class LoadMeter:
    """CPU %, memory, connections and requests/s between two status reports."""

    def __init__(self):
        self.t, self.cpu, self.req = None, None, None

    def sample(self, stats: dict) -> dict:
        now = time.time()
        cpu = cpu_usage_us()
        out: dict = {"cores": os.cpu_count() or 1}
        used, total = memory_mb()
        if used is not None:
            out["mem_used_mb"] = used
        if total:
            out["mem_total_mb"] = total
            if used is not None:
                out["mem_pct"] = round(100.0 * used / total, 1)
        la = _read("/proc/loadavg")
        if la:
            try:
                out["load1"] = float(la.split()[0])
            except (ValueError, IndexError):
                pass
        if "active_connections" in stats:
            out["connections"] = stats["active_connections"]
        if self.t is not None and now > self.t:
            dt = now - self.t
            out["interval_s"] = round(dt, 1)
            if cpu is not None and self.cpu is not None and cpu >= self.cpu:
                out["cpu_pct"] = round(min(100.0, (cpu - self.cpu) / (dt * 1_000_000.0) / out["cores"] * 100.0), 1)
            if stats.get("requests_total") is not None and self.req is not None and stats["requests_total"] >= self.req:
                out["requests"] = int(stats["requests_total"] - self.req)
                out["rps"] = round(out["requests"] / dt, 2)
        self.t, self.cpu, self.req = now, cpu, stats.get("requests_total")
        return out


LOAD = LoadMeter()


# ── v8.9: keepalived control through the host helper ─────────────────────
def ha_config() -> dict:
    """/run/sentinel-waf-ha/config written by setup-waf.sh: VIP, ROUTER_ID, PRIORITY, INTERFACE."""
    out = {}
    for ln in (_read(os.path.join(HA_DIR, "config")) or "").splitlines():
        if "=" in ln and not ln.startswith("#"):
            k, v = ln.split("=", 1)
            out[k.strip().lower()] = v.strip().strip("'\"")
    return out


def helper_alive() -> bool:
    t = _read(os.path.join(HA_DIR, "helper"))
    try:
        return bool(t) and time.time() - float(t.strip()) < HELPER_MAX_AGE
    except ValueError:
        return False


def ha_report() -> dict:
    cfg = ha_config()
    state = ha_state()
    prio = (_read(os.path.join(HA_DIR, "priority")) or cfg.get("priority") or "").strip()
    configured = bool(HA_VIP or cfg.get("vip") or state)
    return {"configured": configured, "state": state, "vip": HA_VIP or cfg.get("vip") or None,
            "priority": int(prio) if prio.isdigit() else None, "router_id": int(cfg["router_id"]) if cfg.get("router_id", "").isdigit() else None,
            "interface": cfg.get("interface") or None, "commands": configured and helper_alive() and os.access(HA_DIR, os.W_OK),
            "helper_seen": _read(os.path.join(HA_DIR, "helper")) and _iso(float((_read(os.path.join(HA_DIR, "helper")) or "0").strip() or 0)) or None}


def ha_request(cmd_id: str, action: str, value: int | None = None, timeout: float = 20.0) -> tuple[bool, str]:
    """Hand a request to sentinel-waf-ha.service on the host (shared directory) and wait
    for its answer: action priority <value> | restore."""
    if not helper_alive():
        return False, "the host helper (sentinel-waf-ha.service) is not running — rerun setup-waf.sh 8.9 with --ha-vip"
    req, res = os.path.join(HA_DIR, "request"), os.path.join(HA_DIR, "result")
    try:
        if os.path.exists(res):
            os.remove(res)
        with open(req + ".tmp", "w") as f:
            f.write(f"id={cmd_id}\naction={action}\nvalue={value if value is not None else ''}\n")
        os.replace(req + ".tmp", req)
    except OSError as e:
        return False, f"cannot write to {HA_DIR}: {e} (is the HA directory mounted read-write? rerun setup-waf.sh 8.9)"
    deadline = time.time() + timeout
    while time.time() < deadline:
        t = _read(res)
        if t and f"id={cmd_id}" in t:
            kv = dict(ln.split("=", 1) for ln in t.splitlines() if "=" in ln)
            return kv.get("ok") == "1", kv.get("msg", "").strip()
        time.sleep(0.5)
    return False, "the host helper did not answer within 20 s (journalctl -u sentinel-waf-ha on the gateway host)"


def run_fetch(cmd: dict) -> dict:
    """Request a hostname through this node's own nginx and find the origin that answered."""
    import http.client
    host, path, scheme = str(cmd.get("host") or "")[:255], str(cmd.get("path") or "/")[:1024], cmd.get("scheme") or "http"
    out: dict = {"host": host, "path": path, "scheme": scheme}
    t0 = time.time()
    try:
        if scheme == "https":
            ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            c = http.client.HTTPSConnection("127.0.0.1", LOCAL_HTTPS, timeout=10, context=ctx)
            # the real hostname goes in SNI, the TCP target is this node
            c.sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", LOCAL_HTTPS), timeout=10), server_hostname=host)
        else:
            c = http.client.HTTPConnection("127.0.0.1", LOCAL_HTTP, timeout=10)
        c.request("GET", path, headers={"Host": host, "User-Agent": f"GuardLynx-WAF-Gateway/{AGENT_VERSION} (test fetch)",
                                        "Accept": "*/*"})
        r = c.getresponse()
        body = r.read(4096)
        out.update(status=r.status, ms=round((time.time() - t0) * 1000, 1), request_id=r.getheader("X-Request-ID"),
                   location=r.getheader("Location"), content_type=r.getheader("Content-Type"),
                   body_head=body[:300].decode(errors="replace"))
        c.close()
    except (OSError, http.client.HTTPException) as e:
        out.update(error=f"{e.__class__.__name__}: {e}", ms=round((time.time() - t0) * 1000, 1))
        return out
    rid = out.get("request_id")
    if rid:
        for _ in range(6):                                 # the access-log line lands right after the response
            line = find_access_line(rid)
            if line:
                out.update(upstream=line.get("upstream"), upstream_status=line.get("upstream_status"), route=line.get("route"),
                           hit=line.get("hit") or None, urt=line.get("urt"), site_id=line.get("site_id"))
                break
            time.sleep(0.5)
    return out


def find_access_line(request_id: str, max_bytes: int = 2_000_000) -> dict | None:
    path = os.path.join(LOGS, "access.json")
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - max_bytes))
            chunk = f.read().decode(errors="replace")
    except OSError:
        return None
    for ln in reversed(chunk.splitlines()):
        if request_id in ln:
            try:
                return json.loads(ln)
            except ValueError:
                return None
    return None


def run_command(cmd: dict) -> None:
    cid = str(cmd.get("id") or "")
    if not cid or cid in CMD_SEEN:
        return
    CMD_SEEN.append(cid)
    kind = cmd.get("cmd")
    ok, output, result = False, "", None
    try:
        if kind == "ha_priority":
            if cmd.get("restore"):
                ok, output = ha_request(cid, "restore")
            else:
                ok, output = ha_request(cid, "priority", int(cmd.get("priority") or 100))
            glog("ha", "info" if ok else "error", f"console command {kind} ({cmd.get('reason') or 'manual'}): {output or ('done' if ok else 'failed')}",
                 {k: v for k, v in cmd.items() if k != "id"})
        elif kind == "fetch":
            result = run_fetch(cmd)
            ok = "error" not in result
            output = (f"HTTP {result.get('status')} in {result.get('ms')} ms via {result.get('upstream') or 'no upstream'}"
                      if ok else result.get("error", ""))
        elif kind == "probe_now":
            PROBER.wake()
            ok, output = True, "probes scheduled"
        elif kind == "restart":
            ok, output = True, "restarting: nginx is stopped and the gateway starts again inside its container"
            glog("agent", "notice", f"restart asked from the console ({cmd.get('reason') or 'no reason given'})", None)
            threading.Thread(target=restart_self, args=(cid,), kwargs={"hard": bool(cmd.get("hard"))}, daemon=True, name="restart").start()
        else:
            output = f"unknown command {kind}"
    except Exception as e:                                 # noqa: BLE001
        output = f"{e.__class__.__name__}: {e}"
    CMD_RESULTS.append({"id": cid, "cmd": kind, "ok": ok, "output": output[:4000], "result": result, "ts": _iso()})


CMD_ACKED: deque = deque(maxlen=200)                    # ids of results the console has received
_EXEC = os.execv                                        # tests replace it


def restart_self(cid: str, wait: float = 25.0, pause: float = 1.0, hard: bool = False) -> None:
    """v9.13.0, console command `restart`: wait until the console has the answer, stop nginx, and
    start this program again in place. The container keeps running, so this does not depend on a
    restart policy of podman / docker; nginx and the agent both start fresh (new start time).
    If the program cannot be started again the process ends with code 75 and the container tool
    restarts the container (setup-waf.sh: --restart unless-stopped)."""
    end = time.time() + wait
    while time.time() < end and cid not in CMD_ACKED:
        time.sleep(0.2)
    time.sleep(pause)
    STATE["stop"] = True
    log("restart asked from the console: stopping nginx and starting again")
    for fn in (SYNCLOG.flush, lambda: CONTAINER.flush(force=True), lambda: save_log_spool(force=True), save_spool):
        try:
            fn()
        except Exception:                                # noqa: BLE001 - a failed flush must not stop the restart
            pass
    try:
        nginx("-s", "stop" if hard else "quit")          # v9.14 hard: at once, requests in progress are cut
        end = time.time() + (3 if hard else 15)
        while time.time() < end and nginx_running():
            time.sleep(0.3)
        if nginx_running():
            nginx("-s", "stop")
            end = time.time() + 5
            while time.time() < end and nginx_running():
                time.sleep(0.3)
    except Exception as e:                               # noqa: BLE001
        log(f"restart: nginx did not stop cleanly ({e})")
    try:
        if OUT_FD is not None:                           # give the new program the container's real stdout back
            os.dup2(OUT_FD, 1)
            os.dup2(OUT_FD, 2)
        _EXEC(sys.executable, [sys.executable, os.path.abspath(__file__)] + sys.argv[1:])
    except Exception as e:                               # noqa: BLE001
        log(f"restart: could not start again ({e}); ending so that the container is restarted")
        os._exit(75)


def run_commands(cmds: list) -> None:
    for c in cmds:
        if isinstance(c, dict):
            threading.Thread(target=run_command, args=(c,), daemon=True).start()


def sync_once():
    ensure_nginx()
    node_changed = refresh_geo()
    if node_changed and STATE["version"] and nginx_running():
        rc, out = nginx("-t")
        if rc == 0:
            nginx("-s", "reload")
        else:
            glog("geo", "error", "the node include (GeoIP / trusted proxies) does not pass nginx -t", {"nginx_test": out[-3000:]})
    geo = STATE["geo"] or {}
    q = (f"/bundle?node=1&agent_version={AGENT_VERSION}&geoip={'true' if geo.get('loaded') else 'false'}"
         f"&control_url={urllib.parse.quote(CONTROL_URL, safe=':/')}")
    if STATE["version"] and STATE["node_mode"] == "node":
        q += f"&have={STATE['version']}"
    code, body = safe_call("GET", q)
    result, err, detail = "unchanged", "", {}
    if code == 200 and isinstance(body, dict) and body.get("version") == STATE.get("rejected_version"):
        # the same configuration nginx already rejected: do not re-test it every 10 s
        result, err = "rejected", STATE.get("rejected_error") or ""
        detail = {"version": body.get("version")}
    elif code == 200 and isinstance(body, dict):
        try:
            result, err = apply_bundle(body)
        except OSError as e:
            result, err = "apply_error", f"could not write the configuration on the gateway: {e}"
        warns, infos = split_warnings(body.get("warnings"))
        detail = {"version": body.get("version"), "warnings": warns, "info": infos or None}
        if body.get("built_by"):
            detail["built_by"] = body.get("built_by")
        ms = manifest_summary(body.get("manifest"))
        if ms:
            summary, lines, compact = ms
            log(f"configuration {body.get('version')} ({result}): {summary}")
            for ln in lines:
                log("  " + ln)
            detail.update(sites_summary=summary, sites_not_served=lines[:100], manifest=compact[:200])
        if result == "rejected":
            STATE["rejected_version"], STATE["rejected_error"] = body.get("version"), err
            detail["nginx_test"] = err
        if result == "applied":
            STATE["version"], STATE["node_mode"] = body["version"], "node"
            _set_serving(body["version"], bundle_serving(body))      # v9.0: what the reloaded nginx serves now
            _save_last_good(body)
            warns, infos = split_warnings(body.get("warnings"))
            log(f"applied configuration {body['version']}" + (f" ({len(warns)} warning(s))" if warns else ""))
            for w in infos:
                log("  " + w)
            for w in warns:
                log("  warning:", w)
        else:
            log(f"configuration {body.get('version')} {result}, kept previous:", err[-300:])
    elif code != 304:
        result = "fetch_failed"
        err = f"HTTP {code}: {str(body)[:1500]}" if code else f"RADIS unreachable: {body}"
        log(f"bundle request failed: {err[:300]}")
    if result != "rejected":
        STATE["rejected_version"] = None
    STATE["failures"] = 0 if result in ("applied", "unchanged") else STATE["failures"] + 1
    SYNCLOG.result(result, err, detail)
    STATE["last_result"] = result
    stats = stub_stats()
    with LOCK:
        results = list(CMD_RESULTS)
        CMD_RESULTS.clear()
    report = {"version": STATE["version"], "ok": result in ("applied", "unchanged"),
              "error": err[-4000:] or None, "nginx_version": nginx_version(), "stats": stats,
              "agent_version": AGENT_VERSION,
              "load": LOAD.sample(stats), "ha": ha_report(), "origins": PROBER.report(),
              "origins_traffic": PROBER.traffic(), "command_results": results,
              "sync": {"result": result, "failures": STATE["failures"],
                       **({"sites_summary": detail.get("sites_summary"),
                           "sites_not_served": (detail.get("sites_not_served") or [])[:50]} if detail.get("sites_summary") else {})},
              "geo": geo, "node": {"hostname": NODE_NAME[:120], "ha_state": ha_state(), "ha_vip": HA_VIP or None,
                                   "role": ROLE, "host_ip": HOST_IP or None,
                                   "started_at": STATE["started_at"], "buffered_logs": len(LOGBUF),
                                   "buffered_rollups": len(ROLLQ), "buffered_events": len(QUEUE),
                                   "dropped": STATE["dropped_logs"], "trusted_proxies": ",".join(TRUSTED_PROXIES)[:300] or None,
                                   "control_url": _acme_upstream()},
              # v9.0: deployment truth + why RADIS was unreachable
              **serving_report(), "connectivity": CONN.report()}
    code, resp = safe_call("POST", "/status", report)
    if code != 200 and results:
        with LOCK:                                          # not acknowledged: send them again next time
            for r in reversed(results):
                CMD_RESULTS.appendleft(r)
    if code == 200:
        CMD_ACKED.extend(r.get("id") for r in results)
    if code == 200 and isinstance(resp, dict):
        if resp.get("commands"):
            run_commands(resp["commands"])
        latest = resp.get("latest_version")
        if latest and _vt(latest) > _vt(AGENT_VERSION) and time.time() - STATE["update_logged"] > 86400:
            STATE["update_logged"] = time.time()
            msg = f"gateway update available: {AGENT_VERSION} → {latest} (run: sudo bash update-gateway.sh)"
            log(msg)
            glog("update", "notice", msg, {"current": AGENT_VERSION, "latest": latest})


def serving_report() -> dict:
    """`serving` for /status: the sites the RUNNING nginx serves ([] when no configuration
    runs yet) and the version of that configuration."""
    if STATE["serving"] is None:
        return {"serving": [] if not STATE["version"] else None, "serving_version": STATE["version"]}
    return {"serving": STATE["serving"], "serving_version": STATE["serving_version"] or STATE["version"]}


def split_warnings(ws) -> tuple[list, list]:
    """Bundle warnings → (real warnings, informational lines). Lines starting with
    "info:" (e.g. which RADIS API process built the bundle) are not warnings."""
    warns, infos = [], []
    for w in ws or []:
        (infos if str(w).lower().startswith("info:") else warns).append(str(w))
    return warns, infos


def manifest_summary(m) -> tuple[str, list[str], list[dict]] | None:
    """The bundle's `manifest` (RADIS ≥ 8.8: per site served yes/no, reason, certificate,
    origins) → (summary line, one line per site NOT served, compact list for the logs).
    None when the server sends no manifest (older RADIS)."""
    if not m:
        return None
    items = m.get("sites") if isinstance(m, dict) and isinstance(m.get("sites"), (list, dict)) else m
    if isinstance(items, dict):
        items = [{"hostname": k, **(v if isinstance(v, dict) else {"served": bool(v)})} for k, v in items.items()]
    if not isinstance(items, list):
        return None
    compact, served, skipped = [], [], []
    for it in items[:500]:
        if not isinstance(it, dict):
            continue
        host = str(it.get("hostname") or it.get("host") or it.get("name") or it.get("site_id") or "?")[:255]
        ok = bool(it.get("served"))
        cert = it.get("certificate") if it.get("certificate") is not None else it.get("cert")
        if isinstance(cert, dict):
            cert = cert.get("name") or cert.get("subject") or cert.get("id") or "yes"
        origins = it.get("origins") or []
        if isinstance(origins, list):
            origins = [str(o.get("url") if isinstance(o, dict) else o)[:120] for o in origins[:5]]
        e = {"host": host, "served": ok, "reason": str(it.get("reason") or "")[:300] or None,
             "certificate": str(cert)[:120] if cert not in (None, "", False) else None, "origins": origins}
        compact.append(e)
        (served if ok else skipped).append(e)
    summary = f"serving {len(served)} site(s): " + (", ".join(e["host"] for e in served[:30]) or "none") \
        + (f" (+{len(served) - 30} more)" if len(served) > 30 else "")
    lines = [f"not served: {e['host']} — {e['reason'] or 'no reason given'}" for e in skipped]
    return summary, lines, compact


def _vt(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4]) or (0,)


def sync_loop():
    while not STATE["stop"]:
        try:
            sync_once()
            captcha_report()
        except Exception as e:                             # noqa: BLE001
            log("sync error:", e)
            glog("agent", "error", f"sync loop error: {e}")
        time.sleep(SYNC)


# ── log shipping ─────────────────────────────────────────────────────────
class Tail:
    def __init__(self, path):
        self.path, self.fh, self.ino = path, None, None

    def lines(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return []
        if self.fh is None or st.st_ino != self.ino or st.st_size < self.fh.tell():
            if self.fh:
                self.fh.close()
            self.fh, self.ino = open(self.path, "r", errors="replace"), st.st_ino
            if self.fh and st.st_size > 0 and not hasattr(self, "_started"):
                self.fh.seek(0, os.SEEK_END)            # first open: start at the end
        self._started = True
        out = []
        while True:
            pos = self.fh.tell()
            ln = self.fh.readline()
            if not ln:
                break
            if not ln.endswith("\n"):                  # partial line — re-read next tick
                self.fh.seek(pos)
                break
            out.append(ln)
        if self.fh.tell() > MAX_LOG_BYTES:             # rotate in place once fully read
            open(self.path, "w").close()
        return out


def _keys_only(uri: str) -> str:
    """Drop query VALUES (PII), keep the keys: /a?x=1&y=2 → /a?x&y."""
    uri = (uri or "/").split("#", 1)[0]
    if "?" not in uri:
        return uri[:1024]
    path, q = uri.split("?", 1)
    keys = []
    for part in q.split("&"):
        k = part.split("=", 1)[0]
        if k and k not in keys:
            keys.append(k[:40])
    return (path + ("?" + "&".join(keys[:20]) if keys else ""))[:1024]


def rum_beacon(d: dict):
    """v9.14.0: an access.json line of GET /__radis/rum?<times> answered 204 -> the record that carries the
    browser's timings to the console (with the request timings). None for anything else under that path
    (the script itself, a beacon without numbers)."""
    uri = str(d.get("uri") or "")
    if uri[:len(RUM_PATH) + 1] != RUM_PATH + "?" or _num(d.get("status")) != 204:
        return None
    return {"ts": d.get("ts"), "site_id": int(d["site_id"]) if str(d.get("site_id") or "").isdigit() else None,
            "host": d.get("host"), "client_ip": d.get("client_ip"), "country": d.get("country") or None,
            "ua": (d.get("ua") or "")[:300] or None, "rum": uri[len(RUM_PATH) + 1:][:2000]}


def timing_record(d: dict, rules: list) -> dict:
    """One access.json line → the APM timing record (times stay in nginx seconds)."""
    def opt(k):
        v = d.get(k)
        return None if v in (None, "", "-") else str(v)
    return {"ts": d.get("ts"), "request_id": d.get("request_id"),
            "site_id": int(d["site_id"]) if str(d.get("site_id") or "").isdigit() else None,
            "host": d.get("host"), "client_ip": d.get("client_ip"), "country": d.get("country") or None,
            "method": d.get("method"), "uri": _keys_only(d.get("uri")), "status": d.get("status"),
            "rt": opt("rt"), "uct": opt("uct"), "uht": opt("uht"), "urt": opt("urt"),
            "upstream": opt("upstream"), "tls": opt("tls"), "bytes": d.get("bytes"),
            "ua": (d.get("ua") or "")[:300] or None, "hit": d.get("hit") or None,
            "hit_action": d.get("hit_action") or None, "rate_limit": d.get("rate_limit") or None,
            "rules": [{"id": r.get("id"), "msg": (r.get("msg") or "")[:200]} for r in rules if r.get("id")][:20]}


EVIDENCE_SLOW_S = float(os.environ.get("APM_SLOW_MS", "1000")) / 1000.0


def _num(v) -> float:
    try:
        return float(str(v).split(",")[0])
    except (TypeError, ValueError):
        return 0.0


def _sum_times(v) -> float | None:
    """nginx upstream times: "0.012", "0.010, 0.004" (retries), "-" → seconds or None."""
    if v in (None, "", "-"):
        return None
    tot, seen = 0.0, False
    for part in re.split(r"[,:]\s*", str(v)):
        try:
            tot += float(part)
            seen = True
        except ValueError:
            continue
    return tot if seen else None


def parse_error_line(line: str, now: float) -> dict:
    """nginx error.log → {ts, client_ip, path, host, line}. Times are the container's local time."""
    ent = {"line": line[:2000], "seen": now, "ts": None}
    m = re.match(r"(\d{4})/(\d{2})/(\d{2}) (\d{2}):(\d{2}):(\d{2})", line)
    if m:
        ent["ts"] = time.mktime(tuple(int(x) for x in m.groups()) + (0, 0, -1))
    for key, rx in (("client_ip", r"client: ([0-9a-fA-F:.]+)"), ("path", r'request: "[A-Z]+ ([^ "?]+)'),
                    ("host", r'host: "([^":]+)'), ("severity", r"\[(\w+)\]")):
        m = re.search(rx, line)
        if m:
            ent[key] = m.group(1)
    return ent


def _iso_ts(v) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(v)) if v else time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def evidence_for(d: dict, rules: list, errlines) -> list:
    """The ModSecurity messages of this transaction + the error-log lines of the same
    client and path within ±2 s of the request. Raw lines; query values masked."""
    out = []
    for r in rules[:40]:
        raw = r.get("raw") or {}
        det = raw.get("details") or {}
        out.append({"source": os.path.join(LOGS, "modsec_audit.json"), "ts": d.get("ts"),
                    "line": json.dumps(raw)[:2000] if raw else str(r.get("msg") or "")[:2000],
                    "rule_id": str(r.get("id") or "")[:16] or None, "severity": str(det.get("severity") or "")[:16] or None,
                    "extra": {k: det.get(k) for k in ("data", "match", "file", "lineNumber", "tags", "phase") if det.get(k)}})
    try:
        end = time.mktime(time.strptime(str(d.get("ts"))[:19], "%Y-%m-%dT%H:%M:%S"))
    except (ValueError, TypeError):
        end = time.time()
    start = end - _num(d.get("rt"))
    path = _keys_only(d.get("uri")).split("?", 1)[0]
    for e in list(errlines):
        if e["ts"] is None or e["ts"] < start - 2 or e["ts"] > end + 2:
            continue
        if e.get("client_ip") and e["client_ip"] != d.get("client_ip"):
            continue
        if e.get("path") and e["path"] != path:
            continue
        if not (e.get("client_ip") or e.get("path")):
            continue
        out.append({"source": os.path.join(LOGS, "error.log"), "ts": _iso_ts(e["ts"]),
                    "line": re.sub(r"([?&][^=&\s\"]+)=([^&\s\"]*)", r"\1=…", e["line"]),
                    "rule_id": None, "severity": e.get("severity"), "extra": {}})
        if len(out) >= 50:
            break
    return out[:50]


# ── error log → WAF → Logs ───────────────────────────────────────────────
NGINX_LEVELS = {"emerg", "alert", "crit", "error", "warn", "notice", "info"}
ATTACK_LINE = re.compile(r"ModSecurity: (Warning|Access denied)|limiting requests|limiting connections")


class ErrorLogShipper:
    """nginx error.log lines → bounded, folded log entries. Attack lines (ModSecurity
    matches, rate limiting) are already events and are only counted. Identical
    messages (ignoring connection ids, clients and timestamps) within a minute are
    folded into one entry with a count; at most MAX_PER_MIN distinct entries a minute."""
    MAX_PER_MIN = int(os.environ.get("ERROR_LOG_MAX_PER_MIN", "120"))

    def __init__(self):
        self.window, self.groups, self.suppressed, self.attack_lines = 0, OrderedDict(), 0, 0
        self.distinct = 0                                  # distinct messages shipped this minute

    @staticmethod
    def classify(line: str) -> tuple[str, str]:
        m = re.search(r"\[(\w+)\]", line)
        level = m.group(1) if m and m.group(1) in NGINX_LEVELS else "error"
        low = line.lower()
        kind = ("cert" if ("ssl" in low or "certificate" in low) and "upstream" not in low
                else "upstream" if "upstream" in low else "nginx")
        return kind, level

    @staticmethod
    def signature(line: str) -> str:
        s = re.sub(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} ", "", line)
        s = re.sub(r"\d+#\d+: \*\d+ ", "", s)
        s = re.sub(r"\d+#\d+: ", "", s)
        s = re.sub(r"client: [0-9a-fA-F:.]+", "client: *", s)
        s = re.sub(r'request: "[^"]*"', 'request: "*"', s)
        s = re.sub(r'(upstream: "[a-z]+://[^/"]+)[^"]*"', r'\1/*"', s)
        s = re.sub(r'referrer: "[^"]*"', 'referrer: "*"', s)
        return s[:400]

    def add(self, line: str, now: float):
        if ATTACK_LINE.search(line):
            self.attack_lines += 1
            return
        w = int(now // 60)
        if w != self.window:
            self.flush()
            self.window, self.distinct = w, 0
        sig = self.signature(line)
        g = self.groups.get(sig)
        if g:
            g["count"] += 1
            return
        if self.distinct >= self.MAX_PER_MIN:
            self.suppressed += 1
            return
        self.distinct += 1
        kind, level = self.classify(line)
        e = parse_error_line(line, now)
        self.groups[sig] = {"kind": kind, "level": level, "line": line[:4000], "count": 1, "ts": e["ts"] or now,
                            "detail": {k: e.get(k) for k in ("host", "client_ip", "path") if e.get(k)}}

    def flush(self):
        for g in self.groups.values():
            glog(g["kind"], g["level"], g["line"], {**g["detail"], "source": "error.log"}, ts=g["ts"], count=g["count"])
        if self.suppressed:
            glog("nginx", "warn", f"{self.suppressed} more error-log line(s) in this minute were not shipped "
                                  f"(limit {self.MAX_PER_MIN} distinct messages a minute) — see {LOGS}/error.log on the gateway",
                 count=self.suppressed)
        self.groups, self.suppressed = OrderedDict(), 0


# ── traffic rollups ──────────────────────────────────────────────────────
HIST_BOUNDS = [10, 25, 50, 100, 250, 500, 1000, 2000, 5000, 10000]     # ms, = src/apm/analytics.py
GOOD_BOTS = re.compile(r"googlebot|google-inspectiontool|adsbot-google|mediapartners-google|bingbot|bingpreview|"
                       r"yandex(bot|images)|baiduspider|duckduckbot|slurp|applebot|facebookexternalhit|facebot|"
                       r"twitterbot|linkedinbot|pinterest|slackbot|telegrambot|whatsapp|discordbot|ahrefsbot|"
                       r"semrushbot|mj12bot|dotbot|petalbot|seznambot|sogou|exabot|gptbot|chatgpt-user|oai-searchbot|"
                       r"claudebot|claude-web|anthropic-ai|perplexitybot|bytespider|amazonbot|ccbot|archive\.org_bot|"
                       r"uptimerobot|pingdom|statuscake|site24x7|datadog|newrelicpinger", re.I)
AUTOMATION = re.compile(r"python-requests|python-urllib|aiohttp|httpx|go-http-client|curl/|wget/|libwww-perl|"
                        r"java/\d|okhttp|scrapy|headlesschrome|phantomjs|zgrab|masscan|httpclient|node-fetch|axios/|"
                        r"nikto|sqlmap|nmap|nuclei|wpscan|dirbuster|gobuster|ffuf|postmanruntime|insomnia|powershell", re.I)
GENERIC_BOT = re.compile(r"bot\b|crawler|spider|crawl|scanner", re.I)
TOP_CAP = 500


def bot_class(ua: str) -> str:
    """good (declared crawler / monitor) | automation (tooling, empty UA, other bots) | human"""
    ua = ua or ""
    if not ua.strip() or ua == "-":
        return "automation"
    if GOOD_BOTS.search(ua):
        return "good"
    if AUTOMATION.search(ua) or GENERIC_BOT.search(ua):
        return "automation"
    return "human"


def _bucket(ms: float) -> int:
    for i, b in enumerate(HIST_BOUNDS):
        if ms <= b:
            return i
    return len(HIST_BOUNDS)


def _minute(ts: str | None, now: float) -> str:
    """access-log $time_iso8601 (with offset) → UTC minute start ISO."""
    t = _epoch(ts)
    t = t if t is not None else now
    return time.strftime("%Y-%m-%dT%H:%M:00Z", time.gmtime(t - t % 60))


def _epoch(ts: str | None) -> float | None:
    if not ts:
        return None
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})([+-]\d{2}):?(\d{2})?|.*", ts)
    if not (m and m.group(1)):
        return None
    import calendar
    t = calendar.timegm(tuple(int(m.group(i)) for i in range(1, 7)) + (0, 0, 0))
    if m.group(7):
        off = int(m.group(7)) * 3600 + (1 if int(m.group(7)) >= 0 else -1) * int(m.group(8) or 0) * 60
        t -= off
    return float(t)


# ── user-agent classifier (built in: no external library on the gateway) ──
_BOT_NAMES = [(re.compile(rx, re.I), name) for rx, name in (
    (r"googlebot|google-inspectiontool", "GoogleBot"), (r"adsbot-google", "AdsBot-Google"),
    (r"bingbot|bingpreview", "BingBot"), (r"yandex(bot|images)", "YandexBot"), (r"baiduspider", "Baiduspider"),
    (r"duckduckbot", "DuckDuckBot"), (r"applebot", "Applebot"), (r"facebookexternalhit|facebot", "FacebookBot"),
    (r"twitterbot", "TwitterBot"), (r"linkedinbot", "LinkedInBot"), (r"ahrefsbot", "AhrefsBot"),
    (r"semrushbot", "SemrushBot"), (r"mj12bot", "MJ12Bot"), (r"petalbot", "PetalBot"), (r"gptbot", "GPTBot"),
    (r"chatgpt-user", "ChatGPT-User"), (r"oai-searchbot", "OAI-SearchBot"), (r"claudebot", "ClaudeBot"),
    (r"perplexitybot", "PerplexityBot"), (r"bytespider", "Bytespider"), (r"amazonbot", "Amazonbot"),
    (r"ccbot", "CCBot"), (r"headlesschrome", "ChromeHeadless"), (r"uptimerobot", "UptimeRobot"),
    (r"pingdom", "Pingdom"), (r"python-requests", "python-requests"), (r"python-urllib", "python-urllib"),
    (r"go-http-client", "Go-http-client"), (r"curl/", "curl"), (r"wget/", "wget"), (r"okhttp", "okhttp"),
    (r"postmanruntime", "PostmanRuntime"), (r"java/\d", "Java"), (r"axios/", "axios"), (r"node-fetch", "node-fetch"),
    (r"aiohttp", "aiohttp"), (r"httpx", "httpx"), (r"scrapy", "Scrapy"), (r"nuclei", "nuclei"), (r"sqlmap", "sqlmap"),
    (r"nikto", "Nikto"), (r"nmap", "Nmap"), (r"wpscan", "WPScan"), (r"zgrab", "zgrab"), (r"masscan", "masscan"),
)]
_GENERIC_BOT_NAME = re.compile(r"([A-Za-z][A-Za-z0-9_.-]{1,40}?(?:bot|crawler|spider|scanner))(?:/|\b)", re.I)
UNKNOWN = "Unknown/Others"


def parse_ua(ua: str | None) -> tuple[str, str, str]:
    """(browser, os, device) from a User-Agent string. Browsers: Chrome, ChromeMobile,
    Safari, MobileSafari, Firefox, FirefoxMobile, Edge, Opera, Samsung Internet, IE,
    bot/tool names (GoogleBot, BingBot, curl, python-requests …) or Unknown/Others.
    OS: Windows, MacOSX, iOS, Android, Linux, ChromeOS, Unknown/Others. Device:
    Desktop, Mobile, Tablet, Bot (automated clients and empty user agents)."""
    ua = (ua or "").strip()
    if not ua or ua == "-":
        return UNKNOWN, UNKNOWN, "Bot"
    low = ua.lower()
    # operating system
    if "windows phone" in low:
        os_ = "Windows"
    elif "android" in low:
        os_ = "Android"
    elif "iphone" in low or "ipad" in low or "ipod" in low or "like mac os x" in low:
        os_ = "iOS"
    elif "windows" in low:
        os_ = "Windows"
    elif "cros" in low:
        os_ = "ChromeOS"
    elif "mac os x" in low or "macintosh" in low:
        os_ = "MacOSX"
    elif "linux" in low or "x11" in low or "ubuntu" in low or "fedora" in low:
        os_ = "Linux"
    else:
        os_ = UNKNOWN
    # automated clients first: a crawler's UA often claims a browser as well
    cls = bot_class(ua)
    if cls != "human":
        name = next((n for rx, n in _BOT_NAMES if rx.search(ua)), None)
        if not name:
            m = _GENERIC_BOT_NAME.search(ua)
            name = m.group(1) if m else UNKNOWN
        return name, os_, "Bot"
    mobile = "mobile" in low or "iphone" in low or "ipod" in low or "windows phone" in low
    tablet = "ipad" in low or "tablet" in low or ("android" in low and "mobile" not in low)
    device = "Tablet" if tablet else "Mobile" if mobile else "Desktop"
    if "edg/" in low or "edge/" in low or "edga/" in low or "edgios/" in low:
        browser = "Edge"
    elif "opr/" in low or "opera" in low:
        browser = "Opera"
    elif "samsungbrowser" in low:
        browser = "Samsung Internet"
    elif "firefox/" in low or "fxios/" in low:
        browser = "FirefoxMobile" if device != "Desktop" else "Firefox"
    elif "crios/" in low:
        browser = "ChromeMobile"
    elif "chrome/" in low or "chromium/" in low:
        browser = "ChromeMobile" if device != "Desktop" else "Chrome"
    elif "safari/" in low and ("version/" in low or "applewebkit" in low):
        browser = "MobileSafari" if device != "Desktop" else "Safari"
    elif "msie" in low or "trident/" in low:
        browser = "IE"
    else:
        browser = UNKNOWN
    return browser, os_, device


_CT_NAMES = {"text/html": "html", "application/json": "json", "application/javascript": "js", "text/javascript": "js",
             "application/x-javascript": "js", "text/css": "css", "image/svg+xml": "svg", "image/jpeg": "jpeg",
             "image/png": "png", "image/webp": "webp", "image/gif": "gif", "image/x-icon": "ico",
             "image/vnd.microsoft.icon": "ico", "font/woff2": "woff2", "application/font-woff2": "woff2",
             "font/woff": "woff", "application/font-woff": "woff", "application/xml": "xml", "text/xml": "xml",
             "text/plain": "plain", "application/pdf": "pdf", "application/octet-stream": "octet-stream",
             "application/x-www-form-urlencoded": "form", "video/mp4": "mp4", "application/zip": "zip"}


def content_type_key(ct: str | None) -> str:
    """"text/html; charset=utf-8" → "html"; "" → "Empty" (the content types Cloudflare lists)."""
    ct = (ct or "").split(";", 1)[0].strip().lower()
    if not ct or ct == "-":
        return "Empty"
    if ct in _CT_NAMES:
        return _CT_NAMES[ct]
    sub = ct.split("/", 1)[1] if "/" in ct else ct
    sub = sub.split("+", 1)[0]
    return (sub[2:] if sub.startswith("x-") else sub)[:40] or "Empty"


def referer_host(ref: str | None) -> str:
    """Referer header → its host ("None" when absent)."""
    ref = (ref or "").strip()
    if not ref or ref == "-":
        return "None"
    m = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://([^/?#]+)", ref)
    host = (m.group(1) if m else ref.split("/", 1)[0]).lower()
    host = host.rsplit("@", 1)[-1]
    return host[:120] or "None"


def cache_status_key(v: str | None, has_upstream: bool) -> str:
    """$upstream_cache_status → Cloudflare-style cache status: Hit / Miss / Expired /
    Revalidated / Bypass / Stale / Updating for cacheable requests, Dynamic for a
    proxied request outside the cache, None when the gateway answered without an origin."""
    v = (v or "").strip().upper()
    if v and v != "-":
        return {"HIT": "Hit", "MISS": "Miss", "EXPIRED": "Expired", "REVALIDATED": "Revalidated", "BYPASS": "Bypass",
                "STALE": "Stale", "UPDATING": "Updating"}.get(v, v.title())
    return "Dynamic" if has_upstream else "None"


class Visits:
    """Sessions the Cloudflare way: a visit starts when a client (IP + user agent) sends a
    request without one in the previous 30 minutes. Bounded: MAX clients, oldest dropped."""
    WINDOW = 30 * 60
    MAX = int(os.environ.get("VISIT_CLIENTS", "200000"))

    def __init__(self):
        self.last: OrderedDict = OrderedDict()

    def is_new(self, ip: str, ua: str, t: float) -> bool:
        key = f"{ip}|{(ua or '')[:200]}"
        prev = self.last.get(key)
        if prev is not None:
            self.last.move_to_end(key)
            self.last[key] = max(prev, t)
            return t - prev > self.WINDOW
        self.last[key] = t
        while len(self.last) > self.MAX or (self.last and next(iter(self.last.values())) < t - self.WINDOW):
            self.last.popitem(last=False)
        return True


TOP_SHIP = 20                  # keys per dimension map shipped per minute (v8.9)
DIMS = ("cities", "asns", "ips", "cache", "content_types", "referers", "user_agents", "browsers", "os", "devices",
        "http_versions", "tls", "methods", "hosts", "origin_status", "origin_ips", "origin_paths", "mit_paths",
        "mit_countries", "mit_ips", "cached_paths", "uncached_paths", "cached_ct", "uncached_ct", "paths_bytes",
        "actions", "products")
COUNTERS = ("requests", "blocked", "monitored", "rate_limited", "bots_good", "bots_automation", "s2xx", "s3xx", "s4xx",
            "s5xx", "bytes_in", "bytes_out", "rt_n", "up_n", "uct_n", "uht_n",
            # v8.9
            "served_waf", "served_origin", "served_cache", "cache_hit", "cache_miss", "cache_expired",
            "cache_revalidated", "cache_bypass", "cache_stale", "cache_dynamic", "cache_none", "bytes_cached",
            "origin_requests", "origin_failed", "origin_bytes", "pageviews", "visits", "html_2xx")
# endpoints: path → [requests, origin requests, origin time sum ms, 4xx, 5xx, connection failures, bytes out,
#                    edge time sum ms, origin time max ms]
EP_FIELDS = 9


def _bump(t: dict, k: str, n: int = 1):
    if k in t or len(t) < TOP_CAP:
        t[k] = t.get(k, 0) + n
    else:
        t["(other)"] = t.get("(other)", 0) + n


def _last_time(v) -> float | None:
    """The LAST attempt of an upstream time list ("-", "0.004", "0.010, -") in seconds, None when it never happened."""
    if v in (None, "", "-"):
        return None
    parts = [x.strip() for x in re.split(r"[,:]", str(v)) if x.strip()]
    if not parts:
        return None
    try:
        return float(parts[-1])
    except ValueError:
        return None


def product_of(d: dict, rules: list) -> list[str]:
    """Security products that touched the request (managed CRS, custom rule, rate limit,
    geo, bot, IP ACL / blocklist). A request may count under several."""
    out = []
    hit = d.get("hit") or ""
    if hit in ("ip_blocklist", "ip_acl"):
        out.append("ip_acl")
    elif hit == "geo_block":
        out.append("geo")
    elif hit in ("custom", "bot"):
        out.append(hit)
    if d.get("rate_limit") in ("REJECTED", "REJECTED_DRY_RUN"):
        out.append("rate_limit")
    if rules:
        out.append("managed")
    return out


class Rollups:
    """Per site + minute: the v8.8 counters / histograms / top maps and, since v8.9, every
    dimension the analytics dashboards show (`dims`, each a bounded key → count map) plus
    the per-path `endpoints` table. drain() returns one record per (minute, site)."""

    def __init__(self):
        self.b: dict = {}
        self.visits = Visits()

    def add(self, d: dict, rules: list, now: float):
        sid = str(d.get("site_id") or "")
        if not sid.isdigit():
            return
        key = (_minute(d.get("ts"), now), int(sid))
        r = self.b.get(key)
        if r is None:
            r = self.b[key] = {"ts": key[0], "site_id": key[1], "host": (d.get("host") or "")[:255],
                               **{k: 0 for k in COUNTERS},
                               "rt_sum": 0.0, "rt_max": 0.0, "up_sum": 0.0, "up_max": 0.0, "uct_sum": 0.0, "uht_sum": 0.0,
                               "hist": [0] * (len(HIST_BOUNDS) + 1), "up_hist": [0] * (len(HIST_BOUNDS) + 1),
                               "top_paths": {}, "top_countries": {}, "top_status": {},
                               "dims": {k: {} for k in DIMS}, "endpoints": {}}
        D = r["dims"]
        st = int(_num(d.get("status")))
        r["requests"] += 1
        if 200 <= st < 300:
            r["s2xx"] += 1
        elif 300 <= st < 400:
            r["s3xx"] += 1
        elif 400 <= st < 500:
            r["s4xx"] += 1
        elif st >= 500:
            r["s5xx"] += 1
        rl = d.get("rate_limit") or ""
        no_upstream = d.get("upstream") in (None, "", "-")
        blocked = (rl == "REJECTED") or (st == 403 and (d.get("hit_action") == "block" or bool(rules) or no_upstream)
                                         and (d.get("hit") or rules))
        r["blocked"] += 1 if blocked else 0
        r["rate_limited"] += 1 if rl in ("REJECTED", "REJECTED_DRY_RUN") else 0
        touched = product_of(d, rules)
        monitored = (not blocked) and bool(touched)
        if monitored:
            r["monitored"] += 1
        for prod in touched:
            _bump(D["products"], prod)
        if blocked:
            _bump(D["actions"], "block")
        elif touched:
            _bump(D["actions"], "log")
        ua = d.get("ua") or ""
        bc = bot_class(ua)
        if bc == "good":
            r["bots_good"] += 1
        elif bc == "automation":
            r["bots_automation"] += 1
        b_in = int(_num(d.get("bytes_in")))
        b_out = int(_num(d.get("bytes_out") if d.get("bytes_out") not in (None, "") else d.get("bytes")))
        r["bytes_in"] += b_in
        r["bytes_out"] += b_out
        rt_ms = None
        rt = d.get("rt")
        if rt not in (None, "", "-"):
            rt_ms = _num(rt) * 1000.0
            r["rt_n"] += 1
            r["rt_sum"] += rt_ms
            r["rt_max"] = max(r["rt_max"], rt_ms)
            r["hist"][_bucket(rt_ms)] += 1
        ut = _sum_times(d.get("urt"))
        up_ms = None
        if ut is not None:
            up_ms = ut * 1000.0
            r["up_n"] += 1
            r["up_sum"] += up_ms
            r["up_max"] = max(r["up_max"], up_ms)
            r["up_hist"][_bucket(up_ms)] += 1
        ct_s = _sum_times(d.get("uct"))
        if ct_s is not None:
            r["uct_n"] += 1
            r["uct_sum"] += ct_s * 1000.0
        ht_s = _sum_times(d.get("uht"))
        if ht_s is not None:
            r["uht_n"] += 1
            r["uht_sum"] += ht_s * 1000.0
        path = (d.get("uri") or "/").split("?", 1)[0][:200] or "/"
        country = (d.get("country") or "").upper()[:2] or "??"
        ip = (d.get("client_ip") or "").split(",")[0].strip()[:64] or "?"
        _bump(r["top_paths"], path)
        _bump(r["top_countries"], country)
        _bump(r["top_status"], str(st))

        # ── v8.9 dimensions ──────────────────────────────────────────────
        cache = cache_status_key(d.get("cache"), not no_upstream)
        _bump(D["cache"], cache)
        cached = cache in ("Hit", "Stale", "Updating", "Revalidated")
        r["cache_" + {"Hit": "hit", "Miss": "miss", "Expired": "expired", "Revalidated": "revalidated", "Bypass": "bypass",
                      "Stale": "stale", "Updating": "stale", "Dynamic": "dynamic", "None": "none"}.get(cache, "dynamic")] += 1
        if cached:
            r["served_cache"] += 1
            r["bytes_cached"] += b_out
        elif no_upstream:
            r["served_waf"] += 1
        else:
            r["served_origin"] += 1
        ct = content_type_key(d.get("ct"))
        _bump(D["content_types"], ct)
        _bump(D["cached_paths" if cached else "uncached_paths"], path)
        _bump(D["cached_ct" if cached else "uncached_ct"], ct)
        _bump(D["paths_bytes"], path, b_out)
        _bump(D["referers"], referer_host(d.get("referer")))
        _bump(D["user_agents"], (ua or "(empty)")[:200])
        browser, os_, device = parse_ua(ua)
        _bump(D["browsers"], browser)
        _bump(D["os"], os_)
        _bump(D["devices"], device)
        _bump(D["http_versions"], (d.get("proto") or "unknown")[:16])
        tls = d.get("tls") or ""
        _bump(D["tls"], tls if tls and tls != "-" else "none")
        _bump(D["methods"], (d.get("method") or "?")[:12])
        _bump(D["hosts"], (d.get("host") or "?").lower()[:255])
        _bump(D["ips"], ip)
        city = (d.get("city") or "").strip()
        if city and city != "-":
            _bump(D["cities"], f"{city[:60]}, {country}" if country != "??" else city[:60])
        asn = (d.get("asn") or "").strip()
        if asn and asn != "-":
            org = (d.get("asn_org") or "").strip()
            _bump(D["asns"], (f"{org[:80]} ({asn})" if org and org != "-" else f"AS{asn}"))
        if blocked:
            _bump(D["mit_paths"], path)
            _bump(D["mit_countries"], country)
            _bump(D["mit_ips"], ip)
        # origin
        failed = False
        if not no_upstream and not cached:
            r["origin_requests"] += 1
            r["origin_bytes"] += int(_num(d.get("ubytes")))
            ust = str(d.get("upstream_status") or "").strip()
            last_st = [x.strip() for x in re.split(r"[,:]", ust) if x.strip()]
            failed = _last_time(d.get("uct")) is None or not last_st or last_st[-1] == "-"
            if failed:
                r["origin_failed"] += 1
            _bump(D["origin_status"], "failed" if failed else last_st[-1][:3])
            _bump(D["origin_ips"], str(d.get("upstream")).split(",")[-1].strip().rsplit(":", 1)[0][:64] or "?")
            _bump(D["origin_paths"], path)
        # endpoints table
        e = r["endpoints"].get(path)
        if e is None and len(r["endpoints"]) >= TOP_CAP:
            e = r["endpoints"].get("(other)")
            if e is None:
                e = r["endpoints"]["(other)"] = [0] * EP_FIELDS
        elif e is None:
            e = r["endpoints"][path] = [0] * EP_FIELDS
        e[0] += 1
        if not no_upstream and not cached:
            e[1] += 1
            if up_ms is not None:
                e[2] += up_ms
                e[8] = max(e[8], up_ms)
        e[3] += 1 if 400 <= st < 500 else 0
        e[4] += 1 if st >= 500 else 0
        e[5] += 1 if failed else 0
        e[6] += b_out
        e[7] += rt_ms or 0.0
        # visitors
        if 200 <= st < 300 and ct == "html":
            r["html_2xx"] += 1
            if bc == "human":
                r["pageviews"] += 1
        if bc == "human":
            t = _epoch(d.get("ts"))
            if self.visits.is_new(ip, ua, t if t is not None else now):
                r["visits"] += 1

    def drain(self) -> list:
        out = []
        for r in self.b.values():
            for top in ("top_paths", "top_countries", "top_status"):
                r[top] = dict(sorted(r[top].items(), key=lambda kv: -kv[1])[:25])
            for k, m in r["dims"].items():
                r["dims"][k] = dict(sorted(m.items(), key=lambda kv: -kv[1])[:TOP_SHIP])
            r["endpoints"] = {k: [round(x, 3) if isinstance(x, float) else x for x in v] for k, v in
                              sorted(r["endpoints"].items(), key=lambda kv: -kv[1][0])[:TOP_SHIP]}
            for k in ("rt_sum", "up_sum", "uct_sum", "uht_sum"):
                r[k] = round(r[k], 3)
            out.append(r)
        self.b = {}
        return out


def _post_buffer(buf: deque, path: str, limit: int, feature: str | None = None) -> None:
    if not buf:
        return
    with LOCK:
        batch = [buf.popleft() for _ in range(min(limit, len(buf)))]
    code, body = safe_call("POST", path, batch)
    if code == 200:
        return
    if code == 404 and feature:                       # control plane older than v8.8: stop trying
        log(f"RADIS does not accept {path} (HTTP 404) — update RADIS to 8.8; {feature} shipping disabled")
        FEATURES[feature] = False
        buf.clear()
        return
    if code == 413 or code == 422:                   # a bad record must not block the queue forever
        log(f"{path} rejected a batch (HTTP {code}): {str(body)[:200]} — dropped {len(batch)} record(s)")
        return
    with LOCK:
        for ev in reversed(batch):
            buf.appendleft(ev)
    raise ConnectionError(f"{path}: HTTP {code} {str(body)[:200]}")


def _post_logs(limit: int = 500) -> None:
    """Upload the oldest queued WAF → Logs entries (the same /logs endpoint since 8.8).
    Private fields (_q queued, _f in flight, _k fold key) stay on the gateway. On failure the batch goes back to the front
    of the queue — repeats folded meanwhile are added to it — and ConnectionError is raised."""
    with LOCK:
        batch = [LOGBUF.popleft() for _ in range(min(limit, len(LOGBUF)))]
        for e in batch:
            e["_q"], e["_f"] = False, True               # in flight: repeats are held, not merged
        INFLIGHT[:] = batch
    if not batch:
        return
    send = [{k: v for k, v in e.items() if not k.startswith("_")} for e in batch]
    try:
        code, body = safe_call("POST", "/logs", send)
    except BaseException:
        with LOCK:                                       # never lose the batch (e.g. interrupted at stop)
            INFLIGHT[:] = []
            for e in reversed(batch):
                e["_q"], e["_f"] = True, False
                LOGBUF.appendleft(e)
        raise
    with LOCK:
        INFLIGHT[:] = []
    if code in (200, 404, 413, 422):
        for e in batch:
            e["_f"] = False                              # answered: uploaded, or dropped below
    if code == 200:
        STATE["spool_dirty"] = True
        STATE["logs_posted_at"] = time.time()
        lost = STATE["dropped_logs"] - STATE["dropped_reported"]
        if lost > 0:
            STATE["dropped_reported"] = STATE["dropped_logs"]
            glog("agent", "warn", f"{lost} gateway log entr{'y was' if lost == 1 else 'ies were'} dropped (oldest first) while "
                                  f"they could not be uploaded — buffer limit {LOGBUF.maxlen} entries / "
                                  f"{round(LOG_SPOOL_MAX_BYTES / 1048576, 2):g} MB", {"dropped": lost, "dropped_total": STATE["dropped_logs"]})
        return
    if code == 404:                                      # control plane older than v8.8: stop trying
        log("RADIS does not accept /logs (HTTP 404) — update RADIS to 8.8; logs shipping disabled")
        FEATURES["logs"] = False
        with LOCK:
            LOGBUF.clear()
        return
    if code in (413, 422):                               # a bad record must not block the queue forever
        log(f"/logs rejected a batch (HTTP {code}): {str(body)[:200]} — dropped {len(batch)} record(s)")
        return
    with LOCK:
        room = LOGBUF.maxlen - len(LOGBUF)
        keep = batch if room >= len(batch) else batch[len(batch) - room:]
        STATE["dropped_logs"] += len(batch) - len(keep)
        for e in batch:
            e["_f"] = False
        for e in reversed(keep):
            e["_q"] = True
            LOGBUF.appendleft(e)
        CONTAINER.reconcile(keep)
    raise ConnectionError(f"/logs: HTTP {code} {str(body)[:200]}")


def ship_loop():
    acc, aud = Tail(os.path.join(LOGS, "access.json")), Tail(os.path.join(LOGS, "modsec_audit.json"))
    err = Tail(os.path.join(LOGS, "error.log"))
    errlines: deque = deque(maxlen=3000)                 # recent nginx error-log lines (APM evidence)
    audits: OrderedDict = OrderedDict()                 # request_id -> (time, rules)
    pending: OrderedDict = OrderedDict()                # request_id -> (time, access record)
    shipper, roll = ErrorLogShipper(), Rollups()
    last_send = last_timing = last_roll = last_logs = last_spool = time.time()
    backoff_until = 0.0
    while not STATE["stop"]:
        now = time.time()
        CONTAINER.flush(now)                             # v9.0: held container-line repeats
        # v9.0: the unsent log queue on disk — every SPOOL_SAVE_SECONDS while it changes, within
        # 5 s after an upload (so a crash re-sends as little as possible)
        if STATE["spool_dirty"] and (now - last_spool >= SPOOL_SAVE_SECONDS
                                     or (STATE["logs_posted_at"] > last_spool and now - last_spool >= 5)):
            last_spool = now
            save_log_spool()
        for ln in err.lines():
            ln = ln.rstrip("\n")
            errlines.append(parse_error_line(ln, now))
            if FEATURES["logs"]:
                shipper.add(ln, now)
        while errlines and errlines[0]["seen"] < now - 120:
            errlines.popleft()
        for ln in aud.lines():
            try:
                t = json.loads(ln)["transaction"]
                rules = [{"id": m.get("details", {}).get("ruleId"), "msg": m.get("message"),
                          "raw": m}                         # kept for APM evidence; stripped for /events
                         for m in t.get("messages") or []]
                audits[t.get("unique_id")] = (now, rules)
            except (ValueError, KeyError, TypeError):
                pass
        for ln in acc.lines():
            try:
                d = json.loads(ln)
            except ValueError:
                continue
            if not d.get("site_id"):
                continue
            pending[d.get("request_id") or f"x{now}{len(pending)}"] = (now, d)
        for rid in list(pending):
            t0, d = pending[rid]
            a = audits.pop(rid, None)
            if a is None and now - t0 < 2.0:
                continue                                 # audit record may still be on its way
            pending.pop(rid)
            rules = a[1] if a else []
            if str(d.get("uri") or "").startswith(RUM_PATH):     # v9.14.0: a browser-timing beacon or its script, not a page request
                rec = rum_beacon(d)
                if rec and APM_TIMINGS:
                    TIMINGS.append(rec)
                continue
            if FEATURES["rollups"]:
                roll.add(d, rules, now)
            attack = d.get("hit") or d.get("rate_limit") in ("REJECTED", "REJECTED_DRY_RUN") or rules
            if APM_TIMINGS:
                rec = timing_record(d, rules)
                if attack or _num(d.get("status")) >= 500 or _num(d.get("rt")) >= EVIDENCE_SLOW_S:
                    rec["evidence"] = evidence_for(d, rules, errlines)
                TIMINGS.append(rec)
            if attack:
                QUEUE.append({"ts": d.get("ts"), "request_id": d.get("request_id"), "site_id": int(d["site_id"]),
                              "host": d.get("host"), "client_ip": d.get("client_ip"), "method": d.get("method"),
                              "uri": d.get("uri"), "status": d.get("status"), "ua": d.get("ua"),
                              "hit": d.get("hit") or None, "hit_action": d.get("hit_action") or None,
                              "rate_limit": d.get("rate_limit") or None, "country": d.get("country") or None,
                              "city": (d.get("city") or None) if d.get("city") not in ("", "-") else None,
                              "asn": (d.get("asn") or None) if d.get("asn") not in ("", "-") else None,
                              "asn_org": (d.get("asn_org") or None) if d.get("asn_org") not in ("", "-") else None,
                              "rules": [{"id": r.get("id"), "msg": r.get("msg")} for r in rules]})
        for rid in list(audits):                         # forget audit records nobody claimed
            if now - audits[rid][0] > 60:
                audits.pop(rid)
            else:
                break
        if now - last_roll >= ROLLUP_SECONDS:
            last_roll = now
            for r in roll.drain():
                ROLLQ.append(r)
            shipper.flush()                              # folded error-log lines, every ROLLUP_SECONDS
        if now < backoff_until:
            time.sleep(1)
            continue
        try:
            if TIMINGS and APM_TIMINGS and (len(TIMINGS) >= 1000 or now - last_timing >= 2):
                last_timing = now
                with LOCK:
                    batch = [TIMINGS.popleft() for _ in range(min(2000, len(TIMINGS)))]
                code, body = safe_call("POST", "/timings", batch)
                if code == 404:                              # control plane older than v8.7: stop trying
                    log("RADIS does not accept request timings (HTTP 404); APM timing disabled")
                    globals()["APM_TIMINGS"] = False
                    TIMINGS.clear()
                elif code != 200:
                    with LOCK:
                        for ev in reversed(batch):
                            TIMINGS.appendleft(ev)
                    raise ConnectionError(f"timing upload failed (HTTP {code}); {len(TIMINGS)} buffered")
            if QUEUE and (len(QUEUE) >= 200 or now - last_send >= 2):
                last_send = now
                _post_buffer(QUEUE, "/events", 500)
            if ROLLQ and FEATURES["rollups"]:
                _post_buffer(ROLLQ, "/rollups", 1000, "rollups")
            if LOGBUF and FEATURES["logs"] and (len(LOGBUF) >= 100 or now - last_logs >= 5):
                last_logs = now
                _post_logs(500)
        except ConnectionError as e:
            log(f"upload paused 5 s: {e}; buffered events={len(QUEUE)} rollups={len(ROLLQ)} logs={len(LOGBUF)}")
            backoff_until = now + 5
        time.sleep(1)


# ── v8.9: active origin health checks + per-origin traffic ───────────────
UPSTREAM_DIR = os.path.join(NODE_DIR, "upstreams")
PROBE_WORKERS = int(os.environ.get("HEALTH_PROBE_WORKERS", "8"))
TRAFFIC_MINUTES = 5


def include_text(entry: dict, downs: set) -> str:
    """The node include file for one upstream: the bundle's server lines, `down` added for
    origins whose probe failed. When every usable origin is down nothing is marked (nginx
    would answer 502 "no live upstreams"; this way requests still reach the origins and
    nginx's passive max_fails decide). Mirrors waf_engine.gateway_render.render_upstream_include."""
    lines = ["# written by the RADIS gateway agent from the bundle's upstreams.json + this node's health probes"]
    servers = entry.get("servers") or []
    prim = [x for x in servers if x.get("enabled", True) and not x.get("backup")]
    downs = {a for a in downs if any(x["addr"] == a for x in servers)}
    if prim and all(x["addr"] in downs for x in prim) and not any(
            x.get("enabled", True) and x.get("backup") and x["addr"] not in downs for x in servers):
        lines.append("# every origin fails its health probe — none marked down so requests still reach them")
        downs = set()
    for x in servers:
        parts = [f"server {x['addr']}", f"weight={max(1, int(x.get('weight', 1)))}",
                 f"max_fails={int(x.get('max_fails', entry.get('max_fails', 3)))}",
                 f"fail_timeout={int(x.get('fail_timeout_s', entry.get('fail_timeout_s', 30)))}s"]
        if x.get("backup"):
            parts.append("backup")
        if not x.get("enabled", True) or x["addr"] in downs:
            parts.append("down")
        lines.append("    " + " ".join(parts) + ";")
    return "\n".join(lines) + "\n"


def status_expected(expected: str, status: int) -> bool:
    parts = [int(x) for x in str(expected or "200-399").split("-")]
    return parts[0] <= int(status) <= parts[-1]


def probe_origin(entry: dict, srv: dict) -> dict:
    """One HTTP(S) GET to an origin → {"ok", "status", "latency_ms", "error"}."""
    import http.client
    h = entry.get("health") or {}
    host_hdr = h.get("host") or entry.get("sni_name") or srv["host"]
    t0 = time.time()
    try:
        if entry.get("scheme") == "https":
            if entry.get("verify_origin_cert"):
                ctx = ssl.create_default_context()
            else:
                ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            sni = entry.get("sni_name") or (srv["host"] if not re.match(r"^[0-9a-fA-F:.]+$", srv["host"]) else None)
            c = http.client.HTTPSConnection(srv["host"], srv["port"], timeout=float(h.get("timeout_s") or 3), context=ctx)
            raw = socket.create_connection((srv["host"], srv["port"]), timeout=float(h.get("timeout_s") or 3))
            c.sock = ctx.wrap_socket(raw, server_hostname=sni)          # SNI = the origin's name, not its IP
        else:
            c = http.client.HTTPConnection(srv["host"], srv["port"], timeout=float(h.get("timeout_s") or 3))
        c.request("GET", h.get("path") or "/", headers={"Host": host_hdr, "User-Agent": f"GuardLynx-WAF-Gateway/{AGENT_VERSION} (health check)",
                                                        "Connection": "close"})
        r = c.getresponse()
        r.read(1024)
        c.close()
        ok = status_expected(h.get("expected"), r.status)
        return {"ok": ok, "status": r.status, "latency_ms": round((time.time() - t0) * 1000, 1),
                "error": None if ok else f"HTTP {r.status} (expected {h.get('expected') or '200-399'})"}
    except (OSError, http.client.HTTPException, ValueError) as e:
        return {"ok": False, "status": None, "latency_ms": round((time.time() - t0) * 1000, 1),
                "error": f"{e.__class__.__name__}: {str(e)[:200]}"}


class Prober:
    """Runs the active health checks of upstreams.json, keeps the node include files in
    step with the results (nginx -t + reload on change), and counts requests / 5xx per
    origin from the access log for the last 5 minutes."""

    def __init__(self):
        self.lock = threading.Lock()
        self.entries: dict[str, dict] = {}
        self.state: dict[tuple, dict] = {}
        self.event = threading.Event()
        self.minutes: OrderedDict = OrderedDict()           # minute → {addr: [n, e5xx, urt_ms]}
        self.tail = Tail(os.path.join(LOGS, "access.json"))
        self.sig = None

    # bundle ───────────────────────────────────────────────────────────────
    def load_bundle(self, text: str | None) -> None:
        try:
            ups = json.loads(text)["upstreams"] if text else []
        except (ValueError, KeyError, TypeError):
            ups = []
        with self.lock:
            self.entries = {u["name"]: u for u in ups if isinstance(u, dict) and u.get("name")}
            keep = {(u["name"], x["addr"]) for u in self.entries.values() if u.get("health") for x in u.get("servers") or []}
            for k in list(self.state):
                if k not in keep:
                    self.state.pop(k)
            for k in keep:
                self.state.setdefault(k, {"up": None, "oks": 0, "fails": 0, "since": None, "next_at": 0.0,
                                          "latency_ms": None, "status": None, "error": None, "checked_at": None})
            self._write_includes()

    def _downs(self, name: str) -> set:
        return {addr for (n, addr), st in self.state.items() if n == name and st["up"] is False}

    def _write_includes(self) -> bool:
        """Node include files for every upstream with include=true; True when one changed."""
        changed = False
        os.makedirs(UPSTREAM_DIR, exist_ok=True)
        for name, e in self.entries.items():
            if e.get("include"):
                changed |= _write_if_changed(os.path.join(UPSTREAM_DIR, f"{name}.conf"), include_text(e, self._downs(name)))
        return changed

    # probing ──────────────────────────────────────────────────────────────
    def wake(self):
        with self.lock:
            for st in self.state.values():
                st["next_at"] = 0.0
        self.event.set()

    def _due(self, now: float) -> list[tuple]:
        with self.lock:
            out = []
            for (name, addr), st in self.state.items():
                e = self.entries.get(name)
                if not e or not e.get("health") or st["next_at"] > now:
                    continue
                srv = next((x for x in e.get("servers") or [] if x["addr"] == addr), None)
                if srv and srv.get("enabled", True):
                    out.append((name, addr, e, srv))
            return out

    def _apply(self, name: str, addr: str, res: dict, now: float) -> bool:
        """Fold a probe result into the state; True when up/down flipped."""
        with self.lock:
            st = self.state.get((name, addr))
            e = self.entries.get(name)
            if st is None or e is None:
                return False
            h = e.get("health") or {}
            st.update(latency_ms=res["latency_ms"], status=res["status"], error=res["error"], checked_at=_iso(now))
            st["next_at"] = now + float(h.get("interval_s") or 10)
            before = st["up"]
            if res["ok"]:
                st["oks"], st["fails"] = st["oks"] + 1, 0
                if st["up"] is not True and (st["oks"] >= int(h.get("rise") or 2) or before is None):
                    st["up"], st["since"] = True, _iso(now)
            else:
                st["fails"], st["oks"] = st["fails"] + 1, 0
                if st["up"] is not False and st["fails"] >= int(h.get("fall") or 3):
                    st["up"], st["since"] = False, _iso(now)
            flipped = before is not None and before != st["up"]
            if flipped or (before is None and st["up"] is False):        # first verdict "down" is worth a log line too
                what = "UP" if st["up"] else "DOWN"
                glog("upstream", "info" if st["up"] else "error",
                     f"origin {addr} ({name}) is {what}" + (f": {res['error']}" if res["error"] else ""),
                     {"upstream": name, "addr": addr, "status": res["status"], "latency_ms": res["latency_ms"], "error": res["error"]})
                log(f"origin {addr} ({name}) {what}" + (f" — {res['error']}" if res["error"] else ""))
            return flipped or (before is None and st["up"] is not None)

    def reload_if_changed(self) -> None:
        with self.lock:
            changed = self._write_includes()
        if changed and STATE["version"] and nginx_running():
            rc, out = nginx("-t")
            if rc == 0:
                nginx("-s", "reload")
            else:
                glog("upstream", "error", "the health include files do not pass nginx -t", {"nginx_test": out[-3000:]})

    def loop(self):
        from concurrent.futures import ThreadPoolExecutor
        pool = ThreadPoolExecutor(max_workers=PROBE_WORKERS)
        while not STATE["stop"]:
            now = time.time()
            due = self._due(now)
            changed = False
            if due:
                futs = [(n, a, pool.submit(probe_origin, e, srv)) for n, a, e, srv in due[:200]]
                for n, a, f in futs:
                    try:
                        changed |= self._apply(n, a, f.result(timeout=90), time.time())
                    except Exception as ex:                      # noqa: BLE001
                        changed |= self._apply(n, a, {"ok": False, "status": None, "latency_ms": None, "error": str(ex)[:200]}, time.time())
            if changed:
                self.reload_if_changed()
            try:
                self.count_traffic(now)
            except Exception as ex:                              # noqa: BLE001
                log("origin traffic counter error:", ex)
            self.event.wait(1.0)
            self.event.clear()

    # traffic ──────────────────────────────────────────────────────────────
    def count_traffic(self, now: float) -> None:
        for ln in self.tail.lines():
            try:
                d = json.loads(ln)
            except ValueError:
                continue
            up = str(d.get("upstream") or "")
            if not up or up == "-":
                continue
            addr = re.split(r"[,:]\s+", up)[-1].strip() or up     # retries: the last address answered
            minute = _minute(d.get("ts"), now)
            b = self.minutes.setdefault(minute, {})
            e = b.setdefault(addr, [0, 0, 0.0])
            e[0] += 1
            ust = str(d.get("upstream_status") or "").split(",")[-1].strip()
            if ust.isdigit() and int(ust) >= 500:
                e[1] += 1
            urt = _sum_times(d.get("urt"))
            if urt is not None:
                e[2] += urt * 1000.0
        cutoff = time.strftime("%Y-%m-%dT%H:%M:00Z", time.gmtime(now - (TRAFFIC_MINUTES + 1) * 60))
        for k in [k for k in self.minutes if k < cutoff]:
            self.minutes.pop(k)

    def traffic(self) -> dict:
        out: dict = {}
        for b in self.minutes.values():
            for addr, (n, e5, urt) in b.items():
                o = out.setdefault(addr, {"n": 0, "e5xx": 0, "urt_ms": 0.0})
                o["n"] += n; o["e5xx"] += e5; o["urt_ms"] += urt
        return {k: {"n": v["n"], "e5xx": v["e5xx"], "urt_ms": round(v["urt_ms"], 1)} for k, v in list(out.items())[:300]}

    def report(self) -> list:
        with self.lock:
            return [{"upstream": n, "addr": a, "up": st["up"], "latency_ms": st["latency_ms"], "status": st["status"],
                     "error": st["error"], "fails": st["fails"], "since": st["since"], "checked_at": st["checked_at"]}
                    for (n, a), st in sorted(self.state.items())][:500]


PROBER = Prober()


# ── spool: keep buffers across a container restart / update ─────────────
def _atomic_write(path: str, raw: str) -> None:
    """tmp file + fsync + rename: a crash leaves the old file or the new one, never half of one."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def save_spool():
    """At stop: events and rollups → STATE_DIR/spool.json (the log queue has its own
    file, written all along by save_log_spool)."""
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        with LOCK:
            data = {"events": list(QUEUE)[-5000:], "rollups": list(ROLLQ)}
        _atomic_write(os.path.join(STATE_DIR, "spool.json"), json.dumps(data))
    except OSError as e:
        log("could not save buffers:", e)


def save_log_spool(force: bool = False) -> int:
    """The unsent WAF → Logs queue, the dropped counters and the outage tracker →
    STATE_DIR/logspool.json, atomically. Bounded by LOG_SPOOL_MAX_BYTES: when larger, the
    oldest entries are dropped down to 90 % of the limit (so the next lines do not trim again
    at once), counted in `dropped` and reported once RADIS answers.
    Returns the bytes written (0 when nothing changed)."""
    with LOCK:
        if not (force or STATE["spool_dirty"]):
            return 0
        STATE["spool_dirty"] = False
        logs = list(LOGBUF)
        inflight = list(INFLIGHT)                         # oldest of all; not cut below (being uploaded)
        sizes = [len(json.dumps(e, default=str)) + 2 for e in logs]
        total, cut = sum(sizes) + 4096, 0
        if total > LOG_SPOOL_MAX_BYTES:
            while total > LOG_SPOOL_MAX_BYTES * 0.9 and cut < len(logs):
                total -= sizes[cut]
                cut += 1
        for e in logs[:cut]:                             # drop the oldest from the queue itself
            if LOGBUF and LOGBUF[0] is e:
                LOGBUF.popleft()
                e["_q"] = False
                STATE["dropped_logs"] += 1
        logs = inflight + logs[cut:]
        data = {"saved_at": _iso(), "agent_version": AGENT_VERSION, "logs": logs,
                "dropped": STATE["dropped_logs"], "dropped_reported": STATE["dropped_reported"],
                "connectivity": CONN.state()}
        raw = json.dumps(data, default=str)
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        _atomic_write(os.path.join(STATE_DIR, LOG_SPOOL), raw)
    except OSError as e:
        STATE["spool_dirty"] = True
        _emit(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} [waf-gateway] could not save the log queue: {e}\n")
        return 0
    if cut:
        log(f"log queue over {round(LOG_SPOOL_MAX_BYTES / 1048576, 2):g} MB: dropped the {cut} oldest entr{'y' if cut == 1 else 'ies'}")
    return len(raw)


def load_spool():
    """At start: the log queue (logspool.json, kept up to date while running) and the
    events / rollups saved at the last stop (spool.json; an 8.x spool.json also holds logs)."""
    n_logs = 0
    p = os.path.join(STATE_DIR, LOG_SPOOL)
    try:
        with open(p) as f:
            ld = json.load(f)
    except (OSError, ValueError):
        ld = None
    if isinstance(ld, dict):
        logs = [e for e in ld.get("logs") or [] if isinstance(e, dict)]
        LOGBUF.extend(logs)
        n_logs += len(logs)
        STATE["dropped_logs"] = int(ld.get("dropped") or 0)
        STATE["dropped_reported"] = min(int(ld.get("dropped_reported") or 0), STATE["dropped_logs"])
        CONN.load(ld.get("connectivity"))
    p = os.path.join(STATE_DIR, "spool.json")
    try:
        with open(p) as f:
            data = json.load(f)
        os.remove(p)
    except (OSError, ValueError):
        data = {}
    QUEUE.extend(data.get("events") or [])
    ROLLQ.extend(data.get("rollups") or [])
    old = [e for e in data.get("logs") or [] if isinstance(e, dict)]
    LOGBUF.extend(old)
    n_logs += len(old)
    for e in LOGBUF:
        e["_q"], e["_f"] = True, False
    CONTAINER.adopt(LOGBUF)
    if n_logs or QUEUE or ROLLQ:
        log(f"restored buffered data: {len(QUEUE)} events, {len(ROLLQ)} rollups, {n_logs} log entries")


def selftest_geo(ip: str) -> int:
    """`agent.py --geo-test [ip]`: what this node would load (used by setup-waf.sh) —
    the v8.8 report of the country database plus `databases` (country / city / asn)."""
    f = find_geo()
    if not f:
        print(json.dumps({"ok": False, "error": f"no GeoIP database at {GEOIP_PATH}"}))
        return 1
    rep = mmdb.inspect(f, [ip] if ip else None)
    found = mmdb.find_all([GEOIP_PATH])
    if not rep["ok"] and (found["country"] or found["city"]):
        rep = mmdb.inspect((found["country"] or found["city"])["file"], [ip] if ip else None)
    rep["databases"] = {k: _db_summary(v) for k, v in found.items()}
    for k in ("city", "asn"):
        if found[k] and ip:
            rep["databases"][k]["probe"] = mmdb.inspect(found[k]["file"], [ip]).get("probe")
    print(json.dumps(rep))
    return 0 if rep["ok"] else 1


def start_captcha() -> None:
    """v9.6.3: the CAPTCHA verifier on 127.0.0.1 (nginx forwards /.glx/captcha of sites that use it).
    A gateway without it still serves everything else; the console shows which gateways have it."""
    if captcha_server is None:
        glog("captcha", "error", "the CAPTCHA verifier could not be loaded; sites with a CAPTCHA rule answer 502 on the challenge page",
             {"error": globals().get("_CAPTCHA_IMPORT_ERROR")})
        return
    try:
        srv = captcha_server.start(os.path.join(CONF, "captcha.json"), log, port=captcha_server.PORT)
        STATE["captcha_port"] = srv.server_address[1]
        log(f"CAPTCHA verifier listening on 127.0.0.1:{srv.server_address[1]}")
    except OSError as e:
        glog("captcha", "error", f"the CAPTCHA verifier could not start: {e}", {"port": captcha_server.PORT})


_CAPTCHA_SEEN = {"at": 0.0, "n": {}}


def captcha_report(every: float = 300.0) -> None:
    """Every 5 minutes with CAPTCHA activity: one WAF -> Logs entry with how many challenges were
    shown, solved and failed since the last one (counts only; no visitor data)."""
    if captcha_server is None or time.time() - _CAPTCHA_SEEN["at"] < every:
        return
    now, last = captcha_server.counters(), _CAPTCHA_SEEN["n"]
    d = {k: v - last.get(k, 0) for k, v in now.items()}
    _CAPTCHA_SEEN.update(at=time.time(), n=now)
    if any(d.values()):
        glog("captcha", "error" if d.get("errors") else "info",
             f"CAPTCHA: {d.get('shown', 0)} shown, {d.get('solved', 0)} solved, {d.get('failed', 0)} failed"
             + (f", {d['errors']} could not be checked" if d.get("errors") else ""), d)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--geo-test":
        sys.exit(selftest_geo(sys.argv[2] if len(sys.argv) > 2 else ""))
    if len(sys.argv) > 1 and sys.argv[1] == "--version":
        print(AGENT_VERSION)
        sys.exit(0)
    if not URL or not TOKEN:
        log("GUARDLYNX_URL and GATEWAY_TOKEN must be set"); sys.exit(2)
    capture_output()                         # v9.0: stdout/stderr (nginx, tracebacks …) → WAF → Logs too
    if ROLE == "lb":
        write_lb_main_conf()                 # v9.5: before nginx starts
    os.makedirs(LOGS, exist_ok=True)
    try:
        shutil.chown(LOGS, "www-data")
    except (LookupError, PermissionError):
        pass
    try:                                     # proxy_cache_path of sites with the static-asset cache on
        os.makedirs(CACHE_DIR, exist_ok=True)
        shutil.chown(CACHE_DIR, "www-data")
    except (LookupError, PermissionError, OSError) as e:
        log(f"cache directory {CACHE_DIR} not prepared ({e}); nginx creates it on its own when needed")

    def stop(*_):
        STATE["stop"] = True
        SYNCLOG.flush()
        nginx("-s", "quit")
        CONTAINER.flush(force=True)
        save_log_spool(force=True)
        save_spool()
        sys.exit(0)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log(f"RADIS WAF gateway {AGENT_VERSION} starting on {NODE_NAME}; control plane {URL}, syncing every {SYNC}s")
    load_spool()
    refresh_geo(force=True)
    restore_last_good()
    glog("agent", "info", f"gateway agent {AGENT_VERSION} started on {NODE_NAME}",
         {"nginx": nginx_version(), "geoip": (STATE["geo"] or {}).get("file")})
    threading.Thread(target=ship_loop, daemon=True).start()
    threading.Thread(target=PROBER.loop, daemon=True).start()
    start_captcha()
    sync_loop()


if __name__ == "__main__":
    main()
