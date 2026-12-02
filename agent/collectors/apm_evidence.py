"""
collectors/apm_evidence.py — the log lines that explain a slow or failed request.

For every request the web collector samples as slow or failed, the lines of the
logs around it are kept as evidence, per component:

    web  the access-log line itself + nginx / Apache error-log lines
    app  WildFly / JBoss server.log, Tomcat catalina.out, gunicorn / Node logs,
         WebLogic <server>.log (v9.1: matched by time, severity <Error>/<Warning>,
         STUCK threads): exceptions, ERROR/WARN, "slow", GC and thread-pool warnings
         + app-server ACCESS logs with the app's own time per request (app_ms=/
         app_us= lines, or WebLogic's extended log format with time-taken)
    db   PostgreSQL log (duration / lock / deadlock / errors), MySQL slow-query
         log (Query_time, Lock_time, Rows_examined), MongoDB "Slow query" lines

Correlation (correlate()): a line that carries a request id matches only that
request; otherwise it must fall in the request's window ±2 s and every
identifier it carries (client IP, host, path) must agree with the request.

Lines are raw except for two privacy rules applied at the agent: query-string
VALUES are masked in URLs, and SQL literals are replaced with ? (the same
normalisation as the statement statistics). Each component is capped at 50
lines and each line at 2000 characters.

Database-host lines (slow queries, DB errors) are also shipped on their own
(request_id null), because the database often runs on another host than the
web server: the server correlates those by time window.
"""
from __future__ import annotations

import glob
import os
import re
import time

from utils.tailer import Tailer
from collections import deque
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

WINDOW_S = 2.0
MAX_LINES = 50
MAX_LINE = 2000
KEEP_S = 180.0                     # ring-buffer horizon
DELAY_S = 2.5                      # wait for lines written just after the request

_MON = {m: i + 1 for i, m in enumerate(["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"])}

APP_INTEREST = re.compile(r"\b(ERROR|SEVERE|FATAL|CRITICAL|WARN(?:ING)?)\b|Exception|Caused by|\bslow\b|\bGC\b|"
                          r"OutOfMemory|thread ?pool|Thread pool|timed? ?out|TIMEOUT|deadlock|Pause Young|Pause Full|"
                          r"<(?:Error|Warning|Critical|Alert|Emergency)>|STUCK|BEA-\d{6}",
                          re.I)
DB_INTEREST = re.compile(r"duration: [\d.]+ ms|Query_time|Slow query|\b(ERROR|FATAL|PANIC)\b|deadlock|lock timeout|"
                         r"could not obtain lock|still waiting for|canceling statement|\"s\":\"[EW]\"", re.I)


def _local_ts(y, mo, d, hh, mi, ss, frac=0.0) -> float:
    return time.mktime((int(y), int(mo), int(d), int(hh), int(mi), int(ss), 0, 0, -1)) + frac


def parse_ts(line: str) -> Optional[float]:
    """Timestamp of a log line in the formats the supported servers write."""
    s = line[:200]
    if line.startswith("####<"):                                                  # WebLogic server log
        m = re.search(r"> <(\d{13})> <", line[:700])
        if m:
            return int(m.group(1)) / 1000.0
        m = re.search(r"####<(\w{3}) (\d{1,2}), (\d{4}),? (\d{1,2}):(\d{2}):(\d{2})(?:[,.](\d{1,3}))? (AM|PM)", line)
        if m and m.group(1).lower() in _MON:
            mon, d, y, hh, mi, ss, frac, ap = m.groups()
            h = int(hh) % 12 + (12 if ap == "PM" else 0)
            return _local_ts(y, _MON[mon.lower()], d, h, mi, ss, int(frac or 0) / 1000.0)
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})([.,]\d+)?\s*(Z|[+-]\d{2}:?\d{2}|UTC|GMT)?", s)
    if m:
        y, mo, d, hh, mi, ss, frac, tz = m.groups()
        f = float("0." + frac[1:]) if frac else 0.0
        if tz:
            dt = datetime(int(y), int(mo), int(d), int(hh), int(mi), int(ss), tzinfo=timezone.utc).timestamp() + f
            if tz not in ("Z", "UTC", "GMT"):
                sign = 1 if tz[0] == "+" else -1
                t = tz[1:].replace(":", "")
                dt -= sign * (int(t[:2]) * 3600 + int(t[2:4]) * 60)
            return dt
        return _local_ts(y, mo, d, hh, mi, ss, f)
    m = re.search(r"(\d{4})/(\d{2})/(\d{2}) (\d{2}):(\d{2}):(\d{2})", s)              # nginx error log
    if m:
        return _local_ts(*m.groups())
    m = re.search(r"\[\w{3} (\w{3}) (\d{1,2}) (\d{2}):(\d{2}):(\d{2})(\.\d+)? (\d{4})\]", s)   # Apache
    if m:
        mon, d, hh, mi, ss, frac, y = m.groups()
        return _local_ts(y, _MON[mon.lower()], d, hh, mi, ss, float(frac) if frac else 0.0)
    m = re.search(r"(\d{2})-(\w{3})-(\d{4}) (\d{2}):(\d{2}):(\d{2})(\.\d+)?", s)          # Tomcat
    if m:
        d, mon, y, hh, mi, ss, frac = m.groups()
        if mon.lower() in _MON:
            return _local_ts(y, _MON[mon.lower()], d, hh, mi, ss, float(frac) if frac else 0.0)
    m = re.search(r"\[(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})\]", s)   # access log
    if m:
        d, mon, y, hh, mi, ss, tz = m.groups()
        t = datetime(int(y), _MON[mon.lower()], int(d), int(hh), int(mi), int(ss), tzinfo=timezone.utc).timestamp()
        sign = 1 if tz[0] == "+" else -1
        return t - sign * (int(tz[1:3]) * 3600 + int(tz[3:5]) * 60)
    m = re.search(r"SET timestamp=(\d{9,11});", s)                                     # MySQL slow log
    if m:
        return float(m.group(1))
    return None


_Q_VALUES = re.compile(r"([?&][^=&\s\"'#]+)=([^&\s\"'#]*)")


def mask_query_values(text: str) -> str:
    return _Q_VALUES.sub(lambda m: f"{m.group(1)}=…", text)


def _norm_sql(text: str) -> str:
    try:
        from collectors.apm_db import normalize_sql
    except Exception:                                            # noqa: BLE001
        return text
    return normalize_sql(text)


def extract(line: str) -> Dict[str, Any]:
    """Identifiers and measurements a line carries (client, host, path, request id, timings)."""
    out: Dict[str, Any] = {}
    m = re.search(r"client: ([0-9a-fA-F:.]+)", line) or re.search(r"\[client ([0-9a-fA-F:.]+?)(?::\d+)?\]", line)
    if m:
        out["client_ip"] = m.group(1)
    m = re.search(r'request: "(?:[A-Z]+) ([^ "]+)', line)
    if m:
        out["path"] = m.group(1)
    m = re.search(r'host: "([^"]+)"', line) or re.search(r"server: ([^,\s]+)", line)
    if m:
        out["host"] = m.group(1).split(":")[0].lower()
    m = re.search(r"(?:request_id|X-Request-ID|rid)[=: \"]+([0-9a-f]{16,64})", line, re.I)
    if m:
        out["request_id"] = m.group(1)
    # app-server access log in the format the console's setup guide prescribes:
    #   … "GET /x HTTP/1.1" 200 512 app_ms=2650 rid=<request id>   (gunicorn: app_us=<µs>)
    m = re.search(r"\bapp_ms=([\d.]+)", line)
    if m:
        out["app_ms"] = float(m.group(1))
    else:
        m = re.search(r"\bapp_us=(\d+)", line)
        if m:
            out["app_ms"] = round(int(m.group(1)) / 1000.0, 3)
    if "app_ms" in out:
        m = re.search(r'"[A-Z]+ [^"]*" (\d{3}) ', line)
        if m:
            out["status"] = int(m.group(1))
    m = re.search(r'upstream: "([^"]+)"', line)
    if m:
        out["upstream"] = m.group(1)
    m = re.search(r"duration: ([\d.]+) ms", line)
    if m:
        out["duration_ms"] = float(m.group(1))
    m = re.search(r"Query_time: ([\d.]+)\s+Lock_time: ([\d.]+)(?:\s+Rows_sent: (\d+))?(?:\s+Rows_examined: (\d+))?", line)
    if m:
        out["duration_ms"] = round(float(m.group(1)) * 1000, 3)
        out["lock_ms"] = round(float(m.group(2)) * 1000, 3)
        if m.group(3):
            out["rows_sent"] = int(m.group(3))
        if m.group(4):
            out["rows_examined"] = int(m.group(4))
    m = re.search(r'"durationMillis":(\d+)', line)
    if m:
        out["duration_ms"] = float(m.group(1))
        m2 = re.search(r'"docsExamined":(\d+)', line)
        if m2:
            out["rows_examined"] = int(m2.group(1))
    if re.search(r"still waiting for \w+Lock|lock wait|Lock_time: [1-9]|deadlock|waitingForLock", line, re.I):
        out["lock_wait"] = True
    m = re.search(r"\b(ERROR|SEVERE|FATAL|CRITICAL|PANIC|WARN(?:ING)?|emerg|alert|crit|error|warn)\b", line)
    if m:
        out["severity"] = m.group(1).lower().replace("warning", "warn").replace("severe", "error")
    if line.startswith("####<"):                                                  # WebLogic: <sev> <subsystem> … <thread>
        m = re.search(r"> <(Error|Warning|Critical|Alert|Emergency|Notice|Info)> <([^>]*)> <[^>]*> <([^>]*)> <([^>]*)>", line)
        if m:
            out["severity"] = {"warning": "warn", "critical": "error", "alert": "error", "emergency": "error"}.get(
                m.group(1).lower(), m.group(1).lower())
            out["subsystem"] = m.group(2)
            out["thread"] = m.group(4)[:120]
        m = re.search(r"<(BEA-\d{6})>", line)
        if m:
            out["rule_id"] = m.group(1)
        m = re.search(r"\[rid: ([0-9a-f]{16,64})\]", line, re.I)
        if m:
            out["request_id"] = m.group(1)
    m = re.search(r"\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*(?:Exception|Error))\b", line)
    if m:
        out["exception"] = m.group(1)
    return out


def correlate(lines: List[Dict[str, Any]], req: Dict[str, Any], window: float = WINDOW_S,
              require_ids: bool = False, limit: int = MAX_LINES) -> List[Dict[str, Any]]:
    """Lines that belong to `req` = {request_id, start, end, client_ip, host, path}.

    * a line with a request id matches only when it equals the request's id
    * otherwise the line must lie in [start − window, end + window] and every
      identifier it carries (client IP, host, path without query) must agree
    * require_ids: a line carrying no identifier at all does not match
      (used for logs shared by many requests, e.g. the web error log)
    """
    rid = req.get("request_id")
    start = float(req.get("start") or req.get("end") or 0)
    end = float(req.get("end") or start)
    path = (req.get("path") or "").split("?", 1)[0]
    host = (req.get("host") or "").split(":")[0].lower()
    out = []
    for ln in lines:
        lrid = ln.get("request_id")
        if lrid:
            if rid and lrid == rid:
                out.append(ln)
            continue
        ts = ln.get("ts")
        if ts is None or ts < start - window or ts > end + window:
            continue
        carried = False
        if ln.get("client_ip"):
            carried = True
            if req.get("client_ip") and ln["client_ip"] != req["client_ip"]:
                continue
        if ln.get("path"):
            carried = True
            if path and ln["path"].split("?", 1)[0] != path:
                continue
        if ln.get("host"):
            carried = True
            if host and ln["host"] != host:
                continue
        if require_ids and not carried:
            continue
        out.append(ln)
    out.sort(key=lambda x: x.get("ts") or 0)
    return out[:limit]


# ── WebLogic extended log format (W3C ELF) ──────────────────────────────────────
# access.log written with log-file-format "extended":  #Fields: date time time-taken bytes c-ip
# cs-method cs-uri sc-status cs(X-Request-ID)   — time-taken is in SECONDS (fractional)
def parse_elf_fields(line: str) -> Optional[List[str]]:
    if not line.startswith("#Fields:"):
        return None
    return line[len("#Fields:"):].split()


def _elf_split(line: str) -> List[str]:
    """ELF values are space separated; quoted values may hold spaces."""
    out, cur, q = [], "", False
    for ch in line.rstrip("\r\n"):
        if ch == '"':
            q = not q
        elif ch in " \t" and not q:
            if cur != "":
                out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur != "":
        out.append(cur)
    return out


def parse_elf_line(fields: List[str], line: str) -> Optional[Dict[str, Any]]:
    """One WebLogic ELF data line → {ts, app_ms, status, path, client_ip, request_id, method}."""
    if not fields or not line or line.startswith("#"):
        return None
    vals = _elf_split(line)
    if len(vals) < len(fields):
        return None
    rec = dict(zip(fields, vals))
    out: Dict[str, Any] = {}
    if rec.get("date") and rec.get("time"):
        m = re.match(r"(\d{4})-(\d{2})-(\d{2})", rec["date"])
        t = re.match(r"(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?", rec["time"])
        if m and t:
            # WebLogic writes ELF date/time in GMT (W3C ELF default), unless #Date says otherwise
            frac = float("0." + t.group(4)) if t.group(4) else 0.0
            out["ts"] = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), int(t.group(1)), int(t.group(2)),
                                 int(t.group(3)), tzinfo=timezone.utc).timestamp() + frac
    tt = rec.get("time-taken")
    if tt not in (None, "-"):
        try:
            out["app_ms"] = round(float(tt) * 1000.0, 3)
        except ValueError:
            pass
    st = rec.get("sc-status")
    if st and st.isdigit():
        out["status"] = int(st)
    if rec.get("cs-uri"):
        out["path"] = rec["cs-uri"].split("?", 1)[0]
    if rec.get("cs-method"):
        out["method"] = rec["cs-method"]
    if rec.get("c-ip") and rec["c-ip"] != "-":
        out["client_ip"] = rec["c-ip"]
    b = rec.get("bytes")
    if b and b.isdigit():
        out["bytes"] = int(b)
    for k, v in rec.items():
        if k.lower() in ("cs(x-request-id)", "cs(x-requestid)", "cs(x-correlation-id)", "x-request-id") and v and v != "-":
            if re.match(r"^[0-9a-f]{16,64}$", v, re.I):
                out["request_id"] = v
    return out


# ── log tailing ───────────────────────────────────────────────────────────────
class _Tail:
    def __init__(self, component: str, path: str, kind: str):
        self.component, self.path, self.kind = component, path, kind
        self._tail = Tailer(path)               # binary chunk reader (utils/tailer.py)
        self.lines = 0
        self.block: List[str] = []            # MySQL slow-log block being assembled
        self.elf_fields: Optional[List[str]] = None   # WebLogic extended log format (#Fields: …)
        if kind == "app_access":
            # the tail starts at the END of an existing file: read the ELF header from its start now
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    for _ in range(8):
                        ln = f.readline()
                        if not ln or not ln.startswith("#"):
                            break
                        fl = parse_elf_fields(ln.rstrip("\r\n"))
                        if fl:
                            self.elf_fields = fl
            except OSError:
                pass

    @property
    def error(self) -> Optional[str]:
        return self._tail.error

    @error.setter
    def error(self, v):
        self._tail.error = v

    @property
    def started(self) -> bool:
        return self._tail.started

    def read(self, max_lines=5000) -> List[str]:
        out = self._tail.read()
        self.lines += len(out)
        return out

    def close(self):
        self._tail.close()


APP_LOG_GLOBS = ["/opt/wildfly*/standalone/log/server.log", "/opt/jboss*/standalone/log/server.log",
                 "/opt/*/standalone/log/server.log", "/var/log/wildfly/server.log", "/var/log/jboss*/server.log",
                 "/var/log/tomcat*/catalina.out", "/opt/tomcat*/logs/catalina.out", "/usr/share/tomcat*/logs/catalina.out",
                 "/var/log/gunicorn/*.log", "/var/log/node/*.log", "/var/log/pm2/*.log"]
DB_LOG_GLOBS = [("postgres", "/var/log/postgresql/*.log"), ("postgres", "/var/lib/pgsql/*/data/log/*.log"),
                ("postgres", "/var/lib/postgresql/*/main/log/*.log"),
                ("mysql_slow", "/var/log/mysql/*slow*.log"), ("mysql_slow", "/var/lib/mysql/*-slow.log"),
                ("mysql", "/var/log/mysql/error.log"), ("mongo", "/var/log/mongodb/mongod.log")]
# app-server ACCESS logs written with app_ms=/app_us= and rid= (see the console's APM → Setup):
# WildFly/JBoss undertow access-log (prefix access_log, suffix .log), Tomcat AccessLogValve
# (prefix apm_access, suffix .log, renameOnRotate), gunicorn --access-logfile, Node (morgan) to a file
APP_ACCESS_GLOBS = ["/opt/wildfly*/standalone/log/access_log.log", "/opt/jboss*/standalone/log/access_log.log",
                    "/opt/*/standalone/log/access_log.log", "/var/log/wildfly/access_log.log",
                    "/opt/tomcat*/logs/apm_access.log", "/var/log/tomcat*/apm_access.log",
                    "/usr/share/tomcat*/logs/apm_access.log", "/var/log/gunicorn/apm_access.log",
                    "/var/log/node/apm_access.log"]
# WebLogic domains: <domain>/servers/<server>/logs/access.log (extended format, see APM → Setup) and
# <server>.log; found through the running weblogic.Server process (-Ddomain.home) or these globs
WLS_DOMAIN_GLOBS = ["/u01/app/oracle/*/user_projects/domains/*", "/u01/oracle/user_projects/domains/*",
                    "/opt/oracle/*/user_projects/domains/*", "/opt/oracle/domains/*", "/home/oracle/*/domains/*",
                    "C:/Oracle/Middleware/*/user_projects/domains/*"]
APP_SLOW_MS = float(os.environ.get("APM_SLOW_MS", "1000"))
IS_WINDOWS = os.name == "nt"
WEB_ERROR_DEFAULTS = {"nginx": ["/var/log/nginx/error.log", "/usr/local/nginx/logs/error.log", "/opt/nginx/logs/error.log"],
                      "apache": ["/var/log/apache2/error.log", "/var/log/httpd/error_log", "/usr/local/apache2/logs/error_log"]}
# v9.3: Windows has no /var/log; the logs live next to the installation (nginx.exe\logs, Apache24\logs) or in
# the usual install folders. The detected process' exe path is tried first (web_error_candidates).
WEB_ERROR_DEFAULTS_WIN = {"nginx": ["C:/nginx/logs/error.log", "C:/nginx-*/logs/error.log", "C:/tools/nginx*/logs/error.log",
                                   "C:/Program Files/nginx*/logs/error.log"],
                          "apache": ["C:/Apache24/logs/error.log", "C:/Apache2*/logs/error.log", "C:/xampp/apache/logs/error.log",
                                     "C:/Program Files/Apache Software Foundation/Apache2*/logs/error.log",
                                     "C:/Program Files/Apache24/logs/error.log"],
                          "iis": ["C:/Windows/System32/LogFiles/HTTPERR/httperr*.log"]}
if IS_WINDOWS:
    APP_LOG_GLOBS = ["C:/wildfly*/standalone/log/server.log", "C:/jboss*/standalone/log/server.log",
                     "C:/Program Files/wildfly*/standalone/log/server.log",
                     "C:/Program Files/Apache Software Foundation/Tomcat*/logs/catalina*.log", "C:/tomcat*/logs/catalina*.log",
                     "C:/Program Files/Tomcat*/logs/catalina*.log"]
    APP_ACCESS_GLOBS = ["C:/wildfly*/standalone/log/access_log.log", "C:/jboss*/standalone/log/access_log.log",
                        "C:/Program Files/Apache Software Foundation/Tomcat*/logs/apm_access*.log", "C:/tomcat*/logs/apm_access*.log"]
    DB_LOG_GLOBS = [("postgres", "C:/Program Files/PostgreSQL/*/data/log/*.log"), ("postgres", "C:/PostgreSQL/*/data/log/*.log"),
                    ("mysql_slow", "C:/ProgramData/MySQL/MySQL Server*/Data/*-slow.log"),
                    ("mysql", "C:/ProgramData/MySQL/MySQL Server*/Data/*.err"),
                    ("mongo", "C:/Program Files/MongoDB/Server/*/log/mongod.log")]


def web_error_candidates(server: Dict[str, Any]) -> List[str]:
    """Error-log locations for one detected web server, most specific first: next to its executable
    (nginx: <dir of nginx(.exe)>/logs/error.log, Apache: <ServerRoot = parent of bin>/logs/error[_]log), then
    the OS defaults. Never lists Linux paths on Windows or the other way round."""
    engine = (server or {}).get("engine") or ""
    exe = (server or {}).get("exe_path") or ""
    out: List[str] = []
    if exe:
        d = os.path.dirname(exe)
        if engine == "nginx":
            out += [os.path.join(d, "logs", "error.log"), os.path.join(os.path.dirname(d), "logs", "error.log")]
        elif engine == "apache":
            root = os.path.dirname(d) if os.path.basename(d).lower() in ("bin", "sbin") else d
            out += [os.path.join(root, "logs", "error.log"), os.path.join(root, "logs", "error_log")]
    out += (WEB_ERROR_DEFAULTS_WIN if IS_WINDOWS else WEB_ERROR_DEFAULTS).get(engine, [])
    return list(dict.fromkeys(out))


def same_folders(paths) -> List[str]:
    """One entry per real folder, written one way (v9.7.3). The same WebLogic domain is reported by its server
    processes under different spellings - C:/Oracle/Middleware/Oracle_Home\\user_projects\\domains\\d from
    -Ddomain.home and C:\\Oracle\\MIDDLE~1\\ORACLE~1\\USER_P~1\\domains\\d (8.3 short names) from the working
    directory - and each spelling was followed as a log of its own, so every request was counted twice."""
    out, seen = [], set()
    for p in paths or []:
        if not p:
            continue
        try:
            real = os.path.realpath(p)                 # Windows: long names, one kind of slash; Linux: symlinks resolved
        except OSError:
            real = os.path.abspath(p)
        key = os.path.normcase(real)
        if key not in seen:
            seen.add(key)
            out.append(real)
    return out


def wls_domain_logs(domain_homes=None) -> Dict[str, List[str]]:
    """{"access": [...], "server": [...], "looked_for": [...]} for every WebLogic domain found."""
    homes = list(domain_homes or [])
    looked = []
    for pat in WLS_DOMAIN_GLOBS:
        looked.append(pat)
        homes += [d for d in glob.glob(pat) if os.path.isdir(os.path.join(d, "servers"))][:5]
    access, server = [], []
    homes = same_folders(homes)
    for h in homes:
        for sdir in sorted(glob.glob(os.path.join(h, "servers", "*")))[:10]:
            lg = os.path.join(sdir, "logs")
            a = os.path.join(lg, "access.log")
            if os.path.exists(a):
                access.append(a)
            name = os.path.basename(sdir)
            for cand in (os.path.join(lg, name + ".log"), os.path.join(lg, name + "-diagnostic.log")):
                if os.path.exists(cand):
                    server.append(cand)
                    break
    return {"access": access, "server": server, "looked_for": looked, "domains": homes}


def discover(web_servers=None, app_homes=None, domain_homes=None) -> Dict[str, Any]:
    """{"logs": [(component, path, kind)], "looked_for": {component: [patterns]}}"""
    logs, looked = [], {"web": [], "app": [], "db": []}
    wls = wls_domain_logs(domain_homes)
    for p in wls["server"]:
        logs.append(("app", p, "app"))
    for p in wls["access"]:
        logs.append(("app", p, "app_access"))
    looked["app"] += [os.path.join(p, "servers/*/logs/access.log") for p in wls["looked_for"][:3]]

    def env(name):
        return [p.strip() for p in (os.environ.get(name) or "").split(",") if p.strip()]

    for p in env("APM_WEB_ERROR_LOGS"):
        logs.append(("web", p, "web_error"))
    for srv in (web_servers or []):
        info = srv if isinstance(srv, dict) else {"engine": srv}
        for pat in web_error_candidates(info):
            looked["web"].append(pat)
            for p in (glob.glob(pat) if any(c in pat for c in "*?[") else ([pat] if os.path.exists(pat) else []))[-2:]:
                logs.append(("web", p, "web_error"))
    for p in env("APM_APP_LOGS"):
        logs.append(("app", p, "app"))
    pats = [os.path.join(h, "standalone", "log", "server.log") for h in (app_homes or [])] + APP_LOG_GLOBS
    for pat in pats:
        looked["app"].append(pat)
        for p in glob.glob(pat)[:5]:
            logs.append(("app", p, "app"))
    for p in env("APM_APP_ACCESS_LOGS"):
        logs.append(("app", p, "app_access"))
    pats = [os.path.join(h, "standalone", "log", "access_log.log") for h in (app_homes or [])] + APP_ACCESS_GLOBS
    for pat in pats:
        looked["app"].append(pat)
        for p in glob.glob(pat)[:5]:
            logs.append(("app", p, "app_access"))
    for p in env("APM_DB_LOGS"):
        logs.append(("db", p, "mysql_slow" if "slow" in p else "db"))
    for kind, pat in DB_LOG_GLOBS:
        looked["db"].append(pat)
        for p in sorted(glob.glob(pat))[-2:]:
            logs.append(("db", p, kind))
    seen, uniq = set(), []
    for c, p, k in logs:
        if p not in seen:
            seen.add(p)
            uniq.append((c, p, k))
    return {"logs": uniq, "looked_for": looked}


class EvidenceCollector:
    """Driven by ApmWebCollector's loop: poll() tails the logs, note() registers a
    slow/failed request, due() returns the evidence rows ready to ship."""

    def __init__(self):
        self.tails: Dict[str, _Tail] = {}
        self.buf: Dict[str, deque] = {"web": deque(maxlen=5000), "app": deque(maxlen=5000), "db": deque(maxlen=5000)}
        self.pending: deque = deque(maxlen=2000)
        self.standalone_db: List[Dict[str, Any]] = []
        self.standalone_app: List[Dict[str, Any]] = []
        self.looked_for: Dict[str, List[str]] = {}

    def rediscover(self, web_servers=None, app_homes=None, domain_homes=None):
        try:
            d = discover(web_servers, app_homes, domain_homes)
        except Exception:                                        # noqa: BLE001
            return
        self.looked_for = d["looked_for"]
        for comp, path, kind in d["logs"]:
            if path not in self.tails:
                self.tails[path] = _Tail(comp, path, kind)

    def close(self):
        for t in self.tails.values():
            t.close()

    # ---------------------------------------------------------------- ingest --
    def _push(self, t: _Tail, raw: str, now: float):
        buf = self.buf[t.component]
        # continuation (stack trace, multi-line statement) → previous entry of this file
        if buf and (raw[:1] in (" ", "\t") or raw.startswith("Caused by")) and buf[-1]["source"] == t.path \
                and buf[-1].get("cont", 0) < 30:
            last = buf[-1]
            if len(last["line"]) < MAX_LINE:
                last["line"] = (last["line"] + "\n" + (_norm_sql(raw) if t.component == "db" else raw))[:MAX_LINE]
            last["cont"] = last.get("cont", 0) + 1
            last.update({k: v for k, v in extract(raw).items() if k not in last})
            return None
        if t.kind == "mysql_slow":
            return self._slow_block(t, raw, now)
        interesting = True
        if t.kind == "app_access":
            if raw.startswith("#"):                         # WebLogic ELF directives (#Version, #Fields, #Date)
                f = parse_elf_fields(raw)
                if f:
                    t.elf_fields = f
                return None
            ids = parse_elf_line(t.elf_fields, raw) if t.elf_fields else extract(raw)
            if ids is None:
                return None
            if t.elf_fields and ids.get("app_ms") is not None and not ids.get("request_id"):
                # WebLogic without cs(X-Request-ID): still ship slow / failed requests (joined by time + path)
                if ids["app_ms"] >= APP_SLOW_MS or (ids.get("status") or 0) >= 500:
                    ent = {"component": "app", "source": t.path, "ts": ids.pop("ts", None) or now,
                           "line": mask_query_values(raw)[:MAX_LINE], "seen": now, **ids}
                    self.buf["app"].append(ent)
                    return ent
                return None
            if t.elf_fields:
                ent = {"component": "app", "source": t.path, "ts": ids.pop("ts", None) or now,
                       "line": mask_query_values(raw)[:MAX_LINE], "seen": now, **ids}
                if ids.get("request_id") and ids.get("app_ms") is not None:
                    self.buf["app"].append(ent)
                    if ent["app_ms"] >= APP_SLOW_MS or (ent.get("status") or 0) >= 500:
                        self.standalone_app.append(ent)
                    return ent
                return None
            # keep lines that can be joined to a request (rid=) — they carry the app server's own time
            if not ids.get("request_id") or ids.get("app_ms") is None:
                return None
            ent = {"component": "app", "source": t.path, "ts": parse_ts(raw) or now, "line": mask_query_values(raw)[:MAX_LINE],
                   "seen": now, **ids}
            self.buf["app"].append(ent)
            # the web server may be on another host: ship slow / failed ones on their own, by request id
            if ent["app_ms"] >= APP_SLOW_MS or (ent.get("status") or 0) >= 500:
                self.standalone_app.append(ent)
            return ent
        if t.component == "app":
            interesting = bool(APP_INTEREST.search(raw))
        elif t.component == "db":
            interesting = bool(DB_INTEREST.search(raw))
        if not interesting:
            return None
        line = raw
        if t.component == "db":
            line = re.sub(r"((?:statement|execute [^:]*|query): )(.*)$", lambda m: m.group(1) + _norm_sql(m.group(2)), line)
        if t.component == "web":
            line = mask_query_values(line)
        ent = {"component": t.component, "source": t.path, "ts": parse_ts(raw) or now, "line": line[:MAX_LINE],
               "seen": now, **extract(raw)}
        buf.append(ent)
        # v9.7.0: an error of a WebLogic server is shipped on its own too (the WebLogic dashboard lists them),
        # not only when a slow request happens to be near it. At most 40 per flush; the rest stay in the buffer.
        if t.component == "app" and raw.startswith("####<") and (ent.get("severity") == "error" or "STUCK" in raw) \
                and len(self.standalone_app) < 40:
            self.standalone_app.append(dict(ent, request_id=None, wls_log=True))
        return ent

    def _slow_block(self, t: _Tail, raw: str, now: float):
        if raw.startswith("# Time:") or (raw.startswith("# User@Host:") and t.block and not t.block[-1].startswith("# Time:")):
            t.block = [raw]
            return None
        t.block.append(raw)
        if raw.rstrip().endswith(";") and not raw.startswith("SET timestamp") and not raw.startswith("use "):
            text = "\n".join(b if b.startswith("#") or b.startswith("SET ") else _norm_sql(b) for b in t.block)
            t.block = []
            ts = None
            for b in text.splitlines():
                ts = parse_ts(b) or ts
            ent = {"component": "db", "source": t.path, "ts": ts or now, "line": text[:MAX_LINE], "seen": now,
                   **extract(text)}
            self.buf["db"].append(ent)
            return ent
        if len(t.block) > 60:
            t.block = []
        return None

    def poll(self, now: Optional[float] = None):
        now = time.time() if now is None else now
        for t in list(self.tails.values()):
            for raw in t.read():
                try:
                    ent = self._push(t, raw, now)
                except Exception:                                # noqa: BLE001
                    ent = None
                if ent is not None and ent["component"] == "db":
                    self.standalone_db.append(ent)
        for b in self.buf.values():
            while b and b[0]["seen"] < now - KEEP_S:
                b.popleft()

    # ------------------------------------------------------------- requests --
    def note(self, sample: Dict[str, Any], access_line: str, source: str, request_id: str, now: Optional[float] = None):
        """Register a slow / failed request (sample = the shipped row, ts epoch seconds)."""
        end = float(sample["ts_epoch"])
        dur = (sample.get("rt_ms") or 0) / 1000.0
        self.pending.append({"request_id": request_id, "start": end - dur, "end": end, "client_ip": sample.get("client_ip"),
                             "host": sample.get("site"), "path": sample.get("path"), "due": (now or time.time()) + DELAY_S,
                             "access": {"component": "web", "source": source, "ts": end, "line": mask_query_values(access_line)[:MAX_LINE],
                                        "severity": "error" if (sample.get("status") or 0) >= 500 else None,
                                        "rt_ms": sample.get("rt_ms"), "urt_ms": sample.get("urt_ms"),
                                        "upstream_status": sample.get("upstream_status"), "status": sample.get("status")}})

    def due(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        now = time.time() if now is None else now
        rows = []
        while self.pending and self.pending[0]["due"] <= now:
            req = self.pending.popleft()
            per = {
                "web": [req["access"]] + correlate(list(self.buf["web"]), req, require_ids=True, limit=MAX_LINES - 1),
                "app": correlate(list(self.buf["app"]), req),
                "db": correlate(list(self.buf["db"]), req),
            }
            for comp, lines in per.items():
                for ln in lines[:MAX_LINES]:
                    rows.append(evidence_row(req["request_id"], comp, ln))
        return rows

    def take_standalone(self) -> List[Dict[str, Any]]:
        out, self.standalone_db = self.standalone_db[:500], []
        app, self.standalone_app = self.standalone_app[:500], []
        return [evidence_row(None, "db", ln) for ln in out] + [evidence_row(ln.get("request_id"), "app", ln) for ln in app]

    def sources(self) -> List[Dict[str, Any]]:
        out = []
        for t in self.tails.values():
            st = "ok" if not t.error else ("unreadable" if t.error == "permission" else ("missing" if t.error == "missing" else "error"))
            hint = None
            if st == "unreadable":
                hint = (f"The agent cannot read {t.path}. Run the agent as root/SYSTEM or add its user to the group "
                        f"that owns the log.")
            elif st == "missing":
                hint = f"{t.path} does not exist."
            out.append({"component": t.component, "log_path": t.path, "kind": t.kind, "status": st, "lines": t.lines, "hint": hint})
        have = {t.component for t in self.tails.values()}
        for comp, pats in self.looked_for.items():
            if comp not in have and pats:
                out.append({"component": comp, "log_path": f"(none found) {comp}", "kind": comp, "status": "not_found",
                            "lines": 0, "looked_for": pats[:12],
                            "hint": f"No {comp} log found. Looked for: {', '.join(pats[:6])}. Set APM_{comp.upper()}"
                                    f"{'_ERROR' if comp == 'web' else ''}_LOGS=/path/to/log on the agent."})
        return out


def evidence_row(request_id: Optional[str], component: str, ln: Dict[str, Any]) -> Dict[str, Any]:
    extra = {k: ln[k] for k in ("client_ip", "path", "host", "duration_ms", "lock_ms", "rows_examined", "rows_sent",
                                "lock_wait", "exception", "upstream", "rt_ms", "urt_ms", "upstream_status", "status",
                                "app_ms", "thread", "subsystem", "method")
             if ln.get(k) is not None}
    return {"request_id": request_id, "component": component, "source": ln.get("source"),
            "ts": datetime.fromtimestamp(ln.get("ts") or time.time(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "line": (ln.get("line") or "")[:MAX_LINE], "rule_id": ln.get("rule_id"), "severity": ln.get("severity"),
            "extra": extra}
