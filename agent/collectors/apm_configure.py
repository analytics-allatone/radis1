"""
collectors/apm_configure.py — `apm_configure` agent command: one-click APM setup
with backup, syntax test, optional reload and rollback (v9.1).

    args = {component: nginx | apache | tomcat | wildfly | jboss | weblogic | postgresql | mysql | mariadb |
                       mongodb | oracle | wls_domain | iis   (httpd / apache2 / ohs / ihs mean apache;
                       iis, v9.9.0: Microsoft IIS through appcmd.exe - see apm_iis.py;
                       wls_domain, v9.6.8: every server of a WebLogic domain + its Oracle HTTP Server, through
                       the Administration Server with the WebLogic sign-in - see apm_weblogic.py),
            action: preview | apply | rollback,
            file: optional explicit MAIN configuration file,
            service_name: the DB credential to use (databases),
            reload: bool (apply: reload / activate at once when the admin ticked it),
            backup_path: (rollback) the .guardlynx-<ts>.bak to restore,
            backups: (rollback, v9.5.2) [{file, backup_path}] when the change touched several files,
            modules: (rollback, v9.5.2) Apache modules the apply switched on with a2enmod}

v9.5.2: the web and app servers are found on Linux, Windows and Unix through the running process,
the server's own -V output and the usual places (apm_configure_web.py); a change may span the
main file and the files it includes (nginx sites, Apache virtual hosts), every changed file is
backed up and all of them are restored together; Tomcat (server.xml) and WildFly / JBoss
(standalone.xml / domain.xml) are configurable; an answer that found no file lists `candidates`.

preview  finds the file, computes the new content and returns the unified diff —
         nothing is written.
apply    backup <file>.guardlynx-<YYYYmmdd-HHMMSS>.bak, write, run the syntax test
         (nginx -t / apachectl -t / postgres -C / mysqld --validate-config / YAML
         parse); a failed test restores the backup at once (status failed_restored);
         then, only with reload=true, reloads (nginx / Apache) or activates through
         the database connection (pg_reload_conf, SET GLOBAL / setup_consumers,
         setProfilingLevel). Changes that need a restart say so (restart_required).
rollback copies the backup back over the file (keeping the current file as
         <file>.guardlynx-<ts>.rollback.bak), tests, optionally reloads.

The planners (plan_nginx, plan_apache, plan_postgresql, plan_mysql, plan_mongodb,
plan_weblogic) are pure text → text functions, unit-tested on real temp files;
the nginx result is also checked with a real `nginx -t` in the test suite.
Oracle has nothing to change: preview / apply verify the V$ grants the inspector
needs and report the exact GRANT when one is missing.
"""
from __future__ import annotations

import difflib
import glob
import os
import re
import shutil
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple

from collectors import apm_configure_web as WEB

COMPONENTS = ("nginx", "apache", "tomcat", "wildfly", "jboss", "weblogic", "postgresql", "mysql", "mariadb", "mongodb",
              "oracle", "wls_domain", "iis")
BACKUP_RE = re.compile(r"\.guardlynx-\d{8}-\d{6}(?:\.rollback)?\.bak$")

# the same snippets the console's setup guide shows (src/apm/setup.py) — kept in sync by the tests
NGINX_RID_MAP = ("map $http_x_request_id $guardlynx_rid {\n"
                 "    default $http_x_request_id;   # id set by the RADIS WAF gateway / a proxy in front\n"
                 "    \"\"      $request_id;          # otherwise nginx's own request id\n"
                 "}")
NGINX_LOG_FORMAT = ("log_format guardlynx '$remote_addr - $remote_user [$time_local] \"$request\" '\n"
                    "                     '$status $body_bytes_sent \"$http_referer\" \"$http_user_agent\" '\n"
                    "                     '$request_time $upstream_response_time $upstream_connect_time '\n"
                    "                     '$upstream_header_time $upstream_addr $guardlynx_rid';")
NGINX_PROXY_HEADER = "proxy_set_header X-Request-ID $guardlynx_rid;"
APACHE_LOG_FORMAT = ('LogFormat "%h %l %u %t \\"%r\\" %>s %b \\"%{Referer}i\\" \\"%{User-Agent}i\\" %D %{X-Request-ID}i" '
                     'guardlynx')
APACHE_RID = 'RequestHeader setifempty X-Request-ID "%{UNIQUE_ID}e"'
PG_SETTINGS = [("shared_preload_libraries", "'pg_stat_statements'", "restart"),
               ("pg_stat_statements.track", "top", "reload"),
               ("track_io_timing", "on", "reload"),
               ("log_min_duration_statement", "1000", "reload"),
               ("log_lock_waits", "on", "reload")]
MYSQL_SETTINGS = [("performance_schema", "ON", "restart"),
                  ("performance-schema-consumer-events-statements-current", "ON", "restart"),
                  ("performance-schema-consumer-events-statements-history", "ON", "restart"),
                  ("performance-schema-consumer-statements-digest", "ON", "restart"),
                  ("performance-schema-consumer-events-waits-current", "ON", "restart"),
                  ("slow_query_log", "ON", "reload"), ("long_query_time", "1", "reload")]
MYSQL_CONSUMERS = ("events_statements_current", "events_statements_history", "statements_digest", "events_waits_current")
WLS_ELF_FIELDS = "date time time-taken bytes c-ip cs-method cs-uri sc-status cs(X-Request-ID)"
MARK = "# added by RADIS APM setup"


def _ts() -> str:
    return time.strftime("%Y%m%d-%H%M%S")


def unified_diff(old: str, new: str, path: str) -> str:
    return "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True), fromfile=path,
                                        tofile=path + " (new)", n=3))


def backup(path: str) -> str:
    """<file>.guardlynx-<ts>.bak next to the file (same owner / mode: copy2 + chown when root)."""
    bak = f"{path}.guardlynx-{_ts()}.bak"
    shutil.copy2(path, bak)
    try:
        st = os.stat(path)
        os.chown(bak, st.st_uid, st.st_gid)
    except Exception:                                            # noqa: BLE001
        pass
    return bak


def write_like(path: str, content: str):
    """Replace the file's content, keeping its mode and owner (write to a temp file, then rename)."""
    tmp = f"{path}.guardlynx-tmp"
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        f.write(content)
    try:
        st = os.stat(path)
        os.chmod(tmp, st.st_mode & 0o7777)
        os.chown(tmp, st.st_uid, st.st_gid)
    except Exception:                                            # noqa: BLE001
        pass
    os.replace(tmp, path)


def _run(args: List[str], timeout: float = 20.0) -> Tuple[bool, str]:
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.returncode == 0, ((p.stdout or "") + (p.stderr or "")).strip()[-2000:]
    except FileNotFoundError:
        return False, f"{args[0]}: not found on PATH"
    except subprocess.TimeoutExpired:
        return False, f"{args[0]}: timed out"
    except OSError as e:
        return False, str(e)


def _which(*names: str, extra: Tuple[str, ...] = ()) -> Optional[str]:
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    for pat in extra:
        for p in sorted(glob.glob(pat), reverse=True):
            if os.access(p, os.X_OK):
                return p
    return None


# ── nginx ───────────────────────────────────────────────────────────────────────
_HTTP_OPEN = re.compile(r"^([ \t]*)http\s*\{", re.M)   # 9.5: [ \t] - \s* took the blank line above as indent
_ACCESS_LOG = re.compile(r"(^[ \t]*|(?<=[;{}])[ \t]*)access_log[ \t]+([^\s;]+)([^;\n]*);", re.M)   # 9.5.2: `access_log off;` on one line


def _nginx_access_line(line_match: re.Match) -> str:
    indent, path, rest = line_match.group(1), line_match.group(2), line_match.group(3)
    if path == "off":
        return line_match.group(0)
    opts = [x for x in rest.split() if "=" in x or x in ("if",)]
    return f"{indent}access_log {path} guardlynx" + ("".join(" " + o for o in opts)) + ";"


def nginx_switch(text: str, skip_formats=()) -> Tuple[str, int]:
    """Every http access_log that names another format (or none) -> guardlynx. Comments, `access_log off`,
    logs inside stream { } and logs that use a stream format (skip_formats) are left alone (v9.5.2)."""
    masked = WEB.mask_comments(text)
    stream = WEB.block_ranges(masked, "stream")
    out, pos, n = [], 0, 0
    for mm in _ACCESS_LOG.finditer(masked):
        rest = mm.group(3).split()
        if mm.group(2) == "off" or (rest and (rest[0] == "guardlynx" or rest[0] in skip_formats)) \
                or WEB.inside(mm.start(2), stream):
            continue
        out.append(text[pos:mm.start()] + _nginx_access_line(mm))
        pos = mm.end()
        n += 1
    out.append(text[pos:])
    return "".join(out), n


def plan_nginx(text: str) -> Tuple[str, List[str]]:
    """nginx.conf text → (new text, notes). Adds the map + log_format at the top of http { },
    and points every access_log that names a format (or none) at `guardlynx`."""
    notes = []
    new = text
    if not re.search(r"log_format\s+guardlynx\b", WEB.mask_comments(new)):
        m = _HTTP_OPEN.search(WEB.mask_comments(new))
        if not m:
            raise ValueError("no http { } block in this file — pass the main nginx.conf (nginx -T shows it)")
        ind = m.group(1) + "    "
        nl = "\r\n" if "\r\n" in new else "\n"
        block = nl.join(ind + ln if ln else ln for ln in (MARK + "\n" + NGINX_RID_MAP + "\n" + NGINX_LOG_FORMAT).splitlines())
        new = new[:m.end()] + nl + block + nl + new[m.end():]
        notes.append("map $guardlynx_rid + log_format guardlynx inserted at the top of http { }")
    else:
        notes.append("log_format guardlynx already defined — kept")
    new, n = nginx_switch(new)
    notes.append(f"{n} access_log directive(s) switched to the guardlynx format" if n else "every access_log already uses guardlynx")
    if "proxy_pass" in new and NGINX_PROXY_HEADER not in new:
        notes.append("location { proxy_pass } blocks found: add  " + NGINX_PROXY_HEADER
                     + "  next to each proxy_pass yourself so the app server sees the same id (not changed automatically — "
                       "it may duplicate a header you already set)")
    return new, notes


# ── Apache httpd ────────────────────────────────────────────────────────────────
_CUSTOMLOG = re.compile(r'^([ \t]*)CustomLog[ \t]+("[^"\r\n]+"|\S+)[ \t]+(\S+)([^\r\n]*)$', re.M | re.I)


def apache_switch(text: str) -> Tuple[str, int]:
    """CustomLog lines with a named format -> guardlynx. Inline format strings are left alone, and so is a log
    piped to a program - except a log rotator (rotatelogs, Oracle's odl_rotatelogs: v9.6.8), whose file the
    agent follows."""
    n = 0

    def repl(m):
        nonlocal n
        fmt = m.group(3)
        if fmt == "guardlynx" or fmt.startswith('"'):
            return m.group(0)
        if "|" in m.group(2) and not re.search(r"(?:odl_)?rotatelogs2?(?:\.exe)?[\s\"]", m.group(2) + " ", re.I):
            return m.group(0)
        n += 1
        return f"{m.group(1)}CustomLog {m.group(2)} guardlynx{m.group(4)}"
    return _CUSTOMLOG.sub(repl, text), n


def plan_apache(text: str) -> Tuple[str, List[str]]:
    """One Apache configuration file → (new text, notes): LogFormat guardlynx + the request-id header (inside
    <IfModule>, so a missing mod_headers / mod_unique_id cannot break the syntax test) and every CustomLog
    with a named format switched. The agent command uses the same pieces across the included files."""
    notes = []
    new = text
    if re.search(r"^[ \t]*LogFormat[ \t].*[ \t]guardlynx[ \t]*$", new, re.I | re.M):
        notes.append("LogFormat guardlynx already defined — kept")
    else:
        new, where = WEB.apache_insert(new, WEB.apache_block(None, APACHE_LOG_FORMAT, APACHE_RID, None))
        notes.append(f"LogFormat guardlynx + RequestHeader X-Request-ID inserted {where}")
    new, n = apache_switch(new)
    notes.append(f"{n} CustomLog directive(s) switched to guardlynx" if n else "no CustomLog with a named format to switch in this file")
    return new, notes


# ── PostgreSQL / MySQL / MongoDB configuration files ───────────────────────────
def _set_ini(text: str, key: str, value: str, section: Optional[str] = None, sep: str = " = ") -> Tuple[str, bool]:
    """Set key = value (uncommenting a commented line when found), else append (into `section`)."""
    # 9.5: [ \t] instead of \s - \s* crossed line ends and removed the blank line next to the setting
    pat = re.compile(rf"^([ \t]*#?[ \t]*){re.escape(key)}[ \t]*=[ \t]*(.*?)[ \t]*$", re.M)
    hits = list(pat.finditer(text))
    if key == "shared_preload_libraries":
        for m in hits:
            if not m.group(1).strip().startswith("#"):
                cur = m.group(2).strip().strip("'\"")
                libs = [x.strip() for x in cur.split(",") if x.strip()]
                if "pg_stat_statements" in libs:
                    return text, False
                libs.append("pg_stat_statements")
                line = f"shared_preload_libraries = '{','.join(libs)}'"
                return text[:m.start()] + line + text[m.end():], True
    for m in hits:
        if not m.group(1).strip().startswith("#"):
            cur = m.group(2).split("#")[0].strip()
            if cur.strip("'\"").lower() == value.strip("'\"").lower():
                return text, False
            return text[:m.start()] + f"{key}{sep}{value}" + text[m.end():], True
    if hits:                                                   # only commented occurrences: uncomment the last
        m = hits[-1]
        return text[:m.start()] + f"{key}{sep}{value}" + text[m.end():], True
    if section:
        sm = re.search(rf"^[ \t]*\[{re.escape(section)}\][ \t]*$", text, re.M)
        if sm:
            eol = sm.end()
            return text[:eol] + f"\n{key}{sep}{value}" + text[eol:], True
        return text.rstrip("\n") + f"\n\n[{section}]\n{MARK}\n{key}{sep}{value}\n", True
    marker = "" if MARK in text else f"\n{MARK}\n"
    return text.rstrip("\n") + "\n" + marker + f"{key}{sep}{value}\n", True


def plan_postgresql(text: str) -> Tuple[str, List[str]]:
    notes, new, restart = [], text, False
    for key, val, mode in PG_SETTINGS:
        new, changed = _set_ini(new, key, val)
        if changed:
            notes.append(f"{key} = {val}")
            restart = restart or mode == "restart"
    if not notes:
        notes.append("postgresql.conf already holds every setting")
    if restart:
        notes.append("shared_preload_libraries changes need a PostgreSQL RESTART (reload is not enough); "
                     "the extension is created on apply when the credential allows it")
    return new, notes


def plan_mysql(text: str) -> Tuple[str, List[str]]:
    notes, new = [], text
    for key, val, mode in MYSQL_SETTINGS:
        new, changed = _set_ini(new, key, val, section="mysqld")
        if changed:
            notes.append(f"[mysqld] {key} = {val}")
    if not notes:
        notes.append("my.cnf already holds every setting")
    elif any("performance" in n for n in notes):
        notes.append("performance_schema and its consumer start-up options take effect on the next RESTART; the consumers "
                     "are also switched on at once through performance_schema.setup_consumers when reload is ticked")
    return new, notes


def plan_mongodb(text: str) -> Tuple[str, List[str]]:
    notes = []
    if re.search(r"^\s*operationProfiling\s*:", text, re.M):
        m = re.search(r"^(\s*)operationProfiling\s*:\s*\n((?:\1[ \t]+.*\n?)*)", text, re.M)
        block = m.group(2) if m else ""
        if re.search(r"mode\s*:\s*(slowOp|all)", block) and "slowOpThresholdMs" in block:
            notes.append("operationProfiling already set — kept")
            return text, notes
        new = text[:m.start()] + f"{m.group(1)}operationProfiling:\n{m.group(1)}  mode: slowOp\n{m.group(1)}  slowOpThresholdMs: 100\n" + text[m.end():]
        notes.append("operationProfiling block replaced: mode slowOp, slowOpThresholdMs 100")
        return new, notes
    new = text.rstrip("\n") + f"\n\n{MARK}\noperationProfiling:\n  mode: slowOp\n  slowOpThresholdMs: 100\n"
    notes.append("operationProfiling added (mode slowOp, slowOpThresholdMs 100) — applies on restart; also set at once "
                 "with db.setProfilingLevel when reload is ticked")
    return new, notes


def mongo_check(text: str) -> Tuple[bool, str]:
    try:
        import yaml                                             # type: ignore
        yaml.safe_load(text)
        return True, "YAML parsed"
    except ImportError:
        bad = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#") and ":" not in ln and not ln.lstrip().startswith("-")]
        return (not bad), ("basic check (PyYAML not installed)" if not bad else f"lines without a key: {bad[:3]}")
    except Exception as e:                                       # noqa: BLE001
        return False, f"YAML error: {e}"


# ── WebLogic: extended access log through config.xml ────────────────────────────
def plan_weblogic(text: str, server_name: Optional[str] = None) -> Tuple[str, List[str]]:
    """config.xml → every <server> gets <web-server><web-server-log> with log-file-format extended and the
    RADIS ELF fields. Must be applied with the Admin Server STOPPED (it rewrites config.xml on start)
    or through the WLST script the setup guide shows."""
    notes = []
    new = text
    srv_re = re.compile(r"(<server>\s*<name>([^<]+)</name>)(.*?)(</server>)", re.S)
    n = 0

    def repl(m):
        nonlocal n
        name = m.group(2).strip()
        if server_name and name != server_name:
            return m.group(0)
        body = m.group(3)
        if "<log-file-format>extended</log-file-format>" in body and "time-taken" in body:
            return m.group(0)
        n += 1
        inner = (f"<web-server-log>\n        <log-file-format>extended</log-file-format>\n"
                 f"        <elf-fields>{WLS_ELF_FIELDS}</elf-fields>\n        <logging-enabled>true</logging-enabled>\n"
                 f"      </web-server-log>")
        if "<web-server-log>" in body:
            body2 = re.sub(r"<web-server-log>.*?</web-server-log>", inner, body, count=1, flags=re.S)
        elif "<web-server>" in body:
            body2 = body.replace("<web-server>", "<web-server>\n      " + inner, 1)
        else:
            body2 = body.rstrip() + "\n    <web-server>\n      " + inner + "\n    </web-server>\n  "
        return m.group(1) + body2 + m.group(4)
    new = srv_re.sub(repl, new)
    notes.append(f"{n} server(s) switched to log-file-format extended with fields: {WLS_ELF_FIELDS}" if n
                 else "every server already logs the extended format with time-taken")
    notes.append("RESTART required: WebLogic reads config.xml at start; apply with the Admin Server stopped (a running "
                 "Admin Server overwrites config.xml) — or run the WLST script from the setup guide instead")
    return new, notes


def weblogic_config_path() -> Optional[str]:
    try:
        from collectors.appprobe.detect import detect_appservers
        for a in detect_appservers():
            d = a.get("domain_home")
            if d and os.path.exists(os.path.join(d, "config", "config.xml")):
                return os.path.join(d, "config", "config.xml")
    except Exception:                                            # noqa: BLE001
        pass
    try:
        from collectors.apm_evidence import wls_domain_logs
        for d in wls_domain_logs().get("domains") or []:
            p = os.path.join(d, "config", "config.xml")
            if os.path.exists(p):
                return p
    except Exception:                                            # noqa: BLE001
        pass
    return None


def xml_check(text: str) -> Tuple[bool, str]:
    try:
        import xml.etree.ElementTree as ET
        ET.fromstring(text.encode("utf-8"))
        return True, "the XML is well-formed"
    except Exception as e:                                       # noqa: BLE001
        return False, f"XML error: {e}"


# ── database-side activation (uses the inspector's credential) ──────────────────
def _svc(args: dict, engine_hint: str):
    from collectors.apm_db import find_service
    return find_service(str(args.get("service_name") or ""), engine_hint)


def pg_config_file(params: dict) -> Optional[str]:
    try:
        from collectors.apm_db import pg_connect
        conn = pg_connect(params)
        try:
            cur = conn.cursor()
            cur.execute("SHOW config_file")
            return cur.fetchone()[0]
        finally:
            conn.close()
    except Exception:                                            # noqa: BLE001
        return None


def pg_activate(params: dict) -> Dict[str, Any]:
    from collectors.apm_db import pg_connect
    out: Dict[str, Any] = {}
    conn = pg_connect(params)
    try:
        cur = conn.cursor()
        try:
            cur.execute("CREATE EXTENSION IF NOT EXISTS pg_stat_statements")
            out["extension"] = "created / present"
        except Exception as e:                                   # noqa: BLE001
            msg = str(e)
            out["extension"] = f"not created: {msg[:200]}"
            if "shared_preload_libraries" in msg:
                out["extension_hint"] = "restart PostgreSQL first (shared_preload_libraries), then apply again"
            else:
                out["extension_hint"] = (f"run as a superuser in database {params.get('dbname') or 'postgres'}: "
                                         f"CREATE EXTENSION pg_stat_statements; GRANT pg_monitor TO {params.get('user')};")
        try:
            cur.execute("SELECT pg_reload_conf()")
            out["reload"] = "pg_reload_conf() sent"
        except Exception as e:                                   # noqa: BLE001
            out["reload"] = f"not reloaded: {str(e)[:200]} (GRANT EXECUTE ON FUNCTION pg_reload_conf() TO {params.get('user')}, or reload as postgres)"
        try:
            cur.execute("SHOW shared_preload_libraries")
            out["loaded"] = "pg_stat_statements" in (cur.fetchone()[0] or "")
        except Exception:                                        # noqa: BLE001
            pass
    finally:
        conn.close()
    out["restart_required"] = not out.get("loaded", False)
    return out


def my_activate(params: dict) -> Dict[str, Any]:
    from collectors.apm_db import my_connect
    out: Dict[str, Any] = {}
    conn = my_connect(params)
    try:
        with conn.cursor() as c:
            c.execute("SELECT @@performance_schema")
            ps = int((c.fetchone() or [0])[0] or 0)
            out["performance_schema"] = bool(ps)
            if ps:
                try:
                    c.execute("UPDATE performance_schema.setup_consumers SET ENABLED = 'YES' WHERE NAME IN %s", (MYSQL_CONSUMERS,))
                    out["consumers"] = "enabled now"
                except Exception as e:                           # noqa: BLE001
                    out["consumers"] = f"not enabled: {str(e)[:200]} (GRANT UPDATE ON performance_schema.setup_consumers TO '{params.get('user')}'@'%')"
            for stmt in ("SET GLOBAL slow_query_log = ON", "SET GLOBAL long_query_time = 1"):
                try:
                    c.execute(stmt)
                    out[stmt.split()[2]] = "set now"
                except Exception as e:                           # noqa: BLE001
                    out[stmt.split()[2]] = f"not set: {str(e)[:120]} (needs SYSTEM_VARIABLES_ADMIN / SUPER)"
        conn.commit()
    finally:
        conn.close()
    out["restart_required"] = not out.get("performance_schema", False)
    return out


def mongo_activate(params: dict) -> Dict[str, Any]:
    from collectors.apm_db import mongo_client
    cli = mongo_client(params)
    out: Dict[str, Any] = {"profiling": {}}
    try:
        names = [d for d in cli.list_database_names() if d not in ("admin", "local", "config")][:20]
        if params.get("dbname") and params["dbname"] in names:
            names = [params["dbname"]]
        for d in names:
            try:
                cli[d].command({"profile": 1, "slowms": 100})
                out["profiling"][d] = "level 1 (slowOp 100 ms)"
            except Exception as e:                               # noqa: BLE001
                out["profiling"][d] = f"not set: {str(e)[:150]} (needs dbAdmin on {d})"
    finally:
        cli.close()
    out["restart_required"] = False
    return out


def oracle_verify(params: dict) -> Dict[str, Any]:
    from collectors.apm_db import ora_connect
    checks = {"V$SQLSTATS": "SELECT COUNT(*) FROM v$sqlstats WHERE ROWNUM <= 1",
              "V$SESSION": "SELECT COUNT(*) FROM v$session WHERE ROWNUM <= 1",
              "V$SQL": "SELECT COUNT(*) FROM v$sql WHERE ROWNUM <= 1",
              "V$SQL_PLAN": "SELECT COUNT(*) FROM v$sql_plan WHERE ROWNUM <= 1",
              "V$DATAGUARD_STATS": "SELECT COUNT(*) FROM v$dataguard_stats",
              "V$ARCHIVE_DEST_STATUS": "SELECT COUNT(*) FROM v$archive_dest_status WHERE ROWNUM <= 1",
              "V$MANAGED_STANDBY": "SELECT COUNT(*) FROM v$managed_standby WHERE ROWNUM <= 1",
              "ALTER SYSTEM (kill session)": "SELECT COUNT(*) FROM session_privs WHERE privilege = 'ALTER SYSTEM'"}
    out, missing = {}, []
    conn = ora_connect(params)
    try:
        cur = conn.cursor()
        for name, sql in checks.items():
            try:
                cur.execute(sql)
                n = cur.fetchone()[0]
                ok = True if not name.startswith("ALTER") else bool(n)
                out[name] = "ok" if ok else "missing"
                if not ok:
                    missing.append(f"GRANT ALTER SYSTEM TO {params.get('user')};")
            except Exception as e:                               # noqa: BLE001
                out[name] = f"denied: {str(e)[:80]}"
                missing.append(f"GRANT SELECT ON SYS.{name.replace('$', '_$')} TO {params.get('user')};")
    finally:
        conn.close()
    return {"checks": out, "grants_missing": sorted(set(missing)),
            "note": "Oracle needs no configuration change: V$SQLSTATS / V$SESSION are always on. Run the missing GRANTs as SYS "
                    "(in the PDB the agent connects to)." if missing else
                    "Oracle needs no configuration change and the monitoring user has every grant the APM collector uses."}


# ── planning per component ──────────────────────────────────────────────────────
PLANNERS = {"nginx": plan_nginx, "apache": plan_apache, "postgresql": plan_postgresql, "mysql": plan_mysql,
            "mariadb": plan_mysql, "mongodb": plan_mongodb, "weblogic": plan_weblogic,
            "tomcat": WEB.plan_tomcat, "wildfly": WEB.plan_jboss, "jboss": WEB.plan_jboss}
TESTS = {"mongodb": mongo_check, "weblogic": xml_check, "tomcat": xml_check, "wildfly": xml_check, "jboss": xml_check}


def pg_test(path: str) -> Tuple[bool, str]:
    exe = _which("postgres", extra=("/usr/lib/postgresql/*/bin/postgres", "/usr/pgsql-*/bin/postgres",
                                    "/usr/local/pgsql/bin/postgres", "C:/Program Files/PostgreSQL/*/bin/postgres.exe"))
    if not exe:
        return True, "postgres binary not on PATH — file parsed by the agent only"
    args = [exe, "-C", "shared_preload_libraries", f"--config-file={path}"]
    d = os.path.dirname(os.path.abspath(path))
    if os.path.exists(os.path.join(d, "PG_VERSION")):
        args += ["-D", d]
    ok, out = _run(args)
    if not ok and ("contains errors" in out or "syntax error" in out or "invalid value" in out):
        return False, out
    return True, out or "postgres -C parsed the file"


def my_test(path: str) -> Tuple[bool, str]:
    exe = _which("mysqld", "mariadbd", extra=("/usr/sbin/mysqld", "/usr/sbin/mariadbd", "/usr/libexec/mysqld",
                                              "C:/Program Files/MySQL/MySQL Server*/bin/mysqld.exe",
                                              "C:/Program Files/MariaDB*/bin/mysqld.exe"))
    if not exe:
        return True, "mysqld binary not found — file checked for [mysqld] syntax by the agent only"
    ok, out = _run([exe, f"--defaults-file={path}", "--validate-config"])
    if not ok and "unknown option" in out.lower() and "validate-config" in out.lower():
        ok, out = _run([exe, f"--defaults-file={path}", "--help", "--verbose"])
        out = out[-400:]
    return ok, out or "mysqld --validate-config ok"


def find_file(component: str, args: dict) -> Tuple[Optional[str], Optional[dict]]:
    """(configuration file, DB params) for a database or WebLogic; explicit `file` wins."""
    explicit = args.get("file")
    params = None
    if component in ("postgresql", "mysql", "mariadb", "mongodb", "oracle"):
        svc = _svc(args, component)
        if svc:
            params = svc[2]
    if explicit:
        return str(explicit), params
    if component == "weblogic":
        return weblogic_config_path(), None
    if component == "postgresql":
        p = pg_config_file(params) if params else None
        if p and os.path.exists(p):
            return p, params
        for pat in ("/etc/postgresql/*/main/postgresql.conf", "/var/lib/pgsql/*/data/postgresql.conf",
                    "/var/lib/pgsql/data/postgresql.conf", "C:/Program Files/PostgreSQL/*/data/postgresql.conf"):
            c = sorted(glob.glob(pat))
            if c:
                return c[-1], params
        return p, params
    if component in ("mysql", "mariadb"):
        for c in ("/etc/my.cnf.d/mysql-server.cnf", "/etc/my.cnf.d/mariadb-server.cnf", "/etc/mysql/mysql.conf.d/mysqld.cnf",
                  "/etc/mysql/mariadb.conf.d/50-server.cnf", "/etc/my.cnf", "/etc/mysql/my.cnf"):
            if os.path.exists(c):
                return c, params
        for pat in ("C:/ProgramData/MySQL/MySQL Server*/my.ini", "C:/Program Files/MariaDB*/data/my.ini"):
            c = sorted(glob.glob(pat))
            if c:
                return c[-1], params
        return None, params
    if component == "mongodb":
        for c in ("/etc/mongod.conf", "/etc/mongodb.conf", "/usr/local/etc/mongod.conf"):
            if os.path.exists(c):
                return c, params
        c = sorted(glob.glob("C:/Program Files/MongoDB/Server/*/bin/mongod.cfg"))
        return (c[-1] if c else None), params
    return None, params


def plan_set(comp: str, args: dict) -> Dict[str, Any]:
    """What would change, for any component: {"main", "files": {path: (old, new)}, "notes", "ctx", "params",
    "modules", "candidates"} or {"error", "hint", "candidates"}."""
    if comp == "nginx":
        return WEB.plan_nginx_set(args, lambda t: PLANNERS["nginx"](t), nginx_switch)
    if comp == "apache":
        return WEB.plan_apache_set(args, apache_switch, APACHE_LOG_FORMAT, APACHE_RID)
    if comp == "tomcat":
        return WEB.plan_tomcat_set(args)
    if comp in ("wildfly", "jboss"):
        return WEB.plan_jboss_set(args)
    path, params = find_file(comp, args)
    if not path or not os.path.exists(path):
        return {"error": f"configuration file not found ({path or 'no candidate'})", "params": params, "candidates": [],
                "hint": "Type the path of the configuration file in the File box and press Check again."}
    if not os.access(path, os.R_OK):
        return {"error": f"{path} is not readable by the agent", "main": path, "params": params,
                "hint": "Run the agent as root/SYSTEM or give it read/write access to the file."}
    path = os.path.realpath(path)
    old = WEB.read(path)
    if old is None:
        return {"error": f"{path} cannot be read by the agent (or is larger than 4 MB)", "main": path, "params": params}
    if comp == "weblogic":
        new, notes = plan_weblogic(old, args.get("server_name"))
    else:
        new, notes = PLANNERS[comp](old)
    return {"main": path, "files": {path: (old, new)} if new != old else {}, "notes": notes, "ctx": {}, "params": params,
            "candidates": []}


def _test(component: str, path: str, text: str, ctx: Optional[dict] = None) -> Tuple[bool, str]:
    if component == "nginx":
        return WEB.nginx_test(ctx if ctx is not None else WEB.nginx_locate(path))
    if component == "apache":
        return WEB.apache_test(ctx if ctx is not None else WEB.apache_locate(path))
    if component == "postgresql":
        return pg_test(path)
    if component in ("mysql", "mariadb"):
        return my_test(path)
    fn = TESTS.get(component)
    return fn(text) if fn else (True, "no syntax test for this component")


def _reload(component: str, params: Optional[dict], ctx: Optional[dict] = None, path: Optional[str] = None) -> Dict[str, Any]:
    if component == "nginx":
        ok, out = WEB.nginx_reload(ctx if ctx is not None else WEB.nginx_locate(path))
        return {"reloaded": ok, "output": out, "restart_required": False}
    if component == "apache":
        ok, out = WEB.apache_reload(ctx if ctx is not None else WEB.apache_locate(path))
        return {"reloaded": ok, "output": out, "restart_required": False}
    if component == "weblogic":
        return {"reloaded": False, "output": "WebLogic reads config.xml at start — restart the server(s)", "restart_required": True}
    if component == "tomcat":
        return {"reloaded": False, "output": "Tomcat reads server.xml at start - restart Tomcat", "restart_required": True}
    if component in ("wildfly", "jboss"):
        return {"reloaded": False, "output": "the server reads this file at start - restart it (or :reload in jboss-cli)",
                "restart_required": True}
    if not params:
        return {"reloaded": False, "output": "no database credential on this agent for the service — settings apply on restart",
                "restart_required": True}
    try:
        if component == "postgresql":
            r = pg_activate(params)
        elif component in ("mysql", "mariadb"):
            r = my_activate(params)
        elif component == "mongodb":
            r = mongo_activate(params)
        else:
            return {"reloaded": False, "output": "nothing to reload", "restart_required": False}
        return {"reloaded": True, "output": r, "restart_required": bool(r.get("restart_required"))}
    except Exception as e:                                       # noqa: BLE001
        return {"reloaded": False, "output": str(e)[:300], "restart_required": True}


def _bak_name(path: str, main: str, ctx: Optional[dict], suffix: str = ".bak") -> str:
    d = WEB.backup_dir(path, main, (ctx or {}).get("patterns") or [])
    if d != os.path.dirname(path):
        os.makedirs(d, exist_ok=True)
        import hashlib
        tag = hashlib.sha1(path.encode("utf-8", "replace")).hexdigest()[:8]
        return os.path.join(d, f"{os.path.basename(path)}.{tag}.guardlynx-{_ts()}{suffix}")
    return f"{path}.guardlynx-{_ts()}{suffix}"


def _copy_keep(src: str, dst: str):
    shutil.copy2(src, dst)
    try:
        st = os.stat(src)
        os.chown(dst, st.st_uid, st.st_gid)
    except Exception:                                            # noqa: BLE001
        pass


def _detected(ctx: Optional[dict]) -> Dict[str, Any]:
    c = ctx or {}
    return {k: c.get(k) for k in ("exe", "ctl", "version", "running", "root", "prefix") if c.get(k) is not None}


def apm_configure(args: dict) -> Dict[str, Any]:
    args = dict(args or {})
    comp = str(args.get("component") or "").lower()
    comp = WEB.ALIASES.get(comp, comp)
    action = str(args.get("action") or "preview").lower()
    if comp not in COMPONENTS:
        return {"success": False, "error": f"unknown component {comp!r} (one of {', '.join(COMPONENTS)})"}
    if action not in ("preview", "apply", "rollback"):
        return {"success": False, "error": "action must be preview, apply or rollback"}
    if args.get("file"):
        args["file"] = os.path.expandvars(os.path.expanduser(str(args["file"]).strip().strip('"')))
    if comp == "wls_domain":                                     # v9.6.8: the whole WebLogic domain, with the WebLogic sign-in
        from collectors.apm_weblogic import wls_domain
        return wls_domain(args)
    if comp == "iis":                                            # v9.9.0: Microsoft IIS, through appcmd.exe
        from collectors.apm_iis import iis_configure
        return iis_configure(args)
    try:
        if comp == "oracle":
            svc = _svc(args, "oracle")
            if not svc:
                return {"success": False, "component": comp, "error": f"service {args.get('service_name')!r} is not configured on this agent",
                        "hint": "Attach the Oracle credential on the Agents page."}
            v = oracle_verify(svc[2])
            return {"success": True, "component": comp, "action": action, "file": None, "diff": "", "notes": [v["note"]],
                    "checks": v["checks"], "grants_missing": v["grants_missing"], "applied": False,
                    "restart_required": False, "reloaded": False, "no_change": True}
        if action == "rollback":
            return rollback(comp, args)
        if args.get("file") and not os.path.isfile(args["file"]):
            cands = []
            try:
                cands = (plan_set(comp, {**args, "file": None}).get("candidates") or []) if comp in WEB.WEB_COMPONENTS else []
            except Exception:                                    # noqa: BLE001
                pass
            return {"success": False, "component": comp, "file": args["file"], "candidates": cands,
                    "error": f"configuration file not found ({args['file']})",
                    "hint": "Check the path on the agent's machine (it is read there, not on the RADIS server)."}
        plan = plan_set(comp, args)
        ctx, params = plan.get("ctx") or {}, plan.get("params")
        if plan.get("error"):
            return {"success": False, "component": comp, "file": plan.get("main"), "error": plan["error"],
                    "hint": plan.get("hint"), "candidates": plan.get("candidates") or [], "detected": _detected(ctx)}
        path, files, notes = plan["main"], plan["files"], list(plan.get("notes") or [])
        mods = list(plan.get("modules") or [])
        order = sorted(files, key=lambda p: (p != path, p))
        diff = "".join(unified_diff(files[p][0], files[p][1], p) for p in order)
        no_change = not files and not mods
        res: Dict[str, Any] = {"success": True, "component": comp, "action": action, "file": path, "main": path, "diff": diff,
                               "notes": notes, "applied": False, "no_change": no_change, "backup_path": None,
                               "files": [{"file": p, "backup_path": None} for p in order], "modules": mods,
                               "candidates": plan.get("candidates") or [], "detected": _detected(ctx),
                               "tested": None, "reloaded": False,
                               "restart_required": any("RESTART" in n or "restart" in n.lower() for n in notes)}
        if action == "preview" or no_change:
            if no_change:
                res["notes"] = notes + ["nothing to change"]
            return res
        locked = [p for p in order if not os.access(p, os.W_OK) or not os.access(os.path.dirname(p), os.W_OK)]
        if locked:
            res.update(success=False, error=f"{locked[0]} is not writable by the agent",
                       hint="Run the agent as root/SYSTEM or give it write access to the file and its directory.")
            return res
        if comp in ("nginx", "apache"):                          # v9.5.2: a configuration that is broken already is not ours to fix
            ok0, out0 = _test(comp, path, "", ctx)
            if not ok0:
                res.update(success=False, status="failed", tested={"ok": False, "output": out0},
                           error=f"the server's own configuration test fails before any change, nothing was written: {out0[-500:]}",
                           hint="Fix that error first (or stop here): RADIS only changes a configuration that passes its test.")
                return res
        baks: Dict[str, str] = {}
        for p in order:
            baks[p] = _bak_name(p, path, ctx)
            _copy_keep(p, baks[p])
        res["files"] = [{"file": p, "backup_path": baks[p]} for p in order]
        res["backup_path"] = baks.get(path) or (baks[order[0]] if order else None)
        if res["backup_path"] and path not in baks:
            res["file"] = order[0]                               # the main file is unchanged: Rollback restores the first changed file
        enabled = False

        def restore():
            for p in order:
                shutil.copy2(baks[p], p)
                try:
                    os.remove(baks[p])                           # nothing was changed: no stale backup left behind
                except OSError:
                    pass
            if enabled:
                WEB.apache_disable(mods)
        try:
            for p in order:
                write_like(p, files[p][1].replace("\n", "\r\n") if p in WEB.CRLF else files[p][1])
            if mods:
                ok, out = WEB.apache_enable(mods)
                enabled = ok
                if not ok:
                    res["notes"] = notes + [f"a2enmod {' '.join(mods)} failed: {out[-200:]} (the request id is not added "
                                            f"until the modules are enabled)"]
                    res["modules"] = mods = []
            ok, out = _test(comp, path, files[path][1] if path in files else "", ctx)
        except Exception:
            restore()
            raise
        res["tested"] = {"ok": ok, "output": out}
        if not ok:
            restore()
            res.update(success=False, applied=False, status="failed_restored", backup_path=None,
                       files=[{"file": p, "backup_path": None} for p in order],
                       error=f"syntax test failed — the backup was restored: {out[-500:]}")
            return res
        res["applied"] = True
        res["status"] = "applied"
        if args.get("reload"):
            r = _reload(comp, params, ctx, path)
            res["reloaded"] = bool(r.get("reloaded"))
            res["reload_output"] = r.get("output")
            res["restart_required"] = res["restart_required"] or bool(r.get("restart_required"))
            if r.get("restart_required"):
                res["status"] = "applied_restart_required"
            elif not res["reloaded"]:
                res["status"] = "applied_not_reloaded"
        else:
            res["status"] = "applied_not_reloaded"
        return res
    except ValueError as e:
        return {"success": False, "component": comp, "error": str(e)}
    except Exception as e:                                       # noqa: BLE001
        return {"success": False, "component": comp, "error": str(e)[:400]}


def rollback(comp: str, args: dict) -> Dict[str, Any]:
    """Restores one backup (file + backup_path) or, v9.5.2, every file of a change (backups: [{file,
    backup_path}]); the files as they are now are kept as .rollback.bak; a failed syntax test puts
    them back. Apache modules switched on by the apply (modules) are switched off again."""
    pairs: List[Tuple[str, str]] = []
    for b in args.get("backups") or []:
        if isinstance(b, dict) and b.get("file") and b.get("backup_path"):
            pairs.append((str(b["file"]), str(b["backup_path"])))
    multi = bool(pairs)
    if not multi:
        bak = str(args.get("backup_path") or "")
        path = str(args.get("file") or "")
        if not bak or not BACKUP_RE.search(bak) or not os.path.exists(bak):
            return {"success": False, "component": comp, "error": "backup_path must be an existing <file>.guardlynx-<ts>.bak"}
        if not path:
            path = BACKUP_RE.sub("", bak)
        if BACKUP_RE.sub("", bak) != path:
            return {"success": False, "component": comp, "error": "the backup does not belong to that file"}
        pairs = [(path, bak)]
    for path, bak in pairs:
        if not BACKUP_RE.search(bak) or bak.endswith(".rollback.bak") or not os.path.isfile(bak):
            return {"success": False, "component": comp, "error": f"{bak} is not an existing .guardlynx-<ts>.bak backup"}
        if os.path.basename(path) not in os.path.basename(bak):
            return {"success": False, "component": comp, "error": "the backup does not belong to that file"}
        if not os.path.exists(path):
            return {"success": False, "component": comp, "error": f"{path} does not exist"}
    main = str(args.get("file") or pairs[0][0]) if multi else pairs[0][0]
    ctx = None
    if comp == "nginx":
        ctx = WEB.nginx_locate(main if not multi else args.get("main") or None)
    elif comp == "apache":
        ctx = WEB.apache_locate(main if not multi else args.get("main") or None)
    if multi and ctx is not None:                                # the include wildcards decide where the kept copies may live
        try:
            ctx["patterns"] = (WEB.nginx_files(ctx["main"])[2] if comp == "nginx" else
                               WEB.apache_files(os.path.realpath(ctx["main"]), ctx.get("root"))[1]) if ctx.get("main") else []
        except Exception:                                        # noqa: BLE001
            ctx["patterns"] = []
    diffs, keeps, olds = [], {}, {}
    for path, bak in pairs:
        with open(path, "r", encoding="utf-8", errors="replace", newline="") as f:
            cur = f.read()
        with open(bak, "r", encoding="utf-8", errors="replace", newline="") as f:
            olds[path] = f.read()
        keeps[path] = _bak_name(path, (ctx or {}).get("main") or main, ctx, ".rollback.bak")
        _copy_keep(path, keeps[path])
        diffs.append(unified_diff(cur, olds[path], path))
    for path, _ in pairs:
        write_like(path, olds[path])
    mods = [str(m) for m in (args.get("modules") or []) if re.fullmatch(r"[a-z0-9_]+", str(m))]
    if mods and comp == "apache":
        WEB.apache_disable(mods)
    ok, out = _test(comp, pairs[0][0], olds[pairs[0][0]], ctx)
    res: Dict[str, Any] = {"success": ok, "component": comp, "action": "rollback", "file": pairs[0][0], "backup_path": pairs[0][1],
                           "kept_current_as": keeps[pairs[0][0]], "diff": "".join(diffs), "tested": {"ok": ok, "output": out},
                           "applied": ok, "reloaded": False, "status": "rolled_back" if ok else "rollback_failed_restored",
                           "files": [{"file": p, "backup_path": b, "kept_current_as": keeps[p]} for p, b in pairs],
                           "notes": [f"restored {b}" for _, b in pairs]}
    if not ok:
        for path, _ in pairs:
            shutil.copy2(keeps[path], path)
        if mods and comp == "apache":
            WEB.apache_enable(mods)
        res["error"] = f"the restored file failed the syntax test — current file kept: {out[-300:]}"
        return res
    if args.get("reload"):
        params = find_file(comp, {**args, "file": pairs[0][0]})[1] if comp not in WEB.WEB_COMPONENTS else None
        r = _reload(comp, params, ctx, pairs[0][0])
        res["reloaded"] = bool(r.get("reloaded"))
        res["reload_output"] = r.get("output")
        res["restart_required"] = bool(r.get("restart_required"))
    return res
