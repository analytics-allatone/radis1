"""APM setup guide — per detected component: what it logs now, what to add, WHERE, how to
validate / reload, and how to confirm.

Built from what the agents report (apm_sources: kind=web status with the log format, the
configuration file and block that hold the access_log, the declared fields, OS / distro and
server version; kind=db status with the monitoring user; kind=log evidence logs), the
app-server inspector (appserver_events) and the registered WAF gateways.

The builders are pure functions (unit-tested in tests/test_apm_setup.py; the nginx snippet is
also checked with a real `nginx -t`). Nothing here is sample data: a component appears only
when an agent reported it; the reference guides (`reference`) are the same builders for each
OS family with no "current" state.
"""
from __future__ import annotations

from datetime import timedelta
from typing import Any, Optional

# ── snippets shared by the builders and the tests ──────────────────────────────
NGINX_FORMAT_NAME = "guardlynx"
NGINX_RID_MAP = ("map $http_x_request_id $guardlynx_rid {\n"
                 "    default $http_x_request_id;   # id set by the RADIS WAF gateway / a proxy in front\n"
                 "    \"\"      $request_id;          # otherwise nginx's own request id\n"
                 "}")
NGINX_LOG_FORMAT = ("log_format guardlynx '$remote_addr - $remote_user [$time_local] \"$request\" '\n"
                    "                     '$status $body_bytes_sent \"$http_referer\" \"$http_user_agent\" '\n"
                    "                     '$request_time $upstream_response_time $upstream_connect_time '\n"
                    "                     '$upstream_header_time $upstream_addr $guardlynx_rid';")
NGINX_APPEND = "$request_time $upstream_response_time $upstream_connect_time $upstream_header_time $upstream_addr $guardlynx_rid"
NGINX_PROXY_HEADER = "proxy_set_header X-Request-ID $guardlynx_rid;"

APACHE_FORMAT_NAME = "guardlynx"
APACHE_LOG_FORMAT = ('LogFormat "%h %l %u %t \\"%r\\" %>s %b \\"%{Referer}i\\" \\"%{User-Agent}i\\" %D %{X-Request-ID}i" '
                     'guardlynx')
APACHE_RID = 'RequestHeader setifempty X-Request-ID "%{UNIQUE_ID}e"'

WILDFLY_PATTERN = '%h %l %u %t \\"%r\\" %s %b app_ms=%D rid=%{i,X-Request-ID}'
TOMCAT_VALVE = ('<Valve className="org.apache.catalina.valves.AccessLogValve" directory="logs"\n'
                '       prefix="apm_access" suffix=".log" renameOnRotate="true"\n'
                '       pattern="%h %l %u %t &quot;%r&quot; %s %b app_ms=%{ms}T rid=%{X-Request-ID}i" />')
WLS_ELF_FIELDS = "date time time-taken bytes c-ip cs-method cs-uri sc-status cs(X-Request-ID)"
WLS_WLST = ("# guardlynx-access-log.py — run: $ORACLE_HOME/oracle_common/common/bin/wlst.sh guardlynx-access-log.py\n"
            "connect('<admin user>', '<password>', 't3://<adminhost>:7001')\n"
            "edit(); startEdit()\n"
            "for s in cmo.getServers():\n"
            "    log = s.getWebServer().getWebServerLog()\n"
            "    log.setLogFileFormat('extended')\n"
            "    log.setELFFields('" + WLS_ELF_FIELDS + "')\n"
            "    log.setLoggingEnabled(true)\n"
            "save(); activate(block='true')\n"
            "disconnect(); exit()")
GUNICORN_FORMAT = '%(h)s %(l)s %(u)s %(t)s "%(r)s" %(s)s %(b)s app_us=%(D)s rid=%({x-request-id}i)s'
MORGAN_FORMAT = (':remote-addr - :remote-user [:date[clf]] ":method :url HTTP/:http-version" :status '
                 ':res[content-length] app_ms=:response-time rid=:req[x-request-id]')

RHEL_IDS = {"ol", "rhel", "centos", "rocky", "almalinux", "fedora", "amzn", "scientific"}
DEBIAN_IDS = {"debian", "ubuntu", "linuxmint", "raspbian"}

FAMILY_LABEL = {"rhel": "Oracle Linux / RHEL / Rocky / Alma / CentOS", "debian": "Debian / Ubuntu", "windows": "Windows"}

# what each logged field is for (shown in "what it logs now")
NGINX_FIELDS = [("rt_s", "$request_time", "total time at the web server", True),
                ("urt_s", "$upstream_response_time", "app-server time (splits web vs app)", True),
                ("uct_s", "$upstream_connect_time", "connect time to the app server", False),
                ("uht_s", "$upstream_header_time", "app time to first byte", False),
                ("upstream_addr", "$upstream_addr", "which app server answered", False),
                ("request_id", "$request_id / X-Request-ID", "joins the WAF gateway, app and evidence lines", True)]
APACHE_FIELDS = [("rt_us", "%D", "total time at the web server (µs)", True),
                 ("request_id", "%{X-Request-ID}i", "joins the WAF gateway, app and evidence lines", True)]
IIS_FIELDS = [("rt_ms", "time-taken", "total time of the request at IIS (ms)", True),
              ("request_id", "X-Request-ID (custom field)", "joins the WAF gateway and evidence lines", False)]
IIS_FLAGS = "Date,Time,ClientIP,Method,UriStem,UriQuery,HttpStatus,TimeTaken,BytesSent,UserAgent,Host"
IIS_APPCMD = "%windir%\\system32\\inetsrv\\appcmd.exe"
WEB_TITLE = {"nginx": "nginx", "apache": "Apache httpd", "iis": "Microsoft IIS"}
WEB_STATE = {"ok": "green", "partial": "amber", "waiting": "grey"}


def family(os_name: Optional[str] = None, distro: Optional[str] = None, like: Optional[str] = None) -> str:
    """OS family the paths and commands are written for: rhel | debian | windows (default rhel —
    Oracle Linux is the reference platform)."""
    o = (os_name or "").lower()
    if o.startswith("win"):
        return "windows"
    d, lk = (distro or "").lower(), (like or "").lower()
    if d in DEBIAN_IDS or "debian" in lk or "ubuntu" in lk:
        return "debian"
    return "rhel"


def step(title: str, text: str = "", code: Optional[str] = None, lang: str = "text", where: Optional[str] = None) -> dict:
    return {"title": title, "text": text, "code": code, "lang": lang, "where": where}


# ── web servers ────────────────────────────────────────────────────────────────
def nginx_paths(fam: str, conf_path: Optional[str] = None) -> dict:
    if fam == "windows":
        base = "C:\\nginx"
        conf = conf_path or base + "\\conf\\nginx.conf"
        root = conf.rsplit("\\conf\\", 1)[0] if "\\conf\\" in conf else base
        return {"conf": conf, "test": f'cd /d "{root}" && nginx.exe -t',
                "reload": f'cd /d "{root}" && nginx.exe -t && nginx.exe -s reload',
                "grep": f'cd /d "{root}" && nginx.exe -T | findstr /n "access_log log_format include"',
                "shell": "cmd"}
    conf = conf_path or "/etc/nginx/nginx.conf"
    return {"conf": conf, "test": "sudo nginx -t", "reload": "sudo nginx -t && sudo systemctl reload nginx",
            "grep": "sudo nginx -T 2>/dev/null | grep -nE '# configuration file|access_log|log_format|include'",
            "shell": "shell"}


def nginx_guide(fam: str, cur: Optional[dict] = None) -> dict:
    """nginx: timing fields, request id (joins the gateway / app logs), proxy header to the app."""
    cur = cur or {}
    cfg = cur.get("config") or {}
    p = nginx_paths(fam, cfg.get("conf_path"))
    log_path = cur.get("log_path") or ("C:\\nginx\\logs\\access.log" if fam == "windows" else "/var/log/nginx/access.log")
    file_ = cfg.get("file")
    ctx = cfg.get("context")
    directive = cfg.get("directive")
    fmt_name = cur.get("format")
    steps = []
    steps.append(step(
        "1 · Define the RADIS log format",
        f"Open {p['conf']} and paste these lines INSIDE the http {{ … }} block, ABOVE the first access_log and "
        f"include lines (nginx only accepts an access_log that names a format defined before it). The map keeps the "
        f"request id the WAF gateway sends (X-Request-ID) and falls back to nginx's own $request_id.",
        NGINX_RID_MAP + "\n\n" + NGINX_LOG_FORMAT, "nginx", where=f"{p['conf']} → http {{ }}"))
    if directive and file_:
        new = _nginx_access_line(directive)
        where = f"{file_} → {ctx or 'http'} {{ }}" + (f" (server_name {cur.get('site')})" if cur.get("site") else "")
        steps.append(step(
            "2 · Point this access_log at the format",
            f"In {file_}, inside the {ctx or 'http'} {{ }} block, replace the line\n    {directive}\nwith the line below "
            f"(only the format name at the end changes; keep any buffer=/flush= options).",
            new, "nginx", where=where))
    else:
        steps.append(step(
            "2 · Point the access_log at the format",
            f"Find the access_log line that writes {log_path} (the command lists every configuration file with its "
            f"access_log / log_format / include lines) and put the format name guardlynx at its end.",
            p["grep"] + "\n\n# then, in that file:\naccess_log " + log_path + " " + NGINX_FORMAT_NAME + ";",
            p["shell"], where="the file that holds the access_log for " + log_path))
    if fmt_name and fmt_name not in ("combined", "auto", NGINX_FORMAT_NAME) and file_ is not None:
        steps.append(step(
            "Alternative · keep your own format",
            f"If other tools read this log and you must keep log_format {fmt_name}, append these variables to the END "
            f"of that log_format instead (in {cfg.get('format_file') or 'the file that defines it'}); the agent reads the "
            f"format from nginx -T, so the field order does not matter. The map from step 1 is still needed.",
            NGINX_APPEND, "nginx", where=cfg.get("format_file")))
    steps.append(step(
        "3 · Pass the request id to the app server",
        "In every location { } that has proxy_pass (or fastcgi_pass / uwsgi_pass — use fastcgi_param / uwsgi_param "
        "HTTP_X_REQUEST_ID there), add the line below so the app server and its logs see the same id.",
        NGINX_PROXY_HEADER, "nginx", where="location { proxy_pass … }"))
    steps.append(step("4 · Validate and reload",
                      "A failed test leaves the running nginx untouched; fix the reported line and run it again."
                      + (" Run the Command Prompt as Administrator." if fam == "windows" else ""),
                      p["reload"], p["shell"]))
    return {"engine": "nginx", "title": "nginx", "os": fam,
            "purpose": "Request time, the web ↔ app split, upstream address and a request id on every access-log line.",
            "steps": steps,
            "confirm": "New requests are logged with the timing fields at once. The agent re-reads the nginx configuration "
                       "every 5 minutes (restart the RADIS-Agent to apply it immediately); the status of this log then "
                       "turns green (ok) and the Web server and App server hops show measured times."}


def _nginx_access_line(directive: str) -> str:
    """access_log /x/y.log main buffer=32k;  →  access_log /x/y.log guardlynx buffer=32k;"""
    parts = directive.rstrip(";").split()
    if len(parts) < 2:
        return f"access_log /var/log/nginx/access.log {NGINX_FORMAT_NAME};"
    path, rest = parts[1], parts[2:]
    opts = [x for x in rest if "=" in x]
    return " ".join(["access_log", path, NGINX_FORMAT_NAME] + opts) + ";"


def apache_paths(fam: str, conf_path: Optional[str] = None) -> dict:
    if fam == "windows":
        conf = conf_path or "C:\\Apache24\\conf\\httpd.conf"
        root = conf.rsplit("\\conf\\", 1)[0] if "\\conf\\" in conf else "C:\\Apache24"
        return {"conf": conf, "test": f'"{root}\\bin\\httpd.exe" -t', "reload": f'"{root}\\bin\\httpd.exe" -t && "{root}\\bin\\httpd.exe" -k restart',
                "mods": f'"{root}\\bin\\httpd.exe" -M | findstr /i "unique_id headers"',
                "enable": "Uncomment in httpd.conf:\nLoadModule headers_module modules/mod_headers.so\n"
                          "LoadModule unique_id_module modules/mod_unique_id.so",
                "log": "logs/access.log", "shell": "cmd"}
    if fam == "debian":
        return {"conf": conf_path or "/etc/apache2/apache2.conf", "test": "sudo apache2ctl configtest",
                "reload": "sudo apache2ctl configtest && sudo systemctl reload apache2",
                "mods": "sudo apache2ctl -M | grep -E 'unique_id|headers'",
                "enable": "sudo a2enmod unique_id headers", "log": "/var/log/apache2/access.log", "shell": "shell"}
    return {"conf": conf_path or "/etc/httpd/conf/httpd.conf", "test": "sudo apachectl configtest",
            "reload": "sudo apachectl configtest && sudo systemctl reload httpd",
            "mods": "sudo httpd -M | grep -E 'unique_id|headers'",
            "enable": "# both ship with httpd; if missing, add to /etc/httpd/conf.modules.d/00-base.conf:\n"
                      "LoadModule headers_module modules/mod_headers.so\n"
                      "LoadModule unique_id_module modules/mod_unique_id.so",
            "log": "/var/log/httpd/access_log", "shell": "shell"}


def apache_guide(fam: str, cur: Optional[dict] = None) -> dict:
    cur = cur or {}
    cfg = cur.get("config") or {}
    p = apache_paths(fam, cfg.get("conf_path"))
    mods = cfg.get("modules") or {}
    file_, directive = cfg.get("file"), cfg.get("directive")
    log_path = cur.get("log_path") or p["log"]
    steps = []
    need_mods = not mods or not (mods.get("unique_id") and mods.get("headers"))
    if need_mods:
        steps.append(step("1 · Enable mod_unique_id and mod_headers",
                          ("The agent found " + ", ".join(k for k in ("unique_id", "headers") if not mods.get(k)) + " not loaded. "
                           if mods else "Check that both modules are loaded; ")
                          + "mod_unique_id gives every request an id, mod_headers passes it on to the app server.",
                          p["mods"] + "\n" + p["enable"], p["shell"]))
    steps.append(step(
        ("2" if need_mods else "1") + " · Define the RADIS log format and the request id",
        f"Add these two lines to {p['conf']} at server level (outside any <VirtualHost>), after the LoadModule lines. "
        f"%D is the request time in microseconds; X-Request-ID keeps the id the WAF gateway sends, otherwise "
        f"mod_unique_id's id is used and forwarded to the app server.",
        APACHE_LOG_FORMAT + "\n" + APACHE_RID, "apache", where=f"{p['conf']} (server config)"))
    n = 3 if need_mods else 2
    if directive and file_:
        steps.append(step(f"{n} · Point this CustomLog at the format",
                          f"In {file_}" + (f" (<VirtualHost> {cur.get('site')})" if cur.get("site") else "")
                          + f", replace\n    {directive}\nwith:",
                          f"CustomLog {_apache_log_arg(directive, log_path)} {APACHE_FORMAT_NAME}", "apache", where=file_))
    else:
        steps.append(step(f"{n} · Point the CustomLog at the format",
                          f"Change the CustomLog line that writes {log_path} so it ends with the format name guardlynx.",
                          f"CustomLog \"{log_path}\" {APACHE_FORMAT_NAME}", "apache",
                          where="the <VirtualHost> / server config holding the CustomLog for " + log_path))
    steps.append(step(f"{n + 1} · Validate and reload", "Expect “Syntax OK”.", p["reload"], p["shell"]))
    return {"engine": "apache", "title": "Apache httpd", "os": fam,
            "purpose": "Request time (%D) and a request id on every access-log line. Apache cannot log the backend's own "
                       "time: for the app-server share, also enable the app-server access log (WildFly / Tomcat below).",
            "steps": steps,
            "confirm": "The agent re-reads the Apache configuration every 5 minutes (restart the RADIS-Agent to apply it "
                       "at once); this log's status then turns green and the Web server hop shows measured time."}


def iis_guide(fam: str, cur: Optional[dict] = None) -> dict:
    """Microsoft IIS (v9.9.0): the W3C log with Time taken, per site. Windows only - the other OS variants
    say so instead of inventing paths."""
    cur = cur or {}
    cfg = cur.get("config") or {}
    site = cur.get("site") or "Default Web Site"
    folder = cur.get("log_path") or "%SystemDrive%\\inetpub\\logs\\LogFiles\\W3SVC1"
    own = cfg.get("inherits") is False
    target = f"[name='{site}'].logFile" if own else "siteDefaults.logFile"
    steps = [
        step("1 · In IIS Manager: W3C format with Time taken",
             f"IIS Manager → {'the site ' + site if cur.get('site') else 'the site (or the server, for all sites)'} → Logging. Format: W3C. "
             f"Select Fields…: tick Time taken (time-taken) and keep Date, Time, Client IP Address, Method, URI Stem, URI Query "
             f"and Protocol Status; Bytes Sent, User Agent and Host are used too. Apply. IIS logs Time taken by default, so a "
             f"site that was never changed already has it."
             + (f" This site logs now: {cfg.get('flags')}." if cfg.get("flags") else ""),
             None, "text", where="IIS Manager → Logging"),
        step("2 · Or the same from a prompt",
             ("This site has its own field list, so the change goes on the site." if own else
              "A site without its own field list takes the server's defaults: the change goes there and every such site gets it.")
             + " appcmd comes with IIS; run it as Administrator. Nothing is restarted.",
             f'{IIS_APPCMD} add backup guardlynx-manual\n'
             f'{IIS_APPCMD} set config -section:system.applicationHost/sites "/{target}.logFormat:W3C" /commit:apphost\n'
             f'{IIS_APPCMD} set config -section:system.applicationHost/sites "/{target}.logExtFileFlags:{IIS_FLAGS}" /commit:apphost',
             "cmd (as Administrator)", where="%windir%\\System32\\inetsrv\\config\\applicationHost.config (written by appcmd)"),
        step("3 · Optional: log the request id of the WAF gateway",
             "Only useful when the site is behind a RADIS WAF gateway (or a proxy that sends X-Request-ID): the header is "
             "logged as a custom field and joins the IIS line to the gateway's line. Needs IIS 8.5 (Windows Server 2012 R2) or "
             "newer; IIS then names the log u_ex<date>_x.log.",
             f"{IIS_APPCMD} set config -section:system.applicationHost/sites "
             f"/+\"{target}.customFields.[logFieldName='X-Request-ID',sourceName='X-Request-ID',sourceType='RequestHeader']\" /commit:apphost",
             "cmd (as Administrator)"),
        step("4 · Check", f"Open the newest file in {folder}: its #Fields line must contain time-taken. IIS writes requests to "
                          f"the file up to a minute after they happen.",
             f'powershell -Command "Get-ChildItem \'{folder}\' -Filter *.log | Sort-Object LastWriteTime | Select-Object -Last 1 | '
             f'Get-Content -Tail 5"', "cmd"),
    ]
    out = {"engine": "iis", "title": "Microsoft IIS", "os": fam,
           "purpose": "The time of every request at IIS (time-taken, in milliseconds) per site. An ASP.NET application runs "
                      "inside IIS's worker process, so web and application time are one number: IIS does not log them apart.",
           "steps": steps,
           "confirm": "IIS applies logging changes at once (no iisreset). The agent re-reads the IIS configuration every 5 minutes "
                      "and follows each site's newest log file; this log's status then turns green and the Web server hop shows "
                      "measured time."}
    if fam != "windows":
        out["steps"] = [step("IIS runs on Windows only", "Install the RADIS-Agent on the Windows server that runs IIS; "
                                                         "choose the Windows tab for the steps.")]
    return out


def _apache_log_arg(directive: str, fallback: str) -> str:
    import re
    m = re.match(r'(?:CustomLog|TransferLog)\s+("[^"]+"|\S+)', directive or "", re.I)
    return m.group(1) if m else f'"{fallback}"'


# ── app servers ────────────────────────────────────────────────────────────────
def wildfly_guide(fam: str, cur: Optional[dict] = None) -> dict:
    cur = cur or {}
    cli = "jboss-cli.bat" if fam == "windows" else "jboss-cli.sh"
    home = cur.get("home") or ("C:\\wildfly" if fam == "windows" else "/opt/wildfly")
    sep = "\\" if fam == "windows" else "/"
    cmds = ("/subsystem=undertow/server=default-server/http-listener=default:write-attribute(name=record-request-start-time,value=true)\n"
            "/subsystem=undertow/server=default-server/https-listener=https:write-attribute(name=record-request-start-time,value=true)\n"
            "/subsystem=undertow/server=default-server/host=default-host/setting=access-log:add(pattern=\""
            + WILDFLY_PATTERN + "\")\n:reload")
    return {"engine": "wildfly", "title": "WildFly / JBoss EAP (undertow)", "os": fam,
            "purpose": "The app server's own time per request (app_ms) with the request id, so the App server hop is measured "
                       "even behind Apache, and app log lines are matched to the request by id.",
            "steps": [
                step("1 · Make sure the web server passes X-Request-ID",
                     "nginx: proxy_set_header X-Request-ID $guardlynx_rid; Apache: RequestHeader setifempty X-Request-ID … "
                     "(see the nginx / Apache guide). Without it the access log shows rid=- and nothing can be joined."),
                step("2 · Turn on the undertow access log",
                     f"Run in {home}{sep}bin (standalone mode; in a managed domain prefix each line with /profile=<your-profile>). "
                     f"If an https listener does not exist, skip that line. If the access-log setting already exists, use "
                     f":write-attribute(name=pattern,value=\"…\") on it instead of :add. %D needs record-request-start-time.",
                     f"{cli} --connect\n" + cmds, "cli", where=f"{home}{sep}bin{sep}{cli}"),
                step("3 · Confirm the file",
                     "Undertow writes standalone/log/access_log.log (rotated daily). Each line ends with app_ms=<ms> rid=<id>.",
                     (f"type {home}\\standalone\\log\\access_log.log" if fam == "windows"
                      else f"tail -n 3 {home}/standalone/log/access_log.log"), "cmd" if fam == "windows" else "shell"),
            ],
            "confirm": "The RADIS-Agent on this host finds standalone/log/access_log.log within 5 minutes (or set "
                       "APM_APP_ACCESS_LOGS=<path> in the agent's environment). Slow (≥ APM_SLOW_MS) and failed requests "
                       "then show “measured by the app server's access log” on the App server hop."}


def tomcat_guide(fam: str, cur: Optional[dict] = None) -> dict:
    cur = cur or {}
    if fam == "windows":
        conf, test = "C:\\Program Files\\Apache Software Foundation\\Tomcat 9.0\\conf\\server.xml", '"%CATALINA_HOME%\\bin\\configtest.bat"'
        restart, shell = "Restart-Service Tomcat9", "powershell"
        logs = "C:\\Program Files\\Apache Software Foundation\\Tomcat 9.0\\logs\\apm_access.log"
    elif fam == "debian":
        conf, test, restart, shell = "/etc/tomcat9/server.xml", "sudo /usr/share/tomcat9/bin/configtest.sh", \
            "sudo systemctl restart tomcat9", "shell"
        logs = "/var/log/tomcat9/apm_access.log"
    else:
        conf, test, restart, shell = "/etc/tomcat/server.xml (tar.gz install: /opt/tomcat/conf/server.xml)", \
            "sudo $CATALINA_HOME/bin/configtest.sh", "sudo systemctl restart tomcat", "shell"
        logs = "/var/log/tomcat/apm_access.log (tar.gz install: /opt/tomcat/logs/apm_access.log)"
    return {"engine": "tomcat", "title": "Apache Tomcat", "os": fam,
            "purpose": "The app server's own time per request (app_ms) with the request id (Tomcat 8.5 and later; on 7/8.0 "
                       "use %D instead of %{ms}T).",
            "steps": [
                step("1 · Make sure the web server passes X-Request-ID",
                     "nginx: proxy_set_header X-Request-ID $guardlynx_rid; Apache (mod_proxy_ajp / mod_proxy_http): "
                     "RequestHeader setifempty X-Request-ID … (see the nginx / Apache guide)."),
                step("2 · Add the access-log valve",
                     f"In {conf}, inside <Host name=\"localhost\" …> (next to any existing AccessLogValve). "
                     "renameOnRotate keeps the current file name fixed so the agent can follow it.",
                     TOMCAT_VALVE, "xml", where=f"{conf} → <Host>"),
                step("3 · Validate and restart", "configtest checks server.xml before the restart.",
                     f"{test}\n{restart}", shell),
            ],
            "confirm": f"Tomcat writes {logs}; the agent picks it up within 5 minutes (Windows or other paths: set "
                       "APM_APP_ACCESS_LOGS=<path> for the agent). Slow and failed requests then show the app server's own time."}


def gunicorn_guide(fam: str, cur: Optional[dict] = None) -> dict:
    return {"engine": "gunicorn", "title": "gunicorn (Python)", "os": fam,
            "purpose": "The app's own time per request (microseconds) with the request id.",
            "steps": [step("1 · Access log in the RADIS format",
                           "Add to gunicorn.conf.py (or pass the same as --access-logfile / --access-logformat), then restart "
                           "the service. Create /var/log/gunicorn owned by the gunicorn user.",
                           "accesslog = \"/var/log/gunicorn/apm_access.log\"\naccess_log_format = '" + GUNICORN_FORMAT + "'",
                           "python", where="gunicorn.conf.py")],
            "confirm": "The agent tails /var/log/gunicorn/apm_access.log (other paths: APM_APP_ACCESS_LOGS)."}


def node_guide(fam: str, cur: Optional[dict] = None) -> dict:
    path = "C:/logs/apm_access.log" if fam == "windows" else "/var/log/node/apm_access.log"
    return {"engine": "node", "title": "Node.js (Express + morgan)", "os": fam,
            "purpose": "The app's own time per request with the request id, written to a file the agent can tail.",
            "steps": [step("1 · morgan access log to a file",
                           "npm install morgan, then register it before your routes and restart the app.",
                           "const fs = require('fs');\nconst morgan = require('morgan');\napp.use(morgan('" + MORGAN_FORMAT
                           + "', {\n  stream: fs.createWriteStream('" + path + "', { flags: 'a' }),\n}));", "js",
                           where="the Express app's entry file")],
            "confirm": f"The agent tails {path}" + (" once APM_APP_ACCESS_LOGS points at it." if fam == "windows" else ".")}


def weblogic_guide(fam: str, cur: Optional[dict] = None) -> dict:
    """Oracle WebLogic Server: extended access log with time-taken + request id, and the REST management API."""
    cur = cur or {}
    domain = cur.get("home") or ("C:\\Oracle\\Middleware\\user_projects\\domains\\base_domain" if fam == "windows"
                                 else "/u01/app/oracle/middleware/user_projects/domains/base_domain")
    sep = "\\" if fam == "windows" else "/"
    wlst = "wlst.cmd" if fam == "windows" else "wlst.sh"
    return {"engine": "weblogic", "title": "Oracle WebLogic Server", "os": fam,
            "purpose": "The app server's own time per request (time-taken) with the request id in the extended access log, so "
                       "WebLogic (also the WLS_FORMS / WLS_REPORTS managed servers of Forms & Reports) is an App server hop "
                       "with its own evidence; JVM, thread pool, work managers, JDBC data sources, JMS and deployments through "
                       "the REST management API.",
            "steps": [
                step("1 · Switch every server's access log to the extended format",
                     "Admin Console → Environment → Servers → <server> → Logging → HTTP → Advanced: Format = Extended, "
                     "Extended Logging Format Fields = the list below (time-taken is the request's duration in seconds, "
                     "cs(X-Request-ID) the id nginx / Apache / the WAF gateway passes). Or run this WLST script once per "
                     "domain. With a WebLogic sign-in saved for the agent (step 4) none of this is needed: Configure now "
                     "does it for every server of the domain through the Administration Server (agent 9.6.8+).",
                     WLS_ELF_FIELDS + "\n\n" + WLS_WLST, "python",
                     where=f"{domain}{sep}bin — $ORACLE_HOME{sep}oracle_common{sep}common{sep}bin{sep}{wlst}"),
                step("2 · Restart the managed servers",
                     "The access-log format of a running server changes only on restart (WLST activate marks the servers "
                     "restart-pending). Each server then writes " + f"{domain}{sep}servers{sep}<server>{sep}logs{sep}access.log"
                     + " starting with a #Fields: header the agent reads.",
                     f"head -n 5 {domain}{sep}servers{sep}<server>{sep}logs{sep}access.log" if fam != "windows"
                     else f"more {domain}{sep}servers{sep}<server>{sep}logs{sep}access.log", "cmd" if fam == "windows" else "shell"),
                step("3 · Pass the request id from the web server",
                     "nginx: proxy_set_header X-Request-ID $guardlynx_rid; (nginx guide); Apache / Oracle HTTP Server with "
                     "mod_wl_ohs: RequestHeader setifempty X-Request-ID \"%{UNIQUE_ID}e\" (Apache guide). Without it the "
                     "request id column holds - and WebLogic lines are joined by time and path only.", NGINX_PROXY_HEADER, "nginx"),
                step("4 · Metrics through the REST management API",
                     "Agents page → attach a credential: engine weblogic, host = the Admin Server URL (http://adminhost:7001 "
                     "or https://adminhost:7002), a user in the Monitor group (Admin Console → Security Realms → myrealm → "
                     "Users and Groups). The REST API is on in 12.2.1+ (Domain → Configuration → General → Enable RESTful "
                     "Management Services).", None),
            ],
            "confirm": "APM → Components shows the WebLogic tile with heap, thread pool (stuck / hogging), data sources and "
                       "JMS; slow and failed requests show “measured by the app server's access log” on the App server hop and "
                       "the matching <server>.log lines (BEA codes, stuck threads) in its evidence."}


def forms_guide(fam: str, cur: Optional[dict] = None) -> dict:
    """Oracle Forms: frmweb runtimes + the WLS_FORMS access log."""
    return {"engine": "forms", "title": "Oracle Forms (frmweb / frmservlet)", "os": fam,
            "purpose": "Forms sessions (one frmweb runtime per user) with CPU and memory per runtime and per OS user, "
                       "and the Forms servlet's requests (/forms/frmservlet, /forms/lservlet) with their time from the "
                       "WLS_FORMS access log.",
            "steps": [
                step("1 · Install the RADIS-Agent on the Forms server",
                     "The agent counts the frmweb processes it sees (sessions, CPU %, RSS, age, per user) every 60 s; "
                     "nothing to configure for that. Run it as root / SYSTEM (or the oracle user) so it can read the "
                     "processes' CPU and memory."),
                step("2 · Extended access log on WLS_FORMS",
                     "Apply the WebLogic guide to the WLS_FORMS managed server (format Extended with time-taken): every "
                     "frmservlet / lservlet request is then timed and joined to the request flow.", WLS_ELF_FIELDS),
                step("3 · Forms runtime diagnostics (optional)",
                     "To see which Forms module a slow runtime executes, enable the Forms Trace / FRD for the user in "
                     "formsweb.cfg (record=forms, tracegroup=…) — read with the frmxlate tool; RADIS shows the "
                     "runtime's process figures only.", "record=forms\ntracegroup=debug", "ini",
                     where="$DOMAIN_HOME/config/fmwconfig/servers/WLS_FORMS/applications/formsapp_12.2.1/config/formsweb.cfg"),
            ],
            "confirm": "APM → Setup shows the Forms card green with the session count; APM → Overview lists “Forms sessions” "
                       "under app servers."}


def reports_guide(fam: str, cur: Optional[dict] = None) -> dict:
    """Oracle Reports Server: showjobs queue."""
    env = "setx APM_REPORTS_URL" if fam == "windows" else "APM_REPORTS_URL="
    return {"engine": "reports", "title": "Oracle Reports Server (rwserver)", "os": fam,
            "purpose": "Jobs running / queued / failed / finished on the Reports Server from its showjobs servlet, and the "
                       "engine processes (rwEng) in use.",
            "steps": [
                step("1 · Allow the agent to read showjobs",
                     "In rwservlet.properties set WEBCOMMAND_ACCESS to L2 (or keep L1 and run the agent on the Reports "
                     "host, which is allowed by default). The URL answers XML with statusformat=xml.",
                     "<webcommand_access>L2</webcommand_access>", "xml",
                     where="$DOMAIN_HOME/config/fmwconfig/servers/WLS_REPORTS/applications/reports_12.2.1/configuration/rwservlet.properties"),
                step("2 · Tell the agent the showjobs URL",
                     "In the RADIS-Agent's environment (one URL per Reports Server, comma separated), then restart "
                     "the agent.",
                     f"{env}\"http://<reportshost>:9002/reports/rwservlet/showjobs?server=rep_wls_reports_<host>&statusformat=xml\"",
                     "cmd" if fam == "windows" else "shell",
                     where="/etc/sysconfig/guardlynx-agent (Linux) · the agent service's environment (Windows)"),
                step("3 · Check", "Must answer an XML document with <job> elements.",
                     "curl -s \"http://<reportshost>:9002/reports/rwservlet/showjobs?server=rep_wls_reports_<host>&statusformat=xml\" | head",
                     "shell"),
            ],
            "confirm": "APM → Setup shows the Reports card green with running / queued / failed counts; the queue appears on "
                       "the Forms & Reports panel of the APM overview."}


# ── databases ──────────────────────────────────────────────────────────────────
def _user(cur: dict, default: str) -> str:
    return ((cur.get("conn") or {}).get("user") or default)


def postgresql_guide(fam: str, cur: Optional[dict] = None) -> dict:
    cur = cur or {}
    u = _user(cur, "guardlynx_mon")
    dbn = (cur.get("conn") or {}).get("dbname") or "postgres"
    if fam == "windows":
        conf, restart, shell = "C:\\Program Files\\PostgreSQL\\<version>\\data\\postgresql.conf", \
            "Restart-Service postgresql-x64-<version>", "powershell"
    elif fam == "debian":
        conf, restart, shell = "/etc/postgresql/<version>/main/postgresql.conf", "sudo systemctl restart postgresql", "shell"
    else:
        conf, restart, shell = "/var/lib/pgsql/<version>/data/postgresql.conf (distro package: /var/lib/pgsql/data/)", \
            "sudo systemctl restart postgresql-<version>   # distro package: postgresql", "shell"
    return {"engine": "postgresql", "title": "PostgreSQL", "os": fam,
            "purpose": "Per-statement time (pg_stat_statements), running statements and lock waits; slow statements in the "
                       "server log for the evidence panel.",
            "steps": [
                step("1 · Find the configuration file", "Run as a superuser; edit the file it prints.",
                     "psql -U postgres -c 'SHOW config_file;'", "shell" if fam != "windows" else "cmd", where=conf),
                step("2 · Load pg_stat_statements and log slow statements",
                     "Set in postgresql.conf. If shared_preload_libraries already lists libraries, ADD pg_stat_statements "
                     "to the list (comma separated) instead of replacing it.",
                     "shared_preload_libraries = 'pg_stat_statements'\npg_stat_statements.track = top\n"
                     "log_min_duration_statement = 1000   # ms; slow statements go to the server log\nlog_lock_waits = on",
                     "ini", where=conf),
                step("3 · Restart PostgreSQL", "shared_preload_libraries only takes effect on a restart (a reload is not enough).",
                     restart, shell),
                step("4 · Create the extension and grant the monitoring user",
                     f"In database {dbn} (the one the agent connects to), as a superuser. pg_monitor lets {u} read every "
                     f"user's statements and sessions.",
                     f"CREATE EXTENSION IF NOT EXISTS pg_stat_statements;\nGRANT pg_monitor TO {u};", "sql",
                     where=f"psql -U postgres -d {dbn}"),
                step("5 · Check as the monitoring user", "Must return a number, not an error.",
                     f"psql -U {u} -d {dbn} -c 'SELECT count(*) FROM pg_stat_statements;'",
                     "shell" if fam != "windows" else "cmd"),
            ],
            "confirm": "The next poll (every 60 s) reports status ok for this service and the slowest statements appear under "
                       "Slowest database queries."}


def mysql_guide(fam: str, cur: Optional[dict] = None) -> dict:
    cur = cur or {}
    u = _user(cur, "guardlynx_mon")
    eng = (cur.get("engine") or "mysql").lower()
    if fam == "windows":
        conf, restart, shell = "C:\\ProgramData\\MySQL\\MySQL Server 8.0\\my.ini", "Restart-Service MySQL80", "powershell"
        slow = "slow_query_log_file = \"C:/ProgramData/MySQL/MySQL Server 8.0/Data/mysql-slow.log\""
    elif fam == "debian":
        conf = ("/etc/mysql/mariadb.conf.d/50-server.cnf" if eng == "mariadb" else "/etc/mysql/mysql.conf.d/mysqld.cnf")
        restart, shell = ("sudo systemctl restart mariadb" if eng == "mariadb" else "sudo systemctl restart mysql"), "shell"
        slow = "slow_query_log_file = /var/log/mysql/mysql-slow.log"
    else:
        conf = "/etc/my.cnf.d/mariadb-server.cnf" if eng == "mariadb" else "/etc/my.cnf (or /etc/my.cnf.d/mysql-server.cnf)"
        restart, shell = ("sudo systemctl restart mariadb" if eng == "mariadb" else "sudo systemctl restart mysqld"), "shell"
        slow = "# default file: <datadir>/<hostname>-slow.log (/var/lib/mysql), which the agent reads"
    return {"engine": eng, "title": "MariaDB" if eng == "mariadb" else "MySQL", "os": fam,
            "purpose": "Per-statement time (performance_schema digests), running statements, and the slow-query log for the "
                       "evidence panel.",
            "steps": [
                step("1 · Enable performance_schema and the slow-query log",
                     "In the [mysqld] section. performance_schema can only be switched on with a restart.",
                     "[mysqld]\nperformance_schema = ON\nslow_query_log = ON\nlong_query_time = 1\n" + slow, "ini",
                     where=f"{conf} → [mysqld]"),
                step("2 · Restart", "", restart, shell),
                step("3 · Grant the monitoring user", f"As root. PROCESS lets {u} see other sessions' running statements.",
                     f"GRANT SELECT ON performance_schema.* TO '{u}'@'%';\nGRANT PROCESS ON *.* TO '{u}'@'%';", "sql",
                     where="mysql -u root -p"),
                step("4 · Check", "Must return 1.", "SELECT @@performance_schema;", "sql"),
            ],
            "confirm": "The next poll reports status ok and statements appear under Slowest database queries; slow-log lines "
                       "show in the Database hop's evidence."}


def oracle_guide(fam: str, cur: Optional[dict] = None) -> dict:
    cur = cur or {}
    u = _user(cur, "GUARDLYNX_MON").upper()
    return {"engine": "oracle", "title": "Oracle Database", "os": fam,
            "purpose": "Per-statement time from V$SQLSTATS, running sessions from V$SESSION and plans from V$SQL_PLAN "
                       "(no Diagnostics Pack views are used).",
            "steps": [
                step("1 · Grant the monitoring user",
                     "As SYS (or a DBA) in the container the agent connects to — for a pluggable database first "
                     "ALTER SESSION SET CONTAINER = <pdb>;. Use either the role or the four object grants.",
                     f"GRANT CREATE SESSION TO {u};\nGRANT SELECT_CATALOG_ROLE TO {u};\n"
                     f"-- or, narrower:\nGRANT SELECT ON SYS.V_$SQLSTATS TO {u};\nGRANT SELECT ON SYS.V_$SESSION TO {u};\n"
                     f"GRANT SELECT ON SYS.V_$SQL TO {u};\nGRANT SELECT ON SYS.V_$SQL_PLAN TO {u};", "sql",
                     where="sqlplus / as sysdba"),
                step("2 · Check as the monitoring user", "Must return a number.",
                     "SELECT COUNT(*) FROM V$SQLSTATS;", "sql", where=f"sqlplus {u}@<service>"),
            ],
            "confirm": "No restart needed: the next poll (60 s) reports status ok for this service."}


def mongodb_guide(fam: str, cur: Optional[dict] = None) -> dict:
    cur = cur or {}
    u = _user(cur, "guardlynx_mon")
    dbn = (cur.get("conn") or {}).get("dbname") or "<db>"
    conf = "C:\\Program Files\\MongoDB\\Server\\<version>\\bin\\mongod.cfg" if fam == "windows" else "/etc/mongod.conf"
    return {"engine": "mongodb", "title": "MongoDB", "os": fam,
            "purpose": "Slow operations from the profiler (system.profile) and running operations (currentOp).",
            "steps": [
                step("1 · Turn the profiler on for slow operations",
                     f"Per database, in mongosh (applies at once, until the next restart) …",
                     f"use {dbn}\ndb.setProfilingLevel(1, {{ slowms: 100 }})", "js", where="mongosh"),
                step("… and make it permanent", f"In {conf}, then restart mongod.",
                     "operationProfiling:\n  mode: slowOp\n  slowOpThresholdMs: 100", "yaml", where=conf),
                step("2 · Grant the monitoring user", "clusterMonitor allows currentOp; read allows system.profile.",
                     f"db.getSiblingDB(\"admin\").grantRolesToUser(\"{u}\", [\n  {{ role: \"clusterMonitor\", db: \"admin\" }},\n"
                     f"  {{ role: \"read\", db: \"{dbn}\" }}\n])", "js", where="mongosh (as a user administrator)"),
            ],
            "confirm": "The next poll reports status ok and slow operations appear under Slowest database queries."}


# ── WAF gateway ────────────────────────────────────────────────────────────────
def waf_guide(fam: str, cur: Optional[dict] = None) -> dict:
    cur = cur or {}
    return {"engine": "waf", "title": "RADIS WAF gateway", "os": fam,
            "purpose": "Network / TLS and WAF time in front of the web server, the client's country, and the join of the "
                       "gateway's record with the web server's by request id.",
            "steps": [
                step("1 · Install and register the gateway",
                     "WAF → Gateways → Add gateway shows the one-line install (setup-waf.sh) with its token. Point the site's "
                     "DNS at the gateway's public IP."),
                step("2 · Nothing to add on the gateway",
                     "It already sends X-Request-ID: $request_id to the origin and logs the same id and its timings."),
                step("3 · Make the origin log that id",
                     "nginx origin: the map $http_x_request_id $guardlynx_rid from the nginx guide (it prefers the gateway's "
                     "id). Apache origin: %{X-Request-ID}i in the LogFormat. Without this, gateway and web-server records "
                     "of the same request cannot be joined.", NGINX_RID_MAP, "nginx"),
            ],
            "confirm": "Requests in Request flow show both the WAF gateway and the Web server hop with times; this card turns "
                       "green once a gateway request id has been seen in a web-server log."}


GUIDES = {"nginx": nginx_guide, "apache": apache_guide, "iis": iis_guide, "wildfly": wildfly_guide, "jboss": wildfly_guide,
          "tomcat": tomcat_guide, "gunicorn": gunicorn_guide, "node": node_guide, "postgresql": postgresql_guide,
          "mysql": mysql_guide, "mariadb": mysql_guide, "oracle": oracle_guide, "mongodb": mongodb_guide, "waf": waf_guide,
          "weblogic": weblogic_guide, "forms": forms_guide, "reports": reports_guide}
REFERENCE_ORDER = [("Web servers", ["nginx", "apache", "iis"]), ("App servers", ["weblogic", "wildfly", "tomcat", "gunicorn", "node"]),
                   ("Oracle Forms & Reports", ["forms", "reports"]),
                   ("Databases", ["postgresql", "mysql", "oracle", "mongodb"]), ("Edge", ["waf"])]

# v9.1 one-click setup: which components `apm_configure` can change on the agent (the others are documented only)
CONFIGURABLE = {"nginx": "nginx access log: timed guardlynx log_format + request-id map, in nginx.conf and every included site file",
                "apache": "Apache httpd (also Oracle HTTP Server, IBM HTTP Server): LogFormat guardlynx (%D, X-Request-ID), "
                          "the request-id header, mod_headers + mod_unique_id switched on, every CustomLog in the main file "
                          "and the virtual-host files",
                "iis": "Microsoft IIS: every site's log in the W3C format with Time taken (only missing fields are added), set "
                       "through IIS's own appcmd.exe after a restore point - applied at once, nothing is restarted",
                "tomcat": "Tomcat server.xml: an access-log valve with the app's own time and the request id in every "
                          "<Host> - Tomcat must be restarted",
                "wildfly": "WildFly / JBoss EAP standalone.xml (or domain.xml): undertow access log with the app's own time "
                           "and the request id - the server must be restarted",
                "jboss": "WildFly / JBoss EAP standalone.xml (or domain.xml): access log with the app's own time and the "
                         "request id - the server must be restarted",
                "weblogic": "config.xml: extended access log with time-taken + cs(X-Request-ID) — Admin Server must be stopped",
                "postgresql": "postgresql.conf: shared_preload_libraries=pg_stat_statements, track_io_timing, slow-statement log; "
                              "CREATE EXTENSION on reload",
                "mysql": "my.cnf [mysqld]: performance_schema + statement consumers, slow query log; consumers switched on at once",
                "mariadb": "my.cnf [mysqld]: performance_schema + statement consumers, slow query log; consumers switched on at once",
                "mongodb": "mongod.conf operationProfiling slowOp 100 ms; setProfilingLevel at once",
                "oracle": "nothing to change — verifies the V$ grants (and ALTER SYSTEM for kill session)"}
WLS_DOMAIN_WHAT = ("Every server of the WebLogic domain (AdminServer, WLS_FORMS, WLS_REPORTS, managed servers): extended access "
                   "log with time-taken, set through the Administration Server with the WebLogic sign-in - and Oracle HTTP "
                   "Server on the same machine")
ENGINE_ALIAS = {"w3svc": "iis", "microsoft-iis": "iis", "httpd": "apache", "apache2": "apache", "ohs": "apache", "ihs": "apache", "eap": "wildfly"}
NEEDS_RESTART = ("weblogic", "tomcat", "wildfly", "jboss", "postgresql", "mysql", "mariadb")
# the servers offered under "Configure another server" (not reported by an agent yet), in this order
CONFIGURE_SERVERS = [("nginx", "nginx"), ("apache", "Apache httpd / Oracle HTTP Server / IBM HTTP Server"), ("iis", "Microsoft IIS (Windows)"),
                     ("tomcat", "Apache Tomcat"),
                     ("wildfly", "WildFly / JBoss EAP"), ("weblogic", "Oracle WebLogic")]
FILE_EXAMPLES = {"nginx": "/etc/nginx/nginx.conf  ·  C:\\nginx\\conf\\nginx.conf",
                 "apache": "/etc/httpd/conf/httpd.conf  ·  /etc/apache2/apache2.conf  ·  C:\\Apache24\\conf\\httpd.conf",
                 "iis": "C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config (found by itself - leave empty)",
                 "tomcat": "/opt/tomcat/conf/server.xml  ·  C:\\Program Files\\Apache Software Foundation\\Tomcat 9.0\\conf\\server.xml",
                 "wildfly": "/opt/wildfly/standalone/configuration/standalone.xml  ·  C:\\wildfly\\standalone\\configuration\\standalone.xml",
                 "jboss": "/opt/jboss-eap/standalone/configuration/standalone.xml",
                 "weblogic": "<domain home>/config/config.xml",
                 "postgresql": "/var/lib/pgsql/data/postgresql.conf", "mysql": "/etc/my.cnf", "mariadb": "/etc/my.cnf",
                 "mongodb": "/etc/mongod.conf"}


def configure_info(kind: str, engine: str, agent: str, service: Optional[str] = None, file: Optional[str] = None) -> dict:
    """What the Configure now button sends for this component (or why there is none). `file` is the main
    configuration file the agent already reported (web servers), offered in the File box."""
    e = (engine or "").lower()
    e = ENGINE_ALIAS.get(e, e)
    if e == "weblogic" and kind == "app" and service:           # v9.6.8: with a WebLogic sign-in the whole domain is set up
        return {"supported": True, "component": "wls_domain", "agent_name": agent, "service_name": service,
                "what": WLS_DOMAIN_WHAT, "needs_restart": False, "file": None, "file_example": None}
    if e in CONFIGURABLE and kind in ("web", "db", "app"):
        return {"supported": True, "component": e, "agent_name": agent, "service_name": service, "what": CONFIGURABLE[e],
                "needs_restart": e in NEEDS_RESTART, "file": file or None, "file_example": FILE_EXAMPLES.get(e)}
    return {"supported": False, "component": e, "agent_name": agent, "service_name": service,
            "what": "manual steps only (see the guide)"}


def reference() -> list[dict]:
    """Every guide for every OS family, with no current state (the Setup page's reference section)."""
    out = []
    for group, engines in REFERENCE_ORDER:
        for e in engines:
            out.append({"group": group, "engine": e, "title": GUIDES[e]("rhel")["title"],
                        "variants": {f: GUIDES[e](f) for f in ("rhel", "debian", "windows")}})
    return out


# ── "what it logs now" ─────────────────────────────────────────────────────────
def web_fields(src: dict) -> list[dict]:
    """[{var, purpose, required, present}] for a web log from its status report."""
    det = src.get("detail") or {}
    declared = set(det.get("fields") or [])
    missing = " ".join(det.get("missing") or [])
    server = (src.get("engine") or "").lower()
    rows = NGINX_FIELDS if server == "nginx" else IIS_FIELDS if server == "iis" else APACHE_FIELDS
    counts = {"rt_s": det.get("with_request_time"), "rt_us": det.get("with_request_time"), "rt_ms": det.get("with_request_time"),
              "urt_s": det.get("with_upstream"), "request_id": det.get("with_request_id")}
    out = []
    for field, var, purpose, required in rows:
        if declared:
            present = field in declared or (field == "rt_s" and bool(declared & {"rt_us", "rt_ms", "rt_s_int"})) \
                or (field == "rt_us" and bool(declared & {"rt_s", "rt_ms", "rt_s_int"})) or bool(counts.get(field))
        else:                                   # agents before v8.8 only report what is missing
            first = var.split(" ")[0]
            present = bool(counts.get(field)) or (bool(det.get("missing") is not None) and first not in missing
                                                  and src.get("status") in ("ok", "partial"))
        out.append({"var": var, "purpose": purpose, "required": required, "present": bool(present)})
    return out


# ── v9.6.6: a web server that runs in a container / pod ──────────────────────
def container_guide(g: dict, server: str, cfg: dict) -> dict:
    """The same edits as on a host, wrapped in the steps that make them PERMANENT for a container: the
    configuration is taken out of the container, changed outside it, and given back as a mounted file
    (Docker / Podman), a ConfigMap (Kubernetes) or a new image. A change typed inside the running container
    is gone when the container is recreated - that is how containers work, not a fault of the setup."""
    c = cfg.get("container") or {}
    conf = cfg.get("conf_path") or ("/etc/nginx/nginx.conf" if server == "nginx" else "/usr/local/apache2/conf/httpd.conf")
    fname = conf.rsplit("/", 1)[-1]
    name = c.get("name") or c.get("id") or "<container>"
    test = "nginx -t" if server == "nginx" else "httpd -t"
    k8s = bool(c.get("kubernetes"))
    ns, pod, pc = c.get("namespace") or "default", c.get("pod") or "<pod>", c.get("pod_container") or server
    cm = f"{server}-guardlynx-conf"
    rt = "podman" if c.get("runtime") == "podman" else "docker"
    inner = [dict(st) for st in g["steps"][:-1]]                 # everything but the host's "validate and reload"
    for st in inner:
        st["text"] = st["text"].replace(f"Open {conf}", f"Open your copy of {fname} (it is {conf} in the container)")
    if k8s:
        first = step("A · Copy the configuration out of the pod",
                     f"This {server} runs in the pod {ns}/{pod}" + (f", container {pc}" if c.get("pod_container") else "") + ". Take its "
                     f"current configuration as the starting point. If the Deployment already mounts {fname} from a ConfigMap, edit that "
                     f"ConfigMap instead (kubectl -n {ns} get deploy -o yaml shows the volumes).",
                     f"kubectl -n {ns} exec {pod} -c {pc} -- cat {conf} > {fname}", "shell")
        last = [step("B · Put the changed file in a ConfigMap and mount it",
                     f"The ConfigMap is stored by Kubernetes, so the change survives every restart, reschedule and scale-out. "
                     f"Add the volume and the mount to the workload that owns the pod (Deployment / StatefulSet / DaemonSet); "
                     f"subPath replaces only {fname}, the other files of the image stay.",
                     f"kubectl -n {ns} create configmap {cm} --from-file={fname} --dry-run=client -o yaml | kubectl apply -f -\n\n"
                     f"# in the workload's pod template (kubectl -n {ns} edit deployment <name>):\n"
                     f"#   spec.template.spec.volumes:\n"
                     f"#     - name: guardlynx-conf\n#       configMap: {{ name: {cm} }}\n"
                     f"#   spec.template.spec.containers[name={pc}].volumeMounts:\n"
                     f"#     - name: guardlynx-conf\n#       mountPath: {conf}\n#       subPath: {fname}", "shell"),
                step("C · Roll the pods and check",
                     "The rollout starts new pods with the new file; a pod whose configuration is wrong does not become ready and "
                     "the old pods keep serving. Test the file first in a throw-away pod of the same image if you can.",
                     f"kubectl -n {ns} rollout restart deployment <name>\nkubectl -n {ns} rollout status deployment <name>\n"
                     f"kubectl -n {ns} exec deploy/<name> -c {pc} -- {test}", "shell")]
        never = f"kubectl exec … vi {conf}"
    else:
        first = step("A · Copy the configuration out of the container",
                     f"This {server} runs in the container {name}" + (f" (image {c['image']})" if c.get("image") else "") + ". Take its current "
                     f"configuration as the starting point and keep the copy in a folder on the host that is backed up, next to your "
                     f"compose file.",
                     f"sudo {rt} cp {name}:{conf} ./{fname}", "shell")
        last = [step("B · Give the changed file back as a mounted file",
                     f"A file mounted from the host replaces {conf} every time the container is created, so the change survives "
                     f"restarts, re-creation and image updates. With Compose add the volume to the service; with {rt} run add the -v "
                     f"option to the command that starts the container. (Alternative: build your own image with COPY {fname} {conf} "
                     f"and use that image.)",
                     f"# docker-compose.yml, under the service:\n#   volumes:\n#     - ./{fname}:{conf}:ro\n\n"
                     f"# or: {rt} run … -v \"$PWD/{fname}:{conf}:ro\" …", "shell"),
                step("C · Test the file, then recreate the container",
                     "Test the changed file with the same image before the running container is touched; recreate only when the test "
                     "passes. A reload is not enough the first time: the mount is added when the container is created.",
                     f"sudo {rt} run --rm -v \"$PWD/{fname}:{conf}:ro\" {c.get('image') or '<image>'} {test}\n\n"
                     f"sudo docker compose up -d {name}        # Compose\n# or stop, remove and start the container again with the -v option", "shell")]
        never = f"{rt} exec … vi {conf}"
    via = c.get("via")
    out = dict(g)
    out["steps"] = [first] + inner + last
    out["container"] = {"label": c.get("label"), "kubernetes": k8s, "runtime": c.get("runtime"), "via": via, "log_path": c.get("log_path")}
    out["purpose"] = g["purpose"] + (f" This server runs in a {'Kubernetes pod' if k8s else 'container'}: the steps below make the change "
                                     f"permanent. Do not edit the file inside the running container ({never}) - that copy is thrown away "
                                     f"when the container is recreated.")
    out["confirm"] = ("After the container is recreated the agent finds it again within 5 minutes and reads the new log format; the status of "
                      "this log turns green (ok). " + (
                          "The access log goes to the container's standard output; the agent reads it from the runtime's log file on this host, "
                          "nothing has to be mounted for that." if via in ("stdout", "stderr") else
                          "The access log is a file inside the container; the agent reads it through the container's file system."))
    return out


def web_state(status: Optional[str]) -> str:
    return WEB_STATE.get(status or "", "red")


def web_component(src: dict, agent_os: Optional[str] = None) -> dict:
    det = src.get("detail") or {}
    cfg = det.get("config") or {}
    fam = family(cfg.get("os") or agent_os, cfg.get("distro"), cfg.get("distro_like"))
    server = (src.get("engine") or "nginx").lower()
    cur = {"log_path": src.get("name"), "format": det.get("format"), "config": cfg, "site": src.get("site")}
    if server == "iis":
        fam = "windows"
    g = (nginx_guide if server == "nginx" else iis_guide if server == "iis" else apache_guide)(fam, cur)
    cont = cfg.get("container")
    if cont:                                                   # v9.6.6: the permanent way for a container / pod
        cur["log_path"] = cont.get("log_path") or cur["log_path"]
        g = container_guide((nginx_guide if server == "nginx" else apache_guide)("debian", cur), server, cfg)
    return {"id": f"web|{src['agent_name']}|{src['name']}", "anchor": anchor("web", src["agent_name"], src["name"]),
            "kind": "web", "engine": server, "agent_name": src["agent_name"],
            "title": f"{WEB_TITLE.get(server, 'Apache httpd')} · {src['agent_name']}" + (f" · {src.get('site')}" if server == "iis" and src.get("site") else ""),
            "subtitle": src.get("name"), "status": src.get("status"), "state": web_state(src.get("status")),
            "hint": src.get("hint"), "updated_at": src.get("updated_at"),
            "current": {"log_path": src.get("name"), "site": src.get("site"), "format": det.get("format"),
                        "format_def": cfg.get("format_def") or (cfg.get("elf_fields") if server == "iis" else None), "config_file": cfg.get("file"), "context": cfg.get("context"),
                        "directive": cfg.get("directive"), "conf_path": cfg.get("conf_path"), "version": cfg.get("version"),
                        "os_name": cfg.get("os_name") or FAMILY_LABEL[fam], "lines": det.get("lines"), "parsed": det.get("parsed"),
                        "fields": web_fields(src), "modules": cfg.get("modules")},
            "configure": ({"supported": False, "component": server, "agent_name": src["agent_name"], "service_name": None, "container": True,
                           "what": "RADIS does not change files inside a container: the change would be lost when the container is "
                                   "recreated. Follow the steps below once; they make it permanent"}
                          if cont else configure_info("web", server, src["agent_name"], file=cfg.get("conf_path"))),
            "container": ({"label": cont.get("label"), "name": cont.get("name"), "runtime": cont.get("runtime"), "image": cont.get("image"),
                           "kubernetes": bool(cont.get("kubernetes")), "namespace": cont.get("namespace"), "pod": cont.get("pod"),
                           "via": cont.get("via"), "log_path": cont.get("log_path")} if cont else None),
            "guide": g}


def db_component(src: dict, agent_os: Optional[str] = None) -> dict:
    det = src.get("detail") or {}
    conn = det.get("conn") or {}
    fam = family(conn.get("os") or agent_os)
    eng = (src.get("engine") or "").lower()
    builder = GUIDES.get(eng) or postgresql_guide
    st = src.get("status")
    return {"id": f"db|{src['agent_name']}|{src['name']}", "anchor": anchor("db", src["agent_name"], src["name"]),
            "kind": "db", "engine": eng, "agent_name": src["agent_name"],
            "title": f"{builder(fam)['title']} · {src['name']}", "subtitle": f"on {src['agent_name']}",
            "status": st, "state": "green" if st == "ok" else ("amber" if st == "partial" else "red"),
            "hint": src.get("hint"), "updated_at": src.get("updated_at"),
            "current": {"service_name": src.get("name"), "user": conn.get("user"), "dbname": conn.get("dbname"),
                        "detail": det.get("detail"), "os_name": FAMILY_LABEL[fam]},
            "configure": configure_info("db", eng, src["agent_name"], src.get("name")),
            "guide": builder(fam, {"conn": conn, "engine": eng})}


def anchor(*parts: str) -> str:
    import re
    return "setup-" + re.sub(r"[^a-z0-9]+", "-", "-".join(parts).lower()).strip("-")[:120]


# ── read the database ──────────────────────────────────────────────────────────
async def build(db, agent: Optional[str] = None) -> dict:
    """The Setup page: detected components (with what they log now and the exact change),
    plus the reference guides for every component and OS family."""
    from sqlalchemy import select, func
    from apm import queries as Q
    from apm.queries import W, G
    from models.agent_model import Agents
    from models.appserver_events_model import AppServerEvents
    from models.waf_model import WafGateways

    srcs = await Q.sources(db, agent)
    os_of: dict[str, str] = {}
    try:
        for name, os_ in (await db.execute(select(Agents.agent_name, Agents.os))).all():
            os_of[name] = os_ or ""
    except Exception:                                            # noqa: BLE001
        await db.rollback()
    comps: list[dict] = []
    for s in srcs:
        if s["kind"] == "web" and s.get("engine") != "weblogic":    # v9.7.0: a WebLogic access log belongs to the WebLogic component
            comps.append(web_component(s, os_of.get(s["agent_name"])))
    for s in srcs:
        if s["kind"] == "db":
            comps.append(db_component(s, os_of.get(s["agent_name"])))

    # app servers seen by the inspector, and the app logs the evidence capture found
    app_logs: dict[str, list] = {}
    for s in srcs:
        if s["kind"] == "log" and s["engine"] == "app":
            app_logs.setdefault(s["agent_name"], []).append(s)
    since = Q.now() - timedelta(days=7)
    apps = []
    try:
        q = (select(AppServerEvents.agent_name, AppServerEvents.server, AppServerEvents.service_name,
                    AppServerEvents.exe_path)
             .where(AppServerEvents.timestamp >= since)
             .distinct(AppServerEvents.agent_name, AppServerEvents.service_name)
             .order_by(AppServerEvents.agent_name, AppServerEvents.service_name, AppServerEvents.timestamp.desc()))
        if agent:
            q = q.where(AppServerEvents.agent_name == agent)
        apps = (await db.execute(q)).all()
    except Exception:                                            # noqa: BLE001
        await db.rollback()
    up_agents = set()
    try:
        r = Q.R
        up_agents = {a for (a,) in (await db.execute(select(r.agent_name).where(r.timestamp >= Q.now() - timedelta(days=1),
                                                                                r.up_n > 0).distinct())).all()}
    except Exception:                                            # noqa: BLE001
        await db.rollback()
    for a, server, svc, exe in apps:
        srv = (server or "wildfly").lower()
        fam = family(os_of.get(a))
        logs = app_logs.get(a, [])
        access = [x for x in logs if (x.get("detail") or {}).get("kind") == "app_access" and x["status"] == "ok"]
        home = None
        if exe and "/bin/" in exe.replace("\\", "/"):
            home = exe.replace("\\", "/").rsplit("/bin/", 1)[0]
        builder = tomcat_guide if srv == "tomcat" else weblogic_guide if srv == "weblogic" else wildfly_guide
        if srv == "weblogic" and exe is None:
            home = None
        state = "green" if access else ("amber" if a in up_agents else "red")
        comps.append({"id": f"app|{a}|{svc}", "anchor": anchor("app", a, svc), "kind": "app", "engine": srv, "agent_name": a,
                      "title": f"{srv.title()} · {svc}", "subtitle": f"on {a}", "status": "ok" if access else "partial",
                      "state": state,
                      "hint": None if access else (
                          "App time is derived from the web server's upstream_response_time; add the access log below to "
                          "measure it on the app server itself (needed behind Apache)." if a in up_agents else
                          "No app-server timing yet: no access log with app_ms, and no web server on this host logs "
                          "upstream_response_time."),
                      "current": {"access_logs": [x["name"] for x in access],
                                  "logs": [{"path": x["name"], "status": x["status"], "kind": (x.get("detail") or {}).get("kind")}
                                           for x in logs],
                                  "web_upstream_timing": a in up_agents, "os_name": FAMILY_LABEL[fam]},
                      "configure": configure_info("app", srv, a, svc),
                      "guide": builder(fam, {"home": home})})

    # v9.1: Oracle Forms & Reports (reported by the agent's apm_forms collector as sources of kind "forms")
    for s in srcs:
        if s["kind"] != "forms":
            continue
        fam = family(os_of.get(s["agent_name"]))
        what = (s.get("engine") or "forms").lower()
        builder = reports_guide if what == "reports" else forms_guide
        st = s.get("status")
        state = "green" if st == "ok" else ("grey" if st == "idle" else "amber" if st == "no_url" else "red")
        comps.append({"id": f"forms|{s['agent_name']}|{what}", "anchor": anchor("forms", s["agent_name"], what),
                      "kind": "forms", "engine": what, "agent_name": s["agent_name"],
                      "title": f"{'Oracle Reports Server' if what == 'reports' else 'Oracle Forms'} · {s['agent_name']}",
                      "subtitle": s.get("name"), "status": st, "state": state, "hint": s.get("hint"),
                      "updated_at": s.get("updated_at"),
                      "current": {"detail": (s.get("detail") or {}).get("detail"), "os_name": FAMILY_LABEL[fam]},
                      "configure": configure_info("forms", what, s["agent_name"]),
                      "guide": builder(fam)})

    # WAF gateways and whether their request ids reach a web-server log
    gws = []
    try:
        gws = (await db.execute(select(WafGateways.name, WafGateways.status, WafGateways.last_seen))).all()
    except Exception:                                            # noqa: BLE001
        await db.rollback()
    if gws and not agent:
        day = Q.now() - timedelta(days=1)
        web_rid = (await db.execute(select(func.count()).select_from(W).where(W.timestamp >= day,
                                                                               W.request_id.isnot(None)))).scalar() or 0
        for name, st, seen in gws:
            joined = (await db.execute(select(func.count()).select_from(G).join(W, W.request_id == G.request_id)
                                       .where(G.gateway_name == name, G.timestamp >= day,
                                              W.timestamp >= day - timedelta(minutes=5), G.request_id.isnot(None)))).scalar() or 0
            gw_n = (await db.execute(select(func.count()).select_from(G).where(G.gateway_name == name,
                                                                               G.timestamp >= day))).scalar() or 0
            ok = joined > 0
            comps.append({"id": f"waf|{name}", "anchor": anchor("waf", name), "kind": "waf", "engine": "waf",
                          "agent_name": name, "title": f"WAF gateway · {name}", "subtitle": st or "",
                          "status": "ok" if ok else ("partial" if gw_n else st or "pending"),
                          "state": "green" if ok else ("amber" if gw_n else "grey"),
                          "hint": None if ok else (
                              "Gateway requests are recorded, but none of their request ids appear in a web-server log: "
                              "the origin does not log the X-Request-ID the gateway sends." if gw_n and web_rid else
                              "Gateway requests are recorded; the web-server logs carry no request id yet." if gw_n else
                              "No request timings from this gateway in the last 24 h."),
                          "current": {"gateway_requests_24h": int(gw_n), "joined_24h": int(joined),
                                      "web_samples_with_id_24h": int(web_rid), "last_seen": Q._iso(seen)},
                          "configure": configure_info("waf", "waf", name),
                          "guide": waf_guide("rhel")})
    order = {"red": 0, "amber": 1, "grey": 2, "green": 3}
    kind_order = {"web": 0, "app": 1, "forms": 2, "db": 3, "waf": 4}
    comps.sort(key=lambda c: (order.get(c["state"], 9), kind_order.get(c["kind"], 9), c["title"]))
    return {"components": comps, "reference": reference(),
            "summary": {k: sum(1 for c in comps if c["state"] == k) for k in ("red", "amber", "grey", "green")},
            "families": FAMILY_LABEL, "configurable": CONFIGURABLE,
            "configure_servers": [{"component": k, "label": lbl, "what": CONFIGURABLE[k], "needs_restart": k in NEEDS_RESTART,
                                   "file_example": FILE_EXAMPLES.get(k)} for k, lbl in CONFIGURE_SERVERS],
            "agents": sorted(os_of)}
