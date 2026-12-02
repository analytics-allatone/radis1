"""
collectors/apm_configure_web.py - where the web / app servers are and which files hold
their access-log settings, on Linux, Windows and Unix (v9.5.2).

`apm_configure` (apm_configure.py) calls plan(component, args) and gets back

    {"main": <main configuration file>, "files": {path: (old text, new text)},
     "notes": [...], "ctx": {...how to test / reload...}, "candidates": [...],
     "modules": [...Debian a2enmod names to enable on apply...]}

or {"error": ..., "hint": ..., "candidates": [...]} when nothing was found.

    nginx     the running master's -c / -p, else `nginx -V` (--conf-path, --prefix; -p <exe dir>
              on Windows), else the usual places. The main file gets the request-id map and
              log_format guardlynx; every included file gets its access_log switched
              (stream { } logs are left alone).
    apache    Apache httpd and what is built on it (Oracle HTTP Server, IBM HTTP Server): the
              running process' -f / -d, else `apachectl -V` (HTTPD_ROOT, SERVER_CONFIG_FILE),
              else the usual places. Include / IncludeOptional are followed. mod_headers and
              mod_unique_id are switched on (commented LoadModule lines, a2enmod on Debian);
              the RequestHeader line sits in <IfModule> so a missing module never breaks the
              syntax test.
    tomcat    -Dcatalina.base of the running JVM, CATALINA_BASE / CATALINA_HOME, the usual
              places; server.xml gets an AccessLogValve (prefix apm_access) in every <Host>.
    wildfly / jboss   -Djboss.server.base.dir / -Djboss.home.dir of the running JVM, JBOSS_HOME,
              the usual places; standalone*.xml / domain.xml: undertow access-log +
              record-request-start-time (WildFly, EAP 7+), <access-log> in every
              <virtual-server> (JBoss AS 7 / EAP 6 web subsystem).

Every message is ASCII (Windows consoles, the agent's log).
"""
from __future__ import annotations

import fnmatch
import glob
import os
import time
import re
import shutil
import subprocess
from typing import Any, Callable, Dict, List, Optional, Tuple

IS_WIN = os.name == "nt"
MARK = "# added by RADIS APM setup"
MAX_FILES = 400
MAX_BYTES = 4 * 1024 * 1024
WEB_COMPONENTS = ("nginx", "apache", "tomcat", "wildfly", "jboss")
ALIASES = {"httpd": "apache", "apache2": "apache", "ohs": "apache", "ihs": "apache", "eap": "wildfly"}

NGINX_EXE_GLOBS = ("/usr/sbin/nginx", "/usr/local/sbin/nginx", "/usr/local/nginx/sbin/nginx", "/opt/nginx/sbin/nginx",
                   "/usr/local/openresty/nginx/sbin/nginx", "/opt/homebrew/bin/nginx", "/usr/local/bin/nginx",
                   "/opt/freeware/sbin/nginx", "C:/nginx/nginx.exe", "C:/nginx*/nginx.exe", "C:/tools/nginx*/nginx.exe",
                   "C:/Program Files/nginx*/nginx.exe")
NGINX_CONF_GLOBS = ("/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf", "/usr/local/etc/nginx/nginx.conf",
                    "/opt/nginx/conf/nginx.conf", "/usr/local/openresty/nginx/conf/nginx.conf",
                    "/opt/homebrew/etc/nginx/nginx.conf", "/opt/freeware/etc/nginx/nginx.conf",
                    "C:/nginx/conf/nginx.conf", "C:/nginx*/conf/nginx.conf", "C:/tools/nginx*/conf/nginx.conf",
                    "C:/Program Files/nginx*/conf/nginx.conf")
APACHE_EXE_GLOBS = ("/usr/sbin/httpd", "/usr/sbin/apache2", "/usr/local/apache2/bin/httpd", "/usr/local/sbin/httpd",
                    "/opt/freeware/sbin/httpd", "/usr/IBM/HTTPServer/bin/httpd", "/opt/IBM/HTTPServer/bin/httpd",
                    "/usr/HTTPServer/bin/httpd", "/usr/apache2/2.4/bin/httpd", "/opt/homebrew/bin/httpd",
                    "C:/Apache24/bin/httpd.exe", "C:/Apache2*/bin/httpd.exe", "C:/xampp/apache/bin/httpd.exe",
                    "C:/wamp64/bin/apache/apache*/bin/httpd.exe", "C:/Program Files/Apache24/bin/httpd.exe",
                    "C:/Program Files/Apache Software Foundation/Apache2*/bin/httpd.exe",
                    "C:/Program Files/IBM/HTTPServer/bin/httpd.exe", "C:/Program Files (x86)/Apache*/**/bin/httpd.exe")
APACHE_CONF_GLOBS = ("/etc/httpd/conf/httpd.conf", "/etc/apache2/apache2.conf", "/etc/apache2/httpd.conf",
                     "/etc/apache2/2.4/httpd.conf", "/usr/local/apache2/conf/httpd.conf", "/usr/local/etc/apache24/httpd.conf",
                     "/usr/local/etc/apache2/httpd.conf", "/opt/freeware/etc/httpd/conf/httpd.conf",
                     "/usr/IBM/HTTPServer/conf/httpd.conf", "/opt/IBM/HTTPServer/conf/httpd.conf",
                     "/usr/HTTPServer/conf/httpd.conf", "/opt/homebrew/etc/httpd/httpd.conf",
                     "C:/Apache24/conf/httpd.conf", "C:/Apache2*/conf/httpd.conf", "C:/xampp/apache/conf/httpd.conf",
                     "C:/wamp64/bin/apache/apache*/conf/httpd.conf", "C:/Program Files/Apache24/conf/httpd.conf",
                     "C:/Program Files/Apache Software Foundation/Apache2*/conf/httpd.conf",
                     "C:/Program Files/IBM/HTTPServer/conf/httpd.conf")
TOMCAT_GLOBS = ("/etc/tomcat*/server.xml", "/var/lib/tomcat*/conf/server.xml", "/opt/tomcat*/conf/server.xml",
                "/opt/apache-tomcat*/conf/server.xml", "/usr/share/tomcat*/conf/server.xml",
                "/usr/local/tomcat*/conf/server.xml", "/usr/local/apache-tomcat*/conf/server.xml",
                "/opt/*/tomcat*/conf/server.xml", "/home/*/apache-tomcat*/conf/server.xml",
                "C:/Program Files/Apache Software Foundation/Tomcat*/conf/server.xml", "C:/tomcat*/conf/server.xml",
                "C:/apache-tomcat*/conf/server.xml", "C:/Program Files/Tomcat*/conf/server.xml",
                "C:/Program Files (x86)/Apache Software Foundation/Tomcat*/conf/server.xml")
JBOSS_GLOBS = ("/opt/wildfly*/standalone/configuration/standalone*.xml", "/opt/jboss*/standalone/configuration/standalone*.xml",
               "/opt/*/standalone/configuration/standalone*.xml", "/usr/share/wildfly*/standalone/configuration/standalone*.xml",
               "/opt/rh/eap*/root/usr/share/wildfly/standalone/configuration/standalone*.xml",
               "/usr/local/wildfly*/standalone/configuration/standalone*.xml",
               "/home/*/wildfly*/standalone/configuration/standalone*.xml",
               "/home/*/jboss*/standalone/configuration/standalone*.xml",
               "C:/wildfly*/standalone/configuration/standalone*.xml", "C:/jboss*/standalone/configuration/standalone*.xml",
               "C:/Program Files/wildfly*/standalone/configuration/standalone*.xml",
               "C:/Program Files/jboss*/standalone/configuration/standalone*.xml",
               "C:/EAP*/standalone/configuration/standalone*.xml")

TOMCAT_PATTERN = '%h %l %u %t &quot;%r&quot; %s %b app_ms=%{ms}T rid=%{X-Request-ID}i'
TOMCAT_PATTERN_OLD = '%h %l %u %t &quot;%r&quot; %s %b app_ms=%D rid=%{X-Request-ID}i'      # Tomcat 7 / 8.0: %D is ms
UNDERTOW_PATTERN = '%h %l %u %t &quot;%r&quot; %s %b app_ms=%D rid=%{i,X-Request-ID}'
JBOSSWEB_PATTERN = '%h %l %u %t &quot;%r&quot; %s %b app_ms=%D rid=%{X-Request-ID}i'


# -- helpers ------------------------------------------------------------------------
def run(args: List[str], timeout: float = 30.0, cwd: Optional[str] = None, env: Optional[dict] = None) -> Tuple[bool, str]:
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, cwd=cwd or None, env=env or None,
                           errors="replace")
        return p.returncode == 0, ((p.stdout or "") + (p.stderr or "")).strip()[-2000:]
    except FileNotFoundError:
        return False, f"{args[0]}: not found"
    except subprocess.TimeoutExpired:
        return False, f"{args[0]}: timed out"
    except OSError as e:
        return False, str(e)


def procs(match: Callable[[str, str], bool]) -> List[Dict[str, Any]]:
    """Running processes for which match(name, command line) is true (both lower case)."""
    out: List[Dict[str, Any]] = []
    try:
        import psutil
    except Exception:                                            # noqa: BLE001
        return out
    for p in psutil.process_iter(["name", "exe", "cmdline", "pid", "ppid"]):
        try:
            cmd = [str(c) for c in (p.info.get("cmdline") or [])]
            name = (p.info.get("name") or "").lower()
            if not match(name, " ".join(cmd).lower()):
                continue
            d: Dict[str, Any] = {"name": name, "exe": p.info.get("exe") or None, "cmdline": cmd, "pid": p.info.get("pid"),
                                 "ppid": p.info.get("ppid")}
            try:
                d["cwd"] = p.cwd()
            except Exception:                                    # noqa: BLE001
                d["cwd"] = None
            try:
                d["env"] = dict(p.environ())
            except Exception:                                    # noqa: BLE001
                d["env"] = None
            out.append(d)
        except Exception:                                        # noqa: BLE001
            continue
    return out


def expand(patterns) -> List[str]:
    """Existing files for the glob patterns, in pattern order (newest version first inside one pattern)."""
    out: List[str] = []
    for pat in patterns:
        hits = sorted(glob.glob(pat, recursive="**" in pat), reverse=True) if any(c in pat for c in "*?[") else [pat]
        for h in hits:
            if os.path.isfile(h) and h not in out:
                out.append(h)
    return out


def which(*names: str, extra=()) -> Optional[str]:
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    hits = [h for h in expand(extra) if os.access(h, os.X_OK)]
    return hits[0] if hits else None


CRLF: set = set()          # files read with Windows line ends: planned as LF text, written back as CRLF


def read(path: str) -> Optional[str]:
    """The file as LF text (None when unreadable / too big); CRLF files are remembered in CRLF."""
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "r", encoding="utf-8", errors="replace", newline="") as f:
            text = f.read()
    except OSError:
        return None
    if "\r\n" in text:
        CRLF.add(path)
        return text.replace("\r\n", "\n")
    CRLF.discard(path)
    return text


def real(path: str) -> str:
    try:
        return os.path.realpath(path)
    except OSError:
        return os.path.abspath(path)


def mask_comments(text: str) -> str:
    """The text with every #-comment replaced by spaces (same length), quotes respected."""
    out, q, i, n = list(text), None, 0, len(text)
    while i < n:
        c = text[i]
        if q:
            if c == "\\":
                i += 2
                continue
            if c == q:
                q = None
        elif c in "'\"":
            q = c
        elif c == "#":
            j = text.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
            continue
        elif c == "\n":
            q = None
        i += 1
    return "".join(out)


def block_ranges(masked: str, name: str) -> List[Tuple[int, int]]:
    """[(start, end)] of every `name { ... }` block in comment-masked nginx text."""
    out = []
    for m in re.finditer(rf"(?:^|[;{{}}\s]){re.escape(name)}\s*\{{", masked):
        depth, i = 1, m.end()
        while i < len(masked) and depth:
            if masked[i] == "{":
                depth += 1
            elif masked[i] == "}":
                depth -= 1
            i += 1
        out.append((m.start(), i))
    return out


def inside(pos: int, ranges) -> bool:
    return any(a <= pos < b for a, b in ranges)


def jvm_props(cmdline: List[str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for a in cmdline:
        if a.startswith("-D") and "=" in a:
            k, v = a[2:].split("=", 1)
            out[k] = v.strip('"')
    return out


def version_tuple(v: Optional[str]) -> Tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:3])


def not_found(what: str, tried, hint: str, candidates=()) -> Dict[str, Any]:
    return {"error": f"{what} not found on this agent", "candidates": list(candidates),
            "hint": hint + (" Looked in: " + ", ".join(list(tried)[:6]) + "." if tried else "")}


# -- nginx --------------------------------------------------------------------------
_HTTP_OPEN = re.compile(r"^([ \t]*)http\s*\{", re.M)
_NGX_INCLUDE = re.compile(r"(?:^|[;{}])\s*include\s+([^;]+);", re.M)
_NGX_FORMAT = re.compile(r"(?:^|[;{}])\s*log_format\s+(\S+)", re.M)


def nginx_locate(explicit: Optional[str] = None) -> Dict[str, Any]:
    running = procs(lambda n, c: n.startswith("nginx") or c.startswith("nginx: master"))
    master = next((p for p in running if "master" in " ".join(p["cmdline"]).lower()), running[0] if running else None)
    exe = (master or {}).get("exe")
    if not exe or not os.path.isfile(exe):
        exe = which("nginx", "nginx.exe", extra=NGINX_EXE_GLOBS)
    cmd = " ".join((master or {}).get("cmdline") or [])
    m = re.search(r"(?:^|\s)-c\s+(\"[^\"]+\"|\S+)", cmd)
    cmd_conf = m.group(1).strip('"') if m else None
    m = re.search(r"(?:^|\s)-p\s+(\"[^\"]+\"|\S+)", cmd)
    prefix = m.group(1).strip('"') if m else None
    if not prefix and IS_WIN and exe:
        prefix = os.path.dirname(exe) + os.sep                  # Windows: conf/ and logs/ are relative to the exe
    base = [exe] + (["-p", prefix] if prefix else []) if exe else []
    version, conf = None, None
    if exe:
        _, out = run(base + ["-V"], cwd=prefix if IS_WIN else None)
        m = re.search(r"nginx/([\d.]+)", out)
        version = m.group(1) if m else None
        m = re.search(r"--conf-path=(\S+)", out)
        conf = m.group(1) if m else None
        pre = re.search(r"--prefix=(\S+)", out)
        root = prefix or (pre.group(1) if pre and pre.group(1) not in (".", "./") else os.path.dirname(exe))
        if not conf:
            conf = os.path.join(root, "conf", "nginx.conf")
        elif not os.path.isabs(conf):
            conf = os.path.normpath(os.path.join(root, conf))
    default_conf = conf if conf and os.path.isfile(conf) else None
    if cmd_conf:
        if not os.path.isabs(cmd_conf):
            cmd_conf = os.path.normpath(os.path.join(prefix or (master or {}).get("cwd") or "", cmd_conf))
        if os.path.isfile(cmd_conf):
            conf = cmd_conf
    cands = [c for c in ([conf] if conf and os.path.isfile(conf) else []) + expand(NGINX_CONF_GLOBS)]
    cands = list(dict.fromkeys(cands))
    main = explicit or (cands[0] if cands else None)
    if main and base and (cmd_conf or explicit) and real(main) != real(default_conf or ""):
        base = base + ["-c", os.path.abspath(main)]
    return {"exe": exe, "prefix": prefix, "base": base, "main": main, "version": version, "running": bool(running),
            "candidates": cands, "tried": list(NGINX_CONF_GLOBS)}


def nginx_files(main: str) -> Tuple[Dict[str, str], set, List[str]]:
    """({real path: text} of the main file and everything it includes, the files that belong to a
    stream { } block, the include patterns as absolute globs)."""
    files: Dict[str, str] = {}
    stream: set = set()
    patterns: List[str] = []
    base = os.path.dirname(os.path.abspath(main))

    def walk(path: str, in_stream: bool):
        rp = real(path)
        if rp in files or len(files) >= MAX_FILES:
            if in_stream:
                stream.add(rp)
            return
        text = read(rp)
        if text is None:
            return
        files[rp] = text
        if in_stream:
            stream.add(rp)
        masked = mask_comments(text)
        sr = block_ranges(masked, "stream")
        for m in _NGX_INCLUDE.finditer(masked):
            pat = m.group(1).strip().strip("'\"")
            if not os.path.isabs(pat):
                pat = os.path.join(base, pat)
            patterns.append(pat)
            for h in sorted(glob.glob(pat)):
                if os.path.isfile(h):
                    walk(h, in_stream or inside(m.start(1), sr))
    walk(main, False)
    return files, stream, patterns


def plan_nginx_set(args: dict, planner, switcher) -> Dict[str, Any]:
    """planner(text) -> (text, notes): the main file (map + log_format + access_log);
    switcher(text, skip) -> (text, n): access_log only, for the included files."""
    ctx = nginx_locate(args.get("file"))
    main = ctx["main"]
    if not main or not os.path.isfile(main):
        return {**not_found("nginx.conf", ctx["tried"], "Type the path of the main nginx configuration file "
                                                         "(`nginx -V` shows --conf-path; `nginx -t` prints the file it tests).",
                            ctx["candidates"]), "ctx": ctx}
    files, stream, patterns = nginx_files(main)
    main_r = real(main)
    if main_r not in files:
        return {"error": f"{main} cannot be read by the agent", "hint": "Run the agent as root / SYSTEM.", "ctx": ctx}
    stream_formats: set = set()
    for p, t in files.items():
        mk = mask_comments(t)
        rng = [(0, len(t))] if p in stream else block_ranges(mk, "stream")
        stream_formats |= {m.group(1) for m in _NGX_FORMAT.finditer(mk) if inside(m.start(1), rng)}
    defined = [p for p, t in files.items() if re.search(r"log_format\s+guardlynx\b", mask_comments(t)) and p not in stream]
    holder = main_r if _HTTP_OPEN.search(mask_comments(files[main_r])) else next(
        (p for p, t in files.items() if p not in stream and _HTTP_OPEN.search(mask_comments(t))), main_r)
    out: Dict[str, Tuple[str, str]] = {}
    notes: List[str] = []
    switched = 0
    use_planner = not defined or holder in defined
    if not use_planner:
        notes.append("log_format guardlynx already defined - kept")
    for p, old in files.items():
        if p in stream:
            continue
        if p == holder and use_planner:
            new, n0 = planner(old)
            for n in n0:
                m = re.match(r"(\d+) access_log directive", n)
                if m:
                    switched += int(m.group(1))
                elif not n.startswith("every access_log already"):
                    notes.append(n)
        else:
            new, n = switcher(old, stream_formats)
            switched += n
        if new != old:
            out[p] = (old, new)
    notes.insert(1 if notes else 0, f"{switched} access_log directive(s) switched to the guardlynx format in "
                                    f"{len([p for p in out if p != holder]) + (1 if holder in out else 0)} file(s)"
                 if switched else "every access_log already uses guardlynx")
    if stream_formats:
        notes.append("stream { } access logs are left as they are (the guardlynx format is an http format)")
    ctx["patterns"] = patterns
    return {"main": main_r, "files": out, "all_files": sorted(files), "notes": notes, "ctx": ctx, "candidates": ctx["candidates"]}


def nginx_test(ctx: dict) -> Tuple[bool, str]:
    if not ctx.get("base"):
        return False, "the nginx binary was not found, so the change cannot be tested (put nginx on PATH or start nginx)"
    return run(ctx["base"] + ["-t"], cwd=ctx.get("prefix") if IS_WIN else None)


def nginx_reload(ctx: dict) -> Tuple[bool, str]:
    if not ctx.get("running"):
        return False, "nginx is not running: it reads the new configuration when it starts"
    if not IS_WIN and shutil.which("systemctl"):
        ok, _ = run(["systemctl", "is-active", "--quiet", "nginx"])
        if ok:
            ok, out = run(["systemctl", "reload", "nginx"])
            if ok:
                return True, "systemctl reload nginx"
    if not ctx.get("base"):
        return False, "nginx binary not found"
    ok, out = run(ctx["base"] + ["-s", "reload"], cwd=ctx.get("prefix") if IS_WIN else None)
    return ok, ("nginx -s reload" if ok else out)


# -- Apache httpd (and Oracle HTTP Server, IBM HTTP Server) -------------------------------
_AP_INCLUDE = re.compile(r'^[ \t]*Include(?:Optional)?[ \t]+("?)(.+?)\1[ \t]*$', re.I | re.M)
_AP_SERVERROOT = re.compile(r'^[ \t]*ServerRoot[ \t]+"?([^"\r\n]+?)"?[ \t]*$', re.I | re.M)
_AP_LOADMODULE_OFF = r'^([ \t]*)#[ \t]*(LoadModule[ \t]+{name}[ \t]+\S+.*)$'
_AP_CUSTOMLOG_ANY = re.compile(r'^[ \t]*(?:CustomLog|TransferLog)[ \t]+', re.I | re.M)
AP_MODULES = (("headers", "headers_module"), ("unique_id", "unique_id_module"))


def _is_httpd(name: str, cmd: str) -> bool:
    n = name[:-4] if name.endswith(".exe") else name
    return n in ("httpd", "apache2", "apache", "httpd.worker", "httpd.event", "httpd.prefork", "httpd-prefork", "httpd2")


def apache_locate(explicit: Optional[str] = None) -> Dict[str, Any]:
    running = procs(_is_httpd)
    pids = {p["pid"] for p in running}
    parent = next((p for p in running if p.get("ppid") not in pids), running[0] if running else None) or {}
    exe = parent.get("exe") if parent.get("exe") and os.path.isfile(parent["exe"]) else None
    cmd = parent.get("cmdline") or []
    cmd_f = cmd_d = None
    for i, a in enumerate(cmd[:-1]):
        if a == "-f":
            cmd_f = cmd[i + 1].strip('"')
        elif a == "-d":
            cmd_d = cmd[i + 1].strip('"')
    custom = bool(cmd_f or cmd_d)
    if not exe:
        exe = which("httpd", "apache2", "httpd.exe", extra=APACHE_EXE_GLOBS)
    ctl = None
    if not IS_WIN and not custom:
        near = [os.path.join(os.path.dirname(exe), n) for n in ("apachectl", "apache2ctl")] if exe else []
        std = exe and os.path.dirname(exe) in ("/usr/sbin", "/usr/bin", "/usr/local/sbin", "/usr/local/bin")
        ctl = (which("apache2ctl", "apachectl") if std or not exe else None) or next((n for n in near if os.access(n, os.X_OK)), None)
    env = parent.get("env") if custom or (not ctl and parent.get("env")) else None
    base = [ctl] if ctl else ([exe] if exe else [])
    if base and not ctl:
        if cmd_d:
            base += ["-d", cmd_d]
        if cmd_f:
            base += ["-f", cmd_f]
    vtxt = run(base + ["-V"], env=env)[1] if base else ""
    m = re.search(r"Apache/(\d+\.\d+(?:\.\d+)?)", vtxt)
    version = m.group(1) if m else None
    if not version:
        m = re.search(r"IBM_HTTP_Server/(\d+)", vtxt)
        if m:
            version = "2.2.8" if int(m.group(1)) < 9 else "2.4.12"
    hroot = re.search(r'HTTPD_ROOT="([^"]+)"', vtxt)
    hconf = re.search(r'SERVER_CONFIG_FILE="([^"]+)"', vtxt)
    root0 = cmd_d or (hroot.group(1) if hroot else None)
    conf = cmd_f or (hconf.group(1) if hconf else None)
    if conf and not os.path.isabs(conf):
        conf = os.path.normpath(os.path.join(root0 or parent.get("cwd") or "", conf))
    cands = list(dict.fromkeys(([conf] if conf and os.path.isfile(conf) else []) + expand(APACHE_CONF_GLOBS)))
    main = explicit or (cands[0] if cands else None)
    if explicit and base and not ctl and real(explicit) != real(conf or ""):
        base = [b for i, b in enumerate(base) if not (b == "-f" or (i and base[i - 1] == "-f"))] + ["-f", os.path.abspath(explicit)]
    elif explicit and ctl and conf and real(explicit) != real(conf) and exe:
        base = [exe, "-f", os.path.abspath(explicit)]           # another main file than the control script's
        env = parent.get("env")
    root = None
    if main and os.path.isfile(main):
        m = _AP_SERVERROOT.search(read(main) or "")
        root = m.group(1).strip() if m else None
        if not root:
            d = os.path.dirname(os.path.abspath(main))
            root = root0 if root0 and not explicit else (os.path.dirname(d) if os.path.basename(d).lower() == "conf" else d)
    root = root or root0
    if root and "${" in root:                                    # ServerRoot "${PRODUCT_HOME}" (Oracle HTTP Server)
        root = expand_vars(root, parent.get("env") or {})
    return {"exe": exe, "ctl": ctl, "base": base, "env": env, "main": main, "root": root, "version": version,
            "running": bool(running), "candidates": cands, "tried": list(APACHE_CONF_GLOBS),
            "debian": bool(shutil.which("a2enmod")) and os.path.isdir("/etc/apache2/mods-available")}


_AP_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_AP_DEFINE = re.compile(r'^[ \t]*Define[ \t]+(\S+)[ \t]+"?([^"\r\n]*?)"?[ \t]*$', re.I | re.M)
_PIPE_ROTATORS = ("odl_rotatelogs", "rotatelogs", "rotatelogs2", "rotatelogs.exe", "odl_rotatelogs.exe")
_OHS_RUNTIME = re.compile(r"^(?P<base>.*[\\/]config[\\/]fmwconfig[\\/]components[\\/]OHS)[\\/]instances[\\/](?P<name>[^\\/]+)(?P<rest>(?:[\\/].*)?)$")


def expand_vars(text: str, env: Optional[dict]) -> str:
    """${NAME} -> its value from the server's own environment / Define lines (v9.6.8: Oracle HTTP Server writes
    every path as ${ORACLE_INSTANCE}/.../${COMPONENT_NAME}/...). An unknown name is left as it is."""
    env = env or {}
    return _AP_VAR.sub(lambda m: str(env[m.group(1)]) if env.get(m.group(1)) not in (None, "") else m.group(0), text or "")


def apache_defines(text: str) -> Dict[str, str]:
    return {m.group(1): m.group(2) for m in _AP_DEFINE.finditer(text or "")}


def piped_log_file(spec: str, env: Optional[dict] = None) -> Optional[str]:
    """The file a piped CustomLog really writes, when the pipe is a log rotator:
        "||${PRODUCT_HOME}/bin/odl_rotatelogs ${ORACLE_INSTANCE}/servers/${COMPONENT_NAME}/logs/access_log 43200"
        "|/usr/bin/rotatelogs -l /var/log/httpd/access_log.%Y%m%d 86400"
    -> the path argument (variables expanded); None for any other program (its output cannot be followed)."""
    cmd = (spec or "").strip().strip('"').lstrip("|").strip()
    if cmd.startswith("$"):                                       # "|$ /path/rotatelogs ..." (run without a shell)
        cmd = cmd[1:].strip()
    parts = re.findall(r'"[^"]*"|\S+', expand_vars(cmd, env))
    if not parts or os.path.basename(parts[0].strip('"').replace("\\", "/")).lower() not in _PIPE_ROTATORS:
        return None
    args = [a.strip('"') for a in parts[1:]]
    i = 0
    while i < len(args) and args[i].startswith("-"):              # rotatelogs options; -n and -p take a value
        i += 2 if args[i] in ("-n", "-p", "-L") else 1
    return args[i] if i < len(args) and "${" not in args[i] else None


def rotated_current(path: str) -> str:
    """The file being written now for a rotator's base name: the name itself when it exists (odl_rotatelogs
    keeps it), a strftime pattern filled in for now, else the newest <name>.<suffix> (rotatelogs adds the
    start time of the period)."""
    if "%" in path:
        try:
            path = time.strftime(path)
        except ValueError:
            pass
    if os.path.isfile(path):
        return path
    sib = [f for f in glob.glob(glob.escape(path) + ".*") if os.path.isfile(f) and not f.endswith((".gz", ".bz2", ".zip", ".bak"))]
    return max(sib, key=lambda f: os.path.getmtime(f)) if sib else path


def ohs_staging_twin(path: str) -> Optional[str]:
    """Oracle HTTP Server in a WebLogic domain keeps every configuration file twice: the copy the server runs
    with (.../components/OHS/instances/<name>/) and the master copy (.../components/OHS/<name>/) that the
    Administration Server copies over it. -> the master file for a running copy, when it exists."""
    m = _OHS_RUNTIME.match(path or "")
    if not m:
        return None
    twin = os.path.join(m.group("base"), m.group("name")) + m.group("rest")
    return twin if os.path.isfile(twin) and real(twin) != real(path) else None


def apache_files(main: str, root: Optional[str], env: Optional[dict] = None) -> Tuple[Dict[str, str], List[str]]:
    files: Dict[str, str] = {}
    patterns: List[str] = []
    env_dir = {"${APACHE_CONFDIR}": root or "", "${APACHE_LOG_DIR}": "/var/log/apache2"}
    var_env = dict(env or {})

    def add_dir(d: str):
        for r, _, names in os.walk(d):
            for n in sorted(names):
                walk(os.path.join(r, n))

    def walk(path: str):
        rp = real(path)
        if rp in files or len(files) >= MAX_FILES:
            return
        text = read(rp)
        if text is None:
            return
        files[rp] = text
        var_env.update(apache_defines(text))
        for m in _AP_INCLUDE.finditer(text):
            pat = m.group(2).strip()
            for k, v in env_dir.items():
                pat = pat.replace(k, v)
            pat = expand_vars(pat, var_env)
            if not os.path.isabs(pat):
                pat = os.path.join(root or os.path.dirname(os.path.abspath(main)), pat)
            patterns.append(pat)
            if os.path.isdir(pat):
                patterns.append(os.path.join(pat, "*"))
                add_dir(pat)
                continue
            for h in sorted(glob.glob(pat)):
                if os.path.isdir(h):
                    add_dir(h)
                elif os.path.isfile(h):
                    walk(h)
    walk(main)
    return files, patterns


def apache_loaded(ctx: dict, files: Dict[str, str]) -> Dict[str, Optional[bool]]:
    """{headers, unique_id}: loaded now (httpd -M), else read from the LoadModule lines."""
    out: Dict[str, Optional[bool]] = {}
    ok, txt = run(ctx["base"] + ["-M"], env=ctx.get("env")) if ctx.get("base") else (False, "")
    known = ok and "_module" in txt
    for short, ident in AP_MODULES:
        if known:
            out[short] = ident in txt
        else:
            out[short] = any(re.search(rf"^[ \t]*LoadModule[ \t]+{ident}\b", t, re.I | re.M) for t in files.values())
    return out


def apache_block(version: Optional[str], log_format: str, rid: str, add_customlog: Optional[str]) -> str:
    v = version_tuple(version)
    lines = [MARK, log_format, "<IfModule headers_module>", "    <IfModule unique_id_module>"]
    if v and v < (2, 4, 7):                                      # setifempty arrived with 2.4.7
        lines += ['        SetEnvIf X-Request-ID "^$" guardlynx_no_rid',
                  '        RequestHeader set X-Request-ID "%{UNIQUE_ID}e" env=guardlynx_no_rid']
    else:
        lines.append("        " + rid)
    lines += ["    </IfModule>", "</IfModule>"]
    if add_customlog:
        lines.append(add_customlog)
    return "\n".join(lines)


def apache_insert(text: str, block: str) -> Tuple[str, str]:
    """Puts the block at server level: after the last top-level LoadModule / modules Include line,
    else at the end of the file. Returns (text, where)."""
    nl = "\r\n" if "\r\n" in text else "\n"
    block = block.replace("\n", nl)
    depth, pos, last = 0, 0, None
    for ln in text.splitlines(True):
        s = ln.strip()
        if s.startswith("</"):
            depth = max(0, depth - 1)
        elif s.startswith("<") and not s.startswith("<!"):
            depth += 1
        elif depth == 0 and re.match(r"(?i)(LoadModule\s|Include(Optional)?\s+\S*(conf\.modules\.d|mods-enabled))", s):
            last = pos + len(ln)
        pos += len(ln)
    if last is not None:
        head = text[:last] if text[:last].endswith(("\n", "\r")) else text[:last] + nl
        rest = text[last:]
        return head + nl + block + nl + ("" if rest.startswith(("\n", "\r")) or not rest else nl) + rest, "after the module lines"
    return text.rstrip("\r\n") + nl + nl + block + nl, "at the end of the file"


def plan_apache_set(args: dict, switcher, log_format: str, rid: str) -> Dict[str, Any]:
    """switcher(text) -> (text, n): CustomLog lines with a named format switched to guardlynx."""
    ctx = apache_locate(args.get("file"))
    main = ctx["main"]
    if not main or not os.path.isfile(main):
        return {**not_found("the Apache main configuration file (httpd.conf / apache2.conf)", ctx["tried"],
                            "Type its path (`apachectl -V` or `httpd -V` shows HTTPD_ROOT and SERVER_CONFIG_FILE; "
                            "Oracle HTTP Server: <domain>/config/fmwconfig/components/OHS/<instance>/httpd.conf).",
                            ctx["candidates"]), "ctx": ctx}
    main_r = real(main)
    files, patterns = apache_files(main_r, ctx.get("root"), ctx.get("env"))
    if main_r not in files:
        return {"error": f"{main} cannot be read by the agent", "hint": "Run the agent as root / SYSTEM.", "ctx": ctx}
    ctx["patterns"] = patterns
    new: Dict[str, str] = dict(files)
    notes: List[str] = []
    loaded = apache_loaded(ctx, files)
    a2: List[str] = []
    for short, ident in AP_MODULES:
        if loaded.get(short):
            continue
        pat = re.compile(_AP_LOADMODULE_OFF.format(name=ident), re.I | re.M)
        hit = next((p for p, t in new.items() if pat.search(t)), None)
        if hit:
            new[hit] = pat.sub(lambda m: m.group(1) + m.group(2), new[hit], count=1)
            notes.append(f"mod_{short} switched on (LoadModule {ident} uncommented in {hit})")
        elif ctx["debian"] and os.path.exists(f"/etc/apache2/mods-available/{short}.load"):
            a2.append(short)
        else:
            notes.append(f"mod_{short} is not loaded and no LoadModule line for it was found: the access log gets its "
                         f"timing, but Apache adds no request id until the module is installed")
    if a2:
        notes.append("on Apply: a2enmod " + " ".join(a2) + " (rollback runs a2dismod)")
    has_format = any(re.search(r"^[ \t]*LogFormat[ \t].*[ \t]guardlynx[ \t]*$", t, re.I | re.M) for t in new.values())
    any_log = any(_AP_CUSTOMLOG_ANY.search(t) for t in files.values())
    if has_format:
        notes.append("LogFormat guardlynx already defined - kept")
    else:
        add = None
        if not any_log:
            add = ("CustomLog ${APACHE_LOG_DIR}/access.log guardlynx" if ctx["debian"] else
                   'CustomLog "logs/access.log" guardlynx' if IS_WIN else 'CustomLog "logs/access_log" guardlynx')
            notes.append("no CustomLog found anywhere: one was added (" + add + ")")
        new[main_r], where = apache_insert(new[main_r], apache_block(ctx.get("version"), log_format, rid, add))
        notes.append(f"LogFormat guardlynx + RequestHeader X-Request-ID inserted {where} of {main_r}")
    n = 0
    for p in list(new):
        new[p], k = switcher(new[p])
        n += k
    notes.append(f"{n} CustomLog directive(s) switched to guardlynx" if n else
                 "no CustomLog with a named format left to switch (inline formats and piped logs are left alone)")
    out = {p: (files[p], t) for p, t in new.items() if t != files[p]}
    twins = 0
    for p in list(out):                                          # v9.6.8: Oracle HTTP Server - the master copy gets the same change
        twin = ohs_staging_twin(p)
        if not twin:
            continue
        t_old = read(twin)
        if t_old is None:
            notes.append(f"the master copy {twin} cannot be read: the Administration Server may put the old file back")
            continue
        if t_old == out[p][0]:
            t_new = out[p][1]
        else:                                                    # the two copies differ already: make the same edits on the master
            t_new = t_old
            if p == main_r and not re.search(r"^[ \t]*LogFormat[ \t].*[ \t]guardlynx[ \t]*$", t_new, re.I | re.M):
                t_new, _ = apache_insert(t_new, apache_block(ctx.get("version"), log_format, rid, None))
            t_new, _ = switcher(t_new)
        if t_new != t_old:
            out[real(twin)] = (t_old, t_new)
            twins += 1
    if twins:
        ctx["ohs"] = True
        notes.append(f"Oracle HTTP Server: the same change is written to the master copy ({twins} file(s) under "
                     f"components/OHS/<instance>/), so the Administration Server does not put the old file back")
    return {"main": main_r, "files": out, "all_files": sorted(files), "notes": notes, "ctx": ctx, "modules": a2,
            "candidates": ctx["candidates"]}


def apache_enable(mods: List[str]) -> Tuple[bool, str]:
    return run(["a2enmod", "-q"] + list(mods)) if mods else (True, "")


def apache_disable(mods: List[str]) -> Tuple[bool, str]:
    return run(["a2dismod", "-q", "-f"] + list(mods)) if mods else (True, "")


def apache_test(ctx: dict) -> Tuple[bool, str]:
    if not ctx.get("base"):
        return False, "apachectl / httpd was not found, so the change cannot be tested (put it on PATH or start Apache)"
    ok, out = run(ctx["base"] + ["-t"], env=ctx.get("env"))
    return ok, out or ("Syntax OK" if ok else "the syntax test failed")


def _win_service(exe: Optional[str]) -> Optional[str]:
    try:
        import psutil
        for s in psutil.win_service_iter():
            try:
                if exe and os.path.basename(exe).lower() in (s.binpath() or "").lower() and \
                        os.path.dirname(exe).lower() in (s.binpath() or "").lower():
                    return s.name()
            except Exception:                                    # noqa: BLE001
                continue
    except Exception:                                            # noqa: BLE001
        pass
    return None


def apache_reload(ctx: dict) -> Tuple[bool, str]:
    if not ctx.get("running"):
        return False, "Apache is not running: it reads the new configuration when it starts"
    if IS_WIN:
        if not ctx.get("exe"):
            return False, "httpd.exe not found"
        svc = _win_service(ctx["exe"])
        ok, out = run([ctx["exe"], "-k", "restart"] + (["-n", svc] if svc else []))
        return ok, (f"httpd -k restart{' -n ' + svc if svc else ''}" if ok else out)
    if shutil.which("systemctl") and ctx.get("ctl"):
        for unit in ("httpd", "apache2", "apache24"):
            if run(["systemctl", "is-active", "--quiet", unit])[0]:
                ok, out = run(["systemctl", "reload", unit])
                if ok:
                    return True, f"systemctl reload {unit}"
    if not ctx.get("base"):
        return False, "apachectl / httpd not found"
    ok, out = run(ctx["base"] + ["-k", "graceful"], env=ctx.get("env"))
    return ok, (" ".join(os.path.basename(b) if i == 0 else b for i, b in enumerate(ctx["base"])) + " -k graceful" if ok else out)


# -- Tomcat -----------------------------------------------------------------------------
def _java(match: Callable[[str], bool]) -> List[Dict[str, Any]]:
    return procs(lambda n, c: ("java" in n or "tomcat" in n or "jboss" in c or "catalina" in c) and match(c))


def tomcat_locate(explicit: Optional[str] = None) -> Dict[str, Any]:
    cands: List[str] = []
    home = None
    running = _java(lambda c: "catalina.base" in c or "org.apache.catalina.startup.bootstrap" in c)
    for p in running:
        pr = jvm_props(p["cmdline"])
        b = pr.get("catalina.base") or pr.get("catalina.home")
        home = home or pr.get("catalina.home") or b
        if b and os.path.isfile(os.path.join(b, "conf", "server.xml")):
            cands.append(os.path.join(b, "conf", "server.xml"))
    for p in procs(lambda n, c: n.startswith("tomcat") and n.endswith(".exe")):      # Windows service (Tomcat9.exe): no JVM arguments
        if p.get("exe"):
            b = os.path.dirname(os.path.dirname(p["exe"]))
            if os.path.isfile(os.path.join(b, "conf", "server.xml")):
                cands.append(os.path.join(b, "conf", "server.xml"))
                home = home or b
                running = running or [p]
    for k in ("CATALINA_BASE", "CATALINA_HOME"):
        b = os.environ.get(k)
        if b and os.path.isfile(os.path.join(b, "conf", "server.xml")):
            cands.append(os.path.join(b, "conf", "server.xml"))
            home = home or b
    cands = list(dict.fromkeys([real(c) for c in cands + expand(TOMCAT_GLOBS)]))
    main = explicit or (cands[0] if cands else None)
    version = None
    for h in filter(None, [home, os.path.dirname(os.path.dirname(main)) if main else None] + expand(
            ("/usr/share/tomcat*/RELEASE-NOTES",))):
        rn = h if h.endswith("RELEASE-NOTES") else os.path.join(h, "RELEASE-NOTES")
        m = re.search(r"Apache Tomcat Version (\d+\.\d+(?:\.\d+)?)", read(rn) or "") if os.path.isfile(rn) else None
        if m:
            version = m.group(1)
            break
    return {"main": main, "candidates": cands, "tried": list(TOMCAT_GLOBS), "running": bool(running), "version": version}


def plan_tomcat(text: str, version: Optional[str] = None) -> Tuple[str, List[str]]:
    """server.xml -> every <Host> gets the RADIS AccessLogValve (prefix apm_access); a valve
    already there is kept. Tomcat reads server.xml at start."""
    v = version_tuple(version)
    pattern = TOMCAT_PATTERN_OLD if v and v < (8, 5) else TOMCAT_PATTERN
    nl = "\r\n" if "\r\n" in text else "\n"
    plain = re.sub(r"<!--.*?-->", lambda m: " " * len(m.group(0)), text, flags=re.S)
    out, pos, n, hosts = [], 0, 0, 0
    for m in re.finditer(r"<Host\b([^>]*?)(/?)>", plain):
        hosts += 1
        if m.group(2):                                           # <Host ... />
            start = end = m.end()
            body, close = "", None
        else:
            end = plain.find("</Host>", m.end())
            if end < 0:
                continue
            body, close = plain[m.end():end], end
        if re.search(r'prefix\s*=\s*"apm_access"', body):
            continue
        ind = re.search(r"(?m)^([ \t]*)$", text[:m.start()].rsplit("\n", 1)[-1])
        ind = (ind.group(1) if ind else "      ") + "  "
        valve = (f'{ind}{MARK_XML}{nl}{ind}<Valve className="org.apache.catalina.valves.AccessLogValve" directory="logs"{nl}'
                 f'{ind}       prefix="apm_access" suffix=".log" renameOnRotate="true"{nl}'
                 f'{ind}       pattern="{pattern}" />{nl}')
        n += 1
        if close is None:
            out.append(text[pos:m.start()] + f"<Host{m.group(1).rstrip()}>{nl}{valve}{ind[:-2]}</Host>")
            pos = m.end()
        else:
            head = text[pos:close]
            tail_ws = re.search(r"[ \t]*$", head).group(0)
            head = head[:len(head) - len(tail_ws)]
            if not head.endswith("\n"):
                head += nl
            out.append(head + valve + tail_ws)
            pos = close
    out.append(text[pos:])
    new = "".join(out)
    notes = [f"AccessLogValve (logs/apm_access.log, app_ms + request id) added to {n} <Host>" if n else
             ("every <Host> already has the RADIS access-log valve" if hosts else "no <Host> element in this file")]
    if n:
        notes.append("RESTART required: Tomcat reads server.xml at start (Linux: systemctl restart tomcat / tomcat9 / tomcat10; "
                     "Windows: Restart-Service Tomcat9; tar.gz install: bin/shutdown then bin/startup)")
    return new, notes


MARK_XML = "<!-- added by RADIS APM setup -->"


def plan_tomcat_set(args: dict) -> Dict[str, Any]:
    ctx = tomcat_locate(args.get("file"))
    main = ctx["main"]
    if not main or not os.path.isfile(main):
        return {**not_found("Tomcat's server.xml", ctx["tried"], "Type its path (<CATALINA_BASE>/conf/server.xml).",
                            ctx["candidates"]), "ctx": ctx}
    main = real(main)
    old = read(main)
    if old is None:
        return {"error": f"{main} cannot be read by the agent", "hint": "Run the agent as root / SYSTEM.", "ctx": ctx}
    new, notes = plan_tomcat(old, ctx.get("version"))
    return {"main": main, "files": {main: (old, new)} if new != old else {}, "all_files": [main], "notes": notes, "ctx": ctx,
            "candidates": ctx["candidates"]}


# -- WildFly / JBoss EAP ------------------------------------------------------------------
def jboss_locate(explicit: Optional[str] = None) -> Dict[str, Any]:
    cands: List[str] = []
    running = _java(lambda c: "jboss.home.dir" in c or "jboss-modules.jar" in c)
    for p in running:
        pr = jvm_props(p["cmdline"])
        cmd = p["cmdline"]
        home = pr.get("jboss.home.dir")
        domain = any("host controller" in a.lower() or "process controller" in a.lower() for a in cmd) or \
            "jboss.domain.base.dir" in pr
        cfg = None
        for i, a in enumerate(cmd):
            for key in ("--server-config=", "-c=", "--domain-config="):
                if a.startswith(key):
                    cfg = a.split("=", 1)[1]
            if a in ("-c", "--server-config", "--domain-config") and i + 1 < len(cmd):
                cfg = cmd[i + 1]
        if domain:
            base = pr.get("jboss.domain.base.dir") or (os.path.join(home, "domain") if home else None)
            cdir = pr.get("jboss.domain.config.dir") or (os.path.join(base, "configuration") if base else None)
            cfg = cfg or "domain.xml"
        else:
            base = pr.get("jboss.server.base.dir") or (os.path.join(home, "standalone") if home else None)
            cdir = pr.get("jboss.server.config.dir") or (os.path.join(base, "configuration") if base else None)
            cfg = cfg or "standalone.xml"
        if cdir and os.path.isfile(os.path.join(cdir, cfg)):
            cands.append(os.path.join(cdir, cfg))
    for k in ("JBOSS_HOME", "WILDFLY_HOME", "EAP_HOME"):
        h = os.environ.get(k)
        if h:
            cands += expand((os.path.join(h, "standalone", "configuration", "standalone.xml"),))
    found = expand(JBOSS_GLOBS)
    found.sort(key=lambda p: (os.path.basename(p) != "standalone.xml", p))
    cands = list(dict.fromkeys([real(c) for c in cands + found]))
    return {"main": explicit or (cands[0] if cands else None), "candidates": cands, "tried": list(JBOSS_GLOBS),
            "running": bool(running)}


def _set_attr(attrs: str, name: str, value: str) -> Tuple[str, bool]:
    m = re.search(rf'\b{re.escape(name)}\s*=\s*"([^"]*)"', attrs)
    if m:
        if m.group(1) == value:
            return attrs, False
        return attrs[:m.start(1)] + value + attrs[m.end(1):], True
    return attrs.rstrip() + f' {name}="{value}"', True


def plan_jboss(text: str) -> Tuple[str, List[str]]:
    """standalone*.xml / domain.xml -> undertow: <access-log> with app_ms + request id in every <host>,
    record-request-start-time on every listener (needed for %D); JBoss AS 7 / EAP 6 web subsystem:
    <access-log> in every <virtual-server>. The server reads the file at start."""
    nl = "\r\n" if "\r\n" in text else "\n"
    counts = {"hosts": 0, "listeners": 0, "vservers": 0, "patterns": 0}

    def children(body: str, tag: str, make) -> str:
        """Each <tag ...> ... </tag> (or <tag .../>) in body gets make(attrs, inner) -> inner'."""
        out, pos = [], 0
        for m in re.finditer(rf"<{tag}\b([^>]*?)(/?)>", body):
            if m.start() < pos:
                continue
            if m.group(2):
                inner, end = "", m.end()
            else:
                e = body.find(f"</{tag}>", m.end())
                if e < 0:
                    continue
                inner, end = body[m.end():e], e + len(f"</{tag}>")
            line_start = body.rfind("\n", 0, m.start()) + 1
            ind = re.match(r"[ \t]*", body[line_start:m.start()]).group(0)
            new_inner = make(inner, ind)
            if new_inner == inner:
                continue
            out.append(body[pos:m.start()] + f"<{tag}{m.group(1).rstrip()}>" + new_inner + f"</{tag}>")
            pos = end
        out.append(body[pos:])
        return "".join(out)

    def access_log(inner: str, ind: str, pattern: str, extra: str = "", child: str = "") -> str:
        m = re.search(r"<access-log\b([^>]*?)(/?)>", inner)
        if m:
            pm = re.search(r'\bpattern\s*=\s*"([^"]*)"', m.group(1))
            if pm and "app_ms=" in pm.group(1):
                return inner
            attrs, _ = _set_attr(m.group(1), "pattern", pattern)
            counts["patterns"] += 1
            return inner[:m.start()] + f"<access-log{attrs}{m.group(2)}>" + inner[m.end():]
        el = (f'<access-log pattern="{pattern}"{extra}/>' if not child else
              f'<access-log pattern="{pattern}"{extra}>{nl}{ind}        {child}{nl}{ind}    </access-log>')
        body = inner.rstrip(" \t")
        if body and not body.endswith("\n"):
            body += nl
        if not body:
            body = nl
        return body + f"{ind}    {MARK_XML}{nl}{ind}    {el}{nl}{ind}"

    def undertow(m: re.Match) -> str:
        sub = m.group(0)

        def listener(lm: re.Match) -> str:
            attrs, changed = _set_attr(lm.group(2), "record-request-start-time", "true")
            if changed:
                counts["listeners"] += 1
            return f"<{lm.group(1)}{attrs}{lm.group(3)}>"
        sub = re.sub(r"<(http-listener|https-listener|ajp-listener)\b([^>]*?)(/?)>", listener, sub)

        def host(inner: str, ind: str) -> str:
            new = access_log(inner, ind, UNDERTOW_PATTERN)
            if new != inner:
                counts["hosts"] += 1
            return new
        return children(sub, "host", host)

    def jbossweb(m: re.Match) -> str:
        def vs(inner: str, ind: str) -> str:
            new = access_log(inner, ind, JBOSSWEB_PATTERN, ' prefix="access_log.log" rotate="false"',
                             '<directory path="." relative-to="jboss.server.log.dir"/>')
            if new != inner:
                counts["vservers"] += 1
            return new
        return children(m.group(0), "virtual-server", vs)

    new = re.sub(r'<subsystem\s+xmlns="urn:jboss:domain:undertow:[^"]*"[^>]*>.*?</subsystem>', undertow, text, flags=re.S)
    new = re.sub(r'<subsystem\s+xmlns="urn:jboss:domain:web:[^"]*"[^>]*>.*?</subsystem>', jbossweb, new, flags=re.S)
    notes: List[str] = []
    if counts["hosts"]:
        notes.append(f"undertow access-log (app_ms + request id) set on {counts['hosts']} host(s): "
                     f"<server log dir>/access_log.log")
    if counts["listeners"]:
        notes.append(f"record-request-start-time=true on {counts['listeners']} listener(s) (%D needs it)")
    if counts["vservers"]:
        notes.append(f"JBoss Web access-log (app_ms + request id) set on {counts['vservers']} virtual-server(s): "
                     f"<server log dir>/access_log.log")
    if new == text:
        if "urn:jboss:domain:undertow:" not in text and "urn:jboss:domain:web:" not in text:
            raise ValueError("no undertow / web subsystem in this file - pass the server's standalone.xml "
                             "(standalone-full.xml, standalone-ha.xml) or domain.xml")
        notes.append("the access log already has app_ms and the request id")
    else:
        notes.append("RESTART required (or :reload in jboss-cli): the server reads this file at start. Do not change the "
                     "configuration in the admin console / CLI before that - a running server writes its own copy back")
    return new, notes


def plan_jboss_set(args: dict) -> Dict[str, Any]:
    ctx = jboss_locate(args.get("file"))
    main = ctx["main"]
    if not main or not os.path.isfile(main):
        return {**not_found("WildFly / JBoss standalone.xml (or domain.xml)", ctx["tried"],
                            "Type its path (<JBOSS_HOME>/standalone/configuration/standalone.xml, or the file named "
                            "by --server-config).", ctx["candidates"]), "ctx": ctx}
    main = real(main)
    old = read(main)
    if old is None:
        return {"error": f"{main} cannot be read by the agent", "hint": "Run the agent as root / SYSTEM.", "ctx": ctx}
    new, notes = plan_jboss(old)
    return {"main": main, "files": {main: (old, new)} if new != old else {}, "all_files": [main], "notes": notes, "ctx": ctx,
            "candidates": ctx["candidates"]}


# -- where a backup may be written ------------------------------------------------------------
def backup_dir(path: str, main: str, patterns: List[str]) -> str:
    """The directory for <file>.guardlynx-<ts>.bak: next to the file, unless an include wildcard of the
    server would read the backup as configuration (include sites-enabled/*) - then
    <main configuration directory>/guardlynx-backups."""
    d = os.path.dirname(path)
    probe = os.path.join(d, os.path.basename(path) + ".guardlynx-20000101-000000.bak")
    for pat in patterns or []:
        if fnmatch.fnmatch(probe, pat) or fnmatch.fnmatch(probe, real(os.path.dirname(pat)) + os.sep + os.path.basename(pat)) \
                or (os.path.isdir(pat) and real(probe).startswith(real(pat) + os.sep)):
            return os.path.join(os.path.dirname(main), "guardlynx-backups")
    return d
