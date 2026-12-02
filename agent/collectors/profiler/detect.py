"""
collectors/profiler/detect.py - which processes on this host can be profiled, and with what.

A *target* is a group of processes that are the same application: same language and the same
label (the jar / main class, the script, the php-fpm pool, the .NET assembly). Its key
"<language>:<label>" stays the same when the processes restart, so the console can store
"always profile java:orders-service.jar on this agent".

    targets()          -> [{key, language, label, pids, user, cpu_percent, rss_mb, cmdline,
                            tool: {name, path, ready, hint, mode}, container}]
    find(key)          -> the target with that key (fresh process list) or None
    tool_for(language, pid) -> {name, path, ready, hint, mode}

Nothing here changes the machine. Strings are ASCII (the Windows service log is cp1252).
"""
from __future__ import annotations

import glob
import os
import re
import shutil
import sys
from typing import Dict, List, Optional

import psutil

IS_WIN = sys.platform == "win32"
LANGUAGES = ("java", "python", "nodejs", "php", "dotnet")
MAX_PIDS = 8                       # processes profiled per target (workers of one pool)
_ASCII = re.compile(r"[^\x20-\x7e]")

# extra places to look for the tools (besides PATH); the agent runs as a service with a short PATH
TOOL_DIRS = ["/usr/local/bin", "/usr/bin", "/opt/guardlynx/tools", "/opt/glxtools", "/root/.dotnet/tools",
             "/usr/local/sbin", "/snap/bin"] if not IS_WIN else [
    os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "GuardLynx", "tools"),
    os.path.join(os.environ.get("USERPROFILE", r"C:\Users\Default"), ".dotnet", "tools"),
    os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "GuardLynx", "tools")]

HINTS = {
    "python": ("py-spy is not installed on this machine. Install it once (bash, as root): "
               "pip install py-spy   - or download the binary from https://github.com/benfred/py-spy/releases "
               "into /usr/local/bin. Windows (PowerShell, as Administrator): pip install py-spy"),
    "java": ("No jcmd for this JVM: it runs on a JRE without the JDK tools. Install the matching JDK "
             "(e.g. bash, as root: apt-get install openjdk-17-jdk-headless / dnf install java-17-openjdk-devel) "
             "- the application itself does not need to change or restart."),
    "php": ("phpspy is not installed on this machine. Build it once (bash, as root): "
            "git clone https://github.com/adsr/phpspy && cd phpspy && make && cp phpspy /usr/local/bin/   "
            "(Linux only; needs gcc and make)."),
    "dotnet": "",
    "nodejs": "",
}


def _a(s) -> str:
    return _ASCII.sub("?", str(s or ""))


def which(*names: str, near: Optional[str] = None) -> Optional[str]:
    """A tool by name: next to `near` (the runtime's own bin folder) first, then PATH, then TOOL_DIRS."""
    exts = [".exe", ".cmd", ""] if IS_WIN else [""]
    dirs: List[str] = []
    if near:
        dirs.append(os.path.dirname(near))
    for n in names:
        for d in dirs:
            for e in exts:
                p = os.path.join(d, n + e)
                if os.path.isfile(p) and (IS_WIN or os.access(p, os.X_OK)):
                    return p
        p = shutil.which(n)
        if p:
            return p
        for d in TOOL_DIRS:
            for sub in ("", "*"):
                for e in exts:
                    for hit in glob.glob(os.path.join(d, sub, n + e)):
                        if os.path.isfile(hit) and (IS_WIN or os.access(hit, os.X_OK)):
                            return hit
    return None


def _exe(p: psutil.Process) -> str:
    try:
        return p.exe() or ""
    except (psutil.Error, OSError):
        return ""


def _base(path: str) -> str:
    return os.path.basename(str(path).replace("\\", "/"))


def classify(name: str, exe: str, cmd: List[str]) -> Optional[Dict[str, str]]:
    """{language, label} for a process, or None when it is not one of the five runtimes."""
    n = (name or "").lower()
    b = _base(exe).lower()
    for x in (n, b):
        if x.endswith(".exe"):
            x = x[:-4]
        if x in ("java", "javaw") or x.startswith("java"):
            if x in ("javac", "javadoc", "javap", "jcmd", "jstack", "jfr"):
                return None
            return {"language": "java", "label": java_label(cmd)}
        if re.fullmatch(r"python(\d+(\.\d+)*)?w?", x) or x in ("uwsgi", "gunicorn", "celery", "uvicorn"):
            lab = python_label(cmd, x)
            return {"language": "python", "label": lab} if lab else None
        if x in ("node", "nodejs"):
            lab = node_label(cmd)
            return {"language": "nodejs", "label": lab} if lab else None
        if x.startswith("php-fpm") or re.fullmatch(r"php(\d+(\.\d+)*)?(-cgi)?", x):
            return {"language": "php", "label": php_label(cmd, x)}
        if x == "dotnet":
            lab = dotnet_label(cmd)
            return {"language": "dotnet", "label": lab} if lab else None
    return None


def java_label(cmd: List[str]) -> str:
    args = cmd[1:]
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-jar" and i + 1 < len(args):
            return _a(_base(args[i + 1]))
        if a in ("-cp", "-classpath", "--class-path", "-p", "--module-path", "--add-modules", "--add-opens", "--add-exports"):
            i += 2
            continue
        if a in ("-m", "--module") and i + 1 < len(args):
            return _a(args[i + 1])
        if not a.startswith("-"):
            known = {"org.apache.catalina.startup.Bootstrap": "Tomcat", "org.jboss.modules.Main": "WildFly / JBoss",
                     "weblogic.Server": "WebLogic", "org.eclipse.jetty.start.Main": "Jetty",
                     "org.elasticsearch.bootstrap.Elasticsearch": "Elasticsearch", "kafka.Kafka": "Kafka"}
            return known.get(a, _a(a))
        i += 1
    for a in args:
        if a.startswith("-Dcatalina.base="):
            return "Tomcat"
        if a.startswith("-Dweblogic.Name="):
            return "WebLogic " + _a(a.split("=", 1)[1])
        if a.startswith("-Djboss.home.dir="):
            return "WildFly / JBoss"
    return "java"


def _app_arg(args: List[str]) -> Optional[str]:
    """The application of a WSGI / ASGI launcher: the "module:callable" argument, else the first plain word
    (option values such as the 4 of "-w 4" are not it)."""
    plain = [a for a in args if not a.startswith("-")]
    for a in plain:
        if ":" in a and not a.startswith(("/", "http")) and not re.fullmatch(r"[\d.:\[\]a-fA-F]+", a):
            return a
    for a in plain:
        if not re.fullmatch(r"[\d.:]+", a):
            return a
    return None


def python_label(cmd: List[str], x: str) -> Optional[str]:
    args = cmd[1:] if cmd else []
    if x in ("uwsgi", "gunicorn", "celery", "uvicorn"):
        app = _app_arg([a for a in args if _base(a) != x])
        return _a(f"{x} {app}" if app else x)
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-m" and i + 1 < len(args):
            mod = args[i + 1]
            app = _app_arg(args[i + 2:])
            return _a(f"{mod} {app}" if mod in ("gunicorn", "uvicorn", "celery", "flask", "django", "hypercorn") and app else mod)
        if a == "-c":
            return None                                   # a one-liner, not an application
        if a in ("-W", "-X", "-Q"):
            i += 2
            continue
        if not a.startswith("-"):
            b = _base(a)
            if b in ("gunicorn", "uvicorn", "celery", "uwsgi", "flask", "hypercorn", "daphne"):
                app = _app_arg(args[i + 1:])
                return _a(f"{b} {app}" if app else b)
            if b == "manage.py":
                rest = [z for z in args[i + 1:] if not z.startswith("-")]
                return _a(f"manage.py {rest[0]}" if rest else b)
            if b.lower().endswith((".py", ".pyw", ".pyz", ".pyc")) or "." not in b:
                return _a(b)                              # a script (with or without extension)
            # anything else is the value of an option we do not know ("--socket mgmt.sock"): keep looking
        i += 1
    for a in args:
        if a.lower().endswith((".py", ".pyw", ".pyz")):
            return _a(_base(a))
    return None


def node_label(cmd: List[str]) -> Optional[str]:
    args = cmd[1:] if cmd else []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-e", "--eval", "-p", "--print"):
            return None
        if a in ("-r", "--require", "--loader", "--import", "--max-old-space-size", "--inspect-port"):
            i += 2
            continue
        if not a.startswith("-"):
            b = _base(a)
            if b in ("npm", "npx", "yarn", "pnpm", "npm-cli.js", "npx-cli.js", "yarn.js"):
                return None                               # the package manager, its child is the application
            parent = _base(os.path.dirname(a.replace("\\", "/")))
            return _a(f"{parent}/{b}" if parent and b in ("index.js", "server.js", "app.js", "main.js", "www") else b)
        i += 1
    return None


def php_label(cmd: List[str], x: str) -> str:
    line = " ".join(cmd)
    m = re.search(r"php-fpm: pool (\S+)", line)
    if m:
        return _a(f"php-fpm pool {m.group(1)}")
    if "php-fpm: master" in line:
        return "php-fpm master"
    rest = [a for a in cmd[1:] if not a.startswith("-")]
    return _a(_base(rest[0]) if rest else x)


def dotnet_label(cmd: List[str]) -> Optional[str]:
    args = cmd[1:] if cmd else []
    if args and args[0] in ("build", "restore", "publish", "test", "tool", "nuget", "msbuild", "new", "add", "pack", "clean",
                            "build-server", "watch", "format", "sdk", "workload"):
        return None
    for a in args:
        if a == "exec":
            continue
        if a.lower().endswith(".dll") or a.lower().endswith(".exe"):
            return _a(_base(a))
    if args and args[0] == "run":
        return "dotnet run"
    return None


def dotnet_socket(pid: int) -> bool:
    """A .NET (Core) runtime opens a diagnostic socket - true for self-contained apps too."""
    if IS_WIN:
        return False
    return bool(glob.glob(f"/tmp/dotnet-diagnostic-{pid}-*-socket"))


def in_container(pid: int) -> bool:
    if IS_WIN:
        return False
    try:
        with open(f"/proc/{pid}/cgroup", "r") as f:
            t = f.read()
        return any(x in t for x in ("docker", "kubepods", "containerd", "libpod", "crio"))
    except OSError:
        return False


def tool_for(language: str, exe: str = "") -> Dict[str, object]:
    """The profiler this agent would use for a process of that language."""
    if language == "python":
        p = which("py-spy")
        return {"name": "py-spy", "path": p, "ready": bool(p), "hint": "" if p else HINTS["python"], "mode": "sampling, no change to the application"}
    if language == "java":
        jcmd = which("jcmd", near=exe)
        jfr = which("jfr", near=exe) if jcmd else None
        jstack = None if jcmd else which("jstack", near=exe)
        if jcmd and jfr:
            return {"name": "JDK Flight Recorder", "path": jcmd, "ready": True, "hint": "", "mode": "JFR execution samples (10 - 20 ms)"}
        if jcmd or jstack:
            return {"name": "thread dumps", "path": jcmd or jstack, "ready": True,
                    "hint": "No `jfr` tool next to this JVM (JDK older than 12): the agent samples thread dumps instead, about once a second.",
                    "mode": "thread dumps (about 1 per second)"}
        return {"name": "jcmd", "path": None, "ready": False, "hint": HINTS["java"], "mode": ""}
    if language == "nodejs":
        return {"name": "V8 inspector", "path": exe or which("node"), "ready": True,
                "hint": "The agent opens the inspector on 127.0.0.1 for the length of the profile and closes it again.",
                "mode": "V8 CPU profiler"}
    if language == "php":
        if IS_WIN:
            return {"name": "phpspy", "path": None, "ready": False, "hint": "PHP profiling needs phpspy, which runs on Linux only.", "mode": ""}
        p = which("phpspy")
        return {"name": "phpspy", "path": p, "ready": bool(p), "hint": "" if p else HINTS["php"], "mode": "sampling, no change to the application"}
    if language == "dotnet":
        return {"name": "EventPipe", "path": None, "ready": True,
                "hint": "Built into the .NET runtime (Core 3.1, 5+): nothing to install. .NET Framework 4.x cannot be profiled this way.",
                "mode": "runtime sample profiler (1 ms)"}
    return {"name": "", "path": None, "ready": False, "hint": "unknown language", "mode": ""}


def _own_pids() -> set:
    me = os.getpid()
    out = {me}
    try:
        p = psutil.Process(me)
        out |= {c.pid for c in p.children(recursive=True)}
        out |= {x.pid for x in p.parents()}
    except (psutil.Error, OSError):
        pass
    return out


def targets(sample: float = 0.0) -> List[dict]:
    """Every profilable application on this host, heaviest first."""
    skip = _own_pids()
    groups: Dict[str, dict] = {}
    procs = []
    for p in psutil.process_iter(["pid", "name", "cmdline", "username", "create_time"]):
        if p.info["pid"] in skip:
            continue
        cmd = p.info.get("cmdline") or []
        name = p.info.get("name") or ""
        low = name.lower()
        if not (low.startswith(("java", "python", "node", "php", "dotnet", "uwsgi", "gunicorn", "celery", "uvicorn"))
                or (cmd and _base(cmd[0]).lower().startswith(("java", "python", "node", "php", "dotnet")))):
            if not (not IS_WIN and dotnet_socket(p.info["pid"])):
                continue
        exe = _exe(p)
        c = classify(name, exe, cmd)
        if c is None and dotnet_socket(p.info["pid"]):
            c = {"language": "dotnet", "label": _a(_base(exe) or name)}
        if c is None:
            continue
        if c["language"] == "php" and c["label"] == "php-fpm master":
            continue                                          # the master runs no PHP code
        if any("py-spy" in a or "phpspy" in a for a in cmd[:2]):
            continue
        procs.append((p, c, exe, cmd))
    if sample > 0:
        for p, *_ in procs:
            try:
                p.cpu_percent(None)
            except (psutil.Error, OSError):
                pass
        import time
        time.sleep(min(sample, 1.0))
    for p, c, exe, cmd in procs:
        key = f"{c['language']}:{c['label']}"
        g = groups.get(key)
        if g is None:
            g = groups[key] = {"key": key, "language": c["language"], "label": c["label"], "pids": [], "user": _a(p.info.get("username") or ""),
                               "cpu_percent": 0.0, "rss_mb": 0.0, "cmdline": _a(" ".join(cmd))[:300], "exe": _a(exe),
                               "tool": tool_for(c["language"], exe), "container": in_container(p.info["pid"]),
                               "started_at": p.info.get("create_time")}
        g["pids"].append(p.info["pid"])
        try:
            if sample > 0:
                g["cpu_percent"] += p.cpu_percent(None)
            g["rss_mb"] += p.memory_info().rss / 1048576.0
        except (psutil.Error, OSError):
            pass
    out = []
    for g in groups.values():
        g["pids"] = sorted(g["pids"])
        g["processes"] = len(g["pids"])
        g["cpu_percent"] = round(g["cpu_percent"], 1)
        g["rss_mb"] = round(g["rss_mb"], 1)
        if g["container"] and g["language"] == "java":
            g["tool"] = dict(g["tool"])
            g["tool"]["hint"] = ((g["tool"].get("hint") or "") + " This JVM runs in a container: jcmd on the host can attach only when it runs as "
                                 "the same user id and sees the container's /tmp; if a profile fails, that is why.").strip()
        out.append(g)
    out.sort(key=lambda g: (-g["cpu_percent"], -g["rss_mb"], g["key"]))
    return out


def find(key: str) -> Optional[dict]:
    for g in targets():
        if g["key"] == key:
            return g
    return None
