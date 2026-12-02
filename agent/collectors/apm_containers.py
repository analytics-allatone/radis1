"""APM web tier for nginx / Apache that run in containers (v9.6.6, Linux).

A web server in a Docker / Podman container or a Kubernetes pod is a normal process for the agent
on the host (or the node agent of a cluster), but its files are not: its configuration lives in
the container's file system and its access log usually goes to the container's standard output,
which the runtime writes to a file of its own. Before 9.6.6 the agent looked for the server's
configuration and /var/log/nginx on the HOST and found nothing.

What this module does, with no runtime CLI and no change inside the container:

    web_processes()       every nginx / Apache process with the container it belongs to
                          (/proc/<pid>/cgroup), grouped: one host server per engine, one server per container
    discover(...)         for each containerised server: read its configuration through
                          /proc/<pid>/root (the container's file system as the kernel shows it),
                          and for each access log decide where its lines really are:
                            * a file inside the container        -> tailed through /proc/<pid>/root
                            * /dev/stdout (the images' default)  -> the runtime's log file:
                                Docker      <data-root>/containers/<id>/<id>-json.log   (json-file driver)
                                Kubernetes  /var/log/containers/*-<id>.log              (CRI format)
                                Podman      .../overlay-containers/<id>/userdata/ctr.log (k8s-file driver)
    decode_docker / decode_cri    one runtime log line -> the application's line (stdout only)

Needs: root, and the host's /proc (the node agent runs with hostPID). Nothing is written.
"""
from __future__ import annotations

import glob
import json
import os
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

PROC = os.environ.get("HOST_PROC") or "/proc"       # the Kubernetes node agent mounts the node's /proc at /host/proc
STDOUT_NAMES = ("/dev/stdout", "/proc/self/fd/1", "/dev/fd/1")
STDERR_NAMES = ("/dev/stderr", "/proc/self/fd/2", "/dev/fd/2")
NGINX_CONFS = ("/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf", "/usr/local/openresty/nginx/conf/nginx.conf",
               "/opt/bitnami/nginx/conf/nginx.conf", "/opt/bitnami/openresty/nginx/conf/nginx.conf")
APACHE_GLOBS = ("/etc/apache2/apache2.conf", "/etc/apache2/sites-enabled/*", "/etc/apache2/conf-enabled/*",
                "/etc/httpd/conf/httpd.conf", "/etc/httpd/conf.d/*.conf", "/usr/local/apache2/conf/httpd.conf",
                "/usr/local/apache2/conf/extra/*.conf", "/opt/bitnami/apache/conf/httpd.conf", "/opt/bitnami/apache/conf/vhosts/*.conf")
APACHE_ROOTS = ("/etc/httpd", "/usr/local/apache2", "/etc/apache2", "/opt/bitnami/apache")
MAX_CONF_BYTES = 2 * 1024 * 1024
MAX_INCLUDES = 300


# ── paths inside a container, seen from the host ────────────────────────────
def in_root(root: str, path: str, hops: int = 40) -> str:
    """The host path of `path` inside the container rooted at `root` (/proc/<pid>/root), following
    symbolic links INSIDE the container: an absolute link target is the container's, not the host's."""
    parts = [p for p in path.split("/") if p and p != "."]
    cur: List[str] = []
    while parts:
        p = parts.pop(0)
        if p == "..":
            if cur:
                cur.pop()
            continue
        full = os.path.join(root, *cur, p)
        if hops > 0 and os.path.islink(full):
            hops -= 1
            try:
                target = os.readlink(full)
            except OSError:
                cur.append(p)
                continue
            if target.startswith("/"):
                cur = []
            parts = [x for x in target.split("/") if x and x != "."] + parts
            continue
        cur.append(p)
    return os.path.join(root, *cur) if cur else root


def link_target(root: str, path: str) -> Optional[str]:
    """Where the LAST component of `path` points when it is a symbolic link (as written in the container)."""
    parent, name = os.path.split(path.rstrip("/"))
    full = os.path.join(in_root(root, parent), name)
    try:
        return os.readlink(full) if os.path.islink(full) else None
    except OSError:
        return None


def _read(path: str, limit: int = MAX_CONF_BYTES) -> Optional[str]:
    try:
        with open(path, "r", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return None


def _glob_in(root: str, pattern: str) -> List[str]:
    """Container paths matching `pattern` (a container path with wildcards in the last components)."""
    d, name = os.path.split(pattern)
    if any(c in d for c in "*?["):
        out = []
        for dd in _glob_in(root, d):
            out.extend(_glob_in(root, os.path.join(dd, name)))
        return out
    host_dir = in_root(root, d)
    if not any(c in name for c in "*?["):
        return [pattern] if os.path.exists(in_root(root, pattern)) else []
    try:
        names = sorted(os.listdir(host_dir))
    except OSError:
        return []
    import fnmatch
    return [os.path.join(d, n) for n in names if fnmatch.fnmatch(n, name) and not n.startswith(".")]


# ── which web servers run where ─────────────────────────────────────────────
def _cmdline(pid: int) -> List[str]:
    raw = _read(f"{PROC}/{pid}/cmdline", 8192) or ""
    return [a for a in raw.split("\0") if a]


def web_processes(procs: Optional[List[dict]] = None, container_of: Optional[Callable[[int], Optional[dict]]] = None) -> Dict[str, Any]:
    """{"host": {engine: {pid, exe}}, "containers": [{engine, pid, container_id, runtime, cmdline}]}.

    `procs` = [{pid, name, exe, ppid}] (default: psutil); the master of a server is the process whose
    parent is not the same program."""
    if procs is None:
        procs = []
        try:
            import psutil
            for p in psutil.process_iter(["pid", "name", "exe", "ppid"]):
                procs.append(dict(p.info))
        except Exception:                                      # noqa: BLE001
            return {"host": {}, "containers": []}
    if container_of is None:
        from collectors.containers import cgroups
        container_of = cgroups.container_of_pid
    from collectors.webprobe.detect import _NAMES
    web = [(p, _NAMES.get((p.get("name") or "").lower())) for p in procs]
    web = [(p, e) for p, e in web if e]
    mine = {p["pid"]: e for p, e in web}
    host: Dict[str, dict] = {}
    cont: Dict[Tuple[str, str], dict] = {}
    for p, engine in sorted(web, key=lambda x: x[0]["pid"]):
        if mine.get(p.get("ppid")) == engine:
            continue                                            # a worker: its master is listed
        c = None
        try:
            c = container_of(p["pid"])
        except Exception:                                      # noqa: BLE001
            c = None
        if c and c.get("container_id"):
            cont.setdefault((c["container_id"], engine), {"engine": engine, "pid": p["pid"], "container_id": c["container_id"],
                                                          "runtime": c.get("runtime"), "pod_uid": c.get("pod_uid")})
        else:
            host.setdefault(engine, {"engine": engine, "pid": p["pid"], "exe_path": p.get("exe")})
    return {"host": host, "containers": list(cont.values())}


def host_servers(servers: List[Dict[str, Any]], found: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """`servers` (webprobe.detect) without the ones that are really containers: the detector keeps one
    process per engine, which may be a container's. A host server of the same engine replaces it."""
    if os.name == "nt":
        return servers
    found = found if found is not None else web_processes()
    cpids = {c["pid"] for c in found["containers"]}
    out = []
    for s in servers:
        h = found["host"].get(s.get("engine"))
        if s.get("source") != "process":
            out.append(s)
        elif h is not None:                                     # a host server of this engine: use ITS process
            out.append(s if s.get("pid") == h["pid"] else {**s, "pid": h["pid"], "exe_path": h.get("exe_path") or s.get("exe_path")})
        elif s.get("pid") not in cpids and not any(c["engine"] == s.get("engine") for c in found["containers"]):
            out.append(s)                                       # nothing known about containers: leave it alone
    return out


# ── the runtime's log file of a container ───────────────────────────────────
def docker_roots() -> List[str]:
    roots = [r for r in (os.environ.get("APM_DOCKER_ROOT") or "").split(",") if r.strip()]
    try:
        with open("/etc/docker/daemon.json", "r") as f:
            dr = (json.load(f) or {}).get("data-root")
            if dr:
                roots.append(str(dr))
    except (OSError, ValueError):
        pass
    return roots + ["/var/lib/docker"]


def stdout_log(cid: str, runtime: Optional[str]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """(file, decoder, why-not) for a container's standard output as its runtime stores it."""
    k8s = sorted(glob.glob(f"/var/log/containers/*-{cid}.log"))
    if k8s:
        return os.path.realpath(k8s[0]), "cri", None
    for root in docker_roots():
        p = os.path.join(root.rstrip("/"), "containers", cid, f"{cid}-json.log")
        if os.path.isfile(p):
            return p, "docker-json", None
    pod = sorted(glob.glob(f"/var/lib/containers/storage/*-containers/{cid}/userdata/ctr.log")
                 + glob.glob(f"/home/*/.local/share/containers/storage/*-containers/{cid}/userdata/ctr.log")
                 + glob.glob(f"/run/containers/storage/*-containers/{cid}/userdata/ctr.log"))
    if pod:
        return pod[0], "cri", None
    if runtime == "docker":
        return None, None, ("Docker keeps this container's output with a log driver the agent cannot read (journald, syslog, local, a remote "
                            "driver) or under another data-root. Start the container with --log-driver json-file, or set APM_DOCKER_ROOT in the "
                            "agent's .env to Docker's data-root, or write the access log to a file on a mounted volume.")
    if runtime == "podman":
        return None, None, ("Podman keeps this container's output in the journal. Start it with --log-driver k8s-file, or write the access "
                            "log to a file on a mounted volume.")
    return None, None, ("the container's standard output was not found under /var/log/containers (Kubernetes), Docker's data-root or Podman's "
                        "storage. The agent needs the host's /var/log and container storage (the node agent mounts them).")


_K8S_LOG = re.compile(r"^(?P<pod>[^_]+)_(?P<ns>[^_]+)_(?P<container>.+)-[0-9a-f]{64}\.log$")


def runtime_names(cid: str) -> Dict[str, Any]:
    """Name and Kubernetes identity of a container from what its runtime wrote on disk (no CLI, no API):
    Kubernetes' log link <pod>_<namespace>_<container>-<id>.log, Docker's config.v2.json."""
    for f in glob.glob(f"/var/log/containers/*-{cid}.log"):
        m = _K8S_LOG.match(os.path.basename(f))
        if m:
            return {"k8s_pod": m.group("pod"), "k8s_namespace": m.group("ns"), "k8s_container": m.group("container"), "container_name": m.group("container")}
    for root in docker_roots():
        try:
            with open(os.path.join(root.rstrip("/"), "containers", cid, "config.v2.json"), "r") as f:
                d = json.load(f)
        except (OSError, ValueError):
            continue
        return {"container_name": str(d.get("Name") or "").lstrip("/") or None, "container_runtime": "docker",
                "image": ((d.get("Config") or {}).get("Image") or None)}
    return {}


def decode_docker(line: str, stream: str = "stdout") -> Optional[str]:
    """One line of Docker's json-file log -> the application's line (None for the other stream / junk)."""
    if not line or line[0] != "{":
        return None
    try:
        d = json.loads(line)
    except ValueError:
        return None
    if d.get("stream") != stream or not isinstance(d.get("log"), str):
        return None
    return d["log"].rstrip("\r\n")


class CriDecoder:
    """Kubernetes / CRI (and Podman k8s-file) log lines: `<time> <stream> <P|F> <text>`; P = a partial
    line that continues in the next record of the same stream."""

    def __init__(self, stream: str = "stdout"):
        self.stream, self._part = stream, ""

    def __call__(self, line: str) -> Optional[str]:
        parts = line.rstrip("\r\n").split(" ", 3)
        if len(parts) < 3 or parts[1] != self.stream or parts[2] not in ("P", "F"):
            return None
        text = parts[3] if len(parts) > 3 else ""
        if parts[2] == "P":
            self._part = (self._part + text)[-65536:]
            return None
        out, self._part = self._part + text, ""
        return out


def decoder_for(kind: Optional[str], stream: str = "stdout") -> Optional[Callable[[str], Optional[str]]]:
    if kind == "docker-json":
        return lambda ln: decode_docker(ln, stream)
    if kind == "cri":
        return CriDecoder(stream)
    return None


# ── configuration read through the container's root ─────────────────────────
def nginx_dump(root: str, cmdline: Optional[List[str]] = None) -> Tuple[str, Optional[str]]:
    """What `nginx -T` would print, built from the files: (text, main conf path in the container)."""
    main = None
    args = cmdline or []
    for i, a in enumerate(args):
        if a == "-c" and i + 1 < len(args):
            main = args[i + 1]
    for cand in ([main] if main else []) + list(NGINX_CONFS):
        if cand and os.path.isfile(in_root(root, cand)):
            main = cand
            break
    else:
        return "", None
    prefix = os.path.dirname(main)
    out: List[str] = []
    seen: set = set()
    queue = [main]
    while queue and len(seen) < MAX_INCLUDES:
        f = queue.pop(0)
        if f in seen:
            continue
        seen.add(f)
        text = _read(in_root(root, f))
        if text is None:
            continue
        out.append(f"# configuration file {f}:\n{text}\n")
        for m in re.finditer(r"(?m)^\s*include\s+([^;#]+);", re.sub(r"(?m)#.*$", "", text)):
            pat = m.group(1).strip().strip("'\"")
            if not pat.startswith("/"):
                pat = os.path.join(prefix, pat)
            queue.extend(x for x in _glob_in(root, pat) if x not in seen)
    return "".join(out), main


def apache_texts(root: str) -> List[Tuple[str, str]]:
    out = []
    for pat in APACHE_GLOBS:
        for f in _glob_in(root, pat)[:200]:
            t = _read(in_root(root, f))
            if t is not None:
                out.append((f, t))
    return out


def apache_path(root: str, p: str) -> str:
    p = p.replace("${APACHE_LOG_DIR}", "/var/log/apache2")
    if p.startswith("/"):
        return p
    for r in APACHE_ROOTS:
        cand = os.path.join(r, p)
        if os.path.lexists(os.path.join(in_root(root, os.path.dirname(cand)), os.path.basename(cand))):
            return cand
    return os.path.join(APACHE_ROOTS[1], p)


# ── discovery ───────────────────────────────────────────────────────────────
def label_of(c: Dict[str, Any], names: Optional[dict]) -> str:
    """A name people recognise: namespace/pod (container) on Kubernetes, the container name, else the short id."""
    n = names or {}
    if n.get("k8s_pod"):
        return f"{n.get('k8s_namespace') or 'default'}/{n['k8s_pod']}" + (f" ({n['k8s_container']})" if n.get("k8s_container") else "")
    return n.get("container_name") or c["container_id"][:12]


def resolve_log(root: str, path: str, cid: str, runtime: Optional[str]) -> Dict[str, Any]:
    """Where the lines of one access log really are: {file, decoder, via, error}."""
    target = path if path in STDOUT_NAMES + STDERR_NAMES else link_target(root, path)
    if target in STDOUT_NAMES or target in STDERR_NAMES:
        stream = "stderr" if target in STDERR_NAMES else "stdout"
        f, dec, why = stdout_log(cid, runtime)
        return {"file": f, "decoder": dec, "stream": stream, "via": stream, "error": why}
    return {"file": in_root(root, path), "decoder": None, "stream": None, "via": "file", "error": None}


def discover(found: Optional[Dict[str, Any]] = None, names_of: Optional[Callable[[int], Optional[dict]]] = None,
             proc: str = PROC) -> List[Dict[str, Any]]:
    """[{server, key, file, decoder, stream, parser, site, error}] for the access logs of every containerised
    nginx / Apache. `key` identifies the log across container restarts (label + path in the container)."""
    if os.name == "nt":
        return []
    from collectors import apm_web as W
    found = found if found is not None else web_processes()
    if names_of is None:
        try:
            from collectors.containers import attribution
            names_of = attribution.lookup
        except Exception:                                      # noqa: BLE001
            names_of = lambda pid: None                        # noqa: E731
    host = W.os_info()
    out: List[Dict[str, Any]] = []
    for c in found["containers"]:
        root = f"{proc}/{c['pid']}/root"
        if not os.path.isdir(root):
            continue
        try:
            names = names_of(c["pid"]) or {}
        except Exception:                                      # noqa: BLE001
            names = {}
        if not names.get("container_name") and not names.get("k8s_pod"):
            names = {**runtime_names(c["container_id"]), **{k: v for k, v in names.items() if v}}
        runtime = names.get("container_runtime") or c.get("runtime")
        label = label_of(c, names)
        cmeta = {"id": c["container_id"][:12], "name": names.get("container_name"), "runtime": runtime, "label": label, "image": names.get("image"),
                 "namespace": names.get("k8s_namespace"), "pod": names.get("k8s_pod"), "pod_container": names.get("k8s_container"),
                 "kubernetes": bool(names.get("k8s_pod") or c.get("pod_uid"))}

        def add(server, path, parser, site, lg=None, fmt=None, conf=None):
            where = resolve_log(root, path, c["container_id"], runtime)
            parser.meta = {**host, "server": server, "conf_path": conf, "container": {**cmeta, "log_path": path, "via": where["via"]}}
            if lg:
                parser.meta.update({k: lg.get(k) for k in ("file", "context", "directive", "format_file") if lg.get(k)})
            if fmt:
                parser.meta["format_def"] = fmt[:1500]
            out.append({"server": server, "key": f"container {label}: {path}", "file": where["file"], "decoder": where["decoder"],
                        "stream": where["stream"], "parser": parser, "site": site, "error": where["error"]})

        if c["engine"] == "nginx":
            text, conf = nginx_dump(root, _cmdline(c["pid"]) if proc == PROC else None)
            formats, logs = W.parse_nginx_config(text) if text else ({}, [])
            seen = set()
            for lg in logs:
                path = lg["path"] if lg["path"].startswith("/") else os.path.normpath(os.path.join(os.path.dirname(os.path.dirname(conf or "/etc/nginx/x")), lg["path"]))
                if (path, lg["format"]) in seen:
                    continue
                seen.add((path, lg["format"]))
                fmt = formats.get(lg["format"]) or W.COMBINED_NGINX
                p = W.compile_nginx(fmt, lg["format"])
                if lg["format"] == "combined":
                    p.fallback = True
                add("nginx", path, p, lg.get("site"), lg, fmt, conf)
            if not logs:
                add("nginx", "/var/log/nginx/access.log", W.default_parser("nginx"), None, conf=conf)
        else:
            texts = apache_texts(root)
            formats, logs = W.parse_apache_config(texts)
            conf = texts[0][0] if texts else None
            seen = set()
            for lg in logs:
                path = apache_path(root, lg["path"])
                if (path, lg["format"]) in seen:
                    continue
                seen.add((path, lg["format"]))
                fmt = lg["format"] if lg.get("inline") else formats.get(lg["format"], W.COMBINED_APACHE)
                p = W.compile_apache(fmt, "inline" if lg.get("inline") else lg["format"])
                if lg["format"] in ("combined", "common"):
                    p.fallback = True
                add("apache", path, p, lg.get("site"), lg, fmt, conf)
            if not logs:
                add("apache", "/var/log/apache2/access.log", W.default_parser("apache"), None, conf=conf)
    return out
