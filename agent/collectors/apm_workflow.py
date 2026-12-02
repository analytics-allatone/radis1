"""
collectors/apm_workflow.py - `apm_workflow` agent command (v9.4): the process workflow of an
application on this host, in one round trip.

Console -> agent (registered through collectors/apm_commands.py):

  apm_workflow   args (all optional):
      ports        [int]   the service = the processes listening on these TCP ports
      names        [str]   ... or the processes with these names ("java", "nginx", "frmweb")
      pids         [int]   ... or these processes
                   none of the three: every known application listener on the host (web
                   servers, JVMs / app servers, Forms & Reports, DB listeners and databases)
      children     bool    include the selected processes' descendants (default true)
      match        [{local_port, remote_ip, remote_port}]   peer mode: the console asks the
                   agent at the other end of a connection which process owns these sockets
      db           bool    read the client sessions of the databases the DB inspector on this
                   agent monitors when the workflow reaches them (default true)
      db_ports     [int]   peer mode: also read the sessions of inspected databases on these ports
      db_services  [str]   ... or of these inspected services (by service name)
      db_only      bool    no processes, only the DB sessions asked for by db_ports / db_services
      sample       float   CPU sampling window in seconds (0 - 1, default 0.25)

  Reply: {success, os, host, local_ips, collected_at, cpu_s, partial: [why], truncated,
          services: [{name, role, label, ports, pids}]      every TCP listener group (the picker)
          processes: [{pid, ppid, name, label, role, user, exe, cmdline, create_time, started_at,
                       cpu_percent, memory_rss_mb, threads, connections, listening, container_id,
                       k8s_pod, why: listener|child|peer|match|selected, agent}]
          edges: [{pid, direction: in|out, transport, local_ip, local_port, remote_ip, remote_port,
                   count, states, client_ports, peer_pid, peer_name, port_label}]
          db: [{engine, service_name, host, port, ok, error, hint, sessions: [...], truncated}]
          matches: [{local_port, remote_ip, remote_port, pid, name}]}

  `edges` are grouped: outbound per (pid, remote ip, remote port) with the local (client) ports
  of every socket in `client_ports`; inbound per (pid, local port, remote ip) with the remote
  (client) ports. A peer on this same host is resolved here through the 4-tuple (`peer_pid`);
  a peer on another host is resolved by the console (agents on both ends).

Cheap and capped: one socket-table read, one light pass over the process table, details only
for the selected processes (MAX_PROCS), at most CPU_BUDGET seconds of CPU (`partial` says what
was skipped), DB session reads bounded by DB_DEADLINE seconds of wall time. Nothing here changes
the machine. Every string returned or logged is ASCII (the Windows service log is cp1252).
"""
from __future__ import annotations

import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from typing import Callable, Dict, Iterable, List, Optional, Tuple

IS_WIN = sys.platform == "win32"
MAX_PROCS = 200
MAX_CONN_ROWS = 20000
MAX_EDGES = 1500
MAX_CLIENT_PORTS = 200
MAX_MATCH = 200
MAX_SESSIONS = 300
MAX_DB_SERVICES = 6
CPU_BUDGET = 2.0
DB_DEADLINE = 7.0
CMDLINE_MAX = 300

# process name (lower, without .exe) -> (role, label)
KNOWN: Dict[str, Tuple[str, str]] = {
    "nginx": ("web", "nginx"), "httpd": ("web", "Apache httpd"), "apache2": ("web", "Apache httpd"),
    "lighttpd": ("web", "lighttpd"), "w3wp": ("web", "IIS worker"), "inetinfo": ("web", "IIS"),
    "haproxy": ("web", "HAProxy"), "envoy": ("web", "Envoy"), "traefik": ("web", "Traefik"), "caddy": ("web", "Caddy"),
    "ohs": ("web", "Oracle HTTP Server"),
    "java": ("app", "JVM"), "javaw": ("app", "JVM"), "tomcat": ("app", "Tomcat"), "tomcat9": ("app", "Tomcat"),
    "node": ("app", "Node.js"), "dotnet": ("app", ".NET"), "php-fpm": ("app", "PHP-FPM"), "gunicorn": ("app", "gunicorn"),
    "uwsgi": ("app", "uWSGI"), "uvicorn": ("app", "uvicorn"), "puma": ("app", "Puma"), "beam.smp": ("app", "Erlang VM"),
    "frmweb": ("forms", "Forms runtime"), "rwserver": ("forms", "Reports Server"), "rwengine": ("forms", "Reports engine"),
    "tnslsnr": ("listener", "Oracle listener"), "oracle": ("db", "Oracle"),
    "postgres": ("db", "PostgreSQL"), "postmaster": ("db", "PostgreSQL"), "mysqld": ("db", "MySQL"),
    "mariadbd": ("db", "MariaDB"), "mongod": ("db", "MongoDB"), "mongos": ("db", "MongoDB router"),
    "redis-server": ("db", "Redis"), "memcached": ("db", "memcached"),
}
JVM_KINDS = (("weblogic.Server", "WebLogic"), ("org.apache.catalina", "Tomcat"), ("jboss-modules", "WildFly / JBoss"),
             ("org.jboss", "WildFly / JBoss"), ("glassfish", "GlassFish"), ("websphere", "WebSphere"),
             ("org.springframework.boot", "Spring Boot"), ("org.eclipse.jetty", "Jetty"), ("elasticsearch", "Elasticsearch"),
             ("kafka.Kafka", "Kafka"))
PORT_LABEL = {80: "http", 443: "https", 8080: "http-alt", 8443: "https-alt", 7001: "WebLogic", 7002: "WebLogic SSL",
              9001: "Forms", 9002: "Forms SSL", 1521: "Oracle", 1522: "Oracle", 5432: "PostgreSQL", 3306: "MySQL",
              1433: "SQL Server", 27017: "MongoDB", 6379: "Redis", 11211: "memcached", 389: "LDAP", 636: "LDAPS",
              25: "SMTP", 587: "SMTP", 53: "DNS", 9200: "Elasticsearch", 5672: "AMQP", 9092: "Kafka", 2049: "NFS",
              445: "SMB", 22: "SSH", 3389: "RDP", 5985: "WinRM"}
LOOPBACK = ("127.", "::1", "0:0:0:0:0:0:0:1", "::ffff:127.")
_HEX64 = re.compile(r"([0-9a-f]{64})")
_POD = re.compile(r"pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})")


def _iso(ts: Optional[float] = None) -> Optional[str]:
    try:
        return datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError, TypeError):
        return None


def ascii_text(s, n: int = 300) -> str:
    return str(s or "")[:n].encode("ascii", "replace").decode("ascii")


def base_name(name: Optional[str]) -> str:
    n = (name or "").strip().lower().replace("\\", "/").rsplit("/", 1)[-1]
    return n[:-4] if n.endswith(".exe") else n


def classify(name: Optional[str], cmdline: str = "") -> Tuple[Optional[str], Optional[str]]:
    """(role, label) of a process name: web | app | forms | listener | db, None when unknown.
    Oracle server processes are named oracle<SID> / ora_<x>_<SID>; JVMs are told apart by
    their main class."""
    b = base_name(name)
    if b in KNOWN:
        role, label = KNOWN[b]
    elif b.startswith("ora_") or (b.startswith("oracle") and len(b) > 6):
        role, label = "db", "Oracle"
    elif b.startswith("php-fpm"):
        role, label = "app", "PHP-FPM"
    elif b.startswith("python") and any(x in (cmdline or "") for x in ("gunicorn", "uvicorn", "uwsgi", "manage.py", "flask")):
        role, label = "app", "Python app"
    else:
        return None, None
    if label == "JVM" and cmdline:
        for needle, lab in JVM_KINDS:
            if needle.lower() in cmdline.lower():
                label = lab
                break
    return role, label


def port_label(port) -> Optional[str]:
    try:
        return PORT_LABEL.get(int(port))
    except (TypeError, ValueError):
        return None


def is_loopback(ip: Optional[str]) -> bool:
    return bool(ip) and (str(ip).startswith(LOOPBACK) or str(ip) == "localhost")


# ── socket table: psutil, /proc/net/tcp, netstat -ano ──────────────────────
def conn_row(pid, transport, lip, lport, rip, rport, status) -> dict:
    return {"pid": pid, "transport": transport, "lip": lip, "lport": lport, "rip": rip or None,
            "rport": rport or None, "status": (status or "").upper() or None}


def from_psutil(table) -> List[dict]:
    out = []
    for c in table:
        la = c.laddr if c.laddr else None
        ra = c.raddr if c.raddr else None
        if not la:
            continue
        transport = "tcp" if c.type == socket.SOCK_STREAM else "udp"
        out.append(conn_row(c.pid, transport, la[0], la[1], ra[0] if ra else None, ra[1] if ra else None, c.status))
    return out


_TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
               "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}


def _hex_addr(s: str) -> Tuple[str, int]:
    ip_hex, port_hex = s.split(":")
    port = int(port_hex, 16)
    if len(ip_hex) == 8:
        ip = socket.inet_ntop(socket.AF_INET, bytes.fromhex(ip_hex)[::-1])
    else:
        raw = bytes.fromhex(ip_hex)
        words = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
        ip = socket.inet_ntop(socket.AF_INET6, words)
        if ip.startswith("::ffff:") and "." in ip:
            ip = ip[7:]
    return ip, port


def parse_proc_net_tcp(text: str, inode_pid: Dict[str, int]) -> List[dict]:
    """/proc/net/tcp or tcp6 text -> rows; `inode_pid` maps socket inodes to pids
    (from /proc/<pid>/fd links). Rows of sockets without a known owner keep pid None."""
    out = []
    for line in (text or "").splitlines()[1:]:
        p = line.split()
        if len(p) < 10:
            continue
        try:
            lip, lport = _hex_addr(p[1])
            rip, rport = _hex_addr(p[2])
        except (ValueError, OSError):
            continue
        st = _TCP_STATES.get(p[3].upper(), p[3])
        remote = None if (rport == 0 and rip in ("0.0.0.0", "::")) else rip
        out.append(conn_row(inode_pid.get(p[9]), "tcp", lip, lport, remote, rport if remote else None,
                            "LISTEN" if st == "LISTEN" else st))
    return out


def _split_hostport(s: str) -> Tuple[Optional[str], Optional[int]]:
    s = s.strip()
    if s.startswith("["):
        host, _, port = s[1:].partition("]:")
    else:
        host, _, port = s.rpartition(":")
    try:
        return host, int(port)
    except ValueError:
        return None, None


def parse_netstat(text: str) -> List[dict]:
    """Windows `netstat -ano` (TCP rows) -> rows. LISTENING -> LISTEN."""
    out = []
    for line in (text or "").splitlines():
        p = line.split()
        if len(p) != 5 or p[0].upper() != "TCP":
            continue
        lip, lport = _split_hostport(p[1])
        rip, rport = _split_hostport(p[2])
        if lport is None:
            continue
        st = p[3].upper()
        st = "LISTEN" if st == "LISTENING" else st
        try:
            pid = int(p[4])
        except ValueError:
            pid = None
        remote = None if st == "LISTEN" or rip in ("0.0.0.0", "::", "*") or not rport else rip
        out.append(conn_row(pid, "tcp", lip, lport, remote, rport if remote else None, st))
    return out


def _proc_inodes() -> Dict[str, int]:
    out = {}
    try:
        pids = [d for d in os.listdir("/proc") if d.isdigit()]
    except OSError:
        return out
    for pid in pids:
        fd_dir = f"/proc/{pid}/fd"
        try:
            for fd in os.listdir(fd_dir):
                try:
                    link = os.readlink(f"{fd_dir}/{fd}")
                except OSError:
                    continue
                if link.startswith("socket:["):
                    out[link[8:-1]] = int(pid)
        except OSError:
            continue
    return out


def socket_table(psutil_mod=None, run: Callable = None) -> Tuple[List[dict], Optional[str]]:
    """Every inet socket with its owner: psutil first; /proc/net/tcp (Linux) or netstat -ano
    (Windows) when psutil may not read it."""
    import psutil as _ps
    ps = psutil_mod or _ps
    try:
        return from_psutil(ps.net_connections(kind="inet"))[:MAX_CONN_ROWS], None
    except (ps.AccessDenied, PermissionError, OSError) as e:
        err = f"socket table not readable through psutil ({type(e).__name__})"
    if IS_WIN:
        try:
            if run is None:
                flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
                text = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, timeout=10,
                                      creationflags=flags).stdout
                text += subprocess.run(["netstat", "-ano", "-p", "TCPv6"], capture_output=True, text=True, timeout=10,
                                       creationflags=flags).stdout
            else:
                text = run()
            return parse_netstat(text)[:MAX_CONN_ROWS], err + "; read with netstat -ano"
        except (OSError, subprocess.SubprocessError) as e2:
            return [], err + f"; netstat failed: {type(e2).__name__} (run the agent as LocalSystem)"
    rows: List[dict] = []
    inodes = _proc_inodes()
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(f, "r", encoding="ascii", errors="replace") as fh:
                rows += parse_proc_net_tcp(fh.read(), inodes)
        except OSError:
            continue
    return rows[:MAX_CONN_ROWS], err + "; read from /proc/net/tcp (run the agent as root to see every owner)"


def local_addresses(psutil_mod=None) -> List[str]:
    import psutil as _ps
    ps = psutil_mod or _ps
    out = set()
    try:
        for addrs in ps.net_if_addrs().values():
            for a in addrs:
                if a.family in (socket.AF_INET, socket.AF_INET6) and a.address:
                    out.add(a.address.split("%")[0])
    except (OSError, AttributeError):
        pass
    return sorted(out)


# ── grouping (pure: unit-tested with /proc and netstat fixtures) ────────────
def listening_by_pid(rows: Iterable[dict]) -> Dict[int, List[dict]]:
    out: Dict[int, List[dict]] = {}
    for r in rows:
        if r["transport"] == "tcp" and r["status"] == "LISTEN" and r["pid"]:
            item = {"ip": r["lip"], "port": r["lport"]}
            if item not in out.setdefault(r["pid"], []):
                out[r["pid"]].append(item)
    return out


def listener_groups(listening: Dict[int, List[dict]], names: Dict[int, str], cmdlines: Dict[int, str],
                    ppids: Dict[int, int]) -> List[dict]:
    """The picker: one entry per listening program (children of a listening parent of the same
    name fold into it - nginx workers, postgres)."""
    groups: Dict[str, dict] = {}
    for pid, socks in listening.items():
        name = names.get(pid) or f"pid {pid}"
        b = base_name(name)
        if ppids.get(pid) in listening and base_name(names.get(ppids.get(pid))) == b:
            pid_root = ppids[pid]
        else:
            pid_root = pid
        role, label = classify(name, cmdlines.get(pid_root, "") or cmdlines.get(pid, ""))
        key = f"{b}|{label or ''}"
        g = groups.setdefault(key, {"name": b, "role": role, "label": label or b, "ports": [], "pids": []})
        for s in socks:
            if s["port"] not in g["ports"]:
                g["ports"].append(s["port"])
        if pid_root not in g["pids"]:
            g["pids"].append(pid_root)
    out = sorted(groups.values(), key=lambda g: (g["role"] is None, g["role"] or "", g["name"]))
    for g in out:
        g["ports"].sort()
        g["pids"] = g["pids"][:20]
    return out


def descendants(roots: Iterable[int], ppids: Dict[int, int], cap: int = MAX_PROCS) -> List[int]:
    kids: Dict[int, List[int]] = {}
    for pid, pp in ppids.items():
        if pp is not None and pp != pid:
            kids.setdefault(pp, []).append(pid)
    out, todo, seen = [], list(roots), set(roots)
    while todo and len(out) < cap:
        p = todo.pop(0)
        for k in sorted(kids.get(p, [])):
            if k not in seen:
                seen.add(k)
                out.append(k)
                todo.append(k)
    return out[:cap]


def select_processes(args: dict, rows: List[dict], names: Dict[int, str], cmdlines: Dict[int, str],
                     ppids: Dict[int, int]) -> Tuple[Dict[int, str], bool]:
    """{pid: why} for the service described by args, and whether the list was capped."""
    listening = listening_by_pid(rows)
    want_ports = {int(p) for p in (args.get("ports") or []) if str(p).isdigit()}
    want_names = {base_name(n) for n in (args.get("names") or []) if n}
    want_pids = {int(p) for p in (args.get("pids") or []) if str(p).isdigit()}
    sel: Dict[int, str] = {}
    if want_ports or want_names or want_pids:
        for pid, socks in listening.items():
            if want_ports and any(s["port"] in want_ports for s in socks):
                sel[pid] = "listener"
        for pid, n in names.items():
            if want_names and base_name(n) in want_names:
                sel.setdefault(pid, "selected")
        for pid in want_pids:
            if pid in names:
                sel.setdefault(pid, "selected")
    else:
        for pid in listening:
            role, _l = classify(names.get(pid), cmdlines.get(pid, ""))
            if role:
                sel[pid] = "listener"
    # a child listening on the same port as its parent (pre-fork workers) is a child, not a root
    if args.get("children", True):
        for k in descendants(list(sel), ppids):
            sel.setdefault(k, "child")
    capped = len(sel) > MAX_PROCS
    if capped:
        keep = sorted(sel, key=lambda p: (sel[p] == "child", p))[:MAX_PROCS]
        sel = {p: sel[p] for p in keep}
    return sel, capped


def owner_index(rows: List[dict]) -> Dict[tuple, int]:
    """(local ip, local port, remote ip, remote port) -> pid, for resolving same-host peers."""
    out = {}
    for r in rows:
        if r["rip"] and r["pid"]:
            out[(r["lip"], r["lport"], r["rip"], r["rport"])] = r["pid"]
    return out


def _norm_ip(ip: Optional[str]) -> Optional[str]:
    if ip and ip.startswith("::ffff:") and "." in ip:
        return ip[7:]
    return ip


def local_peer(r: dict, index: Dict[tuple, int], local_ips: set) -> Optional[int]:
    """The pid on this host at the other end of socket r (process <-> process via the 4-tuple)."""
    rip = _norm_ip(r["rip"])
    if not rip or not (is_loopback(rip) or rip in local_ips):
        return None
    for lip in {r["lip"], _norm_ip(r["lip"]), "::ffff:" + str(_norm_ip(r["lip"]))}:
        for rr in {r["rip"], rip, "::ffff:" + rip}:
            pid = index.get((rr, r["rport"], lip, r["lport"]))
            if pid:
                return pid
    return None


def group_edges(rows: List[dict], selected: Iterable[int], listen_ports: set, index: Dict[tuple, int],
                local_ips: set) -> Tuple[List[dict], set]:
    """Connections of the selected processes grouped into edges; also returns the same-host peer
    pids found through the 4-tuple (so they can be shown even when not selected)."""
    sel = set(selected)
    groups: Dict[tuple, dict] = {}
    peers = set()
    for r in rows:
        if r["pid"] not in sel or not r["rip"] or r["status"] == "LISTEN":
            continue
        inbound = r["lport"] in listen_ports and r["rport"] not in listen_ports or \
            (r["lport"] in listen_ports and r["rport"] in listen_ports and r["lport"] < r["rport"])
        rip = _norm_ip(r["rip"])
        if inbound:
            key = (r["pid"], "in", r["transport"], r["lport"], rip)
        else:
            key = (r["pid"], "out", r["transport"], rip, r["rport"])
        g = groups.get(key)
        if g is None:
            if len(groups) >= MAX_EDGES:
                continue
            g = groups[key] = {"pid": r["pid"], "direction": "in" if inbound else "out", "transport": r["transport"],
                               "local_ip": _norm_ip(r["lip"]), "local_port": r["lport"] if inbound else None,
                               "remote_ip": rip, "remote_port": None if inbound else r["rport"], "count": 0,
                               "states": {}, "client_ports": [], "peer_pid": None, "peer_name": None,
                               "port_label": port_label(r["lport"] if inbound else r["rport"])}
        g["count"] += 1
        st = r["status"] or "?"
        g["states"][st] = g["states"].get(st, 0) + 1
        cp = r["rport"] if inbound else r["lport"]
        if len(g["client_ports"]) < MAX_CLIENT_PORTS and cp not in g["client_ports"]:
            g["client_ports"].append(cp)
        peer = local_peer(r, index, local_ips)
        if peer and peer != r["pid"]:
            g["peer_pid"] = g["peer_pid"] or peer
            peers.add(peer)
    out = list(groups.values())
    out.sort(key=lambda e: (e["pid"], e["direction"], -e["count"]))
    return out, peers


def find_matches(match: List[dict], rows: List[dict]) -> List[dict]:
    """Peer mode: owners of sockets local_port <- remote_ip:remote_port."""
    want = {}
    for m in (match or [])[:MAX_MATCH]:
        try:
            want[(int(m["local_port"]), _norm_ip(str(m["remote_ip"])), int(m["remote_port"]))] = m
        except (KeyError, TypeError, ValueError):
            continue
    out = []
    for r in rows:
        if not r["rip"] or not r["pid"]:
            continue
        k = (r["lport"], _norm_ip(r["rip"]), r["rport"])
        if k in want:
            out.append({"local_port": k[0], "remote_ip": k[1], "remote_port": k[2], "pid": r["pid"]})
    return out


def container_of(pid: int, reader: Callable = None) -> Tuple[Optional[str], Optional[str]]:
    """(container id[:12], kubernetes pod uid) from /proc/<pid>/cgroup; (None, None) on Windows
    or for host processes."""
    if IS_WIN:
        return None, None
    try:
        if reader is None:
            with open(f"/proc/{pid}/cgroup", "r", encoding="ascii", errors="replace") as f:
                text = f.read(8192)
        else:
            text = reader(pid)
    except OSError:
        return None, None
    pod = _POD.search(text)
    cid = _HEX64.search(text)
    return (cid.group(1)[:12] if cid else None), (pod.group(1).replace("_", "-") if pod else None)


# ── process details ────────────────────────────────────────────────────────
def describe(ps, pids: Dict[int, str], sample: float, budget_end: float, own: set,
             listening: Dict[int, List[dict]], conn_count: Dict[int, int], sleep: Callable = time.sleep) -> Tuple[List[dict], List[str]]:
    procs, partial = {}, []
    for pid in pids:
        try:
            procs[pid] = ps.Process(pid)
            if sample:
                procs[pid].cpu_percent(None)
        except ps.Error:
            continue
    if sample and procs:
        sleep(sample)
    out = []
    for pid, why in pids.items():
        p = procs.get(pid)
        if p is None:
            continue
        if time.process_time() > budget_end:
            partial.append(f"CPU budget reached: details of {len(pids) - len(out)} process(es) skipped")
            break
        try:
            with p.oneshot():
                info = p.as_dict(attrs=["pid", "ppid", "name", "exe", "username", "create_time", "num_threads", "cmdline"],
                                 ad_value=None)
                try:
                    mem = round(p.memory_info().rss / 1048576.0, 1)
                except ps.Error:
                    mem = None
                try:
                    cpu = round(p.cpu_percent(None), 1) if sample else None
                except ps.Error:
                    cpu = None
        except ps.NoSuchProcess:
            continue
        except ps.Error:
            info, mem, cpu = {"pid": pid}, None, None
        cmd = " ".join(info.get("cmdline") or [])
        role, label = classify(info.get("name"), cmd)
        cid, pod = container_of(pid)
        out.append({"pid": pid, "ppid": info.get("ppid"), "name": info.get("name"), "label": label, "role": role,
                    "user": info.get("username"), "exe": info.get("exe") or None, "cmdline": cmd[:CMDLINE_MAX] or None,
                    "create_time": info.get("create_time"), "started_at": _iso(info.get("create_time")) if info.get("create_time") else None,
                    "cpu_percent": cpu, "memory_rss_mb": mem, "threads": info.get("num_threads"),
                    "connections": conn_count.get(pid, 0), "listening": listening.get(pid, []),
                    "container_id": cid, "k8s_pod": pod, "why": why, "agent": pid in own})
    return out, partial


# ── database sessions (every client session, idle ones too) ────────────────
def _f(v):
    try:
        return round(float(v), 1) if v is not None else None
    except (TypeError, ValueError):
        return None


def pg_sessions(params: dict) -> List[dict]:
    from collectors import apm_db as AD
    conn = AD.pg_connect({**params, "connect_timeout": 3})
    try:
        cur = conn.cursor()
        cur.execute("SET statement_timeout = 4000")
        cur.execute("SHOW server_version_num")
        ver = int(cur.fetchone()[0])
        bt = "AND backend_type = 'client backend'" if ver >= 100000 else ""
        cur.execute(f"""
            SELECT pid, usename, client_addr::text, client_port, application_name, state, wait_event_type, wait_event,
                   EXTRACT(EPOCH FROM (now() - COALESCE(query_start, backend_start))) * 1000, query, datname,
                   backend_start, pg_blocking_pids(pid)
            FROM pg_stat_activity
            WHERE pid <> pg_backend_pid() {bt}
            ORDER BY backend_start LIMIT {MAX_SESSIONS + 1}""")
        rows = []
        for pid, usr, addr, port, app, state, wt, we, el, q, dat, bs, blk in cur.fetchall():
            rows.append({"session_id": str(pid), "server_pid": pid, "user_name": usr, "client_addr": addr,
                         "client_port": port, "client_pid": None, "machine": None, "program": app, "state": state,
                         "wait_class": wt, "wait_event": we, "elapsed_ms": _f(el),
                         "statement": AD.normalize_sql(q)[:400] if state and state != "idle" else None,
                         "db_name": dat, "logon_time": bs.isoformat() if bs else None,
                         "blocked_by": ",".join(str(b) for b in (blk or [])) or None})
        return rows
    finally:
        conn.close()


def my_sessions(params: dict) -> List[dict]:
    from collectors import apm_db as AD
    conn = AD.my_connect(params)
    try:
        with conn.cursor() as c:
            c.execute(f"""SELECT ID, USER, HOST, DB, COMMAND, TIME, STATE, INFO FROM information_schema.PROCESSLIST
                          WHERE ID <> CONNECTION_ID() AND COMMAND NOT IN ('Daemon', 'Binlog Dump') LIMIT {MAX_SESSIONS + 1}""")
            rows = []
            for pid, usr, host, db, cmd, secs, state, info in c.fetchall():
                addr, _, port = (host or "").rpartition(":")
                if not port.isdigit():
                    addr, port = host, ""
                rows.append({"session_id": str(pid), "server_pid": None, "user_name": usr, "client_addr": addr or None,
                             "client_port": int(port) if port.isdigit() else None, "client_pid": None, "machine": None,
                             "program": None, "state": cmd, "wait_class": None, "wait_event": state,
                             "elapsed_ms": _f((secs or 0) * 1000), "statement": AD.normalize_sql(info)[:400] if info else None,
                             "db_name": db, "logon_time": None, "blocked_by": None})
            return rows
    finally:
        conn.close()


def ora_sessions(params: dict) -> List[dict]:
    """v$session: machine + port (client), process (client OS pid), v$process.spid (server process)."""
    from collectors import apm_db as AD
    conn = AD.ora_connect(params)
    try:
        cur = conn.cursor()
        try:
            cur.execute(f"""
                SELECT s.sid || ',' || s.serial#, s.username, s.machine, s.port, s.process, p.spid, s.program, s.module,
                       s.status, s.wait_class, s.event, s.last_call_et * 1000, s.blocking_session, s.osuser, s.logon_time,
                       (SELECT SUBSTR(q.sql_text, 1, 400) FROM v$sqlstats q WHERE q.sql_id = s.sql_id AND ROWNUM = 1)
                FROM v$session s LEFT JOIN v$process p ON p.addr = s.paddr
                WHERE s.type = 'USER' AND s.sid <> SYS_CONTEXT('USERENV', 'SID') AND ROWNUM <= {MAX_SESSIONS + 1}""")
        except Exception as e:                                  # noqa: BLE001
            if "ORA-00942" in str(e) or "ORA-01031" in str(e):
                raise AD.ApmUnavailable("no access to V$SESSION / V$PROCESS",
                                        f"GRANT SELECT ON V_$SESSION TO {params.get('user')}; "
                                        f"GRANT SELECT ON V_$PROCESS TO {params.get('user')}; "
                                        f"GRANT SELECT ON V_$SQLSTATS TO {params.get('user')};   -- as SYS")
            raise
        rows = []
        for sid, usr, mach, port, cpid, spid, prog, mod, st, wc, ev, el, blk, osu, logon, txt in cur.fetchall():
            rows.append({"session_id": sid, "server_pid": int(spid) if str(spid or "").isdigit() else None,
                         "user_name": usr, "client_addr": None, "client_port": int(port) if port else None,
                         "client_pid": str(cpid) if cpid else None, "machine": mach, "os_user": osu,
                         "program": prog or mod, "state": st, "wait_class": wc, "wait_event": ev, "elapsed_ms": _f(el),
                         "statement": AD.normalize_sql(txt)[:400] if txt and st == "ACTIVE" else None, "db_name": None,
                         "logon_time": logon.isoformat() if hasattr(logon, "isoformat") else None,
                         "blocked_by": str(blk) if blk else None})
        return rows
    finally:
        conn.close()


def mongo_sessions(params: dict) -> List[dict]:
    """MongoDB: operations running now (killOp works on operations, not idle connections)."""
    from collectors import apm_db as AD
    rows = AD.mongo_live(params)
    for r in rows:
        r.setdefault("server_pid", None)
        r.setdefault("client_pid", None)
        r.setdefault("machine", None)
    return rows


SESSION_READERS = {"postgresql": pg_sessions, "mysql": my_sessions, "mariadb": my_sessions,
                   "oracle": ora_sessions, "mongodb": mongo_sessions}


def db_targets(services: List[Tuple[str, str, dict]], local_ips: set, host_names: set, listen_ports: set,
               out_endpoints: set, db_ports: set, db_services: set) -> List[Tuple[str, str, dict]]:
    """The inspected services the workflow reaches: a database listening here among the
    selected processes, the endpoint of an outbound edge, or asked for by port / name."""
    out = []
    for engine, svc, params in services:
        try:
            port = int(params.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        host = str(params.get("host") or "127.0.0.1").strip().lower()
        local = is_loopback(host) or host in local_ips or host in host_names or host in ("", "0.0.0.0")
        hit = svc in db_services or (port and port in db_ports and local) or (local and port in listen_ports)
        if not hit and port:
            hit = (host, port) in out_endpoints or (local and any(p == port and (is_loopback(ip) or ip in local_ips)
                                                                   for ip, p in out_endpoints))
        if hit:
            out.append((engine, svc, params))
    return out[:MAX_DB_SERVICES]


def read_sessions(targets: List[Tuple[str, str, dict]], deadline: float, readers: Dict[str, Callable] = None) -> List[dict]:
    readers = readers or SESSION_READERS
    out = []
    for engine, svc, params in targets:
        base = {"engine": engine, "service_name": svc, "host": params.get("host"), "port": params.get("port")}
        fn = readers.get(engine)
        if fn is None:
            out.append({**base, "ok": False, "sessions": [], "error": f"sessions are not read for {engine}"})
            continue
        if time.time() > deadline:
            out.append({**base, "ok": False, "sessions": [], "error": "skipped: time budget of the request used up"})
            continue
        try:
            rows = fn(params)
            out.append({**base, "ok": True, "sessions": rows[:MAX_SESSIONS], "truncated": len(rows) > MAX_SESSIONS})
        except Exception as e:                                  # noqa: BLE001 - reported, never raised
            out.append({**base, "ok": False, "sessions": [], "error": ascii_text(getattr(e, "detail", None) or e, 300),
                        "hint": ascii_text(getattr(e, "hint", ""), 400) or None})
    return out


# ── the command ────────────────────────────────────────────────────────────
def apm_workflow(args: dict, psutil_mod=None, services_fn: Callable = None, sleep: Callable = time.sleep,
                 table_fn: Callable = None) -> dict:
    """Console command `apm_workflow` (see the module docstring)."""
    import psutil as _ps
    ps = psutil_mod or _ps
    args = args or {}
    t0, c0 = time.time(), time.process_time()
    budget_end = c0 + CPU_BUDGET
    partial: List[str] = []
    try:
        sample = max(0.0, min(1.0, float(args.get("sample", 0.25))))
    except (TypeError, ValueError):
        sample = 0.25
    rows, err = (table_fn or socket_table)()
    if err:
        partial.append(err)
    local_ips = set(local_addresses(ps))
    try:
        hn = socket.gethostname()
    except OSError:
        hn = ""
    host_names = {hn.lower(), hn.lower().split(".")[0]} - {""}
    names, cmdlines, ppids = {}, {}, {}
    for p in ps.process_iter(["pid", "ppid", "name"]):
        try:
            names[p.info["pid"]] = p.info.get("name") or ""
            ppids[p.info["pid"]] = p.info.get("ppid")
        except (ps.Error, KeyError):
            continue
    listening = listening_by_pid(rows)
    for pid in listening:                                         # cmdlines only for listeners (JVM kind)
        try:
            cmdlines[pid] = " ".join(ps.Process(pid).cmdline() or [])[:2000]
        except ps.Error:
            pass
    services = listener_groups(listening, names, cmdlines, ppids)
    matches = find_matches(args.get("match") or [], rows)
    if args.get("db_only"):
        sel, capped = {}, False
    elif args.get("match") and not (args.get("ports") or args.get("names") or args.get("pids")):
        sel = {m["pid"]: "match" for m in matches}
        capped = False
    else:
        sel, capped = select_processes(args, rows, names, cmdlines, ppids)
        for m in matches:
            sel.setdefault(m["pid"], "match")
    listen_ports = {s["port"] for socks in listening.values() for s in socks}
    index = owner_index(rows)
    edges, peers = group_edges(rows, sel, listen_ports, index, local_ips)
    for p in sorted(peers):
        if p not in sel and len(sel) < MAX_PROCS:
            sel[p] = "peer"
    if len(peers - set(sel)):
        partial.append(f"{len(peers - set(sel))} same-host peer process(es) not detailed (cap {MAX_PROCS})")
    if capped:
        partial.append(f"more than {MAX_PROCS} processes: the first {MAX_PROCS} are shown")
    # peers get their own edges too (their side of the local connections)
    extra = [p for p, why in sel.items() if why == "peer"]
    if extra:
        more, _ = group_edges(rows, extra, listen_ports, index, local_ips)
        edges += more
    conn_count: Dict[int, int] = {}
    for r in rows:
        if r["pid"] in sel and r["rip"]:
            conn_count[r["pid"]] = conn_count.get(r["pid"], 0) + 1
    try:
        from collectors.response_actions import own_pids
        own = own_pids()
    except Exception:                                             # noqa: BLE001
        own = {os.getpid()}
    procs, why = describe(ps, sel, sample, budget_end, own, listening, conn_count, sleep)
    partial += why
    for e in edges:
        if e["peer_pid"]:
            e["peer_name"] = names.get(e["peer_pid"])
    for m in matches:
        m["name"] = names.get(m["pid"])
    db: List[dict] = []
    if args.get("db", True):
        try:
            svcs = (services_fn or _configured_services)()
        except Exception as e:                                    # noqa: BLE001
            svcs = []
            partial.append(ascii_text(f"DB inspector services not readable: {e}", 200))
        sel_listen = {s["port"] for pid in sel for s in listening.get(pid, [])}
        out_ep = {(e["remote_ip"], e["remote_port"]) for e in edges if e["direction"] == "out"}
        db_ports = {int(p) for p in (args.get("db_ports") or []) if str(p).isdigit()}
        db_svcs = {str(s) for s in (args.get("db_services") or []) if s}
        targets = db_targets(svcs, local_ips, host_names, sel_listen, out_ep, db_ports, db_svcs)
        db = read_sessions(targets, t0 + DB_DEADLINE)
    return {"success": True, "os": "windows" if IS_WIN else "linux", "host": hn, "local_ips": sorted(local_ips),
            "collected_at": _iso(), "cpu_s": round(time.process_time() - c0, 3), "wall_s": round(time.time() - t0, 3),
            "partial": partial, "truncated": capped, "services": services[:100], "processes": procs,
            "edges": edges[:MAX_EDGES], "db": db, "matches": matches}


def _configured_services():
    from collectors.apm_db import configured_services
    return configured_services()
