"""procfs / cgroup helpers for containers on Linux (v9.4).

PID -> container
    /proc/<pid>/cgroup names the cgroup of a process. Every runtime puts the 64-hex container id
    in it; the layouts this module understands (cgroup v1 lines "N:controllers:/path", cgroup v2
    the single line "0::/path"):

      Docker, cgroupfs driver        /docker/<id>
      Docker, systemd driver         /system.slice/docker-<id>.scope
      Podman (root / rootless)       /machine.slice/libpod-<id>.scope[/container]
                                     /user.slice/user-1000.slice/user@1000.service/.../libpod-<id>.scope
      Kubernetes + containerd        /kubepods/<qos>/pod<uid>/<id>                  (cgroupfs driver)
                                     /kubepods.slice/kubepods-<qos>.slice/kubepods-<qos>-pod<uid_with_underscores>.slice/cri-containerd-<id>.scope
      Kubernetes + CRI-O             .../crio-<id>.scope   (crio-conmon-<id>.scope is the monitor, not the container)

    Inside a pod with a private cgroup namespace (the DaemonSet) the path is relative to the
    agent's own cgroup and starts with "/../.."; the id is still in it, and `cgroup_dir` strips
    the ".." parts to find the directory under the host's cgroup mount.

Network of a container
    A container with its own network namespace has its sockets in /proc/<pid>/net/tcp|tcp6|udp|udp6
    (the host-wide table does not show them); bytes per interface are in /proc/<pid>/net/dev.

HOST_PROC (default /proc) and HOST_CGROUP_ROOT (default /sys/fs/cgroup) let the Kubernetes node
agent read the host's trees from read-only mounts. Every function here is read-only and never
raises for a process that vanished: it returns None / empty.
"""
from __future__ import annotations

import os
import re
import socket
import struct
from typing import Iterable, Optional

PROC = os.environ.get("HOST_PROC") or "/proc"
CGROUP_ROOT = os.environ.get("HOST_CGROUP_ROOT") or "/sys/fs/cgroup"

_HEX64 = re.compile(r"[0-9a-f]{64}")
_POD = re.compile(r"pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})")
_MONITOR = ("conmon", "crio-conmon-", "libpod-conmon-")

TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
              "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}


def _read(path: str, limit: int = 65536) -> Optional[str]:
    try:
        with open(path, "rb") as fh:
            return fh.read(limit).decode("utf-8", "replace")
    except OSError:
        return None


def runtime_hint(component: str) -> Optional[str]:
    c = component
    if c.startswith("docker-") or c == "docker":
        return "docker"
    if c.startswith("libpod-"):
        return "podman"
    if c.startswith("cri-containerd-") or c.startswith("containerd-"):
        return "containerd"
    if c.startswith("crio-"):
        return "cri-o"
    return None


def parse_cgroup(text: Optional[str]) -> Optional[dict]:
    """{container_id, runtime (hint or None), pod_uid, path} for the content of /proc/<pid>/cgroup, or
    None for a process that is not in a container (or is a runtime monitor such as conmon)."""
    if not text:
        return None
    best = None
    for line in text.splitlines():
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        path = parts[2].strip()
        if not path or path == "/":
            continue
        comps = [c for c in path.split("/") if c]
        for i in range(len(comps) - 1, -1, -1):
            comp = comps[i]
            m = _HEX64.search(comp)
            if not m:
                continue
            if any(comp.startswith(p) for p in _MONITOR):
                return None
            hint = runtime_hint(comp)
            if hint is None:
                parent = comps[i - 1] if i else ""
                if parent == "docker":
                    hint = "docker"
                elif parent.startswith("libpod"):
                    hint = "podman"
            pm = _POD.search(path)
            cand = {"container_id": m.group(0), "runtime": hint,
                    "pod_uid": pm.group(1).replace("_", "-") if pm else None, "path": path,
                    "v2": parts[0] == "0" and parts[1] == ""}
            # prefer the unified (v2) line; any line with an id otherwise
            if best is None or (cand["v2"] and not best["v2"]):
                best = cand
            break
    return best


def container_of_pid(pid: int) -> Optional[dict]:
    return parse_cgroup(_read(f"{PROC}/{pid}/cgroup"))


def all_pids() -> list[int]:
    try:
        return [int(n) for n in os.listdir(PROC) if n.isdigit()]
    except OSError:
        return []


def scan(pids: Optional[Iterable[int]] = None) -> dict[str, list[int]]:
    """container id -> host PIDs of its processes (one pass over /proc)."""
    out: dict[str, list[int]] = {}
    for pid in (pids if pids is not None else all_pids()):
        info = container_of_pid(pid)
        if info:
            out.setdefault(info["container_id"], []).append(pid)
    return out


def cgroup_dir(path: str, controller: Optional[str] = None, root: Optional[str] = None) -> Optional[str]:
    """The directory of a cgroup path under the host cgroup mount (v2 unified, or a v1 controller).
    Leading '/..' parts (a private cgroup namespace) are dropped."""
    root = root or CGROUP_ROOT
    comps = [c for c in (path or "").split("/") if c and c != ".."]
    rel = "/".join(comps)
    cands = []
    if controller:
        cands += [os.path.join(root, controller, rel)]
        if controller in ("cpu", "cpuacct"):
            cands += [os.path.join(root, "cpu,cpuacct", rel), os.path.join(root, "cpuacct,cpu", rel)]
    else:
        cands += [os.path.join(root, rel), os.path.join(root, "unified", rel)]
    # Podman v2: the processes sit in .../libpod-<id>.scope/container; the stats are on the scope too
    for c in cands:
        if os.path.isdir(c):
            return c
    return None


def cgroup_paths(pid: int) -> dict:
    """{'unified': path, '<controller>': path, ...} from /proc/<pid>/cgroup."""
    out = {}
    for line in (_read(f"{PROC}/{pid}/cgroup") or "").splitlines():
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        if parts[0] == "0" and parts[1] == "":
            out["unified"] = parts[2]
        for ctl in parts[1].split(","):
            if ctl:
                out[ctl.replace("name=", "")] = parts[2]
    return out


def _int(text: Optional[str]) -> Optional[int]:
    try:
        return int((text or "").strip().split()[0])
    except (ValueError, IndexError):
        return None


def _kv(text: Optional[str]) -> dict:
    out = {}
    for ln in (text or "").splitlines():
        p = ln.split()
        if len(p) == 2 and p[1].lstrip("-").isdigit():
            out[p[0]] = int(p[1])
    return out


def cgroup_usage(pid: int, root: Optional[str] = None) -> Optional[dict]:
    """CPU time (ns, cumulative), memory in use (bytes, without the inactive page cache - what
    `docker stats` shows), memory limit and number of PIDs for the container of `pid`, read from
    cgroup v2 (cpu.stat usage_usec, memory.current, memory.stat inactive_file, memory.max, pids.current)
    or v1 (cpuacct.usage, memory.usage_in_bytes, memory.stat total_inactive_file, memory.limit_in_bytes)."""
    paths = cgroup_paths(pid)
    if set(paths) == {"unified"}:                    # pure cgroup v2 (a hybrid host also has v1 controllers)
        d = cgroup_dir(paths["unified"], root=root)
        if d and os.path.basename(d) == "container" and not os.path.exists(os.path.join(d, "memory.current")):
            d = os.path.dirname(d)
        if not d:
            return None
        cpu = _kv(_read(os.path.join(d, "cpu.stat"))).get("usage_usec")
        mem = _int(_read(os.path.join(d, "memory.current")))
        stat = _kv(_read(os.path.join(d, "memory.stat")))
        lim_s = (_read(os.path.join(d, "memory.max")) or "").strip()
        lim = int(lim_s) if lim_s.isdigit() else None
        used = None if mem is None else max(0, mem - stat.get("inactive_file", 0))
        return {"cpu_ns": cpu * 1000 if cpu is not None else None, "mem": used, "mem_limit": lim,
                "pids": _int(_read(os.path.join(d, "pids.current"))), "cgroup": d}
    cpu_d = cgroup_dir(paths.get("cpuacct") or paths.get("cpu") or "", "cpuacct", root) if (paths.get("cpuacct") or paths.get("cpu")) else None
    mem_d = cgroup_dir(paths.get("memory") or "", "memory", root) if paths.get("memory") else None
    if not cpu_d and not mem_d:
        return None
    cpu = _int(_read(os.path.join(cpu_d, "cpuacct.usage"))) if cpu_d else None
    mem = _int(_read(os.path.join(mem_d, "memory.usage_in_bytes"))) if mem_d else None
    stat = _kv(_read(os.path.join(mem_d, "memory.stat"))) if mem_d else {}
    lim = _int(_read(os.path.join(mem_d, "memory.limit_in_bytes"))) if mem_d else None
    if lim is not None and lim >= 1 << 60:
        lim = None                                   # "no limit" in v1 is a huge number
    pids_d = cgroup_dir(paths.get("pids") or "", "pids", root) if paths.get("pids") else None
    used = None if mem is None else max(0, mem - stat.get("total_inactive_file", 0))
    return {"cpu_ns": cpu, "mem": used, "mem_limit": lim,
            "pids": _int(_read(os.path.join(pids_d, "pids.current"))) if pids_d else None, "cgroup": cpu_d or mem_d}


def netns_inode(pid: int) -> Optional[int]:
    try:
        return os.stat(f"{PROC}/{pid}/ns/net").st_ino
    except OSError:
        return None


def net_dev(pid: int) -> Optional[tuple[int, int]]:
    """(rx_bytes, tx_bytes) summed over the interfaces of the network namespace of `pid`, loopback excluded."""
    text = _read(f"{PROC}/{pid}/net/dev")
    if text is None:
        return None
    rx = tx = 0
    for ln in text.splitlines()[2:]:
        if ":" not in ln:
            continue
        name, rest = ln.split(":", 1)
        if name.strip() == "lo":
            continue
        f = rest.split()
        if len(f) >= 9:
            try:
                rx += int(f[0])
                tx += int(f[8])
            except ValueError:
                continue
    return rx, tx


def _addr(hexaddr: str, v6: bool) -> tuple[str, int]:
    ip_hex, port_hex = hexaddr.split(":")
    port = int(port_hex, 16)
    raw = bytes.fromhex(ip_hex)
    if not v6:
        ip = socket.inet_ntop(socket.AF_INET, struct.pack("<I", struct.unpack(">I", raw)[0]))
    else:
        words = struct.unpack(">4I", raw)
        ip = socket.inet_ntop(socket.AF_INET6, b"".join(struct.pack("<I", w) for w in words))
        if ip.startswith("::ffff:") and "." in ip:
            ip = ip[7:]
    return ip, port


def parse_net_table(text: Optional[str], transport: str, v6: bool) -> list[dict]:
    """Rows of /proc/<pid>/net/tcp (tcp6, udp, udp6): local / remote address and port, state, inode."""
    out = []
    for ln in (text or "").splitlines()[1:]:
        f = ln.split()
        if len(f) < 10:
            continue
        try:
            lip, lport = _addr(f[1], v6)
            rip, rport = _addr(f[2], v6)
        except (ValueError, OSError):
            continue
        st = f[3].upper()
        state = TCP_STATES.get(st, st) if transport == "tcp" else ("LISTEN" if st == "07" and rport == 0 else "NONE")
        out.append({"transport": transport, "local_ip": lip, "local_port": lport, "remote_ip": rip, "remote_port": rport,
                    "state": state, "inode": int(f[9]) if f[9].isdigit() else 0})
    return out


def sockets_of(pid: int) -> list[dict]:
    rows = []
    for name, transport, v6 in (("tcp", "tcp", False), ("tcp6", "tcp", True), ("udp", "udp", False), ("udp6", "udp", True)):
        rows += parse_net_table(_read(f"{PROC}/{pid}/net/{name}", 4 * 1024 * 1024), transport, v6)
    return rows


def socket_inodes(pid: int) -> set[int]:
    out = set()
    try:
        for fd in os.listdir(f"{PROC}/{pid}/fd"):
            try:
                link = os.readlink(f"{PROC}/{pid}/fd/{fd}")
            except OSError:
                continue
            if link.startswith("socket:["):
                try:
                    out.add(int(link[8:-1]))
                except ValueError:
                    pass
    except OSError:
        pass
    return out
