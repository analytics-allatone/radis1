"""Containers collector (v9.4): inventory, stats and per-container network flows.

Started with the posture collector (agent.py needs no new line). Every loop:

  detect      every 10 min: which runtimes answer here (adapters.detect) - Docker, Podman (rootful /
              rootless API, or the CLI), containerd / CRI-O through crictl. None: the collector idles
              and re-checks; nothing is sent from a machine without containers.
  inventory   every CONTAINER_INVENTORY_SECONDS (60): the normalised container list of every runtime,
              plus the Kubernetes node identity (DaemonSet). Sent as ONE `container_inventory` event only
              when something changed (state, restart count, image, ...) or every 15 min as a keep-alive.
  stats       every CONTAINER_STATS_SECONDS (30): per running container CPU % (of one core), memory in
              use and limit, network rx/tx (totals and bytes/s), PIDs - read from the container's cgroup
              and /proc/<pid>/net/dev on Linux, else from the runtime (Docker stats one-shot, crictl stats).
              One compact `container_stats` event.
  network     every CONTAINER_NET_SECONDS (10), Linux: the sockets of every container network namespace
              (/proc/<pid>/net/tcp|tcp6|udp|udp6 - the host-wide table does not show them). New
              connections and listening sockets are sent as ordinary `network` events (collector
              "containers") carrying the process and the container, so flows between containers and
              to the outside appear on the server. Containers on the host network are already seen by
              the host network collector (and attributed to their container by attribution.py).

.env keys: CONTAINERS_ENABLED (1), CONTAINER_INVENTORY_SECONDS, CONTAINER_STATS_SECONDS,
CONTAINER_NET_SECONDS, CONTAINER_NET_MAX_EVENTS (500 per pass). Log lines are ASCII.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Callable, Optional

from collectors.containers import adapters as A
from collectors.containers import attribution, cgroups, k8s_node

IS_LINUX = sys.platform.startswith("linux")
KEEPALIVE = 900.0
DETECT_EVERY = 600.0
VOLATILE = ("status_text",)


def _env_float(name: str, default: float, lo: float) -> float:
    try:
        return max(lo, float(os.environ.get(name) or default))
    except ValueError:
        return default


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _log(msg: str) -> None:
    print(A._a(f"[containers] {msg}", 600))


def inventory_digest(records: list[dict], k8s: Optional[dict]) -> str:
    stable = [{k: v for k, v in r.items() if k not in VOLATILE} for r in sorted(records, key=lambda x: x.get("id") or "")]
    blob = json.dumps({"c": stable, "k": {k: v for k, v in (k8s or {}).items() if k != "node_info"}}, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


def cpu_percent(prev: Optional[dict], cur: dict, wall: float) -> Optional[float]:
    """% of one CPU core since the previous sample (Docker's formula when the daemon gives system CPU time)."""
    if not prev or cur.get("cpu_ns") is None or prev.get("cpu_ns") is None:
        return None
    d_cpu = cur["cpu_ns"] - prev["cpu_ns"]
    if d_cpu < 0:
        return None                           # counter reset (container restarted)
    if cur.get("system_ns") and prev.get("system_ns") and cur.get("online_cpus"):
        d_sys = cur["system_ns"] - prev["system_ns"]
        if d_sys > 0:
            return round(d_cpu / d_sys * cur["online_cpus"] * 100.0, 2)
    d_wall = wall - prev.get("wall", wall)
    if d_wall <= 0:
        return None
    return round(d_cpu / (d_wall * 1e9) * 100.0, 2)


class ContainersCollector:
    def __init__(self, dispatch: Callable, machine_info: dict, inventory_interval: Optional[float] = None,
                 stats_interval: Optional[float] = None, net_interval: Optional[float] = None,
                 detect_fn: Callable = A.detect, env: Optional[dict] = None, kube_factory: Optional[Callable] = None,
                 clock: Callable = time.monotonic):
        self._dispatch = dispatch
        self._mi = machine_info
        self.inv_every = inventory_interval or _env_float("CONTAINER_INVENTORY_SECONDS", 60, 15)
        self.stats_every = stats_interval or _env_float("CONTAINER_STATS_SECONDS", 30, 10)
        self.net_every = net_interval or _env_float("CONTAINER_NET_SECONDS", 10, 3)
        self.net_max = int(_env_float("CONTAINER_NET_MAX_EVENTS", 500, 10))
        self._detect = detect_fn
        self._clock = clock
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.adapters: list = []
        self.absent: dict = {}
        self.records: list[dict] = []
        self.runtimes: list[dict] = []
        self.k8s = k8s_node.identity(env)
        self._kube_factory = kube_factory or (lambda: k8s_node.KubeApi(env))
        self._kube = None
        self._kube_err: Optional[str] = None
        self._node_info: Optional[dict] = None
        self._node_info_at: Optional[float] = None   # None = never (monotonic() can be < 600 s after boot)
        self._digest: Optional[str] = None
        self._sent_at: Optional[float] = None
        self._prev: dict[str, dict] = {}
        self._pidmap: dict[str, list[int]] = {}
        self._pidmap_at = -1e9
        self._seen_net: dict[int, set] = {}
        self._listen_sent: dict[int, set] = {}
        self.lock = threading.Lock()
        if self.k8s["in_cluster"]:
            if self.k8s["cluster"]:
                self._mi["k8s_cluster"] = self.k8s["cluster"]
            if self.k8s["node"]:
                self._mi["k8s_node"] = self.k8s["node"]

    # ── lifecycle ────────────────────────────────────────────────────────
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="containers")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        nxt = {"detect": 0.0, "inv": 0.0, "stats": 0.0, "net": 0.0}
        while not self._stop.is_set():
            now = self._clock()
            try:
                if now >= nxt["detect"]:
                    self.detect()
                    nxt["detect"] = now + DETECT_EVERY
                if self.adapters:
                    if now >= nxt["inv"]:
                        self.inventory_cycle()
                        nxt["inv"] = now + self.inv_every
                    if now >= nxt["stats"]:
                        self.stats_cycle()
                        nxt["stats"] = now + self.stats_every
                    if IS_LINUX and now >= nxt["net"]:
                        self.net_cycle()
                        nxt["net"] = now + self.net_every
            except Exception as e:  # noqa: BLE001 - one bad pass must not stop the collector
                _log(f"pass failed: {type(e).__name__}: {e}")
            due = min(nxt.values()) if self.adapters else nxt["detect"]
            self._stop.wait(max(1.0, min(60.0, due - self._clock())))

    # ── detection ────────────────────────────────────────────────────────
    def detect(self) -> list:
        found, absent = self._detect()
        before = {a.label for a in self.adapters}
        with self.lock:
            # keep the adapters that already answered (their inspect caches) when they are found again
            keep = {(a.runtime, a.endpoint): a for a in self.adapters}
            self.adapters = [keep.get((a.runtime, a.endpoint), a) for a in found]
            self.absent = absent
        attribution.enable(bool(self.adapters))
        now_labels = {a.label for a in self.adapters}
        if now_labels != before:
            if self.adapters:
                _log("runtimes: " + ", ".join(f"{a.label} {a.version or ''} ({a.endpoint})".strip() for a in self.adapters))
            elif before:
                _log("no container runtime answers any more")
            if before and not self.adapters:
                self.records = []
                self._send_inventory(force=True)       # the server marks this host's containers gone
        return self.adapters

    # ── inventory ────────────────────────────────────────────────────────
    def collect(self) -> tuple[list[dict], list[dict]]:
        records, runtimes = [], []
        for ad in list(self.adapters):
            info = {"runtime": ad.runtime, "label": ad.label, "endpoint": ad.endpoint, "kind": ad.kind,
                    "version": ad.version, "api_version": ad.api_version, "ok": True, "count": 0, "error": None}
            try:
                rows = ad.list()
                info["count"] = len(rows)
                records += rows
            except Exception as e:  # noqa: BLE001
                info["ok"] = False
                info["error"] = A._a(e.detail() if isinstance(e, A.H.HttpError) else str(e))
            runtimes.append(info)
        self._k8s_enrich(records)
        return records, runtimes

    def _k8s_enrich(self, records: list[dict]) -> None:
        if not (self.k8s["in_cluster"] and self.k8s["node"]):
            return
        if self._kube is None and self._kube_err is None:
            try:
                self._kube = self._kube_factory()
            except Exception as e:  # noqa: BLE001
                self._kube_err = A._a(f"no service-account access: {e}")
        if self._kube is None:
            return
        try:
            pods = k8s_node.pods_on_node(self._kube, self.k8s["node"])
            self._kube_err = None
        except Exception as e:  # noqa: BLE001
            self._kube_err = A._a(f"pods on {self.k8s['node']}: {e}")
            return
        for r in records:
            k = r.get("k8s")
            if not k:
                continue
            p = pods.get(k.get("pod_uid")) or next((v for v in pods.values() if v["pod"] == k.get("pod") and v["namespace"] == k.get("namespace")), None)
            if p:
                k.update({"owner_kind": p["owner_kind"], "owner_name": p["owner_name"], "phase": p["phase"],
                          "service_account": p["service_account"], "host_network": p["host_network"], "pod_ip": p["pod_ip"]})
                if p["pod_ip"] and not p["host_network"] and p["pod_ip"] not in (r.get("ips") or []):
                    r["ips"] = sorted(set(r.get("ips") or []) | {p["pod_ip"]})
        if self._node_info_at is None or self._clock() - self._node_info_at > 600:
            try:
                self._node_info = k8s_node.node_info(self._kube, self.k8s["node"])
                self._node_info_at = self._clock()
            except Exception as e:  # noqa: BLE001
                self._kube_err = A._a(f"node {self.k8s['node']}: {e}")

    def k8s_payload(self) -> Optional[dict]:
        if not self.k8s["in_cluster"]:
            return None
        return {**self.k8s, "node_info": self._node_info, "api_error": self._kube_err}

    def inventory_cycle(self) -> bool:
        records, runtimes = self.collect()
        with self.lock:
            self.records = records
            self.runtimes = runtimes
        attribution.set_known(records)
        return self._send_inventory()

    def _send_inventory(self, force: bool = False) -> bool:
        k8s = self.k8s_payload()
        digest = inventory_digest(self.records, k8s) + json.dumps([(r["label"], r["ok"]) for r in self.runtimes])
        now = self._clock()
        changed = digest != self._digest
        if not (force or changed or self._sent_at is None or now - self._sent_at >= KEEPALIVE):
            return False
        ev = {"category": "container_inventory", "action": "snapshot", "outcome": "success", "severity": "info",
              "collector": "containers", "timestamp": _now(), "changed": changed,
              "runtimes": self.runtimes, "absent": self.absent, "containers": self.records, "k8s": k8s,
              "agent_container": (cgroups.container_of_pid(os.getpid()) or {}).get("container_id") if IS_LINUX else None}
        try:
            self._dispatch(ev, self._mi)
        except Exception as e:  # noqa: BLE001
            _log(f"inventory not sent: {e}")
            return False
        self._digest, self._sent_at = digest, now
        return True

    # ── stats ────────────────────────────────────────────────────────────
    def _host_netns(self) -> Optional[int]:
        return cgroups.netns_inode(1) or cgroups.netns_inode(os.getpid())

    def sample(self) -> list[dict]:
        out = []
        wall = self._clock()
        host_ns = self._host_netns() if IS_LINUX else None
        cri_cache: dict[int, dict] = {}
        live = set()
        for r in list(self.records):
            if r.get("state") != "running" or not r.get("id"):
                continue
            cid = r["id"]
            live.add(cid)
            cur, rxtx, pid = None, None, r.get("pid")
            if IS_LINUX and pid:
                cur = cgroups.cgroup_usage(pid)
                ns = cgroups.netns_inode(pid)
                if ns and ns != host_ns:
                    rxtx = cgroups.net_dev(pid)
            if cur is None:
                ad = next((a for a in self.adapters if a.runtime == r.get("runtime") and a.endpoint == r.get("endpoint")), None)
                try:
                    if ad is not None and ad.kind == "cri":
                        key = id(ad)
                        if key not in cri_cache:
                            cri_cache[key] = ad.all_stats()
                        cur = cri_cache[key].get(cid)
                    elif ad is not None:
                        cur = ad.stats(cid)
                except Exception:  # noqa: BLE001
                    cur = None
            if cur is None:
                continue
            cur = dict(cur)
            cur["wall"] = wall
            if rxtx:
                cur["rx"], cur["tx"] = rxtx
            prev = self._prev.get(cid)
            row = {"id": cid, "cpu": cpu_percent(prev, cur, wall), "mem": cur.get("mem"), "lim": cur.get("mem_limit"),
                   "rx": cur.get("rx"), "tx": cur.get("tx"), "pids": cur.get("pids")}
            if prev and cur.get("rx") is not None and prev.get("rx") is not None and wall > prev["wall"]:
                dt = wall - prev["wall"]
                row["rxr"] = round(max(0, cur["rx"] - prev["rx"]) / dt, 1)
                row["txr"] = round(max(0, cur["tx"] - prev["tx"]) / dt, 1)
            self._prev[cid] = cur
            out.append(row)
        for gone in [k for k in self._prev if k not in live]:
            self._prev.pop(gone, None)
        return out

    def stats_cycle(self) -> Optional[dict]:
        if IS_LINUX:
            self._pidmap = cgroups.scan()
            self._pidmap_at = self._clock()
        rows = self.sample()
        if not rows:
            return None
        ev = {"category": "container_stats", "action": "sample", "outcome": "success", "severity": "info",
              "collector": "containers", "timestamp": _now(), "interval": self.stats_every, "stats": rows}
        try:
            self._dispatch(ev, self._mi)
        except Exception as e:  # noqa: BLE001
            _log(f"stats not sent: {e}")
        return ev

    # ── network (Linux) ──────────────────────────────────────────────────
    def net_cycle(self) -> int:
        if self._clock() - self._pidmap_at > max(30.0, self.stats_every):
            self._pidmap = cgroups.scan()
            self._pidmap_at = self._clock()
        host_ns = self._host_netns()
        by_ns: dict[int, list[dict]] = {}
        for r in list(self.records):
            pid = r.get("pid")
            if r.get("state") != "running" or not pid:
                continue
            ns = cgroups.netns_inode(pid)
            if ns and ns != host_ns:
                by_ns.setdefault(ns, []).append(r)
        sent = 0
        for ns in [k for k in self._seen_net if k not in by_ns]:
            self._seen_net.pop(ns, None)
            self._listen_sent.pop(ns, None)
        for ns, recs in by_ns.items():
            if sent >= self.net_max:
                break
            sent += self._net_ns(ns, recs, self.net_max - sent)
        return sent

    def _net_ns(self, ns: int, recs: list[dict], budget: int) -> int:
        rows = cgroups.sockets_of(recs[0]["pid"])
        listen = {(r["transport"], r["local_port"]) for r in rows if r["state"] == "LISTEN"}
        seen = self._seen_net.setdefault(ns, set())
        lsent = self._listen_sent.setdefault(ns, set())
        current, new, new_listen = set(), [], []
        for r in rows:
            if r["state"] == "LISTEN":
                key = (r["transport"], r["local_ip"], r["local_port"])
                if key not in lsent:
                    new_listen.append(r)
                continue
            if r["remote_port"] == 0 or r["state"] in ("TIME_WAIT", "CLOSE", "NONE") and r["transport"] == "tcp":
                continue
            key = (r["transport"], r["local_ip"], r["local_port"], r["remote_ip"], r["remote_port"])
            current.add(key)
            if key not in seen:
                new.append(r)
        self._seen_net[ns] = current
        if not new and not new_listen:
            return 0
        inode_pid = self._inode_owners(recs, {r["inode"] for r in new + new_listen if r["inode"]})
        n = 0
        for r in new_listen + new:
            if n >= budget:
                break
            pid = inode_pid.get(r["inode"]) or recs[0]["pid"]
            self._emit_conn(r, pid, inbound=(r["transport"], r["local_port"]) in listen)
            if r["state"] == "LISTEN":
                lsent.add((r["transport"], r["local_ip"], r["local_port"]))
            n += 1
        return n

    def _inode_owners(self, recs: list[dict], inodes: set) -> dict[int, int]:
        out: dict[int, int] = {}
        if not inodes:
            return out
        pids = []
        for r in recs:
            pids += self._pidmap.get(r["id"]) or ([r["pid"]] if r.get("pid") else [])
        for pid in pids:
            hit = cgroups.socket_inodes(pid) & inodes
            for ino in hit:
                out.setdefault(ino, pid)
            if len(out) >= len(inodes):
                break
        return out

    def _emit_conn(self, r: dict, pid: int, inbound: bool) -> None:
        from collectors.network_collector import is_private_ip, protocol_for_port, severity_for_connection
        listening = r["state"] == "LISTEN"
        dst_ip = "" if listening else r["remote_ip"]
        dst_port = 0 if listening else r["remote_port"]
        ev = {"category": "network", "action": "listen" if listening else "connect", "outcome": "success",
              "severity": "info" if listening else severity_for_connection(dst_ip, dst_port), "collector": "containers",
              "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
              "tags": ["network", "container"] + (["external"] if dst_ip and not is_private_ip(dst_ip) else []),
              "network_direction": "inbound" if inbound or listening else "outbound", "network_transport": r["transport"],
              "network_protocol": protocol_for_port(r["local_port"] if inbound or listening else dst_port),
              "network_src_ip": r["local_ip"], "network_src_port": r["local_port"],
              "network_dst_ip": dst_ip, "network_dst_port": dst_port, "network_connection_status": r["state"],
              "network_is_private_ip": is_private_ip(dst_ip) if dst_ip else None, "process_pid": pid}
        try:
            import psutil
            p = psutil.Process(pid)
            with p.oneshot():
                ev["process_ppid"] = p.ppid()
                ev["process_name"] = p.name()
                try:
                    ev["process_executable"] = p.exe() or None
                    ev["process_command_line"] = " ".join(p.cmdline())[:2000]
                    ev["process_user"] = p.username()
                except (psutil.AccessDenied, OSError):
                    pass
        except Exception:  # noqa: BLE001 - the process may be gone already
            pass
        info = attribution.lookup(pid)
        if info:
            ev.update({k: v for k, v in info.items() if v is not None})
        try:
            self._dispatch(ev, self._mi)
        except Exception as e:  # noqa: BLE001
            _log(f"connection event not sent: {e}")


_INSTANCE: Optional[ContainersCollector] = None


def create(dispatch: Callable, machine_info: dict) -> Optional[ContainersCollector]:
    """posture.create starts it (CONTAINERS_ENABLED=0 turns it off)."""
    global _INSTANCE
    if str(os.environ.get("CONTAINERS_ENABLED", "1")).strip().lower() in ("0", "false", "no", "off"):
        _log("disabled (CONTAINERS_ENABLED=0)")
        return None
    _INSTANCE = ContainersCollector(dispatch, machine_info)
    return _INSTANCE


def instance() -> Optional[ContainersCollector]:
    return _INSTANCE
