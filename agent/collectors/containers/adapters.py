"""Container runtime adapters (v9.4): Docker Engine API, Podman (API or CLI), containerd / CRI-O (crictl).

Sources (verified against the vendors' documentation, November 2026):

* Docker Engine API v1.43 (Docker 24.0; moby api/swagger.yaml, basePath /v1.43):
  GET /containers/json?all=1 (ContainerSummary: Id, Names, Image, ImageID, Created, Ports[IP, PrivatePort,
  PublicPort, Type], Labels, State, Status, HostConfig.NetworkMode, Mounts), GET /containers/{id}/json
  (State.Status|Pid|ExitCode|OOMKilled|Error|StartedAt|FinishedAt, RestartCount, HostConfig.Privileged,
  Config.Labels|Image|Tty, Mounts[Source, Destination, RW], NetworkSettings.Ports|Networks),
  GET /containers/{id}/stats?stream=false&one-shot=true (cpu_stats.cpu_usage.total_usage, system_cpu_usage,
  online_cpus; memory_stats.usage / stats.inactive_file (v2) or total_inactive_file (v1), limit;
  networks.*.rx_bytes / tx_bytes; pids_stats.current), GET /containers/{id}/top?ps_args=,
  GET /containers/{id}/logs?stdout&stderr&tail&since&timestamps (multiplexed 8-byte frame header
  [STREAM_TYPE,0,0,0,SIZE1..SIZE4 big endian] when the container has no TTY),
  POST /containers/{id}/stop|restart?t=, /start, /kill?signal=, /pause, /unpause (204 / 304 / 404 / 409).
  Endpoints: unix:///var/run/docker.sock, npipe:////./pipe/docker_engine (Windows).
* Podman: `podman system service` - "a compatibility layer offering support for the Docker v1.40 API" on
  unix:///run/podman/podman.sock (rootful) and unix://$XDG_RUNTIME_DIR/podman/podman.sock (rootless),
  socket-activated by podman.socket. Without a socket: `podman ps -a --format json` (Id, Names, Image,
  ImageID, State, Status, Created, StartedAt, Labels, Ports, Mounts, Pid, Pod, PodName, ExitCode, Restarts,
  Networks, Command), `podman inspect`, `podman logs --tail --since --timestamps`, `podman stop|start|...`.
* CRI (containerd, CRI-O) through crictl (kubernetes-sigs/cri-tools): `crictl ps -a -o json` (protojson of
  ListContainersResponse - containers[].id, podSandboxId, metadata{name, attempt}, image{image}, imageRef,
  state CONTAINER_CREATED|RUNNING|EXITED|UNKNOWN, createdAt (ns, as a string), labels, annotations),
  `crictl inspect -o json <id>` ({"status": ContainerStatus{startedAt, finishedAt, exitCode, reason, mounts
  [containerPath, hostPath], logPath}, "info": {pid, config.linux.security_context.privileged, ...}}),
  `crictl stats -o json` (stats[].attributes.id, cpu.usageCoreNanoSeconds.value,
  memory.workingSetBytes.value), `crictl logs --tail N --since T --timestamps <id>`, `crictl stop`, `crictl rm`.
  Endpoint: --runtime-endpoint, else CONTAINER_RUNTIME_ENDPOINT, else /etc/crictl.yaml runtime-endpoint,
  else the first socket that exists of unix:///run/containerd/containerd.sock, unix:///run/crio/crio.sock
  (crictl's own default list is deprecated, so the agent always passes the endpoint).

Every adapter is optional: `detect()` returns the ones that answer on this machine and why the others
are absent; nothing is ever required, installed or started.
"""
from __future__ import annotations

import glob
import json
import os
import re
import shutil
import subprocess
import sys
import time
from typing import Callable, Optional

from collectors.containers import httpunix as H
from collectors.containers import normalize as N

IS_WIN = sys.platform == "win32"
DOCKER_API_MAX = "1.43"
INSPECT_TTL = 300.0
LOG_MAX_BYTES = 2 * 1024 * 1024


def _a(s, n: int = 300) -> str:
    """ASCII-only text for errors / log lines (the Windows service log is cp1252)."""
    return str(s if s is not None else "").encode("ascii", "replace").decode("ascii")[:n]


def _ver_tuple(v: str) -> tuple:
    try:
        return tuple(int(x) for x in str(v).split(".")[:2])
    except ValueError:
        return (0, 0)


class RuntimeError_(Exception):
    pass


# ── log text ────────────────────────────────────────────────────────────────
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_TS = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))\s?(.*)$")


def clean_line(text: str) -> str:
    """One log line made safe to display: ANSI colour codes and control characters removed."""
    return _CTRL.sub("", _ANSI.sub("", text)).rstrip("\r")


def demux(data: bytes) -> list[tuple[str, bytes]]:
    """Split a Docker multiplexed log stream into (stream, payload) frames; a raw (TTY) stream is one
    'stdout' frame."""
    out = []
    i = 0
    if len(data) >= 8 and data[0] in (0, 1, 2) and data[1:4] == b"\x00\x00\x00":
        while i + 8 <= len(data):
            st = data[i]
            size = int.from_bytes(data[i + 4:i + 8], "big")
            if st not in (0, 1, 2) or data[i + 1:i + 4] != b"\x00\x00\x00":
                out.append(("stdout", data[i:]))
                return out
            out.append(("stderr" if st == 2 else "stdout", data[i + 8:i + 8 + size]))
            i += 8 + size
        return out
    return [("stdout", data)]


def split_lines(frames: list[tuple[str, bytes]], timestamps: bool, max_lines: int) -> tuple[list[dict], bool]:
    lines: list[dict] = []
    buf: dict[str, str] = {}
    for stream, payload in frames:
        text = buf.pop(stream, "") + payload.decode("utf-8", "replace")
        parts = text.split("\n")
        if not text.endswith("\n"):
            buf[stream] = parts.pop()
        elif parts and parts[-1] == "":
            parts.pop()
        for p in parts:
            lines.append(_line(stream, p, timestamps))
    for stream, rest in buf.items():
        if rest:
            lines.append(_line(stream, rest, timestamps))
    truncated = len(lines) > max_lines
    return lines[-max_lines:], truncated


def _line(stream: str, text: str, timestamps: bool) -> dict:
    ts = None
    if timestamps:
        m = _TS.match(text)
        if m:
            ts, text = N.iso(m.group(1)), m.group(2)
    return {"ts": ts, "stream": stream, "text": clean_line(text)[:8000]}


def since_epoch(since) -> Optional[int]:
    """epoch seconds from epoch / ISO / relative ('15m', '2h', '1d', '30s')."""
    if since in (None, "", 0, "0"):
        return None
    s = str(since).strip()
    m = re.fullmatch(r"(\d+)\s*([smhd])", s)
    if m:
        return int(time.time()) - int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    if re.fullmatch(r"\d+(\.\d+)?", s):
        return int(float(s))
    iso = N.iso(s)
    if iso:
        from datetime import datetime
        return int(datetime.fromisoformat(iso).timestamp())
    raise ValueError(f"since: use epoch seconds, ISO time or 15m / 2h / 1d, not {_a(s, 40)!r}")


_UNITS = {"second": 1, "minute": 60, "hour": 3600, "day": 86400, "week": 604800, "month": 2592000, "year": 31536000}


def uptime_seconds(status) -> Optional[float]:
    """Seconds of uptime from Docker's human status ("Up 3 minutes", "Up About an hour (healthy)", "Up Less than a
    second"); None when the container is not up."""
    s = str(status or "").strip().lower()
    if not s.startswith("up "):
        return None
    s = s[3:]
    if s.startswith("less than a second"):
        return 0.5
    m = re.match(r"(about an?|an?|\d+)\s+(second|minute|hour|day|week|month|year)s?", s)
    if not m:
        return None
    n = 1 if not m.group(1)[0].isdigit() else int(m.group(1))
    return float(n * _UNITS[m.group(2)])


# ── Docker Engine API / Podman compat API ───────────────────────────────────
class ApiAdapter:
    """Docker Engine API over a socket / named pipe; also Podman's Docker-compatible API."""

    def __init__(self, runtime: str, endpoint: str, owner: Optional[str] = None, connect=None):
        self.runtime = runtime
        self.endpoint = endpoint
        self.owner = owner                     # rootless Podman: the user the socket belongs to
        self.kind = "api"
        self._connect = connect
        self._prefix = ""
        self.version: Optional[str] = None
        self.api_version: Optional[str] = None
        self._insp: dict[str, tuple] = {}      # id -> (key, at, inspect json)
        self._digests: dict[str, Optional[str]] = {}

    @property
    def label(self) -> str:
        return self.runtime + (f" (user {self.owner})" if self.owner else "")

    def _get(self, path: str, query: Optional[dict] = None, timeout: float = 10.0, max_bytes: int = H.DEFAULT_MAX):
        return H.get_json(self.endpoint, self._prefix + path, query=query, timeout=timeout, max_bytes=max_bytes, connect=self._connect)

    def probe(self) -> dict:
        try:
            v = H.get_json(self.endpoint, "/version", timeout=5.0, connect=self._connect) or {}
        except H.HttpError as e:
            return {"ok": False, "error": _a(e.detail())}
        self.version = str(v.get("Version") or "") or None
        self.api_version = str(v.get("ApiVersion") or "") or None
        if self.api_version:
            # speak v1.43 (the version this adapter was written against) when the daemon accepts it; an older
            # daemon its own version; a daemon whose minimum is newer than 1.43 its minimum
            use = self.api_version if _ver_tuple(self.api_version) <= _ver_tuple(DOCKER_API_MAX) else DOCKER_API_MAX
            min_v = str(v.get("MinAPIVersion") or "")
            if min_v and _ver_tuple(min_v) > _ver_tuple(use):
                use = min_v
            self._prefix = f"/v{use}"
        comps = [c.get("Name", "") for c in (v.get("Components") or []) if isinstance(c, dict)]
        if self.runtime == "docker" and any("podman" in str(c).lower() for c in comps):
            self.runtime = "podman"           # podman-docker answers on /var/run/docker.sock
        return {"ok": True, "version": self.version, "api_version": self.api_version, "os": v.get("Os")}

    def _digest(self, image_id: Optional[str]) -> Optional[str]:
        if not image_id:
            return None
        if image_id not in self._digests:
            try:
                img = self._get(f"/images/{image_id}/json", timeout=5.0) or {}
                self._digests[image_id] = N.digest_of(None, img.get("RepoDigests"))
            except H.HttpError:
                self._digests[image_id] = None
            if len(self._digests) > 2000:
                self._digests.pop(next(iter(self._digests)))
        return self._digests[image_id]

    def from_summary(self, s: dict) -> dict:
        names = s.get("Names") or []
        name = (names[0] if names else "") or ""
        ports = []
        for p in s.get("Ports") or []:
            if isinstance(p, dict):
                ports.append({"ip": p.get("IP") or None, "container_port": p.get("PrivatePort"), "host_port": p.get("PublicPort"),
                              "protocol": p.get("Type")})
        mounts = [{"source": m.get("Source"), "destination": m.get("Destination"), "rw": m.get("RW")}
                  for m in (s.get("Mounts") or []) if isinstance(m, dict)]
        netmap = (s.get("NetworkSettings") or {}).get("Networks") or {}
        nets = sorted(netmap.keys())
        ips = sorted({(n or {}).get("IPAddress") for n in netmap.values() if (n or {}).get("IPAddress")})
        labels = s.get("Labels") or {}
        return N.record(runtime=self.runtime, endpoint=self.endpoint, id=s.get("Id"), name=name.lstrip("/"),
                        image=s.get("Image"), image_id=s.get("ImageID"), state=N.norm_state(s.get("State")),
                        status_text=s.get("Status"), created=N.iso(s.get("Created")), labels=N.clean_labels(labels),
                        ports=ports, mounts=mounts, k8s=N.k8s_of(labels), actions=list(N.API_ACTIONS),
                        command=_a(s.get("Command"), 500) or None, networks=nets, ips=ips,
                        network_mode=(s.get("HostConfig") or {}).get("NetworkMode"))

    def merge_inspect(self, rec: dict, d: dict) -> dict:
        st = d.get("State") or {}
        cfg = d.get("Config") or {}
        hc = d.get("HostConfig") or {}
        ns = d.get("NetworkSettings") or {}
        labels = cfg.get("Labels") or {}
        ports = []
        for key, binds in (ns.get("Ports") or {}).items():
            cport, _, proto = str(key).partition("/")
            for b in binds or [None]:
                ports.append({"ip": (b or {}).get("HostIp") or None, "container_port": int(cport) if cport.isdigit() else cport,
                              "host_port": int((b or {}).get("HostPort")) if str((b or {}).get("HostPort") or "").isdigit() else None,
                              "protocol": proto or "tcp"})
        mounts = [{"source": m.get("Source"), "destination": m.get("Destination"), "rw": m.get("RW")}
                  for m in (d.get("Mounts") or []) if isinstance(m, dict)]
        args = [d.get("Path") or ""] + [str(x) for x in (d.get("Args") or [])]
        rec.update({
            "id": d.get("Id") or rec.get("id"), "name": (d.get("Name") or rec.get("name") or "").lstrip("/"),
            "image": cfg.get("Image") or rec.get("image"), "image_id": d.get("Image") or rec.get("image_id"),
            "state": N.norm_state(st.get("Status")) if st.get("Status") else rec.get("state"),
            "created": N.iso(d.get("Created")) or rec.get("created"), "started_at": N.iso(st.get("StartedAt")),
            "finished_at": N.iso(st.get("FinishedAt")), "exit_code": st.get("ExitCode"), "oom_killed": bool(st.get("OOMKilled")),
            "reason": _a(st.get("Error"), 300) or ("OOMKilled" if st.get("OOMKilled") else None),
            "restart_count": d.get("RestartCount"), "privileged": bool(hc.get("Privileged")),
            "labels": N.clean_labels(labels) if labels else rec.get("labels") or {}, "pid": st.get("Pid") or None,
            "k8s": N.k8s_of(labels) or rec.get("k8s"), "network_mode": hc.get("NetworkMode") or rec.get("network_mode"),
            "networks": sorted((ns.get("Networks") or {}).keys()) or rec.get("networks") or [],
            "command": _a(" ".join(a for a in args if a), 500) or rec.get("command"),
        })
        if ports:
            rec["ports"] = ports
        if mounts:
            rec["mounts"] = mounts
        ips = sorted({ip for n in (ns.get("Networks") or {}).values() for ip in ((n or {}).get("IPAddress"), (n or {}).get("GlobalIPv6Address")) if ip})
        if ips:
            rec["ips"] = ips
        rec["tty"] = bool(cfg.get("Tty"))
        rec["image_digest"] = self._digest(rec.get("image_id"))
        return rec

    def inspect_raw(self, cid: str) -> dict:
        return self._get(f"/containers/{cid}/json", timeout=10.0) or {}

    def list(self, inspect: bool = True) -> list[dict]:
        rows = self._get("/containers/json", {"all": 1}, timeout=15.0) or []
        out = []
        now = time.monotonic()
        live = set()
        for s in rows:
            rec = self.from_summary(s)
            cid = rec["id"]
            live.add(cid)
            if inspect and cid:
                # the summary has no RestartCount / StartedAt: inspect again when the state changed, while the
                # container is restarting, when a running container's uptime went DOWN (it restarted), else every 5 min
                key = (s.get("State"), s.get("Created"))
                up = uptime_seconds(s.get("Status"))
                hit = self._insp.get(cid)
                # (Docker rounds the uptime, so only a fresh "Up N seconds / About a minute" can mean a restart)
                restarted = hit is not None and up is not None and up <= 120 and hit[3] is not None and up + 30 < hit[3] + (now - hit[1])
                if not hit or hit[0] != key or restarted or s.get("State") == "restarting" or now - hit[1] > INSPECT_TTL:
                    try:
                        hit = (key, now, self.inspect_raw(cid), up)
                        self._insp[cid] = hit
                    except H.HttpError:
                        hit = None
                if hit:
                    rec = self.merge_inspect(rec, hit[2])
            out.append(rec)
        for gone in [k for k in self._insp if k not in live]:
            self._insp.pop(gone, None)
        return out

    def inspect(self, cid: str) -> tuple[dict, dict]:
        d = self.inspect_raw(cid)
        rec = self.merge_inspect(N.record(runtime=self.runtime, endpoint=self.endpoint, actions=list(N.API_ACTIONS)), d)
        cfg = d.get("Config") or {}
        hc = d.get("HostConfig") or {}
        raw = {   # what the console shows under "inspect"; environment VALUES are never sent
            "env_names": sorted({str(e).split("=", 1)[0] for e in (cfg.get("Env") or [])})[:200],
            "user": cfg.get("User") or None, "working_dir": cfg.get("WorkingDir") or None,
            "entrypoint": cfg.get("Entrypoint"), "cmd": cfg.get("Cmd"), "hostname": cfg.get("Hostname"),
            "restart_policy": (hc.get("RestartPolicy") or {}).get("Name"), "cap_add": hc.get("CapAdd") or [],
            "cap_drop": hc.get("CapDrop") or [], "pid_mode": hc.get("PidMode") or None, "network_mode": hc.get("NetworkMode"),
            "memory_limit": hc.get("Memory") or None, "nano_cpus": hc.get("NanoCpus") or None,
            "readonly_rootfs": bool(hc.get("ReadonlyRootfs")), "security_opt": hc.get("SecurityOpt") or [],
            "health": ((d.get("State") or {}).get("Health") or {}).get("Status"), "platform": d.get("Platform"),
            "ip_addresses": {k: (v or {}).get("IPAddress") for k, v in ((d.get("NetworkSettings") or {}).get("Networks") or {}).items()},
        }
        return rec, raw

    def stats(self, cid: str) -> Optional[dict]:
        s = self._get(f"/containers/{cid}/stats", {"stream": "false", "one-shot": "true"}, timeout=15.0) or {}
        cpu = s.get("cpu_stats") or {}
        mem = s.get("memory_stats") or {}
        mstat = mem.get("stats") or {}
        inactive = mstat.get("inactive_file", mstat.get("total_inactive_file", 0)) or 0
        usage = mem.get("usage")
        rx = tx = 0
        for n in (s.get("networks") or {}).values():
            rx += int(n.get("rx_bytes") or 0)
            tx += int(n.get("tx_bytes") or 0)
        return {"cpu_ns": (cpu.get("cpu_usage") or {}).get("total_usage"), "system_ns": cpu.get("system_cpu_usage"),
                "online_cpus": cpu.get("online_cpus") or len((cpu.get("cpu_usage") or {}).get("percpu_usage") or []) or None,
                "mem": max(0, usage - inactive) if usage is not None else None, "mem_limit": mem.get("limit"),
                "rx": rx if s.get("networks") else None, "tx": tx if s.get("networks") else None,
                "pids": (s.get("pids_stats") or {}).get("current")}

    def top(self, cid: str) -> list[dict]:
        t = self._get(f"/containers/{cid}/top", {"ps_args": "-eo pid,ppid,user,etime,args"} if not IS_WIN else None, timeout=10.0) or {}
        titles = [str(x).upper() for x in (t.get("Titles") or [])]
        out = []
        for row in t.get("Processes") or []:
            d = dict(zip(titles, row))
            pid = d.get("PID") or d.get("PROCESSID")
            out.append({"pid": int(pid) if str(pid or "").isdigit() else None, "ppid": int(d["PPID"]) if str(d.get("PPID") or "").isdigit() else None,
                        "user": d.get("USER") or d.get("UID"), "name": (str(d.get("COMMAND") or d.get("ARGS") or d.get("CMD") or d.get("NAME") or "").split(" ")[0]).rsplit("/", 1)[-1] or None,
                        "cmdline": _a(d.get("COMMAND") or d.get("ARGS") or d.get("CMD") or d.get("NAME"), 1000), "elapsed": d.get("ELAPSED")})
        return out

    def logs(self, cid: str, tail: int, since: Optional[int], timestamps: bool, max_bytes: int) -> tuple[list[dict], bool]:
        q = {"stdout": 1, "stderr": 1, "tail": str(tail), "timestamps": 1 if timestamps else 0}
        if since:
            q["since"] = int(since)
        _s, _h, data, truncated = H.request(self.endpoint, "GET", f"{self._prefix}/containers/{cid}/logs", query=q, timeout=20.0,
                                            max_bytes=max_bytes, connect=self._connect)
        lines, cut = split_lines(demux(data), timestamps, tail)
        return lines, truncated or cut

    def action(self, cid: str, action: str, timeout: int = 10) -> dict:
        if action not in N.API_ACTIONS:
            raise RuntimeError_(f"{self.runtime} cannot {action}")
        q = {"t": int(timeout)} if action in ("stop", "restart") else None
        try:
            status, _h, _b, _t = H.request(self.endpoint, "POST", f"{self._prefix}/containers/{cid}/{action}", query=q,
                                           timeout=float(timeout) + 20.0, connect=self._connect)
        except H.HttpError as e:
            if e.status == 404:
                raise RuntimeError_("no such container (removed meanwhile?)") from None
            if e.status == 409:
                raise RuntimeError_(_a(e.detail())) from None
            raise RuntimeError_(_a(e.detail())) from None
        return {"http_status": status, "changed": status != 304,
                "note": "already in that state" if status == 304 else None}


# ── Podman CLI (no API socket) ──────────────────────────────────────────────
def _run(cmd: list[str], timeout: float = 30.0, max_bytes: int = 16 * 1024 * 1024) -> tuple[int, bytes, bytes]:
    env = dict(os.environ, LC_ALL="C", LANG="C")
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        raise RuntimeError_(f"{os.path.basename(cmd[0])} timed out after {int(timeout)} s") from None
    except OSError as e:
        raise RuntimeError_(f"{os.path.basename(cmd[0])}: {_a(e)}") from None
    return p.returncode, p.stdout[:max_bytes], p.stderr[:65536]


class PodmanCliAdapter:
    def __init__(self, binary: str, runner: Callable = _run):
        self.runtime = "podman"
        self.endpoint = "podman CLI"
        self.owner = None
        self.kind = "cli"
        self.bin = binary
        self._run = runner
        self.version = None
        self.api_version = None
        self._insp: dict[str, tuple] = {}

    label = property(lambda self: "podman")

    def _json(self, args: list[str], timeout: float = 30.0):
        rc, out, err = self._run([self.bin] + args, timeout)
        if rc != 0:
            raise RuntimeError_(_a(err.decode("utf-8", "replace").strip() or f"podman exited with {rc}"))
        try:
            return json.loads(out.decode("utf-8", "replace") or "null")
        except ValueError:
            raise RuntimeError_("podman did not answer JSON") from None

    def probe(self) -> dict:
        try:
            v = self._json(["version", "--format", "json"], 15.0) or {}
        except RuntimeError_ as e:
            return {"ok": False, "error": str(e)}
        c = v.get("Client") or v
        self.version = c.get("Version")
        self.api_version = c.get("APIVersion")
        return {"ok": True, "version": self.version, "api_version": self.api_version, "os": c.get("OsArch")}

    def from_ps(self, s: dict) -> dict:
        names = s.get("Names") or []
        labels = s.get("Labels") or {}
        ports = [{"ip": p.get("host_ip") or None, "container_port": p.get("container_port"), "host_port": p.get("host_port"),
                  "protocol": p.get("protocol")} for p in (s.get("Ports") or []) if isinstance(p, dict)]
        mounts = [{"source": None, "destination": m, "rw": None} for m in (s.get("Mounts") or []) if isinstance(m, str)]
        cmd = s.get("Command")
        return N.record(runtime="podman", endpoint=self.endpoint, id=s.get("Id") or s.get("ID"),
                        name=(names[0] if isinstance(names, list) and names else names) or None, image=s.get("Image"),
                        image_id=s.get("ImageID"), state=N.norm_state(s.get("State")), status_text=s.get("Status"),
                        created=N.iso(s.get("Created")), started_at=N.iso(s.get("StartedAt")),
                        exit_code=s.get("ExitCode") if s.get("Exited") else None, restart_count=s.get("Restarts"),
                        labels=N.clean_labels(labels), ports=ports, mounts=mounts, pid=s.get("Pid") or None,
                        k8s=N.k8s_of(labels), actions=list(N.API_ACTIONS), networks=sorted(s.get("Networks") or []),
                        command=_a(" ".join(cmd) if isinstance(cmd, list) else cmd, 500) or None)

    def list(self, inspect: bool = True) -> list[dict]:
        rows = self._json(["ps", "-a", "--format", "json"]) or []
        out = []
        now = time.monotonic()
        for s in rows:
            rec = self.from_ps(s)
            if inspect and rec["id"]:
                key = (s.get("State"), s.get("StartedAt"), s.get("Restarts"))
                hit = self._insp.get(rec["id"])
                if not hit or hit[0] != key or now - hit[1] > INSPECT_TTL:
                    try:
                        hit = (key, now, (self._json(["inspect", "--type", "container", rec["id"]], 15.0) or [{}])[0])
                        self._insp[rec["id"]] = hit
                    except (RuntimeError_, IndexError):
                        hit = None
                if hit and isinstance(hit[2], dict):
                    d = hit[2]
                    st = d.get("State") or {}
                    rec["privileged"] = bool((d.get("HostConfig") or {}).get("Privileged"))
                    rec["oom_killed"] = bool(st.get("OOMKilled"))
                    rec["reason"] = "OOMKilled" if st.get("OOMKilled") else (_a(st.get("Error"), 300) or None)
                    rec["finished_at"] = N.iso(st.get("FinishedAt"))
                    rec["exit_code"] = st.get("ExitCode") if rec["state"] != "running" else rec["exit_code"]
                    if d.get("RestartCount") is not None:
                        rec["restart_count"] = d.get("RestartCount")
                    rec["mounts"] = [{"source": m.get("Source"), "destination": m.get("Destination"), "rw": m.get("RW")}
                                     for m in (d.get("Mounts") or []) if isinstance(m, dict)] or rec["mounts"]
            out.append(rec)
        live = {r["id"] for r in out}
        for gone in [k for k in self._insp if k not in live]:
            self._insp.pop(gone, None)
        return out

    def inspect(self, cid: str) -> tuple[dict, dict]:
        d = (self._json(["inspect", "--type", "container", cid], 15.0) or [{}])[0]
        st = d.get("State") or {}
        cfg = d.get("Config") or {}
        hc = d.get("HostConfig") or {}
        labels = cfg.get("Labels") or {}
        rec = N.record(runtime="podman", endpoint=self.endpoint, id=d.get("Id"), name=(d.get("Name") or "").lstrip("/"),
                       image=cfg.get("Image") or d.get("ImageName"), image_id=d.get("Image"),
                       image_digest=N.digest_of(None, None, d.get("ImageDigest")) or (d.get("ImageDigest") or None),
                       state=N.norm_state(st.get("Status")), created=N.iso(d.get("Created")), started_at=N.iso(st.get("StartedAt")),
                       finished_at=N.iso(st.get("FinishedAt")), exit_code=st.get("ExitCode"), oom_killed=bool(st.get("OOMKilled")),
                       restart_count=d.get("RestartCount"), privileged=bool(hc.get("Privileged")), labels=N.clean_labels(labels),
                       mounts=[{"source": m.get("Source"), "destination": m.get("Destination"), "rw": m.get("RW")}
                               for m in (d.get("Mounts") or []) if isinstance(m, dict)],
                       pid=st.get("Pid") or None, k8s=N.k8s_of(labels), actions=list(N.API_ACTIONS))
        raw = {"env_names": sorted({str(e).split("=", 1)[0] for e in (cfg.get("Env") or [])})[:200],
               "user": cfg.get("User") or None, "working_dir": cfg.get("WorkingDir") or None,
               "restart_policy": (hc.get("RestartPolicy") or {}).get("Name"), "cap_add": hc.get("CapAdd") or [],
               "cap_drop": hc.get("CapDrop") or [], "network_mode": hc.get("NetworkMode"), "pod": d.get("Pod") or None}
        return rec, raw

    def stats(self, cid: str) -> Optional[dict]:
        return None                    # the collector reads the container's cgroup instead

    def top(self, cid: str) -> list[dict]:
        rc, out, err = self._run([self.bin, "top", cid, "pid", "ppid", "user", "etime", "args"], 15.0)
        if rc != 0:
            raise RuntimeError_(_a(err.decode("utf-8", "replace").strip()))
        rows = out.decode("utf-8", "replace").splitlines()[1:]
        res = []
        for ln in rows:
            f = ln.split(None, 4)
            if len(f) >= 5 and f[0].isdigit():
                res.append({"pid": int(f[0]), "ppid": int(f[1]) if f[1].isdigit() else None, "user": f[2], "elapsed": f[3],
                            "cmdline": _a(f[4], 1000), "name": f[4].split(" ")[0].rsplit("/", 1)[-1]})
        return res          # NB: podman top shows PIDs inside the container namespace

    def logs(self, cid: str, tail: int, since: Optional[int], timestamps: bool, max_bytes: int) -> tuple[list[dict], bool]:
        cmd = [self.bin, "logs", "--tail", str(tail)] + (["--since", str(int(since))] if since else []) + (["--timestamps"] if timestamps else []) + [cid]
        rc, out, err = self._run(cmd, 30.0, max_bytes)
        if rc != 0 and not out:
            raise RuntimeError_(_a(err.decode("utf-8", "replace").strip()))
        frames = [("stdout", out)] + ([("stderr", err)] if err and rc == 0 else [])
        lines, cut = split_lines(frames, timestamps, tail)
        return lines, cut or len(out) >= max_bytes

    def action(self, cid: str, action: str, timeout: int = 10) -> dict:
        if action not in N.API_ACTIONS:
            raise RuntimeError_(f"podman cannot {action}")
        cmd = [self.bin, action] + (["--time", str(int(timeout))] if action in ("stop", "restart") else []) + [cid]
        rc, _out, err = self._run(cmd, float(timeout) + 30.0)
        if rc != 0:
            raise RuntimeError_(_a(err.decode("utf-8", "replace").strip() or f"podman {action} failed ({rc})"))
        return {"changed": True, "note": None}


# ── CRI (containerd / CRI-O) through crictl ─────────────────────────────────
CRI_SOCKETS = [("containerd", "unix:///run/containerd/containerd.sock"), ("containerd", "unix:///var/run/containerd/containerd.sock"),
               ("cri-o", "unix:///run/crio/crio.sock"), ("cri-o", "unix:///var/run/crio/crio.sock"),
               ("containerd", "unix:///run/k3s/containerd/containerd.sock")]
KUBELET_NOTE = ("This container belongs to a Kubernetes pod: the kubelet starts it again (restartPolicy) or recreates "
                "the pod. To restart a workload use the Kubernetes page (delete pod / rollout restart).")


def _uval(d) -> Optional[int]:
    """protojson UInt64Value {"value": "123"} -> 123."""
    if isinstance(d, dict):
        d = d.get("value")
    try:
        return int(d) if d not in (None, "") else None
    except (TypeError, ValueError):
        return None


def crictl_endpoint(env: Optional[dict] = None, config_path: str = "/etc/crictl.yaml", exists: Callable = H.exists) -> Optional[tuple[str, str]]:
    env = os.environ if env is None else env
    ep = (env.get("CONTAINER_RUNTIME_ENDPOINT") or "").strip()
    if not ep:
        try:
            with open(config_path, encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    m = re.match(r"\s*runtime-endpoint\s*:\s*['\"]?([^'\"\s#]+)", ln)
                    if m:
                        ep = m.group(1)
                        break
        except OSError:
            pass
    if ep:
        if not ep.startswith(("unix://", "npipe://", "tcp://")):
            ep = "unix://" + ep
        return ("cri-o" if "crio" in ep else "cri-dockerd" if "dockerd" in ep else "containerd"), ep
    for name, cand in CRI_SOCKETS:
        if exists(cand):
            return name, cand
    return None


class CriAdapter:
    def __init__(self, runtime: str, endpoint: str, binary: str, runner: Callable = _run):
        self.runtime = runtime
        self.endpoint = endpoint
        self.owner = None
        self.kind = "cri"
        self.bin = binary
        self._run = runner
        self.version = None
        self.api_version = None
        self._insp: dict[str, tuple] = {}

    label = property(lambda self: self.runtime)

    def _cmd(self, args: list[str]) -> list[str]:
        return [self.bin, "--runtime-endpoint", self.endpoint, "--timeout", "10s"] + args

    def _json(self, args: list[str], timeout: float = 30.0):
        rc, out, err = self._run(self._cmd(args), timeout)
        if rc != 0:
            raise RuntimeError_(_a(err.decode("utf-8", "replace").strip() or f"crictl exited with {rc}"))
        try:
            return json.loads(out.decode("utf-8", "replace") or "null")
        except ValueError:
            raise RuntimeError_("crictl did not answer JSON") from None

    def probe(self) -> dict:
        rc, out, err = self._run(self._cmd(["version"]), 15.0)
        if rc != 0:
            return {"ok": False, "error": _a(err.decode("utf-8", "replace").strip() or "crictl version failed")}
        txt = out.decode("utf-8", "replace")
        m = re.search(r"RuntimeName:\s*(\S+)", txt)
        v = re.search(r"RuntimeVersion:\s*(\S+)", txt)
        a = re.search(r"RuntimeApiVersion:\s*(\S+)", txt)
        if m:
            n = m.group(1).lower()
            self.runtime = "cri-o" if "cri-o" in n or n == "crio" else "containerd" if "containerd" in n else n
        self.version = v.group(1) if v else None
        self.api_version = a.group(1) if a else None
        return {"ok": True, "version": self.version, "api_version": self.api_version}

    def actions_for(self, state: str) -> list[str]:
        return ["remove"] if state in ("exited", "created", "unknown") else list(N.CRI_ACTIONS)

    def from_ps(self, c: dict) -> dict:
        md = c.get("metadata") or {}
        labels = c.get("labels") or {}
        ann = c.get("annotations") or {}
        rc = _uval(ann.get(N.K8S_RESTARTS)) if ann.get(N.K8S_RESTARTS) is not None else None
        state = N.norm_state(c.get("state"))
        img = (c.get("image") or {}).get("image") or c.get("imageRef")
        return N.record(runtime=self.runtime, endpoint=self.endpoint, id=c.get("id"), name=md.get("name"), image=img,
                        image_id=c.get("imageId") or c.get("imageRef"), image_digest=N.digest_of(img, None, c.get("imageRef")),
                        state=state, created=N.iso(c.get("createdAt")),
                        restart_count=rc if rc is not None else md.get("attempt"), labels=N.clean_labels(labels),
                        k8s=N.k8s_of(labels, ann), actions=self.actions_for(state))

    def merge_inspect(self, rec: dict, d: dict) -> dict:
        st = d.get("status") or {}
        info = d.get("info") or {}
        cfg = info.get("config") or {}
        sec = ((cfg.get("linux") or {}).get("security_context") or {})
        priv = info.get("privileged")
        if priv is None:
            priv = sec.get("privileged")
        if priv is None:
            spec = info.get("runtimeSpec") or {}
            caps = ((spec.get("process") or {}).get("capabilities") or {}).get("bounding") or []
            priv = True if len(caps) >= 38 else None          # every capability = privileged
        pid = info.get("pid")
        reason = st.get("reason") or None
        rec.update({"started_at": N.iso(st.get("startedAt")), "finished_at": N.iso(st.get("finishedAt")),
                    "exit_code": st.get("exitCode") if st.get("finishedAt") not in (None, "0", 0) else None,
                    "reason": _a(reason, 200) if reason else None, "oom_killed": reason == "OOMKilled",
                    "privileged": bool(priv) if priv is not None else None,
                    "pid": int(pid) if str(pid or "").isdigit() and int(pid) > 0 else None,
                    "mounts": [{"source": m.get("hostPath"), "destination": m.get("containerPath"), "rw": not m.get("readonly")}
                               for m in (st.get("mounts") or []) if isinstance(m, dict)]})
        if st.get("state"):
            rec["state"] = N.norm_state(st.get("state"))
            rec["actions"] = self.actions_for(rec["state"])
        rec["log_path"] = st.get("logPath") or None
        return rec

    def inspect_raw(self, cid: str) -> dict:
        d = self._json(["inspect", "-o", "json", cid], 20.0)
        if isinstance(d, list):
            d = d[0] if d else {}
        return d or {}

    def list(self, inspect: bool = True) -> list[dict]:
        rows = (self._json(["ps", "-a", "-o", "json"]) or {}).get("containers") or []
        out = []
        now = time.monotonic()
        live = set()
        for c in rows:
            rec = self.from_ps(c)
            live.add(rec["id"])
            if inspect and rec["id"]:
                key = (c.get("state"), c.get("createdAt"))
                hit = self._insp.get(rec["id"])
                if not hit or hit[0] != key or now - hit[1] > INSPECT_TTL:
                    try:
                        hit = (key, now, self.inspect_raw(rec["id"]))
                        self._insp[rec["id"]] = hit
                    except RuntimeError_:
                        hit = None
                if hit:
                    rec = self.merge_inspect(rec, hit[2])
            out.append(rec)
        for gone in [k for k in self._insp if k not in live]:
            self._insp.pop(gone, None)
        return out

    def inspect(self, cid: str) -> tuple[dict, dict]:
        d = self.inspect_raw(cid)
        st = d.get("status") or {}
        rec = self.from_ps({"id": st.get("id") or cid, "metadata": st.get("metadata"), "image": st.get("image"),
                            "imageRef": st.get("imageRef"), "state": st.get("state"), "createdAt": st.get("createdAt"),
                            "labels": st.get("labels"), "annotations": st.get("annotations")})
        rec = self.merge_inspect(rec, d)
        info = d.get("info") or {}
        cfg = info.get("config") or {}
        raw = {"env_names": sorted({str((e or {}).get("key")) for e in (cfg.get("envs") or []) if isinstance(e, dict)})[:200],
               "log_path": st.get("logPath"), "sandbox_id": info.get("sandboxID"), "runtime_type": info.get("runtimeType"),
               "message": _a(st.get("message"), 500) or None, "reason": st.get("reason") or None,
               "resources": st.get("resources") or None, "note": KUBELET_NOTE if rec.get("k8s") else None}
        return rec, raw

    def all_stats(self) -> dict[str, dict]:
        d = self._json(["stats", "-o", "json"], 30.0) or {}
        out = {}
        for s in d.get("stats") or []:
            cid = (s.get("attributes") or {}).get("id")
            if cid:
                out[cid] = {"cpu_ns": _uval((s.get("cpu") or {}).get("usageCoreNanoSeconds")),
                            "mem": _uval((s.get("memory") or {}).get("workingSetBytes")), "mem_limit": None,
                            "rx": None, "tx": None, "pids": None}
        return out

    def stats(self, cid: str) -> Optional[dict]:
        return self.all_stats().get(cid)

    def top(self, cid: str) -> list[dict]:
        raise RuntimeError_("the CRI has no process listing; the agent reads the container's cgroup instead")

    def logs(self, cid: str, tail: int, since: Optional[int], timestamps: bool, max_bytes: int) -> tuple[list[dict], bool]:
        from datetime import datetime, timezone
        args = ["logs", "--tail", str(tail)]
        if since:
            args += ["--since", datetime.fromtimestamp(int(since), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")]
        if timestamps:
            args.append("--timestamps")
        rc, out, err = self._run(self._cmd(args + [cid]), 30.0, max_bytes)
        if rc != 0 and not out and not err:
            raise RuntimeError_(f"crictl logs exited with {rc}")
        if rc != 0 and not out and err and b"failed" in err.lower()[:200]:
            raise RuntimeError_(_a(err.decode("utf-8", "replace").strip()))
        lines, cut = split_lines([("stdout", out), ("stderr", err)], timestamps, tail)
        if timestamps:
            lines.sort(key=lambda x: x.get("ts") or "")
        return lines[-tail:], cut or len(out) >= max_bytes

    def action(self, cid: str, action: str, timeout: int = 10) -> dict:
        if action == "stop":
            args = ["stop", "--timeout", str(int(timeout)), cid]
        elif action == "kill":
            args = ["stop", "--timeout", "0", cid]
        elif action == "remove":
            args = ["rm", cid]
        else:
            raise RuntimeError_(f"the CRI ({self.runtime}) cannot {action} a container: stop, kill (stop at once) and remove are "
                                f"possible; the kubelet decides when a pod's container runs")
        rc, _out, err = self._run(self._cmd(args), float(timeout) + 30.0)
        if rc != 0:
            raise RuntimeError_(_a(err.decode("utf-8", "replace").strip() or f"crictl {args[0]} failed ({rc})"))
        return {"changed": True, "note": KUBELET_NOTE}


# ── detection ───────────────────────────────────────────────────────────────
def _which(name: str, extra: tuple = ()) -> Optional[str]:
    p = shutil.which(name)
    if p:
        return p
    for cand in extra:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def detect(env: Optional[dict] = None, exists: Callable = H.exists, which: Callable = _which,
           connect=None, runner: Callable = _run) -> tuple[list, dict]:
    """(adapters that answered, {candidate: why it is not used}). Nothing is required or started."""
    env = os.environ if env is None else env
    found, absent = [], {}
    seen_ep = set()

    def _try(ad, key):
        p = ad.probe()
        if p.get("ok"):
            found.append(ad)
        else:
            absent[key] = p.get("error") or "did not answer"

    # Docker Engine (also podman-docker, which answers on the same socket)
    docker_eps = ["npipe:////./pipe/docker_engine"] if IS_WIN else []
    host = (env.get("DOCKER_HOST") or "").strip()
    if host.startswith(("unix://", "npipe://")):
        docker_eps.insert(0, host)
    if not IS_WIN:
        docker_eps += ["unix:///var/run/docker.sock", "unix:///run/docker.sock"]
    for ep in docker_eps:
        real = os.path.realpath(H.endpoint_path(ep)[1]) if ep.startswith("unix://") else ep
        if real in seen_ep:
            continue
        if exists(ep):
            seen_ep.add(real)
            _try(ApiAdapter("docker", ep, connect=connect), "docker")
            break
    else:
        absent["docker"] = "no Docker Engine socket (" + ", ".join(docker_eps) + ")"

    if not IS_WIN:
        # Podman: rootful service socket, then each user's rootless socket, then the CLI
        pod_eps = [("unix:///run/podman/podman.sock", None)]
        for path in sorted(glob.glob("/run/user/*/podman/podman.sock")):
            uid = path.split("/")[3]
            pod_eps.append(("unix://" + path, _user_of(uid)))
        api_found = False
        for ep, owner in pod_eps:
            real = os.path.realpath(H.endpoint_path(ep)[1])
            if real in seen_ep or not exists(ep):
                continue
            seen_ep.add(real)
            ad = ApiAdapter("podman", ep, owner=owner, connect=connect)
            before = len(found)
            _try(ad, f"podman {owner or 'root'}")
            api_found = api_found or (len(found) > before and owner is None)
        if not api_found and not any(a.runtime == "podman" and a.owner is None for a in found):
            pbin = which("podman", ("/usr/bin/podman", "/usr/local/bin/podman"))
            if pbin:
                _try(PodmanCliAdapter(pbin, runner), "podman")
            elif "podman" not in absent:
                absent["podman"] = "no Podman socket (/run/podman/podman.sock) and no podman command"

        # CRI through crictl
        ep = crictl_endpoint(env, exists=exists)
        crictl = which("crictl", ("/usr/local/bin/crictl", "/usr/bin/crictl", "/opt/bin/crictl", "/var/lib/rancher/rke2/bin/crictl"))
        if ep and ep[0] == "cri-dockerd" and any(a.runtime == "docker" for a in found):
            absent["cri"] = "cri-dockerd fronts Docker, which is already monitored"
        elif ep and crictl:
            _try(CriAdapter(ep[0], ep[1], crictl, runner), ep[0])
        elif ep:
            absent[ep[0]] = f"{ep[1]} exists but crictl is not installed (put crictl on the PATH)"
        else:
            absent["cri"] = "no containerd / CRI-O socket"
    return found, absent


def _user_of(uid: str) -> str:
    try:
        import pwd
        return pwd.getpwuid(int(uid)).pw_name
    except (ImportError, KeyError, ValueError):
        return f"uid {uid}"
