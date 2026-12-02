"""v9.4 containers on the agent: runtime adapters against fakes, PID -> container mapping, stats, flows,
attribution and the console commands.

* Docker Engine API: a real HTTP server on a Unix socket in tmp answering recorded Docker Engine API v1.43
  JSON (ContainerSummary, ContainerInspect, stats one-shot, top, multiplexed logs, 204 / 304 / 404 / 409 actions).
* CRI: a fake `crictl` script on PATH printing recorded protojson (ps -o json, inspect -o json, stats -o json).
* Podman without a socket: a fake `podman` script on PATH (ps --format json, inspect, logs, stop).
* cgroup v1 / v2 / private-cgroup-namespace layouts of Docker, Podman, containerd and CRI-O, a fake /proc
  with cgroup files and /proc/<pid>/net tables.

    cd agent && python -m pytest tests/test_containers.py -q
"""
import json
import os
import socket
import socketserver
import stat
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest  # noqa: E402

from collectors.containers import adapters as A  # noqa: E402
from collectors.containers import attribution, cgroups  # noqa: E402
from collectors.containers import collector as C  # noqa: E402
from collectors.containers import commands as K  # noqa: E402
from collectors.containers import httpunix as H  # noqa: E402
from collectors.containers import k8s_node  # noqa: E402
from collectors.containers import normalize as N  # noqa: E402

WEB = "4232393e8349863fc78b2b1ec8cc9d1233a76696ca89569c59b96be2ac65ae41"
PRIV = "7749d751d48e13839f958eefdaaa17313c778d35ec2f7b3e6572ccde5504647a"
POD_C = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
POD_UID = "0f6a3d2e-1b2c-4d5e-8f90-1234567890ab"


# ── PID -> container (cgroup layouts) ──────────────────────────────────────
@pytest.mark.parametrize("text,cid,runtime,pod", [
    ("12:memory:/docker/" + WEB + "\n0::/docker/" + WEB, WEB, "docker", None),
    ("0::/system.slice/docker-" + WEB + ".scope", WEB, "docker", None),
    ("0::/machine.slice/libpod-" + WEB + ".scope/container", WEB, "podman", None),
    ("0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-" + WEB + ".scope", WEB, "podman", None),
    ("11:cpuset:/kubepods/besteffort/pod" + POD_UID + "/" + POD_C, POD_C, None, POD_UID),
    ("0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + POD_UID.replace("-", "_") + ".slice/cri-containerd-" + POD_C + ".scope",
     POD_C, "containerd", POD_UID),
    ("0::/kubepods.slice/kubepods-pod" + POD_UID.replace("-", "_") + ".slice/crio-" + POD_C + ".scope", POD_C, "cri-o", POD_UID),
    # inside the DaemonSet's private cgroup namespace the path is relative to the agent's own cgroup
    ("0::/../../kubepods-besteffort-pod" + POD_UID.replace("-", "_") + ".slice/cri-containerd-" + POD_C + ".scope", POD_C, "containerd", POD_UID),
])
def test_parse_cgroup_layouts(text, cid, runtime, pod):
    r = cgroups.parse_cgroup(text)
    assert r["container_id"] == cid and r["runtime"] == runtime and r["pod_uid"] == pod


@pytest.mark.parametrize("text", [
    "0::/init.scope", "0::/system.slice/sshd.service", "12:memory:/user.slice", "",
    "0::/machine.slice/crio-conmon-" + POD_C + ".scope", "0::/machine.slice/libpod-conmon-" + WEB + ".scope"])
def test_parse_cgroup_not_a_container(text):
    assert cgroups.parse_cgroup(text) is None


def _proc(tmp_path, pid, cgroup_text, net=None, netns=None):
    d = tmp_path / "proc" / str(pid)
    (d / "net").mkdir(parents=True)
    (d / "cgroup").write_text(cgroup_text)
    for k, v in (net or {}).items():
        (d / "net" / k).write_text(v)
    return d


def test_cgroup_usage_v2_and_v1(tmp_path, monkeypatch):
    monkeypatch.setattr(cgroups, "PROC", str(tmp_path / "proc"))
    root = tmp_path / "cg"
    v2 = root / "system.slice" / f"docker-{WEB}.scope"
    v2.mkdir(parents=True)
    (v2 / "cpu.stat").write_text("usage_usec 2500000\nuser_usec 2000000\n")
    (v2 / "memory.current").write_text("10485760\n")
    (v2 / "memory.stat").write_text("anon 7000000\ninactive_file 2097152\n")
    (v2 / "memory.max").write_text("268435456\n")
    (v2 / "pids.current").write_text("3\n")
    _proc(tmp_path, 100, f"0::/system.slice/docker-{WEB}.scope\n")
    u = cgroups.cgroup_usage(100, root=str(root))
    assert u["cpu_ns"] == 2_500_000_000 and u["mem"] == 10485760 - 2097152 and u["mem_limit"] == 268435456 and u["pids"] == 3
    # cgroup v1 with "no limit" and a private cgroup namespace prefix
    for ctl in ("cpu,cpuacct", "memory", "pids"):
        (root / ctl / "docker" / PRIV).mkdir(parents=True)
    (root / "cpu,cpuacct" / "docker" / PRIV / "cpuacct.usage").write_text("51500792\n")
    (root / "memory" / "docker" / PRIV / "memory.usage_in_bytes").write_text("2000000\n")
    (root / "memory" / "docker" / PRIV / "memory.stat").write_text("total_inactive_file 500000\n")
    (root / "memory" / "docker" / PRIV / "memory.limit_in_bytes").write_text("9223372036854771712\n")
    (root / "pids" / "docker" / PRIV / "pids.current").write_text("1\n")
    _proc(tmp_path, 200, f"12:pids:/../docker/{PRIV}\n4:memory:/docker/{PRIV}\n3:cpu,cpuacct:/docker/{PRIV}\n1:name=systemd:/docker/{PRIV}\n")
    u = cgroups.cgroup_usage(200, root=str(root))
    assert u == {"cpu_ns": 51500792, "mem": 1500000, "mem_limit": None, "pids": 1, "cgroup": str(root / "cpu,cpuacct" / "docker" / PRIV)}


TCP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4711 1 0 100 0 0 10 0
   1: 020011AC:1F90 030011AC:A944 01 00000000:00000000 00:00000000 00000000     0        0 4712 1 0 20 4 30 10 -1
   2: 020011AC:1F90 030011AC:A946 06 00000000:00000000 03:00000F5A 00000000     0        0 0 3 0
"""
TCP6 = """  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0000000000000000FFFF0000020011AC:D431 0000000000000000FFFF00000A08000A:01BB 01 00000000:00000000 00:00000000 00000000     0        0 4713 1 0
"""


def test_parse_net_tables(tmp_path, monkeypatch):
    monkeypatch.setattr(cgroups, "PROC", str(tmp_path / "proc"))
    _proc(tmp_path, 300, f"0::/docker/{WEB}\n", net={"tcp": TCP, "tcp6": TCP6, "udp": TCP.splitlines()[0] + "\n", "udp6": "",
                                                       "dev": "Inter-|   Receive\n face |bytes\n    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n  eth0: 5000 10 0 0 0 0 0 0 7000 12 0 0 0 0 0 0\n"})
    rows = cgroups.sockets_of(300)
    assert rows[0] == {"transport": "tcp", "local_ip": "0.0.0.0", "local_port": 8080, "remote_ip": "0.0.0.0", "remote_port": 0,
                       "state": "LISTEN", "inode": 4711}
    assert rows[1]["local_ip"] == "172.17.0.2" and rows[1]["remote_ip"] == "172.17.0.3" and rows[1]["remote_port"] == 43332
    assert rows[1]["state"] == "ESTABLISHED" and rows[2]["state"] == "TIME_WAIT"
    assert rows[3]["local_ip"] == "172.17.0.2" and rows[3]["remote_ip"] == "10.0.8.10" and rows[3]["remote_port"] == 443   # v4-mapped v6
    assert cgroups.net_dev(300) == (5000, 7000)


# ── HTTP over a Unix socket: a fake Docker Engine (API v1.43 shapes) ───────
def _summary(cid, name, state, status, labels=None, priv=False):
    return {"Id": cid, "Names": ["/" + name], "Image": "nginx:1.27", "ImageID": "sha256:" + "e" * 64, "Command": "nginx -g 'daemon off;'",
            "Created": 1794070000, "Ports": [{"IP": "0.0.0.0", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"}],
            "Labels": labels or {}, "State": state, "Status": status, "HostConfig": {"NetworkMode": "bridge"},
            "NetworkSettings": {"Networks": {"bridge": {"IPAddress": "172.17.0.2"}}},
            "Mounts": [{"Type": "bind", "Source": "/srv/www", "Destination": "/usr/share/nginx/html", "RW": False}]}


def _inspect(cid, name, state, restarts=0, priv=False, oom=False, pid=4321, labels=None):
    return {"Id": cid, "Name": "/" + name, "Created": "2026-11-07T10:00:00.123456789Z", "Path": "nginx", "Args": ["-g", "daemon off;"],
            "Image": "sha256:" + "e" * 64, "RestartCount": restarts,
            "State": {"Status": state, "Running": state == "running", "Paused": False, "Restarting": False, "OOMKilled": oom, "Dead": False,
                      "Pid": pid if state == "running" else 0, "ExitCode": 137 if oom else 0, "Error": "",
                      "StartedAt": "2026-11-07T10:00:01.5Z", "FinishedAt": "0001-01-01T00:00:00Z",
                      "Health": {"Status": "healthy"}},
            "HostConfig": {"Privileged": priv, "NetworkMode": "bridge", "RestartPolicy": {"Name": "always"}, "CapAdd": ["NET_ADMIN"],
                           "CapDrop": None, "Memory": 268435456, "ReadonlyRootfs": False},
            "Config": {"Image": "nginx:1.27", "Labels": labels or {}, "Tty": False, "User": "", "WorkingDir": "/",
                       "Env": ["PATH=/usr/bin", "DB_PASSWORD=s3cret", "TOKEN=abc"], "Hostname": "web"},
            "Mounts": [{"Type": "bind", "Source": "/srv/www", "Destination": "/usr/share/nginx/html", "RW": False}],
            "NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]},
                                "Networks": {"bridge": {"IPAddress": "172.17.0.2", "GlobalIPv6Address": ""}}}}


def _frame(stream, text):
    b = text.encode()
    return bytes([stream, 0, 0, 0]) + len(b).to_bytes(4, "big") + b


class FakeDocker:
    def __init__(self):
        self.calls = []
        self.state = {"web": "running", "priv": "running"}
        self.restarts = {"web": 0}

    def route(self, method, path):
        self.calls.append((method, path))
        p = path.split("?", 1)[0]
        if p == "/version":
            return 200, {"Version": "24.0.9", "ApiVersion": "1.43", "MinAPIVersion": "1.12", "Os": "linux", "Components": [{"Name": "Engine"}]}
        if not p.startswith("/v1.43/"):
            return 400, {"message": f"unversioned call {p}"}
        p = p[len("/v1.43"):]
        if p == "/containers/json":
            return 200, [_summary(WEB, "web", self.state["web"], "Up 3 minutes"), _summary(PRIV, "priv", "running", "Up 2 hours", priv=True)]
        if p == f"/containers/{WEB}/json":
            return 200, _inspect(WEB, "web", self.state["web"], restarts=self.restarts["web"])
        if p == f"/containers/{PRIV}/json":
            return 200, _inspect(PRIV, "priv", "running", priv=True, pid=4400)
        if p.startswith("/images/"):
            return 200, {"RepoDigests": ["nginx@sha256:" + "d" * 64]}
        if p == f"/containers/{WEB}/stats":
            return 200, {"cpu_stats": {"cpu_usage": {"total_usage": 2_000_000_000}, "system_cpu_usage": 100_000_000_000, "online_cpus": 2},
                         "precpu_stats": {}, "memory_stats": {"usage": 30_000_000, "limit": 268435456, "stats": {"inactive_file": 5_000_000}},
                         "networks": {"eth0": {"rx_bytes": 1000, "tx_bytes": 2000}}, "pids_stats": {"current": 4}}
        if p == f"/containers/{WEB}/top":
            return 200, {"Titles": ["PID", "PPID", "USER", "ELAPSED", "COMMAND"], "Processes": [["4321", "4300", "root", "03:00", "nginx: master"]]}
        if p == f"/containers/{WEB}/logs":
            return 200, (_frame(1, "2026-11-07T10:00:02.000000001Z GET / 200\n2026-11-07T10:00:03Z \x1b[31mred\x1b[0m line\n")
                         + _frame(2, "2026-11-07T10:00:04Z error: upstream timed out\n"))
        if method == "POST" and p.startswith(f"/containers/{WEB}/"):
            act = p.rsplit("/", 1)[1]
            if act == "unpause" and self.state["web"] != "paused":
                return 409, {"message": f"Container {WEB} is not paused"}
            if act == "start" and self.state["web"] == "running":
                return 304, None
            self.state["web"] = {"stop": "exited", "kill": "exited", "pause": "paused", "unpause": "running", "start": "running",
                                 "restart": "running"}[act]
            return 204, None
        if method == "POST":
            return 404, {"message": "No such container"}
        return 404, {"message": "page not found"}


@pytest.fixture()
def docker_sock(tmp_path):
    fake = FakeDocker()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _go(self):
            status, body = fake.route(self.command, self.path)
            if isinstance(body, bytes):
                data, ctype = body, "application/vnd.docker.multiplexed-stream"
            else:
                data, ctype = (json.dumps(body).encode() if body is not None else b""), "application/json"
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            if self.path.startswith("/v1.43/containers/json"):
                # the list answers chunked (like dockerd does for streams)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for i in range(0, len(data), 100):
                    part = data[i:i + 100]
                    self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
                return
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if data:
                self.wfile.write(data)

        do_GET = do_POST = _go

        def address_string(self):
            return "unix"

        def log_message(self, *a):
            pass

    path = str(tmp_path / "docker.sock")
    srv = socketserver.ThreadingUnixStreamServer(path, Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield "unix://" + path, fake
    srv.shutdown()
    srv.server_close()


def test_docker_adapter_against_fake_socket(docker_sock):
    ep, fake = docker_sock
    assert H.exists(ep) and not H.exists("unix:///nonexistent/docker.sock")
    found, absent = A.detect(env={"DOCKER_HOST": ep}, exists=lambda e: e == ep, which=lambda *a, **k: None)
    assert [a.runtime for a in found] == ["docker"] and "podman" in absent and "cri" in absent
    ad = found[0]
    assert ad.version == "24.0.9" and ad._prefix == "/v1.43"
    recs = {r["name"]: r for r in ad.list()}
    web = recs["web"]
    assert web["id"] == WEB and web["state"] == "running" and web["pid"] == 4321 and web["privileged"] is False
    assert web["image"] == "nginx:1.27" and web["image_digest"] == "sha256:" + "d" * 64 and web["ips"] == ["172.17.0.2"]
    assert web["ports"] == [{"ip": "0.0.0.0", "container_port": 80, "host_port": 8080, "protocol": "tcp"}]
    assert web["mounts"] == [{"source": "/srv/www", "destination": "/usr/share/nginx/html", "rw": False}]
    assert web["started_at"] == "2026-11-07T10:00:01.500000+00:00" and web["finished_at"] is None
    assert recs["priv"]["privileged"] is True and web["actions"] == N.API_ACTIONS
    n_inspect = sum(1 for _m, p in fake.calls if p.endswith("/json") and "/containers/" in p and "json?" not in p)
    ad.list()                                                          # cached inspects: no new inspect call
    assert sum(1 for _m, p in fake.calls if p.endswith("/json") and "/containers/" in p and "json?" not in p) == n_inspect
    # inspect never carries environment values
    rec, raw = ad.inspect(WEB)
    assert raw["env_names"] == ["DB_PASSWORD", "PATH", "TOKEN"] and "s3cret" not in json.dumps(raw) + json.dumps(rec)
    assert raw["restart_policy"] == "always" and raw["health"] == "healthy"
    st = ad.stats(WEB)
    assert st["cpu_ns"] == 2_000_000_000 and st["mem"] == 25_000_000 and st["rx"] == 1000 and st["pids"] == 4
    lines, cut = ad.logs(WEB, 10, None, True, 1 << 20)
    assert [ln["stream"] for ln in lines] == ["stdout", "stdout", "stderr"] and not cut
    assert lines[1]["text"] == "red line" and lines[0]["ts"].startswith("2026-11-07T10:00:02")
    assert ad.top(WEB)[0]["pid"] == 4321
    assert ad.action(WEB, "pause")["changed"] and fake.state["web"] == "paused"
    assert ad.action(WEB, "unpause")["changed"]
    assert ad.action(WEB, "start") == {"http_status": 304, "changed": False, "note": "already in that state"}
    with pytest.raises(A.RuntimeError_, match="not paused"):
        ad.action(WEB, "unpause")
    with pytest.raises(A.RuntimeError_, match="no such container"):
        ad.action("f" * 64, "stop")
    with pytest.raises(A.RuntimeError_):
        ad.action(WEB, "remove")


def test_docker_restart_is_reinspected(docker_sock):
    ep, fake = docker_sock
    ad = A.ApiAdapter("docker", ep)
    ad.probe()
    assert {r["name"]: r for r in ad.list()}["web"]["restart_count"] == 0
    fake.restarts["web"] = 3
    # a restarting container is always inspected again (the summary carries no RestartCount)
    orig = fake.route

    def restarting(method, path):
        status, body = orig(method, path)
        if path.startswith("/v1.43/containers/json"):
            body[0]["State"], body[0]["Status"] = "restarting", "Restarting (1) 2 seconds ago"
        return status, body
    fake.route = restarting
    assert {r["name"]: r for r in ad.list()}["web"]["restart_count"] == 3


def test_http_dechunk_and_cap():
    data = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
    assert H._dechunk(data, 100) == (b"hello world", False)
    assert H._dechunk(data, 7) == (b"hello w", True)


def test_uptime_and_since():
    assert A.uptime_seconds("Up 3 minutes") == 180 and A.uptime_seconds("Up About an hour (healthy)") == 3600
    assert A.uptime_seconds("Exited (0) 3 minutes ago") is None
    now = int(time.time())
    assert abs(A.since_epoch("15m") - (now - 900)) <= 2 and A.since_epoch("1794070000") == 1794070000
    from datetime import datetime, timezone
    assert A.since_epoch("2026-11-07T10:00:00Z") == int(datetime(2026, 11, 7, 10, tzinfo=timezone.utc).timestamp())
    with pytest.raises(ValueError):
        A.since_epoch("yesterday")


# ── fake crictl / podman on PATH ───────────────────────────────────────────
CRI_PS = {"containers": [
    {"id": POD_C, "podSandboxId": "b" * 64, "metadata": {"name": "app", "attempt": 4},
     "image": {"image": "registry.example.com/shop/app:2.1"}, "imageRef": "registry.example.com/shop/app@sha256:" + "c" * 64,
     "state": "CONTAINER_RUNNING", "createdAt": "1794070000123456789",
     "labels": {"io.kubernetes.pod.name": "app-7d9c-x2", "io.kubernetes.pod.namespace": "shop", "io.kubernetes.container.name": "app",
                "io.kubernetes.pod.uid": POD_UID},
     "annotations": {"io.kubernetes.container.restartCount": "4"}},
    {"id": "9" * 64, "podSandboxId": "b" * 64, "metadata": {"name": "app", "attempt": 3}, "image": {"image": "registry.example.com/shop/app:2.1"},
     "imageRef": "sha256:" + "c" * 64, "state": "CONTAINER_EXITED", "createdAt": "1794069000000000000",
     "labels": {"io.kubernetes.pod.name": "app-7d9c-x2", "io.kubernetes.pod.namespace": "shop", "io.kubernetes.container.name": "app"},
     "annotations": {"io.kubernetes.container.restartCount": "3"}}]}
CRI_INSPECT = {"status": {"id": POD_C, "metadata": {"name": "app", "attempt": 4}, "state": "CONTAINER_RUNNING", "createdAt": "1794070000123456789",
                          "startedAt": "1794070001000000000", "finishedAt": "0", "exitCode": 0, "reason": "", "message": "",
                          "mounts": [{"containerPath": "/data", "hostPath": "/var/lib/kubelet/pods/x/volumes/data", "readonly": False}],
                          "logPath": "/var/log/pods/shop_app-7d9c-x2_" + POD_UID + "/app/4.log",
                          "labels": CRI_PS["containers"][0]["labels"], "annotations": CRI_PS["containers"][0]["annotations"]},
               "info": {"sandboxID": "b" * 64, "pid": 5555, "runtimeType": "io.containerd.runc.v2",
                        "config": {"linux": {"security_context": {"privileged": True}}, "envs": [{"key": "API_KEY", "value": "zzz"}]}}}
CRI_INSPECT_OOM = {"status": {**CRI_INSPECT["status"], "id": "9" * 64, "state": "CONTAINER_EXITED", "finishedAt": "1794069500000000000",
                              "exitCode": 137, "reason": "OOMKilled"}, "info": {"pid": 0}}
CRI_STATS = {"stats": [{"attributes": {"id": POD_C}, "cpu": {"timestamp": "1", "usageCoreNanoSeconds": {"value": "7000000000"}},
                        "memory": {"timestamp": "1", "workingSetBytes": {"value": "52428800"}}}]}


@pytest.fixture()
def fake_bins(tmp_path, monkeypatch):
    d = tmp_path / "bin"
    d.mkdir()
    (tmp_path / "ps.json").write_text(json.dumps(CRI_PS))
    (tmp_path / "inspect.json").write_text(json.dumps(CRI_INSPECT))
    (tmp_path / "inspect_oom.json").write_text(json.dumps(CRI_INSPECT_OOM))
    (tmp_path / "stats.json").write_text(json.dumps(CRI_STATS))
    log = tmp_path / "crictl.args"
    (d / "crictl").write_text(f"""#!/bin/bash
echo "$@" >> {log}
args="$*"
case "$args" in
  *" version"*) printf 'Version:  0.1.0\\nRuntimeName:  containerd\\nRuntimeVersion:  v1.7.22\\nRuntimeApiVersion:  v1\\n' ;;
  *" ps -a -o json"*) cat {tmp_path}/ps.json ;;
  *" inspect -o json 9999"*) cat {tmp_path}/inspect_oom.json ;;
  *" inspect -o json "*) cat {tmp_path}/inspect.json ;;
  *" stats -o json"*) cat {tmp_path}/stats.json ;;
  *" logs "*) printf '2026-11-07T10:00:00.000000001Z stdout F started\\n'; printf '2026-11-07T10:00:01Z stderr F boom\\n' >&2 ;;
  *" stop "*|*" rm "*) echo {POD_C} ;;
  *) echo "unknown: $args" >&2; exit 1 ;;
esac
""")
    (d / "podman").write_text(f"""#!/bin/bash
case "$1" in
  version) echo '{{"Client":{{"Version":"4.9.4","APIVersion":"4.9.4","OsArch":"linux/amd64"}}}}' ;;
  ps) echo '[{{"Id":"{WEB}","Names":["web"],"Image":"docker.io/library/nginx:1.27","ImageID":"{"e" * 64}","State":"running","Status":"Up 3 minutes","Created":1794070000,"StartedAt":1794070001,"Labels":{{"app":"web"}},"Ports":[{{"host_ip":"","container_port":80,"host_port":8080,"range":1,"protocol":"tcp"}}],"Mounts":["/usr/share/nginx/html"],"Pid":4321,"Pod":"","PodName":"","ExitCode":0,"Exited":false,"Restarts":2,"Networks":["podman"],"Command":["nginx","-g","daemon off;"]}}]' ;;
  inspect) echo '[{{"Id":"{WEB}","Name":"web","State":{{"Status":"running","OOMKilled":false,"Pid":4321,"ExitCode":0,"FinishedAt":"0001-01-01T00:00:00Z"}},"RestartCount":2,"HostConfig":{{"Privileged":false,"RestartPolicy":{{"Name":"always"}}}},"Config":{{"Image":"docker.io/library/nginx:1.27","Labels":{{"app":"web"}},"Env":["SECRET=x"]}},"Mounts":[{{"Source":"/srv","Destination":"/usr/share/nginx/html","RW":true}}]}}]' ;;
  logs) echo 'hello from podman' ;;
  stop) echo "{WEB}" ;;
  *) echo "podman: unknown $1" >&2; exit 125 ;;
esac
""")
    for f in ("crictl", "podman"):
        os.chmod(d / f, 0o755)
    monkeypatch.setenv("PATH", f"{d}:{os.environ.get('PATH', '')}")
    return d, log


def test_cri_adapter_with_fake_crictl(fake_bins, tmp_path):
    d, log = fake_bins
    ep = "unix:///run/containerd/containerd.sock"
    found, absent = A.detect(env={}, exists=lambda e: e == ep,
                             which=lambda n, extra=(): str(d / "crictl") if n == "crictl" else None)
    cri = [a for a in found if a.kind == "cri"]
    assert len(cri) == 1 and cri[0].runtime == "containerd" and cri[0].version == "v1.7.22"
    ad = cri[0]
    recs = {r["id"]: r for r in ad.list()}
    r = recs[POD_C]
    assert r["state"] == "running" and r["restart_count"] == 4 and r["pid"] == 5555 and r["privileged"] is True
    assert r["k8s"] == {"namespace": "shop", "pod": "app-7d9c-x2", "container": "app", "pod_uid": POD_UID}
    assert r["image_digest"] == "sha256:" + "c" * 64 and r["created"].startswith("2026-11-07")
    assert r["actions"] == ["stop", "kill", "remove"] and r["mounts"][0]["destination"] == "/data"
    old = recs["9" * 64]
    assert old["state"] == "exited" and old["oom_killed"] is True and old["exit_code"] == 137 and old["actions"] == ["remove"]
    args = log.read_text()
    assert "--runtime-endpoint unix:///run/containerd/containerd.sock" in args       # the endpoint is always passed
    _rec, raw = ad.inspect(POD_C)
    assert raw["env_names"] == ["API_KEY"] and "zzz" not in json.dumps(raw) and "kubelet" in raw["note"]
    assert ad.all_stats()[POD_C] == {"cpu_ns": 7000000000, "mem": 52428800, "mem_limit": None, "rx": None, "tx": None, "pids": None}
    lines, _cut = ad.logs(POD_C, 50, 1794069000, True, 1 << 20)
    assert [(ln["stream"], ln["text"]) for ln in lines] == [("stdout", "stdout F started"), ("stderr", "stderr F boom")]
    assert "--since 2026-11-07T" in log.read_text()
    assert "kubelet" in ad.action(POD_C, "stop")["note"]
    assert "stop --timeout 0" in (ad.action(POD_C, "kill") and log.read_text())
    with pytest.raises(A.RuntimeError_, match="cannot pause"):
        ad.action(POD_C, "pause")


def test_crictl_endpoint_resolution(tmp_path):
    cfg = tmp_path / "crictl.yaml"
    cfg.write_text("runtime-endpoint: unix:///run/crio/crio.sock\nimage-endpoint: unix:///run/crio/crio.sock\n")
    assert A.crictl_endpoint({}, str(cfg), exists=lambda e: False) == ("cri-o", "unix:///run/crio/crio.sock")
    assert A.crictl_endpoint({"CONTAINER_RUNTIME_ENDPOINT": "/run/k3s/containerd/containerd.sock"}, "/nonexistent")[1] == \
        "unix:///run/k3s/containerd/containerd.sock"
    assert A.crictl_endpoint({}, "/nonexistent", exists=lambda e: e == "unix:///run/crio/crio.sock")[0] == "cri-o"
    assert A.crictl_endpoint({}, "/nonexistent", exists=lambda e: False) is None


def test_podman_cli_without_socket(fake_bins):
    d, _log = fake_bins
    found, absent = A.detect(env={}, exists=lambda e: False,
                             which=lambda n, extra=(): str(d / "podman") if n == "podman" else None)
    pod = [a for a in found if a.runtime == "podman"]
    assert len(pod) == 1 and pod[0].kind == "cli" and pod[0].version == "4.9.4"
    r = pod[0].list()[0]
    assert r["id"] == WEB and r["name"] == "web" and r["pid"] == 4321 and r["restart_count"] == 2 and r["privileged"] is False
    assert r["ports"][0]["host_port"] == 8080 and r["mounts"][0]["source"] == "/srv"
    rec, raw = pod[0].inspect(WEB)
    assert raw["env_names"] == ["SECRET"] and rec["state"] == "running"
    assert pod[0].logs(WEB, 10, None, False, 1 << 20)[0][0]["text"] == "hello from podman"
    assert pod[0].action(WEB, "stop")["changed"]


# ── collector: change-only inventory, stats, k8s identity, flows ───────────
class StubAdapter:
    runtime, endpoint, kind, owner, version, api_version, label = "docker", "unix:///x.sock", "api", None, "24.0.9", "1.43", "docker"

    def __init__(self, recs):
        self.recs = recs
        self.stat = {"cpu_ns": 1_000_000_000, "system_ns": 10_000_000_000, "online_cpus": 2, "mem": 100, "mem_limit": 1000, "rx": 10, "tx": 20, "pids": 2}

    def list(self, inspect=True):
        return [dict(r) for r in self.recs]

    def stats(self, cid):
        return dict(self.stat)


def test_collector_sends_inventory_only_on_change(monkeypatch):
    monkeypatch.setattr(C, "IS_LINUX", False)                    # stats from the runtime, no /proc
    sent = []
    rec = N.record(runtime="docker", endpoint="unix:///x.sock", id=WEB, name="web", state="running", restart_count=0,
                   status_text="Up 3 minutes", pid=4321)
    ad = StubAdapter([rec])
    t = [1000.0]
    c = C.ContainersCollector(lambda e, mi: sent.append(e), {}, detect_fn=lambda: ([ad], {"podman": "none"}), env={}, clock=lambda: t[0])
    c.detect()
    assert c.inventory_cycle() is True and sent[-1]["category"] == "container_inventory" and sent[-1]["containers"][0]["id"] == WEB
    ad.recs[0]["status_text"] = "Up 4 minutes"                     # volatile text alone is no change
    t[0] += 60
    assert c.inventory_cycle() is False
    ad.recs[0]["restart_count"] = 1
    t[0] += 60
    assert c.inventory_cycle() is True
    t[0] += C.KEEPALIVE + 1                                       # keep-alive
    assert c.inventory_cycle() is True
    # stats: first sample has no CPU %, the second does (Docker's formula with system CPU time)
    c.stats_cycle()
    ad.stat.update(cpu_ns=2_000_000_000, system_ns=20_000_000_000, rx=1010, tx=2040)
    t[0] += 30
    ev = c.stats_cycle()
    row = ev["stats"][0]
    assert ev["category"] == "container_stats" and row["cpu"] == 20.0 and row["rxr"] == 33.3 and row["txr"] == 67.3 and row["lim"] == 1000
    # runtime gone: one last empty inventory so the server marks the containers gone
    c._detect = lambda: ([], {"docker": "no Docker Engine socket"})
    c.detect()
    assert sent[-1]["category"] == "container_inventory" and sent[-1]["containers"] == []


def test_cpu_percent_without_system_time():
    assert C.cpu_percent({"cpu_ns": 0, "wall": 0.0}, {"cpu_ns": 15_000_000_000}, 30.0) == 50.0
    assert C.cpu_percent({"cpu_ns": 5}, {"cpu_ns": 1}, 1.0) is None              # counter reset after a restart
    assert C.cpu_percent(None, {"cpu_ns": 1}, 1.0) is None


def test_k8s_node_identity_and_enrichment():
    env = {"KUBERNETES_SERVICE_HOST": "10.96.0.1", "KUBERNETES_SERVICE_PORT": "443", "NODE_NAME": "worker-1", "GUARDLYNX_K8S_CLUSTER": "prod-oke"}
    assert k8s_node.identity(env)["in_cluster"] and k8s_node.identity({})["in_cluster"] is False

    class FakeKube:
        def get(self, path, query=None, timeout=10.0):
            if path == "/api/v1/pods":
                assert query["fieldSelector"] == "spec.nodeName=worker-1"
                return {"items": [{"metadata": {"uid": POD_UID, "name": "app-7d9c-x2", "namespace": "shop",
                                                "labels": {"pod-template-hash": "7d9c"},
                                                "ownerReferences": [{"kind": "ReplicaSet", "name": "app-7d9c", "controller": True}]},
                                   "spec": {"serviceAccountName": "app", "hostNetwork": False}, "status": {"phase": "Running", "podIP": "10.244.1.7"}}]}
            if path == "/api/v1/nodes/worker-1":
                return {"metadata": {"labels": {"topology.kubernetes.io/zone": "AD-1"}},
                        "status": {"nodeInfo": {"kubeletVersion": "v1.31.1", "containerRuntimeVersion": "containerd://1.7.22"},
                                   "conditions": [{"type": "Ready", "status": "True"}], "addresses": [{"type": "InternalIP", "address": "10.0.10.5"}]}}
            raise AssertionError(path)
    mi = {}
    rec = N.record(runtime="containerd", id=POD_C, name="app", state="running",
                   k8s={"namespace": "shop", "pod": "app-7d9c-x2", "container": "app", "pod_uid": POD_UID})
    ad = StubAdapter([rec])
    c = C.ContainersCollector(lambda e, m: None, mi, detect_fn=lambda: ([ad], {}), env=env, kube_factory=FakeKube)
    assert mi == {"k8s_cluster": "prod-oke", "k8s_node": "worker-1"}           # every event (heartbeat) carries them
    c.detect()
    recs, _rt = c.collect()
    k = recs[0]["k8s"]
    assert k["owner_kind"] == "Deployment" and k["owner_name"] == "app" and k["pod_ip"] == "10.244.1.7" and recs[0]["ips"] == ["10.244.1.7"]
    p = c.k8s_payload()
    assert p["cluster"] == "prod-oke" and p["node_info"]["kubelet_version"] == "v1.31.1" and p["node_info"]["ready"] is True


def test_container_flows_from_netns(tmp_path, monkeypatch):
    monkeypatch.setattr(cgroups, "PROC", str(tmp_path / "proc"))
    monkeypatch.setattr(C, "IS_LINUX", True)
    _proc(tmp_path, 1, "0::/init.scope\n")
    _proc(tmp_path, 300, f"0::/docker/{WEB}\n", net={"tcp": TCP, "tcp6": "", "udp": "", "udp6": ""})
    monkeypatch.setattr(cgroups, "netns_inode", lambda pid: {1: 1, 300: 99}.get(pid))
    monkeypatch.setattr(cgroups, "socket_inodes", lambda pid: {4711, 4712} if pid == 300 else set())
    monkeypatch.setattr(cgroups, "scan", lambda pids=None: {WEB: [300]})
    sent = []
    c = C.ContainersCollector(lambda e, mi: sent.append(e), {}, detect_fn=lambda: ([], {}), env={})
    c.records = [N.record(runtime="docker", id=WEB, name="web", state="running", pid=300)]
    attribution.set_known(c.records)
    assert c.net_cycle() == 2
    lis = [e for e in sent if e["action"] == "listen"]
    con = [e for e in sent if e["action"] == "connect"]
    assert lis[0]["network_src_port"] == 8080 and lis[0]["network_connection_status"] == "LISTEN"
    assert con[0]["network_direction"] == "inbound" and con[0]["network_dst_ip"] == "172.17.0.3" and con[0]["container_id"] == WEB
    assert con[0]["container_name"] == "web" and con[0]["collector"] == "containers" and con[0]["process_pid"] == 300
    assert c.net_cycle() == 0                                                      # nothing new


def test_attribution_annotates_process_and_network_events(tmp_path, monkeypatch):
    monkeypatch.setattr(cgroups, "PROC", str(tmp_path / "proc"))
    attribution.reset()
    _proc(tmp_path, 4321, f"0::/kubepods.slice/kubepods-pod{POD_UID.replace('-', '_')}.slice/cri-containerd-{POD_C}.scope\n")
    _proc(tmp_path, 1, "0::/init.scope\n")
    ev = {"category": "process", "action": "start", "process_pid": 4321}
    assert attribution.annotate(dict(ev)) == ev                                   # off until a runtime is found
    attribution.enable(True)
    if not attribution.IS_LINUX:
        pytest.skip("attribution is Linux only")
    attribution.set_known([N.record(id=POD_C, name="app", runtime="containerd",
                                    k8s={"namespace": "shop", "pod": "app-7d9c-x2", "container": "app"})])
    out = attribution.annotate(dict(ev))
    assert out["container_id"] == POD_C and out["k8s_namespace"] == "shop" and out["k8s_pod"] == "app-7d9c-x2"
    assert "container_id" not in attribution.annotate({"category": "network", "process_pid": 1})
    assert "container_id" not in attribution.annotate({"category": "file", "process_pid": 4321})
    # the process exits: a stop event keeps the attribution from the cache
    os.remove(tmp_path / "proc" / "4321" / "cgroup")
    assert attribution.annotate({"category": "process", "action": "stop", "process_pid": 4321})["container_id"] == POD_C
    attribution.reset()


# ── commands ────────────────────────────────────────────────────────────────
class CmdAdapter(StubAdapter):
    def __init__(self, recs):
        super().__init__(recs)
        self.actions = []

    def logs(self, cid, tail, since, ts, max_bytes):
        self.last_logs = (cid, tail, since, ts, max_bytes)
        return [{"ts": None, "stream": "stdout", "text": f"line {i}"} for i in range(tail)], False

    def action(self, cid, action, timeout=10):
        self.actions.append((cid, action, timeout))
        return {"changed": True, "note": None}

    def inspect(self, cid):
        return dict(self.recs[0], state="paused"), {}

    def top(self, cid):
        return [{"pid": 1, "name": "sh"}]


@pytest.fixture()
def cmd_env(monkeypatch):
    rec = N.record(runtime="docker", endpoint="unix:///x.sock", id=WEB, name="web", state="running", pid=4321, actions=list(N.API_ACTIONS))
    rec2 = N.record(runtime="docker", endpoint="unix:///x.sock", id=WEB[:12] + "f" * 52, name="web2", state="running", pid=4400,
                    actions=list(N.API_ACTIONS))
    ad = CmdAdapter([rec, rec2])
    c = C.ContainersCollector(lambda e, mi: None, {}, detect_fn=lambda: ([ad], {}), env={})
    c.detect()
    c.records = [rec, rec2]
    monkeypatch.setattr(C, "_INSTANCE", c)
    monkeypatch.setattr(K, "own_container", lambda: None)
    return ad, c


def test_command_logs_caps_and_filter(cmd_env):
    ad, _c = cmd_env
    r = K.container_logs({"container_id": WEB, "tail": 999999, "max_bytes": 10 ** 9, "since": "2h"})
    assert r["success"] and r["tail"] == K.MAX_TAIL and ad.last_logs[4] == K.MAX_LOG_BYTES and len(r["lines"]) == K.MAX_TAIL
    r = K.container_logs({"container_id": WEB, "tail": 30, "q": "LINE 2"})
    assert r["matched"] == 11 and all("line 2" in ln["text"] for ln in r["lines"])
    assert K.container_logs({"container_id": WEB, "since": "yesterday"})["success"] is False
    assert "unique" not in K.container_logs({"container_id": WEB[:12]})["error"] and "matches 2" in K.container_logs({"container_id": WEB[:12]})["error"]
    assert "hexadecimal" in K.container_logs({"container_id": "nope"})["error"]
    r = K.container_logs({"container_id": "deadbeefdead"})
    assert not r["success"] and "no container" in r["error"]
    assert all(ord(ch) < 128 for ch in json.dumps(r))


def test_command_actions(cmd_env, monkeypatch):
    ad, c = cmd_env
    r = K.container_action({"container_id": WEB, "action": "pause", "timeout": 500})
    assert r["success"] and r["before"] == "running" and r["after"] == "paused" and ad.actions[-1] == (WEB, "pause", 120)
    r = K.container_action({"container_id": WEB, "action": "remove"})
    assert not r["success"] and "not possible" in r["error"]
    monkeypatch.setattr(K, "own_container", lambda: WEB)
    r = K.container_action({"container_id": WEB, "action": "stop"})
    assert not r["success"] and "own container" in r["error"]


def test_command_kill_process_checks_container(cmd_env, monkeypatch):
    monkeypatch.setattr(K, "IS_LINUX", True)
    calls = []
    import collectors.response_actions as RA
    monkeypatch.setattr(RA, "kill_process", lambda args: calls.append(args) or {"success": True, "killed": [{"pid": args["pid"]}]})
    monkeypatch.setattr(cgroups, "container_of_pid", lambda pid: {"container_id": WEB} if pid == 4321 else
                        ({"container_id": PRIV} if pid == 4400 else None))
    r = K.container_kill_process({"container_id": WEB[:16], "pid": 4321, "create_time": 1.5, "reason": "x"})
    assert r["success"] and r["container_id"] == WEB and calls == [{"pid": 4321, "create_time": 1.5, "tree": False, "reason": "x"}]
    r = K.container_kill_process({"container_id": WEB, "pid": 4400})
    assert not r["success"] and "belongs to container 7749d751d48e" in r["error"] and len(calls) == 1
    r = K.container_kill_process({"container_id": WEB, "pid": 999})
    assert not r["success"] and "not running in a container" in r["error"]
    monkeypatch.setattr(K, "own_container", lambda: WEB)
    assert "own container" in K.container_kill_process({"container_id": WEB, "pid": 4321})["error"]


def test_commands_are_registered():
    from utils import commands
    commands.load()
    for name in ("container_list", "container_inspect", "container_processes", "container_logs", "container_action", "container_kill_process"):
        assert name in commands.REGISTRY
    assert "collectors.containers.commands" in commands.EXTRA_COMMAND_MODULES


def test_log_line_cleaning_and_demux():
    frames = A.demux(_frame(1, "a\nb") + _frame(2, "err\n") + _frame(1, "c\n"))
    lines, cut = A.split_lines(frames, False, 10)
    assert [(x["stream"], x["text"]) for x in lines] == [("stdout", "a"), ("stderr", "err"), ("stdout", "bc")] and not cut
    assert A.clean_line("\x1b[1;32mOK\x1b[0m\x07 done\r") == "OK done"
    raw = A.demux(b"plain tty output\n")
    assert raw == [("stdout", b"plain tty output\n")]
    lines, cut = A.split_lines([("stdout", b"".join(b"x%d\n" % i for i in range(20)))], False, 5)
    assert cut and [x["text"] for x in lines] == ["x15", "x16", "x17", "x18", "x19"]


def test_runtime_strings_are_ascii():
    src_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "collectors", "containers")
    for fn in os.listdir(src_dir):
        if not fn.endswith(".py"):
            continue
        import ast
        tree = ast.parse(open(os.path.join(src_dir, fn), encoding="utf-8").read())
        # every print / _log / _fail / RuntimeError_ argument is ASCII: check the string literals outside docstrings
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module)):
                body = node.body
                if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant):
                    body[0].value.value = ""          # drop docstrings
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                assert all(ord(ch) < 128 for ch in node.value), (fn, node.value[:60])
