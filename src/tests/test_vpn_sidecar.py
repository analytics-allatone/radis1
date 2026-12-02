"""The VPN sidecar control daemon (vpn/control.py) run as a real process with fake binaries on PATH
(this sandbox has no docker, no WireGuard module and no openvpn/strongswan — see the v9.1 report):

    cd src && python -m pytest tests/test_vpn_sidecar.py -q

* bash -n of entrypoint.sh / setup-vpn.sh; `setup-vpn.sh --check` runs read-only from a scratch copy
* token: missing → 503, wrong → 401, /health open
* WireGuard connect writes gl<id>.conf 0600 in the state dir, calls wg-quick up, status comes from
  `wg show dump` (handshake age, bytes, endpoint), disconnect calls wg-quick down and removes the files
* OpenVPN connect spawns the fake openvpn (daemonised, writes log/status/pid), status reads them,
  AUTH_FAILED shows up as an error with the line
* IPsec connect copies the files into the ipsec.d layout, `ipsec up`, statusall parsing; failure path
* /test parses ping / tcp / traceroute; the secret material never appears in the daemon's output
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import textwrap
import time
import urllib.error
import urllib.request

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
VPN = os.path.join(ROOT, "vpn")

FAKES = {
    "ip": r'''#!/bin/sh
# fake ip(8): link add fails like a kernel without WireGuard; addr show / route get answer from state
case "$1 $2" in
  "link add") exit 2 ;;
  "link del") exit 0 ;;
  "-o -4") echo "12: $6    inet 10.200.0.2/32 scope global $6" ;;
  "route get") echo "$3 dev gl1 src 10.200.0.2 uid 0" ;;
esac
exit 0
''',
    "wg-quick": r'''#!/bin/sh
echo "wg-quick $1 $2" >> "$FAKE_LOG"
case "$1" in
  up) grep -q "PrivateKey" "$2" || { echo "wg-quick: no private key" >&2; exit 1; }
      grep -q "Endpoint = bad.example" "$2" && { echo "[#] ip link add gl1 type wireguard"; echo "RTNETLINK answers: Operation not permitted" >&2; exit 1; }
      touch "$FAKE_STATE/wg-up" ;;
  down) rm -f "$FAKE_STATE/wg-up" ;;
esac
exit 0
''',
    "wg": r'''#!/bin/sh
[ -e "$FAKE_STATE/wg-up" ] || { echo "Unable to access interface: No such device" >&2; exit 1; }
HS=$(( $(date +%s) - ${FAKE_HS_AGE:-12} ))
printf 'privkey\tpubkey\t51820\toff\n'
printf 'peerpub\tpsk\t203.0.113.5:51820\t10.10.0.0/16\t%s\t1234\t5678\t25\n' "$HS"
''',
    "openvpn": r'''#!/bin/sh
# fake openvpn: parses the few options the daemon passes, "daemonises" a sleeper and writes log/status/pid
while [ $# -gt 0 ]; do case "$1" in
  --config) CFG=$2; shift ;; --writepid) PID=$2; shift ;; --log) LOG=$2; shift ;; --status) ST=$2; shift 2 ;; --dev) DEV=$2; shift ;;
esac; shift; done
echo "openvpn $CFG" >> "$FAKE_LOG"
grep -q "auth-user-pass auth.txt" "$CFG" && { grep -q "^baduser$" "$(dirname "$CFG")/auth.txt" && FAIL=1; }
( if [ -n "$FAIL" ]; then echo "Thu Nov  4 10:00:00 2026 AUTH: Received control message: AUTH_FAILED" >> "$LOG"; echo "SIGTERM[soft,auth-failure] received, process exiting" >> "$LOG"; exit 0; fi
  echo "Peer Connection Initiated with [AF_INET]203.0.113.7:1194" >> "$LOG"; echo "Initialization Sequence Completed" >> "$LOG"
  printf 'OpenVPN STATISTICS\nUpdated,2026-11-04 10:00:05\nTUN/TAP read bytes,100\nTUN/TAP write bytes,200\nEND\n' > "$ST"
  sleep 300 ) >/dev/null 2>&1 </dev/null &
echo $! > "$PID"
exit 0
''',
    "ipsec": r'''#!/bin/sh
echo "ipsec $*" >> "$FAKE_LOG"
case "$1" in
  status) [ -e "$FAKE_STATE/charon" ] || exit 3; echo "Security Associations (0 up, 0 connecting):"; exit 0 ;;
  start) touch "$FAKE_STATE/charon"; exit 0 ;;
  reload|rereadsecrets|rereadall) exit 0 ;;
  up) grep -q "right=badgw" "$FAKE_IPSEC/$2.conf" && { echo "received NO_PROPOSAL_CHOSEN notify error"; echo "establishing connection '$2' failed"; exit 1; }
      touch "$FAKE_STATE/$2-up"; echo "connection '$2' established successfully"; exit 0 ;;
  down) rm -f "$FAKE_STATE/$2-up"; exit 0 ;;
  statusall) N=$2; [ -e "$FAKE_STATE/$N-up" ] || { echo "Security Associations (0 up, 0 connecting):"; exit 0; }
      echo "         $N[1]: ESTABLISHED 2 minutes ago, 172.18.0.5[guardlynx@bank]...203.0.113.9[gw.bank]"
      echo "         $N{1}:  INSTALLED, TUNNEL, reqid 1, ESP SPIs: c1_i c2_o"
      echo "         $N{1}:  AES_CBC_256/HMAC_SHA2_256_128, 4321 bytes_i (40 pkts, 3s ago), 8765 bytes_o (50 pkts, 3s ago), rekeying in 40 minutes"
      echo "         $N{1}:   10.10.5.2/32 === 10.10.0.0/16"; exit 0 ;;
esac
exit 0
''',
    "ping": r'''#!/bin/sh
H=$(eval echo \${$#})
case "$H" in 10.10.0.9|127.0.0.1) echo "3 packets transmitted, 3 packets received, 0% packet loss"; echo "round-trip min/avg/max = 1.1/2.2/3.3 ms"; exit 0 ;;
  *) echo "3 packets transmitted, 0 packets received, 100% packet loss"; exit 1 ;; esac
''',
    "traceroute": r'''#!/bin/sh
H=$(eval echo \${$#})
echo "traceroute to $H ($H), 12 hops max"
echo " 1  10.200.0.1  1.0 ms"
echo " 2  *"
echo " 3  $H  2.5 ms"
''',
}


class Daemon:
    def __init__(self, tmp, token="tok-123"):
        self.tmp = tmp
        self.bin = os.path.join(tmp, "bin")
        self.state = os.path.join(tmp, "state")
        self.fake_state = os.path.join(tmp, "fake")
        self.ipsec = os.path.join(tmp, "ipsec.d")
        self.logf = os.path.join(tmp, "fake.log")
        for d in (self.bin, self.state, self.fake_state, self.ipsec):
            os.makedirs(d, exist_ok=True)
        for name, body in FAKES.items():
            p = os.path.join(self.bin, name)
            with open(p, "w") as fh:
                fh.write(body)
            os.chmod(p, 0o755)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        self.port = s.getsockname()[1]
        s.close()
        self.token = token
        env = {**os.environ, "PATH": self.bin + ":" + os.environ.get("PATH", ""), "VPN_CONTROL_PORT": str(self.port),
               "VPN_CONTROL_TOKEN": token, "VPN_STATE_DIR": self.state, "VPN_IPSEC_DIR": self.ipsec,
               "VPN_RESOLV_CONF": os.path.join(tmp, "resolv.conf"), "FAKE_STATE": self.fake_state, "FAKE_LOG": self.logf,
               "FAKE_IPSEC": self.ipsec, "VPN_HANDSHAKE_FRESH_S": "180"}
        self.out = open(os.path.join(tmp, "daemon.out"), "w+")
        self.p = subprocess.Popen([sys.executable, "-I", os.path.join(VPN, "control.py")], env=env, stdout=self.out, stderr=subprocess.STDOUT)
        for _ in range(50):
            try:
                self.get("/health")
                break
            except Exception:  # noqa: BLE001
                time.sleep(0.1)
        else:
            raise RuntimeError("daemon did not start: " + self.output())

    def output(self):
        self.out.flush()
        with open(self.out.name) as fh:
            return fh.read()

    def fake_log(self):
        try:
            with open(self.logf) as fh:
                return fh.read()
        except OSError:
            return ""

    def _req(self, method, path, body=None, token=None):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Content-Type": "application/json", "X-Control-Token": self.token if token is None else token})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def get(self, path, token=None):
        return self._req("GET", path, token=token)

    def post(self, path, body, token=None):
        return self._req("POST", path, body, token=token)

    def stop(self):
        self.p.terminate()
        try:
            self.p.wait(5)
        except subprocess.TimeoutExpired:
            self.p.kill()
        self.out.close()


@pytest.fixture
def daemon(tmp_path):
    d = Daemon(str(tmp_path))
    yield d
    d.stop()


WG_CONF = "[Interface]\nPrivateKey = SECRET-PRIVATE-KEY-MATERIAL=\nAddress = 10.200.0.2/32\n\n[Peer]\nPublicKey = peerpub=\nEndpoint = 203.0.113.5:51820\nAllowedIPs = 10.10.0.0/16\n"


def test_scripts_parse_and_check_mode_is_read_only(tmp_path):
    for s in ("entrypoint.sh", "setup-vpn.sh"):
        subprocess.run(["bash", "-n", os.path.join(VPN, s)], check=True)
    assert os.path.exists(os.path.join(VPN, "Dockerfile"))
    work = tmp_path / "glx"
    (work / "vpn").mkdir(parents=True)
    shutil.copy(os.path.join(VPN, "setup-vpn.sh"), work / "vpn" / "setup-vpn.sh")
    (work / "docker-compose.yml").write_text("services: {}\n")
    (work / ".env").write_text("DB_PASSWORD=x\n")
    r = subprocess.run(["bash", str(work / "vpn" / "setup-vpn.sh"), "--check"], capture_output=True, text=True)
    assert r.returncode in (0, 1), r.stdout + r.stderr
    assert "VPN_CONTROL_TOKEN" in r.stdout and (work / ".env").read_text() == "DB_PASSWORD=x\n"


def test_token_and_health(daemon):
    st, h = daemon.get("/health")
    assert st == 200 and h["ok"] and h["token_set"] and h["tools"]["wg-quick"] and h["kernel_wireguard"] is False and h["userspace_wireguard"]
    assert daemon.get("/status", token="wrong")[0] == 401
    assert daemon.post("/connect", {"id": 1}, token="")[0] == 401


def test_no_token_configured(tmp_path):
    d = Daemon(str(tmp_path), token="")
    try:
        st, body = d.get("/status", token="anything")
        assert st == 503 and "VPN_CONTROL_TOKEN" in body["error"]
    finally:
        d.stop()


def test_wireguard_connect_status_disconnect(daemon):
    st, r = daemon.post("/connect", {"id": 1, "name": "HQ", "kind": "wireguard", "iface": "gl1", "files": {"gl1.conf": WG_CONF},
                                     "routes": ["10.10.0.0/16"], "dns": ["10.10.0.53"], "endpoint": "203.0.113.5:51820"})
    assert st == 200 and r["ok"], r
    conf = os.path.join(daemon.state, "gl1", "gl1.conf")
    assert os.path.exists(conf) and oct(os.stat(conf).st_mode & 0o777) == "0o600"
    assert "wg-quick up " + conf in daemon.fake_log()
    assert r["status"]["state"] == "connected" and r["status"]["rx_bytes"] == 1234 and r["status"]["tx_bytes"] == 5678
    assert r["status"]["endpoint"] == "203.0.113.5:51820" and 10 <= r["status"]["handshake_age_s"] <= 20 and r["status"]["assigned_ip"] == "10.200.0.2/32"
    with open(os.path.join(daemon.tmp, "resolv.conf")) as fh:
        assert "nameserver 10.10.0.53" in fh.read()
    st, s = daemon.get("/status")
    assert s["connections"]["1"]["state"] == "connected" and s["connections"]["1"]["routes"] == ["10.10.0.0/16"]
    st, h = daemon.get("/health")
    assert h["active"] == [1]
    # the daemon's output never contains the key material
    assert "SECRET-PRIVATE-KEY" not in daemon.output()
    st, r = daemon.post("/disconnect", {"id": 1})
    assert r["state"] == "disconnected" and not os.path.exists(conf) and "wg-quick down" in daemon.fake_log()
    assert daemon.get("/status")[1]["connections"] == {}
    assert daemon.post("/disconnect", {"id": 1})[1]["note"] == "not connected"
    # failure path: wg-quick fails → files removed, error with the line
    st, r = daemon.post("/connect", {"id": 1, "name": "HQ", "kind": "wireguard", "files": {"gl1.conf": WG_CONF.replace("203.0.113.5", "bad.example")},
                                     "routes": ["10.10.0.0/16"]})
    assert st == 200 and not r["ok"] and "not permitted" in r["error"] and not os.path.exists(os.path.join(daemon.state, "gl1"))
    # validation
    assert daemon.post("/connect", {"id": "x"}, )[0] == 400
    assert daemon.post("/connect", {"id": 2, "kind": "wireguard", "iface": "eth0", "files": {"a": "b"}})[0] == 400
    assert daemon.post("/connect", {"id": 2, "kind": "wireguard", "files": {"../x": "b"}})[0] == 400


def test_openvpn_connect_and_auth_failure(daemon):
    prof = "client\nremote 203.0.113.7 1194\n<ca>\nX\n</ca>\nauth-user-pass auth.txt\n"
    st, r = daemon.post("/connect", {"id": 5, "name": "DC", "kind": "openvpn", "files": {"gl5.ovpn": prof, "auth.txt": "glx\nSECRET-PASS\n"},
                                     "routes": ["10.20.0.0/16"], "endpoint": "203.0.113.7:1194"})
    assert st == 200 and r["ok"] and r["status"]["state"] == "connected", r
    assert r["status"]["rx_bytes"] == 100 and r["status"]["tx_bytes"] == 200 and r["status"]["endpoint"] == "203.0.113.7:1194"
    assert r["status"]["assigned_ip"] == "10.200.0.2/32"
    assert "SECRET-PASS" not in daemon.output()
    daemon.post("/disconnect", {"id": 5})
    assert not os.path.exists(os.path.join(daemon.state, "gl5"))
    st, r = daemon.post("/connect", {"id": 5, "name": "DC", "kind": "openvpn", "files": {"gl5.ovpn": prof, "auth.txt": "baduser\nx\n"},
                                     "routes": ["10.20.0.0/16"]})
    assert st == 200 and not r["ok"] and "AUTH_FAILED" in r["error"]


def test_ipsec_connect_status_and_failure(daemon):
    conf = "conn gl3\n  right=203.0.113.9\n  rightsubnet=10.10.0.0/16\n"
    files = {"gl3.conf": conf, "gl3.secrets": 'a b : PSK "SECRET-PSK"\n', "gl3.crt": "CERT", "gl3.key": "KEY", "gl3-ca.crt": "CA"}
    st, r = daemon.post("/connect", {"id": 3, "name": "Branch", "kind": "ipsec", "files": files, "routes": ["10.10.0.0/16"], "endpoint": "203.0.113.9"})
    assert st == 200 and r["ok"], r
    assert os.path.exists(os.path.join(daemon.ipsec, "gl3.conf")) and os.path.exists(os.path.join(daemon.ipsec, "private", "gl3.key"))
    log = daemon.fake_log()
    assert "ipsec start" in log and "ipsec up gl3" in log
    s = r["status"]
    assert s["state"] == "connected" and s["rx_bytes"] == 4321 and s["tx_bytes"] == 8765 and s["assigned_ip"] == "10.10.5.2/32" and s["endpoint"] == "203.0.113.9"
    assert "SECRET-PSK" not in daemon.output()
    daemon.post("/disconnect", {"id": 3})
    assert not os.path.exists(os.path.join(daemon.ipsec, "gl3.conf")) and "ipsec down gl3" in daemon.fake_log()
    st, r = daemon.post("/connect", {"id": 3, "name": "Branch", "kind": "ipsec", "files": {**files, "gl3.conf": conf.replace("203.0.113.9", "badgw")},
                                     "routes": ["10.10.0.0/16"]})
    assert not r["ok"] and "NO_PROPOSAL_CHOSEN" in r["error"]


def test_reachability_test(daemon):
    daemon.post("/connect", {"id": 1, "name": "HQ", "kind": "wireguard", "files": {"gl1.conf": WG_CONF}, "routes": ["10.10.0.0/16"]})
    st, r = daemon.post("/test", {"host": "10.10.0.9"})
    assert st == 200 and r["ok"] and r["ping"]["ok"] and r["ping"]["avg_ms"] == 2.2 and r["ping"]["received"] == 3
    assert "tcp" not in r and r["via_interface"] == "gl1" and r["via_tunnel"] is True
    assert r["traceroute"]["reached"] and len(r["traceroute"]["hops"]) == 3 and r["traceroute"]["hops"][1]["ip"] is None
    st, r = daemon.post("/test", {"host": "127.0.0.1", "port": daemon.port, "traceroute": False})   # a real TCP connect (to the daemon itself)
    assert r["ok"] and r["tcp"]["ok"] and r["tcp"]["port"] == daemon.port and r["tcp"]["ms"] >= 0
    st, r = daemon.post("/test", {"host": "10.10.0.10", "port": 1, "traceroute": False})
    assert not r["ok"] and not r["ping"]["ok"] and not r["tcp"]["ok"] and "traceroute" not in r
    assert daemon.post("/test", {"host": "bad host"})[0] == 400
