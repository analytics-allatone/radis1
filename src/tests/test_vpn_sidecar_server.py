"""The VPN sidecar's remote-access *server* mode (vpn/control.py, v9.1.x) as a real process with fake
openvpn / wg / wg-quick / iptables on PATH (this sandbox has no OpenVPN binary, no WireGuard module and no
NET_ADMIN namespace to play with — see the report):

    cd src && python -m pytest tests/test_vpn_sidecar_server.py -q

* OpenVPN: /server/start writes server.conf, crl.pem and ccd/* 0600 in the tmpfs, runs openvpn with --cd/--dev glsrv
  and waits for "Initialization Sequence Completed"; status parses the status-version 2 CLIENT_LIST; peer add writes
  the ccd entry; peer remove replaces the CRL and kills the client through the management socket; stop kills the
  daemon and removes everything; a bind failure is reported with the openvpn line
* WireGuard: wg-quick up on glsrv.conf, `wg show glsrv dump` → peers with handshake age; wg set peer add/remove keeps
  the conf in step (with the preshared key passed by file, never on the command line)
* firewall/NAT: the exact iptables rules for "console/MQTT/syslog only" vs "full access" (INPUT chain, FORWARD chain,
  DNAT of the MQTT ports to the broker, 514→5514 redirect, MASQUERADE) and that they are removed on stop;
  ip_forward is written to the (test-redirected) sysctl path; the control port is dropped from the tunnel
* nothing secret (keys, tls-crypt) appears in the daemon's output; /health reports the server
"""
import os
import re
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_vpn_sidecar import Daemon, VPN  # noqa: E402

SERVER_FAKES = {
    "openvpn": r'''#!/bin/sh
# fake openvpn in server mode: checks the options the daemon passes, starts a sleeper + a management socket
while [ $# -gt 0 ]; do case "$1" in
  --config) CFG=$2; shift ;; --cd) CD=$2; shift ;; --writepid) PID=$2; shift ;; --log) LOG=$2; shift ;; --dev) DEV=$2; shift ;;
esac; shift; done
cd "$CD" || exit 1
echo "openvpn server cfg=$CFG cd=$CD dev=$DEV" >> "$FAKE_LOG"
grep -q "^mode server" "$CFG" || { echo "Options error: not a server config"; exit 1; }
[ -f crl.pem ] || { echo "Options error: --crl-verify fails with 'crl.pem': No such file"; exit 1; }
[ -d ccd ] || { echo "Options error: --client-config-dir fails with 'ccd'"; exit 1; }
grep -q "^port 9999" "$CFG" && { echo "Thu Nov  5 10:00:00 2026 TCP/UDP: Socket bind failed on local address [AF_INET][undef]:9999: Address already in use (errno=98)" >> "$LOG"; echo "Exiting due to fatal error" >> "$LOG"; exit 1; }
ls -la "$CFG" | awk '{print "mode", $1}' >> "$FAKE_LOG"
( python3 - "$CD/mgmt.sock" "$FAKE_LOG" <<'PY' &
import socket, sys, os
p, logf = sys.argv[1], sys.argv[2]
try: os.remove(p)
except OSError: pass
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(p); s.listen(2)
while True:
    c, _ = s.accept(); c.sendall(b">INFO:OpenVPN Management Interface Version 5\r\n")
    data = c.recv(1024).decode()
    if data.startswith("kill "):
        open(logf, "a").write("mgmt " + data.strip() + "\n"); c.sendall(b"SUCCESS: common name '" + data[5:].strip().encode() + b"' found, 1 client(s) killed\r\n")
    c.close()
PY
  echo "Initialization Sequence Completed" >> "$LOG"
  while true; do
    printf 'TITLE,OpenVPN 2.6\nTIME,2026-11-05 10:00:05,%s\nHEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID,Data Channel Cipher\n' "$(date +%s)" > status.log
    [ -e "$FAKE_STATE/client" ] && printf 'CLIENT_LIST,HQ-laptop-3,198.51.100.7:40000,10.88.0.2,,1234,5678,2026-11-05 10:00:00,%s,UNDEF,0,0,AES-256-GCM\n' "$(( $(date +%s) - 30 ))" >> status.log
    echo "END" >> status.log
    sleep 1
  done ) >/dev/null 2>&1 </dev/null &
echo $! > "$PID"
exit 0
''',
    "wg-quick": r'''#!/bin/sh
echo "wg-quick $1 $(basename $2)" >> "$FAKE_LOG"
case "$1" in
  up) grep -q "ListenPort" "$2" || { echo "wg-quick: no ListenPort" >&2; exit 1; }
      grep -q "ListenPort = 9999" "$2" && { echo "[#] ip link add glsrv type wireguard"; echo "RTNETLINK answers: Address already in use" >&2; exit 1; }
      touch "$FAKE_STATE/srv-up"; : > "$FAKE_STATE/peers"
      grep "^PublicKey" "$2" | sed 's/PublicKey = //' | while read k; do echo "$k 10.89.0.2/32" >> "$FAKE_STATE/peers"; done ;;
  down) rm -f "$FAKE_STATE/srv-up" "$FAKE_STATE/peers" ;;
esac
exit 0
''',
    "wg": r'''#!/bin/sh
[ -e "$FAKE_STATE/srv-up" ] || { echo "Unable to access interface: No such device" >&2; exit 1; }
if [ "$1" = "set" ]; then
  echo "wg $*" >> "$FAKE_LOG"
  PK=$4
  if [ "$5" = "remove" ]; then grep -v "^$PK " "$FAKE_STATE/peers" > "$FAKE_STATE/peers.n" || true; mv "$FAKE_STATE/peers.n" "$FAKE_STATE/peers"; exit 0; fi
  [ "$7" = "preshared-key" ] && { [ -s "$8" ] || exit 1; echo "psk-file-ok" >> "$FAKE_LOG"; }
  echo "$PK $6" >> "$FAKE_STATE/peers"; exit 0
fi
HS=$(( $(date +%s) - ${FAKE_HS_AGE:-12} ))
printf 'srvpriv\tsrvpub\t51820\toff\n'
while read k ip; do printf '%s\t(none)\t198.51.100.8:51000\t%s\t%s\t11\t22\toff\n' "$k" "$ip" "$HS"; done < "$FAKE_STATE/peers"
''',
    "iptables": r'''#!/bin/sh
# fake iptables: records every call; -D of a jump that was never inserted fails like the real one
A="$*"; echo "iptables $A" >> "$FAKE_IPT"
case "$A" in
  *" -D "*) C=$(echo "$A" | sed 's/.* -j //'); [ -e "$FAKE_STATE/jump-$C" ] && { rm -f "$FAKE_STATE/jump-$C"; exit 0; } || exit 1 ;;
  *" -I "*) C=$(echo "$A" | sed 's/.* -j //'); touch "$FAKE_STATE/jump-$C" ;;
  *" -F "*|*" -X "*) [ -e "$FAKE_STATE/chain-${A##* }" ] || exit 1 ;;
  *" -N "*) touch "$FAKE_STATE/chain-${A##* }" ;;
esac
exit 0
''',
}

PK1 = "k1" + "A" * 41 + "="
PK2 = "k2" + "B" * 41 + "="


class ServerDaemon(Daemon):
    def __init__(self, tmp):
        self.ipt = os.path.join(tmp, "ipt.log")
        self.ipf = os.path.join(tmp, "ip_forward")
        with open(self.ipf, "w") as fh:
            fh.write("0\n")
        os.environ["FAKE_IPT"] = self.ipt
        os.environ["VPN_IP_FORWARD_PATH"] = self.ipf
        super().__init__(tmp)
        for name, body in SERVER_FAKES.items():
            p = os.path.join(self.bin, name)
            with open(p, "w") as fh:
                fh.write(body)
            os.chmod(p, 0o755)

    def ipt_log(self):
        try:
            with open(self.ipt) as fh:
                return fh.read()
        except OSError:
            return ""


@pytest.fixture
def srv(tmp_path):
    d = ServerDaemon(str(tmp_path))
    yield d
    d.stop()
    os.environ.pop("FAKE_IPT", None)
    os.environ.pop("VPN_IP_FORWARD_PATH", None)


OVPN_FILES = {"server.conf": "mode server\ntls-server\nport 1194\nproto udp\nserver 10.88.0.0 255.255.255.0\nclient-config-dir ccd\ncrl-verify crl.pem\n"
                             "management mgmt.sock unix\nstatus status.log 5\nstatus-version 2\n<key>\nSECRET-SERVER-KEY-MATERIAL\n</key>\n<tls-crypt>\nSECRET-TC\n</tls-crypt>\n",
              "crl.pem": "-----BEGIN X509 CRL-----\nAAA\n-----END X509 CRL-----\n", "ccd/HQ-laptop-3": "ifconfig-push 10.88.0.2 255.255.255.0\n"}
OVPN_BODY = {"protocol": "openvpn", "port": 1194, "subnet": "10.88.0.0/24", "server_ip": "10.88.0.1", "files": OVPN_FILES, "full_access": False,
             "allow_ports": [8000, 5514], "mqtt_forward": {"host": "localhost", "ports": [1883, 8883]}, "peers": [{"name": "HQ laptop", "cn": "HQ-laptop-3", "ip": "10.88.0.2"}]}


def test_openvpn_server_mode(srv):
    code, h = srv.get("/health")
    assert code == 200 and h["server"] == {"running": False, "protocol": None, "iface": "glsrv", "iptables": True}
    code, r = srv.post("/server/start", {**OVPN_BODY, "files": {"crl.pem": "x"}})
    assert code == 200 and r["ok"] is False and "server.conf" in r["error"]
    code, r = srv.post("/server/start", OVPN_BODY)
    assert code == 200 and r["ok"] is True, r
    st = r["status"]
    assert st["running"] and st["protocol"] == "openvpn" and st["listen"] == "udp/1194" and st["ip_forward"] is True and st["peers"] == []
    assert st["firewall"]["mqtt_forward"]["note"].startswith("broker is local") and st["firewall"]["rules"] > 10
    d = os.path.join(srv.state, "srv")
    for fn in ("server.conf", "crl.pem", "ccd/HQ-laptop-3", "openvpn.pid", "openvpn.log", "meta.json"):
        assert os.path.exists(os.path.join(d, fn)), fn
    assert oct(os.stat(os.path.join(d, "server.conf")).st_mode & 0o777) == "0o600"
    assert "cd=" + d in srv.fake_log() and "dev=glsrv" in srv.fake_log()
    with open(srv.ipf) as fh:
        assert fh.read().strip() == "1"
    # the rules: tunnel INPUT limited to the allowed ports, control port dropped, 514 redirected, MASQUERADE, forward dropped
    ipt = srv.ipt_log()
    assert f"-A GLX_SRV_IN -p tcp --dport {srv.port} -j DROP" in ipt
    assert "-A GLX_SRV_IN -p tcp --dport 8000 -j ACCEPT" in ipt and "-A GLX_SRV_IN -p udp --dport 5514 -j ACCEPT" in ipt and "-A GLX_SRV_IN -j DROP" in ipt
    assert "-t nat -A GLX_SRV_PRE -d 10.88.0.1 -p udp --dport 514 -j REDIRECT --to-ports 5514" in ipt
    assert "-t nat -A GLX_SRV_POST -s 10.88.0.0/24 ! -o glsrv -j MASQUERADE" in ipt
    assert "-A GLX_SRV_FWD -i glsrv -j DROP" in ipt and "DNAT" not in ipt   # broker is loopback here: nothing to forward
    assert "-I INPUT 1 -i glsrv -j GLX_SRV_IN" in ipt and "-t nat -I PREROUTING 1 -i glsrv -j GLX_SRV_PRE" in ipt
    # a client appears in the status file
    open(os.path.join(srv.fake_state, "client"), "w").close()
    for _ in range(30):
        code, st = srv.get("/server/status")
        if st.get("peers"):
            break
        time.sleep(0.2)
    assert st["peers"][0]["cn"] == "HQ-laptop-3" and st["peers"][0]["endpoint"] == "198.51.100.7:40000" and st["peers"][0]["rx_bytes"] == 1234
    assert st["peers"][0]["connected_since"] and st["connected"] == 1
    # peer add → ccd; remove → CRL replaced + kill through the management socket
    code, r = srv.post("/server/peer", {"action": "add", "name": "phone", "cn": "phone-5", "ip": "10.88.0.4"})
    assert code == 200 and r["ok"] and open(os.path.join(d, "ccd", "phone-5")).read() == "ifconfig-push 10.88.0.4 255.255.255.0\n"
    code, r = srv.post("/server/peer", {"action": "remove", "name": "HQ laptop", "cn": "HQ-laptop-3", "crl": "-----BEGIN X509 CRL-----\nBBB\n-----END X509 CRL-----\n"})
    assert code == 200 and r["ok"] and r["killed"] is True, r
    assert "BBB" in open(os.path.join(d, "crl.pem")).read() and not os.path.exists(os.path.join(d, "ccd", "HQ-laptop-3"))
    assert "mgmt kill HQ-laptop-3" in srv.fake_log()
    code, r = srv.post("/server/peer", {"action": "add", "cn": "bad name", "ip": "10.88.0.9"})
    assert code == 400
    # health + stop: process gone, directory gone, rules removed
    code, h = srv.get("/health")
    assert h["server"]["running"] and h["server"]["protocol"] == "openvpn"
    pid = int(open(os.path.join(d, "openvpn.pid")).read())
    code, r = srv.post("/server/stop", {})
    assert code == 200 and r["state"] == "stopped" and not os.path.exists(d)
    time.sleep(0.3)
    with pytest.raises(OSError):
        os.kill(pid, 0)
    ipt = srv.ipt_log().split("\n")
    tail = "\n".join(ipt[-40:])
    assert "-D INPUT -i glsrv -j GLX_SRV_IN" in tail and "-X GLX_SRV_POST" in tail
    assert srv.get("/server/status")[1] == {"running": False, "state": "stopped", "peers": []}
    # bind failure → the openvpn line
    code, r = srv.post("/server/start", {**OVPN_BODY, "port": 9999, "files": {**OVPN_FILES, "server.conf": OVPN_FILES["server.conf"].replace("port 1194", "port 9999")}})
    assert code == 200 and r["ok"] is False and "Address already in use" in r["error"]
    assert not os.path.exists(d)
    out = srv.output()
    assert "SECRET" not in out and "SECRET" not in srv.fake_log()


WG_BODY = {"protocol": "wireguard", "port": 51820, "subnet": "10.89.0.0/24", "server_ip": "10.89.0.1", "full_access": True, "allow_ports": [8000],
           "mqtt_forward": {"host": "127.0.0.1", "ports": [1883]}, "peers": [{"name": "phone", "public_key": PK1, "ip": "10.89.0.2"}],
           "files": {"glsrv.conf": f"[Interface]\nPrivateKey = SECRET-WG-PRIVATE\nAddress = 10.89.0.1/24\nListenPort = 51820\n\n# phone\n[Peer]\nPublicKey = {PK1}\nPresharedKey = SECRET-PSK\nAllowedIPs = 10.89.0.2/32\n"}}


def test_wireguard_server_mode_and_full_access(srv):
    code, r = srv.post("/server/start", WG_BODY)
    assert code == 200 and r["ok"], r
    st = r["status"]
    assert st["protocol"] == "wireguard" and st["listen_port"] == 51820 and len(st["peers"]) == 1
    p = st["peers"][0]
    assert p["public_key"] == PK1 and p["assigned_ip"] == "10.89.0.2" and p["handshake_age_s"] <= 15 and p["endpoint"] == "198.51.100.8:51000"
    assert st["connected"] == 1
    ipt = srv.ipt_log()
    assert "-A GLX_SRV_IN -j ACCEPT" in ipt and "-A GLX_SRV_FWD -i glsrv -j ACCEPT" in ipt and "-A GLX_SRV_FWD -o glsrv -j ACCEPT" in ipt
    assert "--dport 8000 -j ACCEPT" not in ipt   # full access: no per-port rules
    assert "wg-quick up glsrv.conf" in srv.fake_log()
    # add a peer live: wg set with the PSK by file, conf kept in step; remove
    code, r = srv.post("/server/peer", {"action": "add", "name": "laptop", "public_key": PK2, "preshared_key": "SECRET-PSK-2", "ip": "10.89.0.3"})
    assert code == 200 and r["ok"], r
    assert f"wg set glsrv peer {PK2} allowed-ips 10.89.0.3/32 preshared-key" in srv.fake_log() and "psk-file-ok" in srv.fake_log()
    assert "SECRET-PSK-2" not in srv.fake_log()
    conf = open(os.path.join(srv.state, "srv", "glsrv.conf")).read()
    assert f"PublicKey = {PK2}\nPresharedKey = SECRET-PSK-2\nAllowedIPs = 10.89.0.3/32" in conf
    assert not os.path.exists(os.path.join(srv.state, "srv", "psk.tmp"))
    code, st = srv.get("/server/status")
    assert len(st["peers"]) == 2
    code, r = srv.post("/server/peer", {"action": "remove", "public_key": PK1})
    assert code == 200 and r["ok"]
    conf = open(os.path.join(srv.state, "srv", "glsrv.conf")).read()
    assert PK1 not in conf and PK2 in conf and conf.count("[Peer]") == 1
    code, st = srv.get("/server/status")
    assert [x["public_key"] for x in st["peers"]] == [PK2]
    code, r = srv.post("/server/peer", {"action": "add", "public_key": "short", "ip": "10.89.0.5"})
    assert code == 400
    # stop; then a start that fails at wg-quick reports the line and leaves nothing behind
    code, r = srv.post("/server/stop", {})
    assert code == 200 and "wg-quick down glsrv.conf" in srv.fake_log()
    bad = {**WG_BODY, "port": 9999, "files": {"glsrv.conf": WG_BODY["files"]["glsrv.conf"].replace("51820", "9999")}}
    code, r = srv.post("/server/start", bad)
    assert code == 200 and r["ok"] is False and "Address already in use" in r["error"] and not os.path.exists(os.path.join(srv.state, "srv"))
    for bad_body, msg in (({**WG_BODY, "protocol": "pptp"}, "protocol"), ({**WG_BODY, "server_ip": "10.1.1.1"}, "inside subnet"),
                          ({**WG_BODY, "files": {"../x": "y"}}, "bad file name")):
        code, r = srv.post("/server/start", bad_body)
        assert code == 400 and msg in r["error"], (bad_body, r)
    assert "SECRET" not in srv.output() and "SECRET-WG-PRIVATE" not in srv.ipt_log()


def test_mqtt_dnat_when_broker_is_another_container(srv, monkeypatch):
    """The broker (sentinelmqtt) is another container: MQTT at the server's tunnel address is DNATed to it."""
    ip = "172.18.0.3"   # what `sentinelmqtt` resolves to on the Docker network (an IP literal here: the sandbox has no such name)
    body = {**OVPN_BODY, "mqtt_forward": {"host": ip, "ports": [1883, 8883]}}
    code, r = srv.post("/server/start", body)
    assert code == 200 and r["ok"], r
    fw = r["status"]["firewall"]
    assert fw["mqtt_forward"]["ip"] == ip and fw["mqtt_forward"]["ports"] == [1883, 8883]
    ipt = srv.ipt_log()
    assert f"-t nat -A GLX_SRV_PRE -d 10.88.0.1 -p tcp --dport 1883 -j DNAT --to-destination {ip}:1883" in ipt
    assert f"-A GLX_SRV_FWD -i glsrv -d {ip} -p tcp --dport 8883 -j ACCEPT" in ipt
    assert re.search(r"-A GLX_SRV_FWD -i glsrv -j DROP", ipt)
    srv.post("/server/stop", {})


def test_adopts_server_after_daemon_restart(tmp_path):
    d = ServerDaemon(str(tmp_path))
    try:
        code, r = d.post("/server/start", OVPN_BODY)
        assert code == 200 and r["ok"]
        d.p.terminate()
        d.p.wait(5)
        d.out.close()
        # a new daemon in the same state dir adopts the running server
        d2 = ServerDaemon(str(tmp_path))
        try:
            code, st = d2.get("/server/status")
            assert st["running"] and st["protocol"] == "openvpn" and "adopted the remote-access server" in d2.output()
            d2.post("/server/stop", {})
        finally:
            d2.stop()
    finally:
        if d.p.poll() is None:
            d.stop()
        os.environ.pop("FAKE_IPT", None)
        os.environ.pop("VPN_IP_FORWARD_PATH", None)
