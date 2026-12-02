#!/usr/bin/env python3
"""RADIS VPN sidecar — control daemon (v9.1).

Runs inside the sentinel-vpn container, which shares the API container's network namespace
(docker-compose.yml: network_mode "service:sentinel-api"). Tunnels it brings up (wg / tun /
IPsec policies) and the routes it adds therefore apply to the API process too, while the API's
own port mappings stay untouched. The daemon listens on loopback only — the shared namespace
makes 127.0.0.1 private to the two containers — and every request must carry the token from
.env (VPN_CONTROL_TOKEN).

    GET  /health                      tools found, kernel WireGuard or userspace fallback, active ids
    GET  /status                      every active connection's live status (handshake age, bytes, ip)
    GET  /status/<id>
    GET  /server/status               remote-access server (v9.1.x): peers, bytes, handshakes, ip_forward, firewall
    POST /server/start | /server/stop | /server/peer      see "remote-access server mode" below
    POST /connect     {id, name, kind, iface, files{name: text}, routes[], dns[], endpoint}
    POST /disconnect  {id}
    POST /test        {host, port?, traceroute?}   ping / TCP connect / traceroute summary

Configuration files arrive in the request, are written 0600 into VPN_STATE_DIR (a tmpfs) and are
deleted on disconnect. Nothing from them is ever printed. Standard library only.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

BIND = os.environ.get("VPN_CONTROL_BIND", "127.0.0.1")
PORT = int(os.environ.get("VPN_CONTROL_PORT", "8470"))
TOKEN = os.environ.get("VPN_CONTROL_TOKEN", "")
STATE = os.environ.get("VPN_STATE_DIR", "/run/vpn")
IPSEC_DIR = os.environ.get("VPN_IPSEC_DIR", "/etc/ipsec.d")
RESOLV = os.environ.get("VPN_RESOLV_CONF", "/etc/resolv.conf")
HANDSHAKE_FRESH_S = int(os.environ.get("VPN_HANDSHAKE_FRESH_S", "180"))
STARTED = time.time()
LOCK = threading.RLock()
CONNS: dict[int, dict] = {}      # id → {kind, iface, name, endpoint, routes, dns, since, dir, pid?}

IFACE_RE = re.compile(r"^gl\d{1,9}$")


def log(msg: str) -> None:
    print(f"[vpn-sidecar] {msg}", flush=True)


def run(cmd: list[str], timeout: float = 30, env: dict | None = None) -> tuple[int, str]:
    """(exit code, combined output). Never raises for a missing tool: 127 + message."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env={**os.environ, **(env or {})})
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return 127, f"{cmd[0]}: not found in the sidecar image"
    except subprocess.TimeoutExpired as e:
        return 124, f"{cmd[0]} timed out after {timeout:.0f}s: {(e.stdout or b'')[-400:] if isinstance(e.stdout, bytes) else (e.stdout or '')[-400:]}"


def tools() -> dict:
    return {t: bool(shutil.which(t)) for t in ("wg", "wg-quick", "wireguard-go", "openvpn", "ipsec", "ip", "ping", "traceroute", "iptables")}


def kernel_wireguard() -> bool | None:
    """True = kernel module, False = userspace needed, None = cannot tell (no NET_ADMIN)."""
    if not shutil.which("ip"):
        return None
    rc, out = run(["ip", "link", "add", "glwgprobe", "type", "wireguard"], timeout=5)
    if rc == 0:
        run(["ip", "link", "del", "glwgprobe"], timeout=5)
        return True
    if "not permitted" in out.lower() or "permission" in out.lower():
        return None
    return False


def last_error_line(text: str, patterns: list[str]) -> str | None:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    for ln in reversed(lines):
        if any(re.search(p, ln, re.I) for p in patterns):
            return re.sub(r"^\w{3} \w{3} +\d+ [\d:]+ \d{4} ", "", ln)[:300]
    return lines[-1][:300] if lines else None


def iface_ipv4(iface: str) -> str | None:
    rc, out = run(["ip", "-o", "-4", "addr", "show", "dev", iface], timeout=5)
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+(?:/\d+)?)", out) if rc == 0 else None
    return m.group(1) if m else None


# ── kinds ───────────────────────────────────────────────────────────────────

def _conn_dir(cid: int) -> str:
    return os.path.join(STATE, f"gl{cid}")


def _write(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)


def _apply_dns(dns: list[str]) -> None:
    if not dns:
        return
    try:
        if not os.path.exists(RESOLV + ".glx-orig") and os.path.exists(RESOLV):
            shutil.copyfile(RESOLV, RESOLV + ".glx-orig")
        with open(RESOLV, "w", encoding="utf-8") as fh:
            fh.write("# written by the RADIS VPN sidecar (tunnel DNS); original in resolv.conf.glx-orig\n")
            for d in dns:
                fh.write(f"nameserver {d}\n")
    except OSError as e:
        log(f"could not apply tunnel DNS: {e}")


def _restore_dns() -> None:
    if any(c.get("dns") for c in CONNS.values()):
        return
    try:
        if os.path.exists(RESOLV + ".glx-orig"):
            shutil.copyfile(RESOLV + ".glx-orig", RESOLV)
            os.remove(RESOLV + ".glx-orig")
    except OSError:
        pass


def up_wireguard(c: dict) -> tuple[bool, str | None]:
    conf = os.path.join(c["dir"], f"{c['iface']}.conf")
    env = {}
    if KWG is False:
        env["WG_QUICK_USERSPACE_IMPLEMENTATION"] = os.environ.get("WG_QUICK_USERSPACE_IMPLEMENTATION", "wireguard-go")
    rc, out = run(["wg-quick", "up", conf], timeout=60, env=env)
    if rc != 0:
        return False, last_error_line(out, [r"error|fail|not permitted|unknown|exist|unreachable"]) or f"wg-quick exited {rc}"
    return True, None


def down_wireguard(c: dict) -> None:
    conf = os.path.join(c["dir"], f"{c['iface']}.conf")
    if os.path.exists(conf):
        run(["wg-quick", "down", conf], timeout=30)


def status_wireguard(c: dict) -> dict:
    rc, out = run(["wg", "show", c["iface"], "dump"], timeout=5)
    if rc != 0:
        return {"state": "error", "error": last_error_line(out, [r".*"]) or "interface missing"}
    lines = [ln for ln in out.splitlines() if ln.strip()]
    st = {"state": "connecting", "assigned_ip": iface_ipv4(c["iface"]) or (c.get("address") or None)}
    if len(lines) >= 2:
        f = lines[1].split("\t")
        if len(f) >= 7:
            hs = int(f[4] or 0)
            st.update(endpoint=f[2] if f[2] != "(none)" else c.get("endpoint"), rx_bytes=int(f[5] or 0), tx_bytes=int(f[6] or 0),
                      last_handshake=hs or None, handshake_age_s=(int(time.time()) - hs) if hs else None)
            if hs and st["handshake_age_s"] <= HANDSHAKE_FRESH_S:
                st["state"] = "connected"
            elif hs:
                st["state"] = "error"
                st["error"] = f"no WireGuard handshake for {st['handshake_age_s']}s (last at {time.strftime('%H:%M:%S', time.gmtime(hs))} UTC)"
            elif time.time() - c["since"] > HANDSHAKE_FRESH_S:
                st["state"] = "error"
                st["error"] = "handshake did not complete: the peer does not answer"
    return st


def up_openvpn(c: dict) -> tuple[bool, str | None]:
    d = c["dir"]
    cfg = os.path.join(d, f"{c['iface']}.ovpn")
    log_path, pid_path, status_path = os.path.join(d, "openvpn.log"), os.path.join(d, "openvpn.pid"), os.path.join(d, "openvpn.status")
    cmd = ["openvpn", "--config", cfg, "--cd", d, "--dev", c["iface"], "--dev-type", "tun", "--daemon", f"glx-{c['iface']}",
           "--writepid", pid_path, "--log", log_path, "--status", status_path, "5", "--connect-retry", "5", "30",
           "--connect-retry-max", "unlimited"]
    rc, out = run(cmd, timeout=30)
    if rc != 0:
        return False, last_error_line(out, [r"error|fail|options"]) or f"openvpn exited {rc}"
    # wait briefly for "Initialization Sequence Completed" or a fatal error
    for _ in range(40):
        time.sleep(0.5)
        st = status_openvpn(c)
        if st["state"] == "connected":
            return True, None
        if st["state"] == "error":
            return False, st.get("error")
    return True, None     # still connecting; the manager keeps polling


def _pid_alive(path: str) -> int | None:
    try:
        with open(path, encoding="utf-8") as fh:
            pid = int(fh.read().strip() or 0)
        os.kill(pid, 0)
        return pid
    except (OSError, ValueError):
        return None


def down_openvpn(c: dict) -> None:
    pid = _pid_alive(os.path.join(c["dir"], "openvpn.pid"))
    if pid:
        try:
            os.kill(pid, signal.SIGTERM)
            for _ in range(20):
                time.sleep(0.25)
                if not _pid_alive(os.path.join(c["dir"], "openvpn.pid")):
                    break
            else:
                os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def status_openvpn(c: dict) -> dict:
    d = c["dir"]
    pid = _pid_alive(os.path.join(d, "openvpn.pid"))
    logtxt = ""
    try:
        with open(os.path.join(d, "openvpn.log"), encoding="utf-8", errors="replace") as fh:
            logtxt = fh.read()[-20000:]
    except OSError:
        pass
    st: dict = {"state": "connecting", "endpoint": c.get("endpoint")}
    if not pid:
        st["state"] = "error"
        # the specific cause (AUTH_FAILED, TLS, resolve, refused …) beats the generic "process exiting" line
        st["error"] = (last_error_line(logtxt, [r"AUTH_FAILED|TLS Error|TLS key negotiation failed|RESOLVE|refused|unreachable|No route"])
                       if re.search(r"AUTH_FAILED|TLS Error|TLS key negotiation failed|RESOLVE|refused|unreachable|No route", logtxt) else None) \
            or last_error_line(logtxt, [r"Exiting|fatal|error"]) or "openvpn process exited"
        return st
    if "Initialization Sequence Completed" in logtxt:
        st["state"] = "connected"
        st["assigned_ip"] = iface_ipv4(c["iface"])
        m = re.findall(r"Peer Connection Initiated with \[AF_INET6?\]([\d.:a-f\[\]]+)", logtxt)
        if m:
            st["endpoint"] = m[-1]
    else:
        err = last_error_line(logtxt, [r"AUTH_FAILED|TLS Error|TLS key negotiation failed|RESOLVE|refused|unreachable|No route"])
        if err and re.search(r"AUTH_FAILED|TLS Error|TLS key negotiation failed|RESOLVE|refused|unreachable|No route", err, re.I):
            st["state"] = "error"
            st["error"] = err
    try:
        with open(os.path.join(d, "openvpn.status"), encoding="utf-8") as fh:
            for ln in fh:
                k, _, v = ln.strip().partition(",")
                if k == "TUN/TAP read bytes":
                    st["rx_bytes"] = int(v or 0)
                elif k == "TUN/TAP write bytes":
                    st["tx_bytes"] = int(v or 0)
                elif k == "Updated":
                    st["updated"] = v
    except (OSError, ValueError):
        pass
    return st


def _ipsec_running() -> bool:
    rc, _ = run(["ipsec", "status"], timeout=10)
    return rc == 0


def up_ipsec(c: dict) -> tuple[bool, str | None]:
    d, name = c["dir"], c["iface"]
    os.makedirs(IPSEC_DIR, exist_ok=True)
    for sub in ("certs", "private", "cacerts"):
        os.makedirs(os.path.join(IPSEC_DIR, sub), exist_ok=True)
    links = {f"{name}.conf": os.path.join(IPSEC_DIR, f"{name}.conf"), f"{name}.secrets": os.path.join(IPSEC_DIR, f"{name}.secrets"),
             f"{name}.crt": os.path.join(IPSEC_DIR, "certs", f"{name}.crt"), f"{name}.key": os.path.join(IPSEC_DIR, "private", f"{name}.key"),
             f"{name}-ca.crt": os.path.join(IPSEC_DIR, "cacerts", f"{name}-ca.crt")}
    for fn, dst in links.items():
        src = os.path.join(d, fn)
        if os.path.exists(src):
            shutil.copyfile(src, dst)
            os.chmod(dst, 0o600)
    if not _ipsec_running():
        rc, out = run(["ipsec", "start"], timeout=20)
        if rc != 0:
            return False, last_error_line(out, [r".*"]) or "ipsec start failed"
        time.sleep(1.5)
    for sub in (["ipsec", "reload"], ["ipsec", "rereadsecrets"], ["ipsec", "rereadall"]):
        run(sub, timeout=15)
    rc, out = run(["ipsec", "up", name], timeout=60)
    if rc != 0 or re.search(r"failed|NO_PROPOSAL_CHOSEN|AUTHENTICATION_FAILED|TS_UNACCEPTABLE|timeout|no config", out, re.I):
        # the IKE notify (NO_PROPOSAL_CHOSEN, AUTHENTICATION_FAILED, TS_UNACCEPTABLE …) says more than the final "failed" line
        err = (last_error_line(out, [r"NO_PROPOSAL_CHOSEN|AUTHENTICATION_FAILED|TS_UNACCEPTABLE|INVALID_KE|retransmit|timeout|no config"])
               if re.search(r"NO_PROPOSAL_CHOSEN|AUTHENTICATION_FAILED|TS_UNACCEPTABLE|INVALID_KE|retransmit|timeout|no config", out) else None) \
            or last_error_line(out, [r"failed|error"]) or f"ipsec up exited {rc}"
        if "ESTABLISHED" not in out or "INSTALLED" not in out:
            return False, err
    return True, None


def down_ipsec(c: dict) -> None:
    name = c["iface"]
    run(["ipsec", "down", name], timeout=30)
    for p in (os.path.join(IPSEC_DIR, f"{name}.conf"), os.path.join(IPSEC_DIR, f"{name}.secrets"),
              os.path.join(IPSEC_DIR, "certs", f"{name}.crt"), os.path.join(IPSEC_DIR, "private", f"{name}.key"),
              os.path.join(IPSEC_DIR, "cacerts", f"{name}-ca.crt")):
        try:
            os.remove(p)
        except OSError:
            pass
    run(["ipsec", "reload"], timeout=15)
    run(["ipsec", "rereadsecrets"], timeout=15)


def status_ipsec(c: dict) -> dict:
    name = c["iface"]
    rc, out = run(["ipsec", "statusall", name], timeout=10)
    st: dict = {"state": "connecting", "endpoint": c.get("endpoint")}
    if rc != 0:
        st.update(state="error", error=last_error_line(out, [r".*"]) or "ipsec daemon not running")
        return st
    established = re.search(rf"{name}\[\d+\]: ESTABLISHED (.+?) ago, ([\d.:a-f]+)\[[^\]]*\]\.\.\.([\d.:a-f]+)", out)
    installed = re.search(rf"{name}\{{\d+\}}:\s+INSTALLED", out)
    if established and installed:
        st["state"] = "connected"
        st["endpoint"] = established.group(3)
        st["since_text"] = established.group(1)
        m = re.search(rf"{name}\{{\d+\}}:\s+[A-Z0-9_/]+,\s+(\d+) bytes_i(?: \([^)]*\))?,\s+(\d+) bytes_o", out)
        if m:
            st["rx_bytes"], st["tx_bytes"] = int(m.group(1)), int(m.group(2))
        m = re.search(rf"{name}\{{\d+\}}:\s+([\d.]+/\d+) === ", out)
        if m:
            st["assigned_ip"] = m.group(1)
    elif re.search(rf"{name}\[\d+\]: CONNECTING", out):
        st["state"] = "connecting"
    elif time.time() - c["since"] > 60:
        st["state"] = "error"
        st["error"] = "the IKE SA is not established (ipsec statusall shows no ESTABLISHED/INSTALLED state)"
    return st


KIND = {"wireguard": (up_wireguard, down_wireguard, status_wireguard),
        "openvpn": (up_openvpn, down_openvpn, status_openvpn),
        "ipsec": (up_ipsec, down_ipsec, status_ipsec)}


# ── connect / disconnect / status ───────────────────────────────────────────

def _validate_connect(body: dict) -> dict:
    try:
        cid = int(body.get("id"))
    except (TypeError, ValueError):
        raise ValueError("id must be an integer") from None
    kind = body.get("kind")
    if kind not in KIND:
        raise ValueError("kind must be wireguard, openvpn or ipsec")
    iface = body.get("iface") or f"gl{cid}"
    if not IFACE_RE.match(iface) or iface != f"gl{cid}":
        raise ValueError("iface must be gl<id>")
    files = body.get("files") or {}
    if not isinstance(files, dict) or not files:
        raise ValueError("files are required")
    for fn, text in files.items():
        if not re.match(r"^[A-Za-z0-9._-]{1,64}$", fn) or "/" in fn or fn.startswith("."):
            raise ValueError(f"bad file name {fn!r}")
        if not isinstance(text, str) or len(text) > 512_000:
            raise ValueError(f"file {fn} must be text under 512 kB")
    routes = [str(ipaddress.ip_network(r, strict=False)) for r in (body.get("routes") or [])]
    dns = [str(ipaddress.ip_address(d)) for d in (body.get("dns") or [])]
    return {"id": cid, "kind": kind, "iface": iface, "name": str(body.get("name") or iface)[:120], "files": files,
            "routes": routes, "dns": dns, "endpoint": str(body.get("endpoint") or "")[:255]}


def connect(body: dict) -> dict:
    spec = _validate_connect(body)
    cid = spec["id"]
    with LOCK:
        if cid in CONNS:
            disconnect(cid)
        d = _conn_dir(cid)
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d, mode=0o700, exist_ok=True)
        for fn, text in spec["files"].items():
            _write(os.path.join(d, fn), text)
        address = None
        if spec["kind"] == "wireguard":
            m = re.search(r"^\s*Address\s*=\s*([^\n,]+)", spec["files"].get(f"{spec['iface']}.conf", ""), re.M)
            address = m.group(1).strip() if m else None
        c = {"id": cid, "kind": spec["kind"], "iface": spec["iface"], "name": spec["name"], "endpoint": spec["endpoint"],
             "routes": spec["routes"], "dns": spec["dns"], "since": time.time(), "dir": d, "address": address}
        _write(os.path.join(d, "meta.json"), json.dumps({k: v for k, v in c.items() if k != "files"}))
        up, _down, _st = KIND[c["kind"]]
        log(f"connect #{cid} {c['kind']} {c['iface']} → {c['endpoint'] or '?'} routes={','.join(c['routes']) or '-'}")
        ok, err = up(c)
        if not ok:
            log(f"connect #{cid} failed: {err}")
            try:
                _down(c)
            except Exception:  # noqa: BLE001
                pass
            shutil.rmtree(d, ignore_errors=True)
            return {"ok": False, "error": err, "state": "error"}
        CONNS[cid] = c
        _apply_dns(c["dns"])
        st = status(cid)
        return {"ok": True, "state": st.get("state"), "status": st}


def disconnect(cid: int) -> dict:
    with LOCK:
        c = CONNS.pop(cid, None)
        if c is None:
            # unknown to this daemon run: still clean a leftover directory
            d = _conn_dir(cid)
            if os.path.isdir(d):
                try:
                    with open(os.path.join(d, "meta.json"), encoding="utf-8") as fh:
                        c = json.load(fh)
                        c["dir"] = d
                except (OSError, ValueError):
                    c = None
            if c is None:
                return {"ok": True, "state": "disconnected", "note": "not connected"}
        log(f"disconnect #{cid} {c['kind']} {c['iface']}")
        _up, down, _st = KIND[c["kind"]]
        try:
            down(c)
        except Exception as e:  # noqa: BLE001
            log(f"disconnect #{cid}: {e}")
        shutil.rmtree(c["dir"], ignore_errors=True)
        _restore_dns()
        return {"ok": True, "state": "disconnected"}


def status(cid: int) -> dict:
    c = CONNS.get(cid)
    if not c:
        return {"id": cid, "state": "disconnected"}
    _up, _down, st_fn = KIND[c["kind"]]
    try:
        st = st_fn(c)
    except Exception as e:  # noqa: BLE001
        st = {"state": "error", "error": f"status failed: {e}"}
    st.update(id=cid, kind=c["kind"], iface=c["iface"], name=c["name"], since=c["since"], up_for_s=int(time.time() - c["since"]),
              routes=c["routes"], dns=c["dns"])
    st.setdefault("endpoint", c.get("endpoint"))
    if not st.get("assigned_ip") and c.get("address"):
        st["assigned_ip"] = c["address"]
    return st


def adopt_leftovers() -> None:
    """A daemon restart inside a running container: pick up the tunnels still up."""
    if not os.path.isdir(STATE):
        return
    for entry in os.listdir(STATE):
        meta = os.path.join(STATE, entry, "meta.json")
        if IFACE_RE.match(entry) and os.path.exists(meta):
            try:
                with open(meta, encoding="utf-8") as fh:
                    c = json.load(fh)
                c["dir"] = os.path.join(STATE, entry)
                CONNS[int(c["id"])] = c
                log(f"adopted #{c['id']} {c['kind']} {c['iface']} from a previous run")
            except (OSError, ValueError, KeyError):
                shutil.rmtree(os.path.join(STATE, entry), ignore_errors=True)


# ── test ────────────────────────────────────────────────────────────────────

def test(body: dict) -> dict:
    host = str(body.get("host") or "").strip()
    if not host or len(host) > 253 or not re.match(r"^[A-Za-z0-9.\-:\[\]]+$", host):
        raise ValueError("host must be an IP address or host name")
    port = body.get("port")
    out: dict = {"host": host}
    try:
        ip = socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]
        out["resolved"] = ip
    except socket.gaierror as e:
        out["resolved"] = None
        out["resolve_error"] = str(e)
        ip = host
    rc, r = run(["ip", "route", "get", ip], timeout=5)
    m = re.search(r"\bdev (\S+)", r) if rc == 0 else None
    out["via_interface"] = m.group(1) if m else None
    out["via_tunnel"] = bool(m and IFACE_RE.match(m.group(1))) or bool(m and m.group(1).startswith("tun")) or \
        (rc == 0 and any(ipaddress.ip_address(ip) in ipaddress.ip_network(rt, strict=False) for c in CONNS.values() for rt in c["routes"]))
    rc, p = run(["ping", "-c", "3", "-W", "2", "-n", ip], timeout=15)
    mm = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", p)
    rtt = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)", p)
    out["ping"] = {"ok": rc == 0 and bool(mm) and int(mm.group(2)) > 0, "sent": int(mm.group(1)) if mm else 3,
                   "received": int(mm.group(2)) if mm else 0, "avg_ms": float(rtt.group(2)) if rtt else None,
                   "note": None if rc == 0 else (last_error_line(p, [r".*"]) or f"ping exited {rc}")}
    if port not in (None, ""):
        try:
            port = int(port)
            t0 = time.time()
            s = socket.create_connection((ip, port), timeout=4)
            s.close()
            out["tcp"] = {"ok": True, "port": port, "ms": round((time.time() - t0) * 1000, 1)}
        except (OSError, ValueError) as e:
            out["tcp"] = {"ok": False, "port": port, "error": str(e)}
    if body.get("traceroute", True):
        rc, t = run(["traceroute", "-n", "-w", "1", "-q", "1", "-m", "12", ip], timeout=40)
        hops = []
        for ln in t.splitlines():
            m = re.match(r"^\s*(\d+)\s+(\*|[\d.]+)(?:\s+([\d.]+) ms)?", ln)
            if m:
                hops.append({"hop": int(m.group(1)), "ip": None if m.group(2) == "*" else m.group(2),
                             "ms": float(m.group(3)) if m.group(3) else None})
        out["traceroute"] = {"hops": hops[:12], "reached": any(h["ip"] == ip for h in hops),
                             "note": None if rc in (0,) else (last_error_line(t, [r"not found|error|unreachable"]) if rc == 127 else None)}
    out["ok"] = bool(out["ping"]["ok"] or (out.get("tcp") or {}).get("ok"))
    return out


# ── remote-access server mode (v9.1.x) ──────────────────────────────────────
#
#   POST /server/start   {protocol, port, subnet, server_ip, files{}, full_access, allow_ports[], mqtt_forward{host, ports[]},
#                         peers[{name, cn|public_key, ip}]}      → brings the OpenVPN / WireGuard *server* up on glsrv,
#                         enables ip_forward, installs the firewall/NAT rules (see _fw_apply) in the shared namespace
#   POST /server/stop
#   GET  /server/status  → {running, protocol, listen, since, peers[{cn|public_key, endpoint, assigned_ip, rx, tx, last_handshake,
#                         connected_since}], ip_forward, firewall, error}
#   POST /server/peer    {action: add|remove, name, cn?, ip? (OpenVPN: client-config-dir entry) | public_key?, preshared_key?,
#                         ip? (WireGuard: wg set … peer), crl? (OpenVPN: new CRL text, written before the kill)}
#
# The server's files (certificates, keys, CRL, per-client ccd entries) live in STATE/srv (tmpfs) and
# are removed on stop. Nothing from them is printed.

SRV: dict | None = None
SRV_IFACE = os.environ.get("VPN_SERVER_IFACE", "glsrv")
FW_CHAINS = {"filter": ("GLX_SRV_IN", "GLX_SRV_FWD"), "nat": ("GLX_SRV_PRE", "GLX_SRV_POST")}
IP_FORWARD = os.environ.get("VPN_IP_FORWARD_PATH", "/proc/sys/net/ipv4/ip_forward")


def _srv_dir() -> str:
    return os.path.join(STATE, "srv")


def _ipt(table: str, *args: str) -> tuple[int, str]:
    cmd = ["iptables", "-w", "5"]
    if table != "filter":
        cmd += ["-t", table]
    return run(cmd + list(args), timeout=10)


def _set_ip_forward() -> tuple[bool, str | None]:
    try:
        with open(IP_FORWARD, "w", encoding="utf-8") as fh:
            fh.write("1\n")
        return True, None
    except OSError as e:
        try:
            with open(IP_FORWARD, encoding="utf-8") as fh:
                if fh.read().strip() == "1":
                    return True, None
        except OSError:
            pass
        return False, (f"cannot enable net.ipv4.ip_forward in the API container's namespace ({e.strerror}) — add "
                       "`sysctls: [net.ipv4.ip_forward=1]` to sentinel-api (vpn/docker-compose.vpn-server.yml does; "
                       "`sudo bash vpn/setup-vpn.sh --server`)")


def _resolve4(host: str) -> str | None:
    try:
        return socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]
    except (socket.gaierror, IndexError, OSError):
        return None


def _fw_clear() -> None:
    for table, chains in FW_CHAINS.items():
        for chain in chains:
            parent = {"GLX_SRV_IN": ("INPUT", ["-i", SRV_IFACE]), "GLX_SRV_FWD": ("FORWARD", []), "GLX_SRV_PRE": ("PREROUTING", ["-i", SRV_IFACE]),
                      "GLX_SRV_POST": ("POSTROUTING", [])}[chain]
            for _ in range(5):   # the jump may have been inserted more than once by an earlier crash
                rc, _o = _ipt(table, "-D", parent[0], *parent[1], "-j", chain)
                if rc != 0:
                    break
            _ipt(table, "-F", chain)
            _ipt(table, "-X", chain)


def _fw_apply(s: dict) -> tuple[bool, str | None, dict]:
    """INPUT from the tunnel: established, ICMP, the allowed ports (console 8000, syslog 5514 …) or everything
    with full access — never the control endpoint. FORWARD: established, MQTT to the broker container
    (DNAT from the server's tunnel address), everything with full access, otherwise nothing (no client-to-
    client, no Docker network). NAT: syslog 514 → 5514 redirect, MQTT ports → broker, MASQUERADE out."""
    facts: dict = {"full_access": bool(s.get("full_access")), "allow_ports": s.get("allow_ports") or [], "mqtt_forward": None}
    _fw_clear()
    steps: list[tuple[str, list[str]]] = []
    ifc, subnet, sip = SRV_IFACE, s["subnet"], s["server_ip"]
    steps += [("filter", ["-N", "GLX_SRV_IN"]), ("filter", ["-N", "GLX_SRV_FWD"]), ("nat", ["-N", "GLX_SRV_PRE"]), ("nat", ["-N", "GLX_SRV_POST"])]
    steps += [("filter", ["-A", "GLX_SRV_IN", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"]),
              ("filter", ["-A", "GLX_SRV_IN", "-p", "tcp", "--dport", str(PORT), "-j", "DROP"]),
              ("filter", ["-A", "GLX_SRV_IN", "-p", "icmp", "-j", "ACCEPT"])]
    if s.get("full_access"):
        steps.append(("filter", ["-A", "GLX_SRV_IN", "-j", "ACCEPT"]))
    else:
        for p in s.get("allow_ports") or []:
            for proto in ("tcp", "udp"):
                steps.append(("filter", ["-A", "GLX_SRV_IN", "-p", proto, "--dport", str(int(p)), "-j", "ACCEPT"]))
        steps.append(("filter", ["-A", "GLX_SRV_IN", "-j", "DROP"]))
    steps.append(("filter", ["-A", "GLX_SRV_FWD", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"]))
    mf = s.get("mqtt_forward") or {}
    mqtt_ip = _resolve4(mf.get("host") or "") if mf.get("host") else None
    if mqtt_ip and not ipaddress.ip_address(mqtt_ip).is_loopback:
        facts["mqtt_forward"] = {"host": mf["host"], "ip": mqtt_ip, "ports": list(mf.get("ports") or [])}
        for p in mf.get("ports") or []:
            steps.append(("nat", ["-A", "GLX_SRV_PRE", "-d", sip, "-p", "tcp", "--dport", str(int(p)), "-j", "DNAT", "--to-destination", f"{mqtt_ip}:{int(p)}"]))
            steps.append(("filter", ["-A", "GLX_SRV_FWD", "-i", ifc, "-d", mqtt_ip, "-p", "tcp", "--dport", str(int(p)), "-j", "ACCEPT"]))
    elif mf.get("host"):
        facts["mqtt_forward"] = {"host": mf["host"], "ip": mqtt_ip, "ports": [], "note": "broker is local to the API namespace or does not resolve — no DNAT"}
    for proto in ("udp", "tcp"):   # devices and agents send syslog to 514; the API listens on 5514 (non-root)
        steps.append(("nat", ["-A", "GLX_SRV_PRE", "-d", sip, "-p", proto, "--dport", "514", "-j", "REDIRECT", "--to-ports", "5514"]))
    if s.get("full_access"):
        steps += [("filter", ["-A", "GLX_SRV_FWD", "-i", ifc, "-j", "ACCEPT"]), ("filter", ["-A", "GLX_SRV_FWD", "-o", ifc, "-j", "ACCEPT"])]
    else:
        steps += [("filter", ["-A", "GLX_SRV_FWD", "-i", ifc, "-j", "DROP"]), ("filter", ["-A", "GLX_SRV_FWD", "-o", ifc, "-j", "DROP"])]
    steps.append(("nat", ["-A", "GLX_SRV_POST", "-s", subnet, "!", "-o", ifc, "-j", "MASQUERADE"]))
    steps += [("filter", ["-I", "INPUT", "1", "-i", ifc, "-j", "GLX_SRV_IN"]), ("filter", ["-I", "FORWARD", "1", "-j", "GLX_SRV_FWD"]),
              ("nat", ["-I", "PREROUTING", "1", "-i", ifc, "-j", "GLX_SRV_PRE"]), ("nat", ["-I", "POSTROUTING", "1", "-j", "GLX_SRV_POST"])]
    for table, args in steps:
        rc, out = _ipt(table, *args)
        if rc != 0:
            _fw_clear()
            return False, f"iptables {' '.join(args[:4])}: {last_error_line(out, [r'.*']) or rc} — the sidecar needs NET_ADMIN and the host's iptables/nf_tables modules", facts
    facts["rules"] = len(steps)
    return True, None, facts


def _mgmt(cmd: str, timeout: float = 5) -> str:
    """One command on the OpenVPN management socket (unix, inside the server directory)."""
    path = os.path.join(_srv_dir(), "mgmt.sock")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(path)
        sock.recv(4096)                      # banner
        sock.sendall((cmd + "\n").encode())
        out = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            out += chunk
            if b"SUCCESS" in out or b"ERROR" in out or b"END" in out:
                break
        try:
            sock.sendall(b"quit\n")
        except OSError:
            pass
        return out.decode(errors="replace")
    finally:
        sock.close()


def _ovpn_srv_status(d: str) -> dict:
    """status-version 2 file. openvpn rewrites it in place every 5 s, so a read without the END line is a torn
    read: the previous peer list is kept for that poll instead of reporting everybody gone."""
    st: dict = {"peers": []}
    complete = False
    try:
        with open(os.path.join(d, "status.log"), encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                f = ln.rstrip("\n").split(",")
                if f[0] == "END":
                    complete = True
                if f[0] == "CLIENT_LIST" and len(f) >= 9:
                    try:
                        since_t = int(f[8])
                    except ValueError:
                        since_t = None
                    st["peers"].append({"cn": f[1], "endpoint": f[2], "assigned_ip": f[3], "rx_bytes": int(f[5] or 0), "tx_bytes": int(f[6] or 0),
                                        "connected_since": since_t, "last_handshake": since_t})
                elif f[0] == "TIME" and len(f) >= 3:
                    st["updated"] = f[1]
    except OSError:
        pass
    if not complete and SRV is not None:
        prev = SRV.get("_peers")
        if prev is not None:
            return {"peers": prev, "updated": SRV.get("_updated"), "torn": True}
    if SRV is not None:
        SRV["_peers"], SRV["_updated"] = list(st["peers"]), st.get("updated")
    return st


def _wg_srv_status() -> dict:
    rc, out = run(["wg", "show", SRV_IFACE, "dump"], timeout=5)
    if rc != 0:
        return {"error": last_error_line(out, [r".*"]) or "interface missing", "peers": []}
    peers = []
    lines = [ln for ln in out.splitlines() if ln.strip()]
    listen = None
    if lines:
        f0 = lines[0].split("\t")
        if len(f0) >= 3:
            listen = int(f0[2] or 0) or None
    for ln in lines[1:]:
        f = ln.split("\t")
        if len(f) >= 7:
            hs = int(f[4] or 0)
            peers.append({"public_key": f[0], "endpoint": None if f[2] == "(none)" else f[2], "assigned_ip": (f[3].split(",")[0] or "").split("/")[0] or None,
                          "last_handshake": hs or None, "handshake_age_s": (int(time.time()) - hs) if hs else None,
                          "rx_bytes": int(f[5] or 0), "tx_bytes": int(f[6] or 0)})
    return {"peers": peers, "listen": listen}


def _validate_server(body: dict) -> dict:
    proto = body.get("protocol")
    if proto not in ("openvpn", "wireguard"):
        raise ValueError("protocol must be openvpn or wireguard")
    port = int(body.get("port") or 0)
    if not 1 <= port <= 65535:
        raise ValueError("port must be 1-65535")
    subnet = ipaddress.ip_network(str(body.get("subnet") or ""), strict=True)
    server_ip = ipaddress.ip_address(str(body.get("server_ip") or ""))
    if server_ip not in subnet:
        raise ValueError("server_ip must be inside subnet")
    files = body.get("files") or {}
    if not isinstance(files, dict) or not files:
        raise ValueError("files are required")
    for fn, text in files.items():
        if not re.match(r"^(ccd/)?[A-Za-z0-9._-]{1,64}$", fn) or fn.startswith(".") or "/." in fn:
            raise ValueError(f"bad file name {fn!r}")
        if not isinstance(text, str) or len(text) > 512_000:
            raise ValueError(f"file {fn} must be text under 512 kB")
    allow = [int(p) for p in (body.get("allow_ports") or []) if 1 <= int(p) <= 65535]
    mf = body.get("mqtt_forward") or {}
    peers = [{"name": str(p.get("name") or "")[:120], "cn": p.get("cn"), "public_key": p.get("public_key"), "ip": p.get("ip")} for p in (body.get("peers") or [])]
    return {"protocol": proto, "port": port, "subnet": str(subnet), "server_ip": str(server_ip), "files": files, "full_access": bool(body.get("full_access")),
            "allow_ports": allow, "mqtt_forward": {"host": str(mf.get("host") or ""), "ports": [int(p) for p in (mf.get("ports") or [])]},
            "peers": peers, "iface": SRV_IFACE}


def server_start(body: dict) -> dict:
    global SRV
    spec = _validate_server(body)
    with LOCK:
        if SRV:
            server_stop()
        d = _srv_dir()
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(os.path.join(d, "ccd"), mode=0o700, exist_ok=True)
        for fn, text in spec["files"].items():
            _write(os.path.join(d, fn), text)
        s = {k: v for k, v in spec.items() if k != "files"}
        s.update(dir=d, since=time.time())
        _write(os.path.join(d, "meta.json"), json.dumps(s))
        log(f"server start {s['protocol']} udp/{s['port']} subnet {s['subnet']} full_access={s['full_access']} peers={len(s['peers'])}")
        fwd_ok, fwd_note = _set_ip_forward()
        if s["protocol"] == "wireguard":
            conf = os.path.join(d, f"{SRV_IFACE}.conf")
            if not os.path.exists(conf):
                shutil.rmtree(d, ignore_errors=True)
                return {"ok": False, "error": f"files must include {SRV_IFACE}.conf", "state": "error"}
            env = {}
            if KWG is False:
                env["WG_QUICK_USERSPACE_IMPLEMENTATION"] = os.environ.get("WG_QUICK_USERSPACE_IMPLEMENTATION", "wireguard-go")
            rc, out = run(["wg-quick", "up", conf], timeout=60, env=env)
            if rc != 0:
                err = last_error_line(out, [r"error|fail|not permitted|unknown|exist|address|in use"]) or f"wg-quick exited {rc}"
                log(f"server start failed: {err}")
                run(["wg-quick", "down", conf], timeout=30)
                shutil.rmtree(d, ignore_errors=True)
                return {"ok": False, "error": err, "state": "error"}
        else:
            if not os.path.exists(os.path.join(d, "server.conf")):
                shutil.rmtree(d, ignore_errors=True)
                return {"ok": False, "error": "files must include server.conf", "state": "error"}
            if not os.path.exists(os.path.join(d, "crl.pem")):
                shutil.rmtree(d, ignore_errors=True)
                return {"ok": False, "error": "files must include crl.pem", "state": "error"}
            cmd = ["openvpn", "--config", "server.conf", "--cd", d, "--dev", SRV_IFACE, "--dev-type", "tun", "--daemon", "glx-server",
                   "--writepid", os.path.join(d, "openvpn.pid"), "--log", os.path.join(d, "openvpn.log")]
            rc, out = run(cmd, timeout=30)
            if rc != 0:
                # with --log the reason is in the log file (bind failures, option errors), not on stderr
                logtxt = _read(os.path.join(d, "openvpn.log"))
                err = (last_error_line(logtxt, [r"in use|Options error|Cannot|failed"]) if re.search(r"in use|Options error|Cannot|failed", logtxt, re.I) else None) \
                    or (last_error_line(logtxt, [r"fatal|error"]) if re.search(r"fatal|error", logtxt, re.I) else None) \
                    or last_error_line(out, [r"error|fail|options"]) or f"openvpn exited {rc}"
                log(f"server start failed: {err}")
                shutil.rmtree(d, ignore_errors=True)
                return {"ok": False, "error": err, "state": "error"}
            ok = False
            for _ in range(40):
                time.sleep(0.25)
                logtxt = _read(os.path.join(d, "openvpn.log"))
                if "Initialization Sequence Completed" in logtxt:
                    ok = True
                    break
                if not _pid_alive(os.path.join(d, "openvpn.pid")) or re.search(r"Exiting|fatal|Options error", logtxt):
                    err = (last_error_line(logtxt, [r"in use|Options error|Cannot|failed"]) if re.search(r"in use|Options error|Cannot|failed", logtxt, re.I) else None) \
                        or last_error_line(logtxt, [r"error|fatal|Exiting"]) or "openvpn exited"
                    log(f"server start failed: {err}")
                    shutil.rmtree(d, ignore_errors=True)
                    return {"ok": False, "error": err, "state": "error"}
            if not ok:
                log("server: openvpn did not report Initialization Sequence Completed yet; keeping it")
        fw_ok, fw_err, fw_facts = _fw_apply(s)
        s["firewall"] = fw_facts
        s["ip_forward"] = fwd_ok
        s["ip_forward_note"] = fwd_note
        if not fw_ok:
            log(f"server firewall: {fw_err}")
            s["firewall_error"] = fw_err
        SRV = s
        return {"ok": True, "state": "running", "status": server_status()}


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()[-20000:]
    except OSError:
        return ""


def server_stop() -> dict:
    global SRV
    with LOCK:
        s = SRV
        d = _srv_dir()
        if s is None and os.path.isdir(d):
            try:
                with open(os.path.join(d, "meta.json"), encoding="utf-8") as fh:
                    s = json.load(fh)
                    s["dir"] = d
            except (OSError, ValueError):
                s = None
        if s is None:
            _fw_clear()
            shutil.rmtree(d, ignore_errors=True)
            return {"ok": True, "state": "stopped", "note": "not running"}
        log(f"server stop {s['protocol']}")
        if s["protocol"] == "wireguard":
            conf = os.path.join(d, f"{SRV_IFACE}.conf")
            if os.path.exists(conf):
                run(["wg-quick", "down", conf], timeout=30)
        else:
            pid = _pid_alive(os.path.join(d, "openvpn.pid"))
            if pid:
                try:
                    os.kill(pid, signal.SIGTERM)
                    for _ in range(20):
                        time.sleep(0.25)
                        if not _pid_alive(os.path.join(d, "openvpn.pid")):
                            break
                    else:
                        os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
        _fw_clear()
        shutil.rmtree(d, ignore_errors=True)
        SRV = None
        return {"ok": True, "state": "stopped"}


def server_status() -> dict:
    s = SRV
    if not s:
        return {"running": False, "state": "stopped", "peers": []}
    st: dict = {"running": True, "state": "running", "protocol": s["protocol"], "iface": SRV_IFACE, "listen": f"udp/{s['port']}", "since": s["since"],
                "up_for_s": int(time.time() - s["since"]), "subnet": s["subnet"], "server_ip": s["server_ip"], "ip_forward": s.get("ip_forward"),
                "ip_forward_note": s.get("ip_forward_note"), "firewall": s.get("firewall"), "firewall_error": s.get("firewall_error"),
                "assigned_ip": iface_ipv4(SRV_IFACE)}
    try:
        if s["protocol"] == "wireguard":
            w = _wg_srv_status()
            if w.get("error"):
                st.update(state="error", error=w["error"])
            st["peers"] = w.get("peers") or []
            st["listen_port"] = w.get("listen")
        else:
            pid = _pid_alive(os.path.join(s["dir"], "openvpn.pid"))
            if not pid:
                logtxt = _read(os.path.join(s["dir"], "openvpn.log"))
                st.update(state="error", error=last_error_line(logtxt, [r"Exiting|fatal|error|in use"]) or "openvpn process exited", peers=[])
            else:
                o = _ovpn_srv_status(s["dir"])
                st["peers"] = o["peers"]
                st["updated"] = o.get("updated")
                logtxt = _read(os.path.join(s["dir"], "openvpn.log"))
                if "Initialization Sequence Completed" not in logtxt:
                    st["state"] = "starting"
    except Exception as e:  # noqa: BLE001
        st.update(state="error", error=f"status failed: {e}", peers=[])
    st["peer_count"] = len(st.get("peers") or [])
    st["connected"] = sum(1 for p in st.get("peers") or [] if p.get("connected_since") or (p.get("handshake_age_s") is not None and p["handshake_age_s"] <= HANDSHAKE_FRESH_S))
    return st


def server_peer(body: dict) -> dict:
    s = SRV
    if not s:
        return {"ok": False, "error": "the server is not running"}
    action = body.get("action")
    if action not in ("add", "remove"):
        raise ValueError("action must be add or remove")
    with LOCK:
        d = s["dir"]
        if s["protocol"] == "openvpn":
            cn = str(body.get("cn") or "")
            if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", cn):
                raise ValueError("cn is required (letters, digits, '.', '_', '-')")
            if body.get("crl"):
                _write(os.path.join(d, "crl.pem.new"), str(body["crl"]))
                os.replace(os.path.join(d, "crl.pem.new"), os.path.join(d, "crl.pem"))
            ccd = os.path.join(d, "ccd", cn)
            if action == "add":
                ip = ipaddress.ip_address(str(body.get("ip") or ""))
                mask = ipaddress.ip_network(s["subnet"]).netmask
                _write(ccd, f"ifconfig-push {ip} {mask}\n")
                log(f"server peer add {cn} → {ip}")
                return {"ok": True}
            try:
                os.remove(ccd)
            except OSError:
                pass
            killed = None
            try:
                out = _mgmt(f"kill {cn}")
                killed = "SUCCESS" in out
            except OSError as e:
                killed = f"management socket: {e}"
            log(f"server peer remove {cn} (kill: {killed})")
            return {"ok": True, "killed": killed}
        pk = str(body.get("public_key") or "")
        if not re.match(r"^[A-Za-z0-9+/]{43}=$", pk):
            raise ValueError("public_key must be a WireGuard key")
        if action == "add":
            ip = ipaddress.ip_address(str(body.get("ip") or ""))
            cmd = ["wg", "set", SRV_IFACE, "peer", pk, "allowed-ips", f"{ip}/32"]
            pskf = None
            if body.get("preshared_key"):
                pskf = os.path.join(d, "psk.tmp")
                _write(pskf, str(body["preshared_key"]) + "\n")
                cmd += ["preshared-key", pskf]
            rc, out = run(cmd, timeout=10)
            if pskf:
                try:
                    os.remove(pskf)
                except OSError:
                    pass
            if rc != 0:
                return {"ok": False, "error": last_error_line(out, [r".*"]) or f"wg set exited {rc}"}
            # keep the conf in step for a restart of the daemon inside a running container
            conf = os.path.join(d, f"{SRV_IFACE}.conf")
            with open(conf, "a", encoding="utf-8") as fh:
                fh.write(f"\n# {body.get('name') or ''}\n[Peer]\nPublicKey = {pk}\n" + (f"PresharedKey = {body['preshared_key']}\n" if body.get("preshared_key") else "")
                         + f"AllowedIPs = {ip}/32\n")
            log(f"server peer add {body.get('name') or pk[:8]} → {ip}")
            return {"ok": True}
        rc, out = run(["wg", "set", SRV_IFACE, "peer", pk, "remove"], timeout=10)
        if rc != 0:
            return {"ok": False, "error": last_error_line(out, [r".*"]) or f"wg set exited {rc}"}
        conf = os.path.join(d, f"{SRV_IFACE}.conf")
        txt = _read(conf)
        if txt:
            blocks = re.split(r"\n(?=(?:# [^\n]*\n)?\[Peer\])", txt)
            keep = [b for b in blocks if f"PublicKey = {pk}" not in b]
            _write(conf, "\n".join(keep).rstrip("\n") + "\n")
        log(f"server peer remove {pk[:8]}…")
        return {"ok": True}


def adopt_server() -> None:
    global SRV
    meta = os.path.join(_srv_dir(), "meta.json")
    if os.path.exists(meta):
        try:
            with open(meta, encoding="utf-8") as fh:
                s = json.load(fh)
            s["dir"] = _srv_dir()
            SRV = s
            log(f"adopted the remote-access server ({s.get('protocol')}) from a previous run")
        except (OSError, ValueError):
            shutil.rmtree(_srv_dir(), ignore_errors=True)


# ── HTTP ────────────────────────────────────────────────────────────────────

class Handler(BaseHTTPRequestHandler):
    server_version = "guardlynx-vpn/9.1"

    def log_message(self, fmt, *args):   # quiet; our own log() says what matters
        pass

    def _send(self, code: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _auth(self) -> bool:
        if not TOKEN:
            self._send(503, {"error": "VPN_CONTROL_TOKEN is not set in .env — set the same value for sentinel-api and sentinel-vpn"})
            return False
        if self.headers.get("X-Control-Token", "") != TOKEN:
            self._send(401, {"error": "bad control token"})
            return False
        return True

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n > 2_000_000:
            raise ValueError("body too large")
        raw = self.rfile.read(n) if n else b"{}"
        body = json.loads(raw or b"{}")
        if not isinstance(body, dict):
            raise ValueError("JSON object expected")
        return body

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/health":
            with LOCK:
                ids = sorted(CONNS)
            return self._send(200, {"ok": True, "version": "9.1", "uptime_s": int(time.time() - STARTED), "tools": tools(),
                                    "kernel_wireguard": KWG, "userspace_wireguard": KWG is False, "tun": os.path.exists("/dev/net/tun"),
                                    "token_set": bool(TOKEN), "active": ids, "server": {"running": SRV is not None, "protocol": (SRV or {}).get("protocol"),
                                                                                           "iface": SRV_IFACE, "iptables": bool(shutil.which("iptables"))}})
        if not self._auth():
            return None
        if path == "/status":
            with LOCK:
                return self._send(200, {"connections": {str(cid): status(cid) for cid in sorted(CONNS)}})
        m = re.match(r"^/status/(\d+)$", path)
        if m:
            with LOCK:
                return self._send(200, status(int(m.group(1))))
        if path == "/server/status":
            with LOCK:
                return self._send(200, server_status())
        return self._send(404, {"error": "unknown path"})

    def do_POST(self):
        path = urlparse(self.path).path
        if not self._auth():
            return None
        try:
            body = self._body()
            if path == "/connect":
                return self._send(200, connect(body))
            if path == "/disconnect":
                return self._send(200, disconnect(int(body.get("id"))))
            if path == "/test":
                return self._send(200, test(body))
            if path == "/server/start":
                return self._send(200, server_start(body))
            if path == "/server/stop":
                return self._send(200, server_stop())
            if path == "/server/peer":
                return self._send(200, server_peer(body))
            return self._send(404, {"error": "unknown path"})
        except (ValueError, TypeError) as e:
            return self._send(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001
            log(f"{path}: {type(e).__name__}: {e}")
            return self._send(500, {"error": f"{type(e).__name__}: {e}"})


KWG: bool | None = None


def main() -> int:
    global KWG
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    KWG = kernel_wireguard()
    adopt_leftovers()
    adopt_server()
    t = tools()
    log(f"control endpoint on {BIND}:{PORT}; kernel WireGuard: {KWG if KWG is not None else 'unknown (no NET_ADMIN?)'}; "
        f"tools: {', '.join(k for k, v in t.items() if v) or 'none'}; token {'set' if TOKEN else 'MISSING'}")
    srv = ThreadingHTTPServer((BIND, PORT), Handler)
    srv.daemon_threads = True

    def stop(*_a):
        log("stopping — tunnels stay up until the container exits")
        threading.Thread(target=srv.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
