"""VPN configuration parsing and validation (v9.1).

Three kinds, each parsed into one dict of *secret material* (stored Fernet-encrypted, never
returned) and one *summary* (what the console may show):

    wireguard  a wg-quick file (paste / upload) or the fields private_key, address, peer_public_key,
               endpoint, preshared_key, persistent_keepalive, mtu
    openvpn    a .ovpn file with inline <ca>/<cert>/<key>/<tls-auth>/<tls-crypt>, optional user/password
    ipsec      IKEv2 fields: remote gateway, PSK or certificate (client cert + key + CA), local/remote
               IDs, IKE/ESP proposals, traffic selectors

Routes (the LAN networks sent through the tunnel) are validated against the server's own
networks: a route that covers the Docker/Podman bridge, the loopback or everything (0.0.0.0/0)
would cut the API off from its database, broker and console, so it is refused with the reason.

`payload(kind, secret, routes, dns, conn_id)` builds exactly what the sidecar's control endpoint
(vpn/control.py) needs: the files to write and the options to apply. Nothing here logs.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
from typing import Iterable, Optional

KINDS = ("wireguard", "openvpn", "ipsec")
KIND_LABELS = {"wireguard": "WireGuard", "openvpn": "OpenVPN", "ipsec": "IPsec IKEv2"}

# ── errors ──────────────────────────────────────────────────────────────────


class ConfigError(ValueError):
    """A configuration the admin must fix; the message says what and how."""


# ── routes ──────────────────────────────────────────────────────────────────

_NEVER = [ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("169.254.0.0/16"),
          ipaddress.ip_network("224.0.0.0/4"), ipaddress.ip_network("::1/128"), ipaddress.ip_network("fe80::/10")]


def local_networks(extra: Iterable[str] = ()) -> list[ipaddress._BaseNetwork]:
    """The networks this process is attached to (the Docker/Podman bridge, the host LAN when running
    bare) plus `extra` (VPN_LOCAL_CIDRS). A tunnel route must never cover one of them."""
    nets: list = []
    try:
        import psutil
        import socket
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family == socket.AF_INET and a.address and a.netmask and not a.address.startswith("127."):
                    try:
                        nets.append(ipaddress.ip_network(f"{a.address}/{a.netmask}", strict=False))
                    except ValueError:
                        pass
    except Exception:  # noqa: BLE001  psutil missing / restricted: fall back to the routing table
        try:
            with open("/proc/net/route", encoding="utf-8") as fh:
                for line in fh.readlines()[1:]:
                    f = line.split()
                    if len(f) < 8 or f[1] == "00000000":
                        continue
                    dst = ipaddress.ip_address(int(f[1], 16).to_bytes(4, "little"))
                    mask = bin(int(f[7], 16)).count("1")
                    nets.append(ipaddress.ip_network(f"{dst}/{mask}", strict=False))
        except OSError:
            pass
    for e in extra or ():
        e = (e or "").strip()
        if e:
            try:
                nets.append(ipaddress.ip_network(e, strict=False))
            except ValueError:
                pass
    out, seen = [], set()
    for n in nets:
        if str(n) not in seen:
            seen.add(str(n))
            out.append(n)
    return out


def parse_cidr(v: str) -> ipaddress._BaseNetwork:
    v = (v or "").strip()
    if not v:
        raise ConfigError("empty network")
    try:
        if "/" not in v:
            ip = ipaddress.ip_address(v)
            return ipaddress.ip_network(f"{v}/{32 if ip.version == 4 else 128}")
        return ipaddress.ip_network(v, strict=False)
    except ValueError:
        raise ConfigError(f"'{v}' is not a network — use CIDR notation like 10.10.0.0/16 or a single address") from None


def validate_routes(routes: Iterable[str], local: Optional[Iterable] = None, allow_empty: bool = False) -> list[str]:
    """Normalised, de-duplicated routes; raises ConfigError with the exact reason."""
    local_nets = list(local) if local is not None else local_networks()
    out: list[ipaddress._BaseNetwork] = []
    for raw in routes or ():
        raw = str(raw or "").strip()
        if not raw:
            continue
        n = parse_cidr(raw)
        if n.prefixlen == 0:
            raise ConfigError(f"route {n} would send everything through the tunnel — RADIS must keep its own default route "
                              "(console, agents, database, broker); list the LAN networks instead, e.g. 10.10.0.0/16")
        for bad in _NEVER:
            if n.version == bad.version and (n.overlaps(bad)):
                raise ConfigError(f"route {n} overlaps {bad} (loopback / link-local / multicast) — only LAN networks go through the tunnel")
        for ln in local_nets:
            if n.version == ln.version and n.overlaps(ln):
                raise ConfigError(f"route {n} overlaps {ln}, a network this RADIS server is attached to (Docker/Podman bridge or "
                                  "host LAN) — routing it through the tunnel would cut the API off from its database and broker. "
                                  "Narrow the route, or change the Docker network (docker-compose.yml → networks) if the LAN really uses it")
        if not any(n == o for o in out):
            out.append(n)
    if not out and not allow_empty:
        raise ConfigError("at least one route is needed: the LAN network(s) RADIS should reach through the tunnel, e.g. 10.10.0.0/16")
    return [str(n) for n in out]


def routes_overlap(a: Iterable[str], b: Iterable[str]) -> Optional[tuple[str, str]]:
    """The first overlapping pair between two route lists (another connection's routes), or None."""
    for x in a:
        for y in b:
            try:
                nx, ny = ipaddress.ip_network(x, strict=False), ipaddress.ip_network(y, strict=False)
            except ValueError:
                continue
            if nx.version == ny.version and nx.overlaps(ny):
                return str(nx), str(ny)
    return None


def validate_dns(dns: Iterable[str]) -> list[str]:
    out = []
    for raw in dns or ():
        raw = str(raw or "").strip()
        if not raw:
            continue
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            raise ConfigError(f"DNS server '{raw}' is not an IP address") from None
        if str(ip) not in out:
            out.append(str(ip))
    return out


# ── hosts / endpoints ───────────────────────────────────────────────────────

_HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


def _host(v: str, label: str) -> str:
    v = (v or "").strip()
    if not v:
        raise ConfigError(f"{label} is required")
    try:
        ipaddress.ip_address(v.strip("[]"))
        return v.strip("[]")
    except ValueError:
        pass
    if not _HOST_RE.match(v):
        raise ConfigError(f"{label} '{v}' is not a host name or IP address")
    return v


def _port(v, label: str, default: Optional[int] = None) -> int:
    if v in (None, ""):
        if default is None:
            raise ConfigError(f"{label}: port is required")
        return default
    try:
        p = int(v)
    except (TypeError, ValueError):
        raise ConfigError(f"{label}: port must be a number") from None
    if not 1 <= p <= 65535:
        raise ConfigError(f"{label}: port must be 1–65535")
    return p


def split_endpoint(v: str, label: str = "endpoint", default_port: Optional[int] = None) -> tuple[str, int]:
    v = (v or "").strip()
    if not v:
        raise ConfigError(f"{label} is required (host:port)")
    if v.startswith("["):
        h, _, rest = v[1:].partition("]")
        return _host(h, label), _port(rest.lstrip(":") or None, label, default_port)
    if v.count(":") == 1:
        h, _, p = v.rpartition(":")
        return _host(h, label), _port(p, label, default_port)
    if ":" in v:    # bare IPv6 without port
        return _host(v, label), _port(None, label, default_port)
    return _host(v, label), _port(None, label, default_port)


# ── WireGuard ───────────────────────────────────────────────────────────────

def _wg_key(v: str, label: str) -> str:
    v = (v or "").strip()
    try:
        raw = base64.b64decode(v, validate=True)
    except Exception:  # noqa: BLE001
        raw = b""
    if len(raw) != 32 or len(v) != 44:
        raise ConfigError(f"{label} is not a WireGuard key (44 base64 characters = 32 bytes, e.g. from `wg genkey`)")
    return v


def key_fingerprint(public_key: str) -> str:
    """Short, non-secret handle of a public key: sha256 of the raw bytes."""
    try:
        return hashlib.sha256(base64.b64decode(public_key)).hexdigest()[:16]
    except Exception:  # noqa: BLE001
        return ""


def wg_public_key(private_key: str) -> Optional[str]:
    """Derive the interface's public key (shown so the admin can add it on the peer)."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import x25519
        priv = x25519.X25519PrivateKey.from_private_bytes(base64.b64decode(private_key))
        return base64.b64encode(priv.public_key().public_bytes(serialization.Encoding.Raw,
                                                               serialization.PublicFormat.Raw)).decode()
    except Exception:  # noqa: BLE001
        return None


def parse_wg_conf(text: str) -> dict:
    """wg-quick file → {interface: {...}, peers: [{...}]} with the keys lower-cased."""
    section, iface, peers = None, {}, []
    for ln, raw in enumerate((text or "").replace("\r", "").split("\n"), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            name = line.strip("[]").strip().lower()
            if name == "interface":
                section = iface
            elif name == "peer":
                peers.append({})
                section = peers[-1]
            else:
                raise ConfigError(f"line {ln}: unknown section [{name}] — a wg-quick file has [Interface] and [Peer]")
            continue
        if section is None:
            raise ConfigError(f"line {ln}: '{line[:30]}' is outside [Interface] / [Peer] — this does not look like a wg-quick file")
        k, sep, v = line.partition("=")
        if not sep:
            raise ConfigError(f"line {ln}: expected Key = Value")
        k = k.strip().lower()
        v = v.strip()
        if k in section and k in ("allowedips", "address", "dns"):
            section[k] = section[k] + ", " + v
        else:
            section[k] = v
    if not iface and not peers:
        raise ConfigError("this does not look like a wg-quick file: no [Interface] section (expected PrivateKey, Address, [Peer] …)")
    return {"interface": iface, "peers": peers}


_WG_FORBIDDEN = {"preup": "PreUp", "postup": "PostUp", "predown": "PreDown", "postdown": "PostDown"}


def parse_wireguard(config_text: Optional[str] = None, fields: Optional[dict] = None, routes: Optional[list] = None) -> tuple[dict, dict, list]:
    """(secret, summary, routes). Either the file or the fields; routes default to the peer's AllowedIPs."""
    fields = fields or {}
    if config_text and config_text.strip():
        parsed = parse_wg_conf(config_text)
        iface, peers = parsed["interface"], parsed["peers"]
        if not peers:
            raise ConfigError("the wg-quick file has no [Peer] section (PublicKey, Endpoint, AllowedIPs)")
        if len(peers) > 1:
            raise ConfigError("one peer per connection — split a multi-peer file into separate connections")
        for k, label in _WG_FORBIDDEN.items():
            if k in iface:
                raise ConfigError(f"{label} lines are not applied (they would run commands inside the VPN container) — remove them; "
                                  "routes come from AllowedIPs / the Routes field")
        peer = peers[0]
        private_key = iface.get("privatekey", "")
        address = iface.get("address", "")
        peer_public_key = peer.get("publickey", "")
        preshared_key = peer.get("presharedkey", "")
        endpoint = peer.get("endpoint", "")
        keepalive = peer.get("persistentkeepalive", "")
        mtu = iface.get("mtu", "")
        dns = [x.strip() for x in iface.get("dns", "").split(",") if x.strip()]
        allowed = [x.strip() for x in peer.get("allowedips", "").split(",") if x.strip()]
        listen_port = iface.get("listenport", "")
    else:
        private_key = fields.get("private_key", "")
        address = fields.get("address", "")
        peer_public_key = fields.get("peer_public_key", "")
        preshared_key = fields.get("preshared_key", "") or ""
        endpoint = fields.get("endpoint", "")
        keepalive = fields.get("persistent_keepalive", "") or ""
        mtu = fields.get("mtu", "") or ""
        dns = []
        allowed = []
        listen_port = ""
        if not private_key and not address and not peer_public_key:
            raise ConfigError("paste the wg-quick file or fill in private key, address, peer public key and endpoint")
    private_key = _wg_key(private_key, "PrivateKey")
    peer_public_key = _wg_key(peer_public_key, "the peer's PublicKey")
    if preshared_key:
        preshared_key = _wg_key(preshared_key, "PresharedKey")
    addrs = []
    for a in [x.strip() for x in str(address).split(",") if x.strip()]:
        try:
            ipaddress.ip_interface(a)
        except ValueError:
            raise ConfigError(f"Address '{a}' must be the tunnel address with its prefix, e.g. 10.200.0.2/32") from None
        addrs.append(a)
    if not addrs:
        raise ConfigError("Address (the tunnel IP of this server, e.g. 10.200.0.2/32) is required")
    ep_host, ep_port = split_endpoint(endpoint, "Endpoint", 51820)
    ka = None
    if str(keepalive).strip():
        try:
            ka = int(keepalive)
        except ValueError:
            raise ConfigError("PersistentKeepalive must be seconds (25 is usual behind NAT)") from None
        if not 0 <= ka <= 3600:
            raise ConfigError("PersistentKeepalive must be 0–3600 seconds")
    mtu_v = None
    if str(mtu).strip():
        try:
            mtu_v = int(mtu)
        except ValueError:
            raise ConfigError("MTU must be a number") from None
        if not 1280 <= mtu_v <= 9000:
            raise ConfigError("MTU must be 1280–9000")
    if listen_port:
        _port(listen_port, "ListenPort")
    route_in = [r for r in (routes or []) if str(r).strip()] or allowed
    secret = {"private_key": private_key, "address": addrs, "peer_public_key": peer_public_key,
              "preshared_key": preshared_key or None, "endpoint": f"{ep_host}:{ep_port}",
              "persistent_keepalive": ka if ka is not None else 25, "mtu": mtu_v, "dns": validate_dns(dns)}
    summary = {"endpoint": f"{ep_host}:{ep_port}", "address": ", ".join(addrs), "peer_key_id": key_fingerprint(peer_public_key),
               "public_key": wg_public_key(private_key), "preshared": bool(preshared_key),
               "keepalive": secret["persistent_keepalive"], "mtu": mtu_v}
    return secret, summary, route_in


# ── OpenVPN ─────────────────────────────────────────────────────────────────

_OVPN_INLINE = ("ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "dh", "pkcs12", "extra-certs", "crl-verify")
_OVPN_FORBIDDEN = {"up", "down", "route-up", "route-pre-down", "ipchange", "client-connect", "client-disconnect",
                   "learn-address", "auth-user-pass-verify", "tls-verify", "plugin", "script-security"}
# process options RADIS sets itself: dropped from the profile (every export carries `dev tun`)
_OVPN_STRIP = {"dev", "dev-node", "dev-type", "daemon", "writepid", "log", "log-append", "status", "management", "route-nopull",
               "nobind", "verb", "auth-nocache", "persist-key", "persist-tun", "redirect-gateway", "pull-filter"}
_OVPN_FILE_DIRECTIVES = ("ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "pkcs12", "dh", "extra-certs", "crl-verify",
                         "askpass", "secret")


def parse_ovpn(text: str) -> dict:
    """.ovpn → {directives: [(name, args)], inline: {tag: pem}} — inline blocks kept whole."""
    lines = (text or "").replace("\r", "").split("\n")
    directives, inline, i = [], {}, 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        m = re.match(r"^<([a-z0-9-]+)>$", line)
        if m:
            tag, body = m.group(1), []
            while i < len(lines) and lines[i].strip() != f"</{tag}>":
                body.append(lines[i])
                i += 1
            if i >= len(lines):
                raise ConfigError(f"<{tag}> block is not closed (missing </{tag}>)")
            i += 1
            inline[tag] = "\n".join(body).strip() + "\n"
            continue
        parts = line.split(None, 1)
        directives.append((parts[0].lower(), parts[1].strip() if len(parts) > 1 else ""))
    if not directives and not inline:
        raise ConfigError("this does not look like an OpenVPN profile (no directives such as client / remote)")
    return {"directives": directives, "inline": inline}


def _strip_ovpn(text: str) -> str:
    """The profile without the process options RADIS sets itself (inline blocks kept whole)."""
    out, lines, i = [], (text or "").replace("\r", "").split("\n"), 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^\s*<([a-z0-9-]+)>\s*$", line)
        if m:
            tag = m.group(1)
            while i < len(lines) and lines[i].strip() != f"</{tag}>":
                out.append(lines[i])
                i += 1
            if i < len(lines):
                out.append(lines[i])
            i += 1
            continue
        i += 1
        word = line.strip().split(None, 1)[0].lower() if line.strip() and not line.strip().startswith(("#", ";")) else ""
        if word in _OVPN_STRIP:
            continue
        out.append(line)
    return "\n".join(out).strip("\n") + "\n"


def parse_openvpn(config_text: str, username: Optional[str] = None, password: Optional[str] = None,
                  routes: Optional[list] = None) -> tuple[dict, dict, list]:
    parsed = parse_ovpn(config_text)
    d, inline = parsed["directives"], parsed["inline"]
    names = [n for n, _ in d]
    remotes = [a for n, a in d if n == "remote"]
    if not remotes:
        raise ConfigError("the profile has no `remote <host> [port]` line — the VPN server address is required")
    proto = next((a.split()[0].lower() for n, a in d if n == "proto" and a), "udp")
    if proto.startswith("tcp"):
        proto = "tcp"
    eps = []
    for r in remotes:
        p = r.split()
        h = _host(p[0], "remote")
        eps.append(f"{h}:{_port(p[1] if len(p) > 1 else None, 'remote', 1194)}")
    if "client" not in names and "tls-client" not in names and "pull" not in names:
        raise ConfigError("the profile must be a client profile (`client` or `tls-client` line)")
    bad = sorted(set(names) & _OVPN_FORBIDDEN)
    if bad:
        raise ConfigError(f"remove the {', '.join(bad)} line(s): they run commands or set process options inside the VPN container; "
                          "RADIS sets dev/log/status itself")
    for n, a in d:
        if n in _OVPN_FILE_DIRECTIVES and a and not a.startswith("[inline]"):
            raise ConfigError(f"`{n} {a}` points to a file — paste the file's content inline as <{n}> … </{n}> instead "
                              "(the usual export of pfSense / OPNsense / Access Server already does this)")
    has_cert = "cert" in inline or "pkcs12" in inline
    has_key = "key" in inline or "pkcs12" in inline
    needs_user = "auth-user-pass" in names
    if "ca" not in inline and "pkcs12" not in inline and "peer-fingerprint" not in names:
        raise ConfigError("the profile has no <ca> block — the CA certificate is needed to verify the server")
    if has_cert != has_key:
        raise ConfigError("the profile has <cert> without <key> (or the other way round) — both or neither (user/password only)")
    if not has_cert and not needs_user:
        raise ConfigError("the profile has neither a client certificate (<cert>/<key>) nor `auth-user-pass` — one of them is required")
    username = (username or "").strip()
    password = password or ""
    if needs_user and not (username and password):
        raise ConfigError("the profile uses `auth-user-pass` — enter the VPN user name and password")
    if username and ("\n" in username or "\n" in password):
        raise ConfigError("user name / password must be one line each")
    file_routes = []
    for n, a in d:
        if n == "route":
            p = a.split()
            if p:
                try:
                    net = ipaddress.ip_network(f"{p[0]}/{p[1] if len(p) > 1 else '255.255.255.255'}", strict=False)
                    file_routes.append(str(net))
                except ValueError:
                    raise ConfigError(f"`route {a}`: not a valid network/mask") from None
    route_in = [r for r in (routes or []) if str(r).strip()] or file_routes
    cipher = next((a for n, a in d if n in ("data-ciphers", "cipher")), None)
    ca_id = hashlib.sha256(inline.get("ca", inline.get("pkcs12", "")).encode()).hexdigest()[:16] if inline else ""
    secret = {"profile": _strip_ovpn(config_text), "username": username or None, "password": password or None,
              "endpoints": eps, "proto": proto}
    summary = {"endpoint": eps[0], "endpoints": eps, "proto": proto, "auth": "certificate + user/password" if has_cert and needs_user
               else "certificate" if has_cert else "user/password", "username": username or None, "ca_id": ca_id,
               "cipher": cipher, "tls_key": "tls-crypt" if "tls-crypt" in inline else "tls-auth" if "tls-auth" in inline else None,
               "pushed_routes_ignored": True}
    return secret, summary, route_in


# ── IPsec IKEv2 (strongSwan) ─────────────────────────────────────────────────

_PROPOSAL_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*(,[a-z0-9]+(-[a-z0-9]+)*)*!?$")
_ID_RE = re.compile(r"^[A-Za-z0-9@._:%=/, \-\[\]]{1,200}$")
_PEM_RE = re.compile(r"-----BEGIN [A-Z ]+-----")


def _pem(v: Optional[str], label: str, required: bool) -> Optional[str]:
    v = (v or "").replace("\r", "").strip()
    if not v:
        if required:
            raise ConfigError(f"{label} (PEM) is required")
        return None
    if not _PEM_RE.search(v) or "-----END" not in v:
        raise ConfigError(f"{label} must be PEM text (-----BEGIN … -----END …)")
    return v + "\n"


def parse_ipsec(fields: dict, routes: Optional[list] = None) -> tuple[dict, dict, list]:
    f = fields or {}
    gw = _host(f.get("remote_gateway"), "Remote gateway")
    auth = (f.get("auth") or "psk").strip().lower()
    if auth not in ("psk", "cert"):
        raise ConfigError("auth must be psk or cert")
    local_id = (f.get("local_id") or "").strip()
    remote_id = (f.get("remote_id") or "").strip() or gw
    for v, label in ((local_id, "Local ID"), (remote_id, "Remote ID")):
        if v and not _ID_RE.match(v):
            raise ConfigError(f"{label} contains characters strongSwan does not accept")
    psk = cert = key = ca = None
    if auth == "psk":
        psk = (f.get("psk") or "").strip()
        if len(psk) < 8:
            raise ConfigError("the pre-shared key must be at least 8 characters (the one configured on the gateway for this peer)")
        if "\n" in psk or '"' in psk:
            raise ConfigError("the pre-shared key must be one line without double quotes")
        if not local_id:
            raise ConfigError("Local ID is required with a pre-shared key (what the gateway expects, e.g. guardlynx@bank.example or an FQDN/IP)")
    else:
        cert = _pem(f.get("client_cert"), "Client certificate", True)
        key = _pem(f.get("client_key"), "Client private key", True)
        ca = _pem(f.get("ca_cert"), "CA certificate", True)
        if "CERTIFICATE" not in cert or "PRIVATE KEY" not in key or "CERTIFICATE" not in ca:
            raise ConfigError("client certificate / CA must be CERTIFICATE PEM blocks and the key a PRIVATE KEY block")
    ike = (f.get("ike_proposal") or "aes256-sha256-modp2048,aes128-sha256-modp2048").strip().lower()
    esp = (f.get("esp_proposal") or "aes256-sha256,aes128-sha256").strip().lower()
    for v, label in ((ike, "IKE proposal"), (esp, "ESP proposal")):
        if not _PROPOSAL_RE.match(v):
            raise ConfigError(f"{label} must look like aes256-sha256-modp2048 (comma-separated list, strongSwan syntax)")
    local_ts = (f.get("local_ts") or "").strip()
    if local_ts:
        for x in local_ts.split(","):
            parse_cidr(x)
    virtual_ip = bool(f.get("virtual_ip", True))
    if not virtual_ip and not local_ts:
        raise ConfigError("without a virtual IP (leftsourceip=%config) a local traffic selector is required")
    route_in = [r for r in (routes or []) if str(r).strip()]
    if not route_in:
        raise ConfigError("routes = the remote traffic selectors (LAN networks behind the gateway), e.g. 10.10.0.0/16 — at least one is needed")
    dpd = f.get("dpd_delay", 30)
    try:
        dpd = int(dpd)
    except (TypeError, ValueError):
        raise ConfigError("DPD delay must be seconds") from None
    secret = {"remote_gateway": gw, "auth": auth, "psk": psk, "local_id": local_id or None, "remote_id": remote_id,
              "client_cert": cert, "client_key": key, "ca_cert": ca, "ike": ike, "esp": esp,
              "local_ts": local_ts or None, "virtual_ip": virtual_ip, "dpd_delay": dpd,
              "ike_version": 2, "mobike": bool(f.get("mobike", False))}
    summary = {"endpoint": f"{gw}:500/4500", "auth": "pre-shared key" if auth == "psk" else "certificate", "local_id": local_id or None,
               "remote_id": remote_id, "ike": ike, "esp": esp, "local_ts": local_ts or ("virtual IP" if virtual_ip else None),
               "ca_id": hashlib.sha256(ca.encode()).hexdigest()[:16] if ca else None}
    return secret, summary, route_in


# ── one entry point ─────────────────────────────────────────────────────────

def parse(kind: str, *, config_text: Optional[str] = None, fields: Optional[dict] = None, username: Optional[str] = None,
          password: Optional[str] = None, routes: Optional[list] = None) -> tuple[dict, dict, list]:
    """(secret, summary, routes_before_validation) for any kind; ConfigError with the fix."""
    if kind not in KINDS:
        raise ConfigError("kind must be wireguard, openvpn or ipsec")
    if kind == "wireguard":
        return parse_wireguard(config_text, fields, routes)
    if kind == "openvpn":
        if not (config_text or "").strip():
            raise ConfigError("paste the .ovpn profile (or choose the file)")
        return parse_openvpn(config_text, username, password, routes)
    return parse_ipsec(fields or {}, routes)


# ── sidecar payloads (vpn/control.py) ───────────────────────────────────────

def _ifname(conn_id: int) -> str:
    return f"gl{int(conn_id)}"


def render_wg_conf(secret: dict, routes: list[str], dns: list[str]) -> str:
    lines = ["[Interface]", f"PrivateKey = {secret['private_key']}", f"Address = {', '.join(secret['address'])}"]
    if secret.get("mtu"):
        lines.append(f"MTU = {secret['mtu']}")
    # no DNS= line: wg-quick would need resolvconf; the sidecar applies `dns` to its own resolver itself
    lines += ["", "[Peer]", f"PublicKey = {secret['peer_public_key']}"]
    if secret.get("preshared_key"):
        lines.append(f"PresharedKey = {secret['preshared_key']}")
    lines.append(f"Endpoint = {secret['endpoint']}")
    lines.append(f"AllowedIPs = {', '.join(routes)}")
    if secret.get("persistent_keepalive"):
        lines.append(f"PersistentKeepalive = {secret['persistent_keepalive']}")
    return "\n".join(lines) + "\n"


def render_ovpn(secret: dict, routes: list[str]) -> str:
    """The admin's profile plus the lines RADIS needs; pushed routes/DNS are ignored (route-nopull)."""
    # `auth-user-pass` (bare or with a file) is replaced by ours below
    profile = "\n".join(ln for ln in secret["profile"].split("\n") if not ln.strip().lower().startswith("auth-user-pass"))
    out = [profile.rstrip("\n"), "", "# --- added by RADIS (vpn/parsers.py) ---", "route-nopull",
           "pull-filter ignore \"redirect-gateway\"", "auth-nocache", "nobind", "persist-key", "persist-tun",
           "script-security 1", "verb 3"]
    for r in routes:
        n = ipaddress.ip_network(r, strict=False)
        if n.version == 4:
            out.append(f"route {n.network_address} {n.netmask}")
        else:
            out.append(f"route-ipv6 {n}")
    if secret.get("username"):
        out.append("auth-user-pass auth.txt")
    return "\n".join(out) + "\n"


def render_ipsec(secret: dict, conn_id: int, routes: list[str]) -> tuple[str, str]:
    """(ipsec.conf fragment, ipsec.secrets fragment) for conn gl<id>."""
    name = _ifname(conn_id)
    left_id = secret.get("local_id") or "%any"
    conf = [f"conn {name}", "  keyexchange=ikev2", "  auto=add", "  type=tunnel", "  left=%any", f"  leftid={left_id}",
            f"  right={secret['remote_gateway']}", f"  rightid={secret['remote_id']}", f"  ike={secret['ike']}", f"  esp={secret['esp']}",
            f"  rightsubnet={','.join(routes)}", f"  dpddelay={secret.get('dpd_delay', 30)}s", "  dpdaction=restart", "  closeaction=restart",
            "  keyingtries=%forever", f"  mobike={'yes' if secret.get('mobike') else 'no'}"]
    if secret.get("virtual_ip"):
        conf.append("  leftsourceip=%config")
    if secret.get("local_ts"):
        conf.append(f"  leftsubnet={secret['local_ts']}")
    if secret["auth"] == "psk":
        conf += ["  leftauth=psk", "  rightauth=psk"]
        secrets = f"{left_id} {secret['remote_id']} : PSK \"{secret['psk']}\"\n"
    else:
        conf += ["  leftauth=pubkey", "  rightauth=pubkey", f"  leftcert={name}.crt"]
        secrets = f": RSA {name}.key\n"
    return "\n".join(conf) + "\n", secrets


def payload(kind: str, secret: dict, routes: list[str], dns: list[str], conn_id: int, name: str) -> dict:
    """What POST /connect on the sidecar needs. Files are written 0600 into a tmpfs and deleted on disconnect."""
    p = {"id": int(conn_id), "name": name, "kind": kind, "iface": _ifname(conn_id), "routes": list(routes), "dns": list(dns), "files": {}}
    if kind == "wireguard":
        p["files"][f"{p['iface']}.conf"] = render_wg_conf(secret, routes, dns or secret.get("dns") or [])
        p["endpoint"] = secret["endpoint"]
    elif kind == "openvpn":
        p["files"][f"{p['iface']}.ovpn"] = render_ovpn(secret, routes)
        if secret.get("username"):
            p["files"]["auth.txt"] = f"{secret['username']}\n{secret['password']}\n"
        p["endpoint"] = secret["endpoints"][0]
        p["proto"] = secret.get("proto", "udp")
    else:
        conf, secrets = render_ipsec(secret, conn_id, routes)
        p["files"][f"{p['iface']}.conf"] = conf
        p["files"][f"{p['iface']}.secrets"] = secrets
        if secret["auth"] == "cert":
            p["files"][f"{p['iface']}.crt"] = secret["client_cert"]
            p["files"][f"{p['iface']}.key"] = secret["client_key"]
            p["files"][f"{p['iface']}-ca.crt"] = secret["ca_cert"]
        p["endpoint"] = secret["remote_gateway"]
    return p


# ── errors from the tools → what to do ───────────────────────────────────────

FIXES = [
    (re.compile(r"AUTH_FAILED|auth(entication)? fail", re.I), "the VPN server rejected the user name / password (or the certificate): "
                                                               "check the credentials on the server and Edit the connection"),
    (re.compile(r"TLS Error|TLS handshake failed|certificate verify failed|VERIFY ERROR", re.I),
     "TLS verification failed — the <ca> in the profile is not the CA that signed the server certificate, or the client certificate is "
     "not accepted; export a fresh profile from the VPN server"),
    (re.compile(r"RESOLVE|Cannot resolve host|Name or service not known|Temporary failure in name resolution", re.I),
     "the VPN server's host name does not resolve from the RADIS server — use its IP address or fix DNS on the server"),
    (re.compile(r"Connection refused|ECONNREFUSED", re.I), "nothing listens on the endpoint port — check the port and protocol (udp/tcp) and "
                                                           "the gateway's firewall"),
    (re.compile(r"No route to host|Network is unreachable", re.I), "the endpoint is not reachable from the RADIS server — check the "
                                                                   "OCI security list / NSG egress rule and the address"),
    (re.compile(r"handshake did not complete|Handshake for peer|no handshake", re.I),
     "no WireGuard handshake: the peer does not answer — check that this server's public key is configured on the peer with its "
     "AllowedIPs, that the endpoint/port is reachable (UDP) and that the keys match"),
    (re.compile(r"NO_PROPOSAL_CHOSEN|no acceptable proposal|no matching proposal", re.I),
     "the gateway rejects the IKE/ESP proposals — set the ones it uses (its IKEv2 phase 1 / phase 2 algorithms)"),
    (re.compile(r"AUTHENTICATION_FAILED|authentication of .* failed|PSK|pre-shared", re.I),
     "IKE authentication failed — the pre-shared key or the local/remote IDs do not match what the gateway expects"),
    (re.compile(r"TS_UNACCEPTABLE|traffic selectors? .*unacceptable|no matching CHILD_SA", re.I),
     "the gateway refuses the traffic selectors — the Routes must equal the networks configured for this peer on the gateway"),
    (re.compile(r"retransmit|timed out|timeout|Timed out|no response", re.I),
     "no answer from the gateway — UDP 500/4500 (IPsec), the WireGuard port or the OpenVPN port must be open from the RADIS server"),
    (re.compile(r"Permission denied|Operation not permitted|RTNETLINK", re.I),
     "the VPN container lacks NET_ADMIN or /dev/net/tun — start it from docker-compose.yml (profile vpn) or run vpn/setup-vpn.sh"),
    (re.compile(r"Unknown device type|Protocol not supported|wireguard-go", re.I),
     "the kernel has no WireGuard module and the userspace fallback failed — run vpn/setup-vpn.sh on the server"),
    (re.compile(r"RTNETLINK answers: File exists|already exists", re.I),
     "an interface or route of this connection already exists — Disconnect, then Connect again"),
    (re.compile(r"sidecar unreachable|control endpoint", re.I),
     "the sentinel-vpn container is not running — `docker compose --profile vpn up -d` on the server (vpn/setup-vpn.sh)"),
]


def fix_for(error: Optional[str]) -> Optional[str]:
    if not error:
        return None
    for rx, fix in FIXES:
        if rx.search(error):
            return fix
    return "see the event log; the sidecar's output is in `docker compose logs sentinel-vpn`"
