"""Remote-access VPN server — key material and profile rendering (v9.1.x).

RADIS as the *server* that remote machines connect into (Administration → VPN → Remote
access). Everything here is pure: no database, no network, nothing logged.

OpenVPN   own CA (EC P-256) + server certificate, one client certificate per profile, a CRL for
          revocation, a tls-crypt key; profiles are single-file `.ovpn` with inline <ca>/<cert>/
          <key>/<tls-crypt>. Fixed addresses per client through client-config-dir (ifconfig-push).
WireGuard server key pair, one key pair + preshared key per profile, fixed AllowedIPs /32 per peer;
          profiles are wg-quick `.conf` files (QR-able for the mobile apps).

Rendering functions produce exactly what the sidecar (vpn/control.py, server mode) writes to its
tmpfs, and what the admin downloads once. Secret material is generated here with `cryptography`
and stored Fernet-encrypted by vpn/server.py; the API never returns it except inside that one
download.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import os
import re
from typing import Iterable, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PROTOCOLS = ("openvpn", "wireguard")
PROTOCOL_LABELS = {"openvpn": "OpenVPN", "wireguard": "WireGuard"}
KINDS = ("agent", "user", "site")
DEFAULTS = {"openvpn": {"port": 1194, "subnet": "10.88.0.0/24"}, "wireguard": {"port": 51820, "subnet": "10.89.0.0/24"}}
SERVER_IFACE = "glsrv"
CA_DAYS = 3650
CERT_DAYS = 1825


class PkiError(ValueError):
    """Something the admin must fix; the message says what."""


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


# ── certificates (OpenVPN) ──────────────────────────────────────────────────

def _key_pem(key) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def _cert_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _load_key(pem: str):
    return serialization.load_pem_private_key(pem.encode(), password=None)


def load_cert(pem: str) -> x509.Certificate:
    return x509.load_pem_x509_certificate(pem.encode())


def new_ca(cn: str = "RADIS VPN CA", days: int = CA_DAYS) -> tuple[str, str]:
    """(ca_key_pem, ca_cert_pem): a self-signed EC P-256 CA, serial 1."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "GuardLynx")])
    now = _utcnow()
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return _key_pem(key), _cert_pem(cert)


def issue_cert(ca_key_pem: str, ca_cert_pem: str, cn: str, serial: int, server: bool = False, days: int = CERT_DAYS) -> tuple[str, str]:
    """(key_pem, cert_pem) signed by the CA. server=True → serverAuth EKU (remote-cert-tls server on the
    clients), else clientAuth (remote-cert-tls client on the server)."""
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", cn):
        raise PkiError("certificate name may contain letters, digits, '.', '_' and '-' only (max 64)")
    ca_key, ca_cert = _load_key(ca_key_pem), load_cert(ca_cert_pem)
    key = ec.generate_private_key(ec.SECP256R1())
    now = _utcnow()
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])).issuer_name(ca_cert.subject)
         .public_key(key.public_key()).serial_number(int(serial))
         .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                      key_agreement=True, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False))
    cert = b.sign(ca_key, hashes.SHA256())
    return _key_pem(key), _cert_pem(cert)


def build_crl(ca_key_pem: str, ca_cert_pem: str, revoked: Iterable[tuple[int, Optional[dt.datetime]]], days: int = 3650) -> str:
    """PEM CRL listing `revoked` (serial, revoked_at). OpenVPN re-reads crl-verify on every new connection,
    so a long next-update keeps it valid; vpn/server.py rebuilds it on every revocation."""
    ca_key, ca_cert = _load_key(ca_key_pem), load_cert(ca_cert_pem)
    now = _utcnow()
    b = x509.CertificateRevocationListBuilder().issuer_name(ca_cert.subject).last_update(now - dt.timedelta(minutes=5)).next_update(now + dt.timedelta(days=days))
    for serial, when in revoked:
        when = when or now
        if when.tzinfo is None:
            when = when.replace(tzinfo=dt.timezone.utc)
        b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(int(serial)).revocation_date(when).build())
    return b.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()


def crl_serials(crl_pem: str) -> list[int]:
    crl = x509.load_pem_x509_crl(crl_pem.encode())
    return [r.serial_number for r in crl]


def cert_fingerprint(cert_pem: str) -> str:
    return load_cert(cert_pem).fingerprint(hashes.SHA256()).hex()


def cert_not_after(cert_pem: str) -> dt.datetime:
    c = load_cert(cert_pem)
    try:
        return c.not_valid_after_utc
    except AttributeError:   # cryptography < 42
        return c.not_valid_after.replace(tzinfo=dt.timezone.utc)


def tls_crypt_key() -> str:
    """An OpenVPN static key (2048 bit) in the format `openvpn --genkey tls-crypt` writes."""
    raw = os.urandom(256).hex()
    lines = [raw[i:i + 32] for i in range(0, len(raw), 32)]
    return "#\n# 2048 bit OpenVPN static key (RADIS tls-crypt)\n#\n-----BEGIN OpenVPN Static key V1-----\n" + "\n".join(lines) + "\n-----END OpenVPN Static key V1-----\n"


# ── WireGuard keys ──────────────────────────────────────────────────────────

def wg_keypair() -> tuple[str, str]:
    """(private, public) base64, as `wg genkey | tee priv | wg pubkey` would give."""
    priv = x25519.X25519PrivateKey.generate()
    pb = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(pb).decode(), base64.b64encode(pub).decode()


def wg_psk() -> str:
    return base64.b64encode(os.urandom(32)).decode()


def wg_pubkey(private_b64: str) -> str:
    priv = x25519.X25519PrivateKey.from_private_bytes(base64.b64decode(private_b64))
    return base64.b64encode(priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def key_fingerprint(public_b64: str) -> str:
    try:
        return hashlib.sha256(base64.b64decode(public_b64)).hexdigest()[:16]
    except Exception:  # noqa: BLE001
        return ""


# ── addresses ───────────────────────────────────────────────────────────────

def validate_subnet(v: str) -> ipaddress.IPv4Network:
    try:
        n = ipaddress.ip_network((v or "").strip(), strict=True)
    except ValueError:
        raise PkiError(f"subnet {v!r} is not a network in CIDR form (e.g. 10.88.0.0/24)") from None
    if n.version != 4:
        raise PkiError("the remote-access subnet must be IPv4")
    if n.prefixlen > 29 or n.prefixlen < 16:
        raise PkiError("the subnet prefix must be between /16 and /29 (at least 6 addresses)")
    if not n.is_private:
        raise PkiError("the remote-access subnet must be a private network (10/8, 172.16/12, 192.168/16)")
    return n


def validate_port(v) -> int:
    try:
        p = int(v)
    except (TypeError, ValueError):
        raise PkiError("port must be a number") from None
    if not 1 <= p <= 65535:
        raise PkiError("port must be between 1 and 65535")
    if p in (8000, 8470, 1883, 8883, 5514, 514):
        raise PkiError(f"port {p} is used by RADIS itself")
    return p


def server_address(subnet: ipaddress.IPv4Network) -> str:
    return str(subnet.network_address + 1)


def next_address(subnet: ipaddress.IPv4Network, used: Iterable[str]) -> str:
    """The lowest free host address after the server's (.1)."""
    taken = {str(ipaddress.ip_address(u.split("/")[0])) for u in used if u}
    taken.add(server_address(subnet))
    for h in subnet.hosts():
        if str(h) not in taken:
            return str(h)
    raise PkiError(f"subnet {subnet} has no free address left — enlarge it or revoke unused profiles")


def validate_push_routes(routes: Iterable[str], subnet: ipaddress.IPv4Network) -> list[str]:
    out: list[str] = []
    for r in routes or ():
        r = (r or "").strip()
        if not r:
            continue
        try:
            n = ipaddress.ip_network(r, strict=False)
        except ValueError:
            raise PkiError(f"route {r!r} is not a network in CIDR form") from None
        if n.version != 4:
            raise PkiError("pushed routes must be IPv4")
        if n.prefixlen == 0:
            raise PkiError("a default route (0.0.0.0/0) cannot be pushed — clients would send all their traffic through RADIS")
        if n.overlaps(subnet):
            raise PkiError(f"route {n} overlaps the VPN subnet {subnet}")
        if str(n) not in out:
            out.append(str(n))
    return out


def validate_dns(dns: Iterable[str]) -> list[str]:
    out = []
    for d in dns or ():
        d = (d or "").strip()
        if not d:
            continue
        try:
            ipaddress.ip_address(d)
        except ValueError:
            raise PkiError(f"DNS server {d!r} is not an IP address") from None
        out.append(d)
    return out


def validate_endpoint(v: str) -> str:
    v = (v or "").strip().strip("[]")
    if not v:
        raise PkiError("the public endpoint (the address remote machines connect to) is required")
    if len(v) > 253 or not re.match(r"^[A-Za-z0-9.\-:]+$", v) or ":" in v and not re.match(r"^[0-9a-fA-F:]+$", v):
        raise PkiError("the public endpoint must be an IP address or a host name without a port")
    return v


def slug(name: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", (name or "").strip()).strip("-.")[:48]
    return s or "profile"


# ── rendering ───────────────────────────────────────────────────────────────

def _mask(n: ipaddress.IPv4Network) -> str:
    return str(n.netmask)


def render_server_ovpn(m: dict, cfg: dict) -> str:
    """server.conf for the sidecar. m = material {ca_cert, server_cert, server_key, tls_crypt};
    cfg = {port, subnet, push_routes, dns, iface}. Inline certificates; crl-verify / client-config-dir /
    status / management paths are relative to the sidecar's server directory (--cd)."""
    n = validate_subnet(cfg["subnet"])
    lines = ["# RADIS remote-access server (OpenVPN) — rendered by vpn/pki.py; lives in a tmpfs only",
             "mode server", "tls-server", "topology subnet", f"port {int(cfg['port'])}", "proto udp", "dev-type tun",
             f"server {n.network_address} {_mask(n)}", "client-config-dir ccd", "crl-verify crl.pem",
             "dh none", "ecdh-curve prime256v1", "data-ciphers AES-256-GCM:AES-128-GCM", "auth SHA256", "tls-version-min 1.2",
             "remote-cert-tls client", "keepalive 10 60", "persist-key", "persist-tun", "explicit-exit-notify 1",
             "status status.log 5", "status-version 2", "management mgmt.sock unix", "verb 3"]
    for r in cfg.get("push_routes") or []:
        rn = ipaddress.ip_network(r, strict=False)
        lines.append(f'push "route {rn.network_address} {_mask(rn)}"')
    for d in cfg.get("dns") or []:
        lines.append(f'push "dhcp-option DNS {d}"')
    lines += ["", f"<ca>\n{m['ca_cert'].strip()}\n</ca>", f"<cert>\n{m['server_cert'].strip()}\n</cert>",
              f"<key>\n{m['server_key'].strip()}\n</key>", f"<tls-crypt>\n{m['tls_crypt'].strip()}\n</tls-crypt>"]
    return "\n".join(lines) + "\n"


def render_client_ovpn(m: dict, client: dict, cfg: dict) -> str:
    """The `.ovpn` the admin downloads once: m = {ca_cert, tls_crypt}, client = {cert, key},
    cfg = {endpoint, port}."""
    lines = [f"# RADIS remote access — profile {client.get('name', '')} (keep this file private: it contains your key)",
             "client", "dev tun", "proto udp", f"remote {cfg['endpoint']} {int(cfg['port'])}", "resolv-retry infinite", "nobind",
             "persist-key", "persist-tun", "remote-cert-tls server", "data-ciphers AES-256-GCM:AES-128-GCM", "auth SHA256",
             "tls-version-min 1.2", "verb 3", "",
             f"<ca>\n{m['ca_cert'].strip()}\n</ca>", f"<cert>\n{client['cert'].strip()}\n</cert>", f"<key>\n{client['key'].strip()}\n</key>",
             f"<tls-crypt>\n{m['tls_crypt'].strip()}\n</tls-crypt>"]
    return "\n".join(lines) + "\n"


def render_ccd(ip: str, subnet: str) -> str:
    n = validate_subnet(subnet)
    return f"ifconfig-push {ip} {_mask(n)}\n"


def render_wg_server_conf(m: dict, cfg: dict, peers: Iterable[dict]) -> str:
    """wg-quick file for the server interface. peers = [{public_key, preshared_key, assigned_ip, name}]."""
    n = validate_subnet(cfg["subnet"])
    out = ["# RADIS remote-access server (WireGuard) — rendered by vpn/pki.py; lives in a tmpfs only", "[Interface]",
           f"PrivateKey = {m['wg_private']}", f"Address = {server_address(n)}/{n.prefixlen}", f"ListenPort = {int(cfg['port'])}"]
    for p in peers:
        out += ["", f"# {p.get('name', '')}", "[Peer]", f"PublicKey = {p['public_key']}"]
        if p.get("preshared_key"):
            out.append(f"PresharedKey = {p['preshared_key']}")
        out.append(f"AllowedIPs = {p['assigned_ip']}/32")
    return "\n".join(out) + "\n"


def render_wg_client_conf(m: dict, client: dict, cfg: dict) -> str:
    """The `.conf` (also the QR code) the admin downloads once: m = {wg_public}, client = {private_key,
    preshared_key, assigned_ip}, cfg = {endpoint, port, subnet, push_routes, dns}."""
    n = validate_subnet(cfg["subnet"])
    out = ["[Interface]", f"PrivateKey = {client['private_key']}", f"Address = {client['assigned_ip']}/{n.prefixlen}"]
    if cfg.get("dns"):
        out.append(f"DNS = {', '.join(cfg['dns'])}")
    allowed = [str(n)] + [r for r in (cfg.get("push_routes") or []) if r != str(n)]
    out += ["", "[Peer]", f"PublicKey = {m['wg_public']}"]
    if client.get("preshared_key"):
        out.append(f"PresharedKey = {client['preshared_key']}")
    out += [f"Endpoint = {cfg['endpoint']}:{int(cfg['port'])}", f"AllowedIPs = {', '.join(allowed)}", "PersistentKeepalive = 25"]
    return "\n".join(out) + "\n"


def profile_filename(protocol: str, name: str) -> str:
    return f"guardlynx-{slug(name)}.{'ovpn' if protocol == 'openvpn' else 'conf'}"
