"""
agent_install/addresses.py — which server address should the agents use? (v9.3)

The Installation page shows a dropdown of candidate addresses instead of a free text box. Every
candidate comes from something real on this server:

    public_base_url   host of PUBLIC_BASE_URL (.env)
    mqtt_public_host  MQTT_PUBLIC_HOST (.env) — what enrollment hands to agents by default
    browser           the Host the admin's browser used to open the console
    interface         this machine's own non-loopback interface addresses. Inside docker these are
                      container addresses (172.x) that agents can NOT reach: they are flagged so
    certificate       DNS / IP names on the MQTT TLS certificate (SAN, else CN)
    saved             addresses an admin saved (install_addresses table)

and is checked: does it match the MQTT TLS certificate (agents with MQTT_TLS=true verify the broker
name), does it resolve from the server (DNS), is it a private / loopback / container address.

Pure helpers (split_host, classify, parse_cert_names, cert_matches, rank) are unit-tested; the I/O
(interface enumeration, broker TLS handshake, DNS) is isolated in small functions the tests replace.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import socket
import ssl
from typing import Any, Dict, Iterable, List, Optional, Tuple

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$", re.I)

SOURCE_LABELS = {
    "saved": "Saved address",
    "public_base_url": "PUBLIC_BASE_URL (.env)",
    "mqtt_public_host": "MQTT_PUBLIC_HOST (.env)",
    "browser": "Address your browser used",
    "certificate": "Name on the MQTT TLS certificate",
    "interface": "Server network interface",
}
# lower = shown first and preferred as the recommendation
_SOURCE_RANK = {"saved": 0, "public_base_url": 1, "mqtt_public_host": 2, "certificate": 3, "browser": 4, "interface": 5}


# ── parsing / classification (pure) ───────────────────────────────────────────
def split_host(value: Optional[str]) -> Optional[str]:
    """'https://Siem.Example.com:8443/x' → 'siem.example.com'; '[::1]:8000' → '::1'; '10.0.0.5' → '10.0.0.5'.
    Returns None for anything that is not a usable host name or IP address."""
    v = str(value or "").strip()
    if not v:
        return None
    v = re.sub(r"^[a-z][a-z0-9+.-]*://", "", v, flags=re.I)      # scheme
    v = v.split("/", 1)[0].split("?", 1)[0]
    v = v.rsplit("@", 1)[-1]                                       # user@host
    if v.startswith("["):                                          # [v6]:port
        v = v[1:].split("]", 1)[0]
    elif v.count(":") == 1:                                        # host:port (v4 / name)
        v = v.split(":", 1)[0]
    v = v.strip().rstrip(".").lower()
    if not v:
        return None
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        pass
    if len(v) > 253:
        return None
    # single-label names ("siem") only work inside one LAN's search domain, but they are valid names
    return v if all(_LABEL_RE.match(p) for p in v.split(".")) else None


def kind_of(host: str) -> str:
    """'ip' for an IPv4/IPv6 literal, else 'domain'."""
    try:
        ipaddress.ip_address(host)
        return "ip"
    except ValueError:
        return "domain"


def classify(host: str) -> Dict[str, bool]:
    """Flags for an address: loopback, private (RFC 1918 / ULA / CGNAT / link-local) — names are never flagged."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return {"loopback": host == "localhost", "private": False}
    # explicit ranges (ipaddress.is_private also counts the documentation ranges, which are examples, not LANs)
    private = any(ip in n for n in _PRIVATE_NETS if n.version == ip.version)
    return {"loopback": ip.is_loopback, "private": private and not ip.is_loopback}


_PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                                   "169.254.0.0/16", "fc00::/7", "fe80::/10")]


def parse_cert_names(data: bytes) -> Dict[str, Any]:
    """PEM or DER certificate → {dns: [...], ips: [...], cn, not_after, subject}. Raises ValueError when unreadable."""
    from cryptography import x509
    from cryptography.x509.oid import ExtensionOID, NameOID
    try:
        cert = x509.load_pem_x509_certificate(data) if b"-----BEGIN" in data else x509.load_der_x509_certificate(data)
    except Exception as e:  # noqa: BLE001
        raise ValueError(f"not a readable X.509 certificate: {e}") from None
    dns: List[str] = []
    ips: List[str] = []
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        dns = [d.lower().rstrip(".") for d in san.get_values_for_type(x509.DNSName)]
        ips = [str(i) for i in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass
    cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    cn = str(cns[0].value).lower() if cns else None
    try:
        not_after = cert.not_valid_after_utc.isoformat()
    except AttributeError:                       # cryptography < 42
        not_after = cert.not_valid_after.isoformat()
    return {"dns": dns, "ips": ips, "cn": cn, "not_after": not_after, "subject": cert.subject.rfc4514_string()}


def cert_names_list(names: Optional[Dict[str, Any]]) -> List[str]:
    """Every host name / IP the certificate is valid for (SAN; the CN only when there is no SAN, like TLS clients)."""
    if not names:
        return []
    out = list(names.get("dns") or []) + list(names.get("ips") or [])
    if not out and names.get("cn"):
        out = [names["cn"]]
    return out


def cert_matches(host: str, names: Optional[Dict[str, Any]]) -> Optional[bool]:
    """Would a TLS client that verifies the host name accept the broker certificate for `host`?
    None when no certificate is known. Wildcards cover exactly one left-most label (RFC 6125)."""
    if not names:
        return None
    if kind_of(host) == "ip":
        ips = list(names.get("ips") or [])
        if not ips and not names.get("dns") and names.get("cn"):
            ips = [names["cn"]]                  # CN-only certificate carrying an IP
        return host in {str(ipaddress.ip_address(i)) for i in ips if _is_ip(i)}
    h = host.lower()
    for n in cert_names_list(names):
        n = n.lower()
        if _is_ip(n):
            continue
        if n == h:
            return True
        if n.startswith("*.") and "." in h and h.split(".", 1)[1] == n[2:]:
            return True
    return False


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


# ── server facts (I/O) ────────────────────────────────────────────────────────
def in_docker() -> bool:
    """True inside the RADIS container (Dockerfile sets SENTINEL_IN_DOCKER=1; docker creates /.dockerenv)."""
    return os.environ.get("SENTINEL_IN_DOCKER") == "1" or os.path.exists("/.dockerenv")


def interface_ips() -> List[Tuple[str, str]]:
    """[(ip, interface)] for this machine's non-loopback IPv4/IPv6 addresses (psutil when installed, else the
    Linux SIOCGIFADDR ioctl, else the host name's addresses)."""
    out: List[Tuple[str, str]] = []
    try:
        import psutil  # optional on the server
        for name, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family in (socket.AF_INET, socket.AF_INET6):
                    ip = a.address.split("%", 1)[0]
                    out.append((ip, name))
    except Exception:  # noqa: BLE001
        try:
            import fcntl
            import struct
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                for _, name in socket.if_nameindex():
                    try:
                        raw = fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", name[:15].encode()))
                        out.append((socket.inet_ntoa(raw[20:24]), name))
                    except OSError:
                        continue
            finally:
                s.close()
        except Exception:  # noqa: BLE001
            try:
                for info in socket.getaddrinfo(socket.gethostname(), None):
                    out.append((info[4][0], "hostname"))
            except OSError:
                pass
    seen = set()
    res = []
    for ip, name in out:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.is_loopback or a.is_link_local or a.is_unspecified or ip in seen:
            continue
        seen.add(ip)
        res.append((str(a), name))
    return res


async def fetch_broker_cert(host: str, port: int, timeout: float = 3.0) -> Tuple[Optional[bytes], Optional[str]]:
    """TLS handshake with the broker's TLS listener (no verification — we only read its certificate).
    Returns (DER bytes, None) or (None, reason)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx), timeout)
    except asyncio.TimeoutError:
        return None, f"no answer from {host}:{port} within {timeout:.0f} s"
    except (OSError, ssl.SSLError) as e:
        return None, f"{host}:{port}: {e.strerror if isinstance(e, OSError) and e.strerror else e}"
    try:
        sslobj = writer.get_extra_info("ssl_object")
        der = sslobj.getpeercert(binary_form=True) if sslobj else None
        return (der, None) if der else (None, f"{host}:{port} sent no certificate")
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 1.0)
        except Exception:  # noqa: BLE001
            pass


def default_cert_files() -> List[str]:
    """Where a copy of the broker certificate usually is: src/infra/certs/server.crt (gen_certs.sh output)."""
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return [os.path.join(here, "infra", "certs", "server.crt")]


async def broker_cert(settings) -> Dict[str, Any]:
    """{found, source, names, error}: the MQTT TLS certificate from the live listener, else from
    MQTT_TLS_CERT_FILE / src/infra/certs/server.crt."""
    port = int(settings.mqtt_port if settings.mqtt_tls else (getattr(settings, "mqtt_tls_port", None) or 8883))
    errors = []
    der, err = await fetch_broker_cert(settings.mqtt_host, port)
    if der:
        try:
            return {"found": True, "source": f"live TLS listener {settings.mqtt_host}:{port}",
                    "names": parse_cert_names(der), "error": None}
        except ValueError as e:
            errors.append(str(e))
    elif err:
        errors.append(err)
    files = [f for f in [getattr(settings, "mqtt_tls_cert_file", None)] if f] + default_cert_files()
    for path in files:
        if os.path.isfile(path):
            try:
                with open(path, "rb") as fh:
                    return {"found": True, "source": f"file {path}", "names": parse_cert_names(fh.read()), "error": None}
            except (OSError, ValueError) as e:
                errors.append(f"{path}: {e}")
    return {"found": False, "source": None, "names": None,
            "error": "; ".join(errors) or "no MQTT TLS listener and no certificate file"}


async def resolve(host: str, timeout: float = 2.0) -> Tuple[Optional[bool], List[str], Optional[str]]:
    """Server-side DNS: (resolves, addresses, error). IP literals return (None, [ip], None) — nothing to resolve."""
    if kind_of(host) == "ip":
        return None, [host], None
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(loop.getaddrinfo(host, None, type=socket.SOCK_STREAM), timeout)
    except asyncio.TimeoutError:
        return False, [], f"DNS lookup timed out after {timeout:.0f} s"
    except OSError as e:
        return False, [], str(e.strerror or e)
    ips = sorted({i[4][0] for i in infos})
    return True, ips, None


# ── the candidate list ────────────────────────────────────────────────────────
def collect(settings, *, browser_host: Optional[str], saved: Iterable[Any], cert_names: Optional[Dict[str, Any]],
            interfaces: List[Tuple[str, str]], docker: bool) -> Dict[str, Dict[str, Any]]:
    """Merge every source into {value: candidate} (no I/O). A value seen from several sources lists them all."""
    items: Dict[str, Dict[str, Any]] = {}

    def add(raw, source, detail=None, saved_row=None):
        host = split_host(raw)
        if not host:
            return
        c = items.setdefault(host, {"value": host, "kind": kind_of(host), "sources": [], "label": None,
                                    "saved_id": None, "is_default": False, "container": False})
        if source not in [s["source"] for s in c["sources"]]:
            c["sources"].append({"source": source, "label": SOURCE_LABELS[source], "detail": detail})
        if saved_row is not None:
            c["saved_id"] = saved_row.id
            c["label"] = saved_row.label or c["label"]
            c["is_default"] = bool(saved_row.is_default)

    for row in saved:
        add(row.value, "saved", row.label, saved_row=row)
    if settings.public_base_url:
        add(settings.public_base_url, "public_base_url", settings.public_base_url)
    if settings.mqtt_public_host:
        add(settings.mqtt_public_host, "mqtt_public_host", settings.mqtt_public_host)
    for n in cert_names_list(cert_names):
        if not n.startswith("*."):
            add(n, "certificate")
    if browser_host:
        add(browser_host, "browser", browser_host)
    for ip, ifname in interfaces:
        add(ip, "interface", ifname)
        if docker and ip in items and [s["source"] for s in items[ip]["sources"]] == ["interface"]:
            items[ip]["container"] = True
    return items


def finish(items: Dict[str, Dict[str, Any]], *, cert: Dict[str, Any], dns: Dict[str, Tuple],
           mqtt_tls: bool) -> List[Dict[str, Any]]:
    """Add checks and warnings to each candidate and sort them (default, then by best source)."""
    names = cert.get("names") if cert.get("found") else None
    out = []
    for c in items.values():
        host = c["value"]
        flags = classify(host)
        on_cert = cert_matches(host, names)
        res, addrs, dns_err = dns.get(host, (None, [], None))
        warnings: List[str] = []
        if c["container"]:
            warnings.append("Docker container address: only reachable inside the server's docker network. Agents on "
                            "other machines cannot use it - pick the server's public or LAN address.")
        elif flags["loopback"]:
            warnings.append("Loopback address: works only for an agent on the RADIS server itself.")
        elif flags["private"]:
            warnings.append("Private address: only agents on the same network (or connected through the VPN) can reach it.")
        if on_cert is False:
            shown = ", ".join(cert_names_list(names)[:6]) or "none"
            warnings.append(f"Not on the MQTT TLS certificate (it lists: {shown}). "
                            + ("Agents use TLS (MQTT_TLS=true) and will refuse the broker at this address."
                               if mqtt_tls else "Agents use plain MQTT today; this matters once MQTT_TLS=true."))
        if res is False:
            warnings.append(f"Does not resolve from the server ({dns_err}). Agents may not resolve it either.")
        out.append({**c, **flags, "on_cert": on_cert, "resolves": res, "resolved_to": addrs, "dns_error": dns_err,
                    "warnings": warnings, "usable": not c["container"] and not flags["loopback"]})
    out.sort(key=lambda c: (not c["is_default"], c["container"], c["loopback"],
                            min(_SOURCE_RANK.get(s["source"], 9) for s in c["sources"]), c["value"]))
    return out


def recommend(items: List[Dict[str, Any]]) -> Optional[str]:
    """The address preselected in the dropdown: the saved default, else the best usable candidate."""
    for c in items:
        if c["is_default"]:
            return c["value"]
    for c in items:
        if c["usable"]:
            return c["value"]
    return items[0]["value"] if items else None


async def build(settings, *, browser_host: Optional[str], saved: Iterable[Any]) -> Dict[str, Any]:
    """The full answer of GET /agents/install/addresses (minus the router's wrapping)."""
    cert = await broker_cert(settings)
    docker = in_docker()
    items = collect(settings, browser_host=browser_host, saved=list(saved),
                    cert_names=cert.get("names"), interfaces=interface_ips(), docker=docker)
    domains = [h for h, c in items.items() if c["kind"] == "domain"]
    results = await asyncio.gather(*(resolve(h) for h in domains))
    dns = dict(zip(domains, results))
    lst = finish(items, cert=cert, dns=dns, mqtt_tls=bool(settings.mqtt_tls))
    return {"items": lst, "recommended": recommend(lst), "in_docker": docker,
            "mqtt": {"host": settings.advertised_mqtt_host, "port": settings.advertised_mqtt_port, "tls": bool(settings.mqtt_tls)},
            "certificate": {"found": cert["found"], "source": cert["source"], "error": cert["error"],
                            "names": cert_names_list(cert.get("names")),
                            "not_after": (cert.get("names") or {}).get("not_after")}}
