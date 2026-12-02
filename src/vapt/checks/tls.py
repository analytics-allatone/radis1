"""TLS: protocol versions offered, weak cipher suites, certificate validity / expiry /
chain / hostname / key size / signature. Handshakes only — no application data."""
from __future__ import annotations

import asyncio
import ipaddress
import ssl
import warnings
from datetime import datetime, timezone
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from .. import snippets
from ..config import cfg
from ..context import Ctx
from ..findings import Finding

VERSIONS = [("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
            ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)]
WEAK_CIPHERS = "RC4:3DES:DES:NULL:EXPORT:aNULL:eNULL:@SECLEVEL=0"
NOT_OFFERED_REASONS = ("UNSUPPORTED_PROTOCOL", "PROTOCOL_VERSION", "WRONG_VERSION_NUMBER", "HANDSHAKE_FAILURE",
                       "NO_SHARED_CIPHER", "NO_CIPHERS_AVAILABLE", "INAPPROPRIATE_FALLBACK", "UNEXPECTED_EOF",
                       "INSUFFICIENT_SECURITY", "VERSION_TOO_LOW", "TLSV1_ALERT")
CLIENT_SIDE = ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE_CLIENT", "UNSUPPORTED_SSL_VERSION")
REFS_TLS = ["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
            "https://datatracker.ietf.org/doc/html/rfc8996"]


def _sni(host: str) -> Optional[str]:
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        return host


async def _handshake(host: str, port: int, ctx: ssl.SSLContext, timeout: float):
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=ctx, server_hostname=host,
                                ssl_handshake_timeout=timeout), timeout + 1)
    obj = writer.get_extra_info("ssl_object")
    info = {"version": obj.version() if obj else None, "cipher": (obj.cipher() or [None])[0] if obj else None,
            "der": obj.getpeercert(binary_form=True) if obj else None, "chain": []}
    getter = getattr(obj, "get_unverified_chain", None)   # Python ≥ 3.13
    if getter:
        try:
            for c in getter() or []:
                info["chain"].append(c if isinstance(c, (bytes, bytearray)) else c.public_bytes(ssl.ENCODING_DER))
        except Exception:  # noqa: BLE001
            pass
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:  # noqa: BLE001
        pass
    return info


def _plain_ctx() -> ssl.SSLContext:
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return c


async def probe_version(host: str, port: int, version: ssl.TLSVersion, timeout: float) -> str:
    """offered | not_offered | untestable (this OpenSSL cannot send it) | unreachable"""
    try:
        c = _plain_ctx()
        with warnings.catch_warnings():          # testing deprecated versions is the point
            warnings.simplefilter("ignore", DeprecationWarning)
            c.minimum_version = version
            c.maximum_version = version
        if version < ssl.TLSVersion.TLSv1_2:
            c.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return "untestable"
    try:
        await _handshake(host, port, c, timeout)
        return "offered"
    except ssl.SSLError as e:
        reason = (getattr(e, "reason", None) or str(e)).upper()
        if any(r in reason for r in CLIENT_SIDE):
            return "untestable"
        return "not_offered"
    except (ConnectionResetError, BrokenPipeError, asyncio.IncompleteReadError):
        return "not_offered"
    except (asyncio.TimeoutError, TimeoutError, ConnectionRefusedError, OSError):
        return "unreachable"


async def probe_weak_ciphers(host: str, port: int, timeout: float) -> tuple[str, Optional[str]]:
    try:
        c = _plain_ctx()
        c.maximum_version = ssl.TLSVersion.TLSv1_2
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            c.minimum_version = ssl.TLSVersion.TLSv1
        c.set_ciphers(WEAK_CIPHERS)
    except (ValueError, ssl.SSLError):
        return "untestable", None
    try:
        info = await _handshake(host, port, c, timeout)
        return "offered", info.get("cipher")
    except ssl.SSLError as e:
        reason = (getattr(e, "reason", None) or str(e)).upper()
        return ("untestable" if any(r in reason for r in CLIENT_SIDE) else "not_offered"), None
    except (ConnectionResetError, BrokenPipeError, asyncio.IncompleteReadError):
        return "not_offered", None
    except (asyncio.TimeoutError, TimeoutError, OSError):
        return "unreachable", None


async def verified_handshake(host: str, port: int, timeout: float) -> tuple[bool, Optional[str], Optional[int]]:
    """(trusted, error message, OpenSSL verify code) with the system trust store (+ VAPT_EXTRA_CA_FILE)."""
    c = ssl.create_default_context()
    if cfg.extra_ca_file:
        c.load_verify_locations(cfg.extra_ca_file)
    # judge the chain the way browsers do: no RFC 5280 strict mode (Python ≥ 3.13 default), and a
    # weak key / SHA-1 signature / old protocol must not hide the chain result — those are reported
    # by their own findings
    c.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            c.minimum_version = ssl.TLSVersion.TLSv1
        c.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        pass
    if _sni(host) is None:
        c.check_hostname = False          # IP literal: hostname is matched by analyse_certificate
    try:
        await _handshake(host, port, c, timeout)
        return True, None, None
    except ssl.SSLCertVerificationError as e:
        return False, e.verify_message or str(e), e.verify_code
    except ssl.SSLError as e:
        return False, str(e), None
    except (asyncio.TimeoutError, TimeoutError, OSError) as e:
        return False, f"{type(e).__name__}: {e}", None


# ── certificate analysis (pure, unit-tested) ─────────────────────────────────
def _host_matches(host: str, cert: x509.Certificate) -> tuple[bool, list[str]]:
    names: list[str] = []
    ips: list[str] = []
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        names = [n.lower() for n in san.get_values_for_type(x509.DNSName)]
        ips = [str(i) for i in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        names = [cn[0].value.lower()] if cn else []
    host = host.lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
        return host in ips, names + ips
    except ValueError:
        pass
    for n in names:
        if n == host:
            return True, names + ips
        if n.startswith("*.") and "." in host:
            if host.split(".", 1)[1] == n[2:] and host.count(".") >= n.count("."):
                return True, names + ips
    return False, names + ips


def key_info(cert: x509.Certificate) -> tuple[str, int]:
    k = cert.public_key()
    if isinstance(k, rsa.RSAPublicKey):
        return "RSA", k.key_size
    if isinstance(k, ec.EllipticCurvePublicKey):
        return "EC", k.curve.key_size
    if isinstance(k, dsa.DSAPublicKey):
        return "DSA", k.key_size
    if isinstance(k, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(k, ed448.Ed448PublicKey):
        return "Ed448", 456
    return type(k).__name__, 0


def cert_summary(cert: x509.Certificate, host: str) -> dict:
    ktype, kbits = key_info(cert)
    ok, names = _host_matches(host, cert)
    try:
        sig = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "none"
    except Exception:  # noqa: BLE001
        sig = "unknown"
    return {
        "subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(),
        "not_before": cert.not_valid_before_utc.isoformat(), "not_after": cert.not_valid_after_utc.isoformat(),
        "serial": format(cert.serial_number, "x"), "key_type": ktype, "key_bits": kbits,
        "signature_hash": sig, "names": names[:50], "hostname_match": ok,
        "self_signed": cert.issuer == cert.subject,
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
    }


def analyse_certificate(cert: x509.Certificate, host: str, location: str, *, trusted: Optional[bool],
                        verify_error: Optional[str], verify_code: Optional[int],
                        now: Optional[datetime] = None) -> list[Finding]:
    now = now or datetime.now(timezone.utc)
    s = cert_summary(cert, host)
    out: list[Finding] = []
    ev = {"request": f"TLS handshake to {location}",
          "response": (f"subject: {s['subject']}\nissuer: {s['issuer']}\nvalid: {s['not_before']} → {s['not_after']}\n"
                       f"names: {', '.join(s['names'][:10])}\nkey: {s['key_type']} {s['key_bits']} bits\n"
                       f"signature hash: {s['signature_hash']}" + (f"\nverification: {verify_error}" if verify_error else "")),
          "note": ""}
    na, nb = cert.not_valid_after_utc, cert.not_valid_before_utc
    if na < now:
        out.append(Finding("tls.cert_expired", "TLS certificate has expired", "high", "A02", location,
                           impact=f"The certificate expired on {na:%Y-%m-%d}. Browsers show a full-page warning; users "
                                  "who click through cannot tell a man-in-the-middle certificate from yours.",
                           remediation="Renew the certificate and install the full chain; automate renewal (ACME) "
                                       "and alert 30 days before expiry.",
                           evidence=ev, references=REFS_TLS, discriminator="expired"))
    elif nb > now:
        out.append(Finding("tls.cert_not_yet_valid", "TLS certificate is not yet valid", "high", "A02", location,
                           impact=f"The certificate is only valid from {nb:%Y-%m-%d}; clients reject it.",
                           remediation="Install a currently valid certificate and check the server clock.",
                           evidence=ev, references=REFS_TLS, discriminator="not_yet_valid"))
    else:
        days = (na - now).days
        if days < 30:
            out.append(Finding("tls.cert_expiring", f"TLS certificate expires in {days} day(s)",
                               "medium" if days < 7 else "low", "A02", location,
                               impact="When it expires, browsers block the site with a certificate warning.",
                               remediation="Renew now and automate renewal (ACME / certificate manager).",
                               evidence=ev, references=REFS_TLS, discriminator="expiring"))
    if not s["hostname_match"]:
        out.append(Finding("tls.hostname_mismatch", "TLS certificate does not cover the hostname", "high", "A02",
                           location,
                           impact=f"The certificate is for {', '.join(s['names'][:5]) or 'no names'}, not {host}. "
                                  "Browsers warn; users trained to click through are exposed to interception.",
                           remediation=f"Issue a certificate whose Subject Alternative Names include {host}.",
                           evidence=ev, references=REFS_TLS, discriminator="hostname"))
    if trusted is False and verify_code not in (10, 9, 62, 64) and not (verify_code is None and not verify_error):
        if s["self_signed"] or verify_code == 18:
            title, why = "TLS certificate is self-signed", "it is signed by itself, not by a trusted CA"
        elif verify_code in (19,):
            title, why = "TLS certificate chain ends in an untrusted root", "its chain ends in a root that is not trusted"
        elif verify_code in (20, 21, 2):
            title, why = ("TLS certificate chain is incomplete or untrusted",
                          "the issuing CA certificate is missing from the chain or not trusted")
        else:
            title, why = "TLS certificate is not trusted", (verify_error or "verification failed")
        out.append(Finding("tls.cert_untrusted", title, "high", "A02", location,
                           impact=f"Clients cannot verify the server: {why}. Users see warnings, API clients "
                                  "fail or get configured to skip verification, which removes protection "
                                  "against interception.",
                           remediation="Install a certificate from a trusted CA and serve the full chain "
                                       "(leaf + intermediates). For internal PKI, distribute the root to clients "
                                       "(and to RADIS via VAPT_EXTRA_CA_FILE).",
                           evidence=ev, references=REFS_TLS, discriminator="untrusted"))
    if (s["key_type"] in ("RSA", "DSA") and s["key_bits"] < 2048) or (s["key_type"] == "EC" and s["key_bits"] < 256):
        out.append(Finding("tls.weak_key", f"Weak certificate key ({s['key_type']} {s['key_bits']} bits)", "medium",
                           "A02", location,
                           impact="Short keys are below current minimums (RSA 2048 / ECDSA P-256) and may be "
                                  "factorable or rejected by clients.",
                           remediation="Re-issue the certificate with an RSA 2048+ or ECDSA P-256+ key.",
                           evidence=ev, references=REFS_TLS, discriminator="weak_key"))
    if s["signature_hash"] in ("md5", "sha1") and not s["self_signed"]:
        out.append(Finding("tls.weak_signature", f"Certificate signed with {s['signature_hash'].upper()}", "medium",
                           "A02", location,
                           impact="SHA-1/MD5 signatures are collision-prone and rejected by modern browsers.",
                           remediation="Re-issue the certificate with a SHA-256 (or stronger) signature.",
                           evidence=ev, references=REFS_TLS, discriminator="weak_sig"))
    return out


async def run(ctx: Ctx):
    host, t = ctx.host, ctx.timeout
    port = ctx.port if ctx.is_https else 443
    loc = f"{host}:{port}"
    tls: dict = {"port": port, "protocols": {}}
    ctx.summary["tls"] = tls

    for name, ver in VERSIONS:
        await ctx.client.pace()
        tls["protocols"][name] = await probe_version(host, port, ver, t)
        ctx.probe(f"TLS ClientHello to {loc} offering only {name}", tls["protocols"][name].replace("_", " "),
                  url=loc)
    reach = [v for v in tls["protocols"].values() if v != "unreachable"]
    tls["reachable"] = any(v == "offered" for v in reach)
    tls["protocols"]["SSLv2/SSLv3"] = "untestable"
    tls["note"] = ("SSLv2/SSLv3 cannot be tested with this OpenSSL build (support is compiled out); "
                   "versions marked untestable were not assessed.")

    if not ctx.is_https:
        if not tls["reachable"]:
            ctx.add(Finding("tls.no_https", "Site is not available over HTTPS", "high", "A02", ctx.base_url,
                            impact="Everything — logins, session cookies, personal data — travels in clear text "
                                   "and can be read or changed by anyone on the network path.",
                            remediation="Serve the site over HTTPS (TLS 1.2+) with a trusted certificate, redirect "
                                        "HTTP to HTTPS and enable HSTS.",
                            evidence={"request": f"TLS handshake to {host}:443",
                                      "response": "no TLS handshake completed on port 443", "note": ""},
                            snippets=snippets.HTTPS_REDIRECT, references=REFS_TLS, discriminator="no_https"))
            return
    if not tls["reachable"]:
        tls["error"] = "no TLS handshake completed"
        return

    old = [n for n in ("TLSv1.0", "TLSv1.1") if tls["protocols"].get(n) == "offered"]
    ev = {"request": f"TLS ClientHello offering only one version at a time to {loc}",
          "response": "\n".join(f"{k}: {v}" for k, v in tls["protocols"].items()), "note": ""}
    if old:
        ctx.add(Finding("tls.old_protocols", f"Deprecated TLS versions offered ({', '.join(old)})", "medium", "A02",
                        loc, impact="TLS 1.0 and 1.1 are deprecated (RFC 8996) and lack modern protections; "
                                    "they fail PCI DSS and allow downgrade-style attacks on old clients.",
                        remediation="Offer only TLS 1.2 and TLS 1.3.", evidence=ev,
                        snippets=snippets.TLS_PROTOCOLS, references=REFS_TLS, discriminator="old"))
    if tls["protocols"].get("TLSv1.3") == "not_offered":
        ctx.add(Finding("tls.no_tls13", "TLS 1.3 is not offered", "info", "A02", loc,
                        impact="TLS 1.3 removes legacy algorithms and speeds up handshakes; without it clients "
                               "fall back to TLS 1.2.",
                        remediation="Enable TLS 1.3 (OpenSSL 1.1.1+): add TLSv1.3 to the protocol list.",
                        evidence=ev, snippets=snippets.TLS_PROTOCOLS, references=REFS_TLS, discriminator="no13"))

    await ctx.client.pace()
    weak, cipher = await probe_weak_ciphers(host, port, t)
    tls["weak_ciphers"] = weak
    ctx.probe(f"TLS ClientHello to {loc} offering only weak suites ({WEAK_CIPHERS})",
              f"{weak.replace('_', ' ')}" + (f" — server chose {cipher}" if cipher else ""), url=loc)
    if weak == "offered":
        ctx.add(Finding("tls.weak_ciphers", f"Weak cipher suite accepted ({cipher})", "medium", "A02", loc,
                        impact="RC4, 3DES, DES, NULL, EXPORT or anonymous suites are broken or too weak "
                               "(e.g. SWEET32 for 3DES) and allow traffic decryption in some conditions.",
                        remediation="Allow only AEAD suites (AES-GCM, ChaCha20-Poly1305) with forward secrecy.",
                        evidence={"request": f"TLS ClientHello offering only {WEAK_CIPHERS}",
                                  "response": f"server accepted {cipher}", "note": ""},
                        snippets={"nginx": "ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;",
                                  "apache": "SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20",
                                  "iis": "Disable RC4/3DES/DES/NULL suites (IIS Crypto 'Best Practices' template)."},
                        references=REFS_TLS, discriminator="weak_ciphers"))

    await ctx.client.pace()
    trusted, verr, vcode = await verified_handshake(host, port, t)
    tls.update({"trusted": trusted, "verify_error": verr, "verify_code": vcode})
    ctx.probe(f"TLS handshake to {loc} verifying the chain against the trust store"
              + (" + VAPT_EXTRA_CA_FILE" if cfg.extra_ca_file else ""),
              "chain trusted" if trusted else f"verification failed: {verr} (code {vcode})", url=loc)
    await ctx.client.pace()
    try:
        c = _plain_ctx()
        info = await _handshake(host, port, c, t)
    except Exception as e:  # noqa: BLE001
        tls["error"] = f"could not read certificate: {e}"
        return
    tls["negotiated"] = {"version": info.get("version"), "cipher": info.get("cipher")}
    tls["chain_length"] = len(info.get("chain") or []) or None
    if not info.get("der"):
        return
    cert = x509.load_der_x509_certificate(info["der"])
    tls["certificate"] = cert_summary(cert, host)
    c = tls["certificate"]
    ctx.probe(f"TLS handshake to {loc} (any version, default suites) and certificate read",
              f"negotiated: {info.get('version')} {info.get('cipher')}\nchain length: {tls['chain_length'] or '?'}\n"
              f"subject: {c['subject']}\nissuer: {c['issuer']}\nvalid: {c['not_before']} → {c['not_after']}\n"
              f"names: {', '.join(c['names'][:10])}\nkey: {c['key_type']} {c['key_bits']} bits\n"
              f"signature hash: {c['signature_hash']}\nsha256: {c['sha256']}", url=loc)
    for f in analyse_certificate(cert, host, loc, trusted=trusted, verify_error=verr, verify_code=vcode):
        ctx.add(f)
