"""Certificate helpers for the WAF gateway: parse/validate PEM material,
check a key matches its certificate, check hostname coverage, mint
self-signed certificates and CSRs."""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, ed25519
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12
from cryptography.x509.oid import NameOID, ExtensionOID, ExtendedKeyUsageOID


class CertError(ValueError):
    """Human-readable validation failure, shown as-is in the console."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def split_pem(bundle: str) -> list[x509.Certificate]:
    data = (bundle or "").strip().encode()
    if not data:
        return []
    try:
        return x509.load_pem_x509_certificates(data)
    except ValueError as e:
        raise CertError(f"not a valid PEM certificate: {e}") from None


def load_key(pem: str, password: Optional[str] = None):
    try:
        return serialization.load_pem_private_key(
            (pem or "").strip().encode(), password=password.encode() if password else None)
    except TypeError:
        raise CertError("the private key is password-protected — enter its passphrase") from None
    except ValueError as e:
        raise CertError(f"not a valid PEM private key: {e}") from None


def key_pem(key) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


def cert_pem(c: x509.Certificate) -> str:
    return c.public_bytes(serialization.Encoding.PEM).decode()


def _pub(k) -> bytes:
    return k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def key_matches(cert: x509.Certificate, key) -> bool:
    return _pub(cert.public_key()) == _pub(key.public_key())


def key_type(key_or_pub) -> str:
    k = key_or_pub.public_key() if hasattr(key_or_pub, "public_key") else key_or_pub
    if isinstance(k, rsa.RSAPublicKey):
        return f"RSA {k.key_size}"
    if isinstance(k, ec.EllipticCurvePublicKey):
        return f"EC {k.curve.name}"
    if isinstance(k, ed25519.Ed25519PublicKey):
        return "Ed25519"
    return type(k).__name__


def sans(c: x509.Certificate) -> list[str]:
    try:
        ext = c.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
    except x509.ExtensionNotFound:
        cn = c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        return [cn[0].value] if cn else []
    out = list(ext.get_values_for_type(x509.DNSName))
    out += [str(i) for i in ext.get_values_for_type(x509.IPAddress)]
    return out


def covers(names: list[str], host: str) -> bool:
    """RFC 6125 matching: exact, or a single-label wildcard (*.bank.in covers
    a.bank.in, not bank.in or a.b.bank.in)."""
    host = (host or "").lower().rstrip(".")
    for n in names:
        n = n.lower().rstrip(".")
        if n == host:
            return True
        if n.startswith("*.") and "." in host:
            if host.split(".", 1)[1] == n[2:]:
                return True
    return False


def order_chain(leaf: x509.Certificate, others: list[x509.Certificate]) -> list[x509.Certificate]:
    """Leaf first, then each issuer in turn, whatever order the user pasted;
    unrelated certificates are appended at the end (and flagged)."""
    chain, cur, pool = [leaf], leaf, [c for c in others if c is not leaf]
    while pool:
        nxt = next((c for c in pool if c.subject == cur.issuer and c is not cur), None)
        if nxt is None:
            break
        chain.append(nxt); pool.remove(nxt); cur = nxt
    return chain + pool


def describe(c: x509.Certificate) -> dict:
    def _name(n):
        cn = n.get_attributes_for_oid(NameOID.COMMON_NAME)
        org = n.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        return ", ".join(x for x in [cn[0].value if cn else None, org[0].value if org else None] if x) or n.rfc4514_string()
    return {
        "subject": _name(c.subject)[:255], "issuer": _name(c.issuer)[:255],
        "serial": format(c.serial_number, "x")[:80],
        "fingerprint_sha256": c.fingerprint(hashes.SHA256()).hex(":").upper(),
        "not_before": c.not_valid_before_utc, "not_after": c.not_valid_after_utc,
        "domains": sans(c), "key_type": key_type(c.public_key()),
        "self_signed": c.subject == c.issuer,
    }


# ── parsing: PEM text, DER binary, PKCS#7 (.p7b) bundles, PKCS#12 (.pfx/.p12) ──
def _as_bytes(data) -> bytes:
    if data is None:
        return b""
    return data if isinstance(data, (bytes, bytearray)) else str(data).encode()


def parse_certs(data, what: str = "certificate") -> list[x509.Certificate]:
    """Certificates from PEM (one or many, or a PEM PKCS#7), DER (single cert)
    or DER PKCS#7 (.p7b). Empty input → []."""
    raw = _as_bytes(data).strip()
    if not raw:
        return []
    if b"-----BEGIN" in raw:
        out = []
        if b"BEGIN PKCS7" in raw:
            try:
                out += pkcs7.load_pem_pkcs7_certificates(raw)
            except ValueError as e:
                raise CertError(f"{what}: unreadable PKCS#7 bundle ({e})") from None
        if b"BEGIN CERTIFICATE" in raw or b"BEGIN TRUSTED CERTIFICATE" in raw:
            try:
                out += x509.load_pem_x509_certificates(raw.replace(b"TRUSTED CERTIFICATE", b"CERTIFICATE"))
            except ValueError as e:
                raise CertError(f"{what}: not a valid PEM certificate ({e})") from None
        if not out and b"PRIVATE KEY" in raw:
            raise CertError(f"{what}: this file contains a private key, not a certificate")
        if not out:
            raise CertError(f"{what}: no '-----BEGIN CERTIFICATE-----' block found")
        return out
    try:
        return [x509.load_der_x509_certificate(raw)]
    except ValueError:
        pass
    try:
        return list(pkcs7.load_der_pkcs7_certificates(raw))
    except ValueError:
        pass
    raise CertError(f"{what}: not a recognised certificate (expected PEM, DER .cer/.crt or a .p7b bundle)")


def parse_key(data, password: Optional[str] = None):
    raw = _as_bytes(data).strip()
    if not raw:
        raise CertError("private key is missing")
    pw = password.encode() if password else None
    loader = serialization.load_pem_private_key if b"-----BEGIN" in raw else serialization.load_der_private_key
    if b"-----BEGIN" in raw and b"PRIVATE KEY" not in raw:
        raise CertError("private key: no '-----BEGIN … PRIVATE KEY-----' block found"
                        + (" (this looks like a certificate)" if b"CERTIFICATE" in raw else ""))
    try:
        return loader(raw, password=pw)
    except TypeError:
        if pw:
            raise CertError("private key: this key is not encrypted — clear the passphrase") from None
        raise CertError("private key is encrypted — enter its passphrase") from None
    except ValueError as e:
        if pw:
            raise CertError("private key: wrong passphrase, or the key is damaged") from None
        raise CertError(f"private key: not a valid PEM/DER private key ({e})") from None


def parse_pfx(data, password: Optional[str] = None):
    """(key, leaf cert, extra certs) from a PKCS#12 .pfx/.p12."""
    raw = _as_bytes(data)
    try:
        key, cert, extra = pkcs12.load_key_and_certificates(raw, password.encode() if password else None)
    except ValueError:
        raise CertError("PFX/P12: wrong password, or not a PKCS#12 file") from None
    if key is None:
        raise CertError("PFX/P12 contains no private key — export it again with the private key included")
    if cert is None and not extra:
        raise CertError("PFX/P12 contains no certificate")
    return key, cert, list(extra or [])


def validate_material(certs: list[x509.Certificate], key, hostname: Optional[str] = None) -> dict:
    """Shared validation for every input format. Returns normalised PEMs,
    metadata, the ordered chain and warnings — or raises CertError."""
    if not certs:
        raise CertError("no certificate found — add the certificate (PEM, DER or PFX)")
    leaf = next((c for c in certs if key_matches(c, key)), None)
    if leaf is None:
        raise CertError("the private key does not belong to this certificate — check you picked the key "
                        "generated with this certificate's CSR")
    if isinstance(key, rsa.RSAPrivateKey) and key.key_size < 2048:
        raise CertError(f"RSA key is {key.key_size} bits — at least 2048 is required")
    ordered = order_chain(leaf, certs)
    meta = describe(leaf)
    warnings = []
    now = _now()
    if meta["not_after"] <= now:
        raise CertError(f"certificate expired on {meta['not_after']:%d %b %Y}")
    if meta["not_before"] > now:
        warnings.append(f"not valid until {meta['not_before']:%d %b %Y %H:%M} UTC")
    if (meta["not_after"] - now).days < 30:
        warnings.append(f"expires in {(meta['not_after'] - now).days} days")
    if hostname and not covers(meta["domains"], hostname):
        raise CertError(f"certificate covers {', '.join(meta['domains']) or 'no names'} — not {hostname}")
    try:
        eku = leaf.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        if ExtendedKeyUsageOID.SERVER_AUTH not in eku:
            warnings.append("certificate is not issued for TLS server authentication (EKU) — browsers will reject it")
    except x509.ExtensionNotFound:
        pass
    if leaf.signature_hash_algorithm is not None and leaf.signature_hash_algorithm.name == "sha1":
        warnings.append("certificate is signed with SHA-1 — browsers reject it; ask the CA to reissue with SHA-256")
    linked = [ordered[0]]
    for c in ordered[1:]:
        if c.subject == linked[-1].issuer:
            linked.append(c)
    unrelated = [c for c in ordered[1:] if c not in linked]
    intermediates = [c for c in linked[1:] if c.subject != c.issuer]
    if not meta["self_signed"] and not intermediates:
        warnings.append("no CA bundle (intermediate certificates) supplied — many clients will fail to "
                        "build the chain; add the bundle file your CA sent")
    if unrelated:
        warnings.append(f"{len(unrelated)} certificate(s) in the bundle do not belong to this chain and were ignored")
    if any(c.subject == c.issuer for c in linked[1:]):
        warnings.append("the root CA certificate was included — it is not needed and was left out of the served chain")
    chain_info = [{"subject": describe(c)["subject"], "issuer": describe(c)["issuer"],
                   "not_after": c.not_valid_after_utc.isoformat(), "role": "leaf" if i == 0 else
                   ("root" if c.subject == c.issuer else "intermediate")} for i, c in enumerate(linked)]
    return {"cert_pem": cert_pem(leaf),
            "chain_pem": "".join(cert_pem(c) for c in intermediates) or None,
            "key_pem": key_pem(key), "meta": meta, "warnings": warnings, "chain": chain_info,
            "covers": meta["domains"]}


_KEY_BLOCK = re.compile(rb"-----BEGIN ([A-Z ]*)PRIVATE KEY-----.+?-----END \1PRIVATE KEY-----", re.S)


def validate_bundle(cert_text, key_text, chain_text="", passphrase: Optional[str] = None,
                    hostname: Optional[str] = None) -> dict:
    """PEM/DER inputs (text or bytes). A single PEM holding both the key and
    the certificate(s) is accepted in the certificate field with no key."""
    raw = _as_bytes(cert_text)
    if not _as_bytes(key_text).strip():
        m = _KEY_BLOCK.search(raw)
        if m:
            key_text = m.group(0)
    certs = parse_certs(raw, "certificate") + parse_certs(chain_text, "CA bundle")
    return validate_material(certs, parse_key(key_text, passphrase), hostname)


def validate_pfx(pfx, password: Optional[str] = None, chain_text="", hostname: Optional[str] = None) -> dict:
    key, cert, extra = parse_pfx(pfx, password)
    certs = ([cert] if cert else []) + extra + parse_certs(chain_text, "CA bundle")
    return validate_material(certs, key, hostname)


def new_key(kind: str = "ec256"):
    if kind == "rsa2048":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if kind == "rsa4096":
        return rsa.generate_private_key(public_exponent=65537, key_size=4096)
    return ec.generate_private_key(ec.SECP256R1())


def _san_list(domains: list[str]) -> list:
    out = []
    for d in domains:
        try:
            out.append(x509.IPAddress(ipaddress.ip_address(d)))
        except ValueError:
            out.append(x509.DNSName(d))
    return out


def self_signed(domains: list[str], days: int = 365, kind: str = "ec256",
                org: str = "RADIS WAF (self-signed)") -> tuple[str, str]:
    key = new_key(kind)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domains[0][:64]),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, org)])
    now = _now()
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=days))
         .add_extension(x509.SubjectAlternativeName(_san_list(domains)), critical=False)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
         .sign(key, hashes.SHA256()))
    return cert_pem(c), key_pem(key)


def csr_der(domains: list[str], key) -> bytes:
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domains[0][:64])]))
           .add_extension(x509.SubjectAlternativeName(_san_list(domains)), critical=False)
           .sign(key, hashes.SHA256()))
    return csr.public_bytes(serialization.Encoding.DER)
