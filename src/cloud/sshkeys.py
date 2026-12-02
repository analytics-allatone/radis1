"""SSH public keys for gateway machines: parse + validate one OpenSSH line, SHA256 fingerprint
(identical to `ssh-keygen -lf key.pub`)."""
from __future__ import annotations

import base64
import hashlib
import re

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

TYPES = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521")


class SshKeyError(ValueError):
    pass


def parse(line: str) -> dict:
    """{"public_key": normalised "type base64 [comment]", "key_type", "bits", "comment",
    "fingerprint": "SHA256:…"}. Raises SshKeyError with the reason."""
    text = " ".join((line or "").strip().split())
    if not text:
        raise SshKeyError("paste the public key (one line starting with ssh-ed25519, ssh-rsa or ecdsa-sha2-…)")
    if "PRIVATE KEY" in text:
        raise SshKeyError("this is a PRIVATE key — paste the .pub file (never share the private key)")
    if "\n" in (line or "").strip():
        raise SshKeyError("one key per entry — the text has several lines")
    parts = text.split(" ", 2)
    if len(parts) < 2 or parts[0] not in TYPES:
        raise SshKeyError(f"unsupported key type — use one of {', '.join(TYPES)} (OpenSSH format, e.g. the content of id_ed25519.pub)")
    ktype, b64 = parts[0], parts[1]
    comment = parts[2] if len(parts) > 2 else None
    if not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", b64):
        raise SshKeyError("the key data is not valid base64")
    try:
        blob = base64.b64decode(b64, validate=True)
        key = serialization.load_ssh_public_key(f"{ktype} {b64}".encode())
    except Exception:  # noqa: BLE001
        raise SshKeyError("the key could not be read — copy the whole line from the .pub file") from None
    if isinstance(key, rsa.RSAPublicKey):
        bits = key.key_size
        if bits < 2048:
            raise SshKeyError(f"RSA keys must have at least 2048 bits (this one has {bits})")
    elif isinstance(key, ed25519.Ed25519PublicKey):
        bits = 256
    elif isinstance(key, ec.EllipticCurvePublicKey):
        bits = key.curve.key_size
    else:
        raise SshKeyError("unsupported key type")
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    if comment and len(comment) > 255:
        comment = comment[:255]
    return {"public_key": f"{ktype} {b64}" + (f" {comment}" if comment else ""), "key_type": ktype, "bits": bits,
            "comment": comment, "fingerprint": fp}
