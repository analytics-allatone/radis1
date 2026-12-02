#!/usr/bin/env python3
"""RADIS backup encryption (v9.3): AES-256-GCM in chunks - file format GLXENC1.

This file exists three times, byte for byte the same (a test checks it):
    src/backup/cryptfile.py              the server (RADIS self-backup)
    agent/collectors/backup_crypt.py     the agent (database / application server backups)
    tools/backup-decrypt.py              the restore tool you run by hand

Format: a 32-byte header  b"GLXENC1\\n" | key id (16 ASCII hex) | chunk size (uint32 BE) | nonce prefix (4 random bytes)
then the chunks: every plaintext chunk of `chunk size` bytes (the last one shorter, an empty file one empty chunk)
is sealed with AES-256-GCM, nonce = nonce prefix + chunk index (uint64 BE), associated data = header + chunk
index (uint64 BE) + final flag (1 byte), so chunks cannot be reordered, dropped or the file truncated
without decryption failing. Each sealed chunk is its plaintext length + 16 bytes (GCM tag).
The key is 32 random bytes, kept by RADIS (Fernet-encrypted) and shown once as base64; the key id is the
first 8 bytes of SHA-256(key) in hex.

Restore (Linux - bash, or Windows - PowerShell with Python 3.8+ and `pip install cryptography`):
    python3 backup-decrypt.py decrypt --key-file policy-<id>.key  backup.enc  backup.out
"""
from __future__ import annotations

import base64
import hashlib
import os
import struct
import sys

MAGIC = b"GLXENC1\n"
HEADER_LEN = 32
CHUNK = 4 * 1024 * 1024
TAG = 16


class CryptError(Exception):
    """Wrong key, damaged or truncated file - the message says which."""


def new_key() -> bytes:
    return os.urandom(32)


def key_id(key: bytes) -> str:
    return hashlib.sha256(key).digest()[:8].hex()


def load_key(text: str) -> bytes:
    """A key as shown by RADIS (base64, optionally with the 'GLXKEY1:' prefix and a key id comment)."""
    t = (text or "").strip().splitlines()
    line = next((x.strip() for x in t if x.strip() and not x.strip().startswith("#")), "")
    if line.startswith("GLXKEY1:"):
        line = line[len("GLXKEY1:"):]
    try:
        key = base64.b64decode(line, validate=True)
    except Exception:  # noqa: BLE001
        raise CryptError("the key is not valid base64") from None
    if len(key) != 32:
        raise CryptError("the key must be 32 bytes (AES-256)")
    return key


def _aes(key: bytes):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise CryptError("the Python package 'cryptography' is required (pip install cryptography)") from None
    return AESGCM(key)


def header(key: bytes, chunk: int = CHUNK, prefix: bytes | None = None) -> bytes:
    prefix = prefix if prefix is not None else os.urandom(4)
    return MAGIC + key_id(key).encode("ascii") + struct.pack(">I", chunk) + prefix


def encrypt_stream(src, dst, key: bytes, chunk: int = CHUNK) -> dict:
    """Encrypt file object src into dst. Returns {bytes_in, bytes_out, sha256 (of the ciphertext)}."""
    aes = _aes(key)
    hdr = header(key, chunk)
    prefix = hdr[28:32]
    out_hash = hashlib.sha256(hdr)
    dst.write(hdr)
    n_in, n_out, idx = 0, len(hdr), 0
    cur = src.read(chunk)
    while True:
        nxt = src.read(chunk) if len(cur) == chunk else b""
        final = not nxt
        aad = hdr + struct.pack(">QB", idx, 1 if final else 0)
        ct = aes.encrypt(prefix + struct.pack(">Q", idx), cur, aad)
        dst.write(ct)
        out_hash.update(ct)
        n_in += len(cur)
        n_out += len(ct)
        if final:
            break
        cur, idx = nxt, idx + 1
    return {"bytes_in": n_in, "bytes_out": n_out, "sha256": out_hash.hexdigest()}


def decrypt_stream(src, dst, key: bytes) -> dict:
    hdr = src.read(HEADER_LEN)
    if len(hdr) < HEADER_LEN or not hdr.startswith(MAGIC):
        raise CryptError("not a RADIS encrypted backup (GLXENC1 header missing)")
    kid = hdr[8:24].decode("ascii", "replace")
    if kid != key_id(key):
        raise CryptError(f"wrong key: the file was encrypted with key id {kid}, this key is {key_id(key)}")
    chunk = struct.unpack(">I", hdr[24:28])[0]
    prefix = hdr[28:32]
    aes = _aes(key)
    idx, n = 0, 0
    block = src.read(chunk + TAG)
    while True:
        if len(block) < TAG:
            raise CryptError("the file is truncated (a chunk is shorter than its tag)")
        nxt = src.read(chunk + TAG) if len(block) == chunk + TAG else b""
        final = not nxt
        aad = hdr + struct.pack(">QB", idx, 1 if final else 0)
        try:
            pt = aes.decrypt(prefix + struct.pack(">Q", idx), block, aad)
        except Exception:  # noqa: BLE001 - InvalidTag
            raise CryptError(f"chunk {idx} failed authentication: the file is damaged or truncated") from None
        dst.write(pt)
        n += len(pt)
        if final:
            break
        block, idx = nxt, idx + 1
    return {"bytes_out": n, "key_id": kid}


def encrypt_file(path_in: str, path_out: str, key: bytes, chunk: int = CHUNK) -> dict:
    with open(path_in, "rb") as a, open(path_out, "wb") as b:
        return encrypt_stream(a, b, key, chunk)


def decrypt_file(path_in: str, path_out: str, key: bytes) -> dict:
    with open(path_in, "rb") as a, open(path_out, "wb") as b:
        return decrypt_stream(a, b, key)


def _main(argv: list[str]) -> int:
    import argparse
    p = argparse.ArgumentParser(description="Decrypt (or encrypt) a RADIS backup (GLXENC1, AES-256-GCM).")
    p.add_argument("action", choices=["decrypt", "encrypt", "key-id"])
    p.add_argument("--key-file", required=True, help="the .key file downloaded from RADIS (base64)")
    p.add_argument("input", nargs="?")
    p.add_argument("output", nargs="?")
    a = p.parse_args(argv)
    with open(a.key_file, "r", encoding="ascii", errors="replace") as fh:
        key = load_key(fh.read())
    if a.action == "key-id":
        print(key_id(key))
        return 0
    if not a.input or not a.output:
        p.error("input and output files are required")
    try:
        if a.action == "decrypt":
            r = decrypt_file(a.input, a.output, key)
            print(f"decrypted {r['bytes_out']} bytes to {a.output} (key id {r['key_id']})")
        else:
            r = encrypt_file(a.input, a.output, key)
            print(f"encrypted {r['bytes_in']} bytes to {a.output}")
    except CryptError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        try:
            os.remove(a.output)
        except OSError:
            pass
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
