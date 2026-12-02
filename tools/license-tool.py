#!/usr/bin/env python3
"""v9.32.0 — RADIS vendor license tool. Make a keypair once, then issue time-limited, machine-bound licenses.

  # 1. ONE TIME: make your signing keypair. Keep the private key SECRET (never ship it).
  python3 tools/license-tool.py keygen --out radis-license-key
  #   -> writes radis-license-key.private (secret) and prints the PUBLIC key to bake into the build
  #      (set RADIS_LICENSE_PUBKEY, or replace _DEFAULT_PUBKEY_B64 in src/core/licensing.py).

  # 2. Get the target server's fingerprint (run scripts/radis-machine-id.sh on that server, or read it in
  #    the console under Administration -> License, or GET /api/v1/license/machine).

  # 3. Issue a license for that machine, valid for N days:
  python3 tools/license-tool.py issue --key radis-license-key.private \
      --customer "Allatone Solutions Private Limited" --machine <fingerprint> --days 365 --grace 7 \
      --out license.json
  #   -> give license.json to the customer; they drop it at /opt/radis/license.json or upload it in the console.

  # Optional: a floating (not machine-bound) license — omit --machine.
"""
import argparse
import base64
import json
import sys
import time
from datetime import datetime, timezone

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
except ImportError:
    sys.exit("pip install cryptography")

SCHEMA = 1


def _canon(lic: dict) -> bytes:
    body = {k: v for k, v in lic.items() if k != "sig"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _iso(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def cmd_keygen(a):
    sk = Ed25519PrivateKey.generate()
    priv = base64.b64encode(sk.private_bytes_raw()).decode()
    pub = base64.b64encode(sk.public_key().public_bytes_raw()).decode()
    with open(a.out + ".private", "w") as fh:
        fh.write(priv + "\n")
    with open(a.out + ".public", "w") as fh:
        fh.write(pub + "\n")
    print(f"private key -> {a.out}.private   (KEEP SECRET — anyone with this can mint licenses)")
    print(f"public  key -> {a.out}.public")
    print()
    print("Bake this PUBLIC key into the build (RADIS_LICENSE_PUBKEY env, or _DEFAULT_PUBKEY_B64 in")
    print("src/core/licensing.py):")
    print(f"  {pub}")


def cmd_fingerprint(a):
    sys.path.insert(0, "src")
    from core.licensing import compute_local_fingerprint
    print(compute_local_fingerprint())


def cmd_issue(a):
    with open(a.key) as fh:
        sk = Ed25519PrivateKey.from_private_bytes(base64.b64decode(fh.read().strip()))
    now = int(time.time())
    exp = now + a.days * 86400
    lic = {
        "v": SCHEMA,
        "customer": a.customer,
        "machine": (a.machine or "").strip(),
        "issued": _iso(now),
        "expires": _iso(exp),
        "grace_days": a.grace,
        "features": a.features.split(",") if a.features else ["*"],
    }
    lic["sig"] = base64.b64encode(sk.sign(_canon(lic))).decode()
    out = json.dumps(lic, indent=2)
    if a.out:
        with open(a.out, "w") as fh:
            fh.write(out + "\n")
        print(f"license -> {a.out}")
        print(f"  customer : {a.customer}")
        print(f"  machine  : {a.machine or '(floating — any machine)'}")
        print(f"  expires  : {_iso(exp)}  ({a.days} days, grace {a.grace})")
    else:
        print(out)


def main():
    p = argparse.ArgumentParser(description="RADIS license tool")
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("keygen", help="make a signing keypair (do this once)")
    g.add_argument("--out", default="radis-license-key")
    g.set_defaults(fn=cmd_keygen)

    f = sub.add_parser("fingerprint", help="print THIS machine's fingerprint")
    f.set_defaults(fn=cmd_fingerprint)

    i = sub.add_parser("issue", help="issue a signed license")
    i.add_argument("--key", required=True, help="path to the .private key from keygen")
    i.add_argument("--customer", required=True)
    i.add_argument("--machine", default="", help="target fingerprint; omit for a floating license")
    i.add_argument("--days", type=int, required=True)
    i.add_argument("--grace", type=int, default=0, help="extra days of reduced-warning access after expiry")
    i.add_argument("--features", default="", help="comma list; default '*'")
    i.add_argument("--out", default="", help="write here; default stdout")
    i.set_defaults(fn=cmd_issue)

    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
