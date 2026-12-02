"""v9.32.0 — time-limited, machine-bound licensing (like a Microsoft product key).

A license is a small JSON file signed by the vendor's Ed25519 private key. The server embeds only the
PUBLIC key, so a customer cannot forge one or edit the expiry / machine. Each license is bound to one
machine (a stable host fingerprint) and carries an expiry; past it — plus an optional grace window — the
product drops into reduced mode (see the license gate in main.py). A clock set backwards is detected and
treated as tampering.

What this protects and what it does not: it stops casual copying to another machine and running past the
paid term. It is not DRM — someone with root on the host can still patch the (compiled) binary or spoof the
fingerprint. Shipping the server as a compiled image (Dockerfile.compiled) is what makes this hard to patch
out; the two features are meant to be used together.

Vendor tooling to make keys and issue licenses: tools/license-tool.py. Host fingerprint helper for the
operator: scripts/radis-machine-id.sh.
"""
from __future__ import annotations

import base64
import glob
import hashlib
import json
import os
import time
from dataclasses import dataclass, asdict
from datetime import datetime, timezone

# ── vendor public key ────────────────────────────────────────────────────────
# Default public key baked into the build. Override with RADIS_LICENSE_PUBKEY (base64 raw 32 bytes) to use
# your own keypair — then re-issue licenses with the matching private key. The private key is NEVER here.
_DEFAULT_PUBKEY_B64 = "lX/ez69QJdPwaZMVdL721vOLQQz6U50xpGz8cFTyfWA="

LICENSE_SCHEMA = 1
_SKEW = 120  # seconds of allowed clock jitter before a backwards clock is called tampering

# where to find things (overridable for tests / bare-metal). Read at call time, not import time, so a license
# dropped onto the host after boot is found on the next refresh() and tests can point them at a temp tree.
def _machine_file() -> str:
    return os.environ.get("RADIS_MACHINE_FILE", "/app/hostcfg/machine")


def _state_dir() -> str:
    return os.environ.get("RADIS_LICENSE_STATE_DIR", "/app/data")


def _license_candidates() -> list[str]:
    return [
        os.environ.get("RADIS_LICENSE_FILE", ""),
        os.path.join(_state_dir(), "license.json"),
        "/app/hostcfg/license.json",
    ]


def _now() -> int:
    return int(time.time())


def _iso(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(s: str) -> int:
    s = (s or "").strip().replace("Z", "+00:00")
    return int(datetime.fromisoformat(s).timestamp())


# ── machine fingerprint ──────────────────────────────────────────────────────
def _local_macs() -> list[str]:
    macs = []
    for p in sorted(glob.glob("/sys/class/net/*/address")):
        iface = p.split("/")[-2]
        if iface == "lo" or iface.startswith(("veth", "docker", "br-", "virbr")):
            continue
        try:
            with open(p) as fh:
                mac = fh.read().strip().lower()
        except OSError:
            continue
        if mac and mac != "00:00:00:00:00:00":
            macs.append(mac)
    return sorted(set(macs))


def _read_first(*paths: str) -> str:
    for p in paths:
        try:
            with open(p) as fh:
                v = fh.read().strip()
            if v:
                return v
        except OSError:
            continue
    return ""


def compute_local_fingerprint() -> str:
    """The host fingerprint from this machine's own hardware: NIC MACs + machine-id + DMI product UUID.
    Used by the host helper script and on bare-metal. In Docker the container's NICs are not the host's,
    so the server reads a host-provided fingerprint file instead (see machine_fingerprint)."""
    parts = _local_macs()
    mid = _read_first("/etc/machine-id", "/var/lib/dbus/machine-id")
    uuid = _read_first("/sys/class/dmi/id/product_uuid")
    blob = "|".join(["mac:" + ",".join(parts), "mid:" + mid, "uuid:" + uuid])
    return hashlib.sha256(blob.encode()).hexdigest()


def machine_fingerprint() -> str:
    """The fingerprint this server checks the license against. Prefers the host-provided file (written by
    scripts/radis-machine-id.sh and bind-mounted in), so a license survives container restarts; falls back
    to the local hardware fingerprint when there is no file (bare-metal / PyInstaller)."""
    v = _read_first(_machine_file())
    if v:
        # accept either a raw fingerprint or a "fp=<hex>" line
        return v.split("=", 1)[1].strip() if v.startswith("fp=") else v.strip()
    return compute_local_fingerprint()


# ── signature ────────────────────────────────────────────────────────────────
def _pubkey():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    # an empty env override (set but blank, e.g. RADIS_LICENSE_PUBKEY=${...:-} in compose) falls back to the
    # key baked into the build, so a blank value never disables verification.
    b64 = (os.environ.get("RADIS_LICENSE_PUBKEY") or "").strip() or _DEFAULT_PUBKEY_B64
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(b64))


def canonical_payload(lic: dict) -> bytes:
    """The exact bytes that are signed / verified: the license without its `sig`, keys sorted, compact."""
    body = {k: v for k, v in lic.items() if k != "sig"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def verify_signature(lic: dict) -> bool:
    from cryptography.exceptions import InvalidSignature
    sig_b64 = lic.get("sig")
    if not sig_b64:
        return False
    try:
        _pubkey().verify(base64.b64decode(sig_b64), canonical_payload(lic))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# ── persisted state (first-seen for the trial clock, last-seen for rollback) ──
def _state_path() -> str:
    return os.path.join(_state_dir(), ".license_state.json")


def _load_state() -> dict:
    try:
        with open(_state_path()) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _save_state(st: dict) -> None:
    try:
        os.makedirs(_state_dir(), exist_ok=True)
        tmp = _state_path() + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(st, fh)
        os.replace(tmp, _state_path())
    except OSError:
        pass


# ── evaluation ───────────────────────────────────────────────────────────────
@dataclass
class LicenseState:
    status: str          # active | trial | grace | expired | unlicensed | machine_mismatch | invalid
    allowed: bool        # may the product serve normally?
    reason: str          # human-readable one-liner (shown in the console banner)
    customer: str | None = None
    expires: str | None = None
    days_left: int | None = None
    machine: str | None = None          # this host's fingerprint (so the operator can read it off)
    licensed_machine: str | None = None
    features: list | None = None
    tamper: bool = False

    def public(self) -> dict:
        d = asdict(self)
        # never leak the full licensed fingerprint to unauthenticated callers; short prefix is enough to match
        if d.get("licensed_machine"):
            d["licensed_machine"] = d["licensed_machine"][:12] + "…"
        if d.get("machine"):
            d["machine_short"] = d["machine"][:12] + "…"
        return d


def _find_license_file() -> str | None:
    for p in _license_candidates():
        if p and os.path.isfile(p):
            return p
    return None


def _load_license() -> dict | None:
    p = _find_license_file()
    if not p:
        return None
    try:
        with open(p) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {"__parse_error__": True}


def _enforced() -> bool:
    return os.environ.get("RADIS_LICENSE_ENFORCE", "1") != "0"


def _trial_days() -> int:
    try:
        return max(0, int(os.environ.get("RADIS_LICENSE_TRIAL_DAYS", "14")))
    except ValueError:
        return 14


def evaluate(now: int | None = None) -> LicenseState:
    """Work out the current license status. Also advances the rollback clock and the trial first-seen stamp."""
    now = now or _now()
    fp = machine_fingerprint()

    # rollback guard: if the clock is now well behind the last time we ran, flag tampering
    st = _load_state()
    last = int(st.get("last_seen", 0))
    tamper = bool(last and now + _SKEW < last)
    first = int(st.get("first_seen", 0)) or now
    st.update(first_seen=first, last_seen=max(last, now))
    _save_state(st)

    def finish(state: LicenseState) -> LicenseState:
        if not _enforced():
            state.allowed = True
            state.reason = state.reason + " (enforcement off)" if "enforcement off" not in state.reason else state.reason
        return state

    lic = _load_license()

    # no license → built-in trial from first boot, then blocked
    if lic is None:
        used = max(0, (now - first) // 86400)
        left = _trial_days() - used
        if left > 0:
            return finish(LicenseState("trial", True,
                                       f"Unlicensed — trial, {left} day(s) left. Activate under Administration → License.",
                                       machine=fp, days_left=left, tamper=tamper))
        return finish(LicenseState("unlicensed", False,
                                   "No license installed and the trial has ended. Activate under Administration → License.",
                                   machine=fp, days_left=0, tamper=tamper))

    if lic.get("__parse_error__") or not isinstance(lic, dict) or "sig" not in lic:
        return finish(LicenseState("invalid", False, "License file is unreadable or not signed.", machine=fp, tamper=tamper))

    if not verify_signature(lic):
        return finish(LicenseState("invalid", False, "License signature is not valid for this build.", machine=fp, tamper=tamper))

    customer = lic.get("customer")
    features = lic.get("features") or ["*"]
    licensed_machine = (lic.get("machine") or "").strip()
    try:
        exp = _parse_iso(lic["expires"])
    except (KeyError, ValueError):
        return finish(LicenseState("invalid", False, "License has no valid expiry.", machine=fp,
                                   customer=customer, tamper=tamper))

    # machine binding (empty machine in the license = not bound, any host)
    if licensed_machine and licensed_machine != fp:
        return finish(LicenseState("machine_mismatch", False,
                                   "This license is issued for a different machine.", machine=fp,
                                   customer=customer, expires=_iso(exp), licensed_machine=licensed_machine,
                                   features=features, tamper=tamper))

    days_left = (exp - now) // 86400
    base = dict(customer=customer, expires=_iso(exp), machine=fp, licensed_machine=licensed_machine or None,
                features=features, days_left=int(days_left), tamper=tamper)

    if tamper:
        return finish(LicenseState("expired", False,
                                   "System clock was set backwards — the license cannot be verified.", **base))

    if now <= exp:
        return finish(LicenseState("active", True,
                                   f"Licensed to {customer}. {int(days_left)} day(s) left.", **base))

    # expired — optional grace window
    try:
        grace = max(0, int(lic.get("grace_days", 0)))
    except (TypeError, ValueError):
        grace = 0
    over = (now - exp) // 86400
    if over < grace:
        base["days_left"] = int(grace - over)
        return finish(LicenseState("grace", True,
                                   f"License expired — grace period, {grace - over} day(s) left. Renew now.", **base))
    base["days_left"] = 0
    return finish(LicenseState("expired", False, "License has expired. Renew to restore full access.", **base))


# ── request gate ─────────────────────────────────────────────────────────────
# Paths that stay reachable even in reduced mode: everything outside /api (the SPA, static assets, login
# page) plus health, the license endpoints, the login flow and /me (so the console shell can load and show
# the activation screen).
PUBLIC_PREFIXES = ("/api/health", "/healthCheck", "/api/v1/license", "/api/v1/auth/", "/api/v1/me")


def is_public_path(path: str) -> bool:
    return (not path.startswith("/api")) or path.startswith(PUBLIC_PREFIXES)


# ── cached state for the request gate ────────────────────────────────────────
_cached: LicenseState | None = None


def current() -> LicenseState:
    global _cached
    if _cached is None:
        _cached = evaluate()
    return _cached


def refresh() -> LicenseState:
    global _cached
    _cached = evaluate()
    return _cached


def install_license(text: str) -> LicenseState:
    """Validate a license document and, if it is well-formed and signed, write it to the state dir and
    refresh. Raises ValueError with a reason the console can show if it is not acceptable."""
    try:
        lic = json.loads(text)
    except ValueError:
        raise ValueError("Not valid JSON.")
    if not isinstance(lic, dict) or "sig" not in lic:
        raise ValueError("Missing signature — this is not a RADIS license file.")
    if not verify_signature(lic):
        raise ValueError("Signature is not valid for this build's key.")
    os.makedirs(_state_dir(), exist_ok=True)
    dest = os.path.join(_state_dir(), "license.json")
    tmp = dest + ".tmp"
    with open(tmp, "w") as fh:
        fh.write(text)
    os.replace(tmp, dest)
    return refresh()
