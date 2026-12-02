"""v9.32.0 - time-limited, machine-bound licensing (Microsoft-style product activation).

Proves the whole chain with a throwaway keypair: issue a signed license, and that core.licensing.evaluate()
returns the right status/allowed for every case - active, expired, grace, machine-mismatch, trial, unlicensed,
forged-signature, and a clock set backwards (rollback). Also that the shell helper scripts/radis-machine-id.sh
computes the SAME fingerprint as core.licensing (so a license bound on the host verifies in the container).

    cd src && python -m pytest tests/test_licensing9320.py -q
"""
import base64
import importlib
import json
import os
import shutil
import subprocess
import time
from datetime import datetime, timezone

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(SRC)


def _iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture
def lic_env(tmp_path, monkeypatch):
    """A keypair + isolated state/machine files, with core.licensing reloaded to read them."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    sk = Ed25519PrivateKey.generate()
    pub = base64.b64encode(sk.public_key().public_bytes_raw()).decode()

    state = tmp_path / "state"; state.mkdir()
    machine = tmp_path / "machine"
    fp = "a" * 64
    machine.write_text(fp + "\n")

    monkeypatch.setenv("RADIS_LICENSE_ENFORCE", "1")   # conftest turns it off suite-wide; test real enforcement here
    monkeypatch.setenv("RADIS_LICENSE_PUBKEY", pub)
    monkeypatch.setenv("RADIS_LICENSE_STATE_DIR", str(state))
    monkeypatch.setenv("RADIS_MACHINE_FILE", str(machine))
    monkeypatch.setenv("RADIS_LICENSE_TRIAL_DAYS", "14")
    monkeypatch.setenv("RADIS_LICENSE_FILE", str(tmp_path / "none.json"))

    import core.licensing as L
    importlib.reload(L)

    def issue(days, grace=0, machine_fp=fp, customer="Allatone Solutions Private Limited", features=None):
        now = int(time.time())
        body = {"v": 1, "customer": customer, "machine": (machine_fp or ""),
                "issued": _iso(now), "expires": _iso(now + days * 86400),
                "grace_days": grace, "features": features or ["*"]}
        can = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        body["sig"] = base64.b64encode(sk.sign(can)).decode()
        return body

    def write_license(doc, path=None):
        p = path or (tmp_path / "license.json")
        p.write_text(json.dumps(doc))
        monkeypatch.setenv("RADIS_LICENSE_FILE", str(p))
        return p

    def fresh_state():
        for f in state.glob(".license_state.json"):
            f.unlink()

    return type("Env", (), dict(L=L, fp=fp, issue=issue, write=write_license,
                                fresh=fresh_state, tmp=tmp_path, state=state))


def test_active_license_allows(lic_env):
    lic_env.write(lic_env.issue(365, grace=7))
    s = lic_env.L.evaluate()
    assert s.status == "active" and s.allowed and s.days_left == 365
    assert s.customer == "Allatone Solutions Private Limited"


def test_expired_license_blocks(lic_env):
    lic_env.write(lic_env.issue(-2, grace=0)); lic_env.fresh()
    s = lic_env.L.evaluate()
    assert s.status == "expired" and not s.allowed


def test_grace_period_allows_with_warning(lic_env):
    lic_env.write(lic_env.issue(-1, grace=5)); lic_env.fresh()
    s = lic_env.L.evaluate()
    assert s.status == "grace" and s.allowed and 0 < s.days_left <= 5


def test_wrong_machine_blocks(lic_env):
    lic_env.write(lic_env.issue(365, machine_fp="b" * 64)); lic_env.fresh()
    s = lic_env.L.evaluate()
    assert s.status == "machine_mismatch" and not s.allowed


def test_trial_then_unlicensed(lic_env, monkeypatch):
    lic_env.fresh()
    s = lic_env.L.evaluate()
    assert s.status == "trial" and s.allowed and s.days_left == 14
    monkeypatch.setenv("RADIS_LICENSE_TRIAL_DAYS", "0")
    lic_env.fresh()
    s = lic_env.L.evaluate()
    assert s.status == "unlicensed" and not s.allowed


def test_forged_signature_rejected(lic_env):
    doc = lic_env.issue(365)
    doc["expires"] = "2099-01-01T00:00:00Z"          # extend the term without re-signing
    lic_env.write(doc); lic_env.fresh()
    s = lic_env.L.evaluate()
    assert s.status == "invalid" and not s.allowed


def test_clock_rollback_detected(lic_env):
    lic_env.write(lic_env.issue(365)); lic_env.fresh()
    (lic_env.state / ".license_state.json").write_text(
        json.dumps({"first_seen": 1_000_000_000, "last_seen": 4_000_000_000}))
    s = lic_env.L.evaluate()
    assert s.tamper and not s.allowed


def test_floating_license_runs_anywhere(lic_env):
    lic_env.write(lic_env.issue(30, machine_fp="")); lic_env.fresh()   # no machine binding
    s = lic_env.L.evaluate()
    assert s.status == "active" and s.allowed


def test_blank_pubkey_env_falls_back_to_baked_key(lic_env, monkeypatch):
    """An empty RADIS_LICENSE_PUBKEY (compose default) must not disable verification."""
    monkeypatch.setenv("RADIS_LICENSE_PUBKEY", "")
    import core.licensing as L
    importlib.reload(L)
    assert L._pubkey() is not None          # uses _DEFAULT_PUBKEY_B64, does not raise


def test_shell_fingerprint_matches_python():
    """scripts/radis-machine-id.sh must produce the exact fingerprint core.licensing computes."""
    if not shutil.which("sha256sum"):
        pytest.skip("sha256sum required")
    env = {**os.environ}
    env.pop("RADIS_MACHINE_FILE", None)
    py = subprocess.run(
        ["python3", "-c", "import sys; sys.path.insert(0,'.'); from core.licensing import compute_local_fingerprint as f; print(f())"],
        cwd=SRC, env=env, capture_output=True, text=True)
    sh = subprocess.run(["bash", os.path.join(ROOT, "scripts", "radis-machine-id.sh"), "--print"],
                        env=env, capture_output=True, text=True)
    assert py.returncode == 0, py.stderr
    assert sh.returncode == 0, sh.stderr
    assert py.stdout.strip() == sh.stdout.strip() and len(py.stdout.strip()) == 64
