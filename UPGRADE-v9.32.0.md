# RADIS 9.32.0 — Time-limited, machine-bound licensing (Microsoft-style activation)

A **licensing / activation** release, built to sit on top of the compiled image from 9.31.0. The product now
runs against a **signed license key** that is **time-limited** and **bound to the customer's machine**; when it
expires, is used on a different machine, or the clock is set backwards, RADIS drops into **reduced mode** until
it is re-activated. 9.32.0 contains 9.31.0.

This is the "like Microsoft product activation" behaviour: you issue a key for one machine and one term, and it
stops working outside that machine / term — and a customer cannot forge or edit one because it is signed with a
key only you hold.

## How it works

- A **license** is a small signed JSON document: `{customer, machine, issued, expires, grace_days, features, sig}`.
- You sign it with **your Ed25519 private key**. The server embeds only the **public** key, so a customer can
  neither forge a license nor edit the expiry / machine without the signature failing.
- Each license is **bound to one machine** by a stable fingerprint — the host's **NIC MAC addresses + machine-id
  + DMI product UUID**, hashed. A license issued for machine A will not run on machine B.
- Past **expiry** (plus an optional **grace** window) the product stops serving normally. A **clock set
  backwards** is detected and treated as tampering.
- With no license, there is a built-in **14-day trial** from first boot (set `RADIS_LICENSE_TRIAL_DAYS`).

### Reduced mode

When the license is expired / wrong-machine / missing-after-trial, a gate in front of the API returns `403
license_required` for `/api/*` — **except** health, the login flow and the license endpoints, so an admin can
still log in and activate. The console shell and login page stay reachable to show the activation screen.

## Issuing a license (vendor side — you)

```bash
# 1. ONE TIME: make your signing keypair. KEEP THE .private FILE SECRET — never ship it.
python3 tools/license-tool.py keygen --out radis-license-key
#   -> prints the PUBLIC key. Bake it into the image at build time:
#      docker build -f Dockerfile.compiled --build-arg RADIS_LICENSE_PUBKEY=<public key> ...
#      (or set RADIS_LICENSE_PUBKEY in .env, or replace _DEFAULT_PUBKEY_B64 in src/core/licensing.py)

# 2. On the CUSTOMER's server, get its machine fingerprint:
sudo bash scripts/radis-machine-id.sh          # prints the fingerprint, writes /opt/radis/license/machine
#   (or read it in the console: Administration → License, or GET /api/v1/license/machine)

# 3. Issue a license bound to that machine, valid for N days:
python3 tools/license-tool.py issue --key radis-license-key.private \
    --customer "Acme Corp" --machine <fingerprint> --days 365 --grace 7 --out license.json
```

Give `license.json` to the customer. A **floating** license (any machine) — omit `--machine`.

## Activating (customer side)

Either drop the file at `/opt/radis/license/license.json`, or upload it in the console:
**Administration → License → Activate**. Status shows live at `GET /api/v1/license`.

## Where it lives in the deployment

`docker-compose.yml` bind-mounts `./license` (i.e. `/opt/radis/license`) into the container at `/app/license`,
holding the activated `license.json`, the host `machine` fingerprint and the anti-rollback/trial state — so all
of it **survives a container recreate / update** (an update must not reset the trial or drop a license).

## Source protection (recap from 9.31.0, now complete)

Licensing is only as strong as the code it runs in, so use it with the **compiled image**
(`Dockerfile.compiled`): the server ships as native `.so` with no readable `.py`, so the license check cannot
simply be edited out of the source. In this release the one module that previously would not compile
(`api/v1/waf_api.py`) was fixed, so the compiled image now carries **no readable server source at all**.

**Honest limits.** This stops casual copying and running past the term, and forging/editing a license. It is
**not** DRM: someone with **root on the host** can still patch the compiled binary, spoof the machine
fingerprint, or read `.env`. It raises the bar a lot; it is not unbreakable.

## Config (all optional)

| Env | Default | Meaning |
|-----|---------|---------|
| `RADIS_LICENSE_PUBKEY` | baked-in key | your vendor public key (base64) |
| `RADIS_LICENSE_ENFORCE` | `1` | `0` turns enforcement off (monitor only) |
| `RADIS_LICENSE_TRIAL_DAYS` | `14` | trial length when no license is installed |

## Files

- `src/core/licensing.py` — evaluator (signature, machine binding, expiry/grace, trial, rollback).
- `src/api/v1/license_api.py` — `GET /api/v1/license` (public status), `/machine` + `/activate` (admin).
- `tools/license-tool.py` — vendor tool: `keygen`, `fingerprint`, `issue`.
- `scripts/radis-machine-id.sh` — host fingerprint helper (matches the server's computation byte-for-byte).

## Tested

- `src/tests/test_licensing9320.py` — 10 tests, all passing: active, expired, grace, machine-mismatch, trial,
  unlicensed, **forged-signature rejected**, **clock-rollback detected**, floating, blank-pubkey fallback, and
  **the shell fingerprint equals the Python fingerprint** (so a license bound on the host verifies in the
  container).

## Installing the update

```bash
cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.32.0.zip --yes
```

Your existing `.env` and database are kept. Enforcement is on by default with a 14-day trial, so nothing locks
immediately — install a license (or set `RADIS_LICENSE_ENFORCE=0`) before the trial ends.
