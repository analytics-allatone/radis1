"""VAPT limits and switches, read from the environment (all optional).

VAPT_MAX_CONCURRENT_SCANS   scans running at once in the API process         (default 2)
VAPT_MAX_RPS                HTTP requests per second against one target       (default 5)
VAPT_MAX_REQUESTS           HTTP requests per scan                             (default 400)
VAPT_MAX_SCAN_SECONDS       hard cap on one scan's duration                    (default 600)
VAPT_SCAN_COOLDOWN_SECONDS  minimum gap between two scans of the same target   (default 120)
VAPT_REQUEST_TIMEOUT        seconds per HTTP request / TLS handshake           (default 10)
VAPT_VERIFY_TTL_DAYS        token-file / DNS verification stays valid          (default 30)
VAPT_EXTRA_CA_FILE          PEM bundle of extra CAs to trust (internal PKI)     (default none)
VAPT_ALLOW_LOOPBACK         allow loopback / link-local targets (lab only)     (default false)
"""
from __future__ import annotations

import os


def _int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        v = int(str(os.getenv(name, "")).strip() or default)
    except ValueError:
        v = default
    return max(lo, min(hi, v))


def _bool(name: str, default: bool = False) -> bool:
    v = str(os.getenv(name, "")).strip().lower()
    if not v:
        return default
    return v in ("1", "true", "yes", "on")


class _Cfg:
    @property
    def max_concurrent(self) -> int:
        return _int("VAPT_MAX_CONCURRENT_SCANS", 2, 1, 10)

    @property
    def max_rps(self) -> int:
        return _int("VAPT_MAX_RPS", 5, 1, 20)

    @property
    def max_requests(self) -> int:
        return _int("VAPT_MAX_REQUESTS", 400, 50, 2000)

    @property
    def max_scan_seconds(self) -> int:
        return _int("VAPT_MAX_SCAN_SECONDS", 600, 60, 3600)

    @property
    def cooldown_seconds(self) -> int:
        return _int("VAPT_SCAN_COOLDOWN_SECONDS", 120, 0, 86400)

    @property
    def request_timeout(self) -> int:
        return _int("VAPT_REQUEST_TIMEOUT", 10, 2, 60)

    @property
    def verify_ttl_days(self) -> int:
        return _int("VAPT_VERIFY_TTL_DAYS", 30, 1, 365)

    @property
    def extra_ca_file(self) -> str | None:
        p = (os.getenv("VAPT_EXTRA_CA_FILE") or "").strip()
        return p if p and os.path.isfile(p) else None

    @property
    def allow_loopback(self) -> bool:
        return _bool("VAPT_ALLOW_LOOPBACK", False)

    def public(self) -> dict:
        return {"max_concurrent": self.max_concurrent, "max_rps": self.max_rps,
                "max_requests": self.max_requests, "max_scan_seconds": self.max_scan_seconds,
                "cooldown_seconds": self.cooldown_seconds, "verify_ttl_days": self.verify_ttl_days,
                "extra_ca": bool(self.extra_ca_file)}


cfg = _Cfg()

USER_AGENT = "GuardLynx-VAPT/8.8 (+authorised baseline assessment)"
