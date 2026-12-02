"""The AvConnector interface every vendor implements (v9.1).

A connector is built from the stored credentials + non-secret config and an
optional httpx.AsyncClient (tests pass one with a MockTransport). Every method
that the vendor does not offer, or that RADIS could not verify against the
vendor's published API, raises Unsupported with the reason — the API and the
console show that reason instead of guessing silently.

Capabilities (CAPS) say what a connector can do; the UI shows them per card
and the fan-out only pushes a block kind to connectors that list it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

import httpx

CAPS = ("detections", "block_hash", "block_ip", "block_domain", "block_url", "unblock", "isolate",
        "scan", "quarantine", "exclusions", "policies", "hosts")
CAP_LABEL = {
    "detections": "read detections", "block_hash": "block file hash", "block_ip": "block IP",
    "block_domain": "block domain", "block_url": "block URL", "unblock": "remove indicators",
    "isolate": "isolate / release host", "scan": "start scan", "quarantine": "quarantine status",
    "exclusions": "exclusions", "policies": "policies", "hosts": "host inventory",
}
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_SHA1 = re.compile(r"^[0-9a-fA-F]{40}$")


class AvError(Exception):
    """A vendor call failed (HTTP status, vendor message). Never carries a secret."""

    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.status = status


class Unsupported(AvError):
    """The vendor (or this connector) cannot do this; `reason` says why."""

    def __init__(self, reason: str):
        super().__init__(reason, None)
        self.reason = reason


@dataclass
class Detection:
    vendor_id: str
    ts: datetime
    host: Optional[str] = None
    host_id: Optional[str] = None
    user: Optional[str] = None
    file: Optional[str] = None
    sha256: Optional[str] = None
    sha1: Optional[str] = None
    threat: Optional[str] = None
    severity: int = 3                         # 1 info … 5 critical
    action: Optional[str] = None
    status: Optional[str] = None
    raw: dict = field(default_factory=dict)


@dataclass
class Host:
    id: str
    hostname: Optional[str] = None
    mac: Optional[str] = None
    ips: list = field(default_factory=list)
    os: Optional[str] = None
    last_seen: Optional[datetime] = None
    isolated: Optional[bool] = None
    raw: dict = field(default_factory=dict)


@dataclass
class PushResult:
    ok: bool
    ref: Optional[str] = None                 # vendor indicator id
    detail: Optional[str] = None


def norm_sha256(v: Optional[str]) -> str:
    s = (v or "").strip().lower()
    if not _SHA256.match(s):
        raise AvError("a sha256 (64 hex characters) is required", 400)
    return s


def is_sha1(v: Optional[str]) -> bool:
    return bool(v and _SHA1.match(v.strip()))


def utc(ts) -> Optional[datetime]:
    """Vendor timestamps → aware UTC datetime (ISO strings, epoch seconds/ms, datetimes)."""
    if ts in (None, ""):
        return None
    if isinstance(ts, datetime):
        return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    if isinstance(ts, (int, float)):
        if ts > 1e12:
            ts = ts / 1000.0
        return datetime.fromtimestamp(ts, timezone.utc)
    s = str(ts).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    # trim sub-microsecond digits (MDE gives 7)
    m = re.match(r"^(.*\.\d{6})\d+(.*)$", s)
    if m:
        s = m.group(1) + m.group(2)
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        try:
            return datetime.fromtimestamp(float(s), timezone.utc)
        except ValueError:
            return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def severity_from(label, mapping: dict, default: int = 3) -> int:
    if label is None:
        return default
    return int(mapping.get(str(label).strip().lower(), default))


def trim(raw: Any, limit: int = 60) -> dict:
    """Keep the vendor record readable in the DB: top-level scalars and short lists only."""
    if not isinstance(raw, dict):
        return {"value": str(raw)[:500]}
    out = {}
    for k, v in list(raw.items())[:limit]:
        if isinstance(v, (str, int, float, bool)) or v is None:
            out[k] = v if not isinstance(v, str) else v[:500]
        elif isinstance(v, (list, dict)):
            try:
                import json
                s = json.dumps(v)
            except (TypeError, ValueError):
                s = str(v)
            out[k] = v if len(s) <= 2000 else s[:2000] + "…"
    return out


class AvConnector:
    """Base class. Subclasses set vendor/label/caps and implement what the vendor offers."""

    vendor = "base"
    label = "Antivirus"
    caps: frozenset = frozenset()
    # every vendor call is bounded: the sync loop and the console must never hang on a vendor
    timeout = 20.0

    def __init__(self, creds: dict, config: dict, client: Optional[httpx.AsyncClient] = None):
        self.creds = dict(creds or {})
        self.config = dict(config or {})
        self._client = client
        self._own_client = client is None

    # ── plumbing ─────────────────────────────────────────────────────────
    def client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self.timeout, verify=bool(self.config.get("verify_tls", True)))
        return self._client

    async def close(self):
        if self._own_client and self._client is not None:
            try:
                await self._client.aclose()
            except Exception:  # noqa: BLE001
                pass
            self._client = None

    def can(self, cap: str) -> bool:
        return cap in self.caps

    def unsupported(self, what: str) -> Unsupported:
        return Unsupported(f"{self.label} does not support {what} through its API as documented — do it in the vendor console")

    @staticmethod
    def _err(r: httpx.Response, what: str) -> AvError:
        text = ""
        try:
            body = r.json()
            text = (body.get("error_description") or body.get("message") or body.get("error")
                    or (body.get("errors") or [{}])[0].get("message") if isinstance(body, dict) else "") or ""
            if isinstance(text, dict):
                text = text.get("message") or str(text)
        except Exception:  # noqa: BLE001
            text = (r.text or "")[:200]
        hint = {401: "authentication failed — check the credentials", 403: "the API credentials lack the permission for this",
                404: "not found", 429: "the vendor is rate-limiting these calls"}.get(r.status_code, "")
        return AvError(f"{what}: HTTP {r.status_code}" + (f" — {hint}" if hint else "") + (f" ({str(text)[:200]})" if text else ""),
                       r.status_code)

    # ── the interface ────────────────────────────────────────────────────
    async def test(self) -> str:
        """Authenticate and make one harmless read. Returns a short success text."""
        raise self.unsupported("a connection test")

    async def detections(self, since: Optional[datetime]) -> list[Detection]:
        raise self.unsupported("reading detections")

    async def hosts(self) -> list[Host]:
        raise self.unsupported("listing hosts")

    async def find_host(self, hostname: Optional[str] = None, mac: Optional[str] = None,
                        host_id: Optional[str] = None) -> Optional[Host]:
        """Default: scan hosts(); vendors with a search API override it."""
        for h in await self.hosts():
            if host_id and h.id == host_id:
                return h
            if hostname and (h.hostname or "").split(".")[0].lower() == hostname.split(".")[0].lower():
                return h
            if mac and h.mac and norm_mac(h.mac) == norm_mac(mac):
                return h
        return None

    async def block_hash(self, sha256: str, note: str) -> PushResult:
        raise self.unsupported("blocking a file hash")

    async def block_ip(self, ip: str, note: str) -> PushResult:
        raise self.unsupported("blocking an IP address")

    async def block_domain(self, domain: str, note: str) -> PushResult:
        raise self.unsupported("blocking a domain")

    async def block_url(self, url: str, note: str) -> PushResult:
        raise self.unsupported("blocking a URL")

    async def unblock(self, kind: str, value: str, ref: Optional[str]) -> PushResult:
        raise self.unsupported("removing an indicator")

    async def isolate_host(self, host: Host, note: str) -> PushResult:
        raise self.unsupported("host isolation")

    async def unisolate_host(self, host: Host, note: str) -> PushResult:
        raise self.unsupported("releasing a host from isolation")

    async def scan(self, host: Host, path: Optional[str] = None) -> PushResult:
        raise self.unsupported("starting a scan")

    async def quarantine_status(self, host: Optional[Host] = None) -> list[dict]:
        raise self.unsupported("reading the quarantine")

    async def exclusions_add(self, host: Optional[Host], path: str) -> PushResult:
        raise self.unsupported("adding an exclusion")

    async def exclusions_remove(self, host: Optional[Host], path: str) -> PushResult:
        raise self.unsupported("removing an exclusion")

    async def policies(self) -> list[dict]:
        raise self.unsupported("reading policies")


def norm_mac(mac: Optional[str]) -> str:
    return re.sub(r"[^0-9a-f]", "", (mac or "").lower())
