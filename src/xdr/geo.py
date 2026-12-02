"""
xdr/geo.py — IP → location, built for a dashboard that asks about hundreds of
IPs every few seconds.

Resolution order:
  1. in-memory cache (TTL 24 h, bounded)
  2. local MaxMind database if GEOIP_DB_PATH points at a GeoLite2-City.mmdb
     (no network, no rate limit — what production should use)
  3. freeipapi.com (utils/ip_locatior.py) as a fallback, at most
     MAX_LOOKUPS_PER_CALL new IPs per request so one busy agent cannot stall
     the dashboard; the rest resolve on later polls.

Private/reserved addresses return None immediately.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import threading
import time
from typing import Optional

from utils.ip_locatior import locate as _api_locate

TTL_SECONDS = 24 * 3600
NEGATIVE_TTL_SECONDS = 3600
MAX_CACHE = 50_000
MAX_LOOKUPS_PER_CALL = 25

_cache: dict[str, tuple[float, Optional[dict]]] = {}
_lock = threading.Lock()
_reader = None
_reader_checked = False


def is_public(ip: str) -> bool:
    try:
        p = ipaddress.ip_address(ip.strip())
    except (ValueError, AttributeError):
        return False
    return not (p.is_private or p.is_loopback or p.is_link_local or p.is_multicast
                or p.is_reserved or p.is_unspecified)


def _db_reader():
    global _reader, _reader_checked
    if _reader_checked:
        return _reader
    _reader_checked = True
    path = os.getenv("GEOIP_DB_PATH")
    if not path or not os.path.isfile(path):
        return None
    try:
        import geoip2.database  # optional dependency
        _reader = geoip2.database.Reader(path)
        print(f"[geo] using MaxMind database {path}")
    except Exception as e:  # noqa: BLE001
        print(f"[geo] GEOIP_DB_PATH set but unusable: {e}")
        _reader = None
    return _reader


def _db_locate(ip: str) -> Optional[dict]:
    r = _db_reader()
    if r is None:
        return None
    try:
        rec = r.city(ip)
    except Exception:  # noqa: BLE001
        return None
    if rec.location.latitude is None or rec.location.longitude is None:
        return None
    return {"lat": rec.location.latitude, "lng": rec.location.longitude,
            "city": rec.city.name, "region": rec.subdivisions.most_specific.name,
            "country": rec.country.iso_code}


def _get_cached(ip: str):
    with _lock:
        hit = _cache.get(ip)
    if not hit:
        return False, None
    exp, val = hit
    if exp < time.time():
        return False, None
    return True, val


def _put(ip: str, val: Optional[dict]):
    with _lock:
        if len(_cache) >= MAX_CACHE:
            for k in list(_cache)[: MAX_CACHE // 10]:
                _cache.pop(k, None)
        _cache[ip] = (time.time() + (TTL_SECONDS if val else NEGATIVE_TTL_SECONDS), val)


def locate_sync(ip: str, allow_network: bool = True) -> Optional[dict]:
    if not ip or not is_public(ip):
        return None
    ok, val = _get_cached(ip)
    if ok:
        return val
    val = _db_locate(ip)
    if val is None and allow_network:
        val = _api_locate(ip, timeout=4)
    if val is not None or allow_network:
        _put(ip, val)
    return val


async def locate_many(ips: list[str]) -> dict[str, Optional[dict]]:
    """Resolve a batch. Cached + database hits are free; network lookups are
    capped per call and run in threads so the event loop stays responsive."""
    out: dict[str, Optional[dict]] = {}
    pending: list[str] = []
    for ip in dict.fromkeys(i for i in ips if i):
        if not is_public(ip):
            out[ip] = None
            continue
        ok, val = _get_cached(ip)
        if ok:
            out[ip] = val
            continue
        val = _db_locate(ip)
        if val is not None:
            _put(ip, val)
            out[ip] = val
        else:
            pending.append(ip)

    if _db_reader() is None and pending:
        batch = pending[:MAX_LOOKUPS_PER_CALL]
        loop = asyncio.get_running_loop()
        results = await asyncio.gather(*(loop.run_in_executor(None, locate_sync, ip) for ip in batch),
                                       return_exceptions=True)
        for ip, res in zip(batch, results):
            out[ip] = None if isinstance(res, Exception) else res
        for ip in pending[MAX_LOOKUPS_PER_CALL:]:
            out[ip] = None  # resolves on a later poll
    else:
        for ip in pending:
            out[ip] = None
    return out


def preload(entries: dict[str, dict]) -> None:
    """Warm the cache with known coordinates (demo seed, air-gapped sites)."""
    for ip, val in entries.items():
        _put(ip, val)


def cache_stats() -> dict:
    with _lock:
        return {"entries": len(_cache), "database": bool(_db_reader())}
