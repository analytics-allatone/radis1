"""
waf_engine/geo_fill.py — country for WAF events when the gateway sent none (v8.8).

The gateway tags each request with the GeoLite2 country when it has the database.
Without it (or for addresses the database does not know) events arrived with an
empty or "-" country and the console showed "??". The server now fills the gap
with the lookup XDR already uses (xdr/geo.py: bounded in-memory cache → local
GeoLite2-City database when GEOIP_DB_PATH is set → freeipapi.com online fallback,
at most 25 network lookups per call):

  * ingest: cache / local-database hits are applied inline (no network, no delay);
    the remaining public IPs are queued and a single background worker resolves
    them in small batches and updates the rows still without a country, so the
    ingest request never waits on the network;
  * backfill: the same for events already stored (POST /waf/events/geo-backfill or
    `python -m waf_engine.geo_fill --backfill`).

Private and reserved addresses have no country and stay NULL ("Unknown").
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Optional

from xdr import geo

ISO = re.compile(r"^[A-Z]{2}$")
NOT_COUNTRIES = {"XX", "ZZ", "AA", "QM", "QN", "QO", "QP", "QQ", "QR", "QS", "QT", "QU", "QV", "QW", "QX", "QY", "QZ"}
SQL_VALID = "^[A-Z]{2}$"
MAX_PENDING = 5000
BATCH = 100
RECENT_DAYS = 3

_pending: dict[str, int] = {}          # ip → attempts
_worker: Optional[asyncio.Task] = None
STATS = {"queued": 0, "resolved": 0, "rows_updated": 0, "dropped": 0}


def normalise(code) -> Optional[str]:
    """'in' → 'IN'; '', '-', '??', 'XX', 'N/A' … → None."""
    c = str(code or "").strip().upper()
    return c if ISO.match(c) and c not in NOT_COUNTRIES else None


def first_ip(raw: str) -> Optional[str]:
    """'45.155.205.233, 172.70.1.2' (a forwarded-for list) → '45.155.205.233'."""
    for part in str(raw or "").split(","):
        p = part.strip().strip("[]")
        try:
            return str(ipaddress.ip_address(p))
        except ValueError:
            continue
    return None


def country_now(ip: Optional[str]) -> tuple[bool, Optional[str]]:
    """Cache or local database only — never the network. (known, country)."""
    if not ip or not geo.is_public(ip):
        return True, None
    ok, val = geo._get_cached(ip)
    if ok:
        return True, normalise((val or {}).get("country"))
    val = geo._db_locate(ip)
    if val is not None:
        geo._put(ip, val)
        return True, normalise(val.get("country"))
    return False, None


def schedule(ips) -> None:
    """Queue public IPs for the background resolver (bounded)."""
    global _worker
    for ip in ips:
        if ip and geo.is_public(ip) and ip not in _pending:
            if len(_pending) >= MAX_PENDING:
                STATS["dropped"] += 1
                continue
            _pending[ip] = 0
            STATS["queued"] += 1
    if _pending and (_worker is None or _worker.done()):
        try:
            _worker = asyncio.get_running_loop().create_task(_run(), name="waf-geo-fill")
        except RuntimeError:
            pass


async def _update(db, mapping: dict[str, str], since: Optional[datetime]) -> int:
    """Set src_country for rows of these IPs that have none (raw src_ip may be a list)."""
    from sqlalchemy import update, or_
    from models.waf_model import WafEvents
    n = 0
    for ip, cc in mapping.items():
        conds = [or_(WafEvents.src_ip == ip, WafEvents.src_ip.like(f"{ip},%")), WafEvents.src_country.is_(None)]
        if since is not None:
            conds.append(WafEvents.timestamp >= since)
        res = await db.execute(update(WafEvents).where(*conds).values(src_country=cc))
        n += res.rowcount or 0
    return n


async def resolve(ips: list[str]) -> dict[str, Optional[str]]:
    """Cache → database → online (capped per call by xdr.geo). IPs the network cap
    left for later are absent from the result."""
    res = await geo.locate_many(ips)
    has_db = geo._db_reader() is not None
    out = {}
    for ip in ips:
        val = res.get(ip)
        if val is not None:
            out[ip] = normalise(val.get("country"))
        elif not geo.is_public(ip) or has_db or geo._get_cached(ip)[0]:
            out[ip] = None              # looked up (or cannot be): no country
        # else: left for a later call by the per-call network cap
    return out


async def _run() -> None:
    from db.db import get_async_session
    while _pending:
        batch = list(_pending)[:BATCH]
        try:
            got = await resolve(batch)
        except Exception as e:                                   # noqa: BLE001
            print(f"[waf-geo] lookup failed: {e}")
            got = {}
        mapping = {ip: cc for ip, cc in got.items() if cc}
        for ip in batch:
            if ip in got:
                _pending.pop(ip, None)
            else:
                _pending[ip] += 1
                if _pending[ip] > 5:
                    _pending.pop(ip, None)
        if mapping:
            try:
                async with get_async_session() as db:
                    n = await _update(db, mapping, datetime.now(timezone.utc) - timedelta(days=RECENT_DAYS))
                    await db.commit()
                STATS["resolved"] += len(mapping)
                STATS["rows_updated"] += n
            except Exception as e:                               # noqa: BLE001
                print(f"[waf-geo] update failed: {e}")
        await asyncio.sleep(1.0 if got else 5.0)


async def backfill(db, limit: int = 500, max_seconds: float = 60.0) -> dict:
    """One-off repair of stored events: invalid codes ('-', '', '??') become NULL,
    then up to `limit` distinct source IPs without a country are resolved and their
    rows updated. Returns counts and how many IPs remain."""
    from sqlalchemy import select, update, func, or_, not_
    from models.waf_model import WafEvents
    loop = asyncio.get_running_loop()
    t0 = loop.time()
    bad = or_(WafEvents.src_country == "", not_(WafEvents.src_country.op("~")(SQL_VALID)))
    res = await db.execute(update(WafEvents).where(WafEvents.src_country.is_not(None), bad).values(src_country=None))
    cleaned = res.rowcount or 0
    await db.commit()
    raws = [r for (r,) in (await db.execute(
        select(WafEvents.src_ip).where(WafEvents.src_country.is_(None), WafEvents.src_ip.is_not(None))
        .group_by(WafEvents.src_ip).order_by(func.count().desc()).limit(limit))).all()]
    by_ip: dict[str, list[str]] = {}
    no_ip = 0
    for raw in raws:
        ip = first_ip(raw)
        if ip:
            by_ip.setdefault(ip, []).append(raw)
        else:
            no_ip += 1
    ips = list(by_ip)
    resolved: dict[str, Optional[str]] = {}
    i = 0
    while i < len(ips) and loop.time() - t0 < max_seconds:
        chunk = ips[i:i + geo.MAX_LOOKUPS_PER_CALL]
        got = await resolve(chunk)
        resolved.update(got)
        i += len(chunk)
    updated = 0
    for ip, cc in resolved.items():
        if not cc:
            continue
        for raw in by_ip[ip]:
            r = await db.execute(update(WafEvents).where(WafEvents.src_ip == raw, WafEvents.src_country.is_(None))
                                 .values(src_country=cc))
            updated += r.rowcount or 0
    await db.commit()
    remaining = (await db.execute(select(func.count(func.distinct(WafEvents.src_ip)))
                                  .where(WafEvents.src_country.is_(None)))).scalar() or 0
    return {"invalid_codes_cleared": cleaned, "ips_checked": len(resolved), "resolved": sum(1 for v in resolved.values() if v),
            "no_country": sum(1 for ip, v in resolved.items() if v is None),
            "private_or_reserved": sum(1 for ip in resolved if not geo.is_public(ip)) + no_ip,
            "events_updated": updated, "ips_remaining": remaining,
            "online_lookups_capped": len(ips) - len(resolved) > 0, "database": bool(geo._db_reader())}


def status() -> dict:
    return {"server_database": bool(geo._db_reader()), "online_fallback": "freeipapi.com",
            "pending": len(_pending), **STATS}


def unknown_reason(gateway_geoip: bool) -> str:
    parts = []
    if not gateway_geoip:
        parts.append("the gateway has no GeoLite2 country database")
    if not geo._db_reader():
        parts.append("the server has no local GeoLite2 database (GEOIP_DB_PATH), so new addresses are looked up "
                     "online in small batches")
    parts.append("private, reserved and unknown addresses have no country")
    return "Country not known: " + "; ".join(parts) + "."


if __name__ == "__main__":                                       # python -m waf_engine.geo_fill --backfill
    import argparse
    import json

    ap = argparse.ArgumentParser(description="Fill missing countries on stored WAF events")
    ap.add_argument("--backfill", action="store_true", required=True)
    ap.add_argument("--limit", type=int, default=2000)
    a = ap.parse_args()

    async def main():
        from db.db import get_async_session
        async with get_async_session() as db:
            print(json.dumps(await backfill(db, a.limit, max_seconds=600), indent=2))
    asyncio.run(main())
