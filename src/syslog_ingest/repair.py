"""
syslog_ingest/repair.py — re-date firewall events stored with a wrong timestamp.

Before v8.8 a classic (RFC 3164) syslog line from a device writing local time east
of UTC (e.g. IST) was read as UTC, landed in the future, and was then moved back one
year ("December's log read in January"). Those rows sit ~1 year (± the zone offset)
before the moment they were received, so every dashboard window misses them.

repair() re-parses such rows from their kept raw line with the receive time and the
device's configured time zone, and rewrites them. On TimescaleDB the time column of a
hypertable row cannot move to another chunk with UPDATE, so each row is deleted and
re-inserted (same id) inside one transaction per batch. Idempotent: a repaired row no
longer matches the selection.
"""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import and_, delete, insert, select

from db.db import get_async_session
from models.syslog_model import FirewallEvents, SyslogSources
from syslog_ingest.parsers import _parse_3164_ts, _PRI, _RFC3164_TS, clean_text

# a row is suspicious when it is dated more than 2 days before it was received
SKEW = timedelta(days=2)


def _redate(raw: str, received, tz):
    msg = clean_text(raw or "").strip()
    m = _PRI.match(msg)
    if m:
        msg = msg[m.end():].lstrip()
    m = _RFC3164_TS.match(msg)
    if not m:
        return None
    ts = _parse_3164_ts(m.group("ts"), received, tz)
    if ts is None or ts > received + timedelta(minutes=10):
        return received
    return ts


async def repair(dry_run: bool = True, batch: int = 2000, limit: int = 500_000) -> dict:
    """Return {"candidates", "repaired", "unchanged", "dry_run"}; with dry_run=False rewrite rows."""
    async with get_async_session() as db:
        zones = {ip: tz for ip, tz in (await db.execute(select(SyslogSources.ip, SyslogSources.timezone))).all()}
    cols = [c.name for c in FirewallEvents.__table__.columns]
    seen = repaired = unchanged = 0
    last_id = 0
    while seen < limit:
        async with get_async_session() as db:
            rows = (await db.execute(
                select(FirewallEvents)
                .where(and_(FirewallEvents.id > last_id,
                            FirewallEvents.timestamp < FirewallEvents.received_at - SKEW))
                .order_by(FirewallEvents.id).limit(batch))).scalars().all()
            if not rows:
                break
            last_id = rows[-1].id
            seen += len(rows)
            fixes = []
            for r in rows:
                ts = _redate(r.raw, r.received_at, zones.get(r.source_ip))
                if ts is None or abs((ts - r.timestamp).total_seconds()) < 1:
                    unchanged += 1
                    continue
                fixes.append((r, ts))
            if fixes and not dry_run:
                for r, ts in fixes:
                    data = {c: getattr(r, c) for c in cols}
                    data["timestamp"] = ts
                    await db.execute(delete(FirewallEvents).where(
                        FirewallEvents.id == r.id, FirewallEvents.timestamp == r.timestamp))
                    await db.execute(insert(FirewallEvents).values(**data))
                await db.commit()
            repaired += len(fixes)
    return {"candidates": seen, "repaired": repaired, "unchanged": unchanged, "dry_run": dry_run}
