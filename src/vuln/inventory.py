"""Ingest of the agents' `vuln_inventory` events (v9.3).

An inventory arrives as one event or, when large, as several parts (part / parts / scan_id —
agent/collectors/vuln_inventory.py keeps every event under the MQTT producer's 900 KB limit).
Parts wait in vuln_source_cache (key invpart:<agent>:<scan_id>:<n>) until all are there, then the
whole inventory replaces the agent's row in vuln_inventory. When items_hash changed, changed_at is
set and the matching service is woken so only that agent is re-queried.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from db.db import get_async_session
from models.vuln_model import VulnInventory, VulnSourceCache

PART_TTL = timedelta(hours=6)


def _ts(v) -> Optional[datetime]:
    if not v:
        return None
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def decode(inv: dict) -> dict:
    """rows-1 encoding -> items / advisories as dicts (plain dict inventories pass through)."""
    if inv.get("encoding") != "rows-1":
        return inv
    fields = inv.get("fields") or ["name", "version", "arch", "vendor"]
    adv_fields = inv.get("adv_fields") or ["cve", "severity", "name", "fixed", "arch"]
    vendors = inv.get("vendors") or []
    items = []
    for row in inv.get("items") or []:
        if not isinstance(row, list):
            continue
        d = {f: v for f, v in zip(fields, row) if v is not None}
        if isinstance(d.get("vendor"), int):
            d["vendor"] = vendors[d["vendor"]] if 0 <= d["vendor"] < len(vendors) else None
        if d.get("name"):
            items.append(d)
    advs = [{f: v for f, v in zip(adv_fields, row) if v is not None} for row in (inv.get("advisories") or []) if isinstance(row, list)]
    out = {k: v for k, v in inv.items() if k not in ("items", "advisories", "fields", "adv_fields", "vendors", "encoding")}
    out["items"], out["advisories"] = items, [a for a in advs if a.get("cve")]
    return out


async def _assemble(db, agent: str, inv: dict) -> Optional[dict]:
    """Store one part; return the whole inventory once every part of that scan is here."""
    parts, n, sid = int(inv.get("parts") or 1), int(inv.get("part") or 1), str(inv.get("scan_id") or "")
    if parts <= 1:
        return inv
    key = f"invpart:{agent}:{sid}:"
    stmt = pg_insert(VulnSourceCache).values(key=f"{key}{n}", data=inv, fetched_at=datetime.now(timezone.utc))
    await db.execute(stmt.on_conflict_do_update(index_elements=["key"], set_={"data": stmt.excluded.data, "fetched_at": stmt.excluded.fetched_at}))
    await db.flush()
    rows = (await db.execute(select(VulnSourceCache).where(VulnSourceCache.key.like(f"{key}%")))).scalars().all()
    if len(rows) < parts:
        return None
    by = {int(r.key.rsplit(":", 1)[1]): r.data for r in rows}
    if set(by) != set(range(1, parts + 1)):
        return None
    whole = dict(by[1])
    whole["items"] = [i for k in sorted(by) for i in (by[k].get("items") or [])]
    whole["advisories"] = [a for k in sorted(by) for a in (by[k].get("advisories") or [])]
    whole["parts"] = 1
    await db.execute(delete(VulnSourceCache).where(VulnSourceCache.key.like(f"{key}%")))
    return whole


def row_from(agent: str, inv: dict, now: datetime) -> dict:
    os_ = inv.get("os") or {}
    fam = os_.get("family")
    build = None
    if fam == "windows" and os_.get("build"):
        build = f"{os_['build']}.{os_['ubr']}" if os_.get("ubr") is not None else str(os_["build"])
    elif fam == "linux":
        build = os_.get("kernel")
    return {"agent_name": agent, "os_family": fam, "os_id": (os_.get("id") or ("windows" if fam == "windows" else None)),
            "os_version": str(os_.get("version_id") or os_.get("display_version") or "")[:64] or None,
            "os_name": str(os_.get("name") or "")[:255] or None, "os_build": str(build or "")[:64] or None, "os_facts": os_,
            "pkg_format": inv.get("pkg_format"), "items": inv.get("items") or [], "advisories": inv.get("advisories") or [],
            "item_count": inv.get("item_count") if isinstance(inv.get("item_count"), int) else len(inv.get("items") or []),
            "items_hash": str(inv.get("items_hash") or "")[:64] or None, "scanned_at": _ts(inv.get("scanned_at")) or now,
            "received_at": now, "errors": dict(inv.get("errors") or {}, **({"truncated": f"{inv['truncated']} item(s) above the agent's limit were not sent"} if inv.get("truncated") else {})),
            "agent_version": str(inv.get("agent_version") or "")[:32] or None}


async def store(db, agent: str, inv: dict, now: Optional[datetime] = None) -> bool:
    """Upsert one complete inventory; True when its hash changed (a re-match is needed)."""
    now = now or datetime.now(timezone.utc)
    row = row_from(agent, decode(inv), now)
    prev = await db.get(VulnInventory, agent)
    changed = prev is None or prev.items_hash != row["items_hash"]
    row["changed_at"] = now if changed else (prev.changed_at or now)
    stmt = pg_insert(VulnInventory).values(**row)
    await db.execute(stmt.on_conflict_do_update(index_elements=["agent_name"],
                                                set_={k: stmt.excluded[k] for k in row if k != "agent_name"}))
    return changed


async def ingest_vuln_inventory(meta: dict, records: list[dict]) -> int:
    """Store the inventories of one ingest batch (parts reassembled). Never raises."""
    stored, changed_any = 0, False
    try:
        async with get_async_session() as db:
            await db.execute(delete(VulnSourceCache).where(VulnSourceCache.key.like("invpart:%"),
                                                           VulnSourceCache.fetched_at < datetime.now(timezone.utc) - PART_TTL))
            for r in records:
                agent = r.get("agent_name") or meta.get("agent_name")
                inv = r.get("inventory")
                if not agent or not isinstance(inv, dict):
                    continue
                whole = await _assemble(db, agent, inv)
                if whole is None:
                    continue
                changed_any = await store(db, agent, whole) or changed_any
                stored += 1
            await db.commit()
        if stored:
            print(f"[vuln] stored {stored} inventory(ies){' — re-match queued' if changed_any else ''}")
        if changed_any:
            from vuln.service import wake
            wake()
        return stored
    except Exception as e:                                   # noqa: BLE001
        print(f"[vuln] inventory ingest failed: {e}")
        return 0
