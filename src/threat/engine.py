"""The threat-intelligence background loop (v9.1).

Every TICK_SECONDS:
  1. feeds whose schedule is due are downloaded, parsed and upserted (stale rows
     of that feed get a short expiry); the GTI IoC Stream is polled the same way;
  2. the lookup queue is drained within the sources' quotas;
  3. expired indicators are deleted and their automatic blocks lifted (unless kept);
  4. new WAF / firewall / email rows (since the last watermark) are enriched and
     run through the per-event custom rules — those tables are not fed by the
     MQTT ingest hook;
  5. windowed custom rules are evaluated (policy.sweep).

Everything is best effort and logged; one failing source never stops the others.
"""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select

from db.db import get_async_session
from models.threat_model import ThreatSources
from threat import feeds as F
from threat import store, enrich, autoblock, policy
from threat.gti import GtiClient, limiter_for as gti_limiter
from threat.safe_browsing import SafeBrowsingClient, limiter_for as gsb_limiter
from utils.crypto import decrypt

TICK_SECONDS = 30
LOOKUP_BUDGET_PER_TICK = 20
POLL_LIMIT = 5000
STATE = {"started": None, "last_tick": None, "ticks": 0, "last_feed_run": {}, "errors": 0, "watermarks": {},
         "last_sweep": None, "lookups": {"pending": 0}}
_WATERMARK: dict[str, datetime] = {}


def _now():
    return datetime.now(timezone.utc)


def creds(s: ThreatSources) -> dict:
    if not s.credentials_enc:
        return {}
    try:
        return json.loads(decrypt(s.credentials_enc) or "{}")
    except RuntimeError as e:
        raise RuntimeError(f"{s.name}: {e}")


async def gti_client(s: ThreatSources, client=None) -> Optional[GtiClient]:
    key = creds(s).get("api_key")
    if not key:
        return None
    cfg = s.config or {}
    return GtiClient(key, gti_limiter(s.id, int(cfg.get("rate_per_minute", 4)), int(cfg.get("rate_per_day", 500))), client=client)


async def gsb_client(s: ThreatSources, client=None) -> Optional[SafeBrowsingClient]:
    key = creds(s).get("api_key")
    if not key:
        return None
    cfg = s.config or {}
    return SafeBrowsingClient(key, gsb_limiter(s.id, int(cfg.get("rate_per_minute", 60)), int(cfg.get("rate_per_day", 10000))), client=client)


# ── sources ──────────────────────────────────────────────────────────────
async def run_feed(db, s: ThreatSources, client=None) -> dict:
    """Download + upsert one free feed. Updates last_run / last_ok / last_error / count."""
    s.last_run = _now()
    try:
        auth_key = creds(s).get("auth_key")
        inds, meta = await F.fetch(s.source_id, s.url or None, auth_key, client=client)
        exp = F.expiry(s.source_id)
        res = await store.upsert_many(db, s.source_id, inds, exp)
        stale = await store.remove_stale(db, s.source_id, [(i["type"], i["value"]) for i in inds])
        s.last_ok, s.last_error = _now(), None
        s.indicators_count = res["total"]
        STATE["last_feed_run"][s.source_id] = {"at": s.last_ok.isoformat(), **res, "stale": stale, "bytes": meta["bytes"]}
        return {"ok": True, **res, "stale": stale, "bytes": meta["bytes"]}
    except (F.FeedError, RuntimeError) as e:
        s.last_error = str(e)[:1000]
        STATE["last_feed_run"][s.source_id] = {"at": s.last_run.isoformat(), "error": s.last_error}
        return {"ok": False, "error": s.last_error}


async def run_ioc_stream(db, s: ThreatSources, client=None) -> dict:
    """Poll the GTI IoC Stream since the last run (hunting + subscription notifications)."""
    cl = await gti_client(s, client)
    if not cl:
        return {"ok": False, "error": "no API key"}
    cfg = dict(s.config or {})
    if not cfg.get("ioc_stream", False):
        return {"ok": True, "skipped": "IoC Stream is off for this source"}
    s.last_run = _now()
    since = s.last_ok - timedelta(minutes=5) if s.last_ok else _now() - timedelta(days=7)
    total, cursor, pages = [], None, 0
    try:
        while pages < 10:
            page = await cl.ioc_stream(since=since, cursor=cursor, limit=40)
            total += page["indicators"]
            cursor = page["cursor"]
            pages += 1
            if not cursor or not page["indicators"]:
                break
        res = await store.upsert_many(db, "gti", total, _now() + timedelta(hours=int(cfg.get("stream_ttl_hours", 72))))
        s.last_ok, s.last_error = _now(), None
        s.indicators_count = int(s.indicators_count or 0) + res["new"]
        STATE["last_feed_run"]["gti"] = {"at": s.last_ok.isoformat(), **res, "pages": pages}
        return {"ok": True, **res, "pages": pages}
    except Exception as e:                                        # noqa: BLE001
        s.last_error = str(e)[:1000]
        STATE["last_feed_run"]["gti"] = {"at": s.last_run.isoformat(), "error": s.last_error}
        return {"ok": False, "error": s.last_error}


async def test_source(db, s: ThreatSources, client=None) -> dict:
    """A real call that proves the configuration: GTI lookup of 8.8.8.8, Safe Browsing's test
    URL, or a feed download (parsed, counted, NOT stored)."""
    s.last_test_at = _now()
    try:
        if s.kind == "gti":
            cl = await gti_client(s, client)
            if not cl:
                raise RuntimeError("no API key stored")
            r = await cl.test()
        elif s.kind == "safe_browsing":
            cl = await gsb_client(s, client)
            if not cl:
                raise RuntimeError("no API key stored")
            r = await cl.test()
        else:
            inds, meta = await F.fetch(s.source_id, s.url or None, creds(s).get("auth_key"), client=client)
            r = {"ok": True, "indicators": len(inds), "bytes": meta["bytes"], "note": f"{len(inds)} indicators parsed from {meta['bytes']} bytes"}
        s.last_test_ok, s.last_error = True, None
        return r
    except Exception as e:                                        # noqa: BLE001
        s.last_test_ok, s.last_error = False, str(e)[:1000]
        return {"ok": False, "error": s.last_error}


async def run_source(db, s: ThreatSources, client=None) -> dict:
    if s.kind == "feed":
        r = await run_feed(db, s, client)
    elif s.kind == "gti":
        r = await run_ioc_stream(db, s, client)
    else:
        r = {"ok": True, "skipped": "Safe Browsing has no feed; it answers lookups"}
    store.index_invalidate()
    return r


def _due(s: ThreatSources, now: datetime) -> bool:
    if not s.enabled:
        return False
    if s.kind == "safe_browsing":
        return False
    if s.kind == "gti" and not (s.config or {}).get("ioc_stream"):
        return False
    if not s.last_run:
        return True
    return now - s.last_run >= timedelta(minutes=max(5, int(s.schedule_minutes or 60)))


# ── the per-tick work ────────────────────────────────────────────────────
async def tick_sources() -> int:
    n = 0
    async with get_async_session() as db:
        now = _now()
        for s in (await db.execute(select(ThreatSources))).scalars().all():
            if not _due(s, now):
                continue
            r = await run_source(db, s)
            await db.commit()
            n += 1
            print(f"[threat] {s.source_id}: " + (f"{r.get('new', 0)} new, {r.get('updated', 0)} refreshed" if r.get("ok") else f"failed — {r.get('error')}"))
    return n


async def tick_lookups() -> dict:
    if not len(enrich.QUEUE):
        return {"looked_up": 0}
    async with get_async_session() as db:
        sources = await store.sources_map(db)
        if not any(s.enabled and s.kind in ("gti", "safe_browsing") for s in sources.values()):
            while enrich.QUEUE.pop():
                pass
            return {"looked_up": 0, "skipped": "no lookup source configured"}
        r = await enrich.drain(db, sources, LOOKUP_BUDGET_PER_TICK)
        await db.commit()
        if r["scopes"]:
            from waf_engine import containment
            await containment.push_scopes(db, r["scopes"])
        STATE["lookups"] = enrich.QUEUE.snapshot()
        return r


async def tick_expiry() -> dict:
    async with get_async_session() as db:
        gone = await store.expire(db)
        rel = await autoblock.release_gone(db, gone) if gone else {"released": 0, "kept": 0, "scopes": []}
        await db.commit()
        if rel["scopes"]:
            from waf_engine import containment
            await containment.push_scopes(db, rel["scopes"])
        if gone:
            print(f"[threat] expired {len(gone)} indicator(s); lifted {rel['released']} automatic block(s), {rel['kept']} kept by admin")
        return {"expired": len(gone), **rel}


async def tick_poll() -> dict:
    """WAF / firewall / email rows since the watermark → enrichment + per-event rules."""
    out = {}
    async with get_async_session() as db:
        scopes: list = []
        for et in ("waf", "firewall", "email"):
            wm = _WATERMARK.get(et)
            if wm is None:
                wm = _WATERMARK[et] = _now() - timedelta(minutes=5)
            try:
                rows = await policy.load_rows(db, et, wm, limit=POLL_LIMIT)
            except Exception as e:                                # noqa: BLE001
                print(f"[threat] poll {et} failed: {e}")
                continue
            rows = [r for r in rows if r.get("timestamp") and r["timestamp"] > wm]
            if not rows:
                continue
            _WATERMARK[et] = max(r["timestamp"] for r in rows)
            STATE["watermarks"][et] = _WATERMARK[et].isoformat()
            r1 = await enrich.enrich_events(db, et, rows, site_of=policy.site_of, ref_of=lambda ev, et=et: policy.event_ref(et, ev))
            r2 = await policy.evaluate_events(db, et, rows)
            scopes += r1["scopes"] + r2["scopes"]
            out[et] = {"rows": len(rows), "matched": r1["matched"], "fired": r2["fired"]}
        sw = await policy.sweep(db)
        scopes += sw["scopes"]
        await db.commit()
        if scopes:
            from waf_engine import containment
            await containment.push_scopes(db, scopes)
        out["sweep"] = {"rules": sw["rules"], "fired": sw["fired"]}
        STATE["last_sweep"] = _now().isoformat()
    return out


async def tick() -> None:
    for name, fn in (("sources", tick_sources), ("lookups", tick_lookups), ("expiry", tick_expiry), ("poll", tick_poll)):
        try:
            await fn()
        except asyncio.CancelledError:
            raise
        except Exception as e:                                    # noqa: BLE001
            STATE["errors"] += 1
            print(f"[threat] {name} skipped: {e}")
    STATE["ticks"] += 1
    STATE["last_tick"] = _now().isoformat()


async def run():
    STATE["started"] = _now().isoformat()
    print(f"[threat] threat-intelligence engine started (tick every {TICK_SECONDS}s; sources run on their own schedule)")
    await asyncio.sleep(5)
    while True:
        await tick()
        await asyncio.sleep(TICK_SECONDS)


def status() -> dict:
    return {**STATE, "queue": enrich.QUEUE.snapshot(), "enrichment": dict(enrich.STATS)}
