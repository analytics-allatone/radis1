"""Antivirus service (v9.1): connector rows ↔ connectors, detection sync, alerts,
block fan-out and AV-host ↔ GuardLynx-agent matching.

    sync loop        every connector's `sync_minutes` (default 10): detections(since last sync)
                     → av_detections (upsert per vendor id) → SOC alert AV-DETECTION (dedup per host/hash)
    fan-out          a block made anywhere in RADIS (software hash, IP; domain / URL by hand)
                     is pushed to every enabled connector whose config.push_blocks is on (default)
                     and that supports the kind; the per-connector result is stored in
                     av_push_results and shown on the Blocking dashboard ("Defender ✓, Sophos ✗ (401)")
    host matching    by manual map (av_host_map) → agent name → hostname (short, case-insensitive)
                     → MAC address
"""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from sqlalchemy import select, delete, func

from av import vendors as V
from av.base import AvConnector, AvError, Unsupported, Detection, Host, PushResult, norm_mac
from models.av_model import AvConnectors, AvDetections, AvHostMap, AvPushResults
from utils.crypto import encrypt, decrypt

DEFAULT_SYNC_MINUTES = 10
LOOP_SECONDS = 30
FIRST_SYNC_DAYS = 7
PUSH_KINDS = ("hash", "ip", "domain", "url")
CAP_OF_KIND = {"hash": "block_hash", "ip": "block_ip", "domain": "block_domain", "url": "block_url"}
ALERT_RULE = "AV-DETECTION"
STATS = {"syncs": 0, "detections": 0, "alerts": 0, "pushes": 0, "last_error": None}
_tasks: set[asyncio.Task] = set()


# ── rows ↔ connectors ────────────────────────────────────────────────────
def creds_of(row: AvConnectors) -> dict:
    if not row.credentials_enc:
        return {}
    try:
        return json.loads(decrypt(row.credentials_enc) or "{}")
    except RuntimeError as e:
        raise AvError(str(e), 500)


def hint(vendor: str, creds: dict) -> Optional[str]:
    spec = V.VENDORS.get(vendor) or {}
    secret = next((creds.get(f["key"]) for f in spec.get("fields", []) if f.get("secret")), None)
    if secret:
        return f"…{secret[-4:]}" if len(secret) > 8 else "set"
    return "set" if creds else None


def clean_creds(vendor: str, creds: dict, partial: bool = False) -> dict:
    spec = V.VENDORS[vendor]
    out = {}
    for f in spec["fields"]:
        v = str((creds or {}).get(f["key"]) or "").strip()
        if not v and not partial and not f.get("optional"):
            raise ValueError(f"{spec['label']}: {f['label']} is required")
        if v:
            if len(v) > 2048 or any(c in v for c in "\r\n\t"):
                raise ValueError(f"{f['label']} looks wrong (line breaks or too long)")
            out[f["key"]] = v
    return out


def clean_config(vendor: str, cfg: dict) -> dict:
    spec = V.VENDORS[vendor]
    out = {}
    for o in spec["options"]:
        if o["key"] not in (cfg or {}):
            continue
        v = cfg[o["key"]]
        t = o.get("type")
        if t == "bool":
            out[o["key"]] = bool(v)
        elif t == "number":
            try:
                out[o["key"]] = int(v)
            except (TypeError, ValueError):
                raise ValueError(f"{o['label']} must be a number")
        elif t == "select":
            if v not in (None, "") and v not in o["choices"]:
                raise ValueError(f"{o['label']} must be one of {', '.join(o['choices'])}")
            if v not in (None, ""):
                out[o["key"]] = v
        elif t == "agents":
            out[o["key"]] = [str(x).strip() for x in (v or []) if str(x).strip()]
        else:
            s = str(v or "").strip()
            if len(s) > 512 or any(c in s for c in "\r\n"):
                raise ValueError(f"{o['label']} looks wrong")
            if s:
                out[o["key"]] = s
    # common options
    out["push_blocks"] = bool((cfg or {}).get("push_blocks", True))
    try:
        out["sync_minutes"] = max(1, min(1440, int((cfg or {}).get("sync_minutes") or DEFAULT_SYNC_MINUTES)))
    except (TypeError, ValueError):
        raise ValueError("sync_minutes must be a number of minutes")
    return out


def connector_for(row: AvConnectors, client=None) -> AvConnector:
    return V.connector(row.vendor, creds_of(row), dict(row.config or {}), client)


def row_out(row: AvConnectors, counts: Optional[dict] = None) -> dict:
    spec = V.VENDORS.get(row.vendor) or {}
    cls = V.CLASSES.get(row.vendor)
    return {"id": row.id, "vendor": row.vendor, "label": spec.get("label", row.vendor), "name": row.name,
            "config": {k: v for k, v in (row.config or {}).items()}, "credential_hint": row.credential_hint,
            "enabled": bool(row.enabled), "caps": sorted(cls.caps) if cls else [], "unsupported": spec.get("unsupported", {}),
            "last_test": row.last_test.isoformat() if row.last_test else None, "last_test_ok": row.last_test_ok,
            "last_sync": row.last_sync.isoformat() if row.last_sync else None, "last_sync_count": row.last_sync_count or 0,
            "error": row.error, "created_by": row.created_by,
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "detections": (counts or {}).get(row.id, 0),
            "state": ("off" if not row.enabled else "error" if row.error else "ok" if row.last_test_ok or row.last_sync else "warn")}


async def enabled_rows(db) -> list[AvConnectors]:
    return (await db.execute(select(AvConnectors).where(AvConnectors.enabled.is_(True)).order_by(AvConnectors.id))).scalars().all()


# ── host matching ────────────────────────────────────────────────────────
def match_agent(agents: list[dict], maps: dict, connector_id: int, host: Optional[str], host_id: Optional[str],
                mac: Optional[str] = None) -> Optional[str]:
    """maps: {(connector_id, av_host_id): agent_name}. Returns the RADIS-Agent name or None."""
    if host_id and (connector_id, str(host_id)) in maps:
        return maps[(connector_id, str(host_id))]
    names = {a["agent_name"].lower(): a["agent_name"] for a in agents}
    if host_id and str(host_id).lower() in names:
        return names[str(host_id).lower()]
    if host:
        short = host.split(".")[0].lower()
        if host.lower() in names:
            return names[host.lower()]
        for a in agents:
            hn = (a.get("host_name") or "").split(".")[0].lower()
            if hn and hn == short:
                return a["agent_name"]
        if short in names:
            return names[short]
    if mac:
        m = norm_mac(mac)
        for a in agents:
            if m and norm_mac(a.get("mac_address")) == m:
                return a["agent_name"]
    return None


async def agent_rows(db) -> list[dict]:
    from models.agent_model import Agents
    return [{"agent_name": a.agent_name, "host_name": a.host_name, "mac_address": a.mac_address, "os": a.os,
             "online": bool(a.is_active) and (a.status or "") == "active", "main_ip": a.main_ip}
            for a in (await db.execute(select(Agents))).scalars().all()]


async def host_maps(db) -> dict:
    return {(m.connector_id, m.av_host_id): m.agent_name for m in (await db.execute(select(AvHostMap))).scalars().all()}


async def find_host_for_agent(db, row: AvConnectors, conn: AvConnector, agent_name: str) -> Optional[Host]:
    """The vendor's host record for a RADIS-Agent: manual map first, then hostname / MAC."""
    from models.agent_model import Agents
    a = (await db.execute(select(Agents).where(Agents.agent_name == agent_name))).scalars().first()
    if not a:
        raise AvError(f"agent {agent_name} is not enrolled", 404)
    m = (await db.execute(select(AvHostMap).where(AvHostMap.connector_id == row.id, AvHostMap.agent_name == agent_name))).scalars().first()
    if m:
        h = await conn.find_host(host_id=m.av_host_id)
        if h:
            return h
    h = await conn.find_host(hostname=a.host_name or agent_name, mac=a.mac_address)
    if h is None and a.host_name and a.host_name != agent_name:
        h = await conn.find_host(hostname=agent_name)
    return h


# ── detection sync + alerts ───────────────────────────────────────────────
async def sync_row(db, row: AvConnectors, client=None) -> dict:
    """detections(since) → upsert av_detections → AV-DETECTION alerts. Updates the row's sync state."""
    from detections.engine import raise_alert
    conn = connector_for(row, client)
    now = datetime.now(timezone.utc)
    since = (row.last_sync - timedelta(minutes=5)) if row.last_sync else now - timedelta(days=FIRST_SYNC_DAYS)
    try:
        dets = await conn.detections(since)
    except Unsupported as e:
        row.last_sync, row.error = now, None
        await db.commit()
        return {"ok": True, "detections": 0, "note": str(e)}
    except AvError as e:
        row.error = str(e)
        await db.commit()
        STATS["last_error"] = f"{row.name}: {e}"
        return {"ok": False, "detections": 0, "error": str(e)}
    finally:
        await conn.close()
    agents, maps = await agent_rows(db), await host_maps(db)
    existing = {d.vendor_id: d for d in (await db.execute(select(AvDetections).where(
        AvDetections.connector_id == row.id, AvDetections.vendor_id.in_([d.vendor_id for d in dets] or ["-"])))).scalars().all()}
    rule = {"severity": 4, "name": "Antivirus detection", "technique": "T1204",
            "params": {"window_minutes": 1440}}
    n_new, n_alert = 0, 0
    for d in dets:
        agent = match_agent(agents, maps, row.id, d.host, d.host_id)
        r = existing.get(d.vendor_id)
        if r is None:
            r = AvDetections(connector_id=row.id, vendor=row.vendor, vendor_id=d.vendor_id, ts=d.ts, raw=d.raw or {})
            db.add(r)
            n_new += 1
        r.host, r.host_id, r.agent_name, r.user, r.file = d.host, d.host_id, agent, d.user, d.file
        r.hash, r.hash_sha1, r.threat, r.severity = (d.sha256 or None), (d.sha1 or None), d.threat, int(d.severity or 3)
        r.action, r.status, r.raw = d.action, d.status, d.raw or {}
        if not r.alerted:
            entity = f"{(d.host or '?')}|{(d.sha256 or d.sha1 or d.threat or d.file or d.vendor_id)}"[:255]
            detail = (f"{V.VENDORS[row.vendor]['label']} ({row.name}): {d.threat or 'threat'} on {d.host or 'unknown host'}"
                      + (f" ({d.file})" if d.file else "") + (f" — {d.action}" if d.action else "")
                      + (f" — user {d.user}" if d.user else ""))
            try:
                created = await raise_alert(db, ALERT_RULE, {**rule, "severity": int(d.severity or 3)}, agent or d.host or row.name,
                                            entity, detail, category="antivirus", phase="Execution")
            except Exception as e:  # noqa: BLE001 — an alert failure must not stop the sync
                print(f"[av] alert failed for {row.name}: {e}")
                created = False
            r.alerted = True
            n_alert += 1 if created else 0
    row.last_sync, row.last_sync_count, row.error = now, len(dets), None
    await db.commit()
    STATS["syncs"] += 1
    STATS["detections"] += n_new
    STATS["alerts"] += n_alert
    return {"ok": True, "detections": len(dets), "new": n_new, "alerts": n_alert}


async def tick() -> int:
    """One pass of the background loop: sync every enabled connector whose interval has elapsed.
    Returns the number of connectors synced (failures included); a failing connector never stops
    the others of the same pass."""
    from db.db import get_async_session
    n = 0
    async with get_async_session() as db:
        rows = await enabled_rows(db)
        now = datetime.now(timezone.utc)
        for row in rows:
            every = int((row.config or {}).get("sync_minutes") or DEFAULT_SYNC_MINUTES)
            if row.last_sync and now - row.last_sync < timedelta(minutes=every):
                continue
            if row.vendor == "defender_local" and row.error and "no Windows agent" in row.error and row.last_sync \
                    and now - row.last_sync < timedelta(hours=1):
                continue
            n += 1
            try:
                res = await sync_row(db, row)
                if res.get("detections"):
                    print(f"[av] {row.name}: {res['detections']} detection(s), {res.get('new', 0)} new, {res.get('alerts', 0)} alert(s)")
            except Exception as e:  # noqa: BLE001
                name = row.name
                print(f"[av] sync {name} failed: {e}")
                # the rollback expires every row of this session; reload them explicitly (an
                # implicit lazy refresh is not allowed in async SQLAlchemy and killed the whole
                # tick with "greenlet_spawn has not been called"), and record the failure
                try:
                    await db.rollback()
                    for r in rows:
                        await db.refresh(r)
                    row.error, row.last_sync = str(e)[:500], datetime.now(timezone.utc)
                    await db.commit()
                except Exception as e2:  # noqa: BLE001
                    print(f"[av] could not record the failure of {name}: {e2}")
    return n


async def run() -> None:
    """Background loop: sync every enabled connector on its own interval."""
    await asyncio.sleep(20)
    while True:
        try:
            await tick()
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            print(f"[av] loop error: {e}")
        await asyncio.sleep(LOOP_SECONDS)


# ── fan-out of blocks ─────────────────────────────────────────────────────
async def _push_one(db, row: AvConnectors, kind: str, value: str, note: str, client=None) -> dict:
    conn = connector_for(row, client)
    # two fan-outs of the same indicator can run at once (block + reblock, policy + console): claim the
    # row with ON CONFLICT DO NOTHING instead of select-then-insert, which raced on uq_av_push_results
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    await db.execute(pg_insert(AvPushResults).values(connector_id=row.id, kind=kind, value=value, active=True,
                                                     pushed_at=datetime.now(timezone.utc))
                     .on_conflict_do_nothing(constraint="uq_av_push_results"))
    res = (await db.execute(select(AvPushResults).where(AvPushResults.connector_id == row.id, AvPushResults.kind == kind,
                                                       AvPushResults.value == value))).scalars().first()
    res.active, res.note, res.pushed_at, res.removed_at = True, note, datetime.now(timezone.utc), None
    try:
        fn = {"hash": conn.block_hash, "ip": conn.block_ip, "domain": conn.block_domain, "url": conn.block_url}[kind]
        r: PushResult = await fn(value, note)
        res.ok, res.error, res.vendor_ref = bool(r.ok), None if r.ok else (r.detail or "failed"), r.ref or res.vendor_ref
        if r.ok and r.detail:
            res.error = None
            res.note = f"{note} — {r.detail}" if note else r.detail
    except Unsupported as e:
        res.ok, res.error = None, f"unsupported: {e.reason}"
    except AvError as e:
        res.ok, res.error = False, str(e)
    except Exception as e:  # noqa: BLE001 — network / parsing; recorded, never raised to the caller
        res.ok, res.error = False, f"{type(e).__name__}: {str(e)[:200]}"
    finally:
        await conn.close()
    await db.commit()
    STATS["pushes"] += 1
    return {"connector_id": row.id, "name": row.name, "vendor": row.vendor, "ok": res.ok, "error": res.error, "ref": res.vendor_ref}


async def push(kind: str, value: str, note: str = "", connector_ids: Optional[Iterable[int]] = None,
               force: bool = False, client=None) -> list[dict]:
    """Push one indicator to every enabled connector that supports it and has push_blocks on
    (connector_ids restricts; force ignores push_blocks for a manual push from the console)."""
    from db.db import get_async_session
    if kind not in PUSH_KINDS:
        raise ValueError(f"kind must be one of {', '.join(PUSH_KINDS)}")
    out = []
    async with get_async_session() as db:
        rows = await enabled_rows(db)
        ids = set(connector_ids) if connector_ids is not None else None
        for row in rows:
            if ids is not None and row.id not in ids:
                continue
            if not force and not (row.config or {}).get("push_blocks", True):
                continue
            cls = V.CLASSES[row.vendor]
            if CAP_OF_KIND[kind] not in cls.caps:
                if ids is not None:
                    out.append({"connector_id": row.id, "name": row.name, "vendor": row.vendor, "ok": None,
                                "error": "unsupported: " + (V.VENDORS[row.vendor]["unsupported"].get(CAP_OF_KIND[kind])
                                                            or V.VENDORS[row.vendor]["unsupported"].get("block_hash")
                                                            or f"{cls.label} cannot block this kind")})
                continue
            out.append(await _push_one(db, row, kind, value, note, client))
    return out


async def unpush(kind: str, value: str, client=None) -> list[dict]:
    """Ask every connector that holds this indicator to remove it (connectors with the `unblock` capability)."""
    from db.db import get_async_session
    out = []
    async with get_async_session() as db:
        rows = {r.id: r for r in (await db.execute(select(AvConnectors))).scalars().all()}
        results = (await db.execute(select(AvPushResults).where(AvPushResults.kind == kind, AvPushResults.value == value,
                                                               AvPushResults.active.is_(True)))).scalars().all()
        for res in results:
            row = rows.get(res.connector_id)
            if not row or not row.enabled:
                continue
            if res.ok is None or (res.ok is False and not res.vendor_ref):
                # unsupported there, or the push never succeeded and the vendor gave no reference: nothing to remove
                res.active, res.removed_at, res.error = False, datetime.now(timezone.utc), None
                out.append({"connector_id": row.id, "name": row.name, "vendor": row.vendor, "ok": True, "error": None,
                            "note": "was never accepted by the vendor"})
                continue
            conn = connector_for(row, client)
            try:
                if not conn.can("unblock"):
                    raise Unsupported(f"{conn.label} cannot remove indicators through its API — remove it in the vendor console")
                r = await conn.unblock(kind, value, res.vendor_ref)
                res.active, res.ok, res.error, res.removed_at = False, True, None, datetime.now(timezone.utc)
                res.note = r.detail
            except Unsupported as e:
                res.error = f"not removed: {e.reason}"
            except AvError as e:
                res.error = f"not removed: {e}"
            except Exception as e:  # noqa: BLE001
                res.error = f"not removed: {type(e).__name__}: {str(e)[:200]}"
            finally:
                await conn.close()
            out.append({"connector_id": row.id, "name": row.name, "vendor": row.vendor, "ok": not res.active, "error": res.error})
        await db.commit()
    return out


def schedule(kind: str, value: Optional[str], note: str = "", remove: bool = False) -> bool:
    """Fire-and-forget fan-out after a block / unblock (the API answers at once; the Blocking
    dashboard shows the per-connector result as it lands). Returns False when nothing was scheduled."""
    if not value or kind not in PUSH_KINDS:
        return False
    v = value.strip().lower() if kind in ("hash", "domain") else value.strip()

    async def _run():
        try:
            res = await (unpush(kind, v) if remove else push(kind, v, note))
            if res:
                ok = sum(1 for r in res if r.get("ok"))
                print(f"[av] {'removed' if remove else 'pushed'} {kind} {v[:40]} at {ok}/{len(res)} connector(s)")
        except Exception as e:  # noqa: BLE001
            print(f"[av] fan-out failed for {kind} {v[:40]}: {e}")
    try:
        t = asyncio.get_running_loop().create_task(_run())
    except RuntimeError:
        return False
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)
    return True


async def results_for(db, pairs: Iterable[tuple[str, str]]) -> dict[tuple[str, str], list[dict]]:
    """{(kind, value): [{connector, vendor, label, ok, error, at, ref, active}]} for the Blocking dashboard."""
    pairs = list(pairs)
    if not pairs:
        return {}
    names = {r.id: r for r in (await db.execute(select(AvConnectors))).scalars().all()}
    values = [v for _, v in pairs]
    rows = (await db.execute(select(AvPushResults).where(AvPushResults.value.in_(values)))).scalars().all()
    out: dict[tuple[str, str], list[dict]] = {}
    for r in rows:
        row = names.get(r.connector_id)
        if not row:
            continue
        out.setdefault((r.kind, r.value), []).append({
            "connector_id": r.connector_id, "name": row.name, "vendor": row.vendor,
            "label": V.VENDORS.get(row.vendor, {}).get("label", row.vendor), "enabled": bool(row.enabled),
            "ok": r.ok, "error": r.error, "ref": r.vendor_ref, "active": bool(r.active),
            "at": (r.pushed_at or r.updated_at).isoformat() if (r.pushed_at or r.updated_at) else None})
    return out


async def annotate_items(db, items: list[dict]) -> None:
    """Blocking dashboard: attach each item's antivirus results and fold them into its enforcement
    verdict ("Defender ✓, CrowdStrike ✓, Sophos ✗ (401)")."""
    rows = await enabled_rows(db)
    pairs = []
    for it in items:
        if it.get("type") == "ip":
            pairs.append(("ip", it["value"]))
        elif it.get("type") == "software" and it.get("sha256"):
            pairs.append(("hash", it["sha256"].lower()))
    res = await results_for(db, pairs) if pairs else {}
    pushers = [r for r in rows if (r.config or {}).get("push_blocks", True)]
    for it in items:
        key = ("ip", it["value"]) if it.get("type") == "ip" else ("hash", (it.get("sha256") or "").lower()) if it.get("type") == "software" else None
        it["antivirus"] = res.get(key, []) if key else []
        if not key or it.get("state") == "unblocked":
            continue
        enf = it.get("enforcement") or {}
        cap = CAP_OF_KIND[key[0]]
        expected = [r for r in pushers if cap in V.CLASSES[r.vendor].caps]
        if not expected and not it["antivirus"]:
            continue
        parts, failed, pending = [], 0, 0
        seen = set()
        for r in it["antivirus"]:
            if not r["active"]:
                continue
            seen.add(r["connector_id"])
            short = r["name"]
            if r["ok"]:
                parts.append(f"{short} ✓")
            elif r["ok"] is None:
                parts.append(f"{short} — {r['error']}")
            else:
                failed += 1
                m = (r.get("error") or "").split(" — ")[0]
                parts.append(f"{short} ✗ ({m[:60]})")
        for r in expected:
            if r.id not in seen:
                pending += 1
        if parts:
            enf.setdefault("enforcing", []).append("antivirus: " + ", ".join(parts))
        if pending:
            enf.setdefault("pending", []).append(f"{pending} antivirus connector{'s' if pending != 1 else ''} pending")
        if failed:
            enf.setdefault("reasons", []).append(f"{failed} antivirus connector(s) refused the indicator — see the Antivirus column")
        if (failed or pending) and enf.get("state") == "enforced":
            enf["state"] = "partial"
            it["state"] = "partial"
        it["enforcement"] = enf


# ── per-agent coverage (agent page) ──────────────────────────────────────
async def agent_coverage(db, agent_name: str) -> dict:
    """Which connectors cover this agent (for the Isolate / Scan buttons) and its latest AV detections."""
    from models.agent_model import Agents
    a = (await db.execute(select(Agents).where(Agents.agent_name == agent_name))).scalars().first()
    rows = await enabled_rows(db)
    maps = (await db.execute(select(AvHostMap).where(AvHostMap.agent_name == agent_name))).scalars().all()
    by_conn = {m.connector_id: m for m in maps}
    conns = []
    for r in rows:
        cls = V.CLASSES[r.vendor]
        if r.vendor == "defender_local":
            if not a or "win" not in (a.os or "").lower():
                continue
            want = (r.config or {}).get("agents") or []
            if want and agent_name not in want:
                continue
            how = "agent"
        else:
            how = "manual map" if r.id in by_conn else "hostname / MAC"
        conns.append({"id": r.id, "name": r.name, "vendor": r.vendor, "label": V.VENDORS[r.vendor]["label"],
                      "caps": sorted(cls.caps), "match": how, "av_host_id": by_conn[r.id].av_host_id if r.id in by_conn else None,
                      "mapped": r.id in by_conn})
    dets = (await db.execute(select(AvDetections).where(AvDetections.agent_name == agent_name)
                             .order_by(AvDetections.ts.desc()).limit(50))).scalars().all()
    return {"agent_name": agent_name, "connectors": conns, "detections": [detection_out(d) for d in dets]}


def detection_out(d: AvDetections) -> dict:
    return {"id": d.id, "connector_id": d.connector_id, "vendor": d.vendor, "vendor_label": V.VENDORS.get(d.vendor, {}).get("label", d.vendor),
            "vendor_id": d.vendor_id, "host": d.host, "host_id": d.host_id, "agent_name": d.agent_name, "user": d.user,
            "file": d.file, "hash": d.hash, "hash_sha1": d.hash_sha1, "threat": d.threat, "severity": d.severity,
            "action": d.action, "status": d.status, "ts": d.ts.isoformat() if d.ts else None, "alerted": bool(d.alerted)}


async def detection_counts(db) -> dict[int, int]:
    rows = (await db.execute(select(AvDetections.connector_id, func.count()).group_by(AvDetections.connector_id))).all()
    return {int(c): int(n) for c, n in rows}


async def delete_connector_data(db, connector_id: int) -> None:
    await db.execute(delete(AvDetections).where(AvDetections.connector_id == connector_id))
    await db.execute(delete(AvHostMap).where(AvHostMap.connector_id == connector_id))
    await db.execute(delete(AvPushResults).where(AvPushResults.connector_id == connector_id))


# ── Integrations summary section ─────────────────────────────────────────
async def integrations_section(db) -> dict:
    from api.v1.integrations_api import _section, _iso
    rows = (await db.execute(select(AvConnectors).order_by(AvConnectors.id))).scalars().all()
    counts = await detection_counts(db)
    items = []
    for r in rows:
        if not r.enabled:
            state, detail = "off", "disabled"
        elif r.error:
            state, detail = "error", r.error[:240]
        elif r.last_sync:
            state, detail = "ok", f"{counts.get(r.id, 0)} detection(s) synced, last sync {r.last_sync_count or 0}"
        elif r.last_test_ok:
            state, detail = "ok", "connection tested — first sync pending"
        else:
            state, detail = "warn", "not tested yet — press Test"
        items.append({"name": r.name, "kind": V.VENDORS.get(r.vendor, {}).get("label", r.vendor), "state": state,
                      "detail": detail, "last_seen": _iso(r.last_sync or r.last_test)})
    return _section("antivirus", "Antivirus / EDR", "/app/integrations#antivirus", items,
                    empty_hint="No antivirus connected: add Microsoft Defender (endpoint agents or Defender for Endpoint), "
                               "CrowdStrike Falcon, Trend Vision One, Sophos Central, Kaspersky Security Center or ESET PROTECT "
                               "in the Antivirus section below.",
                    extra={"detections": sum(counts.values())})
