"""Vulnerability matching service (v9.3) — the background loop started by main.py.

Every PASS_SECONDS (or at once when an inventory changed — inventory.py calls wake()), under a
PostgreSQL advisory lock so a second API replica skips the pass:

  1. accepted risks past their expiry go back to open (audited as vuln.accept.expired)
  2. the CISA KEV catalog is refreshed once a day
  3. agents whose inventory is due are matched (one at a time, committed after each):
       * items_hash changed since the last match (incremental: only changed inventories re-queried)
       * never matched, or the last match is older than settings.rematch_hours (new CVEs appear daily —
         the cached source answers make this cheap)
       * the last match was incomplete (a source failed) and 30 min have passed
       * an operator asked for a re-sync (Sources → Re-match now)
  4. enrichment: CVSS for CVEs without a score (NVD cveId, within the rate limit), EPSS daily, KEV flags,
     then the findings are updated in one statement

Everything fetched is cached in vuln_source_cache (OSV query answers 20 h, OSV records until their
`modified` changes, NVD product answers 24 h then incremental by lastModStartDate, MSRC months 24 h /
7 days, KEV 24 h). A source that cannot be reached is recorded as "unreachable since …" and its earlier
findings stay as they were.
"""
from __future__ import annotations

import asyncio
import json
from datetime import date, datetime, timedelta, timezone
from typing import Callable, Optional

import httpx
from sqlalchemy import select, text, func
from sqlalchemy.dialects.postgresql import insert as pg_insert

from models.vuln_model import VulnCveCache, VulnFindings, VulnInventory, VulnSettings, VulnSourceCache
from vuln import epss as EPSS
from vuln import kev as KEV
from vuln import matcher as M
from vuln import msrc as MSRC
from vuln import nvd as NVD
from vuln import osv as OSV
from vuln import store
from vuln.http import SourceError, TIMEOUT, UA

LOCK_ID = 93_0930
PASS_SECONDS = 60
MAX_AGENTS_PER_PASS = 25
RETRY_INCOMPLETE = timedelta(minutes=30)
OSV_QUERY_TTL = timedelta(hours=20)
NVD_PRODUCT_TTL = timedelta(hours=24)
KEV_TTL = timedelta(hours=24)
EPSS_TTL = timedelta(hours=24)
NVD_CVE_RECHECK = timedelta(days=30)
DEFAULT_SOURCES = {"osv": True, "nvd": True, "msrc": True, "kev": True, "epss": True}
SOURCE_LABELS = {"osv": "OSV.dev", "nvd": "NVD", "msrc": "MSRC", "kev": "CISA KEV", "epss": "FIRST EPSS"}

STATE = {"passes": 0, "last_pass": None, "last_error": None, "matched": 0, "running": False}
CLIENT_FACTORY: Optional[Callable[[], httpx.AsyncClient]] = None     # tests: httpx.MockTransport
_WAKE: Optional[asyncio.Event] = None


def now() -> datetime:
    return datetime.now(timezone.utc)


def wake() -> None:
    """Ask the loop to run a pass soon (an inventory changed)."""
    try:
        if _WAKE is not None:
            _WAKE.set()
    except RuntimeError:
        pass


def _aware(dt):
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ═══════════════════════════════════ settings ══════════════════════════════════
async def get_settings(db) -> VulnSettings:
    s = await db.get(VulnSettings, 1)
    if s is None:
        await db.execute(pg_insert(VulnSettings).values(id=1, msrc_months=6, rematch_hours=24, sources=DEFAULT_SOURCES,
                                                        custom_mappings=[], status={}).on_conflict_do_nothing(index_elements=["id"]))
        await db.flush()
        s = await db.get(VulnSettings, 1)
    return s


def sources_of(s: VulnSettings) -> dict:
    return {**DEFAULT_SOURCES, **(s.sources or {})}


def nvd_key(s: VulnSettings) -> Optional[str]:
    if not s.nvd_api_key_enc:
        return None
    try:
        from utils.crypto import decrypt
        return decrypt(s.nvd_api_key_enc)
    except Exception:                                    # noqa: BLE001 — CRED_ENC_KEY changed: run without the key
        return None


class Ctx:
    def __init__(self, s: VulnSettings, client: httpx.AsyncClient, t: datetime):
        self.settings, self.client, self.now = s, client, t
        self.sources = sources_of(s)
        self.nvd_key = nvd_key(s)
        self.nvd_limiter = NVD.limiter_for(self.nvd_key)
        self.status: dict = json.loads(json.dumps(s.status or {}))
        self.osv_memo: dict = {}
        self.nvd_memo: dict = {}
        self.msrc_memo: Optional[list] = None
        self.calls: dict = {}

    def ok(self, src: str, **info):
        st = self.status.setdefault(src, {})
        st.update({"last_ok": self.now.isoformat(), "error": None, "unreachable_since": None, "quota_until": None}, **info)

    def fail(self, src: str, e: SourceError):
        st = self.status.setdefault(src, {})
        st["last_error"] = self.now.isoformat()
        st["error"] = str(e)[:300]
        if e.offline:
            st["unreachable_since"] = st.get("unreachable_since") or self.now.isoformat()
        if e.quota:
            st["quota_until"] = (self.now + timedelta(seconds=e.retry_after or 60)).isoformat()

    def count(self, src: str, n: int = 1):
        self.calls[src] = self.calls.get(src, 0) + n


# ═════════════════════════════════════ cache ═══════════════════════════════════
async def cache_get(db, key: str) -> Optional[VulnSourceCache]:
    return await db.get(VulnSourceCache, key)


async def cache_put(db, key: str, data, modified: Optional[str] = None, at: Optional[datetime] = None):
    stmt = pg_insert(VulnSourceCache).values(key=key, data=data, modified=modified, fetched_at=at or now())
    await db.execute(stmt.on_conflict_do_update(index_elements=["key"], set_={"data": stmt.excluded.data, "modified": stmt.excluded.modified,
                                                                               "fetched_at": stmt.excluded.fetched_at}))


def fresh(row: Optional[VulnSourceCache], ttl: timedelta, t: datetime) -> bool:
    return row is not None and _aware(row.fetched_at) is not None and t - _aware(row.fetched_at) < ttl


# ══════════════════════════════════════ OSV ════════════════════════════════════
async def osv_for(db, ctx: Ctx, queries: list[dict]) -> tuple[list[list[str]], dict]:
    """ids per query (cached 20 h) and the compact records (cached until `modified` changes)."""
    ids: list = [None] * len(queries)
    modified: dict = {}
    todo = []
    for i, q in enumerate(queries):
        k = M.query_key(q)
        if k in ctx.osv_memo:
            ids[i] = ctx.osv_memo[k]
            continue
        row = await cache_get(db, k)
        if fresh(row, OSV_QUERY_TTL, ctx.now):
            ids[i] = [v["id"] for v in (row.data or {}).get("vulns", [])]
            for v in (row.data or {}).get("vulns", []):
                modified[v["id"]] = v.get("modified")
            ctx.osv_memo[k] = ids[i]
        else:
            todo.append(i)
    if todo:
        res = await OSV.querybatch([{"package": {"name": queries[i]["name"], "ecosystem": queries[i]["ecosystem"]},
                                     "version": queries[i]["version"]} for i in todo], ctx.client)
        ctx.count("osv", -(-len(todo) // OSV.BATCH))
        for i, vulns in zip(todo, res):
            ids[i] = [v["id"] for v in vulns]
            for v in vulns:
                modified[v["id"]] = v.get("modified")
            k = M.query_key(queries[i])
            ctx.osv_memo[k] = ids[i]
            await cache_put(db, k, {"vulns": vulns}, at=ctx.now)
    wanted = sorted({v for lst in ids for v in (lst or [])})
    records, fetch = {}, []
    for vid in wanted:
        row = await cache_get(db, f"osv:{vid}")
        if row is not None and (modified.get(vid) is None or row.modified == modified.get(vid)):
            records[vid] = row.data
        else:
            fetch.append(vid)
    if fetch:
        got, failed = await OSV.get_vulns(fetch, ctx.client)
        ctx.count("osv", len(fetch))
        for vid, rec in got.items():
            c = OSV.compact(rec)
            records[vid] = c
            await cache_put(db, f"osv:{vid}", c, modified=rec.get("modified"), at=ctx.now)
        if failed:
            print(f"[vuln] OSV: {len(failed)} record(s) could not be read: {', '.join(failed[:5])}")
    return [lst or [] for lst in ids], records


# ══════════════════════════════════════ NVD ════════════════════════════════════
def _compact_nvd(parsed: dict, vendor: str, product: str) -> dict:
    """Keep only the configuration nodes that matter for this product (its cpeMatch entries + OS nodes)."""
    confs = []
    for conf in parsed.get("configurations") or []:
        nodes = []
        for n in conf.get("nodes") or []:
            cms = [cm for cm in (n.get("cpeMatch") or [])
                   if NVD._names_product(cm, vendor, product) or (NVD.split_cpe(cm.get("criteria") or "") or [""])[0] == "o"]
            if cms:
                nodes.append({"operator": n.get("operator"), "negate": n.get("negate"), "cpeMatch": cms[:40]})
        if nodes:
            confs.append({"operator": conf.get("operator"), "nodes": nodes})
    out = {k: parsed.get(k) for k in ("id", "published", "last_modified", "status", "cvss", "cvss_vector", "cvss_version")}
    out["summary"] = (parsed.get("summary") or "")[:300]
    out["configurations"] = confs
    return out


async def nvd_for(db, ctx: Ctx, products: set) -> tuple[dict, list[str]]:
    """{(vendor, product): [compact cves]} and the products that could not be fetched this pass."""
    out, missing = {}, []
    for vendor, product in sorted(products):
        key = f"nvd:{vendor}:{product}"
        if key in ctx.nvd_memo:
            out[(vendor, product)] = ctx.nvd_memo[key]
            continue
        row = await cache_get(db, key)
        if fresh(row, NVD_PRODUCT_TTL, ctx.now):
            out[(vendor, product)] = (row.data or {}).get("cves", [])
            ctx.nvd_memo[key] = out[(vendor, product)]
            continue
        try:
            since = _aware(row.fetched_at) - timedelta(hours=1) if row is not None and row.data and ctx.now - _aware(row.fetched_at) < timedelta(days=110) else None
            got = await NVD.cves_for_product(vendor, product, api_key=ctx.nvd_key, client=ctx.client, limiter=ctx.nvd_limiter,
                                             since=since, until=ctx.now if since else None)
            ctx.count("nvd")
            fresh_list = [_compact_nvd(NVD.parse_cve(c), vendor, product) for c in got]
            if since is not None:
                by = {c["id"]: c for c in (row.data or {}).get("cves", [])}
                for c in fresh_list:
                    by[c["id"]] = c
                cves = [c for c in by.values() if (c.get("status") or "").lower() != "rejected"]
            else:
                cves = [c for c in fresh_list if (c.get("status") or "").lower() != "rejected"]
            await cache_put(db, key, {"cves": cves, "mode": "incremental" if since else "full"}, at=ctx.now)
            out[(vendor, product)] = cves
            ctx.nvd_memo[key] = cves
            ctx.ok("nvd")
        except SourceError as e:
            ctx.fail("nvd", e)
            missing.append(f"{vendor}:{product}")
            if row is not None:
                out[(vendor, product)] = (row.data or {}).get("cves", [])        # stale answer is still the best we have
            if e.offline or e.quota:
                # do not try the remaining products in this pass
                rest = [p for p in sorted(products) if f"{p[0]}:{p[1]}" not in missing and p not in out]
                missing.extend(f"{v}:{p}" for v, p in rest)
                for v, p in rest:
                    r2 = await cache_get(db, f"nvd:{v}:{p}")
                    if r2 is not None:
                        out[(v, p)] = (r2.data or {}).get("cves", [])
                break
    return out, missing


# ═════════════════════════════════════ MSRC ════════════════════════════════════
async def msrc_months(db, ctx: Ctx) -> tuple[list[dict], bool]:
    """The cached compact monthly documents (fetched when stale) and whether every month is available."""
    if ctx.msrc_memo is not None:
        return ctx.msrc_memo, ctx.status.get("msrc", {}).get("error") is None
    out, complete = [], True
    ids = MSRC.month_ids(ctx.now.date(), int(ctx.settings.msrc_months or 6))
    for n, mid in enumerate(ids):
        key = f"msrc:{mid}"
        row = await cache_get(db, key)
        ttl = timedelta(hours=24) if n < 2 else timedelta(days=7)
        if fresh(row, ttl, ctx.now):
            if not (row.data or {}).get("missing"):
                out.append(row.data)
            continue
        try:
            doc = await MSRC.fetch_month(mid, ctx.client)
            ctx.count("msrc")
            data = {"missing": True} if doc is None else MSRC.compact(doc)
            await cache_put(db, key, data, at=ctx.now)
            if doc is not None:
                out.append(data)
            ctx.ok("msrc")
        except SourceError as e:
            ctx.fail("msrc", e)
            complete = False
            if row is not None and not (row.data or {}).get("missing"):
                out.append(row.data)
            if e.offline:
                for mid2 in ids[n + 1:]:
                    r2 = await cache_get(db, f"msrc:{mid2}")
                    if r2 is not None and not (r2.data or {}).get("missing"):
                        out.append(r2.data)
                break
    ctx.msrc_memo = out
    return out, complete


async def cached_msrc(db) -> list[dict]:
    rows = (await db.execute(select(VulnSourceCache).where(VulnSourceCache.key.like("msrc:%")))).scalars().all()
    return [r.data for r in rows if r.data and not r.data.get("missing")]


# ════════════════════════════════════ matching ═════════════════════════════════
async def match_agent(db, ctx: Ctx, inv: VulnInventory) -> dict:
    """Match one inventory against every enabled source and apply the findings. Returns the summary."""
    invd = {"os_id": inv.os_id, "os_version": inv.os_version, "os_facts": inv.os_facts or {}, "pkg_format": inv.pkg_format,
            "items": inv.items or [], "advisories": inv.advisories or []}
    cands, ok, summary = [], set(), {"at": ctx.now.isoformat(), "sources": {}, "complete": True}
    srcs = ctx.sources

    def note(src, **kw):
        summary["sources"].setdefault(src, {}).update(kw)

    if inv.os_family == "linux":
        if inv.pkg_format == "rpm":
            if (inv.errors or {}).get("advisories"):
                note("vendor", skipped=(inv.errors or {}).get("advisories"))
            else:
                v = M.match_vendor(invd)
                cands += v
                ok.add("vendor")
                note("vendor", findings=len(v), advisories=len(invd["advisories"]))
        if srcs.get("osv"):
            queries, reason = M.linux_queries(invd)
            if reason:
                note("osv", skipped=reason)
                ok.add("osv")
            elif queries:
                try:
                    ids, records = await osv_for(db, ctx, queries)
                    o, dropped = M.match_osv(queries, ids, records)
                    cands += o
                    ok.add("osv")
                    ctx.ok("osv")
                    note("osv", queries=len(queries), findings=len(o), not_affected_after_check=dropped,
                         ecosystem=queries[0]["ecosystem"])
                except SourceError as e:
                    ctx.fail("osv", e)
                    note("osv", error=str(e)[:200])
                    summary["complete"] = False
    elif inv.os_family == "windows":
        if srcs.get("msrc"):
            months, complete = await msrc_months(db, ctx)
            ms, reason = M.match_msrc(invd, months)
            cands += ms
            if complete and months:
                ok.add("msrc")
            else:
                summary["complete"] = summary["complete"] and bool(months) and complete
            note("msrc", findings=len(ms), months=len(months), **({"skipped": reason} if reason else {}))
        if srcs.get("nvd"):
            mapped, unmapped = M.windows_programs(invd, ctx.settings.custom_mappings or [])
            products = {(x["map"]["vendor"], x["map"]["product"]) for x in mapped}
            cves, missing = await nvd_for(db, ctx, products)
            n = M.match_nvd(mapped, cves)
            cands += n
            if not missing:
                ok.add("nvd")
            else:
                summary["complete"] = False
            note("nvd", programs=len(invd["items"]), mapped=len(mapped), unmapped=len(unmapped), products=len(products),
                 findings=len(n), **({"not_fetched": missing[:20]} if missing else {}))
    else:
        note("os", skipped=f"unknown OS family '{inv.os_family}'")
    merged = M.merge(cands)
    counts = await store.apply(db, inv.agent_name, merged, ok, ctx.now)
    summary["counts"] = counts
    summary["ok_sources"] = sorted(ok)
    inv.matched_at = ctx.now
    inv.match_summary = summary
    if summary["complete"]:
        inv.matched_hash = inv.items_hash
    await store.enrich(db, inv.agent_name)
    return summary


def due(inv: VulnInventory, s: VulnSettings, t: datetime) -> bool:
    """Is this inventory due for (re)matching? See the module docstring."""
    m = _aware(inv.matched_at)
    if m is None:
        return True
    age = t - m
    complete = (inv.match_summary or {}).get("complete", True)
    if inv.items_hash != inv.matched_hash:
        # changed inventory: at once after a complete match; after RETRY_INCOMPLETE when the last try had a source down
        return complete or age >= RETRY_INCOMPLETE
    if not complete and age >= RETRY_INCOMPLETE:
        return True
    if age >= timedelta(hours=max(1, int(s.rematch_hours or 24))):
        return True
    req = _aware(s.sync_requested_at)
    return bool(req and req > m)


# ═══════════════════════════════════ enrichment ════════════════════════════════
async def _open_cves(db) -> list[str]:
    return [c for (c,) in (await db.execute(select(VulnFindings.cve).where(VulnFindings.state != "fixed").distinct())).all()]


async def _ensure_cache_rows(db, cves: list[str]):
    if cves:
        await db.execute(pg_insert(VulnCveCache).values([{"cve": c, "kev": False, "updated_at": now()} for c in cves])
                         .on_conflict_do_nothing(index_elements=["cve"]))


def _d(v) -> Optional[date]:
    try:
        return date.fromisoformat(str(v)[:10]) if v else None
    except ValueError:
        return None


async def refresh_kev(db, ctx: Ctx, force: bool = False) -> Optional[dict]:
    if not ctx.sources.get("kev"):
        return None
    row = await cache_get(db, "kev:catalog")
    if not force and fresh(row, KEV_TTL, ctx.now):
        return row.data
    try:
        cat = await KEV.fetch(ctx.client)
        ctx.count("kev")
        await cache_put(db, "kev:catalog", cat, modified=str(cat.get("version") or ""), at=ctx.now)
        ctx.ok("kev", catalog_version=cat.get("version"), count=cat.get("count"))
        return cat
    except SourceError as e:
        ctx.fail("kev", e)
        return row.data if row is not None else None


async def apply_kev(db, cat: Optional[dict], cves: list[str]):
    if not cat:
        return
    items = cat.get("items") or {}
    for c in cves:
        k = items.get(c)
        await db.execute(text("""UPDATE vuln_cve_cache SET kev = :kev, kev_added = :added, kev_due = :due,
                                 kev_ransomware = :rw, kev_name = :name, updated_at = now() WHERE cve = :cve
                                 AND (kev IS DISTINCT FROM :kev OR kev_due IS DISTINCT FROM :due)"""),
                         {"cve": c, "kev": bool(k), "added": _d(k.get("added")) if k else None, "due": _d(k.get("due")) if k else None,
                          "rw": k.get("ransomware") if k else None, "name": (k.get("name") or "")[:255] if k else None})


async def refresh_epss(db, ctx: Ctx, cves: list[str]):
    if not ctx.sources.get("epss") or not cves:
        return
    cutoff = ctx.now - EPSS_TTL
    stale = [c for (c,) in (await db.execute(select(VulnCveCache.cve).where(
        VulnCveCache.cve.in_(cves), (VulnCveCache.epss_checked_at.is_(None)) | (VulnCveCache.epss_checked_at < cutoff)))).all()
             if c.startswith("CVE-")][:3000]
    if not stale:
        return
    try:
        got = await EPSS.scores(stale, ctx.client)
        ctx.count("epss", -(-len(stale) // EPSS.BATCH))
        for c in stale:
            g = got.get(c) or {}
            await db.execute(text("""UPDATE vuln_cve_cache SET epss = :e, epss_percentile = :p, epss_date = :d,
                                     epss_checked_at = :t, updated_at = now() WHERE cve = :c"""),
                             {"c": c, "e": g.get("epss"), "p": g.get("percentile"), "d": _d(g.get("date")), "t": ctx.now})
        ctx.ok("epss", scored=len(got))
    except SourceError as e:
        ctx.fail("epss", e)


async def refresh_nvd_cves(db, ctx: Ctx, cves: list[str], budget: Optional[int] = None):
    """CVSS / summary for CVEs whose score is unknown (or older than 30 days), within the NVD rate limit."""
    if not ctx.sources.get("nvd") or not cves:
        return
    budget = budget if budget is not None else (40 if ctx.nvd_key else 8)
    cutoff = ctx.now - NVD_CVE_RECHECK
    todo = [c for (c,) in (await db.execute(select(VulnCveCache.cve).where(
        VulnCveCache.cve.in_(cves), (VulnCveCache.nvd_checked_at.is_(None)) | (VulnCveCache.nvd_checked_at < cutoff))
        .order_by(VulnCveCache.nvd_checked_at.asc().nullsfirst()))).all() if c.startswith("CVE-")][:budget]
    for c in todo:
        try:
            obj = await NVD.cve(c, api_key=ctx.nvd_key, client=ctx.client, limiter=ctx.nvd_limiter)
            ctx.count("nvd")
        except SourceError as e:
            ctx.fail("nvd", e)
            break
        p = NVD.parse_cve(obj) if obj else {}
        await db.execute(text("""UPDATE vuln_cve_cache SET cvss = COALESCE(:cvss, cvss), cvss_vector = COALESCE(:vec, cvss_vector),
                                 cvss_version = COALESCE(:ver, cvss_version), cvss_source = CASE WHEN :cvss IS NULL THEN cvss_source ELSE 'nvd' END,
                                 summary = COALESCE(:summary, summary), published = COALESCE(:pub, published),
                                 cwe = COALESCE(CAST(:cwe AS jsonb), cwe), "references" = COALESCE(CAST(:refs AS jsonb), "references"),
                                 nvd_checked_at = :t, updated_at = now() WHERE cve = :c"""),
                         {"c": c, "cvss": p.get("cvss"), "vec": p.get("cvss_vector"), "ver": p.get("cvss_version"),
                          "summary": (p.get("summary") or None), "pub": _ts(p.get("published")),
                          "cwe": json.dumps(p.get("cwe")) if p.get("cwe") else None,
                          "refs": json.dumps(p.get("references")) if p.get("references") else None, "t": ctx.now})
        ctx.ok("nvd")


def _ts(v):
    if not v:
        return None
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


async def seed_cache_from_findings(db):
    """CVSS / summary the sources already gave (MSRC, OSV vectors) for CVEs the NVD has not scored yet."""
    await db.execute(text("""
        UPDATE vuln_cve_cache c SET cvss = s.cvss, cvss_source = s.source, updated_at = now()
        FROM (SELECT DISTINCT ON (cve) cve, (detail->>'source_cvss')::float AS cvss, source FROM vuln_findings
              WHERE detail->>'source_cvss' IS NOT NULL ORDER BY cve, source) s
        WHERE c.cve = s.cve AND c.cvss IS NULL AND s.cvss IS NOT NULL"""))


# ═════════════════════════════════════ the pass ════════════════════════════════
def _client() -> httpx.AsyncClient:
    if CLIENT_FACTORY is not None:
        return CLIENT_FACTORY()
    return httpx.AsyncClient(timeout=TIMEOUT, headers={"User-Agent": UA}, follow_redirects=True)


async def pass_once(force_agents: Optional[list[str]] = None, force_kev: bool = False) -> dict:
    """One pass (see the module docstring). Returns what it did; {'skipped': True} when another replica holds the lock."""
    from db.db import get_async_session
    from models.agent_model import Agents
    out = {"matched": [], "expired": [], "errors": []}
    from db.locks import advisory_lock   # v9.3: lock on its own connection (the session swaps connections at commit)
    async with advisory_lock(LOCK_ID) as got, get_async_session() as db:
        if not got:
            return {"skipped": True}
        STATE["running"] = True
        try:
            s = await get_settings(db)
            t = now()
            async with _client() as client:
                ctx = Ctx(s, client, t)
                expired = await store.expire_accepted(db, t)
                if expired:
                    from utils.audit import audit
                    for e in expired:
                        await audit(db, None, action="vuln.accept.expired", actor={"email": "system", "role": "system"},
                                    target_type="vuln_finding", target_id=e["id"], detail=e, commit=False)
                    out["expired"] = expired
                await db.commit()
                cat = await refresh_kev(db, ctx, force=force_kev)
                await db.commit()
                live = {a for (a,) in (await db.execute(select(Agents.agent_name).where(Agents.deactivated_at.is_(None)))).all()}
                invs = (await db.execute(select(VulnInventory).order_by(VulnInventory.changed_at.desc().nullslast()))).scalars().all()
                todo = [i for i in invs if i.agent_name in live and (force_agents is not None and i.agent_name in force_agents
                                                                      or force_agents is None and due(i, s, t))][:MAX_AGENTS_PER_PASS]
                for inv in todo:
                    try:
                        summ = await match_agent(db, ctx, inv)
                        await db.commit()
                        out["matched"].append({"agent": inv.agent_name, **summ.get("counts", {}), "complete": summ["complete"]})
                        STATE["matched"] += 1
                    except Exception as e:                       # noqa: BLE001 — one agent never stops the pass
                        await db.rollback()
                        out["errors"].append(f"{inv.agent_name}: {e}")
                        print(f"[vuln] match {inv.agent_name} failed: {e!r}")
                if todo and s.sync_requested_at and force_agents is None and len(todo) < MAX_AGENTS_PER_PASS:
                    s.sync_requested_at = None
                cves = await _open_cves(db)
                await _ensure_cache_rows(db, cves)
                await db.commit()
                await seed_cache_from_findings(db)
                await apply_kev(db, cat, cves)
                await db.commit()
                await refresh_nvd_cves(db, ctx, cves)
                await db.commit()
                await refresh_epss(db, ctx, cves)
                await db.commit()
                n = await store.enrich(db)
                out["enriched"] = n
                for src, c in ctx.calls.items():
                    ctx.status.setdefault(src, {})["calls_last_pass"] = c
                s = await get_settings(db)
                s.status = ctx.status
                await db.commit()
            STATE["last_error"] = None
        except Exception as e:                                   # noqa: BLE001
            await db.rollback()
            STATE["last_error"] = f"{e.__class__.__name__}: {e}"
            out["errors"].append(STATE["last_error"])
            print(f"[vuln] pass failed: {e!r}")
        finally:
            STATE["running"] = False
    STATE["passes"] += 1
    STATE["last_pass"] = now().isoformat()
    return out


async def run():
    global _WAKE
    _WAKE = asyncio.Event()
    print("[vuln] vulnerability matching service started")
    await asyncio.sleep(20)
    while True:
        try:
            await pass_once()
        except asyncio.CancelledError:
            raise
        except Exception as e:                                   # noqa: BLE001
            print(f"[vuln] pass skipped: {e!r}")
        try:
            await asyncio.wait_for(_WAKE.wait(), timeout=PASS_SECONDS)
        except asyncio.TimeoutError:
            pass
        _WAKE.clear()


async def source_status(db) -> dict:
    """For the console: per source enabled / last ok / error / unreachable since, and the cache sizes."""
    s = await get_settings(db)
    st = s.status or {}
    en = sources_of(s)
    out = []
    for k, label in SOURCE_LABELS.items():
        x = st.get(k) or {}
        out.append({"id": k, "label": label, "enabled": bool(en.get(k)), "last_ok": x.get("last_ok"), "last_error": x.get("last_error"),
                    "error": x.get("error"), "unreachable_since": x.get("unreachable_since"), "quota_until": x.get("quota_until"),
                    "calls_last_pass": x.get("calls_last_pass"), "detail": {kk: x.get(kk) for kk in ("catalog_version", "count", "scored") if x.get(kk) is not None}})
    sizes = dict((await db.execute(text("""SELECT split_part(key, ':', 1) AS k, count(*) FROM vuln_source_cache GROUP BY 1"""))).all())
    return {"sources": out, "cache": sizes, "service": dict(STATE), "nvd_key": bool(s.nvd_api_key_enc),
            "unreachable": [x for x in out if x["enabled"] and x["unreachable_since"]]}
