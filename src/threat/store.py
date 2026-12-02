"""The local threat database (v9.1): normalise indicators, upsert feed / lookup
results, answer "what do we know about X" fast, and age rows out.

Two read paths:
  * `MatchIndex` — an in-memory snapshot of every malicious / suspicious indicator
    (sets of ips / domains / urls / hashes + the CIDR list), refreshed every
    INDEX_TTL seconds; the ingest hook matches thousands of events against it
    without a query per event.
  * `verdict_for(db, type, value)` — the full merged view for the API
    (every source's row, the lookup cache, the allow list, related hits).

Merging: allow list wins; otherwise the worst verdict wins and the score is the
highest among the sources that gave that verdict.
"""
from __future__ import annotations

import ipaddress
import time
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from sqlalchemy import select, delete, func, or_, and_, update, bindparam

from models.threat_model import ThreatIndicators, ThreatLookups, ThreatAllowList, ThreatSources, ThreatHits
from threat import feeds as F

TYPES = ("ip", "cidr", "domain", "url", "sha256", "md5", "path")
VERDICTS = ("malicious", "suspicious", "clean", "unknown")
_RANK = {"malicious": 3, "suspicious": 2, "unknown": 1, "clean": 0}
INDEX_TTL = 60.0
CACHE_TTL_HOURS = {"malicious": 24, "suspicious": 12, "clean": 72, "unknown": 6, "error": 1}


def _now():
    return datetime.now(timezone.utc)


def normalize(type_: Optional[str], value: str) -> tuple[str, str]:
    """(type, canonical value). Type may be omitted (guessed). Raises ValueError."""
    v = (value or "").strip()
    if not v:
        raise ValueError("value is required")
    t = (type_ or "").strip().lower()
    if not t:
        t, c = F.classify(v)
        if not t:
            raise ValueError(f"'{value}' is not an IP, CIDR, domain, URL or file hash")
        return t, c
    if t == "hash":
        t2, h = F.norm_hash(v)
        if not t2:
            raise ValueError("a hash must be sha256 (64 hex) or md5 (32 hex)")
        return t2, h
    if t not in TYPES:
        raise ValueError(f"type must be one of {', '.join(TYPES)}")
    if t == "ip":
        c = F.norm_ip(v)
        if not c:
            if F.norm_cidr(v) and "/" in v:
                return "cidr", F.norm_cidr(v)
            raise ValueError(f"'{value}' is not an IP address")
        return t, c
    if t == "cidr":
        c = F.norm_cidr(v)
        if not c:
            raise ValueError(f"'{value}' is not a CIDR range")
        if "/" not in v:
            return "ip", str(ipaddress.ip_network(c).network_address)
        return t, c
    if t == "domain":
        c = F.norm_domain(v)
        if not c:
            raise ValueError(f"'{value}' is not a domain name")
        return t, c
    if t == "url":
        c = F.norm_url(v)
        if not c:
            raise ValueError(f"'{value}' is not a URL")
        return t, c
    if t in ("sha256", "md5"):
        t2, h = F.norm_hash(v)
        if t2 != t:
            raise ValueError(f"'{value}' is not a {t} hash")
        return t, h
    if t == "path":
        if len(v) > 1024:
            raise ValueError("path too long")
        return t, v
    raise ValueError(f"type must be one of {', '.join(TYPES)}")


def norm_verdict(v: Optional[str]) -> str:
    s = (v or "unknown").strip().lower()
    if s not in VERDICTS:
        raise ValueError(f"verdict must be one of {', '.join(VERDICTS)}")
    return s


# ── writes ───────────────────────────────────────────────────────────────
async def upsert_many(db, source: str, items: Iterable[dict], expires_at: Optional[datetime],
                      created_by: Optional[str] = None) -> dict:
    """Insert new (type, value) rows for `source`, refresh last_seen / expiry / verdict of the
    ones already there. Returns {"new", "updated", "total"}."""
    items = list(items)
    now = _now()
    existing = {(t, v): i for i, t, v in (await db.execute(
        select(ThreatIndicators.id, ThreatIndicators.type, ThreatIndicators.value)
        .where(ThreatIndicators.source == source))).all()}
    new_rows, upd = [], []
    seen: set[tuple] = set()
    for it in items:
        key = (it["type"], it["value"])
        if key in seen:
            continue
        seen.add(key)
        base = {"verdict": it.get("verdict") or "unknown", "score": int(it.get("score") or 0),
                "categories": list(it.get("categories") or []), "tags": list(it.get("tags") or []),
                "malware_family": (it.get("malware_family") or None), "raw": it.get("raw") or {},
                "last_seen": now, "expires_at": it.get("expires_at", expires_at)}
        if key in existing:
            upd.append({"b_id": existing[key], **base})
        else:
            new_rows.append({"type": it["type"], "value": it["value"], "source": source, "note": it.get("note"),
                             "first_seen": it.get("first_seen") or now, "created_by": created_by, **base})
    for i in range(0, len(new_rows), 2000):
        await db.execute(ThreatIndicators.__table__.insert(), new_rows[i:i + 2000])
    if upd:
        T = ThreatIndicators.__table__                      # Core update: a plain executemany, no ORM identity sync
        stmt = (T.update().where(T.c.id == bindparam("b_id"))
                .values(verdict=bindparam("verdict"), score=bindparam("score"),
                        categories=bindparam("categories"), tags=bindparam("tags"),
                        malware_family=bindparam("malware_family"), raw=bindparam("raw"),
                        last_seen=bindparam("last_seen"), expires_at=bindparam("expires_at")))
        for i in range(0, len(upd), 2000):
            await db.execute(stmt, upd[i:i + 2000])
    _INDEX.invalidate()
    return {"new": len(new_rows), "updated": len(upd), "total": len(seen)}


async def remove_stale(db, source: str, keep: Iterable[tuple[str, str]], grace: timedelta = timedelta(hours=6)) -> int:
    """A feed is a full list: rows of this source that the latest download no longer
    lists expire `grace` from now (not at once — a transient short download must not
    unblock everything)."""
    keep = set(keep)
    rows = (await db.execute(select(ThreatIndicators.id, ThreatIndicators.type, ThreatIndicators.value, ThreatIndicators.expires_at)
                             .where(ThreatIndicators.source == source))).all()
    soon = _now() + grace
    ids = [i for i, t, v, exp in rows if (t, v) not in keep and (exp is None or exp > soon)]
    for i in range(0, len(ids), 5000):
        await db.execute(update(ThreatIndicators).where(ThreatIndicators.id.in_(ids[i:i + 5000])).values(expires_at=soon))
    return len(ids)


async def expire(db) -> list[tuple[str, str]]:
    """Delete rows past their expiry; returns the (type, value) pairs that no longer have
    ANY non-expired row (so automatic blocks can be lifted)."""
    now = _now()
    gone = (await db.execute(select(ThreatIndicators.type, ThreatIndicators.value)
                             .where(ThreatIndicators.expires_at.isnot(None), ThreatIndicators.expires_at <= now)
                             .distinct())).all()
    if not gone:
        return []
    await db.execute(delete(ThreatIndicators).where(ThreatIndicators.expires_at.isnot(None), ThreatIndicators.expires_at <= now))
    still = set((await db.execute(select(ThreatIndicators.type, ThreatIndicators.value)
                                  .where(or_(*[and_(ThreatIndicators.type == t, ThreatIndicators.value == v) for t, v in gone[:500]]))
                                  .distinct())).all()) if gone else set()
    await db.execute(delete(ThreatLookups).where(ThreatLookups.expires_at <= now - timedelta(days=7)))
    _INDEX.invalidate()
    return [(t, v) for t, v in gone if (t, v) not in still]


async def cache_put(db, source: str, type_: str, value: str, res: dict, ttl_hours: Optional[float] = None) -> ThreatLookups:
    """Store one on-demand lookup (or its error) with a TTL by verdict."""
    verdict = res.get("verdict") or ("unknown" if not res.get("error") else "unknown")
    hours = ttl_hours if ttl_hours is not None else CACHE_TTL_HOURS["error" if res.get("error") else verdict]
    row = (await db.execute(select(ThreatLookups).where(ThreatLookups.type == type_, ThreatLookups.value == value,
                                                        ThreatLookups.source == source))).scalars().first()
    if not row:
        row = ThreatLookups(type=type_, value=value, source=source)
        db.add(row)
    row.verdict, row.score = verdict, int(res.get("score") or 0)
    row.categories = list(res.get("categories") or [])
    row.malware_family = res.get("malware_family")
    row.raw, row.error = res.get("raw") or {}, res.get("error")
    row.looked_up_at = _now()
    row.expires_at = _now() + timedelta(hours=hours)
    return row


async def cache_get(db, source: str, type_: str, value: str) -> Optional[ThreatLookups]:
    row = (await db.execute(select(ThreatLookups).where(ThreatLookups.type == type_, ThreatLookups.value == value,
                                                        ThreatLookups.source == source))).scalars().first()
    if row and row.expires_at and row.expires_at > _now():
        return row
    return None


# ── the in-memory index for ingest ───────────────────────────────────────
class MatchIndex:
    """Every malicious / suspicious indicator, grouped for O(1) lookups + CIDR scan.
    Allow-listed values are excluded here already."""

    def __init__(self):
        self.at = 0.0
        self.ips: dict[str, dict] = {}
        self.domains: dict[str, dict] = {}
        self.urls: dict[str, dict] = {}
        self.hashes: dict[str, dict] = {}
        self.paths: dict[str, dict] = {}
        self.cidrs: list[tuple[ipaddress._BaseNetwork, dict]] = []
        self.allow = AllowList([])
        self.count = 0

    def invalidate(self):
        self.at = 0.0

    def fresh(self) -> bool:
        return time.monotonic() - self.at < INDEX_TTL and self.at > 0

    async def refresh(self, db, force: bool = False) -> "MatchIndex":
        if self.fresh() and not force:
            return self
        now = _now()
        allow = AllowList((await db.execute(select(ThreatAllowList))).scalars().all())
        rows = (await db.execute(select(ThreatIndicators.type, ThreatIndicators.value, ThreatIndicators.source,
                                        ThreatIndicators.verdict, ThreatIndicators.score, ThreatIndicators.categories,
                                        ThreatIndicators.malware_family)
                                 .where(ThreatIndicators.verdict.in_(("malicious", "suspicious")),
                                        or_(ThreatIndicators.expires_at.is_(None), ThreatIndicators.expires_at > now)))).all()
        lk = (await db.execute(select(ThreatLookups.type, ThreatLookups.value, ThreatLookups.source, ThreatLookups.verdict,
                                      ThreatLookups.score, ThreatLookups.categories, ThreatLookups.malware_family)
                               .where(ThreatLookups.verdict.in_(("malicious", "suspicious")), ThreatLookups.expires_at > now))).all()
        ips, domains, urls, hashes, paths, cidrs = {}, {}, {}, {}, {}, []
        n = 0
        for t, v, src, verdict, score, cats, fam in list(rows) + list(lk):
            if allow.covers(t, v):
                continue
            n += 1
            info = {"verdict": verdict, "score": int(score or 0), "source": src, "categories": list(cats or []),
                    "malware_family": fam}
            tgt = {"ip": ips, "domain": domains, "url": urls, "sha256": hashes, "md5": hashes, "path": paths}.get(t)
            if t == "cidr":
                try:
                    cidrs.append((ipaddress.ip_network(v, strict=False), info))
                except ValueError:
                    continue
                continue
            if tgt is None:
                continue
            cur = tgt.get(v)
            if cur is None or _RANK[verdict] > _RANK[cur["verdict"]] or (verdict == cur["verdict"] and info["score"] > cur["score"]):
                tgt[v] = info
        cidrs.sort(key=lambda t: -t[0].prefixlen)
        self.ips, self.domains, self.urls, self.hashes, self.paths, self.cidrs, self.allow = ips, domains, urls, hashes, paths, cidrs, allow
        self.count = n
        self.at = time.monotonic()
        return self

    def match(self, type_: str, value: str) -> Optional[dict]:
        """{verdict, score, source, categories, malware_family, matched (the indicator)} or None."""
        if not value:
            return None
        if type_ == "ip":
            hit = self.ips.get(value)
            if hit:
                return {**hit, "matched": value, "matched_type": "ip"}
            if self.cidrs:
                try:
                    a = ipaddress.ip_address(value)
                except ValueError:
                    return None
                for net, info in self.cidrs:
                    if net.version == a.version and a in net:
                        return {**info, "matched": str(net), "matched_type": "cidr"}
            return None
        if type_ == "domain":
            d = value
            while d:
                hit = self.domains.get(d)
                if hit:
                    return {**hit, "matched": d, "matched_type": "domain"}
                if "." not in d:
                    break
                d = d.split(".", 1)[1]
                if d.count(".") == 0:
                    break
            return None
        if type_ == "url":
            hit = self.urls.get(value) or self.urls.get(value.rstrip("/"))
            if hit:
                return {**hit, "matched": value, "matched_type": "url"}
            host = F.host_of_url(value)
            if host:
                if F.norm_ip(host):
                    return self.match("ip", F.norm_ip(host))
                return self.match("domain", host)
            return None
        if type_ in ("sha256", "md5"):
            hit = self.hashes.get(value)
            return {**hit, "matched": value, "matched_type": type_} if hit else None
        if type_ == "path":
            hit = self.paths.get(value) or self.paths.get(value.lower())
            return {**hit, "matched": value, "matched_type": "path"} if hit else None
        return None


class AllowList:
    def __init__(self, rows):
        self.exact: set[tuple[str, str]] = set()
        self.cidrs: list = []
        self.domains: set[str] = set()
        for r in rows:
            t, v = r.type, r.value
            self.exact.add((t, v))
            if t == "cidr":
                try:
                    self.cidrs.append(ipaddress.ip_network(v, strict=False))
                except ValueError:
                    pass
            if t == "domain":
                self.domains.add(v)

    def covers(self, type_: str, value: str) -> bool:
        if (type_, value) in self.exact:
            return True
        if type_ == "ip" and self.cidrs:
            try:
                a = ipaddress.ip_address(value)
                return any(a in n for n in self.cidrs if n.version == a.version)
            except ValueError:
                return False
        if type_ == "cidr" and self.cidrs:
            try:
                n = ipaddress.ip_network(value, strict=False)
                return any(n.version == m.version and n.subnet_of(m) for m in self.cidrs)
            except ValueError:
                return False
        if type_ == "domain" and self.domains:
            d = value
            while d:
                if d in self.domains:
                    return True
                if "." not in d:
                    break
                d = d.split(".", 1)[1]
        if type_ == "url":
            host = F.host_of_url(value)
            if host:
                return self.covers("ip", host) if F.norm_ip(host) else self.covers("domain", host)
        return False


_INDEX = MatchIndex()


async def index(db, force: bool = False) -> MatchIndex:
    return await _INDEX.refresh(db, force)


def index_invalidate():
    _INDEX.invalidate()


# ── the merged view ──────────────────────────────────────────────────────
def _row_view(r) -> dict:
    return {"source": r.source, "verdict": r.verdict, "score": int(r.score or 0), "categories": list(r.categories or []),
            "tags": list(getattr(r, "tags", None) or []), "malware_family": r.malware_family,
            "first_seen": getattr(r, "first_seen", None).isoformat() if getattr(r, "first_seen", None) else None,
            "last_seen": (getattr(r, "last_seen", None) or getattr(r, "looked_up_at", None)).isoformat()
            if (getattr(r, "last_seen", None) or getattr(r, "looked_up_at", None)) else None,
            "expires_at": r.expires_at.isoformat() if r.expires_at else None, "note": getattr(r, "note", None),
            "error": getattr(r, "error", None), "raw": r.raw or {}, "cached": isinstance(r, ThreatLookups),
            "id": r.id, "created_by": getattr(r, "created_by", None)}


def merge(views: list[dict], allow: Optional[dict] = None) -> dict:
    if allow:
        return {"verdict": "clean", "score": 0, "source": "allowlist", "categories": [], "malware_family": None,
                "allow_listed": True, "sources": [v["source"] for v in views]}
    best = None
    for v in views:
        if v.get("error") and v["verdict"] == "unknown":
            continue
        if best is None or _RANK[v["verdict"]] > _RANK[best["verdict"]] or (v["verdict"] == best["verdict"] and v["score"] > best["score"]):
            best = v
    if best is None:
        return {"verdict": "unknown", "score": 0, "source": None, "categories": [], "malware_family": None,
                "allow_listed": False, "sources": []}
    cats: list[str] = []
    for v in views:
        if v["verdict"] == best["verdict"]:
            for c in v["categories"]:
                if c not in cats:
                    cats.append(c)
    return {"verdict": best["verdict"], "score": best["score"], "source": best["source"], "categories": cats[:15],
            "malware_family": best["malware_family"] or next((v["malware_family"] for v in views if v["malware_family"]), None),
            "allow_listed": False, "sources": sorted({v["source"] for v in views})}


async def verdict_for(db, type_: str, value: str, with_related: bool = False) -> dict:
    """Everything known about one indicator: merged verdict + every source's view (+ CIDR
    rows covering an IP, the domain of a URL), allow-list state and (optionally) the
    latest hits and blocks."""
    now = _now()
    conds = [and_(ThreatIndicators.type == type_, ThreatIndicators.value == value)]
    if type_ == "ip":
        conds.append(ThreatIndicators.type == "cidr")           # filtered in Python below
    if type_ == "url":
        host = F.host_of_url(value)
        if host and F.norm_domain(host):
            conds.append(and_(ThreatIndicators.type == "domain", ThreatIndicators.value == F.norm_domain(host)))
    rows = (await db.execute(select(ThreatIndicators).where(or_(*conds),
                                                            or_(ThreatIndicators.expires_at.is_(None), ThreatIndicators.expires_at > now))
                             .order_by(ThreatIndicators.source))).scalars().all()
    if type_ == "ip":
        a = ipaddress.ip_address(value)
        rows = [r for r in rows if r.type != "cidr" or (lambda n: n.version == a.version and a in n)(ipaddress.ip_network(r.value, strict=False))]
    lk = (await db.execute(select(ThreatLookups).where(ThreatLookups.type == type_, ThreatLookups.value == value,
                                                       ThreatLookups.expires_at > now))).scalars().all()
    allow_rows = (await db.execute(select(ThreatAllowList))).scalars().all()
    al = AllowList(allow_rows)
    allow = None
    if al.covers(type_, value):
        allow = next(({"id": r.id, "type": r.type, "value": r.value, "note": r.note, "created_by": r.created_by}
                      for r in allow_rows if (r.type, r.value) == (type_, value)), None) or {"type": type_, "value": value, "note": "covered by a range / parent domain"}
    views = [dict(_row_view(r), matched=r.value, matched_type=r.type) for r in rows] + [_row_view(r) for r in lk]
    out = {"type": type_, "value": value, **merge(views, allow), "views": views, "allow": allow}
    if with_related:
        from models.threat_model import ThreatBlocks
        hits = (await db.execute(select(ThreatHits).where(ThreatHits.indicator_type == type_, ThreatHits.indicator_value == value)
                                 .order_by(ThreatHits.timestamp.desc()).limit(50))).scalars().all()
        out["hits"] = [hit_json(h) for h in hits]
        blocks = (await db.execute(select(ThreatBlocks).where(ThreatBlocks.indicator_type == type_, ThreatBlocks.indicator_value == value)
                                  .order_by(ThreatBlocks.created_at.desc()).limit(20))).scalars().all()
        out["blocks"] = [block_json(b) for b in blocks]
    return out


def hit_json(h: ThreatHits) -> dict:
    return {"id": h.id, "timestamp": h.timestamp.isoformat() if h.timestamp else None, "kind": h.kind,
            "indicator_type": h.indicator_type, "indicator_value": h.indicator_value, "source": h.source,
            "verdict": h.verdict, "score": h.score, "rule_id": h.rule_id, "rule_name": h.rule_name,
            "event_type": h.event_type, "event_ref": h.event_ref, "agent_name": h.agent_name, "site": h.site,
            "entity": h.entity, "action": h.action, "action_detail": h.action_detail, "event": h.event or {}}


def block_json(b) -> dict:
    return {"id": b.id, "indicator_type": b.indicator_type, "indicator_value": b.indicator_value, "source": b.source,
            "verdict": b.verdict, "score": b.score, "reason": b.reason, "target": b.target, "target_ref": b.target_ref,
            "active": b.active, "kept_by_admin": b.kept_by_admin, "kept_by": b.kept_by,
            "created_at": b.created_at.isoformat() if b.created_at else None,
            "released_at": b.released_at.isoformat() if b.released_at else None, "release_reason": b.release_reason}


# ── stats / search ───────────────────────────────────────────────────────
async def stats(db) -> dict:
    now = _now()
    live = or_(ThreatIndicators.expires_at.is_(None), ThreatIndicators.expires_at > now)
    by_type = dict((await db.execute(select(ThreatIndicators.type, func.count()).where(live).group_by(ThreatIndicators.type))).all())
    by_verdict = dict((await db.execute(select(ThreatIndicators.verdict, func.count()).where(live).group_by(ThreatIndicators.verdict))).all())
    by_source = {s: {"count": n, "last_seen": ls.isoformat() if ls else None} for s, n, ls in (await db.execute(
        select(ThreatIndicators.source, func.count(), func.max(ThreatIndicators.last_seen)).where(live).group_by(ThreatIndicators.source))).all()}
    total = sum(by_type.values())
    expiring = (await db.execute(select(func.count()).select_from(ThreatIndicators)
                                 .where(ThreatIndicators.expires_at.isnot(None), ThreatIndicators.expires_at <= now + timedelta(hours=24),
                                        ThreatIndicators.expires_at > now))).scalar() or 0
    cache_n = (await db.execute(select(func.count()).select_from(ThreatLookups).where(ThreatLookups.expires_at > now))).scalar() or 0
    cache_bad = (await db.execute(select(func.count()).select_from(ThreatLookups)
                                  .where(ThreatLookups.expires_at > now, ThreatLookups.verdict.in_(("malicious", "suspicious"))))).scalar() or 0
    since = now - timedelta(hours=24)
    hits_24h = dict((await db.execute(select(ThreatHits.action, func.count()).where(ThreatHits.timestamp >= since)
                                      .group_by(ThreatHits.action))).all())
    allow_n = (await db.execute(select(func.count()).select_from(ThreatAllowList))).scalar() or 0
    return {"total": total, "by_type": by_type, "by_verdict": by_verdict, "by_source": by_source, "expiring_24h": int(expiring),
            "lookup_cache": {"entries": int(cache_n), "bad": int(cache_bad)}, "hits_24h": {k: int(v) for k, v in hits_24h.items()},
            "allowlist": int(allow_n), "index": {"loaded": _INDEX.count, "age_seconds": int(time.monotonic() - _INDEX.at) if _INDEX.at else None}}


async def search(db, q: str, limit: int = 100) -> list[dict]:
    """Free-text search over the indicator table (value contains, malware family, note)."""
    q = (q or "").strip().lower()
    if not q:
        return []
    now = _now()
    like = f"%{q}%"
    rows = (await db.execute(select(ThreatIndicators).where(
        or_(ThreatIndicators.value.ilike(like), ThreatIndicators.malware_family.ilike(like), ThreatIndicators.note.ilike(like)),
        or_(ThreatIndicators.expires_at.is_(None), ThreatIndicators.expires_at > now))
        .order_by(ThreatIndicators.score.desc(), ThreatIndicators.last_seen.desc()).limit(limit))).scalars().all()
    return [dict(_row_view(r), type=r.type, value=r.value) for r in rows]


async def sources_map(db) -> dict[str, ThreatSources]:
    return {s.source_id: s for s in (await db.execute(select(ThreatSources))).scalars().all()}
