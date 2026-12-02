"""WAF analytics (v8.9) — Cloudflare-style dashboards from the gateways' per-minute
traffic rollups (waf_traffic_rollups, shipped by gateway/agent.py ≥ 8.9).

    GET /waf/analytics/requests       requests, data transfer, visits, cache hit rate, 5xx rate, TTFB; top everything
    GET /waf/analytics/visitors       pageviews, visits, geography, content, technology, traffic & network
    GET /waf/analytics/performance    edge TTFB and origin percentiles, HTTP / TLS versions, slowest paths, paths by bytes
    GET /waf/analytics/security       mitigated requests, outcomes, mitigations by action / product, top mitigated
    GET /waf/analytics/cache          hit rate, cached vs uncached, bandwidth, cache statuses, paths / content types
    GET /waf/analytics/origin         reachability, connection success, origin percentiles, status codes, endpoints
    GET /waf/analytics/dns            what RADIS knows about DNS: proxy records, check history, names seen, provider syncs
    GET /waf/analytics/detail         v9.6.1: click-through for one value of a dimension (an IP, a country, a path …):
                                      its own series, share, first / last seen, per-site / per-gateway split, WAF events
    GET /waf/analytics/metric         v9.6.1: click-through for one KPI tile (requests, 5xx, mitigated, bytes …):
                                      series with the previous period, peak, per-site / per-gateway split, the top lists behind it

Every dashboard takes the same filters: site_id, gateway_id, a range (minutes = live, hours,
or since/until), compare=true for the previous period of equal length, and one `filter`
dimension + `value` (country, path, status, asn, ip, host, browser, os, device, cache,
content_type, referer, http_version, tls, method, city). Rollups aggregate each dimension
on its own (top-N maps per minute), so a filter narrows the request counts, the time series
and that dimension's list; the other lists stay unfiltered and the response says so.
Percentiles come from the gateway histograms (apm.analytics.hist_percentile).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import Integer, and_, cast, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from api.v1.waf_ops_api import _now, _window, pick_step, _bucket
from apm.analytics import HIST_BOUNDS, hist_percentile
from db.db import get_async_db
from models.waf_gateway_model import WafTrafficRollups as T, WafDnsChecks
from models.waf_model import WafGateways, WafSites, WafHosts, WafDnsChanges, WafDnsProviders, WafEvents
from schemas.v1.standard_schema import standard_success_response

waf_analytics_router = APIRouter(prefix="/waf/analytics")

NB = len(HIST_BOUNDS) + 1
COUNTERS = ("requests", "blocked", "monitored", "rate_limited", "bots_good", "bots_automation", "s2xx", "s3xx", "s4xx",
            "s5xx", "bytes_in", "bytes_out", "rt_n", "up_n", "served_waf", "served_origin", "served_cache", "cache_hit",
            "cache_miss", "cache_expired", "cache_revalidated", "cache_bypass", "cache_stale", "cache_dynamic",
            "cache_none", "bytes_cached", "origin_requests", "origin_failed", "origin_bytes", "uct_n", "uht_n",
            "pageviews", "visits", "html_2xx")
# filter dimension → (column or dims key, is_legacy_column)
FILTER_DIMS = {"country": ("top_countries", True), "path": ("top_paths", True), "status": ("top_status", True),
               "asn": ("asns", False), "ip": ("ips", False), "host": ("hosts", False), "browser": ("browsers", False),
               "os": ("os", False), "device": ("devices", False), "cache": ("cache", False),
               "content_type": ("content_types", False), "referer": ("referers", False),
               "http_version": ("http_versions", False), "tls": ("tls", False), "method": ("methods", False),
               "city": ("cities", False), "origin_status": ("origin_status", False), "origin_ip": ("origin_ips", False)}
DASHBOARDS = ("requests", "visitors", "performance", "security", "cache", "origin", "dns")
PRODUCT_NAMES = {"managed": "Managed rules (OWASP CRS)", "custom": "Custom rules", "rate_limit": "Rate limiting rules",
                 "geo": "Geo block", "bot": "Bot / automation rules", "ip_acl": "IP lists & blocklist"}
ACTION_NAMES = {"block": "Block", "log": "Log", "challenge": "Challenge"}


# ── shared machinery ─────────────────────────────────────────────────────────
class Scope:
    """Time window + site / gateway filter, as SQLAlchemy conditions and as SQL text."""

    def __init__(self, start: datetime, end: datetime, site_id: Optional[int], gateway_id: Optional[int], live: bool):
        self.start, self.end, self.live = start, end, live
        self.site_id, self.gateway_id = site_id, gateway_id
        self.step = pick_step((end - start).total_seconds())
        self.span = end - start

    def conds(self, start=None, end=None):
        c = [T.timestamp >= (start or self.start), T.timestamp < (end or self.end)]
        if self.site_id:
            c.append(T.site_id == self.site_id)
        if self.gateway_id:
            c.append(T.gateway_id == self.gateway_id)
        return and_(*c)

    def sql(self, prev: bool = False) -> tuple[str, dict]:
        s, e = (self.start - self.span, self.start) if prev else (self.start, self.end)
        parts, params = ["t.timestamp >= :s", "t.timestamp < :e"], {"s": s, "e": e}
        if self.site_id:
            parts.append("t.site_id = :site"); params["site"] = self.site_id
        if self.gateway_id:
            parts.append("t.gateway_id = :gw"); params["gw"] = self.gateway_id
        return " AND ".join(parts), params


def scope_of(site_id, gateway_id, minutes, hours, since, until) -> Scope:
    if minutes:
        end = _now()
        start = end - timedelta(minutes=minutes)
    else:
        start, end = _window(since, until, hours, 24)
    if (end - start).total_seconds() > 92 * 86400:
        raise HTTPException(400, "the range may span at most 92 days")
    return Scope(start, end, site_id, gateway_id, bool(minutes))


def _hist_cols(col, prefix):
    return [func.coalesce(func.sum(cast(col[i].astext, Integer)), 0).label(f"{prefix}{i}") for i in range(NB)]


def _aggs():
    return ([func.coalesce(func.sum(getattr(T, k)), 0).label(k) for k in COUNTERS] +
            [func.coalesce(func.sum(T.rt_sum), 0.0).label("rt_sum"), func.coalesce(func.sum(T.up_sum), 0.0).label("up_sum"),
             func.coalesce(func.sum(T.uct_sum), 0.0).label("uct_sum"), func.coalesce(func.sum(T.uht_sum), 0.0).label("uht_sum"),
             func.max(T.rt_max).label("rt_max"), func.max(T.up_max).label("up_max")] +
            _hist_cols(T.hist, "h") + _hist_cols(T.up_hist, "u"))


def _pct(a, b, digits=2):
    return round(100.0 * a / b, digits) if b else None


def kpis_of(r) -> dict:
    """Every KPI the dashboards use, from one aggregated row (window or bucket)."""
    h = [float(getattr(r, f"h{i}") or 0) for i in range(NB)]
    u = [float(getattr(r, f"u{i}") or 0) for i in range(NB)]
    out = {k: int(getattr(r, k) or 0) for k in COUNTERS}
    req = out["requests"]
    cached, uncached = out["served_cache"], out["served_origin"]
    bots = out["bots_good"] + out["bots_automation"]
    orig = out["origin_requests"]
    o_ok = max(0, orig - out["origin_failed"])
    out.update(
        humans=max(0, req - bots), bots=bots, errors=out["s4xx"] + out["s5xx"],
        mitigated=out["blocked"], mitigation_rate=_pct(out["blocked"], req),
        served_edge=max(0, out["served_waf"] - out["blocked"]),            # answered by the gateway, not a block
        s5xx_rate=_pct(out["s5xx"], req), s4xx_rate=_pct(out["s4xx"], req),
        cache_hit_rate=_pct(cached, cached + uncached), bytes_uncached=max(0, out["bytes_out"] - out["bytes_cached"]),
        bandwidth_saved_pct=_pct(out["bytes_cached"], out["bytes_out"]),
        rt_avg=round(float(r.rt_sum or 0) / r.rt_n, 1) if r.rt_n else None,
        rt_p50=hist_percentile(h, 0.50, r.rt_max), rt_p95=hist_percentile(h, 0.95, r.rt_max),
        rt_p99=hist_percentile(h, 0.99, r.rt_max), rt_max=round(float(r.rt_max), 1) if r.rt_max is not None else None,
        up_avg=round(float(r.up_sum or 0) / r.up_n, 1) if r.up_n else None,
        up_p50=hist_percentile(u, 0.50, r.up_max), up_p95=hist_percentile(u, 0.95, r.up_max),
        up_p99=hist_percentile(u, 0.99, r.up_max), up_max=round(float(r.up_max), 1) if r.up_max is not None else None,
        uct_avg=round(float(r.uct_sum or 0) / r.uct_n, 1) if r.uct_n else None,       # TCP + TLS connect
        uht_avg=round(float(r.uht_sum or 0) / r.uht_n, 1) if r.uht_n else None,       # time to first header byte
        origin_reached=o_ok, origin_reachability=_pct(o_ok, orig), origin_connection_success=_pct(o_ok, orig),
        origin_bytes=out["origin_bytes"])
    # origin connection breakdown (averages): connect / wait for headers / body transfer
    if r.uct_n and r.uht_n and r.up_n:
        c, hh, t = out["uct_avg"], out["uht_avg"], out["up_avg"]
        out.update(origin_connect_ms=c, origin_wait_ms=max(0.0, round(hh - c, 1)), origin_transfer_ms=max(0.0, round(t - hh, 1)))
    else:
        out.update(origin_connect_ms=None, origin_wait_ms=None, origin_transfer_ms=None)
    return out


async def totals(db: AsyncSession, sc: Scope, prev: bool = False):
    where = sc.conds(sc.start - sc.span, sc.start) if prev else sc.conds()
    return kpis_of((await db.execute(select(*_aggs()).where(where))).one())


async def series(db: AsyncSession, sc: Scope) -> list[dict]:
    """One point per bucket, every KPI, empty buckets as zero (a gap must not be a slope)."""
    b = _bucket(T.timestamp, sc.step).label("b")
    have = {}
    for r in (await db.execute(select(b, *_aggs()).where(sc.conds()).group_by(b).order_by(b))).all():
        k = kpis_of(r)
        k["t"] = r.b.astimezone(timezone.utc).isoformat()
        have[k["t"]] = k
    zero = kpis_of(_Zero())
    out, t = [], int(sc.start.timestamp()) // sc.step * sc.step
    while t < sc.end.timestamp():
        iso = datetime.fromtimestamp(t, timezone.utc).isoformat()
        out.append(have.get(iso) or {**zero, "t": iso})
        t += sc.step
    return out


class _Zero:
    """An all-zero aggregate row (for empty buckets)."""
    def __getattr__(self, name):
        if name in ("rt_max", "up_max"):
            return None
        return 0


async def tops(db: AsyncSession, sc: Scope, dim: str, legacy: bool = False, limit: int = 10,
               only: Optional[str] = None, prev: bool = False) -> list[dict]:
    """Top keys of one dimension over the window: legacy columns (top_paths / top_countries /
    top_status) or a key of the v8.9 `dims` map."""
    cs, params = sc.sql(prev)
    src = f"COALESCE(t.{dim}, '{{}}'::jsonb)" if legacy else f"COALESCE(t.dims->'{dim}', '{{}}'::jsonb)"
    only_sql = ""
    if only is not None:
        only_sql = " AND e.key = :only"
        params["only"] = only
    sql = text(f"SELECT e.key AS k, SUM(e.value::bigint) AS n FROM waf_traffic_rollups t, "
               f"LATERAL jsonb_each_text({src}) e WHERE {cs}{only_sql} AND e.key <> '(other)' "
               f"GROUP BY e.key ORDER BY n DESC LIMIT {int(limit)}")
    return [{"key": k, "count": int(n)} for k, n in (await db.execute(sql, params)).all()]


async def dim_series(db: AsyncSession, sc: Scope, dim: str, keys: list[str], legacy: bool = False) -> dict:
    """{bucket iso: {key: count}} for a handful of keys of one dimension."""
    if not keys:
        return {}
    cs, params = sc.sql()
    src = f"COALESCE(t.{dim}, '{{}}'::jsonb)" if legacy else f"COALESCE(t.dims->'{dim}', '{{}}'::jsonb)"
    from sqlalchemy import bindparam
    params["keys"] = list(keys)
    params["step"] = sc.step
    sql = text(f"SELECT to_timestamp(floor(extract(epoch from t.timestamp) / :step) * :step) AS b, e.key AS k, "
               f"SUM(e.value::bigint) AS n FROM waf_traffic_rollups t, LATERAL jsonb_each_text({src}) e "
               f"WHERE {cs} AND e.key IN :keys GROUP BY 1, 2").bindparams(bindparam("keys", expanding=True))
    out: dict = {}
    for b, k, n in (await db.execute(sql, params)).all():
        out.setdefault(b.astimezone(timezone.utc).isoformat(), {})[k] = int(n)
    return out


async def class_series(db: AsyncSession, sc: Scope, dim: str = "origin_status") -> dict:
    """{bucket iso: {"2xx": n, "3xx": n, "4xx": n, "5xx": n, "failed": n}} from a status-code dimension."""
    cs, params = sc.sql()
    params["step"] = sc.step
    sql = text(f"SELECT to_timestamp(floor(extract(epoch from t.timestamp) / :step) * :step) AS b, "
               f"CASE WHEN e.key ~ '^[1-5]' THEN left(e.key, 1) || 'xx' ELSE e.key END AS c, SUM(e.value::bigint) AS n "
               f"FROM waf_traffic_rollups t, LATERAL jsonb_each_text(COALESCE(t.dims->'{dim}', '{{}}'::jsonb)) e "
               f"WHERE {cs} GROUP BY 1, 2")
    out: dict = {}
    for b, c, n in (await db.execute(sql, params)).all():
        out.setdefault(b.astimezone(timezone.utc).isoformat(), {})[c] = int(n)
    return out


def attach(points: list[dict], per_bucket: dict, name: str, keys: list[str]):
    for p in points:
        got = per_bucket.get(p["t"]) or {}
        p[name] = {k: int(got.get(k, 0)) for k in keys}


async def endpoints_table(db: AsyncSession, sc: Scope, limit: int = 50) -> list[dict]:
    """The per-path table summed over the window (origin dashboard)."""
    cs, params = sc.sql()
    sql = text("SELECT e.key AS path, "
               "SUM((e.value->>0)::float) AS req, SUM((e.value->>1)::float) AS oreq, SUM((e.value->>2)::float) AS osum, "
               "SUM((e.value->>3)::float) AS e4, SUM((e.value->>4)::float) AS e5, SUM((e.value->>5)::float) AS failed, "
               "SUM((e.value->>6)::float) AS bytes, SUM((e.value->>7)::float) AS rtsum, MAX((e.value->>8)::float) AS omax "
               f"FROM waf_traffic_rollups t, LATERAL jsonb_each(COALESCE(t.endpoints, '{{}}'::jsonb)) e "
               f"WHERE {cs} AND jsonb_typeof(e.value) = 'array' AND e.key <> '(other)' "
               f"GROUP BY e.key ORDER BY req DESC LIMIT {int(limit)}")
    out = []
    for r in (await db.execute(sql, params)).all():
        req, oreq = int(r.req or 0), int(r.oreq or 0)
        out.append({"path": r.path, "requests": req, "origin_requests": oreq,
                    "origin_avg_ms": round(float(r.osum or 0) / oreq, 1) if oreq else None,
                    "origin_max_ms": round(float(r.omax or 0), 1) if r.omax else None,
                    "edge_avg_ms": round(float(r.rtsum or 0) / req, 1) if req else None,
                    "s4xx": int(r.e4 or 0), "s5xx": int(r.e5 or 0), "s4xx_rate": _pct(int(r.e4 or 0), req),
                    "s5xx_rate": _pct(int(r.e5 or 0), req), "connection_failures": int(r.failed or 0),
                    "bytes_out": int(r.bytes or 0)})
    return out


async def context(db: AsyncSession, sc: Scope) -> dict:
    """Sites, gateways (with what they ship), capability flags and the empty-state hint."""
    from api.v1.waf_gateway_api import ONLINE_SECONDS, version_tuple
    gws = (await db.execute(select(WafGateways).order_by(WafGateways.name))).scalars().all()
    live = []
    for g in gws:
        geo = g.geo or {}
        dbs = geo.get("databases") or {}
        live.append({"id": g.id, "name": g.name,
                     "online": bool(g.last_seen and (_now() - g.last_seen).total_seconds() < ONLINE_SECONDS),
                     "agent_version": g.agent_version, "ships_traffic": version_tuple(g.agent_version) >= (8, 8),
                     "ships_analytics": version_tuple(g.agent_version) >= (8, 9),
                     "geoip": bool(geo.get("loaded")), "city": bool(geo.get("city") or dbs.get("city")),
                     "asn": bool(geo.get("asn") or dbs.get("asn")),
                     "active_connections": (g.stats or {}).get("active_connections")})
    sites = [{"id": s.id, "hostname": s.hostname, "cache_enabled": bool(s.cache_enabled)}
             for s in (await db.execute(select(WafSites).order_by(WafSites.hostname))).scalars().all()]
    any_rows = (await db.execute(select(func.count()).select_from(T).where(T.timestamp >= _now() - timedelta(days=92)))).scalar()
    any_dims = (await db.execute(select(func.count()).select_from(T).where(
        T.timestamp >= _now() - timedelta(days=92), T.dims.isnot(None)))).scalar()
    hint = None
    if not any_rows:
        if not gws:
            hint = "No gateway is registered — register one under WAF → Gateways; its traffic appears here within a minute."
        elif not any(x["ships_traffic"] for x in live):
            hint = ("Your gateways run a version older than 8.8 and only send attacks. Update them "
                    "(sudo bash update-gateway.sh on each gateway server) to see traffic here.")
        else:
            hint = "No request has reached a protected site through the gateways yet."
    elif not any_dims:
        hint = ("The gateways send request counts but none runs v8.9 yet: cities, ASNs, client IPs, cache, "
                "content types, browsers, origin details and visits need the v8.9 gateway "
                "(sudo bash update-gateway.sh on each gateway server).")
    return {"sites": sites, "gateways": live, "has_data": bool(any_rows), "has_dims": bool(any_dims), "hint": hint,
            "capabilities": {"city": any(x["city"] for x in live), "asn": any(x["asn"] for x in live),
                             "geoip": any(x["geoip"] for x in live),
                             "cache": any(s["cache_enabled"] for s in sites),
                             "gateways_v89": sum(1 for x in live if x["ships_analytics"]),
                             "gateways_total": len(live)}}


async def apply_filter(db: AsyncSession, sc: Scope, out: dict, flt: Optional[str], value: Optional[str], compare: bool):
    """A single-dimension filter: request counts, series and that dimension's list follow the
    key; everything else stays as is (the rollups hold no cross-dimension data)."""
    if not flt:
        out["filter"] = None
        return
    if flt not in FILTER_DIMS or value is None:
        raise HTTPException(400, "filter must be one of " + ", ".join(FILTER_DIMS) + " with a value")
    dim, legacy = FILTER_DIMS[flt]
    cur = await tops(db, sc, dim, legacy, 1, only=value)
    n = cur[0]["count"] if cur else 0
    out["kpis"]["requests_all"] = out["kpis"]["requests"]
    out["kpis"]["requests"] = n
    if compare and out.get("previous"):
        pv = await tops(db, sc, dim, legacy, 1, only=value, prev=True)
        out["previous"]["requests_all"] = out["previous"]["requests"]
        out["previous"]["requests"] = pv[0]["count"] if pv else 0
    per = await dim_series(db, sc, dim, [value], legacy)
    for p in out["series"]:
        p["requests_all"] = p["requests"]
        p["requests"] = int((per.get(p["t"]) or {}).get(value, 0))
    with_rps(out["kpis"], sc.span.total_seconds(), out["series"], sc.step)
    if compare and out.get("previous"):
        with_rps(out["previous"], sc.span.total_seconds())
    if flt in out.get("top", {}):
        out["top"][flt] = cur
    out["filter"] = {"dim": flt, "value": value, "requests": n,
                     "note": (f"Showing requests where {flt} = {value}: the request count and the chart follow the filter; "
                              "the other lists stay unfiltered because the gateway aggregates each dimension on its own.")}


def with_rps(kpis: dict, span_seconds: float, points: Optional[list[dict]] = None, step: int = 60) -> dict:
    """v9.6.1: requests per second — the window average and, from the series, the busiest bucket."""
    kpis["rps"] = round(kpis.get("requests", 0) / span_seconds, 3) if span_seconds else None
    if points is not None:
        for p in points:
            p["rps"] = round(p.get("requests", 0) / step, 3)
        kpis["rps_peak"] = max((p["rps"] for p in points), default=0.0)
        kpis["rps_peak_at"] = max(points, key=lambda p: p["rps"])["t"] if points else None
    return kpis


async def base(db: AsyncSession, sc: Scope, compare: bool) -> dict:
    span = sc.span.total_seconds()
    pts = await series(db, sc)
    out = {"range": {"from": sc.start.isoformat(), "to": sc.end.isoformat(), "step_seconds": sc.step, "live": sc.live},
           "kpis": with_rps(await totals(db, sc), span, pts, sc.step),
           "previous": with_rps(await totals(db, sc, prev=True), span) if compare else None,
           "series": pts, "top": {}}
    out.update(await context(db, sc))
    return out


def _named(rows: list[dict], names: dict) -> list[dict]:
    return [{**r, "label": names.get(r["key"], r["key"])} for r in rows]


# ── dashboards ───────────────────────────────────────────────────────────────
@waf_analytics_router.get("/requests")
async def requests_dashboard(site_id: Optional[int] = Query(None), gateway_id: Optional[int] = Query(None),
                             minutes: Optional[int] = Query(None, ge=5, le=360), hours: Optional[float] = Query(None, gt=0, le=24 * 90),
                             since: Optional[str] = None, until: Optional[str] = None, compare: bool = Query(True),
                             filter: Optional[str] = Query(None, max_length=24), value: Optional[str] = Query(None, max_length=255),
                             db: AsyncSession = Depends(get_async_db)):
    """Requests dashboard: KPIs for the window (requests, data transfer, visits, cache hit
    rate, 5xx rate, edge TTFB p95 …) with the previous period for change arrows
    (compare=true), a time series per bucket (requests, bytes, status classes, cache
    statuses, TTFB / origin percentiles from the gateway histograms), and top lists:
    paths, countries, client IPs, ASNs, referrers, hosts, browsers, operating systems,
    device types, HTTP versions, user agents, status codes, cache statuses, content
    types, data centres (gateways). Range: minutes (live), hours or since/until (default
    24 h). Optional site / gateway filter and one dimension filter (filter + value).
    Raises 400 for an invalid range or filter."""
    sc = scope_of(site_id, gateway_id, minutes, hours, since, until)
    out = await base(db, sc, compare)
    out["top"] = {"path": await tops(db, sc, "top_paths", True), "country": await tops(db, sc, "top_countries", True),
                  "ip": await tops(db, sc, "ips"), "asn": await tops(db, sc, "asns"), "referer": await tops(db, sc, "referers"),
                  "host": await tops(db, sc, "hosts"), "browser": await tops(db, sc, "browsers"), "os": await tops(db, sc, "os"),
                  "device": await tops(db, sc, "devices"), "http_version": await tops(db, sc, "http_versions"),
                  "user_agent": await tops(db, sc, "user_agents"), "status": await tops(db, sc, "top_status", True),
                  "cache": await tops(db, sc, "cache"), "content_type": await tops(db, sc, "content_types"),
                  "gateway": await gateway_tops(db, sc)}
    await apply_filter(db, sc, out, filter, value, compare)
    return standard_success_response(data=out, message="WAF analytics: requests")


async def gateway_tops(db: AsyncSession, sc: Scope) -> list[dict]:
    rows = (await db.execute(select(T.gateway_id, func.sum(T.requests).label("n")).where(sc.conds())
                             .group_by(T.gateway_id).order_by(func.sum(T.requests).desc()).limit(20))).all()
    names = {g.id: g.name for g in (await db.execute(select(WafGateways))).scalars().all()}
    return [{"key": names.get(r.gateway_id, f"gateway {r.gateway_id}"), "gateway_id": r.gateway_id, "count": int(r.n or 0)}
            for r in rows]


@waf_analytics_router.get("/visitors")
async def visitors_dashboard(site_id: Optional[int] = Query(None), gateway_id: Optional[int] = Query(None),
                             minutes: Optional[int] = Query(None, ge=5, le=360), hours: Optional[float] = Query(None, gt=0, le=24 * 90),
                             since: Optional[str] = None, until: Optional[str] = None, compare: bool = Query(True),
                             filter: Optional[str] = Query(None, max_length=24), value: Optional[str] = Query(None, max_length=255),
                             db: AsyncSession = Depends(get_async_db)):
    """Visitors dashboard: pageviews (2xx HTML answers to human user agents) and visits
    (a client IP + user agent with no request in the previous 30 minutes) over time,
    geography (all countries for the map + top countries), content (top paths, hosts),
    technology (device types over time, operating systems, browsers, user agents) and
    traffic & network (referrers, ASNs, data centres = gateways). Same filters as
    /waf/analytics/requests. Raises 400 for an invalid range or filter."""
    sc = scope_of(site_id, gateway_id, minutes, hours, since, until)
    out = await base(db, sc, compare)
    devices = await tops(db, sc, "devices", limit=6)
    keys = [d["key"] for d in devices]
    attach(out["series"], await dim_series(db, sc, "devices", keys), "devices", keys)
    out["top"] = {"country": await tops(db, sc, "top_countries", True, 250), "path": await tops(db, sc, "top_paths", True),
                  "host": await tops(db, sc, "hosts"), "device": devices, "os": await tops(db, sc, "os"),
                  "browser": await tops(db, sc, "browsers"), "user_agent": await tops(db, sc, "user_agents"),
                  "referer": await tops(db, sc, "referers"), "asn": await tops(db, sc, "asns"),
                  "city": await tops(db, sc, "cities"), "gateway": await gateway_tops(db, sc)}
    await apply_filter(db, sc, out, filter, value, compare)
    return standard_success_response(data=out, message="WAF analytics: visitors")


@waf_analytics_router.get("/performance")
async def performance_dashboard(site_id: Optional[int] = Query(None), gateway_id: Optional[int] = Query(None),
                                minutes: Optional[int] = Query(None, ge=5, le=360), hours: Optional[float] = Query(None, gt=0, le=24 * 90),
                                since: Optional[str] = None, until: Optional[str] = None, compare: bool = Query(True),
                                filter: Optional[str] = Query(None, max_length=24), value: Optional[str] = Query(None, max_length=255),
                                db: AsyncSession = Depends(get_async_db)):
    """Performance dashboard: edge TTFB p50 / p95 / p99 (nginx $request_time) and origin
    response p50 / p95 / p99 ($upstream_response_time) as KPIs and over time, requests
    by HTTP protocol over time, TLS versions, slowest paths (average and maximum
    origin response per path from the per-path table — the gateway keeps sums, not a
    per-path histogram, so this is not a p95) and top paths by data transfer. Same
    filters as /waf/analytics/requests. Raises 400 for an invalid range or filter."""
    sc = scope_of(site_id, gateway_id, minutes, hours, since, until)
    out = await base(db, sc, compare)
    protos = await tops(db, sc, "http_versions", limit=6)
    keys = [d["key"] for d in protos]
    attach(out["series"], await dim_series(db, sc, "http_versions", keys), "http_versions", keys)
    eps = await endpoints_table(db, sc, 200)
    slow = sorted([e for e in eps if e["origin_avg_ms"] is not None], key=lambda e: -e["origin_avg_ms"])[:10]
    out["top"] = {"http_version": protos, "tls": await tops(db, sc, "tls"),
                  "slowest_path": [{"key": e["path"], "count": e["origin_avg_ms"], "max_ms": e["origin_max_ms"],
                                    "requests": e["requests"]} for e in slow],
                  "path_bytes": await tops(db, sc, "paths_bytes")}
    await apply_filter(db, sc, out, filter, value, compare)
    return standard_success_response(data=out, message="WAF analytics: performance")


@waf_analytics_router.get("/security")
async def security_dashboard(site_id: Optional[int] = Query(None), gateway_id: Optional[int] = Query(None),
                             minutes: Optional[int] = Query(None, ge=5, le=360), hours: Optional[float] = Query(None, gt=0, le=24 * 90),
                             since: Optional[str] = None, until: Optional[str] = None, compare: bool = Query(True),
                             filter: Optional[str] = Query(None, max_length=24), value: Optional[str] = Query(None, max_length=255),
                             db: AsyncSession = Depends(get_async_db)):
    """Security dashboard: total and mitigated requests (blocked or rate-limited by the
    gateway), mitigation rate, requests touched by custom rules / rate limiting /
    managed (OWASP CRS) rules — each as a KPI with the previous period — request
    outcomes over time (mitigated by the WAF, served by the WAF without an origin:
    redirects, static answers, cache hits; served by the origin), mitigations by action
    over time (block / log), requests by security product over time, top security
    products, security actions, top mitigated paths / countries / client IPs. Same
    filters as /waf/analytics/requests. Raises 400 for an invalid range or filter."""
    sc = scope_of(site_id, gateway_id, minutes, hours, since, until)
    out = await base(db, sc, compare)
    products = await tops(db, sc, "products", limit=10)
    actions = await tops(db, sc, "actions", limit=10)
    pk, ak = [p["key"] for p in products], [a["key"] for a in actions]
    attach(out["series"], await dim_series(db, sc, "products", pk), "products", pk)
    attach(out["series"], await dim_series(db, sc, "actions", ak), "actions", ak)
    for which, prev in (("kpis", False), ("previous", True)):
        if out.get(which) is None:
            continue
        rows = await tops(db, sc, "products", limit=10, prev=prev)
        got = {r["key"]: r["count"] for r in rows}
        out[which].update(custom_rule_requests=got.get("custom", 0), rate_limit_requests=got.get("rate_limit", 0),
                          managed_rule_requests=got.get("managed", 0), geo_requests=got.get("geo", 0),
                          bot_requests=got.get("bot", 0), ip_list_requests=got.get("ip_acl", 0))
    out["top"] = {"product": _named(products, PRODUCT_NAMES), "action": _named(actions, ACTION_NAMES),
                  "mitigated_path": await tops(db, sc, "mit_paths"), "mitigated_country": await tops(db, sc, "mit_countries"),
                  "mitigated_ip": await tops(db, sc, "mit_ips")}
    await apply_filter(db, sc, out, filter, value, compare)
    return standard_success_response(data=out, message="WAF analytics: security")


@waf_analytics_router.get("/cache")
async def cache_dashboard(site_id: Optional[int] = Query(None), gateway_id: Optional[int] = Query(None),
                          minutes: Optional[int] = Query(None, ge=5, le=360), hours: Optional[float] = Query(None, gt=0, le=24 * 90),
                          since: Optional[str] = None, until: Optional[str] = None, compare: bool = Query(True),
                          filter: Optional[str] = Query(None, max_length=24), value: Optional[str] = Query(None, max_length=255),
                          db: AsyncSession = Depends(get_async_db)):
    """Cache dashboard (the gateways' static-asset cache, per-site setting): cache hit
    rate (cached / (cached + proxied to origin)), cached and uncached requests,
    bandwidth from cache, total data transfer, bandwidth saved, requests by cache status
    over time (Hit / Miss / Expired / Revalidated / Bypass / Stale / Dynamic / None),
    cached vs uncached requests and bytes over time, top cached / uncached paths and
    content types, cache statuses — plus the cache setting of the selected site and of
    every site. Same filters as /waf/analytics/requests. Raises 400 for an invalid
    range or filter."""
    sc = scope_of(site_id, gateway_id, minutes, hours, since, until)
    out = await base(db, sc, compare)
    out["top"] = {"cache": await tops(db, sc, "cache"), "cached_path": await tops(db, sc, "cached_paths"),
                  "uncached_path": await tops(db, sc, "uncached_paths"), "cached_content_type": await tops(db, sc, "cached_ct"),
                  "uncached_content_type": await tops(db, sc, "uncached_ct")}
    from api.v1.waf_api import _site
    sites = (await db.execute(select(WafSites).order_by(WafSites.hostname))).scalars().all()
    out["cache_settings"] = [{"id": s.id, "hostname": s.hostname, **_site(s)["cache"]} for s in sites]
    out["site_cache"] = next((c for c in out["cache_settings"] if c["id"] == site_id), None) if site_id else None
    await apply_filter(db, sc, out, filter, value, compare)
    return standard_success_response(data=out, message="WAF analytics: cache")


@waf_analytics_router.get("/origin")
async def origin_dashboard(site_id: Optional[int] = Query(None), gateway_id: Optional[int] = Query(None),
                           minutes: Optional[int] = Query(None, ge=5, le=360), hours: Optional[float] = Query(None, gt=0, le=24 * 90),
                           since: Optional[str] = None, until: Optional[str] = None, compare: bool = Query(True),
                           filter: Optional[str] = Query(None, max_length=24), value: Optional[str] = Query(None, max_length=255),
                           db: AsyncSession = Depends(get_async_db)):
    """Origin dashboard: origin reachability and connection success (requests that got a
    TCP/TLS connection to an origin ÷ requests sent to an origin), origin response p50
    / p95 / p99, origin error rate (5xx answered by the origin ÷ requests to origin),
    requests to origin, data received from origins; over time: connection outcomes
    (reached / failed), the connection breakdown (average connect = TCP + TLS handshake,
    wait for the first header byte, body transfer), origin response percentiles,
    requests to origin, origin status codes by class; top paths by origin requests,
    origin status codes, origin IPs and the per-endpoint table (requests, origin
    requests, average / max origin response, 4xx and 5xx rate, connection failures,
    bytes). Same filters as /waf/analytics/requests. Raises 400 for an invalid range
    or filter."""
    sc = scope_of(site_id, gateway_id, minutes, hours, since, until)
    out = await base(db, sc, compare)
    classes = await class_series(db, sc, "origin_status")
    attach(out["series"], classes, "origin_classes", ["2xx", "3xx", "4xx", "5xx", "failed"])
    ostat = await tops(db, sc, "origin_status", limit=20)
    for which, prev in (("kpis", False), ("previous", True)):
        if out.get(which) is None:
            continue
        rows = ostat if not prev else await tops(db, sc, "origin_status", limit=20, prev=True)
        e5 = sum(r["count"] for r in rows if r["key"].startswith("5"))
        out[which]["origin_5xx"] = e5
        out[which]["origin_error_rate"] = _pct(e5, out[which]["origin_requests"])
    out["top"] = {"origin_path": await tops(db, sc, "origin_paths"), "origin_status": ostat[:10],
                  "origin_ip": await tops(db, sc, "origin_ips")}
    out["endpoints"] = await endpoints_table(db, sc, 50)
    await apply_filter(db, sc, out, filter, value, compare)
    return standard_success_response(data=out, message="WAF analytics: origin")


@waf_analytics_router.get("/dns")
async def dns_dashboard(site_id: Optional[int] = Query(None), gateway_id: Optional[int] = Query(None),
                        minutes: Optional[int] = Query(None, ge=5, le=360), hours: Optional[float] = Query(None, gt=0, le=24 * 90),
                        since: Optional[str] = None, until: Optional[str] = None, compare: bool = Query(True),
                        db: AsyncSession = Depends(get_async_db)):
    """DNS dashboard. RADIS is not an authoritative DNS server, so there are no query
    counts by record type the way a DNS provider shows them; this returns what the WAF
    does know: the proxy records (name, type, TTL, proxied, current DNS check status and
    answer), the DNS check history over time by status (from waf_dns_checks, written by
    every check), failing names (latest check not ok), records by type / TTL / proxied,
    the IP versions in the answers, query names actually seen in the Host header of
    requests through the gateways (from the rollups), and the DNS provider sync history
    (waf_dns_changes). Range as the other dashboards (default 24 h); site_id limits the
    Host names to that site. Raises 400 for an invalid range."""
    sc = scope_of(site_id, gateway_id, minutes, hours, since, until)
    out = {"range": {"from": sc.start.isoformat(), "to": sc.end.isoformat(), "step_seconds": sc.step, "live": sc.live},
           "note": ("RADIS is a reverse proxy, not an authoritative DNS server: it does not see DNS queries, so there are "
                    "no query counts by record type or protocol. Shown instead: the proxy records and their DNS check "
                    "results over time, the host names requested through the gateways and the DNS provider sync history.")}
    out.update(await context(db, sc))
    hosts = (await db.execute(select(WafHosts).order_by(WafHosts.name))).scalars().all()
    recs = []
    for h in hosts:
        recs.append({"id": h.id, "name": h.name, "record_type": h.record_type, "content": h.content, "ttl": h.ttl,
                     "proxied": bool(h.proxied), "site_id": h.site_id, "dns_status": h.dns_status,
                     "dns_answer": h.dns_answer or [], "dns_checked_at": h.dns_checked_at.isoformat() if h.dns_checked_at else None})
    by_type: dict = {}
    by_ttl: dict = {}
    ipv: dict = {"IPv4": 0, "IPv6": 0}
    for r in recs:
        by_type[r["record_type"]] = by_type.get(r["record_type"], 0) + 1
        by_ttl[r["ttl"]] = by_ttl.get(r["ttl"], 0) + 1
        for a in r["dns_answer"]:
            ipv["IPv6" if ":" in str(a) else "IPv4"] += 1
    C = WafDnsChecks
    b = _bucket(C.ts, sc.step).label("b")
    rows = (await db.execute(select(b, C.status, func.count()).where(C.ts >= sc.start, C.ts < sc.end)
                             .group_by(b, C.status).order_by(b))).all()
    per: dict = {}
    for bb, st, n in rows:
        per.setdefault(bb.astimezone(timezone.utc).isoformat(), {})[st or "unknown"] = int(n)
    statuses = sorted({st for m in per.values() for st in m})
    checks_series, t = [], int(sc.start.timestamp()) // sc.step * sc.step
    while t < sc.end.timestamp():
        iso = datetime.fromtimestamp(t, timezone.utc).isoformat()
        checks_series.append({"t": iso, **{s: int((per.get(iso) or {}).get(s, 0)) for s in statuses}})
        t += sc.step
    checks_total = (await db.execute(select(func.count()).select_from(C).where(C.ts >= sc.start, C.ts < sc.end))).scalar() or 0
    failing = [r for r in recs if r["dns_status"] and r["dns_status"] not in ("ok", "dns_only")]
    # how often each name failed in the window
    fail_rows = (await db.execute(select(C.name, func.count()).where(C.ts >= sc.start, C.ts < sc.end,
                                                                     C.status.notin_(("ok", "dns_only")))
                                  .group_by(C.name).order_by(func.count().desc()).limit(10))).all()
    hosts_seen = await tops(db, sc, "hosts", limit=10)
    changes = (await db.execute(select(WafDnsChanges).order_by(WafDnsChanges.applied_at.desc()).limit(20))).scalars().all()
    provs = {p.id: p for p in (await db.execute(select(WafDnsProviders))).scalars().all()}
    out.update(records=recs, by_type=[{"key": k, "count": v} for k, v in sorted(by_type.items(), key=lambda kv: -kv[1])],
               by_ttl=[{"key": k, "count": v} for k, v in sorted(by_ttl.items(), key=lambda kv: -kv[1])],
               ip_versions=[{"key": k, "count": v} for k, v in ipv.items()],
               by_proxied=[{"key": "Proxied (served by the WAF)", "count": sum(1 for r in recs if r["proxied"])},
                           {"key": "DNS only", "count": sum(1 for r in recs if not r["proxied"])}],
               checks_series=checks_series, check_statuses=statuses, checks_total=checks_total,
               failing=failing, failing_names=[{"key": n, "count": int(c)} for n, c in fail_rows],
               hosts_seen=hosts_seen,
               kpis={"records": len(recs), "proxied": sum(1 for r in recs if r["proxied"]),
                     "ok": sum(1 for r in recs if r["dns_status"] == "ok"), "failing": len(failing),
                     "checks": checks_total, "unchecked": sum(1 for r in recs if not r["dns_status"])},
               provider_changes=[{"id": c.id, "provider": provs[c.provider_id].name if c.provider_id in provs else f"provider {c.provider_id}",
                                  "zone": c.zone, "status": c.status, "changes": len(c.changes or []),
                                  "applied_by": c.applied_by, "applied_at": c.applied_at.isoformat() if c.applied_at else None,
                                  "reverted_at": c.reverted_at.isoformat() if c.reverted_at else None, "error": c.error}
                                 for c in changes])
    return standard_success_response(data=out, message="WAF analytics: DNS")


# ── v9.6.1: click-through ────────────────────────────────────────────────────
# dimensions that are also a column of waf_events (the attack side of the drill-down)
EVENT_COLS = {"ip": "src_ip", "country": "src_country", "path": "path", "city": "src_city", "host": "hostname",
              "mitigated_ip": "src_ip", "mitigated_country": "src_country", "mitigated_path": "path"}
DETAIL_DIMS = {**FILTER_DIMS, "user_agent": ("user_agents", False), "slowest_path": ("top_paths", True),
               "path_bytes": ("paths_bytes", False), "mitigated_path": ("mit_paths", False),
               "mitigated_country": ("mit_countries", False), "mitigated_ip": ("mit_ips", False),
               "cached_path": ("cached_paths", False), "uncached_path": ("uncached_paths", False),
               "cached_content_type": ("cached_ct", False), "uncached_content_type": ("uncached_ct", False),
               "origin_path": ("origin_paths", False), "product": ("products", False), "action": ("actions", False)}
# KPI tiles → the rollup counter behind them, how to read it, and which lists explain it
METRICS = {
    "requests": ("Total requests", "requests", "count", ["path", "ip", "country", "status"]),
    "rps": ("Requests per second", "requests", "rate", ["path", "ip", "country"]),
    "bytes_out": ("Data transfer", "bytes_out", "bytes", ["path_bytes", "content_type"]),
    "visits": ("Visits", "visits", "count", ["country", "referer", "device"]),
    "pageviews": ("Pageviews", "pageviews", "count", ["path", "country", "referer"]),
    "s5xx": ("5xx errors", "s5xx", "count", ["origin_path", "origin_status"]),
    "s4xx": ("4xx errors", "s4xx", "count", ["path", "status"]),
    "blocked": ("Mitigated requests", "blocked", "count", ["mitigated_path", "mitigated_ip", "mitigated_country"]),
    "rate_limited": ("Rate-limited requests", "rate_limited", "count", ["mitigated_ip", "mitigated_path"]),
    "bots": ("Bots", "bots_automation", "count", ["user_agent", "ip", "asn"]),
    "served_cache": ("Served from cache", "served_cache", "count", ["cached_path", "content_type"]),
    "origin_failed": ("Origin connection failures", "origin_failed", "count", ["origin_ip", "origin_path"]),
}
METRIC_ALIASES = {"mitigated": "blocked", "total": "requests", "bytes": "bytes_out", "5xx": "s5xx", "4xx": "s4xx",
                  "hitrate": "served_cache", "ratelimit": "rate_limited"}


async def _split(db: AsyncSession, sc: Scope, expr: str, by: str, only_sql: str = "", params: Optional[dict] = None,
                 src: Optional[str] = None) -> list[dict]:
    """SUM(expr) per site or per gateway (by = 'site_id' | 'gateway_id'), optionally over one key of a dimension."""
    cs, p = sc.sql()
    p.update(params or {})
    lateral = f", LATERAL jsonb_each_text({src}) e" if src else ""
    sql = text(f"SELECT t.{by} AS k, SUM({expr}) AS n FROM waf_traffic_rollups t{lateral} WHERE {cs}{only_sql} "
               f"GROUP BY t.{by} ORDER BY n DESC LIMIT 20")
    return [{"id": k, "count": int(n or 0)} for k, n in (await db.execute(sql, p)).all()]


def _name_split(rows: list[dict], names: dict, label: str) -> list[dict]:
    return [{"key": names.get(r["id"]) or f"{label} {r['id']}", "count": r["count"]} for r in rows if r["count"]]


async def _events_for(db: AsyncSession, sc: Scope, col: str, key: str) -> dict:
    """WAF events (attacks) that carry this value in the window: totals, kinds, actions, last one."""
    E = WafEvents
    c = getattr(E, col)
    conds = [E.timestamp >= sc.start, E.timestamp < sc.end, c == key]
    if sc.site_id:
        conds.append(E.site_id == sc.site_id)
    total = (await db.execute(select(func.count()).select_from(E).where(*conds))).scalar() or 0
    if not total:
        return {"total": 0, "blocked": 0, "kinds": [], "last": None, "paths": [], "ips": []}
    blocked = (await db.execute(select(func.count()).select_from(E).where(*conds, E.action == "block"))).scalar() or 0
    kinds = [{"key": k, "count": int(n)} for k, n in (await db.execute(
        select(E.rule_kind, func.count()).where(*conds).group_by(E.rule_kind).order_by(func.count().desc()).limit(8))).all()]
    last = (await db.execute(select(E).where(*conds).order_by(E.timestamp.desc()).limit(1))).scalars().first()
    other = "path" if col != "path" else "src_ip"
    others = [{"key": k, "count": int(n)} for k, n in (await db.execute(
        select(getattr(E, other), func.count()).where(*conds).group_by(getattr(E, other)).order_by(func.count().desc()).limit(8))).all()]
    return {"total": int(total), "blocked": int(blocked), "kinds": kinds,
            "last": {"id": last.id, "ts": last.timestamp.isoformat(), "kind": last.rule_kind, "action": last.action,
                     "path": last.path, "src_ip": last.src_ip, "status": last.status_code} if last else None,
            "paths" if other == "path" else "ips": others}


@waf_analytics_router.get("/detail")
async def dimension_detail(dim: str = Query(..., max_length=24), key: str = Query(..., max_length=255),
                           site_id: Optional[int] = Query(None), gateway_id: Optional[int] = Query(None),
                           minutes: Optional[int] = Query(None, ge=5, le=360), hours: Optional[float] = Query(None, gt=0, le=24 * 90),
                           since: Optional[str] = None, until: Optional[str] = None,
                           db: AsyncSession = Depends(get_async_db)):
    """v9.6.1 click-through for one value of an analytics dimension — what the console shows
    when an IP, country, path, ASN, referrer, browser … is clicked on a dashboard list.
    Returns the value's own request series over the window (one point per bucket), its
    total and share of all requests, the previous period's total, first and last minute
    seen, the busiest bucket, the split per protected site and per gateway, and — for
    dimensions that are also recorded on WAF events (ip, country, path, city, host) — the
    attacks carrying that value: totals, blocked count, categories, the other side (paths
    for an IP, IPs for a path) and the last event; for an IP also whether it is on the
    RADIS blocklist. Dimensions: the dashboard filter dimensions plus user_agent,
    mitigated_*, cached_path, uncached_path, origin_path, product, action, slowest_path,
    path_bytes. Range and site / gateway filters as the dashboards. Raises 400 for an
    unknown dimension."""
    if dim not in DETAIL_DIMS:
        raise HTTPException(400, "dim must be one of " + ", ".join(sorted(DETAIL_DIMS)))
    sc = scope_of(site_id, gateway_id, minutes, hours, since, until)
    col, legacy = DETAIL_DIMS[dim]
    src = f"COALESCE(t.{col}, '{{}}'::jsonb)" if legacy else f"COALESCE(t.dims->'{col}', '{{}}'::jsonb)"
    cur = await tops(db, sc, col, legacy, 1, only=key)
    total = cur[0]["count"] if cur else 0
    prev = await tops(db, sc, col, legacy, 1, only=key, prev=True)
    all_req = (await db.execute(select(func.coalesce(func.sum(T.requests), 0)).where(sc.conds()))).scalar() or 0
    per = await dim_series(db, sc, col, [key], legacy)
    points, t = [], int(sc.start.timestamp()) // sc.step * sc.step
    while t < sc.end.timestamp():
        iso = datetime.fromtimestamp(t, timezone.utc).isoformat()
        n = int((per.get(iso) or {}).get(key, 0))
        points.append({"t": iso, "requests": n, "rps": round(n / sc.step, 3)})
        t += sc.step
    cs, params = sc.sql()
    params["only"] = key
    span = (await db.execute(text(f"SELECT MIN(t.timestamp), MAX(t.timestamp) FROM waf_traffic_rollups t, LATERAL jsonb_each_text({src}) e "
                                  f"WHERE {cs} AND e.key = :only"), params)).one()
    ctx = await context(db, sc)
    site_names = {s["id"]: s["hostname"] for s in ctx["sites"]}
    gw_names = {g["id"]: g["name"] for g in ctx["gateways"]}
    by_site = await _split(db, sc, "e.value::bigint", "site_id", " AND e.key = :only", {"only": key}, src)
    by_gw = await _split(db, sc, "e.value::bigint", "gateway_id", " AND e.key = :only", {"only": key}, src)
    peak = max(points, key=lambda p: p["requests"]) if points else None
    out = {"dim": dim, "key": key, "range": {"from": sc.start.isoformat(), "to": sc.end.isoformat(), "step_seconds": sc.step},
           "kpis": {"requests": total, "requests_all": int(all_req), "share_pct": _pct(total, all_req),
                    "previous": prev[0]["count"] if prev else 0, "rps": round(total / sc.span.total_seconds(), 3),
                    "peak": peak["requests"] if peak else 0, "peak_at": peak["t"] if peak and peak["requests"] else None,
                    "first_seen": span[0].isoformat() if span[0] else None,
                    "last_seen": (span[1] + timedelta(minutes=1)).isoformat() if span[1] else None},
           "series": points, "by_site": _name_split(by_site, site_names, "site"), "by_gateway": _name_split(by_gw, gw_names, "gateway"),
           "events": None, "blocked_now": None, "sites": ctx["sites"]}
    if dim in EVENT_COLS and key not in ("??", "(other)"):
        out["events"] = await _events_for(db, sc, EVENT_COLS[dim], key)
    if EVENT_COLS.get(dim) == "src_ip":
        from models.response_model import BlockedIps
        b = (await db.execute(select(BlockedIps).where(BlockedIps.ip == key, BlockedIps.active.is_(True)))).scalars().first()
        out["blocked_now"] = {"since": b.created_at.isoformat() if b.created_at else None, "reason": b.reason, "source": b.source} if b else False
    return standard_success_response(data=out, message=f"WAF analytics: {dim} {key}")


@waf_analytics_router.get("/metric")
async def metric_detail(metric: str = Query(..., max_length=24),
                        site_id: Optional[int] = Query(None), gateway_id: Optional[int] = Query(None),
                        minutes: Optional[int] = Query(None, ge=5, le=360), hours: Optional[float] = Query(None, gt=0, le=24 * 90),
                        since: Optional[str] = None, until: Optional[str] = None,
                        db: AsyncSession = Depends(get_async_db)):
    """v9.6.1 click-through for one KPI tile (requests, rps, bytes_out, visits, pageviews,
    s5xx, s4xx, blocked, rate_limited, bots, served_cache, origin_failed; the console's tile
    ids mitigated / total / bytes / 5xx / 4xx / hitrate / ratelimit are accepted as aliases).
    Returns the metric's series for the window and for the previous period of the same
    length (aligned point by point, so the chart shows both), the totals and change, the
    busiest bucket, an hour-of-day profile, the split per protected site and per gateway,
    and the top lists that explain the metric (e.g. mitigated paths / IPs / countries for
    blocked, paths by bytes for data transfer). Range and site / gateway filters as the
    dashboards. Raises 400 for an unknown metric."""
    metric = METRIC_ALIASES.get(metric, metric)
    if metric not in METRICS:
        raise HTTPException(400, "metric must be one of " + ", ".join(sorted(METRICS)))
    label, counter, how, lists = METRICS[metric]
    sc = scope_of(site_id, gateway_id, minutes, hours, since, until)
    cur, prev = await series(db, sc), []
    psc = Scope(sc.start - sc.span, sc.start, sc.site_id, sc.gateway_id, False)
    psc.step = sc.step
    prev = await series(db, psc)
    points = []
    for i, p in enumerate(cur):
        v = p[counter]
        q = prev[i][counter] if i < len(prev) else 0
        if how == "rate":
            v, q = round(v / sc.step, 3), round(q / sc.step, 3)
        points.append({"t": p["t"], "value": v, "previous": q})
    tot = sum(p[counter] for p in cur)
    ptot = sum(p[counter] for p in prev)
    if how == "rate":
        tot, ptot = round(tot / sc.span.total_seconds(), 3), round(ptot / sc.span.total_seconds(), 3)
    peak = max(points, key=lambda p: p["value"]) if points else None
    hours_profile = [0.0] * 24
    for p in cur:
        hours_profile[datetime.fromisoformat(p["t"]).hour] += p[counter]
    ctx = await context(db, sc)
    site_names = {s["id"]: s["hostname"] for s in ctx["sites"]}
    gw_names = {g["id"]: g["name"] for g in ctx["gateways"]}
    by_site = await _split(db, sc, f"t.{counter}", "site_id")
    by_gw = await _split(db, sc, f"t.{counter}", "gateway_id")
    top = {}
    for name in lists:
        col, legacy = DETAIL_DIMS[name]
        top[name] = await tops(db, sc, col, legacy, 10)
    out = {"metric": metric, "label": label, "unit": how,
           "range": {"from": sc.start.isoformat(), "to": sc.end.isoformat(), "step_seconds": sc.step},
           "kpis": {"total": tot, "previous": ptot, "change_pct": _pct(tot - ptot, ptot, 1) if ptot else None,
                    "peak": peak["value"] if peak else 0, "peak_at": peak["t"] if peak and peak["value"] else None,
                    "requests_all": sum(p["requests"] for p in cur)},
           "series": points, "hour_profile": [round(x, 3) for x in hours_profile],
           "hour_profile_utc": True,
           "by_site": _name_split(by_site, site_names, "site"), "by_gateway": _name_split(by_gw, gw_names, "gateway"),
           "top": top, "lists": lists}
    return standard_success_response(data=out, message=f"WAF analytics: {label}")
