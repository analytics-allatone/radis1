"""Response time per client region (APM Overview region filter and comparison table).

Rollups have no client address, so region figures come from the request samples the agents
ship (apm_web_requests): every slow (≥ APM_SLOW_MS) and failed request with weight 1, plus a
random share of the rest with weight 1 / APM_SAMPLE_RATE. Counts, averages, percentiles and
error rates are weighted estimates of the full traffic. When there are no web samples in the
window, the WAF gateway's per-request records (every request, weight 1) are used instead.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy import select, func, case, literal

from apm import analytics as A
from apm import geo
from apm import queries as Q
from apm.analytics import HIST_BOUNDS
from apm.queries import W, G, now


def _bucket_case(col):
    """Same buckets as the agent's histogram (value ≤ bound)."""
    return case(*[(col <= b, i) for i, b in enumerate(HIST_BOUNDS)], else_=len(HIST_BOUNDS))


def _new() -> dict:
    return {"n": 0.0, "rt_n": 0.0, "rt_sum": 0.0, "up_n": 0.0, "up_sum": 0.0, "e5": 0.0, "max": None,
            "hist": [0.0] * (len(HIST_BOUNDS) + 1), "ips": 0}


def _add(acc: dict, r) -> None:
    acc["n"] += float(r.n or 0)
    acc["rt_n"] += float(r.rt_n or 0)
    acc["rt_sum"] += float(r.rt_sum or 0)
    acc["up_n"] += float(r.up_n or 0)
    acc["up_sum"] += float(r.up_sum or 0)
    acc["e5"] += float(r.e5 or 0)
    if r.mx is not None:
        acc["max"] = max(acc["max"] or 0.0, float(r.mx))
    if r.hb is not None:
        acc["hist"][int(r.hb)] += float(r.rt_n or 0)


def summarize(acc: dict, span_s: float) -> dict:
    n = acc["n"]
    h = acc["hist"]
    avg = acc["rt_sum"] / acc["rt_n"] if acc["rt_n"] else None
    return {"requests": round(n), "rps": round(n / span_s, 6) if span_s else None,
            "avg_ms": None if avg is None else round(avg, 1),
            "p50_ms": A.hist_percentile(h, 0.50, acc["max"]), "p95_ms": A.hist_percentile(h, 0.95, acc["max"]),
            "apdex": A.apdex(h), "error_pct": round(100.0 * acc["e5"] / n, 2) if n else None,
            "timed_pct": round(100.0 * acc["rt_n"] / n, 1) if n else None,
            "upstream_avg_ms": round(acc["up_sum"] / acc["up_n"], 1) if acc["up_n"] else None,
            "web_avg_ms": (round(max((acc["rt_sum"] - acc["up_sum"]) / acc["rt_n"], 0.0), 1)
                           if acc["rt_n"] and acc["up_n"] else (None if avg is None else round(avg, 1)))}


async def per_ip(db, since: datetime, until: Optional[datetime] = None, agent: Optional[str] = None,
                 site: Optional[str] = None, step: Optional[int] = None) -> tuple[str, list]:
    """(source, rows grouped by client_ip × latency bucket [× time bucket]) from the samples, else the gateway."""
    c = [W.timestamp >= since, W.client_ip.isnot(None)]
    if until is not None:
        c.append(W.timestamp < until)
    if agent:
        c.append(W.agent_name == agent)
    if site:
        c.append(W.site == site)
    hb = _bucket_case(W.rt_ms).label("hb")
    tb = [Q.bucket(W.timestamp, step).label("tb")] if step else []
    timed = case((W.rt_ms.isnot(None), W.weight), else_=0)
    up = case((W.urt_ms.isnot(None), W.weight), else_=0)
    q = (select(W.client_ip.label("ip"), hb, *tb, func.sum(W.weight).label("n"), func.sum(timed).label("rt_n"),
                func.coalesce(func.sum(W.rt_ms * W.weight), 0).label("rt_sum"), func.sum(up).label("up_n"),
                func.coalesce(func.sum(W.urt_ms * W.weight), 0).label("up_sum"),
                func.sum(case((W.status >= 500, W.weight), else_=0)).label("e5"), func.max(W.rt_ms).label("mx"))
         .where(*c).group_by(W.client_ip, hb, *([tb[0]] if tb else [])))
    rows = (await db.execute(q)).all()
    if rows or agent:
        return "samples", rows
    gc = Q.gw_filter(since, until, site)
    ghb = _bucket_case(G.rt_ms).label("hb")
    gtb = [Q.bucket(G.timestamp, step).label("tb")] if step else []
    one = literal(1.0)
    gq = (select(G.client_ip.label("ip"), ghb, *gtb, func.count().label("n"),
                 func.sum(case((G.rt_ms.isnot(None), one), else_=0)).label("rt_n"),
                 func.coalesce(func.sum(G.rt_ms), 0).label("rt_sum"),
                 func.sum(case((G.urt_ms.isnot(None), one), else_=0)).label("up_n"),
                 func.coalesce(func.sum(G.urt_ms), 0).label("up_sum"),
                 func.sum(case((G.status >= 500, one), else_=0)).label("e5"), func.max(G.rt_ms).label("mx"))
          .where(*gc).group_by(G.client_ip, ghb, *([gtb[0]] if gtb else [])))
    return "gateway", (await db.execute(gq)).all()


async def table(db, hours: float, agent: Optional[str] = None, site: Optional[str] = None) -> dict:
    """p50 / p95 / error rate … per region group and per country for the last `hours`."""
    since = now() - timedelta(hours=hours)
    source, rows = await per_ip(db, since, None, agent, site)
    cc = await geo.resolve(db, [r.ip for r in rows])
    groups: dict[str, dict] = {}
    countries: dict[str, dict] = {}
    ips_g: dict[str, set] = {}
    total = 0.0
    for r in rows:
        c = cc.get(r.ip)
        g = geo.group_of(c)
        _add(groups.setdefault(g, _new()), r)
        ips_g.setdefault(g, set()).add(r.ip)
        if c and c != geo.INTERNAL:
            _add(countries.setdefault(c, _new()), r)
        total += float(r.n or 0)
    span = hours * 3600.0
    out_g = []
    for key, lbl in geo.GROUPS:
        if key not in groups:
            continue
        s = summarize(groups[key], span)
        out_g.append({"key": f"g:{key}", "label": lbl, "kind": "group", "ips": len(ips_g.get(key, ())),
                      "share_pct": round(100.0 * groups[key]["n"] / total, 1) if total else None, **s})
    out_c = sorted(({"key": f"c:{k}", "label": k, "kind": "country", "group": geo.GROUP_LABEL[geo.group_of(k)],
                     "share_pct": round(100.0 * v["n"] / total, 1) if total else None, **summarize(v, span)}
                    for k, v in countries.items()), key=lambda x: -x["requests"])
    unresolved = sum(1 for r in {r.ip for r in rows} if cc.get(r) is None)
    from xdr import geo as XG
    return {"window_hours": hours, "source": source, "groups": out_g, "countries": out_c[:60],
            "unresolved_ips": unresolved, "geo": {"database": bool(XG._db_reader()), "online": geo._settings()[0]},
            "note": ("Estimated from the request samples (slow and failed requests in full, the rest sampled and weighted)."
                     if source == "samples" else "From the WAF gateway's per-request records.")}


async def overview(db, hours: float, region: str, agent: Optional[str] = None, site: Optional[str] = None,
                   db_per_request: Optional[float] = None, gw_edge_ms: Optional[float] = None) -> dict:
    """KPIs, tiers and the p95 trend for the requests of one region (overview?region=…)."""
    t1 = now()
    since, prev_since = t1 - timedelta(hours=hours), t1 - timedelta(hours=2 * hours)
    step = Q.step_seconds(hours)
    source, rows = await per_ip(db, since, None, agent, site, step=step)
    _, prev_rows = await per_ip(db, prev_since, since, agent, site)
    cc = await geo.resolve(db, {r.ip for r in rows} | {r.ip for r in prev_rows})
    cur, prev = _new(), _new()
    by_t: dict[datetime, dict] = {}
    for r in rows:
        if geo.matches(region, cc.get(r.ip)):
            _add(cur, r)
            _add(by_t.setdefault(r.tb, _new()), r)
    for r in prev_rows:
        if geo.matches(region, cc.get(r.ip)):
            _add(prev, r)
    span = hours * 3600.0

    def kpis(acc):
        s = summarize(acc, span)
        dbp = min(db_per_request or 0.0, (acc["up_sum"] / acc["up_n"]) if acc["up_n"] else (s["avg_ms"] or 0.0)) \
            if acc["rt_n"] else None
        return {"requests": s["requests"], "apdex": s["apdex"], "avg_ms": s["avg_ms"], "p95_ms": s["p95_ms"],
                "p50_ms": s["p50_ms"], "rps": s["rps"] or 0.0, "error_pct": s["error_pct"],
                "db_share_pct": round(min(100.0, 100.0 * dbp / s["avg_ms"]), 2) if dbp and s["avg_ms"] else
                (0.0 if acc["rt_n"] else None), "source": source, "timed_pct": s["timed_pct"]}

    k = kpis(cur)
    tiers = A.split_tiers(requests=cur["rt_n"], rt_sum=cur["rt_sum"], up_n=cur["up_n"], up_sum=cur["up_sum"] *
                          (cur["rt_n"] / cur["up_n"]) if cur["up_n"] else 0.0,
                          db_ms=(db_per_request or 0.0) * cur["rt_n"], gw_edge_ms=gw_edge_ms)
    series = {"buckets": [], "web": [], "app": [], "db": [], "total": [], "requests": []}
    for tb in sorted(by_t):
        acc = by_t[tb]
        p95 = A.hist_percentile(acc["hist"], 0.95, acc["max"])
        if p95 is None:
            continue
        sp = A.split_tiers(requests=acc["rt_n"], rt_sum=acc["rt_sum"], up_n=acc["up_n"],
                           up_sum=acc["up_sum"] * (acc["rt_n"] / acc["up_n"]) if acc["up_n"] else 0.0,
                           db_ms=(db_per_request or 0.0) * acc["rt_n"])
        tot = (sp["web"] + sp["app"] + sp["db"]) or 1.0
        series["buckets"].append(tb.isoformat())
        for key in ("web", "app", "db"):
            series[key].append(round(p95 * sp[key] / tot, 1))
        series["total"].append(p95)
        series["requests"].append(round(acc["n"]))
    return {"kpis": k, "previous": kpis(prev), "tiers": tiers, "tier_series": series, "source": source,
            "has_data": cur["n"] > 0}
