"""SLOs, business transactions, capacity forecast and anomalies — all from stored data."""
from __future__ import annotations

from datetime import timedelta
from typing import Optional

from sqlalchemy import select, func, desc
from sqlalchemy.ext.asyncio import AsyncSession

from apm import analytics as A
from apm import queries as Q
from apm.paths import route_matches
from apm.queries import R, S, now, _iso
from models.apm_model import ApmSlos, ApmTransactions
from models.appserver_events_model import AppServerEvents
from models.web_server_events_model import WebServerEvents


def _r(v, n=1):
    return None if v is None else round(float(v), n)


async def _route_rows(db, since, until=None, site=None, agent=None):
    """Per (site, method, route) totals + histogram — patterns are matched in Python."""
    c = Q.roll_filter(since, until, agent, site)
    q = (select(R.site, R.method, R.route, func.sum(R.count).label("count"), func.sum(R.errors_5xx).label("e5"),
                func.sum(R.rt_n).label("rt_n"), func.sum(R.rt_sum).label("rt_sum"), func.max(R.rt_max).label("rt_max"),
                *Q.hist_cols()).where(*c).group_by(R.site, R.method, R.route))
    return (await db.execute(q)).all()


def _sum_rows(rows, pattern=None, method=None):
    out = {"count": 0, "e5": 0, "rt_n": 0, "rt_sum": 0.0, "rt_max": 0.0, "hist": [0.0] * Q.NB}
    for r in rows:
        if pattern is not None and not route_matches(pattern, r.route or "", r.method, method):
            continue
        out["count"] += int(r.count or 0)
        out["e5"] += int(r.e5 or 0)
        out["rt_n"] += int(r.rt_n or 0)
        out["rt_sum"] += float(r.rt_sum or 0)
        out["rt_max"] = max(out["rt_max"], float(r.rt_max or 0))
        h = Q.hist_of(r)
        out["hist"] = [a + b for a, b in zip(out["hist"], h)]
    return out


# ── SLOs ───────────────────────────────────────────────────────────────────
def slo_dict(s: ApmSlos) -> dict:
    return {"id": s.id, "name": s.name, "kind": s.kind, "site": s.site, "path_pattern": s.path_pattern,
            "agent_name": s.agent_name, "service_name": s.service_name, "threshold_ms": s.threshold_ms,
            "target_pct": s.target_pct, "window_days": s.window_days, "enabled": s.enabled,
            "created_by": s.created_by, "created_at": _iso(s.created_at)}


async def _slo_counts(db, s: ApmSlos, since) -> tuple[float, float]:
    """(total, bad) events for the SLO in [since, now)."""
    if s.kind == "db_latency":
        c = [S.timestamp >= since]
        if s.agent_name:
            c.append(S.agent_name == s.agent_name)
        if s.service_name:
            c.append(S.service_name == s.service_name)
        thr = float(s.threshold_ms or 0)
        row = (await db.execute(select(func.coalesce(Q.isum(S.calls), 0),
                                       func.coalesce(func.sum(Q.case_gt(S.mean_ms, thr, S.calls)), 0)).where(*c))).one()
        return float(row[0]), float(row[1])
    rows = await _route_rows(db, since, None, s.site, s.agent_name)
    t = _sum_rows(rows, s.path_pattern or None)
    if s.kind == "availability":
        return float(t["count"]), float(t["e5"])
    total = A.hist_total(t["hist"])
    good = A.good_below(t["hist"], float(s.threshold_ms or A.APDEX_T))
    return total, max(total - good, 0.0)


async def slo_status(db: AsyncSession, s: ApmSlos) -> dict:
    t = now()
    total, bad = await _slo_counts(db, s, t - timedelta(days=s.window_days or 30))
    t1, b1 = await _slo_counts(db, s, t - timedelta(hours=1))
    t6, b6 = await _slo_counts(db, s, t - timedelta(hours=6))
    allowed = (1 - s.target_pct / 100.0) * total
    current = round(100.0 * (total - bad) / total, 3) if total else None
    left = round(100.0 * (1 - bad / allowed), 1) if allowed > 0 else (None if not total else (100.0 if bad == 0 else 0.0))
    burn1, burn6 = A.burn_rate(b1, t1, s.target_pct), A.burn_rate(b6, t6, s.target_pct)
    return {**slo_dict(s), "events": int(total), "bad_events": round(bad, 1), "current_pct": current,
            "budget_left_pct": left, "burn_1h": burn1, "burn_6h": burn6,
            "state": "no_data" if not total else A.slo_state(burn1, burn6, left)}


async def list_slos(db: AsyncSession) -> list[dict]:
    rows = (await db.execute(select(ApmSlos).order_by(ApmSlos.id))).scalars().all()
    return [await slo_status(db, s) if s.enabled else {**slo_dict(s), "state": "disabled"} for s in rows]


# ── business transactions ─────────────────────────────────────────────────
def tx_dict(t: ApmTransactions) -> dict:
    return {"id": t.id, "name": t.name, "site": t.site, "method": t.method, "pattern": t.pattern,
            "created_by": t.created_by, "created_at": _iso(t.created_at)}


def _tx_stats(rows, pattern, method, minutes) -> dict:
    t = _sum_rows(rows, pattern, method)
    n = t["count"]
    # worst site by Apdex
    worst = None
    sites = sorted({r.site for r in rows if route_matches(pattern, r.route or "", r.method, method)})
    if len(sites) > 1:
        scored = []
        for site in sites:
            st = _sum_rows([r for r in rows if r.site == site], pattern, method)
            ap = A.apdex(st["hist"])
            if ap is not None:
                scored.append((ap, site))
        if scored:
            ap, site = min(scored)
            worst = {"site": site, "apdex": ap}
    return {"requests": n, "apdex": A.apdex(t["hist"]), "p95_ms": A.hist_percentile(t["hist"], 0.95, t["rt_max"] or None),
            "avg_ms": _r(t["rt_sum"] / t["rt_n"]) if t["rt_n"] else None,
            "per_min": round(n / minutes, 2) if minutes else None,
            "fail_pct": round(100.0 * t["e5"] / n, 2) if n else None, "worst_site": worst}


async def transactions(db: AsyncSession, hours: float) -> dict:
    since = now() - timedelta(hours=hours)
    defs = (await db.execute(select(ApmTransactions).order_by(ApmTransactions.name))).scalars().all()
    rows = await _route_rows(db, since)
    minutes = hours * 60.0
    out = []
    for t in defs:
        rs = [r for r in rows if not t.site or r.site == t.site]
        out.append({**tx_dict(t), **_tx_stats(rs, t.pattern, t.method, minutes)})
    # suggestions: the routes that cost the most time and no transaction covers yet
    covered = lambda r: any((not t.site or r.site == t.site) and route_matches(t.pattern, r.route or "", r.method, t.method)
                            for t in defs)
    disc = []
    for r in sorted(rows, key=lambda r: -float(r.rt_sum or 0)):
        if covered(r) or not r.route:
            continue
        disc.append({"name": f"{r.method} {r.route}", "site": r.site, "method": r.method, "pattern": r.route,
                     **_tx_stats([r], r.route, r.method, minutes)})
        if len(disc) >= 8:
            break
    return {"window_hours": hours, "transactions": out, "discovered": disc}


# ── capacity forecast ─────────────────────────────────────────────────────
THRESHOLDS = {"heap": 90.0, "cpu": 90.0, "mem": 90.0, "cache": None, "size": None, "rps": None, "memory": None}


async def capacity(db: AsyncSession, days: int = 30) -> dict:
    """Linear forecast (db_series_api's fit) on each component APM knows about, plus
    APM's own p95 latency trend per web server against its latency threshold."""
    from api.v1.db_series_api import series as component_series
    since = now() - timedelta(days=days)
    comps = set()
    for a, eng, svc in (await db.execute(select(S.agent_name, S.engine, S.service_name)
                                         .where(S.timestamp >= since).distinct())).all():
        comps.add((a, eng, svc))
    agents = {a for (a,) in (await db.execute(select(R.agent_name).where(R.timestamp >= since).distinct())).all()}
    if agents:
        for a, srv, svc in (await db.execute(select(AppServerEvents.agent_name, AppServerEvents.server,
                                                    AppServerEvents.service_name)
                                             .where(AppServerEvents.agent_name.in_(agents),
                                                    AppServerEvents.timestamp >= since).distinct())).all():
            if srv:
                comps.add((a, srv, svc))
        for a, srv, svc in (await db.execute(select(WebServerEvents.agent_name, WebServerEvents.server,
                                                    WebServerEvents.service_name)
                                             .where(WebServerEvents.agent_name.in_(agents),
                                                    WebServerEvents.timestamp >= since).distinct())).all():
            if srv:
                comps.add((a, srv, svc))
    rows = []
    for a, eng, svc in sorted(comps, key=lambda x: (str(x[0]), str(x[1]), str(x[2]))):
        try:
            res = await component_series(agent_name=a, engine=eng, service_name=svc, days=days, step="1d", db=db)
        except Exception:                                        # noqa: BLE001
            await db.rollback()
            continue
        d = res.data or {}
        fc = d.get("forecast")
        if not fc:
            continue
        key = fc["key"]
        vals = [v for v in (d.get("series") or {}).get(key, []) if v is not None]
        if not vals:
            continue
        meta = (d.get("meta") or {}).get(key, {})
        thr = THRESHOLDS.get(key)
        last = vals[-1]
        left = A.days_to_threshold(last, fc["per_day"], thr)
        rows.append({"resource": f"{eng} · {svc} · {meta.get('label', key)}", "agent_name": a, "engine": eng,
                     "service_name": svc, "metric": key, "unit": meta.get("unit", ""), "now": last,
                     "per_day": fc["per_day"], "growth_pct": fc.get("growth_pct"), "threshold": thr,
                     "days_left": left, "state": _cap_state(left)})
    # APM: p95 latency trend per web server (daily) against 2 s (Apdex 4T) or the site's latency SLO
    slo_thr = {s.site: s.threshold_ms for s in (await db.execute(
        select(ApmSlos).where(ApmSlos.kind == "latency", ApmSlos.enabled.is_(True)))).scalars().all() if s.threshold_ms}
    for a in sorted(agents):
        q = (select(Q.bucket(R.timestamp, 86400).label("b"), func.max(R.rt_max).label("rt_max"), *Q.hist_cols())
             .where(R.timestamp >= since, R.agent_name == a).group_by("b").order_by("b"))
        vals = [A.hist_percentile(Q.hist_of(r), 0.95, r.rt_max) for r in (await db.execute(q)).all()]
        fit = A.linear_fit(vals)
        if not fit:
            continue
        sites = [s for (s,) in (await db.execute(select(R.site).where(R.agent_name == a, R.timestamp >= since).distinct())).all()]
        thr = min([slo_thr[s] for s in sites if s in slo_thr] or [2000.0])
        last = next(v for v in reversed(vals) if v is not None)
        left = A.days_to_threshold(last, fit["slope"], thr)
        rows.append({"resource": f"{a} · p95 response time", "agent_name": a, "engine": "web", "service_name": None,
                     "metric": "p95", "unit": "ms", "now": last, "per_day": round(fit["slope"], 2),
                     "growth_pct": round((last - fit["first"]) / fit["first"] * 100, 1) if fit["first"] else None,
                     "threshold": thr, "days_left": left, "state": _cap_state(left)})
    rows.sort(key=lambda r: (r["days_left"] is None, r["days_left"] if r["days_left"] is not None else 0))
    return {"days": days, "rows": rows}


def _cap_state(left: Optional[float]) -> str:
    if left is None:
        return "ok"
    if left < 14:
        return "crit"
    if left < 30:
        return "warn"
    return "ok"


# ── anomalies: z-score against a 7-day hour-of-day baseline ──────────────
async def anomalies(db: AsyncSession, z_min: float = 3.0) -> dict:
    t = now()
    cur_hour = t.replace(minute=0, second=0, microsecond=0) - timedelta(hours=1)    # last complete hour
    since = cur_hour - timedelta(days=7, hours=1)
    metrics: dict[tuple, dict] = {}

    def put(key, label, hour, v, unit):
        m = metrics.setdefault(key, {"label": label, "unit": unit, "by_hour": {}})
        m["by_hour"][hour] = v

    q = (select(Q.bucket(R.timestamp, 3600).label("b"), R.agent_name, R.site, func.sum(R.count).label("n"),
                func.sum(R.errors_5xx).label("e5"), func.max(R.rt_max).label("rt_max"), *Q.hist_cols())
         .where(R.timestamp >= since, R.timestamp < cur_hour + timedelta(hours=1))
         .group_by("b", R.agent_name, R.site))
    for r in (await db.execute(q)).all():
        hr = r.b
        n = int(r.n or 0)
        put(("p95", r.agent_name, r.site), f"{r.site} · p95 response ({r.agent_name})", hr,
            A.hist_percentile(Q.hist_of(r), 0.95, r.rt_max), "ms")
        put(("rpm", r.agent_name, r.site), f"{r.site} · requests / min ({r.agent_name})", hr, round(n / 60.0, 2), "/min")
        put(("err", r.agent_name, r.site), f"{r.site} · 5xx rate ({r.agent_name})", hr,
            round(100.0 * int(r.e5 or 0) / n, 2) if n else 0.0, "%")
    q = (select(Q.bucket(S.timestamp, 3600).label("b"), S.agent_name, S.engine, S.service_name,
                func.sum(S.total_ms).label("ms"), Q.isum(S.calls).label("calls"))
         .where(S.timestamp >= since, S.timestamp < cur_hour + timedelta(hours=1))
         .group_by("b", S.agent_name, S.engine, S.service_name))
    for r in (await db.execute(q)).all():
        put(("dbms", r.agent_name, r.service_name), f"{r.engine} {r.service_name} · DB time / min", r.b,
            round(float(r.ms or 0) / 60.0, 1), "ms")
        if r.calls:
            put(("dbmean", r.agent_name, r.service_name), f"{r.engine} {r.service_name} · mean statement time", r.b,
                round(float(r.ms or 0) / int(r.calls), 2), "ms")
    rows = []
    for key, m in metrics.items():
        bh = m["by_hour"]
        obs = next((v for h, v in bh.items() if h == cur_hour), None)
        if obs is None:
            continue
        base = [bh.get(cur_hour - timedelta(days=k)) for k in range(1, 8)]
        zs = A.zscore(float(obs), [b for b in base if b is not None], floor=1.0 if m["unit"] != "%" else 0.5)
        if not zs:
            continue
        rows.append({"metric": m["label"], "kind": key[0], "agent_name": key[1], "scope": key[2], "unit": m["unit"],
                     "expected": zs["expected"], "sd": zs["sd"], "observed": obs, "z": zs["z"],
                     "anomalous": abs(zs["z"]) >= z_min, "hour": _iso(cur_hour)})
    rows.sort(key=lambda r: -abs(r["z"]))
    return {"hour": _iso(cur_hour), "z_threshold": z_min, "rows": rows[:30],
            "baseline_days": 7, "note": None if rows else
            "Needs at least 3 days of history at the same hour of day before a baseline exists."}
