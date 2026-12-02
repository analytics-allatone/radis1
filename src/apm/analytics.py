"""Pure APM math (no database): histogram percentiles, Apdex, tier split,
linear forecast, seasonal z-score, health. Unit-tested by scripts/apm_ingest_check.py."""
from __future__ import annotations

import math
import statistics
from typing import Iterable, Optional, Sequence

# must match agent/collectors/apm_web.py HIST_BOUNDS
HIST_BOUNDS = [10, 25, 50, 100, 250, 500, 1000, 2000, 5000, 10000]
APDEX_T = 500.0


def hist_total(h: Sequence[float]) -> float:
    return float(sum(h or []))


def hist_percentile(h: Sequence[float], q: float, max_ms: Optional[float] = None) -> Optional[float]:
    """Percentile from bucket counts, linear inside the bucket. The open last
    bucket is bounded by the observed maximum (or 2 × 10 s)."""
    total = hist_total(h)
    if total <= 0:
        return None
    target = q * total
    acc = 0.0
    for i, c in enumerate(h):
        if c <= 0:
            continue
        if acc + c >= target:
            lo = HIST_BOUNDS[i - 1] if i > 0 else 0.0
            hi = HIST_BOUNDS[i] if i < len(HIST_BOUNDS) else max(max_ms or 0.0, HIST_BOUNDS[-1] * 2)
            if max_ms is not None and i == len(HIST_BOUNDS):
                hi = max(max_ms, lo)
            frac = (target - acc) / c
            return round(lo + (hi - lo) * frac, 1)
        acc += c
    return float(HIST_BOUNDS[-1])


def apdex(h: Sequence[float], t: float = APDEX_T) -> Optional[float]:
    """(satisfied + tolerating/2) / total with T = 500 ms, 4T = 2 s (bucket edges, so exact)."""
    total = hist_total(h)
    if total <= 0:
        return None
    sat = sum(c for i, c in enumerate(h) if i < len(HIST_BOUNDS) and HIST_BOUNDS[i] <= t)
    tol = sum(c for i, c in enumerate(h) if i < len(HIST_BOUNDS) and t < HIST_BOUNDS[i] <= 4 * t)
    return round((sat + tol / 2.0) / total, 3)


def good_below(h: Sequence[float], threshold_ms: float) -> float:
    """How many requests finished within threshold_ms (interpolated inside a bucket)."""
    good = 0.0
    for i, c in enumerate(h or []):
        lo = HIST_BOUNDS[i - 1] if i > 0 else 0.0
        hi = HIST_BOUNDS[i] if i < len(HIST_BOUNDS) else math.inf
        if hi <= threshold_ms:
            good += c
        elif lo < threshold_ms < hi and hi != math.inf:
            good += c * (threshold_ms - lo) / (hi - lo)
    return good


def merge_hist(rows: Iterable[Sequence[float]]) -> list[float]:
    out = [0.0] * (len(HIST_BOUNDS) + 1)
    for h in rows:
        for i, c in enumerate(h or []):
            if i < len(out) and c:
                out[i] += float(c)
    return out


def split_tiers(*, requests: float, rt_sum: float, up_n: float, up_sum: float, db_ms: float,
                gw_edge_ms: Optional[float] = None, gw_connect_ms: Optional[float] = None) -> dict:
    """Average request split into network/edge, web own, app and DB time.

        network = WAF gateway edge time (request_time − upstream_response_time at the gateway)
                  + gateway → web connect time
        web     = request_time − upstream_response_time (requests without upstream: all of it)
        app     = upstream_response_time − DB time (same window)
        db      = DB statement time in the window, per request, capped at the upstream time
    """
    if requests <= 0:
        return {"net": 0.0, "web": 0.0, "app": 0.0, "db": 0.0}
    avg_rt = rt_sum / requests
    avg_up = up_sum / requests if up_n else 0.0
    db_per = max(db_ms, 0.0) / requests
    if up_n:
        db = min(db_per, avg_up)
        app = max(avg_up - db, 0.0)
        web = max(avg_rt - avg_up, 0.0)
    else:                                   # Apache / no upstream: DB time comes out of the web tier
        db = min(db_per, avg_rt)
        app = 0.0
        web = max(avg_rt - db, 0.0)
    net = (gw_edge_ms or 0.0) + (gw_connect_ms or 0.0)
    return {k: round(v, 1) for k, v in {"net": net, "web": web, "app": app, "db": db}.items()}


def linear_fit(values: Sequence[Optional[float]]) -> Optional[dict]:
    """Least squares on (index, value) — the same fit db_series_api uses for its forecast."""
    pts = [(i, v) for i, v in enumerate(values) if v is not None]
    if len(pts) < 5:
        return None
    xs = [p[0] for p in pts]
    ys = [p[1] for p in pts]
    mx, my = sum(xs) / len(xs), sum(ys) / len(ys)
    den = sum((x - mx) ** 2 for x in xs) or 1.0
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den
    return {"slope": slope, "intercept": my - slope * mx, "last": ys[-1], "first": ys[0]}


def days_to_threshold(last: float, per_day: float, threshold: Optional[float]) -> Optional[float]:
    if threshold is None or per_day is None:
        return None
    if last >= threshold:
        return 0.0
    if per_day <= 0:
        return None
    return round((threshold - last) / per_day, 1)


def zscore(observed: float, baseline: Sequence[float], floor: float = 1.0) -> Optional[dict]:
    """z against a seasonal baseline (same hour of day, previous days)."""
    vals = [float(v) for v in baseline if v is not None]
    if len(vals) < 3:
        return None
    mean = statistics.fmean(vals)
    sd = statistics.pstdev(vals)
    z = (observed - mean) / max(sd, floor, abs(mean) * 0.05)
    return {"expected": round(mean, 3), "sd": round(sd, 3), "z": round(z, 2)}


def health(error_pct: Optional[float], p95_ms: Optional[float], slow_ms: float = 2000.0) -> str:
    e = error_pct or 0.0
    p = p95_ms or 0.0
    if e >= 5 or p >= slow_ms * 2.5:
        return "crit"
    if e >= 1 or p >= slow_ms:
        return "warn"
    return "ok"


def burn_rate(bad: float, total: float, target_pct: float) -> Optional[float]:
    if total <= 0:
        return None
    allowed = 1.0 - target_pct / 100.0
    if allowed <= 0:
        return None
    return round((bad / total) / allowed, 2)


def slo_state(burn_1h: Optional[float], burn_6h: Optional[float], budget_left_pct: Optional[float]) -> str:
    """Multi-window burn: page when the 1 h burn is ≥ 14.4 (2 % of a 30-day budget in an hour)
    or the 6 h burn is ≥ 6; ticket when the 6 h burn is ≥ 1 or less than 25 % budget is left."""
    if (burn_1h or 0) >= 14.4 or (burn_6h or 0) >= 6:
        return "page"
    if (burn_6h or 0) >= 1 or (budget_left_pct is not None and budget_left_pct < 25):
        return "ticket"
    return "ok"
