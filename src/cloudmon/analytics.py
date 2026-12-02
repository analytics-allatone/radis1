"""Pure analytics for the Cost, Trends and Insights views (no database access — the API feeds rows in).

    linear_fit(xs, ys)                  least squares slope / intercept (same fit as /api/db/series' forecast)
    forecast_points(buckets, values, horizon)   continues a series `horizon` buckets with the fitted line
    cross_date(ts0, slope_per_day, last, limit) when a growing series reaches `limit` (None if never)
    cost_delta(prev, cur, by, …)        the delta report: per-line previous / current / Δ / Δ% / new / removed
    why_for(line, inventory, events)    plain-language reason from inventory + audit + usage
    month_series(costs_by_month)        12-month trend + forecast + month-over-month deltas
    insights(...)                       the Trends tab's statements (capacity date, storage date, cost driver, idle)
"""
from __future__ import annotations

import calendar
import re
from datetime import date, datetime, timedelta, timezone
from typing import Iterable, Optional

CATEGORY_RULES = [
    ("Compute", re.compile(r"compute|ec2|virtual machine|instance|linode|vm", re.I)),
    ("Database", re.compile(r"database|rds|autonomous|mysql|sql|postgres|aurora|dynamodb|cosmos|heatwave", re.I)),
    ("Storage", re.compile(r"storage|s3|bucket|volume|block|disk|backup|snapshot|efs|glacier", re.I)),
    ("Network / LB", re.compile(r"network|load ?balanc|bandwidth|transfer|egress|vpn|dns|cdn|cloudfront|nat|nodebalancer", re.I)),
]


def category_of(service: str) -> str:
    for label, rx in CATEGORY_RULES:
        if rx.search(service or ""):
            return label
    return "Other"


def linear_fit(xs: list[float], ys: list[float]) -> Optional[tuple[float, float, float]]:
    """(slope, intercept, r²) by least squares; None for fewer than 3 points or no variance."""
    pts = [(float(x), float(y)) for x, y in zip(xs, ys) if y is not None]
    if len(pts) < 3:
        return None
    n = len(pts)
    mx = sum(p[0] for p in pts) / n
    my = sum(p[1] for p in pts) / n
    den = sum((p[0] - mx) ** 2 for p in pts)
    if den == 0:
        return None
    slope = sum((p[0] - mx) * (p[1] - my) for p in pts) / den
    intercept = my - slope * mx
    ss_tot = sum((p[1] - my) ** 2 for p in pts)
    ss_res = sum((p[1] - (slope * p[0] + intercept)) ** 2 for p in pts)
    r2 = 1 - ss_res / ss_tot if ss_tot else 1.0
    return slope, intercept, max(0.0, min(1.0, r2))


def forecast_points(buckets: list[datetime], values: list[Optional[float]], horizon: int, min_points: int = 5) -> tuple[list[datetime], list[float], Optional[float]]:
    """(future buckets, forecast values, slope per bucket) continuing the series; empty when too little data."""
    pts = [(i, v) for i, v in enumerate(values) if v is not None]
    if len(pts) < min_points or len(buckets) < 2 or horizon <= 0:
        return [], [], None
    fit = linear_fit([p[0] for p in pts], [p[1] for p in pts])
    if not fit:
        return [], [], None
    slope, intercept, _ = fit
    step = buckets[1] - buckets[0]
    last_i = len(values) - 1
    fb = [buckets[-1] + step * k for k in range(1, horizon + 1)]
    fv = [max(0.0, slope * (last_i + k) + intercept) for k in range(1, horizon + 1)]
    return fb, fv, slope


def cross_date(at: datetime, per_day: float, current: float, limit: float) -> Optional[date]:
    """When a series growing `per_day` per day from `current` reaches `limit` (None if it never will or > 5 years)."""
    if per_day is None or per_day <= 0 or current is None or limit is None or current >= limit:
        return None
    days = (limit - current) / per_day
    if days > 365 * 5:
        return None
    return (at + timedelta(days=days)).date()


# ── cost delta ───────────────────────────────────────────────────────────────
def period_bounds(kind: str, today: date, custom: Optional[tuple[date, date, date, date]] = None) -> tuple[date, date, date, date]:
    """(prev_start, prev_end, cur_start, cur_end) — ends exclusive. month = this month vs last, 7d = last 7 days
    vs the 7 before, quarter = this quarter vs last, 1d = yesterday vs the day before."""
    if kind == "1d":                                   # v9.6.6: yesterday vs the day before (today's bill is never complete)
        y = today - timedelta(days=1)
        return y - timedelta(days=1), y, y, today
    if kind == "7d":
        cur_s = today - timedelta(days=6)
        return cur_s - timedelta(days=7), cur_s, cur_s, today + timedelta(days=1)
    if kind == "quarter":
        q = (today.month - 1) // 3
        cur_s = date(today.year, q * 3 + 1, 1)
        prev_s = date(today.year - 1, 10, 1) if q == 0 else date(today.year, (q - 1) * 3 + 1, 1)
        return prev_s, cur_s, cur_s, today + timedelta(days=1)
    if kind == "custom" and custom:
        return custom
    cur_s = today.replace(day=1)
    prev_s = (cur_s - timedelta(days=1)).replace(day=1)
    return prev_s, cur_s, cur_s, today + timedelta(days=1)


def _norm_factor(kind: str, start: date, end: date, today: date) -> float:
    """Partial periods are normalised to the full period: month to date × days-in-month / days-elapsed."""
    if kind == "month" and start <= today < date(start.year + (start.month // 12), start.month % 12 + 1, 1):
        days_in = calendar.monthrange(start.year, start.month)[1]
        elapsed = (today - start).days + 1
        return days_in / elapsed if elapsed else 1.0
    if kind == "quarter":
        qs = start
        qe = date(qs.year + (1 if qs.month > 9 else 0), (qs.month + 3 - 1) % 12 + 1, 1)
        total = (qe - qs).days
        elapsed = min(total, (today - qs).days + 1)
        return total / elapsed if elapsed else 1.0
    return 1.0


def cost_delta(prev_rows: Iterable[dict], cur_rows: Iterable[dict], by: str, kind: str, bounds: tuple[date, date, date, date],
               today: date, min_abs: float = 0.0, only: str = "all") -> dict:
    """rows: {day, service, region, resource_id, account, tags, amount}. Groups by `by` (service | account | region |
    tag:<key> | resource) and returns the lines sorted by |Δ| plus the totals (increases, decreases, new, removed)."""
    ps, pe, cs, ce = bounds
    nf_prev = _norm_factor(kind, ps, pe, today) if pe > today else 1.0
    nf_cur = _norm_factor(kind, cs, ce, today)

    def key_of(r: dict) -> tuple[str, str]:
        if by == "account":
            return str(r.get("account") or "?"), ""
        if by == "region":
            return str(r.get("region") or "(no region)"), str(r.get("account") or "")
        if by == "resource":
            return str(r.get("resource_id") or r.get("service") or "?"), str(r.get("account") or "")
        if by.startswith("tag:"):
            k = by[4:]
            return f"{k}={(r.get('tags') or {}).get(k, '(untagged)')}", str(r.get("account") or "")
        return str(r.get("service") or "?"), str(r.get("account") or "")

    prev: dict[tuple, float] = {}
    cur: dict[tuple, float] = {}
    meta: dict[tuple, dict] = {}
    for r in prev_rows:
        k = key_of(r)
        prev[k] = prev.get(k, 0.0) + float(r.get("amount") or 0)
        meta.setdefault(k, {"service": r.get("service"), "resource_id": r.get("resource_id"), "region": r.get("region"), "currency": r.get("currency")})
    for r in cur_rows:
        k = key_of(r)
        cur[k] = cur.get(k, 0.0) + float(r.get("amount") or 0)
        meta.setdefault(k, {"service": r.get("service"), "resource_id": r.get("resource_id"), "region": r.get("region"), "currency": r.get("currency")})
    lines = []
    for k in set(prev) | set(cur):
        p_raw, c_raw = prev.get(k, 0.0), cur.get(k, 0.0)
        p, c = p_raw * nf_prev, c_raw * nf_cur
        delta = c - p
        status = "new" if k not in prev and k in cur else "removed" if k in prev and k not in cur else "changed"
        if only == "increases" and delta <= 0:
            continue
        if only == "new_removed" and status == "changed":
            continue
        if abs(delta) < min_abs and status == "changed":
            continue
        lines.append({"key": k[0], "account": k[1] or None, "previous": round(p, 2), "current": round(c, 2), "previous_raw": round(p_raw, 2),
                      "current_raw": round(c_raw, 2), "delta": round(delta, 2), "delta_pct": None if not p else round(delta / p * 100, 1), "status": status,
                      **meta.get(k, {})})
    lines.sort(key=lambda x: -abs(x["delta"]))
    inc = [x for x in lines if x["delta"] > 0]
    dec = [x for x in lines if x["delta"] < 0]
    tot_prev = sum(prev.values()) * nf_prev
    tot_cur = sum(cur.values()) * nf_cur
    return {"by": by, "kind": kind, "bounds": {"previous": [ps.isoformat(), (pe - timedelta(days=1)).isoformat()],
                                               "current": [cs.isoformat(), (ce - timedelta(days=1)).isoformat()]},
            "normalised": {"previous_factor": round(nf_prev, 3), "current_factor": round(nf_cur, 3)},
            "totals": {"previous": round(tot_prev, 2), "current": round(tot_cur, 2), "delta": round(tot_cur - tot_prev, 2),
                       "delta_pct": None if not tot_prev else round((tot_cur - tot_prev) / tot_prev * 100, 1),
                       "increases": round(sum(x["delta"] for x in inc), 2), "increases_n": len(inc),
                       "decreases": round(sum(x["delta"] for x in dec), 2), "decreases_n": len(dec),
                       "new": len([x for x in lines if x["status"] == "new"]), "new_amount": round(sum(x["current"] for x in lines if x["status"] == "new"), 2),
                       "removed": len([x for x in lines if x["status"] == "removed"])},
            "lines": lines}


SHAPE_ACTIONS = ("UpdateShape", "UpdateInstance", "ModifyInstanceAttribute", "ModifyDBInstance", "resize", "UpdateAutonomousDatabase", "Microsoft.Compute/virtualMachines/write",
                 "setMachineType", "linode_resize", "ModifyDBInstance")
CREATE_ACTIONS = ("LaunchInstance", "RunInstances", "CreateDBInstance", "CreateBucket", "CreateLoadBalancer", "CreateNetworkLoadBalancer", "CreateVolume",
                  "CreateAutonomousDatabase", "insert", "linode_create", "Microsoft.Compute/virtualMachines/write", "CreateFunction", "CreateDbSystem")
DELETE_ACTIONS = ("TerminateInstance", "TerminateInstances", "DeleteDBInstance", "DeleteBucket", "DeleteLoadBalancer", "DeleteVolume", "DeleteAutonomousDatabase",
                  "delete", "linode_delete", "Microsoft.Compute/virtualMachines/delete", "DeleteFunction", "TerminateDbSystem")


def why_for(line: dict, resources: list[dict], events: list[dict], usage: Optional[dict] = None) -> str:
    """A plain sentence for one delta line from: the resource's inventory row (first/last seen, shape, storage),
    audit events touching it (who did what, when) and usage (storage / egress growth). `resources` and `events`
    are already filtered to the line (same resource / service)."""
    parts: list[str] = []
    evs = sorted((e for e in events if e.get("timestamp")), key=lambda e: e["timestamp"], reverse=True)
    for e in evs[:12]:
        act = str(e.get("action") or "")
        who = e.get("actor") or "someone"
        when = _short_day(e.get("timestamp"))
        if any(a.lower() in act.lower() for a in SHAPE_ACTIONS):
            parts.append(f"shape / size changed on {when} ({act} by {who})")
            break
    if line.get("status") == "new":
        made = [e for e in evs if any(a.lower() in str(e.get("action") or "").lower() for a in CREATE_ACTIONS)]
        r0 = resources[0] if resources else None
        if made:
            parts.append(f"created {_short_day(made[-1].get('timestamp'))} by {made[-1].get('actor') or 'unknown'}")
        elif r0 and r0.get("first_seen"):
            parts.append(f"first seen {_short_day(r0['first_seen'])}")
        else:
            parts.append("new in this period")
    elif line.get("status") == "removed":
        gone = [e for e in evs if any(a.lower() in str(e.get("action") or "").lower() for a in DELETE_ACTIONS)]
        r0 = resources[0] if resources else None
        if gone:
            parts.append(f"terminated {_short_day(gone[0].get('timestamp'))} by {gone[0].get('actor') or 'unknown'}")
        elif r0 and r0.get("gone_at"):
            parts.append(f"no longer in the inventory since {_short_day(r0['gone_at'])}")
        else:
            parts.append("no cost in this period")
    if usage:
        g = usage.get("storage_growth_pct")
        if g is not None and abs(g) >= 10:
            parts.append(f"storage {'grew' if g > 0 else 'shrank'} {abs(g):.0f}% over the period")
        e = usage.get("egress_growth_pct")
        if e is not None and abs(e) >= 25:
            parts.append(f"network egress {'grew' if e > 0 else 'fell'} {abs(e):.0f}%")
        if usage.get("idle_days"):
            parts.append(f"under 5% CPU for {usage['idle_days']} days — idle spend")
        if usage.get("stopped_with_volumes"):
            parts.append("stopped instance still paying for attached volumes")
    if not parts:
        r0 = resources[0] if resources else None
        if r0 and r0.get("state") in ("stopped", "terminated", "deallocated"):
            parts.append(f"resource is {r0['state']}")
        elif line.get("delta_pct") is not None and abs(line["delta_pct"]) < 5:
            parts.append("usage-driven, no configuration change seen")
        else:
            parts.append("no matching inventory or audit change — usage-driven")
    return "; ".join(parts)


def _short_day(ts) -> str:
    if isinstance(ts, str):
        try:
            ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            return ts[:10]
    if isinstance(ts, datetime):
        return ts.strftime("%-d %b")
    if isinstance(ts, date):
        return ts.strftime("%-d %b")
    return "?"


# ── month trend ──────────────────────────────────────────────────────────────
def month_series(by_month: dict[str, dict[str, float]], today: date, months: int = 12, horizon: int = 6) -> dict:
    """by_month: {"YYYY-MM": {group: amount}} → the last `months` months per group, a linear forecast per group
    for `horizon` months (the current month normalised to a full month) and the month-over-month deltas."""
    cur = today.replace(day=1)
    keys = []
    y, m = cur.year, cur.month
    for _ in range(months):
        keys.append(f"{y:04d}-{m:02d}")
        m -= 1
        if m == 0:
            y, m = y - 1, 12
    keys.reverse()
    groups = sorted({g for v in by_month.values() for g in v})
    nf = _norm_factor("month", cur, cur + timedelta(days=32), today)
    series = {}
    for g in groups:
        vals = [by_month.get(k, {}).get(g) for k in keys]
        if vals and vals[-1] is not None:
            vals[-1] = vals[-1] * nf
        series[g] = [None if v is None else round(v, 2) for v in vals]
    totals = [sum(series[g][i] or 0 for g in groups) for i in range(len(keys))]
    fkeys = []
    y, m = cur.year, cur.month
    for _ in range(horizon):
        m += 1
        if m == 13:
            y, m = y + 1, 1
        fkeys.append(f"{y:04d}-{m:02d}")
    forecast = {}
    for g in groups:
        pts = [(i, v) for i, v in enumerate(series[g]) if v is not None]
        fit = linear_fit([p[0] for p in pts], [p[1] for p in pts]) if len(pts) >= 3 else None
        if fit:
            s, b, _ = fit
            forecast[g] = [round(max(0.0, s * (len(keys) - 1 + k) + b), 2) for k in range(1, horizon + 1)]
    deltas = []
    for i in range(1, len(keys)):
        prev, curv = totals[i - 1], totals[i]
        has_prev = any(series[g][i - 1] is not None for g in groups)
        has_cur = any(series[g][i] is not None for g in groups)
        deltas.append({"month": keys[i], "delta": round(curv - prev, 2) if has_prev and has_cur else None,
                       "delta_pct": round((curv - prev) / prev * 100, 1) if has_prev and has_cur and prev else None})
    growth = None
    pts = [(i, v) for i, v in enumerate(totals) if any(series[g][i] is not None for g in groups)]
    if len(pts) >= 3:
        fit = linear_fit([p[0] for p in pts], [p[1] for p in pts])
        if fit and totals and sum(totals) > 0:
            avg = sum(p[1] for p in pts) / len(pts)
            growth = round(fit[0] / avg * 100, 1) if avg else None
    return {"months": keys, "series": series, "totals": [round(t, 2) for t in totals], "forecast_months": fkeys, "forecast": forecast,
            "deltas": deltas, "growth_pct_per_month": growth, "current_month_factor": round(nf, 3)}


# ── insights ─────────────────────────────────────────────────────────────────
def insights(*, at: datetime, cost_growth_pct: Optional[float], cost_driver: Optional[tuple[str, float]], storage: Optional[dict],
             cpu_peaks: list[dict], idle: list[dict], instance_counts: Optional[dict]) -> list[dict]:
    """Plain statements. storage = {"bytes", "per_day", "quota_bytes"}; cpu_peaks = [{"name", "slope_per_day", "last", "threshold"}];
    idle = [{"name", "days", "avg_cpu", "monthly_cost"}]; instance_counts = {"now", "per_day"}."""
    out: list[dict] = []
    for p in cpu_peaks:
        d = cross_date(at, p["slope_per_day"], p["last"], p.get("threshold", 80))
        if d:
            out.append({"kind": "capacity", "tone": "warn", "resource": p.get("resource_id"), "name": p["name"],
                        "text": f"{p['name']}: daily peak CPU will cross {p.get('threshold', 80)}% around {d.strftime('%b %Y')} at the current slope "
                                f"(+{p['slope_per_day'] * 30:.1f} pts/month) — resize or add a node before then.",
                        "projected_date": d.isoformat(), "days_away": (d - at.date()).days, "rule": "CLOUD-CAPACITY-FORECAST"})
    if storage and storage.get("per_day") and storage.get("quota_bytes"):
        d = cross_date(at, storage["per_day"], storage["bytes"], storage["quota_bytes"] * 0.9)
        if d:
            out.append({"kind": "storage", "tone": "warn", "name": storage.get("name") or "object storage",
                        "text": f"{storage.get('name') or 'Object storage'} grows {storage['per_day'] * 30 / 1024 ** 3:.0f} GB/month; 90% of the "
                                f"{storage['quota_bytes'] / 1024 ** 4:.1f} TB quota is reached around {d.strftime('%b %Y')}.",
                        "projected_date": d.isoformat(), "days_away": (d - at.date()).days, "rule": "CLOUD-CAPACITY-FORECAST"})
    elif storage and storage.get("per_day"):
        out.append({"kind": "storage", "tone": "", "name": storage.get("name") or "storage",
                    "text": f"Storage grows {storage['per_day'] * 30 / 1024 ** 3:.0f} GB/month ({storage['bytes'] / 1024 ** 4:.2f} TB now); set a quota in the "
                            f"account's settings to get the date it is reached."})
    if cost_driver and cost_growth_pct is not None:
        name, share = cost_driver
        out.append({"kind": "cost", "tone": "bad" if cost_growth_pct > 5 else "", "name": name,
                    "text": f"{name} is the largest driver of the {cost_growth_pct:+.1f}%/month spend trend ({share:.0f}% of the increase)."})
    for i in idle[:5]:
        out.append({"kind": "idle", "tone": "info", "resource": i.get("resource_id"), "name": i["name"],
                    "text": f"{i['name']} has averaged {i['avg_cpu']:.1f}% CPU for {i['days']} days" + (f" (≈ {i['monthly_cost']:,.0f}/month)" if i.get("monthly_cost") else "")
                            + " — a candidate to stop or downsize."})
    if instance_counts and instance_counts.get("per_day"):
        y = instance_counts["now"] + instance_counts["per_day"] * 365
        out.append({"kind": "footprint", "tone": "", "name": "compute footprint",
                    "text": f"Compute footprint {instance_counts['now']} instances now → about {max(0, round(y))} in a year at the current rate."})
    return out
