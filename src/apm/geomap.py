"""v9.14.0 - APM by country: how long requests take for the visitors of each country, and how often
the network between them and the site breaks.

From the WAF gateways' request timings (apm_gateway_requests: the gateway is the first hop a visitor
reaches, and it knows the country) and, where the browser script runs, from the browsers themselves
(apm_rum_events).

A "network break" is a request that ended without an answer reaching the visitor because the
connection between them broke - not because the application failed:
    499  the visitor's connection closed while the gateway was still working on the answer
    408  the request did not arrive completely in time
A high share for one country with a normal share elsewhere points at the route to that country (an
ISP, a submarine cable, a mobile network), not at the application.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import case, func, select

from models.apm_model import ApmGatewayRequests as G
from models.rum_model import ApmRumEvents as U

BREAK_STATUSES = (499, 408)
BREAK_HIGH_PCT, BREAK_MIN = 5.0, 20          # a country is "high" from this share, with at least this many requests
SLOW_MS, VERY_SLOW_MS = 1000.0, 3000.0       # colour steps of the average time


def _r(v):
    return round(float(v), 1) if v is not None else None


def band(avg_ms) -> str:
    if avg_ms is None:
        return "none"
    return "fast" if avg_ms < SLOW_MS else "slow" if avg_ms < VERY_SLOW_MS else "very_slow"


async def by_country(db, hours: float, site_id: Optional[int] = None, host: Optional[str] = None) -> dict:
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    cond = [G.timestamp >= since]
    if site_id is not None:
        cond.append(G.site_id == site_id)
    if host:
        cond.append(G.host == host.lower())
    brk = func.sum(case((G.status.in_(BREAK_STATUSES), 1), else_=0))
    ok_ms = case((G.status.notin_(BREAK_STATUSES), G.rt_ms), else_=None)
    rows = (await db.execute(select(G.country, func.count(), func.avg(ok_ms), func.percentile_cont(0.95).within_group(G.rt_ms), brk,
                                    func.sum(case((G.status >= 500, 1), else_=0)), func.avg(G.uct_ms), func.count(func.distinct(G.client_ip)))
                             .where(*cond).group_by(G.country).order_by(func.count().desc()).limit(260))).all()
    ucond = [U.timestamp >= since] + ([U.site == host.lower()] if host else [])
    rum = {c: (int(n), _r(a), _r(net)) for c, n, a, net in (await db.execute(
        select(U.country, func.count(), func.avg(U.total_ms), func.avg(U.dns_ms + U.connect_ms)).where(*ucond).group_by(U.country))).all()}
    total = sum(int(r[1]) for r in rows)
    total_breaks = sum(int(r[4] or 0) for r in rows)
    overall = round(100.0 * total_breaks / total, 2) if total else 0.0
    out, unknown = [], None
    for c, n, avg, p95, b, e5, uct, ips in rows:
        n, b = int(n), int(b or 0)
        pct = round(100.0 * b / n, 2) if n else 0.0
        ru = rum.get(c) or (0, None, None)
        item = {"country": c or None, "requests": n, "visitors": int(ips or 0), "avg_ms": _r(avg), "p95_ms": _r(p95), "band": band(_r(avg)),
                "breaks": b, "break_pct": pct, "break_high": bool(n >= BREAK_MIN and pct >= max(BREAK_HIGH_PCT, 2 * overall)),
                "errors_5xx": int(e5 or 0), "page_loads": ru[0], "page_avg_ms": ru[1], "browser_network_ms": ru[2]}
        if not c or c in ("", "-", "??", "XX"):
            unknown = item if unknown is None else unknown
        else:
            out.append(item)
    high = sorted([x for x in out if x["break_high"]], key=lambda x: -x["break_pct"])
    slow = sorted([x for x in out if x["band"] != "fast" and x["requests"] >= BREAK_MIN], key=lambda x: -(x["avg_ms"] or 0))
    findings = []
    for x in high[:5]:
        findings.append({"country": x["country"], "kind": "network",
                         "text": f"{x['break_pct']} % of the requests from {x['country']} broke on the network ({x['breaks']} of {x['requests']}; "
                                 f"all countries: {overall} %). The connection closed before the answer arrived: look at the route to that "
                                 "country - an ISP or mobile network - before the application."})
    for x in slow[:5]:
        findings.append({"country": x["country"], "kind": "slow",
                         "text": f"Requests from {x['country']} take {round(x['avg_ms'])} ms on average (p95 {round(x['p95_ms'] or 0)} ms)."
                                 + (f" In the browser, DNS and connecting alone take {round(x['browser_network_ms'])} ms there."
                                    if x["browser_network_ms"] else "")})
    return {"window_hours": hours, "requests": total, "breaks": total_breaks, "break_pct": overall, "countries": out, "unknown": unknown,
            "findings": findings, "legend": {"fast_below_ms": SLOW_MS, "very_slow_from_ms": VERY_SLOW_MS, "break_high_pct": BREAK_HIGH_PCT,
                                             "break_statuses": list(BREAK_STATUSES)},
            "source": "WAF gateway request timings" + (" and browser timings" if rum else ""),
            "empty_why": None if total else "No request passed a WAF gateway in this window. The country of a visitor is known at the "
                                            "gateway (GeoIP); requests that reach a web server directly carry no country."}
