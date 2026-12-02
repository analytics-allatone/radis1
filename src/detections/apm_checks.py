"""APM detection rules, evaluated by detections.engine.sweep():

    APM-LATENCY-SPIKE  p95 of a site (per agent) over the last window vs. its own baseline
    APM-SLOW-QUERY     a statement whose mean time over the window exceeds a threshold
    APM-ERROR-RATE     5xx share of a site over the last window

Parameters live in detection_rules (tuned from the console like every other rule).
"""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select, func

from apm import analytics as A
from apm import queries as Q
from apm.queries import R, S
from apm.replication import REPLICATION_RULES, check_replication   # v9.1 DB-REPLICATION-* / DB-ROLE-CHANGE

APM_RULES = [
    {"rule_id": "APM-LATENCY-SPIKE", "name": "Response time spike (p95) vs baseline", "category": "apm",
     "severity": 3, "technique": None,
     "description": "p95 response time of a site over the window is several times its own baseline and above an absolute floor.",
     "params": {"window_minutes": 5, "baseline_minutes": 60, "factor": 3.0, "min_p95_ms": 1000, "min_requests": 20}},
    {"rule_id": "APM-SLOW-QUERY", "name": "Slow database statement", "category": "apm",
     "severity": 3, "technique": None,
     "description": "A statement's mean execution time over the window exceeds the threshold (pg_stat_statements, "
                    "performance_schema, V$SQLSTATS, MongoDB profiler).",
     "params": {"window_minutes": 10, "mean_ms": 1000, "min_calls": 5}},
    {"rule_id": "APM-ERROR-RATE", "name": "Server error rate (5xx)", "category": "apm",
     "severity": 4, "technique": None,
     "description": "Share of 5xx responses of a site over the window is above the threshold.",
     "params": {"window_minutes": 5, "percent": 2.0, "min_requests": 50}},
] + REPLICATION_RULES


async def check_apm(db, rules: dict, raise_alert) -> int:
    raised = 0
    t = Q.now()
    spike, slow, err = rules.get("APM-LATENCY-SPIKE"), rules.get("APM-SLOW-QUERY"), rules.get("APM-ERROR-RATE")

    if (spike and spike["enabled"]) or (err and err["enabled"]):
        p_s = (spike or {"params": {}})["params"]
        p_e = (err or {"params": {}})["params"]
        win = max(int(p_s.get("window_minutes", 5)), int(p_e.get("window_minutes", 5)))
        since = t - timedelta(minutes=win)
        cur = (await db.execute(select(R.agent_name, R.site, func.sum(R.count).label("n"),
                                       func.sum(R.errors_5xx).label("e5"), func.max(R.rt_max).label("rt_max"),
                                       *Q.hist_cols()).where(R.timestamp >= since)
                                .group_by(R.agent_name, R.site))).all()
        base_rows = {}
        if spike and spike["enabled"] and cur:
            b_since = since - timedelta(minutes=int(p_s.get("baseline_minutes", 60)))
            for r in (await db.execute(select(R.agent_name, R.site, func.sum(R.count).label("n"),
                                              func.max(R.rt_max).label("rt_max"), *Q.hist_cols())
                                       .where(R.timestamp >= b_since, R.timestamp < since)
                                       .group_by(R.agent_name, R.site))).all():
                base_rows[(r.agent_name, r.site)] = r
        for r in cur:
            n = int(r.n or 0)
            if spike and spike["enabled"] and n >= int(p_s.get("min_requests", 20)):
                p95 = A.hist_percentile(Q.hist_of(r), 0.95, r.rt_max)
                b = base_rows.get((r.agent_name, r.site))
                bp95 = A.hist_percentile(Q.hist_of(b), 0.95, b.rt_max) if b is not None and int(b.n or 0) >= 20 else None
                if p95 and bp95 and p95 >= float(p_s.get("factor", 3.0)) * bp95 and p95 >= float(p_s.get("min_p95_ms", 1000)):
                    if await raise_alert(db, "APM-LATENCY-SPIKE", spike, r.agent_name, f"{r.site}",
                                         f"p95 {p95:.0f} ms on {r.site} over {p_s.get('window_minutes', 5)} min, "
                                         f"{p95 / bp95:.1f}× the {p_s.get('baseline_minutes', 60)}-min baseline "
                                         f"({bp95:.0f} ms), {n} requests", count=n, category="apm", phase="Performance"):
                        raised += 1
            if err and err["enabled"] and n >= int(p_e.get("min_requests", 50)):
                pct = 100.0 * int(r.e5 or 0) / n
                if pct >= float(p_e.get("percent", 2.0)):
                    if await raise_alert(db, "APM-ERROR-RATE", err, r.agent_name, f"{r.site}",
                                         f"5xx {pct:.1f} % on {r.site} over {p_e.get('window_minutes', 5)} min "
                                         f"(threshold {p_e.get('percent', 2.0)} %), {int(r.e5)} of {n} requests",
                                         count=int(r.e5 or 0), category="apm", phase="Performance"):
                        raised += 1

    if slow and slow["enabled"]:
        p = slow["params"]
        since = t - timedelta(minutes=int(p.get("window_minutes", 10)))
        rows = (await db.execute(select(S.agent_name, S.engine, S.service_name, S.digest,
                                        func.max(S.statement).label("stmt"), Q.isum(S.calls).label("calls"),
                                        func.sum(S.total_ms).label("ms"))
                                 .where(S.timestamp >= since)
                                 .group_by(S.agent_name, S.engine, S.service_name, S.digest)
                                 .having(Q.isum(S.calls) >= int(p.get("min_calls", 5)))
                                 .order_by(func.sum(S.total_ms).desc()).limit(200))).all()
        for r in rows:
            mean = float(r.ms or 0) / int(r.calls)
            if mean >= float(p.get("mean_ms", 1000)):
                if await raise_alert(db, "APM-SLOW-QUERY", slow, r.agent_name,
                                     f"{r.engine}:{r.service_name}:{r.digest}",
                                     f"{r.engine} {r.service_name}: mean {mean:.0f} ms over {int(r.calls)} calls "
                                     f"(threshold {p.get('mean_ms', 1000)} ms) — {(r.stmt or '')[:160]}",
                                     count=int(r.calls), category="apm", phase="Performance"):
                    raised += 1
    try:
        raised += await check_replication(db, rules, raise_alert)
    except Exception as e:                                       # noqa: BLE001
        print(f"[detect] replication check skipped: {e}")
    return raised
