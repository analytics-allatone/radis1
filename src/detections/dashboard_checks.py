"""DASHBOARD-THRESHOLD (v9.2): alert rules made from dashboard panels. The rule's params.panels holds one entry
per panel ({dashboard_id, panel_id, name, query, variables, op, value, for_minutes, severity}); every sweep runs the
panel's query over the last `for_minutes` through the dashboard query engine and raises one alert per series whose
every bucket satisfies the condition (agent_name "dashboard:<dashboard>", entity = series name, severity from the
entry). The detail links to the dashboard and panel."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

DASHBOARD_RULES = [
    {"rule_id": "DASHBOARD-THRESHOLD", "name": "Dashboard panel threshold", "category": "dashboard", "severity": 3, "technique": None,
     "description": "A dashboard panel's threshold held for the configured minutes (Dashboards → panel editor → Alert from this panel). One entry per panel in params.panels.",
     "params": {"panels": [], "window_minutes": 60}},
]
OPS = {">": lambda a, b: a > b, ">=": lambda a, b: a >= b, "<": lambda a, b: a < b, "<=": lambda a, b: a <= b}


async def check_dashboards(db, rules: dict, raise_alert) -> int:
    rule = rules.get("DASHBOARD-THRESHOLD")
    if not (rule and rule["enabled"]):
        return 0
    panels = rule["params"].get("panels") or []
    if not panels:
        return 0
    from dashboards import query as QE
    raised = 0
    now = datetime.now(timezone.utc)
    for p in panels[:200]:
        q = dict(p.get("query") or {})
        if not q.get("source") or q.get("source") in ("sql", "alerts_list", "waf_mix", "cloud_inventory"):
            if q.get("source") != "sql":
                continue
        mins = int(p.get("for_minutes") or 10)
        body = {"range": {"from": (now - timedelta(minutes=mins)).isoformat(), "to": now.isoformat()}, "step": "1m" if mins <= 30 else "5m", "max_points": 200,
                "variables": p.get("variables") or {}, "queries": [{**q, "ref": "A"}]}
        try:
            res = await QE.execute(db, body, is_admin=True)
        except QE.QueryError:
            continue
        r = res["results"].get("A") or {}
        op = OPS.get(p.get("op") or ">")
        thr = float(p.get("value") or 0)
        entry_rule = {**rule, "severity": int(p.get("severity") or rule.get("severity") or 3), "params": {**rule["params"], "window_minutes": max(30, mins)}}
        for s in r.get("series") or []:
            vals = [v for _, v in s.get("points") or [] if v is not None]
            if not vals or not all(op(v, thr) for v in vals):
                continue
            name = p.get("name") or p.get("panel_id")
            detail = (f"{name}: {s.get('name') or 'value'} {p.get('op')} {thr:g} for {mins} min (latest {vals[-1]:g}{r.get('unit') or ''}) — "
                      f"dashboard '{p.get('dashboard')}' panel {p.get('panel_id')} (/app/dashboards?d={p.get('dashboard_id')}&panel={p.get('panel_id')})")
            if await raise_alert(db, "DASHBOARD-THRESHOLD", entry_rule, f"dashboard:{p.get('dashboard') or p.get('dashboard_id')}", f"{name}:{s.get('name') or 'value'}"[:200],
                                 detail, category="dashboard", phase="Impact"):
                raised += 1
    return raised
