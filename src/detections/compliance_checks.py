"""Patch and OS-compliance rules (v9.1), evaluated by detections.engine.sweep():

    PATCH-OVERDUE          an agent has pending security / critical updates older than `days`
                           (release date from Windows Update, or the day RADIS first saw the
                           pending item for Linux updates without a date)
    PATCH-REBOOT-PENDING   an agent has needed a reboot (patch installed, kernel updated) for more
                           than `days`
    OS-COMPLIANCE-DROP     an agent's OS benchmark score fell below `min_score`, or dropped by
                           `drop_points` or more against its previous judgement

Alerts carry agent_name = the endpoint, so they appear in the agent's own feed.
One alert per agent per window (window_minutes, default 24 h).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select, func, text

COMPLIANCE_RULES = [
    {"rule_id": "PATCH-OVERDUE", "name": "Security updates pending beyond the patch window", "category": "compliance",
     "severity": 4, "technique": "T1190",
     "description": "An endpoint has security updates pending beyond the patch SLA (Compliance → Patches → Policy: critical "
                    "7 days, important 30 days by default; an update against an actively exploited CVE counts as critical; "
                    "excepted updates are left out). From the patch inventory the agent sends every 6 h. The alert lists the "
                    "oldest items; Compliance → Patches shows the full list and can trigger a fresh scan.",
     "params": {"days": 30, "window_minutes": 1440}},
    {"rule_id": "PATCH-REBOOT-PENDING", "name": "Reboot pending for too long", "category": "compliance",
     "severity": 3, "technique": None,
     "description": "An endpoint has been waiting for a reboot (Windows update flags, newer kernel installed than running, "
                    "needs-restarting) for more than the configured days: installed fixes are not effective yet.",
     "params": {"days": 7, "window_minutes": 1440}},
    {"rule_id": "OS-COMPLIANCE-DROP", "name": "OS compliance score dropped", "category": "compliance",
     "severity": 3, "technique": None,
     "description": "An endpoint's OS benchmark score (Compliance → OS compliance) is below the minimum, or fell by the "
                    "configured points since the previous judgement — a hardening setting was switched off.",
     "params": {"min_score": 70, "drop_points": 15, "window_minutes": 1440}},
]


async def check_patches(db, rules: dict, raise_alert) -> int:
    from models.compliance_model import PatchInventory, PatchItems
    overdue, reboot = rules.get("PATCH-OVERDUE"), rules.get("PATCH-REBOOT-PENDING")
    raised = 0
    now = datetime.now(timezone.utc)
    if overdue and overdue["enabled"]:
        # v9.16: the SLA of the patch policy - critical updates (and, by default, updates against an actively exploited
        # CVE) within sla_critical_days, other security updates within sla_important_days; excepted ones are left out.
        # Until a policy is saved, the rule's own `days` stays the limit for important updates.
        from models.patch_policy_model import PatchPolicy
        from patching import policy as PP
        st = await PP.sla_status(db, now)
        pol = st["policy"]
        if await db.get(PatchPolicy, 1) is None and int(overdue["params"].get("days", 30)) != 30:
            legacy = int(overdue["params"]["days"])
            for a in st["agents"]:                         # re-judge the important ones against the rule's days
                keep = [o for o in a["overdue"] if o["sla"] == "critical" or (o["age"] or 0) > legacy]
                a["overdue"] = keep
            pol = {**pol, "sla_important_days": legacy}
        for a in st["agents"]:
            items = a["overdue"]
            if not items:
                continue
            agent = a["agent_name"]
            kev = sum(1 for o in items if o["kev"])
            crit = sum(1 for o in items if o["sla"] == "critical")
            names = ", ".join(f"{(o['item'] or '?')[:60]} ({'ACTIVELY EXPLOITED, ' if o['kev'] else ''}{o['severity']}, {o['age']} d, "
                              f"limit {o['days']} d)" for o in items[:5])
            detail = (f"{len(items)} security update(s) on {agent} are past the patch SLA "
                      f"({crit} under the {pol['sla_critical_days']}-day limit for critical"
                      + (f", {kev} of them fix an actively exploited CVE" if kev else "")
                      + f"; {len(items) - crit} under the {pol['sla_important_days']}-day limit for important): {names}"
                      + (" …" if len(items) > 5 else "")
                      + ". Install them (Compliance → Patches → Install updates) or record an exception with an end date.")
            if await raise_alert(db, "PATCH-OVERDUE", overdue, agent, "patches", detail, count=len(items),
                                 category="compliance", phase="Hardening"):
                raised += 1
    if reboot and reboot["enabled"]:
        days = int(reboot["params"].get("days", 7))
        cutoff = now - timedelta(days=days)
        rows = (await db.execute(select(PatchInventory).where(PatchInventory.reboot_pending.is_(True),
                                                              PatchInventory.reboot_since <= cutoff))).scalars().all()
        for r in rows:
            age = (now - r.reboot_since).days
            why = (r.detail or {}).get("reboot_detail") or "reboot flag set"
            detail = (f"{r.agent_name} has needed a reboot for {age} days ({why}); installed updates are not effective "
                      f"until it restarts. Last install {r.last_install_at.date().isoformat() if r.last_install_at else 'unknown'}.")
            if await raise_alert(db, "PATCH-REBOOT-PENDING", reboot, r.agent_name, "reboot", detail,
                                 category="compliance", phase="Hardening"):
                raised += 1
    return raised


async def check_os_compliance(db, rules: dict, raise_alert) -> int:
    rule = rules.get("OS-COMPLIANCE-DROP")
    if not (rule and rule["enabled"]):
        return 0
    min_score = float(rule["params"].get("min_score", 70))
    drop = float(rule["params"].get("drop_points", 15))
    rows = (await db.execute(text("""
        WITH ranked AS (
          SELECT agent_name, ts, score, failed,
                 row_number() OVER (PARTITION BY agent_name ORDER BY ts DESC) AS rn
          FROM os_compliance_results WHERE score IS NOT NULL)
        SELECT a.agent_name, a.ts, a.score, a.failed, b.score AS prev_score
        FROM ranked a LEFT JOIN ranked b ON b.agent_name = a.agent_name AND b.rn = 2
        WHERE a.rn = 1"""))).all()
    raised = 0
    for agent, ts, score, failed, prev in rows:
        low = score < min_score
        fell = prev is not None and (prev - score) >= drop
        if not (low or fell):
            continue
        what = []
        if low:
            what.append(f"score {score:.0f}% is below the minimum {min_score:.0f}%")
        if fell:
            what.append(f"score fell from {prev:.0f}% to {score:.0f}% (−{prev - score:.0f} points)")
        detail = (f"OS benchmark on {agent}: {'; '.join(what)} — {failed} failed check(s). "
                  f"Compliance → OS compliance lists each failed control with its evidence and remediation.")
        if await raise_alert(db, "OS-COMPLIANCE-DROP", rule, agent, "os-benchmark", detail, category="compliance", phase="Hardening"):
            raised += 1
    return raised


async def check_compliance(db, rules: dict, raise_alert) -> int:
    n = 0
    for fn, label in ((check_patches, "PATCH-*"), (check_os_compliance, "OS-COMPLIANCE-DROP")):
        try:
            n += await fn(db, rules, raise_alert)
        except Exception as e:                                                # noqa: BLE001 — never block the other rules
            print(f"[detections] {label} evaluation failed: {e}")
    return n
