"""Vulnerability rules (v9.3), evaluated by detections.engine.sweep():

    VULN-KEV-PRESENT     an endpoint has an open finding whose CVE is in the CISA Known Exploited
                         Vulnerabilities catalog (found when matched, or when CISA adds the CVE later)
    VULN-CRITICAL-NEW    an endpoint has a new open critical finding (CVSS ≥ 9, or rated critical by the vendor)

Each finding alerts ONCE per rule (vuln_findings.kev_alerted_at / new_alerted_at): one alert per agent
per sweep lists every finding not alerted yet, so the first inventory of a host raises one alert, not
hundreds. Accepted risks and fixed findings never alert. Alerts carry agent_name = the endpoint.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select, update

VULN_RULES = [
    {"rule_id": "VULN-KEV-PRESENT", "name": "Known exploited vulnerability present", "category": "vulnerability",
     "severity": 5, "technique": "T1190",
     "description": "An endpoint runs software with a vulnerability listed in CISA's Known Exploited Vulnerabilities catalog "
                    "(attackers use it in the wild). Vulnerabilities → CVEs lists the fixed version / KB and the CISA due date.",
     "params": {"window_minutes": 1440}},
    {"rule_id": "VULN-CRITICAL-NEW", "name": "New critical vulnerability", "category": "vulnerability",
     "severity": 4, "technique": "T1190",
     "description": "A critical vulnerability (CVSS 9.0 or more, or rated critical by the vendor) was found on an endpoint for "
                    "the first time — after a software change, or because the CVE was just published.",
     "params": {"window_minutes": 1440}},
]


async def check_vuln(db, rules: dict, raise_alert) -> int:
    from models.vuln_model import VulnFindings
    raised = 0
    now = datetime.now(timezone.utc)
    for rid, flag, cond, entity, what in (
            ("VULN-KEV-PRESENT", VulnFindings.kev_alerted_at, VulnFindings.kev.is_(True), "kev", "known exploited (CISA KEV)"),
            ("VULN-CRITICAL-NEW", VulnFindings.new_alerted_at, VulnFindings.severity == "critical", "critical", "new critical")):
        rule = rules.get(rid)
        if not (rule and rule["enabled"]):
            continue
        rows = (await db.execute(select(VulnFindings).where(VulnFindings.state == "open", cond, flag.is_(None))
                                 .order_by(VulnFindings.agent_name, VulnFindings.cvss.desc().nullslast()))).scalars().all()
        by: dict[str, list] = {}
        for r in rows:
            by.setdefault(r.agent_name, []).append(r)
        for agent, items in by.items():
            names = ", ".join(f"{r.cve} in {r.product} {r.installed_version or ''}".strip()
                              + (f" (fixed in {r.fix_ref or r.fixed_version})" if (r.fix_ref or r.fixed_version) else "")
                              for r in items[:6])
            detail = (f"{len(items)} {what} vulnerabilit{'y' if len(items) == 1 else 'ies'} on {agent}: {names}"
                      + (" …" if len(items) > 6 else "") + ". Vulnerabilities → Hosts → " + agent + " lists them with the fix.")
            if rid == "VULN-KEV-PRESENT":
                due = sorted(r.kev_due.isoformat() for r in items if r.kev_due)
                if due:
                    detail += f" CISA due date: {due[0]}."
            await raise_alert(db, rid, rule, agent, f"vuln-{entity}:{items[0].cve}", detail, count=len(items),
                              category="vulnerability", phase="Initial Access")
            raised += 1
            await db.execute(update(VulnFindings).where(VulnFindings.id.in_([r.id for r in items])).values(**{flag.key: now}))
    return raised
