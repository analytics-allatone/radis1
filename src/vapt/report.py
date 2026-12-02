"""The report document (one dict) shared by the console's HTML view and the PDF."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from models.vapt_model import ReportBranding, VaptChecks, VaptFindings, VaptScans, VaptScreenshots, VaptTargets

from .config import cfg
from .engine import STEPS
from .findings import OWASP, RUBRIC, SEV_RANK, SEVERITIES

DISCLAIMER = ("This is an automated baseline assessment. It checks transport security, configuration and "
              "information exposure with non-destructive requests (GET, HEAD and OPTIONS only, no state-changing "
              "payloads, no brute force, no denial-of-service). It is not a manual penetration test: business-logic "
              "flaws, authentication and authorisation weaknesses behind a login, injection beyond the inert "
              "reflection marker, and chained attacks are not covered. A clean result does not mean the "
              "application is free of vulnerabilities.")

METHOD = [
    "Authorisation was confirmed before the scan (see Scope and authorisation) and the scan was recorded in the "
    "RADIS audit log.",
    "Only the authorised hostname was contacted. Redirects were followed only while they stayed on that hostname.",
    "Requests were limited to {rps} per second, {req} per scan and {secs} seconds in total.",
    "Exposed files were reported only when the response content matched the expected signature (for example "
    "'ref: refs/heads/' for .git/HEAD), never on HTTP status alone.",
    "Open-redirect and reflection tests used harmless markers (a .invalid host that can never resolve and an "
    "inert made-up HTML element). Nothing was executed and exploitation was not attempted.",
    "A web application firewall in front of the site may block some test requests; anything it blocked is not "
    "visible to this assessment. Scan the origin directly (with a written authorisation) for the application's own "
    "posture.",
    "Software is called end-of-life only when its release branch appears in RADIS's sourced end-of-life "
    "table with a support end date before the scan date; no CVE is inferred from a version number.",
]


def _iso(d) -> Optional[str]:
    return d.isoformat() if d else None


def finding_dict(f: VaptFindings) -> dict:
    return {"id": f.id, "key": f.fkey, "check": f.check_id, "title": f.title, "severity": f.severity,
            "owasp": f.owasp, "owasp_name": OWASP.get(f.owasp, f.owasp), "confidence": f.confidence,
            "location": f.location, "evidence": f.evidence or {}, "impact": f.impact, "remediation": f.remediation,
            "snippets": f.snippets or {}, "references": f.references or [], "change": f.change}


def sort_findings(rows: list[dict]) -> list[dict]:
    return sorted(rows, key=lambda d: (SEV_RANK.get(d["severity"], 9), d["owasp"], d["title"]))


def exec_summary(host: str, counts: dict, rating: str, score: int, partial: bool, top: list[dict]) -> str:
    total = sum(counts.get(s, 0) for s in SEVERITIES)
    actionable = sum(counts.get(s, 0) for s in SEVERITIES if s != "info")
    if actionable == 0:
        s = (f"The automated assessment of {host} found no issues rated Low or higher "
             f"({counts.get('info', 0)} informational observation(s)). Overall risk: {rating} ({score}/100).")
    else:
        parts = [f"{counts[s]} {s}" for s in SEVERITIES if counts.get(s) and s != "info"]
        s = (f"The automated assessment of {host} produced {total} finding(s): {', '.join(parts)}"
             f"{' and ' + str(counts.get('info')) + ' informational' if counts.get('info') else ''}. "
             f"Overall risk: {rating} ({score}/100).")
        urgent = [t["title"] for t in top if t["severity"] in ("critical", "high")]
        if urgent:
            s += " Address first: " + "; ".join(urgent[:4]) + "."
    if partial:
        s += " The scan stopped early (cap reached or cancelled), so coverage is incomplete."
    return s


async def branding(db: AsyncSession) -> dict:
    b = await db.get(ReportBranding, 1)
    if not b:
        return {"company_name": "allatone", "has_logo": False, "logo_png": None, "updated_at": None,
                "updated_by": None, "logo_width": None, "logo_height": None}
    return {"company_name": b.company_name or "allatone", "has_logo": bool(b.logo_png), "logo_png": b.logo_png,
            "updated_at": _iso(b.updated_at), "updated_by": b.updated_by, "logo_width": b.logo_width,
            "logo_height": b.logo_height}


STATUS_LABEL = {"pass": "Pass", "finding": "Finding", "info": "Info", "not_applicable": "Not applicable",
                "not_run": "Not run", "error": "Error"}


def check_dict(c: VaptChecks, findings: list[dict], shots: list) -> dict:
    return {"id": c.id, "check_id": c.check_id, "position": c.position, "label": c.label,
            "description": c.description, "status": c.status, "status_label": STATUS_LABEL.get(c.status, c.status),
            "reason": c.reason, "worst_severity": c.worst_severity, "finding_count": c.finding_count,
            "targets": c.targets or [], "probes": c.probes or [], "requests": c.requests,
            "findings": [{"id": f["id"], "title": f["title"], "severity": f["severity"]} for f in findings],
            "screenshots": [{"id": sh.id, "caption": sh.caption, "url": sh.url, "width": sh.width,
                             "height": sh.height, "note": sh.note} for sh in shots]}


async def check_pages(db: AsyncSession, scan_id: int, findings: list[dict]) -> list[dict]:
    rows = (await db.execute(select(VaptChecks).where(VaptChecks.scan_id == scan_id)
                             .order_by(VaptChecks.position))).scalars().all()
    shots = (await db.execute(select(VaptScreenshots).where(VaptScreenshots.scan_id == scan_id)
                              .order_by(VaptScreenshots.id))).scalars().all()
    out = []
    for c in rows:
        fs = [f for f in findings if f["check"].split(".")[0] == c.check_id]
        out.append(check_dict(c, fs, [sh for sh in shots if sh.check_id == c.check_id]))
    return out


async def build(db: AsyncSession, scan: VaptScans, generated_by: Optional[str] = None) -> dict:
    target = await db.get(VaptTargets, scan.target_id)
    rows = (await db.execute(select(VaptFindings).where(VaptFindings.scan_id == scan.id))).scalars().all()
    findings = sort_findings([finding_dict(f) for f in rows])
    checks = await check_pages(db, scan.id, findings)
    counts = {s: int((scan.counts or {}).get(s, 0)) for s in SEVERITIES}
    owasp: dict[str, int] = {}
    for f in findings:
        if f["severity"] != "info":
            owasp[f["owasp"]] = owasp.get(f["owasp"], 0) + 1
    top = [f for f in findings if f["severity"] != "info"][:5]
    summ = scan.summary or {}
    run_status = summ.get("checks", {})
    brand = await branding(db)
    duration = None
    if scan.started_at and scan.finished_at:
        duration = int((scan.finished_at - scan.started_at).total_seconds())
    fixed: list[dict] = []
    if scan.previous_scan_id:
        cur = {f["key"] for f in findings}
        prev_rows = (await db.execute(select(VaptFindings).where(VaptFindings.scan_id == scan.previous_scan_id))
                     ).scalars().all()
        fixed = [{"title": p.title, "severity": p.severity, "location": p.location}
                 for p in prev_rows if p.fkey not in cur]
    opts = scan.options or {}
    return {
        "company": {"name": brand["company_name"], "has_logo": brand["has_logo"]},
        "title": "Web Application Vulnerability Assessment",
        "subtitle": "Automated baseline assessment (VAPT)",
        "target": {"id": target.id if target else scan.target_id, "url": scan.base_url, "hostname": scan.hostname,
                   "label": target.label if target else None},
        "scan": {"id": scan.id, "status": scan.status, "partial": scan.partial, "created_at": _iso(scan.created_at),
                 "started_at": _iso(scan.started_at), "finished_at": _iso(scan.finished_at),
                 "duration_s": duration, "requested_by": scan.requested_by, "options": opts,
                 "resolved_ips": scan.resolved_ips or [], "requests": summ.get("requests"),
                 "stopped": summ.get("stopped"), "error": scan.error, "previous_scan_id": scan.previous_scan_id},
        "authorisation": scan.authorisation or {},
        "risk": {"score": scan.risk_score or 0, "rating": scan.risk_rating or "Minimal"},
        "counts": counts,
        "executive_summary": exec_summary(scan.hostname, counts, scan.risk_rating or "Minimal", scan.risk_score or 0,
                                          bool(scan.partial), top),
        "top_findings": [{"title": t["title"], "severity": t["severity"], "owasp": t["owasp"]} for t in top],
        "owasp": [{"id": k, "name": OWASP[k], "count": v} for k, v in sorted(owasp.items())],
        "findings": findings,
        "checks": checks,
        "fixed_since_previous": fixed,
        "methodology": {
            "disclaimer": DISCLAIMER,
            "steps": [m.format(rps=cfg.max_rps, req=cfg.max_requests,
                               secs=min(int(opts.get("max_duration_s") or cfg.max_scan_seconds),
                                        cfg.max_scan_seconds)) for m in METHOD],
            "checks": [{"id": sid, "label": label, "status": run_status.get(sid, "not run")} for sid, label, _, _ in STEPS
                       if sid != "ports" or opts.get("port_scan")]
            + ([] if opts.get("port_scan") else [{"id": "ports", "label": "Common TCP ports",
                                                 "status": "not selected for this scan"}]),
            "rubric": [{"severity": s, "meaning": m} for s, m in RUBRIC],
            "risk_formula": "Score = 40 × critical + 20 × high + 7 × medium + 2 × low (max 100). The rating is "
                            "the worst severity present (Minimal when there is nothing above Info).",
        },
        "technical": {k: summ.get(k) for k in ("start", "tls", "transport", "headers", "cookies", "cors", "methods",
                                                "banners", "paths", "directory_listing", "mixed_content", "robots",
                                                "open_redirect_tested", "reflection", "waf", "ports", "crawled",
                                                "title", "vs_previous")},
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_by": generated_by,
        "product": "RADIS v8.8",
    }
