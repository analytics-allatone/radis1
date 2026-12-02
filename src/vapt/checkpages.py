"""Builds the per-check records ('one page per test') from a finished scan context."""
from __future__ import annotations

from urllib.parse import urlsplit

from .engine import CHECK_INFO, STEPS
from .findings import SEV_RANK, worst

SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}


def status_of(check_id: str, run_status: str, findings: list, options: dict) -> tuple[str, str, str | None]:
    """→ (status, reason, worst severity). Statuses: pass | finding | info | not_applicable | not_run | error."""
    sevs = [f.severity for f in findings]
    w = worst(*sevs) if sevs else None
    if check_id == "ports" and not options.get("port_scan"):
        return "not_applicable", "Port check not selected for this scan.", None
    if run_status.startswith("not run"):
        why = run_status[len("not run"):].strip(" ()")
        return "not_run", f"Not run: {why}." if why else "Not run.", w
    if run_status.startswith("error"):
        return "error", "The check failed: " + run_status[len("error: "):] + ". No conclusion can be drawn.", w
    partial = run_status.startswith("incomplete")
    if findings:
        actionable = [s for s in sevs if s != "info"]
        if actionable:
            return "finding", (f"{len(actionable)} finding(s), worst {SEV_LABEL[w]}."
                               + (" The check stopped early, so there may be more." if partial else "")), w
        return "info", "Informational observation only; no action required.", w
    if partial:
        return "not_run", f"Stopped early ({run_status[len('incomplete ('):-1]}); the part that ran found nothing.", None
    return "pass", "Completed; nothing to report against this check.", None


def targets_of(check_id: str, probes: list, summary: dict) -> list[str]:
    seen: list[str] = []
    for p in probes:
        u = p.get("url") or ""
        if u and u not in seen:
            seen.append(u)
    return seen[:40]


def build_check_records(ctx, options: dict) -> list[dict]:
    status = ctx.summary.get("checks", {})
    by_check: dict[str, list] = {}
    for f in ctx.findings:
        by_check.setdefault(f.check.split(".")[0], []).append(f)
    out = []
    for pos, (sid, label, _, _) in enumerate(STEPS):
        run_status = status.get(sid, "not run")
        fs = by_check.get(sid, [])
        st, reason, w = status_of(sid, run_status, fs, options)
        probes = list(ctx.probes.get(sid, []))
        if sid == "screenshots" and st == "pass":
            ss = ctx.summary.get("screenshots") or {}
            if not ss.get("requested"):
                st, reason = "not_applicable", "No page needed a picture for evidence in this scan."
            elif not ss.get("taken"):
                st, reason = "not_run", f"Screenshots unavailable: {ss.get('note')}. Text snapshots are used instead."
            else:
                reason = f"{ss['taken']} of {ss['requested']} picture(s) captured with {ss.get('note')}."
        out.append({"check_id": sid, "position": pos, "label": label, "description": CHECK_INFO.get(sid, ""),
                    "status": st, "reason": reason, "worst_severity": w, "finding_count": len(fs),
                    "targets": targets_of(sid, probes, ctx.summary), "probes": probes,
                    "requests": sum(1 for p in probes if p.get("note") != "truncated"),
                    "findings": sorted((f.to_dict() for f in fs), key=lambda d: SEV_RANK[d["severity"]])})
    return out
