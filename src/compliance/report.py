"""Compliance reports from the evidence engine's results (v8.8): JSON for the
console and a PDF (reportlab) for download and scheduled delivery.

Frameworks: rbi (RBI CSF 2016 + IT Governance 2023), dpdp, all.
Each control shows its status, the evidence it was judged on (which agents,
which data, observed when), attestations for manual controls, and the coverage
gaps; the report opens with the scope and every gap in one list.
"""
from __future__ import annotations

from datetime import datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape

from sqlalchemy import select, desc

from compliance.evidence import ENGINE, SOURCES, RBI_SOURCES, attestations_by_control, attestation_dict, SEVERITY_ORDER
from models.agent_model import Agents
from models.compliance_model import AgentPosture, ComplianceControls, ComplianceReportRuns, RegulatorySources

FRAMEWORKS = {
    "rbi": ("RBI cyber security & IT governance compliance report", list(RBI_SOURCES)),
    "dpdp": ("DPDP Act 2023 security safeguards report", ["DPDP-2023"]),
    "all": ("Compliance summary — all frameworks", [s["code"] for s in SOURCES]),
}
VERDICT_LABEL = {"pass": "Pass", "partial": "Partial", "fail": "Fail", "not_assessed": "No data",
                 "manual": "Manual — attach evidence"}
VERDICT_ORDER = {"fail": 0, "partial": 1, "not_assessed": 2, "manual": 3, "pass": 4}


def _iso(dt):
    return dt.isoformat() if dt else None


async def build_report(db, framework: str = "rbi") -> dict:
    if framework not in FRAMEWORKS:
        raise ValueError(f"unknown framework '{framework}' (use {', '.join(FRAMEWORKS)})")
    title, codes = FRAMEWORKS[framework]
    srcs = (await db.execute(select(RegulatorySources).where(RegulatorySources.code.in_(codes))
                             .order_by(RegulatorySources.code))).scalars().all()
    rows = (await db.execute(select(ComplianceControls).where(
        ComplianceControls.engine == ENGINE, ComplianceControls.source_code.in_(codes)))).scalars().all()
    rows = sorted(rows, key=lambda c: (codes.index(c.source_code) if c.source_code in codes else 9, c.control_id))
    atts = await attestations_by_control(db)
    run = (await db.execute(select(ComplianceReportRuns).where(
        ComplianceReportRuns.summary["engine"].astext == ENGINE).order_by(desc(ComplianceReportRuns.run_at)).limit(1))).scalars().first()
    agents = (await db.execute(select(Agents).where(Agents.deactivated_at.is_(None)))).scalars().all()
    posture = {p.agent_name: p for p in (await db.execute(select(AgentPosture))).scalars().all()}

    controls = []
    auto = {"pass": 0, "partial": 0, "fail": 0, "not_assessed": 0}
    manual = {"attested": 0, "missing": 0}
    gaps: list[dict] = []
    for c in rows:
        a_list = [attestation_dict(a) for a in atts.get(c.control_id, [])]
        d = {"control_id": c.control_id, "source_code": c.source_code, "title": c.title, "category": c.category,
             "severity": c.severity, "requirement": c.requirement, "origin_clause": c.origin_clause,
             "verdict": c.verdict,
             "verdict_label": ("Manual — attested" if c.verdict == "manual" and any(not a["expired"] for a in a_list)
                               else VERDICT_LABEL.get(c.verdict, c.verdict)),
             "verdict_reason": c.verdict_reason, "automation": c.automation,
             "evidence_sources": c.evidence_sources or [], "evidence": c.evidence or [],
             "agent_results": c.agent_results or [], "coverage_gaps": c.coverage_gaps or [],
             "assets_in_scope": c.assets_in_scope, "assets_compliant": c.assets_compliant,
             "last_assessed_at": _iso(c.last_assessed_at), "attestations": a_list}
        controls.append(d)
        if c.automation == "manual":
            mkey = "attested" if any(not a["expired"] for a in a_list) else "missing"   # hoisted: Cython can't
            manual[mkey] += 1                                                            # compile a generator in a subscript key

        else:
            auto[c.verdict] = auto.get(c.verdict, 0) + 1
        for g in c.coverage_gaps or []:
            gaps.append({"control_id": c.control_id, "gap": g})
    n_auto = sum(auto.values())
    with_posture = sum(1 for a in agents if a.agent_name in posture)
    return {
        "framework": framework, "title": title, "generated_at": datetime.now(timezone.utc).isoformat(),
        "evaluated_at": _iso(run.run_at) if run else None, "run_id": run.id if run else None,
        "sources": [{"code": s.code, "name": s.name, "version": s.version, "issuer": s.issuer} for s in srcs],
        "summary": {"controls": len(controls), "automated": n_auto, "manual": len(controls) - n_auto,
                    **{f"auto_{k}": v for k, v in auto.items()},
                    "manual_attested": manual["attested"], "manual_missing": manual["missing"],
                    "automated_pass_percent": round(100.0 * auto["pass"] / n_auto, 1) if n_auto else None},
        "scope": {"agents": len(agents), "agents_with_posture": with_posture,
                  "agents_without_posture": sorted(a.agent_name for a in agents if a.agent_name not in posture),
                  "posture_by_agent": {k: {"os_family": v.os_family, "collected_at": _iso(v.collected_at),
                                           "received_at": _iso(v.received_at), "agent_version": v.agent_version}
                                       for k, v in posture.items()}},
        "coverage_gaps": gaps, "controls": controls,
    }


# ═══════════════════════════════════ PDF ═══════════════════════════════════════
def build_pdf(report: dict, detail: bool = True) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table,
                                    TableStyle)

    NAVY, SLATE, MUTED, LINE = (colors.HexColor(x) for x in ("#0C447C", "#3d3d3a", "#73726c", "#D3D1C7"))
    TONE = {"pass": colors.HexColor("#3B6D11"), "partial": colors.HexColor("#854F0B"), "fail": colors.HexColor("#A32D2D"),
            "not_assessed": colors.HexColor("#5F5E5A"), "manual": colors.HexColor("#185FA5"),
            "no_data": colors.HexColor("#5F5E5A"), "info": colors.HexColor("#5F5E5A")}
    ss = getSampleStyleSheet()
    st = {
        "title": ParagraphStyle("t", parent=ss["Title"], fontSize=20, textColor=NAVY, leading=24),
        "sub": ParagraphStyle("s", parent=ss["Normal"], fontSize=9.5, textColor=MUTED, leading=13),
        "h2": ParagraphStyle("h2", parent=ss["Heading2"], fontSize=13, textColor=NAVY, spaceBefore=10, spaceAfter=4),
        "h3": ParagraphStyle("h3", parent=ss["Heading3"], fontSize=10, textColor=SLATE, spaceBefore=6, spaceAfter=2),
        "body": ParagraphStyle("b", parent=ss["Normal"], fontSize=8.8, textColor=SLATE, leading=12, spaceAfter=3),
        "cell": ParagraphStyle("c", parent=ss["Normal"], fontSize=7.4, textColor=SLATE, leading=9.4),
        "cellh": ParagraphStyle("ch", parent=ss["Normal"], fontSize=7.4, textColor=colors.white, leading=9.4),
    }

    def P(t, s="body"):
        return Paragraph(escape(str(t if t is not None else "—")), st[s])

    def badge(v, label=None):
        col = TONE.get(v, MUTED)
        text = label or VERDICT_LABEL.get(v, str(v))
        return Paragraph(f'<font color="{col.hexval()}"><b>{escape(text.upper())}</b></font>', st["cell"])

    def table(head, rows, widths):
        data = [[Paragraph(f"<b>{escape(h)}</b>", st["cellh"]) for h in head]] + rows
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("GRID", (0, 0), (-1, -1), 0.3, LINE),
                               ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F5F7FA")]),
                               ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3)]))
        return t

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(MUTED)
        canvas.drawString(18 * mm, 10 * mm, f"RADIS — {report['title']} — generated {report['generated_at'][:16].replace('T', ' ')} UTC")
        canvas.drawRightString(192 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    s = report["summary"]
    sc = report["scope"]
    story = [Paragraph(escape(report["title"]), st["title"]),
             P(f"Generated {report['generated_at'][:19].replace('T', ' ')} UTC · controls evaluated "
               f"{(report.get('evaluated_at') or 'never')[:19].replace('T', ' ')} UTC from live evidence", "sub"),
             Spacer(1, 4)]
    for src in report["sources"]:
        story.append(P(f"{src['code']}: {src['name']} ({src.get('version') or ''})", "sub"))
    story += [Spacer(1, 6), Paragraph("Summary", st["h2"]),
              table(["Automated controls", "Pass", "Partial", "Fail", "No data", "Manual (attested / missing)"],
                    [[P(s["automated"], "cell"), P(s["auto_pass"], "cell"), P(s["auto_partial"], "cell"),
                      P(s["auto_fail"], "cell"), P(s["auto_not_assessed"], "cell"),
                      P(f"{s['manual_attested']} / {s['manual_missing']}", "cell")]],
                    [32 * mm, 20 * mm, 20 * mm, 20 * mm, 22 * mm, 56 * mm]),
              Spacer(1, 4),
              P(f"Automated controls passing: {s['automated_pass_percent'] if s['automated_pass_percent'] is not None else '—'}%. "
                "Manual controls are never counted as passing — an attestation records who reviewed the evidence and when."),
              Paragraph("Scope and coverage", st["h2"]),
              P(f"{sc['agents']} enrolled agent(s); {sc['agents_with_posture']} sent an endpoint posture report."
                + (f" Without posture: {', '.join(sc['agents_without_posture'][:30])}." if sc["agents_without_posture"] else ""))]
    if report["coverage_gaps"]:
        story.append(table(["Control", "Coverage gap"],
                           [[P(g["control_id"], "cell"), P(g["gap"], "cell")] for g in report["coverage_gaps"]],
                           [42 * mm, 128 * mm]))
    else:
        story.append(P("No coverage gaps."))

    story += [Paragraph("Control status", st["h2"]),
              table(["Control", "Title", "Status", "Basis", "Scope"],
                    [[P(c["control_id"], "cell"), P(c["title"], "cell"), badge(c["verdict"], c["verdict_label"]),
                      P("automatic" if c["automation"] == "automated" else "manual", "cell"),
                      P(f"{c['assets_compliant']}/{c['assets_in_scope']}" if c["assets_in_scope"] else "—", "cell")]
                     for c in sorted(report["controls"], key=lambda c: (VERDICT_ORDER.get(c["verdict"], 5),
                                                                        SEVERITY_ORDER.get(c["severity"], 4)))],
                    [42 * mm, 72 * mm, 26 * mm, 16 * mm, 14 * mm])]

    if detail:
        story.append(PageBreak())
        story.append(Paragraph("Control detail and evidence", st["h2"]))
        for c in report["controls"]:
            block = [Paragraph(f"{escape(c['control_id'])} — {escape(c['title'])}", st["h3"]), badge(c["verdict"], c["verdict_label"]),
                     P(f"Clause: {c['origin_clause']}"), P(f"Requirement: {c['requirement']}"),
                     P(f"Finding: {c['verdict_reason']}")]
            if c["evidence_sources"]:
                block.append(P("Evidence sources: " + "; ".join(c["evidence_sources"])))
            if c["evidence"]:
                block.append(table(["Evidence", "Value", "Status", "Observed"],
                                   [[P(e.get("label"), "cell"), P(e.get("value"), "cell"), badge(e.get("status") or "info")
                                     if e.get("status") in ("pass", "fail") else P(e.get("status") or "info", "cell"),
                                     P((e.get("observed_at") or "—")[:16].replace("T", " "), "cell")] for e in c["evidence"][:20]],
                                   [45 * mm, 85 * mm, 16 * mm, 24 * mm]))
            if c["agent_results"]:
                block.append(Spacer(1, 2))
                block.append(table(["Agent / item", "Result", "Detail", "Observed"],
                                   [[P(r.get("agent"), "cell"), badge(r.get("status")) if r.get("status") in ("pass", "fail")
                                     else P("no data" if r.get("status") == "no_data" else r.get("status"), "cell"),
                                     P(r.get("detail"), "cell"), P((r.get("observed_at") or "—")[:16].replace("T", " "), "cell")]
                                    for r in c["agent_results"][:60]],
                                   [38 * mm, 16 * mm, 92 * mm, 24 * mm]))
                if len(c["agent_results"]) > 60:
                    block.append(P(f"… and {len(c['agent_results']) - 60} more (see the console)."))
            for a in c["attestations"]:
                block.append(P(f"Attestation by {a['attested_by']} on {(a['attested_at'] or '')[:10]}"
                               + (f", evidence dated {a['evidence_date'][:10]}" if a.get("evidence_date") else "")
                               + (f", valid until {a['valid_until'][:10]}" if a.get("valid_until") else "")
                               + (" (EXPIRED)" if a.get("expired") else "")
                               + f": {a['statement']}" + (f" [file {a['file_name']}, sha256 {a['file_sha256'][:16]}…]" if a.get("file_name") else "")))
            for g in c["coverage_gaps"]:
                block.append(P(f"Gap: {g}"))
            block.append(Spacer(1, 6))
            story.append(KeepTogether(block[:5]))
            story.extend(block[5:])

    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                            bottomMargin=16 * mm, title=report["title"], author="RADIS")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
