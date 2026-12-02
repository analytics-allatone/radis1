"""OS-level compliance report (v9.1): fleet score per OS, per-agent scores,
the control table with evidence, the score trend, and a branded PDF (cover →
summary → per-agent pages → failed controls with remediation) in the SOC 2
report's style. Used by the OS compliance page, the download and the
scheduled "os_compliance" report.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from io import BytesIO
from typing import Optional
from xml.sax.saxutils import escape

from sqlalchemy import select, text

from models.agent_model import Agents
from models.compliance_model import OsComplianceResults

RESULT_LABEL = {"pass": "Pass", "fail": "Fail", "unknown": "Unknown", "not_applicable": "N/A"}
RESULT_ORDER = {"fail": 0, "unknown": 1, "pass": 2, "not_applicable": 3}


def _iso(dt):
    return dt.isoformat() if dt else None


async def latest_per_agent(db) -> dict[str, OsComplianceResults]:
    """Newest judgement per agent (DISTINCT ON; id is not unique on a hypertable)."""
    rows = (await db.execute(text("""
        SELECT DISTINCT ON (agent_name) id, ts, agent_name FROM os_compliance_results
        ORDER BY agent_name, ts DESC"""))).all()
    if not rows:
        return {}
    out = {}
    for rid, ts, name in rows:
        r = (await db.execute(select(OsComplianceResults).where(OsComplianceResults.agent_name == name,
                                                                 OsComplianceResults.ts == ts).limit(1))).scalars().first()
        if r:
            out[name] = r
    return out


async def trend(db, agent: Optional[str] = None, days: int = 30) -> list[dict]:
    """Daily score per agent (last judgement of each day) over `days`."""
    since = datetime.now(timezone.utc) - timedelta(days=days)
    params = {"s": since}
    where = "WHERE ts >= :s"
    if agent:
        where += " AND agent_name = :a"
        params["a"] = agent
    rows = (await db.execute(text(f"""
        SELECT DISTINCT ON (agent_name, date_trunc('day', ts)) agent_name, date_trunc('day', ts) AS day, score, passed, failed, unknown
        FROM os_compliance_results {where}
        ORDER BY agent_name, date_trunc('day', ts), ts DESC"""), params)).all()
    return [{"agent_name": a, "day": d.date().isoformat() if hasattr(d, "date") else str(d)[:10], "score": s,
             "passed": p, "failed": f, "unknown": u} for a, d, s, p, f, u in rows]


async def build_report(db, agent: Optional[str] = None, days: int = 30) -> dict:
    now = datetime.now(timezone.utc)
    agents = [a for a in (await db.execute(select(Agents).order_by(Agents.agent_name))).scalars().all()
              if a.deactivated_at is None and (a.status or "") not in ("removed", "uninstalled")]
    if agent:
        agents = [a for a in agents if a.agent_name == agent]
    latest = await latest_per_agent(db)
    per_agent = []
    by_os: dict[str, dict] = {}
    failed_controls: dict[str, dict] = {}
    for a in agents:
        r = latest.get(a.agent_name)
        if r is None:
            per_agent.append({"agent_name": a.agent_name, "host_name": a.host_name, "os": a.os, "status": a.status,
                              "judged": False, "score": None, "note": "no posture report with benchmark facts yet (agent v9.1 posture collector, online)"})
            continue
        results = sorted(r.results or [], key=lambda x: (RESULT_ORDER.get(x.get("result"), 9), x.get("id") or ""))
        per_agent.append({"agent_name": a.agent_name, "host_name": a.host_name, "os": a.os, "status": a.status, "judged": True,
                          "os_family": r.os_family, "benchmark": r.benchmark, "score": r.score, "passed": r.passed,
                          "failed": r.failed, "unknown": r.unknown, "not_applicable": r.not_applicable,
                          "judged_at": _iso(r.ts), "collected_at": _iso(r.collected_at), "results": results})
        fam = r.os_family or "unknown"
        t = by_os.setdefault(fam, {"os_family": fam, "agents": 0, "scores": [], "passed": 0, "failed": 0, "unknown": 0})
        t["agents"] += 1
        if r.score is not None:
            t["scores"].append(r.score)
        t["passed"] += r.passed
        t["failed"] += r.failed
        t["unknown"] += r.unknown
        for x in results:
            if x.get("result") == "fail":
                fc = failed_controls.setdefault(x["id"], {"id": x["id"], "title": x.get("title"), "reference": x.get("reference"),
                                                          "category": x.get("category"), "remediation": x.get("remediation"), "agents": []})
                fc["agents"].append({"agent_name": a.agent_name, "evidence": x.get("evidence")})
    fleet_by_os = []
    for t in by_os.values():
        sc = t.pop("scores")
        t["score"] = round(sum(sc) / len(sc), 1) if sc else None
        t["min_score"] = min(sc) if sc else None
        fleet_by_os.append(t)
    judged = [x for x in per_agent if x["judged"] and x["score"] is not None]
    series = await trend(db, agent, days)
    return {
        "title": "OS-level compliance report" + (f" — {agent}" if agent else ""),
        "generated_at": now.isoformat(), "days": days,
        "summary": {"agents": len(agents), "judged": len(judged), "not_judged": len(per_agent) - len(judged),
                    "fleet_score": round(sum(x["score"] for x in judged) / len(judged), 1) if judged else None,
                    "lowest": min(judged, key=lambda x: x["score"])["agent_name"] if judged else None,
                    "lowest_score": min(x["score"] for x in judged) if judged else None,
                    "failed_controls": len(failed_controls),
                    "failed_checks": sum(x["failed"] for x in judged), "unknown_checks": sum(x["unknown"] for x in judged)},
        "by_os": sorted(fleet_by_os, key=lambda t: t["os_family"]),
        "agents": per_agent,
        "failed_controls": sorted(failed_controls.values(), key=lambda c: (-len(c["agents"]), c["id"])),
        "trend": series,
    }


# ═══════════════════════════════════ PDF ═══════════════════════════════════════
def build_pdf(report: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (HRFlowable, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle)

    NAVY, SLATE, MUTED, LINE, ALT = (colors.HexColor(x) for x in ("#0C447C", "#3d3d3a", "#73726c", "#D3D1C7", "#F5F7FA"))
    TONE = {"pass": colors.HexColor("#3B6D11"), "fail": colors.HexColor("#A32D2D"), "unknown": colors.HexColor("#5F5E5A"),
            "not_applicable": colors.HexColor("#185FA5")}
    ss = getSampleStyleSheet()
    st = {
        "cover": ParagraphStyle("ct", parent=ss["Title"], fontSize=26, textColor=NAVY, leading=30),
        "coversub": ParagraphStyle("cs", parent=ss["Normal"], fontSize=11, textColor=MUTED, alignment=1, spaceAfter=2),
        "h2": ParagraphStyle("h2", parent=ss["Heading2"], fontSize=13, textColor=NAVY, spaceBefore=12, spaceAfter=4),
        "h3": ParagraphStyle("h3", parent=ss["Heading3"], fontSize=10, textColor=SLATE, spaceBefore=6, spaceAfter=2),
        "body": ParagraphStyle("b", parent=ss["Normal"], fontSize=9, textColor=SLATE, leading=13, spaceAfter=4),
        "cell": ParagraphStyle("c", parent=ss["Normal"], fontSize=7.4, textColor=SLATE, leading=9.4),
        "cellh": ParagraphStyle("ch", parent=ss["Normal"], fontSize=7.4, textColor=colors.white, leading=9.4),
        "kpi": ParagraphStyle("k", parent=ss["Normal"], fontSize=15, textColor=NAVY, alignment=1, leading=17),
        "kpil": ParagraphStyle("kl", parent=ss["Normal"], fontSize=6.5, textColor=MUTED, alignment=1, leading=8),
    }

    def P(t, s="body"):
        return Paragraph(escape(str(t if t is not None else "—")), st[s])

    def badge(v):
        return Paragraph(f'<font color="{TONE.get(v, MUTED).hexval()}"><b>{escape(RESULT_LABEL.get(v, str(v)).upper())}</b></font>', st["cell"])

    def table(head, rows, widths):
        data = [[Paragraph(f"<b>{escape(h)}</b>", st["cellh"]) for h in head]] + rows
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("GRID", (0, 0), (-1, -1), 0.3, LINE), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ALT]),
                               ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3)]))
        return t

    def kpis(pairs):
        cells = []
        for label, val in pairs:
            inner = Table([[Paragraph(escape(str(val if val is not None else "—")), st["kpi"])], [Paragraph(escape(label), st["kpil"])]], colWidths=[34 * mm])
            inner.setStyle(TableStyle([("TOPPADDING", (0, 0), (-1, -1), 1), ("BOTTOMPADDING", (0, 0), (-1, -1), 1)]))
            cells.append(inner)
        t = Table([cells], colWidths=[34 * mm] * len(cells))
        t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.4, LINE), ("INNERGRID", (0, 0), (-1, -1), 0.3, LINE), ("BACKGROUND", (0, 0), (-1, -1), ALT)]))
        return t

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(MUTED)
        canvas.drawString(18 * mm, 10 * mm, f"RADIS — {report['title']} — generated {report['generated_at'][:16].replace('T', ' ')} UTC")
        canvas.drawRightString(192 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    def fmt_score(v):
        return "—" if v is None else f"{v:.0f}%"

    s = report["summary"]
    story = [Spacer(1, 45 * mm), Paragraph(escape(report["title"]), st["cover"]), Spacer(1, 4),
             Paragraph("Endpoint operating-system benchmark — CIS Level 1 aligned checks judged from agent posture", st["coversub"]),
             Spacer(1, 8 * mm),
             Paragraph(f"Agents in scope: <b>{s['agents']}</b> · judged: <b>{s['judged']}</b> · fleet score: <b>{fmt_score(s['fleet_score'])}</b>", st["coversub"]),
             Paragraph(f"Generated {report['generated_at'][:16].replace('T', ' ')} UTC", st["coversub"]),
             PageBreak(),
             Paragraph("Summary", st["h2"]), HRFlowable(width="100%", color=LINE, thickness=0.5, spaceAfter=6),
             kpis([("Fleet score", fmt_score(s["fleet_score"])), ("Agents judged", f"{s['judged']} / {s['agents']}"),
                   ("Failed checks", s["failed_checks"]), ("Unknown checks", s["unknown_checks"]), ("Failing controls", s["failed_controls"])]),
             Spacer(1, 6),
             P("The score of an agent is pass ÷ (pass + fail) over the checks the agent could evidence. Unknown checks "
               "(facts the agent could not read) and not-applicable checks never count. Every verdict below names the fact it rests on.")]
    if report["by_os"]:
        story.append(table(["OS", "Agents", "Average score", "Lowest score", "Pass", "Fail", "Unknown"],
                           [[P(t["os_family"], "cell"), P(t["agents"], "cell"), P(fmt_score(t["score"]), "cell"), P(fmt_score(t["min_score"]), "cell"),
                             P(t["passed"], "cell"), P(t["failed"], "cell"), P(t["unknown"], "cell")] for t in report["by_os"]],
                           [30 * mm, 18 * mm, 28 * mm, 28 * mm, 20 * mm, 20 * mm, 26 * mm]))
    story += [Paragraph("Agents", st["h3"]),
              table(["Agent", "Host / OS", "Score", "Pass", "Fail", "Unknown", "N/A", "Judged"],
                    [[P(a["agent_name"], "cell"), P(f"{a.get('host_name') or ''} · {a.get('os') or ''}", "cell"),
                      P(fmt_score(a.get("score")) if a["judged"] else "not judged", "cell"),
                      P(a.get("passed", "—"), "cell"), P(a.get("failed", "—"), "cell"), P(a.get("unknown", "—"), "cell"),
                      P(a.get("not_applicable", "—"), "cell"), P((a.get("judged_at") or a.get("note") or "—")[:16].replace("T", " "), "cell")]
                     for a in report["agents"]],
                    [34 * mm, 48 * mm, 16 * mm, 12 * mm, 12 * mm, 16 * mm, 12 * mm, 20 * mm])]
    not_judged = [a for a in report["agents"] if not a["judged"]]
    if not_judged:
        story.append(P(f"Not judged: {', '.join(a['agent_name'] for a in not_judged[:30])} — {not_judged[0]['note']}."))

    story += [PageBreak(), Paragraph("Failed controls and remediation", st["h2"]), HRFlowable(width="100%", color=LINE, thickness=0.5, spaceAfter=6)]
    if report["failed_controls"]:
        for c in report["failed_controls"]:
            block = [Paragraph(f"{escape(c['id'])} — {escape(c['title'] or '')}", st["h3"]),
                     P(f"Reference: {c.get('reference')} · {len(c['agents'])} agent(s) fail"),
                     P(f"Remediation: {c.get('remediation')}"),
                     table(["Agent", "Evidence"], [[P(x["agent_name"], "cell"), P(x["evidence"], "cell")] for x in c["agents"][:40]], [40 * mm, 130 * mm])]
            story.append(KeepTogether(block[:3]))
            story.append(block[3])
            story.append(Spacer(1, 6))
    else:
        story.append(P("No failed control on any judged agent."))

    for a in report["agents"]:
        if not a["judged"]:
            continue
        story += [PageBreak(), Paragraph(f"{escape(a['agent_name'])} — {escape(a.get('host_name') or '')} ({escape(a.get('os_family') or '')})", st["h2"]),
                  HRFlowable(width="100%", color=LINE, thickness=0.5, spaceAfter=6),
                  kpis([("Score", fmt_score(a["score"])), ("Pass", a["passed"]), ("Fail", a["failed"]), ("Unknown", a["unknown"]), ("N/A", a["not_applicable"])]),
                  Spacer(1, 4),
                  P(f"{a['benchmark']} · judged {a['judged_at'][:16].replace('T', ' ')} UTC from the posture collected "
                    f"{(a.get('collected_at') or '—')[:16].replace('T', ' ')} UTC"),
                  table(["Check", "Title", "Reference", "Result", "Evidence"],
                        [[P(x["id"], "cell"), P(x["title"], "cell"), P(x["reference"], "cell"), badge(x["result"]), P(x["evidence"], "cell")]
                         for x in a["results"]],
                        [20 * mm, 46 * mm, 36 * mm, 16 * mm, 52 * mm])]

    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
                            title=report["title"], author="RADIS")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
