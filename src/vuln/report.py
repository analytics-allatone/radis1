"""Vulnerability report (v9.3): CSV exports and the PDF for the fleet, one site or one group —
downloaded from the page or delivered by a scheduled report (compliance/scheduler.py, type
`vulnerabilities`, filters {site, group, os, severity, kev}).
"""
from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Optional
from xml.sax.saxutils import escape

from vuln import query as Q


def _scope_label(f: Q.Filters, opts: dict) -> str:
    parts = []
    if f.site:
        parts.append("site " + ("(none)" if f.site == "none" else f.site))
    if f.group:
        g = next((x["label"] for x in opts.get("groups", []) if x["id"] == str(f.group)), None)
        parts.append("group " + ("(none)" if f.group == "none" else (g or f.group)))
    if f.os:
        parts.append(f"OS {f.os}")
    if f.severity:
        parts.append("severity " + "/".join(f.severity))
    if f.kev:
        parts.append("KEV only")
    if f.product:
        parts.append(f"product '{f.product}'")
    return ", ".join(parts) or "whole fleet"


async def build_report(db, filters: Optional[dict] = None) -> dict:
    fd = dict(filters or {})
    f = Q.Filters(site=fd.get("site"), group=fd.get("group"), os=fd.get("os"), severity=fd.get("severity"),
                  kev=bool(fd.get("kev")), product=fd.get("product"))
    opts = await Q.filter_options(db)
    ov = await Q.overview(db, f, days=30)
    hs = await Q.hosts(db, f)
    cv = await Q.cves(db, f, limit=50)
    mp = await Q.missing_patches(db, f)
    label = _scope_label(f, opts)
    return {"title": f"Vulnerability report — {label}", "scope": label, "filters": f.as_dict(), "overview": ov,
            "hosts": hs["hosts"], "cves": cv["items"], "cves_total": cv["total"], "patches": mp["items"][:40],
            "patches_total": mp["total"], "generated_at": datetime.now(timezone.utc).isoformat()}


def summary_text(rep: dict) -> str:
    t = rep["overview"]["totals"]
    h = rep["overview"]["hosts"]
    unreach = [s["label"] for s in rep["overview"]["sources"]["unreachable"]]
    return (f"{rep['title']}\n"
            f"Open findings: {t['critical']} critical, {t['high']} high, {t['medium']} medium, {t['low']} low, {t['unknown']} unrated "
            f"({t['open_cves']} distinct CVEs); {t['kev_cves']} CVE(s) in the CISA KEV catalog; {t['accepted']} accepted risk(s).\n"
            f"Hosts: {h['affected']} affected of {h['in_scope']} in scope; {h['without_inventory_count']} without an inventory.\n"
            + (f"Sources unreachable: {', '.join(unreach)} — results may be out of date.\n" if unreach else "")
            + f"Generated {rep['generated_at'][:16].replace('T', ' ')} UTC.")


def build_pdf(rep: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import HRFlowable, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    NAVY, SLATE, MUTED, LINE, ALT = (colors.HexColor(x) for x in ("#0C447C", "#3d3d3a", "#73726c", "#D3D1C7", "#F5F7FA"))
    TONE = {"critical": "#A32D2D", "high": "#B4531A", "medium": "#8A6D0B", "low": "#185FA5", "unknown": "#5F5E5A"}
    ss = getSampleStyleSheet()
    st = {
        "cover": ParagraphStyle("ct", parent=ss["Title"], fontSize=24, textColor=NAVY, leading=28),
        "coversub": ParagraphStyle("cs", parent=ss["Normal"], fontSize=11, textColor=MUTED, alignment=1, spaceAfter=2),
        "h2": ParagraphStyle("h2", parent=ss["Heading2"], fontSize=13, textColor=NAVY, spaceBefore=12, spaceAfter=4),
        "body": ParagraphStyle("b", parent=ss["Normal"], fontSize=9, textColor=SLATE, leading=13, spaceAfter=4),
        "cell": ParagraphStyle("c", parent=ss["Normal"], fontSize=7.2, textColor=SLATE, leading=9.2),
        "cellh": ParagraphStyle("ch", parent=ss["Normal"], fontSize=7.2, textColor=colors.white, leading=9.2),
        "kpi": ParagraphStyle("k", parent=ss["Normal"], fontSize=15, textColor=NAVY, alignment=1, leading=17),
        "kpil": ParagraphStyle("kl", parent=ss["Normal"], fontSize=6.5, textColor=MUTED, alignment=1, leading=8),
    }

    def P(t, s="cell"):
        return Paragraph(escape(str(t if t not in (None, "") else "—")), st[s])

    def sev(v):
        return Paragraph(f'<font color="{TONE.get(v, "#5F5E5A")}"><b>{escape(str(v or "unknown").upper())}</b></font>', st["cell"])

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
            inner = Table([[Paragraph(escape(str(val if val is not None else "—")), st["kpi"])], [Paragraph(escape(label), st["kpil"])]],
                          colWidths=[29 * mm])
            cells.append(inner)
        t = Table([cells], colWidths=[29 * mm] * len(cells))
        t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.4, LINE), ("INNERGRID", (0, 0), (-1, -1), 0.3, LINE), ("BACKGROUND", (0, 0), (-1, -1), ALT)]))
        return t

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(MUTED)
        canvas.drawString(15 * mm, 10 * mm, f"RADIS — {rep['title'][:90]} — generated {rep['generated_at'][:16].replace('T', ' ')} UTC")
        canvas.drawRightString(195 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    ov = rep["overview"]
    t, h = ov["totals"], ov["hosts"]
    story = [Spacer(1, 40 * mm), Paragraph(escape(rep["title"]), st["cover"]), Spacer(1, 4),
             Paragraph("Vulnerabilities found from the agents' software inventories — OSV.dev, NVD, MSRC, vendor advisories, "
                       "CISA KEV and FIRST EPSS", st["coversub"]), Spacer(1, 8 * mm),
             Paragraph(f"Hosts in scope: <b>{h['in_scope']}</b> · affected: <b>{h['affected']}</b> · open CVEs: <b>{t['open_cves']}</b> · "
                       f"in KEV: <b>{t['kev_cves']}</b>", st["coversub"]),
             Paragraph(f"Generated {rep['generated_at'][:16].replace('T', ' ')} UTC", st["coversub"]), PageBreak(),
             Paragraph("Summary", st["h2"]), HRFlowable(width="100%", color=LINE, thickness=0.5, spaceAfter=6),
             kpis([("Critical", t["critical"]), ("High", t["high"]), ("Medium", t["medium"]), ("Low", t["low"]),
                   ("KEV CVEs", t["kev_cves"]), ("Accepted", t["accepted"])]), Spacer(1, 6)]
    unreach = ov["sources"]["unreachable"]
    if unreach:
        story.append(P("Sources unreachable when this report was generated: " + "; ".join(
            f"{s['label']} since {(s['unreachable_since'] or '')[:16].replace('T', ' ')} UTC" for s in unreach)
            + ". Findings from those sources are as of their last successful answer.", "body"))
    if h["without_inventory_count"]:
        story.append(P(f"{h['without_inventory_count']} host(s) in scope have not sent a software inventory yet and are not "
                       f"assessed: " + ", ".join(x["host"] for x in h["without_inventory"][:20]), "body"))
    story.append(P("Severity is the CVSS base score bucket (NVD when available, else the advisory's vector), or the vendor's "
                   "rating when no score exists. Confidence: high = version proven below the fixed version by the vendor's own "
                   "advisory or an exact product match; medium = no fix published yet or a program mapped without its publisher "
                   "confirming it. KEV = listed in CISA's Known Exploited Vulnerabilities catalog.", "body"))
    for key, title in (("by_site", "By site"), ("by_group", "By group")):
        rows = [r for r in ov[key] if r["hosts"]]
        if rows:
            story += [Paragraph(title, st["h2"]),
                      table(["Name", "Hosts", "Affected", "Critical", "High", "Medium", "Low", "KEV"],
                            [[P(r["label"]), P(r["hosts"]), P(r["affected"]), P(r["critical"]), P(r["high"]), P(r["medium"]), P(r["low"]),
                              P(r["kev"])] for r in rows[:30]],
                            [50 * mm, 16 * mm, 18 * mm, 18 * mm, 18 * mm, 18 * mm, 18 * mm, 16 * mm])]
    if rep["hosts"]:
        story += [Paragraph("Hosts", st["h2"]),
                  table(["Host", "Site / group", "OS", "Crit", "High", "Med", "Low", "KEV", "Last inventory"],
                        [[P(x["host"]), P(" / ".join(v for v in (x.get("site"), x.get("group")) if v) or "—"), P(x.get("os_name")),
                          P(x["critical"]), P(x["high"]), P(x["medium"]), P(x["low"]), P(x["kev"]),
                          P((x.get("last_scan") or "never")[:16].replace("T", " "))] for x in rep["hosts"][:200]],
                        [34 * mm, 30 * mm, 34 * mm, 11 * mm, 11 * mm, 11 * mm, 11 * mm, 11 * mm, 27 * mm])]
    if rep["cves"]:
        story += [Paragraph(f"Top CVEs ({len(rep['cves'])} of {rep['cves_total']})", st["h2"]),
                  table(["CVE", "Severity", "CVSS", "EPSS", "KEV", "Hosts", "Products", "Fixed in"],
                        [[P(c["cve"]), sev(c["severity"]), P(c["cvss"]), P(f"{c['epss'] * 100:.1f}%" if c.get("epss") is not None else None),
                          P("yes" + (f" (due {c['kev_due']})" if c.get("kev_due") else "") if c["kev"] else "no"), P(c["hosts"]),
                          P(", ".join(c["products"][:3])), P(", ".join((c["fix_refs"] or c["fixed_versions"])[:2]))] for c in rep["cves"]],
                        [28 * mm, 17 * mm, 11 * mm, 13 * mm, 20 * mm, 11 * mm, 44 * mm, 36 * mm])]
    if rep["patches"]:
        story += [Paragraph(f"Missing patches ({len(rep['patches'])} of {rep['patches_total']})", st["h2"]),
                  table(["KB / package", "Severity", "CVEs fixed", "Hosts", "Title"],
                        [[P(p["id"]), sev(p["severity"]), P(f"{len(p['cves'])}" + (f" ({len(p['kev_cves'])} KEV)" if p["kev_cves"] else "")),
                          P(p["hosts"]), P((p.get("title") or "")[:120])] for p in rep["patches"]],
                        [30 * mm, 18 * mm, 24 * mm, 13 * mm, 95 * mm])]
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm, bottomMargin=16 * mm,
                            title=rep["title"], author="RADIS")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()


def _csv(header: list, rows: list) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    for r in rows:
        w.writerow(["" if v is None else v for v in r])
    return buf.getvalue()


def hosts_csv(hs: list) -> str:
    return _csv(["agent", "host", "site", "group", "os", "critical", "high", "medium", "low", "unknown", "kev", "accepted", "items", "last_inventory", "matched_at"],
                [[h["agent_name"], h["host"], h.get("site"), h.get("group"), h.get("os_name"), h["critical"], h["high"], h["medium"], h["low"],
                  h["unknown"], h["kev"], h["accepted"], h.get("item_count"), h.get("last_scan"), h.get("matched_at")] for h in hs])


def cves_csv(items: list) -> str:
    return _csv(["cve", "severity", "cvss", "epss", "epss_percentile", "kev", "kev_due", "hosts", "products", "fixed_versions", "fix_refs", "sources", "confidence", "first_seen"],
                [[c["cve"], c["severity"], c["cvss"], c["epss"], c["epss_percentile"], "yes" if c["kev"] else "no", c["kev_due"], c["hosts"],
                  "; ".join(c["products"]), "; ".join(c["fixed_versions"]), "; ".join(c["fix_refs"]), "; ".join(c["sources"]), c["confidence"],
                  c["first_seen"]] for c in items])


def findings_csv(rows: list) -> str:
    return _csv(["agent", "host", "site", "group", "cve", "severity", "cvss", "epss", "kev", "product", "packages", "installed", "fixed", "fix_ref",
                 "source", "confidence", "state", "first_seen", "last_seen", "accepted_by", "accepted_until", "accepted_reason"],
                [[r["agent_name"], r.get("host"), r.get("site"), r.get("group"), r["cve"], r["severity"], r["cvss"], r["epss"], "yes" if r["kev"] else "no",
                  r["product"], r["packages"], r["installed_version"], r["fixed_version"], r["fix_ref"], r["source"], r["confidence"], r["state"],
                  r["first_seen"], r["last_seen"], r["accepted_by"], r["accepted_until"], r["accepted_reason"]] for r in rows])


def patches_csv(items: list) -> str:
    return _csv(["os", "kb_or_package", "title", "severity", "advisory", "cves", "kev_cves", "hosts", "agents", "oldest_pending_since"],
                [[p["os_family"], p["id"], p["title"], p["severity"], p.get("advisory"), "; ".join(p["cves"]), "; ".join(p["kev_cves"]), p["hosts"],
                  "; ".join(a["host"] for a in p["agents"]), p.get("oldest")] for p in items])
