"""VAPT report PDF (ReportLab — the library the SOC 2 reports already use).

Cover (company logo, or the company name as a wordmark until a logo is uploaded) →
executive summary → scope and authorisation → methodology → findings detail → appendix."""
from __future__ import annotations

from datetime import datetime
from io import BytesIO
from typing import Optional
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.platypus.tableofcontents import TableOfContents
from reportlab.platypus import (CondPageBreak, Flowable, HRFlowable, KeepTogether, PageBreak, Paragraph,
                                Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle)

NAVY = colors.HexColor("#0C447C")
INK = colors.HexColor("#1f2430")
SLATE = colors.HexColor("#3d3d3a")
MUTED = colors.HexColor("#73726c")
LINE = colors.HexColor("#D3D1C7")
ALT = colors.HexColor("#F5F7FA")
CODEBG = colors.HexColor("#F3F4F6")
SEV_COLOR = {"critical": colors.HexColor("#7A1C1C"), "high": colors.HexColor("#C0392B"),
             "medium": colors.HexColor("#B9770E"), "low": colors.HexColor("#2E7D32"),
             "info": colors.HexColor("#5D6D7E")}
SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
RATING_COLOR = {"Critical": SEV_COLOR["critical"], "High": SEV_COLOR["high"], "Medium": SEV_COLOR["medium"],
                "Low": SEV_COLOR["low"], "Minimal": SEV_COLOR["info"]}
W = 170 * mm


def _latin(s) -> str:
    """Standard PDF fonts are Latin-1: replace anything else so nothing renders as boxes."""
    s = "" if s is None else str(s)
    s = (s.replace("→", "->").replace("—", "-").replace("–", "-").replace("…", "...")
          .replace("‘", "'").replace("’", "'").replace("“", '"').replace("”", '"')
          .replace("×", "x").replace("≥", ">=").replace("≤", "<="))
    return s.encode("latin-1", "replace").decode("latin-1")


def esc(s) -> str:
    return escape(_latin(s))


def _styles():
    s = getSampleStyleSheet()
    add = lambda name, **kw: s.add(ParagraphStyle(name, **kw))  # noqa: E731
    add("Wordmark", parent=s["Title"], fontName="Helvetica-Bold", fontSize=34, leading=38, textColor=NAVY,
        alignment=0)
    add("CoverTitle", parent=s["Title"], fontSize=24, leading=29, textColor=INK, alignment=0, spaceAfter=4)
    add("CoverSub", parent=s["Normal"], fontSize=11.5, leading=15, textColor=MUTED)
    add("CoverMeta", parent=s["Normal"], fontSize=10, leading=14, textColor=SLATE)
    add("H1", parent=s["Heading1"], fontSize=16, leading=20, textColor=NAVY, spaceBefore=4, spaceAfter=6)
    add("H2", parent=s["Heading2"], fontSize=12.5, leading=16, textColor=NAVY, spaceBefore=10, spaceAfter=4)
    add("H3", parent=s["Heading3"], fontSize=9.5, leading=12, textColor=SLATE, spaceBefore=6, spaceAfter=2)
    add("Body", parent=s["Normal"], fontSize=9.5, leading=13.5, textColor=SLATE, spaceAfter=5)
    add("Small", parent=s["Normal"], fontSize=8, leading=10.5, textColor=MUTED)
    add("Cell", parent=s["Normal"], fontSize=8, leading=10.2, textColor=SLATE)
    add("CellB", parent=s["Normal"], fontSize=8, leading=10.2, textColor=INK, fontName="Helvetica-Bold")
    add("CellH", parent=s["Normal"], fontSize=8, leading=10.2, textColor=colors.white, fontName="Helvetica-Bold")
    add("Mono", parent=s["Code"], fontName="Courier", fontSize=7, leading=8.6, textColor=INK, backColor=CODEBG,
        borderPadding=(4, 4, 4, 4), leftIndent=4, rightIndent=4, spaceBefore=2, spaceAfter=6)
    add("KpiVal", parent=s["Normal"], fontSize=17, leading=20, alignment=1, fontName="Helvetica-Bold")
    add("KpiLab", parent=s["Normal"], fontSize=7.5, leading=9, alignment=1, textColor=MUTED)
    add("FindTitle", parent=s["Normal"], fontSize=10.5, leading=13, textColor=colors.white, fontName="Helvetica-Bold")
    return s


class Wordmark(Flowable):
    """Company name drawn as a wordmark (used until a logo image is uploaded)."""

    def __init__(self, name: str, size: float = 30):
        super().__init__()
        self.name, self.size = _latin(name or "allatone"), size
        self.height = size * 1.5

    def wrap(self, aw, ah):
        self.width = aw
        return aw, self.height

    def draw(self):
        c = self.canv
        c.setFillColor(NAVY)
        c.setFont("Helvetica-Bold", self.size)
        c.drawString(0, self.size * 0.35, self.name)
        w = c.stringWidth(self.name, "Helvetica-Bold", self.size)
        c.setFillColor(SEV_COLOR["high"])
        c.rect(0, 0, min(w, 60 * mm), 2.2, stroke=0, fill=1)


class Logo(Flowable):
    def __init__(self, png: bytes, max_w=70 * mm, max_h=28 * mm):
        super().__init__()
        self.img = ImageReader(BytesIO(png))
        iw, ih = self.img.getSize()
        k = min(max_w / iw, max_h / ih)
        self.w, self.h = iw * k, ih * k

    def wrap(self, aw, ah):
        return self.w, self.h

    def draw(self):
        self.canv.drawImage(self.img, 0, 0, self.w, self.h, mask="auto", preserveAspectRatio=True)


STATUS_COLOR = {"pass": SEV_COLOR["low"], "finding": SEV_COLOR["high"], "info": SEV_COLOR["info"],
                "not_applicable": MUTED, "not_run": SEV_COLOR["medium"], "error": SEV_COLOR["high"]}


class ReportDoc(SimpleDocTemplate):
    """SimpleDocTemplate that feeds every check-page heading to the table of contents."""

    def afterFlowable(self, flowable):
        if isinstance(flowable, Paragraph) and getattr(flowable, "_toc", None):
            level, text = flowable._toc
            self.notify("TOCEntry", (level, text, self.page))


def _toc_heading(text: str, st, level: int = 0) -> Paragraph:
    p = Paragraph(esc(text), st["H1"] if level == 0 else st["H2"])
    p._toc = (level, _latin(text))
    return p


def _check_page(n: int, c: dict, st, shots: dict) -> list:
    """One page per test: name, what/why, targets, result, snapshot (requests/responses) and pictures."""
    col = STATUS_COLOR.get(c["status"], MUTED)
    label = c["status_label"] + (f" - {SEV_LABEL[c['worst_severity']]}" if c.get("worst_severity") and
                                 c["status"] in ("finding", "info") else "")
    heading = _toc_heading(f"T{n:02d}  {c['label']}", st, 1)
    status_line = Table([[Paragraph(f'<font color="#{col.hexval()[2:]}"><b>{esc(label).upper()}</b></font>',
                                    st["Cell"])]], colWidths=[W])
    status_line.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, 0), 1, col), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                                     ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
    out = [PageBreak(), heading, status_line, Spacer(1, 4),
           Paragraph("What it tests and why it matters", st["H3"]), Paragraph(esc(c["description"]), st["Body"]),
           Paragraph("Result", st["H3"]),
           Paragraph(f"<b>{esc(label)}</b> - {esc(c['reason'])}", st["Body"])]
    if c["findings"]:
        out.append(_grid(["Severity", "Finding (detail in the Findings section)"],
                         [[_sev_chip(f["severity"], st), f["title"]] for f in c["findings"]], st,
                         [22 * mm, W - 22 * mm]))
    if c["targets"]:
        out += [Paragraph("Target(s) probed", st["H3"]),
                Paragraph(esc(", ".join(c["targets"][:25]) + (" ..." if len(c["targets"]) > 25 else "")), st["Small"])]
    out.append(Paragraph(f"Snapshot of the test ({c['requests']} exchange(s) captured)", st["H3"]))
    if not c["probes"]:
        out.append(Paragraph("No request was sent for this check.", st["Small"]))
    for p in c["probes"]:
        block = []
        if p.get("note"):
            block.append(Paragraph(esc(p["note"]), st["Small"]))
        if p.get("request"):
            block.append(_code(p["request"], st, 12))
        if p.get("response"):
            block.append(_code(p["response"], st, 28))
        short = sum(len((p.get(k) or "").splitlines()) for k in ("request", "response")) < 30
        out.append(KeepTogether(block) if short else block)
        if not short:
            out[-1:] = block
    for sh in c.get("screenshots", []):
        png = shots.get(sh["id"])
        if not png:
            continue
        try:
            img = Logo(png, max_w=W, max_h=90 * mm)
        except Exception:  # noqa: BLE001
            continue
        framed = Table([[img]], colWidths=[img.w + 4])
        framed.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6, LINE), ("LEFTPADDING", (0, 0), (-1, -1), 2),
                                    ("RIGHTPADDING", (0, 0), (-1, -1), 2), ("TOPPADDING", (0, 0), (-1, -1), 2),
                                    ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
        framed.hAlign = "LEFT"
        out += [Spacer(1, 4), KeepTogether([Paragraph(esc(f"Screenshot: {sh['caption']} - {sh['url']}"), st["Small"]),
                                            framed])]
        if sh.get("note"):
            out.append(Paragraph(esc(sh["note"]), st["Small"]))
    return out


def _code(text: str, st, max_lines: int = 40) -> Preformatted:
    lines = _latin(text or "").replace("\t", "    ").splitlines()
    if len(lines) > max_lines:
        lines = lines[:max_lines] + [f"... ({len(lines) - max_lines} more lines)"]
    return Preformatted("\n".join(lines) or " ", st["Mono"], maxLineLength=118, newLineChars="  ")


def _kv_table(rows: list[tuple[str, str]], st, col1=45 * mm) -> Table:
    t = Table([[Paragraph(f"<b>{esc(k)}</b>", st["Cell"]), Paragraph(v, st["Cell"])] for k, v in rows],
              colWidths=[col1, W - col1])
    t.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                           ("LEFTPADDING", (0, 0), (-1, -1), 2)]))
    return t


def _grid(head: list[str], rows: list[list], st, widths: list[float]) -> Table:
    data = [[Paragraph(esc(h), st["CellH"]) for h in head]]
    for r in rows:
        data.append([c if isinstance(c, Flowable) else Paragraph(esc(c), st["Cell"]) for c in r])
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY), ("GRID", (0, 0), (-1, -1), 0.3, LINE),
                           ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ALT]),
                           ("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                           ("LEFTPADDING", (0, 0), (-1, -1), 3)]))
    return t


def _sev_chip(sev: str, st) -> Paragraph:
    c = SEV_COLOR.get(sev, MUTED).hexval()[2:]
    return Paragraph(f'<font color="#{c}"><b>{SEV_LABEL.get(sev, sev)}</b></font>', st["Cell"])


def _when(iso: Optional[str]) -> str:
    if not iso:
        return "-"
    try:
        return datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return iso


def _kpis(rep: dict, st) -> Table:
    cells = []
    risk = rep["risk"]
    rc = RATING_COLOR.get(risk["rating"], NAVY)
    cells.append([Paragraph(f'<font color="#{rc.hexval()[2:]}">{risk["score"]}</font>', st["KpiVal"]),
                  Paragraph(f"RISK SCORE / 100 - {esc(risk['rating']).upper()}", st["KpiLab"])])
    for s in ("critical", "high", "medium", "low", "info"):
        col = SEV_COLOR[s].hexval()[2:]
        cells.append([Paragraph(f'<font color="#{col}">{rep["counts"].get(s, 0)}</font>', st["KpiVal"]),
                      Paragraph(SEV_LABEL[s].upper(), st["KpiLab"])])
    inner = [Table([[c[0]], [c[1]]], colWidths=[27 * mm]) for c in cells]
    t = Table([inner], colWidths=[W / 6] * 6)
    t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.5, LINE), ("INNERGRID", (0, 0), (-1, -1), 0.5, LINE),
                           ("BACKGROUND", (0, 0), (0, 0), ALT), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                           ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    return t


def _finding_block(i: int, f: dict, st) -> list:
    col = SEV_COLOR.get(f["severity"], MUTED)
    head = Table([[Paragraph(f"F{i:02d}  {esc(f['title'])}", st["FindTitle"]),
                   Paragraph(f'<font color="white"><b>{SEV_LABEL[f["severity"]].upper()}</b></font>', st["Cell"])]],
                 colWidths=[W - 26 * mm, 26 * mm])
    head.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), col), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                              ("ALIGN", (1, 0), (1, 0), "RIGHT"), ("TOPPADDING", (0, 0), (-1, -1), 5),
                              ("BOTTOMPADDING", (0, 0), (-1, -1), 5), ("LEFTPADDING", (0, 0), (-1, -1), 6),
                              ("RIGHTPADDING", (0, 0), (-1, -1), 6)]))
    meta = [("OWASP Top 10", esc(f["owasp_name"])), ("Location", esc(f["location"])),
            ("Confidence", "Tentative - verify manually" if f["confidence"] == "tentative" else "Confirmed by response "
                                                                                                 "content")]
    if f.get("change"):
        meta.append(("Since previous scan", "New" if f["change"] == "new" else "Unchanged (also in previous scan)"))
    out = [CondPageBreak(60 * mm), KeepTogether([head, Spacer(1, 3), _kv_table(meta, st, 35 * mm)]),
           Paragraph("Impact", st["H3"]), Paragraph(esc(f["impact"]), st["Body"])]
    ev = f.get("evidence") or {}
    if ev.get("request") or ev.get("response"):
        out.append(Paragraph("Evidence", st["H3"]))
        if ev.get("note"):
            out.append(Paragraph(esc(ev["note"]), st["Small"]))
        if ev.get("request"):
            out.append(_code(ev["request"], st, 14))
        if ev.get("response"):
            out.append(_code(ev["response"], st, 30))
    out += [Paragraph("Remediation", st["H3"]), Paragraph(esc(f["remediation"]), st["Body"])]
    sn = f.get("snippets") or {}
    for k, label in (("nginx", "nginx"), ("apache", "Apache httpd"), ("iis", "IIS (web.config)")):
        if sn.get(k):
            out += [Paragraph(label, st["Small"]), _code(sn[k], st, 14)]
    if f.get("references"):
        out.append(Paragraph("References", st["H3"]))
        for r in f["references"]:
            out.append(Paragraph(f'<link href="{esc(r)}" color="#0C447C">{esc(r)}</link>', st["Small"]))
    out.append(Spacer(1, 8))
    return out


def build_pdf(rep: dict, logo_png: Optional[bytes] = None, screenshots: Optional[dict] = None) -> bytes:
    """screenshots: {screenshot id: png bytes} for the check pages (optional)."""
    st = _styles()
    shots = screenshots or {}
    buf = BytesIO()
    company = rep["company"]["name"] or "allatone"
    host = rep["target"]["hostname"]

    head_logo = None
    if logo_png:
        head_logo = ImageReader(BytesIO(logo_png))
        iw, ih = head_logo.getSize()
        head_h = 6 * mm
        head_w = min(45 * mm, iw * head_h / ih)

    def chrome(canvas, doc):
        canvas.saveState()
        if head_logo:
            canvas.drawImage(head_logo, 20 * mm, 285.5 * mm, head_w, head_h, mask="auto", preserveAspectRatio=True,
                             anchor="sw")
        else:
            canvas.setFont("Helvetica-Bold", 8)
            canvas.setFillColor(NAVY)
            canvas.drawString(20 * mm, 287 * mm, _latin(company))
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawRightString(190 * mm, 287 * mm, _latin(f"VAPT report - {host} - scan #{rep['scan']['id']}"))
        canvas.setStrokeColor(LINE)
        canvas.line(20 * mm, 284 * mm, 190 * mm, 284 * mm)
        canvas.line(20 * mm, 15 * mm, 190 * mm, 15 * mm)
        canvas.drawString(20 * mm, 11 * mm, "CONFIDENTIAL - automated baseline assessment, not a manual penetration test")
        canvas.drawRightString(190 * mm, 11 * mm, f"Page {doc.page}")
        canvas.restoreState()

    def cover_chrome(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(NAVY)
        canvas.rect(0, 0, 8 * mm, 297 * mm, stroke=0, fill=1)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(20 * mm, 12 * mm, _latin(f"Generated {_when(rep['generated_at'])} with {rep['product']}"))
        canvas.restoreState()

    doc = ReportDoc(buf, pagesize=A4, leftMargin=20 * mm, rightMargin=20 * mm, topMargin=20 * mm,
                            bottomMargin=20 * mm, title=_latin(f"VAPT report - {host}"), author=_latin(company),
                            subject="Automated web application vulnerability assessment")
    s = rep["scan"]
    auth = rep.get("authorisation") or {}
    risk = rep["risk"]
    story: list = [Spacer(1, 18 * mm)]
    story.append(Logo(logo_png) if logo_png else Wordmark(company))
    story += [Spacer(1, 30 * mm), Paragraph(esc(rep["title"]), st["CoverTitle"]),
              Paragraph(esc(rep["subtitle"]), st["CoverSub"]), Spacer(1, 12 * mm),
              _kv_table([("Target", f"<b>{esc(rep['target']['url'])}</b>"),
                         ("Application", esc(rep["target"].get("label") or host)),
                         ("Scan", f"#{s['id']} - {esc(s['status'])}{' (partial)' if s['partial'] else ''}"),
                         ("Performed", f"{esc(_when(s['started_at']))} to {esc(_when(s['finished_at']))}"),
                         ("Requested by", esc(s.get("requested_by") or "-")),
                         ("Authorisation", esc(auth.get("label") or "-")),
                         ("Overall risk", f'<font color="#{RATING_COLOR.get(risk["rating"], NAVY).hexval()[2:]}">'
                                          f'<b>{esc(risk["rating"])}</b></font> ({risk["score"]}/100)'),
                         ("Prepared for / by", esc(company))], st, 38 * mm),
              Spacer(1, 16 * mm),
              Paragraph(esc(rep["methodology"]["disclaimer"]), st["Small"]),
              PageBreak()]

    # table of contents (filled on the second build pass)
    toc = TableOfContents()
    toc.levelStyles = [ParagraphStyle("TOC0", parent=st["Body"], fontName="Helvetica-Bold", fontSize=10, leading=14),
                       ParagraphStyle("TOC1", parent=st["Body"], fontSize=9, leading=12, leftIndent=12)]
    toc.dotsMinLevel = 0
    story += [Paragraph("Contents", st["H1"]), toc, PageBreak()]

    # executive summary
    story += [_toc_heading("1. Executive summary", st), _kpis(rep, st), Spacer(1, 8),
              Paragraph(esc(rep["executive_summary"]), st["Body"])]
    if rep["top_findings"]:
        story += [Paragraph("Most important findings", st["H2"]),
                  _grid(["Severity", "Finding", "OWASP"],
                        [[_sev_chip(t["severity"], st), t["title"], t["owasp"]] for t in rep["top_findings"]],
                        st, [22 * mm, W - 42 * mm, 20 * mm])]
    if rep["owasp"]:
        story += [Paragraph("Findings by OWASP Top 10 (2021) category", st["H2"]),
                  _grid(["Category", "Findings (Low and above)"], [[o["name"], str(o["count"])] for o in rep["owasp"]],
                        st, [W - 40 * mm, 40 * mm])]
    if s.get("previous_scan_id"):
        new = sum(1 for f in rep["findings"] if f.get("change") == "new")
        story += [Paragraph("Change since the previous scan", st["H2"]),
                  Paragraph(f"Compared with scan #{s['previous_scan_id']}: <b>{new}</b> new finding(s), "
                            f"<b>{len(rep['fixed_since_previous'])}</b> fixed.", st["Body"])]

    # scope and authorisation
    story += [CondPageBreak(120 * mm), _toc_heading("2. Scope and authorisation", st)]
    scope = [("Target URL", esc(rep["target"]["url"])), ("Hostname", esc(host)),
             ("Resolved addresses", esc(", ".join(s.get("resolved_ips") or []) or "-")),
             ("Options", esc("TCP port check included" if (s.get("options") or {}).get("port_scan")
                             else "web checks only (no port check)")),
             ("Requests sent", esc(s.get("requests") if s.get("requests") is not None else "-")),
             ("Duration", esc(f"{s['duration_s']} s" if s.get("duration_s") is not None else "-"))]
    if s.get("stopped"):
        scope.append(("Stopped early", esc(s["stopped"])))
    story.append(_kv_table(scope, st))
    auth_head = Paragraph("Authorisation", st["H2"])
    arows = [("Basis", esc(auth.get("label") or "-")), ("Detail", esc(auth.get("detail") or "-")),
             ("Confirmed", esc(_when(auth.get("verified_at"))))]
    w = auth.get("written") or {}
    if w:
        arows += [("Authorised by", esc(w.get("authoriser_name") or "-")),
                  ("Reference", esc(w.get("reference") or "-")),
                  ("Authorisation date", esc(w.get("authorised_on") or "-")),
                  ("Valid until", esc(w.get("valid_until") or "open-ended")),
                  ("Scope note", esc(w.get("scope_note") or "-")),
                  ("Recorded by", esc(w.get("recorded_by") or "-"))]
    arows.append(("Scan started by", esc(s.get("requested_by") or "-")))
    story.append(KeepTogether([auth_head, _kv_table(arows, st)]))

    # methodology
    m = rep["methodology"]
    story += [_toc_heading("3. Methodology", st)]
    story += [Paragraph(esc(x), st["Body"], bulletText="-") for x in m["steps"]]
    story += [Paragraph("Checks performed", st["H2"]),
              _grid(["Check", "Status"], [[c["label"], c["status"]] for c in m["checks"]], st,
                    [W - 60 * mm, 60 * mm]),
              Paragraph("Severity rubric", st["H2"]),
              _grid(["Severity", "Meaning"], [[_sev_chip(r["severity"], st), r["meaning"]] for r in m["rubric"]], st,
                    [22 * mm, W - 22 * mm]),
              Spacer(1, 4), Paragraph(esc(m["risk_formula"]), st["Small"]),
              Paragraph("Limitations", st["H2"]), Paragraph(esc(m["disclaimer"]), st["Body"]),
              CondPageBreak(90 * mm)]

    # one page per test
    checks = rep.get("checks") or []
    if checks:
        story += [PageBreak(), _toc_heading("4. Test pages - one page per check", st),
                  Paragraph("Each check that ran has its own page: what it tests, the result, the target(s) probed and "
                            "a snapshot of the exact requests sent and responses seen (secrets redacted, long bodies "
                            "truncated), plus a browser screenshot where a picture adds evidence.", st["Body"]),
                  _grid(["#", "Check", "Result", "Findings"],
                        [[f"T{i:02d}", c["label"], c["status_label"] + (f" ({SEV_LABEL[c['worst_severity']]})"
                          if c.get("worst_severity") else ""), str(c["finding_count"])]
                         for i, c in enumerate(checks, 1)], st, [12 * mm, W - 82 * mm, 50 * mm, 20 * mm])]
        for i, c in enumerate(checks, 1):
            story += _check_page(i, c, st, shots)

    # findings
    story += [PageBreak(), _toc_heading("5. Findings" if checks else "4. Findings", st)]
    if not rep["findings"]:
        story.append(Paragraph("No findings were recorded for this scan.", st["Body"]))
    for i, f in enumerate(rep["findings"], 1):
        story += _finding_block(i, f, st)

    # appendix
    story += [PageBreak(), _toc_heading("Appendix A. Technical details", st)]
    tech = rep.get("technical") or {}
    tls = tech.get("tls") or {}
    if tls.get("protocols"):
        story += [Paragraph("TLS", st["H2"]),
                  _grid(["Protocol", "Result"], [[k, v.replace("_", " ")] for k, v in tls["protocols"].items()], st,
                        [50 * mm, W - 50 * mm])]
        if tls.get("note"):
            story.append(Paragraph(esc(tls["note"]), st["Small"]))
        c = tls.get("certificate") or {}
        if c:
            story += [Spacer(1, 4), _kv_table([
                ("Subject", esc(c.get("subject"))), ("Issuer", esc(c.get("issuer"))),
                ("Valid", esc(f"{c.get('not_before')} to {c.get('not_after')}")),
                ("Names", esc(", ".join(c.get("names") or [])[:600])),
                ("Key", esc(f"{c.get('key_type')} {c.get('key_bits')} bits")),
                ("Signature hash", esc(c.get("signature_hash"))),
                ("Trusted chain", esc("yes" if tls.get("trusted") else f"no - {tls.get('verify_error') or ''}")),
                ("Negotiated", esc(f"{(tls.get('negotiated') or {}).get('version')} "
                                   f"{(tls.get('negotiated') or {}).get('cipher')}")),
                ("SHA-256 fingerprint", esc(c.get("sha256")))], st)]
    hd = tech.get("headers") or {}
    if hd:
        story += [Paragraph("Security headers on the start page", st["H2"]),
                  _grid(["Header", "Value"], [[k, v if v else "(absent)"] for k, v in hd.items()], st,
                        [60 * mm, W - 60 * mm])]
    ck = tech.get("cookies") or []
    if ck:
        story += [Paragraph("Cookies set during the scan", st["H2"]),
                  _grid(["Cookie", "Secure", "HttpOnly", "SameSite"],
                        [[c["name"], "yes" if c["secure"] else "no", "yes" if c["httponly"] else "no",
                          c.get("samesite") or "-"] for c in ck], st, [W - 75 * mm, 25 * mm, 25 * mm, 25 * mm])]
    bn = tech.get("banners") or {}
    if bn:
        story += [Paragraph("Banners", st["H2"]), _grid(["Header", "Value"], [[k, v] for k, v in bn.items()], st,
                                                        [50 * mm, W - 50 * mm])]
    pt = tech.get("paths") or {}
    if pt.get("tested"):
        story += [Paragraph("Sensitive paths requested", st["H2"]),
                  Paragraph(esc(", ".join(pt["tested"])), st["Small"]),
                  Paragraph(esc("Matched: " + (", ".join(pt.get("found") or []) or "none")), st["Small"])]
    po = tech.get("ports") or {}
    if po.get("tested"):
        story += [Paragraph("TCP ports (connect only)", st["H2"]),
                  Paragraph(esc(f"Tested: {', '.join(str(p) for p in po.get('list', []))}. "
                                f"Open: {', '.join(str(p) for p in po.get('open', [])) or 'none'}."), st["Small"])]
    if rep.get("fixed_since_previous"):
        story += [Paragraph(f"Fixed since scan #{s['previous_scan_id']}", st["H2"]),
                  _grid(["Severity", "Finding", "Location"],
                        [[_sev_chip(x["severity"], st), x["title"], x["location"] or "-"]
                         for x in rep["fixed_since_previous"]], st, [22 * mm, 80 * mm, W - 102 * mm])]
    story += [Spacer(1, 10), HRFlowable(width="100%", color=LINE, thickness=0.5),
              Paragraph(esc(f"Report generated {_when(rep['generated_at'])} by {rep.get('generated_by') or '-'} "
                            f"with {rep['product']}."), st["Small"])]

    doc.multiBuild(story, onFirstPage=cover_chrome, onLaterPages=chrome)
    return buf.getvalue()
