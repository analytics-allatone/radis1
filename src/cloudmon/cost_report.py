"""The cost delta report as a PDF (reportlab, like the compliance reports) — downloaded from the Cost tab and sent by
the scheduled reports runner (report type `cloud_cost`, weekly = last 7 days vs the previous 7, monthly = this month vs last)."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional


PERIOD_OF = {"daily": "1d", "weekly": "7d", "monthly": "month"}
PERIODS = ("1d", "7d", "month", "quarter")


def clean_filters(f: Optional[dict]) -> dict:
    """The filters of a scheduled cloud cost report: {account: id | None, services: [names], by, period | None}.
    ValueError names what is wrong (the schedule API answers 422 with it)."""
    f = f if isinstance(f, dict) else {}
    out: dict = {}
    acct = f.get("account")
    if acct not in (None, "", 0, "0"):
        try:
            out["account"] = int(acct)
        except (TypeError, ValueError):
            raise ValueError("filters.account must be a cloud account id") from None
    sv = f.get("services") or []
    if isinstance(sv, str):
        sv = [x for x in sv.split(",")]
    if not isinstance(sv, list):
        raise ValueError("filters.services must be a list of service names")
    sv = [str(x).strip()[:128] for x in sv if str(x).strip()]
    if len(sv) > 50:
        raise ValueError("filters.services: at most 50 services")
    if sv:
        out["services"] = sv
    by = str(f.get("by") or "service")
    import re
    if not re.fullmatch(r"service|account|region|resource|tag:[A-Za-z0-9_.:/-]{1,64}", by):
        raise ValueError("filters.by must be service, account, region, resource or tag:<key>")
    out["by"] = by
    if f.get("period"):
        if f["period"] not in PERIODS:
            raise ValueError(f"filters.period must be one of {', '.join(PERIODS)}")
        out["period"] = f["period"]
    return out


async def build(db, period: str = "month", by: str = "service", account: Optional[int] = None, services: Optional[list] = None) -> dict:
    from api.v1.cloudmon_api import _delta_report
    rep = await _delta_report(db, period, by, 0, "all", account, None, None, None, None, services or None)
    rep["generated_at"] = datetime.now(timezone.utc).isoformat()
    rep["title"] = "RADIS — Cloud cost delta report"
    return rep


def scope_text(rep: dict) -> str:
    """'account TCIL_CLOUD · service Database' or 'all accounts, all services'."""
    f = rep.get("filters") or {}
    a = f"account {f['account']}" if f.get("account") else (f"account #{f['account_id']} (removed)" if f.get("account_id") else "all accounts")
    sv = f.get("services") or []
    return a + (f" · service{'s' if len(sv) > 1 else ''} {', '.join(sv)}" if sv else ", all services")


async def build_for_schedule(db, cadence: str, filters: Optional[dict]) -> dict:
    """The report a schedule sends: its filters decide account / services / grouping; the period follows the
    frequency (daily: yesterday vs the day before, weekly: 7 days, monthly: this month) unless filters.period is set."""
    try:
        f = clean_filters(filters)
    except ValueError:
        f = {"by": "service"}
    return await build(db, f.get("period") or PERIOD_OF.get(cadence, "month"), f["by"], f.get("account"), f.get("services"))


def summary_text(rep: dict) -> str:
    t = rep["totals"]
    cur = rep.get("currency") or ""
    b = rep["bounds"]
    lines = [f"{rep['title']} ({scope_text(rep)}): {b['current'][0]} → {b['current'][1]} vs {b['previous'][0]} → {b['previous'][1]} (normalised)",
             f"Total {t['previous']:,.2f} → {t['current']:,.2f} {cur} ({'+' if t['delta'] >= 0 else ''}{t['delta']:,.2f}, {t['delta_pct'] if t['delta_pct'] is not None else '—'}%); "
             f"increases +{t['increases']:,.2f} on {t['increases_n']} lines, decreases {t['decreases']:,.2f} on {t['decreases_n']} lines, {t['new']} new, {t['removed']} removed."]
    for l in rep["lines"][:5]:
        lines.append(f"  {l['key']}{(' · ' + l['account']) if l.get('account') else ''}: {l['previous']:,.2f} → {l['current']:,.2f} ({'+' if l['delta'] >= 0 else ''}{l['delta']:,.2f}) — {l.get('why', '')}")
    return "\n".join(lines)


def build_pdf(rep: dict) -> bytes:
    import io
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=14 * mm, rightMargin=14 * mm, topMargin=14 * mm, bottomMargin=14 * mm, title=rep["title"])
    ss = getSampleStyleSheet()
    small = ParagraphStyle("small", parent=ss["BodyText"], fontSize=8, leading=10)
    cur = rep.get("currency") or ""
    t = rep["totals"]
    b = rep["bounds"]
    story = [Paragraph(rep["title"], ss["Title"]),
             Paragraph(f"Current period {b['current'][0]} → {b['current'][1]} compared with {b['previous'][0]} → {b['previous'][1]}; grouped by {rep['by']}; {scope_text(rep)}. "
                       f"Partial periods are normalised (factor {rep['normalised']['current_factor']}× for the current period); raw figures in the Raw columns. "
                       f"Generated {rep['generated_at'][:16].replace('T', ' ')} UTC.", ss["BodyText"]), Spacer(1, 6)]
    kpi = [["Total (normalised)", "Delta", "Increases", "Decreases", "New", "Removed"],
           [f"{t['previous']:,.2f} → {t['current']:,.2f} {cur}", f"{'+' if t['delta'] >= 0 else ''}{t['delta']:,.2f} ({t['delta_pct'] if t['delta_pct'] is not None else '—'}%)",
            f"+{t['increases']:,.2f} ({t['increases_n']})", f"{t['decreases']:,.2f} ({t['decreases_n']})", f"{t['new']} ({t['new_amount']:,.2f})", str(t["removed"])]]
    kt = Table(kpi, hAlign="LEFT")
    kt.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e3ecff")), ("FONTSIZE", (0, 0), (-1, -1), 8), ("GRID", (0, 0), (-1, -1), 0.25, colors.grey)]))
    story += [kt, Spacer(1, 8)]
    rows = [["Line", "Account", "Previous", "Current", "Raw prev", "Raw cur", "Δ", "Δ %", "Why"]]
    for l in rep["lines"][:150]:
        rows.append([Paragraph(str(l.get("resource_name") or l["key"]), small), l.get("account") or "", f"{l['previous']:,.2f}", f"{l['current']:,.2f}", f"{l['previous_raw']:,.2f}", f"{l['current_raw']:,.2f}",
                     f"{'+' if l['delta'] >= 0 else ''}{l['delta']:,.2f}", l["status"] if l["status"] != "changed" else (f"{l['delta_pct']:+.1f}%" if l["delta_pct"] is not None else "—"), Paragraph(l.get("why", ""), small)])
    if len(rows) == 1:
        rows.append(["no cost lines for these periods", "", "", "", "", "", "", "", ""])
    tbl = Table(rows, repeatRows=1, colWidths=[55 * mm, 25 * mm, 22 * mm, 22 * mm, 20 * mm, 20 * mm, 22 * mm, 16 * mm, 65 * mm])
    style = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef1f6")), ("FONTSIZE", (0, 0), (-1, -1), 7.5), ("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("ALIGN", (2, 1), (7, -1), "RIGHT")]
    for i, l in enumerate(rep["lines"][:150], 1):
        if l["delta"] > 0:
            style.append(("TEXTCOLOR", (6, i), (7, i), colors.HexColor("#b91c1c")))
        elif l["delta"] < 0:
            style.append(("TEXTCOLOR", (6, i), (7, i), colors.HexColor("#15803d")))
    tbl.setStyle(TableStyle(style))
    story.append(tbl)
    doc.build(story)
    return buf.getvalue()
