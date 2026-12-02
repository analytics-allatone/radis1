"""v9.23.0 - Phishing simulation reports: a risk score per person, per department and for the organisation,
the trend across campaigns, and the exports management and auditors ask for (CSV, Excel, PDF).

THE RISK SCORE, in full (it is shown on the Reports page so nobody has to guess):

  Each simulated e-mail a person was SENT gives points for what they did with it:
      handed over a password on the sign-in page ("would submit")   100
      clicked the link                                               60
      only opened the e-mail                                         10
      did nothing                                                     0
  Reporting the e-mail takes 40 points off (never below 0): it is the behaviour the programme wants.
  A person's score is the weighted average of their last six simulations, the newest counting most
  (weights 1.0, 0.8, 0.6, 0.5, 0.4, 0.3), rounded to a whole number 0-100.
      High  >= 50      Medium  >= 20      Low  < 20
  A department's and the organisation's score is the average of their people's scores.

Only e-mails that were really sent count; a refused or waiting e-mail is not a behaviour. People are matched
across campaigns by e-mail address. Nothing here reads or stores anything a person typed.
"""
from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Optional
from xml.sax.saxutils import escape

from sqlalchemy import select

from models.phish_model import PhishCampaigns, PhishTargets

WEIGHTS = (1.0, 0.8, 0.6, 0.5, 0.4, 0.3)
HIGH, MEDIUM = 50, 20
LEVELS = ("high", "medium", "low")
OUTCOME_LABEL = {"submitted": "Would submit", "clicked": "Clicked", "opened": "Opened only",
                 "no_interaction": "No interaction", "reported": "Reported"}
METHOD = ("Risk score 0-100 per person: each simulation sent gives 100 points for a password submitted, 60 for a "
          "click, 10 for only opening, 0 for no action; reporting the e-mail takes 40 off. The score is the weighted "
          "average of the last six simulations, newest first (1.0, 0.8, 0.6, 0.5, 0.4, 0.3). High >= 50, "
          "Medium >= 20, Low < 20. Departments and the organisation are the average of their people.")


def points(submitted: bool, clicked: bool, opened: bool, reported: bool) -> int:
    p = 100 if submitted else 60 if clicked else 10 if opened else 0
    return max(0, p - 40) if reported else p


def outcome(submitted: bool, clicked: bool, opened: bool, reported: bool) -> str:
    return ("submitted" if submitted else "clicked" if clicked else "reported" if reported
            else "opened" if opened else "no_interaction")


def score_of(pts_newest_first: list[int]) -> int:
    use = pts_newest_first[:len(WEIGHTS)]
    if not use:
        return 0
    w = WEIGHTS[:len(use)]
    return int(round(sum(p * x for p, x in zip(use, w)) / sum(w)))


def level_of(score: int) -> str:
    return "high" if score >= HIGH else "medium" if score >= MEDIUM else "low"


def _rate(n, d) -> float:
    return round(100.0 * n / d, 1) if d else 0.0


def _iso(v) -> Optional[str]:
    return v.isoformat() if isinstance(v, datetime) else None


async def _load(db):
    """Every sent target with its campaign, oldest campaign first."""
    camps = {c.id: c for c in (await db.execute(select(PhishCampaigns))).scalars().all()}
    rows = (await db.execute(select(PhishTargets).where(PhishTargets.status == "sent"))).scalars().all()

    def when(t):
        c = camps.get(t.campaign_id)
        return t.sent_at or (c.started_at if c else None) or t.created_at or datetime.min.replace(tzinfo=timezone.utc)
    rows = [t for t in rows if t.campaign_id in camps]
    rows.sort(key=lambda t: (when(t), t.id))
    return camps, rows, when


def _people(camps, rows, when) -> list[dict]:
    by: dict[str, dict] = {}
    for t in rows:                                           # oldest -> newest
        key = (t.email or "").strip().lower()
        if not key:
            continue
        p = by.setdefault(key, {"email": key, "name": "", "department": None, "history": []})
        name = f"{t.first_name or ''} {t.last_name or ''}".strip()
        if name:
            p["name"] = name                                 # the newest campaign's spelling wins
        if t.department:
            p["department"] = t.department
        c = camps[t.campaign_id]
        p["history"].append({"campaign_id": c.id, "campaign": c.name, "at": _iso(when(t)),
                             "points": points(t.submitted, t.clicked, t.opened, t.reported),
                             "outcome": outcome(t.submitted, t.clicked, t.opened, t.reported),
                             "opened": bool(t.opened), "clicked": bool(t.clicked), "submitted": bool(t.submitted),
                             "reported": bool(t.reported)})
    out = []
    for p in by.values():
        h = p["history"]
        newest = list(reversed(h))
        sc = score_of([x["points"] for x in newest])
        prev = score_of([x["points"] for x in newest[1:]]) if len(newest) > 1 else None
        out.append({"email": p["email"], "name": p["name"], "department": p["department"] or "Unknown",
                    "score": sc, "level": level_of(sc), "previous_score": prev,
                    "change": (sc - prev) if prev is not None else None,
                    "simulations": len(h), "clicked": sum(x["clicked"] for x in h), "submitted": sum(x["submitted"] for x in h),
                    "reported": sum(x["reported"] for x in h), "opened": sum(x["opened"] for x in h),
                    "last_outcome": h[-1]["outcome"], "last_at": h[-1]["at"], "last_campaign": h[-1]["campaign"],
                    "repeat_clicker": sum(x["clicked"] for x in h) >= 2,
                    "trend": [x["points"] for x in h][-len(WEIGHTS):], "history": h})
    out.sort(key=lambda x: (-x["score"], -x["clicked"], x["email"]))
    return out


def _departments(people: list[dict]) -> list[dict]:
    by: dict[str, list] = {}
    for p in people:
        by.setdefault(p["department"], []).append(p)
    out = []
    for d, ps in by.items():
        sims = sum(p["simulations"] for p in ps)
        out.append({"department": d, "people": len(ps), "score": int(round(sum(p["score"] for p in ps) / len(ps))),
                    "high": sum(1 for p in ps if p["level"] == "high"), "medium": sum(1 for p in ps if p["level"] == "medium"),
                    "low": sum(1 for p in ps if p["level"] == "low"),
                    "click_rate": _rate(sum(p["clicked"] for p in ps), sims), "submit_rate": _rate(sum(p["submitted"] for p in ps), sims),
                    "report_rate": _rate(sum(p["reported"] for p in ps), sims), "repeat_clickers": sum(1 for p in ps if p["repeat_clicker"])})
    for d in out:
        d["level"] = level_of(d["score"])
    out.sort(key=lambda x: (-x["score"], -x["people"], x["department"]))
    return out


def _trend(camps, rows, when) -> list[dict]:
    by: dict[int, list] = {}
    for t in rows:
        by.setdefault(t.campaign_id, []).append(t)
    out = []
    for cid, ts in by.items():
        c, n = camps[cid], len(ts)
        first = min(when(t) for t in ts)
        out.append({"id": cid, "name": c.name, "date": _iso(first), "status": c.status, "sent": n,
                    "open_rate": _rate(sum(t.opened for t in ts), n), "click_rate": _rate(sum(t.clicked for t in ts), n),
                    "submit_rate": _rate(sum(t.submitted for t in ts), n), "report_rate": _rate(sum(t.reported for t in ts), n),
                    "clicked": sum(t.clicked for t in ts), "submitted": sum(t.submitted for t in ts), "reported": sum(t.reported for t in ts)})
    out.sort(key=lambda x: (x["date"] or "", x["id"]))
    return out


async def build(db) -> dict:
    """Everything the Reports page, the dashboard and the exports show, from one pass over the sent e-mails."""
    camps, rows, when = await _load(db)
    people = _people(camps, rows, when)
    depts = _departments(people)
    trend = _trend(camps, rows, when)
    dist = {lv: sum(1 for p in people if p["level"] == lv) for lv in LEVELS}
    org = int(round(sum(p["score"] for p in people) / len(people))) if people else None
    last, prev = (trend[-1] if trend else None), (trend[-2] if len(trend) > 1 else None)
    sent = len(rows)
    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "people": len(people), "campaigns": len(trend), "emails_sent": sent,
        "score": org, "level": level_of(org) if org is not None else None, "distribution": dist,
        "click_rate": _rate(sum(t.clicked for t in rows), sent), "submit_rate": _rate(sum(t.submitted for t in rows), sent),
        "report_rate": _rate(sum(t.reported for t in rows), sent), "open_rate": _rate(sum(t.opened for t in rows), sent),
        "repeat_clickers": sum(1 for p in people if p["repeat_clicker"]),
        "never_clicked": sum(1 for p in people if p["clicked"] == 0),
        "reporters": sum(1 for p in people if p["reported"] > 0),
        "last_campaign": last, "previous_campaign": prev,
        # a falling click rate is the improvement; None until there are two campaigns to compare
        "click_rate_change": round(last["click_rate"] - prev["click_rate"], 1) if last and prev else None,
        "report_rate_change": round(last["report_rate"] - prev["report_rate"], 1) if last and prev else None,
        "riskiest_department": depts[0]["department"] if depts and depts[0]["score"] > 0 else None,
        "method": METHOD,
    }
    return {"summary": summary, "people": people, "departments": depts, "trend": trend}


def filter_people(people: list[dict], q: str = "", department: str = "", level: str = "", repeat: bool = False) -> list[dict]:
    q = (q or "").strip().lower()
    out = []
    for p in people:
        if q and q not in p["email"] and q not in (p["name"] or "").lower():
            continue
        if department and p["department"] != department:
            continue
        if level and p["level"] != level:
            continue
        if repeat and not p["repeat_clicker"]:
            continue
        out.append(p)
    return out


# ── exports ──────────────────────────────────────────────────────────────────
PEOPLE_HEAD = ["Email", "Name", "Department", "Risk score", "Risk level", "Change since previous", "Simulations",
               "Clicked", "Would submit", "Reported", "Repeat clicker", "Last result", "Last campaign", "Last sent"]


def _people_rows(people: list[dict]) -> list[list]:
    return [[p["email"], p["name"], p["department"], p["score"], p["level"].capitalize(),
             "" if p["change"] is None else p["change"], p["simulations"], p["clicked"], p["submitted"], p["reported"],
             "yes" if p["repeat_clicker"] else "no", OUTCOME_LABEL.get(p["last_outcome"], p["last_outcome"]),
             p["last_campaign"], (p["last_at"] or "")[:10]] for p in people]


def _dept_rows(depts: list[dict]) -> list[list]:
    return [["Department", "People", "Risk score", "Risk level", "High", "Medium", "Low", "Click rate %", "Submit rate %",
             "Report rate %", "Repeat clickers"]] + [
        [d["department"], d["people"], d["score"], d["level"].capitalize(), d["high"], d["medium"], d["low"], d["click_rate"],
         d["submit_rate"], d["report_rate"], d["repeat_clickers"]] for d in depts]


def _trend_rows(trend: list[dict]) -> list[list]:
    return [["Campaign", "First sent", "E-mails sent", "Open rate %", "Click rate %", "Submit rate %", "Report rate %"]] + [
        [t["name"], (t["date"] or "")[:10], t["sent"], t["open_rate"], t["click_rate"], t["submit_rate"], t["report_rate"]] for t in trend]


def _summary_rows(s: dict) -> list[list]:
    d = s["distribution"]
    return [["Measure", "Value"],
            ["Generated (UTC)", s["generated_at"][:16].replace("T", " ")],
            ["Organisation risk score", "" if s["score"] is None else s["score"]],
            ["People measured", s["people"]], ["Campaigns", s["campaigns"]], ["E-mails sent", s["emails_sent"]],
            ["High risk people", d["high"]], ["Medium risk people", d["medium"]], ["Low risk people", d["low"]],
            ["Click rate %", s["click_rate"]], ["Submit rate %", s["submit_rate"]], ["Report rate %", s["report_rate"]],
            ["Repeat clickers", s["repeat_clickers"]], ["People who reported at least once", s["reporters"]],
            ["How the score is calculated", s["method"]]]


def _csv_safe(v):
    """A cell that starts with = + - @ is run as a formula by spreadsheet programs: neutralise it."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


def to_csv(rows: list[list]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    for r in rows:
        w.writerow([_csv_safe(c) for c in r])
    return ("﻿" + buf.getvalue()).encode("utf-8")           # the BOM makes Excel read UTF-8 names correctly


def people_csv(rep: dict, people: Optional[list] = None) -> bytes:
    return to_csv([PEOPLE_HEAD] + _people_rows(rep["people"] if people is None else people))


def workbook(rep: dict) -> bytes:
    from utils import xlsx_lite
    return xlsx_lite.write({"Summary": _summary_rows(rep["summary"]), "People": [PEOPLE_HEAD] + _people_rows(rep["people"]),
                            "Departments": _dept_rows(rep["departments"]), "Campaigns": _trend_rows(rep["trend"])})


def campaign_rows(res: dict) -> list[list]:
    """The per-recipient results of one campaign (from service.results) as export rows."""
    lab = {**OUTCOME_LABEL, "not_sent": "Not sent", "waiting": "Waiting to send"}
    yn = lambda b: "yes" if b else "no"                      # noqa: E731
    return [["Email", "Name", "Department", "E-mail status", "Opened", "Clicked", "Would submit", "Reported", "Outcome", "Not sent because"]] + [
        [t["email"], t["name"], t.get("department") or "", t["status"], yn(t["opened"]), yn(t["clicked"]), yn(t["submitted"]),
         yn(t["reported"]), lab.get(t["outcome"], t["outcome"]), t.get("send_error") or ""] for t in res.get("targets") or []]


def build_pdf(rep: dict, organisation: str = "") -> bytes:
    """The executive report: where the organisation stands, the trend, the departments, the people to coach first."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    NAVY, LINE, SOFT = colors.HexColor("#0f2447"), colors.HexColor("#c9d3e3"), colors.HexColor("#f0f5ff")
    LV = {"high": colors.HexColor("#b4382a"), "medium": colors.HexColor("#8a5a00"), "low": colors.HexColor("#1e7a4c")}
    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Title"], fontSize=20, leading=24, textColor=NAVY, alignment=0, spaceAfter=2)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=12.5, leading=16, textColor=NAVY, spaceBefore=12, spaceAfter=5)
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9.5, leading=13.5)
    small = ParagraphStyle("s", parent=body, fontSize=8, leading=11, textColor=colors.HexColor("#4a5b78"))
    cell = ParagraphStyle("c", parent=body, fontSize=8.5, leading=11)
    s = rep["summary"]

    def P(t, st=cell):
        return Paragraph(escape(str(t if t is not None else "")), st)

    def table(rows, widths, levels_col=None):
        data = [[P(c, ParagraphStyle("th", parent=cell, textColor=colors.white, fontName="Helvetica-Bold")) for c in rows[0]]]
        data += [[P(c) for c in r] for r in rows[1:]]
        t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1)
        st = [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), 0.3, LINE),
              ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, SOFT]), ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
        if levels_col is not None:
            for i, r in enumerate(rows[1:], 1):
                c = LV.get(str(r[levels_col]).lower())
                if c:
                    st.append(("TEXTCOLOR", (levels_col, i), (levels_col, i), c))
        t.setStyle(TableStyle(st))
        return t

    el = [Paragraph("Phishing simulation — executive report", h1),
          Paragraph(escape(f"{organisation + ' · ' if organisation else ''}generated {s['generated_at'][:16].replace('T', ' ')} UTC"), small), Spacer(1, 8)]
    if not s["people"]:
        el.append(Paragraph("No simulated e-mail has been sent yet, so there is nothing to report. Run a campaign first.", body))
    else:
        d = s["distribution"]
        chg = s["click_rate_change"]
        moved = ("" if chg is None else f" Between the last two campaigns the click rate {'fell' if chg < 0 else 'rose' if chg > 0 else 'did not change'}"
                 + (f" by {abs(chg)} percentage points" if chg else "") + ".")
        el.append(Paragraph(escape(
            f"Across {s['campaigns']} campaign(s) and {s['emails_sent']} simulated e-mail(s) sent to {s['people']} people, the organisation's "
            f"risk score is {s['score']} of 100 ({s['level']}). {d['high']} people are high risk, {d['medium']} medium and {d['low']} low. "
            f"{s['click_rate']}% of e-mails were clicked, {s['submit_rate']}% led to a password being submitted on the practice page, and "
            f"{s['report_rate']}% were reported.{moved}"), body))
        el += [Spacer(1, 6), table([["Risk score", "High risk", "Medium", "Low", "Click rate", "Submit rate", "Report rate", "Repeat clickers"],
                                    [f"{s['score']} / 100", d["high"], d["medium"], d["low"], f"{s['click_rate']}%", f"{s['submit_rate']}%",
                                     f"{s['report_rate']}%", s["repeat_clickers"]]], [22, 21, 21, 21, 22, 23, 23, 21])]
        el += [Paragraph("Trend across campaigns", h2), table(_trend_rows(rep["trend"][-12:]), [58, 22, 22, 18, 18, 18, 18])]
        el += [Paragraph("Departments, riskiest first", h2),
               table([r[:4] + r[7:] for r in _dept_rows(rep["departments"][:20])], [50, 14, 18, 20, 18, 18, 18, 18], levels_col=3)]
        top = [p for p in rep["people"] if p["score"] > 0][:25]
        el.append(Paragraph("People to coach first", h2))
        if top:
            el.append(table([["Person", "Department", "Score", "Level", "Sent", "Clicks", "Submits", "Reports"]] + [
                [f"{p['name']} <{p['email']}>" if p["name"] else p["email"], p["department"], p["score"], p["level"].capitalize(),
                 p["simulations"], p["clicked"], p["submitted"], p["reported"]] for p in top], [58, 32, 14, 16, 12, 13, 15, 14], levels_col=3))
        else:
            el.append(Paragraph("Nobody has a risk score above 0.", body))
        el += [Paragraph("How the score is calculated", h2), Paragraph(escape(s["method"]), body), Spacer(1, 6),
               Paragraph("“Would submit” means the person pressed Sign in on the practice page. No password was read, sent or stored: "
                         "the page discards what is typed, and RADIS records only that a submission happened.", small)]

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#4a5b78"))
        canvas.drawString(18 * mm, 10 * mm, "RADIS · Phishing simulation · confidential: names individual employees")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
                      title="Phishing simulation — executive report", author="RADIS").build(el, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
