"""Scheduled reports runner (v8.8).

A schedule (scheduled_reports) names a report type, a cadence (daily / weekly on
a weekday / monthly on a day 1–28) at a local time in an IANA time zone, email
recipients, saved communication channels (Administration → Messages: email,
Outlook, Slack, Teams, Discord, Telegram rows) and optionally the sender
account (channel_accounts: Gmail / Outlook 365 / Teams Graph). Without a sender
account, email goes out through the server's .env sender (GMAIL_* / OUTLOOK_*).

Every POLL seconds the runner claims due schedules atomically (UPDATE … WHERE
next_run_at = <old> RETURNING), so two API workers never send the same run
twice, generates the PDF with the existing generators, delivers it, and records
a scheduled_report_runs row (status ok | partial | failed, per-target results,
the PDF itself for download). Errors are recorded and never stop the loop.

What each channel receives: email, Discord and Telegram get the PDF attached;
Slack and Teams webhooks cannot carry files, so they get the summary text and
the name of the report to open in the console.
"""
from __future__ import annotations

import asyncio
import re
from datetime import datetime, timedelta, timezone, date, time as dtime
from typing import Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import select, update, delete, desc

from core.settings import settings
from db.db import get_async_session
from models.compliance_model import ScheduledReports, ScheduledReportRuns

REPORT_TYPES = {
    "rbi": {"label": "RBI cyber security & IT governance (evidence report)", "framework": "rbi"},
    "compliance": {"label": "Compliance summary — all frameworks", "framework": "all"},
    "dpdp": {"label": "DPDP Act security safeguards", "framework": "dpdp"},
    "soc2": {"label": "SOC 2 fleet evidence (auth, file, network, process, USB)"},
    "os_compliance": {"label": "OS-level compliance (benchmark score per agent, failed controls, remediation)"},   # v9.1
    "identity": {"label": "Identity — Active Directory hygiene, PAM posture, Entra ID, identity alerts"},   # v9.1.1
    "cloud_cost": {"label": "Cloud cost delta report (this period vs the previous, with the why per line)"},      # v9.2
    "vulnerabilities": {"label": "Vulnerabilities — fleet, site or group (open CVEs, KEV, hosts, missing patches)"},   # v9.3
    "weblogic": {"label": "WebLogic — servers, requests, slowest requests, stuck threads, server-log errors with their meaning"},   # v9.11.0
}
CADENCES = ("daily", "weekly", "monthly")
WINDOW_DAYS = {"daily": 1, "weekly": 7, "monthly": 30}
KEEP_RUNS = 30
_TIME = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# ═══════════════════════════════ next run time ═════════════════════════════════
def _zone(name: str) -> ZoneInfo:
    try:
        return ZoneInfo(name or "UTC")
    except (ZoneInfoNotFoundError, ValueError):
        return ZoneInfo("UTC")


def compute_next_run(cadence: str, run_time: Optional[str], tz: str, after: datetime,
                     day_of_week: Optional[int] = None, day_of_month: Optional[int] = None) -> datetime:
    """First run strictly after `after` (aware), returned in UTC."""
    z = _zone(tz)
    m = _TIME.match(run_time or "07:00") or _TIME.match("07:00")
    hh, mm = int(m.group(1)), int(m.group(2))
    local = after.astimezone(z)
    d = local.date()
    for _ in range(0, 800):
        ok = (cadence == "daily"
              or (cadence == "weekly" and d.weekday() == (day_of_week if day_of_week is not None else 0) % 7)
              or (cadence == "monthly" and d.day == min(max(day_of_month or 1, 1), 28)))
        if ok:
            cand = datetime.combine(d, dtime(hh, mm), tzinfo=z)
            if cand > after:
                return cand.astimezone(timezone.utc)
        d = d + timedelta(days=1)
    raise ValueError("could not compute the next run")


def cron_of(s) -> str:
    """The equivalent 5-field cron (informational; the runner uses the fields)."""
    m = _TIME.match(s.run_time or "07:00") or _TIME.match("07:00")
    hh, mm = int(m.group(1)), int(m.group(2))
    if s.cadence == "weekly":
        return f"{mm} {hh} * * {((s.day_of_week or 0) + 1) % 7}"
    if s.cadence == "monthly":
        return f"{mm} {hh} {s.day_of_month or 1} * *"
    return f"{mm} {hh} * * *"


def schedule_next(s, after: Optional[datetime] = None) -> datetime:
    return compute_next_run(s.cadence, s.run_time, s.timezone, after or datetime.now(timezone.utc),
                            s.day_of_week, s.day_of_month)


# ═════════════════════════════════ generation ══════════════════════════════════
async def generate(db, s) -> tuple[bytes, str, str]:
    """(pdf bytes, file name, summary text) for one schedule."""
    rtype = s.report_type if s.report_type in REPORT_TYPES else "compliance"
    stamp = datetime.now(_zone(s.timezone)).strftime("%Y%m%d-%H%M")
    if rtype == "soc2":
        return await _soc2(db, s, stamp)
    if rtype == "identity":                                        # v9.1.1
        from identity.report import build_report as id_build, build_pdf as id_pdf, summary_text as id_text
        rep = await id_build(db, (s.filters or {}).get("domain") if isinstance(s.filters, dict) else None, WINDOW_DAYS.get(s.cadence, 30))
        return id_pdf(rep), f"guardlynx-identity-{stamp}.pdf", id_text(rep)
    if rtype == "cloud_cost":                                      # v9.2; v9.6.6: daily → yesterday vs the day before, weekly → 7 d, monthly → month
        from cloudmon import cost_report
        rep = await cost_report.build_for_schedule(db, s.cadence, s.filters)   # v9.6.6: filters {account, services, by, period}
        return cost_report.build_pdf(rep), f"guardlynx-cloud-cost-delta-{stamp}.pdf", cost_report.summary_text(rep)
    if rtype == "vulnerabilities":                                 # v9.3: filters {site, group, os, severity, kev}
        from vuln.report import build_report as vu_build, build_pdf as vu_pdf, summary_text as vu_text
        rep = await vu_build(db, s.filters if isinstance(s.filters, dict) else None)
        return vu_pdf(rep), f"guardlynx-vulnerabilities-{stamp}.pdf", vu_text(rep)
    if rtype == "weblogic":                                        # v9.11.0: filters {agent}; daily = 24 h, weekly = 7 d, monthly = 30 d
        from apm import wls_report
        rep = await wls_report.build_report(db, 24 * WINDOW_DAYS.get(s.cadence, 1), (s.filters or {}).get("agent") if isinstance(s.filters, dict) else None)
        return wls_report.build_pdf(rep), f"guardlynx-weblogic-{stamp}.pdf", wls_report.summary_text(rep)
    if rtype == "os_compliance":                                   # v9.1
        from compliance.os_report import build_report as os_build, build_pdf as os_pdf
        rep = await os_build(db, None, WINDOW_DAYS.get(s.cadence, 30))
        sm = rep["summary"]
        txt = (f"{rep['title']}\nFleet score {sm['fleet_score'] if sm['fleet_score'] is not None else '—'}% over {sm['judged']} of "
               f"{sm['agents']} agents; {sm['failed_checks']} failed check(s), {sm['failed_controls']} failing control(s)"
               + (f"; lowest {sm['lowest']} at {sm['lowest_score']}%" if sm.get('lowest') else "") + ".")
        return os_pdf(rep), f"guardlynx-os-compliance-{stamp}.pdf", txt
    from compliance.report import build_report, build_pdf
    rep = await build_report(db, REPORT_TYPES[rtype]["framework"])
    pdf = build_pdf(rep, detail=rtype != "compliance")
    sm = rep["summary"]
    text = (f"{rep['title']}\n"
            f"Automated controls: {sm['auto_pass']} pass, {sm['auto_partial']} partial, {sm['auto_fail']} fail, "
            f"{sm['auto_not_assessed']} without data (of {sm['automated']}). "
            f"Manual controls: {sm['manual_attested']} attested, {sm['manual_missing']} need evidence.\n"
            f"Coverage: {rep['scope']['agents_with_posture']} of {rep['scope']['agents']} agents sent posture; "
            f"{len(rep['coverage_gaps'])} coverage gap(s).\n"
            f"Evaluated {(rep.get('evaluated_at') or 'never')[:16].replace('T', ' ')} UTC.")
    return pdf, f"guardlynx-{rtype}-{stamp}.pdf", text


async def _soc2(db, s, stamp) -> tuple[bytes, str, str]:
    from models.agent_model import Agents
    from schemas.v1.soc2_pdf_report import build_fleet_soc2_pdf
    from api.v1.agent_report_api import (soc2_auth_report, soc2_file_report, soc2_network_report,
                                         soc2_process_report, soc2_usb_report)
    days = WINDOW_DAYS.get(s.cadence, 7)
    b = datetime.now(timezone.utc)
    a = b - timedelta(days=days)
    agents = (await db.execute(select(Agents).order_by(Agents.agent_name))).scalars().all()
    if not agents:
        raise RuntimeError("no agents enrolled — the SOC 2 report has nothing to cover")
    data = []
    for ag in agents:
        reports = {}
        for key, fn in (("auth", soc2_auth_report), ("file", soc2_file_report), ("network", soc2_network_report),
                        ("process", soc2_process_report), ("usb", soc2_usb_report)):
            try:
                res = await fn(from_dt=a, to_dt=b, agent_name=[ag.agent_name], bucket="day" if days > 1 else "hour",
                               db=db, _claims={"role": "system"})
                reports[key] = getattr(res, "data", None)
            except Exception as e:                                       # noqa: BLE001
                reports[key] = None
                print(f"[reports] SOC2 {key} for {ag.agent_name} failed: {e}")
        data.append({"agent": {c.name: getattr(ag, c.name) for c in ag.__table__.columns}, "reports": reports})
    pdf = build_fleet_soc2_pdf(agents_data=data, window={"start": a.strftime("%Y-%m-%d %H:%M"), "end": b.strftime("%Y-%m-%d %H:%M")})
    return pdf, f"guardlynx-soc2-{stamp}.pdf", f"SOC 2 fleet evidence report for {len(agents)} agent(s), last {days} day(s)."


# ══════════════════════════════════ delivery ═══════════════════════════════════
TYPE_KIND = {"email": "email", "gmail": "email", "outlook": "email", "slack": "slack", "teams": "teams",
             "microsoft teams": "teams", "discord": "discord", "telegram": "telegram"}


def _is_webhook(url: str) -> bool:
    u = (url or "").lower()
    return u.startswith("http") and any(x in u for x in ("webhook", "logic.azure.com", "powerautomate", "powerplatform"))


async def _sender_account(db, account_id):
    if not account_id:
        return None, None
    from models.channel_account_model import ChannelAccount
    from api.v1.channel_account_api import _decrypt
    acc = await db.get(ChannelAccount, account_id)
    if not acc or not acc.is_active:
        raise RuntimeError(f"sender account #{account_id} not found or inactive")
    return acc, _decrypt(acc.credentials_enc)


async def _send_email(acc, creds, to: str, subject: str, body: str, pdf: bytes, fname: str) -> None:
    import notifier
    import channel_providers as providers
    if acc is not None and acc.channel_type in providers.SEND_WITH_ATTACHMENT and acc.channel_type in ("gmail", "outlook365"):
        await providers.SEND_WITH_ATTACHMENT[acc.channel_type](creds, to, subject, body, pdf, fname)
    elif notifier.gmail_ready():
        await notifier.send_gmail(to, subject, body, pdf, fname)
    elif notifier.outlook_ready():
        await notifier.send_outlook(to, subject, body, pdf, fname)
    else:
        raise RuntimeError("no email sender: choose a Gmail / Outlook 365 sender account (Administration → Messages) "
                           "or set GMAIL_USER/GMAIL_APP_PASSWORD or OUTLOOK_USER/OUTLOOK_PASSWORD")


async def deliver(db, s, pdf: bytes, fname: str, subject: str, body: str) -> list[dict]:
    import notifier
    import channel_providers as providers
    from models.user_model import CommunicationChannel
    out: list[dict] = []
    try:
        acc, creds = await _sender_account(db, s.sender_account_id)
    except Exception as e:                                               # noqa: BLE001
        acc, creds = None, None
        out.append({"channel": "sender", "target": f"account #{s.sender_account_id}", "status": "failed", "error": str(e)})

    targets: list[tuple[str, str, str]] = [("email", r.strip(), "recipient") for r in (s.recipients or []) if r and r.strip()]
    ids = [int(i) for i in (s.channel_ids or []) if str(i).isdigit()]
    if ids:
        rows = (await db.execute(select(CommunicationChannel).where(CommunicationChannel.id.in_(ids)))).scalars().all()
        found = {r.id for r in rows}
        for i in ids:
            if i not in found:
                out.append({"channel": "channel", "target": f"#{i}", "status": "failed", "error": "saved channel was deleted"})
        for r in rows:
            targets.append((TYPE_KIND.get((r.type or "").lower(), (r.type or "").lower()), r.value, r.name))

    text = f"{subject}\n\n{body}"
    note = f"\n\nThe PDF ({fname}) is attached to the email copy and kept in RADIS → Administration → Policies → Scheduled reports."
    seen = set()
    for kind, value, label in targets:
        if (kind, value) in seen:
            continue
        seen.add((kind, value))
        entry = {"channel": kind, "target": label if label != "recipient" else value, "status": "ok", "error": None}
        try:
            if kind == "email":
                if not EMAIL_RE.match(value or ""):
                    raise RuntimeError("not an email address")
                await _send_email(acc, creds, value, subject, body, pdf, fname)
                entry["attached"] = True
            elif kind == "slack":
                await notifier.send_slack(value, f"*{subject}*\n{body}{note}")
            elif kind == "teams":
                if _is_webhook(value):
                    await notifier.send_teams(value, text + note)
                elif acc is not None and acc.channel_type == "teams":
                    await providers.send_teams(creds, value, subject, body + note)
                else:
                    await notifier.send_teams_graph(value, text + note)
            elif kind == "discord":
                await notifier.send_discord(value, text[:1900], pdf, fname)
                entry["attached"] = True
            elif kind == "telegram":
                await notifier.send_telegram(value, text, pdf, fname)
                entry["attached"] = True
            else:
                raise RuntimeError(f"channel type '{kind}' cannot receive reports (use email, Slack, Teams, Discord or Telegram)")
        except Exception as e:                                           # noqa: BLE001
            entry.update({"status": "failed", "error": str(e)[:300]})
        out.append(entry)
    if not targets:
        out.append({"channel": "-", "target": "-", "status": "failed", "error": "no recipients or channels configured"})
    return out


# ════════════════════════════════════ run ══════════════════════════════════════
async def run_schedule(schedule_id: int, trigger: str = "scheduled", user: Optional[str] = None) -> dict:
    """Generate and deliver one schedule now; records and returns the run. Never raises."""
    async with get_async_session() as db:
        s = await db.get(ScheduledReports, schedule_id)
        if s is None:
            return {"status": "failed", "error": "schedule not found"}
        run = ScheduledReportRuns(schedule_id=s.id, trigger=trigger, status="running", triggered_by=user,
                                  started_at=datetime.now(timezone.utc))
        db.add(run)
        await db.commit()
        await db.refresh(run)
        try:
            pdf, fname, summary = await generate(db, s)
            run.file_name, run.file_size, run.file_data = fname, len(pdf), pdf
            subject = f"[RADIS] {s.name} — {datetime.now(_zone(s.timezone)).strftime('%d %b %Y %H:%M')} ({s.timezone})"
            deliveries = await deliver(db, s, pdf, fname, subject, summary)
            ok = [d for d in deliveries if d["status"] == "ok"]
            bad = [d for d in deliveries if d["status"] != "ok"]
            run.deliveries = deliveries
            run.status = "ok" if ok and not bad else "partial" if ok else "failed"
            run.error = "; ".join(f"{d['channel']} {d['target']}: {d['error']}" for d in bad)[:2000] or None
        except Exception as e:                                           # noqa: BLE001
            run.status, run.error = "failed", f"report generation failed: {e}"[:2000]
            run.deliveries = run.deliveries or []
        run.finished_at = datetime.now(timezone.utc)
        s.last_run_at = run.started_at
        s.last_status = run.status
        s.last_error = (run.error or "")[:255] or None
        await db.commit()
        # keep the newest KEEP_RUNS runs per schedule
        old = (await db.execute(select(ScheduledReportRuns.id).where(ScheduledReportRuns.schedule_id == s.id)
                                .order_by(desc(ScheduledReportRuns.started_at)).offset(KEEP_RUNS))).scalars().all()
        if old:
            await db.execute(delete(ScheduledReportRuns).where(ScheduledReportRuns.id.in_(old)))
            await db.commit()
        print(f"[reports] '{s.name}' ({trigger}) → {run.status}" + (f": {run.error}" if run.error else ""))
        return run_dict(run)


def run_dict(r, with_file: bool = False) -> dict:
    return {"id": r.id, "schedule_id": r.schedule_id, "trigger": r.trigger, "status": r.status,
            "started_at": r.started_at.isoformat() if r.started_at else None,
            "finished_at": r.finished_at.isoformat() if r.finished_at else None,
            "error": r.error, "deliveries": r.deliveries or [], "file_name": r.file_name,
            "file_size": r.file_size, "triggered_by": r.triggered_by}


async def run_due(now: Optional[datetime] = None) -> list[dict]:
    """Run every enabled schedule whose next_run_at has passed (claimed atomically)."""
    now = now or datetime.now(timezone.utc)
    async with get_async_session() as db:
        rows = (await db.execute(select(ScheduledReports).where(ScheduledReports.enabled.is_(True)))).scalars().all()
        due = []
        for s in rows:
            if s.next_run_at is None:
                s.next_run_at = schedule_next(s, now)
                continue
            if s.next_run_at <= now:
                nxt = schedule_next(s, now)
                claimed = (await db.execute(update(ScheduledReports)
                                            .where(ScheduledReports.id == s.id, ScheduledReports.next_run_at == s.next_run_at)
                                            .values(next_run_at=nxt).returning(ScheduledReports.id))).scalar()
                if claimed:
                    due.append(s.id)
        await db.commit()
    out = []
    for sid in due:
        out.append(await run_schedule(sid, "scheduled"))
    return out


async def run_loop() -> None:
    """Background loop started from main.py's lifespan."""
    await asyncio.sleep(10)
    while True:
        try:
            await run_due()
        except asyncio.CancelledError:
            raise
        except Exception as e:                                           # noqa: BLE001
            print(f"[reports] scheduler cycle failed: {e!r}")
        await asyncio.sleep(max(10, settings.scheduled_reports_poll_seconds))
