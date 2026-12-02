"""Scheduled-report runner end to end against PostgreSQL, with the outbound
SMTP and webhook layers captured (nothing leaves the machine):

  a schedule due now → run_due() claims it → the RBI evidence PDF is generated →
  emailed with the PDF attached (smtplib captured) and posted to a Slack and a
  Teams webhook (httpx captured) → a run is recorded → next_run_at moves on and a
  second cycle does not send again. A failing channel makes the run "partial".

    COMPLIANCE_IT_DB=1 DB_NAME=s88_compliance ... python -m pytest tests/test_report_scheduler.py -v
"""
import asyncio
import email
import os
import sys
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.skipif(os.getenv("COMPLIANCE_IT_DB") != "1", reason="needs a scratch PostgreSQL (COMPLIANCE_IT_DB=1)")

SENT_MAIL: list = []
POSTS: list = []


class FakeSMTP:
    def __init__(self, host, port, timeout=None):
        self.host = host

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self, context=None):
        pass

    def login(self, user, password):
        assert user == "reports@bank.example"

    def send_message(self, msg):
        SENT_MAIL.append((self.host, msg.as_bytes()))


def _handler(request: httpx.Request) -> httpx.Response:
    POSTS.append((str(request.url), request.content))
    if "broken" in str(request.url):
        return httpx.Response(500, text="boom")
    return httpx.Response(200, text="ok")


_RealClient = httpx.AsyncClient


class FakeClient(_RealClient):
    def __init__(self, *a, **kw):
        kw["transport"] = httpx.MockTransport(_handler)
        super().__init__(*a, **kw)


def test_due_schedule_runs_and_delivers(monkeypatch):
    import smtplib
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)
    monkeypatch.setenv("GMAIL_USER", "reports@bank.example")
    monkeypatch.setenv("GMAIL_APP_PASSWORD", "app-pass")

    from sqlalchemy import delete, select
    from db.db import get_async_session, create_db_and_tables
    from compliance import scheduler, evidence
    from models.compliance_model import ScheduledReports, ScheduledReportRuns
    from models.user_model import CommunicationChannel

    async def go():
        from db.db import async_engine
        await async_engine.dispose()       # pooled connections belong to an earlier test's loop
        await create_db_and_tables()
        await evidence.evaluate("test")
        async with get_async_session() as db:
            await db.execute(delete(ScheduledReports).where(ScheduledReports.name.like("it-sched-%")))
            await db.execute(delete(CommunicationChannel).where(CommunicationChannel.name.like("it-sched-%")))
            slack = CommunicationChannel(name="it-sched-slack", type="slack", value="https://hooks.slack.com/services/T/B/x")
            teams = CommunicationChannel(name="it-sched-teams", type="teams",
                                         value="https://bank.webhook.office.com/webhookb2/abc")
            broken = CommunicationChannel(name="it-sched-broken", type="slack", value="https://hooks.slack.com/broken")
            db.add_all([slack, teams, broken])
            await db.flush()
            due = ScheduledReports(name="it-sched-rbi", report_type="rbi", cadence="daily", run_time="07:00",
                                   timezone="Asia/Kolkata", format="pdf", recipients=["ciso@bank.example"],
                                   channel_ids=[slack.id, teams.id], channels=["email", "slack", "teams"], enabled=True,
                                   # due one hour from now: a running API's own scheduler loop leaves it
                                   # alone, the test runs the cycle "two hours later" (run_due(now=...))
                                   next_run_at=datetime.now(timezone.utc) + timedelta(hours=1), created_by="test")
            later = ScheduledReports(name="it-sched-later", report_type="compliance", cadence="weekly", run_time="07:00",
                                     day_of_week=0, timezone="UTC", format="pdf", recipients=["x@bank.example"],
                                     channel_ids=[broken.id], enabled=True,
                                     next_run_at=datetime.now(timezone.utc) + timedelta(days=3), created_by="test")
            later_now = datetime.now(timezone.utc) + timedelta(hours=2)
            db.add_all([due, later])
            await db.commit()
            ids = (due.id, later.id, broken.id)

        runs = await scheduler.run_due(now=later_now)
        mine = [r for r in runs if r["schedule_id"] == ids[0]]
        assert len(mine) == 1 and not [r for r in runs if r["schedule_id"] == ids[1]]
        run = mine[0]
        assert run["status"] == "ok", run
        assert {(d["channel"], d["status"]) for d in run["deliveries"]} == {("email", "ok"), ("slack", "ok"), ("teams", "ok")}

        # the email carried the generated PDF
        host, raw = SENT_MAIL[-1]
        assert host == "smtp.gmail.com"
        msg = email.message_from_bytes(raw)
        assert msg["To"] == "ciso@bank.example" and "it-sched-rbi" in msg["Subject"]
        pdfs = [p for p in msg.walk() if p.get_content_type() == "application/pdf"]
        assert pdfs and pdfs[0].get_payload(decode=True).startswith(b"%PDF")
        assert pdfs[0].get_filename().startswith("guardlynx-rbi-")
        # Slack and Teams got the summary text
        urls = [u for u, _ in POSTS]
        assert any("hooks.slack.com/services" in u for u in urls) and any("webhook.office.com" in u for u in urls)
        assert b"Automated controls" in [c for u, c in POSTS if "slack" in u][-1]

        async with get_async_session() as db:
            s = await db.get(ScheduledReports, ids[0])
            assert s.last_status == "ok" and s.next_run_at > later_now
            stored = (await db.execute(select(ScheduledReportRuns).where(ScheduledReportRuns.schedule_id == ids[0]))).scalars().all()
            assert len(stored) == 1 and bytes(stored[0].file_data).startswith(b"%PDF")

        # nothing due any more: a second cycle sends nothing
        n_mail = len(SENT_MAIL)
        assert [r for r in await scheduler.run_due(now=later_now) if r["schedule_id"] == ids[0]] == []
        assert len(SENT_MAIL) == n_mail

        # Run now on the other schedule: one target fails → partial, error recorded
        r2 = await scheduler.run_schedule(ids[1], "manual", "tester@bank.example")
        assert r2["status"] == "partial" and "slack" in r2["error"] and "500" in r2["error"]

        async with get_async_session() as db:
            await db.execute(delete(ScheduledReports).where(ScheduledReports.name.like("it-sched-%")))
            await db.execute(delete(CommunicationChannel).where(CommunicationChannel.name.like("it-sched-%")))
            await db.commit()

    asyncio.run(go())


def test_no_sender_fails_with_instructions(monkeypatch):
    monkeypatch.delenv("GMAIL_USER", raising=False)
    monkeypatch.delenv("OUTLOOK_USER", raising=False)
    from compliance import scheduler

    async def go():
        with pytest.raises(RuntimeError, match="no email sender"):
            await scheduler._send_email(None, None, "a@b.example", "s", "b", b"%PDF", "r.pdf")
    asyncio.run(go())
