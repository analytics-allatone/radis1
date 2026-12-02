"""v9.23.0 - Phishing simulation: risk scoring and reports, scheduling with a spread and a sending window,
recurring programmes, and Excel without a library.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_phish9230.py -q
"""
import asyncio
import io
import os
import sys
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)
DB = os.getenv("WAF_IT_DB") == "1"

from phish import reports as R            # noqa: E402
from phish import schedule as SC          # noqa: E402
from utils import xlsx_lite as X          # noqa: E402
from tests.test_phish9210 import _tok     # noqa: E402

UTC = timezone.utc
IST = ZoneInfo("Asia/Kolkata")


# ── the risk score ────────────────────────────────────────────────────────────
def test_points_and_score_are_what_the_page_says():
    assert [R.points(*a) for a in ((True, True, True, False), (False, True, True, False), (False, False, True, False), (False, False, False, False))] == [100, 60, 10, 0]
    assert R.points(True, True, True, True) == 60 and R.points(False, True, True, True) == 20 and R.points(False, False, True, True) == 0
    assert R.score_of([]) == 0 and R.score_of([100]) == 100 and R.score_of([0, 100]) == 44        # newest first: (0*1.0 + 100*0.8) / 1.8
    assert R.score_of([60] * 9) == 60                                                               # only the last six count
    assert [R.level_of(x) for x in (50, 49, 20, 19, 0)] == ["high", "medium", "medium", "low", "low"]
    assert R.outcome(False, False, False, True) == "reported" and R.outcome(False, True, False, True) == "clicked"


# ── the send plan ─────────────────────────────────────────────────────────────
def test_send_plan_spreads_inside_the_window_and_skips_nights_and_weekends():
    fri_4pm = datetime(2026, 11, 27, 16, 0, tzinfo=IST)
    ts = SC.plan_times(4, fri_4pm, 240, 9, 17, True, "Asia/Kolkata")
    assert [t.astimezone(IST).strftime("%a %H:%M") for t in ts] == ["Fri 16:00", "Mon 09:00", "Mon 10:00", "Mon 11:00"]
    sat = datetime(2026, 11, 28, 12, 0, tzinfo=IST)                       # started on a Saturday: waits for Monday morning
    assert SC.plan_times(1, sat, 0, 9, 17, True, "Asia/Kolkata")[0].astimezone(IST).strftime("%a %H:%M") == "Mon 09:00"
    night = datetime(2026, 11, 26, 23, 30, tzinfo=IST)                    # after hours: the next morning
    assert SC.plan_times(1, night, 0, 9, 17, False, "Asia/Kolkata")[0].astimezone(IST).strftime("%a %H:%M") == "Fri 09:00"
    assert SC.plan_times(3, fri_4pm) == [fri_4pm] * 3                     # no spread, no window: all at once
    ts = SC.plan_times(3, fri_4pm, 120)                                   # spread only: evenly, around the clock
    assert [int((t - fri_4pm).total_seconds() // 60) for t in ts] == [0, 40, 80]
    assert SC.plan_times(0, fri_4pm) == []


def test_schedule_settings_are_checked_in_words():
    assert SC.clean(90, 9, 17, True, "Asia/Kolkata") == {"spread_minutes": 90, "window_start": 9, "window_end": 17, "weekdays_only": True, "timezone": "Asia/Kolkata"}
    for bad, say in (((0, 17, 9), "start before it ends"), ((-5,), "between 0 minutes"), ((0, None, None, False, "Mars/Phobos"), "not a time zone"), ((0, 9, None), "start hour and an end hour")):
        with pytest.raises(SC.ScheduleError) as e:
            SC.clean(*bad)
        assert say in str(e.value)
    assert SC.parse_when("2026-12-01T09:00:00+05:30").astimezone(UTC).hour == 3 and SC.parse_when("") is None
    with pytest.raises(SC.ScheduleError):
        SC.parse_when("next tuesday")
    jan31 = datetime(2026, 1, 31, 9, 0, tzinfo=IST)
    assert SC.next_run(jan31, "monthly", "Asia/Kolkata").astimezone(IST).strftime("%d %b %H:%M") == "28 Feb 09:00"   # shorter month
    assert SC.next_run(jan31, "quarterly", "Asia/Kolkata").astimezone(IST).strftime("%d %b") == "30 Apr"
    assert SC.next_run(jan31, "weekly").astimezone(IST).strftime("%d %b") == "07 Feb"


# ── Excel without a library ───────────────────────────────────────────────────
def test_xlsx_round_trip_and_bad_files():
    data = X.write({"People": [["Email", "Risk score"], ["a@acme.test", 60], ["=HYPERLINK(1)", 3.5], ["ü & <b>", None]], "Second/sheet": [["x"]]})
    assert zipfile.is_zipfile(io.BytesIO(data))
    assert X.read_rows(data) == [["Email", "Risk score"], ["a@acme.test", "60"], ["=HYPERLINK(1)", "3.5"], ["ü & <b>"]]
    xml = zipfile.ZipFile(io.BytesIO(data)).read("xl/worksheets/sheet1.xml").decode()
    assert "<f>" not in xml and 't="inlineStr"><is><t xml:space="preserve">=HYPERLINK(1)' in xml      # text, never a formula
    for bad in (b"not a zip", b"PK\x05\x06" + b"\0" * 18):
        with pytest.raises(X.XlsxError):
            X.read_rows(bad)
    assert R.to_csv([["=cmd", "+1", "ok", 5]]).decode("utf-8-sig").strip() == "'=cmd,'+1,ok,5"         # CSV injection neutralised


@pytest.mark.skipif(not DB, reason="needs PostgreSQL (WAF_IT_DB=1)")
def test_reports_scheduling_and_programmes_end_to_end():
    import httpx
    from unittest.mock import patch
    from sqlalchemy import delete, select

    sent_mail = []

    async def fake_send(creds, recipient, subject, html, from_name="", headers=None):
        sent_mail.append(recipient)

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from models.channel_account_model import ChannelAccount
        from models.phish_model import PhishAudiences, PhishRecipients, PhishCampaigns, PhishEvents, PhishTargets, PhishPrograms
        await create_db_and_tables()
        tag = uuid.uuid4().hex[:6]
        dom = f"acme-{tag}.test"
        A = _tok()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        made = {"aud": None, "acct": None, "camps": [], "prog": None}

        async def campaign(name, **extra):
            r = await c.post("/phish/campaigns", headers=A, json={"name": name, "audience_id": made["aud"], "template_id": tid,
                                                                  "landing_page_id": lid, "account_id": made["acct"], **extra})
            assert r.status_code == 200, r.text
            made["camps"].append(r.json()["data"]["id"])
            return r.json()["data"]["id"]

        async def targets(cid):
            async with get_async_session() as db:
                return (await db.execute(select(PhishTargets).where(PhishTargets.campaign_id == cid).order_by(PhishTargets.id))).scalars().all()

        try:
            async with get_async_session() as db:
                acct = ChannelAccount(label=f"Sim {tag}", channel_type="gmail", identifier=f"sim@{dom}", credentials_enc="x", is_verified=True, is_active=True)
                db.add(acct); await db.flush(); made["acct"] = acct.id; await db.commit()
            await c.put("/phish/settings", headers=A, json={"verified_domains": [dom], "public_base_url": "http://t/api/v1"})
            made["aud"] = (await c.post("/phish/audiences", headers=A, json={"name": f"Staff {tag}", "source": "upload"})).json()["data"]["id"]

            # ── an .xlsx upload is read without an Excel library on the server ──
            book = X.write({"Recipients": [["Email", "First name", "Last name", "Department"],
                                           [f"priya@{dom}", "Priya", "Sharma", "Finance"], [f"rahul@{dom}", "Rahul", "Mehta", "Sales"],
                                           [f"neha@{dom}", "Neha", "Gupta", "Finance"], ["outsider@gmail.com", "Out", "Sider", "X"]]})
            r = await c.post(f"/phish/audiences/{made['aud']}/upload", headers=A, files={"file": ("staff.xlsx", book, "application/octet-stream")})
            assert r.status_code == 200 and r.json()["data"]["added"] == 3 and "outsider@gmail.com" in r.json()["data"]["rejected"], r.text
            tid = (await c.get("/phish/templates", headers=A)).json()["data"]["templates"][0]["id"]
            tid2 = (await c.get("/phish/templates", headers=A)).json()["data"]["templates"][1]["id"]
            lid = (await c.get("/phish/landing-pages", headers=A)).json()["data"]["landing_pages"][0]["id"]

            with patch.dict("channel_providers.SEND_HTML", {"gmail": fake_send}), \
                 patch("api.v1.channel_account_api._decrypt", lambda s: {"email": f"sim@{dom}", "password": "p"}):

                # ══ scheduling ═══════════════════════════════════════════════════════
                r = await c.post("/phish/campaigns", headers=A, json={"name": "bad", "window_start": 17, "window_end": 9})
                assert r.status_code == 400 and "start before it ends" in r.text
                cid = await campaign(f"Sched {tag}", spread_minutes=120, window_start=9, window_end=17, weekdays_only=True, timezone="Asia/Kolkata")
                r = await c.post(f"/phish/campaigns/{cid}/schedule", headers=A, json={"start_at": "2020-01-01T09:00:00+05:30"})
                assert r.status_code == 400 and "in the future" in r.text
                when = datetime(2099, 11, 27, 16, 0, tzinfo=IST)                       # a Friday, 16:00 India time
                r = await c.post(f"/phish/campaigns/{cid}/schedule", headers=A, json={"start_at": when.isoformat()})
                assert r.status_code == 200 and r.json()["data"]["status"] == "scheduled", r.text
                assert "spread over 2 hour(s), only 09:00-17:00, Monday to Friday" in r.json()["message"]
                assert (await c.post(f"/phish/campaigns/{cid}/schedule", json={"start_at": when.isoformat()})).status_code in (401, 403)

                async with get_async_session() as db:
                    assert (await SC.tick(db, when - timedelta(minutes=1)))["started"] == []        # not yet
                    assert sent_mail == []
                    res = await SC.tick(db, when)                                                  # due: starts, sends what is due now
                    assert res["started"] == [cid] and res["sent"] == 1 and len(sent_mail) == 1
                ts = await targets(cid)
                assert [t.send_after.astimezone(IST).strftime("%a %H:%M") for t in ts] == ["Fri 16:00", "Fri 16:40", "Mon 09:20"]
                assert [t.status for t in ts] == ["sent", "pending", "pending"]
                res = (await c.get(f"/phish/campaigns/{cid}/results", headers=A)).json()["data"]
                assert res["campaign"]["status"] == "running" and res["schedule"]["waiting"] == 2 and res["funnel"]["waiting"] == 2
                assert res["schedule"]["next_at"] and "Monday to Friday" in res["schedule"]["description"]
                # "Send again" by a person does not jump the plan
                r = await c.post(f"/phish/campaigns/{cid}/send", headers=A)
                assert r.json()["data"]["sent"] == 0 and r.json()["data"]["planned"] == 2 and "planned time" in r.json()["message"]
                async with get_async_session() as db:
                    assert (await SC.tick(db, when + timedelta(minutes=41)))["sent"] == 1
                    assert (await SC.tick(db, when + timedelta(hours=3)))["sent"] == 0             # Friday evening: the window is closed
                    assert (await SC.tick(db, when + timedelta(days=3)))["sent"] == 1              # Monday: the last one
                assert len(sent_mail) == 3 and len(set(sent_mail)) == 3
                assert (await c.get(f"/phish/campaigns/{cid}", headers=A)).json()["data"]["status"] == "completed"

                # a scheduled start that cannot happen goes back to a draft with the reason - and is not retried in a loop
                cid_bad = await campaign(f"Blocked {tag}")
                assert (await c.post(f"/phish/campaigns/{cid_bad}/schedule", headers=A, json={"start_at": when.isoformat()})).status_code == 200
                assert (await c.post(f"/phish/campaigns/{cid_bad}/unschedule", headers=A)).json()["data"]["status"] == "draft"
                assert (await c.post(f"/phish/campaigns/{cid_bad}/unschedule", headers=A)).status_code == 400
                await c.post(f"/phish/campaigns/{cid_bad}/schedule", headers=A, json={"start_at": when.isoformat()})
                await c.put("/phish/settings", headers=A, json={"verified_domains": [f"other-{tag}.test"], "public_base_url": "http://t/api/v1"})
                async with get_async_session() as db:
                    res = await SC.tick(db, when)
                    assert res["failed_to_start"] == [cid_bad] and res["sent"] == 0
                    assert (await SC.tick(db, when))["failed_to_start"] == []                       # once, not on every pass
                d = (await c.get(f"/phish/campaigns/{cid_bad}", headers=A)).json()["data"]
                assert d["status"] == "draft" and "did not happen" in d["last_error"] and "outside your verified domains" in d["last_error"]
                await c.put("/phish/settings", headers=A, json={"verified_domains": [dom], "public_base_url": "http://t/api/v1"})

                # ══ recurring programme ══════════════════════════════════════════════
                body = {"name": f"Monthly {tag}", "audience_id": made["aud"], "template_ids": [tid, tid2], "landing_page_id": lid,
                        "account_id": made["acct"], "every": "monthly", "next_run_at": "2099-01-31T09:00:00+05:30", "timezone": "Asia/Kolkata"}
                assert (await c.post("/phish/programs", headers=A, json={**body, "every": "daily"})).status_code == 400
                assert (await c.post("/phish/programs", headers=A, json={**body, "template_ids": [999999]})).status_code == 400
                assert (await c.post("/phish/programs", json=body)).status_code in (401, 403)
                r = await c.post("/phish/programs", headers=A, json=body)
                assert r.status_code == 200 and "then every month" in r.json()["message"], r.text
                made["prog"] = pid = r.json()["data"]["id"]
                first = datetime(2099, 1, 31, 9, 0, tzinfo=IST)
                sent_mail.clear()
                async with get_async_session() as db:
                    res = await SC.tick(db, first)
                    assert [x["ok"] for x in res["programs"]] == [True] and res["sent"] == 3        # created, started and sent in one pass
                    made["camps"].append(res["programs"][0]["campaign_id"])
                    assert (await SC.tick(db, first + timedelta(hours=1)))["programs"] == []        # not twice
                    res2 = await SC.tick(db, datetime(2099, 2, 28, 9, 0, tzinfo=IST))               # the next month (shorter): 28 Feb
                    assert [x["ok"] for x in res2["programs"]] == [True]
                    made["camps"].append(res2["programs"][0]["campaign_id"])
                    c1, c2 = await db.get(PhishCampaigns, made["camps"][-2]), await db.get(PhishCampaigns, made["camps"][-1])
                    assert (c1.template_id, c2.template_id) == (tid, tid2) and c1.program_id == pid       # the template rotates
                    assert c1.name.startswith(f"Monthly {tag} · 31 Jan 2099")
                pv = (await c.get("/phish/programs", headers=A)).json()["data"]["programs"]
                me = next(x for x in pv if x["id"] == pid)
                assert me["runs"] == 2 and me["next_run_at"].startswith("2099-03-2") and me["every_label"] == "every month"
                r = await c.put(f"/phish/programs/{pid}", headers=A, json={**body, "enabled": False})
                assert r.status_code == 200 and "paused" in r.json()["message"]
                async with get_async_session() as db:
                    assert (await SC.tick(db, datetime(2100, 1, 1, tzinfo=UTC)))["programs"] == []   # paused: nothing

                # ══ risk scoring and reports ═════════════════════════════════════════
                # three campaigns were sent to everyone (the scheduled one, then two of the programme, oldest first).
                # Priya submits every time; Rahul clicked once long ago and then reported twice; Neha never reacts.
                order = [cid, made["camps"][-2], made["camps"][-1]]
                async with get_async_session() as db:
                    for n, k in enumerate(order):
                        for t in (await db.execute(select(PhishTargets).where(PhishTargets.campaign_id == k))).scalars().all():
                            t.sent_at = datetime(2026, 1 + n, 10, tzinfo=UTC)
                            who = t.email.split("@")[0]
                            if who == "priya":
                                t.opened = t.clicked = t.submitted = True
                            elif who == "rahul":
                                t.opened = True
                                t.clicked, t.reported = (n == 0), (n > 0)
                    await db.commit()
                rep = (await c.get("/phish/reports", headers=A)).json()["data"]
                s = rep["summary"]
                assert s["people"] == 3 and s["emails_sent"] == 9 and s["campaigns"] == 3
                people = (await c.get("/phish/reports/people", headers=A)).json()["data"]
                by = {x["email"].split("@")[0]: x for x in people["items"]}
                assert by["priya"]["score"] == 100 and by["priya"]["level"] == "high" and by["priya"]["repeat_clicker"] is True
                assert by["rahul"]["score"] == 15 and by["rahul"]["level"] == "low" and by["rahul"]["trend"] == [60, 0, 0]      # (0 + 0 + 60*0.6) / 2.4
                assert by["rahul"]["last_outcome"] == "reported" and by["rahul"]["change"] == 15 - 27      # before the last one: (0*1.0 + 60*0.8) / 1.8 = 27
                assert by["neha"]["score"] == 0 and by["neha"]["simulations"] == 3
                assert [x["email"].split("@")[0] for x in people["items"]] == ["priya", "rahul", "neha"]                           # highest first
                assert s["score"] == 38 and s["distribution"] == {"high": 1, "medium": 0, "low": 2}                                # (100 + 15 + 0) / 3
                assert s["click_rate"] == 44.4 and s["report_rate"] == 22.2 and s["repeat_clickers"] == 1 and s["reporters"] == 1
                assert s["click_rate_change"] == 0.0 and s["riskiest_department"] == "Finance" and "weighted average" in s["method"]
                dep = {d["department"]: d for d in rep["departments"]}
                assert dep["Finance"]["score"] == 50 and dep["Finance"]["people"] == 2 and dep["Sales"]["score"] == 15           # (100 + 0) / 2
                assert [t["click_rate"] for t in rep["trend"]] == [66.7, 33.3, 33.3] and [t["report_rate"] for t in rep["trend"]] == [0.0, 33.3, 33.3]
                f = (await c.get("/phish/reports/people?level=high", headers=A)).json()["data"]
                assert f["total"] == 1 and "Finance" in f["departments"]
                assert (await c.get("/phish/reports/people?department=Sales&repeat=true", headers=A)).json()["data"]["total"] == 0
                assert (await c.get("/phish/reports/people?level=extreme", headers=A)).status_code == 400
                one = (await c.get(f"/phish/reports/person?email=RAHUL@{dom}", headers=A)).json()["data"]
                assert [h["outcome"] for h in one["history"]] == ["clicked", "reported", "reported"] and [h["points"] for h in one["history"]] == [60, 0, 0]
                assert (await c.get("/phish/reports/person?email=nobody@x.test", headers=A)).status_code == 404
                assert (await c.get("/phish/reports")).status_code in (401, 403)

                # exports: a real PDF, a workbook a spreadsheet program can open, a CSV
                r = await c.get("/phish/reports/export?format=pdf", headers=A)
                assert r.status_code == 200 and r.content[:5] == b"%PDF-" and len(r.content) > 2500 and "attachment" in r.headers["content-disposition"]
                r = await c.get("/phish/reports/export?format=xlsx", headers=A)
                names = zipfile.ZipFile(io.BytesIO(r.content)).namelist()
                assert len([n for n in names if n.startswith("xl/worksheets/")]) == 4
                rows = X.read_rows(r.content)                                                                                     # the Summary sheet
                assert ["Organisation risk score", "38"] in rows
                r = await c.get("/phish/reports/export?format=csv&level=high", headers=A)
                text = r.content.decode("utf-8-sig")
                assert text.splitlines()[0].startswith("Email,Name,Department,Risk score") and f"priya@{dom}" in text and f"rahul@{dom}" not in text
                assert (await c.get("/phish/reports/export?format=docx", headers=A)).status_code == 400
                r = await c.get(f"/phish/campaigns/{cid}/export?format=csv", headers=A)
                assert r.status_code == 200 and "Would submit" in r.content.decode("utf-8-sig") and r.content.decode("utf-8-sig").count(dom) == 3
                assert X.read_rows((await c.get(f"/phish/campaigns/{cid}/export", headers=A)).content)[0][0] == "Email"
                assert (await c.get("/phish/reports/export?format=pdf")).status_code in (401, 403)
                assert len((await c.get("/phish/campaigns", headers=A)).json()["data"]["campaigns"]) >= 4      # all of them, not the last twelve only
        finally:
            async with get_async_session() as db:
                for k in made["camps"]:
                    await db.execute(delete(PhishEvents).where(PhishEvents.campaign_id == k))
                    await db.execute(delete(PhishTargets).where(PhishTargets.campaign_id == k))
                    await db.execute(delete(PhishCampaigns).where(PhishCampaigns.id == k))
                if made["prog"]:
                    await db.execute(delete(PhishCampaigns).where(PhishCampaigns.program_id == made["prog"]))
                    await db.execute(delete(PhishPrograms).where(PhishPrograms.id == made["prog"]))
                if made["aud"]:
                    await db.execute(delete(PhishRecipients).where(PhishRecipients.audience_id == made["aud"]))
                    await db.execute(delete(PhishAudiences).where(PhishAudiences.id == made["aud"]))
                if made["acct"]:
                    await db.execute(delete(ChannelAccount).where(ChannelAccount.id == made["acct"]))
                await db.commit()
            await c.aclose()

    asyncio.run(go())
