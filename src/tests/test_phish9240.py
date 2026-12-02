"""v9.24.0 - Phishing simulation: training lessons and follow-up, approval before sending (four eyes), audiences
that follow the Microsoft 365 directory, and the report-phishing mailbox.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_phish9240.py -q
"""
import asyncio
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from urllib.parse import quote

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)
DB = os.getenv("WAF_IT_DB") == "1"

from phish import directory as DIR        # noqa: E402
from phish import reportbox as RB         # noqa: E402
from phish import schedule as SC          # noqa: E402
from phish import training as T           # noqa: E402
from tests.test_phish9210 import _tok     # noqa: E402

UTC = timezone.utc


# ── pure ──────────────────────────────────────────────────────────────────────
def test_built_in_lessons_are_valid_and_the_pass_mark_is_what_the_page_says():
    assert len(T.BUILTIN_LESSONS) == 4 and {l["topic"] for l in T.BUILTIN_LESSONS} == set(T.TOPICS)
    for l in T.BUILTIN_LESSONS:
        assert T.clean_questions(l["questions"]) == l["questions"] and l["body_html"].strip()
    assert [T.needed(n) for n in (1, 3, 4, 5)] == [1, 2, 3, 3]
    lesson = SimpleNamespace(questions=[{"q": "a", "options": ["x", "y"], "answer": 1, "why": "w"}] * 3)
    assert T.grade(lesson, [1, 1, 0])["passed"] and T.grade(lesson, [1, 1, 0])["score"] == 67
    assert not T.grade(lesson, [1])["passed"] and not T.grade(lesson, "junk")["passed"] and not T.grade(lesson, [None, "x", 9])["passed"]
    for bad, say in (([], "at least one"), ([{"q": "", "options": ["a", "b"], "answer": 0}], "no text"),
                     ([{"q": "x", "options": ["a"], "answer": 0}], "2 to 6"), ([{"q": "x", "options": ["a", "b"], "answer": 2}], "one of its options"),
                     ([{"q": "x", "options": ["a", "b"]}], "mark which option")):
        with pytest.raises(ValueError) as e:
            T.clean_questions(bad)
        assert say in str(e.value)


def test_lesson_page_does_not_carry_the_right_answers():
    spec = T.BUILTIN_LESSONS[0]
    lesson = SimpleNamespace(id=1, title=spec["title"], summary=spec["summary"], body_html=spec["body_html"], questions=spec["questions"], minutes=3)
    t = SimpleNamespace(token="tok123", name="Priya Sharma", email="priya@acme.test", completed_at=None, score=None)
    page = T.render_lesson(t, lesson, "https://radis.acme.test/api/v1")
    assert "/p/t/tok123" in page and spec["questions"][0]["q"] in page
    for q in spec["questions"]:
        assert q["why"] not in page                      # the explanation (which gives the answer away) only comes back after grading
    assert '"answer"' not in page and "type='password'" not in page and 'type="password"' not in page


def test_directory_people_are_only_enabled_members_inside_the_domains():
    users = [{"mail": "Priya@Acme.test", "givenName": "Priya", "surname": "Sharma", "department": "Finance", "accountEnabled": True, "userType": "Member",
              "manager": {"mail": "boss@acme.test"}},
             {"mail": "left@acme.test", "accountEnabled": False}, {"mail": "guest@acme.test", "userType": "Guest"},
             {"mail": None, "userPrincipalName": "svc@acme.test"}, {"mail": "x@partner.com"}, {"mail": "rahul@acme.test", "department": "Sales"}]
    people, skipped = DIR.pick_people(users, ["acme.test"])
    assert [p["email"] for p in people] == ["priya@acme.test", "rahul@acme.test"] and people[0]["manager"] == "boss@acme.test"
    assert skipped == {"disabled": 1, "guest": 1, "no_mailbox": 1, "outside_domains": 1, "other_department": 0}
    people, skipped = DIR.pick_people(users, ["acme.test"], "finance")
    assert [p["email"] for p in people] == ["priya@acme.test"] and skipped["other_department"] == 1
    assert DIR.pick_people(users, [])[0] == []           # no verified domain: nobody


def test_report_mailbox_finds_the_simulation_in_a_forwarded_message():
    tok = "AbCdEf0123456789_-xY"
    assert RB.tokens_in(f"<a href='https://radis.acme.test/api/v1/p/c/{tok}'>x</a>") == [tok]
    wrapped = "https://eur01.safelinks.protection.outlook.com/?url=" + quote(f"https://radis.acme.test/api/v1/p/c/{tok}", safe="") + "&data=05"
    assert RB.tokens_in(wrapped) == [tok]                                       # Microsoft Safe Links rewrites the link
    assert RB.tokens_in(f"X-RADIS: RADIS-PHISHING-SIMULATION token={tok} and again /p/o/{tok}") == [tok]
    assert RB.tokens_in("an ordinary e-mail with https://example.com/p/c/short") == [] and RB.tokens_in("") == []


# ── the whole flow, real PostgreSQL and the real app ──────────────────────────
@pytest.mark.skipif(not DB, reason="needs PostgreSQL (WAF_IT_DB=1)")
def test_training_approval_directory_and_report_mailbox_end_to_end():
    import httpx
    from unittest.mock import patch
    from sqlalchemy import delete, select

    mail = []                    # (to, subject)
    graph = {"users": [], "error": None}
    inbox = []

    async def fake_send(creds, recipient, subject, html, from_name="", headers=None):
        mail.append((recipient, subject, html))

    class FakeGraph:
        async def list_all(self, path, params, what=""):
            from identity.graph import GraphError
            assert path == "users" and "manager" in params.get("$expand", "")
            if graph["error"]:
                raise GraphError(graph["error"], 403)
            return list(graph["users"])

        async def close(self):
            pass

    async def fake_inbox(creds, mailbox, since, top=50):
        return list(inbox)

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from models.channel_account_model import ChannelAccount
        from models.identity_model import EntraConnectors
        from models.phish_model import (PhishAudiences, PhishRecipients, PhishCampaigns, PhishEvents, PhishTargets, PhishPrograms,
                                        PhishLessons, PhishTraining, PhishManagerNotices, PhishSettings)
        await create_db_and_tables()
        tag = uuid.uuid4().hex[:6]
        dom = f"acme-{tag}.test"
        A, B = _tok(email=f"author@{dom}"), _tok(email=f"approver@{dom}")
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        made = {"aud": [], "acct": [], "camps": [], "prog": None, "entra": None, "lessons": []}
        before = (await c.get("/phish/settings", headers=A)).json()["data"]
        base = {"verified_domains": [dom], "public_base_url": "http://t/api/v1"}

        async def campaign(name, aud, **extra):
            r = await c.post("/phish/campaigns", headers=A, json={"name": name, "audience_id": aud, "template_id": tid,
                                                                  "landing_page_id": lid, "account_id": made["acct"][0], **extra})
            assert r.status_code == 200, r.text
            made["camps"].append(r.json()["data"]["id"])
            return r.json()["data"]["id"]

        async def targets(cid):
            async with get_async_session() as db:
                return {t.email: t for t in (await db.execute(select(PhishTargets).where(PhishTargets.campaign_id == cid))).scalars().all()}

        async def training_of(email):
            async with get_async_session() as db:
                return (await db.execute(select(PhishTraining).where(PhishTraining.email == email).order_by(PhishTraining.id))).scalars().all()

        try:
            async with get_async_session() as db:
                acct = ChannelAccount(label=f"Sim {tag}", channel_type="gmail", identifier=f"sim@{dom}", credentials_enc="x", is_verified=True, is_active=True)
                o365 = ChannelAccount(label=f"M365 {tag}", channel_type="outlook365", identifier=f"soc@{dom}", credentials_enc="x", is_verified=True, is_active=True)
                ent = EntraConnectors(name=f"Tenant {tag}", tenant_id=str(uuid.uuid4()), tenant_domain=dom, config={}, enabled=True)
                db.add_all([acct, o365, ent]); await db.flush()
                made["acct"], made["entra"] = [acct.id, o365.id], ent.id
                await db.commit()

            # ══ settings ══════════════════════════════════════════════════════════
            r = await c.put("/phish/settings", headers=A, json={**base, "require_approval": False, "training_enabled": True, "training_due_days": 5,
                                                                "reminder_days": 1, "reminder_max": 2, "notify_managers": True, "report_mailbox": ""})
            d = r.json()["data"]
            assert r.status_code == 200 and d["training_due_days"] == 5 and d["notify_managers"] is True and d["report_mailbox"] == "", r.text
            assert (await c.put("/phish/settings", headers=A, json=base)).json()["data"]["training_due_days"] == 5        # left out = kept
            for bad, say in (({"reminder_max": 99}, "between 0 and 10"), ({"training_due_days": 0}, "between 1 and 90"),
                             ({"report_mailbox": "phish@gmail.com", "report_account_id": made["acct"][1]}, "not in your verified domains"),
                             ({"report_mailbox": f"phish@{dom}", "report_account_id": made["acct"][0]}, "Microsoft 365 channel account"),
                             ({"report_mailbox": f"phish@{dom}"}, "Microsoft 365 channel account")):
                r = await c.put("/phish/settings", headers=A, json={**base, **bad})
                assert r.status_code == 400 and say in r.text, r.text
            assert (await c.put("/phish/settings", json=base)).status_code in (401, 403)

            # ══ an audience that follows the Microsoft 365 directory ══════════════
            assert any(x["id"] == made["entra"] for x in (await c.get("/phish/directories", headers=A)).json()["data"]["directories"])
            assert (await c.post("/phish/audiences", headers=A, json={"name": f"Dir {tag}", "source": "entra"})).status_code == 400
            assert (await c.post("/phish/audiences", headers=A, json={"name": f"Dir {tag}", "source": "ldap"})).status_code == 400
            r = await c.post("/phish/audiences", headers=A, json={"name": f"Dir {tag}", "source": "entra", "entra_connector_id": made["entra"]})
            assert r.status_code == 200, r.text
            aud = r.json()["data"]["id"]; made["aud"].append(aud)
            graph["users"] = [
                {"mail": f"Priya@{dom}", "givenName": "Priya", "surname": "Sharma", "department": "Finance", "accountEnabled": True, "userType": "Member",
                 "manager": {"mail": f"boss@{dom}"}},
                {"mail": f"rahul@{dom}", "givenName": "Rahul", "surname": "Mehta", "department": "Sales", "accountEnabled": True, "userType": "Member"},
                {"mail": f"neha@{dom}", "givenName": "Neha", "surname": "Gupta", "department": "Finance", "manager": {"mail": "boss@outside.example"}},
                {"mail": f"left@{dom}", "accountEnabled": False}, {"mail": "guest@partner.example", "userType": "Guest"}, {"mail": "ext@partner.example"}]
            with patch("identity.entra.make_client", lambda row, client=None: FakeGraph()):
                r = await c.post(f"/phish/audiences/{aud}/sync", headers=A)
                d = r.json()["data"]
                assert r.status_code == 200 and (d["added"], d["removed"], d["total"]) == (3, 0, 3), r.text
                assert d["skipped"]["disabled"] == 1 and d["skipped"]["guest"] == 1 and d["skipped"]["outside_domains"] == 1
                assert "Left out: 1 disabled, 1 guests, 1 outside your verified domains" in r.json()["message"]
                view = (await c.get(f"/phish/audiences/{aud}", headers=A)).json()["data"]
                assert view["source"] == "entra" and view["last_sync_ok"] is True and {p["email"] for p in view["recipients"]} == {f"priya@{dom}", f"rahul@{dom}", f"neha@{dom}"}
                # people are not added by hand to a directory audience
                r = await c.post(f"/phish/audiences/{aud}/recipients", headers=A, json={"rows": [{"email": f"x@{dom}"}]})
                assert r.status_code == 400 and "Use Sync" in r.text
                # Microsoft refuses: the reason is shown and the audience is left as it was
                graph["error"] = "Insufficient privileges to complete the operation"
                r = await c.post(f"/phish/audiences/{aud}/sync", headers=A)
                assert r.status_code == 400 and "Insufficient privileges" in r.text and "User.Read.All" in r.text
                lst = [x for x in (await c.get("/phish/audiences", headers=A)).json()["data"]["audiences"] if x["id"] == aud][0]
                assert lst["count"] == 3 and lst["last_sync_ok"] is False
                graph["error"] = None
                # the daily pass: not due right after a sync, due a day later
                async with get_async_session() as db:
                    assert await DIR.auto_sync(db) == []
                    assert [x["ok"] for x in await DIR.auto_sync(db, datetime.now(UTC) + timedelta(hours=25)) if x["audience_id"] == aud] == [True]
            plain = (await c.post("/phish/audiences", headers=A, json={"name": f"Plain {tag}", "source": "upload"})).json()["data"]["id"]
            made["aud"].append(plain)
            assert (await c.post(f"/phish/audiences/{plain}/sync", headers=A)).status_code == 400

            tid = (await c.get("/phish/templates", headers=A)).json()["data"]["templates"][0]["id"]
            lid = (await c.get("/phish/landing-pages", headers=A)).json()["data"]["landing_pages"][0]["id"]

            with patch.dict("channel_providers.SEND_HTML", {"gmail": fake_send, "outlook365": fake_send}), \
                 patch("api.v1.channel_account_api._decrypt", lambda s: {"email": f"sim@{dom}", "password": "p"}), \
                 patch("channel_providers.list_outlook365_messages", fake_inbox):

                # ══ training: the clicker gets a lesson ═══════════════════════════════
                cid = await campaign(f"First {tag}", aud)
                assert (await c.post(f"/phish/campaigns/{cid}/launch", headers=A)).status_code == 200
                tg = await targets(cid)
                priya, rahul, neha = tg[f"priya@{dom}"], tg[f"rahul@{dom}"], tg[f"neha@{dom}"]
                r = await c.get(f"/p/c/{priya.token}")
                rows = await training_of(f"priya@{dom}")
                assert r.status_code == 200 and len(rows) == 1 and rows[0].reason == "clicked" and rows[0].name == "Priya Sharma"
                assert f"/p/t/{rows[0].token}" in r.text                                    # the teachable page links to the lesson
                assert (rows[0].due_at - rows[0].assigned_at).days == 5
                await c.get(f"/p/c/{priya.token}")                                          # a second click: no second lesson
                r = await c.post(f"/p/s/{priya.token}", data={"password": "Hunter2-secret"})
                rows = await training_of(f"priya@{dom}")
                assert r.status_code == 200 and len(rows) == 1 and rows[0].reason == "submitted"
                tok = rows[0].token
                async with get_async_session() as db:
                    lesson = await db.get(PhishLessons, rows[0].lesson_id)
                    right = [q["answer"] for q in lesson.questions]
                    blob = " ".join(str(v) for row in (await db.execute(select(PhishEvents).where(PhishEvents.campaign_id == cid))).scalars().all()
                                    for v in row.__dict__.values())
                    assert "Hunter2" not in blob                                            # the typed password is nowhere
                page = await c.get(f"/p/t/{tok}")
                assert page.status_code == 200 and lesson.title in page.text and (await c.get("/p/t/nope")).status_code == 404
                wrong = [(a + 1) % len(q["options"]) for a, q in zip(right, lesson.questions)]
                r = (await c.post(f"/p/t/{tok}", json={"answers": wrong})).json()["data"]
                assert r["passed"] is False and r["right"] == 0
                assert (await c.post(f"/p/t/{tok}", json={"answers": ["a"]})).status_code == 422       # only option numbers are accepted
                assert (await c.post("/p/t/nope", json={"answers": right})).status_code == 404
                r = (await c.post(f"/p/t/{tok}", json={"answers": right})).json()["data"]
                assert r["passed"] is True and r["score"] == 100
                rows = await training_of(f"priya@{dom}")
                assert rows[0].completed_at and rows[0].attempts == 2 and rows[0].score == 100 and rows[0].opened_at
                await c.get(f"/p/c/{rahul.token}")                                          # Rahul clicks and leaves his lesson open

                ov = (await c.get("/phish/training", headers=A)).json()["data"]
                mine = [i for i in ov["items"] if i["email"].endswith(dom)]
                assert {(i["email"].split("@")[0], i["status"], i["reason"]) for i in mine} == {("priya", "completed", "submitted"), ("rahul", "open", "clicked")}
                assert len(ov["lessons"]) >= 4 and ov["summary"]["completed"] >= 1
                only = (await c.get("/phish/training", headers=A, params={"status": "open", "q": f"rahul@{dom}"})).json()["data"]
                assert only["total"] == 1 and only["items"][0]["link"].startswith("http://t/api/v1/p/t/")
                assert (await c.get("/phish/training", headers=A, params={"status": "late"})).status_code == 400
                assert (await c.get("/phish/training")).status_code in (401, 403)

                # by hand: only to your own people, not twice
                gen = [l for l in ov["lessons"] if l["topic"] == "general"][0]["id"]
                r = await c.post("/phish/training/assign", headers=A, json={"email": "someone@gmail.com", "lesson_id": gen})
                assert r.status_code == 400 and "not in your verified domains" in r.text
                r = await c.post("/phish/training/assign", headers=A, json={"email": f"Neha@{dom}", "lesson_id": gen, "account_id": made["acct"][0]})
                assert r.status_code == 200 and r.json()["data"]["link"], r.text
                nid = r.json()["data"]["id"]
                assert (await c.post("/phish/training/assign", headers=A, json={"email": f"neha@{dom}", "lesson_id": gen})).status_code == 400

                # reminders: by hand, and by the scheduler - every day here, at most twice, never for a finished lesson
                mail.clear()
                r = await c.post(f"/phish/training/{nid}/remind", headers=A)
                assert r.status_code == 200 and [m[0] for m in mail] == [f"neha@{dom}"] and "/p/t/" in mail[0][2], r.text
                done_id = (await training_of(f"priya@{dom}"))[0].id
                assert (await c.post(f"/phish/training/{done_id}/remind", headers=A)).status_code == 400
                now = datetime.now(UTC)
                async with get_async_session() as db:
                    mail.clear()
                    assert (await T.send_reminders(db, now))["sent"] == 0                    # nothing is due on the first day
                    await T.send_reminders(db, now + timedelta(days=1, minutes=5))
                    assert sorted(m[0] for m in mail if m[0].endswith(dom)) == [f"neha@{dom}", f"rahul@{dom}"]
                    await T.send_reminders(db, now + timedelta(days=9))                  # past the five days: overdue
                    await T.send_reminders(db, now + timedelta(days=20))                 # two reminders is the limit set
                    got = [m[0] for m in mail if m[0].endswith(dom)]
                    assert got.count(f"rahul@{dom}") == 2 and got.count(f"neha@{dom}") == 1 and f"priya@{dom}" not in got   # Neha had one by hand already
                    assert "overdue" in [m[1] for m in mail if m[0] == f"rahul@{dom}"][-1].lower()

                # ══ the report mailbox ════════════════════════════════════════════════
                r = await c.post("/phish/report-mailbox/check", headers=A)
                assert r.status_code == 400 and "No report mailbox" in r.text
                r = await c.put("/phish/settings", headers=A, json={**base, "report_mailbox": f"Phish@{dom}", "report_account_id": made["acct"][1]})
                assert r.status_code == 200 and r.json()["data"]["report_mailbox"] == f"phish@{dom}", r.text
                safe = "https://eur01.safelinks.protection.outlook.com/?url=" + quote(f"http://t/api/v1/p/c/{neha.token}", safe="")
                inbox[:] = [{"from": {"emailAddress": {"address": f"neha@{dom}"}}, "body": {"content": f"FW: suspicious <a href='{safe}'>link</a>"}},
                            {"from": {"emailAddress": {"address": f"rahul@{dom}"}}, "body": {"content": "FW: you won a prize http://evil.example/x"}},
                            {"from": {"emailAddress": {"address": "stranger@outside.example"}}, "body": {"content": f"http://t/api/v1/p/c/{rahul.token}"}}]
                r = await c.post("/phish/report-mailbox/check", headers=A)
                d = r.json()["data"]
                assert r.status_code == 200 and (d["messages"], d["reported"], d["other"]) == (3, 1, 1), r.text
                assert "may be real phishing" in r.json()["message"]
                tg = await targets(cid)
                assert tg[f"neha@{dom}"].reported is True and tg[f"rahul@{dom}"].reported is False   # an outsider cannot report for somebody
                d = (await c.post("/phish/report-mailbox/check", headers=A)).json()["data"]
                assert d["reported"] == 0 and d["already"] == 1
                st = (await c.get("/phish/settings", headers=A)).json()["data"]
                assert st["report_last_ok"] is True and st["report_last_check"]

                async def boom(creds, mailbox, since, top=50):
                    raise RuntimeError("403 Access is denied. Check credentials and try again.")
                with patch("channel_providers.list_outlook365_messages", boom):
                    r = await c.post("/phish/report-mailbox/check", headers=A)
                    assert r.status_code == 400 and "Access is denied" in r.text
                assert (await c.get("/phish/settings", headers=A)).json()["data"]["report_last_ok"] is False

                # ══ the manager hears about a repeat clicker ══════════════════════════
                cid2 = await campaign(f"Second {tag}", aud)
                assert (await c.post(f"/phish/campaigns/{cid2}/launch", headers=A)).status_code == 200
                tg2 = await targets(cid2)
                await c.get(f"/p/c/{tg2[f'priya@{dom}'].token}")          # Priya: second click, manager inside the organisation
                await c.get(f"/p/c/{tg2[f'neha@{dom}'].token}")           # Neha: first click only
                await c.get(f"/p/c/{tg2[f'rahul@{dom}'].token}")          # Rahul: second click, but no manager known
                async with get_async_session() as db:
                    notices = (await db.execute(select(PhishManagerNotices).where(PhishManagerNotices.email.like(f"%@{dom}")))).scalars().all()
                    assert [(n.email, n.manager, n.clicks, n.status) for n in notices] == [(f"priya@{dom}", f"boss@{dom}", 2, "queued")]
                    mail.clear()
                    await T.send_manager_notices(db)
                    assert [m[0] for m in mail] == [f"boss@{dom}"] and "Priya" not in mail[0][1] and f"priya@{dom}" in mail[0][2]
                    await T.send_manager_notices(db)
                    assert len(mail) == 1                                                    # once
                assert len(await training_of(f"priya@{dom}")) == 2                           # and a new lesson for the new click

                # ══ approval: four eyes ═══════════════════════════════════════════════
                r = await c.put("/phish/settings", headers=A, json={**base, "require_approval": True})
                assert r.json()["data"]["require_approval"] is True
                cid3 = await campaign(f"Needs OK {tag}", aud)
                lst = (await c.get("/phish/campaigns", headers=A)).json()["data"]
                assert lst["require_approval"] is True and lst["me"] == f"author@{dom}"
                mail.clear()
                r = await c.post(f"/phish/campaigns/{cid3}/launch", headers=A)
                assert r.status_code == 400 and "needs approval" in r.text and mail == []
                r = await c.post(f"/phish/campaigns/{cid3}/schedule", headers=A, json={"start_at": "2099-01-01T09:00:00+00:00"})
                assert r.status_code == 400 and "needs approval" in r.text
                assert (await c.post(f"/phish/campaigns/{cid3}/approve", headers=B, json={})).status_code == 400      # nothing was asked yet
                r = await c.post(f"/phish/campaigns/{cid3}/request-approval", headers=A, json={"note": "Q4 baseline"})
                assert r.status_code == 200 and r.json()["data"]["approval"]["status"] == "pending", r.text
                r = await c.post(f"/phish/campaigns/{cid3}/approve", headers=A, json={})
                assert r.status_code == 403 and "Another person" in r.text                   # not your own request
                assert (await c.post(f"/phish/campaigns/{cid3}/launch", headers=A)).status_code == 400
                assert (await c.post(f"/phish/campaigns/{cid3}/reject", headers=B, json={})).status_code == 400       # say why
                r = await c.post(f"/phish/campaigns/{cid3}/reject", headers=B, json={"note": "Not in December"})
                assert r.json()["data"]["approval"]["status"] == "rejected"
                assert (await c.post(f"/phish/campaigns/{cid3}/launch", headers=A)).status_code == 400
                await c.post(f"/phish/campaigns/{cid3}/request-approval", headers=A, json={})
                r = await c.post(f"/phish/campaigns/{cid3}/approve", headers=B, json={})
                ap = r.json()["data"]["approval"]
                assert r.status_code == 200 and ap["status"] == "approved" and ap["decided_by"] == f"approver@{dom}", r.text
                # who is sent what is what was approved: a new name keeps the approval, another audience takes it away
                same = {"audience_id": aud, "template_id": tid, "landing_page_id": lid, "account_id": made["acct"][0]}
                r = await c.patch(f"/phish/campaigns/{cid3}", headers=A, json={**same, "name": f"Needs OK {tag} v2", "spread_minutes": 60})
                assert r.status_code == 200 and r.json()["data"]["approval"]["status"] == "approved", r.text
                r = await c.patch(f"/phish/campaigns/{cid3}", headers=A, json={**same, "name": f"Needs OK {tag} v2", "audience_id": plain})
                assert r.status_code == 200 and r.json()["data"]["approval"]["status"] == "none", r.text
                await c.patch(f"/phish/campaigns/{cid3}", headers=A, json={**same, "name": f"Needs OK {tag} v2"})
                assert (await c.get(f"/phish/campaigns/{cid3}", headers=A)).json()["data"]["approval"]["status"] == "none"
                assert (await c.post(f"/phish/campaigns/{cid3}/launch", headers=A)).status_code == 400 and mail == []
                await c.post(f"/phish/campaigns/{cid3}/request-approval", headers=A, json={})
                assert (await c.post(f"/phish/campaigns/{cid3}/approve", headers=B, json={})).status_code == 200
                r = await c.post(f"/phish/campaigns/{cid3}/launch", headers=A)
                assert r.status_code == 200 and len(mail) == 3, r.text
                assert (await c.post(f"/phish/campaigns/{cid3}/request-approval", headers=A, json={})).status_code == 400   # already running

                # a scheduled campaign whose approval is gone by its start time does not start
                cid4 = await campaign(f"Sched OK {tag}", aud)
                await c.post(f"/phish/campaigns/{cid4}/request-approval", headers=A, json={})
                await c.post(f"/phish/campaigns/{cid4}/approve", headers=B, json={})
                when = datetime(2099, 3, 2, 10, 0, tzinfo=UTC)
                assert (await c.post(f"/phish/campaigns/{cid4}/schedule", headers=A, json={"start_at": when.isoformat()})).status_code == 200
                async with get_async_session() as db:
                    row = await db.get(PhishCampaigns, cid4)
                    row.approval_status = "none"
                    await db.commit()
                    mail.clear()
                    res = await SC.tick(db, when)
                    assert res["failed_to_start"] == [cid4] and mail == []
                assert "needs approval" in (await c.get(f"/phish/campaigns/{cid4}", headers=A)).json()["data"]["last_error"]

                # a recurring programme prepares its campaign and waits; approval sends it
                r = await c.post("/phish/programs", headers=A, json={"name": f"Monthly {tag}", "audience_id": aud, "template_ids": [tid], "landing_page_id": lid,
                                                                     "account_id": made["acct"][0], "every": "monthly", "next_run_at": "2099-01-31T09:00:00+00:00"})
                assert r.status_code == 200, r.text
                made["prog"] = r.json()["data"]["id"]
                async with get_async_session() as db:
                    mail.clear()
                    res = await SC.tick(db, datetime(2099, 1, 31, 9, 0, tzinfo=UTC))
                    mine = [x for x in res["programs"] if x.get("id") == made["prog"]]
                    pc = mine[0]["campaign_id"]
                    assert mail == [] and mine[0]["ok"] is False and "needs approval" in mine[0]["error"]
                d = (await c.get(f"/phish/campaigns/{pc}", headers=A)).json()["data"]
                assert d["status"] == "draft" and d["approval"]["status"] == "pending" and d["approval"]["requested_by"].startswith("programme:")
                r = await c.post(f"/phish/campaigns/{pc}/approve", headers=A, json={})
                assert r.status_code == 200 and len(mail) == 3 and r.json()["data"]["status"] in ("running", "completed"), r.text

                # ══ lessons library ═══════════════════════════════════════════════════
                await c.put("/phish/settings", headers=A, json={**base, "require_approval": False})
                q = [{"q": "A courier asks for a fee by e-mail. What do you do?", "options": ["Pay", "Check with the courier's own site"], "answer": 1, "why": "Go to the source."}]
                body = {"title": f"Our courier lesson {tag}", "topic": "link", "summary": "s", "body_html": "<p>Check first.</p>", "questions": q, "minutes": 2}
                r = await c.post("/phish/lessons", headers=A, json={**body, "questions": [{"q": "x", "options": ["only one"], "answer": 0}]})
                assert r.status_code == 400 and "Question 1 needs 2 to 6 answer options" in r.text
                assert (await c.post("/phish/lessons", headers=A, json={**body, "topic": "voice"})).status_code == 400
                assert (await c.post("/phish/lessons", json=body)).status_code in (401, 403)
                r = await c.post("/phish/lessons", headers=A, json=body)
                assert r.status_code == 200 and r.json()["data"]["builtin"] is False, r.text
                own = r.json()["data"]["id"]; made["lessons"].append(own)
                lib = (await c.get("/phish/lessons", headers=A)).json()["data"]["lessons"]
                builtin = [l for l in lib if l["builtin"]][0]["id"]
                full = (await c.get(f"/phish/lessons/{builtin}", headers=A)).json()["data"]
                assert full["questions"] and full["body_html"]
                assert (await c.put(f"/phish/lessons/{builtin}", headers=A, json=body)).status_code == 400
                assert (await c.delete(f"/phish/lessons/{builtin}", headers=A)).status_code == 400
                r = await c.put(f"/phish/lessons/{own}", headers=A, json={**body, "minutes": 4})
                assert r.json()["data"]["minutes"] == 4
                # the organisation's own lesson for the topic is used before the built-in one
                async with get_async_session() as db:
                    assert (await T.pick_lesson(db, "link")).id == own and (await T.pick_lesson(db, "attachment")).builtin
                r = await c.post("/phish/training/assign", headers=A, json={"email": f"rahul@{dom}", "lesson_id": own})
                assert r.status_code == 200
                r = await c.delete(f"/phish/lessons/{own}", headers=A)
                assert r.status_code == 400 and "still have this lesson open" in r.text
                tok = (await training_of(f"rahul@{dom}"))[-1].token
                assert (await c.post(f"/p/t/{tok}", json={"answers": [1]})).json()["data"]["passed"] is True
                assert (await c.delete(f"/phish/lessons/{own}", headers=A)).status_code == 200
                made["lessons"].clear()

                # training switched off: a click assigns nothing
                await c.put("/phish/settings", headers=A, json={**base, "training_enabled": False})
                n = len(await training_of(f"neha@{dom}"))
                tg3 = await targets(cid3)
                r = await c.get(f"/p/c/{tg3[f'neha@{dom}'].token}")
                assert r.status_code == 200 and len(await training_of(f"neha@{dom}")) == n and "/p/t/" not in r.text
        finally:
            async with get_async_session() as db:
                await db.execute(delete(PhishTraining).where(PhishTraining.email.like(f"%@{dom}")))
                await db.execute(delete(PhishManagerNotices).where(PhishManagerNotices.email.like(f"%@{dom}")))
                if made["prog"]:
                    ids = [i for (i,) in (await db.execute(select(PhishCampaigns.id).where(PhishCampaigns.program_id == made["prog"]))).all()]
                    made["camps"] += ids
                for k in made["camps"]:
                    await db.execute(delete(PhishEvents).where(PhishEvents.campaign_id == k))
                    await db.execute(delete(PhishTargets).where(PhishTargets.campaign_id == k))
                    await db.execute(delete(PhishCampaigns).where(PhishCampaigns.id == k))
                if made["prog"]:
                    await db.execute(delete(PhishPrograms).where(PhishPrograms.id == made["prog"]))
                for k in made["aud"]:
                    await db.execute(delete(PhishRecipients).where(PhishRecipients.audience_id == k))
                    await db.execute(delete(PhishAudiences).where(PhishAudiences.id == k))
                for k in made["lessons"]:
                    await db.execute(delete(PhishLessons).where(PhishLessons.id == k))
                st = await db.get(PhishSettings, 1)
                if st is not None:                                   # the settings are one row: put it back as it was
                    for k in ("verified_domains", "public_base_url", "require_approval", "training_enabled", "training_due_days", "reminder_days",
                              "reminder_max", "notify_managers", "report_account_id"):
                        setattr(st, k, before.get(k))
                    st.report_mailbox = before.get("report_mailbox") or None
                    st.report_last_check = st.report_last_note = st.report_last_ok = None
                for k in made["acct"]:
                    await db.execute(delete(ChannelAccount).where(ChannelAccount.id == k))
                if made["entra"]:
                    await db.execute(delete(EntraConnectors).where(EntraConnectors.id == made["entra"]))
                await db.commit()
            await c.aclose()

    asyncio.run(go())
