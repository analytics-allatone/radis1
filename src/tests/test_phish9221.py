"""v9.22.1 - "not a single mail delivered": a refused send must say why, stay retryable, and be testable first.

Real PostgreSQL and the real app; only the mail provider itself is replaced.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_phish9221.py -q
"""
import asyncio
import os
import sys
import uuid

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)
DB = os.getenv("WAF_IT_DB") == "1"

from phish import service as S  # noqa: E402
from tests.test_phish9210 import _tok  # noqa: E402


def test_the_provider_reason_is_turned_into_what_to_do():
    r = S.send_reason(Exception("(535, b'5.7.8 Username and Password not accepted. BadCredentials')"))
    assert "App Password" in r and "535" in r and "b'" not in r
    assert "port 587" in S.send_reason(TimeoutError("timed out"))
    graph = "Microsoft 365 refused to send as a@b.test (HTTP 403, ErrorAccessDenied): Access is denied - the app may not send"
    assert S.send_reason(RuntimeError(graph)) == graph                  # Graph errors already say what to change
    assert S.send_reason(Exception("")) == "Exception"                  # never an empty reason


@pytest.mark.skipif(not DB, reason="needs PostgreSQL (WAF_IT_DB=1)")
def test_refused_sends_say_why_stay_retryable_and_a_test_mail_exists():
    import httpx
    from unittest.mock import patch
    from sqlalchemy import delete, select

    mode = {"fail": "all"}
    sent_mail = []

    async def fake_send(creds, recipient, subject, html, from_name="", headers=None):
        if mode["fail"] == "all" or (mode["fail"] == "one" and recipient.startswith("rahul")):
            raise Exception("(535, b'5.7.8 Username and Password not accepted. BadCredentials')")
        sent_mail.append((recipient, subject, html, headers))

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from models.channel_account_model import ChannelAccount
        from models.phish_model import PhishAudiences, PhishRecipients, PhishCampaigns, PhishEvents, PhishTargets
        await create_db_and_tables()
        tag = uuid.uuid4().hex[:6]
        dom = f"acme-{tag}.test"
        A = _tok()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        made = {"aud": None, "camp": None, "acct": None}
        try:
            async with get_async_session() as db:
                acct = ChannelAccount(label=f"Sim {tag}", channel_type="gmail", identifier=f"sim@{dom}",
                                      credentials_enc="x", is_verified=True, is_active=True)
                db.add(acct); await db.flush(); made["acct"] = acct.id; await db.commit()
            await c.put("/phish/settings", headers=A, json={"verified_domains": [dom], "public_base_url": "http://t/api/v1"})
            aid = (await c.post("/phish/audiences", headers=A, json={"name": f"Staff {tag}", "source": "upload"})).json()["data"]["id"]
            made["aud"] = aid
            await c.post(f"/phish/audiences/{aid}/recipients", headers=A, json={"rows": [
                {"email": f"priya@{dom}", "first_name": "Priya"}, {"email": f"rahul@{dom}", "first_name": "Rahul"}]})
            tid = (await c.get("/phish/templates", headers=A)).json()["data"]["templates"][0]["id"]
            lid = (await c.get("/phish/landing-pages", headers=A)).json()["data"]["landing_pages"][0]["id"]
            cid = (await c.post("/phish/campaigns", headers=A, json={"name": f"Q {tag}", "audience_id": aid, "template_id": tid,
                                                                     "landing_page_id": lid, "account_id": made["acct"]})).json()["data"]["id"]
            made["camp"] = cid

            with patch.dict("channel_providers.SEND_HTML", {"gmail": fake_send}), \
                 patch("api.v1.channel_account_api._decrypt", lambda s: {"email": f"sim@{dom}", "password": "p"}):

                # ── a test e-mail first ────────────────────────────────────────────────
                body = {"account_id": made["acct"], "template_id": tid, "to": "someone@gmail.com"}
                r = await c.post("/phish/test-email", headers=A, json=body)
                assert r.status_code == 400 and "not in your verified domains" in r.text       # never to an outsider
                r = await c.post("/phish/test-email", headers=A, json={**body, "to": f"priya@{dom}"})
                assert r.status_code == 400 and "App Password" in r.json()["detail"]            # the provider's reason, with what to do
                assert (await c.post("/phish/test-email", json=body)).status_code in (401, 403)
                mode["fail"] = "none"
                r = await c.post("/phish/test-email", headers=A, json={**body, "to": f"Priya@{dom}"})
                assert r.status_code == 200 and "Junk" in r.json()["message"], r.text
                to, subject, html, headers = sent_mail[-1]
                assert to == f"priya@{dom}" and subject.startswith("[TEST] ") and headers["X-RADIS-Phishing-Simulation"] == "test"
                assert f"/p/c/{S.TEST_TOKEN}" in html
                page = await c.get(f"/p/c/{S.TEST_TOKEN}")                                      # the link in it: no login, records nothing
                assert page.status_code == 200 and "The link works" in page.text
                async with get_async_session() as db:
                    assert not (await db.execute(select(PhishTargets).where(PhishTargets.token == S.TEST_TOKEN))).scalars().first()

                # ── every send refused: the launch says why, and the campaign is not called completed ──
                mode["fail"] = "all"; sent_mail.clear()
                r = await c.post(f"/phish/campaigns/{cid}/launch", headers=A)
                d = r.json()["data"]
                assert r.status_code == 200 and d["sent"] == 0 and d["failed"] == 2 and d["status"] == "running", r.text
                assert d["errors"][0]["count"] == 2 and "App Password" in d["errors"][0]["reason"]
                assert "could not be sent" in r.json()["message"] and "App Password" in r.json()["message"]
                res = (await c.get(f"/phish/campaigns/{cid}/results", headers=A)).json()["data"]
                assert res["funnel"]["not_sent"] == 2 and res["funnel"]["sent"] == 0 and res["funnel"]["targets"] == 2
                assert res["send_errors"][0]["count"] == 2 and {t["outcome"] for t in res["targets"]} == {"not_sent"}
                assert all("App Password" in t["send_error"] for t in res["targets"])

                # ── fixed for one of the two: Send again retries only the unsent ──
                mode["fail"] = "one"
                r = await c.post(f"/phish/campaigns/{cid}/send", headers=A)
                d = r.json()["data"]
                assert d["sent"] == 1 and d["failed"] == 1 and d["remaining"] == 1 and d["status"] == "running"
                assert [m[0] for m in sent_mail] == [f"priya@{dom}"]
                mode["fail"] = "none"
                r = await c.post(f"/phish/campaigns/{cid}/send", headers=A)
                d = r.json()["data"]
                assert d["sent"] == 1 and d["failed"] == 0 and d["remaining"] == 0 and d["status"] == "completed" and d["errors"] == []
                assert sorted(m[0] for m in sent_mail) == [f"priya@{dom}", f"rahul@{dom}"]     # nobody got it twice
                res = (await c.get(f"/phish/campaigns/{cid}/results", headers=A)).json()["data"]
                assert res["funnel"]["sent"] == 2 and res["funnel"]["not_sent"] == 0 and res["send_errors"] == []
                assert all(t["send_error"] is None for t in res["targets"])
                r = await c.post(f"/phish/campaigns/{cid}/send", headers=A)
                assert r.status_code == 400 and "already sent" in r.text

                # ── a campaign an older version closed although nothing went out can be sent again ──
                async with get_async_session() as db:
                    for t in (await db.execute(select(PhishTargets).where(PhishTargets.campaign_id == cid))).scalars().all():
                        t.status, t.send_error = "failed", "old refusal"
                    await db.commit()
                sent_mail.clear()
                r = await c.post(f"/phish/campaigns/{cid}/send", headers=A)
                assert r.status_code == 200 and r.json()["data"]["sent"] == 2 and len(sent_mail) == 2

            # ── credentials that cannot be read: nothing is sent and the launch says so ──
            cid2 = (await c.post("/phish/campaigns", headers=A, json={"name": f"Q2 {tag}", "audience_id": aid, "template_id": tid,
                                                                      "landing_page_id": lid, "account_id": made["acct"]})).json()["data"]["id"]
            try:
                r = await c.post(f"/phish/campaigns/{cid2}/launch", headers=A)
                assert r.status_code == 400 and "Nothing was sent" in r.text and "credentials" in r.text and "Send again" in r.text
            finally:
                async with get_async_session() as db:
                    await db.execute(delete(PhishTargets).where(PhishTargets.campaign_id == cid2))
                    await db.execute(delete(PhishCampaigns).where(PhishCampaigns.id == cid2))
                    await db.commit()
        finally:
            async with get_async_session() as db:
                if made["camp"]:
                    await db.execute(delete(PhishEvents).where(PhishEvents.campaign_id == made["camp"]))
                    await db.execute(delete(PhishTargets).where(PhishTargets.campaign_id == made["camp"]))
                    await db.execute(delete(PhishCampaigns).where(PhishCampaigns.id == made["camp"]))
                if made["aud"]:
                    await db.execute(delete(PhishRecipients).where(PhishRecipients.audience_id == made["aud"]))
                    await db.execute(delete(PhishAudiences).where(PhishAudiences.id == made["aud"]))
                if made["acct"]:
                    await db.execute(delete(ChannelAccount).where(ChannelAccount.id == made["acct"]))
                await db.commit()
            await c.aclose()

    asyncio.run(go())
