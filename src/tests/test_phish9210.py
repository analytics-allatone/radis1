"""v9.21.0 - Security awareness / phishing simulation.

Pure checks on the render + domain logic, and a DB end-to-end that proves the things that matter most:
external recipients are refused (at import and again at launch), the served login page never transmits the
typed password, the submit endpoint never reads or stores it, and the funnel adds up.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_phish9210.py -q
"""
import asyncio
import os
import sys
import time
import uuid

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)
DB = os.getenv("WAF_IT_DB") == "1"

from core.settings import settings  # noqa: E402
from phish import service as S  # noqa: E402
from models.phish_model import PhishTargets, PhishTemplates, PhishLandingPages  # noqa: E402


def _tok(role="super_admin", email="aware@v9210.test"):
    import jwt
    return {"Authorization": "Bearer " + jwt.encode(
        {"sub": email, "id": 1, "email": email, "role": role, "type": "access", "exp": int(time.time()) + 900},
        settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}


# ── pure: domains ─────────────────────────────────────────────────────────────
def test_only_internal_addresses_are_internal():
    doms = ["Acme-Corp.com", "@sub.acme.test"]
    assert S.is_internal("priya@acme-corp.com", doms)
    assert S.is_internal("x@sub.acme.test", doms)
    assert not S.is_internal("attacker@gmail.com", doms)
    assert not S.is_internal("no-at-sign", doms)
    assert not S.is_internal("x@", doms)
    inside, outside = S.split_external(["a@acme-corp.com", "b@evil.com", "c@sub.acme.test"], doms)
    assert inside == ["a@acme-corp.com", "c@sub.acme.test"] and outside == ["b@evil.com"]


# ── pure: the served login page cannot leak a password ────────────────────────
def test_login_reveal_page_posts_an_empty_body_and_never_reads_the_password():
    landing = PhishLandingPages(name="x", kind="login_reveal", brand="Company SSO",
                                heading="This was a phishing test", lesson_html="<p>lesson</p>")
    target = PhishTargets(campaign_id=1, token="TOKEN123", email="p@acme.test", first_name="P")
    html = S.render_landing(landing, target, "https://radis.test/api/v1")
    # the submit fetch sends a literal empty JSON body …
    assert "body:'{}'" in html
    # … and the script never reads the value of the password (or username) field
    assert ".value" not in html
    assert "getElementById('p').value" not in html
    # the reveal lesson is already in the page, shown client-side after submit
    assert "This was a phishing test" in html and "lesson" in html


def test_instant_landing_is_just_the_lesson_no_form():
    landing = PhishLandingPages(name="x", kind="instant", brand="Security Awareness",
                                heading="This was a phishing test", lesson_html="<p>be careful</p>")
    html = S.render_landing(landing, PhishTargets(campaign_id=1, token="t", email="p@acme.test"), "https://r.test/api/v1")
    assert "<form" not in html and "type='password'" not in html and "be careful" in html


def test_rendered_email_has_a_tracked_link_pixel_and_simulation_marker():
    tmpl = PhishTemplates(name="t", from_name="IT", from_subject="Hi {{first_name}}",
                          body_html="<p>Hi {{first_name}} in {{department}}</p><p>{{link}}</p>")
    tgt = PhishTargets(campaign_id=5, token="TOK777", email="dev@acme.test", first_name="Dev", department="Eng")
    subject, html = S.render_email(tmpl, tgt, "https://radis.test/api/v1")
    assert subject == "Hi Dev"
    assert "https://radis.test/api/v1/p/c/TOK777" in html          # tracked click
    assert "/p/o/TOK777" in html                                   # open pixel
    assert "RADIS-PHISHING-SIMULATION token=TOK777" in html        # marker for inbox security
    assert "Dev" in html and "Eng" in html


# ── DB end-to-end ─────────────────────────────────────────────────────────────
@pytest.mark.skipif(not DB, reason="needs PostgreSQL (WAF_IT_DB=1)")
def test_campaign_lifecycle_rejects_outsiders_and_never_stores_a_password():
    import httpx
    from unittest.mock import patch
    from sqlalchemy import delete, select

    sent_mail = []

    async def fake_send(creds, recipient, subject, html, from_name="", headers=None):
        sent_mail.append((recipient, subject, headers))

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from models.channel_account_model import ChannelAccount
        from models.phish_model import (PhishAudiences, PhishRecipients, PhishCampaigns,
                                         PhishEvents, PhishSettings)
        await create_db_and_tables()
        tag = uuid.uuid4().hex[:6]
        dom = f"acme-{tag}.test"
        secret = f"SuperSecret-{tag}"                      # a password a recipient "types"
        A = _tok()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        made = {"aud": None, "camp": None, "acct": None}

        async def cleanup():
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

        try:
            # a verified e-mail sender account (credentials are never read: _decrypt is patched below)
            async with get_async_session() as db:
                acct = ChannelAccount(label=f"Sim {tag}", channel_type="gmail", identifier=f"sim@{dom}",
                                      credentials_enc="x", is_verified=True, is_active=True)
                db.add(acct); await db.flush(); made["acct"] = acct.id; await db.commit()

            # the public endpoints need NO auth; the admin ones do
            assert (await c.get("/phish/overview")).status_code in (401, 403)

            # v9.22.0 - the setup checklist says in words what is missing and where to set it
            await c.put("/phish/settings", headers=A, json={"verified_domains": [], "public_base_url": ""})
            rd = (await c.get("/phish/readiness", headers=A)).json()["data"]
            by = {x["key"]: x for x in rd["checks"]}
            assert rd["ready"] is False and [x["key"] for x in rd["checks"]] == ["domains", "public_url", "sender", "audience"]
            assert by["domains"]["ok"] is False and by["public_url"]["ok"] is False and by["sender"]["ok"] is True
            assert "/api/v1" in by["public_url"]["fix"] and by["public_url"]["where"] == "settings" and by["sender"]["where"] == "alerts"
            assert (await c.get("/phish/readiness")).status_code in (401, 403)
            # an address without http(s):// is refused when saving, with an example
            r = await c.put("/phish/settings", headers=A, json={"verified_domains": [dom], "public_base_url": "radis.acme.test/api/v1"})
            assert r.status_code == 400 and "must start with http" in r.text
            # an address that does not end in /api/v1 is saved, and the checklist warns about it
            await c.put("/phish/settings", headers=A, json={"verified_domains": [dom], "public_base_url": "http://t"})
            rd = (await c.get("/phish/readiness", headers=A)).json()["data"]
            assert {x["key"]: x["ok"] for x in rd["checks"]}["public_url"] is True and "/api/v1" in rd["warning"]

            # set the one verified domain + a public base url
            r = await c.put("/phish/settings", headers=A, json={"verified_domains": [dom], "public_base_url": "http://t/api/v1"})
            assert r.status_code == 200 and r.json()["data"]["verified_domains"] == [dom]

            # an audience, then an import that includes an outsider
            r = await c.post("/phish/audiences", headers=A, json={"name": f"Staff {tag}", "source": "upload"})
            aid = r.json()["data"]["id"]; made["aud"] = aid
            rows = [{"email": f"priya@{dom}", "first_name": "Priya", "department": "Finance"},
                    {"email": f"rahul@{dom}", "first_name": "Rahul", "department": "Sales"},
                    {"email": "attacker@gmail.com", "first_name": "Out", "department": "X"}]
            r = await c.post(f"/phish/audiences/{aid}/recipients", headers=A, json={"rows": rows})
            body = r.json()["data"]
            assert body["added"] == 2 and "attacker@gmail.com" in body["rejected"]
            async with get_async_session() as db:
                stored = {e for (e,) in (await db.execute(select(PhishRecipients.email)
                                         .where(PhishRecipients.audience_id == aid))).all()}
            assert stored == {f"priya@{dom}", f"rahul@{dom}"}          # the outsider was never stored

            # pick the seeded builtin template + a login_reveal landing
            tmpls = (await c.get("/phish/templates", headers=A)).json()["data"]["templates"]
            lands = (await c.get("/phish/landing-pages", headers=A)).json()["data"]["landing_pages"]
            tid = tmpls[0]["id"]
            lid = next(l["id"] for l in lands if l["kind"] == "login_reveal")

            r = await c.post("/phish/campaigns", headers=A, json={"name": f"Q1 {tag}", "audience_id": aid,
                             "template_id": tid, "landing_page_id": lid, "account_id": made["acct"]})
            cid = r.json()["data"]["id"]; made["camp"] = cid

            # launching without a public base URL is refused with the place to set it (the reported error)
            await c.put("/phish/settings", headers=A, json={"verified_domains": [dom], "public_base_url": ""})
            r = await c.post(f"/phish/campaigns/{cid}/launch", headers=A)
            assert r.status_code == 400 and "Phishing simulation > Settings" in r.text and "/api/v1" in r.text
            await c.put("/phish/settings", headers=A, json={"verified_domains": [dom], "public_base_url": "http://t/api/v1"})
            rd = (await c.get("/phish/readiness", headers=A)).json()["data"]
            assert rd["ready"] is True and rd["warning"] is None

            # launch — send is mocked, _decrypt is patched so no real credentials are needed
            with patch.dict("channel_providers.SEND_HTML", {"gmail": fake_send}), \
                 patch("api.v1.channel_account_api._decrypt", lambda s: {"email": f"sim@{dom}", "password": "p"}):
                r = await c.post(f"/phish/campaigns/{cid}/launch", headers=A)
                assert r.status_code == 200, r.text
                assert r.json()["data"]["sent"] == 2
            assert len(sent_mail) == 2
            assert all(h and h.get("X-RADIS-Phishing-Simulation") for (_, _, h) in sent_mail)

            # a recipient's token
            async with get_async_session() as db:
                toks = [t for (t,) in (await db.execute(select(PhishTargets.token)
                                       .where(PhishTargets.campaign_id == cid))).all()]
            tok = toks[0]

            # open pixel (no auth) → GIF; click (no auth) → landing HTML with the safe submit
            assert (await c.get(f"/p/o/{tok}")).headers["content-type"].startswith("image/gif")
            page = (await c.get(f"/p/c/{tok}")).text
            assert "body:'{}'" in page and ".value" not in page

            # the recipient "submits" their password — the endpoint must ignore the body entirely
            assert (await c.post(f"/p/s/{tok}", json={"username": f"priya@{dom}", "password": secret})).status_code == 200
            # and even a malformed body is accepted (proving the body is never parsed)
            assert (await c.post(f"/p/s/{toks[1]}", content=b"not json at all")).status_code == 200

            # the password is nowhere in the database
            async with get_async_session() as db:
                ev = (await db.execute(select(PhishEvents).where(PhishEvents.campaign_id == cid))).scalars().all()
                for e in ev:
                    assert secret not in (e.user_agent or "") and secret not in (e.source_ip or "")
                kinds = {e.kind for e in ev}
                assert "submitted" in kinds and "sent" in kinds
                # there is no column anywhere that could hold it
                assert not any(c.name in ("password", "credential", "secret") for c in PhishTargets.__table__.columns)
                assert not any(c.name in ("password", "credential", "secret") for c in PhishEvents.__table__.columns)

            # results funnel: 2 sent, 1 submitted (and submit implies clicked semantics via rollups)
            res = (await c.get(f"/phish/campaigns/{cid}/results", headers=A)).json()["data"]
            # both targets submitted (one with a password body, one with a malformed body) — both recorded
            assert res["funnel"]["sent"] == 2 and res["funnel"]["submitted"] == 2
            assert len(res["targets"]) == 2 and all("id" in t for t in res["targets"])

            # launch-time re-verification: change the verified domain so the recipients are now "external".
            # The config guard passes (a domain IS set) but build_targets refuses the whole run.
            await c.put("/phish/settings", headers=A, json={"verified_domains": [f"other-{tag}.test"], "public_base_url": "http://t/api/v1"})
            r = await c.post("/phish/campaigns", headers=A, json={"name": f"Q2 {tag}", "audience_id": aid,
                             "template_id": tid, "landing_page_id": lid, "account_id": made["acct"]})
            cid2 = r.json()["data"]["id"]
            r = await c.post(f"/phish/campaigns/{cid2}/launch", headers=A)
            assert r.status_code == 400 and "outside your verified domains" in r.text.lower()
            async with get_async_session() as db:
                await db.execute(delete(PhishCampaigns).where(PhishCampaigns.id == cid2))
                await db.commit()
        finally:
            await cleanup()
            await c.aclose()

    asyncio.run(go())
