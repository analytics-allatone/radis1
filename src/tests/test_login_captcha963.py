"""v9.6.3 — CAPTCHA on the RADIS console login: settings (admin only, the secret never
returned), the three modes, the built-in picture end to end through POST /auth/login, a provider
with a fake verifier, and what happens when the provider cannot be reached.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_login_captcha963.py -q
"""
import asyncio
import os
import sys
import uuid

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DB = os.getenv("WAF_IT_DB") == "1"


def test_failure_window():
    from auth import login_captcha as LC
    ip = f"203.0.113.{uuid.uuid4().int % 250}"
    LC.succeeded(ip)
    assert LC.failures(ip) == 0
    LC.failed(ip, now=1000); LC.failed(ip, now=1100); LC.failed(ip, now=1200)
    assert LC.failures(ip, now=1300) == 3
    assert LC.failures(ip, now=1000 + LC.WINDOW + 50) == 2            # the oldest one aged out
    LC.succeeded(ip)
    assert LC.failures(ip, now=1300) == 0


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_login_captcha_end_to_end():
    import httpx

    tag = uuid.uuid4().hex[:6]
    email, pw = f"cap-{tag}@bank.in", "Corr3ct-horse-battery-2026!"

    async def go():
        from main import app
        from auth import login_captcha as LC
        from auth.crypto import hash_password
        from auth.jwt_auth import create_access_token
        from db.db import create_db_and_tables, get_async_session
        from models.auth_settings_model import AuthSettings
        from models.user_model import Users
        from utils import glx_captcha as C
        from sqlalchemy import delete
        import api.v1.auth_api as A
        await create_db_and_tables()
        H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': f'adm-{tag}@bank.in', 'role': 'super_admin'})}"}
        V = {"Authorization": f"Bearer {create_access_token({'id': 2, 'email': f'ro-{tag}@bank.in', 'role': 'analyst'})}"}
        async with get_async_session() as db:
            db.add(Users(name="Cap", email=email, password=hash_password(pw), role="analyst"))
            await db.commit()
        answers = []
        real = C.new_code

        def known():
            answers.append(real()); return answers[-1]
        C.new_code = known
        calls = []

        def fake_verify(provider, secret, response, ip="", **kw):
            calls.append((provider, secret, response))
            if response == "down":
                return False, "the provider could not be reached (OSError)"
            return response == "solved", "" if response == "solved" else "invalid-input-response"
        LC.VERIFY["fn"] = fake_verify
        for lim in (A._ip_limiter, A._account_limiter, A._captcha_limiter):
            lim.reset("127.0.0.1"); lim.reset(email)
        LC.succeeded("127.0.0.1")
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")

        async def login(password=pw, **extra):
            return await c.post("/login", json={"email": email, "password": password, **extra})

        async def setting(**kw):
            r = await c.put("/login-captcha/settings", json={"mode": "off", "after": 3, "provider": "builtin", **kw}, headers=H)
            assert r.status_code == 200, r.text
            return r.json()["data"]
        try:
            # default: off — sign-in works as before, the page is told nothing is needed
            d = (await c.get("/login-captcha/settings", headers=H)).json()["data"]
            assert d["mode"] in ("off", "always", "after_failures") and [p["id"] for p in d["providers"]] == ["builtin", "turnstile", "hcaptcha", "recaptcha"]
            await setting()
            assert (await c.get("/login-captcha")).json()["data"] == {"required": False}
            assert (await login()).status_code == 200
            # only admins may read or change the setting; it is validated
            assert (await c.get("/login-captcha/settings", headers=V)).status_code == 403
            assert (await c.put("/login-captcha/settings", json={"mode": "always"}, headers=V)).status_code == 403
            assert (await c.get("/login-captcha/settings")).status_code in (401, 403)
            assert (await c.put("/login-captcha/settings", json={"mode": "sometimes"}, headers=H)).status_code == 400
            assert (await c.put("/login-captcha/settings", json={"mode": "always", "provider": "turnstile"}, headers=H)).status_code == 400   # no keys
            assert (await c.put("/login-captcha/settings", json={"mode": "always", "after": 0}, headers=H)).status_code == 422

            # always, built-in picture
            await setting(mode="always")
            ch = (await c.get("/login-captcha")).json()["data"]
            assert ch["required"] is True and ch["provider"] == "builtin" and ch["picture"].startswith("data:image/svg+xml;base64,") and ch["length"] == 5
            assert answers[-1] not in ch["token"]
            r = await login()                                              # no CAPTCHA sent
            assert r.status_code == 428 and "characters from the picture" in r.json()["detail"]
            r = await login(captcha_token=ch["token"], captcha_answer="WRONG")
            assert r.status_code == 428 and "not the characters" in r.json()["detail"]
            r = await login(password="bad-password", captcha_token=ch["token"], captcha_answer=answers[-1])
            assert r.status_code == 401                                    # the CAPTCHA was right, the password was not
            r = await login(captcha_token=ch["token"], captcha_answer=answers[-1])
            assert r.status_code == 428 and "already used" in r.json()["detail"]     # one picture, one attempt
            ch = (await c.get("/login-captcha")).json()["data"]
            r = await login(captcha_token=ch["token"], captcha_answer=answers[-1].lower())
            assert r.status_code == 200 and r.json()["data"]["access_token"], r.text
            A._account_limiter.reset(email); A._ip_limiter.reset("127.0.0.1")

            # after 2 failed sign-ins from this address
            await setting(mode="after_failures", after=2)
            LC.succeeded("127.0.0.1")
            assert (await c.get("/login-captcha")).json()["data"] == {"required": False}
            assert (await login(password="x1")).status_code == 401
            assert (await c.get("/login-captcha")).json()["data"] == {"required": False}
            assert (await login(password="x2")).status_code == 401
            ch = (await c.get("/login-captcha")).json()["data"]
            assert ch["required"] is True
            assert (await login()).status_code == 428                      # the right password alone is not enough now
            r = await login(captcha_token=ch["token"], captcha_answer=answers[-1])
            assert r.status_code == 200
            assert (await c.get("/login-captcha")).json()["data"] == {"required": False}      # a good sign-in clears the count
            A._account_limiter.reset(email); A._ip_limiter.reset("127.0.0.1")

            # a provider: keys needed, the secret is stored encrypted and never returned
            d = await setting(mode="always", provider="hcaptcha", site_key="site-key-1", secret="prov-secret-1")
            assert d["has_secret"] is True and "secret" not in d and "prov-secret-1" not in str(d)
            async with get_async_session() as db:
                row = await db.get(AuthSettings, 1)
                assert row.captcha_secret_enc and "prov-secret-1" not in row.captcha_secret_enc
            d = await setting(mode="always", provider="hcaptcha", site_key="site-key-2")       # the secret is kept when left empty
            assert d["has_secret"] is True and d["site_key"] == "site-key-2"
            ch = (await c.get("/login-captcha")).json()["data"]
            assert ch == {"required": True, "provider": "hcaptcha", "site_key": "site-key-2", "script": "https://js.hcaptcha.com/1/api.js",
                          "widget_class": "h-captcha", "field": "h-captcha-response"}
            assert (await login()).status_code == 428
            assert (await login(captcha_response="nope")).status_code == 428
            assert (await login(captcha_response="solved")).status_code == 200
            assert calls[-1] == ("hcaptcha", "prov-secret-1", "solved")
            # the provider cannot be reached: nobody is locked out of the console (password, rate limit and 2FA still apply)
            assert (await login(captcha_response="down")).status_code == 200
            assert (await login(password="bad", captcha_response="down")).status_code == 401
            # another provider does not inherit the old secret
            assert (await c.put("/login-captcha/settings", json={"mode": "always", "provider": "turnstile", "site_key": "k"}, headers=H)).status_code == 400
        finally:
            C.new_code = real
            LC.VERIFY["fn"] = C.verify_provider
            await c.put("/login-captcha/settings", json={"mode": "off", "after": 3, "provider": "builtin"}, headers=H)
            await c.aclose()
            for lim in (A._ip_limiter, A._account_limiter, A._captcha_limiter):
                lim.reset("127.0.0.1"); lim.reset(email)
            LC.succeeded("127.0.0.1")
            async with get_async_session() as db:
                await db.execute(delete(Users).where(Users.email == email))
                await db.commit()

    asyncio.run(go())
