"""Administration → Integrations and the display time-zone preference.

    cd src && python -m pytest tests/test_integrations_profile.py -v

The database part runs only with SHELL_IT_DB=1 and DB_* pointing at a scratch
database (it reads every integration table and writes one user's timezone,
restoring it afterwards).
"""
import asyncio
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from api.v1.integrations_api import _mask, _section, _guard, _tcp_reachable  # noqa: E402
from api.v1.me_api import _valid_timezone, MeUpdate  # noqa: E402


class Helpers(unittest.TestCase):
    def test_mask_keeps_identifiers_recognisable_only(self):
        self.assertEqual(_mask("soc-team@example.com"), "so…@example.com")
        self.assertEqual(_mask("+919876543210"), "+91…210")
        self.assertEqual(_mask("short"), "short")
        self.assertEqual(_mask(None), "")

    def test_section_state_is_the_worst_item(self):
        mk = lambda *states: [{"state": s} for s in states]  # noqa: E731
        self.assertEqual(_section("x", "X", "/p", mk("ok", "warn"), empty_hint="")["state"], "warn")
        self.assertEqual(_section("x", "X", "/p", mk("ok", "error", "warn"), empty_hint="")["state"], "error")
        self.assertEqual(_section("x", "X", "/p", mk("ok", "off"), empty_hint="")["state"], "ok")
        empty = _section("x", "X", "/p", [], empty_hint="add one")
        self.assertEqual((empty["state"], empty["configured"], empty["empty_hint"]), ("off", 0, "add one"))

    def test_a_failing_source_is_reported_not_raised(self):
        async def boom():
            raise RuntimeError("relation \"email_connectors\" does not exist")
        out = asyncio.run(_guard("email", "Email connectors", "/app/xdr/email", boom))
        self.assertEqual(out["state"], "error")
        self.assertIn("does not exist", out["error"])

    def test_tcp_probe_of_a_closed_port_is_false(self):
        self.assertFalse(asyncio.run(_tcp_reachable("127.0.0.1", 1, timeout=0.5)))


class TimeZonePreference(unittest.TestCase):
    def test_iana_names_accepted_garbage_rejected(self):
        for tz in ("Asia/Kolkata", "UTC", "Europe/London", "America/Argentina/Buenos_Aires", "Etc/GMT+5"):
            self.assertTrue(_valid_timezone(tz), tz)
        for tz in ("Mars/Olympus", "asia/kolkata", "x; drop table users", "", "../../etc/passwd"):
            self.assertFalse(_valid_timezone(tz), tz)

    def test_profile_update_fields_are_optional(self):
        self.assertIsNone(MeUpdate().timezone)
        self.assertEqual(MeUpdate(timezone="").timezone, "")


@unittest.skipUnless(os.getenv("SHELL_IT_DB") == "1", "needs a scratch PostgreSQL (SHELL_IT_DB=1)")
class AgainstDatabase(unittest.TestCase):
    def test_summary_lists_every_integration(self):
        from api.v1.integrations_api import integrations_summary
        from db.db import get_async_session

        from db.db import async_engine

        async def run():
            try:
                async with get_async_session() as db:
                    return await integrations_summary(db=db, user={"id": 1})
            finally:
                await async_engine.dispose()   # each asyncio.run() is a new loop
        body = asyncio.run(run())
        data = body["data"] if isinstance(body, dict) else body.data
        ids = [s["id"] for s in data["sections"]]
        self.assertEqual(ids, ["agents", "channels", "email", "syslog", "network", "waf", "grafana"])
        for s in data["sections"]:
            self.assertIn(s["state"], ("ok", "warn", "error", "off"))
            self.assertTrue(s["page"].startswith("/app/"))
            self.assertNotIn("credentials_enc", str(s))
            self.assertNotIn("token_sha256", str(s))

    def test_timezone_round_trip(self):
        from fastapi import HTTPException
        from sqlalchemy import select
        from api.v1.me_api import me, update_me
        from db.db import get_async_session, async_engine
        from models.user_model import Users

        class Req:  # what audit() reads from a request
            headers = {}
            client = None
            url = type("U", (), {"path": "/api/v1/me"})()
            method = "PUT"

        async def run():
            async with get_async_session() as db:
                u = (await db.execute(select(Users).order_by(Users.id))).scalars().first()
                actor = {"id": u.id, "email": u.email, "role": u.role}
                before = u.timezone
                try:
                    await update_me(MeUpdate(timezone="Asia/Kolkata"), Req(), db=db, user=actor)
                    got = (await me(db=db, user=actor))
                    tz = (got["data"] if isinstance(got, dict) else got.data)["timezone"]
                    with self.assertRaises(HTTPException) as bad:
                        await update_me(MeUpdate(timezone="Mars/Olympus"), Req(), db=db, user=actor)
                    await update_me(MeUpdate(timezone=""), Req(), db=db, user=actor)
                    cleared = (await me(db=db, user=actor))
                    cleared = (cleared["data"] if isinstance(cleared, dict) else cleared.data)["timezone"]
                    return tz, bad.exception.status_code, cleared
                finally:
                    u = (await db.execute(select(Users).where(Users.id == actor["id"]))).scalars().first()
                    u.timezone = before
                    await db.commit()
                    await async_engine.dispose()
        tz, status, cleared = asyncio.run(run())
        self.assertEqual((tz, status, cleared), ("Asia/Kolkata", 422, None))


if __name__ == "__main__":
    unittest.main()
