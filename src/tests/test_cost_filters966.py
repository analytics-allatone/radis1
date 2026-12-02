"""v9.6.6 - cost delta report: filter by cloud account and by service, the day-over-day period, and the same
filters on a scheduled report (Policies -> Scheduled reports).

    cd src && WAF_IT_DB=1 python -m pytest tests/test_cost_filters966.py -q
"""
import asyncio
import os
import sys
import uuid
from datetime import date, timedelta

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DB = os.getenv("WAF_IT_DB") == "1"


def test_day_over_day_period():
    from cloudmon import analytics as AN
    t = date(2026, 11, 17)
    # yesterday vs the day before; ends exclusive; today's incomplete bill is not part of either
    assert AN.period_bounds("1d", t) == (date(2026, 11, 15), date(2026, 11, 16), date(2026, 11, 16), date(2026, 11, 17))
    prev = [{"service": "Database", "account": "A", "amount": 100.0}]
    cur = [{"service": "Database", "account": "A", "amount": 130.0}, {"service": "Compute", "account": "A", "amount": 5.0}]
    rep = AN.cost_delta(prev, cur, "service", "1d", AN.period_bounds("1d", t), t)
    db = next(l for l in rep["lines"] if l["key"] == "Database")
    assert (db["previous"], db["current"], db["delta"]) == (100.0, 130.0, 30.0)          # one full day each: nothing is normalised
    assert rep["bounds"] == {"previous": ["2026-11-15", "2026-11-15"], "current": ["2026-11-16", "2026-11-16"]}
    assert next(l for l in rep["lines"] if l["key"] == "Compute")["status"] == "new"


def test_schedule_filters_are_cleaned():
    from cloudmon.cost_report import clean_filters, scope_text, PERIOD_OF
    assert clean_filters(None) == {"by": "service"}
    assert clean_filters({"account": "7", "services": " Database , Compute ,", "by": "resource", "period": "1d", "junk": 1}) == \
        {"account": 7, "services": ["Database", "Compute"], "by": "resource", "period": "1d"}
    assert clean_filters({"account": "", "services": []}) == {"by": "service"}
    for bad, word in (({"account": "x"}, "account"), ({"services": 5}, "services"), ({"by": "colour"}, "filters.by"), ({"period": "year"}, "period"),
                      ({"services": [f"s{i}" for i in range(51)]}, "at most 50")):
        with pytest.raises(ValueError, match=word):
            clean_filters(bad)
    assert PERIOD_OF == {"daily": "1d", "weekly": "7d", "monthly": "month"}
    assert scope_text({"filters": {"account": "TCIL_CLOUD", "account_id": 3, "services": ["Database"]}}) == "account TCIL_CLOUD · service Database"
    assert scope_text({"filters": {"account": None, "account_id": None, "services": []}}) == "all accounts, all services"
    assert scope_text({}) == "all accounts, all services"


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_report_by_account_and_service_and_schedule():
    import httpx

    tag = uuid.uuid4().hex[:6]

    async def go():
        from sqlalchemy import delete
        from main import app
        from auth.jwt_auth import create_access_token
        from cloudmon import cost_report
        from compliance import scheduler
        from db.db import create_db_and_tables, get_async_session
        from models.cloudmon_model import CloudCosts, CloudMonAccounts
        from models.compliance_model import ScheduledReports
        await create_db_and_tables()
        H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': f'it-{tag}@bank.in', 'role': 'super_admin'})}"}
        today = date.today()
        y, d2 = today - timedelta(days=1), today - timedelta(days=2)
        async with get_async_session() as db:
            a = CloudMonAccounts(provider="oci", name=f"TCIL-{tag}")
            b = CloudMonAccounts(provider="oci", name=f"ALLATONE-{tag}")
            db.add_all([a, b]); await db.flush()
            aid, bid = a.id, b.id
            rows = [(aid, d2, "Database", 100.0), (aid, y, "Database", 130.0), (aid, d2, "Compute", 40.0), (aid, y, "Compute", 40.0),
                    (bid, d2, "Database", 10.0), (bid, y, "Database", 9.0), (bid, y, "Block Storage", 3.0)]
            for acc, day, svc, amt in rows:
                db.add(CloudCosts(provider="oci", account_id=acc, day=day, service=svc, region="ap-mumbai-1", resource_id="", amount=amt, currency="INR"))
            await db.commit()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        sid = None
        try:
            async def delta(**p):
                r = await c.get("/cloudmon/costs/delta", params={"period": "1d", **p}, headers=H)
                assert r.status_code == 200, r.text
                return r.json()["data"]

            def line(rep, key, account=None):
                return next((l for l in rep["lines"] if l["key"] == key and (account is None or l.get("account") == account)), None)

            # one account: only its lines, and the filter is named in the answer
            rep = await delta(account=aid)
            assert {l["key"] for l in rep["lines"]} == {"Database", "Compute"} and rep["filters"] == {"account_id": aid, "account": f"TCIL-{tag}", "services": []}
            assert (line(rep, "Database")["previous"], line(rep, "Database")["current"]) == (100.0, 130.0) and rep["totals"]["delta"] == 30.0
            # the Database service of that account (what the user asked for), case-insensitive
            rep = await delta(account=aid, service="database")
            assert [l["key"] for l in rep["lines"]] == ["Database"] and rep["totals"]["current"] == 130.0 and rep["filters"]["services"] == ["database"]
            # Database of the other account
            rep = await delta(account=bid, service="Database")
            assert rep["totals"]["previous"] == 10.0 and rep["totals"]["current"] == 9.0
            # two services, one account
            rep = await delta(account=bid, service="Database,Block Storage")
            assert {l["key"] for l in rep["lines"]} == {"Database", "Block Storage"}
            # the services the filter offers: per account, biggest first
            sv = (await c.get("/cloudmon/costs/services", params={"account": aid}, headers=H)).json()["data"]["services"]
            assert [x["service"] for x in sv] == ["Database", "Compute"] and sv[0]["amount"] == 230.0
            # exports carry the same filters
            csv = (await c.get("/cloudmon/costs/export.csv", params={"period": "1d", "account": aid, "service": "Database"}, headers=H)).text.strip().splitlines()
            assert len(csv) == 2 and csv[1].startswith(f"Database,TCIL-{tag},100.0,130.0")
            pdf = await c.get("/cloudmon/costs/export.pdf", params={"period": "1d", "account": aid, "service": "Database"}, headers=H)
            assert pdf.status_code == 200 and pdf.content[:5] == b"%PDF-"

            # a schedule with the same filters: validated ...
            body = {"name": f"db-cost-{tag}", "report_type": "cloud_cost", "cadence": "daily", "run_time": "08:00", "recipients": ["fin@bank.in"]}
            bad = await c.post("/compliance/scheduled-reports", json={**body, "filters": {"account": 99999999}}, headers=H)
            assert bad.status_code == 422 and "cloud account does not exist" in bad.text
            bad = await c.post("/compliance/scheduled-reports", json={**body, "filters": {"by": "colour"}}, headers=H)
            assert bad.status_code == 422 and "filters.by" in bad.text
            r = await c.post("/compliance/scheduled-reports", json={**body, "filters": {"account": str(aid), "services": ["Database"], "x": 1}}, headers=H)
            assert r.status_code in (200, 201), r.text
            sid = r.json()["data"]["id"]
            assert r.json()["data"]["filters"] == {"account": aid, "services": ["Database"], "by": "service"}
            # ... and what it sends is that account's Database, day over day (daily schedule)
            async with get_async_session() as db:
                s = await db.get(ScheduledReports, sid)
                rep = await cost_report.build_for_schedule(db, s.cadence, s.filters)
                assert rep["kind"] == "1d" and [l["key"] for l in rep["lines"]] == ["Database"] and rep["totals"]["current"] == 130.0
                pdf, fname, text = await scheduler.generate(db, s)
                assert pdf[:5] == b"%PDF-" and fname.startswith("guardlynx-cloud-cost-delta-")
                assert f"(account TCIL-{tag} · service Database)" in text and "100.00 → 130.00 INR" in text
                # a weekly schedule without filters keeps the old behaviour: 7 days, every account
                rep = await cost_report.build_for_schedule(db, "weekly", None)
                assert rep["kind"] == "7d" and rep["filters"]["account_id"] is None
        finally:
            await c.aclose()
            async with get_async_session() as db:
                if sid:
                    await db.execute(delete(ScheduledReports).where(ScheduledReports.id == sid))
                await db.execute(delete(CloudCosts).where(CloudCosts.account_id.in_([aid, bid])))
                await db.execute(delete(CloudMonAccounts).where(CloudMonAccounts.id.in_([aid, bid])))
                await db.commit()

    asyncio.run(go())
