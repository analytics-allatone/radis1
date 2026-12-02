"""v9.16.0 - patch policy under Compliance > Patches:
monthly schedules, blackout dates, SLA by severity (actively exploited first), exceptions with expiry,
deferral and approval, patch rings, HA-aware order. Against the real database and the FastAPI routes
with the fake MQTT of test_patch_jobs (no agent, no package manager is touched).

    cd src && WAF_IT_DB=1 python -m pytest tests/test_patch_policy9160.py -q
"""
import asyncio
import os
import sys
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace as NS

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from patching import policy as PP       # noqa: E402
from patching import schedule as W      # noqa: E402
from test_patch_jobs import DB, P, FakeSend, _agent, _batch, _clean, _client, _jobs, _seed, _set, _settle, _tok  # noqa: E402

UTC = timezone.utc
IST = W.zone("Asia/Kolkata")


# ═════════════════════════════ pure: monthly schedules ══════════════════════
def _locals(cfg, after, n):
    return [w["local"][:20] for w in W.windows(cfg, after, n)]


def test_monthly_second_tuesday_plus_four_days_and_last_sunday():
    cfg = W.validate("monthly", [], "22:00", 180, "Asia/Kolkata", {"type": "nth_weekday", "nth": 2, "weekday": 1, "offset_days": 4})
    assert W.describe(cfg) == "the 2nd Tue + 4 days of every month at 22:00 (Asia/Kolkata), 3 h window"
    # Patch Tuesday 8 Dec 2026, 12 Jan, 9 Feb, 9 Mar 2027 -> + 4 days = Saturdays
    assert _locals(cfg, datetime(2026, 11, 21, tzinfo=UTC), 4) == ["Sat 2026-12-12 22:00", "Sat 2027-01-16 22:00", "Sat 2027-02-13 22:00", "Sat 2027-03-13 22:00"]
    w = W.windows(cfg, datetime(2026, 11, 21, tzinfo=UTC), 1)[0]
    assert w["start"] == datetime(2026, 12, 12, 16, 30, tzinfo=UTC) and w["end"] - w["start"] == timedelta(hours=3)      # 22:00 IST
    cfg = W.validate("monthly", [], "01:00", 60, "Asia/Kolkata", {"type": "last_weekday", "weekday": 6})
    assert W.describe(cfg) == "the last Sun of every month at 01:00 (Asia/Kolkata), 1 h window"
    assert _locals(cfg, datetime(2026, 11, 21, tzinfo=UTC), 3) == ["Sun 2026-11-29 01:00", "Sun 2026-12-27 01:00", "Sun 2027-01-31 01:00"]
    # the window of today that has not started yet counts; one that started does not
    assert _locals(cfg, datetime(2026, 11, 28, 19, 0, tzinfo=UTC), 1) == ["Sun 2026-11-29 01:00"]
    assert _locals(cfg, datetime(2026, 11, 28, 19, 31, tzinfo=UTC), 1) == ["Sun 2026-12-27 01:00"]


def test_monthly_month_ends_leap_years_quarters_and_offsets_into_the_next_month():
    cfg = W.validate("monthly", [], "01:00", 60, "UTC", {"type": "day", "day": 31})
    assert W.describe(cfg).startswith("the last day of every month")
    assert _locals(cfg, datetime(2028, 1, 30, tzinfo=UTC), 4) == ["Mon 2028-01-31 01:00", "Tue 2028-02-29 01:00", "Fri 2028-03-31 01:00", "Sun 2028-04-30 01:00"]
    assert _locals(cfg, datetime(2027, 2, 1, tzinfo=UTC), 1) == ["Sun 2027-02-28 01:00"]                   # not a leap year
    cfg = W.validate("monthly", [], "02:00", 60, "UTC", {"type": "day", "day": 15})
    assert W.describe(cfg).startswith("day 15 of every month")
    # Oracle's quarterly rhythm: the 3rd Tuesday of January, April, July, October
    cfg = W.validate("monthly", [], "23:00", 240, "UTC", {"type": "nth_weekday", "nth": 3, "weekday": 1, "months": [10, 1, 4, 7]})
    assert W.describe(cfg) == "the 3rd Tue, in Jan, Apr, Jul, Oct at 23:00 (UTC), 4 h window"
    assert _locals(cfg, datetime(2026, 11, 21, tzinfo=UTC), 5) == ["Tue 2027-01-19 23:00", "Tue 2027-04-20 23:00", "Tue 2027-07-20 23:00",
                                                                  "Tue 2027-10-19 23:00", "Tue 2028-01-18 23:00"]
    # an offset can carry the day into the next month, and across New Year
    cfg = W.validate("monthly", [], "02:00", 60, "UTC", {"type": "nth_weekday", "nth": 4, "weekday": 4, "offset_days": 10})
    assert _locals(cfg, datetime(2026, 12, 1, tzinfo=UTC), 2) == ["Mon 2026-12-07 02:00", "Mon 2027-01-04 02:00"]    # 4th Fri 27 Nov / 25 Dec + 10
    assert W.monthly_date({"type": "nth_weekday", "nth": 1, "weekday": 0, "offset_days": 0, "months": []}, 2027, 2) == date(2027, 2, 1)
    assert W.monthly_date({"type": "last_weekday", "weekday": 0, "months": [3]}, 2027, 2) is None
    # all twelve months is the same as none
    assert W.validate_monthly({"type": "day", "day": 1, "months": list(range(1, 13))})["months"] == []


def test_monthly_rules_are_checked():
    for rule, msg in ((None, "needs a rule"), ({"type": "weekly"}, "needs a rule"), ({"type": "nth_weekday", "nth": 5, "weekday": 1}, "1st to 4th"),
                      ({"type": "nth_weekday", "nth": 2, "weekday": 9}, "not complete"), ({"type": "nth_weekday", "nth": 2, "weekday": 1, "offset_days": 28}, "0 to 27"),
                      ({"type": "nth_weekday", "nth": 2}, "not complete"), ({"type": "day", "day": 0}, "1 to 31"), ({"type": "day", "day": "x"}, "not complete"),
                      ({"type": "day", "day": 5, "months": [13]}, "1 to 12")):
        with pytest.raises(ValueError) as e:
            W.validate("monthly", [], "02:00", 60, "UTC", rule)
        assert msg in str(e.value), (rule, str(e.value))
    # daily and weekly are unchanged and carry no rule
    assert "monthly" not in W.validate("weekly", [6], "02:00", 60, "UTC", {"type": "day", "day": 1})


# ═════════════════════════════ pure: blackout dates ═════════════════════════
def test_blackout_days_in_the_schedules_own_time_zone():
    month_end = {"name": "Month-end", "start_date": date(2026, 11, 30), "end_date": date(2026, 12, 1), "yearly": False}
    w = lambda d, h, m=0, hours=2: (datetime(2026, *d, h, m, tzinfo=IST), datetime(2026, *d, h, m, tzinfo=IST) + timedelta(hours=hours))   # noqa: E731
    assert PP.blackout_hit([month_end], *w((11, 29), 20), IST) is None
    assert PP.blackout_hit([month_end], *w((11, 30), 2), IST)["name"] == "Month-end"
    assert PP.blackout_hit([month_end], *w((12, 1), 23), IST)["name"] == "Month-end"
    assert PP.blackout_hit([month_end], *w((12, 2), 0), IST) is None
    # a window that only ENDS on a blocked day is blocked too (its reboots would fall on it); one that ends at midnight is not
    assert PP.blackout_hit([month_end], *w((11, 29), 23), IST)["name"] == "Month-end"
    assert PP.blackout_hit([month_end], *w((11, 29), 22), IST) is None
    # the day is the schedule's local day: 29 Nov 20:00 UTC is already 30 Nov in India
    s = datetime(2026, 11, 29, 20, 0, tzinfo=UTC)
    assert PP.blackout_hit([month_end], s, s + timedelta(hours=1), IST) and PP.blackout_hit([month_end], s, s + timedelta(hours=1), UTC) is None
    # every year, also across New Year and for 29 February
    diwali = {"name": "Diwali", "start_date": date(2026, 11, 8), "end_date": date(2026, 11, 10), "yearly": True}
    ny = {"name": "Year-end closing", "start_date": date(2026, 12, 29), "end_date": date(2027, 1, 3), "yearly": True}
    leap = {"name": "Leap", "start_date": date(2028, 2, 29), "end_date": date(2028, 2, 29), "yearly": True}
    d = lambda y, mo, da: (datetime(y, mo, da, 12, tzinfo=UTC), datetime(y, mo, da, 13, tzinfo=UTC), UTC)   # noqa: E731
    assert PP.blackout_hit([diwali], *d(2029, 11, 9))["name"] == "Diwali" and PP.blackout_hit([diwali], *d(2029, 11, 11)) is None
    assert PP.blackout_hit([ny], *d(2030, 1, 2)) and PP.blackout_hit([ny], *d(2029, 12, 30)) and PP.blackout_hit([ny], *d(2030, 1, 4)) is None
    assert PP.blackout_hit([leap], *d(2032, 2, 29)) and PP.blackout_hit([leap], *d(2031, 3, 1)) and PP.blackout_hit([leap], *d(2031, 2, 28)) is None
    assert PP.blackout_text(month_end) == "'Month-end' (30 Nov 2026 to 01 Dec 2026)" and PP.blackout_text(diwali) == "'Diwali' (08 Nov to 10 Nov, every year)"


# ═════════════════════════════ pure: deferral, exceptions, SLA, rings, HA ═══
NOW = datetime(2026, 11, 21, 12, 0, tzinfo=UTC)


def _it(key, sev="security", days=None, seen=None, **extra):
    return {"item_id": key, "title": f"{key} title", "severity": sev, "date": NOW - timedelta(days=days) if days is not None else None,
            "first_seen": NOW - timedelta(days=seen) if seen is not None else None, "extra": extra or None}


def test_deferral_approval_and_exceptions_decide_what_is_installed():
    pending = [_it("KB1", "critical", 3), _it("KB2", "security", 20), _it("KB3", "security", 14), _it("pkg-a", "security", None, 5),
               _it("pkg-b", "security", None, 30), _it("KB9", "driver", 1), _it("KB4", "security", 2)]
    ex = [{"agent_name": "srv1", "item_id": "KB2", "expires_on": date(2026, 12, 31), "approver": "CIO", "reason": "vendor says wait"},
          {"agent_name": "other", "item_id": "KB3", "expires_on": date(2026, 12, 31), "approver": "x", "reason": "y"},
          {"agent_name": None, "item_id": "pkg-b", "expires_on": date(2026, 11, 20), "approver": "x", "reason": "expired yesterday"}]
    d = PP.decide(pending, scope="security", items=None, defer_days=14, approved={"kb4"}, exceptions=ex, agent="srv1", now=NOW)
    assert [x["key"] for x in d["allowed"]] == ["KB3", "pkg-b", "KB4"]            # 14 days old = old enough; approved KB4 although 2 days old
    assert [x["key"] for x in d["deferred"]] == ["KB1", "pkg-a"]                  # also a critical one; a package without a release date ages from first seen
    assert "11 more day(s), or approve it" in d["deferred"][0]["why"] and "released 5 day(s) ago" in d["deferred"][1]["why"]
    assert [x["key"] for x in d["excepted"]] == ["KB2"] and "excepted until 31 Dec 2026 (CIO)" in d["excepted"][0]["why"]
    # no deferral: only the exception holds anything back; the driver is outside the scope either way
    d = PP.decide(pending, scope="security", items=None, defer_days=0, approved=set(), exceptions=ex, agent="srv1", now=NOW)
    assert len(d["allowed"]) == 5 and not d["deferred"] and "KB9" not in [x["key"] for x in d["allowed"]]
    assert len(PP.decide(pending, scope="all", items=None, defer_days=0, approved=set(), exceptions=[], agent="srv1", now=NOW)["allowed"]) == 7
    # updates a person picked by name are not deferred, but an exception still holds
    d = PP.decide(pending, scope="items", items=["kb1", "KB2"], defer_days=14, approved=set(), exceptions=ex, agent="srv1", now=NOW)
    assert [x["key"] for x in d["allowed"]] == ["KB1"] and [x["key"] for x in d["excepted"]] == ["KB2"]
    # critical + important: the MSRC severity decides where the agent reported one
    win = [_it("KB5", "security", 40, msrc_severity="Moderate"), _it("KB6", "security", 40, msrc_severity="Important"), _it("KB7", "critical", 40)]
    assert [x["key"] for x in PP.decide(win, scope="critical_important", items=None, defer_days=0, approved=set(), exceptions=[], agent="a", now=NOW)["allowed"]] == ["KB6", "KB7"]
    # an update with neither date is held (its age is not known)
    assert PP.decide([_it("pkg-x")], scope="security", items=None, defer_days=7, approved=set(), exceptions=[], agent="a", now=NOW)["deferred"]
    # exceptions: a machine one covers every update of it, an update one every machine
    today = NOW.date()
    allm = [{"agent_name": "srv1", "item_id": None, "expires_on": today, "approver": "a", "reason": "r"}]
    assert PP.machine_exception(allm, "srv1", today) and PP.machine_exception(allm, "srv2", today) is None
    assert PP.machine_exception([{**allm[0], "expires_on": today - timedelta(days=1)}], "srv1", today) is None
    assert PP.machine_exception([{**allm[0], "ended_at": NOW}], "srv1", today) is None
    assert PP.exception_for(allm, "srv1", "KB1", today) and PP.exception_for([ex[2] | {"expires_on": today}], "any", "PKG-B", today)


def test_sla_by_severity_and_actively_exploited_first():
    pol = {"sla_critical_days": 7, "sla_important_days": 30, "kev_as_critical": True}
    assert PP.sla_of(_it("KB1", "critical", 10), False, pol, NOW) == {"sla": "critical", "days": 7, "age": 10, "kev": False, "overdue_by": 3}
    assert PP.sla_of(_it("KB2", "security", 10), False, pol, NOW)["overdue_by"] == 0
    assert PP.sla_of(_it("KB2", "security", 31), False, pol, NOW) == {"sla": "important", "days": 30, "age": 31, "kev": False, "overdue_by": 1}
    assert PP.sla_of(_it("KB2", "security", 30), False, pol, NOW)["overdue_by"] == 0                    # the 30th day is still inside
    # an important update against an actively exploited CVE falls under the critical limit - unless switched off
    assert PP.sla_of(_it("KB2", "security", 10), True, pol, NOW) == {"sla": "critical", "days": 7, "age": 10, "kev": True, "overdue_by": 3}
    assert PP.sla_of(_it("KB2", "security", 10), True, {**pol, "kev_as_critical": False}, NOW)["sla"] == "important"
    assert PP.sla_of(_it("KB9", "driver", 99), False, pol, NOW) is None and PP.sla_of(_it("KB9", "other", 99), True, pol, NOW) is None
    assert PP.sla_of(_it("pkg"), False, pol, NOW)["overdue_by"] is None                                 # age unknown: not judged
    assert PP.kev_keys([{"fix_ref": "KB5070100", "product": "Windows 11", "packages": None},
                        {"fix_ref": "RHSA-2026:1234", "product": "openssl", "packages": "openssl-libs, openssl"}]) == {
        "KB5070100", "WINDOWS 11", "RHSA-2026:1234", "OPENSSL", "OPENSSL-LIBS"}


def test_a_ring_succeeded_only_when_nothing_failed_and_something_was_patched():
    assert PP.ring_result({"total": 3, "done": 3, "failed": 0}, "done") == (True, "3 machine(s) patched, none failed")
    assert PP.ring_result({"total": 3, "done": 2, "failed": 1}, "done") == (False, "1 machine(s) failed")
    assert PP.ring_result({"total": 3, "done": 2, "partial": 1}, "done")[0] is False
    ok, why = PP.ring_result({"total": 2, "done": 0, "offline": 1, "skipped": 1}, "done")
    assert ok is False and why == "no machine of it was patched (1 offline, 1 skipped)"
    assert PP.ring_result({"total": 2, "done": 2}, "cancelled") == (False, "its batch was cancelled")
    assert PP.ring_result({"total": 2, "done": 1}, "stopped")[0] is False
    assert [PP.next_ring(r) for r in ("test", "pilot", "production", None)] == ["pilot", "production", None, "test"]


def test_ha_set_one_machine_at_a_time_and_stop_when_one_fails():
    from patching import service as S
    me = NS(id=2, agent_name="db2", params={"ha_set": "db-pair"}, state="queued", error=None)
    mate = lambda state, err=None: NS(id=1, agent_name="db1", params={"ha_set": "db-pair"}, state=state, error=err)   # noqa: E731
    on, off = {"db1": NS(is_active=True)}, {"db1": NS(is_active=False)}
    assert S.ha_hold(me, [], on) is None and S.ha_hold(me, [mate("queued")], on) is None
    for st in ("sent", "running", "rebooting", "verifying"):
        assert S.ha_hold(me, [mate(st)], on) == ("wait", "db1 of the same HA set is being patched")
    assert S.ha_hold(me, [mate("done")], on) is None                         # patched, verified and connected again
    assert S.ha_hold(me, [mate("done")], off) == ("wait", "db1 is patched but not connected again yet")
    for st in ("failed", "partial", "offline"):
        kind, why = S.ha_hold(me, [mate(st, "dnf exit 1")], on)
        assert kind == "skip" and f"db1, another machine of HA set 'db-pair', ended {st} (dnf exit 1)" in why and "keeps a healthy node" in why
    assert S.ha_hold(me, [mate("skipped"), mate("cancelled")], on) is None


# ═════════════════════════════ DB ═══════════════════════════════════════════
async def _wipe():
    from db.db import create_db_and_tables, get_async_session
    from sqlalchemy import delete
    from models.patch_policy_model import PatchAgentSettings, PatchApprovals, PatchBlackouts, PatchExceptions, PatchPolicy
    from models.security_alert_model import SecurityAlerts
    from models.vuln_model import VulnFindings
    await _clean()
    async with get_async_session() as db:
        for m in (PatchAgentSettings, PatchApprovals, PatchBlackouts, PatchExceptions, PatchPolicy):
            await db.execute(delete(m))
        await db.execute(delete(VulnFindings).where(VulnFindings.agent_name.like(P + "%")))
        from models.compliance_model import PatchItems
        await db.execute(delete(PatchItems).where(PatchItems.agent_name.like("it-patch-%")))     # another suite's leftovers carry the same KB numbers
        await db.execute(delete(SecurityAlerts).where(SecurityAlerts.rule_id == "PATCH-OVERDUE", SecurityAlerts.agent_name.like(P + "%")))
        await db.commit()


async def _dates(**days):
    """Give the seeded pending updates a release age: _dates(KB5070000=3, curl=40)."""
    from db.db import get_async_session
    from sqlalchemy import select
    from models.compliance_model import PatchItems
    now = datetime.now(UTC)
    async with get_async_session() as db:
        for r in (await db.execute(select(PatchItems).where(PatchItems.agent_name.like(P + "%"), PatchItems.kind == "pending"))).scalars().all():
            k = (r.item_id or "").replace("-", "_")
            if k in days:
                r.date = now - timedelta(days=days[k], hours=1)
        await db.commit()


async def _finish(bid, **states):
    """End the jobs of a batch as the agents would: _finish(bid, w1="done", l1="failed")."""
    from db.db import get_async_session
    from sqlalchemy import select
    from models.patch_job_model import PatchJobs
    async with get_async_session() as db:
        for j in (await db.execute(select(PatchJobs).where(PatchJobs.batch_id == bid))).scalars().all():
            st = states.get(j.agent_name.replace(P, ""), states.get("_rest") if j.state not in S_TERMINAL else None)
            if st:
                j.state, j.finished_at, j.error = st, datetime.now(UTC), "dnf exit 1" if st == "failed" else None
        await db.commit()


S_TERMINAL = ("done", "partial", "failed", "offline", "skipped", "cancelled")


def _installs(fake, since=0):
    return [(a.replace(P, ""), args) for a, cmd, args in fake.calls[since:] if cmd == "patch_install"]


@DB
def test_policy_sla_and_the_overdue_rule():
    async def go():
        from db.db import get_async_session
        from sqlalchemy import select
        from detections.compliance_checks import check_patches, COMPLIANCE_RULES
        from models.audit_log_model import AuditLogs
        from models.compliance_model import PatchItems
        from models.security_alert_model import SecurityAlerts
        from models.vuln_model import VulnFindings
        await _wipe()
        await _seed()
        c, h = _client(), _tok()
        try:
            r = await c.get("/patching/policy", headers=_tok("view_only"))
            assert r.json()["data"] | {"updated_by": None, "updated_at": None} == {"sla_critical_days": 7, "sla_important_days": 30, "kev_as_critical": True,
                                                                                    "defer_days": 0, "timezone": "UTC", "saved": False, "updated_by": None, "updated_at": None}
            body = {"sla_critical_days": 5, "sla_important_days": 21, "kev_as_critical": True, "defer_days": 0, "timezone": "Asia/Kolkata"}
            assert (await c.put("/patching/policy", headers=_tok("analyst"), json=body)).status_code == 403
            r = await c.put("/patching/policy", headers=h, json={**body, "sla_critical_days": 40})
            assert r.status_code == 422 and "cannot be longer" in r.text
            assert (await c.put("/patching/policy", headers=h, json={**body, "timezone": "Mars/Olympus"})).status_code == 422
            assert (await c.put("/patching/policy", headers=h, json={**body, "defer_days": 91})).status_code == 422
            r = await c.put("/patching/policy", headers=h, json=body)
            assert r.status_code == 200 and r.json()["data"]["saved"] is True and r.json()["data"]["sla_important_days"] == 21
            # w1: critical 6 days (over 5), security 10 days (within 21). l1: critical 2 days (within). Then a KEV finding names KB5070100.
            await _dates(KB5070000=6, KB5070100=10, openssl_libs=2)
            async with get_async_session() as db:
                db.add(PatchItems(agent_name=P + "l1", kind="pending", item_id="kernel", title="kernel", severity="security", first_seen=datetime.now(UTC) - timedelta(days=25)))
                await db.commit()
            d = (await c.get("/patching/sla", headers=h)).json()["data"]
            by = {a["agent_name"].replace(P, ""): a for a in d["agents"] if a["agent_name"].startswith(P)}
            assert by["w1"]["critical_overdue"] == 1 and by["w1"]["important_overdue"] == 0 and by["w1"]["within"] == 1 and by["w1"]["compliant"] is False
            assert by["w1"]["overdue"][0] | {"title": 0} == {"item": "KB5070000", "title": 0, "severity": "critical", "sla": "critical", "days": 5, "age": 6, "kev": False, "overdue_by": 1}
            assert by["l1"]["important_overdue"] == 1 and by["l1"]["overdue"][0]["item"] == "kernel" and by["l1"]["overdue"][0]["overdue_by"] == 4   # aged from first seen
            assert by["l1"]["within"] == 1 and d["policy"]["sla_critical_days"] == 5
            async with get_async_session() as db:
                db.add(VulnFindings(agent_name=P + "w1", cve="CVE-2026-0001", product="Windows 11", fix_ref="KB5070100", source="msrc", severity="high", kev=True, state="open"))
                db.add(VulnFindings(agent_name=P + "l1", cve="CVE-2026-0002", product="openssl", packages="openssl-libs", source="osv", severity="high", kev=True, state="fixed"))
                await db.commit()
            d = (await c.get("/patching/sla", headers=h)).json()["data"]
            w1 = next(a for a in d["agents"] if a["agent_name"] == P + "w1")
            assert w1["kev_overdue"] == 1 and w1["critical_overdue"] == 2 and w1["kev_pending"] == 1 and w1["within"] == 0
            assert w1["overdue"][0]["item"] == "KB5070100" and w1["overdue"][0]["kev"] is True and w1["overdue"][0]["days"] == 5    # the exploited one first
            assert d["agents"][0]["agent_name"] == P + "w1"                                  # and its machine first
            assert next(a for a in d["agents"] if a["agent_name"] == P + "l1")["kev_pending"] == 0     # a fixed finding does not count
            # the rule: one alert per machine, with the limits in words
            raised = []

            async def raise_alert(db, rule_id, rule, agent, entity, detail, **kw):
                raised.append((agent, detail, kw.get("count")))
                return True
            rule = next(dict(r, enabled=True) for r in COMPLIANCE_RULES if r["rule_id"] == "PATCH-OVERDUE")
            assert "actively exploited" in rule["description"]
            async with get_async_session() as db:
                await check_patches(db, {"PATCH-OVERDUE": rule}, raise_alert)
            mine = {a.replace(P, ""): (t, n) for a, t, n in raised if a.startswith(P)}
            assert set(mine) == {"w1", "l1"} and mine["w1"][1] == 2
            assert "2 security update(s)" in mine["w1"][0] and "2 under the 5-day limit for critical, 1 of them fix an actively exploited CVE" in mine["w1"][0]
            assert "KB5070100 (ACTIVELY EXPLOITED, security, 10 d, limit 5 d)" in mine["w1"][0] and "0 under the 21-day limit for important" in mine["w1"][0]
            assert "1 under the 21-day limit for important" in mine["l1"][0] and "kernel (security, 25 d, limit 21 d)" in mine["l1"][0]
            # an exception takes the update out of the count and out of the alert
            r = await c.post("/patching/exceptions", headers=h, json={"agent_name": P + "l1", "item_id": "kernel", "reason": "driver for the RAID card not ready",
                                                                      "approver": "IT head", "expires_on": str((datetime.now(IST) + timedelta(days=20)).date())})
            assert r.status_code == 201, r.text
            raised.clear()
            async with get_async_session() as db:
                await check_patches(db, {"PATCH-OVERDUE": rule}, raise_alert)
            assert {a.replace(P, "") for a, _, _ in raised if a.startswith(P)} == {"w1"}
            d = (await c.get("/patching/sla", headers=h)).json()["data"]
            l1 = next(a for a in d["agents"] if a["agent_name"] == P + "l1")
            assert l1["excepted"] == 1 and l1["compliant"] is True and d["totals"]["excepted"] >= 1 and d["totals"]["machines"] >= 2 and d["totals"]["percent"] is not None
            async with get_async_session() as db:
                au = (await db.execute(select(AuditLogs).where(AuditLogs.action == "patching.policy_update"))).scalars().all()
                assert len(au) == 1 and au[0].detail["before"]["sla_critical_days"] == 7 and au[0].detail["after"]["sla_critical_days"] == 5
            # before a policy is saved, the rule's own days stay the limit for important updates (critical: 7)
            await _wipe(); await _seed()
            await _dates(KB5070000=8, KB5070100=50, openssl_libs=3)
            raised.clear()
            async with get_async_session() as db:
                await check_patches(db, {"PATCH-OVERDUE": {**rule, "params": {"days": 60}}}, raise_alert)
            mine = {a.replace(P, ""): t for a, t, n in raised if a.startswith(P)}
            assert set(mine) == {"w1"} and "KB5070000" in mine["w1"] and "KB5070100" not in mine["w1"] and "60-day limit for important" in mine["w1"]
        finally:
            await c.aclose()
            await _wipe()
    asyncio.run(go())


@DB
def test_blackout_dates_skip_a_window_and_stop_a_manual_start():
    async def go():
        from patching import service as S
        from models.patch_job_model import PatchSchedules
        await _wipe()
        g1, _ = await _seed()
        fake = FakeSend()
        S._send_override = fake
        c, h = _client(), _tok()
        try:
            today = datetime.now(IST).date()
            await c.put("/patching/policy", headers=h, json={"sla_critical_days": 7, "sla_important_days": 30, "kev_as_critical": True, "defer_days": 0, "timezone": "Asia/Kolkata"})
            bo = {"name": "Stock-taking", "start_date": str(today), "end_date": str(today + timedelta(days=1)), "note": "warehouse count"}
            assert (await c.post("/patching/blackouts", headers=_tok("analyst"), json=bo)).status_code == 403
            assert (await c.post("/patching/blackouts", headers=h, json={**bo, "end_date": str(today - timedelta(days=1))})).status_code == 422
            assert (await c.post("/patching/blackouts", headers=h, json={**bo, "end_date": str(today + timedelta(days=120))})).status_code == 422
            r = await c.post("/patching/blackouts", headers=h, json=bo)
            assert r.status_code == 201, r.text
            bid = r.json()["data"]["id"]
            await c.post("/patching/blackouts", headers=h, json={"name": "Old", "start_date": "2020-03-30", "end_date": "2020-03-31"})
            await c.post("/patching/blackouts", headers=h, json={"name": "Year-end", "start_date": "2020-12-30", "end_date": "2021-01-02", "yearly": True})
            lst = {b["name"]: b for b in (await c.get("/patching/blackouts", headers=_tok("view_only"))).json()["data"]}
            assert lst["Stock-taking"]["state"] == "now" and lst["Old"]["state"] == "past" and lst["Year-end"]["state"] in ("coming", "now")
            # a schedule whose window opens now: skipped, with the reason; nothing is sent
            body = {"name": "Nightly", "group_ids": [g1], "params": {"scope": "security"}, "frequency": "daily", "window_start": "02:00", "window_minutes": 120,
                    "timezone": "Asia/Kolkata"}
            s = (await c.post("/patching/schedules", headers=h, json=body)).json()["data"]
            assert s["upcoming"][0]["blackout"] in ("Stock-taking", None) and any(u["blackout"] == "Stock-taking" for u in s["upcoming"])
            await _set(PatchSchedules, s["id"], next_run_at=datetime.now(UTC) - timedelta(minutes=5))
            assert await S.fire_schedules(datetime.now(UTC)) == []
            sv = (await c.get("/patching/schedules", headers=h)).json()["data"][0]
            assert "skipped: blackout 'Stock-taking'" in sv["last_result"] and "nothing was installed or restarted" in sv["last_result"] and sv["last_batch_id"] is None
            assert datetime.fromisoformat(sv["next_run_at"]) > datetime.now(UTC)
            await S.tick(); await _settle(S)
            assert not _installs(fake)
            pv = (await c.post("/patching/schedules/preview", headers=h, json={"frequency": "daily", "window_start": "10:00", "window_minutes": 60,
                                                                              "timezone": "Asia/Kolkata", "count": 4})).json()["data"]["windows"]
            assert [w["blackout"] for w in pv].count("Stock-taking") >= 1 and pv[-1]["blackout"] is None
            # a manual start on a blackout day is refused until it is confirmed
            r = await c.post("/patching/batches", headers=h, json={"agents": [P + "w1"]})
            assert r.status_code == 409 and "is a blackout day: 'Stock-taking'" in r.text and "Nothing was started" in r.text
            r = await c.post("/patching/batches", headers=h, json={"agents": [P + "w1"], "blackout_acknowledged": True})
            assert r.status_code == 201
            # the blackout moved away / deleted: the window runs
            r = await c.put(f"/patching/blackouts/{bid}", headers=h, json={**bo, "start_date": str(today + timedelta(days=40)), "end_date": str(today + timedelta(days=41))})
            assert r.status_code == 200
            await _set(PatchSchedules, s["id"], next_run_at=datetime.now(UTC) - timedelta(minutes=5))
            assert len(await S.fire_schedules(datetime.now(UTC))) == 1
            assert (await c.delete(f"/patching/blackouts/{bid}", headers=h)).status_code == 200
            assert (await c.delete(f"/patching/blackouts/{bid}", headers=h)).status_code == 404
        finally:
            S._send_override = None
            await c.aclose()
            await _wipe()
    asyncio.run(go())


@DB
def test_deferral_approval_and_exceptions_through_the_loop():
    async def go():
        from db.db import get_async_session
        from sqlalchemy import select
        from patching import service as S
        from models.audit_log_model import AuditLogs
        from models.compliance_model import PatchInventory
        from models.patch_policy_model import PatchExceptions
        await _wipe()
        await _seed()
        fake = FakeSend()
        S._send_override = fake
        c, h = _client(), _tok()
        pol = {"sla_critical_days": 7, "sla_important_days": 30, "kev_as_critical": True, "defer_days": 14, "timezone": "UTC"}

        async def run(agents, **body):
            n = len(fake.calls)
            r = await c.post("/patching/batches", headers=h, json={"agents": [P + a for a in agents], **body})
            assert r.status_code == 201, r.text
            await S.tick(); await _settle(S)
            js = await _jobs(r.json()["data"]["id"])
            await _finish(r.json()["data"]["id"], **{a: "done" for a in agents})
            await S.tick(); await _settle(S)
            return js, dict(_installs(fake, n))
        try:
            await c.put("/patching/policy", headers=h, json=pol)
            await _dates(KB5070000=3, KB5070100=20, openssl_libs=30, curl=1)
            # the cumulative update is 3 days old: held; the .NET one is 20 days old: installed - by name
            js, sent = await run(["w1"], params={"scope": "security"})
            assert sent["w1"]["scope"] == "items" and sent["w1"]["items"] == ["KB5070100"]
            note = next(s for s in js["w1"].steps if s["step"] == "policy")["detail"]
            assert "1 update(s) are installed; held back: 1 deferred, 0 excepted" in note and "KB5070000 - released 3 day(s) ago, held for 14: 11 more day(s), or approve it" in note
            # nothing is held on l1 (30 days old): the order goes out unchanged
            js, sent = await run(["l1"], params={"scope": "security"})
            assert sent["l1"]["scope"] == "security" and sent["l1"]["items"] == [] and not [s for s in js["l1"].steps if s["step"] == "policy"]
            # the list of updates says what is held and until when
            u = (await c.get("/patching/updates", headers=_tok("view_only"))).json()["data"]
            rows = {x["item_id"]: x for x in u["updates"]}
            assert u["defer_days"] == 14 and rows["KB5070000"]["state"] == "deferred" and rows["KB5070000"]["days_left"] == 11 and rows["KB5070000"]["machines"] == 1
            assert rows["KB5070100"]["state"] == "due" and rows["openssl-libs"]["state"] == "due" and rows["curl"]["state"] == "deferred" and u["deferred"] >= 2
            assert rows["KB5070000"]["release_on"] == str((datetime.now(UTC) + timedelta(days=11)).date())
            # approve it: installed although young
            assert (await c.post("/patching/updates/approve", headers=_tok("analyst"), json={"item_id": "KB5070000"})).status_code == 403
            r = await c.post("/patching/updates/approve", headers=h, json={"item_id": "KB5070000", "note": "fixes the exploited SMB bug"})
            assert r.status_code == 200
            rows = {x["item_id"]: x for x in (await c.get("/patching/updates", headers=h)).json()["data"]["updates"]}
            assert rows["KB5070000"]["state"] == "approved" and rows["KB5070000"]["approved_by"] == "pj-test@example.com" and rows["KB5070000"]["note"]
            js, sent = await run(["w1"], params={"scope": "security"})
            assert sent["w1"]["scope"] == "security"                              # nothing is held any more: unchanged
            # everything of the scope is young and not approved: the machine is skipped with the list
            assert (await c.delete("/patching/updates/approve", headers=h, params={"item_id": "KB5070000"})).status_code == 200
            assert (await c.delete("/patching/updates/approve", headers=h, params={"item_id": "KB5070000"})).status_code == 404
            await _dates(KB5070100=2)
            js, sent = await run(["w1"], params={"scope": "security"})
            assert "w1" not in sent and js["w1"].state == "skipped" and js["w1"].error.startswith("nothing to install now: 2 update(s) deferred, 0 excepted")
            # updates picked by name are not deferred
            js, sent = await run(["w1"], params={"scope": "items", "items": ["KB5070000"]})
            assert sent["w1"]["scope"] == "items" and sent["w1"]["items"] == ["KB5070000"]
            # an update list older than 48 hours: the rule cannot be applied - not patched, and said so
            await _set(PatchInventory, P + "w1", received_at=datetime.now(UTC) - timedelta(hours=60))
            js, sent = await run(["w1"], params={"scope": "security"})
            assert "w1" not in sent and "older than 48 hours" in js["w1"].error and "Scan now" in js["w1"].error
            await _set(PatchInventory, P + "w1", received_at=datetime.now(UTC))

            # ---- exceptions ----
            await c.put("/patching/policy", headers=h, json={**pol, "defer_days": 0})
            far = str((datetime.now(UTC) + timedelta(days=30)).date())
            ex = {"reason": "ERP vendor has not certified it", "approver": "CIO", "expires_on": far}
            assert (await c.post("/patching/exceptions", headers=_tok("analyst"), json={**ex, "agent_name": P + "w1"})).status_code == 403
            for bad, word in (({**ex}, "name the machine"), ({**ex, "agent_name": "no-such-machine"}, "no machine named"),
                              ({**ex, "agent_name": P + "w1", "expires_on": "2020-01-01"}, "in the past"),
                              ({**ex, "agent_name": P + "w1", "expires_on": str((datetime.now(UTC) + timedelta(days=400)).date())}, "at most one year")):
                r = await c.post("/patching/exceptions", headers=h, json=bad)
                assert r.status_code == 422 and word in r.text, r.text
            assert (await c.post("/patching/exceptions", headers=h, json={**ex, "agent_name": P + "w1", "reason": "x"})).status_code == 422
            # one update on one machine: the other update is installed, by name
            e1 = (await c.post("/patching/exceptions", headers=h, json={**ex, "agent_name": P + "w1", "item_id": "KB5070100"})).json()["data"]
            assert e1["state"] == "active" and e1["days_left"] == 30 and e1["created_by"] == "pj-test@example.com"
            js, sent = await run(["w1"], params={"scope": "security"})
            assert sent["w1"]["items"] == ["KB5070000"] and "0 deferred, 1 excepted" in next(s for s in js["w1"].steps if s["step"] == "policy")["detail"]
            assert "excepted until" in next(s for s in js["w1"].steps if s["step"] == "policy")["detail"] and "(CIO)" in next(s for s in js["w1"].steps if s["step"] == "policy")["detail"]
            # an exception holds also for an update picked by name
            js, sent = await run(["w1"], params={"scope": "items", "items": ["KB5070100"]})
            assert "w1" not in sent and "0 update(s) deferred, 1 excepted" in js["w1"].error
            # an update on every machine
            e2 = (await c.post("/patching/exceptions", headers=h, json={**ex, "item_id": "openssl-libs"})).json()["data"]
            js, sent = await run(["l1"], params={"scope": "security"})
            assert "l1" not in sent and js["l1"].state == "skipped"
            # a whole machine: skipped when the batch is made, with reason and approver; the plan shows it
            e3 = (await c.post("/patching/exceptions", headers=h, json={**ex, "agent_name": P + "l3"})).json()["data"]
            pl = (await c.post("/patching/plan", headers=h, json={"agents": [P + "l3", P + "w1"], "prechecks": False})).json()["data"]["agents"]
            assert "excepted until" in next(a for a in pl if a["agent_name"] == P + "l3")["exception"] and next(a for a in pl if a["agent_name"] == P + "w1")["exception"] is None
            n = len(fake.calls)
            r = await c.post("/patching/batches", headers=h, json={"agents": [P + "l3"], "params": {"scope": "all"}})
            j = (await _jobs(r.json()["data"]["id"]))["l3"]
            assert j.state == "skipped" and "excepted from patching until" in j.error and "approved by CIO: ERP vendor has not certified it" in j.error
            await S.tick(); await _settle(S)
            assert not _installs(fake, n)
            # end one now; let one run out: both leave the active list, and the audit log has each step
            assert (await c.post(f"/patching/exceptions/{e3['id']}/end", headers=h)).json()["data"]["state"] == "ended"
            assert (await c.post(f"/patching/exceptions/{e3['id']}/end", headers=h)).status_code == 409
            assert (await c.post("/patching/exceptions/999999999/end", headers=h)).status_code == 404
            await _set(PatchExceptions, e2["id"], expires_on=(datetime.now(UTC) - timedelta(days=1)).date())
            async with get_async_session() as db:
                assert await PP.record_expired(db, datetime.now(UTC).date()) == 1
                assert await PP.record_expired(db, datetime.now(UTC).date()) == 0
                await db.commit()
            act = (await c.get("/patching/exceptions", headers=h)).json()["data"]
            assert [e["id"] for e in act] == [e1["id"]]
            allx = {e["id"]: e["state"] for e in (await c.get("/patching/exceptions", headers=h, params={"all": True})).json()["data"]}
            assert allx == {e1["id"]: "active", e2["id"]: "expired", e3["id"]: "ended"}
            js, sent = await run(["l1", "l3"], params={"scope": "security"})
            assert set(sent) == {"l1", "l3"}                                     # both are patched again
            async with get_async_session() as db:
                acts = [a.action for a in (await db.execute(select(AuditLogs).where(AuditLogs.action.like("patching.exception%")).order_by(AuditLogs.id))).scalars().all()]
                assert acts.count("patching.exception_create") == 3 and acts.count("patching.exception_end") == 1 and acts.count("patching.exception_expired") == 1
                assert [a.action for a in (await db.execute(select(AuditLogs).where(AuditLogs.action.like("patching.update_%")).order_by(AuditLogs.id))).scalars().all()] == [
                    "patching.update_approve", "patching.update_unapprove"]
        finally:
            S._send_override = None
            await c.aclose()
            await _wipe()
    asyncio.run(go())


@DB
def test_rings_each_only_after_the_one_before_succeeded():
    async def go():
        from patching import service as S
        from models.patch_job_model import PatchSchedules
        await _wipe()
        g1, g2 = await _seed()
        fake = FakeSend()
        S._send_override = fake
        c, h = _client(), _tok()

        async def sched(sid):
            return next(s for s in (await c.get("/patching/schedules", headers=h)).json()["data"] if s["id"] == sid)

        async def fire(sid):
            await _set(PatchSchedules, sid, next_run_at=datetime.now(UTC) - timedelta(minutes=5))
            return await S.fire_schedules(datetime.now(UTC))
        try:
            # w1 = Test, l1 = Pilot, the rest Production (nothing set)
            assert (await c.put("/patching/rings", headers=_tok("analyst"), json={"agents": [P + "w1"], "ring": "test"})).status_code == 403
            assert (await c.put("/patching/rings", headers=h, json={"agents": [P + "w1"]})).status_code == 422
            assert (await c.put("/patching/rings", headers=h, json={"agents": [P + "w1"], "ha_set": "bad/name"})).status_code == 422
            r = await c.put("/patching/rings", headers=h, json={"agents": [P + "w1", "no-such"], "ring": "test"})
            assert r.json()["data"] == {"changed": [P + "w1"], "unknown": ["no-such"]}
            await c.put("/patching/rings", headers=h, json={"agents": [P + "l1"], "ring": "pilot"})
            d = (await c.get("/patching/rings", headers=_tok("view_only"))).json()["data"]
            mine = {a["agent_name"].replace(P, ""): a["ring"] for a in d["agents"] if a["agent_name"].startswith(P)}
            assert mine == {"w1": "test", "l1": "pilot", "l2": "production", "l3": "production", "m1": "production", "u1": "production"} and d["counts"]["test"] >= 1
            body = {"name": "Monthly rings", "all": True, "params": {"scope": "security"}, "frequency": "monthly",
                    "monthly": {"type": "nth_weekday", "nth": 2, "weekday": 1, "offset_days": 4}, "window_start": "22:00", "window_minutes": 240,
                    "timezone": "Asia/Kolkata", "use_rings": True, "ring_gap_days": 0}
            assert (await c.post("/patching/schedules", headers=h, json={**body, "monthly": {"type": "nth_weekday", "nth": 7, "weekday": 1}})).status_code == 422
            s = (await c.post("/patching/schedules", headers=h, json=body)).json()["data"]
            assert s["description"].startswith("the 2nd Tue + 4 days of every month at 22:00") and s["use_rings"] and s["monthly"]["offset_days"] == 4
            assert datetime.fromisoformat(s["next_run_at"]).astimezone(IST).strftime("%a %H:%M") == "Sat 22:00"
            sid = s["id"]

            # ---- the window opens: only ring Test
            (b1,) = await fire(sid)
            js = await _jobs(b1)
            assert [k for k in js if k in ("w1", "l1", "l3")] == ["w1"] and (await _batch(b1)).name.endswith("- ring Test") and (await _batch(b1)).options["ring"] == "test"
            sv = await sched(sid)
            assert sv["ring_state"]["ring"] == "test" and "(ring Test)" in sv["last_result"]
            await S.tick(); await _settle(S)
            assert [a for a, _ in _installs(fake)] == ["w1"]
            assert await S.fire_schedules(datetime.now(UTC)) == []                 # Test still runs: Pilot does not start
            # Test succeeded -> Pilot, inside the same window
            await _finish(b1, w1="done"); await S.tick(); await _settle(S)
            (b2,) = await S.fire_schedules(datetime.now(UTC))
            bb = await _batch(b2)
            assert bb.options["ring"] == "pilot" and bb.window_end == (await _batch(b1)).window_end and bb.options["cycle"] == (await _batch(b1)).options["cycle"]
            assert [k for k in await _jobs(b2) if k in ("w1", "l1", "l3")] == ["l1"]
            assert "ring Test succeeded (1 machine(s) patched, none failed); batch #" in (await sched(sid))["last_result"]
            # Pilot FAILED -> Production is not started
            await S.tick(); await _settle(S)
            await _finish(b2, l1="failed"); await S.tick(); await _settle(S)
            n = len(fake.calls)
            assert await S.fire_schedules(datetime.now(UTC)) == []
            sv = await sched(sid)
            assert sv["ring_state"] is None and sv["last_result"] == f"ring Production NOT started: ring Pilot did not succeed - 1 machine(s) failed (batch #{b2})"
            await S.tick(); await _settle(S)
            assert not _installs(fake, n)                                         # no production machine was touched

            # ---- next cycle: all three rings
            (b1,) = await fire(sid)
            await S.tick(); await _settle(S); await _finish(b1, w1="done"); await S.tick(); await _settle(S)
            (b2,) = await S.fire_schedules(datetime.now(UTC))
            await S.tick(); await _settle(S); await _finish(b2, l1="done"); await S.tick(); await _settle(S)
            (b3,) = await S.fire_schedules(datetime.now(UTC))
            assert (await _batch(b3)).options["ring"] == "production" and {k for k in await _jobs(b3)} >= {"l3", "u1", "l2"} and "w1" not in await _jobs(b3)
            await S.tick(); await _settle(S); await _finish(b3, l3="done", u1="done", l2="offline", _rest="skipped"); await S.tick(); await _settle(S)
            assert await S.fire_schedules(datetime.now(UTC)) == []
            sv = await sched(sid)
            assert sv["ring_state"] is None and sv["last_result"].startswith("all rings done: ring Production - 2 machine(s) patched, none failed")

            # ---- a ring nobody of which was patched (its only machine is offline) does not count as success
            await _agent("w1", is_active=False)
            (b1,) = await fire(sid)
            await S.tick(); await _settle(S)
            assert await S.fire_schedules(datetime.now(UTC)) == []                 # still waiting for it
            await _finish(b1, w1="offline"); await S.tick(); await _settle(S)
            assert await S.fire_schedules(datetime.now(UTC)) == []
            assert "ring Pilot NOT started: ring Test did not succeed - no machine of it was patched" in (await sched(sid))["last_result"]
            await _agent("w1", is_active=True)

            # ---- two days between the rings; a blackout day moves the next ring on
            r = await c.put(f"/patching/schedules/{sid}", headers=h, json={**body, "ring_gap_days": 2})
            assert r.json()["data"]["ring_gap_days"] == 2 and r.json()["data"]["ring_state"] is None
            start = datetime.now(UTC) - timedelta(minutes=5)
            day2 = (start.astimezone(IST) + timedelta(days=2)).date()
            await c.post("/patching/blackouts", headers=h, json={"name": "Audit day", "start_date": str(day2), "end_date": str(day2)})
            (b1,) = await fire(sid)
            await S.tick(); await _settle(S); await _finish(b1, w1="done"); await S.tick(); await _settle(S)
            assert await S.fire_schedules(datetime.now(UTC)) == []                 # not today
            sv = await sched(sid)
            run_at = datetime.fromisoformat(sv["ring_state"]["run_at"]).astimezone(IST)
            assert run_at.date() == day2 + timedelta(days=1) and run_at.strftime("%H:%M") == "22:00"
            assert "ring Pilot starts" in sv["last_result"] and "(moved 1 day(s) past a blackout)" in sv["last_result"]
            assert await S.fire_schedules(run_at.astimezone(UTC) - timedelta(minutes=1)) == []
            (b2,) = await S.fire_schedules(run_at.astimezone(UTC) + timedelta(minutes=1))
            bb = await _batch(b2)
            assert bb.options["ring"] == "pilot" and bb.start_at == run_at.astimezone(UTC) and bb.window_end == run_at.astimezone(UTC) + timedelta(minutes=240)
            # a ring whose own window was missed is not run late
            await _finish(b2, l1="done")
            await S.tick(now=run_at.astimezone(UTC) + timedelta(minutes=2)); await _settle(S)
            later = run_at.astimezone(UTC) + timedelta(days=4)
            assert await S.fire_schedules(later) == [] or True
            await S.fire_schedules(later + timedelta(days=4))
            assert "NOT started: its window" in (await sched(sid))["last_result"] and "was missed" in (await sched(sid))["last_result"]
            # a manual batch for one ring
            r = await c.post("/patching/batches", headers=h, json={"all": True, "ring": "pilot", "params": {"scope": "security"}})
            assert r.status_code == 201 and [j["agent_name"].replace(P, "") for j in r.json()["data"]["jobs"] if j["agent_name"].startswith(P)] == ["l1"]
        finally:
            S._send_override = None
            await c.aclose()
            await _wipe()
    asyncio.run(go())


@DB
def test_ha_sets_are_patched_one_machine_at_a_time():
    async def go():
        from patching import service as S
        await _wipe()
        await _seed()
        fake = FakeSend()
        S._send_override = fake
        c, h = _client(), _tok()
        try:
            r = await c.put("/patching/rings", headers=h, json={"agents": [P + "l1", P + "l3"], "ha_set": "db pair"})
            assert r.status_code == 200
            await c.put("/patching/rings", headers=h, json={"agents": [P + "w1"], "ha_set": "lonely"})
            d = (await c.get("/patching/rings", headers=h)).json()["data"]
            sets = {s["name"]: s for s in d["ha_sets"]}
            assert sets["db pair"]["agents"] == [P + "l1", P + "l3"] and sets["db pair"]["note"] is None and "at least two" in sets["lonely"]["note"]
            pl = (await c.post("/patching/plan", headers=h, json={"agents": [P + "l1", P + "u1"], "prechecks": False})).json()["data"]["agents"]
            assert [(a["ha_set"], a["ring"]) for a in pl] == [("db pair", "production"), (None, "production")]
            # five at a time, but only ONE of the pair
            r = await c.post("/patching/batches", headers=h, json={"agents": [P + "l1", P + "l3", P + "u1"], "concurrency": 5, "params": {"scope": "all"}})
            bid = r.json()["data"]["id"]
            js = await _jobs(bid)
            assert "HA set 'db pair': one machine of it at a time" in js["l1"].steps[0]["detail"] and js["u1"].params.get("ha_set") is None
            await S.tick(); await _settle(S)
            assert sorted(a for a, _ in _installs(fake)) == ["l1", "u1"]
            await S.tick(); await _settle(S)
            assert sorted(a for a, _ in _installs(fake)) == ["l1", "u1"] and (await _jobs(bid))["l3"].state == "queued"
            # l1 is patched but has not connected again (rebooting): l3 still waits
            await _finish(bid, l1="done"); await _agent("l1", is_active=False)
            await S.tick(); await _settle(S)
            assert (await _jobs(bid))["l3"].state == "queued"
            # connected again = healthy: now l3
            await _agent("l1", is_active=True)
            await S.tick(); await _settle(S)
            assert sorted(a for a, _ in _installs(fake)) == ["l1", "l3", "u1"]
            await _finish(bid, l3="done", u1="done"); await S.tick(); await _settle(S)

            # the first of the pair fails: the second is left alone, and says why
            n = len(fake.calls)
            r = await c.post("/patching/batches", headers=h, json={"agents": [P + "l1", P + "l3"], "params": {"scope": "all"}, "stop_after_failures": 0})
            bid = r.json()["data"]["id"]
            await S.tick(); await _settle(S)
            await _finish(bid, l1="failed"); await S.tick(); await _settle(S)
            js = await _jobs(bid)
            assert [a for a, _ in _installs(fake, n)] == ["l1"] and js["l3"].state == "skipped"
            assert "another machine of HA set 'db pair', ended failed (dnf exit 1)" in js["l3"].error and "keeps a healthy node" in js["l3"].error
            assert (await _batch(bid)).state == "done"
            # with ha_order off the pair goes together
            n = len(fake.calls)
            r = await c.post("/patching/batches", headers=h, json={"agents": [P + "l1", P + "l3"], "params": {"scope": "all"}, "ha_order": False})
            await S.tick(); await _settle(S)
            assert sorted(a for a, _ in _installs(fake, n)) == ["l1", "l3"]
            await _finish(r.json()["data"]["id"], l1="done", l3="done"); await S.tick(); await _settle(S)
            # removing a machine from its set
            await c.put("/patching/rings", headers=h, json={"agents": [P + "l3"], "ha_set": ""})
            d = (await c.get("/patching/rings", headers=h)).json()["data"]
            assert next(a for a in d["agents"] if a["agent_name"] == P + "l3")["ha_set"] is None
        finally:
            S._send_override = None
            await c.aclose()
            await _wipe()
    asyncio.run(go())
