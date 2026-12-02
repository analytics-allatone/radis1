"""Evidence-based control evaluation and schedule timing (v8.8).

    cd src && python -m pytest tests/test_compliance_evidence.py -v
"""
import os
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from compliance import evidence as E                       # noqa: E402
from compliance.scheduler import compute_next_run, cron_of  # noqa: E402

NOW = datetime(2026, 10, 30, 12, 0, tzinfo=timezone.utc)


def agent(name, status="active"):
    return NS(agent_name=name, status=status, is_active=status == "active", host_name=name, os="windows",
              main_ip="10.0.0.1", release="", deactivated_at=None)


def ctx_with(postures: dict, agents=None) -> E.Ctx:
    agents = agents or [agent(n) for n in postures]
    pm = {n: NS(agent_name=n, posture=p, received_at=NOW - timedelta(hours=1), collected_at=NOW - timedelta(hours=1))
          for n, p in postures.items() if p is not None}
    c = E.Ctx(db=None, now=NOW, agents=agents, posture=pm, telemetry={})
    return c


WIN_OK = {"os_family": "windows", "os": {"product_type": "workstation"},
          "antivirus": {"products": [{"name": "Microsoft Defender Antivirus", "enabled": True, "realtime": True, "up_to_date": True}]},
          "firewall": {"enabled": True, "detail": "Domain=on, Private=on, Public=on"},
          "patching": {"last_patch_at": "2026-10-20T00:00:00+00:00", "patch_age_days": 10, "pending_security": None},
          "admins": {"members": [{"name": "PC\\Administrator", "builtin": True}], "non_builtin_users": []},
          "password_policy": {"min_length": 12, "complexity": True, "max_age_days": 60, "lockout_threshold": 5, "source": "secedit"}}


def test_fleet_pass_only_with_positive_evidence_for_everyone():
    r = E.fleet(ctx_with({"pc1": WIN_OK, "pc2": WIN_OK}), E.chk_firewall, what="host firewall")
    assert r.verdict == "pass" and r.in_scope == 2 and r.compliant == 2 and not r.gaps


def test_missing_posture_is_a_gap_never_a_pass():
    r = E.fleet(ctx_with({"pc1": WIN_OK, "pc2": None}), E.chk_firewall, what="host firewall")
    assert r.verdict == "partial"
    assert any("pc2" in g and "posture" in g for g in r.gaps)
    assert {x["agent"]: x["status"] for x in r.agent_results} == {"pc1": "pass", "pc2": "no_data"}


def test_no_agents_is_not_assessed():
    r = E.fleet(ctx_with({}), E.chk_firewall, what="host firewall")
    assert r.verdict == "not_assessed" and any("No agents" in g for g in r.gaps)


def test_stale_posture_counts_as_no_data():
    c = ctx_with({"pc1": WIN_OK})
    c.posture["pc1"].received_at = NOW - timedelta(days=30)
    r = E.fleet(c, E.chk_firewall, what="host firewall")
    assert r.verdict == "not_assessed" and r.agent_results[0]["status"] == "no_data"


def test_checks():
    bad = {**WIN_OK, "firewall": {"enabled": False, "detail": "Public=OFF"},
           "patching": {"last_patch_at": "2026-07-01T00:00:00+00:00", "patch_age_days": 121},
           "admins": {"members": [], "non_builtin_users": ["PC\\priya"]},
           "password_policy": {"min_length": 6, "complexity": False, "max_age_days": 0, "lockout_threshold": 0},
           "antivirus": {"products": [{"name": "Microsoft Defender Antivirus", "enabled": True, "realtime": False}]}}
    assert E.chk_firewall(bad, None)[0] == "fail"
    st, why = E.chk_patch(bad, None)
    assert st == "fail" and "121 days" in why
    assert E.chk_patch({"patching": {"patch_age_days": 3, "pending_security": 4, "last_patch_at": "2026-10-27"}}, None)[0] == "fail"
    assert E.chk_admins(bad, None) == ("fail", "end users with local administrator rights: PC\\priya")
    st, why = E.chk_password(bad, None)
    assert st == "fail" and "minimum length 6" in why and "lockout off" in why and "never expires" in why
    assert E.chk_password(WIN_OK, None)[0] == "pass"
    assert E.chk_antivirus(bad, None)[0] == "fail"
    assert E.chk_antivirus({"antivirus": {"products": [], "edr_processes": ["CrowdStrike Falcon"]}}, None)[0] == "pass"
    assert E.chk_remote({"os_family": "linux", "remote_access": {"ssh_installed": True, "ssh_permit_root_login": "yes"}}, None)[0] == "fail"
    assert E.chk_remote({"os_family": "linux", "remote_access": {"ssh_installed": True, "ssh_permit_root_login": "no"}}, None)[0] == "pass"
    assert E.chk_encryption({"disk_encryption": {"system_volume_encrypted": None}}, None) is None


def test_admin_control_only_applies_to_workstations():
    srv = {**WIN_OK, "os": {"product_type": "server"}}
    r = E.fleet(ctx_with({"srv1": srv}), E.chk_admins, what="local administrator", applies=E.is_workstation,
                scope_label="Windows workstations")
    assert r.verdict == "not_assessed" and r.in_scope == 0


def test_manual_controls_never_pass():
    c = E.BY_ID["RBI-ITGOV-BCP"]
    assert c.evaluator is None
    r = E.manual_result(c, [])
    assert r.verdict == "manual" and r.gaps and "attach" in r.reason.lower()
    att = NS(attested_by="ciso@bank.in", attested_at=NOW, valid_until=NOW + timedelta(days=90), statement="DR drill done",
             file_name="dr.pdf")
    r = E.manual_result(c, [att])
    assert r.verdict == "manual" and "attested by ciso@bank.in" in r.reason and not r.gaps
    expired = NS(**{**att.__dict__, "valid_until": NOW - timedelta(days=400)})
    assert E.manual_result(c, [expired]).gaps


def test_library_is_consistent():
    ids = [c.control_id for c in E.LIBRARY]
    assert len(ids) == len(set(ids))
    assert {c.source for c in E.LIBRARY} == {s["code"] for s in E.SOURCES}
    for c in E.LIBRARY:
        assert c.severity in E.SEVERITY_ORDER
        assert (c.evaluator is None) == (c.manual_evidence is not None), c.control_id


def test_next_run_daily_weekly_monthly():
    ist = "Asia/Kolkata"
    # Fri 30 Oct 2026 12:00 UTC = 17:30 IST
    assert compute_next_run("daily", "07:00", ist, NOW) == datetime(2026, 10, 31, 1, 30, tzinfo=timezone.utc)
    assert compute_next_run("daily", "18:00", ist, NOW) == datetime(2026, 10, 30, 12, 30, tzinfo=timezone.utc)
    assert compute_next_run("weekly", "08:30", ist, NOW, day_of_week=0) == datetime(2026, 11, 2, 3, 0, tzinfo=timezone.utc)
    assert compute_next_run("monthly", "06:00", ist, NOW, day_of_month=1) == datetime(2026, 11, 1, 0, 30, tzinfo=timezone.utc)
    # DST: 1 Nov 2026 New York falls back; 07:00 local is 12:00 UTC after the change
    assert compute_next_run("daily", "07:00", "America/New_York", NOW) == datetime(2026, 10, 31, 11, 0, tzinfo=timezone.utc)
    assert compute_next_run("daily", "07:00", "America/New_York", datetime(2026, 11, 1, 0, 0, tzinfo=timezone.utc)) \
        == datetime(2026, 11, 1, 12, 0, tzinfo=timezone.utc)
    assert cron_of(NS(cadence="weekly", run_time="08:30", day_of_week=0, day_of_month=None)) == "30 8 * * 1"
    assert cron_of(NS(cadence="monthly", run_time="06:05", day_of_week=None, day_of_month=15)) == "5 6 15 * *"
