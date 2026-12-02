"""v9.4 WAF autoscaling — the pure decision engine (no database):

    cd src && python -m pytest tests/test_waf_autoscale_decision.py -q

validation, evaluation windows (ANY out / ALL in, gaps, the minute in progress), scheduled minimums
with time zones and DST, min / max, manual nodes protected, cooldowns, max changes per hour,
steps, modes (off / recommend / automatic / manual group), pause, in-flight, removal order.
"""
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from waf_engine import autoscale as AS  # noqa: E402

T0 = datetime(2026, 11, 9, 6, 0, tzinfo=timezone.utc)      # Monday 11:30 in Asia/Kolkata


def pol(**kw):
    base = {"enabled": True, "mode": "automatic", "min_nodes": 2, "max_nodes": 6,
            "metrics": {"cpu_pct": {"out": 75, "in": 30}, "rps_per_node": {"out": 400, "in": 100}},
            "out_window_min": 5, "in_window_min": 15}
    base.update(kw)
    return AS.validate_policy(base)


def series(n, **vals):
    """n minutes, each with the given metric values (a list = per-minute values, oldest first)."""
    out = []
    for i in range(n):
        e = {"t": (T0 - timedelta(minutes=n - i)).isoformat(), "nodes": 2}
        for k in AS.METRICS:
            v = vals.get(k)
            e[k] = v[i] if isinstance(v, list) else v
        out.append(e)
    return out


def st(**kw):
    base = {"nodes": 3, "manual": 1, "removable": 2, "in_flight": None, "last_change_at": None,
            "last_recommend_at": {"out": None, "in": None}, "changes_last_hour": 0, "is_oci": True, "oci_blocker": None}
    base.update(kw)
    return base


# ── validation ───────────────────────────────────────────────────────────────
def test_defaults_and_validation():
    p = AS.validate_policy({})
    assert p["mode"] == "recommend" and p["enabled"] is False and p["cooldown_out_min"] == 5 and p["cooldown_in_min"] == 15
    assert p["metrics"]["cpu_pct"] == {"out": 75, "in": 30} and p["timezone"] == "UTC" and p["step_out"] == 1
    bad = [
        ({"min_nodes": 5, "max_nodes": 3}, "must not exceed maximum"),
        ({"mode": "aggressive"}, "mode must be"),
        ({"metrics": {"cpu_pct": {"out": 50, "in": 60}}}, "must be below the scale-out threshold"),
        ({"metrics": {"cpu_pct": {"out": 150}}}, "between"),
        ({"metrics": {"disk": {"out": 1}}}, "unknown metric"),
        ({"step_out": 3}, "scale-out step"),
        ({"step_in": 2}, "scale-in step"),
        ({"out_window_min": 0}, "scale-out window"),
        ({"timezone": "Mars/Base"}, "unknown time zone"),
        ({"schedules": [{"days": [0], "start": "9:00", "end": "19:00", "min_nodes": 2}]}, "HH:MM"),
        ({"schedules": [{"days": [], "start": "09:00", "end": "19:00", "min_nodes": 2}]}, "at least one day"),
        ({"schedules": [{"days": [7], "start": "09:00", "end": "19:00", "min_nodes": 2}]}, "at least one day"),
        ({"schedules": [{"days": [0], "start": "09:00", "end": "09:00", "min_nodes": 2}]}, "must differ"),
        ({"max_nodes": 4, "schedules": [{"days": [0], "start": "09:00", "end": "19:00", "min_nodes": 5}]}, "exceeds the maximum"),
        ({"drain_timeout_s": 5}, "drain timeout"),
        ({"scale_in_pick": "oldest"}, "scale-in pick"),
        ({"enabled": True, "mode": "automatic", "metrics": {"cpu_pct": {"out": None, "in": 20}}}, "at least one scale-out threshold"),
        ({"max_nodes": "x"}, "must be a number"),
        ({"min_nodes": 1.5}, "whole number"),
    ]
    for patch, msg in bad:
        with pytest.raises(AS.PolicyError) as e:
            AS.validate_policy(patch)
        assert msg in str(e.value), (patch, str(e.value))
    # schedule-only policies are fine; days are normalised
    p = AS.validate_policy({"enabled": True, "mode": "recommend", "metrics": {"cpu_pct": {"out": None, "in": None}},
                            "schedules": [{"days": [4, 0, 0], "start": "22:00", "end": "06:00", "min_nodes": 2}]})
    assert p["schedules"] == [{"days": [0, 4], "start": "22:00", "end": "06:00", "min_nodes": 2}]


# ── schedules / time zones / DST ─────────────────────────────────────────────
def test_scheduled_min_timezone_and_overnight():
    p = pol(timezone="Asia/Kolkata", schedules=[{"days": [0, 1, 2, 3, 4], "start": "09:00", "end": "19:00", "min_nodes": 3},
                                                {"days": [4], "start": "22:00", "end": "02:00", "min_nodes": 4}])
    # Monday 09:00 IST = 03:30 UTC
    assert AS.scheduled_min(p, datetime(2026, 11, 9, 3, 29, tzinfo=timezone.utc))[0] is None
    assert AS.scheduled_min(p, datetime(2026, 11, 9, 3, 30, tzinfo=timezone.utc))[0] == 3
    assert AS.scheduled_min(p, datetime(2026, 11, 9, 13, 29, tzinfo=timezone.utc))[0] == 3     # 18:59 IST
    assert AS.scheduled_min(p, datetime(2026, 11, 9, 13, 30, tzinfo=timezone.utc))[0] is None  # 19:00 IST
    assert AS.scheduled_min(p, datetime(2026, 11, 8, 6, 0, tzinfo=timezone.utc))[0] is None    # Sunday
    # Friday 22:00 IST → Saturday 02:00 IST (past midnight, Saturday is not in the day list)
    assert AS.scheduled_min(p, datetime(2026, 11, 13, 16, 30, tzinfo=timezone.utc))[0] == 4    # Fri 22:00 IST
    assert AS.scheduled_min(p, datetime(2026, 11, 13, 20, 0, tzinfo=timezone.utc))[0] == 4     # Sat 01:30 IST
    assert AS.scheduled_min(p, datetime(2026, 11, 13, 20, 30, tzinfo=timezone.utc))[0] is None  # Sat 02:00 IST
    # the higher minimum wins when two windows overlap
    p2 = pol(schedules=[{"days": [0], "start": "08:00", "end": "20:00", "min_nodes": 3},
                        {"days": [0], "start": "12:00", "end": "14:00", "min_nodes": 5}])
    assert AS.scheduled_min(p2, datetime(2026, 11, 9, 12, 30, tzinfo=timezone.utc))[0] == 5
    assert AS.schedule_label(p["schedules"][0], "Asia/Kolkata") == "weekdays 09:00-19:00 Asia/Kolkata: min 3"


def test_scheduled_min_follows_dst():
    # Europe/London: 09:00 local is 09:00 UTC in winter and 08:00 UTC in summer (BST, from 29 March 2026)
    p = pol(timezone="Europe/London", schedules=[{"days": [0, 1, 2, 3, 4, 5, 6], "start": "09:00", "end": "17:00", "min_nodes": 3}])
    assert AS.scheduled_min(p, datetime(2026, 3, 27, 8, 30, tzinfo=timezone.utc))[0] is None     # Fri, GMT: 08:30 local
    assert AS.scheduled_min(p, datetime(2026, 3, 30, 8, 30, tzinfo=timezone.utc))[0] == 3        # Mon, BST: 09:30 local
    assert AS.scheduled_min(p, datetime(2026, 3, 30, 16, 30, tzinfo=timezone.utc))[0] is None    # 17:30 BST
    # the night of the change itself: Sunday 29 March 2026 01:00 UTC → clocks jump 01:00 → 02:00
    p2 = pol(timezone="Europe/London", schedules=[{"days": [6], "start": "01:30", "end": "03:00", "min_nodes": 2}])
    assert AS.scheduled_min(p2, datetime(2026, 3, 29, 0, 45, tzinfo=timezone.utc))[0] is None    # 00:45 GMT
    assert AS.scheduled_min(p2, datetime(2026, 3, 29, 1, 15, tzinfo=timezone.utc))[0] == 2       # 02:15 BST (01:30 never existed)
    assert AS.scheduled_min(p2, datetime(2026, 3, 29, 2, 0, tzinfo=timezone.utc))[0] is None     # 03:00 BST


# ── evaluation windows ───────────────────────────────────────────────────────
def test_evaluate_out_any_in_all_and_windows():
    p = pol()
    ev = AS.evaluate(p, series(20, cpu_pct=[50] * 15 + [90] * 5, rps_per_node=200))
    assert ev["any_out"] and ev["out_reasons"] == ["average CPU 90% >= 75% for 5 min"] and not ev["all_in"]
    assert ev["per_metric"]["cpu_pct"]["out_minutes"] == 5 and ev["per_metric"]["rps_per_node"]["out_minutes"] == 0
    # 4 minutes over is not enough; one minute without data breaks the window
    assert not AS.evaluate(p, series(20, cpu_pct=[50] * 16 + [90] * 4))["any_out"]
    assert not AS.evaluate(p, series(20, cpu_pct=[90] * 17 + [None] + [90] * 2, rps_per_node=1))["any_out"]
    # the minute in progress (no data at all) is ignored
    s = series(20, cpu_pct=[90] * 20) + [{"t": T0.isoformat(), "nodes": 0, **{k: None for k in AS.METRICS}}]
    assert AS.evaluate(p, s)["any_out"]
    # scale in: ALL in-thresholds for the whole in window
    low = AS.evaluate(p, series(20, cpu_pct=20, rps_per_node=50))
    assert low["all_in"] and len(low["in_reasons"]) == 2 and not low["any_out"]
    assert not AS.evaluate(p, series(20, cpu_pct=20, rps_per_node=[50] * 19 + [150]))["all_in"]   # one metric not low
    assert not AS.evaluate(p, series(14, cpu_pct=20, rps_per_node=50))["all_in"]                   # window not full
    # no in-threshold configured → never scale in
    p2 = pol(metrics={"cpu_pct": {"out": 75, "in": None}})
    assert not AS.evaluate(p2, series(30, cpu_pct=1))["all_in"]


# ── decisions ────────────────────────────────────────────────────────────────
HIGH = series(20, cpu_pct=95, rps_per_node=500)
LOW = series(20, cpu_pct=10, rps_per_node=20)
MID = series(20, cpu_pct=50, rps_per_node=200)


def d(p, s, **kw):
    return AS.decide(p, AS.evaluate(p, s), st(**kw), T0)


def test_scale_out_step_max_and_cooldown():
    p = pol(step_out=2)
    r = d(p, HIGH)
    assert (r["action"], r["count"], r["trigger"], r["blocked"]) == ("out", 2, "metrics", None)
    assert d(p, HIGH, nodes=5)["count"] == 1                                               # capped by max 6
    assert d(p, HIGH, nodes=6)["blocked"] == "the group already has 6 node(s) (maximum 6)"
    r = d(p, HIGH, last_change_at=T0 - timedelta(minutes=3))
    assert r["blocked"].startswith("cooldown: 2 min left (scale-out cooldown 5 min)")
    assert d(p, HIGH, last_change_at=T0 - timedelta(minutes=5))["blocked"] is None
    # max node changes per hour: 4 used → blocked; 3 used → the step is cut to 1
    assert "limit 4 per hour" in d(p, HIGH, changes_last_hour=4)["blocked"]
    assert d(p, HIGH, changes_last_hour=3)["count"] == 1
    # in flight / paused / OCI not ready
    assert d(p, HIGH, in_flight="scaling action #7 (scale-out) is in progress")["blocked"].startswith("scaling action #7")
    assert d({**p, "paused": True}, HIGH)["blocked"] == "automatic scaling is paused"
    assert d(p, HIGH, oci_blocker="the group's Network Load Balancer is UPDATING")["blocked"].endswith("UPDATING")


def test_scale_in_floor_manual_protection_and_cooldown():
    p = pol()
    r = d(p, LOW, nodes=4, manual=1)
    assert (r["action"], r["count"], r["blocked"]) == ("in", 1, None) and len(r["reasons"]) == 2
    assert d(p, LOW, nodes=4, last_change_at=T0 - timedelta(minutes=10))["blocked"].startswith("cooldown: 5 min left (scale-in cooldown 15 min)")
    # min 2: at 2 nodes nothing happens
    r = d(p, LOW, nodes=2, manual=0)
    assert r["action"] is None and "floor of 2" in r["note"]
    # three manual nodes protected: floor 3 even with min 2
    r = d(p, LOW, nodes=3, manual=3)
    assert r["action"] is None and r["in_floor"] == 3 and "did not create are protected" in r["note"]
    r = d({**p, "protect_manual": False}, LOW, nodes=3, manual=3, removable=0)
    assert r["action"] == "in" and r["blocked"].startswith("no node can be removed: only nodes RADIS created in Oracle Cloud by the autoscaler")
    # nothing removable
    assert d(p, LOW, nodes=4, removable=0)["blocked"].startswith("no node can be removed")
    # middle load: nothing
    assert d(p, MID, nodes=4)["action"] is None


def test_scheduled_minimum_forces_scale_out():
    p = pol(timezone="Asia/Kolkata", schedules=[{"days": [0, 1, 2, 3, 4], "start": "09:00", "end": "19:00", "min_nodes": 4}])
    r = d(p, LOW, nodes=2, manual=1)                                  # Monday 11:30 IST, quiet → still scale OUT to 4
    assert (r["action"], r["count"], r["trigger"]) == ("out", 2, "schedule")
    assert r["reasons"] == ["the group has 2 node(s), below its scheduled minimum 4 (weekdays 09:00-19:00 Asia/Kolkata: min 4)"]
    # at 4 nodes and low load: no scale-in below the scheduled minimum
    r = d(p, LOW, nodes=4)
    assert r["action"] is None and r["floor"] == 4
    # outside the window the same group scales in
    r = AS.decide(p, AS.evaluate(p, LOW), st(nodes=4), datetime(2026, 11, 9, 15, 0, tzinfo=timezone.utc))
    assert r["action"] == "in"
    # below the plain minimum
    r = d(pol(min_nodes=3), MID, nodes=1)
    assert (r["action"], r["count"], r["trigger"]) == ("out", 2, "minimum")


def test_modes_recommend_off_manual_group():
    p = pol(mode="recommend")
    r = d(p, HIGH)
    assert r["mode"] == "recommend" and r["action"] == "out" and r["blocked"] is None
    # recommendations repeat at most once per cooldown and ignore the per-hour limit / OCI readiness
    assert d(p, HIGH, last_recommend_at={"out": T0 - timedelta(minutes=2), "in": None})["blocked"].startswith("cooldown")
    assert d(p, HIGH, last_recommend_at={"out": None, "in": T0 - timedelta(minutes=1)})["blocked"] is None
    assert d(p, HIGH, changes_last_hour=10, oci_blocker="x")["blocked"] is None
    # automatic on a manual group (no OCI load balancer) → recommendations
    r = d(pol(), HIGH, is_oci=False)
    assert r["mode"] == "recommend" and r["blocked"] is None
    r = d(pol(), LOW, is_oci=False, nodes=4, removable=0)
    assert r["mode"] == "recommend" and r["action"] == "in" and r["blocked"] is None
    # off / disabled
    assert d(pol(mode="off"), HIGH)["blocked"] == "the scaling policy is off"
    assert d(pol(enabled=False), HIGH)["blocked"] == "the scaling policy is not enabled"
    assert AS.effective_mode(pol(), True) == "automatic" and AS.effective_mode(pol(), False) == "recommend"


def test_removal_order_and_scope():
    now = datetime.now(timezone.utc)
    m = lambda i, origin, conns, online=True, state="done": {  # noqa: E731
        "id": i, "name": f"n{i}", "origin": origin, "job_id": i * 10 if origin != "manual" else None, "job_state": state if origin != "manual" else None,
        "private_ip": f"10.0.0.{i}" if origin != "manual" else None, "online": online, "drain": False, "created_at": now,
        "load": {"connections": conns, "cpu_pct": conns / 10}}
    nodes = {"members": [m(1, "manual", 0), m(2, "guardlynx", 5), m(3, "autoscaler", 50), m(4, "autoscaler", 3),
                         m(5, "autoscaler", 1, state="running")]}
    assert [r["id"] for r in AS.removable(nodes, pol())] == [4, 3]                                    # newest autoscaler node first
    assert [r["id"] for r in AS.removable(nodes, pol(scale_in_scope="guardlynx"))] == [4, 3, 2]
    assert [r["id"] for r in AS.removable(nodes, pol(scale_in_scope="guardlynx", scale_in_pick="least_loaded"))] == [4, 2, 3]


def test_changed_nodes_counting():
    class A:
        def __init__(self, **kw):
            self.__dict__.update({"kind": "automatic", "state": "succeeded", "direction": "out", "job_ids": [1], "step": "done"}, **kw)
    assert AS.changed_nodes(A())
    assert not AS.changed_nodes(A(kind="recommend", state="recommended"))
    assert not AS.changed_nodes(A(state="failed", job_ids=[]))                  # failed before any VM was created
    assert AS.changed_nodes(A(state="failed"))                                 # VMs were launched
    assert not AS.changed_nodes(A(state="failed", direction="in", step="drain"))
    assert AS.changed_nodes(A(state="failed", direction="in", step="remove"))


def test_runtime_strings_are_ascii():
    """Every message the engine writes to a timeline / alert / reason is ASCII (cp1252-safe logs)."""
    import inspect
    import re
    src = inspect.getsource(AS)
    code = re.sub(r'"""[\s\S]*?"""', "", src)
    code = "\n".join(line.split("#", 1)[0] if not line.strip().startswith(("'", '"', "f'", 'f"')) else line
                     for line in code.splitlines())
    bad = sorted({ch for ch in code if ord(ch) > 127})
    assert not bad, bad
