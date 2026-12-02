"""v9.3 backups: schedules (timezone, DST, cron, window, missed) and retention selection - pure.

    cd src && python -m pytest tests/test_backup_schedule.py -q
"""
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backup import retention as RET  # noqa: E402
from backup import schedule as SCH  # noqa: E402

UTC = timezone.utc


def u(*a):
    return datetime(*a, tzinfo=UTC)


def test_daily_in_a_timezone():
    s = {"mode": "daily", "time": "02:30", "timezone": "Asia/Kolkata"}          # UTC+05:30
    assert SCH.next_run(s, u(2026, 11, 6, 9, 0)) == u(2026, 11, 6, 21, 0)
    assert SCH.next_run(s, u(2026, 11, 6, 21, 0)) == u(2026, 11, 7, 21, 0)       # strictly after
    assert SCH.prev_run(s, u(2026, 11, 6, 21, 0)) == u(2026, 11, 6, 21, 0)
    assert SCH.describe(s) == "Daily at 02:30 (Asia/Kolkata)"


def test_dst_spring_forward_and_fall_back_london():
    s = {"mode": "daily", "time": "01:30", "timezone": "Europe/London"}
    # 29 Mar 2026: 01:00 GMT -> 02:00 BST, 01:30 does not exist: it runs once, at 01:30 UTC (02:30 BST)
    assert SCH.next_run(s, u(2026, 3, 28, 12, 0)) == u(2026, 3, 29, 1, 30)
    assert SCH.next_run(s, u(2026, 3, 29, 1, 30)) == u(2026, 3, 30, 0, 30)       # back to 01:30 BST
    # 25 Oct 2026: 02:00 BST -> 01:00 GMT, 01:30 happens twice: a daily backup runs once (first occurrence, 00:30 UTC)
    assert SCH.next_run(s, u(2026, 10, 24, 12, 0)) == u(2026, 10, 25, 0, 30)
    assert SCH.next_run(s, u(2026, 10, 25, 0, 30)) == u(2026, 10, 26, 1, 30)
    # hourly at :30 runs in both 01:30s - an hour really passes between them
    h = {"mode": "hourly", "minute": 30, "timezone": "Europe/London"}
    runs = SCH.upcoming(h, u(2026, 10, 24, 23, 0), 4)
    assert runs == [u(2026, 10, 24, 23, 30), u(2026, 10, 25, 0, 30), u(2026, 10, 25, 1, 30), u(2026, 10, 25, 2, 30)]


def test_dst_new_york():
    s = {"mode": "daily", "time": "02:15", "timezone": "America/New_York"}
    assert SCH.next_run(s, u(2026, 3, 7, 12, 0)) == u(2026, 3, 8, 7, 15)          # EST, the day the clocks change at 02:00
    assert SCH.next_run(s, u(2026, 3, 8, 7, 15)) == u(2026, 3, 9, 6, 15)          # EDT


def test_hourly_every_n():
    s = {"mode": "hourly", "every": 6, "minute": 5, "timezone": "UTC"}
    assert SCH.upcoming(s, u(2026, 11, 6, 7, 0), 3) == [u(2026, 11, 6, 12, 5), u(2026, 11, 6, 18, 5), u(2026, 11, 7, 0, 5)]
    assert SCH.describe(s) == "Every 6 hours at :05 (UTC)"


def test_weekly_and_monthly():
    w = {"mode": "weekly", "weekdays": [0, 4], "time": "23:00", "timezone": "UTC"}   # Mon, Fri
    assert SCH.upcoming(w, u(2026, 11, 6, 23, 0), 2) == [u(2026, 11, 9, 23, 0), u(2026, 11, 13, 23, 0)]   # 6 Nov 2026 is a Friday
    m = {"mode": "monthly", "day": 31, "time": "03:00", "timezone": "UTC"}
    assert SCH.upcoming(m, u(2027, 1, 31, 4, 0), 3) == [u(2027, 2, 28, 3, 0), u(2027, 3, 31, 3, 0), u(2027, 4, 30, 3, 0)]
    with pytest.raises(SCH.ScheduleError):
        SCH.spec({"mode": "weekly", "weekdays": [], "time": "01:00"})


def test_cron():
    c = {"mode": "cron", "cron": "30 2 * * 1-5", "timezone": "UTC"}
    assert SCH.upcoming(c, u(2026, 11, 6, 3, 0), 2) == [u(2026, 11, 9, 2, 30), u(2026, 11, 10, 2, 30)]   # Fri 03:00 -> Mon
    c2 = {"mode": "cron", "cron": "0 0 1 * sun", "timezone": "UTC"}                                       # dom OR dow (Vixie)
    got = SCH.upcoming(c2, u(2026, 11, 1, 0, 0), 3)
    assert got == [u(2026, 11, 8, 0, 0), u(2026, 11, 15, 0, 0), u(2026, 11, 22, 0, 0)]
    assert SCH.next_run({"mode": "cron", "cron": "*/15 * * * *", "timezone": "UTC"}, u(2026, 1, 1, 0, 7)) == u(2026, 1, 1, 0, 15)
    assert SCH.next_run({"mode": "cron", "cron": "0 12 29 feb *", "timezone": "UTC"}, u(2026, 1, 1)) == u(2028, 2, 29, 12, 0)
    for bad in ("* * *", "61 * * * *", "0 25 * * *", "0 0 0 * *", "a b c d e", "0 0 * * 8"):
        with pytest.raises(SCH.ScheduleError):
            SCH.spec({"mode": "cron", "cron": bad})
    with pytest.raises(SCH.ScheduleError):
        SCH.next_run({"mode": "cron", "cron": "0 0 31 2 *", "timezone": "UTC"}, u(2026, 1, 1))   # never
    with pytest.raises(SCH.ScheduleError):
        SCH.spec({"mode": "daily", "time": "25:00"})
    with pytest.raises(SCH.ScheduleError):
        SCH.tz_of({"timezone": "Mars/Olympus"})
    assert SCH.next_run({"mode": "manual"}, u(2026, 1, 1)) is None


def test_run_window():
    from zoneinfo import ZoneInfo
    tz = ZoneInfo("Asia/Kolkata")
    w = {"start": "22:00", "end": "04:00"}                  # overnight
    assert SCH.in_window(w, u(2026, 11, 6, 17, 0), tz)       # 22:30 IST
    assert SCH.in_window(w, u(2026, 11, 6, 21, 0), tz)       # 02:30 IST
    assert not SCH.in_window(w, u(2026, 11, 6, 6, 0), tz)    # 11:30 IST
    assert SCH.in_window({"start": "01:00", "end": "05:00"}, u(2026, 11, 6, 21, 0), tz)
    assert SCH.in_window(None, u(2026, 11, 6, 6, 0), tz)


def test_missed_by_more_than_one_interval():
    s = {"mode": "daily", "time": "02:00", "timezone": "UTC"}
    created = u(2026, 11, 1)
    # Tue 03:00: Mon 02:00 had no success and Tue 02:00 (+10 min grace) has passed -> missed since Mon 02:00
    assert SCH.missed(s, u(2026, 11, 3, 3, 0), u(2026, 11, 1, 2, 5), created) == u(2026, 11, 2, 2, 0)
    assert SCH.missed(s, u(2026, 11, 3, 3, 0), u(2026, 11, 2, 2, 40), created) is None     # Monday's succeeded
    assert SCH.missed(s, u(2026, 11, 3, 2, 5), u(2026, 11, 1, 2, 5), created) is None      # still in the grace
    assert SCH.missed(s, u(2026, 11, 3, 3, 0), None, u(2026, 11, 2, 12, 0)) is None         # created after Monday's slot
    assert SCH.missed({"mode": "manual"}, u(2026, 11, 3), None, created) is None


def test_retention_selection():
    now = u(2026, 11, 10)
    runs = [{"id": i, "state": "done", "finished_at": now - timedelta(days=10 - i)} for i in range(1, 11)]   # 1 = oldest
    runs += [{"id": 50, "state": "failed", "finished_at": now}, {"id": 51, "state": "done", "finished_at": now - timedelta(days=30), "deleted": True}]
    assert RET.select(runs, 3, None, now) == [1, 2, 3, 4, 5, 6, 7]
    assert RET.select(runs, None, 4, now) == [1, 2, 3, 4, 5, 6]               # younger than 4 days kept (7, 8, 9, 10)
    assert RET.select(runs, 2, 5, now) == [1, 2, 3, 4, 5]                     # either rule keeps
    assert RET.select(runs, None, None, now) == []
    old = [{"id": 1, "state": "done", "finished_at": now - timedelta(days=400)}]
    assert RET.select(old, None, 1, now) == []                                # the newest good backup always stays
