"""Backup schedules: next run / previous run in the policy's timezone (DST-safe), cron, run window,
missed detection. Pure functions, unit-tested (tests/test_backup_schedule.py).

A schedule is a dict:
    {"mode": "manual"}
    {"mode": "hourly",  "every": 1..23, "minute": 0..59, "timezone": "Asia/Kolkata"}
    {"mode": "daily",   "time": "02:30", "timezone": ...}
    {"mode": "weekly",  "weekdays": [0..6] (0 = Monday), "time": "02:30", "timezone": ...}
    {"mode": "monthly", "day": 1..31 (a day the month lacks = its last day), "time": "02:30", "timezone": ...}
    {"mode": "cron",    "cron": "m h dom mon dow" (standard 5 fields; * , - / and names; dow 0/7 = Sunday;
                         dom AND dow restricted = either matches, like Vixie cron), "timezone": ...}

Times are wall-clock times in the timezone. On the spring-forward day a time inside the skipped hour
runs at the same offset as before the change (02:30 -> 03:30 local); on the fall-back day a daily /
weekly / monthly time inside the repeated hour runs once (the first occurrence) - hourly schedules
run in both occurrences, since an hour really passes.
"""
from __future__ import annotations

import calendar
import re
from datetime import date, datetime, time, timedelta, timezone
from typing import Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

MODES = ("manual", "hourly", "daily", "weekly", "monthly", "cron")
MAX_DAYS = 366 * 5
_NAMES_MON = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}
_NAMES_DOW = {d: i for i, d in enumerate(("sun", "mon", "tue", "wed", "thu", "fri", "sat"))}
_TIME_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")
WEEKDAY_NAMES = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


class ScheduleError(ValueError):
    """The schedule is not valid; the message says what to change."""


def tz_of(s: dict) -> ZoneInfo:
    name = (s or {}).get("timezone") or "UTC"
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise ScheduleError(f"unknown timezone {name!r} (use an IANA name such as Asia/Kolkata or Europe/London)") from None


def _hm(v: Optional[str]) -> tuple[int, int]:
    m = _TIME_RE.match(str(v or "").strip())
    if not m:
        raise ScheduleError(f"time must be HH:MM (24 h), got {v!r}")
    return int(m.group(1)), int(m.group(2))


def _field(text: str, lo: int, hi: int, names: Optional[dict] = None, what: str = "") -> set[int]:
    out: set[int] = set()
    for part in text.split(","):
        part = part.strip().lower()
        if not part:
            raise ScheduleError(f"cron {what}: empty list item")
        step = 1
        if "/" in part:
            part, _, st = part.partition("/")
            if not st.isdigit() or int(st) < 1:
                raise ScheduleError(f"cron {what}: bad step {st!r}")
            step = int(st)
        if part in ("*", ""):
            a, b = lo, hi
        elif "-" in part:
            x, _, y = part.partition("-")
            a, b = _val(x, names, what), _val(y, names, what)
        else:
            a = _val(part, names, what)
            b = hi if step > 1 else a
        if not (lo <= a <= hi and lo <= b <= hi) or a > b:
            raise ScheduleError(f"cron {what}: {part!r} is outside {lo}-{hi}")
        out.update(range(a, b + 1, step))
    return out


def _val(x: str, names: Optional[dict], what: str) -> int:
    if names and x in names:
        return names[x]
    if not x.isdigit():
        raise ScheduleError(f"cron {what}: {x!r} is not a number")
    return int(x)


def parse_cron(expr: str) -> dict:
    """{minutes, hours, doms, months, dows (Python weekdays, Mon = 0), dom_star, dow_star}."""
    f = (expr or "").split()
    if len(f) != 5:
        raise ScheduleError("cron needs 5 fields: minute hour day-of-month month day-of-week (e.g. '30 2 * * 1-5')")
    minutes = _field(f[0], 0, 59, what="minute")
    hours = _field(f[1], 0, 23, what="hour")
    doms = _field(f[2], 1, 31, what="day of month")
    months = _field(f[3], 1, 12, _NAMES_MON, "month")
    cron_dows = _field(f[4], 0, 7, _NAMES_DOW, "day of week")
    dows = {(d - 1) % 7 for d in cron_dows}            # cron 0/7 Sunday, 1 Monday -> Python 6 / 0
    return {"minutes": minutes, "hours": hours, "doms": doms, "months": months, "dows": dows,
            "dom_star": f[2].strip() == "*", "dow_star": f[4].strip() == "*"}


def spec(s: dict) -> Optional[dict]:
    """The matcher for a schedule (None for manual). Raises ScheduleError with the reason."""
    mode = (s or {}).get("mode") or "manual"
    if mode not in MODES:
        raise ScheduleError(f"mode must be one of {', '.join(MODES)}")
    if mode == "manual":
        return None
    tz_of(s)
    if mode == "cron":
        return {**parse_cron(s.get("cron") or ""), "clamp_dom": False}
    allh, alld = set(range(24)), set(range(1, 32))
    base = {"months": set(range(1, 13)), "doms": alld, "dows": set(range(7)), "dom_star": True, "dow_star": True, "clamp_dom": False}
    if mode == "hourly":
        every = int(s.get("every") or 1)
        if not 1 <= every <= 23:
            raise ScheduleError("hourly: every must be 1..23 hours")
        minute = int(s.get("minute") or 0)
        if not 0 <= minute <= 59:
            raise ScheduleError("hourly: minute must be 0..59")
        return {**base, "minutes": {minute}, "hours": set(range(0, 24, every)), "hourly": True}
    h, m = _hm(s.get("time"))
    out = {**base, "minutes": {m}, "hours": {h}}
    if mode == "weekly":
        wd = {int(x) for x in (s.get("weekdays") or [])}
        if not wd or not wd <= set(range(7)):
            raise ScheduleError("weekly: pick at least one weekday (0 = Monday ... 6 = Sunday)")
        out.update(dows=wd, dow_star=False)
    elif mode == "monthly":
        day = int(s.get("day") or 1)
        if not 1 <= day <= 31:
            raise ScheduleError("monthly: day must be 1..31")
        out.update(doms={day}, dom_star=False, clamp_dom=True)
    return out


def _day_matches(sp: dict, d: date) -> bool:
    if d.month not in sp["months"]:
        return False
    if sp.get("clamp_dom"):
        want = min(next(iter(sp["doms"])), calendar.monthrange(d.year, d.month)[1])
        return d.day == want
    dom_ok, dow_ok = d.day in sp["doms"], d.weekday() in sp["dows"]
    if not sp["dom_star"] and not sp["dow_star"]:
        return dom_ok or dow_ok
    return dom_ok and dow_ok


def _candidates(sp: dict, d: date, tz: ZoneInfo) -> list[datetime]:
    out = []
    for h in sorted(sp["hours"]):
        for m in sorted(sp["minutes"]):
            first = datetime(d.year, d.month, d.day, h, m, tzinfo=tz)
            out.append(first.astimezone(timezone.utc))
            if sp.get("hourly"):
                second = datetime(d.year, d.month, d.day, h, m, fold=1, tzinfo=tz).astimezone(timezone.utc)
                if second != out[-1]:
                    out.append(second)
    return sorted(set(out))


def next_run(s: dict, after: datetime) -> Optional[datetime]:
    """The first scheduled time strictly after `after` (aware), in UTC; None for manual."""
    sp = spec(s)
    if sp is None:
        return None
    tz = tz_of(s)
    after = after.astimezone(timezone.utc)
    d = after.astimezone(tz).date() - timedelta(days=1)
    for _ in range(MAX_DAYS):
        if _day_matches(sp, d):
            for c in _candidates(sp, d, tz):
                if c > after:
                    return c
        d += timedelta(days=1)
    raise ScheduleError("this schedule never runs in the next five years (e.g. 31 February)")


def prev_run(s: dict, before: datetime) -> Optional[datetime]:
    """The last scheduled time at or before `before`, in UTC; None for manual / none in five years."""
    sp = spec(s)
    if sp is None:
        return None
    tz = tz_of(s)
    before = before.astimezone(timezone.utc)
    d = before.astimezone(tz).date() + timedelta(days=1)
    for _ in range(MAX_DAYS):
        if _day_matches(sp, d):
            for c in reversed(_candidates(sp, d, tz)):
                if c <= before:
                    return c
        d -= timedelta(days=1)
    return None


def upcoming(s: dict, after: datetime, n: int = 5) -> list[datetime]:
    out, t = [], after
    for _ in range(n):
        t = next_run(s, t)
        if t is None:
            break
        out.append(t)
    return out


def in_window(window: Optional[dict], at: datetime, tz: ZoneInfo) -> bool:
    """True without a window, else when the local time is in [start, end) (an overnight window
    such as 22:00-04:00 wraps midnight)."""
    if not window or not window.get("start") or not window.get("end"):
        return True
    sh, sm = _hm(window["start"])
    eh, em = _hm(window["end"])
    t = at.astimezone(tz).time()
    a, b = time(sh, sm), time(eh, em)
    if a == b:
        return True
    return a <= t < b if a < b else (t >= a or t < b)


def missed(s: dict, now: datetime, last_success: Optional[datetime], created_at: Optional[datetime],
           grace: timedelta = timedelta(minutes=10)) -> Optional[datetime]:
    """The scheduled time whose backup is overdue by more than one interval, or None.
    With S1 = the latest slot <= now and S0 = the slot before it: S0's backup is missed when no backup
    succeeded since S0, the policy existed at S0 and S1 (one interval later) has passed by `grace`."""
    if spec(s) is None:
        return None
    s1 = prev_run(s, now - grace)
    if s1 is None:
        return None
    s0 = prev_run(s, s1 - timedelta(seconds=1))
    if s0 is None:
        return None
    if created_at and created_at > s0:
        return None
    if last_success and last_success >= s0:
        return None
    return s0


def describe(s: dict) -> str:
    """Human summary: "Daily at 02:30 (Asia/Kolkata)"."""
    mode = (s or {}).get("mode") or "manual"
    tzn = (s or {}).get("timezone") or "UTC"
    if mode == "manual":
        return "Manual only (Backup now)"
    if mode == "hourly":
        every = int(s.get("every") or 1)
        return f"Every {'hour' if every == 1 else f'{every} hours'} at :{int(s.get('minute') or 0):02d} ({tzn})"
    if mode == "daily":
        return f"Daily at {s.get('time')} ({tzn})"
    if mode == "weekly":
        days = ", ".join(WEEKDAY_NAMES[int(d)] for d in sorted(s.get("weekdays") or []))
        return f"Weekly on {days} at {s.get('time')} ({tzn})"
    if mode == "monthly":
        return f"Monthly on day {s.get('day')} at {s.get('time')} ({tzn}; the last day in shorter months)"
    return f"Cron '{s.get('cron')}' ({tzn})"
