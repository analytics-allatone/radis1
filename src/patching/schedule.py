"""Maintenance windows for patch schedules (v9.3) - pure functions, unit-tested.

A schedule is daily, weekly (weekdays 0 = Monday ... 6 = Sunday) or - v9.16 - monthly ("2nd Tuesday
+ 4 days", "last Sunday", "day 15", optionally only in some months) with a window that
starts at HH:MM local time in an IANA time zone and lasts `minutes`. Times are computed
in that zone and stored in UTC, so a 02:00 window stays at 02:00 local across DST
changes. A start that falls into a spring-forward gap (02:30 on the night clocks jump
from 02:00 to 03:00) starts one hour later (03:30), as PEP 495 maps a missing wall time.
"""
from __future__ import annotations

import re
from datetime import date, datetime, time as dtime, timedelta, timezone
from typing import Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


def zone(name: str) -> ZoneInfo:
    """The zone, or ValueError (never a silent fallback to UTC: a wrong zone patches at the wrong hour)."""
    try:
        if not name or "/" not in name and name != "UTC":
            raise ZoneInfoNotFoundError(name)
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as e:
        raise ValueError(f"unknown time zone {name!r} (use an IANA name like Asia/Kolkata or Europe/Berlin)") from e


MONTH_NAMES = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
NTH = {1: "1st", 2: "2nd", 3: "3rd", 4: "4th"}


def validate_monthly(m) -> dict:
    """v9.16 - the rule of a monthly schedule, normalized, or ValueError.
      {"type": "nth_weekday", "nth": 1..4, "weekday": 0..6, "offset_days": 0..27}   "2nd Tuesday + 4 days"
      {"type": "last_weekday", "weekday": 0..6}                                        "last Sunday"
      {"type": "day", "day": 1..31}                                                    "day 15" (31 = the last day of a shorter month)
    plus "months": [1..12] - only in these months (empty = every month; 1,4,7,10 = quarterly)."""
    m = dict(m or {})
    kind = m.get("type")
    if kind not in ("nth_weekday", "last_weekday", "day"):
        raise ValueError("a monthly schedule needs a rule: nth weekday, last weekday or day of the month")
    def num(v) -> int:
        try:
            return int(v)
        except (TypeError, ValueError):
            raise ValueError("the monthly rule is not complete") from None
    try:
        out: dict = {"type": kind}
        if kind in ("nth_weekday", "last_weekday"):
            wd = num(m.get("weekday"))
            if wd < 0 or wd > 6:
                raise ValueError("the monthly rule is not complete")
            out["weekday"] = wd
        if kind == "nth_weekday":
            nth, off = num(m.get("nth")), num(m.get("offset_days") or 0)
            if nth < 1 or nth > 4:
                raise ValueError("the weekday of the month must be the 1st to 4th (use 'last' for the last one)")
            if off < 0 or off > 27:
                raise ValueError("the offset must be 0 to 27 days")
            out.update(nth=nth, offset_days=off)
        if kind == "day":
            d = num(m.get("day"))
            if d < 1 or d > 31:
                raise ValueError("the day of the month must be 1 to 31")
            out["day"] = d
        months = sorted({num(x) for x in (m.get("months") or [])})
        if any(x < 1 or x > 12 for x in months):
            raise ValueError("months must be 1 to 12")
        out["months"] = [] if len(months) == 12 else months
    except TypeError:
        raise ValueError("the monthly rule is not complete") from None
    return out


def monthly_date(rule: dict, year: int, month: int) -> Optional[date]:
    """The day the rule gives for this (anchor) month, or None when the month is not one of the rule's months.
    With an offset the day can lie in the following month ("4th Friday + 10 days")."""
    if rule.get("months") and month not in rule["months"]:
        return None
    first = date(year, month, 1)
    nxt = date(year + (month == 12), month % 12 + 1, 1)
    last = nxt - timedelta(days=1)
    if rule["type"] == "day":
        return date(year, month, min(int(rule["day"]), last.day))
    if rule["type"] == "last_weekday":
        return last - timedelta(days=(last.weekday() - rule["weekday"]) % 7)
    d = first + timedelta(days=(rule["weekday"] - first.weekday()) % 7 + 7 * (rule["nth"] - 1))
    return d + timedelta(days=int(rule.get("offset_days") or 0))


def _monthly_hit(rule: dict, day: date) -> bool:
    prev = (day.replace(day=1) - timedelta(days=1))
    return day in (monthly_date(rule, day.year, day.month), monthly_date(rule, prev.year, prev.month))


def validate(frequency: str, weekdays: list, window_start: str, minutes: int, tz: str, monthly=None) -> dict:
    """Normalized config or ValueError with a message for the console."""
    if frequency not in ("daily", "weekly", "monthly"):
        raise ValueError("frequency must be daily, weekly or monthly")
    m = re.match(r"^([01]\d|2[0-3]):([0-5]\d)$", str(window_start or ""))
    if not m:
        raise ValueError("window start must be HH:MM (24 h)")
    minutes = int(minutes or 0)
    if minutes < 15 or minutes > 24 * 60:
        raise ValueError("window length must be 15 minutes to 24 hours")
    days = sorted({int(d) for d in (weekdays or [])})
    if frequency == "weekly":
        if not days or any(d < 0 or d > 6 for d in days):
            raise ValueError("pick at least one weekday")
    else:
        days = []
    zone(tz)
    out = {"frequency": frequency, "weekdays": days, "window_start": window_start, "window_minutes": minutes, "timezone": tz}
    if frequency == "monthly":
        out["monthly"] = validate_monthly(monthly)
    return out


def _local_start(day: date, hhmm: str, z: ZoneInfo) -> datetime:
    hh, mm = (int(x) for x in hhmm.split(":"))
    # fold=0: an ambiguous time (autumn) is its first occurrence, a missing one (spring) moves one hour later
    return datetime.combine(day, dtime(hh, mm), tzinfo=z).astimezone(timezone.utc)


def windows(cfg: dict, after: datetime, count: int = 5, include_open: bool = False) -> list[dict]:
    """The next `count` windows starting at or after `after` ({start, end} in UTC, plus the local start).
    include_open: a window that already started but has not ended counts too."""
    z = zone(cfg["timezone"])
    after = after if after.tzinfo else after.replace(tzinfo=timezone.utc)
    out = []
    day = after.astimezone(z).date() - timedelta(days=1)
    monthly = cfg.get("monthly") if cfg["frequency"] == "monthly" else None
    for _ in range(0, 1500 if monthly else 400):           # a quarterly rule needs more than a year of days for 5 windows
        if (_monthly_hit(monthly, day) if monthly else cfg["frequency"] == "daily" or day.weekday() in (cfg.get("weekdays") or [])):
            start = _local_start(day, cfg["window_start"], z)
            end = start + timedelta(minutes=int(cfg["window_minutes"]))
            if start >= after or (include_open and start < after < end):
                loc = start.astimezone(z)
                out.append({"start": start, "end": end, "local": loc.strftime("%a %Y-%m-%d %H:%M ") + (loc.tzname() or ""),
                            "open": start < after})
                if len(out) >= count:
                    break
        day += timedelta(days=1)
    return out


def next_window(cfg: dict, after: datetime) -> Optional[dict]:
    w = windows(cfg, after, 1)
    return w[0] if w else None


def describe_monthly(r: dict) -> str:
    if r["type"] == "day":
        what = "the last day" if r["day"] == 31 else f"day {r['day']}"
    elif r["type"] == "last_weekday":
        what = f"the last {WEEKDAYS[r['weekday']]}"
    else:
        what = f"the {NTH[r['nth']]} {WEEKDAYS[r['weekday']]}" + (f" + {r['offset_days']} day{'s' if r['offset_days'] != 1 else ''}" if r.get("offset_days") else "")
    months = "every month" if not r.get("months") else "in " + ", ".join(MONTH_NAMES[m - 1] for m in r["months"])
    return f"{what} of {months}" if not r.get("months") else f"{what}, {months}"


def describe(cfg: dict) -> str:
    days = ("every day" if cfg["frequency"] == "daily" else describe_monthly(cfg["monthly"]) if cfg["frequency"] == "monthly"
            else ", ".join(WEEKDAYS[d] for d in cfg.get("weekdays") or []))
    h, m = divmod(int(cfg["window_minutes"]), 60)
    length = f"{h} h" + (f" {m} min" if m else "") if h else f"{m} min"
    return f"{days} at {cfg['window_start']} ({cfg['timezone']}), {length} window"
