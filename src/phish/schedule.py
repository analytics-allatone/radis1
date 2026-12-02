"""v9.23.0 - Phishing simulation scheduling: start at a set time, spread the e-mails out, keep to working hours,
and recurring programmes.

Three things live here:

  plan_times()   when each e-mail of a campaign goes out: evenly spread over `spread_minutes`, counting only the
                 minutes inside the sending window (hours window_start..window_end in the campaign's time zone,
                 optionally Monday to Friday). No spread and no window = everything at once.
  start()        what "launch" does, for a person pressing the button and for the scheduler alike: the same checks,
                 the same refusal of any address outside the verified domains, then the send plan.
  run()          the background loop (every 30 s): starts scheduled campaigns that are due, sends the e-mails whose
                 time has come, and creates the next campaign of each recurring programme.

The scheduler never retries an e-mail the mail provider refused - that stays a person's decision ("Send again") -
so a wrong password cannot turn into a stream of refused sign-ins.
"""
from __future__ import annotations

import asyncio
import calendar
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import func, select

from models.phish_model import PhishCampaigns, PhishPrograms, PhishTargets
from phish import service as S

log = logging.getLogger("phish.schedule")
UTC = timezone.utc
TICK_SECONDS = 30
BATCH = 200                      # e-mails one tick sends per campaign at most
MAX_SPREAD = 14 * 24 * 60        # two weeks
EVERY = {"weekly": "every week", "monthly": "every month", "quarterly": "every 3 months"}
STATE = {"last_tick": None, "last_error": None}


class ScheduleError(ValueError):
    """The schedule is not usable; the message says why in words."""


def zone(name: Optional[str]) -> ZoneInfo:
    try:
        return ZoneInfo((name or "UTC").strip() or "UTC")
    except (ZoneInfoNotFoundError, ValueError, KeyError):
        raise ScheduleError(f"'{name}' is not a time zone (use a name such as Asia/Kolkata or Europe/London)") from None


def clean(spread_minutes=0, window_start=None, window_end=None, weekdays_only=False, tz="UTC") -> dict:
    """Validated schedule settings, ready to store."""
    try:
        spread = int(spread_minutes or 0)
    except (TypeError, ValueError):
        raise ScheduleError("the spread must be a number of minutes") from None
    if spread < 0 or spread > MAX_SPREAD:
        raise ScheduleError("the spread must be between 0 minutes and 14 days")
    ws, we = (None, None)
    if window_start is not None or window_end is not None:
        try:
            ws, we = int(window_start), int(window_end)
        except (TypeError, ValueError):
            raise ScheduleError("the sending window needs a start hour and an end hour") from None
        if not (0 <= ws <= 23 and 1 <= we <= 24 and ws < we):
            raise ScheduleError("the sending window must start before it ends, within one day (for example 9 to 17)")
    zone(tz)
    return {"spread_minutes": spread, "window_start": ws, "window_end": we, "weekdays_only": bool(weekdays_only),
            "timezone": (tz or "UTC").strip() or "UTC"}


def parse_when(value) -> Optional[datetime]:
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        d = value
    else:
        try:
            d = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
        except ValueError:
            raise ScheduleError("the start time must be a date and time (for example 2026-12-01T09:00:00+05:30)") from None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def _allowed(local: datetime, ws, we, weekdays_only) -> bool:
    if weekdays_only and local.weekday() >= 5:
        return False
    return ws is None or ws <= local.hour < we


def _next_open(local: datetime, ws, we, weekdays_only) -> datetime:
    """The first allowed moment at or after `local` (same zone)."""
    for _ in range(16):
        if _allowed(local, ws, we, weekdays_only):
            return local
        start_hour = ws if ws is not None else 0
        today_open = local.replace(hour=start_hour, minute=0, second=0, microsecond=0)
        if local < today_open and not (weekdays_only and local.weekday() >= 5):
            local = today_open
        else:
            local = (local + timedelta(days=1)).replace(hour=start_hour, minute=0, second=0, microsecond=0)
    return local


def add_allowed(start: datetime, minutes: float, ws=None, we=None, weekdays_only=False, tz="UTC") -> datetime:
    """`start` plus `minutes` of ALLOWED time: minutes outside the window (nights, weekends) do not count."""
    z = zone(tz)
    cur = _next_open(start.astimezone(z), ws, we, weekdays_only)
    left = float(minutes)
    for _ in range(4000):
        if left <= 0:
            break
        if ws is None:
            day_end = (cur + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        elif we == 24:
            day_end = (cur + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        else:
            day_end = cur.replace(hour=we, minute=0, second=0, microsecond=0)
        room = (day_end - cur).total_seconds() / 60.0
        if left < room:
            cur = cur + timedelta(minutes=left)
            left = 0
        else:
            left -= room
            cur = _next_open(day_end, ws, we, weekdays_only)
    return cur.astimezone(UTC)


def plan_times(n: int, start: datetime, spread_minutes=0, window_start=None, window_end=None, weekdays_only=False,
               tz="UTC") -> list[datetime]:
    """When each of `n` e-mails goes out, in order. The first goes at the first allowed moment from `start`."""
    if n <= 0:
        return []
    step = (float(spread_minutes) / n) if spread_minutes and n > 1 else 0.0
    return [add_allowed(start, i * step, window_start, window_end, weekdays_only, tz) for i in range(n)]


def describe(c) -> str:
    """The schedule of a campaign or programme in one sentence."""
    parts = []
    if c.spread_minutes:
        m = int(c.spread_minutes)
        parts.append(f"spread over {m // 1440} day(s)" if m >= 2880 else f"spread over {round(m / 60, 1):g} hour(s)" if m >= 60 else f"spread over {m} minute(s)")
    else:
        parts.append("all at once")
    if c.window_start is not None:
        parts.append(f"only {int(c.window_start):02d}:00-{int(c.window_end):02d}:00")
    if c.weekdays_only:
        parts.append("Monday to Friday")
    out = ", ".join(parts)
    return out + (f" ({c.timezone or 'UTC'} time)" if c.window_start is not None or c.weekdays_only else "")


async def start(db, c: PhishCampaigns, at: Optional[datetime] = None) -> dict:
    """Start a campaign now: the checks every launch makes, the per-campaign snapshot of the audience (refusing the
    whole run if any address is outside the verified domains), then the send plan. {"ok": True, "count", "first",
    "last"} or {"ok": False, "error"}. Sends nothing itself - the caller or the scheduler sends what is due."""
    from models.channel_account_model import ChannelAccount      # lazy: avoids an import cycle
    for field, label in (("audience_id", "audience"), ("template_id", "template"), ("landing_page_id", "landing page"),
                         ("account_id", "sending account")):
        if not getattr(c, field):
            return {"ok": False, "error": f"Campaign has no {label} set."}
    st = await S.get_settings(db)
    if st.require_approval and (c.approval_status or "none") != "approved":
        # v9.24.0 four eyes: nothing starts - by hand, by schedule or by a programme - until a second person approved it
        return {"ok": False, "needs_approval": True,
                "error": "This campaign needs approval before it can be sent (Settings: approval is required). Request approval; another person approves it."}
    if not st.verified_domains:
        return {"ok": False, "error": "No verified sending domain is set. Open Phishing simulation > Settings and add your company e-mail domain (for example yourcompany.com)."}
    if not st.public_base_url:
        return {"ok": False, "error": "No public base URL is set, so the link in the e-mails would not open. Open Phishing simulation > Settings and enter "
                                      f"this server's address ending in /api/v1 (for example {S.URL_EXAMPLE})."}
    acct = await db.get(ChannelAccount, c.account_id)
    if not acct or acct.channel_type not in S.EMAIL_CHANNELS:
        return {"ok": False, "error": "The sending account must be a Gmail or Microsoft 365 e-mail account. Add and verify one under Alerts (channel accounts), "
                                      "then choose it in step 4 of the campaign."}
    built = await S.build_targets(db, c, st.verified_domains)
    if not built.get("ok"):
        return built
    now = at or datetime.now(UTC)
    targets = (await db.execute(select(PhishTargets).where(PhishTargets.campaign_id == c.id).order_by(PhishTargets.id))).scalars().all()
    times = plan_times(len(targets), now, c.spread_minutes, c.window_start, c.window_end, c.weekdays_only, c.timezone)
    planned = bool(c.spread_minutes) or c.window_start is not None or c.weekdays_only
    for t, when in zip(targets, times):
        t.send_after = when if planned else None
    c.status, c.started_at, c.ended_at, c.last_error = "running", now, None, None
    await db.commit()
    return {"ok": True, "count": len(targets), "first": times[0].isoformat() if times else None,
            "last": times[-1].isoformat() if times else None, "planned": planned}


def next_run(after: datetime, every: str, tz: str = "UTC") -> datetime:
    """The same local day and time one week / month / quarter later (the last day of the month when the month is shorter)."""
    z = zone(tz)
    local = after.astimezone(z)
    if every == "weekly":
        out = local + timedelta(days=7)
    else:
        months = 3 if every == "quarterly" else 1
        y, m = divmod(local.month - 1 + months, 12)
        year, month = local.year + y, m + 1
        out = local.replace(year=year, month=month, day=min(local.day, calendar.monthrange(year, month)[1]))
    return out.astimezone(UTC)


async def run_program(db, p: PhishPrograms, now: Optional[datetime] = None) -> dict:
    """Create this programme's next campaign and start it. The template rotates through the programme's list."""
    now = now or datetime.now(UTC)
    ids = [int(x) for x in (p.template_ids or []) if str(x).isdigit() or isinstance(x, int)]
    if not ids:
        return {"ok": False, "error": "The programme has no template."}
    template_id = ids[(p.runs or 0) % len(ids)]
    c = PhishCampaigns(name=f"{p.name} · {now.astimezone(zone(p.timezone)):%d %b %Y}"[:200], audience_id=p.audience_id, template_id=template_id,
                       landing_page_id=p.landing_page_id, account_id=p.account_id, status="draft", auto_train=True,
                       spread_minutes=p.spread_minutes or 0, window_start=p.window_start, window_end=p.window_end,
                       weekdays_only=bool(p.weekdays_only), timezone=p.timezone or "UTC", program_id=p.id,
                       created_by=f"programme: {p.name}"[:255])
    db.add(c)
    await db.flush()
    res = await start(db, c, now)
    if res.get("needs_approval"):
        # the programme prepared the campaign; it is sent as soon as a person approves it
        c.approval_status, c.approval_requested_by, c.approval_requested_at = "pending", f"programme: {p.name}"[:255], now
        c.last_error = None
        p.last_error = "The campaign of this run waits for approval (Campaigns tab)."
    elif not res.get("ok"):
        c.last_error = str(res.get("error"))[:500]
        p.last_error = c.last_error
    else:
        p.last_error = None
    p.runs = (p.runs or 0) + 1
    p.last_campaign_id, p.last_run_at = c.id, now
    await db.commit()
    return {**res, "campaign_id": c.id}


async def tick(db, now: Optional[datetime] = None) -> dict:
    """One pass of the scheduler. Returns what it did (for the log and the tests)."""
    now = now or datetime.now(UTC)
    out = {"started": [], "failed_to_start": [], "sent": 0, "refused": 0, "programs": []}
    # 1. scheduled campaigns that are due
    due = (await db.execute(select(PhishCampaigns).where(PhishCampaigns.status == "scheduled")
                            .where(PhishCampaigns.start_at <= now))).scalars().all()
    for c in due:
        res = await start(db, c, now)
        if res.get("ok"):
            out["started"].append(c.id)
        else:
            # back to a draft, with the reason on the campaign: a person has to fix it, the scheduler does not loop on it
            c.status, c.last_error = "draft", f"The scheduled start on {now:%Y-%m-%d %H:%M} UTC did not happen: {res.get('error')}"[:500]
            await db.commit()
            out["failed_to_start"].append(c.id)
    # 2. recurring programmes that are due
    progs = (await db.execute(select(PhishPrograms).where(PhishPrograms.enabled.is_(True))
                              .where(PhishPrograms.next_run_at <= now))).scalars().all()
    for p in progs:
        res = await run_program(db, p, now)
        nxt = next_run(p.next_run_at, p.every, p.timezone)
        while nxt <= now:                                   # the server was off for a while: one catch-up run, not ten
            nxt = next_run(nxt, p.every, p.timezone)
        p.next_run_at = nxt
        await db.commit()
        out["programs"].append({"id": p.id, **{k: res.get(k) for k in ("ok", "campaign_id", "error")}})
    # 3. e-mails of running campaigns whose time has come
    ids = [r[0] for r in (await db.execute(
        select(PhishTargets.campaign_id).join(PhishCampaigns, PhishCampaigns.id == PhishTargets.campaign_id)
        .where(PhishCampaigns.status == "running").where(PhishTargets.status == "pending")
        .where((PhishTargets.send_after.is_(None)) | (PhishTargets.send_after <= now))
        .group_by(PhishTargets.campaign_id))).all()]
    for cid in ids:
        res = await S.send_campaign(db, cid, cap=BATCH, include_failed=False, now=now)
        if res.get("error"):
            c = await db.get(PhishCampaigns, cid)
            if c is not None:
                c.last_error = str(res["error"])[:500]
                await db.commit()
            continue
        out["sent"] += int(res.get("sent") or 0)
        out["refused"] += int(res.get("failed") or 0)
        if res.get("failed"):
            c = await db.get(PhishCampaigns, cid)
            if c is not None:
                c.last_error = (res.get("errors") or [{}])[0].get("reason", "")[:500] or None
                await db.commit()
    return out


async def waiting(db, campaign_id: int) -> dict:
    """How many e-mails of a campaign are still planned, and when the next and the last go out."""
    n, first, last = (await db.execute(select(func.count(PhishTargets.id), func.min(PhishTargets.send_after), func.max(PhishTargets.send_after))
                                       .where(PhishTargets.campaign_id == campaign_id).where(PhishTargets.status == "pending"))).one()
    return {"waiting": int(n or 0), "next_at": first.isoformat() if first else None, "last_at": last.isoformat() if last else None}


HOUSEKEEPING_SECONDS = 300


async def housekeeping(db, now: Optional[datetime] = None) -> dict:
    """v9.24.0 - the slower follow-up work, each part on its own so one failing does not stop the others: training
    reminders, queued manager notices, the daily directory sync of audiences, and the report mailbox."""
    from phish import directory, reportbox, training
    out: dict = {}
    for name, job in (("reminders", lambda: training.send_reminders(db, now)), ("manager_notices", lambda: training.send_manager_notices(db)),
                      ("directory", lambda: directory.auto_sync(db, now)), ("report_mailbox", lambda: reportbox.auto_check(db, now))):
        try:
            out[name] = await job()
        except Exception as e:  # noqa: BLE001
            out[name] = {"error": f"{type(e).__name__}: {e}"[:300]}
            log.exception("phishing housekeeping: %s failed", name)
            try:
                await db.rollback()
            except Exception:  # noqa: BLE001
                pass
    return out


async def run() -> None:
    """The background loop. A failing pass is logged and the loop goes on."""
    from db.db import get_async_session
    await asyncio.sleep(20)
    last_housekeeping = 0.0
    while True:
        if asyncio.get_event_loop().time() - last_housekeeping >= HOUSEKEEPING_SECONDS:
            last_housekeeping = asyncio.get_event_loop().time()
            try:
                async with get_async_session() as db:
                    STATE["housekeeping"] = await housekeeping(db)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                log.exception("phishing housekeeping pass failed")
        try:
            async with get_async_session() as db:
                res = await tick(db)
            STATE["last_tick"], STATE["last_error"] = datetime.now(UTC).isoformat(), None
            if res["started"] or res["sent"] or res["refused"] or res["programs"] or res["failed_to_start"]:
                log.info("phishing scheduler: %s", res)
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            STATE["last_error"] = f"{type(e).__name__}: {e}"[:300]
            log.exception("phishing scheduler pass failed")
        await asyncio.sleep(TICK_SECONDS)
