"""v9.17.0 - SaaS mode: the trial clock. Runs every 10 minutes on the SaaS server.

  day 21 (SAAS_CONFIRM_DAY): one mail to the customer - confirm billing, send a PO, or end the trial.
  last day passed (+ SAAS_GRACE_DAYS):
      nothing chosen, or "end"       -> suspended (its RADIS is stopped; the database is kept)
      "upi" or "po" chosen           -> stays running as "confirmed" until the operator records the payment
  paid-until passed                  -> suspended
Nothing is ever deleted here: deleting a database is the operator's own action.
"""
import asyncio
from datetime import timedelta

from sqlalchemy import select

from core.settings import settings
from models.saas_model import SaasAccounts
from saas import core as C
from saas import runtime as R

EVERY = 600


def due(a: SaasAccounts, at) -> list[str]:
    """What the clock has to do for one account now: any of 'ask', 'suspend_trial', 'suspend_unpaid'. Pure."""
    out = []
    if a.status == "trial" and a.trial_start and not a.confirm_choice and not a.confirm_asked_at \
            and (C.trial_day(a, at) or 0) >= settings.saas_confirm_day:
        out.append("ask")
    if a.status == "trial" and a.trial_end and at >= a.trial_end + timedelta(days=settings.saas_grace_days):
        out.append("suspend_trial")
    if a.status == "active" and a.paid_until and at >= a.paid_until:
        out.append("suspend_unpaid")
    return out


async def tick() -> dict:
    from db.db import get_async_session
    done = {"asked": 0, "suspended": 0}
    at = C.now()
    mails = []
    async with get_async_session() as db:
        rows = (await db.execute(select(SaasAccounts).where(SaasAccounts.status.in_(("trial", "active"))).with_for_update(skip_locked=True))).scalars().all()
        for a in rows:
            for what in due(a, at):
                if what == "ask":
                    a.confirm_asked_at = at
                    await C.event(db, a.id, "trial.confirm_asked", day=C.trial_day(a, at))
                    mails.append((a.email, f"Your RADIS trial: please confirm how you want to continue",
                                  f"Hello {a.first_name},\n\nthe RADIS trial of {a.company} is on day {C.trial_day(a, at)} of "
                                  f"{settings.saas_trial_days + (a.extended_days or 0)} and ends on {a.trial_end:%d %B %Y}.\n\n"
                                  f"Please sign in at {C.public_base()}/app/login and choose: monthly billing, a purchase order, or to end the trial. "
                                  f"Without a choice your RADIS stops on the last day; nothing is charged.\n\n{settings.saas_operator_name}\n"))
                    done["asked"] += 1
                elif what in ("suspend_trial", "suspend_unpaid") and a.status in ("trial", "active"):
                    why = ("The trial ended on its last day without a confirmation." if what == "suspend_trial" and a.confirm_choice != "end"
                           else "The trial ended as the customer chose." if what == "suspend_trial"
                           else f"The paid time ended on {a.paid_until:%d %B %Y}.")
                    a.status, a.status_note, a.suspended_at = "suspended", why, at
                    await C.event(db, a.id, "suspended", reason=why)
                    mails.append((a.email, f"Your RADIS for {a.company} has stopped",
                                  f"Hello {a.first_name},\n\n{why} Your RADIS is stopped; your data is kept for now.\n\n"
                                  f"To continue, please contact {settings.saas_operator_name}.\n"))
                    mails.append((None, f"suspended: {a.company}", f"{a.company} ({a.email}): {why}"))
                    done["suspended"] += 1
        await db.commit()
    if done["suspended"]:
        await R.refresh_routes()
    for to, subject, body in mails:
        if to is None:
            await C.tell_operator(subject, body)
        else:
            await C.send_mail(to, subject, body)
    return done


async def run() -> None:
    while True:
        try:
            if R.IS_KEEPER:                       # one process sends the mails
                await tick()
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            print(f"[saas] clock: {e!r}")
        await asyncio.sleep(EVERY)
