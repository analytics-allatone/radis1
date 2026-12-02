"""v9.24.0 - The report-phishing mailbox.

People forward a suspicious e-mail to one address (for example phishing@yourcompany.com). RADIS reads that
mailbox every few minutes; when a forwarded message is one of its own simulations, the person is marked as
"reported" - the behaviour the programme wants - without anybody ticking a box.

How a simulation is recognised: the tracked link of the simulated e-mail (…/p/c/<token>) survives forwarding, also
after Microsoft Defender Safe Links has rewritten it (the original address is inside the rewritten one, URL-
encoded). A message forwarded AS AN ATTACHMENT carries the link inside the attachment, which is not read here -
people should use the normal Forward.

Graph call (Microsoft Graph v1.0, "List messages"), with the credentials of a Microsoft 365 channel account:
    GET /users/{mailbox}/mailFolders/inbox/messages?$filter=receivedDateTime ge <iso>&$orderby=receivedDateTime asc
        &$top=50&$select=id,subject,from,receivedDateTime,body
    application permission Mail.Read (it can be limited to this one mailbox with an Exchange application access policy)
Not run against a live tenant here; exercised against a fake in src/tests/test_phish9240.py.

Only the sender, the subject and the link are looked at. The content of other reported messages is not stored;
they are counted, because a forwarded message that is NOT a simulation may be a real attack and deserves a look.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import unquote

from sqlalchemy import select

from models.phish_model import PhishTargets
from phish import service as S

UTC = timezone.utc
CHECK_EVERY = timedelta(minutes=5)
TOKEN = re.compile(r"(?:/p/[cor]/|RADIS-PHISHING-SIMULATION token=)([A-Za-z0-9_-]{16,64})")


def tokens_in(text: str) -> list[str]:
    """Every simulation token in a message body, also inside Safe Links-rewritten (URL-encoded) addresses."""
    body = text or ""
    found = TOKEN.findall(body) + TOKEN.findall(unquote(body)) + TOKEN.findall(unquote(unquote(body)))
    return list(dict.fromkeys(t for t in found if t != S.TEST_TOKEN))


def configured(st) -> bool:
    return bool((st.report_mailbox or "").strip() and st.report_account_id)


async def check(db, now: Optional[datetime] = None, fetch=None) -> dict:
    """Read the new messages of the report mailbox and mark the simulations among them as reported.
    {"ok": True, messages, reported, already, other} or {"ok": False, "error"}; the result is kept on the settings."""
    from models.channel_account_model import ChannelAccount
    import channel_providers as providers
    now = now or datetime.now(UTC)
    st = await S.get_settings(db)

    async def done(ok: bool, note: str, **extra) -> dict:
        st.report_last_ok, st.report_last_note = ok, note[:500]
        if ok:
            st.report_last_check = now
        await db.commit()
        return {"ok": ok, **({"error": note} if not ok else {"note": note}), **extra}

    if not configured(st):
        return {"ok": False, "error": "No report mailbox is set."}
    mailbox = st.report_mailbox.strip().lower()
    if not S.is_internal(mailbox, st.verified_domains or []):
        return await done(False, f"{mailbox} is not in your verified domains.")
    acct = await db.get(ChannelAccount, st.report_account_id)
    if not acct or acct.channel_type != "outlook365":
        return await done(False, "The report mailbox needs a Microsoft 365 channel account (Alerts) whose app may read it.")
    try:
        from api.v1.channel_account_api import _decrypt
        creds = _decrypt(acct.credentials_enc)
    except Exception as e:                                           # noqa: BLE001
        return await done(False, f"Could not read the account credentials: {e}")
    last = st.report_last_check if (st.report_last_check is None or st.report_last_check.tzinfo) else st.report_last_check.replace(tzinfo=UTC)
    since = last or (now - timedelta(days=1))
    try:
        messages = await (fetch or providers.list_outlook365_messages)(creds, mailbox, since)
    except Exception as e:                                           # noqa: BLE001
        return await done(False, f"The mailbox could not be read: {' '.join(str(e).split())[:380]}")
    reported = already = other = 0
    for m in messages:
        sender = str(((m.get("from") or {}).get("emailAddress") or {}).get("address") or "").strip().lower()
        toks = tokens_in(str((m.get("body") or {}).get("content") or ""))
        hit = False
        for tok in toks:
            t = (await db.execute(select(PhishTargets).where(PhishTargets.token == tok))).scalars().first()
            if t is None:
                continue
            hit = True
            if t.reported:
                already += 1
            else:
                # the report counts for the person the simulation was sent to, whoever forwarded it from inside the organisation
                if sender and not S.is_internal(sender, st.verified_domains or []):
                    continue
                await S.record_report(db, tok, None, f"report mailbox ({sender or 'unknown sender'})"[:400])
                reported += 1
        if not hit:
            other += 1
    note = (f"{len(messages)} new message(s): {reported} simulation(s) marked as reported"
            + (f", {already} already reported" if already else "")
            + (f", {other} that are not a simulation - look at them, they may be real phishing" if other else "") + ".")
    return await done(True, note, messages=len(messages), reported=reported, already=already, other=other)


async def auto_check(db, now: Optional[datetime] = None) -> Optional[dict]:
    now = now or datetime.now(UTC)
    st = await S.get_settings(db)
    if not configured(st):
        return None
    last = st.report_last_check if (st.report_last_check is None or st.report_last_check.tzinfo) else st.report_last_check.replace(tzinfo=UTC)
    if last and now - last < CHECK_EVERY:
        return None
    return await check(db, now)
