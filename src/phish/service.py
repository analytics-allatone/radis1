"""v9.21.0 - Security awareness / phishing simulation service.

The whole lifecycle: seed defaults, import an audience (your own people only), build and launch a
campaign, send the lure through an existing RADIS channel account, track opens / clicks / submits /
reports by token, and aggregate results.

The one line that matters most is in record_submit(): it writes a "submitted" event and nothing else.
The password a recipient typed is discarded in their browser (the served login page posts an empty
body) and, even if a body were posted, this server never reads or stores it. There is no column for it.
"""
import html as _html
import secrets
from datetime import datetime, timezone, timedelta

from sqlalchemy import Integer, cast, delete, func, select

from models.phish_model import (
    PhishAudiences, PhishRecipients, PhishTemplates, PhishLandingPages,
    PhishCampaigns, PhishTargets, PhishEvents, PhishSettings,
)
import channel_providers as providers
# ChannelAccount is imported lazily inside send_campaign: importing it at module load makes this
# module pull in db.db before db.db has finished importing channel_account_model (a circular import
# that only bites when phish.service is the first thing imported, e.g. in a unit test).

UTC = timezone.utc
EMAIL_CHANNELS = ("gmail", "outlook365")   # only real e-mail channels can run a simulation


# ───────────────────────── settings & domains ────────────────────────────────
async def get_settings(db) -> PhishSettings:
    row = await db.get(PhishSettings, 1)
    if not row:
        row = PhishSettings(id=1, verified_domains=[], public_base_url="")
        db.add(row)
        await db.commit()
        await db.refresh(row)
    return row


def _domain_of(email: str) -> str:
    return (email or "").strip().lower().rsplit("@", 1)[-1] if "@" in (email or "") else ""


def is_internal(email: str, domains) -> bool:
    d = _domain_of(email)
    return bool(d) and d in {str(x).strip().lower().lstrip("@") for x in (domains or [])}


def split_external(emails, domains):
    """(internal, external) given the verified domain list."""
    internal, external = [], []
    for e in emails:
        (internal if is_internal(e, domains) else external).append(e)
    return internal, external


# ───────────────────────── seed defaults ─────────────────────────────────────
BUILTIN_TEMPLATES = [
    dict(name="Package delivery failed", category="link", difficulty="easy",
         from_name="Delivery Notifications", from_subject="Your delivery could not be completed",
         landing_kind="login_reveal",
         body_html="<p>Hi {{first_name}},</p><p>We tried to deliver your parcel but no one was available. "
                   "Reschedule your delivery within 24 hours or it will be returned.</p>"
                   "<p>{{link}}</p><p>Thank you,<br>Delivery Team</p>"),
    dict(name="Shared document invite", category="link", difficulty="medium",
         from_name="Document Sharing", from_subject="A colleague shared a file with you",
         landing_kind="login_reveal",
         body_html="<p>Hi {{first_name}},</p><p>A document <b>“Q1 Plan.xlsx”</b> has been shared with you. "
                   "Sign in to view it.</p><p>{{link}}</p>"),
    dict(name="Benefits enrolment", category="credential", difficulty="medium",
         from_name="HR Benefits", from_subject="Action needed: choose your benefits by Friday",
         landing_kind="login_reveal",
         body_html="<p>Hi {{first_name}},</p><p>Open enrolment closes Friday. Review and confirm your "
                   "selections to avoid a lapse in coverage.</p><p>{{link}}</p><p>— People team</p>"),
    dict(name="Password expiry notice", category="credential", difficulty="hard",
         from_name="IT Service Desk", from_subject="Your password expires today",
         landing_kind="login_reveal",
         body_html="<p>Dear {{first_name}},</p><p>Your {{department}} account password expires today. "
                   "Re-validate now to keep access.</p><p>{{link}}</p><p>IT Service Desk</p>"),
]

BUILTIN_LANDINGS = [
    dict(name="Instant teachable moment", kind="instant", brand="Security Awareness",
         heading="This was a phishing test",
         lesson_html="<p>If this had been a real attack, clicking that link could have exposed your "
                     "account or device. It wasn't — this was a RADIS security-awareness exercise.</p>"
                     "<ul><li>Check the sender address, not just the display name.</li>"
                     "<li>Hover a link before clicking to see where it really goes.</li>"
                     "<li>Be wary of urgency (“today”, “within 24 hours”).</li></ul>"
                     "<p>When in doubt, report it to IT.</p>"),
    dict(name="Company SSO, then reveal", kind="login_reveal", brand="Company SSO",
         heading="This was a phishing test",
         lesson_html="<p>You reached a sign-in page and were about to enter your password. On a real "
                     "attacker's page, that password would now be stolen.</p>"
                     "<p><b>RADIS discarded what you typed — it was never sent or stored.</b></p>"
                     "<ul><li>A real sign-in link starts from a page you opened yourself, not an email.</li>"
                     "<li>Check the address bar before typing a password.</li>"
                     "<li>Use your password manager — it won't autofill on a look-alike domain.</li></ul>"),
]


async def ensure_seed(db) -> None:
    """Create the settings row and the built-in templates / landing pages once."""
    await get_settings(db)
    have_t = (await db.execute(select(func.count(PhishTemplates.id)).where(PhishTemplates.builtin.is_(True)))).scalar() or 0
    if not have_t:
        for t in BUILTIN_TEMPLATES:
            db.add(PhishTemplates(builtin=True, created_by="system", **t))
    have_l = (await db.execute(select(func.count(PhishLandingPages.id)).where(PhishLandingPages.builtin.is_(True)))).scalar() or 0
    if not have_l:
        for l in BUILTIN_LANDINGS:
            db.add(PhishLandingPages(builtin=True, created_by="system", **l))
    if not have_t or not have_l:
        await db.commit()


# ───────────────────────── audiences ─────────────────────────────────────────
async def import_recipients(db, audience_id: int, rows: list[dict], domains) -> dict:
    """Add people to an audience. Each row: {email, first_name?, last_name?, department?, manager?}.
    Rows outside the verified domains are refused and returned in `rejected`; nothing external is stored."""
    added, rejected, dupes = 0, [], 0
    seen = set()
    existing = {e for (e,) in (await db.execute(
        select(PhishRecipients.email).where(PhishRecipients.audience_id == audience_id))).all()}
    for r in rows:
        email = (r.get("email") or "").strip().lower()
        if not email or "@" not in email:
            continue
        if not is_internal(email, domains):
            rejected.append(email)
            continue
        if email in seen or email in existing:
            dupes += 1
            continue
        seen.add(email)
        db.add(PhishRecipients(
            audience_id=audience_id, email=email,
            first_name=(r.get("first_name") or "").strip() or None,
            last_name=(r.get("last_name") or "").strip() or None,
            department=(r.get("department") or "").strip() or None,
            manager=(r.get("manager") or "").strip() or None,
        ))
        added += 1
    await db.commit()
    return {"added": added, "rejected": rejected, "duplicates": dupes}


async def audience_view(db, audience_id: int) -> dict:
    a = await db.get(PhishAudiences, audience_id)
    if not a:
        return {}
    cnt = (await db.execute(select(func.count(PhishRecipients.id)).where(PhishRecipients.audience_id == audience_id))).scalar() or 0
    depts = [d for (d,) in (await db.execute(
        select(PhishRecipients.department).where(PhishRecipients.audience_id == audience_id)
        .where(PhishRecipients.department.isnot(None)).distinct())).all()]
    return {"id": a.id, "name": a.name, "source": a.source, "domain": a.domain, "note": a.note,
            "count": cnt, "departments": sorted(depts)}


# ───────────────────────── render email + landing ────────────────────────────
def _merge(text: str, target) -> str:
    repl = {
        "{{first_name}}": target.first_name or "there",
        "{{last_name}}": target.last_name or "",
        "{{name}}": (f"{target.first_name or ''} {target.last_name or ''}").strip() or "there",
        "{{department}}": target.department or "your",
        "{{email}}": target.email,
    }
    for k, v in repl.items():
        text = text.replace(k, _html.escape(str(v)))
    return text


def render_email(template: PhishTemplates, target: PhishTargets, base_url: str) -> tuple[str, str]:
    """(subject, html) for one recipient. {{link}} becomes the tracked click link; a 1x1 open pixel and
    an invisible RADIS-simulation marker are appended."""
    base = base_url.rstrip("/")
    click = f"{base}/p/c/{target.token}"
    link_html = f'<a href="{click}">Open</a>'
    body = _merge(template.body_html or "", target).replace("{{link}}", link_html)
    pixel = f'<img src="{base}/p/o/{target.token}" width="1" height="1" alt="" style="display:none">'
    marker = f"<!-- RADIS-PHISHING-SIMULATION token={target.token} -->"
    subject = _merge(template.from_subject or "", target)
    html = f"<html><body style='font-family:Arial,sans-serif;font-size:14px;color:#222'>{body}{pixel}{marker}</body></html>"
    return subject, html


def _page_shell(title: str, inner: str) -> str:
    return (f"<!doctype html><html><head><meta charset='utf-8'>"
            f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>{_html.escape(title)}</title><style>"
            "body{margin:0;font-family:Arial,Helvetica,sans-serif;background:#f1f3f6;color:#202124;"
            "display:flex;min-height:100vh;align-items:center;justify-content:center;padding:18px}"
            ".box{background:#fff;max-width:420px;width:100%;border-radius:12px;box-shadow:0 2px 18px rgba(0,0,0,.12);padding:28px}"
            ".brand{font-size:20px;font-weight:700;color:#1a73e8;text-align:center;margin-bottom:4px}"
            ".sub{color:#5f6368;text-align:center;font-size:13px;margin-bottom:18px}"
            "input{width:100%;box-sizing:border-box;padding:11px;margin:7px 0;border:1px solid #dadce0;border-radius:6px;font-size:14px}"
            "button{width:100%;padding:11px;background:#1a73e8;color:#fff;border:none;border-radius:6px;font-weight:600;font-size:14px;cursor:pointer;margin-top:8px}"
            ".foot{color:#9aa0a6;font-size:11px;text-align:center;margin-top:14px}"
            ".reveal{text-align:center}.reveal .rb{font-size:40px}.reveal h2{color:#c5221f;margin:8px 0}"
            ".lesson{font-size:13px;color:#3c4043;line-height:1.55;text-align:left}"
            ".lesson ul{padding-left:18px}.badge{display:inline-block;background:#e6f4ea;color:#137333;"
            "padding:3px 10px;border-radius:999px;font-size:11px;font-weight:600;margin-bottom:10px}"
            f"</style></head><body><div class='box'>{inner}</div></body></html>")


def _lesson_button(lesson_url) -> str:
    """v9.24.0: the way from the teachable page to the assigned lesson."""
    if not lesson_url:
        return ""
    return (f"<a href='{_html.escape(lesson_url)}' style='display:block;text-align:center;background:#1a73e8;color:#fff;text-decoration:none;"
            f"padding:11px;border-radius:6px;font-weight:600;font-size:14px;margin-top:14px'>Take the 3-minute lesson</a>")


def render_training(landing: PhishLandingPages, lesson_url=None) -> str:
    inner = (f"<div class='reveal'><div class='rb'>🎣</div>"
             f"<span class='badge'>Security awareness</span>"
             f"<h2>{_html.escape(landing.heading)}</h2></div>"
             f"<div class='lesson'>{landing.lesson_html}</div>{_lesson_button(lesson_url)}")
    return _page_shell(landing.heading, inner)


def render_landing(landing: PhishLandingPages, target: PhishTargets, base_url: str, lesson_url=None) -> str:
    """Instant landing → straight to the lesson. login_reveal → a generic placeholder sign-in whose submit
    posts an EMPTY body (the password is never transmitted) and then reveals the lesson already in the page."""
    if landing.kind == "instant":
        return render_training(landing, lesson_url)
    base = base_url.rstrip("/")
    submit = f"{base}/p/s/{target.token}"
    lesson = (f"<div class='reveal'><div class='rb'>🎣</div>"
              f"<span class='badge'>Security awareness</span>"
              f"<h2>{_html.escape(landing.heading)}</h2></div>"
              f"<div class='lesson'>{landing.lesson_html}</div>{_lesson_button(lesson_url)}")
    form = (f"<div class='brand'>{_html.escape(landing.brand)}</div>"
            f"<div class='sub'>Sign in to continue</div>"
            f"<form id='f' autocomplete='off'>"
            f"<input id='u' type='email' placeholder='name@company.com' autocomplete='off'>"
            f"<input id='p' type='password' placeholder='Password' autocomplete='new-password'>"
            f"<button type='submit'>Sign in</button></form>"
            f"<div class='foot'>This is a security exercise · nothing you type is sent.</div>")
    # The script sends an EMPTY body. It deliberately never reads the password field.
    script = (f"<script>document.getElementById('f').addEventListener('submit',function(e){{"
              f"e.preventDefault();"
              f"fetch('{submit}',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:'{{}}'}})"
              f".catch(function(){{}}).finally(function(){{"
              f"document.getElementById('box-form').style.display='none';"
              f"document.getElementById('box-reveal').style.display='block';}});"
              f"}});</script>")
    inner = (f"<div id='box-form'>{form}</div>"
             f"<div id='box-reveal' style='display:none'>{lesson}</div>{script}")
    return _page_shell(landing.brand, inner)


# ───────────────────────── launch & send ─────────────────────────────────────
async def build_targets(db, campaign: PhishCampaigns, domains) -> dict:
    """Snapshot the audience into per-campaign targets, each with a unique token. Re-checks every address
    against the verified domains and refuses the whole run if any external address is present."""
    people = (await db.execute(select(PhishRecipients).where(PhishRecipients.audience_id == campaign.audience_id))).scalars().all()
    if not people:
        return {"ok": False, "error": "The audience has no recipients."}
    external = [p.email for p in people if not is_internal(p.email, domains)]
    if external:
        return {"ok": False, "error": f"Refused: {len(external)} recipient(s) are outside your verified domains.",
                "external": external[:20]}
    await db.execute(delete(PhishTargets).where(PhishTargets.campaign_id == campaign.id))
    for p in people:
        db.add(PhishTargets(campaign_id=campaign.id, token=secrets.token_urlsafe(18), email=p.email,
                            first_name=p.first_name, last_name=p.last_name, department=p.department))
    campaign.target_count = len(people)
    await db.commit()
    return {"ok": True, "count": len(people)}


UNSENT = ("pending", "failed")          # v9.22.1: a refused send is retried by "Send again", not forgotten

SMTP_HINTS = (
    (("535", "username and password not accepted", "badcredentials"),
     "Gmail refused the sign-in: the account needs an App Password (Google account > Security > 2-Step Verification > "
     "App passwords), not the normal password. Update the account under Alerts."),
    (("534", "application-specific password"),
     "Gmail requires an App Password for this account. Create one and update the account under Alerts."),
    (("550", "5.4.5", "daily user sending", "sending limit", "quota"),
     "The mail provider's sending limit was reached. Wait, or send from another account, then press Send again."),
    (("timed out", "timeout", "connection refused", "network is unreachable", "name or service not known", "temporary failure in name resolution"),
     "The RADIS server could not reach the mail provider. Outgoing connections to smtp.gmail.com port 587 (Gmail) or "
     "graph.microsoft.com port 443 (Microsoft 365) must be allowed from the server."),
)


def send_reason(e: Exception) -> str:
    """The mail provider's refusal as one readable line, with what to change when the cause is a known one."""
    text = " ".join(str(e).split()) or type(e).__name__
    if isinstance(text, str) and text.startswith("(") and "b'" in text:      # smtplib: (535, b'5.7.8 ...')
        text = text.replace("b'", "").replace("'", "")
    low = text.lower()
    if low.startswith("microsoft 365 refused"):                              # Graph errors already carry their own hint
        return text
    for needles, hint in SMTP_HINTS:
        if any(n in low for n in needles):
            return f"{hint} [{text[:160]}]"
    return text


async def mailer(db, account_id):
    """(send function, credentials, account) of a Gmail / Microsoft 365 channel account, for the follow-up e-mails
    (training reminders, manager notices). Raises ValueError with the reason in words."""
    from models.channel_account_model import ChannelAccount   # lazy - see send_campaign
    account = await db.get(ChannelAccount, account_id) if account_id else None
    if not account or account.channel_type not in EMAIL_CHANNELS:
        raise ValueError("no Gmail or Microsoft 365 sending account is set for this")
    try:
        from api.v1.channel_account_api import _decrypt
        creds = _decrypt(account.credentials_enc)
    except Exception as e:                                           # noqa: BLE001
        raise ValueError(f"could not read the sending account credentials: {e}") from None
    return providers.SEND_HTML[account.channel_type], creds, account


async def send_test(db, account_id: int, template_id: int, to: str) -> dict:
    """One simulated e-mail to one address inside the verified domains, sent exactly like a campaign sends it,
    so the sending account, the delivery and the public base URL can be checked before a real campaign. The link
    in it leads to a page that only says the link works; nothing is recorded. {"ok": True} or {"error": reason}."""
    from models.channel_account_model import ChannelAccount   # lazy - see send_campaign
    st = await get_settings(db)
    if not is_internal(to, st.verified_domains or []):
        return {"error": f"{to} is not in your verified domains. A test e-mail can only go to your own organisation."}
    if not st.public_base_url:
        return {"error": f"No public base URL is set. Open Phishing simulation > Settings and enter this server's address ending in /api/v1 (for example {URL_EXAMPLE})."}
    template = await db.get(PhishTemplates, template_id) if template_id else None
    account = await db.get(ChannelAccount, account_id) if account_id else None
    if not template:
        return {"error": "Choose an e-mail template first."}
    if not account or account.channel_type not in EMAIL_CHANNELS:
        return {"error": "Choose a Gmail or Microsoft 365 sending account first."}
    try:
        from api.v1.channel_account_api import _decrypt
        creds = _decrypt(account.credentials_enc)
    except Exception as e:                                           # noqa: BLE001
        return {"error": f"Could not read the sending account credentials: {e}"}
    target = PhishTargets(campaign_id=0, token=TEST_TOKEN, email=to, first_name="Test", last_name="Recipient", department="your department")
    subject, body_html = render_email(template, target, st.public_base_url)
    try:
        await providers.SEND_HTML[account.channel_type](creds, to, f"[TEST] {subject}", body_html, template.from_name,
                                                        {"X-RADIS-Phishing-Simulation": "test", "X-RADIS-Simulation": "1"})
    except Exception as e:                                           # noqa: BLE001
        return {"error": send_reason(e)}
    return {"ok": True, "to": to, "from": account.identifier, "link": f"{st.public_base_url.rstrip('/')}/p/c/{TEST_TOKEN}"}


TEST_TOKEN = "radis-test-link"          # the link in a test e-mail; never a real recipient's token


async def send_campaign(db, campaign_id: int, cap: int = 100000, include_failed: bool = True, now=None) -> dict:
    """Send the lure to every target of a running campaign that has not been sent yet (pending, or refused by
    the mail provider on an earlier try). Each target gets its own rendered email with its own tracked link.
    Returns the counts of this run and, grouped, the reasons the mail provider gave for every refusal
    (`errors`: [{reason, count}]) - a send that fails is never silent. Safe to call again.
    v9.23.0: only e-mails whose planned time (send_after) has come are sent; `planned` is how many wait for a later
    time. The scheduler passes include_failed=False so a refused e-mail is retried by a person, not by a loop."""
    from models.channel_account_model import ChannelAccount   # lazy — see the note at the top of this module
    campaign = await db.get(PhishCampaigns, campaign_id)
    if not campaign:
        return {"error": "campaign not found"}
    settings = await get_settings(db)
    base_url = settings.public_base_url
    if not base_url:
        return {"error": f"No public base URL is set. Open Phishing simulation > Settings and enter this server's address ending in /api/v1 (for example {URL_EXAMPLE})."}
    template = await db.get(PhishTemplates, campaign.template_id)
    account = await db.get(ChannelAccount, campaign.account_id) if campaign.account_id else None
    if not template or not account:
        return {"error": "Campaign is missing a template or sending account."}
    if account.channel_type not in EMAIL_CHANNELS:
        return {"error": f"'{account.channel_type}' cannot send a phishing simulation (needs an e-mail account)."}
    send_fn = providers.SEND_HTML.get(account.channel_type)
    try:
        from api.v1.channel_account_api import _decrypt
        creds = _decrypt(account.credentials_enc)
    except Exception as e:                                           # noqa: BLE001
        return {"error": f"Could not read the sending account credentials: {e}"}

    now = now or datetime.now(UTC)
    pending = (await db.execute(select(PhishTargets).where(PhishTargets.campaign_id == campaign_id)
                                .where(PhishTargets.status.in_(UNSENT if include_failed else ("pending",)))
                                .where((PhishTargets.send_after.is_(None)) | (PhishTargets.send_after <= now) | (PhishTargets.status == "failed"))
                                .order_by(PhishTargets.send_after.asc().nulls_first(), PhishTargets.id).limit(cap))).scalars().all()
    headers = {"X-RADIS-Phishing-Simulation": str(campaign.id), "X-RADIS-Simulation": "1"}
    sent, failed = 0, 0
    reasons: dict = {}
    for t in pending:
        subject, body_html = render_email(template, t, base_url)
        try:
            await send_fn(creds, t.email, subject, body_html, template.from_name, headers)
            t.status, t.sent_at, t.send_error = "sent", datetime.now(UTC), None
            db.add(PhishEvents(campaign_id=campaign.id, target_id=t.id, kind="sent"))
            sent += 1
        except Exception as e:                                       # noqa: BLE001
            why = send_reason(e)
            t.status, t.send_error = "failed", why[:500]
            reasons[why[:300]] = reasons.get(why[:300], 0) + 1
            failed += 1
    campaign.sent_count = (campaign.sent_count or 0) + sent
    remaining = (await db.execute(select(func.count(PhishTargets.id)).where(PhishTargets.campaign_id == campaign_id)
                                  .where(PhishTargets.status.in_(UNSENT)))).scalar() or 0
    # v9.22.1: a campaign is complete when every recipient was sent. While some are unsent it stays running, so
    # "Send again" can retry them once the cause is fixed.
    if remaining == 0 and campaign.status == "running":
        campaign.status, campaign.ended_at = "completed", datetime.now(UTC)
    await db.commit()
    errors = [{"reason": r, "count": n} for r, n in sorted(reasons.items(), key=lambda x: -x[1])][:5]
    planned = (await db.execute(select(func.count(PhishTargets.id)).where(PhishTargets.campaign_id == campaign_id)
                                .where(PhishTargets.status == "pending").where(PhishTargets.send_after > now))).scalar() or 0
    return {"sent": sent, "failed": failed, "remaining": remaining, "planned": planned, "status": campaign.status, "errors": errors}


# ───────────────────────── tracking (recipient side) ─────────────────────────
async def _target_by_token(db, token: str):
    return (await db.execute(select(PhishTargets).where(PhishTargets.token == token))).scalar_one_or_none()


async def _record(db, token: str, kind: str, ip=None, ua=None, flag=None) -> bool:
    t = await _target_by_token(db, token)
    if not t:
        return False
    db.add(PhishEvents(campaign_id=t.campaign_id, target_id=t.id, kind=kind,
                       source_ip=(ip or "")[:64] or None, user_agent=(ua or "")[:400] or None))
    if flag and not getattr(t, flag):
        setattr(t, flag, True)
    if t.first_action_at is None and kind in ("opened", "clicked", "submitted", "reported"):
        t.first_action_at = datetime.now(UTC)
    await db.commit()
    return True


async def record_open(db, token, ip=None, ua=None):
    return await _record(db, token, "opened", ip, ua, "opened")


async def record_click(db, token, ip=None, ua=None):
    return await _record(db, token, "clicked", ip, ua, "clicked")


async def record_submit(db, token, ip=None, ua=None):
    # IMPORTANT: no request body is read here. Only the fact of a submission is recorded.
    return await _record(db, token, "submitted", ip, ua, "submitted")


async def record_report(db, token, ip=None, ua=None):
    return await _record(db, token, "reported", ip, ua, "reported")


async def landing_for(db, token: str):
    """(target, landing_page, base_url) for a click, or (None, None, None)."""
    t = await _target_by_token(db, token)
    if not t:
        return None, None, None
    campaign = await db.get(PhishCampaigns, t.campaign_id)
    landing = await db.get(PhishLandingPages, campaign.landing_page_id) if campaign else None
    base = (await get_settings(db)).public_base_url
    return t, landing, base


# ───────────────────────── results & overview ────────────────────────────────
async def _counts(db, campaign_id: int) -> dict:
    tot = (await db.execute(select(func.count(PhishTargets.id)).where(PhishTargets.campaign_id == campaign_id))).scalar() or 0
    sent = (await db.execute(select(func.count(PhishTargets.id)).where(PhishTargets.campaign_id == campaign_id).where(PhishTargets.status == "sent"))).scalar() or 0
    def c(col):
        return (db.execute(select(func.count(PhishTargets.id)).where(PhishTargets.campaign_id == campaign_id).where(col.is_(True))))
    opened = (await c(PhishTargets.opened)).scalar() or 0
    clicked = (await c(PhishTargets.clicked)).scalar() or 0
    submitted = (await c(PhishTargets.submitted)).scalar() or 0
    reported = (await c(PhishTargets.reported)).scalar() or 0
    return {"targets": tot, "sent": sent, "opened": opened, "clicked": clicked,
            "submitted": submitted, "reported": reported}


def _rate(n, d):
    return round(100.0 * n / d, 1) if d else 0.0


async def results(db, campaign_id: int) -> dict:
    campaign = await db.get(PhishCampaigns, campaign_id)
    if not campaign:
        return {}
    c = await _counts(db, campaign_id)
    base = c["sent"] or c["targets"]
    funnel = {
        "sent": c["sent"], "opened": c["opened"], "clicked": c["clicked"],
        "submitted": c["submitted"], "reported": c["reported"],
        "open_rate": _rate(c["opened"], base), "click_rate": _rate(c["clicked"], base),
        "submit_rate": _rate(c["submitted"], base), "report_rate": _rate(c["reported"], base),
    }
    rows = (await db.execute(select(PhishTargets).where(PhishTargets.campaign_id == campaign_id)
                             .order_by(PhishTargets.clicked.desc(), PhishTargets.opened.desc()))).scalars().all()
    targets = [{
        "id": t.id,
        "email": t.email, "name": (f"{t.first_name or ''} {t.last_name or ''}").strip(),
        "department": t.department, "status": t.status, "send_error": t.send_error if t.status == "failed" else None,
        "opened": t.opened, "clicked": t.clicked, "submitted": t.submitted, "reported": t.reported,
        "outcome": ("not_sent" if t.status == "failed" else "waiting" if t.status == "pending" else "reported" if t.reported
                    else "submitted" if t.submitted else "clicked" if t.clicked else "opened" if t.opened else "no_interaction"),
    } for t in rows]
    reasons: dict = {}
    for t in rows:
        if t.status == "failed":
            k = (t.send_error or "the mail provider gave no reason")[:300]
            reasons[k] = reasons.get(k, 0) + 1
    funnel["targets"] = len(rows)
    funnel["not_sent"] = sum(1 for t in rows if t.status == "failed")
    funnel["waiting"] = sum(1 for t in rows if t.status == "pending")
    return {"campaign": _campaign_brief(campaign), "funnel": funnel, "targets": targets,
            "send_errors": [{"reason": r, "count": n} for r, n in sorted(reasons.items(), key=lambda x: -x[1])][:5]}


def _campaign_brief(c: PhishCampaigns) -> dict:
    return {"id": c.id, "name": c.name, "status": c.status, "audience_id": c.audience_id,
            "template_id": c.template_id, "landing_page_id": c.landing_page_id, "account_id": c.account_id,
            "auto_train": c.auto_train, "run_days": c.run_days, "target_count": c.target_count,
            "sent_count": c.sent_count,
            "start_at": c.start_at.isoformat() if c.start_at else None, "spread_minutes": c.spread_minutes or 0,
            "window_start": c.window_start, "window_end": c.window_end, "weekdays_only": bool(c.weekdays_only),
            "timezone": c.timezone or "UTC", "program_id": c.program_id, "last_error": c.last_error,
            "approval": {"status": c.approval_status or "none", "requested_by": c.approval_requested_by,
                         "requested_at": c.approval_requested_at.isoformat() if c.approval_requested_at else None,
                         "decided_by": c.approval_decided_by,
                         "decided_at": c.approval_decided_at.isoformat() if c.approval_decided_at else None, "note": c.approval_note},
            "created_at": c.created_at.isoformat() if c.created_at else None,
            "started_at": c.started_at.isoformat() if c.started_at else None,
            "ended_at": c.ended_at.isoformat() if c.ended_at else None}


async def department_risk(db) -> list[dict]:
    """Click rate per department across all sent targets — the riskiest teams first."""
    rows = (await db.execute(
        select(PhishTargets.department,
               func.count(PhishTargets.id),
               func.sum(cast(PhishTargets.clicked, Integer)))
        .where(PhishTargets.status == "sent").group_by(PhishTargets.department))).all()
    out = []
    for dept, total, clicked in rows:
        total = total or 0
        clicked = clicked or 0
        out.append({"department": dept or "Unknown", "people": total, "clicked": clicked,
                    "click_rate": _rate(clicked, total)})
    out.sort(key=lambda x: x["click_rate"], reverse=True)
    return out


async def repeat_clickers(db) -> int:
    """How many people clicked in 2+ different campaigns."""
    sub = (select(PhishTargets.email).where(PhishTargets.clicked.is_(True))
           .group_by(PhishTargets.email).having(func.count(func.distinct(PhishTargets.campaign_id)) >= 2))
    rows = (await db.execute(sub)).all()
    return len(rows)


URL_EXAMPLE = "https://radis.yourcompany.com/api/v1"


async def readiness(db) -> dict:
    """What still has to be set before a campaign can be sent, in the order to do it. Each check says in words what
    is missing and where to set it, so the console can show a checklist instead of a refusal at launch."""
    from models.channel_account_model import ChannelAccount      # lazy: avoids an import cycle
    st = await get_settings(db)
    domains = list(st.verified_domains or [])
    url = (st.public_base_url or "").strip()
    url_ok = url.lower().startswith(("http://", "https://"))
    senders = (await db.execute(select(func.count()).select_from(ChannelAccount).where(
        ChannelAccount.channel_type.in_(EMAIL_CHANNELS), ChannelAccount.is_verified.is_(True),
        ChannelAccount.is_active.is_(True)))).scalar() or 0
    people = (await db.execute(select(func.count()).select_from(PhishRecipients))).scalar() or 0
    checks = [
        {"key": "domains", "ok": bool(domains), "title": "Verified sending domains", "where": "settings",
         "state": ", ".join(domains) if domains else "none yet",
         "fix": "Settings: add your company e-mail domain (the part after @, for example yourcompany.com). "
                "Only addresses in these domains can be imported or sent to."},
        {"key": "public_url", "ok": url_ok, "title": "Public base URL", "where": "settings",
         "state": url or "not set",
         "fix": "Settings: enter the address of this RADIS server as the recipients reach it, ending in /api/v1 "
                f"(for example {URL_EXAMPLE}). The link in every simulated e-mail starts with it."},
        {"key": "sender", "ok": senders > 0, "title": "Sending e-mail account", "where": "alerts",
         "state": f"{senders} verified account(s)" if senders else "no verified Gmail / Microsoft 365 account",
         "fix": "Alerts: add a Gmail or Microsoft 365 channel account and verify it. The simulation is sent from it."},
        {"key": "audience", "ok": people > 0, "title": "An audience with people", "where": "audiences",
         "state": f"{people} recipient(s)" if people else "no recipients yet",
         "fix": "Audiences: create an audience and upload your staff list (Excel or CSV; a template is on that page)."},
    ]
    warn = None
    if url_ok and not url.rstrip("/").lower().endswith("/api/v1"):
        warn = (f"The public base URL does not end in /api/v1. Unless a proxy in front of RADIS maps it there, the "
                f"tracked links will not open (example: {URL_EXAMPLE}).")
    return {"ready": all(c["ok"] for c in checks), "checks": checks, "warning": warn}


async def overview(db) -> dict:
    campaigns = (await db.execute(select(PhishCampaigns).order_by(PhishCampaigns.created_at.desc()))).scalars().all()
    recent, trend = [], []
    agg = {"sent": 0, "clicked": 0, "reported": 0}
    for c in campaigns:
        cnt = await _counts(db, c.id)
        base = cnt["sent"] or cnt["targets"]
        brief = _campaign_brief(c)
        brief.update({"opened": cnt["opened"], "clicked": cnt["clicked"], "reported": cnt["reported"],
                      "sent": cnt["sent"], "targets": cnt["targets"],
                      "click_rate": _rate(cnt["clicked"], base), "report_rate": _rate(cnt["reported"], base)})
        recent.append(brief)
        if c.status in ("running", "completed") and cnt["sent"]:
            agg["sent"] += cnt["sent"]; agg["clicked"] += cnt["clicked"]; agg["reported"] += cnt["reported"]
            trend.append({"name": c.name, "click_rate": _rate(cnt["clicked"], base)})
    # people enrolled = distinct recipients across audiences
    enrolled = (await db.execute(select(func.count(func.distinct(PhishRecipients.email))))).scalar() or 0
    depts = (await db.execute(select(func.count(func.distinct(PhishRecipients.department)))
                              .where(PhishRecipients.department.isnot(None)))).scalar() or 0
    return {
        "click_rate": _rate(agg["clicked"], agg["sent"]),
        "report_rate": _rate(agg["reported"], agg["sent"]),
        "repeat_clickers": await repeat_clickers(db),
        "enrolled": enrolled, "departments": depts,
        "campaigns_total": len(campaigns),
        "trend": list(reversed(trend))[-8:],
        "department_risk": (await department_risk(db))[:8],
        "recent": recent[:12],
        "campaigns": recent,                 # v9.23.0: the campaign list shows all of them, not only the last twelve
    }
