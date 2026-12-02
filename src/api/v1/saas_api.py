"""v9.17.0 - SaaS mode (DEPLOY_MODE=saas): sign-up, onboarding, the trial, and the operator's accounts page.

Every endpoint answers 404 "not a SaaS installation" on an on-premises RADIS and inside a customer's RADIS.
Public endpoints (no token): info, signup, verify, password, login. Onboarding endpoints take the onboarding token
that /saas/login returns - it is valid for this server's sign-up pages only, never for a RADIS console.
The operator's endpoints (/saas/admin/...) need a super admin of THIS server.
"""
import asyncio
import hashlib
import hmac
import time
from datetime import timedelta
from typing import Optional

import jwt
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.crypto import hash_password, verify_password
from auth.jwt_auth import verify_superadmin_token
from core.settings import settings
from db.db import get_async_db
from models.saas_model import RUNNING, SaasAccounts, SaasEvents
from saas import core as C
from saas import proxy as P
from saas import runtime as R
from schemas.v1.standard_schema import standard_success_response as ok_
from utils.audit import audit
from utils.rate_limit import SlidingWindowLimiter, client_ip, enforce

saas_router = APIRouter(prefix="/saas")
_signup_ip = SlidingWindowLimiter(6, 3600)          # sign-ups from one address per hour
_login_ip = SlidingWindowLimiter(12, 300)
_token_ip = SlidingWindowLimiter(30, 300)
_mailtest = SlidingWindowLimiter(10, 600)            # test mails per operator
_tasks: set = set()
ONBOARD_MINUTES = 120


def ok(data, message="ok"):
    return ok_(data=data, message=message)


def _saas():
    if not settings.is_saas:
        raise HTTPException(404, "not a SaaS installation")


def _onboard_token(a: SaasAccounts) -> str:
    return jwt.encode({"type": "saas_onboard", "aid": a.id, "exp": int(time.time()) + ONBOARD_MINUTES * 60},
                      settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


async def _onboarding(authorization: Optional[str] = Header(None), db: AsyncSession = Depends(get_async_db)) -> SaasAccounts:
    _saas()
    try:
        tok = (authorization or "").split(" ", 1)[1]
        d = jwt.decode(tok, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])
        assert d.get("type") == "saas_onboard"
    except Exception:  # noqa: BLE001
        raise HTTPException(401, "Please sign in again.")
    a = await db.get(SaasAccounts, int(d["aid"]))
    if a is None:
        raise HTTPException(401, "Please sign in again.")
    return a


def _base(request: Request) -> str:
    return C.public_base() or str(request.base_url).rstrip("/")


def _steps(a: SaasAccounts) -> dict:
    return {"email_verified": bool(a.email_verified_at), "password_set": bool(a.password_hash) or a.status not in ("pending_verify", "onboarding"),
            "payment": a.payment_state != "not_set", "agreement": bool(a.agreement_at)}


def _onboard_view(a: SaasAccounts) -> dict:
    return {"status": a.status, "company": a.company, "email": a.email, "first_name": a.first_name, "designation": a.designation,
            "steps": _steps(a), "upi_id": a.upi_id, "gstin": a.gstin, "payment_state": a.payment_state,
            "provision_step": a.provision_step, "provision_error": a.provision_error if a.status == "failed" else None,
            "database": a.db_name if a.status in RUNNING else None, "agent_port": R.mqtt_port(a.slot) if a.slot and a.status in RUNNING else None,
            "trial": C.trial_view(a) if a.trial_start else None, "login_url": f"{C.public_base()}/app/login" if a.status in RUNNING else None}


# ── public ───────────────────────────────────────────────────────────────────
@saas_router.get("/info")
async def info(db: AsyncSession = Depends(get_async_db)):
    """What the sign-in and sign-up pages need to know. Returns {mode: onprem|saas|tenant}; on a SaaS installation also
    {signup_open, agreement_ready (always true since v9.25.1: the standard trial terms apply until the operator saves a text of their own), agreement_standard, places_left, trial_days, confirm_day, operator, price_inr (per month before GST, null = not decided),
    gst_percent, agreement_version, payments: "not_connected" (v9.17.0 has no payment gateway: the payment step records
    the details and debits nothing)}. On a customer's RADIS {mode: "tenant", company_slug}. No token needed; nothing
    about any account is returned."""
    if settings.is_tenant:
        return ok({"mode": "tenant", "company_slug": settings.tenant_slug})
    if not settings.is_saas:
        return ok({"mode": "onprem"})
    st = await C.get_settings_row(db)
    await db.commit()
    used = await C.running_count(db)
    av, _text, standard = C.agreement(st)                    # v9.25.1: the standard trial terms until the operator saves a text
    return ok({"mode": "saas", "signup_open": bool(st.signup_open), "agreement_ready": True, "agreement_standard": standard, "places_left": max(0, settings.saas_max_accounts - used),
               "trial_days": settings.saas_trial_days, "confirm_day": settings.saas_confirm_day, "operator": settings.saas_operator_name,
               "price_inr": st.price_inr, "gst_percent": st.gst_percent, "agreement_version": av,
               "payments": "not_connected"})


class SignupIn(BaseModel):
    first_name: str = Field("", max_length=300)
    last_name: str = Field("", max_length=300)
    phone: str = Field("", max_length=300)
    email: str = Field("", max_length=300)
    designation: str = Field("", max_length=300)
    company: str = Field("", max_length=300)


@saas_router.post("/signup")
async def signup(body: SignupIn, request: Request, db: AsyncSession = Depends(get_async_db)):
    """Starts a trial account: first name, last name, contact number, email, designation and company name (all
    needed). Creates the account in the state pending_verify and sends the verification link (valid 24 hours, once)
    to the email. Returns {sent: true|false, mail_error} - when this server cannot send mail the account still
    exists and the operator can pass the link on from the accounts page; the answer says so and never claims a mail
    was sent. An address that already has an account gets the same answer and a fresh link while it is unverified
    (nothing reveals whether an address is known). 400 with the list of problems for missing or invalid fields, 403
    when sign-up is closed, 429 after 6 sign-ups per hour from one address."""
    _saas()
    ip = client_ip(request)
    enforce(_signup_ip, ip)
    data, bad = C.clean_signup(body.model_dump())
    if bad:
        raise HTTPException(400, "Please correct: " + "; ".join(bad) + ".")
    st = await C.get_settings_row(db)
    if not st.signup_open:
        raise HTTPException(403, f"Sign-up is closed at the moment. Please contact {settings.saas_operator_name}.")
    _signup_ip.hit(ip)
    a = (await db.execute(select(SaasAccounts).where(SaasAccounts.email == data["email"]))).scalars().first()
    fresh = a is None
    if fresh:
        from models.user_model import Users
        if (await db.execute(select(Users.id).where(Users.email == data["email"]))).first():
            # an address of the operator's own staff: same answer, no account
            return ok({"sent": await C.mail_ready(db), "mail_error": None}, "If the address can start a trial, a verification link is on its way.")
        a = SaasAccounts(slug=await C.unique_slug(db, data["company"]), signup_ip=ip, **data)
        db.add(a)
        await db.flush()
        await C.event(db, a.id, "signup", actor="customer", ip=ip)
    err = None
    if a.status == "pending_verify":
        raw = await C.issue_token(db, a.id, "verify", timedelta(hours=C.VERIFY_HOURS))
        await db.commit()
        err = await C.send_mail(a.email, *C.verify_mail(a, C.verify_link(_base(request), raw)))
        if err:
            await C.event(db, a.id, "verify_mail.failed", reason=err[:200])
            await db.commit()
        if fresh:
            t = asyncio.create_task(C.tell_operator(f"sign-up: {a.company}", f"{a.first_name} {a.last_name} ({a.email}, {a.phone}, {a.designation}) "
                                                                             f"signed up for {a.company}." + (f"\nThe verification mail was NOT sent: {err}" if err else "")))
            _tasks.add(t); t.add_done_callback(_tasks.discard)
    else:
        await db.commit()
    return ok({"sent": err is None, "mail_error": err},
              "A verification link is on its way." if err is None else "The account exists, but the verification mail could not be sent.")


class ResetMailIn(BaseModel):
    slug: str = Field(..., max_length=80)
    key: str = Field(..., max_length=128)
    to: str = Field(..., max_length=300)
    code: str = Field(..., min_length=6, max_length=6)


_relay_slug = SlidingWindowLimiter(40, 3600)       # reset mails one customer RADIS may ask for per hour


@saas_router.post("/internal/reset-mail")
async def internal_reset_mail(body: ResetMailIn, db: AsyncSession = Depends(get_async_db)):
    """v9.25.1 - called by a customer's own RADIS on the same machine, not by people: a customer RADIS holds no mail
    account, so it asks this server to mail a password-reset code to one of its users. Needs the company's slug and
    the key derived from that RADIS's own secret (403 otherwise); the mail is always the fixed reset-code text, the
    code must be 6 digits, at most 40 per company per hour (429). Returns {sent, error} - error says in words why the
    mail did not go."""
    _saas()
    a = (await db.execute(select(SaasAccounts).where(SaasAccounts.slug == body.slug))).scalars().first()
    secret = (C.unseal(a).get("jwt") if a is not None and a.status in RUNNING else None) or ""
    want = hmac.new(secret.encode(), b"reset-mail", hashlib.sha256).hexdigest() if secret else ""
    if not want or not hmac.compare_digest(want, body.key):
        raise HTTPException(403, "Not allowed.")
    if not body.code.isdigit() or not C.EMAIL_RE.match(body.to.strip()):
        raise HTTPException(400, "Not a reset mail.")
    enforce(_relay_slug, a.slug)
    _relay_slug.hit(a.slug)
    from api.v1.auth_api import _reset_mail
    err = await C.send_mail(body.to.strip().lower(), *_reset_mail(body.code))
    if err:
        await C.event(db, a.id, "reset_mail.failed", reason=err[:200])
        await db.commit()
    return ok({"sent": err is None, "error": ("no system mail account on the operator's server" if err and "no mail account" in err else err)})


class TokenIn(BaseModel):
    token: str = Field(..., max_length=200)


@saas_router.post("/verify")
async def verify(body: TokenIn, request: Request, db: AsyncSession = Depends(get_async_db)):
    """Confirms the email address with the token of the verification link. The link works once and for 24 hours.
    Returns {company, email, password_token} - the password_token (30 minutes, once) lets the same browser choose
    the password with POST /saas/password. 400 when the link is unknown, used or too old."""
    _saas()
    ip = client_ip(request)
    enforce(_token_ip, ip)
    a = await C.take_token(db, body.token, "verify")
    if a is None:
        _token_ip.hit(ip)
        await db.commit()
        raise HTTPException(400, "This link is not valid any more. Links work once and for 24 hours - sign up again to get a new one.")
    if a.status == "pending_verify":
        a.status, a.email_verified_at = "onboarding", C.now()
        await C.event(db, a.id, "email.verified", actor="customer", ip=ip)
    raw = await C.issue_token(db, a.id, "setpw", timedelta(minutes=C.SETPW_MINUTES))
    await db.commit()
    return ok({"company": a.company, "email": a.email, "password_token": raw}, "Email verified")


class PasswordIn(BaseModel):
    token: str = Field(..., max_length=200)
    password: str = Field(..., max_length=400)


@saas_router.post("/password")
async def set_password(body: PasswordIn, request: Request, db: AsyncSession = Depends(get_async_db)):
    """Sets the account's password with the password_token from /saas/verify (once). The password needs 12
    characters or more. It is stored as an Argon2 hash and moves into the customer's own RADIS when that is created.
    400 for a weak password or a token that is not valid any more; 409 when the RADIS already exists (the password is
    then changed inside it)."""
    _saas()
    enforce(_token_ip, client_ip(request))
    why = C.password_problem(body.password)
    if why:
        raise HTTPException(400, why)
    a = await C.take_token(db, body.token, "setpw")
    if a is None:
        _token_ip.hit(client_ip(request))
        await db.commit()
        raise HTTPException(400, "This step has expired. Open the verification link again, or sign up again for a new one.")
    if a.status != "onboarding":
        await db.commit()
        raise HTTPException(409, "This account already has its RADIS. Change the password there (your profile).")
    a.password_hash = hash_password(body.password)
    await C.event(db, a.id, "password.set", actor="customer")
    await db.commit()
    return ok({"email": a.email}, "Password saved")


class LoginIn(BaseModel):
    email: str = Field(..., max_length=300)
    password: str = Field(..., max_length=400)


@saas_router.post("/login")
async def onboarding_login(body: LoginIn, request: Request, db: AsyncSession = Depends(get_async_db)):
    """Sign-in for an account that has no RADIS yet (between "password chosen" and "RADIS created"). Returns
    {onboarding_token, account} - the token is for the /saas/onboarding endpoints only. An account whose RADIS exists
    answers 409 {use: "console"}: it signs in on the normal sign-in page. 401 for a wrong email or password (the same
    answer for an unknown address); rate-limited per address."""
    _saas()
    ip = client_ip(request)
    enforce(_login_ip, ip)
    email = body.email.strip().lower()
    a = (await db.execute(select(SaasAccounts).where(SaasAccounts.email == email))).scalars().first()
    if a is not None and a.status in RUNNING + ("suspended", "ended"):
        raise HTTPException(409, "This account has its RADIS: use the normal sign-in page.")
    if a is None or not a.password_hash or not verify_password(body.password, a.password_hash):
        _login_ip.hit(ip)
        raise HTTPException(401, "Email or password is not right.")
    return ok({"onboarding_token": _onboard_token(a), "account": _onboard_view(a)}, "Signed in")


# ── onboarding (onboarding token) ────────────────────────────────────────────
@saas_router.get("/onboarding")
async def onboarding(a: SaasAccounts = Depends(_onboarding), db: AsyncSession = Depends(get_async_db)):
    """The state of the signed-in account's onboarding: {account {status, company, steps {email_verified,
    password_set, payment, agreement}, provision_step, provision_error, trial, login_url, database, agent_port},
    agreement {version, text, operator}, price {price_inr, gst_percent, gst_inr, total_inr}, payments:
    "not_connected"}. Poll it while status is "provisioning"; provision_step goes database -> tables -> starting ->
    ready."""
    st = await C.get_settings_row(db)
    await db.commit()
    gst = round(st.price_inr * st.gst_percent / 100) if st.price_inr else None
    av, atext, _std = C.agreement(st)
    return ok({"account": _onboard_view(a), "agreement": {"version": av, "text": atext, "operator": settings.saas_operator_name},
               "price": {"price_inr": st.price_inr, "gst_percent": st.gst_percent, "gst_inr": gst, "total_inr": (st.price_inr + gst) if st.price_inr else None},
               "payments": "not_connected", "trial_days": settings.saas_trial_days, "confirm_day": settings.saas_confirm_day})


class PaymentIn(BaseModel):
    upi_id: str = Field("", max_length=300)
    gstin: Optional[str] = Field(None, max_length=40)


@saas_router.post("/onboarding/payment")
async def onboarding_payment(body: PaymentIn, a: SaasAccounts = Depends(_onboarding), db: AsyncSession = Depends(get_async_db)):
    """Records the payment details of the account: the UPI ID (name@bank) and, optionally, the GSTIN (15 characters,
    checked for its form only). v9.17.0 has NO payment gateway: nothing is debited, no autopay mandate is created,
    and the answer says so (payment_state "recorded"). 400 for a UPI ID or GSTIN of the wrong form; 409 once the
    RADIS exists."""
    if a.status != "onboarding":
        raise HTTPException(409, "The payment details of this account are already recorded.")
    upi = body.upi_id.strip()
    gstin = (body.gstin or "").strip().upper() or None
    if not C.UPI_RE.match(upi):
        raise HTTPException(400, "Enter a UPI ID like name@bank.")
    if gstin and not C.GSTIN_RE.match(gstin):
        raise HTTPException(400, "The GSTIN does not have the form 22AAAAA0000A1Z5. Leave it empty if you are not registered.")
    a.upi_id, a.gstin, a.payment_state, a.payment_at = upi, gstin, "recorded", C.now()
    await C.event(db, a.id, "payment.recorded", actor="customer", gstin=bool(gstin))
    await db.commit()
    return ok({"account": _onboard_view(a)}, "Payment details recorded. No payment gateway is connected yet: nothing was debited.")


class AgreementIn(BaseModel):
    accepted: bool = False
    full_name: str = Field("", max_length=300)
    version: str = Field("", max_length=60)


@saas_router.post("/onboarding/agreement")
async def onboarding_agreement(body: AgreementIn, request: Request, a: SaasAccounts = Depends(_onboarding), db: AsyncSession = Depends(get_async_db)):
    """Accepts the agreement and starts creating the account's RADIS. Needs accepted = true, the full name typed as
    signature, and the version of the text that was shown (409 when the operator changed the text meanwhile - show
    the new one). Recorded: name, designation, email, time, IP address, version and the SHA-256 of the exact text.
    Then the RADIS is created in the background (own database, the signer as its super admin); poll GET
    /saas/onboarding. 400 without acceptance, name, verified email, password or payment details; 409 when a RADIS
    already exists or is being created; 503 when every place is taken (the operator is told)."""
    if a.status not in ("onboarding", "failed"):
        raise HTTPException(409, "This account's RADIS already exists or is being created.")
    st = await C.get_settings_row(db)
    name = " ".join(body.full_name.split())
    if not body.accepted:
        raise HTTPException(400, "Tick the box to accept the agreement.")
    if len(name) < 3:
        raise HTTPException(400, "Type your full name as your signature.")
    if not a.email_verified_at or not a.password_hash:
        raise HTTPException(400, "Verify your email and choose a password first.")
    if a.payment_state == "not_set":
        raise HTTPException(400, "Enter the payment details first.")
    av, atext, _std = C.agreement(st)
    if body.version != av:
        raise HTTPException(409, "The agreement text has changed. Please read the current version.")
    if a.slot is None and await C.free_slot(db) is None:
        await C.event(db, a.id, "limit.reached")
        await db.commit()
        t = asyncio.create_task(C.tell_operator("all places are taken", f"{a.company} ({a.email}) accepted the agreement but all "
                                                                         f"{settings.saas_max_accounts} places are in use (SAAS_MAX_ACCOUNTS)."))
        _tasks.add(t); t.add_done_callback(_tasks.discard)
        raise HTTPException(503, f"All trial places are taken at the moment. {settings.saas_operator_name} has been told and will contact you.")
    a.agreement_version, a.agreement_sha256 = av, C.sha(atext)
    a.agreement_name, a.agreement_ip, a.agreement_at = name, client_ip(request), C.now()
    a.status, a.provision_step, a.provision_error = "provisioning", "queued", None
    await C.event(db, a.id, "agreement.accepted", actor="customer", version=av, name=name, ip=a.agreement_ip,
                  designation=a.designation, text_sha256=a.agreement_sha256)
    await db.commit()
    t = asyncio.create_task(R.provision(a.id))
    _tasks.add(t); t.add_done_callback(_tasks.discard)
    return ok({"account": _onboard_view(a)}, "Agreement accepted. Your RADIS is being created.")


# ── the trial, seen from inside a customer's RADIS ───────────────────────────
async def _tenant_user(request: Request, db: AsyncSession) -> tuple[SaasAccounts, dict]:
    """The account and the signed-in user of a request that comes from a customer's console: the cookie names the
    company, and the customer's own RADIS says who the token belongs to."""
    _saas()
    slug = P.cookie_slug(request.scope)
    r = R.ROUTES.get(slug or "")
    auth = request.headers.get("authorization")
    if not r or not auth:
        raise HTTPException(404, "no trial for this sign-in")
    try:
        resp = await P.client().get(f"http://127.0.0.1:{r['port']}/api/v1/me", headers={"authorization": auth}, timeout=10)
    except Exception:  # noqa: BLE001
        raise HTTPException(503, "The RADIS of this account does not answer.")
    if resp.status_code != 200:
        raise HTTPException(401, "Please sign in again.")
    me = (resp.json() or {}).get("data") or {}
    a = await db.get(SaasAccounts, r["id"])
    if a is None:
        raise HTTPException(404, "no trial for this sign-in")
    return a, me


@saas_router.get("/trial")
async def trial(request: Request, db: AsyncSession = Depends(get_async_db)):
    """The trial of the company whose console is signed in: {status, company, day, days_total, days_left, trial_end,
    confirm_due (true from day 21 until a choice is made), confirm_choice, can_confirm (the signed-in user is a super
    admin of that RADIS), price {price_inr, gst_percent, total_inr}, operator}. The token is checked by the
    customer's own RADIS. 404 for the operator's own staff and on an on-premises RADIS (the console then shows no
    banner)."""
    a, me = await _tenant_user(request, db)
    st = await C.get_settings_row(db)
    await db.commit()
    gst = round(st.price_inr * st.gst_percent / 100) if st.price_inr else None
    return ok({**C.trial_view(a), "can_confirm": bool(me.get("is_super_admin") or me.get("role") == "super_admin"),
               "po_number": a.po_number, "operator": settings.saas_operator_name,
               "price": {"price_inr": st.price_inr, "gst_percent": st.gst_percent, "total_inr": (st.price_inr + gst) if st.price_inr else None}})


class ConfirmIn(BaseModel):
    choice: str = Field(..., max_length=10)
    po_number: Optional[str] = Field(None, max_length=80)
    po_email: Optional[str] = Field(None, max_length=255)


@saas_router.post("/trial/confirm")
async def trial_confirm(body: ConfirmIn, request: Request, db: AsyncSession = Depends(get_async_db)):
    """The customer's answer to "how do you want to continue": choice upi (monthly billing), po (a purchase order -
    po_number and po_email of the accounts department are needed) or end (the trial ends on its last day). Only a
    super admin of that company's RADIS may answer; the answer can be changed until the trial's last day. upi and po
    keep the RADIS running after the last day (status confirmed) until the operator records the payment; end lets it
    stop. The operator is told by mail. v9.17.0 debits nothing: with upi the operator contacts the customer. 400 for
    an unknown choice or missing PO details, 403 for a user who is not a super admin, 409 when there is no running
    trial."""
    a, me = await _tenant_user(request, db)
    if not (me.get("is_super_admin") or me.get("role") == "super_admin"):
        raise HTTPException(403, "Only a super admin of this RADIS can answer.")
    if a.status not in ("trial", "confirmed"):
        raise HTTPException(409, "There is no running trial to confirm.")
    ch = body.choice.strip().lower()
    if ch not in ("upi", "po", "end"):
        raise HTTPException(400, "choice is upi, po or end")
    po_no, po_mail = (body.po_number or "").strip(), (body.po_email or "").strip().lower()
    if ch == "po" and (not po_no or not C.EMAIL_RE.match(po_mail)):
        raise HTTPException(400, "Enter the purchase order number and the email of your accounts department.")
    a.confirm_choice, a.confirm_at, a.confirm_by = ch, C.now(), str(me.get("email") or "")[:255]
    a.po_number, a.po_email = (po_no, po_mail) if ch == "po" else (None, None)
    a.status = "trial" if ch == "end" else "confirmed"
    await C.event(db, a.id, "trial.confirmed", actor=a.confirm_by or "customer", choice=ch, po_number=po_no or None)
    await db.commit()
    await R.refresh_routes()
    words = {"upi": "monthly billing by UPI", "po": f"a purchase order ({po_no}, {po_mail})", "end": "to end the trial on its last day"}[ch]
    t = asyncio.create_task(C.tell_operator(f"day-{settings.saas_confirm_day} answer: {a.company}", f"{a.company} ({a.confirm_by}) chose {words}."))
    _tasks.add(t); t.add_done_callback(_tasks.discard)
    return ok(C.trial_view(a), {"upi": f"Recorded. {settings.saas_operator_name} will contact you to set up the monthly payment; your RADIS keeps running.",
                                "po": "Recorded. Your RADIS keeps running while the purchase order is processed.",
                                "end": "Recorded. The trial ends on its last day and nothing is charged."}[ch])


# ── the operator's accounts page (super admin of this server) ────────────────
def _row(a: SaasAccounts) -> dict:
    return {"id": a.id, "slug": a.slug, "company": a.company, "contact": f"{a.first_name} {a.last_name}".strip(), "email": a.email, "phone": a.phone,
            "designation": a.designation, "status": a.status, "status_note": a.status_note, "created_at": a.created_at.isoformat() if a.created_at else None,
            "email_verified": bool(a.email_verified_at), "payment_state": a.payment_state, "upi_id": a.upi_id, "gstin": a.gstin,
            "agreement": {"version": a.agreement_version, "name": a.agreement_name, "ip": a.agreement_ip,
                          "at": a.agreement_at.isoformat() if a.agreement_at else None, "text_sha256": a.agreement_sha256} if a.agreement_at else None,
            "database": a.db_name, "slot": a.slot, "agent_port": R.mqtt_port(a.slot) if a.slot else None,
            "address": f"{C.public_base()}/t/{a.slug}" if a.slot else None,
            "provision_step": a.provision_step, "provision_error": a.provision_error, "trial": C.trial_view(a) if a.trial_start else None,
            "extended_days": a.extended_days or 0, "po_number": a.po_number, "po_email": a.po_email, "confirm_by": a.confirm_by,
            "process": R.process_view(a.slug) if a.slot else {"running": False}}


async def _acct(db: AsyncSession, account_id: int, lock: bool = False) -> SaasAccounts:
    q = select(SaasAccounts).where(SaasAccounts.id == account_id)
    a = (await db.execute(q.with_for_update() if lock else q)).scalars().first()
    if a is None:
        raise HTTPException(404, "no such account")
    return a


@saas_router.get("/admin/accounts")
async def admin_accounts(user: dict = Depends(verify_superadmin_token), db: AsyncSession = Depends(get_async_db)):
    """Operator: every customer account with its state, trial days, RADIS process (running, memory, restarts) and
    address, newest first; plus {limits {max_accounts, used}, mail_ready, public_base, problems [..]} - problems are
    settings that stop sign-up from working (PUBLIC_BASE_URL, SAAS_MQTT_SECRET, no mail account), in words. Super
    admin of this server only. Secrets, passwords and tokens are never part of the answer."""
    _saas()
    rows = (await db.execute(select(SaasAccounts).order_by(desc(SaasAccounts.id)))).scalars().all()
    problems = []
    if not C.public_base():
        problems.append("PUBLIC_BASE_URL is not set in .env: no RADIS can be created, and verification links use the address of the request.")
    if len(settings.saas_mqtt_secret or "") < 24:
        problems.append("SAAS_MQTT_SECRET is not set in .env: no RADIS can be created.")
    mail_ready = await C.mail_ready(db)
    if not mail_ready:
        problems.append("This server has no mail account: verification links are not sent. Add a Gmail or Outlook 365 sender under Alerts > Channels, or set GMAIL_USER and GMAIL_APP_PASSWORD in .env; until then use \"New verification link\" and pass the link on yourself.")
    return ok({"accounts": [_row(a) for a in rows], "limits": {"max_accounts": settings.saas_max_accounts, "used": await C.running_count(db)},
               "mail_ready": mail_ready, "public_base": C.public_base(), "problems": problems, "keeper": R.IS_KEEPER,
               "trial_days": settings.saas_trial_days, "confirm_day": settings.saas_confirm_day})


class MailTestIn(BaseModel):
    to: str = Field("", max_length=300)


@saas_router.get("/admin/mail")
async def admin_mail(user: dict = Depends(verify_superadmin_token), db: AsyncSession = Depends(get_async_db)):
    """v9.25.2 - operator: the mail accounts this server sends verification links and reset codes with, in the order
    they are tried: {accounts [{key, origin env|console, kind, label, sender, server}], notes [..], ready}. "env" are
    the settings the RUNNING server sees (a change to .env counts only after docker compose up -d); "console" are the
    active, verified Gmail and Outlook 365 senders saved under Alerts > Channels. notes are half-filled settings in
    words. Never a password or secret. Super admin of this server only."""
    _saas()
    import system_mail
    accs = await system_mail.accounts(db)
    return ok({"accounts": [system_mail.public(a) for a in accs], "notes": system_mail.env_notes(), "ready": bool(accs)})


@saas_router.post("/admin/mail/test")
async def admin_mail_test(body: MailTestIn, request: Request, user: dict = Depends(verify_superadmin_token), db: AsyncSession = Depends(get_async_db)):
    """v9.25.2 - operator: sends one short test mail to the given address with EVERY mail account of this server and
    returns each one's result: {accounts [{label, sender, server, ok, error}], notes}. error is the reason in words
    followed by the mail server's own answer, so a wrong app password, a blocked port and a refused address can be
    told apart. 400 for an invalid address, 409 when there is no account at all, 429 after 10 tests in 10 minutes.
    Written to the audit log. Super admin of this server only."""
    _saas()
    to = body.to.strip().lower()
    if not C.EMAIL_RE.match(to):
        raise HTTPException(400, "Enter the email address the test mail should go to.")
    who = user.get("email") or "operator"
    enforce(_mailtest, who)
    _mailtest.hit(who)
    import system_mail
    res = await system_mail.test(to, db)
    if not res["accounts"]:
        raise HTTPException(409, system_mail.NO_ACCOUNT)
    good = sum(1 for a in res["accounts"] if a["ok"])
    await audit(db, request, action="saas.mail.test", actor=user, outcome="success" if good else "failure", target_type="mail", target_id=to,
                detail={"accounts": [{"label": a["label"], "ok": a["ok"], "error": a["error"]} for a in res["accounts"]]})
    return ok(res, f"{good} of {len(res['accounts'])} mail account(s) sent the test mail to {to}.")


@saas_router.get("/admin/accounts/{account_id}")
async def admin_account(account_id: int, user: dict = Depends(verify_superadmin_token), db: AsyncSession = Depends(get_async_db)):
    """Operator: one account with its history (every step with time and who) and the last lines of its RADIS's log
    (passwords in connection strings are replaced by ***). Super admin of this server only."""
    _saas()
    a = await _acct(db, account_id)
    ev = (await db.execute(select(SaasEvents).where(SaasEvents.account_id == a.id).order_by(desc(SaasEvents.id)).limit(200))).scalars().all()
    return ok({"account": _row(a), "events": [{"at": e.at.isoformat(), "actor": e.actor, "action": e.action, "detail": e.detail} for e in ev],
               "log_tail": R.log_tail(a.slug, lines=30, most=4000) if a.slot else None})


class ExtendIn(BaseModel):
    days: int = Field(..., ge=1, le=90)
    reason: str = Field(..., min_length=3, max_length=300)


@saas_router.post("/admin/accounts/{account_id}/extend")
async def admin_extend(account_id: int, body: ExtendIn, request: Request, user: dict = Depends(verify_superadmin_token), db: AsyncSession = Depends(get_async_db)):
    """Operator: gives a trial 1 to 90 more days, with the reason. Counted from the trial's end, or from today when
    it has already ended; a suspended trial runs again. Written to the account's history and the audit log. 409 for
    an account that is not a trial (never started, already paid, deleted)."""
    _saas()
    a = await _acct(db, account_id, lock=True)
    if a.status not in ("trial", "confirmed", "suspended") or not a.trial_end:
        raise HTTPException(409, "Only a trial that has started can be extended.")
    a.trial_end = max(a.trial_end, C.now()) + timedelta(days=body.days)
    a.extended_days = (a.extended_days or 0) + body.days
    if a.status == "suspended":
        a.status, a.status_note, a.suspended_at = ("confirmed" if a.confirm_choice in ("upi", "po") else "trial"), None, None
    await C.event(db, a.id, "trial.extended", actor=user.get("email"), days=body.days, reason=body.reason, trial_end=a.trial_end.isoformat())
    await audit(db, request, action="saas.trial.extend", actor=user, target_type="saas_account", target_id=a.slug,
                detail={"days": body.days, "reason": body.reason}, commit=False)
    await db.commit()
    await R.refresh_routes()
    return ok(_row(a), f"Trial of {a.company} extended by {body.days} day(s).")


class PaidIn(BaseModel):
    paid_until: str = Field(..., max_length=40)
    note: str = Field("", max_length=300)


@saas_router.post("/admin/accounts/{account_id}/paid")
async def admin_paid(account_id: int, body: PaidIn, request: Request, user: dict = Depends(verify_superadmin_token), db: AsyncSession = Depends(get_async_db)):
    """Operator: records that the account is paid until a date (YYYY-MM-DD, in the future; the RADIS runs until the
    end of that day, UTC). The account becomes active and, if it was suspended, runs again. This is a record the
    operator makes after receiving money or a purchase order - RADIS collects nothing itself in v9.17.0. 400 for a
    date in the past or not a date; 409 for an account without a RADIS."""
    _saas()
    from datetime import datetime
    a = await _acct(db, account_id, lock=True)
    if not a.slot or a.status not in ("trial", "confirmed", "active", "suspended"):
        raise HTTPException(409, "This account has no RADIS.")
    try:
        until = datetime.strptime(body.paid_until.strip()[:10], "%Y-%m-%d").replace(tzinfo=C.UTC) + timedelta(days=1)
    except ValueError:
        raise HTTPException(400, "paid_until is a date like 2027-01-31")
    if until <= C.now():
        raise HTTPException(400, "The date must be in the future.")
    a.paid_until, a.status, a.status_note, a.suspended_at = until, "active", None, None
    await C.event(db, a.id, "paid", actor=user.get("email"), paid_until=body.paid_until[:10], note=body.note or None)
    await audit(db, request, action="saas.account.paid", actor=user, target_type="saas_account", target_id=a.slug,
                detail={"paid_until": body.paid_until[:10]}, commit=False)
    await db.commit()
    await R.refresh_routes()
    return ok(_row(a), f"{a.company} is paid until {body.paid_until[:10]}.")


class ReasonIn(BaseModel):
    reason: str = Field(..., min_length=3, max_length=300)


@saas_router.post("/admin/accounts/{account_id}/suspend")
async def admin_suspend(account_id: int, body: ReasonIn, request: Request, user: dict = Depends(verify_superadmin_token), db: AsyncSession = Depends(get_async_db)):
    """Operator: stops the account's RADIS now, with the reason. Sign-in then says the account is not running; its
    agents cannot deliver; the database is kept untouched. 409 when it is not running."""
    _saas()
    a = await _acct(db, account_id, lock=True)
    if a.status not in RUNNING:
        raise HTTPException(409, "This account's RADIS is not running.")
    a.status, a.status_note, a.suspended_at = "suspended", body.reason, C.now()
    await C.event(db, a.id, "suspended", actor=user.get("email"), reason=body.reason)
    await audit(db, request, action="saas.account.suspend", actor=user, target_type="saas_account", target_id=a.slug, detail={"reason": body.reason}, commit=False)
    await db.commit()
    await R.refresh_routes()
    return ok(_row(a), f"{a.company} suspended. Its RADIS stops within a few seconds.")


@saas_router.post("/admin/accounts/{account_id}/resume")
async def admin_resume(account_id: int, body: ReasonIn, request: Request, user: dict = Depends(verify_superadmin_token), db: AsyncSession = Depends(get_async_db)):
    """Operator: starts a suspended account's RADIS again. Needs time left: a paid-until date in the future or a
    trial end in the future (extend the trial or record the payment first) - otherwise 409 with that sentence."""
    _saas()
    a = await _acct(db, account_id, lock=True)
    if a.status != "suspended":
        raise HTTPException(409, "This account is not suspended.")
    n = C.now()
    if a.paid_until and a.paid_until > n:
        a.status = "active"
    elif a.trial_end and a.trial_end > n:
        a.status = "confirmed" if a.confirm_choice in ("upi", "po") else "trial"
    else:
        raise HTTPException(409, "Its time is over: extend the trial or record a payment first.")
    a.status_note, a.suspended_at = None, None
    await C.event(db, a.id, "resumed", actor=user.get("email"), reason=body.reason)
    await audit(db, request, action="saas.account.resume", actor=user, target_type="saas_account", target_id=a.slug, detail={"reason": body.reason}, commit=False)
    await db.commit()
    await R.refresh_routes()
    return ok(_row(a), f"{a.company} runs again within a few seconds.")


@saas_router.post("/admin/accounts/{account_id}/verify-link")
async def admin_verify_link(account_id: int, request: Request, user: dict = Depends(verify_superadmin_token), db: AsyncSession = Depends(get_async_db)):
    """Operator: makes a new verification link for an account that has not verified its email, tries to mail it, and
    returns {link, sent, mail_error} so the operator can pass it on when this server cannot send mail. The link is
    shown once and stored only as a hash. 409 when the email is already verified."""
    _saas()
    a = await _acct(db, account_id)
    if a.status != "pending_verify":
        raise HTTPException(409, "This account's email is already verified.")
    raw = await C.issue_token(db, a.id, "verify", timedelta(hours=C.VERIFY_HOURS))
    await C.event(db, a.id, "verify_link.new", actor=user.get("email"))
    await db.commit()
    link = C.verify_link(_base(request), raw)
    err = await C.send_mail(a.email, *C.verify_mail(a, link))
    return ok({"link": link, "sent": err is None, "mail_error": err}, "New link made")


@saas_router.post("/admin/accounts/{account_id}/retry")
async def admin_retry(account_id: int, request: Request, user: dict = Depends(verify_superadmin_token), db: AsyncSession = Depends(get_async_db)):
    """Operator: tries again to create the RADIS of an account whose creation failed (state failed). The customer's
    acceptance and details are kept. 409 in any other state."""
    _saas()
    a = await _acct(db, account_id, lock=True)
    if a.status != "failed":
        raise HTTPException(409, "Only a failed creation can be tried again.")
    if not a.password_hash:
        raise HTTPException(409, "The password of this account is no longer held here; the customer must sign up again.")
    a.status, a.provision_step, a.provision_error = "provisioning", "queued", None
    await C.event(db, a.id, "radis.create_retry", actor=user.get("email"))
    await db.commit()
    t = asyncio.create_task(R.provision(a.id))
    _tasks.add(t); t.add_done_callback(_tasks.discard)
    return ok(_row(a), "Creating the RADIS again.")


class DeleteIn(BaseModel):
    company: str = Field(..., max_length=300)
    reason: str = Field(..., min_length=3, max_length=300)


@saas_router.post("/admin/accounts/{account_id}/delete")
async def admin_delete(account_id: int, body: DeleteIn, request: Request, user: dict = Depends(verify_superadmin_token), db: AsyncSession = Depends(get_async_db)):
    """Operator: ends an account for good - stops its RADIS and DELETES ITS DATABASE with everything in it. Cannot be
    undone. Needs the company name typed exactly and a reason. The account row and its history stay (state ended) as
    the record of the trial and the agreement; its place becomes free. Refused (409) while the RADIS is running:
    suspend it first, so that a running customer is never deleted by one click. 400 when the typed name differs."""
    _saas()
    a = await _acct(db, account_id, lock=True)
    if body.company.strip() != a.company:
        raise HTTPException(400, "The company name does not match. Type it exactly as shown.")
    if a.status in RUNNING + ("provisioning",):
        raise HTTPException(409, "This RADIS is running. Suspend it first.")
    db_name, slug = a.db_name, a.slug
    await R.stop(slug)
    dropped = None
    if db_name:
        try:
            await R.drop_database(db_name)
            dropped = True
        except Exception as e:  # noqa: BLE001
            raise HTTPException(500, f"The database {db_name} could not be deleted: {type(e).__name__}: {str(e)[:200]}")
    a.status, a.status_note, a.slot, a.secrets_enc, a.password_hash = "ended", body.reason, None, None, None
    a.db_name = None
    await C.event(db, a.id, "deleted", actor=user.get("email"), reason=body.reason, database=db_name, database_deleted=bool(dropped))
    await audit(db, request, action="saas.account.delete", actor=user, target_type="saas_account", target_id=slug,
                detail={"reason": body.reason, "database": db_name}, commit=False)
    await db.commit()
    await R.refresh_routes()
    return ok(_row(a), f"{a.company} ended; database {db_name or '(none)'} deleted.")


class SettingsIn(BaseModel):
    agreement_version: Optional[str] = Field(None, max_length=40)
    agreement_text: Optional[str] = Field(None, max_length=200_000)
    price_inr: Optional[int] = Field(None, ge=0, le=100_000_000)
    clear_price: bool = False
    gst_percent: Optional[int] = Field(None, ge=0, le=40)
    signup_open: Optional[bool] = None


@saas_router.get("/admin/settings")
async def admin_settings(user: dict = Depends(verify_superadmin_token), db: AsyncSession = Depends(get_async_db)):
    """Operator: the agreement text and version, the monthly price before GST (null = not decided, the pages then say
    so), the GST percent and whether sign-up is open. v9.25.1: agreement_is_standard is true while no text of the
    operator's own is saved - customers then accept the standard trial terms that are returned here."""
    _saas()
    st = await C.get_settings_row(db)
    await db.commit()
    av, atext, standard = C.agreement(st)
    return ok({"agreement_version": av, "agreement_text": atext, "agreement_is_standard": standard, "price_inr": st.price_inr,
               "gst_percent": st.gst_percent, "signup_open": st.signup_open, "updated_by": st.updated_by,
               "updated_at": st.updated_at.isoformat() if st.updated_at else None, "agreement_is_placeholder": False})


@saas_router.put("/admin/settings")
async def admin_settings_save(body: SettingsIn, request: Request, user: dict = Depends(verify_superadmin_token), db: AsyncSession = Depends(get_async_db)):
    """Operator: saves the agreement text, its version, the price, the GST percent and whether sign-up is open (only
    the fields that are sent). A changed agreement text needs a NEW version name - acceptances already recorded keep
    the version and hash of the text they saw (400 otherwise). Audited without the text."""
    _saas()
    st = await C.get_settings_row(db)
    cur_v, cur_text, _std = C.agreement(st)
    if body.agreement_text is not None and body.agreement_text != cur_text:
        v = (body.agreement_version or "").strip()
        if not v or v == cur_v:
            raise HTTPException(400, "A changed agreement text needs a new version name.")
        if not body.agreement_text.strip():
            raise HTTPException(400, "The agreement text is empty.")
        st.agreement_text, st.agreement_version = body.agreement_text, v
    elif body.agreement_version is not None and body.agreement_version.strip() and body.agreement_version.strip() != cur_v:
        raise HTTPException(400, "The version name changes together with the text.")
    if body.clear_price:
        st.price_inr = None
    elif body.price_inr is not None:
        st.price_inr = body.price_inr
    if body.gst_percent is not None:
        st.gst_percent = body.gst_percent
    if body.signup_open is not None:
        st.signup_open = body.signup_open
    st.updated_by = user.get("email")
    await audit(db, request, action="saas.settings.update", actor=user, target_type="saas_settings", target_id="1",
                detail={"agreement_version": st.agreement_version, "price_inr": st.price_inr, "gst_percent": st.gst_percent, "signup_open": st.signup_open}, commit=False)
    await db.commit()
    return ok({"agreement_version": st.agreement_version, "price_inr": st.price_inr, "gst_percent": st.gst_percent, "signup_open": st.signup_open}, "Saved")
