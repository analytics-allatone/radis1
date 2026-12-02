"""v9.21.0 - Security awareness / phishing simulation API.

Two routers:
  * phish_router  (/phish, login required, module "awareness") — the console: audiences, templates,
    landing pages, campaigns, launch, results, settings.
  * phish_public_router (/p, NO login) — the endpoints a recipient's browser hits from the email:
    open pixel, click -> landing page, submit -> records only that a submission happened, report.

The submit endpoint deliberately never reads the request body: the password a recipient types is
discarded in the browser and there is nowhere on the server for it to go.
"""
import csv
import io
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from auth.rbac import Principal, require
from db.db import get_async_db
from models.channel_account_model import ChannelAccount
from models.phish_model import (
    PhishAudiences, PhishRecipients, PhishTemplates, PhishLandingPages,
    PhishCampaigns, PhishPrograms, PhishLessons, PhishTraining, PhishTargets, PhishEvents, PhishSettings,
)
from phish import reports as R            # v9.23.0 risk scoring and exports
from phish import schedule as SC          # v9.23.0 scheduling and programmes
from phish import service as S
from phish import directory as DIR         # v9.24.0 audiences from Microsoft 365 / Entra ID
from phish import reportbox as RB         # v9.24.0 report-phishing mailbox
from phish import training as T           # v9.24.0 lessons, assignments, reminders
from schemas.v1.standard_schema import standard_success_response as ok_
from utils.audit import audit

phish_router = APIRouter(prefix="/phish")
phish_public_router = APIRouter(prefix="/p")
UTC = timezone.utc
MOD = "awareness"

# a 1x1 transparent GIF for the open-tracking pixel
_PIXEL = (b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00"
          b",\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;")


def ok(data, message="ok"):
    return ok_(data=data, message=message)


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "unknown"


def _ip(request: Request) -> str:
    return request.client.host if request and request.client else ""


# ════════════════════════════ overview ═══════════════════════════════════════
@phish_router.get("/overview")
async def overview(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                   p: Principal = Depends(require(MOD, "read"))):
    """The awareness dashboard: organisation click rate and report rate across all sent campaigns, repeat
    clicker count, people enrolled, department count, the click-rate trend over recent campaigns, the
    riskiest departments, and the most recent campaigns with their per-campaign numbers. v9.21.0."""
    await S.ensure_seed(db)
    return ok(await S.overview(db))


# ════════════════════════════ settings ═══════════════════════════════════════
class SettingsBody(BaseModel):
    verified_domains: list[str] = Field(default_factory=list)
    public_base_url: str = ""
    # v9.24.0 - every one optional: a field that is left out keeps its value
    require_approval: Optional[bool] = None
    training_enabled: Optional[bool] = None
    training_due_days: Optional[int] = None
    reminder_days: Optional[int] = None
    reminder_max: Optional[int] = None
    notify_managers: Optional[bool] = None
    report_mailbox: Optional[str] = None
    report_account_id: Optional[int] = None


def _settings_view(s) -> dict:
    return {"verified_domains": s.verified_domains or [], "public_base_url": s.public_base_url or "",
            "require_approval": bool(s.require_approval), "training_enabled": bool(s.training_enabled),
            "training_due_days": int(s.training_due_days or 7), "reminder_days": int(s.reminder_days or 3),
            "reminder_max": int(s.reminder_max if s.reminder_max is not None else 2), "notify_managers": bool(s.notify_managers),
            "report_mailbox": s.report_mailbox or "", "report_account_id": s.report_account_id,
            "report_last_check": s.report_last_check.isoformat() if s.report_last_check else None,
            "report_last_ok": s.report_last_ok, "report_last_note": s.report_last_note}


@phish_router.get("/settings")
async def get_settings(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                       p: Principal = Depends(require(MOD, "read"))):
    """The module settings: the verified sending domains (the only domains a recipient may belong to) and the
    public base URL; and since v9.24.0 require_approval (a second person approves before anything is sent),
    training_enabled / training_due_days / reminder_days / reminder_max, notify_managers, and the report mailbox
    (report_mailbox, report_account_id, with the result of its last check)."""
    return ok(_settings_view(await S.get_settings(db)))


@phish_router.put("/settings")
async def put_settings(body: SettingsBody, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Saves the settings. Domains are normalised to lower-case without a leading @; a domain not listed can never
    be imported or sent to. v9.24.0 fields are optional and keep their value when left out. 400 with the reason
    for a public base URL without http(s)://, numbers out of range, a report mailbox outside the verified domains
    or a report account that is not Microsoft 365. Switching approval on or off is audited. Needs write."""
    s = await S.get_settings(db)
    domains = sorted({str(d).strip().lower().lstrip("@") for d in body.verified_domains if str(d).strip()})
    url = (body.public_base_url or "").strip().rstrip("/")
    if url and not url.lower().startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail=f"The public base URL must start with http:// or https:// (for example {S.URL_EXAMPLE}).")
    for field, lo, hi, label in (("training_due_days", 1, 90, "Days to finish a lesson"), ("reminder_days", 1, 30, "Days between reminders"),
                                 ("reminder_max", 0, 10, "Number of reminders")):
        v = getattr(body, field)
        if v is not None and not lo <= v <= hi:
            raise HTTPException(status_code=400, detail=f"{label} must be between {lo} and {hi}.")
    mailbox = None if body.report_mailbox is None else body.report_mailbox.strip().lower()
    if mailbox:
        if not S.is_internal(mailbox, domains):
            raise HTTPException(status_code=400, detail=f"The report mailbox {mailbox} is not in your verified domains.")
        acct_id = body.report_account_id if body.report_account_id is not None else s.report_account_id
        acct = await db.get(ChannelAccount, acct_id) if acct_id else None
        if not acct or acct.channel_type != "outlook365":
            raise HTTPException(status_code=400, detail="The report mailbox is read through Microsoft 365: choose a Microsoft 365 channel account whose app has the Mail.Read application permission.")
    before = bool(s.require_approval)
    s.verified_domains, s.public_base_url = domains, url
    for field in ("require_approval", "training_enabled", "training_due_days", "reminder_days", "reminder_max", "notify_managers", "report_account_id"):
        v = getattr(body, field)
        if v is not None:
            setattr(s, field, v)
    if mailbox is not None:
        if (s.report_mailbox or "") != mailbox:
            s.report_last_check = s.report_last_note = s.report_last_ok = None       # another mailbox: start fresh
        s.report_mailbox = mailbox or None
        if not mailbox:
            s.report_account_id = None
    s.updated_by = _who(user)
    s.updated_at = datetime.now(UTC)
    await db.commit()
    detail = {"domains": s.verified_domains}
    if before != bool(s.require_approval):
        detail["require_approval"] = bool(s.require_approval)
    await audit(db, request, action="phish.settings.update", actor=user, target_type="phish_settings",
                target_id=1, detail=detail)
    return ok(_settings_view(s))


@phish_router.get("/readiness")
async def readiness(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                    p: Principal = Depends(require(MOD, "read"))):
    """The setup checklist: what still has to be set before a campaign can be sent. Returns {ready, checks
    [{key domains|public_url|sender|audience, ok, title, state, fix, where settings|alerts|audiences}], warning
    (the public base URL does not end in /api/v1)}. Each `fix` says in words what to do and where. v9.22.0."""
    return ok(await S.readiness(db))


# ════════════════════════════ senders ════════════════════════════════════════
@phish_router.get("/senders")
async def senders(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                  p: Principal = Depends(require(MOD, "read"))):
    """The channel accounts that can send a simulation — only the real e-mail channels (gmail, outlook365).
    Reuses the accounts already registered under Alerts / channel accounts; credentials are never returned."""
    rows = (await db.execute(select(ChannelAccount).where(ChannelAccount.channel_type.in_(S.EMAIL_CHANNELS)))).scalars().all()
    return ok({"senders": [{"id": r.id, "label": r.label, "channel_type": r.channel_type,
                            "identifier": r.identifier, "is_verified": r.is_verified, "is_active": r.is_active}
                           for r in rows]})


# ════════════════════════════ audiences ══════════════════════════════════════
class AudienceBody(BaseModel):
    name: str
    source: str = "upload"           # upload | domain | group | entra (v9.24.0: follows the Microsoft 365 directory)
    domain: Optional[str] = None
    note: Optional[str] = None
    entra_connector_id: Optional[int] = None
    directory_filter: Optional[str] = None      # one department; empty = everyone
    auto_sync: bool = True


class RecipientRows(BaseModel):
    rows: list[dict] = Field(default_factory=list)


@phish_router.get("/audiences")
async def list_audiences(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                         p: Principal = Depends(require(MOD, "read"))):
    """Every saved audience with its recipient count and the departments present. An audience is a reusable
    list of your own people; it can never contain an address outside the verified domains."""
    rows = (await db.execute(select(PhishAudiences).order_by(PhishAudiences.created_at.desc()))).scalars().all()
    out = []
    for a in rows:
        cnt = (await db.execute(select(func.count(PhishRecipients.id)).where(PhishRecipients.audience_id == a.id))).scalar() or 0
        out.append({"id": a.id, "name": a.name, "source": a.source, "domain": a.domain, "note": a.note, "count": cnt, **_sync_view(a)})
    return ok({"audiences": out})


@phish_router.post("/audiences")
async def create_audience(body: AudienceBody, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Creates an empty audience. For a domain audience, pass the verified internal domain; recipients are
    then added by upload or by a domain sync. Needs write on awareness."""
    if body.source not in ("upload", "domain", "group", "entra"):
        raise HTTPException(status_code=400, detail="source must be upload, domain or entra.")
    if body.source == "entra":
        from models.identity_model import EntraConnectors
        if not body.entra_connector_id or not await db.get(EntraConnectors, body.entra_connector_id):
            raise HTTPException(status_code=400, detail="Choose the Entra ID connector to read the directory from (Identity > Entra ID).")
    a = PhishAudiences(name=body.name.strip(), source=body.source, domain=(body.domain or "").strip().lower() or None,
                       note=body.note, created_by=_who(user),
                       entra_connector_id=body.entra_connector_id if body.source == "entra" else None,
                       directory_filter=((body.directory_filter or "").strip() or None) if body.source == "entra" else None,
                       auto_sync=bool(body.auto_sync))
    db.add(a)
    await db.commit()
    await db.refresh(a)
    await audit(db, request, action="phish.audience.create", actor=user, target_type="phish_audience", target_id=a.id,
                detail={"source": a.source})
    return ok({"id": a.id, "name": a.name, "source": a.source})


def _sync_view(a: PhishAudiences) -> dict:
    return {"entra_connector_id": a.entra_connector_id, "directory_filter": a.directory_filter, "auto_sync": bool(a.auto_sync),
            "last_sync_at": a.last_sync_at.isoformat() if a.last_sync_at else None, "last_sync_ok": a.last_sync_ok,
            "last_sync_note": a.last_sync_note}


@phish_router.get("/directories")
async def directories(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                      p: Principal = Depends(require(MOD, "read"))):
    """The Microsoft 365 / Entra ID directories an audience can follow: the connectors under Identity > Entra ID
    ({id, name, tenant_domain, enabled, last_test_ok}). The app registration of the chosen connector needs the
    application permission User.Read.All. v9.24.0."""
    return ok({"directories": await DIR.connectors(db)})


@phish_router.post("/audiences/{audience_id}/sync")
async def sync_audience(audience_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Makes a directory audience match Microsoft 365 now: people who joined are added, people who left are
    removed, names / departments / managers are updated. Disabled accounts, guests, accounts without a mailbox
    and every address outside the verified domains are left out and counted. Returns {added, updated, removed,
    total, skipped, note}; 400 with Microsoft's reason when the directory cannot be read (the audience is then
    left as it was). Also runs by itself once a day. Needs write on awareness. Audited. v9.24.0."""
    a = await db.get(PhishAudiences, audience_id)
    if not a:
        raise HTTPException(status_code=404, detail="Audience not found.")
    if a.source != "entra":
        raise HTTPException(status_code=400, detail="Only an audience that follows the Microsoft 365 directory can be synced.")
    res = await DIR.sync_audience(db, a)
    await audit(db, request, action="phish.audience.sync", actor=user, target_type="phish_audience", target_id=a.id,
                outcome="success" if res.get("ok") else "failure",
                detail={k: res.get(k) for k in ("added", "updated", "removed", "total", "error") if res.get(k) is not None})
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res["error"])
    return ok(res, res["note"])


@phish_router.get("/audiences/{audience_id}")
async def get_audience(audience_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                       p: Principal = Depends(require(MOD, "read"))):
    """One audience with its count and department list, plus a sample of its recipients (first 200)."""
    view = await S.audience_view(db, audience_id)
    if not view:
        raise HTTPException(status_code=404, detail="Audience not found.")
    people = (await db.execute(select(PhishRecipients).where(PhishRecipients.audience_id == audience_id).limit(200))).scalars().all()
    view["recipients"] = [{"email": r.email, "first_name": r.first_name, "last_name": r.last_name,
                           "department": r.department, "manager": r.manager} for r in people]
    a = await db.get(PhishAudiences, audience_id)
    view.update({"source": a.source, **_sync_view(a)})
    return ok(view)


@phish_router.delete("/audiences/{audience_id}")
async def delete_audience(audience_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Deletes an audience and its recipients. Campaigns already launched keep their own target snapshot, so
    results are not lost. Needs write on awareness."""
    a = await db.get(PhishAudiences, audience_id)
    if not a:
        raise HTTPException(status_code=404, detail="Audience not found.")
    await db.execute(delete(PhishRecipients).where(PhishRecipients.audience_id == audience_id))
    await db.delete(a)
    await db.commit()
    await audit(db, request, action="phish.audience.delete", actor=user, target_type="phish_audience", target_id=audience_id)
    return ok({"id": audience_id, "deleted": True})


def _parse_people(filename: str, data: bytes) -> list[dict]:
    """Rows of {email, first_name, last_name, department, manager} from a CSV or XLSX upload. Column names are
    matched loosely (email/e-mail, first/first_name, dept/department, ...)."""
    def norm(h): return (h or "").strip().lower().replace(" ", "_").replace("-", "_")
    alias = {"email": "email", "e_mail": "email", "mail": "email", "email_address": "email",
             "first": "first_name", "first_name": "first_name", "firstname": "first_name", "given_name": "first_name",
             "last": "last_name", "last_name": "last_name", "lastname": "last_name", "surname": "last_name",
             "dept": "department", "department": "department", "team": "department",
             "manager": "manager", "reports_to": "manager"}
    records: list[dict] = []
    name = (filename or "").lower()
    if name.endswith(".xlsx") or name.endswith(".xlsm"):
        # v9.23.0: read with the built-in reader - the server image has no Excel library, so .xlsx uploads were refused
        from utils import xlsx_lite
        try:
            sheet_rows = xlsx_lite.read_rows(data)
        except xlsx_lite.XlsxError as e:
            raise HTTPException(status_code=400, detail=f"Could not read {filename}: {e}. Save it as .xlsx or .csv and upload again.")
        header = None
        for row in sheet_rows:
            if header is None and not any(c not in (None, "") for c in row):
                continue                                             # blank rows above the header
            if header is None:
                header = [alias.get(norm(str(c))) for c in row]
                continue
            rec = {}
            for key, val in zip(header, row):
                if key and val is not None:
                    rec[key] = str(val).strip()
            if rec.get("email"):
                records.append(rec)
    else:
        text = data.decode("utf-8", errors="replace")
        reader = csv.reader(io.StringIO(text))
        header = None
        for row in reader:
            if header is None:
                header = [alias.get(norm(c)) for c in row]
                continue
            rec = {}
            for key, val in zip(header, row):
                if key and val is not None and str(val).strip():
                    rec[key] = str(val).strip()
            if rec.get("email"):
                records.append(rec)
    return records


@phish_router.post("/audiences/{audience_id}/upload")
async def upload_recipients(audience_id: int, request: Request, file: UploadFile = File(...),
                            db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                            p: Principal = Depends(require(MOD, "write"))):
    """Imports people into an audience from an uploaded CSV or XLSX. Every address is checked against the
    verified domains: external ones are refused and returned in `rejected`, never stored. Returns how many
    were added, rejected and were duplicates. Needs write on awareness and at least one verified domain."""
    a = await db.get(PhishAudiences, audience_id)
    if not a:
        raise HTTPException(status_code=404, detail="Audience not found.")
    if a.source == "entra":
        raise HTTPException(status_code=400, detail="This audience follows the Microsoft 365 directory. Use Sync instead; people added by hand would be removed at the next sync.")
    s = await S.get_settings(db)
    if not s.verified_domains:
        raise HTTPException(status_code=400, detail="No verified sending domains configured. Set them in Settings before importing.")
    rows = _parse_people(file.filename, await file.read())
    if not rows:
        raise HTTPException(status_code=400, detail="No rows with an email column were found in the file.")
    res = await S.import_recipients(db, audience_id, rows, s.verified_domains)
    await audit(db, request, action="phish.audience.import", actor=user, target_type="phish_audience",
                target_id=audience_id, detail={"added": res["added"], "rejected": len(res["rejected"])})
    return ok(res)


@phish_router.post("/audiences/{audience_id}/recipients")
async def add_recipients(audience_id: int, body: RecipientRows, request: Request,
                         db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                         p: Principal = Depends(require(MOD, "write"))):
    """Adds people to an audience from JSON rows (same shape as the upload). External addresses are refused.
    Needs write on awareness and at least one verified domain."""
    a = await db.get(PhishAudiences, audience_id)
    if not a:
        raise HTTPException(status_code=404, detail="Audience not found.")
    if a.source == "entra":
        raise HTTPException(status_code=400, detail="This audience follows the Microsoft 365 directory. Use Sync instead; people added by hand would be removed at the next sync.")
    s = await S.get_settings(db)
    if not s.verified_domains:
        raise HTTPException(status_code=400, detail="No verified sending domains configured. Set them in Settings first.")
    res = await S.import_recipients(db, audience_id, body.rows, s.verified_domains)
    await audit(db, request, action="phish.audience.import", actor=user, target_type="phish_audience",
                target_id=audience_id, detail={"added": res["added"]})
    return ok(res)


# ════════════════════════════ templates ══════════════════════════════════════
class TemplateBody(BaseModel):
    name: str
    category: str = "link"
    difficulty: str = "medium"
    from_name: str = "IT Service Desk"
    from_subject: str = "Action required"
    body_html: str = ""
    landing_kind: str = "login_reveal"


@phish_router.get("/templates")
async def list_templates(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                         p: Principal = Depends(require(MOD, "read"))):
    """Every lure template (built-in and custom) with its category, difficulty and sender line."""
    await S.ensure_seed(db)
    rows = (await db.execute(select(PhishTemplates).order_by(PhishTemplates.builtin.desc(), PhishTemplates.name))).scalars().all()
    return ok({"templates": [{"id": t.id, "name": t.name, "category": t.category, "difficulty": t.difficulty,
                              "from_name": t.from_name, "from_subject": t.from_subject, "body_html": t.body_html,
                              "landing_kind": t.landing_kind, "builtin": t.builtin} for t in rows]})


@phish_router.post("/templates")
async def create_template(body: TemplateBody, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Creates a custom lure template. The body may use merge fields ({{first_name}}, {{department}}, ...) and
    must contain one {{link}} placeholder for the tracked link. Needs write on awareness."""
    if "{{link}}" not in (body.body_html or ""):
        raise HTTPException(status_code=400, detail="The template body must contain the {{link}} placeholder for the tracked link.")
    t = PhishTemplates(name=body.name.strip(), category=body.category, difficulty=body.difficulty,
                       from_name=body.from_name, from_subject=body.from_subject, body_html=body.body_html,
                       landing_kind=body.landing_kind, builtin=False, created_by=_who(user))
    db.add(t)
    await db.commit()
    await db.refresh(t)
    await audit(db, request, action="phish.template.create", actor=user, target_type="phish_template", target_id=t.id)
    return ok({"id": t.id, "name": t.name})


@phish_router.patch("/templates/{template_id}")
async def update_template(template_id: int, body: TemplateBody, request: Request,
                          db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                          p: Principal = Depends(require(MOD, "write"))):
    """Updates a custom template. Built-in templates cannot be edited (copy one instead). Needs write."""
    t = await db.get(PhishTemplates, template_id)
    if not t:
        raise HTTPException(status_code=404, detail="Template not found.")
    if t.builtin:
        raise HTTPException(status_code=400, detail="Built-in templates can't be edited — duplicate it first.")
    if "{{link}}" not in (body.body_html or ""):
        raise HTTPException(status_code=400, detail="The template body must contain the {{link}} placeholder.")
    for f in ("name", "category", "difficulty", "from_name", "from_subject", "body_html", "landing_kind"):
        setattr(t, f, getattr(body, f))
    t.updated_at = datetime.now(UTC)
    await db.commit()
    await audit(db, request, action="phish.template.update", actor=user, target_type="phish_template", target_id=t.id)
    return ok({"id": t.id})


@phish_router.delete("/templates/{template_id}")
async def delete_template(template_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Deletes a custom template. Built-in templates cannot be deleted. Needs write on awareness."""
    t = await db.get(PhishTemplates, template_id)
    if not t:
        raise HTTPException(status_code=404, detail="Template not found.")
    if t.builtin:
        raise HTTPException(status_code=400, detail="Built-in templates can't be deleted.")
    await db.delete(t)
    await db.commit()
    await audit(db, request, action="phish.template.delete", actor=user, target_type="phish_template", target_id=template_id)
    return ok({"id": template_id, "deleted": True})


# ════════════════════════════ landing pages ══════════════════════════════════
class LandingBody(BaseModel):
    name: str
    kind: str = "login_reveal"
    brand: str = "Company SSO"
    heading: str = "This was a phishing test"
    lesson_html: str = ""


@phish_router.get("/landing-pages")
async def list_landing(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                       p: Principal = Depends(require(MOD, "read"))):
    """Every landing page (built-in and custom). kind instant goes straight to the lesson; kind login_reveal
    shows a generic placeholder sign-in that measures who would submit, then the lesson — credential-safe."""
    await S.ensure_seed(db)
    rows = (await db.execute(select(PhishLandingPages).order_by(PhishLandingPages.builtin.desc(), PhishLandingPages.name))).scalars().all()
    return ok({"landing_pages": [{"id": l.id, "name": l.name, "kind": l.kind, "brand": l.brand,
                                  "heading": l.heading, "lesson_html": l.lesson_html, "builtin": l.builtin} for l in rows]})


@phish_router.post("/landing-pages")
async def create_landing(body: LandingBody, request: Request, db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Creates a custom landing page. A login_reveal page only ever measures that a submission happened; the
    typed password is discarded in the browser and never stored. Needs write on awareness."""
    if body.kind not in ("instant", "login_reveal"):
        raise HTTPException(status_code=400, detail="kind must be 'instant' or 'login_reveal'.")
    l = PhishLandingPages(name=body.name.strip(), kind=body.kind, brand=body.brand, heading=body.heading,
                          lesson_html=body.lesson_html, builtin=False, created_by=_who(user))
    db.add(l)
    await db.commit()
    await db.refresh(l)
    await audit(db, request, action="phish.landing.create", actor=user, target_type="phish_landing", target_id=l.id)
    return ok({"id": l.id, "name": l.name})


@phish_router.patch("/landing-pages/{landing_id}")
async def update_landing(landing_id: int, body: LandingBody, request: Request,
                         db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                         p: Principal = Depends(require(MOD, "write"))):
    """Updates a custom landing page. Built-in pages cannot be edited. Needs write on awareness."""
    l = await db.get(PhishLandingPages, landing_id)
    if not l:
        raise HTTPException(status_code=404, detail="Landing page not found.")
    if l.builtin:
        raise HTTPException(status_code=400, detail="Built-in landing pages can't be edited — duplicate it first.")
    for f in ("name", "kind", "brand", "heading", "lesson_html"):
        setattr(l, f, getattr(body, f))
    l.updated_at = datetime.now(UTC)
    await db.commit()
    await audit(db, request, action="phish.landing.update", actor=user, target_type="phish_landing", target_id=l.id)
    return ok({"id": l.id})


@phish_router.delete("/landing-pages/{landing_id}")
async def delete_landing(landing_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Deletes a custom landing page. Built-in pages cannot be deleted. Needs write on awareness."""
    l = await db.get(PhishLandingPages, landing_id)
    if not l:
        raise HTTPException(status_code=404, detail="Landing page not found.")
    if l.builtin:
        raise HTTPException(status_code=400, detail="Built-in landing pages can't be deleted.")
    await db.delete(l)
    await db.commit()
    await audit(db, request, action="phish.landing.delete", actor=user, target_type="phish_landing", target_id=landing_id)
    return ok({"id": landing_id, "deleted": True})


# ════════════════════════════ campaigns ══════════════════════════════════════
class CampaignBody(BaseModel):
    name: str
    audience_id: Optional[int] = None
    template_id: Optional[int] = None
    landing_page_id: Optional[int] = None
    account_id: Optional[int] = None
    auto_train: bool = True
    spread: bool = True
    start_at: Optional[str] = None
    run_days: int = 5
    # v9.23.0 scheduling (all optional): spread the e-mails over N minutes, only inside the hours window_start..
    # window_end of `timezone`, optionally Monday to Friday
    spread_minutes: int = 0
    window_start: Optional[int] = None
    window_end: Optional[int] = None
    weekdays_only: bool = False
    timezone: str = "UTC"


def _schedule_of(body) -> tuple[Optional[datetime], dict]:
    """(start time, cleaned schedule settings) of a campaign or programme body; 400 with the reason in words."""
    try:
        return SC.parse_when(getattr(body, "start_at", None)), SC.clean(body.spread_minutes, body.window_start, body.window_end,
                                                                        body.weekdays_only, body.timezone)
    except SC.ScheduleError as e:
        raise HTTPException(status_code=400, detail=str(e)[:1].upper() + str(e)[1:] + ".")


@phish_router.get("/campaigns")
async def list_campaigns(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                         p: Principal = Depends(require(MOD, "read"))):
    """Every campaign with its status and headline numbers (sent, opened, clicked, reported)."""
    data = await S.overview(db)
    st = await S.get_settings(db)
    return ok({"campaigns": data["campaigns"], "require_approval": bool(st.require_approval), "me": _who(user)})


@phish_router.post("/campaigns")
async def create_campaign(body: CampaignBody, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Creates a draft campaign. Nothing is sent now — launch is a separate, explicit step. Needs write."""
    start, sched = _schedule_of(body)
    c = PhishCampaigns(name=body.name.strip(), audience_id=body.audience_id, template_id=body.template_id,
                       landing_page_id=body.landing_page_id, account_id=body.account_id, auto_train=body.auto_train,
                       spread=body.spread, start_at=start, run_days=body.run_days, status="draft", created_by=_who(user), **sched)
    db.add(c)
    await db.commit()
    await db.refresh(c)
    await audit(db, request, action="phish.campaign.create", actor=user, target_type="phish_campaign", target_id=c.id)
    return ok(S._campaign_brief(c))


@phish_router.patch("/campaigns/{campaign_id}")
async def update_campaign(campaign_id: int, body: CampaignBody, request: Request,
                          db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                          p: Principal = Depends(require(MOD, "write"))):
    """Edits a draft or scheduled campaign. A running or completed campaign cannot be edited. Changing the
    audience, template, landing page or sending account clears an approval (v9.24.0); the name and the timing
    do not. Needs write."""
    c = await db.get(PhishCampaigns, campaign_id)
    if not c:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    if c.status in ("running", "completed"):
        raise HTTPException(status_code=400, detail=f"A {c.status} campaign can't be edited.")
    start, sched = _schedule_of(body)
    approved_for = (c.audience_id, c.template_id, c.landing_page_id, c.account_id)
    for f in ("name", "audience_id", "template_id", "landing_page_id", "account_id", "auto_train", "spread", "run_days"):
        setattr(c, f, getattr(body, f))
    for k, v in sched.items():
        setattr(c, k, v)
    if (c.approval_status or "none") != "none" and approved_for != (c.audience_id, c.template_id, c.landing_page_id, c.account_id):
        # v9.24.0: an approval covers who is sent what, from which account. Change one of those and it has to be
        # asked for again; the name and the timing can still be changed.
        c.approval_status, c.approval_decided_by, c.approval_decided_at = "none", None, None
    if c.status == "scheduled" and start is None:
        raise HTTPException(status_code=400, detail="A scheduled campaign needs its start time. Cancel the schedule first to turn it back into a draft.")
    c.start_at = start if start is not None else c.start_at
    await db.commit()
    await audit(db, request, action="phish.campaign.update", actor=user, target_type="phish_campaign", target_id=c.id)
    return ok(S._campaign_brief(c))


@phish_router.get("/campaigns/{campaign_id}")
async def get_campaign(campaign_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                       p: Principal = Depends(require(MOD, "read"))):
    """One campaign with its full configuration and current status."""
    c = await db.get(PhishCampaigns, campaign_id)
    if not c:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    return ok(S._campaign_brief(c))


@phish_router.delete("/campaigns/{campaign_id}")
async def delete_campaign(campaign_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Deletes a campaign that has not been launched (draft or scheduled) and its targets. A running or
    completed campaign is kept so its results survive. Needs write on awareness."""
    c = await db.get(PhishCampaigns, campaign_id)
    if not c:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    if c.status in ("running", "completed"):
        raise HTTPException(status_code=400, detail=f"A {c.status} campaign can't be deleted; its results are kept.")
    await db.execute(delete(PhishTargets).where(PhishTargets.campaign_id == campaign_id))
    await db.delete(c)
    await db.commit()
    await audit(db, request, action="phish.campaign.delete", actor=user, target_type="phish_campaign", target_id=campaign_id)
    return ok({"id": campaign_id, "deleted": True})


@phish_router.get("/campaigns/{campaign_id}/preview")
async def preview_campaign(campaign_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                           p: Principal = Depends(require(MOD, "read"))):
    """The rendered lure email for a sample recipient (merge fields filled, a demo token in the link). Lets an
    admin see exactly what will be sent before launching."""
    c = await db.get(PhishCampaigns, campaign_id)
    if not c or not c.template_id:
        raise HTTPException(status_code=404, detail="Campaign or its template not found.")
    template = await db.get(PhishTemplates, c.template_id)
    base = (await S.get_settings(db)).public_base_url or "https://radis.example"
    sample = PhishTargets(campaign_id=c.id, token="PREVIEW-TOKEN", email="sample@your-domain.com",
                          first_name="Sample", last_name="User", department="Finance")
    subject, html = S.render_email(template, sample, base)
    return ok({"from_name": template.from_name, "subject": subject, "html": html})


@phish_router.post("/campaigns/{campaign_id}/launch")
async def launch_campaign(campaign_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Launches a campaign now: re-verifies every recipient is inside the verified domains (refusing the whole run
    if any external address is present), snapshots the audience into tracked targets, plans when each e-mail goes
    out (spread and sending window, v9.23.0) and sends the ones that are due at once; the scheduler sends the rest
    at their time. Returns {targets, sent, failed, planned, remaining, errors}. Needs write on awareness."""
    c = await db.get(PhishCampaigns, campaign_id)
    if not c:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    if c.status in ("running", "completed"):
        raise HTTPException(status_code=400, detail=f"Campaign is already {c.status}.")
    built = await SC.start(db, c)
    if not built.get("ok"):
        raise HTTPException(status_code=400, detail=built.get("error"), headers=None)
    res = await S.send_campaign(db, campaign_id)
    await audit(db, request, action="phish.campaign.launch", actor=user, target_type="phish_campaign",
                target_id=campaign_id, outcome="failure" if res.get("error") or not res.get("sent") else "success",
                detail={"targets": built.get("count"), "sent": res.get("sent"), "failed": res.get("failed"),
                        "error": res.get("error") or ((res.get("errors") or [{}])[0].get("reason"))})
    if res.get("error"):
        # v9.22.1: nothing could be sent at all. Say why; the campaign stays running so "Send again" retries it.
        raise HTTPException(status_code=400, detail=f"Nothing was sent: {res['error']} The campaign is saved; fix this, open the campaign and press Send again.")
    return ok({"targets": built.get("count"), "first_at": built.get("first"), "last_at": built.get("last"), **res}, _send_summary(res))


class ScheduleBody(BaseModel):
    start_at: str


@phish_router.post("/campaigns/{campaign_id}/schedule")
async def schedule_campaign(campaign_id: int, body: ScheduleBody, request: Request, db: AsyncSession = Depends(get_async_db),
                            user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Schedules a draft campaign to start by itself at `start_at` (ISO date and time with offset; must be in the
    future). Nothing is sent now. At that time the scheduler makes the same checks a launch makes - including the
    refusal of any address outside the verified domains - and if one fails the campaign goes back to a draft with
    the reason on it (`last_error`). 400 when the campaign is incomplete or the time is not in the future. Needs
    write on awareness. Audited. v9.23.0."""
    c = await db.get(PhishCampaigns, campaign_id)
    if not c:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    if c.status not in ("draft", "scheduled"):
        raise HTTPException(status_code=400, detail=f"A {c.status} campaign can't be scheduled.")
    try:
        when = SC.parse_when(body.start_at)
    except SC.ScheduleError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if when is None or when <= datetime.now(UTC):
        raise HTTPException(status_code=400, detail="The start time must be in the future. To send now, use Launch.")
    for field, label in (("audience_id", "audience"), ("template_id", "template"), ("landing_page_id", "landing page"), ("account_id", "sending account")):
        if not getattr(c, field):
            raise HTTPException(status_code=400, detail=f"Campaign has no {label} set.")
    st = await S.get_settings(db)
    if st.require_approval and (c.approval_status or "none") != "approved":
        raise HTTPException(status_code=400, detail="This campaign needs approval before it can be scheduled. Request approval; another person approves it.")
    ready = await S.readiness(db)
    missing = [x for x in ready["checks"] if not x["ok"] and x["key"] != "audience"]
    if missing:
        raise HTTPException(status_code=400, detail=f"Not ready to schedule: {missing[0]['title']} - {missing[0]['fix']}")
    c.status, c.start_at, c.last_error = "scheduled", when, None
    await db.commit()
    await audit(db, request, action="phish.campaign.schedule", actor=user, target_type="phish_campaign", target_id=c.id,
                detail={"start_at": when.isoformat(), "schedule": SC.describe(c)})
    return ok(S._campaign_brief(c), f"Scheduled for {when:%d %b %Y %H:%M} UTC; {SC.describe(c)}.")


@phish_router.post("/campaigns/{campaign_id}/unschedule")
async def unschedule_campaign(campaign_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                              user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Turns a scheduled campaign back into a draft; it will not start by itself. 400 unless it is scheduled.
    Needs write on awareness. Audited. v9.23.0."""
    c = await db.get(PhishCampaigns, campaign_id)
    if not c:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    if c.status != "scheduled":
        raise HTTPException(status_code=400, detail="Only a scheduled campaign can be taken off the schedule.")
    c.status = "draft"
    await db.commit()
    await audit(db, request, action="phish.campaign.unschedule", actor=user, target_type="phish_campaign", target_id=c.id)
    return ok(S._campaign_brief(c), "Back to a draft. It will not start by itself.")


@phish_router.post("/campaigns/{campaign_id}/send")
async def send_more(campaign_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                    p: Principal = Depends(require(MOD, "write"))):
    """Sends again to the recipients of a campaign that have not been sent yet: still waiting, or refused by the
    mail provider earlier (also for a campaign an older version marked completed although nothing went out).
    Recipients already sent are never sent twice. Returns {sent, failed, remaining, errors [{reason, count}]};
    400 with the reason when nothing can be sent at all. Needs write on awareness."""
    c = await db.get(PhishCampaigns, campaign_id)
    if not c or c.status not in ("running", "completed"):
        raise HTTPException(status_code=400, detail="Campaign is not running.")
    if c.status == "completed":
        # a campaign an older version closed although its e-mails were refused: reopen it to send those
        unsent = (await db.execute(select(func.count(PhishTargets.id)).where(PhishTargets.campaign_id == campaign_id)
                                   .where(PhishTargets.status.in_(S.UNSENT)))).scalar() or 0
        if not unsent:
            raise HTTPException(status_code=400, detail="Every recipient of this campaign was already sent.")
        c.status, c.ended_at = "running", None
        await db.commit()
    res = await S.send_campaign(db, campaign_id)
    if res.get("error"):
        raise HTTPException(status_code=400, detail=f"Nothing was sent: {res['error']}")
    return ok(res, _send_summary(res))


def _send_summary(res: dict) -> str:
    """One sentence for the console: how many went out, how many were refused and the provider's main reason."""
    sent, failed = int(res.get("sent") or 0), int(res.get("failed") or 0)
    planned = int(res.get("planned") or 0)
    later = f" {planned} more go out at their planned time." if planned else ""
    if not failed:
        return f"{sent} e-mail(s) sent.{later}"
    why = ((res.get("errors") or [{}])[0].get("reason") or "the mail provider gave no reason")
    return (f"{sent} e-mail(s) sent, {failed} could not be sent. Reason: {why}"
            + (" Fix this, then press Send again." if not sent else " Press Send again to retry those.") + later)


class TestEmailBody(BaseModel):
    account_id: int
    template_id: int
    to: str = Field(..., max_length=320)


@phish_router.post("/test-email")
async def test_email(body: TestEmailBody, request: Request, db: AsyncSession = Depends(get_async_db),
                     user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Sends ONE simulated e-mail to one address inside the verified domains, exactly as a campaign would send it
    (same account, same template, same headers; subject prefixed [TEST]), to check the sending account, the
    delivery and the public base URL before a real campaign. The link in it opens a page that only says the link
    works; nothing is recorded and no campaign is created. 400 with the mail provider's own reason when the send
    is refused, or when the address is outside the verified domains. Needs write on awareness. Audited. v9.22.1."""
    to = (body.to or "").strip().lower()
    res = await S.send_test(db, body.account_id, body.template_id, to)
    await audit(db, request, action="phish.test_email", actor=user, target_type="phish_settings", target_id=1,
                outcome="failure" if res.get("error") else "success", detail={"to": to, "error": res.get("error")})
    if res.get("error"):
        raise HTTPException(status_code=400, detail=res["error"])
    return ok(res, f"Test e-mail sent to {to} from {res['from']}. If it does not arrive within a few minutes, look in Junk / Spam and in your mail security quarantine.")


@phish_router.post("/campaigns/{campaign_id}/cancel")
async def cancel_campaign(campaign_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Stops a running or scheduled campaign: no further emails are sent. Results collected so far are kept.
    Needs write on awareness."""
    c = await db.get(PhishCampaigns, campaign_id)
    if not c:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    if c.status not in ("running", "scheduled"):
        raise HTTPException(status_code=400, detail=f"A {c.status} campaign can't be cancelled.")
    c.status, c.ended_at = "cancelled", datetime.now(UTC)
    await db.commit()
    await audit(db, request, action="phish.campaign.cancel", actor=user, target_type="phish_campaign", target_id=campaign_id)
    return ok({"id": campaign_id, "status": "cancelled"})


@phish_router.get("/campaigns/{campaign_id}/results")
async def campaign_results(campaign_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                           p: Principal = Depends(require(MOD, "read"))):
    """The engagement funnel (sent, opened, clicked, submitted, reported) with rates, and the per-recipient
    table with each person's outcome. There is no column for a typed password — only whether a submit happened."""
    c = await db.get(PhishCampaigns, campaign_id)
    if not c:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    res = await S.results(db, campaign_id)
    res["schedule"] = {**(await SC.waiting(db, campaign_id)), "description": SC.describe(c)}
    return ok(res)


@phish_router.post("/campaigns/{campaign_id}/targets/{target_id}/report")
async def mark_reported(campaign_id: int, target_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Marks one recipient as having reported the simulation (for teams without the Report-Phishing add-in, an
    analyst records it here). Needs write on awareness."""
    t = await db.get(PhishTargets, target_id)
    if not t or t.campaign_id != campaign_id:
        raise HTTPException(status_code=404, detail="Target not found in this campaign.")
    if not t.reported:
        t.reported = True
        db.add(PhishEvents(campaign_id=campaign_id, target_id=target_id, kind="reported"))
        await db.commit()
    return ok({"id": target_id, "reported": True})


# ════════════════════════ PUBLIC (recipient-facing, no login) ════════════════
@phish_public_router.get("/o/{token}")
async def track_open(token: str, request: Request, db: AsyncSession = Depends(get_async_db)):
    """Open-tracking pixel. Records that the recipient's mail client loaded the image, then returns a 1x1
    transparent GIF. No authentication — this URL is embedded in the simulated email."""
    await S.record_open(db, token, _ip(request), request.headers.get("user-agent"))
    return Response(content=_PIXEL, media_type="image/gif",
                    headers={"Cache-Control": "no-store, no-cache, must-revalidate", "Pragma": "no-cache"})


@phish_public_router.get("/c/{token}")
async def track_click(token: str, request: Request, db: AsyncSession = Depends(get_async_db)):
    """The tracked link in the email. Records the click and serves the campaign's landing page — either the
    instant teachable page, or a generic placeholder sign-in whose submit never transmits the password."""
    if token == S.TEST_TOKEN:               # v9.22.1: the link of a test e-mail - proves the public base URL is reachable
        return HTMLResponse("<!doctype html><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
                            "<title>RADIS test link</title><body style='font-family:system-ui,sans-serif;max-width:520px;margin:12vh auto;padding:0 20px;line-height:1.5'>"
                            "<h2>The link works</h2><p>This is the test link of a RADIS phishing simulation. Recipients can reach this server, "
                            "so the links in a real campaign will open too. Nothing was recorded.</p></body>")
    t, landing, base = await S.landing_for(db, token)
    if not t or not landing:
        return HTMLResponse("<h3>This link has expired.</h3>", status_code=404)
    await S.record_click(db, token, _ip(request), request.headers.get("user-agent"))
    if landing.kind == "instant":
        await S._record(db, token, "trained")
    # v9.24.0: the person who clicked gets the lesson that fits, and the teachable page links to it
    lesson = await T.assign_for_target(db, t, "clicked")
    return HTMLResponse(S.render_landing(landing, t, base or "", T.link_of(base, lesson) if (lesson and base) else None))


@phish_public_router.post("/s/{token}")
async def track_submit(token: str, request: Request, db: AsyncSession = Depends(get_async_db)):
    """Called when a recipient submits the simulated sign-in form. It records ONLY that a submission happened
    and that the person was shown the lesson. The request body is never read: the typed password is discarded
    in the browser and there is nowhere here to store it. No authentication."""
    ok_rec = await S.record_submit(db, token, _ip(request), request.headers.get("user-agent"))
    if ok_rec:
        await S._record(db, token, "trained")
        t = await S._target_by_token(db, token)
        if t is not None:
            await T.assign_for_target(db, t, "submitted")          # v9.24.0 (the request body is still never read)
    return ok({"recorded": ok_rec})


@phish_public_router.get("/r/{token}")
async def track_report(token: str, request: Request, db: AsyncSession = Depends(get_async_db)):
    """Called when a recipient reports the email as phishing (e.g. via an organisation Report-Phishing button
    that points here). Records the report and shows a short thank-you page. No authentication."""
    done = await S.record_report(db, token, _ip(request), request.headers.get("user-agent"))
    if not done:
        return HTMLResponse("<h3>This link has expired.</h3>", status_code=404)
    return HTMLResponse("<div style='font-family:Arial;max-width:420px;margin:60px auto;text-align:center'>"
                        "<div style='font-size:40px'>✅</div><h2 style='color:#137333'>Thank you for reporting</h2>"
                        "<p style='color:#5f6368'>That was a RADIS security-awareness test — and reporting it is exactly "
                        "the right thing to do. Well spotted.</p></div>")


# ════════════════════════ recurring programmes (v9.23.0) ════════════════════════
class ProgramBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    audience_id: int
    template_ids: list[int] = Field(..., min_length=1, max_length=24)
    landing_page_id: int
    account_id: int
    every: str = "monthly"
    next_run_at: str
    spread_minutes: int = 0
    window_start: Optional[int] = None
    window_end: Optional[int] = None
    weekdays_only: bool = False
    timezone: str = "UTC"
    enabled: bool = True


def _program_view(p: PhishPrograms) -> dict:
    return {"id": p.id, "name": p.name, "audience_id": p.audience_id, "template_ids": list(p.template_ids or []),
            "landing_page_id": p.landing_page_id, "account_id": p.account_id, "every": p.every, "every_label": SC.EVERY.get(p.every, p.every),
            "next_run_at": p.next_run_at.isoformat() if p.next_run_at else None, "spread_minutes": p.spread_minutes or 0,
            "window_start": p.window_start, "window_end": p.window_end, "weekdays_only": bool(p.weekdays_only), "timezone": p.timezone or "UTC",
            "enabled": bool(p.enabled), "runs": p.runs or 0, "last_campaign_id": p.last_campaign_id,
            "last_run_at": p.last_run_at.isoformat() if p.last_run_at else None, "last_error": p.last_error,
            "schedule": SC.describe(p), "created_by": p.created_by}


async def _program_fields(db: AsyncSession, body: ProgramBody) -> dict:
    """Checked values of a programme body; 400 with the reason in words."""
    if body.every not in SC.EVERY:
        raise HTTPException(status_code=400, detail="Repeat must be weekly, monthly or quarterly.")
    try:
        when = SC.parse_when(body.next_run_at)
        sched = SC.clean(body.spread_minutes, body.window_start, body.window_end, body.weekdays_only, body.timezone)
    except SC.ScheduleError as e:
        raise HTTPException(status_code=400, detail=str(e)[:1].upper() + str(e)[1:] + ".")
    if when is None:
        raise HTTPException(status_code=400, detail="The first run needs a date and time.")
    if not await db.get(PhishAudiences, body.audience_id):
        raise HTTPException(status_code=400, detail="That audience does not exist.")
    if not await db.get(PhishLandingPages, body.landing_page_id):
        raise HTTPException(status_code=400, detail="That landing page does not exist.")
    for tid in body.template_ids:
        if not await db.get(PhishTemplates, tid):
            raise HTTPException(status_code=400, detail=f"Template {tid} does not exist.")
    acct = await db.get(ChannelAccount, body.account_id)
    if not acct or acct.channel_type not in S.EMAIL_CHANNELS:
        raise HTTPException(status_code=400, detail="The sending account must be a Gmail or Microsoft 365 e-mail account.")
    return {"name": body.name.strip(), "audience_id": body.audience_id, "template_ids": list(dict.fromkeys(body.template_ids)),
            "landing_page_id": body.landing_page_id, "account_id": body.account_id, "every": body.every, "next_run_at": when,
            "enabled": body.enabled, **sched}


@phish_router.get("/programs")
async def list_programs(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                        p: Principal = Depends(require(MOD, "read"))):
    """The recurring programmes: each creates and sends a campaign to its audience every week, month or quarter,
    rotating through its templates. Returns {programs [{id, name, every, next_run_at, schedule (in words), runs,
    last_campaign_id, last_run_at, last_error, enabled, ...}], scheduler {last_tick, last_error}}. v9.23.0."""
    rows = (await db.execute(select(PhishPrograms).order_by(PhishPrograms.enabled.desc(), PhishPrograms.next_run_at))).scalars().all()
    return ok({"programs": [_program_view(x) for x in rows], "scheduler": dict(SC.STATE)})


@phish_router.post("/programs")
async def create_program(body: ProgramBody, request: Request, db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Creates a recurring programme. Nothing is sent now: the first campaign starts at `next_run_at`, then every
    week / month / quarter. Every run makes the same checks a launch makes and refuses any address outside the
    verified domains. 400 with the reason for an unknown audience, template, landing page or sending account, or an
    unusable schedule. Needs write on awareness. Audited. v9.23.0."""
    prog = PhishPrograms(**(await _program_fields(db, body)), created_by=_who(user))
    db.add(prog)
    await db.commit()
    await db.refresh(prog)
    await audit(db, request, action="phish.program.create", actor=user, target_type="phish_program", target_id=prog.id,
                detail={"every": prog.every, "next_run_at": prog.next_run_at.isoformat()})
    return ok(_program_view(prog), f"Programme saved. First campaign: {prog.next_run_at:%d %b %Y %H:%M} UTC, then {SC.EVERY[prog.every]}.")


@phish_router.put("/programs/{program_id}")
async def update_program(program_id: int, body: ProgramBody, request: Request, db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Changes a programme (also pauses or resumes it with `enabled`). Campaigns it already created are not
    touched. Needs write on awareness. Audited. v9.23.0."""
    prog = await db.get(PhishPrograms, program_id)
    if not prog:
        raise HTTPException(status_code=404, detail="Programme not found.")
    for k, v in (await _program_fields(db, body)).items():
        setattr(prog, k, v)
    prog.updated_at = datetime.now(UTC)
    await db.commit()
    await audit(db, request, action="phish.program.update", actor=user, target_type="phish_program", target_id=prog.id,
                detail={"enabled": prog.enabled, "next_run_at": prog.next_run_at.isoformat()})
    return ok(_program_view(prog), "Programme saved." if prog.enabled else "Programme paused. It will not create campaigns until it is resumed.")


@phish_router.delete("/programs/{program_id}")
async def delete_program(program_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Deletes a programme. The campaigns it created and their results are kept. Needs write. Audited. v9.23.0."""
    prog = await db.get(PhishPrograms, program_id)
    if not prog:
        raise HTTPException(status_code=404, detail="Programme not found.")
    await db.delete(prog)
    await db.commit()
    await audit(db, request, action="phish.program.delete", actor=user, target_type="phish_program", target_id=program_id)
    return ok({"deleted": program_id}, "Programme deleted. Its past campaigns are kept.")


# ════════════════════════ reports and risk scoring (v9.23.0) ════════════════════
@phish_router.get("/reports")
async def reports(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                  p: Principal = Depends(require(MOD, "read"))):
    """The management view: {summary {score 0-100, level, distribution {high, medium, low}, click / submit / report
    rates, click_rate_change between the last two campaigns, repeat_clickers, reporters, method (how the score is
    calculated, in words)}, departments (riskiest first), trend (per campaign, oldest first), top_people (the 10
    highest scores)}. Only e-mails that were really sent count. v9.23.0."""
    rep = await R.build(db)
    return ok({"summary": rep["summary"], "departments": rep["departments"], "trend": rep["trend"],
               "top_people": [{k: v for k, v in x.items() if k != "history"} for x in rep["people"][:10]]})


@phish_router.get("/reports/people")
async def report_people(q: str = "", department: str = "", level: str = "", repeat: bool = False,
                        limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0),
                        db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                        p: Principal = Depends(require(MOD, "read"))):
    """The risk score of every person who was sent a simulation, highest first. Filters: q (name or e-mail),
    department, level (high | medium | low), repeat (clicked in two or more simulations). Returns {total, items
    [{email, name, department, score, level, change, simulations, clicked, submitted, reported, repeat_clicker,
    last_outcome, last_campaign, last_at, trend (points of the last six, oldest first)}], departments (for the
    filter)}. v9.23.0."""
    if level and level not in R.LEVELS:
        raise HTTPException(status_code=400, detail="level must be high, medium or low.")
    rep = await R.build(db)
    rows = R.filter_people(rep["people"], q, department, level, repeat)
    return ok({"total": len(rows), "items": [{k: v for k, v in x.items() if k != "history"} for x in rows[offset:offset + limit]],
               "departments": sorted({x["department"] for x in rep["people"]})})


@phish_router.get("/reports/person")
async def report_person(email: str, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                        p: Principal = Depends(require(MOD, "read"))):
    """One person's score and every simulation they were sent (campaign, date, what they did, points), oldest
    first. 404 when the address was never sent a simulation. v9.23.0."""
    rep = await R.build(db)
    key = (email or "").strip().lower()
    for x in rep["people"]:
        if x["email"] == key:
            return ok(x)
    raise HTTPException(status_code=404, detail="No simulation was sent to this address.")


EXPORTS = {"csv": ("text/csv; charset=utf-8", "csv"), "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx"),
           "pdf": ("application/pdf", "pdf")}


def _download(data: bytes, kind: str, name: str) -> Response:
    return Response(content=data, media_type=EXPORTS[kind][0],
                    headers={"Content-Disposition": f'attachment; filename="{name}.{EXPORTS[kind][1]}"', "Cache-Control": "no-store"})


@phish_router.get("/reports/export")
async def report_export(request: Request, format: str = "xlsx", q: str = "", department: str = "", level: str = "", repeat: bool = False,
                        db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                        p: Principal = Depends(require(MOD, "read"))):
    """Downloads the report. format=pdf: the executive report (summary, trend, departments, the 25 people to coach
    first, how the score is calculated). format=xlsx: an Excel workbook with the sheets Summary, People,
    Departments and Campaigns. format=csv: the people list, with the same filters as /reports/people. The files
    name individual employees: the download is audited. v9.23.0."""
    if format not in EXPORTS:
        raise HTTPException(status_code=400, detail="format must be pdf, xlsx or csv.")
    rep = await R.build(db)
    if format == "pdf":
        data = R.build_pdf(rep)
    elif format == "xlsx":
        data = R.workbook(rep)
    else:
        data = R.people_csv(rep, R.filter_people(rep["people"], q, department, level, repeat))
    await audit(db, request, action="phish.report.export", actor=user, target_type="phish_report", target_id=format,
                detail={"people": rep["summary"]["people"], "format": format})
    return _download(data, format, f"radis-phishing-report-{datetime.now(UTC):%Y%m%d}")


@phish_router.get("/campaigns/{campaign_id}/export")
async def campaign_export(campaign_id: int, request: Request, format: str = "xlsx", db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "read"))):
    """Downloads one campaign's per-recipient results (e-mail status, opened, clicked, would submit, reported,
    outcome, why an e-mail was not sent) as xlsx or csv. Audited. v9.23.0."""
    if format not in ("xlsx", "csv"):
        raise HTTPException(status_code=400, detail="format must be xlsx or csv.")
    c = await db.get(PhishCampaigns, campaign_id)
    if not c:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    rows = R.campaign_rows(await S.results(db, campaign_id))
    if format == "xlsx":
        from utils import xlsx_lite
        data = xlsx_lite.write({"Results": rows})
    else:
        data = R.to_csv(rows)
    await audit(db, request, action="phish.campaign.export", actor=user, target_type="phish_campaign", target_id=campaign_id,
                detail={"format": format, "rows": len(rows) - 1})
    return _download(data, format, f"radis-phishing-campaign-{campaign_id}")


# ════════════════════════ approval before sending (v9.24.0) ═════════════════════
class ApprovalBody(BaseModel):
    note: str = Field("", max_length=500)


def _complete(c: PhishCampaigns) -> Optional[str]:
    for field, label in (("audience_id", "audience"), ("template_id", "template"), ("landing_page_id", "landing page"), ("account_id", "sending account")):
        if not getattr(c, field):
            return label
    return None


@phish_router.post("/campaigns/{campaign_id}/request-approval")
async def request_approval(campaign_id: int, body: ApprovalBody, request: Request, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Asks for a campaign to be approved. It must be a complete draft (audience, template, landing page, sending
    account). Another person with write access then approves or rejects it; the person who asked cannot approve
    their own campaign. Any later edit clears the approval. Needs write on awareness. Audited. v9.24.0."""
    c = await db.get(PhishCampaigns, campaign_id)
    if not c:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    if c.status != "draft":
        raise HTTPException(status_code=400, detail=f"A {c.status} campaign cannot be sent for approval.")
    missing = _complete(c)
    if missing:
        raise HTTPException(status_code=400, detail=f"Campaign has no {missing} set.")
    c.approval_status, c.approval_requested_by, c.approval_requested_at = "pending", _who(user), datetime.now(UTC)
    c.approval_decided_by = c.approval_decided_at = None
    c.approval_note = (body.note or "").strip() or None
    await db.commit()
    await audit(db, request, action="phish.campaign.approval.request", actor=user, target_type="phish_campaign", target_id=c.id)
    return ok(S._campaign_brief(c), "Sent for approval. Another person with access to Phishing simulation has to approve it.")


async def _decide(campaign_id: int, approve: bool, body: ApprovalBody, request: Request, db: AsyncSession, user: dict) -> dict:
    c = await db.get(PhishCampaigns, campaign_id)
    if not c:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    if (c.approval_status or "none") != "pending":
        raise HTTPException(status_code=400, detail="This campaign is not waiting for approval.")
    me = _who(user)
    if approve and (c.approval_requested_by or "").strip().lower() == me.strip().lower():
        await audit(db, request, action="phish.campaign.approval.approve", actor=user, target_type="phish_campaign", target_id=c.id,
                    outcome="failure", detail={"reason": "own request"})
        raise HTTPException(status_code=403, detail="You asked for this approval, so you cannot give it. Another person has to approve the campaign.")
    if not approve and not (body.note or "").strip():
        raise HTTPException(status_code=400, detail="Say why the campaign is rejected, so its author knows what to change.")
    c.approval_status = "approved" if approve else "rejected"
    c.approval_decided_by, c.approval_decided_at = me, datetime.now(UTC)
    if (body.note or "").strip():
        c.approval_note = body.note.strip()
    await db.commit()
    await audit(db, request, action=f"phish.campaign.approval.{'approve' if approve else 'reject'}", actor=user, target_type="phish_campaign",
                target_id=c.id, detail={"requested_by": c.approval_requested_by, "note": c.approval_note})
    msg = "Approved. It can now be launched or scheduled." if approve else "Rejected. The author can change it and ask again."
    out = S._campaign_brief(c)
    if approve and c.program_id and c.status == "draft":
        # a recurring programme prepared this campaign and waited for this approval: send it now
        built = await SC.start(db, c)
        if built.get("ok"):
            res = await S.send_campaign(db, c.id)
            msg = "Approved. " + (f"Nothing was sent: {res['error']}" if res.get("error") else _send_summary(res))
        else:
            c.last_error = str(built.get("error"))[:500]
            await db.commit()
            msg = f"Approved, but the campaign could not start: {built.get('error')}"
        out = S._campaign_brief(c)
    return ok(out, msg)


@phish_router.post("/campaigns/{campaign_id}/approve")
async def approve_campaign(campaign_id: int, body: ApprovalBody, request: Request, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Approves a campaign that waits for approval. 403 for the person who asked for the approval (four eyes: it
    takes a second person). After approval the campaign can be launched or scheduled; a campaign prepared by a
    recurring programme is started and sent at once. Needs write on awareness. Audited. v9.24.0."""
    return await _decide(campaign_id, True, body, request, db, user)


@phish_router.post("/campaigns/{campaign_id}/reject")
async def reject_campaign(campaign_id: int, body: ApprovalBody, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Rejects a campaign that waits for approval; `note` (required) says why. Nothing is sent. The author can
    change it and ask again. Needs write on awareness. Audited. v9.24.0."""
    return await _decide(campaign_id, False, body, request, db, user)


# ════════════════════════ training and follow-up (v9.24.0) ══════════════════════
class LessonBody(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    topic: str = "general"
    summary: str = Field("", max_length=400)
    body_html: str = Field("", max_length=60_000)
    questions: list[dict] = Field(default_factory=list)
    minutes: int = Field(3, ge=1, le=60)


class AssignBody(BaseModel):
    email: str = Field(..., max_length=320)
    lesson_id: int
    account_id: Optional[int] = None


def _lesson_fields(body: LessonBody) -> dict:
    if body.topic not in T.TOPICS:
        raise HTTPException(status_code=400, detail=f"topic must be one of {', '.join(T.TOPICS)}.")
    try:
        qs = T.clean_questions(body.questions)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)[:1].upper() + str(e)[1:] + ".")
    return {"title": body.title.strip(), "topic": body.topic, "summary": body.summary.strip() or None, "body_html": body.body_html,
            "questions": qs, "minutes": body.minutes}


@phish_router.get("/training")
async def training(status: str = "", q: str = "", limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
                   db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                   p: Principal = Depends(require(MOD, "read"))):
    """Training at a glance: {summary {assigned, open, overdue, completed, completion_rate, people}, total, items
    [{id, email, name, department, lesson, reason clicked|submitted|manual, status open|overdue|completed,
    assigned_at, due_at, completed_at, score, attempts, reminders_sent, last_reminder_error, link}], lessons}.
    Filters: status, q (name or e-mail). v9.24.0."""
    if status and status not in ("open", "overdue", "completed"):
        raise HTTPException(status_code=400, detail="status must be open, overdue or completed.")
    return ok(await T.overview(db, status, q, limit, offset))


@phish_router.post("/training/assign")
async def training_assign(body: AssignBody, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Assigns a lesson to one person by hand. Only to an address inside the verified domains; 400 when the
    person already has this lesson open. `account_id` is the e-mail account reminders are sent from. Needs
    write on awareness. Audited. v9.24.0."""
    try:
        row = await T.assign_manual(db, body.email, body.lesson_id, body.account_id, _who(user))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)[:1].upper() + str(e)[1:] + ".")
    await audit(db, request, action="phish.training.assign", actor=user, target_type="phish_training", target_id=row.id,
                detail={"email": row.email, "lesson_id": row.lesson_id})
    base = (await S.get_settings(db)).public_base_url
    return ok({"id": row.id, "email": row.email, "link": T.link_of(base, row) if base else None},
              f"Lesson assigned to {row.email}." + ("" if base else " Set the public base URL in Settings so the lesson link opens."))


@phish_router.post("/training/{training_id}/remind")
async def training_remind(training_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Sends one reminder e-mail for an open lesson now. 400 with the mail provider's reason when it is refused,
    when the lesson is already completed, or when no sending account is known for it. Needs write. Audited. v9.24.0."""
    res = await T.remind_now(db, training_id)
    await audit(db, request, action="phish.training.remind", actor=user, target_type="phish_training", target_id=training_id,
                outcome="failure" if res.get("error") else "success", detail={"error": res.get("error")})
    if res.get("error"):
        raise HTTPException(status_code=400, detail=res["error"][:1].upper() + res["error"][1:])
    return ok(res, f"Reminder sent to {res['to']}.")


@phish_router.get("/lessons")
async def list_lessons(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                       p: Principal = Depends(require(MOD, "read"))):
    """The lesson library: four built-in lessons (read-only) and the organisation's own. {lessons [{id, title,
    topic credential|link|attachment|general, summary, minutes, builtin, questions_count, needed (right answers
    to pass)}]}. A clicker gets the organisation's own lesson for the topic if there is one. v9.24.0."""
    await T.ensure_lessons(db)
    rows = (await db.execute(select(PhishLessons).order_by(PhishLessons.builtin.desc(), PhishLessons.title))).scalars().all()
    return ok({"lessons": [T.lesson_view(x) for x in rows], "topics": list(T.TOPICS)})


@phish_router.get("/lessons/{lesson_id}")
async def get_lesson(lesson_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                     p: Principal = Depends(require(MOD, "read"))):
    """One lesson with its text and questions (the right answers included - this is the editor's view, not what
    a learner is sent). v9.24.0."""
    x = await db.get(PhishLessons, lesson_id)
    if not x:
        raise HTTPException(status_code=404, detail="Lesson not found.")
    return ok(T.lesson_view(x, full=True))


@phish_router.post("/lessons")
async def create_lesson(body: LessonBody, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Creates a lesson: title, topic, text (HTML) and 1-12 questions, each with 2-6 options and the index of the
    right one. 400 says which question is wrong and why. Needs write on awareness. Audited. v9.24.0."""
    x = PhishLessons(**_lesson_fields(body), builtin=False, created_by=_who(user))
    db.add(x)
    await db.commit()
    await db.refresh(x)
    await audit(db, request, action="phish.lesson.create", actor=user, target_type="phish_lesson", target_id=x.id)
    return ok(T.lesson_view(x, full=True), "Lesson saved.")


@phish_router.put("/lessons/{lesson_id}")
async def update_lesson(lesson_id: int, body: LessonBody, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Changes one of the organisation's own lessons. Built-in lessons are read-only (400). Needs write. Audited. v9.24.0."""
    x = await db.get(PhishLessons, lesson_id)
    if not x:
        raise HTTPException(status_code=404, detail="Lesson not found.")
    if x.builtin:
        raise HTTPException(status_code=400, detail="Built-in lessons cannot be changed. Create your own lesson for the same topic; it is then used instead.")
    for k, v in _lesson_fields(body).items():
        setattr(x, k, v)
    x.updated_at = datetime.now(UTC)
    await db.commit()
    await audit(db, request, action="phish.lesson.update", actor=user, target_type="phish_lesson", target_id=x.id)
    return ok(T.lesson_view(x, full=True), "Lesson saved.")


@phish_router.delete("/lessons/{lesson_id}")
async def delete_lesson(lesson_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token), p: Principal = Depends(require(MOD, "write"))):
    """Deletes one of the organisation's own lessons. 400 for a built-in lesson, and while somebody still has the
    lesson open (it would leave them with a dead link). Needs write on awareness. Audited. v9.24.0."""
    x = await db.get(PhishLessons, lesson_id)
    if not x:
        raise HTTPException(status_code=404, detail="Lesson not found.")
    if x.builtin:
        raise HTTPException(status_code=400, detail="Built-in lessons cannot be deleted.")
    open_n = (await db.execute(select(func.count(PhishTraining.id)).where(PhishTraining.lesson_id == lesson_id)
                               .where(PhishTraining.completed_at.is_(None)))).scalar() or 0
    if open_n:
        raise HTTPException(status_code=400, detail=f"{open_n} people still have this lesson open. It can be deleted when they have finished.")
    await db.delete(x)
    await db.commit()
    await audit(db, request, action="phish.lesson.delete", actor=user, target_type="phish_lesson", target_id=lesson_id)
    return ok({"deleted": lesson_id}, "Lesson deleted.")


@phish_router.post("/report-mailbox/check")
async def report_mailbox_check(request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                               p: Principal = Depends(require(MOD, "write"))):
    """Reads the report-phishing mailbox now and marks the simulations forwarded to it as reported. Returns
    {messages, reported, already, other (forwarded messages that are not a simulation), note}; 400 with the reason
    when no mailbox is set or Microsoft 365 refuses (the app needs the application permission Mail.Read). Also runs
    by itself every five minutes. Needs write on awareness. Audited. v9.24.0."""
    res = await RB.check(db)
    await audit(db, request, action="phish.report_mailbox.check", actor=user, target_type="phish_settings", target_id=1,
                outcome="success" if res.get("ok") else "failure", detail={k: res.get(k) for k in ("messages", "reported", "other", "error") if res.get(k) is not None})
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res["error"])
    return ok(res, res["note"])


# ── the lesson page (public: opened from the link on the teachable page or in a reminder) ──
class QuizBody(BaseModel):
    answers: list[Optional[int]] = Field(default_factory=list, max_length=24)


@phish_public_router.get("/t/{token}")
async def lesson_page(token: str, db: AsyncSession = Depends(get_async_db)):
    """The lesson assigned to one person, with its quiz. No authentication: the link is the key, like the tracked
    link. The right answers are not in the page; the quiz is graded by POST. v9.24.0."""
    t, lesson = await T.open_lesson(db, token)
    if not t or not lesson:
        return HTMLResponse("<h3>This lesson link is not valid any more.</h3>", status_code=404)
    base = (await S.get_settings(db)).public_base_url
    return HTMLResponse(T.render_lesson(t, lesson, base or ""))


@phish_public_router.post("/t/{token}")
async def lesson_submit(token: str, body: QuizBody, db: AsyncSession = Depends(get_async_db)):
    """Grades the quiz of a lesson: `answers` are the chosen option numbers, one per question. Returns {right, total,
    needed, score, passed, marks [{right, answer, why}]}; the lesson is completed when it is passed. Only option
    numbers are accepted - there is nothing else to send. No authentication. v9.24.0."""
    res = await T.submit_quiz(db, token, body.answers)
    if res is None:
        raise HTTPException(status_code=404, detail="This lesson link is not valid any more.")
    return ok(res)
