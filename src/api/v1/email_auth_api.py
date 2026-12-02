"""v9.25.0 - E-mail authentication API: SPF, DKIM and DMARC of your sending domains, DMARC aggregate reports,
the sending report and the placement test.

Read (any signed-in role):
  GET  /email/auth/domains                    monitored domains with their last check and 30-day report totals
  GET  /email/auth/domains/{id}               one domain: the check, next steps, report totals, trend, sources, delivery
  GET  /email/auth/reports                    stored reports
  GET  /email/auth/settings                   the reports mailbox and its last read
  GET  /email/auth/tests/{id}                 a placement test (looks for the test mail)
Write (admin or analyst; audited):
  POST /email/auth/domains, PUT /email/auth/domains/{id}, POST /email/auth/domains/{id}/check
  POST /email/auth/reports/upload
  POST /email/auth/domains/{id}/tests
Admin only:
  DELETE /email/auth/domains/{id}, PUT /email/auth/settings, POST /email/auth/mailbox/check
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_admin_token, verify_analyst_token, verify_token
from db.db import get_async_db
from email_security import authservice as S
from email_security import domainauth as A
from models.email_model import DmarcReports, EmailAuthDomains, EmailAuthTests, EmailConnectors
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

email_auth_router = APIRouter(prefix="/email/auth")
MAX_UPLOAD = 25 * 1024 * 1024
MAX_FILES = 200
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _ok(data, message="ok"):
    return standard_success_response(data=data, message=message)


def _iso(v):
    return v.isoformat() if isinstance(v, datetime) else v


def _brief(d: EmailAuthDomains, traffic: Optional[dict] = None) -> dict:
    r = d.result or {}
    return {"id": d.id, "domain": d.domain, "dkim_selectors": list(d.dkim_selectors or []), "score": d.score, "grade": d.grade,
            "stage": d.stage, "stage_label": r.get("stage_label"), "protected": bool(r.get("protected")),
            "spf": (r.get("spf") or {}).get("status"), "dkim": (r.get("dkim") or {}).get("status"), "dmarc": (r.get("dmarc") or {}).get("status"),
            "policy": (r.get("dmarc") or {}).get("policy"), "resolvable": r.get("resolvable", True), "issues": len([i for i in r.get("issues", []) if i["level"] != "info"]),
            "next_step": (r.get("steps") or [{}])[0].get("title"), "checked_at": _iso(d.checked_at), "changed_at": _iso(d.changed_at),
            "traffic": traffic}


async def _domain(db, domain_id: int) -> EmailAuthDomains:
    d = await db.get(EmailAuthDomains, domain_id)
    if d is None:
        raise HTTPException(status_code=404, detail="Domain not found.")
    return d


class DomainIn(BaseModel):
    domain: str = Field(..., max_length=255)
    dkim_selectors: list[str] = Field(default_factory=list, max_length=20)


class SelectorsIn(BaseModel):
    dkim_selectors: list[str] = Field(default_factory=list, max_length=20)


class SettingsIn(BaseModel):
    connector_id: Optional[int] = None
    mailbox: str = Field("", max_length=320)


class TestIn(BaseModel):
    connector_id: int
    mailbox: str = Field(..., max_length=320)


# ─────────────────────────────── domains ─────────────────────────────────────
@email_auth_router.get("/domains")
async def list_domains(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Lists the monitored sending domains with their last SPF / DKIM / DMARC check (grade, enforcement stage,
    number of open issues, the next step) and the totals of the last 30 days of DMARC reports."""
    rows = (await db.execute(select(EmailAuthDomains).order_by(EmailAuthDomains.domain))).scalars().all()
    return _ok({"domains": [_brief(d, await S.summary(db, d.id, 30)) for d in rows], "stages": A.STAGES})


@email_auth_router.post("/domains")
async def add_domain(body: DomainIn, request: Request, db: AsyncSession = Depends(get_async_db),
                     user: dict = Depends(verify_analyst_token)):
    """Adds a sending domain and checks it at once: reads its SPF, DKIM and DMARC records from public DNS and
    stores the result. Optional DKIM selector names are checked in addition to the usual ones. 422 when the
    value is not a domain name, 409 when it is already monitored. Audited."""
    name = A.clean_domain(body.domain)
    if not name:
        raise HTTPException(status_code=422, detail="Enter a domain name such as yourcompany.com (the part after @ in your e-mail addresses).")
    if (await db.execute(select(EmailAuthDomains.id).where(EmailAuthDomains.domain == name))).first():
        raise HTTPException(status_code=409, detail=f"{name} is already monitored.")
    if (await db.execute(select(func.count(EmailAuthDomains.id)))).scalar() >= 200:
        raise HTTPException(status_code=400, detail="200 domains are monitored already. Delete one you no longer need first.")
    d = EmailAuthDomains(domain=name, dkim_selectors=A.clean_selectors(body.dkim_selectors), created_by=user.get("email"))
    db.add(d)
    await db.flush()
    res = await S.run_check(db, d)
    if res.get("resolvable") is False:
        await db.rollback()
        raise HTTPException(status_code=422, detail=f"{name} was not found in public DNS. Check the spelling. If it is right, the RADIS server cannot reach a working DNS resolver.")
    await db.commit()
    await audit(db, request, actor=user, action="email.auth.domain.add", target_type="email_auth_domain", target_id=d.id, detail={"domain": name})
    return _ok(_brief(d), f"{name} added and checked.")


@email_auth_router.put("/domains/{domain_id}")
async def update_domain(domain_id: int, body: SelectorsIn, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_analyst_token)):
    """Replaces the DKIM selector names RADIS checks for the domain and checks the domain again. Audited."""
    d = await _domain(db, domain_id)
    d.dkim_selectors = A.clean_selectors(body.dkim_selectors)
    await S.run_check(db, d)
    await db.commit()
    await audit(db, request, actor=user, action="email.auth.domain.update", target_type="email_auth_domain", target_id=d.id,
                detail={"domain": d.domain, "dkim_selectors": d.dkim_selectors})
    return _ok(_brief(d), "Selectors saved and the domain checked again.")


@email_auth_router.post("/domains/{domain_id}/check")
async def check_domain_now(domain_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_analyst_token)):
    """Reads the domain's SPF, DKIM and DMARC records from public DNS now and stores the result. DNS changes can
    take up to their TTL (often an hour) to be visible."""
    d = await _domain(db, domain_id)
    await S.run_check(db, d)
    await db.commit()
    return _ok(_brief(d), f"{d.domain} checked.")


@email_auth_router.get("/domains/{domain_id}")
async def get_domain(domain_id: int, days: int = Query(30, ge=1, le=365), db: AsyncSession = Depends(get_async_db),
                     user: dict = Depends(verify_token)):
    """Everything about one domain: the full check (records, issues, next steps with the exact DNS record to
    publish), and from the DMARC reports of the last `days` days the totals, the daily trend, the sending
    addresses (busiest first) and the sending report (delivered / spam / refused per receiving provider, plus
    your own mail server's outbound log when a mail-server connector feeds RADIS)."""
    d = await _domain(db, domain_id)
    return _ok({**_brief(d), "check": d.result, "days": days, "summary": await S.summary(db, d.id, days), "trend": await S.trend(db, d.id, days),
                **await S.sources(db, d.id, d.domain, days), "delivery": await S.delivery(db, d.id, d.domain, days)})


@email_auth_router.delete("/domains/{domain_id}")
async def delete_domain(domain_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_admin_token)):
    """Stops monitoring a domain and deletes its stored DMARC reports and placement tests. Nothing is changed in
    DNS. Admin only; audited."""
    d = await _domain(db, domain_id)
    name = d.domain
    await S.delete_domain(db, d)
    await db.commit()
    await audit(db, request, actor=user, action="email.auth.domain.delete", target_type="email_auth_domain", target_id=domain_id, detail={"domain": name})
    return _ok({"id": domain_id}, f"{name} removed with its reports.")


# ─────────────────────────────── reports ─────────────────────────────────────
@email_auth_router.post("/reports/upload")
async def upload_reports(request: Request, files: list[UploadFile] = File(...), db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_analyst_token)):
    """Stores DMARC aggregate reports from uploaded files (.xml, .xml.gz or .zip, up to 200 files of 25 MB).
    A report is stored only if its domain (or a parent of it) is monitored here; a report already stored is
    counted as a duplicate. Returns the outcome per file. Audited."""
    if len(files) > MAX_FILES:
        raise HTTPException(status_code=400, detail=f"Upload at most {MAX_FILES} files at a time.")
    monitored = await S.monitored_domains(db)
    if not monitored:
        raise HTTPException(status_code=400, detail="Add your domain first; a report is stored under the domain it is about.")
    results = []
    for f in files:
        data = await f.read(MAX_UPLOAD + 1)
        if len(data) > MAX_UPLOAD:
            results.append({"file": f.filename, "state": "error", "error": "larger than 25 MB"})
            continue
        results += await S.import_file(db, f.filename or "report", data, "upload", user.get("email") or "", monitored)
    counts = {k: sum(1 for r in results if r["state"] == k) for k in ("imported", "duplicate", "skipped", "error")}
    for did in {monitored[m] for m in monitored}:
        if counts["imported"]:
            d = await db.get(EmailAuthDomains, did)
            if d and d.result:                      # refresh the next steps: they depend on the reported pass rate
                d.result = {**d.result, "steps": A.build_steps(d.domain, d.result["spf"], d.result["dkim"], d.result["dmarc"],
                                                               (await S.get_settings(db)).mailbox or "", await S.summary(db, d.id, 30))}
    await db.commit()
    await audit(db, request, actor=user, action="email.auth.reports.upload", target_type="dmarc_report", detail=counts)
    msg = f"{counts['imported']} report(s) stored"
    msg += f", {counts['duplicate']} already stored" if counts["duplicate"] else ""
    msg += f", {counts['skipped']} for a domain not monitored here" if counts["skipped"] else ""
    msg += f", {counts['error']} could not be read" if counts["error"] else ""
    return _ok({"results": results, **counts}, msg + ".")


@email_auth_router.get("/reports")
async def list_reports(domain_id: Optional[int] = None, limit: int = Query(100, ge=1, le=500),
                       db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Lists stored DMARC aggregate reports, newest period first: who sent it, for which domain and period, how
    many messages it covers and how many passed DMARC."""
    q = select(DmarcReports).order_by(DmarcReports.begin_at.desc()).limit(limit)
    if domain_id:
        q = q.where(DmarcReports.domain_id == domain_id)
    rows = (await db.execute(q)).scalars().all()
    return _ok({"reports": [{"id": r.id, "domain": r.domain, "receiver": r.org, "report_id": r.report_id, "begin_at": _iso(r.begin_at),
                             "end_at": _iso(r.end_at), "messages": int(r.messages or 0), "passed": int(r.passed or 0),
                             "policy": r.policy, "source": r.source, "created_at": _iso(r.created_at)} for r in rows]})


# ─────────────────────────────── reports mailbox ─────────────────────────────
async def _settings_view(db) -> dict:
    st = await S.get_settings(db)
    conns = (await db.execute(select(EmailConnectors).where(EmailConnectors.kind.in_(("m365", "gmail"))).order_by(EmailConnectors.name))).scalars().all()
    return {"connector_id": st.connector_id, "mailbox": st.mailbox or "", "last_check_at": _iso(st.last_check_at), "last_ok_at": _iso(st.last_ok_at),
            "last_error": st.last_error, "last_note": st.last_note,
            "connectors": [{"id": c.id, "name": c.name, "kind": c.kind, "enabled": c.enabled,
                            "mailboxes": [m for m in ((c.config or {}).get("mailboxes") or []) if m][:50]} for c in conns]}


@email_auth_router.get("/settings")
async def get_auth_settings(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The reports mailbox (the address DMARC reports arrive at, read through a Microsoft 365 mail connector),
    the outcome of its last read, and the mail connectors that can be chosen."""
    data = await _settings_view(db)
    await db.commit()
    return _ok(data)


@email_auth_router.put("/settings")
async def put_auth_settings(body: SettingsIn, request: Request, db: AsyncSession = Depends(get_async_db),
                            user: dict = Depends(verify_admin_token)):
    """Sets or clears the reports mailbox. RADIS then reads new DMARC reports from its inbox every hour. Needs a
    Microsoft 365 mail connector whose app may read that mailbox. Send an empty mailbox to switch it off.
    Admin only; audited."""
    st = await S.get_settings(db)
    mailbox = body.mailbox.strip().lower()
    if mailbox or body.connector_id:
        if not _EMAIL.match(mailbox):
            raise HTTPException(status_code=422, detail="Enter the full address of the reports mailbox, for example dmarc-reports@yourcompany.com.")
        c = await db.get(EmailConnectors, body.connector_id) if body.connector_id else None
        if c is None or c.kind != "m365":
            raise HTTPException(status_code=422, detail="Choose a Microsoft 365 mail connector. Reading reports from Google Workspace is not supported yet; upload those reports instead.")
        if (st.connector_id, st.mailbox) != (c.id, mailbox):
            st.last_ok_at = st.last_error = st.last_note = None
        st.connector_id, st.mailbox = c.id, mailbox
    else:
        st.connector_id = st.mailbox = st.last_ok_at = st.last_error = st.last_note = None
    await db.commit()
    await audit(db, request, actor=user, action="email.auth.settings.update", target_type="email_auth_settings", target_id=1,
                detail={"mailbox": mailbox or None, "connector_id": st.connector_id})
    return _ok(await _settings_view(db), "Reports mailbox saved." if mailbox else "Reports mailbox switched off.")


@email_auth_router.post("/mailbox/check")
async def check_mailbox(request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_admin_token)):
    """Reads the reports mailbox now instead of waiting for the hourly pass and stores the new reports. Returns
    how many report e-mails were read and what happened to the reports in them; 400 with Microsoft's reason
    when the mailbox cannot be read. Admin only."""
    out = await S.fetch_mailbox(db, user=user.get("email") or "")
    await db.commit()
    if not out["ok"]:
        raise HTTPException(status_code=400, detail=out.get("error") or "The mailbox could not be read.")
    st = await S.get_settings(db)
    return _ok({**out, "settings": await _settings_view(db)}, st.last_note or "Mailbox read.")


# ─────────────────────────────── placement test ──────────────────────────────
def _test_view(t: EmailAuthTests, found: Optional[dict] = None) -> dict:
    return {"id": t.id, "code": t.code, "mailbox": t.mailbox, "created_at": _iso(t.created_at), "found_at": _iso(t.found_at),
            "result": t.result, "error": (found or {}).get("error") or t.last_error}


@email_auth_router.post("/domains/{domain_id}/tests")
async def start_placement_test(domain_id: int, body: TestIn, request: Request, db: AsyncSession = Depends(get_async_db),
                               user: dict = Depends(verify_analyst_token)):
    """Starts a placement test: returns a code. A person then sends one ordinary e-mail from the domain, with
    the code in the subject, to the given mailbox (one that a Microsoft 365 or Google Workspace mail connector
    can read). RADIS sends nothing itself. GET /email/auth/tests/{id} then reports where the mail landed."""
    d = await _domain(db, domain_id)
    mailbox = body.mailbox.strip().lower()
    if not _EMAIL.match(mailbox):
        raise HTTPException(status_code=422, detail="Enter the full address of the mailbox the test mail will be sent to.")
    c = await db.get(EmailConnectors, body.connector_id)
    if c is None or c.kind not in ("m365", "gmail"):
        raise HTTPException(status_code=422, detail="Choose a Microsoft 365 or Google Workspace mail connector that can read that mailbox.")
    t = await S.start_test(db, d, c.id, mailbox, user.get("email") or "")
    await db.commit()
    await audit(db, request, actor=user, action="email.auth.test.start", target_type="email_auth_domain", target_id=d.id, detail={"mailbox": mailbox, "code": t.code})
    return _ok(_test_view(t), "Test started. Send the e-mail, then check.")


@email_auth_router.get("/tests/{test_id}")
async def get_placement_test(test_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Looks for the test mail of a placement test in the target mailbox's inbox and junk folder. When found,
    the result says inbox or junk and what the receiving provider decided about SPF, DKIM and DMARC; until then
    `result` is null (and `error` holds the provider's reason when the mailbox could not be read)."""
    t = await db.get(EmailAuthTests, test_id)
    if t is None:
        raise HTTPException(status_code=404, detail="Test not found.")
    found = await S.check_test(db, t)
    await db.commit()
    return _ok(_test_view(t, found))


@email_auth_router.get("/domains/{domain_id}/tests")
async def list_placement_tests(domain_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The last ten placement tests of a domain with their stored results (does not search the mailbox)."""
    rows = (await db.execute(select(EmailAuthTests).where(EmailAuthTests.domain_id == domain_id).order_by(EmailAuthTests.id.desc()).limit(10))).scalars().all()
    return _ok({"tests": [_test_view(t) for t in rows]})
