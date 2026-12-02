"""VAPT — built-in automated baseline assessment of the customer's own web applications.

Console (JWT; router registered with the login dependency):
    GET    /vapt/overview                      targets with authorisation state and last result, running scans, limits
    POST   /vapt/targets                       add a target URL (analyst+); auto-authorised when the WAF protects it
    GET    /vapt/targets/{id}                  one target: verification instructions, verification log, scan history
    DELETE /vapt/targets/{id}                  remove a target with its scans and findings (admin)
    POST   /vapt/targets/{id}/verify           check the HTTP token file / DNS TXT record / WAF match (analyst+)
    POST   /vapt/targets/{id}/authorisation    record a written authorisation (admin)
    POST   /vapt/scans                         start a scan in the background (analyst+, audited, rate-limited)
    GET    /vapt/scans                         scan history (optionally per target)
    GET    /vapt/scans/{id}                    progress, summary, findings and per-check pages of one scan
    GET    /vapt/screenshots/{id}              a screenshot PNG captured during a scan
    POST   /vapt/scans/{id}/cancel             stop a running scan (analyst+)
    GET    /vapt/scans/{id}/compare?with=      new / fixed / unchanged findings between two scans of a target
    GET    /vapt/scans/{id}/report             the report document (for the console's HTML view)
    GET    /vapt/scans/{id}/report.pdf         the PDF report with the company branding
    GET    /vapt/branding                      company name / logo state for reports
    GET    /vapt/branding/logo                 the logo PNG
    PUT    /vapt/branding                      save company name and logo (admin)
"""
from __future__ import annotations

import base64
import hashlib
import io
import re
import secrets
from datetime import date, datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_admin_token, verify_analyst_token, verify_token
from db.db import get_async_db
from models.vapt_model import (ReportBranding, VaptChecks, VaptFindings, VaptScans, VaptScreenshots, VaptTargets,
                               VaptVerifications)
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from vapt import authz
from vapt import report as R
from vapt.config import cfg
from vapt.pdf import build_pdf
from vapt.runner import ACTIVE, reconcile, runner

vapt_router = APIRouter(prefix="/vapt")

SCAN_ROLES = ("super_admin", "admin", "analyst")
ADMIN_ROLES = ("super_admin", "admin")
LOGO_MAX_BYTES = 1_000_000


def ok(data, message="ok"):
    return standard_success_response(data=data, message=message)


def _iso(d):
    return d.isoformat() if d else None


def _target_dict(t: VaptTargets, latest_written: Optional[VaptVerifications] = None,
                 last_scan: Optional[VaptScans] = None) -> dict:
    valid, why = authz.effective(t, latest_written)
    d = {"id": t.id, "base_url": t.base_url, "hostname": t.hostname, "label": t.label,
         "auth_method": t.auth_method, "auth_label": authz.METHOD_LABEL.get(t.auth_method, t.auth_method),
         "authorised": valid, "auth_reason": why, "authorised_at": _iso(t.authorised_at),
         "auth_expires_at": _iso(t.auth_expires_at), "created_by": t.created_by, "created_at": _iso(t.created_at),
         "last_scan_at": _iso(t.last_scan_at), "last_scan_id": t.last_scan_id, "waf_site_id": t.waf_site_id}
    if last_scan:
        d["last_scan"] = {"id": last_scan.id, "status": last_scan.status, "risk_score": last_scan.risk_score,
                          "risk_rating": last_scan.risk_rating, "counts": last_scan.counts,
                          "finished_at": _iso(last_scan.finished_at), "partial": last_scan.partial}
    return d


def _instructions(t: VaptTargets) -> dict:
    return {"token": t.verify_token,
            "http": {"url": authz.token_url(t.base_url, t.verify_token), "content": t.verify_token},
            "dns": {"name": f"_guardlynx-verify.{t.hostname}", "type": "TXT",
                    "value": f"{authz.TXT_PREFIX}{t.verify_token}",
                    "alternative": f"or the same TXT value on {t.hostname} itself"}}


def _scan_dict(s: VaptScans, brief: bool = False) -> dict:
    d = {"id": s.id, "target_id": s.target_id, "base_url": s.base_url, "hostname": s.hostname, "status": s.status,
         "partial": s.partial, "progress": s.progress, "step": s.step, "options": s.options,
         "requested_by": s.requested_by, "previous_scan_id": s.previous_scan_id, "risk_score": s.risk_score,
         "risk_rating": s.risk_rating, "counts": s.counts or {}, "error": s.error, "created_at": _iso(s.created_at),
         "started_at": _iso(s.started_at), "finished_at": _iso(s.finished_at)}
    if s.status == "running":
        live = runner.live_requests(s.id)
        if live is not None:
            d["requests"] = live
    elif s.summary:
        d["requests"] = (s.summary or {}).get("requests")
    if not brief:
        d["authorisation"] = s.authorisation
        d["resolved_ips"] = s.resolved_ips
        d["summary"] = s.summary
    return d


async def _latest_written(db: AsyncSession, target_id: int) -> Optional[VaptVerifications]:
    return (await db.execute(select(VaptVerifications).where(
        VaptVerifications.target_id == target_id, VaptVerifications.method == "written",
        VaptVerifications.status == "verified").order_by(VaptVerifications.id.desc()).limit(1))).scalars().first()


async def _get_target(db: AsyncSession, target_id: int) -> VaptTargets:
    t = await db.get(VaptTargets, target_id)
    if not t:
        raise HTTPException(status_code=404, detail="Target not found.")
    return t


async def _get_scan(db: AsyncSession, scan_id: int) -> VaptScans:
    s = await db.get(VaptScans, scan_id)
    if not s:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return s


# ── overview / targets ───────────────────────────────────────────────────────
@vapt_router.get("/overview")
async def overview(db: AsyncSession = Depends(get_async_db), claims: dict = Depends(verify_token)):
    """Returns every VAPT target with its current authorisation state (method, still valid or why not) and
    the risk score / severity counts of its last completed scan, the scans queued or running now, the
    configured limits (requests per second, per scan, duration cap, cooldown), the report branding state and
    what the caller may do (scan: analyst/admin; admin: authorisations, branding, deletes). Scans left
    running by a previous API process are marked interrupted first."""
    await reconcile(db)
    targets = (await db.execute(select(VaptTargets).order_by(VaptTargets.hostname))).scalars().all()
    last_ids = [t.last_scan_id for t in targets if t.last_scan_id]
    last = {s.id: s for s in (await db.execute(select(VaptScans).where(VaptScans.id.in_(last_ids)))).scalars()} \
        if last_ids else {}
    out = []
    for t in targets:
        lw = await _latest_written(db, t.id) if t.auth_method == "written" else None
        out.append(_target_dict(t, lw, last.get(t.last_scan_id)))
    running = (await db.execute(select(VaptScans).where(VaptScans.status.in_(ACTIVE))
                                .order_by(VaptScans.id))).scalars().all()
    b = await R.branding(db)
    role = claims.get("role")
    return ok({"targets": out, "running": [_scan_dict(s, brief=True) for s in running], "limits": cfg.public(),
               "branding": {"company_name": b["company_name"], "has_logo": b["has_logo"],
                            "updated_at": b["updated_at"], "updated_by": b["updated_by"]},
               "you": {"role": role, "can_scan": role in SCAN_ROLES, "is_admin": role in ADMIN_ROLES}},
              "vapt overview")


class TargetIn(BaseModel):
    url: str = Field(..., max_length=500)
    label: Optional[str] = Field(None, max_length=160)


@vapt_router.post("/targets")
async def add_target(body: TargetIn, request: Request, db: AsyncSession = Depends(get_async_db),
                     claims: dict = Depends(verify_analyst_token)):
    """Adds a web application to assess (analyst or admin). The URL is normalised (https:// assumed when no
    scheme is given; credentials, query and fragment removed) and a random verification token is created.
    When the hostname is a site or proxied host in this console's WAF the target is authorised at once
    (method waf); otherwise the response carries the token-file and DNS TXT instructions. Raises 422 for an
    invalid URL and 409 when the URL is already a target. Writes a vapt.target.create audit entry."""
    try:
        base, host = authz.normalize_url(body.url)
    except authz.TargetError as e:
        raise HTTPException(status_code=422, detail=str(e))
    if (await db.execute(select(VaptTargets).where(VaptTargets.base_url == base))).scalars().first():
        raise HTTPException(status_code=409, detail=f"{base} is already a target.")
    t = VaptTargets(base_url=base, hostname=host, label=(body.label or "").strip() or None,
                    verify_token=secrets.token_hex(16), created_by=claims.get("email"), auth_method="none",
                    authorised=False)
    db.add(t)
    await db.flush()
    m = await authz.waf_match(db, host)
    if m:
        now = datetime.now(timezone.utc)
        t.auth_method, t.authorised, t.authorised_at = "waf", True, now
        t.waf_site_id, t.waf_host_id = m.get("site_id"), m.get("host_id")
        db.add(VaptVerifications(target_id=t.id, method="waf", status="verified", recorded_by=claims.get("email"),
                                 detail=f"{host} is a {'WAF site' if m['source'] == 'waf_sites' else 'proxied host'} "
                                        f"in this console ({m.get('name')})"))
    await db.commit()
    await audit(db, request, action="vapt.target.create", actor=claims, target_type="vapt_target", target_id=t.id,
                detail={"url": base, "auth_method": t.auth_method})
    return ok({**_target_dict(t), "instructions": _instructions(t)}, "target added")


@vapt_router.get("/targets/{target_id}")
async def get_target(target_id: int, db: AsyncSession = Depends(get_async_db)):
    """Returns one target with its authorisation state, the token-file / DNS TXT verification
    instructions, every verification and written authorisation recorded for it (newest first) and its
    scan history (newest first, 100 at most). Raises 404 for an unknown target."""
    await reconcile(db)
    t = await _get_target(db, target_id)
    vs = (await db.execute(select(VaptVerifications).where(VaptVerifications.target_id == t.id)
                           .order_by(VaptVerifications.id.desc()).limit(50))).scalars().all()
    scans = (await db.execute(select(VaptScans).where(VaptScans.target_id == t.id)
                              .order_by(VaptScans.id.desc()).limit(100))).scalars().all()
    lw = next((v for v in vs if v.method == "written" and v.status == "verified"), None)
    return ok({**_target_dict(t, lw, next((s for s in scans if s.id == t.last_scan_id), None)),
               "instructions": _instructions(t),
               "verifications": [{"id": v.id, "method": v.method, "status": v.status, "detail": v.detail,
                                  "authoriser_name": v.authoriser_name, "reference": v.reference,
                                  "authorised_on": _iso(v.authorised_on), "valid_until": _iso(v.valid_until),
                                  "scope_note": v.scope_note, "recorded_by": v.recorded_by,
                                  "created_at": _iso(v.created_at)} for v in vs],
               "scans": [_scan_dict(s, brief=True) for s in scans]}, "vapt target")


@vapt_router.delete("/targets/{target_id}")
async def delete_target(target_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                        claims: dict = Depends(verify_admin_token)):
    """Deletes a target together with its verifications, scans and findings (admin only). Raises 404 for
    an unknown target and 409 while one of its scans is running. Writes a vapt.target.delete audit entry
    with the number of scans removed."""
    t = await _get_target(db, target_id)
    if (await db.execute(select(func.count()).select_from(VaptScans).where(
            VaptScans.target_id == t.id, VaptScans.status.in_(ACTIVE)))).scalar():
        raise HTTPException(status_code=409, detail="A scan of this target is running; cancel it first.")
    n = (await db.execute(select(func.count()).select_from(VaptScans).where(VaptScans.target_id == t.id))).scalar()
    scan_ids = (await db.execute(select(VaptScans.id).where(VaptScans.target_id == t.id))).scalars().all()
    if scan_ids:
        await db.execute(delete(VaptChecks).where(VaptChecks.scan_id.in_(scan_ids)))
        await db.execute(delete(VaptScreenshots).where(VaptScreenshots.scan_id.in_(scan_ids)))
    await db.execute(delete(VaptFindings).where(VaptFindings.target_id == t.id))
    await db.execute(delete(VaptScans).where(VaptScans.target_id == t.id))
    await db.execute(delete(VaptVerifications).where(VaptVerifications.target_id == t.id))
    url = t.base_url
    await db.delete(t)
    await db.commit()
    await audit(db, request, action="vapt.target.delete", actor=claims, target_type="vapt_target",
                target_id=target_id, detail={"url": url, "scans_removed": n})
    return ok({"deleted": target_id, "scans_removed": n}, "target deleted")


class VerifyIn(BaseModel):
    method: str = Field(..., pattern="^(http_token|dns_txt|waf)$")


@vapt_router.post("/targets/{target_id}/verify")
async def verify_target(target_id: int, body: VerifyIn, request: Request, db: AsyncSession = Depends(get_async_db),
                        claims: dict = Depends(verify_analyst_token)):
    """Checks ownership of a target now (analyst or admin): http_token fetches
    /.well-known/guardlynx-verify-<token>.txt from the target host (content must equal the token), dns_txt
    looks for TXT "guardlynx-verify=<token>" on _guardlynx-verify.<host> or the host, waf re-checks that
    the hostname is a WAF site or proxied host in this console. Success authorises the target (token and DNS
    proofs stay valid for VAPT_VERIFY_TTL_DAYS); every attempt is stored with what was checked and is
    audited as vapt.target.verify. Returns the verification result and the updated target."""
    t = await _get_target(db, target_id)
    now = datetime.now(timezone.utc)
    m = None
    if body.method == "waf":
        m = await authz.waf_match(db, t.hostname)
        good, detail = bool(m), (f"{t.hostname} is protected by this console's WAF ({m.get('name')})" if m else
                                 f"{t.hostname} is not a WAF site or proxied host in this console")
    elif body.method == "http_token":
        good, detail = await authz.check_http_token(t.base_url, t.verify_token)
    else:
        good, detail = await authz.check_dns_txt(t.hostname, t.verify_token)
    v = VaptVerifications(target_id=t.id, method=body.method, status="verified" if good else "failed",
                          detail=detail[:2000], recorded_by=claims.get("email"))
    db.add(v)
    if good:
        t.auth_method, t.authorised, t.authorised_at = body.method, True, now
        t.auth_expires_at = authz.ttl_expiry(now) if body.method in ("http_token", "dns_txt") else None
        if body.method == "waf" and m:
            t.waf_site_id, t.waf_host_id = m.get("site_id"), m.get("host_id")
    await db.commit()
    await audit(db, request, action="vapt.target.verify", actor=claims, target_type="vapt_target", target_id=t.id,
                outcome="success" if good else "failure", detail={"method": body.method, "detail": detail[:500]})
    return ok({"verified": good, "detail": detail, "target": _target_dict(t)},
              "verified" if good else "verification failed")


class WrittenIn(BaseModel):
    authoriser_name: str = Field(..., min_length=2, max_length=200)
    reference: str = Field(..., min_length=1, max_length=200)
    authorised_on: date
    valid_until: Optional[date] = None
    scope_note: Optional[str] = Field(None, max_length=2000)


@vapt_router.post("/targets/{target_id}/authorisation")
async def record_written(target_id: int, body: WrittenIn, request: Request, db: AsyncSession = Depends(get_async_db),
                         claims: dict = Depends(verify_admin_token)):
    """Records a written authorisation for a target (admin only): who authorised the assessment, the
    document or ticket reference, the date it was given, an optional end of validity and a scope note.
    These details are stored and printed on every report of the target. Raises 422 when the authorisation
    date is in the future or valid_until is before it. Audited as vapt.target.authorise."""
    t = await _get_target(db, target_id)
    today = datetime.now(timezone.utc).date()
    if body.authorised_on > today:
        raise HTTPException(status_code=422, detail="The authorisation date cannot be in the future.")
    if body.valid_until and body.valid_until < body.authorised_on:
        raise HTTPException(status_code=422, detail="'Valid until' is before the authorisation date.")
    if body.valid_until and body.valid_until < today:
        raise HTTPException(status_code=422, detail="This authorisation has already expired.")
    v = VaptVerifications(target_id=t.id, method="written", status="verified",
                          detail=f"Written authorisation by {body.authoriser_name} (ref. {body.reference})",
                          authoriser_name=body.authoriser_name.strip(), reference=body.reference.strip(),
                          authorised_on=body.authorised_on, valid_until=body.valid_until,
                          scope_note=(body.scope_note or "").strip() or None, recorded_by=claims.get("email"))
    db.add(v)
    now = datetime.now(timezone.utc)
    t.auth_method, t.authorised, t.authorised_at = "written", True, now
    t.auth_expires_at = authz.written_expiry(body.valid_until)
    await db.commit()
    await audit(db, request, action="vapt.target.authorise", actor=claims, target_type="vapt_target",
                target_id=t.id, detail={"authoriser": v.authoriser_name, "reference": v.reference,
                                        "authorised_on": body.authorised_on.isoformat(),
                                        "valid_until": body.valid_until.isoformat() if body.valid_until else None})
    return ok({"target": _target_dict(t, v)}, "written authorisation recorded")


# ── scans ────────────────────────────────────────────────────────────────────
class ScanIn(BaseModel):
    target_id: int
    port_scan: bool = False
    max_duration_s: Optional[int] = Field(None, ge=60, le=3600)


@vapt_router.post("/scans", status_code=202)
async def start_scan(body: ScanIn, request: Request, db: AsyncSession = Depends(get_async_db),
                     claims: dict = Depends(verify_analyst_token)):
    """Starts a background scan of an authorised target (analyst or admin) and returns it at once with
    status queued; poll GET /vapt/scans/{id} for progress. The authorisation is re-checked (WAF match still
    present, token/DNS proof not older than VAPT_VERIFY_TTL_DAYS, written authorisation not expired) and the
    hostname is resolved: loopback/link-local addresses are refused and private addresses need the waf or
    written method. One scan per target at a time (409) and VAPT_SCAN_COOLDOWN_SECONDS between scans of the
    same target (429). Requests are capped at VAPT_MAX_RPS per second and VAPT_MAX_REQUESTS per scan;
    duration at VAPT_MAX_SCAN_SECONDS. port_scan adds a connect-only check of 20 common TCP ports. The
    authorisation snapshot is stored with the scan and a vapt.scan.start audit entry records who scanned what."""
    t = await _get_target(db, body.target_id)
    lw = await _latest_written(db, t.id) if t.auth_method == "written" else None
    if t.auth_method == "waf" and not await authz.waf_match(db, t.hostname):
        t.authorised = False
        await db.commit()
    valid, why = authz.effective(t, lw)
    if not valid:
        await audit(db, request, action="vapt.scan.start", actor=claims, target_type="vapt_target", target_id=t.id,
                    outcome="failure", detail={"url": t.base_url, "reason": why})
        raise HTTPException(status_code=403, detail=why)
    ips = await authz.resolve(t.hostname)
    allowed, reason = authz.address_policy(ips, t.auth_method)
    if not allowed:
        await audit(db, request, action="vapt.scan.start", actor=claims, target_type="vapt_target", target_id=t.id,
                    outcome="failure", detail={"url": t.base_url, "reason": reason, "resolved": ips})
        raise HTTPException(status_code=403, detail=reason)
    await reconcile(db)
    if (await db.execute(select(VaptScans.id).where(VaptScans.target_id == t.id,
                                                    VaptScans.status.in_(ACTIVE)))).scalars().first():
        raise HTTPException(status_code=409, detail="A scan of this target is already queued or running.")
    last = (await db.execute(select(VaptScans.created_at).where(VaptScans.target_id == t.id)
                             .order_by(VaptScans.id.desc()).limit(1))).scalar()
    if last and cfg.cooldown_seconds:
        wait = cfg.cooldown_seconds - (datetime.now(timezone.utc) - last).total_seconds()
        if wait > 0:
            raise HTTPException(status_code=429, detail=f"This target was scanned moments ago; wait {int(wait) + 1} s.",
                                headers={"Retry-After": str(int(wait) + 1)})
    snap = {"method": t.auth_method, "label": authz.METHOD_LABEL.get(t.auth_method), "verified_at": _iso(t.authorised_at),
            "detail": None}
    lastv = (await db.execute(select(VaptVerifications).where(
        VaptVerifications.target_id == t.id, VaptVerifications.method == t.auth_method,
        VaptVerifications.status == "verified").order_by(VaptVerifications.id.desc()).limit(1))).scalars().first()
    if lastv:
        snap["detail"] = lastv.detail
    if lw:
        snap["written"] = {"authoriser_name": lw.authoriser_name, "reference": lw.reference,
                           "authorised_on": _iso(lw.authorised_on), "valid_until": _iso(lw.valid_until),
                           "scope_note": lw.scope_note, "recorded_by": lw.recorded_by}
    opts = {"port_scan": bool(body.port_scan),
            "max_duration_s": min(body.max_duration_s or cfg.max_scan_seconds, cfg.max_scan_seconds)}
    s = VaptScans(target_id=t.id, base_url=t.base_url, hostname=t.hostname, status="queued", options=opts,
                  authorisation=snap, resolved_ips=ips, requested_by=claims.get("email"),
                  requested_by_id=claims.get("id"), step="Queued")
    db.add(s)
    await db.commit()
    runner.start(s.id)
    await audit(db, request, action="vapt.scan.start", actor=claims, target_type="vapt_target", target_id=t.id,
                detail={"scan_id": s.id, "url": t.base_url, "auth_method": t.auth_method, "resolved": ips,
                        "options": opts})
    return ok(_scan_dict(s), "scan started")


@vapt_router.get("/scans")
async def list_scans(target_id: Optional[int] = None, limit: int = Query(100, ge=1, le=500),
                     db: AsyncSession = Depends(get_async_db)):
    """Returns scan history newest first (all targets, or one with target_id): status, progress, risk
    score and rating, severity counts, who started it and when. Scans left running by a previous API
    process are marked interrupted first."""
    await reconcile(db)
    q = select(VaptScans).order_by(VaptScans.id.desc()).limit(limit)
    if target_id:
        q = q.where(VaptScans.target_id == target_id)
    return ok([_scan_dict(s, brief=True) for s in (await db.execute(q)).scalars().all()], "vapt scans")


@vapt_router.get("/scans/{scan_id}")
async def get_scan(scan_id: int, db: AsyncSession = Depends(get_async_db)):
    """Returns one scan — status, progress percentage and current step, live request count while running,
    authorisation snapshot, resolved addresses, technical summary — with its findings sorted by severity
    (each with OWASP category, evidence, impact, remediation snippets, references and new/unchanged versus
    the previous scan) and, once finished, one record per check ('test page'): what it tests, result, targets
    probed, the captured requests/responses (secrets redacted) and the ids of its screenshots
    (GET /vapt/screenshots/{id}). Raises 404 for an unknown scan."""
    await reconcile(db)
    s = await _get_scan(db, scan_id)
    rows = (await db.execute(select(VaptFindings).where(VaptFindings.scan_id == s.id))).scalars().all()
    findings = R.sort_findings([R.finding_dict(f) for f in rows])
    checks = await R.check_pages(db, s.id, findings) if s.status not in ACTIVE else []
    return ok({**_scan_dict(s), "findings": findings, "checks": checks}, "vapt scan")


@vapt_router.get("/screenshots/{shot_id}")
async def get_screenshot(shot_id: int, db: AsyncSession = Depends(get_async_db)):
    """Returns a screenshot (image/png) that the headless browser took of a target page during a scan,
    as listed on the scan's check records. Raises 404 for an unknown id."""
    sh = await db.get(VaptScreenshots, shot_id)
    if not sh:
        raise HTTPException(status_code=404, detail="Screenshot not found.")
    return Response(content=sh.png, media_type="image/png",
                    headers={"Cache-Control": "private, max-age=3600", "X-Content-Type-Options": "nosniff",
                             "Content-Disposition": f'inline; filename="vapt-scan{sh.scan_id}-{sh.check_id}-{sh.id}.png"'})


@vapt_router.post("/scans/{scan_id}/cancel")
async def cancel_scan(scan_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                      claims: dict = Depends(verify_analyst_token)):
    """Stops a queued or running scan (analyst or admin); findings collected so far are kept and the scan
    is marked cancelled (partial). Raises 404 for an unknown scan and 409 when it is not running. Audited as
    vapt.scan.cancel."""
    s = await _get_scan(db, scan_id)
    if s.status not in ACTIVE or not runner.cancel(scan_id):
        raise HTTPException(status_code=409, detail="This scan is not running.")
    await audit(db, request, action="vapt.scan.cancel", actor=claims, target_type="vapt_scan", target_id=scan_id,
                detail={"url": s.base_url})
    return ok({"id": scan_id, "cancelling": True}, "cancelling")


@vapt_router.get("/scans/{scan_id}/compare")
async def compare(scan_id: int, with_id: Optional[int] = Query(None, alias="with"),
                  db: AsyncSession = Depends(get_async_db)):
    """Compares two scans of the same target by stable finding keys: new (in this scan only), fixed (in the
    other scan only) and unchanged, with severity counts of both. `with` defaults to the scan's previous
    completed scan. Raises 404 when there is nothing to compare and 422 for scans of different targets."""
    s = await _get_scan(db, scan_id)
    other_id = with_id or s.previous_scan_id
    if not other_id:
        raise HTTPException(status_code=404, detail="There is no earlier completed scan of this target to compare with.")
    o = await _get_scan(db, other_id)
    if o.target_id != s.target_id:
        raise HTTPException(status_code=422, detail="Both scans must be of the same target.")
    cur = [R.finding_dict(f) for f in (await db.execute(select(VaptFindings).where(VaptFindings.scan_id == s.id)))
           .scalars().all()]
    old = [R.finding_dict(f) for f in (await db.execute(select(VaptFindings).where(VaptFindings.scan_id == o.id)))
           .scalars().all()]
    ck, ok_ = {f["key"] for f in cur}, {f["key"] for f in old}
    slim = lambda f: {k: f[k] for k in ("id", "key", "title", "severity", "owasp", "location", "check")}  # noqa: E731
    return ok({"scan": _scan_dict(s, brief=True), "other": _scan_dict(o, brief=True),
               "new": R.sort_findings([slim(f) for f in cur if f["key"] not in ok_]),
               "fixed": R.sort_findings([slim(f) for f in old if f["key"] not in ck]),
               "unchanged": R.sort_findings([slim(f) for f in cur if f["key"] in ok_])}, "vapt compare")


@vapt_router.get("/scans/{scan_id}/report")
async def report_json(scan_id: int, db: AsyncSession = Depends(get_async_db), claims: dict = Depends(verify_token)):
    """Returns the report document of a finished scan — company branding, target, scope and authorisation,
    executive summary with risk score and counts by severity, methodology with every check's status and the
    severity rubric, findings, fixed-since-previous and technical appendix — as rendered by the console's HTML
    view (the PDF uses the same document). Raises 404 for an unknown scan and 409 while it is still running."""
    s = await _get_scan(db, scan_id)
    if s.status in ACTIVE:
        raise HTTPException(status_code=409, detail="The scan is still running.")
    return ok(await R.build(db, s, claims.get("email")), "vapt report")


@vapt_router.get("/scans/{scan_id}/report.pdf")
async def report_pdf(scan_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                     claims: dict = Depends(verify_token)):
    """Streams the PDF report of a finished scan: cover page with the company logo (or the company name as
    a wordmark when no logo is uploaded), table of contents, executive summary, scope and authorisation,
    methodology, one page per check with the snapshot of its requests/responses and screenshots, findings
    detail with evidence and remediation snippets, and a technical appendix. Raises 404 for an unknown scan
    and 409 while it is still running. Audited as vapt.report.download."""
    s = await _get_scan(db, scan_id)
    if s.status in ACTIVE:
        raise HTTPException(status_code=409, detail="The scan is still running.")
    rep = await R.build(db, s, claims.get("email"))
    b = await R.branding(db)
    shots = {sh.id: sh.png for sh in (await db.execute(
        select(VaptScreenshots).where(VaptScreenshots.scan_id == s.id))).scalars().all()}
    pdf = build_pdf(rep, b["logo_png"], shots)
    await audit(db, request, action="vapt.report.download", actor=claims, target_type="vapt_scan", target_id=s.id,
                detail={"url": s.base_url})
    name = re.sub(r"[^A-Za-z0-9.-]+", "_", s.hostname)
    fn = f"VAPT_{name}_scan{s.id}_{(s.finished_at or s.created_at):%Y%m%d}.pdf"
    return StreamingResponse(io.BytesIO(pdf), media_type="application/pdf",
                             headers={"Content-Disposition": f'attachment; filename="{fn}"'})


# ── branding ─────────────────────────────────────────────────────────────────
@vapt_router.get("/branding")
async def get_branding(db: AsyncSession = Depends(get_async_db)):
    """Returns the company name and whether a logo is uploaded for VAPT reports (default company name
    'allatone', no logo — the name is then drawn as a wordmark), with who changed it last and when."""
    b = await R.branding(db)
    return ok({k: b[k] for k in ("company_name", "has_logo", "updated_at", "updated_by", "logo_width",
                                 "logo_height")}, "branding")


@vapt_router.get("/branding/logo")
async def get_logo(db: AsyncSession = Depends(get_async_db)):
    """Returns the uploaded report logo as image/png. Raises 404 when no logo is uploaded."""
    b = await db.get(ReportBranding, 1)
    if not b or not b.logo_png:
        raise HTTPException(status_code=404, detail="No logo uploaded.")
    return Response(content=b.logo_png, media_type="image/png",
                    headers={"Cache-Control": "private, max-age=60", "X-Content-Type-Options": "nosniff"})


class BrandingIn(BaseModel):
    company_name: str = Field(..., min_length=1, max_length=160)
    # data:image/png;base64,… = replace, "" = remove, null/absent = keep the current logo
    logo: Optional[str] = None


def _decode_png(data_url: str) -> tuple[bytes, int, int]:
    m = re.match(r"^data:image/(png|svg\+xml);base64,(.+)$", data_url.strip(), re.S)
    if not m:
        raise HTTPException(status_code=422, detail="The logo must be a PNG data URL (data:image/png;base64,…).")
    if m.group(1) != "png":
        raise HTTPException(status_code=415, detail="SVG logos are converted to PNG by the console before upload; "
                                                    "send image/png.")
    try:
        raw = base64.b64decode(m.group(2), validate=True)
    except ValueError:
        raise HTTPException(status_code=422, detail="The logo is not valid base64.")
    if len(raw) > LOGO_MAX_BYTES:
        raise HTTPException(status_code=413, detail="The logo is larger than 1 MB.")
    from PIL import Image
    try:
        im = Image.open(io.BytesIO(raw))
        if im.format != "PNG":
            raise ValueError("not a PNG")
        im.verify()
        w, h = Image.open(io.BytesIO(raw)).size
    except Exception:  # noqa: BLE001
        raise HTTPException(status_code=422, detail="The logo is not a valid PNG image.")
    if w < 16 or h < 16 or w > 4000 or h > 4000:
        raise HTTPException(status_code=422, detail="The logo must be between 16 and 4000 pixels on each side.")
    return raw, w, h


@vapt_router.put("/branding")
async def put_branding(body: BrandingIn, request: Request, db: AsyncSession = Depends(get_async_db),
                       claims: dict = Depends(verify_admin_token)):
    """Saves the report branding (admin only): the company name and, optionally, the logo as a PNG data URL
    (≤ 1 MB, 16–4000 px; the console converts SVG uploads to PNG). logo "" removes the logo (reports fall back
    to the wordmark), null keeps the current one. Raises 422 for an invalid image, 413 when too large and 415
    for non-PNG data. Audited as vapt.branding.update."""
    b = await db.get(ReportBranding, 1)
    if not b:
        b = ReportBranding(id=1, company_name="allatone")
        db.add(b)
    b.company_name = body.company_name.strip()
    change = "kept"
    if body.logo == "":
        b.logo_png = b.logo_sha256 = b.logo_width = b.logo_height = None
        change = "removed"
    elif body.logo:
        raw, w, h = _decode_png(body.logo)
        b.logo_png, b.logo_width, b.logo_height = raw, w, h
        b.logo_sha256 = hashlib.sha256(raw).hexdigest()
        change = "replaced"
    b.updated_by = claims.get("email")
    b.updated_at = datetime.now(timezone.utc)
    await db.commit()
    await audit(db, request, action="vapt.branding.update", actor=claims, target_type="branding", target_id=1,
                detail={"company_name": b.company_name, "logo": change, "logo_sha256": b.logo_sha256})
    return ok({"company_name": b.company_name, "has_logo": bool(b.logo_png), "updated_at": _iso(b.updated_at),
               "updated_by": b.updated_by, "logo_width": b.logo_width, "logo_height": b.logo_height},
              "branding saved")

