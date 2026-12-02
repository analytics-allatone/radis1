"""WAF TLS certificates.

GET    /waf/certificates                    list (?site_id=)
POST   /waf/certificates/upload             PEM cert + key (+ chain, passphrase)
POST   /waf/certificates/self-signed        for internal / test sites
POST   /waf/certificates/acme               Let's Encrypt (prod/staging) or any ACME CA
POST   /waf/certificates/{id}/verify-dns    dns-01: TXT published → validate & issue
POST   /waf/certificates/{id}/retry         re-run a failed ACME order
POST   /waf/certificates/{id}/renew         issue a successor now
POST   /waf/certificates/{id}/activate      make it the site's certificate
PATCH  /waf/certificates/{id}               name / auto_renew
DELETE /waf/certificates/{id}
GET    /waf/certificates/{id}/download      public parts only (cert|chain|fullchain)
GET    /waf/acme/preflight?domain=          will HTTP-01 reach us?

Private keys are encrypted with CRED_ENC_KEY and never leave the server
through this API (the gateway reads them over its own authenticated sync).
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import secrets
import socket
from datetime import datetime, timedelta, timezone
from typing import Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from db.db import get_async_db
from models.waf_model import WafCertificates, WafSites, AcmeChallenges
from schemas.v1.standard_schema import standard_success_response
from waf_engine import cert_manager as M
from waf_engine import certs as C

waf_certs_router = APIRouter(prefix="/waf")


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can manage TLS certificates")


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


async def _site(db, site_id: Optional[int]) -> Optional[WafSites]:
    if site_id is None:
        return None
    s = await db.get(WafSites, site_id)
    if not s:
        raise HTTPException(404, "site not found")
    return s


async def _cert(db, cert_id: int) -> WafCertificates:
    c = await db.get(WafCertificates, cert_id)
    if not c:
        raise HTTPException(404, "certificate not found")
    return c


async def _out(db, c: WafCertificates) -> dict:
    return M.serialize(c, await db.get(WafSites, c.site_id) if c.site_id else None)


def _clean_domains(domains: list[str]) -> list[str]:
    out = []
    for d in domains:
        d = d.strip().lower().rstrip(".")
        if d.startswith("http://") or d.startswith("https://"):
            d = d.split("://", 1)[1].split("/", 1)[0]
        if d and d not in out:
            out.append(d)
    if not out:
        raise HTTPException(400, "at least one domain is required")
    for d in out:
        label = d[2:] if d.startswith("*.") else d
        if "*" in label or "." not in label or len(d) > 253:
            raise HTTPException(400, f"'{d}' is not a valid domain name")
    return out


# ── read ─────────────────────────────────────────────────────────────────
@waf_certs_router.get("/certificates")
async def list_certs(site_id: Optional[int] = Query(None), db: AsyncSession = Depends(get_async_db)):
    """Lists TLS certificates with their site, newest first per site; site_id narrows
    the list to one site."""
    q = select(WafCertificates).order_by(WafCertificates.site_id, WafCertificates.id.desc())
    if site_id is not None:
        q = q.where(WafCertificates.site_id == site_id)
    rows = (await db.execute(q)).scalars().all()
    sites = {s.id: s for s in (await db.execute(select(WafSites))).scalars().all()}
    return standard_success_response(
        data=[M.serialize(c, sites.get(c.site_id)) for c in rows], message="certificates")


@waf_certs_router.get("/certificates/{cert_id}")
async def get_cert(cert_id: int, db: AsyncSession = Depends(get_async_db)):
    """Returns one certificate with its site details. Raises 404 when the certificate is
    unknown."""
    return standard_success_response(data=await _out(db, await _cert(db, cert_id)), message="certificate")


@waf_certs_router.get("/certificates/{cert_id}/download", response_class=PlainTextResponse)
async def download(cert_id: int, part: str = Query("fullchain", pattern="^(cert|chain|fullchain)$"),
                   db: AsyncSession = Depends(get_async_db)):
    """Downloads a certificate's public parts as PEM; part selects cert, chain or
    fullchain (default). Raises 404 when the certificate is unknown or not issued
    yet. Private keys are never returned."""
    c = await _cert(db, cert_id)
    if not c.cert_pem:
        raise HTTPException(404, "no certificate issued yet")
    body = {"cert": c.cert_pem, "chain": c.chain_pem or "", "fullchain": c.cert_pem + (c.chain_pem or "")}[part]
    fname = f"{(c.domains or ['certificate'])[0].replace('*', 'wildcard')}-{part}.pem"
    return PlainTextResponse(body, headers={"Content-Disposition": f'attachment; filename="{fname}"'})


# ── upload / self-signed ─────────────────────────────────────────────────
MAX_UPLOAD = 256 * 1024


class UploadReq(BaseModel):
    """Either separate parts (certificate + private key + CA bundle) or one
    PFX/PKCS#12. Each part as pasted text (*_pem) or a file (*_b64, base64 of
    the raw file — PEM, DER .cer/.crt/.der, .p7b bundle). dry_run checks only."""
    site_id: Optional[int] = None
    name: Optional[str] = Field(None, max_length=160)
    cert_pem: Optional[str] = None
    key_pem: Optional[str] = None
    chain_pem: Optional[str] = None
    cert_b64: Optional[str] = None
    key_b64: Optional[str] = None
    chain_b64: Optional[str] = None
    pfx_b64: Optional[str] = None
    passphrase: Optional[str] = Field(None, max_length=512)
    activate: bool = True
    dry_run: bool = False


def _part(text: Optional[str], b64: Optional[str], what: str) -> bytes:
    if b64:
        try:
            raw = base64.b64decode(b64, validate=True)
        except (ValueError, binascii.Error):
            raise HTTPException(400, f"{what}: file could not be read")
    else:
        raw = (text or "").encode()
    if len(raw) > MAX_UPLOAD:
        raise HTTPException(413, f"{what}: file is larger than {MAX_UPLOAD // 1024} KB")
    return raw


@waf_certs_router.post("/certificates/upload", status_code=201)
async def upload(req: UploadReq, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Validates an uploaded certificate, private key and CA bundle (PEM, DER, PKCS#7 or
    PFX) and stores it with the key encrypted; with dry_run only the check result is
    returned, and activate (default) makes it the site's live certificate. Raises 400
    on invalid material, 404 for an unknown site and 413 for files over 256 KB."""
    _admin(user)
    site = await _site(db, req.site_id)
    host = site.hostname if site else None
    chain = _part(req.chain_pem, req.chain_b64, "CA bundle")
    try:
        if req.pfx_b64:
            m = C.validate_pfx(_part(None, req.pfx_b64, "PFX/P12"), req.passphrase, chain, hostname=host)
        else:
            cert = _part(req.cert_pem, req.cert_b64, "certificate")
            key = _part(req.key_pem, req.key_b64, "private key")
            if not cert.strip():
                raise C.CertError("add the certificate file (or paste its PEM)")
            m = C.validate_bundle(cert, key, chain, req.passphrase, hostname=host)
    except C.CertError as e:
        raise HTTPException(400, str(e))
    meta = m["meta"]
    check = {"subject": meta["subject"], "issuer": meta["issuer"], "domains": meta["domains"],
             "not_before": meta["not_before"].isoformat(), "not_after": meta["not_after"].isoformat(),
             "days_left": (meta["not_after"] - datetime.now(timezone.utc)).days,
             "key_type": meta["key_type"], "fingerprint_sha256": meta["fingerprint_sha256"],
             "self_signed": meta["self_signed"], "chain": m["chain"], "warnings": m["warnings"],
             "covers_site": host, "key_matches": True}
    if req.dry_run:
        return standard_success_response(data={"check": check}, message="certificate, key and CA bundle check out")
    row = WafCertificates(site_id=req.site_id, name=req.name or meta["subject"] or "uploaded",
                          source="upload", created_by=_who(user))
    M.apply_material(row, m)
    db.add(row)
    await db.flush()
    if req.activate:
        await M.activate(db, row)
    else:
        row.status = "inactive"
    await db.commit()
    return standard_success_response(data={**await _out(db, row), "warnings": m["warnings"], "check": check},
                                     message="certificate uploaded" + (" and active" if req.activate else ""))


class SelfSignedReq(BaseModel):
    site_id: Optional[int] = None
    domains: list[str] = Field(default_factory=list)
    days: int = Field(365, ge=1, le=3650)
    key_type: str = Field("ec256", pattern="^(ec256|rsa2048|rsa4096)$")


@waf_certs_router.post("/certificates/self-signed", status_code=201)
async def self_signed(req: SelfSignedReq, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_token)):
    """Generates a self-signed certificate for the given domains (or the site's
    hostname), stores it and makes it the site's active certificate. Raises 404 for
    an unknown site and 400 on invalid domains."""
    _admin(user)
    site = await _site(db, req.site_id)
    domains = _clean_domains(req.domains or ([site.hostname] if site else []))
    cert, key = C.self_signed(domains, req.days, req.key_type)
    m = C.validate_bundle(cert, key)
    row = WafCertificates(site_id=req.site_id, name=f"self-signed {domains[0]}", source="self-signed",
                          created_by=_who(user))
    M.apply_material(row, m)
    db.add(row)
    await db.flush()
    await M.activate(db, row)
    await db.commit()
    return standard_success_response(data=await _out(db, row), message="self-signed certificate created")


# ── ACME / Let's Encrypt ─────────────────────────────────────────────────
class AcmeReq(BaseModel):
    site_id: Optional[int] = None
    domains: list[str] = Field(default_factory=list)
    email: str = Field(min_length=3, max_length=255)
    directory: str = Field("letsencrypt", description="letsencrypt | letsencrypt-staging | https://… (any ACME CA)")
    challenge: str = Field("http-01", pattern="^(http-01|dns-01)$")
    auto_renew: bool = True


@waf_certs_router.post("/certificates/acme", status_code=202)
async def acme_issue(req: AcmeReq, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Creates a pending ACME (Let's Encrypt or any https:// directory) order for the
    domains and starts issuance in the background, reusing an existing ACME account
    for the same CA and e-mail. Raises 400 for wildcards with http-01, an invalid
    directory or e-mail, and 404 for an unknown site."""
    _admin(user)
    site = await _site(db, req.site_id)
    domains = _clean_domains(req.domains or ([site.hostname] if site else []))
    if req.challenge == "http-01" and any(d.startswith("*.") for d in domains):
        raise HTTPException(400, "wildcard names can only be validated with dns-01")
    if req.directory not in M.DIRECTORIES and not req.directory.startswith("https://"):
        raise HTTPException(400, "directory must be letsencrypt, letsencrypt-staging or an https:// ACME directory URL")
    if "@" not in req.email:
        raise HTTPException(400, "a contact e-mail is required (expiry notices from the CA go there)")
    row = WafCertificates(site_id=req.site_id, name=f"{'Let’s Encrypt' if 'letsencrypt' in req.directory else 'ACME'} {domains[0]}",
                          source="letsencrypt", status="pending", domains=domains, auto_renew=req.auto_renew,
                          acme_directory=req.directory, acme_email=req.email.strip(),
                          acme_challenge=req.challenge, created_by=_who(user))
    # reuse the ACME account already registered for this CA + e-mail
    prev = (await db.execute(select(WafCertificates).where(
        WafCertificates.acme_directory == req.directory, WafCertificates.acme_email == row.acme_email,
        WafCertificates.acme_account_url.is_not(None)).order_by(WafCertificates.id.desc()))).scalars().first()
    if prev:
        row.acme_account_key_enc, row.acme_account_url = prev.acme_account_key_enc, prev.acme_account_url
    db.add(row)
    await db.commit()
    await db.refresh(row)
    asyncio.create_task(M.run_issue(row.id))
    return standard_success_response(data=await _out(db, row),
                                     message="issuance started" if req.challenge == "http-01"
                                     else "order created — publish the TXT records, then press Verify")


@waf_certs_router.post("/certificates/{cert_id}/verify-dns", status_code=202)
async def verify_dns(cert_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Starts dns-01 validation for a certificate whose TXT records have been published.
    Raises 404 when the certificate is unknown and 409 when it is not awaiting DNS."""
    _admin(user)
    c = await _cert(db, cert_id)
    if c.status != "awaiting_dns":
        raise HTTPException(409, f"certificate is {c.status}, not awaiting DNS")
    c.status = "pending"
    c.last_error = None
    await db.commit()
    asyncio.create_task(M.run_verify_dns(cert_id))
    return standard_success_response(data=await _out(db, c), message="validating DNS records")


@waf_certs_router.post("/certificates/{cert_id}/retry", status_code=202)
async def retry(cert_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Re-runs a failed or stalled ACME order from scratch in the background. Raises 404
    when the certificate is unknown and 409 when it is not an ACME certificate in
    failed or awaiting_dns state."""
    _admin(user)
    c = await _cert(db, cert_id)
    if c.source != "letsencrypt" or c.status not in ("failed", "awaiting_dns"):
        raise HTTPException(409, "only failed or stalled ACME certificates can be retried")
    c.status, c.last_error, c.acme_order_url, c.dns_records = "pending", None, None, None
    await db.commit()
    asyncio.create_task(M.run_issue(cert_id))
    return standard_success_response(data=await _out(db, c), message="issuance restarted")


@waf_certs_router.post("/certificates/{cert_id}/renew", status_code=202)
async def renew_now(cert_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Creates a successor ACME certificate with the same names, account and challenge
    type and starts issuing it. Raises 404 when the certificate is unknown and 409
    when it is not an ACME certificate."""
    _admin(user)
    c = await _cert(db, cert_id)
    if c.source != "letsencrypt":
        raise HTTPException(409, "only ACME certificates renew automatically — upload a new one instead")
    new = await M.renew(db, c, user=_who(user))
    return standard_success_response(data=await _out(db, new), message="renewal started")


@waf_certs_router.post("/certificates/{cert_id}/activate")
async def activate(cert_id: int, site_id: Optional[int] = Query(None), db: AsyncSession = Depends(get_async_db),
                   user: dict = Depends(verify_token)):
    """Makes a certificate the live one for its site (earlier active ones become
    replaced), optionally binding it to site_id first. Raises 404 for an unknown
    certificate or site, 409 when it is unissued or expired and 400 when it does not
    cover the site's hostname."""
    _admin(user)
    c = await _cert(db, cert_id)
    if not c.cert_pem:
        raise HTTPException(409, "certificate has not been issued yet")
    if site_id is not None:
        site = await _site(db, site_id)
        if not C.covers(c.domains or [], site.hostname):
            raise HTTPException(400, f"certificate does not cover {site.hostname}")
        c.site_id = site_id
    if c.not_after and c.not_after <= datetime.now(timezone.utc):
        raise HTTPException(409, "certificate has expired")
    c.status = "active"
    await M.activate(db, c)
    await db.commit()
    return standard_success_response(data=await _out(db, c), message="certificate is now active")


class CertPatch(BaseModel):
    name: Optional[str] = Field(None, max_length=160)
    auto_renew: Optional[bool] = None


@waf_certs_router.patch("/certificates/{cert_id}")
async def patch_cert(cert_id: int, req: CertPatch, db: AsyncSession = Depends(get_async_db),
                     user: dict = Depends(verify_token)):
    """Changes a certificate's display name and/or auto_renew flag. Raises 404 when the
    certificate is unknown."""
    _admin(user)
    c = await _cert(db, cert_id)
    if req.name is not None:
        c.name = req.name
    if req.auto_renew is not None:
        c.auto_renew = req.auto_renew
    await db.commit()
    return standard_success_response(data=await _out(db, c), message="certificate updated")


@waf_certs_router.delete("/certificates/{cert_id}")
async def delete_cert(cert_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Deletes a certificate. Raises 404 when it is unknown and 409 when it is the
    active certificate of a site with TLS on."""
    _admin(user)
    c = await _cert(db, cert_id)
    if c.status == "active" and c.site_id is not None:
        site = await db.get(WafSites, c.site_id)
        if site and site.tls:
            raise HTTPException(409, f"this is the live certificate for {site.hostname} — activate "
                                     "another one first, or turn TLS off for the site")
    await db.delete(c)
    await db.commit()
    return standard_success_response(data={"id": cert_id}, message="certificate deleted")


# ── HTTP-01 pre-flight ───────────────────────────────────────────────────
@waf_certs_router.get("/acme/preflight")
async def preflight(domain: str = Query(..., min_length=3), db: AsyncSession = Depends(get_async_db)):
    """Resolve the name and fetch a probe token through
    http://<domain>/.well-known/acme-challenge/ — exactly what the CA will do."""
    d = _clean_domains([domain])[0]
    out = {"domain": d, "resolves_to": [], "http_reachable": False, "detail": None}
    if d.startswith("*."):
        out["detail"] = "wildcards are validated with dns-01 — no HTTP check needed"
        return standard_success_response(data=out, message="preflight")
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(d, 80, type=socket.SOCK_STREAM)
        out["resolves_to"] = sorted({i[4][0] for i in infos})
    except socket.gaierror:
        out["detail"] = f"{d} does not resolve in DNS yet — create the A/AAAA record pointing at the WAF"
        return standard_success_response(data=out, message="preflight")
    token = "preflight-" + secrets.token_urlsafe(16)
    value = secrets.token_urlsafe(24)
    db.add(AcmeChallenges(token=token, key_authorization=value, domain=d,
                          expires_at=datetime.now(timezone.utc) + timedelta(minutes=2)))
    await db.commit()
    try:
        async with httpx.AsyncClient(timeout=6, follow_redirects=True) as h:
            r = await h.get(f"http://{d}/.well-known/acme-challenge/{token}")
        if r.status_code == 200 and r.text.strip() == value:
            out["http_reachable"] = True
            out["detail"] = "OK — the CA will be able to validate this name over HTTP-01"
        else:
            out["detail"] = (f"http://{d}/.well-known/acme-challenge/ answered HTTP {r.status_code} without the "
                             "probe token — port 80 must reach the WAF gateway (which forwards ACME paths "
                             "to RADIS). Use dns-01 if that is not possible.")
    except httpx.HTTPError as e:
        out["detail"] = f"could not connect to http://{d}/ ({type(e).__name__}) — open port 80 to the WAF, or use dns-01"
    finally:
        tok = await db.get(AcmeChallenges, token)
        if tok:
            await db.delete(tok)
            await db.commit()
    return standard_success_response(data=out, message="preflight")


# ── public: served to the CA (no auth) ───────────────────────────────────
acme_public_router = APIRouter()


@acme_public_router.get("/.well-known/acme-challenge/{token}", response_class=PlainTextResponse,
                        include_in_schema=False)
async def acme_challenge(token: str, db: AsyncSession = Depends(get_async_db)):
    """Served to the ACME CA without authentication: returns the key authorization for
    an outstanding HTTP-01 challenge token. Raises 404 when the token is unknown or
    expired."""
    row = await db.get(AcmeChallenges, token)
    if not row or (row.expires_at and row.expires_at < datetime.now(timezone.utc)):
        raise HTTPException(404, "unknown token")
    return PlainTextResponse(row.key_authorization)


@waf_certs_router.post("/certificates/sweep")
async def sweep_now(user: dict = Depends(verify_token)):
    """Run the renewal / expiry-alert sweep immediately (it also runs every 6 h)."""
    _admin(user)
    return standard_success_response(data=await M.sweep(), message="certificate sweep done")
