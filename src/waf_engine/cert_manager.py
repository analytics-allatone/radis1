"""WAF certificate lifecycle: issue (Let's Encrypt / any ACME CA), DNS-01
pause-and-verify, renewal, expiry alerts.

Issuance runs as a background task so the console returns immediately; the
certificate row's `status` tells the UI where it is:
    pending → active                    (http-01, automatic)
    pending → awaiting_dns → active     (dns-01, after the admin publishes TXT)
    … → failed (last_error says why)
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select, delete, update

from db.db import get_async_session
from models.waf_model import WafCertificates, AcmeChallenges, WafSites
from utils.crypto import encrypt, decrypt
from waf_engine import certs as C
from waf_engine.acme_client import AcmeClient, AcmeError, new_account_key, LETSENCRYPT, LETSENCRYPT_STAGING

DIRECTORIES = {"letsencrypt": LETSENCRYPT, "letsencrypt-staging": LETSENCRYPT_STAGING}
RENEW_BEFORE_DAYS = 30
ALERT_BEFORE_DAYS = 14
SWEEP_SECONDS = 6 * 3600
_running: set[int] = set()            # cert ids with an issuance in flight


def _now():
    return datetime.now(timezone.utc)


def directory_url(d: str) -> str:
    return DIRECTORIES.get(d, d)


def serialize(c: WafCertificates, site: Optional[WafSites] = None) -> dict:
    now = _now()
    days = (c.not_after - now).days if c.not_after else None
    return {
        "id": c.id, "site_id": c.site_id, "site": site.hostname if site else None,
        "name": c.name, "source": c.source, "status": c.status, "domains": c.domains or [],
        "issuer": c.issuer, "subject": c.subject, "serial": c.serial,
        "fingerprint_sha256": c.fingerprint_sha256, "key_type": c.key_type,
        "not_before": c.not_before.isoformat() if c.not_before else None,
        "not_after": c.not_after.isoformat() if c.not_after else None,
        "days_left": days, "auto_renew": bool(c.auto_renew),
        "acme_directory": c.acme_directory, "acme_email": c.acme_email, "acme_challenge": c.acme_challenge,
        "dns_records": c.dns_records or [], "last_error": c.last_error,
        "last_attempt_at": c.last_attempt_at.isoformat() if c.last_attempt_at else None,
        "renewed_from_id": c.renewed_from_id, "created_by": c.created_by,
        "created_at": c.created_at.isoformat() if c.created_at else None,
        "has_key": bool(c.key_enc), "in_flight": c.id in _running,
    }


def apply_material(row: WafCertificates, material: dict) -> None:
    m = material["meta"]
    row.cert_pem = material["cert_pem"]
    row.chain_pem = material["chain_pem"]
    row.key_enc = encrypt(material["key_pem"])
    row.issuer, row.subject, row.serial = m["issuer"], m["subject"], m["serial"]
    row.fingerprint_sha256, row.key_type = m["fingerprint_sha256"], m["key_type"]
    row.not_before, row.not_after = m["not_before"], m["not_after"]
    row.domains = m["domains"]
    row.status = "active"
    row.last_error = None


async def activate(db, row: WafCertificates) -> None:
    """Make `row` the site's certificate; earlier active ones become 'replaced'."""
    if row.site_id is not None:
        await db.execute(update(WafCertificates)
                         .where(WafCertificates.site_id == row.site_id, WafCertificates.id != row.id,
                                WafCertificates.status == "active")
                         .values(status="replaced"))


async def _client(row: WafCertificates) -> AcmeClient:
    if not row.acme_account_key_enc:
        row.acme_account_key_enc = encrypt(new_account_key())
    return AcmeClient(directory_url(row.acme_directory or "letsencrypt"),
                      decrypt(row.acme_account_key_enc), account_url=row.acme_account_url,
                      email=row.acme_email)


async def _finish(db, row: WafCertificates, client: AcmeClient, order) -> None:
    key = C.new_key("ec256")
    pem = await client.complete(order, C.csr_der(row.domains, key))
    material = C.validate_bundle(pem, C.key_pem(key))
    apply_material(row, material)
    await activate(db, row)
    row.dns_records = None
    await db.execute(delete(AcmeChallenges).where(AcmeChallenges.cert_id == row.id))


async def run_issue(cert_id: int) -> None:
    """Start (http-01: and finish) an ACME order for a pending certificate."""
    if cert_id in _running:
        return
    _running.add(cert_id)
    try:
        async with get_async_session() as db:
            row = await db.get(WafCertificates, cert_id)
            if not row:
                return
            row.last_attempt_at = _now()
            try:
                client = await _client(row)
                async with client:
                    if not row.acme_account_url:
                        row.acme_account_url = await client.register()
                    order = await client.begin(row.domains, row.acme_challenge or "http-01")
                    row.acme_order_url = order.url
                    if (row.acme_challenge or "http-01") == "dns-01":
                        row.dns_records = [{"name": c["dns_name"], "type": "TXT", "value": c["dns_value"],
                                            "domain": c["domain"]} for c in order.challenges]
                        row.status = "awaiting_dns"
                        await db.commit()
                        return
                    exp = _now() + timedelta(hours=1)
                    for c in order.challenges:
                        await db.merge(AcmeChallenges(token=c["token"], key_authorization=c["key_authorization"],
                                                      domain=c["domain"], cert_id=row.id, expires_at=exp))
                    await db.commit()                     # tokens must be visible before the CA calls
                    # every v8.8 gateway answers the token itself once it has applied the bundle that
                    # carries it — wait (bounded) so the CA succeeds on whichever node it reaches;
                    # nodes that do not make it still forward the request to RADIS
                    from api.v1.waf_gateway_api import wait_for_gateways
                    await wait_for_gateways(_now())
                    await _finish(db, row, client, order)
                    await db.commit()
            except (AcmeError, C.CertError, Exception) as e:      # noqa: BLE001 — surface everything to the UI
                await db.rollback()
                row = await db.get(WafCertificates, cert_id)
                row.status = "failed"
                row.last_error = str(e)[:2000]
                row.last_attempt_at = _now()
                await db.execute(delete(AcmeChallenges).where(AcmeChallenges.cert_id == cert_id))
                await db.commit()
    finally:
        _running.discard(cert_id)


async def run_verify_dns(cert_id: int) -> None:
    """Second half of dns-01: the TXT records are published — validate and issue."""
    if cert_id in _running:
        return
    _running.add(cert_id)
    try:
        async with get_async_session() as db:
            row = await db.get(WafCertificates, cert_id)
            if not row or not row.acme_order_url:
                return
            row.last_attempt_at = _now()
            try:
                client = await _client(row)
                async with client:
                    order = await client.resume(row.acme_order_url, "dns-01")
                    await _finish(db, row, client, order)
                    await db.commit()
            except Exception as e:                                 # noqa: BLE001
                await db.rollback()
                row = await db.get(WafCertificates, cert_id)
                # an order whose validation failed is dead; the admin re-runs issue
                row.status = "failed"
                row.last_error = str(e)[:2000]
                await db.commit()
    finally:
        _running.discard(cert_id)


async def renew(db, old: WafCertificates, user: str = "auto-renew") -> WafCertificates:
    """Create the successor row for an ACME certificate (same names, account,
    challenge type) and start issuing it."""
    new = WafCertificates(
        site_id=old.site_id, name=old.name, source="letsencrypt", status="pending",
        domains=list(old.domains or []), auto_renew=old.auto_renew,
        acme_directory=old.acme_directory, acme_email=old.acme_email,
        acme_challenge=old.acme_challenge, acme_account_key_enc=old.acme_account_key_enc,
        acme_account_url=old.acme_account_url, renewed_from_id=old.id, created_by=user)
    db.add(new)
    await db.commit()
    await db.refresh(new)
    asyncio.create_task(run_issue(new.id))
    return new


async def sweep() -> dict:
    """Renew ACME certificates nearing expiry; alert on any certificate
    (uploaded ones too) close to expiry or expired; expire stale tokens."""
    from detections.engine import raise_alert
    out = {"renewed": 0, "alerts": 0, "expired": 0}
    now = _now()
    async with get_async_session() as db:
        await db.execute(delete(AcmeChallenges).where(AcmeChallenges.expires_at < now))
        rows = (await db.execute(select(WafCertificates).where(
            WafCertificates.status == "active"))).scalars().all()
        for c in rows:
            if not c.not_after:
                continue
            left = (c.not_after - now).days
            if c.not_after <= now:
                c.status = "expired"; out["expired"] += 1
            if (c.source == "letsencrypt" and c.auto_renew and left < RENEW_BEFORE_DAYS
                    and c.status == "active"):
                succ = (await db.execute(select(WafCertificates).where(
                    WafCertificates.renewed_from_id == c.id,
                    WafCertificates.status.in_(("pending", "awaiting_dns", "active"))))).scalars().first()
                if not succ:
                    await renew(db, c); out["renewed"] += 1
            if left < ALERT_BEFORE_DAYS:
                sev = 5 if left < 3 else 4 if left < 7 else 3
                site = await db.get(WafSites, c.site_id) if c.site_id else None
                what = "EXPIRED" if left < 0 else f"expires in {left} day(s)"
                if await raise_alert(db, "WAF-CERT-EXPIRY", {"severity": sev, "technique": None,
                                                             "params": {"window_minutes": 24 * 60}},
                                     agent="waf-gateway", entity=",".join(c.domains or [])[:250],
                                     detail=f"TLS certificate '{c.name}' for {site.hostname if site else 'unbound'} "
                                            f"{what} ({c.not_after:%d %b %Y}); source {c.source}"
                                            + ("; auto-renew is on" if c.auto_renew else "; renew or upload a new one"),
                                     category="waf"):
                    out["alerts"] += 1
        await db.commit()
    return out


async def run():
    await asyncio.sleep(20)
    while True:
        try:
            r = await sweep()
            if any(r.values()):
                print(f"[waf-certs] sweep: {r}")
        except Exception as e:                                         # noqa: BLE001
            print(f"[waf-certs] sweep failed: {e}")
        await asyncio.sleep(SWEEP_SECONDS)
