"""WAF → Proxy → DNS providers (v8.8): connect GoDaddy, Hostinger or Cloudflare (or a
"manual" registrar), import a zone's records into the Proxy tab and point the
proxied hostnames at the WAF gateway — previewed, applied explicitly, revertible.

Admin only. Credentials are Fernet-encrypted with CRED_ENC_KEY and never returned.

GET    /waf/dns/kinds                                   providers, their fields and API eligibility notes
GET    /waf/dns/providers                               connections (credential hint only)
POST   /waf/dns/providers                               {name, kind, credentials{}, options{}}
PATCH  /waf/dns/providers/{id}                          rename / replace credentials / options
DELETE /waf/dns/providers/{id}
POST   /waf/dns/providers/{id}/test                     check the credentials against the API
GET    /waf/dns/providers/{id}/zones                    zones in the account (refresh=true re-reads)
GET    /waf/dns/providers/{id}/zones/{zone}/records     A/AAAA/CNAME at the provider vs. the Proxy tab
POST   /waf/dns/providers/{id}/zones/{zone}/import      {apply, proxied_default, names[]}
POST   /waf/dns/providers/{id}/zones/{zone}/plan        diff: what "point to gateway" would change
POST   /waf/dns/providers/{id}/zones/{zone}/apply       {plan_hash} apply exactly the previewed diff
GET    /waf/dns/changes                                 applied changes (newest first)
POST   /waf/dns/changes/{id}/revert                     put the previous values back
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from db.db import get_async_db
from models.waf_model import WafDnsProviders, WafDnsChanges, WafHosts
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from utils.crypto import encrypt, decrypt
from waf_engine import dns_providers as DP
from waf_engine import proxy as PX

waf_dns_router = APIRouter(prefix="/waf/dns")

UNTESTED = ("Live calls to this provider have not been tested against a real account by RADIS (no "
            "credentials were available); the requests follow the provider's published API. Preview first.")


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can manage DNS provider connections")


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


def _out(p: WafDnsProviders) -> dict:
    return {"id": p.id, "name": p.name, "kind": p.kind, "label": DP.KINDS[p.kind]["label"],
            "credential_hint": p.credential_hint, "options": {k: v for k, v in (p.options or {}).items() if k != "zone_ids"},
            "zones": p.zones or [], "last_test_at": p.last_test_at.isoformat() if p.last_test_at else None,
            "last_test_ok": p.last_test_ok, "last_error": p.last_error, "created_by": p.created_by,
            "created_at": p.created_at.isoformat() if p.created_at else None}


def _change_out(c: WafDnsChanges, names: dict) -> dict:
    return {"id": c.id, "provider_id": c.provider_id, "provider": names.get(c.provider_id), "zone": c.zone,
            "changes": c.changes or [], "status": c.status, "error": c.error, "applied_by": c.applied_by,
            "applied_at": c.applied_at.isoformat() if c.applied_at else None, "reverted_by": c.reverted_by,
            "reverted_at": c.reverted_at.isoformat() if c.reverted_at else None}


async def _get(db: AsyncSession, pid: int) -> WafDnsProviders:
    p = await db.get(WafDnsProviders, pid)
    if not p:
        raise HTTPException(404, "DNS provider not found")
    return p


def _creds(p: WafDnsProviders) -> dict:
    if not p.credentials_enc:
        return {}
    try:
        return json.loads(decrypt(p.credentials_enc) or "{}")
    except RuntimeError as e:
        raise HTTPException(500, str(e))


def _conn(p: WafDnsProviders, client=None) -> DP.Provider:
    return DP.connector(p.kind, _creds(p), dict(p.options or {}), client)


def _clean_creds(kind: str, creds: dict, partial: bool = False) -> dict:
    out = {}
    for f in DP.KINDS[kind]["fields"]:
        v = str((creds or {}).get(f["key"]) or "").strip()
        if not v and not partial:
            raise HTTPException(400, f"{DP.KINDS[kind]['label']}: {f['label']} is required")
        if v:
            if len(v) > 512 or any(c.isspace() for c in v):
                raise HTTPException(400, f"{f['label']} looks wrong (spaces or too long)")
            out[f["key"]] = v
    return out


def _hint(kind: str, creds: dict) -> Optional[str]:
    secret = next((creds.get(f["key"]) for f in DP.KINDS[kind]["fields"] if f["secret"]), None)
    return f"…{secret[-4:]}" if secret and len(secret) > 8 else ("set" if secret else None)


def _provider_error(e: DP.ProviderError):
    raise HTTPException(502 if (e.status or 0) >= 500 or e.status is None else 400 if e.status in (400, 422) else
                        424, str(e))


# ── catalogue & CRUD ─────────────────────────────────────────────────────
@waf_dns_router.get("/kinds")
async def kinds(user: dict = Depends(verify_token)):
    """Supported DNS providers: the credential fields each needs, options, minimum
    TTL, documentation link and the provider's API access rules (e.g. GoDaddy's
    account eligibility), plus a note that live calls are untested."""
    return standard_success_response(data=[{"kind": k, **v, "eligibility": DP.ELIGIBILITY[k], "untested": UNTESTED if k != "manual" else None}
                                           for k, v in DP.KINDS.items()], message="dns provider kinds")


@waf_dns_router.get("/providers")
async def list_providers(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Lists DNS provider connections with a credential hint (never the credentials),
    cached zones and the last connection test. Admin only."""
    _admin(user)
    rows = (await db.execute(select(WafDnsProviders).order_by(WafDnsProviders.id))).scalars().all()
    return standard_success_response(data=[_out(p) for p in rows], message="dns providers")


class ProviderIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    kind: str
    credentials: dict = Field(default_factory=dict)
    options: dict = Field(default_factory=dict)


class ProviderPatch(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=120)
    credentials: Optional[dict] = None
    options: Optional[dict] = None


def _clean_options(kind: str, opts: dict) -> dict:
    allowed = {o["key"] for o in DP.KINDS[kind]["options"]} | ({"cloudflare_proxied"} if kind == "cloudflare" else set())
    return {k: bool(v) for k, v in (opts or {}).items() if k in allowed}


@waf_dns_router.post("/providers", status_code=201)
async def add_provider(req: ProviderIn, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """Adds a DNS provider connection; credentials are encrypted with CRED_ENC_KEY.
    Admin only. Raises 400 for an unknown kind or missing credential and 409 when
    the name exists."""
    _admin(user)
    if req.kind not in DP.KINDS:
        raise HTTPException(400, f"kind must be one of {', '.join(DP.KINDS)}")
    if (await db.execute(select(WafDnsProviders).where(WafDnsProviders.name == req.name.strip()))).scalars().first():
        raise HTTPException(409, "a DNS provider with this name already exists")
    creds = _clean_creds(req.kind, req.credentials)
    p = WafDnsProviders(name=req.name.strip(), kind=req.kind, credentials_enc=encrypt(json.dumps(creds)) if creds else None,
                        credential_hint=_hint(req.kind, creds), options=_clean_options(req.kind, req.options),
                        zones=[], created_by=_who(user))
    db.add(p)
    await audit(db, request, action="waf.dns_provider.add", actor=user, target_type="waf_dns_provider",
                target_id=p.name, detail={"kind": p.kind}, commit=False)
    await db.commit()
    await db.refresh(p)
    return standard_success_response(data=_out(p), message=f"{p.name} saved — press Test connection")


@waf_dns_router.patch("/providers/{pid}")
async def patch_provider(pid: int, req: ProviderPatch, request: Request, db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_token)):
    """Renames a connection, replaces credentials (fields left empty keep their
    stored value) or changes options. Admin only. Raises 404 when unknown."""
    _admin(user)
    p = await _get(db, pid)
    if req.name is not None:
        p.name = req.name.strip()
    if req.credentials is not None:
        merged = {**_creds(p), **_clean_creds(p.kind, req.credentials, partial=True)}
        p.credentials_enc = encrypt(json.dumps(merged)) if merged else None
        p.credential_hint = _hint(p.kind, merged)
        p.last_test_ok = None
    if req.options is not None:
        p.options = {**{k: v for k, v in (p.options or {}).items() if k == "zone_ids"}, **_clean_options(p.kind, req.options)}
    await audit(db, request, action="waf.dns_provider.update", actor=user, target_type="waf_dns_provider",
                target_id=p.name, detail={"credentials_changed": req.credentials is not None}, commit=False)
    await db.commit()
    await db.refresh(p)
    return standard_success_response(data=_out(p), message=f"{p.name} updated")


@waf_dns_router.delete("/providers/{pid}")
async def delete_provider(pid: int, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token)):
    """Deletes a connection and its stored credentials (records at the provider are
    not touched; the change history is kept). Admin only. Raises 404 when unknown."""
    _admin(user)
    p = await _get(db, pid)
    name = p.name
    await db.delete(p)
    await audit(db, request, action="waf.dns_provider.delete", actor=user, target_type="waf_dns_provider",
                target_id=name, commit=False)
    await db.commit()
    return standard_success_response(data={"id": pid}, message=f"{name} removed — nothing changed at the provider")


@waf_dns_router.post("/providers/{pid}/test")
async def test_provider(pid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Calls the provider's API with the stored credentials (Cloudflare: token
    verify; all: list zones), stores the result and the zone list. Admin only.
    Returns ok=false with the provider's error text when the call fails."""
    _admin(user)
    p = await _get(db, pid)
    c = _conn(p)
    p.last_test_at = datetime.now(timezone.utc)
    try:
        detail = await c.test()
        p.zones = await c.list_zones()
        p.last_test_ok, p.last_error = True, None
        if p.kind == "cloudflare":
            p.options = {**(p.options or {}), "zone_ids": {z["name"]: z["id"] for z in p.zones}}
    except DP.ProviderError as e:
        p.last_test_ok, p.last_error, detail = False, str(e), str(e)
    await db.commit()
    return standard_success_response(data={**_out(p), "ok": bool(p.last_test_ok), "detail": detail},
                                     message=detail)


@waf_dns_router.get("/providers/{pid}/zones")
async def zones(pid: int, refresh: bool = Query(False), db: AsyncSession = Depends(get_async_db),
                user: dict = Depends(verify_token)):
    """Zones (domains) in the provider account, from the last test or re-read with
    refresh=true; each with how many Proxy-tab records fall inside it. For the manual
    provider the zones are derived from the Proxy tab's records. Admin only."""
    _admin(user)
    p = await _get(db, pid)
    hosts = (await db.execute(select(WafHosts))).scalars().all()
    if p.kind == "manual":
        zs = sorted({_registrable(h.name) for h in hosts})
        z = [{"name": x, "id": x} for x in zs]
    else:
        if refresh or not p.zones:
            try:
                p.zones = await _conn(p).list_zones()
                await db.commit()
            except DP.ProviderError as e:
                _provider_error(e)
        z = p.zones or []
    names = [x["name"] for x in z]
    counts = {}
    for h in hosts:
        zz = PX.zone_of(h.name, names)
        if zz:
            counts.setdefault(zz, [0, 0])
            counts[zz][0] += 1
            counts[zz][1] += 1 if h.proxied else 0
    return standard_success_response(data=[{**x, "records": counts.get(x["name"], [0, 0])[0],
                                            "proxied": counts.get(x["name"], [0, 0])[1]} for x in z], message="zones")


def _registrable(name: str) -> str:
    """Best guess of the registered domain for the manual provider: the last two
    labels, three for second-level registries such as co.uk / com.au / co.in."""
    labels = (name[2:] if name.startswith("*.") else name).split(".")
    n = 3 if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in (
        "co", "com", "net", "org", "gov", "ac", "edu", "ltd", "plc", "nic", "res", "firm", "gen", "ind") else 2
    return ".".join(labels[-n:])


def _zone(zone: str) -> str:
    try:
        return PX.normalize_name(zone)
    except PX.ProxyError as e:
        raise HTTPException(400, str(e))


async def _provider_records(p: WafDnsProviders, zone: str) -> list[dict]:
    try:
        return await _conn(p).list_records(zone)
    except DP.ProviderError as e:
        _provider_error(e)


@waf_dns_router.get("/providers/{pid}/zones/{zone}/records")
async def zone_records(pid: int, zone: str, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The zone's A, AAAA and CNAME records at the provider, grouped by name, each
    marked with whether it is in the Proxy tab, proxied, and already pointing at a
    gateway. Admin only. Raises 400 for the manual provider (no API)."""
    from api.v1.waf_proxy_api import public_gateway_ips
    _admin(user)
    p = await _get(db, pid)
    if p.kind == "manual":
        raise HTTPException(400, "the manual provider has no API — import a zone file on the Proxy tab instead")
    zone = _zone(zone)
    recs = await _provider_records(p, zone)
    gws = set(await public_gateway_ips(db))
    hosts = {h.name: h for h in (await db.execute(select(WafHosts))).scalars().all()}
    out = {}
    for r in recs:
        e = out.setdefault(r["name"], {"name": r["name"], "records": [], "in_proxy": r["name"] in hosts,
                                       "proxied": bool(hosts[r["name"]].proxied) if r["name"] in hosts else False})
        e["records"].append({"type": r["type"], "content": r["content"], "ttl": r.get("ttl"),
                             "is_gateway": r["content"] in gws})
    rows = sorted(out.values(), key=lambda x: x["name"])
    for x in rows:
        x["points_to_gateway"] = bool(x["records"]) and all(r["is_gateway"] for r in x["records"] if r["type"] in ("A", "AAAA")) \
            and not any(r["type"] == "CNAME" for r in x["records"])
    return standard_success_response(data={"zone": zone, "names": rows, "gateway_ips": sorted(gws)}, message="records")


class ZoneImport(BaseModel):
    apply: bool = False
    proxied_default: bool = False
    names: Optional[list[str]] = None


@waf_dns_router.post("/providers/{pid}/zones/{zone}/import")
async def zone_import(pid: int, zone: str, req: ZoneImport, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_token)):
    """Reads the zone's A/AAAA/CNAME records from the provider into the Proxy tab
    (same rules as the zone-file import: values that are gateway addresses are not
    taken as origins; names already present are updated). Without apply it returns
    the preview; names limits the import to those hostnames. Admin only."""
    from api.v1.waf_proxy_api import plan_import, apply_import, dns_check
    _admin(user)
    p = await _get(db, pid)
    if p.kind == "manual":
        raise HTTPException(400, "the manual provider has no API — import a zone file on the Proxy tab instead")
    zone = _zone(zone)
    recs_raw = await _provider_records(p, zone)
    grouped: dict[str, dict] = {}
    errs: list[str] = []
    for r in recs_raw:
        try:
            name = PX.normalize_name(r["name"])
            val = PX.normalize_value(r["type"], r["content"])
        except PX.ProxyError as e:
            errs.append(f"{r['name']}: {e}"); continue
        if req.names and name not in {n.lower() for n in req.names}:
            continue
        ttl = str(r.get("ttl")) if str(r.get("ttl")) in PX.TTLS else "auto"
        g = grouped.setdefault(name, {"name": name, "values": [], "ttl": ttl, "proxied": req.proxied_default,
                                      "origin_scheme": "http", "origin_port": None, "tags": [p.kind], "comment": None})
        if val not in g["values"]:
            g["values"].append(val)
    recs, errs2 = PX._finish(grouped, [])
    errs += errs2
    plan = await plan_import(db, recs, errs)
    counts = {a: sum(x["action"] == a for x in plan) for a in ("add", "update", "unchanged", "keep", "skip")}
    if not req.apply:
        return standard_success_response(data={"preview": plan, "errors": errs, "counts": counts},
                                         message=f"{len(plan)} name(s) at {p.name}, {len(errs)} problem(s)")
    added, updated, notes = await apply_import(db, plan, _who(user))
    await audit(db, request, action="waf.dns_provider.import", actor=user, target_type="waf_dns_provider",
                target_id=f"{p.name}/{zone}", detail={"added": added, "updated": updated}, commit=False)
    await db.commit()
    hosts = (await db.execute(select(WafHosts).where(WafHosts.name.in_([x["name"] for x in plan])))).scalars().all()
    await dns_check(db, hosts)
    return standard_success_response(data={"added": added, "updated": updated, "errors": errs, "notes": notes},
                                     message=f"imported from {p.name}: {added} added, {updated} updated")


class PlanIn(BaseModel):
    names: Optional[list[str]] = None
    ttl: int = Field(300, ge=60, le=86400)


class ApplyIn(PlanIn):
    plan_hash: str = Field(min_length=8, max_length=64)


async def _plan(db: AsyncSession, p: WafDnsProviders, zone: str, names: Optional[list[str]], ttl: int):
    from api.v1.waf_proxy_api import public_gateway_ips, _resolve
    gws = await public_gateway_ips(db)
    hosts = [h for h in (await db.execute(select(WafHosts).where(WafHosts.proxied.is_(True)).order_by(WafHosts.name))).scalars().all()
             if PX.zone_of(h.name, [zone]) == zone and (not names or h.name in {n.lower() for n in names})]
    ttl = DP.connector(p.kind, {}).clamp_ttl(ttl)
    if p.kind == "manual":
        # no API: "before" is what public DNS answers today
        current = []
        for h in hosts:
            for ip in _resolve(PX.check_name(h.name)):
                current.append({"name": h.name, "type": "AAAA" if ":" in ip else "A", "content": ip, "ttl": None})
    else:
        current = await _provider_records(p, zone)
    changes, warn = DP.plan_point_to_gateway(zone, [{"name": h.name} for h in hosts], current, gws, ttl)
    if not hosts:
        warn.append(f"no proxied record in {zone} — switch records to Proxied on the Proxy tab first")
    for c in changes:
        if c["type"] == "CNAME" and c["name"] == zone:
            warn.append(f"{zone} (apex) has a CNAME at the provider — it will be replaced by A records")
    h = hashlib.sha256(json.dumps([zone, changes], sort_keys=True).encode()).hexdigest()[:16]
    return changes, warn, h, gws, ttl


@waf_dns_router.post("/providers/{pid}/zones/{zone}/plan")
async def plan(pid: int, zone: str, req: PlanIn, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Preview of "point to gateway": for each proxied record in the zone (or only
    `names`), the A records become the gateways' public IPv4 addresses, AAAA their
    IPv6 addresses (or are removed when the gateways have none) and a CNAME at the
    name is removed. Returns the diff (before/after per name and type), warnings,
    the TTL used (clamped to the provider's minimum) and plan_hash to pass to
    apply. Nothing is changed. For the manual provider "before" is today's public
    DNS answer and the diff is the list of records to change by hand. Admin only."""
    _admin(user)
    p = await _get(db, pid)
    zone = _zone(zone)
    changes, warn, h, gws, ttl = await _plan(db, p, zone, req.names, req.ttl)
    return standard_success_response(data={"zone": zone, "changes": changes, "warnings": warn, "plan_hash": h,
                                           "gateway_ips": gws, "ttl": ttl, "manual": p.kind == "manual",
                                           "untested": UNTESTED if p.kind != "manual" else None},
                                     message=f"{len(changes)} change(s)" if changes else "nothing to change — DNS already points at the gateway")


async def _run(conn: DP.Provider, zone: str, changes: list[dict]) -> tuple[list[dict], Optional[str]]:
    done, err = [], None
    for c in changes:
        if err:
            done.append({**c, "ok": False, "error": "not attempted (an earlier change failed)"}); continue
        try:
            await conn.set_rrset(zone, c["name"], c["type"], c["after"], c.get("ttl_after") or 300)
            done.append({**c, "ok": True, "error": None})
        except DP.ProviderError as e:
            err = str(e)
            done.append({**c, "ok": False, "error": err})
    return done, err


@waf_dns_router.post("/providers/{pid}/zones/{zone}/apply")
async def apply(pid: int, zone: str, req: ApplyIn, request: Request, db: AsyncSession = Depends(get_async_db),
                user: dict = Depends(verify_token)):
    """Applies exactly the previewed "point to gateway" diff at the provider. The
    plan is recomputed and must match plan_hash (409 when the provider or the
    records changed since the preview). The previous values are stored so the
    change can be reverted; stops at the first failing call (status partial or
    failed). Admin only. Raises 400 for the manual provider."""
    _admin(user)
    p = await _get(db, pid)
    if p.kind == "manual":
        raise HTTPException(400, "the manual provider has no API — make these changes at your registrar, then press Check DNS")
    zone = _zone(zone)
    changes, warn, h, _, _ = await _plan(db, p, zone, req.names, req.ttl)
    if h != req.plan_hash:
        raise HTTPException(409, "the records changed since the preview — preview again before applying")
    if not changes:
        return standard_success_response(data={"changes": []}, message="nothing to change")
    done, err = await _run(_conn(p), zone, DP.order_for_apply(changes))
    ok = sum(1 for c in done if c["ok"])
    row = WafDnsChanges(provider_id=p.id, zone=zone, changes=done, applied_by=_who(user), error=err,
                        status="applied" if not err else "partial" if ok else "failed")
    db.add(row)
    await audit(db, request, action="waf.dns_provider.apply", actor=user, target_type="waf_dns_provider",
                target_id=f"{p.name}/{zone}", outcome="success" if not err else "failure",
                detail={"changes": len(done), "ok": ok, "error": err}, commit=False)
    await db.commit()
    await db.refresh(row)
    return standard_success_response(data=_change_out(row, {p.id: p.name}),
                                     message=(f"{ok} change(s) applied at {p.name} — DNS caches update within the old TTL; "
                                              "press Check DNS to verify" if not err else f"stopped after {ok} change(s): {err}"))


@waf_dns_router.get("/changes")
async def changes(provider_id: Optional[int] = Query(None), db: AsyncSession = Depends(get_async_db),
                  user: dict = Depends(verify_token)):
    """History of "point to gateway" applies (newest first, max 100) with before /
    after values per record and their revert state. Admin only."""
    _admin(user)
    q = select(WafDnsChanges).order_by(WafDnsChanges.id.desc()).limit(100)
    if provider_id is not None:
        q = q.where(WafDnsChanges.provider_id == provider_id)
    names = {p.id: p.name for p in (await db.execute(select(WafDnsProviders))).scalars().all()}
    return standard_success_response(data=[_change_out(c, names) for c in (await db.execute(q)).scalars().all()],
                                     message="dns changes")


class RevertIn(BaseModel):
    force: bool = False


@waf_dns_router.post("/changes/{cid}/revert")
async def revert(cid: int, req: RevertIn, request: Request, db: AsyncSession = Depends(get_async_db),
                 user: dict = Depends(verify_token)):
    """Puts back the values an apply replaced (only the changes that succeeded).
    Raises 409 when someone changed those records at the provider since (unless
    force=true) or when it was already reverted, 404 when unknown. Admin only."""
    _admin(user)
    c = await db.get(WafDnsChanges, cid)
    if not c:
        raise HTTPException(404, "change not found")
    if c.status == "reverted":
        raise HTTPException(409, "already reverted")
    p = await _get(db, c.provider_id)
    inv = DP.revert_changes(c.changes or [])
    if not req.force:
        cur = DP.rrsets(await _provider_records(p, c.zone))
        drift = [f"{x['name']} {x['type']}" for x in inv
                 if sorted(cur.get((x["name"], x["type"]), {"values": []})["values"]) != sorted(x["before"])]
        if drift:
            raise HTTPException(409, "these records were changed at the provider after the apply: " + ", ".join(drift)
                                + " — revert with force to overwrite them")
    done, err = await _run(_conn(p), c.zone, inv)
    if err:
        c.error = f"revert failed: {err}"
    else:
        c.status, c.reverted_by, c.reverted_at, c.error = "reverted", _who(user), datetime.now(timezone.utc), None
    await audit(db, request, action="waf.dns_provider.revert", actor=user, target_type="waf_dns_provider",
                target_id=f"{p.name}/{c.zone}", outcome="success" if not err else "failure", detail={"change_id": cid}, commit=False)
    await db.commit()
    await db.refresh(c)
    return standard_success_response(data={**_change_out(c, {p.id: p.name}), "revert": done},
                                     message="previous values restored" if not err else f"revert stopped: {err}")
