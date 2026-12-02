"""Cloud & SSH keys (v9.0) and WAF gateway node jobs — Automatic (RADIS creates the VM in
Oracle Cloud behind an OCI Network Load Balancer) or Manual (any server, one-line installer).

Console (JWT; every change admin only and audited):
    GET    /cloud/accounts                              Oracle Cloud accounts (never the private key)
    POST   /cloud/accounts                              add (PEM + passphrase checked against the fingerprint)
    PATCH  /cloud/accounts/{id}                         edit / replace the key / launch defaults
    DELETE /cloud/accounts/{id}
    POST   /cloud/accounts/{id}/test                    API key check: user + availability domains
    GET    /cloud/accounts/{id}/availability-domains    live lookups for the console's dropdowns …
    GET    /cloud/accounts/{id}/subnets
    GET    /cloud/accounts/{id}/shapes
    GET    /cloud/accounts/{id}/images                  v9.1: every platform / custom / Marketplace image by OS family
    GET    /cloud/accounts/{id}/images/agreements       v9.1: a Marketplace image's EULA / terms links
    POST   /cloud/accounts/{id}/images/subscribe        v9.1: accept them for the compartment
    GET    /cloud/accounts/{id}/instances               … running VMs with their private IPs
    GET    /cloud/ssh-keys                              admin SSH public keys
    POST   /cloud/ssh-keys
    PATCH  /cloud/ssh-keys/{id}
    DELETE /cloud/ssh-keys/{id}
    GET    /waf-cloud/overview                          accounts / keys summary, node jobs, load balancers, autoscale state
    POST   /waf-cloud/preflight                         check an automatic node spec before creating anything
    POST   /waf-cloud/enable-ha                         new active-active group with automatic nodes (+ NLB)
    POST   /waf-cloud/groups/{id}/nodes                 add automatic node(s) to an existing group
    GET    /waf-cloud/jobs                              node jobs (step timeline)
    GET    /waf-cloud/jobs/{id}
    POST   /waf-cloud/jobs/{id}/retry                   retry from the failed step
    POST   /waf-cloud/jobs/{id}/remove                  NLB backend → terminate VM → unregister
    POST   /waf-cloud/jobs/{id}/installer               new one-line installer code (manual nodes)
    DELETE /waf-cloud/jobs/{id}                         dismiss a removed job
    GET    /waf-cloud/groups/{id}/lb                    the group's Network Load Balancer
    DELETE /waf-cloud/groups/{id}/lb                    delete it in Oracle Cloud
    POST   /waf-cloud/groups/{id}/lb/dns/plan           point the group's hostnames at the NLB IP (preview)
    POST   /waf-cloud/groups/{id}/lb/dns/apply

Node-facing (no session; one-time code / bootstrap key):
    GET    /waf-cloud/bootstrap.sh?code=                the installer with the address and code filled in
    POST   /waf-cloud/bootstrap                         {code} → the node's gateway token, once
    POST   /waf-cloud/bootstrap/progress                X-Bootstrap-Key: installer phase reports
    GET    /waf-cloud/bootstrap/geoip[/{name}]          X-Bootstrap-Key: the server's GeoIP databases
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from cloud import bootstrap as BS
from cloud import oci
from cloud import provision as PV
from cloud import sshkeys as SK
from core.settings import settings
from db.db import get_async_db
from models.cloud_model import CloudAccounts, SshKeys, WafCloudNodes, WafCloudLbs
from models.waf_gateway_model import WafGatewayGroups
from models.waf_model import WafGateways, WafSites, WafDnsProviders, WafDnsChanges
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from utils.crypto import encrypt

cloud_router = APIRouter(prefix="/cloud")
waf_cloud_router = APIRouter(prefix="/waf-cloud")
waf_cloud_public_router = APIRouter(prefix="/waf-cloud")

GENERIC_CODE_ERROR = ("this installer code is not valid (expired, already used or unknown) — create a new one in RADIS: "
                      "WAF → Admin → node jobs → Regenerate")


def _now():
    return datetime.now(timezone.utc)


def _iso(d):
    return d.isoformat() if d else None


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can manage cloud accounts, SSH keys and gateway nodes")


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


def control_url(request: Request) -> str:
    """The RADIS address new nodes use: PUBLIC_BASE_URL, else the address the console was
    opened with (honouring reverse-proxy headers)."""
    if settings.public_base_url:
        return settings.public_base_url.rstrip("/")
    proto = request.headers.get("x-forwarded-proto")
    host = request.headers.get("x-forwarded-host")
    if proto and host:
        return f"{proto}://{host}"
    return str(request.base_url).rstrip("/")


def _oci_http(e: oci.OciError):
    raise HTTPException(502 if e.status is None or e.status >= 500 or e.status == 429 else 424, str(e))


# ── accounts ─────────────────────────────────────────────────────────────────
DEFAULT_KEYS = {"subnet_id", "shape", "ocpus", "memory_gb", "image_id", "availability_domain", "assign_public_ip",
                "boot_volume_gb", "nlb_subnet_id", "control_url"}


def _ocid(v: Optional[str], kind: str, label: str, also: tuple = ()) -> str:
    v = (v or "").strip()
    m = oci.OCID_RE.match(v)
    if not m or (m.group(1) != kind and m.group(1) not in also):
        raise HTTPException(400, f"{label} must be an OCID like ocid1.{kind}.oc1..<unique id> (OCI console → copy the OCID)")
    return v


def clean_defaults(d: Optional[dict]) -> dict:
    """Launch defaults of an account: OCIDs checked by kind, numbers in range; unknown keys refused."""
    d = dict(d or {})
    bad = set(d) - DEFAULT_KEYS
    if bad:
        raise HTTPException(400, f"unknown default(s): {', '.join(sorted(bad))}")
    out: dict = {}
    for k, kind in (("subnet_id", "subnet"), ("nlb_subnet_id", "subnet"), ("image_id", "image")):
        if d.get(k):
            out[k] = _ocid(d[k], kind, k)
    if d.get("shape"):
        if not re.fullmatch(r"[A-Za-z0-9._-]{3,80}", str(d["shape"])):
            raise HTTPException(400, "shape looks wrong (e.g. VM.Standard.E4.Flex)")
        out["shape"] = str(d["shape"])
    for k, lo, hi in (("ocpus", 1, 64), ("memory_gb", 1, 1024), ("boot_volume_gb", 50, 2048)):
        if d.get(k) not in (None, ""):
            try:
                v = float(d[k])
            except (TypeError, ValueError):
                raise HTTPException(400, f"{k} must be a number") from None
            if not lo <= v <= hi:
                raise HTTPException(400, f"{k} must be {lo}–{hi}")
            out[k] = int(v) if k == "boot_volume_gb" else v
    if d.get("availability_domain"):
        if not re.fullmatch(r"[A-Za-z0-9:._-]{3,120}", str(d["availability_domain"])):
            raise HTTPException(400, "availability domain looks wrong (e.g. Uocm:AP-MUMBAI-1-AD-1)")
        out["availability_domain"] = str(d["availability_domain"])
    if "assign_public_ip" in d and d["assign_public_ip"] is not None:
        out["assign_public_ip"] = bool(d["assign_public_ip"])
    if d.get("control_url"):
        u = str(d["control_url"]).strip().rstrip("/")
        if not re.fullmatch(r"https?://[A-Za-z0-9.\-:\[\]]+(:\d+)?", u):
            raise HTTPException(400, "control_url must look like http://<address>:8000")
        out["control_url"] = u
    return out


def _account_out(a: CloudAccounts, in_use: Optional[dict] = None) -> dict:
    return {"id": a.id, "provider": a.provider, "name": a.name, "region": a.region, "tenancy_ocid": a.tenancy_ocid,
            "user_ocid": a.user_ocid, "fingerprint": a.fingerprint, "compartment_ocid": a.compartment_ocid,
            "key_hint": a.key_hint, "defaults": a.defaults or {}, "last_test_at": _iso(a.last_test_at),
            "last_test_ok": a.last_test_ok, "last_test_error": a.last_test_error, "last_test_detail": a.last_test_detail,
            "created_by": a.created_by, "updated_by": a.updated_by, "created_at": _iso(a.created_at),
            "updated_at": _iso(a.updated_at), "in_use": in_use or {"jobs": 0, "load_balancers": 0}}


def _key_material(pem: str, passphrase: Optional[str], fingerprint: str) -> tuple[str, str]:
    """(key_enc, key_hint) after checking the PEM loads and matches the fingerprint."""
    try:
        key = oci.load_private_key(pem, passphrase or None)
    except oci.KeyError_ as e:
        raise HTTPException(400, str(e)) from None
    fp = oci.fingerprint(key)
    if fp != fingerprint:
        raise HTTPException(400, f"the private key's fingerprint is {fp}, but you entered {fingerprint} — this key belongs to a "
                                 "different API key (Identity → Users → your user → API keys lists each key's fingerprint)")
    enc = encrypt(json.dumps({"private_key": pem.strip() + "\n", "passphrase": passphrase or None}))
    return enc, f"RSA {key.key_size} · fingerprint …{fp[-11:]}"


async def _account(db: AsyncSession, aid: int) -> CloudAccounts:
    a = await db.get(CloudAccounts, aid)
    if not a:
        raise HTTPException(404, "cloud account not found")
    return a


async def _in_use(db: AsyncSession) -> dict:
    out: dict = {}
    for (aid,) in (await db.execute(select(WafCloudNodes.account_id).where(WafCloudNodes.state.in_(PV.ACTIVE_STATES)))).all():
        out.setdefault(aid, {"jobs": 0, "load_balancers": 0})["jobs"] += 1
    for (aid,) in (await db.execute(select(WafCloudLbs.account_id).where(WafCloudLbs.state != "DELETED"))).all():
        out.setdefault(aid, {"jobs": 0, "load_balancers": 0})["load_balancers"] += 1
    return out


class AccountIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    region: str = Field(min_length=3, max_length=64)
    tenancy_ocid: str = Field(max_length=255)
    user_ocid: str = Field(max_length=255)
    fingerprint: str = Field(max_length=64)
    compartment_ocid: Optional[str] = Field(None, max_length=255, description="empty = the tenancy (root compartment)")
    private_key: str = Field(min_length=1, max_length=20000, description="PEM; stored encrypted, never returned")
    passphrase: Optional[str] = Field(None, max_length=512)
    defaults: Optional[dict] = None


class AccountPatch(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=120)
    region: Optional[str] = Field(None, min_length=3, max_length=64)
    tenancy_ocid: Optional[str] = Field(None, max_length=255)
    user_ocid: Optional[str] = Field(None, max_length=255)
    fingerprint: Optional[str] = Field(None, max_length=64)
    compartment_ocid: Optional[str] = Field(None, max_length=255)
    private_key: Optional[str] = Field(None, max_length=20000)
    passphrase: Optional[str] = Field(None, max_length=512)
    defaults: Optional[dict] = None


def _region(v: str) -> str:
    v = v.strip().lower()
    if not oci.REGION_RE.match(v):
        raise HTTPException(400, "region must be an OCI region identifier like ap-mumbai-1 or us-ashburn-1")
    return v


def _fpr(v: str) -> str:
    f = oci.normalize_fingerprint(v)
    if not oci.FPR_RE.match(f):
        raise HTTPException(400, "fingerprint must look like 12:34:56:…:ef (16 hex pairs, shown next to the API key in OCI)")
    return f


@cloud_router.get("/accounts")
async def list_accounts(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Lists the Oracle Cloud accounts: region, tenancy / user / compartment OCIDs, key
    fingerprint and a key hint (never the private key or passphrase), launch defaults, the
    last connection test and how many node jobs / load balancers use each. Admin only."""
    _admin(user)
    use = await _in_use(db)
    rows = (await db.execute(select(CloudAccounts).order_by(CloudAccounts.name))).scalars().all()
    return standard_success_response(data=[_account_out(a, use.get(a.id)) for a in rows], message="cloud accounts")


@cloud_router.post("/accounts", status_code=201)
async def add_account(body: AccountIn, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_token)):
    """Adds an Oracle Cloud API key: tenancy, user and compartment OCIDs (empty compartment =
    the tenancy), region, fingerprint, private key PEM and optional passphrase. The key must
    load with the passphrase and its public-key fingerprint must equal the given fingerprint
    (400 with the exact reason otherwise). The key and passphrase are stored Fernet-encrypted
    (CRED_ENC_KEY) and never returned. Admin only, audited. Raises 409 for a duplicate name."""
    _admin(user)
    name = body.name.strip()
    if (await db.execute(select(CloudAccounts).where(CloudAccounts.name == name))).scalars().first():
        raise HTTPException(409, "a cloud account with this name already exists")
    tenancy = _ocid(body.tenancy_ocid, "tenancy", "tenancy OCID")
    comp = _ocid(body.compartment_ocid, "compartment", "compartment OCID", also=("tenancy",)) if body.compartment_ocid else tenancy
    fp = _fpr(body.fingerprint)
    enc, hint = _key_material(body.private_key, body.passphrase, fp)
    a = CloudAccounts(provider="oci", name=name, region=_region(body.region), tenancy_ocid=tenancy,
                      user_ocid=_ocid(body.user_ocid, "user", "user OCID"), fingerprint=fp, compartment_ocid=comp,
                      key_enc=enc, key_hint=hint, defaults=clean_defaults(body.defaults), created_by=_who(user), updated_by=_who(user))
    db.add(a)
    await db.flush()
    await audit(db, request, action="cloud.account.create", actor=user, target_type="cloud_account", target_id=name,
                detail={"region": a.region, "tenancy": tenancy, "user": a.user_ocid, "fingerprint": fp, "compartment": comp},
                commit=False)
    await db.commit()
    return standard_success_response(data=_account_out(a), message="Oracle Cloud account saved — run Test to check it")


@cloud_router.patch("/accounts/{aid}")
async def patch_account(aid: int, body: AccountPatch, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token)):
    """Edits an account: name, region, OCIDs, launch defaults, or replaces the key (private_key
    + passphrase; the fingerprint must match the new key, or the stored key when only the
    fingerprint changes). Changing credentials clears the last test. Never returns the key.
    Admin only, audited. Raises 404 / 409 (name taken) / 400 (validation)."""
    from utils.crypto import decrypt
    _admin(user)
    a = await _account(db, aid)
    changed = []
    if body.name is not None and body.name.strip() != a.name:
        if (await db.execute(select(CloudAccounts).where(CloudAccounts.name == body.name.strip(), CloudAccounts.id != aid))).scalars().first():
            raise HTTPException(409, "a cloud account with this name already exists")
        a.name = body.name.strip()
        changed.append("name")
    if body.region is not None:
        a.region = _region(body.region)
        changed.append("region")
    if body.tenancy_ocid is not None:
        a.tenancy_ocid = _ocid(body.tenancy_ocid, "tenancy", "tenancy OCID")
        changed.append("tenancy")
    if body.user_ocid is not None:
        a.user_ocid = _ocid(body.user_ocid, "user", "user OCID")
        changed.append("user")
    if body.compartment_ocid is not None:
        a.compartment_ocid = (_ocid(body.compartment_ocid, "compartment", "compartment OCID", also=("tenancy",))
                              if body.compartment_ocid.strip() else a.tenancy_ocid)
        changed.append("compartment")
    fp = _fpr(body.fingerprint) if body.fingerprint is not None else a.fingerprint
    if body.private_key:
        a.key_enc, a.key_hint = _key_material(body.private_key, body.passphrase, fp)
        changed.append("key")
    elif fp != a.fingerprint:
        stored = json.loads(decrypt(a.key_enc) or "{}")
        _, a.key_hint = _key_material(stored.get("private_key") or "", stored.get("passphrase"), fp)
    if fp != a.fingerprint:
        a.fingerprint = fp
        changed.append("fingerprint")
    if body.defaults is not None:
        a.defaults = clean_defaults(body.defaults)
        changed.append("defaults")
    if set(changed) & {"region", "tenancy", "user", "key", "fingerprint"}:
        a.last_test_at = a.last_test_ok = a.last_test_error = a.last_test_detail = None
    a.updated_by = _who(user)
    await audit(db, request, action="cloud.account.update", actor=user, target_type="cloud_account", target_id=a.name,
                detail={"changed": changed, "defaults": a.defaults if "defaults" in changed else None}, commit=False)
    await db.commit()
    await db.refresh(a)
    return standard_success_response(data=_account_out(a, (await _in_use(db)).get(a.id)), message="cloud account saved")


@cloud_router.delete("/accounts/{aid}")
async def delete_account(aid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Deletes an account (its encrypted key with it). Refused with 409 while node jobs are in
    flight or a Network Load Balancer created with it still exists — remove those first so no
    cloud resource is left unmanaged. Admin only, audited."""
    _admin(user)
    a = await _account(db, aid)
    use = (await _in_use(db)).get(aid)
    if use and (use["jobs"] or use["load_balancers"]):
        raise HTTPException(409, f"{a.name} is in use by {use['jobs']} node job(s) in flight and {use['load_balancers']} load "
                                 "balancer(s) — remove them in WAF → Admin first")
    await db.delete(a)
    await audit(db, request, action="cloud.account.delete", actor=user, target_type="cloud_account", target_id=a.name, commit=False)
    await db.commit()
    return standard_success_response(data={"id": aid}, message="cloud account deleted")


@cloud_router.post("/accounts/{aid}/test")
async def test_account(aid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Tests the API key against Oracle Cloud: reads the user (signature + key) and the
    region's availability domains, stores the result (ok, error, user name, ADs) and returns
    it. A failed test is a 200 with ok=false and OCI's message. Admin only, audited."""
    _admin(user)
    a = await _account(db, aid)
    a.last_test_at = _now()
    detail = None
    try:
        async with oci.client_for(a, interactive=True) as c:
            u = await c.get_user(a.user_ocid)
            ads = await c.list_availability_domains(a.tenancy_ocid)
        detail = {"user": u.get("name"), "availability_domains": [x.get("name") for x in ads]}
        a.last_test_ok, a.last_test_error, a.last_test_detail = True, None, detail
    except oci.OciError as e:
        a.last_test_ok, a.last_test_error, a.last_test_detail = False, str(e), None
    except (oci.KeyError_, RuntimeError) as e:
        a.last_test_ok, a.last_test_error, a.last_test_detail = False, f"the stored key cannot be used: {e}", None
    await audit(db, request, action="cloud.account.test", actor=user, target_type="cloud_account", target_id=a.name,
                outcome="success" if a.last_test_ok else "failure", detail={"error": a.last_test_error}, commit=False)
    await db.commit()
    await db.refresh(a)
    return standard_success_response(data={**_account_out(a), "ok": bool(a.last_test_ok)},
                                     message="connection works" if a.last_test_ok else "connection failed")


async def _lookup(db, aid: int, user: dict, fn):
    _admin(user)
    a = await _account(db, aid)
    try:
        async with oci.client_for(a, interactive=True) as c:
            return await fn(c, a)
    except oci.OciError as e:
        _oci_http(e)
    except (oci.KeyError_, RuntimeError) as e:
        raise HTTPException(400, f"the stored key cannot be used: {e}")


@cloud_router.get("/accounts/{aid}/availability-domains")
async def lookup_ads(aid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Live: the region's availability domains (names). Admin only. 424/502 with OCI's message
    when the call fails."""
    async def f(c, a):
        return [{"name": x.get("name")} for x in await c.list_availability_domains(a.tenancy_ocid)]
    return standard_success_response(data=await _lookup(db, aid, user, f), message="availability domains")


@cloud_router.get("/accounts/{aid}/subnets")
async def lookup_subnets(aid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Live: the subnets of the account's compartment with their VCN, CIDR, public/private
    (prohibitPublicIpOnVnic) and AD (null = regional). Admin only."""
    async def f(c, a):
        vcns = {v["id"]: v.get("displayName") for v in await c.list_vcns(a.compartment_ocid)}
        return [{"id": s["id"], "name": s.get("displayName"), "cidr": s.get("cidrBlock"), "vcn_id": s.get("vcnId"),
                 "vcn": vcns.get(s.get("vcnId")), "public": not s.get("prohibitPublicIpOnVnic"),
                 "availability_domain": s.get("availabilityDomain")} for s in await c.list_subnets(a.compartment_ocid)]
    return standard_success_response(data=await _lookup(db, aid, user, f), message="subnets")


@cloud_router.get("/accounts/{aid}/shapes")
async def lookup_shapes(aid: int, availability_domain: Optional[str] = Query(None, max_length=120),
                        image_id: Optional[str] = Query(None, max_length=255), db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token)):
    """Live: VM shapes offered in the AD (and for the image), with flexible OCPU / memory
    ranges. Admin only."""
    async def f(c, a):
        out, seen = [], set()
        for s in await c.list_shapes(a.compartment_ocid, availability_domain, image_id):
            n = s.get("shape")
            if not n or n in seen or not n.startswith("VM."):
                continue
            seen.add(n)
            o, m = s.get("ocpuOptions") or {}, s.get("memoryOptions") or {}
            out.append({"shape": n, "flexible": bool(s.get("isFlexible")), "ocpus": s.get("ocpus"), "memory_gb": s.get("memoryInGBs"),
                        "ocpus_min": o.get("min"), "ocpus_max": o.get("max"), "memory_min_gb": m.get("minInGBs"),
                        "memory_max_gb": m.get("maxInGBs"), "processor": s.get("processorDescription"),
                        "billing": s.get("billingType")})
        return sorted(out, key=lambda x: x["shape"])
    return standard_success_response(data=await _lookup(db, aid, user, f), message="shapes")


@cloud_router.get("/accounts/{aid}/images")
async def lookup_images(aid: int, shape: Optional[str] = Query(None, max_length=80),
                        marketplace: bool = Query(True, description="also look up CentOS Stream / Rocky / AlmaLinux Marketplace images"),
                        db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Live (v9.1): every image the gateway VM can be launched from, compatible with the shape,
    grouped by OS family — `families`: [{os, version, label, source platform|custom|marketplace,
    supported, images: [{id, name, created, subscribed, listing_id?}], needs_agreement?}] ordered
    Oracle Linux, Ubuntu, the other platform images, custom images, then Marketplace listings for
    CentOS Stream / Rocky Linux / AlmaLinux (newest versions first). A Marketplace image whose
    terms were not accepted in the compartment is listed with `subscribed: false` — launching it
    fails until POST …/images/subscribe is called. `images` is the flat list (newest first per
    family) for older consoles; `note` explains a partial Marketplace lookup (missing policy).
    Families that cannot run the gateway installer (Windows) carry `supported: false`.
    Admin only."""
    from cloud import images as IM

    async def f(c, a):
        plat = IM.group_platform(await c.list_images(a.compartment_ocid, shape))
        mk, note = (await IM.discover_marketplace(c, a.compartment_ocid, shape, cache_key=f"acct-{a.id}")) if marketplace else ([], None)
        fams = plat + mk
        return {"families": fams, "images": IM.flat(fams), "note": note, "shape": shape}
    return standard_success_response(data=await _lookup(db, aid, user, f), message="images")


class SubscribeIn(BaseModel):
    listing_id: str = Field(min_length=8, max_length=255, description="App Catalog listing OCID")
    version: str = Field(min_length=1, max_length=120, description="listingResourceVersion")


@cloud_router.get("/accounts/{aid}/images/agreements")
async def image_agreements(aid: int, listing_id: str = Query(..., min_length=8, max_length=255),
                           version: str = Query(..., min_length=1, max_length=120),
                           db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """v9.1: the terms a Marketplace image requires before it can be launched — links to the
    publisher's EULA and Oracle's terms of use for that listing version (what
    POST …/images/subscribe accepts). Admin only."""
    async def f(c, a):
        agr = await c.get_app_catalog_agreements(listing_id, version)
        return {"listing_id": listing_id, "version": version, "eula_link": agr.get("eulaLink"),
                "oracle_terms_of_use_link": agr.get("oracleTermsOfUseLink"), "time_retrieved": agr.get("timeRetrieved")}
    return standard_success_response(data=await _lookup(db, aid, user, f), message="agreements")


@cloud_router.post("/accounts/{aid}/images/subscribe")
async def image_subscribe(aid: int, body: SubscribeIn, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token)):
    """v9.1: accept a Marketplace image's terms for the account's compartment (OCI App Catalog
    subscription: the agreements are fetched and signed for the listing version) so the image
    can be launched. Needs the OCI policy `manage app-catalog-listing` for the RADIS user.
    Admin only, audited (listing, version, the accepted links)."""
    from cloud import images as IM
    _admin(user)
    a = await _account(db, aid)
    try:
        async with oci.client_for(a, interactive=True) as c:
            res = await IM.subscribe(c, a.compartment_ocid, body.listing_id, body.version)
    except oci.OciError as e:
        _oci_http(e)
    except (oci.KeyError_, RuntimeError) as e:
        raise HTTPException(400, f"the stored key cannot be used: {e}")
    await audit(db, request, action="cloud.image.subscribe", actor=user, target_type="cloud_account", target_id=str(a.id),
                detail={"listing_id": body.listing_id, "version": body.version, "eula_link": res.get("eula_link"),
                        "oracle_terms_of_use_link": res.get("oracle_terms_of_use_link")})
    sub = res.get("subscription") or {}
    return standard_success_response(
        data={"subscribed": True, "listing_id": body.listing_id, "version": body.version, "image_id": sub.get("listingResourceId"),
              "eula_link": res.get("eula_link"), "oracle_terms_of_use_link": res.get("oracle_terms_of_use_link")},
        message=f"terms accepted — {sub.get('displayName') or body.listing_id} {body.version} can be launched in this compartment")


@cloud_router.get("/accounts/{aid}/instances")
async def lookup_instances(aid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Live: running VMs of the compartment with their primary private / public IP — to pick
    the EXISTING gateway VM as a load balancer backend. Admin only."""
    async def f(c, a):
        insts = (await c.list_instances(a.compartment_ocid))[:60]
        atts = await c.list_vnic_attachments(a.compartment_ocid)
        by_inst: dict = {}
        for x in atts:
            if x.get("lifecycleState") == "ATTACHED":
                by_inst.setdefault(x.get("instanceId"), []).append(x.get("vnicId"))
        out = []
        for i in insts:
            ips = {}
            for vid in by_inst.get(i["id"], [])[:3]:
                v = await c.get_vnic(vid)
                if v.get("isPrimary") or not ips:
                    ips = {"private_ip": v.get("privateIp"), "public_ip": v.get("publicIp")}
            out.append({"id": i["id"], "name": i.get("displayName"), "state": i.get("lifecycleState"), "shape": i.get("shape"),
                        "availability_domain": i.get("availabilityDomain"), **ips})
        return out
    return standard_success_response(data=await _lookup(db, aid, user, f), message="instances")


# ── SSH keys ─────────────────────────────────────────────────────────────────
def _key_out(k: SshKeys) -> dict:
    return {"id": k.id, "name": k.name, "public_key": k.public_key, "fingerprint": k.fingerprint, "key_type": k.key_type,
            "bits": k.bits, "comment": k.comment, "add_to_gateways": bool(k.add_to_gateways), "created_by": k.created_by,
            "created_at": _iso(k.created_at),
            # v9.15.1: whether the private half is stored - never the key itself
            "has_private_key": bool(k.private_enc), "private_by": k.private_by if k.private_enc else None,
            "private_at": _iso(k.private_at) if k.private_enc else None}


class SshKeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    public_key: str = Field(min_length=20, max_length=16000)
    add_to_gateways: bool = True


class SshKeyPatch(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=120)
    add_to_gateways: Optional[bool] = None


@cloud_router.get("/ssh-keys")
async def list_ssh_keys(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Lists the admin SSH public keys with type, size, SHA256 fingerprint and whether they go
    into every gateway VM RADIS creates. Admin only."""
    _admin(user)
    rows = (await db.execute(select(SshKeys).order_by(SshKeys.name))).scalars().all()
    return standard_success_response(data=[_key_out(k) for k in rows], message="ssh keys")


@cloud_router.post("/ssh-keys", status_code=201)
async def add_ssh_key(body: SshKeyIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Adds an SSH public key (ssh-ed25519, ssh-rsa ≥ 2048 bits, ecdsa-sha2-nistp256/384/521;
    one OpenSSH line). Rejects private keys, malformed keys and duplicates (409, same
    fingerprint). Admin only, audited."""
    _admin(user)
    try:
        p = SK.parse(body.public_key)
    except SK.SshKeyError as e:
        raise HTTPException(400, str(e)) from None
    dup = (await db.execute(select(SshKeys).where(SshKeys.fingerprint == p["fingerprint"]))).scalars().first()
    if dup:
        raise HTTPException(409, f"this key is already stored as “{dup.name}” ({p['fingerprint']})")
    k = SshKeys(name=body.name.strip(), public_key=p["public_key"], fingerprint=p["fingerprint"], key_type=p["key_type"],
                bits=p["bits"], comment=p["comment"], add_to_gateways=body.add_to_gateways, created_by=_who(user))
    db.add(k)
    await db.flush()
    await audit(db, request, action="cloud.ssh_key.create", actor=user, target_type="ssh_key", target_id=k.name,
                detail={"fingerprint": k.fingerprint, "type": k.key_type, "add_to_gateways": k.add_to_gateways}, commit=False)
    await db.commit()
    return standard_success_response(data=_key_out(k), message="SSH key added")


@cloud_router.patch("/ssh-keys/{kid}")
async def patch_ssh_key(kid: int, body: SshKeyPatch, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token)):
    """Renames a key or changes whether it goes into new gateway machines (existing VMs keep
    their keys). Admin only, audited. Raises 404."""
    _admin(user)
    k = await db.get(SshKeys, kid)
    if not k:
        raise HTTPException(404, "SSH key not found")
    if body.name is not None:
        k.name = body.name.strip()
    if body.add_to_gateways is not None:
        k.add_to_gateways = body.add_to_gateways
    await audit(db, request, action="cloud.ssh_key.update", actor=user, target_type="ssh_key", target_id=k.name,
                detail=body.model_dump(exclude_none=True), commit=False)
    await db.commit()
    await db.refresh(k)
    return standard_success_response(data=_key_out(k), message="SSH key saved")


class SshPrivateIn(BaseModel):
    private_key: str = Field(min_length=100, max_length=20000, description="the private half, OpenSSH or PEM text")
    passphrase: Optional[str] = Field(None, max_length=1024)


@cloud_router.put("/ssh-keys/{kid}/private-key")
async def put_ssh_private_key(kid: int, body: SshPrivateIn, request: Request, db: AsyncSession = Depends(get_async_db),
                              user: dict = Depends(verify_token)):
    """v9.15.1: stores the PRIVATE half of an SSH key, so that the console can sign in to the gateway machines
    this key was attached to when they were created (restart, host logs, Update gateways) - without
    preparing each host. The key must be the pair of the stored public key (400 when its fingerprint
    differs), a passphrase-protected key needs `passphrase`. It is stored Fernet-encrypted without the
    passphrase, is never returned by any endpoint and never written to a log or the audit log (the audit
    entry holds the fingerprint). Admin only. Raises 404, 400 for an unreadable key or a wrong pair."""
    from utils.crypto import encrypt
    from waf_engine import node_ssh as SSH
    _admin(user)
    k = await db.get(SshKeys, kid)
    if not k:
        raise HTTPException(404, "SSH key not found")
    try:
        got = SSH.load_private_key(body.private_key, body.passphrase)
    except SSH.SshError as e:
        raise HTTPException(503 if e.code == "no_library" else 400, str(e)) from None
    if got["fingerprint"] != k.fingerprint:
        raise HTTPException(400, f"this private key is not the pair of “{k.name}”: its fingerprint is {got['fingerprint']}, the stored "
                                 f"public key has {k.fingerprint}")
    k.private_enc, k.private_by, k.private_at = encrypt(got["private"]), _who(user), datetime.now(timezone.utc)
    await audit(db, request, action="cloud.ssh_key.private.store", actor=user, target_type="ssh_key", target_id=k.name,
                detail={"fingerprint": k.fingerprint}, commit=False)
    await db.commit()
    await db.refresh(k)
    return standard_success_response(data=_key_out(k), message="private key stored - the console can now sign in to the machines that have this key")


@cloud_router.delete("/ssh-keys/{kid}/private-key")
async def delete_ssh_private_key(kid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """v9.15.1: removes the stored private half of a key. Hosts that are reached with it can no longer be
    reached from the console until it is stored again or another key is chosen for them. The public key
    and the machines are not touched. Admin only, audited. Raises 404."""
    _admin(user)
    k = await db.get(SshKeys, kid)
    if not k:
        raise HTTPException(404, "SSH key not found")
    k.private_enc = k.private_by = k.private_at = None
    await audit(db, request, action="cloud.ssh_key.private.delete", actor=user, target_type="ssh_key", target_id=k.name,
                detail={"fingerprint": k.fingerprint}, commit=False)
    await db.commit()
    await db.refresh(k)
    return standard_success_response(data=_key_out(k), message="private key removed")


@cloud_router.delete("/ssh-keys/{kid}")
async def delete_ssh_key(kid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Deletes a key from RADIS. VMs created earlier keep it in their authorized_keys
    (remove it there by hand). Admin only, audited. Raises 404."""
    _admin(user)
    k = await db.get(SshKeys, kid)
    if not k:
        raise HTTPException(404, "SSH key not found")
    await db.delete(k)
    await audit(db, request, action="cloud.ssh_key.delete", actor=user, target_type="ssh_key", target_id=k.name,
                detail={"fingerprint": k.fingerprint}, commit=False)
    await db.commit()
    return standard_success_response(data={"id": kid}, message="SSH key deleted — VMs created earlier still have it")


# ── node jobs ────────────────────────────────────────────────────────────────
def job_out(n: WafCloudNodes, groups: dict, gws: dict) -> dict:
    g = gws.get(n.gateway_id)
    grp = groups.get(n.group_id)
    if n.state in ("removing", "remove_failed", "removed"):
        steps = [{"step": s, "label": lbl} for s, lbl in PV.REMOVE_STEPS if s != "terminate" or n.mode == "automatic"]
    else:
        steps = [{"step": s, "label": lbl} for s, lbl in PV.steps_for(n)]
    order = [s["step"] for s in steps]
    cur = n.step if n.step in order else None
    for s in steps:
        if n.state in ("done", "removed"):
            s["status"] = "done"
        elif cur is None:
            s["status"] = "pending"
        elif order.index(s["step"]) < order.index(cur):
            s["status"] = "done"
        elif s["step"] == cur:
            s["status"] = "failed" if n.state in ("failed", "remove_failed") else "current"
        else:
            s["status"] = "pending"
    end = n.finished_at or _now()
    from api.v1.waf_gateway_api import _gw_out
    gs = _gw_out(g) if g else None
    st = BS.code_state(n)
    return {"id": n.id, "mode": n.mode, "group": {"id": n.group_id, "name": grp.name if grp else None},
            "account_id": n.account_id, "gateway": {"id": n.gateway_id, "name": n.gateway_name,
                                                    "status": gs["status"] if gs else "deleted",
                                                    "agent_version": gs["agent_version"] if gs else None},
            "display_name": n.display_name, "state": n.state, "step": n.step, "phase": n.phase, "error": n.error,
            "steps": steps, "timeline": list(reversed(n.steps or []))[:60], "instance_ocid": n.instance_ocid,
            "instance_state": n.instance_state, "private_ip": n.private_ip, "public_ip": n.public_ip, "shape": n.shape,
            "ocpus": n.ocpus, "memory_gb": n.memory_gb, "availability_domain": n.availability_domain, "subnet_id": n.subnet_id,
            "image_id": n.image_id, "lb_backend": bool(n.lb_backend), "autoscale": bool(n.autoscale),
            "installer": {"state": st, "expires_at": _iso(n.bootstrap_expires_at), "used_at": _iso(n.bootstrap_used_at)}
            if n.mode == "manual" or n.bootstrap_sha256 else None,
            "created_by": n.created_by, "created_at": _iso(n.created_at), "finished_at": _iso(n.finished_at),
            "elapsed_s": int((end - (n.created_at or end)).total_seconds()),
            "step_elapsed_s": int((_now() - n.step_started_at).total_seconds()) if n.step_started_at and n.state in PV.ACTIVE_STATES else None,
            "actions": {"retry": n.state in ("failed", "remove_failed"),
                        "remove": n.state not in ("removing", "removed"),
                        "regenerate": n.mode == "manual" and n.state not in ("removing", "removed", "remove_failed"),
                        "dismiss": n.state == "removed"}}


async def _maps(db: AsyncSession) -> tuple[dict, dict]:
    groups = {x.id: x for x in (await db.execute(select(WafGatewayGroups))).scalars().all()}
    gws = {x.id: x for x in (await db.execute(select(WafGateways))).scalars().all()}
    return groups, gws


async def lb_out(db: AsyncSession, lb: Optional[WafCloudLbs], grp: Optional[WafGatewayGroups], gws: dict) -> Optional[dict]:
    if lb is None:
        return None
    hosts = await PV.group_hostnames(db, grp) if grp else []
    bl = []
    for b in lb.backends or []:
        g = gws.get(b.get("gateway_id"))
        bl.append({**b, "gateway": g.name if g else None,
                   "state": "added" if all(b.get(s) == "added" for s in oci.LISTENER_PORTS) else
                   "adding" if any(b.get(s) == "adding" for s in oci.LISTENER_PORTS) else
                   "removing" if any(b.get(s) == "removing" for s in oci.LISTENER_PORTS) else b.get("http") or "planned"})
    return {"group_id": lb.group_id, "account_id": lb.account_id, "nlb_ocid": lb.nlb_ocid, "name": lb.display_name,
            "state": lb.state, "public_ip": lb.public_ip, "subnet_id": lb.subnet_id, "backends": bl, "last_error": lb.last_error,
            "hostnames": hosts,
            "dns_hint": (f"Point {', '.join(hosts[:8]) + (' …' if len(hosts) > 8 else '')} at {lb.public_ip} (A records)"
                         if lb.public_ip and hosts else f"Point your hostnames at {lb.public_ip}" if lb.public_ip else None),
            "created_at": _iso(lb.created_at), "updated_at": _iso(lb.updated_at)}


_NB_CACHE: dict = {}          # (account id, nodebalancer id) -> (fetched at, {ipv4, hostname, label})


async def cloud_lb_out(db: AsyncSession, grp: WafGatewayGroups) -> Optional[dict]:
    """v9.11.0 - the cloud load balancer in front of a group that is not Oracle Cloud's (today: a Linode
    NodeBalancer), so the group card can show its address like the OCI Network Load Balancer's. The address of
    a NodeBalancer RADIS created is stored with the group; one you picked is asked from Linode (kept 10 min)."""
    cloud = grp.cloud if isinstance(getattr(grp, "cloud", None), dict) else {}
    t = cloud.get("template") or {}
    if getattr(grp, "front_door", None) != "cloud_lb" or cloud.get("provider") != "linode" or not t.get("nodebalancer_id"):
        return None
    nb_id = str(t["nodebalancer_id"])
    meta = cloud.get("nodebalancer") if str((cloud.get("nodebalancer") or {}).get("id")) == nb_id else None
    info = {"ipv4": (meta or {}).get("ipv4"), "hostname": (meta or {}).get("hostname"), "label": (meta or {}).get("label")}
    err = None
    if not info["ipv4"]:
        key = (cloud.get("account_id"), nb_id)
        hit = _NB_CACHE.get(key)
        if hit and (_now() - hit[0]).total_seconds() < 600:
            info = hit[1]
        else:
            from cloud import multicloud as MC
            from models.cloudmon_model import CloudMonAccounts
            acct = await db.get(CloudMonAccounts, cloud.get("account_id")) if cloud.get("account_id") else None
            if acct is None:
                err = "the Linode account of this group no longer exists"
            else:
                try:
                    c = await MC.client_for(acct)
                    try:
                        nb = await MC._linode(c, "GET", f"/nodebalancers/{int(nb_id)}", op="read NodeBalancer")
                    finally:
                        await c.__aexit__(None, None, None)
                    info = {"ipv4": (nb or {}).get("ipv4"), "hostname": (nb or {}).get("hostname"), "label": (nb or {}).get("label")}
                    _NB_CACHE[key] = (_now(), info)
                except Exception as e:                           # noqa: BLE001
                    err = f"Linode did not return the NodeBalancer: {getattr(e, 'message', None) or e}"[:300]
    hosts = await PV.group_hostnames(db, grp)
    ip = info.get("ipv4")
    return {"group_id": grp.id, "provider": "linode", "kind": "Linode NodeBalancer", "id": nb_id, "name": info.get("label"),
            "public_ip": ip, "hostname": info.get("hostname"), "ports": (meta or {}).get("ports") or [80, 443],
            "created_by_guardlynx": bool((meta or {}).get("created_by_guardlynx")), "proxy_protocol": bool(t.get("proxy_protocol")),
            "error": err, "hostnames": hosts,
            "dns_hint": (f"Point {', '.join(hosts[:8]) + (' …' if len(hosts) > 8 else '')} at {ip} (A records)" if ip and hosts
                         else f"Point your hostnames at {ip}" if ip else None)}


@waf_cloud_router.get("/overview")
async def overview(request: Request, group_id: Optional[int] = Query(None), include_removed: bool = Query(False),
                   db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Everything WAF → Admin needs for adding nodes: whether Oracle Cloud accounts exist (their
    summary with defaults for admins), SSH keys (fingerprints), the node jobs with their step
    timelines (removed ones only with include_removed), every group's Network Load Balancer,
    the automatic-scaling readiness per group (why it would or would not act), the suggested
    RADIS URL for new nodes and the GeoIP files the server can hand to new nodes.
    v9.11.0: `cloud_load_balancers` - for a group behind a Linode NodeBalancer: its `public_ip`, `hostname`,
    `name`, `ports`, whether RADIS created it and the `dns_hint` (which hostnames to point at it);
    `error` when Linode could not be asked for the address."""
    is_admin = user.get("role") in ("super_admin", "admin")
    accts = (await db.execute(select(CloudAccounts).order_by(CloudAccounts.name))).scalars().all()
    keys = (await db.execute(select(SshKeys).order_by(SshKeys.name))).scalars().all()
    groups, gws = await _maps(db)
    q = select(WafCloudNodes).order_by(WafCloudNodes.id.desc())
    if group_id:
        q = q.where(WafCloudNodes.group_id == group_id)
    if not include_removed:
        q = q.where(WafCloudNodes.state != "removed")
    jobs = (await db.execute(q.limit(200))).scalars().all()
    lbs = (await db.execute(select(WafCloudLbs))).scalars().all()
    autos = {}
    for grp in groups.values():
        p = await PV.autoscale_plan(db, grp)
        autos[grp.id] = {k: v for k, v in p.items() if k not in ("account", "spec")} | {
            "account": p["account"].name if p["account"] else None}
    return standard_success_response(data={
        "accounts": [{"id": a.id, "name": a.name, "region": a.region, "last_test_ok": a.last_test_ok,
                      "defaults": a.defaults or {}} for a in accts] if is_admin else [],
        "accounts_count": len(accts), "ssh_keys": [{"id": k.id, "name": k.name, "fingerprint": k.fingerprint,
                                                    "key_type": k.key_type, "add_to_gateways": bool(k.add_to_gateways)} for k in keys],
        "jobs": [job_out(n, groups, gws) for n in jobs],
        "load_balancers": [await lb_out(db, lb, groups.get(lb.group_id), gws) for lb in lbs if lb.state != "DELETED"],
        "cloud_load_balancers": [x for x in [await cloud_lb_out(db, g) for g in groups.values()] if x],     # v9.11.0: Linode NodeBalancer
        "autoscale": autos, "control_url": control_url(request), "geoip_files": sorted(BS.geoip_files()),
        "steps": {"automatic": PV.AUTO_STEPS, "manual": PV.MANUAL_STEPS, "remove": PV.REMOVE_STEPS},
    }, message="cloud overview")


class AutoSpec(BaseModel):
    account_id: int
    count: int = Field(1, ge=1, le=3)
    shape: str = Field(min_length=3, max_length=80, pattern=r"^[A-Za-z0-9._-]+$")
    ocpus: Optional[float] = Field(None, ge=1, le=64)
    memory_gb: Optional[float] = Field(None, ge=1, le=1024)
    image_id: str = Field(max_length=255)
    availability_domain: str = Field(min_length=3, max_length=120, pattern=r"^[A-Za-z0-9:._-]+$")
    subnet_id: str = Field(max_length=255)
    assign_public_ip: bool = True
    boot_volume_gb: Optional[int] = Field(None, ge=50, le=2048)
    ssh_key_ids: Optional[list[int]] = Field(None, description="null = every key flagged 'add to new gateway machines'")
    nlb: bool = Field(True, description="put an OCI Network Load Balancer in front of the group")
    nlb_subnet_id: Optional[str] = Field(None, max_length=255, description="public subnet for the NLB (default: the node subnet)")
    control_url: Optional[str] = Field(None, max_length=500, description="RADIS URL the new VMs call (default: this console's)")


class ExistingNode(BaseModel):
    node_id: int
    private_ip: Optional[str] = Field(None, max_length=64)
    instance_ocid: Optional[str] = Field(None, max_length=255)


class PreflightIn(AutoSpec):
    group_id: Optional[int] = None


async def _resolve_spec(db: AsyncSession, body: AutoSpec, request: Request) -> tuple[CloudAccounts, dict, str, list[int]]:
    acct = await _account(db, body.account_id)
    _ocid(body.subnet_id, "subnet", "subnet")
    _ocid(body.image_id, "image", "image")
    if body.nlb_subnet_id:
        _ocid(body.nlb_subnet_id, "subnet", "load balancer subnet")
    url = (body.control_url or "").strip().rstrip("/") or (acct.defaults or {}).get("control_url") or control_url(request)
    if not re.fullmatch(r"https?://[A-Za-z0-9.\-:\[\]]+(:\d+)?", url):
        raise HTTPException(400, "the RADIS URL must look like http://<address>:8000")
    if body.ssh_key_ids is None:
        kids = [k.id for k in (await db.execute(select(SshKeys).where(SshKeys.add_to_gateways.is_(True)))).scalars().all()]
    else:
        have = {k for (k,) in (await db.execute(select(SshKeys.id).where(SshKeys.id.in_(body.ssh_key_ids or [-1])))).all()}
        missing = [i for i in body.ssh_key_ids if i not in have]
        if missing:
            raise HTTPException(404, f"unknown SSH key id(s): {', '.join(map(str, missing))}")
        kids = list(body.ssh_key_ids)
    spec = {"shape": body.shape, "ocpus": body.ocpus, "memory_gb": body.memory_gb, "boot_volume_gb": body.boot_volume_gb,
            "availability_domain": body.availability_domain, "subnet_id": body.subnet_id, "image_id": body.image_id,
            "assign_public_ip": body.assign_public_ip, "ssh_key_ids": kids}
    return acct, spec, url, kids


async def _run_preflight(acct, spec: dict, url: str, nlb_subnet: Optional[str], nkeys: int) -> list[dict]:
    try:
        async with oci.client_for(acct, interactive=True) as c:
            return await PV.preflight(c, acct, spec, url, nlb_subnet, ssh_keys=nkeys)
    except (oci.KeyError_, RuntimeError) as e:
        return [PV._c("credentials", "error", f"the stored key cannot be used: {e}", "replace the key under Cloud & SSH keys")]


def _preflight_detail(checks: list[dict]) -> str:
    errs = [c for c in checks if c["level"] == "error"]
    return "preflight failed — nothing was created: " + " • ".join(
        c["message"] + (f" (fix: {c['fix']})" if c.get("fix") else "") for c in errs)


@waf_cloud_router.post("/preflight")
async def run_preflight(body: PreflightIn, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token)):
    """Checks an automatic node spec in Oracle Cloud without creating anything: API key,
    subnet (public IP allowed?), default route (NAT / internet gateway), security lists (TCP
    80/443 from 0.0.0.0/0, egress to RADIS), the RADIS URL the VM will call (refuses
    localhost; warns for a private address outside the VCN), shape / OCPUs / memory in the AD
    for the image, the NLB subnet (public, 80/443 open) and SSH keys. Returns the checks with
    exact fixes and ok=true when there is no error. Admin only."""
    _admin(user)
    acct, spec, url, kids = await _resolve_spec(db, body, request)
    lb = (await db.execute(select(WafCloudLbs).where(WafCloudLbs.group_id == body.group_id))).scalars().first() if body.group_id else None
    nlb_subnet = (body.nlb_subnet_id or spec["subnet_id"]) if body.nlb and not (lb and lb.state not in ("DELETED",)) else None
    checks = await _run_preflight(acct, spec, url, nlb_subnet, len(kids))
    ok = not any(c["level"] == "error" for c in checks)
    return standard_success_response(data={"ok": ok, "checks": checks, "control_url": url},
                                     message="preflight passed" if ok else "preflight found problems")


async def _existing_backends(db: AsyncSession, acct: CloudAccounts, grp: WafGatewayGroups, existing: list[ExistingNode]) -> list[dict]:
    out = []
    for e in existing:
        g = await db.get(WafGateways, e.node_id)
        if not g:
            raise HTTPException(404, f"gateway {e.node_id} not found")
        if g.group_id not in (None, grp.id):
            raise HTTPException(409, f"gateway {g.name} belongs to another group")
        ip = (e.private_ip or "").strip() or None
        if not ip and e.instance_ocid:
            try:
                async with oci.client_for(acct, interactive=True) as c:
                    ip = (await c.primary_ips(acct.compartment_ocid, e.instance_ocid)).get("private_ip")
            except oci.OciError as er:
                _oci_http(er)
        if not ip:
            raise HTTPException(400, f"{g.name}: pick its OCI instance or type its private IP — the load balancer sends traffic there")
        try:
            if not ipaddress.ip_address(ip).is_private:
                raise HTTPException(400, f"{g.name}: {ip} is not a private address — the NLB reaches backends on their private IP")
        except ValueError:
            raise HTTPException(400, f"{g.name}: '{ip}' is not an IP address") from None
        g.group_id = grp.id
        out.append({"ip": ip, "gateway_id": g.id, "instance_ocid": e.instance_ocid})
    return out


async def _create_automatic(db: AsyncSession, request: Request, user: dict, grp: WafGatewayGroups, body: AutoSpec,
                            existing: list[ExistingNode]) -> dict:
    acct, spec, url, kids = await _resolve_spec(db, body, request)
    lb = (await db.execute(select(WafCloudLbs).where(WafCloudLbs.group_id == grp.id))).scalars().first()
    has_lb = lb is not None and lb.state not in ("DELETED",)
    if has_lb and lb.state in ("DELETING", "FAILED"):
        raise HTTPException(409, f"the group's load balancer is {lb.state} — wait / delete it before adding nodes")
    nlb_subnet = (body.nlb_subnet_id or spec["subnet_id"]) if body.nlb and not has_lb else None
    checks = await _run_preflight(acct, spec, url, nlb_subnet, len(kids))
    if any(c["level"] == "error" for c in checks):
        raise HTTPException(400, _preflight_detail(checks))
    ex = await _existing_backends(db, acct, grp, existing) if (body.nlb and not has_lb) else []
    notes = []
    if grp.mode != "active_active":
        notes.append(f"Group {grp.name} is now active-active: every node serves; DNS points at the load balancer instead of the "
                     f"virtual IP {grp.virtual_ip or ''}".strip())
        grp.mode = "active_active"
    if body.nlb and not has_lb:
        lb = await PV.ensure_lb(db, grp, acct.id, nlb_subnet, ex, _who(user))
    lb_backend = bool(body.nlb or has_lb)
    jobs = await PV.create_automatic_jobs(db, grp, acct, spec, body.count, url, _who(user), lb_backend)
    grp.updated_by = _who(user)
    await audit(db, request, action="waf.cloud.nodes.create", actor=user, target_type="waf_gateway_group", target_id=grp.name,
                detail={"mode": "automatic", "account": acct.name, "count": body.count, "shape": body.shape,
                        "nodes": [j.gateway_name for j in jobs], "nlb": lb_backend, "existing_backends": [e["ip"] for e in ex]},
                commit=False)
    await db.commit()
    groups, gws = await _maps(db)
    warns = [c for c in checks if c["level"] == "warn"]
    notes.append("RADIS now creates the VM(s): follow the steps under WAF → Admin → Node jobs (about 10–15 min).")
    if lb_backend:
        notes.append("When the load balancer is active, point your hostnames at its public IP (shown on the job and the group).")
    return {"group": {"id": grp.id, "name": grp.name, "mode": grp.mode}, "jobs": [job_out(j, groups, gws) for j in jobs],
            "warnings": warns, "notes": notes, "load_balancer": await lb_out(db, lb, grp, gws) if lb_backend else None}


class AutoEnableIn(BaseModel):
    name: str = Field(min_length=2, max_length=120, pattern=r"^[A-Za-z0-9 _.-]+$")
    description: Optional[str] = Field(None, max_length=1000)
    all_sites: bool = True
    site_ids: Optional[list[int]] = None
    dns_provider_id: Optional[int] = None
    existing: list[ExistingNode] = Field(default_factory=list, max_length=8)
    automatic: AutoSpec


@waf_cloud_router.post("/enable-ha", status_code=201)
async def enable_ha_automatic(body: AutoEnableIn, request: Request, db: AsyncSession = Depends(get_async_db),
                              user: dict = Depends(verify_token)):
    """Enable HA — Automatic in Oracle Cloud: runs the preflight (400 with the exact fixes,
    nothing created), creates an active-active group, moves the chosen existing gateways in
    (each with its OCI instance or private IP as load balancer backend), registers 1–3 new
    gateways and starts one job per VM (cloud-init with a one-time code → gateway online →
    OCI Network Load Balancer, TCP 80/443, FIVE_TUPLE, client IP preserved). Admin only,
    audited. Raises 404 for unknown account / sites / provider / gateway, 409 for a duplicate
    group name."""
    _admin(user)
    if (await db.execute(select(WafGatewayGroups).where(WafGatewayGroups.name == body.name.strip()))).scalars().first():
        raise HTTPException(409, "a gateway group with this name already exists")
    site_ids = None
    if not body.all_sites and body.site_ids is not None:
        have = {s for (s,) in (await db.execute(select(WafSites.id))).all()}
        bad = [i for i in body.site_ids if i not in have]
        if bad:
            raise HTTPException(404, f"unknown site id(s): {', '.join(map(str, bad))}")
        site_ids = sorted(set(body.site_ids))
    if body.dns_provider_id and not await db.get(WafDnsProviders, body.dns_provider_id):
        raise HTTPException(404, "DNS provider not found")
    who = _who(user)
    grp = WafGatewayGroups(name=body.name.strip(), description=(body.description or "").strip() or None, mode="active_active",
                           site_ids=site_ids, ha_router_id=51, dns_provider_id=body.dns_provider_id, created_by=who, updated_by=who)
    db.add(grp)
    await db.flush()
    try:
        res = await _create_automatic(db, request, user, grp, body.automatic, body.existing)
    except HTTPException:
        await db.rollback()
        raise
    return standard_success_response(data=res, message=f"group {grp.name} created — RADIS is creating {body.automatic.count} VM(s)")


class AutoAddIn(BaseModel):
    automatic: AutoSpec
    existing: list[ExistingNode] = Field(default_factory=list, max_length=8,
                                         description="nodes already in the group to put behind a NEW load balancer")


@waf_cloud_router.post("/groups/{gid}/nodes", status_code=201)
async def add_automatic_nodes(gid: int, body: AutoAddIn, request: Request, db: AsyncSession = Depends(get_async_db),
                              user: dict = Depends(verify_token)):
    """Add node — Automatic in Oracle Cloud, on an existing group: preflight (400, nothing
    created), 1–3 new gateways + VM jobs; the group becomes active-active. When the group has no
    load balancer yet and nlb=true, one is created with the existing nodes given in `existing`
    (OCI instance or private IP each) plus the new VMs; with a load balancer the new VMs are
    added as backends. Admin only, audited. Raises 404 / 409."""
    _admin(user)
    grp = await db.get(WafGatewayGroups, gid)
    if not grp:
        raise HTTPException(404, "gateway group not found")
    res = await _create_automatic(db, request, user, grp, body.automatic, body.existing)
    return standard_success_response(data=res, message=f"RADIS is creating {body.automatic.count} VM(s) for {grp.name}")


@waf_cloud_router.get("/jobs")
async def list_jobs(group_id: Optional[int] = Query(None), include_removed: bool = Query(False),
                    db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Node jobs (automatic and manual), newest first: state (running / waiting / failed / done
    / removing / remove_failed / removed), the step list with done / current / failed, the
    timeline, elapsed time, error, IPs and the actions possible (retry, remove, regenerate,
    dismiss)."""
    groups, gws = await _maps(db)
    q = select(WafCloudNodes).order_by(WafCloudNodes.id.desc())
    if group_id:
        q = q.where(WafCloudNodes.group_id == group_id)
    if not include_removed:
        q = q.where(WafCloudNodes.state != "removed")
    return standard_success_response(data=[job_out(n, groups, gws) for n in (await db.execute(q.limit(200))).scalars().all()],
                                     message="node jobs")


async def _job(db: AsyncSession, jid: int) -> WafCloudNodes:
    n = await db.get(WafCloudNodes, jid)
    if not n:
        raise HTTPException(404, "node job not found")
    return n


@waf_cloud_router.get("/jobs/{jid}")
async def get_job(jid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """One node job with its full step timeline. Raises 404."""
    groups, gws = await _maps(db)
    return standard_success_response(data=job_out(await _job(db, jid), groups, gws), message="node job")


@waf_cloud_router.post("/jobs/{jid}/retry")
async def retry_job(jid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Retries a failed job from the step that failed (a failed launch gets a new one-time
    code and OCI retry token; a failed removal continues removing). Admin only, audited.
    Raises 404, 409 when the job has not failed."""
    _admin(user)
    n = await _job(db, jid)
    if n.state not in ("failed", "remove_failed"):
        raise HTTPException(409, f"the job is {n.state} — only failed jobs can be retried")
    if n.state == "remove_failed":
        n.state = "removing"
    else:
        n.state = "waiting" if n.step == "installer" else "running"
        if n.step == "launch":
            n.bootstrap_enc = None
        if n.step == "installer" and BS.code_state(n) != "valid":
            raise HTTPException(409, "the installer code expired — use Regenerate to get a new one-line installer")
    n.error, n.step_started_at, n.work_request_id = None, _now(), None
    PV.note(n, n.step, f"retry by {_who(user)}")
    await audit(db, request, action="waf.cloud.job.retry", actor=user, target_type="waf_cloud_node", target_id=n.gateway_name,
                detail={"step": n.step}, commit=False)
    await db.commit()
    groups, gws = await _maps(db)
    return standard_success_response(data=job_out(n, groups, gws), message=f"retrying {n.gateway_name} from “{n.step}”")


@waf_cloud_router.post("/jobs/{jid}/remove")
async def remove_job(jid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Removes the node: takes it out of the group's Network Load Balancer (both backend sets),
    terminates its VM in Oracle Cloud (automatic nodes; boot volume deleted) and unregisters
    the gateway — step by step on the job, Retry when a step fails. Manual nodes' servers keep
    running the container (stop it there). Admin only, audited. Raises 404 / 409."""
    _admin(user)
    n = await _job(db, jid)
    if n.state in ("removing", "removed"):
        raise HTTPException(409, f"the node is already {n.state}")
    n.state, n.step, n.step_started_at, n.error, n.work_request_id = "removing", "lb_remove", _now(), None, None
    n.bootstrap_sha256, n.bootstrap_enc = None, None
    PV.note(n, "lb_remove", f"removal requested by {_who(user)}")
    await audit(db, request, action="waf.cloud.job.remove", actor=user, target_type="waf_cloud_node", target_id=n.gateway_name,
                detail={"mode": n.mode, "instance": n.instance_ocid, "private_ip": n.private_ip}, commit=False)
    await db.commit()
    groups, gws = await _maps(db)
    return standard_success_response(data=job_out(n, groups, gws), message=f"removing {n.gateway_name}")


class InstallerIn(BaseModel):
    hours: float = Field(BS.MANUAL_HOURS_DEFAULT, ge=1, le=168)


@waf_cloud_router.post("/jobs/{jid}/installer")
async def regenerate_installer(jid: int, body: InstallerIn, request: Request, db: AsyncSession = Depends(get_async_db),
                               user: dict = Depends(verify_token)):
    """Issues a new one-time code for a manual node and returns its one-line installer (shown
    once; the previous code stops working). Using it on a node that already runs issues a
    new token (the old one stops). Admin only, audited. Raises 404, 409 for automatic or
    removed jobs."""
    _admin(user)
    n = await _job(db, jid)
    if n.mode != "manual" or n.state in ("removing", "removed", "remove_failed"):
        raise HTTPException(409, "a new installer code applies to manual nodes that are not being removed")
    code = BS.issue_code(n, body.hours)
    if n.state in ("failed",) and n.step in ("installer", "gateway"):
        n.state, n.step, n.error, n.step_started_at = "waiting", "installer", None, _now()
    elif n.state == "waiting":
        n.step = "installer"
    PV.note(n, "installer", f"new installer code by {_who(user)}, valid {body.hours:g} h")
    grp = await db.get(WafGatewayGroups, n.group_id)
    await audit(db, request, action="waf.cloud.job.installer", actor=user, target_type="waf_cloud_node",
                target_id=n.gateway_name, detail={"hours": body.hours}, commit=False)
    await db.commit()
    ha = bool(grp and grp.mode == "active_passive" and grp.virtual_ip)
    return standard_success_response(data={"job_id": n.id, "command": BS.one_liner(n.control_url, code, ha),
                                           "expires_at": _iso(n.bootstrap_expires_at), "hours": body.hours,
                                           "gateway_online": n.state == "done"},
                                     message="new one-line installer — shown once")


@waf_cloud_router.delete("/jobs/{jid}")
async def dismiss_job(jid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Deletes the record of a removed node job (only state removed). Admin only, audited."""
    _admin(user)
    n = await _job(db, jid)
    if n.state != "removed":
        raise HTTPException(409, "only removed jobs can be dismissed — use Remove node first")
    await db.delete(n)
    await audit(db, request, action="waf.cloud.job.dismiss", actor=user, target_type="waf_cloud_node", target_id=n.gateway_name,
                commit=False)
    await db.commit()
    return standard_success_response(data={"id": jid}, message="job dismissed")


# ── load balancer ────────────────────────────────────────────────────────────
async def _group_lb(db, gid) -> tuple[WafGatewayGroups, Optional[WafCloudLbs]]:
    grp = await db.get(WafGatewayGroups, gid)
    if not grp:
        raise HTTPException(404, "gateway group not found")
    lb = (await db.execute(select(WafCloudLbs).where(WafCloudLbs.group_id == gid))).scalars().first()
    return grp, lb


@waf_cloud_router.get("/groups/{gid}/lb")
async def get_lb(gid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The group's OCI Network Load Balancer: state, public IP, backends (planned / adding /
    added / removing) and the hostnames to point at it. data=null when the group has none.
    Raises 404 for an unknown group."""
    grp, lb = await _group_lb(db, gid)
    _, gws = await _maps(db)
    return standard_success_response(data=await lb_out(db, lb, grp, gws), message="load balancer")


@waf_cloud_router.delete("/groups/{gid}/lb")
async def delete_lb(gid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Deletes the group's Network Load Balancer in Oracle Cloud (the gateways keep running;
    traffic to the NLB IP stops — move DNS first). Refused (409) while node jobs of the group
    are in flight. Admin only, audited. Raises 404 when there is none."""
    _admin(user)
    grp, lb = await _group_lb(db, gid)
    if not lb or lb.state in ("DELETED",):
        raise HTTPException(404, "the group has no load balancer")
    busy = (await db.execute(select(WafCloudNodes.id).where(WafCloudNodes.group_id == gid,
                                                            WafCloudNodes.state.in_(PV.ACTIVE_STATES)))).first()
    if busy:
        raise HTTPException(409, "node jobs of this group are in flight — wait for them (or remove them) first")
    if lb.nlb_ocid:
        lb.state, lb.work_request_id, lb.last_error = "DELETING", None, None
        msg = "deleting the load balancer in Oracle Cloud"
    else:
        await db.delete(lb)
        msg = "planned load balancer discarded"
    for n in (await db.execute(select(WafCloudNodes).where(WafCloudNodes.group_id == gid))).scalars().all():
        n.lb_backend = False
    await audit(db, request, action="waf.cloud.lb.delete", actor=user, target_type="waf_gateway_group", target_id=grp.name,
                detail={"nlb": lb.nlb_ocid, "public_ip": lb.public_ip}, commit=False)
    await db.commit()
    return standard_success_response(data={"group_id": gid}, message=msg)


class LbDnsIn(BaseModel):
    ttl: int = Field(300, ge=60, le=86400)


class LbDnsApplyIn(LbDnsIn):
    plan_hash: str = Field(min_length=8, max_length=64)


async def _lb_dns_plan(db, gid: int, body: LbDnsIn):
    import hashlib
    from api.v1.waf_admin_api import _group_hosts
    from api.v1.waf_dns_api import _conn, _provider_records
    from waf_engine import dns_providers as DP
    from waf_engine import proxy as PX
    grp, lb = await _group_lb(db, gid)
    if not lb or not lb.public_ip:
        raise HTTPException(400, "the group's load balancer has no public IP yet")
    if not grp.dns_provider_id:
        raise HTTPException(400, "link an API-driven DNS provider to this group first (Admin → group → Scaling & DNS)")
    p = await db.get(WafDnsProviders, grp.dns_provider_id)
    if not p:
        raise HTTPException(404, "the group's DNS provider no longer exists")
    zones = [z.get("name") for z in (p.zones or []) if z.get("name")]
    if not zones and p.kind != "manual":
        try:
            p.zones = await _conn(p).list_zones()
            zones = [z.get("name") for z in p.zones if z.get("name")]
        except DP.ProviderError as e:
            raise HTTPException(502, f"cannot list the provider's zones: {e}")
    by_zone: dict = {}
    skipped = []
    for h in await _group_hosts(db, grp):
        z = PX.zone_of(h.name, zones) if zones else None
        if not z:
            skipped.append(h.name)
            continue
        by_zone.setdefault(z, []).append({"name": h.name})
    ttl = DP.connector(p.kind, {}).clamp_ttl(body.ttl)
    changes, warn = [], []
    for z, hs in sorted(by_zone.items()):
        if p.kind == "manual":
            from api.v1.waf_proxy_api import _resolve
            current = [{"name": h["name"], "type": "AAAA" if ":" in ip else "A", "content": ip, "ttl": None}
                       for h in hs for ip in _resolve(PX.check_name(h["name"]))]
        else:
            current = await _provider_records(p, z)
        ch, w = DP.plan_point_to_gateway(z, hs, current, [lb.public_ip], ttl)
        changes += [{**c, "zone": z} for c in ch]
        warn += [f"{z}: {x}" for x in w]
    if skipped:
        warn.append("not in a zone of this provider (unchanged): " + ", ".join(skipped[:20]))
    h = hashlib.sha256(json.dumps([grp.id, lb.public_ip, changes], sort_keys=True).encode()).hexdigest()[:16]
    return grp, lb, p, changes, warn, h, ttl


@waf_cloud_router.post("/groups/{gid}/lb/dns/plan")
async def lb_dns_plan(gid: int, body: LbDnsIn, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Preview: the A/AAAA records of every proxied hostname of the group at its API DNS
    provider become exactly the load balancer's public IP. Returns the diff, warnings and
    plan_hash; nothing is changed. Admin only. Raises 400 without an NLB IP or DNS provider."""
    _admin(user)
    grp, lb, p, changes, warn, h, ttl = await _lb_dns_plan(db, gid, body)
    return standard_success_response(data={"group": grp.name, "target": lb.public_ip, "changes": changes, "warnings": warn,
                                           "plan_hash": h, "ttl": ttl,
                                           "provider": {"id": p.id, "name": p.name, "kind": p.kind, "manual": p.kind == "manual"}},
                                     message=f"{len(changes)} record change(s)" if changes else "DNS already points at the load balancer")


@waf_cloud_router.post("/groups/{gid}/lb/dns/apply")
async def lb_dns_apply(gid: int, body: LbDnsApplyIn, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """Applies exactly the previewed change (409 when the records changed since), records it
    under Proxy → DNS changes (revertable) and audits it. Admin only. Raises 400 for the
    manual provider."""
    from api.v1.waf_dns_api import _conn, _run, _change_out
    from waf_engine import dns_providers as DP
    _admin(user)
    grp, lb, p, changes, warn, h, ttl = await _lb_dns_plan(db, gid, body)
    if p.kind == "manual":
        raise HTTPException(400, "the manual provider has no API — change the records at your registrar")
    if h != body.plan_hash:
        raise HTTPException(409, "the records changed since the preview — preview again before applying")
    rows, err = [], None
    for z in sorted({c["zone"] for c in changes}):
        mine = [{k: v for k, v in c.items() if k != "zone"} for c in changes if c["zone"] == z]
        done, e = await _run(_conn(p), z, DP.order_for_apply(mine))
        ok = sum(1 for c in done if c["ok"])
        row = WafDnsChanges(provider_id=p.id, zone=z, changes=done, applied_by=_who(user), error=e,
                            status="applied" if not e else "partial" if ok else "failed")
        db.add(row)
        rows.append(row)
        if e:
            err = e
            break
    await audit(db, request, action="waf.cloud.lb.dns", actor=user, target_type="waf_gateway_group", target_id=grp.name,
                outcome="success" if not err else "failure", detail={"target": lb.public_ip, "changes": len(changes), "error": err},
                commit=False)
    await db.commit()
    for r in rows:
        await db.refresh(r)
    return standard_success_response(data={"changes": [_change_out(r, {p.id: p.name}) for r in rows]},
                                     message=f"hostnames point at {lb.public_ip}" if not err else f"stopped: {err}")


# ── node-facing bootstrap (no session) ───────────────────────────────────────
async def _job_by_code(db: AsyncSession, code: str) -> Optional[WafCloudNodes]:
    if not code or not code.startswith("gbc_") or len(code) > 100:
        return None
    n = (await db.execute(select(WafCloudNodes).where(WafCloudNodes.bootstrap_sha256 == BS.sha(code)))).scalars().first()
    if not n or BS.code_state(n) != "valid" or n.state in ("removing", "removed", "remove_failed"):
        return None
    return n


@waf_cloud_public_router.get("/bootstrap.sh", response_class=PlainTextResponse)
async def bootstrap_script(code: str = Query("", max_length=100), db: AsyncSession = Depends(get_async_db)):
    """The one-line installer (bash) with RADIS's address and the one-time code filled in.
    Fetching it does not use the code up — the script's token exchange does. 404 with the same
    message for an unknown, used or expired code (nothing else is revealed)."""
    n = await _job_by_code(db, code)
    if not n:
        raise HTTPException(404, GENERIC_CODE_ERROR)
    return PlainTextResponse(BS.installer(n.control_url, code), media_type="text/x-shellscript",
                             headers={"Cache-Control": "no-store"})


class BootstrapIn(BaseModel):
    code: str = Field(max_length=100)


@waf_cloud_public_router.post("/bootstrap")
async def bootstrap_exchange(body: BootstrapIn, request: Request, format: str = Query("json", pattern="^(json|env)$"),
                             db: AsyncSession = Depends(get_async_db)):
    """Exchanges a one-time code for the node's gateway token — exactly once: the code is
    burnt atomically, a new gateway token is issued (only its hash is stored; an earlier token
    of the gateway stops working) and a bootstrap key for progress reports and the GeoIP
    download (6 h). Returns {token, key, node_name, setup_args, control_url} or, with
    format=env, the same as shell assignments for the installer. 404 with one generic message
    for unknown / used / expired codes."""
    from api.v1.waf_gateway_api import _sha
    import secrets
    if not body.code.startswith("gbc_"):
        raise HTTPException(404, GENERIC_CODE_ERROR)
    now = _now()
    res = await db.execute(update(WafCloudNodes).where(
        WafCloudNodes.bootstrap_sha256 == BS.sha(body.code), WafCloudNodes.bootstrap_used_at.is_(None),
        WafCloudNodes.bootstrap_expires_at > now, WafCloudNodes.state.in_(("running", "waiting", "failed")))
        .values(bootstrap_used_at=now).returning(WafCloudNodes.id))
    jid = res.scalar()
    if not jid:
        await db.rollback()
        raise HTTPException(404, GENERIC_CODE_ERROR)
    n = await db.get(WafCloudNodes, jid)
    g = await db.get(WafGateways, n.gateway_id) if n.gateway_id else None
    if not g:
        await db.rollback()
        raise HTTPException(404, GENERIC_CODE_ERROR)
    token = "gwt_" + secrets.token_urlsafe(32)
    g.token_sha256, g.token_hint, g.status = _sha(token), token[-6:], "pending"
    key = BS.new_key()
    n.bootstrap_key_sha256, n.bootstrap_key_expires_at = BS.sha(key), now + timedelta(hours=BS.KEY_HOURS)
    n.bootstrap_enc = None
    src = request.client.host if request.client else "?"
    if n.mode == "manual" and n.step == "installer":
        n.step, n.state, n.step_started_at, n.error = "gateway", "running", now, None
    elif n.state == "failed" and n.step in ("gateway", "installer"):
        n.step, n.state, n.step_started_at, n.error = "gateway", "running", now, None
    n.phase = "token"
    PV.note(n, "gateway", f"installer started on {src}: token issued")
    await audit(db, request, action="waf.cloud.bootstrap", actor={"email": f"node:{g.name}", "role": "gateway"},
                target_type="waf_gateway", target_id=g.name, detail={"job": n.id, "from": src}, commit=False)
    await db.commit()
    args = BS.safe_args(n.setup_args if n.mode == "manual" else ["--open-firewall"])
    grp_ = await db.get(WafGatewayGroups, g.group_id) if g.group_id else None
    if grp_ is not None and getattr(grp_, "front_door", None) == "lb_pair" and (g.role or "waf") == "waf" and "--proxy-protocol" not in args:
        args.append("--proxy-protocol")          # v9.5: behind the RADIS LB pair
    if grp_ is not None and (g.role or "waf") == "waf" and "--proxy-protocol" not in args:
        from cloud.multicloud import group_proxy_protocol
        if group_proxy_protocol(grp_):
            args.append("--proxy-protocol")      # v9.7.2: behind a Linode NodeBalancer RADIS created
    if format == "env":
        return PlainTextResponse(BS.env_answer(token, key, g.name, args), headers={"Cache-Control": "no-store"})
    return standard_success_response(data={"token": token, "key": key, "node_name": g.name, "setup_args": args,
                                           "control_url": n.control_url}, message="token issued — the code is now used up")


async def _job_by_key(db: AsyncSession, key: Optional[str]) -> WafCloudNodes:
    if not key or not key.startswith("gbk_") or len(key) > 100:
        raise HTTPException(401, "missing or invalid X-Bootstrap-Key")
    n = (await db.execute(select(WafCloudNodes).where(WafCloudNodes.bootstrap_key_sha256 == BS.sha(key)))).scalars().first()
    if not n or not n.bootstrap_key_expires_at or n.bootstrap_key_expires_at <= _now() or n.state in ("removing", "removed"):
        raise HTTPException(401, "missing or invalid X-Bootstrap-Key")
    return n


class ProgressIn(BaseModel):
    phase: str = Field(pattern="^(token|packages|package|geoip|setup|done)$")
    ok: bool = True
    message: str = Field("", max_length=4000)


@waf_cloud_public_router.post("/bootstrap/progress")
async def bootstrap_progress(body: ProgressIn, x_bootstrap_key: Optional[str] = Header(None),
                             db: AsyncSession = Depends(get_async_db)):
    """Installer phase report (X-Bootstrap-Key): token, packages, package, geoip, setup, done —
    recorded on the job's timeline; ok=false fails the job with the installer's message (the
    tail of setup-waf.sh's output). 401 for a missing / expired key."""
    n = await _job_by_key(db, x_bootstrap_key)
    msg = (body.message or "").strip()
    n.phase = body.phase
    if body.ok:
        PV.note(n, "gateway", f"installer: {body.phase}" + (f" — {msg}" if msg else ""))
    elif n.state in ("running", "waiting"):
        n.step = "gateway"
        PV.fail(n, "gateway", f"installer failed during {body.phase}: {msg or 'no detail'}")
    await db.commit()
    return standard_success_response(data={"recorded": True}, message="recorded")


@waf_cloud_public_router.get("/bootstrap/geoip", response_class=PlainTextResponse)
async def bootstrap_geoip_list(x_bootstrap_key: Optional[str] = Header(None), db: AsyncSession = Depends(get_async_db)):
    """X-Bootstrap-Key: names of the GeoIP .mmdb files the server holds (one per line; empty
    when none — mount ./gateway/geoip at /app/gateway/geoip or set WAF_GEOIP_DIR)."""
    await _job_by_key(db, x_bootstrap_key)
    return PlainTextResponse("\n".join(sorted(BS.geoip_files())) + "\n")


@waf_cloud_public_router.get("/bootstrap/geoip/{name}")
async def bootstrap_geoip_file(name: str, x_bootstrap_key: Optional[str] = Header(None), db: AsyncSession = Depends(get_async_db)):
    """X-Bootstrap-Key: one GeoIP database file. Raises 401 / 404."""
    await _job_by_key(db, x_bootstrap_key)
    files = BS.geoip_files()
    if not BS.GEOIP_NAME.match(name) or name not in files:
        raise HTTPException(404, "no such GeoIP database on this server")
    return FileResponse(files[name], media_type="application/octet-stream", filename=name)
