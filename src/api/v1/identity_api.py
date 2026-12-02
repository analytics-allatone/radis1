"""Identity monitoring (v9.1.1): Monitoring → Identity (/app/identity).

GET    /identity/summary                      domains, their agents, Linux hosts with PAM data, Entra connectors
GET    /identity/ad/overview                  KPIs, DCs (agent + replication + logons), privileged groups with the diff, risky accounts, alerts, logon series
GET    /identity/ad/events                    AD events with filters (category, user, computer, event_id, severity, q) and paging
GET    /identity/ad/objects                   objects of the latest snapshot (kind, finding, q)
GET    /identity/ad/inventories               snapshot history of a domain (summary + diff)
GET    /identity/entity/{name}                user / computer drill-down: facts, groups, AD + PAM + Entra timeline, Linux access, alerts
POST   /identity/ad/action                    {user, action: disable|enable|unlock|reset_password, agent_name?, domain?, new_password?, must_change?}
POST   /identity/scan                         {kind: ad|pam, agent_name?, domain?} run the snapshot now on the agent(s)
GET    /identity/pam/overview                 KPIs, facilities, hosts, users, sources, alerts, timeline
GET    /identity/pam/events                   PAM events with filters and paging
GET    /identity/pam/inventory/{agent_name}   latest + previous snapshot, diff, recent config changes with their unified diffs
GET    /identity/entra/connectors             connectors (hint only, never the secret); POST / PATCH / DELETE; POST …/test; POST …/sync
GET    /identity/entra/overview               tenant KPIs, roles with diff, risky users, risk detections, CA policies, latest sign-ins, alerts
GET    /identity/entra/signins                sign-ins with filters and paging
GET    /identity/entra/audit                  directory audit with filters and paging
GET    /identity/rules                        the identity detection rules with their parameters
GET    /identity/report                       the report as JSON;  GET /identity/report.pdf  as PDF (schedulable: report type `identity`)

Every time window takes `hours` and `at` (ISO or epoch) — the shared clock of the console (?at= in the
URL): the window is [at - hours, at]. Account actions and scans are admin / analyst gated and audited
(identity.*); password resets are admin only and the password is never logged.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select, desc
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from db.db import get_async_db
from identity import entra as E
from identity import queries as Q
from models.agent_model import Agents
from models.identity_model import AdInventory, EntraConnectors, EntraSignins, EntraAudit, EntraInventory
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from utils.crypto import encrypt
from utils.mqtt_utils import mqtt_request

identity_router = APIRouter(prefix="/identity")

AD_ACTIONS = {"disable": "ad_disable_user", "enable": "ad_enable_user", "unlock": "ad_unlock_user", "reset_password": "ad_reset_password"}


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can do this")


def _operator(user: dict):
    if user.get("role") not in ("super_admin", "admin", "analyst"):
        raise HTTPException(403, "only an admin or analyst can run identity actions")


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


# ── summary / AD ───────────────────────────────────────────────────────────
@identity_router.get("/summary")
async def summary(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Domains seen in the AD snapshots and events (with the agents that feed each: role dc / member_rsat, last
    inventory, last event), the number of Linux hosts with PAM data (snapshots, events in 24 h), the Entra
    connectors (state, last sync, counts) and the Windows / Linux agent totals — the page's selector and tab badges."""
    return standard_success_response(data=await Q.summary(db), message="identity summary")


@identity_router.get("/ad/overview")
async def ad_overview(domain: Optional[str] = Query(None, max_length=255), hours: int = Query(24, ge=1, le=2160), at: Optional[str] = Query(None, max_length=40),
                      db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The Active Directory tab: the latest snapshot of `domain` (default: the most recent domain) with its summary and the
    diff against the previous snapshot; kpis (DCs, healthy / failing / without agent, privileged accounts with the added /
    removed count, lockouts in the window with the top account, users / computers / groups); dcs (FSMO roles, agent status,
    replication state: ok / lag with minutes behind / fail, dcdiag on the collecting DC, successful logons in the window);
    privileged_groups (members, member names, added, removed); risky (stale, never-expiring, AS-REP / Kerberoastable, RC4,
    reversible, delegation, admins with old passwords, unsupported computers); events_by_category; alerts (AD-* rules in
    the window); logons (hourly / 6-hourly / daily successful and failed logons on the DCs). Without a snapshot everything is
    empty and `inventory` is null — the page then says what to install."""
    return standard_success_response(data=await Q.ad_overview(db, domain, hours, at), message="active directory overview")


@identity_router.get("/ad/events")
async def ad_events(domain: Optional[str] = Query(None, max_length=255), hours: int = Query(24, ge=1, le=2160), at: Optional[str] = Query(None, max_length=40),
                    category: Optional[str] = Query(None, max_length=16), user_q: Optional[str] = Query(None, alias="user", max_length=255),
                    computer: Optional[str] = Query(None, max_length=255), event_id: Optional[int] = Query(None, ge=1, le=99999),
                    severity: Optional[str] = Query(None, max_length=16), q: Optional[str] = Query(None, max_length=200),
                    page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500),
                    db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """AD Security-log events (ad_events) in the window, newest first, filtered by category (account | group | kerberos |
    object | policy | dc), user (subject or target, any domain prefix), computer (the DC), event_id, severity and a free-text
    q over users, group, object, source IP, description and detail. Each item carries the normalised fields and the raw
    EventData under `detail`."""
    return standard_success_response(data=await Q.ad_events(db, domain, hours, at, category, user_q, computer, event_id, q, severity, page, page_size), message="ad events")


@identity_router.get("/ad/objects")
async def ad_objects(domain: Optional[str] = Query(None, max_length=255), kind: Optional[str] = Query(None, max_length=16), finding: Optional[str] = Query(None, max_length=40),
                     q: Optional[str] = Query(None, max_length=200), page: int = Query(1, ge=1), page_size: int = Query(100, ge=1, le=1000),
                     db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Objects of the latest snapshot of the domain: kind user | computer | group | dc | trust | gpo, optionally only those with a
    given finding (stale, pwd_never_expires, kerberoastable, asrep_roastable, privileged, unsupported_os, …) or a name match."""
    return standard_success_response(data=await Q.ad_objects(db, domain, kind, finding, q, page, page_size), message="ad objects")


@identity_router.get("/ad/inventories")
async def ad_inventories(domain: Optional[str] = Query(None, max_length=255), limit: int = Query(20, ge=1, le=200),
                         db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Snapshot history of a domain, newest first: who collected it, when, the summary counts and the diff against the one before."""
    q = select(AdInventory).order_by(desc(AdInventory.taken_at)).limit(limit)
    if domain:
        q = q.where(AdInventory.domain == domain.lower())
    rows = (await db.execute(q)).scalars().all()
    return standard_success_response(data=[{"id": r.id, "domain": r.domain, "agent_name": r.agent_name, "role": r.role, "taken_at": Q.iso(r.taken_at), "source": r.source,
                                            "users": (r.summary or {}).get("users"), "privileged_accounts": (r.summary or {}).get("privileged_accounts"),
                                            "findings": (r.summary or {}).get("findings"), "diff": r.diff or {}, "errors": r.errors or {}, "objects_count": r.objects_count,
                                            "duration_ms": r.duration_ms} for r in rows], message="ad inventories")


@identity_router.get("/entity/{name}")
async def entity(name: str, domain: Optional[str] = Query(None, max_length=255), hours: int = Query(24 * 7, ge=1, le=2160), at: Optional[str] = Query(None, max_length=40),
                 db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """User / computer drill-down: the object from the latest snapshot (attributes, findings), the privileged groups it is in,
    one timeline of AD events (as target or subject), Linux PAM events (logins, sudo, su) and Entra sign-ins in the window,
    logon workstations seen on the DCs, Linux hosts where the account exists / has sudo / has SSH keys, Entra facts (roles,
    MFA registration when readable, risk) and the alerts naming it. `name` accepts sAMAccountName, DOMAIN\\user or a UPN."""
    return standard_success_response(data=await Q.entity(db, name, domain, hours, at), message="identity entity")


class ActionIn(BaseModel):
    user: str = Field(min_length=1, max_length=64)
    action: str
    agent_name: Optional[str] = Field(None, max_length=255)
    domain: Optional[str] = Field(None, max_length=255)
    new_password: Optional[str] = Field(None, min_length=12, max_length=256)
    must_change: bool = True
    note: Optional[str] = Field(None, max_length=500)


async def _dc_agent(db: AsyncSession, domain: Optional[str], agent_name: Optional[str]) -> str:
    if agent_name:
        a = (await db.execute(select(Agents).where(Agents.agent_name == agent_name))).scalars().first()
        if not a:
            raise HTTPException(404, "agent not found")
        return a.agent_name
    q = select(AdInventory).order_by(desc(AdInventory.taken_at))
    if domain:
        q = q.where(AdInventory.domain == domain.lower())
    rows = (await db.execute(q.limit(20))).scalars().all()
    for r in rows:
        if r.role in ("dc", "member_rsat", None):
            return r.agent_name
    raise HTTPException(409, "no agent has sent a directory snapshot for this domain — install the agent on a domain controller first")


@identity_router.post("/ad/action")
async def ad_action(req: ActionIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Runs an account action on a domain controller through its agent: disable / enable / unlock (admin or analyst) or
    reset_password (admin only; `new_password` ≥ 12 characters, `must_change` sets "change at next logon"; the password is
    never logged, never returned). `agent_name` picks the DC; otherwise the agent that sent the latest snapshot of
    `domain` is used. The console confirms in the page before calling. Audited as identity.ad.<action>. 504 when the agent
    does not answer in 60 s, 502 with the agent's reason when the cmdlet failed."""
    _operator(user)
    if req.action not in AD_ACTIONS:
        raise HTTPException(400, f"action must be one of {', '.join(AD_ACTIONS)}")
    if req.action == "reset_password":
        _admin(user)
        if not req.new_password:
            raise HTTPException(400, "new_password is required")
    agent = await _dc_agent(db, req.domain, req.agent_name)
    args = {"user": req.user.strip()}
    if req.action == "reset_password":
        args.update({"new_password": req.new_password, "must_change": req.must_change})
    result = await mqtt_request(agent, AD_ACTIONS[req.action], args, timeout=60)
    inner = result.get("result") if isinstance(result, dict) else None
    ok = isinstance(inner, dict) and inner.get("success") is True
    await audit(db, request, action=f"identity.ad.{req.action}", actor=user, target_type="ad_user", target_id=req.user.strip(),
                outcome="success" if ok else "failure", detail={"agent": agent, "domain": req.domain, "note": req.note,
                                                                "error": None if ok else ((inner or {}).get("error") if isinstance(inner, dict) else "no answer")})
    if result is None:
        raise HTTPException(504, "the agent did not answer (offline, or older than 9.2.1)")
    if not ok:
        raise HTTPException(502, (inner or {}).get("error") if isinstance(inner, dict) else "the agent refused the action")
    inner.pop("new_password", None)
    return standard_success_response(data={"agent": agent, **inner}, message=f"{req.action.replace('_', ' ')} done for {req.user} on {agent}")


class ScanIn(BaseModel):
    kind: str = "ad"
    agent_name: Optional[str] = Field(None, max_length=255)
    domain: Optional[str] = Field(None, max_length=255)


@identity_router.post("/scan")
async def scan(req: ScanIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Runs the snapshot now: kind `ad` sends ad_snapshot to `agent_name` or to every agent that has sent a snapshot of
    `domain` (all domains when omitted); kind `pam` sends pam_snapshot to `agent_name` or to every Linux agent with a PAM
    snapshot. Answers per agent {agent, ok, result | error}. Admin or analyst; audited identity.scan."""
    _operator(user)
    if req.kind not in ("ad", "pam"):
        raise HTTPException(400, "kind must be ad or pam")
    if req.agent_name:
        targets = [req.agent_name]
    elif req.kind == "ad":
        q = select(AdInventory.agent_name).distinct()
        if req.domain:
            q = q.where(AdInventory.domain == req.domain.lower())
        targets = [a for (a,) in (await db.execute(q)).all()]
    else:
        from models.identity_model import PamInventory
        targets = [a for (a,) in (await db.execute(select(PamInventory.agent_name).distinct())).all()]
    if not targets:
        raise HTTPException(409, "no agent to scan: install the 9.2.1 agent on a domain controller (AD) or a Linux host (PAM) first")
    out = []
    for agent in targets[:50]:
        res = await mqtt_request(agent, "ad_snapshot" if req.kind == "ad" else "pam_snapshot", {}, timeout=240 if req.kind == "ad" else 60)
        inner = res.get("result") if isinstance(res, dict) else None
        if res is None:
            out.append({"agent": agent, "ok": False, "error": "no answer (offline, or older than 9.2.1)"})
        elif isinstance(inner, dict) and inner.get("success") is False:
            out.append({"agent": agent, "ok": False, "error": inner.get("error")})
        else:
            out.append({"agent": agent, "ok": True, "result": inner})
    await audit(db, request, action="identity.scan", actor=user, target_type="identity", target_id=req.kind, detail={"agents": targets[:50], "ok": sum(1 for o in out if o["ok"])})
    return standard_success_response(data=out, message=f"{sum(1 for o in out if o['ok'])} of {len(out)} agent(s) answered")


# ── PAM ────────────────────────────────────────────────────────────────────
@identity_router.get("/pam/overview")
async def pam_overview(agent_name: Optional[str] = Query(None, max_length=255), hours: int = Query(24, ge=1, le=2160), at: Optional[str] = Query(None, max_length=40),
                       db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The Linux (PAM) tab: kpis (hosts with data / reporting events, root logins and those from a new source, sudo rule
    changes, new SSH keys, config changes, failures, locked-out accounts, NOPASSWD rules), facilities (events by PAM service:
    opened / failed / hosts), hosts (latest snapshot summary, events in the window, agent status, changed since previous
    snapshot), users and sources (top 15 with failures), alerts (PAM-* in the window) and the hourly success / failure timeline.
    `agent_name` narrows everything to one host."""
    return standard_success_response(data=await Q.pam_overview(db, agent_name, hours, at), message="pam overview")


@identity_router.get("/pam/events")
async def pam_events(agent_name: Optional[str] = Query(None, max_length=255), hours: int = Query(24, ge=1, le=2160), at: Optional[str] = Query(None, max_length=40),
                     category: Optional[str] = Query(None, max_length=16), service: Optional[str] = Query(None, max_length=64),
                     user_q: Optional[str] = Query(None, alias="user", max_length=255), source_ip: Optional[str] = Query(None, max_length=64),
                     outcome: Optional[str] = Query(None, max_length=16), q: Optional[str] = Query(None, max_length=200),
                     page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500),
                     db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """PAM events in the window, newest first: category (pam_auth | pam_session | sudo | su | passwd | account | config), service
    (the facility: sshd, sudo, su, cron, login, gdm-password, polkit-1, vsftpd, cockpit …), user (subject or target), source IP,
    outcome and a free-text q. `detail` carries the facility-specific fields (method, command, tty, duration, diff …)."""
    return standard_success_response(data=await Q.pam_events(db, agent_name, hours, at, category, service, user_q, source_ip, outcome, q, page, page_size), message="pam events")


@identity_router.get("/pam/inventory/{agent_name}")
async def pam_inventory(agent_name: str, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The host's latest PAM snapshot (findings, account facts with password aging, sudoers grants and groups, authorized_keys
    per user, last / failed / lastlog, faillock counters, config hashes) with the diff against the previous snapshot, the
    previous snapshot itself for side-by-side views, and the last 20 config-change events with their unified diffs."""
    return standard_success_response(data=await Q.pam_inventory(db, agent_name), message="pam inventory")


# ── Entra connectors ───────────────────────────────────────────────────────
class ConnectorIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    tenant_id: str = Field(min_length=3, max_length=128)
    credentials: dict = Field(default_factory=dict)
    config: dict = Field(default_factory=dict)
    enabled: bool = True


class ConnectorPatch(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=120)
    tenant_id: Optional[str] = Field(None, min_length=3, max_length=128)
    credentials: Optional[dict] = None
    config: Optional[dict] = None
    enabled: Optional[bool] = None


async def _conn(db: AsyncSession, cid: int) -> EntraConnectors:
    r = await db.get(EntraConnectors, cid)
    if not r:
        raise HTTPException(404, "Entra connector not found")
    return r


@identity_router.get("/entra/connectors")
async def entra_connectors(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Entra ID connectors: tenant, state (ok | warn | error | off), credential hint (never the secret), last test with the
    per-permission result, last sync and counts, plus the list of Graph permissions the app registration needs."""
    rows = (await db.execute(select(EntraConnectors).order_by(EntraConnectors.id))).scalars().all()
    cnt = await E.counts(db)
    return standard_success_response(data={"connectors": [E.row_out(r, cnt.get(r.id)) for r in rows], "permissions": E.PERMISSIONS}, message="entra connectors")


@identity_router.post("/entra/connectors", status_code=201)
async def entra_add(req: ConnectorIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Adds an Entra ID connector: tenant id, credentials {client_id, client_secret} (encrypted with CRED_ENC_KEY), config
    {sync_minutes (2–1440, default 10), signin_hours for the first sync (default 24), graph_url / login_url for sovereign
    clouds}. Admin only; 409 when the name exists. Press Test afterwards."""
    _admin(user)
    if (await db.execute(select(EntraConnectors).where(EntraConnectors.name == req.name.strip()))).scalars().first():
        raise HTTPException(409, "a connector with this name already exists")
    try:
        creds = E.clean_creds(req.credentials)
        cfg = E.clean_config(req.config)
    except ValueError as e:
        raise HTTPException(400, str(e))
    row = EntraConnectors(name=req.name.strip(), tenant_id=req.tenant_id.strip(), config=cfg, enabled=req.enabled, credentials_enc=encrypt(json.dumps(creds)),
                          credential_hint=f"client {creds['client_id'][:8]}…", created_by=_who(user))
    db.add(row)
    await audit(db, request, action="identity.entra.add", actor=user, target_type="entra_connector", target_id=row.name, detail={"tenant_id": row.tenant_id}, commit=False)
    await db.commit()
    await db.refresh(row)
    return standard_success_response(data=E.row_out(row), message=f"{row.name} saved — press Test")


@identity_router.patch("/entra/connectors/{cid}")
async def entra_patch(cid: int, req: ConnectorPatch, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Renames, changes the tenant, replaces credentials (empty fields keep the stored value), changes options or enables /
    disables the connector. Admin only."""
    _admin(user)
    row = await _conn(db, cid)
    changed = {}
    if req.name and req.name.strip() != row.name:
        if (await db.execute(select(EntraConnectors).where(EntraConnectors.name == req.name.strip(), EntraConnectors.id != cid))).scalars().first():
            raise HTTPException(409, "a connector with this name already exists")
        row.name = req.name.strip(); changed["name"] = row.name
    if req.tenant_id and req.tenant_id.strip() != row.tenant_id:
        row.tenant_id = req.tenant_id.strip(); row.tenant_domain = None; changed["tenant_id"] = row.tenant_id
    try:
        if req.credentials is not None and any(str(v or "").strip() for v in req.credentials.values()):
            creds = E.clean_creds(req.credentials, E.creds_of(row))
            row.credentials_enc = encrypt(json.dumps(creds)); row.credential_hint = f"client {creds['client_id'][:8]}…"; changed["credentials"] = True
            row.last_test = None; row.last_test_ok = None; row.error = None
        if req.config is not None:
            row.config = E.clean_config(req.config, row.config or {}); changed["config"] = row.config
    except ValueError as e:
        raise HTTPException(400, str(e))
    if req.enabled is not None:
        row.enabled = req.enabled; changed["enabled"] = req.enabled
    await audit(db, request, action="identity.entra.update", actor=user, target_type="entra_connector", target_id=row.name, detail=changed, commit=False)
    await db.commit()
    await db.refresh(row)
    return standard_success_response(data=E.row_out(row), message=f"{row.name} updated")


@identity_router.delete("/entra/connectors/{cid}")
async def entra_delete(cid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Deletes the connector with its synced sign-ins, audit logs and inventories. Admin only."""
    _admin(user)
    from sqlalchemy import delete
    row = await _conn(db, cid)
    name = row.name
    await db.execute(delete(EntraSignins).where(EntraSignins.connector_id == cid))
    await db.execute(delete(EntraAudit).where(EntraAudit.connector_id == cid))
    await db.execute(delete(EntraInventory).where(EntraInventory.connector_id == cid))
    await db.delete(row)
    await audit(db, request, action="identity.entra.delete", actor=user, target_type="entra_connector", target_id=name, commit=False)
    await db.commit()
    return standard_success_response(data={"id": cid}, message=f"{name} deleted")


@identity_router.post("/entra/connectors/{cid}/test")
async def entra_test(cid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Authenticates with the client credentials and touches every permission (organization, sign-ins, risk detections, risky
    users, CA policies, PIM): answers {ok, tenant, domains, permissions: {name: ok | error}}; the required ones must be ok.
    Records last_test / last_test_ok / tenant_domain on the connector. 424 when the test fails."""
    _operator(user)
    row = await _conn(db, cid)
    res = await E.test_row(row)
    row.last_test = datetime.now(timezone.utc)
    row.last_test_ok = bool(res.get("ok"))
    row.last_test_detail = {k: v for k, v in res.items() if k != "ok"}
    row.error = None if res.get("ok") else res.get("error")
    if res.get("ok") and res.get("default_domain"):
        row.tenant_domain = res["default_domain"]
    await db.commit()
    if not res.get("ok"):
        raise HTTPException(424, res.get("error") or "test failed")
    return standard_success_response(data=res, message=f"connected to {res.get('tenant') or row.tenant_id}")


@identity_router.post("/entra/connectors/{cid}/sync")
async def entra_sync(cid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Syncs now: sign-ins and directory audits since the last sync, the inventory (roles, PIM, risky users, risk detections,
    CA policies, MFA registration) and evaluates the ENTRA-* rules. Answers the counts, per-source errors and the diff."""
    _operator(user)
    row = await _conn(db, cid)
    try:
        res = await E.sync_row(db, row)
    except E.GraphError as e:
        await db.commit()
        raise HTTPException(424, str(e))
    await audit(db, request, action="identity.entra.sync", actor=user, target_type="entra_connector", target_id=row.name,
                detail={"new_signins": res["new_signins"], "new_audits": res["new_audits"], "alerts": res["alerts"]}, commit=False)
    await db.commit()
    return standard_success_response(data=res, message=f"{res['new_signins']} new sign-in(s), {res['new_audits']} new audit entries, {res['alerts']} alert(s)")


@identity_router.get("/entra/overview")
async def entra_overview(connector_id: Optional[int] = Query(None), hours: int = Query(24, ge=1, le=2160), at: Optional[str] = Query(None, max_length=40),
                         db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The Entra ID tab for one connector (default: the first): kpis (tenant, state, sync, sign-ins / failed / risky with the
    risk types, global admins with added-since-last-sync and without-MFA counts, legacy-auth sign-ins and accounts, risky
    users, risk detections, CA policies), inventory (roles with members / eligible / added / removed, global admins, risky
    users, risk detections, CA policies), alerts (ENTRA-*), the latest 50 sign-ins."""
    return standard_success_response(data=await Q.entra_overview(db, connector_id, hours, at), message="entra overview")


@identity_router.get("/entra/signins")
async def entra_signins(connector_id: Optional[int] = Query(None), hours: int = Query(24, ge=1, le=2160), at: Optional[str] = Query(None, max_length=40),
                        user_q: Optional[str] = Query(None, alias="user", max_length=255), app: Optional[str] = Query(None, max_length=255),
                        risky: Optional[bool] = Query(None), legacy: Optional[bool] = Query(None), failed: Optional[bool] = Query(None),
                        q: Optional[str] = Query(None, max_length=200), page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500),
                        db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Sign-ins in the window with filters: user (UPN contains), app, risky (medium / high risk or a risk event), legacy
    (legacy authentication clients), failed, free-text q."""
    return standard_success_response(data=await Q.entra_signins(db, connector_id, hours, at, user_q, app, risky, legacy, failed, q, page, page_size), message="entra sign-ins")


@identity_router.get("/entra/audit")
async def entra_audit(connector_id: Optional[int] = Query(None), hours: int = Query(24 * 7, ge=1, le=2160), at: Optional[str] = Query(None, max_length=40),
                      category: Optional[str] = Query(None, max_length=64), q: Optional[str] = Query(None, max_length=200),
                      page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500),
                      db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Directory audit entries in the window (activity, category, result, initiated by, targets with modified properties)."""
    return standard_success_response(data=await Q.entra_audit(db, connector_id, hours, at, category, q, page, page_size), message="entra audit")


# ── rules / report ─────────────────────────────────────────────────────────
@identity_router.get("/rules")
async def rules(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The identity detection rules (AD-*, PAM-*, ENTRA-*) with enabled state, severity, technique and parameters as stored
    in detection_rules (editable under Administration → Policies)."""
    from detections.engine import load_rules
    from detections.identity_checks import IDENTITY_RULES
    live = await load_rules(db)
    out = []
    for r in IDENTITY_RULES:
        l = live.get(r["rule_id"]) or {}
        out.append({**r, "enabled": l.get("enabled", True), "severity": l.get("severity", r["severity"]), "params": l.get("params") or r["params"]})
    return standard_success_response(data=out, message="identity rules")


@identity_router.get("/report")
async def report(domain: Optional[str] = Query(None, max_length=255), days: int = Query(30, ge=1, le=365),
                 db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The identity report as JSON: domain overview, policy, privileged groups, risky accounts, computers, trusts, GPOs, alerts
    by rule, Linux PAM posture per host, Entra ID summary. `days` is the alert window."""
    from identity.report import build_report
    return standard_success_response(data=await build_report(db, domain, days), message="identity report")


@identity_router.get("/report.pdf")
async def report_pdf(domain: Optional[str] = Query(None, max_length=255), days: int = Query(30, ge=1, le=365),
                     db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The same report as a PDF (application/pdf, attachment guardlynx-identity-<domain>-<date>.pdf). Schedule it under
    Administration → Policies → Scheduled reports with report type `identity`."""
    from identity.report import build_report, build_pdf
    rep = await build_report(db, domain, days)
    pdf = build_pdf(rep)
    fname = f"guardlynx-identity-{(rep.get('domain') or 'all').replace('.', '-')}-{datetime.now(timezone.utc).strftime('%Y%m%d')}.pdf"
    return Response(content=pdf, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{fname}"'})
