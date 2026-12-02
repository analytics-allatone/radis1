"""Antivirus integrations (v9.1): Integrations → Antivirus.

GET    /av/vendors                      catalogue: credential fields, options, capabilities, what is unsupported and why
GET    /av/connectors                   connectors (credential hint only, never the credentials)
POST   /av/connectors                   {vendor, name, credentials{}, config{}}
PATCH  /av/connectors/{id}              rename / replace credentials / change config / enable
DELETE /av/connectors/{id}              with its detections, host map and push results
POST   /av/connectors/{id}/test         authenticate + one harmless read
POST   /av/connectors/{id}/sync         sync detections now
GET    /av/connectors/{id}/hosts        the vendor's host inventory, each matched to a RADIS-Agent
GET    /av/connectors/{id}/policies     policies / status (Defender: per-agent status + preferences)
GET    /av/connectors/{id}/quarantine   quarantine status
POST   /av/connectors/{id}/isolate      {agent_name, release?, note} isolate / release the agent's host at the vendor
POST   /av/connectors/{id}/scan         {agent_name, path?}
POST   /av/connectors/{id}/exclusions   {agent_name?, path, remove?}
POST   /av/connectors/{id}/threat-action  {agent_name, threat_id, action, remediate?}  (Defender endpoint agents)
GET    /av/detections                   synced detections with filters
GET    /av/hosts/map                    manual AV host → agent mappings
PUT    /av/hosts/map                    {connector_id, av_host_id, av_hostname?, agent_name}
DELETE /av/hosts/map/{id}
GET    /av/agent/{agent_name}           connectors covering the agent + its detections (agent page)
POST   /av/push                         {kind, value, note?, connector_ids?} push an indicator by hand
POST   /av/unpush                       {kind, value} remove it from the vendors
GET    /av/push-results?kind&value      per-connector results of a pushed indicator

Admin manages connectors; admin / analyst run actions (isolate, scan, exclusions, push); every action
is audited (av.*). Credentials are Fernet-encrypted with CRED_ENC_KEY, never returned, never logged.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, func, or_
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from av import service as S
from av import vendors as V
from av.base import AvError, Unsupported
from db.db import get_async_db
from models.av_model import AvConnectors, AvDetections, AvHostMap
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from utils.crypto import encrypt

av_router = APIRouter(prefix="/av")


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can manage antivirus connectors")


def _operator(user: dict):
    if user.get("role") not in ("super_admin", "admin", "analyst"):
        raise HTTPException(403, "only an admin or analyst can run antivirus actions")


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


async def _get(db: AsyncSession, cid: int) -> AvConnectors:
    r = await db.get(AvConnectors, cid)
    if not r:
        raise HTTPException(404, "antivirus connector not found")
    return r


def _vendor_error(e: AvError):
    if isinstance(e, Unsupported):
        raise HTTPException(501, e.reason)
    st = e.status or 0
    raise HTTPException(400 if st in (400, 422) else 404 if st == 404 else 424 if st in (401, 403, 426, 429) else 502, str(e))


# ── catalogue & CRUD ──────────────────────────────────────────────────────
@av_router.get("/vendors")
async def vendors(user: dict = Depends(verify_token)):
    """Supported antivirus / EDR vendors: for each the credential fields (which are secret), the non-secret
    options, the capabilities RADIS can drive (detections, block hash / IP / domain / URL, remove
    indicators, isolate, scan, quarantine, exclusions, policies, hosts), what the vendor's documented API does
    NOT offer and why, what the customer must prepare (API client, scopes) and the documentation link."""
    return standard_success_response(data=V.catalogue(), message="antivirus vendors")


@av_router.get("/connectors")
async def list_connectors(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Antivirus connectors with their state (ok / warn / error / off), credential hint (never the
    credentials), capabilities, last test / sync, last error and the number of detections synced."""
    rows = (await db.execute(select(AvConnectors).order_by(AvConnectors.id))).scalars().all()
    counts = await S.detection_counts(db)
    return standard_success_response(data=[S.row_out(r, counts) for r in rows], message="antivirus connectors")


class ConnectorIn(BaseModel):
    vendor: str
    name: str = Field(min_length=1, max_length=120)
    credentials: dict = Field(default_factory=dict)
    config: dict = Field(default_factory=dict)
    enabled: bool = True


class ConnectorPatch(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=120)
    credentials: Optional[dict] = None
    config: Optional[dict] = None
    enabled: Optional[bool] = None


@av_router.post("/connectors", status_code=201)
async def add_connector(req: ConnectorIn, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token)):
    """Adds a connector. Credentials are encrypted with CRED_ENC_KEY; `config` holds the non-secret options
    (region / base URL, push_blocks — default on — and sync_minutes, default 10). Admin only. 400 for an
    unknown vendor, a missing credential or a bad option, 409 when the name exists."""
    _admin(user)
    if req.vendor not in V.VENDORS:
        raise HTTPException(400, f"vendor must be one of {', '.join(V.VENDORS)}")
    if (await db.execute(select(AvConnectors).where(AvConnectors.name == req.name.strip()))).scalars().first():
        raise HTTPException(409, "a connector with this name already exists")
    try:
        creds = S.clean_creds(req.vendor, req.credentials)
        cfg = S.clean_config(req.vendor, req.config)
    except ValueError as e:
        raise HTTPException(400, str(e))
    row = AvConnectors(vendor=req.vendor, name=req.name.strip(), config=cfg, enabled=req.enabled,
                       credentials_enc=encrypt(json.dumps(creds)) if creds else None, credential_hint=S.hint(req.vendor, creds),
                       created_by=_who(user))
    db.add(row)
    await audit(db, request, action="av.connector.add", actor=user, target_type="av_connector", target_id=row.name,
                detail={"vendor": row.vendor}, commit=False)
    await db.commit()
    await db.refresh(row)
    return standard_success_response(data=S.row_out(row), message=f"{row.name} saved — press Test")


@av_router.patch("/connectors/{cid}")
async def patch_connector(cid: int, req: ConnectorPatch, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token)):
    """Renames, replaces credentials (fields left empty keep their stored value), changes options or
    enables / disables a connector. Admin only. 404 when unknown."""
    _admin(user)
    row = await _get(db, cid)
    if req.name is not None:
        row.name = req.name.strip()
    if req.credentials is not None:
        try:
            merged = {**S.creds_of(row), **S.clean_creds(row.vendor, req.credentials, partial=True)}
        except (ValueError, AvError) as e:
            raise HTTPException(400, str(e))
        row.credentials_enc = encrypt(json.dumps(merged)) if merged else None
        row.credential_hint = S.hint(row.vendor, merged)
        row.last_test_ok = None
    if req.config is not None:
        try:
            row.config = S.clean_config(row.vendor, {**(row.config or {}), **req.config})
        except ValueError as e:
            raise HTTPException(400, str(e))
    if req.enabled is not None:
        row.enabled = bool(req.enabled)
        if row.enabled:
            row.error = None
    await audit(db, request, action="av.connector.update", actor=user, target_type="av_connector", target_id=row.name,
                detail={"credentials_changed": req.credentials is not None, "enabled": row.enabled}, commit=False)
    await db.commit()
    await db.refresh(row)
    return standard_success_response(data=S.row_out(row), message=f"{row.name} updated")


@av_router.delete("/connectors/{cid}")
async def delete_connector(cid: int, request: Request, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_token)):
    """Deletes a connector with its stored credentials, synced detections, host mappings and push results.
    Indicators already pushed to the vendor are NOT removed (use /av/unpush first). Admin only."""
    _admin(user)
    row = await _get(db, cid)
    name = row.name
    await S.delete_connector_data(db, row.id)
    await db.delete(row)
    await audit(db, request, action="av.connector.delete", actor=user, target_type="av_connector", target_id=name, commit=False)
    await db.commit()
    return standard_success_response(data={"id": cid}, message=f"{name} removed — indicators already at the vendor stay there")


@av_router.post("/connectors/{cid}/test")
async def test_connector(cid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Authenticates against the vendor with the stored credentials and makes one harmless read (hosts /
    endpoints / machines). Stores the result; returns ok=false with the vendor's error text when it fails
    (never the credentials). Admin only."""
    _admin(user)
    row = await _get(db, cid)
    row.last_test = datetime.now(timezone.utc)
    try:
        conn = S.connector_for(row)
    except AvError as e:
        raise HTTPException(500, str(e))
    try:
        detail = await conn.test()
        row.last_test_ok, row.error = True, None
    except AvError as e:
        row.last_test_ok, row.error, detail = False, str(e), str(e)
    except Exception as e:  # noqa: BLE001 — DNS / TLS / timeouts
        row.last_test_ok, row.error = False, f"{type(e).__name__}: {str(e)[:200]}"
        detail = row.error
    finally:
        await conn.close()
    await db.commit()
    return standard_success_response(data={**S.row_out(row), "ok": bool(row.last_test_ok), "detail": detail}, message=detail)


@av_router.post("/connectors/{cid}/sync")
async def sync_connector(cid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Reads the vendor's detections since the last sync (first time: last 7 days) into av_detections, matches
    hosts to agents and raises AV-DETECTION alerts (dedup per host / hash). Admin or analyst."""
    _operator(user)
    row = await _get(db, cid)
    if not row.enabled:
        raise HTTPException(409, "the connector is disabled")
    res = await S.sync_row(db, row)
    await audit(db, request, action="av.connector.sync", actor=user, target_type="av_connector", target_id=row.name,
                outcome="success" if res.get("ok") else "failure", detail=res)
    msg = (f"{res.get('detections', 0)} detection(s) read, {res.get('new', 0)} new, {res.get('alerts', 0)} alert(s)" if res.get("ok")
           else f"sync failed: {res.get('error')}")
    return standard_success_response(data={**S.row_out(row), **res}, message=res.get("note") or msg)


# ── vendor reads ──────────────────────────────────────────────────────────
@av_router.get("/connectors/{cid}/hosts")
async def connector_hosts(cid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The vendor's host inventory (id, hostname, MAC, IPs, OS, last seen, isolated) each matched to a
    RADIS-Agent by manual map, hostname or MAC — the mapping table on the Antivirus section."""
    row = await _get(db, cid)
    conn = S.connector_for(row)
    try:
        hosts = await conn.hosts()
    except AvError as e:
        _vendor_error(e)
    finally:
        await conn.close()
    agents, maps = await S.agent_rows(db), await S.host_maps(db)
    out = []
    for h in hosts:
        out.append({"id": h.id, "hostname": h.hostname, "mac": h.mac, "ips": h.ips, "os": h.os,
                    "last_seen": h.last_seen.isoformat() if h.last_seen else None, "isolated": h.isolated,
                    "agent_name": S.match_agent(agents, maps, row.id, h.hostname, h.id, h.mac),
                    "mapped": (row.id, str(h.id)) in maps})
    return standard_success_response(data={"hosts": out, "agents": [a["agent_name"] for a in agents]},
                                     message=f"{len(out)} host(s) at {row.name}")


@av_router.get("/connectors/{cid}/policies")
async def connector_policies(cid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Policies / protection status at the vendor (Defender endpoint agents: per-agent Get-MpComputerStatus +
    Get-MpPreference — real-time protection, signatures, exclusions, PUA, cloud protection). 501 when the
    vendor's API does not expose policies."""
    row = await _get(db, cid)
    conn = S.connector_for(row)
    try:
        return standard_success_response(data=await conn.policies(), message="policies")
    except AvError as e:
        _vendor_error(e)
    finally:
        await conn.close()


@av_router.get("/connectors/{cid}/quarantine")
async def connector_quarantine(cid: int, agent_name: Optional[str] = Query(None), db: AsyncSession = Depends(get_async_db),
                               user: dict = Depends(verify_token)):
    """Quarantined items (Defender endpoint agents: Get-MpThreatDetection rows in state Quarantined). 501
    when the vendor's API does not expose the quarantine."""
    row = await _get(db, cid)
    conn = S.connector_for(row)
    try:
        host = await S.find_host_for_agent(db, row, conn, agent_name) if agent_name else None
        return standard_success_response(data=await conn.quarantine_status(host), message="quarantine")
    except AvError as e:
        _vendor_error(e)
    finally:
        await conn.close()


# ── actions ───────────────────────────────────────────────────────────────
class HostAction(BaseModel):
    agent_name: str = Field(min_length=1, max_length=255)
    note: Optional[str] = Field(None, max_length=500)
    release: bool = False
    confirm: bool = Field(False, description="must be true: isolation cuts the machine off the network")
    path: Optional[str] = Field(None, max_length=1024)


async def _host_for(db, row, conn, agent_name: str):
    try:
        h = await S.find_host_for_agent(db, row, conn, agent_name)
    except AvError as e:
        _vendor_error(e)
    if h is None:
        raise HTTPException(404, f"{row.name} has no host matching agent {agent_name} (hostname / MAC) — map it by hand "
                                 "under Antivirus → Hosts")
    return h


@av_router.post("/connectors/{cid}/isolate")
async def isolate(cid: int, req: HostAction, request: Request, db: AsyncSession = Depends(get_async_db),
                  user: dict = Depends(verify_token)):
    """Isolates the agent's host at the vendor (MDE isolate, Falcon contain, SentinelOne network disconnect,
    Vision One isolate, Sophos isolation) or releases it with `release: true`. The host is found by manual map, hostname or MAC; needs
    `confirm: true`. Admin or analyst; audited. 404 when the vendor has no such host, 501 when the vendor
    cannot isolate (Defender endpoint agents, Kaspersky, ESET — with the reason)."""
    _operator(user)
    if not req.confirm:
        raise HTTPException(400, "confirm the isolation: the machine loses every network connection except the vendor's")
    row = await _get(db, cid)
    conn = S.connector_for(row)
    try:
        if not conn.can("isolate"):
            raise Unsupported(V.VENDORS[row.vendor]["unsupported"].get("isolate") or V.VENDORS[row.vendor]["unsupported"].get("block_hash")
                              or f"{conn.label} cannot isolate hosts through its API")
        h = await _host_for(db, row, conn, req.agent_name)
        note = req.note or f"{'released' if req.release else 'isolated'} from RADIS by {_who(user)}"
        r = await (conn.unisolate_host(h, note) if req.release else conn.isolate_host(h, note))
    except AvError as e:
        await audit(db, request, action="av.host.release" if req.release else "av.host.isolate", actor=user, target_type="agent",
                    target_id=req.agent_name, outcome="failure", detail={"connector": row.name, "error": str(e)})
        _vendor_error(e)
    finally:
        await conn.close()
    await audit(db, request, action="av.host.release" if req.release else "av.host.isolate", actor=user, target_type="agent",
                target_id=req.agent_name, detail={"connector": row.name, "host_id": h.id, "detail": r.detail})
    return standard_success_response(data={"agent_name": req.agent_name, "host_id": h.id, "hostname": h.hostname, "ref": r.ref,
                                           "detail": r.detail, "released": req.release},
                                     message=f"{row.name}: {r.detail}")


@av_router.post("/connectors/{cid}/scan")
async def scan(cid: int, req: HostAction, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Starts an antivirus scan on the agent's host (Defender endpoint agents: Start-MpScan quick / full, or a
    custom scan of `path`; MDE runAntiVirusScan; Sophos scan; Kaspersky runs the configured task). Admin or
    analyst; audited. 501 when the vendor has no scan API."""
    _operator(user)
    row = await _get(db, cid)
    conn = S.connector_for(row)
    try:
        if not conn.can("scan"):
            raise Unsupported(V.VENDORS[row.vendor]["unsupported"].get("scan") or f"{conn.label} has no on-demand scan API")
        h = await _host_for(db, row, conn, req.agent_name)
        r = await conn.scan(h, req.path)
    except AvError as e:
        _vendor_error(e)
    finally:
        await conn.close()
    await audit(db, request, action="av.host.scan", actor=user, target_type="agent", target_id=req.agent_name,
                detail={"connector": row.name, "path": req.path, "detail": r.detail})
    return standard_success_response(data={"agent_name": req.agent_name, "detail": r.detail, "ref": r.ref}, message=f"{row.name}: {r.detail}")


class ExclusionIn(BaseModel):
    agent_name: Optional[str] = Field(None, max_length=255)
    path: str = Field(min_length=1, max_length=1024)
    remove: bool = False


@av_router.post("/connectors/{cid}/exclusions")
async def exclusions(cid: int, req: ExclusionIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Adds (or removes with `remove`) an antivirus exclusion — Defender endpoint agents: a path, a process
    (name.exe) or an extension (.ext) on the chosen agent. Admin only (an exclusion weakens protection);
    audited. 501 for vendors whose API has no exclusions."""
    _admin(user)
    row = await _get(db, cid)
    conn = S.connector_for(row)
    try:
        if not conn.can("exclusions"):
            raise Unsupported(V.VENDORS[row.vendor]["unsupported"].get("exclusions") or f"{conn.label} has no exclusions API")
        h = await _host_for(db, row, conn, req.agent_name) if req.agent_name else None
        r = await (conn.exclusions_remove(h, req.path) if req.remove else conn.exclusions_add(h, req.path))
    except AvError as e:
        _vendor_error(e)
    finally:
        await conn.close()
    await audit(db, request, action="av.exclusion.remove" if req.remove else "av.exclusion.add", actor=user, target_type="agent",
                target_id=req.agent_name or "-", detail={"connector": row.name, "path": req.path})
    return standard_success_response(data={"detail": r.detail}, message=f"{row.name}: {r.detail}")


class ThreatActionIn(BaseModel):
    agent_name: str = Field(min_length=1, max_length=255)
    threat_id: str = Field(min_length=1, max_length=32)
    action: str = Field(description="clean | quarantine | remove | allow | block | noaction")
    remediate: bool = False


@av_router.post("/connectors/{cid}/threat-action")
async def threat_action(cid: int, req: ThreatActionIn, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token)):
    """Defender endpoint agents only: sets the default action for a Defender threat id (Add-MpPreference
    -ThreatIDDefaultAction_*) and, with `remediate`, runs Remove-MpThreat now. Admin or analyst; audited.
    501 for other vendors."""
    _operator(user)
    row = await _get(db, cid)
    conn = S.connector_for(row)
    try:
        if not hasattr(conn, "threat_action"):
            raise Unsupported("per-threat default actions are a Microsoft Defender (endpoint agents) feature")
        h = await _host_for(db, row, conn, req.agent_name)
        r = await conn.threat_action(h, req.threat_id, req.action, req.remediate)
    except AvError as e:
        _vendor_error(e)
    finally:
        await conn.close()
    await audit(db, request, action="av.threat.action", actor=user, target_type="agent", target_id=req.agent_name,
                detail={"connector": row.name, "threat_id": req.threat_id, "action": req.action, "remediate": req.remediate})
    return standard_success_response(data={"detail": r.detail}, message=f"{row.name}: {r.detail}")


# ── detections ────────────────────────────────────────────────────────────
@av_router.get("/detections")
async def detections(connector_id: Optional[int] = Query(None), vendor: Optional[str] = Query(None),
                     agent_name: Optional[str] = Query(None), host: Optional[str] = Query(None),
                     severity: Optional[int] = Query(None, ge=1, le=5), q: Optional[str] = Query(None, max_length=200),
                     hours: int = Query(24 * 7, ge=1, le=24 * 365), page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500),
                     db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Synced antivirus detections (newest first, paginated): vendor, host and the matched RADIS-Agent,
    user, file, sha256 / sha1, threat, severity (1-5), action the AV took, vendor status, time. Filters:
    connector, vendor, agent, host, minimum severity, free text (threat / file / host / user / hash), hours."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    conds = [AvDetections.ts >= since]
    if connector_id is not None:
        conds.append(AvDetections.connector_id == connector_id)
    if vendor:
        conds.append(AvDetections.vendor == vendor)
    if agent_name:
        conds.append(AvDetections.agent_name == agent_name)
    if host:
        conds.append(func.lower(AvDetections.host) == host.lower())
    if severity:
        conds.append(AvDetections.severity >= severity)
    if q and q.strip():
        like = f"%{q.strip().lower()}%"
        conds.append(or_(func.lower(AvDetections.threat).like(like), func.lower(AvDetections.file).like(like),
                         func.lower(AvDetections.host).like(like), func.lower(AvDetections.user).like(like),
                         func.lower(AvDetections.hash).like(like), func.lower(AvDetections.agent_name).like(like)))
    total = (await db.execute(select(func.count()).select_from(AvDetections).where(*conds))).scalar() or 0
    rows = (await db.execute(select(AvDetections).where(*conds).order_by(AvDetections.ts.desc())
                             .offset((page - 1) * page_size).limit(page_size))).scalars().all()
    by_sev = dict((await db.execute(select(AvDetections.severity, func.count()).where(*conds).group_by(AvDetections.severity))).all())
    return standard_success_response(data={"items": [S.detection_out(d) for d in rows], "total": int(total), "page": page,
                                           "page_size": page_size, "pages": max(1, -(-int(total) // page_size)),
                                           "by_severity": {int(k): int(v) for k, v in by_sev.items()}},
                                     message=f"{total} detection(s)")


# ── host map ──────────────────────────────────────────────────────────────
class MapIn(BaseModel):
    connector_id: int
    av_host_id: str = Field(min_length=1, max_length=255)
    av_hostname: Optional[str] = Field(None, max_length=255)
    agent_name: str = Field(min_length=1, max_length=255)


def _map_out(m: AvHostMap, names: dict) -> dict:
    return {"id": m.id, "connector_id": m.connector_id, "connector": names.get(m.connector_id), "av_host_id": m.av_host_id,
            "av_hostname": m.av_hostname, "agent_name": m.agent_name, "created_by": m.created_by,
            "created_at": m.created_at.isoformat() if m.created_at else None}


@av_router.get("/hosts/map")
async def list_map(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Manual AV host → RADIS-Agent mappings (used before the automatic hostname / MAC match)."""
    names = {r.id: r.name for r in (await db.execute(select(AvConnectors))).scalars().all()}
    rows = (await db.execute(select(AvHostMap).order_by(AvHostMap.id))).scalars().all()
    return standard_success_response(data=[_map_out(m, names) for m in rows], message="host map")


@av_router.put("/hosts/map")
async def put_map(req: MapIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Maps a vendor host id to a RADIS-Agent (replaces an existing mapping of that host). Detections
    already synced for that host are re-attributed to the agent. Admin or analyst; audited. 404 for an
    unknown connector or agent."""
    _operator(user)
    from models.agent_model import Agents
    row = await _get(db, req.connector_id)
    if not (await db.execute(select(Agents).where(Agents.agent_name == req.agent_name))).scalars().first():
        raise HTTPException(404, f"agent {req.agent_name} is not enrolled")
    m = (await db.execute(select(AvHostMap).where(AvHostMap.connector_id == row.id, AvHostMap.av_host_id == req.av_host_id))).scalars().first()
    if m is None:
        m = AvHostMap(connector_id=row.id, av_host_id=req.av_host_id, created_by=_who(user))
        db.add(m)
    m.av_hostname, m.agent_name = req.av_hostname, req.agent_name
    for d in (await db.execute(select(AvDetections).where(AvDetections.connector_id == row.id, AvDetections.host_id == req.av_host_id))).scalars().all():
        d.agent_name = req.agent_name
    await audit(db, request, action="av.host.map", actor=user, target_type="agent", target_id=req.agent_name,
                detail={"connector": row.name, "av_host_id": req.av_host_id, "av_hostname": req.av_hostname}, commit=False)
    await db.commit()
    await db.refresh(m)
    return standard_success_response(data=_map_out(m, {row.id: row.name}), message=f"{req.av_hostname or req.av_host_id} → {req.agent_name}")


@av_router.delete("/hosts/map/{mid}")
async def delete_map(mid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Removes a manual mapping (the automatic hostname / MAC match applies again). Admin or analyst; audited."""
    _operator(user)
    m = await db.get(AvHostMap, mid)
    if not m:
        raise HTTPException(404, "mapping not found")
    await db.delete(m)
    await audit(db, request, action="av.host.unmap", actor=user, target_type="agent", target_id=m.agent_name,
                detail={"av_host_id": m.av_host_id}, commit=False)
    await db.commit()
    return standard_success_response(data={"id": mid}, message="mapping removed")


@av_router.get("/agent/{agent_name}")
async def agent_av(agent_name: str, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """For the agent page: the enabled connectors that cover this agent (with how the host is matched and
    their capabilities, so the console knows which can isolate / scan) and the agent's latest 50 antivirus
    detections."""
    return standard_success_response(data=await S.agent_coverage(db, agent_name), message="antivirus coverage")


# ── indicator push ────────────────────────────────────────────────────────
class PushIn(BaseModel):
    kind: str = Field(description="hash | ip | domain | url")
    value: str = Field(min_length=1, max_length=2048)
    note: Optional[str] = Field(None, max_length=500)
    connector_ids: Optional[list[int]] = None


@av_router.post("/push")
async def push(req: PushIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Pushes an indicator (sha256, IP, domain or URL) to the antivirus connectors now and waits for the
    results — every enabled connector that supports the kind, or only `connector_ids` (then push_blocks is
    ignored). Blocks made in RADIS are pushed automatically; this is the manual / retry path. Admin or
    analyst; audited. Each result says ok, the vendor reference or the error / unsupported reason."""
    _operator(user)
    if req.kind not in S.PUSH_KINDS:
        raise HTTPException(400, f"kind must be one of {', '.join(S.PUSH_KINDS)}")
    value = req.value.strip().lower() if req.kind in ("hash", "domain") else req.value.strip()
    if req.kind == "hash":
        try:
            from av.base import norm_sha256
            value = norm_sha256(value)
        except AvError as e:
            raise HTTPException(400, str(e))
    res = await S.push(req.kind, value, req.note or f"pushed from RADIS by {_who(user)}", req.connector_ids, force=req.connector_ids is not None)
    await audit(db, request, action="av.push", actor=user, target_type=req.kind, target_id=value[:250],
                detail={"results": res})
    ok = sum(1 for r in res if r.get("ok"))
    return standard_success_response(data={"kind": req.kind, "value": value, "results": res},
                                     message=f"pushed to {ok}/{len(res)} connector(s)" if res else "no enabled connector supports this kind")


@av_router.post("/unpush")
async def unpush(req: PushIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Removes an indicator RADIS pushed from every connector that holds it (vendors with the `unblock`
    capability; the others keep it and say so). Admin or analyst; audited."""
    _operator(user)
    if req.kind not in S.PUSH_KINDS:
        raise HTTPException(400, f"kind must be one of {', '.join(S.PUSH_KINDS)}")
    value = req.value.strip().lower() if req.kind in ("hash", "domain") else req.value.strip()
    res = await S.unpush(req.kind, value)
    await audit(db, request, action="av.unpush", actor=user, target_type=req.kind, target_id=value[:250], detail={"results": res})
    return standard_success_response(data={"kind": req.kind, "value": value, "results": res},
                                     message=f"removed at {sum(1 for r in res if r.get('ok'))}/{len(res)} connector(s)" if res else "no connector holds this indicator")


@av_router.get("/push-results")
async def push_results(kind: str = Query(...), value: str = Query(..., max_length=2048),
                       db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Per-connector result of one pushed indicator: ok / failed (vendor error) / unsupported (reason), the
    vendor reference, when, and whether it is still active (not removed)."""
    if kind not in S.PUSH_KINDS:
        raise HTTPException(400, f"kind must be one of {', '.join(S.PUSH_KINDS)}")
    v = value.strip().lower() if kind in ("hash", "domain") else value.strip()
    res = await S.results_for(db, [(kind, v)])
    return standard_success_response(data=res.get((kind, v), []), message="push results")
