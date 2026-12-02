"""Backups to cloud buckets (v9.3, Administration -> Backups). Admin only; every change is audited.
Cloud credentials, DB backup passwords and encryption keys are Fernet-encrypted and never returned
(an encryption key is shown ONCE, in the answer that created it).

    GET    /backups/catalog                          providers, storage classes, SSE options, DB engines / methods, app presets, schedule modes
    GET    /backups/overview                         counts, active runs, next scheduled runs, loop state, self-backup readiness
    GET    /backups/agents                           enrolled agents (name, OS, online, version) for the policy form
    GET    /backups/sources                          database services configured on an agent (no passwords) + methods per engine
    GET    /backups/destinations                     destinations (never credentials) with the least-privilege policy text
    POST   /backups/destinations                     add (credentials encrypted)
    PATCH  /backups/destinations/{id}                edit (blank secret keeps the stored one)
    DELETE /backups/destinations/{id}                delete (refused while a policy uses it)
    POST   /backups/destinations/{id}/test           write + read + delete a small object, every step's exact result
    POST   /backups/schedule/preview                 describe a schedule and list its next runs
    GET    /backups/policies                         policies with last / next run
    GET    /backups/policies/{id}                    one policy
    POST   /backups/policies                         add (returns the encryption key once when encryption is on)
    PATCH  /backups/policies/{id}                    edit (turning encryption on returns a new key once)
    DELETE /backups/policies/{id}                    delete (history is kept; refused while a run is active)
    POST   /backups/policies/{id}/run                "Backup now"
    POST   /backups/policies/{id}/rotate-key         new encryption key for future runs (shown once; old keys kept for old backups)
    GET    /backups/runs                             history (policy, state, agent filters; paging)
    GET    /backups/runs/{id}                        one run with its full step log
    GET    /backups/runs/{id}/log                    the step log as text/plain (download)
    POST   /backups/runs/{id}/retry                  queue the policy again (a failed / cancelled run)
    POST   /backups/runs/{id}/cancel                 cancel an active run (the agent stops and deletes its staging folder)
    POST   /backups/runs/{id}/download-link          short-lived signed GET URL(s) of the backup (+ manifest) for a manual restore
    GET    /backups/runs/{id}/restore                written restore steps for this run (restore is manual)
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import select, func, or_
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from backup import iam as IAM
from backup import chains as CH
from backup import restore as RS
from backup import restore_run as RR
from backup import schedule as SCH
from backup import selfbackup as SB
from backup import service as SV
from backup import stores as ST
from db.db import get_async_db
from models.agent_model import Agents
from models.backup_model import BackupDestinations, BackupPolicies, BackupRestores, BackupRuns
from models.credential_model import CredentialStorage
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from utils.crypto import encrypt

backup_router = APIRouter(prefix="/backups")

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,119}$")
IDENT_RE = re.compile(r"^[A-Za-z0-9_$#.-]{1,128}$")
AZ_ACCOUNT_RE = re.compile(r"^[a-z0-9]{3,24}$")
OCI_REGION_RE = re.compile(r"^[a-z]{2,}(-[a-z0-9]+)+-\d+$")
AWS_REGION_RE = re.compile(r"^[a-z]{2}(-gov)?-[a-z]+-\d$")
TIME_RE = re.compile(r"^([01]?\d|2[0-3]):[0-5]\d$")

METHODS = {"postgresql": ["pg_dump", "pg_basebackup"], "mysql": ["mysqldump", "mariabackup", "xtrabackup"], "mariadb": ["mysqldump", "mariabackup"],
           "mongodb": ["mongodump"], "oracle": ["rman", "expdp"]}
METHOD_LABEL = {
    "pg_dump": "pg_dump -Fc (logical, per database)", "pg_basebackup": "pg_basebackup (whole cluster, needs REPLICATION)",
    "mysqldump": "mysqldump --single-transaction (logical)", "mariabackup": "mariabackup (physical, agent on the DB server)",
    "xtrabackup": "Percona XtraBackup (physical, MySQL 8, agent on the DB server)",
    "mongodump": "mongodump --archive --gzip", "rman": "RMAN compressed backupset + archivelogs (OS auth as oracle)",
    "expdp": "Data Pump expdp (full or schemas)"}
APP_PRESETS = {
    "weblogic": {"label": "Oracle WebLogic domain", "linux": ["/u01/app/oracle/config/domains/<domain>"],
                 "windows": ["C:\\Oracle\\Middleware\\user_projects\\domains\\<domain>"],
                 "excludes": ["servers/*/tmp/*", "servers/*/cache/*", "servers/*/logs/*", "*.lok", "*.log"]},
    "tomcat": {"label": "Apache Tomcat conf + webapps", "linux": ["/opt/tomcat/conf", "/opt/tomcat/webapps"],
               "windows": ["C:\\Program Files\\Apache Software Foundation\\Tomcat 9.0\\conf",
                           "C:\\Program Files\\Apache Software Foundation\\Tomcat 9.0\\webapps"],
               "excludes": ["work/*", "temp/*", "logs/*"]},
    "nginx": {"label": "nginx configuration", "linux": ["/etc/nginx"], "windows": ["C:\\nginx\\conf"], "excludes": []},
    "apache": {"label": "Apache httpd configuration", "linux": ["/etc/httpd", "/etc/apache2"], "windows": ["C:\\Apache24\\conf"], "excludes": []},
    "iis": {"label": "IIS configuration (appcmd backup + applicationHost.config)", "linux": None,
            "windows": ["C:\\Windows\\System32\\inetsrv\\config", "C:\\inetpub\\wwwroot"], "excludes": ["*.log"], "iis_appcmd": True},
    "custom": {"label": "Custom paths", "linux": [], "windows": [], "excludes": []},
}


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can manage backups")


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


def _iso(d):
    return d.isoformat() if d else None


def _os_key(os_name: Optional[str]) -> Optional[str]:
    s = (os_name or "").lower()
    if "windows" in s:
        return "windows"
    if s:
        return "linux"
    return None


# ── catalog / overview ──────────────────────────────────────────────────────
@backup_router.get("/catalog")
async def catalog(user: dict = Depends(verify_token)):
    """What the Backups forms offer: providers (label, storage classes, server-side encryption options, part / object limits),
    database engines with their backup methods, application-server presets per OS (paths, excludes; IIS is Windows only),
    schedule modes, the RADIS self-backup items and the alert rules. v9.6.0: per engine / method what it can do
    (incremental, pitr = restore to any second, restore = automatic restore) with a note, and the defaults of the chain
    options (full_every_days, log_every_minutes, ransomware_threshold). Admin only."""
    _admin(user)
    return standard_success_response(data={
        "providers": [{"id": p, "label": ST.PROVIDER_LABEL[p], "storage_classes": ST.STORAGE_CLASSES[p], "sse": ST.SSE_OPTIONS[p],
                       "content_md5": ST.MD5_CHECKED[p],
                       "limits": dict(zip(("min_part", "max_part", "max_parts", "max_single"), ST.LIMITS[p]))} for p in ST.PROVIDERS],
        "engines": [{"engine": e, "methods": [{"id": m, "label": METHOD_LABEL[m],
                                               **{k: v for k, v in CH.capabilities("database", {"engine": e, "method": m}).items()}}
                                              for m in ms]} for e, ms in METHODS.items()],
        "capabilities": {"app": CH.capabilities("app", {}), "guardlynx": CH.capabilities("guardlynx", {})},
        "chain_defaults": {"mode": "full", "full_every_days": CH.FULL_EVERY_DEFAULT, "log_every_minutes": CH.LOG_DEFAULT,
                           "ransomware_threshold": 30},
        "app_presets": [{"id": k, **v} for k, v in APP_PRESETS.items()],
        "schedule_modes": list(SCH.MODES),
        "guardlynx_items": SB.INCLUDE_DEFAULT,
        "rules": ["BACKUP-FAILED", "BACKUP-MISSED", "BACKUP-RETENTION-ERROR", "BACKUP-RANSOMWARE", "BACKUP-TAMPERED", "BACKUP-LOG-GAP"],
        "macos": "macOS agents are not supported.",
    }, message="backup catalog")


@backup_router.get("/overview")
async def overview(user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """Header numbers of the Backups page: destinations / policies count, runs of the last 24 h by state, active runs, the next
    scheduled runs, the newest successful backup per policy, the loop state (ticks, last error, max concurrent runs) and whether
    the self-backup can run here (pg_dump found, where the host configuration is read). Only stored facts - nothing invented."""
    _admin(user)
    now = datetime.now(timezone.utc)
    dests = (await db.execute(select(func.count()).select_from(BackupDestinations))).scalar() or 0
    pols = (await db.execute(select(BackupPolicies))).scalars().all()
    rows = (await db.execute(select(BackupRuns.state, func.count()).where(BackupRuns.created_at >= now - timedelta(hours=24))
                             .group_by(BackupRuns.state))).all()
    active = (await db.execute(select(func.count()).select_from(BackupRuns).where(BackupRuns.state.in_(SV.ACTIVE)))).scalar() or 0
    nxt = sorted([{"policy_id": p.id, "name": p.name, "at": _iso(p.next_run_at)} for p in pols if p.enabled and p.next_run_at],
                 key=lambda x: x["at"])[:5]
    pg = SB.find_pg_dump()
    return standard_success_response(data={
        "destinations": dests, "policies": len(pols), "enabled_policies": sum(1 for p in pols if p.enabled),
        "last_24h": {s: n for s, n in rows}, "active_runs": active, "next_runs": nxt,
        "stale_policies": [{"policy_id": p.id, "name": p.name, "last_success_at": _iso(p.last_success_at)} for p in pols
                           if p.enabled and (p.schedule or {}).get("mode", "manual") != "manual"
                           and SCH.missed(p.schedule, now, p.last_success_at, p.created_at) is not None],
        "loop": {**SV.STATS, "max_concurrent": SV.max_concurrent()},
        "self_backup": {"pg_dump": pg, "config_dir": SB.host_config_dir(), "staging": SB.staging_root()},
    }, message="backup overview")


@backup_router.get("/agents")
async def agents(user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """Enrolled agents for the policy form: name, OS (and windows / linux), online, agent version, and whether the version has the
    v9.3 backup commands (unknown when the agent never reported a version)."""
    _admin(user)
    rows = (await db.execute(select(Agents).order_by(Agents.agent_name))).scalars().all()
    from agent_updates.releases import version_tuple
    return standard_success_response(data=[{
        "agent_name": a.agent_name, "os": a.os, "os_key": _os_key(a.os), "online": bool(a.is_active), "agent_version": a.agent_version,
        "supports_backup": (version_tuple(a.agent_version) >= (9, 3, 0)) if a.agent_version else None} for a in rows], message="agents")


@backup_router.get("/sources")
async def sources(agent_name: str = Query(..., min_length=1, max_length=255), user: dict = Depends(verify_token),
                  db: AsyncSession = Depends(get_async_db)):
    """The database services configured on an agent (from Agents -> credentials: engine, service, host, port, database, user,
    has_password - never the password) with the backup methods of each engine, plus the agent's OS. A database backup uses
    the credential the agent's DB inspector holds for the service (or a dedicated backup user entered on the policy)."""
    _admin(user)
    a = (await db.execute(select(Agents).where(Agents.agent_name == agent_name))).scalars().first()
    if a is None:
        raise HTTPException(404, f"agent {agent_name} is not enrolled")
    from utils.crypto import canon_engine
    creds = (await db.execute(select(CredentialStorage).where(CredentialStorage.agent_name == agent_name,
                                                              CredentialStorage.is_active.is_(True)))).scalars().all()
    svc = []
    for c in creds:
        e = canon_engine(c.engine)
        if e in METHODS:
            svc.append({"engine": e, "service_name": c.service_name, "host": c.host, "port": c.port, "dbname": c.dbname,
                        "user_name": c.user_name, "has_password": bool(c.password_enc), "methods": METHODS[e]})
    return standard_success_response(data={"agent": {"agent_name": a.agent_name, "os": a.os, "os_key": _os_key(a.os),
                                                     "online": bool(a.is_active), "agent_version": a.agent_version},
                                           "services": svc}, message=f"{len(svc)} database service(s)")


# ── destinations ────────────────────────────────────────────────────────────
class DestIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    provider: str = Field(pattern="^(oci|s3|azure|gcs|s3compat)$")
    bucket: str = Field(min_length=1, max_length=255)
    prefix: Optional[str] = Field(None, max_length=512)
    region: Optional[str] = Field(None, max_length=64)
    endpoint: Optional[str] = Field(None, max_length=512)
    path_style: bool = False
    storage_class: Optional[str] = Field(None, max_length=40)
    sse: Optional[str] = Field(None, max_length=40)
    kms_key_id: Optional[str] = Field(None, max_length=512)
    oci_namespace: Optional[str] = Field(None, max_length=128)
    oci_account_id: Optional[int] = None
    account_name: Optional[str] = Field(None, max_length=128)
    enabled: bool = True
    # secrets (write-only)
    access_key_id: Optional[str] = Field(None, max_length=128)
    secret_access_key: Optional[str] = Field(None, max_length=256)
    account_key: Optional[str] = Field(None, max_length=256)
    service_account_json: Optional[str] = Field(None, max_length=20000)
    tenancy_ocid: Optional[str] = Field(None, max_length=255)
    user_ocid: Optional[str] = Field(None, max_length=255)
    fingerprint: Optional[str] = Field(None, max_length=64)
    private_key: Optional[str] = Field(None, max_length=10000)
    passphrase: Optional[str] = Field(None, max_length=512)


class DestPatch(DestIn):
    name: Optional[str] = Field(None, min_length=1, max_length=120)
    provider: Optional[str] = Field(None, pattern="^(oci|s3|azure|gcs|s3compat)$")
    bucket: Optional[str] = Field(None, min_length=1, max_length=255)
    path_style: Optional[bool] = None
    enabled: Optional[bool] = None


def dest_view(d: BackupDestinations, used_by: int = 0) -> dict:
    return {"id": d.id, "name": d.name, "provider": d.provider, "provider_label": ST.PROVIDER_LABEL.get(d.provider), "bucket": d.bucket,
            "prefix": d.prefix, "region": d.region, "endpoint": d.endpoint, "path_style": bool(d.path_style), "storage_class": d.storage_class,
            "sse": d.sse, "kms_key_id": d.kms_key_id, "oci_namespace": d.oci_namespace, "oci_account_id": d.oci_account_id,
            "account_name": d.account_name, "enabled": bool(d.enabled), "credential_hint": d.credential_hint,
            "has_credentials": bool(d.credentials_enc) or bool(d.oci_account_id),
            "last_test_at": _iso(d.last_test_at), "last_test_ok": d.last_test_ok, "last_test_error": d.last_test_error,
            "last_test_detail": d.last_test_detail, "used_by": used_by, "created_by": d.created_by, "created_at": _iso(d.created_at),
            "updated_at": _iso(d.updated_at),
            "iam": IAM.policy(d.provider, d.bucket, d.prefix, d.sse, d.kms_key_id, d.account_name)}


def _validate_dest(v: dict) -> None:
    p = v["provider"]
    if not NAME_RE.match(v["name"] or ""):
        raise HTTPException(400, "name: letters, digits, space . _ ( ) - (up to 120)")
    if not ST.BUCKET_RE.match(v["bucket"] or ""):
        raise HTTPException(400, "bucket / container: 2-255 characters, letters, digits . _ -")
    if p == "azure" and not re.fullmatch(r"[a-z0-9](?!.*--)[a-z0-9-]{1,61}[a-z0-9]", v["bucket"]):
        raise HTTPException(400, "Azure container names are 3-63 lower-case letters, digits and single hyphens")
    if v.get("prefix") and (".." in v["prefix"] or v["prefix"].startswith("/") and len(v["prefix"].strip("/")) == 0):
        raise HTTPException(400, "prefix: a folder such as guardlynx/backups (no '..')")
    if p == "s3" and not AWS_REGION_RE.match(v.get("region") or ""):
        raise HTTPException(400, "region: the bucket's AWS region, e.g. ap-south-1")
    if p == "s3compat":
        if not re.match(r"^https?://[A-Za-z0-9.-]+(:\d+)?/?$", v.get("endpoint") or ""):
            raise HTTPException(400, "endpoint: https://<host> of the S3-compatible service (e.g. https://us-east-1.linodeobjects.com)")
        if not v.get("region"):
            raise HTTPException(400, "region: the signing region of the service (Linode: us-east-1 / ap-south-1 ...; MinIO: us-east-1)")
    if p == "oci" and not OCI_REGION_RE.match(v.get("region") or ""):
        raise HTTPException(400, "region: the OCI region identifier, e.g. ap-mumbai-1")
    if p == "azure" and not AZ_ACCOUNT_RE.match(v.get("account_name") or ""):
        raise HTTPException(400, "storage account name: 3-24 lower-case letters and digits")
    sc = v.get("storage_class")
    if sc and sc not in ST.STORAGE_CLASSES[p]:
        raise HTTPException(400, f"storage class for {p}: one of {', '.join(ST.STORAGE_CLASSES[p])}")
    sse = v.get("sse") or "none"
    if sse not in ST.SSE_OPTIONS[p]:
        raise HTTPException(400, f"server-side encryption for {p}: one of {', '.join(ST.SSE_OPTIONS[p])}")
    if sse in ("aws:kms", "kms") and not v.get("kms_key_id") and p != "s3":
        raise HTTPException(400, "KMS encryption needs the key name / OCID")


async def _credentials(db, p: str, body: DestIn, existing: Optional[dict]) -> tuple[Optional[str], str]:
    """(credentials_enc, hint). Blank secrets keep the stored ones."""
    cur = dict(existing or {})
    if p in ("s3", "s3compat"):
        if body.access_key_id:
            cur["access_key_id"] = body.access_key_id.strip()
        if body.secret_access_key:
            cur["secret_access_key"] = body.secret_access_key.strip()
        if not cur.get("access_key_id") or not cur.get("secret_access_key"):
            raise HTTPException(400, "an access key ID and its secret are required")
        if p == "s3" and not re.fullmatch(r"(AKIA|ASIA)[A-Z0-9]{16}", cur["access_key_id"]):
            raise HTTPException(400, "the AWS access key ID looks like AKIAXXXXXXXXXXXXXXXX (20 characters)")
        k = cur["access_key_id"]
        return encrypt(json.dumps(cur)), f"access key {k[:4]}...{k[-4:]}"
    if p == "gcs":
        if body.service_account_json:
            try:
                sa = json.loads(body.service_account_json)
            except ValueError:
                raise HTTPException(400, "the service account key must be the JSON file downloaded from IAM -> Service accounts -> Keys") from None
            if not isinstance(sa, dict) or not sa.get("client_email") or "PRIVATE KEY" not in str(sa.get("private_key") or ""):
                raise HTTPException(400, "the JSON lacks client_email / private_key (a service account key file is needed)")
            try:
                from cryptography.hazmat.primitives import serialization
                serialization.load_pem_private_key(sa["private_key"].encode(), password=None)
            except Exception:  # noqa: BLE001
                raise HTTPException(400, "the private_key in the JSON cannot be read") from None
            cur["service_account"] = {"client_email": sa["client_email"], "private_key": sa["private_key"],
                                      "private_key_id": sa.get("private_key_id"), "project_id": sa.get("project_id")}
        if not (cur.get("service_account") or {}).get("client_email"):
            raise HTTPException(400, "paste the service account key JSON")
        return encrypt(json.dumps(cur)), f"service account {cur['service_account']['client_email']}"
    if p == "azure":
        if body.account_key:
            import base64
            try:
                base64.b64decode(body.account_key.strip(), validate=True)
            except Exception:  # noqa: BLE001
                raise HTTPException(400, "the account key is base64 (key1 / key2 under Access keys)") from None
            cur["account_key"] = body.account_key.strip()
        if not cur.get("account_key"):
            raise HTTPException(400, "the storage account key is required")
        return encrypt(json.dumps(cur)), f"account key ...{cur['account_key'][-6:-2]}"
    if p == "oci":
        if body.oci_account_id:
            from models.cloud_model import CloudAccounts
            a = await db.get(CloudAccounts, body.oci_account_id)
            if a is None:
                raise HTTPException(400, "the Cloud & SSH keys account does not exist")
            return None, f"API key of '{a.name}' (Cloud & SSH keys)"
        for k in ("tenancy_ocid", "user_ocid", "fingerprint"):
            if getattr(body, k):
                cur[k.replace("_ocid", "")] = getattr(body, k).strip()
        if body.private_key:
            cur["private_key"] = body.private_key.strip()
            cur["passphrase"] = body.passphrase or None
        if not all(cur.get(k) for k in ("tenancy", "user", "fingerprint", "private_key")):
            raise HTTPException(400, "OCI needs a Cloud & SSH keys account, or tenancy OCID, user OCID, fingerprint and the private key")
        from cloud import oci as O
        try:
            key = O.load_private_key(cur["private_key"], cur.get("passphrase"))
        except O.KeyError_ as e:
            raise HTTPException(400, str(e)) from None
        if O.fingerprint(key) != O.normalize_fingerprint(cur["fingerprint"]):
            raise HTTPException(400, f"the fingerprint does not match the private key (the key's is {O.fingerprint(key)})")
        return encrypt(json.dumps(cur)), f"API key ...{cur['fingerprint'][-8:]}"
    raise HTTPException(400, "unknown provider")


async def _used_by(db) -> dict:
    rows = (await db.execute(select(BackupPolicies.destination_id, func.count()).group_by(BackupPolicies.destination_id))).all()
    return {d: n for d, n in rows}


@backup_router.get("/destinations")
async def list_destinations(user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """Destinations (bucket / container per provider) without credentials: a hint of the key, last test result with every step,
    how many policies use it and the least-privilege policy text to grant. Admin only."""
    _admin(user)
    used = await _used_by(db)
    rows = (await db.execute(select(BackupDestinations).order_by(BackupDestinations.name))).scalars().all()
    return standard_success_response(data=[dest_view(d, used.get(d.id, 0)) for d in rows], message=f"{len(rows)} destination(s)")


def _clean(v: Optional[str]) -> Optional[str]:
    return v.strip() if isinstance(v, str) and v.strip() else None


@backup_router.post("/destinations", status_code=201)
async def create_destination(body: DestIn, request: Request, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """Adds a destination: OCI Object Storage (a Cloud & SSH keys account's API key or its own), AWS S3, Azure Blob, Google Cloud
    Storage or S3-compatible (endpoint + region + path-style). Validates the fields per provider and the key material (OCI key vs
    fingerprint, GCS JSON, Azure base64); credentials are Fernet-encrypted and never returned. Run Test afterwards. Admin, audited."""
    _admin(user)
    v = body.model_dump()
    v["name"] = v["name"].strip()
    _validate_dest(v)
    if (await db.execute(select(BackupDestinations).where(BackupDestinations.name == v["name"]))).scalars().first():
        raise HTTPException(409, f"a destination named '{v['name']}' exists")
    enc, hint = await _credentials(db, body.provider, body, None)
    d = BackupDestinations(name=v["name"], provider=body.provider, bucket=body.bucket.strip(), prefix=_clean(body.prefix) and body.prefix.strip().strip("/"),
                           region=_clean(body.region), endpoint=_clean(body.endpoint) and body.endpoint.strip().rstrip("/"),
                           path_style=bool(body.path_style), storage_class=_clean(body.storage_class),
                           sse=_clean(body.sse) if body.sse != "none" else None, kms_key_id=_clean(body.kms_key_id),
                           oci_namespace=_clean(body.oci_namespace), oci_account_id=body.oci_account_id if body.provider == "oci" else None,
                           account_name=_clean(body.account_name), enabled=bool(body.enabled), credentials_enc=enc, credential_hint=hint,
                           created_by=_who(user), updated_by=_who(user))
    db.add(d)
    await db.flush()
    await audit(db, request, action="backup.destination.create", actor=user, target_type="backup_destination", target_id=d.id,
                detail={"name": d.name, "provider": d.provider, "bucket": d.bucket, "prefix": d.prefix}, commit=False)
    await db.commit()
    await db.refresh(d)
    return standard_success_response(data=dest_view(d), message=f"destination '{d.name}' added - run Test to check write, read and delete")


@backup_router.patch("/destinations/{dest_id}")
async def update_destination(dest_id: int, body: DestPatch, request: Request, user: dict = Depends(verify_token),
                             db: AsyncSession = Depends(get_async_db)):
    """Edits a destination. Omitted fields are unchanged; blank secrets keep the stored credentials; changing the provider needs
    new credentials. The last test result is cleared when anything that affects access changed. Admin, audited."""
    _admin(user)
    d = await db.get(BackupDestinations, dest_id)
    if d is None:
        raise HTTPException(404, "destination not found")
    patch = body.model_dump(exclude_unset=True)
    secrets = {"access_key_id", "secret_access_key", "account_key", "service_account_json", "tenancy_ocid", "user_ocid", "fingerprint",
               "private_key", "passphrase"}
    fields = {k: v for k, v in patch.items() if k not in secrets}
    v = {**dest_view(d), **fields}
    v["provider"] = fields.get("provider") or d.provider
    _validate_dest(v)
    if fields.get("name") and fields["name"].strip() != d.name and \
            (await db.execute(select(BackupDestinations).where(BackupDestinations.name == fields["name"].strip()))).scalars().first():
        raise HTTPException(409, f"a destination named '{fields['name']}' exists")
    from utils.crypto import decrypt
    existing = None
    if v["provider"] == d.provider and d.credentials_enc:
        existing = json.loads(decrypt(d.credentials_enc) or "{}")
    if v["provider"] != d.provider or any(patch.get(k) for k in secrets) or "oci_account_id" in fields:
        b = DestIn(**{**{k: v.get(k) for k in ("name", "provider", "bucket")}, **{k: patch.get(k) for k in secrets},
                      "oci_account_id": fields.get("oci_account_id", d.oci_account_id)})
        d.credentials_enc, d.credential_hint = await _credentials(db, v["provider"], b, existing)
        d.oci_account_id = b.oci_account_id if v["provider"] == "oci" else None
    for k in ("name", "provider", "bucket", "region", "storage_class", "kms_key_id", "oci_namespace", "account_name"):
        if k in fields:
            setattr(d, k, _clean(fields[k]) if isinstance(fields[k], str) or fields[k] is None else fields[k])
    if "prefix" in fields:
        d.prefix = (_clean(fields["prefix"]) or "").strip("/") or None
    if "endpoint" in fields:
        d.endpoint = (_clean(fields["endpoint"]) or "").rstrip("/") or None
    if "sse" in fields:
        d.sse = None if fields["sse"] in (None, "", "none") else fields["sse"]
    for k in ("path_style", "enabled"):
        if fields.get(k) is not None:
            setattr(d, k, bool(fields[k]))
    d.updated_by = _who(user)
    d.last_test_at = d.last_test_ok = d.last_test_error = d.last_test_detail = None
    await audit(db, request, action="backup.destination.update", actor=user, target_type="backup_destination", target_id=d.id,
                detail={"fields": sorted(fields), "credentials_changed": any(patch.get(k) for k in secrets)}, commit=False)
    await db.commit()
    await db.refresh(d)
    return standard_success_response(data=dest_view(d, (await _used_by(db)).get(d.id, 0)), message=f"destination '{d.name}' saved")


@backup_router.delete("/destinations/{dest_id}")
async def delete_destination(dest_id: int, request: Request, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """Deletes a destination and its stored credentials (nothing in the bucket is touched). Refused while a policy uses it.
    Admin, audited."""
    _admin(user)
    d = await db.get(BackupDestinations, dest_id)
    if d is None:
        raise HTTPException(404, "destination not found")
    n = (await _used_by(db)).get(d.id, 0)
    if n:
        raise HTTPException(409, f"{n} backup polic{'y uses' if n == 1 else 'ies use'} this destination - change or delete them first")
    await db.delete(d)
    await audit(db, request, action="backup.destination.delete", actor=user, target_type="backup_destination", target_id=dest_id,
                detail={"name": d.name, "provider": d.provider, "bucket": d.bucket}, commit=False)
    await db.commit()
    return standard_success_response(data={"id": dest_id}, message=f"destination '{d.name}' deleted (the bucket was not touched)")


@backup_router.post("/destinations/{dest_id}/test")
async def test_destination(dest_id: int, request: Request, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """Writes, reads back and deletes a small object under <prefix>/.guardlynx-test/ with the stored credentials and reports every
    step with the provider's exact error and the permission it needs (e.g. 'the credential needs s3:DeleteObject on bucket ...').
    The result is stored on the destination. Admin, audited."""
    _admin(user)
    d = await db.get(BackupDestinations, dest_id)
    if d is None:
        raise HTTPException(404, "destination not found")
    try:
        async with await SV.store_for(db, d) as s:
            steps = await s.test()
    except ST.StoreError as e:
        steps = [{"step": "credentials", "ok": False, "detail": str(e)}]
    except Exception as e:  # noqa: BLE001 — key material problems etc.; never echo secrets
        steps = [{"step": "credentials", "ok": False, "detail": f"{e.__class__.__name__}: {str(e)[:300]}"}]
    ok = bool(steps) and all(s["ok"] for s in steps) and len(steps) == 3
    d.last_test_at, d.last_test_ok, d.last_test_detail = datetime.now(timezone.utc), ok, steps
    d.last_test_error = None if ok else next((s["detail"] for s in steps if not s["ok"]), "test incomplete")
    await audit(db, request, action="backup.destination.test", actor=user, target_type="backup_destination", target_id=d.id,
                outcome="success" if ok else "failure", detail={"steps": [{"step": s["step"], "ok": s["ok"]} for s in steps]}, commit=False)
    await db.commit()
    await db.refresh(d)
    return standard_success_response(data={"ok": ok, "steps": steps, "destination": dest_view(d)},
                                     message="write, read and delete work" if ok else f"test failed: {d.last_test_error}")


# ── schedules ───────────────────────────────────────────────────────────────
class SchedulePreview(BaseModel):
    schedule: dict
    run_window: Optional[dict] = None
    count: int = Field(5, ge=1, le=20)


@backup_router.post("/schedule/preview")
async def schedule_preview(body: SchedulePreview, user: dict = Depends(verify_token)):
    """Validates a schedule ({mode: manual|hourly|daily|weekly|monthly|cron, time, weekdays, day, minute, every, cron, timezone})
    and returns its description and the next runs (UTC and local), so the form can show exactly when backups happen
    (DST handled by the timezone). 400 with the reason when invalid."""
    _admin(user)
    try:
        _check_window(body.run_window)
        nxt = SCH.upcoming(body.schedule, datetime.now(timezone.utc), body.count)
        tz = SCH.tz_of(body.schedule)
    except SCH.ScheduleError as e:
        raise HTTPException(400, str(e)) from None
    return standard_success_response(data={"description": SCH.describe(body.schedule),
                                           "next": [{"utc": t.isoformat(), "local": t.astimezone(tz).isoformat(),
                                                     "in_window": SCH.in_window(body.run_window, t, tz)} for t in nxt]},
                                     message="schedule ok")


def _check_window(w: Optional[dict]) -> None:
    if not w:
        return
    if bool(w.get("start")) != bool(w.get("end")):
        raise SCH.ScheduleError("run window: give both start and end (HH:MM) or neither")
    for k in ("start", "end"):
        if w.get(k) and not TIME_RE.match(str(w[k])):
            raise SCH.ScheduleError(f"run window {k} must be HH:MM")


# ── policies ────────────────────────────────────────────────────────────────
class PolicyIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    kind: str = Field(pattern="^(database|app|guardlynx)$")
    agent_name: Optional[str] = Field(None, max_length=255)
    destination_id: int
    enabled: bool = True
    source: dict = Field(default_factory=dict)
    schedule: dict = Field(default_factory=lambda: {"mode": "manual"})
    run_window: Optional[dict] = None
    keep_last: Optional[int] = Field(None, ge=1, le=1000)
    keep_days: Optional[int] = Field(None, ge=1, le=3650)
    options: dict = Field(default_factory=dict)
    backup_user: Optional[str] = Field(None, max_length=128)
    backup_password: Optional[str] = Field(None, max_length=512)
    clear_backup_credential: bool = False


class PolicyPatch(PolicyIn):
    name: Optional[str] = Field(None, min_length=1, max_length=120)
    kind: Optional[str] = Field(None, pattern="^(database|app|guardlynx)$")
    destination_id: Optional[int] = None
    enabled: Optional[bool] = None
    source: Optional[dict] = None
    schedule: Optional[dict] = None
    options: Optional[dict] = None


def _clean_source(kind: str, s: dict, os_key: Optional[str]) -> dict:
    s = dict(s or {})
    if kind == "guardlynx":
        inc = [x for x in (s.get("include") or SB.INCLUDE_DEFAULT) if x in SB.INCLUDE_DEFAULT]
        if not inc:
            raise HTTPException(400, f"include: pick at least one of {', '.join(SB.INCLUDE_DEFAULT)}")
        return {"include": inc}
    out: dict = {}
    for k in ("staging_dir", "tool_path"):
        if s.get(k):
            v = str(s[k]).strip()
            if len(v) > 400 or "\n" in v:
                raise HTTPException(400, f"{k}: one path, up to 400 characters")
            if os_key == "windows" and v.startswith("/"):
                raise HTTPException(400, f"{k}: this agent runs Windows - use a path like D:\\backup-staging")
            if os_key == "linux" and re.match(r"^[A-Za-z]:\\", v):
                raise HTTPException(400, f"{k}: this agent runs Linux - use a path like /var/tmp/guardlynx-backup")
            out[k] = v
    if s.get("min_free_gb") not in (None, ""):
        try:
            mf = float(s["min_free_gb"])
        except (TypeError, ValueError):
            raise HTTPException(400, "min_free_gb must be a number") from None
        if not 0 <= mf <= 100000:
            raise HTTPException(400, "min_free_gb: 0..100000")
        out["min_free_gb"] = mf
    if kind == "database":
        e, m = str(s.get("engine") or "").lower(), str(s.get("method") or "").lower()
        if e not in METHODS:
            raise HTTPException(400, f"engine: one of {', '.join(METHODS)}")
        if m not in METHODS[e]:
            raise HTTPException(400, f"method for {e}: one of {', '.join(METHODS[e])}")
        if not s.get("service_name"):
            raise HTTPException(400, "service_name: pick the database service configured on the agent")
        out.update(engine=e, method=m, service_name=str(s["service_name"])[:255])
        dbs = [str(x).strip() for x in (s.get("databases") or []) if str(x).strip()]
        for x in dbs:
            if not IDENT_RE.match(x):
                raise HTTPException(400, f"database name {x!r}: letters, digits _ $ # . -")
        if dbs:
            out["databases"] = dbs[:50]
        if e == "oracle":
            for k in ("oracle_home", "oracle_sid", "oracle_os_user", "oracle_directory", "oracle_directory_path"):
                if s.get(k):
                    out[k] = str(s[k]).strip()[:400]
            if m == "rman" and not out.get("oracle_sid"):
                raise HTTPException(400, "RMAN: oracle_sid is required (RMAN connects with OS authentication 'target /')")
            if m == "expdp":
                mode = s.get("expdp_mode") or "full"
                if mode not in ("full", "schemas"):
                    raise HTTPException(400, "expdp_mode: full or schemas")
                out["expdp_mode"] = mode
                sch = [str(x).strip().upper() for x in (s.get("schemas") or []) if str(x).strip()]
                if mode == "schemas" and not sch:
                    raise HTTPException(400, "expdp schemas mode: list at least one schema")
                for x in sch:
                    if not IDENT_RE.match(x):
                        raise HTTPException(400, f"schema {x!r}: letters, digits _ $ #")
                if sch:
                    out["schemas"] = sch[:100]
        if m == "pg_basebackup" and os_key == "windows":
            pass
        return out
    # app
    preset = s.get("preset") or "custom"
    if preset not in APP_PRESETS:
        raise HTTPException(400, f"preset: one of {', '.join(APP_PRESETS)}")
    if preset == "iis" and os_key == "linux":
        raise HTTPException(400, "the IIS preset is for Windows agents")
    paths = [str(x).strip() for x in (s.get("paths") or []) if str(x).strip()]
    if not paths:
        raise HTTPException(400, "paths: at least one folder or file to back up")
    if len(paths) > 50:
        raise HTTPException(400, "paths: at most 50")
    if os_key == "windows":                                     # v9.7.0: C:/apps/conf is the same folder as C:\apps\conf
        paths = [re.sub(r"^([A-Za-z]:)/", r"\1\\", x).replace("/", "\\") if re.match(r"^[A-Za-z]:/", x) else x for x in paths]
    paths = [x.strip('"') for x in paths]
    for x in paths:
        if "<" in x or ">" in x:
            raise HTTPException(400, f"path {x!r}: replace the <placeholder> with the real folder")
        if os_key == "windows" and not re.match(r"^([A-Za-z]:\\|\\\\)", x):
            raise HTTPException(400, f"path {x!r}: this agent runs Windows - use an absolute path such as D:\\apps\\conf")
        if os_key == "linux" and not x.startswith("/"):
            raise HTTPException(400, f"path {x!r}: this agent runs Linux - use an absolute path such as /etc/nginx")
    excl = [str(x).strip() for x in (s.get("excludes") or []) if str(x).strip()][:100]
    out.update(preset=preset, paths=paths, excludes=excl)
    if APP_PRESETS[preset].get("iis_appcmd") or s.get("iis_appcmd"):
        out["iis_appcmd"] = True
    for k in ("quiesce_before", "quiesce_after"):
        if s.get(k):
            v = str(s[k]).strip()
            if len(v) > 1000:
                raise HTTPException(400, f"{k}: up to 1000 characters")
            if any(ord(c) > 127 for c in v):
                raise HTTPException(400, f"{k}: ASCII only (the command runs in Windows PowerShell 5.1 / sh)")
            out[k] = v
    return out


def _clean_options(o: dict, kind: str) -> dict:
    o = dict(o or {})
    out = {"compression": o.get("compression") or "gzip", "level": int(o.get("level") or 6), "encrypt": bool(o.get("encrypt")),
           "manifest": bool(o.get("manifest", True)), "part_size_mb": int(o.get("part_size_mb") or 64),
           "upload_threads": int(o.get("upload_threads") or 2), "url_ttl_minutes": int(o.get("url_ttl_minutes") or 120)}
    if out["compression"] not in ("gzip", "none"):
        raise HTTPException(400, "compression: gzip or none")
    if not 1 <= out["level"] <= 9:
        raise HTTPException(400, "compression level: 1..9")
    if not 5 <= out["part_size_mb"] <= 4096:
        raise HTTPException(400, "part size: 5..4096 MB")
    if not 1 <= out["upload_threads"] <= 8:
        raise HTTPException(400, "upload threads: 1..8")
    if not 5 <= out["url_ttl_minutes"] <= 720:
        raise HTTPException(400, "signed URL lifetime: 5..720 minutes")
    # v9.6.0 chains
    out["mode"] = o.get("mode") or "full"
    if out["mode"] not in CH.MODES:
        raise HTTPException(400, "backup mode: full (a full backup every time) or incremental (full, then only the changes)")
    try:
        out["full_every_days"] = int(o.get("full_every_days") or CH.FULL_EVERY_DEFAULT)
        out["log_every_minutes"] = int(o.get("log_every_minutes") or CH.LOG_DEFAULT)
        out["ransomware_threshold"] = float(o.get("ransomware_threshold") or 30)
    except (TypeError, ValueError):
        raise HTTPException(400, "full backup every N days, log backup every N minutes and the ransomware threshold are numbers") from None
    out["pitr"] = bool(o.get("pitr"))
    if not 1 <= out["full_every_days"] <= 365:
        raise HTTPException(400, "new full backup every: 1..365 days")
    if not CH.LOG_MIN <= out["log_every_minutes"] <= CH.LOG_MAX:
        raise HTTPException(400, f"log backup every: {CH.LOG_MIN}..{CH.LOG_MAX} minutes")
    if not 5 <= out["ransomware_threshold"] <= 100:
        raise HTTPException(400, "ransomware threshold: 5..100 percent of the files changed")
    return out


def _check_chain_options(o: dict, kind: str, source: dict) -> None:
    cap = CH.capabilities(kind, source)
    if o.get("mode") == "incremental" and not cap["incremental"]:
        raise HTTPException(400, "incremental backups are not possible with this backup method. " + cap["note"])
    if o.get("pitr") and not cap["pitr"]:
        raise HTTPException(400, "continuous log backup (restore to any second) is not possible with this backup method. " + cap["note"])


def policy_view(p: BackupPolicies, dest: Optional[BackupDestinations] = None, last: Optional[BackupRuns] = None) -> dict:
    sch = p.schedule or {"mode": "manual"}
    try:
        desc = SCH.describe(sch)
    except Exception:  # noqa: BLE001
        desc = "invalid schedule"
    return {"id": p.id, "name": p.name, "kind": p.kind, "agent_name": p.agent_name, "destination_id": p.destination_id,
            "destination": {"id": dest.id, "name": dest.name, "provider": dest.provider, "bucket": dest.bucket} if dest else None,
            "enabled": bool(p.enabled), "source": p.source or {}, "schedule": sch, "schedule_text": desc, "run_window": p.run_window,
            "keep_last": p.keep_last, "keep_days": p.keep_days, "options": p.options or {},
            "has_backup_credential": bool(p.backup_cred_enc), "backup_credential_hint": p.backup_cred_hint,
            "encryption_key_id": p.encryption_key_id if (p.options or {}).get("encrypt") else None,
            "next_run_at": _iso(p.next_run_at), "last_run_at": _iso(p.last_run_at), "last_run_state": p.last_run_state,
            "last_success_at": _iso(p.last_success_at),
            "last_run": {"id": last.id, "state": last.state, "created_at": _iso(last.created_at), "error": last.error,
                         "size_bytes": last.size_bytes, "backup_type": last.backup_type or "full"} if last else None,
            "capabilities": CH.capabilities(p.kind, p.source),
            "protect": {k: v for k, v in (p.protect or {}).items() if k != "verify"} if p.protect else None,
            "verify": (p.protect or {}).get("verify"), "verified_at": _iso(p.verified_at), "next_log_at": _iso(p.next_log_at),
            "created_by": p.created_by, "created_at": _iso(p.created_at), "updated_at": _iso(p.updated_at)}


async def _validate_policy(db, v: dict, existing: Optional[BackupPolicies] = None) -> tuple[dict, dict, Optional[str]]:
    if not NAME_RE.match(v["name"] or ""):
        raise HTTPException(400, "name: letters, digits, space . _ ( ) - (up to 120)")
    q = select(BackupPolicies).where(BackupPolicies.name == v["name"])
    other = (await db.execute(q)).scalars().first()
    if other and (existing is None or other.id != existing.id):
        raise HTTPException(409, f"a policy named '{v['name']}' exists")
    if await db.get(BackupDestinations, v["destination_id"]) is None:
        raise HTTPException(400, "destination: pick an existing destination")
    os_key = None
    if v["kind"] in ("database", "app"):
        if not v.get("agent_name"):
            raise HTTPException(400, "agent: pick the agent that runs this backup")
        a = (await db.execute(select(Agents).where(Agents.agent_name == v["agent_name"]))).scalars().first()
        if a is None:
            raise HTTPException(400, f"agent {v['agent_name']} is not enrolled")
        os_key = _os_key(a.os)
        if v["kind"] == "database":
            from utils.crypto import canon_engine
            svc = str((v.get("source") or {}).get("service_name") or "")
            creds = (await db.execute(select(CredentialStorage).where(CredentialStorage.agent_name == v["agent_name"]))).scalars().all()
            if (v.get("source") or {}).get("method") != "rman" and not any(c.service_name == svc for c in creds):
                raise HTTPException(400, f"service {svc!r} has no credential on agent {v['agent_name']} - add it on the Agents page first")
            eng = str((v.get("source") or {}).get("engine") or "").lower()
            match = next((c for c in creds if c.service_name == svc), None)
            if match is not None and canon_engine(match.engine) not in (eng, "mariadb" if eng == "mysql" else "mysql" if eng == "mariadb" else eng):
                raise HTTPException(400, f"service {svc!r} is a {canon_engine(match.engine)} service, not {eng}")
    else:
        v["agent_name"] = None
    src = _clean_source(v["kind"], v.get("source") or {}, os_key)
    opts = _clean_options(v.get("options") or {}, v["kind"])
    _check_chain_options(opts, v["kind"], src)
    try:
        SCH.spec(v.get("schedule") or {"mode": "manual"})
        _check_window(v.get("run_window"))
    except SCH.ScheduleError as e:
        raise HTTPException(400, str(e)) from None
    return src, opts, os_key


async def _policy_out(db, p: BackupPolicies) -> dict:
    await db.refresh(p)
    dest = await db.get(BackupDestinations, p.destination_id)
    last = (await db.execute(select(BackupRuns).where(BackupRuns.policy_id == p.id, BackupRuns.requested_type.is_distinct_from("log"))
                             .order_by(BackupRuns.id.desc()).limit(1))).scalars().first()
    v = policy_view(p, dest, last)
    # v9.6.0: incremental / log backups and the restore need agent 9.6.0 - say so on the policy instead of failing quietly
    v["agent_version"], v["agent_too_old"] = None, False
    if p.agent_name and p.kind != "guardlynx":
        ag = (await db.execute(select(Agents).where(Agents.agent_name == p.agent_name))).scalars().first()
        if ag is not None:
            v["agent_version"] = ag.agent_version
            v["agent_too_old"] = SV.agent_too_old(ag.agent_version) and ((p.options or {}).get("mode") == "incremental" or bool((p.options or {}).get("pitr")))
    return v


KEY_WARNING = ("Download this key now - it is shown only once. RADIS keeps its own encrypted copy to run backups, but if this server "
               "or its CRED_ENC_KEY is lost and you have no copy, every encrypted backup is unreadable.")


@backup_router.get("/policies")
async def list_policies(user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """Backup policies with their destination, schedule text, next / last run and last success. v9.6.0: capabilities (what
    the method can do), protect (retention frozen after a ransomware suspicion), verify (last integrity check) and
    agent_too_old (the policy asks for incremental or log backups but its agent is older than 9.6.0). Admin only."""
    _admin(user)
    rows = (await db.execute(select(BackupPolicies).order_by(BackupPolicies.name))).scalars().all()
    return standard_success_response(data=[await _policy_out(db, p) for p in rows], message=f"{len(rows)} polic{'y' if len(rows) == 1 else 'ies'}")


@backup_router.get("/policies/{policy_id}")
async def get_policy(policy_id: int, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """One policy (no secrets: the backup user only as a hint, the encryption key only as its id). Admin only."""
    _admin(user)
    p = await db.get(BackupPolicies, policy_id)
    if p is None:
        raise HTTPException(404, "policy not found")
    return standard_success_response(data=await _policy_out(db, p), message="policy")


def _set_cred(p: BackupPolicies, body: PolicyIn) -> None:
    if body.clear_backup_credential:
        p.backup_cred_enc, p.backup_cred_hint = None, None
    if body.backup_user:
        if not body.backup_password and not p.backup_cred_enc:
            raise HTTPException(400, "the backup user needs its password")
        from utils.crypto import decrypt
        cur = json.loads(decrypt(p.backup_cred_enc) or "{}") if p.backup_cred_enc else {}
        cur = {"user": body.backup_user.strip(), "password": body.backup_password or cur.get("password")}
        p.backup_cred_enc, p.backup_cred_hint = encrypt(json.dumps(cur)), f"user {cur['user']}"


@backup_router.post("/policies", status_code=201)
async def create_policy(body: PolicyIn, request: Request, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """Adds a backup policy: what (database service on an agent with its method, application-server paths with excludes and quiesce
    commands, or RADIS itself), where (destination), when (schedule + timezone or cron, run window), keep (last N and/or N days)
    and options (compression, client-side AES-256-GCM encryption, manifest, part size, upload threads, signed URL lifetime).
    Validated against the agent's OS and configured services. With encryption on, the answer carries the new key ONCE
    (data.encryption_key) - it is never returned again. Admin, audited."""
    _admin(user)
    v = body.model_dump()
    v["name"] = v["name"].strip()
    src, opts, _ = await _validate_policy(db, v)
    if body.kind == "guardlynx" and not opts["encrypt"]:
        pass   # allowed; the UI warns that .env (CRED_ENC_KEY, passwords) is inside
    p = BackupPolicies(name=v["name"], kind=body.kind, agent_name=v["agent_name"], destination_id=body.destination_id,
                       enabled=bool(body.enabled), source=src, schedule=body.schedule or {"mode": "manual"}, run_window=body.run_window or None,
                       keep_last=body.keep_last, keep_days=body.keep_days, options=opts, created_by=_who(user), updated_by=_who(user))
    _set_cred(p, body)
    key = None
    if opts["encrypt"]:
        kid, key = SV.add_key(p)
    if p.enabled and (p.schedule or {}).get("mode", "manual") != "manual":
        p.next_run_at = SCH.next_run(p.schedule, datetime.now(timezone.utc))
    db.add(p)
    await db.flush()
    await audit(db, request, action="backup.policy.create", actor=user, target_type="backup_policy", target_id=p.id,
                detail={"name": p.name, "kind": p.kind, "agent": p.agent_name, "destination_id": p.destination_id,
                        "schedule": p.schedule, "encrypt": opts["encrypt"], "key_id": p.encryption_key_id}, commit=False)
    await db.commit()
    data = await _policy_out(db, p)
    if key:
        data["encryption_key"] = key
        data["encryption_key_warning"] = KEY_WARNING
    return standard_success_response(data=data, message=f"policy '{p.name}' saved" + (" - download the encryption key now" if key else ""))


@backup_router.patch("/policies/{policy_id}")
async def update_policy(policy_id: int, body: PolicyPatch, request: Request, user: dict = Depends(verify_token),
                        db: AsyncSession = Depends(get_async_db)):
    """Edits a policy; omitted fields stay. Turning encryption on creates a key returned ONCE (data.encryption_key); turning it off
    keeps the old keys for old backups. The next scheduled run is recomputed. Admin, audited."""
    _admin(user)
    p = await db.get(BackupPolicies, policy_id)
    if p is None:
        raise HTTPException(404, "policy not found")
    patch = body.model_dump(exclude_unset=True)
    v = {"name": (patch.get("name") or p.name).strip(), "kind": patch.get("kind") or p.kind,
         "agent_name": patch.get("agent_name", p.agent_name), "destination_id": patch.get("destination_id") or p.destination_id,
         "source": patch.get("source") if patch.get("source") is not None else p.source,
         "schedule": patch.get("schedule") if patch.get("schedule") is not None else p.schedule,
         "run_window": patch.get("run_window", p.run_window),
         "options": {**(p.options or {}), **(patch.get("options") or {})}}
    src, opts, _ = await _validate_policy(db, v, p)
    was_enc = bool((p.options or {}).get("encrypt"))
    p.name, p.kind, p.agent_name, p.destination_id = v["name"], v["kind"], v["agent_name"], v["destination_id"]
    p.source, p.options, p.schedule, p.run_window = src, opts, v["schedule"] or {"mode": "manual"}, v["run_window"] or None
    for k in ("keep_last", "keep_days"):
        if k in patch:
            setattr(p, k, patch[k])
    if patch.get("enabled") is not None:
        p.enabled = bool(patch["enabled"])
    _set_cred(p, body)
    key = None
    if opts["encrypt"] and (not was_enc or not p.encryption_key_id):
        _, key = SV.add_key(p)
    p.next_run_at = SCH.next_run(p.schedule, datetime.now(timezone.utc)) if p.enabled else None
    p.updated_by = _who(user)
    await audit(db, request, action="backup.policy.update", actor=user, target_type="backup_policy", target_id=p.id,
                detail={"fields": sorted(k for k in patch if k not in ("backup_password",)), "key_id": p.encryption_key_id if key else None},
                commit=False)
    await db.commit()
    data = await _policy_out(db, p)
    if key:
        data["encryption_key"] = key
        data["encryption_key_warning"] = KEY_WARNING
    return standard_success_response(data=data, message=f"policy '{p.name}' saved" + (" - download the encryption key now" if key else ""))


@backup_router.delete("/policies/{policy_id}")
async def delete_policy(policy_id: int, request: Request, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """Deletes a policy (its schedule stops; run history and the objects in the bucket are kept). Refused while a run is active.
    Encryption keys are deleted with it - download them first if old encrypted backups must stay readable. Admin, audited."""
    _admin(user)
    p = await db.get(BackupPolicies, policy_id)
    if p is None:
        raise HTTPException(404, "policy not found")
    cur = await SV.active_run(db, p.id)
    if cur is not None:
        raise HTTPException(409, f"run #{cur.id} is {cur.state} - cancel it first")
    await db.delete(p)
    await audit(db, request, action="backup.policy.delete", actor=user, target_type="backup_policy", target_id=policy_id,
                detail={"name": p.name, "kind": p.kind}, commit=False)
    await db.commit()
    return standard_success_response(data={"id": policy_id}, message=f"policy '{p.name}' deleted (history and bucket objects kept)")


class RunIn(BaseModel):
    backup_type: Optional[str] = Field(None, pattern="^(full|incremental|log)$", description="default: what the policy's mode gives")


@backup_router.post("/policies/{policy_id}/run", status_code=201)
async def run_now(policy_id: int, request: Request, body: Optional[RunIn] = None, user: dict = Depends(verify_token),
                  db: AsyncSession = Depends(get_async_db)):
    """"Backup now": queues a run of the policy (also when the policy is disabled). 409 when a run of it is still active. The loop
    starts it within seconds (respecting one run per agent and BACKUP_MAX_CONCURRENT). v9.6.0: backup_type full | incremental |
    log forces the type (full starts a new chain); without it the policy's mode decides. Admin, audited."""
    _admin(user)
    p = await db.get(BackupPolicies, policy_id)
    if p is None:
        raise HTTPException(404, "policy not found")
    bt = body.backup_type if body else None
    if bt in ("incremental", "log"):
        cap = CH.capabilities(p.kind, p.source)
        if (bt == "incremental" and not cap["incremental"]) or (bt == "log" and not (cap["pitr"] and (p.options or {}).get("pitr"))):
            raise HTTPException(400, f"a {bt} backup is not possible for this policy. " + cap["note"])
    try:
        r = await SV.create_run(db, p, "manual", _who(user), backup_type=bt)
    except ValueError as e:
        raise HTTPException(409, str(e)) from None
    await audit(db, request, action="backup.policy.run", actor=user, target_type="backup_policy", target_id=p.id,
                detail={"run_id": r.id, "name": p.name, "backup_type": r.requested_type}, commit=False)
    await db.commit()
    await db.refresh(r)
    return standard_success_response(data=run_view(r), message=f"{r.requested_type or 'full'} backup #{r.id} queued")


@backup_router.post("/policies/{policy_id}/rotate-key")
async def rotate_key(policy_id: int, request: Request, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """New AES-256 key for the policy's future runs, returned ONCE (data.encryption_key). Earlier keys stay stored (encrypted) so
    old backups keep their key id. Only for policies with encryption on. Admin, audited."""
    _admin(user)
    p = await db.get(BackupPolicies, policy_id)
    if p is None:
        raise HTTPException(404, "policy not found")
    if not (p.options or {}).get("encrypt"):
        raise HTTPException(400, "encryption is off for this policy - turn it on (that creates the key)")
    kid, key = SV.add_key(p)
    await audit(db, request, action="backup.policy.rotate_key", actor=user, target_type="backup_policy", target_id=p.id,
                detail={"key_id": kid}, commit=False)
    await db.commit()
    return standard_success_response(data={"policy_id": p.id, "encryption_key_id": kid, "encryption_key": key,
                                           "encryption_key_warning": KEY_WARNING}, message="new key - download it now")


# ── runs ────────────────────────────────────────────────────────────────────
def run_view(r: BackupRuns, full: bool = False) -> dict:
    v = {"id": r.id, "policy_id": r.policy_id, "policy_name": r.policy_name, "kind": r.kind, "agent_name": r.agent_name,
         "destination_id": r.destination_id, "trigger": r.trigger, "retry_of": r.retry_of, "state": r.state,
         "created_at": _iso(r.created_at), "started_at": _iso(r.started_at), "finished_at": _iso(r.finished_at),
         "size_bytes": r.size_bytes, "duration_s": r.duration_s, "objects": r.objects or [], "checksum": r.checksum,
         "encrypted": bool(r.encrypted), "key_id": r.key_id, "progress": r.progress or {}, "error": r.error,
         "retention": r.retention, "created_by": r.created_by,
         "backup_type": r.backup_type or "full", "requested_type": r.requested_type, "chain_id": r.chain_id or (r.id if r.state == "done" else None),
         "parent_run_id": r.parent_run_id, "covers_from": _iso(r.covers_from), "covers_to": _iso(r.covers_to),
         "source_bytes": r.source_bytes, "saved_pct": CH.ratio(r.size_bytes, r.source_bytes), "flags": r.flags or {},
         "last_step": (r.steps or [{}])[-1] if r.steps else None, "steps_count": len(r.steps or [])}
    if full:
        v["steps"] = r.steps or []
        v["position"] = r.position or {}
        v["artifact"] = {k: x for k, x in (r.artifact or {}).items() if k not in ("path",)}
        v["upload"] = {k: x for k, x in (r.upload or {}).items() if k in ("mode", "part_size", "key")} | (
            {"parts": len((r.upload or {}).get("ranges") or []), "parts_done": len((r.upload or {}).get("etags") or {})} if r.upload else {})
    return v


@backup_router.get("/runs")
async def list_runs(policy_id: Optional[int] = None, state: Optional[str] = Query(None, max_length=20),
                    agent_name: Optional[str] = Query(None, max_length=255), limit: int = Query(50, ge=1, le=500),
                    offset: int = Query(0, ge=0), logs: bool = Query(False), backup_type: Optional[str] = Query(None, pattern="^(full|incremental|log)$"),
                    chain_id: Optional[int] = None, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """Run history, newest first: state (or 'active' for every running state), size, duration, object keys, checksum, progress
    and the last step. Filters policy_id, state, agent_name; paging limit / offset (total in the answer). v9.6.0: every run has
    backup_type (full | incremental | log), chain_id, covers_to, source_bytes and saved_pct (compression); successful log backups
    are left out unless logs=true (a policy with continuous log backup writes one every few minutes; failed ones always show);
    backup_type and chain_id filter. Admin only."""
    _admin(user)
    q = select(BackupRuns)
    if backup_type:
        q = q.where(func.coalesce(BackupRuns.backup_type, "full") == backup_type)
    elif not logs and not chain_id:
        q = q.where(or_(BackupRuns.requested_type.is_distinct_from("log"), BackupRuns.state.in_(("failed",) + tuple(SV.ACTIVE))))
    if chain_id:
        q = q.where(or_(BackupRuns.chain_id == chain_id, BackupRuns.id == chain_id))
    if policy_id:
        q = q.where(BackupRuns.policy_id == policy_id)
    if state == "active":
        q = q.where(BackupRuns.state.in_(SV.ACTIVE))
    elif state:
        q = q.where(BackupRuns.state == state)
    if agent_name:
        q = q.where(BackupRuns.agent_name == agent_name)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar() or 0
    rows = (await db.execute(q.order_by(BackupRuns.id.desc()).limit(limit).offset(offset))).scalars().all()
    return standard_success_response(data={"items": [run_view(r) for r in rows], "total": total}, message=f"{total} run(s)")


async def _run(db, run_id: int) -> BackupRuns:
    r = await db.get(BackupRuns, run_id)
    if r is None:
        raise HTTPException(404, "run not found")
    return r


@backup_router.get("/runs/{run_id}")
async def get_run(run_id: int, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """One run with its full step log (server and agent steps, timestamps), the artifact the agent produced (name, size, sha256,
    format, tool version) and the upload plan (single / multipart, part size, parts done). Admin only."""
    _admin(user)
    return standard_success_response(data=run_view(await _run(db, run_id), full=True), message="run")


def log_text(r: BackupRuns) -> str:
    head = [f"RADIS backup run #{r.id} - policy '{r.policy_name}' ({r.kind}) - agent {r.agent_name} - state {r.state}",
            f"created {_iso(r.created_at)} started {_iso(r.started_at)} finished {_iso(r.finished_at)}",
            f"size {r.size_bytes} bytes, sha256 {r.checksum}, encrypted {bool(r.encrypted)} key id {r.key_id}",
            "objects: " + ", ".join(o.get("key", "") for o in (r.objects or [])), ""]
    if r.error:
        head.insert(3, f"error: {r.error}")
    return "\n".join(head + [f"{s.get('t')}  {s.get('step')}: {s.get('detail')}" for s in (r.steps or [])]) + "\n"


@backup_router.get("/runs/{run_id}/log", response_class=PlainTextResponse)
async def run_log(run_id: int, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """The run's full step log as plain text (Content-Disposition attachment backup-run-<id>.log) for copy / download. Admin only."""
    _admin(user)
    r = await _run(db, run_id)
    return PlainTextResponse(log_text(r), headers={"Content-Disposition": f'attachment; filename="backup-run-{r.id}.log"'})


@backup_router.post("/runs/{run_id}/retry", status_code=201)
async def retry_run(run_id: int, request: Request, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """Queues the policy of a failed or cancelled run again (a new run with retry_of). 409 while a run of the policy is active.
    Admin, audited."""
    _admin(user)
    r = await _run(db, run_id)
    if r.state not in ("failed", "cancelled"):
        raise HTTPException(409, f"run #{r.id} is {r.state} - only failed or cancelled runs are retried")
    p = await db.get(BackupPolicies, r.policy_id)
    if p is None:
        raise HTTPException(409, "the policy of this run was deleted")
    try:
        n = await SV.create_run(db, p, "retry", _who(user), retry_of=r.id, backup_type="log" if r.requested_type == "log" else None)
    except ValueError as e:
        raise HTTPException(409, str(e)) from None
    await audit(db, request, action="backup.run.retry", actor=user, target_type="backup_run", target_id=r.id,
                detail={"new_run_id": n.id}, commit=False)
    await db.commit()
    await db.refresh(n)
    return standard_success_response(data=run_view(n), message=f"run #{n.id} queued (retry of #{r.id})")


@backup_router.post("/runs/{run_id}/cancel")
async def cancel_run(run_id: int, request: Request, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """Cancels an active run: a queued run stops at once; a running one is marked 'cancelling' and its driver stops the agent's dump
    or upload, aborts the multipart upload and has the agent delete its staging folder. Admin, audited."""
    _admin(user)
    r = await _run(db, run_id)
    if r.state not in SV.ACTIVE:
        raise HTTPException(409, f"run #{r.id} is {r.state}")
    if r.state == "queued":
        r.state, r.finished_at = "cancelled", datetime.now(timezone.utc)
        SV.step(r, "cancelled", f"cancelled by {_who(user)} before it started")
    else:
        r.state = "cancelling"
        SV.step(r, "cancelling", f"cancel requested by {_who(user)}")
    await audit(db, request, action="backup.run.cancel", actor=user, target_type="backup_run", target_id=r.id,
                detail={"policy": r.policy_name}, commit=False)
    await db.commit()
    await db.refresh(r)
    return standard_success_response(data=run_view(r), message=f"run #{r.id} {r.state}")


class LinkIn(BaseModel):
    ttl_minutes: int = Field(15, ge=1, le=720)


@backup_router.post("/runs/{run_id}/download-link")
async def download_link(run_id: int, request: Request, body: LinkIn = LinkIn(), user: dict = Depends(verify_token),
                        db: AsyncSession = Depends(get_async_db)):
    """Short-lived signed GET URL(s) of a finished run's backup object and manifest (S3 / GCS presigned GET, Azure read SAS, OCI
    ObjectRead PAR), valid ttl_minutes (default 15, at most 720), for a manual restore. Admin, audited (the URL itself is not
    stored in the audit log)."""
    _admin(user)
    r = await _run(db, run_id)
    if r.state != "done" or not r.objects:
        raise HTTPException(409, f"run #{r.id} has no backup in the bucket (state {r.state})")
    try:
        links = await SV.download_links(db, r, body.ttl_minutes)
    except ValueError as e:
        raise HTTPException(409, str(e)) from None
    except ST.StoreError as e:
        raise HTTPException(502, str(e)) from None
    await audit(db, request, action="backup.run.download_link", actor=user, target_type="backup_run", target_id=r.id,
                detail={"keys": [x["key"] for x in links], "ttl_minutes": body.ttl_minutes}, commit=False)
    await db.commit()
    return standard_success_response(data={"links": links}, message=f"link(s) valid {body.ttl_minutes} min")


@backup_router.get("/runs/{run_id}/restore")
async def restore_steps(run_id: int, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """Written restore steps for a finished run, per type and the agent's OS (download with a link, check the sha256, decrypt with
    tools/backup-decrypt.py when encrypted, then pg_restore / mysql / mongorestore / RMAN / impdp / unpack / TimescaleDB restore),
    each with the shell it runs in. Restore is manual by design - RADIS never overwrites a database or server. Admin only."""
    _admin(user)
    r = await _run(db, run_id)
    p = await db.get(BackupPolicies, r.policy_id)
    src = (p.source if p else None) or {}
    key = next((o["key"] for o in (r.objects or []) if o.get("role") == "backup"), None)
    if not key:
        raise HTTPException(409, f"run #{r.id} has no backup object (state {r.state})")
    os_key = None
    if r.kind != "guardlynx":
        a = (await db.execute(select(Agents).where(Agents.agent_name == r.agent_name))).scalars().first()
        os_key = _os_key(a.os) if a else None
    st = RS.steps(kind=r.kind, source=src, artifact=r.artifact or {}, key=key, os_key=os_key, encrypted=bool(r.encrypted),
                  key_id=r.key_id, policy_id=r.policy_id, sha256=r.checksum)
    return standard_success_response(data={"steps": st, "manual": True,
                                           "note": "These are the steps to restore this one backup by hand. For PostgreSQL (pg_basebackup), MariaDB / "
                                                   "MySQL (mariabackup / xtrabackup) and file backups the Restore tab does it for you, to a point in "
                                                   "time, into a copy beside the original. RADIS never overwrites a database or a server by itself."},
                                     message="restore steps")


# ── v9.6.0: chains, restore to a point in time, protection ───────────────────
def _parse_time(v: str) -> datetime:
    try:
        d = datetime.fromisoformat(str(v).strip().replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(400, "time: ISO 8601 with a time zone, e.g. 2026-11-13T10:42:07+05:30") from None
    if d.tzinfo is None:
        raise HTTPException(400, "time: add the time zone, e.g. 2026-11-13T10:42:07+05:30 or ...Z")
    return d.astimezone(timezone.utc)


async def _policy(db, policy_id: int) -> BackupPolicies:
    p = await db.get(BackupPolicies, policy_id)
    if p is None:
        raise HTTPException(404, "policy not found")
    return p


@backup_router.get("/policies/{policy_id}/restore-points")
async def restore_points(policy_id: int, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """What can be restored for a policy (v9.6.0). Per chain (a full backup with its incremental and log backups): from / to,
    any_second (true when log backups cover the range without a hole: every second between from and to can be restored;
    otherwise only the moments in points), the number of backups and log backups and the size in the bucket. Also the
    policy's capabilities, whether its retention is frozen (ransomware suspected) and the result of the last integrity
    check. Admin only."""
    _admin(user)
    p = await _policy(db, policy_id)
    runs = await SV.policy_runs(db, p.id)
    ws = CH.windows(runs)
    rows = (await db.execute(select(BackupRuns).where(BackupRuns.policy_id == p.id, BackupRuns.state == "done"))).scalars().all()
    flagged = {x.chain_id or x.id: x.id for x in rows if ((x.flags or {}).get("ransomware") or {}).get("suspected")}
    return standard_success_response(data={
        "policy": {"id": p.id, "name": p.name, "kind": p.kind, "agent_name": p.agent_name, "engine": (p.source or {}).get("engine"),
                   "method": (p.source or {}).get("method"), "mode": (p.options or {}).get("mode") or "full", "pitr": bool((p.options or {}).get("pitr"))},
        "capabilities": CH.capabilities(p.kind, p.source),
        "windows": [{"chain_id": w["chain_id"], "from": _iso(w["from"]), "to": _iso(w["to"]), "any_second": w["any_second"],
                     "points": [_iso(x) for x in w["points"]], "backups": w["backups"], "logs": w["logs"], "size_bytes": w["size_bytes"],
                     "ransomware_run": flagged.get(w["chain_id"])} for w in ws],
        "protect": {k: v for k, v in (p.protect or {}).items() if k != "verify"} if p.protect else None,
        "verify": (p.protect or {}).get("verify"), "verified_at": _iso(p.verified_at),
        "default_port": RR.PORTS.get(((p.source or {}).get("engine") or "").lower()),
    }, message=f"{len(ws)} chain(s)")


class PlanIn(BaseModel):
    target_time: str = Field(..., max_length=40, description="ISO 8601 with a time zone")


@backup_router.post("/policies/{policy_id}/restore-plan")
async def restore_plan(policy_id: int, body: PlanIn, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """The backups a restore to target_time needs, in the order they are applied (full, incrementals, log backups), the
    moment the copy will really contain (restored_to; exact=false when there are no log backups for that time and the
    newest backup before it is used), the download size and notes (for example backups taken while ransomware was
    suspected). Nothing is started. 409 with the restorable range when the moment is not covered. Admin only."""
    _admin(user)
    p = await _policy(db, policy_id)
    try:
        _, view = await RR.make_plan(db, p, _parse_time(body.target_time))
    except CH.PlanError as e:
        raise HTTPException(409, str(e)) from None
    return standard_success_response(data=view, message="restore plan")


class RestoreIn(BaseModel):
    target_time: str = Field(..., max_length=40)
    dir: str = Field(..., min_length=3, max_length=400, description="new or empty folder on the agent")
    port: Optional[int] = Field(None, ge=1024, le=65535, description="databases: port of the restored copy")
    start: bool = True
    agent_name: Optional[str] = Field(None, max_length=255, description="default: the policy's agent")
    os_user: Optional[str] = Field(None, max_length=32)


@backup_router.post("/policies/{policy_id}/restore", status_code=201)
async def start_restore(policy_id: int, body: RestoreIn, request: Request, user: dict = Depends(verify_token),
                        db: AsyncSession = Depends(get_async_db)):
    """Starts a restore to target_time (v9.6.0). The agent builds a copy in `dir` - a new or empty folder, never the
    original or a folder inside it - and for databases starts it on `port` (not the original's) recovered to that
    second; start=false only prepares it. The original is never touched. Every object is checked against the size and
    SHA-256 recorded at backup time before it is used. PostgreSQL (pg_basebackup), MariaDB / MySQL (mariabackup /
    xtrabackup) and file backups; other methods: use a run's restore steps. One restore per agent at a time. Admin,
    audited (no secrets, no links)."""
    _admin(user)
    p = await _policy(db, policy_id)
    agent = (body.agent_name or p.agent_name or "").strip()
    a = (await db.execute(select(Agents).where(Agents.agent_name == agent))).scalars().first()
    if a is None:
        raise HTTPException(400, f"agent {agent or '(none)'} is not enrolled")
    if SV.agent_too_old(a.agent_version):
        raise HTTPException(409, f"agent {agent} is version {a.agent_version}: the restore needs agent 9.6.0 or newer - update it "
                                 "(Administration -> Agent updates), or restore on another agent")
    src = dict(p.source or {})
    if p.kind == "database" and agent == p.agent_name and src.get("service_name"):
        cred = (await db.execute(select(CredentialStorage).where(CredentialStorage.agent_name == agent,
                                                                 CredentialStorage.service_name == src["service_name"]))).scalars().first()
        if cred is not None and cred.port:
            src["port"] = cred.port                      # the original's port: the copy must not ask for it
    try:
        target = RR.check_target({"dir": body.dir, "port": body.port, "start": body.start, "os_user": body.os_user},
                                 _os_key(a.os) == "windows", src, p.kind)
        r = await RR.create(db, p, _parse_time(body.target_time), agent, target, _who(user))
    except CH.PlanError as e:
        raise HTTPException(409, str(e)) from None
    except ValueError as e:
        raise HTTPException(400, str(e)) from None
    await audit(db, request, action="backup.restore.start", actor=user, target_type="backup_policy", target_id=p.id,
                detail={"restore_id": r.id, "name": p.name, "agent": agent, "target_time": body.target_time, "dir": target["dir"],
                        "port": target.get("port"), "runs": [x["id"] for x in (r.plan or {}).get("runs") or []]}, commit=False)
    await db.commit()
    await db.refresh(r)
    return standard_success_response(data=RR.view(r, full=True), message=f"restore #{r.id} queued")


@backup_router.get("/restores")
async def list_restores(policy_id: Optional[int] = None, limit: int = Query(50, ge=1, le=200), user: dict = Depends(verify_token),
                        db: AsyncSession = Depends(get_async_db)):
    """Restores, newest first: policy, agent, the moment asked for and the one restored, target folder / port, state,
    progress, the last step and the result (where the copy is, how to connect, what to do next). Admin only."""
    _admin(user)
    q = select(BackupRestores)
    if policy_id:
        q = q.where(BackupRestores.policy_id == policy_id)
    rows = (await db.execute(q.order_by(BackupRestores.id.desc()).limit(limit))).scalars().all()
    return standard_success_response(data={"items": [RR.view(r) for r in rows]}, message=f"{len(rows)} restore(s)")


@backup_router.get("/restores/{restore_id}")
async def get_restore(restore_id: int, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """One restore with its plan and the full step log (server and agent steps). Admin only."""
    _admin(user)
    r = await db.get(BackupRestores, restore_id)
    if r is None:
        raise HTTPException(404, "restore not found")
    return standard_success_response(data=RR.view(r, full=True), message="restore")


@backup_router.post("/restores/{restore_id}/cancel")
async def cancel_restore(restore_id: int, request: Request, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """Cancels a queued or running restore. The agent stops; the restore folder is left as it is for inspection and is
    deleted by hand. Admin, audited."""
    _admin(user)
    r = await db.get(BackupRestores, restore_id)
    if r is None:
        raise HTTPException(404, "restore not found")
    if r.state not in RR.ACTIVE:
        raise HTTPException(409, f"restore #{r.id} is {r.state}")
    if r.state == "queued":
        r.state, r.finished_at = "cancelled", datetime.now(timezone.utc)
        RR.step(r, "cancelled", f"cancelled by {_who(user)} before it started")
    else:
        r.state = "cancelling"
        RR.step(r, "cancelling", f"cancel requested by {_who(user)}")
    await audit(db, request, action="backup.restore.cancel", actor=user, target_type="backup_restore", target_id=r.id,
                detail={"policy": r.policy_name}, commit=False)
    await db.commit()
    await db.refresh(r)
    return standard_success_response(data=RR.view(r), message=f"restore #{r.id} {r.state}")


@backup_router.post("/policies/{policy_id}/release-freeze")
async def release_freeze(policy_id: int, request: Request, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """Releases the retention freeze set when ransomware was suspected on the source (BACKUP-RANSOMWARE). Until then no
    older backup of the policy is deleted. Do it after the machine was checked (and, if it was hit, restored from a
    backup taken before the flagged one). The next backup applies retention again. Admin, audited."""
    _admin(user)
    p = await _policy(db, policy_id)
    prot = dict(p.protect or {})
    if not prot.get("frozen"):
        raise HTTPException(409, "the retention of this policy is not frozen")
    prot.update(frozen=False, released_by=_who(user), released_at=_iso(datetime.now(timezone.utc)))
    p.protect = prot
    await audit(db, request, action="backup.policy.release_freeze", actor=user, target_type="backup_policy", target_id=p.id,
                detail={"name": p.name, "run_id": prot.get("run_id")}, commit=False)
    await db.commit()
    await db.refresh(p)
    return standard_success_response(data=policy_view(p), message="retention released")


@backup_router.post("/policies/{policy_id}/verify")
async def verify_policy(policy_id: int, request: Request, user: dict = Depends(verify_token), db: AsyncSession = Depends(get_async_db)):
    """Integrity check now: every object of every kept backup of the policy must be in the bucket with the size
    RADIS recorded (the loop does this once a day). Returns checked, missing, changed, error; raises
    BACKUP-TAMPERED when something is missing or changed. Admin, audited."""
    _admin(user)
    p = await _policy(db, policy_id)
    await audit(db, request, action="backup.policy.verify", actor=user, target_type="backup_policy", target_id=p.id,
                detail={"name": p.name}, commit=False)
    await db.commit()
    out = await SV.verify_policy(p.id)
    bad = len(out["missing"]) + len(out["changed"])
    return standard_success_response(data=out, message=(f"{bad} object(s) missing or changed" if bad else
                                                        f"bucket unreachable: {out['error']}" if out["error"] else
                                                        f"{out['checked']} object(s) checked - all present"))
