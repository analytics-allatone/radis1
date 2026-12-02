"""Cloud monitoring (v9.2): Oracle Cloud, AWS, Azure, Google Cloud and Linode — accounts, inventory,
resource / service drill-down, managed services, security findings, cost (+ delta report), trends,
audit events and network flows with a clock. Everything reads what the collector (cloudmon/collector.py)
stored; nothing is invented when a feed is empty — the answers say what to enable.

    GET    /cloudmon/overview                          KPIs for the page header and the dashboard starter
    GET    /cloudmon/accounts                          accounts (never credentials) with resource counts and sync state
    POST   /cloudmon/accounts                          add (provider-specific fields; secrets Fernet-encrypted)
    PATCH  /cloudmon/accounts/{id}                     edit (blank secret keeps the stored one)
    DELETE /cloudmon/accounts/{id}                     delete the account and everything collected for it
    POST   /cloudmon/accounts/{id}/test                credentials check (identity call)
    POST   /cloudmon/accounts/{id}/sync                run feeds now {feeds: [...]} (default: all)
    GET    /cloudmon/accounts/help                     what each provider's form asks + the read-only policy JSON
    GET    /cloudmon/catalog                           providers, resource types, metrics, accounts, regions (pickers)
    GET    /cloudmon/inventory                         resources (search, provider, type, region, account, gone)
    GET    /cloudmon/resources/{id}                    one resource: attributes, latest metrics, related events / alerts / cost
    GET    /cloudmon/resources/{id}/series             bucketed metric series (hours, step)
    GET    /cloudmon/resources/{id}/logs               the provider's logs for a managed service (live, search / level / tail)
    GET    /cloudmon/services                          managed databases, caches, queues, load balancers, k8s, functions with KPIs
    GET    /cloudmon/findings                          security findings (status, severity, account)
    GET    /cloudmon/events                            audit / activity events (hours, account, category, search)
    GET    /cloudmon/costs/summary                     month to date / forecast / last month by account × category, idle spend
    GET    /cloudmon/costs/delta                       the cost delta report (period, by, filter) with a "why" per line
    GET    /cloudmon/costs/trend                       12-month trend by account with forecast + month-over-month deltas
    GET    /cloudmon/costs/export.csv                  the delta report as CSV
    GET/PUT /cloudmon/costs/thresholds                 CLOUD-COST-SPIKE thresholds (per account / service / tag)
    GET    /cloudmon/trends                            tiles, charts with forecast and insights (range, scope, group by)
    GET    /cloudmon/network                           bytes in / out per account (tenancy), Internet part, peak, top instances (v9.8.0)
    GET    /cloudmon/flows                             the flow diagram, table, timeline and activity profile at a clock value
    GET    /cloudmon/flows/export.csv
    GET    /cloudmon/status                            collector loop state
"""
from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timedelta, timezone, date
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select, func, delete, and_, or_, cast, case, Float, text, String
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from cloudmon import analytics as AN
from cloudmon import collector as CO
from cloudmon.base import PROVIDERS, PROVIDER_LABEL, METRICS, TYPE_METRICS, RESOURCE_TYPES, SERVICE_TYPES
from db.db import get_async_db
from models.cloud_model import CloudAccounts
from models.cloud_metrics_model import CloudMetrics
from models.cloudmon_model import CloudMonAccounts, CloudResources, CloudEvents, CloudFindings, CloudCosts, CloudFlows, CloudFlowBaselines
from models.detection_model import DetectionRules
from models.security_alert_model import SecurityAlerts
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from utils.crypto import encrypt

cloudmon_router = APIRouter(prefix="/cloudmon")
STEPS = {"1m": 60, "5m": 300, "15m": 900, "1h": 3600, "6h": 21600, "1d": 86400, "1w": 604800}


def _now():
    return datetime.now(timezone.utc)


def _iso(d):
    return d.isoformat() if d else None


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can manage cloud monitoring accounts")


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


def _bucket(col, step: str):
    """SQL bucket expression (date_trunc floored to the step) — the same technique as /api/db/series."""
    width = STEPS.get(step)
    if not width:
        raise HTTPException(400, f"step must be one of {sorted(STEPS)}")
    return func.to_timestamp(func.floor(func.extract("epoch", col) / width) * width)


def _auto_step(hours: float) -> str:
    return "5m" if hours <= 6 else "15m" if hours <= 48 else "1h" if hours <= 24 * 14 else "6h" if hours <= 24 * 120 else "1d"


# ── accounts ─────────────────────────────────────────────────────────────────
class AccountIn(BaseModel):
    provider: str = Field(pattern="^(oci|aws|azure|gcp|linode)$")
    name: str = Field(min_length=1, max_length=120)
    regions: Optional[list[str]] = None
    enabled: bool = True
    schedules: Optional[dict] = None
    budget_per_min: Optional[int] = Field(None, ge=5, le=3000)
    retention_days: Optional[int] = Field(None, ge=1, le=3650)
    config: Optional[dict] = None                 # oci: compartments[]; aws: role_arn, external_id, account_id; azure: subscriptions[]; gcp: projects[]; linode: label
    oci_account_id: Optional[int] = None
    # secrets (never returned)
    access_key_id: Optional[str] = Field(None, max_length=128)
    secret_access_key: Optional[str] = Field(None, max_length=256)
    tenant_id: Optional[str] = Field(None, max_length=128)
    client_id: Optional[str] = Field(None, max_length=128)
    client_secret: Optional[str] = Field(None, max_length=512)
    service_account_json: Optional[str] = Field(None, max_length=20000)
    token: Optional[str] = Field(None, max_length=512)


class AccountPatch(AccountIn):
    provider: Optional[str] = Field(None, pattern="^(oci|aws|azure|gcp|linode)$")
    name: Optional[str] = Field(None, min_length=1, max_length=120)
    enabled: Optional[bool] = None


REGION_RE = re.compile(r"^[a-z0-9-]{2,40}$")


def _credentials(provider: str, body: AccountIn, existing: Optional[dict]) -> tuple[Optional[str], Optional[str], dict]:
    """(credentials_enc, credential_hint, config patch) for a provider. Blank secrets keep the stored ones."""
    cur = dict(existing or {})
    cfg: dict = {}
    if provider == "oci":
        return None, "OCI API key from Cloud & SSH keys", cfg
    if provider == "aws":
        if body.access_key_id:
            cur["access_key_id"] = body.access_key_id.strip()
        if body.secret_access_key:
            cur["secret_access_key"] = body.secret_access_key.strip()
        if not cur.get("access_key_id") or not cur.get("secret_access_key"):
            raise HTTPException(400, "AWS needs an access key ID and its secret access key (IAM user with the read-only policy from the help panel)")
        if not re.fullmatch(r"(AKIA|ASIA)[A-Z0-9]{16}", cur["access_key_id"]):
            raise HTTPException(400, "the access key ID should look like AKIAXXXXXXXXXXXXXXXX (20 characters)")
        hint = f"access key {cur['access_key_id'][:4]}…{cur['access_key_id'][-4:]}"
        if (body.config or {}).get("role_arn"):
            hint += " + role"
        return encrypt(json.dumps(cur)), hint, cfg
    if provider == "azure":
        for k in ("tenant_id", "client_id", "client_secret"):
            v = getattr(body, k)
            if v:
                cur[k] = v.strip()
        if not all(cur.get(k) for k in ("tenant_id", "client_id", "client_secret")):
            raise HTTPException(400, "Azure needs the tenant ID, client (application) ID and client secret of a service principal with Reader + Cost Management Reader")
        if not re.fullmatch(r"[0-9a-fA-F-]{36}", cur["tenant_id"]) or not re.fullmatch(r"[0-9a-fA-F-]{36}", cur["client_id"]):
            raise HTTPException(400, "tenant ID and client ID are GUIDs (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)")
        return encrypt(json.dumps(cur)), f"service principal …{cur['client_id'][-8:]}", cfg
    if provider == "gcp":
        if body.service_account_json:
            try:
                sa = json.loads(body.service_account_json)
            except ValueError:
                raise HTTPException(400, "the service-account key must be the JSON file downloaded from IAM → Service accounts → Keys") from None
            for k in ("client_email", "private_key", "project_id", "token_uri"):
                if not sa.get(k):
                    raise HTTPException(400, f"the service-account JSON has no '{k}' — download a key of type JSON")
            cur["service_account"] = sa
        sa = cur.get("service_account")
        if not sa:
            raise HTTPException(400, "Google Cloud needs a service-account JSON key (Viewer + Monitoring Viewer + Logs Viewer)")
        cfg["client_email"] = sa.get("client_email")
        return encrypt(json.dumps(cur)), f"service account {sa.get('client_email')}", cfg
    if provider == "linode":
        if body.token:
            cur["token"] = body.token.strip()
        if not cur.get("token"):
            raise HTTPException(400, "Linode needs a personal access token with read-only scopes (Linodes, Volumes, NodeBalancers, Databases, Object Storage, Kubernetes, Firewalls, Account, Events)")
        return encrypt(json.dumps(cur)), f"token …{cur['token'][-4:]}", cfg
    raise HTTPException(400, "unknown provider")


def _account_out(a: CloudMonAccounts, counts: Optional[dict] = None, oci_names: Optional[dict] = None) -> dict:
    st = a.state or {}
    throttled = CO.parse_ts(st.get("throttled_until"))
    status = "disabled" if not a.enabled else "throttled" if throttled and throttled > _now() else \
        "error" if a.last_sync_ok is False else "connected" if a.last_sync_ok else "never synced"
    cfg = dict(a.config or {})
    return {"id": a.id, "provider": a.provider, "provider_label": PROVIDER_LABEL.get(a.provider, a.provider), "name": a.name,
            "credential_hint": a.credential_hint, "config": cfg, "regions": a.regions or [], "oci_account_id": a.oci_account_id,
            "oci_account_name": (oci_names or {}).get(a.oci_account_id), "enabled": a.enabled, "schedules": CO.schedules_of(a),
            "budget_per_min": a.budget_per_min, "retention_days": a.retention_days, "status": status, "last_sync": _iso(a.last_sync),
            "last_sync_ok": a.last_sync_ok, "last_error": a.last_error, "last_summary": a.last_summary or {}, "last_test_at": _iso(a.last_test_at),
            "last_test_ok": a.last_test_ok, "last_test_error": a.last_test_error, "last_test_detail": a.last_test_detail,
            "next": st.get("next") or {}, "throttled_until": st.get("throttled_until"), "counts": counts or {},
            "created_by": a.created_by, "updated_by": a.updated_by, "created_at": _iso(a.created_at), "updated_at": _iso(a.updated_at)}


async def _counts(db: AsyncSession) -> dict:
    out: dict = {}
    rows = (await db.execute(select(CloudResources.account_id, CloudResources.resource_type, func.count()).where(CloudResources.gone_at.is_(None))
                             .group_by(CloudResources.account_id, CloudResources.resource_type))).all()
    for aid, rt, n in rows:
        out.setdefault(aid, {})[rt] = int(n)
    return out


async def _account(db: AsyncSession, aid: int) -> CloudMonAccounts:
    a = await db.get(CloudMonAccounts, aid)
    if not a:
        raise HTTPException(404, "cloud monitoring account not found")
    return a


@cloudmon_router.get("/accounts")
async def list_accounts(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Lists the monitored cloud accounts with provider, non-secret config, regions, schedules, API budget, the
    last sync (ok / error / summary counts), the last test and the current resource counts per type. Credentials
    are never returned (only a hint such as "access key AKIA…MPLE")."""
    rows = (await db.execute(select(CloudMonAccounts).order_by(CloudMonAccounts.name))).scalars().all()
    counts = await _counts(db)
    oci_names = {a.id: a.name for a in (await db.execute(select(CloudAccounts))).scalars().all()}
    return standard_success_response(data=[_account_out(a, counts.get(a.id), oci_names) for a in rows], message="cloud monitoring accounts")


@cloudmon_router.get("/accounts/help")
async def accounts_help(user: dict = Depends(verify_token)):
    """What the Add-account form asks per provider and the read-only policy to grant: AWS IAM policy JSON
    (ReadOnly + ce:GetCostAndUsage), Azure roles (Reader + Cost Management Reader), GCP roles (Viewer, Monitoring
    Viewer, Logs Viewer), OCI IAM policy statements, Linode token scopes."""
    from cloudmon.aws import IAM_POLICY
    return standard_success_response(data={
        "oci": {"fields": ["Oracle Cloud API key (Cloud & SSH keys)", "compartments to watch (OCIDs; empty = the key's compartment)"],
                "policy": ["Allow group RADIS to read all-resources in tenancy", "Allow group RADIS to read metrics in tenancy",
                           "Allow group RADIS to read audit-events in tenancy", "Allow group RADIS to read usage-reports in tenancy",
                           "Allow group RADIS to read log-content in tenancy"]},
        "aws": {"fields": ["access key ID + secret access key (stored encrypted, never shown again)", "optional role ARN + external ID (STS AssumeRole)", "regions"],
                "policy": IAM_POLICY, "notes": "Cost Explorer must be enabled once in the billing console; VPC Flow Logs to CloudWatch Logs for the Network flows tab."},
        "azure": {"fields": ["tenant ID", "client (application) ID", "client secret", "subscription IDs"],
                  "policy": ["Reader", "Cost Management Reader", "Monitoring Reader (for Azure Monitor metrics)", "Log Analytics Reader (NSG / VNet flow logs)"]},
        "gcp": {"fields": ["service-account JSON key", "project IDs"], "policy": ["roles/viewer", "roles/monitoring.viewer", "roles/logging.viewer"],
                "notes": "Cost needs the Cloud Billing export to BigQuery; without it the Cost tab says so."},
        "linode": {"fields": ["personal access token (read-only scopes)"],
                   "notes": "Create it in Cloud Manager -> your profile (top right) -> API Tokens -> Create a Personal Access Token: set "
                            "Linodes, Volumes, NodeBalancers, Databases, Object Storage, Kubernetes, Firewalls, Account and Events to "
                            "Read Only (or Select All -> Read Only). A part whose scope is missing is skipped and named; Test lists them.",
                   "policy": ["linodes:read_only", "volumes:read_only", "nodebalancers:read_only", "databases:read_only", "object_storage:read_only",
                              "lke:read_only", "firewall:read_only", "account:read_only", "events:read_only"]},
    }, message="provider help")


@cloudmon_router.post("/accounts", status_code=201)
async def add_account(body: AccountIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Adds a monitored account. OCI: picks an existing API key (oci_account_id) and compartments; AWS: access key +
    secret (+ role ARN / external ID); Azure: tenant / client / secret + subscriptions; GCP: service-account JSON +
    projects; Linode: token. Secrets are validated for shape, Fernet-encrypted and never returned. Schedules
    (inventory_min, metrics_min, events_min, flows_min, cost_hours) and budget_per_min default to 10/5/5/5/24 and 60.
    Admin only, audited; 409 for a duplicate name."""
    _admin(user)
    name = body.name.strip()
    if (await db.execute(select(CloudMonAccounts).where(CloudMonAccounts.name == name))).scalars().first():
        raise HTTPException(409, "a monitored account with this name already exists")
    regions = [r.strip().lower() for r in (body.regions or []) if r.strip()]
    if any(not REGION_RE.match(r) for r in regions):
        raise HTTPException(400, "regions are identifiers like ap-south-1, eastus, asia-south1")
    if body.provider == "oci":
        if not body.oci_account_id or not await db.get(CloudAccounts, body.oci_account_id):
            raise HTTPException(400, "pick the Oracle Cloud API key to use (Administration → Cloud & SSH keys)")
    enc, hint, cfg = _credentials(body.provider, body, None)
    config = {**(body.config or {}), **cfg}
    for k in ("compartments", "subscriptions", "projects"):
        if k in config and not isinstance(config[k], list):
            raise HTTPException(400, f"config.{k} must be a list")
    if body.provider == "gcp" and not config.get("projects"):
        config["projects"] = [json.loads(body.service_account_json)["project_id"]] if body.service_account_json else []
    if body.provider == "azure" and not config.get("subscriptions"):
        raise HTTPException(400, "Azure needs at least one subscription ID to watch")
    a = CloudMonAccounts(provider=body.provider, name=name, credentials_enc=enc, credential_hint=hint, config=config, regions=regions,
                         oci_account_id=body.oci_account_id if body.provider == "oci" else None, enabled=body.enabled,
                         schedules={**CO.DEFAULT_SCHEDULES, **(body.schedules or {})}, budget_per_min=body.budget_per_min or 60,
                         retention_days=body.retention_days, state={}, created_by=_who(user), updated_by=_who(user))
    db.add(a)
    await db.flush()
    await audit(db, request, action="cloudmon.account.create", actor=user, target_type="cloud_mon_account", target_id=a.name,
                detail={"provider": a.provider, "regions": regions}, commit=False)
    await db.commit()
    await db.refresh(a)
    return standard_success_response(data=_account_out(a), message="account added — press Test, then Sync")


@cloudmon_router.patch("/accounts/{aid}")
async def patch_account(aid: int, body: AccountPatch, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Edits an account: name, regions, enabled, schedules, budget, retention, config (merged) and — when given —
    new secrets (blank keeps the stored ones). The provider cannot change. Admin only, audited."""
    _admin(user)
    a = await _account(db, aid)
    if body.name and body.name.strip() != a.name:
        if (await db.execute(select(CloudMonAccounts).where(CloudMonAccounts.name == body.name.strip()))).scalars().first():
            raise HTTPException(409, "a monitored account with this name already exists")
        a.name = body.name.strip()
    if body.regions is not None:
        regions = [r.strip().lower() for r in body.regions if r.strip()]
        if any(not REGION_RE.match(r) for r in regions):
            raise HTTPException(400, "regions are identifiers like ap-south-1, eastus, asia-south1")
        a.regions = regions
    if body.enabled is not None:
        a.enabled = body.enabled
    if body.schedules is not None:
        a.schedules = {**CO.schedules_of(a), **{k: int(v) for k, v in body.schedules.items() if k in CO.DEFAULT_SCHEDULES}}
    if body.budget_per_min is not None:
        a.budget_per_min = body.budget_per_min
    if body.retention_days is not None:
        a.retention_days = body.retention_days
    if body.oci_account_id is not None and a.provider == "oci":
        if not await db.get(CloudAccounts, body.oci_account_id):
            raise HTTPException(400, "unknown Oracle Cloud API key")
        a.oci_account_id = body.oci_account_id
    if any(getattr(body, k) for k in ("access_key_id", "secret_access_key", "tenant_id", "client_id", "client_secret", "service_account_json", "token")):
        enc, hint, cfg = _credentials(a.provider, body, CO.decrypt_credentials(a) if a.credentials_enc else {})
        a.credentials_enc, a.credential_hint = enc, hint
        a.config = {**(a.config or {}), **cfg}
    if body.config is not None:
        a.config = {**(a.config or {}), **body.config}
    a.updated_by = _who(user)
    await audit(db, request, action="cloudmon.account.update", actor=user, target_type="cloud_mon_account", target_id=a.name, commit=False)
    await db.commit()
    await db.refresh(a)
    return standard_success_response(data=_account_out(a), message="account updated")


@cloudmon_router.delete("/accounts/{aid}")
async def delete_account(aid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Deletes an account and everything collected for it (resources, metrics, events, findings, costs, flows).
    Admin only, audited."""
    _admin(user)
    a = await _account(db, aid)
    for model in (CloudResources, CloudEvents, CloudFindings, CloudCosts, CloudFlows, CloudFlowBaselines, CloudMetrics):
        await db.execute(delete(model).where(model.provider == a.provider, model.account_id == a.id))
    await db.delete(a)
    await audit(db, request, action="cloudmon.account.delete", actor=user, target_type="cloud_mon_account", target_id=a.name, commit=False)
    await db.commit()
    return standard_success_response(data={"id": aid}, message="account and its data deleted")


@cloudmon_router.post("/accounts/{aid}/test")
async def test_account(aid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Checks the credentials with the provider's identity call (OCI GetUser, AWS STS GetCallerIdentity, Azure
    subscriptions list, GCP instances list, Linode profile + one call per token scope) and stores the result. A
    failed test is a 200 with ok=false and the provider's message. Linode: a valid token that lacks some scopes passes,
    and last_test_detail lists scopes {label: ok|missing}, missing[] and how to create a token with them. Admin
    only, audited."""
    _admin(user)
    a = await _account(db, aid)
    r = await CO.test_account(db, a)
    await audit(db, request, action="cloudmon.account.test", actor=user, target_type="cloud_mon_account", target_id=a.name,
                outcome="success" if r["ok"] else "failure", detail={"error": r["error"]}, commit=False)
    await db.commit()
    await db.refresh(a)
    return standard_success_response(data={**_account_out(a), "ok": r["ok"]}, message="connection works" if r["ok"] else "connection failed")


class SyncIn(BaseModel):
    feeds: Optional[list[str]] = None


@cloudmon_router.post("/accounts/{aid}/sync")
async def sync_account(aid: int, body: Optional[SyncIn] = None, request: Request = None, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """Runs a sync now for the given feeds (inventory, metrics, events, findings, cost, flows; default all) within
    the account's API budget and returns the summary (counts, calls, throttles, notes). Admin or analyst, audited."""
    if user.get("role") not in ("super_admin", "admin", "analyst"):
        raise HTTPException(403, "only an admin or analyst can start a sync")
    a = await _account(db, aid)
    feeds = {f for f in (body.feeds if body and body.feeds else CO.FEEDS) if f in CO.FEEDS}
    if aid in CO.STATE["running"]:
        raise HTTPException(409, "a sync of this account is already running")
    CO.STATE["running"].add(aid)
    try:
        r = await CO.sync_account(db, a, feeds)
    finally:
        CO.STATE["running"].discard(aid)
    await audit(db, request, action="cloudmon.account.sync", actor=user, target_type="cloud_mon_account", target_id=a.name,
                outcome="success" if r["ok"] else "failure", detail={"feeds": sorted(feeds), "error": r["error"]}, commit=False)
    await db.commit()
    await db.refresh(a)
    return standard_success_response(data={**_account_out(a, (await _counts(db)).get(a.id)), "result": r}, message="sync finished" if r["ok"] else "sync failed")


@cloudmon_router.get("/status")
async def status(user: dict = Depends(verify_token)):
    """The collector loop: passes, errors, last loop time and accounts currently syncing."""
    return standard_success_response(data={**{k: v for k, v in CO.STATE.items() if k != "running"}, "running": sorted(CO.STATE["running"])}, message="collector")


# ── catalog / overview ───────────────────────────────────────────────────────
@cloudmon_router.get("/catalog")
async def catalog(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Pickers: providers, accounts (id, name, provider), regions and resource types seen in the inventory, the
    normalised metric names per resource type with units — built from what is stored, no sample values."""
    accts = [{"id": a.id, "name": a.name, "provider": a.provider} for a in (await db.execute(select(CloudMonAccounts).order_by(CloudMonAccounts.name))).scalars().all()]
    regions = sorted({r for (r,) in (await db.execute(select(CloudResources.region).where(CloudResources.gone_at.is_(None)).distinct())).all() if r})
    types = [t for (t,) in (await db.execute(select(CloudResources.resource_type).where(CloudResources.gone_at.is_(None)).distinct())).all()]
    seen_metrics = {(rt, m) for rt, m in (await db.execute(select(CloudMetrics.resource_type, CloudMetrics.metric).distinct())).all()}
    return standard_success_response(data={
        "providers": [{"id": p, "label": PROVIDER_LABEL[p]} for p in PROVIDERS], "accounts": accts, "regions": regions,
        "resource_types": [{"id": t, "label": RESOURCE_TYPES.get(t, t), "present": t in types} for t in RESOURCE_TYPES],
        "metrics": {t: [{"id": m, **METRICS.get(m, {"label": m, "unit": ""}), "present": (t, m) in seen_metrics} for m in ms] for t, ms in TYPE_METRICS.items()},
        "service_types": list(SERVICE_TYPES)}, message="catalog")


@cloudmon_router.get("/overview")
async def overview(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Header KPIs: accounts by status, resources by provider / type, running instances, fleet CPU average and
    instances over 80% (last 15 min), open findings by severity, month-to-date cost with a linear forecast and the
    change against last month, alerts of the CLOUD-* rules in the last 24 h."""
    n = _now()
    accts = (await db.execute(select(CloudMonAccounts))).scalars().all()
    res = (await db.execute(select(CloudResources.provider, CloudResources.resource_type, CloudResources.state, func.count())
                            .where(CloudResources.gone_at.is_(None)).group_by(CloudResources.provider, CloudResources.resource_type, CloudResources.state))).all()
    by_prov: dict = {}
    by_type: dict = {}
    running = 0
    for p, t, s, c in res:
        by_prov[p] = by_prov.get(p, 0) + int(c)
        by_type[t] = by_type.get(t, 0) + int(c)
        if t == "instance" and (s or "") in ("running", "available", "active", "succeeded", "vm running"):
            running += int(c)
    cpu = (await db.execute(select(CloudMetrics.resource_id, func.avg(CloudMetrics.value)).where(CloudMetrics.metric == "cpu_percent", CloudMetrics.ts >= n - timedelta(minutes=15))
                            .group_by(CloudMetrics.resource_id))).all()
    cpu_vals = [float(v) for _, v in cpu if v is not None]
    findings = (await db.execute(select(CloudFindings.severity, func.count()).where(CloudFindings.status == "active").group_by(CloudFindings.severity))).all()
    first = n.date().replace(day=1)
    prev_first = (first - timedelta(days=1)).replace(day=1)
    costs = (await db.execute(select(CloudCosts.day, func.sum(CloudCosts.amount), func.max(CloudCosts.currency)).where(CloudCosts.day >= prev_first).group_by(CloudCosts.day))).all()
    mtd = sum(float(s) for d, s, _ in costs if d >= first)
    last = sum(float(s) for d, s, _ in costs if d < first)
    currency = next((c for _, _, c in costs if c), None)
    days_in = (first.replace(month=first.month % 12 + 1, year=first.year + first.month // 12) - first).days
    elapsed = max(1, (n.date() - first).days + 1)
    forecast = mtd / elapsed * days_in if mtd else 0.0
    alerts = (await db.execute(select(SecurityAlerts.rule_id, SecurityAlerts.severity, SecurityAlerts.agent_name, SecurityAlerts.entity, SecurityAlerts.detail, SecurityAlerts.last_seen)
                               .where(SecurityAlerts.rule_id.like("CLOUD-%"), SecurityAlerts.last_seen >= n - timedelta(hours=24))
                               .order_by(SecurityAlerts.last_seen.desc()).limit(20))).all()
    return standard_success_response(data={
        "accounts": {"total": len(accts), "by_status": _count_by([_account_out(a)["status"] for a in accts]), "by_provider": _count_by([a.provider for a in accts])},
        "resources": {"total": sum(by_prov.values()), "by_provider": by_prov, "by_type": by_type, "running_instances": running},
        "cpu": {"fleet_avg": round(sum(cpu_vals) / len(cpu_vals), 1) if cpu_vals else None, "over_80": len([v for v in cpu_vals if v >= 80]), "sampled": len(cpu_vals)},
        "findings": {"open": sum(int(c) for _, c in findings), "by_severity": {s: int(c) for s, c in findings}},
        "cost": {"month_to_date": round(mtd, 2), "forecast": round(forecast, 2), "last_month": round(last, 2), "currency": currency,
                 "delta_pct": round((forecast - last) / last * 100, 1) if last else None, "has_data": bool(costs)},
        "alerts": [{"rule_id": r, "severity": s, "where": a, "entity": e, "detail": d, "at": _iso(t)} for r, s, a, e, d, t in alerts],
        "generated_at": n.isoformat()}, message="cloud overview")


def _count_by(values) -> dict:
    out: dict = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return out


# ── inventory / resources ────────────────────────────────────────────────────
def _res_out(r: CloudResources, acct_names: dict, cpu: Optional[float] = None) -> dict:
    return {"id": r.id, "provider": r.provider, "provider_label": PROVIDER_LABEL.get(r.provider, r.provider), "account_id": r.account_id,
            "account": acct_names.get(r.account_id), "region": r.region, "resource_type": r.resource_type, "type_label": RESOURCE_TYPES.get(r.resource_type, r.resource_type),
            "resource_id": r.resource_id, "name": r.name, "state": r.state, "tags": r.tags or {}, "attributes": r.attributes or {},
            "first_seen": _iso(r.first_seen), "last_seen": _iso(r.last_seen), "gone_at": _iso(r.gone_at), "cpu": cpu}


async def _acct_names(db) -> dict:
    return {a.id: a.name for a in (await db.execute(select(CloudMonAccounts))).scalars().all()}


async def _latest(db, metric_names: list[str], minutes: int = 30, resource_ids: Optional[list[str]] = None) -> dict[str, dict[str, float]]:
    """{resource_id: {metric: latest value}} over the last `minutes`."""
    n = _now()
    q = select(CloudMetrics.resource_id, CloudMetrics.metric, CloudMetrics.value, CloudMetrics.ts).where(CloudMetrics.metric.in_(metric_names), CloudMetrics.ts >= n - timedelta(minutes=minutes))
    if resource_ids is not None:
        q = q.where(CloudMetrics.resource_id.in_(resource_ids[:2000]))
    q = q.order_by(CloudMetrics.resource_id, CloudMetrics.metric, CloudMetrics.ts.desc())
    out: dict = {}
    for rid, m, v, ts in (await db.execute(q)).all():
        d = out.setdefault(rid, {})
        if m not in d:
            d[m] = float(v)
    return out


@cloudmon_router.get("/inventory")
async def inventory(q: Optional[str] = Query(None, max_length=200), provider: Optional[str] = Query(None), type: Optional[str] = Query(None, alias="type"),
                    region: Optional[str] = Query(None), account: Optional[int] = Query(None), include_gone: bool = Query(False),
                    limit: int = Query(500, ge=1, le=5000), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The inventory: every resource of every account with type, provider / region, state, tags and the latest CPU
    (instances and databases, last 30 min). Filters: search (name, id, tag), provider, type, region, account; gone
    resources are hidden unless include_gone."""
    stmt = select(CloudResources)
    if not include_gone:
        stmt = stmt.where(CloudResources.gone_at.is_(None))
    if provider:
        stmt = stmt.where(CloudResources.provider == provider)
    if type:
        stmt = stmt.where(CloudResources.resource_type == type)
    if region:
        stmt = stmt.where(CloudResources.region == region)
    if account:
        stmt = stmt.where(CloudResources.account_id == account)
    if q:
        qq = q.strip()
        if "=" in qq and " " not in qq:                       # tag match: key=value
            k, v = qq.split("=", 1)
            stmt = stmt.where(CloudResources.tags[k].astext.ilike(f"%{v}%"))
        else:
            like = f"%{qq}%"
            stmt = stmt.where(or_(CloudResources.name.ilike(like), CloudResources.resource_id.ilike(like), cast(CloudResources.tags, String).ilike(like)))
    rows = (await db.execute(stmt.order_by(CloudResources.resource_type, CloudResources.name).limit(limit))).scalars().all()
    names = await _acct_names(db)
    latest = await _latest(db, ["cpu_percent", "db_cpu_percent"], resource_ids=[r.resource_id for r in rows if r.resource_type in ("instance", "db", "k8s")])
    out = [_res_out(r, names, (latest.get(r.resource_id) or {}).get("cpu_percent", (latest.get(r.resource_id) or {}).get("db_cpu_percent"))) for r in rows]
    return standard_success_response(data={"resources": out, "total": len(out), "regions": sorted({r.region for r in rows if r.region}),
                                           "types": sorted({r.resource_type for r in rows})}, message="inventory")


async def _resource(db, rid: int) -> CloudResources:
    r = await db.get(CloudResources, rid)
    if not r:
        raise HTTPException(404, "resource not found")
    return r


@cloudmon_router.get("/resources/{rid}")
async def resource_detail(rid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """One resource for the drill-down: attributes, the latest value of every metric it carries (last 2 h), related
    audit events (30 d), CLOUD-* alerts naming it, month-to-date cost of the resource (when the provider's cost API
    groups by resource) and the RADIS database credential / agent matched by host (link to Database health / APM)."""
    r = await _resource(db, rid)
    n = _now()
    names = await _acct_names(db)
    latest = {}
    rows = (await db.execute(select(CloudMetrics.metric, CloudMetrics.value, CloudMetrics.ts, CloudMetrics.unit).where(CloudMetrics.resource_id == r.resource_id, CloudMetrics.ts >= n - timedelta(hours=2))
                             .order_by(CloudMetrics.ts.desc()))).all()
    for m, v, ts, u in rows:
        latest.setdefault(m, {"value": float(v), "at": _iso(ts), "unit": u, **METRICS.get(m, {"label": m})})
    like = f"%{(r.name or r.resource_id)[-40:]}%"
    events = (await db.execute(select(CloudEvents).where(CloudEvents.account_id == r.account_id, CloudEvents.timestamp >= n - timedelta(days=30),
                                                         or_(CloudEvents.resource.ilike(like), CloudEvents.resource.ilike(f"%{r.resource_id[-40:]}%")))
                               .order_by(CloudEvents.timestamp.desc()).limit(50))).scalars().all()
    alerts = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id.like("CLOUD-%"), or_(SecurityAlerts.entity.ilike(like), SecurityAlerts.entity == r.resource_id),
                                                            SecurityAlerts.last_seen >= n - timedelta(days=30)).order_by(SecurityAlerts.last_seen.desc()).limit(20))).scalars().all()
    first = n.date().replace(day=1)
    cost = (await db.execute(select(func.sum(CloudCosts.amount), func.max(CloudCosts.currency)).where(CloudCosts.account_id == r.account_id, CloudCosts.resource_id == r.resource_id,
                                                                                                        CloudCosts.day >= first))).one()
    prev_first = (first - timedelta(days=1)).replace(day=1)
    cost_prev = (await db.execute(select(func.sum(CloudCosts.amount)).where(CloudCosts.account_id == r.account_id, CloudCosts.resource_id == r.resource_id,
                                                                            CloudCosts.day >= prev_first, CloudCosts.day < first))).scalar()
    mtd = float(cost[0] or 0)
    elapsed = max(1, (n.date() - first).days + 1)
    days_in = ((first.replace(month=first.month % 12 + 1, year=first.year + first.month // 12)) - first).days
    links = await _links_for(db, r)
    return standard_success_response(data={
        **_res_out(r, names), "metrics": latest,
        "events": [{"at": _iso(e.timestamp), "actor": e.actor, "action": e.action, "service": e.service, "outcome": e.outcome, "severity": e.severity, "category": e.category, "source_ip": e.source_ip} for e in events],
        "alerts": [{"id": a.id, "rule_id": a.rule_id, "severity": a.severity, "detail": a.detail, "last_seen": _iso(a.last_seen), "status": a.status} for a in alerts],
        "cost": {"month_to_date": round(mtd, 2), "forecast": round(mtd / elapsed * days_in, 2) if mtd else None, "last_month": round(float(cost_prev or 0), 2),
                 "currency": cost[1], "has_data": bool(cost[0]) or bool(cost_prev)},
        "links": links}, message="resource")


async def _links_for(db, r: CloudResources) -> dict:
    """RADIS objects that are the same thing: a DB credential whose host equals the endpoint (Database health),
    an agent whose name / IP matches (APM / agent page)."""
    out: dict = {}
    a = r.attributes or {}
    host = (a.get("endpoint") or a.get("private_ip") or a.get("public_ip") or "")
    try:
        from models.db_credentials_model import DbCredentials
        if host:
            cred = (await db.execute(select(DbCredentials).where(or_(DbCredentials.host == host, DbCredentials.host.ilike(f"{host}%"))).limit(1))).scalars().first()
            if cred:
                out["db_credential"] = {"id": cred.id, "engine": getattr(cred, "engine", None), "agent_name": getattr(cred, "agent_name", None), "service_name": getattr(cred, "service_name", None)}
    except Exception:  # noqa: BLE001 — model layout differs between versions; the link is optional
        pass
    try:
        from models.agent_model import Agents
        cands = [x for x in (r.name, a.get("private_ip"), a.get("public_ip")) if x]
        if cands:
            ag = (await db.execute(select(Agents).where(or_(Agents.agent_name.in_(cands), Agents.main_ip.in_(cands), Agents.host_name.in_(cands))).limit(1))).scalars().first()
            if ag:
                out["agent"] = {"agent_name": ag.agent_name, "agent_id": getattr(ag, "agent_id", None)}
    except Exception:  # noqa: BLE001
        pass
    return out


@cloudmon_router.get("/resources/{rid}/series")
async def resource_series(rid: int, metrics: Optional[str] = Query(None, description="comma-separated normalised names; default: all of the type"),
                          hours: float = Query(24, gt=0, le=24 * 800), step: Optional[str] = Query(None), agg: str = Query("avg", pattern="^(avg|max|min|sum)$"),
                          db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Bucketed series of one resource's metrics (date_trunc in SQL; step auto from the window: 5m ≤ 6 h, 15m ≤ 2 d,
    1h ≤ 14 d, 6h ≤ 120 d, else 1d) with a linear forecast on each series (same fit as Database health → Trends)."""
    r = await _resource(db, rid)
    step = step or _auto_step(hours)
    want = [m.strip() for m in metrics.split(",")] if metrics else TYPE_METRICS.get(r.resource_type, [])
    since = _now() - timedelta(hours=hours)
    b = _bucket(CloudMetrics.ts, step)
    f = {"avg": func.avg, "max": func.max, "min": func.min, "sum": func.sum}[agg]
    rows = (await db.execute(select(b.label("b"), CloudMetrics.metric, f(CloudMetrics.value)).where(CloudMetrics.resource_id == r.resource_id, CloudMetrics.ts >= since,
                                                                                                      CloudMetrics.metric.in_(want) if want else True)
                             .group_by("b", CloudMetrics.metric).order_by("b"))).all()
    buckets = sorted({row[0] for row in rows})
    idx = {t: i for i, t in enumerate(buckets)}
    series: dict[str, list] = {}
    for t, m, v in rows:
        series.setdefault(m, [None] * len(buckets))[idx[t]] = round(float(v), 3)
    forecasts = {}
    for m, vals in series.items():
        fb, fv, slope = AN.forecast_points(buckets, vals, max(2, len(buckets) // 4))
        if fb:
            forecasts[m] = {"buckets": [x.isoformat() for x in fb], "values": [round(x, 3) for x in fv], "per_day": round(slope * 86400 / STEPS[step], 3)}
    return standard_success_response(data={"resource_id": r.resource_id, "name": r.name, "step": step, "hours": hours, "buckets": [t.isoformat() for t in buckets],
                                           "series": series, "meta": {m: METRICS.get(m, {"label": m, "unit": ""}) for m in series}, "forecast": forecasts}, message="series")


@cloudmon_router.get("/resources/{rid}/logs")
async def resource_logs(rid: int, q: Optional[str] = Query(None, max_length=300), level: Optional[str] = Query(None, pattern="^(error|warning|info|all)?$"),
                        hours: float = Query(1, gt=0, le=168), source: Optional[str] = Query(None, max_length=120), limit: int = Query(200, ge=1, le=2000),
                        db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Live logs of a managed service from the provider's log API — RDS DescribeDBLogFiles + DownloadDBLogFilePortion,
    OCI Logging search, Azure Monitor diagnostics (Log Analytics query), Cloud Logging entries:list, Linode events —
    filtered by search (regex), level and time range; `source` picks the log stream the answer lists. Live tail =
    the console calling this every few seconds with the last timestamp. Says what to enable when the service has no
    log API configured."""
    r = await _resource(db, rid)
    a = await _account(db, r.account_id)
    try:
        out = await CO.fetch_logs(db, a, r, q=q, level=level or "all", hours=hours, source=source, limit=limit)
    except CO.CloudError as e:
        raise HTTPException(502 if e.status is None or e.status >= 500 or e.throttled else 424, str(e)) from None
    return standard_success_response(data=out, message="logs")


# ── managed services ─────────────────────────────────────────────────────────
@cloudmon_router.get("/services")
async def services(kind: Optional[str] = Query(None), provider: Optional[str] = Query(None), account: Optional[int] = Query(None),
                   db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The Managed databases & services tab: databases (engine, CPU, connections vs limit, storage %, replica lag,
    backup age, status), caches, queues, load balancers, Kubernetes clusters and functions with their latest KPIs
    (last 30 min), a derived status (ok / storage / replica lag / backends / backlog / errors / pods) and the
    RADIS database credential link when one matches the endpoint."""
    stmt = select(CloudResources).where(CloudResources.gone_at.is_(None), CloudResources.resource_type.in_(list(SERVICE_TYPES)))
    if kind:
        stmt = stmt.where(CloudResources.resource_type == kind)
    if provider:
        stmt = stmt.where(CloudResources.provider == provider)
    if account:
        stmt = stmt.where(CloudResources.account_id == account)
    rows = (await db.execute(stmt.order_by(CloudResources.resource_type, CloudResources.name))).scalars().all()
    names = await _acct_names(db)
    latest = await _latest(db, [m for t in SERVICE_TYPES for m in TYPE_METRICS[t]], minutes=60, resource_ids=[r.resource_id for r in rows])
    rules = {r.rule_id: dict(r.params or {}) for r in (await db.execute(select(DetectionRules).where(DetectionRules.rule_id.like("CLOUD-%")))).scalars().all()}
    out = []
    for r in rows:
        m = latest.get(r.resource_id, {})
        a = r.attributes or {}
        st, why = _service_status(r, m, a, rules)
        out.append({**_res_out(r, names), "kpis": m, "status": st, "status_why": why, "links": await _links_for(db, r)})
    kinds = _count_by([r.resource_type for r in rows])
    return standard_success_response(data={"services": out, "counts": kinds, "total": len(out)}, message="managed services")


def _service_status(r, m: dict, a: dict, rules: dict) -> tuple[str, str]:
    t = r.resource_type
    if (r.state or "") in ("stopped", "terminated", "failed", "deleted", "unavailable", "inactive"):
        return "down", f"state {r.state}"
    if t == "db":
        lag = m.get("db_replica_lag_s")
        if lag is not None and lag >= float(rules.get("CLOUD-DB-REPLICA-LAG", {}).get("seconds", 300)):
            return "replica lag", f"lag {int(lag)} s"
        sp = m.get("db_storage_percent")
        if sp is None and m.get("db_free_storage_bytes") is not None and a.get("allocated_storage_bytes"):
            sp = 100 - m["db_free_storage_bytes"] / a["allocated_storage_bytes"] * 100
        if sp is not None and sp >= float(rules.get("CLOUD-DB-STORAGE", {}).get("percent", 85)):
            return "storage", f"storage {sp:.0f}%"
        conn, lim = m.get("db_connections"), m.get("db_connections_limit") or a.get("connections_limit")
        if conn is not None and lim and conn / float(lim) * 100 >= float(rules.get("CLOUD-DB-CONNECTIONS", {}).get("percent", 80)):
            return "connections", f"{int(conn)} of {int(lim)} connections"
        bk = m.get("db_backup_age_h")
        if bk is not None and bk > float(rules.get("CLOUD-DB-BACKUP-MISSED", {}).get("hours", 36)):
            return "backup", f"last backup {bk:.0f} h ago"
        return "healthy", ""
    if t == "lb":
        if (m.get("lb_unhealthy_hosts") or 0) >= 1:
            return "backends", f"{int(m['lb_unhealthy_hosts'])} unhealthy backend(s)"
        req, e5 = m.get("lb_requests"), m.get("lb_5xx")
        if req and e5 is not None and e5 / req * 100 >= float(rules.get("CLOUD-LB-UNHEALTHY", {}).get("error_pct", 2)):
            return "5xx", f"5xx {e5 / req * 100:.1f}%"
        return "ok", ""
    if t == "queue":
        if (m.get("queue_dlq") or 0) > 0:
            return "dead letters", f"{int(m['queue_dlq'])} dead-letter message(s)"
        if (m.get("queue_oldest_s") or 0) >= float(rules.get("CLOUD-QUEUE-BACKLOG", {}).get("oldest_seconds", 600)) or (m.get("queue_depth") or 0) >= float(rules.get("CLOUD-QUEUE-BACKLOG", {}).get("depth", 1000)):
            return "backlog", f"depth {int(m.get('queue_depth') or 0)} · oldest {int(m.get('queue_oldest_s') or 0)} s"
        return "ok", ""
    if t == "function":
        inv, err = m.get("function_invocations"), m.get("function_errors")
        if inv and err is not None and err / inv * 100 >= float(rules.get("CLOUD-FUNCTION-ERRORS", {}).get("error_pct", 2)):
            return "errors", f"errors {err / inv * 100:.1f}%"
        if (m.get("function_throttles") or 0) > 0:
            return "throttled", f"{int(m['function_throttles'])} throttle(s)"
        return "ok", ""
    if t == "k8s":
        if (m.get("k8s_pods_crashloop") or 0) > 0:
            return "pods", f"{int(m['k8s_pods_crashloop'])} pod(s) crash-looping"
        if (m.get("k8s_pods_pending") or 0) > 0:
            return "pending", f"{int(m['k8s_pods_pending'])} pod(s) pending"
        if m.get("k8s_nodes_ready") is not None and m.get("k8s_nodes_total") and m["k8s_nodes_ready"] < m["k8s_nodes_total"]:
            return "nodes", f"{int(m['k8s_nodes_ready'])} of {int(m['k8s_nodes_total'])} nodes ready"
        return "ok", ""
    if t == "cache":
        if (m.get("cache_mem_percent") or 0) >= 90:
            return "memory", f"memory {m['cache_mem_percent']:.0f}%"
        if (m.get("cache_evictions") or 0) > 0:
            return "evicting", f"{int(m['cache_evictions'])} evictions"
        return "ok", ""
    return "ok", ""


# ── findings / events ────────────────────────────────────────────────────────
@cloudmon_router.get("/findings")
async def findings(status_: str = Query("active", alias="status"), account: Optional[int] = Query(None), severity: Optional[str] = Query(None),
                   limit: int = Query(500, ge=1, le=5000), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Security findings: RADIS's own (open security groups / lists / firewalls on sensitive ports, public
    buckets, public databases, access keys > 90 d, no backup policy) and the providers' (GuardDuty, Security Hub,
    Defender, SCC, Cloud Guard), by status / account / severity, newest first."""
    stmt = select(CloudFindings)
    if status_ != "all":
        stmt = stmt.where(CloudFindings.status == status_)
    if account:
        stmt = stmt.where(CloudFindings.account_id == account)
    if severity:
        stmt = stmt.where(CloudFindings.severity == severity)
    rows = (await db.execute(stmt.order_by(CloudFindings.severity_num.desc(), CloudFindings.first_seen.desc()).limit(limit))).scalars().all()
    names = await _acct_names(db)
    res_ids = {r.resource_id: r.id for r in (await db.execute(select(CloudResources).where(CloudResources.name.in_([f.resource for f in rows if f.resource][:500])))).scalars().all()}
    return standard_success_response(data=[{"id": f.id, "provider": f.provider, "account_id": f.account_id, "account": names.get(f.account_id), "source": f.source,
                                            "severity": f.severity, "title": f.title, "description": f.description, "category": f.category, "resource": f.resource,
                                            "resource_type": f.resource_type, "resource_row_id": res_ids.get(f.resource), "region": f.region, "status": f.status,
                                            "first_seen": _iso(f.first_seen), "last_seen": _iso(f.last_seen), "raw": f.raw or {}} for f in rows], message="findings")


@cloudmon_router.get("/events")
async def events(hours: float = Query(24, gt=0, le=24 * 90), account: Optional[int] = Query(None), category: Optional[str] = Query(None),
                 q: Optional[str] = Query(None, max_length=200), min_severity: int = Query(1, ge=0, le=5), at: Optional[str] = Query(None),
                 limit: int = Query(300, ge=1, le=5000), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Audit / activity events across providers (OCI Audit, CloudTrail, Azure Activity Log, GCP admin activity,
    Linode events): window, account, category (login, iam, network, storage, compute, database), search, minimum
    severity; `at` (ISO) centres the window on a clock value for the shared time pick."""
    n = _now()
    end = CO.parse_ts(at) or n
    start = end - timedelta(hours=hours)
    if at:
        end = end + timedelta(hours=hours / 2)
        start = end - timedelta(hours=hours)
    stmt = select(CloudEvents).where(CloudEvents.timestamp >= start, CloudEvents.timestamp <= end, CloudEvents.severity >= min_severity)
    if account:
        stmt = stmt.where(CloudEvents.account_id == account)
    if category:
        stmt = stmt.where(CloudEvents.category == category)
    if q:
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(CloudEvents.actor.ilike(like), CloudEvents.action.ilike(like), CloudEvents.resource.ilike(like), CloudEvents.service.ilike(like), CloudEvents.source_ip.ilike(like)))
    rows = (await db.execute(stmt.order_by(CloudEvents.timestamp.desc()).limit(limit))).scalars().all()
    names = await _acct_names(db)
    return standard_success_response(data=[{"id": e.id, "provider": e.provider, "account_id": e.account_id, "account": names.get(e.account_id), "at": _iso(e.timestamp),
                                            "actor": e.actor, "action": e.action, "service": e.service, "resource": e.resource, "region": e.region, "source_ip": e.source_ip,
                                            "outcome": e.outcome, "severity": e.severity, "category": e.category, "mfa": e.mfa} for e in rows], message="events")


# ── cost ─────────────────────────────────────────────────────────────────────
@cloudmon_router.get("/costs/summary")
async def cost_summary(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Month to date, linear forecast and last month per account, split into Compute / Database / Storage /
    Network-LB / Other by service name; the biggest mover against last month; idle spend (stopped instances with
    volumes, unattached volumes, instances under 5% CPU for 30 days) and which accounts have no cost feed (GCP without
    billing export)."""
    n = _now()
    first = n.date().replace(day=1)
    prev_first = (first - timedelta(days=1)).replace(day=1)
    rows = (await db.execute(select(CloudCosts.account_id, CloudCosts.service, CloudCosts.day, func.sum(CloudCosts.amount), func.max(CloudCosts.currency))
                             .where(CloudCosts.day >= prev_first).group_by(CloudCosts.account_id, CloudCosts.service, CloudCosts.day))).all()
    names = await _acct_names(db)
    accts = (await db.execute(select(CloudMonAccounts))).scalars().all()
    elapsed = max(1, (n.date() - first).days + 1)
    days_in = ((first.replace(month=first.month % 12 + 1, year=first.year + first.month // 12)) - first).days
    by_acct: dict = {}
    movers: dict = {}
    currency = None
    for aid, svc, day, amt, cur in rows:
        currency = currency or cur
        cat = AN.category_of(svc)
        a = by_acct.setdefault(aid, {"account_id": aid, "account": names.get(aid), "mtd": {}, "last": {}, "total_mtd": 0.0, "total_last": 0.0})
        key = "mtd" if day >= first else "last"
        a[key][cat] = a[key].get(cat, 0.0) + float(amt)
        a["total_" + key] += float(amt)
        mv = movers.setdefault((aid, svc), [0.0, 0.0])
        mv[0 if day >= first else 1] += float(amt)
    out_accts = []
    for a in by_acct.values():
        a["forecast"] = round(a["total_mtd"] / elapsed * days_in, 2)
        a["mtd"] = {k: round(v, 2) for k, v in a["mtd"].items()}
        a["last"] = {k: round(v, 2) for k, v in a["last"].items()}
        a["total_mtd"], a["total_last"] = round(a["total_mtd"], 2), round(a["total_last"], 2)
        out_accts.append(a)
    biggest = None
    for (aid, svc), (cur, last) in movers.items():
        proj = cur / elapsed * days_in
        d = proj - last
        if last > 0 and (biggest is None or abs(d) > abs(biggest["delta"])):
            biggest = {"account": names.get(aid), "service": svc, "delta": round(d, 2), "delta_pct": round(d / last * 100, 1), "last": round(last, 2), "projected": round(proj, 2)}
    total_mtd = sum(a["total_mtd"] for a in out_accts)
    total_last = sum(a["total_last"] for a in out_accts)
    # idle spend
    idle = await _idle(db)
    no_cost = [{"account": a.name, "provider": a.provider, "why": "Billing export to BigQuery is not configured — set it up in Google Cloud to see cost here."
                if a.provider == "gcp" else "no cost rows yet — the cost feed runs daily after the first sync"} for a in accts if a.id not in by_acct]
    return standard_success_response(data={"month": first.isoformat()[:7], "currency": currency, "total_mtd": round(total_mtd, 2), "forecast": round(total_mtd / elapsed * days_in, 2),
                                           "total_last": round(total_last, 2), "delta_pct": round((total_mtd / elapsed * days_in - total_last) / total_last * 100, 1) if total_last else None,
                                           "accounts": out_accts, "categories": ["Compute", "Database", "Storage", "Network / LB", "Other"], "biggest_mover": biggest,
                                           "idle": idle, "no_cost": no_cost, "has_data": bool(rows)}, message="cost summary")


async def _idle(db) -> dict:
    """Stopped instances with attached volumes, unattached volumes, instances under 5% CPU for 30 days (+ their cost MTD)."""
    n = _now()
    first = n.date().replace(day=1)
    res = (await db.execute(select(CloudResources).where(CloudResources.gone_at.is_(None), CloudResources.resource_type.in_(["instance", "volume"])))).scalars().all()
    stopped = [r for r in res if r.resource_type == "instance" and (r.state or "") in ("stopped", "deallocated", "offline", "terminated")]
    attached_to = {(r.attributes or {}).get("attached_to") for r in res if r.resource_type == "volume"}
    stopped_with_vol = [r for r in stopped if r.resource_id in attached_to]
    unattached = [r for r in res if r.resource_type == "volume" and not (r.attributes or {}).get("attached_to") and (r.state or "") in ("available", "unattached", "active", "")]
    low = (await db.execute(select(CloudMetrics.resource_id, func.avg(CloudMetrics.value), func.min(CloudMetrics.ts))
                            .where(CloudMetrics.metric == "cpu_percent", CloudMetrics.ts >= n - timedelta(days=30)).group_by(CloudMetrics.resource_id)
                            .having(func.avg(CloudMetrics.value) < 5))).all()
    by_rid = {r.resource_id: r for r in res}
    low_rows = [{"resource_id": rid, "name": by_rid[rid].name if rid in by_rid else rid, "avg_cpu": round(float(v), 2), "days": max(1, (n - mn).days)}
                for rid, v, mn in low if rid in by_rid and (n - mn).days >= 7]
    ids = [r.resource_id for r in stopped_with_vol + unattached] + [x["resource_id"] for x in low_rows]
    cost = {rid: float(s) for rid, s in (await db.execute(select(CloudCosts.resource_id, func.sum(CloudCosts.amount)).where(CloudCosts.resource_id.in_(ids[:500]), CloudCosts.day >= first)
                                                           .group_by(CloudCosts.resource_id))).all()} if ids else {}
    return {"stopped_with_volumes": [{"id": r.id, "name": r.name, "resource_id": r.resource_id, "cost_mtd": cost.get(r.resource_id)} for r in stopped_with_vol],
            "unattached_volumes": [{"id": r.id, "name": r.name, "resource_id": r.resource_id, "size_gb": (r.attributes or {}).get("size_gb"), "cost_mtd": cost.get(r.resource_id)} for r in unattached],
            "low_cpu": [{**x, "id": by_rid[x["resource_id"]].id, "cost_mtd": cost.get(x["resource_id"])} for x in low_rows],
            "cost_mtd": round(sum(cost.values()), 2)}


def _services(service: Optional[str]) -> list[str]:
    """`service=Database,Compute` -> the list (at most 50 names of at most 128 characters)."""
    return [x.strip()[:128] for x in (service or "").split(",") if x.strip()][:50]


async def _cost_rows(db, start: date, end: date, account: Optional[int] = None, services: Optional[list[str]] = None) -> list[dict]:
    """Cost lines of a period summed per account / service / region / resource / tags / currency in SQL (v9.5.5:
    one row per resource instead of one per resource per day - the delta report only needs the sums)."""
    stmt = (select(CloudCosts.account_id, CloudCosts.service, CloudCosts.region, CloudCosts.resource_id, CloudCosts.tags, CloudCosts.currency,
                   func.sum(CloudCosts.amount))
            .where(CloudCosts.day >= start, CloudCosts.day < end)
            .group_by(CloudCosts.account_id, CloudCosts.service, CloudCosts.region, CloudCosts.resource_id, CloudCosts.tags, CloudCosts.currency))
    if account:
        stmt = stmt.where(CloudCosts.account_id == account)
    if services:                                                   # v9.6.6
        stmt = stmt.where(func.lower(CloudCosts.service).in_([x.lower() for x in services]))
    names = await _acct_names(db)
    return [{"day": None, "service": svc, "region": reg, "resource_id": rid, "account": names.get(aid), "account_id": aid,
             "tags": tags or {}, "amount": float(amt or 0), "currency": cur} for aid, svc, reg, rid, tags, cur, amt in (await db.execute(stmt)).all()]


async def _delta_report(db, period: str, by: str, min_abs: float, only: str, account: Optional[int], start: Optional[str], end: Optional[str], prev_start: Optional[str], prev_end: Optional[str],
                        services: Optional[list[str]] = None) -> dict:
    today = _now().date()
    custom = None
    if period == "custom":
        try:
            cs, ce, ps, pe = date.fromisoformat(start), date.fromisoformat(end) + timedelta(days=1), date.fromisoformat(prev_start), date.fromisoformat(prev_end) + timedelta(days=1)
        except (TypeError, ValueError):
            raise HTTPException(400, "custom periods need start, end, prev_start and prev_end as YYYY-MM-DD") from None
        custom = (ps, pe, cs, ce)
    elif period.startswith("month:"):
        try:
            y, m = period[6:].split("-")
            cs = date(int(y), int(m), 1)
        except ValueError:
            raise HTTPException(400, "period month:YYYY-MM") from None
        ce = (cs.replace(day=28) + timedelta(days=4)).replace(day=1)
        ps = (cs - timedelta(days=1)).replace(day=1)
        custom = (ps, cs, cs, ce)
        period = "custom"
    bounds = AN.period_bounds(period, today, custom)
    ps, pe, cs, ce = bounds
    prev_rows = await _cost_rows(db, ps, pe, account, services)
    cur_rows = await _cost_rows(db, cs, ce, account, services)
    rep = AN.cost_delta(prev_rows, cur_rows, by, period, bounds, today, min_abs, only)
    # "why" per line from inventory + audit + usage
    res_all = (await db.execute(select(CloudResources))).scalars().all()
    by_rid = {r.resource_id: r for r in res_all}
    names = await _acct_names(db)
    evs = (await db.execute(select(CloudEvents).where(CloudEvents.timestamp >= datetime.combine(ps, datetime.min.time(), timezone.utc), CloudEvents.severity >= 2)
                            .order_by(CloudEvents.timestamp.desc()).limit(3000))).scalars().all()
    ev_dicts = [{"timestamp": e.timestamp, "actor": e.actor, "action": e.action, "resource": e.resource or "", "account_id": e.account_id} for e in evs]
    usage_cache = await _usage_signals(db, cs, ce)
    for line in rep["lines"][:200]:
        rid = line.get("resource_id") or ""
        r = by_rid.get(rid)
        rdicts = [{"first_seen": r.first_seen, "gone_at": r.gone_at, "state": r.state, "name": r.name}] if r else []
        key_l = (r.name if r else line["key"]).lower()
        related = [e for e in ev_dicts if (rid and rid[-24:] in e["resource"]) or (key_l and len(key_l) > 3 and key_l in e["resource"].lower())][:20]
        line["why"] = AN.why_for(line, rdicts, related, usage_cache.get(rid) if rid else usage_cache.get(("service", line["key"])))
        if r:
            line["resource_row_id"], line["resource_name"] = r.id, r.name
    rep["currency"] = next((x.get("currency") for x in cur_rows + prev_rows if x.get("currency")), None)
    rep["lines"] = rep["lines"][:500]
    rep["filters"] = {"account_id": account, "account": names.get(account) if account else None, "services": services or []}   # v9.6.6
    return rep


async def _usage_signals(db, cs: date, ce: date) -> dict:
    """Per-resource usage signals used by the "why": storage / egress growth over the period, idle days, stopped-with-volumes."""
    out: dict = {}
    n = _now()
    start = datetime.combine(cs, datetime.min.time(), timezone.utc)
    # v9.5.5: three set-based queries instead of up to 1 200 single-row lookups
    storage = ("bucket_size_bytes", "db_storage_percent")
    firsts = {(r, m): v for r, m, v in (await db.execute(
        select(CloudMetrics.resource_id, CloudMetrics.metric, CloudMetrics.value).distinct(CloudMetrics.resource_id, CloudMetrics.metric)
        .where(CloudMetrics.ts >= start, CloudMetrics.metric.in_(storage))
        .order_by(CloudMetrics.resource_id, CloudMetrics.metric, CloudMetrics.ts.asc()))).all()}
    lasts = {(r, m): v for r, m, v in (await db.execute(
        select(CloudMetrics.resource_id, CloudMetrics.metric, CloudMetrics.value).distinct(CloudMetrics.resource_id, CloudMetrics.metric)
        .where(CloudMetrics.ts >= start, CloudMetrics.metric.in_(storage))
        .order_by(CloudMetrics.resource_id, CloudMetrics.metric, CloudMetrics.ts.desc()))).all()}
    for (rid, m), first in firsts.items():
        last = lasts.get((rid, m))
        if first and last is not None:
            out.setdefault(rid, {})["storage_growth_pct"] = (float(last) - float(first)) / float(first) * 100
    for rid, avg, mn, mx in (await db.execute(
            select(CloudMetrics.resource_id, func.avg(CloudMetrics.value), func.min(CloudMetrics.ts), func.max(CloudMetrics.ts))
            .where(CloudMetrics.ts >= start, CloudMetrics.metric == "cpu_percent").group_by(CloudMetrics.resource_id))).all():
        if avg is not None and float(avg) < 5 and (mx - mn).days >= 7:
            out.setdefault(rid, {})["idle_days"] = (mx - mn).days
    return out


@cloudmon_router.get("/costs/delta")
async def cost_delta(period: str = Query("month", description="month | 7d | 1d | quarter | custom | month:YYYY-MM"), by: str = Query("service"),
                     min_abs: float = Query(0, ge=0), only: str = Query("all", pattern="^(all|increases|new_removed)$"), account: Optional[int] = Query(None),
                     service: Optional[str] = Query(None, max_length=2000, description="v9.6.6: one or more service names, comma separated (as GET /cloudmon/costs/services lists them)"),
                     start: Optional[str] = Query(None), end: Optional[str] = Query(None), prev_start: Optional[str] = Query(None), prev_end: Optional[str] = Query(None),
                     db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The cost delta report: this vs last month (default), last 7 days vs the previous 7, this vs last quarter,
    custom periods or one month (month:YYYY-MM, as the trend bars open it), grouped by service / account / region /
    tag:<key> / resource; partial periods normalised to the full period (raw figures included); totals of
    increases, decreases, new and removed lines; each line carries a plain "why" built from the inventory (first
    seen / gone / state), audit events (shape change by whom, created / terminated by whom) and usage (storage /
    egress growth, idle CPU). v9.6.6: `1d` = yesterday vs the day before; `account` (a cloud account id) and
    `service` (names, comma separated) narrow the report, e.g. the Database service of one account; the answer
    repeats them in `filters`."""
    if not re.fullmatch(r"service|account|region|resource|tag:[A-Za-z0-9_.:/-]{1,64}", by):
        raise HTTPException(400, "by must be service, account, region, resource or tag:<key>")
    return standard_success_response(data=await _delta_report(db, period, by, min_abs, only, account, start, end, prev_start, prev_end, _services(service)), message="cost delta")


@cloudmon_router.get("/costs/services")
async def cost_services(account: Optional[int] = Query(None), days: int = Query(100, ge=1, le=400),
                        db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """v9.6.6: the service names that have cost lines in the last `days` days (of one cloud account, or of all),
    with the amount of that window - what the cost delta report's Service filter offers."""
    since = _now().date() - timedelta(days=days)
    stmt = select(CloudCosts.service, func.sum(CloudCosts.amount)).where(CloudCosts.day >= since).group_by(CloudCosts.service)
    if account:
        stmt = stmt.where(CloudCosts.account_id == account)
    rows = sorted(((sv, float(a or 0)) for sv, a in (await db.execute(stmt)).all() if sv), key=lambda x: -x[1])
    return standard_success_response(data={"services": [{"service": sv, "amount": round(a, 2)} for sv, a in rows], "days": days}, message="cost services")


@cloudmon_router.get("/costs/export.csv")
async def cost_export(period: str = Query("month"), by: str = Query("service"), account: Optional[int] = Query(None), service: Optional[str] = Query(None, max_length=2000), start: Optional[str] = Query(None),
                      end: Optional[str] = Query(None), prev_start: Optional[str] = Query(None), prev_end: Optional[str] = Query(None),
                      db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The delta report as CSV, with the same `account` / `service` filters as the report (key, account, previous raw, current raw, previous normalised, current normalised, delta, delta %, status, why)."""
    rep = await _delta_report(db, period, by, 0, "all", account, start, end, prev_start, prev_end, _services(service))
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["key", "account", "previous_raw", "current_raw", "previous_normalised", "current_normalised", "delta", "delta_pct", "status", "why", "currency"])
    for l in rep["lines"]:
        w.writerow([l["key"], l.get("account") or "", l["previous_raw"], l["current_raw"], l["previous"], l["current"], l["delta"], l["delta_pct"] if l["delta_pct"] is not None else "",
                    l["status"], l.get("why", ""), rep.get("currency") or ""])
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="cloud-cost-delta-{period.replace(":", "-")}.csv"'})


@cloudmon_router.get("/costs/export.pdf")
async def cost_export_pdf(period: str = Query("month"), by: str = Query("service"), account: Optional[int] = Query(None), service: Optional[str] = Query(None, max_length=2000),
                          db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The delta report as a PDF with the same `account` / `service` filters (the same document the scheduled
    report type `cloud_cost` sends daily / weekly / monthly)."""
    from cloudmon import cost_report
    rep = await cost_report.build(db, period, by, account, _services(service))
    return StreamingResponse(iter([cost_report.build_pdf(rep)]), media_type="application/pdf",
                             headers={"Content-Disposition": f'attachment; filename="cloud-cost-delta-{period.replace(":", "-")}.pdf"'})


@cloudmon_router.get("/costs/trend")
async def cost_trend(by: str = Query("account", pattern="^(account|provider|service|category)$"), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """12-month cost trend per account (or provider / service / category) with a linear forecast for 6 months
    (the current month normalised to a full month) and the month-over-month total deltas whose bars open that
    month's delta report."""
    today = _now().date()
    start = (today.replace(day=1) - timedelta(days=365)).replace(day=1)
    names = await _acct_names(db)
    provs = {a.id: a.provider for a in (await db.execute(select(CloudMonAccounts))).scalars().all()}
    ycol, mcol = func.extract("year", CloudCosts.day).label("y"), func.extract("month", CloudCosts.day).label("m")
    rows = (await db.execute(select(CloudCosts.account_id, CloudCosts.service, ycol, mcol, func.sum(CloudCosts.amount), func.max(CloudCosts.currency))
                             .where(CloudCosts.day >= start).group_by(CloudCosts.account_id, CloudCosts.service, "y", "m"))).all()
    by_month: dict = {}
    currency = None
    for aid, svc, yy, mm, amt, cur in rows:
        ym = f"{int(yy):04d}-{int(mm):02d}"
        currency = currency or cur
        g = names.get(aid, str(aid)) if by == "account" else provs.get(aid, "?") if by == "provider" else svc if by == "service" else AN.category_of(svc)
        by_month.setdefault(ym, {})
        by_month[ym][g] = by_month[ym].get(g, 0.0) + float(amt)
    return standard_success_response(data={**AN.month_series(by_month, today), "by": by, "currency": currency, "has_data": bool(rows)}, message="cost trend")


class ThresholdsIn(BaseModel):
    default_pct: Optional[float] = Field(None, ge=0, le=10000)
    default_amount: Optional[float] = Field(None, ge=0)
    overrides: Optional[list[dict]] = None            # [{"scope": "account|service|tag", "match": "...", "pct": 30, "amount": 100}]


@cloudmon_router.get("/costs/thresholds")
async def get_thresholds(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The CLOUD-COST-SPIKE thresholds: default Δ % and Δ amount plus overrides per account / service / tag (stored
    in the rule's params, editable here and under Policies → Detection rules)."""
    r = (await db.execute(select(DetectionRules).where(DetectionRules.rule_id == "CLOUD-COST-SPIKE"))).scalars().first()
    p = dict(r.params or {}) if r else {}
    return standard_success_response(data={"default_pct": p.get("pct", 30), "default_amount": p.get("amount", 0), "overrides": p.get("overrides") or [], "enabled": bool(r and r.enabled)}, message="thresholds")


@cloudmon_router.put("/costs/thresholds")
async def put_thresholds(body: ThresholdsIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Saves the CLOUD-COST-SPIKE thresholds (default pct / amount, overrides [{scope, match, pct, amount}]). Admin only, audited."""
    _admin(user)
    r = (await db.execute(select(DetectionRules).where(DetectionRules.rule_id == "CLOUD-COST-SPIKE"))).scalars().first()
    if not r:
        raise HTTPException(404, "the CLOUD-COST-SPIKE rule is not installed yet — it appears after the detection engine's first sweep")
    p = dict(r.params or {})
    if body.default_pct is not None:
        p["pct"] = body.default_pct
    if body.default_amount is not None:
        p["amount"] = body.default_amount
    if body.overrides is not None:
        ov = []
        for o in body.overrides[:100]:
            if o.get("scope") not in ("account", "service", "tag") or not str(o.get("match") or "").strip():
                raise HTTPException(400, "each override needs scope (account | service | tag) and match")
            ov.append({"scope": o["scope"], "match": str(o["match"]).strip()[:120], "pct": float(o.get("pct") or p.get("pct", 30)), "amount": float(o.get("amount") or 0)})
        p["overrides"] = ov
    r.params, r.updated_by = p, _who(user)
    from detections.engine import invalidate_rules
    invalidate_rules()
    await audit(db, request, action="cloudmon.cost.thresholds", actor=user, target_type="detection_rule", target_id="CLOUD-COST-SPIKE", detail=p, commit=False)
    await db.commit()
    return standard_success_response(data={"default_pct": p.get("pct", 30), "default_amount": p.get("amount", 0), "overrides": p.get("overrides") or []}, message="thresholds saved")


# ── trends ───────────────────────────────────────────────────────────────────
RANGES = {"7d": (7, "1h"), "30d": (30, "6h"), "90d": (90, "1d"), "1y": (365, "1d"), "2y": (730, "1w")}


@cloudmon_router.get("/trends")
async def trends(range_: str = Query("90d", alias="range"), scope: Optional[int] = Query(None, description="account id"), group_by: str = Query("provider", pattern="^(provider|account|region)$"),
                 db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The Trends tab: tiles (spend growth %/month + 6-month projection, compute footprint now → 1 y, storage growth
    + date 90% of the quota is reached, peak-CPU slope + date it crosses 80%), charts with dashed forecast (monthly
    spend by group, resources over time from first/last seen, fleet CPU avg / p95) and the Insights list derived from
    the fits (each convertible into CLOUD-CAPACITY-FORECAST). Storage quota per account comes from config.storage_quota_tb."""
    if range_ not in RANGES:
        raise HTTPException(400, f"range must be one of {sorted(RANGES)}")
    days, step = RANGES[range_]
    n = _now()
    since = n - timedelta(days=days)
    names = await _acct_names(db)
    accts = {a.id: a for a in (await db.execute(select(CloudMonAccounts))).scalars().all()}

    def grp(aid, region=None):
        return accts[aid].provider if group_by == "provider" and aid in accts else names.get(aid, str(aid)) if group_by == "account" else (region or "?")

    # spend by month
    ycol, mcol = func.extract("year", CloudCosts.day).label("y"), func.extract("month", CloudCosts.day).label("m")
    rows = (await db.execute(select(CloudCosts.account_id, CloudCosts.region, ycol, mcol, func.sum(CloudCosts.amount), func.max(CloudCosts.currency))
                             .where(CloudCosts.day >= (since.date() - timedelta(days=31)).replace(day=1), *( [CloudCosts.account_id == scope] if scope else []))
                             .group_by(CloudCosts.account_id, CloudCosts.region, "y", "m"))).all()
    by_month: dict = {}
    currency = None
    for aid, reg, yy, mm, amt, cur in rows:
        ym = f"{int(yy):04d}-{int(mm):02d}"
        currency = currency or cur
        g = grp(aid, reg)
        by_month.setdefault(ym, {})
        by_month[ym][g] = by_month[ym].get(g, 0.0) + float(amt)
    spend = AN.month_series(by_month, n.date(), months=max(3, min(24, days // 30 + 1)), horizon=6)
    # cost driver: group with the largest increase across the last 3 months vs previous 3
    driver = None
    ms = spend["months"]
    if len(ms) >= 6:
        incs = {}
        for g, vals in spend["series"].items():
            a = sum(v or 0 for v in vals[-3:])
            b = sum(v or 0 for v in vals[-6:-3])
            incs[g] = a - b
        if incs:
            total_inc = sum(v for v in incs.values() if v > 0)
            g, v = max(incs.items(), key=lambda x: x[1])
            if v > 0:
                driver = (g, v / total_inc * 100 if total_inc else 100)
    # resources over time (from first_seen / gone_at), per type, weekly buckets
    res = (await db.execute(select(CloudResources).where(*( [CloudResources.account_id == scope] if scope else [])))).scalars().all()
    width = 7 if days > 60 else 1
    buckets = [since + timedelta(days=i * width) for i in range(days // width + 1)]
    counts = {t: [0] * len(buckets) for t in ("instance", "volume", "bucket", "db")}
    for r in res:
        if r.resource_type not in counts:
            continue
        fs = r.first_seen or n
        ge = r.gone_at
        for i, b in enumerate(buckets):
            if fs <= b and (ge is None or ge > b):
                counts[r.resource_type][i] += 1
    inst_fit = AN.linear_fit(list(range(len(buckets))), counts["instance"]) if any(counts["instance"]) else None
    inst_per_day = inst_fit[0] / width if inst_fit else None
    # fleet CPU avg / p95 per bucket
    b = _bucket(CloudMetrics.ts, step)
    cpu_rows = (await db.execute(select(b.label("b"), func.avg(CloudMetrics.value), func.percentile_cont(0.95).within_group(CloudMetrics.value))
                                 .where(CloudMetrics.metric == "cpu_percent", CloudMetrics.ts >= since, *( [CloudMetrics.account_id == scope] if scope else []))
                                 .group_by("b").order_by("b"))).all()
    cpu_b = [r[0] for r in cpu_rows]
    cpu_avg = [round(float(r[1]), 2) for r in cpu_rows]
    cpu_p95 = [round(float(r[2]), 2) if r[2] is not None else None for r in cpu_rows]
    p95_fit = AN.linear_fit(list(range(len(cpu_p95))), cpu_p95) if len(cpu_p95) >= 5 else None
    p95_per_day = p95_fit[0] * 86400 / STEPS[step] if p95_fit else None
    fb, fv, _ = AN.forecast_points(cpu_b, cpu_p95, max(2, len(cpu_b) // 4)) if cpu_b else ([], [], None)
    # per-instance daily peak CPU slope (top candidates)
    peak_rows = (await db.execute(select(CloudMetrics.resource_id, func.max(CloudMetrics.resource_name), func.date_trunc("day", CloudMetrics.ts).label("d"), func.max(CloudMetrics.value))
                                  .where(CloudMetrics.metric == "cpu_percent", CloudMetrics.ts >= n - timedelta(days=min(days, 90)), *( [CloudMetrics.account_id == scope] if scope else []))
                                  .group_by(CloudMetrics.resource_id, "d").order_by(CloudMetrics.resource_id, "d"))).all()
    per_inst: dict = {}
    for rid, nm, d, v in peak_rows:
        per_inst.setdefault(rid, {"name": nm or rid, "pts": []})["pts"].append(float(v))
    peaks = []
    for rid, x in per_inst.items():
        if len(x["pts"]) >= 7:
            fit = AN.linear_fit(list(range(len(x["pts"]))), x["pts"])
            if fit and fit[0] > 0:
                peaks.append({"resource_id": rid, "name": x["name"], "slope_per_day": fit[0], "last": x["pts"][-1], "threshold": 80})
    peaks.sort(key=lambda p: -p["slope_per_day"])
    # storage growth (sum of bucket sizes per day)
    st_rows = (await db.execute(select(func.date_trunc("day", CloudMetrics.ts).label("d"), func.sum(CloudMetrics.value))
                                .where(CloudMetrics.metric == "bucket_size_bytes", CloudMetrics.ts >= since, *( [CloudMetrics.account_id == scope] if scope else []))
                                .group_by("d").order_by("d"))).all()
    storage = None
    if len(st_rows) >= 3:
        fit = AN.linear_fit(list(range(len(st_rows))), [float(v) for _, v in st_rows])
        quota_tb = sum(float((a.config or {}).get("storage_quota_tb") or 0) for a in accts.values() if not scope or a.id == scope)
        storage = {"bytes": float(st_rows[-1][1]), "per_day": fit[0] if fit else None, "quota_bytes": quota_tb * 1024 ** 4 if quota_tb else None, "name": "object storage"}
    idle = (await _idle(db))["low_cpu"][:5]
    inst_now = counts["instance"][-1] if counts["instance"] else 0
    ins = AN.insights(at=n, cost_growth_pct=spend.get("growth_pct_per_month"), cost_driver=driver, storage=storage, cpu_peaks=peaks[:5], idle=idle,
                      instance_counts={"now": inst_now, "per_day": inst_per_day} if inst_per_day else None)
    tiles = {
        "spend": {"growth_pct_per_month": spend.get("growth_pct_per_month"), "now": spend["totals"][-1] if spend["totals"] else None,
                  "projected_6m": (sum(spend["forecast"][g][-1] for g in spend["forecast"]) if spend["forecast"] else None), "currency": currency},
        "footprint": {"now": inst_now, "in_1y": max(0, round(inst_now + inst_per_day * 365)) if inst_per_day is not None else None, "per_month": round(inst_per_day * 30, 2) if inst_per_day else None},
        "storage": {"bytes": storage["bytes"] if storage else None, "per_month_bytes": storage["per_day"] * 30 if storage and storage["per_day"] else None,
                    "quota_bytes": storage["quota_bytes"] if storage else None,
                    "quota_date": _iso(AN.cross_date(n, storage["per_day"], storage["bytes"], storage["quota_bytes"] * 0.9)) if storage and storage.get("quota_bytes") and storage.get("per_day") else None},
        "peak_cpu": {"slope_pts_per_month": round(p95_per_day * 30, 2) if p95_per_day else None, "top": peaks[0]["name"] if peaks else None,
                     "cross_date": _iso(AN.cross_date(n, peaks[0]["slope_per_day"], peaks[0]["last"], 80)) if peaks else None},
    }
    return standard_success_response(data={"range": range_, "group_by": group_by, "tiles": tiles, "spend": spend,
                                           "resources": {"buckets": [x.isoformat() for x in buckets], "series": counts, "width_days": width},
                                           "cpu": {"buckets": [x.isoformat() for x in cpu_b], "avg": cpu_avg, "p95": cpu_p95, "forecast_buckets": [x.isoformat() for x in fb],
                                                   "forecast_p95": [round(x, 2) for x in fv]},
                                           "insights": ins, "has_data": bool(rows or res or cpu_rows)}, message="trends")


# ── network use per account (v9.8.0) ─────────────────────────────────────────
NET_RANGES = {"24h": (24, "1h"), "7d": (168, "6h"), "30d": (720, "1d")}


def _bps(nbytes: float, seconds: float) -> Optional[float]:
    return round(float(nbytes) * 8.0 / seconds, 1) if seconds > 0 else None


@cloudmon_router.get("/network")
async def network(range_: str = Query("24h", alias="range"), account: Optional[int] = Query(None, description="account id"),
                  db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """v9.8.0: network use per cloud account (OCI tenancy, AWS account, Azure subscription, GCP project,
    Linode account) for `range` 24h | 7d | 30d. Per account: `in_bytes` / `out_bytes` - the bytes received
    and sent by all its instances' network interfaces (the stored 5-minute points of net_in_bytes /
    net_out_bytes, summed), the average and peak rate in bit/s (peak = the busiest bucket, with its time),
    the number of instances that reported, `lb_bytes` through its load balancers, and the five instances
    that moved most. `external` is the part to and from the Internet: from the flow logs when the account
    collects them (`source: flow_logs`: ingress = accepted flows from a public to a private address, egress
    = private to public), for Linode the interface counters themselves (`source: public_interface`: Linode
    reports its public IPv4 traffic), otherwise null with `source: none` - interface counters cannot tell
    Internet traffic from traffic inside the network. `totals` adds the accounts up; `series` is the same
    per time bucket (`buckets`, `in`, `out`, and `by_account`). `account` narrows it to one account.
    An account without stored network points is listed with zeros and `has_data: false`."""
    if range_ not in NET_RANGES:
        raise HTTPException(400, f"range must be one of {sorted(NET_RANGES)}")
    hours, step = NET_RANGES[range_]
    width = STEPS[step]
    n = _now()
    since = n - timedelta(hours=hours)
    accts = [a for a in (await db.execute(select(CloudMonAccounts).order_by(CloudMonAccounts.name))).scalars().all()
             if not account or a.id == account]
    ids = [a.id for a in accts]
    M = CloudMetrics
    base = [M.ts >= since, M.metric.in_(["net_in_bytes", "net_out_bytes"]), M.resource_type == "instance", M.account_id.in_(ids or [-1])]
    tot = {}
    for aid, metric, v, cnt, first in (await db.execute(select(M.account_id, M.metric, func.sum(M.value), func.count(func.distinct(M.resource_id)), func.min(M.ts))
                                                      .where(*base).group_by(M.account_id, M.metric))).all():
        t = tot.setdefault(aid, {"in": 0.0, "out": 0.0, "instances": 0, "first": None})
        t["in" if metric == "net_in_bytes" else "out"] = float(v or 0)
        t["instances"] = max(t["instances"], int(cnt or 0))
        t["first"] = min(x for x in (t["first"], first) if x is not None)
    b = _bucket(M.ts, step)
    by_b: dict = {}
    for bt, aid, metric, v in (await db.execute(select(b.label("b"), M.account_id, M.metric, func.sum(M.value)).where(*base)
                                                .group_by("b", M.account_id, M.metric).order_by("b"))).all():
        by_b.setdefault(bt, {}).setdefault(aid, {"in": 0.0, "out": 0.0})["in" if metric == "net_in_bytes" else "out"] = float(v or 0)
    buckets = sorted(by_b)
    tops: dict = {}
    for aid, rid, name, metric, v in (await db.execute(select(M.account_id, M.resource_id, func.max(M.resource_name), M.metric, func.sum(M.value))
                                                       .where(*base).group_by(M.account_id, M.resource_id, M.metric))).all():
        r = tops.setdefault(aid, {}).setdefault(rid, {"resource_id": rid, "name": name or rid, "in_bytes": 0.0, "out_bytes": 0.0})
        r["in_bytes" if metric == "net_in_bytes" else "out_bytes"] = float(v or 0)
        r["name"] = name or r["name"]
    lb = {aid: float(v or 0) for aid, v in (await db.execute(select(M.account_id, func.sum(M.value)).where(
        M.ts >= since, M.metric == "lb_bytes", M.account_id.in_(ids or [-1])).group_by(M.account_id))).all()}
    fl: dict = {}
    for aid, cls, v, c in (await db.execute(select(CloudFlows.account_id, CloudFlows.flow_class, func.sum(CloudFlows.bytes), func.count())
                                            .where(CloudFlows.ts >= since, CloudFlows.account_id.in_(ids or [-1]), CloudFlows.action == "ACCEPT")
                                            .group_by(CloudFlows.account_id, CloudFlows.flow_class))).all():
        f = fl.setdefault(aid, {"in": 0.0, "out": 0.0, "flows": 0})
        f["flows"] += int(c or 0)
        if cls == "north_south":
            f["in"] += float(v or 0)
        elif cls == "egress":
            f["out"] += float(v or 0)
    res_ids = {}
    for rid_pk, ext in (await db.execute(select(CloudResources.id, CloudResources.resource_id).where(CloudResources.account_id.in_(ids or [-1]),
                                                                                                  CloudResources.resource_type == "instance"))).all():
        res_ids[ext] = rid_pk
    rows = []
    for a in accts:
        t = tot.get(a.id) or {"in": 0.0, "out": 0.0, "instances": 0, "first": None}
        span = max((n - max(since, t["first"])).total_seconds(), width) if t["first"] else hours * 3600.0
        peak = {"in": 0.0, "out": 0.0, "at_in": None, "at_out": None}
        for bt in buckets:
            x = by_b[bt].get(a.id)
            if not x:
                continue
            for k in ("in", "out"):
                if x[k] > peak[k]:
                    peak[k], peak["at_" + k] = x[k], bt
        f = fl.get(a.id)
        if f and f["flows"]:
            ext = {"in_bytes": round(f["in"]), "out_bytes": round(f["out"]), "source": "flow_logs",
                   "note": "from the stored flow-log records (accepted flows between a public and a private address)"}
        elif a.provider == "linode":
            ext = {"in_bytes": round(t["in"]), "out_bytes": round(t["out"]), "source": "public_interface",
                   "note": "Linode reports the public IPv4 traffic of each instance"}
        else:
            ext = {"in_bytes": None, "out_bytes": None, "source": "none",
                   "note": "Interface counters include traffic inside the network. Switch on flow logs for this account "
                           "(Accounts -> the account -> flow logs) to see the Internet part."}
        top = sorted((tops.get(a.id) or {}).values(), key=lambda r: -(r["in_bytes"] + r["out_bytes"]))[:5]
        rows.append({"account_id": a.id, "name": a.name, "provider": a.provider, "provider_label": PROVIDER_LABEL.get(a.provider, a.provider),
                     "enabled": a.enabled, "has_data": bool(t["in"] or t["out"]), "instances": t["instances"],
                     "in_bytes": round(t["in"]), "out_bytes": round(t["out"]), "total_bytes": round(t["in"] + t["out"]),
                     "avg_in_bps": _bps(t["in"], span), "avg_out_bps": _bps(t["out"], span),
                     "peak_in_bps": _bps(peak["in"], width), "peak_out_bps": _bps(peak["out"], width),
                     "peak_in_at": _iso(peak["at_in"]), "peak_out_at": _iso(peak["at_out"]),
                     "lb_bytes": round(lb.get(a.id, 0.0)), "external": ext, "since": _iso(t["first"]),
                     "top": [{**r, "in_bytes": round(r["in_bytes"]), "out_bytes": round(r["out_bytes"]), "id": res_ids.get(r["resource_id"])} for r in top]})
    rows.sort(key=lambda r: -r["total_bytes"])
    ext_known = [r for r in rows if r["external"]["source"] != "none"]
    series = {"buckets": [_iso(x) for x in buckets], "in": [round(sum(v["in"] for v in by_b[x].values())) for x in buckets],
              "out": [round(sum(v["out"] for v in by_b[x].values())) for x in buckets],
              "by_account": {str(a.id): {"in": [round((by_b[x].get(a.id) or {}).get("in", 0)) for x in buckets],
                                         "out": [round((by_b[x].get(a.id) or {}).get("out", 0)) for x in buckets]} for a in accts if a.id in tot}}
    return standard_success_response(data={
        "range": range_, "step_seconds": width, "since": _iso(since), "accounts": rows,
        "totals": {"in_bytes": sum(r["in_bytes"] for r in rows), "out_bytes": sum(r["out_bytes"] for r in rows),
                   "lb_bytes": sum(r["lb_bytes"] for r in rows),
                   "external_in_bytes": sum(r["external"]["in_bytes"] or 0 for r in ext_known) if ext_known else None,
                   "external_out_bytes": sum(r["external"]["out_bytes"] or 0 for r in ext_known) if ext_known else None,
                   "external_accounts": len(ext_known), "accounts": len(rows)},
        "series": series, "has_data": any(r["has_data"] for r in rows)}, message="network use")


# ── flows ────────────────────────────────────────────────────────────────────
@cloudmon_router.get("/flows")
async def flows(account: Optional[int] = Query(None), network: Optional[str] = Query(None), at: Optional[str] = Query(None, description="ISO clock value (default now)"),
                window: int = Query(5, description="minutes: 1 | 5 | 15 | 60"), group_by: str = Query("service", pattern="^(service|subnet|instance|tag)$"), tag: Optional[str] = Query(None),
                show: str = Query("all", pattern="^(all|rejected|internet|big)$"), q: Optional[str] = Query(None, max_length=200), limit: int = Query(300, ge=1, le=5000),
                tz_offset: int = Query(0, ge=-840, le=840, description="the console's UTC offset in minutes (east positive) — the day profile is built on that local day"),
                db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Network flows at a clock value: the diagram (nodes grouped by service / subnet / instance / tag, edges = bytes in
    the window coloured by class), the flow table (filters, `q` matches src / dst / port / action), the drill-down-by-
    time list (reject bursts, unexpected egress, CLOUD-* alerts and large transfers in the window) and the day's
    activity profile per minute (bytes, rejects) that the slider draws. `at` is shared with Identity, WAF and APM
    drill-downs through ?at=. Networks seen are listed for the picker."""
    if window not in (1, 5, 15, 60):
        raise HTTPException(400, "window must be 1, 5, 15 or 60 minutes")
    n = _now()
    at_dt = CO.parse_ts(at) or n
    start, end = at_dt, at_dt + timedelta(minutes=window)
    conds = [CloudFlows.ts >= start, CloudFlows.ts < end]
    if account:
        conds.append(CloudFlows.account_id == account)
    if network:
        conds.append(CloudFlows.network == network)
    if show == "rejected":
        conds.append(CloudFlows.action == "REJECT")
    elif show == "internet":
        conds.append(CloudFlows.flow_class.in_(["north_south", "egress"]))
    elif show == "big":
        conds.append(CloudFlows.bytes >= 1024 ** 3)
    if q:
        like = f"%{q.strip()}%"
        conds.append(or_(CloudFlows.src_ip.ilike(like), CloudFlows.dst_ip.ilike(like), cast(CloudFlows.dst_port, String).ilike(like), CloudFlows.action.ilike(like),
                         CloudFlows.src_resource.ilike(like), CloudFlows.dst_resource.ilike(like)))
    rows = (await db.execute(select(CloudFlows).where(*conds).order_by(CloudFlows.bytes.desc()).limit(limit))).scalars().all()
    res = {r.resource_id: r for r in (await db.execute(select(CloudResources).where(*( [CloudResources.account_id == account] if account else [])))).scalars().all()}

    def node_of(ip, rid):
        r = res.get(rid or "")
        if r is None:
            return ("internet" if not CO._ip_in(ip, ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]) else f"ip:{ip}"), ("Internet" if not CO._ip_in(ip, ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]) else ip)
        if group_by == "instance":
            return f"res:{rid}", r.name or rid
        if group_by == "subnet":
            s = (r.attributes or {}).get("subnet") or r.region or "?"
            return f"subnet:{s}", f"subnet {s[-18:]}"
        if group_by == "tag":
            v = (r.tags or {}).get(tag or "app") or "(untagged)"
            return f"tag:{v}", f"{tag or 'app'}={v}"
        if r.resource_type in ("db", "cache", "queue", "lb", "k8s", "function", "bucket"):
            return f"res:{rid}", r.name or rid
        app = (r.tags or {}).get("app") or (r.tags or {}).get("Name") or r.name or rid
        return f"svc:{app}", app

    nodes: dict = {}
    edges: dict = {}
    table = []
    for f in rows:
        sk, sl = node_of(f.src_ip, f.src_resource)
        dk, dl = node_of(f.dst_ip, f.dst_resource)
        if f.action == "REJECT":
            dk, dl = "rejected", "rejected at security list / NSG"
        for k, l, rid in ((sk, sl, f.src_resource), (dk, dl, f.dst_resource)):
            nd = nodes.setdefault(k, {"id": k, "label": l, "bytes": 0, "flows": 0, "resource_id": rid if k.startswith("res:") else None,
                                      "resource_row_id": res[rid].id if rid in res and k.startswith("res:") else None, "ips": set()})
            nd["bytes"] += int(f.bytes or 0)
            nd["flows"] += 1
        nodes[sk]["ips"].add(f.src_ip)
        e = edges.setdefault((sk, dk, f.flow_class), {"source": sk, "target": dk, "class": f.flow_class, "bytes": 0, "flows": 0, "unexpected": False, "ports": set()})
        e["bytes"] += int(f.bytes or 0)
        e["flows"] += 1
        e["unexpected"] = e["unexpected"] or bool(f.unexpected)
        if f.dst_port:
            e["ports"].add(int(f.dst_port))
        table.append({"id": f.id, "at": _iso(f.ts), "src": f.src_ip, "src_name": res[f.src_resource].name if f.src_resource in res else None, "src_row_id": res[f.src_resource].id if f.src_resource in res else None,
                      "dst": f.dst_ip, "dst_name": res[f.dst_resource].name if f.dst_resource in res else None, "dst_row_id": res[f.dst_resource].id if f.dst_resource in res else None,
                      "port": f.dst_port, "protocol": f.protocol, "bytes": f.bytes, "packets": f.packets, "action": f.action, "class": f.flow_class, "unexpected": f.unexpected, "source": f.source})
    for nd in nodes.values():
        nd["ips"] = sorted(x for x in nd["ips"] if x)[:5]
    for e in edges.values():
        e["ports"] = sorted(e["ports"])[:8]
    # drill-down by time: bursts within the window
    timeline = []
    rej = [f for f in rows if f.action == "REJECT"]
    if rej:
        by_src: dict = {}
        for f in rej:
            by_src[f.src_ip] = by_src.get(f.src_ip, 0) + 1
        src, cnt = max(by_src.items(), key=lambda x: x[1])
        ports = sorted({f.dst_port for f in rej if f.src_ip == src and f.dst_port})[:5]
        timeline.append({"at": _iso(start), "kind": "reject", "tone": "bad", "text": f"Reject burst: {len(rej)} rejected flows, {cnt} from {src} on {', '.join(map(str, ports))}", "ip": src, "link": "threat"})
    for f in [x for x in rows if x.unexpected][:5]:
        nm = res[f.src_resource].name if f.src_resource in res else f.src_ip
        timeline.append({"at": _iso(f.ts), "kind": "unexpected", "tone": "warn", "text": f"Unexpected egress: {nm} → {f.dst_ip}:{f.dst_port} — first time ever for this resource", "ip": f.dst_ip, "link": "threat",
                         "resource_row_id": res[f.src_resource].id if f.src_resource in res else None})
    for a in (await db.execute(select(SecurityAlerts).where(SecurityAlerts.last_seen >= start - timedelta(minutes=window), SecurityAlerts.first_seen <= end).order_by(SecurityAlerts.last_seen.desc()).limit(10))).scalars().all():
        timeline.append({"at": _iso(a.last_seen), "kind": "alert", "tone": "bad" if (a.severity or 0) >= 4 else "warn", "text": f"{a.rule_id} — {(a.detail or '')[:140]}", "alert_id": a.id,
                         "link": "identity" if a.rule_id.startswith(("AD-", "PAM-", "AUTH-")) else "waf" if a.rule_id.startswith("WAF-") else "apm" if a.rule_id.startswith("APM-") else "alert"})
    big = [f for f in rows if (f.bytes or 0) >= 512 * 1024 ** 2][:3]
    for f in big:
        timeline.append({"at": _iso(f.ts), "kind": "transfer", "tone": "info", "text": f"{f.bytes / 1024 ** 3:.1f} GB {res[f.src_resource].name if f.src_resource in res else f.src_ip} → {res[f.dst_resource].name if f.dst_resource in res else f.dst_ip}:{f.dst_port}"})
    timeline.sort(key=lambda x: x["at"] or "", reverse=True)
    # day profile per minute (bytes + rejects) for the slider, on the console's local day
    off = timedelta(minutes=tz_offset)
    day0 = (at_dt + off).replace(hour=0, minute=0, second=0, microsecond=0) - off
    prof = (await db.execute(select(func.date_trunc("minute", CloudFlows.ts).label("m"), func.sum(CloudFlows.bytes), func.sum(case((CloudFlows.action == "REJECT", 1), else_=0)))
                             .where(CloudFlows.ts >= day0, CloudFlows.ts < day0 + timedelta(days=1), *( [CloudFlows.account_id == account] if account else []))
                             .group_by("m").order_by("m"))).all()
    profile = [{"minute": int((m - day0).total_seconds() // 60), "bytes": int(b or 0), "rejects": int(r or 0)} for m, b, r in prof]
    nets = [{"network": nw, "account_id": aid, "flows": int(c)} for nw, aid, c in (await db.execute(select(CloudFlows.network, CloudFlows.account_id, func.count())
                                                                                                    .where(CloudFlows.ts >= n - timedelta(days=7)).group_by(CloudFlows.network, CloudFlows.account_id))).all()]
    dcol = func.date_trunc("day", CloudFlows.ts + off).label("d")
    days = [(d.replace(tzinfo=None)).date().isoformat() for (d,) in (await db.execute(select(dcol).group_by("d").order_by(text("d DESC")).limit(31))).all()]
    return standard_success_response(data={"at": at_dt.isoformat(), "window": window, "nodes": list(nodes.values()), "edges": list(edges.values()), "flows": table, "timeline": timeline,
                                           "profile": profile, "day": (day0 + off).date().isoformat(), "networks": nets, "days": days, "has_data": bool(rows or prof or nets),
                                           "legend": {"north_south": "north-south (internet)", "app_db": "app → database", "cache_queue": "cache / queue", "rejected": "rejected",
                                                      "egress": "egress", "internal": "internal"}}, message="flows")


@cloudmon_router.get("/flows/export.csv")
async def flows_export(account: Optional[int] = Query(None), at: Optional[str] = Query(None), window: int = Query(5), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The flow table of the window as CSV."""
    at_dt = CO.parse_ts(at) or _now()
    rows = (await db.execute(select(CloudFlows).where(CloudFlows.ts >= at_dt, CloudFlows.ts < at_dt + timedelta(minutes=window), *( [CloudFlows.account_id == account] if account else []))
                             .order_by(CloudFlows.ts).limit(20000))).scalars().all()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["time", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "bytes", "packets", "action", "class", "unexpected", "src_resource", "dst_resource", "source"])
    for f in rows:
        w.writerow([_iso(f.ts), f.src_ip, f.dst_ip, f.src_port, f.dst_port, f.protocol, f.bytes, f.packets, f.action, f.flow_class, f.unexpected, f.src_resource, f.dst_resource, f.source])
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="cloud-flows.csv"'})
