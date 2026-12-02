"""Entra ID connectors (v9.1.1): credentials, Test, scheduled sync into entra_signins / entra_audit /
entra_inventory, diff between syncs, rules.

A connector is one Microsoft Entra app registration (tenant id + client id + client secret; the secret
is Fernet-encrypted with CRED_ENC_KEY and never returned). `config`: sync_minutes (default 10),
signin_hours (how far back the first sync reads, default 24), graph_url / login_url for sovereign
clouds. Every sync:
  1. sign-ins since the last sync (minus a 10-minute overlap; duplicates are ignored by the unique
     constraint connector + Graph id + time)
  2. directory audits the same way
  3. inventory: directory roles with members (+ PIM eligible when readable), risky users, risk detections
     of the last 7 days, Conditional Access policies (when readable), MFA registration of the role members
     (when readable) → one entra_inventory row with the diff against the previous one
  4. the ENTRA-* rules (detections/identity_checks.on_entra_sync)
"""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from typing import Optional

import httpx
from sqlalchemy import select, func, desc
from sqlalchemy.dialects.postgresql import insert as pg_insert

from identity.graph import GraphClient, GraphError, PERMISSIONS, parse_dt
from models.identity_model import EntraConnectors, EntraSignins, EntraAudit, EntraInventory
from utils.crypto import decrypt

DEFAULT_SYNC_MINUTES = 10
DEFAULT_SIGNIN_HOURS = 24
OVERLAP = timedelta(minutes=10)
RISK_DAYS = 7
MAX_RAW = 40


def clean_creds(creds: dict, existing: Optional[dict] = None) -> dict:
    out = dict(existing or {})
    for k in ("client_id", "client_secret"):
        v = (creds or {}).get(k)
        if v is not None and str(v).strip():
            out[k] = str(v).strip()
    missing = [k for k in ("client_id", "client_secret") if not out.get(k)]
    if missing:
        raise ValueError(f"missing credential: {', '.join(missing)}")
    return out


def clean_config(cfg: dict, existing: Optional[dict] = None) -> dict:
    out = dict(existing or {})
    cfg = cfg or {}
    if "sync_minutes" in cfg:
        try:
            out["sync_minutes"] = max(2, min(1440, int(cfg["sync_minutes"])))
        except (TypeError, ValueError):
            raise ValueError("sync_minutes must be a number of minutes (2–1440)")
    if "signin_hours" in cfg:
        try:
            out["signin_hours"] = max(1, min(720, int(cfg["signin_hours"])))
        except (TypeError, ValueError):
            raise ValueError("signin_hours must be a number of hours (1–720)")
    for k in ("graph_url", "login_url"):
        if k in cfg:
            v = str(cfg[k] or "").strip()
            if v and not v.startswith("https://"):
                raise ValueError(f"{k} must start with https://")
            if v:
                out[k] = v.rstrip("/")
            else:
                out.pop(k, None)
    out.setdefault("sync_minutes", DEFAULT_SYNC_MINUTES)
    out.setdefault("signin_hours", DEFAULT_SIGNIN_HOURS)
    return out


def creds_of(row: EntraConnectors) -> dict:
    try:
        return json.loads(decrypt(row.credentials_enc) or "{}") if row.credentials_enc else {}
    except Exception:                                              # noqa: BLE001
        return {}


def make_client(row: EntraConnectors, client: Optional[httpx.AsyncClient] = None) -> GraphClient:
    c = creds_of(row)
    cfg = row.config or {}
    return GraphClient(row.tenant_id, c.get("client_id", ""), c.get("client_secret", ""), client=client,
                       graph_url=cfg.get("graph_url") or "https://graph.microsoft.com/v1.0", login_url=cfg.get("login_url") or "https://login.microsoftonline.com")


def row_out(r: EntraConnectors, counts: Optional[dict] = None) -> dict:
    counts = counts or {}
    if not r.enabled:
        state = "off"
    elif r.error:
        state = "error"
    elif r.last_test_ok is False and not (r.last_sync and r.last_test and r.last_sync > r.last_test):   # a later successful sync supersedes a failed test
        state = "error"
    elif r.last_sync is None:
        state = "warn"
    else:
        state = "ok"
    return {"id": r.id, "name": r.name, "tenant_id": r.tenant_id, "tenant_domain": r.tenant_domain, "config": r.config or {},
            "credential_hint": r.credential_hint, "enabled": r.enabled, "state": state,
            "last_test": r.last_test.isoformat() if r.last_test else None, "last_test_ok": r.last_test_ok, "last_test_detail": r.last_test_detail,
            "last_sync": r.last_sync.isoformat() if r.last_sync else None, "last_sync_count": r.last_sync_count, "error": r.error,
            "signins": counts.get("signins", 0), "audits": counts.get("audits", 0), "created_by": r.created_by,
            "created_at": r.created_at.isoformat() if r.created_at else None, "permissions": PERMISSIONS}


async def enabled_rows(db) -> list[EntraConnectors]:
    return (await db.execute(select(EntraConnectors).where(EntraConnectors.enabled.is_(True)).order_by(EntraConnectors.id))).scalars().all()


async def counts(db) -> dict[int, dict]:
    out: dict[int, dict] = {}
    for cid, n in (await db.execute(select(EntraSignins.connector_id, func.count()).group_by(EntraSignins.connector_id))).all():
        out.setdefault(cid, {})["signins"] = n
    for cid, n in (await db.execute(select(EntraAudit.connector_id, func.count()).group_by(EntraAudit.connector_id))).all():
        out.setdefault(cid, {})["audits"] = n
    return out


# ── test ──────────────────────────────────────────────────────────────────
async def test_row(row: EntraConnectors, client: Optional[httpx.AsyncClient] = None) -> dict:
    """Authenticate and touch every permission: {ok, tenant, domains, permissions: {name: ok | error text}}."""
    g = make_client(row, client)
    detail: dict = {"permissions": {}}
    try:
        org = await g.organization()
        detail.update({"tenant": org.get("name"), "domains": org.get("domains"), "default_domain": org.get("default_domain")})
        detail["permissions"]["Directory.Read.All"] = "ok"
    except GraphError as e:
        detail["permissions"]["Directory.Read.All"] = str(e)
        if e.status in (400, 401) or "token" in str(e).lower():
            await g.close()
            return {"ok": False, "error": str(e), **detail}
    checks = [("AuditLog.Read.All", lambda: g.get("auditLogs/signIns", {"$top": 1}, "sign-in logs")),
              ("IdentityRiskEvent.Read.All", lambda: g.get("identityProtection/riskDetections", {"$top": 1}, "risk detections")),
              ("IdentityRiskyUser.Read.All", lambda: g.get("identityProtection/riskyUsers", {"$top": 1}, "risky users")),
              ("Policy.Read.All", lambda: g.get("identity/conditionalAccess/policies", {"$top": 1}, "Conditional Access policies")),
              ("RoleManagement.Read.Directory", lambda: g.get("roleManagement/directory/roleEligibilitySchedules", {"$top": 1}, "PIM eligible"))]
    for name, fn in checks:
        try:
            await fn()
            detail["permissions"][name] = "ok"
        except GraphError as e:
            detail["permissions"][name] = str(e)
    await g.close()
    required = [p["permission"] for p in PERMISSIONS if p["required"]]
    bad = [p for p in required if detail["permissions"].get(p) != "ok"]
    detail["requests"] = g.stats["requests"]
    if bad:
        return {"ok": False, "error": f"missing or unconsented permissions: {', '.join(bad)} — {detail['permissions'][bad[0]]}", **detail}
    return {"ok": True, **detail}


# ── sync ──────────────────────────────────────────────────────────────────
def signin_row(cid: int, s: dict) -> Optional[dict]:
    from detections.identity_checks import is_legacy_client
    ts = parse_dt(s.get("createdDateTime"))
    if not ts or not s.get("id"):
        return None
    st = s.get("status") or {}
    try:
        code = int(st.get("errorCode") or 0)
    except (TypeError, ValueError):
        code = 0
    loc = s.get("location") or {}
    risk_events = s.get("riskEventTypes_v2") or s.get("riskEventTypes") or []
    raw = {k: s.get(k) for k in list(s)[:MAX_RAW] if k not in ("appliedConditionalAccessPolicies", "authenticationDetails", "authenticationProcessingDetails")}
    return {"connector_id": cid, "graph_id": str(s["id"])[:64], "ts": ts, "user_principal_name": (s.get("userPrincipalName") or None),
            "user_display_name": s.get("userDisplayName"), "user_id": s.get("userId"), "app": (s.get("appDisplayName") or None),
            "client_app": s.get("clientAppUsed"), "ip": s.get("ipAddress"), "city": loc.get("city"), "country": loc.get("countryOrRegion"),
            "status_code": code, "failure_reason": st.get("failureReason") if code else None, "success": code == 0,
            "interactive": s.get("isInteractive"), "risk_level": s.get("riskLevelDuringSignIn"), "risk_state": s.get("riskState"),
            "risk_events": [x for x in risk_events if x and x != "none"], "conditional_access": s.get("conditionalAccessStatus"),
            "legacy_auth": is_legacy_client(s.get("clientAppUsed")), "raw": raw}


def audit_row(cid: int, a: dict) -> Optional[dict]:
    ts = parse_dt(a.get("activityDateTime"))
    if not ts or not a.get("id"):
        return None
    ib = a.get("initiatedBy") or {}
    who = ((ib.get("user") or {}).get("userPrincipalName") or (ib.get("user") or {}).get("displayName")
           or (ib.get("app") or {}).get("displayName") or (ib.get("app") or {}).get("servicePrincipalName"))
    targets = [{"displayName": t.get("displayName"), "userPrincipalName": t.get("userPrincipalName"), "type": t.get("type"),
                "modified": [{"name": m.get("displayName"), "old": str(m.get("oldValue") or "")[:200], "new": str(m.get("newValue") or "")[:200]}
                             for m in (t.get("modifiedProperties") or [])[:12]]} for t in (a.get("targetResources") or [])[:10]]
    return {"connector_id": cid, "graph_id": str(a["id"])[:64], "ts": ts, "activity": (a.get("activityDisplayName") or "")[:255],
            "category": (a.get("category") or "")[:64], "result": (a.get("result") or "")[:32], "initiated_by": (who or "")[:255] or None,
            "targets": targets, "service": (a.get("loggedByService") or "")[:64],
            "raw": {k: a.get(k) for k in ("operationType", "correlationId", "resultReason") if a.get(k)}}


def inventory_diff(prev: Optional[EntraInventory], roles: list[dict], risky: list[dict], ca: list[dict]) -> dict:
    if prev is None:
        return {"first": True}
    out: dict = {"roles": {}, "risky_users": {}, "ca_policies": {}}
    po = {r.get("name"): {(m.get("upn") or m.get("name") or m.get("id") or "").lower() for m in r.get("members") or []} for r in (prev.roles or [])}
    pn = {r.get("name"): {(m.get("upn") or m.get("name") or m.get("id") or "").lower() for m in r.get("members") or []} for r in roles}
    for name in sorted(set(po) | set(pn)):
        a, b = po.get(name, set()), pn.get(name, set())
        if b - a or a - b:
            out["roles"][name] = {"added": sorted(b - a), "removed": sorted(a - b)}
    ro = {(u.get("userPrincipalName") or "").lower() for u in (prev.risky_users or [])}
    rn = {(u.get("userPrincipalName") or "").lower() for u in risky}
    out["risky_users"] = {"added": sorted(rn - ro), "removed": sorted(ro - rn)}
    co = {p.get("name"): (p.get("state"), p.get("modified")) for p in (prev.ca_policies or [])}
    cn = {p.get("name"): (p.get("state"), p.get("modified")) for p in ca}
    out["ca_policies"] = {"added": sorted(set(cn) - set(co)), "removed": sorted(set(co) - set(cn)),
                          "changed": sorted(n for n in cn if n in co and cn[n] != co[n])}
    out["changed"] = bool(out["roles"] or out["risky_users"]["added"] or out["ca_policies"]["added"] or out["ca_policies"]["removed"] or out["ca_policies"]["changed"])
    return out


async def sync_row(db, row: EntraConnectors, client: Optional[httpx.AsyncClient] = None, now: Optional[datetime] = None) -> dict:
    """One sync of a connector. Records last_sync / error on the row (committed by the caller)."""
    now = now or datetime.now(timezone.utc)
    cfg = row.config or {}
    g = make_client(row, client)
    errors: dict = {}
    res = {"signins": 0, "new_signins": 0, "audits": 0, "new_audits": 0, "alerts": 0, "errors": errors}
    try:
        since = (row.last_sync - OVERLAP) if row.last_sync else now - timedelta(hours=int(cfg.get("signin_hours") or DEFAULT_SIGNIN_HOURS))
        # 1. sign-ins
        new_signins: list[dict] = []
        try:
            rows = [r for r in (signin_row(row.id, s) for s in await g.signins(since)) if r]
            res["signins"] = len(rows)
            new_signins = await _insert_new(db, EntraSignins, rows, "uq_entra_signins")
            res["new_signins"] = len(new_signins)
        except GraphError as e:
            errors["signins"] = str(e)
        # 2. audits
        new_audit: list[dict] = []
        try:
            rows = [r for r in (audit_row(row.id, a) for a in await g.directory_audits(since)) if r]
            res["audits"] = len(rows)
            new_audit = await _insert_new(db, EntraAudit, rows, "uq_entra_audit")
            res["new_audits"] = len(new_audit)
        except GraphError as e:
            errors["audits"] = str(e)
        # 3. inventory
        roles: list[dict] = []
        risky: list[dict] = []
        detections: list[dict] = []
        ca: list[dict] = []
        eligible: list[dict] = []
        mfa: dict = {}
        try:
            roles = await g.directory_roles()
        except GraphError as e:
            errors["roles"] = str(e)
        try:
            eligible = await g.pim_eligible()
        except GraphError as e:
            errors["pim"] = str(e)
        try:
            risky = [{k: u.get(k) for k in ("id", "userPrincipalName", "userDisplayName", "riskLevel", "riskState", "riskDetail", "riskLastUpdatedDateTime", "isProcessing")}
                     for u in await g.risky_users()]
        except GraphError as e:
            errors["risky_users"] = str(e)
        try:
            detections = [{k: d.get(k) for k in ("id", "riskEventType", "riskLevel", "riskState", "riskDetail", "userPrincipalName", "userDisplayName",
                                                  "ipAddress", "location", "activityDateTime", "detectedDateTime", "activity", "source")}
                          for d in await g.risk_detections(now - timedelta(days=RISK_DAYS))]
        except GraphError as e:
            errors["risk_detections"] = str(e)
        try:
            ca = await g.ca_policies()
        except GraphError as e:
            errors["ca_policies"] = str(e)
        try:
            mfa = await g.mfa_registration()
        except GraphError as e:
            errors["mfa"] = str(e)
        if mfa:
            for r in roles:
                for m in r.get("members") or []:
                    info = mfa.get((m.get("upn") or "").lower())
                    if info:
                        m["mfa_registered"] = info.get("mfa_registered")
                        m["mfa_capable"] = info.get("mfa_capable")
        for r in roles:
            r["eligible"] = [e["principal"] for e in eligible if (e.get("role") or "").lower() == (r.get("name") or "").lower()]
        if not row.tenant_domain:
            try:
                org = await g.organization()
                row.tenant_domain = org.get("default_domain") or (org.get("domains") or [None])[0]
            except GraphError:
                pass
        prev = (await db.execute(select(EntraInventory).where(EntraInventory.connector_id == row.id).order_by(desc(EntraInventory.taken_at)).limit(1))).scalars().first()
        diff = inventory_diff(prev, roles, risky, ca)
        if prev:
            diff["previous_at"] = prev.taken_at.isoformat()
        ga = next((r for r in roles if (r.get("name") or "").lower() in ("global administrator", "company administrator")), None)
        summary = {"roles": len(roles), "role_members": sum(len(r.get("members") or []) for r in roles),
                   "global_admins": len((ga or {}).get("members") or []),
                   "global_admins_without_mfa": sum(1 for m in (ga or {}).get("members") or [] if m.get("mfa_registered") is False),
                   "mfa_readable": bool(mfa), "pim_eligible": len(eligible), "risky_users": len(risky), "risk_detections": len(detections),
                   "risk_by_type": _count(detections, "riskEventType"), "ca_policies": len(ca),
                   "ca_enabled": sum(1 for p in ca if p.get("state") == "enabled"), "signins_window_hours": int((now - since).total_seconds() // 3600),
                   "requests": g.stats["requests"], "retries": g.stats["retries"]}
        inv = EntraInventory(connector_id=row.id, taken_at=now, summary=summary, roles=roles, risky_users=risky, risk_detections=detections,
                             ca_policies=ca, errors=errors, diff=diff)
        db.add(inv)
        await db.flush()
        # 4. rules
        try:
            from detections.engine import load_rules
            from detections.identity_checks import on_entra_sync
            rules = await load_rules(db)
            res["alerts"] = await on_entra_sync(db, rules, row, new_signins, new_audit, {"risk_detections": detections}, diff)
        except Exception as e:                                     # noqa: BLE001
            errors["rules"] = str(e)[:200]
        row.last_sync = now
        row.last_sync_count = res["new_signins"] + res["new_audits"]
        req = [p["permission"] for p in PERMISSIONS if p["required"]]
        hard = [k for k in ("signins", "audits", "roles", "risk_detections") if k in errors]
        row.error = ("; ".join(f"{k}: {errors[k][:160]}" for k in hard) if hard else None)
        res["summary"] = summary
        res["diff"] = diff
        return res
    except GraphError as e:
        row.error = str(e)[:1000]
        raise
    finally:
        await g.close()


def _count(items: list[dict], key: str) -> dict:
    out: dict = {}
    for it in items:
        k = it.get(key) or "unknown"
        out[k] = out.get(k, 0) + 1
    return out


async def _insert_new(db, model, rows: list[dict], constraint: str) -> list[dict]:
    """Insert rows ignoring duplicates (unique constraint); returns the rows that were actually new."""
    if not rows:
        return []
    new = []
    for i in range(0, len(rows), 500):
        chunk = rows[i:i + 500]
        stmt = pg_insert(model).values(chunk).on_conflict_do_nothing(constraint=constraint).returning(model.graph_id)
        got = {gid for (gid,) in (await db.execute(stmt)).all()}
        new.extend(r for r in chunk if r["graph_id"] in got)
    return new


async def run() -> None:
    """Background loop: sync every enabled connector on its own interval."""
    from db.db import get_async_session
    await asyncio.sleep(25)
    while True:
        try:
            async with get_async_session() as db:
                rows = await enabled_rows(db)
                now = datetime.now(timezone.utc)
                for row in rows:
                    every = int((row.config or {}).get("sync_minutes") or DEFAULT_SYNC_MINUTES)
                    if row.last_sync and now - row.last_sync < timedelta(minutes=every):
                        continue
                    try:
                        res = await sync_row(db, row)
                        await db.commit()
                        if res.get("new_signins") or res.get("new_audits") or res.get("alerts"):
                            print(f"[entra] {row.name}: {res['new_signins']} new sign-in(s), {res['new_audits']} new audit(s), {res['alerts']} alert(s)")
                    except Exception as e:                         # noqa: BLE001
                        print(f"[entra] sync {row.name} failed: {e}")
                        try:
                            await db.commit()                      # keep the error on the row
                        except Exception:                          # noqa: BLE001
                            await db.rollback()
        except asyncio.CancelledError:
            raise
        except Exception as e:                                     # noqa: BLE001
            print(f"[entra] loop error: {e}")
        await asyncio.sleep(60)


async def integrations_section(db) -> dict:
    """Administration → Integrations: one item per Entra connector."""
    from api.v1.integrations_api import _section
    rows = (await db.execute(select(EntraConnectors).order_by(EntraConnectors.name))).scalars().all()
    cnt = await counts(db)
    items = []
    for r in rows:
        o = row_out(r, cnt.get(r.id))
        detail = (o["error"] if o["state"] == "error" else "disabled" if not r.enabled else
                  f"synced {o['last_sync'][:16].replace('T', ' ')} UTC, {o['signins']} sign-ins" if r.last_sync else "never synced — press Test / Sync")
        items.append({"name": r.name, "kind": "entra", "target": r.tenant_domain or r.tenant_id, "state": o["state"], "detail": detail, "last_seen": o["last_sync"]})
    return _section("identity", "Identity — Entra ID", "/app/identity?tab=entra", items,
                    empty_hint="No Entra ID connector. Monitoring → Identity → Entra ID → Add connector: tenant id, the app registration's client id and "
                               "secret with AuditLog.Read.All, Directory.Read.All and IdentityRiskEvent.Read.All (application permissions, admin consent).")
