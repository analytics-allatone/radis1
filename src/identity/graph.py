"""Microsoft Graph client for Entra ID monitoring (v9.1.1).

Verified against Microsoft's published reference (fetched 2026-11, learn.microsoft.com/graph/api/…):
  * List signIns            GET /v1.0/auditLogs/signIns?$filter=createdDateTime ge <iso>&$top=1000
                            application permission AuditLog.Read.All; fields createdDateTime, userPrincipalName,
                            userDisplayName, userId, appDisplayName, clientAppUsed, ipAddress, location{city,
                            state, countryOrRegion}, status{errorCode, failureReason}, riskLevelDuringSignIn,
                            riskState, riskEventTypes_v2, conditionalAccessStatus, isInteractive. Newest first,
                            page size max 1000, follow @odata.nextLink unchanged until absent. Microsoft asks for a
                            time-range $filter to avoid timeouts.  (signin-list)
  * List directoryAudits    GET /v1.0/auditLogs/directoryAudits?$filter=activityDateTime ge <iso>
                            AuditLog.Read.All; fields activityDisplayName, category, result, initiatedBy.user.
                            userPrincipalName / initiatedBy.app.displayName, targetResources[{displayName,
                            userPrincipalName, type, modifiedProperties}], activityDateTime, loggedByService.
                            (directoryaudit-list)
  * List riskDetections     GET /v1.0/identityProtection/riskDetections?$filter=detectedDateTime ge <iso>
                            IdentityRiskEvent.Read.All; riskEventType (impossibleTravel, unlikelyTravel,
                            anonymizedIPAddress, passwordSpray, leakedCredentials, unfamiliarFeatures, newCountry …),
                            riskLevel, riskState, userPrincipalName, ipAddress, location, activityDateTime,
                            detectedDateTime.  (resources/riskdetection)
  * List riskyUsers         GET /v1.0/identityProtection/riskyUsers   IdentityRiskyUser.Read.All
  * Directory roles         GET /v1.0/directoryRoles  and  GET /v1.0/directoryRoles/{id}/members
                            Directory.Read.All (RoleManagement.Read.Directory also works)
  * PIM eligible            GET /v1.0/roleManagement/directory/roleEligibilitySchedules?$expand=principal
                            RoleManagement.Read.Directory — optional: a 403 is reported, not fatal
  * Conditional Access      GET /v1.0/identity/conditionalAccess/policies   Policy.Read.All — optional
  * MFA registration        GET /v1.0/reports/authenticationMethods/userRegistrationDetails
                            AuditLog.Read.All + Entra ID P1/P2 — optional (401/403/402 → "not readable")
  * Organization            GET /v1.0/organization   (verifiedDomains, displayName) — the Test call

Auth: OAuth2 client credentials, POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token with
scope https://graph.microsoft.com/.default (same flow as av/mde.py). Throttling: Graph answers 429 (and
503/504) with Retry-After; the client waits that long (capped) and retries up to MAX_RETRIES times.
Paging follows @odata.nextLink. Nothing here is verified against a live tenant in the sandbox: the
request/response shapes follow the pages above and are exercised against httpx.MockTransport in
src/tests/test_identity_api.py.
"""
from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Any, Optional

import httpx

GRAPH = "https://graph.microsoft.com/v1.0"
LOGIN = "https://login.microsoftonline.com"
MAX_RETRIES = 5
MAX_RETRY_WAIT = 60.0
MAX_PAGES = 200

# what the connector needs and what each permission unlocks (shown in the console and documented for the customer)
PERMISSIONS = [
    {"permission": "AuditLog.Read.All", "type": "Application", "required": True, "for": "sign-in logs, directory audit logs, MFA registration report"},
    {"permission": "Directory.Read.All", "type": "Application", "required": True, "for": "organization, directory roles and their members, users"},
    {"permission": "IdentityRiskEvent.Read.All", "type": "Application", "required": True, "for": "risk detections (impossible travel, anonymous IP, password spray …)"},
    {"permission": "IdentityRiskyUser.Read.All", "type": "Application", "required": False, "for": "risky users list"},
    {"permission": "Policy.Read.All", "type": "Application", "required": False, "for": "Conditional Access policies (ENTRA-CA-POLICY-CHANGE between syncs)"},
    {"permission": "RoleManagement.Read.Directory", "type": "Application", "required": False, "for": "PIM eligible role assignments"},
]


class GraphError(Exception):
    def __init__(self, message: str, status: Optional[int] = None, code: Optional[str] = None):
        super().__init__(message)
        self.status = status
        self.code = code


class GraphClient:
    def __init__(self, tenant_id: str, client_id: str, client_secret: str, client: Optional[httpx.AsyncClient] = None,
                 graph_url: str = GRAPH, login_url: str = LOGIN, sleep=None):
        self.tenant = (tenant_id or "").strip()
        self.client_id = client_id or ""
        self.client_secret = client_secret or ""
        self.graph = (graph_url or GRAPH).rstrip("/")
        self.login = (login_url or LOGIN).rstrip("/")
        self._client = client
        self._own = client is None
        self._token: Optional[str] = None
        self._exp = 0.0
        self._sleep = sleep or asyncio.sleep
        self.stats = {"requests": 0, "retries": 0, "pages": 0}

    def client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=15.0))
        return self._client

    async def close(self):
        if self._own and self._client is not None:
            try:
                await self._client.aclose()
            except Exception:                                      # noqa: BLE001
                pass
            self._client = None

    @staticmethod
    def _err(r: httpx.Response, what: str) -> GraphError:
        code = None
        msg = ""
        try:
            body = r.json()
            e = body.get("error") if isinstance(body, dict) else None
            if isinstance(e, dict):
                code = e.get("code")
                msg = e.get("message") or ""
            elif isinstance(body, dict):
                msg = body.get("error_description") or body.get("error") or ""
        except ValueError:
            msg = (r.text or "")[:200]
        hint = ""
        if r.status_code in (401, 403):
            hint = " — check the app registration's API permissions (admin consent granted?)"
        return GraphError(f"{what}: HTTP {r.status_code}{' ' + code if code else ''}{': ' + msg[:300] if msg else ''}{hint}", r.status_code, code)

    async def token(self) -> str:
        if self._token and time.time() < self._exp - 60:
            return self._token
        if not (self.tenant and self.client_id and self.client_secret):
            raise GraphError("tenant id, client id and client secret are required", 400)
        r = await self.client().post(f"{self.login}/{self.tenant}/oauth2/v2.0/token", data={
            "grant_type": "client_credentials", "client_id": self.client_id, "client_secret": self.client_secret,
            "scope": f"{self.graph.rsplit('/v1.0', 1)[0]}/.default"})
        self.stats["requests"] += 1
        if r.status_code != 200:
            raise self._err(r, "Microsoft Entra token")
        body = r.json()
        self._token = body.get("access_token")
        self._exp = time.time() + float(body.get("expires_in") or 3600)
        if not self._token:
            raise GraphError("Microsoft Entra answered without an access token", 502)
        return self._token

    async def get(self, path_or_url: str, params: Optional[dict] = None, what: str = "Graph") -> dict:
        """One GET with auth, 429/503 retry honouring Retry-After. `path_or_url` is a /v1.0 path or a full nextLink."""
        url = path_or_url if path_or_url.startswith("http") else f"{self.graph}/{path_or_url.lstrip('/')}"
        attempt = 0
        while True:
            tok = await self.token()
            r = await self.client().get(url, params=params if not path_or_url.startswith("http") else None,
                                        headers={"Authorization": f"Bearer {tok}", "Accept": "application/json", "ConsistencyLevel": "eventual"})
            self.stats["requests"] += 1
            if r.status_code in (429, 503, 504) and attempt < MAX_RETRIES:
                attempt += 1
                self.stats["retries"] += 1
                try:
                    wait = float(r.headers.get("Retry-After") or 2 ** attempt)
                except ValueError:
                    wait = float(2 ** attempt)
                await self._sleep(min(max(wait, 0.5), MAX_RETRY_WAIT))
                continue
            if r.status_code == 401 and attempt == 0:              # token revoked mid-way: refresh once
                attempt += 1
                self._token = None
                continue
            if r.status_code >= 400:
                raise self._err(r, what)
            try:
                return r.json()
            except ValueError:
                raise GraphError(f"{what}: Graph answered with a non-JSON body", 502)

    async def list_all(self, path: str, params: Optional[dict] = None, what: str = "Graph", max_items: int = 50_000) -> list[dict]:
        """Every page of a collection (follows @odata.nextLink unchanged, as documented)."""
        out: list[dict] = []
        body = await self.get(path, params, what)
        pages = 0
        while True:
            pages += 1
            self.stats["pages"] += 1
            out.extend(x for x in (body.get("value") or []) if isinstance(x, dict))
            nxt = body.get("@odata.nextLink")
            if not nxt or len(out) >= max_items or pages >= MAX_PAGES:
                break
            body = await self.get(nxt, None, what)
        return out

    # ── resources ──────────────────────────────────────────────────────────
    async def organization(self) -> dict:
        body = await self.get("organization", {"$select": "id,displayName,verifiedDomains,tenantType"}, "organization")
        orgs = body.get("value") or []
        o = orgs[0] if orgs else {}
        domains = [d.get("name") for d in (o.get("verifiedDomains") or []) if d.get("name")]
        default = next((d.get("name") for d in (o.get("verifiedDomains") or []) if d.get("isDefault")), None)
        return {"id": o.get("id"), "name": o.get("displayName"), "domains": domains, "default_domain": default or (domains[0] if domains else None)}

    async def signins(self, since: datetime, top: int = 1000, max_items: int = 50_000) -> list[dict]:
        flt = f"createdDateTime ge {_iso(since)}"
        return await self.list_all("auditLogs/signIns", {"$filter": flt, "$top": min(top, 1000)}, "sign-in logs (AuditLog.Read.All)", max_items)

    async def directory_audits(self, since: datetime, top: int = 1000, max_items: int = 50_000) -> list[dict]:
        flt = f"activityDateTime ge {_iso(since)}"
        return await self.list_all("auditLogs/directoryAudits", {"$filter": flt, "$top": min(top, 1000)}, "directory audit logs (AuditLog.Read.All)", max_items)

    async def risk_detections(self, since: datetime, max_items: int = 5000) -> list[dict]:
        flt = f"detectedDateTime ge {_iso(since)}"
        return await self.list_all("identityProtection/riskDetections", {"$filter": flt, "$top": 500}, "risk detections (IdentityRiskEvent.Read.All)", max_items)

    async def risky_users(self, max_items: int = 5000) -> list[dict]:
        return await self.list_all("identityProtection/riskyUsers", {"$filter": "riskState eq 'atRisk' or riskState eq 'confirmedCompromised'", "$top": 500},
                                   "risky users (IdentityRiskyUser.Read.All)", max_items)

    async def directory_roles(self) -> list[dict]:
        """Activated directory roles with their members (Directory.Read.All)."""
        roles = await self.list_all("directoryRoles", {"$select": "id,displayName,roleTemplateId,description"}, "directory roles (Directory.Read.All)")
        out = []
        for r in roles:
            members = await self.list_all(f"directoryRoles/{r.get('id')}/members",
                                          {"$select": "id,displayName,userPrincipalName,accountEnabled"}, f"members of {r.get('displayName')}")
            out.append({"id": r.get("id"), "name": r.get("displayName"), "template": r.get("roleTemplateId"),
                        "members": [{"id": m.get("id"), "name": m.get("displayName"), "upn": m.get("userPrincipalName"),
                                     "type": (m.get("@odata.type") or "").split(".")[-1] or None, "enabled": m.get("accountEnabled")} for m in members]})
        return out

    async def pim_eligible(self) -> list[dict]:
        rows = await self.list_all("roleManagement/directory/roleEligibilitySchedules", {"$expand": "principal,roleDefinition"},
                                   "PIM eligible assignments (RoleManagement.Read.Directory)")
        return [{"role": (r.get("roleDefinition") or {}).get("displayName") or r.get("roleDefinitionId"),
                 "principal": (r.get("principal") or {}).get("userPrincipalName") or (r.get("principal") or {}).get("displayName") or r.get("principalId"),
                 "status": r.get("status"), "end": (r.get("scheduleInfo") or {}).get("expiration", {}).get("endDateTime")} for r in rows]

    async def ca_policies(self) -> list[dict]:
        rows = await self.list_all("identity/conditionalAccess/policies", None, "Conditional Access policies (Policy.Read.All)")
        return [{"id": p.get("id"), "name": p.get("displayName"), "state": p.get("state"), "modified": p.get("modifiedDateTime"),
                 "created": p.get("createdDateTime"), "grant": (p.get("grantControls") or {}).get("builtInControls"),
                 "users": (p.get("conditions") or {}).get("users", {}).get("includeUsers"),
                 "client_app_types": (p.get("conditions") or {}).get("clientAppTypes")} for p in rows]

    async def mfa_registration(self, max_items: int = 20_000) -> dict[str, dict]:
        """{upn: {mfa_registered, mfa_capable, methods, is_admin}} from the authentication methods report."""
        rows = await self.list_all("reports/authenticationMethods/userRegistrationDetails", {"$top": 999}, "MFA registration report (AuditLog.Read.All)", max_items)
        return {(r.get("userPrincipalName") or "").lower(): {"mfa_registered": r.get("isMfaRegistered"), "mfa_capable": r.get("isMfaCapable"),
                                                             "methods": r.get("methodsRegistered"), "is_admin": r.get("isAdmin")} for r in rows}


def _iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_dt(v: Any) -> Optional[datetime]:
    if not v:
        return None
    try:
        s = str(v).replace("Z", "+00:00")
        if "." in s:                                               # Graph gives 7 fractional digits; Python takes 6
            head, _, tail = s.partition(".")
            frac = ""
            tz = ""
            for i, ch in enumerate(tail):
                if ch in "+-":
                    frac, tz = tail[:i], tail[i:]
                    break
            else:
                frac = tail
            s = f"{head}.{frac[:6].ljust(6, '0')}{tz}"
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None
