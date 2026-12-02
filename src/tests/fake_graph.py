"""A fake Microsoft Graph (httpx.MockTransport) for the Entra connector tests: client-credentials token,
paged sign-ins (@odata.nextLink), one 429 with Retry-After, directory audits, directory roles + members,
risk detections, risky users, Conditional Access policies, MFA registration report, organization.
Shapes follow the Graph v1.0 reference pages cited in identity/graph.py."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import httpx

NOW = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=1)


def _dt(minutes_ago: int) -> str:
    return (NOW - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%S.1234567Z")


def signin(i: int, upn: str, app: str, client: str, city: str, country: str, ip: str, code: int = 0, risk: str = "none", events=None, minutes_ago: int = 0):
    return {"id": f"s-{i:04d}", "createdDateTime": _dt(minutes_ago), "userDisplayName": upn.split("@")[0].replace(".", " ").title(), "userPrincipalName": upn,
            "userId": f"u-{upn}", "appId": "app", "appDisplayName": app, "ipAddress": ip, "clientAppUsed": client, "isInteractive": True,
            "conditionalAccessStatus": "notApplied", "riskDetail": "none", "riskLevelAggregated": "none", "riskLevelDuringSignIn": risk,
            "riskState": "atRisk" if risk in ("medium", "high") else "none", "riskEventTypes_v2": events or [], "resourceDisplayName": "Office 365",
            "status": {"errorCode": code, "failureReason": "Invalid username or password" if code else "Other.", "additionalDetails": None},
            "location": {"city": city, "state": None, "countryOrRegion": country, "geoCoordinates": {"latitude": 0, "longitude": 0}}}


class FakeGraph:
    def __init__(self, throttle_once: bool = True):
        self.throttle_once = throttle_once
        self.throttled = 0
        self.requests: list[str] = []
        self.tokens = 0
        self.global_admins = [{"id": "ga1", "displayName": "IT Admin", "userPrincipalName": "it.admin@allatone.onmicrosoft.com", "@odata.type": "#microsoft.graph.user", "accountEnabled": True},
                              {"id": "ga2", "displayName": "Break Glass", "userPrincipalName": "breakglass@allatone.onmicrosoft.com", "@odata.type": "#microsoft.graph.user", "accountEnabled": True}]
        self.ca = [{"id": "ca1", "displayName": "Block legacy auth", "state": "enabled", "modifiedDateTime": "2026-10-01T00:00:00Z", "createdDateTime": "2025-01-01T00:00:00Z",
                    "conditions": {"clientAppTypes": ["exchangeActiveSync", "other"], "users": {"includeUsers": ["All"]}}, "grantControls": {"builtInControls": ["block"]}},
                   {"id": "ca2", "displayName": "Require MFA for admins", "state": "enabled", "modifiedDateTime": "2026-09-01T00:00:00Z", "createdDateTime": "2025-01-01T00:00:00Z",
                    "conditions": {"clientAppTypes": ["all"], "users": {"includeRoles": ["62e90394-69f5-4237-9190-012177145e10"]}}, "grantControls": {"builtInControls": ["mfa"]}}]
        self.signins = [signin(1, "r.sharma@allatone.onmicrosoft.com", "Outlook Web", "Browser", "Mumbai", "IN", "103.1.1.1", minutes_ago=0),
                        signin(2, "r.sharma@allatone.onmicrosoft.com", "Exchange ActiveSync", "Exchange ActiveSync", "Lagos", "NG", "197.1.1.1", risk="high",
                               events=["impossibleTravel"], minutes_ago=24),
                        signin(3, "svc-mail@allatone.onmicrosoft.com", "Office 365 Exchange Online", "Authenticated SMTP", "Mumbai", "IN", "103.1.1.2", minutes_ago=113),
                        signin(4, "it.admin@allatone.onmicrosoft.com", "Azure Portal", "Browser", "Pune", "IN", "103.1.1.3", minutes_ago=127),
                        signin(5, "guest@allatone.onmicrosoft.com", "Microsoft Teams", "Browser", "Pune", "IN", "103.1.1.4", code=50126, minutes_ago=130),
                        signin(6, "r.sharma@allatone.onmicrosoft.com", "Microsoft Teams", "Mobile Apps and Desktop clients", "Mumbai", "IN", "103.1.1.1", risk="medium",
                               events=["unfamiliarFeatures"], minutes_ago=200)]
        self.audits = [{"id": "a-1", "activityDateTime": _dt(30), "activityDisplayName": "Add member to role", "category": "RoleManagement", "result": "success",
                        "loggedByService": "Core Directory", "initiatedBy": {"user": {"userPrincipalName": "it.admin@allatone.onmicrosoft.com"}},
                        "targetResources": [{"displayName": "Global Administrator", "type": "Role", "modifiedProperties": [{"displayName": "Role.DisplayName", "oldValue": None, "newValue": '"Global Administrator"'}]},
                                            {"userPrincipalName": "new.admin@allatone.onmicrosoft.com", "type": "User"}]},
                       {"id": "a-2", "activityDateTime": _dt(40), "activityDisplayName": "Update conditional access policy", "category": "Policy", "result": "success",
                        "loggedByService": "Conditional Access", "initiatedBy": {"user": {"userPrincipalName": "it.admin@allatone.onmicrosoft.com"}},
                        "targetResources": [{"displayName": "Block legacy auth", "type": "Policy", "modifiedProperties": []}]},
                       {"id": "a-3", "activityDateTime": _dt(50), "activityDisplayName": "Update user", "category": "UserManagement", "result": "success",
                        "loggedByService": "Core Directory", "initiatedBy": {"app": {"displayName": "Microsoft 365 Admin Center"}},
                        "targetResources": [{"userPrincipalName": "r.sharma@allatone.onmicrosoft.com", "type": "User", "modifiedProperties": []}]}]
        self.risk_detections = [{"id": "rd-1", "riskEventType": "impossibleTravel", "riskLevel": "high", "riskState": "atRisk", "riskDetail": "none",
                                 "userPrincipalName": "r.sharma@allatone.onmicrosoft.com", "userDisplayName": "Rahul Sharma", "ipAddress": "197.1.1.1",
                                 "location": {"city": "Lagos", "countryOrRegion": "NG"}, "activityDateTime": _dt(24), "detectedDateTime": _dt(20), "activity": "signin", "source": "IdentityProtection"},
                                {"id": "rd-2", "riskEventType": "anonymizedIPAddress", "riskLevel": "medium", "riskState": "atRisk", "riskDetail": "none",
                                 "userPrincipalName": "guest@allatone.onmicrosoft.com", "ipAddress": "185.1.1.1", "location": {"city": None, "countryOrRegion": "DE"},
                                 "activityDateTime": _dt(300), "detectedDateTime": _dt(290), "activity": "signin", "source": "IdentityProtection"}]
        self.risky_users = [{"id": "u-r", "userPrincipalName": "r.sharma@allatone.onmicrosoft.com", "userDisplayName": "Rahul Sharma", "riskLevel": "medium", "riskState": "atRisk",
                             "riskDetail": "none", "riskLastUpdatedDateTime": _dt(20), "isProcessing": False}]
        self.mfa = [{"userPrincipalName": "it.admin@allatone.onmicrosoft.com", "isMfaRegistered": True, "isMfaCapable": True, "methodsRegistered": ["microsoftAuthenticatorPush"], "isAdmin": True},
                    {"userPrincipalName": "breakglass@allatone.onmicrosoft.com", "isMfaRegistered": False, "isMfaCapable": False, "methodsRegistered": [], "isAdmin": True}]
        self.deny: set[str] = set()                                # path prefixes answering 403

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handle))

    def handle(self, request: httpx.Request) -> httpx.Response:
        url = urlparse(str(request.url))
        path = url.path
        self.requests.append(f"{request.method} {path}{'?' + url.query if url.query else ''}")
        if path.endswith("/oauth2/v2.0/token"):
            body = parse_qs(request.content.decode())
            self.tokens += 1
            if body.get("client_secret", [""])[0] != "SECRET-123":
                return httpx.Response(401, json={"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."})
            return httpx.Response(200, json={"access_token": "tok-abc", "expires_in": 3599, "token_type": "Bearer"})
        if request.headers.get("Authorization") != "Bearer tok-abc":
            return httpx.Response(401, json={"error": {"code": "InvalidAuthenticationToken", "message": "Access token is empty."}})
        for d in self.deny:
            if d in path:
                return httpx.Response(403, json={"error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges to complete the operation."}})
        qs = parse_qs(url.query)
        if path.endswith("/organization"):
            return httpx.Response(200, json={"value": [{"id": "t-1", "displayName": "Allatone", "verifiedDomains": [{"name": "allatone.onmicrosoft.com", "isDefault": True}, {"name": "allatone.com", "isDefault": False}]}]})
        if path.endswith("/auditLogs/signIns"):
            if self.throttle_once and not self.throttled:
                self.throttled += 1
                return httpx.Response(429, headers={"Retry-After": "1"}, json={"error": {"code": "TooManyRequests", "message": "Too many requests."}})
            skip = int(qs.get("$skiptoken", ["0"])[0])
            page = self.signins[skip:skip + 2]
            body = {"@odata.context": "https://graph.microsoft.com/v1.0/$metadata#auditLogs/signIns", "value": page}
            if skip + 2 < len(self.signins):
                body["@odata.nextLink"] = f"https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken={skip + 2}"
            return httpx.Response(200, json=body)
        if path.endswith("/auditLogs/directoryAudits"):
            return httpx.Response(200, json={"value": self.audits})
        if path.endswith("/identityProtection/riskDetections"):
            return httpx.Response(200, json={"value": self.risk_detections})
        if path.endswith("/identityProtection/riskyUsers"):
            return httpx.Response(200, json={"value": self.risky_users})
        if path.endswith("/directoryRoles"):
            return httpx.Response(200, json={"value": [{"id": "r-ga", "displayName": "Global Administrator", "roleTemplateId": "62e90394-69f5-4237-9190-012177145e10"},
                                                       {"id": "r-sec", "displayName": "Security Reader", "roleTemplateId": "5d6b6bb7"}]})
        if path.endswith("/directoryRoles/r-ga/members"):
            return httpx.Response(200, json={"value": self.global_admins})
        if path.endswith("/directoryRoles/r-sec/members"):
            return httpx.Response(200, json={"value": [{"id": "sr1", "displayName": "SOC", "userPrincipalName": "soc@allatone.onmicrosoft.com", "@odata.type": "#microsoft.graph.user"}]})
        if path.endswith("/roleManagement/directory/roleEligibilitySchedules"):
            return httpx.Response(200, json={"value": [{"id": "e1", "status": "Provisioned", "principal": {"userPrincipalName": "ops.lead@allatone.onmicrosoft.com"},
                                                        "roleDefinition": {"displayName": "Global Administrator"}, "scheduleInfo": {"expiration": {"endDateTime": "2027-01-01T00:00:00Z"}}}]})
        if path.endswith("/identity/conditionalAccess/policies"):
            return httpx.Response(200, json={"value": self.ca})
        if path.endswith("/reports/authenticationMethods/userRegistrationDetails"):
            return httpx.Response(200, json={"value": self.mfa})
        return httpx.Response(404, json={"error": {"code": "ResourceNotFound", "message": f"no fake for {path}"}})
