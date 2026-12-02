"""Microsoft Defender for Endpoint — cloud API (v9.1).

Verified against Microsoft's published reference (fetched 2026-11):
  * Submit/update indicator  POST {base}/api/indicators
    https://learn.microsoft.com/en-GB/defender-endpoint/api/post-ti-indicator
    body: indicatorValue, indicatorType (FileSha1 | FileMd5 | CertificateThumbprint | FileSha256 |
    IpAddress | DomainName | Url), action (Alert | Warn | Block | Audit | BlockAndRemediate |
    AlertAndBlock | Allowed), title, description (both required), severity (Informational | Low |
    Medium | High), expirationTime, generateAlert, application, rbacGroupNames.
    Permission Ti.ReadWrite.All. Limits: 100 calls/min, 1 500/h, 15 000 active indicators; CIDR
    ranges are not supported (RADIS skips them with that reason).
  * Isolate machine          POST {base}/api/machines/{id}/isolate  body {Comment, IsolationType: Full |
    Selective | UnManagedDevice}; permission Machine.Isolate; answers 201 with a Machine Action.
    https://learn.microsoft.com/en-us/defender-endpoint/api/isolate-machine
    Release:                 POST {base}/api/machines/{id}/unisolate  body {Comment}
    (same reference set, "Release device from isolation API").
  * List alerts              GET {base}/api/alerts?$filter=alertCreationTime ge <iso>&$expand=evidence
    permission Alert.ReadWrite.All; fields id, title, severity, computerDnsName, machineId,
    alertCreationTime, category, threatName, status, evidence[{sha256, sha1, fileName, filePath,
    accountName, ipAddress, url, domainName}].
    https://learn.microsoft.com/en-us/defender-endpoint/api/get-alerts
  * Machines                 GET {base}/api/machines?$filter=computerDnsName eq '<name>' (List machines API,
    fields id, computerDnsName, osPlatform, lastSeen, lastIpAddress, healthStatus).
  * Run AV scan              POST {base}/api/machines/{id}/runAntiVirusScan  body {Comment, ScanType: Quick | Full}
    (Machine actions reference; permission Machine.Scan).
  * Delete indicator         DELETE {base}/api/indicators/{id}  (Delete Indicator API, Ti.ReadWrite.All).

Auth: OAuth2 client credentials against
  https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token  scope "<base>/.default"
(Microsoft "Create an app to access Defender for Endpoint without a user").
Microsoft documents the API host as api.security.microsoft.com (api.securitycenter.microsoft.com
still answers); `base_url` is configurable (GCC/China regions differ).

Not verified live here (no tenant in the sandbox): request/response bodies follow the pages above
and are exercised against a fake service in src/tests/test_av_connectors.py.
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Optional

from av.base import (AvConnector, AvError, Detection, Host, PushResult, norm_sha256, utc,
                     severity_from, trim)

DEFAULT_BASE = "https://api.security.microsoft.com"
LOGIN = "https://login.microsoftonline.com"
SEVERITY = {"informational": 1, "low": 2, "medium": 3, "high": 4, "unspecified": 3}
TYPE_OF = {"hash": "FileSha256", "ip": "IpAddress", "domain": "DomainName", "url": "Url"}


class MdeConnector(AvConnector):
    vendor = "mde"
    label = "Microsoft Defender for Endpoint"
    caps = frozenset({"detections", "block_hash", "block_ip", "block_domain", "block_url", "unblock",
                      "isolate", "scan", "hosts"})

    def __init__(self, creds, config, client=None):
        super().__init__(creds, config, client)
        self.base = (self.config.get("base_url") or DEFAULT_BASE).rstrip("/")
        self.login = (self.config.get("login_url") or LOGIN).rstrip("/")
        self._token: Optional[str] = None
        self._token_exp = 0.0

    async def _auth(self) -> dict:
        if self._token and time.time() < self._token_exp - 60:
            return {"Authorization": f"Bearer {self._token}"}
        tenant = (self.creds.get("tenant_id") or "").strip()
        r = await self.client().post(f"{self.login}/{tenant}/oauth2/v2.0/token", data={
            "grant_type": "client_credentials", "client_id": self.creds.get("client_id", ""),
            "client_secret": self.creds.get("client_secret", ""), "scope": f"{self.base}/.default"})
        if r.status_code != 200:
            raise self._err(r, "Microsoft Entra token")
        body = r.json()
        self._token = body.get("access_token")
        self._token_exp = time.time() + float(body.get("expires_in") or 3600)
        if not self._token:
            raise AvError("Microsoft Entra answered without an access token", 502)
        return {"Authorization": f"Bearer {self._token}"}

    async def _call(self, method: str, path: str, what: str, **kw):
        h = await self._auth()
        r = await self.client().request(method, f"{self.base}{path}", headers={**h, **kw.pop("headers", {})}, **kw)
        if r.status_code >= 400:
            raise self._err(r, what)
        return r

    async def test(self) -> str:
        r = await self._call("GET", "/api/machines?$top=1", "list machines")
        n = len((r.json() or {}).get("value") or [])
        return f"authenticated; the machines API answers ({'1+' if n else '0'} machine listed)"

    async def detections(self, since: Optional[datetime]) -> list[Detection]:
        since = since or datetime.now(timezone.utc) - timedelta(days=7)
        flt = f"alertCreationTime ge {since.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}"
        r = await self._call("GET", "/api/alerts", "list alerts",
                             params={"$filter": flt, "$expand": "evidence", "$top": 500})
        out = []
        for a in (r.json() or {}).get("value") or []:
            ev = [e for e in (a.get("evidence") or []) if isinstance(e, dict)]
            f = next((e for e in ev if e.get("sha256") or e.get("fileName")), ev[0] if ev else {})
            out.append(Detection(
                vendor_id=str(a.get("id")), ts=utc(a.get("alertCreationTime")) or datetime.now(timezone.utc),
                host=a.get("computerDnsName"), host_id=a.get("machineId"),
                user=f.get("accountName") or ((a.get("relatedUser") or {}).get("userName") if isinstance(a.get("relatedUser"), dict) else None),
                file=f.get("filePath") or f.get("fileName"), sha256=(f.get("sha256") or None), sha1=(f.get("sha1") or None),
                threat=a.get("threatName") or a.get("title"), severity=severity_from(a.get("severity"), SEVERITY),
                action=a.get("category"), status=a.get("status"), raw=trim(a)))
        return out

    def _host(self, m: dict) -> Host:
        return Host(id=str(m.get("id")), hostname=m.get("computerDnsName"), os=m.get("osPlatform"),
                    ips=[m["lastIpAddress"]] if m.get("lastIpAddress") else [], last_seen=utc(m.get("lastSeen")),
                    isolated=None, raw=trim(m))

    async def hosts(self) -> list[Host]:
        r = await self._call("GET", "/api/machines", "list machines", params={"$top": 10000})
        return [self._host(m) for m in (r.json() or {}).get("value") or []]

    async def find_host(self, hostname=None, mac=None, host_id=None) -> Optional[Host]:
        if host_id:
            r = await self._call("GET", f"/api/machines/{host_id}", "get machine")
            return self._host(r.json())
        if hostname:
            short = hostname.split(".")[0].replace("'", "")
            r = await self._call("GET", "/api/machines", "find machine",
                                 params={"$filter": f"startswith(computerDnsName,'{short}')", "$top": 10})
            for m in (r.json() or {}).get("value") or []:
                if (m.get("computerDnsName") or "").split(".")[0].lower() == short.lower():
                    return self._host(m)
        return None

    async def _indicator(self, kind: str, value: str, note: str) -> PushResult:
        if kind == "ip" and "/" in value:
            raise AvError("Defender for Endpoint indicators do not support CIDR ranges — block the single addresses", 400)
        body = {"indicatorValue": value, "indicatorType": TYPE_OF[kind], "action": "Block",
                "title": f"RADIS block: {value[:100]}", "description": (note or "blocked in RADIS")[:1000],
                "severity": "High", "generateAlert": True, "application": "GuardLynx"}
        r = await self._call("POST", "/api/indicators", "submit indicator", json=body)
        ref = str((r.json() or {}).get("id") or "")
        return PushResult(True, ref or None, "indicator submitted (action Block)")

    async def block_hash(self, sha256, note):
        return await self._indicator("hash", norm_sha256(sha256), note)

    async def block_ip(self, ip, note):
        return await self._indicator("ip", ip, note)

    async def block_domain(self, domain, note):
        return await self._indicator("domain", domain, note)

    async def block_url(self, url, note):
        return await self._indicator("url", url, note)

    async def unblock(self, kind, value, ref) -> PushResult:
        if not ref:
            # find it: List indicators API supports $filter on indicatorValue
            r = await self._call("GET", "/api/indicators", "list indicators",
                                 params={"$filter": f"indicatorValue eq '{value}'"})
            rows = (r.json() or {}).get("value") or []
            if not rows:
                return PushResult(True, None, "no indicator with this value at Defender")
            ref = str(rows[0].get("id"))
        await self._call("DELETE", f"/api/indicators/{ref}", "delete indicator")
        return PushResult(True, ref, "indicator deleted")

    async def isolate_host(self, host, note) -> PushResult:
        r = await self._call("POST", f"/api/machines/{host.id}/isolate", "isolate machine",
                             json={"Comment": (note or "isolated from RADIS")[:1000],
                                   "IsolationType": self.config.get("isolation_type") or "Full"})
        return PushResult(True, str((r.json() or {}).get("id") or ""), "isolation requested (machine action)")

    async def unisolate_host(self, host, note) -> PushResult:
        r = await self._call("POST", f"/api/machines/{host.id}/unisolate", "release machine",
                             json={"Comment": (note or "released from RADIS")[:1000]})
        return PushResult(True, str((r.json() or {}).get("id") or ""), "release requested (machine action)")

    async def scan(self, host, path=None) -> PushResult:
        if path:
            raise AvError("Defender for Endpoint's runAntiVirusScan has no path parameter — a Quick or Full scan runs", 400)
        r = await self._call("POST", f"/api/machines/{host.id}/runAntiVirusScan", "run scan",
                             json={"Comment": "scan requested from RADIS", "ScanType": self.config.get("scan_type") or "Quick"})
        return PushResult(True, str((r.json() or {}).get("id") or ""), "scan requested (machine action)")
