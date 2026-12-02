"""Sophos Central (v9.1).

Verified (2026-11) from Sophos' own SIEM integration source
(https://github.com/sophos/Sophos-Central-SIEM-Integration, api_client.py) and the Sophos Central API
release notes:
  * token     POST https://id.sophos.com/api/v2/oauth2/token  form grant_type=client_credentials,
              scope=token, client_id, client_secret → access_token, expires_in
  * whoami    GET https://api.central.sophos.com/whoami/v1 → id, idType (tenant | partner | organization),
              apiHosts.dataRegion (the regional base for every other call)
  * events    GET {dataRegion}/siem/v1/events?from_date=<epoch>&limit=1000&cursor=…  header X-Tenant-ID
              (items: id, created_at, type, severity, name, location = hostname, endpoint_id, source = user,
              core_remedy_items, when)
  * isolation POST {dataRegion}/endpoint/v1/endpoints/isolation  body {enabled: true, ids: [...], comment}
              PATCH {dataRegion}/endpoint/v1/endpoints/{id}/isolation  body {enabled: false, comment}
              GET  {dataRegion}/endpoint/v1/endpoints/{id}/isolation
              (https://community.sophos.com/sophos-central-api/b/release-notes-news/posts/feb-17-2021-endpoint-isolation-apis;
              needs an Intercept X Advanced with XDR/MTR licence — Sophos answers 403 otherwise)
  * endpoints GET {dataRegion}/endpoint/v1/endpoints?hostnameContains=…  (items: id, hostname, os.name,
              ipv4Addresses, macAddresses, lastSeenAt, isolation.status isolated | notIsolated)
  * blocked   POST {dataRegion}/endpoint/v1/settings/blocked-items  body {type: "sha256", properties: {sha256},
              comment}; GET lists; DELETE {dataRegion}/endpoint/v1/settings/blocked-items/{id}
              (Endpoint API "Global settings" routes, developer.sophos.com/docs/endpoint-v1/1/routes/settings/;
              the route is quoted by the Sep-2020 release note, the body follows the developer reference)
  * scan      POST {dataRegion}/endpoint/v1/endpoints/{id}/scans  body {}  (Endpoint API "Scan an endpoint")
Sophos has no IP / domain / URL block list in the Endpoint API (web control categories are policy, not
indicators) → block_ip / block_domain / block_url are reported unsupported. Not verified live here.
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Optional

from av.base import AvConnector, AvError, Detection, Host, PushResult, norm_sha256, utc, severity_from, trim

ID_URL = "https://id.sophos.com/api/v2/oauth2/token"
API_URL = "https://api.central.sophos.com"
SEVERITY = {"none": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


class SophosConnector(AvConnector):
    vendor = "sophos"
    label = "Sophos Central"
    caps = frozenset({"detections", "block_hash", "unblock", "isolate", "scan", "hosts"})

    def __init__(self, creds, config, client=None):
        super().__init__(creds, config, client)
        self.id_url = self.config.get("id_url") or ID_URL
        self.api_url = (self.config.get("api_url") or API_URL).rstrip("/")
        self._token: Optional[str] = None
        self._exp = 0.0
        self._tenant: Optional[str] = self.creds.get("tenant_id") or None
        self._region: Optional[str] = self.config.get("data_region") or None

    async def _auth(self) -> dict:
        if not (self._token and time.time() < self._exp - 60):
            r = await self.client().post(self.id_url, data={"grant_type": "client_credentials", "scope": "token",
                                                            "client_id": self.creds.get("client_id", ""),
                                                            "client_secret": self.creds.get("client_secret", "")})
            if r.status_code != 200:
                raise self._err(r, "Sophos ID token")
            body = r.json()
            self._token, self._exp = body.get("access_token"), time.time() + float(body.get("expires_in") or 3600)
            if not self._token:
                raise AvError("Sophos ID answered without an access token", 502)
        if not (self._tenant and self._region):
            r = await self.client().get(f"{self.api_url}/whoami/v1", headers={"Authorization": f"Bearer {self._token}"})
            if r.status_code != 200:
                raise self._err(r, "whoami")
            w = r.json()
            if w.get("idType") not in (None, "tenant"):
                raise AvError(f"these credentials belong to a {w.get('idType')} account — RADIS needs a tenant "
                              "API credential (or set the tenant id and data region in the connector options)", 400)
            self._tenant = self._tenant or w.get("id")
            self._region = self._region or ((w.get("apiHosts") or {}).get("dataRegion"))
            if not self._region:
                raise AvError("whoami gave no data region", 502)
        return {"Authorization": f"Bearer {self._token}", "X-Tenant-ID": self._tenant}

    async def _call(self, method, path, what, **kw):
        h = await self._auth()
        r = await self.client().request(method, f"{self._region.rstrip('/')}{path}", headers=h, **kw)
        if r.status_code >= 400:
            raise self._err(r, what)
        return r.json() if r.content else {}

    async def test(self) -> str:
        body = await self._call("GET", "/endpoint/v1/endpoints", "list endpoints", params={"pageSize": 1, "pageTotal": "true"})
        n = (body.get("pages") or {}).get("total")
        return f"authenticated (tenant {self._tenant}, region {self._region}); {n if n is not None else '?'} endpoint(s)"

    async def detections(self, since: Optional[datetime]) -> list[Detection]:
        since = since or datetime.now(timezone.utc) - timedelta(days=1)
        # the SIEM API accepts from_date up to 24 h back
        since = max(since, datetime.now(timezone.utc) - timedelta(hours=24))
        params = {"from_date": int(since.timestamp()), "limit": 1000}
        out = []
        for _ in range(20):
            body = await self._call("GET", "/siem/v1/events", "SIEM events", params=params)
            for e in body.get("items") or []:
                typ = str(e.get("type") or "")
                if "Threat" not in typ and "Malware" not in typ and "PUA" not in typ and "Exploit" not in typ \
                        and "CORE_" not in typ and "Detection" not in typ:
                    continue                                          # agent updates, logins … are not detections
                items = e.get("core_remedy_items") or {}
                rem = (items.get("items") or [{}])[0] if isinstance(items, dict) else {}
                out.append(Detection(
                    vendor_id=str(e.get("id")), ts=utc(e.get("created_at") or e.get("when")) or datetime.now(timezone.utc),
                    host=e.get("location"), host_id=e.get("endpoint_id"), user=e.get("source"),
                    file=rem.get("descriptor"), sha256=(rem.get("sha256") or None), threat=e.get("name"),
                    severity=severity_from(e.get("severity"), SEVERITY), action=rem.get("result") or typ.rsplit("::", 1)[-1],
                    status=None, raw=trim(e)))
            if not body.get("has_more") or not body.get("next_cursor"):
                break
            params = {"cursor": body["next_cursor"], "limit": 1000}
        return out

    def _host(self, e: dict) -> Host:
        return Host(id=str(e.get("id")), hostname=e.get("hostname"), mac=((e.get("macAddresses") or [None])[0]),
                    ips=list(e.get("ipv4Addresses") or []), os=(e.get("os") or {}).get("name"),
                    last_seen=utc(e.get("lastSeenAt")),
                    isolated=((e.get("isolation") or {}).get("status") == "isolated") if e.get("isolation") else None,
                    raw=trim(e))

    async def hosts(self) -> list[Host]:
        out, key = [], None
        for _ in range(50):
            params = {"pageSize": 500, "view": "summary"}
            if key:
                params["pageFromKey"] = key
            body = await self._call("GET", "/endpoint/v1/endpoints", "list endpoints", params=params)
            out += [self._host(e) for e in body.get("items") or []]
            key = (body.get("pages") or {}).get("nextKey")
            if not key:
                break
        return out

    async def find_host(self, hostname=None, mac=None, host_id=None) -> Optional[Host]:
        if host_id:
            return self._host(await self._call("GET", f"/endpoint/v1/endpoints/{host_id}", "get endpoint"))
        if hostname:
            short = hostname.split(".")[0]
            body = await self._call("GET", "/endpoint/v1/endpoints", "find endpoint", params={"hostnameContains": short, "pageSize": 50})
            for e in body.get("items") or []:
                h = self._host(e)
                if (h.hostname or "").split(".")[0].lower() == short.lower():
                    return h
        return None

    async def block_hash(self, sha256, note) -> PushResult:
        sha = norm_sha256(sha256)
        body = await self._call("POST", "/endpoint/v1/settings/blocked-items", "add blocked item",
                                json={"type": "sha256", "properties": {"sha256": sha}, "comment": (note or "blocked in RADIS")[:200]})
        return PushResult(True, str(body.get("id") or "") or None, "added to Global Settings → Blocked items")

    async def unblock(self, kind, value, ref) -> PushResult:
        if kind != "hash":
            raise self.unsupported("removing non-hash indicators")
        if not ref:
            body = await self._call("GET", "/endpoint/v1/settings/blocked-items", "list blocked items", params={"pageSize": 1000})
            ref = next((str(i.get("id")) for i in body.get("items") or []
                        if ((i.get("properties") or {}).get("sha256") or "").lower() == value.lower()), None)
            if not ref:
                return PushResult(True, None, "not in the blocked items at Sophos")
        await self._call("DELETE", f"/endpoint/v1/settings/blocked-items/{ref}", "delete blocked item")
        return PushResult(True, ref, "blocked item removed")

    async def isolate_host(self, host, note) -> PushResult:
        await self._call("POST", "/endpoint/v1/endpoints/isolation", "isolate endpoint",
                         json={"enabled": True, "ids": [host.id], "comment": (note or "isolated from RADIS")[:200]})
        return PushResult(True, host.id, "isolation enabled")

    async def unisolate_host(self, host, note) -> PushResult:
        await self._call("PATCH", f"/endpoint/v1/endpoints/{host.id}/isolation", "release endpoint",
                         json={"enabled": False, "comment": (note or "released from RADIS")[:200]})
        return PushResult(True, host.id, "isolation disabled")

    async def scan(self, host, path=None) -> PushResult:
        if path:
            raise AvError("Sophos' scan endpoint has no path parameter — a full scan runs", 400)
        body = await self._call("POST", f"/endpoint/v1/endpoints/{host.id}/scans", "scan endpoint", json={})
        return PushResult(True, str(body.get("id") or "") or None, f"scan {body.get('status') or 'requested'}")
