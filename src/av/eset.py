"""ESET PROTECT — ESET Connect REST API (v9.1).

Verified (2026-11) from Elastic's official ESET PROTECT integration, which drives the same API
(https://github.com/elastic/integrations/tree/main/packages/eset_protect, data_stream/*/agent/stream/cel.yml.hbs):
  * token       POST https://{region}.business-account.iam.eset.systems/oauth/token
                form grant_type=password, username, password → access_token, expires_in
                (ESET deprecated client_credentials; regions eu | us | ca | jpn | de as in the ESET Web Console URL)
  * detections  GET https://{region}.incident-management.eset.systems/v1/detections?page_size&start_time&end_time&page_token
                → {detections: [{uuid, category, occurTime, severityLevel, typeName, objectHashSha1, objectTypeName,
                objectUrl, objectName, responses[], context {userName, deviceUuid, circumstances, process {path}},
                networkCommunication {protocolName, remoteIpAddress, remotePort}}], nextPageToken}
  * devices     GET https://{region}.device-management.eset.systems/v1/devices?pageSize&pageToken
                → {devices: [{uuid, displayName, …}], nextPageToken}
Not documented for ESET PROTECT in these references: a hash / IP / domain block list, network isolation
(that is an ESET Inspect feature with its own API) and on-demand scans → reported unsupported with the reason.
ESET gives SHA-1 hashes (objectHashSha1), so an ESET detection never carries the sha256 RADIS blocks by.
Not verified live here (no ESET tenant in the sandbox).
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Optional

from av.base import AvConnector, AvError, Detection, Host, utc, trim

SEVERITY = {"severity_level_information": 1, "information": 1, "severity_level_warning": 3, "warning": 3,
            "severity_level_threat": 4, "threat": 4, "severity_level_critical": 5, "critical": 5}
REGIONS = ("eu", "us", "ca", "jpn", "de")


class EsetConnector(AvConnector):
    vendor = "eset"
    label = "ESET PROTECT"
    caps = frozenset({"detections", "hosts"})

    def __init__(self, creds, config, client=None):
        super().__init__(creds, config, client)
        region = (self.config.get("region") or "eu").strip().lower()
        self.iam = (self.config.get("iam_url") or f"https://{region}.business-account.iam.eset.systems").rstrip("/")
        self.inc = (self.config.get("incident_url") or f"https://{region}.incident-management.eset.systems").rstrip("/")
        self.dev = (self.config.get("device_url") or f"https://{region}.device-management.eset.systems").rstrip("/")
        self._token: Optional[str] = None
        self._exp = 0.0
        self._devices: dict[str, dict] = {}

    async def _auth(self) -> dict:
        if self._token and time.time() < self._exp - 60:
            return {"Authorization": f"Bearer {self._token}"}
        r = await self.client().post(f"{self.iam}/oauth/token", data={
            "grant_type": "password", "username": self.creds.get("username", ""), "password": self.creds.get("password", "")})
        if r.status_code != 200:
            raise self._err(r, "ESET Connect token")
        body = r.json()
        self._token, self._exp = body.get("access_token"), time.time() + float(body.get("expires_in") or 3600)
        if not self._token:
            raise AvError("ESET Connect answered without an access token", 502)
        return {"Authorization": f"Bearer {self._token}"}

    async def _call(self, method, url, what, **kw):
        h = await self._auth()
        r = await self.client().request(method, url, headers=h, **kw)
        if r.status_code >= 400:
            raise self._err(r, what)
        return r.json() if r.content else {}

    async def test(self) -> str:
        body = await self._call("GET", f"{self.dev}/v1/devices", "list devices", params={"pageSize": 1})
        n = len(body.get("devices") or [])
        return f"authenticated; the device API answers ({'1+' if n else '0'} device listed)"

    def _host(self, d: dict) -> Host:
        return Host(id=str(d.get("uuid")), hostname=d.get("displayName") or d.get("name"), os=None,
                    last_seen=utc(d.get("lastSyncTime") or d.get("lastSeenTime")), raw=trim(d))

    async def hosts(self) -> list[Host]:
        out, token = [], ""
        for _ in range(50):
            body = await self._call("GET", f"{self.dev}/v1/devices", "list devices", params={"pageSize": 1000, "pageToken": token})
            for d in body.get("devices") or []:
                self._devices[str(d.get("uuid"))] = d
                out.append(self._host(d))
            token = body.get("nextPageToken") or ""
            if not token:
                break
        return out

    async def detections(self, since: Optional[datetime]) -> list[Detection]:
        since = since or datetime.now(timezone.utc) - timedelta(days=7)
        if not self._devices:
            try:
                await self.hosts()
            except AvError:
                pass                                                  # names are optional
        out, token = [], ""
        for _ in range(50):
            params = {"page_size": 1000, "start_time": since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                      "end_time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
            if token:
                params["page_token"] = token
            body = await self._call("GET", f"{self.inc}/v1/detections", "list detections", params=params)
            for d in body.get("detections") or []:
                ctx = d.get("context") or {}
                dev = self._devices.get(str(ctx.get("deviceUuid"))) or {}
                resp = d.get("responses") or []
                action = None
                if resp and isinstance(resp[0], dict):
                    action = resp[0].get("protectionName") or resp[0].get("description")
                out.append(Detection(
                    vendor_id=str(d.get("uuid")), ts=utc(d.get("occurTime")) or datetime.now(timezone.utc),
                    host=dev.get("displayName") or dev.get("name"), host_id=ctx.get("deviceUuid"), user=ctx.get("userName"),
                    file=((ctx.get("process") or {}).get("path") if isinstance(ctx.get("process"), dict) else None)
                         or d.get("objectName") or d.get("objectUrl"),
                    sha1=(d.get("objectHashSha1") or None), threat=d.get("typeName") or d.get("category"),
                    severity=SEVERITY.get(str(d.get("severityLevel") or "").lower(), 3),
                    action=action, status=None, raw=trim(d)))
            token = body.get("nextPageToken") or ""
            if not token:
                break
        return out
