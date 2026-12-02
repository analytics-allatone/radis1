"""CrowdStrike Falcon (v9.1).

Routes taken from CrowdStrike's own API client definitions
(https://github.com/CrowdStrike/falconpy, src/falconpy/_endpoint/*.py, read 2026-11):
  * token        POST /oauth2/token  (form client_id / client_secret) → access_token, expires_in
  * IOC create   POST /iocs/entities/indicators/v1  body {"indicators": [{type, value, action, platforms,
                 severity, applied_globally, description, source, expiration}]}
                 (indicator_create_v1; scope "IOC Manager: Write"; psfalcon New-FalconIoc documents
                 type sha256 | md5 | domain | ipv4 | ipv6, action prevent | detect | no_action | allow,
                 platforms windows | mac | linux, severity informational..critical)
  * IOC delete   DELETE /iocs/entities/indicators/v1?ids=…  (indicator_delete_v1)
  * IOC search   GET /iocs/combined/indicator/v1?filter=value:'…'  (indicator_combined_v1)
  * contain      POST /devices/entities/devices-actions/v2?action_name=contain|lift_containment
                 body {"ids": [aid]}  (PerformActionV2; scope "Hosts: Write")
  * hosts        GET /devices/queries/devices/v1?filter=hostname:'…'  → ids;
                 POST /devices/entities/devices/v2 body {"ids": […]}  → details (hostname, mac_address,
                 local_ip, platform_name, last_seen, status normal|contained)
  * alerts       GET /alerts/queries/alerts/v2?filter=created_timestamp:>'…'&sort=created_timestamp.desc
                 → composite ids; POST /alerts/entities/alerts/v2 body {"composite_ids": […]}
                 (scope "Alerts: Read"; the entity fields used below — severity_name, display_name,
                 description, device.hostname, device.device_id, user_name, sha256, filename, filepath,
                 pattern_disposition_description, tactic, technique, status — are the Falcon alert
                 schema; not verified live here)
Base URL per region (CrowdStrike "API base URLs"): api.crowdstrike.com (US-1),
api.us-2.crowdstrike.com, api.eu-1.crowdstrike.com, api.laggar.gcw.crowdstrike.com (US-GOV-1).
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Optional

from av.base import AvConnector, AvError, Detection, Host, PushResult, norm_sha256, utc, severity_from, trim

REGIONS = {"us-1": "https://api.crowdstrike.com", "us-2": "https://api.us-2.crowdstrike.com",
           "eu-1": "https://api.eu-1.crowdstrike.com", "us-gov-1": "https://api.laggar.gcw.crowdstrike.com"}
SEVERITY = {"informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
IOC_TYPE = {"hash": "sha256", "domain": "domain"}


class CrowdStrikeConnector(AvConnector):
    vendor = "crowdstrike"
    label = "CrowdStrike Falcon"
    caps = frozenset({"detections", "block_hash", "block_ip", "block_domain", "unblock", "isolate", "hosts"})

    def __init__(self, creds, config, client=None):
        super().__init__(creds, config, client)
        self.base = (self.config.get("base_url") or REGIONS.get(self.config.get("region") or "us-1") or REGIONS["us-1"]).rstrip("/")
        self._token: Optional[str] = None
        self._exp = 0.0

    async def _auth(self) -> dict:
        if self._token and time.time() < self._exp - 60:
            return {"Authorization": f"Bearer {self._token}"}
        r = await self.client().post(f"{self.base}/oauth2/token", data={
            "client_id": self.creds.get("client_id", ""), "client_secret": self.creds.get("client_secret", "")})
        if r.status_code not in (200, 201):
            raise self._err(r, "Falcon OAuth2 token")
        body = r.json()
        self._token, self._exp = body.get("access_token"), time.time() + float(body.get("expires_in") or 1799)
        if not self._token:
            raise AvError("Falcon answered without an access token", 502)
        return {"Authorization": f"Bearer {self._token}"}

    async def _call(self, method, path, what, **kw):
        h = await self._auth()
        r = await self.client().request(method, f"{self.base}{path}", headers=h, **kw)
        if r.status_code >= 400:
            raise self._err(r, what)
        return r.json() if r.content else {}

    async def test(self) -> str:
        body = await self._call("GET", "/devices/queries/devices/v1", "query hosts", params={"limit": 1})
        n = (body.get("meta") or {}).get("pagination", {}).get("total")
        return f"authenticated; {n if n is not None else '?'} host(s) visible to this API client"

    # ── detections ───────────────────────────────────────────────────────
    async def detections(self, since: Optional[datetime]) -> list[Detection]:
        since = since or datetime.now(timezone.utc) - timedelta(days=7)
        flt = f"created_timestamp:>'{since.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}'"
        q = await self._call("GET", "/alerts/queries/alerts/v2", "query alerts",
                             params={"filter": flt, "sort": "created_timestamp.desc", "limit": 500})
        ids = q.get("resources") or []
        if not ids:
            return []
        out = []
        for i in range(0, len(ids), 500):
            ent = await self._call("POST", "/alerts/entities/alerts/v2", "get alerts", json={"composite_ids": ids[i:i + 500]})
            for a in ent.get("resources") or []:
                dev = a.get("device") or {}
                out.append(Detection(
                    vendor_id=str(a.get("composite_id") or a.get("id")), ts=utc(a.get("created_timestamp")) or datetime.now(timezone.utc),
                    host=dev.get("hostname") or a.get("hostname"), host_id=dev.get("device_id") or a.get("agent_id"),
                    user=a.get("user_name"), file=a.get("filepath") or a.get("filename"),
                    sha256=a.get("sha256"), threat=a.get("display_name") or a.get("description") or a.get("name"),
                    severity=severity_from(a.get("severity_name"), SEVERITY), action=a.get("pattern_disposition_description"),
                    status=a.get("status"), raw=trim(a)))
        return out

    # ── hosts ────────────────────────────────────────────────────────────
    def _host(self, d: dict) -> Host:
        return Host(id=str(d.get("device_id")), hostname=d.get("hostname"), mac=d.get("mac_address"),
                    ips=[x for x in (d.get("local_ip"), d.get("external_ip")) if x], os=d.get("platform_name"),
                    last_seen=utc(d.get("last_seen")), isolated=(d.get("status") == "contained") if d.get("status") else None,
                    raw=trim(d))

    async def _details(self, ids: list[str]) -> list[Host]:
        if not ids:
            return []
        body = await self._call("POST", "/devices/entities/devices/v2", "host details", json={"ids": ids})
        return [self._host(d) for d in body.get("resources") or []]

    async def hosts(self) -> list[Host]:
        q = await self._call("GET", "/devices/queries/devices/v1", "query hosts", params={"limit": 5000})
        return await self._details(q.get("resources") or [])

    async def find_host(self, hostname=None, mac=None, host_id=None) -> Optional[Host]:
        if host_id:
            hs = await self._details([host_id])
            return hs[0] if hs else None
        if hostname:
            short = hostname.split(".")[0].replace("'", "")
            q = await self._call("GET", "/devices/queries/devices/v1", "query hosts", params={"filter": f"hostname:'{short}'", "limit": 10})
            for h in await self._details(q.get("resources") or []):
                if (h.hostname or "").split(".")[0].lower() == short.lower():
                    return h
        return None

    # ── IOC management ───────────────────────────────────────────────────
    async def _ioc(self, typ: str, value: str, note: str) -> PushResult:
        body = {"indicators": [{"type": typ, "value": value, "action": "prevent" if typ in ("sha256", "md5") else "detect",
                                "platforms": ["windows", "mac", "linux"], "severity": "high", "applied_globally": True,
                                "description": (note or "blocked in GuardLynx")[:200], "source": "GuardLynx"}]}
        res = await self._call("POST", "/iocs/entities/indicators/v1", "create indicator", params={"ignore_warnings": "true"}, json=body)
        errs = res.get("errors") or []
        if errs:
            raise AvError(f"create indicator: {errs[0].get('message') or errs[0]}", 400)
        ref = str(((res.get("resources") or [{}])[0]).get("id") or "")
        act = "prevent" if typ in ("sha256", "md5") else "detect"
        return PushResult(True, ref or None, f"indicator created (action {act}" + (
            "; Falcon cannot block network IOCs, it detects them)" if act == "detect" else ")"))

    async def block_hash(self, sha256, note):
        return await self._ioc("sha256", norm_sha256(sha256), note)

    async def block_ip(self, ip, note):
        if "/" in ip:
            raise AvError("Falcon IOCs take single addresses, not CIDR ranges", 400)
        return await self._ioc("ipv6" if ":" in ip else "ipv4", ip, note)

    async def block_domain(self, domain, note):
        return await self._ioc("domain", domain, note)

    async def unblock(self, kind, value, ref) -> PushResult:
        if not ref:
            q = await self._call("GET", "/iocs/combined/indicator/v1", "find indicator", params={"filter": f"value:'{value}'"})
            rows = q.get("resources") or []
            if not rows:
                return PushResult(True, None, "no indicator with this value at Falcon")
            ref = str(rows[0].get("id"))
        await self._call("DELETE", "/iocs/entities/indicators/v1", "delete indicator",
                         params={"ids": ref, "comment": "removed from RADIS"})
        return PushResult(True, ref, "indicator deleted")

    # ── containment ──────────────────────────────────────────────────────
    async def _action(self, host: Host, name: str, what: str) -> PushResult:
        res = await self._call("POST", "/devices/entities/devices-actions/v2", what, params={"action_name": name},
                               json={"ids": [host.id]})
        errs = res.get("errors") or []
        if errs:
            raise AvError(f"{what}: {errs[0].get('message') or errs[0]}", 400)
        return PushResult(True, host.id, f"{name} requested")

    async def isolate_host(self, host, note):
        return await self._action(host, "contain", "contain host")

    async def unisolate_host(self, host, note):
        return await self._action(host, "lift_containment", "lift containment")
