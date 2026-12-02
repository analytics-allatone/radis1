"""Trend Vision One (v9.1).

Verified (2026-11) from pages that quote the Trend Vision One API v3 reference
(https://automation.trendmicro.com/xdr/api-v3/ — not fetchable from the sandbox itself):
  * POST /v3.0/threatintel/suspiciousObjects   add to the Suspicious Object List; objects are
    url | domain | ip | fileSha1 | fileSha256 | senderMailAddress with description, scanAction block | log,
    riskLevel high | medium | low, daysToExpiration (-1 = never); scopes "Suspicious Object Management"
    (https://connect.xdr.security.cisco.com/automation/atomic/trend-vision-one-add-ioc-to-suspicious-object-list,
    https://techdocs.cyware.com/co/en/trendai-vision-one.html list the same object types and fields)
  * POST /v3.0/threatintel/suspiciousObjects/delete  remove (same object keys)
  * POST /v3.0/response/endpoints/isolate   body [{endpointName | agentGuid, description}]  (scope "Response
    Management"; https://connect.xdr.security.cisco.com/automation/atomic/trend-vision-one-isolate-endpoint)
    POST /v3.0/response/endpoints/restore   same body
    The API answers 207 Multi-Status: one {status, headers[Operation-Location]} per object.
  * GET /v3.0/workbench/alerts?startDateTime&endDateTime&dateTimeTarget=createdDateTime&orderBy=createdDateTime desc
    header TMV1-Filter; items: id, model, severity, status, createdDateTime, impactScope.entities,
    indicators (https://docs.blinkops.com/docs/integrations/trend-vision-one/actions/list-alerts.md)
  * GET /v3.0/eiqs/endpoints   endpoint search, header TMV1-Query (e.g. endpointName eq 'x');
    items: agentGuid, endpointName, osName, ip, lastUsedIp, macAddress (XSOAR reference)
Auth: Authorization: Bearer <API key>. Regional hosts: api.xdr.trendmicro.com (US), api.eu.xdr.trendmicro.com,
api.sg.xdr.trendmicro.com, api.au.xdr.trendmicro.com, api.in.xdr.trendmicro.com, api.xdr.trendmicro.co.jp.
The Response Management block list (brief: /v3.0/response/suspiciousObjects) is the same list reached through
the response scope; RADIS uses the Threat Intelligence route above because that is the one the
third-party references quote verbatim. Not verified live (no tenant in the sandbox).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from av.base import AvConnector, AvError, Detection, Host, PushResult, norm_sha256, utc, severity_from, trim

REGIONS = {"us": "https://api.xdr.trendmicro.com", "eu": "https://api.eu.xdr.trendmicro.com",
           "sg": "https://api.sg.xdr.trendmicro.com", "au": "https://api.au.xdr.trendmicro.com",
           "in": "https://api.in.xdr.trendmicro.com", "jp": "https://api.xdr.trendmicro.co.jp"}
SEVERITY = {"low": 2, "medium": 3, "high": 4, "critical": 5}
KEY_OF = {"hash": "fileSha256", "ip": "ip", "domain": "domain", "url": "url"}


class TrendMicroConnector(AvConnector):
    vendor = "trendmicro"
    label = "Trend Vision One"
    caps = frozenset({"detections", "block_hash", "block_ip", "block_domain", "block_url", "unblock", "isolate", "hosts"})

    def __init__(self, creds, config, client=None):
        super().__init__(creds, config, client)
        self.base = (self.config.get("base_url") or REGIONS.get(self.config.get("region") or "us") or REGIONS["us"]).rstrip("/")

    def _h(self, extra: Optional[dict] = None) -> dict:
        return {"Authorization": f"Bearer {self.creds.get('api_key', '')}", **(extra or {})}

    async def _call(self, method, path, what, headers=None, **kw):
        r = await self.client().request(method, f"{self.base}{path}", headers=self._h(headers), **kw)
        if r.status_code >= 400:
            raise self._err(r, what)
        return r.json() if r.content else {}

    async def test(self) -> str:
        body = await self._call("GET", "/v3.0/eiqs/endpoints", "search endpoints", params={"top": 1})
        n = body.get("totalCount")
        return f"authenticated; endpoint search answers ({n if n is not None else '?'} endpoint(s))"

    async def detections(self, since: Optional[datetime]) -> list[Detection]:
        since = since or datetime.now(timezone.utc) - timedelta(days=7)
        params = {"startDateTime": since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                  "dateTimeTarget": "createdDateTime", "orderBy": "createdDateTime desc"}
        out = []
        path, qs = "/v3.0/workbench/alerts", params
        for _ in range(10):                                           # paged through nextLink / skipToken
            body = await self._call("GET", path, "list workbench alerts", params=qs)
            for a in body.get("items") or []:
                ents = [e for e in ((a.get("impactScope") or {}).get("entities") or []) if isinstance(e, dict)]
                host = next((e for e in ents if e.get("entityType") == "host"), {})
                acct = next((e for e in ents if e.get("entityType") == "account"), {})
                inds = [i for i in (a.get("indicators") or []) if isinstance(i, dict)]
                sha = next((i.get("value") for i in inds if i.get("type") in ("fileSha256", "file_sha256")), None)
                sha1 = next((i.get("value") for i in inds if i.get("type") in ("fileSha1", "file_sha1")), None)
                fname = next((i.get("value") for i in inds if i.get("type") in ("filename", "fileName", "fullPath", "file_path")), None)
                hv = host.get("entityValue")
                hname = hv.get("name") if isinstance(hv, dict) else hv
                hguid = hv.get("guid") if isinstance(hv, dict) else host.get("entityId")
                av = acct.get("entityValue")
                out.append(Detection(
                    vendor_id=str(a.get("id")), ts=utc(a.get("createdDateTime")) or datetime.now(timezone.utc),
                    host=hname, host_id=hguid, user=(av.get("name") if isinstance(av, dict) else av),
                    file=fname, sha256=sha, sha1=sha1, threat=a.get("model") or a.get("description"),
                    severity=severity_from(a.get("severity"), SEVERITY), action=a.get("investigationStatus"),
                    status=a.get("status"), raw=trim(a)))
            nxt = body.get("nextLink")
            if not nxt:
                break
            path, _, q = nxt.partition("?")
            path = path.replace(self.base, "")
            qs = dict(p.split("=", 1) for p in q.split("&") if "=" in p)
        return out

    def _host(self, e: dict) -> Host:
        ip = e.get("ip") or {}
        ips = (ip.get("value") if isinstance(ip, dict) else ip) or e.get("lastUsedIp")
        return Host(id=str(e.get("agentGuid")), hostname=(e.get("endpointName") or {}).get("value") if isinstance(e.get("endpointName"), dict) else e.get("endpointName"),
                    mac=((e.get("macAddress") or {}).get("value") if isinstance(e.get("macAddress"), dict) else e.get("macAddress")),
                    ips=ips if isinstance(ips, list) else ([ips] if ips else []), os=e.get("osName"),
                    last_seen=utc(e.get("lastUsedDateTime")), isolated=(e.get("isolationStatus") == "on") if e.get("isolationStatus") else None,
                    raw=trim(e))

    async def hosts(self) -> list[Host]:
        body = await self._call("GET", "/v3.0/eiqs/endpoints", "search endpoints", params={"top": 1000})
        return [self._host(e) for e in body.get("items") or []]

    async def find_host(self, hostname=None, mac=None, host_id=None) -> Optional[Host]:
        if host_id:
            body = await self._call("GET", "/v3.0/eiqs/endpoints", "search endpoints", headers={"TMV1-Query": f"agentGuid eq '{host_id}'"})
            items = body.get("items") or []
            return self._host(items[0]) if items else None
        if hostname:
            short = hostname.split(".")[0].replace("'", "")
            body = await self._call("GET", "/v3.0/eiqs/endpoints", "search endpoints", headers={"TMV1-Query": f"endpointName eq '{short}'"})
            for e in body.get("items") or []:
                h = self._host(e)
                if (h.hostname or "").split(".")[0].lower() == short.lower():
                    return h
        return None

    @staticmethod
    def _multi(body, what: str, ok=(200, 201, 202)) -> PushResult:
        items = body if isinstance(body, list) else [body]
        if not items:
            return PushResult(True, None, what)
        it = items[0] if isinstance(items[0], dict) else {}
        st = int(it.get("status") or 200)
        if st not in ok:
            err = it.get("body") or {}
            raise AvError(f"{what}: status {st} — {(err.get('error') or {}).get('message') if isinstance(err, dict) else err}", st)
        loc = next((h.get("value") for h in (it.get("headers") or []) if isinstance(h, dict) and h.get("name") == "Operation-Location"), None)
        return PushResult(True, (loc or "").rsplit("/", 1)[-1] or None, f"{what} (status {st})")

    async def _so(self, kind: str, value: str, note: str) -> PushResult:
        obj = {KEY_OF[kind]: value, "description": (note or "blocked in RADIS")[:256], "scanAction": "block",
               "riskLevel": "high", "daysToExpiration": int(self.config.get("days_to_expiration") or -1)}
        body = await self._call("POST", "/v3.0/threatintel/suspiciousObjects", "add suspicious object", json=[obj])
        return self._multi(body, "added to the Suspicious Object List (scanAction block)")

    async def block_hash(self, sha256, note):
        return await self._so("hash", norm_sha256(sha256), note)

    async def block_ip(self, ip, note):
        if "/" in ip:
            raise AvError("Vision One suspicious objects take single IP addresses, not CIDR ranges", 400)
        return await self._so("ip", ip, note)

    async def block_domain(self, domain, note):
        return await self._so("domain", domain, note)

    async def block_url(self, url, note):
        return await self._so("url", url, note)

    async def unblock(self, kind, value, ref) -> PushResult:
        body = await self._call("POST", "/v3.0/threatintel/suspiciousObjects/delete", "remove suspicious object",
                                json=[{KEY_OF[kind]: value}])
        return self._multi(body, "removed from the Suspicious Object List", ok=(200, 204, 404))

    async def _resp(self, host: Host, path: str, note: str, what: str) -> PushResult:
        obj = {"description": (note or what)[:256]}
        if host.id and host.id != "None":
            obj["agentGuid"] = host.id
        else:
            obj["endpointName"] = host.hostname
        body = await self._call("POST", path, what, json=[obj])
        return self._multi(body, f"{what} accepted", ok=(200, 201, 202))

    async def isolate_host(self, host, note):
        return await self._resp(host, "/v3.0/response/endpoints/isolate", note, "isolate endpoint")

    async def unisolate_host(self, host, note):
        return await self._resp(host, "/v3.0/response/endpoints/restore", note, "restore endpoint connection")
