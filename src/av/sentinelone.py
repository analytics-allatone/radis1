"""SentinelOne Singularity (v9.22.0).

Management API v2.1. Routes, parameters and field names taken from the open-source SentinelOne client in
Palo Alto's Cortex XSOAR content repository (https://github.com/demisto/content,
Packs/SentinelOne/Integrations/SentinelOne-V2/SentinelOne-V2.py, read 2026-11). Nothing here was run against a
live SentinelOne console.
  * auth        header  Authorization: ApiToken <token>   base  https://<console>/web/api/v2.1/
  * threats     GET  threats?createdAt__gte=<ISO>&limit=…[&siteIds=…][&cursor=…]
                → {"data": [{id, threatInfo{createdAt, threatName, classification, confidenceLevel,
                  mitigationStatus, incidentStatus, analystVerdict, sha1, sha256, filePath, processUser},
                  agentRealtimeInfo{agentComputerName, agentId, agentOsType}}], "pagination": {nextCursor, totalItems}}
  * agents      GET  agents?limit=…[&ids=…][&computerName__contains=…][&siteIds=…][&cursor=…]
                → data[{id, uuid, computerName, osName, lastActiveDate, networkStatus, externalIp,
                  networkInterfaces[{physical, inet[]}]}]
  * isolate     POST agents/actions/disconnect   body {"filter": {"ids": [agent id]}}   → {"data": {"affected": n}}
  * release     POST agents/actions/connect      same body
  * scan        POST agents/actions/initiate-scan   body {"filter": {"ids": […]}, "data": {}}   (full disk scan)
  * blocklist   POST restrictions   body {"data": {"value": <sha1 or "">, "sha256Value": <sha256 or "">,
                  "type": "black_hash", "osType": windows|macos|linux, "description", "source"},
                  "filter": {"tenant": true} | {"siteIds": […]}}   → {"data": [{id, …}]}  (one entry per OS)
  * blocklist   GET  restrictions?value__contains=<hash>&tenant=true | siteIds=…   (the client notes that `value`
                  is case sensitive, so it searches with value__contains)
  * blocklist   DELETE restrictions   body {"data": {"ids": […]}}
A cursor is sent alone with limit: the reference client notes that SentinelOne rejects other paging parameters
next to a cursor.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from av.base import AvConnector, AvError, Detection, Host, PushResult, norm_sha256, utc, trim

API = "/web/api/v2.1"
PAGE = 1000                 # the largest page SentinelOne serves
MAX_PAGES = 10              # one sync never reads more than 10 000 rows
OS_TYPES = ("windows", "macos", "linux")
ISOLATED = {"disconnected", "disconnecting"}


def _csv(v) -> list[str]:
    if isinstance(v, (list, tuple)):
        return [str(x).strip() for x in v if str(x).strip()]
    return [x.strip() for x in str(v or "").split(",") if x.strip()]


def severity(info: dict) -> int:
    """SentinelOne has no numeric severity: the confidence level and the classification stand in for it."""
    if str(info.get("classification") or "").strip().lower() == "ransomware":
        return 5
    return {"malicious": 4, "suspicious": 3}.get(str(info.get("confidenceLevel") or "").strip().lower(), 2)


class SentinelOneConnector(AvConnector):
    vendor = "sentinelone"
    label = "SentinelOne Singularity"
    caps = frozenset({"detections", "block_hash", "unblock", "isolate", "scan", "hosts"})

    def __init__(self, creds, config, client=None):
        super().__init__(creds, config, client)
        base = str(self.config.get("base_url") or "").strip().rstrip("/")
        if base.endswith(API):
            base = base[: -len(API)]
        self.base = base
        self.sites = _csv(self.config.get("site_ids"))
        self.os_types = [o for o in _csv(self.config.get("os_types")) if o in OS_TYPES] or list(OS_TYPES)

    # ── plumbing ─────────────────────────────────────────────────────────
    async def _call(self, method: str, path: str, what: str, **kw) -> dict:
        if not self.base.startswith("https://"):
            raise AvError("the SentinelOne console URL is required (https://your-console.sentinelone.net)", 400)
        token = str(self.creds.get("api_token") or "").strip()
        if not token:
            raise AvError("the SentinelOne API token is required", 400)
        r = await self.client().request(method, f"{self.base}{API}/{path}", headers={"Authorization": f"ApiToken {token}"}, **kw)
        if r.status_code >= 400:
            raise self._s1_err(r, what)
        return r.json() if r.content else {}

    def _s1_err(self, r, what: str) -> AvError:
        """SentinelOne answers {"errors": [{"code", "title", "detail"}]}: show title and detail."""
        e = self._err(r, what)
        try:
            first = (r.json().get("errors") or [{}])[0]
            text = " - ".join(str(x) for x in (first.get("title"), first.get("detail")) if x)
        except Exception:  # noqa: BLE001
            text = ""
        if text and text[:200] not in str(e):
            return AvError(f"{e} ({text[:200]})", r.status_code)
        return e

    def _scope(self) -> dict:
        return {"siteIds": ",".join(self.sites)} if self.sites else {}

    async def _pages(self, path: str, what: str, params: dict) -> list[dict]:
        rows, cursor = [], None
        for _ in range(MAX_PAGES):
            body = await self._call("GET", path, what, params={"cursor": cursor, "limit": PAGE} if cursor else {**params, "limit": PAGE})
            rows += body.get("data") or []
            cursor = (body.get("pagination") or {}).get("nextCursor")
            if not cursor:
                break
        return rows

    async def test(self) -> str:
        body = await self._call("GET", "agents", "list agents", params={**self._scope(), "limit": 1})
        n = (body.get("pagination") or {}).get("totalItems")
        where = f" in site(s) {', '.join(self.sites)}" if self.sites else ""
        return f"authenticated; {n if n is not None else '?'} agent(s) visible to this API token{where}"

    # ── detections ───────────────────────────────────────────────────────
    async def detections(self, since: Optional[datetime]) -> list[Detection]:
        since = since or datetime.now(timezone.utc) - timedelta(days=7)
        rows = await self._pages("threats", "list threats", {
            **self._scope(), "createdAt__gte": since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")})
        out = []
        for t in rows:
            info, rt = t.get("threatInfo") or {}, t.get("agentRealtimeInfo") or {}
            verdict = info.get("analystVerdict")
            out.append(Detection(
                vendor_id=str(t.get("id") or info.get("threatId")), ts=utc(info.get("createdAt")) or datetime.now(timezone.utc),
                host=rt.get("agentComputerName"), host_id=str(rt["agentId"]) if rt.get("agentId") else None,
                user=info.get("processUser"), file=info.get("filePath"),
                sha256=info.get("sha256") or info.get("fileSha256"), sha1=info.get("sha1"),
                threat=" / ".join(str(x) for x in (info.get("threatName"), info.get("classification")) if x) or None,
                severity=severity(info), action=info.get("mitigationStatus"),
                status=info.get("incidentStatus") or (verdict if verdict and verdict != "undefined" else None),
                raw=trim({**info, "agentComputerName": rt.get("agentComputerName"), "agentOsType": rt.get("agentOsType"),
                          "siteName": rt.get("siteName")})))
        return out

    # ── hosts ────────────────────────────────────────────────────────────
    @staticmethod
    def _host(a: dict) -> Host:
        nics = [n for n in (a.get("networkInterfaces") or []) if isinstance(n, dict)]
        ips = [ip for n in nics for ip in (n.get("inet") or [])]
        if a.get("externalIp"):
            ips.append(a["externalIp"])
        status = a.get("networkStatus")
        return Host(id=str(a.get("id")), hostname=a.get("computerName"),
                    mac=next((n.get("physical") for n in nics if n.get("physical") and n.get("physical") != "00:00:00:00:00:00"), None),
                    ips=ips, os=a.get("osName"), last_seen=utc(a.get("lastActiveDate")),
                    isolated=(status in ISOLATED) if status else None, raw=trim(a))

    async def hosts(self) -> list[Host]:
        return [self._host(a) for a in await self._pages("agents", "list agents", self._scope())]

    async def find_host(self, hostname=None, mac=None, host_id=None) -> Optional[Host]:
        if host_id:
            body = await self._call("GET", "agents", "get agent", params={"ids": host_id})
            rows = body.get("data") or []
            return self._host(rows[0]) if rows else None
        if hostname:
            short = hostname.split(".")[0]
            body = await self._call("GET", "agents", "find agent", params={**self._scope(), "computerName__contains": short, "limit": 50})
            for a in body.get("data") or []:
                if str(a.get("computerName") or "").split(".")[0].lower() == short.lower():
                    return self._host(a)
            return None
        return await super().find_host(mac=mac) if mac else None

    # ── blocklist ────────────────────────────────────────────────────────
    def _filter(self) -> dict:
        return {"siteIds": self.sites} if self.sites else {"tenant": True}

    async def block_hash(self, sha256, note) -> PushResult:
        sha = norm_sha256(sha256)
        ids, failed = [], []
        for os_type in self.os_types:               # SentinelOne keeps one blocklist entry per operating system
            body = {"data": {"value": "", "sha256Value": sha, "type": "black_hash", "osType": os_type,
                             "description": (note or "blocked in RADIS")[:200], "source": "RADIS"},
                    "filter": self._filter()}
            try:
                res = await self._call("POST", "restrictions", f"add to the {os_type} blocklist", json=body)
            except AvError as e:
                failed.append(f"{os_type}: {e}")
                continue
            data = res.get("data")
            ids += [str(d.get("id")) for d in (data if isinstance(data, list) else [data]) if isinstance(d, dict) and d.get("id")]
        if not ids:
            raise AvError("; ".join(failed) or "SentinelOne created no blocklist entry", 400)
        scope = f"site(s) {', '.join(self.sites)}" if self.sites else "the whole account (global)"
        return PushResult(True, ",".join(ids), f"on the blocklist of {scope} for {', '.join(self.os_types)}"
                          + (f"; not added for {'; '.join(failed)}" if failed else ""))

    async def unblock(self, kind, value, ref) -> PushResult:
        if kind != "hash":
            raise self.unsupported(f"removing a {kind} indicator")
        ids = _csv(ref)
        if not ids:
            want = str(value or "").strip().lower()
            body = await self._call("GET", "restrictions", "find blocklist entries", params={
                "value__contains": want, "limit": 100, **({"siteIds": ",".join(self.sites)} if self.sites else {"tenant": "true"})})
            ids = [str(d.get("id")) for d in body.get("data") or []
                   if want in (str(d.get("value") or "").lower(), str(d.get("sha256Value") or "").lower())]
            if not ids:
                return PushResult(True, None, "no blocklist entry with this hash at SentinelOne")
        await self._call("DELETE", "restrictions", "delete blocklist entries", json={"data": {"ids": ids}})
        return PushResult(True, ",".join(ids), f"{len(ids)} blocklist entr{'y' if len(ids) == 1 else 'ies'} deleted")

    # ── network isolation and scan ───────────────────────────────────────
    async def _action(self, host: Host, action: str, what: str, done: str, data: Optional[dict] = None) -> PushResult:
        body = {"filter": {"ids": [host.id]}}
        if data is not None:
            body["data"] = data
        res = await self._call("POST", f"agents/actions/{action}", what, json=body)
        affected = int((res.get("data") or {}).get("affected") or 0)
        if affected < 1:
            raise AvError(f"{what}: SentinelOne accepted the call but no agent was affected (agent id {host.id})", 409)
        return PushResult(True, host.id, done)

    async def isolate_host(self, host, note):
        return await self._action(host, "disconnect", "disconnect from network", "disconnected from the network (the agent still reaches SentinelOne)")

    async def unisolate_host(self, host, note):
        return await self._action(host, "connect", "reconnect to network", "reconnected to the network")

    async def scan(self, host, path=None):
        if path:
            raise self.unsupported("scanning one path (it starts a full disk scan only)")
        return await self._action(host, "initiate-scan", "start a scan", "full disk scan started", data={})
