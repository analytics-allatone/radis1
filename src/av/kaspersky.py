"""Kaspersky Security Center — Open API over HTTPS (v9.1).

Verified (2026-11) from Kaspersky's KSC Open API reference and worked examples:
  * login     POST https://<ksc>:13299/api/v1.0/login   header
              Authorization: KSCBasic user="<base64 user>", pass="<base64 password>", internal="1"
              (internal="0" for a Windows/domain account); the answer sets the session cookie, or
              Session.StartSession returns a token for the X-KSC-Session header
              (https://avleonov.com/2019/07/17/kaspersky-security-center-11-api-getting-information-about-hosts-and-installed-products/,
              https://support.kaspersky.com/help/KSC/15/KSCAPI/a00575_a82b059280c14360dfb6cce382fbe791a.html)
  * calls     POST /api/v1.0/<Class>.<Method>  JSON body, JSON answer with PxgRetVal / PxgError
  * hosts     HostGroup.FindHosts {wstrFilter, vecFieldsToReturn [KLHST_WKS_HOSTNAME, KLHST_WKS_FQDN,
              KLHST_WKS_DN, KLHST_WKS_OS_NAME, KLHST_WKS_LAST_VISIBLE, KLHST_WKS_IP_LONG], lMaxLifeTime}
              → strAccessor; ChunkAccessor.GetItemsCount {strAccessor} → PxgRetVal;
              ChunkAccessor.GetItemsChunk {strAccessor, nStart, nCount} → pChunk.KLCSP_ITERATOR_ARRAY
  * events    EventProcessingFactory.CreateEventProcessing2 {pFilter {GNRL_EA_SEVERITY, KLEVP_EVENT_HOST,
              …}, vecFieldsToReturn, vecFieldsToOrder, lifetimeSec} → strIteratorId;
              EventProcessing.GetRecordRange {strIteratorId, nStart, nEnd} → pRecords.KLEVP_EVENT_RANGE_ARRAY
              (fields GNRL_EA_SEVERITY, KLEVP_EVENT_HOST, KLEVP_EVENT_HOST_NAME, GNRL_EA_DESCR, GNRL_EA_PARAM_1…,
              KLEVP_EVENT_ID, GNRL_EA_RISE_TIME, KLEVP_EVENT_PRODUCT; wstrEventType e.g. GNRL_EV_VIRUS_FOUND)
              (https://forum.kaspersky.com/topic/ksc-api-use-cases-examples-retrieving-events-hw-sw-inventory-ksc-for-windows-37228/)
  * tasks     Tasks.RunTask {strTask: "<task id>"}  — runs an existing task (e.g. a virus scan task created in
              the console; the task id is a connector option)
Not in the public Open API reference as a documented method: putting a file hash on a KSC-wide block list
(Application Control / KES "Untrusted" lists are policy sections, not an API call), IP/domain blocking and
network isolation (KES "Network Isolation" is driven by EDR policies) → reported unsupported with that
reason. Not verified live here (no KSC in the sandbox).
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from typing import Optional

from av.base import AvConnector, AvError, Detection, Host, PushResult, utc, trim

SEVERITY = {"1": 1, "2": 2, "3": 4, "4": 5}       # KSC GNRL_EA_SEVERITY: 1 info, 2 warning, 3 error, 4 critical
HOST_FIELDS = ["KLHST_WKS_HOSTNAME", "KLHST_WKS_FQDN", "KLHST_WKS_DN", "KLHST_WKS_OS_NAME",
               "KLHST_WKS_LAST_VISIBLE", "KLHST_WKS_IP_LONG"]
EVENT_FIELDS = ["KLEVP_EVENT_ID", "GNRL_EA_SEVERITY", "GNRL_EA_RISE_TIME", "GNRL_EA_DESCR", "KLEVP_EVENT_HOST",
                "KLEVP_EVENT_HOST_NAME", "KLEVP_EVENT_PRODUCT", "GNRL_EA_PARAM_1", "GNRL_EA_PARAM_2",
                "GNRL_EA_PARAM_3", "GNRL_EA_PARAM_5", "KLEVP_EVENT_TYPE"]
DETECTION_TYPES = ("GNRL_EV_VIRUS_FOUND", "GNRL_EV_OBJECT_CURED", "GNRL_EV_OBJECT_DELETED", "GNRL_EV_OBJECT_QUARANTINED",
                   "GNRL_EV_OBJECT_NOTCURED", "GNRL_EV_SUSPICIOUS_OBJECT_FOUND", "GNRL_EV_ATTACK_DETECTED",
                   "GNRL_EV_VIRUS_OUTBREAK", "GNRL_EV_OBJECT_BLOCKED")


def _ksc_ip(v) -> Optional[str]:
    """KLHST_WKS_IP_LONG is a little-endian 32-bit integer."""
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    return ".".join(str((n >> (8 * i)) & 255) for i in range(4))


def _val(v):
    """KSC wraps typed values: {"type": "datetime", "value": "..."}, {"type":"long","value":1}."""
    if isinstance(v, dict) and "value" in v and "type" in v:
        return v["value"]
    return v


class KasperskyConnector(AvConnector):
    vendor = "kaspersky"
    label = "Kaspersky Security Center"
    caps = frozenset({"detections", "hosts", "scan"})

    def __init__(self, creds, config, client=None):
        super().__init__(creds, config, client)
        self.base = (self.config.get("base_url") or "").rstrip("/")
        self._session: Optional[str] = None

    async def _login(self) -> dict:
        if self._session:
            return {"X-KSC-Session": self._session}
        if not self.base:
            raise AvError("the KSC address is missing (e.g. https://ksc.example.com:13299)", 400)
        b = lambda s: base64.b64encode(str(s).encode()).decode()  # noqa: E731
        internal = "1" if str(self.config.get("internal_account", "1")) in ("1", "true", "True") else "0"
        hdr = {"Authorization": f'KSCBasic user="{b(self.creds.get("username", ""))}", pass="{b(self.creds.get("password", ""))}", internal="{internal}"',
               "Content-Type": "application/json"}
        r = await self.client().post(f"{self.base}/api/v1.0/Session.StartSession", headers=hdr, json={})
        if r.status_code != 200:
            raise self._err(r, "KSC login")
        body = r.json() if r.content else {}
        if body.get("PxgError"):
            raise AvError(f"KSC login: {body['PxgError'].get('message') or body['PxgError']}", 401)
        self._session = body.get("PxgRetVal")
        if not self._session:
            raise AvError("KSC did not return a session token", 502)
        return {"X-KSC-Session": self._session}

    async def _call(self, method: str, body: dict, what: str) -> dict:
        h = await self._login()
        r = await self.client().post(f"{self.base}/api/v1.0/{method}", headers={**h, "Content-Type": "application/json"}, json=body)
        if r.status_code >= 400:
            raise self._err(r, what)
        out = r.json() if r.content else {}
        if isinstance(out, dict) and out.get("PxgError"):
            e = out["PxgError"]
            raise AvError(f"{what}: KSC error {e.get('code')} {e.get('message') or ''}".strip(), 400)
        return out

    async def _chunks(self, accessor: str, limit: int = 20000) -> list[dict]:
        n = int((await self._call("ChunkAccessor.GetItemsCount", {"strAccessor": accessor}, "count"))["PxgRetVal"] or 0)
        out, start = [], 0
        while start < min(n, limit):
            cnt = min(1000, n - start)
            body = await self._call("ChunkAccessor.GetItemsChunk", {"strAccessor": accessor, "nStart": start, "nCount": cnt}, "chunk")
            rows = (body.get("pChunk") or {}).get("KLCSP_ITERATOR_ARRAY") or []
            out += [{k: _val(v) for k, v in (x.get("value") if isinstance(x.get("value"), dict) else x).items()} for x in rows]
            if not rows:
                break
            start += cnt
        return out

    async def test(self) -> str:
        body = await self._call("HostGroup.FindHosts", {"wstrFilter": "", "vecFieldsToReturn": ["KLHST_WKS_HOSTNAME"], "lMaxLifeTime": 60}, "find hosts")
        n = int((await self._call("ChunkAccessor.GetItemsCount", {"strAccessor": body["strAccessor"]}, "count"))["PxgRetVal"] or 0)
        return f"logged in; {n} managed host(s)"

    def _host(self, h: dict) -> Host:
        return Host(id=str(h.get("KLHST_WKS_HOSTNAME")), hostname=h.get("KLHST_WKS_FQDN") or h.get("KLHST_WKS_DN"),
                    ips=[x for x in [_ksc_ip(h.get("KLHST_WKS_IP_LONG"))] if x], os=h.get("KLHST_WKS_OS_NAME"),
                    last_seen=utc(h.get("KLHST_WKS_LAST_VISIBLE")), raw=trim(h))

    async def hosts(self) -> list[Host]:
        body = await self._call("HostGroup.FindHosts", {"wstrFilter": "", "vecFieldsToReturn": HOST_FIELDS, "lMaxLifeTime": 120}, "find hosts")
        return [self._host(h) for h in await self._chunks(body["strAccessor"])]

    async def find_host(self, hostname=None, mac=None, host_id=None) -> Optional[Host]:
        if host_id:
            body = await self._call("HostGroup.FindHosts", {"wstrFilter": f'(KLHST_WKS_HOSTNAME = "{host_id}")',
                                                            "vecFieldsToReturn": HOST_FIELDS, "lMaxLifeTime": 60}, "find host")
            rows = await self._chunks(body["strAccessor"], 1)
            return self._host(rows[0]) if rows else None
        if hostname:
            short = hostname.split(".")[0].replace('"', "")
            body = await self._call("HostGroup.FindHosts", {"wstrFilter": f'(KLHST_WKS_DN = "{short}")',
                                                            "vecFieldsToReturn": HOST_FIELDS, "lMaxLifeTime": 60}, "find host")
            rows = await self._chunks(body["strAccessor"], 5)
            for r in rows:
                h = self._host(r)
                if (h.hostname or "").split(".")[0].lower() == short.lower():
                    return h
        return None

    async def detections(self, since: Optional[datetime]) -> list[Detection]:
        since = since or datetime.now(timezone.utc) - timedelta(days=7)
        flt = {"GNRL_EA_SEVERITY": {"type": "long", "value": 2}}        # warning and above; filtered by type below
        body = await self._call("EventProcessingFactory.CreateEventProcessing2",
                                {"pFilter": flt, "vecFieldsToReturn": EVENT_FIELDS,
                                 "vecFieldsToOrder": [{"type": "params", "value": {"Name": "GNRL_EA_RISE_TIME", "Asc": False}}],
                                 "lifetimeSec": 300}, "create event iterator")
        it = body.get("strIteratorId")
        if not it:
            raise AvError("KSC did not return an event iterator", 502)
        out = []
        try:
            start = 0
            while start < 5000:
                rec = await self._call("EventProcessing.GetRecordRange", {"strIteratorId": it, "nStart": start, "nEnd": start + 500}, "read events")
                rows = (rec.get("pRecords") or {}).get("KLEVP_EVENT_RANGE_ARRAY") or []
                if not rows:
                    break
                stop = False
                for x in rows:
                    e = {k: _val(v) for k, v in (x.get("value") if isinstance(x.get("value"), dict) else x).items()}
                    ts = utc(e.get("GNRL_EA_RISE_TIME")) or datetime.now(timezone.utc)
                    if ts < since:
                        stop = True
                        break
                    typ = str(e.get("KLEVP_EVENT_TYPE") or "")
                    if typ and typ not in DETECTION_TYPES:
                        continue
                    sev = str(e.get("GNRL_EA_SEVERITY") or "3")
                    out.append(Detection(
                        vendor_id=str(e.get("KLEVP_EVENT_ID") or f"{e.get('KLEVP_EVENT_HOST')}:{ts.isoformat()}"), ts=ts,
                        host=e.get("KLEVP_EVENT_HOST_NAME"), host_id=e.get("KLEVP_EVENT_HOST"), user=e.get("GNRL_EA_PARAM_3"),
                        file=e.get("GNRL_EA_PARAM_2"), threat=e.get("GNRL_EA_PARAM_1") or e.get("GNRL_EA_DESCR"),
                        severity=SEVERITY.get(sev, 3), action=typ.replace("GNRL_EV_", "").lower() or None,
                        status=None, raw=trim(e)))
                if stop or len(rows) < 500:
                    break
                start += 500
        finally:
            try:
                await self._call("EventProcessing.ReleaseIterator", {"strIteratorId": it}, "release iterator")
            except AvError:
                pass
        return out

    async def scan(self, host, path=None) -> PushResult:
        task = (self.config.get("scan_task_id") or "").strip()
        if not task:
            raise AvError("set the id of a KSC virus-scan task in the connector options (Tasks.RunTask runs an existing task)", 400)
        if path:
            raise AvError("Tasks.RunTask runs the task as configured in KSC — a path cannot be passed", 400)
        await self._call("Tasks.RunTask", {"strTask": task}, "run task")
        return PushResult(True, task, f"KSC task {task} started")
