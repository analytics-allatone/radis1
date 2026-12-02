"""Fake antivirus vendor services for the tests (v9.1) — httpx.MockTransport handlers
with the vendors' auth flows and realistic bodies. No live vendor is ever called.

    FakeMde          Entra token + Defender for Endpoint (indicators, alerts, machines, isolate, scan)
    FakeCrowdStrike  OAuth2 token + IOC / alerts / hosts / device actions
    FakeTrend        Vision One (suspicious objects, workbench alerts, endpoints, isolate / restore)
    FakeSophos       Sophos ID token + whoami + SIEM events + endpoint API (blocked items, isolation, scans)
    FakeKsc          KSC Open API (Session.StartSession, HostGroup.FindHosts, ChunkAccessor, events, Tasks.RunTask)
    FakeEset         ESET Connect (password grant, detections, devices)
    FakeSentinelOne  Management API v2.1 (ApiToken header, threats, agents, restrictions, agent actions)
"""
from __future__ import annotations

import json
from urllib.parse import parse_qs

import httpx


def _form(req: httpx.Request) -> dict:
    return {k: v[0] for k, v in parse_qs(req.content.decode()).items()}


def _json(req: httpx.Request):
    return json.loads(req.content.decode() or "null")


class Base:
    def __init__(self):
        self.calls: list[tuple[str, str]] = []
        self.indicators: list[dict] = []
        self.actions: list[dict] = []
        self.fail_auth = False
        self.fail_status: int | None = None       # make every API call answer this status

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=self.transport())


class FakeMde(Base):
    TOKEN = "mde-token-123"

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.calls.append((req.method, req.url.path))
        if req.url.host == "login.microsoftonline.com":
            f = _form(req)
            if self.fail_auth or f.get("client_secret") != "SECRET":
                return httpx.Response(401, json={"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret"})
            assert f["scope"].endswith("/.default")
            return httpx.Response(200, json={"access_token": self.TOKEN, "expires_in": 3599})
        if req.headers.get("Authorization") != f"Bearer {self.TOKEN}":
            return httpx.Response(401, json={"error": {"code": "Unauthorized", "message": "no token"}})
        if self.fail_status:
            return httpx.Response(self.fail_status, json={"error": {"code": "x", "message": "forced"}})
        p = req.url.path
        if p == "/api/machines" or p == "/api/machines/":
            return httpx.Response(200, json={"value": [{"id": "m-1", "computerDnsName": "ws-01.corp.local", "osPlatform": "Windows11",
                                                        "lastSeen": "2026-11-04T08:00:00Z", "lastIpAddress": "10.0.0.5"}]})
        if p == "/api/alerts":
            assert "alertCreationTime ge" in req.url.params.get("$filter", "")
            return httpx.Response(200, json={"value": [
                {"id": "da637", "title": "Suspicious PowerShell", "severity": "High", "status": "New", "category": "Execution",
                 "threatName": "Trojan:PowerShell/Foo", "computerDnsName": "ws-01.corp.local", "machineId": "m-1",
                 "alertCreationTime": "2026-11-04T07:55:12.1234567Z",
                 "evidence": [{"entityType": "File", "sha256": "a" * 64, "sha1": "b" * 40, "fileName": "foo.ps1",
                               "filePath": "C:\\Users\\bob\\foo.ps1", "accountName": "bob"}]}]})
        if p == "/api/indicators" and req.method == "POST":
            body = _json(req)
            assert body["action"] == "Block" and body["title"] and body["description"]
            ind = {"id": str(100 + len(self.indicators)), **body}
            self.indicators.append(ind)
            return httpx.Response(200, json=ind)
        if p == "/api/indicators" and req.method == "GET":
            v = req.url.params.get("$filter", "").split("'")[1] if "'" in req.url.params.get("$filter", "") else None
            return httpx.Response(200, json={"value": [i for i in self.indicators if i["indicatorValue"] == v]})
        if p.startswith("/api/indicators/") and req.method == "DELETE":
            self.indicators = [i for i in self.indicators if i["id"] != p.rsplit("/", 1)[-1]]
            return httpx.Response(204)
        if p.endswith("/isolate") or p.endswith("/unisolate") or p.endswith("/runAntiVirusScan"):
            body = _json(req)
            self.actions.append({"path": p, **body})
            return httpx.Response(201, json={"id": f"act-{len(self.actions)}", "type": p.rsplit('/', 1)[-1], "status": "Pending"})
        return httpx.Response(404, json={"error": {"message": f"no route {p}"}})


class FakeCrowdStrike(Base):
    TOKEN = "cs-token"

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.calls.append((req.method, req.url.path))
        p = req.url.path
        if p == "/oauth2/token":
            f = _form(req)
            if self.fail_auth or f.get("client_secret") != "SECRET":
                return httpx.Response(403, json={"errors": [{"code": 403, "message": "access denied, invalid bearer token"}]})
            return httpx.Response(201, json={"access_token": self.TOKEN, "expires_in": 1799, "token_type": "bearer"})
        if req.headers.get("Authorization") != f"Bearer {self.TOKEN}":
            return httpx.Response(401, json={"errors": [{"code": 401, "message": "access denied"}]})
        if self.fail_status:
            return httpx.Response(self.fail_status, json={"errors": [{"code": self.fail_status, "message": "forced"}]})
        if p == "/devices/queries/devices/v1":
            flt = req.url.params.get("filter", "")
            ids = ["aid-1"] if (not flt or "ws-01" in flt) else []
            return httpx.Response(200, json={"meta": {"pagination": {"total": 1}}, "resources": ids})
        if p == "/devices/entities/devices/v2":
            ids = _json(req)["ids"]
            return httpx.Response(200, json={"resources": [{"device_id": "aid-1", "hostname": "WS-01", "mac_address": "00-11-22-33-44-55",
                                                            "local_ip": "10.0.0.5", "platform_name": "Windows", "last_seen": "2026-11-04T08:00:00Z",
                                                            "status": "normal"} for i in ids if i == "aid-1"]})
        if p == "/alerts/queries/alerts/v2":
            assert "created_timestamp:>" in req.url.params.get("filter", "")
            return httpx.Response(200, json={"resources": ["ldt:aid-1:1"]})
        if p == "/alerts/entities/alerts/v2":
            assert _json(req)["composite_ids"] == ["ldt:aid-1:1"]
            return httpx.Response(200, json={"resources": [{"composite_id": "ldt:aid-1:1", "created_timestamp": "2026-11-04T07:50:00.000Z",
                                                            "severity_name": "Critical", "display_name": "Ransomware behaviour",
                                                            "device": {"hostname": "WS-01", "device_id": "aid-1"}, "user_name": "bob",
                                                            "sha256": "c" * 64, "filename": "evil.exe", "filepath": "C:\\tmp\\evil.exe",
                                                            "pattern_disposition_description": "Process was blocked from execution.",
                                                            "status": "new", "tactic": "Impact", "technique": "Data Encrypted"}]})
        if p == "/iocs/entities/indicators/v1" and req.method == "POST":
            body = _json(req)
            for ind in body["indicators"]:
                assert ind["type"] in ("sha256", "md5", "domain", "ipv4", "ipv6") and ind["action"] in ("prevent", "detect")
                ind = {"id": f"ioc-{len(self.indicators) + 1}", **ind}
                self.indicators.append(ind)
            return httpx.Response(201, json={"resources": self.indicators[-len(body["indicators"]):], "errors": []})
        if p == "/iocs/entities/indicators/v1" and req.method == "DELETE":
            ids = req.url.params.get_list("ids")
            self.indicators = [i for i in self.indicators if i["id"] not in ids]
            return httpx.Response(200, json={"resources": ids, "errors": []})
        if p == "/iocs/combined/indicator/v1":
            v = req.url.params.get("filter", "").split("'")[1]
            return httpx.Response(200, json={"resources": [i for i in self.indicators if i["value"] == v]})
        if p == "/devices/entities/devices-actions/v2":
            name = req.url.params.get("action_name")
            assert name in ("contain", "lift_containment")
            self.actions.append({"action": name, "ids": _json(req)["ids"]})
            return httpx.Response(202, json={"resources": [{"id": i, "path": name} for i in _json(req)["ids"]], "errors": []})
        return httpx.Response(404, json={"errors": [{"message": f"no route {p}"}]})


class FakeTrend(Base):
    KEY = "tm-api-key"

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.calls.append((req.method, req.url.path))
        if req.headers.get("Authorization") != f"Bearer {self.KEY}" or self.fail_auth:
            return httpx.Response(401, json={"error": {"code": "Unauthorized", "message": "invalid token"}})
        if self.fail_status:
            return httpx.Response(self.fail_status, json={"error": {"code": "x", "message": "forced"}})
        p = req.url.path
        if p == "/v3.0/eiqs/endpoints":
            q = req.headers.get("TMV1-Query", "")
            items = [{"agentGuid": "guid-1", "endpointName": {"value": "ws-01"}, "osName": "Windows 11", "ip": {"value": ["10.0.0.5"]},
                      "macAddress": {"value": "00:11:22:33:44:55"}, "lastUsedDateTime": "2026-11-04T08:00:00Z", "isolationStatus": "off"}]
            if q and "ws-01" not in q.lower() and "guid-1" not in q:
                items = []
            return httpx.Response(200, json={"totalCount": len(items), "count": len(items), "items": items})
        if p == "/v3.0/workbench/alerts":
            assert req.url.params.get("startDateTime")
            return httpx.Response(200, json={"totalCount": 1, "count": 1, "items": [
                {"id": "WB-1", "model": "Possible Credential Dumping", "severity": "high", "status": "Open", "investigationStatus": "New",
                 "createdDateTime": "2026-11-04T07:40:00Z",
                 "impactScope": {"entities": [{"entityType": "host", "entityValue": {"guid": "guid-1", "name": "ws-01"}},
                                              {"entityType": "account", "entityValue": "CORP\\bob"}]},
                 "indicators": [{"type": "fileSha256", "value": "d" * 64}, {"type": "fullPath", "value": "C:\\tmp\\mimi.exe"}]}]})
        if p == "/v3.0/threatintel/suspiciousObjects" and req.method == "POST":
            body = _json(req)
            assert isinstance(body, list) and body[0]["scanAction"] == "block"
            self.indicators += body
            return httpx.Response(207, json=[{"status": 201, "headers": [{"name": "Operation-Location", "value": "https://x/v3.0/threatintel/suspiciousObjects/tasks/so-1"}]}])
        if p == "/v3.0/threatintel/suspiciousObjects/delete":
            body = _json(req)
            self.indicators = [i for i in self.indicators if not any(i.get(k) == v for k, v in body[0].items())]
            return httpx.Response(207, json=[{"status": 204}])
        if p in ("/v3.0/response/endpoints/isolate", "/v3.0/response/endpoints/restore"):
            body = _json(req)
            assert body[0].get("agentGuid") or body[0].get("endpointName")
            self.actions.append({"path": p, **body[0]})
            return httpx.Response(207, json=[{"status": 202, "headers": [{"name": "Operation-Location", "value": "https://x/v3.0/response/tasks/task-9"}]}])
        return httpx.Response(404, json={"error": {"message": f"no route {p}"}})


class FakeSophos(Base):
    TOKEN = "sophos-jwt"
    REGION = "https://api-eu01.central.sophos.com"

    def __init__(self):
        super().__init__()
        self.blocked: list[dict] = []
        self.isolated: set[str] = set()
        self.licensed = True

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.calls.append((req.method, req.url.path))
        p = req.url.path
        if req.url.host == "id.sophos.com":
            f = _form(req)
            if self.fail_auth or f.get("client_secret") != "SECRET" or f.get("grant_type") != "client_credentials" or f.get("scope") != "token":
                return httpx.Response(401, json={"errorCode": "customer.invalid_credentials", "message": "Invalid client credentials"})
            return httpx.Response(200, json={"access_token": self.TOKEN, "expires_in": 3600, "token_type": "bearer"})
        if req.headers.get("Authorization") != f"Bearer {self.TOKEN}":
            return httpx.Response(401, json={"error": "Unauthorized"})
        if p == "/whoami/v1":
            return httpx.Response(200, json={"id": "tenant-1", "idType": "tenant", "apiHosts": {"global": "https://api.central.sophos.com", "dataRegion": self.REGION}})
        if req.headers.get("X-Tenant-ID") != "tenant-1":
            return httpx.Response(400, json={"error": "badRequest", "message": "X-Tenant-ID missing"})
        if self.fail_status:
            return httpx.Response(self.fail_status, json={"error": "forced", "message": "forced"})
        if p == "/siem/v1/events":
            assert "from_date" in req.url.params or "cursor" in req.url.params
            return httpx.Response(200, json={"has_more": False, "next_cursor": "c1", "items": [
                {"id": "ev-1", "created_at": "2026-11-04T07:30:00.000Z", "type": "Event::Endpoint::Threat::Detected", "severity": "high",
                 "name": "Malware detected: 'EICAR-AV-Test' at 'C:\\tmp\\eicar.com'", "location": "WS-01", "endpoint_id": "ep-1",
                 "source": "CORP\\bob", "core_remedy_items": {"totalItems": 1, "items": [{"type": "file", "descriptor": "C:\\tmp\\eicar.com", "result": "QUARANTINED",
                                                                                           "sha256": "e" * 64}]}},
                {"id": "ev-2", "created_at": "2026-11-04T07:31:00.000Z", "type": "Event::Endpoint::UpdateSuccess", "severity": "low",
                 "name": "Update succeeded", "location": "WS-01", "endpoint_id": "ep-1"}]})
        if p == "/endpoint/v1/endpoints":
            items = [{"id": "ep-1", "hostname": "WS-01", "os": {"name": "Windows 11"}, "ipv4Addresses": ["10.0.0.5"], "macAddresses": ["00:11:22:33:44:55"],
                      "lastSeenAt": "2026-11-04T08:00:00Z", "isolation": {"status": "isolated" if "ep-1" in self.isolated else "notIsolated"}}]
            hc = req.url.params.get("hostnameContains")
            if hc and hc.lower() not in "ws-01":
                items = []
            return httpx.Response(200, json={"items": items, "pages": {"total": 1, "size": 1}})
        if p == "/endpoint/v1/endpoints/ep-1":
            return httpx.Response(200, json={"id": "ep-1", "hostname": "WS-01", "os": {"name": "Windows 11"}})
        if p == "/endpoint/v1/settings/blocked-items" and req.method == "POST":
            body = _json(req)
            assert body["type"] == "sha256" and body["properties"]["sha256"]
            item = {"id": f"bi-{len(self.blocked) + 1}", **body}
            self.blocked.append(item)
            return httpx.Response(201, json=item)
        if p == "/endpoint/v1/settings/blocked-items" and req.method == "GET":
            return httpx.Response(200, json={"items": self.blocked})
        if p.startswith("/endpoint/v1/settings/blocked-items/") and req.method == "DELETE":
            self.blocked = [b for b in self.blocked if b["id"] != p.rsplit("/", 1)[-1]]
            return httpx.Response(200, json={"deleted": True})
        if p == "/endpoint/v1/endpoints/isolation" and req.method == "POST":
            if not self.licensed:
                return httpx.Response(403, json={"error": "forbidden", "message": "Endpoint isolation requires an XDR or MTR licence"})
            body = _json(req)
            assert body["enabled"] is True and body["ids"]
            self.isolated.update(body["ids"]); self.actions.append(body)
            return httpx.Response(202, json={"items": [{"id": i, "isolation": {"enabled": True}} for i in body["ids"]]})
        if p == "/endpoint/v1/endpoints/ep-1/isolation" and req.method == "PATCH":
            body = _json(req)
            assert body["enabled"] is False
            self.isolated.discard("ep-1"); self.actions.append(body)
            return httpx.Response(202, json={"enabled": False, "comment": body.get("comment")})
        if p == "/endpoint/v1/endpoints/ep-1/scans":
            return httpx.Response(201, json={"id": "scan-1", "status": "requested", "requestedAt": "2026-11-04T08:01:00Z"})
        return httpx.Response(404, json={"error": "notFound", "message": f"no route {p}"})


class FakeKsc(Base):
    SESSION = "ksc-session-token"

    def __init__(self):
        super().__init__()
        self.accessors: dict[str, list[dict]] = {}
        self.ran: list[str] = []

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.calls.append((req.method, req.url.path))
        p = req.url.path
        assert p.startswith("/api/v1.0/")
        method = p[len("/api/v1.0/"):]
        if method == "Session.StartSession":
            auth = req.headers.get("Authorization", "")
            if self.fail_auth or 'user="YXBpLXVzZXI="' not in auth or 'pass="U0VDUkVU"' not in auth or 'internal="1"' not in auth:
                return httpx.Response(200, json={"PxgError": {"code": 1193, "message": "Authentication failed"}})
            return httpx.Response(200, json={"PxgRetVal": self.SESSION})
        if req.headers.get("X-KSC-Session") != self.SESSION:
            return httpx.Response(403, json={"PxgError": {"code": 1193, "message": "No session"}})
        if self.fail_status:
            return httpx.Response(self.fail_status, json={"PxgError": {"code": 1, "message": "forced"}})
        body = _json(req)
        if method == "HostGroup.FindHosts":
            rows = [{"KLHST_WKS_HOSTNAME": "guid-ws01", "KLHST_WKS_FQDN": "ws-01.corp.local", "KLHST_WKS_DN": "WS-01",
                     "KLHST_WKS_OS_NAME": "Microsoft Windows 11", "KLHST_WKS_LAST_VISIBLE": {"type": "datetime", "value": "2026-11-04T08:00:00Z"},
                     "KLHST_WKS_IP_LONG": 83886090}]                    # 10.0.0.5 little-endian
            flt = body.get("wstrFilter") or ""
            if flt and "WS-01" not in flt and "guid-ws01" not in flt:
                rows = []
            acc = f"acc-{len(self.accessors) + 1}"
            self.accessors[acc] = rows
            return httpx.Response(200, json={"strAccessor": acc, "PxgRetVal": len(rows)})
        if method == "ChunkAccessor.GetItemsCount":
            return httpx.Response(200, json={"PxgRetVal": len(self.accessors.get(body["strAccessor"], []))})
        if method == "ChunkAccessor.GetItemsChunk":
            rows = self.accessors.get(body["strAccessor"], [])[body["nStart"]:body["nStart"] + body["nCount"]]
            return httpx.Response(200, json={"pChunk": {"KLCSP_ITERATOR_ARRAY": [{"type": "params", "value": r} for r in rows]}, "PxgRetVal": len(rows)})
        if method == "EventProcessingFactory.CreateEventProcessing2":
            assert "GNRL_EA_SEVERITY" in body["pFilter"]
            return httpx.Response(200, json={"strIteratorId": "it-1"})
        if method == "EventProcessing.GetRecordRange":
            if body["nStart"] > 0:
                return httpx.Response(200, json={"pRecords": {"KLEVP_EVENT_RANGE_ARRAY": []}})
            return httpx.Response(200, json={"pRecords": {"KLEVP_EVENT_RANGE_ARRAY": [
                {"type": "params", "value": {"KLEVP_EVENT_ID": "ev-77", "GNRL_EA_SEVERITY": 4, "KLEVP_EVENT_TYPE": "GNRL_EV_VIRUS_FOUND",
                                             "GNRL_EA_RISE_TIME": {"type": "datetime", "value": "2026-11-04T07:20:00Z"},
                                             "GNRL_EA_DESCR": "Malicious object detected", "KLEVP_EVENT_HOST": "guid-ws01",
                                             "KLEVP_EVENT_HOST_NAME": "WS-01", "GNRL_EA_PARAM_1": "EICAR-Test-File", "GNRL_EA_PARAM_2": "C:\\tmp\\eicar.com",
                                             "GNRL_EA_PARAM_3": "CORP\\bob", "KLEVP_EVENT_PRODUCT": "KES"}},
                {"type": "params", "value": {"KLEVP_EVENT_ID": "ev-78", "GNRL_EA_SEVERITY": 2, "KLEVP_EVENT_TYPE": "KLSRV_EV_LICENSE_CHECK",
                                             "GNRL_EA_RISE_TIME": {"type": "datetime", "value": "2026-11-04T07:21:00Z"}, "GNRL_EA_DESCR": "licence",
                                             "KLEVP_EVENT_HOST": "guid-ws01", "KLEVP_EVENT_HOST_NAME": "WS-01"}}]}})
        if method == "EventProcessing.ReleaseIterator":
            return httpx.Response(200, json={})
        if method == "Tasks.RunTask":
            self.ran.append(body["strTask"])
            return httpx.Response(200, json={})
        return httpx.Response(404, json={"PxgError": {"code": 404, "message": f"no method {method}"}})


class FakeEset(Base):
    TOKEN = "eset-token"

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.calls.append((req.method, req.url.path))
        host, p = req.url.host, req.url.path
        if host.endswith("business-account.iam.eset.systems"):
            f = _form(req)
            if self.fail_auth or f.get("password") != "SECRET" or f.get("grant_type") != "password":
                return httpx.Response(401, json={"error": "invalid_grant", "error_description": "Invalid user credentials"})
            return httpx.Response(200, json={"access_token": self.TOKEN, "expires_in": 3600, "token_type": "Bearer"})
        if req.headers.get("Authorization") != f"Bearer {self.TOKEN}":
            return httpx.Response(401, json={"message": "Unauthenticated"})
        if self.fail_status:
            return httpx.Response(self.fail_status, json={"message": "forced"})
        if host.endswith("device-management.eset.systems") and p == "/v1/devices":
            return httpx.Response(200, json={"devices": [{"uuid": "dev-1", "displayName": "WS-01", "lastSyncTime": "2026-11-04T08:00:00Z"}], "nextPageToken": ""})
        if host.endswith("incident-management.eset.systems") and p == "/v1/detections":
            assert req.url.params.get("start_time") and req.url.params.get("page_size")
            return httpx.Response(200, json={"detections": [
                {"uuid": "det-1", "category": "DETECTION_CATEGORY_MALWARE", "occurTime": "2026-11-04T07:10:00Z", "severityLevel": "SEVERITY_LEVEL_THREAT",
                 "typeName": "Eicar test file", "objectHashSha1": "f" * 40, "objectTypeName": "file", "objectName": "C:\\tmp\\eicar.com",
                 "responses": [{"protectionName": "Real-time file system protection", "description": "cleaned by deleting"}],
                 "context": {"userName": "CORP\\bob", "deviceUuid": "dev-1", "process": {"path": "C:\\Windows\\explorer.exe"}}}],
                "nextPageToken": ""})
        return httpx.Response(404, json={"message": f"no route {host}{p}"})


class FakeSentinelOne(Base):
    """SentinelOne Management API v2.1: cursor paging, one blocklist entry per OS, {"data": {"affected": n}} on actions."""
    TOKEN = "s1-token"
    AGENT = {"id": "1001", "uuid": "u-1001", "computerName": "WS-01", "osName": "Windows 11 Pro", "lastActiveDate": "2026-11-26T08:00:00.000000Z",
             "networkStatus": "connected", "externalIp": "198.51.100.7", "siteId": "55",
             "networkInterfaces": [{"name": "lo", "physical": "00:00:00:00:00:00", "inet": ["127.0.0.1"]},
                                   {"name": "Ethernet", "physical": "00:11:22:33:44:55", "inet": ["10.0.0.5"]}]}

    def __init__(self):
        super().__init__()
        self.status = "connected"
        self.seen_params: list[dict] = []
        self.no_linux = False                 # a console that refuses linux blocklist entries
        self.affected = 1

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.calls.append((req.method, req.url.path))
        if not req.url.path.startswith("/web/api/v2.1/"):
            return httpx.Response(404, json={"errors": [{"title": "Not Found"}]})
        if self.fail_auth or req.headers.get("Authorization") != f"ApiToken {self.TOKEN}":
            return httpx.Response(401, json={"errors": [{"code": 4010010, "title": "Authentication Failed", "detail": "User authentication failed"}]})
        if self.fail_status:
            return httpx.Response(self.fail_status, json={"errors": [{"code": self.fail_status, "title": "forced", "detail": "forced by the test"}]})
        p = req.url.path[len("/web/api/v2.1/"):]
        q = dict(req.url.params)
        self.seen_params.append({"path": p, **q})
        if p == "agents":
            if q.get("ids") and q["ids"] != "1001":
                return httpx.Response(200, json={"data": [], "pagination": {"totalItems": 0, "nextCursor": None}})
            if q.get("computerName__contains") and q["computerName__contains"].lower() not in "ws-01":
                return httpx.Response(200, json={"data": [], "pagination": {"totalItems": 0, "nextCursor": None}})
            return httpx.Response(200, json={"data": [{**self.AGENT, "networkStatus": self.status}], "pagination": {"totalItems": 1, "nextCursor": None}})
        if p == "threats":
            if q.get("cursor") == "page-2":
                assert set(q) == {"cursor", "limit"}, q            # a cursor travels alone with limit
                return httpx.Response(200, json={"data": [{"id": "t-2", "threatInfo": {"createdAt": "2026-11-26T07:00:00.000000Z", "threatName": "pup.exe",
                                                 "classification": "PUA", "confidenceLevel": "suspicious", "mitigationStatus": "not_mitigated",
                                                 "incidentStatus": "unresolved", "sha1": "b" * 40, "filePath": "C:\\tmp\\pup.exe"},
                                                 "agentRealtimeInfo": {"agentComputerName": "WS-01", "agentId": "1001", "agentOsType": "windows"}}],
                                                 "pagination": {"totalItems": 2, "nextCursor": None}})
            assert q.get("createdAt__gte", "").endswith("Z")
            return httpx.Response(200, json={"data": [{"id": "t-1", "threatInfo": {"createdAt": "2026-11-26T07:50:00.000000Z", "threatName": "evil.exe",
                                             "classification": "Ransomware", "confidenceLevel": "malicious", "mitigationStatus": "mitigated",
                                             "incidentStatus": "unresolved", "analystVerdict": "undefined", "sha1": "a" * 40, "sha256": "c" * 64,
                                             "filePath": "C:\\tmp\\evil.exe", "processUser": "CORP\\bob"},
                                             "agentRealtimeInfo": {"agentComputerName": "WS-01", "agentId": "1001", "agentOsType": "windows", "siteName": "HQ"}}],
                                             "pagination": {"totalItems": 2, "nextCursor": "page-2"}})
        if p == "restrictions" and req.method == "POST":
            body = _json(req)
            d = body["data"]
            assert d["type"] == "black_hash" and d["osType"] in ("windows", "macos", "linux") and (d["value"] or d["sha256Value"])
            assert body["filter"] == {"tenant": True} or body["filter"].get("siteIds")
            if self.no_linux and d["osType"] == "linux":
                return httpx.Response(400, json={"errors": [{"code": 4000010, "title": "Validation Error", "detail": "osType linux is not licensed"}]})
            row = {"id": f"r-{len(self.indicators) + 1}", **d, "scope": body["filter"]}
            self.indicators.append(row)
            return httpx.Response(200, json={"data": [row]})
        if p == "restrictions" and req.method == "GET":
            v = q.get("value__contains", "").lower()
            return httpx.Response(200, json={"data": [i for i in self.indicators if v in (i["value"] + i["sha256Value"]).lower()],
                                             "pagination": {"totalItems": len(self.indicators), "nextCursor": None}})
        if p == "restrictions" and req.method == "DELETE":
            ids = _json(req)["data"]["ids"]
            self.indicators = [i for i in self.indicators if i["id"] not in ids]
            return httpx.Response(200, json={"data": {"affected": len(ids)}})
        if p.startswith("agents/actions/"):
            name = p.rsplit("/", 1)[1]
            body = _json(req)
            assert name in ("disconnect", "connect", "initiate-scan") and body["filter"]["ids"]
            if name == "initiate-scan":
                assert body["data"] == {}
            self.actions.append({"action": name, "ids": body["filter"]["ids"]})
            if self.affected and name in ("disconnect", "connect"):
                self.status = "disconnected" if name == "disconnect" else "connected"
            return httpx.Response(200, json={"data": {"affected": self.affected}})
        return httpx.Response(404, json={"errors": [{"title": f"no route {p}"}]})
