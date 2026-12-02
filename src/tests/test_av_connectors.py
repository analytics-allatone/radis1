"""Antivirus connectors against fake vendor services (v9.1) — auth flows, detections
parsing, indicator push / removal, host lookup, isolation, and the explicit
"unsupported" answers. No live vendor is called.

    cd src && python -m pytest tests/test_av_connectors.py -q
"""
import asyncio
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from av import vendors as V                      # noqa: E402
from av.base import AvError, Unsupported, Host   # noqa: E402
from tests import fake_av as F                   # noqa: E402

SINCE = datetime.now(timezone.utc) - timedelta(days=1)


_LOOP = asyncio.new_event_loop()


def run(coro):
    return _LOOP.run_until_complete(coro)


def mk(vendor, fake, creds, config=None):
    return V.connector(vendor, creds, config or {}, fake.client())


# ── Microsoft Defender for Endpoint ───────────────────────────────────────
def test_mde_flow():
    f = F.FakeMde()
    c = mk("mde", f, {"tenant_id": "t", "client_id": "app", "client_secret": "SECRET"})
    assert "authenticated" in run(c.test())
    assert f.calls[0][1].endswith("/oauth2/v2.0/token")              # token first, then the read
    dets = run(c.detections(SINCE))
    assert len(dets) == 1 and dets[0].sha256 == "a" * 64 and dets[0].host == "ws-01.corp.local" and dets[0].severity == 4
    assert dets[0].user == "bob" and dets[0].file.endswith("foo.ps1") and dets[0].ts.tzinfo is not None
    r = run(c.block_hash("A" * 64, "test"))
    assert r.ok and r.ref == "100" and f.indicators[0]["indicatorType"] == "FileSha256" and f.indicators[0]["indicatorValue"] == "a" * 64
    assert run(c.block_domain("evil.example", "x")).ok and f.indicators[-1]["indicatorType"] == "DomainName"
    with pytest.raises(AvError, match="CIDR"):
        run(c.block_ip("10.0.0.0/8", "x"))
    assert run(c.unblock("hash", "a" * 64, "100")).ok and all(i["id"] != "100" for i in f.indicators)
    h = run(c.find_host(hostname="WS-01"))
    assert h and h.id == "m-1"
    assert run(c.isolate_host(h, "incident")).ok and f.actions[-1]["IsolationType"] == "Full"
    assert run(c.unisolate_host(h, "done")).ok and f.actions[-1]["path"].endswith("/unisolate")
    assert run(c.scan(h)).ok and f.actions[-1]["ScanType"] == "Quick"
    with pytest.raises(Unsupported):
        run(c.exclusions_add(h, "C:\\x"))


def test_mde_bad_secret_is_a_clear_error_without_the_secret():
    f = F.FakeMde()
    c = mk("mde", f, {"tenant_id": "t", "client_id": "app", "client_secret": "WRONG"})
    with pytest.raises(AvError) as e:
        run(c.test())
    assert "401" in str(e.value) and "authentication failed" in str(e.value) and "WRONG" not in str(e.value)


# ── CrowdStrike ───────────────────────────────────────────────────────────
def test_crowdstrike_flow():
    f = F.FakeCrowdStrike()
    c = mk("crowdstrike", f, {"client_id": "id", "client_secret": "SECRET"}, {"region": "eu-1"})
    assert c.base == "https://api.eu-1.crowdstrike.com"
    assert "1 host" in run(c.test())
    dets = run(c.detections(SINCE))
    assert dets[0].severity == 5 and dets[0].sha256 == "c" * 64 and dets[0].host == "WS-01" and "blocked" in dets[0].action
    r = run(c.block_hash("C" * 64, "ransomware"))
    assert r.ok and f.indicators[0]["action"] == "prevent" and f.indicators[0]["applied_globally"] is True
    r = run(c.block_ip("203.0.113.9", "bad"))
    assert r.ok and f.indicators[-1]["type"] == "ipv4" and f.indicators[-1]["action"] == "detect" and "detect" in r.detail
    with pytest.raises(Unsupported):
        run(c.block_url("https://evil.example/x", "x"))
    assert run(c.unblock("hash", "c" * 64, None)).ok and not [i for i in f.indicators if i["value"] == "c" * 64]
    h = run(c.find_host(hostname="ws-01.corp.local"))
    assert h and h.id == "aid-1" and h.mac == "00-11-22-33-44-55"
    assert run(c.isolate_host(h, "x")).ok and f.actions[-1]["action"] == "contain"
    assert run(c.unisolate_host(h, "x")).ok and f.actions[-1]["action"] == "lift_containment"
    with pytest.raises(Unsupported):
        run(c.scan(h))


def test_crowdstrike_rate_limit_is_reported():
    f = F.FakeCrowdStrike()
    c = mk("crowdstrike", f, {"client_id": "id", "client_secret": "SECRET"})
    f.fail_status = 429
    with pytest.raises(AvError) as e:
        run(c.detections(SINCE))
    assert e.value.status == 429 and "rate-limit" in str(e.value)


# ── SentinelOne (v9.22.0) ─────────────────────────────────────────────────
S1 = {"base_url": "https://acme.sentinelone.net/"}


def test_sentinelone_flow():
    f = F.FakeSentinelOne()
    c = mk("sentinelone", f, {"api_token": "s1-token"}, S1)
    assert c.base == "https://acme.sentinelone.net" and "1 agent" in run(c.test())
    assert f.calls[0] == ("GET", "/web/api/v2.1/agents")
    dets = run(c.detections(SINCE))                                    # two pages, followed by cursor
    assert [d.vendor_id for d in dets] == ["t-1", "t-2"]
    d = dets[0]
    assert d.severity == 5 and d.sha256 == "c" * 64 and d.sha1 == "a" * 40 and d.host == "WS-01" and d.host_id == "1001"
    assert d.action == "mitigated" and d.status == "unresolved" and d.user == "CORP\\bob" and "Ransomware" in d.threat
    assert dets[1].severity == 3 and dets[1].sha256 is None            # suspicious; SHA-1 only
    hosts = run(c.hosts())
    assert hosts[0].mac == "00:11:22:33:44:55" and "10.0.0.5" in hosts[0].ips and hosts[0].isolated is False   # not the loopback MAC
    h = run(c.find_host(hostname="ws-01.corp.local"))
    assert h and h.id == "1001"
    assert run(c.find_host(hostname="other-host")) is None
    assert run(c.find_host(host_id="1001")).hostname == "WS-01" and run(c.find_host(host_id="9")) is None
    assert run(c.find_host(mac="00-11-22-33-44-55")).id == "1001"
    # the blocklist: one entry per operating system, account wide
    r = run(c.block_hash("C" * 64, "ransomware"))
    assert r.ok and r.ref == "r-1,r-2,r-3" and "whole account" in r.detail
    assert [i["osType"] for i in f.indicators] == ["windows", "macos", "linux"]
    assert all(i["sha256Value"] == "c" * 64 and i["value"] == "" and i["scope"] == {"tenant": True} for i in f.indicators)
    assert run(c.unblock("hash", "c" * 64, r.ref)).ok and f.indicators == []
    run(c.block_hash("c" * 64, "again"))
    r = run(c.unblock("hash", "C" * 64, None))                         # no stored ref: found by value
    assert r.ok and "3 blocklist entries" in r.detail and f.indicators == []
    assert "no blocklist entry" in run(c.unblock("hash", "d" * 64, None)).detail
    # isolation and scan
    assert run(c.isolate_host(h, "x")).ok and f.actions[-1] == {"action": "disconnect", "ids": ["1001"]}
    assert run(c.find_host(host_id="1001")).isolated is True
    assert run(c.unisolate_host(h, "x")).ok and f.actions[-1]["action"] == "connect"
    assert run(c.scan(h)).ok and f.actions[-1]["action"] == "initiate-scan"
    for call in (c.block_ip("203.0.113.9", "x"), c.block_domain("evil.example", "x"), c.block_url("https://evil.example/x", "x"),
                 c.scan(h, "C:\\tmp"), c.unblock("ip", "203.0.113.9", None)):
        with pytest.raises(Unsupported):
            run(call)


def test_sentinelone_sites_scope_reads_and_blocklist():
    f = F.FakeSentinelOne()
    c = mk("sentinelone", f, {"api_token": "s1-token"}, {**S1, "site_ids": "55, 77", "os_types": "windows,solaris"})
    run(c.test()); run(c.detections(SINCE)); run(c.block_hash("c" * 64, "x"))
    assert all(p.get("siteIds") == "55,77" for p in f.seen_params if p["path"] in ("agents", "threats") and "cursor" not in p)
    assert [i["osType"] for i in f.indicators] == ["windows"] and f.indicators[0]["scope"] == {"siteIds": ["55", "77"]}


def test_sentinelone_errors_are_said_in_words():
    f = F.FakeSentinelOne()
    with pytest.raises(AvError) as e:                                   # no console URL
        run(mk("sentinelone", f, {"api_token": "s1-token"}).test())
    assert "console URL is required" in str(e.value) and f.calls == []
    with pytest.raises(AvError) as e:
        run(mk("sentinelone", f, {"api_token": "wrong"}, S1).test())
    assert e.value.status == 401 and "authentication failed" in str(e.value) and "wrong" not in str(e.value)
    c = mk("sentinelone", f, {"api_token": "s1-token"}, S1)
    f.no_linux = True                                                   # one OS refused: the others are kept and it says so
    r = run(c.block_hash("c" * 64, "x"))
    assert r.ok and r.ref == "r-1,r-2" and "not added for linux" in r.detail and "not licensed" in r.detail
    f.affected = 0                                                      # accepted, but no agent was touched
    with pytest.raises(AvError) as e:
        run(c.isolate_host(Host(id="1001"), "x"))
    assert "no agent was affected" in str(e.value)
    f.fail_status = 429
    with pytest.raises(AvError) as e:
        run(c.detections(SINCE))
    assert e.value.status == 429 and "rate-limit" in str(e.value)


# ── Trend Vision One ──────────────────────────────────────────────────────
def test_trend_flow():
    f = F.FakeTrend()
    c = mk("trendmicro", f, {"api_key": "tm-api-key"}, {"region": "sg"})
    assert c.base == "https://api.sg.xdr.trendmicro.com"
    assert "authenticated" in run(c.test())
    dets = run(c.detections(SINCE))
    assert dets[0].host == "ws-01" and dets[0].host_id == "guid-1" and dets[0].sha256 == "d" * 64 and dets[0].user == "CORP\\bob"
    assert dets[0].file == "C:\\tmp\\mimi.exe" and dets[0].severity == 4
    r = run(c.block_hash("D" * 64, "x"))
    assert r.ok and f.indicators[0]["fileSha256"] == "d" * 64 and f.indicators[0]["daysToExpiration"] == -1
    assert run(c.block_url("https://evil.example/p", "x")).ok and "url" in f.indicators[-1]
    assert run(c.unblock("hash", "d" * 64, None)).ok and not [i for i in f.indicators if i.get("fileSha256")]
    h = run(c.find_host(hostname="WS-01"))
    assert h and h.id == "guid-1"
    assert run(c.isolate_host(h, "x")).ok and f.actions[-1]["agentGuid"] == "guid-1"
    assert run(c.unisolate_host(h, "x")).ok and f.actions[-1]["path"].endswith("/restore")
    f.fail_auth = True
    with pytest.raises(AvError, match="401"):
        run(c.test())


# ── Sophos Central ────────────────────────────────────────────────────────
def test_sophos_flow():
    f = F.FakeSophos()
    c = mk("sophos", f, {"client_id": "id", "client_secret": "SECRET"})
    msg = run(c.test())
    assert "tenant-1" in msg and "api-eu01" in msg
    assert [p for _, p in f.calls[:3]] == ["/api/v2/oauth2/token", "/whoami/v1", "/endpoint/v1/endpoints"]
    dets = run(c.detections(SINCE))
    assert len(dets) == 1 and dets[0].threat.startswith("Malware detected") and dets[0].sha256 == "e" * 64 and dets[0].action == "QUARANTINED"
    r = run(c.block_hash("E" * 64, "x"))
    assert r.ok and r.ref == "bi-1" and f.blocked[0]["properties"]["sha256"] == "e" * 64
    assert run(c.unblock("hash", "e" * 64, None)).ok and not f.blocked
    with pytest.raises(Unsupported):
        run(c.block_ip("1.2.3.4", "x"))
    h = run(c.find_host(hostname="ws-01"))
    assert h and h.id == "ep-1" and h.isolated is False
    assert run(c.isolate_host(h, "x")).ok and "ep-1" in f.isolated
    assert run(c.unisolate_host(h, "x")).ok and "ep-1" not in f.isolated
    assert "requested" in run(c.scan(h)).detail
    f.licensed = False
    with pytest.raises(AvError) as e:
        run(c.isolate_host(h, "x"))
    assert e.value.status == 403 and "licence" in str(e.value)


def test_sophos_partner_credential_is_refused():
    f = F.FakeSophos()
    orig = f.handler

    def h(req):
        r = orig(req)
        if req.url.path == "/whoami/v1":
            import httpx
            return httpx.Response(200, json={"id": "p-1", "idType": "partner", "apiHosts": {}})
        return r
    import httpx
    c = V.connector("sophos", {"client_id": "id", "client_secret": "SECRET"}, {}, httpx.AsyncClient(transport=httpx.MockTransport(h)))
    with pytest.raises(AvError, match="partner"):
        run(c.test())


# ── Kaspersky ─────────────────────────────────────────────────────────────
def test_kaspersky_flow():
    f = F.FakeKsc()
    c = mk("kaspersky", f, {"username": "api-user", "password": "SECRET"}, {"base_url": "https://ksc.corp.local:13299", "scan_task_id": "1326"})
    assert "1 managed host" in run(c.test())
    hosts = run(c.hosts())
    assert hosts[0].hostname == "ws-01.corp.local" and hosts[0].ips == ["10.0.0.5"] and hosts[0].id == "guid-ws01"
    dets = run(c.detections(SINCE - timedelta(days=30)))
    assert len(dets) == 1 and dets[0].threat == "EICAR-Test-File" and dets[0].severity == 5 and dets[0].action == "virus_found"
    assert dets[0].file == "C:\\tmp\\eicar.com" and dets[0].user == "CORP\\bob"
    assert ("POST", "/api/v1.0/EventProcessing.ReleaseIterator") in f.calls
    h = run(c.find_host(hostname="WS-01"))
    assert h and h.id == "guid-ws01"
    assert run(c.scan(h)).ok and f.ran == ["1326"]
    with pytest.raises(Unsupported, match="does not support"):
        run(c.block_hash("a" * 64, "x"))
    with pytest.raises(Unsupported):
        run(c.isolate_host(h, "x"))


def test_kaspersky_wrong_password():
    f = F.FakeKsc()
    c = mk("kaspersky", f, {"username": "api-user", "password": "nope"}, {"base_url": "https://ksc.corp.local:13299"})
    with pytest.raises(AvError, match="Authentication failed"):
        run(c.test())


# ── ESET ──────────────────────────────────────────────────────────────────
def test_eset_flow():
    f = F.FakeEset()
    c = mk("eset", f, {"username": "api@corp.local", "password": "SECRET"}, {"region": "eu"})
    assert "authenticated" in run(c.test())
    dets = run(c.detections(SINCE))
    assert dets[0].host == "WS-01" and dets[0].sha1 == "f" * 40 and dets[0].sha256 is None and dets[0].severity == 4
    assert dets[0].action == "Real-time file system protection" and dets[0].file == "C:\\Windows\\explorer.exe"
    with pytest.raises(Unsupported):
        run(c.block_hash("a" * 64, "x"))
    with pytest.raises(Unsupported):
        run(c.isolate_host(Host(id="dev-1"), "x"))
    f.fail_auth = True
    c2 = mk("eset", f, {"username": "api@corp.local", "password": "SECRET"})
    with pytest.raises(AvError, match="401"):
        run(c2.test())


# ── catalogue ─────────────────────────────────────────────────────────────
def test_catalogue_capabilities_and_unsupported_reasons():
    cat = {v["vendor"]: v for v in V.catalogue()}
    assert set(cat) == {"defender_local", "mde", "crowdstrike", "sentinelone", "trendmicro", "sophos", "kaspersky", "eset"}
    assert set(cat["sentinelone"]["caps"]) == {"detections", "block_hash", "unblock", "isolate", "scan", "hosts"}   # v9.22.0
    assert [f["key"] for f in cat["sentinelone"]["fields"]] == ["api_token"] and cat["sentinelone"]["fields"][0]["secret"]
    assert "block_hash" in cat["mde"]["caps"] and "block_hash" not in cat["kaspersky"]["caps"]
    assert "isolate" in cat["crowdstrike"]["caps"] and "isolate" not in cat["eset"]["caps"]
    for v in cat.values():
        assert v["unsupported"] and v["docs"].startswith("https://") and v["needs"]
    assert all(f["key"] == "client_secret" and f["secret"] for f in cat["mde"]["fields"] if f["key"] == "client_secret")
    with pytest.raises(ValueError):
        V.connector("norton", {}, {})
