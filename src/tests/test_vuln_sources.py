"""v9.3 vulnerabilities — pure parts (no database): version comparison (rpm EVR, dpkg, generic) and the OSV
range evaluation, CVSS scores, the OSV / NVD / MSRC / KEV / EPSS clients against httpx.MockTransport (paging,
batching, 429 / 403 back-off, offline), CPE mapping of Windows programs, matching per source, merging, and the
agent's compact inventory encoding round trip.

    cd src && python -m pytest tests/test_vuln_sources.py -q
"""
import asyncio
import importlib.util
import json
import os
import sys
from datetime import date

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vuln import cpe_map, cvss as C, epss as EPSS, kev as KEV, matcher as M, msrc as MSRC, nvd as NVD, osv as OSV   # noqa: E402
from vuln.http import SourceError, WindowLimiter                                                                    # noqa: E402
from vuln.inventory import decode                                                                                   # noqa: E402
from vuln.versions import compare, dpkg_compare, generic_compare, in_osv_range, rpm_compare, rpmvercmp            # noqa: E402
from tests import vuln_fixtures as FX                                                                               # noqa: E402

AGENT_COLLECTOR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "agent", "collectors", "vuln_inventory.py")


def run(c):
    return asyncio.run(c)


def mock(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


# ═══════════════════════════════════ versions ══════════════════════════════════
@pytest.mark.parametrize("a,b,want", [
    ("1.0", "1.0", 0), ("1.0", "1.1", -1), ("1.10", "1.9", 1), ("1.0a", "1.0", 1), ("1.0~rc1", "1.0", -1),
    ("1.0^git1", "1.0", 1), ("1.0^git1", "1.0.1", -1), ("2.17", "2.17.0", -1), ("001", "1", 0), ("1.0.el9_3", "1.0.el9", 1),
    ("5.15.0", "5.15.0a", -1)])
def test_rpmvercmp(a, b, want):
    assert rpmvercmp(a, b) == want
    assert rpmvercmp(b, a) == -want


def test_rpm_evr_epoch_and_release():
    assert rpm_compare("1:3.0.7-24.el9", "1:3.0.7-25.el9_3") == -1
    assert rpm_compare("1:1.0-1", "2.0-1") == 1                      # epoch wins
    assert rpm_compare("2.17-326.0.5.el7_9", "2.17-326.el7_9") == 1  # Oracle Linux respin after RHEL's
    assert rpm_compare("3.0.7", "3.0.7-25.el9") == 0                 # no release on one side: version only
    assert rpm_compare("", "1") is None


@pytest.mark.parametrize("a,b,want", [
    ("3.0.2-0ubuntu1.15", "3.0.2-0ubuntu1.16", -1), ("1.0~rc1-1", "1.0-1", -1), ("1:1.0-1", "2.0-1", 1),
    ("2.35-0ubuntu3.6", "2.35-0ubuntu3.6+b1", -1), ("1.2.3", "1.2.3-0", 0), ("7.88.1-10+deb12u5", "7.88.1-10+deb12u8", -1),
    ("1.0a", "1.0+", -1)])
def test_dpkg(a, b, want):
    assert dpkg_compare(a, b) == want
    assert dpkg_compare(b, a) == -want


def test_generic():
    assert generic_compare("130.0.6723.70", "130.0.6723.91") == -1
    assert generic_compare("8.6.2", "8.6.2.0") == 0
    assert generic_compare("1.1.1w", "1.1.1t") == 1 and generic_compare("1.1.1w", "1.1.1") == 1
    assert generic_compare("2.0rc1", "2.0") == -1 and generic_compare("2.0-beta", "2.0-rc1") == -1
    assert generic_compare("v1", "1") is None and compare("generic", "", "1") is None


def test_osv_ranges():
    ev = [{"introduced": "0"}, {"fixed": "1:3.0.7-25.el9_3"}]
    assert in_osv_range("rpm", "1:3.0.7-24.el9", ev) == (True, "1:3.0.7-25.el9_3")
    assert in_osv_range("rpm", "1:3.0.7-25.el9_3", ev) == (False, None)
    two = [{"introduced": "1.0"}, {"fixed": "1.5"}, {"introduced": "2.0"}, {"fixed": "2.3"}]
    assert in_osv_range("generic", "1.2", two) == (True, "1.5")
    assert in_osv_range("generic", "1.7", two) == (False, None)
    assert in_osv_range("generic", "2.1", two) == (True, "2.3")
    la = [{"introduced": "1.0"}, {"last_affected": "1.4"}]
    assert in_osv_range("generic", "1.4", la) == (True, None) and in_osv_range("generic", "1.5", la) == (False, None)
    lim = [{"introduced": "0"}, {"limit": "2.0"}]
    assert in_osv_range("generic", "2.5", lim) == (False, None) and in_osv_range("generic", "1.5", lim) == (True, None)
    assert in_osv_range("generic", "x", ev)[0] is None                # cannot judge -> no claim


# ═════════════════════════════════════ CVSS ════════════════════════════════════
@pytest.mark.parametrize("vec,score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8), ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8), ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
    ("CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4), ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5), ("AV:N/AC:M/Au:N/C:N/I:P/A:N", 4.3)])
def test_cvss_scores(vec, score):
    assert C.score(vec)[0] == score


def test_severity_buckets_and_words():
    assert C.score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") == (None, "4.0")
    assert [C.bucket(x) for x in (9.0, 8.9, 4.0, 3.9, 0)] == ["critical", "high", "medium", "low", None]
    assert C.severity(None, "Important") == "high" and C.severity(None, "moderate") == "medium" and C.severity(None, None) == "unknown"
    assert C.severity(9.8, "low") == "critical"                       # the score wins over the vendor word


# ══════════════════════════════════════ OSV ════════════════════════════════════
def test_osv_ecosystems():
    assert OSV.ecosystems_for("almalinux", "9.3") == (["AlmaLinux:9"], "source", None)
    assert OSV.ecosystems_for("rocky", "8.10")[0] == ["Rocky Linux:8"]
    assert OSV.ecosystems_for("rhel", "9.4")[0] == ["Red Hat:enterprise_linux:9::baseos", "Red Hat:enterprise_linux:9::appstream"]
    assert OSV.ecosystems_for("debian", "12")[0] == ["Debian:12"]
    assert OSV.ecosystems_for("ubuntu", "22.04", "22.04.4 LTS (Jammy Jellyfish)")[0] == ["Ubuntu:22.04:LTS"]
    assert OSV.ecosystems_for("ubuntu", "23.10", "23.10 (Mantic Minotaur)")[0] == ["Ubuntu:23.10"]
    eco, _, why = OSV.ecosystems_for("ol", "8.9")
    assert eco == [] and "Oracle Linux has no OSV ecosystem" in why


def test_osv_querybatch_chunks_and_pages(monkeypatch):
    monkeypatch.setattr(OSV, "BATCH", 2)
    sent = []

    def h(req):
        body = json.loads(req.content)
        sent.append(body["queries"])
        res = []
        for q in body["queries"]:
            n = q["package"]["name"]
            if n == "big" and "page_token" not in q:
                res.append({"vulns": [{"id": "A-1", "modified": "m"}], "next_page_token": "tok2"})
            elif n == "big":
                assert q["page_token"] == "tok2"
                res.append({"vulns": [{"id": "A-2", "modified": "m"}]})
            else:
                res.append({})
        return httpx.Response(200, json={"results": res})

    qs = [{"package": {"name": n, "ecosystem": "Debian:12"}, "version": "1"} for n in ("big", "a", "b")]
    out = run(OSV.querybatch(qs, mock(h)))
    assert [[v["id"] for v in x] for x in out] == [["A-1", "A-2"], [], []]
    assert [len(s) for s in sent] == [2, 1, 1]                       # 2 + 1 per chunk, then only the paged query
    assert sent[1][0]["package"]["name"] == "big" and len(sent[1]) == 1


def test_osv_quota_and_offline():
    def h429(req):
        return httpx.Response(429, headers={"Retry-After": "7"})
    with pytest.raises(SourceError) as e:
        run(OSV.querybatch([{"package": {"name": "x", "ecosystem": "Debian:12"}, "version": "1"}], mock(h429)))
    assert e.value.quota and e.value.retry_after == 7

    def hoff(req):
        raise httpx.ConnectError("no route", request=req)
    with pytest.raises(SourceError) as e:
        run(OSV.get_vuln("X", mock(hoff)))
    assert e.value.offline and "unreachable" in str(e.value)


def test_osv_retries_5xx_then_succeeds():
    n = {"c": 0}

    def h(req):
        n["c"] += 1
        return httpx.Response(503) if n["c"] == 1 else httpx.Response(200, json=FX.ALSA)
    import vuln.http as H
    orig = H.asyncio.sleep

    async def fast(_):
        return None
    H.asyncio.sleep = fast
    try:
        assert run(OSV.get_vuln("ALSA-2023:6798", mock(h)))["id"] == "ALSA-2023:6798"
    finally:
        H.asyncio.sleep = orig
    assert n["c"] == 2


def test_osv_compact_and_cves():
    c = OSV.compact(FX.ALSA)
    assert c["cves"] == ["CVE-2023-0286", "CVE-2023-0215"] and c["affected"][0]["severity"] == "important"
    assert OSV.cve_ids({"id": "CVE-2024-1", "aliases": ["GHSA-x"], "related": ["CVE-2024-2"]}) == ["CVE-2024-1", "CVE-2024-2"]


# ══════════════════════════════════════ NVD ════════════════════════════════════
def test_nvd_paging_key_and_params():
    seen = []

    def h(req):
        seen.append(req)
        start = int(req.url.params["startIndex"])
        items = [{"cve": dict(FX.CHROME_CVE, id=f"CVE-2024-{start + i:04d}")} for i in range(2 if start < 4 else 1)]
        return httpx.Response(200, json={"resultsPerPage": 2, "startIndex": start, "totalResults": 5, "vulnerabilities": items})
    out = run(NVD.cves_for_product("google", "chrome", api_key="k" * 36, client=mock(h), limiter=WindowLimiter(100, 30)))
    assert len(out) == 5 and len(seen) == 3
    u = str(seen[0].url)
    assert "virtualMatchString=cpe:2.3:a:google:chrome" in u and "resultsPerPage=2000" in u and u.endswith("&noRejected")
    assert seen[0].headers["apiKey"] == "k" * 36
    out = run(NVD.cves_for_product("notepad-plus-plus", "notepad\\+\\+", client=mock(h), limiter=WindowLimiter(100, 30)))
    assert "notepad%5C%2B%5C%2B" in str(seen[-1].url)


def test_nvd_rate_limit_403_and_without_key_limiter():
    def h(req):
        return httpx.Response(403, headers={"message": "Request forbidden by administrative rules."})
    lim = NVD.limiter_for(None)
    assert lim.limit == 5 and lim.window == 30 and NVD.limiter_for("x").limit == 50
    with pytest.raises(SourceError) as e:
        run(NVD.cve("CVE-2024-7971", client=mock(h), limiter=lim))
    assert e.value.quota and lim.wait_seconds() > 20                    # backs off 30 s


def test_window_limiter():
    lim = WindowLimiter(2, 30.0)
    lim.record(0.0)
    lim.record(1.0)
    assert lim.wait_seconds(2.0) == pytest.approx(28.0)
    assert lim.wait_seconds(31.0) == 0.0


def test_nvd_evaluate_is_conservative():
    p = NVD.parse_cve(FX.CHROME_CVE)
    assert p["cvss"] == 8.8 and p["cwe"] == ["CWE-843"] and p["kev_due"] == "2024-09-16"
    assert NVD.evaluate(p, "google", "chrome", "127.0.6533.120") == {"fixed": "128.0.6613.84", "how": "< 128.0.6613.84"}
    assert NVD.evaluate(p, "google", "chrome", "128.0.6613.84") is None
    assert NVD.evaluate(p, "mozilla", "firefox", "1.0") is None
    assert NVD.evaluate(NVD.parse_cve(FX.CHROME_ANDROID_ONLY), "google", "chrome", "1.0") is None       # target_sw android
    assert NVD.evaluate(NVD.parse_cve(FX.CHROME_ALL_VERSIONS), "google", "chrome", "1.0") is None       # "all versions": not reported
    assert NVD.evaluate(NVD.parse_cve(FX.CHROME_ON_LINUX), "google", "chrome", "1.0") is None           # AND linux platform
    w = NVD.evaluate(NVD.parse_cve(FX.CHROME_ON_WINDOWS), "google", "chrome", "127.0.6533.120")
    assert w and w["fixed"] is None and "≤ 127.0.6533.120" in w["how"]
    s = NVD.parse_cve(FX.SEVENZIP_EXACT)
    assert NVD.evaluate(s, "7-zip", "7-zip", "23.00") and NVD.evaluate(s, "7-zip", "7-zip", "23.01") is None
    assert NVD.evaluate(dict(p, status="Rejected"), "google", "chrome", "1.0") is None


# ═════════════════════════════════════ MSRC ════════════════════════════════════
def test_msrc_months_compact_and_os_findings():
    assert MSRC.month_ids(date(2026, 2, 10), 3) == ["2026-Feb", "2026-Jan", "2025-Dec"]
    doc = MSRC.compact(FX.msrc_doc())
    v = next(x for x in doc["vulns"] if x["cve"] == "CVE-2026-20001")
    assert v["exploited"] and v["sev"]["12242"] == "Important" and [f["kb"] for f in v["fixes"]] == ["KB5070001", "KB5070002"]
    os_ = {"name": "Windows 11 Pro", "generation": "11", "display_version": "23H2", "arch": "x64", "build": "22631", "ubr": 4317}
    assert MSRC.product_names(os_) == ["Windows 11 Version 23H2 for x64-based Systems"]
    found, why = MSRC.os_findings([doc], os_)
    assert why is None and [f["cve"] for f in found] == ["CVE-2026-20001"]          # 20002 fixed at .4000 < .4317; 20003 other build
    assert found[0]["kb"] == "KB5070001" and found[0]["fixed_build"] == "10.0.22631.6200" and found[0]["cvss"] == 7.8
    assert MSRC.os_findings([doc], dict(os_, ubr=6200))[0] == []
    assert MSRC.product_names({"name": "Windows Server 2022 Standard", "installation_type": "Server Core"}) == ["Windows Server 2022 (Server Core installation)"]
    assert MSRC.os_findings([doc], {"name": "Windows 7"})[1].startswith("no MSRC product name")
    kb = MSRC.kb_cves([doc])
    assert kb["KB5070001"]["cves"] == ["CVE-2026-20001"] and kb["KB5070001"]["exploited"] and kb["KB5070002"]["severity"] == "critical"


def test_msrc_fetch_404_is_not_an_error():
    def h(req):
        assert req.headers["Accept"] == "application/json" and req.url.path == "/cvrf/v3.0/cvrf/2026-Dec"
        return httpx.Response(404)
    assert run(MSRC.fetch_month("2026-Dec", mock(h))) is None


# ═════════════════════════════════════ KEV / EPSS ══════════════════════════════
def test_kev_parse_and_fallback():
    calls = []

    def h(req):
        calls.append(req.url.host)
        if req.url.host == "www.cisa.gov":
            raise httpx.ConnectError("blocked", request=req)
        return httpx.Response(200, json=FX.kev_doc())
    k = run(KEV.fetch(mock(h)))
    assert calls == ["www.cisa.gov", "raw.githubusercontent.com"] and k["url"].startswith("https://raw.githubusercontent.com/cisagov/kev-data")
    assert k["items"]["CVE-2026-20001"]["ransomware"] is True and k["items"]["CVE-2024-7971"]["due"] == "2026-10-22"
    with pytest.raises(SourceError):
        KEV.parse({"nope": 1})


def test_epss_batches_of_100_and_floats():
    seen = []

    def h(req):
        cves = req.url.params["cve"].split(",")
        seen.append(len(cves))
        return httpx.Response(200, json=FX.epss_answer(cves))
    cves = [f"CVE-2024-{i:05d}" for i in range(230)] + ["GHSA-not-a-cve"]
    out = run(EPSS.scores(cves, mock(h)))
    assert seen == [100, 100, 30] and len(out) == 230
    assert isinstance(out["CVE-2024-00000"]["epss"], float) and out["CVE-2024-00000"]["date"] == "2026-11-05"


# ═════════════════════════════════════ CPE map ═════════════════════════════════
def test_cpe_map_conservative():
    m = cpe_map.map_program({"name": "Google Chrome", "version": "130.0.6723.70", "vendor": "Google LLC"})
    assert (m["vendor"], m["product"], m["version"], m["confidence"]) == ("google", "chrome", "130.0.6723.70", "high")
    assert cpe_map.map_program({"name": "7-Zip 23.01 (x64)", "version": "23.01.00.0", "vendor": "Igor Pavlov"})["version"] == "23.01"
    assert cpe_map.map_program({"name": "Google Chrome", "version": "1", "vendor": "Evil Corp"}) is None      # publisher contradicts
    assert cpe_map.map_program({"name": "Google Chrome", "version": "130.0", "vendor": ""})["confidence"] == "medium"
    assert cpe_map.map_program({"name": "Contoso Payroll", "version": "4.2"}) is None
    assert cpe_map.map_program({"name": "VMware Tools", "version": "12.3.0.22234872", "vendor": "VMware, Inc."})["version"] == "12.3.0"
    assert cpe_map.map_program({"name": "OpenVPN 2.6.8-I001 amd64", "version": "2.6.801", "vendor": "OpenVPN, Inc."})["version"] == "2.6.8"
    assert cpe_map.map_program({"name": "Mozilla Firefox ESR (x64 en-US)", "version": "115.9.1", "vendor": "Mozilla"})["product"] == "firefox_esr"
    assert cpe_map.map_program({"name": "Mozilla Firefox (x64 en-US)", "version": "125.0", "vendor": "Mozilla"})["product"] == "firefox"
    assert cpe_map.map_program({"name": "Google Chrome", "version": "", "vendor": "Google LLC"})["version"] is None
    custom = cpe_map.compile_custom([{"pattern": "^Contoso Payroll", "vendor": "contoso", "product": "payroll"},
                                     {"pattern": "([", "vendor": "x", "product": "y"}, {"pattern": "x", "vendor": "Bad Vendor!", "product": "y"}])
    assert len(custom) == 1
    m = cpe_map.map_program({"name": "Contoso Payroll", "version": "4.2"}, custom)
    assert (m["vendor"], m["confidence"], m["rule"]) == ("contoso", "medium", "custom-1")


# ═════════════════════════════════════ matching ════════════════════════════════
ALMA_INV = {"os_id": "almalinux", "os_version": "9.3", "os_facts": {"family": "linux", "id": "almalinux", "version_id": "9.3"}, "pkg_format": "rpm",
            "items": [{"name": "openssl-libs", "epoch": "1", "version": "3.0.7", "release": "24.el9", "arch": "x86_64", "source": "openssl"},
                      {"name": "openssl", "epoch": "1", "version": "3.0.7", "release": "24.el9", "arch": "x86_64"},
                      {"name": "bash", "epoch": "0", "version": "5.1.8", "release": "6.el9_1", "arch": "x86_64"}],
            "advisories": [{"cve": "CVE-2023-5678", "severity": "moderate", "name": "openssl-libs", "fixed": "1:3.0.7-25.el9_3", "arch": "x86_64"},
                           {"cve": "CVE-2020-0001", "severity": "low", "name": "bash", "fixed": "5.1.8-6.el9_1", "arch": "x86_64"},
                           {"cve": "CVE-2020-0002", "severity": "low", "name": "not-installed", "fixed": "1-1", "arch": "x86_64"}]}


def test_linux_queries_group_binaries_by_source():
    qs, why = M.linux_queries(ALMA_INV)
    assert why is None
    q = {x["name"]: x for x in qs}
    assert set(q) == {"openssl", "bash"} and q["openssl"]["binaries"] == ["openssl-libs", "openssl"]
    assert q["openssl"]["version"] == "1:3.0.7-24.el9" and q["openssl"]["ecosystem"] == "AlmaLinux:9" and q["openssl"]["kind"] == "rpm"
    ubu = {"os_facts": {"id": "ubuntu", "version_id": "22.04", "version": "22.04.4 LTS"}, "pkg_format": "dpkg",
           "items": [{"name": "libssl3", "version": "3.0.2-0ubuntu1.15", "source": "openssl"}, {"name": "openssl", "version": "3.0.2-0ubuntu1.15"}]}
    qs, _ = M.linux_queries(ubu)
    assert [(x["ecosystem"], x["name"], x["version"], x["kind"]) for x in qs] == [("Ubuntu:22.04:LTS", "openssl", "3.0.2-0ubuntu1.15", "dpkg")]
    assert M.linux_queries({"os_facts": {"id": "ol", "version_id": "8.9"}, "items": []})[1].startswith("Oracle Linux")


def test_match_osv_rechecks_ranges():
    qs, _ = M.linux_queries(ALMA_INV)
    ids = [["ALSA-2023:6798", "ALSA-2022:0001"] if q["name"] == "openssl" else [] for q in qs]
    recs = {"ALSA-2023:6798": OSV.compact(FX.ALSA), "ALSA-2022:0001": OSV.compact(FX.ALSA_OLD)}
    cands, dropped = M.match_osv(qs, ids, recs)
    assert dropped == 1                                                   # the old advisory is already fixed on this host
    assert sorted(c["cve"] for c in cands) == ["CVE-2023-0215", "CVE-2023-0286"]
    c = cands[0]
    assert (c["product"], c["fixed_version"], c["advisory"], c["confidence"], c["cvss"]) == ("openssl", "1:3.0.7-25.el9_3", "ALSA-2023:6798", "high", 7.4)
    assert c["packages"] == "openssl-libs, openssl"
    # epoch omitted in the advisory: compared without the installed epoch
    rec = OSV.compact(dict(FX.ALSA, affected=[dict(FX.ALSA["affected"][0], ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.7-25.el9_3"}]}])]))
    assert len(M.match_osv(qs, ids[:1] + ids[1:], {"ALSA-2023:6798": rec, "ALSA-2022:0001": OSV.compact(FX.ALSA_OLD)})[0]) == 2


def test_match_ubuntu_dpkg():
    inv = {"os_facts": {"id": "ubuntu", "version_id": "22.04", "version": "22.04.4 LTS"}, "pkg_format": "dpkg",
           "items": [{"name": "libssl3", "version": "3.0.2-0ubuntu1.15", "source": "openssl"}]}
    qs, _ = M.linux_queries(inv)
    cands, dropped = M.match_osv(qs, [["UBUNTU-CVE-2024-2511"]], {"UBUNTU-CVE-2024-2511": OSV.compact(FX.UBUNTU)})
    assert dropped == 0 and cands[0]["cve"] == "CVE-2024-2511" and cands[0]["vendor_severity"] == "low" and cands[0]["cvss"] is None
    inv["items"][0]["version"] = "3.0.2-0ubuntu1.16"
    qs, _ = M.linux_queries(inv)
    assert M.match_osv(qs, [["UBUNTU-CVE-2024-2511"]], {"UBUNTU-CVE-2024-2511": OSV.compact(FX.UBUNTU)}) == ([], 1)


def test_match_vendor_and_merge():
    v = M.match_vendor(ALMA_INV)
    assert [(c["cve"], c["product"], c["installed_version"]) for c in v] == [("CVE-2023-5678", "openssl", "1:3.0.7-24.el9")]   # bash already at fixed
    osv_c = M._cand(cve="CVE-2023-5678", product="openssl", source="osv", cvss=5.3, summary="from osv")
    merged = M.merge(v + [osv_c, M._cand(cve="CVE-2023-0286", product="openssl", source="osv")])
    m = merged[("CVE-2023-5678", "openssl")]
    assert m["source"] == "vendor" and m["sources"] == ["vendor", "osv"] and m["cvss"] == 5.3 and m["summary"] == "from osv"
    assert len(merged) == 2


def test_windows_matching():
    inv = {"os_facts": {"family": "windows", "name": "Windows 11 Pro", "generation": "11", "display_version": "23H2", "arch": "x64",
                        "build": "22631", "ubr": 4317},
           "items": [{"name": "Google Chrome", "version": "127.0.6533.120", "vendor": "Google LLC"},
                     {"name": "7-Zip 23.00 (x64)", "version": "23.00", "vendor": "Igor Pavlov"},
                     {"name": "Contoso Payroll", "version": "4.2"}]}
    ms, why = M.match_msrc(inv, [MSRC.compact(FX.msrc_doc())])
    assert why is None and ms[0]["cve"] == "CVE-2026-20001" and ms[0]["fix_ref"] == "KB5070001" and ms[0]["installed_version"] == "10.0.22631.4317"
    mapped, unmapped = M.windows_programs(inv)
    assert [x["map"]["product"] for x in mapped] == ["chrome", "7-zip"] and [u["name"] for u in unmapped] == ["Contoso Payroll"]
    n = M.match_nvd(mapped, {("google", "chrome"): [NVD.parse_cve(FX.CHROME_CVE), NVD.parse_cve(FX.CHROME_ON_WINDOWS)],
                             ("7-zip", "7-zip"): [NVD.parse_cve(FX.SEVENZIP_EXACT)]})
    assert sorted((c["cve"], c["product"]) for c in n) == [("CVE-2023-31102", "7-Zip 23.00 (x64)"), ("CVE-2024-0004", "Google Chrome"),
                                                           ("CVE-2024-7971", "Google Chrome")]


# ════════════════════════════════ agent encoding ═══════════════════════════════
def test_agent_encoding_round_trip():
    spec = importlib.util.spec_from_file_location("agent_vuln_inventory", AGENT_COLLECTOR)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    data = {"os": {"family": "linux"}, "pkg_format": "rpm", "items": ALMA_INV["items"] + [{"name": "x", "version": "1", "vendor": "AlmaLinux"}],
            "advisories": ALMA_INV["advisories"], "items_hash": "a" * 64}
    parts = mod.encode(data)
    assert len(parts) == 1
    back = decode(json.loads(json.dumps(parts[0])))
    assert back["items"] == data["items"] and back["advisories"] == data["advisories"] and back["pkg_format"] == "rpm"
