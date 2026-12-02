"""Fixtures for the v9.3 vulnerability tests, shaped after the documented answers:

  OSV      POST /v1/querybatch -> {"results": [{"vulns": [{"id", "modified"}], "next_page_token"?}]}
           GET /v1/vulns/{id}  -> OSV schema record (AlmaLinux ALSA / Ubuntu UBUNTU-CVE style)
  NVD      CVE API 2.0 page {resultsPerPage, startIndex, totalResults, vulnerabilities[{cve}]}
  MSRC     CVRF v3.0 monthly document (ProductTree / Vulnerability / Threats / Remediations / CVSSScoreSets)
  KEV      known_exploited_vulnerabilities.json (catalogVersion, dateReleased, count, vulnerabilities[])
  EPSS     {status, status-code, version, access, total, offset, limit, data[{cve, epss, percentile, date}]}

The CVE ids and versions are real-world shaped but the records are written for the tests — nothing here
is shown to a user or stored outside the test database.
"""
import json
from urllib.parse import parse_qs, urlparse

import httpx

ALSA = {"id": "ALSA-2023:6798", "summary": "Moderate: openssl security update", "modified": "2024-01-02T00:00:00Z",
        "published": "2023-11-07T00:00:00Z", "upstream": ["CVE-2023-0286", "CVE-2023-0215"],
        "affected": [{"package": {"ecosystem": "AlmaLinux:9", "name": "openssl"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:3.0.7-25.el9_3"}]}],
                      "ecosystem_specific": {"severity": "important"}}],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:H"}]}
ALSA_OLD = {"id": "ALSA-2022:0001", "summary": "openssl update (already installed)", "modified": "2022-01-01T00:00:00Z",
            "upstream": ["CVE-2021-3711"],
            "affected": [{"package": {"ecosystem": "AlmaLinux:9", "name": "openssl"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:3.0.1-5.el9"}]}]}]}
UBUNTU = {"id": "UBUNTU-CVE-2024-2511", "modified": "2024-05-01T00:00:00Z", "upstream": ["CVE-2024-2511"],
          "affected": [{"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "openssl"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.2-0ubuntu1.16"}]}]}],
          "severity": [{"type": "Ubuntu", "score": "low"}]}

CHROME_CVE = {"id": "CVE-2024-7971", "published": "2024-08-21T21:15:09.300", "lastModified": "2024-08-27T10:00:00.000",
              "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "Type confusion in V8 in Google Chrome prior to 128.0.6613.84."}],
              "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {
                  "version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "baseScore": 8.8, "baseSeverity": "HIGH"}}]},
              "weaknesses": [{"description": [{"lang": "en", "value": "CWE-843"}]}],
              "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
                  {"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "versionEndExcluding": "128.0.6613.84",
                   "matchCriteriaId": "A"}]}]}],
              "cisaExploitAdd": "2024-08-26", "cisaActionDue": "2024-09-16", "references": [{"url": "https://chromereleases.googleblog.com/"}]}
CHROME_ANDROID_ONLY = {"id": "CVE-2024-0001", "vulnStatus": "Analyzed", "metrics": {},
                       "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
                           {"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:android:*:*", "versionEndExcluding": "999"}]}]}]}
CHROME_ALL_VERSIONS = {"id": "CVE-2010-0002", "vulnStatus": "Analyzed", "metrics": {},
                       "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
                           {"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"}]}]}]}
CHROME_ON_LINUX = {"id": "CVE-2024-0003", "vulnStatus": "Analyzed", "metrics": {},
                   "configurations": [{"operator": "AND", "nodes": [
                       {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "versionEndExcluding": "999"}]},
                       {"operator": "OR", "cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"}]}]}]}
CHROME_ON_WINDOWS = {"id": "CVE-2024-0004", "vulnStatus": "Analyzed", "metrics": {},
                     "configurations": [{"operator": "AND", "nodes": [
                         {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*",
                                                          "versionStartIncluding": "120.0", "versionEndIncluding": "127.0.6533.120"}]},
                         {"operator": "OR", "cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]}]}]}
SEVENZIP_EXACT = {"id": "CVE-2023-31102", "vulnStatus": "Analyzed",
                  "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.8, "vectorString": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "version": "3.1"}}]},
                  "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
                      {"vulnerable": True, "criteria": "cpe:2.3:a:7-zip:7-zip:23.00:*:*:*:*:*:*:*"}]}]}]}


def msrc_doc(product_23h2="12242"):
    return {"DocumentTitle": {"Value": "Security Updates"},
            "ProductTree": {"FullProductName": [{"ProductID": product_23h2, "Value": "Windows 11 Version 23H2 for x64-based Systems"},
                                                {"ProductID": "12243", "Value": "Windows 11 Version 24H2 for x64-based Systems"},
                                                {"ProductID": "11800", "Value": "Windows Server 2022"}]},
            "Vulnerability": [
                {"CVE": "CVE-2026-20001", "Title": {"Value": "Windows Kernel Elevation of Privilege Vulnerability"},
                 "Threats": [{"Type": 3, "Description": {"Value": "Important"}, "ProductID": [product_23h2, "12243"]},
                             {"Type": 1, "Description": {"Value": "Publicly Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation Detected"},
                              "ProductID": [product_23h2]}],
                 "CVSSScoreSets": [{"BaseScore": 7.8, "TemporalScore": 7.0, "Vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H/E:F/RL:O/RC:C",
                                    "ProductID": [product_23h2, "12243"]}],
                 "Remediations": [{"Description": {"Value": "5070001"}, "URL": "https://catalog.update.microsoft.com/", "Supercedence": "5066001",
                                   "ProductID": [product_23h2], "Type": 2, "SubType": "Security Update", "FixedBuild": "10.0.22631.6200"},
                                  {"Description": {"Value": "5070002"}, "ProductID": ["12243"], "Type": 2, "SubType": "Security Update",
                                   "FixedBuild": "10.0.26100.7100"},
                                  {"Description": {"Value": "Release Notes"}, "ProductID": [product_23h2], "Type": 5}]},
                {"CVE": "CVE-2026-20002", "Title": {"Value": "Already fixed on this build"},
                 "Threats": [{"Type": 3, "Description": {"Value": "Critical"}, "ProductID": [product_23h2]}],
                 "CVSSScoreSets": [{"BaseScore": 9.8, "Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "ProductID": [product_23h2]}],
                 "Remediations": [{"Description": {"Value": "5060001"}, "ProductID": [product_23h2], "Type": 2, "FixedBuild": "10.0.22631.4000"}]},
                {"CVE": "CVE-2026-20003", "Title": {"Value": "Other build line"},
                 "Threats": [{"Type": 3, "Description": {"Value": "Critical"}, "ProductID": ["12243"]}],
                 "Remediations": [{"Description": {"Value": "5070002"}, "ProductID": ["12243"], "Type": 2, "FixedBuild": "10.0.26100.7100"}]}]}


def kev_doc(cves=("CVE-2024-7971", "CVE-2026-20001")):
    return {"title": "CISA Catalog of Known Exploited Vulnerabilities", "catalogVersion": "2026.11.04", "dateReleased": "2026-11-04T20:00:05.774Z",
            "count": len(cves), "vulnerabilities": [{"cveID": c, "vendorProject": "Vendor", "product": "Product", "vulnerabilityName": f"{c} test entry",
                                                     "dateAdded": "2026-10-01", "shortDescription": "x", "requiredAction": "Apply updates.",
                                                     "dueDate": "2026-10-22", "knownRansomwareCampaignUse": "Known" if c.endswith("1") else "Unknown",
                                                     "notes": "", "cwes": []} for c in cves]}


def epss_answer(cves, offset=0, limit=100):
    rows = [{"cve": c, "epss": f"{0.9 - i * 0.01:.9f}", "percentile": f"{0.99 - i * 0.001:.9f}", "date": "2026-11-05"} for i, c in enumerate(cves)]
    return {"status": "OK", "status-code": 200, "version": "1.0", "access": "public", "total": len(rows), "offset": offset, "limit": limit,
            "data": rows[offset:offset + limit]}


class FakeSources:
    """One httpx.MockTransport handler for OSV, NVD, MSRC, KEV and EPSS; `offline` makes a host refuse connections."""

    def __init__(self, osv_map=None, records=None, nvd_products=None, nvd_cves=None, msrc_month=None, msrc_doc_=None, kev=None):
        self.osv_map = osv_map or {}          # (ecosystem, name) -> [ids]
        self.records = records or {}
        self.nvd_products = nvd_products or {}  # "vendor:product" -> [cve objects]
        self.nvd_cves = nvd_cves or {}
        self.msrc_month, self.msrc_doc = msrc_month, msrc_doc_
        self.kev = kev or kev_doc()
        self.offline: set = set()
        self.calls: list = []

    def handler(self, req: httpx.Request) -> httpx.Response:
        host, path = req.url.host, req.url.path
        self.calls.append((req.method, host, str(req.url)))
        if host in self.offline:
            raise httpx.ConnectError("connection refused", request=req)
        if host == "api.osv.dev" and path == "/v1/querybatch":
            body = json.loads(req.content)
            res = []
            for q in body["queries"]:
                ids = self.osv_map.get((q["package"]["ecosystem"], q["package"]["name"]), [])
                res.append({"vulns": [{"id": i, "modified": self.records[i]["modified"]} for i in ids]} if ids else {})
            return httpx.Response(200, json={"results": res})
        if host == "api.osv.dev" and path.startswith("/v1/vulns/"):
            vid = path.rsplit("/", 1)[1]
            return httpx.Response(200, json=self.records[vid]) if vid in self.records else httpx.Response(404, json={"code": 5})
        if host == "services.nvd.nist.gov":
            qs = parse_qs(urlparse(str(req.url)).query, keep_blank_values=True)
            if "cveId" in qs:
                c = self.nvd_cves.get(qs["cveId"][0])
                items = [{"cve": c}] if c else []
                return httpx.Response(200, json={"resultsPerPage": len(items), "startIndex": 0, "totalResults": len(items), "vulnerabilities": items})
            vms = qs.get("virtualMatchString", [""])[0]
            key = ":".join(vms.split(":")[3:5])
            items = [{"cve": c} for c in self.nvd_products.get(key, [])]
            return httpx.Response(200, json={"resultsPerPage": len(items), "startIndex": 0, "totalResults": len(items), "format": "NVD_CVE",
                                             "version": "2.0", "timestamp": "2026-11-06T00:00:00.000", "vulnerabilities": items})
        if host == "api.msrc.microsoft.com":
            mid = path.rsplit("/", 1)[1]
            if mid == self.msrc_month and self.msrc_doc is not None:
                return httpx.Response(200, json=self.msrc_doc)
            return httpx.Response(404, json={"error": "not found"})
        if host in ("www.cisa.gov", "raw.githubusercontent.com"):
            return httpx.Response(200, json=self.kev)
        if host == "api.first.org":
            cves = (req.url.params.get("cve") or "").split(",")
            return httpx.Response(200, json=epss_answer([c for c in cves if c]))
        return httpx.Response(599, text=f"unexpected {req.url}")

    def client(self):
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handler))
