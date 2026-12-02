"""NVD CVE API 2.0 client and CPE applicability evaluation (v9.3).

API (https://nvd.nist.gov/developers/vulnerabilities, https://nvd.nist.gov/developers/start-here):
  GET https://services.nvd.nist.gov/rest/json/cves/2.0
      ?virtualMatchString=cpe:2.3:a:<vendor>:<product>   every CVE whose applicability statement
                                                         names that product (all versions)
      &resultsPerPage=2000&startIndex=<n>                paging (2000 is the maximum page)
      &noRejected                                        flag without a value: no rejected CVEs
      &lastModStartDate=…&lastModEndDate=…               incremental refresh (≤ 120 consecutive days)
      ?cveId=CVE-…                                       one CVE (CVSS / description enrichment)
  Header `apiKey: <key>` (optional). Rate limits: 5 requests per rolling 30 s without a key,
  50 per 30 s with one; NVD answers 403 (with a `message` header) when they are exceeded.
  Response: {resultsPerPage, startIndex, totalResults, format, version, timestamp,
             vulnerabilities: [{cve: {id, published, lastModified, vulnStatus, descriptions[{lang,value}],
                                      metrics{cvssMetricV40|V31|V30|V2: [{type Primary|Secondary,
                                              cvssData{baseScore, baseSeverity, vectorString, version}}]},
                                      configurations[{operator?, nodes[{operator, negate, cpeMatch[{vulnerable,
                                              criteria, matchCriteriaId, versionStartIncluding|Excluding,
                                              versionEndIncluding|Excluding}]}]}],
                                      cisaExploitAdd?, cisaActionDue?, references[]}}]}
  The NVD pages are rendered in the browser; the parameter descriptions were cross-checked with
  nvdlib (which mirrors them) and the rate limits with the Yocto cve-update patch citing
  https://nvd.nist.gov/developers/start-here#RateLimits.

Matching is conservative (a wrong match is worse than none):
  * only cpeMatch entries with vulnerable=true whose part/vendor/product equal the mapped CPE;
  * a version range (versionStart*/versionEnd*) or an exact version in the criteria is required —
    "all versions" (`*` without a range) is NOT reported;
  * target_sw must be `*`, `-` or windows; criteria naming an update/edition we cannot see are skipped;
  * AND configurations (product running on a platform) count only when every other node names
    Windows (or any OS); a node that requires another application is not assumed.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import quote

import httpx

from vuln import cvss as C
from vuln.http import SourceError, WindowLimiter, request, check
from vuln.versions import generic_compare

BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
SRC = "NVD"


def limiter_for(api_key: Optional[str]) -> WindowLimiter:
    return WindowLimiter(50 if api_key else 5, 30.0)


def _headers(api_key: Optional[str]) -> dict:
    return {"apiKey": api_key} if api_key else {}


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+", "%2B")


async def _get(url: str, client, api_key, limiter) -> dict:
    r = await request(SRC, client, "GET", url, headers=_headers(api_key), limiter=limiter,
                      quota_statuses=(403, 429), quota_default=30.0)
    if r.status_code == 404:
        return {"totalResults": 0, "vulnerabilities": []}
    if r.status_code != 200:
        msg = r.headers.get("message") or (r.text or "")[:160]
        raise SourceError(SRC, f"NVD answered HTTP {r.status_code}: {msg}", status=r.status_code)
    try:
        return r.json()
    except ValueError as e:
        raise SourceError(SRC, "NVD: the answer is not JSON") from e


async def cves_for_product(vendor: str, product: str, *, api_key: Optional[str] = None,
                           client: Optional[httpx.AsyncClient] = None, limiter: Optional[WindowLimiter] = None,
                           since: Optional[datetime] = None, until: Optional[datetime] = None,
                           base: str = BASE, max_pages: int = 25) -> list[dict]:
    """Every CVE naming cpe:2.3:a:<vendor>:<product> (all pages), or only those modified in [since, until]."""
    limiter = limiter or limiter_for(api_key)
    vms = quote(f"cpe:2.3:a:{vendor}:{product}", safe=":*")
    extra = f"&lastModStartDate={_iso(since)}&lastModEndDate={_iso(until or datetime.now(timezone.utc))}" if since else ""
    out, start = [], 0
    for _ in range(max_pages):
        d = await _get(f"{base}?virtualMatchString={vms}&resultsPerPage={PAGE}&startIndex={start}&noRejected{extra}",
                       client, api_key, limiter)
        items = d.get("vulnerabilities") or []
        out.extend(v.get("cve") or {} for v in items)
        total = int(d.get("totalResults") or 0)
        start += int(d.get("resultsPerPage") or len(items) or PAGE)
        if not items or start >= total:
            return out
    raise SourceError(SRC, f"{vendor}:{product}: more than {max_pages} pages")


async def cve(cve_id: str, *, api_key: Optional[str] = None, client: Optional[httpx.AsyncClient] = None,
              limiter: Optional[WindowLimiter] = None, base: str = BASE) -> Optional[dict]:
    d = await _get(f"{base}?cveId={quote(cve_id)}", client, api_key, limiter or limiter_for(api_key))
    items = d.get("vulnerabilities") or []
    return (items[0].get("cve") or None) if items else None


# ═════════════════════════════════ parsing ═════════════════════════════════════
def best_cvss(metrics: dict) -> tuple[Optional[float], Optional[str], Optional[str]]:
    """(base score, vector, version) — Primary v3.1, then v3.0, then v4.0, then v2."""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        lst = (metrics or {}).get(key) or []
        if not lst:
            continue
        m = next((x for x in lst if x.get("type") == "Primary"), lst[0])
        d = m.get("cvssData") or {}
        if d.get("baseScore") is not None:
            return float(d["baseScore"]), d.get("vectorString"), str(d.get("version") or key[-2:])
    return None, None, None


def parse_cve(obj: dict) -> dict:
    """The compact form the cache keeps."""
    desc = next((d.get("value") for d in (obj.get("descriptions") or []) if d.get("lang") == "en"), None)
    score, vector, ver = best_cvss(obj.get("metrics") or {})
    cwe = []
    for w in obj.get("weaknesses") or []:
        for d in w.get("description") or []:
            v = d.get("value")
            if v and v.startswith("CWE-") and v not in cwe:
                cwe.append(v)
    return {"id": obj.get("id"), "published": obj.get("published"), "last_modified": obj.get("lastModified"),
            "status": obj.get("vulnStatus"), "summary": (desc or "")[:600], "cvss": score, "cvss_vector": vector,
            "cvss_version": ver, "cwe": cwe[:5], "kev_added": obj.get("cisaExploitAdd"), "kev_due": obj.get("cisaActionDue"),
            "references": [r.get("url") for r in (obj.get("references") or [])[:8] if r.get("url")],
            "configurations": obj.get("configurations") or []}


_SPLIT = re.compile(r"(?<!\\):")


def split_cpe(cpe: str) -> Optional[list[str]]:
    """cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other -> 11 fields."""
    p = _SPLIT.split(cpe or "")
    if len(p) != 13 or p[0] != "cpe" or p[1] != "2.3":
        return None
    return p[2:]


def _unesc(s: str) -> str:
    return s.replace("\\", "").lower()


def _version_ok(cm: dict, version: str) -> tuple[Optional[bool], Optional[str], str]:
    """(matches?, fixed version, how) for one cpeMatch against an installed version."""
    f = split_cpe(cm.get("criteria") or "")
    if not f:
        return None, None, ""
    cver, upd = f[3], f[4]
    if upd not in ("*", "-"):
        return None, None, "criteria names an update level"
    keys = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
    rng = {k: cm[k] for k in keys if cm.get(k)}
    if cver not in ("*", "-"):
        c = generic_compare(version, _unesc(cver))
        if c is None:
            return None, None, ""
        return c == 0, None, f"= {_unesc(cver)}"
    if not rng:
        return None, None, "all versions (not reported)"
    for k, v in rng.items():
        c = generic_compare(version, v)
        if c is None:
            return None, None, ""
        if (k == "versionStartIncluding" and c < 0) or (k == "versionStartExcluding" and c <= 0) or \
           (k == "versionEndIncluding" and c > 0) or (k == "versionEndExcluding" and c >= 0):
            return False, None, ""
    fixed = rng.get("versionEndExcluding")
    how = " ".join(f"{'≥' if k == 'versionStartIncluding' else '>' if k == 'versionStartExcluding' else '≤' if k == 'versionEndIncluding' else '<'} {v}"
                   for k, v in rng.items())
    return True, fixed, how


def _names_product(cm: dict, vendor: str, product: str) -> bool:
    f = split_cpe(cm.get("criteria") or "")
    if not f or f[0] != "a":
        return False
    if _unesc(f[1]) != _unesc(vendor) or _unesc(f[2]) != _unesc(product):
        return False
    return f[8] in ("*", "-", "windows")


def _platform_ok(node: dict) -> bool:
    """A non-vulnerable node in an AND configuration: OK when it names Windows (or any OS)."""
    for cm in node.get("cpeMatch") or []:
        f = split_cpe(cm.get("criteria") or "")
        if not f:
            continue
        if f[0] == "o" and (_unesc(f[1]) == "microsoft" and _unesc(f[2]).startswith("windows") or f[1] == "*"):
            return True
    return False


def evaluate(parsed: dict, vendor: str, product: str, version: str) -> Optional[dict]:
    """Does this CVE apply to <vendor>:<product> <version> on Windows? -> {fixed, how} or None."""
    if (parsed.get("status") or "").lower() == "rejected" or not version:
        return None
    for conf in parsed.get("configurations") or []:
        nodes = conf.get("nodes") or []
        op = (conf.get("operator") or "OR").upper()
        hit = None
        for n in nodes:
            if n.get("negate"):
                continue
            for cm in n.get("cpeMatch") or []:
                if not cm.get("vulnerable") or not _names_product(cm, vendor, product):
                    continue
                ok, fixed, how = _version_ok(cm, version)
                if ok:
                    hit = (n, fixed, how)
                    break
            if hit:
                break
        if not hit:
            continue
        if op == "AND":
            others = [n for n in nodes if n is not hit[0]]
            if not all(_platform_ok(n) for n in others):
                continue
        return {"fixed": hit[1], "how": hit[2]}
    return None


def severity_of(parsed: dict) -> str:
    return C.severity(parsed.get("cvss"))
