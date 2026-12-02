"""Microsoft Security Response Center CVRF API v3.0 (v9.3) — Windows OS build and KB -> CVE.

API (OpenAPI definition and the MsrcSecurityUpdates PowerShell module in
https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API — docs/swagger.json,
src/MsrcSecurityUpdates/Public/Get-MsrcCvrfDocument.ps1 / Get-MsrcCvrfAffectedSoftware.ps1):
  GET https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{id}     id = "yyyy-Mmm" (e.g. 2026-Nov), Accept: application/json
  No key is needed. Document fields used:
    ProductTree.FullProductName[] {ProductID, Value}          e.g. "Windows 11 Version 23H2 for x64-based Systems"
    Vulnerability[] {CVE, Title.Value,
        Threats[]      {Type, Description.Value, ProductID[]}  Type 3 = maximum severity (Critical/Important/…),
                                                               Type 0 = impact, Type 1 = exploit status
                                                               ("Publicly Disclosed:No;Exploited:Yes;…")
        Remediations[] {Type, SubType, Description.Value, URL, FixedBuild, Supercedence, ProductID[]}
                                                               Type 2 = vendor fix: Description.Value = KB number
        CVSSScoreSets[] {BaseScore, TemporalScore, Vector, ProductID[]}
        ProductStatuses[] {ProductID[], Type}}
A month that is not published yet answers 404 (nothing to do).

The compact extraction kept in the cache: per month {products {id: name}, vulns [{cve, title, sev {pid: word},
cvss {pid: [score, vector]}, exploited, fixes [{kb, build, pids, subtype}]}]}.
"""
from __future__ import annotations

import re
from datetime import date
from typing import Optional

import httpx

from vuln.http import SourceError, request, check

BASE = "https://api.msrc.microsoft.com/cvrf/v3.0"
SRC = "MSRC"
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def month_ids(today: date, n: int) -> list[str]:
    """The last n monthly document ids, newest first: ['2026-Nov', '2026-Oct', …]."""
    y, m = today.year, today.month
    out = []
    for _ in range(max(1, n)):
        out.append(f"{y}-{MONTHS[m - 1]}")
        m -= 1
        if m == 0:
            y, m = y - 1, 12
    return out


async def fetch_month(mid: str, client: Optional[httpx.AsyncClient] = None, base: str = BASE) -> Optional[dict]:
    r = await request(SRC, client, "GET", f"{base}/cvrf/{mid}", headers={"Accept": "application/json"})
    if r.status_code == 404:
        return None
    check(SRC, r)
    try:
        return r.json()
    except ValueError as e:
        raise SourceError(SRC, f"{mid}: the answer is not JSON") from e


def _val(x) -> Optional[str]:
    if isinstance(x, dict):
        return x.get("Value")
    return x if isinstance(x, str) else None


def compact(doc: dict) -> dict:
    products = {}
    for p in ((doc or {}).get("ProductTree") or {}).get("FullProductName") or []:
        if p.get("ProductID"):
            products[str(p["ProductID"])] = p.get("Value") or ""
    vulns = []
    for v in (doc or {}).get("Vulnerability") or []:
        cve = v.get("CVE")
        if not cve:
            continue
        sev, cv, exploited = {}, {}, False
        for t in v.get("Threats") or []:
            desc = _val(t.get("Description")) or ""
            if t.get("Type") == 3:
                for pid in t.get("ProductID") or []:
                    sev[str(pid)] = desc
            elif t.get("Type") == 1 and re.search(r"Exploited:\s*Yes", desc, re.I):
                exploited = True
        for s in v.get("CVSSScoreSets") or []:
            for pid in s.get("ProductID") or []:
                cv[str(pid)] = [s.get("BaseScore"), s.get("Vector")]
        fixes = []
        for rm in v.get("Remediations") or []:
            if rm.get("Type") != 2:
                continue
            kb = (_val(rm.get("Description")) or "").strip()
            if not re.fullmatch(r"\d{6,8}", kb):
                continue
            fixes.append({"kb": f"KB{kb}", "build": rm.get("FixedBuild"), "pids": [str(p) for p in (rm.get("ProductID") or [])],
                          "subtype": rm.get("SubType")})
        vulns.append({"cve": cve, "title": _val(v.get("Title")) or "", "sev": sev, "cvss": cv, "exploited": exploited, "fixes": fixes})
    return {"products": products, "vulns": vulns}


def product_names(os: dict) -> list[str]:
    """MSRC FullProductName candidates for an agent's OS facts (exact names only; none = not matched).

    Client: 'Windows 11 Version 23H2 for x64-based Systems' / '… for ARM64-based Systems' /
    'Windows 10 Version 22H2 for 32-bit Systems'. Server: 'Windows Server 2022' or
    'Windows Server 2022 (Server Core installation)'."""
    name = str(os.get("name") or "")
    dv = str(os.get("display_version") or "").strip()
    arch = {"x64": "x64-based Systems", "arm64": "ARM64-based Systems", "x86": "32-bit Systems"}.get(str(os.get("arch") or ""), "")
    gen = os.get("generation")
    core = "core" in str(os.get("installation_type") or "").lower()
    if gen in ("10", "11") and dv and arch:
        return [f"Windows {gen} Version {dv} for {arch}"]
    m = re.search(r"Windows Server (\d{4}(?: R2)?)", name)
    if m:
        base = f"Windows Server {m.group(1)}"
        return [f"{base} (Server Core installation)"] if core else [base]
    if "server" in name.lower() and dv:
        return [f"Windows Server, version {dv} (Server Core installation)"] if core else []
    return []


def build_tuple(b: str) -> Optional[tuple]:
    try:
        return tuple(int(x) for x in str(b).strip().split("."))
    except (TypeError, ValueError):
        return None


def os_findings(months: list[dict], os: dict) -> tuple[list[dict], Optional[str]]:
    """Missing OS fixes: CVEs whose vendor fix for this exact product has a FixedBuild above the installed
    build.UBR. Returns (findings, reason when the product could not be matched)."""
    names = product_names(os)
    if not names:
        return [], f"no MSRC product name for '{os.get('name') or 'unknown'}' {os.get('display_version') or ''} ({os.get('arch') or '?'})"
    if not os.get("build") or os.get("ubr") is None:
        return [], "the agent did not report the OS build and UBR"
    installed = build_tuple(f"10.0.{os['build']}.{os['ubr']}")
    found, matched_any = {}, False
    for doc in months:
        pids = {pid for pid, n in (doc.get("products") or {}).items() if n in names}
        if not pids:
            continue
        matched_any = True
        for v in doc.get("vulns") or []:
            for fx in v.get("fixes") or []:
                if not fx.get("build") or not (set(fx.get("pids") or []) & pids):
                    continue
                fb = build_tuple(fx["build"])
                if not fb or len(fb) != 4 or fb[:3] != installed[:3]:
                    continue                                    # another build line (e.g. 22621 vs 22631)
                if installed >= fb:
                    continue
                pid = next(iter(set(fx["pids"]) & pids))
                prev = found.get(v["cve"])
                if prev and build_tuple(prev["fixed_build"]) >= fb:
                    continue
                score, vector = (v.get("cvss") or {}).get(pid, [None, None])
                found[v["cve"]] = {"cve": v["cve"], "title": v.get("title"), "kb": fx["kb"], "fixed_build": fx["build"],
                                   "vendor_severity": (v.get("sev") or {}).get(pid), "cvss": score, "cvss_vector": vector,
                                   "exploited": v.get("exploited"), "product": names[0]}
    if not matched_any:
        return [], f"'{names[0]}' is not in the cached MSRC documents"
    return list(found.values()), None


def kb_cves(months: list[dict]) -> dict[str, dict]:
    """KB -> {cves: [...], severity (max vendor word), exploited} across the cached months."""
    order = {"critical": 0, "important": 1, "moderate": 2, "low": 3}
    out: dict[str, dict] = {}
    for doc in months:
        for v in doc.get("vulns") or []:
            for fx in v.get("fixes") or []:
                e = out.setdefault(fx["kb"], {"cves": [], "severity": None, "exploited": False})
                if v["cve"] not in e["cves"]:
                    e["cves"].append(v["cve"])
                for w in (v.get("sev") or {}).values():
                    w = (w or "").lower()
                    if w in order and (e["severity"] is None or order[w] < order[e["severity"]]):
                        e["severity"] = w
                e["exploited"] = e["exploited"] or bool(v.get("exploited"))
    return out
