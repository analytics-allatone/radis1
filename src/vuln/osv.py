"""OSV.dev client (v9.3) — Linux distribution packages.

API (verified against the published reference):
  POST https://api.osv.dev/v1/querybatch   https://google.github.io/osv.dev/post-v1-querybatch/
       {"queries": [{"package": {"name", "ecosystem"}, "version", "page_token"?}, ...]}
       -> {"results": [{"vulns": [{"id", "modified"}], "next_page_token"?}, ...]}
       "Returns vulnerability ids and modified field only"; results are in the input order;
       pagination is per query (a token when one query has > 1,000 vulns or the batch > 3,000) —
       re-send only the queries that returned a token, with `page_token`.
  GET  https://api.osv.dev/v1/vulns/{id}   https://google.github.io/osv.dev/get-v1-vulns/
       the full record: aliases, upstream, related, affected[].package{ecosystem,name},
       affected[].ranges[] {type ECOSYSTEM, events introduced / fixed / last_affected / limit},
       severity[] {type CVSS_V3 | CVSS_V4 | CVSS_V2 | Ubuntu, score (a vector / priority)},
       database_specific / ecosystem_specific.

Ecosystems (OSV schema, "Defined ecosystems", https://ossf.github.io/osv-schema/#defined-ecosystems):
  AlmaLinux[:<RELEASE>]     source package name, numeric release      -> "AlmaLinux:9"
  Rocky Linux[:<RELEASE>]   source package name, numeric release      -> "Rocky Linux:9"
  Red Hat:<CPE>             binary or source RPM, product stream CPE  -> "Red Hat:enterprise_linux:9::baseos" / "::appstream"
  Debian[:<RELEASE>]        source package name, numeric release      -> "Debian:12"
  Ubuntu:<YY.MM>[:LTS]      source package name, :LTS mandatory on LTS -> "Ubuntu:22.04:LTS"
  NOT in OSV: Oracle Linux and CentOS (the schema defines no ecosystem for them) — those hosts are
  matched from their own vendor advisories (dnf/yum updateinfo, sent by the agent) instead.
"""
from __future__ import annotations

import asyncio
from typing import Optional

import httpx

from vuln.http import SourceError, request, check

BASE = "https://api.osv.dev"
BATCH = 1000                     # queries per querybatch call (the page states no maximum; osv-scanner uses 1000)
MAX_PAGES = 20
SRC = "OSV.dev"


def ecosystems_for(os_id: Optional[str], version_id: Optional[str], version: Optional[str] = None,
                   id_like: Optional[str] = None) -> tuple[list[str], str, Optional[str]]:
    """(OSV ecosystem strings, name field to use 'source'|'binary', reason when not supported)."""
    oid = (os_id or "").lower()
    major = (version_id or "").split(".")[0]
    if oid == "almalinux" and major.isdigit():
        return [f"AlmaLinux:{major}"], "source", None
    if oid == "rocky" and major.isdigit():
        return [f"Rocky Linux:{major}"], "source", None
    if oid == "rhel" and major.isdigit():
        return [f"Red Hat:enterprise_linux:{major}::baseos", f"Red Hat:enterprise_linux:{major}::appstream"], "binary", None
    if oid == "debian" and major.isdigit():
        return [f"Debian:{major}"], "source", None
    if oid == "ubuntu" and version_id:
        lts = ":LTS" if "LTS" in (version or "") else ""
        return [f"Ubuntu:{version_id}{lts}"], "source", None
    if oid in ("ol", "oracle", "oraclelinux"):
        return [], "", "Oracle Linux has no OSV ecosystem — matched from the Oracle Linux security advisories (ELSA) the agent reads with dnf/yum updateinfo"
    if oid == "centos":
        return [], "", "CentOS has no OSV ecosystem — matched from the vendor advisories (dnf/yum updateinfo) when the repositories publish them"
    return [], "", f"no OSV ecosystem for '{os_id or 'unknown'}' {version_id or ''}".strip()


async def querybatch(queries: list[dict], client: Optional[httpx.AsyncClient] = None, base: str = BASE) -> list[list[dict]]:
    """[{package:{name, ecosystem}, version}] -> per query the list of {id, modified} (all pages)."""
    results: list[list[dict]] = [[] for _ in queries]
    for start in range(0, len(queries), BATCH):
        chunk = list(range(start, min(start + BATCH, len(queries))))
        pending = {i: None for i in chunk}                     # index -> page_token (None = first page)
        pages = 0
        while pending:
            pages += 1
            if pages > MAX_PAGES:
                raise SourceError(SRC, f"querybatch: more than {MAX_PAGES} pages — stopping")
            idx = list(pending)
            body = {"queries": [dict(queries[i], **({"page_token": pending[i]} if pending[i] else {})) for i in idx]}
            r = check(SRC, await request(SRC, client, "POST", f"{base}/v1/querybatch", json=body))
            try:
                res = r.json().get("results") or []
            except ValueError as e:
                raise SourceError(SRC, "querybatch: the answer is not JSON") from e
            if len(res) != len(idx):
                raise SourceError(SRC, f"querybatch: {len(res)} results for {len(idx)} queries")
            nxt = {}
            for i, item in zip(idx, res):
                for v in (item or {}).get("vulns") or []:
                    if v.get("id"):
                        results[i].append({"id": v["id"], "modified": v.get("modified")})
                if (item or {}).get("next_page_token"):
                    nxt[i] = item["next_page_token"]
            pending = nxt
    return results


async def get_vuln(vid: str, client: Optional[httpx.AsyncClient] = None, base: str = BASE) -> dict:
    r = await request(SRC, client, "GET", f"{base}/v1/vulns/{vid}")
    if r.status_code == 404:
        raise SourceError(SRC, f"{vid} not found", status=404)
    check(SRC, r)
    return r.json()


async def get_vulns(ids: list[str], client: Optional[httpx.AsyncClient] = None, base: str = BASE,
                    concurrency: int = 8) -> tuple[dict, list[str]]:
    """Fetch several records with bounded concurrency -> ({id: record}, [ids that failed])."""
    sem = asyncio.Semaphore(concurrency)
    out, failed = {}, []

    async def one(i):
        async with sem:
            try:
                out[i] = await get_vuln(i, client, base)
            except SourceError as e:
                if e.offline or e.quota:
                    raise
                failed.append(i)

    await asyncio.gather(*(one(i) for i in ids))
    return out, failed


def cve_ids(rec: dict) -> list[str]:
    """The CVE ids a record is about: its own id, aliases, upstream and related (CVE-* only)."""
    ids = []
    for v in [rec.get("id")] + list(rec.get("aliases") or []) + list(rec.get("upstream") or []) + list(rec.get("related") or []):
        if isinstance(v, str) and v.startswith("CVE-") and v not in ids:
            ids.append(v)
    return ids


def compact(rec: dict) -> dict:
    """What the cache keeps of a record: ids, summary, severities, the affected entries (package + ranges)."""
    aff = []
    for a in rec.get("affected") or []:
        pkg = a.get("package") or {}
        ranges = [{"type": r.get("type"), "events": r.get("events") or []} for r in (a.get("ranges") or [])
                  if r.get("type") in ("ECOSYSTEM", "SEMVER")]
        sev = None
        es, ds = a.get("ecosystem_specific") or {}, a.get("database_specific") or {}
        for k in ("severity", "urgency"):
            if isinstance(es.get(k), str):
                sev = es[k]
            elif isinstance(ds.get(k), str):
                sev = sev or ds[k]
        aff.append({"ecosystem": pkg.get("ecosystem"), "name": pkg.get("name"), "ranges": ranges,
                    "versions": (a.get("versions") or [])[:400], "severity": sev,
                    "severity_vectors": [s.get("score") for s in (a.get("severity") or []) if s.get("score")]})
    top_sev = None
    ds = rec.get("database_specific") or {}
    if isinstance(ds.get("severity"), str):
        top_sev = ds["severity"]
    return {"id": rec.get("id"), "modified": rec.get("modified"), "published": rec.get("published"),
            "summary": (rec.get("summary") or (rec.get("details") or "")[:200]).strip()[:300],
            "cves": cve_ids(rec), "severity": [{"type": s.get("type"), "score": s.get("score")} for s in (rec.get("severity") or [])],
            "db_severity": top_sev, "affected": aff, "withdrawn": rec.get("withdrawn")}
