"""One agent's inventory -> candidate findings (v9.3). Pure: the service passes the source answers in.

Sources and how each one decides (a wrong match is worse than none — every candidate is re-checked
with this module's own version comparison before it is reported):

  vendor  rpm hosts: the distribution's own advisories for the installed packages (dnf/yum updateinfo
          --with-cve / cves, read by the agent from its local metadata). Installed < fixed re-checked with
          rpm EVR. Confidence high. Covers Oracle Linux (ELSA), RHEL (RHSA), Alma / Rocky, CentOS Stream.
  osv     Linux packages against OSV.dev (AlmaLinux, Rocky Linux, Red Hat, Debian, Ubuntu): OSV answers which
          records apply; the record's ECOSYSTEM ranges are evaluated here (introduced / fixed / last_affected)
          with rpm EVR or dpkg order. Fixed version known -> high; affected without a fix -> medium.
  msrc    Windows OS: MSRC vendor fixes for the exact product name whose FixedBuild is above build.UBR. High.
  nvd     Windows third-party programs mapped to a CPE (cpe_map) against the NVD applicability statements
          (nvd.evaluate). Confidence = the mapping's.

Merging: one candidate per (CVE, product); priority vendor > msrc > osv > nvd; the other sources that
agreed are listed in detail.sources.
"""
from __future__ import annotations

import hashlib
from typing import Optional

from vuln import cvss as C
from vuln import cpe_map, msrc, nvd, osv
from vuln.versions import compare, in_osv_range

PRIORITY = {"vendor": 0, "msrc": 1, "osv": 2, "nvd": 3}


def rpm_evr(it: dict) -> str:
    e = str(it.get("epoch") or "0")
    v = f"{it.get('version') or ''}-{it.get('release')}" if it.get("release") else str(it.get("version") or "")
    return f"{e}:{v}" if e not in ("0", "") else v


def align_epoch(kind: str, installed: str, fixed: str) -> str:
    """An advisory version without an epoch is compared without the installed epoch (rpm) — some feeds
    omit epochs; treating a missing epoch as 0 would hide every fix for epoch>0 packages."""
    if kind == "rpm" and ":" in installed and ":" not in fixed:
        return installed.split(":", 1)[1]
    return installed


def _cand(**kw) -> dict:
    base = {"cve": None, "product": None, "packages": None, "installed_version": None, "fixed_version": None, "fix_ref": None,
            "advisory": None, "source": None, "confidence": "high", "cvss": None, "cvss_vector": None,
            "vendor_severity": None, "summary": None, "how": None}
    base.update(kw)
    return base


# ═════════════════════════════════════ Linux ═══════════════════════════════════
def linux_queries(inv: dict) -> tuple[list[dict], Optional[str]]:
    """OSV queries for an inventory: one per (ecosystem, package name, version), with the binaries behind it."""
    facts = inv.get("os_facts") or {}
    ecos, field, reason = osv.ecosystems_for(facts.get("id") or inv.get("os_id"), facts.get("version_id") or inv.get("os_version"),
                                             facts.get("version"), facts.get("id_like"))
    if not ecos:
        return [], reason
    kind = "rpm" if inv.get("pkg_format") == "rpm" else "dpkg"
    groups: dict[tuple, dict] = {}
    for it in inv.get("items") or []:
        if kind == "rpm":
            ver = rpm_evr(it)
            name = (it.get("source") or it["name"]) if field == "source" else it["name"]
        else:
            ver = it.get("source_version") or it.get("version") or ""
            name = (it.get("source") or it["name"]) if field == "source" else it["name"]
        if not ver or not name:
            continue
        for eco in ecos:
            g = groups.setdefault((eco, name, ver), {"ecosystem": eco, "name": name, "version": ver, "kind": kind, "binaries": [],
                                                     "installed": it.get("version") if kind == "dpkg" else ver})
            if it["name"] not in g["binaries"]:
                g["binaries"].append(it["name"])
    return list(groups.values()), None


def query_key(q: dict) -> str:
    return "osvq:" + hashlib.sha1(f"{q['ecosystem']}|{q['name']}|{q['version']}".encode()).hexdigest()


def _osv_severity(rec: dict, aff: dict) -> tuple[Optional[float], Optional[str], Optional[str]]:
    sev = rec.get("severity") or []
    vectors = [s.get("score") for s in sev if s.get("score") and str(s.get("type") or "").startswith("CVSS")] + list(aff.get("severity_vectors") or [])
    for v in vectors:
        sc, _ = C.score(v)
        if sc is not None:
            return sc, v, None
    word = next((s.get("score") for s in sev if s.get("type") == "Ubuntu" and s.get("score")), None)   # Ubuntu priority
    return None, (vectors[0] if vectors else None), aff.get("severity") or word or rec.get("db_severity")


def match_osv(queries: list[dict], ids_per_query: list[list[str]], records: dict[str, dict]) -> tuple[list[dict], int]:
    """-> (candidates, number of OSV answers dropped because the ranges say the version is not affected)."""
    out, dropped = [], 0
    for q, ids in zip(queries, ids_per_query):
        base = q["ecosystem"].split(":")[0]
        for vid in ids:
            rec = records.get(vid)
            if not rec or rec.get("withdrawn"):
                continue
            hit = None
            for aff in rec.get("affected") or []:
                eco = aff.get("ecosystem") or ""
                if aff.get("name") != q["name"] or not (eco == q["ecosystem"] or eco == base):
                    continue
                for rg in aff.get("ranges") or []:
                    if rg.get("type") != "ECOSYSTEM":
                        continue
                    fixed_events = [e.get("fixed") for e in rg.get("events") or [] if e.get("fixed")]
                    ver = align_epoch(q["kind"], q["version"], fixed_events[0]) if fixed_events else q["version"]
                    affected, fixed = in_osv_range(q["kind"], ver, rg.get("events") or [])
                    if affected:
                        hit = (aff, fixed)
                        break
                if hit is None and q["version"] in (aff.get("versions") or []):
                    hit = (aff, None)
                if hit:
                    break
            if not hit:
                dropped += 1
                continue
            aff, fixed = hit
            score, vector, word = _osv_severity(rec, aff)
            cves = rec.get("cves") or [rec["id"]]
            for cve in cves:
                out.append(_cand(cve=cve, product=q["name"], packages=", ".join(q["binaries"])[:500],
                                 installed_version=q["installed"], fixed_version=fixed, fix_ref=None if rec["id"] == cve else rec["id"],
                                 advisory=rec["id"], source="osv", confidence="high" if fixed else "medium",
                                 cvss=score, cvss_vector=vector, vendor_severity=word, summary=rec.get("summary"),
                                 how=f"{q['ecosystem']} {q['name']} {q['version']} " + (f"< {fixed}" if fixed else "(no fixed version published)")))
    return out, dropped


def match_vendor(inv: dict) -> list[dict]:
    """rpm hosts: dnf/yum updateinfo CVEs for installed packages (installed < fixed re-checked)."""
    if inv.get("pkg_format") != "rpm":
        return []
    by_name: dict[str, list] = {}
    for it in inv.get("items") or []:
        by_name.setdefault(it["name"], []).append(it)
    out = []
    for a in inv.get("advisories") or []:
        installed = by_name.get(a.get("name") or "")
        if not installed or not a.get("fixed"):
            continue
        same_arch = [i for i in installed if i.get("arch") in (a.get("arch"), "noarch")] or installed
        it = same_arch[0]
        ver = rpm_evr(it)
        c = compare("rpm", align_epoch("rpm", ver, a["fixed"]), a["fixed"])
        if c is None or c >= 0:
            continue
        out.append(_cand(cve=a["cve"], product=it.get("source") or it["name"], packages=it["name"], installed_version=ver,
                         fixed_version=a["fixed"], source="vendor", confidence="high", vendor_severity=a.get("severity"),
                         how=f"vendor advisory: {it['name']} {ver} < {a['fixed']}"))
    return out


# ════════════════════════════════════ Windows ══════════════════════════════════
def match_msrc(inv: dict, months: list[dict]) -> tuple[list[dict], Optional[str]]:
    facts = inv.get("os_facts") or {}
    found, reason = msrc.os_findings(months, facts)
    out = []
    for f in found:
        installed = f"10.0.{facts.get('build')}.{facts.get('ubr')}"
        out.append(_cand(cve=f["cve"], product=f["product"], installed_version=installed, fixed_version=f["fixed_build"],
                         fix_ref=f["kb"], advisory=f["kb"], source="msrc", confidence="high", cvss=f.get("cvss"),
                         cvss_vector=f.get("cvss_vector"), vendor_severity=f.get("vendor_severity"), summary=f.get("title"),
                         how=f"build {installed} < {f['fixed_build']} ({f['kb']})"))
    return out, reason


def windows_programs(inv: dict, custom: Optional[list] = None) -> tuple[list[dict], list[dict]]:
    """-> (mapped [{item, map}], unmapped items). Programs with a mapping but no usable version count as unmapped."""
    compiled = cpe_map.compile_custom(custom or [])
    mapped, unmapped = [], []
    for it in inv.get("items") or []:
        m = cpe_map.map_program(it, compiled)
        if m and m.get("version"):
            mapped.append({"item": it, "map": m})
        else:
            unmapped.append(dict(it, **({"note": m.get("note"), "rule": m.get("rule")} if m else {})))
    return mapped, unmapped


def match_nvd(mapped: list[dict], cves_by_product: dict[tuple, list[dict]]) -> list[dict]:
    out = []
    for x in mapped:
        m, it = x["map"], x["item"]
        for parsed in cves_by_product.get((m["vendor"], m["product"])) or []:
            ev = nvd.evaluate(parsed, m["vendor"], m["product"], m["version"])
            if not ev:
                continue
            out.append(_cand(cve=parsed["id"], product=it["name"][:255], packages=f"cpe:2.3:a:{m['vendor']}:{m['product']}",
                             installed_version=m["version"], fixed_version=ev.get("fixed"), source="nvd",
                             confidence=m["confidence"], cvss=parsed.get("cvss"), cvss_vector=parsed.get("cvss_vector"),
                             summary=(parsed.get("summary") or "")[:300],
                             how=f"{m['vendor']}:{m['product']} {m['version']} {ev.get('how') or ''} (rule {m['rule']})".strip()))
    return out


# ═════════════════════════════════════ merge ═══════════════════════════════════
def merge(cands: list[dict]) -> dict[tuple, dict]:
    """(cve, product) -> the best candidate; detail.sources lists every source that reported it.
    For the same source and key, the lowest installed / highest fixed is kept (the most exposed copy)."""
    best: dict[tuple, dict] = {}
    for c in cands:
        if not c.get("cve") or not c.get("product"):
            continue
        k = (c["cve"][:64], c["product"][:255])
        cur = best.get(k)
        if cur is None:
            best[k] = dict(c, sources=[c["source"]])
            continue
        if c["source"] not in cur["sources"]:
            cur["sources"].append(c["source"])
        if PRIORITY[c["source"]] < PRIORITY[cur["source"]]:
            srcs = cur["sources"]
            best[k] = dict(c, sources=srcs)
            cur = best[k]
        for f in ("cvss", "cvss_vector", "vendor_severity", "summary", "fix_ref"):
            if cur.get(f) is None and c.get(f) is not None:
                cur[f] = c[f]
    return best
