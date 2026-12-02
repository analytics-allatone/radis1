"""Findings lifecycle (v9.3).

apply()        one agent's merged candidates -> vuln_findings: new rows open (first_seen = now), present rows
               refreshed (last_seen, versions, fix), a fixed row that comes back is reopened; rows of a source
               that answered completely and no longer report them become `fixed` (fixed_at). Rows of a
               source that failed in this run are left as they were — an unreachable source never "fixes"
               anything.
enrich()       copies CVSS / EPSS / KEV from vuln_cve_cache onto the findings and recomputes the severity
               (CVSS bucket, else the vendor's word, else unknown) — one UPDATE … FROM.
expire_accepted()  accepted risks whose `accepted_until` passed go back to open (audited by the service).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select, text, update

from models.vuln_model import VulnFindings
from vuln import cvss as C


def _clip(v, n):
    return None if v is None else str(v)[:n]


async def apply(db, agent: str, merged: dict, ok_sources: set, now: Optional[datetime] = None) -> dict:
    now = now or datetime.now(timezone.utc)
    rows = (await db.execute(select(VulnFindings).where(VulnFindings.agent_name == agent))).scalars().all()
    existing = {(r.cve, r.product): r for r in rows}
    counts = {"new": 0, "updated": 0, "reopened": 0, "fixed": 0}
    for key, c in merged.items():
        r = existing.get(key)
        detail = {"how": c.get("how"), "sources": c.get("sources"), "summary": _clip(c.get("summary"), 300),
                  "source_cvss": c.get("cvss")}
        fields = {"packages": _clip(c.get("packages"), 512), "installed_version": _clip(c.get("installed_version"), 255),
                  "fixed_version": _clip(c.get("fixed_version"), 255), "fix_ref": _clip(c.get("fix_ref"), 128),
                  "advisory": _clip(c.get("advisory"), 128), "source": c["source"], "confidence": c.get("confidence") or "high",
                  "cvss_vector": _clip(c.get("cvss_vector"), 200), "vendor_severity": _clip(c.get("vendor_severity"), 32),
                  "detail": detail, "last_seen": now}
        if r is None:
            row = VulnFindings(agent_name=agent, cve=key[0], product=key[1], cvss=c.get("cvss"),
                               severity=C.severity(c.get("cvss"), c.get("vendor_severity")), state="open",
                               first_seen=now, **fields)
            db.add(row)
            counts["new"] += 1
            continue
        for k, v in fields.items():
            setattr(r, k, v)
        if r.cvss is None and c.get("cvss") is not None:
            r.cvss = c["cvss"]
        r.severity = C.severity(r.cvss, r.vendor_severity)
        if r.state == "fixed":
            r.state, r.fixed_at = "open", None
            counts["reopened"] += 1
        else:
            counts["updated"] += 1
    for key, r in existing.items():
        if key in merged or r.state == "fixed":
            continue
        if r.source not in ok_sources:
            continue
        r.state, r.fixed_at = "fixed", now
        counts["fixed"] += 1
    await db.flush()
    return counts


SEV_SQL = """CASE
  WHEN f.cvss >= 9 THEN 'critical' WHEN f.cvss >= 7 THEN 'high' WHEN f.cvss >= 4 THEN 'medium' WHEN f.cvss > 0 THEN 'low'
  WHEN lower(coalesce(f.vendor_severity,'')) = 'critical' THEN 'critical'
  WHEN lower(coalesce(f.vendor_severity,'')) IN ('important','high') THEN 'high'
  WHEN lower(coalesce(f.vendor_severity,'')) IN ('moderate','medium') THEN 'medium'
  WHEN lower(coalesce(f.vendor_severity,'')) IN ('low','negligible','unimportant','minor') THEN 'low'
  ELSE 'unknown' END"""


async def enrich(db, agent: Optional[str] = None) -> int:
    """CVSS (cache wins: NVD), EPSS, KEV onto the findings; severity recomputed. Returns rows touched."""
    where = "AND f.agent_name = :agent" if agent else ""
    r = await db.execute(text(f"""
        UPDATE vuln_findings f SET
          cvss = COALESCE(c.cvss, f.cvss), epss = c.epss, epss_percentile = c.epss_percentile,
          kev = COALESCE(c.kev, false), kev_due = c.kev_due
        FROM vuln_cve_cache c
        WHERE c.cve = f.cve AND f.state <> 'fixed' {where}
          AND (f.cvss IS DISTINCT FROM COALESCE(c.cvss, f.cvss) OR f.epss IS DISTINCT FROM c.epss
               OR f.kev IS DISTINCT FROM COALESCE(c.kev, false) OR f.kev_due IS DISTINCT FROM c.kev_due)"""),
        {"agent": agent} if agent else {})
    n = r.rowcount or 0
    await db.execute(text(f"""UPDATE vuln_findings f SET severity = {SEV_SQL}
                              WHERE f.state <> 'fixed' {where} AND f.severity IS DISTINCT FROM ({SEV_SQL})"""),
                     {"agent": agent} if agent else {})
    return n


async def expire_accepted(db, now: Optional[datetime] = None) -> list[dict]:
    now = now or datetime.now(timezone.utc)
    rows = (await db.execute(select(VulnFindings).where(VulnFindings.state == "accepted", VulnFindings.accepted_until.is_not(None),
                                                        VulnFindings.accepted_until <= now))).scalars().all()
    out = [{"id": r.id, "agent": r.agent_name, "cve": r.cve, "product": r.product, "until": r.accepted_until.isoformat()} for r in rows]
    if rows:
        await db.execute(update(VulnFindings).where(VulnFindings.id.in_([r.id for r in rows]))
                         .values(state="open", accepted_at=None))
    return out
