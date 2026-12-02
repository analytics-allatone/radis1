"""Vulnerabilities (v9.3) — /api/v1/vuln/*: the fleet / site / group view of the vulnerabilities found
from the agents' software inventories, replacing the VAPT menu (the web scanner stays under /vapt and
is the Web scans tab of the same page).

GET    /vuln/options                      filter values: sites, groups, OS ids, severities
GET    /vuln/overview                     open findings by severity, KEV, trend, by site / group, top hosts / CVEs, sources
GET    /vuln/hosts                        per agent: critical/high/medium/low/unknown, KEV, accepted, last inventory
GET    /vuln/hosts/{agent}                one host: inventory facts, findings (all states), match summary, software (?software=1)
PUT    /vuln/hosts/{agent}/site           set the host's site (asset register location) — admin, audited
POST   /vuln/hosts/{agent}/scan           ask the agent for its inventory now (MQTT `vuln_scan`) — analyst, audited
GET    /vuln/cves                         CVEs aggregated across the scope (paging, sort, search)
GET    /vuln/cves/{cve}                   one CVE: CVSS / EPSS / KEV / summary and every affected host with versions
GET    /vuln/findings                     flat finding list in the scope
POST   /vuln/findings/accept              accept risk on findings (reason + expiry) — analyst, audited
POST   /vuln/findings/reopen              withdraw an acceptance — analyst, audited
GET    /vuln/patches                      missing patches (patch inventory) with the CVEs each one fixes
GET    /vuln/export.csv?kind=…            hosts | cves | findings | patches as CSV
GET    /vuln/report  /vuln/report.pdf     the fleet / site / group report (schedulable: report type `vulnerabilities`)
GET    /vuln/sources                      source status (unreachable since …), cache sizes, service state
POST   /vuln/sources/sync                 re-match every host now (and refresh KEV) — analyst, audited
GET    /vuln/settings  PUT /vuln/settings NVD API key (Fernet, never returned), MSRC months, sources, CPE mappings — admin, audited
GET    /vuln/rules                        the VULN-* detection rules

Every list takes the same filters: site, group, os, severity, kev, product, state.
"""
from __future__ import annotations

import asyncio
import re
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from db.db import get_async_db
from models.vuln_model import VulnFindings
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from vuln import query as Q

vuln_router = APIRouter(prefix="/vuln")
ADMIN = ("super_admin", "admin")
ANALYST = ("super_admin", "admin", "analyst")


def _admin(user: dict):
    if user.get("role") not in ADMIN:
        raise HTTPException(403, "only an admin can change vulnerability settings")


def _analyst(user: dict):
    if user.get("role") not in ANALYST:
        raise HTTPException(403, "only an admin or analyst can do this")


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


def _filters(site: Optional[str] = Query(None, max_length=128), group: Optional[str] = Query(None, max_length=32),
             os: Optional[str] = Query(None, max_length=32), severity: Optional[str] = Query(None, max_length=64),
             kev: bool = Query(False), product: Optional[str] = Query(None, max_length=128),
             state: str = Query("open", pattern="^(open|accepted|fixed|all)$"), q: Optional[str] = Query(None, max_length=128)) -> Q.Filters:
    return Q.Filters(site=site, group=group, os=os, severity=severity, kev=kev, product=product, state=state, q=q)


@vuln_router.get("/options")
async def options(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns the filter values that exist: sites (asset register locations of enrolled agents), agent groups
    (id + name), OS families and distribution ids seen in the inventories, the severities, and the agent count."""
    return standard_success_response(data=await Q.filter_options(db), message="vulnerability filter options")


@vuln_router.get("/overview")
async def overview(f: Q.Filters = Depends(_filters), days: int = Query(30, ge=7, le=180), db: AsyncSession = Depends(get_async_db),
                   user: dict = Depends(verify_token)):
    """Returns the overview for the scope: open findings by severity (accepted risks counted apart), distinct
    open CVEs and those in the CISA KEV catalog, hosts in scope / with an inventory / affected / without an inventory
    (with the reason), the daily open-findings trend over `days`, counts by site and by group, the 10 most
    vulnerable hosts, the 10 riskiest CVEs and the status of every source (unreachable since …)."""
    return standard_success_response(data=await Q.overview(db, f, days), message="vulnerability overview")


@vuln_router.get("/hosts")
async def hosts(f: Q.Filters = Depends(_filters), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns one row per enrolled agent in the scope: open findings per severity, KEV findings, accepted risks,
    a risk score (critical×10 + high×5 + medium×2 + low + KEV×20), site, group, OS, software count, when the last
    inventory arrived and was matched, and why there is no inventory when there is none. With severity / kev /
    product filters only hosts that have such findings are listed."""
    return standard_success_response(data=await Q.hosts(db, f), message="vulnerable hosts")


@vuln_router.get("/hosts/{agent_name}")
async def host(agent_name: str, f: Q.Filters = Depends(_filters), software: bool = Query(False),
               sq: Optional[str] = Query(None, max_length=128), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns one host: identity (site, group, OS), the inventory facts (OS build, package format, item count,
    vendor advisories, collector errors, last match summary per source) and its findings — open, accepted and
    fixed unless `state` narrows it — with installed / fixed version, source, confidence, how it was matched.
    `software=1` adds the installed software (Windows programs with their CPE mapping, or none), `sq` filters it.
    404 if the agent is unknown or removed."""
    d = await Q.host_detail(db, agent_name, f, software, sq)
    if d is None:
        raise HTTPException(404, "agent not found")
    return standard_success_response(data=d, message="host vulnerabilities")


class SiteIn(BaseModel):
    site: Optional[str] = Field(None, max_length=128)


@vuln_router.put("/hosts/{agent_name}/site")
async def set_site(agent_name: str, req: SiteIn, request: Request, db: AsyncSession = Depends(get_async_db),
                   user: dict = Depends(verify_token)):
    """Sets (or clears with an empty value) the host's site. When a site of that name exists in the agent's
    organization (Users -> Sites) the agent is put in it (agents.site_id, the same site RBAC scopes use); the
    Location of its asset in the compliance asset register is set too (created when the evidence engine has not
    yet), and is what is used for agents outside any organization site. Admin only; audited as vuln.site.set.
    404 if the agent is unknown."""
    _admin(user)
    from models.agent_model import Agents
    from models.compliance_model import Assets
    a = (await db.execute(select(Agents).where(Agents.agent_name == agent_name))).scalars().first()
    if a is None:
        raise HTTPException(404, "agent not found")
    site = (req.site or "").strip() or None
    if site and (site.lower() == "none" or not re.fullmatch(r"[\w .,()/&'-]{1,128}", site)):
        raise HTTPException(422, "site: letters, digits, spaces and . , ( ) / & ' - only (and not 'none')")
    row = (await db.execute(select(Assets).where((Assets.asset_key == agent_name) | (Assets.agent_name == agent_name)))).scalars().first()
    old = row.location if row else None
    if row is None:
        row = Assets(asset_key=agent_name, display_name=a.host_name or agent_name, asset_class="server", discovered_via="agent",
                     managed=True, agent_name=agent_name, tags=["agent"])
        db.add(row)
    row.location = site
    from models.rbac_model import OrgSites   # v9.3: one site model - prefer the organization's site of that name
    org_site = None
    if site:
        from models.rbac_model import Organizations
        org_id = getattr(a, "org_id", None) or (await db.execute(
            select(Organizations.id).where(Organizations.slug == "default"))).scalar()   # NULL org_id = Default
        org_site = (await db.execute(select(OrgSites).where(OrgSites.name == site, OrgSites.org_id == org_id))).scalars().first()
    a.site_id = org_site.id if org_site is not None else None
    await audit(db, request, action="vuln.site.set", actor=user, target_type="agent", target_id=agent_name,
                detail={"from": old, "to": site, "org_site_id": a.site_id}, commit=False)
    await db.commit()
    return standard_success_response(data={"agent_name": agent_name, "site": site}, message="site saved")


@vuln_router.post("/hosts/{agent_name}/scan")
async def scan(agent_name: str, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Asks the agent to collect and send its software inventory now (MQTT command `vuln_scan`, up to 10 min) and
    returns its answer (item count, vendor advisories, collector errors). The inventory is matched within a minute
    of arriving. Analyst, admin or super_admin; audited. 504 if the agent does not answer, 409 when the agent version
    has no inventory collector (older than 9.3)."""
    _analyst(user)
    from utils.mqtt_utils import mqtt_request
    reply = await mqtt_request(agent_name=agent_name, command="vuln_scan", args={}, timeout=600.0)
    if not reply:
        raise HTTPException(504, "the agent did not answer (offline?)")
    res = reply.get("result") if isinstance(reply, dict) else None
    if not isinstance(res, dict) or res.get("success") is not True:
        err = (res or {}).get("error") if isinstance(res, dict) else None
        if not err or "unsupported command" in str(err):   # agents before 9.3 answer "unsupported command 'vuln_scan'"
            err = ("this agent is older than 9.3 and has no vulnerability inventory - upgrade it to 9.3 "
                   "(Administration -> Agent updates; Windows agents before 9.3.4 need one install by hand)")
        raise HTTPException(409, err)
    await audit(db, request, action="vuln.scan", actor=user, target_type="agent", target_id=agent_name,
                detail={"items": res.get("item_count"), "advisories": res.get("advisories")})
    return standard_success_response(data=res, message="inventory collected — matching follows within a minute")


@vuln_router.get("/cves")
async def cves(f: Q.Filters = Depends(_filters), limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
               sort: str = Query("risk", pattern="^(risk|hosts|epss|newest|cvss)$"), db: AsyncSession = Depends(get_async_db),
               user: dict = Depends(verify_token)):
    """Returns the CVEs found in the scope, one row each: severity, highest CVSS, EPSS and percentile, KEV and its due
    date, affected hosts, products, fixed versions / KBs, sources, best confidence, first seen, NVD summary. Sorted by
    `sort` (risk = KEV first, then severity, CVSS, hosts), paged with limit / offset; `q` searches CVE id and product."""
    return standard_success_response(data=await Q.cves(db, f, limit, offset, sort), message="CVEs")


@vuln_router.get("/cves/{cve_id}")
async def cve(cve_id: str, f: Q.Filters = Depends(_filters), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns one CVE: summary, published, CVSS (score, vector, version, source), CWE, references, EPSS, KEV (added,
    due, ransomware use) and every finding of it in the scope (host, site, group, product, installed / fixed version,
    source, confidence, state, acceptance). 404 when nothing is known about it."""
    if not re.fullmatch(r"[A-Za-z0-9:._-]{3,64}", cve_id):
        raise HTTPException(422, "not a vulnerability id")
    d = await Q.cve_detail(db, f, cve_id)
    if d is None:
        raise HTTPException(404, "no finding and no data for this id")
    return standard_success_response(data=d, message="CVE")


@vuln_router.get("/findings")
async def findings(f: Q.Filters = Depends(_filters), limit: int = Query(1000, ge=1, le=20000), db: AsyncSession = Depends(get_async_db),
                   user: dict = Depends(verify_token)):
    """Returns the individual findings (host × CVE × product) in the scope, riskiest first, up to `limit`."""
    rows, sc = await _findings(db, f, limit)
    return standard_success_response(data={"items": [Q.finding_dict(r, sc.get(r.agent_name)) for r in rows], "filters": f.as_dict()},
                                     message="findings")


async def _findings(db, f: Q.Filters, limit: int):
    sc = await Q.scope(db, f)
    rows = (await db.execute(select(VulnFindings).where(*Q._conds(f, list(sc)))
                             .order_by(VulnFindings.kev.desc(), VulnFindings.cvss.desc().nullslast(), VulnFindings.agent_name)
                             .limit(limit))).scalars().all()
    return rows, sc


class AcceptIn(BaseModel):
    ids: List[int] = Field(..., min_length=1, max_length=5000)
    reason: str = Field(..., min_length=5, max_length=1000)
    until: datetime


class ReopenIn(BaseModel):
    ids: List[int] = Field(..., min_length=1, max_length=5000)
    reason: Optional[str] = Field(None, max_length=1000)


@vuln_router.post("/findings/accept")
async def accept(req: AcceptIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Accepts the risk of the given open findings until `until` (at most 365 days ahead) with a written `reason`:
    they leave the open counts, keep being matched, and return to open by themselves when the date passes or when
    reopened. Fixed findings are skipped. Analyst, admin or super_admin; audited as vuln.accept with every CVE / host.
    422 for a date in the past or too far ahead."""
    _analyst(user)
    until = req.until if req.until.tzinfo else req.until.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    if until <= now or until > now + timedelta(days=366):
        raise HTTPException(422, "until must be in the future and within one year")
    rows = (await db.execute(select(VulnFindings).where(VulnFindings.id.in_(req.ids), VulnFindings.state.in_(("open", "accepted"))))).scalars().all()
    if not rows:
        raise HTTPException(404, "no open finding among these ids")
    who = _who(user)
    await db.execute(update(VulnFindings).where(VulnFindings.id.in_([r.id for r in rows]))
                     .values(state="accepted", accepted_by=who, accepted_reason=req.reason.strip(), accepted_until=until, accepted_at=now))
    await audit(db, request, action="vuln.accept", actor=user, target_type="vuln_finding", target_id=",".join(str(r.id) for r in rows[:50]),
                detail={"count": len(rows), "until": until.isoformat(), "reason": req.reason.strip()[:300],
                        "findings": [{"id": r.id, "agent": r.agent_name, "cve": r.cve, "product": r.product} for r in rows[:200]]},
                commit=False)
    await db.commit()
    return standard_success_response(data={"accepted": len(rows), "skipped": len(req.ids) - len(rows), "until": until.isoformat()},
                                     message=f"risk accepted on {len(rows)} finding(s) until {until.date().isoformat()}")


@vuln_router.post("/findings/reopen")
async def reopen(req: ReopenIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Withdraws the acceptance of the given findings (they count as open again; the last acceptance stays on the
    row for the record). Analyst, admin or super_admin; audited as vuln.reopen."""
    _analyst(user)
    rows = (await db.execute(select(VulnFindings).where(VulnFindings.id.in_(req.ids), VulnFindings.state == "accepted"))).scalars().all()
    if not rows:
        raise HTTPException(404, "no accepted finding among these ids")
    await db.execute(update(VulnFindings).where(VulnFindings.id.in_([r.id for r in rows])).values(state="open", accepted_at=None))
    await audit(db, request, action="vuln.reopen", actor=user, target_type="vuln_finding", target_id=",".join(str(r.id) for r in rows[:50]),
                detail={"count": len(rows), "reason": (req.reason or "")[:300],
                        "findings": [{"id": r.id, "agent": r.agent_name, "cve": r.cve} for r in rows[:200]]}, commit=False)
    await db.commit()
    return standard_success_response(data={"reopened": len(rows)}, message=f"{len(rows)} finding(s) open again")


@vuln_router.get("/patches")
async def patches(f: Q.Filters = Depends(_filters), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns the missing patches of the scope from the patch inventory (Compliance → Patches): Windows KBs pending on
    the hosts with the CVEs each KB fixes (MSRC security updates) and their MSRC severity, Linux packages with a pending
    security update with the advisory, severity and CVEs (the hosts' vendor advisories); hosts per patch, KEV CVEs,
    oldest pending date. Severity / kev / product filters apply to the patch."""
    return standard_success_response(data=await Q.missing_patches(db, f), message="missing patches")


@vuln_router.get("/export.csv")
async def export_csv(kind: str = Query(..., pattern="^(hosts|cves|findings|patches)$"), f: Q.Filters = Depends(_filters),
                     db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Downloads hosts, CVEs, findings or missing patches of the scope as CSV (text/csv attachment
    guardlynx-vulnerabilities-<kind>-<date>.csv)."""
    from vuln import report as R
    if kind == "hosts":
        body = R.hosts_csv((await Q.hosts(db, f))["hosts"])
    elif kind == "cves":
        body = R.cves_csv((await Q.cves(db, f, limit=100000))["items"])
    elif kind == "patches":
        body = R.patches_csv((await Q.missing_patches(db, f))["items"])
    else:
        rows, sc = await _findings(db, f, 200000)
        body = R.findings_csv([Q.finding_dict(r, sc.get(r.agent_name)) for r in rows])
    name = f"guardlynx-vulnerabilities-{kind}-{datetime.now(timezone.utc).strftime('%Y%m%d')}.csv"
    return Response(content=body, media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="{name}"'})


@vuln_router.get("/report")
async def report(f: Q.Filters = Depends(_filters), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns the vulnerability report of the scope as JSON (overview, hosts, top 50 CVEs, missing patches)."""
    from vuln.report import build_report
    return standard_success_response(data=await build_report(db, f.as_dict()), message="vulnerability report")


@vuln_router.get("/report.pdf")
async def report_pdf(f: Q.Filters = Depends(_filters), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The fleet / site / group report as a PDF (application/pdf attachment). Schedule it from the page (Schedule…) or
    under Administration → Policies → Scheduled reports with report type `vulnerabilities` and filters {site, group}."""
    from vuln.report import build_report, build_pdf
    rep = await build_report(db, f.as_dict())
    pdf = await asyncio.get_running_loop().run_in_executor(None, build_pdf, rep)
    slug = re.sub(r"[^a-z0-9]+", "-", (rep["scope"] or "fleet").lower()).strip("-")[:40] or "fleet"
    name = f"guardlynx-vulnerabilities-{slug}-{datetime.now(timezone.utc).strftime('%Y%m%d')}.pdf"
    return Response(content=pdf, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{name}"'})


@vuln_router.get("/sources")
async def sources(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns every source (OSV.dev, NVD, MSRC, CISA KEV, FIRST EPSS): enabled, last successful answer, last error,
    unreachable since (the server could not connect), rate-limit backoff, calls in the last pass; the cache sizes per
    kind and the matching service state."""
    from vuln.service import source_status
    return standard_success_response(data=await source_status(db), message="vulnerability sources")


@vuln_router.post("/sources/sync")
async def sync(request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Re-matches every host now and refreshes the KEV catalog (the next pass starts at once; it runs in the
    background and uses the caches). Analyst, admin or super_admin; audited as vuln.sync."""
    _analyst(user)
    from vuln import service as S
    s = await S.get_settings(db)
    s.sync_requested_at = datetime.now(timezone.utc)
    await audit(db, request, action="vuln.sync", actor=user, target_type="vuln", target_id="all", commit=False)
    await db.commit()
    S.wake()
    return standard_success_response(data={"requested_at": s.sync_requested_at.isoformat()}, message="re-match requested")


def _hint(k: Optional[str]) -> Optional[str]:
    return f"…{k[-4:]}" if k and len(k) >= 8 else None


def _settings_json(s) -> dict:
    from vuln.service import sources_of
    return {"nvd_api_key": bool(s.nvd_api_key_enc), "nvd_api_key_hint": s.nvd_api_key_hint, "msrc_months": s.msrc_months,
            "rematch_hours": s.rematch_hours, "sources": sources_of(s), "custom_mappings": s.custom_mappings or [],
            "updated_by": s.updated_by, "updated_at": s.updated_at.isoformat() if s.updated_at else None}


@vuln_router.get("/settings")
async def get_settings(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns the vulnerability settings: whether an NVD API key is stored (its last 4 characters only — the key is
    never returned), MSRC months, re-match interval, enabled sources, admin CPE mappings, who changed them last."""
    from vuln.service import get_settings as gs
    s = await gs(db)
    await db.commit()
    return standard_success_response(data=_settings_json(s), message="vulnerability settings")


class MappingIn(BaseModel):
    pattern: str = Field(..., min_length=2, max_length=200)
    publisher: Optional[str] = Field(None, max_length=200)
    vendor: str = Field(..., pattern=r"^[a-z0-9_\-.\\+!~]{1,64}$")
    product: str = Field(..., pattern=r"^[a-z0-9_\-.\\+!~]{1,96}$")


class SettingsIn(BaseModel):
    nvd_api_key: Optional[str] = Field(None, max_length=128)      # "" removes the key; None keeps it
    msrc_months: int = Field(6, ge=1, le=24)
    rematch_hours: int = Field(24, ge=1, le=168)
    sources: dict = Field(default_factory=dict)
    custom_mappings: List[MappingIn] = Field(default_factory=list, max_length=200)


@vuln_router.put("/settings")
async def put_settings(req: SettingsIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Saves the settings. `nvd_api_key`: a new key (stored Fernet-encrypted with CRED_ENC_KEY, never returned or
    logged; raises the NVD limit from 5 to 50 requests per 30 s), "" to remove it, omitted to keep it. `sources`:
    {osv, nvd, msrc, kev, epss: true|false}. `custom_mappings`: Windows program name regex (+ optional publisher regex)
    → CPE vendor / product, checked before the built-in rules. Changing sources or mappings triggers a re-match.
    Admin only; audited as vuln.settings (the key itself never appears in the audit). 422 on an invalid regex."""
    _admin(user)
    from utils.crypto import encrypt
    from vuln.service import DEFAULT_SOURCES, get_settings as gs, wake
    s = await gs(db)
    for m in req.custom_mappings:
        for pat in (m.pattern, m.publisher):
            if pat:
                try:
                    re.compile(pat)
                except re.error as e:
                    raise HTTPException(422, f"invalid regular expression '{pat}': {e}")
    changed = []
    if req.nvd_api_key is not None:
        key = req.nvd_api_key.strip()
        if key and not re.fullmatch(r"[A-Za-z0-9-]{20,64}", key):
            raise HTTPException(422, "the NVD API key is a UUID-like string of letters, digits and dashes")
        s.nvd_api_key_enc = encrypt(key) if key else None
        s.nvd_api_key_hint = _hint(key) if key else None
        changed.append("nvd_api_key " + ("set" if key else "removed"))
    srcs = {k: bool(req.sources.get(k, v)) for k, v in DEFAULT_SOURCES.items()}
    maps = [m.model_dump() for m in req.custom_mappings]
    rematch = srcs != (s.sources or DEFAULT_SOURCES) or maps != (s.custom_mappings or [])
    for k, v in (("msrc_months", req.msrc_months), ("rematch_hours", req.rematch_hours), ("sources", srcs), ("custom_mappings", maps)):
        if getattr(s, k) != v:
            setattr(s, k, v)
            changed.append(k)
    s.updated_by, s.updated_at = _who(user), datetime.now(timezone.utc)
    if rematch:
        s.sync_requested_at = s.updated_at
    await audit(db, request, action="vuln.settings", actor=user, target_type="vuln", target_id="settings",
                detail={"changed": changed, "sources": srcs, "msrc_months": req.msrc_months, "mappings": len(maps)}, commit=False)
    await db.commit()
    if rematch:
        wake()
    return standard_success_response(data=_settings_json(s), message="settings saved" + (" — re-match queued" if rematch else ""))


@vuln_router.get("/rules")
async def rules(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns the vulnerability detection rules (VULN-KEV-PRESENT, VULN-CRITICAL-NEW) with enabled, severity and
    description as stored (edit them under Policies → Detection rules)."""
    from models.detection_model import DetectionRules
    from detections.vuln_checks import VULN_RULES
    rows = {r.rule_id: r for r in (await db.execute(select(DetectionRules).where(DetectionRules.rule_id.in_([x["rule_id"] for x in VULN_RULES])))).scalars().all()}
    out = []
    for d in VULN_RULES:
        r = rows.get(d["rule_id"])
        out.append({"rule_id": d["rule_id"], "name": d["name"], "description": d["description"],
                    "enabled": r.enabled if r else True, "severity": r.severity if r else d["severity"]})
    return standard_success_response(data=out, message="vulnerability rules")
