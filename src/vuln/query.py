"""What the Vulnerabilities page reads (v9.3): overview, hosts, CVEs, missing patches and the host / CVE
drill-downs — always within a scope built from the URL filters:

  site      the host's site = Location of its asset in the compliance asset register (assets.location, set on
            the host drill-down); "none" = hosts without a site
  group     agent group id; "none" = hosts in no group
  os        os family (windows | linux) or distribution id (almalinux, rhel, ol, ubuntu, debian, …)
  severity  critical | high | medium | low | unknown (comma-separated allowed)
  kev       only CVEs in the CISA KEV catalog
  product   substring of the product / package / program (or the KB / package on Missing patches)
  state     open (default; accepted risks are counted apart) | accepted | fixed | all

Only enrolled, not removed agents are in scope. Nothing here invents a number: hosts without an inventory
are listed as such with the reason.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import and_, func, or_, select, text

from models.agent_model import AgentGroups, Agents
from models.vuln_model import VulnCveCache, VulnFindings, VulnInventory
from vuln import cvss as C

SEVS = ("critical", "high", "medium", "low", "unknown")
WEIGHT = {"critical": 10, "high": 5, "medium": 2, "low": 1, "unknown": 0}


def _iso(v):
    return v.isoformat() if v else None


class Filters:
    def __init__(self, site: Optional[str] = None, group: Optional[str] = None, os: Optional[str] = None,
                 severity: Optional[str] = None, kev: bool = False, product: Optional[str] = None,
                 state: str = "open", agent: Optional[str] = None, q: Optional[str] = None):
        self.site, self.group, self.os = (site or None), (group or None), (os or "").lower() or None
        self.severity = [s for s in (severity or "").lower().split(",") if s in SEVS]
        self.kev, self.product, self.agent, self.q = bool(kev), (product or "").strip() or None, agent or None, (q or "").strip() or None
        self.state = state if state in ("open", "accepted", "fixed", "all") else "open"

    def as_dict(self) -> dict:
        return {k: v for k, v in {"site": self.site, "group": self.group, "os": self.os, "severity": ",".join(self.severity) or None,
                                  "kev": self.kev or None, "product": self.product, "state": self.state if self.state != "open" else None}.items() if v}


async def scope(db, f: Filters) -> dict[str, dict]:
    """agent_name -> {host, group_id, group, site, os_family, os_id, os_name, status, last_seen} for the filters."""
    agents = [a for a in (await db.execute(select(Agents).order_by(Agents.agent_name))).scalars().all()
              if a.deactivated_at is None and (a.status or "") not in ("removed", "uninstalled")]
    groups = {g.id: g.group_name for g in (await db.execute(select(AgentGroups))).scalars().all()}
    names = [a.agent_name for a in agents]
    from agents.sites import agent_sites   # v9.3: RBAC site (agent or its group), else the asset Location
    sites = await agent_sites(db) if names else {}
    inv = {r.agent_name: r for r in (await db.execute(select(VulnInventory.agent_name, VulnInventory.os_family, VulnInventory.os_id,
                                                                VulnInventory.os_name).where(VulnInventory.agent_name.in_(names or ["-"])))).all()}
    out = {}
    for a in agents:
        i = inv.get(a.agent_name)
        fam = (i.os_family if i else None) or ("windows" if "windows" in (a.os or "").lower() else "linux" if (a.os or "").lower() in ("linux",) else None)
        d = {"agent_name": a.agent_name, "host": a.host_name or a.agent_name, "group_id": a.group_id, "group": groups.get(a.group_id),
             "site": sites.get(a.agent_name), "os_family": fam, "os_id": i.os_id if i else None,
             "os_name": (i.os_name if i else None) or " ".join(x for x in (a.os, a.release) if x) or None,
             "status": a.status, "last_seen": _iso(a.last_seen_at), "agent_version": a.agent_version}
        if f.agent and a.agent_name != f.agent:
            continue
        if f.site and (f.site == "none" and d["site"] or f.site != "none" and d["site"] != f.site):
            continue
        if f.group and (f.group == "none" and d["group_id"] is not None or f.group != "none" and str(d["group_id"]) != str(f.group)):
            continue
        if f.os and f.os not in ((d["os_family"] or ""), (d["os_id"] or "")):
            continue
        out[a.agent_name] = d
    return out


def _conds(f: Filters, agents: list[str], with_state: bool = True) -> list:
    c = [VulnFindings.agent_name.in_(agents or ["-"])]
    if with_state:
        if f.state == "open":
            c.append(VulnFindings.state == "open")
        elif f.state in ("accepted", "fixed"):
            c.append(VulnFindings.state == f.state)
    if f.severity:
        c.append(VulnFindings.severity.in_(f.severity))
    if f.kev:
        c.append(VulnFindings.kev.is_(True))
    if f.product:
        like = f"%{f.product}%"
        c.append(or_(VulnFindings.product.ilike(like), VulnFindings.packages.ilike(like)))
    if f.q:
        like = f"%{f.q}%"
        c.append(or_(VulnFindings.cve.ilike(like), VulnFindings.product.ilike(like)))
    return c


async def per_agent_counts(db, f: Filters, agents: list[str]) -> dict[str, dict]:
    rows = (await db.execute(select(VulnFindings.agent_name, VulnFindings.severity, VulnFindings.state,
                                    func.count(), func.count().filter(VulnFindings.kev.is_(True)))
                             .where(*_conds(f, agents, with_state=False), VulnFindings.state != "fixed")
                             .group_by(VulnFindings.agent_name, VulnFindings.severity, VulnFindings.state))).all()
    out: dict[str, dict] = {}
    for a, sev, state, n, kev in rows:
        d = out.setdefault(a, {**{s: 0 for s in SEVS}, "kev": 0, "accepted": 0, "open": 0})
        if state == "accepted":
            d["accepted"] += n
            continue
        d[sev if sev in SEVS else "unknown"] += n
        d["kev"] += kev
        d["open"] += n
    return out


def _score(c: dict) -> int:
    return sum(WEIGHT[s] * c.get(s, 0) for s in SEVS) + 20 * c.get("kev", 0)


async def overview(db, f: Filters, days: int = 30) -> dict:
    from vuln.service import source_status
    sc = await scope(db, f)
    names = list(sc)
    counts = await per_agent_counts(db, f, names)
    inv = {r.agent_name: r for r in (await db.execute(select(VulnInventory.agent_name, VulnInventory.received_at, VulnInventory.matched_at)
                                                       .where(VulnInventory.agent_name.in_(names or ["-"])))).all()}
    tot = {s: 0 for s in SEVS}
    kev_findings = accepted = 0
    for c in counts.values():
        for s in SEVS:
            tot[s] += c[s]
        kev_findings += c["kev"]
        accepted += c["accepted"]
    kev_cves = (await db.execute(select(func.count(func.distinct(VulnFindings.cve))).where(*_conds(f, names), VulnFindings.kev.is_(True)))).scalar() or 0
    open_cves = (await db.execute(select(func.count(func.distinct(VulnFindings.cve))).where(*_conds(f, names)))).scalar() or 0

    def bucket(key):
        agg: dict = {}
        for a, d in sc.items():
            k = d.get(key) or None
            label = (d.get("group") if key == "group_id" else d.get(key)) or ("No site" if key == "site" else "No group")
            e = agg.setdefault(str(k) if k is not None else "none", {"id": str(k) if k is not None else "none", "label": label, "hosts": 0,
                                                                      "affected": 0, **{s: 0 for s in SEVS}, "kev": 0})
            e["hosts"] += 1
            c = counts.get(a)
            if c and c["open"]:
                e["affected"] += 1
                for s in SEVS:
                    e[s] += c[s]
                e["kev"] += c["kev"]
        return sorted(agg.values(), key=lambda e: (-_score(e), e["label"]))

    hosts = []
    for a, d in sc.items():
        c = counts.get(a)
        if c and c["open"]:
            hosts.append({**d, **c, "score": _score(c)})
    hosts.sort(key=lambda h: (-h["score"], h["agent_name"]))
    top = await cves(db, f, limit=10, offset=0, scope_map=sc)
    trend = await trend_counts(db, f, names, days)
    st = await source_status(db)
    no_inv = [{"agent_name": a, "host": d["host"], "agent_version": d["agent_version"], "reason": no_inventory_reason(d["agent_version"])}
              for a, d in sc.items() if a not in inv]
    return {"filters": f.as_dict(), "totals": {**tot, "open": sum(tot.values()), "kev_findings": kev_findings, "kev_cves": kev_cves,
                                               "open_cves": open_cves, "accepted": accepted},
            "hosts": {"in_scope": len(sc), "with_inventory": sum(1 for a in sc if a in inv), "affected": len(hosts),
                      "matched": sum(1 for a in sc if a in inv and inv[a].matched_at), "without_inventory": no_inv[:50],
                      "without_inventory_count": len(no_inv)},
            "by_site": bucket("site"), "by_group": bucket("group_id"), "top_hosts": hosts[:10], "top_cves": top["items"],
            "trend": trend, "sources": st, "generated_at": datetime.now(timezone.utc).isoformat()}


async def trend_counts(db, f: Filters, agents: list[str], days: int = 30) -> list[dict]:
    """Open findings per day end (first_seen ≤ day < fixed_at), by severity — accepted risks excluded. Days are UTC
    days on both sides (v9.4.2: the SQL used the database session's time zone, Python UTC - between midnight local and
    midnight UTC the newest day came out empty)."""
    if not agents:
        return []
    sev = f.severity or list(SEVS)
    rows = (await db.execute(text("""
        SELECT (d AT TIME ZONE 'UTC')::date AS day, f.severity, count(*)
        FROM generate_series((date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC') - make_interval(days => :days - 1),
                             date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC', interval '1 day') d
        JOIN vuln_findings f ON f.first_seen < d + interval '1 day' AND (f.fixed_at IS NULL OR f.fixed_at >= d + interval '1 day')
        WHERE f.agent_name = ANY(:agents) AND f.state <> 'accepted' AND f.severity = ANY(:sev)
              AND (:kev = false OR f.kev) AND (CAST(:product AS text) IS NULL OR f.product ILIKE '%' || CAST(:product AS text) || '%')
        GROUP BY 1, 2 ORDER BY 1"""), {"days": days, "agents": agents, "sev": sev, "kev": f.kev, "product": f.product})).all()
    by: dict = {}
    for day, s, n in rows:
        e = by.setdefault(day.isoformat(), {"day": day.isoformat(), **{x: 0 for x in SEVS}})
        e[s if s in SEVS else "unknown"] += n
    start = (datetime.now(timezone.utc) - timedelta(days=days - 1)).date()
    out = []
    for k in range(days):
        dd = (start + timedelta(days=k)).isoformat()
        out.append(by.get(dd) or {"day": dd, **{x: 0 for x in SEVS}})
    return out


async def hosts(db, f: Filters) -> dict:
    sc = await scope(db, f)
    names = list(sc)
    counts = await per_agent_counts(db, f, names)
    inv = {r.agent_name: r for r in (await db.execute(select(VulnInventory).where(VulnInventory.agent_name.in_(names or ["-"])))).scalars().all()}
    rows = []
    for a, d in sc.items():
        i = inv.get(a)
        c = counts.get(a) or {**{s: 0 for s in SEVS}, "kev": 0, "accepted": 0, "open": 0}
        if (f.severity or f.kev or f.product) and not c["open"]:
            continue
        rows.append({**d, **c, "score": _score(c), "inventory": bool(i), "item_count": i.item_count if i else None,
                     "last_scan": _iso(i.received_at) if i else None, "matched_at": _iso(i.matched_at) if i else None,
                     "match_complete": (i.match_summary or {}).get("complete") if i and i.match_summary else None,
                     "collector_errors": len(i.errors or {}) if i else 0,
                     "no_inventory_reason": None if i else no_inventory_reason(d.get("agent_version"))})
    rows.sort(key=lambda r: (-r["score"], r["agent_name"]))
    return {"filters": f.as_dict(), "hosts": rows, "total": len(rows)}


def _vt(v: Optional[str]) -> tuple:
    out = []
    for p in str(v or "").split(".")[:3]:
        try:
            out.append(int("".join(ch for ch in p if ch.isdigit()) or 0))
        except ValueError:
            out.append(0)
    return tuple(out)


def no_inventory_reason(agent_version: Optional[str]) -> str:
    if agent_version and _vt(agent_version) < (9, 3):
        return f"agent {agent_version} has no vulnerability inventory collector — upgrade the agent to 9.3 (Agent updates)"
    return "no inventory received yet — the agent sends it daily, 10 min after it starts, or use Scan now"


async def cves(db, f: Filters, limit: int = 100, offset: int = 0, sort: str = "risk", scope_map: Optional[dict] = None) -> dict:
    sc = scope_map if scope_map is not None else await scope(db, f)
    names = list(sc)
    conds = _conds(f, names)
    sev_rank = func.min(func.array_position(text("ARRAY['critical','high','medium','low','unknown']::varchar[]"), VulnFindings.severity))
    base = (select(VulnFindings.cve, func.max(VulnFindings.cvss).label("cvss"), func.max(VulnFindings.epss).label("epss"),
                   func.max(VulnFindings.epss_percentile).label("pct"), func.bool_or(VulnFindings.kev).label("kev"),
                   func.min(VulnFindings.kev_due).label("kev_due"),
                   func.count(func.distinct(VulnFindings.agent_name)).label("hosts"),
                   func.array_agg(func.distinct(VulnFindings.product)).label("products"),
                   func.array_agg(func.distinct(VulnFindings.fixed_version)).label("fixed"),
                   func.array_agg(func.distinct(VulnFindings.fix_ref)).label("refs"),
                   func.array_agg(func.distinct(VulnFindings.source)).label("sources"),
                   func.array_agg(func.distinct(VulnFindings.confidence)).label("conf"),
                   func.min(VulnFindings.first_seen).label("first_seen"), sev_rank.label("sev_rank"))
            .where(*conds).group_by(VulnFindings.cve))
    total = (await db.execute(select(func.count()).select_from(base.subquery()))).scalar() or 0
    order = {"risk": ["kev DESC", "sev_rank ASC", "cvss DESC NULLS LAST", "hosts DESC"],
             "hosts": ["hosts DESC", "sev_rank ASC"], "epss": ["epss DESC NULLS LAST", "hosts DESC"],
             "newest": ["first_seen DESC"], "cvss": ["cvss DESC NULLS LAST", "hosts DESC"]}.get(sort, ["kev DESC", "sev_rank ASC"])
    sub = base.subquery()
    rows = (await db.execute(select(sub).order_by(*[text(o) for o in order], sub.c.cve).limit(limit).offset(offset))).all()
    cache = {c.cve: c for c in (await db.execute(select(VulnCveCache).where(VulnCveCache.cve.in_([r.cve for r in rows] or ["-"])))).scalars().all()}
    items = []
    for r in rows:
        cc = cache.get(r.cve)
        conf = [c for c in ("high", "medium", "low") if c in (r.conf or [])]
        items.append({"cve": r.cve, "severity": SEVS[(r.sev_rank or 5) - 1], "cvss": r.cvss, "epss": r.epss, "epss_percentile": r.pct,
                      "kev": bool(r.kev), "kev_due": _iso(r.kev_due), "hosts": r.hosts, "products": sorted(p for p in (r.products or []) if p)[:8],
                      "fixed_versions": sorted(x for x in (r.fixed or []) if x)[:6], "fix_refs": sorted(x for x in (r.refs or []) if x)[:6],
                      "sources": sorted(x for x in (r.sources or []) if x), "confidence": conf[-1] if conf else None,
                      "first_seen": _iso(r.first_seen), "summary": (cc.summary or "")[:240] if cc else None,
                      "published": _iso(cc.published) if cc else None})
    return {"filters": f.as_dict(), "items": items, "total": total, "limit": limit, "offset": offset}


async def cve_detail(db, f: Filters, cve: str) -> Optional[dict]:
    sc = await scope(db, f)
    f2 = Filters(state="all")
    rows = (await db.execute(select(VulnFindings).where(VulnFindings.cve == cve, *_conds(f2, list(sc)))
                             .order_by(VulnFindings.state, VulnFindings.agent_name))).scalars().all()
    cc = await db.get(VulnCveCache, cve)
    if not rows and cc is None:
        return None
    return {"cve": cve, "summary": cc.summary if cc else None, "published": _iso(cc.published) if cc else None,
            "cvss": cc.cvss if cc else None, "cvss_vector": cc.cvss_vector if cc else None, "cvss_version": cc.cvss_version if cc else None,
            "cvss_source": cc.cvss_source if cc else None, "cwe": (cc.cwe or []) if cc else [], "references": (cc.references or []) if cc else [],
            "epss": cc.epss if cc else None, "epss_percentile": cc.epss_percentile if cc else None, "epss_date": _iso(cc.epss_date) if cc else None,
            "kev": bool(cc.kev) if cc else False, "kev_added": _iso(cc.kev_added) if cc else None, "kev_due": _iso(cc.kev_due) if cc else None,
            "kev_ransomware": cc.kev_ransomware if cc else None, "kev_name": cc.kev_name if cc else None,
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve}" if cve.startswith("CVE-") else None,
            "affected": [finding_dict(r, sc.get(r.agent_name)) for r in rows],
            "open_hosts": len({r.agent_name for r in rows if r.state == "open"})}


def finding_dict(r: VulnFindings, host: Optional[dict] = None) -> dict:
    d = r.detail or {}
    out = {"id": r.id, "agent_name": r.agent_name, "cve": r.cve, "product": r.product, "packages": r.packages,
           "installed_version": r.installed_version, "fixed_version": r.fixed_version, "fix_ref": r.fix_ref, "advisory": r.advisory,
           "source": r.source, "sources": d.get("sources") or [r.source], "confidence": r.confidence, "cvss": r.cvss,
           "cvss_vector": r.cvss_vector, "vendor_severity": r.vendor_severity, "severity": r.severity, "epss": r.epss,
           "epss_percentile": r.epss_percentile, "kev": r.kev, "kev_due": _iso(r.kev_due), "state": r.state,
           "first_seen": _iso(r.first_seen), "last_seen": _iso(r.last_seen), "fixed_at": _iso(r.fixed_at),
           "accepted_by": r.accepted_by, "accepted_reason": r.accepted_reason, "accepted_until": _iso(r.accepted_until),
           "accepted_at": _iso(r.accepted_at), "how": d.get("how"), "summary": d.get("summary")}
    if host:
        out.update({"host": host.get("host"), "site": host.get("site"), "group": host.get("group"), "os_name": host.get("os_name")})
    return out


async def host_detail(db, agent: str, f: Filters, software: bool = False, sq: Optional[str] = None) -> Optional[dict]:
    sc = await scope(db, Filters(agent=agent))
    h = sc.get(agent)
    if h is None:
        return None
    inv = await db.get(VulnInventory, agent)
    f2 = Filters(state=f.state if f.state != "open" else "all", severity=",".join(f.severity), kev=f.kev, product=f.product, agent=agent)
    rows = (await db.execute(select(VulnFindings).where(*_conds(f2, [agent])))).scalars().all()
    rows.sort(key=lambda r: ({"open": 0, "accepted": 1, "fixed": 2}.get(r.state, 3), not r.kev, C.SEVERITY_ORDER.get(r.severity, 9),
                             -(r.cvss or 0), r.cve))
    out = {"host": h, "inventory": None, "findings": [finding_dict(r) for r in rows[:3000]], "findings_total": len(rows),
           "counts": (await per_agent_counts(db, Filters(), [agent])).get(agent) or {**{s: 0 for s in SEVS}, "kev": 0, "accepted": 0, "open": 0}}
    if inv is not None:
        out["inventory"] = {"os_family": inv.os_family, "os_id": inv.os_id, "os_version": inv.os_version, "os_name": inv.os_name,
                            "os_build": inv.os_build, "os_facts": inv.os_facts, "pkg_format": inv.pkg_format, "item_count": inv.item_count,
                            "advisories": len(inv.advisories or []), "scanned_at": _iso(inv.scanned_at), "received_at": _iso(inv.received_at),
                            "changed_at": _iso(inv.changed_at), "matched_at": _iso(inv.matched_at), "match_summary": inv.match_summary,
                            "errors": inv.errors or {}, "agent_version": inv.agent_version}
        if software:
            items = inv.items or []
            if inv.os_family == "windows":
                from vuln import cpe_map
                from vuln.service import get_settings
                s = await get_settings(db)
                custom = cpe_map.compile_custom(s.custom_mappings or [])
                mapped = []
                for i in items:
                    m = cpe_map.map_program(i, custom)
                    mapped.append(dict(i, cpe=f"cpe:2.3:a:{m['vendor']}:{m['product']}" if m else None,
                                       mapping=m["rule"] if m else None, confidence=(m or {}).get("confidence"),
                                       mapped_version=(m or {}).get("version")))
                items = mapped
            if sq:
                items = [i for i in items if sq.lower() in str(i.get("name") or "").lower()]
            out["software"] = items[:2000]
            out["software_total"] = len(items)
    return out


async def missing_patches(db, f: Filters) -> dict:
    """Pending updates from the patch inventory (Compliance → Patches), grouped across the scope:
    Windows KBs with the CVEs they fix (MSRC), Linux packages with their advisory and CVEs (vendor advisories)."""
    from models.compliance_model import PatchItems
    from vuln import msrc as MSRC
    from vuln.service import cached_msrc
    sc = await scope(db, f)
    names = list(sc)
    items = (await db.execute(select(PatchItems).where(PatchItems.agent_name.in_(names or ["-"]), PatchItems.kind == "pending"))).scalars().all()
    kbmap = MSRC.kb_cves(await cached_msrc(db))
    invs = {r.agent_name: r for r in (await db.execute(select(VulnInventory.agent_name, VulnInventory.advisories)
                                                       .where(VulnInventory.agent_name.in_(names or ["-"])))).all()}
    adv_by_agent: dict = {}
    for a, r in invs.items():
        m: dict = {}
        for x in r.advisories or []:
            m.setdefault(x.get("name"), []).append(x)
        adv_by_agent[a] = m
    kev = {c for (c,) in (await db.execute(select(VulnCveCache.cve).where(VulnCveCache.kev.is_(True)))).all()}
    groups: dict = {}
    for it in items:
        fam = sc[it.agent_name]["os_family"]
        ex = it.extra or {}
        if (it.item_id or "").upper().startswith("KB"):
            key = ("windows", it.item_id.upper())
            info = kbmap.get(it.item_id.upper()) or {}
            cves_ = info.get("cves") or []
            word = ex.get("msrc_severity") or info.get("severity") or ("critical" if it.severity == "critical" else None)
            sev = C.word(word) or ("high" if it.severity in ("security", "critical") else "unknown")
        else:
            if it.severity not in ("security", "critical"):
                continue
            key = ("linux", it.item_id or it.title)
            advs = (adv_by_agent.get(it.agent_name) or {}).get(it.item_id) or []
            cves_ = sorted({a["cve"] for a in advs})
            word = ex.get("advisory_severity") or next((a.get("severity") for a in advs if a.get("severity")), None)
            sev = C.word(word) or ("high" if it.severity == "critical" else "medium")
        g = groups.setdefault(key, {"os_family": key[0] if fam is None else fam, "id": key[1], "title": it.title, "severity": sev,
                                    "vendor_severity": word, "advisory": ex.get("advisory"), "cves": set(), "agents": [],
                                    "oldest": None, "reboot_required": False})
        g["cves"].update(cves_)
        if it.agent_name not in g["agents"]:
            g["agents"].append(it.agent_name)
        since = it.date or it.first_seen
        if since and (g["oldest"] is None or since < g["oldest"]):
            g["oldest"] = since
        g["reboot_required"] = g["reboot_required"] or bool(ex.get("reboot_required"))
        if C.SEVERITY_ORDER.get(sev, 9) < C.SEVERITY_ORDER.get(g["severity"], 9):
            g["severity"], g["vendor_severity"] = sev, word
    rows = []
    for g in groups.values():
        g["cves"] = sorted(g["cves"])
        g["kev_cves"] = [c for c in g["cves"] if c in kev]
        if f.severity and g["severity"] not in f.severity:
            continue
        if f.kev and not g["kev_cves"]:
            continue
        if f.product and f.product.lower() not in (f"{g['id']} {g['title']}").lower():
            continue
        g["hosts"] = len(g["agents"])
        g["agents"] = [{"agent_name": a, "host": sc[a]["host"]} for a in sorted(g["agents"])]
        g["oldest"] = _iso(g["oldest"])
        rows.append(g)
    rows.sort(key=lambda g: (-len(g["kev_cves"]), C.SEVERITY_ORDER.get(g["severity"], 9), -g["hosts"], g["id"]))
    with_patch_inv = {a for (a,) in (await db.execute(text("SELECT agent_name FROM patch_inventory WHERE agent_name = ANY(:a)"),
                                                     {"a": names or ["-"]})).all()}
    return {"filters": f.as_dict(), "items": rows, "total": len(rows), "hosts_with_patch_inventory": len(with_patch_inv),
            "hosts_in_scope": len(sc), "msrc_months_cached": len(await cached_msrc(db))}


async def filter_options(db) -> dict:
    sc = await scope(db, Filters())
    sites = sorted({d["site"] for d in sc.values() if d["site"]})
    groups = {}
    for d in sc.values():
        if d["group_id"] is not None:
            groups[d["group_id"]] = d["group"] or f"group {d['group_id']}"
    oss = sorted({d["os_family"] for d in sc.values() if d["os_family"]} | {d["os_id"] for d in sc.values() if d["os_id"]})
    return {"sites": sites, "groups": [{"id": str(k), "label": v} for k, v in sorted(groups.items(), key=lambda kv: kv[1])],
            "os": oss, "severities": list(SEVS), "agents": len(sc)}
