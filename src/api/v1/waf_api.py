"""WAF configuration & analytics (Imperva-style menu).

/waf/overview               KPIs + per-site posture + attack analytics
/waf/sites                  list / create protected sites
/waf/sites/{id}             update (name, hostname, upstream, mode, TLS, certificate…) / delete
/waf/sites/deployment       v9.0: is each site really served by each gateway, and why not
/waf/sites/{id}/deployment  v9.0: the same for one site (+ deploy progress after a save)
/waf/sites/cert-candidates  v9.0: certificates that can serve a hostname (site editor)
/waf/sites/{id}/rules       the site's policy (grouped)
/waf/rules/{id}             update a rule (action, enabled, config)
/waf/sites/{id}/events      the site's recent attack log
/waf/events                 global recent events (filter severity/kind)
/waf/events/{id}            one event in full + the source's recent history
/waf/drilldown              click-through analytics for a category / country /
                            site / path / IP: who, where, what, with block state
/waf/block, /waf/unblock    one-click containment: IP (blocklist + ACL deny),
                            country (geo block), path (custom rule), category
                            (managed rule → block) — on one site or every site;
                            accepts several values at once (IPs, CIDRs, countries)
/waf/sites/{id}/policy      PUT: apply a whole edited policy in one transaction
                            (mode, site settings incl. cache, rule changes, custom rules)
/waf/sites/{id}/cache/purge POST: purge the site's static-asset cache on the gateways (v8.9)
/waf/url-checks/{id}        DELETE one URL-check history entry (or all)

Creating a site installs the managed baseline policy automatically, the way
onboarding a site to a cloud WAF enables the default rule set.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, func, delete, update, or_, and_, case
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from db.db import get_async_db
from models.event_model import NetworkEvents, ProcessEvents, FileEvents
from models.response_model import BlockedIps
from models.waf_model import WafSites, WafRules, WafEvents, WafUrlChecks
from models.waf_model import WafPools, WafRoutes, WafCertificates
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from waf_engine import containment
from waf_engine.url_inspect import inspect_url

waf_router = APIRouter(prefix="/waf")

MANAGED_BASELINE = [
    ("sqli", "SQL injection", "block"),
    ("xss", "Cross-site scripting", "block"),
    ("rce", "Remote code execution", "block"),
    ("lfi", "Local/remote file inclusion", "block"),
    ("protocol", "HTTP protocol violations", "alert"),
    ("bot", "Bad bots & automation", "challenge"),
    ("scanner", "Vulnerability scanners", "block"),
    ("ssrf", "Server-side request forgery", "block"),      # v9.6.1 (RADIS rules, no CRS family)
]
VALID_ACTIONS = ("block", "alert", "challenge", "off")
VALID_MODES = ("enforce", "monitor", "off")
RULE_KINDS = {k for k, _, _ in MANAGED_BASELINE} | {"rate_limit", "geo_block", "ip_acl", "custom", "captcha"}
CAPTCHA_DEFAULT = {"paths": ["/login"], "ttl_minutes": 30, "bind_ip": True, "provider": "builtin", "site_key": "", "title": "", "text": ""}


def _site(s: WafSites) -> dict:
    from waf_engine import cache_render as CR
    return {"id": s.id, "name": s.name, "hostname": s.hostname, "upstream": s.upstream,
            "mode": s.mode, "tls": bool(s.tls), "owner": s.owner, "notes": s.notes,
            "cache": {"enabled": bool(s.cache_enabled), "ttl_s": int(s.cache_ttl_s or CR.DEFAULT_TTL_S),
                      "extensions": list(s.cache_extensions) if s.cache_extensions else list(CR.DEFAULT_EXTENSIONS),
                      "default_extensions": s.cache_extensions is None, "generation": int(s.cache_generation or 0),
                      "purged_at": s.cache_purged_at.isoformat() if s.cache_purged_at else None},
            "created_at": s.created_at.isoformat() if s.created_at else None}


class CacheIn(BaseModel):
    """Static-asset cache setting of a site (v8.9)."""
    enabled: Optional[bool] = None
    ttl_s: Optional[int] = None
    extensions: Optional[list[str]] = None       # [] or null = the default list


def apply_cache(s: WafSites, c: Optional[CacheIn]) -> int:
    """Apply a cache setting to a site; returns the number of changed fields. Raises 400."""
    from waf_engine import cache_render as CR
    if c is None:
        return 0
    n = 0
    try:
        if c.enabled is not None and bool(s.cache_enabled) != c.enabled:
            s.cache_enabled = c.enabled; n += 1
        if c.ttl_s is not None and int(s.cache_ttl_s or 0) != CR.clean_ttl(c.ttl_s):
            s.cache_ttl_s = CR.clean_ttl(c.ttl_s); n += 1
        if c.extensions is not None:
            exts = CR.clean_extensions(c.extensions) or None
            if exts == list(CR.DEFAULT_EXTENSIONS):
                exts = None
            if (s.cache_extensions or None) != exts:
                s.cache_extensions = exts; n += 1
    except ValueError as e:
        raise HTTPException(400, f"cache: {e}")
    return n


def _rule(r: WafRules) -> dict:
    cfg = dict(r.config or {})
    if r.kind == "captcha":                       # the provider's secret key is never returned, only whether one is stored
        cfg["has_provider_secret"] = bool(cfg.pop("provider_secret_enc", None))
        cfg.pop("provider_secret", None)
    return {"id": r.id, "site_id": r.site_id, "kind": r.kind, "name": r.name,
            "action": r.action, "enabled": bool(r.enabled),
            "config": cfg, "position": r.position}


def _event(e: WafEvents) -> dict:
    return {"id": e.id, "site_id": e.site_id, "hostname": e.hostname,
            "rule_kind": e.rule_kind, "rule_name": e.rule_name, "action": e.action,
            "src_ip": e.src_ip, "src_country": _cc(e.src_country), "method": e.method,
            "src_city": e.src_city, "src_asn": e.src_asn, "src_asn_org": e.src_asn_org,
            "path": e.path, "user_agent": e.user_agent, "status_code": e.status_code,
            "severity": e.severity, "detail": e.detail,
            "timestamp": e.timestamp.isoformat() if e.timestamp else None}


UNKNOWN_COUNTRY = "unknown"      # drill-down value for events without a country (NULL)


def _cc(v):
    """A stored country code if it is a valid ISO code, else None (shown as Unknown)."""
    from waf_engine.geo_fill import normalise
    return normalise(v)


def _country_col():
    """src_country, with anything that is not a two-letter ISO code read as NULL."""
    return case((WafEvents.src_country.op("~")("^[A-Z]{2}$"), WafEvents.src_country), else_=None)


async def _geo_reason(db: AsyncSession) -> str:
    from models.waf_model import WafGateways
    from waf_engine.geo_fill import unknown_reason
    any_geo = (await db.execute(select(func.count()).select_from(WafGateways).where(WafGateways.geoip.is_(True)))).scalar()
    return unknown_reason(bool(any_geo))


async def _get_site(db: AsyncSession, site_id: int) -> WafSites:
    s = (await db.execute(select(WafSites).where(WafSites.id == site_id))).scalars().first()
    if not s:
        raise HTTPException(404, "site not found")
    return s


async def ensure_baseline(db: AsyncSession, site_id: int) -> int:
    """v9.6.1: a site created before a managed category existed (ssrf) gets the missing row
    with its baseline action, so the policy page shows it and the gateways enforce it.
    Returns how many rows were added."""
    have = set((await db.execute(select(WafRules.kind).where(WafRules.site_id == site_id))).scalars().all())
    added = 0
    for i, (k, n, a) in enumerate(MANAGED_BASELINE):
        if k not in have:
            db.add(WafRules(site_id=site_id, kind=k, name=n, action=a, enabled=True, config={}, position=i * 10))
            added += 1
    if "captcha" not in have:                     # v9.6.3: the CAPTCHA rule, switched off
        db.add(WafRules(site_id=site_id, kind="captcha", name="CAPTCHA challenge", action="challenge", enabled=False,
                        position=930, config=dict(CAPTCHA_DEFAULT)))
        added += 1
    if added:
        await db.commit()
    return added


def baseline_rules(site_id: int) -> list[WafRules]:
    rules = [WafRules(site_id=site_id, kind=k, name=n, action=a, enabled=True,
                      config={}, position=i * 10)
             for i, (k, n, a) in enumerate(MANAGED_BASELINE)]
    rules.append(WafRules(site_id=site_id, kind="rate_limit", name="Global rate limit",
                          action="block", enabled=False, position=900,
                          config={"requests": 300, "per_seconds": 60, "scope": "ip", "path": "/*"}))
    rules.append(WafRules(site_id=site_id, kind="geo_block", name="Geo block list",
                          action="block", enabled=False, position=910,
                          config={"countries": []}))
    rules.append(WafRules(site_id=site_id, kind="ip_acl", name="IP allow / deny",
                          action="block", enabled=False, position=920,
                          config={"allow": [], "deny": []}))
    rules.append(WafRules(site_id=site_id, kind="captcha", name="CAPTCHA challenge",      # v9.6.3, off until switched on
                          action="challenge", enabled=False, position=930, config=dict(CAPTCHA_DEFAULT)))
    return rules


# --------------------------------------------------------------------- sites
class SiteCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    hostname: str = Field(min_length=3, max_length=255)
    upstream: Optional[str] = None
    mode: str = "monitor"
    tls: bool = True
    owner: Optional[str] = None
    notes: Optional[str] = None
    certificate_id: Optional[int] = Field(None, description="v9.0: certificate to bind; null / 0 = automatic "
                                                            "(an unbound library certificate covering the name is attached)")


class SiteUpdate(BaseModel):
    name: Optional[str] = None
    hostname: Optional[str] = Field(None, max_length=255, description="v9.0: rename the site (and its proxy record)")
    upstream: Optional[str] = None
    mode: Optional[str] = None
    tls: Optional[bool] = None
    owner: Optional[str] = None
    notes: Optional[str] = None
    cache: Optional[CacheIn] = None              # v8.9 static-asset cache
    certificate_id: Optional[int] = Field(None, description="v9.0: bind + activate this certificate; 0 = automatic")


def _site_admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can add or edit protected sites")


def clean_hostname(v: str) -> str:
    """Validated, lower-cased site hostname (app.example.com, example.com or *.example.com). Raises 400."""
    from waf_engine import proxy as PX
    try:
        return PX.normalize_name(v)
    except PX.ProxyError as e:
        raise HTTPException(400, str(e))


def clean_upstream(v: Optional[str]) -> Optional[str]:
    """'' / None = no origin yet; otherwise it must parse as one backend (host[:port] or URL). Raises 400."""
    from waf_engine import routing as R
    v = (v or "").strip()
    if not v:
        return None
    try:
        R.normalize_servers([v])
    except R.RoutingError as e:
        raise HTTPException(400, f"origin / upstream: {e}")
    return v


def _record_values(upstream: Optional[str]) -> Optional[dict]:
    """Proxy-record fields for an upstream (None when it does not parse)."""
    from waf_engine import routing as R
    try:
        b = R.parse_backend(upstream or "")
    except R.RoutingError:
        return None
    scheme, host, port = b["scheme"], b["host"], b["port"]
    try:
        import ipaddress
        rt = "AAAA" if ipaddress.ip_address(host).version == 6 else "A"
    except ValueError:
        rt = "CNAME"
    if port == (443 if scheme == "https" else 80):
        port = None
    return {"record_type": rt, "content": host, "origin_port": port, "origin_scheme": scheme}


async def ensure_host_record(db: AsyncSession, s: WafSites) -> Optional[str]:
    """Every protected site has a proxy record (v8.7 Proxy tab); sites created
    before v8.7 get a proxied one the first time the list is read. Race-safe: the
    console loads several lists at once, so the insert is ON CONFLICT DO NOTHING.

    v9.0: a record left behind by a deleted site (site_id NULL — deleting a site sets
    its record to DNS only) is adopted by a site with the same name and switched back
    to Proxied. Before 9.0 such a re-created site stayed DNS only, so no gateway
    served it although the console listed it as protected. A record deliberately set
    to DNS only on the Proxy tab keeps its site link and is left alone. Returns a note
    when a record was adopted."""
    from models.waf_model import WafHosts
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    name = (s.hostname or "").strip().lower()
    h = (await db.execute(select(WafHosts).where(func.lower(WafHosts.name) == name))).scalars().first()
    if h is not None:
        orphan = h.site_id is None or (h.site_id != s.id and await db.get(WafSites, h.site_id) is None)
        if not orphan:
            return None
        was_dns_only = not h.proxied
        h.site_id, h.proxied = s.id, True
        vals = _record_values(s.upstream)
        if vals and was_dns_only:
            for k, v in vals.items():
                setattr(h, k, v)
            h.extra_values, h.dns_status, h.dns_answer = [], None, None
        return ("its proxy record (left DNS only when the site was deleted) is Proxied again" if was_dns_only
                else "its proxy record was linked to it")
    vals = _record_values(s.upstream) or {"record_type": "A", "content": "0.0.0.0", "origin_port": None,
                                          "origin_scheme": "http"}
    await db.execute(pg_insert(WafHosts).values(
        name=name, proxied=True, ttl="auto", tags=[], extra_values=[], site_id=s.id, created_by="migration",
        **vals).on_conflict_do_nothing(index_elements=["name"]))
    return None


async def _default_pool(db: AsyncSession, s: WafSites) -> Optional[WafPools]:
    return (await db.execute(select(WafPools).where(WafPools.site_id == s.id, WafPools.name == "default")
                             .order_by(WafPools.id))).scalars().first()


def _urls(servers) -> list[str]:
    from waf_engine import routing as R
    try:
        return [R.backend_url(x) for x in R.normalize_servers(list(servers or []))]
    except R.RoutingError:
        return ["<invalid>"]


def origin_info(s: WafSites, pool: Optional[WafPools]) -> dict:
    """Who owns the site's origin. `managed_by` = site while the default pool still mirrors the
    upstream field (editing the upstream updates the pool), routing once the pool was customised
    under Routing (several servers, a shared backend group, or other servers) — then Routing is
    where the origin is changed."""
    up = _urls([s.upstream]) if s.upstream else []
    if pool is None:
        return {"managed_by": "site", "servers": up, "detail": None}
    servers = _urls(pool.servers)
    if pool.backend_group_id:
        return {"managed_by": "routing", "servers": servers, "backend_group_id": pool.backend_group_id,
                "detail": f"the default pool uses shared backend group #{pool.backend_group_id}"}
    if servers != up:
        return {"managed_by": "routing", "servers": servers,
                "detail": "the default pool was changed under Routing (" + (", ".join(servers) or "no servers") + ")"}
    return {"managed_by": "site", "servers": servers, "detail": None}


async def origins_for(db: AsyncSession, sites: list) -> dict:
    pools = {}
    for p in (await db.execute(select(WafPools).where(WafPools.name == "default").order_by(WafPools.id))).scalars().all():
        pools.setdefault(p.site_id, p)
    return {s.id: origin_info(s, pools.get(s.id)) for s in sites}


async def set_upstream(db: AsyncSession, s: WafSites, new: Optional[str]) -> Optional[str]:
    """Change the site's origin consistently with Routing: the default pool follows while it still
    mirrors the upstream field; once Routing owns the origin the change is refused (409) instead of
    leaving the field and the pool silently different. The proxy record's origin follows too."""
    from models.waf_model import WafHosts
    from waf_engine import routing as R
    new = clean_upstream(new)
    if (new or None) == (s.upstream or None):
        return None
    pool = await _default_pool(db, s)
    info = origin_info(s, pool)
    if info["managed_by"] == "routing":
        raise HTTPException(409, f"Routing owns the origin of {s.hostname}: {info['detail']}. Change the servers "
                                 "under Routing → default pool (the site's origin shows what that pool uses)")
    if pool is not None:
        pool.servers = R.normalize_servers([new]) if new else []
    s.upstream = new
    rec = (await db.execute(select(WafHosts).where(func.lower(WafHosts.name) == s.hostname.lower()))).scalars().first()
    vals = _record_values(new)
    if rec is not None and vals and not rec.extra_values:
        for k, v in vals.items():
            setattr(rec, k, v)
        rec.dns_status = None
    from api.v1.waf_gateway_api import forget_unresolvable
    forget_unresolvable(*[x["host"] for x in (pool.servers if pool is not None else []) if not x.get("is_ip")])
    return "the default pool follows the new origin" if pool is not None else None


async def rename_site(db: AsyncSession, s: WafSites, new: str, rename_label: bool) -> tuple[list[str], list[str]]:
    """Rename a site to `new` (already validated): its proxy record, SNI of the default pool and
    (when it equals the old hostname) its name follow; policy, routing, events and certificates stay.
    409 when another site or another proxy record has the name. Returns (notes, warnings)."""
    from models.waf_model import WafHosts, WafRedirects
    from waf_engine import site_certs as SC
    old = s.hostname
    notes: list[str] = []
    warns: list[str] = []
    if (await db.execute(select(WafSites.id).where(func.lower(WafSites.hostname) == new, WafSites.id != s.id))).first():
        raise HTTPException(409, f"another protected site already uses {new}")
    rec = await SC.record_of(db, s)
    other = (await db.execute(select(WafHosts).where(func.lower(WafHosts.name) == new,
                                                     WafHosts.id != (rec.id if rec is not None else -1)))).scalars().first()
    if other is not None:
        osite = await db.get(WafSites, other.site_id) if other.site_id else None
        raise HTTPException(409, f"a proxy record for {new} already exists ("
                            + (f"linked to protected site {osite.name}" if osite else
                               ("proxied" if other.proxied else "DNS only") + ", not linked to a site")
                            + ") — delete or rename that record on the Proxy tab first")
    s.hostname = new
    if rename_label and s.name == old:
        s.name = new
    if rec is not None:
        rec.name, rec.site_id = new, s.id
        rec.dns_status, rec.dns_answer = None, None
        notes.append("its proxy record was renamed")
    pool = await _default_pool(db, s)
    if pool is not None and pool.sni_name and pool.sni_name.lower() == old.lower():
        pool.sni_name = new
    for r in (await db.execute(select(WafRedirects).where(WafRedirects.site_id == s.id))).scalars().all():
        if old.lower() in (r.request_url or "").lower() or old.lower() in str(r.conditions or "").lower():
            warns.append(f"redirect rule '{r.name}' still matches the old name {old} — edit it under Redirect rules")
    # never serve a certificate that does not cover the new name
    for c in (await db.execute(select(WafCertificates).where(WafCertificates.site_id == s.id,
                                                             WafCertificates.status == "active"))).scalars().all():
        if not SC.covers(c, new):
            c.status = "inactive"
            warns.append(f"the active certificate '{c.name}' ({', '.join(c.domains or [])}) does not cover {new} — "
                         "it was set inactive")
    await db.flush()
    att = await SC.auto_attach(db, s)
    if att:
        notes.append(att)
    if s.tls:
        cur, how = await SC.current(db, s)
        if cur is None:
            warns.append(f"no certificate covers {new}: the gateways serve it over HTTP only and https:// visitors get "
                         "an error until you attach or request one (Certificate field, or WAF → Certificates)")
    return notes, warns


async def apply_site_fields(db: AsyncSession, s: WafSites, fields: dict, cache: Optional[CacheIn] = None) -> dict:
    """The one place site settings change (site editor PATCH and the policy editor's PUT): validates
    every field first, then applies. Returns {"changed": {field: [before, after]}, "messages", "warnings"}.
    Raises 400 / 409 with a clear message."""
    changed: dict = {}
    notes: list[str] = []
    warns: list[str] = []

    def mark(k, before, after):
        if before != after:
            changed[k] = [before, after]

    if fields.get("mode") is not None and fields["mode"] not in VALID_MODES:
        raise HTTPException(400, f"mode must be one of {', '.join(VALID_MODES)}")
    if fields.get("name") is not None and not str(fields["name"]).strip():
        raise HTTPException(400, "the application name cannot be empty")
    new_host = clean_hostname(fields["hostname"]) if fields.get("hostname") else None
    if "upstream" in fields and fields["upstream"] is not None:
        clean_upstream(fields["upstream"])
    if new_host and new_host != s.hostname:
        before = s.hostname
        n, w = await rename_site(db, s, new_host, rename_label=fields.get("name") is None)
        notes += n; warns += w
        mark("hostname", before, s.hostname)
    for k in ("name", "owner", "notes"):
        if fields.get(k) is not None:
            v = str(fields[k]).strip()
            v = v or (None if k != "name" else s.name)
            mark(k, getattr(s, k), v)
            setattr(s, k, v)
    if fields.get("mode") is not None:
        mark("mode", s.mode, fields["mode"]); s.mode = fields["mode"]
    if fields.get("tls") is not None:
        mark("tls", bool(s.tls), bool(fields["tls"])); s.tls = bool(fields["tls"])
    if "upstream" in fields and fields["upstream"] is not None:
        before = s.upstream
        note = await set_upstream(db, s, fields["upstream"])
        mark("upstream", before, s.upstream)
        if note:
            notes.append(note)
    if cache is not None:
        before = _site(s)["cache"]
        if apply_cache(s, cache):
            changed["cache"] = [before, _site(s)["cache"]]
    if fields.get("certificate_id") is not None:
        from waf_engine import site_certs as SC
        cur, _ = await SC.current(db, s)
        notes.append(await SC.attach(db, s, int(fields["certificate_id"])))
        await db.flush()
        new, how = await SC.current(db, s)
        mark("certificate", cur.name if cur else None, new.name if new else None)
    if changed.get("tls") == [False, True]:
        from waf_engine import site_certs as SC
        att = await SC.auto_attach(db, s)
        if att:
            notes.append(att)
        cur, _ = await SC.current(db, s)
        if cur is None:
            warns.append(f"TLS is on but no certificate covers {s.hostname} — attach or request one")
    return {"changed": changed, "messages": notes, "warnings": warns}


async def site_out(db: AsyncSession, s: WafSites, deployment: bool = False) -> dict:
    d = {**_site(s), "origin": (await origins_for(db, [s]))[s.id]}
    if deployment:
        from waf_engine import deployment as DP
        dep = await DP.compute(db, [s.id])
        d["deployment"] = dep["sites"].get(s.id, {}).get("summary")
    return d


@waf_router.get("/sites")
async def list_sites(db: AsyncSession = Depends(get_async_db)):
    """Lists every protected WAF site ordered by name, each with `origin` (managed_by site |
    routing, the servers the gateways use) and `deployment` (v9.0: live | partial | not_live |
    degraded | no_gateways with label, served/total gateways and the reason — see
    /waf/sites/deployment). Creates a missing proxy host record (WafHosts) for any site
    that has none, and re-links a record left DNS only by a deleted site of the same name."""
    from waf_engine import deployment as DP
    sites = (await db.execute(select(WafSites).order_by(WafSites.name))).scalars().all()
    for s in sites:
        await ensure_host_record(db, s)
    await db.commit()
    origins = await origins_for(db, sites)
    dep = await DP.compute(db)
    return standard_success_response(data=[{**_site(s), "origin": origins[s.id],
                                            "deployment": dep["sites"].get(s.id, {}).get("summary")} for s in sites],
                                     message="waf sites")


@waf_router.post("/sites", status_code=201)
async def create_site(req: SiteCreate, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_token)):
    """Onboards a protected site and installs the managed baseline policy (seven
    managed rules plus disabled rate-limit, geo-block and IP ACL rules) and a proxied
    host record (a record left DNS only by a deleted site of the same name is switched
    back to Proxied and linked). Certificate (v9.0): `certificate_id` binds and
    activates that certificate (same rules as PATCH); without it an unbound library
    certificate that covers the hostname (issued, not expired, with key; wildcards
    included) is attached and activated — the one expiring last. Returns the site with
    `messages` (what was attached / re-linked), `warnings` and `deploy_since` for
    GET /waf/sites/{id}/deployment?since=. Admin only; audited as waf.site.create.
    Raises 400 on an invalid mode, hostname or upstream, 409 when the hostname already
    exists or the chosen certificate is unusable / live for another site."""
    _site_admin(user)
    if req.mode not in VALID_MODES:
        raise HTTPException(400, f"mode must be one of {VALID_MODES}")
    hostname = clean_hostname(req.hostname)
    upstream = clean_upstream(req.upstream)
    dup = (await db.execute(select(WafSites).where(func.lower(WafSites.hostname) == hostname))).scalars().first()
    if dup:
        raise HTTPException(409, f"a site with this hostname already exists ({dup.name})")
    s = WafSites(name=req.name.strip(), hostname=hostname, upstream=upstream,
                 mode=req.mode, tls=req.tls, owner=(req.owner or "").strip() or None, notes=req.notes)
    db.add(s)
    await db.flush()
    for r in baseline_rules(s.id):
        db.add(r)
    notes = []
    linked = await ensure_host_record(db, s)
    if linked:
        notes.append(linked)
    await db.flush()
    from waf_engine import site_certs as SC
    if req.certificate_id:
        notes.append(await SC.attach(db, s, req.certificate_id))
    else:
        att = await SC.auto_attach(db, s)
        if att:
            notes.append(att)
    warns = []
    if s.tls:
        cur, _ = await SC.current(db, s)
        if cur is None:
            warns.append(f"no certificate covers {hostname} yet — the gateways serve it over HTTP only until you "
                         "request or upload one")
    await audit(db, request, action="waf.site.create", actor=user, target_type="waf_site", target_id=s.id,
                detail={"hostname": hostname, "upstream": upstream, "mode": req.mode, "tls": req.tls,
                        "certificate_id": req.certificate_id, "messages": notes}, commit=False)
    await db.commit()
    now = datetime.now(timezone.utc)              # after the commit: a bundle fetched from now on has the site
    return standard_success_response(
        data={**await site_out(db, s), "rules_installed": len(MANAGED_BASELINE) + 3, "messages": notes,
              "warnings": warns, "deploy_since": now.isoformat()},
        message="site onboarded with the managed baseline policy" + (f" — {'; '.join(notes)}" if notes else ""))


@waf_router.patch("/sites/{site_id}")
async def update_site(site_id: int, req: SiteUpdate, request: Request,
                      db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Edits a protected site; only fields present in the body change, all are validated
    before anything is written. name, owner, notes, mode, tls, static-asset `cache`
    ({enabled, ttl_s 30 s … 30 d, extensions [] = default list}) as before, and (v9.0):
    `hostname` — validated like create, lower-cased; renames the site's proxy record
    and the default pool's SNI when it was the old name; policy, routing, events and
    certificates stay; an active certificate that does not cover the new name is set
    inactive and an unbound one that does is attached (warnings say so). `upstream` —
    while the default pool still mirrors the upstream, the pool (and the proxy record's
    origin) follow; once Routing owns the origin the change is refused with 409.
    `certificate_id` — bind and activate that certificate (moved from a site that does
    not serve with it; a certificate that is live for another TLS site is refused with
    409 unless it also covers that site's name, then it is shared); 0 = automatic.
    Returns the site with `changed` ({field: [before, after]}), `messages`, `warnings`,
    `deployment` and `deploy_since`. Admin only; audited as waf.site.update with
    before/after. Raises 404 (site / certificate), 400 (invalid value) and 409
    (duplicate hostname or proxy record, Routing owns the origin, certificate refused)."""
    _site_admin(user)
    s = await _get_site(db, site_id)
    fields = {k: getattr(req, k) for k in ("name", "hostname", "upstream", "mode", "tls", "owner", "notes",
                                           "certificate_id")}
    res = await apply_site_fields(db, s, fields, req.cache)
    await audit(db, request, action="waf.site.update", actor=user, target_type="waf_site", target_id=site_id,
                detail={"hostname": s.hostname, "before": {k: v[0] for k, v in res["changed"].items()},
                        "after": {k: v[1] for k, v in res["changed"].items()}, "messages": res["messages"],
                        "warnings": res["warnings"]}, commit=False)
    await db.commit()
    now = datetime.now(timezone.utc)
    n = len(res["changed"])
    msg = (f"{s.hostname}: {n} change(s) saved — gateways pick them up on their next sync (~10 s)" if n
           else f"{s.hostname}: nothing changed")
    if res["messages"]:
        msg += f" ({'; '.join(res['messages'])})"
    return standard_success_response(
        data={**await site_out(db, s, deployment=True), **res, "deploy_since": now.isoformat()}, message=msg)


@waf_router.get("/sites/deployment")
async def sites_deployment(since: Optional[datetime] = Query(None, description="ISO time of a save: adds deploy progress"),
                           db: AsyncSession = Depends(get_async_db)):
    """Deployment truth for every protected site (v9.0): per site the summary (status
    live | partial | not_live | degraded | no_gateways, label such as "Live 2/2", served
    and total gateways, reason, not_live_since) and per registered gateway its state
    (live_https, live_http, pending, stalled, offline_missing, offline_serving,
    not_served, not_assigned, unknown) with reason, since, fix and whether the node runs
    the latest bundle. What a gateway runs comes from its reported `serving` list, or —
    for agents that do not report it — the manifest of the bundle it applied. `banner`
    lists gateways that are offline or stalled with the sites not live there and the
    fix. `since` adds `deploy` progress per site (has every online gateway applied a
    bundle fetched after that time?). Records each site's status for WAF-SITE-NOT-LIVE."""
    from waf_engine import deployment as DP
    since = since.replace(tzinfo=timezone.utc) if since and since.tzinfo is None else since
    dep = await DP.compute(db, since=since)
    return standard_success_response(data={"sites": list(dep["sites"].values()), "banner": dep["banner"],
                                           "checked_at": dep["checked_at"]}, message="site deployment")


@waf_router.get("/sites/cert-candidates")
async def cert_candidates(hostname: str = Query(..., min_length=3, max_length=255),
                          site_id: Optional[int] = Query(None, description="the site being edited (omit when creating)"),
                          db: AsyncSession = Depends(get_async_db)):
    """Certificates that can serve `hostname` (v9.0, for the site editor's Certificate
    field): every issued certificate covering the name (wildcards included) with
    expiry, issuer, domains, the site it is bound to and `action` — keep (this site's),
    attach (unbound), share (live for another site and covers both names), move (bound
    to a site that does not serve with it) or refused (expired, no key, or the live
    certificate of another TLS site) with a `note`. `automatic` is the certificate the
    gateways would use when none is chosen (for a new site: the unbound one attached on
    save, else a shared library certificate), `automatic_note` says it in words. Raises
    400 on an invalid hostname and 404 for an unknown site_id."""
    from waf_engine import site_certs as SC
    host = clean_hostname(hostname)
    site = await _get_site(db, site_id) if site_id is not None else None
    return standard_success_response(data=await SC.candidates(db, host, site), message="certificate candidates")


@waf_router.get("/sites/{site_id}/deployment")
async def site_deployment(site_id: int, since: Optional[datetime] = Query(None, description="ISO time of a save"),
                          db: AsyncSession = Depends(get_async_db)):
    """Deployment truth for one site (v9.0): the summary and one entry per registered
    gateway (state, reason, since, fix, HTTPS, certificate, online, current) as in
    /waf/sites/deployment; with `since` (the `deploy_since` a save returned) also
    `deploy` = {done, ok, live_on, total, message, waiting} — the console polls it after
    saving a site, an edit or a policy change. Raises 404 when the site is unknown."""
    from waf_engine import deployment as DP
    await _get_site(db, site_id)
    since = since.replace(tzinfo=timezone.utc) if since and since.tzinfo is None else since
    dep = await DP.compute(db, [site_id], since=since)
    return standard_success_response(data={**dep["sites"][site_id], "banner": dep["banner"],
                                           "checked_at": dep["checked_at"]}, message="site deployment")


@waf_router.post("/sites/{site_id}/cache/purge")
async def purge_cache(site_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_token)):
    """Purges the site's static-asset cache on every gateway: bumps the site's cache
    generation, which is part of the nginx cache key, so the next configuration sync
    (~10 s) makes every gateway ignore its old entries at once (nginx removes them
    once inactive). Works whether the cache is on or off. Admin or analyst. Raises
    404 when the site is unknown."""
    _admin(user)
    s = await _get_site(db, site_id)
    s.cache_generation = int(s.cache_generation or 0) + 1
    s.cache_purged_at = datetime.now(timezone.utc)
    await audit(db, request, action="waf.cache.purge", actor=user, target_type="waf_site", target_id=site_id,
                detail={"hostname": s.hostname, "generation": s.cache_generation}, commit=False)
    await db.commit()
    return standard_success_response(data=_site(s),
                                     message=f"cache of {s.hostname} purged — gateways switch to the new cache key on their next sync (~10 s)")


@waf_router.delete("/sites/{site_id}")
async def delete_site(site_id: int, request: Request, keep_events: bool = Query(False),
                      db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_token)):
    """Stop protecting a site: removes its policy, routing and redirect rules;
    gateways drop it on their next sync. Its certificates are kept, unbound, and its
    proxy record stays as a DNS-only record. Attack history is kept when
    keep_events=true. Re-creating a site with the same hostname (v9.0) switches that
    record back to Proxied and re-attaches an unbound certificate that covers it."""
    _admin(user)
    s = await _get_site(db, site_id)
    host = s.hostname
    await db.execute(delete(WafRules).where(WafRules.site_id == site_id))
    await db.execute(delete(WafRoutes).where(WafRoutes.site_id == site_id))
    await db.execute(delete(WafPools).where(WafPools.site_id == site_id))
    # certificates stay in the library (detached), so they can be bound to another site
    from sqlalchemy import update as _update
    await db.execute(_update(WafCertificates).where(WafCertificates.site_id == site_id).values(site_id=None))
    if not keep_events:
        await db.execute(delete(WafEvents).where(WafEvents.site_id == site_id))
    await db.execute(delete(WafSites).where(WafSites.id == site_id))
    # its proxy record stays as DNS-only inventory (otherwise the next list would
    # re-create the site as proxied), and its redirect rules go with it
    from models.waf_model import WafHosts, WafRedirects
    await db.execute(delete(WafRedirects).where(WafRedirects.site_id == site_id))
    await db.execute(update(WafHosts).where(func.lower(WafHosts.name) == host.lower())
                     .values(proxied=False, site_id=None))
    await audit(db, request, action="waf.site.delete", actor=user, target_type="waf_site",
                target_id=site_id, detail={"hostname": host, "kept_events": keep_events}, commit=False)
    await db.commit()
    return standard_success_response(data={"id": site_id, "hostname": host},
                                     message=f"{host} is no longer protected — gateways drop it on their next sync")


# --------------------------------------------------------------------- rules
def clean_config(kind: str, config: Optional[dict], old: Optional[dict] = None) -> dict:
    """Validate and normalise a rule's config (`old` = the stored config when a rule is changed:
    a CAPTCHA rule keeps its stored provider secret unless a new one is sent). Raises 400 with every problem listed
    (the first 40 bad entries of a list, then "… and N more"). v9.1: IP allow / deny
    lists accept ranges (`10.0.0.1-10.0.0.50`, expanded to CIDRs) and up to
    `containment.MAX_LIST_ENTRIES` (50 000) entries each; lists may be given as one text
    block (one entry per line, `#` comments allowed). Custom patterns are path globs
    ("/admin/*") or include a query part ("/?file=../../etc/shadow", "*?id=*'*" —
    matched against the raw request URI)."""
    from waf_engine.gateway_render import validate_custom_pattern, validate_path_glob
    cfg = dict(config or {})
    errors: list[str] = []

    def _cap(errs: list[str], prefix: str = "") -> list[str]:
        out = [f"{prefix}{msg}" for msg in errs[:40]]
        if len(errs) > 40:
            out.append(f"{prefix}… and {len(errs) - 40} more invalid entries")
        return out
    if kind == "ip_acl":
        for key in ("allow", "deny"):
            vals, errs = containment.norm_list(cfg.get(key, []), "ip")
            cfg[key] = vals; errors += _cap(errs, f"{key} list: ")
        both = set(cfg["allow"]) & set(cfg["deny"])
        if both:
            errors.append(f"in both allow and deny lists: {', '.join(sorted(both)[:20])}"
                          + (f" … ({len(both)} in all)" if len(both) > 20 else ""))
    elif kind == "geo_block":
        vals, errs = containment.norm_list(cfg.get("countries", []), "country")
        cfg["countries"] = vals; errors += _cap(errs)
    elif kind == "rate_limit":
        try:
            cfg["requests"] = int(cfg.get("requests", 100)); cfg["per_seconds"] = int(cfg.get("per_seconds", 60))
        except (TypeError, ValueError):
            errors.append("requests and per_seconds must be whole numbers")
        else:
            if not (1 <= cfg["requests"] <= 100000):
                errors.append("requests must be between 1 and 100000")
            if not (1 <= cfg["per_seconds"] <= 86400):
                errors.append("per_seconds must be between 1 and 86400")
        cfg["path"] = str(cfg.get("path") or "/*").strip() or "/*"
        try:                                              # the same check the gateway renderer applies
            validate_path_glob(cfg["path"])
        except ValueError as e:
            errors.append(f"rate-limit path: {e}")
    elif kind == "custom":
        pat = str(cfg.get("pattern") or "").strip()
        try:                                              # rejected here, not silently skipped at the gateway
            validate_custom_pattern(pat)
        except ValueError as e:
            errors.append(f"custom rule pattern: {e}")
        cfg["pattern"] = pat; cfg["match"] = "request_uri" if "?" in pat else "path"
    elif kind == "captcha":
        # v9.6.3: which paths ask for the CAPTCHA, how long a solved one lasts, and which CAPTCHA
        from utils import glx_captcha as CAP
        from utils.crypto import encrypt
        old = old or {}
        paths = cfg.get("paths")
        if isinstance(paths, str):
            paths = [x.strip() for x in paths.replace(",", "\n").splitlines()]
        paths = [str(x).strip() for x in (paths or []) if str(x).strip()]
        if not paths:
            errors.append("give at least one path that asks for the CAPTCHA, e.g. /login (or /* for the whole site)")
        if len(paths) > 50:
            errors.append("at most 50 paths")
        for x in paths[:50]:
            try:
                validate_path_glob(x)
            except ValueError as e:
                errors.append(f"path {x}: {e}")
        try:
            ttl = int(cfg.get("ttl_minutes", 30))
        except (TypeError, ValueError):
            ttl = 0
        if not (1 <= ttl <= 1440):
            errors.append("a solved CAPTCHA must stay valid for 1 to 1440 minutes")
        prov = str(cfg.get("provider") or "builtin").strip().lower()
        if prov not in CAP.PROVIDERS:
            errors.append(f"provider must be one of {', '.join(CAP.PROVIDERS)}")
        site_key = str(cfg.get("site_key") or "").strip()
        secret_enc = old.get("provider_secret_enc")
        new_secret = str(cfg.get("provider_secret") or "").strip()
        if new_secret:
            secret_enc = encrypt(new_secret)
        if prov != "builtin" and prov in CAP.PROVIDERS:
            if not site_key:
                errors.append(f"{CAP.PROVIDER_NAMES[prov]} needs its site key")
            if not secret_enc:
                errors.append(f"{CAP.PROVIDER_NAMES[prov]} needs its secret key")
        cfg = {"paths": sorted(set(paths[:50]), key=paths.index), "ttl_minutes": ttl, "bind_ip": bool(cfg.get("bind_ip", True)),
               "provider": prov, "site_key": site_key[:200], "title": str(cfg.get("title") or "").strip()[:80],
               "text": str(cfg.get("text") or "").strip()[:240]}
        if secret_enc and prov != "builtin":
            cfg["provider_secret_enc"] = secret_enc
    if errors:
        raise HTTPException(400, "; ".join(errors))
    return cfg


class RuleUpdate(BaseModel):
    action: Optional[str] = None
    enabled: Optional[bool] = None
    config: Optional[dict] = None


class RuleCreate(BaseModel):
    kind: str
    name: str = Field(min_length=1, max_length=160)
    action: str = "alert"
    enabled: bool = True
    config: dict = Field(default_factory=dict)


@waf_router.get("/sites/{site_id}/rules")
async def site_rules(site_id: int, db: AsyncSession = Depends(get_async_db)):
    """Returns a site's policy: its rules ordered by position and grouped into managed,
    traffic (rate_limit, geo_block, ip_acl) and custom buckets, together with the site
    record. Raises 404 when the site is unknown."""
    s = await _get_site(db, site_id)
    await ensure_baseline(db, site_id)
    rules = (await db.execute(select(WafRules).where(WafRules.site_id == site_id)
                              .order_by(WafRules.position, WafRules.id))).scalars().all()
    grouped = {"managed": [], "traffic": [], "custom": []}
    for r in rules:
        bucket = ("managed" if r.kind in {k for k, _, _ in MANAGED_BASELINE}
                  else "custom" if r.kind == "custom" else "traffic")
        grouped[bucket].append(_rule(r))
    return standard_success_response(
        data={"site": _site(s), "rules": grouped}, message="site policy")


@waf_router.post("/sites/{site_id}/rules", status_code=201)
async def add_rule(site_id: int, req: RuleCreate,
                   db: AsyncSession = Depends(get_async_db)):
    """Adds a rule to a site after validating and normalising its config. Raises 404
    for an unknown site, 400 for an unknown kind, action or bad config, and 409 when a
    rule with the same name already exists on the site."""
    await _get_site(db, site_id)
    if req.kind not in RULE_KINDS:
        raise HTTPException(400, f"kind must be one of {sorted(RULE_KINDS)}")
    if req.action not in VALID_ACTIONS:
        raise HTTPException(400, f"action must be one of {VALID_ACTIONS}")
    if req.kind == "captcha" and (await db.execute(select(WafRules.id).where(WafRules.site_id == site_id, WafRules.kind == "captcha"))).first():
        raise HTTPException(409, "this site already has its CAPTCHA rule; change that one")
    r = WafRules(site_id=site_id, kind=req.kind, name=req.name.strip(),
                 action="challenge" if req.kind == "captcha" else req.action, enabled=req.enabled,
                 config=clean_config(req.kind, req.config), position=1000)
    db.add(r)
    try:
        await db.commit()
    except Exception:                                        # noqa: BLE001
        await db.rollback()
        raise HTTPException(409, "a rule with this name already exists on the site")
    return standard_success_response(data=_rule(r), message="rule added")


@waf_router.patch("/rules/{rule_id}")
async def update_rule(rule_id: int, req: RuleUpdate,
                      db: AsyncSession = Depends(get_async_db)):
    """Changes a rule's action, enabled flag and/or config; the config is validated
    and normalised for the rule's kind. Raises 404 when the rule is unknown and 400
    on an invalid action or config."""
    r = (await db.execute(select(WafRules).where(WafRules.id == rule_id))).scalars().first()
    if not r:
        raise HTTPException(404, "rule not found")
    if req.action is not None:
        if req.action not in VALID_ACTIONS:
            raise HTTPException(400, f"action must be one of {VALID_ACTIONS}")
        r.action = req.action
    if req.enabled is not None:
        r.enabled = req.enabled
    if req.config is not None:
        r.config = clean_config(r.kind, req.config, r.config)
    if r.kind == "captcha" and r.action not in ("challenge", "off"):
        r.action = "challenge"
    await db.commit()
    return standard_success_response(data=_rule(r), message="rule updated")


class SitePatch(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=160)
    upstream: Optional[str] = None
    owner: Optional[str] = None
    notes: Optional[str] = None
    tls: Optional[bool] = None
    mode: Optional[str] = None
    cache: Optional[CacheIn] = None              # v8.9 static-asset cache


class RuleChange(BaseModel):
    id: int
    action: Optional[str] = None
    enabled: Optional[bool] = None
    config: Optional[dict] = None


class CustomRuleNew(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    pattern: str = Field(min_length=1, max_length=512)
    action: str = "block"


class PolicyApply(BaseModel):
    site: Optional[SitePatch] = None
    rules: list[RuleChange] = Field(default_factory=list)
    add_custom: list[CustomRuleNew] = Field(default_factory=list)
    delete_rules: list[int] = Field(default_factory=list)


@waf_router.put("/sites/{site_id}/policy")
async def apply_policy(site_id: int, req: PolicyApply, request: Request,
                       db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """Apply every pending edit of the policy editor at once: validated first,
    then written in one transaction, so a site never runs half an edit (site fields
    including the v8.9 `cache` setting, rule changes, new / deleted custom rules).
    Site fields go through the same validation as PATCH /waf/sites/{id} (v9.0: an
    upstream change follows the default pool, or 409 when Routing owns the origin).
    Gateways pick the new configuration up on their next sync (~10 s); the response
    carries `deploy_since` for GET /waf/sites/{id}/deployment?since= and the site
    `messages` / `warnings`. Admin or analyst; audited as waf.policy.apply with the site
    fields before/after."""
    _admin(user)
    s = await _get_site(db, site_id)
    rules = {r.id: r for r in (await db.execute(
        select(WafRules).where(WafRules.site_id == site_id))).scalars().all()}
    problems: list[str] = []
    staged: list[tuple[WafRules, dict]] = []
    for ch in req.rules:
        r = rules.get(ch.id)
        if not r:
            problems.append(f"rule {ch.id} is not on this site"); continue
        upd: dict = {}
        if ch.action is not None:
            if ch.action not in VALID_ACTIONS:
                problems.append(f"{r.name}: action must be one of {', '.join(VALID_ACTIONS)}")
            upd["action"] = ch.action
        if ch.enabled is not None:
            upd["enabled"] = ch.enabled
        if ch.config is not None:
            try:
                upd["config"] = clean_config(r.kind, ch.config, r.config)
            except HTTPException as e:
                problems.append(f"{r.name}: {e.detail}")
        staged.append((r, upd))
    for d in req.delete_rules:
        r = rules.get(d)
        if not r:
            problems.append(f"rule {d} is not on this site")
        elif r.kind != "custom":
            problems.append(f"{r.name}: managed and traffic rules are switched off, not deleted")
    new_rules = []
    for c in req.add_custom:
        if c.action not in VALID_ACTIONS:
            problems.append(f"{c.name}: action must be one of {', '.join(VALID_ACTIONS)}")
        try:
            new_rules.append(WafRules(site_id=site_id, kind="custom", name=c.name.strip(), action=c.action,
                                      enabled=True, position=1000,
                                      config=clean_config("custom", {"match": "path", "pattern": c.pattern})))
        except HTTPException as e:
            problems.append(f"{c.name}: {e.detail}")
    names = {r.name for r in rules.values() if r.id not in req.delete_rules}
    for n in new_rules:
        if n.name in names:
            problems.append(f"a rule named '{n.name}' already exists on this site")
        names.add(n.name)
    if req.site and req.site.mode is not None and req.site.mode not in VALID_MODES:
        problems.append(f"mode must be one of {', '.join(VALID_MODES)}")
    if problems:
        raise HTTPException(400, " · ".join(problems))

    changes = 0
    site_res = {"changed": {}, "messages": [], "warnings": []}
    if req.site:
        # the same validation and side effects as the site editor (PATCH /waf/sites/{id}): an
        # upstream change follows the default pool or is refused when Routing owns the origin
        site_res = await apply_site_fields(db, s, {f: getattr(req.site, f) for f in
                                                   ("name", "upstream", "owner", "notes", "tls", "mode")},
                                           req.site.cache)
        changes += len(site_res["changed"])
    for r, upd in staged:
        for k, v in upd.items():
            if getattr(r, k) != v:
                setattr(r, k, v); changes += 1
    for d in req.delete_rules:
        await db.delete(rules[d]); changes += 1
    for n in new_rules:
        db.add(n); changes += 1
    await audit(db, request, action="waf.policy.apply", actor=user, target_type="waf_site",
                target_id=site_id, detail={"hostname": s.hostname, "changes": changes,
                                           "rules": [c.id for c in req.rules], "added": [c.name for c in req.add_custom],
                                           "deleted": req.delete_rules,
                                           "site_before": {k: v[0] for k, v in site_res["changed"].items()},
                                           "site_after": {k: v[1] for k, v in site_res["changed"].items()}}, commit=False)
    await db.commit()
    out = (await site_rules(site_id, db)).data
    return standard_success_response(
        data={**out, "changes": changes, "messages": site_res["messages"], "warnings": site_res["warnings"],
              "deploy_since": datetime.now(timezone.utc).isoformat()},
        message=(f"{changes} change(s) applied to {s.hostname} — gateways pick them up on their next sync (~10 s)"
                 if changes else "nothing changed"))


@waf_router.delete("/rules/{rule_id}")
async def delete_rule(rule_id: int, db: AsyncSession = Depends(get_async_db)):
    """Deletes a custom rule. Raises 404 when the rule is unknown and 400 for managed
    or traffic rules, which are switched off rather than deleted."""
    r = (await db.execute(select(WafRules).where(WafRules.id == rule_id))).scalars().first()
    if not r:
        raise HTTPException(404, "rule not found")
    if r.kind != "custom":
        raise HTTPException(400, "managed and traffic rules are switched off, not deleted")
    await db.execute(delete(WafRules).where(WafRules.id == rule_id))
    await db.commit()
    return standard_success_response(data={"id": rule_id}, message="rule deleted")


# ------------------------------------------------------------- URL detection
class UrlCheckRequest(BaseModel):
    url: str = Field(min_length=1, max_length=4096)


# signature category → the managed rule kind whose action applies to it
_CAT_TO_RULE = {"sqli": "sqli", "xss": "xss", "rce": "rce", "lfi": "lfi",
                "protocol": "protocol", "scanner": "scanner",
                "ssrf": "protocol", "redirect": "protocol"}


@waf_router.post("/url-check")
async def url_check(req: UrlCheckRequest,
                    db: AsyncSession = Depends(get_async_db)):
    """Run WAF-style detection on one URL / request line and keep the result."""
    result = inspect_url(req.url)

    # would one of OUR protected sites have seen this request?
    matched_site, simulated = None, None
    if result["host"]:
        site = (await db.execute(
            select(WafSites).where(WafSites.hostname == result["host"]))).scalars().first()
        if site:
            matched_site = site.hostname
            if site.mode == "off":
                simulated = "pass"
            else:
                rules = (await db.execute(
                    select(WafRules).where(WafRules.site_id == site.id,
                                           WafRules.enabled.is_(True)))).scalars().all()
                by_kind = {r.kind: r.action for r in rules}
                actions = {by_kind.get(_CAT_TO_RULE.get(c, ""), None)
                           for c in result["categories"]} - {None, "off"}
                if "block" in actions:
                    simulated = "block" if site.mode == "enforce" else "alert"
                elif "challenge" in actions:
                    simulated = "challenge" if site.mode == "enforce" else "alert"
                elif "alert" in actions:
                    simulated = "alert"
                else:
                    simulated = "pass"

    row = WafUrlChecks(url=result["url"], host=result["host"],
                       method=result["method"], verdict=result["verdict"],
                       score=result["score"], categories=result["categories"],
                       findings=result["findings"], matched_site=matched_site,
                       simulated_action=simulated)
    db.add(row)
    await db.commit()

    return standard_success_response(data={
        **result, "matched_site": matched_site, "simulated_action": simulated,
        "id": row.id, "timestamp": row.timestamp.isoformat() if row.timestamp else None,
    }, message="url analysed")


@waf_router.get("/url-checks")
async def url_checks(limit: int = Query(15, ge=1, le=100),
                     db: AsyncSession = Depends(get_async_db)):
    """Lists the most recent URL-check results (verdict, score, categories, matched
    site and simulated action), newest first; limit (default 15, max 100) caps the count."""
    rows = (await db.execute(
        select(WafUrlChecks).order_by(WafUrlChecks.timestamp.desc()).limit(limit)
    )).scalars().all()
    return standard_success_response(data=[{
        "id": r.id, "url": r.url, "host": r.host, "method": r.method,
        "verdict": r.verdict, "score": r.score, "categories": r.categories or [],
        "matched_site": r.matched_site, "simulated_action": r.simulated_action,
        "timestamp": r.timestamp.isoformat() if r.timestamp else None,
    } for r in rows], message="recent url checks")


# ------------------------------------------------------------------ analytics
@waf_router.delete("/url-checks/{check_id}")
async def delete_url_check(check_id: int, db: AsyncSession = Depends(get_async_db)):
    """Removes one entry from the URL-check history. Succeeds even when no entry
    with that id exists."""
    await db.execute(delete(WafUrlChecks).where(WafUrlChecks.id == check_id))
    await db.commit()
    return standard_success_response(data={"id": check_id}, message="removed from history")


@waf_router.delete("/url-checks")
async def clear_url_checks(db: AsyncSession = Depends(get_async_db)):
    """Deletes the entire URL-check history and returns the number of entries removed."""
    n = (await db.execute(delete(WafUrlChecks))).rowcount
    await db.commit()
    return standard_success_response(data={"deleted": n}, message="URL-check history cleared")


@waf_router.get("/overview")
async def overview(hours: int = Query(24, ge=1, le=24 * 30),
                   db: AsyncSession = Depends(get_async_db)):
    """Returns the WAF dashboard for the last `hours` (default 24, max 720): KPIs
    (sites, enforcing, events, blocked, block rate), per-site event and block counts,
    events by rule kind, top 8 countries (events without a valid country are grouped
    as country "unknown" with unknown=true and unknown_country_reason explains why)
    and source IPs, and an hourly timeline. v9.0: every site carries `deployment`
    (live | partial | not_live | degraded | no_gateways summary, see
    /waf/sites/deployment) and `origin` (who owns the origin: site or routing), and
    `gateway_alerts` lists gateways that are offline or stalled with the sites not live
    there and the fix. A proxy record left DNS only by a deleted site of the same name
    is re-linked (Proxied) here too."""
    from waf_engine import deployment as DP
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    sites = (await db.execute(select(WafSites).order_by(WafSites.name))).scalars().all()
    for s in sites:
        await ensure_host_record(db, s)
    await db.commit()
    origins = await origins_for(db, sites)
    dep = await DP.compute(db)

    counts =dict((await db.execute(
        select(WafEvents.site_id, func.count()).where(WafEvents.timestamp >= since)
        .group_by(WafEvents.site_id))).all())
    blocked = dict((await db.execute(
        select(WafEvents.site_id, func.count())
        .where(WafEvents.timestamp >= since, WafEvents.action == "block")
        .group_by(WafEvents.site_id))).all())

    by_kind = [{"kind": k, "count": c} for k, c in (await db.execute(
        select(WafEvents.rule_kind, func.count()).where(WafEvents.timestamp >= since)
        .group_by(WafEvents.rule_kind).order_by(func.count().desc()))).all()]
    cc = _country_col().label("cc")
    by_country = [{"country": c or UNKNOWN_COUNTRY, "unknown": c is None, "count": n} for c, n in (await db.execute(
        select(cc, func.count()).where(WafEvents.timestamp >= since)
        .group_by(cc).order_by(func.count().desc(), cc).limit(8))).all()]
    top_ips = [{"ip": ip, "count": n} for ip, n in (await db.execute(
        select(WafEvents.src_ip, func.count()).where(WafEvents.timestamp >= since)
        .group_by(WafEvents.src_ip).order_by(func.count().desc()).limit(8))).all()]

    timeline = [{"hour": h.isoformat(), "count": n, "blocked": b} for h, n, b in (await db.execute(
        select(func.date_trunc("hour", WafEvents.timestamp).label("h"),
               func.count(),
               func.count().filter(WafEvents.action == "block"))
        .where(WafEvents.timestamp >= since)
        .group_by("h").order_by("h"))).all()]

    total = sum(counts.values())
    total_blocked = sum(blocked.values())
    enforcing = sum(1 for s in sites if s.mode == "enforce")

    return standard_success_response(data={
        "window_hours": hours,
        "kpis": {"sites": len(sites), "enforcing": enforcing,
                 "events": total, "blocked": total_blocked,
                 "block_rate_pct": round(100 * total_blocked / total, 1) if total else 0.0},
        "sites": [{**_site(s), "events": counts.get(s.id, 0),
                   "blocked": blocked.get(s.id, 0), "origin": origins[s.id],
                   "deployment": dep["sites"].get(s.id, {}).get("summary")} for s in sites],
        "gateway_alerts": dep["banner"],
        "by_kind": by_kind, "by_country": by_country, "top_ips": top_ips,
        "timeline": timeline,
        "unknown_country_reason": await _geo_reason(db) if any(c["unknown"] for c in by_country) else None,
    }, message="waf overview")


@waf_router.get("/events")
async def events(site_id: Optional[int] = Query(None),
                 severity: Optional[str] = Query(None),
                 kind: Optional[str] = Query(None),
                 page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=200),
                 db: AsyncSession = Depends(get_async_db)):
    """Lists WAF attack events newest first with a total count, paged by page and
    page_size (default 25, max 200). Optional site_id, severity and kind (rule kind)
    filters narrow the result."""
    filters = []
    if site_id is not None:
        filters.append(WafEvents.site_id == site_id)
    if severity:
        filters.append(WafEvents.severity == severity)
    if kind:
        filters.append(WafEvents.rule_kind == kind)
    total = (await db.execute(
        select(func.count()).select_from(WafEvents).where(*filters))).scalar() or 0
    rows = (await db.execute(
        select(WafEvents).where(*filters).order_by(WafEvents.timestamp.desc())
        .offset((page - 1) * page_size).limit(page_size))).scalars().all()
    return standard_success_response(
        data={"total": total, "page": page, "events": [_event(e) for e in rows]},
        message="waf events")


# ------------------------------------------------------------ click-through
DIMENSIONS = ("kind", "country", "site", "path", "ip")


def _dim_filter(dim: str, value: str, site_id: Optional[int]):
    f = []
    if dim == "kind":
        f.append(WafEvents.rule_kind == value)
    elif dim == "country":
        if value.lower() == UNKNOWN_COUNTRY:
            f.append(_country_col().is_(None))
        else:
            f.append(WafEvents.src_country == value.upper())
    elif dim == "site":
        f.append(WafEvents.site_id == int(value))
    elif dim == "path":
        f.append(WafEvents.path == value)
    elif dim == "ip":
        f.append(WafEvents.src_ip == value)
    if site_id is not None and dim != "site":
        f.append(WafEvents.site_id == site_id)
    return f


async def _top(db, col, filters, limit=8, label="value"):
    if label == "country":
        col = _country_col().label("cc")
    rows = (await db.execute(
        select(col, func.count(), func.count().filter(WafEvents.action == "block"))
        .where(*filters).group_by(col).order_by(func.count().desc(), col).limit(limit))).all()
    if label == "country":
        return [{label: v or UNKNOWN_COUNTRY, "unknown": v is None, "count": n, "blocked": b} for v, n, b in rows]
    return [{label: v if v is not None else "(none)", "count": n, "blocked": b} for v, n, b in rows]


async def _blocked_set(db, ips: list[str]) -> set[str]:
    if not ips:
        return set()
    rows = (await db.execute(select(BlockedIps.ip).where(
        BlockedIps.ip.in_(ips), BlockedIps.active.is_(True)))).scalars().all()
    return set(rows)


ENDPOINT_IPS = 500                 # attacker IPs looked up on the endpoints (the busiest first)
ENDPOINT_CONNECTIONS = 400         # newest matching connections used to find nearby file changes
ENDPOINT_TIMEOUT_MS = 20000        # the endpoint pivot never takes longer than this


async def _endpoint_activity(db: AsyncSession, filters: list, since) -> dict:
    """Pivot from WAF traffic to the endpoints: which processes on which agents exchanged packets with
    the source IPs behind this slice, and which files changed on those agents within 2 min before /
    10 s after such a connection.

    v9.5.5: built from indexed lookups only - the attacker IPs first (at most 500, busiest first), then
    connections to / from exactly those IPs (network_dst_ip / network_src_ip + time indexes, two queries
    instead of one OR), process details within the same window, and file changes inside the time
    windows of the newest 400 connections (agent + time index) instead of a join of every file event
    with every connection. The whole pivot is limited to 20 s (statement_timeout); when that is not
    enough the answer says so (timed_out) instead of keeping the page waiting."""
    from sqlalchemy import text, union_all
    from sqlalchemy.exc import DBAPIError
    out = {"processes": [], "files": [], "agents": [], "ips_on_endpoints": 0, "timed_out": False, "ips_checked": 0}
    ips = [r[0] for r in (await db.execute(
        select(WafEvents.src_ip).where(*filters, WafEvents.src_ip.isnot(None)).group_by(WafEvents.src_ip)
        .order_by(func.count().desc()).limit(ENDPOINT_IPS))).all() if r[0]]
    out["ips_checked"] = len(ips)
    if not ips:
        return out
    try:
        await db.execute(text(f"SET LOCAL statement_timeout = {int(ENDPOINT_TIMEOUT_MS)}"))
        cols = (NetworkEvents.agent_name, NetworkEvents.process_name, NetworkEvents.process_executable,
                NetworkEvents.network_direction, NetworkEvents.timestamp, NetworkEvents.network_bytes_sent,
                NetworkEvents.network_bytes_recv, NetworkEvents.network_dst_port)
        conn = union_all(
            select(*cols, NetworkEvents.network_dst_ip.label("peer")).where(NetworkEvents.network_dst_ip.in_(ips), NetworkEvents.timestamp >= since),
            select(*cols, NetworkEvents.network_src_ip.label("peer")).where(NetworkEvents.network_src_ip.in_(ips), NetworkEvents.timestamp >= since),
        ).subquery()
        rows = (await db.execute(
            select(conn.c.agent_name, conn.c.process_name, conn.c.process_executable, conn.c.network_direction,
                   func.count(), func.count(func.distinct(conn.c.peer)), func.min(conn.c.timestamp), func.max(conn.c.timestamp),
                   func.coalesce(func.sum(conn.c.network_bytes_sent), 0), func.coalesce(func.sum(conn.c.network_bytes_recv), 0),
                   func.array_agg(func.distinct(conn.c.peer)), func.max(conn.c.network_dst_port))
            .group_by(conn.c.agent_name, conn.c.process_name, conn.c.process_executable, conn.c.network_direction)
            .order_by(func.count().desc()).limit(25))).all()
        procs = [{"agent_name": a, "process_name": n or "unknown", "process_executable": exe,
                  "direction": d, "connections": c, "attacker_ips": ni,
                  "first_seen": f.isoformat() if f else None, "last_seen": l.isoformat() if l else None,
                  "bytes_out": int(bo), "bytes_in": int(bi), "sample_ips": sorted(ipl or [])[:8],
                  "port": port}
                 for a, n, exe, d, c, ni, f, l, bo, bi, ipl, port in rows]
        out["processes"] = procs
        agents = sorted({p["agent_name"] for p in procs if p["agent_name"]})
        names = sorted({p["process_name"] for p in procs})
        out["agents"] = agents
        out["ips_on_endpoints"] = len({ip for p in procs for ip in p["sample_ips"]})
        if names:
            det = (await db.execute(
                select(ProcessEvents.agent_name, ProcessEvents.process_name, ProcessEvents.process_command_line,
                       ProcessEvents.process_sha256, ProcessEvents.process_user, ProcessEvents.process_pid,
                       ProcessEvents.timestamp)
                .where(ProcessEvents.process_name.in_(names), ProcessEvents.agent_name.in_(agents), ProcessEvents.timestamp >= since)
                .order_by(ProcessEvents.timestamp.desc()).limit(200))).all()
            info = {}
            for a, n, cmd, sha, usr, pid, _ in det:
                info.setdefault((a, n), {"command_line": cmd, "sha256": sha, "user": usr, "pid": pid})
            for p in procs:
                p.update(info.get((p["agent_name"], p["process_name"]), {}))
        if agents:
            recent = (await db.execute(
                select(conn.c.agent_name, conn.c.timestamp, conn.c.peer, conn.c.process_name)
                .order_by(conn.c.timestamp.desc()).limit(ENDPOINT_CONNECTIONS))).all()
            windows = _merge_windows([(a, t - timedelta(minutes=2), t + timedelta(seconds=10)) for a, t, _, _ in recent if a and t])
            if windows:
                cond = or_(*[and_(FileEvents.agent_name == a, FileEvents.timestamp >= lo, FileEvents.timestamp <= hi) for a, lo, hi in windows])
                frows = (await db.execute(select(FileEvents).where(cond).order_by(FileEvents.timestamp.desc()).limit(25))).scalars().all()
                for f in frows:
                    near = min((x for x in recent if x[0] == f.agent_name and x[1] >= f.timestamp - timedelta(seconds=10)
                                and x[1] <= f.timestamp + timedelta(minutes=2)), key=lambda x: abs((x[1] - f.timestamp).total_seconds()), default=None)
                    out["files"].append({"agent_name": f.agent_name, "action": f.action, "path": f.file_path, "name": f.file_name,
                                         "size": f.file_size_bytes, "sha256": f.file_sha256, "user": f.user_name,
                                         "severity": f.severity, "timestamp": f.timestamp.isoformat() if f.timestamp else None,
                                         "near_ip": near[2] if near else None, "near_process": near[3] if near else None})
    except DBAPIError as e:
        if "statement timeout" not in str(e).lower() and "canceling statement" not in str(e).lower():
            raise
        await db.rollback()
        out["timed_out"] = True
    return out


def _merge_windows(wins: list) -> list:
    """[(agent, start, end)] merged per agent where they overlap; at most 60 windows (newest first)."""
    by: dict = {}
    for a, lo, hi in sorted(wins, key=lambda w: (w[0], w[1])):
        cur = by.setdefault(a, [])
        if cur and lo <= cur[-1][1]:
            cur[-1][1] = max(cur[-1][1], hi)
        else:
            cur.append([lo, hi])
    merged = [(a, lo, hi) for a, ws in by.items() for lo, hi in ws]
    return sorted(merged, key=lambda w: w[2], reverse=True)[:60]


@waf_router.get("/drilldown")
async def drilldown(dim: str = Query(..., description="kind|country|site|path|ip"),
                    value: str = Query(..., min_length=1),
                    site_id: Optional[int] = Query(None),
                    hours: int = Query(24, ge=1, le=24 * 30),
                    db: AsyncSession = Depends(get_async_db)):
    """Everything behind one bar in the overview: who is sending it, where it
    lands, what they ask for, how much is already blocked — plus the policy
    state needed to offer the right containment buttons. For dim=country the value
    "unknown" selects events without a valid country (src_country NULL), and
    unknown_country_reason explains why they have none."""
    if dim not in DIMENSIONS:
        raise HTTPException(400, f"dim must be one of {DIMENSIONS}")
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    filters = [WafEvents.timestamp >= since, *_dim_filter(dim, value, site_id)]

    total, blocked, first, last = (await db.execute(
        select(func.count(), func.count().filter(WafEvents.action == "block"),
               func.min(WafEvents.timestamp), func.max(WafEvents.timestamp))
        .where(*filters))).one()

    top_ips = await _top(db, WafEvents.src_ip, filters, label="ip")
    top_countries = await _top(db, WafEvents.src_country, filters, label="country")
    blocked_ips = await _blocked_set(db, [r["ip"] for r in top_ips])
    for r in top_ips:
        r["is_blocked"] = r["ip"] in blocked_ips

    timeline = [{"hour": h.isoformat(), "count": n, "blocked": b} for h, n, b in (await db.execute(
        select(func.date_trunc("hour", WafEvents.timestamp).label("h"), func.count(),
               func.count().filter(WafEvents.action == "block"))
        .where(*filters).group_by("h").order_by("h"))).all()]

    events = (await db.execute(
        select(WafEvents).where(*filters).order_by(WafEvents.timestamp.desc()).limit(40)
    )).scalars().all()

    # policy state relevant to this dimension, per site
    sites = (await db.execute(select(WafSites).order_by(WafSites.name))).scalars().all()
    rules = (await db.execute(select(WafRules))).scalars().all()
    by_site: dict[int, list[WafRules]] = {}
    for r in rules:
        by_site.setdefault(r.site_id, []).append(r)
    policy = []
    for s in sites:
        rs = by_site.get(s.id, [])
        state = {"site_id": s.id, "name": s.name, "hostname": s.hostname, "mode": s.mode}
        if dim == "kind":
            m = next((r for r in rs if r.kind == value), None)
            state["rule"] = _rule(m) if m else None
            state["blocking"] = bool(m and m.enabled and m.action == "block")
        elif dim == "country":
            g = next((r for r in rs if r.kind == "geo_block"), None)
            state["blocking"] = bool(g and g.enabled and value in (g.config or {}).get("countries", []))
        elif dim == "path":
            c = next((r for r in rs if r.kind == "custom" and (r.config or {}).get("pattern") == value), None)
            state["rule"] = _rule(c) if c else None
            state["blocking"] = bool(c and c.enabled and c.action == "block")
        elif dim == "ip":
            a = next((r for r in rs if r.kind == "ip_acl"), None)
            state["blocking"] = bool(a and a.enabled and value in (a.config or {}).get("deny", []))
        policy.append(state)

    return standard_success_response(data={
        "dim": dim, "value": value, "site_id": site_id, "window_hours": hours,
        "kpis": {"events": total or 0, "blocked": blocked or 0,
                 "block_rate_pct": round(100 * (blocked or 0) / total, 1) if total else 0.0,
                 "first_seen": first.isoformat() if first else None,
                 "last_seen": last.isoformat() if last else None,
                 "unique_ips": (await db.execute(
                     select(func.count(func.distinct(WafEvents.src_ip))).where(*filters))).scalar() or 0},
        "top_ips": top_ips,
        "top_paths": await _top(db, WafEvents.path, filters, label="path"),
        "top_countries": top_countries,
        "top_kinds": await _top(db, WafEvents.rule_kind, filters, label="kind"),
        "top_sites": await _top(db, WafEvents.hostname, filters, label="hostname"),
        "top_agents": await _top(db, WafEvents.user_agent, filters, limit=6, label="user_agent"),
        "timeline": timeline,
        "events": [_event(e) for e in events],
        "policy": policy,
        "ip_blocked": (value in await _blocked_set(db, [value])) if dim == "ip" else None,
        "endpoint": None,          # v9.5.5: GET /waf/drilldown/endpoint (loaded after the rest, it can take seconds)
        "unknown_country_reason": await _geo_reason(db) if (dim == "country" and value.lower() == UNKNOWN_COUNTRY)
        or any(c.get("unknown") for c in top_countries) else None,
    }, message="waf drill-down")


@waf_router.get("/drilldown/endpoint")
async def drilldown_endpoint(dim: str = Query(..., description="kind|country|site|path|ip"),
                             value: str = Query(..., min_length=1),
                             site_id: Optional[int] = Query(None),
                             hours: int = Query(24, ge=1, le=24 * 30),
                             db: AsyncSession = Depends(get_async_db)):
    """The endpoint side of a drill-down (v9.5.5, split from /waf/drilldown so the WAF numbers show at
    once): processes on monitored agents that exchanged traffic with the source IPs of this slice
    (the 500 busiest), with their command line / hash / user, and files changed on those agents within
    2 min before / 10 s after such a connection. Limited to 20 s of database time: when it runs out,
    timed_out=true and the lists are empty."""
    if dim not in DIMENSIONS:
        raise HTTPException(400, f"dim must be one of {DIMENSIONS}")
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    filters = [WafEvents.timestamp >= since, *_dim_filter(dim, value, site_id)]
    return standard_success_response(data=await _endpoint_activity(db, filters, since), message="endpoint activity")


@waf_router.get("/events/{event_id}")
async def event_detail(event_id: int, db: AsyncSession = Depends(get_async_db)):
    """Returns one WAF event in full plus context: whether its source IP is on the
    active blocklist, that IP's 30-day event count and up to 12 recent events, and
    the site rule of the same kind. Raises 404 when the event is unknown."""
    e = (await db.execute(select(WafEvents).where(WafEvents.id == event_id))).scalars().first()
    if not e:
        raise HTTPException(404, "event not found")
    since = datetime.now(timezone.utc) - timedelta(days=30)
    hist = (await db.execute(
        select(WafEvents).where(WafEvents.src_ip == e.src_ip, WafEvents.timestamp >= since,
                                WafEvents.id != e.id)
        .order_by(WafEvents.timestamp.desc()).limit(12))).scalars().all()
    ip_total = (await db.execute(
        select(func.count()).select_from(WafEvents)
        .where(WafEvents.src_ip == e.src_ip, WafEvents.timestamp >= since))).scalar() or 0
    rule = None
    if e.site_id:
        rule = (await db.execute(select(WafRules).where(
            WafRules.site_id == e.site_id, WafRules.kind == e.rule_kind))).scalars().first()
    return standard_success_response(data={
        "event": _event(e),
        "ip_blocked": e.src_ip in await _blocked_set(db, [e.src_ip]),
        "ip_events_30d": ip_total,
        "ip_history": [_event(h) for h in hist],
        "site_rule": _rule(rule) if rule else None,
    }, message="waf event")


# ------------------------------------------------------------- containment
class ContainRequest(BaseModel):
    target: str = Field(description="ip | country | path | kind")
    value: Optional[str] = Field(None, max_length=512)
    values: Optional[list[str]] = Field(None, description="several IPs / CIDRs / countries / paths at once")
    site_id: Optional[int] = None          # None = every protected site
    reason: Optional[str] = None
    # v8.8 endpoint enforcement for target=ip (see response/endpoint_block.py)
    direction: Optional[str] = Field(None, description="inbound | outbound | both (default both)")
    scope: Optional[str] = Field(None, description="all | groups | agents | none (default all)")
    scope_groups: Optional[list[str]] = None
    scope_agents: Optional[list[str]] = None

    def all_values(self) -> list[str]:
        raw = list(self.values or [])
        if self.value:
            raw.append(self.value)
        if self.target in ("ip", "country"):
            return containment.split_values(raw)          # pasted lists: comma / space / newline
        return [v.strip() for v in raw if v and v.strip()]


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin", "analyst"):
        raise HTTPException(403, "only an admin or analyst can change WAF containment")


async def _sites_for(db, site_id: Optional[int]) -> list[WafSites]:
    if site_id is None:
        return (await db.execute(select(WafSites))).scalars().all()
    return [await _get_site(db, site_id)]


async def _rule_of(db, site_id: int, kind: str, **cfg_default) -> WafRules:
    r = (await db.execute(select(WafRules).where(
        WafRules.site_id == site_id, WafRules.kind == kind))).scalars().first()
    if not r:
        names = {"geo_block": "Geo block list", "ip_acl": "IP allow / deny",
                 "rate_limit": "Global rate limit"}
        r = WafRules(site_id=site_id, kind=kind, name=names.get(kind, kind), action="block",
                     enabled=False, config=cfg_default, position=950)
        db.add(r)
    return r


@waf_router.post("/block")
async def contain(req: ContainRequest, request: Request, db: AsyncSession = Depends(get_async_db),
                  user: dict = Depends(verify_token)):
    """Block from any drill-down or the bulk editor: one value or many (IPs, CIDR
    ranges, countries, paths, categories) on one site or every site. For IPs,
    `direction` (inbound/outbound/both) and `scope` (all/groups/agents/none) also
    set what the endpoint agents enforce; the new lists are pushed to them.
    v9.1: blocked IPs are also pushed to the antivirus connectors that can block an IP."""
    _admin(user)
    vals = req.all_values()
    if not vals:
        raise HTTPException(400, "nothing to block — give value or values")
    if req.target == "ip":
        vals, errs = containment.norm_list(vals, "ip")
    elif req.target == "country":
        vals, errs = containment.norm_list(vals, "country")
    else:
        errs = []
    if errs:
        raise HTTPException(400, "; ".join(errs))
    if req.target == "kind":
        bad = [v for v in vals if v not in RULE_KINDS]
        if bad:
            raise HTTPException(400, f"unknown category {', '.join(bad)}")
    sites = await _sites_for(db, req.site_id)
    changed: set[str] = set()
    scopes = []
    if req.target == "ip":
        from response import endpoint_block as eb
        try:
            ep_dir = eb.norm_direction(req.direction)
            ep_scope = eb.norm_scope(req.scope, req.scope_groups, req.scope_agents)
        except ValueError as e:
            raise HTTPException(400, str(e))
    for value in vals:
        if req.target == "ip":
            r = await containment.block_ip(db, value, _who(user), req.reason or "blocked from the WAF console",
                                           site_id=req.site_id, direction=ep_dir, scope=ep_scope[0],
                                           scope_groups=ep_scope[1], scope_agents=ep_scope[2])
            changed.update(r["sites"])
            scopes += [r["prev_scope"], r["scope"]]
        elif req.target == "country":
            for s in sites:
                g = await _rule_of(db, s.id, "geo_block", countries=[])
                cfg = dict(g.config or {}); cs = list(cfg.get("countries", []))
                if value not in cs:
                    cs.append(value)
                g.config = {**cfg, "countries": cs}; g.enabled = True; g.action = "block"
                changed.add(s.hostname)
        elif req.target == "path":
            if not value.startswith("/"):
                raise HTTPException(400, f"path '{value}' must start with /")
            for s in sites:
                c = (await db.execute(select(WafRules).where(
                    WafRules.site_id == s.id, WafRules.kind == "custom"))).scalars().all()
                hit = next((r for r in c if (r.config or {}).get("pattern") == value), None)
                if hit:
                    hit.enabled = True; hit.action = "block"
                else:
                    db.add(WafRules(site_id=s.id, kind="custom", name=f"Block {value[:120]}",
                                    action="block", enabled=True, position=1000,
                                    config={"match": "path", "pattern": value,
                                            "reason": req.reason or "blocked from WAF drill-down"}))
                changed.add(s.hostname)
        elif req.target == "kind":
            for s in sites:
                r = (await db.execute(select(WafRules).where(
                    WafRules.site_id == s.id, WafRules.kind == value))).scalars().first()
                if r:
                    r.enabled = True; r.action = "block"; changed.add(s.hostname)
        else:
            raise HTTPException(400, "target must be ip | country | path | kind")
    await audit(db, request, action="waf.block", actor=user, target_type=req.target,
                target_id=",".join(vals)[:250], detail={"site_id": req.site_id, "values": vals,
                                                        "direction": req.direction, "scope": req.scope}, commit=False)
    await db.commit()
    await containment.push_scopes(db, scopes)          # endpoint agents pick up the new list
    if req.target == "ip":
        eb.av_fanout(vals, req.reason or "blocked from the WAF console")   # v9.1 antivirus connectors
    label = vals[0] if len(vals) == 1 else f"{len(vals)} {req.target} entries"
    return standard_success_response(
        data={"target": req.target, "value": vals[0], "values": vals, "sites": sorted(changed), "blocking": True},
        message=f"{label} blocked on {len(changed)} site(s) — gateways apply it on their next sync (~10 s)")


@waf_router.post("/unblock")
async def release(req: ContainRequest, request: Request, db: AsyncSession = Depends(get_async_db),
                  user: dict = Depends(verify_token)):
    """Releases one or more values blocked via /waf/block on one site or every site:
    IPs leave ACL deny lists (and the global blocklist when no site_id is given),
    countries leave geo-block lists,
    path rules are deleted and blocking categories drop to alert. An IP released from
    the global blocklist is also removed at the antivirus connectors (v9.1). Writes an audit
    entry. Raises 400 on no values, bad IPs or an unknown target."""
    _admin(user)
    vals = req.all_values()
    if not vals:
        raise HTTPException(400, "nothing to release — give value or values")
    if req.target == "ip":
        vals, errs = containment.norm_list(vals, "ip")
        if errs:
            raise HTTPException(400, "; ".join(errs))
    elif req.target == "country":
        vals = [v.strip().upper()[:2] for v in vals]
    sites = await _sites_for(db, req.site_id)
    changed: set[str] = set()
    released_blocklist = False
    scopes = []
    for value in vals:
        if req.target == "ip":
            r = await containment.release_ip(db, value, _who(user), site_id=req.site_id)
            changed.update(r["sites"]); released_blocklist |= r["blocklist_released"]
            scopes.append(r["prev_scope"])
        elif req.target == "country":
            for s in sites:
                g = (await db.execute(select(WafRules).where(
                    WafRules.site_id == s.id, WafRules.kind == "geo_block"))).scalars().first()
                if g and value in (g.config or {}).get("countries", []):
                    g.config = {**g.config, "countries": [c for c in g.config["countries"] if c != value]}
                    changed.add(s.hostname)
        elif req.target == "path":
            for s in sites:
                for r in (await db.execute(select(WafRules).where(
                        WafRules.site_id == s.id, WafRules.kind == "custom"))).scalars().all():
                    if (r.config or {}).get("pattern") == value:
                        await db.delete(r); changed.add(s.hostname)
        elif req.target == "kind":
            for s in sites:
                r = (await db.execute(select(WafRules).where(
                    WafRules.site_id == s.id, WafRules.kind == value))).scalars().first()
                if r and r.action == "block":
                    r.action = "alert"; changed.add(s.hostname)
        else:
            raise HTTPException(400, "target must be ip | country | path | kind")
    await audit(db, request, action="waf.unblock", actor=user, target_type=req.target,
                target_id=",".join(vals)[:250], detail={"site_id": req.site_id, "values": vals}, commit=False)
    await db.commit()
    await containment.push_scopes(db, scopes)          # endpoint agents drop the released rules
    if req.target == "ip" and released_blocklist:
        from response import endpoint_block as eb
        eb.av_fanout(vals, remove=True)                # v9.1: the antivirus connectors drop the indicator too
    label = vals[0] if len(vals) == 1 else f"{len(vals)} {req.target} entries"
    where = f"{len(changed)} site(s)" + (" and the global blocklist" if released_blocklist else "")
    return standard_success_response(
        data={"target": req.target, "value": vals[0], "values": vals, "sites": sorted(changed),
              "blocklist_released": released_blocklist, "blocking": False},
        message=f"{label} released on {where} — gateways apply it on their next sync (~10 s)")


