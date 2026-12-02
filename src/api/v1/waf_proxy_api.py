"""WAF Proxy records & Redirect rules — the Cloudflare-style parts of the WAF.

Proxy records   /waf/hosts            (v8.7, reworked in v8.8)
    GET                          list (search, filter by proxied / type / tag) with, per record,
                                 a plain-language `state`: served by which gateway, which origin,
                                 whether public DNS points at the gateway, HTTPS certificate
    POST                         add {name, record_type, content | values[], origin_port, origin_scheme,
                                 proxied, ttl, tags, comment, cert_id}; adding a name that exists adds
                                 the value to it (several A/AAAA = several origins)
    PATCH  /{id}                 edit; proxied on creates/links the protected site and keeps its
                                 hostname, origin pool and SNI in step; DNS only stops the gateways
                                 serving it (the policy is kept)
    DELETE /{id}                 remove the record and its protected site (attack history is kept)
    GET    /{id}/certificates    certificates that can serve the name (for pinning)
    POST   /dns-check            resolve every record and compare with the gateway addresses
    GET    /export               CSV / BIND-style export
    POST   /import               BIND zone file (registrar / Cloudflare export) or the CSV export

Redirect rules  /waf/redirects
    GET / POST / PATCH / DELETE  CRUD; a rule is saved as `draft` or `deployed`
    POST   /{id}/deploy          put a draft live (gateways pick it up on their next sync)
    POST   /{id}/undeploy        back to draft
    POST   /reorder              [ids] — evaluation order
    POST   /test                 {url, method, ip, country, user_agent} → which rule fires
    GET    /templates            ready-made rules (HTTP→HTTPS, www→root, other domain)
"""
from __future__ import annotations

import asyncio
import csv
import io
import ipaddress
import socket
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import select, delete, func, update
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from db.db import get_async_db
from models.waf_model import (WafHosts, WafRedirects, WafSites, WafRules, WafGateways, WafPools, WafRoutes,
                              WafCertificates)
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from waf_engine import proxy as PX
from waf_engine import redirects as RD
from waf_engine import routing as R

waf_proxy_router = APIRouter(prefix="/waf")

RECORD_TYPES = PX.RECORD_TYPES
TTLS = PX.TTLS


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


def _editor(user: dict):
    if user.get("role") not in ("super_admin", "admin", "analyst"):
        raise HTTPException(403, "only an admin or analyst can change proxy records and redirects")


def _host(v: str) -> str:
    try:
        return PX.normalize_name(v)
    except PX.ProxyError as e:
        raise HTTPException(400, str(e))


def _content(record_type: str, content: str) -> str:
    try:
        return PX.normalize_value(record_type, content)["content"]
    except PX.ProxyError as e:
        raise HTTPException(400, str(e))


def values_of(h: WafHosts) -> list[dict]:
    """Every value of a record: the primary one, then extra_values."""
    return [{"type": h.record_type, "content": h.content}] + [
        {"type": v.get("type"), "content": v.get("content")} for v in (h.extra_values or []) if v.get("content")]


def _set_values(h: WafHosts, values: list[dict]) -> None:
    h.record_type, h.content = values[0]["type"], values[0]["content"]
    h.extra_values = values[1:]


def _origin(h: WafHosts) -> str:
    return PX.backend_url(h.origin_scheme, h.content, h.origin_port)


# ── context used to explain each record's state ──────────────────────────
async def gateway_addresses(db: AsyncSession) -> set[str]:
    """Public addresses of the gateways (set under Gateways) plus the address each
    gateway last connected from."""
    out: set[str] = set()
    for g in (await db.execute(select(WafGateways).order_by(WafGateways.id))).scalars().all():
        for ip in (g.public_ips or []) + ([g.remote_ip] if g.remote_ip else []):
            try:
                out.add(str(ipaddress.ip_address(ip)))
            except ValueError:
                pass
    return out


async def public_gateway_ips(db: AsyncSession) -> list[str]:
    """Only the public addresses configured under Gateways — what DNS must point at."""
    out = []
    for g in (await db.execute(select(WafGateways).order_by(WafGateways.id))).scalars().all():
        for ip in g.public_ips or []:
            try:
                a = str(ipaddress.ip_address(ip))
            except ValueError:
                continue
            if a not in out:
                out.append(a)
    return out


async def _context(db: AsyncSession) -> dict:
    from api.v1.waf_gateway_api import _gw_out
    gws = [_gw_out(g) for g in (await db.execute(select(WafGateways).order_by(WafGateways.id))).scalars().all()]
    pools = {}
    for p in (await db.execute(select(WafPools).where(WafPools.name == "default").order_by(WafPools.id))).scalars().all():
        pools.setdefault(p.site_id, p)
    certs = (await db.execute(select(WafCertificates).order_by(WafCertificates.id))).scalars().all()
    from waf_engine import deployment as DP                    # v9.0: what the gateways really serve
    dep = (await DP.compute(db, track=False))["sites"]
    return {"gateways": gws, "pools": pools, "certs": certs, "gw_ips": await gateway_addresses(db),
            "public_ips": await public_gateway_ips(db), "deployment": dep}


def _cert_for(ctx: dict, h: WafHosts, site: Optional[WafSites]) -> tuple[Optional[WafCertificates], str]:
    """Mirror of waf_gateway_api.pick_certificate on preloaded rows (no queries)."""
    from waf_engine import certs as C
    now = datetime.now(timezone.utc)

    def usable(c):
        return bool(c and c.cert_pem and c.key_enc and (not c.not_after or c.not_after > now)
                    and c.status in ("active", "inactive", "replaced"))
    by_id = {c.id: c for c in ctx["certs"]}
    if h.cert_id and usable(by_id.get(h.cert_id)) and C.covers(by_id[h.cert_id].domains or [], h.name):
        return by_id[h.cert_id], "pinned"
    if site:
        own = [c for c in ctx["certs"] if c.site_id == site.id and c.status == "active" and c.cert_pem and c.key_enc]
        if own:
            return own[-1], "site"
    cands = [c for c in ctx["certs"] if c.status in ("active", "inactive") and usable(c) and C.covers(c.domains or [], h.name)]
    if cands:
        return max(cands, key=lambda x: (x.not_after or now, x.id)), "library"
    return None, "none"


def _state(h: WafHosts, site: Optional[WafSites], ctx: dict) -> dict:
    """Plain-language explanation of what the gateways do with this name and what
    the user still has to change (shown under each record in the console)."""
    from api.v1.waf_gateway_api import unresolvable
    vals = values_of(h)
    pool = ctx["pools"].get(site.id) if site else None
    try:
        servers = R.normalize_servers(pool.servers) if pool and pool.servers else []
    except R.RoutingError:
        servers = []
    origins = [R.backend_url(s) for s in servers] or PX.origin_urls(vals, h.origin_scheme, h.origin_port)
    v4, v6 = PX.split_families(ctx["public_ips"])
    target = ", ".join(v4 + v6)
    dns_ok = h.dns_status == "ok"
    out = {"origins": origins, "gateway_ips": v4 + v6, "gateways": [], "served": False,
           "code": "dns_only", "headline": "", "dns": None, "https": None, "actions": []}
    if not h.proxied:
        out["headline"] = f"DNS only — visitors go straight to {', '.join(origins)}; the WAF does not see this traffic"
        out["actions"].append("Switch to Proxied to put it behind the WAF gateways")
        return out
    if not site:
        out.update(code="no_site", headline="Proxied, but its protected site was removed — the gateways do not serve it")
        out["actions"].append("Switch it to DNS only and back to Proxied to re-create the protection")
        return out
    gws = ctx["gateways"]
    out["gateways"] = [{"name": g["name"], "status": g["status"], "in_sync": g["in_sync"],
                        "public_ips": g["public_ips"]} for g in gws]
    bad = [s["host"] for s in servers if not s.get("is_ip") and unresolvable(s["host"])]
    if not gws:
        out.update(code="no_gateway", headline=f"Proxied — no WAF gateway is registered yet, so nothing serves it "
                                               f"(origin {', '.join(origins)})")
        out["actions"].append("Register a gateway under WAF → Gateways and run it on a public server")
    else:
        live = [g for g in gws if g["status"] == "online"]
        names = ", ".join(g["name"] for g in live)
        others = ", ".join(f"{g['name']} ({g['status']})" for g in gws if g["status"] != "online")
        out["served"] = bool(live)
        out["code"] = "served" if live else "gateways_offline"
        sync = "" if all(g["in_sync"] for g in live) or not live else " — applies the latest change on its next sync (≈10 s)"
        out["headline"] = (f"Proxied — served by gateway {names}, origin {', '.join(origins)}{sync}" if live
                           else f"Proxied — but no gateway is online ({others}); origin {', '.join(origins)}")
        if live and others:
            out["headline"] += f" (not serving: {others})"
        if not live:
            out["actions"].append("Start the gateway (docker ps on the gateway host) — it shows online here within 90 s")
        # v9.0: an online gateway is not proof — say what the gateways really run
        dep = (ctx.get("deployment") or {}).get(site.id)
        if dep:
            summ = dep["summary"]
            out["deployment"] = summ
            if live and summ["status"] != "live":
                out["served"] = summ["status"] in ("partial", "degraded")
                out["code"] = "not_live"
                out["headline"] = f"Proxied — {summ['label']}: {summ['reason']}"
                fixes = [g["fix"] for g in dep["gateways"] if g.get("fix") and g["state"] not in ("live_https", "not_assigned")]
                if fixes:
                    out["actions"].insert(0, fixes[0])
    if bad:
        out["code"] = "origin_unresolvable"
        out["actions"].insert(0, f"The gateway cannot resolve {', '.join(bad)} — this host returns 502 until the name "
                                 "resolves (or use the origin's IP address)")
    if site.mode == "off":
        out["actions"].append("The site's WAF mode is Off — requests are proxied but not inspected; set Monitor or "
                              "Enforce under Policy")
    # public DNS
    if not ctx["public_ips"]:
        out["dns"] = {"status": h.dns_status, "text": "Set the gateway's public IP under WAF → Gateways — then the "
                                                      "console can tell you exactly which A record to create"}
        out["actions"].append("Enter the gateway's public IP address under WAF → Gateways")
    elif not dns_ok:
        recs = []
        if v4:
            recs.append(f"A {h.name} → {', '.join(v4)}")
        if v6:
            recs.append(f"AAAA {h.name} → {', '.join(v6)}")
        why = {"bypass": "DNS still points at the origin — traffic bypasses the WAF",
               "elsewhere": f"DNS points elsewhere ({', '.join(h.dns_answer or [])})",
               "partial": "only some DNS answers point at the gateway",
               "unresolved": "the name does not resolve yet",
               "no_gateway": "no gateway address is known"}.get(h.dns_status or "", "DNS not checked yet")
        out["dns"] = {"status": h.dns_status or "unchecked", "text": f"{why} — at your DNS provider set {' and '.join(recs)}"
                      + ("" if v6 else " and delete any AAAA record for this name") + " (remove other A/AAAA/CNAME records for it)"}
    else:
        out["dns"] = {"status": "ok", "text": f"DNS points at the gateway ({', '.join(h.dns_answer or [])}) — traffic is inspected"}
    # HTTPS
    cert, how = _cert_for(ctx, h, site)
    if not site.tls:
        out["https"] = {"on": False, "text": "HTTPS is off for this site — the gateway serves HTTP only"}
    elif cert:
        days = (cert.not_after - datetime.now(timezone.utc)).days if cert.not_after else None
        src = {"pinned": "pinned on this record", "site": "the site's certificate",
               "library": "matched from the certificate library"}[how]
        out["https"] = {"on": True, "cert_id": cert.id, "cert_name": cert.name, "how": how, "days_left": days,
                        "text": f"HTTPS with '{cert.name}' ({src}" + (f", expires in {days} days" if days is not None else "")
                        + "); http:// redirects to https://"}
    else:
        out["https"] = {"on": False, "cert_id": None, "text": f"No certificate covers {h.name} — the gateway serves "
                        "HTTP only and https:// visitors get an error"}
        out["actions"].append("Issue a certificate under WAF → Certificates (Let's Encrypt once DNS points at the "
                              "gateway) or pin an existing one on this record")
    return out


def _out(h: WafHosts, site: Optional[WafSites] = None, ctx: Optional[dict] = None) -> dict:
    vals = values_of(h)
    d = {"id": h.id, "name": h.name, "record_type": h.record_type, "content": h.content,
         "values": [{"record_type": v["type"], "content": v["content"]} for v in vals],
         "wildcard": PX.is_wildcard(h.name),
         "origin_port": h.origin_port, "origin_scheme": h.origin_scheme, "origin": _origin(h),
         "origins": PX.origin_urls(vals, h.origin_scheme, h.origin_port),
         "proxied": bool(h.proxied), "ttl": h.ttl, "tags": h.tags or [], "comment": h.comment,
         "cert_id": h.cert_id,
         "site_id": site.id if site else None, "site_mode": site.mode if site else None,
         "dns_status": h.dns_status, "dns_answer": h.dns_answer or [],
         "dns_checked_at": h.dns_checked_at.isoformat() if h.dns_checked_at else None,
         "created_by": h.created_by, "updated_at": h.updated_at.isoformat() if h.updated_at else None}
    if ctx is not None:
        d["state"] = _state(h, site, ctx)
    return d


async def _site_of(db: AsyncSession, h: WafHosts) -> Optional[WafSites]:
    s = await db.get(WafSites, h.site_id) if h.site_id else None
    if s is None:
        s = (await db.execute(select(WafSites).where(func.lower(WafSites.hostname) == h.name)
                              .order_by(WafSites.id))).scalars().first()
    return s


# ── DNS check ────────────────────────────────────────────────────────────
def _resolve(name: str) -> list[str]:
    try:
        return sorted({x[4][0] for x in socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)})
    except (socket.gaierror, UnicodeError, OSError):
        return []


async def dns_check(db: AsyncSession, hosts: list[WafHosts]) -> dict:
    """Resolves each record's name (a wildcard through one label below it) and
    stores dns_status/dns_answer (plus one waf_dns_checks history row per record for
    the DNS analytics); see waf_engine.proxy.dns_verdict for the states."""
    gws = await gateway_addresses(db)
    names = [PX.check_name(h.name) for h in hosts]
    answers = await asyncio.gather(*(asyncio.to_thread(_resolve, n) for n in names))
    now = datetime.now(timezone.utc)
    summary = {"ok": 0, "bypass": 0, "partial": 0, "elsewhere": 0, "unresolved": 0, "dns_only": 0, "no_gateway": 0}
    from models.waf_gateway_model import WafDnsChecks
    for h, ans in zip(hosts, answers):
        origin_ips = set()
        for v in values_of(h):
            origin_ips |= set(await asyncio.to_thread(_resolve, v["content"])) if v["type"] == "CNAME" else {v["content"]}
        status, _ = PX.dns_verdict(bool(h.proxied), ans, gws, origin_ips)
        h.dns_answer, h.dns_checked_at, h.dns_status = ans, now, status
        summary[status] = summary.get(status, 0) + 1
        # v8.9: history for the DNS analytics dashboard
        db.add(WafDnsChecks(ts=now, host_id=h.id, name=h.name, record_type=h.record_type, ttl=h.ttl,
                            proxied=1 if h.proxied else 0, status=status, answer=ans))
    await db.commit()
    return {"gateway_addresses": sorted(gws), "summary": summary}


# ── site linkage ─────────────────────────────────────────────────────────
async def _default_pool(db: AsyncSession, site: WafSites) -> Optional[WafPools]:
    return (await db.execute(select(WafPools).where(WafPools.site_id == site.id, WafPools.name == "default")
                             .order_by(WafPools.id))).scalars().first()


async def sync_site(db: AsyncSession, h: WafHosts, site: WafSites, old_urls: list[str],
                    old_name: Optional[str] = None) -> list[str]:
    """Keep the protected site in step with its proxy record: hostname, upstream and
    the default pool's servers (the record's values replace the servers that came
    from the old values; servers added by hand under Routing stay). For an https
    origin the gateway sends the public hostname as SNI. Returns warnings."""
    from api.v1.waf_gateway_api import forget_unresolvable
    warn: list[str] = []
    vals = values_of(h)
    new_urls = PX.origin_urls(vals, h.origin_scheme, h.origin_port)
    site.hostname = h.name
    if old_name and site.name == old_name:
        site.name = h.name
    site.upstream = new_urls[0]
    pool = await _default_pool(db, site)
    if pool is None:
        pool = WafPools(site_id=site.id, name="default", servers=[])
        db.add(pool)
    kept = []
    for s in pool.servers or []:
        try:
            url = R.backend_url(R.parse_backend(s["url"]) if isinstance(s, dict) and s.get("url") else
                                {"scheme": s.get("scheme") or "http", "host": s["host"], "port": s["port"]})
        except (KeyError, TypeError, R.RoutingError):
            continue
        if url not in old_urls and url not in new_urls:
            kept.append(s)
    try:
        pool.servers = R.normalize_servers(new_urls + kept)
    except R.RoutingError as e:
        pool.servers = R.normalize_servers(new_urls)
        if kept:
            warn.append(f"servers added by hand under Routing were dropped from the default pool ({e})")
    if h.origin_scheme == "https" and not PX.is_wildcard(h.name) and (not pool.sni_name or pool.sni_name == old_name):
        pool.sni_name = h.name
    forget_unresolvable(*[v["content"] for v in vals if v["type"] == "CNAME"])
    return warn


async def _link_site(db: AsyncSession, h: WafHosts, who: str, old_urls: Optional[list[str]] = None,
                     old_name: Optional[str] = None) -> tuple[WafSites, list[str]]:
    """A proxied record is protected by a WafSites row (its policy). Re-uses the
    linked site, else the site with the same hostname, else creates one with the
    baseline policy. Returns (site, notes)."""
    from api.v1.waf_api import baseline_rules
    notes: list[str] = []
    site = await _site_of(db, h)
    if site and old_name and site.hostname != h.name:
        other = (await db.execute(select(WafSites).where(func.lower(WafSites.hostname) == h.name,
                                                         WafSites.id != site.id))).scalars().first()
        if other:
            raise HTTPException(409, f"another protected site already uses {h.name}")
    if not site:
        site = WafSites(name=h.name, hostname=h.name, upstream=PX.origin_urls(values_of(h), h.origin_scheme, h.origin_port)[0],
                        mode="monitor", tls=True, owner=who, notes="created from the Proxy tab")
        db.add(site)
        await db.flush()
        for r in baseline_rules(site.id):
            db.add(r)
        notes.append("protected site created with the baseline policy in Monitor mode")
    elif site.mode == "off" and (site.notes or "").startswith("created from the Proxy tab"):
        site.mode = "monitor"                      # v8.7 switched it off on "DNS only"; inspect again
        notes.append("WAF mode set back to Monitor")
    h.site_id = site.id
    notes += await sync_site(db, h, site, old_urls or [], old_name)
    return site, notes


async def remove_site(db: AsyncSession, site_id: int) -> Optional[str]:
    """Stop protecting a site: policy, routing and its redirect rules go, its
    certificates stay in the library (unbound), attack history is kept."""
    s = await db.get(WafSites, site_id)
    if not s:
        return None
    await db.execute(delete(WafRules).where(WafRules.site_id == site_id))
    await db.execute(delete(WafRoutes).where(WafRoutes.site_id == site_id))
    await db.execute(delete(WafPools).where(WafPools.site_id == site_id))
    await db.execute(delete(WafRedirects).where(WafRedirects.site_id == site_id))
    await db.execute(update(WafCertificates).where(WafCertificates.site_id == site_id).values(site_id=None))
    await db.execute(delete(WafSites).where(WafSites.id == site_id))
    return s.hostname


def _cname_warnings(values: list[dict]) -> list[str]:
    out = []
    for v in values:
        if v["type"] == "CNAME" and not _resolve(v["content"]):
            out.append(f"{v['content']} does not resolve from the RADIS server — if the gateway cannot resolve it "
                       "either, this host returns 502 (the other hosts keep working)")
    return out


# ── proxy records ────────────────────────────────────────────────────────
class ValueIn(BaseModel):
    record_type: Optional[str] = None
    content: str = Field(min_length=1, max_length=255)


class HostIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    record_type: str = "A"
    content: Optional[str] = Field(None, max_length=255)
    values: Optional[list[ValueIn]] = Field(None, description="several values for the name; replaces record_type/content")
    origin_port: Optional[int] = Field(None, ge=1, le=65535)
    origin_scheme: str = "http"
    proxied: bool = True
    ttl: str = "auto"
    tags: list[str] = Field(default_factory=list)
    comment: Optional[str] = Field(None, max_length=500)
    cert_id: Optional[int] = Field(None, description="pin a certificate for HTTPS (0 or null = automatic)")


class HostPatch(BaseModel):
    name: Optional[str] = None
    record_type: Optional[str] = None
    content: Optional[str] = None
    values: Optional[list[ValueIn]] = None
    origin_port: Optional[int] = Field(None, ge=0, le=65535, description="0 = default for the scheme")
    origin_scheme: Optional[str] = None
    proxied: Optional[bool] = None
    ttl: Optional[str] = None
    tags: Optional[list[str]] = None
    comment: Optional[str] = Field(None, max_length=500)
    cert_id: Optional[int] = Field(None, description="0 = automatic")


def _tags(v) -> list[str]:
    return sorted({str(t).strip()[:40] for t in (v or []) if str(t).strip()})


def _vals_from(values: Optional[list[ValueIn]], record_type: Optional[str], content: Optional[str]) -> list[dict]:
    raw = ([{"type": v.record_type, "content": v.content} for v in values] if values
           else [{"type": record_type, "content": content}] if content else [])
    try:
        return PX.normalize_values(raw)
    except PX.ProxyError as e:
        raise HTTPException(400, str(e))


async def _check_cert(db: AsyncSession, cert_id: Optional[int], name: str) -> Optional[int]:
    from waf_engine import certs as C
    if not cert_id:
        return None
    c = await db.get(WafCertificates, cert_id)
    if not c or not c.cert_pem:
        raise HTTPException(404, "certificate not found or not issued yet")
    if not C.covers(c.domains or [], name):
        raise HTTPException(400, f"certificate '{c.name}' does not cover {name} ({', '.join(c.domains or [])})")
    return c.id


def _gateway_loop(values: list[dict], gw_ips: set[str], scheme: str, port: Optional[int]) -> None:
    if PX.origin_port(scheme, port) not in (80, 443):
        return                                   # same machine, another port: a valid origin
    hit = [v["content"] for v in values if v["content"] in gw_ips]
    if hit:
        raise HTTPException(400, f"{', '.join(hit)} is a WAF gateway address — the content must be the ORIGIN "
                                 "(the server behind the WAF), otherwise the gateway would proxy to itself")


@waf_proxy_router.get("/hosts")
async def list_hosts(q: Optional[str] = Query(None), proxied: Optional[bool] = Query(None),
                     record_type: Optional[str] = Query(None), tag: Optional[str] = Query(None),
                     db: AsyncSession = Depends(get_async_db)):
    """Lists proxy records ordered by name. Each record carries its values, origins
    and a `state` explaining what the gateways do with it (served by which gateway,
    origin, whether public DNS points at the gateway, HTTPS certificate) and what is
    left to do; v9.0: `state.deployment` is the site's deployment summary and, when the
    gateways are online but do not really serve the name, state.code is not_live with
    the reason and the fix first in `actions`. Also returns the gateway addresses, public gateway IPs, gateways and
    every tag. q (substring), proxied, record_type and tag narrow the list. Creates a
    missing proxied record for any protected site that has none (sites from before
    v8.7)."""
    from api.v1.waf_api import ensure_host_record
    sites = {s.id: s for s in (await db.execute(select(WafSites).order_by(WafSites.id))).scalars().all()}
    for s in sites.values():
        await ensure_host_record(db, s)
    await db.commit()
    by_host = {s.hostname.lower(): s for s in sites.values()}
    rows = (await db.execute(select(WafHosts).order_by(WafHosts.name))).scalars().all()
    ctx = await _context(db)
    out = []
    for h in rows:
        vals = " ".join(v["content"] for v in values_of(h))
        if q and q.lower() not in f"{h.name} {vals} {h.comment or ''} {' '.join(h.tags or [])}".lower():
            continue
        if proxied is not None and bool(h.proxied) != proxied:
            continue
        if record_type and record_type.upper() not in {v["type"] for v in values_of(h)}:
            continue
        if tag and tag not in (h.tags or []):
            continue
        out.append(_out(h, sites.get(h.site_id) or by_host.get(h.name), ctx))
    return standard_success_response(
        data={"records": out, "total": len(rows), "gateway_addresses": sorted(ctx["gw_ips"]),
              "public_ips": ctx["public_ips"],
              "gateways": [{"id": g["id"], "name": g["name"], "status": g["status"], "public_ips": g["public_ips"],
                            "in_sync": g["in_sync"]} for g in ctx["gateways"]],
              "tags": sorted({t for h in rows for t in (h.tags or [])})},
        message="proxy records")


@waf_proxy_router.post("/hosts", status_code=201)
async def add_host(req: HostIn, request: Request, db: AsyncSession = Depends(get_async_db),
                   user: dict = Depends(verify_token)):
    """Adds a proxy record: A (IPv4), AAAA (IPv6) or CNAME origin, or several values
    at once. The name may be the zone apex (example.com) or a wildcard
    (*.example.com). When the name already exists the new values are added to it
    (several A/AAAA = several origins the gateway balances between). A proxied
    record creates or links the protected site with the baseline policy and its
    origin pool. Writes an audit entry and runs a DNS check. Raises 400 on an
    invalid name, value, scheme, ttl or certificate, or when the content is a
    gateway address, and 409 when a CNAME would be mixed with other values."""
    _editor(user)
    name = _host(req.name)
    vals = _vals_from(req.values, req.record_type, req.content)
    if req.origin_scheme not in ("http", "https"):
        raise HTTPException(400, "origin scheme must be http or https")
    if req.ttl not in TTLS:
        raise HTTPException(400, f"ttl must be one of {', '.join(TTLS)}")
    _gateway_loop(vals, await gateway_addresses(db), req.origin_scheme, req.origin_port)
    cert_id = await _check_cert(db, req.cert_id, name)
    h = (await db.execute(select(WafHosts).where(func.lower(WafHosts.name) == name))).scalars().first()
    merged = False
    old_urls: list[str] = []
    if h:
        old_urls = PX.origin_urls(values_of(h), h.origin_scheme, h.origin_port)
        try:
            all_vals = PX.normalize_values(values_of(h) + vals)
        except PX.ProxyError as e:
            raise HTTPException(409, f"{name} already exists — {e}")
        if all_vals == values_of(h):
            raise HTTPException(409, f"{name} already has {', '.join(v['content'] for v in vals)}")
        _set_values(h, all_vals)
        merged = True
    else:
        h = WafHosts(name=name, origin_port=req.origin_port, origin_scheme=req.origin_scheme, proxied=req.proxied,
                     ttl=req.ttl, tags=_tags(req.tags), comment=req.comment, created_by=_who(user), cert_id=cert_id)
        _set_values(h, vals)
        db.add(h)
        await db.flush()
    notes: list[str] = []
    site = None
    if h.proxied:
        site, notes = await _link_site(db, h, _who(user), old_urls)
    notes += _cname_warnings(vals)
    await audit(db, request, action="waf.host.add", actor=user, target_type="waf_host", target_id=name,
                detail={"proxied": h.proxied, "values": vals, "merged": merged}, commit=False)
    await db.commit()
    await dns_check(db, [h])
    await db.refresh(h)
    ctx = await _context(db)
    msg = (f"{name}: added {', '.join(v['content'] for v in vals)} — the gateway balances between "
           f"{len(values_of(h))} origins" if merged
           else f"{name} added" + (" and protected — gateways serve it on their next sync" if h.proxied else " as DNS only"))
    return standard_success_response(data={**_out(h, site, ctx), "notes": notes},
                                     message=msg + (f" ({'; '.join(notes)})" if notes else ""))


@waf_proxy_router.patch("/hosts/{hid}")
async def patch_host(hid: int, req: HostPatch, request: Request, db: AsyncSession = Depends(get_async_db),
                     user: dict = Depends(verify_token)):
    """Edits a proxy record. values replaces all of the name's values (or
    record_type/content the first one). Turning proxied on creates or links the
    protected site; while proxied, the site's hostname, origin pool and SNI follow
    the record (renaming the record renames the site). Turning it off (DNS only)
    stops the gateways serving it and keeps its policy. cert_id pins a certificate
    (0 = automatic). Writes an audit entry and re-runs the DNS check. Raises 404 for
    an unknown record, 400 on invalid values and 409 on a duplicate name."""
    _editor(user)
    h = (await db.execute(select(WafHosts).where(WafHosts.id == hid))).scalars().first()
    if not h:
        raise HTTPException(404, "record not found")
    old_name = h.name
    old_urls = PX.origin_urls(values_of(h), h.origin_scheme, h.origin_port)
    changes: dict = {}
    if req.name is not None and _host(req.name) != h.name:
        new = _host(req.name)
        if (await db.execute(select(WafHosts).where(func.lower(WafHosts.name) == new, WafHosts.id != h.id))).scalars().first():
            raise HTTPException(409, f"a record for {new} already exists")
        changes["name"] = new
    if req.values is not None or req.record_type is not None or req.content is not None:
        if req.values is not None:
            vals = _vals_from(req.values, None, None)
        else:
            try:
                first = PX.normalize_value((req.record_type or h.record_type), req.content if req.content is not None else h.content)
                vals = PX.normalize_values([first] + (h.extra_values or []))
            except PX.ProxyError as e:
                raise HTTPException(400, str(e))
        _gateway_loop(vals, await gateway_addresses(db), req.origin_scheme or h.origin_scheme,
                      h.origin_port if req.origin_port is None else (req.origin_port or None))
        changes["values"] = vals
    if req.origin_scheme is not None:
        if req.origin_scheme not in ("http", "https"):
            raise HTTPException(400, "origin scheme must be http or https")
        changes["origin_scheme"] = req.origin_scheme
    if req.origin_port is not None:
        changes["origin_port"] = req.origin_port or None
    if req.ttl is not None:
        if req.ttl not in TTLS:
            raise HTTPException(400, f"ttl must be one of {', '.join(TTLS)}")
        changes["ttl"] = req.ttl
    if req.tags is not None:
        changes["tags"] = _tags(req.tags)
    if req.comment is not None:
        changes["comment"] = req.comment
    if req.proxied is not None:
        changes["proxied"] = req.proxied
    if req.cert_id is not None:
        changes["cert_id"] = await _check_cert(db, req.cert_id, changes.get("name", h.name))
    for k, v in changes.items():
        if k == "values":
            _set_values(h, v)
        else:
            setattr(h, k, v)
    notes: list[str] = []
    site = await _site_of(db, h) if not h.site_id else await db.get(WafSites, h.site_id)
    if h.proxied:
        site, notes = await _link_site(db, h, _who(user), old_urls, old_name if "name" in changes else None)
    elif site and "name" in changes:
        # keep the (not served) site's hostname in step so it is never served under the old name
        other = (await db.execute(select(WafSites).where(func.lower(WafSites.hostname) == h.name,
                                                         WafSites.id != site.id))).scalars().first()
        if other:
            raise HTTPException(409, f"another protected site already uses {h.name}")
        site.hostname = h.name
        if site.name == old_name:
            site.name = h.name
    if "values" in changes:
        notes += _cname_warnings(changes["values"])
    await audit(db, request, action="waf.host.update", actor=user, target_type="waf_host", target_id=h.name,
                detail={k: v for k, v in changes.items()}, commit=False)
    await db.commit()
    await dns_check(db, [h])
    await db.refresh(h)
    if site:
        await db.refresh(site)
    ctx = await _context(db)
    msg = ("now proxied through the WAF — point its public DNS at a gateway address" if changes.get("proxied") is True
           else "set to DNS only — the gateways stop serving it on their next sync (its policy is kept)"
           if changes.get("proxied") is False else "record updated")
    return standard_success_response(data={**_out(h, site, ctx), "notes": notes},
                                     message=f"{h.name}: {msg}" + (f" ({'; '.join(notes)})" if notes else ""))


@waf_proxy_router.delete("/hosts/{hid}")
async def delete_host(hid: int, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_token)):
    """Removes a proxy record and the protected site linked to it (policy, routing
    and its redirect rules; certificates stay in the library and attack history is
    kept), so the gateways stop serving the name on their next sync. Writes an
    audit entry. Raises 404 when the record is unknown."""
    _editor(user)
    h = (await db.execute(select(WafHosts).where(WafHosts.id == hid))).scalars().first()
    if not h:
        raise HTTPException(404, "record not found")
    name = h.name
    site = await _site_of(db, h)
    removed = await remove_site(db, site.id) if site else None
    await db.execute(delete(WafHosts).where(WafHosts.id == hid))
    await audit(db, request, action="waf.host.delete", actor=user, target_type="waf_host", target_id=name,
                detail={"site_removed": bool(removed)}, commit=False)
    await db.commit()
    return standard_success_response(data={"id": hid, "name": name, "site_removed": bool(removed)},
                                     message=f"{name} removed" + (" — the gateways stop serving it on their next sync"
                                                                  if removed else ""))


@waf_proxy_router.get("/hosts/{hid}/certificates")
async def host_certificates(hid: int, db: AsyncSession = Depends(get_async_db)):
    """Certificates that cover the record's name and can be pinned on it, with the
    one the gateway currently uses (pinned, the site's own, or the best match from
    the library). Raises 404 when the record is unknown."""
    from waf_engine import certs as C
    h = await db.get(WafHosts, hid)
    if not h:
        raise HTTPException(404, "record not found")
    site = await _site_of(db, h)
    ctx = await _context(db)
    cur, how = _cert_for(ctx, h, site)
    now = datetime.now(timezone.utc)
    sites = {s.id: s.hostname for s in (await db.execute(select(WafSites))).scalars().all()}
    cands = [{"id": c.id, "name": c.name, "domains": c.domains or [], "status": c.status, "source": c.source,
              "site": sites.get(c.site_id), "not_after": c.not_after.isoformat() if c.not_after else None,
              "days_left": (c.not_after - now).days if c.not_after else None,
              "usable": bool(c.cert_pem and c.key_enc and (not c.not_after or c.not_after > now))}
             for c in ctx["certs"] if c.cert_pem and C.covers(c.domains or [], h.name)]
    return standard_success_response(data={"current": {"id": cur.id, "name": cur.name, "how": how} if cur else None,
                                           "pinned_id": h.cert_id, "tls": bool(site.tls) if site else None,
                                           "candidates": cands}, message="certificates")


@waf_proxy_router.post("/hosts/dns-check")
async def hosts_dns_check(db: AsyncSession = Depends(get_async_db)):
    """Resolves every proxy record (a wildcard through one label below it), compares
    the answers with the gateway addresses and origins, stores each record's
    dns_status (ok, partial, bypass, elsewhere, unresolved, dns_only, no_gateway) and
    answer, and returns the summary counts with the updated records."""
    hosts = (await db.execute(select(WafHosts).order_by(WafHosts.name))).scalars().all()
    res = await dns_check(db, hosts)
    ctx = await _context(db)
    sites = {s.id: s for s in (await db.execute(select(WafSites))).scalars().all()}
    out = []
    for h in hosts:
        await db.refresh(h)
        out.append(_out(h, sites.get(h.site_id), ctx))
    return standard_success_response(data={**res, "records": out}, message=f"checked {len(hosts)} record(s)")


@waf_proxy_router.get("/hosts/export")
async def export_hosts(fmt: str = Query("csv", pattern="^(csv|bind)$"), db: AsyncSession = Depends(get_async_db)):
    """Exports every proxy record as CSV (default; one row per value) or, with
    fmt=bind, a BIND zone file of the ORIGIN values (proxied hostnames must point at
    the gateway in public DNS, not at these)."""
    rows = (await db.execute(select(WafHosts).order_by(WafHosts.name))).scalars().all()
    if fmt == "bind":
        lines = [f";; RADIS proxy records export — {datetime.now(timezone.utc).isoformat()}",
                 ";; Values are the ORIGINS. Proxied hostnames must point at your WAF gateway in public DNS."]
        for h in rows:
            ttl = "300" if h.ttl == "auto" else h.ttl
            for v in values_of(h):
                lines.append(f"{h.name}.\t{ttl}\tIN\t{v['type']}\t{v['content']}{'.' if v['type'] == 'CNAME' else ''}"
                             f"\t; {'proxied' if h.proxied else 'dns only'}" + (f" {h.comment}" if h.comment else ""))
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain",
                                 headers={"Content-Disposition": "attachment; filename=guardlynx-proxy.zone"})
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["name", "type", "content", "origin_scheme", "origin_port", "proxied", "ttl", "tags", "comment"])
    for h in rows:
        for v in values_of(h):
            w.writerow([h.name, v["type"], v["content"], h.origin_scheme, h.origin_port or "",
                        "true" if h.proxied else "false", h.ttl, " ".join(h.tags or []), h.comment or ""])
    return PlainTextResponse(buf.getvalue(), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=guardlynx-proxy.csv"})


class ImportIn(BaseModel):
    text: str = Field(min_length=1, max_length=2_000_000)
    apply: bool = False
    proxied_default: bool = False
    zone: Optional[str] = Field(None, max_length=255, description="zone for '@' and relative names when the file has no $ORIGIN")


def parse_import(text: str, proxied_default: bool, zone: Optional[str] = None) -> tuple[list[dict], list[str]]:
    """Accepts the CSV export or a BIND zone file. Returns (records, errors)."""
    return PX.parse_zone(text, zone, proxied_default)


async def plan_import(db: AsyncSession, recs: list[dict], errs: list[str]) -> list[dict]:
    """add / update / skip per name. Values that are gateway addresses are not
    origins (the zone already points at the WAF): they are dropped, and a name left
    with no origin is skipped with a reason."""
    gw = await gateway_addresses(db)
    existing = {h.name: h for h in (await db.execute(select(WafHosts))).scalars().all()}
    plan = []
    for r in recs:
        vals = [v for v in r["values"] if v["content"] not in gw]
        dropped = [v["content"] for v in r["values"] if v["content"] in gw]
        h = existing.get(r["name"])
        item = {**r, "values": vals, "record_type": (vals or r["values"])[0]["type"],
                "content": ", ".join(v["content"] for v in vals) or ", ".join(dropped)}
        if not vals:
            if h:
                item["action"] = "keep"
                item["note"] = f"already points at the gateway ({', '.join(dropped)}) — origin {', '.join(v['content'] for v in values_of(h))} kept"
            else:
                item["action"] = "skip"
                item["note"] = (f"points at the gateway ({', '.join(dropped)}) — the origin is unknown; add it by hand")
                errs.append(f"{r['name']}: {item['note']}")
        else:
            item["action"] = "update" if h else "add"
            if dropped:
                item["note"] = f"gateway address {', '.join(dropped)} ignored"
            if h and vals == values_of(h) and (r["proxied"] or not h.proxied) == bool(h.proxied):
                item["action"] = "unchanged"
        plan.append(item)
    return plan


async def apply_import(db: AsyncSession, plan: list[dict], who: str) -> tuple[int, int, list[str]]:
    existing = {h.name: h for h in (await db.execute(select(WafHosts))).scalars().all()}
    added = updated = 0
    notes: list[str] = []
    for r in plan:
        if r["action"] not in ("add", "update"):
            continue
        h = existing.get(r["name"])
        old_urls: list[str] = []
        if h:
            old_urls = PX.origin_urls(values_of(h), h.origin_scheme, h.origin_port)
            _set_values(h, r["values"])
            if r.get("origin_port") is not None:
                h.origin_port = r["origin_port"]
            if r.get("origin_scheme") and r["origin_scheme"] != "http":
                h.origin_scheme = r["origin_scheme"]
            h.ttl = r["ttl"]
            h.tags = _tags(list(h.tags or []) + r["tags"])
            h.proxied = bool(r["proxied"] or h.proxied)
            updated += 1
        else:
            h = WafHosts(name=r["name"], origin_scheme=r.get("origin_scheme") or "http", origin_port=r.get("origin_port"),
                         proxied=r["proxied"], ttl=r["ttl"], tags=_tags(r["tags"]), comment=r.get("comment"),
                         created_by=who)
            _set_values(h, r["values"])
            db.add(h)
            await db.flush()
            existing[h.name] = h
            added += 1
        if h.proxied:
            _, n = await _link_site(db, h, who, old_urls)
            notes += [f"{h.name}: {x}" for x in n if "baseline" not in x]
    return added, updated, notes


@waf_proxy_router.post("/hosts/import")
async def import_hosts(req: ImportIn, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """Parses a BIND zone file (as exported by registrars and Cloudflare, including
    cf-proxied tags, $ORIGIN/$TTL, '@', relative and wildcard names, multi-line SOA)
    or the CSV export into proxy records; several values for one name are merged.
    zone supplies the domain for '@' when the file has no $ORIGIN. Values that are
    gateway addresses are ignored (they are not origins). Without apply it returns a
    preview (add/update/keep/skip per name and parse problems); with apply=true it
    writes the records, links proxied ones to protected sites, writes an audit entry
    and runs a DNS check."""
    _editor(user)
    recs, errs = parse_import(req.text, req.proxied_default, req.zone)
    plan = await plan_import(db, recs, errs)
    counts = {a: sum(p["action"] == a for p in plan) for a in ("add", "update", "unchanged", "keep", "skip")}
    if not req.apply:
        return standard_success_response(data={"preview": plan, "errors": errs, "adds": counts["add"],
                                               "updates": counts["update"], "counts": counts},
                                         message=f"{len(plan)} name(s) parsed, {len(errs)} problem(s)")
    added, updated, notes = await apply_import(db, plan, _who(user))
    await audit(db, request, action="waf.host.import", actor=user, target_type="waf_host", target_id="bulk",
                detail={"added": added, "updated": updated, "errors": len(errs)}, commit=False)
    await db.commit()
    hosts = (await db.execute(select(WafHosts).where(WafHosts.name.in_([p["name"] for p in plan])))).scalars().all()
    await dns_check(db, hosts)
    return standard_success_response(data={"added": added, "updated": updated, "errors": errs, "notes": notes},
                                     message=f"imported: {added} added, {updated} updated")


# ── redirect rules ───────────────────────────────────────────────────────
class RedirectIn(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    site_id: Optional[int] = None
    match_type: str = "wildcard"
    request_url: Optional[str] = None
    conditions: list[dict] = Field(default_factory=list)
    joiner: str = "and"
    target_url: str = Field(min_length=1, max_length=2048)
    status_code: int = 301
    preserve_query: bool = False
    enabled: bool = True
    deploy: bool = False          # true = deploy at once, false = save as draft


class RedirectPatch(BaseModel):
    name: Optional[str] = None
    site_id: Optional[int] = None
    match_type: Optional[str] = None
    request_url: Optional[str] = None
    conditions: Optional[list[dict]] = None
    joiner: Optional[str] = None
    target_url: Optional[str] = None
    status_code: Optional[int] = None
    preserve_query: Optional[bool] = None
    enabled: Optional[bool] = None


def _rd_out(r: WafRedirects) -> dict:
    return {"id": r.id, "site_id": r.site_id, "name": r.name, "match_type": r.match_type, "request_url": r.request_url,
            "conditions": r.conditions or [], "joiner": r.joiner, "target_url": r.target_url,
            "status_code": r.status_code, "preserve_query": bool(r.preserve_query), "status": r.status,
            "enabled": bool(r.enabled), "position": r.position, "created_by": r.created_by, "updated_by": r.updated_by,
            "updated_at": r.updated_at.isoformat() if r.updated_at else None}


def _rd_dict(r: WafRedirects) -> dict:
    return {"id": r.id, "name": r.name, "match_type": r.match_type, "request_url": r.request_url,
            "conditions": r.conditions or [], "joiner": r.joiner or "and", "target_url": r.target_url,
            "status_code": r.status_code, "preserve_query": bool(r.preserve_query)}


async def deployed_redirects(db: AsyncSession, site_id: int) -> list[dict]:
    """Rules the gateway must enforce for a site, in order: site-specific and global."""
    rows = (await db.execute(select(WafRedirects).where(
        WafRedirects.status == "deployed", WafRedirects.enabled.is_(True),
        (WafRedirects.site_id == site_id) | (WafRedirects.site_id.is_(None)))
        .order_by(WafRedirects.position, WafRedirects.id))).scalars().all()
    out = []
    for r in rows:
        try:
            out.append(RD.validate(_rd_dict(r)))
        except RD.RedirectError:
            continue
    return out


@waf_proxy_router.get("/redirects")
async def list_redirects(site_id: Optional[int] = Query(None), db: AsyncSession = Depends(get_async_db)):
    """Lists redirect rules in evaluation order with the hostname each applies to and
    site_served (false when that host is DNS only or its site was deleted, so the
    gateways never apply the rule); site_id narrows the list to that site's rules
    plus the global ones."""
    stmt = select(WafRedirects).order_by(WafRedirects.position, WafRedirects.id)
    rows = (await db.execute(stmt)).scalars().all()
    if site_id is not None:
        rows = [r for r in rows if r.site_id in (site_id, None)]
    sites = {s.id: s for s in (await db.execute(select(WafSites))).scalars().all()}
    dns_only = {h.name for h in (await db.execute(select(WafHosts).where(WafHosts.proxied.is_(False)))).scalars().all()}

    def where(r):
        if r.site_id is None:
            return {"site": "all proxied hosts", "site_served": True}
        s = sites.get(r.site_id)
        if not s:
            return {"site": "(deleted site — this rule never fires)", "site_served": False}
        return {"site": s.hostname, "site_served": s.hostname not in dns_only}
    return standard_success_response(data=[{**_rd_out(r), **where(r)} for r in rows], message="redirect rules")


@waf_proxy_router.get("/redirects/templates")
async def redirect_templates(db: AsyncSession = Depends(get_async_db)):
    """Returns three ready-made redirect rule templates (HTTP to HTTPS, WWW to root,
    move to another domain) filled in with the first protected site's hostname."""
    sites = (await db.execute(select(WafSites).order_by(WafSites.hostname))).scalars().all()
    h = next((s.hostname for s in sites if not s.hostname.startswith("*.")), "example.com")
    root = h[4:] if h.startswith("www.") else h
    return standard_success_response(data=[
        {"key": "https", "title": "Redirect from HTTP to HTTPS",
         "description": "Always redirect HTTP requests to HTTPS based on hostname.",
         "rule": {"name": "HTTP to HTTPS", "match_type": "expression",
                  "conditions": [{"field": "scheme", "op": "eq", "value": "http"}], "joiner": "and",
                  "target_url": f"https://{h}/", "status_code": 301, "preserve_query": True}},
        {"key": "www", "title": "Redirect from WWW to root",
         "description": "Always redirect requests from the WWW subdomain to the root (apex) domain.",
         "rule": {"name": "WWW to root", "match_type": "wildcard", "request_url": f"*://www.{root}/*",
                  "target_url": f"https://{root}/${{2}}", "status_code": 301, "preserve_query": True}},
        {"key": "domain", "title": "Redirect to a different domain",
         "description": "Redirect all requests to a different hostname using HTTPS, keeping the original path and query string.",
         "rule": {"name": "Move to new domain", "match_type": "wildcard", "request_url": f"*://{h}/*",
                  "target_url": "https://new-domain.example/${2}", "status_code": 301, "preserve_query": True}},
    ], message="templates")


async def _validated(req) -> dict:
    try:
        return RD.validate(req.model_dump(exclude_none=True) if hasattr(req, "model_dump") else dict(req))
    except RD.RedirectError as e:
        raise HTTPException(400, str(e))


@waf_proxy_router.post("/redirects", status_code=201)
async def add_redirect(req: RedirectIn, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """Creates a redirect rule after validating it, appended last in evaluation order
    and saved as a draft unless deploy=true. Writes an audit entry. Raises 400 on an
    invalid rule and 404 when site_id is unknown."""
    _editor(user)
    clean = await _validated(req)
    if req.site_id is not None and not (await db.execute(select(WafSites).where(WafSites.id == req.site_id))).scalars().first():
        raise HTTPException(404, "site not found")
    pos = (await db.execute(select(func.coalesce(func.max(WafRedirects.position), 0)))).scalar() + 10
    r = WafRedirects(site_id=req.site_id, name=clean["name"], match_type=clean["match_type"], request_url=clean["request_url"],
                     conditions=clean["conditions"], joiner=clean["joiner"], target_url=clean["target_url"],
                     status_code=clean["status_code"], preserve_query=clean["preserve_query"],
                     status="deployed" if req.deploy else "draft", enabled=req.enabled, position=pos,
                     created_by=_who(user), updated_by=_who(user))
    db.add(r)
    await audit(db, request, action="waf.redirect.add", actor=user, target_type="waf_redirect", target_id=clean["name"],
                detail={"deploy": req.deploy}, commit=False)
    await db.commit()
    await db.refresh(r)
    return standard_success_response(data=_rd_out(r), message=(f"'{r.name}' deployed — gateways apply it on their next sync (~10 s)"
                                                               if req.deploy else f"'{r.name}' saved as a draft"))


@waf_proxy_router.patch("/redirects/{rid}")
async def patch_redirect(rid: int, req: RedirectPatch, request: Request, db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_token)):
    """Updates a redirect rule's fields, re-validating the merged rule, and can change
    its enabled flag or site. Writes an audit entry. Raises 404 when the rule is
    unknown and 400 when the result is invalid."""
    _editor(user)
    r = (await db.execute(select(WafRedirects).where(WafRedirects.id == rid))).scalars().first()
    if not r:
        raise HTTPException(404, "redirect rule not found")
    merged = {**_rd_dict(r), **{k: v for k, v in req.model_dump().items() if v is not None and k not in ("enabled", "site_id")}}
    clean = await _validated(merged)
    for k in ("name", "match_type", "request_url", "conditions", "joiner", "target_url", "status_code", "preserve_query"):
        setattr(r, k, clean[k])
    if req.enabled is not None:
        r.enabled = req.enabled
    if req.site_id is not None:
        r.site_id = req.site_id or None
    r.updated_by = _who(user)
    await audit(db, request, action="waf.redirect.update", actor=user, target_type="waf_redirect", target_id=r.name, commit=False)
    await db.commit()
    await db.refresh(r)
    return standard_success_response(data=_rd_out(r), message=f"'{r.name}' updated" + (" — live on the gateways after their next sync" if r.status == "deployed" else " (draft)"))


@waf_proxy_router.post("/redirects/{rid}/deploy")
async def deploy_redirect(rid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Puts a draft redirect rule live so gateways apply it on their next sync; the rule
    is validated first. Writes an audit entry. Raises 404 for an unknown rule and 400
    for an invalid one."""
    _editor(user)
    r = (await db.execute(select(WafRedirects).where(WafRedirects.id == rid))).scalars().first()
    if not r:
        raise HTTPException(404, "redirect rule not found")
    await _validated(_rd_dict(r))
    r.status = "deployed"; r.updated_by = _who(user)
    await audit(db, request, action="waf.redirect.deploy", actor=user, target_type="waf_redirect", target_id=r.name, commit=False)
    await db.commit()
    await db.refresh(r)
    return standard_success_response(data=_rd_out(r), message=f"'{r.name}' deployed — gateways apply it on their next sync (~10 s)")


@waf_proxy_router.post("/redirects/{rid}/undeploy")
async def undeploy_redirect(rid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns a deployed redirect rule to draft so gateways drop it on their next sync.
    Writes an audit entry. Raises 404 when the rule is unknown."""
    _editor(user)
    r = (await db.execute(select(WafRedirects).where(WafRedirects.id == rid))).scalars().first()
    if not r:
        raise HTTPException(404, "redirect rule not found")
    r.status = "draft"; r.updated_by = _who(user)
    await audit(db, request, action="waf.redirect.undeploy", actor=user, target_type="waf_redirect", target_id=r.name, commit=False)
    await db.commit()
    await db.refresh(r)
    return standard_success_response(data=_rd_out(r), message=f"'{r.name}' is a draft again — gateways drop it on their next sync")


@waf_proxy_router.delete("/redirects/{rid}")
async def delete_redirect(rid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Deletes a redirect rule and writes an audit entry. Raises 404 when the rule is
    unknown."""
    _editor(user)
    r = (await db.execute(select(WafRedirects).where(WafRedirects.id == rid))).scalars().first()
    if not r:
        raise HTTPException(404, "redirect rule not found")
    name = r.name
    await db.delete(r)
    await audit(db, request, action="waf.redirect.delete", actor=user, target_type="waf_redirect", target_id=name, commit=False)
    await db.commit()
    return standard_success_response(data={"id": rid}, message=f"'{name}' deleted")


class ReorderIn(BaseModel):
    ids: list[int]


@waf_proxy_router.post("/redirects/reorder")
async def reorder_redirects(req: ReorderIn, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Sets the evaluation order of redirect rules from the given id list (positions 10,
    20, ...); ids not found are ignored. Returns every rule in its new order."""
    _editor(user)
    rows = {r.id: r for r in (await db.execute(select(WafRedirects))).scalars().all()}
    for i, rid in enumerate(req.ids):
        if rid in rows:
            rows[rid].position = (i + 1) * 10
    await db.commit()
    for r in rows.values():
        await db.refresh(r)
    return standard_success_response(data=[_rd_out(r) for r in sorted(rows.values(), key=lambda x: (x.position, x.id))],
                                     message="order saved")


class RedirectTest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    method: str = "GET"
    ip: Optional[str] = None
    country: Optional[str] = None
    user_agent: Optional[str] = None
    include_drafts: bool = False
    draft: Optional[dict] = None        # an unsaved rule from the editor, tested first


@waf_proxy_router.post("/redirects/test")
async def test_redirect(req: RedirectTest, db: AsyncSession = Depends(get_async_db)):
    """Evaluates the deployed, enabled redirect rules (plus drafts when
    include_drafts=true and an unsaved draft rule when given) against a sample
    request and reports which rule fires and the resulting status and location.
    Raises 400 on an invalid URL or rule."""
    from urllib.parse import urlsplit
    try:
        host = (urlsplit(req.url).hostname or "").lower()
    except ValueError:
        raise HTTPException(400, "enter a full URL")
    site = (await db.execute(select(WafSites).where(WafSites.hostname == host))).scalars().first()
    if site is None and "." in host:            # served by a wildcard host (*.example.com)?
        site = (await db.execute(select(WafSites).where(WafSites.hostname == "*." + host.split(".", 1)[1]))).scalars().first()
    stmt = select(WafRedirects).where(WafRedirects.enabled.is_(True)).order_by(WafRedirects.position, WafRedirects.id)
    if not req.include_drafts:
        stmt = stmt.where(WafRedirects.status == "deployed")
    rows = [r for r in (await db.execute(stmt)).scalars().all() if r.site_id is None or (site and r.site_id == site.id)]
    rules = []
    if req.draft:
        try:
            rules.append({**RD.validate({"name": "(this rule)", **req.draft}), "id": None})
        except RD.RedirectError as e:
            raise HTTPException(400, f"the rule being edited is not valid: {e}")
    for r in rows:
        try:
            rules.append(RD.validate(_rd_dict(r)))
        except RD.RedirectError:
            continue
    try:
        res = RD.evaluate(rules, {"url": req.url, "method": req.method, "ip": req.ip, "country": req.country, "user_agent": req.user_agent})
    except RD.RedirectError as e:
        raise HTTPException(400, str(e))
    return standard_success_response(data={**res, "site": site.hostname if site else None,
                                           "note": None if site else "this hostname is not a proxied host — only global rules apply"},
                                     message=(f"→ {res['status_code']} {res['location']}" if res.get("matched") else "no redirect rule matches"))
