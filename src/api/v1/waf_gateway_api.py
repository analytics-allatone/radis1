"""WAF gateways — registration (console) and the gateway-facing link.

Console (JWT, admin):
    GET    /waf/gateways                      list with live status, node health, HA group, update state
    POST   /waf/gateways                      register → token shown once
    POST   /waf/gateways/{id}/rotate          new token (old one stops working)
    PATCH  /waf/gateways/{id}                 rename / public IPs / HA group
    DELETE /waf/gateways/{id}
    GET    /waf/gateway/preview               the configuration the gateways will run (keys redacted)
    GET    /waf/gateway/package               the gateway package (tar.gz) for a new or updated node
    GET    /waf/gateways/{id}/logs/tail       v9.0: live tail of one gateway's log entries (after_id cursor)

Gateway (X-Gateway-Token header, no user session):
    GET    /waf-gateway/bundle?have=<ver>     304 when unchanged, else {version, files, warnings}
                                              (v9.0: records the bundle's manifest as served_manifest)
    POST   /waf-gateway/status                applied version / sync result / geo DB / HA role / stats
                                              (v9.0: serving — what the node's nginx runs — and connectivity)
    POST   /waf-gateway/events                detections → waf_events (feeds every WAF view)
    POST   /waf-gateway/logs                  error-log lines, sync results, container output and
                                              outage records → waf_gateway_logs
    POST   /waf-gateway/rollups               per-minute traffic rollups → waf_traffic_rollups
    GET    /waf-gateway/package               the current gateway package (update-gateway.sh)

High availability (v8.8): gateways in the same group (waf_gateway_groups) receive the same
bundle — a v8.8 node asks for a node-independent bundle (node=1), so every node of a group
runs a byte-identical configuration and the console can compare them.
"""
from __future__ import annotations

import hashlib
import io
import ipaddress
import os
import re
import secrets
import tarfile
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from db.db import get_async_db
from models.response_model import BlockedIps
from models.waf_model import (WafSites, WafRules, WafPools, WafRoutes, WafCertificates, WafEvents,
                              WafGateways, AcmeChallenges)
from models.waf_gateway_model import WafGatewayGroups, WafGatewayLogs, WafTrafficRollups, WafBackendGroups, WafNodeMetrics
from schemas.v1.standard_schema import standard_success_response
from utils.crypto import decrypt
from waf_engine import routing as R
from waf_engine import extra_rules as XR
from waf_engine.gateway_render import (render, FAMILY_CATEGORY, RenderError, validate_custom_pattern,
                                      validate_path_glob)

waf_gateways_router = APIRouter(prefix="/waf")
waf_gateway_link_router = APIRouter(prefix="/waf-gateway")

ONLINE_SECONDS = 90
_COUNTRY = re.compile(r"^[A-Z]{2}$")


def _now():
    return datetime.now(timezone.utc)


def _sha(t: str) -> str:
    return hashlib.sha256(t.encode()).hexdigest()


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can manage WAF gateways")


def _iso(d):
    return d.isoformat() if d else None


def is_info(w) -> bool:
    """Bundle "warnings" that start with "info:" are informational (who built the bundle …)."""
    return str(w).lower().startswith("info:")


# ── gateway package (update-gateway.sh, "update available") ─────────────────
def gateway_dir() -> Optional[str]:
    """The gateway/ folder shipped with this RADIS build (repo checkout or /app/gateway)."""
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # src/
    for d in (os.environ.get("WAF_GATEWAY_PACKAGE_DIR"), os.path.join(os.path.dirname(here), "gateway"),
              "/app/gateway"):
        if d and os.path.isfile(os.path.join(d, "agent.py")) and os.path.isfile(os.path.join(d, "Dockerfile")):
            return d
    return None


_PKG: dict = {"mtime": None, "version": None}


def package_version() -> Optional[str]:
    """AGENT_VERSION of the gateway package this server ships (cached by file mtime)."""
    d = gateway_dir()
    if not d:
        return None
    f = os.path.join(d, "agent.py")
    m = os.path.getmtime(f)
    if _PKG["mtime"] != m:
        txt = open(f, encoding="utf-8", errors="replace").read(20000)
        mm = re.search(r'^AGENT_VERSION\s*=\s*"([0-9][0-9A-Za-z.\-]*)"', txt, re.M)
        _PKG.update(mtime=m, version=mm.group(1) if mm else None)
    return _PKG["version"]


def version_tuple(v: Optional[str]) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4]) or (0,)


def update_available(agent_version: Optional[str], latest: Optional[str]) -> bool:
    """True when the node runs an older gateway than this server ships (a node that
    reports no version predates v8.8 and is always behind)."""
    if not latest:
        return False
    return version_tuple(agent_version) < version_tuple(latest)


def package_tar() -> bytes:
    """gateway/ as tar.gz (top folder "gateway/"); GeoIP databases and caches excluded."""
    d = gateway_dir()
    if not d:
        raise HTTPException(404, "the gateway package is not part of this installation (gateway/ folder missing)")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for root, dirs, files in os.walk(d):
            dirs[:] = sorted(x for x in dirs if x not in ("__pycache__", ".git", "tests", "node_modules"))
            for n in sorted(files):
                if n.endswith((".mmdb", ".pyc", ".tar.gz", ".zip")):
                    continue
                full = os.path.join(root, n)
                arc = os.path.join("gateway", os.path.relpath(full, d))
                ti = tar.gettarinfo(full, arc)
                ti.uid = ti.gid = 0
                ti.uname = ti.gname = "root"
                ti.mode = 0o755 if n.endswith(".sh") or n == "agent.py" else 0o644
                with open(full, "rb") as fh:
                    tar.addfile(ti, fh)
    return buf.getvalue()


def _sync_state(g: WafGateways, live: bool) -> str:
    if not g.applied_version and not g.last_sync_result:
        return "unknown"
    if (g.sync_failures or 0) > 0 or g.status == "error":
        return "failing"
    if g.served_version and g.applied_version != g.served_version:
        return "behind"
    return "in_sync" if live else "unknown"


def _gw_out(g: WafGateways, latest: Optional[str] = None, groups: Optional[dict] = None,
            geo_needed: bool = False) -> dict:
    live = bool(g.last_seen and (_now() - g.last_seen).total_seconds() < ONLINE_SECONDS)
    status = g.status if live or g.status == "pending" else "offline"
    geo = g.geo or {}
    geo_loaded = bool(geo.get("loaded")) if g.geo is not None else bool(g.geoip)
    grp = (groups or {}).get(g.group_id)
    return {"id": g.id, "name": g.name, "status": status, "applied_version": g.applied_version,
            "last_error": g.last_error, "last_error_at": _iso(g.last_error_at),
            "last_seen": _iso(g.last_seen),
            "served_version": g.served_version, "served_at": _iso(g.served_at), "applied_at": _iso(g.applied_at),
            "in_sync": bool(g.applied_version) and g.applied_version == g.served_version,
            "sync_state": _sync_state(g, live), "last_sync_at": _iso(g.last_sync_at),
            "last_sync_result": g.last_sync_result, "sync_failures": g.sync_failures or 0,
            "remote_ip": g.remote_ip, "public_ips": g.public_ips or [], "nginx_version": g.nginx_version, "geoip": geo_loaded,
            "geo": geo or None,
            "geo_warning": ("geo blocking is configured but this gateway has no GeoIP database loaded — "
                            "countries are not enforced here" + (f" ({geo.get('error')})" if geo.get("error") else ""))
            if geo_needed and not geo_loaded and g.status != "pending" else None,
            "agent_version": g.agent_version, "latest_version": latest,
            "update_available": update_available(g.agent_version, latest) if g.status != "pending" else False,
            "group_id": g.group_id, "group_name": grp.name if grp else None,
            "node": g.node or {}, "logs_received": g.logs_received or 0,
            "bundle_warnings": g.bundle_warnings or [],
            "events_received": g.events_received or 0, "stats": g.stats or {},
            "token_hint": g.token_hint, "created_by": g.created_by,
            "created_at": _iso(g.created_at),
            # v9.0 deployment truth: what RADIS last handed this node vs what its nginx runs
            "served_manifest": g.served_manifest, "served_manifest_version": g.served_manifest_version,
            "serving": g.serving, "serving_version": g.serving_version, "serving_at": _iso(g.serving_at),
            # v9.0: last outage between the node and RADIS (diagnosis + fix), outages in 24 h
            "connectivity": g.connectivity or None}


MANIFEST_KEYS = ("site_id", "hostname", "served", "reason", "https", "certificate")


def manifest_for_node(manifest: list) -> list:
    """The bundle manifest as stored in WafGateways.served_manifest: per site
    site_id, hostname, served, reason, https, certificate (origins left out)."""
    return [{k: m.get(k) for k in MANIFEST_KEYS} for m in manifest or [] if isinstance(m, dict)]


def serving_items(items) -> list:
    """`serving` from a node → [{"site_id", "hostname", "https"}] (bounded, typed)."""
    out = []
    for it in (items or [])[:2000]:
        if not isinstance(it, dict):
            continue
        try:
            sid = int(it["site_id"]) if it.get("site_id") is not None else None
        except (TypeError, ValueError):
            sid = None
        host = str(it.get("hostname") or "").strip().lower()[:255]
        if sid is None and not host:
            continue
        out.append({"site_id": sid, "hostname": host, "https": bool(it.get("https"))})
    return out


OUTAGE_KEYS = ("from", "to", "duration_s", "attempts", "errors", "cause", "last_error", "url", "diagnosis", "fix")


def connectivity_state(c: dict, prev: Optional[dict], now: datetime) -> dict:
    """`connectivity` from a node → what WafGateways.connectivity keeps: last_outage (kept
    from before when the node sends none), outages_24h, current_failure_s, current."""
    def _int(v):
        try:
            return max(0, min(int(v), 10 ** 9))
        except (TypeError, ValueError):
            return 0
    lo = c.get("last_outage")
    if isinstance(lo, dict) and lo.get("to"):
        last = _small(lo, OUTAGE_KEYS, max_len=1500)
    else:
        last = dict((prev or {}).get("last_outage") or {}) or None
    if last and isinstance(last.get("errors"), dict):
        last["errors"] = {str(k)[:16]: _int(v) for k, v in list(last["errors"].items())[:12]}
    cur = c.get("current")
    return {"last_outage": last, "outages_24h": _int(c.get("outages_24h")),
            "current_failure_s": _int(c.get("current_failure_s")),
            "current": _small(cur, ("from", "attempts", "errors", "cause", "last_error"), max_len=500) if isinstance(cur, dict) else None,
            "reported_at": now.isoformat()}


async def geo_rules_configured(db: AsyncSession, site_ids: Optional[list] = None) -> bool:
    """True when an enabled geo-block rule with countries exists (for the given sites)."""
    q = select(WafRules).where(WafRules.kind == "geo_block", WafRules.enabled.is_(True))
    for r in (await db.execute(q)).scalars().all():
        if site_ids is not None and r.site_id not in site_ids:
            continue
        if r.action != "off" and ((r.config or {}).get("countries") or []):
            return True
    return False


# ── bundle ───────────────────────────────────────────────────────────────
def _cidrs(values, warn: list, where: str) -> list[str]:
    out = []
    for v in values or []:
        try:
            out.append(str(ipaddress.ip_network(str(v).strip(), strict=False)))
        except ValueError:
            warn.append(f"{where}: skipped invalid address '{v}'")
    return out


def _clean_rule(r: WafRules, warn: list, host: str) -> Optional[dict]:
    cfg = dict(r.config or {})
    d = {"kind": r.kind, "name": r.name, "action": r.action if r.action in ("block", "alert", "challenge", "off") else "alert",
         "enabled": bool(r.enabled), "config": {}}
    if r.kind == "rate_limit":
        try:
            req, per = int(cfg.get("requests") or 100), int(cfg.get("per_seconds") or 60)
        except (TypeError, ValueError):
            warn.append(f"{host}: rate limit has non-numeric values — skipped"); return None
        path = str(cfg.get("path") or "/*")
        try:
            validate_path_glob(path)
        except ValueError as e:
            warn.append(f"{host}: rate-limit path '{path}' skipped — {e}"); return None
        d["config"] = {"requests": max(1, min(req, 100000)), "per_seconds": max(1, min(per, 86400)), "path": path}
    elif r.kind == "geo_block":
        d["config"] = {"countries": [c.upper() for c in cfg.get("countries") or [] if _COUNTRY.match(str(c).upper())]}
    elif r.kind == "ip_acl":
        d["config"] = {"allow": _cidrs(cfg.get("allow"), warn, host), "deny": _cidrs(cfg.get("deny"), warn, host)}
    elif r.kind == "custom":
        pat = str(cfg.get("pattern") or "").strip()
        try:
            validate_custom_pattern(pat)
        except ValueError as e:
            warn.append(f"{host}: custom rule '{r.name}' skipped — {e} (edit the rule under WAF → Policy)"); return None
        cond = str(cfg.get("condition") or "")
        m = re.match(r"src not in ([0-9a-fA-F:./]+)$", cond.strip())
        d["config"] = {"pattern": pat, "exempt_cidrs": _cidrs(cfg.get("exempt_cidrs") or ([m.group(1)] if m else []), warn, host)}
    elif r.kind == "captcha":                             # v9.6.3
        if not r.enabled or r.action == "off":
            return None
        paths = []
        for x in cfg.get("paths") or []:
            try:
                paths.append(validate_path_glob(str(x)))
            except ValueError as e:
                warn.append(f"{host}: CAPTCHA path '{x}' skipped — {e}")
        prov = str(cfg.get("provider") or "builtin")
        secret = None
        if prov != "builtin":
            try:
                secret = decrypt(cfg.get("provider_secret_enc"))
            except RuntimeError as e:
                secret = None
                warn.append(f"{host}: the CAPTCHA provider's secret key cannot be decrypted ({e})")
            if not secret or not cfg.get("site_key"):
                warn.append(f"{host}: the CAPTCHA is not shown — {prov} has no site key / secret key (WAF → Protection → CAPTCHA)")
                return None
        if not paths:
            warn.append(f"{host}: the CAPTCHA has no valid path — not shown"); return None
        d["action"] = "challenge"
        d["config"] = {"paths": paths, "ttl_s": max(60, min(int(cfg.get("ttl_minutes") or 30) * 60, 86400)),
                       "bind_ip": bool(cfg.get("bind_ip", True)), "provider": prov, "site_key": str(cfg.get("site_key") or ""),
                       "provider_secret": secret or "", "secret": captcha_site_secret(r.site_id),
                       "title": str(cfg.get("title") or ""), "text": str(cfg.get("text") or "")}
    return d


def captcha_site_secret(site_id: int) -> str:
    """The secret that signs a site's CAPTCHA pass: derived from the server's own secret, so it is
    the same on every gateway and API instance, never stored and never shown."""
    import hashlib, hmac                                  # noqa: E401
    from core.settings import settings
    key = str(settings.jwt_secret_key).encode()
    return hmac.new(key, f"glx-captcha-site-{int(site_id)}".encode(), hashlib.sha256).hexdigest()[:40]


# Hostnames a gateway reported it cannot resolve ("host not found in upstream"):
# nginx refuses the WHOLE configuration when one upstream name does not resolve,
# so such servers are left out of the bundle (with a warning) until the record or
# pool that uses them is saved again or 24 h pass. {hostname: expires_epoch}
_UNRESOLVABLE: dict[str, float] = {}
UNRESOLVABLE_TTL = 24 * 3600
_NGX_UNRESOLVED = re.compile(r'host not found in upstream "\[?([A-Za-z0-9.\-]+)\]?(?::\d+)?"')


def mark_unresolvable(host: str) -> None:
    import time
    if host:
        if len(_UNRESOLVABLE) > 1000:
            _UNRESOLVABLE.clear()
        _UNRESOLVABLE[host.lower()] = time.time() + UNRESOLVABLE_TTL


def forget_unresolvable(*hosts: str) -> None:
    """Called when a user saves a record / pool: give the name another try."""
    for h in hosts:
        _UNRESOLVABLE.pop((h or "").lower(), None)


def unresolvable(host: str) -> bool:
    import time
    exp = _UNRESOLVABLE.get((host or "").lower())
    if exp and exp < time.time():
        _UNRESOLVABLE.pop(host.lower(), None)
        return False
    return bool(exp)


SINGLE_KINDS = ("rate_limit", "geo_block", "ip_acl", "sqli", "xss", "rce", "lfi", "protocol", "bot", "scanner")


def _ordered_rules(rows: list, warn: list, host: str) -> list:
    """Rules in a stable order (position, id). For kinds a site has once (geo
    block, IP ACL, rate limit, managed categories) the renderer uses the first
    one, so an enabled rule goes before disabled duplicates — otherwise the
    physical row order (which changes after any UPDATE) decided which one won."""
    rows = sorted(rows, key=lambda r: (r.position if r.position is not None else 100, r.id))
    out, seen = [], {}
    for r in rows:
        if r.kind in SINGLE_KINDS:
            seen.setdefault(r.kind, []).append(r)
            continue
        out.append(r)
    for kind, rs in seen.items():
        rs = sorted(rs, key=lambda r: (not r.enabled, r.position if r.position is not None else 100, r.id))
        if len(rs) > 1:
            warn.append(f"{host}: {len(rs)} '{kind}' rules — using '{rs[0].name}' (#{rs[0].id}); delete the duplicates")
        out = out + rs
    return out


async def pick_certificate(db: AsyncSession, site: WafSites, host: str, pinned_id: Optional[int]):
    """Certificate for a proxied host: the one pinned on its proxy record, else the
    site's active certificate, else the valid certificate in the library that
    covers the hostname and expires last (a wildcard can serve many hosts).
    Returns (row | None, how) with how = pinned | site | library | none."""
    from waf_engine import certs as C
    now = _now()

    def usable(c) -> bool:
        return bool(c and c.cert_pem and c.key_enc and (not c.not_after or c.not_after > now)
                    and c.status in ("active", "inactive", "replaced"))
    if pinned_id:
        c = await db.get(WafCertificates, pinned_id)
        if usable(c) and C.covers(c.domains or [], host):
            return c, "pinned"
    c = (await db.execute(select(WafCertificates).where(
        WafCertificates.site_id == site.id, WafCertificates.status == "active")
        .order_by(WafCertificates.id.desc()))).scalars().first()
    if c and c.cert_pem and c.key_enc:
        return c, "site"
    cands = [x for x in (await db.execute(select(WafCertificates).where(
        WafCertificates.status.in_(("active", "inactive"))).order_by(WafCertificates.id))).scalars().all()
        if usable(x) and C.covers(x.domains or [], host)]
    if cands:
        return max(cands, key=lambda x: (x.not_after or now, x.id)), "library"
    return None, "none"


def pool_dict(p, host: str, warn: list, groups: dict) -> tuple[dict, list]:
    """A WafPools row → the renderer's pool dict. A pool linked to a shared backend group
    (v8.9) takes servers, balancing method, Host/SNI/TLS settings and health check from the
    group. Origin hostnames a gateway reported as unresolvable are left out (with a
    warning). Returns (dict, servers)."""
    src = groups.get(p.backend_group_id) if p.backend_group_id else None
    if p.backend_group_id and src is None:
        warn.append(f"{host} pool {p.name}: its shared backend group #{p.backend_group_id} no longer exists — using the pool's own servers")
    o = src if src is not None else p
    try:
        srv = R.normalize_servers(o.servers) if o.servers else []
    except R.RoutingError as e:
        warn.append(f"{host} pool {p.name}: {e} — pool has no servers"); srv = []
    skipped = [x["host"] for x in srv if not x.get("is_ip") and unresolvable(x["host"])]
    if skipped:
        warn.append(f"{host} pool {p.name}: the gateway cannot resolve {', '.join(sorted(set(skipped)))} — "
                    "left out so the rest of the configuration still loads; fix the name or use an IP address")
        srv = [x for x in srv if x["host"] not in skipped]
        if srv and not any(x.get("enabled", True) and not x.get("backup") for x in srv):
            srv = []
    try:
        health = R.validate_health(o.health) if o.health else None
    except R.RoutingError as e:
        warn.append(f"{host} pool {p.name}: health check settings invalid ({e}) — probe disabled"); health = None
    d = {"id": p.id, "name": p.name, "servers": srv, "lb_method": o.lb_method if o.lb_method in R.LB_METHODS else "round_robin",
         "host_header": o.host_header, "host_header_value": o.host_header_value
         if o.host_header_value and R._HOST_RE.match(o.host_header_value.split(":")[0].lower()) else None,
         "verify_origin_cert": bool(o.verify_origin_cert),
         "sni_name": o.sni_name if o.sni_name and R._HOST_RE.match(o.sni_name) else None,
         "max_fails": int(o.max_fails or 3), "fail_timeout_s": int(o.fail_timeout_s or 30),
         "connect_timeout_s": int(o.connect_timeout_s or 5), "read_timeout_s": int(o.read_timeout_s or 60),
         "health": health, "backend_group_id": src.id if src is not None else None}
    return d, srv


async def build_bundle(db: AsyncSession, control_url: Optional[str], geoip: bool, *, captcha: bool = False,
                       node_local: bool = False, site_ids: Optional[list] = None, geo_dims: bool = True,
                       upstream_includes: bool = False, proxy_protocol: Optional[dict] = None) -> dict:
    """Builds the gateway configuration. Deterministic: every query is ordered, so the
    version hash only changes when the configuration does. Also returns `manifest` (not
    part of the hash): every site with served true/false and why. node_local (v8.8 nodes):
    GeoIP and ACME forwarding come from the node's own include files, so the bundle does
    not depend on the node; pending ACME tokens travel in the bundle. site_ids (a gateway
    group's sites) limits the bundle to those sites; None = every site. geo_dims (v8.9
    nodes): city / ASN variables come from the node include; False for an older node,
    whose bundle defines them empty (a mixed-version HA group differs until both are
    updated). Each site carries its static-asset cache setting (v8.9). upstream_includes
    (v8.9 nodes): pools with an active health check get their server lines from the node's
    include file (written from upstreams.json + the node's probes)."""
    from api.v1.waf_routing_api import ensure_default_pool
    from api.v1.waf_proxy_api import deployed_redirects
    from models.waf_model import WafHosts
    warn: list[str] = []
    sites_out = []
    manifest = []
    bgroups = {g.id: g for g in (await db.execute(select(WafBackendGroups).order_by(WafBackendGroups.id))).scalars().all()}
    sites = (await db.execute(select(WafSites).order_by(WafSites.id))).scalars().all()
    records: dict[str, WafHosts] = {}
    for h in (await db.execute(select(WafHosts).order_by(WafHosts.id))).scalars().all():
        records.setdefault((h.name or "").strip().lower(), h)
    if site_ids is not None:
        sites = [s for s in sites if s.id in set(site_ids)]
    acme: dict = {}
    if node_local:
        for c in (await db.execute(select(AcmeChallenges).where(
                (AcmeChallenges.expires_at.is_(None)) | (AcmeChallenges.expires_at > _now()))
                .order_by(AcmeChallenges.token))).scalars().all():
            acme.setdefault((c.domain or "").lower(), {})[c.token] = c.key_authorization
    for s in sites:
        host = (s.hostname or "").strip().lower()
        base = host[2:] if host.startswith("*.") else host
        if not R._HOST_RE.match(base):
            warn.append(f"site {s.id}: hostname '{s.hostname}' is not a valid domain — skipped")
            manifest.append({"site_id": s.id, "hostname": s.hostname, "served": False, "reason": "invalid hostname"})
            continue
        rec = records.get(host)
        if rec is not None and not rec.proxied:
            # DNS only: gateways do not serve it (an explicit choice on the Proxy tab)
            manifest.append({"site_id": s.id, "hostname": host, "served": False, "reason": f"DNS only (proxy record #{rec.id})"})
            continue
        pools = (await db.execute(select(WafPools).where(WafPools.site_id == s.id)
                                  .order_by(WafPools.id))).scalars().all()
        default = next((p for p in pools if p.name == "default"), None)
        if default is None:
            default = await ensure_default_pool(db, s)
            pools = list(pools) + [default]
        rules = [x for x in (_clean_rule(r, warn, host) for r in _ordered_rules((await db.execute(
            select(WafRules).where(WafRules.site_id == s.id))).scalars().all(), warn, host)) if x]
        routes = (await db.execute(select(WafRoutes).where(WafRoutes.site_id == s.id)
                                   .order_by(WafRoutes.position, WafRoutes.id))).scalars().all()
        pool_dicts, servers_by = [], {}
        for p in pools:
            d, srv = pool_dict(p, host, warn, bgroups)
            servers_by[p.id] = srv
            pool_dicts.append(d)
        route_dicts = []
        for r in routes:
            try:
                m = R.validate_match(r.match or {})
                o = R.validate_options(r.action, r.options or {}, set(servers_by), r.pool_id, servers_by, m)
            except R.RoutingError as e:
                warn.append(f"{host} route '{r.name}': {e} — disabled"); continue
            route_dicts.append({"id": r.id, "position": r.position, "name": r.name, "enabled": bool(r.enabled),
                                "match": m, "action": r.action, "pool_id": r.pool_id, "options": o})
        cert, how = await pick_certificate(db, s, host, rec.cert_id if rec is not None else None)
        cert_d = None
        if cert is not None:
            try:
                cert_d = {"fullchain": cert.cert_pem + (cert.chain_pem or ""), "key": decrypt(cert.key_enc)}
            except RuntimeError as e:
                warn.append(f"{host}: certificate key cannot be decrypted ({e})")
        sites_out.append({"id": s.id, "name": s.name, "hostname": host, "mode": s.mode if s.mode in ("enforce", "monitor", "off") else "monitor",
                          "tls": bool(s.tls), "rules": rules, "pools": pool_dicts, "routes": route_dicts,
                          "default_pool_id": default.id, "cert": cert_d,
                          "redirects": await deployed_redirects(db, s.id),
                          "acme": acme.get(host) or {},
                          "rum": bool(getattr(s, "rum_enabled", False)),          # v9.14.0 browser timing
                          "cache": {"enabled": bool(s.cache_enabled), "ttl_s": int(s.cache_ttl_s or 3600),
                                    "extensions": s.cache_extensions, "generation": int(s.cache_generation or 0)}})
        manifest.append({"site_id": s.id, "hostname": host, "served": True,
                         "reason": "proxied" if rec is not None else "protected site (no proxy record)",
                         "https": bool(s.tls and cert_d), "certificate": {"id": cert.id, "name": cert.name, "how": how} if cert_d else None,
                         "origins": [R.backend_url(x) for x in servers_by.get(default.id, [])]})
    await db.commit()                                   # default pools created on the fly
    blocked = sorted(set((await db.execute(select(BlockedIps.ip).where(BlockedIps.active.is_(True)))).scalars().all()))
    out = render({"sites": sites_out, "blocklist": _cidrs(blocked, warn, "blocklist"),
                  "settings": {"control_url": None if node_local else control_url, "node_local": node_local,
                               "geo_dims": bool(geo_dims),
                               "captcha": bool(captcha and node_local),       # v9.6.3: the gateway runs the verifier
                               "upstream_includes": bool(upstream_includes and node_local),
                               "proxy_protocol": proxy_protocol,          # v9.5 LB pair (None = off)
                               "geoip_db": None if node_local else
                               ("/etc/nginx/geoip/GeoLite2-Country.mmdb" if geoip else None)}})
    out["warnings"] = warn + out["warnings"]
    out["manifest"] = manifest
    out["built_by"] = builder()
    return out


def builder() -> dict:
    """Which RADIS API instance built a bundle (container hostname, pid,
    version) — two API instances answering the same gateway show up as two names."""
    import os
    import socket
    ver = None
    for path in ("/app/VERSION", os.path.join(os.path.dirname(__file__), "..", "..", "..", "VERSION")):
        try:
            ver = open(path).read().strip()
            break
        except OSError:
            continue
    return {"hostname": socket.gethostname(), "pid": os.getpid(), "version": ver}


# ── console ──────────────────────────────────────────────────────────────
@waf_gateways_router.get("/gateways")
async def list_gateways(db: AsyncSession = Depends(get_async_db)):
    """Lists every registered WAF gateway with its live status (offline when not seen
    for 90 s), applied and served bundle versions with their times, sync state and
    last sync result, consecutive failures, last error, addresses, nginx and agent
    version (update_available when older than the package this server ships), GeoIP
    database state (geo_warning when geo blocking is configured but the node has no
    database), HA group and role, and stats."""
    rows = (await db.execute(select(WafGateways).order_by(WafGateways.id))).scalars().all()
    groups = {x.id: x for x in (await db.execute(select(WafGatewayGroups))).scalars().all()}
    latest = package_version()
    need_all = await geo_rules_configured(db)
    out = []
    for g in rows:
        grp = groups.get(g.group_id)
        need = need_all if not (grp and grp.site_ids is not None) else await geo_rules_configured(db, grp.site_ids)
        out.append(_gw_out(g, latest, groups, need))
    return standard_success_response(data=out, message="gateways")


class GatewayCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120, pattern=r"^[A-Za-z0-9 _.-]+$")
    group_id: Optional[int] = Field(None, description="HA group the node joins (optional)")


@waf_gateways_router.post("/gateways", status_code=201)
async def register_gateway(body: GatewayCreate, request: Request, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_token)):
    """Registers a gateway (optionally straight into an HA group) and returns its token
    (shown once), the control URL and a docker run command. Only the token's SHA-256 is
    stored. Raises 409 when the name already exists and 404 for an unknown group."""
    _admin(user)
    if (await db.execute(select(WafGateways).where(WafGateways.name == body.name))).scalars().first():
        raise HTTPException(409, "a gateway with this name already exists")
    if body.group_id is not None and not await db.get(WafGatewayGroups, body.group_id):
        raise HTTPException(404, "gateway group not found")
    token = "gwt_" + secrets.token_urlsafe(32)
    g = WafGateways(name=body.name, token_sha256=_sha(token), token_hint=token[-6:], group_id=body.group_id,
                    created_by=user.get("email") or "admin")
    db.add(g)
    await db.commit()
    base = str(request.base_url).rstrip("/")
    return standard_success_response(data={**_gw_out(g), "token": token, "control_url": base,
                                           "docker_run": _docker_run(base, token)},
                                     message="gateway registered — copy the token now, it is not shown again")


def _docker_run(base: str, token: str) -> str:
    return ("docker run -d --name sentinel-waf --restart unless-stopped -p 80:80 -p 443:443 \\\n"
            f"  -e GUARDLYNX_URL={base} -e GATEWAY_TOKEN={token} \\\n"
            "  -v sentinel-waf-logs:/var/log/sentinel-waf -v sentinel-waf-state:/var/lib/sentinel-waf \\\n"
            "  sentinel-waf-gateway:latest")


@waf_gateways_router.post("/gateways/{gid}/rotate")
async def rotate(gid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Issues a new token for a gateway and returns it with the docker run command; the
    old token stops working and the gateway goes back to pending. Raises 404 when the
    gateway is unknown."""
    _admin(user)
    g = await db.get(WafGateways, gid)
    if not g:
        raise HTTPException(404, "gateway not found")
    token = "gwt_" + secrets.token_urlsafe(32)
    g.token_sha256, g.token_hint, g.status = _sha(token), token[-6:], "pending"
    await db.commit()
    base = str(request.base_url).rstrip("/")
    return standard_success_response(data={**_gw_out(g), "token": token, "control_url": base,
                                           "docker_run": _docker_run(base, token)}, message="token rotated")


class GatewayPatch(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=120)
    public_ips: Optional[list[str]] = Field(None, description="public addresses this gateway is reachable at (for DNS checks)")
    group_id: Optional[int] = Field(None, description="HA group id; 0 removes the node from its group")


@waf_gateways_router.patch("/gateways/{gid}")
async def patch_gateway(gid: int, req: GatewayPatch, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token)):
    """Renames a gateway, sets the public IP addresses used by the proxy record DNS
    checks and/or moves it into an HA group (group_id 0 = no group; the node fetches
    the group's bundle on its next sync). Raises 404 when the gateway or group is
    unknown and 400 for an invalid address."""
    _admin(user)
    g = (await db.execute(select(WafGateways).where(WafGateways.id == gid))).scalars().first()
    if not g:
        raise HTTPException(404, "gateway not found")
    if req.name is not None:
        g.name = req.name.strip()
    if req.public_ips is not None:
        ips = []
        for v in req.public_ips:
            try:
                ips.append(str(ipaddress.ip_address(str(v).strip())))
            except ValueError:
                raise HTTPException(400, f"'{v}' is not an IP address")
        g.public_ips = ips
    if req.group_id is not None:
        if req.group_id and not await db.get(WafGatewayGroups, req.group_id):
            raise HTTPException(404, "gateway group not found")
        g.group_id = req.group_id or None
    await db.commit()
    return standard_success_response(data=_gw_out(g, package_version()), message="gateway updated")


@waf_gateways_router.delete("/gateways/{gid}")
async def delete_gateway(gid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Removes a registered gateway. Raises 404 when the gateway is unknown."""
    _admin(user)
    g = await db.get(WafGateways, gid)
    if not g:
        raise HTTPException(404, "gateway not found")
    await db.delete(g)
    await db.commit()
    return standard_success_response(data={"id": gid}, message="gateway removed")


TAIL_WINDOW = timedelta(days=31)        # /logs clamps entry times to the last 30 days


@waf_gateways_router.get("/gateways/{gid}/logs/tail")
async def gateway_logs_tail(gid: int, after_id: Optional[int] = Query(None, ge=0, description="last id already shown"),
                            limit: int = Query(200, ge=1, le=500),
                            kind: Optional[str] = Query(None, max_length=16),
                            level: Optional[str] = Query(None, description="minimum severity: error | warn | info"),
                            q: Optional[str] = Query(None, max_length=200, description="text search in message and detail"),
                            db: AsyncSession = Depends(get_async_db)):
    """Live tail of one gateway's WAF → Logs entries in the order RADIS received
    them (oldest first), for the console's "Live" view polling every few seconds.
    Without after_id: the newest `limit` entries of the last 24 h. With after_id: the
    entries received after that id — including entries a gateway uploads late from its
    persisted queue after an outage, which carry their original (older) time. Queries
    are bounded by time (TimescaleDB hypertable without an id primary key) and ordered
    by id. Optional kind, minimum level and text filters as in /waf/gateway-logs.
    Returns items, last_id (the cursor for the next call) and more (with after_id: true
    when `limit` entries were returned and more are waiting). Raises 404 for an unknown gateway
    and 400 for an unknown level."""
    from sqlalchemy import String as _Str, cast, func, or_
    g = await db.get(WafGateways, gid)
    if not g:
        raise HTTPException(404, "gateway not found")
    L = WafGatewayLogs
    now = _now()
    base = [L.gateway_id == gid, L.ts >= now - TAIL_WINDOW, L.ts <= now + timedelta(minutes=15)]
    conds = list(base)
    if kind:
        conds.append(L.kind == kind)
    if level:
        if level not in LOG_LEVELS:
            raise HTTPException(400, "level must be one of " + ", ".join(LOG_LEVELS))
        conds.append(L.level.in_(LOG_LEVELS[:LOG_LEVELS.index(level) + 1]))
    if q:
        like = f"%{q.strip()}%"
        conds.append(or_(L.message.ilike(like), cast(L.detail, _Str).ilike(like)))
    if after_id is None:
        rows = list(reversed((await db.execute(select(L).where(*conds, L.ts >= now - timedelta(hours=24))
                                               .order_by(L.id.desc()).limit(limit))).scalars().all()))
        top = (await db.execute(select(func.max(L.id)).where(*base))).scalar()
        last_id = max([top or 0] + [r.id for r in rows])
    else:
        rows = (await db.execute(select(L).where(*conds, L.id > after_id).order_by(L.id).limit(limit))).scalars().all()
        last_id = rows[-1].id if rows else after_id
    return standard_success_response(data={
        "gateway": {"id": g.id, "name": g.name}, "last_id": last_id, "more": after_id is not None and len(rows) >= limit,
        "items": [{"id": r.id, "ts": _iso(r.ts), "ingested_at": _iso(r.ingested_at), "gateway_id": r.gateway_id,
                   "gateway": r.gateway_name, "kind": r.kind, "level": r.level, "message": r.message,
                   "detail": r.detail, "count": r.count} for r in rows]}, message="gateway log tail")


@waf_gateways_router.get("/gateway/preview")
async def preview(request: Request, group_id: Optional[int] = Query(None), db: AsyncSession = Depends(get_async_db)):
    """Builds the configuration bundle v8.9 gateways would run (version, rendered files
    including upstreams.json, warnings and a manifest saying which sites are served and
    why) with private key files redacted; group_id previews that HA group's
    bundle (its sites only). Creates missing default pools as a side effect. Raises
    404 for an unknown group and 422 when the configuration fails the render
    self-check."""
    gr = await db.get(WafGatewayGroups, group_id) if group_id else None
    if group_id and not gr:
        raise HTTPException(404, "gateway group not found")
    try:
        b = await build_bundle(db, str(request.base_url).rstrip("/"), geoip=False, node_local=True, captcha=True,
                               site_ids=gr.site_ids if gr else None, upstream_includes=True)
    except RenderError as e:
        raise HTTPException(422, f"the configuration cannot be generated: {e}")
    files = {k: ("# private key — delivered only to registered gateways\n" if k.endswith(".key") else v)
             for k, v in b["files"].items()}
    return standard_success_response(data={"version": b["version"], "warnings": b["warnings"], "files": files,
                                           "manifest": b["manifest"], "built_by": b["built_by"],
                                           "group_id": gr.id if gr else None},
                                     message="gateway configuration preview")


@waf_gateways_router.get("/gateway/package")
async def console_package(user: dict = Depends(verify_token)):
    """Downloads the gateway package (gateway/ folder as tar.gz: Dockerfile, agent,
    setup-waf.sh, update-gateway.sh, keepalived templates) for installing or manually
    updating a gateway node. Admin only. Raises 404 when this installation has no
    gateway folder."""
    _admin(user)
    data = package_tar()
    return Response(data, media_type="application/gzip",
                    headers={"Content-Disposition": f'attachment; filename="guardlynx-gateway-{package_version() or "unknown"}.tar.gz"',
                             "X-Gateway-Version": package_version() or ""})


async def wait_for_gateways(since: datetime, timeout: Optional[float] = None) -> dict:
    """Wait until every online v8.8 gateway has fetched and applied a bundle built after
    `since` (e.g. one carrying new ACME tokens). Bounded by ACME_GATEWAY_WAIT_SECONDS
    (default 45). Returns {"ready": [...], "pending": [...]}."""
    import asyncio
    from db.db import get_async_session
    limit = float(timeout if timeout is not None else os.environ.get("ACME_GATEWAY_WAIT_SECONDS", "45"))
    deadline = _now() + timedelta(seconds=limit)
    while True:
        async with get_async_session() as db:
            gws = (await db.execute(select(WafGateways))).scalars().all()
        live = [g for g in gws if g.last_seen and (_now() - g.last_seen).total_seconds() < ONLINE_SECONDS
                and version_tuple(g.agent_version) >= (8, 8)]
        ready = [g.name for g in live if g.served_at and g.served_at >= since and g.applied_version == g.served_version]
        pending = [g.name for g in live if g.name not in ready]
        if not pending or _now() >= deadline:
            return {"ready": ready, "pending": pending}
        await asyncio.sleep(2)


@waf_gateways_router.post("/events/geo-backfill")
async def geo_backfill(request: Request, limit: int = Query(500, ge=1, le=5000), db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """One-off repair of stored WAF events without a usable country: invalid codes
    ('-', '', '??') become NULL, then up to `limit` distinct source IPs are resolved
    with the server-side lookup (cache → local GeoLite2 → online, about 60 s at
    most per call) and their rows updated. Returns the counts and how many IPs are
    left (call again to continue). Admin only. Same as
    `python -m waf_engine.geo_fill --backfill` on the server."""
    from waf_engine import geo_fill
    from utils.audit import audit
    _admin(user)
    res = await geo_fill.backfill(db, limit)
    await audit(db, request, action="waf.events.geo_backfill", actor=user, target_type="waf_events",
                target_id="country", detail=res)
    return standard_success_response(data=res, message=f"{res['events_updated']} event(s) got a country; "
                                                       f"{res['ips_remaining']} address(es) still without one")


@waf_gateways_router.get("/geo/status")
async def geo_status(db: AsyncSession = Depends(get_async_db)):
    """Where WAF event countries come from: which gateways have the GeoLite2
    database, whether the server has a local database, the background resolver's
    queue, how many events have no country and the plain-language reason shown on
    'Unknown'."""
    from sqlalchemy import func
    from waf_engine import geo_fill
    gws = (await db.execute(select(WafGateways).order_by(WafGateways.id))).scalars().all()
    unknown = (await db.execute(select(func.count()).select_from(WafEvents).where(WafEvents.src_country.is_(None)))).scalar() or 0
    any_geo = any(g.geoip for g in gws)
    return standard_success_response(data={**geo_fill.status(), "gateways_with_geoip": [g.name for g in gws if g.geoip],
                                           "gateways_without_geoip": [g.name for g in gws if not g.geoip],
                                           "unknown_events": unknown, "unknown_reason": geo_fill.unknown_reason(any_geo)},
                                     message="geo status")


# ── gateway-facing ───────────────────────────────────────────────────────
async def gateway_auth(request: Request, x_gateway_token: Optional[str] = Header(None),
                       db: AsyncSession = Depends(get_async_db)) -> WafGateways:
    if not x_gateway_token:
        raise HTTPException(401, "missing X-Gateway-Token")
    g = (await db.execute(select(WafGateways).where(
        WafGateways.token_sha256 == _sha(x_gateway_token)))).scalars().first()
    if not g:
        raise HTTPException(401, "unknown gateway token")
    g.last_seen = _now()
    g.remote_ip = request.client.host if request.client else None
    return g


@waf_gateway_link_router.get("/bundle")
async def bundle(request: Request, response: Response, have: Optional[str] = Query(None),
                 geoip: bool = Query(False), control_url: Optional[str] = Query(None),
                 node: bool = Query(False, description="v8.8 node: node-independent bundle (GeoIP/ACME from node includes)"),
                 agent_version: Optional[str] = Query(None, max_length=32),
                 g: WafGateways = Depends(gateway_auth), db: AsyncSession = Depends(get_async_db)):
    """Called by a gateway node (X-Gateway-Token) to fetch its configuration bundle —
    its HA group's sites only when it is in a group; records the served version (and
    when it changed), the geoip flag and agent version, and returns 304 when have
    matches the current version. The version is a hash of the rendered files and only
    changes when the configuration does. node=true (v8.8 agents) returns the
    node-independent bundle that is identical on every node of a group; an 8.9 agent
    additionally gets pools with an active health check as node include files
    (upstreams.json carries the origins it must probe). The body also
    carries `manifest` (served / not served per site with the reason) and `built_by`
    (API container hostname, pid, version), neither part of the hash, plus a last
    "info:" line naming the API instance and the served sites so the gateway's log
    shows them. New bundle warnings are written to the gateway's log. v9.0: every time
    a bundle is built for the node (also when the answer is 304) its manifest (site_id,
    hostname, served, reason, https, certificate per site) and version are stored as
    the gateway's served_manifest / served_manifest_version. Raises 400 on an invalid
    control_url and 500 (logged for the console) when the configuration fails the
    render self-check — the gateway then keeps its running configuration."""
    url = control_url or str(request.base_url).rstrip("/")
    if not re.match(r"^https?://[A-Za-z0-9.\-:\[\]]+(/[A-Za-z0-9._~/-]*)?$", url):
        raise HTTPException(400, "invalid control_url")
    g.geoip = geoip
    if agent_version and re.match(r"^[0-9][0-9A-Za-z.\-]{0,31}$", agent_version):
        g.agent_version = agent_version
    grp = await db.get(WafGatewayGroups, g.group_id) if g.group_id else None
    try:
        from waf_engine import lb_pair as LBP
        if (g.role or "waf") == "lb":
            b = await LBP.lb_bundle(db, grp)                       # v9.5: an LB pair node
        else:
            pp = await LBP.pp_settings(db, grp) if grp is not None and getattr(grp, "front_door", None) == "lb_pair" else None
            if pp is None and grp is not None:              # v9.7.2: a Linode NodeBalancer RADIS created (PROXY protocol)
                from cloud.multicloud import group_proxy_protocol
                pp = group_proxy_protocol(grp)
            b = await build_bundle(db, url, geoip, node_local=node, site_ids=grp.site_ids if grp else None,
                                   geo_dims=version_tuple(agent_version or g.agent_version) >= (8, 9),
                                   upstream_includes=node and version_tuple(agent_version or g.agent_version) >= (8, 9),
                                   captcha=node and version_tuple(agent_version or g.agent_version) >= (9, 6, 3),
                                   proxy_protocol=pp)
    except RenderError as e:
        # never hand a gateway a configuration nginx would reject; make it visible instead
        await db.rollback()
        g = await db.get(WafGateways, g.id)
        msg = f"RADIS could not generate a valid configuration: {e}"
        if g.last_error != msg:
            db.add(WafGatewayLogs(gateway_id=g.id, gateway_name=g.name, kind="sync", level="error", message=msg,
                                  detail={"stage": "render"}))
        g.status, g.last_error, g.last_error_at, g.last_seen = "error", msg, _now(), _now()
        await db.commit()
        raise HTTPException(500, msg)
    if g.served_version != b["version"]:
        g.served_at = _now()
        if (g.bundle_warnings or []) != b["warnings"]:
            new = [w for w in b["warnings"] if w not in (g.bundle_warnings or []) and not is_info(w)]
            for w in new[:50]:
                db.add(WafGatewayLogs(gateway_id=g.id, gateway_name=g.name, kind="sync", level="warn", message=w,
                                      detail={"version": b["version"], "stage": "render"}))
        g.bundle_warnings = [w for w in b["warnings"] if not is_info(w)][:200]
    g.served_version = b["version"]
    g.served_manifest = manifest_for_node(b["manifest"])       # v9.0 deployment truth (also on 304)
    g.served_manifest_version = b["version"]
    await db.commit()
    if have and have == b["version"]:
        return Response(status_code=304)
    bb = b["built_by"]
    served = sum(1 for m in b["manifest"] if m["served"])
    # the gateway agent logs every warning line on apply: this one names the API instance and the
    # site count, so a second API (or a site dropping out) is visible in the gateway's own log
    info = (f"info: built by RADIS API {bb['hostname']} (pid {bb['pid']}, {bb['version'] or 'version n/a'}) — "
            f"{served} site(s) served: {', '.join(m['hostname'] for m in b['manifest'] if m['served'])[:600]}")
    return {"version": b["version"], "files": b["files"], "warnings": b["warnings"] + [info],
            "manifest": b["manifest"], "built_by": bb}


class StatusReport(BaseModel):
    version: Optional[str] = None
    ok: bool = True
    error: Optional[str] = Field(None, max_length=4000)
    nginx_version: Optional[str] = Field(None, max_length=64)
    stats: dict = Field(default_factory=dict)
    # v8.8
    agent_version: Optional[str] = Field(None, max_length=32)
    sync: Optional[dict] = None          # {"result", "failures", "applied_at"}
    geo: Optional[dict] = None           # {"loaded", "file", "type", "build_date", "schema", "probe", "error"}
    node: Optional[dict] = None          # {"hostname", "ha_state", "vip", "started_at", "buffered"}
    # v8.9 — load, HA control, origin health (WAF → Admin, Backends)
    load: Optional[dict] = None          # {"cpu_pct", "mem_pct", "mem_used_mb", "mem_total_mb", "connections", "rps", "requests", "load1", "interval_s"}
    ha: Optional[dict] = None            # {"configured", "state", "priority", "vip", "commands", "router_id", "helper_seen"}
    origins: Optional[list[dict]] = None     # [{"upstream", "addr", "up", "latency_ms", "status", "error", "fails", "since"}]
    origins_traffic: Optional[dict] = None   # {"addr": {"n": requests, "e5xx": n, "urt_ms": sum}} (last 5 min)
    command_results: Optional[list[dict]] = None   # [{"id", "cmd", "ok", "output", "ts"}]
    # v9.0 — deployment truth and connectivity
    serving: Optional[list[dict]] = None     # [{"site_id", "hostname", "https"}] the node's RUNNING nginx serves
    serving_version: Optional[str] = Field(None, max_length=32)   # version of that configuration (default: version)
    connectivity: Optional[dict] = None      # {"last_outage": {...}, "outages_24h", "current_failure_s", "current"}


SYNC_RESULTS = ("applied", "unchanged", "rejected", "reload_failed", "fetch_failed", "restored", "apply_error")


def _small(d: Optional[dict], keys: tuple, max_len: int = 300) -> Optional[dict]:
    if not isinstance(d, dict):
        return None
    out = {}
    for k in keys:
        v = d.get(k)
        if isinstance(v, (bool, int, float)) or v is None:
            out[k] = v
        elif isinstance(v, str):
            out[k] = v[:max_len]
        elif isinstance(v, (list, dict)):
            out[k] = v if len(str(v)) <= 2000 else None
    return out


@waf_gateway_link_router.post("/status")
async def status(body: StatusReport, g: WafGateways = Depends(gateway_auth), db: AsyncSession = Depends(get_async_db)):
    """Called by a gateway node (X-Gateway-Token) every sync to report the applied
    bundle version, its last sync result and consecutive failures, an error (with
    the nginx -t output), nginx and agent version, GeoIP database state, HA role and
    stats; updates the gateway's status to online or error. 8.9 agents also send
    `load` (CPU %, memory, connections, requests/s → waf_node_metrics), `ha`
    (keepalived state/priority and whether the host helper accepts commands),
    `origins` (active health probe per origin; up/down changes go to WAF → Logs),
    `origins_traffic` (requests / 5xx per origin in the last 5 min) and
    `command_results`. When nginx rejected the bundle because an upstream hostname
    does not resolve ("host not found in upstream"), that hostname is left out of
    the next bundles (with a warning) so the rest of the configuration can load.
    v9.0 agents send `serving` (site_id, hostname, https of every site the running
    nginx serves, with serving_version) → stored as serving / serving_version /
    serving_at; for an older agent, when the version it runs equals the version of the
    last manifest served to it, the served items of that manifest are taken as serving.
    `connectivity` (last outage with its diagnosis and fix, outages in the last 24 h,
    seconds of the current failure) is stored as the gateway's connectivity.
    Returns the gateway package version this server ships and the `commands` queued
    for this node (ha_priority, failover, fetch, probe_now)."""
    if not body.ok and body.error:
        for h in _NGX_UNRESOLVED.findall(body.error):
            mark_unresolvable(h)
    now = _now()
    if body.ok:
        if body.version and body.version != g.applied_version:
            g.applied_at = now
        g.applied_version, g.status, g.last_error = body.version or g.applied_version, "online", None
    else:
        if not body.agent_version and body.error and body.error != g.last_error:
            # pre-8.8 agents do not ship logs: record the rejected configuration here
            db.add(WafGatewayLogs(gateway_id=g.id, gateway_name=g.name, kind="sync", level="error",
                                  message="configuration rejected, the gateway kept the previous one",
                                  detail={"nginx_test": body.error[-4000:], "version": body.version}))
        g.status, g.last_error, g.last_error_at = "error", body.error, now
    g.nginx_version = body.nginx_version or g.nginx_version
    if body.agent_version and re.match(r"^[0-9][0-9A-Za-z.\-]{0,31}$", body.agent_version):
        g.agent_version = body.agent_version
    g.stats = {k: v for k, v in (body.stats or {}).items() if isinstance(v, (int, float, str))}
    if body.sync:
        res = str(body.sync.get("result") or "")
        g.last_sync_result = res if res in SYNC_RESULTS else None
        g.last_sync_at = now
        try:
            g.sync_failures = max(0, min(int(body.sync.get("failures") or 0), 10 ** 6))
        except (TypeError, ValueError):
            g.sync_failures = 0
    if body.geo is not None:
        g.geo = _small(body.geo, ("loaded", "file", "type", "build_date", "build_epoch", "schema", "probe", "error",
                                  "configured", "size", "city", "asn", "databases"), max_len=300)
        dbs = body.geo.get("databases") if isinstance(body.geo.get("databases"), dict) else None
        if dbs is not None:                      # v8.9: country / city / asn with file + build date (bounded)
            g.geo["databases"] = {k: (_small(v, ("file", "type", "build_date", "build_epoch", "probe", "city_probe", "size"))
                                      if isinstance(v, dict) else None) for k, v in dbs.items() if k in ("country", "city", "asn")}
        g.geoip = bool(g.geo.get("loaded"))
    if body.node is not None:
        g.node = _small(body.node, ("hostname", "ha_state", "ha_vip", "ha_vip_here", "started_at", "buffered_logs",
                                    "buffered_rollups", "buffered_events", "dropped", "trusted_proxies", "control_url"))
    if body.load is not None:
        await record_load(db, g, body.load, now)
    if body.ha is not None:
        g.ha = _small(body.ha, ("configured", "state", "priority", "vip", "commands", "router_id", "helper_seen",
                                "interface", "error"))
    if body.origins is not None:
        record_origin_health(db, g, body.origins, now)
    if body.origins_traffic is not None:
        g.origin_traffic = _origin_traffic(body.origins_traffic)
    # v9.0 deployment truth: what the node's running nginx serves
    if body.serving is not None:
        g.serving = serving_items(body.serving)
        g.serving_version = body.serving_version or body.version
        g.serving_at = now
    elif (body.version and g.served_manifest_version and body.version == g.served_manifest_version
          and isinstance(g.served_manifest, list)):
        # older agent: it runs exactly the bundle whose manifest we recorded
        g.serving = serving_items([m for m in g.served_manifest if isinstance(m, dict) and m.get("served")])
        g.serving_version = body.version
        g.serving_at = now
    if body.connectivity is not None:
        g.connectivity = connectivity_state(body.connectivity, g.connectivity, now)
    cmds = []
    if body.command_results:
        record_command_results(db, g, body.command_results, now)
    for c in (g.pending_commands or [])[:10]:
        cmds.append(c)
    await db.commit()
    return {"ok": True, "latest_version": package_version(), "commands": cmds}


# ── v8.9: node load, origin health, agent commands ───────────────────────────
LOAD_KEYS = ("cpu_pct", "mem_pct", "mem_used_mb", "mem_total_mb", "connections", "rps", "requests", "load1", "interval_s",
             "cores", "bandwidth_in_bps", "bandwidth_out_bps")


def _num(v, lo: float = 0.0, hi: float = 1e12) -> Optional[float]:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    if f != f:                                       # NaN
        return None
    return max(lo, min(hi, f))


_PRUNED: dict = {"at": 0.0}


async def prune_node_metrics(db: AsyncSession, now: datetime) -> None:
    """On plain PostgreSQL (no TimescaleDB retention) drop node load samples older than
    METRICS_RETENTION_DAYS, at most once an hour per process."""
    import time
    from sqlalchemy import delete
    from core.settings import settings
    if time.time() - _PRUNED["at"] < 3600:
        return
    _PRUNED["at"] = time.time()
    days = int(getattr(settings, "metrics_retention_days", 30) or 30)
    await db.execute(delete(WafNodeMetrics).where(WafNodeMetrics.ts < now - timedelta(days=days)))


async def record_load(db: AsyncSession, g: WafGateways, load: dict, now: datetime) -> None:
    """Keeps the node's latest load on the gateway row and appends a waf_node_metrics
    sample (the series behind WAF → Admin; ~8 640 rows per node and day, pruned after
    METRICS_RETENTION_DAYS). Values are clamped; junk is dropped."""
    clean = {k: _num(load.get(k)) for k in LOAD_KEYS if load.get(k) is not None}
    clean = {k: v for k, v in clean.items() if v is not None}
    for k in ("cpu_pct", "mem_pct"):
        if k in clean:
            clean[k] = round(min(100.0, clean[k]), 1)
    clean["ts"] = now.isoformat()
    g.load = clean
    if any(k in clean for k in ("cpu_pct", "mem_pct", "connections", "rps")):
        await prune_node_metrics(db, now)
        db.add(WafNodeMetrics(ts=now, gateway_id=g.id, cpu_pct=clean.get("cpu_pct"), mem_pct=clean.get("mem_pct"),
                              mem_used_mb=clean.get("mem_used_mb"), mem_total_mb=clean.get("mem_total_mb"),
                              connections=int(clean["connections"]) if "connections" in clean else None,
                              rps=clean.get("rps"), requests=int(clean["requests"]) if "requests" in clean else None,
                              load1=clean.get("load1"), interval_s=clean.get("interval_s")))


ORIGIN_KEYS = ("upstream", "addr", "up", "latency_ms", "status", "error", "fails", "ok", "since", "checked_at", "enabled")


def record_origin_health(db: AsyncSession, g: WafGateways, origins: list, now: datetime) -> None:
    """Stores the node's origin health probes and writes a WAF → Logs entry (kind
    upstream) whenever an origin changes between up and down on this node."""
    prev = {(o.get("upstream"), o.get("addr")): o for o in (g.origin_health or []) if isinstance(o, dict)}
    out = []
    for o in origins[:500]:
        if not isinstance(o, dict) or not o.get("addr"):
            continue
        c = _small(o, ORIGIN_KEYS, 300) or {}
        c["reported_at"] = now.isoformat()
        out.append(c)
        before = prev.get((c.get("upstream"), c.get("addr")))
        if before is not None and before.get("up") is not None and bool(before.get("up")) != bool(c.get("up")):
            level, what = ("info", "is UP again") if c.get("up") else ("error", "is DOWN")
            db.add(WafGatewayLogs(gateway_id=g.id, gateway_name=g.name, kind="upstream", level=level,
                                  message=f"origin {c['addr']} ({c.get('upstream')}) {what} on {g.name}"
                                          + (f": {c.get('error')}" if not c.get("up") and c.get("error") else ""),
                                  detail={k: c.get(k) for k in ("upstream", "addr", "status", "latency_ms", "error", "fails")}))
    g.origin_health = out


def _origin_traffic(d: dict) -> dict:
    out = {}
    for addr, v in list(d.items())[:300]:
        if not isinstance(v, dict):
            continue
        out[str(addr)[:120]] = {"n": int(_num(v.get("n")) or 0), "e5xx": int(_num(v.get("e5xx")) or 0),
                                "urt_ms": round(_num(v.get("urt_ms")) or 0.0, 1)}
    return out


COMMANDS = ("ha_priority", "failover", "fetch", "probe_now")


def record_command_results(db: AsyncSession, g: WafGateways, results: list, now: datetime) -> None:
    """Agent results for commands handed out with an earlier status response: the
    command leaves the pending list, the result is kept (newest first, last 30) and
    HA commands go to WAF → Logs (kind ha)."""
    pend = list(g.pending_commands or [])
    kept = list(g.command_results or [])
    for r in results[:50]:
        if not isinstance(r, dict) or not r.get("id"):
            continue
        rid = str(r["id"])[:40]
        cmd = next((c for c in pend if str(c.get("id")) == rid), None)
        pend = [c for c in pend if str(c.get("id")) != rid]
        entry = {"id": rid, "cmd": str(r.get("cmd") or (cmd or {}).get("cmd") or "?")[:24], "ok": bool(r.get("ok")),
                 "output": str(r.get("output") or "")[:4000], "ts": now.isoformat(),
                 "result": r.get("result") if isinstance(r.get("result"), dict) and len(str(r.get("result"))) < 6000 else None,
                 "args": {k: v for k, v in (cmd or {}).items() if k not in ("id", "cmd")}}
        kept.insert(0, entry)
        if entry["cmd"] in ("ha_priority", "failover"):
            db.add(WafGatewayLogs(gateway_id=g.id, gateway_name=g.name, kind="ha", level="info" if entry["ok"] else "error",
                                  message=f"{entry['cmd']} on {g.name}: " + ("done" if entry["ok"] else "failed")
                                          + (f" — {entry['output'][:300]}" if entry["output"] else ""),
                                  detail={"command": entry["args"], "output": entry["output"][:2000]}))
    g.pending_commands = pend
    g.command_results = kept[:30]


class GatewayEvent(BaseModel):
    ts: Optional[str] = None
    request_id: Optional[str] = Field(None, max_length=64)
    site_id: Optional[int] = None
    host: Optional[str] = Field(None, max_length=255)
    client_ip: str = Field(max_length=64)
    method: Optional[str] = Field(None, max_length=16)
    uri: Optional[str] = Field(None, max_length=4096)
    status: Optional[int] = None
    ua: Optional[str] = Field(None, max_length=1024)
    hit: Optional[str] = Field(None, max_length=32)
    hit_action: Optional[str] = Field(None, max_length=16)
    rate_limit: Optional[str] = Field(None, max_length=32)
    country: Optional[str] = Field(None, max_length=8)
    rules: list[dict] = Field(default_factory=list)       # [{"id": "942100", "msg": "..."}]
    # v8.9 (City / ASN databases on the gateway)
    city: Optional[str] = Field(None, max_length=120)
    asn: Optional[str] = Field(None, max_length=16)
    asn_org: Optional[str] = Field(None, max_length=200)


HIT_KIND = {"ip_blocklist": ("ip_acl", "RADIS blocklist"), "ip_acl": ("ip_acl", "IP deny list"),
            "geo_block": ("geo_block", "Geo block list"), "custom": ("custom", "Custom rule"),
            "bot": ("bot", "Bad bots & automation")}
CAT_NAME = {"sqli": "SQL injection", "xss": "Cross-site scripting", "rce": "Remote code execution",
            "lfi": "Local/remote file inclusion", "protocol": "HTTP protocol violations",
            "scanner": "Vulnerability scanners", "ssrf": "Server-side request forgery"}
CAT_SEV = {"rce": "critical", "sqli": "high", "lfi": "high", "ssrf": "high", "xss": "medium", "scanner": "medium",
           "protocol": "low", "rate_limit": "high", "ip_acl": "medium", "geo_block": "low", "custom": "medium",
           "bot": "low"}
CAT_PRIORITY = ["rce", "sqli", "lfi", "ssrf", "xss", "scanner", "protocol"]


def classify(e: GatewayEvent) -> Optional[dict]:
    """Turn one gateway observation into a waf_events row (or None = not an attack)."""
    if e.hit and e.hit in HIT_KIND:
        kind, name = HIT_KIND[e.hit]
        return {"kind": kind, "name": name, "action": "block" if e.hit_action == "block" else "alert",
                "detail": f"{name} matched at the gateway"}
    if e.rate_limit in ("REJECTED", "REJECTED_DRY_RUN"):
        return {"kind": "rate_limit", "name": "Rate limit", "action": "block" if e.rate_limit == "REJECTED" else "alert",
                "detail": "request rate exceeded the site's limit" + (" (monitor: dry run)" if e.rate_limit != "REJECTED" else "")}
    ids = [str(r.get("id")) for r in e.rules if r.get("id")]
    cats = []
    for i in ids:
        fam = i[:3]
        # v9.6.1: RADIS's own rules (7-digit ids, waf_engine/extra_rules.py) and the body-parse rule 200002
        c = (XR.category_of(i) or ("protocol" if i == "200002" else None) or FAMILY_CATEGORY.get(fam)
             or ("protocol" if fam in ("911", "912") else None))
        if c:
            cats.append(c)
    if not cats:
        return None
    # the category with the most matching rules wins; priority only breaks ties
    counts = {c: cats.count(c) for c in set(cats)}
    kind = max(counts, key=lambda c: (counts[c], -CAT_PRIORITY.index(c)))
    shown = [r for r in e.rules if r.get("id") and str(r["id"])[:3] not in ("949", "959", "980", "910")]
    detail = "; ".join(f"{r['id']}: {str(r.get('msg') or '')[:160]}" for r in shown)[:1000]
    return {"kind": kind, "name": CAT_NAME[kind], "action": "block" if e.status == 403 else "alert",
            "detail": detail or f"OWASP CRS rules {', '.join(ids)}"}


@waf_gateway_link_router.post("/events")
async def events(batch: list[GatewayEvent], g: WafGateways = Depends(gateway_auth),
                 db: AsyncSession = Depends(get_async_db)):
    """Called by a gateway node (X-Gateway-Token) with a batch of observations;
    classifies each into a WAF event row for a known protected site (others are
    skipped) and counts them on the gateway. The country is the gateway's GeoLite2
    ISO code (v8.9 gateways also send city, ASN and AS organisation, stored as
    src_city / src_asn / src_asn_org); when it is missing or not a valid code ('', '-', '??') the server
    fills it from its own lookup — cached / local-database answers at once, other
    public IPs in the background (the request never waits on the network) —
    and otherwise stores NULL (shown as Unknown). A forwarded-for style client_ip
    list keeps its first address. Raises 413 for more than 2000 events."""
    from waf_engine import geo_fill
    if len(batch) > 2000:
        raise HTTPException(413, "send at most 2000 events per batch")
    sites = {s.id: s for s in (await db.execute(select(WafSites))).scalars().all()}
    by_host = {s.hostname.lower(): s for s in sites.values()}
    stored = 0
    later: set[str] = set()
    for e in batch:
        c = classify(e)
        if not c:
            continue
        host = (e.host or "").split(":")[0].lower()
        site = sites.get(e.site_id) if e.site_id else None
        site = site or by_host.get(host) or (by_host.get("*." + host.split(".", 1)[1]) if "." in host else None)
        if not site:                       # not one of our protected sites (scans of the bare IP etc.)
            continue
        try:
            ts = datetime.fromisoformat(e.ts.replace("Z", "+00:00")) if e.ts else _now()
        except ValueError:
            ts = _now()
        ip = geo_fill.first_ip(e.client_ip)
        if not ip:
            continue
        country = geo_fill.normalise(e.country)
        if country is None:
            known, country = geo_fill.country_now(ip)
            if not known:
                later.add(ip)
        uri = e.uri or "/"
        asn_n = int(e.asn) if e.asn and str(e.asn).strip().isdigit() else None
        db.add(WafEvents(site_id=site.id, hostname=site.hostname,
                         rule_kind=c["kind"], rule_name=c["name"], action=c["action"], src_ip=ip,
                         src_country=country, method=(e.method or "GET")[:12],
                         src_city=(e.city or "").strip()[:80] or None, src_asn=asn_n,
                         src_asn_org=(e.asn_org or "").strip()[:160] or None,
                         path=uri[:1024], user_agent=(e.ua or "")[:512], status_code=e.status,
                         severity=CAT_SEV.get(c["kind"], "medium"),
                         detail=(c["detail"] + (f" [req {e.request_id}]" if e.request_id else ""))[:2000],
                         timestamp=ts))
        stored += 1
    g.events_received = (g.events_received or 0) + stored
    await db.commit()
    if later:
        geo_fill.schedule(later)
    return {"received": len(batch), "stored": stored, "country_pending": len(later)}


# ── v8.8: logs, traffic rollups, package ─────────────────────────────────────
LOG_KINDS = ("nginx", "upstream", "cert", "sync", "geo", "agent", "update", "ha",
             "container", "connectivity",                     # v9.0: container output, outage records
             "captcha")                                       # v9.6.3: CAPTCHA verifier (counts, provider unreachable)
LOG_LEVELS = ("emerg", "alert", "crit", "error", "warn", "notice", "info")


class GatewayLog(BaseModel):
    ts: Optional[str] = None
    kind: str = Field("nginx", max_length=16)
    level: str = Field("error", max_length=8)
    message: str = Field(max_length=8000)
    detail: Optional[dict] = None
    count: int = Field(1, ge=1, le=10 ** 7)


def _ts(v: Optional[str]) -> datetime:
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00")) if v else _now()
    except ValueError:
        return _now()
    t = t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    now = _now()
    return now if t > now + timedelta(minutes=10) or t < now - timedelta(days=30) else t


@waf_gateway_link_router.post("/logs")
async def gateway_logs(batch: list[GatewayLog], g: WafGateways = Depends(gateway_auth),
                       db: AsyncSession = Depends(get_async_db)):
    """Called by a gateway node (X-Gateway-Token) with buffered gateway-side log
    entries, oldest first: nginx error-log lines, config sync / nginx -t / reload
    results, certificate and GeoIP problems, and since v9.0 kind "container" (the
    container's own output, repeats folded with count and detail.first_ts / last_ts)
    and kind "connectivity" (one record per outage between the node and RADIS with
    its diagnosis and fix). Entries buffered during an outage keep their original time
    (clamped to the last 30 days). Unknown kinds become "agent", unknown levels
    "error"; messages are cut at 4000 characters and details at 16 KB. Raises 413 for
    more than 500 entries."""
    if len(batch) > 500:
        raise HTTPException(413, "send at most 500 log entries per batch")
    import json as _json
    from sqlalchemy import insert
    rows = []
    for e in batch:
        det = e.detail if isinstance(e.detail, dict) else None
        if det is not None and len(_json.dumps(det, default=str)) > 16384:
            det = {"truncated": True, "text": _json.dumps(det, default=str)[:16000]}
        rows.append({"ts": _ts(e.ts), "gateway_id": g.id, "gateway_name": g.name,
                     "kind": e.kind if e.kind in LOG_KINDS else "agent",
                     "level": e.level if e.level in LOG_LEVELS else "error",
                     "message": e.message[:4000], "detail": det, "count": e.count, "ingested_at": _now()})
    if rows:
        await db.execute(insert(WafGatewayLogs), rows)
    g.logs_received = (g.logs_received or 0) + len(rows)
    await db.commit()
    return {"received": len(batch), "stored": len(rows)}


class TrafficRollup(BaseModel):
    ts: str                                               # minute start, ISO 8601 UTC
    site_id: Optional[int] = None
    host: Optional[str] = Field(None, max_length=255)
    requests: int = Field(0, ge=0)
    blocked: int = Field(0, ge=0)
    monitored: int = Field(0, ge=0)
    rate_limited: int = Field(0, ge=0)
    bots_good: int = Field(0, ge=0)
    bots_automation: int = Field(0, ge=0)
    s2xx: int = Field(0, ge=0)
    s3xx: int = Field(0, ge=0)
    s4xx: int = Field(0, ge=0)
    s5xx: int = Field(0, ge=0)
    bytes_in: int = Field(0, ge=0)
    bytes_out: int = Field(0, ge=0)
    rt_n: int = Field(0, ge=0)
    rt_sum: float = Field(0.0, ge=0)
    rt_max: Optional[float] = None
    up_n: int = Field(0, ge=0)
    up_sum: float = Field(0.0, ge=0)
    up_max: Optional[float] = None
    hist: list[int] = Field(default_factory=list)
    up_hist: list[int] = Field(default_factory=list)
    top_paths: dict = Field(default_factory=dict)
    top_countries: dict = Field(default_factory=dict)
    top_status: dict = Field(default_factory=dict)
    # v8.9 (absent from v8.8 agents: stay 0 / NULL)
    served_waf: int = Field(0, ge=0)
    served_origin: int = Field(0, ge=0)
    served_cache: int = Field(0, ge=0)
    cache_hit: int = Field(0, ge=0)
    cache_miss: int = Field(0, ge=0)
    cache_expired: int = Field(0, ge=0)
    cache_revalidated: int = Field(0, ge=0)
    cache_bypass: int = Field(0, ge=0)
    cache_stale: int = Field(0, ge=0)
    cache_dynamic: int = Field(0, ge=0)
    cache_none: int = Field(0, ge=0)
    bytes_cached: int = Field(0, ge=0)
    origin_requests: int = Field(0, ge=0)
    origin_failed: int = Field(0, ge=0)
    origin_bytes: int = Field(0, ge=0)
    uct_n: int = Field(0, ge=0)
    uct_sum: float = Field(0.0, ge=0)
    uht_n: int = Field(0, ge=0)
    uht_sum: float = Field(0.0, ge=0)
    pageviews: int = Field(0, ge=0)
    visits: int = Field(0, ge=0)
    html_2xx: int = Field(0, ge=0)
    dims: Optional[dict] = None                           # {"cities": {key: n}, …}
    endpoints: Optional[dict] = None                      # {path: [9 numbers]}


ROLL_COUNTS = ("requests", "blocked", "monitored", "rate_limited", "bots_good", "bots_automation",
               "s2xx", "s3xx", "s4xx", "s5xx", "bytes_in", "bytes_out", "rt_n", "up_n",
               "served_waf", "served_origin", "served_cache", "cache_hit", "cache_miss", "cache_expired",
               "cache_revalidated", "cache_bypass", "cache_stale", "cache_dynamic", "cache_none", "bytes_cached",
               "origin_requests", "origin_failed", "origin_bytes", "uct_n", "uht_n", "pageviews", "visits", "html_2xx")
TOP_KEEP = 25
DIM_KEYS = ("cities", "asns", "ips", "cache", "content_types", "referers", "user_agents", "browsers", "os", "devices",
            "http_versions", "tls", "methods", "hosts", "origin_status", "origin_ips", "origin_paths", "mit_paths",
            "mit_countries", "mit_ips", "cached_paths", "uncached_paths", "cached_ct", "uncached_ct", "paths_bytes",
            "actions", "products")
EP_FIELDS = 9


def merge_dims(a: Optional[dict], b: Optional[dict]) -> dict:
    """Per dimension key → count maps, each kept to TOP_KEEP keys (unknown dimensions dropped)."""
    out = {k: dict(v) for k, v in (a or {}).items() if k in DIM_KEYS and isinstance(v, dict)}
    for k, v in (b or {}).items():
        if k in DIM_KEYS and isinstance(v, dict):
            out[k] = merge_top(out.get(k), _top(v, 255))
    return out


def merge_endpoints(a: Optional[dict], b: Optional[dict]) -> dict:
    """path → [requests, origin requests, origin ms sum, 4xx, 5xx, failed, bytes, edge ms sum, origin ms max];
    sums element-wise (max for the last), keeps the TOP_KEEP busiest paths."""
    out: dict = {}
    for src in (a, b):
        for k, v in (src or {}).items():
            if not isinstance(v, list):
                continue
            vals = []
            for x in list(v)[:EP_FIELDS] + [0] * (EP_FIELDS - len(v)):
                try:
                    vals.append(float(x))
                except (TypeError, ValueError):
                    vals.append(0.0)
            cur = out.get(str(k)[:200]) or [0.0] * EP_FIELDS
            merged = [cur[i] + vals[i] for i in range(EP_FIELDS - 1)] + [max(cur[8], vals[8])]
            out[str(k)[:200]] = merged
    return {k: [round(x, 3) for x in v] for k, v in sorted(out.items(), key=lambda kv: -kv[1][0])[:TOP_KEEP]}


def _top(d: dict, key_len: int = 200) -> dict:
    out: dict = {}
    for k, v in (d or {}).items():
        try:
            n = int(v)
        except (TypeError, ValueError):
            continue
        if n > 0:
            out[str(k)[:key_len]] = out.get(str(k)[:key_len], 0) + n
    return dict(sorted(out.items(), key=lambda kv: -kv[1])[:TOP_KEEP])


def merge_top(a: Optional[dict], b: Optional[dict]) -> dict:
    out = dict(a or {})
    for k, v in (b or {}).items():
        out[k] = int(out.get(k, 0)) + int(v)
    return dict(sorted(out.items(), key=lambda kv: -kv[1])[:TOP_KEEP])


def merge_hist(a: Optional[list], b: Optional[list]) -> list:
    from apm.analytics import HIST_BOUNDS
    n = len(HIST_BOUNDS) + 1
    a = list(a or []) + [0] * n
    b = list(b or []) + [0] * n
    return [int(a[i]) + int(b[i]) for i in range(n)]


@waf_gateway_link_router.post("/rollups")
async def gateway_rollups(batch: list[TrafficRollup], g: WafGateways = Depends(gateway_auth),
                          db: AsyncSession = Depends(get_async_db)):
    """Called by a gateway node (X-Gateway-Token) with per-minute traffic rollups per
    site aggregated from its access log (all requests, not only attacks). Rows are
    merged into one row per minute, gateway and site, so a minute may be sent in
    several parts (live updates, late log lines). v8.9 agents also send the analytics
    dimensions (`dims`: top-20 maps per dimension, merged and kept to 25 keys), the
    per-path `endpoints` table, cache / origin / served-by / visitor counters; a
    v8.8 agent's rollups store zeros for those. Raises 413 for more than 2000
    rollups."""
    if len(batch) > 2000:
        raise HTTPException(413, "send at most 2000 rollups per batch")
    sites = {s.id: s for s in (await db.execute(select(WafSites))).scalars().all()}
    by_host = {s.hostname.lower(): s for s in sites.values()}
    parsed = []
    for r in batch:
        t = _ts(r.ts).replace(second=0, microsecond=0)
        site = sites.get(r.site_id) if r.site_id else None
        site = site or by_host.get((r.host or "").split(":")[0].lower())
        if not site or r.requests <= 0:
            continue
        parsed.append((t, site, r))
    if not parsed:
        return {"received": len(batch), "stored": 0}
    stamps = sorted({p[0] for p in parsed})
    existing = {}
    for row in (await db.execute(select(WafTrafficRollups).where(
            WafTrafficRollups.gateway_id == g.id, WafTrafficRollups.timestamp.in_(stamps)))).scalars().all():
        existing[(row.timestamp, row.site_id)] = row
    stored = 0
    for t, site, r in parsed:
        row = existing.get((t, site.id))
        if row is None:
            row = WafTrafficRollups(timestamp=t, gateway_id=g.id, site_id=site.id, hostname=site.hostname,
                                    rt_sum=0.0, up_sum=0.0, uct_sum=0.0, uht_sum=0.0, **{k: 0 for k in ROLL_COUNTS})
            db.add(row)
            existing[(t, site.id)] = row
        for k in ROLL_COUNTS:
            setattr(row, k, int(getattr(row, k) or 0) + int(getattr(r, k) or 0))
        row.rt_sum = float(row.rt_sum or 0) + float(r.rt_sum or 0)
        row.up_sum = float(row.up_sum or 0) + float(r.up_sum or 0)
        row.rt_max = max(x for x in (row.rt_max, r.rt_max, 0.0) if x is not None)
        row.up_max = max(x for x in (row.up_max, r.up_max, 0.0) if x is not None)
        row.hist = merge_hist(row.hist, r.hist)
        row.up_hist = merge_hist(row.up_hist, r.up_hist)
        row.top_paths = merge_top(row.top_paths, _top(r.top_paths))
        row.top_countries = merge_top(row.top_countries, _top(r.top_countries, 8))
        row.top_status = merge_top(row.top_status, _top(r.top_status, 3))
        row.uct_sum = float(row.uct_sum or 0) + float(r.uct_sum or 0)
        row.uht_sum = float(row.uht_sum or 0) + float(r.uht_sum or 0)
        if r.dims:
            row.dims = merge_dims(row.dims, r.dims)
        if r.endpoints:
            row.endpoints = merge_endpoints(row.endpoints, r.endpoints)
        row.ingested_at = _now()
        stored += 1
    await db.commit()
    return {"received": len(batch), "stored": stored}


@waf_gateway_link_router.get("/package")
async def gateway_package(g: WafGateways = Depends(gateway_auth)):
    """Called by update-gateway.sh on a node (X-Gateway-Token): the gateway package
    this server ships, as tar.gz with its version in the X-Gateway-Version header.
    Raises 404 when this installation has no gateway folder."""
    data = package_tar()
    return Response(data, media_type="application/gzip",
                    headers={"X-Gateway-Version": package_version() or "",
                             "Content-Disposition": 'attachment; filename="gateway.tar.gz"'})


@waf_gateway_link_router.get("/update-script")
async def gateway_update_script(g: WafGateways = Depends(gateway_auth)):
    """v9.15.1, called on a node (X-Gateway-Token): the update-gateway.sh this server ships, as text. A node
    whose own copy is older (for example one that cannot update a gateway that systemd runs) fetches
    this one first. Raises 404 when this installation has no gateway folder."""
    d = gateway_dir()
    f = os.path.join(d, "update-gateway.sh") if d else None
    if not f or not os.path.isfile(f):
        raise HTTPException(404, "this installation has no gateway folder")
    return Response(open(f, "rb").read(), media_type="text/x-shellscript",
                    headers={"X-Gateway-Version": package_version() or "", "Cache-Control": "no-store"})


@waf_gateway_link_router.get("/version")
async def gateway_version(g: WafGateways = Depends(gateway_auth)):
    """Called by a gateway node (X-Gateway-Token): the gateway package version this
    server ships and the version the node last reported."""
    return {"latest_version": package_version(), "agent_version": g.agent_version,
            "update_available": update_available(g.agent_version, package_version())}
