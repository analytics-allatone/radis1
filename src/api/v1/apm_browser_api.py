"""APM: time spent in the browser, and requests by country (v9.14.0).

    GET    /apm/browser                      page-load times measured by the browsers: phases, browsers, pages, countries
    GET    /apm/browser/setup                where the script runs: WAF sites (switch) and applications with the snippet
    PUT    /apm/browser/waf-sites/{id}       switch the script on / off for a site behind the WAF
    POST   /apm/browser/sites                an application not behind the WAF: makes its key and snippet
    DELETE /apm/browser/sites/{id}
    GET    /apm/geo                          average time and network breaks per country

Not signed in (called by pages and browsers):
    GET    /apm-rum/rum.js?k=<key>           the page script of a snippet site
    GET    /apm-rum/collect?k=<key>&...      one page load's times
"""
from __future__ import annotations

import time
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from apm import rum as RUM
from auth.jwt_auth import verify_token
from db.db import get_async_db
from models.rum_model import ApmRumEvents, ApmRumSites
from models.waf_model import WafGateways, WafSites
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

apm_browser_router = APIRouter(prefix="/apm")
apm_rum_public_router = APIRouter(prefix="/apm-rum")

Hours = Query(24, ge=0.25, le=744)
_KEYS: dict = {"at": 0.0, "by": {}}                    # key -> (site id, name), refreshed every 60 s
_RATE: dict = {}                                       # ip -> [window start, count]
RATE_PER_MIN = 120
GIF = (b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00"
       b"\x00\x02\x02D\x01\x00;")


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can change where the browser script runs")


def _base(request: Request) -> str:
    from core.settings import settings
    b = (settings.public_base_url or "").strip().rstrip("/")
    return b or str(request.base_url).rstrip("/")


def snippet(base: str, key: str) -> str:
    return f'<script async src="{base}/api/v1/apm-rum/rum.js?k={key}"></script>'


@apm_browser_router.get("/browser")
async def browser(hours: float = Hours, site: Optional[str] = Query(None, max_length=255), path: Optional[str] = Query(None, max_length=300),
                  browser: Optional[str] = Query(None, max_length=16), country: Optional[str] = Query(None, max_length=8),
                  db: AsyncSession = Depends(get_async_db)):
    """v9.14.0: page loads as the visitors' browsers measured them (Navigation Timing). `loads`, average /
    p75 / p95 of the whole load, time to first byte, first and largest contentful paint; `phases` - redirects,
    DNS lookup, connection, waiting for the server, download, building the page, images and late scripts -
    each with its average and share, and `finding` naming where the time goes; the same broken down
    `by_browser`, `by_device`, `by_path`, `by_country` and `by_site` (each with server_ms, browser_ms,
    network_ms), a `series` over time and the 20 `slowest` loads with their phases. `site`, `path`,
    `browser` and `country` narrow it - the drill-down. Empty lists when no page sent timings yet
    (see GET /apm/browser/setup)."""
    return standard_success_response(data=await RUM.summary(db, hours, site or None, path or None, browser or None, country or None),
                                     message="browser timings")


@apm_browser_router.get("/browser/setup")
async def browser_setup(request: Request, db: AsyncSession = Depends(get_async_db)):
    """v9.14.0: where the browser script runs. `waf_sites`: every site behind the WAF with `enabled` (the
    gateways add the script to its HTML pages) and the page loads received in 24 h; `sites`: applications not
    behind the WAF, each with its `snippet` to paste before </head> and its loads in 24 h; `what_is_sent`
    says what the script sends."""
    from datetime import datetime, timedelta, timezone
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    seen = dict((await db.execute(select(ApmRumEvents.site, func.count()).where(ApmRumEvents.timestamp >= since).group_by(ApmRumEvents.site))).all())
    waf = [{"id": s.id, "name": s.name, "hostname": s.hostname, "enabled": bool(s.rum_enabled), "loads_24h": int(seen.get(s.hostname.lower(), 0))}
           for s in (await db.execute(select(WafSites).order_by(WafSites.hostname))).scalars().all()]
    base = _base(request)
    sites = [{"id": s.id, "name": s.name, "enabled": s.enabled, "snippet": snippet(base, s.key), "loads_24h": int(seen.get(s.name.lower(), 0)),
              "created_by": s.created_by} for s in (await db.execute(select(ApmRumSites).order_by(ApmRumSites.name))).scalars().all()]
    return standard_success_response(data={
        "waf_sites": waf, "sites": sites, "console_url": base, "console_https": base.startswith("https://"),
        "what_is_sent": "One request per page load with times in milliseconds and the page path. No cookies, no page content, no query values.",
        "snippet_note": "The snippet loads from this console, so the visitors' browsers must reach it - and over https when the "
                        "application is on https (browsers block an http script on an https page). For a site behind the WAF use "
                        "the switch instead: the script then comes from the site's own address."}, message="browser setup")


class RumSwitchIn(BaseModel):
    enabled: bool


@apm_browser_router.put("/browser/waf-sites/{site_id}")
async def browser_waf_site(site_id: int, body: RumSwitchIn, request: Request, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_token)):
    """v9.14.0: switches the browser script on or off for a site behind the WAF. On: with their next sync
    (about 10 s) the gateways add one script tag before </head> of the site's HTML pages and answer
    /__radis/rum.js and /__radis/rum themselves. To find </head> the gateway asks the application for
    uncompressed pages and compresses them itself. Needs gateway 9.14.0 to forward the timings. Admin only;
    audited. Raises 404 for an unknown site."""
    _admin(user)
    s = await db.get(WafSites, site_id)
    if s is None:
        raise HTTPException(404, "site not found")
    s.rum_enabled = bool(body.enabled)
    host = s.hostname
    await audit(db, request, action="apm.browser.waf_site", actor=user, target_type="waf_site", target_id=site_id,
                detail={"hostname": host, "enabled": bool(body.enabled)}, commit=False)
    await db.commit()
    return standard_success_response(data={"id": site_id, "hostname": host, "enabled": bool(body.enabled)},
                                     message=f"browser timing {'on' if body.enabled else 'off'} for {host} - the gateways follow with their next sync (about 10 s)")


class RumSiteIn(BaseModel):
    name: str = Field(max_length=255, description="the application's host name, e.g. erp.example.in")


@apm_browser_router.post("/browser/sites", status_code=201)
async def browser_site_create(body: RumSiteIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """v9.14.0: registers an application that is not behind the WAF and returns its `snippet` - one script
    tag to paste before </head> of its pages. The key in it identifies the application only (it is visible
    in the page source); it gives no access to anything. Admin only; audited. Raises 400 for an invalid or
    already registered name."""
    import re
    _admin(user)
    name = body.name.strip().lower()
    if not re.match(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$", name):
        raise HTTPException(400, "give the host name of the application, for example erp.example.in")
    if (await db.execute(select(ApmRumSites).where(ApmRumSites.name == name))).scalars().first():
        raise HTTPException(400, f"{name} is already registered")
    s = ApmRumSites(name=name, key=RUM.new_key(), enabled=True, created_by=str(user.get("email") or user.get("sub") or "")[:255])
    db.add(s)
    await db.flush()
    await audit(db, request, action="apm.browser.site.create", actor=user, target_type="apm_rum_site", target_id=s.id, detail={"name": name}, commit=False)
    await db.commit()
    _KEYS["at"] = 0.0
    return standard_success_response(data={"id": s.id, "name": name, "snippet": snippet(_base(request), s.key)}, message="application registered")


@apm_browser_router.delete("/browser/sites/{sid}")
async def browser_site_delete(sid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """v9.14.0: removes an application's snippet key: timings sent with it are no longer accepted. What was
    received stays until its retention ends. Admin only; audited. Raises 404 for an unknown id."""
    _admin(user)
    s = await db.get(ApmRumSites, sid)
    if s is None:
        raise HTTPException(404, "no such application")
    name = s.name
    await db.delete(s)
    await audit(db, request, action="apm.browser.site.delete", actor=user, target_type="apm_rum_site", target_id=sid, detail={"name": name}, commit=False)
    await db.commit()
    _KEYS["at"] = 0.0
    return standard_success_response(data={"id": sid}, message=f"{name} removed")


@apm_browser_router.get("/geo")
async def geo(hours: float = Hours, site_id: Optional[int] = None, host: Optional[str] = Query(None, max_length=255),
              db: AsyncSession = Depends(get_async_db)):
    """v9.14.0: requests by the visitor's country, from the WAF gateways' request timings: per country
    `requests`, `visitors` (addresses), `avg_ms` and `p95_ms`, `band` (fast | slow | very_slow - the map
    colour), `breaks` and `break_pct` (requests that ended because the connection broke: 499 and 408) with
    `break_high` when a country's share stands out, `errors_5xx`, and where the browser script runs
    `page_loads`, `page_avg_ms` and `browser_network_ms` (DNS + connecting, measured by the browser).
    `findings` names the countries with a high share of network breaks or slow answers; `legend` holds
    the thresholds; `empty_why` says why there is nothing."""
    from apm import geomap as GM
    return standard_success_response(data=await GM.by_country(db, hours, site_id, host or None), message="by country")


# ── not signed in ─────────────────────────────────────────────────────────────
async def _site_of(db: AsyncSession, key: Optional[str]):
    if not key or len(key) > 48:
        return None
    if time.monotonic() - _KEYS["at"] > 60:
        rows = (await db.execute(select(ApmRumSites).where(ApmRumSites.enabled.is_(True)))).scalars().all()
        _KEYS.update(at=time.monotonic(), by={s.key: (s.id, s.name) for s in rows})
    return _KEYS["by"].get(key)


def _client(request: Request) -> str:
    return request.client.host if request.client else ""


def _allowed(ip: str) -> bool:
    now = time.monotonic()
    w = _RATE.get(ip)
    if w is None or now - w[0] >= 60:
        if len(_RATE) > 20000:
            _RATE.clear()
        _RATE[ip] = [now, 1]
        return True
    w[1] += 1
    return w[1] <= RATE_PER_MIN


@apm_rum_public_router.get("/rum.js")
async def rum_script(request: Request, k: str = Query(..., max_length=48), db: AsyncSession = Depends(get_async_db)):
    """The page script of an application with the snippet (no sign-in: browsers load it). An unknown or
    removed key gets an empty script, so a page never breaks."""
    site = await _site_of(db, k)
    body = RUM.script(f"{_base(request)}/api/v1/apm-rum/collect?k={k}") if site else "/* unknown key */"
    return Response(body, media_type="application/javascript", headers={"Cache-Control": "public, max-age=3600"})


@apm_rum_public_router.get("/collect")
async def rum_collect(request: Request, k: str = Query(..., max_length=48), db: AsyncSession = Depends(get_async_db)):
    """One page load's times from a browser (no sign-in). Always answers with an empty image; the times are
    stored when the key is known, the numbers are valid and the sender stays under 120 a minute. Nothing but
    the times, the page path, the sender's address and its User-Agent is read."""
    site = await _site_of(db, k)
    ip = _client(request)
    if site and _allowed(ip):
        err = RUM.is_error(request.url.query)
        row = (RUM.error_row if err else RUM.row)("snippet", site[1], site[0], request.url.query, ip, request.headers.get("user-agent"))
        if row:
            from apm import geo as GEO
            try:
                row["country"] = (await GEO.resolve(db, [ip])).get(ip) if not GEO.is_internal(ip) else None
            except Exception:                              # noqa: BLE001 - a country is optional
                row["country"] = None
            if row["country"] and len(str(row["country"])) > 8:
                row["country"] = None
            if err:
                from models.rum_model import ApmRumErrors
                db.add(ApmRumErrors(**row))
            else:
                db.add(ApmRumEvents(**row))
            await db.commit()
    return Response(GIF, media_type="image/gif", headers={"Cache-Control": "no-store"})


# ── why are there no browser times? (v9.15.0) ────────────────────────────────
async def _fetch(address: str, host: str, path: str, tls: bool) -> dict:
    """GET one path of the site through one gateway node. {"status", "headers", "text"} or {"error"}."""
    import httpx
    url = f"{'https' if tls else 'http'}://{address}{path}"
    try:
        async with httpx.AsyncClient(verify=False, timeout=8.0, follow_redirects=False) as c:   # noqa: S501 - the node is addressed by IP
            r = await c.get(url, headers={"Host": host, "User-Agent": "RADIS-browser-check", "Accept": "text/html,*/*"},
                            extensions={"sni_hostname": host} if tls else {})
        return {"status": r.status_code, "headers": {k.lower(): v for k, v in r.headers.items()}, "text": r.text[:400_000]}
    except Exception as e:                                 # noqa: BLE001
        return {"error": f"{e.__class__.__name__}: {str(e)[:200]}"}


FETCH = _fetch                                             # tests replace it


def csp_blocks(csp: Optional[str]) -> Optional[str]:
    """A sentence when the page's Content-Security-Policy keeps the script or its report from working."""
    if not csp:
        return None
    d = {}
    for part in csp.split(";"):
        w = part.strip().split()
        if w:
            d[w[0].lower()] = [x.lower() for x in w[1:]]

    def allows_self(name):
        v = d.get(name, d.get("default-src"))
        return v is None or any(x in ("'self'", "*", "https:", "http:") for x in v)
    if not allows_self("script-src-elem") or not allows_self("script-src"):
        return "the page's Content-Security-Policy does not allow scripts from its own address (script-src needs 'self')"
    if not allows_self("img-src"):
        return "the page's Content-Security-Policy does not allow images from its own address (img-src needs 'self'): the script cannot send its numbers"
    return None


@apm_browser_router.get("/browser/check")
async def browser_check(site_id: int, path: str = Query("/", max_length=300), db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_token)):
    """v9.15.0: why a site behind the WAF sends no browser times. Walks the chain and answers `steps`, each
    with `ok` (true, false, or null when it could not be checked), what was found and - when not ok - `fix`:
    the switch; the gateway nodes that serve the site and whether each runs 9.14.0 or newer (older ones
    add the script but do not forward the numbers); a real request for `path` through each connected node
    - is the script tag in the page, does the node answer /__radis/rum.js, does the page's
    Content-Security-Policy allow it; and what was received from the site in the last 24 hours. `verdict`
    is the first thing to fix, or says that everything is in place. Admin only. Raises 404 for an unknown
    site, 400 for a path that does not start with /."""
    from datetime import datetime, timedelta, timezone
    from api.v1.waf_gateway_api import version_tuple
    from api.v1.waf_site_gateways_api import build
    from models.rum_model import ApmRumErrors
    _admin(user)
    s = await db.get(WafSites, site_id)
    if s is None:
        raise HTTPException(404, "site not found")
    if not path.startswith("/") or " " in path:
        raise HTTPException(400, "the path must start with /")
    host = s.hostname
    steps = []

    def add(key, ok, text, fix=None):
        steps.append({"step": key, "ok": ok, "text": text, "fix": fix if ok is False else None})
    add("switch", bool(s.rum_enabled), "The browser script is switched on for this site." if s.rum_enabled else "The browser script is switched off for this site.",
        "Press Switch on.")
    info = (await build(db))["sites"].get(site_id) or {"groups": [], "ungrouped_nodes": []}
    nodes = {n["id"]: n for g in info["groups"] for n in g["nodes"]}
    nodes.update({n["id"]: n for n in info["ungrouped_nodes"]})
    gws = {g.id: g for g in (await db.execute(select(WafGateways).where(WafGateways.id.in_(list(nodes) or [0])))).scalars().all()}
    live = [n for n in nodes.values() if n["status"] in ("online", "error")]
    if not nodes:
        add("gateways", False, "No gateway serves this site.", "Attach the site to a gateway group: WAF, Protected applications, Gateways.")
    elif not live:
        add("gateways", False, f"None of the {len(nodes)} gateway node(s) of this site is connected to the console.", "Bring a gateway online first.")
    else:
        add("gateways", True, f"{len(live)} of {len(nodes)} gateway node(s) of this site are connected: {', '.join(n['name'] for n in live)}.")
        old = [f"{n['name']} ({gws[n['id']].agent_version or 'version not known'})" for n in live
               if version_tuple(gws[n["id"]].agent_version) < (9, 14)]
        add("gateway_version", not old,
            "Every connected node runs 9.14.0 or newer and forwards the browser's numbers." if not old
            else f"These nodes run a version before 9.14.0: {', '.join(old)}. They add the script to the pages, but they do not forward the numbers "
                 "the browsers send - this alone explains an empty Browser page.",
            "Update them: WAF, Gateways, Update gateways.")
    tls = bool(s.tls)
    for n in live[:6]:
        addr = n.get("address")
        if not addr:
            add(f"page:{n['name']}", None, f"{n['name']}: its address is not known to the console, so the page could not be requested through it.")
            continue
        r = await FETCH(addr, host, path, tls)
        if "error" in r and tls:
            r = await FETCH(addr, host, path, False)
        if "error" in r:
            add(f"page:{n['name']}", None, f"{n['name']} ({addr}): the console could not request the page through it ({r['error']}). "
                                           "That says nothing about visitors; it only means this check cannot look.")
            continue
        ct = r["headers"].get("content-type", "")
        if r["status"] in (301, 302, 303, 307, 308):
            add(f"page:{n['name']}", None, f"{n['name']}: {path} answers with a redirect to {r['headers'].get('location', 'another address')} - "
                                           "check with the path of a real page (type it in the box).")
        elif "text/html" not in ct:
            add(f"page:{n['name']}", None, f"{n['name']}: {path} is not an HTML page (it is {ct or 'of unknown type'}, status {r['status']}). The script "
                                           "is only added to HTML pages - check with the path of a real page.")
        elif "/__radis/rum.js" in r["text"]:
            csp = csp_blocks(r["headers"].get("content-security-policy"))
            add(f"page:{n['name']}", csp is None, f"{n['name']}: the script tag is in the page {path}." + (f" But {csp}." if csp else ""),
                "Add 'self' to that directive in the application's Content-Security-Policy header.")
        elif "</head>" not in r["text"].lower():
            add(f"page:{n['name']}", False, f"{n['name']}: the page {path} has no </head>, so there is no place the gateway adds the script to.",
                "Use a page that has a <head>, or paste the snippet into the application's pages instead.")
        elif r["headers"].get("content-encoding"):
            add(f"page:{n['name']}", False, f"{n['name']}: the application sent {path} compressed ({r['headers']['content-encoding']}) although the gateway "
                                            "asked for an uncompressed page, so the gateway cannot add the script.",
                "Switch off forced compression in the application, or paste the snippet into its pages instead.")
        else:
            add(f"page:{n['name']}", False if s.rum_enabled else None,
                f"{n['name']}: the page {path} does not contain the script tag" + (" yet - the node may not have applied the change (it follows within about 10 s of the switch)." if s.rum_enabled else " (the switch is off)."),
                "Wait 10 seconds and check again; if it stays, look at WAF, Gateways for a configuration this node refused.")
        if r["status"] and "text/html" in ct and "/__radis/rum.js" in r["text"]:
            j = await FETCH(addr, host, RUM.RUM_JS_PATH, tls)
            okj = j.get("status") == 200 and "javascript" in (j.get("headers") or {}).get("content-type", "")
            add(f"script:{n['name']}", okj, f"{n['name']} answers {RUM.RUM_JS_PATH} with the script." if okj
                else f"{n['name']} does not answer {RUM.RUM_JS_PATH} with the script (status {j.get('status', j.get('error'))}).",
                "Something in front of the gateway, or a rule, takes that path: let /__radis/ through.")
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    n_t, last_t = (await db.execute(select(func.count(), func.max(ApmRumEvents.timestamp)).where(ApmRumEvents.site == host.lower(), ApmRumEvents.timestamp >= since))).one()
    n_e, last_e = (await db.execute(select(func.count(), func.max(ApmRumErrors.timestamp)).where(ApmRumErrors.site == host.lower(), ApmRumErrors.timestamp >= since))).one()
    add("received", bool(n_t), f"{int(n_t)} page load(s) and {int(n_e)} browser error(s) received from {host} in the last 24 hours"
        + (f"; the last page load at {last_t.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M')} UTC." if last_t else "."),
        "When everything above is in place: open a page of the site in a browser, wait for it to finish loading, and look again after about 20 "
        "seconds (the gateway forwards in batches).")
    bad = next((x for x in steps if x["ok"] is False and x["step"] != "received"), None)
    verdict = (f"First fix this: {bad['text']} {bad['fix']}" if bad else
               "Everything the console can check is in place and numbers arrive." if n_t else
               "Everything the console can check is in place, but no number has arrived yet: open a page of the site in a browser and look again "
               "after about 20 seconds.")
    return standard_success_response(data={"site": {"id": s.id, "hostname": host}, "path": path, "steps": steps, "ok": bad is None, "verdict": verdict}, message="browser check")
