"""Which certificate serves a protected site, and binding one to it (v9.0).

The gateway picks a site's certificate in waf_gateway_api.pick_certificate:
    1. the certificate pinned on the site's proxy record (WafHosts.cert_id), if usable and covering
    2. the site's own ACTIVE certificate (WafCertificates.site_id = site, status active)
    3. the usable library certificate (active / inactive) covering the name that expires last
Deleting a site leaves its certificates in the library, unbound. This module

    * re-attaches such a certificate when the site is created again (or renamed to a name it
      covers) — `auto_attach`
    * lists the certificates that could serve a hostname and what choosing each would do —
      `candidates`: keep / attach / move / share / refused
    * binds an explicitly chosen certificate — `attach` — refusing to take a certificate away from
      another TLS site that is serving with it, except a wildcard / multi-domain certificate that
      covers both names, which is SHARED (pinned on this site's record, left bound where it is).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from fastapi import HTTPException
from sqlalchemy import select

USABLE_STATUS = ("active", "inactive", "replaced")


def _now():
    return datetime.now(timezone.utc)


def usable(c, now: Optional[datetime] = None) -> bool:
    now = now or _now()
    return bool(c and c.cert_pem and c.key_enc and (not c.not_after or c.not_after > now) and c.status in USABLE_STATUS)


def covers(c, host: str) -> bool:
    from waf_engine import certs as C
    return C.covers(c.domains or [], host)


def brief(c, how: Optional[str] = None) -> Optional[dict]:
    if c is None:
        return None
    now = _now()
    return {"id": c.id, "name": c.name, "domains": c.domains or [], "issuer": c.issuer, "source": c.source,
            "status": c.status, "not_after": c.not_after.isoformat() if c.not_after else None,
            "days_left": (c.not_after - now).days if c.not_after else None, "how": how}


async def record_of(db, site):
    """The site's proxy record (linked by site_id, else by name)."""
    from sqlalchemy import func
    from models.waf_model import WafHosts
    h = (await db.execute(select(WafHosts).where(WafHosts.site_id == site.id).order_by(WafHosts.id))).scalars().first()
    if h is None:
        h = (await db.execute(select(WafHosts).where(func.lower(WafHosts.name) == (site.hostname or "").lower())))\
            .scalars().first()
    return h


async def current(db, site) -> tuple[Optional[object], str]:
    """(certificate the gateway serves for the site now, how) — exactly pick_certificate."""
    from api.v1.waf_gateway_api import pick_certificate
    rec = await record_of(db, site)
    return await pick_certificate(db, site, (site.hostname or "").lower(), rec.cert_id if rec is not None else None)


async def live_for(db, c) -> Optional[object]:
    """The other TLS site this certificate is serving right now (bound to it and picked for it), else None."""
    from models.waf_model import WafSites
    if c.site_id is None:
        return None
    s = await db.get(WafSites, c.site_id)
    if s is None or not s.tls:
        return None
    cur, _ = await current(db, s)
    return s if cur is not None and cur.id == c.id else None


async def best_unbound(db, hostname: str):
    """The unbound library certificate that would be re-attached to a site with this name."""
    from models.waf_model import WafCertificates
    now = _now()
    rows = (await db.execute(select(WafCertificates).where(WafCertificates.site_id.is_(None))
                             .order_by(WafCertificates.id))).scalars().all()
    cands = [c for c in rows if usable(c, now) and covers(c, hostname)]
    return max(cands, key=lambda c: (c.not_after or now, c.id)) if cands else None


async def auto_attach(db, site) -> Optional[str]:
    """Create / rename: when the site has no usable certificate of its own covering its name, bind
    the best unbound library certificate covering it (latest expiry) and make it active. Returns the
    sentence to show, or None when nothing was attached."""
    from models.waf_model import WafCertificates
    from waf_engine import cert_manager as M
    now = _now()
    own = (await db.execute(select(WafCertificates).where(WafCertificates.site_id == site.id)
                            .order_by(WafCertificates.id))).scalars().all()
    if any(c.status == "active" and usable(c, now) and covers(c, site.hostname) for c in own):
        return None
    mine = [c for c in own if usable(c, now) and covers(c, site.hostname)]   # e.g. renamed back to a covered name
    c = max(mine, key=lambda x: (x.not_after or now, x.id)) if mine else await best_unbound(db, site.hostname)
    if c is None:
        return None
    where = "this site's" if c.site_id == site.id else "from the library"
    c.site_id, c.status = site.id, "active"
    await db.flush()
    await M.activate(db, c)
    exp = f", valid until {c.not_after:%d %b %Y}" if c.not_after else ""
    verb = "re-activated" if where == "this site's" else "attached and activated"
    return f"certificate '{c.name}' ({', '.join(c.domains or [])}{exp}) {where} was {verb}"


async def candidates(db, hostname: str, site=None) -> dict:
    """Usable certificates that cover `hostname` and what choosing each would do for `site`
    (None = a site being created): keep | attach | move | share | refused."""
    from models.waf_model import WafCertificates, WafSites
    now = _now()
    host = (hostname or "").strip().lower()
    sites = {s.id: s for s in (await db.execute(select(WafSites))).scalars().all()}
    rows = (await db.execute(select(WafCertificates).where(WafCertificates.cert_pem.is_not(None))
                             .order_by(WafCertificates.id))).scalars().all()
    out = []
    for c in rows:
        if not covers(c, host):
            continue
        d = brief(c)
        d["usable"] = usable(c, now)
        owner = sites.get(c.site_id) if c.site_id else None
        d["site_id"], d["site"] = c.site_id, owner.hostname if owner else None
        if not d["usable"]:
            d["action"], d["note"] = "refused", ("expired" if c.not_after and c.not_after <= now
                                                 else "no private key" if not c.key_enc else f"status {c.status}")
        elif site is not None and c.site_id == site.id:
            d["action"], d["note"] = "keep", "this site's certificate" + ("" if c.status == "active" else " (will be activated)")
        elif owner is None:
            d["action"], d["note"] = "attach", "in the library, unbound — it will be attached to this site"
        else:
            live = await live_for(db, c)
            if live is None:
                d["action"], d["note"] = "move", f"bound to {owner.hostname}, which does not serve with it — it moves here"
            elif covers(c, owner.hostname):
                d["action"], d["note"] = "share", f"serving {owner.hostname} — it also covers this name, so both sites use it"
            else:
                d["action"], d["note"] = "refused", (f"it is the live certificate of {owner.hostname} (TLS on) — activate "
                                                     f"another certificate there first")
        out.append(d)
    order = {"keep": 0, "attach": 1, "share": 2, "move": 3, "refused": 4}
    out.sort(key=lambda d: (order[d["action"]], -(datetime.fromisoformat(d["not_after"]).timestamp() if d["not_after"] else 0)))
    own = [c for c in rows if site is not None and c.site_id == site.id and usable(c, now) and covers(c, host)]
    if site is not None and host == (site.hostname or "").lower():
        cur, how = await current(db, site)
        auto = brief(cur, how)
        auto_note = (f"'{cur.name}' ({ {'pinned': 'pinned', 'site': 'this site’s', 'library': 'shared from the library'}.get(how, how) })"
                     if cur else "none — request or upload one")
    elif own:                                       # renamed (back) to a name one of its own certificates covers
        pick = max(own, key=lambda c: (c.not_after or now, c.id))
        auto, auto_note = brief(pick, "site"), f"'{pick.name}' (this site’s, active after saving)"
    else:
        unbound = await best_unbound(db, host)
        if unbound is not None:
            auto, auto_note = brief(unbound, "attach"), f"'{unbound.name}' from the library (attached on save)"
        else:
            lib = [c for c in rows if usable(c, now) and c.status in ("active", "inactive") and covers(c, host)]
            pick = max(lib, key=lambda c: (c.not_after or now, c.id)) if lib else None
            auto = brief(pick, "library")
            auto_note = f"'{pick.name}' shared from the library" if pick else "none — request or upload one"
    return {"hostname": host, "automatic": auto, "automatic_note": auto_note, "candidates": out}


async def attach(db, site, cert_id: int) -> str:
    """Bind certificate `cert_id` to `site` (0 = automatic). Raises 400/404/409 with a clear message.
    Returns a sentence describing what happened (the caller commits)."""
    from models.waf_model import WafCertificates
    from waf_engine import cert_manager as M
    rec = await record_of(db, site)
    if not cert_id:
        if rec is not None and rec.cert_id:
            rec.cert_id = None
        cur, how = await current(db, site)
        return ("certificate: automatic — " + (f"'{cur.name}' is used ({how})" if cur else
                                                "no certificate covers the name yet"))
    c = await db.get(WafCertificates, cert_id)
    if c is None:
        raise HTTPException(404, f"certificate {cert_id} not found")
    if not c.cert_pem or c.status in ("pending", "awaiting_dns", "failed"):
        raise HTTPException(409, f"certificate '{c.name}' has not been issued ({c.status})")
    if c.not_after and c.not_after <= _now():
        raise HTTPException(409, f"certificate '{c.name}' expired on {c.not_after:%d %b %Y}")
    if not c.key_enc:
        raise HTTPException(409, f"certificate '{c.name}' has no private key — the gateway cannot serve it")
    if not covers(c, site.hostname):
        raise HTTPException(400, f"certificate '{c.name}' does not cover {site.hostname} ({', '.join(c.domains or [])})")
    if c.site_id not in (None, site.id):
        live = await live_for(db, c)
        if live is not None:
            if not covers(c, live.hostname):
                raise HTTPException(409, f"certificate '{c.name}' is the live certificate of {live.hostname} (TLS on) — "
                                         f"moving it would leave that site without HTTPS. Activate another certificate "
                                         f"for {live.hostname} first, or turn TLS off there")
            if rec is None:
                raise HTTPException(409, f"{site.hostname} has no proxy record to share the certificate on")
            rec.cert_id = c.id                       # shared: pinned here, stays bound to the other site
            return f"certificate '{c.name}' is shared with {live.hostname} (both names are covered)"
    moved_from = c.site_id if c.site_id not in (None, site.id) else None
    c.site_id, c.status = site.id, "active"
    await db.flush()
    await M.activate(db, c)
    if rec is not None and rec.cert_id and rec.cert_id != c.id:
        rec.cert_id = None                           # a pin would override the site's certificate
    return f"certificate '{c.name}' is now active for {site.hostname}" + (" (moved from another site)" if moved_from else "")
