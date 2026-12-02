"""Deployment truth (v9.0): is a protected site really served by the WAF gateways?

The console used to show a site as "protected" as soon as it was saved, whether or not
any nginx on any gateway had it. This module answers, for every site × registered
gateway, what that gateway really does with the site, and why:

    live_https       the gateway runs a configuration that serves the site over HTTPS
    live_http        it serves the site over plain HTTP: expected when TLS is off for the
                     site, DEGRADED when TLS is on (no usable certificate covers the name)
    pending          RADIS has (or will on the next fetch) hand the gateway a configuration
                     with the site, but the gateway does not run it yet
    stalled          pending for more than STALL_SECONDS (5 min)
    offline_missing  the gateway has not contacted RADIS for ONLINE_SECONDS (90 s) and the
                     configuration it still runs does NOT include the site
    offline_serving  offline, but its last known configuration includes the site
    not_served       the last bundle built for the gateway deliberately leaves the site out
                     (manifest served=false, e.g. its proxy record is DNS only)
    not_assigned     the gateway's HA group serves other sites only
    unknown          the gateway has not reported which sites it runs (yet)

What a gateway runs comes from the columns the gateway link fills (contract shared with
the gateway side of v9.0):
    serving                  [{site_id, hostname, https}] — the RUNNING configuration (the truth)
    served_manifest(_version) the manifest of the last bundle built for the node
When `serving` is NULL (an agent that does not report it) the manifest is used, but only if
the node runs exactly that bundle (applied_version == served_manifest_version); otherwise
the state is unknown — "waiting for the gateway to report".

Site summary (`summarize`):
    live         every ONLINE assigned gateway serves it with the expected TLS (and no
                 offline gateway is known to run a configuration without it)
    partial      some do (e.g. 1 of 2)
    not_live     none does — includes "every assigned gateway is offline"
    degraded     online gateways serve it, but over HTTP only while TLS is on
    no_gateways  no gateway that ever connected is assigned to the site
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

ONLINE_SECONDS = 90
STALL_SECONDS = 300
CURRENT_MARGIN_S = 3          # a sync reported this long after a change has fetched the new bundle

LIVE_STATES = ("live_https", "live_http")
STATE_LABEL = {
    "live_https": "Live (HTTPS)", "live_http": "Live (HTTP)", "pending": "Deploying", "stalled": "Stalled",
    "offline_missing": "Offline — site missing", "offline_serving": "Offline — last config has it",
    "not_served": "Not served", "not_assigned": "Not assigned", "unknown": "Unknown",
}

FIX_OFFLINE = ("On the gateway host run `sudo podman logs --tail 50 sentinel-waf` (docker on Docker hosts) to see why the "
               "container cannot reach RADIS. If the host itself reaches RADIS (curl / telnet to port 8000) but the "
               "container does not ('No route to host', 'timed out', 'Connection refused'), the host firewall is dropping the "
               "container's outbound traffic — a firewalld reload removes Podman's forwarding rules: re-apply the gateway "
               "firewall rules and make them survive reloads (`sudo bash waf-firewall.sh install`, then `sudo bash "
               "waf-firewall.sh status` in the gateway folder — 9.0 gateways). The node shows online here within 90 s "
               "of reconnecting; WAF → Logs then shows the outage with its cause.")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(d: Optional[datetime]) -> Optional[str]:
    return d.isoformat() if d else None


def _fmt(d: Optional[datetime]) -> str:
    """'1 Nov 19:12 UTC' — server-side text; the console renders the ISO `since` in local time."""
    if not d:
        return "an unknown time"
    d = d.astimezone(timezone.utc)
    return f"{d.day} {d:%b %H:%M} UTC"


def _host(v) -> str:
    return str(v or "").strip().lower()


def is_online(g, now: datetime) -> bool:
    return bool(g.last_seen and (now - g.last_seen).total_seconds() < ONLINE_SECONDS)


def never_connected(g) -> bool:
    return not g.last_seen


def running_config(g) -> tuple[Optional[list], str]:
    """(entries of the configuration the node RUNS, source) — source serving | manifest | none."""
    if g.serving is not None:
        return [e for e in (g.serving or []) if isinstance(e, dict)], "serving"
    if g.served_manifest is not None and g.applied_version and g.applied_version == g.served_manifest_version:
        return [e for e in (g.served_manifest or []) if isinstance(e, dict) and e.get("served")], "manifest"
    return None, "none"


def _find(entries: Optional[list], site) -> tuple[Optional[dict], Optional[dict]]:
    """(entry serving the site's CURRENT hostname, entry of the same site under another (old) name)."""
    if entries is None:
        return None, None
    host = _host(site.hostname)
    exact = next((e for e in entries if _host(e.get("hostname")) == host), None)
    old = None
    if exact is None:
        old = next((e for e in entries if e.get("site_id") == site.id), None)
    return exact, old


def last_error(g) -> Optional[str]:
    """The most telling error the node (or its connectivity report) gave."""
    conn = g.connectivity if isinstance(g.connectivity, dict) else {}
    out = conn.get("last_outage") if isinstance(conn.get("last_outage"), dict) else {}
    errs = out.get("errors")
    if isinstance(errs, dict) and errs:
        top = max(errs.items(), key=lambda kv: (kv[1] if isinstance(kv[1], (int, float)) else 0))
        return str(top[0])[:300]
    if isinstance(errs, list) and errs:
        return str(errs[-1])[:300]
    if g.last_error:
        return (str(g.last_error).strip().splitlines() or [""])[0][:300]
    return None


def diagnosis(g) -> Optional[str]:
    conn = g.connectivity if isinstance(g.connectivity, dict) else {}
    out = conn.get("last_outage") if isinstance(conn.get("last_outage"), dict) else {}
    d = out.get("diagnosis") or conn.get("diagnosis")
    return str(d)[:600] if d else None


def assigned(g, groups: dict, site_id: int) -> bool:
    grp = groups.get(g.group_id) if g.group_id else None
    return grp is None or grp.site_ids is None or site_id in set(grp.site_ids or [])


def gateway_state(site, g, groups: dict, now: datetime, since: Optional[datetime] = None) -> dict:
    """What gateway `g` does with `site` — {state, reason, fix, since, https, online, current, ...}."""
    grp = groups.get(g.group_id) if g.group_id else None
    base = {"gateway_id": g.id, "gateway": g.name, "group": grp.name if grp else None,
            "online": is_online(g, now), "last_seen": _iso(g.last_seen), "https": None, "certificate": None,
            "since": None, "fix": None, "change_pending": False, "current": None, "never_connected": never_connected(g),
            "source": None}

    def out(state, reason, fix=None, since_=None, **kw):
        return {**base, "state": state, "label": STATE_LABEL[state], "reason": reason, "fix": fix,
                "since": _iso(since_), **kw}

    if not assigned(g, groups, site.id):
        return out("not_assigned", f"{g.name} is in HA group {grp.name}, which serves other sites only",
                   f"Add the site to group {grp.name} under WAF → Admin if this gateway should serve it")
    if never_connected(g):
        return out("unknown", f"{g.name} is registered but has never contacted RADIS",
                   "Install the gateway with the command shown when it was registered (WAF → Gateways → Rotate token "
                   "shows a new one); it appears online here within 90 s")
    running, source = running_config(g)
    base["source"] = source
    exact, old = _find(running, site)
    manifest = [e for e in (g.served_manifest or []) if isinstance(e, dict)] if g.served_manifest is not None else None
    m_exact = next((e for e in manifest or [] if _host(e.get("hostname")) == _host(site.hostname)
                    and (e.get("site_id") in (None, site.id))), None)
    online = base["online"]
    tls = bool(site.tls)
    err = last_error(g)

    # deploy progress for a change saved at `since`: has this node fetched and applied the bundle since?
    if since is not None:
        synced_after = (g.served_at and g.served_at >= since) or (
            g.last_sync_at and (g.last_sync_at - since).total_seconds() >= CURRENT_MARGIN_S)
        base["current"] = bool(online and synced_after and g.applied_version and g.applied_version == g.served_version
                               and (g.last_sync_result in (None, "applied", "unchanged")))

    if not online:
        lost = f"{g.name} has not contacted RADIS since {_fmt(g.last_seen)}"
        tail = (f" Last error: {err}." if err else "") + (f" Diagnosis: {diagnosis(g)}." if diagnosis(g) else "")
        if exact is not None:
            https = bool(exact.get("https"))
            note = "" if https or not tls else " — over HTTP only (no certificate in that configuration)"
            return out("offline_serving", f"{lost} — it still serves its previous configuration, which includes this site"
                       f"{note}; changes made since then do not reach it.{tail}", FIX_OFFLINE, g.last_seen, https=https)
        if running is not None:
            what = f" (it still has the old name {old.get('hostname')})" if old else ""
            return out("offline_missing", f"{lost} — it still serves its previous configuration, which does not include "
                       f"this site{what}.{tail}", FIX_OFFLINE, g.last_seen)
        return out("unknown", f"{lost}; it never reported which sites its running configuration serves.{tail}",
                   FIX_OFFLINE, g.last_seen)

    # online
    if m_exact is not None and m_exact.get("served") is False and g.served_manifest_version == g.served_version:
        why = str(m_exact.get("reason") or "no reason given")
        fix = ("Switch the record to Proxied on the Proxy tab (or Edit the site: saving it re-links the record)"
               if why.lower().startswith("dns only") else
               "Edit the site and correct its hostname" if "hostname" in why.lower() else
               "See WAF → Logs for the bundle warnings of this gateway")
        return out("not_served", f"RADIS leaves this site out of {g.name}'s configuration: {why}", fix, g.served_at)
    if exact is not None:
        https = bool(exact.get("https"))
        cert = exact.get("certificate") if isinstance(exact.get("certificate"), dict) else None
        pend = bool(g.served_version and g.applied_version != g.served_version) or (
            exact.get("site_id") not in (None, site.id))
        since_ = g.serving_at if source == "serving" else g.applied_at
        if tls and not https:
            return out("live_http", f"{g.name} serves this site over HTTP only — TLS is on, but no usable certificate "
                       "covers the name, so https:// visitors get an error (ERR_SSL_UNRECOGNIZED_NAME_ALERT)",
                       "Attach or request a certificate: Edit site → Certificate, or WAF → Certificates", since_,
                       https=False, certificate=cert, change_pending=pend, degraded=True)
        if not tls:
            return out("live_http", f"{g.name} serves this site over HTTP (TLS is off for this site)", None, since_,
                       https=https, certificate=cert, change_pending=pend)
        return out("live_https", f"{g.name} serves this site over HTTPS"
                   + (f" with '{cert.get('name')}'" if cert and cert.get("name") else ""), None, since_,
                   https=True, certificate=cert, change_pending=pend)
    # online, but its running configuration does not serve the name (or we cannot tell)
    if running is None and m_exact is None:
        return out("unknown", f"waiting for {g.name} to report which sites its running configuration serves"
                   + (f" (last error: {err})" if g.status == "error" and err else ""),
                   "The gateway reports after its next configuration sync (~10 s); an agent older than v9.0 reports it "
                   "once it runs the bundle RADIS last served it — update the gateway (sudo bash update-gateway.sh) "
                   "if this stays")
    if m_exact is not None and m_exact.get("served"):
        start = g.served_at
        if g.applied_version and g.applied_version == g.served_manifest_version:
            detail = (f"{g.name} reports it runs configuration {g.applied_version}, which RADIS built with this site, "
                      "but its running nginx does not serve the name")
        else:
            detail = f"RADIS served it in configuration {g.served_manifest_version} at {_fmt(g.served_at)}; " \
                     f"{g.name} still runs {g.applied_version or 'nothing'}"
    else:
        start = max([d for d in (site.created_at, getattr(site, "updated_at", None)) if d] or [now])
        detail = f"waiting for {g.name}'s next configuration fetch (every ~10 s)"
        if old is not None:
            detail = f"{g.name} still serves it under the old name {old.get('hostname')}; " + detail
    failing = g.status == "error" or (g.sync_failures or 0) > 0 or g.last_sync_result in (
        "rejected", "reload_failed", "fetch_failed", "apply_error")
    if failing and err:
        detail += f". Last sync: {g.last_sync_result or 'error'} — {err}"
    age = (now - start).total_seconds() if start else 0
    if age > STALL_SECONDS or (failing and age > 60):
        return out("stalled", f"Not live on {g.name} for {int(age // 60)} min: {detail}",
                   "Open WAF → Logs for this gateway: an nginx -t rejection or reload failure keeps the previous "
                   "configuration running. Fix the reported problem (or the site setting it names) and the gateway "
                   "applies the next bundle within ~10 s", start)
    return out("pending", f"Deploying to {g.name}: {detail}", None, start)


def summarize(site, states: list[dict]) -> dict:
    """Site summary over its per-gateway states (see module docstring)."""
    tls = bool(site.tls)
    considered = [s for s in states if s["state"] != "not_assigned" and not s["never_connected"]]
    total = len(considered)
    online = [s for s in considered if s["online"]]
    good = [s for s in online if s["state"] == "live_https" or (s["state"] == "live_http" and not tls)]
    http_only = [s for s in online if s["state"] == "live_http" and tls]
    off_ok = [s for s in considered if s["state"] == "offline_serving" and (s["https"] or not tls)]
    off_missing = [s for s in considered if s["state"] in ("offline_missing",)]
    served = len(good) + len(off_ok)
    never = [s["gateway"] for s in states if s["never_connected"] and s["state"] != "not_assigned"]

    def res(status, label, reason):
        return {"status": status, "label": label, "served": served, "total": total, "reason": reason,
                "online": len(online), "http_only": len(http_only), "change_pending": any(s["change_pending"] for s in good)}

    def why(rows):
        return "; ".join(f"{s['gateway']}: {s['reason']}" for s in rows)[:900]

    if total == 0:
        if never:
            return res("no_gateways", "No gateway", f"{', '.join(never)} registered but never connected — no gateway serves "
                                                   "this site yet")
        if any(s["state"] == "not_assigned" for s in states):
            return res("no_gateways", "No gateway", "no gateway group serves this site — add it to a group under WAF → Admin")
        return res("no_gateways", "No gateway", "no WAF gateway is registered — register one under WAF → Gateways")
    if not online:
        return res("not_live", "Gateway offline", "no assigned gateway is online — " + why(considered))
    if len(good) == len(online) and not off_missing:
        why_live = "served by " + ", ".join(s["gateway"] for s in good) + (" over HTTPS" if tls else " over HTTP (TLS off)")
        if off_ok:
            why_live += ("; offline, last known configuration includes it: " + ", ".join(s["gateway"] for s in off_ok))
        return res("live", f"Live {served}/{total}", why_live)
    if not good and http_only and len(http_only) == len(online):
        return res("degraded", "HTTP only", why(http_only))
    if not good and not http_only:
        return res("not_live", "Not live", why([s for s in considered if s not in good]))
    return res("partial", f"Partial {served}/{total}", why([s for s in considered if s not in good and s not in off_ok]))


def deploy_progress(states: list[dict], summary: dict, since: datetime) -> dict:
    """After a save at `since`: has every online assigned gateway fetched and applied it?"""
    considered = [s for s in states if s["state"] != "not_assigned" and not s["never_connected"] and s["online"]]
    current = [s for s in considered if s["current"]]
    failing = [s for s in considered if s["state"] in ("stalled", "not_served")]
    done = bool(considered) and len(current) == len(considered)
    live_on = sum(1 for s in current if s["state"] in LIVE_STATES)
    if not considered:
        return {"since": _iso(since), "done": True, "ok": False, "live_on": 0, "total": 0,
                "message": f"Saved — but {summary['reason']}"}
    if done:
        ok = summary["status"] == "live"
        msg = (f"Live on {live_on} of {len(considered)} gateway{'s' if len(considered) != 1 else ''}" if ok
               else f"Applied on every gateway, but the site is {summary['label']}: {summary['reason']}")
        return {"since": _iso(since), "done": True, "ok": ok, "live_on": live_on, "total": len(considered), "message": msg}
    msg = f"Waiting for gateways… live on {live_on} of {len(considered)}"
    if failing:
        msg += " — " + "; ".join(f"{s['gateway']}: {s['reason']}" for s in failing)[:500]
    return {"since": _iso(since), "done": False, "ok": False, "live_on": live_on, "total": len(considered),
            "message": msg, "waiting": [s["gateway"] for s in considered if not s["current"]]}


def gateway_health(g, groups: dict, now: datetime) -> Optional[dict]:
    """Banner entry for a gateway that is offline or stalled (None when it is fine / never connected)."""
    if never_connected(g):
        return None
    grp = groups.get(g.group_id) if g.group_id else None
    if not is_online(g, now):
        return {"gateway_id": g.id, "gateway": g.name, "group": grp.name if grp else None, "problem": "offline",
                "since": _iso(g.last_seen), "last_error": last_error(g), "diagnosis": diagnosis(g), "fix": FIX_OFFLINE,
                "text": f"{g.name} has not contacted RADIS since {_fmt(g.last_seen)}"}
    behind = bool(g.served_version and g.applied_version != g.served_version and g.served_at
                  and (now - g.served_at).total_seconds() > STALL_SECONDS)
    failing = (g.sync_failures or 0) > 0 and g.status == "error" and g.last_error_at and \
        (now - g.last_error_at) < timedelta(minutes=10) and (g.sync_failures or 0) * 10 >= STALL_SECONDS
    if behind or failing:
        since = g.served_at if behind else g.last_error_at
        return {"gateway_id": g.id, "gateway": g.name, "group": grp.name if grp else None, "problem": "stalled",
                "since": _iso(since), "last_error": last_error(g), "diagnosis": diagnosis(g),
                "fix": "Open WAF → Logs for this gateway (nginx -t output / reload error); it keeps serving its previous "
                       "configuration until a bundle applies",
                "text": f"{g.name} has not applied the configuration RADIS served it at {_fmt(since)}"
                        + (f" — {last_error(g)}" if last_error(g) else "")}
    return None


async def compute(db, site_ids: Optional[list[int]] = None, since: Optional[datetime] = None,
                  track: bool = True) -> dict:
    """{"sites": {site_id: {site_id, hostname, summary, gateways: [...], not_live_since}}, "banner": [...]}.
    track=True records each site's status in waf_site_deploy_state (bad_since for WAF-SITE-NOT-LIVE)."""
    from sqlalchemy import select
    from models.waf_model import WafSites, WafGateways
    from models.waf_gateway_model import WafGatewayGroups
    now = _now()
    q = select(WafSites).order_by(WafSites.name, WafSites.id)
    if site_ids is not None:
        q = q.where(WafSites.id.in_(list(site_ids) or [-1]))
    sites = (await db.execute(q)).scalars().all()
    gws = (await db.execute(select(WafGateways).order_by(WafGateways.id))).scalars().all()
    groups = {x.id: x for x in (await db.execute(select(WafGatewayGroups))).scalars().all()}
    out: dict = {}
    for s in sites:
        states = [gateway_state(s, g, groups, now, since) for g in gws]
        summ = summarize(s, states)
        d = {"site_id": s.id, "hostname": s.hostname, "name": s.name, "tls": bool(s.tls), "summary": summ,
             "gateways": states}
        if since is not None:
            d["deploy"] = deploy_progress(states, summ, since)
        out[s.id] = d
    if track and out:
        bad = await record(db, out, now)
        for sid, b in bad.items():
            out[sid]["summary"]["not_live_since"] = _iso(b)
    banner = []
    for g in gws:
        h = gateway_health(g, groups, now)
        if h is None:
            continue
        h["sites_not_live"] = sorted(d["hostname"] for d in out.values()
                                     for st in d["gateways"] if st["gateway_id"] == g.id
                                     and st["state"] in ("offline_missing", "stalled", "pending", "unknown"))
        banner.append(h)
    return {"sites": out, "banner": banner, "checked_at": _iso(now)}


BAD = ("not_live", "degraded")


async def record(db, sites: dict, now: datetime) -> dict:
    """Upsert waf_site_deploy_state; returns {site_id: bad_since}. Never fails the caller."""
    from sqlalchemy import select
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    from models.waf_site_model import WafSiteDeployState
    try:
        prev = {r.site_id: r for r in (await db.execute(select(WafSiteDeployState).where(
            WafSiteDeployState.site_id.in_(list(sites))))).scalars().all()}
        res = {}
        for sid, d in sites.items():
            st = d["summary"]["status"]
            p = prev.get(sid)
            status_since = p.status_since if p and p.status == st else now
            bad_since = (p.bad_since if p and p.bad_since else now) if st in BAD else None
            res[sid] = bad_since
            detail = {"reason": d["summary"]["reason"][:900],
                      "gateways": [{"name": x["gateway"], "state": x["state"], "reason": x["reason"][:300]}
                                   for x in d["gateways"] if x["state"] != "not_assigned"][:20]}
            if p and p.status == st and p.bad_since == bad_since and p.detail == detail \
                    and p.checked_at and (now - p.checked_at).total_seconds() < 60:
                continue
            ins = pg_insert(WafSiteDeployState).values(site_id=sid, status=st, status_since=status_since,
                                                       bad_since=bad_since, detail=detail, checked_at=now)
            await db.execute(ins.on_conflict_do_update(index_elements=["site_id"], set_={
                "status": st, "status_since": status_since, "bad_since": bad_since, "detail": detail, "checked_at": now}))
        await db.commit()
        return res
    except Exception as e:                                   # noqa: BLE001 — tracking never breaks a read
        print(f"[waf-deploy] state not recorded: {e!r}")
        await db.rollback()
        return {}
