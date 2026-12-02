"""Which tiers a request's path has, and for each one whether it was measured — and if not, why
and what to enable. Used by /apm/requests and /apm/request so the request flow always shows
every tier of the service path: measured (time, share) or "not measured — reason — how to enable",
never silently hidden.

Per hop: {"state": measured | untimed | absent | pending, "reason": str|None,
          "fix": setup anchor|None, "fix_label": str|None, "by": how it was measured|None}

    measured  the time comes from data (log fields, gateway record, statement statistics)
    untimed   the request reached this tier (it is in its log / the tier exists on the path)
              but the time was not recorded
    absent    the tier is not on this request's path (no WAF in front, nginx answered itself, …)
    pending   not reached (blocked by the WAF, or still in flight)
"""
from __future__ import annotations

from datetime import timedelta
from typing import Optional

from apm import queries as Q
from apm.setup import anchor

REF = {"waf": "setup-ref-waf", "nginx": "setup-ref-nginx", "apache": "setup-ref-apache", "iis": "setup-ref-iis", "app": "setup-ref-wildfly",
       "tomcat": "setup-ref-tomcat", "weblogic": "setup-ref-weblogic", "db": "setup-ref-postgresql"}


def _h(state, reason=None, fix=None, fix_label=None, by=None) -> dict:
    return {"state": state, "reason": reason, "fix": fix, "fix_label": fix_label, "by": by}


def declared(src: Optional[dict]) -> Optional[set]:
    """Canonical fields the web log's format declares (agents ≥ v8.8), else None (unknown)."""
    if not src:
        return None
    f = (src.get("detail") or {}).get("fields")
    return set(f) if f else None


def _src_for(ctx: dict, web: dict) -> Optional[dict]:
    srcs = ctx.get("web_sources") or {}
    return srcs.get(web.get("log_path")) or next(iter(srcs.values()), None)


def _fmt_where(src: Optional[dict]) -> str:
    if not src:
        return "the access log format"
    det = src.get("detail") or {}
    cfg = det.get("config") or {}
    fmt = det.get("format")
    name = f"log_format {fmt}" if fmt and fmt not in ("auto",) else "the log format"
    return f"{name} of {src.get('name')}" + (f" ({cfg.get('file')})" if cfg.get("file") else "")


def path_for(item: dict, ctx: Optional[dict], gateways_exist: bool) -> dict:
    """Annotate one request (as _merge() builds it, plus db / app parts when known)."""
    ctx = ctx or {}
    g, w, d = item.get("gateway"), item.get("web"), item.get("db")
    out: dict[str, dict] = {}
    if item.get("live"):
        why = ("still in flight — the web server writes a request to its access log only when it completes; "
               "this row comes from the database's running statements")
        for k in ("net", "waf", "web", "app"):
            out[k] = _h("pending", why)
        out["db"] = _h("measured", by="running statement (elapsed so far)")
        return out
    blocked = (g or {}).get("verdict") == "block"

    # edge: network / WAF
    if g:
        out["net"] = _h("measured", by="WAF gateway: upstream connect + transfer time")
        out["waf"] = _h("measured", by="WAF gateway: request_time − upstream_response_time")
    else:
        out["net"] = _h("untimed", "no RADIS WAF gateway in front of this request, so client ↔ server network time "
                                   "is not recorded", REF["waf"], "Put the site behind a WAF gateway")
        if gateways_exist:
            src = _src_for(ctx, w or {})
            rid_missing = src is not None and declared(src) is not None and "request_id" not in declared(src)
            # not seen by a gateway: it may have bypassed it, or it cannot be joined — not "reached"
            out["waf"] = _h("absent",
                            "no WAF gateway record for this request — the web log has no request id to join it"
                            if rid_missing else
                            "no WAF gateway record for this request (it reached the web server directly, or the gateway "
                            "record expired)",
                            anchor("web", w["agent_name"], src["name"]) if rid_missing and w and src else REF["waf"],
                            "Log the request id" if rid_missing else "WAF gateway setup")
        else:
            out["waf"] = _h("absent", "no WAF gateway on this path", REF["waf"], "Add a WAF gateway")
    if blocked:
        for k in ("web", "app", "db"):
            out[k] = _h("pending", "not reached — the WAF gateway denied the request")
        return out

    src = _src_for(ctx, w) if w else None
    decl = declared(src)
    server = (w or {}).get("server") or ""
    fix_web = anchor("web", w["agent_name"], src["name"]) if (w and src) else REF.get(server, REF["nginx"])
    # web server
    wls = server == "weblogic"                                  # v9.7.1: the record is WebLogic's own access log
    if wls:
        out["web"] = _h("absent", "no web server on this request's path in the logs: it is recorded by the WebLogic server "
                                  f"{w.get('site') or ''} itself (its own access log), not by Oracle HTTP Server / nginx / Apache")
    elif w and server == "iis":                                 # v9.9.0
        if w.get("rt_ms") is not None:
            out["web"] = _h("measured", by="IIS log: time-taken")
        else:
            out["web"] = _h("untimed", f"reached IIS - the request is in the log of the site {w.get('site') or ''} - but that log "
                                       f"has no time-taken field, so its time was not recorded", fix_web, "Tick Time taken in the site's logging")
    elif w:
        if w.get("rt_ms") is not None:
            out["web"] = _h("measured", by="$request_time" if server == "nginx" else "%D")
        else:
            var = "$request_time" if server != "apache" else "%D"
            out["web"] = _h("untimed", f"reached nginx — the request is in its access log — but {_fmt_where(src)} has no "
                                       f"{var}, so its time was not recorded" if server != "apache" else
                                       f"reached Apache — the request is in its access log — but {_fmt_where(src)} has no "
                                       f"%D, so its time was not recorded",
                            fix_web, f"Add {var} to the log format")
    elif g:
        out["web"] = _h("measured", "no web-server log line for this request (not sampled, or no request id to join): "
                                    "the time is the origin time the WAF gateway saw", fix_web, "Log the request id",
                        by="WAF gateway: upstream_response_time")
    else:
        out["web"] = _h("untimed", "no web-server record", fix_web)

    # app server
    app = item.get("app") or {}
    app_ms = app.get("measured_ms")
    up = (w or {}).get("upstream_addr")
    if wls and w.get("rt_ms") is not None:
        out["app"] = _h("measured", by="WebLogic access log: time-taken")
    elif wls:
        fmt = ((src or {}).get("detail") or {}).get("format") or "common"
        out["app"] = _h("untimed", f"reached the WebLogic server {w.get('site') or ''} - the request is in its access log - but "
                                   f"that log has no time-taken (it is written in the {fmt} format). WebLogic takes a new "
                                   f"access-log format when the server starts: after Set up APM for this domain, restart "
                                   f"this server. APM -> WebLogic -> Logs and errors shows the format of every server.",
                        REF["weblogic"], "Restart the WebLogic server")
    elif app_ms is not None:
        out["app"] = _h("measured", by="the app server's own access log (app_ms)")
    elif w and w.get("urt_ms") is not None:
        out["app"] = _h("measured", by="$upstream_response_time − database time")
    elif w and server == "iis":
        out["app"] = _h("absent", "the application runs inside IIS (the site's worker process w3wp.exe): IIS logs one time for "
                                  "both, shown in the Web server hop")
    elif w and server == "apache":
        out["app"] = _h("untimed", "Apache does not log the backend's time: web and app are counted together in the "
                                   "Web server hop", REF.get(ctx.get("app_engine") or "", REF["app"]),
                        "Enable the app server's access log")
    elif w:
        has_up_fields = decl is not None and ({"urt_s", "upstream_addr"} & decl)
        if decl is not None and not has_up_fields:
            out["app"] = _h("untimed", "no upstream recorded — " + _fmt_where(src) + " logs neither $upstream_addr nor "
                                       "$upstream_response_time, so it cannot show whether an app server answered or how "
                                       "long it took" + (" (a 304 Not Modified is usually answered by nginx itself)"
                                                         if item.get("status") == 304 else ""),
                            fix_web, "Add $upstream_response_time $upstream_addr")
        elif up in (None, "", "-"):
            st = item.get("status")
            out["app"] = _h("absent", "no upstream recorded (static / cached response, or nginx answered it itself"
                                      + ("; 304 Not Modified responses are usually served without an upstream" if st == 304
                                         else "") + ")")
        else:
            out["app"] = _h("untimed", f"upstream {up} answered, but {_fmt_where(src)} has no $upstream_response_time",
                            fix_web, "Add $upstream_response_time")
    else:
        out["app"] = _h("untimed", "only the WAF gateway's record is available for this request")

    # database
    svcs = ctx.get("db_services") or set()
    if d and d.get("est_ms"):
        out["db"] = _h("measured", by="statement time of the same minute ÷ requests of that minute (window attribution)")
    elif svcs:
        bad = ctx.get("db_bad")
        out["db"] = _h("untimed", (f"{bad['engine']} {bad['name']}: {bad['status']} — statement statistics are not readable"
                                   if bad else "no statement statistics from the linked database(s) in that minute"),
                       anchor("db", bad["agent_name"], bad["name"]) if bad else None,
                       "Enable statement statistics" if bad else None)
    elif out["app"]["state"] == "absent":
        out["db"] = _h("absent", "no app server answered, so no database call is expected")
    else:
        out["db"] = _h("untimed", "no monitored database is linked to this web server (no running statement from its "
                                  "address and no database on the same host)", REF["db"], "Attach a database")
    return out


async def contexts(db, agents: set, links, since=None) -> dict:
    """agent → {web_sources: {log_path: source}, db_services, db_bad, app_engine}."""
    out: dict[str, dict] = {}
    if not agents:
        return out
    srcs = await Q.sources(db, None)
    for a in agents:
        ws = {s["name"]: s for s in srcs if s["agent_name"] == a and s["kind"] == "web"}
        svcs = Q.services_for(links, a) or set()
        bad = next((s for s in srcs if s["kind"] == "db" and (s["agent_name"], s["name"]) in svcs and s["status"] != "ok"),
                   None)
        out[a] = {"web_sources": ws, "db_services": svcs, "db_bad": bad}
    return out


async def gateways_exist(db) -> bool:
    from sqlalchemy import select, func
    from models.waf_model import WafGateways
    try:
        return bool((await db.execute(select(func.count()).select_from(WafGateways))).scalar())
    except Exception:                                            # noqa: BLE001
        await db.rollback()
        return False


async def app_measured(db, request_id: Optional[str], end) -> Optional[dict]:
    """The app server's own time for a request, from its access log (component app, extra.app_ms)."""
    if not request_id:
        return None
    from sqlalchemy import select
    from models.apm_model import ApmRequestEvidence as E
    rows = (await db.execute(select(E).where(E.request_id == request_id, E.component == "app",
                                             E.ts >= end - timedelta(minutes=10), E.ts <= end + timedelta(minutes=10))
                             .limit(20))).scalars().all()
    for e in rows:
        ms = (e.extra or {}).get("app_ms")
        if isinstance(ms, (int, float)):
            return {"ms": float(ms), "agent_name": e.agent_name, "source": e.source}
    return None
