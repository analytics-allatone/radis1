"""v9.14.0 - time spent in the visitor's browser.

The page runs a small script (script()). After the page has loaded it reads the browser's own
Navigation Timing and sends ONE request with the numbers, as a query string:

    behind the WAF     GET /__radis/rum?v=1&p=<path>&dns=..&tcp=..   to the site's own gateway, which answers 204;
                       the gateway reads it from its access log and forwards it with the request timings
    snippet in a page  GET <console>/api/v1/apm-rum/collect?k=<site key>&...   straight to the console

Only times in milliseconds and the page path travel: no cookies, no page content, no query values.

    dns       domain lookup                         wait      request sent -> first byte (server + network)
    connect   TCP connection (tls = the TLS part)   download  first byte -> last byte
    redirect  redirects before the page             dom       last byte -> DOMContentLoaded done (parse, scripts)
    ttfb      start -> first byte                   load      DOMContentLoaded -> load done (images, late scripts)
    fcp / lcp first / largest contentful paint      total     start -> load done
"""
from __future__ import annotations

import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import parse_qs

from sqlalchemy import func, select

from models.rum_model import ApmRumEvents as U

RUM_PATH = "/__radis/rum"
RUM_JS_PATH = "/__radis/rum.js"
MAX_MS = 600_000.0
MAX_ERRORS = 5                                           # errors one page load may report
ERROR_KINDS = ("script", "promise", "resource")
FIELDS = {"rd": "redirect_ms", "dns": "dns_ms", "tcp": "connect_ms", "tls": "tls_ms", "req": "wait_ms", "res": "download_ms",
          "dom": "dom_ms", "load": "load_ms", "ttfb": "ttfb_ms", "fcp": "fcp_ms", "lcp": "lcp_ms", "t": "total_ms"}
PHASES = [("redirect_ms", "Redirects", "browser was sent to another address first"),
          ("dns_ms", "DNS lookup", "finding the server's address"),
          ("connect_ms", "Connection", "TCP and TLS handshake - the network between visitor and site"),
          ("wait_ms", "Waiting for the server", "request sent until the first byte: WAF, web server, application, database - and the way back"),
          ("download_ms", "Download", "receiving the page - its size and the visitor's line"),
          ("dom_ms", "Building the page", "the browser parses the HTML and runs the scripts"),
          ("load_ms", "Images and late scripts", "everything the page loads after its HTML")]
_PATH = re.compile(r"^/[\x21-\x7e]{0,299}$")


def script(endpoint: str) -> str:
    """The page script. `endpoint` is where the numbers go (a path on the same site, or an absolute URL).
    v9.15: it also reports errors in the page - a script error, a rejected promise nobody handled, a
    script / stylesheet / image that did not load - at most MAX_ERRORS per page, each once. The script is
    loaded async so it never delays a page: a SCRIPT error thrown before it has loaded is not seen; a file
    that failed to load before that is found after the load event."""
    ep = endpoint.replace("\\", "").replace("'", "").replace("<", "").replace("\n", "")
    return ("(function(){try{var P=window.performance;if(window.__radisRum)return;window.__radisRum=1;"
            f"var u='{ep}',J=u.indexOf('?')<0?'?':'&',N=0,D={{}};"
            "function G(q){var s=[],k;for(k in q){var x=q[k];if(x==null||x==='')continue;"
            "s.push(k+'='+encodeURIComponent(typeof x==='number'?Math.max(0,Math.round(x)):String(x).slice(0,200)))}"
            "(new Image()).src=u+J+s.join('&')}"
            "function C(x){return String(x||'').split('?')[0].split('#')[0]}"
            f"function E(k,m,f,l,c){{try{{var id=k+'|'+m+'|'+f+'|'+l;if(D[id]||N>={MAX_ERRORS})return;D[id]=1;N++;"
            "G({v:1,e:k,m:m,s:C(f),l:l,c:c,p:location.pathname.slice(0,200)})}catch(e){}}"
            "window.addEventListener('error',function(ev){var t=ev.target;"
            "if(t&&t!==window&&(t.src||t.href)){if(String(t.src||t.href).indexOf('/__radis/')<0)E('resource',(t.tagName||'').toLowerCase()+' did not load',t.src||t.href,0,0)}"
            "else E('script',ev.message||'Script error',ev.filename,ev.lineno,ev.colno)},true);"
            "window.addEventListener('unhandledrejection',function(ev){var r=ev.reason;"
            "E('promise',r&&r.message?r.message:String(r),r&&r.fileName?r.fileName:'',r&&r.lineNumber?r.lineNumber:0,0)});"
            "if(!P||!P.getEntriesByType)return;"
            "var L=0;try{new PerformanceObserver(function(l){var e=l.getEntries();if(e.length)L=e[e.length-1].startTime})"
            ".observe({type:'largest-contentful-paint',buffered:true})}catch(e){}"
            "function S(){try{var n=P.getEntriesByType('navigation')[0];if(!n||!n.loadEventEnd)return;"
            "var q={v:1,p:location.pathname.slice(0,200),rd:n.redirectEnd-n.redirectStart,dns:n.domainLookupEnd-n.domainLookupStart,"
            "tcp:n.connectEnd-n.connectStart,tls:n.secureConnectionStart>0?n.connectEnd-n.secureConnectionStart:0,"
            "req:n.responseStart-n.requestStart,res:n.responseEnd-n.responseStart,dom:n.domContentLoadedEventEnd-n.responseEnd,"
            "load:n.loadEventEnd-n.domContentLoadedEventEnd,ttfb:n.responseStart-n.startTime,t:n.loadEventEnd-n.startTime};"
            "var f=P.getEntriesByName('first-contentful-paint')[0];if(f)q.fcp=f.startTime;if(L)q.lcp=L;G(q)}catch(e){}}"
            # what failed to load BEFORE this script ran (it is async): asked from the browser after the load
            "function R(){try{var i,x,r=P.getEntriesByType('resource');for(i=0;i<r.length;i++){x=r[i];"
            "if(x.responseStatus>=400&&x.name.indexOf('/__radis/')<0)E('resource',(x.initiatorType||'file')+' did not load',x.name,0,0)}"
            "r=document.images;for(i=0;i<r.length;i++){x=r[i];if(x.complete&&!x.naturalWidth&&x.src)E('resource','img did not load',x.src,0,0)}}catch(e){}}"
            "function A(){S();R()}"
            "if(document.readyState==='complete')setTimeout(A,0);else window.addEventListener('load',function(){setTimeout(A,0)})"
            "}catch(e){}})();")


def browser_of(ua: Optional[str]) -> tuple[str, str]:
    """(browser family, desktop | mobile) from a User-Agent."""
    u = ua or ""
    device = "mobile" if re.search(r"Mobi|Android|iPhone|iPad|iPod", u) else "desktop"
    if "Edg/" in u or "Edge/" in u or "EdgA/" in u or "EdgiOS/" in u:
        b = "Edge"
    elif "OPR/" in u or "Opera" in u:
        b = "Opera"
    elif "Firefox/" in u or "FxiOS/" in u:
        b = "Firefox"
    elif "MSIE " in u or "Trident/" in u:
        b = "Internet Explorer"
    elif "Chrome/" in u or "CriOS/" in u or "Chromium/" in u:
        b = "Chrome"
    elif "Safari/" in u:
        b = "Safari"
    else:
        b = "Other"
    return b, device


def parse(qs: Optional[str]) -> Optional[dict]:
    """The query string of a beacon -> the timing columns, or None when it is not a valid one.
    Every number must be between 0 and 10 minutes; a load that took no time at all is dropped."""
    if not qs or len(qs) > 2000:
        return None
    try:
        q = parse_qs(qs, keep_blank_values=False, max_num_fields=30)
    except ValueError:
        return None
    if (q.get("v") or [""])[0] != "1":
        return None
    out = {}
    for k, col in FIELDS.items():
        raw = (q.get(k) or [None])[0]
        if raw is None:
            out[col] = None
            continue
        try:
            v = float(raw)
        except ValueError:
            return None
        if not 0 <= v <= MAX_MS:
            return None
        out[col] = v
    if not out.get("total_ms"):
        return None
    p = (q.get("p") or ["/"])[0]
    out["path"] = p if _PATH.match(p) else "/"
    return out


def row(source: str, site: Optional[str], site_id: Optional[int], qs: str, client_ip: Optional[str], ua: Optional[str],
        country: Optional[str] = None, ts: Optional[datetime] = None) -> Optional[dict]:
    d = parse(qs)
    if d is None:
        return None
    b, dev = browser_of(ua)
    return {"timestamp": ts or datetime.now(timezone.utc), "source": source, "site": (site or "")[:255].lower() or None, "site_id": site_id,
            "client_ip": (client_ip or "")[:64] or None, "country": (country or "").upper()[:8] or None, "browser": b, "device": dev, **d}


def is_error(qs: Optional[str]) -> bool:
    return bool(qs) and ("&e=" in qs or qs.startswith("e="))


def parse_error(qs: Optional[str]) -> Optional[dict]:
    """The query string of an error beacon -> columns, or None when it is not a valid one."""
    if not qs or len(qs) > 2000:
        return None
    try:
        q = parse_qs(qs, keep_blank_values=False, max_num_fields=30)
    except ValueError:
        return None
    kind = (q.get("e") or [""])[0]
    if (q.get("v") or [""])[0] != "1" or kind not in ERROR_KINDS:
        return None

    def num(k):
        try:
            v = int(float((q.get(k) or ["0"])[0]))
        except ValueError:
            return None
        return v if 0 < v < 10_000_000 else None

    def text(k, n=300):
        v = "".join(ch for ch in (q.get(k) or [""])[0] if ch.isprintable())[:n].strip()
        return v or None
    msg = text("m")
    if not msg:
        return None
    src = (text("s") or "").split("?")[0].split("#")[0] or None
    p = (q.get("p") or ["/"])[0]
    return {"kind": kind, "message": msg, "src": src, "line": num("l"), "col": num("c"), "path": p if _PATH.match(p) else "/"}


def error_row(source: str, site: Optional[str], site_id: Optional[int], qs: str, client_ip: Optional[str], ua: Optional[str],
              country: Optional[str] = None, ts: Optional[datetime] = None) -> Optional[dict]:
    d = parse_error(qs)
    if d is None:
        return None
    b, dev = browser_of(ua)
    return {"timestamp": ts or datetime.now(timezone.utc), "source": source, "site": (site or "")[:255].lower() or None, "site_id": site_id,
            "client_ip": (client_ip or "")[:64] or None, "country": (country or "").upper()[:8] or None, "browser": b, "device": dev, **d}


async def errors(db, hours: float, site: Optional[str] = None, path: Optional[str] = None, browser: Optional[str] = None,
                 country: Optional[str] = None) -> dict:
    """Errors in the visitors' browsers for one filter: totals by kind, and the same error grouped."""
    from apm import queries as Q
    from models.rum_model import ApmRumErrors as X
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    cond = [X.timestamp >= since]
    if site:
        cond.append(X.site == site.lower())
    if path:
        cond.append(X.path == path)
    if browser:
        cond.append(X.browser == browser)
    if country:
        cond.append(X.country == country.upper())
    kinds = {k: int(n) for k, n in (await db.execute(select(X.kind, func.count()).where(*cond).group_by(X.kind))).all()}
    groups = [{"kind": k, "message": m, "src": s, "line": ln, "count": int(n), "visitors": int(v), "pages": int(pg), "browsers": sorted(set(b or [])),
               "example_page": ex, "first": Q._iso(f), "last": Q._iso(l)}
              for k, m, s, ln, n, v, pg, b, ex, f, l in (await db.execute(
                  select(X.kind, X.message, X.src, X.line, func.count(), func.count(func.distinct(X.client_ip)), func.count(func.distinct(X.path)),
                         func.array_agg(func.distinct(X.browser)), func.max(X.path), func.min(X.timestamp), func.max(X.timestamp))
                  .where(*cond).group_by(X.kind, X.message, X.src, X.line).order_by(func.count().desc()).limit(40))).all()]
    by_path = [{"path": p, "errors": int(n)} for p, n in (await db.execute(
        select(X.path, func.count()).where(*cond).group_by(X.path).order_by(func.count().desc()).limit(15))).all()]
    step = Q.step_seconds(hours)
    b = Q.bucket(X.timestamp, step).label("b")
    series = [{"t": Q._iso(t), "errors": int(n)} for t, n in (await db.execute(select(b, func.count()).where(*cond).group_by(b).order_by(b))).all()]
    return {"total": sum(kinds.values()), "by_kind": {k: kinds.get(k, 0) for k in ERROR_KINDS}, "groups": groups, "by_path": by_path,
            "series": series, "step_seconds": step,
            "note": "A script on another site that fails reports only 'Script error' without a file or line: the browser hides the details "
                    "unless that script is loaded with crossorigin and served with CORS headers. At most "
                    f"{MAX_ERRORS} errors are reported per page load. The script loads without delaying the page, so a script error thrown in "
                    "the first moments of a page, before the script has loaded, is not seen."}


def new_key() -> str:
    return "rk_" + secrets.token_urlsafe(24)[:32]


def _r(v) -> Optional[float]:
    return round(float(v), 1) if v is not None else None


def _cond(since, site, path, browser, country):
    c = [U.timestamp >= since]
    if site:
        c.append(U.site == site.lower())
    if path:
        c.append(U.path == path)
    if browser:
        c.append(U.browser == browser)
    if country:
        c.append(U.country == country.upper())
    return c


async def summary(db, hours: float, site: Optional[str] = None, path: Optional[str] = None, browser: Optional[str] = None,
                  country: Optional[str] = None) -> dict:
    """Everything the Browser page shows for one filter."""
    from apm import queries as Q
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    cond = _cond(since, site, path, browser, country)
    cols = [func.count(), func.avg(U.total_ms), func.percentile_cont(0.75).within_group(U.total_ms), func.percentile_cont(0.95).within_group(U.total_ms),
            func.avg(U.ttfb_ms), func.avg(U.fcp_ms), func.percentile_cont(0.75).within_group(U.lcp_ms)]
    cols += [func.avg(getattr(U, c)) for c, _, _ in PHASES]
    r = (await db.execute(select(*cols).where(*cond))).one()
    n = int(r[0] or 0)
    phases = []
    tot = sum(float(x or 0) for x in r[7:]) or 0.0
    for (col, label, what), v in zip(PHASES, r[7:]):
        phases.append({"key": col, "label": label, "what": what, "avg_ms": _r(v) or 0.0, "pct": round(100 * float(v or 0) / tot, 1) if tot else 0.0})
    worst = max(phases, key=lambda p: p["avg_ms"]) if n else None

    def group(col, limit):
        return (select(col, func.count(), func.avg(U.total_ms), func.percentile_cont(0.75).within_group(U.total_ms), func.avg(U.wait_ms),
                       func.avg(U.dom_ms + U.load_ms), func.avg(U.dns_ms + U.connect_ms))
                .where(*cond).group_by(col).order_by(func.count().desc()).limit(limit))

    def rows(res, key):
        return [{key: x[0], "loads": int(x[1]), "avg_ms": _r(x[2]), "p75_ms": _r(x[3]), "server_ms": _r(x[4]), "browser_ms": _r(x[5]),
                 "network_ms": _r(x[6])} for x in res]
    by_browser = rows((await db.execute(group(U.browser, 12))).all(), "browser")
    by_device = rows((await db.execute(group(U.device, 4))).all(), "device")
    by_path = rows((await db.execute(group(U.path, 25))).all(), "path")
    by_country = rows((await db.execute(group(U.country, 40))).all(), "country")
    by_site = rows((await db.execute(group(U.site, 40))).all(), "site") if not site else []
    step = Q.step_seconds(hours)
    b = Q.bucket(U.timestamp, step).label("b")
    series = [{"t": Q._iso(x.b), "loads": int(x[1]), "avg_ms": _r(x[2]), "server_ms": _r(x[3]), "browser_ms": _r(x[4])}
              for x in (await db.execute(select(b, func.count(), func.avg(U.total_ms), func.avg(U.wait_ms), func.avg(U.dom_ms + U.load_ms))
                                         .where(*cond).group_by(b).order_by(b))).all()]
    slow = [{"at": Q._iso(e.timestamp), "site": e.site, "path": e.path, "browser": e.browser, "device": e.device, "country": e.country,
             "client_ip": e.client_ip, "total_ms": _r(e.total_ms),
             "phases": {c: _r(getattr(e, c)) for c, _, _ in PHASES}, "ttfb_ms": _r(e.ttfb_ms), "fcp_ms": _r(e.fcp_ms), "lcp_ms": _r(e.lcp_ms)}
            for e in (await db.execute(select(U).where(*cond).order_by(U.total_ms.desc()).limit(20))).scalars().all()]
    finding = None
    if worst and n:
        side = {"wait_ms": "the server side (WAF, web server, application, database)", "dom_ms": "the browser, building the page",
                "load_ms": "the browser, loading images and late scripts", "download_ms": "the download - page size or the visitor's line",
                "connect_ms": "the network: connecting to the site", "dns_ms": "the network: DNS lookup", "redirect_ms": "redirects before the page"}[worst["key"]]
        finding = f"Of {round(float(r[1] or 0))} ms an average page load takes, {round(worst['avg_ms'])} ms ({worst['pct']} %) is {side}."
    return {"window_hours": hours, "step_seconds": step, "filter": {"site": site, "path": path, "browser": browser, "country": country},
            "loads": n, "avg_ms": _r(r[1]), "p75_ms": _r(r[2]), "p95_ms": _r(r[3]), "ttfb_ms": _r(r[4]), "fcp_ms": _r(r[5]), "lcp_p75_ms": _r(r[6]),
            "phases": phases, "finding": finding, "by_browser": by_browser, "by_device": by_device, "by_path": by_path,
            "by_country": by_country, "by_site": by_site, "series": series, "slowest": slow,
            "errors": await errors(db, hours, site, path, browser, country)}
