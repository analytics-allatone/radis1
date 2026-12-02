"""Runs the checks of one scan in order, reporting progress. Each check is isolated: an
error in one is recorded (summary.checks[...] = 'error: …') and the next one runs. When the
request cap or the duration cap is hit, the remaining checks are marked 'not run'."""
from __future__ import annotations

import secrets
from typing import Awaitable, Callable, Optional
from urllib.parse import urljoin, urlsplit

from .client import BudgetExceeded, OffTarget
from .context import Ctx
from .checks import (content, cookies, cors, disclosure, headers, methods, paths, ports, redirect,
                     reflection, tls, transport, waf)
from .htmlparse import parse
from . import screenshot

# What each check tests and why it matters — printed on the check's page of the report.
CHECK_INFO: dict[str, str] = {
    "baseline": "Resolves the hostname, fetches the start page (following redirects that stay on the host), requests "
                "a random path to learn how the site answers for missing pages, and follows up to eight same-host links. "
                "This is the material the passive checks read; nothing is modified.",
    "tls": "Offers each TLS version (1.0–1.3) and a weak-cipher-only ClientHello to see what the server accepts, then "
           "verifies the certificate chain, hostname, validity dates, key size and signature. Weak transport security "
           "lets an attacker on the network read or alter traffic; an untrusted or expired certificate trains users to "
           "click through warnings.",
    "transport": "Checks that plain-HTTP requests are redirected to HTTPS and that Strict-Transport-Security is sent "
                 "with a long max-age. Without both, a user who types the address or follows an old link can be kept "
                 "on an unencrypted connection (SSL stripping).",
    "headers": "Inspects Content-Security-Policy, X-Frame-Options / frame-ancestors, X-Content-Type-Options, "
               "Referrer-Policy and Permissions-Policy on the start page. These browser-enforced headers limit the "
               "damage of injected script, clickjacking, MIME sniffing and referrer leaks.",
    "cors": "Sends an Origin header for a host that cannot exist (.invalid) and the literal 'null' origin, then reads "
            "Access-Control-Allow-Origin / -Credentials. A site that reflects any origin with credentials lets any web "
            "page read a signed-in user's data.",
    "methods": "Sends one OPTIONS request and reads the Allow header. TRACE, PUT, DELETE and WebDAV methods are "
               "reported as advertised (never tried): they can enable cross-site tracing, uploads or deletions.",
    "disclosure": "Reads Server / X-Powered-By and similar banners and the body of the not-found page for product "
                  "versions, stack traces and debug pages. Versions are matched against a sourced end-of-life table; "
                  "debug output leaks paths, code and configuration.",
    "paths": "Requests a fixed list of sensitive paths (.git, .env, backups, dumps, phpinfo, status pages, admin "
             "consoles, API specifications) and common directories. A path is reported only when the response content "
             "matches the expected signature — a 200 status alone never counts.",
    "content": "Scans the fetched HTML for scripts, styles, frames and media loaded over plain HTTP (mixed content) "
               "and reads robots.txt / sitemap.xml for paths an attacker would look at first.",
    "redirect": "Adds common redirect parameters (next, url, return, …) with a marker URL on a host that cannot "
                "resolve and inspects only the Location header / meta refresh of the answer. An open redirect makes "
                "phishing links look like your own domain.",
    "reflection": "Submits an inert marker (random token, a quote and a made-up element) through common query "
                  "parameters, the URL path and GET forms, and looks for the element unencoded in HTML. Unencoded "
                  "reflection is a likely cross-site-scripting sink that must be verified manually; nothing is executed.",
    "cookies": "Reviews every Set-Cookie seen during the scan for Secure, HttpOnly and SameSite. Session cookies "
               "without these flags can be stolen over HTTP, read by injected script or sent on cross-site requests.",
    "waf": "Looks passively for WAF/CDN signatures in headers and cookies and checks whether this console's own WAF "
           "protects the hostname. No attack payload is sent to provoke a block.",
    "ports": "Opens a TCP connection to 20 common service ports (FTP, SSH, RDP, databases, Redis …) and closes it "
             "at once — no data is sent. Management and database ports reachable from the internet are prime targets.",
    "screenshots": "Loads selected pages in a headless browser that may only contact the target host and keeps a "
                   "picture as evidence (start page, directory listings, consoles, error pages, redirect results).",
}


async def screenshots(ctx: Ctx):
    """Take the pictures the other checks asked for (bounded; same-host only)."""
    wanted = ctx.shot_requests[:screenshot.MAX_SHOTS]
    ctx.summary["screenshots"] = {"requested": len(ctx.shot_requests), "taken": 0, "backend": None, "note": None}
    if not wanted:
        return
    for _ in wanted:
        await ctx.client.pace()            # each page load counts against the budget
    res, kind, note = await screenshot.capture([u for _, _, u in wanted], ctx.host,
                                               timeout_s=min(15.0, max(3.0, ctx.client.remaining_s() / max(1, len(wanted)))))
    ctx.summary["screenshots"].update({"backend": kind, "note": note})
    for check, caption, url in wanted:
        png, n = res.get(url, (None, note))
        ctx.screenshots.append({"check": check, "caption": caption, "url": url, "png": png, "note": n or ""})
        ctx.probe(f"Headless browser GET {url}", "screenshot captured" if png else f"no screenshot: {n or note}",
                  note=f"backend: {note}", url=url, check="screenshots")
    ctx.summary["screenshots"]["taken"] = sum(1 for s in ctx.screenshots if s["png"])

CRAWL_LIMIT = 8
AUTH_HINT = ("login", "signin", "sign-in", "logon", "auth", "account")


async def baseline(ctx: Ctx):
    """Start page (same-host redirects followed), a random not-found path, and a light crawl
    of up to CRAWL_LIMIT same-host links (HTML only) — the material the passive checks read."""
    ctx.probe(f"DNS resolution of {ctx.host}", "\n".join(ctx.resolved_ips) or "(resolved by the HTTP client)",
              note="addresses the scan was allowed to contact", url=ctx.host)
    ctx.home = await ctx.client.request("GET", ctx.base_url, follow=True)
    ctx.want_shot("Start page as a browser renders it", ctx.home.url if ctx.home.ok else ctx.base_url)
    ctx.summary["start"] = {"url": ctx.home.url, "status": ctx.home.status, "error": ctx.home.error,
                            "redirects": [f"{s} {u}" for s, u in ctx.home.chain],
                            "final_location": ctx.home.headers.get("location") if ctx.home.ok else None}
    if ctx.home.ok and ctx.home.is_html:
        ctx.pages.append(ctx.home)
        ctx.summary["title"] = parse(ctx.home.text).title[:200]
    ctx.not_found = await ctx.client.request("GET", urljoin(ctx.base_url, f"/glx-{secrets.token_hex(6)}-not-here"))
    ctx.summary["not_found_status"] = ctx.not_found.status if ctx.not_found.ok else None

    if not (ctx.home.ok and ctx.home.is_html):
        return
    links, auth_paths, api_paths = [], [], []
    for href in parse(ctx.home.text).links:
        u = urljoin(ctx.home.url, href.split("#")[0])
        s = urlsplit(u)
        if s.scheme not in ("http", "https") or (s.hostname or "").lower() != ctx.host:
            continue
        if any(x in s.path.lower() for x in ("logout", "signout", "sign-out", "delete", "remove", "unsubscribe")):
            continue                       # GET is safe by HTTP semantics, but some apps disagree
        if any(x in s.path.lower() for x in AUTH_HINT) and u not in auth_paths:
            auth_paths.append(u)
        if s.path.lower().startswith("/api") and u not in api_paths:
            api_paths.append(u)
        if u != ctx.home.url and u not in links:
            links.append(u)
    ctx.summary["auth_paths"] = auth_paths[:3]
    ctx.summary["api_paths"] = api_paths[:3]
    crawled = []
    for u in links[:CRAWL_LIMIT]:
        r = await ctx.client.request("GET", u, max_body=262144)
        crawled.append(u)
        if r.ok and r.is_html and r.status == 200:
            ctx.pages.append(r)
    ctx.summary["crawled"] = crawled


# (id, label shown while running, progress % when done, coroutine)
STEPS: list[tuple[str, str, int, Callable[[Ctx], Awaitable[None]]]] = [
    ("baseline", "Fetching the start page and a light crawl", 12, baseline),
    ("tls", "TLS versions, cipher suites and certificate", 28, tls.run),
    ("transport", "HTTP→HTTPS redirect and HSTS", 33, transport.run),
    ("headers", "Security headers", 36, headers.run),
    ("cors", "CORS policy", 40, cors.run),
    ("methods", "Advertised HTTP methods", 42, methods.run),
    ("disclosure", "Version disclosure, end-of-life components, error pages", 46, disclosure.run),
    ("paths", "Sensitive files, admin consoles, API docs, directory listing", 74, paths.run),
    ("content", "Mixed content, robots.txt and sitemap", 78, content.run),
    ("redirect", "Open redirect parameters", 86, redirect.run),
    ("reflection", "Reflected input (inert marker)", 92, reflection.run),
    ("cookies", "Cookie flags", 94, cookies.run),
    ("waf", "WAF presence", 95, waf.run),
    ("ports", "Common TCP ports (connect only)", 97, ports.run),
    ("screenshots", "Screenshots of the pages used as evidence", 100, screenshots),
]


async def run_checks(ctx: Ctx, progress: Optional[Callable[[int, str], Awaitable[None]]] = None,
                     only: Optional[set] = None):
    status = ctx.summary.setdefault("checks", {})
    stopped: Optional[str] = None
    prev = 0
    for sid, label, pct, fn in STEPS:
        if only is not None and sid not in only:
            continue
        if stopped:
            status[sid] = f"not run ({stopped})"
            continue
        if progress:
            await progress(prev, label)
        ctx.current_check = sid
        ctx.client.begin_capture()
        try:
            await fn(ctx)
            status[sid] = "done"
        except BudgetExceeded as e:
            stopped = str(e)
            status[sid] = f"incomplete ({e})"
        except OffTarget as e:
            status[sid] = f"error: {e}"
        except Exception as e:  # noqa: BLE001 — one broken check must not lose the scan
            status[sid] = f"error: {type(e).__name__}: {e}"[:300]
        finally:
            ctx.probes.setdefault(sid, []).extend(ctx.client.end_capture())
        prev = pct
    ctx.summary["requests"] = ctx.client.count
    ctx.summary["stopped"] = stopped
    if progress:
        await progress(100, "Finished")
    return stopped
