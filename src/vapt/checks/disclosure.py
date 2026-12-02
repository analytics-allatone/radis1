"""Server / framework version disclosure (headers and error pages), end-of-life components
(only from the sourced table in vapt/eol.py) and debug / stack-trace error pages."""
from __future__ import annotations

import re

from .. import eol, snippets
from ..client import Resp
from ..context import Ctx
from ..findings import Finding

BANNER_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator",
                  "x-runtime", "x-version", "via", "x-server"]
REFS = ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
        "01-Information_Gathering/02-Fingerprint_Web_Server"]
REFS_ERR = ["https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html"]

DEBUG_SIGNS = [
    (re.compile(r"You're seeing this error because you have <code>DEBUG = True</code>", re.I), "Django debug page"),
    (re.compile(r"Werkzeug Debugger|The debugger caught an exception in your WSGI application", re.I),
     "Werkzeug / Flask interactive debugger"),
    (re.compile(r"Traceback \(most recent call last\):", re.I), "Python stack trace"),
    (re.compile(r"\bat (?:java|javax|org\.springframework|org\.apache)\.[\w.$]+\([\w]+\.java:\d+\)"), "Java stack trace"),
    (re.compile(r"Server Error in '/' Application\..*?Stack Trace", re.I | re.S), "ASP.NET detailed error (YSOD)"),
    (re.compile(r"<b>(?:Fatal error|Warning|Parse error)</b>:.*? in <b>/[^<]+</b> on line <b>\d+</b>", re.I | re.S),
     "PHP error with file path"),
    (re.compile(r"Whoops! There was an error\.|Ignition\b.*Laravel", re.I | re.S), "Laravel debug page"),
    (re.compile(r"ActionController::RoutingError|Rails\.root:", re.I), "Ruby on Rails debug page"),
    (re.compile(r"Microsoft OLE DB Provider|ODBC SQL Server Driver|SQLSTATE\[\w+\]|ORA-\d{5}|PG::\w+Error",
                re.I), "database error message"),
]


def banners(r: Resp) -> dict[str, str]:
    return {h: r.headers.get(h) for h in BANNER_HEADERS if r.headers.get(h)}


def debug_signs(body: str) -> list[str]:
    return [label for rx, label in DEBUG_SIGNS if rx.search(body or "")]


def eol_findings(text: str, location: str, ev: dict, today=None) -> list[Finding]:
    out = []
    distro = eol.has_distro_hint(text)
    for prod, ver in eol.extract_versions(text):
        hit = eol.lookup(prod, ver, today)
        if not hit:
            continue
        sev = "medium" if distro else "high"
        note = (" The banner names a Linux distribution, which may backport security fixes into this version "
                "number — confirm the operating system release itself is still supported." if distro else "")
        out.append(Finding("disclosure.eol", f"{hit['product']} {ver} is end-of-life (branch {hit['branch']}, "
                                             f"support ended {hit['eol']})", sev, "A06", location,
                           impact=f"The {hit['product']} {hit['branch']} branch no longer receives security fixes "
                                  f"upstream (end of support {hit['eol']}). Vulnerabilities published after that "
                                  "date stay unpatched." + note,
                           remediation=f"Upgrade {hit['product']} to a supported release branch and remove the "
                                       "version from banners.",
                           evidence={**ev, "note": f"{prod}/{ver} — EOL source: {', '.join(hit['sources'])}"},
                           references=hit["sources"], discriminator=f"{hit['product']}|{hit['branch']}"))
    return out


async def run(ctx: Ctx):
    seen: dict[str, str] = {}
    sources: list[tuple[Resp, str]] = []
    for r in [x for x in (ctx.home, ctx.not_found) if x is not None and x.ok]:
        for h, v in banners(r).items():
            if h not in seen:
                seen[h] = v
                sources.append((r, f"{h}: {v}"))
    ctx.summary["banners"] = seen
    for r in [x for x in (ctx.home, ctx.not_found) if x is not None and x.ok]:
        ctx.probe(r.request_text() + ("   (start page, fetched by T01)" if r is ctx.home else "   (random path, fetched by T01)"),
                  r.response_text(max_body=0 if r is ctx.home else 600, only_headers=BANNER_HEADERS + ["content-type"]),
                  note="banner headers" + ("" if r is ctx.home else " and error-page body excerpt"), url=r.url, status=r.status)
    banner_text = " ".join(seen.values())
    versioned = eol.extract_versions(banner_text)

    page_versions: list[tuple[str, str]] = []
    nf = ctx.not_found
    if nf and nf.ok:
        body = nf.text[:200_000]
        page_versions = [pv for pv in eol.extract_versions(re.sub(r"<[^>]+>", " ", body)) if pv not in versioned]
        signs = debug_signs(body)
        if signs:
            m = None
            for rx, label in DEBUG_SIGNS:
                m = rx.search(body)
                if m:
                    break
            excerpt = body[max(0, m.start() - 150): m.end() + 250] if m else body[:400]
            ctx.want_shot("Error page as rendered (debug output)", nf.url)
            ctx.add(Finding("disclosure.debug", "Detailed error page / debug output exposed", "medium", "A05", nf.url,
                            impact=f"The error page shows {', '.join(signs)}: internal paths, code, queries or "
                                   "configuration that help an attacker; interactive debuggers can even execute code.",
                            remediation="Turn off debug mode in production and serve generic error pages; log the "
                                        "detail server-side instead.",
                            evidence=nf.evidence(", ".join(signs), body_excerpt=excerpt), snippets=snippets.ERRORS,
                            references=REFS_ERR, discriminator="debug"))

    if versioned or page_versions:
        lines = [s for _, s in sources if eol.extract_versions(s)]
        if page_versions:
            lines.append("error page: " + ", ".join(f"{p}/{v}" for p, v in page_versions))
        loc = (sources[0][0].url if sources else (nf.url if nf else ctx.base_url))
        first = sources[0][0] if sources else nf
        ev = first.evidence("\n".join(lines), max_body=0, only_headers=BANNER_HEADERS) if first else {}
        ctx.add(Finding("disclosure.version", "Software versions disclosed", "low", "A05", loc,
                        impact="Exact product versions (" + ", ".join(f"{p} {v}" for p, v in versioned + page_versions)
                               + ") let attackers pick matching exploits without probing.",
                        remediation="Remove version numbers from Server / X-Powered-By headers and error pages.",
                        evidence=ev, snippets=snippets.BANNER, references=REFS, discriminator="version"))
        all_text = banner_text + " " + " ".join(f"{p}/{v}" for p, v in page_versions)
        for f in eol_findings(all_text, loc, ev):
            ctx.add(f)
