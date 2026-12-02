"""HTTP → HTTPS redirect and HSTS."""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from .. import snippets
from ..context import Ctx
from ..findings import Finding

REFS_HSTS = ["https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html",
             "https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"]
SIX_MONTHS = 15552000


def analyse_hsts(value: str | None) -> tuple[str | None, str]:
    """(severity or None, explanation) for a Strict-Transport-Security header value."""
    if not value:
        return "medium", "missing"
    m = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.I)
    if not m:
        return "medium", "no max-age directive"
    age = int(m.group(1))
    if age == 0:
        return "medium", "max-age=0 disables HSTS"
    if age < SIX_MONTHS:
        return "low", f"max-age={age} is shorter than six months ({SIX_MONTHS})"
    return None, f"max-age={age}"


async def run(ctx: Ctx):
    t = ctx.summary.setdefault("transport", {})
    if ctx.is_https and ctx.home and ctx.home.ok:
        hsts = ctx.home.headers.get("strict-transport-security")
        t["hsts"] = hsts
        ctx.probe(ctx.home.request_text() + "   (start page, fetched by T01)",
                  ctx.home.response_text(max_body=0, only_headers=["strict-transport-security", "location", "content-type"]),
                  note=f"Strict-Transport-Security: {hsts or '(absent)'}", url=ctx.home.url, status=ctx.home.status)
        sev, why = analyse_hsts(hsts)
        if sev:
            ctx.add(Finding("transport.hsts", "HSTS not enforced" if sev == "medium" else "HSTS max-age is short",
                            sev, "A02", ctx.home.url,
                            impact="Without a long-lived Strict-Transport-Security header a user who types the "
                                   "address or follows an http:// link can be downgraded to HTTP by an attacker "
                                   f"on the network (SSL stripping). Header: {why}.",
                            remediation="Send Strict-Transport-Security with max-age of at least 31536000 on every "
                                        "HTTPS response (add includeSubDomains once all subdomains are HTTPS).",
                            evidence=ctx.home.evidence(f"Strict-Transport-Security: {hsts or '(absent)'}",
                                                       max_body=0),
                            snippets=snippets.HSTS, references=REFS_HSTS, discriminator="hsts"))

    # plain-HTTP behaviour (only on the default port: a custom HTTPS port has no HTTP twin)
    if ctx.is_https and ctx.parts.port not in (None, 443):
        t["http"] = "not tested (HTTPS on a non-standard port)"
        return
    http_url = f"http://{ctx.parts.hostname}" + (f":{ctx.parts.port}" if not ctx.is_https and ctx.parts.port else "") \
        + (ctx.parts.path or "/")
    r = await ctx.client.request("GET", http_url)
    if not r.ok:
        t["http"] = f"no HTTP listener ({r.error})"
        return
    loc = r.headers.get("location", "")
    target = urljoin(http_url, loc) if loc else ""
    if r.status in (301, 302, 303, 307, 308) and urlsplit(target).scheme == "https":
        t["http"] = f"{r.status} → {target}"
        if r.status in (302, 303, 307):
            t["http_note"] = "temporary redirect; 301/308 lets browsers remember it"
        return
    if not ctx.is_https and not ctx.summary.get("tls", {}).get("reachable"):
        t["http"] = f"{r.status} (no HTTPS available — reported by the TLS check)"
        return
    t["http"] = f"{r.status} served over HTTP"
    ctx.add(Finding("transport.no_redirect", "HTTP is not redirected to HTTPS", "medium", "A02", http_url,
                    impact="Visitors who arrive over http:// (typed address, old links) stay on an unencrypted "
                           "connection where credentials and cookies can be read or modified.",
                    remediation="Answer every plain-HTTP request with a permanent (301/308) redirect to the same "
                                "path on https://, then enable HSTS.",
                    evidence=r.evidence(max_body=200), snippets=snippets.HTTPS_REDIRECT,
                    references=REFS_HSTS, discriminator="redirect"))
