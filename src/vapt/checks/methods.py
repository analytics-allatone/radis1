"""HTTP methods the server advertises (OPTIONS → Allow). Only OPTIONS is sent: TRACE, PUT,
DELETE and WebDAV methods are never tried."""
from __future__ import annotations

import re

from .. import snippets
from ..context import Ctx
from ..findings import Finding

REFS = ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
        "02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods"]
RISKY = {"TRACE": "echoes requests (Cross-Site Tracing)", "TRACK": "IIS variant of TRACE",
         "PUT": "may allow uploading files", "DELETE": "may allow deleting resources",
         "PROPFIND": "WebDAV directory enumeration", "PROPPATCH": "WebDAV", "MKCOL": "WebDAV",
         "COPY": "WebDAV", "MOVE": "WebDAV", "LOCK": "WebDAV", "UNLOCK": "WebDAV", "CONNECT": "proxying"}


def advertised(allow_values: list[str]) -> list[str]:
    out = []
    for v in allow_values:
        for m in re.split(r"[,\s]+", v or ""):
            m = m.strip().upper()
            if m and m not in out:
                out.append(m)
    return out


async def run(ctx: Ctx):
    url = ctx.home.url if ctx.home and ctx.home.ok else ctx.base_url
    r = await ctx.client.request("OPTIONS", url, max_body=2048)
    if not r.ok:
        return
    methods = advertised(r.header_list("allow") + r.header_list("public"))
    ctx.summary["methods"] = {"url": url, "status": r.status, "allow": methods}
    risky = [m for m in methods if m in RISKY]
    if not risky:
        return
    ctx.add(Finding("methods.risky", f"Risky HTTP methods advertised: {', '.join(risky)}", "low", "A05", url,
                    impact="The server says it accepts " + "; ".join(f"{m} ({RISKY[m]})" for m in risky) +
                           ". Advertised is not the same as permitted — RADIS does not send these methods — "
                           "verify manually whether they work without authentication.",
                    remediation="Disable TRACE/TRACK and WebDAV; allow PUT/DELETE only on API routes that "
                                "authenticate and authorise them.",
                    evidence=r.evidence("Allow: " + ", ".join(methods), max_body=0,
                                        only_headers=["allow", "public", "server"]),
                    snippets=snippets.METHODS, references=REFS, confidence="tentative", discriminator="methods"))
