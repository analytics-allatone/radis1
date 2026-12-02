"""CORS: does the site reflect an arbitrary (or the 'null') Origin, and with credentials?"""
from __future__ import annotations

from .. import snippets
from ..client import Resp
from ..context import Ctx
from ..findings import Finding

MARKER_ORIGIN = "https://guardlynx-cors-check.invalid"     # .invalid never resolves (RFC 2606)
REFS = ["https://portswigger.net/web-security/cors",
        "https://developer.mozilla.org/docs/Web/HTTP/CORS"]
CORS_HEADERS = ["access-control-allow-origin", "access-control-allow-credentials", "vary"]


def analyse(r: Resp, sent_origin: str) -> tuple[str | None, str]:
    acao = (r.headers.get("access-control-allow-origin") or "").strip()
    creds = (r.headers.get("access-control-allow-credentials") or "").strip().lower() == "true"
    if not acao:
        return None, "no Access-Control-Allow-Origin"
    if acao == sent_origin:
        if creds:
            return "high", f"reflects Origin {sent_origin} with Access-Control-Allow-Credentials: true"
        return "low", f"reflects Origin {sent_origin} (no credentials)"
    if acao == "*":
        return ("info", "Access-Control-Allow-Origin: * (public resource; browsers refuse it with credentials)")
    return None, f"fixed origin {acao}"


async def run(ctx: Ctx):
    urls = [ctx.home.url if ctx.home and ctx.home.ok else ctx.base_url]
    for extra in ctx.summary.get("api_paths", [])[:2]:
        if extra not in urls:
            urls.append(extra)
    res = ctx.summary.setdefault("cors", [])
    for url in urls:
        for origin in (MARKER_ORIGIN, "null"):
            r = await ctx.client.request("GET", url, headers={"Origin": origin}, max_body=4096)
            if not r.ok:
                continue
            sev, why = analyse(r, origin)
            res.append({"url": url, "origin": origin, "result": why})
            if not sev:
                continue
            title = ("CORS allows any origin with credentials" if sev == "high" else
                     "CORS reflects arbitrary origins" if sev == "low" else "CORS allows any origin (*)")
            if origin == "null" and sev != "info":
                title = "CORS trusts the 'null' origin" + (" with credentials" if sev == "high" else "")
            ctx.add(Finding("cors.origin", title, sev, "A01", url,
                            impact=("Any website a signed-in user visits can read this site's responses with the "
                                    "user's cookies — account data, CSRF tokens, API results." if sev == "high" else
                                    "Any website can read this resource's responses (without the user's cookies). "
                                    "Check it holds no data that depends on network location (intranet).")
                                   + f" Observed: {why}.",
                            remediation="Allow only an explicit list of trusted origins; never echo the request's "
                                        "Origin or accept 'null'; send Vary: Origin.",
                            evidence=r.evidence(why, max_body=0, only_headers=CORS_HEADERS + ["content-type"]),
                            snippets=snippets.CORS, references=REFS,
                            discriminator=f"{url}|{'null' if origin == 'null' else 'any'}"))
            break                          # one finding per URL is enough
