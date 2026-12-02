"""Basic reflected-input detection with an inert marker.

The probe value is a random token plus a quote and a made-up, inert element
(e.g. glx4f2a9c"'<glx4f2a9c>). If an HTML response contains the element unencoded, input
is reflected without output encoding — a likely cross-site-scripting sink that needs
MANUAL verification. Nothing is executed and exploitation is never claimed."""
from __future__ import annotations

import secrets
from urllib.parse import quote, urlencode, urljoin, urlsplit

from ..client import Resp
from ..context import Ctx
from ..findings import Finding
from ..htmlparse import parse
from .redirect import with_param

REFS = ["https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
        "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
        "07-Input_Validation_Testing/01-Testing_for_Reflected_Cross_Site_Scripting"]
QUERY_PARAMS = ["q", "search", "s", "query", "keyword", "id", "page", "lang"]
MAX_FORMS = 3


def make_probe() -> tuple[str, str, str]:
    tok = "glx" + secrets.token_hex(3)
    tag = f"<{tok}>"
    return tok, tag, f"{tok}\"'{tag}"


def reflected_unencoded(r: Resp, tok: str, tag: str) -> str | None:
    """Excerpt around the raw marker element if the HTML response contains it unencoded."""
    if not (r.ok and r.is_html):
        return None
    body = r.text
    i = body.find(tag)
    if i < 0:
        return None
    return body[max(0, i - 120): i + len(tag) + 80]


def form_probes(ctx: Ctx, value: str) -> list[tuple[str, str]]:
    out = []
    for page in ctx.pages:
        for f in parse(page.text).forms:
            if f.method != "get" or f.has_password or not f.inputs:
                continue
            action = urljoin(page.url, f.action or page.url)
            if (urlsplit(action).hostname or "").lower() != ctx.host:
                continue
            q = urlencode([(n, value) for n in f.inputs[:6]])
            u = urlsplit(action)
            url = f"{u.scheme}://{u.netloc}{u.path or '/'}?{q}"
            label = f"form {u.path or '/'} ({', '.join(f.inputs[:6])})"
            if all(x[0].split("?")[0] != url.split("?")[0] for x in out):
                out.append((url, label))
            if len(out) >= MAX_FORMS:
                return out
    return out


async def run(ctx: Ctx):
    tok, tag, value = make_probe()
    start = ctx.home.url if ctx.home and ctx.home.ok else ctx.base_url
    probes: list[tuple[str, str]] = []
    probes += [(with_param(start, p, value), f"query parameter '{p}'") for p in QUERY_PARAMS[:3]]
    probes.append((urljoin(ctx.base_url, "/" + quote(f"{tok}-notfound-{value}", safe="")), "URL path (error page)"))
    probes += form_probes(ctx, value)
    tested, hits = [], []
    for url, label in probes:
        r = await ctx.client.request("GET", url, max_body=262144)
        tested.append(label)
        ex = reflected_unencoded(r, tok, tag)
        if ex:
            hits.append((url, label, r, ex))
    ctx.summary["reflection"] = {"marker": value, "tested": tested, "reflected": [h[1] for h in hits]}
    for url, label, r, ex in hits[:3]:
        ctx.add(Finding("reflection.unencoded", f"Input reflected unencoded — verify manually ({label})", "medium",
                        "A03", url,
                        impact="The inert marker element was returned in the HTML without encoding, so the page "
                               "likely echoes user input as markup. If a real payload also survives (no WAF/CSP "
                               "block, a script context reachable), this is reflected cross-site scripting. "
                               "RADIS did NOT attempt exploitation; confirm manually.",
                        remediation="HTML-encode user input on output (context-aware: HTML body, attribute, JS, URL); "
                                    "use the framework's auto-escaping templates and add a strict CSP.",
                        evidence=r.evidence(f"marker {value} reflected; raw element {tag} present",
                                            body_excerpt=ex),
                        references=REFS, confidence="tentative",
                        discriminator="path" if label.startswith("URL path") else f"{urlsplit(url).path}|{label}"))
