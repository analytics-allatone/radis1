"""Open redirect through common redirect parameters, using a harmless external marker
(https://guardlynx-redirect-check.invalid/ — the .invalid TLD can never resolve).
Only the Location header / meta refresh of the response is inspected; nothing is followed."""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from ..client import Resp
from ..context import Ctx
from ..findings import Finding
from ..htmlparse import parse

MARKER_HOST = "guardlynx-redirect-check.invalid"
MARKER = f"https://{MARKER_HOST}/"
PARAMS = ["next", "url", "redirect", "redirect_uri", "redirect_url", "return", "returnTo", "return_to", "returnUrl",
          "continue", "dest", "destination", "goto", "target", "r", "u", "out", "view", "to"]
REFS = ["https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
        "https://cwe.mitre.org/data/definitions/601.html"]
MAX_PROBES = 24


def redirects_to_marker(r: Resp) -> str | None:
    if not r.ok:
        return None
    if r.status in (301, 302, 303, 307, 308):
        loc = r.headers.get("location", "").strip()
        h = (urlsplit(urljoin(r.url, loc)).hostname or "").lower()
        if h == MARKER_HOST:
            return f"Location: {loc}"
    if r.is_html:
        mr = parse(r.text[:65536]).meta_refresh
        if MARKER_HOST in mr.lower():
            return f'<meta http-equiv="refresh" content="{mr}">'
        if re.search(r"(?:window\.|document\.)?location(?:\.href)?\s*=\s*['\"]https?://" + re.escape(MARKER_HOST),
                     r.text[:65536]):
            return "JavaScript location assignment to the marker"
    return None


def with_param(url: str, name: str, value: str) -> str:
    s = urlsplit(url)
    q = [(k, v) for k, v in parse_qsl(s.query, keep_blank_values=True) if k != name] + [(name, value)]
    return urlunsplit((s.scheme, s.netloc, s.path or "/", urlencode(q), ""))


def candidates(ctx: Ctx) -> list[tuple[str, str]]:
    """(url, param): existing links that already carry a redirect-like parameter first, then
    the common parameters on the start page and on discovered login/logout-style pages."""
    out: list[tuple[str, str]] = []
    lower = {p.lower() for p in PARAMS}
    for r in ctx.pages:
        for href in parse(r.text).links:
            u = urljoin(r.url, href)
            if (urlsplit(u).hostname or "").lower() != ctx.host:
                continue
            for k, _ in parse_qsl(urlsplit(u).query, keep_blank_values=True):
                if k.lower() in lower and (u, k) not in out:
                    out.append((u, k))
    start = ctx.home.url if ctx.home and ctx.home.ok else ctx.base_url
    for p in PARAMS:
        out.append((start, p))
    for path in ctx.summary.get("auth_paths", [])[:2]:
        for p in ("next", "redirect", "returnUrl", "return_to", "url"):
            out.append((path, p))
    seen, uniq = set(), []
    for u, p in out:
        k = (urlsplit(u).path or "/", p.lower())
        if k not in seen:
            seen.add(k)
            uniq.append((u, p))
    return uniq[:MAX_PROBES]


async def run(ctx: Ctx):
    tested = []
    for url, param in candidates(ctx):
        probe = with_param(url, param, MARKER)
        r = await ctx.client.request("GET", probe, max_body=16384)
        tested.append(f"{urlsplit(url).path or '/'}?{param}=")
        how = redirects_to_marker(r)
        if not how:
            continue
        ctx.want_shot("Browser followed the redirect to the marker host (navigation off the target is blocked; "
                      "a RADIS placeholder page is shown)", probe)
        ctx.add(Finding("redirect.open", f"Open redirect via parameter '{param}'", "medium", "A01", probe,
                        impact="Links on your own domain can send users to any site — used to make phishing links "
                               "look trustworthy and, with OAuth redirect parameters, to steal tokens.",
                        remediation="Redirect only to relative paths or to an allow-list of your own hosts; reject "
                                    "absolute URLs and '//' prefixes in redirect parameters.",
                        evidence=r.evidence(f"marker {MARKER} → {how}", max_body=200),
                        references=REFS, discriminator=f"{urlsplit(url).path}|{param}"))
        break                                  # one confirmed parameter is enough evidence
    ctx.summary["open_redirect_tested"] = tested
