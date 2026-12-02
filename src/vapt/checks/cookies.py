"""Cookie flags: Secure, HttpOnly, SameSite — on every cookie the site set during the scan."""
from __future__ import annotations

import re

from .. import snippets
from ..client import Resp, redact_set_cookie
from ..context import Ctx
from ..findings import Finding, worst

REFS = ["https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#cookies",
        "https://developer.mozilla.org/docs/Web/HTTP/Headers/Set-Cookie"]
SESSION_RE = re.compile(r"sess|sid$|^sid|token|auth|jwt|login|remember|phpsessid|jsessionid|asp\.net_sessionid|"
                        r"connect\.sid|laravel_session|_session$|^session|csrf|xsrf|identity|\.aspxauth", re.I)


def parse_set_cookie(v: str) -> dict:
    first, _, rest = v.partition(";")
    name = first.split("=", 1)[0].strip()
    attrs = {}
    for a in rest.split(";"):
        k, _, val = a.strip().partition("=")
        if k:
            attrs[k.strip().lower()] = val.strip()
    return {"name": name, "secure": "secure" in attrs, "httponly": "httponly" in attrs,
            "samesite": attrs.get("samesite", "").lower() or None, "raw": v,
            "expired": attrs.get("max-age") == "0" or "1970" in attrs.get("expires", "")}


def analyse_cookie(c: dict, https: bool) -> tuple[str | None, list[str]]:
    """(severity or None, problems) — session-like cookies rate one step higher."""
    if c["expired"]:
        return None, []                     # a deletion, not a cookie the browser keeps
    session = bool(SESSION_RE.search(c["name"]))
    probs, sevs = [], []
    if https and not c["secure"]:
        probs.append("no Secure flag (sent over plain HTTP too)")
        sevs.append("medium" if session else "low")
    if not c["httponly"]:
        probs.append("no HttpOnly flag (readable by JavaScript)")
        sevs.append("medium" if session else "low")
    if not c["samesite"]:
        probs.append("no SameSite attribute")
        sevs.append("low")
    elif c["samesite"] == "none" and not c["secure"]:
        probs.append("SameSite=None without Secure (rejected by browsers)")
        sevs.append("low")
    if not probs:
        return None, []
    # HttpOnly is legitimately absent on cookies scripts must read (CSRF double-submit tokens)
    if re.search(r"csrf|xsrf", c["name"], re.I) and probs == ["no HttpOnly flag (readable by JavaScript)"]:
        return None, []
    return worst(*sevs), probs


def collect(responses: list[Resp], host: str) -> dict[str, tuple[dict, Resp]]:
    seen: dict[str, tuple[dict, Resp]] = {}
    for r in responses:
        for v in r.header_list("set-cookie"):
            c = parse_set_cookie(v)
            if c["name"] and c["name"] not in seen:
                seen[c["name"]] = (c, r)
    return seen


async def run(ctx: Ctx):
    cookies = collect(ctx.client.responses, ctx.host)
    ctx.summary["cookies"] = [{"name": n, "secure": c["secure"], "httponly": c["httponly"],
                               "samesite": c["samesite"]} for n, (c, _) in cookies.items()]
    if not cookies:
        ctx.probe("every response of this scan was inspected for Set-Cookie", "no cookie was set", url=ctx.base_url)
    for name, (c, r) in cookies.items():
        ctx.probe(r.request_text() + "   (response seen earlier in this scan)",
                  f"Set-Cookie: {redact_set_cookie(c['raw'])}", note=f"cookie '{name}' (value redacted)", url=r.url,
                  status=r.status)
    for name, (c, r) in cookies.items():
        sev, probs = analyse_cookie(c, ctx.is_https)
        if not sev:
            continue
        ctx.add(Finding("cookies.flags", f"Cookie '{name}' is missing security attributes", sev, "A05", r.url,
                        impact=f"Cookie '{name}': " + "; ".join(probs) + ". Session cookies without these flags can "
                               "be stolen over HTTP, read by injected script or sent on cross-site requests (CSRF).",
                        remediation="Set Secure, HttpOnly and SameSite=Lax (or Strict) where the application "
                                    "creates the cookie; the server-level rules below are a fallback.",
                        evidence={"request": r.request_text(), "response": f"Set-Cookie: {redact_set_cookie(c['raw'])}",
                                  "note": "; ".join(probs)},
                        snippets=snippets.COOKIES, references=REFS, discriminator=f"cookie:{name}"))
