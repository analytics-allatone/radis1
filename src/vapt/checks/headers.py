"""Security response headers: CSP, X-Frame-Options / frame-ancestors, X-Content-Type-Options,
Referrer-Policy, Permissions-Policy."""
from __future__ import annotations

from .. import snippets
from ..client import Resp
from ..context import Ctx
from ..findings import Finding

REF_HEADERS = "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"
REF_CSP = "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html"
REF_CLICK = "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html"
SEC_HEADERS = ["content-security-policy", "content-security-policy-report-only", "x-frame-options",
               "x-content-type-options", "referrer-policy", "permissions-policy", "strict-transport-security"]


def parse_csp(value: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in (value or "").split(";"):
        bits = part.strip().split()
        if bits:
            out.setdefault(bits[0].lower(), [b for b in bits[1:]])
    return out


def csp_weaknesses(value: str) -> list[str]:
    d = parse_csp(value)
    issues = []
    script = d.get("script-src", d.get("default-src"))
    if script is None:
        issues.append("no script-src or default-src: scripts are not restricted")
    else:
        low = [s.lower() for s in script]
        has_nonce = any(s.startswith("'nonce-") or s.startswith("'sha") for s in low)
        if "'unsafe-inline'" in low and not has_nonce and "'strict-dynamic'" not in low:
            issues.append("'unsafe-inline' in script-src allows injected inline scripts")
        if "'unsafe-eval'" in low:
            issues.append("'unsafe-eval' in script-src allows eval()")
        if any(s in ("*", "http:", "https:", "data:") for s in low):
            issues.append("script-src allows any host or scheme (*, http:, https: or data:)")
    if "object-src" not in d and "'none'" not in [s.lower() for s in d.get("default-src", [])]:
        issues.append("object-src not restricted (plugins)")
    return issues


def frame_protected(r: Resp) -> tuple[bool, str]:
    xfo = (r.headers.get("x-frame-options") or "").strip().upper()
    fa = parse_csp(r.headers.get("content-security-policy", "")).get("frame-ancestors")
    if fa is not None:
        if any(s in ("*", "http:", "https:") for s in fa):
            return False, f"CSP frame-ancestors allows any site ({' '.join(fa)})"
        return True, f"CSP frame-ancestors {' '.join(fa)}"
    if xfo in ("DENY", "SAMEORIGIN"):
        return True, f"X-Frame-Options {xfo}"
    if xfo.startswith("ALLOW-FROM"):
        return False, "X-Frame-Options ALLOW-FROM is ignored by current browsers"
    return False, "neither X-Frame-Options nor CSP frame-ancestors is set"


def analyse(r: Resp) -> list[Finding]:
    out: list[Finding] = []
    loc = r.url

    def ev(note):
        return r.evidence(note, max_body=0, only_headers=SEC_HEADERS + ["content-type", "server"])

    if r.is_html:
        csp = r.headers.get("content-security-policy")
        ro = r.headers.get("content-security-policy-report-only")
        if not csp:
            out.append(Finding("headers.csp", "Content-Security-Policy is missing" if not ro else
                               "Content-Security-Policy is report-only", "low", "A05", loc,
                               impact="Without an enforced CSP the browser has no second line of defence if an "
                                      "attacker manages to inject script (XSS) or third-party content.",
                               remediation="Send an enforcing Content-Security-Policy; start from the example, test "
                                           "in report-only mode, then enforce.",
                               evidence=ev("Content-Security-Policy: (absent)"), snippets=snippets.CSP,
                               references=[REF_CSP], discriminator="csp"))
        else:
            issues = csp_weaknesses(csp)
            if issues:
                out.append(Finding("headers.csp_weak", "Content-Security-Policy has weak directives", "low", "A05",
                                   loc, impact="The policy is present but " + "; ".join(issues) + ".",
                                   remediation="Remove 'unsafe-inline' / 'unsafe-eval' (use nonces or hashes), "
                                               "list explicit script hosts and set object-src 'none'.",
                                   evidence=ev("; ".join(issues)), snippets=snippets.CSP, references=[REF_CSP],
                                   discriminator="csp_weak"))
        ok, why = frame_protected(r)
        if not ok:
            out.append(Finding("headers.clickjacking", "No clickjacking protection", "medium", "A05", loc,
                               impact="Any site can load this page in an invisible frame and trick a signed-in "
                                      f"user into clicking buttons (clickjacking). {why}.",
                               remediation="Send X-Frame-Options: SAMEORIGIN (or DENY) and/or CSP "
                                           "frame-ancestors 'self'.",
                               evidence=ev(why), snippets=snippets.FRAME, references=[REF_CLICK],
                               discriminator="frame"))
    xcto = (r.headers.get("x-content-type-options") or "").strip().lower()
    if xcto != "nosniff":
        out.append(Finding("headers.nosniff", "X-Content-Type-Options: nosniff is missing", "low", "A05", loc,
                           impact="Browsers may MIME-sniff responses and execute uploaded or user-supplied files "
                                  "as script or style.",
                           remediation="Send X-Content-Type-Options: nosniff on every response.",
                           evidence=ev(f"X-Content-Type-Options: {xcto or '(absent)'}"), snippets=snippets.NOSNIFF,
                           references=[REF_HEADERS], discriminator="nosniff"))
    rp = (r.headers.get("referrer-policy") or "").strip().lower()
    if rp in ("unsafe-url", "no-referrer-when-downgrade"):
        out.append(Finding("headers.referrer", f"Referrer-Policy '{rp}' leaks full URLs", "low", "A05", loc,
                           impact="Full URLs, including paths and query strings that may carry tokens, are sent to "
                                  "every third-party site linked or loaded from this page.",
                           remediation="Use Referrer-Policy: strict-origin-when-cross-origin (or stricter).",
                           evidence=ev(f"Referrer-Policy: {rp}"), snippets=snippets.REFERRER,
                           references=[REF_HEADERS], discriminator="referrer"))
    elif not rp and r.is_html:
        out.append(Finding("headers.referrer", "Referrer-Policy is not set", "info", "A05", loc,
                           impact="Current browsers default to strict-origin-when-cross-origin, older ones send the "
                                  "full URL to third parties.",
                           remediation="Set Referrer-Policy: strict-origin-when-cross-origin explicitly.",
                           evidence=ev("Referrer-Policy: (absent)"), snippets=snippets.REFERRER,
                           references=[REF_HEADERS], discriminator="referrer"))
    if r.is_html and not r.headers.get("permissions-policy"):
        out.append(Finding("headers.permissions", "Permissions-Policy is not set", "info", "A05", loc,
                           impact="Powerful browser features (camera, microphone, geolocation) are not explicitly "
                                  "disabled for this page and frames it embeds.",
                           remediation="Send a Permissions-Policy that disables features the site does not use.",
                           evidence=ev("Permissions-Policy: (absent)"), snippets=snippets.PERMISSIONS,
                           references=[REF_HEADERS], discriminator="permissions"))
    return out


async def run(ctx: Ctx):
    if not (ctx.home and ctx.home.ok):
        return
    ctx.summary["headers"] = {h: ctx.home.headers.get(h) for h in SEC_HEADERS}
    ctx.probe(ctx.home.request_text() + "   (start page, fetched by T01)",
              ctx.home.response_text(max_body=0, only_headers=SEC_HEADERS + ["content-type"]),
              note="security headers of the start page; absent headers do not appear", url=ctx.home.url,
              status=ctx.home.status)
    for f in analyse(ctx.home):
        ctx.add(f)

