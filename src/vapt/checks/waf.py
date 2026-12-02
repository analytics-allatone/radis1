"""WAF presence — passive only: response headers/cookies of known WAF/CDN products, and
whether this console's own WAF (RADIS gateway) protects the hostname. No attack-like
payload is sent to provoke a block."""
from __future__ import annotations

import re

from ..client import Resp
from ..context import Ctx
from ..findings import Finding

SIGNATURES = [
    ("Cloudflare", lambda h, c: h.get("server", "").lower() == "cloudflare" or "cf-ray" in h),
    ("AWS CloudFront / AWS WAF", lambda h, c: "x-amz-cf-id" in h or "awselb" in c.lower()),
    ("Akamai", lambda h, c: "akamai" in h.get("server", "").lower() or "x-akamai-transformed" in h),
    ("Imperva / Incapsula", lambda h, c: "x-iinfo" in h or "incap_ses" in c or "visid_incap" in c
     or "imperva" in h.get("x-cdn", "").lower()),
    ("Sucuri", lambda h, c: "x-sucuri-id" in h or "sucuri" in h.get("server", "").lower()),
    ("F5 BIG-IP", lambda h, c: bool(re.search(r"\bBIGipServer|\bTS01[0-9a-f]{6}", c)) or "x-wa-info" in h),
    ("Barracuda", lambda h, c: "barra_counter_session" in c),
    ("Azure Front Door / Application Gateway", lambda h, c: "x-azure-ref" in h or "x-msedge-ref" in h),
    ("Fastly", lambda h, c: "x-fastly-request-id" in h or "fastly" in h.get("via", "").lower()),
    ("ModSecurity", lambda h, c: "mod_security" in h.get("server", "").lower() or "modsecurity" in
     h.get("server", "").lower()),
    ("FortiWeb", lambda h, c: "fortiwafsid" in c.lower()),
]


def detect(responses: list[Resp]) -> list[str]:
    found: list[str] = []
    for r in responses:
        h = {k.lower(): v for k, v in r.headers.items()}
        cookies = " ".join(r.header_list("set-cookie"))
        for name, test in SIGNATURES:
            try:
                if name not in found and test(h, cookies):
                    found.append(name)
            except Exception:  # noqa: BLE001
                pass
    return found


async def run(ctx: Ctx):
    seen = detect(ctx.client.responses)
    via_gateway = bool(ctx.gateway_ips and set(ctx.resolved_ips) & set(ctx.gateway_ips))
    gl = ctx.waf_match
    ctx.summary["waf"] = {"detected": seen, "guardlynx": gl, "resolves_to_gateway": via_gateway}
    ctx.probe(f"headers and cookies of all {len(ctx.client.responses)} responses seen so far matched against known "
              "WAF/CDN signatures; this console's WAF records checked for the hostname",
              "signatures: " + (", ".join(seen) or "none") + f"\nGuardLynx WAF site: {gl.get('name') if gl else 'none'}"
              + f"\nresolves to a RADIS gateway: {'yes' if via_gateway else 'no'}", url=ctx.base_url)
    loc = ctx.base_url
    if gl or seen or via_gateway:
        parts = []
        if gl:
            parts.append(f"RADIS WAF site '{gl.get('name') or ctx.host}' (mode: {gl.get('mode') or 'n/a'})")
        if via_gateway:
            parts.append("the hostname resolves to a RADIS gateway address")
        if seen:
            parts.append("response signatures of " + ", ".join(seen))
        note = "; ".join(parts)
        mode_off = gl and gl.get("mode") in ("monitor", "off")
        ctx.add(Finding("waf.presence", "Web application firewall detected", "info", "A05", loc,
                        impact=f"Detected: {note}." + (" The RADIS site is in monitor/off mode, so attacks are "
                                                       "logged but not blocked." if mode_off else ""),
                        remediation="Keep the WAF in blocking mode for production and make sure the origin server "
                                    "only accepts traffic from the WAF (otherwise it can be bypassed).",
                        evidence={"request": "passive: headers and cookies of the responses above",
                                  "response": note, "note": ""},
                        references=["https://owasp.org/www-community/Web_Application_Firewall"],
                        discriminator="waf"))
    else:
        ctx.add(Finding("waf.presence", "No web application firewall detected (passive check)", "info", "A05", loc,
                        impact="No WAF/CDN signature was seen and the hostname is not protected by this console's "
                               "WAF. A WAF is not a fix for vulnerabilities but blocks common automated attacks.",
                        remediation="Consider onboarding the site to RADIS WAF (WAF → Proxy) in blocking mode.",
                        evidence={"request": "passive: headers and cookies of every response in this scan",
                                  "response": "no known WAF signature", "note": ""},
                        references=["https://owasp.org/www-community/Web_Application_Firewall"],
                        discriminator="waf"))
