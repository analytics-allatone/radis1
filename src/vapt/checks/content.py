"""Mixed content on HTTPS pages, and robots.txt / sitemap.xml disclosure."""
from __future__ import annotations

import re
from urllib.parse import urljoin

from ..client import OffTarget
from ..context import Ctx
from ..findings import Finding
from ..htmlparse import parse

REF_MIXED = ["https://developer.mozilla.org/docs/Web/Security/Mixed_content"]
REF_ROBOTS = ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
              "01-Information_Gathering/01-Conduct_Search_Engine_Discovery_Reconnaissance_for_Information_Leakage"]
INTERESTING = re.compile(r"admin|backup|private|secret|internal|config|test|dev|staging|old|tmp|debug|api|"
                         r"manage|console|login|upload|\.sql|\.bak|\.zip", re.I)


def mixed_resources(html: str) -> tuple[list, list]:
    page = parse(html)
    active = [(tag, u) for kind, tag, u in page.resources if kind == "active" and u.lower().startswith("http://")]
    passive = [(tag, u) for kind, tag, u in page.resources if kind == "passive" and u.lower().startswith("http://")]
    return active, passive


def parse_robots(text: str) -> dict:
    disallow, sitemaps, agents = [], [], 0
    for ln in text.splitlines():
        k, _, v = ln.partition(":")
        k, v = k.strip().lower(), v.split("#")[0].strip()
        if k == "user-agent":
            agents += 1
        elif k == "disallow" and v:
            disallow.append(v)
        elif k == "sitemap" and v:
            sitemaps.append(v)
    return {"user_agents": agents, "disallow": disallow, "sitemaps": sitemaps}


async def run(ctx: Ctx):
    # mixed content
    if ctx.is_https:
        found_a, found_p, where = [], [], None
        for r in ctx.pages:
            a, p = mixed_resources(r.text)
            if (a or p) and where is None:
                where = r
            found_a += [x for x in a if x not in found_a]
            found_p += [x for x in p if x not in found_p]
        ctx.summary["mixed_content"] = {"active": len(found_a), "passive": len(found_p)}
        if found_a or found_p:
            sev = "medium" if found_a else "low"
            ctx.want_shot("Page with mixed content as rendered", where.url)
            items = found_a + found_p
            ctx.add(Finding("content.mixed", "Mixed content: HTTPS page loads " +
                            ("scripts/styles/frames" if found_a else "images/media") + " over HTTP", sev, "A02",
                            where.url,
                            impact=("Resources fetched over plain HTTP can be read and replaced on the network; "
                                    "an injected script or stylesheet takes over the HTTPS page. " if found_a else
                                    "Images/media over HTTP can be swapped or tracked on the network; browsers show "
                                    "the page as not fully secure. ") + f"{len(items)} resource(s) found.",
                            remediation="Load every resource over https:// (or protocol-relative to the page), or "
                                        "add CSP upgrade-insecure-requests as a stop-gap.",
                            evidence=where.evidence("\n".join(f"<{t}> {u}" for t, u in items[:15]),
                                                    body_excerpt="\n".join(f"<{t} … {u}>" for t, u in items[:15])),
                            snippets={"nginx": "add_header Content-Security-Policy \"upgrade-insecure-requests\" always;",
                                      "apache": "Header always set Content-Security-Policy \"upgrade-insecure-requests\"",
                                      "iis": '<add name="Content-Security-Policy" value="upgrade-insecure-requests" />'},
                            references=REF_MIXED, discriminator="mixed"))

    # robots.txt / sitemap.xml
    r = await ctx.client.request("GET", urljoin(ctx.base_url, "/robots.txt"), max_body=65536)
    info: dict = {}
    if r.ok and r.status == 200 and not r.is_html and re.search(r"^\s*(user-agent|disallow|sitemap)\s*:", r.text,
                                                                 re.I | re.M):
        info = parse_robots(r.text)
        interesting = [d for d in info["disallow"] if INTERESTING.search(d)]
        info["interesting"] = interesting
        if interesting:
            ctx.add(Finding("content.robots", f"robots.txt lists {len(interesting)} sensitive-looking path(s)", "info",
                            "A05", r.url,
                            impact="robots.txt is public; Disallow entries such as " + ", ".join(interesting[:8]) +
                                   " point attackers at areas you would rather not advertise. It is not an access "
                                   "control.",
                            remediation="Protect those paths with authentication; do not rely on robots.txt to "
                                        "hide them.",
                            evidence=r.evidence(f"{len(info['disallow'])} Disallow entries",
                                                body_excerpt=r.text[:600]),
                            references=REF_ROBOTS, discriminator="robots"))
    sm_url = (info.get("sitemaps") or [urljoin(ctx.base_url, "/sitemap.xml")])[0]
    try:
        s = await ctx.client.request("GET", sm_url, max_body=262144)
    except OffTarget:                  # sitemap on another host: not ours to fetch
        s = None
    if s is not None and s.ok and s.status == 200 and re.search(r"<(urlset|sitemapindex)\b", s.text[:2000]):
        info["sitemap_urls"] = len(re.findall(r"<loc>", s.text))
    ctx.summary["robots"] = info
