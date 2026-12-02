"""CISA Known Exploited Vulnerabilities catalog (v9.3).

Feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
      (catalog page https://www.cisa.gov/known-exploited-vulnerabilities-catalog). CISA mirrors the
      same files, synchronised within minutes, in https://github.com/cisagov/kev-data
      (known_exploited_vulnerabilities.json + known_exploited_vulnerabilities_schema.json) — used as
      the fallback when cisa.gov cannot be reached.
Schema (known_exploited_vulnerabilities_schema.json): {title, catalogVersion, dateReleased, count,
  vulnerabilities: [{cveID, vendorProject, product, vulnerabilityName, dateAdded, shortDescription,
  requiredAction, dueDate, knownRansomwareCampaignUse ("Known"|"Unknown"), notes, cwes[]}]}.
"""
from __future__ import annotations

from typing import Optional

import httpx

from vuln.http import SourceError, request, check

URLS = ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json")
SRC = "CISA KEV"


def parse(doc: dict) -> dict:
    """-> {version, released, count, items {cve: {added, due, ransomware, name, vendor, product, action}}}."""
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise SourceError(SRC, "the KEV answer has no vulnerabilities list")
    items = {}
    for v in doc["vulnerabilities"]:
        cid = v.get("cveID")
        if not cid:
            continue
        items[cid] = {"added": v.get("dateAdded"), "due": v.get("dueDate"),
                      "ransomware": (v.get("knownRansomwareCampaignUse") or "").lower() == "known",
                      "name": (v.get("vulnerabilityName") or "")[:200], "vendor": v.get("vendorProject"),
                      "product": v.get("product"), "action": (v.get("requiredAction") or "")[:300]}
    return {"version": doc.get("catalogVersion"), "released": doc.get("dateReleased"), "count": doc.get("count") or len(items),
            "items": items}


async def fetch(client: Optional[httpx.AsyncClient] = None, urls: tuple = URLS) -> dict:
    last: Optional[SourceError] = None
    for u in urls:
        try:
            r = check(SRC, await request(SRC, client, "GET", u, headers={"Accept": "application/json"}))
            out = parse(r.json())
            out["url"] = u
            return out
        except SourceError as e:
            last = e
        except ValueError:
            last = SourceError(SRC, f"{u}: the answer is not JSON")
    raise last or SourceError(SRC, "no KEV URL configured")
