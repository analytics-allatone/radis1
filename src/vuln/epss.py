"""FIRST Exploit Prediction Scoring System API (v9.3).

API (https://www.first.org/epss/api; sample request and answer reproduced in the ThreatQ FIRST EPSS
integration guide): GET https://api.first.org/data/v1/epss?cve=CVE-…,CVE-…[&offset=n]
  -> {status "OK", status-code 200, version, access, total, offset, limit (100),
      data: [{cve, epss "0.000720000", percentile "0.294870000", date "2023-04-09"}]}
epss and percentile are decimal strings. At most 100 CVEs per request (the page limit), so the
client batches by 100 and follows `offset` if `total` exceeds the page.
"""
from __future__ import annotations

from typing import Optional

import httpx

from vuln.http import SourceError, WindowLimiter, request, check

BASE = "https://api.first.org/data/v1/epss"
SRC = "FIRST EPSS"
BATCH = 100


def _f(v) -> Optional[float]:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


async def scores(cves: list[str], client: Optional[httpx.AsyncClient] = None, base: str = BASE,
                 limiter: Optional[WindowLimiter] = None) -> dict[str, dict]:
    """{cve: {epss, percentile, date}} for the CVEs EPSS knows (absent = not scored)."""
    limiter = limiter or WindowLimiter(60, 60.0)
    out: dict[str, dict] = {}
    uniq = sorted({c for c in cves if c and c.startswith("CVE-")})
    for i in range(0, len(uniq), BATCH):
        chunk = uniq[i:i + BATCH]
        offset = 0
        for _ in range(5):
            r = check(SRC, await request(SRC, client, "GET", base, params={"cve": ",".join(chunk), "offset": offset},
                                         limiter=limiter))
            try:
                d = r.json()
            except ValueError as e:
                raise SourceError(SRC, "the answer is not JSON") from e
            if str(d.get("status") or "OK").upper() != "OK":
                raise SourceError(SRC, f"status {d.get('status')}: {d.get('message') or ''}"[:200])
            rows = d.get("data") or []
            for row in rows:
                if row.get("cve"):
                    out[row["cve"]] = {"epss": _f(row.get("epss")), "percentile": _f(row.get("percentile")), "date": row.get("date")}
            offset += int(d.get("limit") or len(rows) or BATCH)
            if not rows or offset >= int(d.get("total") or 0):
                break
    return out
