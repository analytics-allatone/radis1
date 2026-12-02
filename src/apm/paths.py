"""Path / timing helpers shared by the gateway ingest and the analytics.
Same rules as the agent (agent/collectors/apm_web.py) so both sides agree."""
from __future__ import annotations

import fnmatch
import re
from typing import Any, Optional


def seconds_to_ms(v: Any) -> Optional[float]:
    """'0.012' → 12.0 ; retries '0.010, 0.020' and redirects '0.01 : 0.02' are summed; '-' → None."""
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return round(float(v) * 1000.0, 3)
    nums = re.findall(r"\d+(?:\.\d+)?", str(v))
    if not nums:
        return None
    return round(sum(float(n) for n in nums) * 1000.0, 3)


def sanitize_path(uri: str) -> str:
    """Drop query VALUES, keep keys: /a?x=1&y=2 → /a?x&y."""
    if not uri:
        return "/"
    uri = str(uri).split("#", 1)[0]
    if "?" not in uri:
        return uri[:512]
    path, q = uri.split("?", 1)
    keys: list[str] = []
    for part in q.split("&"):
        k = part.split("=", 1)[0]
        if k and k not in keys:
            keys.append(k[:40])
        if len(keys) >= 20:
            break
    return (path[:480] + ("?" + "&".join(keys) if keys else ""))[:512]


def route_matches(pattern: str, route: str, method: Optional[str] = None,
                  want_method: Optional[str] = None) -> bool:
    """Business transaction / SLO path pattern (glob) against a rollup route.
    '/api/ledger/*' matches '/api/ledger/post' and '/api/ledger/{n}/lines'."""
    if want_method and method and want_method.upper() != method.upper():
        return False
    pat = (pattern or "").strip()
    if not pat or pat == "*":
        return True
    r = (route or "").split("?", 1)[0]
    if fnmatch.fnmatchcase(r, pat):
        return True
    # "/api/ledger/*" should also cover deeper paths and the bare prefix
    if pat.endswith("/*"):
        base = pat[:-2]
        return r == base or r.startswith(base + "/")
    return False
