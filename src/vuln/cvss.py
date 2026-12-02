"""CVSS base scores from vectors and severity buckets (v9.3, pure).

OSV records carry CVSS vectors only (severity[].type CVSS_V2 / CVSS_V3 / CVSS_V4 with
`score` = the vector string, https://ossf.github.io/osv-schema/#severity-field), so the
base score is computed here:

  v3.0 / v3.1  FIRST CVSS v3.1 specification §7 (base metric equations, Roundup)
  v2           FIRST CVSS v2 guide §3.2.1
  v4           not computed (the v4 MacroVector lookup tables are not reimplemented) —
               the score comes from the NVD when it publishes one.

Severity buckets follow the CVSS v3 qualitative rating: 0.1–3.9 low, 4.0–6.9 medium,
7.0–8.9 high, 9.0–10.0 critical. Vendor words map onto the same buckets.
"""
from __future__ import annotations

import math
from typing import Optional

V3 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}


def _roundup(x: float) -> float:
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def _metrics(vector: str) -> dict:
    out = {}
    for part in (vector or "").split("/"):
        if ":" in part:
            k, _, v = part.partition(":")
            out[k.strip()] = v.strip()
    return out


def v3_score(vector: str) -> Optional[float]:
    m = _metrics(vector)
    if not str(m.get("CVSS", "")).startswith("3"):
        return None
    try:
        scope_changed = m["S"] == "C"
        av, ac, ui = V3["AV"][m["AV"]], V3["AC"][m["AC"]], V3["UI"][m["UI"]]
        pr = (PR_C if scope_changed else PR_U)[m["PR"]]
        c, i, a = V3["C"][m["C"]], V3["C"][m["I"]], V3["C"][m["A"]]
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    expl = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    return _roundup(min(1.08 * (impact + expl), 10)) if scope_changed else _roundup(min(impact + expl, 10))


V2 = {"AV": {"L": 0.395, "A": 0.646, "N": 1.0}, "AC": {"H": 0.35, "M": 0.61, "L": 0.71},
      "Au": {"M": 0.45, "S": 0.56, "N": 0.704}, "C": {"N": 0.0, "P": 0.275, "C": 0.660}}


def v2_score(vector: str) -> Optional[float]:
    m = _metrics(vector.replace("(", "").replace(")", ""))
    try:
        av, ac, au = V2["AV"][m["AV"]], V2["AC"][m["AC"]], V2["Au"][m["Au"]]
        c, i, a = V2["C"][m["C"]], V2["C"][m["I"]], V2["C"][m["A"]]
    except KeyError:
        return None
    impact = 10.41 * (1 - (1 - c) * (1 - i) * (1 - a))
    expl = 20 * av * ac * au
    f = 0 if impact == 0 else 1.176
    return round(((0.6 * impact) + (0.4 * expl) - 1.5) * f, 1)


def score(vector: str) -> tuple[Optional[float], Optional[str]]:
    """(base score, version) for a vector; (None, version) when it cannot be computed (v4)."""
    v = (vector or "").strip()
    if v.startswith("CVSS:3"):
        return v3_score(v), v[5:8]
    if v.startswith("CVSS:4"):
        return None, "4.0"
    if "Au:" in v:
        return v2_score(v), "2.0"
    return None, None


def bucket(cvss: Optional[float]) -> Optional[str]:
    if cvss is None:
        return None
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    if cvss > 0:
        return "low"
    return None


WORDS = {"critical": "critical", "important": "high", "high": "high", "moderate": "medium", "medium": "medium",
         "low": "low", "negligible": "low", "unimportant": "low", "minor": "low"}


def word(sev: Optional[str]) -> Optional[str]:
    """Vendor severity word (Red Hat / MSRC / Ubuntu priority / Debian urgency) -> bucket."""
    s = str(sev or "").strip().lower()
    return WORDS.get(s) or WORDS.get(s.split()[0] if s else "")


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}


def severity(cvss: Optional[float], vendor: Optional[str] = None) -> str:
    """The finding's severity: the CVSS bucket when there is a score, else the vendor's word, else unknown."""
    return bucket(cvss) or word(vendor) or "unknown"
