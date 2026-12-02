"""Finding model, severity rubric, OWASP Top 10 2021 names and the risk score.

The rubric is applied the same way by every check (and printed in the report):

  critical  Secrets or source code exposed that allow compromise with no further step
            (credentials in .env, a Git repository, site/database backups).
  high      Directly exploitable remotely with little effort, or no security fixes:
            any-origin CORS with credentials, invalid/expired/untrusted certificate,
            no HTTPS, a component on an upstream end-of-life branch.
  medium    Exploitable with a further condition (user interaction, attacker on the
            network path, chaining): old TLS versions, missing HSTS / HTTPS redirect,
            clickjacking, open redirect, directory listing, unencoded reflected input
            (to verify), debug pages, exposed status pages, sensitive ports open.
  low       Defence-in-depth control missing or minor information disclosure:
            missing CSP / nosniff, cookie flags on non-session cookies, version banners.
  info      Observation with no direct risk (robots.txt entries, WAF seen, TLS 1.3 absent).
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, asdict
from typing import Optional

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}          # 0 = worst
SEV_WEIGHT = {"critical": 40, "high": 20, "medium": 7, "low": 2, "info": 0}

RUBRIC = [
    ("critical", "Secrets or source code exposed that allow compromise with no further step "
                 "(credentials in .env, a Git repository, site or database backups)."),
    ("high", "Directly exploitable remotely with little effort, or no longer receiving security fixes: "
             "any-origin CORS with credentials, invalid, expired or untrusted certificate, no HTTPS, "
             "a component on an upstream end-of-life branch."),
    ("medium", "Exploitable with a further condition (user interaction, an attacker on the network path, "
               "or chaining): TLS 1.0/1.1, missing HSTS or HTTPS redirect, clickjacking, open redirect, "
               "directory listing, unencoded reflected input to verify, debug or status pages, "
               "database/remote-admin ports reachable."),
    ("low", "A defence-in-depth control is missing or minor information is disclosed: missing CSP or "
            "nosniff, cookie flags on non-session cookies, version banners."),
    ("info", "Observation with no direct risk: robots.txt entries, WAF detected, TLS 1.3 not offered."),
]

OWASP = {
    "A01": "A01:2021 Broken Access Control",
    "A02": "A02:2021 Cryptographic Failures",
    "A03": "A03:2021 Injection",
    "A04": "A04:2021 Insecure Design",
    "A05": "A05:2021 Security Misconfiguration",
    "A06": "A06:2021 Vulnerable and Outdated Components",
    "A07": "A07:2021 Identification and Authentication Failures",
    "A08": "A08:2021 Software and Data Integrity Failures",
    "A09": "A09:2021 Security Logging and Monitoring Failures",
    "A10": "A10:2021 Server-Side Request Forgery",
}

OWASP_REF = {
    "A01": "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
    "A02": "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
    "A03": "https://owasp.org/Top10/A03_2021-Injection/",
    "A05": "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
    "A06": "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
    "A07": "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
}


@dataclass
class Finding:
    check: str                      # check id, e.g. "headers.csp"
    title: str
    severity: str
    owasp: str                      # "A05"
    location: str                   # URL or host:port
    impact: str
    remediation: str
    evidence: dict = field(default_factory=dict)      # request / response / note
    snippets: dict = field(default_factory=dict)      # nginx / apache / iis
    references: list = field(default_factory=list)
    confidence: str = "confirmed"                     # confirmed | tentative
    discriminator: str = ""                           # what makes it unique within the check

    def __post_init__(self):
        if self.severity not in SEV_RANK:
            raise ValueError(f"bad severity {self.severity}")
        if self.owasp not in OWASP:
            raise ValueError(f"bad OWASP id {self.owasp}")
        ref = OWASP_REF.get(self.owasp)
        if ref and ref not in self.references:
            self.references = list(self.references) + [ref]

    @property
    def key(self) -> str:
        """Stable across runs: same check + same discriminator (path, cookie name …)."""
        raw = f"{self.check}|{self.discriminator or self.location}"
        return hashlib.sha256(raw.encode()).hexdigest()[:40]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["key"] = self.key
        return d


def counts(findings) -> dict:
    out = {s: 0 for s in SEVERITIES}
    for f in findings:
        sev = f.severity if isinstance(f, Finding) else f.get("severity")
        if sev in out:
            out[sev] += 1
    return out


def risk_score(c: dict) -> tuple[int, str]:
    """0–100: 40 per critical, 20 per high, 7 per medium, 2 per low, capped at 100.
    Rating follows the worst severity present so one critical is never 'Low'."""
    score = min(100, sum(SEV_WEIGHT[s] * int(c.get(s, 0) or 0) for s in SEV_WEIGHT))
    if c.get("critical"):
        rating = "Critical"
    elif c.get("high"):
        rating = "High"
    elif c.get("medium"):
        rating = "Medium"
    elif c.get("low"):
        rating = "Low"
    else:
        rating = "Minimal"
    return score, rating


def worst(*sevs: Optional[str]) -> str:
    s = [x for x in sevs if x in SEV_RANK]
    return min(s, key=lambda x: SEV_RANK[x]) if s else "info"
