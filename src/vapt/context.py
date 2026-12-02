"""State shared by the checks of one scan."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlsplit

from .client import Resp, ScanClient
from .findings import Finding


@dataclass
class Ctx:
    base_url: str
    client: ScanClient
    options: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    home: Optional[Resp] = None                 # base URL, redirects on the same host followed
    not_found: Optional[Resp] = None            # a random path that should not exist
    pages: list = field(default_factory=list)   # HTML pages fetched (home + light crawl)
    waf_match: Optional[dict] = None            # this console's WAF record for the host, if any
    gateway_ips: list = field(default_factory=list)
    resolved_ips: list = field(default_factory=list)
    timeout: float = 10.0
    probes: dict = field(default_factory=dict)        # check id → [{request, response, note, url, status}]
    shot_requests: list = field(default_factory=list) # [(check id, caption, url)] for the screenshot step
    current_check: str = ""
    screenshots: list = field(default_factory=list)   # [{check, caption, url, png, note}]

    @property
    def parts(self):
        return urlsplit(self.base_url)

    @property
    def host(self) -> str:
        return (self.parts.hostname or "").lower()

    @property
    def scheme(self) -> str:
        return self.parts.scheme

    @property
    def port(self) -> int:
        return self.parts.port or (443 if self.scheme == "https" else 80)

    @property
    def is_https(self) -> bool:
        return self.scheme == "https"

    def probe(self, request: str, response: str, note: str = "", url: str = "", status=None, check: str = ""):
        """Record a non-HTTP exchange (TLS handshake, TCP connect, DNS answer) for the snapshot page."""
        self.probes.setdefault(check or self.current_check, []).append(
            {"request": request, "response": response, "note": note, "url": url, "status": status})

    def want_shot(self, caption: str, url: str, check: str = ""):
        """Ask the screenshot step for a picture of `url` as evidence on this check's page."""
        key = (check or self.current_check, url)
        if all((c, u) != key for c, _, u in self.shot_requests):
            self.shot_requests.append((check or self.current_check, caption, url))

    def add(self, f: Finding):
        if any(x.key == f.key for x in self.findings):
            return
        self.findings.append(f)
