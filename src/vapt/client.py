"""Rate-limited, read-only HTTP client used by every VAPT check.

Guarantees (enforced here, not left to the checks):
  * only GET, HEAD and OPTIONS can be sent;
  * only the authorised hostname is contacted — redirects are followed only while
    they stay on that hostname (any scheme/port), otherwise the 3xx is returned;
  * at most `rps` requests per second and `max_requests` per scan, and nothing
    after the scan deadline (BudgetExceeded is raised instead);
  * response bodies are read up to `max_body` bytes and the stream is closed.
Every exchange is kept (without bodies) so the engine can report what was sent.
"""
from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urljoin, urlsplit

import httpx

from .config import USER_AGENT

ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS"}
EVIDENCE_HEADERS_MAX = 30
CAPTURE_MAX_PER_CHECK = 64          # exchanges kept per check for the report's snapshot pages
CAPTURE_BODY_CHARS = 1200
SECRET_KEY_RE = re.compile(r"pass|pwd|secret|token|api_?key|private|salt|auth|credential|_key\b", re.I)


class BudgetExceeded(Exception):
    """Request cap or scan deadline reached."""


class OffTarget(Exception):
    """A check tried to contact a host other than the authorised one."""


@dataclass
class Resp:
    method: str
    url: str
    status: int = 0
    headers: httpx.Headers = field(default_factory=httpx.Headers)
    body: bytes = b""
    req_headers: dict = field(default_factory=dict)
    error: Optional[str] = None
    elapsed_ms: int = 0
    chain: list = field(default_factory=list)          # [(status, url)] of followed redirects
    http_version: str = "HTTP/1.1"

    @property
    def ok(self) -> bool:
        return self.error is None and self.status > 0

    @property
    def text(self) -> str:
        enc = "utf-8"
        ct = self.headers.get("content-type", "")
        if "charset=" in ct:
            enc = ct.split("charset=", 1)[1].split(";")[0].strip() or "utf-8"
        try:
            return self.body.decode(enc, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()

    @property
    def is_html(self) -> bool:
        if self.content_type in ("text/html", "application/xhtml+xml"):
            return True
        head = self.body[:512].lstrip().lower()
        return not self.content_type and (head.startswith(b"<!doctype html") or head.startswith(b"<html"))

    def header_list(self, name: str) -> list[str]:
        return self.headers.get_list(name)

    def request_text(self) -> str:
        u = urlsplit(self.url)
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        lines = [f"{self.method} {path} HTTP/1.1", f"Host: {u.netloc}"]
        for k, v in self.req_headers.items():
            if k.lower() in ("host", "accept-encoding", "connection"):
                continue
            lines.append(f"{k}: {v}")
        return "\n".join(lines)

    def response_text(self, body_excerpt: Optional[str] = None, max_body: int = 600,
                      only_headers: Optional[list[str]] = None, redact_cookies: bool = True) -> str:
        if not self.ok:
            return f"(no response: {self.error})"
        lines = [f"{self.http_version} {self.status} {httpx.codes.get_reason_phrase(self.status)}".rstrip()]
        n = 0
        for k, v in self.headers.multi_items():
            if only_headers is not None and k.lower() not in only_headers:
                continue
            if redact_cookies and k.lower() == "set-cookie":
                v = redact_set_cookie(v)
            lines.append(f"{k}: {v}")
            n += 1
            if n >= EVIDENCE_HEADERS_MAX:
                lines.append("…")
                break
        if body_excerpt is None and self.method != "HEAD" and max_body:
            body_excerpt = self.text[:max_body]
            if len(self.text) > max_body:
                body_excerpt += "\n…"
        if body_excerpt:
            lines += ["", body_excerpt]
        return "\n".join(lines)

    def evidence(self, note: str = "", **kw) -> dict:
        return {"request": self.request_text(), "response": self.response_text(**kw), "note": note}


def redact_text(text: str) -> str:
    """Hide values of secret-looking keys in captured bodies (KEY=value, key: value, JSON,
    define('DB_PASSWORD', '…')) so a report never carries a credential."""
    out = []
    for ln in (text or "").splitlines():
        m = re.match(r"^(\s*(?:export\s+)?[\"']?([A-Za-z_][\w.-]*)[\"']?\s*[=:]\s*)(.+)$", ln)
        if m and SECRET_KEY_RE.search(m.group(2)):
            ln = m.group(1) + "<redacted>"
        elif SECRET_KEY_RE.search(ln):
            ln = re.sub(r"(['\"])[^'\"]{1,}\1(\s*\)\s*;)", r"'<redacted>'\2", ln)
        out.append(ln)
    return "\n".join(out)


def redact_set_cookie(v: str) -> str:
    """name=value; attrs → name=<redacted>; attrs (cookie values never land in reports)."""
    first, sep, rest = v.partition(";")
    name, eq, _ = first.partition("=")
    return f"{name.strip()}=<redacted>{sep}{rest}" if eq else v


class ScanClient:
    def __init__(self, base_url: str, *, rps: int = 5, max_requests: int = 400,
                 deadline: Optional[float] = None, timeout: float = 10.0,
                 transport: Optional[httpx.AsyncBaseTransport] = None, max_body: int = 262144):
        self.base_url = base_url
        self.host = (urlsplit(base_url).hostname or "").lower()
        self.min_gap = 1.0 / max(1, rps)
        self.max_requests = max_requests
        self.deadline = deadline
        self.max_body = max_body
        self.count = 0
        self.log: list[dict] = []
        self.responses: list[Resp] = []
        self.captured: list[dict] = []           # exchanges of the check being run (begin_capture)
        self.capture_dropped = 0
        self._last = 0.0
        self._lock = asyncio.Lock()
        self._client = httpx.AsyncClient(
            verify=False,                      # certificate problems are reported by the TLS check
            follow_redirects=False, trust_env=False, timeout=timeout,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
            transport=transport,
        )

    async def aclose(self):
        await self._client.aclose()

    def begin_capture(self) -> None:
        self.captured, self.capture_dropped = [], 0

    def end_capture(self) -> list[dict]:
        out = list(self.captured)
        if self.capture_dropped:
            out.append({"request": f"… {self.capture_dropped} more request(s) not shown", "response": "",
                        "note": "truncated", "url": "", "status": None})
        self.captured, self.capture_dropped = [], 0
        return out

    def _capture(self, r: Resp) -> None:
        if len(self.captured) >= CAPTURE_MAX_PER_CHECK:
            self.capture_dropped += 1
            return
        body = None
        if r.ok and r.method != "HEAD" and r.body:
            ct = r.content_type
            textual = ct.startswith("text/") or ct in ("application/json", "application/xml", "application/javascript",
                                                        "application/x-www-form-urlencoded") or ct.endswith("+json") \
                or ct.endswith("+xml") or (not ct and r.is_html)
            if textual:
                body = redact_text(r.text[:CAPTURE_BODY_CHARS])
                if len(r.text) > CAPTURE_BODY_CHARS:
                    body += f"\n… [{len(r.body)} bytes, excerpt truncated]"
            else:
                body = f"<{len(r.body)} bytes of {ct or 'binary'}, starts with {r.body[:8]!r}>"
        self.captured.append({"request": r.request_text(), "response": r.response_text(body_excerpt=body, max_body=0),
                              "url": r.url, "status": r.status if r.ok else None, "ms": r.elapsed_ms,
                              "note": "" if r.ok else f"no response: {r.error}"})

    def remaining_s(self) -> float:
        return float("inf") if self.deadline is None else self.deadline - time.monotonic()

    def _check_host(self, url: str):
        h = (urlsplit(url).hostname or "").lower()
        if h != self.host:
            raise OffTarget(f"refusing to contact {h or url}: only {self.host} is authorised")

    async def pace(self):
        async with self._lock:
            if self.count >= self.max_requests:
                raise BudgetExceeded(f"request cap of {self.max_requests} reached")
            if self.remaining_s() <= 0:
                raise BudgetExceeded("scan duration cap reached")
            wait = self._last + self.min_gap - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            self._last = time.monotonic()
            self.count += 1

    async def request(self, method: str, url: str, *, headers: Optional[dict] = None,
                      follow: bool = False, max_hops: int = 5, max_body: Optional[int] = None) -> Resp:
        method = method.upper()
        if method not in ALLOWED_METHODS:
            raise ValueError(f"{method} is not allowed: the assessment is read-only")
        url = urljoin(self.base_url, url)
        chain: list = []
        for _ in range(max_hops + 1):
            r = await self._one(method, url, headers or {}, max_body or self.max_body)
            r.chain = list(chain)
            if not (follow and r.ok and r.status in (301, 302, 303, 307, 308) and r.headers.get("location")):
                return r
            nxt = urljoin(url, r.headers["location"])
            if (urlsplit(nxt).hostname or "").lower() != self.host:
                return r                       # leaves the authorised host: stop here
            chain.append((r.status, url))
            url = nxt
        return r

    async def _one(self, method: str, url: str, headers: dict, max_body: int) -> Resp:
        self._check_host(url)
        await self.pace()
        t0 = time.monotonic()
        sent = {"User-Agent": USER_AGENT, "Accept": "*/*", **headers}
        r = Resp(method=method, url=url, req_headers=sent)
        timeout = None
        if self.deadline is not None:
            timeout = max(1.0, min(self._client.timeout.read or 10.0, self.remaining_s()))
        try:
            req = self._client.build_request(method, url, headers=headers,
                                             timeout=timeout if timeout else httpx.USE_CLIENT_DEFAULT)
            resp = await self._client.send(req, stream=True)
            try:
                r.status = resp.status_code
                r.headers = resp.headers
                r.http_version = resp.http_version or "HTTP/1.1"
                buf = bytearray()
                if method != "HEAD":
                    async for chunk in resp.aiter_bytes():
                        buf += chunk
                        if len(buf) >= max_body:
                            break
                r.body = bytes(buf[:max_body])
            finally:
                await resp.aclose()
        except httpx.HTTPError as e:
            r.error = f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
        except (OSError, ValueError) as e:     # ssl errors, bad URLs
            r.error = f"{type(e).__name__}: {e}"
        r.elapsed_ms = int((time.monotonic() - t0) * 1000)
        self.log.append({"method": method, "url": url, "status": r.status, "error": r.error,
                         "ms": r.elapsed_ms})
        self._capture(r)
        if r.ok:   # headers only: cookies are collected from every response, bodies are not kept
            self.responses.append(Resp(method=method, url=url, status=r.status, headers=r.headers,
                                       req_headers=sent, http_version=r.http_version))
        return r
