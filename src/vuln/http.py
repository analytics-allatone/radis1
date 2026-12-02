"""Shared HTTP plumbing for the vulnerability sources (v9.3).

Every client takes an optional `httpx.AsyncClient` (tests pass one built on
httpx.MockTransport) and raises SourceError with a reason the console can show:

  offline   the host could not be reached (DNS, connect, TLS, timeout) — the server
            has no internet or a proxy blocks it; the status keeps "unreachable since"
  quota     HTTP 429 (or NVD's 403 rate-limit answer): the limiter backs off for
            Retry-After (or 30 s / 60 s) and the caller tries again on a later pass
  status    any other non-2xx answer (body excerpt included, never secrets)

The outbound proxy of the host is honoured (httpx reads HTTPS_PROXY / NO_PROXY).
"""
from __future__ import annotations

import asyncio
import time
from collections import deque
from typing import Optional

import httpx

UA = "GuardLynx-Vulnerabilities/9.3 (+server-side vulnerability matching)"
TIMEOUT = httpx.Timeout(30.0, connect=10.0)


class SourceError(Exception):
    def __init__(self, source: str, msg: str, status: Optional[int] = None, quota: bool = False,
                 offline: bool = False, retry_after: float = 0.0):
        super().__init__(msg)
        self.source, self.status, self.quota, self.offline, self.retry_after = source, status, quota, offline, retry_after

    def as_dict(self) -> dict:
        return {"source": self.source, "error": str(self), "status": self.status, "quota": self.quota, "offline": self.offline}


class WindowLimiter:
    """At most `limit` calls per rolling `window` seconds (NVD: 5 / 30 s without a key, 50 / 30 s with one),
    plus a backoff deadline after a 429."""

    def __init__(self, limit: int, window: float):
        self.limit, self.window = max(1, int(limit)), float(window)
        self._calls: deque = deque()
        self.blocked_until = 0.0

    def wait_seconds(self, now: Optional[float] = None) -> float:
        now = time.monotonic() if now is None else now
        while self._calls and now - self._calls[0] >= self.window:
            self._calls.popleft()
        waits = [self.blocked_until - now]
        if len(self._calls) >= self.limit:
            waits.append(self.window - (now - self._calls[0]))
        return max(0.0, max(waits))

    def record(self, now: Optional[float] = None):
        self._calls.append(time.monotonic() if now is None else now)

    def backoff(self, seconds: float, now: Optional[float] = None):
        now = time.monotonic() if now is None else now
        self.blocked_until = max(self.blocked_until, now + seconds)

    async def acquire(self, max_wait: float = 65.0, source: str = "source"):
        w = self.wait_seconds()
        if w > max_wait:
            raise SourceError(source, f"rate limit: next call allowed in {int(w)} s", quota=True, retry_after=w)
        if w > 0:
            await asyncio.sleep(w)
        self.record()


def _retry_after(r: httpx.Response, default: float) -> float:
    ra = r.headers.get("Retry-After")
    try:
        return min(max(float(ra), 1.0), 3600.0) if ra else default
    except ValueError:
        return default


async def request(source: str, client: Optional[httpx.AsyncClient], method: str, url: str, *,
                  limiter: Optional[WindowLimiter] = None, retries: int = 2, quota_statuses: tuple = (429,),
                  quota_default: float = 60.0, **kw) -> httpx.Response:
    """One request with limiter, retries on 5xx / transient network errors, quota and offline handling."""
    own = client is None
    c = client or httpx.AsyncClient(timeout=TIMEOUT, headers={"User-Agent": UA}, follow_redirects=True)
    try:
        attempt = 0
        while True:
            if limiter is not None:
                await limiter.acquire(source=source)
            try:
                r = await c.request(method, url, **kw)
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ProxyError) as e:
                raise SourceError(source, f"{source} unreachable: {e.__class__.__name__}: {str(e)[:160]}", offline=True) from e
            except (httpx.ReadTimeout, httpx.RemoteProtocolError, httpx.ReadError, httpx.WriteError) as e:
                if attempt < retries:
                    attempt += 1
                    await asyncio.sleep(min(2 ** attempt, 8))
                    continue
                raise SourceError(source, f"{source}: {e.__class__.__name__}: {str(e)[:160]}", offline=isinstance(e, httpx.ReadTimeout)) from e
            if r.status_code in quota_statuses:
                delay = _retry_after(r, quota_default)
                if limiter is not None:
                    limiter.backoff(delay)
                raise SourceError(source, f"{source} rate limit (HTTP {r.status_code}) — backing off {int(delay)} s",
                                  status=r.status_code, quota=True, retry_after=delay)
            if r.status_code >= 500 and attempt < retries:
                attempt += 1
                await asyncio.sleep(min(2 ** attempt, 8))
                continue
            return r
    finally:
        if own:
            await c.aclose()


def check(source: str, r: httpx.Response, ok: tuple = (200,)) -> httpx.Response:
    if r.status_code not in ok:
        body = (r.text or "")[:200].replace("\n", " ")
        raise SourceError(source, f"{source} answered HTTP {r.status_code}: {body}", status=r.status_code)
    return r
