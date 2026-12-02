"""
utils/rate_limit.py — small in-process sliding-window limiter.

Good enough for a single API instance (which is how Sentinel is deployed
today). If the API is ever scaled horizontally, swap the store for Redis —
the interface stays the same.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request


class SlidingWindowLimiter:
    def __init__(self, max_attempts: int, window_seconds: int):
        self.max_attempts = max_attempts
        self.window = window_seconds
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, q: deque, now: float):
        while q and now - q[0] > self.window:
            q.popleft()

    def check(self, key: str) -> tuple[bool, int]:
        """Returns (allowed, retry_after_seconds)."""
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            self._prune(q, now)
            if len(q) >= self.max_attempts:
                return False, int(self.window - (now - q[0])) + 1
            return True, 0

    def hit(self, key: str):
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            self._prune(q, now)
            q.append(now)
            # keep memory bounded
            if len(self._hits) > 50_000:
                for k in list(self._hits)[:10_000]:
                    self._hits.pop(k, None)

    def reset(self, key: str):
        with self._lock:
            self._hits.pop(key, None)


def client_ip(request: Request) -> str:
    # Respect the first X-Forwarded-For hop when behind a reverse proxy.
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def enforce(limiter: SlidingWindowLimiter, key: str):
    allowed, retry_after = limiter.check(key)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Too many attempts. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )
