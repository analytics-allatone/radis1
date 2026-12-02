"""Test helpers: canned responses and a ScanClient on httpx.MockTransport."""
import asyncio
import os
import sys
import time

import httpx

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from vapt.client import Resp, ScanClient  # noqa: E402
from vapt.context import Ctx  # noqa: E402


def run(coro):
    return asyncio.run(coro)


def resp(status=200, headers=None, body="", url="https://app.example.in/", method="GET") -> Resp:
    h = httpx.Headers(headers or [])
    b = body.encode() if isinstance(body, str) else body
    return Resp(method=method, url=url, status=status, headers=h, body=b)


def ctx_for(handler, base="https://app.example.in/", options=None, max_requests=400) -> Ctx:
    """Ctx whose client answers through `handler(request) -> httpx.Response` (no network)."""
    c = ScanClient(base, rps=1000, max_requests=max_requests, deadline=time.monotonic() + 60,
                   transport=httpx.MockTransport(handler), timeout=5)
    return Ctx(base_url=base, client=c, options=options or {}, timeout=2.0)


HTML = {"content-type": "text/html; charset=utf-8"}
