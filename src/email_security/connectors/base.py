"""Shared bits for the API connectors."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Optional

import httpx


class ConnectorError(Exception):
    """A connector call failed in a way worth showing the admin (auth, permission, quota…)."""


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def parse_dt(v) -> Optional[datetime]:
    if not v:
        return None
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


async def request(client: httpx.AsyncClient, method: str, url: str, *, retries: int = 3, **kw) -> httpx.Response:
    """HTTP with throttling back-off (429 / 503 + Retry-After, capped at 30 s)."""
    last: Optional[httpx.Response] = None
    for attempt in range(retries):
        try:
            r = await client.request(method, url, **kw)
        except httpx.TransportError as e:
            if attempt == retries - 1:
                raise ConnectorError(f"cannot reach {httpx.URL(url).host}: {e.__class__.__name__}") from e
            await asyncio.sleep(1 + attempt)
            continue
        if r.status_code in (429, 503, 504) and attempt < retries - 1:
            try:
                wait = min(30.0, float(r.headers.get("Retry-After", 2 + 2 * attempt)))
            except ValueError:
                wait = 2.0
            await asyncio.sleep(wait)
            last = r
            continue
        return r
    return last  # type: ignore[return-value]


def error_text(r: httpx.Response) -> str:
    try:
        j = r.json()
    except ValueError:
        return f"HTTP {r.status_code}: {r.text[:200]}"
    err = j.get("error") if isinstance(j, dict) else None
    if isinstance(err, dict):
        return f"HTTP {r.status_code}: {err.get('code') or err.get('status') or ''} {err.get('message') or ''}".strip()
    if isinstance(err, str):
        return f"HTTP {r.status_code}: {err} {j.get('error_description', '')}".strip()
    return f"HTTP {r.status_code}"
