"""Server-side execution of an upload plan (RADIS self-backup): the same signed URLs and byte
ranges an agent would get, sent from this process with httpx - streaming, Content-MD5 where the
provider checks it, 3 tries per part (network errors, 5xx, 408, 429), parallel parts."""
from __future__ import annotations

import asyncio
import base64
import hashlib
from typing import Callable, Optional

import httpx

TRIES = 3


def part_md5(path: str, offset: int, length: int) -> str:
    h = hashlib.md5()   # noqa: S324 — the providers' integrity header
    with open(path, "rb") as fh:
        fh.seek(offset)
        left = length
        while left > 0:
            b = fh.read(min(left, 1024 * 1024))
            if not b:
                break
            h.update(b)
            left -= len(b)
    return base64.b64encode(h.digest()).decode()


async def _stream(path: str, offset: int, length: int, progress: Callable[[int], None]):
    with open(path, "rb") as fh:
        fh.seek(offset)
        left = length
        while left > 0:
            b = fh.read(min(left, 1024 * 1024))
            if not b:
                break
            left -= len(b)
            progress(len(b))
            yield b


async def upload_parts(path: str, parts: list[dict], *, md5: bool, threads: int = 2, transport=None,
                       progress: Optional[Callable[[int], None]] = None, sleep=asyncio.sleep) -> dict:
    """parts: [{n, offset, length, method, url, headers}] -> {n: {ok, etag, status, error, attempts}}."""
    sem = asyncio.Semaphore(max(1, min(int(threads), 8)))
    out: dict = {}
    prog = progress or (lambda k: None)
    async with httpx.AsyncClient(transport=transport, timeout=httpx.Timeout(600.0, connect=20.0)) as http:
        async def one(p: dict):
            async with sem:
                n, off, ln = int(p["n"]), int(p.get("offset") or 0), int(p.get("length") or 0)
                h = {k: str(v) for k, v in (p.get("headers") or {}).items()}
                h["content-length"] = str(ln)
                if md5:
                    h["content-md5"] = part_md5(path, off, ln)
                res = {"ok": False, "etag": None, "status": None, "error": None, "attempts": 0}
                for attempt in range(1, TRIES + 1):
                    res["attempts"] = attempt
                    sent = [0]

                    def cb(k, sent=sent):
                        sent[0] += k
                        prog(k)
                    try:
                        r = await http.request(p.get("method") or "PUT", p["url"], headers=h, content=_stream(path, off, ln, cb))
                        res["status"] = r.status_code
                        if 200 <= r.status_code < 300:
                            res.update(ok=True, etag=r.headers.get("etag"), error=None)
                            break
                        res["error"] = f"HTTP {r.status_code}: {(r.text or '')[:300]}"
                        retry = r.status_code >= 500 or r.status_code in (408, 429)
                    except httpx.TransportError as e:
                        res["error"] = f"{e.__class__.__name__}: {e}"[:300]
                        retry = True
                    prog(-sent[0])
                    if not retry or attempt == TRIES:
                        break
                    await sleep(2 ** attempt)
                out[n] = res
        await asyncio.gather(*(one(p) for p in parts))
    return out
