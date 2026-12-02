"""Real screenshots of target pages with headless Chromium — evidence for the report.

Order of preference at runtime:
  1. the Python `playwright` package with its Chromium (pip install playwright && playwright
     install --with-deps chromium) — requests to any host other than the target are blocked;
  2. a Chromium binary (VAPT_CHROMIUM_PATH, or chromium / chromium-browser / google-chrome on
     PATH) run with --headless --screenshot and a host-resolver rule that resolves only the
     target host;
  3. none: the report keeps the text snapshot and says screenshots were unavailable.

Nothing is ever uploaded or typed; the browser only loads the URL as a visitor would.
Certificate errors are ignored on purpose (the TLS check reports them). Each image is
bounded (viewport 1280×800, PNG, shrunk until ≤ VAPT_SCREENSHOT_MAX_KB).
"""
from __future__ import annotations

import asyncio
import io
import os
import shutil
import tempfile
from typing import Optional
from urllib.parse import urlsplit

VIEWPORT = (1280, 800)
MAX_SHOTS = 8


def _max_kb() -> int:
    try:
        return max(100, int(os.getenv("VAPT_SCREENSHOT_MAX_KB", "600")))
    except ValueError:
        return 600


def enabled() -> bool:
    return (os.getenv("VAPT_SCREENSHOTS", "auto") or "auto").strip().lower() not in ("0", "false", "off", "no")


def chromium_binary() -> Optional[str]:
    p = (os.getenv("VAPT_CHROMIUM_PATH") or "").strip()
    if p and os.path.isfile(p):
        return p
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome"):
        f = shutil.which(name)
        if f:
            return f
    return None


def backend() -> tuple[str, str]:
    """('playwright' | 'chromium' | 'none', human note)."""
    if not enabled():
        return "none", "screenshots disabled (VAPT_SCREENSHOTS=false)"
    try:
        import playwright.async_api  # noqa: F401
        return "playwright", "headless Chromium via Playwright"
    except ImportError:
        pass
    b = chromium_binary()
    if b:
        return "chromium", f"headless Chromium ({b})"
    return "none", ("no headless browser on this server: install the Python package 'playwright' and run "
                    "'playwright install --with-deps chromium', or set VAPT_CHROMIUM_PATH")


def shrink(png: bytes) -> tuple[bytes, int, int]:
    """Keep the PNG under the size bound by scaling it down; returns (png, width, height)."""
    from PIL import Image
    im = Image.open(io.BytesIO(png))
    im.load()
    w, h = im.size
    limit = _max_kb() * 1024
    out = png
    while len(out) > limit and w > 320:
        w, h = int(w * 0.75), int(h * 0.75)
        im = im.resize((w, h))
        b = io.BytesIO()
        im.convert("RGB").save(b, "PNG", optimize=True)
        out = b.getvalue()
    return out, w, h


def _blocked_page(url: str, host: str) -> str:
    from html import escape
    return ("<html><body style='font-family:sans-serif;padding:40px;background:#fff6e5'>"
            "<h2 style='color:#8f1d1d'>Navigation blocked by RADIS VAPT</h2>"
            f"<p>The browser was sent to <code>{escape(url)}</code>.</p>"
            f"<p>Only <b>{escape(host)}</b> may be contacted during an assessment, so this placeholder is shown "
            "instead of the external page.</p></body></html>")


async def _via_playwright(urls: list[str], host: str, timeout_s: float) -> dict[str, tuple[Optional[bytes], str]]:
    from playwright.async_api import async_playwright
    out: dict[str, tuple[Optional[bytes], str]] = {}
    async with async_playwright() as pw:
        # no system proxy, and DNS answers only for the target host: the browser cannot even
        # resolve a third-party name, whatever a page or a redirect asks for
        browser = await pw.chromium.launch(args=["--disable-gpu", "--no-proxy-server",
                                                 f"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE {host}"])
        try:
            ctx = await browser.new_context(viewport={"width": VIEWPORT[0], "height": VIEWPORT[1]},
                                            ignore_https_errors=True, java_script_enabled=True,
                                            user_agent="GuardLynx-VAPT/8.8 screenshot (+authorised baseline assessment)")

            async def gate(route):
                h = (urlsplit(route.request.url).hostname or "").lower()
                if h == host:
                    await route.continue_()
                else:
                    await route.abort("blockedbyclient")     # never contact third parties
            await ctx.route("**/*", gate)
            for u in urls:
                page = await ctx.new_page()
                off_target: list[str] = []
                page.on("request", lambda rq: off_target.append(rq.url) if rq.is_navigation_request()
                        and (urlsplit(rq.url).hostname or "").lower() != host else None)
                try:
                    try:
                        await page.goto(u, wait_until="load", timeout=int(timeout_s * 1000))
                    except Exception as e:  # noqa: BLE001 — blocked redirect / error page is still evidence
                        landed = off_target[-1] if off_target else page.url
                        if (urlsplit(landed).hostname or "").lower() not in (host, ""):
                            await page.wait_for_timeout(500)       # let the error navigation settle
                            await page.close()
                            page = await ctx.new_page()
                            await page.set_content(_blocked_page(landed, host), wait_until="load")
                            note = f"the browser was redirected to {landed}; navigation off the target is blocked, " \
                                   "so a RADIS placeholder is shown"
                        else:
                            note = f"page load ended with {type(e).__name__}; captured what the browser shows"
                    else:
                        note = ""
                    await page.wait_for_timeout(300)
                    png = await page.screenshot(type="png", full_page=False)
                    out[u] = (png, note)
                except Exception as e:  # noqa: BLE001
                    out[u] = (None, f"screenshot failed: {type(e).__name__}: {e}"[:300])
                finally:
                    await page.close()
        finally:
            await browser.close()
    return out


async def _via_chromium(urls: list[str], host: str, timeout_s: float, binary: str) -> dict[str, tuple[Optional[bytes], str]]:
    out: dict[str, tuple[Optional[bytes], str]] = {}
    for u in urls:
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "shot.png")
            args = [binary, "--headless=new", "--disable-gpu", "--no-sandbox", "--hide-scrollbars", "--no-proxy-server",
                    "--ignore-certificate-errors", f"--window-size={VIEWPORT[0]},{VIEWPORT[1]}",
                    f"--user-data-dir={os.path.join(d, 'profile')}", f"--screenshot={target}",
                    f"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE {host}",
                    f"--timeout={int(timeout_s * 1000)}", u]
            try:
                proc = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.DEVNULL,
                                                            stderr=asyncio.subprocess.DEVNULL)
                try:
                    await asyncio.wait_for(proc.wait(), timeout_s + 10)
                except asyncio.TimeoutError:
                    proc.kill()
                    out[u] = (None, "screenshot timed out")
                    continue
                if os.path.isfile(target):
                    out[u] = (open(target, "rb").read(), "")
                else:
                    out[u] = (None, "Chromium produced no image")
            except OSError as e:
                out[u] = (None, f"could not run Chromium: {e}")
    return out


async def capture(urls: list[str], host: str, timeout_s: float = 15.0) -> tuple[dict, str, str]:
    """→ ({url: (png bytes or None, note)}, backend, backend note). Only `host` may be contacted."""
    kind, note = backend()
    urls = [u for u in urls if (urlsplit(u).hostname or "").lower() == host][:MAX_SHOTS]
    if kind == "none" or not urls:
        return {u: (None, note) for u in urls}, kind, note
    try:
        if kind == "playwright":
            res = await _via_playwright(urls, host, timeout_s)
        else:
            res = await _via_chromium(urls, host, timeout_s, chromium_binary())
    except Exception as e:  # noqa: BLE001 — browser missing/broken: keep the text snapshot
        return {u: (None, f"screenshots unavailable: {type(e).__name__}: {e}"[:300]) for u in urls}, kind, note
    out = {}
    for u, (png, n) in res.items():
        if png:
            try:
                png, w, h = shrink(png)
                out[u] = (png, n)
            except Exception as e:  # noqa: BLE001
                out[u] = (None, f"image could not be processed: {e}")
        else:
            out[u] = (None, n)
    return out, kind, note
