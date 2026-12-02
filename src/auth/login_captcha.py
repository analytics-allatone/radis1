"""CAPTCHA on the RADIS console login (v9.6.3).

Modes (Administration → Settings → Sign-in CAPTCHA, admins only):
    off              never asked (the default; existing installations do not change)
    always           every sign-in needs a solved CAPTCHA
    after_failures   asked once an address has had N failed sign-ins in 15 minutes (default 3)

The CAPTCHA is the built-in RADIS picture (utils/glx_captcha.py, the same one the WAF
gateways show) or Cloudflare Turnstile / hCaptcha / reCAPTCHA v2 with the installation's own
keys. The built-in challenge is stateless: the login page gets a picture and a signed token,
and sends token + answer with the password. A solved picture works once.

    settings_view(db)                      what the admin page shows (no secret, only whether one is stored)
    save(db, body, user)                   validate + store
    challenge(db, ip)                      what the login page needs: {required, provider, site_key, picture, token}
    check(db, ip, token, answer, response) None when the sign-in may go on, otherwise the message for the user
    failed(ip) / succeeded(ip)             the per-address failure count behind after_failures
"""
from __future__ import annotations

import hashlib
import hmac
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Optional

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from models.auth_settings_model import AuthSettings
from utils import glx_captcha as C
from utils.crypto import decrypt, encrypt

MODES = ("off", "always", "after_failures")
WINDOW = 900                                 # seconds a failed sign-in counts
VERIFY = {"fn": C.verify_provider}           # tests replace the provider call
_fails: dict[str, deque] = {}
_lock = threading.Lock()
_used = C.Used()


def _secret() -> str:
    from core.settings import settings
    return hmac.new(str(settings.jwt_secret_key).encode(), b"glx-captcha-console-login", hashlib.sha256).hexdigest()[:40]


async def _row(db: AsyncSession) -> AuthSettings:
    r = await db.get(AuthSettings, 1)
    if r is None:
        r = AuthSettings(id=1, captcha_mode="off", captcha_after=3, captcha_provider="builtin")
        db.add(r)
        await db.commit()
        await db.refresh(r)
    return r


def _view(r: AuthSettings) -> dict:
    return {"mode": r.captcha_mode, "after": r.captcha_after, "provider": r.captcha_provider, "site_key": r.captcha_site_key or "",
            "has_secret": bool(r.captcha_secret_enc), "updated_by": r.updated_by,
            "updated_at": r.updated_at.isoformat() if r.updated_at else None,
            "providers": [{"id": p, "name": C.PROVIDER_NAMES[p]} for p in C.PROVIDERS], "modes": list(MODES), "window_minutes": WINDOW // 60}


async def settings_view(db: AsyncSession) -> dict:
    return _view(await _row(db))


async def save(db: AsyncSession, mode: str, after: int, provider: str, site_key: Optional[str], secret: Optional[str], user: Optional[str]) -> dict:
    if mode not in MODES:
        raise HTTPException(400, f"mode must be one of {', '.join(MODES)}")
    if provider not in C.PROVIDERS:
        raise HTTPException(400, f"provider must be one of {', '.join(C.PROVIDERS)}")
    if not (1 <= int(after) <= 20):
        raise HTTPException(400, "the number of failed sign-ins must be between 1 and 20")
    r = await _row(db)
    key = (site_key or "").strip()
    enc = r.captcha_secret_enc if provider == r.captcha_provider else None      # a secret belongs to its provider
    if (secret or "").strip():
        enc = encrypt(secret.strip())
    if provider != "builtin" and mode != "off":
        if not key:
            raise HTTPException(400, f"{C.PROVIDER_NAMES[provider]} needs its site key")
        if not enc:
            raise HTTPException(400, f"{C.PROVIDER_NAMES[provider]} needs its secret key")
    r.captcha_mode, r.captcha_after, r.captcha_provider = mode, int(after), provider
    r.captcha_site_key = key[:200] or None
    r.captcha_secret_enc = enc if provider != "builtin" else None
    r.updated_by, r.updated_at = user, datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(r)
    return _view(r)


# -- failed sign-ins per address ---------------------------------------------------------------
def failures(ip: str, now: Optional[float] = None) -> int:
    t = now if now is not None else time.time()
    with _lock:
        q = _fails.get(ip)
        if not q:
            return 0
        while q and q[0] < t - WINDOW:
            q.popleft()
        if not q:
            _fails.pop(ip, None)
            return 0
        return len(q)


def failed(ip: str, now: Optional[float] = None) -> None:
    t = now if now is not None else time.time()
    with _lock:
        if len(_fails) > 50_000:                       # a flood of addresses: start over rather than grow
            _fails.clear()
        _fails.setdefault(ip, deque(maxlen=100)).append(t)


def succeeded(ip: str) -> None:
    with _lock:
        _fails.pop(ip, None)


def _needed(r: AuthSettings, ip: str) -> bool:
    if r.captcha_mode == "always":
        return True
    if r.captcha_mode == "after_failures":
        return failures(ip) >= int(r.captcha_after or 3)
    return False


async def challenge(db: AsyncSession, ip: str) -> dict:
    """What the login page shows for this address right now."""
    r = await _row(db)
    if not _needed(r, ip):
        return {"required": False}
    if r.captcha_provider == "builtin":
        code = C.new_code()
        return {"required": True, "provider": "builtin", "picture": C.data_uri(C.svg(code)), "token": C.make_token(_secret(), code, ip),
                "length": C.LENGTH}
    script, cls, field = C.WIDGET[r.captcha_provider]
    return {"required": True, "provider": r.captcha_provider, "site_key": r.captcha_site_key or "", "script": script, "widget_class": cls,
            "field": field}


async def check(db: AsyncSession, ip: str, token: Optional[str], answer: Optional[str], response: Optional[str]) -> Optional[str]:
    """None = go on with the sign-in; a string = refuse with this message (HTTP 428)."""
    r = await _row(db)
    if not _needed(r, ip):
        return None
    if r.captcha_provider == "builtin":
        if not token or not answer:
            return "Type the characters from the picture to sign in."
        ok, why, nonce = C.check_token(_secret(), token, answer, ip)
        if ok and not _used.take(nonce):
            ok, why = False, "used"
        if ok:
            return None
        return {"expired": "That picture expired. Type the characters from the new one.",
                "used": "That picture was already used. Type the characters from the new one."}.get(
                    why, "Those were not the characters in the picture. Try the new one.")
    try:
        secret = decrypt(r.captcha_secret_enc)
    except RuntimeError:
        secret = None
    if not secret:                                     # misconfigured: do not lock everybody out of the console
        return None
    ok, why = VERIFY["fn"](r.captcha_provider, secret, response or "", ip)
    if ok:
        return None
    if "could not be reached" in why:
        # the provider is down or unreachable from this server: a CAPTCHA that cannot be checked must not
        # lock every user out of the console; the password, the rate limit and 2FA still apply
        return None
    return "Complete the CAPTCHA to sign in."
