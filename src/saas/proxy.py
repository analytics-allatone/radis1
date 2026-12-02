"""v9.17.0 - SaaS mode: one address for everybody. This middleware decides, per request, whether it is for the
operator's own RADIS (this process) or for a customer's RADIS (a process on a loopback port), and passes it on.

How a request finds its RADIS
  1. /t/<company>/...            the address a customer's agents and gateways are given. The prefix is removed.
  2. /api/v1/saas/...            always this server (sign-up, onboarding, trial, the operator's accounts page).
  3. POST /api/v1/auth/* with an e-mail in the body (sign in, forgot password): a user of this server -> here;
     otherwise the customer whose RADIS has that user -> there, and the cookie radis_acct remembers the company.
  4. /api/... with the cookie radis_acct, unless the request carries a token THIS server issued (the operator's
     own staff are never sent to a customer by a stale cookie).
  5. everything else: this server (the console's files are the same for everybody).

The cookie is a routing hint, not a credential: a customer's RADIS checks every request against its own key, and a
token of one customer is refused by every other RADIS.
"""
import json
import re
import time
from typing import Optional
from urllib.parse import unquote

import httpx

from core.settings import settings
from saas import runtime as R
from utils.rate_limit import SlidingWindowLimiter

COOKIE = "radis_acct"
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
HOP = {b"connection", b"keep-alive", b"proxy-authenticate", b"proxy-authorization", b"te", b"trailers", b"transfer-encoding",
       b"upgrade", b"host", b"content-length", b"x-forwarded-for", b"x-forwarded-proto", b"x-forwarded-host", b"x-forwarded-prefix",
       b"x-real-ip", b"forwarded"}
BODY_PEEK = 64 * 1024
_lookups = SlidingWindowLimiter(20, 300)        # per address: sign-in attempts for unknown or stopped accounts
_client: Optional[httpx.AsyncClient] = None
_email_cache: dict[str, tuple[float, Optional[str]]] = {}      # e-mail -> (time, slug or None)
EMAIL_TTL = 60.0


def client() -> httpx.AsyncClient:
    global _client
    if _client is None:
        _client = httpx.AsyncClient(timeout=httpx.Timeout(connect=5.0, read=600.0, write=600.0, pool=10.0),
                                    limits=httpx.Limits(max_connections=200, max_keepalive_connections=40), follow_redirects=False)
    return _client


def _header(scope, name: bytes) -> Optional[str]:
    for k, v in scope.get("headers") or []:
        if k == name:
            return v.decode("latin-1")
    return None


def cookie_slug(scope) -> Optional[str]:
    raw = _header(scope, b"cookie") or ""
    for part in raw.split(";"):
        k, _, v = part.strip().partition("=")
        if k == COOKIE:
            v = unquote(v)
            return v if SLUG_RE.match(v) else None
    return None


def _signed_here(token) -> bool:
    if not isinstance(token, str) or token.count(".") != 2:
        return False
    try:
        import jwt
        jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])
        return True
    except Exception:  # noqa: BLE001
        return False


def local_token(scope) -> bool:
    """True when the bearer token was issued by THIS server."""
    auth = _header(scope, b"authorization") or ""
    return auth.lower().startswith("bearer ") and _signed_here(auth[7:].strip())


async def slug_for_email(email: str) -> tuple[str, Optional[str]]:
    """('local', None) for a user of this server, ('tenant', slug), ('closed', slug) for a customer whose RADIS is not
    running, or ('none', None)."""
    from sqlalchemy import func, select
    from db.db import get_async_session
    from models.saas_model import SaasAccounts
    from models.user_model import Users
    email = (email or "").strip().lower()
    if not email:
        return "none", None
    async with get_async_session() as db:
        if (await db.execute(select(Users.id).where(func.lower(Users.email) == email))).first():
            return "local", None
        acct = (await db.execute(select(SaasAccounts).where(SaasAccounts.email == email))).scalars().first()
    if acct is not None and acct.status in ("pending_verify", "onboarding", "provisioning", "failed"):
        return "setup", acct.slug
    if acct is not None and acct.status == "ended":
        return "closed", acct.slug
    if acct is not None and acct.slug in R.ROUTES and acct.status in ("suspended", "ended"):
        return "closed", acct.slug
    if acct is not None and acct.slug in R.ROUTES:
        return "tenant", acct.slug
    hit = _email_cache.get(email)
    if hit and time.time() - hit[0] < EMAIL_TTL:
        return ("tenant", hit[1]) if hit[1] else ("none", None)
    found = None
    for slug, r in list(R.ROUTES.items()):                  # a user the customer added inside its own RADIS
        if r["status"] not in ("trial", "confirmed", "active"):
            continue
        if not r.get("db"):
            continue
        eng = R.tenant_engine(r["db"])
        try:
            async with eng.connect() as conn:
                if (await conn.execute(select(Users.id).where(func.lower(Users.email) == email))).first():
                    found = slug
                    break
        except Exception:  # noqa: BLE001
            continue
        finally:
            await eng.dispose()
    _email_cache[email] = (time.time(), found)
    return ("tenant", found) if found else ("none", None)


async def _json(send, status: int, detail: str, extra_headers: Optional[list] = None) -> None:
    body = json.dumps({"detail": detail}).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())] + (extra_headers or [])})
    await send({"type": "http.response.body", "body": body})


def _set_cookie(slug: Optional[str]) -> tuple[bytes, bytes]:
    if slug:
        return b"set-cookie", f"{COOKIE}={slug}; Path=/; Max-Age=2592000; SameSite=Lax".encode()
    return b"set-cookie", f"{COOKIE}=; Path=/; Max-Age=0; SameSite=Lax".encode()


RESET_PATHS = ("/api/v1/forgot-password", "/api/v1/verify-code", "/api/v1/reset-password")


class SaasProxy:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not settings.is_saas:
            return await self.app(scope, receive, send)
        path = scope.get("path") or "/"
        method = scope.get("method", "GET").upper()

        # 1. /t/<company>/...
        if path.startswith("/t/"):
            slug, _, rest = path[3:].partition("/")
            if not SLUG_RE.match(slug) or slug not in R.ROUTES:
                return await _json(send, 404, "No RADIS with this address.")
            return await self.forward(scope, receive, send, slug, "/" + rest)

        # 2. always here
        if path.startswith("/api/v1/saas") or not path.startswith("/api/"):
            return await self.app(scope, receive, send)

        # 3. requests without a token that carry the e-mail (sign in, forgot password) or a token of their own in the
        #    body (refresh, the 2FA step)
        if method == "POST" and not _header(scope, b"authorization") and "json" in (_header(scope, b"content-type") or "") \
                and int(_header(scope, b"content-length") or 0) <= BODY_PEEK:
            body, receive = await _peek(receive)
            try:
                d = json.loads(body.decode("utf-8")) if body else None
            except Exception:  # noqa: BLE001
                d = None
            d = d if isinstance(d, dict) else {}
            email = d.get("email")
            if isinstance(email, str) and email:
                ip = (scope.get("client") or ("?", 0))[0]
                okay, wait = _lookups.check(ip)
                if not okay:
                    return await _json(send, 429, f"Too many attempts. Try again in {wait} seconds.", [(b"retry-after", str(wait).encode())])
                kind, slug = await slug_for_email(email)
                if kind == "local":
                    return await self.app(scope, receive, _with_header(send, _set_cookie(None)))
                if kind == "tenant":
                    return await self.forward(scope, receive, send, slug, path, extra=[_set_cookie(slug)])
                if kind in ("closed", "none", "setup"):
                    _lookups.hit(ip)
                if kind == "setup" and path in RESET_PATHS:
                    # v9.25.1: a trial account that has no RADIS yet resets its trial password on this server
                    return await self.app(scope, receive, send)
                if kind == "setup":
                    # no RADIS yet: the sign-in page sends this address on to the trial set-up pages
                    body2 = json.dumps({"detail": "Your RADIS is not created yet. Continue setting up your trial.", "trial_setup": True}).encode()
                    await send({"type": "http.response.start", "status": 409,
                                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body2)).encode())]})
                    return await send({"type": "http.response.body", "body": body2})
                if kind == "closed":
                    r = R.ROUTES.get(slug) or {}
                    return await _json(send, 403, f"The RADIS of {r.get('company') or 'this company'} is not running: the trial has ended or the "
                                                  f"account is suspended. Please contact {settings.saas_operator_name}.", [_set_cookie(None)])
                return await self.app(scope, receive, send)
            if any(_signed_here(d.get(k)) for k in ("refresh_token", "challenge_token", "token")):
                return await self.app(scope, receive, send)

        # 4. the cookie, unless the token is this server's own
        slug = cookie_slug(scope)
        if slug and slug in R.ROUTES and not local_token(scope):
            return await self.forward(scope, receive, send, slug, path)
        return await self.app(scope, receive, send)

    async def forward(self, scope, receive, send, slug: str, path: str, extra: Optional[list] = None):
        r = R.ROUTES.get(slug)
        if not r or r["status"] not in ("trial", "confirmed", "active", "provisioning"):
            why = "its trial has ended or the account is suspended" if r else "it does not exist"
            return await _json(send, 403 if r else 404, f"This RADIS is not running: {why}. Please contact {settings.saas_operator_name}.",
                               [_set_cookie(None)] if r else None)
        headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in scope.get("headers") or [] if k not in HOP]
        peer = (scope.get("client") or ("", 0))[0]
        host = _header(scope, b"host") or ""
        headers += [("x-forwarded-for", peer), ("x-forwarded-proto", scope.get("scheme", "http")), ("x-forwarded-host", host),
                    ("x-forwarded-prefix", f"/t/{slug}"), ("host", host)]
        url = f"http://127.0.0.1:{r['port']}{path}"
        qs = scope.get("query_string") or b""
        if qs:
            url += "?" + qs.decode("latin-1")

        async def body_iter():
            while True:
                m = await receive()
                if m["type"] == "http.disconnect":
                    return
                if m.get("body"):
                    yield m["body"]
                if not m.get("more_body"):
                    return
        length = _header(scope, b"content-length")
        has_body = (length not in (None, "0")) or bool(_header(scope, b"transfer-encoding"))
        if has_body and length:
            headers.append(("content-length", length))
        try:
            req = client().build_request(scope["method"], url, headers=headers, content=body_iter() if has_body else None)
            resp = await client().send(req, stream=True)
        except (httpx.ConnectError, httpx.ConnectTimeout):
            return await _json(send, 503, "This RADIS is starting. Please try again in a minute.", [(b"retry-after", b"20")])
        except httpx.HTTPError as e:
            print(f"[saas] proxy to {slug}: {type(e).__name__}: {e}")
            return await _json(send, 502, f"The RADIS of this account did not answer ({type(e).__name__}).")
        try:
            out = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in resp.headers.multi_items()
                   if k.lower().encode("latin-1") not in (HOP - {b"content-length"})]
            # the cookie that remembers the company is set only by an answer that succeeded: a wrong password must
            # not tell which company an address belongs to
            await send({"type": "http.response.start", "status": resp.status_code,
                        "headers": out + ((extra or []) if resp.status_code < 300 else [])})
            async for chunk in resp.aiter_raw():
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
            await send({"type": "http.response.body", "body": b""})
        finally:
            await resp.aclose()


async def _peek(receive):
    """Reads the (small) body and gives back a receive that replays it."""
    chunks, size, more = [], 0, True
    while more:
        m = await receive()
        if m["type"] != "http.request":
            break
        chunks.append(m.get("body") or b"")
        size += len(chunks[-1])
        more = bool(m.get("more_body")) and size < BODY_PEEK
    body = b"".join(chunks)
    sent = False

    async def replay():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()
    return body, replay


def _with_header(send, header: tuple[bytes, bytes]):
    async def wrapped(message):
        if message["type"] == "http.response.start":
            message = {**message, "headers": list(message.get("headers") or []) + [header]}
        await send(message)
    return wrapped
