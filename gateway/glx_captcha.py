"""
glx_captcha.py - the RADIS CAPTCHA (v9.6.3): one file, standard library only.

It is used in two places and is kept byte-identical in both (a test compares them):
    gateway/glx_captcha.py          the WAF gateway's challenge for websites behind the WAF
    src/utils/glx_captcha.py        the RADIS console's own login

What is here
    new_code()                      a random answer (5 characters, no look-alikes)
    svg(code)                       the picture: the characters drawn as distorted strokes plus
                                    noise - no character appears as text anywhere in the markup
    make_token / check_token        a stateless, signed, expiring challenge: the token carries an
                                    HMAC over (expiry, nonce, answer, client IP), not the answer
    Used                            remembers solved nonces, so one solved picture works once
    pass_values / pass_ok           the "solved" pass the gateway sets as cookies; nginx checks it
                                    itself with secure_link_md5 (expiry + client IP + host + secret)
    verify_provider                 Cloudflare Turnstile / hCaptcha / reCAPTCHA v2 server-side check
    page(...)                       the self-contained challenge page (light and dark)

The built-in picture stops scripts that replay a login form (credential stuffing, scanners). It
is not proof against an attacker who writes a solver for it; a third-party provider is stronger.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import math
import random
import secrets
import threading
import time
import urllib.parse
import urllib.request
from typing import Callable, Dict, List, Optional, Tuple

ALPHABET = "ACDEFHJKLMNPRTUVWXY3479"       # no 0/O, 1/I/l, 2/Z, 5/S, 6/G, 8/B, Q
LENGTH = 5
CHALLENGE_TTL = 180                         # seconds a picture can be answered
PROVIDERS = ("builtin", "turnstile", "hcaptcha", "recaptcha")
PROVIDER_NAMES = {"builtin": "RADIS picture", "turnstile": "Cloudflare Turnstile", "hcaptcha": "hCaptcha", "recaptcha": "Google reCAPTCHA v2"}
VERIFY_URL = {"turnstile": "https://challenges.cloudflare.com/turnstile/v0/siteverify",
              "hcaptcha": "https://api.hcaptcha.com/siteverify",
              "recaptcha": "https://www.google.com/recaptcha/api/siteverify"}
WIDGET = {"turnstile": ("https://challenges.cloudflare.com/turnstile/v0/api.js", "cf-turnstile", "cf-turnstile-response"),
          "hcaptcha": ("https://js.hcaptcha.com/1/api.js", "h-captcha", "h-captcha-response"),
          "recaptcha": ("https://www.google.com/recaptcha/api.js", "g-recaptcha", "g-recaptcha-response")}

# stroke font: every glyph is a list of polylines on a 4 (wide) x 6 (high) grid, y down
_G: Dict[str, List[List[Tuple[float, float]]]] = {
    "A": [[(0, 6), (2, 0), (4, 6)], [(0.8, 3.8), (3.2, 3.8)]],
    "C": [[(4, 1), (3, 0), (1, 0), (0, 1), (0, 5), (1, 6), (3, 6), (4, 5)]],
    "D": [[(0, 0), (0, 6), (2.6, 6), (4, 4.6), (4, 1.4), (2.6, 0), (0, 0)]],
    "E": [[(4, 0), (0, 0), (0, 6), (4, 6)], [(0, 3), (3, 3)]],
    "F": [[(4, 0), (0, 0), (0, 6)], [(0, 3), (3, 3)]],
    "H": [[(0, 0), (0, 6)], [(4, 0), (4, 6)], [(0, 3), (4, 3)]],
    "J": [[(1, 0), (4, 0)], [(3, 0), (3, 5), (2, 6), (1, 6), (0, 5)]],
    "K": [[(0, 0), (0, 6)], [(4, 0), (0, 3.4)], [(1.4, 2.4), (4, 6)]],
    "L": [[(0, 0), (0, 6), (4, 6)]],
    "M": [[(0, 6), (0, 0), (2, 3.4), (4, 0), (4, 6)]],
    "N": [[(0, 6), (0, 0), (4, 6), (4, 0)]],
    "P": [[(0, 6), (0, 0), (3, 0), (4, 1), (4, 2.4), (3, 3.4), (0, 3.4)]],
    "R": [[(0, 6), (0, 0), (3, 0), (4, 1), (4, 2.4), (3, 3.4), (0, 3.4)], [(2, 3.4), (4, 6)]],
    "T": [[(0, 0), (4, 0)], [(2, 0), (2, 6)]],
    "U": [[(0, 0), (0, 5), (1, 6), (3, 6), (4, 5), (4, 0)]],
    "V": [[(0, 0), (2, 6), (4, 0)]],
    "W": [[(0, 0), (1, 6), (2, 2.4), (3, 6), (4, 0)]],
    "X": [[(0, 0), (4, 6)], [(4, 0), (0, 6)]],
    "Y": [[(0, 0), (2, 3), (4, 0)], [(2, 3), (2, 6)]],
    "3": [[(0, 1), (1, 0), (3, 0), (4, 1), (4, 2), (3, 3), (1.6, 3)], [(3, 3), (4, 4), (4, 5), (3, 6), (1, 6), (0, 5)]],
    "4": [[(3, 6), (3, 0), (0, 4.2), (4, 4.2)]],
    "7": [[(0, 0), (4, 0), (1.4, 6)], [(1.4, 3.2), (3.4, 3.2)]],
    "9": [[(4, 2.6), (3, 3.4), (1, 3.4), (0, 2.4), (0, 1), (1, 0), (3, 0), (4, 1), (4, 5), (3, 6), (1, 6), (0, 5.2)]],
}
assert set(_G) == set(ALPHABET)


def new_code(n: int = LENGTH) -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(n))


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def svg(code: str, width: int = 240, height: int = 84, seed: Optional[int] = None) -> str:
    """The picture for `code`. Every stroke is cut into short pieces that are emitted in a random
    order with random colours, so neither a glyph nor its position is a unit in the markup."""
    rnd = random.Random(seed if seed is not None else secrets.randbits(64))
    n = max(1, len(code))
    cell = (width - 24) / n
    pieces: List[str] = []
    ink = ["#1f3a5f", "#5a2a6b", "#7a3b12", "#14532d", "#7f1d1d", "#374151"]
    for i, ch in enumerate(code.upper()):
        g = _G.get(ch)
        if not g:
            continue
        sx = cell * rnd.uniform(0.11, 0.14)
        sy = height * rnd.uniform(0.095, 0.11)
        rot = math.radians(rnd.uniform(-14, 14))
        shear = rnd.uniform(-0.2, 0.2)
        ox = 12 + i * cell + cell * rnd.uniform(0.18, 0.34)
        oy = height * rnd.uniform(0.12, 0.22)
        cr, sr = math.cos(rot), math.sin(rot)

        def tr(x: float, y: float) -> Tuple[float, float]:
            x, y = (x - 2) * sx, (y - 3) * sy
            x += shear * y
            x, y = x * cr - y * sr, x * sr + y * cr
            return (ox + 2 * sx + x + rnd.uniform(-0.7, 0.7), oy + 3 * sy + y + rnd.uniform(-0.7, 0.7))

        for line in g:
            pts = []
            for (x0, y0), (x1, y1) in zip(line, line[1:]):        # subdivide so a stroke can bend
                steps = max(2, int(math.hypot(x1 - x0, y1 - y0) * 1.6))
                for s in range(steps):
                    t = s / steps
                    pts.append((x0 + (x1 - x0) * t, y0 + (y1 - y0) * t))
            pts.append(line[-1])
            wob = rnd.uniform(0, math.tau)
            pts = [tr(x + 0.12 * math.sin(wob + k * 0.9), y + 0.12 * math.cos(wob + k * 0.7)) for k, (x, y) in enumerate(pts)]
            k = 0
            while k < len(pts) - 1:                                # cut into pieces of 2-4 segments
                m = min(len(pts) - 1, k + rnd.randint(2, 4))
                d = "M" + " L".join(f"{x:.1f} {y:.1f}" for x, y in pts[k:m + 1])
                pieces.append(f'<path d="{d}" stroke="{rnd.choice(ink)}" stroke-width="{rnd.uniform(3.0, 3.8):.1f}" '
                              'fill="none" stroke-linecap="round" stroke-linejoin="round"/>')
                k = m
    for _ in range(4):                                             # lines across the picture
        y0, y1 = rnd.uniform(8, height - 8), rnd.uniform(8, height - 8)
        cx, cy = rnd.uniform(40, width - 40), rnd.uniform(0, height)
        pieces.append(f'<path d="M0 {y0:.1f} Q{cx:.1f} {cy:.1f} {width} {y1:.1f}" stroke="{rnd.choice(ink)}" '
                      f'stroke-width="{rnd.uniform(0.9, 1.4):.1f}" fill="none" opacity="{rnd.uniform(0.35, 0.6):.2f}"/>')
    for _ in range(18):                                            # short strokes that look like glyph parts
        x, y = rnd.uniform(4, width - 4), rnd.uniform(4, height - 4)
        a, ln = rnd.uniform(0, math.tau), rnd.uniform(3, 9)
        pieces.append(f'<path d="M{x:.1f} {y:.1f} L{x + ln * math.cos(a):.1f} {y + ln * math.sin(a):.1f}" stroke="{rnd.choice(ink)}" '
                      f'stroke-width="{rnd.uniform(1.2, 2.6):.1f}" fill="none" stroke-linecap="round" opacity="{rnd.uniform(0.35, 0.7):.2f}"/>')
    rnd.shuffle(pieces)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" '
            'aria-label="Picture with characters to type">'
            f'<rect width="{width}" height="{height}" rx="8" fill="#f3f1ea"/>' + "".join(pieces) + "</svg>")


def data_uri(svg_text: str) -> str:
    return "data:image/svg+xml;base64," + base64.b64encode(svg_text.encode()).decode()


# -- the signed challenge --------------------------------------------------------------------
def _norm(answer: str) -> str:
    return "".join(str(answer or "").upper().split())


def _sig(secret: str, exp: int, nonce: str, answer: str, ip: str) -> str:
    msg = f"{exp}|{nonce}|{_norm(answer)}|{ip}".encode()
    return _b64(hmac.new(secret.encode(), msg, hashlib.sha256).digest())[:40]


def make_token(secret: str, code: str, ip: str, ttl: int = CHALLENGE_TTL, now: Optional[float] = None) -> str:
    exp = int((now if now is not None else time.time()) + ttl)
    nonce = _b64(secrets.token_bytes(9))
    return f"{exp}.{nonce}.{_sig(secret, exp, nonce, code, ip)}"


def check_token(secret: str, token: str, answer: str, ip: str, now: Optional[float] = None) -> Tuple[bool, str, str]:
    """(ok, reason, nonce). reason: "" | "expired" | "wrong" | "bad"."""
    try:
        exp_s, nonce, sig = str(token or "").split(".")
        exp = int(exp_s)
    except ValueError:
        return False, "bad", ""
    if (now if now is not None else time.time()) > exp:
        return False, "expired", nonce
    if not _norm(answer) or not hmac.compare_digest(sig, _sig(secret, exp, nonce, answer, ip)):
        return False, "wrong", nonce
    return True, "", nonce


class Used:
    """Solved nonces, until their challenge would have expired anyway: one picture, one pass."""

    def __init__(self, keep: int = CHALLENGE_TTL + 30, limit: int = 200_000):
        self.keep, self.limit = keep, limit
        self.seen: Dict[str, float] = {}
        self.lock = threading.Lock()

    def take(self, nonce: str, now: Optional[float] = None) -> bool:
        """True the first time a nonce is seen."""
        t = now if now is not None else time.time()
        with self.lock:
            if len(self.seen) > 2000:
                for k in [k for k, v in self.seen.items() if v < t]:
                    self.seen.pop(k, None)
            if len(self.seen) >= self.limit:
                self.seen.clear()
            if nonce in self.seen and self.seen[nonce] >= t:
                return False
            self.seen[nonce] = t + self.keep
            return True


# -- the pass nginx checks -------------------------------------------------------------------
def pass_expression(secret: str, bind_ip: bool = True) -> str:
    """The secure_link_md5 expression of the site (nginx variables and the secret)."""
    return f"$secure_link_expires{'$remote_addr' if bind_ip else ''}$host {secret}"


def pass_values(secret: str, ip: str, host: str, ttl: int, bind_ip: bool = True, now: Optional[float] = None) -> Tuple[str, str]:
    """(signature, expiry) - the two cookie values. nginx: md5 of the expression, base64url, no padding."""
    exp = str(int((now if now is not None else time.time()) + ttl))
    raw = f"{exp}{ip if bind_ip else ''}{host} {secret}".encode()
    return _b64(hashlib.md5(raw).digest()), exp                    # noqa: S324 - the format nginx's secure_link_md5 defines


def pass_ok(secret: str, sig: str, exp: str, ip: str, host: str, bind_ip: bool = True, now: Optional[float] = None) -> bool:
    try:
        e = int(exp)
    except (TypeError, ValueError):
        return False
    if (now if now is not None else time.time()) > e:
        return False
    raw = f"{e}{ip if bind_ip else ''}{host} {secret}".encode()
    return hmac.compare_digest(str(sig or ""), _b64(hashlib.md5(raw).digest()))   # noqa: S324


# -- third-party providers -------------------------------------------------------------------
def verify_provider(provider: str, secret: str, response: str, ip: str = "", timeout: float = 8.0,
                    url: Optional[str] = None, opener: Optional[Callable] = None) -> Tuple[bool, str]:
    """Ask the provider whether `response` (the widget's token) is a solved challenge.
    (ok, reason); reason is the provider's error codes or what went wrong reaching it."""
    if provider not in VERIFY_URL:
        return False, "unknown provider"
    if not response:
        return False, "the challenge was not completed"
    data = {"secret": secret, "response": response}
    if ip:
        data["remoteip"] = ip
    req = urllib.request.Request(url or VERIFY_URL[provider], data=urllib.parse.urlencode(data).encode(),
                                 headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": "GuardLynx-captcha"})
    try:
        with (opener or urllib.request.urlopen)(req, timeout=timeout) as r:
            doc = json.loads(r.read().decode("utf-8", "replace"))
    except Exception as e:  # noqa: BLE001 - network, TLS, bad JSON: all "could not verify"
        return False, f"the provider could not be reached ({type(e).__name__})"
    if doc.get("success") is True:
        return True, ""
    return False, ", ".join(str(x) for x in (doc.get("error-codes") or [])) or "the provider rejected the answer"


# -- the page --------------------------------------------------------------------------------
def safe_return(target: str) -> str:
    """Where to go after the challenge: a path on this site only."""
    t = str(target or "/")
    if not t.startswith("/") or t.startswith("//") or "\\" in t or any(ord(c) < 0x20 for c in t):
        return "/"
    return t[:2000]


_CSS = """
:root{color-scheme:light dark;--bg:#f6f5f1;--card:#fff;--fg:#1b1f24;--muted:#5b6470;--line:#d7d3c8;--accent:#1f5fbf;--err:#b42318}
@media (prefers-color-scheme:dark){:root{--bg:#14171b;--card:#1d2127;--fg:#e8eaed;--muted:#9aa4b1;--line:#343b45;--accent:#7fb0ff;--err:#ff8a80}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--fg);
font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;padding:16px}
main{width:100%;max-width:400px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:24px}
h1{font-size:20px;margin:0 0 6px}p{margin:0 0 14px;color:var(--muted);font-size:14px}
.pic{display:block;width:100%;max-width:240px;height:auto;border:1px solid var(--line);border-radius:8px;margin:0 0 8px;background:#f3f1ea}
label{display:block;font-size:14px;margin:10px 0 4px}
input[type=text]{width:100%;font:inherit;font-size:20px;letter-spacing:.25em;text-transform:uppercase;padding:8px 10px;border:1px solid var(--line);
border-radius:8px;background:transparent;color:inherit}
input[type=text]:focus{outline:2px solid var(--accent);outline-offset:1px}
button{font:inherit;font-weight:600;margin-top:14px;width:100%;padding:10px 14px;border:0;border-radius:8px;background:var(--accent);color:#fff;cursor:pointer}
@media (prefers-color-scheme:dark){button{color:#0b1220}}
a{color:var(--accent);font-size:14px}.err{color:var(--err);font-size:14px;margin:0 0 10px}.foot{margin:16px 0 0;font-size:12px;color:var(--muted)}
.w{min-height:70px;margin:6px 0}
"""


def page(action: str, target: str, provider: str = "builtin", token: str = "", picture: str = "", site_key: str = "",
         error: str = "", host: str = "", title: str = "", text: str = "") -> str:
    """The challenge page. `action` is the form's URL, `target` where the visitor wanted to go."""
    e = html.escape
    title = title or "Confirm you are not a robot"
    text = text or f"{host or 'This site'} asks for a quick check before this page opens."
    again = e(action + "?r=" + urllib.parse.quote(target, safe="/?&=%"), quote=True)
    head = ""
    if provider in WIDGET:
        script, cls, _field = WIDGET[provider]
        head = f'<script src="{script}" async defer></script>'
        body = (f'<div class="w"><div class="{cls}" data-sitekey="{e(site_key, quote=True)}"></div></div>'
                '<noscript><p class="err">This check needs JavaScript.</p></noscript>'
                '<button type="submit">Continue</button>')
    else:
        body = (f'<img class="pic" src="{picture}" width="240" height="84" alt="Picture with {LENGTH} characters">'
                f'<a href="{again}">Show another picture</a>'
                f'<input type="hidden" name="token" value="{e(token, quote=True)}">'
                f'<label for="a">Type the {LENGTH} characters you see</label>'
                '<input id="a" type="text" name="answer" autocomplete="off" autocapitalize="characters" spellcheck="false" '
                f'inputmode="text" maxlength="{LENGTH + 3}" required autofocus>'
                '<button type="submit">Continue</button>')
    err = f'<p class="err" role="alert">{e(error)}</p>' if error else ""
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex\">"
            f"<title>{e(title)}</title><style>{_CSS}</style>{head}</head><body><main>"
            f"<h1>{e(title)}</h1><p>{e(text)}</p>{err}"
            f'<form method="post" action="{e(action, quote=True)}"><input type="hidden" name="r" value="{e(target, quote=True)}">{body}</form>'
            '<p class="foot">Protected by RADIS WAF. Letters and digits only; upper or lower case does not matter.</p>'
            "</main></body></html>")
