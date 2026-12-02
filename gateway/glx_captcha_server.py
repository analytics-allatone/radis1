"""
glx_captcha_server.py - the gateway's CAPTCHA verifier (v9.6.3).

nginx on the gateway sends every request for /.glx/captcha of a protected site to this
service on 127.0.0.1 (never reachable from outside). It shows the challenge and, when it is
solved, sets the pass cookies nginx checks by itself (secure_link) and sends the visitor back
to the page they asked for:

    GET  /.glx/captcha?r=/login       the challenge page (a new picture each time)
    POST /.glx/captcha                answer + token (built-in) or the provider's response
                                      -> 303 to r with Set-Cookie glxc_s / glxc_e, or the page
                                         again with what was wrong

The site is named by nginx in X-Glx-Site (the site id); its settings come from the bundle
file captcha.json: {"sites": {"<id>": {host, secret, ttl_s, bind_ip, provider, site_key,
provider_secret, title, text}}}. Nothing is stored; solved pictures are remembered in memory
for three minutes so one solved picture gives one pass.

    counters()   {shown, solved, failed, errors} since start - the gateway agent writes the change to
                 WAF -> Logs every 5 minutes (kind "captcha")
"""
from __future__ import annotations

import json
import os
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Dict, Optional

import glx_captcha as C

PATH = "/.glx/captcha"
PORT = int(os.environ.get("GLX_CAPTCHA_PORT", "8082"))
MAX_BODY = 16 * 1024
COUNT = {"shown": 0, "solved": 0, "failed": 0, "errors": 0}
_lock = threading.Lock()
USED = C.Used()


def counters() -> Dict[str, int]:
    with _lock:
        return dict(COUNT)


def _bump(k: str):
    with _lock:
        COUNT[k] += 1


class Config:
    """captcha.json, re-read when the file changes."""

    def __init__(self, path: str):
        self.path, self.mtime, self.sites = path, None, {}

    def site(self, sid: str) -> Optional[dict]:
        try:
            m = os.stat(self.path).st_mtime_ns
        except OSError:
            # the agent swaps the configuration folder when a new bundle arrives: for that moment
            # the file is missing, and the settings read before stay in use
            self.mtime = None
            return self.sites.get(str(sid))
        if m != self.mtime:
            try:
                with open(self.path, "r", encoding="utf-8") as f:
                    self.sites = (json.load(f) or {}).get("sites") or {}
                self.mtime = m
            except (OSError, ValueError):
                pass
        return self.sites.get(str(sid))


def make_handler(conf: Config, log: Callable[[str], None] = lambda s: None, verify=C.verify_provider):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "RADIS"
        sys_version = ""

        def log_message(self, *a):
            pass

        def _send(self, code: int, body: str = "", headers: Optional[list] = None, ctype: str = "text/html; charset=utf-8"):
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Robots-Tag", "noindex")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "same-origin")
            for k, v in headers or []:
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _ctx(self):
            site = conf.site(self.headers.get("X-Glx-Site") or "")
            ip = (self.headers.get("X-Real-IP") or self.client_address[0]).strip()
            host = (self.headers.get("Host") or "").split(":")[0].strip().lower()
            https = (self.headers.get("X-Forwarded-Proto") or "") == "https"
            return site, ip, host, https

        def _page(self, site: dict, ip: str, host: str, target: str, error: str = "", code: int = 200):
            prov = site.get("provider") or "builtin"
            if prov == "builtin":
                answer = C.new_code()
                html = C.page(PATH, target, "builtin", token=C.make_token(site["secret"], answer, ip),
                              picture=C.data_uri(C.svg(answer)), error=error, host=host,
                              title=site.get("title") or "", text=site.get("text") or "")
            else:
                html = C.page(PATH, target, prov, site_key=site.get("site_key") or "", error=error, host=host,
                              title=site.get("title") or "", text=site.get("text") or "")
            _bump("shown")
            self._send(code, html)

        def do_GET(self):
            site, ip, host, _ = self._ctx()
            if site is None:
                _bump("errors")
                return self._send(503, "<h1>503</h1><p>The challenge is not configured on this gateway.</p>")
            raw = urllib.parse.urlsplit(self.path).query
            # everything after "r=" is the page the visitor asked for (nginx appends $request_uri as it is)
            target = C.safe_return(urllib.parse.unquote(raw.split("r=", 1)[1]) if "r=" in raw else "/")
            if target.startswith(PATH):
                target = "/"
            self._page(site, ip, host, target)

        do_HEAD = do_GET

        def do_POST(self):
            site, ip, host, https = self._ctx()
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = 0
            if n > MAX_BODY:
                return self._send(413, "<h1>413</h1>")
            form = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace"), keep_blank_values=True).items()}
            if site is None:
                _bump("errors")
                return self._send(503, "<h1>503</h1><p>The challenge is not configured on this gateway.</p>")
            target = C.safe_return(form.get("r") or "/")
            if target.startswith(PATH):
                target = "/"
            prov = site.get("provider") or "builtin"
            if prov == "builtin":
                ok, why, nonce = C.check_token(site["secret"], form.get("token") or "", form.get("answer") or "", ip)
                if ok and not USED.take(nonce):
                    ok, why = False, "used"
                msg = {"expired": "That picture expired. Here is a new one.", "wrong": "Those were not the characters in the picture. Try this one.",
                       "used": "That picture was already used. Here is a new one."}.get(why, "Please try again.")
            else:
                field = C.WIDGET[prov][2]
                ok, why = verify(prov, site.get("provider_secret") or "", form.get(field) or "", ip)
                msg = ("The check could not be verified right now. Please try again in a moment." if "could not be reached" in why
                       else "The check was not completed. Please try again.")
                if not ok and "could not be reached" in why:
                    _bump("errors")
                    log(f"captcha: {C.PROVIDER_NAMES.get(prov, prov)} for {host}: {why}")
            if not ok:
                _bump("failed")
                return self._page(site, ip, host, target, error=msg, code=403)
            ttl = int(site.get("ttl_s") or 1800)
            bind = bool(site.get("bind_ip", True))
            sig, exp = C.pass_values(site["secret"], ip, host, ttl, bind)
            attrs = f"; Path=/; Max-Age={ttl}; HttpOnly; SameSite=Lax" + ("; Secure" if https else "")
            _bump("solved")
            self._send(303, "", headers=[("Location", target), ("Set-Cookie", f"glxc_s={sig}{attrs}"), ("Set-Cookie", f"glxc_e={exp}{attrs}")])

    return H


def start(conf_path: str, log: Callable[[str], None] = lambda s: None, port: int = PORT, host: str = "127.0.0.1"):
    """Start the verifier in a daemon thread; returns the server (server_address[1] is the port)."""
    srv = ThreadingHTTPServer((host, port), make_handler(Config(conf_path), log))
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, name="captcha", daemon=True).start()
    return srv
