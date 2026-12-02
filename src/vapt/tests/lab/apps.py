"""TEST LAB ONLY — never deploy. Lab web apps behind nginx: `weak` is deliberately misconfigured, `good` is hardened and
answers every unknown path with the SPA shell (status 200) to provoke soft-404 false positives."""
import html, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

MODE, PORT = sys.argv[1], int(sys.argv[2])

WEAK_HOME = """<!doctype html><html><head><title>Weak Shop</title>
<link rel="stylesheet" href="http://cdn.example.net/site.css">
<script src="http://cdn.example.net/app.js"></script></head><body>
<h1>Weak shop</h1><a href="/about">About</a> <a href="/go?next=/about">continue</a>
<a href="/login">Login</a> <a href="/logout">Logout</a>
<form method="get" action="/search"><input name="q"><button>Search</button></form>
<img src="http://cdn.example.net/logo.png"></body></html>"""
GOOD_HOME = """<!doctype html><html><head><title>Good app</title><script src="/static/app.js"></script></head>
<body><div id="root"></div><a href="/about">About</a> <a href="/login?next=/account">Login</a>
<form method="get" action="/search"><input name="q"></form></body></html>"""

class H(BaseHTTPRequestHandler):
    server_version = "Werkzeug/2.0.1 Python/3.8.10" if MODE == "weak" else "app"
    sys_version = ""
    def log_message(self, *a): pass

    def send(self, code, body, ctype="text/html; charset=utf-8", headers=()):
        b = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in headers: self.send_header(k, v)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(b)

    def do_OPTIONS(self):
        allow = "GET, POST, OPTIONS, TRACE, PUT, DELETE" if MODE == "weak" else "GET, HEAD, POST, OPTIONS"
        self.send(204 if MODE == "good" else 200, b"", headers=[("Allow", allow)])

    def do_HEAD(self): self.do_GET()

    def do_GET(self):
        u = urlsplit(self.path); q = parse_qs(u.query); p = u.path
        import os
        wk = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wellknown", os.path.basename(p))
        if p.startswith("/.well-known/guardlynx-verify-") and os.path.isfile(wk):
            return self.send(200, open(wk).read(), "text/plain")
        return (self.weak if MODE == "weak" else self.good)(p, q)

    # ── weak ──
    def weak(self, p, q):
        origin = self.headers.get("Origin")
        cors = [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")] if origin else []
        common = [("X-Powered-By", "PHP/7.4.3")] + cors
        if p == "/":
            return self.send(200, WEAK_HOME, headers=common + [("Set-Cookie", "PHPSESSID=abc123def; path=/"),
                                                              ("Set-Cookie", "prefs=dark; Path=/")])
        if p == "/go":
            return self.send(302, "", headers=common + [("Location", q.get("next", ["/"])[0])])
        if p in ("/about", "/login"):
            return self.send(200, f"<html><title>{p}</title><body>page {p}</body></html>", headers=common)
        if p == "/search":
            return self.send(200, f"<html><body>Results for {q.get('q', [''])[0]}</body></html>", headers=common)
        files = {
            "/.git/HEAD": ("ref: refs/heads/main\n", "text/plain"),
            "/.git/config": ("[core]\n\trepositoryformatversion = 0\n\tbare = false\n", "text/plain"),
            "/.env": ("APP_NAME=shop\nAPP_KEY=base64:c2VjcmV0\nDB_PASSWORD=hunter2\n", "text/plain"),
            "/backup.zip": (b"PK\x03\x04" + b"\x00" * 200, "application/zip"),
            "/phpinfo.php": ("<html><head><title>phpinfo()</title></head><body>PHP Version 7.4.3</body></html>", "text/html"),
            "/server-status": ("<html><title>Apache Status</title><h1>Apache Server Status for weak</h1></html>", "text/html"),
            "/uploads/": ("<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1></body></html>", "text/html"),
            "/swagger.json": ('{"swagger":"2.0","info":{"title":"shop"},"paths":{}}', "application/json"),
            "/admin/": ('<html><form method="post"><input name="user"><input type="password" name="pw"></form></html>', "text/html"),
            "/robots.txt": ("User-agent: *\nDisallow: /admin/\nDisallow: /backup/\nDisallow: /images/\n", "text/plain"),
        }
        if p in files:
            body, ct = files[p]
            return self.send(200, body, ct, headers=common)
        body = (f"<html><body><h1>Not Found</h1><p>No page {unquote(p)}</p><pre>Traceback (most recent call last):\n"
                f"  File \"/srv/app.py\", line 42, in handler\nKeyError: '{unquote(p)}'</pre>"
                f"<address>Apache/2.2.15 (Unix) Server at weak Port 80</address></body></html>")
        return self.send(404, body, headers=common)

    # ── good ──
    def good(self, p, q):
        if p == "/":
            return self.send(200, GOOD_HOME, headers=[("Set-Cookie", "sid=xyz; Path=/; Secure; HttpOnly; SameSite=Lax")])
        if p == "/search":
            return self.send(200, f"<html><body>Results for {html.escape(q.get('q', [''])[0])}</body></html>")
        if p == "/login":
            nxt = q.get("next", ["/"])[0]
            if not nxt.startswith("/") or nxt.startswith("//"): nxt = "/"
            return self.send(302, "", headers=[("Location", nxt)])
        if p == "/robots.txt":
            return self.send(200, "User-agent: *\nDisallow:\n", "text/plain")
        # SPA catch-all: 200 + index for everything (soft 404), echoing nothing
        return self.send(200, GOOD_HOME)

ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
