"""A real headless-browser screenshot of a local page (skipped when no browser is installed):
only the target host may be contacted, the PNG is bounded and decodes."""
import asyncio
import io
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from PIL import Image

from vapt import screenshot

pytestmark = pytest.mark.skipif(screenshot.backend()[0] == "none", reason="no headless browser available")


def test_screenshot_of_local_page():
    hits = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            hits.append(self.path)
            body = b'<html><body><h1>Index of /uploads</h1><img src="http://other.invalid/x.png"></body></html>'
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    srv = HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        url = f"http://127.0.0.1:{srv.server_port}/uploads/"
        res, kind, note = asyncio.run(screenshot.capture([url], "127.0.0.1", timeout_s=20))
    finally:
        srv.shutdown()
    assert kind in ("playwright", "chromium"), note
    png, n = res[url]
    assert png and png[:4] == b"\x89PNG", n
    im = Image.open(io.BytesIO(png))
    assert im.size[0] <= 1280 and len(png) <= 600 * 1024
    assert "/uploads/" in hits
