"""Per-check 'test pages': capture of exchanges (redacted, truncated), status rules, screenshot
fallback when no browser is available, persistence shape and PDF rendering."""
import httpx

from vapt.tests.helpers import ctx_for, run
from vapt import screenshot
from vapt.checkpages import build_check_records, status_of
from vapt.client import CAPTURE_MAX_PER_CHECK
from vapt.engine import CHECK_INFO, STEPS, run_checks
from vapt.findings import Finding


def test_every_step_has_a_description():
    assert {s[0] for s in STEPS} <= set(CHECK_INFO)


def test_client_capture_redacts_and_truncates():
    def h(req):
        if req.url.path == "/.env":
            return httpx.Response(200, headers={"content-type": "text/plain"}, text="APP=x\nDB_PASSWORD=hunter2\n")
        if req.url.path == "/big":
            return httpx.Response(200, headers={"content-type": "text/html"}, text="<p>" + "a" * 5000)
        if req.url.path == "/zip":
            return httpx.Response(200, headers={"content-type": "application/zip"}, content=b"PK\x03\x04" + b"\0" * 100)
        return httpx.Response(200, headers={"set-cookie": "sid=SECRET; Path=/"}, text="ok")
    ctx = ctx_for(h)
    ctx.client.begin_capture()
    run(ctx.client.request("GET", "/.env"))
    run(ctx.client.request("GET", "/big"))
    run(ctx.client.request("GET", "/zip"))
    run(ctx.client.request("HEAD", "/"))
    caps = ctx.client.end_capture()
    assert "hunter2" not in caps[0]["response"] and "DB_PASSWORD=<redacted>" in caps[0]["response"]
    assert "excerpt truncated" in caps[1]["response"] and len(caps[1]["response"]) < 1600
    assert "bytes of application/zip" in caps[2]["response"]
    assert "sid=<redacted>" in caps[3]["response"] and caps[3]["request"].startswith("HEAD / HTTP/1.1")
    ctx.client.begin_capture()
    for _ in range(CAPTURE_MAX_PER_CHECK + 3):
        run(ctx.client.request("GET", "/"))
    caps = ctx.client.end_capture()
    assert len(caps) == CAPTURE_MAX_PER_CHECK + 1 and "3 more request(s) not shown" in caps[-1]["request"]


def test_status_rules():
    F = lambda sev: Finding("paths.x", "T", sev, "A05", "u", "i", "r")  # noqa: E731
    assert status_of("headers", "done", [], {})[0] == "pass"
    assert status_of("headers", "done", [F("low")], {})[:1] == ("finding",)
    assert status_of("waf", "done", [F("info")], {})[0] == "info"
    assert status_of("ports", "done", [], {"port_scan": False})[0] == "not_applicable"
    assert status_of("ports", "done", [], {"port_scan": True})[0] == "pass"
    st, reason, _ = status_of("paths", "not run (request cap of 400 reached)", [], {})
    assert st == "not_run" and "request cap" in reason
    assert status_of("tls", "error: ValueError: x", [], {})[0] == "error"
    assert status_of("paths", "incomplete (scan duration cap reached)", [F("high")], {})[1].endswith("there may be more.")


def test_engine_builds_a_record_per_step_with_probes(monkeypatch):
    monkeypatch.setenv("VAPT_SCREENSHOTS", "false")
    from vapt.checks import tls as tls_check
    from vapt import engine

    async def no_tls(ctx):
        ctx.probe("TLS handshake to h:443", "skipped in unit test", url="h:443")
    monkeypatch.setattr(engine, "STEPS", [s if s[0] != "tls" else (s[0], s[1], s[2], no_tls) for s in engine.STEPS])
    ctx = ctx_for(lambda r: httpx.Response(200, headers={"content-type": "text/html"},
                                           text="<html><title>t</title><h1>Index of /</h1></html>"))
    ctx.resolved_ips = ["203.0.113.9"]
    run(run_checks(ctx))
    recs = build_check_records(ctx, {})
    by = {r["check_id"]: r for r in recs}
    assert [r["check_id"] for r in recs] == [s[0] for s in engine.STEPS]
    assert by["baseline"]["probes"][0]["request"].startswith("DNS resolution") and "203.0.113.9" in by["baseline"]["probes"][0]["response"]
    assert by["tls"]["probes"][0]["response"] == "skipped in unit test" and by["tls"]["requests"] == 1
    assert by["paths"]["status"] == "finding" and by["paths"]["worst_severity"] == "medium"
    assert by["ports"]["status"] == "not_applicable"
    assert by["screenshots"]["status"] == "not_run" and "disabled" in by["screenshots"]["reason"]
    assert all(r["description"] for r in recs)
    assert ctx.shot_requests and ctx.shot_requests[0][0] == "baseline"


def test_screenshot_fallback_without_browser(monkeypatch):
    monkeypatch.setenv("VAPT_SCREENSHOTS", "false")
    res, kind, note = run(screenshot.capture(["https://h/"], "h"))
    assert kind == "none" and res["https://h/"][0] is None and "disabled" in note
    monkeypatch.setenv("VAPT_SCREENSHOTS", "auto")
    monkeypatch.setattr(screenshot, "chromium_binary", lambda: None)
    import builtins
    real = builtins.__import__

    def no_pw(name, *a, **k):
        if name.startswith("playwright"):
            raise ImportError(name)
        return real(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", no_pw)
    res, kind, note = run(screenshot.capture(["https://h/", "https://other/"], "h"))
    assert kind == "none" and "install" in note and "https://other/" not in res     # off-host never captured


def test_shrink_bounds_size(monkeypatch):
    import io
    from PIL import Image
    monkeypatch.setenv("VAPT_SCREENSHOT_MAX_KB", "100")
    im = Image.effect_noise((1280, 800), 100).convert("RGB")
    b = io.BytesIO()
    im.save(b, "PNG")
    assert len(b.getvalue()) > 100 * 1024
    png, w, h = screenshot.shrink(b.getvalue())
    assert len(png) <= 100 * 1024 and w < 1280


def test_pdf_has_one_page_per_check(tmp_path):
    import shutil
    import subprocess
    from vapt.pdf import build_pdf
    from vapt.tests.test_report_pdf import _doc, _png
    rep = _doc()
    rep["checks"] = [
        {"id": 1, "check_id": "tls", "position": 0, "label": "TLS versions", "description": "why", "status": "finding",
         "status_label": "Finding", "reason": "1 finding", "worst_severity": "high", "finding_count": 1,
         "targets": ["h:443"], "probes": [{"request": "TLS ClientHello TLSv1.0", "response": "offered", "note": "",
                                           "url": "h:443", "status": None}], "requests": 1,
         "findings": [{"id": 1, "title": "Expired", "severity": "high"}],
         "screenshots": [{"id": 5, "caption": "Start page", "url": "https://h/", "note": ""}]},
        {"id": 2, "check_id": "ports", "position": 1, "label": "Ports", "description": "why", "status": "not_applicable",
         "status_label": "Not applicable", "reason": "not selected", "worst_severity": None, "finding_count": 0,
         "targets": [], "probes": [], "requests": 0, "findings": [], "screenshots": []},
    ]
    pdf = build_pdf(rep, None, {5: _png(640, 400)})
    if not shutil.which("pdftotext"):
        return
    p = tmp_path / "r.pdf"
    p.write_bytes(pdf)
    t = subprocess.run(["pdftotext", "-layout", str(p), "-"], capture_output=True, text=True, check=True).stdout
    pages = t.split("\f")
    assert any("Contents" in pg and "T01" in pg and "T02" in pg for pg in pages)        # table of contents
    tls_pages = [pg for pg in pages if "T01  TLS versions" in pg or "T01 TLS versions" in pg]
    assert tls_pages and "TLS ClientHello TLSv1.0" in tls_pages[-1] and "Screenshot: Start page" in tls_pages[-1]
    assert any("T02" in pg and "NOT APPLICABLE" in pg and "No request was sent" in pg for pg in pages)
    assert b"/Subtype /Image" in pdf
