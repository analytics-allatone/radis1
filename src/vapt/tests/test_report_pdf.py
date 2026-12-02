"""Report text and the branded PDF: cover with logo or wordmark, all sections present,
Latin-1 safety; branding PNG validation."""
import base64
import io
import shutil
import subprocess

import pytest
from fastapi import HTTPException
from PIL import Image

from vapt.tests import helpers  # noqa: F401  (sys.path)
from vapt import report as R
from vapt.findings import RUBRIC
from vapt.pdf import build_pdf


def _doc(findings=None, company="allatone"):
    findings = findings if findings is not None else [{
        "id": 1, "key": "k", "check": "paths.source", "title": "Git repository exposed (/.git/)", "severity": "critical",
        "owasp": "A05", "owasp_name": "A05:2021 Security Misconfiguration", "confidence": "confirmed",
        "location": "https://app.example.in/.git/HEAD", "impact": "Source code can be downloaded — “quoted” → arrow.",
        "evidence": {"request": "GET /.git/HEAD HTTP/1.1", "response": "HTTP/1.1 200 OK\n\nref: refs/heads/main",
                     "note": "signature matched"},
        "remediation": "Remove .git.", "snippets": {"nginx": "location ~ /\\. { deny all; }"},
        "references": ["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"], "change": "new"}]
    counts = {"critical": len(findings), "high": 0, "medium": 0, "low": 0, "info": 0}
    return {
        "company": {"name": company, "has_logo": False}, "title": "Web Application Vulnerability Assessment",
        "subtitle": "Automated baseline assessment (VAPT)",
        "target": {"id": 1, "url": "https://app.example.in/", "hostname": "app.example.in", "label": "Portal"},
        "scan": {"id": 9, "status": "completed", "partial": False, "created_at": "2026-10-30T10:00:00+00:00",
                 "started_at": "2026-10-30T10:00:00+00:00", "finished_at": "2026-10-30T10:02:00+00:00",
                 "duration_s": 120, "requested_by": "analyst@allatone.in", "options": {"port_scan": False},
                 "resolved_ips": ["203.0.113.10"], "requests": 120, "stopped": None, "error": None,
                 "previous_scan_id": None},
        "authorisation": {"method": "written", "label": "Written authorisation", "verified_at": "2026-10-29T09:00:00+00:00",
                          "detail": "Written authorisation by R. Sharma (ref. AUTH-14)",
                          "written": {"authoriser_name": "R. Sharma, CISO", "reference": "AUTH-14",
                                      "authorised_on": "2026-10-29", "valid_until": None, "scope_note": "Portal only",
                                      "recorded_by": "admin@allatone.in"}},
        "risk": {"score": 40 * len(findings), "rating": "Critical" if findings else "Minimal"}, "counts": counts,
        "executive_summary": R.exec_summary("app.example.in", counts, "Critical" if findings else "Minimal",
                                            40 * len(findings), False, findings),
        "top_findings": [{"title": f["title"], "severity": f["severity"], "owasp": f["owasp"]} for f in findings],
        "owasp": [{"id": "A05", "name": "A05:2021 Security Misconfiguration", "count": len(findings)}] if findings else [],
        "findings": findings, "fixed_since_previous": [],
        "methodology": {"disclaimer": R.DISCLAIMER, "steps": ["step one"],
                        "checks": [{"id": "tls", "label": "TLS", "status": "done"}],
                        "rubric": [{"severity": s, "meaning": m} for s, m in RUBRIC], "risk_formula": "formula"},
        "technical": {"tls": {"protocols": {"TLSv1.2": "offered"}, "certificate": {"subject": "CN=app"}},
                      "headers": {"x-frame-options": None}},
        "generated_at": "2026-10-30T10:03:00+00:00", "generated_by": "analyst@allatone.in", "product": "RADIS v8.8",
    }


def _png(w=400, h=120):
    b = io.BytesIO()
    Image.new("RGBA", (w, h), (12, 68, 124, 255)).save(b, "PNG")
    return b.getvalue()


def _text(pdf: bytes, tmp_path) -> str:
    if not shutil.which("pdftotext"):
        pytest.skip("pdftotext not installed")
    p = tmp_path / "r.pdf"
    p.write_bytes(pdf)
    return subprocess.run(["pdftotext", "-layout", str(p), "-"], capture_output=True, text=True, check=True).stdout


def test_pdf_with_wordmark_has_all_sections(tmp_path):
    pdf = build_pdf(_doc())
    assert pdf[:5] == b"%PDF-"
    t = _text(pdf, tmp_path)
    for s in ("allatone", "Web Application Vulnerability", "1. Executive summary", "2. Scope and authorisation",
              "R. Sharma, CISO", "AUTH-14", "3. Methodology", "4. Findings", "Git repository exposed", "Appendix A",
              "ref: refs/heads/main", "not a manual penetration test"):
        assert s in t, s


def test_pdf_with_logo_and_no_findings(tmp_path):
    pdf = build_pdf(_doc(findings=[], company="allatone"), logo_png=_png())
    t = _text(pdf, tmp_path)
    assert "No findings were recorded" in t and "Minimal" in t
    assert b"/Subtype /Image" in pdf                        # the logo is embedded


def test_exec_summary_wording():
    c = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 2}
    assert "no issues rated Low or higher" in R.exec_summary("h", c, "Minimal", 0, False, [])
    c = {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0}
    s = R.exec_summary("h", c, "Critical", 60, True, [{"title": "A", "severity": "critical"},
                                                       {"title": "B", "severity": "high"}])
    assert "Address first: A; B" in s and "coverage is incomplete" in s


def test_branding_png_validation():
    from api.v1.vapt_api import _decode_png
    raw, w, h = _decode_png("data:image/png;base64," + base64.b64encode(_png(300, 90)).decode())
    assert (w, h) == (300, 90) and raw[:4] == b"\x89PNG"
    for bad, code in (("data:image/svg+xml;base64,PHN2Zz4=", 415), ("data:image/png;base64,!!!", 422),
                      ("data:image/png;base64," + base64.b64encode(b"GIF89a....").decode(), 422),
                      ("https://x/logo.png", 422),
                      ("data:image/png;base64," + base64.b64encode(_png(8, 8)).decode(), 422)):
        with pytest.raises(HTTPException) as e:
            _decode_png(bad)
        assert e.value.status_code == code, bad
