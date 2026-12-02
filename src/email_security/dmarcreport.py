"""v9.25.0 - DMARC aggregate reports (RFC 7489 appendix C): the XML a receiver such as Google or Microsoft sends
once a day to the rua address, saying how much mail it saw with your domain in the From line, from which
addresses, and whether SPF and DKIM passed and aligned.

`extract(name, data)` turns one uploaded or mailed file (.xml, .xml.gz, .zip) into XML documents;
`parse(xml)` turns one document into a dict. Both are pure and refuse hostile input: no DTD or entities, and
hard limits on unpacked size.
"""
from __future__ import annotations

import gzip
import io
import ipaddress
import zipfile
import zlib
from datetime import datetime, timezone
from xml.etree import ElementTree as ET

MAX_XML = 20 * 1024 * 1024          # one unpacked report
MAX_MEMBERS = 50                    # files read from one zip
MAX_RECORDS = 20000                 # rows kept from one report


class ReportError(ValueError):
    """The file is not a DMARC aggregate report RADIS can read; the message says why."""


def extract(name: str, data: bytes) -> list[bytes]:
    """The XML documents inside one file. Raises ReportError."""
    if not data:
        raise ReportError("the file is empty")
    if data[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
                out = g.read(MAX_XML + 1)
        except (OSError, EOFError, zlib.error) as e:
            raise ReportError(f"not a readable .gz file ({e})")
        if len(out) > MAX_XML:
            raise ReportError("the unpacked report is larger than 20 MB")
        return [out]
    if data[:2] == b"PK":
        try:
            z = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile:
            raise ReportError("not a readable .zip file")
        docs = []
        for info in z.infolist()[:MAX_MEMBERS]:
            if info.is_dir() or not info.filename.lower().endswith(".xml"):
                continue
            if info.file_size > MAX_XML:
                raise ReportError(f"{info.filename} is larger than 20 MB")
            with z.open(info) as f:
                doc = f.read(MAX_XML + 1)
            if len(doc) > MAX_XML:
                raise ReportError(f"{info.filename} is larger than 20 MB")
            docs.append(doc)
        if not docs:
            raise ReportError("the .zip holds no .xml file")
        return docs
    if len(data) > MAX_XML:
        raise ReportError("the report is larger than 20 MB")
    return [data]


def _strip(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _child(el, name):
    if el is None:
        return None
    for c in el:
        if _strip(c.tag) == name:
            return c
    return None


def _text(el, *path, default=""):
    for name in path:
        el = _child(el, name)
    return (el.text or "").strip() if el is not None and el.text else default


def _all(el, name):
    return [c for c in (el if el is not None else []) if _strip(c.tag) == name]


def _when(v: str):
    try:
        return datetime.fromtimestamp(int(v), tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def parse(xml: bytes) -> dict:
    """One aggregate report as {org, email, report_id, begin, end, domain, policy, rows:[...]}. Raises ReportError."""
    head = xml[:4096].lower()
    if b"<!doctype" in head or b"<!entity" in xml.lower():
        raise ReportError("the XML declares a DTD or entities, which a DMARC report never needs; refused")
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as e:
        raise ReportError(f"not valid XML ({e})")
    if _strip(root.tag) != "feedback":
        raise ReportError("not a DMARC aggregate report (the top element is not <feedback>)")
    meta, pol = _child(root, "report_metadata"), _child(root, "policy_published")
    domain = _text(pol, "domain").lower().strip(".")
    rid = _text(meta, "report_id")
    begin, end = _when(_text(meta, "date_range", "begin")), _when(_text(meta, "date_range", "end"))
    if not domain or not rid or not begin or not end:
        raise ReportError("the report lacks its domain, report id or date range")
    try:
        pct = int(_text(pol, "pct", default="100") or 100)
    except ValueError:
        pct = 100
    out = {"org": _text(meta, "org_name")[:255] or "unknown", "email": _text(meta, "email")[:320], "report_id": rid[:255],
           "begin": begin, "end": end, "domain": domain,
           "policy": {"p": _text(pol, "p").lower(), "sp": _text(pol, "sp").lower(), "pct": pct,
                      "adkim": _text(pol, "adkim").lower() or "r", "aspf": _text(pol, "aspf").lower() or "r"},
           "rows": []}
    for rec in _all(root, "record")[:MAX_RECORDS]:
        row, ids, auth = _child(rec, "row"), _child(rec, "identifiers"), _child(rec, "auth_results")
        ip = _text(row, "source_ip")
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            continue
        try:
            count = max(0, int(_text(row, "count", default="0")))
        except ValueError:
            count = 0
        if not count:
            continue
        ev = _child(row, "policy_evaluated")
        dkims = [{"domain": _text(d, "domain").lower()[:255], "selector": _text(d, "selector").lower()[:63], "result": _text(d, "result").lower()[:16]} for d in _all(auth, "dkim")][:8]
        spfs = [{"domain": _text(s, "domain").lower()[:255], "result": _text(s, "result").lower()[:16]} for s in _all(auth, "spf")][:4]
        dkim_ok, spf_ok = _text(ev, "dkim").lower() == "pass", _text(ev, "spf").lower() == "pass"
        out["rows"].append({"ip": ip, "count": count, "disposition": (_text(ev, "disposition").lower() or "none")[:16],
                            "dkim_aligned": dkim_ok, "spf_aligned": spf_ok, "passed": dkim_ok or spf_ok,
                            "header_from": (_text(ids, "header_from").lower() or domain)[:255],
                            "envelope_from": _text(ids, "envelope_from").lower()[:255],
                            "dkim": dkims, "spf": spfs,
                            "override": ", ".join(_text(r, "type") for r in _all(ev, "reason") if _text(r, "type"))[:120]})
    return out
