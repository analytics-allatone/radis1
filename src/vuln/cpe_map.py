"""Windows installed programs -> CPE vendor:product (v9.3).

A wrong match is worse than none. So the Uninstall-key DisplayName is never turned into a CPE by
guessing: only the curated rules below (NVD dictionary vendor:product pairs, names anchored, the
publisher checked where the name alone is ambiguous) and the rules an administrator adds under
Vulnerabilities → Sources & settings are used. Everything else is listed on the host as "not mapped"
(and counted), never matched.

Confidence of a mapping: "high" for a curated rule whose publisher also matched (or that needs
none), "medium" for a curated rule without the publisher check passing and for admin rules.
`version_parts` trims build suffixes the NVD does not use (VMware Tools 12.3.0.22234872 -> 12.3.0).
"""
from __future__ import annotations

import re
from typing import Optional

# (rule id, DisplayName regex, publisher regex or None, vendor, product, version_parts or None, version regex on name or None)
RULES = [
    ("chrome", r"^Google Chrome$", r"^Google", "google", "chrome", None, None),
    ("firefox", r"^Mozilla Firefox(?! ESR)\b", r"^Mozilla", "mozilla", "firefox", None, None),
    ("firefox-esr", r"^Mozilla Firefox ESR\b|^Mozilla Firefox .*\bESR\b", r"^Mozilla", "mozilla", "firefox_esr", None, None),
    ("thunderbird", r"^Mozilla Thunderbird\b", r"^Mozilla", "mozilla", "thunderbird", None, None),
    ("edge", r"^Microsoft Edge$", r"^Microsoft", "microsoft", "edge_chromium", None, None),
    ("vscode", r"^Microsoft Visual Studio Code\b", r"^Microsoft", "microsoft", "visual_studio_code", None, None),
    ("7zip", r"^7-Zip\b", r"Igor Pavlov", "7-zip", "7-zip", 2, None),
    ("notepadpp", r"^Notepad\+\+", r"Notepad\+\+", "notepad-plus-plus", "notepad\\+\\+", None, None),
    ("vlc", r"^VLC media player$", r"VideoLAN", "videolan", "vlc_media_player", 3, None),
    ("winrar", r"^WinRAR\b", r"win\.rar|RARLAB|Alexander Roshal", "rarlab", "winrar", 2, None),
    ("putty", r"^PuTTY release\b|^PuTTY \(?\d", r"Simon Tatham", "putty", "putty", 2, None),
    ("winscp", r"^WinSCP\b", r"Martin Prikryl", "winscp", "winscp", 3, None),
    ("filezilla", r"^FileZilla( Client)?\b(?! Server)", r"Tim Kosse|FileZilla", "filezilla-project", "filezilla_client", 3, None),
    ("wireshark", r"^Wireshark\b", r"Wireshark Foundation|The Wireshark", "wireshark", "wireshark", 3, None),
    ("acrobat-reader", r"^Adobe Acrobat Reader\b|^Adobe Acrobat Reader DC\b", r"^Adobe", "adobe", "acrobat_reader_dc", 3, None),
    ("acrobat", r"^Adobe Acrobat( DC)?( \(64-bit\))?$", r"^Adobe", "adobe", "acrobat_dc", 3, None),
    ("teamviewer", r"^TeamViewer\b", r"TeamViewer", "teamviewer", "teamviewer", 3, None),
    ("anydesk", r"^AnyDesk\b", r"AnyDesk|philandro", "anydesk", "anydesk", 3, None),
    ("python", r"^Python \d+\.\d+\.\d+ \((64|32)-bit\)$", r"Python Software Foundation", "python", "python", 3, None),
    ("nodejs", r"^Node\.js$", r"Node\.js Foundation|OpenJS", "nodejs", "node.js", 3, None),
    ("git", r"^Git( version [\d.]+)?$", r"The Git Development Community", "git-scm", "git", 3, None),
    ("openssl", r"^OpenSSL \d|^Win64 OpenSSL\b|^Win32 OpenSSL\b", r"OpenSSL|Shining Light", "openssl", "openssl", None, r"(\d+\.\d+\.\d+[a-z]?)"),
    ("postgresql", r"^PostgreSQL \d+\b", r"PostgreSQL Global Development Group", "postgresql", "postgresql", 2, None),
    ("mysql", r"^MySQL Server \d+\.\d+$", r"Oracle Corporation", "oracle", "mysql", 3, None),
    ("mariadb", r"^MariaDB \d+\.\d+", r"MariaDB Corporation", "mariadb", "mariadb", 3, None),
    ("tomcat", r"^Apache Tomcat \d+", r"Apache Software Foundation", "apache", "tomcat", 3, None),
    ("vmware-tools", r"^VMware Tools$", r"VMware|Broadcom", "vmware", "tools", 3, None),
    ("virtualbox", r"^Oracle VM VirtualBox\b|^Oracle VirtualBox\b", r"Oracle Corporation", "oracle", "vm_virtualbox", 3, None),
    ("keepass", r"^KeePass Password Safe 2\b", r"Dominik Reichl", "keepass", "keepass", 3, None),
    ("libreoffice", r"^LibreOffice \d", r"The Document Foundation", "libreoffice", "libreoffice", 3, None),
    ("foxit", r"^Foxit PDF Reader$|^Foxit Reader$", r"Foxit Software", "foxit", "pdf_reader", 3, None),
    ("docker", r"^Docker Desktop$", r"Docker Inc", "docker", "desktop", 3, None),
    ("openvpn", r"^OpenVPN \d+\.\d+\.\d+", r"OpenVPN", "openvpn", "openvpn", 3, r"^OpenVPN (\d+\.\d+\.\d+)"),
    ("opera", r"^Opera Stable \d", r"Opera Software", "opera", "opera_browser", None, None),
    ("forticlient", r"^FortiClient\b", r"Fortinet", "fortinet", "forticlient", 3, None),
    ("globalprotect", r"^GlobalProtect$", r"Palo Alto Networks", "paloaltonetworks", "globalprotect", 3, None),
    ("anyconnect", r"^Cisco AnyConnect Secure Mobility Client$", r"Cisco", "cisco", "anyconnect_secure_mobility_client", 3, None),
    ("cisco-secure-client", r"^Cisco Secure Client\b", r"Cisco", "cisco", "secure_client", 3, None),
    ("citrix-workspace", r"^Citrix Workspace( app)?\b", r"Citrix", "citrix", "workspace", 3, None),
]
_COMPILED = [(rid, re.compile(n, re.I), re.compile(p, re.I) if p else None, v, pr, parts, re.compile(vr) if vr else None)
             for rid, n, p, v, pr, parts, vr in RULES]


def _trim(version: str, parts: Optional[int]) -> str:
    v = (version or "").strip()
    v = re.sub(r"[\s(].*$", "", v)                       # "15.4-1" stays, "8.6.2 (64-bit)" -> "8.6.2"
    if parts:
        segs = re.split(r"\.", re.sub(r"-.*$", "", v))
        v = ".".join(segs[:parts])
    return v


def compile_custom(rules: list) -> list:
    """Admin rules [{pattern, publisher?, vendor, product}] -> compiled (invalid regex skipped)."""
    out = []
    for i, r in enumerate(rules or []):
        try:
            pat = re.compile(str(r.get("pattern") or ""), re.I)
            pub = re.compile(str(r["publisher"]), re.I) if r.get("publisher") else None
        except re.error:
            continue
        vendor, product = str(r.get("vendor") or "").strip().lower(), str(r.get("product") or "").strip().lower()
        if not r.get("pattern") or not re.fullmatch(r"[a-z0-9_\-.\\+!~]+", vendor or "-") or not re.fullmatch(r"[a-z0-9_\-.\\+!~]+", product or "-"):
            continue
        out.append((f"custom-{i + 1}", pat, pub, vendor, product, None, None))
    return out


def map_program(item: dict, custom: Optional[list] = None) -> Optional[dict]:
    """One registry program -> {vendor, product, version, rule, confidence} or None (not mapped)."""
    name = str(item.get("name") or "").strip()
    publisher = str(item.get("vendor") or "").strip()
    for rules, is_custom in (((custom or []), True), (_COMPILED, False)):     # admin rules win
        for rid, pat, pub, vendor, product, parts, vre in rules:
            if not pat.search(name):
                continue
            pub_ok = pub is None or bool(publisher and pub.search(publisher))
            if not is_custom and pub is not None and publisher and not pub_ok:
                continue                                     # a publisher that contradicts the rule: not this product
            version = item.get("version") or ""
            if vre is not None:
                m = vre.search(name)
                version = m.group(1) if m else version
            version = _trim(version, parts)
            if not version or not version[0].isdigit():
                return {"vendor": vendor, "product": product, "version": None, "rule": rid, "confidence": None,
                        "note": "no usable version"}
            conf = "medium" if is_custom or not pub_ok else "high"
            return {"vendor": vendor, "product": product, "version": version, "rule": rid, "confidence": conf}
    return None
