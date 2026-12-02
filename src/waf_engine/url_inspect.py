"""WAF-style URL inspection.

Takes a URL (or "METHOD url" request line), decodes it the way an attacker
would hope a server does (double URL-decode, plus-space), and runs the same
signature categories the WAF enforces — SQLi, XSS, RCE, LFI/traversal,
protocol abuse, scanner probes — plus URL-reputation heuristics (IP-literal
hosts, punycode, userinfo tricks, risky TLDs, SSRF/open-redirect targets).

Pure function, no I/O: `inspect_url(raw)` → dict(verdict, score, findings…).
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, unquote_plus

SEV_SCORE = {"low": 10, "medium": 25, "high": 45, "critical": 70}

# (kind, severity, name, compiled regex) — matched against the DECODED
# path?query#fragment, lower-cased.
SIGNATURES: list[tuple[str, str, str, re.Pattern]] = [
    # SQL injection
    ("sqli", "high", "UNION-based SQL injection",
     re.compile(r"union(\s|/\*.*?\*/)+(all(\s|/\*.*?\*/)+)?select")),
    ("sqli", "high", "Boolean/quote injection",
     re.compile(r"('|%27|\")\s*(or|and)\s*[\w'\"]+\s*=\s*[\w'\"]|'\s*or\s*'?1'?\s*=\s*'?1")),
    ("sqli", "high", "Time-based SQL injection",
     re.compile(r"\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(")),
    ("sqli", "medium", "SQL metadata probe",
     re.compile(r"\b(information_schema|sysobjects|pg_catalog|mysql\.user)\b")),
    ("sqli", "medium", "Stacked query / comment trick",
     re.compile(r";\s*(drop|insert|update|delete)\s|--\s*$|#\s*$|/\*!")),
    # XSS
    ("xss", "high", "Script tag injection",
     re.compile(r"<\s*script|%3cscript")),
    ("xss", "high", "Event-handler injection",
     re.compile(r"\bon(error|load|click|mouseover|focus|pointerover)\s*=")),
    ("xss", "medium", "JavaScript URI / eval sink",
     re.compile(r"javascript\s*:|\beval\s*\(|document\.(cookie|location)|window\.location")),
    ("xss", "medium", "SVG/iframe vector",
     re.compile(r"<\s*(svg|iframe|img|body|embed)[^>]*>")),
    # Traversal / LFI / RFI
    ("lfi", "high", "Path traversal",
     re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.%2e/|%252e%252e)")),
    ("lfi", "critical", "Sensitive file target",
     re.compile(r"/etc/(passwd|shadow)|boot\.ini|win\.ini|id_rsa|\.htpasswd")),
    ("lfi", "high", "PHP wrapper / remote include",
     re.compile(r"\b(php|data|expect|zip|phar)://|\bfile://")),
    # RCE / command injection
    ("rce", "critical", "Command injection",
     re.compile(r"(;|\||\$\(|`|%60|&&)\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh|cmd(\.exe)?|powershell)\b")),
    ("rce", "critical", "Code evaluation payload",
     re.compile(r"\b(system|exec|passthru|shell_exec|popen|proc_open)\s*\(|\{\{.*\}\}|\$\{.*\}")),
    ("rce", "high", "Log4Shell / JNDI probe",
     re.compile(r"\$%7bjndi|\$\{\s*(jndi|ctx|env|sys|lower|upper|date|main|\$\{)")),
    # v9.6.1: template injection (Jinja / Twig / ERB / FreeMarker), as in the gateway's glx-rce rules
    ("rce", "high", "Server-side template injection",
     re.compile(r"\{\{[^}]*(__|\d\s*[*+/%-]\s*\d|\b(config|self|request|lipsum|cycler|joiner|namespace|class|mro|globals)\b)[^}]*\}\}"
                r"|<%=?[^%]*(\d\s*[*+/%-]\s*\d|system|exec|eval|`)[^%]*%>|\$\{[^}]*(\d\s*[*+/%-]\s*\d|getclass|runtime|\?new)[^}]*\}")),
    # protocol abuse
    ("protocol", "medium", "Null byte / CRLF injection",
     re.compile(r"%00|%0d%0a|\r\n")),
    ("protocol", "medium", "Double-encoding evasion",
     re.compile(r"%25(2e|2f|27|3c|3e|5c)")),
    # scanner / recon probes
    ("scanner", "medium", "Secrets / VCS probe",
     re.compile(r"/\.(env|git|svn|aws|ssh)\b|/(composer\.json|web\.config|\.htaccess)$")),
    ("scanner", "medium", "Admin-panel probe",
     re.compile(r"/(phpmyadmin|wp-login\.php|wp-admin|adminer|manager/html|solr/admin|actuator)\b")),
    ("scanner", "low", "Backup/debug file probe",
     re.compile(r"\.(bak|old|swp|sql|tar\.gz|zip)$|/(debug|test|phpinfo)\.php$")),
    # SSRF / open redirect
    ("ssrf", "critical", "Cloud metadata target",
     re.compile(r"169\.254\.169\.254|metadata\.google\.internal|metadata/latest")),
    ("ssrf", "high", "Internal-service URL scheme in parameter",                     # v9.6.1
     re.compile(r"=(gopher|dict|ldaps?|tftp|jar|netdoc|sftp|smb|smtp|imap)(://|%3a%2f%2f)")),
    ("ssrf", "medium", "Reserved or internal hostname in parameter",                    # v9.6.1
     re.compile(r"=(https?(://|%3a%2f%2f))[^/&%?#]*\.(invalid|test|localhost|local|internal|lan|corp|intranet|onion)([/&%?#:]|$)")),
    ("ssrf", "high", "Internal-host target in parameter",
     re.compile(r"=(https?(://|%3a%2f%2f))?(localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})")),
    ("redirect", "medium", "Open-redirect pattern",
     re.compile(r"[?&](url|next|redirect|redirect_uri|return|returnurl|dest|goto|continue)=https?(://|%3a%2f%2f)")),
]

RISKY_TLDS = {"tk", "ml", "ga", "cf", "gq", "top", "xyz", "zip", "mov", "click",
              "work", "country", "lol", "icu", "rest", "cam"}
PHISH_HOST_WORDS = re.compile(
    r"(login|signin|verify|secure|account|update|wallet|banking|password|support)[-.]")


def _double_decode(s: str) -> str:
    out = unquote_plus(s)
    return unquote_plus(out)


def _host_findings(host: str, port: int | None, userinfo: bool) -> list[dict]:
    f: list[dict] = []
    if not host:
        return f
    try:
        ipaddress.ip_address(host)
        f.append({"kind": "reputation", "severity": "medium",
                  "name": "IP-literal host",
                  "evidence": host,
                  "note": "Legitimate services are rarely addressed by bare IP in a shared link."})
    except ValueError:
        pass
    if userinfo:
        f.append({"kind": "reputation", "severity": "high",
                  "name": "Userinfo (@) in URL",
                  "evidence": "user@host trick",
                  "note": "Everything before @ is ignored by the browser — classic lure to fake the real domain."})
    if host.startswith("xn--") or ".xn--" in host:
        f.append({"kind": "reputation", "severity": "medium",
                  "name": "Punycode (IDN) host", "evidence": host,
                  "note": "Internationalised domain — check for homoglyph impersonation."})
    if host.count(".") >= 4:
        f.append({"kind": "reputation", "severity": "low",
                  "name": "Deeply nested subdomains", "evidence": host,
                  "note": "Long subdomain chains often hide the real registrable domain."})
    tld = host.rsplit(".", 1)[-1].lower()
    if tld in RISKY_TLDS:
        f.append({"kind": "reputation", "severity": "low",
                  "name": f"High-abuse TLD .{tld}", "evidence": host,
                  "note": "This TLD appears disproportionately in phishing/malware campaigns."})
    if PHISH_HOST_WORDS.search(host):
        f.append({"kind": "reputation", "severity": "medium",
                  "name": "Credential-lure wording in host", "evidence": host,
                  "note": "Hosts like secure-login-… imitate authentication pages."})
    if port and port not in (80, 443, 8080, 8443):
        f.append({"kind": "reputation", "severity": "low",
                  "name": f"Unusual port {port}", "evidence": f"{host}:{port}",
                  "note": "Non-standard ports are common in C2/staging URLs."})
    return f


def inspect_url(raw: str) -> dict:
    raw = (raw or "").strip()
    method = "GET"
    m = re.match(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(.+)$", raw, re.I)
    if m:
        method, raw = m.group(1).upper(), m.group(2).strip()
    if raw and "://" not in raw and not raw.startswith("/"):
        raw = "http://" + raw

    parts = urlsplit(raw)
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None

    target = "?".join(x for x in (parts.path, parts.query) if x)
    if parts.fragment:
        target += "#" + parts.fragment
    decoded = _double_decode(target).lower()

    findings: list[dict] = []
    if parts.scheme and parts.scheme not in ("http", "https"):
        findings.append({"kind": "reputation", "severity": "high",
                         "name": f"Non-web scheme {parts.scheme}:",
                         "evidence": parts.scheme + "://",
                         "note": "data:/file:/javascript: URLs in links are a delivery trick, not a web page."})
    findings += _host_findings(host, port, "@" in parts.netloc)

    for kind, sev, name, rx in SIGNATURES:
        hit = rx.search(decoded)
        if hit:
            start = max(0, hit.start() - 20)
            findings.append({"kind": kind, "severity": sev, "name": name,
                             "evidence": decoded[start:hit.end() + 20][:120]})

    score = min(100, sum(SEV_SCORE[f["severity"]] for f in findings))
    verdict = ("malicious" if score >= 60
               else "suspicious" if score >= 20
               else "clean")
    categories = sorted({f["kind"] for f in findings})
    return {"method": method, "url": raw, "host": host,
            "decoded_target": decoded[:500] or "/",
            "verdict": verdict, "score": score,
            "categories": categories, "findings": findings}
