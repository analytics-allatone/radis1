"""Pure helpers shared by the scorer and the connectors. No I/O.

    split_addr("Alice <a@x.com>")        -> ("Alice", "a@x.com")
    domain_of("a@Sub.X.com")             -> "sub.x.com"
    registrable("mail.corp.co.uk")       -> "corp.co.uk"
    parse_auth(headers)                  -> {"spf": "pass", "dkim": "fail", "dmarc": "fail", ...}
    extract_links(html, text)            -> [{"url", "host", "text"}]
    html_to_text(html)                   -> visible text, scripts/styles dropped
"""
from __future__ import annotations

import ipaddress
import re
from email.header import decode_header, make_header
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from typing import Iterable, Optional
from urllib.parse import urlsplit

# second-level registries under which the registrable domain has three labels
_SLD = {"co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "net.in", "org.in", "gov.in", "ac.in", "firm.in",
        "gen.in", "ind.in", "com.au", "net.au", "org.au", "co.nz", "co.jp", "co.za", "com.br", "com.cn",
        "com.sg", "com.my", "com.mx", "com.tr", "com.sa", "co.id", "co.kr", "com.hk", "com.tw", "com.ar"}


def decode_mime(value: Optional[str]) -> str:
    """=?utf-8?B?...?= encoded-words → text. Never raises."""
    if not value:
        return ""
    try:
        return str(make_header(decode_header(value)))
    except Exception:  # noqa: BLE001
        return value


def split_addr(value: Optional[str]) -> tuple[str, str]:
    name, addr = parseaddr(decode_mime(value or ""))
    return (name or "").strip().strip('"'), (addr or "").strip().lower()


def split_addrs(value: Optional[str]) -> list[str]:
    return [a.strip().lower() for _, a in getaddresses([decode_mime(value or "")]) if a and "@" in a]


def domain_of(addr: Optional[str]) -> str:
    addr = (addr or "").strip().lower().strip("<>")
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].rstrip(".")


def registrable(host: Optional[str]) -> str:
    host = (host or "").lower().rstrip(".")
    labels = [x for x in host.split(".") if x]
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in _SLD:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address((host or "").strip("[]"))
        return True
    except ValueError:
        return False


_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10")]


def is_private_ip(ip: Optional[str]) -> bool:
    """Internal address (RFC 1918, CGNAT, loopback, link-local, ULA). Documentation
    ranges count as external so they behave like the internet hosts they stand for."""
    try:
        p = ipaddress.ip_address((ip or "").strip("[]"))
    except ValueError:
        return False
    if p.version == 6 and p.ipv4_mapped:
        p = p.ipv4_mapped
    return any(p in n for n in _INTERNAL_NETS if n.version == p.version)


def in_domains(domain: str, domains: Iterable[str]) -> bool:
    """domain equals or is a subdomain of one of `domains`."""
    domain = (domain or "").lower().rstrip(".")
    for d in domains:
        d = (d or "").lower().strip().lstrip("@").rstrip(".")
        if d and (domain == d or domain.endswith("." + d)):
            return True
    return False


# ── headers ──────────────────────────────────────────────────────────────

def header_list(headers) -> list[tuple[str, str]]:
    """Accepts [[name, value]], [{"name", "value"}] (Graph / Gmail) or a dict."""
    out: list[tuple[str, str]] = []
    if not headers:
        return out
    if isinstance(headers, dict):
        return [(str(k), str(v)) for k, v in headers.items()]
    for h in headers:
        if isinstance(h, dict):
            out.append((str(h.get("name", "")), str(h.get("value", ""))))
        elif isinstance(h, (list, tuple)) and len(h) >= 2:
            out.append((str(h[0]), str(h[1])))
    return out


def hget(headers: list[tuple[str, str]], name: str) -> Optional[str]:
    name = name.lower()
    for k, v in headers:
        if k.lower() == name:
            return v
    return None


def hget_all(headers: list[tuple[str, str]], name: str) -> list[str]:
    name = name.lower()
    return [v for k, v in headers if k.lower() == name]


_AR_METHOD = re.compile(r"\b(spf|dkim|dmarc|compauth|arc)\s*=\s*([a-z]+)", re.I)
_RSPF = re.compile(r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.I)


def parse_auth(headers) -> dict:
    """SPF / DKIM / DMARC verdicts as stamped by the receiving MTA.

    Uses the topmost Authentication-Results (added by the organisation's own
    border: Exchange Online Protection, Gmail, or the on-prem filter), falls
    back to ARC-Authentication-Results, and to Received-SPF for SPF.
    DKIM: any pass wins; otherwise the first result is kept.
    """
    hs = header_list(headers)
    out = {"spf": None, "dkim": None, "dmarc": None, "compauth": None, "source": None, "raw": None}
    ar = hget_all(hs, "Authentication-Results")
    src = "Authentication-Results"
    if not ar:
        ar = hget_all(hs, "ARC-Authentication-Results")
        src = "ARC-Authentication-Results"
    if ar:
        top = ar[0]
        out["raw"] = top[:1000]
        out["source"] = src
        dkims = []
        for m in _AR_METHOD.finditer(top):
            method, res = m.group(1).lower(), m.group(2).lower()
            if method == "dkim":
                dkims.append(res)
            elif method in out and out[method] is None:
                out[method] = res
        if dkims:
            out["dkim"] = "pass" if "pass" in dkims else dkims[0]
    if out["spf"] is None:
        rs = hget(hs, "Received-SPF")
        if rs:
            m = _RSPF.match(rs)
            if m:
                out["spf"] = m.group(1).lower()
                out["source"] = out["source"] or "Received-SPF"
    return out


# ── HTML → links + text ──────────────────────────────────────────────────

class _LinkText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[dict] = []
        self.text: list[str] = []
        self._a: Optional[dict] = None
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in ("script", "style", "head", "title"):
            self._skip += 1
        elif tag == "a":
            href = dict(attrs).get("href")
            self._a = {"url": (href or "").strip(), "text": ""}
        elif tag in ("br", "p", "div", "tr", "li", "h1", "h2", "h3", "table"):
            self.text.append("\n")

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in ("script", "style", "head", "title"):
            self._skip = max(0, self._skip - 1)
        elif tag == "a" and self._a is not None:
            if self._a["url"]:
                self._a["text"] = re.sub(r"\s+", " ", self._a["text"]).strip()[:300]
                self.links.append(self._a)
            self._a = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._a is not None:
            self._a["text"] += data


_URL_RX = re.compile(r"""\b((?:https?|ftp)://[^\s<>"'`)\]]+|www\.[^\s<>"'`)\]]+)""", re.I)


def html_to_text(html: Optional[str]) -> str:
    if not html:
        return ""
    p = _LinkText()
    try:
        p.feed(html)
        p.close()
    except Exception:  # noqa: BLE001
        return re.sub(r"<[^>]+>", " ", html)
    txt = "".join(p.text)
    txt = re.sub(r"[ \t\r\f\v]+", " ", txt)
    return re.sub(r"\n\s*\n+", "\n\n", txt).strip()


def host_of(url: str) -> str:
    u = url.strip()
    if u.lower().startswith("www."):
        u = "http://" + u
    try:
        return (urlsplit(u).hostname or "").lower()
    except ValueError:
        return ""


def extract_links(html: Optional[str], text: Optional[str] = None, limit: int = 200) -> list[dict]:
    """Every link with its anchor text (HTML) plus bare URLs in the text body.
    Only http(s)/ftp/www and dangerous schemes (javascript:, data:) are kept."""
    links: list[dict] = []
    seen: set[str] = set()
    if html:
        p = _LinkText()
        try:
            p.feed(html)
            p.close()
        except Exception:  # noqa: BLE001
            pass
        for a in p.links:
            url = a["url"]
            low = url.lower()
            if low.startswith(("mailto:", "tel:", "#", "cid:")):
                continue
            key = url + "\x00" + a["text"]
            if key in seen:
                continue
            seen.add(key)
            links.append({"url": url[:2000], "host": host_of(url), "text": a["text"]})
        for m in _URL_RX.finditer(html_to_text(html)):
            url = m.group(1).rstrip(".,;:!?")
            # a URL shown as anchor text is the anchor's label, not a separate link
            if not any(x["url"] == url or url in x["text"] for x in links):
                links.append({"url": url[:2000], "host": host_of(url), "text": ""})
    if text:
        for m in _URL_RX.finditer(text):
            url = m.group(1).rstrip(".,;:!?")
            if not any(x["url"] == url for x in links):
                links.append({"url": url[:2000], "host": host_of(url), "text": ""})
    return links[:limit]


def file_ext(name: Optional[str]) -> str:
    name = (name or "").strip().lower().rstrip(". ")
    return name.rsplit(".", 1)[1] if "." in name else ""
