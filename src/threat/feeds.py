"""Free public threat feeds (v9.1): catalogue, one parser per format, fetch.

Every parser is a pure function `text -> list[dict]` with the keys
    type, value, verdict, score, categories, tags, malware_family, first_seen, raw
so the formats are unit-tested from format samples without any network. The
catalogue entries are the ONLY feeds the engine downloads; the admin switches
them on/off and sets the schedule on /app/threat → Sources.

Source ids are ≤ 9 characters: `blocked_ips.source` is String(16) and holds
`threat:<source_id>` (so "threat:threatfox" fits, "threat:blocklist.de" would not).

Formats (samples in src/tests/test_threat_feeds.py):
  urlhaus    CSV  "# id","dateadded","url","url_status","last_online","threat","tags","urlhaus_link","reporter"
  feodo      CSV  # first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware
  threatfox  CSV  "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias",
                  "malware_printable","last_seen_utc","confidence_level","reference","tags","anonymous","reporter"
  sslbl      CSV  # Firstseen,DstIP,DstPort
  spamhaus   TXT  "1.10.16.0/20 ; SBL256894"   (DROP; EDROP was merged into DROP in 2024 — same format)
  cins       TXT  one IPv4 per line
  blocklist  TXT  one IP per line (lists.blocklist.de/lists/all.txt)
  tor        TXT  one IP per line (check.torproject.org/torbulkexitlist)
  et         TXT  one IP per line, # comments (rules.emergingthreats.net/blockrules/compromised-ips.txt)
"""
from __future__ import annotations

import csv
import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

import httpx

FETCH_TIMEOUT = 60.0
MAX_BYTES = 64 * 1024 * 1024

# abuse.ch feeds answer plain downloads without a key today; an `Auth-Key` (free account at
# https://auth.abuse.ch) is sent when the admin stores one — their API has required it since 2024.
CATALOG: dict[str, dict] = {
    "urlhaus": {"name": "abuse.ch URLhaus (malware URLs)", "url": "https://urlhaus.abuse.ch/downloads/csv_recent/",
                "types": ["url", "domain"], "ttl_hours": 72, "auth": "abusech"},
    "feodo": {"name": "abuse.ch Feodo Tracker (botnet C2 IPs)", "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
              "types": ["ip"], "ttl_hours": 48, "auth": "abusech"},
    "threatfox": {"name": "abuse.ch ThreatFox (IOCs)", "url": "https://threatfox.abuse.ch/export/csv/recent/",
                  "types": ["ip", "domain", "url", "sha256", "md5"], "ttl_hours": 72, "auth": "abusech"},
    "sslbl": {"name": "abuse.ch SSL Blacklist (botnet C2 IPs)", "url": "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
              "types": ["ip"], "ttl_hours": 48, "auth": "abusech"},
    "spamhaus": {"name": "Spamhaus DROP (hijacked / criminal netblocks)", "url": "https://www.spamhaus.org/drop/drop.txt",
                 "types": ["cidr"], "ttl_hours": 48},
    "cins": {"name": "CINS Army (active attackers)", "url": "https://cinsscore.com/list/ci-badguys.txt",
             "types": ["ip"], "ttl_hours": 24},
    "blocklist": {"name": "blocklist.de (reported attackers)", "url": "https://lists.blocklist.de/lists/all.txt",
                  "types": ["ip"], "ttl_hours": 24},
    "tor": {"name": "Tor exit nodes", "url": "https://check.torproject.org/torbulkexitlist",
            "types": ["ip"], "ttl_hours": 6},
    "et": {"name": "Emerging Threats compromised IPs", "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
           "types": ["ip"], "ttl_hours": 24},
}

_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MD5 = re.compile(r"^[0-9a-f]{32}$")
_SHA1 = re.compile(r"^[0-9a-f]{40}$")


# ── value normalisation (shared with store.py) ──────────────────────────
def norm_ip(v: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(v.strip()))
    except ValueError:
        return None


def norm_cidr(v: str) -> Optional[str]:
    try:
        n = ipaddress.ip_network(v.strip(), strict=False)
    except ValueError:
        return None
    return str(n)


def norm_domain(v: str) -> Optional[str]:
    d = (v or "").strip().lower().rstrip(".")
    if d.startswith("*."):
        d = d[2:]
    if not d or norm_ip(d) or not _DOMAIN.match(d):
        return None
    return d


def norm_url(v: str) -> Optional[str]:
    u = (v or "").strip()
    if not u or " " in u or len(u) > 2048:
        return None
    if "://" not in u:
        u = "http://" + u
    scheme, rest = u.split("://", 1)
    if scheme.lower() not in ("http", "https", "ftp"):
        return None
    host, sep, path = rest.partition("/")
    host = host.lower()
    if not host:
        return None
    return f"{scheme.lower()}://{host}{sep}{path}"


def host_of_url(url: str) -> Optional[str]:
    try:
        rest = url.split("://", 1)[1]
    except IndexError:
        return None
    host = rest.split("/", 1)[0].split("@")[-1]
    if host.startswith("["):
        return host[1:host.find("]")] if "]" in host else None
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def norm_hash(v: str) -> tuple[Optional[str], Optional[str]]:
    h = (v or "").strip().lower()
    if _SHA256.match(h):
        return "sha256", h
    if _MD5.match(h):
        return "md5", h
    return None, None


def classify(value: str) -> tuple[Optional[str], Optional[str]]:
    """Guess the indicator type of a free-text value: (type, canonical value)."""
    v = (value or "").strip()
    if not v:
        return None, None
    if norm_ip(v):
        return "ip", norm_ip(v)
    if "/" in v and norm_cidr(v) and "://" not in v:
        return "cidr", norm_cidr(v)
    t, h = norm_hash(v)
    if t:
        return t, h
    if "://" in v or "/" in v:
        u = norm_url(v)
        return ("url", u) if u else (None, None)
    d = norm_domain(v)
    return ("domain", d) if d else (None, None)


def _ts(s: Optional[str]) -> Optional[datetime]:
    s = (s or "").strip()
    if not s:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _csv_rows(text: str, expect_header: bool) -> tuple[list[str], list[list[str]]]:
    """abuse.ch CSV: '#' comment lines, the header may itself be a '# a,b,c' comment."""
    header: list[str] = []
    rows: list[list[str]] = []
    lines = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            body = line.lstrip("#").strip()
            toks = [h.strip().strip('"').lower() for h in body.split(",")]
            if len(toks) >= 3 and not header and expect_header and all(re.match(r"^[a-z_]+$", t) for t in toks):
                header = toks
            continue
        lines.append(line)
    for rec in csv.reader(lines, skipinitialspace=True):
        if not rec:
            continue
        cells = [c.strip() for c in rec]
        if not header and expect_header and cells and cells[0].strip('"').lower() in ("id", "first_seen_utc", "firstseen"):
            header = [c.strip('"').lower() for c in cells]
            continue
        rows.append(cells)
    return header, rows


def _ind(type_: str, value: str, verdict: str, score: int, categories=None, tags=None, family=None,
         first_seen=None, raw=None) -> dict:
    return {"type": type_, "value": value, "verdict": verdict, "score": int(score),
            "categories": sorted({c for c in (categories or []) if c}), "tags": sorted({t for t in (tags or []) if t})[:20],
            "malware_family": (family or None), "first_seen": first_seen, "raw": raw or {}}


# ── parsers ──────────────────────────────────────────────────────────────
def parse_urlhaus(text: str) -> list[dict]:
    header, rows = _csv_rows(text, True)
    idx = {h: i for i, h in enumerate(header)} if header else {"id": 0, "dateadded": 1, "url": 2, "url_status": 3,
                                                               "last_online": 4, "threat": 5, "tags": 6}
    out: list[dict] = []
    for r in rows:
        if len(r) < 4:
            continue
        g = lambda k: r[idx[k]] if k in idx and idx[k] < len(r) else ""  # noqa: E731
        url = norm_url(g("url"))
        if not url:
            continue
        status = g("url_status").lower()
        tags = [t for t in g("tags").split(",") if t and t != "None"]
        online = status == "online"
        out.append(_ind("url", url, "malicious", 90 if online else 70, [g("threat") or "malware_download"], tags,
                        None, _ts(g("dateadded")), {"status": status, "urlhaus_id": g("id"), "reporter": g("reporter")}))
    return out


def parse_feodo(text: str) -> list[dict]:
    header, rows = _csv_rows(text, True)
    idx = {h: i for i, h in enumerate(header)} if header else {"first_seen_utc": 0, "dst_ip": 1, "dst_port": 2,
                                                               "c2_status": 3, "last_online": 4, "malware": 5}
    out = []
    for r in rows:
        if len(r) < 2:
            continue
        g = lambda k: r[idx[k]] if k in idx and idx[k] < len(r) else ""  # noqa: E731
        ip = norm_ip(g("dst_ip"))
        if not ip:
            continue
        online = g("c2_status").lower() == "online"
        out.append(_ind("ip", ip, "malicious", 95 if online else 75, ["c2", "botnet"], [g("malware")], g("malware"),
                        _ts(g("first_seen_utc")), {"port": g("dst_port"), "c2_status": g("c2_status"), "last_online": g("last_online")}))
    return out


_TF_TYPES = {"ip:port": "ip", "domain": "domain", "url": "url", "sha256_hash": "sha256", "md5_hash": "md5"}


def parse_threatfox(text: str) -> list[dict]:
    header, rows = _csv_rows(text, True)
    idx = {h: i for i, h in enumerate(header)} if header else {
        "first_seen_utc": 0, "ioc_id": 1, "ioc_value": 2, "ioc_type": 3, "threat_type": 4, "fk_malware": 5,
        "malware_alias": 6, "malware_printable": 7, "last_seen_utc": 8, "confidence_level": 9, "reference": 10, "tags": 11}
    out = []
    for r in rows:
        if len(r) < 5:
            continue
        g = lambda k: r[idx[k]].strip('"') if k in idx and idx[k] < len(r) else ""  # noqa: E731
        t = _TF_TYPES.get(g("ioc_type").lower())
        if not t:
            continue
        raw_v = g("ioc_value")
        if t == "ip":
            v = norm_ip(raw_v.rsplit(":", 1)[0] if raw_v.count(":") == 1 else raw_v)
        elif t == "domain":
            v = norm_domain(raw_v)
        elif t == "url":
            v = norm_url(raw_v)
        else:
            v = norm_hash(raw_v)[1]
        if not v:
            continue
        try:
            conf = int(g("confidence_level") or 50)
        except ValueError:
            conf = 50
        fam = g("malware_printable") or g("fk_malware")
        tags = [x for x in g("tags").split(",") if x and x != "None"]
        out.append(_ind(t, v, "malicious" if conf >= 50 else "suspicious", max(40, min(100, conf)),
                        [g("threat_type") or "ioc"], tags, fam, _ts(g("first_seen_utc")),
                        {"ioc_id": g("ioc_id"), "reference": g("reference"), "port": raw_v.rsplit(":", 1)[1] if t == "ip" and raw_v.count(":") == 1 else None}))
    return out


def parse_sslbl(text: str) -> list[dict]:
    header, rows = _csv_rows(text, True)
    idx = {h: i for i, h in enumerate(header)} if header else {"firstseen": 0, "dstip": 1, "dstport": 2}
    out = []
    for r in rows:
        g = lambda k: r[idx[k]] if k in idx and idx[k] < len(r) else ""  # noqa: E731
        ip = norm_ip(g("dstip") or (r[1] if len(r) > 1 else ""))
        if not ip:
            continue
        out.append(_ind("ip", ip, "malicious", 85, ["c2", "ssl_blacklist"], [], None, _ts(g("firstseen")),
                        {"port": g("dstport")}))
    return out


def parse_spamhaus_drop(text: str) -> list[dict]:
    out = []
    for raw in text.splitlines():
        line = raw.split(";", 1)
        cidr = norm_cidr(line[0].strip()) if line[0].strip() and not line[0].lstrip().startswith(";") else None
        if not cidr:
            continue
        sbl = line[1].strip() if len(line) > 1 else ""
        out.append(_ind("cidr", cidr, "malicious", 80, ["hijacked_netblock", "spam"], [sbl] if sbl else [], None, None,
                        {"sbl": sbl}))
    return out


def _parse_ip_lines(text: str, categories: list[str], score: int, verdict: str = "malicious") -> list[dict]:
    out = []
    seen = set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        v = norm_cidr(line) if "/" in line else norm_ip(line)
        if not v or v in seen:
            continue
        seen.add(v)
        out.append(_ind("cidr" if "/" in v else "ip", v, verdict, score, categories))
    return out


def parse_cins(text: str) -> list[dict]:
    return _parse_ip_lines(text, ["attacker", "scanner"], 75)


def parse_blocklist_de(text: str) -> list[dict]:
    return _parse_ip_lines(text, ["attacker", "brute_force"], 70)


def parse_tor_exits(text: str) -> list[dict]:
    return _parse_ip_lines(text, ["tor_exit", "anonymizer"], 40, "suspicious")


def parse_et_compromised(text: str) -> list[dict]:
    return _parse_ip_lines(text, ["compromised_host"], 75)


PARSERS: dict[str, Callable[[str], list[dict]]] = {
    "urlhaus": parse_urlhaus, "feodo": parse_feodo, "threatfox": parse_threatfox, "sslbl": parse_sslbl,
    "spamhaus": parse_spamhaus_drop, "cins": parse_cins, "blocklist": parse_blocklist_de, "tor": parse_tor_exits,
    "et": parse_et_compromised,
}


def parse(feed_id: str, text: str) -> list[dict]:
    """Parse one feed's download; unknown feed → ValueError."""
    fn = PARSERS.get(feed_id)
    if not fn:
        raise ValueError(f"unknown feed '{feed_id}'")
    return fn(text)


class FeedError(Exception):
    pass


async def fetch(feed_id: str, url: Optional[str] = None, auth_key: Optional[str] = None,
                client: Optional[httpx.AsyncClient] = None) -> tuple[list[dict], dict]:
    """Download and parse one feed. Returns (indicators, {"bytes", "url", "status"}).
    Raises FeedError with a readable reason (HTTP status, empty answer, parse errors)."""
    meta = CATALOG.get(feed_id)
    if not meta:
        raise FeedError(f"unknown feed '{feed_id}'")
    url = url or meta["url"]
    headers = {"User-Agent": "GuardLynx-threat/9.1", "Accept": "text/plain, text/csv, */*"}
    if auth_key and meta.get("auth") == "abusech":
        headers["Auth-Key"] = auth_key
    own = client is None
    client = client or httpx.AsyncClient(timeout=FETCH_TIMEOUT, follow_redirects=True)
    try:
        r = await client.get(url, headers=headers)
    except httpx.HTTPError as e:
        raise FeedError(f"download failed: {e.__class__.__name__}: {e}") from e
    finally:
        if own:
            await client.aclose()
    if r.status_code == 401 or r.status_code == 403:
        raise FeedError(f"HTTP {r.status_code} — the feed refused the download"
                        + (" (abuse.ch feeds need an Auth-Key from https://auth.abuse.ch — add it to the source)" if meta.get("auth") == "abusech" else ""))
    if r.status_code != 200:
        raise FeedError(f"HTTP {r.status_code} from {url}")
    if len(r.content) > MAX_BYTES:
        raise FeedError(f"feed too large ({len(r.content)} bytes)")
    text = r.content.decode("utf-8", "replace")
    if not text.strip():
        raise FeedError("empty answer from the feed")
    inds = parse(feed_id, text)
    if not inds and len(text) > 2000:
        raise FeedError("the download did not parse as the expected format (0 indicators) — the feed layout may have changed")
    return inds, {"bytes": len(r.content), "url": url, "status": r.status_code}


def expiry(feed_id: str, now: Optional[datetime] = None) -> datetime:
    hours = CATALOG.get(feed_id, {}).get("ttl_hours", 48)
    return (now or datetime.now(timezone.utc)) + timedelta(hours=hours)
