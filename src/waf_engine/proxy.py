"""
waf_engine/proxy.py — the pure logic behind the Proxy tab (v8.8).

No database, no network: names, record values, origin URLs, zone-file parsing and
the DNS-check verdict live here so they can be unit-tested and so the API, the DNS
provider connectors and the bundle builder agree on them.

Record model
  One proxy record per hostname. A hostname has one or more values:
    * one CNAME (another hostname), or
    * any number of A / AAAA addresses (several origins → the gateway balances).
  The first value is stored in WafHosts.record_type/content (unchanged v8.7
  columns), the rest in WafHosts.extra_values.
  Names may be the zone apex ("example.com") or a wildcard ("*.example.com").
"""
from __future__ import annotations

import csv
import io
import ipaddress
import re
from typing import Optional

RECORD_TYPES = ("A", "AAAA", "CNAME")
TTLS = ("auto", "60", "300", "1800", "3600", "86400")
_LABEL = r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?"
_HOST_RE = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(\.{_LABEL})+$")


class ProxyError(ValueError):
    pass


# ── names & values ───────────────────────────────────────────────────────
def is_wildcard(name: str) -> bool:
    return (name or "").startswith("*.")


def normalize_name(value: str) -> str:
    """'App.Example.com.' → 'app.example.com'; '*.example.com' allowed (one leading
    wildcard label). '@' needs the zone, so it is rejected with a hint."""
    h = (value or "").strip().lower().rstrip(".")
    if h in ("@", ""):
        raise ProxyError("enter the full name — for the zone apex (@) type the bare domain, e.g. example.com")
    base = h[2:] if h.startswith("*.") else h
    if "*" in base:
        raise ProxyError(f"'{value}': only one leading wildcard label is supported, e.g. *.example.com")
    if not _HOST_RE.match(base) or "_" in base.split(".")[-1]:
        raise ProxyError(f"'{value}' is not a valid hostname (e.g. app.example.com)")
    if is_wildcard(h) and base.count(".") < 1:
        raise ProxyError(f"'{value}': a wildcard needs a domain below it, e.g. *.example.com")
    return h


def infer_type(content: str) -> str:
    try:
        return "AAAA" if ipaddress.ip_address(content.strip()).version == 6 else "A"
    except ValueError:
        return "CNAME"


def normalize_value(record_type: str, content: str) -> dict:
    rt = (record_type or "").upper().strip() or infer_type(content or "")
    c = (content or "").strip().rstrip(".")
    if rt == "A":
        try:
            if ipaddress.ip_address(c).version != 4:
                raise ValueError
        except ValueError:
            raise ProxyError(f"an A record needs an IPv4 address, got '{content}'")
        c = str(ipaddress.ip_address(c))
    elif rt == "AAAA":
        try:
            if ipaddress.ip_address(c).version != 6:
                raise ValueError
        except ValueError:
            raise ProxyError(f"an AAAA record needs an IPv6 address, got '{content}'")
        c = str(ipaddress.ip_address(c))
    elif rt == "CNAME":
        try:
            c = normalize_name(c)
        except ProxyError:
            raise ProxyError(f"a CNAME needs a hostname, got '{content}'")
        if is_wildcard(c):
            raise ProxyError("a CNAME target cannot be a wildcard")
    else:
        raise ProxyError(f"type must be one of {', '.join(RECORD_TYPES)}")
    return {"type": rt, "content": c}


def normalize_values(values: list[dict]) -> list[dict]:
    """Validate, de-duplicate (keeping order) and enforce the DNS rule that a
    CNAME cannot share its name with any other record."""
    out: list[dict] = []
    for v in values or []:
        nv = normalize_value(v.get("type") or v.get("record_type") or "", v.get("content") or "")
        if nv not in out:
            out.append(nv)
    if not out:
        raise ProxyError("a record needs at least one value (an IP address or a hostname)")
    if any(v["type"] == "CNAME" for v in out) and len(out) > 1:
        raise ProxyError("a CNAME cannot be combined with other values for the same name — use A/AAAA "
                         "addresses for several origins, or a single CNAME")
    return out


def origin_port(scheme: str, port: Optional[int]) -> int:
    return int(port) if port else (443 if scheme == "https" else 80)


def backend_url(scheme: str, host: str, port: Optional[int]) -> str:
    h = f"[{host}]" if ":" in host else host
    return f"{scheme}://{h}:{origin_port(scheme, port)}"


def origin_urls(values: list[dict], scheme: str, port: Optional[int]) -> list[str]:
    """What the gateway's default pool must contain for these record values."""
    return [backend_url(scheme, v["content"], port) for v in values]


# ── DNS check verdict ────────────────────────────────────────────────────
def split_families(ips) -> tuple[list[str], list[str]]:
    v4, v6 = [], []
    for ip in ips or []:
        try:
            a = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            continue
        (v4 if a.version == 4 else v6).append(str(a))
    return sorted(set(v4)), sorted(set(v6))


def dns_verdict(proxied: bool, answers: list[str], gateway_ips: set[str], origin_ips: set[str]) -> tuple[str, str]:
    """(status, plain-language explanation) for one record.

    Proxied   ok          every answer is a gateway address
              partial     some answers are gateways, others are not (round-robin leak)
              bypass      answers are the origin → traffic skips the WAF
              elsewhere   answers are neither gateway nor origin (another proxy/CDN, old IP)
              no_gateway  no gateway public address is known, so nothing can be checked
    DNS only  dns_only    resolves (to the origin or elsewhere) — not protected by design
    Both      unresolved  the name does not resolve at all"""
    ans = set(answers or [])
    v4, v6 = split_families(gateway_ips)
    want = ", ".join(v4 + v6)
    if not ans:
        return "unresolved", ("the name does not resolve — create it at your DNS provider"
                              + (f" pointing at {want}" if proxied and want else ""))
    if not proxied:
        return "dns_only", "DNS only: visitors reach the origin directly, the WAF does not see this traffic"
    if not gateway_ips:
        return "no_gateway", ("no gateway public address is known — set it under WAF → Gateways so the DNS "
                              "can be checked")
    good = ans & set(gateway_ips)
    if good == ans:
        return "ok", "DNS points at the WAF gateway — traffic is inspected"
    if good:
        return "partial", (f"only some answers point at the gateway ({', '.join(sorted(ans - good))} do not) — "
                           f"remove those so every visitor goes through {want}")
    if ans & origin_ips:
        return "bypass", (f"DNS still points at the origin — traffic bypasses the WAF; set the A record to {want}"
                          if v4 else f"DNS still points at the origin — set the record to {want}")
    return "elsewhere", f"DNS points elsewhere ({', '.join(sorted(ans))}) — set the A record to {want}"


def check_name(name: str) -> str:
    """Name to resolve for the DNS check: a wildcard is checked through one
    concrete label below it."""
    return f"guardlynx-check.{name[2:]}" if is_wildcard(name) else name


# ── zone files ───────────────────────────────────────────────────────────
_RR = re.compile(r"^(?P<rest>.*?)\b(?P<type>A|AAAA|CNAME)\s+(?P<content>\S+)\s*$", re.I)
_CLASSES = {"IN", "CH", "HS"}
_OTHER_TYPES = {"SOA", "NS", "MX", "TXT", "SRV", "CAA", "PTR", "SPF", "DS", "DNSKEY", "TLSA", "HTTPS", "SVCB",
                "NAPTR", "LOC", "CERT", "SSHFP", "URI", "RRSIG", "NSEC", "ALIAS", "ANAME"}


def _strip_comment(line: str) -> tuple[str, str]:
    """Split a zone line into (data, comment), ignoring ';' inside quotes."""
    out, q = [], False
    for i, ch in enumerate(line):
        if ch == '"':
            q = not q
        elif ch == ";" and not q:
            return "".join(out), line[i + 1:]
        out.append(ch)
    return "".join(out), ""


def _proxied_hint(comment: str) -> Optional[bool]:
    c = comment.lower()
    m = re.search(r"cf[-_]proxied\s*[:=]\s*(true|false)", c)          # Cloudflare export: cf_tags=cf-proxied:true
    if m:
        return m.group(1) == "true"
    if re.search(r"\bdns[ -]?only\b", c):
        return False
    if re.search(r"(^|[\s;])proxied\b", c):
        return True
    return None


def _ttl(v: Optional[str]) -> str:
    if v is None:
        return "auto"
    return v if v in TTLS else "auto"


def parse_zone(text: str, zone: Optional[str] = None, proxied_default: bool = False) -> tuple[list[dict], list[str]]:
    """BIND zone file (what registrars and Cloudflare export) or the CSV export of
    this page → ([{name, values, ttl, proxied, origin_scheme, origin_port, tags,
    comment}], errors). Records for the same name are merged into one entry.
    Handles $ORIGIN, $TTL, '@', relative names, owner-less continuation lines,
    multi-line ( … ) records such as SOA, and Cloudflare's cf-proxied tags."""
    zone = (zone or "").strip().lower().rstrip(".") or None
    lines = text.splitlines()
    first = next((ln for ln in lines if ln.strip() and not ln.lstrip().startswith((";", "#"))), "")
    if first.lower().replace(" ", "").startswith("name,type,content"):
        return _parse_csv(text, zone)

    recs: dict[str, dict] = {}
    errs: list[str] = []
    origin = zone
    last_owner: Optional[str] = None
    default_ttl: Optional[str] = None
    depth = 0
    for i, raw in enumerate(lines, 1):
        data, comment = _strip_comment(raw)
        if depth:                                            # inside ( … ) of a multi-line record
            depth += data.count("(") - data.count(")")
            depth = max(depth, 0)
            continue
        if not data.strip():
            continue
        if data.count("(") > data.count(")"):
            depth = data.count("(") - data.count(")")
        m = re.match(r"^\$ORIGIN\s+(\S+)", data.strip(), re.I)
        if m:
            origin = m.group(1).lower().rstrip("."); continue
        m = re.match(r"^\$TTL\s+(\d+)", data.strip(), re.I)
        if m:
            default_ttl = m.group(1); continue
        if data.lstrip().startswith("$"):
            continue
        tokens = data.split()
        owner_given = not data[:1].isspace()
        owner = tokens[0] if owner_given else last_owner
        fields = tokens[1:] if owner_given else tokens
        # RR: [ttl] [class] type rdata   or   [class] [ttl] type rdata
        ttl = None
        while fields and (fields[0].isdigit() or fields[0].upper() in _CLASSES):
            if fields[0].isdigit():
                ttl = fields[0]
            fields = fields[1:]
        if owner_given:
            last_owner = owner
        if not fields:
            errs.append(f"line {i}: could not read this line — skipped"); continue
        rtype = fields[0].upper()
        if rtype in _OTHER_TYPES:
            continue                                         # not something the WAF proxies
        if rtype not in RECORD_TYPES or len(fields) < 2:
            errs.append(f"line {i}: not an A / AAAA / CNAME record — skipped"); continue
        if owner is None:
            errs.append(f"line {i}: no owner name — skipped"); continue
        content = fields[1]
        # names
        if owner == "@":
            if not origin:
                errs.append(f"line {i}: '@' needs the zone — add a $ORIGIN line or fill in the Zone field"); continue
            fq = origin
        elif owner.endswith("."):
            fq = owner[:-1].lower()
        elif origin:
            fq = f"{owner.lower()}.{origin}"
        else:
            fq = owner.lower()
        if rtype == "CNAME" and not content.endswith(".") and origin and "." not in content.rstrip("."):
            content = f"{content}.{origin}"                  # relative CNAME target
        elif rtype == "CNAME" and content == "@" and origin:
            content = origin
        try:
            name = normalize_name(fq)
            val = normalize_value(rtype, content)
        except ProxyError as e:
            errs.append(f"line {i}: {e}"); continue
        hint = _proxied_hint(comment)
        r = recs.setdefault(name, {"name": name, "values": [], "ttl": _ttl(ttl or default_ttl),
                                   "proxied": proxied_default if hint is None else hint,
                                   "origin_scheme": "http", "origin_port": None, "tags": [], "comment": None})
        if hint is True:
            r["proxied"] = True
        if val not in r["values"]:
            r["values"].append(val)
    return _finish(recs, errs)


def _finish(recs: dict, errs: list[str]) -> tuple[list[dict], list[str]]:
    out = []
    for r in recs.values():
        try:
            r["values"] = normalize_values(r["values"])
        except ProxyError as e:
            errs.append(f"{r['name']}: {e} — skipped"); continue
        out.append(r)
    return out, errs


def _parse_csv(text: str, zone: Optional[str]) -> tuple[list[dict], list[str]]:
    recs: dict[str, dict] = {}
    errs: list[str] = []
    body = "\n".join(ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith((";", "#")))
    for i, row in enumerate(csv.DictReader(io.StringIO(body)), 2):
        try:
            raw = (row.get("name") or "").strip()
            if raw == "@" and zone:
                raw = zone
            name = normalize_name(raw)
            val = normalize_value(row.get("type") or "", row.get("content") or "")
            scheme = (row.get("origin_scheme") or "http").strip().lower()
            if scheme not in ("http", "https"):
                raise ProxyError("origin_scheme must be http or https")
            port = int(row["origin_port"]) if (row.get("origin_port") or "").strip() else None
            if port is not None and not 1 <= port <= 65535:
                raise ProxyError("origin_port must be 1–65535")
        except (ProxyError, ValueError) as e:
            errs.append(f"line {i}: {e}"); continue
        r = recs.setdefault(name, {"name": name, "values": [], "ttl": _ttl((row.get("ttl") or "auto").strip()),
                                   "proxied": (row.get("proxied") or "").strip().lower() in ("true", "1", "yes", "proxied"),
                                   "origin_scheme": scheme, "origin_port": port,
                                   "tags": (row.get("tags") or "").split(), "comment": (row.get("comment") or "").strip() or None})
        if val not in r["values"]:
            r["values"].append(val)
    return _finish(recs, errs)


def zone_of(name: str, zones: list[str]) -> Optional[str]:
    """The longest zone that contains `name` (apex included)."""
    name = name[2:] if is_wildcard(name) else name
    best = None
    for z in zones:
        z = z.lower().rstrip(".")
        if (name == z or name.endswith("." + z)) and (best is None or len(z) > len(best)):
            best = z
    return best


def relative(name: str, zone: str) -> str:
    """'www.example.com' in 'example.com' → 'www'; the apex → '@'."""
    name, zone = name.lower().rstrip("."), zone.lower().rstrip(".")
    if name == zone:
        return "@"
    if name.endswith("." + zone):
        return name[: -len(zone) - 1]
    raise ProxyError(f"{name} is not in zone {zone}")
