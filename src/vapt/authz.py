"""Authorisation guard: a target may be assessed only when one of these holds —

  waf         the hostname is a site / proxied host in this console's WAF (waf_sites, waf_hosts);
  http_token  the requester published https?://<host>/.well-known/guardlynx-verify-<token>.txt
              containing the token (re-check needed after VAPT_VERIFY_TTL_DAYS);
  dns_txt     a TXT record "guardlynx-verify=<token>" on _guardlynx-verify.<host> or <host>
              (same TTL);
  written     an admin recorded a written authorisation (authoriser, reference, date,
              optional validity end) — printed on the report.

Address policy (anti-SSRF): loopback, link-local (cloud metadata 169.254.169.254), multicast
and unspecified addresses are always refused (VAPT_ALLOW_LOOPBACK=true lifts this for lab
use). Private (RFC 1918 / ULA) addresses need the waf or written method: a DNS record or a
token on a public name must not open the internal network to scanning.
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
from datetime import date, datetime, timedelta, timezone
from typing import Optional
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from models.waf_model import WafGateways, WafHosts, WafSites

from .client import ScanClient
from .config import cfg

METHOD_LABEL = {"waf": "Protected by this console's WAF", "http_token": "HTTP token file",
                "dns_txt": "DNS TXT record", "written": "Written authorisation", "none": "Not authorised"}
TXT_PREFIX = "guardlynx-verify="


class TargetError(ValueError):
    pass


def normalize_url(raw: str) -> tuple[str, str]:
    """→ (base_url, hostname). Accepts 'app.example.in', 'https://app.example.in/shop'."""
    raw = (raw or "").strip()
    if not raw:
        raise TargetError("Enter the URL of the web application.")
    if "://" not in raw:
        raw = "https://" + raw
    s = urlsplit(raw)
    if s.scheme not in ("http", "https"):
        raise TargetError("Only http:// and https:// URLs can be assessed.")
    if s.username or s.password:
        raise TargetError("Remove the user:password@ part — credentials are never used.")
    host = (s.hostname or "").lower().rstrip(".")
    if not host or " " in host:
        raise TargetError("The URL has no valid hostname.")
    try:
        port = s.port
    except ValueError:
        raise TargetError("The port in the URL is not valid.")
    default = 443 if s.scheme == "https" else 80
    netloc = host if ":" not in host else f"[{host}]"
    if port and port != default:
        netloc += f":{port}"
    path = s.path or "/"
    if not path.endswith("/") and "." not in path.rsplit("/", 1)[-1]:
        path += "/"
    return urlunsplit((s.scheme, netloc, path, "", "")), host


def token_url(base_url: str, token: str) -> str:
    s = urlsplit(base_url)
    return urlunsplit((s.scheme, s.netloc, f"/.well-known/guardlynx-verify-{token}.txt", "", ""))


async def resolve(host: str) -> list[str]:
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(loop.getaddrinfo(host, None, type=socket.SOCK_STREAM), 10)
    except (OSError, asyncio.TimeoutError, TimeoutError):
        return []
    out = []
    for *_, sa in infos:
        ip = sa[0].split("%")[0]
        if ip not in out:
            out.append(ip)
    return out


def classify(ip: str) -> str:
    a = ipaddress.ip_address(ip)
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved:
        return "blocked"
    if a.is_private or (a.version == 4 and a in ipaddress.ip_network("100.64.0.0/10")):
        return "private"
    return "public"


def address_policy(ips: list[str], method: str) -> tuple[bool, str]:
    if not ips:
        return False, "The hostname does not resolve."
    for ip in ips:
        c = classify(ip)
        if c == "blocked" and not cfg.allow_loopback:
            return False, (f"{ip} is a loopback/link-local/reserved address; scanning it is refused "
                           "(VAPT_ALLOW_LOOPBACK=true allows it in a lab).")
        if c == "private" and method not in ("waf", "written"):
            return False, (f"{ip} is a private address; internal targets need WAF protection in this console "
                           "or a written authorisation recorded by an admin.")
    return True, ""


async def waf_match(db: AsyncSession, host: str) -> Optional[dict]:
    site = (await db.execute(select(WafSites).where(func.lower(WafSites.hostname) == host))).scalars().first()
    if site:
        return {"source": "waf_sites", "site_id": site.id, "name": site.name, "mode": site.mode, "host_id": None}
    rec = (await db.execute(select(WafHosts).where(func.lower(WafHosts.name) == host))).scalars().first()
    if rec and rec.proxied:
        mode = None
        if rec.site_id:
            s = await db.get(WafSites, rec.site_id)
            mode = s.mode if s else None
        return {"source": "waf_hosts", "site_id": rec.site_id, "name": rec.name, "mode": mode, "host_id": rec.id}
    return None


async def gateway_ips(db: AsyncSession) -> list[str]:
    out: list[str] = []
    for g in (await db.execute(select(WafGateways))).scalars().all():
        for ip in (g.public_ips or []):
            if isinstance(ip, str) and ip not in out:
                out.append(ip)
    return out


async def check_http_token(base_url: str, token: str) -> tuple[bool, str]:
    url = token_url(base_url, token)
    c = ScanClient(base_url, rps=2, max_requests=6, timeout=cfg.request_timeout, max_body=4096)
    try:
        tried = []
        s = urlsplit(base_url)
        alt = urlunsplit(("http" if s.scheme == "https" else "https", s.hostname,
                          f"/.well-known/guardlynx-verify-{token}.txt", "", ""))
        for u in (url, alt) if s.port is None else (url,):
            r = await c.request("GET", u, follow=True)
            tried.append(f"{u} → {r.status or r.error}")
            if r.ok and r.status == 200 and r.text.strip() == token:
                return True, f"{r.url} returned the token"
            if r.ok and r.status == 200:
                tried[-1] += " (content does not equal the token)"
        return False, "; ".join(tried)
    finally:
        await c.aclose()


async def check_dns_txt(host: str, token: str) -> tuple[bool, str]:
    try:
        import dns.asyncresolver
        import dns.exception
        import dns.resolver
    except ImportError:
        return False, "dnspython is not installed on the server (pip install dnspython)"
    try:
        ipaddress.ip_address(host)
        return False, "DNS verification needs a hostname, not an IP address; use the token file or a written authorisation."
    except ValueError:
        pass
    want = f"{TXT_PREFIX}{token}"
    res = dns.asyncresolver.Resolver()
    res.lifetime = 8
    seen = []
    for name in (f"_guardlynx-verify.{host}", host):
        try:
            ans = await res.resolve(name, "TXT")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            seen.append(f"{name}: no TXT record")
            continue
        except dns.exception.DNSException as e:
            seen.append(f"{name}: {type(e).__name__}")
            continue
        vals = ["".join(p.decode(errors="replace") for p in r.strings) for r in ans]
        if want in [v.strip() for v in vals]:
            return True, f"TXT {name} = \"{want}\""
        seen.append(f"{name}: {len(vals)} TXT record(s), none equal to {want}")
    return False, "; ".join(seen)


def effective(target, latest_written=None, now: Optional[datetime] = None) -> tuple[bool, str]:
    """Is the target's stored authorisation still valid right now?"""
    now = now or datetime.now(timezone.utc)
    if not target.authorised or target.auth_method in (None, "none"):
        return False, "No authorisation: verify ownership (token file or DNS), protect it with the WAF, " \
                      "or have an admin record a written authorisation."
    if target.auth_method in ("http_token", "dns_txt"):
        if target.auth_expires_at and target.auth_expires_at < now:
            return False, f"The {METHOD_LABEL[target.auth_method]} verification expired on " \
                          f"{target.auth_expires_at:%Y-%m-%d}; verify again."
    if target.auth_method == "written" and latest_written is not None:
        if latest_written.valid_until and latest_written.valid_until < now.date():
            return False, f"The written authorisation was valid until {latest_written.valid_until:%Y-%m-%d}."
    return True, METHOD_LABEL[target.auth_method]


def ttl_expiry(now: Optional[datetime] = None) -> datetime:
    return (now or datetime.now(timezone.utc)) + timedelta(days=cfg.verify_ttl_days)


def written_expiry(valid_until: Optional[date]) -> Optional[datetime]:
    if not valid_until:
        return None
    return datetime(valid_until.year, valid_until.month, valid_until.day, 23, 59, 59, tzinfo=timezone.utc)
