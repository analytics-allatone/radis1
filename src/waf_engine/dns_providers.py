"""
waf_engine/dns_providers.py — DNS provider connectors (v8.8).

Each connector does four things over the provider's public HTTP API:
    test()                              credentials work? → detail text
    list_zones()                        [{"name": "example.com", "id": "..."}]
    list_records(zone)                  [{"name": fqdn, "type": "A", "content": "...", "ttl": 600, ...}]
                                        (A / AAAA / CNAME only — the rest is never touched)
    set_rrset(zone, fqdn, type, values, ttl)
                                        make exactly `values` the records of that name+type
                                        (empty list = delete them)

Endpoints, as documented by the providers (checked October 2026):
  GoDaddy   https://api.godaddy.com  (OTE test: https://api.ote-godaddy.com)
            Authorization: sso-key <key>:<secret>   (the "classic" developer key; GoDaddy
            documents it for Domains v1 as legacy — v3 needs a personal access token)
            GET    /v1/domains?statuses=ACTIVE&limit=…&marker=…       domains in the account
            GET    /v1/domains/{domain}/records?offset=…&limit=…      records (type/name optional)
            PUT    /v1/domains/{domain}/records/{type}/{name}         [{"data", "ttl"}] replaces that rrset
            DELETE /v1/domains/{domain}/records/{type}/{name}         deletes that rrset (204)
            TTL ≥ 600. Account eligibility: GoDaddy restricts the management/DNS APIs to
            accounts that qualify (see ELIGIBILITY); otherwise 403 ACCESS_DENIED.
  Hostinger https://developers.hostinger.com, Authorization: Bearer <API token>
            GET    /api/domains/v1/portfolio                           domains
            GET    /api/dns/v1/zones/{domain}                          [{name, type, ttl, records:[{content, is_disabled}]}]
            PUT    /api/dns/v1/zones/{domain}  {"overwrite": true, "zone": [{name, type, ttl, records:[{content}]}]}
                   overwrite=true deletes the records matching name+type and creates the given ones
            DELETE /api/dns/v1/zones/{domain}  {"filters": [{"name", "type"}]}
            Names are relative ("@" = apex).
  Cloudflare https://api.cloudflare.com/client/v4, Authorization: Bearer <API token>
            GET    /user/tokens/verify
            GET    /zones?page=&per_page=50
            GET    /zones/{zone_id}/dns_records?type=&name.exact=&page=&per_page=
            POST   /zones/{zone_id}/dns_records          {type, name, content, ttl, proxied}
            PATCH  /zones/{zone_id}/dns_records/{id}
            DELETE /zones/{zone_id}/dns_records/{id}
            ttl 1 = automatic. Records we write are "DNS only" (proxied=false) unless asked,
            so visitors reach the RADIS gateway directly.
  manual    no API — the console shows the changes to make by hand.

None of these calls have been run against a live account from the build environment
(no credentials exist there); the request/response handling is unit-tested with
recorded shapes from the documentation (tests/test_dns_providers.py).
"""
from __future__ import annotations

import ipaddress
from typing import Optional

import httpx

from waf_engine import proxy as PX

TIMEOUT = httpx.Timeout(20.0, connect=10.0)
UA = {"User-Agent": "GuardLynx-WAF/8.8", "Accept": "application/json"}

ELIGIBILITY = {
    "godaddy": ("GoDaddy limits its Domains/DNS management API to accounts that qualify. Its April 2026 update "
                "(after the April 2024 restriction to accounts with 10+ domains or a paid plan) reads: eligible "
                "if the account has 1 or more domains with GoDaddy, an active Discount Domain Club Pro membership, "
                "or eligible purchases of $20 or more per month; the Availability API still needs 50+ domains. "
                "An ineligible account gets 403 ACCESS_DENIED. Records can only be managed for domains that use "
                "GoDaddy's nameservers. GoDaddy documents the key + secret (sso-key) as legacy for Domains v1; "
                "rate limit 60 requests/minute."),
    "hostinger": ("Create an API token in hPanel → Account → API. The token can manage the DNS zones of domains "
                  "in that Hostinger account that use Hostinger's nameservers."),
    "cloudflare": ("Create an API token (My Profile → API Tokens) with Zone → DNS → Edit and Zone → Zone → Read "
                   "for the zones to manage. Records RADIS writes are set to 'DNS only' (grey cloud) so "
                   "visitors reach the RADIS gateway directly."),
    "route53": ("Create an IAM user (or role keys) allowed route53:ListHostedZones, route53:ListResourceRecordSets and "
                "route53:ChangeResourceRecordSets on the hosted zones to manage. Only public hosted zones are listed. "
                "Alias records are left alone: a name that is an alias must be changed in the AWS console."),
    "manual": "No API access: RADIS lists the exact records to change and verifies them with the DNS check.",
}

KINDS = {
    "godaddy": {"label": "GoDaddy", "fields": [{"key": "api_key", "label": "API key", "secret": False},
                                               {"key": "api_secret", "label": "API secret", "secret": True}],
                "options": [{"key": "ote", "label": "Use GoDaddy's OTE test environment", "type": "bool"}],
                "min_ttl": 600, "docs": "https://developer.godaddy.com/docs/api-users/auth"},
    "hostinger": {"label": "Hostinger", "fields": [{"key": "token", "label": "API token", "secret": True}],
                  "options": [], "min_ttl": 60, "docs": "https://developers.hostinger.com"},
    "cloudflare": {"label": "Cloudflare", "fields": [{"key": "token", "label": "API token", "secret": True}],
                   "options": [], "min_ttl": 60, "docs": "https://developers.cloudflare.com/api/"},
    "route53": {"label": "AWS Route 53", "fields": [{"key": "access_key_id", "label": "Access key ID", "secret": False},
                                                    {"key": "secret_access_key", "label": "Secret access key", "secret": True}],
                "options": [], "min_ttl": 1, "docs": "https://docs.aws.amazon.com/Route53/latest/APIReference/Welcome.html"},
    "manual": {"label": "Other registrar (manual)", "fields": [], "options": [], "min_ttl": 60, "docs": None},
}
MANAGED = ("A", "AAAA", "CNAME")


class ProviderError(Exception):
    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.status = status


def _fqdn(name: str, zone: str) -> str:
    name = (name or "").strip().rstrip(".").lower()
    zone = zone.lower().rstrip(".")
    if name in ("", "@"):
        return zone
    if name == zone or name.endswith("." + zone):
        return name
    return f"{name}.{zone}"


def _explain(provider: str, r: httpx.Response) -> str:
    try:
        body = r.json()
    except ValueError:
        body = {}
    msg = ""
    if isinstance(body, dict):
        if body.get("errors") and isinstance(body["errors"], list):        # Cloudflare
            msg = "; ".join(str(e.get("message") or e) for e in body["errors"] if isinstance(e, dict))
        msg = msg or str(body.get("message") or body.get("error") or "")
        code = body.get("code")
        if code and str(code) not in msg:
            msg = f"{code}: {msg}" if msg else str(code)
    msg = msg or (r.text or "")[:200]
    hint = ""
    if r.status_code == 401:
        hint = " — the credentials were rejected"
    elif r.status_code == 403:
        hint = (" — the account is not allowed to use the API (" + ELIGIBILITY["godaddy"].split(".")[0] + ")"
                if provider == "godaddy" else " — the token lacks the permission for this zone")
    elif r.status_code == 404:
        hint = " — not found (is the domain in this account and on this provider's nameservers?)"
    elif r.status_code == 429:
        hint = " — rate limited by the provider; try again in a minute"
    return f"{KINDS[provider]['label']} API HTTP {r.status_code}: {msg.strip()}{hint}"


class Provider:
    kind = "manual"

    def __init__(self, credentials: dict, options: Optional[dict] = None, client: Optional[httpx.AsyncClient] = None):
        self.cred = credentials or {}
        self.opt = options or {}
        self._client = client

    async def _req(self, method: str, url: str, **kw) -> httpx.Response:
        client = self._client or httpx.AsyncClient(timeout=TIMEOUT)
        try:
            r = await client.request(method, url, headers={**UA, **self.headers()}, **kw)
        except httpx.HTTPError as e:
            raise ProviderError(f"{KINDS[self.kind]['label']} API unreachable: {e.__class__.__name__}: {e}")
        finally:
            if self._client is None:
                await client.aclose()
        if r.status_code >= 400:
            raise ProviderError(_explain(self.kind, r), r.status_code)
        return r

    def headers(self) -> dict:
        return {}

    async def test(self) -> str:
        zones = await self.list_zones()
        return f"connected — {len(zones)} zone(s) visible"

    async def list_zones(self) -> list[dict]:
        return []

    async def list_records(self, zone: str) -> list[dict]:
        raise ProviderError("this provider has no API — change the records at your registrar by hand")

    async def set_rrset(self, zone: str, fqdn: str, rtype: str, values: list[str], ttl: int) -> None:
        raise ProviderError("this provider has no API — change the records at your registrar by hand")

    def clamp_ttl(self, ttl: int) -> int:
        return max(int(ttl or 0), KINDS[self.kind]["min_ttl"])


class GoDaddy(Provider):
    kind = "godaddy"

    @property
    def base(self) -> str:
        return "https://api.ote-godaddy.com" if self.opt.get("ote") else "https://api.godaddy.com"

    def headers(self) -> dict:
        k, s = self.cred.get("api_key") or "", self.cred.get("api_secret") or ""
        if not k or not s:
            raise ProviderError("GoDaddy needs an API key and secret")
        return {"Authorization": f"sso-key {k}:{s}"}

    async def list_zones(self) -> list[dict]:
        out, marker = [], None
        for _ in range(50):
            params = {"statuses": "ACTIVE", "limit": 1000}
            if marker:
                params["marker"] = marker
            r = await self._req("GET", f"{self.base}/v1/domains", params=params)
            page = r.json() or []
            out += [{"name": d["domain"].lower(), "id": d["domain"].lower()} for d in page if d.get("domain")]
            if len(page) < 1000:
                break
            marker = page[-1]["domain"]
        return out

    async def list_records(self, zone: str) -> list[dict]:
        out, offset = [], 0
        for _ in range(50):
            r = await self._req("GET", f"{self.base}/v1/domains/{zone}/records", params={"offset": offset, "limit": 500})
            page = r.json() or []
            for x in page:
                if x.get("type") in MANAGED:
                    out.append({"name": _fqdn(x.get("name"), zone), "type": x["type"],
                                "content": str(x.get("data") or "").rstrip(".").lower() if x["type"] == "CNAME"
                                else str(x.get("data") or ""), "ttl": x.get("ttl")})
            if len(page) < 500:
                break
            offset += 500
        return out

    async def set_rrset(self, zone: str, fqdn: str, rtype: str, values: list[str], ttl: int) -> None:
        name = PX.relative(fqdn, zone)
        if values:
            await self._req("PUT", f"{self.base}/v1/domains/{zone}/records/{rtype}/{name}",
                            json=[{"data": v, "ttl": self.clamp_ttl(ttl)} for v in values])
        else:
            try:
                await self._req("DELETE", f"{self.base}/v1/domains/{zone}/records/{rtype}/{name}")
            except ProviderError as e:
                if e.status != 404:
                    raise


class Hostinger(Provider):
    kind = "hostinger"
    base = "https://developers.hostinger.com"

    def headers(self) -> dict:
        if not self.cred.get("token"):
            raise ProviderError("Hostinger needs an API token")
        return {"Authorization": f"Bearer {self.cred['token']}"}

    async def list_zones(self) -> list[dict]:
        r = await self._req("GET", f"{self.base}/api/domains/v1/portfolio")
        body = r.json()
        items = body.get("data", body) if isinstance(body, dict) else body
        return [{"name": d["domain"].lower(), "id": d["domain"].lower()} for d in items or []
                if isinstance(d, dict) and d.get("domain") and (d.get("type") in (None, "domain"))]

    async def list_records(self, zone: str) -> list[dict]:
        r = await self._req("GET", f"{self.base}/api/dns/v1/zones/{zone}")
        out = []
        for rr in r.json() or []:
            if rr.get("type") not in MANAGED:
                continue
            for rec in rr.get("records") or []:
                if rec.get("is_disabled"):
                    continue
                c = str(rec.get("content") or "")
                out.append({"name": _fqdn(rr.get("name"), zone), "type": rr["type"],
                            "content": c.rstrip(".").lower() if rr["type"] == "CNAME" else c, "ttl": rr.get("ttl")})
        return out

    async def set_rrset(self, zone: str, fqdn: str, rtype: str, values: list[str], ttl: int) -> None:
        name = PX.relative(fqdn, zone)
        if values:
            await self._req("PUT", f"{self.base}/api/dns/v1/zones/{zone}",
                            json={"overwrite": True, "zone": [{"name": name, "type": rtype, "ttl": self.clamp_ttl(ttl),
                                                               "records": [{"content": v} for v in values]}]})
        else:
            await self._req("DELETE", f"{self.base}/api/dns/v1/zones/{zone}",
                            json={"filters": [{"name": name, "type": rtype}]})


class Cloudflare(Provider):
    kind = "cloudflare"
    base = "https://api.cloudflare.com/client/v4"

    def headers(self) -> dict:
        if not self.cred.get("token"):
            raise ProviderError("Cloudflare needs an API token")
        return {"Authorization": f"Bearer {self.cred['token']}"}

    async def test(self) -> str:
        r = await self._req("GET", f"{self.base}/user/tokens/verify")
        status = ((r.json() or {}).get("result") or {}).get("status")
        if status != "active":
            raise ProviderError(f"Cloudflare token is {status or 'not active'}")
        zones = await self.list_zones()
        return f"token active — {len(zones)} zone(s) visible"

    async def _pages(self, url: str, params: dict) -> list[dict]:
        out = []
        for page in range(1, 101):
            r = await self._req("GET", url, params={**params, "page": page})
            body = r.json() or {}
            out += body.get("result") or []
            info = body.get("result_info") or {}
            if page >= int(info.get("total_pages") or 1):
                break
        return out

    async def list_zones(self) -> list[dict]:
        return [{"name": z["name"].lower(), "id": z["id"]} for z in await self._pages(f"{self.base}/zones", {"per_page": 50})]

    async def _zone_id(self, zone: str) -> str:
        zid = (self.opt.get("zone_ids") or {}).get(zone)
        if zid:
            return zid
        hits = await self._pages(f"{self.base}/zones", {"name": zone, "per_page": 50})
        if not hits:
            raise ProviderError(f"Cloudflare: zone {zone} not found for this token")
        self.opt.setdefault("zone_ids", {})[zone] = hits[0]["id"]
        return hits[0]["id"]

    async def list_records(self, zone: str) -> list[dict]:
        zid = await self._zone_id(zone)
        out = []
        for x in await self._pages(f"{self.base}/zones/{zid}/dns_records", {"per_page": 500}):
            if x.get("type") in MANAGED:
                out.append({"name": x["name"].lower(), "type": x["type"],
                            "content": x["content"].rstrip(".").lower() if x["type"] == "CNAME" else x["content"],
                            "ttl": x.get("ttl"), "proxied": x.get("proxied"), "id": x.get("id")})
        return out

    async def set_rrset(self, zone: str, fqdn: str, rtype: str, values: list[str], ttl: int) -> None:
        zid = await self._zone_id(zone)
        cur = await self._pages(f"{self.base}/zones/{zid}/dns_records", {"type": rtype, "name.exact": fqdn, "per_page": 100})
        want = list(values)
        proxied = bool(self.opt.get("cloudflare_proxied"))
        cf_ttl = 1 if not ttl else max(int(ttl), 60)
        keep = [c for c in cur if c.get("content") in want]
        for c in keep:
            want.remove(c["content"])
        spare = [c for c in cur if c not in keep]
        for c in keep:
            if c.get("ttl") != cf_ttl or bool(c.get("proxied")) != proxied:
                await self._req("PATCH", f"{self.base}/zones/{zid}/dns_records/{c['id']}",
                                json={"ttl": cf_ttl, "proxied": proxied})
        for v in want:
            if spare:
                c = spare.pop(0)
                await self._req("PATCH", f"{self.base}/zones/{zid}/dns_records/{c['id']}",
                                json={"content": v, "ttl": cf_ttl, "proxied": proxied})
            else:
                await self._req("POST", f"{self.base}/zones/{zid}/dns_records",
                                json={"type": rtype, "name": fqdn, "content": v, "ttl": cf_ttl, "proxied": proxied})
        for c in spare:
            await self._req("DELETE", f"{self.base}/zones/{zid}/dns_records/{c['id']}")


class Route53(Provider):
    """AWS Route 53 (v9.14). REST + XML, signed with SigV4 (region us-east-1, service route53).
    A record set is replaced whole with UPSERT, or removed with DELETE of exactly what is there."""
    kind = "route53"
    base = "https://route53.amazonaws.com/2013-04-01"

    def _creds(self):
        from cloudmon.aws import AwsCredentials
        if not self.cred.get("access_key_id") or not self.cred.get("secret_access_key"):
            raise ProviderError("AWS Route 53 needs an access key ID and a secret access key")
        return AwsCredentials(self.cred["access_key_id"], self.cred["secret_access_key"], self.cred.get("session_token"))

    async def _call(self, method: str, path: str, params: Optional[dict] = None, body: bytes = b""):
        from cloudmon.aws import sigv4, parse_xml
        url = httpx.URL(self.base + path, params=params or None)
        headers = sigv4(method, url, {"content-type": "application/xml"} if body else {}, body, self._creds(), "us-east-1", "route53")
        client = self._client or httpx.AsyncClient(timeout=TIMEOUT)
        try:
            r = await client.request(method, url, headers={"User-Agent": UA["User-Agent"], **headers}, content=body or None)
        except httpx.HTTPError as e:
            raise ProviderError(f"AWS Route 53 API unreachable: {e.__class__.__name__}: {e}")
        finally:
            if self._client is None:
                await client.aclose()
        if r.status_code >= 400:
            msg = r.text[:300]
            try:
                x = parse_xml(r.text)
                code, m = x.findtext(".//Code"), x.findtext(".//Message")
                msg = f"{code}: {m}" if code or m else msg
            except Exception:                              # noqa: BLE001 - not XML: show the text
                pass
            hint = " — check the access key and that it may use Route 53" if r.status_code in (401, 403) else ""
            raise ProviderError(f"AWS Route 53 API HTTP {r.status_code}: {msg}{hint}", r.status_code)
        return parse_xml(r.text) if r.text.strip() else None

    async def list_zones(self) -> list[dict]:
        out, marker = [], None
        for _ in range(50):
            x = await self._call("GET", "/hostedzone", {"maxitems": "100", **({"marker": marker} if marker else {})})
            for z in x.iter("HostedZone"):
                if (z.findtext("Config/PrivateZone") or "false").lower() == "true":
                    continue
                out.append({"name": (z.findtext("Name") or "").rstrip(".").lower(), "id": (z.findtext("Id") or "").split("/")[-1]})
            if (x.findtext("IsTruncated") or "false").lower() != "true":
                break
            marker = x.findtext("NextMarker")
        return out

    async def _zone_id(self, zone: str) -> str:
        zid = (self.opt.get("zone_ids") or {}).get(zone)
        if zid:
            return zid
        for z in await self.list_zones():
            if z["name"] == zone.rstrip(".").lower():
                self.opt.setdefault("zone_ids", {})[zone] = z["id"]
                return z["id"]
        raise ProviderError(f"AWS Route 53: no public hosted zone {zone} for this access key")

    @staticmethod
    def _name(n: str) -> str:
        # Route 53 escapes some characters as \ooo octal (\052 = *)
        import re as _re
        return _re.sub(r"\\(\d{3})", lambda m: chr(int(m.group(1), 8)), n or "").rstrip(".").lower()

    async def _sets(self, zid: str) -> list[dict]:
        out, nxt = [], {}
        for _ in range(200):
            x = await self._call("GET", f"/hostedzone/{zid}/rrset", {"maxitems": "300", **nxt})
            for rs in x.iter("ResourceRecordSet"):
                out.append({"name": self._name(rs.findtext("Name")), "type": rs.findtext("Type"), "ttl": rs.findtext("TTL"),
                            "alias": rs.find("AliasTarget") is not None, "routed": rs.findtext("SetIdentifier") is not None,
                            "values": [v.text or "" for v in rs.iter("Value")]})
            if (x.findtext("IsTruncated") or "false").lower() != "true":
                break
            nxt = {"name": x.findtext("NextRecordName") or "", "type": x.findtext("NextRecordType") or ""}
        return out

    async def list_records(self, zone: str) -> list[dict]:
        out = []
        for rs in await self._sets(await self._zone_id(zone)):
            if rs["type"] not in MANAGED or rs["alias"] or rs["routed"]:
                continue
            for v in rs["values"]:
                out.append({"name": rs["name"], "type": rs["type"], "content": v.rstrip(".").lower() if rs["type"] == "CNAME" else v,
                            "ttl": int(rs["ttl"]) if rs["ttl"] else None})
        return out

    async def set_rrset(self, zone: str, fqdn: str, rtype: str, values: list[str], ttl: int) -> None:
        from xml.sax.saxutils import escape
        zid = await self._zone_id(zone)
        name = fqdn.rstrip(".").lower()
        cur = next((r for r in await self._sets(zid) if r["name"] == name and r["type"] == rtype), None)
        if cur and (cur["alias"] or cur["routed"]):
            raise ProviderError(f"AWS Route 53: {name} {rtype} is an alias or a routing-policy record; change it in the AWS console")

        def rrset(vals, t):
            rr = "".join(f"<ResourceRecord><Value>{escape(v)}</Value></ResourceRecord>" for v in vals)
            return (f"<ResourceRecordSet><Name>{escape(name)}.</Name><Type>{rtype}</Type><TTL>{int(t)}</TTL>"
                    f"<ResourceRecords>{rr}</ResourceRecords></ResourceRecordSet>")
        if values:
            change = f"<Change><Action>UPSERT</Action>{rrset(values, max(int(ttl or 300), 1))}</Change>"
        elif cur:
            change = f"<Change><Action>DELETE</Action>{rrset(cur['values'], cur['ttl'] or 300)}</Change>"
        else:
            return
        body = ('<?xml version="1.0" encoding="UTF-8"?><ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/">'
                f"<ChangeBatch><Comment>RADIS WAF</Comment><Changes>{change}</Changes></ChangeBatch></ChangeResourceRecordSetsRequest>")
        await self._call("POST", f"/hostedzone/{zid}/rrset", body=body.encode())

    def clamp_ttl(self, ttl: int) -> int:
        return max(int(ttl or 300), 1)


class Manual(Provider):
    kind = "manual"

    async def test(self) -> str:
        return "manual provider — nothing to connect; RADIS shows the records to change by hand"


CLASSES = {"godaddy": GoDaddy, "hostinger": Hostinger, "cloudflare": Cloudflare, "route53": Route53, "manual": Manual}


def connector(kind: str, credentials: dict, options: Optional[dict] = None,
              client: Optional[httpx.AsyncClient] = None) -> Provider:
    if kind not in CLASSES:
        raise ProviderError(f"unknown provider '{kind}'")
    return CLASSES[kind](credentials, options, client)


# ── planning "point to gateway" ──────────────────────────────────────────
def rrsets(records: list[dict]) -> dict[tuple[str, str], dict]:
    """[{name,type,content,ttl}] → {(name, type): {"values": [...], "ttl": n}}"""
    out: dict[tuple[str, str], dict] = {}
    for r in records:
        k = (r["name"], r["type"])
        e = out.setdefault(k, {"values": [], "ttl": r.get("ttl")})
        if r["content"] not in e["values"]:
            e["values"].append(r["content"])
    return out


def plan_point_to_gateway(zone: str, hosts: list[dict], provider_records: list[dict],
                          gateway_ips: list[str], ttl: int) -> tuple[list[dict], list[str]]:
    """For every proxied host in `zone`: its A records must be exactly the gateway's
    IPv4 addresses and its AAAA records exactly the gateway's IPv6 addresses (deleted
    when the gateway has none — otherwise IPv6 visitors bypass the WAF), and a CNAME
    at the name must go (it cannot coexist with A records). Wildcards and the apex
    are handled the same way. Returns (changes, warnings); a change is
    {name, type, before, after, ttl_before, ttl_after}; nothing is listed when the
    provider already has the right values."""
    v4, v6 = PX.split_families(gateway_ips)
    warn: list[str] = []
    if not v4 and not v6:
        return [], ["no gateway public IP is set — enter it under WAF → Gateways first"]
    if not v4:
        warn.append("the gateways have no IPv4 address — IPv4-only visitors cannot reach them")
    cur = rrsets(provider_records)
    changes = []
    for h in hosts:
        name = h["name"]
        if PX.zone_of(name, [zone]) != zone:
            continue
        want = {"A": v4, "AAAA": v6, "CNAME": []}
        for t in ("CNAME", "A", "AAAA"):
            have = cur.get((name, t), {"values": [], "ttl": None})
            if sorted(have["values"]) == sorted(want[t]):
                continue                                   # already right (TTL is left alone)
            changes.append({"name": name, "type": t, "before": have["values"], "after": want[t],
                            "ttl_before": have["ttl"], "ttl_after": ttl if want[t] else None})
    return changes, warn


def revert_changes(changes: list[dict]) -> list[dict]:
    """The inverse of an applied plan: CNAME restored last (after the A/AAAA it
    replaced are removed)."""
    inv = [{"name": c["name"], "type": c["type"], "before": c["after"], "after": c["before"],
            "ttl_before": c.get("ttl_after"), "ttl_after": c.get("ttl_before") or 3600} for c in changes if c.get("ok", True)]
    return sorted(inv, key=lambda c: c["type"] == "CNAME")


def order_for_apply(changes: list[dict]) -> list[dict]:
    """Remove a CNAME before creating A/AAAA at the same name (providers refuse both)."""
    return sorted(changes, key=lambda c: (c["type"] != "CNAME" or bool(c["after"])))


def valid_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False
