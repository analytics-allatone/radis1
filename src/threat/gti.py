"""Google Threat Intelligence client (v9.1) — the VirusTotal v3 API with the GTI
assessment.

Endpoints (verified against the published reference):
  GET https://www.virustotal.com/api/v3/ip_addresses/{ip}     https://gtidocs.virustotal.com/reference/ip-info
  GET https://www.virustotal.com/api/v3/domains/{domain}      https://gtidocs.virustotal.com/reference/domain-info
  GET https://www.virustotal.com/api/v3/urls/{id}             https://gtidocs.virustotal.com/reference/url-info
        id = base64url(url) without '=' padding (equivalently the sha256 of the canonical URL)
        https://gtidocs.virustotal.com/reference-link/url-object
  GET https://www.virustotal.com/api/v3/files/{sha256}        https://gtidocs.virustotal.com/reference/file-info
  GET https://www.virustotal.com/api/v3/ioc_stream            https://docs.virustotal.com/reference/get-objects-from-the-ioc-stream
        ?limit=40&order=date-&filter=date:<iso>+ [entity_type:… origin:…]&cursor=…
  GET https://www.virustotal.com/api/v3/intelligence/hunting_notification_files   (Livehunt matches, same object shape)

Headers: `x-apikey: <key>`; `x-tool: RADIS` is REQUIRED for the response to
carry `gti_assessment` (https://gtidocs.virustotal.com/reference/ip-info).

Response (data.attributes), https://gtidocs.virustotal.com/docs/ip-object:
  last_analysis_stats   {harmless, malicious, suspicious, timeout, undetected}
  gti_assessment        {verdict: {value: VERDICT_MALICIOUS|VERDICT_SUSPICIOUS|VERDICT_BENIGN|VERDICT_UNDETECTED|VERDICT_UNKNOWN},
                         severity: {value: SEVERITY_NONE|SEVERITY_LOW|SEVERITY_MEDIUM|SEVERITY_HIGH|SEVERITY_UNKNOWN},
                         threat_score: {value: 0..100} (documented as an int in the attribute list; the example nests it),
                         contributing_factors {...}, description}
  reputation, tags, as_owner, country (ip); categories, threat_names (domain/url);
  popular_threat_classification.suggested_threat_label, meaningful_name, names (file)

Quotas: per-minute and per-day limits are configurable on the source; 429 → the
client backs off (Retry-After or exponential, capped) and reports `quota` so the
caller caches the failure briefly instead of hammering the API.
"""
from __future__ import annotations

import asyncio
import base64
import time
from collections import deque
from datetime import datetime, timezone
from typing import Optional

import httpx

BASE = "https://www.virustotal.com/api/v3"
TOOL = "RADIS"
TIMEOUT = 20.0

_VERDICT = {"VERDICT_MALICIOUS": "malicious", "VERDICT_SUSPICIOUS": "suspicious", "VERDICT_BENIGN": "clean",
            "VERDICT_UNDETECTED": "clean", "VERDICT_UNKNOWN": "unknown"}
_SEVERITY_SCORE = {"SEVERITY_HIGH": 90, "SEVERITY_MEDIUM": 70, "SEVERITY_LOW": 50, "SEVERITY_NONE": 0, "SEVERITY_UNKNOWN": 0}
_SEVERITY_LABEL = {"SEVERITY_HIGH": "high", "SEVERITY_MEDIUM": "medium", "SEVERITY_LOW": "low", "SEVERITY_NONE": "none",
                   "SEVERITY_UNKNOWN": "unknown"}
PATHS = {"ip": "ip_addresses", "domain": "domains", "url": "urls", "sha256": "files", "md5": "files"}


class GtiError(Exception):
    def __init__(self, msg: str, status: Optional[int] = None, quota: bool = False, retry_after: float = 0.0):
        super().__init__(msg)
        self.status, self.quota, self.retry_after = status, quota, retry_after


def url_id(url: str) -> str:
    """The URL object id: base64url without padding (https://gtidocs.virustotal.com/reference-link/url-object)."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


class RateLimiter:
    """Sliding windows per minute and per day (the GTI quota is per key)."""

    def __init__(self, per_minute: int = 4, per_day: int = 500):
        self.per_minute, self.per_day = max(0, int(per_minute or 0)), max(0, int(per_day or 0))
        self._minute: deque = deque()
        self._day: deque = deque()
        self.blocked_until = 0.0

    def _prune(self, now: float):
        while self._minute and now - self._minute[0] >= 60:
            self._minute.popleft()
        while self._day and now - self._day[0] >= 86400:
            self._day.popleft()

    def wait_seconds(self, now: Optional[float] = None) -> float:
        """0 when a call may go now, else how long until the next slot (or the backoff ends)."""
        now = time.monotonic() if now is None else now
        self._prune(now)
        waits = [self.blocked_until - now]
        if self.per_minute and len(self._minute) >= self.per_minute:
            waits.append(60 - (now - self._minute[0]))
        if self.per_day and len(self._day) >= self.per_day:
            waits.append(86400 - (now - self._day[0]))
        return max(0.0, max(waits))

    def record(self, now: Optional[float] = None):
        now = time.monotonic() if now is None else now
        self._minute.append(now)
        self._day.append(now)

    def backoff(self, seconds: float, now: Optional[float] = None):
        now = time.monotonic() if now is None else now
        self.blocked_until = max(self.blocked_until, now + seconds)

    def snapshot(self) -> dict:
        now = time.monotonic()
        self._prune(now)
        return {"per_minute": self.per_minute, "per_day": self.per_day, "used_minute": len(self._minute),
                "used_day": len(self._day), "backoff_seconds": max(0, int(self.blocked_until - now))}


def normalize(obj_type: str, attrs: dict) -> dict:
    """Turn a GTI object's attributes into {verdict, score, categories, malware_family, severity, raw}."""
    attrs = attrs or {}
    stats = attrs.get("last_analysis_stats") or {}
    mal = int(stats.get("malicious") or 0)
    sus = int(stats.get("suspicious") or 0)
    total = sum(int(stats.get(k) or 0) for k in ("harmless", "malicious", "suspicious", "undetected"))
    ga = attrs.get("gti_assessment") or {}
    v_raw = (ga.get("verdict") or {}).get("value") if isinstance(ga.get("verdict"), dict) else ga.get("verdict")
    s_raw = (ga.get("severity") or {}).get("value") if isinstance(ga.get("severity"), dict) else ga.get("severity")
    ts = ga.get("threat_score")
    ts = ts.get("value") if isinstance(ts, dict) else ts
    verdict = _VERDICT.get(v_raw or "", None)
    score = None
    if isinstance(ts, (int, float)):
        score = max(0, min(100, int(ts)))
    elif s_raw in _SEVERITY_SCORE and verdict in ("malicious", "suspicious"):
        score = _SEVERITY_SCORE[s_raw]
    if verdict is None:                          # no GTI assessment on this key: fall back to the engine vote
        if total == 0:
            verdict = "unknown"
        elif mal >= 3 or (total and mal / total >= 0.1):
            verdict = "malicious"
        elif mal + sus >= 1:
            verdict = "suspicious"
        else:
            verdict = "clean"
    if score is None:
        score = (min(100, 50 + mal * 5) if verdict == "malicious" else 40 if verdict == "suspicious"
                 else 0)
    cats: list[str] = []
    for c in (attrs.get("categories") or {}).values() if isinstance(attrs.get("categories"), dict) else []:
        if c and str(c) not in cats:
            cats.append(str(c))
    for t in attrs.get("tags") or []:
        if t and str(t) not in cats:
            cats.append(str(t))
    fam = None
    names = attrs.get("threat_names") or []
    if names:
        fam = str(names[0])
    ptc = attrs.get("popular_threat_classification") or {}
    if ptc.get("suggested_threat_label"):
        fam = fam or str(ptc["suggested_threat_label"])
    if ga.get("description") and not cats:
        cats.append(str(ga["description"])[:80])
    raw = {"last_analysis_stats": stats, "gti_assessment": {"verdict": v_raw, "severity": s_raw, "threat_score": ts,
                                                             "description": ga.get("description")},
           "reputation": attrs.get("reputation"), "as_owner": attrs.get("as_owner"), "country": attrs.get("country"),
           "tags": (attrs.get("tags") or [])[:20], "threat_names": names[:10],
           "meaningful_name": attrs.get("meaningful_name"), "last_final_url": attrs.get("last_final_url"),
           "title": attrs.get("title"), "last_analysis_date": attrs.get("last_analysis_date")}
    return {"verdict": verdict, "score": score, "categories": cats[:15], "malware_family": fam,
            "severity": _SEVERITY_LABEL.get(s_raw or "", None), "raw": {k: v for k, v in raw.items() if v not in (None, [], {})},
            "gti_assessment": bool(ga)}


class GtiClient:
    def __init__(self, api_key: str, limiter: Optional[RateLimiter] = None, client: Optional[httpx.AsyncClient] = None,
                 base: str = BASE):
        self.api_key = api_key
        self.limiter = limiter or RateLimiter()
        self._client = client
        self.base = base.rstrip("/")

    def _headers(self) -> dict:
        return {"x-apikey": self.api_key, "x-tool": TOOL, "Accept": "application/json"}

    async def _get(self, path: str, params: Optional[dict] = None, wait: bool = False) -> dict:
        w = self.limiter.wait_seconds()
        if w > 0:
            if not wait or w > 65:
                raise GtiError(f"quota: next call allowed in {int(w)} s", quota=True, retry_after=w)
            await asyncio.sleep(w)
        own = self._client is None
        client = self._client or httpx.AsyncClient(timeout=TIMEOUT)
        try:
            self.limiter.record()
            r = await client.get(f"{self.base}/{path}", headers=self._headers(), params=params)
        except httpx.HTTPError as e:
            raise GtiError(f"Google Threat Intelligence unreachable: {e.__class__.__name__}: {e}") from e
        finally:
            if own:
                await client.aclose()
        if r.status_code == 429:
            ra = r.headers.get("Retry-After")
            try:
                delay = float(ra) if ra else 60.0
            except ValueError:
                delay = 60.0
            delay = min(max(delay, 5.0), 3600.0)
            self.limiter.backoff(delay)
            raise GtiError(f"quota exceeded (HTTP 429) — backing off {int(delay)} s", status=429, quota=True, retry_after=delay)
        if r.status_code == 401:
            raise GtiError("the API key was rejected (HTTP 401 WrongCredentialsError)", status=401)
        if r.status_code == 403:
            raise GtiError("this API key is not allowed to use that endpoint (HTTP 403 — a GTI/Enterprise licence is needed)", status=403)
        if r.status_code == 404:
            return {}
        if r.status_code >= 500:
            self.limiter.backoff(30)
            raise GtiError(f"Google Threat Intelligence error HTTP {r.status_code}", status=r.status_code)
        if r.status_code != 200:
            try:
                msg = (r.json().get("error") or {}).get("message") or r.text[:200]
            except ValueError:
                msg = r.text[:200]
            raise GtiError(f"HTTP {r.status_code}: {msg}", status=r.status_code)
        try:
            return r.json()
        except ValueError as e:
            raise GtiError("the API answered with something that is not JSON") from e

    async def lookup(self, type_: str, value: str, wait: bool = False) -> dict:
        """One indicator. Returns normalize() output (+ `found` False when GTI has never seen it)."""
        path = PATHS.get(type_)
        if not path:
            raise GtiError(f"Google Threat Intelligence does not look up '{type_}' indicators")
        ident = url_id(value) if type_ == "url" else value
        data = await self._get(f"{path}/{ident}", wait=wait)
        obj = data.get("data") or {}
        if not obj:
            return {"verdict": "unknown", "score": 0, "categories": [], "malware_family": None, "severity": None,
                    "raw": {}, "found": False, "gti_assessment": False}
        out = normalize(obj.get("type") or type_, obj.get("attributes") or {})
        out["found"] = True
        return out

    async def test(self) -> dict:
        """A real lookup of a well-known address to prove the key works; says whether the
        key is GTI-enabled (gti_assessment present) or a plain VirusTotal key."""
        res = await self.lookup("ip", "8.8.8.8", wait=True)
        return {"ok": True, "gti_assessment": bool(res.get("gti_assessment")),
                "verdict": res.get("verdict"), "note": ("GTI assessment available"
                                                        if res.get("gti_assessment") else
                                                        "the key answers, but without gti_assessment — a plain VirusTotal key: "
                                                        "verdicts come from the engine vote, not the Google TI score")}

    async def ioc_stream(self, since: Optional[datetime] = None, cursor: Optional[str] = None, limit: int = 40,
                         extra_filter: str = "") -> dict:
        """One page of the IoC Stream (hunting + subscriptions). Returns {"indicators": [...], "cursor": next or None}."""
        flt = []
        if since:
            flt.append("date:" + since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + "+")
        if extra_filter:
            flt.append(extra_filter)
        params = {"limit": min(40, max(1, limit)), "order": "date-"}
        if flt:
            params["filter"] = " ".join(flt)
        if cursor:
            params["cursor"] = cursor
        data = await self._get("ioc_stream", params=params, wait=True)
        out = []
        for obj in data.get("data") or []:
            t = {"ip_address": "ip", "domain": "domain", "url": "url", "file": "sha256"}.get(obj.get("type"))
            if not t:
                continue
            attrs = obj.get("attributes") or {}
            n = normalize(obj.get("type"), attrs)
            value = obj.get("id") if t != "url" else (attrs.get("url") or attrs.get("last_final_url"))
            if t == "sha256":
                value = attrs.get("sha256") or obj.get("id")
            if not value:
                continue
            ctx = obj.get("context_attributes") or {}
            n["raw"]["ioc_stream"] = {"origin": ctx.get("origin"), "notification_date": ctx.get("notification_date"),
                                      "sources": [s.get("label") or s.get("id") for s in (ctx.get("sources") or []) if isinstance(s, dict)][:5],
                                      "tags": (ctx.get("tags") or [])[:10]}
            if n["verdict"] == "unknown":
                n["verdict"], n["score"] = "suspicious", max(n["score"], 50)      # it is in the stream for a reason
            out.append({"type": t, "value": value, **n})
        nxt = (data.get("meta") or {}).get("cursor")
        return {"indicators": out, "cursor": nxt}


_LIMITERS: dict[int, RateLimiter] = {}


def limiter_for(source_id: int, per_minute: int, per_day: int) -> RateLimiter:
    """One limiter per configured source for the life of the process."""
    lim = _LIMITERS.get(source_id)
    if lim is None or lim.per_minute != per_minute or lim.per_day != per_day:
        lim = _LIMITERS[source_id] = RateLimiter(per_minute, per_day)
    return lim
