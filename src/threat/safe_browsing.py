"""Google Safe Browsing v4 Lookup API client (v9.1).

  POST https://safebrowsing.googleapis.com/v4/threatMatches:find?key=API_KEY
  body {"client": {"clientId": "guardlynx", "clientVersion": "9.1"},
        "threatInfo": {"threatTypes": [MALWARE, SOCIAL_ENGINEERING, UNWANTED_SOFTWARE, POTENTIALLY_HARMFUL_APPLICATION],
                       "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                       "threatEntries": [{"url": "…"}, …]}}
  answer {"matches": [{"threatType", "platformType", "threatEntryType", "threat": {"url"},
                       "threatEntryMetadata": {"entries": [{key, value}]}, "cacheDuration": "300.000s"}]}
  — an empty object when nothing matched.
  https://developers.google.com/safe-browsing/v4/lookup-api
  https://developers.google.com/safe-browsing/reference/rest/v4/threatMatches/find

Up to 500 entries per request; the Lookup API only answers URLs (a domain is
checked as http://domain/). Quota is the Google Cloud project's (10 000/day by
default); 429 → backoff like the GTI client.
"""
from __future__ import annotations

from typing import Optional

import httpx

from threat.gti import RateLimiter

ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
THREAT_TYPES = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"]
TIMEOUT = 15.0
_SCORE = {"MALWARE": 90, "SOCIAL_ENGINEERING": 85, "UNWANTED_SOFTWARE": 60, "POTENTIALLY_HARMFUL_APPLICATION": 60}
_CAT = {"MALWARE": "malware", "SOCIAL_ENGINEERING": "phishing", "UNWANTED_SOFTWARE": "unwanted_software",
        "POTENTIALLY_HARMFUL_APPLICATION": "harmful_application"}


class SafeBrowsingError(Exception):
    def __init__(self, msg: str, status: Optional[int] = None, quota: bool = False, retry_after: float = 0.0):
        super().__init__(msg)
        self.status, self.quota, self.retry_after = status, quota, retry_after


def as_url(type_: str, value: str) -> Optional[str]:
    if type_ == "url":
        return value
    if type_ == "domain":
        return f"http://{value}/"
    return None


class SafeBrowsingClient:
    def __init__(self, api_key: str, limiter: Optional[RateLimiter] = None, client: Optional[httpx.AsyncClient] = None,
                 endpoint: str = ENDPOINT):
        self.api_key = api_key
        self.limiter = limiter or RateLimiter(per_minute=60, per_day=10_000)
        self._client = client
        self.endpoint = endpoint

    async def find(self, urls: list[str]) -> dict[str, dict]:
        """{url: {verdict, score, categories, raw}} for every URL that matched; URLs not in the
        answer are clean as far as Safe Browsing knows."""
        urls = [u for u in dict.fromkeys(urls) if u][:500]
        if not urls:
            return {}
        w = self.limiter.wait_seconds()
        if w > 0:
            raise SafeBrowsingError(f"quota: next call allowed in {int(w)} s", quota=True, retry_after=w)
        body = {"client": {"clientId": "guardlynx", "clientVersion": "9.1"},
                "threatInfo": {"threatTypes": THREAT_TYPES, "platformTypes": ["ANY_PLATFORM"],
                               "threatEntryTypes": ["URL"], "threatEntries": [{"url": u} for u in urls]}}
        own = self._client is None
        client = self._client or httpx.AsyncClient(timeout=TIMEOUT)
        try:
            self.limiter.record()
            r = await client.post(self.endpoint, params={"key": self.api_key}, json=body,
                                  headers={"Content-Type": "application/json"})
        except httpx.HTTPError as e:
            raise SafeBrowsingError(f"Safe Browsing unreachable: {e.__class__.__name__}: {e}") from e
        finally:
            if own:
                await client.aclose()
        if r.status_code == 429:
            self.limiter.backoff(60)
            raise SafeBrowsingError("quota exceeded (HTTP 429) — backing off 60 s", status=429, quota=True, retry_after=60)
        if r.status_code in (400, 403):
            try:
                msg = (r.json().get("error") or {}).get("message") or r.text[:200]
            except ValueError:
                msg = r.text[:200]
            raise SafeBrowsingError(f"Safe Browsing refused the request (HTTP {r.status_code}): {msg} — check the API key "
                                    "and that the Safe Browsing API is enabled on the Google Cloud project", status=r.status_code)
        if r.status_code >= 500:
            self.limiter.backoff(30)
            raise SafeBrowsingError(f"Safe Browsing error HTTP {r.status_code}", status=r.status_code)
        if r.status_code != 200:
            raise SafeBrowsingError(f"HTTP {r.status_code}: {r.text[:200]}", status=r.status_code)
        try:
            data = r.json() if r.content else {}
        except ValueError as e:
            raise SafeBrowsingError("Safe Browsing answered with something that is not JSON") from e
        out: dict[str, dict] = {}
        for m in data.get("matches") or []:
            u = (m.get("threat") or {}).get("url")
            tt = m.get("threatType") or ""
            if not u:
                continue
            cur = out.setdefault(u, {"verdict": "malicious", "score": 0, "categories": [], "raw": {"matches": []}})
            cur["score"] = max(cur["score"], _SCORE.get(tt, 60))
            if _CAT.get(tt, tt.lower()) not in cur["categories"]:
                cur["categories"].append(_CAT.get(tt, tt.lower()))
            cur["raw"]["matches"].append({"threatType": tt, "platformType": m.get("platformType"),
                                          "cacheDuration": m.get("cacheDuration"),
                                          "metadata": (m.get("threatEntryMetadata") or {}).get("entries")})
        return out

    async def test(self) -> dict:
        """A real call with Google's own test URL (http://testsafebrowsing.appspot.com/s/malware.html)
        must come back flagged — proves the key and the enabled API."""
        probe = "http://testsafebrowsing.appspot.com/s/malware.html"
        res = await self.find([probe])
        hit = probe in res or any(k.rstrip("/") == probe for k in res)
        return {"ok": True, "flagged_probe": hit,
                "note": "key accepted; the Safe Browsing test URL was flagged" if hit else
                        "key accepted, but the Safe Browsing test URL was not flagged — check the API's lists"}


_LIMITERS: dict[int, RateLimiter] = {}


def limiter_for(source_id: int, per_minute: int, per_day: int) -> RateLimiter:
    lim = _LIMITERS.get(source_id)
    if lim is None or lim.per_minute != per_minute or lim.per_day != per_day:
        lim = _LIMITERS[source_id] = RateLimiter(per_minute, per_day)
    return lim

