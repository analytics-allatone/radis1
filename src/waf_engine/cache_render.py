"""Static-asset cache on the gateway (v8.9): nginx proxy_cache rendered from the
per-site setting (WAF → site: cache static assets on/off, TTL, extension list).

How it works on the gateway
  * one bounded cache zone for the whole node (`proxy_cache_path`, CACHE_DIR, CACHE_MAX_SIZE)
  * per site a map `$sN_cache` that is the zone name for requests whose path ends in one
    of the site's extensions and `off` for everything else — so dynamic requests are never
    cached and their cache status stays "Dynamic" (nginx: "-")
  * the cache key starts with the site's purge generation: `POST /waf/sites/{id}/cache/purge`
    increments it, the next bundle changes the key, every old entry is ignored at once
    and nginx removes it when it has been inactive for CACHE_INACTIVE
  * a client `Cache-Control: no-cache` (browser hard reload) bypasses and refreshes the
    entry (status BYPASS); an expired entry is fetched again (EXPIRED) or revalidated at
    the origin (REVALIDATED when it answers 304 — no background refresh, so these statuses
    are real and visible); a failing origin serves a stale copy (STALE)
Only responses the origin allows to be cached are stored (nginx honours Cache-Control:
private / no-store / no-cache and Set-Cookie as usual).
"""
from __future__ import annotations

import re

CACHE_DIR = "/var/cache/sentinel-waf"
CACHE_ZONE = "sentinel_cache"
CACHE_KEYS_ZONE = "64m"        # ≈ 500k keys
CACHE_MAX_SIZE = "2g"
CACHE_INACTIVE = "7d"
DEFAULT_EXTENSIONS = ["css", "js", "mjs", "map", "png", "jpg", "jpeg", "gif", "webp", "avif", "svg", "ico",
                      "woff", "woff2", "ttf", "otf", "eot", "mp4", "webm", "mp3", "pdf", "txt"]
DEFAULT_TTL_S = 3600
MIN_TTL_S, MAX_TTL_S = 30, 30 * 86400
_EXT = re.compile(r"^[A-Za-z0-9]{1,12}$")


def clean_extensions(values) -> list[str]:
    """Lower-case, de-duplicated extension list (letters and digits only, no dots).
    Raises ValueError naming the first bad one."""
    out: list[str] = []
    for v in values if isinstance(values, (list, tuple)) else str(values or "").replace(",", " ").split():
        e = str(v).strip().lstrip(".").lower()
        if not e:
            continue
        if not _EXT.match(e):
            raise ValueError(f"'{v}' is not a file extension (letters and digits only, e.g. css, woff2)")
        if e not in out:
            out.append(e)
    if len(out) > 64:
        raise ValueError("at most 64 extensions")
    return out


def clean_ttl(v) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise ValueError("the cache TTL must be a number of seconds")
    if not MIN_TTL_S <= n <= MAX_TTL_S:
        raise ValueError(f"the cache TTL must be between {MIN_TTL_S} s and {MAX_TTL_S // 86400} days")
    return n


def site_cache(site: dict) -> dict | None:
    """The site's normalised cache setting from the bundle, or None when off."""
    c = site.get("cache") or {}
    if not c.get("enabled"):
        return None
    exts = [e for e in (c.get("extensions") or DEFAULT_EXTENSIONS) if _EXT.match(str(e))]
    if not exts:
        return None
    return {"ttl_s": max(MIN_TTL_S, min(int(c.get("ttl_s") or DEFAULT_TTL_S), MAX_TTL_S)), "extensions": exts,
            "generation": int(c.get("generation") or 0)}


def zone_lines(sites: list[dict]) -> list[str]:
    """The node-wide cache zone — only when at least one site caches (so a gateway without
    the feature keeps no cache directory)."""
    if not any(site_cache(s) for s in sites or []):
        return []
    return ["# static-asset cache (v8.9): one bounded zone per node; entries are keyed by the site's purge generation",
            f"proxy_cache_path {CACHE_DIR} levels=1:2 keys_zone={CACHE_ZONE}:{CACHE_KEYS_ZONE} "
            f"max_size={CACHE_MAX_SIZE} inactive={CACHE_INACTIVE} use_temp_path=off;", ""]


def http_lines(site: dict, p: str) -> list[str]:
    """Per-site maps: which requests use the cache zone, which bypass it."""
    c = site_cache(site)
    if not c:
        return []
    rx = r"~*\.(" + "|".join(re.escape(e) for e in c["extensions"]) + r")$"
    return [f"map $uri ${p}_cache {{", "    default off;", f"    \"{rx}\" {CACHE_ZONE};", "}",
            f"map $http_cache_control ${p}_cache_bypass {{", "    default 0;", "    \"~*no-cache\" 1;", "}"]


def location_lines(site: dict, p: str) -> list[str]:
    """Directives for every forwarding location of the site (inside `location ^~ /__…/`)."""
    c = site_cache(site)
    if not c:
        return []
    return [f"        proxy_cache ${p}_cache;",
            f"        proxy_cache_key \"g{c['generation']}|$scheme|$host|$request_uri\";",
            f"        proxy_cache_valid 200 301 302 {c['ttl_s']}s;",
            "        proxy_cache_valid 404 60s;",
            f"        proxy_cache_bypass ${p}_cache_bypass;",
            "        proxy_cache_revalidate on;",
            "        proxy_cache_lock on;",
            "        proxy_cache_use_stale error timeout http_500 http_502 http_503 http_504;"]
