"""Server-side resolution of the AI provider catalog (v8.8).

Agents report network connections as socket tuples — a destination IP and port,
never a hostname — so a catalog that only lists domains matches nothing. This
module resolves every catalog domain to its current IP set and keeps it in
`ai_provider_ips`; the classifier matches connection IPs against that set.

* a bare registrable domain ("perplexity.ai") is also tried as api./www.<domain>,
  because many catalog entries name the site rather than the API host;
* only globally routable answers are kept: a DNS sinkhole that answers 0.0.0.0 or
  127.0.0.1 for blocked AI domains must not turn every localhost socket into "AI";
* an address is kept for AI_IP_TTL_DAYS after it was last returned (CDNs rotate
  addresses, and a workstation may still use an address the server no longer gets);
* runs at startup and every AI_IP_REFRESH_MINUTES (background task in main.py);
  failures are logged and retried on the next cycle, never raised.

Limit: an IP that a CDN shares between a provider and unrelated sites matches as
that provider. Routes record `matched_by="ip"` so the console can show the match
was by address; hostname evidence from the agent's DNS cache (`dns_cache`
collector) takes precedence whenever it is available.
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from core.settings import settings
from db.db import get_async_session
from models.aiflow_model import AiProviders, AiProviderIps

STATUS: dict = {"at": None, "domains": 0, "resolved_domains": 0, "ips": 0,
                "failed": [], "error": None, "duration_ms": None}


def candidate_names(domain: str) -> list[str]:
    """The names worth resolving for one catalog domain."""
    d = (domain or "").strip().lower().lstrip("*.").lstrip(".").rstrip(".")
    if not d or "/" in d or " " in d:
        return []
    out = [d]
    if d.count(".") == 1:                    # registrable domain → typical hosts too
        out += [f"api.{d}", f"www.{d}"]
    return out


def public_ips(addrs) -> list[str]:
    out = set()
    for a in addrs:
        try:
            ip = ipaddress.ip_address(str(a).split("%", 1)[0])
        except ValueError:
            continue
        if ip.is_global:
            out.add(str(ip))
    return sorted(out)


def _resolve_sync(name: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    return public_ips(i[4][0] for i in infos)


async def _resolve(name: str, sem: asyncio.Semaphore) -> list[str]:
    async with sem:
        try:
            return await asyncio.wait_for(asyncio.to_thread(_resolve_sync, name), timeout=10)
        except asyncio.TimeoutError:
            return []


async def refresh_provider_ips() -> dict:
    """Resolve every catalog domain now, upsert the answers, drop expired ones.
    Returns (and stores in STATUS) a summary for the console."""
    t0 = time.monotonic()
    async with get_async_session() as db:
        providers = (await db.execute(select(AiProviders))).scalars().all()
        jobs = [(p.name, n) for p in providers for d in (p.domains or []) for n in candidate_names(d)]

    sem = asyncio.Semaphore(16)
    answers = await asyncio.gather(*(_resolve(n, sem) for _, n in jobs))

    now = datetime.now(timezone.utc)
    rows, ok_names = [], set()
    seen_keys = set()
    for (prov, name), ips in zip(jobs, answers):
        if ips:
            ok_names.add(name)
            for ip in ips:
                if (prov, name, ip) in seen_keys:       # one row per key per statement
                    continue
                seen_keys.add((prov, name, ip))
                rows.append({"provider_name": prov, "domain": name, "ip": ip,
                             "first_seen": now, "last_seen": now})
    # a catalog domain counts as failed only if none of its candidate names resolved
    by_domain: dict[str, bool] = {}
    for prov, name in jobs:
        root = name.split(".", 1)[1] if name.startswith(("api.", "www.")) and name.count(".") == 2 else name
        by_domain[root] = by_domain.get(root, False) or name in ok_names
    failed_domains = sorted(d for d, ok in by_domain.items() if not ok)

    async with get_async_session() as db:
        if rows:
            stmt = pg_insert(AiProviderIps).values(rows)
            stmt = stmt.on_conflict_do_update(constraint="uq_ai_provider_ip",
                                              set_={"last_seen": stmt.excluded.last_seen})
            await db.execute(stmt)
        cutoff = now - timedelta(days=max(1, settings.ai_ip_ttl_days))
        await db.execute(delete(AiProviderIps).where(AiProviderIps.last_seen < cutoff))
        # DNS observations are only useful while recent; keep 30 days
        from models.aiflow_model import DnsObservations
        await db.execute(delete(DnsObservations).where(DnsObservations.last_seen < now - timedelta(days=30)))
        await db.commit()
        total = len((await db.execute(select(AiProviderIps.ip).distinct())).all())

    from aiflows.classify import invalidate_cache
    invalidate_cache()
    STATUS.update({"at": now.isoformat(), "domains": len(by_domain),
                   "resolved_domains": len(by_domain) - len(failed_domains),
                   "ips": total, "failed": failed_domains[:50], "error": None,
                   "duration_ms": int((time.monotonic() - t0) * 1000)})
    return dict(STATUS)


async def run() -> None:
    """Background loop started from main.py's lifespan."""
    await asyncio.sleep(3)
    while True:
        try:
            r = await refresh_provider_ips()
            print(f"[aiflow] provider IPs refreshed: {r['resolved_domains']}/{r['domains']} domains, "
                  f"{r['ips']} addresses ({r['duration_ms']} ms)"
                  + (f"; unresolved: {', '.join(r['failed'][:8])}" if r["failed"] else ""))
        except asyncio.CancelledError:
            raise
        except Exception as e:                                  # noqa: BLE001
            STATUS.update({"error": str(e)[:300], "at": datetime.now(timezone.utc).isoformat()})
            print(f"[aiflow] provider IP refresh failed: {e!r}")
        await asyncio.sleep(max(5, settings.ai_ip_refresh_minutes) * 60)
