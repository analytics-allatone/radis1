"""Runtime classifier: turns agent network telemetry into AI-flow evidence.

What the agents actually send (agent/collectors/network_collector.py):
a `network` event per socket seen by psutil — destination IP + port, the owning
process and user — and NO hostname. Hostnames arrive separately from the OS DNS
cache collector (agent/collectors/dns_cache.py, v8.8) as `network` events with
action `dns_cache`, `network_dns_query` = name and `network_dns_response` = IPs.

Matching order per event (first hit wins):
  1. hostname suffix against each provider's domains — the event's own DNS query,
     or (for a connection) the hostname this agent's DNS cache resolved to that IP
  2. destination IP against the provider IPs the server resolved (resolver.py)
  3. destination IP prefix against ip_prefixes
  4. destination port against a local runtime's ports (Ollama 11434, …)
  5. process name against process_hints

Matched events are aggregated into ai_flows (one row per agent+process+
provider+host) with `matched_by` saying which rule matched. A route seen for the
FIRST time while its provider is unsanctioned raises a severity-4 security alert
(rule AI-SHADOW-ROUTE), so shadow AI lands in the SOC detections table.

When a DNS answer teaches us a NEW hostname→IP pair for an agent, that agent's
connections to the IP from the last 30 minutes are classified too: the DNS cache
is read every minute, connections every 2 s, so the connection usually arrives
first.
"""
from __future__ import annotations

import ipaddress
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, tuple_
from sqlalchemy.dialects.postgresql import insert as pg_insert

from db.db import get_async_session
from models.aiflow_model import AiProviders, AiFlows, AiProviderIps, DnsObservations
from models.security_alert_model import SecurityAlerts

_CACHE: dict = {"at": 0.0, "providers": [], "ip_map": {}}
_CACHE_TTL = 60.0
DNS_ACTIONS = ("dns_cache", "dns_query")
DNS_PROCESS = "(DNS cache)"          # route for a lookup whose process is unknown
RETRO_MINUTES = 30
BROWSERS = ("chrome", "msedge", "firefox", "brave", "opera", "safari", "iexplore", "vivaldi", "arc")


async def _load(db) -> tuple[list[dict], dict]:
    now = time.monotonic()
    if now - _CACHE["at"] < _CACHE_TTL and _CACHE["providers"]:
        return _CACHE["providers"], _CACHE["ip_map"]
    rows = (await db.execute(select(AiProviders).order_by(AiProviders.name))).scalars().all()
    providers = [{
        "name": r.name, "category": r.category, "sanctioned": bool(r.sanctioned),
        "policy": r.policy,
        "domains": [d.lower().lstrip("*.").lstrip(".") for d in (r.domains or []) if d],
        "ip_prefixes": list(r.ip_prefixes or []),
        "ports": [int(p) for p in (r.ports or [])],
        "hints": [h.lower() for h in (r.process_hints or [])],
    } for r in rows]
    ip_map: dict[str, list[tuple[str, str]]] = {}
    for prov, domain, ip in (await db.execute(
            select(AiProviderIps.provider_name, AiProviderIps.domain, AiProviderIps.ip))).all():
        ip_map.setdefault(ip, []).append((prov, domain))
    _CACHE.update({"providers": providers, "ip_map": ip_map, "at": now})
    return providers, ip_map


async def _providers(db) -> list[dict]:            # kept for callers of the v8.7 name
    return (await _load(db))[0]


def invalidate_cache() -> None:
    _CACHE["at"] = 0.0


def _host_matches(host: str, domain: str) -> bool:
    return bool(domain) and (host == domain or host.endswith("." + domain))


def _is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.split("%", 1)[0]).is_global
    except ValueError:
        return False


def _norm_host(h) -> str:
    return str(h or "").strip().lower().rstrip(".")


def classify(ev: dict, providers: list[dict], ip_map: dict | None = None,
             host_hint: str | None = None):
    """Returns (provider, matched_by, remote_host, detail) or None."""
    own_host = _norm_host(ev.get("network_dns_query"))
    host = own_host or _norm_host(host_hint)
    ip = str(ev.get("network_dst_ip") or "").strip()
    port = ev.get("network_dst_port")
    proc = str(ev.get("process_name") or "").strip().lower()

    if host:
        for p in providers:
            if any(_host_matches(host, d) for d in p["domains"]):
                how = "dns" if own_host else "dns_correlated"
                detail = (f"{host} resolved by the agent" if own_host
                          else f"{ip} was resolved from {host} on this machine")
                return p, how, host, detail
    if ip and ip_map and _is_public(ip) and ip in ip_map:
        by_name = {p["name"]: p for p in providers}
        cands = [(by_name[n], d) for n, d in ip_map[ip] if n in by_name]
        if cands:
            # one address can serve several catalog entries (claude.ai and
            # api.anthropic.com share one): browsers → assistants, others → APIs
            want = "ai_assistant" if any(b in proc for b in BROWSERS) else "llm_api"
            cands.sort(key=lambda c: (c[0]["category"] != want, c[0]["name"]))
            p, domain = cands[0]
            names = sorted({d for _, d in cands})
            detail = f"{ip} is an address of {', '.join(names)[:200]} (server DNS)"
            return p, "ip", domain, detail
    if ip:
        for p in providers:
            if any(ip.startswith(str(pref)) for pref in p["ip_prefixes"]):
                return p, "ip_prefix", ip, f"{ip} is inside a catalog IP prefix"
    for p in providers:
        if port and port in p["ports"]:
            return p, "port", host or ip or "unknown", f"port {port}"
        if proc and any(h in proc for h in p["hints"]):
            return p, "process", host or ip or "unknown", f"process {ev.get('process_name')}"
    return None


def match_event(ev: dict, providers: list[dict], ip_map: dict | None = None) -> dict | None:
    """v8.7 signature: the matching provider or None."""
    hit = classify(ev, providers, ip_map)
    return hit[0] if hit else None


async def record_events(agent_name: str, events: list[dict]) -> int:
    """Classify a batch of network events and upsert the matched routes.
    Returns how many routes were touched. Never raises — ingest must not stall."""
    try:
        return await _record(agent_name, events)
    except Exception as e:                                   # noqa: BLE001
        print(f"[aiflow] classification skipped: {e}")
        return 0


def _dns_pairs(ev: dict) -> list[tuple[str, str]]:
    host = _norm_host(ev.get("network_dns_query"))
    if not host or "." not in host:
        return []
    resp = ev.get("network_dns_response") or []
    if isinstance(resp, str):
        resp = [x.strip() for x in resp.replace(";", ",").split(",")]
    out = []
    for ip in resp:
        ip = str(ip).strip()
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        out.append((host[:255], ip))
    return out


async def _record(agent_name: str, events: list[dict]) -> int:
    net = [e for e in events if e.get("category") == "network"
           or ("network_dst_ip" in e and not e.get("category"))]
    if not net:
        return 0

    async with get_async_session() as db:
        providers, ip_map = await _load(db)
        if not providers:
            return 0
        now = datetime.now(timezone.utc)

        # ── 1. DNS answers in this batch → dns_observations ──────────────────
        dns_events = [e for e in net if e.get("network_dns_query")]
        pairs: dict[tuple[str, str], str] = {}
        for e in dns_events:
            src = "dns_cache" if e.get("action") == "dns_cache" else "dns_query"
            for pair in _dns_pairs(e):
                pairs[pair] = src
        new_pairs: set[tuple[str, str]] = set()
        if pairs:
            known = set((await db.execute(
                select(DnsObservations.hostname, DnsObservations.ip).where(
                    DnsObservations.agent_name == agent_name,
                    tuple_(DnsObservations.hostname, DnsObservations.ip).in_(list(pairs))))).all())
            new_pairs = set(pairs) - known
            stmt = pg_insert(DnsObservations).values([
                {"agent_name": agent_name, "hostname": h, "ip": ip, "source": s,
                 "hits": 1, "first_seen": now, "last_seen": now} for (h, ip), s in pairs.items()])
            stmt = stmt.on_conflict_do_update(constraint="uq_dns_observation", set_={
                "last_seen": now, "hits": DnsObservations.hits + 1, "source": stmt.excluded.source})
            await db.execute(stmt)

        # ── 2. hostnames this machine resolved for the IPs it connected to ───
        conn_ips = {str(e.get("network_dst_ip")) for e in net
                    if e.get("network_dst_ip") and not e.get("network_dns_query")}
        host_of: dict[str, str] = {}
        if conn_ips:
            for h, ip in (await db.execute(
                    select(DnsObservations.hostname, DnsObservations.ip).where(
                        DnsObservations.agent_name == agent_name,
                        DnsObservations.ip.in_(list(conn_ips)),
                        DnsObservations.last_seen >= now - timedelta(hours=24))
                    .order_by(DnsObservations.last_seen))).all():
                host_of[ip] = h                     # latest wins
        for (h, ip) in pairs:
            host_of[ip] = h

        routes: dict[tuple, dict] = {}

        def _add(ev: dict, hit) -> None:
            p, how, host, detail = hit
            proc = ev.get("process_name") or (DNS_PROCESS if ev.get("network_dns_query") else "unknown")
            key = (agent_name, proc, p["name"], str(host)[:255])
            r = routes.get(key)
            if r is None:
                resp = ev.get("network_dns_response") or []
                r = routes[key] = {
                    "agent_name": key[0], "process_name": key[1],
                    "provider_name": key[2], "remote_host": key[3],
                    "process_executable": ev.get("process_executable"),
                    "user_name": ev.get("process_user") or ev.get("process_username") or ev.get("username"),
                    "category": p["category"],
                    "remote_ip": ev.get("network_dst_ip") or (resp[0] if isinstance(resp, list) and resp else None),
                    "remote_port": ev.get("network_dst_port"),
                    "direction": ev.get("network_direction") or "outbound",
                    "hits": 0, "bytes_out": 0, "bytes_in": 0,
                    "sanctioned": p["sanctioned"], "matched_by": how, "match_detail": detail[:255],
                }
            r["hits"] += 1
            r["bytes_out"] += int(ev.get("network_bytes_sent") or 0)
            r["bytes_in"] += int(ev.get("network_bytes_recv") or 0)

        for ev in net:
            if ev.get("action") == "close":       # the same socket was counted at connect
                continue
            ip = str(ev.get("network_dst_ip") or "")
            hint = None if ev.get("network_dns_query") else host_of.get(ip)
            hit = classify(ev, providers, ip_map, host_hint=hint)
            if hit:
                _add(ev, hit)

        # ── 3. a NEW hostname→IP for a provider: classify recent connections ─
        retro_ips: dict[str, str] = {}
        for (h, ip) in new_pairs:
            if not _is_public(ip):
                continue
            hit = classify({"network_dns_query": h}, providers)
            if hit and not any(n == hit[0]["name"] for n, _ in ip_map.get(ip, [])):
                retro_ips[ip] = h               # not already matched at ingest by server IP
        if retro_ips:
            from models.event_model import NetworkEvents
            old = (await db.execute(
                select(NetworkEvents.process_name, NetworkEvents.process_executable,
                       NetworkEvents.process_user, NetworkEvents.network_dst_ip,
                       NetworkEvents.network_dst_port, NetworkEvents.network_direction)
                .where(NetworkEvents.agent_name == agent_name,
                       NetworkEvents.network_dst_ip.in_(list(retro_ips)),
                       NetworkEvents.timestamp >= now - timedelta(minutes=RETRO_MINUTES),
                       NetworkEvents.action != "close")
                .limit(5000))).all()
            for r in old:
                ev = {"process_name": r.process_name, "process_executable": r.process_executable,
                      "process_user": r.process_user, "network_dst_ip": r.network_dst_ip,
                      "network_dst_port": r.network_dst_port, "network_direction": r.network_direction}
                hit = classify(ev, providers, None, host_hint=retro_ips.get(r.network_dst_ip))
                if hit:
                    _add(ev, hit)

        if not routes:
            await db.commit()                     # keep the DNS observations
            return 0

        # which of these routes already exist? (needed for first-seen alerting)
        keys = list(routes.keys())
        existing = set((await db.execute(
            select(AiFlows.agent_name, AiFlows.process_name,
                   AiFlows.provider_name, AiFlows.remote_host)
            .where(tuple_(AiFlows.agent_name, AiFlows.process_name,
                          AiFlows.provider_name, AiFlows.remote_host).in_(keys))
        )).all())

        stmt = pg_insert(AiFlows).values([
            {**r, "first_seen": now, "last_seen": now, "status": "new"}
            for r in routes.values()
        ])
        stmt = stmt.on_conflict_do_update(
            constraint="uq_ai_flow_route",
            set_={
                "hits": AiFlows.hits + stmt.excluded.hits,
                "bytes_out": AiFlows.bytes_out + stmt.excluded.bytes_out,
                "bytes_in": AiFlows.bytes_in + stmt.excluded.bytes_in,
                "last_seen": now,
                "remote_ip": stmt.excluded.remote_ip,
                "remote_port": stmt.excluded.remote_port,
                "sanctioned": stmt.excluded.sanctioned,
                "matched_by": stmt.excluded.matched_by,
                "match_detail": stmt.excluded.match_detail,
            })
        await db.execute(stmt)

        # first-seen unsanctioned routes → SOC alert
        for key, r in routes.items():
            if key in existing or r["sanctioned"]:
                continue
            db.add(SecurityAlerts(
                category="network", rule_id="AI-SHADOW-ROUTE", severity=4,
                agent_name=r["agent_name"],
                entity=f'{r["process_name"]} → {r["provider_name"]}',
                event_count=r["hits"], first_seen=now, last_seen=now,
                detail=(f'Shadow AI route: {r["process_name"]} on {r["agent_name"]} '
                        f'reached {r["provider_name"]} ({r["remote_host"]}) — '
                        f'provider is not sanctioned; matched by {r["matched_by"]}: {r["match_detail"]}'),
                technique="T1567", phase="Exfiltration", status="new",
            ))
        await db.commit()
        return len(routes)


async def scan_network_events(hours: int = 24) -> dict:
    """Retro-classify stored network_events (catalog edits, first install).
    Refreshes the provider IP set first when it is empty."""
    from models.event_model import NetworkEvents

    async with get_async_session() as db:
        have_ips = (await db.execute(select(AiProviderIps.id).limit(1))).first() is not None
    if not have_ips:
        from aiflows.resolver import refresh_provider_ips
        try:
            await refresh_provider_ips()
        except Exception as e:                               # noqa: BLE001
            print(f"[aiflow] provider IP refresh before scan failed: {e}")

    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    async with get_async_session() as db:
        rows = (await db.execute(
            select(NetworkEvents.agent_name, NetworkEvents.action, NetworkEvents.process_name,
                   NetworkEvents.process_executable, NetworkEvents.process_user,
                   NetworkEvents.network_dns_query, NetworkEvents.network_dns_response,
                   NetworkEvents.network_dst_ip, NetworkEvents.network_dst_port,
                   NetworkEvents.network_direction, NetworkEvents.network_bytes_sent,
                   NetworkEvents.network_bytes_recv)
            .where(NetworkEvents.timestamp >= since)
            .order_by(NetworkEvents.timestamp).limit(50_000)
        )).all()

    per_agent: dict[str, list[dict]] = {}
    for r in rows:
        per_agent.setdefault(r.agent_name or "unknown", []).append({
            "category": "network", "action": r.action, "process_name": r.process_name,
            "process_executable": r.process_executable, "process_user": r.process_user,
            "network_dns_query": r.network_dns_query,
            "network_dns_response": r.network_dns_response,
            "network_dst_ip": r.network_dst_ip, "network_dst_port": r.network_dst_port,
            "network_direction": r.network_direction,
            "network_bytes_sent": r.network_bytes_sent,
            "network_bytes_recv": r.network_bytes_recv,
        })
    touched = 0
    for agent, evs in per_agent.items():
        # DNS answers first so connections in the same window can use them
        evs.sort(key=lambda e: 0 if e.get("network_dns_query") else 1)
        for i in range(0, len(evs), 1000):
            touched += await record_events(agent, evs[i:i + 1000])
    return {"events_scanned": len(rows), "routes_touched": touched}
