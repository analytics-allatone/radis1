"""
api/v1/integrations_api.py — Administration → Integrations.

One read-only call that lists every integration the product has and its live
state, straight from the tables and services that own them:

  channels     notification destinations (channel accounts, webhook channels,
               alert delivery configured in the API environment)
  email        mail connectors (Microsoft 365, Google Workspace, own server)
  syslog       firewall syslog sources and the listener
  network      network devices (SNMP / SSH)
  grafana      the Grafana the console embeds (GRAFANA_URL), health-checked
  waf          WAF gateway nodes
  agents       endpoint agents, pending enrollment tokens and the MQTT broker
  vpn          (v9.1) site-to-site VPN connections and the sentinel-vpn sidecar
  antivirus    antivirus / EDR connectors (v9.1)

GET /integrations/summary
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Awaitable

from fastapi import APIRouter, Depends
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from core.settings import settings
from db.db import get_async_db
from schemas.v1.standard_schema import standard_success_response
from vpn.integrations import vpn_section as _vpn   # v9.1

integrations_router = APIRouter(prefix="/integrations")

# a gateway / device that has not reported for this long is shown as stale
STALE_AFTER = timedelta(minutes=10)


def _iso(v):
    if isinstance(v, datetime):
        if v.tzinfo is None:
            v = v.replace(tzinfo=timezone.utc)
        return v.isoformat()
    return v


def _aware(v):
    if isinstance(v, datetime) and v.tzinfo is None:
        return v.replace(tzinfo=timezone.utc)
    return v


def _mask(identifier: str | None) -> str:
    """Show enough of an address/number to recognise it, not to harvest it."""
    s = (identifier or "").strip()
    if "@" in s:
        local, _, dom = s.partition("@")
        return f"{local[:2]}…@{dom}" if len(local) > 2 else s
    if len(s) > 8:
        return f"{s[:3]}…{s[-3:]}"
    return s


def _section(sid: str, label: str, page: str, items: list[dict], *, empty_hint: str,
             extra: dict | None = None) -> dict:
    counts = {"ok": 0, "warn": 0, "error": 0, "off": 0}
    for it in items:
        counts[it["state"]] = counts.get(it["state"], 0) + 1
    if counts["error"]:
        state = "error"
    elif counts["warn"]:
        state = "warn"
    elif counts["ok"]:
        state = "ok"
    else:
        state = "off"
    out = {"id": sid, "label": label, "page": page, "state": state, "configured": len(items),
           "counts": counts, "items": items, "empty_hint": empty_hint}
    if extra:
        out.update(extra)
    return out


async def _guard(sid: str, label: str, page: str, fn: Callable[[], Awaitable[dict]]) -> dict:
    """One failing source (a table not yet created, a probe that throws) must not
    take the whole page down: it is reported as that integration's error."""
    try:
        return await fn()
    except Exception as e:  # noqa: BLE001 — reported to the admin, not swallowed
        return {"id": sid, "label": label, "page": page, "state": "error", "configured": 0,
                "counts": {"ok": 0, "warn": 0, "error": 1, "off": 0}, "items": [],
                "error": f"{type(e).__name__}: {str(e)[:200]}", "empty_hint": ""}


async def _tcp_reachable(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        w.close()
        try:
            await w.wait_closed()
        except Exception:  # noqa: BLE001
            pass
        return True
    except Exception:  # noqa: BLE001
        return False


# ── sections ─────────────────────────────────────────────────────────────────

async def _channels(db: AsyncSession) -> dict:
    from models.channel_account_model import ChannelAccount
    from models.user_model import CommunicationChannel

    items: list[dict] = []
    for a in (await db.execute(select(ChannelAccount).order_by(ChannelAccount.id))).scalars().all():
        if not a.is_active:
            state, detail = "off", "disabled"
        elif a.is_verified:
            state, detail = "ok", "verified"
        else:
            state, detail = "warn", "not verified yet — send a test from Messages"
        items.append({"name": a.label, "kind": a.channel_type, "target": _mask(a.identifier),
                      "state": state, "detail": detail, "updated_at": _iso(a.updated_at)})
    for c in (await db.execute(select(CommunicationChannel).order_by(CommunicationChannel.id))).scalars().all():
        items.append({"name": c.name, "kind": c.type, "target": _mask(c.value), "state": "ok",
                      "detail": "webhook channel"})
    # alert delivery configured in the API environment (values never returned)
    env = [("Alert e-mail", "email", settings.alert_email_to), ("Alert Slack webhook", "slack", settings.alert_slack_webhook),
           ("Alert Teams webhook", "teams", settings.alert_teams_webhook), ("Alert Telegram", "telegram", settings.alert_telegram)]
    for name, kind, val in env:
        if val:
            items.append({"name": name, "kind": kind, "target": "set in the API environment", "state": "ok",
                          "detail": f"alerts at severity ≥ {settings.alert_notify_min_severity}"})
    return _section("channels", "Communication channels", "/app/messages", items,
                    empty_hint="No notification channel yet: add one under Monitoring → Messages "
                               "(e-mail, Slack, Teams, Telegram, WhatsApp, webhook).")


async def _email(db: AsyncSession) -> dict:
    from models.email_model import EmailConnectors

    items = []
    for c in (await db.execute(select(EmailConnectors).order_by(EmailConnectors.id))).scalars().all():
        if not c.enabled:
            state, detail = "off", "disabled"
        elif c.status == "ok":
            state, detail = "ok", f"{c.mailboxes or 0} mailbox(es), {c.messages_seen or 0} messages seen"
        elif c.status == "error":
            state, detail = "error", (c.last_error or "last poll failed")[:240]
        else:
            state, detail = "warn", "not polled yet"
        items.append({"name": c.name, "kind": c.kind, "state": state, "detail": detail,
                      "last_seen": _iso(c.last_success_at), "last_poll_at": _iso(c.last_poll_at)})
    return _section("email", "Email connectors", "/app/xdr/email?tab=connectors", items,
                    empty_hint="No mail source connected: add Microsoft 365, Google Workspace or your own "
                               "mail server under XDR → Email security → Connectors.")


async def _syslog(db: AsyncSession) -> dict:
    from models.syslog_model import SyslogSources

    now = datetime.now(timezone.utc)
    items = []
    for s in (await db.execute(select(SyslogSources).order_by(SyslogSources.name))).scalars().all():
        last = _aware(s.last_seen)
        if not s.enabled:
            state, detail = "off", "disabled"
        elif s.status == "pending":
            state, detail = "warn", "auto-registered — approve it under Firewall Logs"
        elif last and now - last > STALE_AFTER:
            state, detail = "warn", "silent — no syslog for over 10 minutes"
        elif last:
            state, detail = "ok", f"{s.events_total or 0} events received"
        else:
            state, detail = "warn", "registered, nothing received yet"
        items.append({"name": s.name, "kind": s.vendor, "target": s.ip, "state": state, "detail": detail,
                      "last_seen": _iso(s.last_seen)})
    listener = {"enabled": bool(settings.syslog_enabled), "udp_port": settings.syslog_udp_port,
                "tcp_port": settings.syslog_tcp_port}
    return _section("syslog", "Firewall syslog sources", "/app/syslog", items,
                    empty_hint="No firewall sends syslog yet: add one under Monitoring → Firewall Logs "
                               f"and point it at this server, UDP/TCP {settings.syslog_udp_port}.",
                    extra={"listener": listener})


async def _network(db: AsyncSession) -> dict:
    from models.netmon_model import NetworkDevices

    items = []
    for d in (await db.execute(select(NetworkDevices).order_by(NetworkDevices.name))).scalars().all():
        if not d.enabled:
            state, detail = "off", "monitoring disabled"
        elif d.status == "up":
            state, detail = "ok", "up"
        elif d.status == "down":
            state, detail = "error", d.last_error or "not answering SNMP"
        elif d.status == "degraded":
            state, detail = "warn", d.last_error or "degraded"
        else:
            state, detail = "warn", "not polled yet"
        items.append({"name": d.name, "kind": d.vendor, "target": d.host, "state": state, "detail": detail,
                      "last_seen": _iso(d.last_polled)})
    return _section("network", "Network devices", "/app/network", items,
                    empty_hint="No router or switch monitored: add one under Monitoring → Network Devices (SNMP v2c/v3).",
                    extra={"polling": bool(settings.netmon_enabled)})


async def _grafana(_db: AsyncSession) -> dict:
    url = (settings.grafana_url or "").strip().rstrip("/")
    if not url:
        return _section("grafana", "Grafana", "/app/grafanaDashboard", [],
                        empty_hint="GRAFANA_URL is not set on the API, so Grafana's health is not checked here. "
                                   "Set GRAFANA_URL=http://<grafana-host>:3000 in the API environment.",
                        extra={"url": None})
    import httpx
    state, detail, version = "error", "", None
    try:
        async with httpx.AsyncClient(timeout=3.0, verify=False) as c:
            r = await c.get(f"{url}/api/health")
        if r.status_code == 200:
            body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            version = body.get("version")
            db_ok = body.get("database", "ok") == "ok"
            state = "ok" if db_ok else "warn"
            detail = f"healthy{f', Grafana {version}' if version else ''}" if db_ok else "reachable, database not ok"
        else:
            detail = f"answered HTTP {r.status_code}"
    except Exception as e:  # noqa: BLE001
        detail = f"unreachable: {type(e).__name__}"
    return _section("grafana", "Grafana", "/app/grafanaDashboard",
                    [{"name": "Grafana", "kind": "grafana", "target": url, "state": state, "detail": detail}],
                    empty_hint="", extra={"url": url})


async def _waf(db: AsyncSession) -> dict:
    from models.waf_model import WafGateways

    now = datetime.now(timezone.utc)
    items = []
    for g in (await db.execute(select(WafGateways).order_by(WafGateways.name))).scalars().all():
        last = _aware(g.last_seen)
        if g.status == "error":
            state, detail = "error", (g.last_error or "configuration failed")[:240]
        elif g.status == "pending" or not last:
            state, detail = "warn", "registered, never connected — run gateway/setup-waf.sh with its token"
        elif now - last > STALE_AFTER:
            state, detail = "warn", "offline — no check-in for over 10 minutes"
        else:
            in_sync = not g.served_version or g.applied_version == g.served_version
            state = "ok" if in_sync else "warn"
            detail = "online, configuration applied" if in_sync else "online, applying a newer configuration"
        items.append({"name": g.name, "kind": "waf-gateway", "target": g.remote_ip, "state": state,
                      "detail": detail, "last_seen": _iso(g.last_seen)})
    return _section("waf", "WAF gateways", "/app/waf?tab=gateways", items,
                    empty_hint="No WAF gateway registered: register one under Protection → WAF → Gateways, "
                               "then install it with gateway/setup-waf.sh.")


async def _agents(db: AsyncSession) -> dict:
    from models.agent_model import Agents
    from models.agent_enrollment_model import AgentEnrollments

    now = datetime.now(timezone.utc)
    by_status: dict[str, int] = {}
    for status, n in (await db.execute(select(Agents.status, func.count()).group_by(Agents.status))).all():
        by_status[status or "unknown"] = int(n)
    total = sum(by_status.values())
    pending_tokens = (await db.execute(
        select(func.count()).select_from(AgentEnrollments).where(
            AgentEnrollments.used_at.is_(None), AgentEnrollments.revoked.is_(False),
            AgentEnrollments.expires_at > now))).scalar() or 0
    last_enrolled = (await db.execute(select(func.max(AgentEnrollments.used_at)))).scalar()

    broker = await _tcp_reachable(settings.mqtt_host, int(settings.mqtt_port))
    items = [{
        "name": "MQTT broker", "kind": "mqtt", "target": f"{settings.advertised_mqtt_host}:{settings.mqtt_public_port or settings.mqtt_port}",
        "state": "ok" if broker else "error",
        "detail": "reachable from the API" if broker else
                  f"the API cannot reach {settings.mqtt_host}:{settings.mqtt_port} — agents cannot report",
    }]
    active = by_status.get("active", 0)
    if total:
        items.append({"name": "Endpoint agents", "kind": "agents", "target": f"{active}/{total} active",
                      "state": "ok" if active == total else ("warn" if active else "error"),
                      "detail": ", ".join(f"{n} {s.replace('_', ' ')}" for s, n in sorted(by_status.items()))})
    if pending_tokens:
        items.append({"name": "Enrollment tokens", "kind": "enrollment", "target": f"{pending_tokens} unused",
                      "state": "warn", "detail": "install commands issued but not run yet"})
    return _section("agents", "Agents & enrollment", "/app/agents", items,
                    empty_hint="",
                    extra={"agents_total": total, "agents_by_status": by_status,
                           "pending_enrollments": int(pending_tokens), "last_enrolled_at": _iso(last_enrolled),
                           "enroll_page": "/app/installation"})


async def _antivirus(db: AsyncSession) -> dict:
    """v9.1: antivirus / EDR connectors (av_connectors) — state, last sync, detections synced."""
    from av.service import integrations_section
    return await integrations_section(db)


async def _identity(db: AsyncSession) -> dict:
    """v9.1.1: Entra ID connectors (entra_connectors) — state, last sync, sign-ins synced."""
    from identity.entra import integrations_section
    return await integrations_section(db)


SECTIONS: list[tuple[str, str, str, Callable[[AsyncSession], Awaitable[dict]]]] = [
    ("agents", "Agents & enrollment", "/app/agents", _agents),
    ("channels", "Communication channels", "/app/messages", _channels),
    ("email", "Email connectors", "/app/xdr/email?tab=connectors", _email),
    ("syslog", "Firewall syslog sources", "/app/syslog", _syslog),
    ("network", "Network devices", "/app/network", _network),
    ("waf", "WAF gateways", "/app/waf?tab=gateways", _waf),
    ("grafana", "Grafana", "/app/grafanaDashboard", _grafana),
    ("vpn", "VPN connections", "/app/vpn", _vpn),   # v9.1
    ("antivirus", "Antivirus / EDR", "/app/integrations#antivirus", _antivirus),   # v9.1
    ("identity", "Identity — Entra ID", "/app/identity?tab=entra", _identity),   # v9.1.1
]


@integrations_router.get("/summary")
async def integrations_summary(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns every integration the product has with its live state, for Administration → Integrations.

    data.sections is a list, one per integration kind — agents (agent counts by status, unused enrollment
    tokens, MQTT broker reachability), channels (channel accounts, webhook channels and alert delivery set
    in the API environment; addresses are masked, secrets are never returned), email (mail connectors),
    syslog (firewall sources and the listener ports), network (SNMP devices), waf (WAF gateway nodes) and
    grafana (health of GRAFANA_URL when it is set). Each section has id, label, page (the console page that
    manages it), state (ok | warn | error | off — the worst of its items, off when nothing is configured),
    configured (item count), counts per state, items [{name, kind, target, state, detail, last_seen?}]
    and empty_hint (what to set up when there is nothing). A section whose source fails is returned with
    state error and an error message instead of failing the whole call. data.generated_at is the UTC time
    of the snapshot."""
    sections = []
    # one session: run the sections one after another (an AsyncSession is not concurrency-safe)
    for sid, label, page, fn in SECTIONS:
        sections.append(await _guard(sid, label, page, lambda fn=fn: fn(db)))
        try:
            await db.rollback()   # a failed query must not poison the next section
        except Exception:  # noqa: BLE001
            pass
    return standard_success_response(
        data={"sections": sections, "generated_at": datetime.now(timezone.utc).isoformat()},
        message="Integrations")
