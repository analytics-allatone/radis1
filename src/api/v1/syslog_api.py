"""
api/v1/syslog_api.py — firewall syslog provisioning + dashboards.

GET    /syslog/sources                 registered / pending devices
POST   /syslog/sources                 register a device (admin)
PUT    /syslog/sources/{id}            edit / enable / set vendor (admin)
DELETE /syslog/sources/{id}
GET    /syslog/setup/{vendor}          copy-paste config to point the device here
GET    /syslog/overview?hours=24       KPIs, timeline, top talkers, top blocked
GET    /syslog/events                  paged, filterable
POST   /syslog/test                    inject a sample line (admin) — demo/validation
GET    /syslog/status                  listener stats

Log Analytics (v9.38.0):
GET    /syslog/analytics/fields        group-by fields + metrics
GET    /syslog/analytics/explore       group events by any field (+ filters), top values by count/bytes
GET    /syslog/analytics/timeseries    volume over time, optional split_by series
GET    /syslog/analytics/breakdowns    protocol / severity / ports / per-device + period comparison
GET    /syslog/analytics/anomalies     spikes, new talkers, new denied ports, trend jumps
GET    /syslog/analytics/export        CSV (kind=events|aggregate)
"""
from __future__ import annotations

import csv
import io
import math
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator
from zoneinfo import ZoneInfo
from sqlalchemy import select, func, desc, text
from sqlalchemy.ext.asyncio import AsyncSession

from core.settings import settings
from db.db import get_async_db
from auth.jwt_auth import verify_token, verify_admin_token
from models.syslog_model import SyslogSources, FirewallEvents
from schemas.v1.standard_schema import standard_success_response
from syslog_ingest.parsers import VENDORS
from syslog_ingest.server import ingest
from utils.audit import audit

syslog_router = APIRouter(prefix="/syslog")

VENDOR_LABELS = {"cisco_asa": "Cisco ASA", "cisco_ftd": "Cisco FTD / Firepower", "paloalto": "Palo Alto PAN-OS",
                 "fortigate": "Fortinet FortiGate", "checkpoint": "Check Point", "sonicwall": "SonicWall",
                 "generic": "Generic syslog (RFC3164/5424, key=value)"}


def _row(o):
    return {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in vars(o).items() if k != "_sa_instance_state"}


class SourceIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    vendor: str = "generic"
    ip: str = Field(..., min_length=3, max_length=64)
    site: Optional[str] = None
    lat: Optional[float] = None
    lng: Optional[float] = None
    enabled: bool = True
    notes: Optional[str] = None
    timezone: Optional[str] = Field(None, max_length=64, description="IANA zone of the device clock, e.g. Asia/Kolkata; empty = infer")

    @field_validator("timezone")
    @classmethod
    def _tz(cls, v):
        if v in (None, ""):
            return None
        try:
            ZoneInfo(v)
        except Exception:  # noqa: BLE001
            raise ValueError(f"unknown time zone '{v}' — use an IANA name such as Asia/Kolkata or UTC")
        return v


def public_port() -> int:
    """The port devices must send to: SYSLOG_PUBLIC_PORT, else 514 inside the docker image
    (compose publishes 514 -> 5514), else the listener port itself."""
    if settings.syslog_public_port:
        return settings.syslog_public_port
    import os
    return 514 if os.path.exists("/.dockerenv") else settings.syslog_udp_port


@syslog_router.get("/sources")
async def list_sources(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Lists every syslog source (registered firewalls and auto-registered pending senders) ordered by
    status then name, with all stored fields such as vendor, IP, site, coordinates and event totals."""
    rows = (await db.execute(select(SyslogSources).order_by(SyslogSources.status, SyslogSources.name))).scalars().all()
    return standard_success_response(data=[_row(r) for r in rows], message="Syslog sources")


@syslog_router.post("/sources", status_code=201)
async def add_source(req: SourceIn, request: Request, db: AsyncSession = Depends(get_async_db),
                     user: dict = Depends(verify_admin_token)):
    """Registers a syslog source (admin only) by name, vendor and IP; if a source with that IP already
    exists (for example auto-registered as pending) it is updated and marked active once it has sent events
    instead. Reloads the listener's source table and audits a new registration. 422 for an unknown vendor."""
    if req.vendor not in VENDORS:
        raise HTTPException(status_code=422, detail=f"vendor must be one of {', '.join(VENDORS)}")
    exists = (await db.execute(select(SyslogSources).where(SyslogSources.ip == req.ip))).scalars().first()
    if exists:
        # an auto-registered pending device is being claimed — update instead
        for k, v in req.model_dump().items():
            setattr(exists, k, str(v) if k in ("lat", "lng") and v is not None else v)
        exists.status = "active" if exists.events_total else "pending"
        await db.commit()
        await db.refresh(exists)
        await ingest.sources.refresh(force=True)
        return standard_success_response(data=_row(exists), message="Source updated")
    row = SyslogSources(**{**req.model_dump(), "lat": str(req.lat) if req.lat is not None else None,
                           "lng": str(req.lng) if req.lng is not None else None}, created_by=user.get("email"))
    db.add(row)
    await db.commit()
    await db.refresh(row)
    await ingest.sources.refresh(force=True)
    await audit(db, request, action="syslog.source.create", actor=user, target_type="syslog_source", target_id=req.ip,
                detail={"vendor": req.vendor, "name": req.name})
    return standard_success_response(data=_row(row), message="Source registered")


@syslog_router.put("/sources/{source_id}")
async def update_source(source_id: int, req: SourceIn, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_admin_token)):
    """Replaces a syslog source's settings (admin only) — name, vendor, IP, site, coordinates, enabled,
    notes — promoting a pending enabled source to active once it has events, then reloads the listener's
    source table and writes an audit entry. 404 if unknown, 422 for an unknown vendor."""
    row = (await db.execute(select(SyslogSources).where(SyslogSources.id == source_id))).scalars().first()
    if not row:
        raise HTTPException(status_code=404, detail="Source not found")
    if req.vendor not in VENDORS:
        raise HTTPException(status_code=422, detail=f"vendor must be one of {', '.join(VENDORS)}")
    for k, v in req.model_dump().items():
        setattr(row, k, str(v) if k in ("lat", "lng") and v is not None else v)
    if row.status == "pending" and row.enabled:
        row.status = "active" if row.events_total else "pending"
    await db.commit()
    await db.refresh(row)
    await ingest.sources.refresh(force=True)
    await audit(db, request, action="syslog.source.update", actor=user, target_type="syslog_source", target_id=row.ip)
    return standard_success_response(data=_row(row), message="Source updated")


@syslog_router.delete("/sources/{source_id}")
async def delete_source(source_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_admin_token)):
    """Deletes a syslog source (admin only), reloads the listener's source table and writes an audit
    entry; 404 if the source does not exist."""
    row = (await db.execute(select(SyslogSources).where(SyslogSources.id == source_id))).scalars().first()
    if not row:
        raise HTTPException(status_code=404, detail="Source not found")
    await db.delete(row)
    await db.commit()
    await ingest.sources.refresh(force=True)
    await audit(db, request, action="syslog.source.delete", actor=user, target_type="syslog_source", target_id=row.ip)
    return standard_success_response(data={"deleted": source_id}, message="Source removed")


@syslog_router.get("/setup/{vendor}")
async def setup_instructions(vendor: str, request: Request, user: dict = Depends(verify_token)):
    """Returns a copy-paste configuration snippet that points a firewall of the given vendor (cisco_asa,
    cisco_ftd, paloalto, fortigate, checkpoint, sonicwall, generic rsyslog) at this server's syslog
    listener, filled in with the server host and UDP/TCP ports; 404 for an unknown vendor."""
    host = settings.mqtt_public_host or request.headers.get("x-forwarded-host") or (request.client.host if request.client else "SENTINEL_HOST")
    if settings.public_base_url:
        host = settings.public_base_url.split("://", 1)[-1].split("/")[0].split(":")[0]
    udp = tcp = public_port()
    guides = {
        "cisco_asa": f"""! Cisco ASA — send to Sentinel over UDP {udp}
logging enable
logging timestamp
logging trap informational
logging host inside {host} udp/{udp}
! optional: TCP with octet framing
! logging host inside {host} tcp/{tcp}
logging device-id hostname""",
        "cisco_ftd": f"""# Cisco FTD / Firepower (FMC): Devices > Platform Settings > Syslog
#   Logging Destinations: add Syslog Servers -> {host}, protocol UDP, port {udp}
#   Enable Logging, Logging Level: informational, Device ID: hostname
# For connection events also enable "Log at End of Connection" on the ACP rules.""",
        "paloalto": f"""# Palo Alto PAN-OS
# 1. Device > Server Profiles > Syslog > Add
#      Name: sentinel   Server: {host}   Transport: UDP   Port: {udp}   Format: BSD   Facility: LOG_USER
# 2. Objects > Log Forwarding > Add profile "to-sentinel": Traffic + Threat + URL -> syslog: sentinel
# 3. Policies > Security > each rule > Actions > Log Forwarding: to-sentinel (log at session end)
# 4. Device > Log Settings > System/Config -> syslog: sentinel
# Commit.""",
        "fortigate": f"""# FortiGate (FortiOS 6/7)
config log syslogd setting
    set status enable
    set server "{host}"
    set port {udp}
    set mode udp
    set facility local7
    set format default
end
config log syslogd filter
    set severity information
    set forward-traffic enable
    set local-traffic enable
    set anomaly enable
end""",
        "checkpoint": f"""# Check Point: use Log Exporter (syslog, format: syslog/cef)
cp_log_export add name sentinel target-server {host} target-port {udp} protocol udp format syslog
cp_log_export restart name sentinel""",
        "sonicwall": f"""# SonicWall: Device > Log > Syslog
#   Add syslog server {host}, port {udp}, protocol UDP, format "Default" (key=value), facility local0.""",
        "generic": f"""# rsyslog (Linux servers / routers / anything else) — /etc/rsyslog.d/50-sentinel.conf
# RFC 5424 format carries the year and the time zone, so timestamps are exact.
*.* @{host}:{udp};RSYSLOG_SyslogProtocol23Format        # UDP
# *.* @@{host}:{tcp};RSYSLOG_SyslogProtocol23Format     # TCP (reliable)
# then: systemctl restart rsyslog
# Devices that can only send classic (RFC 3164) syslog: set this device's Time zone here.""",
    }
    if vendor not in guides:
        raise HTTPException(status_code=404, detail="Unknown vendor")
    note = None
    if udp != settings.syslog_udp_port:
        note = (f"Devices send to port {udp}; it is forwarded to the listener on {settings.syslog_udp_port} inside "
                f"the container. Allow UDP/TCP {udp} from your devices only in the server and cloud firewall.")
    return standard_success_response(data={"vendor": vendor, "label": VENDOR_LABELS[vendor], "host": host,
                                           "udp_port": udp, "tcp_port": tcp, "listener_port": settings.syslog_udp_port,
                                           "note": note, "config": guides[vendor]},
                                     message="Setup instructions")


@syslog_router.post("/repair-timestamps")
async def repair_timestamps(request: Request, dry_run: bool = Query(True, description="count only, change nothing"),
                            db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_admin_token)):
    """Re-dates firewall events stored before v8.8 with a wrong timestamp (classic syslog from devices in a
    zone east of UTC, e.g. IST, was read as UTC and then moved back one year). Re-parses each affected
    row's raw line with its receive time and the device's configured time zone. `dry_run=true` (default)
    only counts; `dry_run=false` rewrites the rows (delete + re-insert, TimescaleDB-safe) and writes an
    audit entry. Admin only. The API also runs this once automatically at start-up."""
    from syslog_ingest.repair import repair
    result = await repair(dry_run=dry_run)
    if not dry_run:
        await audit(db, request, action="syslog.repair_timestamps", actor=user, target_type="firewall_events",
                    target_id="*", detail=result)
    return standard_success_response(data=result, message="timestamps checked" if dry_run else "timestamps repaired")


@syslog_router.get("/sources/{source_id}/lines")
async def source_lines(source_id: int, limit: int = Query(20, ge=1, le=200), db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """Returns the most recent raw lines received from one syslog source with how each was classified
    (event type, action, parsed time), so an operator can see what an unknown sender is and why lines
    are counted as parse errors. 404 if the source does not exist."""
    src = (await db.execute(select(SyslogSources).where(SyslogSources.id == source_id))).scalars().first()
    if not src:
        raise HTTPException(status_code=404, detail="Source not found")
    rows = (await db.execute(select(FirewallEvents).where(FirewallEvents.source_ip == src.ip)
                             .order_by(FirewallEvents.received_at.desc()).limit(limit))).scalars().all()
    return standard_success_response(data=[{
        "received_at": r.received_at.isoformat() if r.received_at else None,
        "timestamp": r.timestamp.isoformat() if r.timestamp else None,
        "event_type": r.event_type, "action": r.action, "src_ip": r.src_ip, "dst_ip": r.dst_ip,
        "dst_port": r.dst_port, "user_name": r.user_name, "raw": r.raw} for r in rows], message="recent lines")


@syslog_router.get("/status")
async def status(user: dict = Depends(verify_token)):
    """Returns the syslog listener's live statistics, whether syslog ingest is enabled, and the list of
    supported vendor ids with their display labels."""
    return standard_success_response(data={**ingest.stats(), "enabled": settings.syslog_enabled,
                                           "public_port": public_port(),
                                           "vendors": [{"id": v, "label": VENDOR_LABELS[v]} for v in VENDORS]},
                                     message="Syslog listener")


@syslog_router.get("/overview")
async def overview(hours: int = Query(24, ge=1, le=24 * 30), db: AsyncSession = Depends(get_async_db),
                   user: dict = Depends(verify_token)):
    """Returns firewall-event KPIs for the last `hours`: totals by type, action, vendor, direction and
    device, an allowed/denied/threat timeline (per minute up to 1 h, otherwise per hour), top blocked
    sources, destinations, blocked ports, rules and apps, the 15 latest threats, byte totals, source counts and listener stats."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    F = FirewallEvents
    base = F.timestamp >= since

    total = (await db.execute(select(func.count()).select_from(F).where(base))).scalar() or 0
    by_type = dict((await db.execute(select(F.event_type, func.count()).where(base).group_by(F.event_type))).all())
    by_action = dict((await db.execute(select(F.action, func.count()).where(base).group_by(F.action))).all())
    by_vendor = dict((await db.execute(select(F.vendor, func.count()).where(base).group_by(F.vendor))).all())
    by_device = [{"source_ip": ip, "device_name": n, "count": int(c)} for ip, n, c in (await db.execute(
        select(F.source_ip, func.max(F.device_name), func.count()).where(base).group_by(F.source_ip)
        .order_by(desc(func.count())).limit(20))).all()]

    bucket = "hour" if hours > 6 else "minute" if hours <= 1 else "hour"
    tl = (await db.execute(text(f"""
        SELECT date_trunc('{bucket}', "timestamp") AS b,
               count(*) FILTER (WHERE action = 'allow') AS allowed,
               count(*) FILTER (WHERE action IN ('deny','drop','reset')) AS denied,
               count(*) FILTER (WHERE event_type = 'threat') AS threats
        FROM firewall_events WHERE "timestamp" >= :since GROUP BY 1 ORDER BY 1"""), {"since": since})).all()
    timeline = [{"bucket": b.isoformat(), "allowed": int(a), "denied": int(d), "threats": int(t)} for b, a, d, t in tl]

    def _top(col, where_extra=None, limit=10):
        q = select(col, func.count().label("c")).where(base, col.isnot(None))
        if where_extra is not None:
            q = q.where(where_extra)
        return q.group_by(col).order_by(desc("c")).limit(limit)

    top_blocked_src = [{"ip": ip, "count": int(c)} for ip, c in (await db.execute(_top(F.src_ip, F.action.in_(("deny", "drop", "reset"))))).all()]
    top_dst = [{"ip": ip, "count": int(c)} for ip, c in (await db.execute(_top(F.dst_ip))).all()]
    top_ports = [{"port": p, "count": int(c)} for p, c in (await db.execute(_top(F.dst_port, F.action.in_(("deny", "drop", "reset"))))).all()]
    top_rules = [{"rule": r, "count": int(c)} for r, c in (await db.execute(_top(F.rule))).all()]
    top_apps = [{"app": a, "count": int(c)} for a, c in (await db.execute(_top(F.app))).all()]
    threats = [_row(r) for r in (await db.execute(select(F).where(base, F.event_type == "threat")
                                                   .order_by(desc(F.timestamp)).limit(15))).scalars().all()]
    by_direction = dict((await db.execute(select(F.direction, func.count()).where(base).group_by(F.direction))).all())
    bytes_q = (await db.execute(select(func.coalesce(func.sum(F.bytes_sent), 0), func.coalesce(func.sum(F.bytes_recv), 0)).where(base))).one()

    sources = (await db.execute(select(SyslogSources))).scalars().all()
    return standard_success_response(data={
        "window_hours": hours, "total": total, "by_type": by_type, "by_action": by_action, "by_vendor": by_vendor,
        "by_direction": by_direction, "by_device": by_device, "timeline": timeline,
        "top_blocked_sources": top_blocked_src, "top_destinations": top_dst, "top_blocked_ports": top_ports,
        "top_rules": top_rules, "top_apps": top_apps, "recent_threats": threats,
        "bytes": {"sent": int(bytes_q[0]), "received": int(bytes_q[1])},
        "sources": {"total": len(sources), "active": sum(1 for s in sources if s.status == "active"),
                    "pending": sum(1 for s in sources if s.status == "pending")},
        "listener": ingest.stats(),
    }, message="Syslog overview")


@syslog_router.get("/events")
async def events(hours: int = Query(24, ge=1, le=24 * 30), event_type: Optional[str] = None, action: Optional[str] = None,
                 vendor: Optional[str] = None, source_ip: Optional[str] = None, ip: Optional[str] = None,
                 q: Optional[str] = None, page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500),
                 db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Lists firewall events from the last `hours` newest first and paged, filtered by `event_type`,
    `action`, `vendor`, sending device `source_ip`, an `ip` matching either source or destination, and a
    case-insensitive substring `q` of the raw log line."""
    F = FirewallEvents
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    filters = [F.timestamp >= since]
    if event_type:
        filters.append(F.event_type == event_type)
    if action:
        filters.append(F.action == action)
    if vendor:
        filters.append(F.vendor == vendor)
    if source_ip:
        filters.append(F.source_ip == source_ip)
    if ip:
        filters.append((F.src_ip == ip) | (F.dst_ip == ip))
    if q:
        filters.append(F.raw.ilike(f"%{q}%"))
    total = (await db.execute(select(func.count()).select_from(F).where(*filters))).scalar() or 0
    rows = (await db.execute(select(F).where(*filters).order_by(desc(F.timestamp)).limit(page_size)
                             .offset((page - 1) * page_size))).scalars().all()
    return standard_success_response(data={"total": total, "page": page, "page_size": page_size,
                                           "items": [_row(r) for r in rows]}, message="Firewall events")


class TestLine(BaseModel):
    line: str = Field(..., min_length=3, max_length=8000)
    from_ip: str = "127.0.0.1"


@syslog_router.post("/test")
async def test_inject(req: TestLine, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_admin_token)):
    """Push one line through the real pipeline (parse → store) as if it came
    from `from_ip`. Handy to validate a vendor format before pointing a
    firewall here. Returns the parsed result immediately."""
    from syslog_ingest.parsers import parse
    src = ingest.sources.by_ip.get(req.from_ip) if ingest.sources.by_ip else None
    parsed = parse(req.line, req.from_ip, src.get("vendor") if src else None)
    await ingest.inject(req.line, req.from_ip)
    await audit(db, request, action="syslog.test", actor=user, detail={"from_ip": req.from_ip})
    parsed["timestamp"] = parsed["timestamp"].isoformat()
    parsed.pop("raw", None)
    return standard_success_response(data=parsed, message="Line queued; parsed result shown")


# ───────────────────────────── Log Analytics (v9.38.0) ─────────────────────────────
# Interactive explorer, extra breakdowns, CSV export and anomaly/trend detection over firewall_events.
# The explorer/breakdowns may group only by a WHITELISTED column (never interpolate a user string into SQL).

_GROUPABLE = {
    "action": FirewallEvents.action, "event_type": FirewallEvents.event_type, "vendor": FirewallEvents.vendor,
    "direction": FirewallEvents.direction, "protocol": FirewallEvents.protocol, "severity": FirewallEvents.severity,
    "src_ip": FirewallEvents.src_ip, "dst_ip": FirewallEvents.dst_ip, "src_port": FirewallEvents.src_port,
    "dst_port": FirewallEvents.dst_port, "src_zone": FirewallEvents.src_zone, "dst_zone": FirewallEvents.dst_zone,
    "device_name": FirewallEvents.device_name, "source_ip": FirewallEvents.source_ip, "rule": FirewallEvents.rule,
    "app": FirewallEvents.app, "user_name": FirewallEvents.user_name, "threat": FirewallEvents.threat,
    "message_id": FirewallEvents.message_id,
}
_DENY_ACTIONS = ("deny", "drop", "reset")


def _bucket_for(hours: int) -> str:
    """Pick a sensible time bucket for a window (whitelisted literal for date_trunc)."""
    return "minute" if hours <= 2 else "hour" if hours <= 24 * 7 else "day"


def _measure(metric: str):
    """count() or total bytes (sent+received) as the aggregate measure."""
    F = FirewallEvents
    if metric == "bytes":
        return func.coalesce(func.sum(func.coalesce(F.bytes_sent, 0) + func.coalesce(F.bytes_recv, 0)), 0)
    return func.count()


def _ana_filters(since, until=None, *, event_type=None, action=None, vendor=None, direction=None, protocol=None,
                 source_ip=None, ip=None, dst_port=None, q=None):
    """Build the WHERE list shared by every analytics endpoint (same semantics as /syslog/events)."""
    F = FirewallEvents
    f = [F.timestamp >= since]
    if until is not None:
        f.append(F.timestamp < until)
    if event_type: f.append(F.event_type == event_type)
    if action:     f.append(F.action == action)
    if vendor:     f.append(F.vendor == vendor)
    if direction:  f.append(F.direction == direction)
    if protocol:   f.append(F.protocol == protocol)
    if source_ip:  f.append(F.source_ip == source_ip)
    if ip:         f.append((F.src_ip == ip) | (F.dst_ip == ip))
    if dst_port is not None: f.append(F.dst_port == dst_port)
    if q:          f.append(F.raw.ilike(f"%{q}%"))
    return f


def _pct_change(cur: float, prev: float) -> Optional[float]:
    """Percentage change cur vs prev; None when there is no previous baseline."""
    if not prev:
        return None
    return round((cur - prev) * 100.0 / prev, 1)


def _spikes(series, k: float = 3.0, min_count: int = 10):
    """Pure spike detector: given [(label, count), ...] return the buckets whose count exceeds mean + k*stddev
    (population). Ignores tiny series. Testable without a database."""
    counts = [c for _, c in series]
    n = len(counts)
    if n < 4:
        return []
    mean = sum(counts) / n
    var = sum((c - mean) ** 2 for c in counts) / n
    std = math.sqrt(var)
    if std == 0:
        return []
    out = []
    for label, c in series:
        if c >= max(min_count, mean + k * std):
            out.append({"bucket": label, "count": int(c), "mean": round(mean, 1),
                        "z": round((c - mean) / std, 1)})
    return out


@syslog_router.get("/analytics/fields")
async def analytics_fields(user: dict = Depends(verify_token)):
    """The fields the Log Analytics explorer can group by / split on, and the available metrics."""
    return standard_success_response(
        data={"group_by": list(_GROUPABLE.keys()), "metrics": ["count", "bytes"]},
        message="Analytics fields")


@syslog_router.get("/analytics/explore")
async def analytics_explore(
        hours: int = Query(24, ge=1, le=24 * 90), group_by: str = Query("action"),
        metric: str = Query("count", pattern="^(count|bytes)$"), limit: int = Query(20, ge=1, le=200),
        event_type: Optional[str] = None, action: Optional[str] = None, vendor: Optional[str] = None,
        direction: Optional[str] = None, protocol: Optional[str] = None, source_ip: Optional[str] = None,
        ip: Optional[str] = None, dst_port: Optional[int] = None, q: Optional[str] = None,
        db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Interactive explorer: group firewall events by ANY whitelisted field over `hours`, with the same filters
    as /syslog/events. metric=count (rows) or bytes (sent+received). Returns the top `limit` values by the
    metric with both the metric and the row count, plus the grand total and the number of distinct values."""
    if group_by not in _GROUPABLE:
        raise HTTPException(400, f"group_by must be one of: {', '.join(_GROUPABLE)}")
    col = _GROUPABLE[group_by]
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    filters = _ana_filters(since, event_type=event_type, action=action, vendor=vendor, direction=direction,
                           protocol=protocol, source_ip=source_ip, ip=ip, dst_port=dst_port, q=q)
    measure = _measure(metric).label("m")
    rows = (await db.execute(select(col, measure, func.count().label("c")).where(*filters)
                             .group_by(col).order_by(desc("m")).limit(limit))).all()
    total_m = (await db.execute(select(_measure(metric)).where(*filters))).scalar() or 0
    distinct = (await db.execute(select(func.count(func.distinct(col))).where(*filters))).scalar() or 0
    items = [{"value": (v if v is not None else "(none)"), "metric": int(m or 0), "count": int(c or 0)}
             for v, m, c in rows]
    return standard_success_response(
        data={"group_by": group_by, "metric": metric, "window_hours": hours, "total": int(total_m),
              "distinct": int(distinct), "items": items},
        message="Analytics explore")


@syslog_router.get("/analytics/timeseries")
async def analytics_timeseries(
        hours: int = Query(24, ge=1, le=24 * 90), split_by: Optional[str] = Query(None),
        metric: str = Query("count", pattern="^(count|bytes)$"),
        event_type: Optional[str] = None, action: Optional[str] = None, vendor: Optional[str] = None,
        direction: Optional[str] = None, protocol: Optional[str] = None, source_ip: Optional[str] = None,
        ip: Optional[str] = None, dst_port: Optional[int] = None, q: Optional[str] = None,
        db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Event volume over time, bucketed (minute <=2h, hour <=7d, else day). Optional `split_by` draws one
    series per value of that field (the top 8 by volume)."""
    F = FirewallEvents
    if split_by is not None and split_by not in _GROUPABLE:
        raise HTTPException(400, f"split_by must be one of: {', '.join(_GROUPABLE)}")
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    bucket = _bucket_for(hours)
    filters = _ana_filters(since, event_type=event_type, action=action, vendor=vendor, direction=direction,
                           protocol=protocol, source_ip=source_ip, ip=ip, dst_port=dst_port, q=q)
    tb = func.date_trunc(bucket, F.timestamp)
    measure = _measure(metric)
    if split_by:
        col = _GROUPABLE[split_by]
        tops = [v for (v,) in (await db.execute(select(col).where(*filters, col.isnot(None))
                               .group_by(col).order_by(desc(func.count())).limit(8))).all()]
        series = {}
        if tops:
            rows = (await db.execute(select(tb.label("b"), col.label("s"), measure.label("m"))
                                     .where(*filters, col.in_(tops)).group_by(tb, col).order_by(tb))).all()
            for b, s, m in rows:
                series.setdefault(b.isoformat(), {})[str(s)] = int(m or 0)
        return standard_success_response(
            data={"bucket": bucket, "metric": metric, "split_by": split_by,
                  "series_keys": [str(t) for t in tops],
                  "points": [{"bucket": k, **v} for k, v in sorted(series.items())]},
            message="Analytics timeseries")
    rows = (await db.execute(select(tb.label("b"), measure.label("m")).where(*filters)
                             .group_by(tb).order_by(tb))).all()
    return standard_success_response(
        data={"bucket": bucket, "metric": metric, "split_by": None,
              "points": [{"bucket": b.isoformat(), "value": int(m or 0)} for b, m in rows]},
        message="Analytics timeseries")


@syslog_router.get("/analytics/breakdowns")
async def analytics_breakdowns(
        hours: int = Query(24, ge=1, le=24 * 90),
        event_type: Optional[str] = None, action: Optional[str] = None, vendor: Optional[str] = None,
        source_ip: Optional[str] = None, db: AsyncSession = Depends(get_async_db),
        user: dict = Depends(verify_token)):
    """Several analytics breakdowns in one call that the overview dashboard does not have: by protocol, by
    syslog severity, top source ports, top destination ports, per-device volume, an inbound/outbound/internal
    timeline, and a this-window-vs-previous-window comparison (totals, denied, threats with % change)."""
    F = FirewallEvents
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=hours)
    prev_since = now - timedelta(hours=2 * hours)
    base = _ana_filters(since, event_type=event_type, action=action, vendor=vendor, source_ip=source_ip)

    def _top(col, limit=12, extra=None):
        f = list(base) + [col.isnot(None)]
        if extra is not None:
            f.append(extra)
        return select(col, func.count().label("c")).where(*f).group_by(col).order_by(desc("c")).limit(limit)

    by_protocol = [{"value": v, "count": int(c)} for v, c in (await db.execute(_top(F.protocol))).all()]
    by_severity = [{"value": v, "count": int(c)} for v, c in (await db.execute(_top(F.severity, limit=8))).all()]
    top_src_ports = [{"port": v, "count": int(c)} for v, c in (await db.execute(_top(F.src_port))).all()]
    top_dst_ports = [{"port": v, "count": int(c)} for v, c in (await db.execute(_top(F.dst_port))).all()]
    per_device = [{"source_ip": ip, "device_name": n, "count": int(c)} for ip, n, c in (await db.execute(
        select(F.source_ip, func.max(F.device_name), func.count()).where(*base)
        .group_by(F.source_ip).order_by(desc(func.count())).limit(15))).all()]
    bucket = _bucket_for(hours)
    dir_rows = (await db.execute(text(f"""
        SELECT date_trunc('{bucket}', "timestamp") AS b,
               count(*) FILTER (WHERE direction = 'inbound')  AS inbound,
               count(*) FILTER (WHERE direction = 'outbound') AS outbound,
               count(*) FILTER (WHERE direction = 'internal') AS internal
        FROM firewall_events WHERE "timestamp" >= :since GROUP BY 1 ORDER BY 1"""), {"since": since})).all()
    direction_timeline = [{"bucket": b.isoformat(), "inbound": int(i), "outbound": int(o), "internal": int(n)}
                          for b, i, o, n in dir_rows]

    async def _count(f):
        return int((await db.execute(select(func.count()).select_from(F).where(*f))).scalar() or 0)
    cur_total = await _count(_ana_filters(since))
    prev_total = await _count(_ana_filters(prev_since, until=since))
    cur_deny = await _count(_ana_filters(since) + [F.action.in_(_DENY_ACTIONS)])
    prev_deny = await _count(_ana_filters(prev_since, until=since) + [F.action.in_(_DENY_ACTIONS)])
    cur_threat = await _count(_ana_filters(since) + [F.event_type == "threat"])
    prev_threat = await _count(_ana_filters(prev_since, until=since) + [F.event_type == "threat"])
    comparison = {
        "window_hours": hours,
        "total":   {"current": cur_total,  "previous": prev_total,  "pct_change": _pct_change(cur_total, prev_total)},
        "denied":  {"current": cur_deny,   "previous": prev_deny,   "pct_change": _pct_change(cur_deny, prev_deny)},
        "threats": {"current": cur_threat, "previous": prev_threat, "pct_change": _pct_change(cur_threat, prev_threat)},
    }
    return standard_success_response(
        data={"window_hours": hours, "by_protocol": by_protocol, "by_severity": by_severity,
              "top_source_ports": top_src_ports, "top_dest_ports": top_dst_ports, "per_device": per_device,
              "direction_timeline": direction_timeline, "comparison": comparison},
        message="Analytics breakdowns")


@syslog_router.get("/analytics/anomalies")
async def analytics_anomalies(hours: int = Query(24, ge=1, le=24 * 30),
                              db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Flag notable changes in the last `hours` versus the previous equal window: per-bucket volume spikes
    (> mean + 3σ), new source IPs (talkers) not seen in the previous window, new denied destination ports,
    and big period-over-period jumps in total and denied traffic. Returns findings sorted by severity."""
    F = FirewallEvents
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=hours)
    prev_since = now - timedelta(hours=2 * hours)
    bucket = _bucket_for(hours)
    findings = []

    tb = func.date_trunc(bucket, F.timestamp)
    series = [(b.isoformat(), int(c)) for b, c in (await db.execute(
        select(tb.label("b"), func.count().label("c")).where(F.timestamp >= since).group_by(tb).order_by(tb))).all()]
    for s in _spikes(series):
        findings.append({"type": "volume_spike", "severity": "medium",
                         "detail": f"{s['count']} events in one {bucket} (≈{s['z']}σ above the mean of {s['mean']})",
                         "at": s["bucket"]})

    cur_src = {ip for (ip,) in (await db.execute(select(F.src_ip).where(F.timestamp >= since, F.src_ip.isnot(None))
               .group_by(F.src_ip))).all()}
    prev_src = {ip for (ip,) in (await db.execute(select(F.src_ip).where(F.timestamp >= prev_since, F.timestamp < since,
               F.src_ip.isnot(None)).group_by(F.src_ip))).all()}
    new_talkers = sorted(cur_src - prev_src)
    if new_talkers:
        findings.append({"type": "new_talkers", "severity": "low",
                         "detail": f"{len(new_talkers)} source IP(s) not seen in the previous window",
                         "sample": new_talkers[:15]})

    cur_ports = {p for (p,) in (await db.execute(select(F.dst_port).where(F.timestamp >= since,
                 F.action.in_(_DENY_ACTIONS), F.dst_port.isnot(None)).group_by(F.dst_port))).all()}
    prev_ports = {p for (p,) in (await db.execute(select(F.dst_port).where(F.timestamp >= prev_since,
                  F.timestamp < since, F.action.in_(_DENY_ACTIONS), F.dst_port.isnot(None)).group_by(F.dst_port))).all()}
    new_ports = sorted(cur_ports - prev_ports)
    if new_ports:
        findings.append({"type": "new_denied_ports", "severity": "medium",
                         "detail": f"{len(new_ports)} destination port(s) newly seen being blocked",
                         "sample": new_ports[:20]})

    async def _count(f):
        return int((await db.execute(select(func.count()).select_from(F).where(*f))).scalar() or 0)
    cur_total = await _count([F.timestamp >= since])
    prev_total = await _count([F.timestamp >= prev_since, F.timestamp < since])
    pct = _pct_change(cur_total, prev_total)
    if pct is not None and pct >= 50:
        findings.append({"type": "volume_jump", "severity": "medium",
                         "detail": f"total events up {pct}% vs the previous {hours}h ({prev_total} → {cur_total})"})
    cur_deny = await _count([F.timestamp >= since, F.action.in_(_DENY_ACTIONS)])
    prev_deny = await _count([F.timestamp >= prev_since, F.timestamp < since, F.action.in_(_DENY_ACTIONS)])
    dpct = _pct_change(cur_deny, prev_deny)
    if dpct is not None and dpct >= 50:
        findings.append({"type": "denied_jump", "severity": "high",
                         "detail": f"blocked traffic up {dpct}% vs the previous {hours}h ({prev_deny} → {cur_deny})"})

    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda x: order.get(x["severity"], 3))
    return standard_success_response(
        data={"window_hours": hours, "count": len(findings), "findings": findings},
        message="Analytics anomalies")


@syslog_router.get("/analytics/export")
async def analytics_export(
        hours: int = Query(24, ge=1, le=24 * 90), kind: str = Query("events", pattern="^(events|aggregate)$"),
        group_by: str = Query("action"), metric: str = Query("count", pattern="^(count|bytes)$"),
        max_rows: int = Query(50000, ge=1, le=500000),
        event_type: Optional[str] = None, action: Optional[str] = None, vendor: Optional[str] = None,
        direction: Optional[str] = None, protocol: Optional[str] = None, source_ip: Optional[str] = None,
        ip: Optional[str] = None, dst_port: Optional[int] = None, q: Optional[str] = None,
        db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Download analytics as CSV. kind=events streams the filtered raw events (up to max_rows, newest first);
    kind=aggregate streams the grouped metric for group_by (every value, not just the top N)."""
    F = FirewallEvents
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    filters = _ana_filters(since, event_type=event_type, action=action, vendor=vendor, direction=direction,
                           protocol=protocol, source_ip=source_ip, ip=ip, dst_port=dst_port, q=q)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    if kind == "aggregate":
        if group_by not in _GROUPABLE:
            raise HTTPException(400, f"group_by must be one of: {', '.join(_GROUPABLE)}")
        col = _GROUPABLE[group_by]
        rows = (await db.execute(select(col, func.count().label("c"),
                func.coalesce(func.sum(func.coalesce(F.bytes_sent, 0) + func.coalesce(F.bytes_recv, 0)), 0).label("b"))
                .where(*filters).group_by(col).order_by(desc("c")))).all()

        def _agg():
            buf = io.StringIO(); w = csv.writer(buf)
            w.writerow([group_by, "count", "bytes"]); yield buf.getvalue(); buf.seek(0); buf.truncate(0)
            for v, c, b in rows:
                w.writerow(["(none)" if v is None else v, int(c or 0), int(b or 0)])
                yield buf.getvalue(); buf.seek(0); buf.truncate(0)
        fname = f"syslog-analytics-{group_by}-{stamp}.csv"
        return StreamingResponse(_agg(), media_type="text/csv",
                                 headers={"Content-Disposition": f'attachment; filename="{fname}"'})

    cols = ["timestamp", "source_ip", "device_name", "vendor", "event_type", "action", "direction", "protocol",
            "src_ip", "src_port", "dst_ip", "dst_port", "rule", "app", "severity", "bytes_sent", "bytes_recv"]
    rows = (await db.execute(select(F).where(*filters).order_by(desc(F.timestamp)).limit(max_rows))).scalars().all()

    def _events():
        buf = io.StringIO(); w = csv.writer(buf)
        w.writerow(cols); yield buf.getvalue(); buf.seek(0); buf.truncate(0)
        for r in rows:
            w.writerow([(getattr(r, c).isoformat() if isinstance(getattr(r, c), datetime) else getattr(r, c))
                        for c in cols])
            yield buf.getvalue(); buf.seek(0); buf.truncate(0)
    fname = f"syslog-events-{stamp}.csv"
    return StreamingResponse(_events(), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="{fname}"'})
