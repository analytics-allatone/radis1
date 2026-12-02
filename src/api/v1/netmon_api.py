"""
api/v1/netmon_api.py — router/switch monitoring + configuration dashboards.

GET    /netmon/devices                       fleet with latest sample
POST   /netmon/devices                       add (admin; secrets encrypted)
PUT    /netmon/devices/{id}
DELETE /netmon/devices/{id}
POST   /netmon/devices/{id}/poll             poll now (admin)
GET    /netmon/devices/{id}/metrics?hours=   CPU/mem/latency series + latest interfaces
GET    /netmon/devices/{id}/configs          snapshot history (no text)
GET    /netmon/devices/{id}/configs/{cid}    one snapshot's text
GET    /netmon/devices/{id}/config-diff?a=&b=   unified diff between snapshots
POST   /netmon/devices/{id}/backup           take a config backup now (admin)
GET    /netmon/overview                      fleet KPIs + recent config changes
"""
from __future__ import annotations

import difflib
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Query
from pydantic import BaseModel, Field
from sqlalchemy import select, func, desc
from sqlalchemy.ext.asyncio import AsyncSession

from db.db import get_async_db
from auth.jwt_auth import verify_token, verify_admin_token
from models.netmon_model import NetworkDevices, DeviceMetrics, DeviceConfigs
from schemas.v1.standard_schema import standard_success_response
from utils.crypto import encrypt
from utils.audit import audit
from netmon.poller import poller, HAVE_SNMP, HAVE_SSH

netmon_router = APIRouter(prefix="/netmon")

VENDORS = ("cisco_ios", "cisco_nxos", "juniper", "arista", "mikrotik", "fortigate", "generic")
_SECRET_FIELDS = ("snmp_community_enc", "snmp_auth_key_enc", "snmp_priv_key_enc", "ssh_password_enc")


def _row(o, hide_secrets=True):
    d = {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in vars(o).items() if k != "_sa_instance_state"}
    if hide_secrets:
        for f in _SECRET_FIELDS:
            if f in d:
                d[f.replace("_enc", "_set")] = bool(d.pop(f))
    return d


class DeviceIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    host: str = Field(..., min_length=1, max_length=128)
    vendor: str = "cisco_ios"
    role: Optional[str] = None
    site: Optional[str] = None
    lat: Optional[float] = None
    lng: Optional[float] = None
    enabled: bool = True
    snmp_version: str = Field("2c", pattern="^(2c|3)$")
    snmp_port: int = 161
    snmp_community: Optional[str] = None
    snmp_user: Optional[str] = None
    snmp_auth_key: Optional[str] = None
    snmp_priv_key: Optional[str] = None
    snmp_auth_proto: str = Field("sha", pattern="^(sha|md5)$")
    snmp_priv_proto: str = Field("aes", pattern="^(aes|des)$")
    ssh_enabled: bool = False
    ssh_port: int = 22
    ssh_user: Optional[str] = None
    ssh_password: Optional[str] = None


def _apply(row: NetworkDevices, req: DeviceIn):
    plain = req.model_dump()
    secrets_in = {"snmp_community": "snmp_community_enc", "snmp_auth_key": "snmp_auth_key_enc",
                  "snmp_priv_key": "snmp_priv_key_enc", "ssh_password": "ssh_password_enc"}
    for k, col in secrets_in.items():
        v = plain.pop(k)
        if v:  # empty/None keeps the stored secret
            setattr(row, col, encrypt(v))
    for k, v in plain.items():
        if k in ("lat", "lng"):
            v = str(v) if v is not None else None
        setattr(row, k, v)


@netmon_router.get("/devices")
async def list_devices(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Lists every monitored router/switch ordered by name with its latest poll sample (reachable,
    latency, CPU, memory, interfaces up/down); stored secrets appear only as set/unset flags. Also
    reports whether SNMP and SSH support are installed on the server."""
    rows = (await db.execute(select(NetworkDevices).order_by(NetworkDevices.name))).scalars().all()
    latest: dict[int, dict] = {}
    if rows:
        ids = select(func.max(DeviceMetrics.id)).group_by(DeviceMetrics.device_id).scalar_subquery()
        for m in (await db.execute(select(DeviceMetrics).where(DeviceMetrics.id.in_(ids)))).scalars().all():
            latest[m.device_id] = {"timestamp": m.timestamp.isoformat() if m.timestamp else None,
                                   "reachable": m.reachable, "latency_ms": m.latency_ms,
                                   "cpu_percent": m.cpu_percent, "memory_percent": m.memory_percent,
                                   "if_up": m.if_up, "if_down": m.if_down}
    data = []
    for r in rows:
        d = _row(r)
        d["latest"] = latest.get(r.id)
        data.append(d)
    return standard_success_response(data={"devices": data, "snmp_available": HAVE_SNMP, "ssh_available": HAVE_SSH},
                                     message="Network devices")


@netmon_router.post("/devices", status_code=201)
async def add_device(req: DeviceIn, request: Request, db: AsyncSession = Depends(get_async_db),
                     user: dict = Depends(verify_admin_token)):
    """Adds a network device to monitor (admin only) with its SNMP v2c/v3 and optional SSH settings;
    community strings, keys and passwords are stored encrypted, and an audit entry is written.
    422 for an unknown vendor, 409 if a device with the same host already exists."""
    if req.vendor not in VENDORS:
        raise HTTPException(status_code=422, detail=f"vendor must be one of {', '.join(VENDORS)}")
    if (await db.execute(select(NetworkDevices.id).where(NetworkDevices.host == req.host))).scalar():
        raise HTTPException(status_code=409, detail="A device with this host already exists")
    row = NetworkDevices(created_by=user.get("email"))
    _apply(row, req)
    db.add(row)
    await db.commit()
    await db.refresh(row)
    await audit(db, request, action="netmon.device.create", actor=user, target_type="network_device",
                target_id=req.host, detail={"vendor": req.vendor, "name": req.name})
    return standard_success_response(data=_row(row), message="Device added")


@netmon_router.put("/devices/{device_id}")
async def update_device(device_id: int, req: DeviceIn, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_admin_token)):
    """Replaces a network device's settings (admin only); secrets left blank keep their stored values,
    supplied ones are re-encrypted, and an audit entry is written. 404 if unknown, 422 for an unknown vendor."""
    row = (await db.execute(select(NetworkDevices).where(NetworkDevices.id == device_id))).scalars().first()
    if not row:
        raise HTTPException(status_code=404, detail="Device not found")
    if req.vendor not in VENDORS:
        raise HTTPException(status_code=422, detail=f"vendor must be one of {', '.join(VENDORS)}")
    _apply(row, req)
    await db.commit()
    await db.refresh(row)
    await audit(db, request, action="netmon.device.update", actor=user, target_type="network_device", target_id=row.host)
    return standard_success_response(data=_row(row), message="Device updated")


@netmon_router.delete("/devices/{device_id}")
async def delete_device(device_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                        user: dict = Depends(verify_admin_token)):
    """Removes a monitored network device (admin only) and writes an audit entry; 404 if it does not exist."""
    row = (await db.execute(select(NetworkDevices).where(NetworkDevices.id == device_id))).scalars().first()
    if not row:
        raise HTTPException(status_code=404, detail="Device not found")
    await db.delete(row)
    await db.commit()
    await audit(db, request, action="netmon.device.delete", actor=user, target_type="network_device", target_id=row.host)
    return standard_success_response(data={"deleted": device_id}, message="Device removed")


@netmon_router.post("/devices/{device_id}/poll")
async def poll_now(device_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_admin_token)):
    """Polls a device over SNMP right now (admin only), stores the sample as a new metrics row, updates the
    device's last-polled time and status (degraded if any interface is down, else up) and returns the
    sample. 503 if pysnmp is not installed, 404 if unknown, 502 if the poll fails."""
    if not HAVE_SNMP:
        raise HTTPException(status_code=503, detail="pysnmp is not installed on the server")
    row = (await db.execute(select(NetworkDevices).where(NetworkDevices.id == device_id))).scalars().first()
    if not row:
        raise HTTPException(status_code=404, detail="Device not found")
    try:
        sample = await poller.poll_device(row)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"Poll failed: {e}")
    sample.pop("sys_descr", None)
    sample.pop("sys_name", None)
    db.add(DeviceMetrics(device_id=device_id, **sample))
    row.last_polled = datetime.now(timezone.utc)
    row.status = "degraded" if (sample["if_down"] or 0) > 0 else "up"
    row.last_error = None
    await db.commit()
    return standard_success_response(data=sample, message="Polled")


@netmon_router.get("/devices/{device_id}/metrics")
async def metrics(device_id: int, hours: int = Query(24, ge=1, le=24 * 14),
                  db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns a device's poll samples from the last `hours` in time order (reachable, latency, CPU,
    memory, interfaces up/down) plus the interface table from the most recent sample that has one."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    rows = (await db.execute(select(DeviceMetrics).where(DeviceMetrics.device_id == device_id,
                                                         DeviceMetrics.timestamp >= since)
                             .order_by(DeviceMetrics.timestamp))).scalars().all()
    series = [{"timestamp": m.timestamp.isoformat(), "reachable": m.reachable, "latency_ms": m.latency_ms,
               "cpu_percent": m.cpu_percent, "memory_percent": m.memory_percent,
               "if_up": m.if_up, "if_down": m.if_down} for m in rows]
    latest_ifaces = next((m.interfaces for m in reversed(rows) if m.interfaces), [])
    return standard_success_response(data={"series": series, "interfaces": latest_ifaces}, message="Device metrics")


@netmon_router.get("/devices/{device_id}/configs")
async def configs(device_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Lists a device's configuration snapshots newest first (id, time taken, SHA-256, size, trigger,
    who took it) without the configuration text itself."""
    rows = (await db.execute(select(DeviceConfigs.id, DeviceConfigs.taken_at, DeviceConfigs.sha256,
                                    DeviceConfigs.size_bytes, DeviceConfigs.trigger, DeviceConfigs.taken_by)
                             .where(DeviceConfigs.device_id == device_id)
                             .order_by(desc(DeviceConfigs.taken_at)))).all()
    return standard_success_response(data=[{"id": i, "taken_at": t.isoformat(), "sha256": s, "size_bytes": b,
                                            "trigger": tr, "taken_by": by} for i, t, s, b, tr, by in rows],
                                     message="Config snapshots")


@netmon_router.get("/devices/{device_id}/configs/{config_id}")
async def config_text(device_id: int, config_id: int, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_token)):
    """Returns the full configuration text of one snapshot belonging to the device, with its time taken
    and SHA-256; 404 if the snapshot does not exist for that device."""
    row = (await db.execute(select(DeviceConfigs).where(DeviceConfigs.id == config_id,
                                                        DeviceConfigs.device_id == device_id))).scalars().first()
    if not row:
        raise HTTPException(status_code=404, detail="Snapshot not found")
    return standard_success_response(data={"id": row.id, "taken_at": row.taken_at.isoformat(),
                                           "sha256": row.sha256, "config_text": row.config_text}, message="Config")


@netmon_router.get("/devices/{device_id}/config-diff")
async def config_diff(device_id: int, a: int = Query(..., description="older snapshot id"),
                      b: int = Query(..., description="newer snapshot id"),
                      db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns a unified diff (3 lines of context) between two of the device's configuration snapshots,
    `a` (older) and `b` (newer), with counts of added and removed lines; 404 if either snapshot is not found."""
    rows = (await db.execute(select(DeviceConfigs).where(DeviceConfigs.device_id == device_id,
                                                         DeviceConfigs.id.in_((a, b))))).scalars().all()
    by_id = {r.id: r for r in rows}
    if a not in by_id or b not in by_id:
        raise HTTPException(status_code=404, detail="Snapshot not found")
    older, newer = by_id[a], by_id[b]
    diff = list(difflib.unified_diff(older.config_text.splitlines(), newer.config_text.splitlines(),
                                     fromfile=f"{older.taken_at:%Y-%m-%d %H:%M}", tofile=f"{newer.taken_at:%Y-%m-%d %H:%M}",
                                     lineterm="", n=3))
    added = sum(1 for l in diff if l.startswith("+") and not l.startswith("+++"))
    removed = sum(1 for l in diff if l.startswith("-") and not l.startswith("---"))
    return standard_success_response(data={"a": a, "b": b, "added": added, "removed": removed,
                                           "diff": "\n".join(diff) or "(no differences)"}, message="Config diff")


@netmon_router.post("/devices/{device_id}/backup")
async def backup_now(device_id: int, request: Request, db: AsyncSession = Depends(get_async_db),
                     user: dict = Depends(verify_admin_token)):
    """Takes a configuration backup of the device now (admin only) through the poller, recorded as a
    manual snapshot by the calling user, writes an audit entry and reports whether the config changed
    since the last snapshot. 404 if unknown, 502 if the backup fails."""
    row = (await db.execute(select(NetworkDevices).where(NetworkDevices.id == device_id))).scalars().first()
    if not row:
        raise HTTPException(status_code=404, detail="Device not found")
    try:
        result = await poller.backup_config(row, trigger="manual", taken_by=user.get("email"))
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"Backup failed: {e}")
    await audit(db, request, action="netmon.config.backup", actor=user, target_type="network_device",
                target_id=row.host, detail=result)
    return standard_success_response(data=result, message="Configuration backed up" if result["changed"]
                                     else "No change since the last snapshot")


@netmon_router.get("/overview")
async def overview(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Returns fleet KPIs for network monitoring: device totals by status, how many have SSH enabled,
    the 10 most recent configuration snapshots with their device name, and whether SNMP/SSH support is installed."""
    devices = (await db.execute(select(NetworkDevices))).scalars().all()
    by_status: dict[str, int] = {}
    for d in devices:
        by_status[d.status or "unknown"] = by_status.get(d.status or "unknown", 0) + 1
    recent = (await db.execute(
        select(DeviceConfigs.id, DeviceConfigs.device_id, DeviceConfigs.taken_at, DeviceConfigs.trigger,
               DeviceConfigs.taken_by, NetworkDevices.name)
        .join(NetworkDevices, NetworkDevices.id == DeviceConfigs.device_id)
        .order_by(desc(DeviceConfigs.taken_at)).limit(10))).all()
    return standard_success_response(data={
        "devices": {"total": len(devices), "by_status": by_status,
                    "ssh_enabled": sum(1 for d in devices if d.ssh_enabled)},
        "recent_config_changes": [{"config_id": i, "device_id": did, "device": name,
                                   "taken_at": t.isoformat(), "trigger": tr, "taken_by": by}
                                  for i, did, t, tr, by, name in recent],
        "snmp_available": HAVE_SNMP, "ssh_available": HAVE_SSH,
    }, message="Network monitoring overview")
