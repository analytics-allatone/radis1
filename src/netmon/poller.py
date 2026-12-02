"""
netmon/poller.py — SNMP metrics + SSH config backup for routers and switches.

Every NETMON_POLL_SECONDS the poller walks each enabled device:
  sysDescr/sysName/sysUpTime, CPU and memory (vendor OID first, standard
  fallbacks), and ifTable counters. Counter deltas against the previous
  sample become in/out bps and error rates; the sample lands in
  device_metrics and the device row gets status up/degraded/down.

Config backup runs every NETMON_CONFIG_BACKUP_HOURS per SSH-enabled device
(`show running-config` by vendor); a snapshot is stored only when the
config hash changes, so device_configs is the change history.

pysnmp v7 (async) and asyncssh are optional: without them the poller logs
once and idles, the rest of the API is unaffected.
"""
from __future__ import annotations

import asyncio
import hashlib
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select

from core.settings import settings
from db.db import get_async_session
from models.netmon_model import NetworkDevices, DeviceMetrics, DeviceConfigs
from utils.crypto import decrypt
from vpn.service import hint_for_host as vpn_hint   # v9.1: tunnel state in poll errors

try:
    from pysnmp.hlapi.v3arch.asyncio import (
        get_cmd, walk_cmd, SnmpEngine, CommunityData, UsmUserData, UdpTransportTarget,
        ContextData, ObjectType, ObjectIdentity,
        usmHMACSHAAuthProtocol, usmHMACMD5AuthProtocol, usmAesCfb128Protocol, usmDESPrivProtocol,
    )
    HAVE_SNMP = True
except Exception:  # noqa: BLE001
    HAVE_SNMP = False

try:
    import asyncssh
    HAVE_SSH = True
except Exception:  # noqa: BLE001
    HAVE_SSH = False

# ── OIDs ─────────────────────────────────────────────────────────────────────
SYS_DESCR = "1.3.6.1.2.1.1.1.0"
SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
SYS_NAME = "1.3.6.1.2.1.1.5.0"

IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
IF_SPEED = "1.3.6.1.2.1.2.2.1.5"
IF_OPER = "1.3.6.1.2.1.2.2.1.8"
IF_IN_ERR = "1.3.6.1.2.1.2.2.1.14"
IF_OUT_ERR = "1.3.6.1.2.1.2.2.1.20"
IF_IN_DISC = "1.3.6.1.2.1.2.2.1.13"
IFX_NAME = "1.3.6.1.2.1.31.1.1.1.1"
IFX_HC_IN = "1.3.6.1.2.1.31.1.1.1.6"    # 64-bit octets
IFX_HC_OUT = "1.3.6.1.2.1.31.1.1.1.10"
IFX_HIGH_SPEED = "1.3.6.1.2.1.31.1.1.1.15"  # Mbps

# vendor CPU/memory with standard fallbacks, tried in order
CPU_OIDS = [
    "1.3.6.1.4.1.9.9.109.1.1.1.1.8.1",   # Cisco cpmCPUTotal5minRev
    "1.3.6.1.4.1.9.2.1.58.0",            # Cisco old avgBusy5
    "1.3.6.1.4.1.12356.101.4.1.3.0",     # Fortinet fgSysCpuUsage
    "1.3.6.1.4.1.14988.1.1.3.14.0",      # MikroTik CPU load
    "1.3.6.1.2.1.25.3.3.1.2.1",          # HOST-RESOURCES hrProcessorLoad (first core)
]
MEM_PAIRS = [
    ("1.3.6.1.4.1.9.9.48.1.1.1.5.1", "1.3.6.1.4.1.9.9.48.1.1.1.6.1"),   # Cisco used/free
    ("1.3.6.1.4.1.12356.101.4.1.4.0", None),                             # Fortinet mem usage %
    ("1.3.6.1.4.1.14988.1.1.1.1.1.1.0", None),                           # MikroTik (unused fallback)
]

CONFIG_COMMANDS = {
    "cisco_ios": ["terminal length 0", "show running-config"],
    "cisco_nxos": ["terminal length 0", "show running-config"],
    "arista": ["terminal length 0", "show running-config"],
    "juniper": ["show configuration | display set | no-more"],
    "mikrotik": ["/export"],
    "fortigate": ["show full-configuration"],
    "generic": ["show running-config"],
}


def _hash(text: str) -> str:
    # strip volatile lines (timestamps, ntp clock-period) so they don't fake a change
    lines = [l for l in text.splitlines()
             if not re.match(r"^(!\s*(Last configuration change|NVRAM config last updated)|ntp clock-period|# config-version=|#conf_file_ver=)", l.strip())]
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


class Poller:
    def __init__(self):
        self._prev: dict[int, dict] = {}       # device_id -> {ts, counters{ifindex:(in,out,ierr,oerr,idisc)}}
        self._last_backup: dict[int, float] = {}
        self._task: Optional[asyncio.Task] = None
        self._engine = None

    # ── SNMP plumbing ────────────────────────────────────────────────────
    def _auth(self, d: NetworkDevices):
        if d.snmp_version == "3":
            auth_proto = usmHMACMD5AuthProtocol if (d.snmp_auth_proto or "sha") == "md5" else usmHMACSHAAuthProtocol
            priv_proto = usmDESPrivProtocol if (d.snmp_priv_proto or "aes") == "des" else usmAesCfb128Protocol
            return UsmUserData(d.snmp_user or "", authKey=decrypt(d.snmp_auth_key_enc),
                               privKey=decrypt(d.snmp_priv_key_enc), authProtocol=auth_proto, privProtocol=priv_proto)
        return CommunityData(decrypt(d.snmp_community_enc) or "public", mpModel=1)

    async def _get(self, d: NetworkDevices, oids: list[str]) -> dict[str, object]:
        target = await UdpTransportTarget.create((d.host, d.snmp_port), timeout=3, retries=1)
        err, status, _, binds = await get_cmd(self._engine, self._auth(d), target, ContextData(),
                                              *[ObjectType(ObjectIdentity(o)) for o in oids])
        if err or status:
            raise RuntimeError(str(err or status))
        out = {}
        for name, val in binds:
            if val is not None and str(val) != "No Such Object currently exists at this OID":
                out[str(name)] = val
        return out

    async def _walk(self, d: NetworkDevices, oid: str, limit: int = 512) -> dict[int, object]:
        target = await UdpTransportTarget.create((d.host, d.snmp_port), timeout=3, retries=1)
        out: dict[int, object] = {}
        n = 0
        async for err, status, _, binds in walk_cmd(self._engine, self._auth(d), target, ContextData(),
                                                    ObjectType(ObjectIdentity(oid)), lexicographicMode=False):
            if err or status:
                break
            for name, val in binds:
                out[int(str(name).rsplit(".", 1)[-1])] = val
            n += 1
            if n >= limit:
                break
        return out

    @staticmethod
    def _num(v) -> Optional[float]:
        try:
            return float(v)
        except (TypeError, ValueError):
            return None

    # ── one device ───────────────────────────────────────────────────────
    async def poll_device(self, d: NetworkDevices) -> dict:
        t0 = time.monotonic()
        sysvals = await self._get(d, [SYS_DESCR, SYS_UPTIME, SYS_NAME])
        latency = (time.monotonic() - t0) * 1000

        cpu = None
        for oid in CPU_OIDS:
            try:
                v = self._num((await self._get(d, [oid])).get(oid))
                if v is not None and 0 <= v <= 100:
                    cpu = v
                    break
            except Exception:  # noqa: BLE001
                continue
        mem = None
        for used_oid, free_oid in MEM_PAIRS:
            try:
                if free_oid:
                    vals = await self._get(d, [used_oid, free_oid])
                    used, free = self._num(vals.get(used_oid)), self._num(vals.get(free_oid))
                    if used is not None and free is not None and used + free > 0:
                        mem = 100.0 * used / (used + free)
                        break
                else:
                    v = self._num((await self._get(d, [used_oid])).get(used_oid))
                    if v is not None and 0 <= v <= 100:
                        mem = v
                        break
            except Exception:  # noqa: BLE001
                continue

        names = await self._walk(d, IFX_NAME) or await self._walk(d, IF_DESCR)
        oper = await self._walk(d, IF_OPER)
        hc_in = await self._walk(d, IFX_HC_IN)
        hc_out = await self._walk(d, IFX_HC_OUT)
        speed_m = await self._walk(d, IFX_HIGH_SPEED)
        ierr = await self._walk(d, IF_IN_ERR)
        oerr = await self._walk(d, IF_OUT_ERR)
        idisc = await self._walk(d, IF_IN_DISC)

        now = time.monotonic()
        prev = self._prev.get(d.id)
        dt = (now - prev["ts"]) if prev else None
        counters, interfaces = {}, []
        up = down = 0
        for idx, name in names.items():
            st = int(self._num(oper.get(idx)) or 2)
            if st == 1:
                up += 1
            else:
                down += 1
            cin, cout = self._num(hc_in.get(idx)), self._num(hc_out.get(idx))
            cie, coe, cid = self._num(ierr.get(idx)) or 0, self._num(oerr.get(idx)) or 0, self._num(idisc.get(idx)) or 0
            counters[idx] = (cin, cout, cie, coe, cid)
            row = {"index": idx, "name": str(name), "oper": "up" if st == 1 else "down",
                   "speed_bps": int((self._num(speed_m.get(idx)) or 0) * 1_000_000) or None}
            if prev and dt and dt > 1 and idx in prev["counters"]:
                pin, pout, pie, poe, pid = prev["counters"][idx]
                def rate(cur, old, scale=1.0):
                    if cur is None or old is None or cur < old:
                        return None
                    return round((cur - old) * scale / dt, 2)
                row["in_bps"] = rate(cin, pin, 8)
                row["out_bps"] = rate(cout, pout, 8)
                row["in_errors_s"] = rate(cie, pie)
                row["out_errors_s"] = rate(coe, poe)
                row["in_discards_s"] = rate(cid, pid)
            interfaces.append(row)
        self._prev[d.id] = {"ts": now, "counters": counters}
        interfaces.sort(key=lambda r: -(r.get("in_bps") or 0) - (r.get("out_bps") or 0))

        return {"reachable": True, "latency_ms": round(latency, 1), "cpu_percent": cpu, "memory_percent": mem,
                "uptime_seconds": int(self._num(sysvals.get(SYS_UPTIME)) or 0) // 100 or None,
                "if_up": up, "if_down": down, "interfaces": interfaces[:64],
                "sys_descr": str(sysvals.get(SYS_DESCR) or "")[:1000] or None,
                "sys_name": str(sysvals.get(SYS_NAME) or "")[:128] or None}

    # ── config backup ────────────────────────────────────────────────────
    async def backup_config(self, d: NetworkDevices, trigger="scheduled", taken_by=None) -> dict:
        if not HAVE_SSH:
            raise RuntimeError("asyncssh not installed")
        if not d.ssh_enabled or not d.ssh_user:
            raise RuntimeError("SSH not configured for this device")
        cmds = CONFIG_COMMANDS.get(d.vendor, CONFIG_COMMANDS["generic"])
        async with asyncssh.connect(d.host, port=d.ssh_port, username=d.ssh_user,
                                    password=decrypt(d.ssh_password_enc), known_hosts=None,
                                    connect_timeout=10) as conn:
            text_out = ""
            for cmd in cmds:
                r = await asyncio.wait_for(conn.run(cmd, check=False), timeout=60)
                text_out = r.stdout or text_out
        if not text_out.strip():
            raise RuntimeError("device returned an empty configuration")
        sha = _hash(text_out)
        async with get_async_session() as db:
            dup = (await db.execute(select(DeviceConfigs.id).where(DeviceConfigs.device_id == d.id,
                                                                   DeviceConfigs.sha256 == sha))).scalar()
            if dup:
                return {"changed": False, "sha256": sha, "config_id": dup}
            row = DeviceConfigs(device_id=d.id, sha256=sha, size_bytes=len(text_out),
                                config_text=text_out, trigger=trigger, taken_by=taken_by)
            db.add(row)
            await db.commit()
            await db.refresh(row)
            return {"changed": True, "sha256": sha, "config_id": row.id}

    # ── loop ─────────────────────────────────────────────────────────────
    async def _cycle(self):
        async with get_async_session() as db:
            devices = (await db.execute(select(NetworkDevices).where(NetworkDevices.enabled.is_(True)))).scalars().all()
        for d in devices:
            sample, err = None, None
            try:
                sample = await self.poll_device(d)
            except Exception as e:  # noqa: BLE001
                err = str(e)[:250]
                hint = vpn_hint(d.host)          # v9.1: say so when the device sits behind a VPN tunnel that is down
                if hint:
                    err = f"{err[:120]} — {hint}"[:250]
            async with get_async_session() as db:
                row = (await db.execute(select(NetworkDevices).where(NetworkDevices.id == d.id))).scalars().first()
                if not row:
                    continue
                row.last_polled = datetime.now(timezone.utc)
                if sample:
                    row.status = "degraded" if (sample["if_down"] or 0) > 0 or (sample["cpu_percent"] or 0) >= 90 else "up"
                    row.last_error = None
                    row.sys_descr = sample.pop("sys_descr") or row.sys_descr
                    row.sys_name = sample.pop("sys_name") or row.sys_name
                    row.uptime_seconds = sample.get("uptime_seconds") or row.uptime_seconds
                    db.add(DeviceMetrics(device_id=d.id, **sample))
                else:
                    row.status = "down"
                    row.last_error = err
                    db.add(DeviceMetrics(device_id=d.id, reachable=False))
                await db.commit()
            # config backup on its own cadence
            if d.ssh_enabled and HAVE_SSH:
                last = self._last_backup.get(d.id, 0)
                if time.monotonic() - last >= settings.netmon_config_backup_hours * 3600:
                    self._last_backup[d.id] = time.monotonic()
                    try:
                        await self.backup_config(d)
                    except Exception as e:  # noqa: BLE001
                        print(f"[netmon] config backup failed for {d.name}: {e}")

    async def run(self):
        if not HAVE_SNMP:
            print("[netmon] pysnmp not installed — device polling disabled")
            return
        self._engine = SnmpEngine()
        print(f"[netmon] polling every {settings.netmon_poll_seconds}s; "
              f"config backup every {settings.netmon_config_backup_hours}h (ssh={'yes' if HAVE_SSH else 'no'})")
        while True:
            try:
                await self._cycle()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                print(f"[netmon] cycle error: {e!r}")
            await asyncio.sleep(settings.netmon_poll_seconds)


poller = Poller()
