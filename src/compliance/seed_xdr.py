"""
compliance/seed_xdr.py — SAMPLE firewall/syslog + network-device demo data,
so the XDR map, syslog dashboard and router monitoring render before any real
device is pointed at the server. Same rules as the compliance seeder: only when
empty, only outside production (COMPLIANCE_DEMO_SEED), everything labelled.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from models.syslog_model import SyslogSources, FirewallEvents
from models.netmon_model import NetworkDevices, DeviceMetrics, DeviceConfigs
from syslog_ingest.parsers import direction_of
from utils.crypto import encrypt
import hashlib

NOW = datetime.now(timezone.utc)

# Plausible SAMPLE coordinates so the demo map renders even with no internet.
SAMPLE_GEO = {
    "45.33.32.156":   {"lat": 37.5625, "lng": -122.0004, "city": "Fremont", "country": "US"},
    "185.220.101.4":  {"lat": 52.5200, "lng": 13.4050, "city": "Berlin", "country": "DE"},
    "91.240.118.9":   {"lat": 50.4501, "lng": 30.5234, "city": "Kyiv", "country": "UA"},
    "198.51.100.77":  {"lat": 35.6762, "lng": 139.6503, "city": "Tokyo", "country": "JP"},
    "103.21.244.9":   {"lat": 1.3521, "lng": 103.8198, "city": "Singapore", "country": "SG"},
    "80.94.95.206":   {"lat": 55.7558, "lng": 37.6173, "city": "Moscow", "country": "RU"},
    "142.250.183.14": {"lat": 19.0760, "lng": 72.8777, "city": "Mumbai", "country": "IN"},
    "52.96.165.18":   {"lat": 17.3850, "lng": 78.4867, "city": "Hyderabad", "country": "IN"},
    "13.107.42.14":   {"lat": 47.6062, "lng": -122.3321, "city": "Seattle", "country": "US"},
    "151.101.1.69":   {"lat": 37.7749, "lng": -122.4194, "city": "San Francisco", "country": "US"},
    "104.16.132.229": {"lat": 51.5074, "lng": -0.1278, "city": "London", "country": "GB"},
    "20.198.119.84":  {"lat": 18.5204, "lng": 73.8567, "city": "Pune", "country": "IN"},
}


def preload_sample_geo():
    from xdr.geo import preload
    preload(SAMPLE_GEO)
rng = random.Random(42)

SOURCES = [
    dict(name="SAMPLE fw-hq-asa", vendor="cisco_asa", ip="10.1.1.1", site="HQ Delhi", lat="28.6139", lng="77.2090",
         status="active", events_total=0, notes="SAMPLE device"),
    dict(name="SAMPLE fw-dc-pa", vendor="paloalto", ip="10.1.1.2", site="DC Mumbai", lat="19.0760", lng="72.8777",
         status="active", events_total=0, notes="SAMPLE device"),
    dict(name="SAMPLE fw-branch-fgt", vendor="fortigate", ip="10.1.1.3", site="Branch Bengaluru", lat="12.9716", lng="77.5946",
         status="active", events_total=0, notes="SAMPLE device"),
    dict(name="unknown-10.9.9.9", vendor="generic", ip="10.9.9.9", status="pending", events_total=12,
         notes="SAMPLE: auto-registered, awaiting approval"),
]

# (remote_ip, country-ish location is resolved live; direction, action, port, threat)
REMOTES_IN = ["45.33.32.156", "185.220.101.4", "91.240.118.9", "198.51.100.77", "103.21.244.9", "80.94.95.206"]
REMOTES_OUT = ["142.250.183.14", "52.96.165.18", "13.107.42.14", "151.101.1.69", "104.16.132.229", "20.198.119.84"]
LOCALS = ["10.20.4.77", "10.20.5.12", "10.30.1.50", "10.30.1.10", "10.0.0.5", "10.0.0.4"]


async def seed_xdr(db: AsyncSession) -> dict:
    n = (await db.execute(select(func.count()).select_from(SyslogSources))).scalar() or 0
    if n:
        return {"seeded": False, "reason": "syslog_sources not empty"}

    for s in SOURCES:
        db.add(SyslogSources(**s, last_seen=NOW - timedelta(minutes=rng.randint(1, 30))))
    await db.flush()

    rows = []
    for i in range(400):
        ts = NOW - timedelta(minutes=rng.uniform(0, 24 * 60))
        inbound = rng.random() < 0.45
        threat = rng.random() < 0.06
        denied = threat or rng.random() < 0.25
        src = rng.choice(REMOTES_IN) if inbound else rng.choice(LOCALS)
        dst = rng.choice(LOCALS) if inbound else rng.choice(REMOTES_OUT)
        device = rng.choice(SOURCES[:3])
        port = rng.choice([443, 443, 443, 80, 22, 3389, 23, 53, 8443, 445])
        rows.append(FirewallEvents(
            timestamp=ts, received_at=ts, source_ip=device["ip"], device_name=device["name"],
            vendor=device["vendor"], severity=4 if threat else 6,
            event_type="threat" if threat else ("deny" if denied else "traffic"),
            action="deny" if denied else "allow",
            direction=direction_of(src, dst), protocol=rng.choice(["tcp", "tcp", "udp"]),
            src_ip=src, src_port=rng.randint(1024, 65000), dst_ip=dst, dst_port=port,
            rule="SAMPLE-" + ("OUTSIDE_IN" if inbound else "LAN-to-WAN"),
            app=rng.choice(["ssl", "web-browsing", "dns", "ms-rdp", None]),
            bytes_sent=rng.randint(500, 2_000_000), bytes_recv=rng.randint(500, 8_000_000),
            threat="SAMPLE SQL Injection Attempt" if threat else None,
            threat_severity="critical" if threat else None,
            message_id="SAMPLE", raw="SAMPLE seeded event"))
    db.add_all(rows)

    # network devices + metrics + two config snapshots with a real diff
    dev = NetworkDevices(name="SAMPLE rtr-edge-01", host="10.255.0.1", vendor="cisco_ios", role="edge",
                         site="HQ Delhi", lat="28.6139", lng="77.2090", snmp_version="2c",
                         snmp_community_enc=_enc("public"), ssh_enabled=False, status="up",
                         sys_name="rtr-edge-01", sys_descr="SAMPLE Cisco IOS XE Software, Version 17.9.4a",
                         uptime_seconds=86400 * 123, last_polled=NOW, created_by="seed")
    dev2 = NetworkDevices(name="SAMPLE sw-core-01", host="10.255.0.2", vendor="cisco_nxos", role="core",
                          site="DC Mumbai", lat="19.0760", lng="72.8777", snmp_version="2c",
                          snmp_community_enc=_enc("public"), ssh_enabled=False, status="degraded",
                          sys_name="sw-core-01", sys_descr="SAMPLE Cisco NX-OS 10.3(2)",
                          uptime_seconds=86400 * 45, last_polled=NOW, created_by="seed")
    db.add_all([dev, dev2])
    await db.flush()

    for d, base_cpu in ((dev, 22), (dev2, 61)):
        for i in range(48):
            ts = NOW - timedelta(minutes=30 * (48 - i))
            db.add(DeviceMetrics(device_id=d.id, timestamp=ts, reachable=True,
                                 latency_ms=round(rng.uniform(1.5, 9.0), 1),
                                 cpu_percent=max(2, min(98, base_cpu + rng.uniform(-8, 12))),
                                 memory_percent=max(10, min(95, base_cpu + 15 + rng.uniform(-5, 5))),
                                 uptime_seconds=d.uptime_seconds, if_up=22 if d is dev else 46,
                                 if_down=0 if d is dev else 2,
                                 interfaces=[{"index": 1, "name": "Gi0/0/0", "oper": "up", "speed_bps": 1_000_000_000,
                                              "in_bps": rng.randint(5, 400) * 1_000_000, "out_bps": rng.randint(5, 200) * 1_000_000,
                                              "in_errors_s": 0, "out_errors_s": 0},
                                             {"index": 2, "name": "Gi0/0/1", "oper": "up", "speed_bps": 1_000_000_000,
                                              "in_bps": rng.randint(1, 80) * 1_000_000, "out_bps": rng.randint(1, 60) * 1_000_000,
                                              "in_errors_s": 0.2 if d is dev2 else 0, "out_errors_s": 0}]))

    cfg_a = ("! SAMPLE running-config rtr-edge-01\nhostname rtr-edge-01\n!\ninterface GigabitEthernet0/0/0\n"
             " description WAN uplink\n ip address 203.0.113.2 255.255.255.252\n!\nip access-list extended OUTSIDE_IN\n"
             " permit tcp any host 203.0.113.10 eq 443\n deny ip any any log\n!\nline vty 0 4\n transport input ssh\n!")
    cfg_b = cfg_a.replace(" permit tcp any host 203.0.113.10 eq 443\n",
                          " permit tcp any host 203.0.113.10 eq 443\n permit tcp any host 203.0.113.11 eq 8443\n")
    for text_cfg, when, trig in ((cfg_a, NOW - timedelta(days=3), "scheduled"), (cfg_b, NOW - timedelta(hours=5), "scheduled")):
        db.add(DeviceConfigs(device_id=dev.id, taken_at=when, sha256=hashlib.sha256(text_cfg.encode()).hexdigest(),
                             size_bytes=len(text_cfg), config_text=text_cfg, trigger=trig, taken_by="seed"))

    await db.commit()
    return {"seeded": True, "firewall_events": len(rows), "devices": 2}


def _enc(v: str):
    try:
        return encrypt(v)
    except Exception:  # CRED_ENC_KEY unset in a bare dev shell
        return None
