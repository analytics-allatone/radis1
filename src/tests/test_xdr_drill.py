"""v9.3 XDR drill-downs (port, subnet, desktops) and trace export against the real database.

Telemetry goes in through the real ingest paths: endpoint events through db.db.push_data_to_db (what
the MQTT consumer calls), firewall lines through syslog_ingest.parsers.parse + SyslogIngest._store.
The MQTT request to the agent is replaced by a fake that answers like
agent/collectors/desktop_inventory.py (process_list / software_list).

    cd src && set -a && . ../../xdrdrill.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_xdr_drill.py -q
"""
import asyncio
import csv
import io
import os
import sys
import time
import zipfile
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")

SRV, CLI = "it-drill-srv", "it-drill-cli"
SRV_IP, CLI_IP, UNKNOWN_IP = "10.77.1.237", "10.77.1.50", "10.77.1.99"
PUB_SRC, PUB_DST = "34.120.5.23", "52.95.110.9"   # documentation ranges count as private for ipaddress
EMAIL = "drill-test@example.com"
GROUP = "it-drill-group"


def _token(role="super_admin"):
    import jwt
    from core.settings import settings
    return jwt.encode({"sub": "t", "email": EMAIL, "role": role, "type": "access", "exp": int(time.time()) + 600},
                      settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


async def _cleanup():
    from db.db import get_async_session
    from sqlalchemy import delete, or_
    from models.agent_model import Agents, AgentGroups
    from models.event_model import ProcessEvents, NetworkEvents, AuthEvents
    from models.response_model import ResponseActions, ResponseTraces, SoftwareBlocks
    from models.security_alert_model import SecurityAlerts
    from models.syslog_model import FirewallEvents
    from models.audit_log_model import AuditLogs
    from models.desktop_model import DesktopSoftware, DesktopInventoryState
    from models.compliance_model import PatchItems
    async with get_async_session() as db:
        for m in (ProcessEvents, NetworkEvents, AuthEvents, SecurityAlerts, DesktopSoftware, DesktopInventoryState, PatchItems):
            await db.execute(delete(m).where(m.agent_name.in_([SRV, CLI])))
        await db.execute(delete(FirewallEvents).where(or_(FirewallEvents.src_ip.like("10.77.1.%"), FirewallEvents.dst_ip.like("10.77.1.%"))))
        await db.execute(delete(ResponseActions).where(ResponseActions.agent_name.in_([SRV, CLI])))
        await db.execute(delete(ResponseTraces).where(ResponseTraces.agent_name.in_([SRV, CLI])))
        await db.execute(delete(SoftwareBlocks).where(SoftwareBlocks.created_by == EMAIL))
        await db.execute(delete(AuditLogs).where(AuditLogs.actor_email == EMAIL))
        await db.execute(delete(Agents).where(Agents.agent_name.in_([SRV, CLI])))
        await db.execute(delete(AgentGroups).where(AgentGroups.group_name == GROUP))
        await db.commit()


def _net(**kw):
    base = {"category": "network", "action": "connection", "outcome": "success", "severity": "info", "collector": "network",
            "network_transport": "tcp", "timestamp": (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()}
    base.update(kw)
    return base


async def _seed():
    from db.db import get_async_session, push_data_to_db
    from models.agent_model import Agents, AgentGroups
    from models.security_alert_model import SecurityAlerts
    from models.compliance_model import PatchItems
    from syslog_ingest.parsers import parse
    from syslog_ingest.server import SyslogIngest
    now = datetime.now(timezone.utc)
    async with get_async_session() as db:
        g = AgentGroups(group_name=GROUP)
        db.add(g)
        await db.flush()
        db.add(Agents(agent_name=SRV, host_name="WLS-PROD-01", main_ip=SRV_IP, all_ips=[SRV_IP], os="Windows", release="Server 2019",
                      version="10.0.17763", status="active", is_active=True, agent_version="9.3.0", group_id=g.id, last_seen_at=now))
        db.add(Agents(agent_name=CLI, host_name="PC-ANITA", main_ip=CLI_IP, all_ips=[CLI_IP, "127.0.0.1"], os="Linux", release="RHEL 7.9",
                      version="7.9", status="disconnected", is_active=False, agent_version="9.2.3", last_seen_at=now - timedelta(hours=2)))
        db.add(SecurityAlerts(category="network", rule_id="NET-SUSPICIOUS-PORT", severity=4, agent_name=SRV, agent_ip=SRV_IP,
                              entity=f"{SRV_IP}:7001", event_count=3, first_seen=now - timedelta(minutes=30), last_seen=now - timedelta(minutes=5),
                              detail="WebLogic admin port reached from the internet", status="new"))
        db.add(PatchItems(agent_name=CLI, kind="installed", item_id="openssl", title="openssl 1.0.2k", source="rpm",
                          date=now - timedelta(days=3), extra={"version": "1.0.2k-26.el7"}))
        await db.commit()
    srv_meta = {"agent_name": SRV, "main_ip": SRV_IP}
    cli_meta = {"agent_name": CLI, "main_ip": CLI_IP}
    java = dict(process_name="java.exe", process_executable=r"C:\Oracle\jdk\bin\java.exe", process_user="svc_wls", process_pid=4321)
    await push_data_to_db({"meta_data": srv_meta, "event_data": [
        _net(network_src_ip="0.0.0.0", network_src_port=7001, network_dst_ip="", network_dst_port=0, network_connection_status="LISTEN",
             network_direction="outbound", **java),
        _net(network_src_ip=SRV_IP, network_src_port=7001, network_dst_ip=CLI_IP, network_dst_port=51515,
             network_connection_status="ESTABLISHED", network_direction="outbound", network_bytes_sent=5000, network_bytes_recv=700, **java),
        _net(network_src_ip=SRV_IP, network_src_port=7001, network_dst_ip=PUB_SRC, network_dst_port=40000,
             network_connection_status="ESTABLISHED", network_direction="inbound", network_bytes_sent=100, network_bytes_recv=900, **java),
        {"category": "process", "action": "started", "outcome": "success", "severity": "info", "collector": "process",
         "process_sha256": "c" * 64, "timestamp": (now - timedelta(minutes=40)).isoformat(), **java},
        {"category": "authentication", "action": "login", "outcome": "success", "severity": "info", "username": "WLS-PROD-01$",
         "auth_session_type": "network", "timestamp": (now - timedelta(minutes=20)).isoformat()},
    ]})
    await push_data_to_db({"meta_data": cli_meta, "event_data": [
        _net(network_src_ip=CLI_IP, network_src_port=51515, network_dst_ip=SRV_IP, network_dst_port=7001, network_direction="outbound",
             network_connection_status="ESTABLISHED", process_name="curl", process_executable="/usr/bin/curl", process_user="anita",
             network_bytes_sent=300, network_bytes_recv=4000),
        _net(network_src_ip=CLI_IP, network_src_port=51516, network_dst_ip=SRV_IP, network_dst_port=7001, network_direction="outbound",
             action="denied", outcome="failure", process_name="curl", process_executable="/usr/bin/curl", process_user="anita"),
        _net(network_src_ip=CLI_IP, network_src_port=51600, network_dst_ip=PUB_DST, network_dst_port=443, network_direction="outbound",
             network_connection_status="ESTABLISHED", process_name="firefox", process_executable="/usr/lib64/firefox/firefox",
             process_user="anita", network_bytes_sent=1000, network_bytes_recv=90000),
        {"category": "authentication", "action": "login", "outcome": "success", "severity": "info", "username": "anita",
         "auth_session_type": "interactive", "auth_source_ip": None, "timestamp": (now - timedelta(minutes=50)).isoformat()},
        {"category": "authentication", "action": "ssh_accepted", "outcome": "success", "severity": "info", "username": "root",
         "auth_source_ip": "10.77.1.5", "timestamp": (now - timedelta(minutes=45)).isoformat()},
        {"category": "authentication", "action": "login_failed", "outcome": "failure", "severity": "high", "username": "admin",
         "auth_source_ip": PUB_SRC, "timestamp": (now - timedelta(minutes=44)).isoformat()},
    ]})
    # firewall syslog (FortiGate) through the real parser + store
    ts = (now - timedelta(minutes=8)).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        f"<189>1 {ts} fgt01 - - - - devname=fgt01 type=traffic subtype=forward action=deny srcip={PUB_SRC} srcport=41000 "
        f"dstip={SRV_IP} dstport=7001 proto=6 sentbyte=60 rcvdbyte=0 policyid=7",
        f"<189>1 {ts} fgt01 - - - - devname=fgt01 type=traffic subtype=forward action=accept srcip={UNKNOWN_IP} srcport=42000 "
        f"dstip={SRV_IP} dstport=7001 proto=6 sentbyte=600 rcvdbyte=1200 policyid=8",
    ]
    rows = [parse(l, "10.77.0.1", "fortigate") for l in lines]
    assert all(r.get("dst_port") == 7001 for r in rows), rows
    await SyslogIngest()._store(rows)


def fake_mqtt(calls, offline=(), old=()):
    async def req(agent_name, command, args=None, timeout=None):
        calls.append((agent_name, command, args))
        if agent_name in offline:
            return None
        if agent_name in old:
            return {"result": {"success": False, "error": f"unsupported command {command}"}}
        if command == "process_list":
            return {"request_id": "x", "result": {"success": True, "os": "windows", "collected_at": datetime.now(timezone.utc).isoformat(),
                    "processes": [{"pid": 4321, "ppid": 600, "name": "java.exe", "exe": r"C:\Oracle\jdk\bin\java.exe", "user": "svc_wls",
                                   "create_time": 1762400000.5, "cpu_percent": 3.5, "memory_rss_mb": 812.0, "status": "running",
                                   "cmdline": "java -Dweblogic.Name=AdminServer weblogic.Server",
                                   "listening": [{"ip": "0.0.0.0", "port": 7001, "transport": "tcp"}], "connections": 2}],
                    "users": [{"name": "anita", "terminal": "console", "host": None, "started": None}], "errors": {}}}
        if command == "software_list":
            return {"result": {"success": True, "os": "windows", "items": [
                {"name": "Oracle WebLogic Server 12c", "version": "12.2.1.4", "publisher": "Oracle", "install_location": r"C:\Oracle",
                 "install_date": "2024-02-10", "source": "hklm", "arch": "x64", "executables": [r"C:\Oracle\jdk\bin\java.exe"]},
                {"name": "7-Zip 23.01 (x64)", "version": "23.01", "publisher": "Igor Pavlov", "install_location": r"C:\Program Files\7-Zip",
                 "source": "hklm", "executables": [r"C:\Program Files\7-Zip\7zFM.exe"]}], "errors": {}}}
        return {"result": {"success": False, "error": "unsupported command"}}
    return req


def test_port_subnet_desktops_export(monkeypatch):
    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import select
        from models.audit_log_model import AuditLogs
        import xdr.geo as geo
        import utils.mqtt_utils as mq
        await create_db_and_tables()
        await _cleanup()
        await _seed()
        geo.preload({PUB_SRC: {"lat": 52.5, "lng": 13.4, "city": "Berlin", "country": "DE"},
                     PUB_DST: {"lat": 37.4, "lng": -122.1, "city": "Mountain View", "country": "US"}})
        calls = []
        monkeypatch.setattr(mq, "mqtt_request", fake_mqtt(calls, offline=(CLI,)))
        h = {"Authorization": f"Bearer {_token()}"}
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1", timeout=60)
        try:
            # ── port ───────────────────────────────────────────────────
            r = await c.get("/xdr/port/7001", headers=h)
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert d["service"] == "weblogic"
            lis = [l for l in d["listeners"] if l["agent_name"] == SRV]
            assert lis and lis[0]["process_name"] == "java.exe" and lis[0]["user"] == "svc_wls" and lis[0]["host_name"] == "WLS-PROD-01"
            assert not lis[0]["inferred"]
            cli_rows = [x for x in d["connections"] if x["source_agent"] and x["source_agent"]["agent_name"] == CLI and x["origin"] == "agent"]
            assert cli_rows and sum(x["connections"] for x in cli_rows) == 2 and sum(x["denied"] for x in cli_rows) == 1
            assert cli_rows[0]["dest_agent"]["host_name"] == "WLS-PROD-01" and cli_rows[0]["source_process"] == "curl"
            fw = [x for x in d["connections"] if x["origin"] == "firewall" and x["source_ip"] in (PUB_SRC, UNKNOWN_IP)]
            assert {x["source_ip"] for x in fw} == {PUB_SRC, UNKNOWN_IP} and sum(x["denied"] for x in fw) == 1
            assert PUB_SRC in d["block"]["source_ips"] and CLI_IP not in d["block"]["source_ips"]   # agents are not "sources to block"
            assert d["block"]["endpoint_port_block"]["supported"] is False
            shells = {x["os"]: x["shell"] for x in d["block"]["commands"]}
            assert shells["windows"] == "Windows - PowerShell (Run as Administrator)" and shells["linux"] == "Linux - bash as root"
            assert "-LocalPort 7001" in d["block"]["commands"][0]["inbound"]
            assert all(ord(ch) < 128 for x in d["block"]["commands"] for k in ("inbound", "outbound", "undo") for ch in x[k])
            assert any(a["rule_id"] == "NET-SUSPICIOUS-PORT" for a in d["alerts"])
            assert d["totals"]["connections"] >= 5 and d["timeline"]
            r = await c.get("/xdr/port/7001", params={"ip": SRV_IP}, headers=h)
            assert r.status_code == 200
            d = r.json()["data"]
            assert d["host"]["agents"][0]["agent_name"] == SRV and d["host"]["subnet"] == "10.77.1.0/24"
            assert d["listeners"] and all(x["dest_ip"] in (SRV_IP, "0.0.0.0") or x["origin"] == "firewall" for x in d["connections"])
            assert (await c.get("/xdr/port/70000", headers=h)).status_code == 400
            assert (await c.get("/xdr/port/22", params={"ip": "nope"}, headers=h)).status_code == 400

            # ── subnet ─────────────────────────────────────────────────
            r = await c.get("/xdr/subnet", params={"cidr": "10.77.1.7/24"}, headers=h)
            assert r.status_code == 200, r.text
            s = r.json()["data"]
            assert s["cidr"] == "10.77.1.0/24" and s["private"] and not s["public"]
            hosts = {x["ip"]: x for x in s["hosts"]}
            assert hosts[SRV_IP]["agent"]["host_name"] == "WLS-PROD-01" and hosts[CLI_IP]["agent"]["host_name"] == "PC-ANITA"
            assert UNKNOWN_IP in hosts and hosts[UNKNOWN_IP]["agent"] is None
            assert s["totals"]["agents"] == 2 and s["totals"]["unknown_hosts"] >= 1
            assert s["totals"]["inbound"] >= 2 and s["totals"]["outbound"] >= 1 and s["totals"]["internal"] >= 2
            assert any(p["port"] == 7001 and p["service"] == "weblogic" for p in s["top_ports"])
            peers = {p["ip"]: p for p in s["peers"]}
            assert peers[PUB_DST]["country"] == "US" and peers[PUB_SRC]["country"] == "DE"
            assert any(a["rule_id"] == "NET-SUSPICIOUS-PORT" for a in s["alerts"])
            bp = s["block_preview"]
            assert len(bp["agents_inside"]) == 2 and any("enrolled agent" in w for w in bp["warnings"])
            assert (await c.get("/xdr/subnet", params={"cidr": "10.0.0.0/4"}, headers=h)).status_code == 400
            assert (await c.get("/xdr/subnet", params={"cidr": "10.77.1.5"}, headers=h)).status_code == 400

            # ── IP drill-down extension ────────────────────────────────
            r = await c.get(f"/response/ip/{SRV_IP}", headers=h)
            assert r.status_code == 200, r.text
            ipd = r.json()["data"]
            assert ipd["host_agents"][0]["host_name"] == "WLS-PROD-01" and ipd["subnet"] == "10.77.1.0/24" and ipd["private"]
            p7001 = [p for p in ipd["ports"] if p["port"] == 7001][0]
            assert p7001["endpoint"] == 2 and p7001["firewall"] == 2 and p7001.get("listening")

            # ── desktops ───────────────────────────────────────────────
            r = await c.get("/xdr/desktops", headers=h)
            assert r.status_code == 200, r.text
            dd = r.json()["data"]
            rows = {x["agent_name"]: x for x in dd["desktops"]}
            assert rows[SRV]["host_name"] == "WLS-PROD-01" and rows[SRV]["online"] and rows[SRV]["group"] == GROUP
            assert rows[SRV]["alerts_24h"] == 1 and rows[SRV]["risk"]["level"] == "high"
            assert rows[SRV]["users"] == []                                # the machine account WLS-PROD-01$ is not a user
            assert set(rows[CLI]["users"]) == {"anita", "root"} and not rows[CLI]["online"] and rows[CLI]["ips"] == [CLI_IP]
            assert rows[CLI]["risk"]["level"] == "none"
            assert GROUP in dd["summary"]["groups"]
            r = await c.get("/xdr/desktops", params={"online": "online", "q": "wls"}, headers=h)
            assert [x["agent_name"] for x in r.json()["data"]["desktops"]] == [SRV]
            r = await c.get("/xdr/desktops", params={"os": "linux", "risk": "none", "q": "anita"}, headers=h)
            assert [x["agent_name"] for x in r.json()["data"]["desktops"]] == [CLI]
            assert (await c.get("/xdr/desktops", params={"online": "maybe"}, headers=h)).status_code == 400
            r = await c.get("/xdr/desktops", params={"format": "csv", "q": "it-drill"}, headers=h)
            assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
            rd = list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))
            assert rd[0] == ["agent_name", "host_name", "users", "os", "ips", "online", "status", "agent_version", "alerts_24h",
                             "risk", "last_seen", "group"]
            assert {row[0] for row in rd[1:]} == {SRV, CLI}

            r = await c.get(f"/xdr/desktop/{SRV}", headers=h)
            assert r.status_code == 200, r.text
            dk = r.json()["data"]
            assert dk["agent"]["host_name"] == "WLS-PROD-01" and dk["subnets"] == ["10.77.1.0/24"] and dk["risk"]["level"] == "high"
            assert any(l["port"] == 7001 and l["process_name"] == "java.exe" for l in dk["listening"])
            assert any(x["remote_ip"] == PUB_SRC and x["direction"] == "inbound" for x in dk["connections"])
            assert any(p["process_name"] == "java.exe" for p in dk["processes"])
            assert dk["software"] == [] and dk["software_inventory"] is None
            r = await c.get(f"/xdr/desktop/{CLI}", headers=h)
            ck = r.json()["data"]
            assert [l["user"] for l in ck["logins"] if l["outcome"] == "failure"] == ["admin"]
            assert ck["patch_packages"][0]["item_id"] == "openssl"                     # fallback until software_list answers
            assert (await c.get("/xdr/desktop/nope-agent", headers=h)).status_code == 404

            # live processes: online agent answers, offline one says why (HTTP 200)
            r = await c.get(f"/xdr/desktop/{SRV}/live", headers=h)
            lv = r.json()["data"]
            assert lv["live"] and lv["processes"][0]["listening"][0]["port"] == 7001 and lv["users"][0]["name"] == "anita"
            r = await c.get(f"/xdr/desktop/{CLI}/live", headers=h)
            assert r.status_code == 200 and not r.json()["data"]["live"] and "did not answer" in r.json()["data"]["live_error"]
            monkeypatch.setattr(mq, "mqtt_request", fake_mqtt(calls, old=(CLI,)))
            r = await c.get(f"/xdr/desktop/{CLI}/live", headers=h)
            assert "older than 9.3" in r.json()["data"]["live_error"]

            # software inventory refresh: analyst yes, view-only no; stored and shown with block marks
            r = await c.post(f"/xdr/desktop/{SRV}/software/refresh", headers={"Authorization": f"Bearer {_token('view_only')}"})
            assert r.status_code == 403
            r = await c.post(f"/xdr/desktop/{SRV}/software/refresh", headers={"Authorization": f"Bearer {_token('analyst')}"})
            assert r.status_code == 200 and r.json()["data"]["count"] == 2, r.text
            r = await c.post(f"/xdr/desktop/{CLI}/software/refresh", headers=h)
            assert r.status_code == 200 and not r.json()["data"]["ok"] and "older than 9.3" in r.json()["data"]["error"]
            r = await c.post("/response/software/block", headers=h, json={"name": "java.exe", "path": r"C:\Oracle\jdk\bin\java.exe",
                                                                           "block_run": True, "scope": "agents", "scope_agents": [SRV]})
            assert r.status_code == 200, r.text
            dk = (await c.get(f"/xdr/desktop/{SRV}", headers=h)).json()["data"]
            wls = [s for s in dk["software"] if s["name"].startswith("Oracle WebLogic")][0]
            assert wls["executables"][0]["sha256"] == "c" * 64 and wls["blocked"]
            assert not [s for s in dk["software"] if s["name"].startswith("7-Zip")][0]["blocked"]
            assert dk["software_inventory"]["count"] == 2 and dk["software_inventory"]["requested_by"] == EMAIL
            ck = (await c.get(f"/xdr/desktop/{CLI}", headers=h)).json()["data"]
            assert "older than 9.3" in ck["software_inventory"]["error"]

            # ── trace export ───────────────────────────────────────────
            r = await c.post("/response/trace", headers=h, json={"agent_name": SRV, "process_name": "java.exe", "hours": 24})
            assert r.status_code == 200, r.text
            tid = r.json()["data"]["id"]
            r = await c.get(f"/response/traces/{tid}/export", params={"format": "pdf"}, headers=h)
            assert r.status_code == 200 and r.content[:4] == b"%PDF" and r.headers["content-type"] == "application/pdf"
            assert f"trace-{tid}-java.exe.pdf" in r.headers["content-disposition"]
            r = await c.get(f"/response/traces/{tid}/export", params={"format": "csv"}, headers=h)
            assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
            z = zipfile.ZipFile(io.BytesIO(r.content))
            assert set(z.namelist()) == {"summary.csv", "tree.csv", "network.csv", "files.csv", "timeline.csv"}
            tl = list(csv.reader(io.StringIO(z.read("timeline.csv").decode("utf-8-sig"))))
            assert tl[0] == ["ts", "type", "title", "agent_name", "user", "pid", "process_name", "path", "remote_ip", "remote_port",
                             "direction", "action", "live", "detail"]
            assert len(tl) > 2
            net = list(csv.reader(io.StringIO(z.read("network.csv").decode("utf-8-sig"))))
            assert net[0][0] == "ip" and PUB_SRC in {row[0] for row in net[1:]}
            summ = dict(row for row in csv.reader(io.StringIO(z.read("summary.csv").decode("utf-8-sig"))))
            assert summ["Entity"] == "java.exe" and summ["Agent"] == SRV
            r = await c.get(f"/response/traces/{tid}/export", params={"format": "json"}, headers=h)
            assert r.status_code == 200 and r.json()["id"] == tid
            r = await c.get(f"/response/traces/{tid}/export", params={"format": "html"}, headers=h)
            assert r.status_code == 200 and b"<table>" in r.content and b"java.exe" in r.content
            assert (await c.get(f"/response/traces/{tid}/export", params={"format": "xls"}, headers=h)).status_code == 400
            assert (await c.get("/response/traces/987654321/export", params={"format": "pdf"}, headers=h)).status_code == 404
            # address trace → processes.csv too
            r = await c.post("/response/trace", headers=h, json={"ip": PUB_SRC, "hours": 24})
            tid2 = r.json()["data"]["id"]
            r = await c.get(f"/response/traces/{tid2}/export", params={"format": "csv"}, headers=h)
            assert "processes.csv" in zipfile.ZipFile(io.BytesIO(r.content)).namelist()
            r = await c.get(f"/response/traces/{tid2}/export", params={"format": "pdf"}, headers=h)
            assert r.content[:4] == b"%PDF"

            # deny-list accepts a CIDR from the subnet drill-down (the threat engine may answer either way)
            r = await c.post("/response/deny-list", headers=h, json={"type": "cidr", "value": "10.77.1.0/24", "agent_name": SRV})
            assert r.status_code == 200, r.text

            async with get_async_session() as db:
                acts = [a.action for a in (await db.execute(select(AuditLogs).where(AuditLogs.actor_email == EMAIL))).scalars().all()]
            assert acts.count("response.trace.export") >= 5 and "xdr.desktop.software_refresh" in acts
        finally:
            await c.aclose()
            await _cleanup()
    asyncio.run(go())


def test_trace_export_sections_pure():
    """Export sections from a hand-built trace dict (no database): tree from the live snapshot."""
    from response import trace_export as te
    t = {"id": 5, "kind": "process", "agent_name": "a1", "process_name": "curl", "created_by": "x", "created_at": "2026-11-06T10:00:00+00:00",
         "hours": 24, "live": True, "live_error": None, "header": {"process_name": "curl", "live_pid": 10},
         "snapshot": {"instances": [{"pid": 10, "name": "curl", "user": "u", "path": "/usr/bin/curl",
                                     "tree": {"parents": [{"pid": 9, "name": "bash"}, {"pid": 1, "name": "systemd"}],
                                              "children": [{"pid": 11, "name": "sh", "children": [{"pid": 12, "name": "cat"}]}]}}]},
         "timeline": [{"ts": "2026-11-06T10:00:00+00:00", "type": "network", "title": "x", "remote_ip": "1.2.3.4", "remote_port": 443,
                       "cmdline": "curl https://x", "bytes_out": 5}], "network": [], "files": [], "counts": {"network": 1}}
    s = te.sections(t)
    roles = [(r["role"], r["name"], r["depth"]) for r in s["tree"][1]]
    # the agent lists parents nearest first; the export shows the root first
    assert roles == [("parent", "systemd", 0), ("parent", "bash", 1), ("traced", "curl", 2), ("child", "sh", 3), ("child", "cat", 4)]
    assert "processes" not in s
    row = s["timeline"][1][0]
    assert row["remote_port"] == 443 and "curl https://x" in row["detail"] and "bytes_out" in row["detail"]
    assert te.build_pdf(t)[:4] == b"%PDF"
    z = zipfile.ZipFile(io.BytesIO(te.build_csv_zip(t)))
    assert "tree.csv" in z.namelist()
    with pytest.raises(ValueError):
        te.render(t, "docx")
