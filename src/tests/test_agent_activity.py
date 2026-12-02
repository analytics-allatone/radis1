"""v9.5 agent activity grouped by kind: GET /agents/{name}/activity and /activity/events against a scratch
PostgreSQL (WAF_IT_DB=1), plus the pure helpers (titles, allow / block actions)."""
import asyncio
import os
import sys
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents import activity as A  # noqa: E402

NAME = "it-activity-agent"
DB = os.getenv("WAF_IT_DB") == "1"


def _tok(role="super_admin"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": "act-test@example.com", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}


def test_actions_process_network_dns_auth_usb():
    a = A.actions_for("process", {"name": "nc", "exe": "/usr/bin/nc"}, {"sha256": "a" * 64})
    assert a["allow"] == {"category": ["process"], "process": ["nc"], "image": ["/usr/bin/nc"], "sha256": ["a" * 64]}
    assert a["block"]["kind"] == "software" and a["kill"] is True
    a = A.actions_for("network", {"ip": "203.0.113.7", "port": 4444, "direction": "outbound"}, {})
    assert a["allow"]["dst_ip"] == ["203.0.113.7"] and a["allow"]["dst_port"] == ["4444"]
    assert a["block"] == {"kind": "ip", "ip": "203.0.113.7"}
    a = A.actions_for("network", {"ip": "198.51.100.9", "port": 22, "direction": "inbound"}, {})
    assert a["allow"]["src_ip"] == ["198.51.100.9"] and "dst_ip" not in a["allow"]
    a = A.actions_for("dns", {"query": "evil.example"}, {})
    assert a["allow"]["category"] == ["network"] and a["block"] == {"kind": "domain", "domain": "evil.example"}
    a = A.actions_for("authentication", {"user": "root", "src": "192.0.2.5", "outcome": "failure"}, {})
    assert a["allow"] == {"category": ["authentication"], "user": ["root"], "src_ip": ["192.0.2.5"]}
    assert a["block"]["ip"] == "192.0.2.5"
    a = A.actions_for("usb", {"vendor": "SanDisk", "model": "Ultra", "serial": "S1"}, {})
    assert a["block"] is None and {r["field"] for r in a["allow"]["raw"]} == {"usb_vendor", "usb_model", "usb_serial_number"}


def test_titles():
    assert A.title_of("process", {"name": None, "exe": "C:\\Windows\\cmd.exe"}) == ("cmd.exe", "C:\\Windows\\cmd.exe")
    assert A.title_of("network", {"ip": "1.2.3.4", "port": 443, "transport": "tcp", "direction": "outbound"}) == ("1.2.3.4:443", "outbound · tcp")
    assert A.title_of("file", {"path": "/etc/passwd"})[0] == "passwd"


async def _seed():
    from db.db import create_db_and_tables, get_async_session
    from sqlalchemy import delete
    from models.agent_model import Agents
    from models.event_model import AuthEvents, FileEvents, NetworkEvents, ProcessEvents, USBEvents
    await create_db_and_tables()
    now = datetime.now(timezone.utc)
    async with get_async_session() as db:
        for t in (ProcessEvents, NetworkEvents, FileEvents, AuthEvents, USBEvents, Agents):
            await db.execute(delete(t).where(t.agent_name == NAME))
        db.add(Agents(agent_name=NAME, os="linux", is_active=True, status="active", agent_version="9.5.0"))
        for i in range(5):
            db.add(ProcessEvents(agent_name=NAME, action="started" if i % 2 == 0 else "stopped", outcome="success",
                                 severity="high" if i == 0 else "info", collector="process", process_name="nc",
                                 process_executable="/usr/bin/nc", process_pid=100 + i, process_user="root",
                                 process_sha256="b" * 64, timestamp=now - timedelta(minutes=i)))
        db.add(ProcessEvents(agent_name=NAME, action="started", outcome="success", severity="info", collector="process",
                             process_name="sshd", process_executable="/usr/sbin/sshd", process_pid=7, timestamp=now - timedelta(hours=30)))
        for i in range(3):
            db.add(NetworkEvents(agent_name=NAME, action="connection", outcome="success", severity="medium", collector="network",
                                 network_direction="outbound", network_transport="tcp", network_dst_ip="203.0.113.7",
                                 network_dst_port=4444, network_src_ip="10.0.0.5", network_src_port=50000 + i,
                                 process_name="nc", process_pid=100, timestamp=now - timedelta(minutes=i)))
        db.add(NetworkEvents(agent_name=NAME, action="connection", outcome="success", severity="info", collector="network",
                             network_direction="inbound", network_transport="tcp", network_src_ip="198.51.100.9",
                             network_dst_ip="10.0.0.5", network_dst_port=22, process_name="sshd", timestamp=now))
        db.add(NetworkEvents(agent_name=NAME, action="dns_query", outcome="success", severity="info", collector="dns",
                             network_dns_query="evil.example", timestamp=now))
        db.add(FileEvents(agent_name=NAME, action="modified", outcome="success", severity="medium", collector="file",
                          file_path="/etc/passwd", file_name="passwd", user_name="root", timestamp=now))
        db.add(AuthEvents(agent_name=NAME, action="login", outcome="failure", severity="high", username="root",
                          auth_source_ip="192.0.2.5", auth_method="password", timestamp=now))
        db.add(USBEvents(agent_name=NAME, action="mounted", outcome="success", severity="low", collector="usb",
                         usb_vendor="SanDisk", usb_model="Ultra", usb_serial_number="S1", timestamp=now))
        await db.commit()


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_activity_end_to_end():
    from main import app

    async def run():
        await _seed()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
            r = await c.get(f"/api/v1/agents/{NAME}/activity", params={"hours": 24}, headers=_tok())
            assert r.status_code == 200, r.text
            cats = {x["key"]: x for x in r.json()["data"]["categories"]}
            assert list(cats) == list(A.CATEGORIES)
            proc = cats["process"]
            assert proc["events"] == 5 and proc["groups_total"] == 1          # sshd is older than 24 h
            g = proc["groups"][0]
            assert g["title"] == "nc" and g["events"] == 5 and g["high"] == 1 and g["pids"] == 5
            assert g["actions"]["allow"]["image"] == ["/usr/bin/nc"] and set(g["actions"]) == {"allow", "block", "kill"}
            assert g["actions_seen"] == ["started", "stopped"]
            assert sorted(g["actions"]["allow"]) == ["category", "image", "process", "sha256"]
            net = cats["network"]
            assert net["events"] == 4 and {x["title"] for x in net["groups"]} == {"203.0.113.7:4444", "198.51.100.9:22"}
            out = next(x for x in net["groups"] if x["title"] == "203.0.113.7:4444")
            assert out["events"] == 3 and out["processes"] == ["nc"]
            assert cats["dns"]["groups"][0]["title"] == "evil.example" and cats["dns"]["events"] == 1
            assert cats["file"]["groups"][0]["subtitle"] == "/etc/passwd"
            assert cats["authentication"]["groups"][0]["actions"]["block"]["ip"] == "192.0.2.5"
            assert cats["usb"]["groups"][0]["title"] == "SanDisk Ultra"

            r = await c.get(f"/api/v1/agents/{NAME}/activity", params={"hours": 48, "category": "process"}, headers=_tok())
            assert [x["title"] for x in r.json()["data"]["categories"][0]["groups"]] == ["nc", "sshd"]

            r = await c.get(f"/api/v1/agents/{NAME}/activity/events",
                            params={"category": "process", "name": "nc", "exe": "/usr/bin/nc"}, headers=_tok())
            d = r.json()["data"]
            assert r.status_code == 200 and d["events"] == 5 and len(d["rows"]) == 5
            assert d["rows"][0]["pid"] == 100 and d["rows"][0]["sha256"] == "b" * 64
            assert {f["value"]: f["events"] for f in d["facets"]["action"]} == {"started": 3, "stopped": 2}

            r = await c.get(f"/api/v1/agents/{NAME}/activity/events",
                            params={"category": "network", "ip": "198.51.100.9", "port": 22, "transport": "tcp", "direction": "inbound"},
                            headers=_tok())
            assert r.json()["data"]["events"] == 1 and r.json()["data"]["rows"][0]["src"].startswith("198.51.100.9")

            r = await c.get(f"/api/v1/agents/{NAME}/activity/events", params={"category": "nope"}, headers=_tok())
            assert r.status_code == 400
            r = await c.get(f"/api/v1/agents/{NAME}/activity/events", params={"category": "network", "port": "x"}, headers=_tok())
            assert r.status_code == 400
            r = await c.get("/api/v1/agents/no-such-agent-x/activity", headers=_tok())
            assert r.status_code == 404
    asyncio.run(run())
