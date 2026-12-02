"""Kill / trace / file drill-down / actions history (v9.1) against the real database;
the MQTT request to the agent is replaced by a fake that answers like
agent/collectors/response_actions.py.

    cd src && set -a && . ../../response.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_response_kill_trace.py -q
"""
import asyncio
import os
import sys
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")

AGENT = "it-resp-agent"
OTHER = "it-resp-other"
IP = "203.0.113.77"


def _token(role="super_admin", email="resp-test@example.com"):
    import jwt
    from core.settings import settings
    return jwt.encode({"sub": "t", "email": email, "role": role, "type": "access", "exp": int(time.time()) + 600},
                      settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


async def _cleanup():
    from db.db import get_async_session
    from sqlalchemy import delete
    from models.agent_model import Agents
    from models.event_model import ProcessEvents, NetworkEvents, FileEvents, AuthEvents
    from models.response_model import ResponseActions, ResponseTraces, SoftwareBlocks, IpBlockEvents
    from models.waf_model import WafEvents
    from models.audit_log_model import AuditLogs
    async with get_async_session() as db:
        for m in (ProcessEvents, NetworkEvents, FileEvents, AuthEvents, IpBlockEvents):
            await db.execute(delete(m).where(m.agent_name.in_([AGENT, OTHER])))
        await db.execute(delete(ResponseActions).where(ResponseActions.agent_name.in_([AGENT, OTHER]) | ResponseActions.agent_name.is_(None)))
        await db.execute(delete(ResponseTraces).where(ResponseTraces.agent_name.in_([AGENT, OTHER]) | (ResponseTraces.ip == IP)))
        await db.execute(delete(SoftwareBlocks).where(SoftwareBlocks.created_by == "resp-test@example.com"))
        await db.execute(delete(WafEvents).where(WafEvents.src_ip.in_(["10.0.0.77", IP])))
        await db.execute(delete(AuditLogs).where(AuditLogs.actor_email == "resp-test@example.com"))
        await db.execute(delete(Agents).where(Agents.agent_name.in_([AGENT, OTHER])))
        await db.commit()


async def _seed():
    from db.db import get_async_session
    from models.agent_model import Agents
    from models.event_model import ProcessEvents, NetworkEvents, FileEvents, AuthEvents
    from models.response_model import IpBlockEvents
    from models.waf_model import WafEvents
    now = datetime.now(timezone.utc)
    async with get_async_session() as db:
        db.add(Agents(agent_name=AGENT, host_name="pc77", main_ip="10.0.0.77", all_ips=["10.0.0.77"], os="linux",
                      version="9.1", status="active", is_active=True))
        db.add(Agents(agent_name=OTHER, host_name="pc78", main_ip="10.0.0.78", os="windows", version="9.1", status="active", is_active=True))
        base = dict(outcome="success", severity="info", collector="process")
        db.add(ProcessEvents(agent_name=AGENT, action="started", process_pid=4000, process_ppid=1, process_name="bash",
                             process_executable="/usr/bin/bash", process_user="priya", timestamp=now - timedelta(minutes=30), **base))
        db.add(ProcessEvents(agent_name=AGENT, action="started", process_pid=4120, process_ppid=4000, process_name="curl",
                             process_executable="/usr/bin/curl", process_command_line="curl http://203.0.113.77/x", process_user="priya",
                             process_sha256="a" * 64, timestamp=now - timedelta(minutes=20), **base))
        db.add(ProcessEvents(agent_name=AGENT, action="started", process_pid=4121, process_ppid=4120, process_name="sh",
                             process_executable="/bin/sh", process_user="priya", timestamp=now - timedelta(minutes=19), **base))
        db.add(ProcessEvents(agent_name=OTHER, action="started", process_pid=900, process_name="curl.exe",
                             process_executable=r"C:\tools\curl.exe", process_user="bob", process_sha256="a" * 64,
                             timestamp=now - timedelta(minutes=10), **base))
        db.add(NetworkEvents(agent_name=AGENT, action="connection", outcome="success", severity="info", collector="network",
                             network_direction="outbound", network_transport="tcp", network_dst_ip=IP, network_dst_port=80,
                             network_bytes_sent=1200, network_bytes_recv=34000, process_pid=4120, process_name="curl",
                             process_executable="/usr/bin/curl", process_user="priya", timestamp=now - timedelta(minutes=19)))
        db.add(NetworkEvents(agent_name=AGENT, action="denied", outcome="failure", severity="medium", collector="network",
                             network_direction="outbound", network_transport="tcp", network_dst_ip=IP, network_dst_port=443,
                             process_pid=4120, process_name="curl", process_user="priya", timestamp=now - timedelta(minutes=18)))
        db.add(IpBlockEvents(agent_name=AGENT, timestamp=now - timedelta(minutes=17), block_ip=IP, remote_ip=IP, direction="outbound",
                             attempts=3, remote_port=443, process_name="curl", process_pid=4120))
        db.add(FileEvents(agent_name=AGENT, action="modified", outcome="success", severity="info", collector="file",
                          file_path="/home/priya/.bashrc", file_name=".bashrc", user_name="priya", file_sha256="b" * 64,
                          timestamp=now - timedelta(minutes=18)))
        db.add(FileEvents(agent_name=AGENT, action="created", outcome="success", severity="info", collector="file",
                          file_path="/usr/bin/curl", file_name="curl", user_name="root", file_sha256="a" * 64,
                          timestamp=now - timedelta(minutes=40)))
        db.add(AuthEvents(agent_name=AGENT, action="login", outcome="success", severity="info", username="priya",
                          auth_source_ip="10.0.0.5", timestamp=now - timedelta(minutes=35)))
        db.add(WafEvents(site_id=1, hostname="app.example", rule_kind="sqli", action="block", src_ip="10.0.0.77", path="/login",
                         severity="high", timestamp=now - timedelta(minutes=15)))
        db.add(WafEvents(site_id=1, hostname="app.example", rule_kind="scanner", action="block", src_ip=IP, path="/admin",
                         severity="high", timestamp=now - timedelta(minutes=14)))
        await db.commit()


def fake_mqtt(calls, offline=()):
    async def req(agent_name, command, args=None, timeout=None):
        calls.append((agent_name, command, args, timeout))
        if agent_name in offline:
            return None
        if command == "kill_process":
            a = args or {}
            if a.get("process_name") == "systemd":
                return {"result": {"success": False, "matched": 1, "killed": [], "failed": [],
                                   "refused": [{"pid": 1, "name": "systemd", "reason": "systemd is a system-critical program"}],
                                   "error": "nothing was killed: systemd is a system-critical program"}}
            killed = [{"pid": a.get("pid") or 4120, "name": a.get("process_name") or "curl", "user": "priya", "path": "/usr/bin/curl",
                       "sha256": "a" * 64, "runtime_s": 12.5, "signal": "SIGTERM", "child": False}]
            if a.get("tree"):
                killed.insert(0, {"pid": 4121, "name": "sh", "user": "priya", "path": "/bin/sh", "sha256": None, "runtime_s": 3.0,
                                  "signal": "SIGTERM", "child": True})
            return {"request_id": "x", "command": command, "result": {"success": True, "matched": len(killed), "killed": killed,
                                                                      "failed": [], "refused": [], "reason": a.get("reason")}}
        if command == "trace_process":
            return {"result": {"success": True, "matched": 1, "os": "linux", "instances": [{
                "pid": 4120, "ppid": 4000, "name": "curl", "path": "/usr/bin/curl", "cmdline": "curl http://203.0.113.77/x",
                "user": "priya", "create_time": 1700000000.0, "started_at": "2023-11-14T22:13:20+00:00", "sha256": "a" * 64,
                "cpu_percent": 0.5, "memory_rss_mb": 12.0, "threads": 1,
                "connections": [{"transport": "tcp", "local_ip": "10.0.0.77", "local_port": 51000, "remote_ip": "198.51.100.9",
                                 "remote_port": 443, "state": "ESTABLISHED"}],
                "open_files": [{"path": "/tmp/out.bin"}], "modules": ["/lib64/libc.so.6"],
                "dns": {"198.51.100.9": ["cdn.example.net"]},
                "tree": {"parents": [{"pid": 4000, "name": "bash"}], "children": [{"pid": 4121, "name": "sh", "children": []}]},
                "samples": [{"t": 2, "at": datetime.now(timezone.utc).isoformat(),
                             "connections_added": [{"transport": "tcp", "remote_ip": "198.51.100.10", "remote_port": 8443}],
                             "connections_closed": [], "files_opened": ["/tmp/dl.bin"], "files_closed": []}],
                "sampled_seconds": (args or {}).get("seconds")}]}}
        return {"result": {"success": False, "error": "unsupported command"}}
    return req


def test_kill_trace_file_and_history(monkeypatch):
    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import select
        from models.response_model import ResponseActions, SoftwareBlocks
        from models.audit_log_model import AuditLogs
        import response.actions as RA
        import utils.mqtt_utils as MU
        await create_db_and_tables()
        await _cleanup()
        await _seed()
        calls = []
        monkeypatch.setattr(MU, "mqtt_request", fake_mqtt(calls, offline={OTHER}))
        h = {"Authorization": f"Bearer {_token()}"}
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            # ── kill: validation ───────────────────────────────────────────
            r = await c.post("/response/kill", headers=h, json={"agent_name": AGENT})
            assert r.status_code == 400
            r = await c.post("/response/kill", headers=h, json={"agent_name": "nope", "pid": 1})
            assert r.status_code == 404
            r = await c.post("/response/kill", headers={"Authorization": f"Bearer {_token('viewer')}"}, json={"agent_name": AGENT, "pid": 4120})
            assert r.status_code == 403

            # ── kill by pid + create_time, tree, block_after ───────────────
            r = await c.post("/response/kill", headers=h, json={"agent_name": AGENT, "pid": 4120, "create_time": 1700000000.0,
                                                                "tree": True, "reason": "C2 beacon", "block_after": True})
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert calls[-1][1] == "kill_process"
            assert calls[-1][2] == {"pid": 4120, "create_time": 1700000000.0, "tree": True, "reason": "C2 beacon"}
            assert d["action"]["kind"] == "kill" and d["action"]["result"] == "ok"
            assert d["action"]["summary"] == "killed 2"
            assert d["action"]["target_label"] == "curl (pid 4120)"
            assert [k["pid"] for k in d["agent_reply"]["killed"]] == [4121, 4120]
            assert d["block"] and d["block"]["sha256"] == "a" * 64 and d["block"]["block_run"] is True
            assert d["block"]["scope"] == "agents" and d["block"]["scope_agents"] == [AGENT]
            assert "stays dead" in r.json()["message"]
            async with get_async_session() as db:
                acts = (await db.execute(select(ResponseActions).where(ResponseActions.agent_name == AGENT))).scalars().all()
                assert len(acts) == 1 and acts[0].actor == "resp-test@example.com" and acts[0].reason == "C2 beacon"
                assert acts[0].detail["killed"][1]["name"] == "curl"
                logs = (await db.execute(select(AuditLogs).where(AuditLogs.actor_email == "resp-test@example.com",
                                                                  AuditLogs.action == "response.kill"))).scalars().all()
                assert len(logs) == 1 and logs[0].detail["killed"] == [4121, 4120] and logs[0].target_id == "curl (pid 4120)"
                blk = (await db.execute(select(SoftwareBlocks).where(SoftwareBlocks.created_by == "resp-test@example.com"))).scalars().all()
                assert len(blk) == 1 and blk[0].block_run and blk[0].name == "curl"

            # ── kill refused by the agent (critical) → result refused, recorded ──
            r = await c.post("/response/kill", headers=h, json={"agent_name": AGENT, "process_name": "systemd"})
            assert r.status_code == 200
            d = r.json()["data"]["action"]
            assert d["result"] == "refused" and "system-critical" in d["summary"]

            # ── offline agent → result offline, HTTP 200, recorded ─────────
            r = await c.post("/response/kill", headers=h, json={"agent_name": OTHER, "process_name": "curl.exe", "block_after": True})
            assert r.status_code == 200
            d = r.json()["data"]
            assert d["action"]["result"] == "offline" and "did not answer" in d["action"]["summary"]
            assert d["block"] and d["block"]["name"] == "curl.exe"     # block from the request's identity still created

            # ── trace: validation ──────────────────────────────────────────
            r = await c.post("/response/trace", headers=h, json={"agent_name": AGENT})
            assert r.status_code == 400
            r = await c.post("/response/trace", headers=h, json={"ip": "not-an-ip"})
            assert r.status_code == 400

            # ── trace a process: live + history merged ─────────────────────
            r = await c.post("/response/trace", headers=h, json={"agent_name": AGENT, "process_name": "curl", "seconds": 3, "hours": 2})
            assert r.status_code == 200, r.text
            t = r.json()["data"]
            assert calls[-1][1] == "trace_process" and calls[-1][2] == {"seconds": 3, "process_name": "curl"} and calls[-1][3] == 28.0
            assert t["kind"] == "process" and t["live"] is True and t["live_error"] is None
            assert t["header"]["agent_name"] == AGENT and t["header"]["process_name"] == "curl"
            assert t["header"]["live_pid"] == 4120 and t["header"]["live_create_time"] == 1700000000.0
            assert t["header"]["users"] == ["priya"] and t["header"]["sha256"] == ["a" * 64]
            types = {e["type"] for e in t["timeline"]}
            assert {"process", "network", "file", "auth", "waf", "block"} <= types, types
            # ordered newest first
            ts = [e["ts"] for e in t["timeline"]]
            assert ts == sorted(ts, reverse=True)
            # stored parent name resolved, live events present, deltas folded in
            proc = [e for e in t["timeline"] if e["type"] == "process" and e.get("pid") == 4120 and not e.get("live")]
            assert proc and proc[0]["parent_name"] == "bash"
            assert any(e.get("live") and "198.51.100.9" in e["title"] and "cdn.example.net" in e["title"] for e in t["timeline"])
            assert any(e.get("live") and e["title"].startswith("opened tcp → 198.51.100.10") for e in t["timeline"])
            assert any(e["type"] == "file" and e.get("path") == "/tmp/dl.bin" for e in t["timeline"])
            # same-user file event in the window is there; root's older one is not
            assert any(e["type"] == "file" and e["path"] == "/home/priya/.bashrc" for e in t["files"])
            assert not any(e["path"] == "/usr/bin/curl" for e in t["files"])
            # auth of the same user, WAF from the agent's address
            assert t["auth"][0]["user"] == "priya"
            assert t["waf"][0]["path"] == "/login"
            # network table: stored hits + denied (event + firewall drop) + live address with DNS name
            net = {n["ip"]: n for n in t["network"]}
            assert net[IP]["hits"] == 2 and net[IP]["denied"] == 4 and net[IP]["bytes_in"] == 34000 and sorted(net[IP]["ports"]) == [80, 443]
            assert net["198.51.100.9"]["live"] is True and net["198.51.100.9"]["dns_names"] == ["cdn.example.net"]
            assert t["counts"]["network"] >= 4
            assert t["snapshot"]["instances"][0]["tree"]["children"][0]["name"] == "sh"
            assert t["stored_tree"]["children"][0]["name"] == "sh"
            trace_id = t["id"]

            # re-read, list
            r = await c.get(f"/response/trace/{trace_id}", headers=h)
            assert r.status_code == 200 and r.json()["data"]["header"]["process_name"] == "curl"
            assert r.json()["data"]["timeline"] == t["timeline"]
            r = await c.get("/response/trace/999999999", headers=h)
            assert r.status_code == 404
            r = await c.get(f"/response/traces?agent_name={AGENT}", headers=h)
            assert r.json()["data"][0]["id"] == trace_id and r.json()["data"][0]["events"] == len(t["timeline"])

            # ── trace an offline agent: history only, never an error ───────
            r = await c.post("/response/trace", headers=h, json={"agent_name": OTHER, "pid": 900, "hours": 2})
            assert r.status_code == 200, r.text
            t2 = r.json()["data"]
            assert t2["live"] is False and "did not answer" in t2["live_error"]
            assert any(e["type"] == "process" and e["pid"] == 900 for e in t2["timeline"])
            assert "history" not in t2["header"]  # no live header fields
            assert "live_pid" not in t2["header"]

            # ── trace an address ───────────────────────────────────────────
            r = await c.post("/response/trace", headers=h, json={"ip": IP, "hours": 2})
            assert r.status_code == 200, r.text
            t3 = r.json()["data"]
            assert t3["kind"] == "ip" and t3["ip"] == IP and t3["live"] is False
            assert t3["processes"][0]["agent_name"] == AGENT and t3["processes"][0]["process_name"] == "curl"
            assert t3["processes"][0]["pid"] == 4120 and t3["processes"][0]["denied"] == 3
            assert {e["type"] for e in t3["timeline"]} >= {"network", "waf", "file", "block"}
            assert t3["waf"][0]["path"] == "/admin"
            assert t3["network"][0]["ip"] == IP and t3["network"][0]["agents"] == [AGENT]

            # ── file drill-down ────────────────────────────────────────────
            r = await c.get("/xdr/file", headers=h)
            assert r.status_code == 400
            r = await c.get("/xdr/file", headers=h, params={"sha256": "A" * 64})
            assert r.status_code == 200, r.text
            f = r.json()["data"]
            assert f["name"] == "curl" and sorted(a["agent_name"] for a in f["agents"]) == [AGENT, OTHER]
            me = next(a for a in f["agents"] if a["agent_name"] == AGENT)
            assert me["runs"] == 1 and me["file_events"] == 1 and me["writers"] == ["root"] and me["runners"] == ["priya"]
            assert f["paths"] == ["/usr/bin/curl", r"C:\tools\curl.exe"]
            assert f["software_blocks"] and f["software_blocks"][0]["sha256"] == "a" * 64
            assert {e["type"] for e in f["timeline"]} == {"file", "process"}
            assert "threat_verdict" not in f                       # the threat area fills it later
            r = await c.get("/xdr/file", headers=h, params={"path": "/home/priya/.bashrc", "agent": AGENT})
            f = r.json()["data"]
            assert f["agents"][0]["writers"] == ["priya"] and f["counts"] == {"file": 1}

            # ── history: actions, processes, deny list ─────────────────────
            r = await c.get("/response/actions", headers=h, params={"agent_name": AGENT})
            d = r.json()["data"]
            assert d["counts"]["kill"] >= 3 and d["counts"]["trace"] >= 2        # counts are fleet-wide
            assert sum(1 for a in d["actions"] if a["kind"] == "kill") == 2 and all(a["agent_name"] == AGENT for a in d["actions"])
            kinds = [a["kind"] for a in d["actions"]]
            assert kinds[0] == "trace" and "kill" in kinds
            r = await c.get("/response/actions", headers=h, params={"kind": "nope"})
            assert r.status_code == 400
            r = await c.get("/response/processes", headers=h, params={"agent_name": AGENT, "hours": 2})
            p = r.json()["data"]["processes"]
            assert [x["process_name"] for x in p] == ["sh", "curl", "bash"] and p[1]["pid"] == 4120 and p[1]["last_action"] == "started"
            r = await c.get("/response/processes", headers=h, params={"agent_name": "nope"})
            assert r.status_code == 404
            r = await c.post("/response/deny-list", headers=h, json={"type": "sha256", "value": "a" * 64, "reason": "C2"})
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            # merged tree: the threat area's POST /threat/indicators exists → the hash lands on the deny list
            assert d["available"] is True, d
            r = await c.post("/response/deny-list", headers=h, json={"type": "nope", "value": "x"})
            assert r.status_code == 400
        finally:
            await c.aclose()
            await _cleanup()

    asyncio.run(go())
