"""APM process workflow (v9.4): the join across agents and DB sessions (Oracle / PostgreSQL / MySQL
row fixtures), partial answers, scope hiding, kill / cancel routing + audit + RBAC, snapshots, the
clock and the diff — against the real database, the MQTT requests replaced by fakes that answer like
agent/collectors/apm_workflow.py. The live test runs the REAL agent command in this process against
the sandbox PostgreSQL: a connection opened here is found in the graph by its client port, with its
backend pid.

    cd src && set -a && . ../../apmflow.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_apm_workflow.py -q
"""
import asyncio
import copy
import os
import sys
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from apm import workflow as WF   # noqa: E402
from apm.queries import Directory   # noqa: E402

DB = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
APP, WEB, DBH, ORA, LIVE = "wf-app", "wf-web", "wf-db", "wf-ora", "wf-live"
EMAIL = "apmflow-test@example.com"


def _token(role="super_admin", email=EMAIL):
    import jwt
    from core.settings import settings
    return jwt.encode({"sub": "t", "email": email, "role": role, "type": "access", "exp": int(time.time()) + 600},
                      settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def proc(pid, name, role, label=None, ppid=1, why="listener", listening=(), user="oracle", ct=1700000000.0):
    return {"pid": pid, "ppid": ppid, "name": name, "label": label or name, "role": role, "user": user, "exe": f"/usr/bin/{name}",
            "cmdline": f"{name} -x", "create_time": ct + pid, "started_at": "2023-11-14T22:13:20+00:00", "cpu_percent": 1.5,
            "memory_rss_mb": 300.0, "threads": 40, "connections": 3, "listening": [{"ip": "0.0.0.0", "port": p} for p in listening],
            "container_id": None, "k8s_pod": None, "why": why, "agent": False}


def edge(pid, direction, lip, rip, port, cps, peer=None, peer_name=None, label=None):
    return {"pid": pid, "direction": direction, "transport": "tcp", "local_ip": lip,
            "local_port": port if direction == "in" else None, "remote_ip": rip, "remote_port": port if direction == "out" else None,
            "count": len(cps), "states": {"ESTABLISHED": len(cps)}, "client_ports": list(cps), "peer_pid": peer,
            "peer_name": peer_name, "port_label": label}


def r_app(extra=False):
    procs = [proc(2000, "java", "app", "WebLogic", listening=[7001]), proc(2500, "redis-server", "db", "Redis", why="peer")]
    edges = [edge(2000, "in", "10.20.0.11", "10.20.0.10", 7001, [41000, 41001], label="WebLogic"),
             edge(2000, "out", "127.0.0.1", "127.0.0.1", 6379, [52000], peer=2500, peer_name="redis-server", label="Redis"),
             edge(2000, "out", "10.20.0.11", "10.20.0.12", 5432, [50001, 50002], label="PostgreSQL"),
             edge(2000, "out", "10.20.0.11", "10.20.0.12", 3306, [50010], label="MySQL"),
             edge(2000, "out", "10.20.0.11", "10.20.0.13", 1521, [50020], label="Oracle"),
             edge(2000, "out", "10.20.0.11", "203.0.113.50", 443, [50030], label="https")]
    if extra:
        procs.append(proc(2600, "frmweb", "forms", "Forms runtime", ppid=2000, why="child"))
        edges.append(edge(2600, "out", "10.20.0.11", "203.0.113.60", 443, [50040]))
    ora = {"engine": "oracle", "service_name": "erp", "host": "10.20.0.13", "port": 1521, "ok": True, "sessions": [
        {"session_id": "45,1201", "server_pid": 8811, "user_name": "APPS", "client_addr": None, "client_port": 50020,
         "client_pid": "2000", "machine": "CORP\\APP01", "program": "JDBC Thin Client", "state": "ACTIVE", "wait_class": "User I/O",
         "wait_event": "db file sequential read", "elapsed_ms": 4000.0, "statement": "SELECT * FROM ap_invoices WHERE id = ?"},
        {"session_id": "46,77", "server_pid": 8812, "user_name": "APPS", "client_addr": None, "client_port": 50999,
         "client_pid": "999", "machine": "OTHERHOST", "program": "sqlplus", "state": "INACTIVE"}]}
    return {"success": True, "os": "linux", "host": "app01", "local_ips": ["10.20.0.11", "127.0.0.1"], "cpu_s": 0.2,
            "partial": [], "services": [{"name": "java", "role": "app", "label": "WebLogic", "ports": [7001], "pids": [2000]}],
            "processes": procs, "edges": edges, "db": [ora], "matches": []}


def r_web(args):
    m = [{**x, "pid": 101 if x["local_port"] == 41000 else 102, "name": "nginx"} for x in args.get("match") or []
         if x["remote_ip"] == "10.20.0.11" and x["remote_port"] == 7001]
    return {"success": True, "host": "web01", "local_ips": ["10.20.0.10"], "cpu_s": 0.05, "partial": [], "services": [],
            "processes": [proc(101, "nginx", "web", ppid=100, why="match", user="nginx"),
                          proc(102, "nginx", "web", ppid=100, why="match", user="nginx")],
            "edges": [edge(101, "out", "10.20.0.10", "10.20.0.11", 7001, [41000])], "db": [], "matches": m}


def r_db(args):
    want = {(x["local_port"], x["remote_ip"], x["remote_port"]) for x in args.get("match") or []}
    owners = {(5432, "10.20.0.11", 50001): 3001, (5432, "10.20.0.11", 50002): 3002, (3306, "10.20.0.11", 50010): 4000}
    m = [{"local_port": k[0], "remote_ip": k[1], "remote_port": k[2], "pid": v, "name": "postgres" if v < 4000 else "mysqld"}
         for k, v in owners.items() if k in want]
    pg = {"engine": "postgresql", "service_name": "core", "host": "127.0.0.1", "port": 5432, "ok": True, "sessions": [
        {"session_id": "3001", "server_pid": 3001, "user_name": "erp", "client_addr": "10.20.0.11", "client_port": 50001,
         "program": "PostgreSQL JDBC Driver", "state": "active", "statement": "UPDATE gl SET a = ?"},
        {"session_id": "3002", "server_pid": 3002, "user_name": "erp", "client_addr": "10.20.0.11", "client_port": 50002,
         "program": "PostgreSQL JDBC Driver", "state": "idle"},
        {"session_id": "3003", "server_pid": 3003, "user_name": "report", "client_addr": "10.20.0.99", "client_port": 50001,
         "program": "psql", "state": "idle"}]}
    my = {"engine": "mysql", "service_name": "shop", "host": "127.0.0.1", "port": 3306, "ok": True, "sessions": [
        {"session_id": "77", "server_pid": None, "user_name": "shop", "client_addr": "10.20.0.11", "client_port": 50010,
         "state": "Sleep", "wait_event": None}]}
    return {"success": True, "host": "db01", "local_ips": ["10.20.0.12"], "cpu_s": 0.1, "partial": [], "services": [],
            "processes": [proc(3001, "postgres", "db", "PostgreSQL", ppid=3000, why="match", user="postgres"),
                          proc(3002, "postgres", "db", "PostgreSQL", ppid=3000, why="match", user="postgres"),
                          proc(4000, "mysqld", "db", "MySQL", why="match", user="mysql")],
            "edges": [edge(3001, "in", "10.20.0.12", "10.20.0.11", 5432, [50001])],
            "db": [x for x in (pg, my) if x["port"] in (args.get("db_ports") or []) or x["service_name"] in (args.get("db_services") or [])],
            "matches": m}


def fake_mqtt(calls, state):
    async def req(agent_name, command, args=None, timeout=None):
        calls.append((agent_name, command, copy.deepcopy(args), timeout))
        if agent_name == ORA:
            return None                                                    # wf-ora: offline
        if command == "apm_workflow":
            if agent_name == APP:
                return {"result": r_app(state.get("extra"))}
            if agent_name == WEB:
                return {"result": r_web(args)}
            if agent_name == DBH:
                return {"result": r_db(args)}
            if agent_name == LIVE:
                return {"result": state["live"](args)}
            return None
        if command == "kill_process":
            return {"result": {"success": True, "matched": 1, "killed": [{"pid": args["pid"], "name": "java", "path": "/usr/bin/java",
                                                                         "sha256": "c" * 64, "user": "oracle", "child": False}],
                               "failed": [], "refused": []}}
        if command == "db_kill_session":
            if args["session_id"] == "3002":
                return {"result": {"success": False, "error": "permission denied to terminate process",
                                   "hint": "GRANT pg_signal_backend TO mon;", "command": "SELECT pg_terminate_backend(%s)"}}
            return {"result": {"success": True, "command": "SELECT pg_terminate_backend(%s)", "detail": "signal sent"}}
        return {"result": {"success": False, "error": "unsupported command"}}
    return req


# ── pure ──────────────────────────────────────────────────────────────────
def test_scope_parsing():
    assert WF.scope_args("") == {}
    assert WF.scope_args("ports:80,443") == {"ports": [80, 443]}
    assert WF.scope_args("names:java,frmweb") == {"names": ["java", "frmweb"]}
    assert WF.scope_args("pids:42") == {"pids": [42]}
    for bad in ("ports:x", "names:a b", "rm -rf", "pids:"):
        with pytest.raises(ValueError):
            WF.scope_args(bad)
    assert "port 80, 443" in WF.scope_label("ports:80,443")


def _directory():
    d = Directory()
    d.by_ip.update({"10.20.0.10": WEB, "10.20.0.11": APP, "10.20.0.12": DBH, "10.20.0.13": ORA})
    d.by_host.update({"app01": APP, "web01": WEB, "db01": DBH})
    return d


ENDPOINTS = [{"agent": DBH, "engine": "postgresql", "service": "core", "host": "127.0.0.1", "port": 5432},
             {"agent": DBH, "engine": "mysql", "service": "shop", "host": "127.0.0.1", "port": 3306},
             {"agent": APP, "engine": "oracle", "service": "erp", "host": "10.20.0.13", "port": 1521}]


def test_plan_peers_asks_both_ends_and_respects_scope():
    plan, notes = WF.plan_peers(APP, r_app(), _directory(), ENDPOINTS, lambda a: True)
    assert set(plan) == {WEB, DBH, ORA}
    assert plan[WEB]["match"] == [{"local_port": 41000, "remote_ip": "10.20.0.11", "remote_port": 7001},
                                  {"local_port": 41001, "remote_ip": "10.20.0.11", "remote_port": 7001}]
    assert {"local_port": 5432, "remote_ip": "10.20.0.11", "remote_port": 50001} in plan[DBH]["match"]
    assert sorted(plan[DBH]["db_ports"]) == [3306, 5432] and sorted(plan[DBH]["db_services"]) == ["core", "shop"]
    assert not notes
    plan2, notes2 = WF.plan_peers(APP, r_app(), _directory(), ENDPOINTS, lambda a: a != DBH)
    assert DBH not in plan2 and "wf-db" in notes2[0]


def _join(results, lat=None, hidden=()):
    return WF.join(APP, results, _directory(), {APP: {"10.20.0.11"}, WEB: {"10.20.0.10"}, DBH: {"10.20.0.12"}}, lat or {}, hidden)


def test_join_across_agents_and_db_sessions():
    plan, _ = WF.plan_peers(APP, r_app(), _directory(), ENDPOINTS, lambda a: True)
    results = {APP: (r_app(), None, 30, "workflow"), WEB: (r_web(plan[WEB]), None, 20, "peer"),
               DBH: (r_db(plan[DBH]), None, 25, "peer"), ORA: (None, "no answer within 10 s", 10000, "peer")}
    g = _join(results, {("db", DBH, "core"): 12.0, ("up", WEB, "10.20.0.11:7001"): 80.0})
    nodes = {n["id"]: n for n in g["nodes"]}
    edges = g["edges"]

    def find(fr, to, kind=None):
        return [e for e in edges if e["from"] == fr and e["to"] == to and (kind is None or e["kind"] == kind)]
    java = f"p|{APP}|2000"
    assert nodes[java]["label"] == "WebLogic" and nodes[java]["data"]["threads"] == 40
    # host <-> host through the agents on both ends: nginx workers -> the JVM
    assert find(f"p|{WEB}|101", java, "remote")[0]["port"] == 7001
    assert find(f"p|{WEB}|102", java, "remote")[0]["count"] == 1
    # same host through the 4-tuple
    assert find(java, f"p|{APP}|2500", "local")[0]["port"] == 6379
    # PostgreSQL: the two sessions of this JVM (client port + client address), not the report user's
    pg = find(java, f"d|{DBH}|core", "db")[0]
    assert pg["sessions"] == [f"s|{DBH}|core|3001", f"s|{DBH}|core|3002"] and pg["count"] == 2
    assert pg["latency_p95_ms"] == 12.0 and "statements" in pg["latency_source"] and pg["via"] == f"p|{DBH}|3001"
    assert nodes[f"s|{DBH}|core|3001"]["data"]["server_node"] == f"p|{DBH}|3001"
    assert nodes[f"s|{DBH}|core|3003"]["data"]["attached"] is False
    # MySQL: processlist host:port
    assert find(java, f"d|{DBH}|shop", "db")[0]["sessions"] == [f"s|{DBH}|shop|77"]
    # Oracle: v$session machine (DOMAIN\\HOST) + port, read by the app host's own inspector; the DB host's agent is offline
    ora = find(java, f"d|{APP}|erp", "db")[0]
    assert ora["sessions"] == [f"s|{APP}|erp|45,1201"] and ora["via"] == "h|10.20.0.13"
    assert nodes["h|10.20.0.13"]["data"]["state"] == "did not answer"
    assert nodes[f"s|{APP}|erp|46,77"]["data"]["attached"] is False
    # an address no agent owns
    assert find(java, "h|203.0.113.50", "external")[0]["port_label"] == "https"
    # the DB host's own inbound edge is drawn once (from the JVM's side)
    assert [e["kind"] for e in edges if e["to"] == f"p|{DBH}|3001"] == ["server"]
    assert find(f"s|{DBH}|core|3001", f"p|{DBH}|3001", "server")                 # the session -> its backend process
    c = WF.counts(g)
    assert c["processes"] == 7 and c["sessions"] == 6 and c["databases"] == 3 and c["agents"] == 3


def test_join_hidden_peer_and_diff():
    results = {APP: (r_app(), None, 30, "workflow")}
    g = _join(results, hidden={DBH})
    h = {n["id"]: n for n in g["nodes"]}["h|10.20.0.12"]
    assert h["agent"] is None and h["data"]["state"] == "hidden"
    g2 = _join({APP: (r_app(extra=True), None, 30, "workflow")})
    d = WF.diff_graphs(g, g2)
    assert [p["name"] for p in d["processes_added"]] == ["frmweb"] and not d["processes_removed"]
    assert [c["to"] for c in d["connections_added"]] == ["h|203.0.113.60"]
    d2 = WF.diff_graphs(g2, g)
    assert [p["pid"] for p in d2["processes_removed"]] == [2600]
    # a restarted process (same name, new pid) is removed + added; its connections compare by name
    g3 = copy.deepcopy(g)
    for n in g3["nodes"]:
        if n["id"] == f"p|{APP}|2500":
            n["data"]["pid"], n["data"]["create_time"] = 2501, 1800000000.0
    d3 = WF.diff_graphs(g, g3)
    assert [p["pid"] for p in d3["processes_added"]] == [2501] and [p["pid"] for p in d3["processes_removed"]] == [2500]
    assert not d3["connections_added"] and not d3["connections_removed"]


def test_shrink_and_redact():
    g = _join({APP: (r_app(), None, 30, "workflow")})
    g["agent_name"] = APP
    big = copy.deepcopy(g)
    for n in big["nodes"]:
        n["data"]["cmdline"] = "x" * 5000
    small, size = WF.shrink(big, 8000)
    assert size <= len(__import__("json").dumps(big)) and any("trimmed" in x for x in small["notes"])
    assert all(len(n["data"].get("cmdline") or "") <= 80 for n in small["nodes"])
    red = WF.redact(g, lambda a: a != APP)
    assert all(n.get("agent") != APP for n in red["nodes"]) and "outside your scope" in red["notes"][-1]


# ── against the database ──────────────────────────────────────────────────
async def _cleanup():
    from db.db import get_async_session
    from sqlalchemy import delete
    from models.agent_model import Agents
    from models.apm_model import ApmSources, ApmDbStatements
    from models.apm_workflow_model import ApmWorkflowSettings, ApmWorkflowSnapshots
    from models.audit_log_model import AuditLogs
    from models.response_model import ResponseActions, SoftwareBlocks
    names = [APP, WEB, DBH, ORA, LIVE]
    async with get_async_session() as db:
        for m in (ApmSources, ApmDbStatements, ApmWorkflowSettings, ApmWorkflowSnapshots, ResponseActions):
            await db.execute(delete(m).where(m.agent_name.in_(names)))
        await db.execute(delete(SoftwareBlocks).where(SoftwareBlocks.created_by == EMAIL))
        await db.execute(delete(AuditLogs).where(AuditLogs.actor_email.in_([EMAIL, "viewer@example.com", "analyst@example.com"])))
        await db.execute(delete(Agents).where(Agents.agent_name.in_(names)))
        await db.commit()


async def _seed():
    from db.db import get_async_session
    from models.agent_model import Agents
    from models.apm_model import ApmSources, ApmDbStatements
    async with get_async_session() as db:
        for n, ip, host in ((APP, "10.20.0.11", "app01"), (WEB, "10.20.0.10", "web01"), (DBH, "10.20.0.12", "db01"),
                            (ORA, "10.20.0.13", "ora01"), (LIVE, "192.0.2.250", "live01")):
            db.add(Agents(agent_name=n, host_name=host, main_ip=ip, all_ips=[ip], os="linux", version="9.4", status="active",
                          is_active=True))
        for a, eng, svc, host, port in ((DBH, "postgresql", "core", "127.0.0.1", 5432), (DBH, "mysql", "shop", "127.0.0.1", 3306),
                                         (APP, "oracle", "erp", "10.20.0.13", 1521)):
            db.add(ApmSources(agent_name=a, kind="db", engine=eng, name=svc, status="ok",
                              detail={"detail": "", "conn": {"host": host, "port": port, "user": "mon"}}))
        db.add(ApmDbStatements(timestamp=datetime.now(timezone.utc), agent_name=DBH, engine="postgresql", service_name="core",
                               interval_s=60, digest="1", statement="UPDATE gl SET a = ?", calls=10, total_ms=120, mean_ms=12.0))
        await db.commit()


@DB
def test_api_workflow_kill_snapshots(monkeypatch):
    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import select
        from models.audit_log_model import AuditLogs
        from models.response_model import ResponseActions
        from models.apm_workflow_model import ApmWorkflowSnapshots
        import utils.mqtt_utils as MU
        await create_db_and_tables()
        await _cleanup()
        await _seed()
        calls, state = [], {}
        monkeypatch.setattr(MU, "mqtt_request", fake_mqtt(calls, state))
        h = {"Authorization": f"Bearer {_token()}"}
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            r = await c.get("/apm/workflow/targets", headers=h)
            assert r.status_code == 200 and {APP, WEB}.issubset({a["agent_name"] for a in r.json()["data"]["agents"]})
            r = await c.get("/apm/workflow", headers=h, params={"agent_name": APP, "scope": "bad scope"})
            assert r.status_code == 400
            r = await c.get("/apm/workflow", headers=h, params={"agent_name": "nope"})
            assert r.status_code == 404
            # live: one round trip to the app server, then the peers in parallel with the 10 s timeout
            r = await c.get("/apm/workflow", headers=h, params={"agent_name": APP, "scope": "ports:7001"})
            assert r.status_code == 200, r.text
            g = r.json()["data"]
            assert calls[0][:2] == (APP, "apm_workflow") and calls[0][2]["ports"] == [7001] and calls[0][3] == WF.AGENT_TIMEOUT
            assert {x[0] for x in calls[1:]} == {WEB, DBH, ORA} and all(x[3] == WF.AGENT_TIMEOUT for x in calls[1:])
            assert g["partial"] is True and {s["agent"]: s["ok"] for s in g["sources"]} == {APP: True, WEB: True, DBH: True, ORA: False}
            db_edge = [e for e in g["edges"] if e["to"] == f"d|{DBH}|core"][0]
            assert db_edge["sessions"] == [f"s|{DBH}|core|3001", f"s|{DBH}|core|3002"] and db_edge["latency_p95_ms"] == 12.0
            assert g["counts"]["agents"] == 3

            # ── RBAC: read-only sees, cannot change; analyst kills processes but not DB sessions ──
            hv = {"Authorization": f"Bearer {_token('viewer', 'viewer@example.com')}"}
            ha = {"Authorization": f"Bearer {_token('analyst', 'analyst@example.com')}"}
            assert (await c.get("/apm/workflow/targets", headers=hv)).status_code == 200
            r = await c.put("/apm/workflow/settings", headers=hv, json={"agent_name": APP, "scope": "ports:7001", "record": True})
            assert r.status_code == 403
            r = await c.post("/apm/workflow/kill-process", headers=hv, json={"agent_name": APP, "pid": 2000})
            assert r.status_code == 403
            r = await c.post("/apm/workflow/db-kill", headers=ha, json={"agent_name": DBH, "engine": "postgresql",
                                                                         "service_name": "core", "session_ids": ["3001"]})
            assert r.status_code == 403

            # ── kill a process node: kill_process with pid + create_time, recorded, audited, block on request ──
            r = await c.post("/apm/workflow/kill-process", headers=ha, json={
                "agent_name": APP, "pid": 2000, "create_time": 1700002000.0, "process_name": "java", "reason": "hung JVM",
                "block_after": True, "scope": "ports:7001"})
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert calls[-1][1] == "kill_process" and calls[-1][2]["pid"] == 2000 and calls[-1][2]["create_time"] == 1700002000.0
            assert d["action"]["result"] == "ok" and d["block"] and d["block"]["sha256"] == "c" * 64
            async with get_async_session() as db:
                acts = (await db.execute(select(ResponseActions).where(ResponseActions.agent_name == APP))).scalars().all()
                assert len(acts) == 1 and acts[0].kind == "kill" and acts[0].reason == "hung JVM"
                logs = (await db.execute(select(AuditLogs).where(AuditLogs.action == "apm.workflow.kill",
                                                                 AuditLogs.actor_email == "analyst@example.com"))).scalars().all()
                assert len(logs) == 1 and logs[0].detail["scope"] == "ports:7001" and logs[0].detail["block_id"]

            # ── kill the sessions behind one connection: one call per session, audit per session, GRANT hint ──
            n0 = len(calls)
            r = await c.post("/apm/workflow/db-kill", headers=h, json={
                "agent_name": DBH, "engine": "postgresql", "service_name": "core", "session_ids": ["3001", "3002", "3001"],
                "mode": "kill", "reason": "runaway batch", "edge": "java -> core"})
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert [x[2]["session_id"] for x in calls[n0:]] == ["3001", "3002"]
            assert all(x[1] == "db_kill_session" and x[2]["mode"] == "kill" for x in calls[n0:])
            assert d["done"] == 1 and d["failed"] == 1 and d["hint"] == "GRANT pg_signal_backend TO mon;"
            async with get_async_session() as db:
                logs = (await db.execute(select(AuditLogs).where(AuditLogs.action == "apm.workflow.db_kill",
                                                                 AuditLogs.actor_email == EMAIL))).scalars().all()
                assert sorted((x.target_id, x.outcome) for x in logs) == [(f"{DBH}/core/3001", "success"), (f"{DBH}/core/3002", "failure")]
                assert logs[0].detail["edge"] == "java -> core"
            r = await c.post("/apm/workflow/db-kill", headers=h, json={"agent_name": ORA, "engine": "oracle", "service_name": "erp",
                                                                        "session_ids": ["45,1201"], "mode": "cancel"})
            assert r.status_code == 504                                    # the first session's agent did not answer

            # ── record workflow → snapshot → clock → diff ──
            r = await c.put("/apm/workflow/settings", headers=h, json={"agent_name": APP, "scope": "ports:7001", "record": True,
                                                                        "label": "ERP app tier"})
            assert r.status_code == 200 and r.json()["data"]["record"] is True
            res = await WF.snapshot_pass(force=True)
            assert res.get("snapshots") == [APP], res
            r = await c.get("/apm/workflow/snapshots", headers=h, params={"agent_name": APP, "scope": "ports:7001"})
            snaps = r.json()["data"]["snapshots"]
            assert len(snaps) == 1 and snaps[0]["summary"]["processes"] == 7 and r.json()["data"]["setting"]["last_snapshot_at"]
            t_snap = snaps[0]["taken_at"]
            r = await c.get("/apm/workflow", headers=h, params={"agent_name": APP, "scope": "ports:7001",
                                                               "at": (datetime.now(timezone.utc) + timedelta(seconds=5)).isoformat()})
            g = r.json()["data"]
            assert g["live"] is False and g["snapshot"]["taken_at"] == t_snap and len(g["nodes"]) > 5
            r = await c.get("/apm/workflow", headers=h, params={"agent_name": APP, "scope": "ports:7001",
                                                               "at": (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()})
            assert r.json()["data"]["missing"] is True
            state["extra"] = True
            r = await c.get("/apm/workflow/diff", headers=h, params={"agent_name": APP, "scope": "ports:7001", "from": t_snap})
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert [p["name"] for p in d["processes_added"]] == ["frmweb"] and d["from"] == t_snap
            r = await c.get("/apm/workflow/diff", headers=h, params={"agent_name": APP, "scope": "ports:7001",
                                                                    "from": (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()})
            assert r.status_code == 404
            # off again: audited, recorder skips it
            r = await c.put("/apm/workflow/settings", headers=h, json={"agent_name": APP, "scope": "ports:7001", "record": False})
            assert r.json()["data"]["record"] is False
            assert (await WF.snapshot_pass(force=True)).get("snapshots") == []
            async with get_async_session() as db:
                logs = (await db.execute(select(AuditLogs).where(AuditLogs.action == "apm.workflow.settings",
                                                                 AuditLogs.actor_email == EMAIL))).scalars().all()
                assert [x.detail["record"] for x in logs] == [True, False]
                # size caps: retention and table total
                for i in range(5):
                    db.add(ApmWorkflowSnapshots(agent_name=APP, scope="ports:7001", taken_at=datetime.now(timezone.utc) - timedelta(minutes=10 * i + 1),
                                                size_bytes=1000, graph={}, summary={}))
                db.add(ApmWorkflowSnapshots(agent_name=APP, scope="ports:7001", taken_at=datetime.now(timezone.utc) - timedelta(days=40),
                                            size_bytes=10, graph={}, summary={}))
                await db.commit()
                removed = await WF.prune(db, retention_days=30, max_bytes=3500 + snaps[0]["size_bytes"])
                await db.commit()
                left = (await db.execute(select(ApmWorkflowSnapshots).where(ApmWorkflowSnapshots.agent_name == APP))).scalars().all()
                assert removed == 3 and len(left) == 4
        finally:
            await c.aclose()
            await _cleanup()
    asyncio.run(go())


@DB
def test_live_postgres_connection_found_in_the_graph(monkeypatch):
    """The real agent command on this host: a connection opened here to the sandbox PostgreSQL is
    an edge from this process to the database, carrying the session whose backend pid it is."""
    psycopg2 = pytest.importorskip("psycopg2")
    agent_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "agent")
    sys.path.append(agent_dir)
    from collectors import apm_workflow as AW
    pg = {"host": os.getenv("DB_ENDPOINT", "127.0.0.1"), "port": int(os.getenv("DB_PORT", "55432")), "user": os.getenv("DB_USER"),
          "password": os.getenv("DB_PASSWORD"), "dbname": os.getenv("DB_NAME")}
    conn = psycopg2.connect(connect_timeout=3, application_name="apmflow-live-test", **pg)
    backend = conn.get_backend_pid()
    cur = conn.cursor()
    cur.execute("SELECT client_port FROM pg_stat_activity WHERE pid = pg_backend_pid()")
    client_port = cur.fetchone()[0]

    async def go():
        from main import app
        from db.db import create_db_and_tables
        import utils.mqtt_utils as MU
        await create_db_and_tables()
        await _cleanup()
        await _seed()
        state = {"live": lambda args: AW.apm_workflow(args, services_fn=lambda: [("postgresql", "sandbox", pg)])}
        monkeypatch.setattr(MU, "mqtt_request", fake_mqtt([], state))
        h = {"Authorization": f"Bearer {_token()}"}
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            r = await c.get("/apm/workflow", headers=h, params={"agent_name": LIVE, "scope": f"pids:{os.getpid()}"})
            assert r.status_code == 200, r.text
            return r.json()["data"]
        finally:
            await c.aclose()
            await _cleanup()
    try:
        g = asyncio.run(go())
    finally:
        conn.close()
    me = f"p|{LIVE}|{os.getpid()}"
    nodes = {n["id"]: n for n in g["nodes"]}
    assert nodes[me]["data"]["pid"] == os.getpid() and nodes[me]["data"]["create_time"]
    sid = f"s|{LIVE}|sandbox|{backend}"
    e = [x for x in g["edges"] if x["from"] == me and x["to"] == f"d|{LIVE}|sandbox"]
    assert e and sid in e[0]["sessions"] and client_port in e[0]["client_ports"], (e, client_port)
    s = nodes[sid]["data"]
    assert s["server_pid"] == backend and s["client_port"] == client_port and s["program"] == "apmflow-live-test"
    assert s["server_node"] == f"p|{LIVE}|{backend}" and nodes[s["server_node"]]["data"]["name"].startswith("postgres")
