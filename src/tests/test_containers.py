"""v9.4 containers against the real database: ingest (inventory / stats / attributed network events) through
db.db.push_data_to_db (what the MQTT consumer calls), the CONTAINER-* rules, the API (list with the k8s contract
filters, hosts, drill-down, network peers, flow map), live commands through a fake mqtt_request answering like
agent/collectors/containers/commands.py, actions / kill with roles and audit, the DaemonSet YAML (PyYAML), the
node-agent enrollment, and RBAC (module, scope).

    cd src && set -a && . ../../containers.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_containers.py -q
"""
import asyncio
import os
import sys
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest
import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")

TAG = "itctr"
HOST, NODE, OTHER = f"{TAG}-docker", f"{TAG}lab-worker-1", f"{TAG}-other"
CLUSTER = f"{TAG}lab"
EMAIL = f"ctr-test-{TAG}@example.com"
WEB = "4232393e8349863fc78b2b1ec8cc9d1233a76696ca89569c59b96be2ac65ae41"
API = "b0ddc00fedd7274f4765d68c7fdcb558db502a669caccdab4b5fb0a6337d9b70"
CLI = "96a0be3134dd535f166561eebf949b88a4b4a89e8d388e41f70d51478ead6af5"
PRIV = "7749d751d48e13839f958eefdaaa17313c778d35ec2f7b3e6572ccde5504647a"
OOM = "5" * 64
POD1, POD2 = "a" * 64, "b" * 64


def _token(role="super_admin", uid=None, email=EMAIL):
    import jwt
    from core.settings import settings
    claims = {"sub": "t", "email": email, "role": role, "type": "access", "exp": int(time.time()) + 900}
    if uid:
        claims["id"] = uid
    return jwt.encode(claims, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def H(role="super_admin", **kw):
    return {"Authorization": f"Bearer {_token(role, **kw)}"}


async def _cleanup():
    from db.db import get_async_session
    from sqlalchemy import delete, or_
    from models.agent_model import Agents
    from models.container_model import ContainerEvents, ContainerHosts, Containers, ContainerStats, K8sNodeEnrollments
    from models.event_model import NetworkEvents, ProcessEvents
    from models.response_model import ResponseActions
    from models.security_alert_model import SecurityAlerts
    from models.audit_log_model import AuditLogs
    from models.user_model import Users
    from models.rbac_model import UserScopes
    names = [HOST, NODE, OTHER, f"{CLUSTER}-worker-2", f"{CLUSTER}-n1"]
    async with get_async_session() as db:
        for m in (Containers, ContainerStats, ContainerEvents, ContainerHosts, NetworkEvents, ProcessEvents, SecurityAlerts, ResponseActions):
            await db.execute(delete(m).where(m.agent_name.in_(names)))
        await db.execute(delete(K8sNodeEnrollments).where(K8sNodeEnrollments.cluster.like(f"{TAG}%")))
        await db.execute(delete(AuditLogs).where(or_(AuditLogs.actor_email == EMAIL, AuditLogs.target_id.like(f"{TAG}%"))))
        uids = [u for (u,) in (await db.execute(Users.__table__.select().with_only_columns(Users.id).where(Users.email.like(f"%-{TAG}@ctr.test")))).all()]
        if uids:
            await db.execute(delete(UserScopes).where(UserScopes.user_id.in_(uids)))
            await db.execute(delete(Users).where(Users.id.in_(uids)))
        await db.execute(delete(Agents).where(Agents.agent_name.in_(names)))
        await db.commit()
    from auth import rbac
    rbac.invalidate()


def rec(cid, name, state="running", restarts=0, privileged=False, oom=False, k8s=None, pid=4321, ips=None, exit_code=None, runtime="docker"):
    return {"runtime": runtime, "endpoint": "unix:///var/run/docker.sock", "id": cid, "name": name, "image": "nginx:1.27",
            "image_id": "sha256:" + "e" * 64, "image_digest": "sha256:" + "d" * 64, "state": state, "status_text": "Up 3 minutes",
            "created": "2026-11-07T10:00:00+00:00", "started_at": "2026-11-07T10:00:01+00:00",
            "finished_at": "2026-11-07T10:05:00+00:00" if state == "exited" else None, "exit_code": exit_code,
            "oom_killed": oom, "reason": "OOMKilled" if oom else None, "restart_count": restarts, "privileged": privileged,
            "labels": {"app": name}, "ports": [{"ip": "0.0.0.0", "container_port": 80, "host_port": 8080, "protocol": "tcp"}],
            "mounts": [{"source": "/srv/www", "destination": "/usr/share/nginx/html", "rw": False}], "pid": pid if state == "running" else None,
            "k8s": k8s, "actions": ["stop", "start", "restart", "kill", "pause", "unpause"] if runtime == "docker" else ["stop", "kill", "remove"],
            "networks": ["bridge"], "ips": ips or [], "network_mode": "bridge", "command": "nginx -g 'daemon off;'"}


def inv(containers, ts, k8s=None):
    return {"category": "container_inventory", "action": "snapshot", "outcome": "success", "severity": "info", "collector": "containers",
            "timestamp": ts.isoformat(), "changed": True, "containers": containers, "k8s": k8s,
            "runtimes": [{"runtime": "docker", "label": "docker", "endpoint": "unix:///var/run/docker.sock", "kind": "api", "version": "24.0.9",
                          "api_version": "1.43", "ok": True, "count": len(containers), "error": None}],
            "absent": {"podman": "no Podman socket"}}


def net(agent, cid, name, direction, sip, sport, dip, dport, ts, action="connect", status="ESTABLISHED", **kw):
    return {"category": "network", "action": action, "outcome": "success", "severity": "info", "collector": "containers",
            "network_direction": direction, "network_transport": "tcp", "network_src_ip": sip, "network_src_port": sport,
            "network_dst_ip": dip, "network_dst_port": dport, "network_connection_status": status, "process_pid": 900,
            "process_name": "python3", "container_id": cid, "container_name": name, "timestamp": ts.isoformat(), **kw}


def fake_mqtt(calls, offline=()):
    async def req(agent_name, command, args=None, timeout=None):
        calls.append((agent_name, command, dict(args or {})))
        if agent_name in offline:
            return None
        if command == "container_processes":
            return {"result": {"success": True, "container_id": args["container_id"], "source": "cgroup", "host_pids": True, "truncated": False,
                               "processes": [{"pid": 4321, "ppid": 4300, "name": "nginx", "exe": "/usr/sbin/nginx", "user": "root", "create_time": 1794070001.5,
                                              "started_at": "2026-11-07T10:00:01+00:00", "cpu_percent": 0.5, "memory_rss_mb": 12.0, "ns_pid": 1, "main": True,
                                              "cmdline": "nginx: master process"}]}}
        if command == "container_logs":
            return {"result": {"success": True, "container_id": args["container_id"], "tail": args["tail"], "since": None, "truncated": False,
                               "matched": None, "collected_at": "2026-11-07T10:10:00+00:00",
                               "lines": [{"ts": "2026-11-07T10:00:02+00:00", "stream": "stdout", "text": "GET / 200"},
                                         {"ts": "2026-11-07T10:00:04+00:00", "stream": "stderr", "text": "upstream timed out"}]}}
        if command == "container_inspect":
            return {"result": {"success": True, "runtime": "docker", "container": {"id": args["container_id"], "state": "running"},
                               "inspect": {"env_names": ["DB_PASSWORD", "PATH"], "restart_policy": "always"}}}
        if command == "container_action":
            if args["action"] == "kill":
                return {"result": {"success": False, "error": "kill gl94: Cannot kill container: conflict", "action": "kill"}}
            return {"result": {"success": True, "action": args["action"], "container_id": args["container_id"], "before": "running",
                               "after": {"pause": "paused", "stop": "exited", "restart": "running"}.get(args["action"], "running"),
                               "changed": True, "note": None}}
        if command == "container_kill_process":
            return {"result": {"success": True, "matched": 1, "container_id": args["container_id"], "refused": [], "failed": [],
                               "killed": [{"pid": args["pid"], "name": "sleep", "path": "/bin/sleep", "signal": "SIGTERM", "child": False}]}}
        if command == "container_list":
            return {"result": {"success": True, "collected_at": datetime.now(timezone.utc).isoformat(), "runtimes": [], "absent": {},
                               "containers": [rec(WEB, "web"), rec(PRIV, "priv", privileged=True), rec(API, "api", ips=["172.17.0.2"]),
                                              rec(CLI, "client", ips=["172.17.0.3"])], "k8s": None, "agent_container": None}}
        return {"result": {"success": False, "error": f"unsupported command {command!r}"}}
    return req


def test_containers_end_to_end(monkeypatch):
    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session, push_data_to_db
        from sqlalchemy import select
        from models.agent_model import Agents
        from models.container_model import ContainerEvents, Containers
        from models.security_alert_model import SecurityAlerts
        from models.audit_log_model import AuditLogs
        from models.response_model import ResponseActions
        import utils.mqtt_utils as mq
        import detections.engine as eng
        await create_db_and_tables()
        await _cleanup()
        eng._RULES["at"] = 0
        now = datetime.now(timezone.utc)
        async with get_async_session() as db:
            for n in (HOST, NODE, OTHER):
                db.add(Agents(agent_name=n, host_name=n.upper(), main_ip="10.77.2.10" if n == HOST else "10.77.2.11", all_ips=[],
                              os="Linux", status="active", is_active=True, agent_version="9.4.0", last_seen_at=now,
                              k8s_cluster=CLUSTER if n == NODE else None, k8s_node="worker-1" if n == NODE else None))
            await db.commit()
        meta = {"agent_name": HOST, "main_ip": "10.77.2.10"}
        kmeta = {"agent_name": NODE, "main_ip": "10.77.2.11", "k8s_cluster": CLUSTER, "k8s_node": "worker-1"}
        # ── inventory 1 ───────────────────────────────────────────────
        t0 = now - timedelta(minutes=10)
        await push_data_to_db({"meta_data": meta, "event_data": [inv([
            rec(WEB, "web"), rec(PRIV, "priv", privileged=True), rec(API, "api", ips=["172.17.0.2"]), rec(CLI, "client", ips=["172.17.0.3"]),
            rec(OOM, "oom", state="exited", oom=True, exit_code=137)], t0)]})
        kk = {"namespace": "shop", "pod": "app-7d9c-x2", "container": "app", "pod_uid": "0f6a3d2e-1b2c-4d5e-8f90-1234567890ab",
              "owner_kind": "Deployment", "owner_name": "app", "pod_ip": "10.244.1.7"}
        await push_data_to_db({"meta_data": kmeta, "event_data": [inv([rec(POD1, "app", restarts=2, k8s=kk, runtime="containerd", ips=["10.244.1.7"])], t0,
                                                                       k8s={"in_cluster": True, "cluster": CLUSTER, "node": "worker-1",
                                                                            "node_info": {"kubelet_version": "v1.31.1", "ready": True}})]})
        # ── inventory 2: web restarted 3 times, oom container same OOM (no new alert), priv unchanged ──
        t1 = now - timedelta(minutes=5)
        await push_data_to_db({"meta_data": meta, "event_data": [inv([
            rec(WEB, "web", restarts=3), rec(PRIV, "priv", privileged=True), rec(API, "api", ips=["172.17.0.2"]), rec(CLI, "client", ips=["172.17.0.3"]),
            rec(OOM, "oom", state="exited", oom=True, exit_code=137)], t1)]})
        # Kubernetes restart = a NEW container id of the same pod container (restart count 2 -> 5)
        await push_data_to_db({"meta_data": kmeta, "event_data": [inv([
            rec(POD1, "app", state="exited", restarts=2, k8s=kk, runtime="containerd", exit_code=1),
            rec(POD2, "app", restarts=5, k8s=kk, runtime="containerd", ips=["10.244.1.7"])], t1, k8s={"in_cluster": True, "cluster": CLUSTER, "node": "worker-1"})]})
        # ── stats + attributed flows ─────────────────────────────────
        await push_data_to_db({"meta_data": meta, "event_data": [
            {"category": "container_stats", "action": "sample", "outcome": "success", "severity": "info", "collector": "containers",
             "timestamp": (now - timedelta(minutes=2)).isoformat(), "stats": [
                 {"id": WEB, "cpu": 12.5, "mem": 25000000, "lim": 268435456, "rx": 1000, "tx": 2000, "rxr": 10.0, "txr": 20.0, "pids": 3}]},
            net(HOST, CLI, "client", "outbound", "172.17.0.3", 43332, "172.17.0.2", 8080, now - timedelta(minutes=3)),
            net(HOST, API, "api", "inbound", "172.17.0.2", 8080, "172.17.0.3", 43332, now - timedelta(minutes=3)),     # same connection, other end
            net(HOST, API, "api", "outbound", "172.17.0.2", 51000, "52.95.110.9", 443, now - timedelta(minutes=3)),
            net(HOST, API, "api", "inbound", "172.17.0.2", 8080, "0.0.0.0", 0, now - timedelta(minutes=3), action="listen", status="LISTEN"),
            {"category": "process", "action": "start", "outcome": "success", "severity": "info", "collector": "process_monitor", "process_pid": 4321,
             "process_name": "nginx", "process_executable": "/usr/sbin/nginx", "container_id": WEB, "container_name": "web",
             "timestamp": (now - timedelta(minutes=4)).isoformat()},
        ]})
        async with get_async_session() as db:
            rows = {c.container_id: c for c in (await db.execute(select(Containers).where(Containers.agent_name.in_([HOST, NODE])))).scalars().all()}
            assert rows[WEB].restart_count == 3 and rows[WEB].cpu_percent == 12.5 and rows[WEB].mem_bytes == 25000000
            assert rows[POD2].k8s_cluster == CLUSTER and rows[POD2].k8s_namespace == "shop" and rows[POD2].k8s_pod == "app-7d9c-x2"
            evs = [(e.container_id, e.kind) for e in (await db.execute(select(ContainerEvents).where(ContainerEvents.agent_name.in_([HOST, NODE])))).scalars().all()]
            assert (WEB, "restarted") in evs and (PRIV, "privileged") in evs and (OOM, "oom") in evs and (POD2, "restarted") in evs
            assert evs.count((OOM, "oom")) == 1                      # the same OOM in the next snapshot is not a new event
            al = {(a.rule_id, a.entity) for a in (await db.execute(select(SecurityAlerts).where(SecurityAlerts.agent_name.in_([HOST, NODE])))).scalars().all()}
            assert ("CONTAINER-RESTART-LOOP", "web") in al and ("CONTAINER-PRIVILEGED-NEW", "priv") in al and ("CONTAINER-OOM", "oom") in al
            assert ("CONTAINER-RESTART-LOOP", "shop/app-7d9c-x2/app") in al
            ne = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "CONTAINER-OOM", SecurityAlerts.agent_name == HOST))).scalars().all()
            assert len(ne) == 1
        # ── inventory 3: client is gone ──────────────────────────────
        await push_data_to_db({"meta_data": meta, "event_data": [inv([
            rec(WEB, "web", restarts=3), rec(PRIV, "priv", privileged=True), rec(API, "api", ips=["172.17.0.2"]),
            rec(OOM, "oom", state="exited", oom=True, exit_code=137)], now - timedelta(minutes=1))]})
        # an older snapshot replayed from the agent's retry cache changes nothing
        await push_data_to_db({"meta_data": meta, "event_data": [inv([rec(WEB, "web", state="exited")], now - timedelta(hours=1))]})

        calls = []
        monkeypatch.setattr(mq, "mqtt_request", fake_mqtt(calls, offline=(OTHER,)))
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1", timeout=60)
        sup = H()
        try:
            # ── list + filters + the k8s contract ──────────────────────
            r = await c.get("/containers", params={"agent": HOST}, headers=sup)
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            names = {x["name"]: x for x in d["containers"]}
            assert set(names) == {"web", "priv", "api", "oom"} and names["web"]["state"] == "running"   # the replay did not stop it
            assert names["priv"]["privileged"] and d["summary"]["by_runtime"] == {"docker": 4} and HOST in d["options"]["agents"]
            r = await c.get("/containers", params={"agent": HOST, "state": "gone"}, headers=sup)
            assert [x["name"] for x in r.json()["data"]["containers"]] == ["client"]
            r = await c.get("/containers", params={"k8s_cluster": CLUSTER, "namespace": "shop", "pod": "app-7d9c-x2"}, headers=sup)
            ks = r.json()["data"]["containers"]
            assert {x["container_id"] for x in ks} == {POD1, POD2} and all(x["k8s"]["owner_name"] == "app" for x in ks)
            assert (await c.get("/containers", params={"q": "nginx", "runtime": "containerd", "agent": NODE}, headers=sup)).json()["data"]["total"] == 2
            r = await c.get("/containers/hosts", headers=sup)
            hosts = {h["agent_name"]: h for h in r.json()["data"]["hosts"]}
            assert hosts[HOST]["runtimes"][0]["version"] == "24.0.9" and hosts[NODE]["k8s_cluster"] == CLUSTER and not hosts[HOST]["stale"]
            # ── drill-down ─────────────────────────────────────────────
            r = await c.get(f"/containers/agent/{HOST}/{WEB[:12]}", headers=sup)
            assert r.status_code == 200, r.text
            dd = r.json()["data"]
            assert dd["container"]["container_id"] == WEB and dd["stats"][0]["cpu"] == 12.5
            assert {e["kind"] for e in dd["events"]} >= {"seen", "restarted"} and dd["alerts"][0]["rule_id"] == "CONTAINER-RESTART-LOOP"
            assert dd["process_history"][0]["process_name"] == "nginx"
            assert (await c.get(f"/containers/agent/{HOST}/{'f' * 12}", headers=sup)).status_code == 404
            r = await c.get(f"/containers/agent/{HOST}/{API}/network", headers=sup)
            nd = r.json()["data"]
            assert nd["listening"][0]["port"] == 8080 and "172.17.0.2" in nd["own_ips"]
            peers = {(g["direction"], g["peer_ip"]): g for g in nd["connections"]}
            assert peers[("inbound", "172.17.0.3")]["peer"]["kind"] == "container" and peers[("inbound", "172.17.0.3")]["port"] == 8080
            assert peers[("outbound", "52.95.110.9")]["external"] is True
            r = await c.get("/containers/flow-map", params={"agent": HOST, "window": 30}, headers=sup)
            fm = r.json()["data"]
            e = [x for x in fm["edges"] if x["source"] == f"ctr:{HOST}/{CLI}" and x["target"] == f"ctr:{HOST}/{API}"]
            assert e and e[0]["connections"] == 1 and e[0]["ports"] == [8080]             # both ends seen, counted once
            assert any(x["target"] == "ip:52.95.110.9" for x in fm["edges"])
            old = (now - timedelta(hours=3)).isoformat()
            assert (await c.get("/containers/flow-map", params={"at": old, "window": 5}, headers=sup)).json()["data"]["edges"] == []
            assert (await c.get("/containers/flow-map", params={"at": "yesterday"}, headers=sup)).status_code == 400
            # ── live: processes / logs / inspect ───────────────────────
            r = await c.get(f"/containers/agent/{HOST}/{WEB}/processes", headers=sup)
            assert r.json()["data"]["processes"][0]["pid"] == 4321 and calls[-1][1:] == ("container_processes", {"container_id": WEB})
            r = await c.get(f"/containers/agent/{HOST}/{WEB}/logs", params={"tail": 50, "q": "timed"}, headers=sup)
            assert r.json()["data"]["lines"][1]["stream"] == "stderr" and calls[-1][2]["tail"] == 50 and calls[-1][2]["q"] == "timed"
            r = await c.get(f"/containers/agent/{HOST}/{WEB}/logs", params={"format": "text"}, headers=sup)
            assert r.status_code == 200 and "attachment" in r.headers["content-disposition"] and "upstream timed out" in r.text
            assert (await c.get(f"/containers/agent/{HOST}/{WEB}/logs", params={"tail": 9000}, headers=sup)).status_code == 422
            r = await c.get(f"/containers/agent/{HOST}/{WEB}/inspect", headers=sup)
            assert r.json()["data"]["inspect"]["env_names"] == ["DB_PASSWORD", "PATH"]
            # ── actions: roles, unsupported, failure, audit ────────────
            body = {"action": "pause", "reason": "investigating"}
            assert (await c.post(f"/containers/agent/{HOST}/{WEB}/action", json=body, headers=H("view_only"))).status_code == 403
            r = await c.post(f"/containers/agent/{HOST}/{WEB}/action", json=body, headers=H("analyst"))
            assert r.status_code == 200 and r.json()["data"]["after"] == "paused", r.text
            assert (await c.post(f"/containers/agent/{HOST}/{WEB}/action", json={"action": "remove"}, headers=sup)).status_code == 400
            r = await c.post(f"/containers/agent/{HOST}/{WEB}/action", json={"action": "kill"}, headers=sup)
            assert r.json()["data"]["ok"] is False and "conflict" in r.json()["message"]
            # ── kill a process in the container ────────────────────────
            assert (await c.post(f"/containers/agent/{HOST}/{WEB}/kill-process", json={"pid": 4400}, headers=H("operator"))).status_code == 403
            r = await c.post(f"/containers/agent/{HOST}/{WEB}/kill-process", json={"pid": 4400, "create_time": 1.5, "reason": "e2e"}, headers=H("analyst"))
            assert r.status_code == 200 and r.json()["data"]["action"]["result"] == "ok", r.text
            assert calls[-1][1] == "container_kill_process" and calls[-1][2]["container_id"] == WEB
            # ── refresh stores the agent's answer (client back) ────────
            r = await c.post(f"/containers/agent/{HOST}/refresh", headers=H("analyst"))
            assert r.json()["data"]["count"] == 4
            r = await c.post(f"/containers/agent/{OTHER}/refresh", headers=sup)
            assert r.json()["data"]["ok"] is False and "did not answer" in r.json()["data"]["error"]
            async with get_async_session() as db:
                acts = [a.action for a in (await db.execute(select(AuditLogs).where(AuditLogs.target_id.like(f"{TAG}%")))).scalars().all()]
                assert {"containers.logs", "containers.action", "containers.kill_process", "containers.refresh"} <= set(acts)
                ev = (await db.execute(select(ContainerEvents).where(ContainerEvents.agent_name == HOST, ContainerEvents.container_id == WEB, ContainerEvents.kind == "action"))).scalars().all()
                assert {x.detail.get("action") for x in ev} == {"pause", "kill", "kill_process"}
                ra = (await db.execute(select(ResponseActions).where(ResponseActions.agent_name == HOST))).scalars().all()
                assert ra and ra[0].kind == "kill" and ra[0].target["container_id"] == WEB
                gone = (await db.execute(select(Containers).where(Containers.agent_name == HOST, Containers.container_id == CLI))).scalars().first()
                assert gone.gone_at is None                                     # the refresh saw it again
        finally:
            await c.aclose()
            await _cleanup()
    asyncio.run(go())


def test_daemonset_yaml_and_node_enrollment(monkeypatch):
    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import select
        from models.agent_model import Agents
        from models.container_model import K8sNodeEnrollments
        from utils import mqtt_dynsec

        async def prov(name, password=None):
            return {"mqtt_user": name, "mqtt_pass": "pw-" + name}
        monkeypatch.setattr(mqtt_dynsec, "provision_agent", prov)
        await create_db_and_tables()
        await _cleanup()
        async with get_async_session() as db:
            db.add(Agents(agent_name=f"{CLUSTER}-n1", host_name="laptop", status="active", is_active=True))   # a normal machine
            await db.commit()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1", timeout=60)
        sup = H()
        try:
            p = {"cluster": CLUSTER, "server": "siem.example.com", "image": "ocir.example.com/acme/guardlynx-node-agent:9.4.0"}
            assert (await c.get("/containers/k8s/daemonset.yaml", params=p, headers=H("analyst"))).status_code == 403
            assert (await c.get("/containers/k8s/daemonset.yaml", params={**p, "cluster": "Bad_Name"}, headers=sup)).status_code == 422
            assert (await c.get("/containers/k8s/daemonset.yaml", params={**p, "image": "bad image;rm"}, headers=sup)).status_code == 422
            r = await c.get("/containers/k8s/daemonset.yaml", params=p, headers=sup)
            assert r.status_code == 200 and r.headers["content-type"].startswith("application/yaml")
            assert all(ord(ch) < 128 for ch in r.text)
            docs = [x for x in yaml.safe_load_all(r.text) if x]
            kinds = [x["kind"] for x in docs]
            assert kinds == ["Namespace", "ServiceAccount", "ClusterRole", "ClusterRoleBinding", "Secret", "DaemonSet"]
            role = docs[2]
            assert {v for rule in role["rules"] for v in rule["verbs"]} == {"get", "list"}          # read-only
            assert {res for rule in role["rules"] for res in rule["resources"]} == {"nodes", "pods"}
            sec = docs[4]["stringData"]
            token = sec["GUARDLYNX_ENROLL_TOKEN"]
            assert token.startswith("glk8s_") and sec["GUARDLYNX_SERVER_URL"] == "http://siem.example.com"
            ds = docs[5]
            spec = ds["spec"]["template"]["spec"]
            ctr = spec["containers"][0]
            assert spec["hostPID"] and spec["hostNetwork"] and spec["dnsPolicy"] == "ClusterFirstWithHostNet"
            assert spec["tolerations"] == [{"operator": "Exists"}] and spec["serviceAccountName"] == "guardlynx-node-agent"
            assert ds["spec"]["selector"]["matchLabels"].items() <= ds["spec"]["template"]["metadata"]["labels"].items()
            assert ctr["image"] == p["image"] and ctr["securityContext"]["capabilities"]["add"] == ["SYS_PTRACE", "DAC_READ_SEARCH", "KILL"]
            assert ctr["securityContext"]["capabilities"]["drop"] == ["ALL"] and ctr["securityContext"]["privileged"] is False
            env = {e["name"]: e for e in ctr["env"]}
            assert env["NODE_NAME"]["valueFrom"]["fieldRef"]["fieldPath"] == "spec.nodeName" and env["GUARDLYNX_K8S_CLUSTER"]["value"] == CLUSTER
            assert env["CONTAINER_RUNTIME_ENDPOINT"]["value"] == "unix:///run/containerd/containerd.sock"
            mounts = {m["name"]: m for m in ctr["volumeMounts"]}
            assert all(mounts[n]["readOnly"] for n in ("host-proc", "host-cgroup", "pod-logs", "container-logs", "runtime-socket"))
            vols = {v["name"]: v for v in spec["volumes"]}
            assert vols["host-proc"]["hostPath"]["path"] == "/proc" and vols["runtime-socket"]["hostPath"]["type"] == "Socket"
            # v9.4.1: every render carries a NEW token (never stored, never shown again); the earlier one stays valid
            r = await c.get("/containers/k8s/daemonset.yaml", params={**p, "format": "json", "runtime": "cri-o", "privileged": True}, headers=sup)
            jd = r.json()["data"]
            assert jd["created"] is False and token not in jd["yaml"] and "unix:///run/crio/crio.sock" in jd["yaml"] and "privileged: true" in jd["yaml"]
            assert jd["apply"]["shell"].startswith("Linux - bash") and "cannot be shown again" in r.json()["message"]
            token2 = [x for x in yaml.safe_load_all(jd["yaml"]) if x][4]["stringData"]["GUARDLYNX_ENROLL_TOKEN"]
            assert token2.startswith("glk8s_") and token2 != token
            # enrollment
            body = {"token": token, "cluster": CLUSTER, "node": "worker-2"}
            r = await c.post("/containers/k8s/enroll", params={"format": "env"}, json=body)
            assert r.status_code == 200 and f"AGENT_NAME={CLUSTER}-worker-2" in r.text and "MQTT_PASS=pw-" in r.text
            assert f"GUARDLYNX_K8S_CLUSTER={CLUSTER}" in r.text
            r = await c.post("/containers/k8s/enroll", json=body)                     # pod restart: enrolls again
            assert r.status_code == 200 and r.json()["data"]["agent_name"] == f"{CLUSTER}-worker-2"
            assert (await c.post("/containers/k8s/enroll", json={**body, "cluster": f"{TAG}other"})).status_code in (401, 422)
            assert (await c.post("/containers/k8s/enroll", json={**body, "token": "glk8s_" + "x" * 40})).status_code == 401
            assert (await c.post("/containers/k8s/enroll", json={**body, "node": "../etc"})).status_code == 422
            r = await c.post("/containers/k8s/enroll", json={**body, "node": "n1"})
            assert r.status_code == 409                                                # a normal machine's name is never taken over
            async with get_async_session() as db:
                a = (await db.execute(select(Agents).where(Agents.agent_name == f"{CLUSTER}-worker-2"))).scalars().first()
                assert a.k8s_cluster == CLUSTER and a.k8s_node == "worker-2"
                e = (await db.execute(select(K8sNodeEnrollments).where(K8sNodeEnrollments.cluster == CLUSTER))).scalars().first()
                assert e.uses == 2 and "worker-2" in e.nodes and e.token_hash != token and e.token_enc is None
                assert len(e.token_hashes) == 2 and token not in str(e.token_hashes) and token2 not in str(e.token_hashes)
            r = await c.post("/containers/k8s/enroll", json={**body, "token": token2})    # the newer token works too
            assert r.status_code == 200
            r = await c.get("/containers/k8s/clusters", headers=sup)
            cl = {x["cluster"]: x for x in r.json()["data"]["clusters"]}
            assert cl[CLUSTER]["token"]["nodes_enrolled"] == 1 and cl[CLUSTER]["token"]["valid_tokens"] == 2
            assert token not in r.text and token2 not in r.text
            # rotate -> the old token stops working; revoke -> nothing enrolls
            assert (await c.post(f"/containers/k8s/clusters/{CLUSTER}/rotate", headers=H("analyst"))).status_code == 403
            assert (await c.post(f"/containers/k8s/clusters/{CLUSTER}/rotate", headers=sup)).status_code == 200
            assert (await c.post("/containers/k8s/enroll", json=body)).status_code == 401
            assert (await c.post("/containers/k8s/enroll", json={**body, "token": token2})).status_code == 401
            r = await c.get("/containers/k8s/daemonset.yaml", params={**p, "format": "json"}, headers=sup)
            new = [x for x in yaml.safe_load_all(r.json()["data"]["yaml"]) if x][4]["stringData"]["GUARDLYNX_ENROLL_TOKEN"]
            assert new != token and (await c.post("/containers/k8s/enroll", json={**body, "token": new})).status_code == 200
            assert (await c.post(f"/containers/k8s/clusters/{CLUSTER}/revoke", headers=sup)).status_code == 200
            assert (await c.post("/containers/k8s/enroll", json={**body, "token": new})).status_code == 401
        finally:
            await c.aclose()
            await _cleanup()
    asyncio.run(go())


def test_rbac_scope_and_module(monkeypatch):
    async def go():
        from main import app
        from auth import rbac
        from db.db import create_db_and_tables, get_async_session, push_data_to_db
        from models.agent_model import Agents
        from models.user_model import Users
        from models.rbac_model import Roles, UserScopes
        from sqlalchemy import select
        from auth.crypto import hash_password
        assert any(m["id"] == "containers" and m["agent_data"] for m in rbac.MODULES)
        assert rbac.module_for("/containers")[1] == ("containers", "xdr-desktops")
        assert rbac.module_for(f"/containers/agent/{HOST}/{WEB}/logs")[1] == ("containers", "xdr-desktops")
        assert rbac.level_for("GET", "/containers/k8s/daemonset.yaml") == "write"
        assert rbac.is_covered("/containers") and rbac.is_covered(f"/containers/agent/{HOST}/{WEB}")
        for r in rbac.BUILTIN_ROLES:
            assert "containers" in r["permissions"]
        await create_db_and_tables()
        await _cleanup()
        now = datetime.now(timezone.utc)
        async with get_async_session() as db:
            for n in (HOST, OTHER):
                db.add(Agents(agent_name=n, host_name=n, status="active", is_active=True, last_seen_at=now))
            await db.flush()
            mine = (await db.execute(select(Agents.id).where(Agents.agent_name == HOST))).scalar()
            u = Users(name="scoped", email=f"scoped-{TAG}@ctr.test", password=hash_password("x-Strong-pass-2026!"), role="analyst")
            db.add(u)
            await db.flush()
            role = (await db.execute(select(Roles).where(Roles.builtin_key == "analyst"))).scalars().first()
            db.add(UserScopes(user_id=u.id, role_id=role.id if role else None, scope_kind="agents", scope_ids=[mine]))
            await db.commit()
            uid = u.id
        rbac.invalidate()
        for agent, cid in ((HOST, WEB), (OTHER, PRIV)):
            await push_data_to_db({"meta_data": {"agent_name": agent}, "event_data": [inv([rec(cid, f"c-{agent}")], now)]})
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1", timeout=60)
        h = H("analyst", uid=uid, email=f"scoped-{TAG}@ctr.test")
        try:
            r = await c.get("/containers", headers=h)
            assert r.status_code == 200, r.text
            assert {x["agent_name"] for x in r.json()["data"]["containers"]} == {HOST}
            assert {x["agent_name"] for x in (await c.get("/containers/hosts", headers=h)).json()["data"]["hosts"]} == {HOST}
            assert (await c.get(f"/containers/agent/{OTHER}/{PRIV}", headers=h)).status_code == 403
            assert (await c.get(f"/containers/agent/{HOST}/{WEB}", headers=h)).status_code == 200
            assert (await c.get("/containers", params={"agent": OTHER}, headers=h)).status_code == 403
            assert (await c.get("/containers/k8s/daemonset.yaml", params={"cluster": f"{TAG}x"}, headers=h)).status_code == 403
        finally:
            await c.aclose()
            await _cleanup()
    asyncio.run(go())


def test_daemonset_render_unit():
    from containers import daemonset as DS
    txt = DS.render(cluster="prod", server_url="https://siem.example.com", token="glk8s_abc", runtime="docker")
    docs = [x for x in yaml.safe_load_all(txt) if x]
    env = {e["name"]: e.get("value") for e in docs[5]["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert env["DOCKER_HOST"] == "unix:///var/run/docker.sock" and "CONTAINER_RUNTIME_ENDPOINT" not in env
    assert "placeholder" in txt.splitlines()[1] and DS.DEFAULT_IMAGE in txt
    assert DS.node_agent_name("prod", "ip-10-0-1-5.eu-west-1.compute.internal") == "prod-ip-10-0-1-5.eu-west-1.compute.internal"
    with pytest.raises(ValueError):
        DS.node_agent_name("prod", "Node_1")
    with pytest.raises(ValueError):
        DS.render(cluster="prod", server_url="x", token="t", runtime="rkt")
