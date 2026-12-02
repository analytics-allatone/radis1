"""v9.4 Kubernetes end to end against PostgreSQL (WAF_IT_DB=1) and the fake API server (tests/fake_k8s.py):

    cd src && set -a && . ../../k8s.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_k8s_api.py -q

* API mode with a service-account token: add (admin only, validation, secrets never returned / stored in clear),
  Test (SelfSubjectAccessReview per permission, rules review, metrics discovery), Sync (inventory with paging,
  per-kind 403 as a note, inventory diff by resourceVersion, deleted objects), events (list, watch from rv, 410 →
  relist without duplicates), metrics.k8s.io absent → present, the read endpoints (overview, nodes, workloads, pods with
  filters, pod drill-down, logs with search / download / previous, YAML redacted, series, services, events,
  security, service map from node-agent flows), the dashboards k8s source
* rules K8S-* fire once per window; K8S-API-UNREACHABLE after the API stops answering
* actions: RBAC (viewer 403 by the guard), confirm by name, operator role missing → 403 + audited failure, then
  delete pod / scale / rollout restart / cordon with the right patch types, audited
* agent mode and kubeconfig: node agents named <cluster>-<node>, the containers contract table, kubeconfig contexts,
  exec plugin refused, blank secret keeps the stored one
No real cluster is reached.
"""
import asyncio
import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")

from tests import fake_k8s as F  # noqa: E402


class Env:
    def __init__(self):
        from auth.jwt_auth import create_access_token
        self.tag = uuid.uuid4().hex[:6]
        self.email = f"k8s-it-{self.tag}@bank.in"
        mk = lambda i, role, who: {"Authorization": f"Bearer {create_access_token({'id': i, 'email': f'{who}-{self.email}', 'role': role})}"}  # noqa: E731
        self.H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': self.email, 'role': 'super_admin'})}"}
        self.HA = mk(990001, "analyst", "analyst")
        self.HV = mk(990002, "view_only", "viewer")
        self.names: list[str] = []

    def client(self):
        from main import app
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("10.20.30.40", 5555)), base_url="http://test/api/v1", timeout=60)

    async def cleanup(self):
        from sqlalchemy import delete, select
        from db.db import get_async_session
        from models.k8s_model import K8sClusters, K8sObjects, K8sEvents, K8sMetrics
        from models.audit_log_model import AuditLogs
        from models.security_alert_model import SecurityAlerts
        from models.agent_model import Agents
        from models.event_model import NetworkEvents
        async with get_async_session() as db:
            ids = [c.id for c in (await db.execute(select(K8sClusters).where(K8sClusters.name.like(f"it-{self.tag}%")))).scalars().all()]
            for m in (K8sObjects, K8sEvents, K8sMetrics):
                await db.execute(delete(m).where(m.cluster_id.in_(ids or [-1])))
            await db.execute(delete(K8sClusters).where(K8sClusters.name.like(f"it-{self.tag}%")))
            await db.execute(delete(SecurityAlerts).where(SecurityAlerts.agent_name.like(f"k8s:it-{self.tag}%")))
            await db.execute(delete(AuditLogs).where(AuditLogs.actor_email.like(f"%{self.email}")))
            await db.execute(delete(Agents).where(Agents.agent_name.like(f"it-{self.tag}%")))
            await db.execute(delete(NetworkEvents).where(NetworkEvents.agent_name.like(f"it-{self.tag}%")))
            await db.commit()


def _run(env, body):
    from db.db import create_db_and_tables, async_engine
    from k8s import collector as CO

    async def go():
        await create_db_and_tables()
        try:
            await body()
        finally:
            await env.cleanup()
            await async_engine.dispose()
    try:
        asyncio.run(go())
    finally:
        CO.TRANSPORT.clear()


async def _sweep():
    from db.db import get_async_session
    from detections.engine import load_rules, raise_alert
    from detections.k8s_checks import check_k8s
    async with get_async_session() as db:
        rules = await load_rules(db, force=True)
        n = await check_k8s(db, rules, raise_alert)
        await db.commit()
        return n


async def _alerts(env):
    from sqlalchemy import select
    from db.db import get_async_session
    from models.security_alert_model import SecurityAlerts
    async with get_async_session() as db:
        rows = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.agent_name.like(f"k8s:it-{env.tag}%")))).scalars().all()
        return sorted((a.rule_id, a.entity) for a in rows)


async def _audit(env, action):
    from sqlalchemy import select
    from db.db import get_async_session
    from models.audit_log_model import AuditLogs
    async with get_async_session() as db:
        return [(a.outcome, a.target_id, a.detail) for a in (await db.execute(select(AuditLogs).where(AuditLogs.action == action, AuditLogs.actor_email.like(f"%{env.email}"))
                                                                               .order_by(AuditLogs.id))).scalars().all()]


async def _state(cid, **patch):
    from db.db import get_async_session
    from models.k8s_model import K8sClusters
    async with get_async_session() as db:
        c = await db.get(K8sClusters, cid)
        for k, v in patch.items():
            if k == "state":
                c.state = {**(c.state or {}), **v}
            else:
                setattr(c, k, v)
        await db.commit()


def test_api_mode_end_to_end():
    from k8s import collector as CO
    env = Env()
    f = F.shop_cluster(F.FakeK8s())
    f.page_limit_override = 2                        # every list is paged with continue
    CO.TRANSPORT["k8s"] = f.transport()
    name = f"it-{env.tag}"

    async def body():
        from sqlalchemy import select, func
        from db.db import get_async_session
        from models.k8s_model import K8sClusters, K8sObjects, K8sEvents, K8sMetrics
        async with env.client() as c:
            new = {"name": name, "mode": "api", "auth_kind": "token", "api_server": "https://k8s.example.internal:6443", "token": F.TOKEN, "namespaces": []}
            r = await c.post("/k8s/clusters", json=new, headers=env.HV)
            assert r.status_code == 403 and "Read-only" in r.json()["detail"]
            r = await c.post("/k8s/clusters", json=new, headers=env.HA)
            assert r.status_code == 403 and "only an admin" in r.json()["detail"]
            r = await c.post("/k8s/clusters", json={**new, "api_server": "http://10.0.0.1:8080"}, headers=env.H)
            assert r.status_code == 400 and "https://" in r.json()["detail"]
            r = await c.post("/k8s/clusters", json={**new, "token": None}, headers=env.H)
            assert r.status_code == 400 and "bearer token" in r.json()["detail"]
            r = await c.post("/k8s/clusters", json={**new, "ca_pem": "not a pem"}, headers=env.H)
            assert r.status_code == 400 and "PEM" in r.json()["detail"]
            r = await c.post("/k8s/clusters", json={**new, "name": "Bad_Name"}, headers=env.H)
            assert r.status_code == 422
            r = await c.post("/k8s/clusters", json=new, headers=env.H)
            assert r.status_code == 201, r.text
            cl = r.json()["data"]
            cid = cl["id"]
            env.names.append(name)
            assert F.TOKEN not in r.text and cl["credential_hint"] == f"service-account token …{F.TOKEN[-4:]}" and cl["verify_tls"] is True
            assert (await c.post("/k8s/clusters", json=new, headers=env.H)).status_code == 409
            async with get_async_session() as db:
                row = await db.get(K8sClusters, cid)
                assert F.TOKEN not in (row.credentials_enc or "") and row.credentials_enc
            r = await c.get("/k8s/clusters", headers=env.HV)
            assert r.status_code == 200 and F.TOKEN not in r.text and "credentials_enc" not in r.text

            # Test
            r = await c.post(f"/k8s/clusters/{cid}/test", headers=env.H)
            d = r.json()["data"]
            assert d["ok"] and d["version"] == "v1.31.4" and d["last_test_detail"]["read_allowed"] == d["last_test_detail"]["read_total"]
            checks = {x["label"]: x for x in d["last_test_detail"]["checks"]}
            assert checks["read pod logs"]["allowed"] and checks["read pod logs"]["resource"] == "pods/log"
            assert checks["list secrets (should be DENIED for a read-only account)"]["allowed"] is False
            assert d["last_test_detail"]["operator_allowed"] == [] and d["last_test_detail"]["secrets_readable"] is False
            assert d["last_test_detail"]["rules"]["incomplete"] is False and d["last_test_detail"]["metrics_api"] is None

            # Sync: inventory (paged), events (list), metrics absent
            r = await c.post(f"/k8s/clusters/{cid}/sync", headers=env.H)
            d = r.json()["data"]
            assert d["result"]["ok"], d
            s = d["result"]["summary"]
            assert s["created"] == s["objects"] and s["events"] == 2 and any("metrics-server" in n for n in s["notes"])
            assert d["stats"]["nodes"] == 2 and d["stats"]["nodes_ready"] == 1 and d["stats"]["pods"]["Running"] == 6 and d["stats"]["crashloop"] == 1
            assert d["metrics_absent"] is True
            assert sum(1 for m, p in f.calls if p == "/api/v1/pods") >= 3          # 6 pods, 2 per page
            # a second pass: nothing changed → nothing rewritten
            r = await c.post(f"/k8s/clusters/{cid}/sync", json={"feeds": ["inventory"]}, headers=env.H)
            s = r.json()["data"]["result"]["summary"]
            assert s["created"] == 0 and s["changed"] == 0 and s["deleted"] == 0
            # change one pod, delete another, forbid clusterrolebindings → note, kind untouched
            f.objects["Pod"][1]["metadata"]["resourceVersion"] = "2"
            f.objects["Pod"][1]["status"]["containerStatuses"][0]["restartCount"] = 2
            gone = f.objects["Pod"].pop(5)
            f.forbidden = {"clusterrolebindings"}
            r = await c.post(f"/k8s/clusters/{cid}/sync", json={"feeds": ["inventory"]}, headers=env.H)
            s = r.json()["data"]["result"]["summary"]
            assert s["changed"] == 1 and s["deleted"] == 1 and s["denied"] == ["clusterrolebindings"]
            assert any("clusterrolebindings" in n for n in s["notes"]) and r.json()["data"]["denied"] == ["clusterrolebindings"]
            async with get_async_session() as db:
                crb = (await db.execute(select(func.count()).select_from(K8sObjects).where(K8sObjects.cluster_id == cid, K8sObjects.kind == "ClusterRoleBinding",
                                                                                          K8sObjects.deleted_at.is_(None)))).scalar()
                assert crb == 2                                                     # not marked deleted on a 403
            f.forbidden = set()
            f.objects["Pod"].append(gone)
            await c.post(f"/k8s/clusters/{cid}/sync", json={"feeds": ["inventory"]}, headers=env.H)

            # events: watch from rv (new + count update), then 410 → relist without duplicates
            f.add_event(F.event("shop", "ev-1", "BackOff", "Back-off restarting failed container app", "Pod", "cart-7f9b8c6d5-zzzzz", count=6))
            f.add_event(F.event("shop", "ev-3", "OOMKilling", "Memory cgroup out of memory: Killed process 4242 (java)", "Pod", "report-0", count=1))
            r = await c.post(f"/k8s/clusters/{cid}/sync", json={"feeds": ["events"]}, headers=env.H)
            assert r.json()["data"]["result"]["summary"]["events"] == 2
            assert any(p == "/api/v1/events?watch" for _, p in f.calls)
            f.oldest_watch_rv = f.rv + 5
            r = await c.post(f"/k8s/clusters/{cid}/sync", json={"feeds": ["events"]}, headers=env.H)
            s = r.json()["data"]["result"]["summary"]
            assert s["events"] == 0 and any("410 Gone" in n for n in s["notes"])
            async with get_async_session() as db:
                n_ev = (await db.execute(select(func.count()).select_from(K8sEvents).where(K8sEvents.cluster_id == cid))).scalar()
                assert n_ev == 4                                                    # ev-1 ×5, ev-1 ×6, ev-2, ev-3

            # metrics: present now (rechecked after the cool-down)
            f.metrics = True
            f.node_metrics = [{"metadata": {"name": "worker-1"}, "timestamp": datetime.now(timezone.utc).isoformat(), "window": "30s", "usage": {"cpu": "1960m", "memory": "7612604Ki"}}]
            f.pod_metrics = [{"metadata": {"name": "web-6d4cf56db6-abcde", "namespace": "shop"}, "timestamp": datetime.now(timezone.utc).isoformat(), "window": "30s",
                              "containers": [{"name": "app", "usage": {"cpu": "153m", "memory": "301Mi"}}]}]
            await _state(cid, state={"metrics_checked_at": None})
            r = await c.post(f"/k8s/clusters/{cid}/sync", json={"feeds": ["metrics", "inventory"]}, headers=env.H)
            d = r.json()["data"]
            assert d["metrics_api"] == "metrics.k8s.io/v1beta1" and d["metrics_absent"] is False and d["result"]["summary"]["metrics"] > 0

            # reads
            r = await c.get(f"/k8s/clusters/{cid}/overview", headers=env.HV)
            o = r.json()["data"]
            assert o["nodes"] == {"total": 2, "ready": 1, "not_ready": ["worker-2"], "cordoned": []}
            assert any(p["name"] == "cart-7f9b8c6d5-zzzzz" and p["status"] == "CrashLoopBackOff" for p in o["pods"]["problems"])
            assert any(w["name"] == "cart" and w["ready"] == "0/2" for w in o["workloads"]["unhealthy"])
            assert o["top_restarts"][0]["name"] == "cart-7f9b8c6d5-zzzzz" and o["top_restarts"][0]["workload"] == "Deployment/cart"
            assert any(w["reason"] == "BackOff" for w in o["warnings"]) and any(n["namespace"] == "shop" and n.get("pods_running") == 5 for n in o["namespace_usage"])
            r = await c.get(f"/k8s/clusters/{cid}/nodes", headers=env.HV)
            nodes = {n["name"]: n for n in r.json()["data"]["nodes"]}
            assert nodes["worker-1"]["usage"]["cpu_cores"] == 1.96 and round(nodes["worker-1"]["usage"]["cpu_percent"]) == 50 and nodes["worker-1"]["pods"] == 6
            r = await c.get(f"/k8s/clusters/{cid}/workloads", headers=env.HV)
            wl = {(w["kind"], w["name"]): w for w in r.json()["data"]["items"]}
            assert wl[("Deployment", "cart")]["status"] == "unavailable" and wl[("Deployment", "cart")]["restarts"] == 7 and wl[("Deployment", "web")]["pods"] == 2
            r = await c.get(f"/k8s/clusters/{cid}/pods", params={"status": "problem"}, headers=env.HV)
            assert [p["name"] for p in r.json()["data"]["items"]] == ["cart-7f9b8c6d5-zzzzz"]
            r = await c.get(f"/k8s/clusters/{cid}/pods", params={"workload": "Deployment/web", "namespace": "shop"}, headers=env.HV)
            items = r.json()["data"]["items"]
            assert len(items) == 2 and items[0]["cpu"] == 0.153 and items[0]["workload"] == {"kind": "Deployment", "name": "web"}
            r = await c.get(f"/k8s/clusters/{cid}/pods", params={"q": "10.244.1.30"}, headers=env.HV)
            assert [p["name"] for p in r.json()["data"]["items"]] == ["report-0"]
            r = await c.get(f"/k8s/clusters/{cid}/pods/shop/web-6d4cf56db6-abcde", headers=env.HV)
            p = r.json()["data"]
            assert p["containers"][0]["usage"]["memory"] == 301 * 1024 ** 2 and p["containers"][0]["resources"]["limits"]["memory"] == 512 * 1024 ** 2
            assert p["containers_link"] == {"k8s_cluster": name, "namespace": "shop", "pod": "web-6d4cf56db6-abcde"} and p["workload"]["name"] == "web"
            assert any(e["reason"] == "Scheduled" for e in p["events"]) and "hunter2" not in r.text
            r = await c.get(f"/k8s/clusters/{cid}/pods/shop/web-6d4cf56db6-abcde/logs", params={"container": "app", "tail": 5}, headers=env.HV)
            lines = r.json()["data"]["lines"]
            assert len(lines) == 5 and lines[0]["at"].startswith("2026-11-07T09:55") and lines[0]["message"].startswith("GET /api/cart")
            r = await c.get(f"/k8s/clusters/{cid}/pods/shop/web-6d4cf56db6-abcde/logs", params={"container": "app", "tail": 100, "q": "ERROR|timeout"}, headers=env.HV)
            assert len(r.json()["data"]["lines"]) == 6
            r = await c.get(f"/k8s/clusters/{cid}/pods/shop/web-6d4cf56db6-abcde/logs", params={"container": "app", "download": 1}, headers=env.HV)
            assert r.headers["content-type"].startswith("text/plain") and "attachment" in r.headers["content-disposition"] and "db timeout" in r.text
            r = await c.get(f"/k8s/clusters/{cid}/pods/shop/web-6d4cf56db6-abcde/logs", params={"container": "app", "previous": 1}, headers=env.HV)
            assert r.status_code == 400 and "has not restarted" in r.json()["detail"]
            r = await c.get(f"/k8s/clusters/{cid}/pods/shop/cart-7f9b8c6d5-zzzzz/logs", params={"container": "app", "previous": 1, "follow": 1}, headers=env.HV)
            assert "panic" in r.json()["data"]["lines"][0]["message"]
            aud = await _audit(env, "k8s.pod.logs")
            assert len(aud) == 4 and aud[-1][0] == "failure"                          # follow polls are not audited
            r = await c.get(f"/k8s/clusters/{cid}/pods/shop/web-6d4cf56db6-abcde/yaml", headers=env.HV)
            y = r.json()["data"]
            assert y["source"] == "api" and "hunter2" not in y["yaml"] and "DB_PASSWORD" in y["yaml"] and "managedFields" not in y["yaml"]
            r = await c.get(f"/k8s/clusters/{cid}/series", params={"scope": "pod", "namespace": "shop", "name": "web-6d4cf56db6-abcde", "hours": 1}, headers=env.HV)
            assert r.json()["data"]["has_data"] and r.json()["data"]["series"]["cpu_cores"][-1] == 0.153
            r = await c.get(f"/k8s/clusters/{cid}/services", headers=env.HV)
            sv = {s["name"]: s for s in r.json()["data"]["services"]}
            assert (sv["web"]["endpoints_ready"], sv["web"]["endpoints_total"]) == (2, 2) and (sv["cart"]["endpoints_ready"], sv["cart"]["endpoints_total"]) == (0, 1)
            assert r.json()["data"]["ingresses"][0]["rules"][0]["host"] == "shop.example.com"
            r = await c.get(f"/k8s/clusters/{cid}/events", params={"type": "Warning", "hours": 24, "at": (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat()}, headers=env.HV)
            assert {e["reason"] for e in r.json()["data"]["events"]} == {"BackOff", "OOMKilling"}
            r = await c.get(f"/k8s/clusters/{cid}/security", headers=env.HV)
            sec = r.json()["data"]
            assert {"priv:shop/debug-shell", "hostpath:shop/debug-shell", "crb:vendor-admin"} <= {x["id"] for x in sec["findings"]} and sec["counts"]["high"] >= 2

            # dashboards k8s source
            r = await c.post("/dashboards/query", json={"last": "1h", "queries": [{"ref": "A", "source": "k8s", "metric": "pods_running", "agg": "max", "group_by": ["namespace"],
                                                                                    "filters": {"cluster": str(cid)}}]}, headers=env.HV)
            ser = r.json()["data"]["results"]["A"]["series"]
            assert any(s["labels"]["namespace"] == "shop" and s["points"][-1][1] == 5 for s in ser), r.text

            # service map: Ingress → Service → workload from the API, flows from the node agent on worker-1
            from models.agent_model import Agents
            from models.event_model import NetworkEvents
            now = datetime.now(timezone.utc)
            async with get_async_session() as db:
                db.add(Agents(agent_name=f"{name}-worker-1", status="active", is_active=True, last_seen_at=now, os="Linux", main_ip="10.0.0.11"))
                for i, (s_ip, d_ip, port, b) in enumerate([("10.244.1.10", "10.96.0.20", 80, 4000), ("10.244.1.20", "52.95.110.1", 443, 9000), ("10.244.1.10", "10.244.1.20", 8080, 100)]):
                    db.add(NetworkEvents(agent_name=f"{name}-worker-1", action="connection", outcome="success", severity="info", collector="network",
                                         network_src_ip=s_ip, network_src_port=40000 + i, network_dst_ip=d_ip, network_dst_port=port, network_transport="tcp",
                                         network_bytes_sent=b, network_bytes_recv=0, process_name="java", timestamp=now - timedelta(minutes=2)))
                await db.commit()
            r = await c.get(f"/k8s/clusters/{cid}/servicemap", params={"at": now.isoformat(), "window": 5}, headers=env.HV)
            m = r.json()["data"]
            pairs = {(e["source"], e["target"]): e for e in m["edges"]}
            assert pairs[("ing:shop/shop", "svc:shop/web")]["class"] == "ingress" and pairs[("svc:shop/web", "wl:shop/Deployment/web")]["class"] == "endpoints"
            assert pairs[("wl:shop/Deployment/web", "svc:shop/cart")]["bytes"] == 4000 and pairs[("wl:shop/Deployment/cart", "ext:52.95.110.1")]["class"] == "egress"
            assert m["agents"] == 1 and m["flow_count"] == 3 and sum(p["flows"] for p in m["profile"]) >= 3 and m["note"] is None
            r = await c.get(f"/k8s/clusters/{cid}/servicemap", params={"at": (now - timedelta(hours=3)).isoformat(), "window": 5}, headers=env.HV)
            assert r.json()["data"]["flow_count"] == 0 and "No flows" in r.json()["data"]["note"]
            assert r.json()["data"]["has_topology"]                                  # objects existed then (creationTimestamp)
            r = await c.get(f"/k8s/clusters/{cid}/servicemap", params={"at": "2026-11-07T08:00:00Z", "window": 5}, headers=env.HV)
            assert r.json()["data"]["has_topology"] is False and r.json()["data"]["nodes"] == []   # before the objects were created
            r = await c.get(f"/k8s/clusters/{cid}/nodes", headers=env.HV)
            assert next(n for n in r.json()["data"]["nodes"] if n["name"] == "worker-1")["agent"]["agent_name"] == f"{name}-worker-1"

        # rules: once per window
        await _sweep()
        first = await _alerts(env)
        await _sweep()
        assert await _alerts(env) == first
        rules = {r for r, _ in first}
        assert {"K8S-POD-CRASHLOOP", "K8S-NODE-NOTREADY", "K8S-DEPLOY-UNAVAILABLE", "K8S-OOMKILLED", "K8S-PRIVILEGED-POD", "K8S-HOSTPATH-MOUNT",
                "K8S-CLUSTER-ADMIN-BINDING"} <= rules, first
        assert ("K8S-POD-CRASHLOOP", "shop/cart-7f9b8c6d5-zzzzz") in first and ("K8S-NODE-NOTREADY", "worker-2") in first
        assert ("K8S-PRIVILEGED-POD", "shop/debug-shell") in first and not any(e.startswith("kube-system/") for r, e in first if r == "K8S-PRIVILEGED-POD")
        assert ("K8S-CLUSTER-ADMIN-BINDING", "vendor-admin") in first and ("K8S-OOMKILLED", "shop/report-0/app") in first
        assert "K8S-API-UNREACHABLE" not in rules
        # API down → failed sync, after the grace period K8S-API-UNREACHABLE
        f.down = True
        async with env.client() as c:
            r = await c.post(f"/k8s/clusters/{cid}/sync", headers=env.H)
            assert r.json()["data"]["result"]["ok"] is False and "unreachable" in r.json()["data"]["last_error"]
            assert r.json()["data"]["status"] == "error"
        await _state(cid, last_ok_at=datetime.now(timezone.utc) - timedelta(minutes=10))
        await _sweep()
        assert any(r == "K8S-API-UNREACHABLE" for r, _ in await _alerts(env))
        f.down = False

        # actions
        async with env.client() as c:
            act = {"action": "delete_pod", "namespace": "shop", "name": "cart-7f9b8c6d5-zzzzz", "confirm": "cart-7f9b8c6d5-zzzzz"}
            r = await c.post(f"/k8s/clusters/{cid}/actions", json=act, headers=env.HV)
            assert r.status_code == 403 and "Read-only" in r.json()["detail"]
            r = await c.post(f"/k8s/clusters/{cid}/actions", json={**act, "confirm": "other"}, headers=env.HA)
            assert r.status_code == 400 and "confirm" in r.json()["detail"]
            r = await c.post(f"/k8s/clusters/{cid}/actions", json=act, headers=env.HA)
            assert r.status_code == 403 and "guardlynx-operator" in r.json()["detail"]
            assert (await _audit(env, "k8s.action.delete_pod"))[-1][0] == "failure"
            f.operator = True
            r = await c.post(f"/k8s/clusters/{cid}/actions", json=act, headers=env.HA)
            assert r.status_code == 200 and "deleted" in r.json()["message"]
            assert f.deleted == ["/api/v1/namespaces/shop/pods/cart-7f9b8c6d5-zzzzz"]
            out, target, det = (await _audit(env, "k8s.action.delete_pod"))[-1]
            assert out == "success" and target == f"{name}/shop/Pod/cart-7f9b8c6d5-zzzzz"
            r = await c.post(f"/k8s/clusters/{cid}/actions", json={"action": "scale", "kind": "Deployment", "namespace": "shop", "name": "web", "replicas": 3, "confirm": "web"}, headers=env.H)
            assert r.status_code == 200 and "scaled to 3" in r.json()["message"]
            path, ctype, body_ = f.patches[-1]
            assert path == "/apis/apps/v1/namespaces/shop/deployments/web/scale" and ctype == "application/merge-patch+json" and body_ == {"spec": {"replicas": 3}}
            r = await c.post(f"/k8s/clusters/{cid}/actions", json={"action": "scale", "kind": "DaemonSet", "namespace": "kube-system", "name": "node-exporter", "replicas": 1,
                                                                   "confirm": "node-exporter"}, headers=env.H)
            assert r.status_code == 400
            r = await c.post(f"/k8s/clusters/{cid}/actions", json={"action": "rollout_restart", "kind": "Deployment", "namespace": "shop", "name": "web", "confirm": "web"}, headers=env.H)
            path, ctype, body_ = f.patches[-1]
            assert r.status_code == 200 and ctype == "application/strategic-merge-patch+json" and "kubectl.kubernetes.io/restartedAt" in body_["spec"]["template"]["metadata"]["annotations"]
            r = await c.post(f"/k8s/clusters/{cid}/actions", json={"action": "cordon", "name": "worker-1", "confirm": "worker-1"}, headers=env.HA)
            assert r.status_code == 200 and f.patches[-1][0] == "/api/v1/nodes/worker-1" and f.patches[-1][2] == {"spec": {"unschedulable": True}}
            assert len(await _audit(env, "k8s.action.cordon")) == 1

            # delete
            r = await c.delete(f"/k8s/clusters/{cid}", headers=env.HA)
            assert r.status_code == 403
            r = await c.delete(f"/k8s/clusters/{cid}", headers=env.H)
            assert r.status_code == 200
            async with get_async_session() as db:
                for m in (K8sObjects, K8sEvents, K8sMetrics):
                    assert (await db.execute(select(func.count()).select_from(m).where(m.cluster_id == cid))).scalar() == 0

    _run(env, body)


def test_agent_mode_and_kubeconfig():
    from k8s import collector as CO
    env = Env()
    f = F.shop_cluster(F.FakeK8s())
    name, name2 = f"it-{env.tag}", f"it-{env.tag}-kc"
    CO.TRANSPORT["k8s"] = {name2: f.transport()}

    async def body():
        from sqlalchemy import text, select
        from db.db import get_async_session
        from models.agent_model import Agents
        from models.k8s_model import K8sClusters
        async with env.client() as c:
            r = await c.post("/k8s/clusters", json={"name": name, "mode": "agent"}, headers=env.H)
            assert r.status_code == 201 and "DaemonSet" in r.json()["message"]
            cid = r.json()["data"]["id"]
            assert r.json()["data"]["status"] == "agent mode" and r.json()["data"]["api_server"] is None
            assert (await c.post(f"/k8s/clusters/{cid}/test", headers=env.H)).status_code == 409
            assert (await c.post(f"/k8s/clusters/{cid}/sync", headers=env.H)).status_code == 409
            assert (await c.get(f"/k8s/clusters/{cid}/pods/shop/x/logs", headers=env.H)).status_code == 409
            assert (await c.post(f"/k8s/clusters/{cid}/actions", json={"action": "cordon", "name": "a", "confirm": "a"}, headers=env.H)).status_code == 409
            async with get_async_session() as db:
                db.add(Agents(agent_name=f"{name}-node-a", status="active", is_active=True, last_seen_at=datetime.now(timezone.utc), os="Linux", agent_version="9.4.0"))
                db.add(Agents(agent_name=f"{name}x-node-b", status="active", is_active=True))      # another cluster's prefix: not ours
                await db.commit()
            r = await c.get("/k8s/clusters", headers=env.HV)
            st = next(x for x in r.json()["data"] if x["id"] == cid)["stats"]
            assert st["agents"] == 1 and st["agents_online"] == 1 and st["nodes"] == 1
            r = await c.get(f"/k8s/clusters/{cid}/nodes", headers=env.HV)
            assert [(n["name"], n.get("agent_only")) for n in r.json()["data"]["nodes"]] == [("node-a", True)]
            # the containers area's inventory table (contract columns); create it only if this build lacks it
            async with get_async_session() as db:
                existed = (await db.execute(text("SELECT to_regclass('public.containers')"))).scalar() is not None
            r = await c.get(f"/k8s/clusters/{cid}/agents", headers=env.HV)
            d = r.json()["data"]
            assert d["agents"][0]["node"] == "node-a" and d["daemonset_url"] == f"/api/v1/containers/k8s/daemonset.yaml?cluster={name}"
            if not existed:
                assert d["container_inventory"] is False and "not part of this build" in d["note"]
                async with get_async_session() as db:
                    await db.execute(text("CREATE TABLE containers (id serial primary key, agent_name text, runtime text, container_id text, name text, image text, state text, "
                                          "k8s_cluster text, k8s_namespace text, k8s_pod text, k8s_container text, pid int, first_seen timestamptz, last_seen timestamptz, gone_at timestamptz)"))
                    await db.commit()
            try:
                async with get_async_session() as db:
                    await db.execute(text("INSERT INTO containers (agent_name, runtime, container_id, name, image, state, k8s_cluster, k8s_namespace, k8s_pod, k8s_container, first_seen, last_seen) VALUES "
                                          "(:a, 'cri-o', 'c1', 'k8s_app_web-1', 'nginx:1.27', 'running', :c, 'shop', 'web-1', 'app', now(), now()),"
                                          "(:a, 'cri-o', 'c2', 'k8s_side_web-1', 'envoy:1.31', 'exited', :c, 'shop', 'web-1', 'sidecar', now(), now())"), {"a": f"{name}-node-a", "c": name})
                    await db.commit()
                r = await c.get(f"/k8s/clusters/{cid}/pods", headers=env.HV)
                d = r.json()["data"]
                assert d["api"] is False and [(p["name"], p["status"], len(p["containers"])) for p in d["items"]] == [("web-1", "Partly running", 2)]
                r = await c.get(f"/k8s/clusters/{cid}/pods/shop/web-1", headers=env.HV)
                assert r.json()["data"]["containers_link"] == {"k8s_cluster": name, "namespace": "shop", "pod": "web-1"} and len(r.json()["data"]["agent_containers"]) == 2
                r = await c.get(f"/k8s/clusters/{cid}/agents", headers=env.HV)
                assert r.json()["data"]["agents"][0]["containers"] == 2
            finally:
                async with get_async_session() as db:
                    if existed:
                        await db.execute(text("DELETE FROM containers WHERE k8s_cluster = :c"), {"c": name})
                    else:
                        await db.execute(text("DROP TABLE containers"))
                    await db.commit()

            # kubeconfig: contexts, exec refused, then a token context (mode both)
            kc = F.kubeconfig()
            r = await c.post("/k8s/kubeconfig/contexts", json={"kubeconfig": kc}, headers=env.HA)
            assert r.status_code == 403
            r = await c.post("/k8s/kubeconfig/contexts", json={"kubeconfig": kc}, headers=env.H)
            ctx = {x["name"]: x for x in r.json()["data"]["contexts"]}
            assert ctx["prod"]["supported"] and not ctx["dev"]["supported"] and F.TOKEN not in r.text
            new = {"name": name2, "mode": "both", "auth_kind": "kubeconfig", "kubeconfig": kc, "context": "dev"}
            r = await c.post("/k8s/clusters", json=new, headers=env.H)
            assert r.status_code == 400 and "exec / auth-provider plugin" in r.json()["detail"] and "service account" in r.json()["detail"]
            r = await c.post("/k8s/clusters", json={**new, "context": "prod"}, headers=env.H)
            assert r.status_code == 201, r.text
            d = r.json()["data"]
            cid2 = d["id"]
            assert d["kube_context"] == "prod" and d["credential_hint"].startswith("kubeconfig prod · bearer token") and F.TOKEN not in r.text and "kubeconfig\":" not in r.text
            assert d["api_server"] == "https://k8s.example.internal:6443"
            r = await c.post(f"/k8s/clusters/{cid2}/sync", json={"feeds": ["inventory"]}, headers=env.H)
            assert r.json()["data"]["result"]["ok"]
            # "<name>-kc-node-z" belongs to cluster "<name>-kc", not to "<name>" (longer cluster name wins)
            async with get_async_session() as db:
                db.add(Agents(agent_name=f"{name2}-node-z", status="active", is_active=True))
                await db.commit()
            r = await c.get(f"/k8s/clusters/{cid}/agents", headers=env.HV)
            assert [a["node"] for a in r.json()["data"]["agents"]] == ["node-a"]
            r = await c.get(f"/k8s/clusters/{cid2}/agents", headers=env.HV)
            assert [a["node"] for a in r.json()["data"]["agents"]] == ["node-z"]
            # edit without secrets keeps them; a new server resets the cursors
            r = await c.patch(f"/k8s/clusters/{cid2}", json={"namespaces": ["shop"], "enabled": True}, headers=env.H)
            assert r.status_code == 200 and r.json()["data"]["namespaces"] == ["shop"]
            r = await c.post(f"/k8s/clusters/{cid2}/sync", json={"feeds": ["inventory"]}, headers=env.H)
            assert r.json()["data"]["result"]["ok"] and any(p.startswith("/api/v1/namespaces/shop/pods") for _, p in f.calls)
            r = await c.patch(f"/k8s/clusters/{cid2}", json={"api_server": "https://k8s2.example.internal:6443"}, headers=env.H)
            assert r.status_code == 200 and r.json()["data"]["api_server"] == "https://k8s2.example.internal:6443"
            async with get_async_session() as db:
                row = await db.get(K8sClusters, cid2)
                assert row.state == {} and row.credentials_enc
            r = await c.patch(f"/k8s/clusters/{cid2}", json={"verify_tls": False}, headers=env.H)
            assert r.json()["data"]["verify_tls"] is False
            aud = await _audit(env, "k8s.cluster.update")
            assert len(aud) == 3 and F.TOKEN not in json.dumps([a[2] for a in aud])
            r = await c.get("/k8s/help", headers=env.HV)
            assert "guardlynx-readonly" in r.json()["data"]["readonly_yaml"]
            r = await c.get("/k8s/help/readonly.yaml", headers=env.HV)
            assert r.headers["content-type"].startswith("application/yaml") and "kind: ClusterRole" in r.text

    _run(env, body)
