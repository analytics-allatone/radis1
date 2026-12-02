"""Dashboards (v9.2) against PostgreSQL:

    cd src && set -a && . /home/claude/work91/cloudmon.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_dashboards.py -q

* query engine: bucketing in SQL, group by + limit (top N), p95, variables ($account), special sources, step widening
  to max_points, cache, per-ref errors; SQL mode admin-only, refuses writes / other tables / semicolons, binds :from/:to
* dashboards CRUD, validation, versions (last 10, restore), sharing + ownership, duplicate, export / import, home
* starters generated only for sources with data, once
* alert from a panel → DASHBOARD-THRESHOLD entry → the sweep raises once per window
Rows are created by the test and removed after; no real cloud is involved.
"""
import asyncio
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

IT = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")


class Env:
    def __init__(self):
        from auth.jwt_auth import create_access_token
        self.tag = uuid.uuid4().hex[:6]
        self.email = f"it-{self.tag}@bank.in"
        self.H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': self.email, 'role': 'super_admin'})}"}
        self.HA = {"Authorization": f"Bearer {create_access_token({'id': 3, 'email': 'analyst-' + self.email, 'role': 'analyst'})}"}
        self.HU = {"Authorization": f"Bearer {create_access_token({'id': 2, 'email': 'viewer-' + self.email, 'role': 'viewer'})}"}
        self.acct_id = None

    def client(self):
        from main import app
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("10.20.30.40", 5555)), base_url="http://test", timeout=60)

    async def seed(self):
        """A cloud account with metrics for two instances, capacity rows for one agent, three alerts."""
        from db.db import get_async_session
        from models.cloudmon_model import CloudMonAccounts, CloudResources
        from models.cloud_metrics_model import CloudMetrics
        from models.event_model import CapacityMonitoringEvents
        from models.security_alert_model import SecurityAlerts
        now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
        async with get_async_session() as db:
            a = CloudMonAccounts(provider="aws", name=f"it-{self.tag}-aws", config={}, regions=["ap-south-1"], enabled=True, state={})
            db.add(a)
            await db.flush()
            self.acct_id = a.id
            for rid, nm, cpu in (("i-1", f"it-{self.tag}-web", 30.0), ("i-2", f"it-{self.tag}-db", 90.0)):
                db.add(CloudResources(provider="aws", account_id=a.id, region="ap-south-1", resource_type="instance", resource_id=rid, name=nm, state="running", tags={"env": "prod"}, attributes={}))
                for k in range(60):
                    db.add(CloudMetrics(ts=now - timedelta(minutes=k), provider="aws", account_id=a.id, region="ap-south-1", resource_type="instance", resource_id=rid, resource_name=nm,
                                        metric="cpu_percent", value=cpu + (k % 3), unit="%", dims={}))
            for k in range(30):
                db.add(CapacityMonitoringEvents(agent_name=f"it-{self.tag}-agent", action="capacity", timestamp=now - timedelta(minutes=k * 2), cpu_percent=40.0 + k % 5, memory_percent=55.0,
                                                disk_percent=70.0, disk_percent_max=71.0))
            for k in range(3):
                db.add(SecurityAlerts(category="cloud", rule_id="CLOUD-CPU-HIGH", severity=3, agent_name=f"cloud:it-{self.tag}-aws", entity=f"e{k}", event_count=1, first_seen=now - timedelta(minutes=5 * k),
                                      last_seen=now, detail="x", status="new"))
            await db.commit()

    async def cleanup(self):
        from sqlalchemy import delete, select
        from db.db import get_async_session
        from models.audit_log_model import AuditLogs
        from models.cloudmon_model import CloudMonAccounts, CloudResources
        from models.cloud_metrics_model import CloudMetrics
        from models.event_model import CapacityMonitoringEvents
        from models.security_alert_model import SecurityAlerts
        from models.dashboard_model import Dashboards, DashboardVersions, DashboardHomes
        from models.detection_model import DetectionRules
        async with get_async_session() as db:
            if self.acct_id:
                await db.execute(delete(CloudMetrics).where(CloudMetrics.account_id == self.acct_id))
                await db.execute(delete(CloudResources).where(CloudResources.account_id == self.acct_id))
                await db.execute(delete(CloudMonAccounts).where(CloudMonAccounts.id == self.acct_id))
            await db.execute(delete(CapacityMonitoringEvents).where(CapacityMonitoringEvents.agent_name == f"it-{self.tag}-agent"))
            await db.execute(delete(SecurityAlerts).where(SecurityAlerts.agent_name.like(f"%it-{self.tag}%")))
            ids = [d.id for d in (await db.execute(select(Dashboards).where(Dashboards.name.like(f"%it-{self.tag}%")))).scalars().all()]
            await db.execute(delete(DashboardVersions).where(DashboardVersions.dashboard_id.in_(ids or [-1])))
            await db.execute(delete(DashboardHomes).where(DashboardHomes.user_email.like(f"%{self.tag}%")))
            await db.execute(delete(Dashboards).where(Dashboards.id.in_(ids or [-1])))
            await db.execute(delete(Dashboards).where(Dashboards.starter.isnot(None), Dashboards.created_by.like(f"%{self.tag}%")))
            r = (await db.execute(select(DetectionRules).where(DetectionRules.rule_id == "DASHBOARD-THRESHOLD"))).scalars().first()
            if r:
                p = dict(r.params or {})
                p["panels"] = [x for x in (p.get("panels") or []) if self.tag not in str(x.get("dashboard"))]
                r.params = p
            await db.execute(delete(AuditLogs).where(AuditLogs.actor_email == self.email))
            await db.commit()


def _run(env, body):
    from db.db import create_db_and_tables, async_engine

    async def go():
        await create_db_and_tables()
        try:
            await env.seed()
            await body()
        finally:
            await env.cleanup()
            await async_engine.dispose()
    asyncio.run(go())


@IT
def test_query_engine_and_dashboards():
    env = Env()

    async def body():
        from sqlalchemy import select
        from db.db import get_async_session
        from dashboards import query as QE
        from models.security_alert_model import SecurityAlerts
        QE._CACHE.clear()
        async with env.client() as c:
            # ── query engine ──
            q = {"last": "1h", "queries": [{"ref": "A", "source": "cloud", "metric": "cpu_percent", "agg": "avg", "group_by": ["resource"], "limit": 1, "legend": "{{resource}}",
                                            "filters": {"account": "$account"}}], "variables": {"account": str(env.acct_id)}}
            r = await c.post("/api/v1/dashboards/query", headers=env.HU, json=q)
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            A = d["results"]["A"]
            assert A["unit"] == "%" and A["step"] == "1m" and len(A["series"]) == 1 and A["truncated"] is True
            assert A["series"][0]["name"] == f"it-{env.tag}-db" and 89 <= A["series"][0]["points"][-1][1] <= 93     # top 1 = the 90% instance
            # p95 and step widening to max_points
            r = await c.post("/api/v1/dashboards/query", headers=env.HU, json={"last": "24h", "max_points": 12, "queries": [{"ref": "B", "source": "cloud", "metric": "cpu_percent", "agg": "p95", "filters": {"account": env.acct_id}}]})
            B = r.json()["data"]["results"]["B"]
            assert B["step"] in ("3h", "6h") and B["series"] and B["series"][0]["points"][-1][1] >= 90
            # agents + alerts + special sources + cache + per-ref error
            r = await c.post("/api/v1/dashboards/query", headers=env.HU, json={"last": "1h", "queries": [
                {"ref": "A", "source": "agents", "metric": "cpu_percent", "group_by": ["agent"], "filters": {"agent": f"it-{env.tag}-agent"}},
                {"ref": "B", "source": "alerts", "metric": "count", "group_by": ["rule"], "filters": {"agent": f"cloud:it-{env.tag}-aws"}},
                {"ref": "C", "source": "cloud_inventory", "metric": "count", "group_by": ["provider"], "filters": {"account": env.acct_id}},
                {"ref": "D", "source": "cloud_inventory", "metric": "state", "filters": {"account": env.acct_id}},
                {"ref": "E", "source": "cloud", "metric": "nope"},
                {"ref": "F", "source": "alerts_list", "filters": {"agent": f"cloud:it-{env.tag}-aws"}}]})
            res = r.json()["data"]["results"]
            assert res["A"]["series"][0]["labels"]["agent"] == f"it-{env.tag}-agent" and 40 <= res["A"]["series"][0]["points"][-1][1] <= 45
            assert sum(v for _, v in res["B"]["series"][0]["points"]) == 3
            assert res["C"]["series"][0]["points"][0][1] == 2 and res["C"]["series"][0]["labels"]["provider"] == "aws"
            assert {x["tone"] for x in res["D"]["rows"]} == {"success", "warning"}
            assert "unknown cloud metric" in res["E"]["error"] and len(res["F"]["rows"]) == 3
            r = await c.post("/api/v1/dashboards/query", headers=env.HU, json={"last": "1h", "queries": [{"ref": "A", "source": "agents", "metric": "cpu_percent", "group_by": ["agent"], "filters": {"agent": f"it-{env.tag}-agent"}}]})
            assert r.json()["data"]["results"]["A"].get("cached") is True
            # SQL: admin only, whitelist, no writes, binds :from/:to
            sql = {"last": "1h", "queries": [{"ref": "S", "source": "sql", "sql": f"select date_trunc('minute', ts) as ts, avg(value) as value, resource_name as series from cloud_metrics where ts >= :from and ts < :to and account_id = {env.acct_id} group by 1, 3 order by 1"}]}
            r = await c.post("/api/v1/dashboards/query", headers=env.HU, json=sql)
            assert "admin only" in r.json()["data"]["results"]["S"]["error"]
            r = await c.post("/api/v1/dashboards/query", headers=env.H, json=sql)
            S = r.json()["data"]["results"]["S"]
            assert len(S["series"]) == 2 and S["columns"] == ["ts", "value", "series"], S
            for bad, msg in (("delete from cloud_metrics", "only SELECT"), ("select * from users", "forbidden"), ("select 1; select 2", "semicolons"),
                             ("select * from waf_dns_providers", "whitelist"), ("select pg_sleep(20)", "forbidden")):
                r = await c.post("/api/v1/dashboards/query", headers=env.H, json={"last": "1h", "queries": [{"ref": "S", "source": "sql", "sql": bad}]})
                assert msg in r.json()["data"]["results"]["S"]["error"], (bad, r.text)
            assert (await c.post("/api/v1/dashboards/query", headers=env.H, json={"last": "nope", "queries": []})).status_code == 400
            # sources catalogue from the live schema
            r = await c.get("/api/v1/dashboards/sources", headers=env.H)
            src = r.json()["data"]
            assert "cloud" in src["sources"] and any(a["id"] == env.acct_id for a in src["values"]["account"]) and f"it-{env.tag}-agent" in src["values"]["agent"]
            assert src["sources"]["sql"]["allowed"] is True and "cloud_metrics" in src["sources"]["sql"]["tables"]
            assert (await c.get("/api/v1/dashboards/sources", headers=env.HU)).json()["data"]["sources"]["sql"]["allowed"] is False
            # ── starters: cloud + agents have data → generated once ──
            r = await c.get("/api/v1/dashboards", headers=env.H)
            lst = r.json()["data"]
            kinds = {d["starter"] for d in lst["dashboards"] if d["starter"]}
            assert {"cloud", "agents"} <= kinds and lst["sources_with_data"]["cloud"] is True
            n1 = len(lst["dashboards"])
            r = await c.get("/api/v1/dashboards", headers=env.H)
            assert len(r.json()["data"]["dashboards"]) == n1 and r.json()["data"]["created_starters"] == []
            cloud_starter = next(d for d in lst["dashboards"] if d["starter"] == "cloud")
            r = await c.get(f"/api/v1/dashboards/{cloud_starter['id']}", headers=env.HU)
            doc = r.json()["data"]
            assert doc["panels"] and doc["variables"][0]["name"] == "account" and all(any(l["i"] == p["id"] for l in doc["layout"]) for p in doc["panels"])
            # run every starter panel query → no engine errors
            r = await c.post("/api/v1/dashboards/query", headers=env.HU, json={"last": "6h", "variables": {"account": ""}, "queries": [{**p["query"], "ref": p["id"]} for p in doc["panels"]]})
            assert r.status_code == 200 and r.json()["data"]["errors"] == {}, r.json()["data"]["errors"]
            # ── CRUD ──
            name = f"it-{env.tag} ops"
            pid = "p-cpu"
            body0 = {"name": name, "panels": [{"id": pid, "type": "timeseries", "title": "CPU", "query": {"source": "cloud", "metric": "cpu_percent", "group_by": ["resource"], "filters": {"account": "$account"}},
                                                "options": {"unit": "%", "thresholds": [{"value": 80, "color": "danger"}]}}],
                     "layout": [{"i": pid, "x": 0, "y": 0, "w": 8, "h": 6}], "variables": [{"name": "account", "type": "account", "current": str(env.acct_id)}], "refresh": "30s", "time_range": {"last": "6h"}, "tags": ["ops"]}
            r = await c.post("/api/v1/dashboards", headers=env.HU, json={**body0, "panels": [{"id": "x", "type": "wat"}]})
            assert r.status_code == 400 and "type must be one of" in r.json()["detail"]
            r = await c.post("/api/v1/dashboards", headers=env.HU, json={**body0, "refresh": "2s"})
            assert r.status_code == 400
            r = await c.post("/api/v1/dashboards", headers=env.HU, json=body0)
            assert r.status_code == 201, r.text
            d0 = r.json()["data"]
            assert d0["version"] == 1 and d0["can_edit"] is True and d0["shared"] is False and d0["owner"].startswith("viewer-")
            # private → invisible to another user; shared after the owner saves it so
            assert (await c.get(f"/api/v1/dashboards/{d0['id']}", headers=env.HA)).status_code == 404
            for v in range(2, 14):
                r = await c.put(f"/api/v1/dashboards/{d0['id']}", headers=env.HU, json={**body0, "shared": True, "message": f"v{v}", "layout": [{"i": pid, "x": 0, "y": 0, "w": 12, "h": v}]})
                assert r.status_code == 200 and r.json()["data"]["version"] == v, r.text
            r = await c.get(f"/api/v1/dashboards/{d0['id']}/versions", headers=env.HU)
            vs = r.json()["data"]
            assert len(vs) == 10 and vs[0]["version"] == 13 and vs[-1]["version"] == 4
            r = await c.get(f"/api/v1/dashboards/{d0['id']}", headers=env.HA)
            assert r.status_code == 200 and r.json()["data"]["can_edit"] is False and r.json()["data"]["layout"][0]["h"] == 13
            assert (await c.put(f"/api/v1/dashboards/{d0['id']}", headers=env.HA, json=body0)).status_code == 403
            r = await c.post(f"/api/v1/dashboards/{d0['id']}/versions/5/restore", headers=env.HU)
            assert r.status_code == 200 and r.json()["data"]["version"] == 14 and r.json()["data"]["layout"][0]["h"] == 5
            # duplicate, export / import, home
            r = await c.post(f"/api/v1/dashboards/{d0['id']}/duplicate", headers=env.HA)
            assert r.status_code == 201 and r.json()["data"]["name"].endswith("(copy)") and r.json()["data"]["owner"].startswith("analyst-")
            r = await c.get(f"/api/v1/dashboards/{d0['id']}/export", headers=env.HU)
            exp = r.json()
            assert exp["guardlynx_dashboard"] == 1 and exp["panels"][0]["id"] == pid and "attachment" in r.headers["content-disposition"]
            r = await c.post("/api/v1/dashboards/import", headers=env.HU, json={"document": exp, "name": f"it-{env.tag} imported"})
            assert r.status_code == 201 and r.json()["data"]["panels_count"] == 1
            assert (await c.post("/api/v1/dashboards/import", headers=env.HU, json={"document": {"panels": []}})).status_code == 400
            r = await c.put(f"/api/v1/dashboards/{d0['id']}/home", headers=env.HU)
            assert r.json()["data"]["home"] == d0["id"]
            assert (await c.get("/api/v1/dashboards/home", headers=env.HU)).json()["data"]["home"] == d0["id"]
            # ── alert from the panel ──
            assert (await c.post(f"/api/v1/dashboards/{d0['id']}/panels/{pid}/alert", headers=env.HU, json={"op": ">", "value": 80, "for_minutes": 10})).status_code == 403
            async with get_async_session() as db:
                from detections.engine import load_rules
                await load_rules(db, force=True)
            r = await c.post(f"/api/v1/dashboards/{d0['id']}/panels/{pid}/alert", headers=env.HA, json={"op": ">", "value": 80, "for_minutes": 10, "severity": 4})
            assert r.status_code == 200, r.text
            async with get_async_session() as db:
                from detections.engine import load_rules, raise_alert
                from detections.dashboard_checks import check_dashboards
                rules = await load_rules(db, force=True)
                n = await check_dashboards(db, rules, raise_alert)
                await db.commit()
                rows = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "DASHBOARD-THRESHOLD", SecurityAlerts.agent_name == f"dashboard:{name}"))).scalars().all()
                assert len(rows) == 1 and rows[0].entity.endswith(f"it-{env.tag}-db") and rows[0].severity == 4 and f"/app/dashboards?d={d0['id']}" in rows[0].detail, [x.entity for x in rows]
                await check_dashboards(db, rules, raise_alert)
                await db.commit()
                assert len((await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "DASHBOARD-THRESHOLD", SecurityAlerts.agent_name == f"dashboard:{name}"))).scalars().all()) == 1
            r = await c.delete(f"/api/v1/dashboards/{d0['id']}/panels/{pid}/alert", headers=env.HA)
            assert r.status_code == 200
            # delete
            assert (await c.delete(f"/api/v1/dashboards/{d0['id']}", headers=env.HA)).status_code == 403
            assert (await c.delete(f"/api/v1/dashboards/{d0['id']}", headers=env.HU)).status_code == 200
            assert (await c.get(f"/api/v1/dashboards/{d0['id']}", headers=env.HU)).status_code == 404

    _run(env, body)


def test_pure_helpers():
    from dashboards import query as QE
    from datetime import datetime, timedelta, timezone
    n = datetime.now(timezone.utc)
    assert QE.pick_step(n - timedelta(hours=6), n, "auto", 300) == "5m"
    assert QE.pick_step(n - timedelta(days=30), n, "1m", 300) == "3h"
    assert QE.pick_step(n - timedelta(hours=1), n, "5m", 300) == "5m"
    with pytest.raises(QE.QueryError):
        QE.pick_step(n - timedelta(hours=1), n, "2m", 300)
    assert QE.check_sql("WITH x AS (select 1 as v) select * from x") == "WITH x AS (select 1 as v) select * from x"
    assert QE._subst("$account", {"account": "7"}) == "7" and QE._subst("$account", {}) is None and QE._subst(["$a", "b"], {"a": "x"}) == ["x", "b"]
    assert QE._legend("{{resource}} cpu", {"resource": "web"}, "m") == "web cpu" and QE._legend(None, {}, "cpu_percent") == "cpu_percent"
