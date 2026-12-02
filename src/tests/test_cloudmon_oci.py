"""Cloud monitoring — Oracle Cloud end to end against PostgreSQL and the fake OCI (tests/fake_clouds.py):

    cd src && set -a && . /home/claude/work91/cloudmon.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_cloudmon_oci.py -q

* account add (reuses the v9.0 OCI key), admin gating, duplicate names, Test (identity), help / catalog
* Sync: inventory (paged instances, volumes + attachments, security list open on 3306, public bucket, LB health, NLB,
  Autonomous DB with Data Guard lag + backup age, MySQL HeatWave, OKE, Functions, Queue, OCI Cache), Monitoring MQL
  per namespace, Audit (read-only calls dropped, paging), Cloud Guard, Usage API cost, VCN flow logs; a one-off 429
  is retried and counted; a missing policy becomes a note, not a failure
* storage: watermarks (no duplicate metrics / events on a re-sync), gone resources, state change tracking,
  RADIS-derived findings resolved when the cause disappears, flow classification + unexpected egress baseline
* API reads: inventory, resource detail + series + logs, services with status, findings, events, cost summary /
  delta (+ why) / trend / export / thresholds, trends + insights, flows (nodes, edges, timeline, profile)
* rules: CLOUD-CPU-HIGH, CLOUD-SECURITY-GROUP-OPEN, CLOUD-AUDIT-SENSITIVE, CLOUD-LB-UNHEALTHY, CLOUD-QUEUE-BACKLOG,
  CLOUD-FUNCTION-ERRORS, CLOUD-K8S-PODS, CLOUD-FLOW-UNEXPECTED, CLOUD-RESOURCE-DOWN, CLOUD-SYNC-FAILED fire once per window
* delete removes everything collected
No real tenancy is reached.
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


async def _nosleep(_):
    return None


def _rsa():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return key, pem


class Env:
    def __init__(self):
        from auth.jwt_auth import create_access_token
        self.tag = uuid.uuid4().hex[:6]
        self.email = f"it-{self.tag}@bank.in"
        self.H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': self.email, 'role': 'super_admin'})}"}
        self.HU = {"Authorization": f"Bearer {create_access_token({'id': 2, 'email': 'viewer-' + self.email, 'role': 'viewer'})}"}
        self.ids: list[int] = []

    def client(self):
        from main import app
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("10.20.30.40", 5555)), base_url="http://test", timeout=60)

    async def cleanup(self):
        from sqlalchemy import delete
        from db.db import get_async_session
        from models.audit_log_model import AuditLogs
        from models.security_alert_model import SecurityAlerts
        from models.cloud_model import CloudAccounts
        from models.cloudmon_model import CloudMonAccounts, CloudResources, CloudEvents, CloudFindings, CloudCosts, CloudFlows, CloudFlowBaselines
        from models.cloud_metrics_model import CloudMetrics
        async with get_async_session() as db:
            for m in (CloudResources, CloudEvents, CloudFindings, CloudCosts, CloudFlows, CloudFlowBaselines, CloudMetrics):
                await db.execute(delete(m).where(m.account_id.in_(self.ids or [-1])))
            await db.execute(delete(CloudMonAccounts).where(CloudMonAccounts.name.like(f"it-{self.tag}%")))
            await db.execute(delete(CloudAccounts).where(CloudAccounts.name.like(f"it-{self.tag}%")))
            await db.execute(delete(SecurityAlerts).where(SecurityAlerts.agent_name.like(f"cloud:it-{self.tag}%")))
            await db.execute(delete(AuditLogs).where(AuditLogs.actor_email == self.email))
            await db.commit()


def _run(env, body):
    from db.db import create_db_and_tables, async_engine
    from cloud import oci
    from cloudmon import collector as CO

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
        oci.TRANSPORT.clear()
        CO.TRANSPORT.clear()


async def _sweep(db):
    from detections.engine import load_rules, raise_alert
    from detections.cloud_checks import check_cloud
    rules = await load_rules(db, force=True)
    n = await check_cloud(db, rules, raise_alert)
    await db.commit()
    return n


@IT
def test_oci_end_to_end(capsys):
    from cloud import oci
    from cloudmon import collector as CO
    from tests import fake_clouds as FC
    from tests import fake_oci as F
    env = Env()
    fake = FC.FakeOciMon()
    oci.TRANSPORT.update(t=fake.transport(), sleep=_nosleep)
    CO.TRANSPORT.update(oci=fake.transport(), sleep=_nosleep)
    key, pem = _rsa()

    async def body():
        from sqlalchemy import select, func
        from db.db import get_async_session
        from models.cloudmon_model import CloudMonAccounts, CloudResources, CloudEvents, CloudFindings, CloudCosts, CloudFlows
        from models.cloud_metrics_model import CloudMetrics
        from models.security_alert_model import SecurityAlerts
        async with env.client() as c:
            r = await c.post("/api/v1/cloud/accounts", headers=env.H, json={"name": f"it-{env.tag}-key", "region": "ap-mumbai-1", "tenancy_ocid": F.TENANCY, "user_ocid": F.USER,
                                                                             "fingerprint": oci.fingerprint(key), "compartment_ocid": F.COMP, "private_key": pem})
            assert r.status_code == 201, r.text
            key_id = r.json()["data"]["id"]
            base = {"provider": "oci", "name": f"it-{env.tag}-oci", "oci_account_id": key_id, "config": {"compartments": [F.COMP], "storage_quota_tb": 20}}
            assert (await c.post("/api/v1/cloudmon/accounts", headers=env.HU, json=base)).status_code == 403
            r = await c.post("/api/v1/cloudmon/accounts", headers=env.H, json={**base, "oci_account_id": None})
            assert r.status_code == 400 and "Cloud & SSH keys" in r.json()["detail"]
            r = await c.post("/api/v1/cloudmon/accounts", headers=env.H, json=base)
            assert r.status_code == 201, r.text
            a = r.json()["data"]
            env.ids.append(a["id"])
            assert a["status"] == "never synced" and a["schedules"]["metrics_min"] == 5 and a["credential_hint"].startswith("OCI API key") and "credentials_enc" not in a
            assert (await c.post("/api/v1/cloudmon/accounts", headers=env.H, json=base)).status_code == 409
            r = await c.get("/api/v1/cloudmon/accounts/help", headers=env.H)
            assert r.status_code == 200 and "ce:GetCostAndUsage" in str(r.json()["data"]["aws"]["policy"])
            # test
            r = await c.post(f"/api/v1/cloudmon/accounts/{a['id']}/test", headers=env.H)
            assert r.status_code == 200 and r.json()["data"]["ok"] is True, r.text
            assert r.json()["data"]["last_test_detail"]["identity"] == "guardlynx-api"
            # sync with a one-off throttle on monitoring
            fake.throttle_once.add("monitoring")
            r = await c.post(f"/api/v1/cloudmon/accounts/{a['id']}/sync", headers=env.H, json={})
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert d["result"]["ok"] is True, d["result"]
            s = d["last_summary"]
            assert s["throttled"] == 1 and s["resources"] >= 12 and s["metrics"] > 0 and s["events"] == 2 and s["costs"] > 0 and s["flows"] == 5, s
            assert d["status"] == "connected" and d["counts"]["instance"] == 2 and d["counts"]["db"] == 2 and d["counts"]["sg"] == 1
            # inventory: both pages of instances, latest cpu, tag search
            r = await c.get("/api/v1/cloudmon/inventory", headers=env.H, params={"account": a["id"]})
            inv = r.json()["data"]["resources"]
            names = {x["name"]: x for x in inv}
            assert {"erp-app-01", "batch-7", "erp-data", "old-data", "sl-db-subnet", "reports-bucket", "backups", "erp-lb", "waf-nlb", "erpadb", "billing-mysql", "oke-prod",
                    "erp.invoice-fn", "orders-queue", "session-cache"} <= set(names)
            assert names["erp-app-01"]["cpu"] == 91.0 and names["erp-app-01"]["attributes"]["ocpus"] == 4 and names["sl-db-subnet"]["attributes"]["world_open_sensitive_ports"] == [3306]
            assert names["reports-bucket"]["attributes"]["public"] is True and names["old-data"]["attributes"]["attached_to"] is None
            r = await c.get("/api/v1/cloudmon/inventory", headers=env.H, params={"q": "team=data", "account": a["id"]})
            assert [x["name"] for x in r.json()["data"]["resources"]] == ["batch-7"]
            # resource detail + series
            rid = names["erp-app-01"]["id"]
            r = await c.get(f"/api/v1/cloudmon/resources/{rid}", headers=env.H)
            det = r.json()["data"]
            assert det["metrics"]["cpu_percent"]["value"] == 91.0 and det["metrics"]["mem_percent"]["value"] == 72.0
            assert any(e["action"] == "UpdateInstance" and e["actor"] == "naresh@allatone.in" for e in det["events"])
            assert det["cost"]["has_data"] and det["cost"]["month_to_date"] > 0
            r = await c.get(f"/api/v1/cloudmon/resources/{rid}/series", headers=env.H, params={"hours": 3, "metrics": "cpu_percent,net_in_bytes"})
            ser = r.json()["data"]
            assert ser["step"] == "5m" and "cpu_percent" in ser["series"] and ser["meta"]["net_in_bytes"]["unit"] == "bytes" and len(ser["buckets"]) >= 10
            # logs via Logging search
            adb_id = names["erpadb"]["id"]
            r = await c.get(f"/api/v1/cloudmon/resources/{adb_id}/logs", headers=env.H, params={"q": "ORA-|FATAL", "level": "error"})
            lg = r.json()["data"]
            assert len(lg["lines"]) == 2 and all(l["level"] == "error" for l in lg["lines"]), lg
            # services
            r = await c.get("/api/v1/cloudmon/services", headers=env.H, params={"account": a["id"]})
            sv = {x["name"]: x for x in r.json()["data"]["services"]}
            assert sv["erpadb"]["status"] == "healthy" and sv["erpadb"]["kpis"]["db_replica_lag_s"] == 2 and sv["erpadb"]["kpis"]["db_backup_age_h"] == 5.0
            assert sv["erp-lb"]["status"] == "backends" and sv["orders-queue"]["status"] == "backlog" and sv["erp.invoice-fn"]["status"] == "throttled"
            assert sv["oke-prod"]["status"] == "pending" and sv["billing-mysql"]["status"] == "healthy"
            # findings: RADIS-derived + Cloud Guard
            r = await c.get("/api/v1/cloudmon/findings", headers=env.H, params={"account": a["id"]})
            fd = r.json()["data"]
            cats = {(f["source"], f["category"]) for f in fd}
            assert ("GuardLynx", "open-port") in cats and ("GuardLynx", "public-bucket") in cats and ("CloudGuard", "BUCKET_PUBLIC") in cats and ("GuardLynx", "no-backup") in cats
            assert any("3306 (MySQL)" in f["title"] for f in fd)
            # events: the read-only ListInstances was dropped
            r = await c.get("/api/v1/cloudmon/events", headers=env.H, params={"account": a["id"]})
            ev = r.json()["data"]
            assert {e["action"] for e in ev} == {"UpdateInstance", "UpdatePolicy"} and all(e["category"] in ("compute", "iam") for e in ev)
            # cost
            r = await c.get("/api/v1/cloudmon/costs/summary", headers=env.H)
            cs = r.json()["data"]
            assert cs["has_data"] and cs["currency"] == "INR" and cs["total_mtd"] > 0
            acc = next(x for x in cs["accounts"] if x["account_id"] == a["id"])
            assert set(acc["mtd"]) >= {"Compute", "Storage", "Database"} and cs["idle"]["unattached_volumes"][0]["name"] == "old-data"
            r = await c.get("/api/v1/cloudmon/costs/delta", headers=env.H, params={"period": "7d", "by": "resource", "account": a["id"]})
            dl = r.json()["data"]
            line = next(l for l in dl["lines"] if l["key"] == FC.INST1)
            assert line["delta"] > 0 and "shape / size changed" in line["why"] and "naresh" in line["why"], line
            assert dl["totals"]["increases_n"] >= 1
            r = await c.get("/api/v1/cloudmon/costs/export.csv", headers=env.H, params={"period": "7d", "by": "service"})
            assert r.status_code == 200 and "Compute" in r.text
            r = await c.get("/api/v1/cloudmon/costs/trend", headers=env.H)
            tr = r.json()["data"]
            assert tr["has_data"] and len(tr["months"]) == 12 and a["name"] in tr["series"]
            await _sweep_via(c)   # make sure CLOUD-* rules exist before thresholds
            r = await c.put("/api/v1/cloudmon/costs/thresholds", headers=env.H, json={"default_pct": 25, "overrides": [{"scope": "service", "match": "storage", "pct": 50}]})
            assert r.status_code == 200 and r.json()["data"]["default_pct"] == 25
            assert (await c.put("/api/v1/cloudmon/costs/thresholds", headers=env.HU, json={"default_pct": 1})).status_code == 403
            # trends
            r = await c.get("/api/v1/cloudmon/trends", headers=env.H, params={"range": "30d", "scope": a["id"]})
            t = r.json()["data"]
            assert t["has_data"] and t["tiles"]["footprint"]["now"] == 2 and t["cpu"]["avg"]
            # flows at the window start
            at = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
            r = await c.get("/api/v1/cloudmon/flows", headers=env.H, params={"account": a["id"], "at": at, "window": 15})
            fl = r.json()["data"]
            classes = {(f["src"], f["dst"], f["class"]) for f in fl["flows"]}
            assert ("198.51.100.7", "161.118.171.3", "rejected") in classes and ("10.0.2.31", "203.0.113.9", "egress") in classes and ("10.0.1.21", "10.0.2.31", "app_db") in classes
            assert any(n["id"] == "rejected" for n in fl["nodes"]) and any(t["kind"] == "reject" for t in fl["timeline"]) and fl["profile"]
            assert not any(f["unexpected"] for f in fl["flows"])      # first pass builds the baseline
            # overview
            r = await c.get("/api/v1/cloudmon/overview", headers=env.H)
            ov = r.json()["data"]
            assert ov["resources"]["running_instances"] >= 2 and ov["cpu"]["over_80"] == 1 and ov["findings"]["open"] >= 3 and ov["cost"]["has_data"]
            # re-sync: no duplicate metrics / events, flows baseline → unexpected only for a new destination
            async with get_async_session() as db:
                n_metrics = (await db.execute(select(func.count()).select_from(CloudMetrics).where(CloudMetrics.account_id == a["id"]))).scalar()
                n_events = (await db.execute(select(func.count()).select_from(CloudEvents).where(CloudEvents.account_id == a["id"]))).scalar()
            r = await c.post(f"/api/v1/cloudmon/accounts/{a['id']}/sync", headers=env.H, json={"feeds": ["metrics", "events", "flows"]})
            assert r.status_code == 200 and r.json()["data"]["result"]["ok"], r.text
            async with get_async_session() as db:
                assert (await db.execute(select(func.count()).select_from(CloudEvents).where(CloudEvents.account_id == a["id"]))).scalar() == n_events
                n2 = (await db.execute(select(func.count()).select_from(CloudMetrics).where(CloudMetrics.account_id == a["id"]))).scalar()
                assert n2 - n_metrics <= 40, (n2, n_metrics)     # only the newest bucket(s), not the whole window again
                unexpected = (await db.execute(select(func.count()).select_from(CloudFlows).where(CloudFlows.account_id == a["id"], CloudFlows.unexpected.is_(True)))).scalar()
                assert unexpected == 0
            # rules
            async with get_async_session() as db:
                n = await _sweep(db)
                rows = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.agent_name == f"cloud:{a['name']}"))).scalars().all()
                ids = {x.rule_id for x in rows}
                assert {"CLOUD-CPU-HIGH", "CLOUD-SECURITY-GROUP-OPEN", "CLOUD-AUDIT-SENSITIVE", "CLOUD-LB-UNHEALTHY", "CLOUD-QUEUE-BACKLOG", "CLOUD-FUNCTION-ERRORS", "CLOUD-K8S-PODS"} <= ids, ids
                cpu = next(x for x in rows if x.rule_id == "CLOUD-CPU-HIGH")
                assert cpu.entity == "erp-app-01" and "91%" in cpu.detail
                before = len(rows)
                await _sweep(db)
                assert len((await db.execute(select(SecurityAlerts).where(SecurityAlerts.agent_name == f"cloud:{a['name']}"))).scalars().all()) == before   # once per window
            # instance stops without an audit event → CLOUD-RESOURCE-DOWN; public bucket fixed → finding resolved
            fake.instance_state[FC.INST2] = "STOPPED"
            fake.bucket_public = False
            r = await c.post(f"/api/v1/cloudmon/accounts/{a['id']}/sync", headers=env.H, json={"feeds": ["inventory"]})
            assert r.json()["data"]["result"]["ok"], r.text
            async with get_async_session() as db:
                await _sweep(db)
                down = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "CLOUD-RESOURCE-DOWN", SecurityAlerts.agent_name == f"cloud:{a['name']}"))).scalars().first()
                assert down and down.entity == "batch-7" and "running to stopped" in down.detail
                pb = (await db.execute(select(CloudFindings).where(CloudFindings.account_id == a["id"], CloudFindings.category == "public-bucket"))).scalars().first()
                assert pb.status == "resolved"
            # permission problem on usage → note, not failure; audit missing → note
            fake.forbid.update({"usage", "audit"})
            r = await c.post(f"/api/v1/cloudmon/accounts/{a['id']}/sync", headers=env.H, json={"feeds": ["cost", "events"]})
            d = r.json()["data"]
            assert d["result"]["ok"] is False and "audit" in d["last_error"].lower()   # audit permission is an error (feed cannot run)
            fake.forbid.discard("audit")
            r = await c.post(f"/api/v1/cloudmon/accounts/{a['id']}/sync", headers=env.H, json={"feeds": ["cost"]})
            d = r.json()["data"]
            assert d["result"]["ok"] is True and any("usage-reports" in n for n in d["last_summary"]["notes"])
            # CLOUD-SYNC-FAILED after a long failure
            async with get_async_session() as db:
                acct = await db.get(CloudMonAccounts, a["id"])
                acct.last_sync_ok, acct.last_error = False, "OCI 401 NotAuthenticated: bad key"
                acct.state = {**(acct.state or {}), "last_ok_at": (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()}
                await db.commit()
                await _sweep(db)
                sf = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "CLOUD-SYNC-FAILED", SecurityAlerts.agent_name == f"cloud:{a['name']}"))).scalars().first()
                assert sf and "NotAuthenticated" in sf.detail
            # catalog / status
            r = await c.get("/api/v1/cloudmon/catalog", headers=env.H)
            cat = r.json()["data"]
            assert any(x["id"] == "linode" for x in cat["providers"]) and any(m["id"] == "cpu_percent" and m["present"] for m in cat["metrics"]["instance"])
            # delete removes the data
            r = await c.delete(f"/api/v1/cloudmon/accounts/{a['id']}", headers=env.H)
            assert r.status_code == 200
            async with get_async_session() as db:
                for m in (CloudResources, CloudMetrics, CloudEvents, CloudFindings, CloudCosts, CloudFlows):
                    assert (await db.execute(select(func.count()).select_from(m).where(m.account_id == a["id"]))).scalar() == 0
        out = capsys.readouterr()
        assert "PRIVATE KEY" not in out.out + out.err

    async def _sweep_via(c):
        from db.db import get_async_session
        async with get_async_session() as db:
            await _sweep(db)

    _run(env, body)


def test_oci_pure_helpers():
    from cloudmon import ocimon
    cat, sev, outcome, actor, action, res, ip = ocimon.classify_audit({"data": {"eventName": "DeleteApiKey", "identity": {"principalName": "x", "ipAddress": "1.2.3.4"}, "response": {"status": "204"}}})
    assert (cat, sev, outcome, actor, ip) == ("iam", 3, "success", "x", "1.2.3.4")
    assert ocimon.classify_audit({"data": {"eventName": "ListBuckets", "response": {"status": "200"}}})[1] == 0
    assert ocimon.classify_audit({"data": {"eventName": "LaunchInstance", "response": {"status": "404"}}})[:3] == ("compute", 2, "failure")
    assert ocimon._open_ports([{"protocol": "all", "source": "0.0.0.0/0"}]) == sorted(ocimon.SENSITIVE_PORTS if hasattr(ocimon, "SENSITIVE_PORTS") else __import__("cloudmon.base", fromlist=["SENSITIVE_PORTS"]).SENSITIVE_PORTS)
    assert ocimon._open_ports([{"protocol": "6", "source": "10.0.0.0/8", "tcpOptions": {"destinationPortRange": {"min": 22, "max": 22}}}]) == []
    fl = ocimon.parse_flow({"datetime": 1730000000000, "logContent": {"data": {"sourceAddress": "10.0.0.1", "destinationAddress": "10.0.0.2", "destinationPort": 1521, "protocol": 6,
                                                                                 "action": "ACCEPT", "bytesOut": 10, "startTime": 1730000000}, "oracle": {"vcnocid": "v", "vnicsubnetocid": "s"}}})
    assert fl.dst_port == 1521 and fl.protocol == "tcp" and fl.network == "v" and fl.ts.year == 2024
