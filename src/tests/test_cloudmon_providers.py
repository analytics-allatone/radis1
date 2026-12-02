"""Cloud monitoring — signers and the AWS / Azure / GCP / Linode clients against the fakes in tests/fake_clouds.py:

    cd src && set -a && . /home/claude/work91/cloudmon.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_cloudmon_providers.py -q

* SigV4 against the published test-suite vectors (get-vanilla, get-vanilla-query-order-key-case, post-x-www-form-urlencoded)
  and the AWS documentation's IAM ListUsers example; GCP RS256 JWT verified with the service account's public key;
  Azure client-credentials token exchange (scope, caching, refused secret)
* every client: paging, a one-off 429 retried through the Budget, permission errors turned into notes, bad credentials
* collect(): the normalised resources / metrics / events / findings / costs / flows each provider produces
* end to end through the API (account add with secrets never returned, Test, Sync, store) for AWS with an assumed role,
  Azure, GCP (billing export missing → note) and Linode
No real cloud is reached.
"""
import asyncio
import base64
import json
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


# ── signers ──────────────────────────────────────────────────────────────────
def test_sigv4_matches_the_aws_test_suite():
    from cloudmon import aws
    creds = aws.AwsCredentials("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")
    when = datetime(2015, 8, 30, 12, 36, 0, tzinfo=timezone.utc)
    # get-vanilla
    h = aws.sigv4("GET", httpx.URL("https://example.amazonaws.com/"), {}, b"", creds, "us-east-1", "service", when)
    assert h["authorization"] == ("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, "
                                  "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31")
    creq = aws.canonical_request("GET", "/", "", {"host": "example.amazonaws.com", "x-amz-date": "20150830T123600Z"}, aws.EMPTY_SHA, "service")
    assert creq == "GET\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert aws.string_to_sign("20150830T123600Z", "20150830/us-east-1/service/aws4_request", creq).endswith("bb579772317eb040ac9ed261061d46c1f17a8133879d6129b6e1c25292927e63")
    # get-vanilla-query-order-key-case
    h = aws.sigv4("GET", httpx.URL("https://example.amazonaws.com/?Param2=value2&Param1=value1"), {}, b"", creds, "us-east-1", "service", when)
    assert h["authorization"].endswith("Signature=b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500")
    # post-x-www-form-urlencoded
    h = aws.sigv4("POST", httpx.URL("https://example.amazonaws.com/"), {"content-type": "application/x-www-form-urlencoded"}, b"Param1=value1", creds, "us-east-1", "service", when)
    assert h["authorization"].endswith("Signature=ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a")
    # the documentation example (IAM ListUsers)
    h = aws.sigv4("GET", httpx.URL("https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08"), {"content-type": "application/x-www-form-urlencoded; charset=utf-8"}, b"", creds, "us-east-1", "iam", when)
    assert h["authorization"] == ("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, "
                                  "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7")
    # session token and S3 payload header are signed
    h = aws.sigv4("GET", httpx.URL("https://s3.ap-south-1.amazonaws.com/?max-buckets=1000"), {}, b"", aws.AwsCredentials("A", "B", "tok"), "ap-south-1", "s3", when)
    assert "x-amz-content-sha256" in h and "x-amz-security-token" in h and "x-amz-security-token" in h["authorization"]
    assert aws.canonical_uri("/a b/c", "s3") == "/a%20b/c" and aws.canonical_uri("/a b", "ec2") == "/a%2520b"
    assert aws.canonical_query("b=2&a=1&a=0") == "a=0&a=1&b=2"


def test_gcp_jwt_is_rs256_signed_with_the_service_account_key():
    from cloudmon import gcp
    from tests import fake_clouds as FC
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    sa = FC.gcp_service_account()
    tok = gcp.make_jwt(sa, at=1700000000)
    h, c, s = tok.split(".")
    pad = lambda x: x + "=" * (-len(x) % 4)  # noqa: E731
    assert json.loads(base64.urlsafe_b64decode(pad(h))) == {"alg": "RS256", "typ": "JWT"}
    claims = json.loads(base64.urlsafe_b64decode(pad(c)))
    assert claims["iss"] == sa["client_email"] and claims["aud"] == sa["token_uri"] and claims["exp"] == 1700003600 and claims["scope"] == gcp.SCOPE
    sa["_public"].verify(base64.urlsafe_b64decode(pad(s)), f"{h}.{c}".encode(), padding.PKCS1v15(), hashes.SHA256())


def test_azure_token_exchange_and_errors():
    from cloudmon import azure
    from tests import fake_clouds as FC

    async def go():
        fake = FC.FakeAzure()
        async with azure.AzureClient("t", "c", "s3cr3t", transport=fake.transport()) as c:
            subs = await c.list_subscriptions()
            assert [s["subscriptionId"] for s in subs] == [FC.SUB] and fake.tokens == 1
            await c.list_subscriptions()
            assert fake.tokens == 1                       # cached
            await c.log_query("ws", "AzureDiagnostics | take 1", "PT1H")
            assert fake.tokens == 2                       # second scope → second token
            fake.throttle_once = True
            c.budget._sleep = _nosleep
            assert await c.list_subscriptions()           # 429 retried
            assert c.budget.throttled == 1
        fake2 = FC.FakeAzure(); fake2.bad_secret = True
        async with azure.AzureClient("t", "c", "wrong", transport=fake2.transport()) as c:
            with pytest.raises(azure.CloudError) as ei:
                await c.list_subscriptions()
            assert ei.value.auth and "AADSTS7000215" in str(ei.value)
    asyncio.run(go())


# ── collect() per provider ───────────────────────────────────────────────────
def _windows():
    n = datetime.now(timezone.utc)
    return {"events_since": n - timedelta(hours=1), "events_until": n, "metrics_since": n - timedelta(hours=1), "cost_days": 3, "flows_since": n - timedelta(minutes=15)}


def test_aws_collect():
    from cloudmon import aws
    from cloudmon.base import Budget
    from tests import fake_clouds as FC

    async def go():
        fake = FC.FakeAws()
        fake.throttle_once.add("DescribeInstances")
        fake.deny.add("guardduty")
        async with aws.AwsClient(aws.AwsCredentials("AKIAEXAMPLEEXAMPLE12", "secret"), budget=Budget("aws", 300, sleep=_nosleep), transport=fake.transport()) as c:
            ident = await c.get_caller_identity()
            assert ident["account"] == "123456789012"
            col = await aws.collect(c, ["ap-south-1"], "123456789012", {}, feeds={"inventory", "metrics", "events", "findings", "cost", "flows"}, flow_log_groups={"ap-south-1": "/vpc/flows"}, **_windows())
        by = {(r.resource_type, r.name): r for r in col.resources}
        assert ("instance", "erp-app-01") in by and ("instance", "batch-7") in by          # both pages
        assert by[("instance", "erp-app-01")].attributes["public_ip"] == "13.233.1.1" and by[("instance", "batch-7")].state == "stopped"
        assert by[("sg", "web-sg")].attributes["world_open_sensitive_ports"] == [22]
        assert by[("db", "reports-pg")].attributes["engine"] == "postgres" and by[("db", "reports-pg")].attributes["allocated_storage_bytes"] == 400 * 1024 ** 3
        assert by[("lb", "web-alb")].attributes["unhealthy_targets"] == 1 and by[("bucket", "reports-bucket")].attributes["public"] is True
        assert by[("queue", "orders-queue")].attributes["dead_letter_queue"] is True and by[("cache", "session-cache")].attributes["engine"] == "redis" and ("k8s", "eks-prod") in by
        assert by[("key", "AKIA…7Q (ci-user)")].attributes["age_days"] > 90
        metrics = {(m.resource_type, m.metric) for m in col.metrics}
        assert {("instance", "cpu_percent"), ("db", "db_connections"), ("db", "db_free_storage_bytes"), ("lb", "lb_latency_ms"), ("lb", "lb_unhealthy_hosts"), ("function", "function_errors"),
                ("queue", "queue_depth"), ("queue", "queue_oldest_s"), ("cache", "cache_mem_percent"), ("bucket", "bucket_size_bytes")} <= metrics
        lat = next(m for m in col.metrics if m.metric == "lb_latency_ms")
        assert abs(lat.value - 180.0) < 1e-6                                              # seconds → ms
        evs = {e.action: e for e in col.events}
        assert evs["AuthorizeSecurityGroupIngress"].raw["category"] == "network" and evs["AuthorizeSecurityGroupIngress"].raw["severity"] == 3
        assert evs["ConsoleLogin"].mfa is False and evs["ConsoleLogin"].raw["severity"] == 4
        assert any("GuardDuty not readable" in n for n in col.notes) and any("Security Hub is not enabled" in n for n in col.notes)
        assert col.costs and col.costs[0].currency == "USD" and {k.service for k in col.costs} == {"Amazon Elastic Compute Cloud - Compute", "Amazon Relational Database Service"}
        assert len(col.flows) == 3 and {f.action for f in col.flows} == {"ACCEPT", "REJECT"} and col.flows[0].dst_port == 5432 and col.flows[0].bytes == 61000000
        assert c.budget.throttled == 1 and ("sts", "GetCallerIdentity") in fake.log
    asyncio.run(go())


def test_azure_collect():
    from cloudmon import azure
    from cloudmon.base import Budget
    from tests import fake_clouds as FC

    async def go():
        fake = FC.FakeAzure()
        async with azure.AzureClient("t", "c", "s", budget=Budget("azure", 300, sleep=_nosleep), transport=fake.transport()) as c:
            col = await azure.collect(c, [FC.SUB], {}, feeds={"inventory", "metrics", "events", "findings", "cost", "flows"}, workspace="ws-1", **_windows())
        by = {(r.resource_type, r.name): r for r in col.resources}
        assert by[("instance", "vm-reports")].state == "running" and by[("instance", "vm-reports")].attributes["size"] == "Standard_D4s_v5"
        assert by[("db", "crm-pg")].attributes["engine"] == "postgresql" and by[("sg", "web-nsg")].attributes["world_open_sensitive_ports"] == [3389]
        metrics = {(m.resource_type, m.metric): m for m in col.metrics}
        assert metrics[("instance", "cpu_percent")].value == 23.0 and metrics[("db", "db_connections")].value == 45.0 and metrics[("db", "db_replica_lag_s")].value == 0.0
        evs = {e.action: e for e in col.events}
        assert evs["Microsoft.Authorization/roleAssignments/write"].raw["category"] == "iam" and evs["Microsoft.Authorization/roleAssignments/write"].source_ip == "203.0.113.60"
        assert "Microsoft.Compute/virtualMachines/restart/action" in evs
        assert col.findings[0].source == "Defender" and col.findings[0].severity == "high"
        assert {k.service for k in col.costs} == {"Virtual Machines", "Storage"} and col.costs[0].currency == "INR" and col.costs[0].resource_id == FC.VM_ID.lower()
        assert len(col.flows) == 2 and col.flows[1].action == "REJECT" and col.flows[0].bytes == 51000
    asyncio.run(go())


def test_gcp_collect():
    from cloudmon import gcp
    from cloudmon.base import Budget
    from tests import fake_clouds as FC

    async def go():
        sa = FC.gcp_service_account()
        fake = FC.FakeGcp(sa)
        async with gcp.GcpClient(sa, budget=Budget("gcp", 300, sleep=_nosleep), transport=fake.transport()) as c:
            col = await gcp.collect(c, [FC.PROJECT], {}, feeds={"inventory", "metrics", "events", "findings", "cost", "flows"}, billing_table=None, **_windows())
            col2 = await gcp.collect(c, [FC.PROJECT], {}, feeds={"cost"}, billing_table="erp-apps.billing.gcp_billing_export", **_windows())
        by = {(r.resource_type, r.name): r for r in col.resources}
        assert by[("instance", "web-01")].attributes["public_ip"] == "34.1.1.1" and by[("instance", "batch-7")].state == "terminated"      # paged
        assert by[("volume", "web-01-disk")].attributes["attached_to"] == "web-01" and by[("sg", "allow-ssh-all")].attributes["world_open_sensitive_ports"] == [22]
        assert by[("db", "apps-pg")].attributes["ha"] is True and by[("db", "apps-pg")].attributes["endpoint"] == "10.3.5.5" and by[("bucket", "reports-bucket")].attributes["public"] is False
        assert by[("k8s", "gke-prod")].attributes["nodes"] == 3
        metrics = {(m.resource_type, m.metric): m for m in col.metrics}
        assert abs(metrics[("instance", "cpu_percent")].value - 23.0) < 1e-6 and metrics[("instance", "cpu_percent")].resource_name == "web-01"
        assert metrics[("db", "db_connections")].value == 12.0 and metrics[("k8s", "k8s_nodes_total")].value == 3.0
        assert col.events[0].action == "v1.compute.instances.delete" and col.events[0].raw["severity"] == 3 and col.events[0].source_ip == "34.1.1.9"
        assert col.flows[0].dst_port == 5432 and col.flows[0].bytes == 4096
        assert any("Billing export to BigQuery is not configured" in n for n in col.notes) and not col.costs
        assert any("billing export table not readable" in n for n in col2.notes)
        assert len(fake.jwts) == 1                                                        # the token is cached across calls
    asyncio.run(go())


def test_linode_collect_and_errors():
    from cloudmon import linode
    from cloudmon.base import Budget
    from tests import fake_clouds as FC

    async def go():
        fake = FC.FakeLinode()
        fake.throttle_once = True
        async with linode.LinodeClient("lin-token-1234", budget=Budget("linode", 300, sleep=_nosleep), transport=fake.transport()) as c:
            col = await linode.collect(c, {}, feeds={"inventory", "metrics", "events", "findings", "cost", "flows"}, **_windows())
        by = {(r.resource_type, r.name): r for r in col.resources}
        assert by[("instance", "web-sg-01")].attributes["public_ip"] == "172.105.1.1" and by[("instance", "lab-01")].state == "offline"         # paged
        assert by[("volume", "old-vol")].attributes["attached_to"] is None and by[("lb", "web-nb")].attributes["kind"] == "nodebalancer"
        assert by[("db", "billing-pg")].attributes["public"] is True and by[("sg", "web-fw")].attributes["world_open_sensitive_ports"] == [22]
        metrics = {(m.resource_type, m.metric): m for m in col.metrics}
        assert ("instance", "cpu_percent") in metrics and abs(metrics[("instance", "net_in_bytes")].value - 8.0e6 * 300 / 8) < 1 and metrics[("k8s", "k8s_nodes_ready")].value == 2.0
        assert metrics[("bucket", "bucket_size_bytes")].value == 5.0e11
        evs = {e.action: e for e in col.events}
        assert evs["token_create"].raw["category"] == "iam" and evs["token_create"].raw["severity"] == 3 and "linode_boot" not in evs      # outside the window
        assert col.costs[0].amount == 184.5 and any("invoices" in n for n in col.notes) and any("no flow-log product" in n for n in col.notes)
        async with linode.LinodeClient("bad", transport=fake.transport()) as c:
            with pytest.raises(linode.CloudError) as ei:
                await c.profile()
            assert ei.value.auth
    asyncio.run(go())


# ── end to end through the API ───────────────────────────────────────────────
class Env:
    def __init__(self):
        from auth.jwt_auth import create_access_token
        self.tag = uuid.uuid4().hex[:6]
        self.email = f"it-{self.tag}@bank.in"
        self.H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': self.email, 'role': 'super_admin'})}"}
        self.ids: list[int] = []

    def client(self):
        from main import app
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("10.20.30.40", 5555)), base_url="http://test", timeout=60)

    async def cleanup(self):
        from sqlalchemy import delete
        from db.db import get_async_session
        from models.audit_log_model import AuditLogs
        from models.security_alert_model import SecurityAlerts
        from models.cloudmon_model import CloudMonAccounts, CloudResources, CloudEvents, CloudFindings, CloudCosts, CloudFlows, CloudFlowBaselines
        from models.cloud_metrics_model import CloudMetrics
        async with get_async_session() as db:
            for m in (CloudResources, CloudEvents, CloudFindings, CloudCosts, CloudFlows, CloudFlowBaselines, CloudMetrics):
                await db.execute(delete(m).where(m.account_id.in_(self.ids or [-1])))
            await db.execute(delete(CloudMonAccounts).where(CloudMonAccounts.name.like(f"it-{self.tag}%")))
            await db.execute(delete(SecurityAlerts).where(SecurityAlerts.agent_name.like(f"cloud:it-{self.tag}%")))
            await db.execute(delete(AuditLogs).where(AuditLogs.actor_email == self.email))
            await db.commit()


@IT
def test_api_end_to_end_other_providers(capsys):
    from cloudmon import collector as CO
    from tests import fake_clouds as FC
    env = Env()
    sa = FC.gcp_service_account()
    fakes = {"aws": FC.FakeAws(), "azure": FC.FakeAzure(), "gcp": FC.FakeGcp(sa), "linode": FC.FakeLinode()}
    CO.TRANSPORT.update({k: f.transport() for k, f in fakes.items()}, sleep=_nosleep)

    async def body():
        from sqlalchemy import select, func
        from db.db import get_async_session
        from models.cloudmon_model import CloudMonAccounts, CloudResources, CloudFindings
        from utils.crypto import decrypt
        async with env.client() as c:
            # validation
            r = await c.post("/api/v1/cloudmon/accounts", headers=env.H, json={"provider": "aws", "name": f"it-{env.tag}-x", "access_key_id": "nope", "secret_access_key": "s"})
            assert r.status_code == 400 and "AKIA" in r.json()["detail"]
            r = await c.post("/api/v1/cloudmon/accounts", headers=env.H, json={"provider": "azure", "name": f"it-{env.tag}-x", "tenant_id": "t", "client_id": "c", "client_secret": "s", "config": {"subscriptions": [FC.SUB]}})
            assert r.status_code == 400 and "GUID" in r.json()["detail"]
            r = await c.post("/api/v1/cloudmon/accounts", headers=env.H, json={"provider": "gcp", "name": f"it-{env.tag}-x", "service_account_json": "{\"type\": \"x\"}"})
            assert r.status_code == 400 and "client_email" in r.json()["detail"]
            # AWS with role
            r = await c.post("/api/v1/cloudmon/accounts", headers=env.H, json={"provider": "aws", "name": f"it-{env.tag}-aws", "access_key_id": "AKIAEXAMPLEEXAMPLE12", "secret_access_key": "S3cr3tK3y/Value",
                                                                                "regions": ["ap-south-1"], "config": {"role_arn": "arn:aws:iam::123456789012:role/GuardLynx", "external_id": "ext-1", "flow_log_groups": {"ap-south-1": "/vpc/flows"}}})
            assert r.status_code == 201, r.text
            a = r.json()["data"]; env.ids.append(a["id"])
            assert a["credential_hint"] == "access key AKIA…LE12 + role" and "S3cr3t" not in r.text and "secret_access_key" not in r.text
            async with get_async_session() as db:
                row = await db.get(CloudMonAccounts, a["id"])
                assert "S3cr3t" not in (row.credentials_enc or "") and json.loads(decrypt(row.credentials_enc))["secret_access_key"] == "S3cr3tK3y/Value"
            r = await c.post(f"/api/v1/cloudmon/accounts/{a['id']}/test", headers=env.H)
            assert r.json()["data"]["ok"] and r.json()["data"]["last_test_detail"]["account"] == "123456789012"
            assert ("sts", "AssumeRole") in fakes["aws"].log
            r = await c.post(f"/api/v1/cloudmon/accounts/{a['id']}/sync", headers=env.H, json={})
            d = r.json()["data"]
            assert d["result"]["ok"], d["result"]
            assert d["counts"]["instance"] == 2 and d["counts"]["key"] == 1 and d["last_summary"]["flows"] == 3
            async with get_async_session() as db:
                cats = {f.category for f in (await db.execute(select(CloudFindings).where(CloudFindings.account_id == a["id"]))).scalars().all()}
                assert {"open-port", "public-bucket", "old-key", "Backdoor:EC2/C&CActivity.B"} <= cats
            # patch: blank secret keeps the stored one; new key replaces it
            r = await c.patch(f"/api/v1/cloudmon/accounts/{a['id']}", headers=env.H, json={"access_key_id": "AKIAEXAMPLEEXAMPLE99", "secret_access_key": ""})
            assert r.status_code == 200 and r.json()["data"]["credential_hint"].startswith("access key AKIA…LE99")
            async with get_async_session() as db:
                row = await db.get(CloudMonAccounts, a["id"])
                assert json.loads(decrypt(row.credentials_enc))["secret_access_key"] == "S3cr3tK3y/Value"
            # RDS logs through the provider API
            async with get_async_session() as db:
                rid = (await db.execute(select(CloudResources.id).where(CloudResources.account_id == a["id"], CloudResources.resource_type == "db"))).scalar()
            r = await c.get(f"/api/v1/cloudmon/resources/{rid}/logs", headers=env.H, params={"level": "error"})
            lg = r.json()["data"]
            assert len(lg["lines"]) == 2 and lg["sources"] == ["error/postgresql.log.2026-11-05-16"], lg
            # Azure
            r = await c.post("/api/v1/cloudmon/accounts", headers=env.H, json={"provider": "azure", "name": f"it-{env.tag}-az", "tenant_id": FC.SUB, "client_id": FC.SUB, "client_secret": "Az-s3cret", "config": {"subscriptions": [FC.SUB], "log_analytics_workspace": "ws-1"}})
            assert r.status_code == 201, r.text
            az = r.json()["data"]; env.ids.append(az["id"])
            assert "Az-s3cret" not in r.text
            r = await c.post(f"/api/v1/cloudmon/accounts/{az['id']}/test", headers=env.H)
            assert r.json()["data"]["ok"] and "1 subscription" in r.json()["data"]["last_test_detail"]["detail"]
            r = await c.post(f"/api/v1/cloudmon/accounts/{az['id']}/sync", headers=env.H, json={})
            d = r.json()["data"]
            assert d["result"]["ok"] and d["counts"]["instance"] == 1 and d["counts"]["db"] == 1 and d["last_summary"]["flows"] == 2
            async with get_async_session() as db:
                rid = (await db.execute(select(CloudResources.id).where(CloudResources.account_id == az["id"], CloudResources.resource_type == "db"))).scalar()
            r = await c.get(f"/api/v1/cloudmon/resources/{rid}/logs", headers=env.H, params={"level": "error"})
            assert len(r.json()["data"]["lines"]) == 1 and "too many connections" in r.json()["data"]["lines"][0]["message"]
            # GCP (no billing export)
            r = await c.post("/api/v1/cloudmon/accounts", headers=env.H, json={"provider": "gcp", "name": f"it-{env.tag}-gcp", "service_account_json": json.dumps({k: v for k, v in sa.items() if k != "_public"})})
            assert r.status_code == 201, r.text
            g = r.json()["data"]; env.ids.append(g["id"])
            assert g["config"]["projects"] == [FC.PROJECT] and "PRIVATE KEY" not in r.text
            r = await c.post(f"/api/v1/cloudmon/accounts/{g['id']}/test", headers=env.H)
            assert r.json()["data"]["ok"] and "2 instance" in r.json()["data"]["last_test_detail"]["detail"]
            r = await c.post(f"/api/v1/cloudmon/accounts/{g['id']}/sync", headers=env.H, json={})
            d = r.json()["data"]
            assert d["result"]["ok"] and d["counts"]["instance"] == 2 and any("Billing export" in n for n in d["last_summary"]["notes"])
            r = await c.get("/api/v1/cloudmon/costs/summary", headers=env.H)
            assert any(n["account"] == g["name"] and "BigQuery" in n["why"] for n in r.json()["data"]["no_cost"])
            # Linode
            r = await c.post("/api/v1/cloudmon/accounts", headers=env.H, json={"provider": "linode", "name": f"it-{env.tag}-lin", "token": "lin-token-1234"})
            assert r.status_code == 201, r.text
            ln = r.json()["data"]; env.ids.append(ln["id"])
            assert ln["credential_hint"] == "token …1234" and "lin-token-1234" not in r.text
            r = await c.post(f"/api/v1/cloudmon/accounts/{ln['id']}/test", headers=env.H)
            assert r.json()["data"]["ok"] and r.json()["data"]["last_test_detail"]["identity"] == "guardlynx-ro"
            r = await c.post(f"/api/v1/cloudmon/accounts/{ln['id']}/sync", headers=env.H, json={})
            d = r.json()["data"]
            assert d["result"]["ok"] and d["counts"]["instance"] == 2 and d["counts"]["db"] == 1 and d["counts"]["k8s"] == 1
            # services across providers
            r = await c.get("/api/v1/cloudmon/services", headers=env.H)
            names = {s["name"]: s for s in r.json()["data"]["services"]}
            assert names["reports-pg"]["status"] in ("healthy", "connections") and names["orders-queue"]["status"] == "backlog" and names["billing-pg"]["provider"] == "linode"
            # overview counts all providers
            r = await c.get("/api/v1/cloudmon/overview", headers=env.H)
            assert {"aws", "azure", "gcp", "linode"} <= set(r.json()["data"]["resources"]["by_provider"])
        out = capsys.readouterr()
        assert "S3cr3tK3y" not in out.out + out.err and "Az-s3cret" not in out.out + out.err and "lin-token-1234" not in out.out + out.err

    from db.db import create_db_and_tables, async_engine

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
