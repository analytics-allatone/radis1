"""Antivirus integration end to end through the FastAPI routes and the real database
(v9.1): connector CRUD + secret hygiene, Test / Sync with fake vendors, AV-DETECTION
alerts with dedup, fan-out of a software hash / IP block with partial failures, the
Blocking dashboard's per-connector column, host mapping and the agent page coverage.

    cd src && set -a && . ../../av.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_av_api.py -q
"""
import asyncio
import os
import sys
import time

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")

SHA = "7" * 64
_LOOP = asyncio.new_event_loop()


def _token():
    import jwt
    from core.settings import settings
    return jwt.encode({"sub": "t", "email": "av-test@example.com", "role": "super_admin", "type": "access",
                       "exp": int(time.time()) + 600}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


async def _clean():
    from db.db import create_db_and_tables, get_async_session
    from sqlalchemy import delete, select
    from models.av_model import AvConnectors, AvDetections, AvHostMap, AvPushResults
    from models.security_alert_model import SecurityAlerts
    from models.response_model import SoftwareBlocks, BlockedIps
    from models.agent_model import Agents
    await create_db_and_tables()
    async with get_async_session() as db:
        ids = [r.id for r in (await db.execute(select(AvConnectors).where(AvConnectors.name.like("it-av-%")))).scalars().all()]
        if ids:
            await db.execute(delete(AvDetections).where(AvDetections.connector_id.in_(ids)))
            await db.execute(delete(AvHostMap).where(AvHostMap.connector_id.in_(ids)))
            await db.execute(delete(AvPushResults).where(AvPushResults.connector_id.in_(ids)))
            await db.execute(delete(AvConnectors).where(AvConnectors.id.in_(ids)))
        await db.execute(delete(SecurityAlerts).where(SecurityAlerts.rule_id == "AV-DETECTION"))
        await db.execute(delete(SoftwareBlocks).where(SoftwareBlocks.sha256 == SHA))
        await db.execute(delete(BlockedIps).where(BlockedIps.ip == "198.51.100.77"))
        if not (await db.execute(select(Agents).where(Agents.agent_name == "it-av-ws01"))).scalars().first():
            db.add(Agents(agent_name="it-av-ws01", host_name="WS-01", mac_address="00:11:22:33:44:55", os="Windows 11",
                          status="active", is_active=True))
        await db.commit()


def test_connectors_sync_fanout_and_dashboard(monkeypatch):
    from tests import fake_av as F
    from av import service as S
    from av import vendors as V
    mde, cs, ksc = F.FakeMde(), F.FakeCrowdStrike(), F.FakeKsc()
    fakes = {"mde": mde, "crowdstrike": cs, "kaspersky": ksc}
    real = V.connector
    monkeypatch.setattr(S.V, "connector", lambda vendor, creds, cfg, client=None: real(vendor, creds, cfg, client or fakes[vendor].client()))
    h = {"Authorization": f"Bearer {_token()}"}

    async def go():
        from main import app
        from db.db import get_async_session
        from sqlalchemy import select
        from models.security_alert_model import SecurityAlerts
        from models.av_model import AvDetections, AvPushResults
        await _clean()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            # ── CRUD + secret hygiene ──────────────────────────────────────
            r = await c.post("/av/connectors", headers=h, json={"vendor": "mde", "name": "it-av-mde",
                                                               "credentials": {"tenant_id": "t", "client_id": "app", "client_secret": "SECRET"},
                                                               "config": {"isolation_type": "Selective"}})
            assert r.status_code == 201, r.text
            mde_id = r.json()["data"]["id"]
            assert "SECRET" not in r.text and r.json()["data"]["credential_hint"] == "set" and r.json()["data"]["config"]["push_blocks"] is True
            r = await c.post("/av/connectors", headers=h, json={"vendor": "mde", "name": "it-av-mde", "credentials": {"tenant_id": "t", "client_id": "a", "client_secret": "s"}})
            assert r.status_code == 409
            r = await c.post("/av/connectors", headers=h, json={"vendor": "crowdstrike", "name": "it-av-cs", "credentials": {"client_id": "id"}})
            assert r.status_code == 400 and "client secret is required" in r.text.lower()
            r = await c.post("/av/connectors", headers=h, json={"vendor": "crowdstrike", "name": "it-av-cs",
                                                               "credentials": {"client_id": "id", "client_secret": "SECRET"}, "config": {"region": "eu-1"}})
            cs_id = r.json()["data"]["id"]
            r = await c.post("/av/connectors", headers=h, json={"vendor": "kaspersky", "name": "it-av-ksc",
                                                               "credentials": {"username": "api-user", "password": "SECRET"},
                                                               "config": {"base_url": "https://ksc:13299", "scan_task_id": "1326"}})
            ksc_id = r.json()["data"]["id"]
            r = await c.get("/av/connectors", headers=h)
            assert "SECRET" not in r.text and "credentials_enc" not in r.text
            names = {x["name"]: x for x in r.json()["data"]}
            assert names["it-av-mde"]["state"] == "warn" and "block_hash" in names["it-av-mde"]["caps"]
            # viewer cannot manage
            import jwt
            from core.settings import settings
            viewer = {"Authorization": "Bearer " + jwt.encode({"sub": "v", "email": "v@x", "role": "viewer", "type": "access",
                                                              "exp": int(time.time()) + 600}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}
            assert (await c.post("/av/connectors", headers=viewer, json={"vendor": "eset", "name": "it-av-x"})).status_code == 403
            assert (await c.post(f"/av/connectors/{mde_id}/isolate", headers=viewer, json={"agent_name": "it-av-ws01", "confirm": True})).status_code == 403

            # ── Test ──────────────────────────────────────────────────────
            r = await c.post(f"/av/connectors/{mde_id}/test", headers=h)
            assert r.json()["data"]["ok"] is True and "authenticated" in r.json()["message"], r.text
            mde.fail_auth = True
            r = await c.post(f"/av/connectors/{mde_id}/test", headers=h)
            assert r.json()["data"]["ok"] is False and "401" in r.json()["data"]["error"] and "SECRET" not in r.text
            mde.fail_auth = False
            # credentials replaced partially: the untouched field keeps its value (the fake still authenticates)
            r = await c.patch(f"/av/connectors/{mde_id}", headers=h, json={"credentials": {"client_secret": "SECRET"}, "config": {"sync_minutes": 5}})
            assert r.status_code == 200 and r.json()["data"]["config"]["sync_minutes"] == 5
            assert (await c.post(f"/av/connectors/{mde_id}/test", headers=h)).json()["data"]["ok"] is True

            # ── Sync → detections + alerts (dedup) ─────────────────────────
            r = await c.post(f"/av/connectors/{mde_id}/sync", headers=h)
            d = r.json()["data"]
            assert d["ok"] and d["detections"] == 1 and d["new"] == 1 and d["alerts"] == 1, r.text
            r = await c.post(f"/av/connectors/{cs_id}/sync", headers=h)
            assert r.json()["data"]["new"] == 1
            r = await c.post(f"/av/connectors/{ksc_id}/sync", headers=h)
            assert r.json()["data"]["new"] == 1, r.text
            # same vendor ids again → nothing new, no second alert
            r = await c.post(f"/av/connectors/{mde_id}/sync", headers=h)
            assert r.json()["data"]["new"] == 0 and r.json()["data"]["alerts"] == 0
            async with get_async_session() as db:
                alerts = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "AV-DETECTION"))).scalars().all()
                assert len(alerts) == 3 and {a.agent_name for a in alerts} == {"it-av-ws01"}       # every vendor host matched the agent
                assert any(a.severity == 5 for a in alerts) and all(a.category == "antivirus" for a in alerts)
                dets = (await db.execute(select(AvDetections).where(AvDetections.agent_name == "it-av-ws01"))).scalars().all()
                assert len(dets) == 3 and {x.vendor for x in dets} == {"mde", "crowdstrike", "kaspersky"}
            r = await c.get("/av/detections?q=eicar", headers=h)
            assert r.json()["data"]["total"] == 1 and r.json()["data"]["items"][0]["vendor"] == "kaspersky"
            r = await c.get("/av/detections?severity=5", headers=h)
            assert r.json()["data"]["total"] == 2 and {x["vendor"] for x in r.json()["data"]["items"]} == {"crowdstrike", "kaspersky"}
            r = await c.get("/av/agent/it-av-ws01", headers=h)
            cov = r.json()["data"]
            assert len(cov["detections"]) == 3 and {"mde", "crowdstrike", "kaspersky"} <= {x["vendor"] for x in cov["connectors"]}
            assert next(x for x in cov["connectors"] if x["id"] == mde_id)["match"] == "hostname / MAC"

            # ── fan-out: software block pushes the hash; CrowdStrike fails, Kaspersky unsupported ──
            cs.fail_status = 429
            r = await c.post("/response/software/block", headers=h, json={"name": "evil.exe", "sha256": SHA, "block_run": True, "reason": "it-av"})
            assert r.status_code == 200 and r.json()["data"]["antivirus_push"] is True, r.text
            rule_id = r.json()["data"]["id"]
            await asyncio.sleep(0.5)                                     # the background fan-out
            r = await c.get(f"/av/push-results?kind=hash&value={SHA.upper()}", headers=h)
            res = {x["vendor"]: x for x in r.json()["data"]}
            assert res["mde"]["ok"] is True and res["mde"]["ref"] and res["crowdstrike"]["ok"] is False and "429" in res["crowdstrike"]["error"]
            assert "kaspersky" not in res                                 # cannot block a hash → not attempted
            assert mde.indicators[-1]["indicatorValue"] == SHA
            # Blocking dashboard shows it per connector and marks the item partial
            r = await c.get("/response/blocking/items?type=software&q=evil.exe", headers=h)
            it = next(x for x in r.json()["data"]["items"] if x["value"] == str(rule_id))
            av = {x["vendor"]: x for x in it["antivirus"]}
            assert av["mde"]["ok"] and av["crowdstrike"]["ok"] is False
            assert any(s.startswith("antivirus:") and "it-av-mde ✓" in s and "it-av-cs ✗" in s for s in it["enforcement"]["enforcing"])
            assert any("antivirus connector" in x for x in it["enforcement"]["reasons"])
            # retry by hand after the vendor recovers
            cs.fail_status = None
            r = await c.post("/av/push", headers=h, json={"kind": "hash", "value": SHA, "connector_ids": [cs_id, ksc_id]})
            rr = {x["vendor"]: x for x in r.json()["data"]["results"]}
            assert rr["crowdstrike"]["ok"] is True and rr["kaspersky"]["ok"] is None and "unsupported" in rr["kaspersky"]["error"]
            # unblock → indicators removed at both
            r = await c.post(f"/response/software/{rule_id}/unblock", headers=h)
            assert r.status_code == 200
            await asyncio.sleep(0.5)
            assert not [i for i in mde.indicators if i["indicatorValue"] == SHA] and not [i for i in cs.indicators if i["value"] == SHA]
            async with get_async_session() as db:
                prs = (await db.execute(select(AvPushResults).where(AvPushResults.value == SHA, AvPushResults.connector_id.in_([mde_id, cs_id])))).scalars().all()
                assert len(prs) == 2 and all(p.active is False for p in prs)

            # ── IP block fan-out from the console ─────────────────────────
            r = await c.post("/response/block", headers=h, json={"ip": "198.51.100.77", "reason": "it-av", "deny_on_sites": False})
            assert r.status_code == 200 and r.json()["data"]["antivirus_push"] is True
            await asyncio.sleep(0.5)
            r = await c.get("/av/push-results?kind=ip&value=198.51.100.77", headers=h)
            res = {x["vendor"]: x for x in r.json()["data"]}
            assert res["mde"]["ok"] and res["crowdstrike"]["ok"] and cs.indicators[-1]["type"] == "ipv4"
            r = await c.get("/response/blocking/items?type=ip&q=198.51.100.77", headers=h)
            it = next(x for x in r.json()["data"]["items"] if x["value"] == "198.51.100.77")
            assert {x["connector_id"] for x in it["antivirus"]} >= {mde_id, cs_id}
            r = await c.post("/response/unblock", headers=h, json={"ip": "198.51.100.77"})
            assert r.status_code == 200
            await asyncio.sleep(0.5)
            assert not [i for i in cs.indicators if i["value"] == "198.51.100.77"]

            # ── actions: isolate (MDE), scan (KSC task), unsupported (KSC isolate) ─
            r = await c.post(f"/av/connectors/{mde_id}/isolate", headers=h, json={"agent_name": "it-av-ws01", "confirm": False})
            assert r.status_code == 400
            r = await c.post(f"/av/connectors/{mde_id}/isolate", headers=h, json={"agent_name": "it-av-ws01", "confirm": True, "note": "it"})
            assert r.status_code == 200 and mde.actions[-1]["IsolationType"] == "Selective" and r.json()["data"]["host_id"] == "m-1", r.text
            r = await c.post(f"/av/connectors/{mde_id}/isolate", headers=h, json={"agent_name": "it-av-ws01", "confirm": True, "release": True})
            assert r.status_code == 200 and mde.actions[-1]["path"].endswith("/unisolate")
            r = await c.post(f"/av/connectors/{ksc_id}/isolate", headers=h, json={"agent_name": "it-av-ws01", "confirm": True})
            assert r.status_code == 501 and "KSC console" in r.json()["detail"]
            r = await c.post(f"/av/connectors/{ksc_id}/scan", headers=h, json={"agent_name": "it-av-ws01"})
            assert r.status_code == 200 and ksc.ran == ["1326"], r.text
            r = await c.post(f"/av/connectors/{mde_id}/scan", headers=h, json={"agent_name": "it-av-nobody"})
            assert r.status_code == 404 and "not enrolled" in r.json()["detail"]
            r = await c.get(f"/av/connectors/{ksc_id}/policies", headers=h)
            assert r.status_code == 501

            # ── host map ──────────────────────────────────────────────────
            r = await c.get(f"/av/connectors/{cs_id}/hosts", headers=h)
            hosts = r.json()["data"]["hosts"]
            assert hosts[0]["agent_name"] == "it-av-ws01" and hosts[0]["mapped"] is False
            r = await c.put("/av/hosts/map", headers=h, json={"connector_id": cs_id, "av_host_id": "aid-1", "av_hostname": "WS-01", "agent_name": "it-av-ws01"})
            assert r.status_code == 200
            mid = r.json()["data"]["id"]
            r = await c.get(f"/av/connectors/{cs_id}/hosts", headers=h)
            assert r.json()["data"]["hosts"][0]["mapped"] is True
            assert (await c.put("/av/hosts/map", headers=h, json={"connector_id": cs_id, "av_host_id": "aid-9", "agent_name": "ghost"})).status_code == 404
            r = await c.get("/av/agent/it-av-ws01", headers=h)
            assert next(x for x in r.json()["data"]["connectors"] if x["id"] == cs_id)["match"] == "manual map"
            assert (await c.delete(f"/av/hosts/map/{mid}", headers=h)).status_code == 200

            # ── Integrations summary section + delete ─────────────────────
            r = await c.get("/integrations/summary", headers=h)
            sec = next(s for s in r.json()["data"]["sections"] if s["id"] == "antivirus")
            assert sec["configured"] >= 3 and sec["detections"] >= 3
            r = await c.delete(f"/av/connectors/{ksc_id}", headers=h)
            assert r.status_code == 200
            async with get_async_session() as db:
                assert not (await db.execute(select(AvDetections).where(AvDetections.connector_id == ksc_id))).scalars().all()
            assert (await c.delete(f"/av/connectors/{ksc_id}", headers=h)).status_code == 404
        finally:
            await c.aclose()
    _LOOP.run_until_complete(go())


def test_match_agent_rules():
    from av.service import match_agent
    agents = [{"agent_name": "ws-01-agent", "host_name": "WS-01.corp.local", "mac_address": "00:11:22:33:44:55"},
              {"agent_name": "srv-db", "host_name": "srv-db", "mac_address": None}]
    assert match_agent(agents, {}, 1, "ws-01", None) == "ws-01-agent"              # short hostname, case-insensitive
    assert match_agent(agents, {}, 1, "SRV-DB.corp.local", None) == "srv-db"
    assert match_agent(agents, {}, 1, None, "srv-db") == "srv-db"                   # vendor host id equal to the agent name
    assert match_agent(agents, {}, 1, "other", None, mac="00-11-22-33-44-55") == "ws-01-agent"
    assert match_agent(agents, {(1, "guid-9"): "srv-db"}, 1, "other", "guid-9") == "srv-db"   # manual map wins
    assert match_agent(agents, {(2, "guid-9"): "srv-db"}, 1, "other", "guid-9") is None       # map of another connector
