"""av/service.py with the real database (v9.1): sync for the vendors the API test does not
cover (Trend, Sophos, ESET), the Defender-on-agents connector driven by a fake MQTT
request, partial fan-out through service.push, and the sync loop's one pass.

    cd src && set -a && . ../../av.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_av_service.py -q
"""
import asyncio
from datetime import datetime, timezone
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")

_LOOP = asyncio.new_event_loop()


async def _row(db, vendor, name, creds, cfg):
    from models.av_model import AvConnectors
    from utils.crypto import encrypt
    from av import service as S
    from sqlalchemy import select, delete
    from models.av_model import AvDetections, AvPushResults, AvHostMap
    old = (await db.execute(select(AvConnectors).where(AvConnectors.name == name))).scalars().first()
    if old:
        await db.execute(delete(AvDetections).where(AvDetections.connector_id == old.id))
        await db.execute(delete(AvPushResults).where(AvPushResults.connector_id == old.id))
        await db.execute(delete(AvHostMap).where(AvHostMap.connector_id == old.id))
        await db.delete(old)
        await db.flush()
    r = AvConnectors(vendor=vendor, name=name, config=S.clean_config(vendor, cfg), enabled=True,
                     credentials_enc=encrypt(json.dumps(creds)) if creds else None, credential_hint=S.hint(vendor, creds), created_by="test")
    db.add(r)
    await db.commit()
    await db.refresh(r)
    return r


def test_sync_trend_sophos_eset_and_defender_local(monkeypatch):
    from tests import fake_av as F
    from av import service as S
    from av import vendors as V
    from av import defender_local as DL
    tm, so, es = F.FakeTrend(), F.FakeSophos(), F.FakeEset()
    fakes = {"trendmicro": tm, "sophos": so, "eset": es}
    real = V.connector
    monkeypatch.setattr(S.V, "connector", lambda vendor, creds, cfg, client=None:
                        real(vendor, creds, cfg, client or (fakes[vendor].client() if vendor in fakes else None)))

    # Defender on the agents: a fixed agent index (the API's activity checker flips is_active in the
    # shared scratch DB) filtered exactly like the real _agents, and a fake MQTT request
    sent = []
    AGENTS = [{"agent_name": "it-av-ws01", "host_name": "WS-01", "os": "Windows 11", "online": True, "mac_address": None, "version": "9.1.0"},
              {"agent_name": "it-av-lx", "host_name": "lx-01", "os": "Linux", "online": True}]

    async def fake_agents(self):
        want = {str(a).strip() for a in (self.config.get("agents") or []) if str(a).strip()}
        return [a for a in AGENTS if "win" in a["os"].lower() and (not want or a["agent_name"] in want)]

    async def fake_request(self, agent, command, args=None):
        sent.append((agent, command, args))
        if command == "av_defender_threats":
            return {"success": True, "detections": [{"id": "{DET-1}", "threat": "Virus:DOS/EICAR_Test_File", "severity": 5, "ts": "2026-11-04T07:00:00+00:00",
                                                     "user": "CORP\\bob", "file": "C:\\Users\\bob\\eicar.com", "action": "quarantine", "status": "quarantined", "quarantined": True}],
                    "quarantined": [{"id": "{DET-1}"}], "threats": []}
        if command == "av_defender_status":
            return {"success": True, "status": {"product_version": "4.18.24090.11", "realtime_protection": True, "signature_version": "1.421.333.0"}}
        if command == "av_defender_scan":
            return {"success": True, "started": "Start-MpScan -ScanType QuickScan", "note": "running"}
        if command == "av_defender_exclusion":
            return {"success": True, "applied": f"Add-MpPreference -{args['kind']} {args['value']}"}
        return {"success": False, "error": "unsupported command"}
    monkeypatch.setattr(DL.DefenderLocalConnector, "_agents", fake_agents)
    monkeypatch.setattr(DL.DefenderLocalConnector, "_request", fake_request)

    async def go():
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import select, delete
        from models.av_model import AvDetections, AvPushResults
        from models.agent_model import Agents
        from models.security_alert_model import SecurityAlerts
        await create_db_and_tables()
        async with get_async_session() as db:
            await db.execute(delete(SecurityAlerts).where(SecurityAlerts.rule_id == "AV-DETECTION"))
            if not (await db.execute(select(Agents).where(Agents.agent_name == "it-av-ws01"))).scalars().first():
                db.add(Agents(agent_name="it-av-ws01", host_name="WS-01", mac_address="00:11:22:33:44:55", os="Windows 11", status="active", is_active=True))
            if not (await db.execute(select(Agents).where(Agents.agent_name == "it-av-lx"))).scalars().first():
                db.add(Agents(agent_name="it-av-lx", host_name="lx-01", os="Linux", status="active", is_active=True))
            await db.commit()
            rows = {
                "trendmicro": await _row(db, "trendmicro", "it-av-svc-tm", {"api_key": "tm-api-key"}, {"region": "eu"}),
                "sophos": await _row(db, "sophos", "it-av-svc-so", {"client_id": "id", "client_secret": "SECRET"}, {}),
                "eset": await _row(db, "eset", "it-av-svc-es", {"username": "u", "password": "SECRET"}, {"region": "us"}),
                "defender_local": await _row(db, "defender_local", "it-av-svc-def", {}, {"agents": ["it-av-ws01"]}),
            }
            for vendor, row in rows.items():
                res = await S.sync_row(db, row)
                assert res["ok"] and res["new"] == 1, (vendor, res)
                assert res["alerts"] == 1, (vendor, res)
            dets = {d.vendor: d for d in (await db.execute(select(AvDetections).where(
                AvDetections.connector_id.in_([r.id for r in rows.values()])))).scalars().all()}
            assert dets["trendmicro"].agent_name == "it-av-ws01" and dets["trendmicro"].hash == "d" * 64
            assert dets["sophos"].agent_name == "it-av-ws01" and dets["sophos"].action == "QUARANTINED"
            assert dets["eset"].agent_name == "it-av-ws01" and dets["eset"].hash is None and dets["eset"].hash_sha1 == "f" * 40
            assert dets["defender_local"].agent_name == "it-av-ws01" and dets["defender_local"].severity == 5 and dets["defender_local"].host_id == "it-av-ws01"
            assert sent and sent[0][1] == "av_defender_threats" and all(a != "it-av-lx" for a, _, _ in sent)   # Linux agent never asked
            # the 4 alerts have distinct entities (host|hash) and all map to the agent
            alerts = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "AV-DETECTION"))).scalars().all()
            assert len(alerts) == 4 and {a.agent_name for a in alerts} == {"it-av-ws01"}
            # second sync: nothing new, no alert
            for row in rows.values():
                await db.refresh(row)
                res = await S.sync_row(db, row)
                assert res["new"] == 0 and res["alerts"] == 0
            # Defender local: test / policies / scan / exclusions through the agent; isolation says "needs MDE"
            conn = S.connector_for(rows["defender_local"])
            assert "real-time protection on" in await conn.test()
            pol = await conn.policies()
            assert pol[0]["agent_name"] == "it-av-ws01" and pol[0]["signature_version"] == "1.421.333.0"
            h = await conn.find_host(hostname="ws-01.corp.local")
            assert h and h.id == "it-av-ws01"
            assert (await conn.scan(h)).ok and sent[-1][1] == "av_defender_scan" and sent[-1][2]["type"] == "quick"
            assert (await conn.scan(h, "C:\\Users")).ok and sent[-1][2] == {"type": "custom", "path": "C:\\Users"}
            assert (await conn.exclusions_add(h, "C:\\Oracle\\oradata")).ok and sent[-1][2]["kind"] == "path"
            assert (await conn.exclusions_add(h, "sqlservr.exe")).ok and sent[-1][2]["kind"] == "process"
            q = await conn.quarantine_status(h)
            assert q and q[0]["agent_name"] == "it-av-ws01"
            from av.base import Unsupported
            with pytest.raises(Unsupported, match="Defender for Endpoint"):
                await conn.isolate_host(h, "x")
            with pytest.raises(Unsupported):
                await conn.block_hash("a" * 64, "x")
            # fan-out: Trend + Sophos accept the hash, ESET / Defender-local cannot; Sophos refuses an IP
            sha = "9" * 64
            res = await S.push("hash", sha, "test", connector_ids=[r.id for r in rows.values()])
            by = {r["vendor"]: r for r in res}
            assert by["trendmicro"]["ok"] and by["sophos"]["ok"] and by["sophos"]["ref"] == "bi-1"
            assert by["eset"]["ok"] is None and "unsupported" in by["eset"]["error"]
            assert by["defender_local"]["ok"] is None and "Defender for Endpoint" in by["defender_local"]["error"]
            res = await S.push("ip", "203.0.113.5", "test", connector_ids=[rows["sophos"].id, rows["trendmicro"].id])
            by = {r["vendor"]: r for r in res}
            assert by["trendmicro"]["ok"] and by["sophos"]["ok"] is None
            # removal
            res = await S.unpush("hash", sha)
            assert all(r["ok"] for r in res) and not so.blocked and not [i for i in tm.indicators if i.get("fileSha256") == sha]
            prs = (await db.execute(select(AvPushResults).where(AvPushResults.value == sha))).scalars().all()
            assert prs and all(p.active is False for p in prs)
            # vendor error during sync is stored on the row, nothing crashes
            tm.fail_status = 500
            await db.refresh(rows["trendmicro"])
            res = await S.sync_row(db, rows["trendmicro"])
            assert res["ok"] is False and "500" in res["error"]
            await db.refresh(rows["trendmicro"])
            assert "500" in rows["trendmicro"].error
            tm.fail_status = None
    _LOOP.run_until_complete(go())


def test_clean_config_and_creds():
    from av import service as S
    cfg = S.clean_config("crowdstrike", {"region": "eu-1", "push_blocks": False, "sync_minutes": "15", "base_url": ""})
    assert cfg == {"region": "eu-1", "push_blocks": False, "sync_minutes": 15}
    with pytest.raises(ValueError):
        S.clean_config("crowdstrike", {"region": "mars"})
    with pytest.raises(ValueError):
        S.clean_config("kaspersky", {"base_url": "https://x\nY"})
    assert S.clean_config("defender_local", {"agents": ["a", " b ", ""]})["agents"] == ["a", "b"]
    with pytest.raises(ValueError, match="Client secret is required"):
        S.clean_creds("mde", {"tenant_id": "t", "client_id": "c"})
    assert S.clean_creds("sophos", {"client_id": "a", "client_secret": "b"}) == {"client_id": "a", "client_secret": "b"}   # tenant optional
    assert S.hint("mde", {"client_secret": "abcdefghijkl"}) == "…ijkl" and S.hint("mde", {"client_secret": "short"}) == "set"


def test_loop_tick_survives_a_failing_connector(monkeypatch):
    """Regression: a connector whose sync raised (e.g. 403 from the vendor) used to kill the whole pass with
    "greenlet_spawn has not been called" — the rollback expired every row and the next row's lazy refresh
    was implicit IO. Now the failure is recorded on that row and the other connectors still sync."""
    from db.db import get_async_session
    from av import service as S

    async def go():
        async with get_async_session() as db:
            bad = await _row(db, "sophos", "it-av-loop-bad", {"client_id": "x", "client_secret": "y"}, {"sync_minutes": 1})
            good = await _row(db, "eset", "it-av-loop-good", {"username": "u", "password": "p"}, {"sync_minutes": 1})
            for r in (bad, good):
                r.last_sync = None
            await db.commit()
            bad_id, good_id = bad.id, good.id
        synced = []

        async def fake_sync_row(db, row, client=None):
            synced.append(row.name)
            if row.id == bad_id:
                raise RuntimeError("403 Forbidden")
            row.last_sync = datetime.now(timezone.utc)
            row.error = None
            await db.commit()
            return {"ok": True, "detections": 0}

        monkeypatch.setattr(S, "sync_row", fake_sync_row)
        n = await S.tick()
        assert n == 2 and synced == ["it-av-loop-bad", "it-av-loop-good"]
        async with get_async_session() as db:
            from models.av_model import AvConnectors
            b = await db.get(AvConnectors, bad_id)
            g = await db.get(AvConnectors, good_id)
            assert b.error == "403 Forbidden" and b.last_sync is not None
            assert g.error is None and g.last_sync is not None
        # second pass: both inside their interval → nothing synced
        synced.clear()
        assert await S.tick() == 0 and synced == []

    _LOOP.run_until_complete(go())
