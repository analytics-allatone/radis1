"""Events allowlist end to end against the real database (v9.3): ingest through the consumer's batch
flush (drop = not stored, mute = stored + its Sigma detection stored muted), rule entries on the Sigma
batch (drop / mute, hourly roll-up of muted rows), raise_alert suppression (no notification), batched
counters (hits_total, hourly buckets, hits_24h, retry after a failed flush), preview counts, the API
(CRUD, roles, audit, export / import / sync, draft from an Events row) and /get-alerts show_muted.

    cd src && set -a && . ../../suppress.env && set +a && WAF_IT_DB=1 BLOCKING_IT_DB=1 python -m pytest tests/test_allowlist_db.py -q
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

AGENT = "it-allow-agent"
OTHER = "it-allow-other"
GROUP = "it-allow-dbservers"
SIGMA_ID = "SIGMA_f208d6d8-d83a-4c2c-960d-877c37da84e5"     # Process Launched Without Image Name
SHA = "c0" * 32


def _token(role="super_admin"):
    import jwt
    from core.settings import settings
    return jwt.encode({"sub": "t", "email": f"allow-{role}@example.com", "role": role, "type": "access",
                       "exp": int(time.time()) + 600}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def _h(role="super_admin"):
    return {"Authorization": f"Bearer {_token(role)}"}


def _ev(name, exe, **kw):
    ev = {"category": "process", "action": "start", "outcome": "success", "severity": "medium", "collector": "process",
          "process_name": name, "process_executable": exe, "process_pid": 4242, "process_sha256": SHA,
          "process_user": r"CORP\svc_app", "timestamp": datetime.now(timezone.utc).isoformat()}
    ev.update(kw)
    return ev


async def _clean():
    from sqlalchemy import delete, text
    from db.db import create_db_and_tables, get_async_session
    from models.event_allowlist_model import EventAllowlist, EventAllowlistHits
    from models.security_alert_model import SecurityAlerts
    from models.event_model import ProcessEvents, AuthEvents
    from models.agent_model import Agents, AgentGroups
    from models.audit_log_model import AuditLogs
    await create_db_and_tables()
    async with get_async_session() as db:
        await db.execute(delete(EventAllowlist))
        await db.execute(delete(EventAllowlistHits))
        await db.execute(delete(SecurityAlerts).where(SecurityAlerts.agent_name.in_([AGENT, OTHER])))
        for m in (ProcessEvents, AuthEvents):
            await db.execute(delete(m).where(m.agent_name.in_([AGENT, OTHER])))
        await db.execute(delete(AuditLogs).where(AuditLogs.action.like("events.allowlist.%")))
        if not (await db.execute(text("select 1 from agent_groups where group_name=:g"), {"g": GROUP})).first():
            db.add(AgentGroups(group_name=GROUP))
            await db.flush()
        gid = (await db.execute(text("select id from agent_groups where group_name=:g"), {"g": GROUP})).scalar()
        for a, g in ((AGENT, gid), (OTHER, None)):
            await db.execute(delete(Agents).where(Agents.agent_name == a))
            db.add(Agents(agent_name=a, host_name=a, os="windows", status="active", is_active=True, group_id=g))
        await db.commit()
    from allowlist import service as S
    S.invalidate()
    S._PENDING.clear()
    S._PENDING_LAST.clear()
    S._STATE["matcher"] = None


def _client():
    from main import app
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")


async def _create(c, role="analyst", **body):
    base = {"name": "e", "reason": "known good for the test", "action": "mute", "matchers": {}}
    base.update(body)
    r = await c.post("/events/allowlist", headers=_h(role), json=base)
    assert r.status_code == 201, r.text
    return r.json()["data"]


async def _alerts(rule_id=None, agent=AGENT):
    from sqlalchemy import select
    from db.db import get_async_session
    from models.security_alert_model import SecurityAlerts
    async with get_async_session() as db:
        q = select(SecurityAlerts).where(SecurityAlerts.agent_name == agent)
        if rule_id:
            q = q.where(SecurityAlerts.rule_id == rule_id)
        return (await db.execute(q.order_by(SecurityAlerts.id))).scalars().all()


def test_ingest_drop_mute_sigma_and_counters():
    async def go():
        from sqlalchemy import select, func
        from db.db import get_async_session
        from models.event_model import ProcessEvents
        from models.event_allowlist_model import EventAllowlist, EventAllowlistHits
        from bots.mqtt_consumer import _Batches
        from allowlist import service as S
        await _clean()
        async with _client() as c:
            drop = await _create(c, name="sppsvc noise", action="drop", scope="agents", scope_agents=[AGENT],
                                 matchers={"process": ["sppsvc.exe"]})
            mute = await _create(c, name="public dot-exe", action="mute", scope="groups", scope_groups=[GROUP],
                                 matchers={"image": [r"C:\Users\Public\.exe"]})
        b = _Batches()
        meta = {"agent_name": AGENT, "main_ip": "10.9.9.9"}
        for ev in (_ev("sppsvc.exe", r"C:\Windows\System32\sppsvc.exe"),          # dropped
                   _ev(".exe", r"C:\Users\Public\.exe"),                           # muted (stored, Sigma detection muted)
                   _ev(".exe", r"C:\Temp\x\.exe"),                                 # real detection
                   _ev("java.exe", r"C:\Program Files\Java\bin\java.exe")):        # no rule fires (endswith fix)
            b.add(AGENT, meta, ev)
        await b.flush(AGENT)
        await asyncio.gather(*list(b._tasks))
        async with get_async_session() as db:
            names = sorted(n for (n,) in (await db.execute(select(ProcessEvents.process_executable)
                                                           .where(ProcessEvents.agent_name == AGENT))).all())
        assert names == [r"C:\Program Files\Java\bin\java.exe", r"C:\Temp\x\.exe", r"C:\Users\Public\.exe"]
        rows = await _alerts(SIGMA_ID)
        assert len(rows) == 2, [(r.entity, r.muted) for r in rows]
        muted = [r for r in rows if r.muted]
        live = [r for r in rows if not r.muted]
        assert len(muted) == 1 and muted[0].allowlist_id == mute["id"] and muted[0].status == "muted"
        assert muted[0].first_seen.minute == 0 and muted[0].first_seen.second == 0          # hourly roll-up row
        assert len(live) == 1 and live[0].event_count == 1
        assert not [r for r in await _alerts() if r.rule_id != SIGMA_ID and "java" in (r.entity or "")]

        # counters: in memory until the flush, then one write
        assert S.pending() == {drop["id"]: 1, mute["id"]: 1}
        async with get_async_session() as db:
            assert (await db.get(EventAllowlist, drop["id"])).hits_total == 0
        assert await S.flush_counters() == 2
        assert S.pending() == {}
        for _ in range(3):                       # 3 more drops in one flush → +3 in one UPDATE
            S.hit(drop["id"])
        await S.flush_counters()
        async with get_async_session() as db:
            d = await db.get(EventAllowlist, drop["id"])
            await db.refresh(d)
            assert d.hits_total == 4 and d.hits_24h == 4 and d.last_hit_at is not None
            n = (await db.execute(select(func.count()).select_from(EventAllowlistHits)
                                  .where(EventAllowlistHits.entry_id == drop["id"]))).scalar()
            assert n == 1                        # one hourly bucket, not one row per hit

        # a failed flush keeps the counts for the next one
        S.hit(mute["id"], 5)

        class Boom:
            async def execute(self, *a, **k):
                raise RuntimeError("db down")
        assert await S.flush_counters(Boom()) == 0 and S.pending() == {mute["id"]: 5}
        await S.flush_counters()
        async with get_async_session() as db:
            mrow = await db.get(EventAllowlist, mute["id"])
            assert mrow.hits_total == 6

        # disabling an entry stops it at once (the API invalidates the matcher)
        async with _client() as c:
            r = await c.patch(f"/events/allowlist/{drop['id']}", headers=_h("analyst"), json={"enabled": False})
            assert r.status_code == 200 and r.json()["data"]["state"] == "disabled"
        b.add(AGENT, meta, _ev("sppsvc.exe", r"C:\Windows\System32\sppsvc.exe"))
        await b.flush(AGENT)
        await asyncio.gather(*list(b._tasks))
        async with get_async_session() as db:
            n = (await db.execute(select(func.count()).select_from(ProcessEvents).where(
                ProcessEvents.agent_name == AGENT, ProcessEvents.process_name == "sppsvc.exe"))).scalar()
            assert n == 1
    asyncio.run(go())


def test_rule_entries_on_the_sigma_batch():
    async def go():
        from db.db import get_async_session
        from rule_based.sigma_rules.sigma_batch import run_sigma_on_batch
        from allowlist import service as S
        await _clean()
        rows = [dict(_ev(".exe", r"C:\Temp\a\.exe"), agent_name=AGENT, agent_ip="10.9.9.9"),
                dict(_ev(".exe", r"C:\Temp\b\.exe"), agent_name=OTHER, agent_ip="10.9.9.8")]
        async with _client() as c:
            e = await _create(c, name="no-image rule off on agent", kind="rule_disable", action="drop",
                              scope="agents", scope_agents=[AGENT], matchers={"rule": ["Process Launched Without Image Name"]})
        async with get_async_session() as db:
            res = await run_sigma_on_batch(db, category="process", rows=[dict(r) for r in rows])
        assert res["errors"] == 0
        assert await _alerts(SIGMA_ID) == []                                   # dropped on AGENT
        assert len(await _alerts(SIGMA_ID, OTHER)) == 1                        # other agents keep the rule
        assert S.pending() == {e["id"]: 1}
        async with _client() as c:
            body = {**{k: e[k] for k in ("name", "reason", "kind", "scope", "scope_agents", "matchers")}, "action": "mute"}
            r = await c.put(f"/events/allowlist/{e['id']}", headers=_h("analyst"), json=body)
            assert r.status_code == 200, r.text
        for _ in range(2):
            async with get_async_session() as db:
                await run_sigma_on_batch(db, category="process", rows=[dict(rows[0])])
        got = await _alerts(SIGMA_ID)
        assert len(got) == 1 and got[0].muted and got[0].event_count == 2 and got[0].allowlist_id == e["id"]
        S._PENDING.clear()
    asyncio.run(go())


def test_raise_alert_mute_drop_and_no_notification(monkeypatch):
    async def go():
        from db.db import get_async_session
        from detections import engine
        sent = []

        async def fake_deliver(rule_id, rule, agent, entity, detail):
            sent.append((rule_id, agent, entity))
            return {}
        monkeypatch.setattr(engine, "deliver", fake_deliver)
        await _clean()
        rule = {"name": "Brute-force login attempts", "severity": 4, "params": {"window_minutes": 10}, "technique": "T1110"}
        async with _client() as c:
            m = await _create(c, name="backup job logins", action="mute", scope="agents", scope_agents=[AGENT],
                              matchers={"rule": ["AUTH-BRUTE-FORCE"],
                                        "raw": [{"field": "entity", "op": "starts_with", "value": "svc_backup@"}]})
        async with get_async_session() as db:
            assert await engine.raise_alert(db, "AUTH-BRUTE-FORCE", rule, AGENT, "svc_backup@10.0.0.9", "12 failures",
                                            count=12, category="authentication") is False
            assert await engine.raise_alert(db, "AUTH-BRUTE-FORCE", rule, AGENT, "alice@10.0.0.9", "9 failures",
                                            count=9, category="authentication") is True
            assert await engine.raise_alert(db, "AUTH-BRUTE-FORCE", rule, OTHER, "svc_backup@10.0.0.9", "9 failures",
                                            count=9, category="authentication") is True
            # the muted alert de-duplicates into itself, never into a live one
            assert await engine.raise_alert(db, "AUTH-BRUTE-FORCE", rule, AGENT, "svc_backup@10.0.0.9", "15 failures",
                                            count=15, category="authentication") is False
            await db.commit()
        await asyncio.sleep(0.05)
        rows = await _alerts("AUTH-BRUTE-FORCE")
        assert [(r.entity, bool(r.muted), r.event_count) for r in rows] == [("svc_backup@10.0.0.9", True, 15), ("alice@10.0.0.9", False, 9)]
        assert rows[0].allowlist_id == m["id"] and rows[0].status == "muted"
        assert sorted(sent) == [("AUTH-BRUTE-FORCE", AGENT, "alice@10.0.0.9"), ("AUTH-BRUTE-FORCE", OTHER, "svc_backup@10.0.0.9")]
        async with _client() as c:
            r = await c.put(f"/events/allowlist/{m['id']}", headers=_h(), json={**{k: m[k] for k in (
                "name", "reason", "scope", "scope_agents", "matchers")}, "action": "drop"})
            assert r.status_code == 200
        async with get_async_session() as db:
            assert await engine.raise_alert(db, "AUTH-BRUTE-FORCE", rule, AGENT, "svc_backup@10.0.0.7", "x",
                                            category="authentication") is False
            await db.commit()
        assert len(await _alerts("AUTH-BRUTE-FORCE")) == 2                        # dropped: nothing stored
    asyncio.run(go())


def test_api_roles_audit_preview_import_draft_and_show_muted():
    async def go():
        from sqlalchemy import select, insert
        from db.db import get_async_session
        from models.event_model import ProcessEvents
        from models.audit_log_model import AuditLogs
        from models.security_alert_model import SecurityAlerts
        from rule_based.sigma_rules.sigma_batch import run_sigma_on_batch
        from allowlist import service as S
        await _clean()
        now = datetime.now(timezone.utc)
        stored = []
        for ts, name, exe in ((now - timedelta(hours=1), "java.exe", r"C:\Program Files\Java\jdk\bin\java.exe"),
                              (now - timedelta(days=3), "java.exe", r"C:\Program Files\Java\jdk\bin\java.exe"),
                              (now - timedelta(days=9), "java.exe", r"C:\Program Files\Java\jdk\bin\java.exe"),
                              (now - timedelta(hours=2), "java.exe", r"C:\Users\Public\java.exe"),
                              (now - timedelta(hours=3), ".exe", r"C:\ProgramData\x\.exe")):
            e = _ev(name, exe, timestamp=ts)
            e["agent_name"] = AGENT
            stored.append({k: v for k, v in e.items() if k != "category"})
        async with get_async_session() as db:
            await db.execute(insert(ProcessEvents), stored)
            await db.commit()
            res = await run_sigma_on_batch(db, category="process", rows=[dict(stored[4], category="process", agent_ip="10.9.9.9")])
            assert res["findings"] == 1
        async with _client() as c:
            # roles: viewers read, analysts / admins write
            assert (await c.get("/events/allowlist", headers=_h("view_only"))).status_code == 200
            r = await c.post("/events/allowlist", headers=_h("view_only"), json={"name": "x", "reason": "abc", "matchers": {"process": ["a"]}})
            assert r.status_code == 403
            r = await c.post("/events/allowlist", headers=_h("analyst"), json={"name": "x", "matchers": {"category": ["process"]}})
            assert r.status_code == 400 and "reason:" in r.json()["detail"] and "whole class" in r.json()["detail"]
            e = await _create(c, name="Java", matchers={"image": [r"C:\Program Files\Java\*\bin\java.exe"], "sha256": [SHA]},
                              scope="agents", scope_agents=[AGENT], expires_at="2099-06-30")
            assert e["owner"] == "allow-analyst@example.com" and e["expires_at"].startswith("2099-07-01")
            r = await c.post("/events/allowlist", headers=_h("analyst"), json={"name": "JAVA", "reason": "dup", "matchers": {"process": ["a"]}})
            assert r.status_code == 409

            # preview: stored events of the last 24 h / 7 d (the 9-day-old one and the other path do not count)
            r = await c.post("/events/allowlist/preview", headers=_h("view_only"),
                             json={"matchers": {"image": [r"C:\Program Files\Java\*\bin\java.exe"]}, "scope": "agents", "scope_agents": [AGENT]})
            p = r.json()["data"]
            assert r.status_code == 200 and p["events"] == {"24h": 1, "7d": 2} and p["applies_to"] == "events", p
            r = await c.post("/events/allowlist/preview", headers=_h(), json={"matchers": {"process": ["java.exe"]}, "scope": "groups",
                                                                              "scope_groups": [GROUP]})
            assert r.json()["data"]["events"] == {"24h": 2, "7d": 3}
            r = await c.post("/events/allowlist/preview", headers=_h(), json={"matchers": {"rule": [SIGMA_ID]}, "scope": "agents",
                                                                              "scope_agents": [AGENT]})
            p = r.json()["data"]
            assert p["events"] == {"24h": 1, "7d": 1} and p["applies_to"] == "detections" and p["rule_found"]["sigma"][0]["title"] == \
                "Process Launched Without Image Name"
            assert p["detections"]["24h"]["alerts"] == 1 and p["detections"]["exact"] is True
            r = await c.post("/events/allowlist/preview", headers=_h(), json={"matchers": {"dst_ip": ["nope"]}})
            assert r.status_code == 400

            # draft from the Events row
            alert = (await _alerts(SIGMA_ID))[0]
            r = await c.get(f"/events/allowlist/draft?alert_id={alert.id}", headers=_h("view_only"))
            d = r.json()["data"]
            assert r.status_code == 200, r.text
            assert d["draft"]["matchers"] == {"rule": [SIGMA_ID], "image": [r"C:\ProgramData\x\.exe"], "sha256": [SHA]}
            assert d["draft"]["scope"] == "agents" and d["draft"]["scope_agents"] == [AGENT]
            assert d["rule"]["kind"] == "sigma" and d["event"]["process_user"] == r"CORP\svc_app"
            assert d["suggestions"]["user"] == [r"CORP\svc_app"] and d["suggestions"]["process"] == [".exe"]
            assert (await c.get("/events/allowlist/draft?alert_id=999999999", headers=_h())).status_code == 404

            # list, filters, sparkline
            S.hit(e["id"], 3)
            await S.flush_counters()
            r = await c.get("/events/allowlist?state=active&q=java", headers=_h("view_only"))
            ent = r.json()["data"]["entries"]
            assert len(ent) == 1 and ent[0]["hits_24h"] == 3 and len(ent[0]["spark_24h"]) == 24 and ent[0]["spark_24h"][-1] == 3
            assert ent[0]["hits_7d"] == 3
            assert (await c.get(f"/events/allowlist?agent={OTHER}", headers=_h())).json()["data"]["entries"] == []

            # export → import (dry run, sync, invalid line)
            r = await c.get("/events/allowlist/export", headers=_h("view_only"))
            text = r.json()["data"]["text"]
            assert "name=Java;" in text and r.json()["data"]["count"] == 1
            new_text = "name=Oracle listener; action=drop; scope=agents:%s; process=tnslsnr.exe; reason=listener restarts\n" % AGENT
            r = await c.post("/events/allowlist/import", headers=_h("analyst"), json={"text": new_text, "mode": "sync"})
            plan = r.json()["data"]
            assert plan["create"] == ["Oracle listener"] and plan["delete"] == ["Java"] and plan["errors"] == []
            r = await c.post("/events/allowlist/import", headers=_h("analyst"),
                             json={"text": new_text + "name=bad; sha256=xyz; reason=abc\n", "mode": "merge", "dry_run": False})
            assert r.status_code == 400 and r.json()["detail"]["errors"][0]["line"] == 2
            assert len((await c.get("/events/allowlist", headers=_h())).json()["data"]["entries"]) == 1
            r = await c.post("/events/allowlist/import", headers=_h("view_only"), json={"text": new_text, "dry_run": False})
            assert r.status_code == 403
            r = await c.post("/events/allowlist/import", headers=_h("analyst"), json={"text": text + new_text, "mode": "merge",
                                                                                     "dry_run": False})
            assert r.status_code == 200 and r.json()["data"]["create"] == ["Oracle listener"] and r.json()["data"]["unchanged"] == 1
            ents = (await c.get("/events/allowlist", headers=_h())).json()["data"]["entries"]
            java = [x for x in ents if x["name"] == "Java"][0]
            assert java["hits_total"] == 3                                  # an unchanged entry keeps its counters

            # delete with audit
            r = await c.delete(f"/events/allowlist/{java['id']}", headers=_h("view_only"))
            assert r.status_code == 403
            r = await c.delete(f"/events/allowlist/{java['id']}", headers=_h("analyst"))
            assert r.status_code == 200
            assert (await c.get(f"/events/allowlist/{java['id']}", headers=_h())).status_code == 404

            # /get-alerts hides muted detections unless asked
            async with get_async_session() as db:
                a = await db.get(SecurityAlerts, alert.id)
                a.muted, a.allowlist_id, a.status = True, 1, "muted"
                await db.commit()
            r = await c.get("/get-alerts", headers=_h(), params={"agent_name": AGENT})
            assert r.json()["data"]["total"] == 0
            r = await c.get("/get-alerts", headers=_h(), params={"agent_name": AGENT, "show_muted": True})
            assert r.json()["data"]["total"] == 1 and r.json()["data"]["alerts"][0]["muted"] is True
            r = await c.get("/get-alerts", headers=_h(), params={"agent_name": AGENT, "muted_only": True})
            assert r.json()["data"]["total"] == 1
            r = await c.get("/alerts-summary", headers=_h())
            assert r.json()["data"]["muted"] >= 1

        async with get_async_session() as db:
            acts = [a for (a,) in (await db.execute(select(AuditLogs.action).where(AuditLogs.action.like("events.allowlist.%"))
                                                    .order_by(AuditLogs.id))).all()]
            assert acts == ["events.allowlist.create", "events.allowlist.import", "events.allowlist.delete"], acts
            row = (await db.execute(select(AuditLogs).where(AuditLogs.action == "events.allowlist.create"))).scalars().first()
            assert row.actor_role == "analyst" and row.detail["matchers"]["sha256"] == [SHA]
    asyncio.run(go())


def test_preview_cap_is_reported():
    async def go():
        from sqlalchemy import insert
        from db.db import get_async_session
        from models.event_model import ProcessEvents
        from allowlist import service as S
        await _clean()
        rows = []
        for i in range(5):
            e = _ev("java.exe", r"C:\Program Files\Java\bin\java.exe", timestamp=datetime.now(timezone.utc) - timedelta(minutes=i))
            e["agent_name"] = AGENT
            rows.append({k: v for k, v in e.items() if k != "category"})
        async with get_async_session() as db:
            await db.execute(insert(ProcessEvents), rows)
            await db.commit()
            body = {"matchers": {"process": ["java.exe"]}, "scope": "agents", "scope_agents": [AGENT]}
            full = await S.preview(db, body)
            assert full["events"] == {"24h": 5, "7d": 5} and full["capped"] is False and full["scanned"] == 5
            capped = await S.preview(db, body, cap=3)
            assert capped["capped"] is True and capped["events"]["7d"] == 3 and capped["scanned"] == 3
            none = await S.preview(db, {"matchers": {"process": ["java.exe"]}, "scope": "groups", "scope_groups": ["no-such-group"]})
            assert none["events"] == {"24h": 0, "7d": 0} and none["note"] == "No agent is in this scope yet."
    asyncio.run(go())
