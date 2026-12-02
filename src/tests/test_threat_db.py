"""Threat intelligence end to end against the real database (v9.1): sources API with the
fake GTI / Safe Browsing / feed servers, the store (upsert, index, merged verdict, allow list,
expiry), enrichment of events → hits → THREAT alerts once per window → auto-block → unblock
when the indicator ages out (kept_by_admin honoured), manual indicators + /threat/verdict,
the custom rule engine (validation, ops, dry-run, priority, scope, windowed sweep, test-run,
kill_process tolerating 404) and the blocking dashboard's view of threat blocks.

    cd src && set -a && . ../../threat.env && set +a && WAF_IT_DB=1 BLOCKING_IT_DB=1 python -m pytest tests/test_threat_db.py -q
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

BAD_IP = "203.0.113.77"          # Feodo C2 in the fake feed
BAD_CIDR_IP = "1.10.16.9"        # inside the Spamhaus DROP range of the fake feed
GTI_IP = "203.0.113.7"           # malicious per the fake GTI
SHA = "b" * 64
AGENT = "it-threat-agent"


def _token(role="super_admin"):
    import jwt
    from core.settings import settings
    return jwt.encode({"sub": "t", "email": f"threat-{role}@example.com", "role": role, "type": "access",
                       "exp": int(time.time()) + 600}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def _h(role="super_admin"):
    return {"Authorization": f"Bearer {_token(role)}"}


async def _clean():
    from sqlalchemy import delete, text
    from db.db import create_db_and_tables, get_async_session
    from models.threat_model import (ThreatSources, ThreatIndicators, ThreatLookups, ThreatHits, ThreatPolicy, ThreatBlocks,
                                     ThreatAllowList, ThreatRules)
    from models.response_model import BlockedIps, SoftwareBlocks
    from models.security_alert_model import SecurityAlerts
    from models.email_model import EmailListEntries
    from models.event_model import AuthEvents, NetworkEvents, ProcessEvents
    from models.agent_model import Agents
    await create_db_and_tables()
    async with get_async_session() as db:
        for m in (ThreatSources, ThreatIndicators, ThreatLookups, ThreatHits, ThreatPolicy, ThreatBlocks, ThreatAllowList, ThreatRules):
            await db.execute(delete(m))
        await db.execute(delete(BlockedIps).where(BlockedIps.ip.in_([BAD_IP, BAD_CIDR_IP, GTI_IP, "198.51.100.5", "203.0.113.200", "1.10.16.0/20"])))
        await db.execute(delete(SoftwareBlocks).where(SoftwareBlocks.sha256 == SHA))
        await db.execute(delete(SecurityAlerts).where(SecurityAlerts.rule_id.like("THREAT-%")))
        await db.execute(delete(EmailListEntries).where(EmailListEntries.note.like("%per %")))
        for m in (AuthEvents, NetworkEvents, ProcessEvents):
            await db.execute(delete(m).where(m.agent_name == AGENT))
        if not (await db.execute(text("select 1 from agents where agent_name=:a"), {"a": AGENT})).first():
            db.add(Agents(agent_name=AGENT, host_name="it-threat", os="linux", status="active", is_active=True))
        await db.commit()
    from threat import store, enrich, policy
    store.index_invalidate(); enrich.reset_dedup(); policy.reset_dedup(); policy.invalidate()
    while enrich.QUEUE.pop():
        pass


def _fake_http():
    """One MockTransport for every outbound call: GTI, Safe Browsing, the feeds."""
    from tests.test_threat_clients import FakeGti
    from tests.test_threat_feeds import FEODO, DROP, THREATFOX
    gti = FakeGti()

    def handler(req):
        host = req.url.host
        if host == "www.virustotal.com":
            return gti.handler(req)
        if host == "safebrowsing.googleapis.com":
            import json
            urls = [e["url"] for e in json.loads(req.read().decode())["threatInfo"]["threatEntries"]]
            m = [{"threatType": "MALWARE", "platformType": "ANY_PLATFORM", "threatEntryType": "URL", "threat": {"url": u}, "cacheDuration": "300.000s"}
                 for u in urls if "malware" in u or "bad.example" in u]
            return httpx.Response(200, json={"matches": m} if m else {})
        if host == "feodotracker.abuse.ch":
            return httpx.Response(200, text=FEODO)
        if host == "www.spamhaus.org":
            return httpx.Response(200, text=DROP)
        if host == "threatfox.abuse.ch":
            return httpx.Response(200, text=THREATFOX)
        return httpx.Response(503, text="no such fake")
    return gti, httpx.MockTransport(handler)


@pytest.fixture
def fakes(monkeypatch):
    gti, transport = _fake_http()
    real_client = httpx.AsyncClient

    class _Client(real_client):
        def __init__(self, *a, **kw):
            if "transport" not in kw and kw.get("base_url", "") == "":
                kw["transport"] = transport
            super().__init__(*a, **kw)
    monkeypatch.setattr(httpx, "AsyncClient", _Client)
    return gti


def test_sources_store_enrichment_autoblock_and_unblock(fakes):
    async def go():
        from main import app
        from sqlalchemy import select
        from db.db import get_async_session
        from models.threat_model import ThreatSources, ThreatIndicators, ThreatBlocks, ThreatHits
        from models.response_model import BlockedIps
        from models.security_alert_model import SecurityAlerts
        from threat import store, enrich, engine as E, autoblock
        await _clean()
        h = _h()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            # ── sources: GTI + Safe Browsing keys (encrypted), feeds, test, run ──────────
            r = await c.post("/threat/sources", headers=h, json={"kind": "gti", "api_key": "KEYKEYKEYKEY", "rate_per_minute": 50, "rate_per_day": 500, "ioc_stream": True})
            assert r.status_code == 201, r.text
            gti_id = r.json()["data"]["id"]
            assert "KEYKEYKEYKEY" not in r.text and r.json()["data"]["credential_hint"] == "…YKEY"
            r = await c.post("/threat/sources", headers=h, json={"kind": "gti", "api_key": "KEY2XXXXX"})
            assert r.status_code == 409
            r = await c.post("/threat/sources", headers=h, json={"kind": "safe_browsing", "api_key": "GKEYGKEYGKEY"})
            assert r.status_code == 201, r.text
            gsb_id = r.json()["data"]["id"]
            assert r.json()["data"]["credential_hint"] == "…GKEY"
            r = await c.post("/threat/sources", headers=h, json={"kind": "feed", "source_id": "nope"})
            assert r.status_code == 400 and "catalogue" in r.text
            r = await c.post("/threat/sources", headers=_h("analyst"), json={"kind": "feed", "source_id": "feodo"})
            assert r.status_code == 403
            for sid in ("feodo", "spamhaus", "threatfox"):
                r = await c.post("/threat/sources", headers=h, json={"kind": "feed", "source_id": sid, "auth_key": "abusech-key-1234"})
                assert r.status_code == 201, r.text
            r = await c.get("/threat/sources", headers=h)
            d = r.json()["data"]
            assert len(d["sources"]) == 5 and all(s["has_credentials"] for s in d["sources"])
            assert {x["source_id"] for x in d["catalog"] if x["configured"]} == {"feodo", "spamhaus", "threatfox"}
            r = await c.post(f"/threat/sources/{gti_id}/test", headers=h)
            assert r.status_code == 200 and r.json()["data"]["ok"] and r.json()["data"]["gti_assessment"], r.text
            r = await c.post(f"/threat/sources/{gsb_id}/test", headers=h)
            assert r.json()["data"]["ok"] and r.json()["data"]["flagged_probe"], r.text
            async with get_async_session() as db:
                srcs = {s.source_id: s for s in (await db.execute(select(ThreatSources))).scalars().all()}
                assert srcs["gti"].last_test_ok is True and srcs["gsb"].last_test_ok is True
                for sid in ("feodo", "spamhaus", "threatfox"):
                    r2 = await E.run_source(db, srcs[sid])
                    assert r2["ok"], r2
                r2 = await E.run_source(db, srcs["gti"])                       # IoC stream
                assert r2["ok"] and r2["new"] == 2, r2
                await db.commit()
            r = await c.get("/threat/stats", headers=h)
            st = r.json()["data"]
            assert st["by_source"]["feodo"]["count"] == 2 and st["by_source"]["spamhaus"]["count"] == 2 and st["by_source"]["threatfox"]["count"] == 5
            assert st["by_source"]["gti"]["count"] == 2 and st["by_type"]["cidr"] == 2

            # ── merged verdict: feed + CIDR containment + allow list ───────────────────
            r = await c.get(f"/threat/verdict?value={BAD_IP}", headers=h)
            v = r.json()["data"]
            assert v["verdict"] == "malicious" and v["source"] == "feodo" and v["malware_family"] == "QakBot" and v["score"] == 95
            r = await c.get(f"/threat/verdict?type=ip&value={BAD_CIDR_IP}", headers=h)
            v = r.json()["data"]
            assert v["verdict"] == "malicious" and v["views"][0]["matched"] == "1.10.16.0/20" and v["views"][0]["matched_type"] == "cidr"
            r = await c.get("/threat/verdict?value=garbage%20!!", headers=h)
            assert r.status_code == 400
            r = await c.get("/threat/search?q=lumma", headers=h)
            assert r.status_code == 200 and len(r.json()["data"]["results"]) == 4 and r.json()["data"]["exact"] is None

            # ── auto-block policy (admin), dry run first ───────────────────────────────
            r = await c.put("/threat/policy", headers=_h("analyst"), json={"enabled": True})
            assert r.status_code == 403
            r = await c.put("/threat/policy", headers=h, json={"enabled": True, "dry_run": True, "min_score": 80, "exceptions": ["198.51.100.0/24", "bad !!"]})
            assert r.status_code == 400 and "bad !!" in r.text
            r = await c.put("/threat/policy", headers=h, json={"enabled": True, "dry_run": True, "min_score": 80, "exceptions": ["198.51.100.0/24"],
                                                               "scope_email": True})
            assert r.status_code == 200 and r.json()["data"]["dry_run"] is True, r.text

            # ── enrichment: a network event to the Feodo C2 → hit + alert, dry run ──────
            ev = {"category": "network", "agent_name": AGENT, "network_dst_ip": BAD_IP, "network_dst_port": 443, "network_direction": "outbound",
                  "process_name": "powershell.exe", "timestamp": datetime.now(timezone.utc).isoformat()}
            n = await enrich.enrich_batch(AGENT, [ev, ev, {"category": "network", "agent_name": AGENT, "network_dst_ip": "198.51.100.5"},
                                                  {"category": "network", "agent_name": AGENT, "network_dst_ip": "10.0.0.5"},
                                                  {"category": "network", "agent_name": AGENT, "network_dst_ip": "203.0.113.250"}])
            assert n == 2                                                   # Feodo IP (dedup'd) + ThreatFox IP (excepted from blocking, still a hit)
            async with get_async_session() as db:
                hits = (await db.execute(select(ThreatHits).order_by(ThreatHits.id))).scalars().all()
                assert [(x.indicator_value, x.action) for x in hits] == [(BAD_IP, "dry_run"), ("198.51.100.5", "seen")]
                assert "would block on blocklist, email" in hits[0].action_detail and "exception list" in hits[1].action_detail
                alerts = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id.like("THREAT-%")))).scalars().all()
                assert {(a.rule_id, a.entity) for a in alerts} == {("THREAT-INTEL-MATCH", BAD_IP), ("THREAT-INTEL-MATCH", "198.51.100.5")}
                assert not (await db.execute(select(BlockedIps).where(BlockedIps.ip == BAD_IP))).scalars().first()
            assert enrich.QUEUE.snapshot()["pending"] == 1                 # the unknown public IP is queued, the private one is not

            # ── real blocking: policy on, dedup window reset → blocked everywhere ────────
            r = await c.put("/threat/policy", headers=h, json={"dry_run": False})
            enrich.reset_dedup()
            n = await enrich.enrich_batch(AGENT, [ev])
            assert n == 1
            async with get_async_session() as db:
                row = (await db.execute(select(BlockedIps).where(BlockedIps.ip == BAD_IP))).scalars().first()
                assert row and row.active and row.source == "threat:feodo" and row.direction == "both" and row.scope == "all"
                assert row.reason == "Malicious per Feodo Tracker: QakBot, score 95"
                b = (await db.execute(select(ThreatBlocks).where(ThreatBlocks.indicator_value == BAD_IP, ThreatBlocks.active.is_(True)))).scalars().all()
                assert {x.target for x in b} == {"blocklist", "email"}
                alerts = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "THREAT-INTEL-BLOCK"))).scalars().all()
                assert len(alerts) == 1 and alerts[0].entity == BAD_IP
                # once per window: the same match again does not add a second alert
                enrich.reset_dedup()
            await enrich.enrich_batch(AGENT, [ev])
            async with get_async_session() as db:
                alerts = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "THREAT-INTEL-BLOCK"))).scalars().all()
                assert len(alerts) == 1 and int(alerts[0].event_count) >= 1
            r = await c.get("/threat/blocks", headers=h)
            assert {x["target"] for x in r.json()["data"]} == {"blocklist", "email"}
            r = await c.get(f"/response/ip/{BAD_IP}", headers=h)
            assert r.json()["data"]["blocked"] and r.json()["data"]["block"]["source"] == "threat:feodo"
            r = await c.get("/response/blocking/items?type=ip&q=" + BAD_IP, headers=h)
            it = [x for x in r.json()["data"]["items"] if x["value"] == BAD_IP]
            assert it and "QakBot" in (it[0].get("reason") or "")

            # ── lookup queue drained with the fake GTI → malicious → blocked ───────────
            while enrich.QUEUE.pop():
                pass
            assert enrich.QUEUE.push("ip", GTI_IP, {"event_type": "network", "agent": AGENT, "field": "network_dst_ip"})
            assert not enrich.QUEUE.push("ip", GTI_IP)                      # de-duplicated
            r = await E.tick_lookups()
            assert r["looked_up"] == 1 and r["bad"] == 1, r
            async with get_async_session() as db:
                row = (await db.execute(select(BlockedIps).where(BlockedIps.ip == GTI_IP))).scalars().first()
                assert row and row.active and row.source == "threat:gti" and "Cobalt Strike" in row.reason and "score 92" in row.reason
            r = await c.get(f"/threat/verdict?value={GTI_IP}", headers=h)
            v = r.json()["data"]
            assert v["verdict"] == "malicious" and v["source"] == "gti" and v["views"][0]["cached"] and v["blocks"][0]["target"] == "blocklist"
            r = await c.get("/threat/verdict?value=http://bad.example/malware.exe&lookup=1", headers=h)   # live lookup on read
            v = r.json()["data"]
            assert v["verdict"] == "malicious" and "gsb" in v["sources"] and v["lookup"]["done"], v
            r = await c.get(f"/threat/hits?hours=1&q={GTI_IP}", headers=h)
            items = r.json()["data"]["items"]
            assert any(x["indicator_value"] == GTI_IP and x["action"] == "blocked" and x["source"] == "gti" for x in items)

            # ── keep one block, let the indicator expire → unblock lifecycle ────────────
            r = await c.get("/threat/blocks", headers=h)
            keep = next(x for x in r.json()["data"] if x["indicator_value"] == BAD_IP and x["target"] == "blocklist")
            r = await c.post(f"/threat/blocks/{keep['id']}/keep", headers=_h("analyst"))
            assert r.status_code == 403
            r = await c.post(f"/threat/blocks/{keep['id']}/keep", headers=h)
            assert r.json()["data"]["kept_by_admin"] is True
            async with get_async_session() as db:
                past = datetime.now(timezone.utc) - timedelta(minutes=1)
                for row in (await db.execute(select(ThreatIndicators).where(ThreatIndicators.value == BAD_IP))).scalars().all():
                    row.expires_at = past
                await db.commit()
            r = await E.tick_expiry()
            assert r["expired"] == 1 and r["released"] == 1 and r["kept"] == 1, r     # email block lifted, blocklist kept
            async with get_async_session() as db:
                row = (await db.execute(select(BlockedIps).where(BlockedIps.ip == BAD_IP))).scalars().first()
                assert row and row.active                                           # kept by admin
                b = {x.target: x for x in (await db.execute(select(ThreatBlocks).where(ThreatBlocks.indicator_value == BAD_IP))).scalars().all()}
                assert b["blocklist"].active and b["blocklist"].kept_by_admin and not b["email"].active and "expired" in b["email"].release_reason
            r = await c.post(f"/threat/blocks/{keep['id']}/release", headers=_h("analyst"))
            assert r.status_code == 200 and r.json()["data"]["released"] == ["blocklist"]
            async with get_async_session() as db:
                row = (await db.execute(select(BlockedIps).where(BlockedIps.ip == BAD_IP))).scalars().first()
                assert row and not row.active and row.released_by == "threat-analyst@example.com"
            r = await c.get("/threat/blocks", headers=h)
            gti_block = next(x for x in r.json()["data"] if x["indicator_value"] == GTI_IP and x["target"] == "blocklist")
            r = await c.post(f"/threat/blocks/{gti_block['id']}/release", headers=h)
            assert sorted(r.json()["data"]["released"]) == ["blocklist", "email"]
            r = await c.post(f"/threat/blocks/{gti_block['id']}/release", headers=h)
            assert r.status_code == 409

            # ── manual indicator from a drill-down (+ block now), allow list overrides ──
            r = await c.post("/threat/indicators", headers=_h("analyst"), json={"type": "sha256", "value": SHA, "verdict": "malicious",
                                                                                  "note": "seen in IR case 42", "malware_family": "Emotet", "block_now": True})
            assert r.status_code == 201, r.text
            d = r.json()["data"]
            assert d["verdict"] == "malicious" and d["blocked_now"] == ["software"] and d["views"][0]["note"] == "seen in IR case 42"
            r = await c.get(f"/response/software", headers=h)
            sw = [x for x in r.json()["data"] if x["sha256"] == SHA]
            assert sw and sw[0]["name"] == "Emotet" and sw[0]["block_run"] and sw[0]["block_network"]
            r = await c.post("/threat/indicators", headers=_h("viewer"), json={"value": "1.2.3.4"})
            assert r.status_code == 403
            r = await c.post("/threat/indicators", headers=h, json={"value": "not an indicator !!"})
            assert r.status_code == 400
            r = await c.post("/threat/allowlist", headers=h, json={"value": SHA, "note": "false positive"})
            assert r.status_code == 201 and r.json()["data"]["released"] == ["software"], r.text
            r = await c.get(f"/threat/verdict?value={SHA}", headers=h)
            assert r.json()["data"]["allow_listed"] and r.json()["data"]["verdict"] == "clean"
            store.index_invalidate()
            async with get_async_session() as db:
                idx = await store.index(db, force=True)
                assert idx.match("sha256", SHA) is None and idx.match("ip", BAD_CIDR_IP)["matched"] == "1.10.16.0/20"
            r = await c.post("/threat/block", headers=h, json={"value": SHA})
            assert r.status_code == 409
            r = await c.post("/threat/block", headers=_h("analyst"), json={"value": "203.0.113.200", "note": "SOC decision"})
            assert r.status_code == 200 and "blocklist" in r.json()["data"]["blocked"], r.text
            r = await c.get("/threat/blocks", headers=h)
            assert next(x for x in r.json()["data"] if x["indicator_value"] == "203.0.113.200")["kept_by_admin"] is True
            r = await c.delete(f"/threat/sources/{gti_id}", headers=h)
            assert r.status_code == 200 and r.json()["data"]["indicators_removed"] == 2
        finally:
            await c.aclose()
    asyncio.run(go())


def test_custom_policies(fakes):
    async def go():
        from main import app
        from sqlalchemy import select
        from db.db import get_async_session
        from models.threat_model import ThreatHits, ThreatRules
        from models.response_model import BlockedIps
        from models.security_alert_model import SecurityAlerts
        from models.event_model import AuthEvents, ProcessEvents
        from threat import policy as P, engine as E
        await _clean()
        h = _h()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            r = await c.get("/threat/rules/schema", headers=h)
            sch = r.json()["data"]
            assert "auth_source_ip" in sch["fields"]["auth"] and "cidr" in sch["ops"] and "kill_process" in sch["actions_for"]["process"]
            r = await c.get("/threat/rules", headers=h)
            assert r.json()["data"] == []                                   # no sample rules

            # ── validation: every problem reported ─────────────────────────────────────
            r = await c.post("/threat/rules", headers=h, json={"name": "", "event_type": "banana", "conditions": {"op": "xor", "items": [
                {"field": "x", "op": "regex", "value": "("}, {"field": "y", "op": "cidr", "value": "nope"}]},
                "window": {"minutes": 0, "count": 1}, "actions": [{"type": "fly"}, {"type": "kill_process"}], "priority": 5000})
            assert r.status_code == 400
            msg = r.json()["detail"]
            for frag in ("name:", "event_type:", "conditions.op", "conditions.items[0].value: invalid regular expression",
                         "conditions.items[1].value: 'nope'", "window.minutes", "window.count", "window.group_by", "actions[0].type", "priority"):
                assert frag in msg, (frag, msg)

            # ── a windowed brute-force rule, dry run, then real ───────────────────────
            rule = {"name": "Brute force from one IP", "event_type": "auth",
                    "conditions": [{"field": "outcome", "op": "contains", "value": "fail"}],
                    "window": {"minutes": 5, "count": 20, "group_by": "auth_source_ip"},
                    "actions": [{"type": "block_ip", "direction": "inbound", "scope": "all"}, {"type": "alert", "severity": 5, "notify": False}],
                    "priority": 10, "dry_run": True}
            r = await c.post("/threat/rules", headers=_h("viewer"), json=rule)
            assert r.status_code == 403
            r = await c.post("/threat/rules", headers=h, json=rule)
            assert r.status_code == 201, r.text
            rid = r.json()["data"]["id"]
            assert r.json()["data"]["actions"][0]["field"] == "auth_source_ip"    # default field filled in
            now = datetime.now(timezone.utc)
            async with get_async_session() as db:
                for i in range(25):
                    db.add(AuthEvents(agent_name=AGENT, action="login", outcome="failure", severity="medium", username="root",
                                      auth_source_ip="203.0.113.200", timestamp=now - timedelta(seconds=i)))
                for i in range(5):
                    db.add(AuthEvents(agent_name=AGENT, action="login", outcome="failure", severity="medium", username="bob",
                                      auth_source_ip="203.0.113.201", timestamp=now - timedelta(seconds=i)))
                db.add(AuthEvents(agent_name=AGENT, action="login", outcome="success", severity="low", username="root",
                                  auth_source_ip="203.0.113.200", timestamp=now))
                await db.commit()
            r = await c.post("/threat/rules/test", headers=h, json={"rule": rule, "hours": 24})
            t = r.json()["data"]
            assert t["matched"] == 30 and t["would_fire"] == 1 and t["groups"][0]["key"] == "203.0.113.200" and t["groups"][0]["count"] == 25
            assert t["groups"][0]["actions"][0].startswith("would block IP 203.0.113.200 (inbound")
            async with get_async_session() as db:
                assert not (await db.execute(select(BlockedIps).where(BlockedIps.ip == "203.0.113.200"))).scalars().first()
            P.invalidate()
            sw = await E.tick_poll()
            assert sw["sweep"]["fired"] == 1, sw
            async with get_async_session() as db:
                hits = (await db.execute(select(ThreatHits).where(ThreatHits.rule_id == rid))).scalars().all()
                assert len(hits) == 1 and hits[0].action == "dry_run" and hits[0].entity == "203.0.113.200" and "would block IP" in hits[0].action_detail
                assert not (await db.execute(select(BlockedIps).where(BlockedIps.ip == "203.0.113.200"))).scalars().first()
                assert not (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "THREAT-POLICY-MATCH"))).scalars().first()
            r = await c.put(f"/threat/rules/{rid}", headers=h, json={"dry_run": False})
            assert r.json()["data"]["dry_run"] is False
            P.reset_dedup()
            async with get_async_session() as db:                             # the dry-run hit counts as "fired in this window": backdate it
                from sqlalchemy import update
                await db.execute(update(ThreatHits).where(ThreatHits.rule_id == rid).values(timestamp=now - timedelta(minutes=30)))
                await db.commit()
            sw = await E.tick_poll()
            assert sw["sweep"]["fired"] == 1
            async with get_async_session() as db:
                row = (await db.execute(select(BlockedIps).where(BlockedIps.ip == "203.0.113.200"))).scalars().first()
                assert row and row.active and row.source == f"threat:rule{rid}" and row.direction == "inbound"
                assert "Brute force from one IP" in row.reason and "25 events in 5 min" in row.reason
                al = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "THREAT-POLICY-MATCH"))).scalars().all()
                assert len(al) == 1 and al[0].severity == 5 and al[0].entity == "203.0.113.200" and al[0].event_count == 25
                hits = (await db.execute(select(ThreatHits).where(ThreatHits.rule_id == rid).order_by(ThreatHits.id))).scalars().all()
                assert hits[-1].action == "blocked" and hits[-1].rule_name == "Brute force from one IP"
            P.reset_dedup()
            sw = await E.tick_poll()                                        # the window is still over threshold: deduped by the hit window
            async with get_async_session() as db:
                al = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "THREAT-POLICY-MATCH"))).scalars().all()
                assert len(al) == 1
            r = await c.get(f"/threat/rules/{rid}/hits", headers=h)
            assert len(r.json()["data"]) == 2
            r = await c.get("/threat/rules", headers=h)
            assert r.json()["data"][0]["hits"] == 2 and r.json()["data"][0]["hits_24h"] == 2

            # ── per-event process rule: ops, scope, priority, kill_process → 404 tolerated ──
            rule2 = {"name": "Office spawns shell", "event_type": "process", "priority": 1, "dry_run": False,
                     "conditions": {"op": "and", "items": [{"field": "process_name", "op": "in", "value": ["powershell.exe", "cmd.exe"]},
                                                           {"op": "or", "items": [{"field": "process_command_line", "op": "regex", "value": "-enc\\s+[A-Za-z0-9+/=]{20,}"},
                                                                                  {"field": "process_command_line", "op": "contains", "value": "downloadstring"}]}]},
                     "actions": [{"type": "kill_process"}, {"type": "block_software", "field": "process_sha256"}, {"type": "tag", "tag": "lolbin"},
                                 {"type": "alert", "severity": 4}],
                     "scope": {"agents": [AGENT]}}
            r = await c.post("/threat/rules", headers=h, json=rule2)
            assert r.status_code == 201, r.text
            rid2 = r.json()["data"]["id"]
            r = await c.post("/threat/rules", headers=h, json={**rule2, "name": "out of scope copy", "scope": {"agents": ["someone-else"]}})
            rid3 = r.json()["data"]["id"]
            P.invalidate()
            events = [{"category": "process", "process_name": "PowerShell.exe", "process_pid": 4242, "process_sha256": "c" * 64,
                       "process_command_line": "powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA", "timestamp": now.isoformat()},
                      {"category": "process", "process_name": "notepad.exe", "process_pid": 1, "process_command_line": "notepad"},
                      {"category": "network", "network_dst_ip": "203.0.113.5"}]
            n = await P.evaluate_batch(AGENT, events)
            assert n == 1
            async with get_async_session() as db:
                hit = (await db.execute(select(ThreatHits).where(ThreatHits.rule_id == rid2))).scalars().first()
                assert hit and hit.action == "blocked" and "lolbin" in hit.action_detail and hit.event["process_pid"] == 4242
                # merged tree: /response/kill exists and relays to the agent (no broker here → HTTP 503 recorded, never raised)
                assert "kill PowerShell.exe pid 4242" in hit.action_detail and ("HTTP 503" in hit.action_detail or "not available" in hit.action_detail)
                from models.response_model import SoftwareBlocks
                sw_row = (await db.execute(select(SoftwareBlocks).where(SoftwareBlocks.sha256 == "c" * 64, SoftwareBlocks.active.is_(True)))).scalars().first()
                assert sw_row and sw_row.name == "PowerShell.exe"
                assert not (await db.execute(select(ThreatHits).where(ThreatHits.rule_id == rid3))).scalars().first()   # scope kept it out
                al = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "THREAT-POLICY-MATCH"))).scalars().all()
                assert len(al) == 2
                sw_row.active = False
                await db.commit()
            r = await c.get("/threat/rules", headers=h)
            assert [x["id"] for x in r.json()["data"]] == [rid2, rid3, rid]        # priority order
            r = await c.delete(f"/threat/rules/{rid3}", headers=h)
            assert r.status_code == 200
            r = await c.get("/threat/hits?kind=rule&hours=1", headers=h)
            assert r.json()["data"]["by_action"] == {"dry_run": 1, "blocked": 2}
            # ── the leaf operators ────────────────────────────────────────────────────
            ev = {"a": "Hello World", "n": 7, "ip": "10.1.2.3", "none": None, "tags": ["x", "y"]}
            L = P.eval_leaf
            assert L({"field": "a", "op": "eq", "value": "hello world"}, ev) and L({"field": "a", "op": "ne", "value": "x"}, ev)
            assert L({"field": "a", "op": "contains", "value": "WORLD"}, ev) and not L({"field": "a", "op": "not_contains", "value": "world"}, ev)
            assert L({"field": "a", "op": "starts_with", "value": "hell"}, ev) and L({"field": "a", "op": "ends_with", "value": "world"}, ev)
            assert L({"field": "a", "op": "regex", "value": "^h.*d$"}, ev) and not L({"field": "a", "op": "regex", "value": "("}, ev)
            assert L({"field": "a", "op": "in", "value": ["hello world", "z"]}, ev) and L({"field": "a", "op": "not_in", "value": ["z"]}, ev)
            assert L({"field": "ip", "op": "cidr", "value": ["10.0.0.0/8"]}, ev) and not L({"field": "ip", "op": "cidr", "value": "192.168.0.0/16"}, ev)
            assert L({"field": "n", "op": "gt", "value": "6"}, ev) and L({"field": "n", "op": "lte", "value": 7}, ev) and not L({"field": "n", "op": "lt", "value": 7}, ev)
            assert L({"field": "none", "op": "not_exists"}, ev) and L({"field": "tags", "op": "exists"}, ev) and L({"field": "tags", "op": "contains", "value": "y"}, ev)
        finally:
            await c.aclose()
    asyncio.run(go())
