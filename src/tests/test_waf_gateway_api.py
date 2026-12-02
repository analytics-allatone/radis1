"""WAF gateway API v8.8 — pure helpers always; the end-to-end part against PostgreSQL only
with WAF_IT_DB=1 (DB_* pointing at a scratch database, e.g. s88_waf):

    cd src && python -m pytest tests/test_waf_gateway_api.py -q
    set -a; . ../../waf.env; set +a; WAF_IT_DB=1 python -m pytest tests/test_waf_gateway_api.py -q
"""
import asyncio
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

IT = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")


# ── pure helpers ─────────────────────────────────────────────────────────────
def test_versions_and_update_available():
    from api.v1.waf_gateway_api import update_available, version_tuple
    assert version_tuple("8.8.0") == (8, 8, 0) and version_tuple(None) == (0,)
    assert update_available(None, "8.8.0") and update_available("8.8.0", "8.8.1")
    assert not update_available("8.8.1", "8.8.0") and not update_available("8.8.0", None)


def test_rollup_merge_helpers():
    from api.v1.waf_gateway_api import merge_top, merge_hist, _top
    assert merge_top({"/a": 2}, {"/a": 1, "/b": 5}) == {"/b": 5, "/a": 3}
    assert merge_hist([1, 2], [0, 1, 4])[:3] == [1, 3, 4] and len(merge_hist(None, None)) == 11
    assert _top({"x" * 300: "3", "bad": "n/a", "zero": 0}) == {"x" * 200: 3}


def test_group_status():
    from api.v1.waf_ops_api import group_status

    def n(name, status="online", sync="in_sync", ha=None, ver="v1"):
        return {"id": name, "name": name, "status": status, "sync_state": sync, "applied_version": ver,
                "last_seen": "t", "node": {"ha_state": ha} if ha else {}}
    assert group_status([])["state"] == "empty"
    st = group_status([n("a", ha="MASTER"), n("b", ha="BACKUP")])
    assert st["state"] == "healthy" and st["master"] == "a" and st["consistent"]
    st = group_status([n("a"), n("b", status="offline")])
    assert st["state"] == "degraded" and "b offline" in st["detail"]
    st = group_status([n("a", status="error", sync="failing"), n("b", status="error", sync="failing")])
    assert st["state"] == "degraded" and "cannot apply" in st["detail"]       # still serving the previous config
    assert group_status([n("a", status="offline"), n("b", status="pending")])["state"] == "down"
    st = group_status([n("a", ha="MASTER"), n("b", ha="MASTER", ver="v2")])
    assert "split brain" in st["detail"] and not st["consistent"]


def test_pick_step_and_warning_sites():
    from api.v1.waf_ops_api import pick_step, site_of_warning
    assert [pick_step(s) for s in (900, 6 * 3600, 86400, 7 * 86400, 30 * 86400)] == [60, 300, 900, 3600, 14400]
    hosts = {"netbanking.bank.in": 5}
    assert site_of_warning("netbanking.bank.in: TLS is on but no active certificate", hosts) == 5
    assert site_of_warning("netbanking.bank.in pool core: backup servers are ignored", hosts) == 5
    assert site_of_warning("site 9: hostname 'x' is not a valid domain — skipped", hosts) == 9
    assert site_of_warning("blocklist: skipped invalid address", hosts) is None


def test_audit_action_names_and_secret_redaction():
    from api.v1.waf_audit import action_for, summarize
    assert action_for("POST", "/api/v1/waf/sites/5/rules") == ("waf.sites.rules.create", "5")
    assert action_for("PATCH", "/api/v1/waf/gateways/3") == ("waf.gateways.update", "3")
    assert action_for("POST", "/api/v1/waf/gateways/3/rotate") == ("waf.gateways.rotate", "3")
    assert action_for("POST", "/api/v1/waf/certificates/upload") == ("waf.certificates.upload", None)
    s = summarize(b'{"name": "x", "key_pem": "-----BEGIN PRIVATE KEY-----", "password": "p", "servers": ["a"]}')
    assert s == {"name": "x", "key_pem": "<redacted>", "password": "<redacted>", "servers": ["a"]}


def test_custom_rule_patterns_validated_on_save():
    from fastapi import HTTPException
    from api.v1.waf_api import clean_config
    assert clean_config("custom", {"pattern": "/?file=../../../../etc/shadow"})["match"] == "request_uri"
    assert clean_config("custom", {"pattern": "/admin/*"})["match"] == "path"
    with pytest.raises(HTTPException) as e:
        clean_config("custom", {"pattern": "admin bad"})
    assert "custom rule pattern" in e.value.detail
    with pytest.raises(HTTPException):
        clean_config("rate_limit", {"requests": 5, "per_seconds": 60, "path": "/a?x=1"})


def test_detection_rules_registered():
    from detections.engine import DEFAULT_RULES
    ids = {r["rule_id"] for r in DEFAULT_RULES}
    assert {"WAF-GATEWAY-DOWN", "WAF-GATEWAY-SYNC"} <= ids


# ── end to end against PostgreSQL ────────────────────────────────────────────
@IT
def test_gateway_flow_end_to_end():
    import httpx
    from sqlalchemy import delete, select
    from auth.jwt_auth import create_access_token
    from db.db import create_db_and_tables, get_async_session
    from main import app
    from models.audit_log_model import AuditLogs
    from models.waf_gateway_model import WafGatewayGroups, WafGatewayLogs, WafTrafficRollups
    from models.waf_model import WafGateways, WafSites
    from detections.waf_gateway_checks import check_waf_gateways, WAF_GATEWAY_RULES

    tag = uuid.uuid4().hex[:6]
    tok = create_access_token({"id": 1, "email": f"it-{tag}@bank.in", "role": "super_admin"})
    H = {"Authorization": f"Bearer {tok}"}

    async def go():
        await create_db_and_tables()
        tr = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=tr, base_url="http://test") as c:
            r = await c.post("/api/v1/waf/sites", headers=H, json={"name": "IT", "hostname": f"it-{tag}.bank.in",
                                                                  "upstream": "127.0.0.1:8099", "mode": "enforce", "tls": False})
            assert r.status_code in (200, 201), r.text
            sid = r.json()["data"]["id"]
            bad = await c.post(f"/api/v1/waf/sites/{sid}/rules", headers=H,
                               json={"kind": "custom", "name": "bad", "action": "block", "config": {"pattern": "admin bad"}})
            assert bad.status_code == 400 and "custom rule pattern" in bad.json()["detail"]
            r = await c.post("/api/v1/waf/gateway-groups", headers=H, json={"name": f"it-{tag}", "mode": "active_active",
                                                                           "site_ids": [sid], "virtual_ip": "203.0.113.9/24"})
            assert r.status_code == 201, r.text
            gid = r.json()["data"]["id"]
            toks = []
            for n in ("a", "b"):
                r = await c.post("/api/v1/waf/gateways", headers=H, json={"name": f"it-{tag}-{n}", "group_id": gid})
                toks.append(r.json()["data"]["token"])
            versions = []
            for i, t in enumerate(toks):
                G = {"X-Gateway-Token": t}
                b = await c.get(f"/api/v1/waf-gateway/bundle?node=1&agent_version=8.8.0&control_url=http://10.0.0.{i}:8000", headers=G)
                assert b.status_code == 200
                body = b.json()
                versions.append(body["version"])
                assert set(k for k in body["files"] if k.startswith("sites/")) == {f"sites/site-{sid}.conf"}   # group's sites only
                s = await c.post("/api/v1/waf-gateway/status", headers=G, json={
                    "version": body["version"], "ok": True, "agent_version": "8.8.0", "sync": {"result": "applied", "failures": 0},
                    "geo": {"loaded": i == 0, "file": "/etc/nginx/geoip/GeoLite2-City.mmdb" if i == 0 else None},
                    "node": {"hostname": f"n{i}", "ha_state": None}})
                assert s.json()["latest_version"]
            assert versions[0] == versions[1]                 # byte-identical bundle on every node of the group
            G = {"X-Gateway-Token": toks[0]}
            minute = datetime.now(timezone.utc).replace(second=0, microsecond=0).isoformat()
            part = {"ts": minute, "site_id": sid, "requests": 10, "blocked": 2, "bots_automation": 3, "s2xx": 8, "s4xx": 2,
                    "bytes_out": 1000, "rt_n": 10, "rt_sum": 200.0, "rt_max": 50.0, "hist": [0, 10] + [0] * 9,
                    "top_paths": {"/login": 6, "/": 4}, "top_countries": {"IN": 10}, "top_status": {"200": 8, "403": 2}}
            for _ in range(2):                                # a live minute arrives in two parts → one row
                r = await c.post("/api/v1/waf-gateway/rollups", headers=G, json=[part])
                assert r.json()["stored"] == 1
            r = await c.post("/api/v1/waf-gateway/logs", headers=G, json=[
                {"kind": "sync", "level": "error", "message": "configuration rejected by nginx -t",
                 "detail": {"nginx_test": "host not found in upstream \"x.invalid\""}},
                {"kind": "weird", "level": "loud", "message": "normalised"}])
            assert r.json()["stored"] == 2
            tr_ = (await c.get(f"/api/v1/waf/traffic?minutes=30&site_id={sid}", headers=H)).json()["data"]
            assert tr_["kpis"]["requests"] == 20 and tr_["kpis"]["blocked"] == 4 and tr_["kpis"]["bots"] == 6
            assert tr_["top"]["paths"][0] == {"key": "/login", "count": 12} and tr_["kpis"]["rt_p95"] is not None
            lg = (await c.get(f"/api/v1/waf/gateway-logs?hours=1&q=x.invalid&level=error", headers=H)).json()["data"]
            assert lg["total"] >= 1 and lg["items"][0]["detail"]["nginx_test"].startswith("host not found")
            lg = (await c.get(f"/api/v1/waf/gateway-logs?hours=1&q=normalised", headers=H)).json()["data"]
            assert lg["items"][0]["kind"] == "agent" and lg["items"][0]["level"] == "error"
            grp = [x for x in (await c.get("/api/v1/waf/gateway-groups", headers=H)).json()["data"]["groups"] if x["id"] == gid][0]
            assert grp["status"]["state"] == "healthy" and grp["status"]["consistent"] and len(grp["nodes"]) == 2
            gws = {g["name"]: g for g in (await c.get("/api/v1/waf/gateways", headers=H)).json()["data"]}
            assert gws[f"it-{tag}-a"]["geoip"] and not gws[f"it-{tag}-b"]["geoip"] and gws[f"it-{tag}-a"]["sync_state"] == "in_sync"
            au = (await c.get(f"/api/v1/waf/audit?hours=1&q=it-{tag}", headers=H)).json()["data"]["items"]
            acts = [x["action"] for x in au]
            assert acts.count("waf.gateway_group.create") == 1 and acts.count("waf.gateways.create") == 2
            assert any(x["action"] == "waf.sites.rules.create" and x["outcome"] == "failure" for x in
                       (await c.get(f"/api/v1/waf/audit?hours=1&actor=it-{tag}", headers=H)).json()["data"]["items"])
            cw = (await c.get("/api/v1/waf/config-warnings", headers=H)).json()["data"]
            assert isinstance(cw["sites"], list) and isinstance(cw["gateways"], list)

        # detection: node b stops syncing
        async with get_async_session() as db:
            b = (await db.execute(select(WafGateways).where(WafGateways.name == f"it-{tag}-b"))).scalars().first()
            b.last_seen = datetime.now(timezone.utc) - timedelta(minutes=10)
            await db.commit()
            raised = []

            async def fake_alert(db_, rule_id, rule, agent, entity, detail, **kw):
                raised.append((rule_id, agent, detail))
                return True
            rules = {r["rule_id"]: {**r, "enabled": True} for r in WAF_GATEWAY_RULES}
            await check_waf_gateways(db, rules, fake_alert)
            mine = [x for x in raised if x[1] == f"waf-gateway:it-{tag}-b"]
            assert mine and mine[0][0] == "WAF-GATEWAY-DOWN" and f"it-{tag}-a" in mine[0][2]   # HA peer still serving

        async with get_async_session() as db:                # clean up
            ids = [g.id for g in (await db.execute(select(WafGateways).where(WafGateways.name.like(f"it-{tag}-%")))).scalars().all()]
            await db.execute(delete(WafTrafficRollups).where(WafTrafficRollups.gateway_id.in_(ids)))
            await db.execute(delete(WafGatewayLogs).where(WafGatewayLogs.gateway_id.in_(ids)))
            await db.execute(delete(WafGateways).where(WafGateways.id.in_(ids)))
            await db.execute(delete(WafGatewayGroups).where(WafGatewayGroups.name == f"it-{tag}"))
            await db.execute(delete(AuditLogs).where(AuditLogs.actor_email == f"it-{tag}@bank.in"))
            site = (await db.execute(select(WafSites).where(WafSites.hostname == f"it-{tag}.bank.in"))).scalars().first()
            await db.commit()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
            await c.delete(f"/api/v1/waf/sites/{site.id}", headers=H)
    asyncio.run(go())
