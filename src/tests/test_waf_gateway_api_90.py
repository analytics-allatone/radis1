"""WAF gateway API v9.0 — deployment truth (served_manifest on /bundle, also on 304;
serving from a 9.0 agent and from an older one), connectivity in /status, container /
connectivity log kinds, the live tail endpoint and the new _gw_out fields. Pure helpers
always; the end-to-end part against PostgreSQL only with WAF_IT_DB=1:

    cd src && set -a && . ../../gwlogs.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_waf_gateway_api_90.py -q
"""
import asyncio
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

IT = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")


def test_helpers():
    from api.v1.waf_gateway_api import connectivity_state, manifest_for_node, serving_items, LOG_KINDS
    assert {"container", "connectivity"} <= set(LOG_KINDS)
    m = manifest_for_node([{"site_id": 5, "hostname": "a.in", "served": True, "reason": "proxied", "https": True,
                            "certificate": {"id": 1}, "origins": ["http://x"]}, "junk"])
    assert m == [{"site_id": 5, "hostname": "a.in", "served": True, "reason": "proxied", "https": True, "certificate": {"id": 1}}]
    assert serving_items([{"site_id": "5", "hostname": "A.in", "https": 1}, {"https": True}, 7]) == \
        [{"site_id": 5, "hostname": "a.in", "https": True}]
    now = datetime.now(timezone.utc)
    lo = {"from": "2026-11-01T00:00:00Z", "to": "2026-11-01T19:00:00Z", "duration_s": 68400, "attempts": 6840,
          "errors": {"timeout": 4560, "no_route": 2280}, "cause": "timeout", "diagnosis": "firewall", "fix": "waf-firewall.sh apply",
          "secret": "dropped"}
    st = connectivity_state({"last_outage": lo, "outages_24h": 1, "current_failure_s": 0}, None, now)
    assert st["last_outage"]["errors"] == {"timeout": 4560, "no_route": 2280} and "secret" not in st["last_outage"]
    kept = connectivity_state({"outages_24h": "2", "current_failure_s": 12, "current": {"cause": "refused", "attempts": 2}}, st, now)
    assert kept["last_outage"]["duration_s"] == 68400 and kept["outages_24h"] == 2 and kept["current"]["cause"] == "refused"


@IT
def test_v90_gateway_flow_end_to_end():
    import httpx
    from sqlalchemy import delete, select
    from auth.jwt_auth import create_access_token
    from db.db import create_db_and_tables, get_async_session
    from main import app
    from models.waf_gateway_model import WafGatewayLogs
    from models.waf_model import WafGateways, WafHosts, WafSites

    tag = uuid.uuid4().hex[:6]
    tok = create_access_token({"id": 1, "email": f"it90-{tag}@bank.in", "role": "super_admin"})
    H = {"Authorization": f"Bearer {tok}"}

    async def gw_row(gid):
        async with get_async_session() as db:
            return await db.get(WafGateways, gid)

    async def go():
        await create_db_and_tables()
        tr = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=tr, base_url="http://test") as c:
            host = f"it90-{tag}.bank.in"
            r = await c.post("/api/v1/waf/sites", headers=H, json={"name": "IT90", "hostname": host,
                                                                  "upstream": "127.0.0.1:8099", "mode": "enforce", "tls": False})
            assert r.status_code in (200, 201), r.text
            sid = r.json()["data"]["id"]
            r = await c.post("/api/v1/waf/gateways", headers=H, json={"name": f"it90-{tag}"})
            assert r.status_code == 201, r.text
            gid, gtok = r.json()["data"]["id"], r.json()["data"]["token"]
            G = {"X-Gateway-Token": gtok}
            try:
                # ── /bundle records the manifest it handed out (also when answering 304)
                r = await c.get("/api/v1/waf-gateway/bundle?node=1&agent_version=9.0.0", headers=G)
                assert r.status_code == 200, r.text
                ver = r.json()["version"]
                g = await gw_row(gid)
                assert g.served_manifest_version == ver
                mine = [m for m in g.served_manifest if m["site_id"] == sid]
                assert len(mine) == 1 and set(mine[0]) == {"site_id", "hostname", "served", "reason", "https", "certificate"}
                assert (mine[0]["hostname"], mine[0]["served"], mine[0]["https"], mine[0]["certificate"]) == (host, True, False, None)
                async with get_async_session() as db:
                    x = await db.get(WafGateways, gid)
                    x.served_manifest, x.served_manifest_version = None, None
                    await db.commit()
                r = await c.get(f"/api/v1/waf-gateway/bundle?node=1&agent_version=9.0.0&have={ver}", headers=G)
                assert r.status_code == 304
                g = await gw_row(gid)
                assert g.served_manifest_version == ver and any(m["site_id"] == sid for m in g.served_manifest)

                # ── older agent (no serving): runs the manifest's version → served items become serving
                r = await c.post("/api/v1/waf-gateway/status", headers=G, json={"version": "other", "ok": True, "agent_version": "8.9.0"})
                assert r.status_code == 200
                assert (await gw_row(gid)).serving is None                      # different version: left alone
                r = await c.post("/api/v1/waf-gateway/status", headers=G, json={"version": ver, "ok": True, "agent_version": "8.9.0"})
                g = await gw_row(gid)
                assert g.serving_version == ver and g.serving_at is not None
                assert {"site_id": sid, "hostname": host, "https": False} in g.serving
                assert all(set(s) == {"site_id", "hostname", "https"} for s in g.serving)

                # ── 9.0 agent: serving as reported, connectivity stored and kept
                outage = {"from": "2026-11-01T00:00:00Z", "to": "2026-11-01T19:00:00Z", "duration_s": 68400, "attempts": 6840,
                          "errors": {"timeout": 4560, "no_route": 2280}, "cause": "timeout", "last_error": "timeout: timed out",
                          "url": "http://gl:8000/api/v1/waf-gateway/bundle",
                          "diagnosis": "connections to RADIS time out — the gateway host's firewall drops the container's outbound traffic",
                          "fix": "on the gateway host run `sudo bash waf-firewall.sh apply`"}
                r = await c.post("/api/v1/waf-gateway/status", headers=G, json={
                    "version": "v-running", "ok": True, "agent_version": "9.0.0", "serving_version": "v-running",
                    "serving": [{"site_id": sid, "hostname": host, "https": True}],
                    "connectivity": {"last_outage": outage, "outages_24h": 1, "current_failure_s": 0}})
                assert r.status_code == 200, r.text
                g = await gw_row(gid)
                assert g.serving == [{"site_id": sid, "hostname": host, "https": True}] and g.serving_version == "v-running"
                assert g.connectivity["last_outage"]["duration_s"] == 68400 and g.connectivity["outages_24h"] == 1
                r = await c.post("/api/v1/waf-gateway/status", headers=G, json={
                    "version": "v-running", "ok": True, "agent_version": "9.0.0", "serving": [],
                    "connectivity": {"last_outage": None, "outages_24h": 0, "current_failure_s": 0}})
                g = await gw_row(gid)
                assert g.serving == [] and g.serving_version == "v-running"                 # serving_version defaults to version
                assert g.connectivity["last_outage"]["cause"] == "timeout"                  # kept

                # ── _gw_out
                r = await c.get("/api/v1/waf/gateways", headers=H)
                row = next(x for x in r.json()["data"] if x["id"] == gid)
                assert row["serving"] == [] and row["serving_version"] == "v-running" and row["serving_at"]
                assert row["served_manifest_version"] == ver and any(m["site_id"] == sid for m in row["served_manifest"])
                assert row["connectivity"]["last_outage"]["fix"].startswith("on the gateway host")

                # ── /logs: container + connectivity kinds; /gateway-logs filters
                old = (datetime.now(timezone.utc) - timedelta(hours=19)).strftime("%Y-%m-%dT%H:%M:%SZ")
                r = await c.post("/api/v1/waf-gateway/logs", headers=G, json=[
                    {"ts": old, "kind": "container", "level": "warn", "count": 13680,
                     "message": f"upload paused 5 s: /logs: HTTP 0 timed out; it90-{tag} logs=1",
                     "detail": {"first_ts": old, "last_ts": "2026-11-01T19:00:00Z", "source": "agent", "last": "… logs=221"}},
                    {"kind": "connectivity", "level": "error", "message": f"RADIS was unreachable it90-{tag}", "detail": outage}])
                assert r.json() == {"received": 2, "stored": 2}
                r = await c.get("/api/v1/waf/gateway-logs", headers=H, params={"gateway_id": gid, "kind": "container", "level": "info"})
                items = r.json()["data"]["items"]
                assert len(items) == 1 and items[0]["count"] == 13680 and items[0]["detail"]["source"] == "agent"
                r = await c.get("/api/v1/waf/gateway-logs", headers=H, params={"gateway_id": gid, "kind": "connectivity", "level": "error"})
                assert [i["kind"] for i in r.json()["data"]["items"]] == ["connectivity"]
                r = await c.get("/api/v1/waf/gateway-logs", headers=H, params={"gateway_id": gid, "level": "info", "q": f"it90-{tag}"})
                bk = r.json()["data"]["by_kind"]                     # (sync entries match too: the search covers the gateway name)
                assert (bk["container"], bk["connectivity"]) == (13680, 1)

                # ── live tail: newest first page, then id cursor — late uploads with an old time included
                r = await c.get(f"/api/v1/waf/gateways/{gid}/logs/tail", headers=H)
                d = r.json()["data"]
                assert r.status_code == 200 and d["gateway"]["id"] == gid and d["more"] is False
                assert [i["kind"] for i in d["items"]][-2:] == ["container", "connectivity"]
                ids = [i["id"] for i in d["items"]]
                assert ids == sorted(ids) and d["last_id"] >= ids[-1]
                cursor = d["last_id"]
                r = await c.get(f"/api/v1/waf/gateways/{gid}/logs/tail", headers=H, params={"after_id": cursor})
                assert r.json()["data"]["items"] == [] and r.json()["data"]["last_id"] == cursor
                older = (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
                await c.post("/api/v1/waf-gateway/logs", headers=G, json=[
                    {"ts": older, "kind": "container", "level": "info", "message": "late line from the spool"},
                    {"kind": "container", "level": "error", "message": "bundle request failed: timed out"},
                    {"kind": "nginx", "level": "warn", "message": "an nginx line"}])
                r = await c.get(f"/api/v1/waf/gateways/{gid}/logs/tail", headers=H, params={"after_id": cursor, "limit": 2})
                d = r.json()["data"]
                assert [i["message"] for i in d["items"]] == ["late line from the spool", "bundle request failed: timed out"]
                assert d["more"] is True and d["items"][0]["ts"].startswith(older[:10])
                r = await c.get(f"/api/v1/waf/gateways/{gid}/logs/tail", headers=H, params={"after_id": d["last_id"]})
                assert [i["message"] for i in r.json()["data"]["items"]] == ["an nginx line"]
                r = await c.get(f"/api/v1/waf/gateways/{gid}/logs/tail", headers=H,
                                params={"after_id": cursor, "kind": "container", "level": "error"})
                assert [i["message"] for i in r.json()["data"]["items"]] == ["bundle request failed: timed out"]
                assert (await c.get(f"/api/v1/waf/gateways/{gid}/logs/tail", headers=H, params={"level": "loud"})).status_code == 400
                assert (await c.get("/api/v1/waf/gateways/987654/logs/tail", headers=H)).status_code == 404
                assert (await c.get(f"/api/v1/waf/gateways/{gid}/logs/tail")).status_code in (401, 403)
            finally:
                async with get_async_session() as db:
                    await db.execute(delete(WafGatewayLogs).where(WafGatewayLogs.gateway_id == gid))
                    await db.execute(delete(WafGateways).where(WafGateways.id == gid))
                    await db.execute(delete(WafHosts).where(WafHosts.name == host))
                    s = (await db.execute(select(WafSites).where(WafSites.id == sid))).scalars().first()
                    if s:
                        await db.delete(s)
                    await db.commit()

    asyncio.run(go())
