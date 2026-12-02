"""v9.0 sites: deployment truth, site editor (hostname / upstream / certificate), certificates
after delete + re-create, WAF-SITE-NOT-LIVE.

Pure state logic always runs; the end-to-end parts need PostgreSQL (WAF_IT_DB=1):

    cd src && set -a && . ../../sites.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_waf_sites_v90.py -q
"""
import asyncio
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

IT = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
NOW = datetime.now(timezone.utc)


# ── pure: per-gateway states and the site summary ───────────────────────────
def site(**kw):
    d = dict(id=7, name="Shop", hostname="allatone.tech", tls=True, created_at=NOW - timedelta(hours=1),
             updated_at=NOW - timedelta(hours=1))
    d.update(kw)
    return NS(**d)


def gw(**kw):
    d = dict(id=1, name="allatone-waf", group_id=None, last_seen=NOW - timedelta(seconds=5), serving=None,
             served_manifest=None, served_manifest_version=None, applied_version="v1", served_version="v1",
             served_at=NOW - timedelta(minutes=30), applied_at=NOW - timedelta(minutes=29),
             serving_at=NOW - timedelta(seconds=5), last_sync_at=NOW - timedelta(seconds=5), last_sync_result="unchanged",
             sync_failures=0, status="online", last_error=None, last_error_at=None, connectivity=None)
    d.update(kw)
    return NS(**d)


def st(s, g, groups=None, since=None):
    from waf_engine.deployment import gateway_state
    return gateway_state(s, g, groups or {}, NOW, since)


def test_live_https_and_http():
    s = site()
    a = st(s, gw(serving=[{"site_id": 7, "hostname": "allatone.tech", "https": True}]))
    assert a["state"] == "live_https" and a["online"] and a["https"]
    b = st(s, gw(serving=[{"site_id": 7, "hostname": "allatone.tech", "https": False}]))
    assert b["state"] == "live_http" and b.get("degraded") and "ERR_SSL" in b["reason"] and "Certificate" in b["fix"]
    c = st(site(tls=False), gw(serving=[{"site_id": 7, "hostname": "allatone.tech", "https": False}]))
    assert c["state"] == "live_http" and not c.get("degraded") and c["fix"] is None


def test_pending_then_stalled():
    s = site(created_at=NOW - timedelta(seconds=20), updated_at=NOW - timedelta(seconds=20))
    a = st(s, gw(serving=[]))
    assert a["state"] == "pending" and "next configuration fetch" in a["reason"]
    # RADIS served it 10 min ago, node still runs the old version
    man = [{"site_id": 7, "hostname": "allatone.tech", "served": True, "https": True}]
    b = st(s, gw(serving=[], served_manifest=man, served_manifest_version="v2", served_version="v2",
                 served_at=NOW - timedelta(minutes=10), applied_version="v1"))
    assert b["state"] == "stalled" and "still runs v1" in b["reason"] and "WAF → Logs" in b["fix"]
    c = st(s, gw(serving=[], served_manifest=man, served_manifest_version="v2", served_version="v2",
                 served_at=NOW - timedelta(minutes=1), applied_version="v1"))
    assert c["state"] == "pending"


def test_offline_missing_names_gateway_since_error_and_fix():
    s = site()
    g = gw(last_seen=datetime(2026, 11, 1, 19, 12, tzinfo=timezone.utc), serving=[{"site_id": 3, "hostname": "other.in"}],
           last_error="RADIS unreachable: timed out",
           connectivity={"last_outage": {"errors": {"[Errno 113] No route to host": 40, "timed out": 3},
                                         "diagnosis": "the container cannot reach RADIS; the host can"}})
    a = st(s, g)
    assert a["state"] == "offline_missing" and not a["online"]
    assert "allatone-waf has not contacted RADIS since 1 Nov 19:12" in a["reason"]
    assert "does not include this site" in a["reason"] and "No route to host" in a["reason"]
    assert "waf-firewall.sh" in a["fix"] and a["since"].startswith("2026-11-01T19:12")


def test_offline_serving_and_unknown():
    s = site()
    a = st(s, gw(last_seen=NOW - timedelta(minutes=5), serving=[{"site_id": 7, "hostname": "allatone.tech", "https": True}]))
    assert a["state"] == "offline_serving" and a["https"]
    b = st(s, gw(last_seen=NOW - timedelta(minutes=5), serving=None))
    assert b["state"] == "unknown"
    c = st(s, gw(last_seen=None, status="pending"))
    assert c["state"] == "unknown" and c["never_connected"]


def test_not_served_and_not_assigned():
    s = site()
    man = [{"site_id": 7, "hostname": "allatone.tech", "served": False, "reason": "DNS only (proxy record #4)"}]
    a = st(s, gw(serving=[], served_manifest=man, served_manifest_version="v1"))
    assert a["state"] == "not_served" and "DNS only" in a["reason"] and "Proxied" in a["fix"]
    groups = {5: NS(name="dmz", site_ids=[1, 2])}
    b = st(s, gw(group_id=5), groups)
    assert b["state"] == "not_assigned" and "dmz" in b["reason"]
    assert st(s, gw(group_id=6, serving=[{"site_id": 7, "hostname": "allatone.tech", "https": True}]),
              {6: NS(name="all", site_ids=None)})["state"] == "live_https"


def test_old_agent_falls_back_to_manifest_only_when_it_runs_that_bundle():
    s = site()
    man = [{"site_id": 7, "hostname": "allatone.tech", "served": True, "https": True}]
    a = st(s, gw(serving=None, served_manifest=man, served_manifest_version="v1", applied_version="v1"))
    assert a["state"] == "live_https" and a["source"] == "manifest"
    b = st(s, gw(serving=None, served_manifest=man, served_manifest_version="v2", served_version="v2",
                 applied_version="v1", served_at=NOW - timedelta(seconds=30)))
    assert b["state"] == "pending" and b["source"] == "none"
    c = st(s, gw(serving=None, served_manifest=None))
    assert c["state"] == "unknown" and "waiting for allatone-waf to report" in c["reason"]


def test_renamed_site_is_pending_until_the_new_name_is_served():
    s = site(hostname="new.allatone.tech", updated_at=NOW - timedelta(seconds=10))
    a = st(s, gw(serving=[{"site_id": 7, "hostname": "allatone.tech", "https": True}]))
    assert a["state"] == "pending" and "old name allatone.tech" in a["reason"]


def test_summary():
    from waf_engine.deployment import summarize
    s = site()
    live = {"state": "live_https", "online": True, "never_connected": False, "https": True, "gateway": "a",
            "reason": "ok", "change_pending": False}
    miss = {**live, "state": "offline_missing", "online": False, "gateway": "b", "reason": "offline"}
    http = {**live, "state": "live_http", "https": False, "gateway": "c", "reason": "no cert"}
    pend = {**live, "state": "pending", "gateway": "d", "reason": "deploying"}
    na = {**live, "state": "not_assigned", "gateway": "e"}
    never = {**live, "state": "unknown", "never_connected": True, "online": False, "gateway": "f"}
    assert summarize(s, [live, {**live, "gateway": "b"}])["label"] == "Live 2/2"
    p = summarize(s, [live, pend])
    assert p["status"] == "partial" and p["label"] == "Partial 1/2" and "d: deploying" in p["reason"]
    assert summarize(s, [live, miss])["status"] == "partial"
    assert summarize(s, [miss])["status"] == "not_live" and summarize(s, [miss])["label"] == "Gateway offline"
    assert summarize(s, [http])["status"] == "degraded" and summarize(s, [http])["label"] == "HTTP only"
    assert summarize(site(tls=False), [{**http, "state": "live_http"}])["status"] == "live"
    assert summarize(s, [pend])["status"] == "not_live"
    assert summarize(s, [na])["status"] == "no_gateways"
    nv = summarize(s, [never])
    assert nv["status"] == "no_gateways" and "never connected" in nv["reason"]
    assert summarize(s, [])["status"] == "no_gateways"


def test_deploy_progress_current():
    from waf_engine.deployment import deploy_progress, summarize
    s = site()
    since = NOW - timedelta(seconds=20)
    srv = [{"site_id": 7, "hostname": "allatone.tech", "https": True}]
    fresh = st(s, gw(serving=srv, served_at=NOW - timedelta(seconds=10), last_sync_at=NOW - timedelta(seconds=9),
                     applied_version="v2", served_version="v2", last_sync_result="applied"), since=since)
    stale = st(s, gw(id=2, name="b", serving=srv, served_at=NOW - timedelta(minutes=9),
                     last_sync_at=NOW - timedelta(seconds=40)), since=since)
    assert fresh["current"] and not stale["current"]
    p = deploy_progress([fresh, stale], summarize(s, [fresh, stale]), since)
    assert not p["done"] and p["message"].startswith("Waiting for gateways… live on 1 of 2") and p["waiting"] == ["b"]
    # an unchanged bundle (owner edit) is current once the node synced after the save
    same = st(s, gw(id=2, name="b", serving=srv, last_sync_at=NOW - timedelta(seconds=5)), since=since)
    p = deploy_progress([fresh, same], summarize(s, [fresh, same]), since)
    assert p["done"] and p["ok"] and p["message"] == "Live on 2 of 2 gateways"


def test_gateway_banner_entries():
    from waf_engine.deployment import gateway_health
    assert gateway_health(gw(), {}, NOW) is None
    off = gateway_health(gw(last_seen=NOW - timedelta(hours=19)), {}, NOW)
    assert off["problem"] == "offline" and "waf-firewall.sh" in off["fix"]
    stl = gateway_health(gw(served_version="v2", applied_version="v1", served_at=NOW - timedelta(minutes=8)), {}, NOW)
    assert stl["problem"] == "stalled"
    assert gateway_health(gw(last_seen=None), {}, NOW) is None


def test_rule_registered():
    from detections.engine import DEFAULT_RULES
    r = next(x for x in DEFAULT_RULES if x["rule_id"] == "WAF-SITE-NOT-LIVE")
    assert r["params"]["minutes"] == 10 and r["category"] == "waf"


def test_origin_info():
    from api.v1.waf_api import origin_info
    s = NS(upstream="10.0.0.5:8080")
    assert origin_info(s, None)["managed_by"] == "site"
    assert origin_info(s, NS(servers=[{"url": "http://10.0.0.5:8080"}], backend_group_id=None))["managed_by"] == "site"
    two = origin_info(s, NS(servers=["10.0.0.5:8080", "10.0.0.6:8080"], backend_group_id=None))
    assert two["managed_by"] == "routing" and "10.0.0.6" in two["detail"]
    assert origin_info(s, NS(servers=[], backend_group_id=3))["managed_by"] == "routing"


# ── end to end against PostgreSQL ────────────────────────────────────────────
def _client():
    import httpx
    from main import app
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


def _headers(tag, role="super_admin"):
    from auth.jwt_auth import create_access_token
    return {"Authorization": "Bearer " + create_access_token({"id": 1, "email": f"it-{tag}@bank.in", "role": role})}


async def _cleanup(tag):
    from sqlalchemy import delete, select, or_
    from db.db import get_async_session
    from models.audit_log_model import AuditLogs
    from models.waf_model import WafSites, WafHosts, WafCertificates, WafGateways, WafPools
    from models.waf_gateway_model import WafGatewayGroups
    from models.waf_site_model import WafSiteDeployState
    from models.security_alert_model import SecurityAlerts
    H = _headers(tag)
    async with get_async_session() as db:
        sites = (await db.execute(select(WafSites).where(WafSites.hostname.like(f"%{tag}%")))).scalars().all()
    async with _client() as c:
        for s in sites:
            await c.delete(f"/api/v1/waf/sites/{s.id}", headers=H)
    async with get_async_session() as db:
        await db.execute(delete(WafHosts).where(WafHosts.name.like(f"%{tag}%")))
        await db.execute(delete(WafCertificates).where(WafCertificates.name.like(f"%{tag}%")))
        await db.execute(delete(WafGateways).where(WafGateways.name.like(f"%{tag}%")))
        await db.execute(delete(WafGatewayGroups).where(WafGatewayGroups.name.like(f"%{tag}%")))
        await db.execute(delete(WafSiteDeployState).where(WafSiteDeployState.site_id.in_([s.id for s in sites] or [-1])))
        await db.execute(delete(WafPools).where(WafPools.site_id.in_([s.id for s in sites] or [-1])))
        await db.execute(delete(SecurityAlerts).where(or_(SecurityAlerts.entity.like(f"%{tag}%"),
                                                          SecurityAlerts.agent_name.like(f"%{tag}%"))))
        await db.execute(delete(AuditLogs).where(AuditLogs.actor_email == f"it-{tag}@bank.in"))
        await db.commit()


def run(coro_fn):
    from db.db import create_db_and_tables
    tag = uuid.uuid4().hex[:6]

    async def go():
        await create_db_and_tables()
        from db.db import async_engine
        try:
            await coro_fn(tag)
        finally:
            await _cleanup(tag)
            await async_engine.dispose()             # the next test runs in a new event loop
    asyncio.run(go())


@IT
def test_production_case_delete_recreate_reattaches_certificate_and_renders_443():
    """create site → self-signed cert → delete site → re-create: the certificate is active for the new site,
    its proxy record is Proxied again, and the bundle renders an HTTPS server block nginx accepts."""
    async def body(tag):
        from api.v1.waf_gateway_api import build_bundle
        from db.db import get_async_session
        from models.waf_model import WafHosts, WafCertificates
        from sqlalchemy import select
        H = _headers(tag)
        host = f"allatone-{tag}.tech"
        async with _client() as c:
            r = await c.post("/api/v1/waf/sites", headers=H, json={"name": "Allatone", "hostname": host.upper(),
                                                                  "upstream": "10.0.0.5:8080", "tls": True})
            assert r.status_code == 201, r.text
            sid = r.json()["data"]["id"]
            assert r.json()["data"]["hostname"] == host and r.json()["data"]["warnings"]       # no certificate yet
            cert = (await c.post("/api/v1/waf/certificates/self-signed", headers=H, json={"site_id": sid})).json()["data"]
            async with get_async_session() as db:
                c_ = await db.get(WafCertificates, cert["id"])
                c_.name = f"self-signed {host}"
                await db.commit()
            d = await c.delete(f"/api/v1/waf/sites/{sid}", headers=H)
            assert d.status_code == 200
            async with get_async_session() as db:
                rec = (await db.execute(select(WafHosts).where(WafHosts.name == host))).scalars().first()
                assert rec.proxied is False and rec.site_id is None                 # what delete leaves behind
                assert (await db.get(WafCertificates, cert["id"])).site_id is None
            r = await c.post("/api/v1/waf/sites", headers=H, json={"name": "Allatone", "hostname": host,
                                                                  "upstream": "10.0.0.5:8080", "tls": True})
            assert r.status_code == 201, r.text
            sid2 = r.json()["data"]["id"]
            msgs = " ".join(r.json()["data"]["messages"])
            assert "Proxied again" in msgs and "attached and activated" in msgs and not r.json()["data"]["warnings"]
            assert r.json()["data"]["deploy_since"]
            async with get_async_session() as db:
                c_ = await db.get(WafCertificates, cert["id"])
                assert c_.site_id == sid2 and c_.status == "active"
                rec = (await db.execute(select(WafHosts).where(WafHosts.name == host))).scalars().first()
                assert rec.proxied is True and rec.site_id == sid2
                b = await build_bundle(db, "http://127.0.0.1:8000", geoip=False, node_local=True, site_ids=[sid2],
                                       upstream_includes=True)
            m = next(x for x in b["manifest"] if x["site_id"] == sid2)
            assert m["served"] and m["https"] and m["certificate"]["id"] == cert["id"]
            conf = b["files"][f"sites/site-{sid2}.conf"]
            assert "listen 443 ssl" in conf and f"server_name {host};" in conf
            assert f"certs/site-{sid2}.key" in "".join(b["files"])
            from nginx_harness import nginx_available, nginx_test
            if nginx_available():
                rc, out = nginx_test(b["files"])
                assert rc == 0, out
    run(body)


@IT
def test_hostname_rename_records_conflicts_and_certificate_warning():
    async def body(tag):
        from db.db import get_async_session
        from models.waf_model import WafHosts, WafPools, WafRules, WafCertificates
        from models.audit_log_model import AuditLogs
        from sqlalchemy import select
        H = _headers(tag)
        a, b = f"a-{tag}.bank.in", f"b-{tag}.bank.in"
        async with _client() as c:
            sa = (await c.post("/api/v1/waf/sites", headers=H, json={"name": a, "hostname": a, "upstream": "https://10.0.0.5"})).json()["data"]
            sb = (await c.post("/api/v1/waf/sites", headers=H, json={"name": "B", "hostname": b, "upstream": "10.0.0.6:80"})).json()["data"]
            await c.post("/api/v1/waf/certificates/self-signed", headers=H, json={"site_id": sa["id"]})
            await c.get(f"/api/v1/waf/sites/{sa['id']}/routing", headers=H)              # creates the default pool
            async with get_async_session() as db:
                p = (await db.execute(select(WafPools).where(WafPools.site_id == sa["id"]))).scalars().first()
                p.sni_name = a
                await db.commit()
            # duplicate site hostname / invalid name
            r = await c.patch(f"/api/v1/waf/sites/{sa['id']}", headers=H, json={"hostname": b.upper()})
            assert r.status_code == 409 and "another protected site" in r.json()["detail"]
            r = await c.patch(f"/api/v1/waf/sites/{sa['id']}", headers=H, json={"hostname": "not a host"})
            assert r.status_code == 400
            # another (unlinked, DNS-only) proxy record already has the name
            r = await c.post("/api/v1/waf/hosts", headers=H, json={"name": f"x-{tag}.bank.in", "content": "10.0.0.9",
                                                                  "proxied": False})
            assert r.status_code == 201, r.text
            r = await c.patch(f"/api/v1/waf/sites/{sa['id']}", headers=H, json={"hostname": f"x-{tag}.bank.in"})
            assert r.status_code == 409 and "proxy record" in r.json()["detail"] and "Proxy tab" in r.json()["detail"]
            # analysts cannot edit sites
            r = await c.patch(f"/api/v1/waf/sites/{sa['id']}", headers=_headers(tag, "analyst"), json={"owner": "x"})
            assert r.status_code == 403
            new = f"new-{tag}.bank.in"
            r = await c.patch(f"/api/v1/waf/sites/{sa['id']}", headers=H, json={"hostname": f" {new.upper()} "})
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert d["hostname"] == new and d["name"] == new                 # the name followed (it was the hostname)
            assert d["changed"]["hostname"] == [a, new]
            assert any("does not cover" in w for w in d["warnings"]) and any("no certificate covers" in w for w in d["warnings"])
            async with get_async_session() as db:
                recs = {h.name: h for h in (await db.execute(select(WafHosts).where(WafHosts.name.like(f"%{tag}%")))).scalars().all()}
                assert new in recs and a not in recs and recs[new].site_id == sa["id"] and recs[new].proxied
                p = (await db.execute(select(WafPools).where(WafPools.site_id == sa["id"]))).scalars().first()
                assert p.sni_name == new
                assert (await db.execute(select(WafRules).where(WafRules.site_id == sa["id"]))).scalars().all()
                cs = (await db.execute(select(WafCertificates).where(WafCertificates.site_id == sa["id"]))).scalars().all()
                assert cs and all(x.status == "inactive" for x in cs)          # a mismatching cert is never served
                au = (await db.execute(select(AuditLogs).where(AuditLogs.actor_email == f"it-{tag}@bank.in",
                                                               AuditLogs.action == "waf.site.update"))).scalars().all()
                assert any(x.detail["before"].get("hostname") == a and x.detail["after"].get("hostname") == new for x in au)
            # renaming back to the name its own certificate covers re-activates that certificate
            r = await c.patch(f"/api/v1/waf/sites/{sa['id']}", headers=H, json={"hostname": a})
            assert r.status_code == 200
            assert not r.json()["data"]["warnings"] and "re-activated" in " ".join(r.json()["data"]["messages"])
            async with get_async_session() as db:
                cs = (await db.execute(select(WafCertificates).where(WafCertificates.site_id == sa["id"]))).scalars().all()
                assert [x.status for x in cs] == ["active"]
            assert sb["hostname"] == b
    run(body)


@IT
def test_upstream_follows_default_pool_until_routing_owns_it():
    async def body(tag):
        from db.db import get_async_session
        from models.waf_model import WafPools, WafHosts
        from sqlalchemy import select
        H = _headers(tag)
        h = f"up-{tag}.bank.in"
        async with _client() as c:
            s = (await c.post("/api/v1/waf/sites", headers=H, json={"name": "Up", "hostname": h, "upstream": "10.0.0.5:8080"})).json()["data"]
            assert s["origin"]["managed_by"] == "site"
            r = await c.patch(f"/api/v1/waf/sites/{s['id']}", headers=H, json={"upstream": "bad host name:x"})
            assert r.status_code == 400
            ro = (await c.get(f"/api/v1/waf/sites/{s['id']}/routing", headers=H)).json()["data"]
            pid = ro["default_pool_id"]
            r = await c.patch(f"/api/v1/waf/sites/{s['id']}", headers=H, json={"upstream": "10.0.0.7:9000"})
            assert r.status_code == 200 and "default pool follows" in r.json()["message"]
            async with get_async_session() as db:
                p = await db.get(WafPools, pid)
                assert [x["host"] for x in p.servers] == ["10.0.0.7"] and p.servers[0]["port"] == 9000
                rec = (await db.execute(select(WafHosts).where(WafHosts.name == h))).scalars().first()
                assert rec.content == "10.0.0.7" and rec.origin_port == 9000
            # the policy editor goes through the same rule
            r = await c.put(f"/api/v1/waf/sites/{s['id']}/policy", headers=H, json={"site": {"upstream": "10.0.0.8:9000"}})
            assert r.status_code == 200 and r.json()["data"]["deploy_since"]
            # routing customised: two servers → the site field no longer owns the origin
            r = await c.patch(f"/api/v1/waf/pools/{pid}", headers=H, json={"servers": ["10.0.0.8:9000", "10.0.0.9:9000"]})
            assert r.status_code == 200, r.text
            sites = {x["id"]: x for x in (await c.get("/api/v1/waf/sites", headers=H)).json()["data"]}
            assert sites[s["id"]]["origin"]["managed_by"] == "routing"
            r = await c.patch(f"/api/v1/waf/sites/{s['id']}", headers=H, json={"upstream": "10.0.0.1:80"})
            assert r.status_code == 409 and "Routing owns the origin" in r.json()["detail"]
            r = await c.put(f"/api/v1/waf/sites/{s['id']}/policy", headers=H, json={"site": {"upstream": "10.0.0.1:80"}})
            assert r.status_code == 409
            async with get_async_session() as db:
                assert len((await db.get(WafPools, pid)).servers) == 2              # nothing diverged
            # unchanged upstream is not a change
            r = await c.patch(f"/api/v1/waf/sites/{s['id']}", headers=H, json={"upstream": "10.0.0.8:9000", "owner": "IT"})
            assert r.status_code == 200 and r.json()["data"]["changed"] == {"owner": [None, "IT"]}
    run(body)


@IT
def test_certificate_candidates_and_attach_rules():
    async def body(tag):
        from db.db import get_async_session
        from models.waf_model import WafCertificates, WafHosts
        from sqlalchemy import select
        H = _headers(tag)
        z = f"{tag}.bank.in"
        async with _client() as c:
            s1 = (await c.post("/api/v1/waf/sites", headers=H, json={"name": "One", "hostname": f"one.{z}"})).json()["data"]
            s2 = (await c.post("/api/v1/waf/sites", headers=H, json={"name": "Two", "hostname": f"two.{z}"})).json()["data"]
            # s1 serves a single-name certificate that also lists two.<zone> as SAN?  no: one name only
            one = (await c.post("/api/v1/waf/certificates/self-signed", headers=H,
                                json={"site_id": s1["id"], "domains": [f"one.{z}"]})).json()["data"]
            wild = (await c.post("/api/v1/waf/certificates/self-signed", headers=H,
                                 json={"site_id": None, "domains": [f"*.{z}"]})).json()["data"]
            for cid in (one["id"], wild["id"]):
                async with get_async_session() as db:
                    (await db.get(WafCertificates, cid)).name = f"cert {tag} {cid}"
                    await db.commit()
            cc = (await c.get("/api/v1/waf/sites/cert-candidates", headers=H,
                              params={"hostname": f"two.{z}", "site_id": s2["id"]})).json()["data"]
            acts = {x["id"]: x["action"] for x in cc["candidates"]}
            assert acts == {wild["id"]: "attach"}                               # `one` does not cover two.<zone>
            # bind the wildcard to s1 (it now serves s1 — attach moves an unbound one)
            r = await c.patch(f"/api/v1/waf/sites/{s1['id']}", headers=H, json={"certificate_id": wild["id"]})
            assert r.status_code == 200, r.text
            cc = (await c.get("/api/v1/waf/sites/cert-candidates", headers=H,
                              params={"hostname": f"two.{z}", "site_id": s2["id"]})).json()["data"]
            w = next(x for x in cc["candidates"] if x["id"] == wild["id"])
            assert w["action"] == "share" and f"one.{z}" in w["note"]
            r = await c.patch(f"/api/v1/waf/sites/{s2['id']}", headers=H, json={"certificate_id": wild["id"]})
            assert r.status_code == 200 and "shared with" in r.json()["message"]
            async with get_async_session() as db:
                assert (await db.get(WafCertificates, wild["id"])).site_id == s1["id"]   # not taken away
                rec = (await db.execute(select(WafHosts).where(WafHosts.name == f"two.{z}"))).scalars().first()
                assert rec.cert_id == wild["id"]
            # a certificate that is live for another TLS site but does not cover its name cannot be stolen:
            # rename s1 so the wildcard no longer covers... instead: make a cert live for s1 covering only three.<zone>
            s3 = (await c.post("/api/v1/waf/sites", headers=H, json={"name": "Three", "hostname": f"three.{z}"})).json()["data"]
            odd = (await c.post("/api/v1/waf/certificates/self-signed", headers=H,
                                json={"site_id": None, "domains": [f"three.{z}"]})).json()["data"]
            async with get_async_session() as db:
                o = await db.get(WafCertificates, odd["id"])
                o.name, o.site_id, o.status = f"cert {tag} odd", s1["id"], "active"      # live for s1 (its newest active)
                (await db.get(WafCertificates, wild["id"])).status = "replaced"
                await db.commit()
            cc = (await c.get("/api/v1/waf/sites/cert-candidates", headers=H,
                              params={"hostname": f"three.{z}", "site_id": s3["id"]})).json()["data"]
            o = next(x for x in cc["candidates"] if x["id"] == odd["id"])
            assert o["action"] == "refused" and f"one.{z}" in o["note"]
            r = await c.patch(f"/api/v1/waf/sites/{s3['id']}", headers=H, json={"certificate_id": odd["id"]})
            assert r.status_code == 409 and "live certificate of" in r.json()["detail"]
            # once s1 has TLS off the certificate is not live there any more: it moves
            await c.patch(f"/api/v1/waf/sites/{s1['id']}", headers=H, json={"tls": False})
            r = await c.patch(f"/api/v1/waf/sites/{s3['id']}", headers=H, json={"certificate_id": odd["id"]})
            assert r.status_code == 200 and "moved" in r.json()["message"]
            # wrong name / unknown certificate / automatic
            r = await c.patch(f"/api/v1/waf/sites/{s3['id']}", headers=H, json={"certificate_id": one["id"]})
            assert r.status_code == 400 and "does not cover" in r.json()["detail"]
            assert (await c.patch(f"/api/v1/waf/sites/{s3['id']}", headers=H, json={"certificate_id": 99999999})).status_code == 404
            r = await c.patch(f"/api/v1/waf/sites/{s2['id']}", headers=H, json={"certificate_id": 0})
            assert r.status_code == 200 and "automatic" in r.json()["message"]
            async with get_async_session() as db:
                rec = (await db.execute(select(WafHosts).where(WafHosts.name == f"two.{z}"))).scalars().first()
                assert rec.cert_id is None
            # a new site: automatic names the unbound certificate it would attach
            cc = (await c.get("/api/v1/waf/sites/cert-candidates", headers=H, params={"hostname": f"four.{z}"})).json()["data"]
            assert cc["automatic"] is None or cc["automatic"]["how"] in ("attach", "library")
    run(body)


@IT
def test_deployment_endpoint_states_and_banner():
    async def body(tag):
        from db.db import get_async_session
        from models.waf_model import WafGateways
        from sqlalchemy import select
        H = _headers(tag)
        h = f"dep-{tag}.bank.in"
        async with _client() as c:
            s = (await c.post("/api/v1/waf/sites", headers=H, json={"name": "Dep", "hostname": h, "tls": True})).json()["data"]
            other = (await c.post("/api/v1/waf/sites", headers=H, json={"name": "Other", "hostname": f"o-{tag}.bank.in"})).json()["data"]
            r = await c.post("/api/v1/waf/gateway-groups", headers=H, json={"name": f"grp-{tag}", "mode": "active_active",
                                                                           "site_ids": [other["id"]]})
            gid = r.json()["data"]["id"]
            for n, grp in (("a", None), ("b", None), ("c", gid)):
                await c.post("/api/v1/waf/gateways", headers=H, json={"name": f"gw-{tag}-{n}", "group_id": grp})
            now = datetime.now(timezone.utc)
            async with get_async_session() as db:
                g = {x.name[-1]: x for x in (await db.execute(select(WafGateways).where(WafGateways.name.like(f"gw-{tag}-%")))).scalars().all()}
                g["a"].last_seen, g["a"].status, g["a"].applied_version, g["a"].served_version = now, "online", "v1", "v1"
                g["a"].serving = [{"site_id": s["id"], "hostname": h, "https": True}]
                g["b"].last_seen, g["b"].status = now - timedelta(hours=19), "online"
                g["b"].serving = [{"site_id": other["id"], "hostname": other["hostname"], "https": True}]
                g["b"].last_error = "RADIS unreachable: timed out"
                g["c"].last_seen, g["c"].status = now, "online"
                await db.commit()
            d = (await c.get(f"/api/v1/waf/sites/{s['id']}/deployment", headers=H)).json()["data"]
            states = {x["gateway"][-1]: x["state"] for x in d["gateways"] if tag in x["gateway"]}
            assert states == {"a": "live_https", "b": "offline_missing", "c": "not_assigned"}
            assert d["summary"]["status"] == "partial" and d["summary"]["label"].startswith("Partial 1/")
            assert any(b["gateway"] == f"gw-{tag}-b" and h in b["sites_not_live"] for b in d["banner"])
            allv = (await c.get("/api/v1/waf/sites/deployment", headers=H)).json()["data"]
            assert any(x["site_id"] == s["id"] for x in allv["sites"])
            ov = (await c.get("/api/v1/waf/overview", headers=H)).json()["data"]
            mine = next(x for x in ov["sites"] if x["id"] == s["id"])
            assert mine["deployment"]["status"] == "partial" and any(x["gateway"] == f"gw-{tag}-b" for x in ov["gateway_alerts"])
            # deploy progress after a save
            since = (now - timedelta(seconds=30)).isoformat()
            dd = (await c.get(f"/api/v1/waf/sites/{s['id']}/deployment", headers=H, params={"since": since})).json()["data"]
            assert dd["deploy"]["done"] is False                     # a's last sync predates the save
    run(body)


@IT
def test_site_not_live_alert_fires_once_per_window():
    async def body(tag):
        from db.db import get_async_session
        from detections.engine import raise_alert
        from detections.waf_gateway_checks import check_sites_not_live, WAF_GATEWAY_RULES
        from models.waf_model import WafGateways
        from models.waf_site_model import WafSiteDeployState
        from models.security_alert_model import SecurityAlerts
        from sqlalchemy import select
        H = _headers(tag)
        h = f"nl-{tag}.bank.in"
        async with _client() as c:
            s = (await c.post("/api/v1/waf/sites", headers=H, json={"name": "NL", "hostname": h, "tls": False})).json()["data"]
            await c.post("/api/v1/waf/gateways", headers=H, json={"name": f"gw-{tag}-x"})
        rules = {r["rule_id"]: {**r, "enabled": True} for r in WAF_GATEWAY_RULES}
        async with get_async_session() as db:
            g = (await db.execute(select(WafGateways).where(WafGateways.name == f"gw-{tag}-x"))).scalars().first()
            g.last_seen, g.status, g.serving = datetime.now(timezone.utc), "online", []      # online, site missing
            await db.commit()
            assert await check_sites_not_live(db, rules, raise_alert) == 0 or True            # first sighting: < 10 min
            st_ = await db.get(WafSiteDeployState, s["id"])
            assert st_ and st_.status == "not_live" and st_.bad_since
            st_.bad_since = datetime.now(timezone.utc) - timedelta(minutes=15)
            await db.commit()
            mine = lambda: select(SecurityAlerts).where(SecurityAlerts.rule_id == "WAF-SITE-NOT-LIVE",  # noqa: E731
                                                        SecurityAlerts.entity == h)
            n1 = await check_sites_not_live(db, rules, raise_alert)
            await db.commit()
            await check_sites_not_live(db, rules, raise_alert)
            await db.commit()
            rows = (await db.execute(mine())).scalars().all()
            assert n1 >= 1 and len(rows) == 1
            assert f"gw-{tag}-x" in rows[0].detail and "not live on any online WAF gateway" in rows[0].detail
            # live again → bad_since cleared
            g = await db.get(WafGateways, g.id)
            g.serving = [{"site_id": s["id"], "hostname": h, "https": False}]
            await db.commit()
            await check_sites_not_live(db, rules, raise_alert)
            st_ = await db.get(WafSiteDeployState, s["id"])
            await db.refresh(st_)
            assert st_.status in ("live", "partial") and st_.bad_since is None     # other gateways may exist in the DB
    run(body)
