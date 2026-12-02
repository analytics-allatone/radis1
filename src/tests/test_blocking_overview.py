"""Blocking dashboard (v8.9): pure helpers always; the aggregation against PostgreSQL only with
BLOCKING_IT_DB=1 (DB_* pointing at a scratch database, e.g. s89_blocking):

    cd src && python -m pytest tests/test_blocking_overview.py -q
    set -a; . ../../blocking.env; set +a; BLOCKING_IT_DB=1 python -m pytest tests/test_blocking_overview.py -q

The end-to-end test seeds one blocked item of EVERY kind (blocklist IP with agents in scope, an
address only on a site deny list, a country, a path, a managed category, a software block, an AI
provider block, an email block) plus the gateways, sites, agents and attempt rows that decide the
enforcement state, checks the derived rows, unblocks everything through the API, checks the
"unblocked" rows with their audit trail and re-blocks one item (Undo). Everything is tagged and
removed afterwards.
"""
import asyncio
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from response import blocking_overview as bo          # noqa: E402

IT = pytest.mark.skipif(os.getenv("BLOCKING_IT_DB") != "1", reason="needs a scratch PostgreSQL (BLOCKING_IT_DB=1)")
NOW = datetime.now(timezone.utc)


# ── pure helpers ─────────────────────────────────────────────────────────────
def test_keys():
    assert bo.item_key("ip", "203.0.113.7") == "ip:203.0.113.7"
    assert bo.split_key("path:/admin/*") == ("path", "/admin/*")
    assert bo.split_key("ai_provider:pc-1/OpenAI API") == ("ai_provider", "pc-1/OpenAI API")
    for bad in ("", "ip", "planet:x", ":x"):
        with pytest.raises(ValueError):
            bo.split_key(bad)


def test_path_glob():
    rx = bo._glob_re("/admin/*")
    assert rx.match("/admin/login") and rx.match("/admin/") and not rx.match("/public/admin/x")
    assert bo._glob_re("/wp-login.php").match("/wp-login.php") and not bo._glob_re("/wp-login.php").match("/wp-login.php2")
    assert bo._glob_re("/api/*/debug?x=1").match("/api/v1/debug")


def _gw(**kw):
    base = {"id": 1, "name": "gw-a", "live": True, "status": "online", "group": None, "served_version": "v2",
            "applied_version": "v2", "served_at": NOW - timedelta(seconds=5), "applied_at": NOW - timedelta(seconds=3),
            "last_seen": NOW, "failing": False, "last_error": None, "agent_version": "8.9.0", "geoip": True, "sites": {1}}
    return {**base, **kw}


def test_gateway_state():
    since = NOW - timedelta(minutes=1)
    assert bo.gateway_state(_gw(), since)["state"] == "applied"
    assert bo.gateway_state(_gw(served_at=NOW - timedelta(minutes=5)), since)["state"] == "pending"      # fetched before the change
    assert bo.gateway_state(_gw(applied_version="v1"), since)["state"] == "pending"                      # served, not reloaded
    assert bo.gateway_state(_gw(live=False, status="offline"), since)["state"] == "offline"
    assert bo.gateway_state(_gw(failing=True, last_error="nginx -t failed"), since)["note"] == "nginx -t failed"
    assert bo.gateway_state(_gw(geoip=False), since, needs_geo=True)["state"] == "no_geoip"
    assert bo.gateway_state(_gw(geoip=False), since)["state"] == "applied"
    assert bo.gateway_state(_gw(status="pending", live=False), since)["state"] == "pending"


def test_verdict_states():
    ok_gw = [{"state": "applied"}]
    ok_site = [{"enforced": True}]
    ag_ok = [{"status": "enforced"}]
    ag_pend = [{"status": "pending"}]
    v = bo._verdict(ok_gw, ok_site, ag_ok, [], needs_gateways=True, needs_agents=True)
    assert v["state"] == "enforced" and v["enforcing"] == ["1 gateway · 1 site", "1 agent"]
    v = bo._verdict(ok_gw, ok_site, ag_pend, [], needs_gateways=True, needs_agents=True)
    assert v["state"] == "partial" and v["pending"] == ["1 agent pending"]
    v = bo._verdict([{"state": "pending"}], [{"enforced": False}], [], [], needs_gateways=True, needs_agents=False)
    assert v["state"] == "pending"
    v = bo._verdict([], [], [], ["scope is perimeter only — no endpoint agent enforces it"], needs_gateways=True, needs_agents=False)
    assert v["state"] == "not_enforced" and v["reasons"][0].startswith("scope is perimeter only")
    v = bo._verdict([], [], [], [], needs_gateways=False, needs_agents=False, server={"enforced": True, "label": "email policy server"})
    assert v["state"] == "enforced" and v["enforcing"] == ["email policy server"]
    v = bo._verdict([], [], [], [], needs_gateways=False, needs_agents=False, server={"enforced": False, "note": "no email connector configured"})
    assert v["state"] == "not_enforced" and v["reasons"] == ["no email connector configured"]
    # a site in monitor mode never counts as enforcing, even with a gateway applied
    v = bo._verdict(ok_gw, [{"enforced": False}], [], ["x is in monitor mode"], needs_gateways=True, needs_agents=False)
    assert v["state"] == "not_enforced"


def test_filter_sort_and_compact():
    def it(key, state, total=0, **kw):
        return {"key": key, "type": key.split(":")[0], "value": key.split(":", 1)[1], "label": key.split(":", 1)[1],
                "state": state, "attempts": {"total": total}, "sites": [{"hostname": "app.bank.in", "site_id": 1}],
                "gateways": [{"name": "gw", "state": "applied"}], "agents": [{"agent_name": "pc-1", "status": "enforced"}],
                "enforcement": {"state": state}, **kw}
    data = {"items": [it("ip:1.1.1.1", "enforced", 5), it("country:RU", "not_enforced", 0), it("path:/x", "enforced", 9, reason="scanner")],
            "recent": [{**it("ip:9.9.9.9", "unblocked"), "active": False}]}
    rows = bo.filter_items(data)
    assert [r["key"] for r in rows] == ["country:RU", "path:/x", "ip:1.1.1.1"]          # worst first, then attempts
    assert [r["key"] for r in bo.filter_items(data, type_="ip")] == ["ip:1.1.1.1"]
    assert [r["key"] for r in bo.filter_items(data, q="scanner")] == ["path:/x"]
    assert [r["key"] for r in bo.filter_items(data, q="bank.in")] == ["country:RU", "path:/x", "ip:1.1.1.1"]
    assert [r["key"] for r in bo.filter_items(data, status="unblocked")] == ["ip:9.9.9.9"]
    assert len(bo.filter_items(data, include_unblocked=True)) == 4
    c = bo.compact(rows[0])
    assert "sites" not in c and c["sites_count"] == 1 and c["gateways_short"] == [{"name": "gw", "state": "applied"}]


def test_snapshot_keeps_what_undo_needs():
    it = {"key": "ip:203.0.113.7", "type": "ip", "value": "203.0.113.7", "label": "203.0.113.7", "reason": "lab", "direction": "outbound",
          "scope": "agents", "scope_groups": [], "scope_agents": ["pc-1"], "source": "manual",
          "sites": [{"site_id": 1, "how": "blocklist + ip_acl"}, {"site_id": 2, "how": "blocklist"}]}
    s = bo.snapshot(it)
    assert s["site_ids"] == [1] and s["on_blocklist"] and s["scope_agents"] == ["pc-1"] and s["direction"] == "outbound"
    s = bo.snapshot({**it, "source": "site policy", "sites": [{"site_id": 3, "how": "ip_acl"}]})
    assert s["site_ids"] == [3] and not s["on_blocklist"]
    s = bo.snapshot({"key": "country:RU", "type": "country", "value": "RU", "sites": [{"site_id": 1}, {"site_id": 2}]})
    assert s["site_ids"] == [1, 2]


# ── end to end against PostgreSQL ────────────────────────────────────────────
@IT
def test_everything_blocked_everywhere_and_unblock():
    import httpx
    from sqlalchemy import delete, select
    from auth.jwt_auth import create_access_token
    from db.db import create_db_and_tables, get_async_session
    from main import app
    from models.agent_model import Agents, AgentGroups
    from models.aiflow_model import AiProviders, AiAgentPolicies, AiBlockEvents
    from models.audit_log_model import AuditLogs
    from models.email_model import EmailConnectors, EmailListEntries
    from models.response_model import BlockedIps, IpBlockAgentState, IpBlockEvents, SoftwareBlocks, SoftwareBlockEvents
    from models.waf_gateway_model import WafGatewayGroups
    from models.waf_model import WafSites, WafRules, WafEvents, WafGateways
    from response import endpoint_block as eb

    tag = uuid.uuid4().hex[:6]
    me = f"it-{tag}@bank.in"
    tok = create_access_token({"id": 1, "email": me, "role": "super_admin"})
    H = {"Authorization": f"Bearer {tok}"}
    ip_ok, ip_none, ip_site, cidr = "203.0.113.7", "203.0.113.8", "198.51.100.9", "198.51.100.0/28"
    ag_ok, ag_old, ag_off = f"it-{tag}-pc1", f"it-{tag}-pc2", f"it-{tag}-pc3"
    now = datetime.now(timezone.utc)
    ids = {}

    async def seed():
        await create_db_and_tables()
        async with get_async_session() as db:
            # two sites: one enforced + served, one in monitor mode
            s1 = WafSites(name="IT enforce", hostname=f"it-{tag}-a.bank.in", upstream="127.0.0.1:1", mode="enforce", tls=False)
            s2 = WafSites(name="IT monitor", hostname=f"it-{tag}-b.bank.in", upstream="127.0.0.1:1", mode="monitor", tls=False)
            db.add_all([s1, s2]); await db.flush()
            ids["s1"], ids["s2"] = s1.id, s2.id
            grp = WafGatewayGroups(name=f"it-{tag}", mode="active_active", site_ids=[s1.id, s2.id])
            db.add(grp); await db.flush()
            # gateway A applied the current bundle a moment ago; gateway B is offline; neither has GeoIP
            db.add(WafGateways(name=f"it-{tag}-gwA", token_sha256=uuid.uuid4().hex + uuid.uuid4().hex, status="online", group_id=grp.id,
                               served_version="v2", applied_version="v2", served_at=now, applied_at=now, last_seen=now, agent_version="8.9.0",
                               geo={"loaded": False}))
            db.add(WafGateways(name=f"it-{tag}-gwB", token_sha256=uuid.uuid4().hex + uuid.uuid4().hex, status="online", group_id=grp.id,
                               served_version="v1", applied_version="v1", served_at=now - timedelta(hours=2), applied_at=now - timedelta(hours=2),
                               last_seen=now - timedelta(hours=1), agent_version="8.8.0"))
            # agents: pc1 enforces (report in sync), pc2 old (no report), pc3 offline
            g = AgentGroups(group_name=f"it-{tag}-finance"); db.add(g); await db.flush()
            db.add_all([Agents(agent_name=ag_ok, host_name="PC1", os="windows", version="8.9.0", status="active", is_active=True, group_id=g.id),
                        Agents(agent_name=ag_old, host_name="PC2", os="windows", version="8.7.0", status="active", is_active=True),
                        Agents(agent_name=ag_off, host_name="PC3", os="linux", version="8.9.0", status="inactive", is_active=False)])
            since = now - timedelta(hours=1)
            db.add_all([
                BlockedIps(ip=ip_ok, reason="lab attacker", source="manual", created_by=me, active=True, direction="both", scope="all",
                           scope_groups=[], scope_agents=[], blocked_at=since, created_at=since),
                BlockedIps(ip=ip_none, reason="perimeter only", source="manual", created_by=me, active=True, direction="inbound", scope="none",
                           scope_groups=[], scope_agents=[], blocked_at=since, created_at=since),
                BlockedIps(ip=cidr, reason="range", source="auto-bot", created_by="engine", active=True, direction="outbound", scope="groups",
                           scope_groups=[f"it-{tag}-finance"], scope_agents=[], blocked_at=since, created_at=since),
            ])
            db.add_all([
                WafRules(site_id=s1.id, kind="ip_acl", name="IP allow / deny", action="block", enabled=True,
                         config={"allow": [], "deny": [ip_ok, ip_site]}, position=950),
                WafRules(site_id=s1.id, kind="geo_block", name="Geo block list", action="block", enabled=True, config={"countries": ["KP"]}, position=950,
                         created_at=since, updated_at=since),
                WafRules(site_id=s2.id, kind="geo_block", name="Geo block list", action="block", enabled=True, config={"countries": ["KP", "RU"]}, position=950,
                         created_at=since, updated_at=since),
                WafRules(site_id=s1.id, kind="custom", name="Block /admin/*", action="block", enabled=True,
                         config={"match": "path", "pattern": "/admin/*", "reason": "no admin from the internet"}, position=1000,
                         created_at=since, updated_at=since),
                WafRules(site_id=s1.id, kind="sqli", name="SQL injection", action="block", enabled=True, config={}, position=100,
                         created_at=since, updated_at=since),
                WafRules(site_id=s2.id, kind="xss", name="XSS", action="block", enabled=True, config={}, position=100,
                         created_at=since, updated_at=since),
            ])
            sw = SoftwareBlocks(name=f"it-{tag}-tool.exe", path=rf"C:\Tools\it-{tag}-tool.exe", block_network=True, net_direction="both",
                                net_target="all", net_ips=[], block_run=True, scope="all", scope_groups=[], scope_agents=[], reason="unsanctioned",
                                active=True, created_by=me, created_at=since)
            db.add(sw); await db.flush(); ids["sw"] = sw.id
            prov = AiProviders(name=f"it-{tag} LLM", vendor="IT", category="llm_api", domains=["it.example"], policy="block", updated_at=since)
            db.add(prov); await db.flush(); ids["prov"] = prov.id
            db.add(AiAgentPolicies(agent_name=ag_ok, mode="enforce", overrides={"OpenAI API": "block"}, allowed_processes=[], version=3,
                                   applied_version=3, applied_at=now, applied_detail={"backend": "windows-firewall", "rules": 4}, updated_by=me,
                                   updated_at=since))
            em = EmailListEntries(list_type="block", kind="domain", value=f"it-{tag}-evil.example", note="phishing", created_by=me)
            db.add(em); await db.flush(); ids["em"] = em.id
            db.add(EmailConnectors(name=f"it-{tag}-m365", kind="m365", enabled=True, config={}, status="ok"))
            await db.commit()
        # agent reports after the rows exist (the hash depends on the effective list)
        async with get_async_session() as db:
            rows = await eb.active_rows(db)
            eff = await eb.effective_list(db, ag_ok, rows=rows)
            db.add(IpBlockAgentState(agent_name=ag_ok, list_hash=eff["hash"], applied_hash=eff["hash"], applied_at=now, reported_at=now,
                                     backend="windows-firewall", enforced=True, rules=6, warnings=[],
                                     detail={ip_ok: {"inbound": True, "outbound": True}, cidr: {"inbound": False, "outbound": True}},
                                     skipped=[], software={str(ids["sw"]): {"network": True, "run": True, "paths": [], "killed": 1}}))
            # attempts: WAF blocks (one before the block must not count), endpoint drops, software + AI events
            db.add_all([
                WafEvents(site_id=ids["s1"], hostname=f"it-{tag}-a.bank.in", rule_kind="ip_blocklist", action="block", src_ip=ip_ok, src_country="FR",
                          path="/", timestamp=now - timedelta(minutes=10)),
                WafEvents(site_id=ids["s1"], hostname=f"it-{tag}-a.bank.in", rule_kind="ip_blocklist", action="block", src_ip=ip_ok, src_country="FR",
                          path="/", timestamp=now - timedelta(hours=3)),
                WafEvents(site_id=ids["s1"], hostname=f"it-{tag}-a.bank.in", rule_kind="ip_acl", action="block", src_ip="198.51.100.3",
                          src_country="FR", path="/", timestamp=now - timedelta(minutes=9)),
                WafEvents(site_id=ids["s1"], hostname=f"it-{tag}-a.bank.in", rule_kind="geo_block", action="block", src_ip="1.2.3.4", src_country="KP",
                          path="/", timestamp=now - timedelta(minutes=8)),
                WafEvents(site_id=ids["s1"], hostname=f"it-{tag}-a.bank.in", rule_kind="custom", rule_name="Block /admin/*", action="block",
                          src_ip="1.2.3.5", src_country="US", path="/admin/login?x=1", timestamp=now - timedelta(minutes=7)),
                WafEvents(site_id=ids["s1"], hostname=f"it-{tag}-a.bank.in", rule_kind="sqli", action="block", src_ip="1.2.3.6", src_country="US",
                          path="/q", timestamp=now - timedelta(minutes=6)),
                IpBlockEvents(agent_name=ag_ok, timestamp=now - timedelta(minutes=5), block_ip=ip_ok, remote_ip=ip_ok, direction="outbound",
                              attempts=3, remote_port=443, process_name="chrome.exe"),
                SoftwareBlockEvents(agent_name=ag_ok, timestamp=now - timedelta(minutes=4), rule_id=ids["sw"], action="killed",
                                    process_name=f"it-{tag}-tool.exe", attempts=1),
                AiBlockEvents(agent_name=ag_ok, timestamp=now - timedelta(minutes=3), provider_name="OpenAI API", action="blocked", remote_host="api.openai.com"),
                AiBlockEvents(agent_name=ag_ok, timestamp=now - timedelta(minutes=2), provider_name=f"it-{tag} LLM", action="blocked", remote_host="it.example"),
            ])
            await db.commit()

    async def cleanup():
        async with get_async_session() as db:
            for ip in (ip_ok, ip_none, cidr):
                await db.execute(delete(BlockedIps).where(BlockedIps.ip == ip))
            await db.execute(delete(IpBlockEvents).where(IpBlockEvents.block_ip.in_([ip_ok, ip_none, cidr])))
            await db.execute(delete(WafEvents).where(WafEvents.src_ip.in_([ip_ok, ip_none, "198.51.100.3"])))
            await db.execute(delete(SoftwareBlockEvents).where(SoftwareBlockEvents.agent_name.like(f"it-{tag}-%")))
            await db.execute(delete(AiBlockEvents).where(AiBlockEvents.agent_name.like(f"it-{tag}-%")))
            await db.execute(delete(IpBlockAgentState).where(IpBlockAgentState.agent_name.like(f"it-{tag}-%")))
            await db.execute(delete(AiAgentPolicies).where(AiAgentPolicies.agent_name.like(f"it-{tag}-%")))
            await db.execute(delete(AiProviders).where(AiProviders.name == f"it-{tag} LLM"))
            await db.execute(delete(SoftwareBlocks).where(SoftwareBlocks.name == f"it-{tag}-tool.exe"))
            await db.execute(delete(EmailListEntries).where(EmailListEntries.value == f"it-{tag}-evil.example"))
            await db.execute(delete(EmailConnectors).where(EmailConnectors.name == f"it-{tag}-m365"))
            await db.execute(delete(Agents).where(Agents.agent_name.like(f"it-{tag}-%")))
            await db.execute(delete(AgentGroups).where(AgentGroups.group_name == f"it-{tag}-finance"))
            await db.execute(delete(WafGateways).where(WafGateways.name.like(f"it-{tag}-%")))
            await db.execute(delete(WafGatewayGroups).where(WafGatewayGroups.name == f"it-{tag}"))
            sids = [s.id for s in (await db.execute(select(WafSites).where(WafSites.hostname.like(f"it-{tag}-%")))).scalars().all()]
            if sids:
                await db.execute(delete(WafEvents).where(WafEvents.site_id.in_(sids)))
                await db.execute(delete(WafRules).where(WafRules.site_id.in_(sids)))
                await db.execute(delete(WafSites).where(WafSites.id.in_(sids)))
            await db.execute(delete(AuditLogs).where(AuditLogs.actor_email == me))
            await db.commit()

    async def go():
        await cleanup()                       # leftovers of an interrupted run
        await seed()
        tr = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=tr, base_url="http://test", timeout=60) as c:
            r = await c.get("/api/v1/response/blocking/items?page_size=500", headers=H)
            assert r.status_code == 200, r.text
            body = r.json()["data"]
            by = {x["key"]: x for x in body["items"]}
            # every kind of block shows up once
            for k in (f"ip:{ip_ok}", f"ip:{ip_none}", f"ip:{cidr}", f"ip:{ip_site}", "country:KP", "country:RU", "path:/admin/*",
                      "category:sqli", "category:xss", f"software:{ids['sw']}", f"ai_provider:*/it-{tag} LLM", f"ai_provider:{ag_ok}/OpenAI API",
                      f"email:{ids['em']}"):
                assert k in by, f"missing {k}: {sorted(by)}"
            # blocklist IP: gateway A applied + enforce site, pc1 enforces, pc2 old → partial; attempts = 1 WAF (after block) + 3 drops
            a = by[f"ip:{ip_ok}"]
            assert a["state"] == "partial" and a["blocked_by"] == me and a["reason"] == "lab attacker"
            assert a["attempts"]["total"] == 4 and a["attempts"]["sources"] == {"waf": 1, "endpoint": 3} and a["attempts"]["last"]
            assert a["enforcement"]["gateways"]["applied"] == 1 and a["enforcement"]["sites"]["enforced"] == 1
            assert any(f"{ag_old} runs an agent older than v8.8" == x for x in a["enforcement"]["reasons"])
            # perimeter-only IP: enforced by the gateway, agents never; the reason says so
            n = by[f"ip:{ip_none}"]
            assert n["scope"] == "none" and "scope is perimeter only — no endpoint agent enforces it" in n["enforcement"]["reasons"]
            assert n["state"] == "partial" and n["enforcement"]["agents"]["targeted"] == 0
            # CIDR: group scope → only pc1; its report lacks inbound but the rule is outbound → enforced on pc1; WAF hit inside the range counts
            cr = by[f"ip:{cidr}"]
            assert cr["scope_label"] == f"group it-{tag}-finance" and cr["agents_short"] == [{"agent_name": ag_ok, "status": "enforced"}]
            assert cr["attempts"]["sources"]["waf"] == 1
            # address only on a site deny list: no blocklist row → agents do not enforce, source "site policy"
            s_ = by[f"ip:{ip_site}"]
            assert s_["source"] == "site policy" and s_["sites_count"] == 1 and "not on the global blocklist" in " ".join(s_["enforcement"]["reasons"])
            # country: no gateway has GeoIP → not enforced with the reason; RU only on the monitor site → monitor-mode reason
            kp = by["country:KP"]
            assert kp["state"] == "not_enforced" and any("GeoIP" in x for x in kp["enforcement"]["reasons"]) and kp["attempts"]["total"] == 1
            ru = by["country:RU"]
            assert ru["state"] == "not_enforced" and any("monitor mode" in x for x in ru["enforcement"]["reasons"])
            # path and category: enforced via gateway A on the enforce site; the one on the monitor site is not
            p = by["path:/admin/*"]
            assert p["state"] == "enforced" and p["attempts"]["total"] == 1 and p["reason"] == "no admin from the internet"
            assert by["category:sqli"]["state"] == "enforced" and by["category:sqli"]["label"] == "SQL injection"
            assert by["category:xss"]["state"] == "not_enforced"
            # software: pc1 enforced, pc2 pending (old), pc3 offline → partial, 1 event
            sw = by[f"software:{ids['sw']}"]
            assert sw["state"] == "partial" and sw["attempts"]["total"] == 1 and sw["enforcement"]["agents"]["enforced"] == 1
            # AI: catalog block enforced by pc1 (enforce mode, v3 applied); the other agents have no policy → observe
            ai = by[f"ai_provider:*/it-{tag} LLM"]
            assert ai["state"] == "enforced" and ai["attempts"]["total"] == 1 and ai["scope_label"] == "all workstations"
            ov = by[f"ai_provider:{ag_ok}/OpenAI API"]
            assert ov["state"] == "enforced" and ov["attempts"]["total"] == 1 and ov["blocked_by"] == me
            # email: a connector reports ok → the policy server enforces it
            em = by[f"email:{ids['em']}"]
            assert em["state"] == "enforced" and em["label"] == f"it-{tag}-evil.example" and em["reason"] == "phishing"
            # KPIs
            ov_ = (await c.get("/api/v1/response/blocking/overview", headers=H)).json()["data"]
            assert ov_["by_type"]["ip"] >= 4 and ov_["by_type"]["country"] >= 2 and ov_["attempts_today"] >= 8
            assert ov_["gateways"]["total"] >= 2 and ov_["gateways"]["in_sync"] >= 1 and ov_["gateways"]["offline"] >= 1
            # filters + pagination
            f = (await c.get("/api/v1/response/blocking/items?type=country&q=KP", headers=H)).json()["data"]
            assert [x["key"] for x in f["items"]] == ["country:KP"] and f["total"] == 1
            f = (await c.get("/api/v1/response/blocking/items?status=not_enforced&page_size=1&page=2", headers=H)).json()["data"]
            assert len(f["items"]) == 1 and f["pages"] >= 2
            assert (await c.get("/api/v1/response/blocking/items?type=planet", headers=H)).status_code == 400
            # drill-down: full matrix + timeline
            d = (await c.get(f"/api/v1/response/blocking/item?key=ip:{ip_ok}", headers=H)).json()["data"]
            assert {g["name"]: g["state"] for g in d["gateways"]} == {f"it-{tag}-gwA": "applied", f"it-{tag}-gwB": "offline"}
            assert {s["hostname"]: s["enforced"] for s in d["sites"]} == {f"it-{tag}-a.bank.in": True, f"it-{tag}-b.bank.in": False}
            assert {a["agent_name"]: a["status"] for a in d["agents"]} == {ag_ok: "enforced", ag_old: "pending", ag_off: "offline"}
            assert sum(t["waf"] + t["endpoint"] for t in d["timeline"]["timeline"]) == 4 and len(d["timeline"]["recent"]) == 2
            assert (await c.get("/api/v1/response/blocking/item?key=ip:9.9.9.9", headers=H)).status_code == 404

            # ── unblock everything in one call ─────────────────────────────
            keys = [f"ip:{ip_ok}", f"ip:{ip_site}", "country:KP", "path:/admin/*", "category:sqli", f"software:{ids['sw']}",
                    f"ai_provider:*/it-{tag} LLM", f"ai_provider:{ag_ok}/OpenAI API", f"email:{ids['em']}", "ip:9.9.9.9"]
            r = await c.post("/api/v1/response/blocking/unblock", headers=H, json={"keys": keys})
            assert r.status_code == 200, r.text
            res = {x["key"]: x for x in r.json()["data"]["results"]}
            assert r.json()["data"]["released"] == 9 and not res["ip:9.9.9.9"]["released"]
            assert "global blocklist" in res[f"ip:{ip_ok}"]["where"] and f"deny list of it-{tag}-a.bank.in" in res[f"ip:{ip_ok}"]["where"]
            assert res[f"ip:{ip_site}"]["where"] == [f"deny list of it-{tag}-a.bank.in"]
            assert res["country:KP"]["where"] and res["path:/admin/*"]["where"] and res["category:sqli"]["where"]
            snap_ip = res[f"ip:{ip_ok}"]["snapshot"]
            assert snap_ip["direction"] == "both" and snap_ip["site_ids"] == [ids["s1"]] and snap_ip["on_blocklist"]
        async with get_async_session() as db:
            assert not (await db.execute(select(BlockedIps).where(BlockedIps.ip == ip_ok))).scalars().first().active
            acl = (await db.execute(select(WafRules).where(WafRules.site_id == ids["s1"], WafRules.kind == "ip_acl"))).scalars().first()
            assert acl.config["deny"] == []
            geo = {r.site_id: r.config["countries"] for r in (await db.execute(select(WafRules).where(WafRules.kind == "geo_block",
                                                                                                    WafRules.site_id.in_([ids["s1"], ids["s2"]])))).scalars().all()}
            assert geo == {ids["s1"]: [], ids["s2"]: ["RU"]}
            assert not (await db.execute(select(WafRules).where(WafRules.site_id == ids["s1"], WafRules.kind == "custom"))).scalars().all()
            assert (await db.execute(select(WafRules).where(WafRules.site_id == ids["s1"], WafRules.kind == "sqli"))).scalars().first().action == "alert"
            assert not (await db.get(SoftwareBlocks, ids["sw"])).active
            assert (await db.get(AiProviders, ids["prov"])).policy == "monitor"
            pol = (await db.execute(select(AiAgentPolicies).where(AiAgentPolicies.agent_name == ag_ok))).scalars().first()
            assert "OpenAI API" not in pol.overrides and pol.version == 5          # +1 catalog bump, +1 override change
            assert (await db.get(EmailListEntries, ids["em"])) is None
            acts = (await db.execute(select(AuditLogs).where(AuditLogs.actor_email == me, AuditLogs.action == bo.UNBLOCK_ACTION))).scalars().all()
            assert len(acts) == 9 and all(a.detail["snapshot"]["key"] for a in acts)
        async with httpx.AsyncClient(transport=tr, base_url="http://test", timeout=60) as c:
            # the released items are listed as "unblocked" with who / when, and gone from the active list
            body = (await c.get("/api/v1/response/blocking/items?include_unblocked=1&page_size=500", headers=H)).json()["data"]
            by = {x["key"]: x for x in body["items"]}
            assert f"ip:{ip_ok}" in by and by[f"ip:{ip_ok}"]["state"] == "unblocked" and by[f"ip:{ip_ok}"]["unblocked_by"] == me
            assert by["country:KP"]["state"] == "unblocked" and by["country:RU"]["state"] != "unblocked"
            assert by[f"email:{ids['em']}"]["state"] == "unblocked"
            u = (await c.get("/api/v1/response/blocking/items?status=unblocked&page_size=500", headers=H)).json()["data"]
            assert {x["key"] for x in u["items"]} >= {f"ip:{ip_ok}", "country:KP", "path:/admin/*", "category:sqli", f"software:{ids['sw']}"}
            # Undo: re-block the IP (blocklist + the deny list it was on, same direction/scope) and the path
            r = await c.post("/api/v1/response/blocking/reblock", headers=H,
                             json={"snapshots": [snap_ip, by["path:/admin/*"]["snapshot"], by[f"email:{ids['em']}"]["snapshot"]]})
            assert r.status_code == 200, r.text
            assert r.json()["data"]["restored"] == 3
            body = (await c.get("/api/v1/response/blocking/items?include_unblocked=1&page_size=500", headers=H)).json()["data"]
            by = {x["key"]: x for x in body["items"]}
            assert by[f"ip:{ip_ok}"]["state"] != "unblocked" and by[f"ip:{ip_ok}"]["direction"] == "both" and by[f"ip:{ip_ok}"]["sites_count"] == 2
            # re-blocked just now: the gateways have not fetched the changed bundle yet → pending, not enforced
            assert by["path:/admin/*"]["state"] == "pending" and by["path:/admin/*"]["enforcement"]["pending"] == ["1 gateway syncing"]
            em = [x for x in body["items"] if x["type"] == "email" and x["label"] == f"it-{tag}-evil.example" and x["state"] != "unblocked"]
            assert em and em[0]["reason"] == "phishing"
            assert (await c.post("/api/v1/response/blocking/reblock", headers=H, json={"snapshots": [{"type": "planet"}]})).status_code == 400
        async with get_async_session() as db:
            acl = (await db.execute(select(WafRules).where(WafRules.site_id == ids["s1"], WafRules.kind == "ip_acl"))).scalars().first()
            assert acl.config["deny"] == [ip_ok]
            row = (await db.execute(select(BlockedIps).where(BlockedIps.ip == ip_ok))).scalars().first()
            assert row.active and row.scope == "all" and row.direction == "both"

    async def run():
        try:
            await go()
        finally:
            await cleanup()                   # same event loop as the engine's pool
    asyncio.run(run())
