"""v9.3 RBAC end to end (needs WAF_IT_DB=1): two organizations, users with read-only / group scope / agent scope /
site scope see exactly their rows on agents, alerts (events), XDR, compliance and SOC2 event drill-downs; writes are
refused for read-only; a tenant cannot open modules that are not separated per organization; a super admin switches
organization with X-Org; the startup migration maps legacy users and rows; every change is audited."""
import asyncio
import os
import secrets
import sys
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")

PW = "Rbac-Test-pass-2026!x"


def _h(uid, email, role, org=None, x_org=None):
    from auth.jwt_auth import create_access_token
    h = {"Authorization": "Bearer " + create_access_token({"id": uid, "email": email, "role": role, "org": org})}
    if x_org is not None:
        h["X-Org"] = str(x_org)
    return h


class World:
    """Seeds Default + Acme with agents, groups, alerts, network / process events; removes everything after."""

    def __init__(self):
        self.tag = secrets.token_hex(3)
        t = self.tag
        self.a1, self.a2, self.a3, self.b1 = f"rb-{t}-d1", f"rb-{t}-d2", f"rb-{t}-d3", f"rb-{t}-acme1"
        self.g1, self.g2 = f"rb-{t}-g1", f"rb-{t}-g2"
        self.acme = f"Acme {t}"
        self.ids = {}
        self.users = []

    async def seed(self):
        from db.db import create_db_and_tables, get_async_session
        from auth.rbac_bootstrap import bootstrap
        from auth import rbac
        from sqlalchemy import select
        from models.agent_model import Agents, AgentGroups
        from models.rbac_model import Organizations
        from models.user_model import Users
        from models.security_alert_model import SecurityAlerts
        from models.event_model import NetworkEvents, ProcessEvents
        await create_db_and_tables()
        now = datetime.now(timezone.utc)
        async with get_async_session() as db:
            s = await bootstrap(db)
            self.default = s["default_org_id"]
            acme = Organizations(name=self.acme, slug=f"acme-{self.tag}", is_default=False)
            db.add(acme)
            await db.flush()
            self.org_b = acme.id
            g1, g2 = AgentGroups(group_name=self.g1, org_id=self.default), AgentGroups(group_name=self.g2, org_id=self.default)
            db.add_all([g1, g2])
            await db.flush()
            self.gid1, self.gid2 = g1.id, g2.id
            for name, org, gid in ((self.a1, self.default, g1.id), (self.a2, self.default, g2.id),
                                   (self.a3, self.default, None), (self.b1, acme.id, None)):
                a = Agents(agent_name=name, org_id=org, group_id=gid, os="linux", status="active", is_active=True)
                db.add(a)
                await db.flush()
                self.ids[name] = a.id
                db.add(SecurityAlerts(category="process", rule_id=f"RB-{self.tag}", severity=4, agent_name=name,
                                      entity=name, event_count=1, first_seen=now, last_seen=now, detail="rbac test"))
                for i in range(3 if name == self.a1 else 2):
                    db.add(NetworkEvents(agent_name=name, action="connect", outcome="success", severity="low",
                                         collector="network", network_src_ip="10.9.9.9", network_dst_ip="8.8.8.8",
                                         network_dst_port=443, network_direction="outbound", timestamp=now))
                    db.add(ProcessEvents(agent_name=name, action="start", outcome="success", severity="informational",
                                         collector="process", process_name=f"rbtest-{self.tag}", timestamp=now))
            # an alert without an agent (entity only): Default organization, whole-org users only
            db.add(SecurityAlerts(category="network", rule_id=f"RB-{self.tag}", severity=3, agent_name=None,
                                  entity="203.0.113.7", event_count=1, first_seen=now, last_seen=now, detail="no agent"))
            self.super_id = (await db.execute(select(Users.id).join(
                __import__("models.rbac_model", fromlist=["UserScopes"]).UserScopes,
                __import__("models.rbac_model", fromlist=["UserScopes"]).UserScopes.user_id == Users.id).join(
                __import__("models.rbac_model", fromlist=["Roles"]).Roles,
                __import__("models.rbac_model", fromlist=["Roles"]).Roles.id ==
                __import__("models.rbac_model", fromlist=["UserScopes"]).UserScopes.role_id).where(
                __import__("models.rbac_model", fromlist=["Roles"]).Roles.builtin_key == "super_admin",
                Users.is_active.isnot(False)).order_by(Users.id).limit(1))).scalar()
            await db.commit()
        rbac.invalidate()
        assert self.super_id, "the test database needs an active super admin (admin@example.com)"

    async def cleanup(self):
        from db.db import get_async_session
        from auth import rbac
        from sqlalchemy import delete
        from models.agent_model import Agents, AgentGroups
        from models.rbac_model import Organizations, OrgSites, Roles, UserScopes
        from models.user_model import Users
        from models.security_alert_model import SecurityAlerts
        from models.event_model import NetworkEvents, ProcessEvents
        names = [self.a1, self.a2, self.a3, self.b1]
        async with get_async_session() as db:
            for m in (SecurityAlerts, NetworkEvents, ProcessEvents):
                await db.execute(delete(m).where(m.agent_name.in_(names)))
            await db.execute(delete(SecurityAlerts).where(SecurityAlerts.rule_id == f"RB-{self.tag}"))
            await db.execute(delete(Agents).where(Agents.agent_name.in_(names)))
            await db.execute(delete(AgentGroups).where(AgentGroups.group_name.in_([self.g1, self.g2])))
            uids = [u for u in self.users]
            if uids:
                await db.execute(delete(UserScopes).where(UserScopes.user_id.in_(uids)))
                await db.execute(delete(Users).where(Users.id.in_(uids)))
            await db.execute(delete(Users).where(Users.email.like(f"%-{self.tag}@rbac.test")))
            await db.execute(delete(OrgSites).where(OrgSites.name.like(f"%{self.tag}%")))
            await db.execute(delete(Roles).where(Roles.name.like(f"%{self.tag}%")))
            await db.execute(delete(Organizations).where(Organizations.slug.like(f"%{self.tag}%")))
            await db.commit()
        rbac.invalidate()


async def _role_id(c, h, key):
    r = await c.get("/rbac/roles", headers=h)
    assert r.status_code == 200, r.text
    return next(x["id"] for x in r.json()["data"] if x["builtin_key"] == key)


async def _mk_user(c, w, h, email, role_key, kind="all", ids=(), org=None):
    body = {"email": email, "name": email.split("@")[0], "password": PW, "role_id": await _role_id(c, h, role_key),
            "scope_kind": kind, "scope_ids": list(ids)}
    if org:
        body["org_id"] = org
    r = await c.post("/rbac/users", json=body, headers=h)
    assert r.status_code == 201, r.text
    uid = r.json()["data"]["id"]
    w.users.append(uid)
    return uid


def _names(r):
    assert r.status_code == 200, r.text
    return {a["agent_name"] for a in r.json()["data"]["agents"]}


def test_rbac_two_orgs_scopes_and_writes():
    from main import app

    async def go():
        w = World()
        await w.seed()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        mine = {w.a1, w.a2, w.a3, w.b1}
        try:
            sup = _h(w.super_id, "super@rbac.test", "super_admin")
            t = w.tag
            ro = await _mk_user(c, w, sup, f"ro-{t}@rbac.test", "read_only")
            grp = await _mk_user(c, w, sup, f"grp-{t}@rbac.test", "analyst", "groups", [w.gid1])
            agt = await _mk_user(c, w, sup, f"agt-{t}@rbac.test", "read_only", "agents", [w.ids[w.a2]])
            acme_admin = await _mk_user(c, w, sup, f"acme-{t}@rbac.test", "org_admin", org=w.org_b)
            H_ro = _h(ro, f"ro-{t}@rbac.test", "view_only", w.default)
            H_grp = _h(grp, f"grp-{t}@rbac.test", "analyst", w.default)
            H_agt = _h(agt, f"agt-{t}@rbac.test", "view_only", w.default)
            H_acme = _h(acme_admin, f"acme-{t}@rbac.test", "admin", w.org_b)

            # ── agents ──
            assert _names(await c.get("/get-agents", headers=sup)) >= mine                      # super: everything
            assert _names(await c.get("/get-agents", headers=H_ro)) & mine == {w.a1, w.a2, w.a3}  # Default only
            assert _names(await c.get("/get-agents", headers=H_grp)) == {w.a1}
            assert _names(await c.get("/get-agents", headers=H_agt)) == {w.a2}
            assert _names(await c.get("/get-agents", headers=H_acme)) == {w.b1}
            assert _names(await c.get("/get-agents", headers={**sup, "X-Org": f"acme-{t}"})) == {w.b1}
            assert _names(await c.get("/get-agents", headers={**sup, "X-Org": str(w.default)})) & mine == {w.a1, w.a2, w.a3}
            r = await c.get("/get-agents", headers={**sup, "X-Org": "no-such-org"})
            assert r.status_code == 400 and "Unknown organization" in r.json()["detail"]
            groups = {g["group_name"] for g in (await c.get("/existing-groups", headers=H_grp)).json()["data"]["groups"]}
            assert w.g1 in groups and w.g2 not in groups
            groups = {g["group_name"] for g in (await c.get("/existing-groups", headers=H_acme)).json()["data"]["groups"]}
            assert w.g1 not in groups

            # ── alerts (Events / SOC) ──
            async def alerts(h):
                r = await c.get("/get-alerts", params={"page_size": 200, "severity_min": 3}, headers=h)
                assert r.status_code == 200, r.text
                return {(a["agent_name"] or "") for a in r.json()["data"]["alerts"]
                        if a["rule_id"] == f"RB-{t}"}
            assert await alerts(sup) == mine | {""}
            assert await alerts(H_ro) == {w.a1, w.a2, w.a3, ""}       # whole Default org incl. the entity alert
            assert await alerts(H_grp) == {w.a1}
            assert await alerts(H_agt) == {w.a2}
            assert await alerts(H_acme) == {w.b1}
            r = await c.get("/alerts-summary", headers=H_agt)
            assert r.status_code == 200 and r.json()["data"]["total"] == 1

            # ── XDR ──
            async def xdr(h):
                r = await c.get("/xdr/summary", params={"minutes": 10}, headers=h)
                assert r.status_code == 200, r.text
                return r.json()["data"]
            assert (await xdr(H_grp))["endpoint_connections"] == 3 and (await xdr(H_grp))["firewall_events"] == 0
            assert (await xdr(H_agt))["endpoint_connections"] == 2
            assert (await xdr(H_acme))["endpoint_connections"] == 2 and (await xdr(H_acme))["alerts"] == 1
            assert (await xdr(sup))["endpoint_connections"] >= 9
            r = await c.get("/xdr/process", params={"agent_name": w.a2, "process_name": f"rbtest-{t}"}, headers=H_grp)
            assert r.status_code == 403 and "outside your organization or scope" in r.json()["detail"]
            r = await c.get("/xdr/process", params={"agent_name": w.a1, "process_name": f"rbtest-{t}"}, headers=H_grp)
            assert r.status_code == 200, r.text
            r = await c.get("/xdr/process", params={"agent_name": w.a1, "process_name": f"rbtest-{t}"}, headers=H_acme)
            assert r.status_code == 403

            # ── compliance ──
            async def posture(h):
                r = await c.get("/compliance/posture", headers=h)
                assert r.status_code == 200, r.text
                return {x["agent_name"] for x in r.json()["data"]} & mine
            assert await posture(H_grp) == {w.a1}
            assert await posture(H_acme) == {w.b1}
            assert await posture(H_ro) == {w.a1, w.a2, w.a3}
            r = await c.get("/compliance/controls", headers=H_acme)          # fleet-wide: not separated yet
            assert r.status_code == 403 and "not separated per organization" in r.json()["detail"]

            # ── raw events (SOC2 drill-down) ──
            now = datetime.now(timezone.utc)
            params = {"from_dt": (now - timedelta(minutes=10)).isoformat(), "to_dt": (now + timedelta(minutes=1)).isoformat(),
                      "q": f"rbtest-{t}", "limit": 200}
            r = await c.get("/soc2-report/process/events", params=params, headers=H_agt)
            assert r.status_code == 200, r.text
            assert r.json()["data"]["total"] == 2
            r = await c.get("/soc2-report/process/events", params=params, headers=sup)
            assert r.json()["data"]["total"] == 9

            # ── overview ──
            r = await c.get("/overview/summary", params={"hours": 1}, headers=H_grp)
            assert r.status_code == 200, r.text
            assert {a["agent_name"] for a in r.json()["data"]["agents"]["recent"]} & mine == {w.a1}

            # ── writes ──
            r = await c.post("/compliance/deviations/999999/acknowledge", json={}, headers=H_ro)
            assert r.status_code == 403 and r.json()["detail"].startswith("Read-only access")
            r = await c.post("/rbac/roles", json={"name": f"x {t}", "permissions": {}}, headers=H_ro)
            assert r.status_code == 403 and "no access" in r.json()["detail"]
            r = await c.post("/response/kill", json={"agent_name": w.a2, "pid": 1}, headers=H_grp)
            assert r.status_code == 403 and "outside your organization or scope" in r.json()["detail"]
            r = await c.delete(f"/agents/{w.b1}", headers=_h(w.super_id, "s@x", "admin"))   # Default org admin
            assert r.status_code == 403

            # ── tenant isolation of unfiltered modules ──
            r = await c.get("/waf/sites", headers=H_acme)
            assert r.status_code == 403 and "Default organization only" in r.json()["detail"]
            r = await c.get("/apm/overview", headers=H_grp)
            assert r.status_code == 403 and "not filtered by agent scope" in r.json()["detail"]
            me = (await c.get("/me", headers=H_acme)).json()["data"]
            assert me["organization"]["id"] == w.org_b and me["effective_permissions"]["waf"] == "none"
            assert me["effective_permissions"]["agents"] == "write" and me["role_name"] == "Org admin"
            me = (await c.get("/me", headers=H_ro)).json()["data"]
            assert me["permissions"]["events"] == "read" and me["effective_permissions"]["users"] == "none"
            assert me["role"] == "view_only"                          # legacy role name kept for old pages

            # ── users / audit inside the tenant ──
            r = await c.get("/rbac/users", headers=H_acme)
            assert {u["email"] for u in r.json()["data"]} == {f"acme-{t}@rbac.test"}
            r = await c.post("/rbac/sites", json={"name": f"HQ {t}"}, headers=H_acme)
            assert r.status_code == 201, r.text
            site_b = r.json()["data"]["id"]
            r = await c.put(f"/rbac/sites/{site_b}/members", json={"agent_ids": [w.ids[w.a1]]}, headers=H_acme)
            assert r.status_code == 422                                # Default's agent into Acme's site
            r = await c.put(f"/rbac/sites/{site_b}/members", json={"agent_ids": [w.ids[w.b1]]}, headers=H_acme)
            assert r.status_code == 200, r.text
            r = await c.get("/audit-logs", params={"page_size": 200}, headers=H_acme)
            assert r.status_code == 200, r.text
            items = r.json()["data"]["items"]
            assert items and all(i["org_id"] == w.org_b for i in items)
            assert {"rbac.site.create", "rbac.site.members"} <= {i["action"] for i in items}
            r = await c.post("/rbac/users", json={"email": f"x-{t}@rbac.test", "password": PW, "role_id":
                                                  await _role_id(c, H_acme, "super_admin")}, headers=H_acme)
            assert r.status_code == 403
            r = await c.post("/rbac/organizations", json={"name": f"Evil {t}"}, headers=H_acme)
            assert r.status_code == 403

            # ── site scope ──
            r = await c.post("/rbac/sites", json={"name": f"Branch {t}"}, headers=sup)
            site = r.json()["data"]["id"]
            r = await c.put(f"/rbac/sites/{site}/members", json={"agent_ids": [w.ids[w.a3]], "group_ids": [w.gid1]},
                            headers=sup)
            assert r.status_code == 200, r.text
            r = await c.put(f"/rbac/users/{agt}", json={"scope_kind": "sites", "scope_ids": [site]}, headers=sup)
            assert r.status_code == 200, r.text
            assert _names(await c.get("/get-agents", headers=H_agt)) == {w.a1, w.a3}

            # ── custom role, copy from, read-only rendering data ──
            r = await c.post("/rbac/roles", json={"name": f"Events only {t}", "copy_from": await _role_id(c, sup, "read_only"),
                                                  "permissions": {"events": "write", "waf": "none"}}, headers=sup)
            assert r.status_code == 201, r.text
            role = r.json()["data"]
            assert role["permissions"]["events"] == "write" and role["permissions"]["waf"] == "none"
            assert role["permissions"]["agents"] == "read" and role["tier"] == "analyst"
            r = await c.put(f"/rbac/roles/{await _role_id(c, sup, 'read_only')}", json={"name": "Renamed builtin", "permissions": {}},
                            headers=sup)
            assert r.status_code == 400                                 # built-ins are not editable
            r = await c.put(f"/rbac/users/{ro}", json={"role_id": role["id"]}, headers=sup)
            assert r.status_code == 200
            r = await c.get("/waf/sites", headers=_h(ro, f"ro-{t}@rbac.test", "analyst", w.default))
            assert r.status_code == 403 and "no access to WAF" in r.json()["detail"]
            r = await c.delete(f"/rbac/roles/{role['id']}", headers=sup)
            assert r.status_code == 409                                 # still held

            # ── disabled user: 401 at once ──
            r = await c.put(f"/rbac/users/{grp}", json={"is_active": False}, headers=sup)
            assert r.status_code == 200
            r = await c.get("/get-agents", headers=H_grp)
            assert r.status_code == 401

            # ── organizations ──
            r = await c.get("/rbac/organizations", headers=sup)
            org = next(o for o in r.json()["data"] if o["id"] == w.org_b)
            assert org["counts"]["agents"] == 1 and org["counts"]["users"] == 1
            r = await c.delete(f"/rbac/organizations/{w.org_b}", headers=sup)
            assert r.status_code == 409                                 # still has a user and an agent
            r = await c.put(f"/rbac/organizations/{w.default}/agents", json={"agent_ids": [w.ids[w.b1]]}, headers=sup)
            assert r.status_code == 200 and r.json()["data"]["moved"] == 1
            assert _names(await c.get("/get-agents", headers=H_acme)) == set()
            from db.db import get_async_session
            from sqlalchemy import select
            from models.audit_log_model import AuditLogs
            async with get_async_session() as db:
                from sqlalchemy import String, cast, or_
                acts = {a for (a,) in (await db.execute(select(AuditLogs.action).where(or_(
                    AuditLogs.target_id.like(f"%{t}%"), cast(AuditLogs.detail, String).like(f"%{t}%"))))).all()}
            assert {"rbac.user.create", "rbac.user.update", "rbac.role.create", "rbac.site.members",
                    "rbac.org.agents"} <= acts
        finally:
            await c.aclose()
            await w.cleanup()

    asyncio.run(go())


def test_startup_migration_maps_legacy_users_and_rows():
    """Legacy users (pre-9.3 role, no scope, no organization) get the matching built-in role in the Default
    organization; org-owned rows without an organization are put in Default; running it twice changes nothing."""
    async def go():
        from db.db import create_db_and_tables, get_async_session
        from auth.rbac_bootstrap import bootstrap
        from auth import rbac
        from auth.crypto import hash_password
        from sqlalchemy import select, delete
        from models.user_model import Users
        from models.agent_model import AgentGroups
        from models.rbac_model import Roles, UserScopes
        await create_db_and_tables()
        tag = secrets.token_hex(3)
        async with get_async_session() as db:
            legacy = {}
            for role in ("admin", "analyst", "view_only"):
                u = Users(name=role, email=f"legacy-{role}-{tag}@rbac.test", password=hash_password(PW), role=role)
                db.add(u)
                await db.flush()
                legacy[role] = u.id
            g = AgentGroups(group_name=f"legacy-{tag}")
            db.add(g)
            await db.commit()
        try:
            async with get_async_session() as db:
                s1 = await bootstrap(db)
            async with get_async_session() as db:
                s2 = await bootstrap(db)
            assert s1["users_mapped"] >= 3 and s2["users_mapped"] == 0
            async with get_async_session() as db:
                want = {"admin": "org_admin", "analyst": "analyst", "view_only": "read_only"}
                for role, uid in legacy.items():
                    key = (await db.execute(select(Roles.builtin_key).join(UserScopes, UserScopes.role_id == Roles.id)
                                            .where(UserScopes.user_id == uid))).scalar()
                    assert key == want[role]
                    u = (await db.execute(select(Users).where(Users.id == uid))).scalars().first()
                    assert u.org_id == s1["default_org_id"] and u.role == role      # pre-9.3 role untouched
                    p = await rbac.resolve_principal({"id": uid, "email": u.email, "role": role}, db=db)
                    assert p.role_name == {"org_admin": "Org admin", "analyst": "Security analyst",
                                           "read_only": "Read-only"}[want[role]]
                g = (await db.execute(select(AgentGroups).where(AgentGroups.group_name == f"legacy-{tag}"))).scalars().first()
                assert g.org_id == s1["default_org_id"]
                keys = {k for (k,) in (await db.execute(select(Roles.builtin_key).where(Roles.is_builtin.is_(True)))).all()}
                assert keys >= {"super_admin", "org_admin", "analyst", "operator", "read_only", "auditor"}
        finally:
            async with get_async_session() as db:
                await db.execute(delete(UserScopes).where(UserScopes.user_id.in_(list(legacy.values()))))
                await db.execute(delete(Users).where(Users.id.in_(list(legacy.values()))))
                await db.execute(delete(AgentGroups).where(AgentGroups.group_name == f"legacy-{tag}"))
                await db.commit()
            rbac.invalidate()

    asyncio.run(go())


def test_tokens_without_user_row_keep_their_claim_role():
    """Service / pre-9.3 tokens (no id, or an id with no user row) act as the built-in role of their `role` claim
    in Default: read-only claims cannot write, admin claims can; the old `role` claim keeps working."""
    from main import app
    import time
    import jwt
    from core.settings import settings

    def tok(role, **extra):
        return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": "svc@x", "role": role, "type": "access",
                                                          "exp": int(time.time()) + 600, **extra},
                                                         settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}

    async def go():
        from db.db import create_db_and_tables
        await create_db_and_tables()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            r = await c.get("/get-agents", headers=tok("view_only"))
            assert r.status_code == 200
            body = {"agent_name": "rbac-no-such-agent", "pid": 1}
            r = await c.post("/response/kill", json=body, headers=tok("viewer"))
            assert r.status_code == 403 and "Read-only" in r.json()["detail"]
            r = await c.post("/response/kill", json=body, headers=tok("analyst", id=987654321))
            assert r.status_code == 404                                  # passes RBAC, unknown agent
        finally:
            await c.aclose()

    asyncio.run(go())
