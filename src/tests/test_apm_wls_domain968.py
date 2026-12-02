"""v9.6.8 - APM for a whole WebLogic domain, server side: component `wls_domain` is accepted, a WebLogic
administrator typed for one call reaches the agent and is kept nowhere (not in the change log, not in the
audit log, not in the answer), the result (components, servers to restart) is stored, Rollback sends the
agent its state file, and a WebLogic that has a sign-in is offered the domain setup on APM -> Setup.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_apm_wls_domain968.py -q
"""
import asyncio
import json
import os
import sys
import time
import uuid

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DB = os.getenv("WAF_IT_DB") == "1"
PW = "Adm1n-pw-968-secret"


def test_configure_info_offers_the_domain_setup_only_with_a_sign_in():
    from apm import setup as S
    c = S.configure_info("app", "weblogic", "ARYANFOOD", "weblogic")
    assert c["supported"] and c["component"] == "wls_domain" and c["service_name"] == "weblogic" and c["needs_restart"] is False
    assert "WLS_FORMS" in c["what"] and "Oracle HTTP Server" in c["what"]
    assert S.configure_info("app", "weblogic", "ARYANFOOD")["component"] == "weblogic"      # no sign-in: the config.xml way stays
    assert S.configure_info("app", "wildfly", "A", "wf")["component"] == "wildfly"


def test_old_agent_gets_a_hint():
    from apm import configure as CF
    r = CF._old_agent("wls_domain", {"success": False, "error": "unknown component 'wls_domain' (one of nginx, apache)"})
    assert "9.6.8" in r["hint"]
    assert CF._admin({"user": "weblogic", "password": "x"}) == {"admin_user": "weblogic", "admin_password": "x"} and CF._admin(None) == {}


def _tok(role="super_admin"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": f"{role}@wls968.test", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key,
                                                     algorithm=settings.jwt_algorithm)}


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_domain_setup_through_the_api(monkeypatch):
    import httpx
    from apm import configure as CF
    agent = f"it968-{uuid.uuid4().hex[:6]}"
    comps = [{"kind": "server", "name": n, "state": "RUNNING", "ok": True} for n in ("AdminServer", "WLS_FORMS", "WLS_REPORTS")]
    state = "/opt/guardlynx/apm-state/apm-wls-domain-20261118-101500.json"
    calls = []

    async def ask(a, command, args, timeout=60.0):
        calls.append((dict(args), timeout))
        if args["action"] == "preview":
            if a.endswith("-old"):                                   # an agent on 9.6.8: no `left` in its answers
                return {"success": True, "component": "wls_domain", "no_change": False, "components": comps}
            return {"success": True, "component": "wls_domain", "left": [], "file": "http://127.0.0.1:7001 (domain forms_domain)", "diff": "+logFileFormat: extended\n",
                    "notes": ["3 WebLogic server(s)"], "no_change": False, "domain": "forms_domain", "url": "http://127.0.0.1:7001",
                    "user": args.get("admin_user") or "guardlynx_mon", "components": comps, "restart_servers": []}
        if args["action"] == "apply":
            if not args.get("admin_user"):
                return {"success": False, "component": "wls_domain", "needs_admin": True,
                        "error": "this WebLogic user may read but not change the configuration (HTTP 403)", "hint": "Enter one below"}
            return {"success": True, "component": "wls_domain", "applied": True, "status": "applied_restart_required",
                    "file": "http://127.0.0.1:7001 (domain forms_domain)", "backup_path": state, "diff": "+logFileFormat: extended\n",
                    "notes": ["n"], "tested": {"ok": True, "output": "ok"}, "components": comps, "restart_servers": ["WLS_FORMS"],
                    "restart_required": True, "domain": "forms_domain", "url": "http://127.0.0.1:7001",
                    "ohs": {"success": True, "file": "/u01/d/httpd.conf"}, "files": [{"file": "/u01/d/httpd.conf", "backup_path": "/u01/d/httpd.conf.bak"}]}
        return {"success": True, "component": "wls_domain", "tested": None, "reloaded": False}
    monkeypatch.setattr(CF, "_ask", ask)

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete, select, text
        from models.apm_model import ApmConfigChanges
        from models.audit_log_model import AuditLogs
        await create_db_and_tables()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        H = _tok()
        try:
            body = {"agent_name": agent, "component": "wls_domain", "service_name": "weblogic"}
            r = await c.post("/apm/configure", headers=H, json={**body, "action": "preview"})
            d = r.json()["data"]
            assert r.status_code == 200 and d["domain"] == "forms_domain" and len(d["components"]) == 3, r.text
            assert calls[-1][0]["component"] == "wls_domain" and "admin_user" not in calls[-1][0] and calls[-1][1] == CF.DOMAIN_TIMEOUT
            assert (await c.post("/apm/configure", headers=_tok("analyst"), json={**body, "action": "preview"})).status_code == 403

            # the saved sign-in may only read: nothing applied, the console is told to ask for an administrator
            d = (await c.post("/apm/configure", headers=H, json={**body, "action": "apply"})).json()["data"]
            assert d["success"] is False and d["needs_admin"] is True and d["rollback_available"] is False

            # with an administrator for this call
            r = await c.post("/apm/configure", headers=H, json={**body, "action": "apply", "reload": True,
                                                                "admin_user": " weblogic ", "admin_password": PW})
            d = r.json()["data"]
            assert d["success"] and d["status"] == "applied_restart_required" and d["restart_servers"] == ["WLS_FORMS"]
            assert d["rollback_available"] and d["backup_path"] == state and d["domain"] == "forms_domain"
            assert calls[-1][0]["admin_user"] == "weblogic" and calls[-1][0]["admin_password"] == PW and calls[-1][0]["reload"] is True
            assert "servers" not in calls[-1][0] and "ohs" not in calls[-1][0]                      # not sent: the whole domain
            await c.post("/apm/configure", headers=H, json={**body, "action": "apply", "servers": ["WLS_FORMS"], "ohs": False,
                                                            "admin_user": "weblogic", "admin_password": PW})
            assert calls[-1][0]["servers"] == ["WLS_FORMS"] and calls[-1][0]["ohs"] is False      # v9.6.9: one step
            assert calls[-2][0]["action"] == "preview"                                              # asked first whether the agent knows steps
            n = len(calls)                                                                          # an agent too old for steps: refused, not applied
            d2 = (await c.post("/apm/configure", headers=H, json={**body, "agent_name": agent + "-old", "action": "apply",
                                                                  "servers": ["WLS_FORMS"]})).json()["data"]
            assert d2["success"] is False and "older than 9.6.9" in d2["error"] and [x[0]["action"] for x in calls[n:]] == ["preview"]
            await c.post("/apm/configure", headers=H, json={**body, "action": "preview", "servers": ["WLS_FORMS"]})
            assert "servers" not in calls[-1][0]                                                    # a preview always shows everything
            assert PW not in r.text

            # the password is nowhere in the database
            async with get_async_session() as db:
                rows = (await db.execute(select(ApmConfigChanges).where(ApmConfigChanges.agent_name == agent))).scalars().all()
                assert len(rows) == 3 and all(PW not in json.dumps([x.result, x.notes, x.error, x.diff], default=str) for x in rows)
                aud = (await db.execute(select(AuditLogs).where(AuditLogs.target_id == agent))).scalars().all()
                assert aud and all(PW not in json.dumps({k: v for k, v in vars(x).items() if not k.startswith("_")}, default=str) for x in aud)

            lst = (await c.get("/apm/configure/changes", headers=H, params={"agent": agent})).json()["data"]["changes"]
            assert lst[0]["component"] == "wls_domain" and lst[0]["restart_servers"] == ["WLS_FORMS"] and len(lst[0]["components"]) == 3

            r = await c.post(f"/apm/configure/changes/{d['id']}/rollback", headers=H,
                             json={"reload": False, "admin_user": "weblogic", "admin_password": PW})
            assert r.json()["data"]["success"] and r.json()["data"]["status"] == "rolled_back" and PW not in r.text
            sent = calls[-1][0]
            assert sent["action"] == "rollback" and sent["backup_path"] == state and sent["admin_password"] == PW
            assert sent["backups"] == [{"file": "/u01/d/httpd.conf", "backup_path": "/u01/d/httpd.conf.bak"}]
        finally:
            async with get_async_session() as db:
                await db.execute(delete(ApmConfigChanges).where(ApmConfigChanges.agent_name == agent))
                await db.commit()
            await c.aclose()
    asyncio.run(go())
