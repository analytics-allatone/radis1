"""v9.5.2 one-click configure, server side: Tomcat / WildFly / JBoss are accepted, a change over
several files is stored and every backup is sent back on Rollback, the main file the agent reported
is offered in the File box, an agent older than 9.5.2 gets a clear answer.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_apm_configure952.py -q
"""
import asyncio
import os
import sys
import time
import uuid

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DB = os.getenv("WAF_IT_DB") == "1"


def test_configure_info_and_servers():
    from apm import setup as S
    from apm import configure as CF
    assert set(CF.COMPONENTS) >= {"nginx", "apache", "tomcat", "wildfly", "jboss", "weblogic"}
    for eng in ("tomcat", "wildfly", "jboss"):
        info = S.configure_info("app", eng, "a1", "svc")
        assert info["supported"] and info["needs_restart"] and info["component"] == eng and info["file_example"]
    web = S.web_component({"agent_name": "w1", "name": "/var/log/httpd/access_log", "engine": "apache", "status": "partial",
                           "detail": {"config": {"conf_path": "/u01/ohs/httpd.conf", "os": "linux"}}})
    assert web["configure"]["file"] == "/u01/ohs/httpd.conf" and web["configure"]["component"] == "apache"
    assert [k for k, _ in S.CONFIGURE_SERVERS] == ["nginx", "apache", "iis", "tomcat", "wildfly", "weblogic"]    # v9.9.0: IIS
    assert all(k in S.CONFIGURABLE and k in S.FILE_EXAMPLES for k, _ in S.CONFIGURE_SERVERS)
    assert S.configure_info("app", "node", "a1")["supported"] is False


def test_old_agent_gets_a_hint():
    from apm import configure as CF
    res = CF._old_agent("tomcat", {"success": False, "error": "unknown component 'tomcat' (one of nginx, apache, ...)"})
    assert "9.5.2" in res["hint"] and "Agent updates" in res["hint"]
    same = {"success": False, "error": "unknown component 'tomcat'"}
    assert CF._old_agent("nginx", same) is same
    assert "hint" not in CF._old_agent("tomcat", {"success": True})


def _tok(role="super_admin"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": f"{role}@cfg952.test", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key,
                                                     algorithm=settings.jwt_algorithm)}


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_multi_file_change_is_stored_and_rolled_back_together(monkeypatch):
    import httpx
    from apm import configure as CF
    agent = f"it952-{uuid.uuid4().hex[:6]}"
    files = [{"file": "/etc/apache2/apache2.conf", "backup_path": "/etc/apache2/apache2.conf.guardlynx-20261110-120000.bak"},
             {"file": "/etc/apache2/sites-available/000-default.conf",
              "backup_path": "/etc/apache2/sites-available/000-default.conf.guardlynx-20261110-120000.bak"}]
    calls = []

    async def ask(a, command, args, timeout=60.0):
        calls.append(dict(args))
        comp, act = args["component"], args["action"]
        if comp == "tomcat" and args.get("file") == "old-agent":
            return {"success": False, "error": "unknown component 'tomcat' (one of nginx, apache)"}
        if act == "preview":
            if comp == "apache" and not args.get("file"):
                return {"success": False, "error": "the Apache main configuration file (httpd.conf / apache2.conf) not found on this agent",
                        "hint": "Type its path", "candidates": ["/opt/ohs/httpd.conf"]}
            return {"success": True, "file": args.get("file") or "/opt/tomcat/conf/server.xml", "main": args.get("file"),
                    "diff": "--- a\n+++ b\n+x\n", "notes": ["n"], "no_change": False, "files": [{"file": f["file"], "backup_path": None} for f in files],
                    "detected": {"version": "2.4.58", "running": True}, "candidates": []}
        if act == "apply":
            if comp == "apache":
                return {"success": True, "applied": True, "status": "applied", "file": files[0]["file"], "main": files[0]["file"],
                        "backup_path": files[0]["backup_path"], "files": files, "modules": ["headers", "unique_id"], "diff": "+x",
                        "notes": ["n"], "tested": {"ok": True, "output": "Syntax OK"}, "reloaded": True, "reload_output": "apache2ctl -k graceful"}
            return {"success": True, "applied": True, "status": "applied_restart_required", "file": "/opt/tomcat/conf/server.xml",
                    "main": "/opt/tomcat/conf/server.xml", "backup_path": "/opt/tomcat/conf/server.xml.guardlynx-20261110-120001.bak",
                    "files": [{"file": "/opt/tomcat/conf/server.xml", "backup_path": "/opt/tomcat/conf/server.xml.guardlynx-20261110-120001.bak"}],
                    "diff": "+valve", "notes": ["RESTART required"], "tested": {"ok": True, "output": "the XML is well-formed"},
                    "restart_required": True}
        return {"success": True, "status": "rolled_back", "kept_current_as": "/x.rollback.bak", "tested": {"ok": True, "output": "ok"}}
    monkeypatch.setattr(CF, "_ask", ask)

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete
        from models.apm_model import ApmConfigChanges
        await create_db_and_tables()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        H = _tok()
        try:
            # a server the agent did not find: the answer carries the candidates; the typed file is passed on
            r = await c.post("/apm/configure", headers=H, json={"agent_name": agent, "component": "apache", "action": "preview"})
            assert r.status_code == 200 and r.json()["data"]["candidates"] == ["/opt/ohs/httpd.conf"], r.text
            r = await c.post("/apm/configure", headers=H, json={"agent_name": agent, "component": "apache", "action": "preview",
                                                                "file": "C:\\Apache24\\conf\\httpd.conf"})
            assert r.json()["data"]["file"] == "C:\\Apache24\\conf\\httpd.conf" and calls[-1]["file"] == "C:\\Apache24\\conf\\httpd.conf"
            assert (await c.post("/apm/configure", headers=H, json={"agent_name": agent, "component": "lighttpd", "action": "preview"})).status_code == 422
            assert (await c.post("/apm/configure", headers=_tok("analyst"), json={"agent_name": agent, "component": "tomcat"})).status_code == 403
            # an agent before 9.5.2
            r = await c.post("/apm/configure", headers=H, json={"agent_name": agent, "component": "tomcat", "action": "preview", "file": "old-agent"})
            assert "9.5.2" in r.json()["data"]["hint"]

            # Apache over two files + modules: stored, listed, rolled back together
            r = await c.post("/apm/configure", headers=H, json={"agent_name": agent, "component": "apache", "action": "apply", "reload": True})
            ch = r.json()["data"]
            assert r.status_code == 200 and ch["success"] and ch["rollback_available"], r.text
            assert ch["files"] == files and ch["modules"] == ["headers", "unique_id"]
            r = await c.get(f"/apm/configure/changes?agent={agent}", headers=H)
            assert r.json()["data"]["changes"][0]["files"] == files
            r = await c.post(f"/apm/configure/changes/{ch['id']}/rollback", headers=H, json={"reload": True})
            assert r.status_code == 200 and r.json()["data"]["status"] == "rolled_back", r.text
            sent = calls[-1]
            assert sent["action"] == "rollback" and sent["backups"] == files and sent["modules"] == ["headers", "unique_id"]
            assert sent["main"] == files[0]["file"] and sent["reload"] is True
            assert (await c.post(f"/apm/configure/changes/{ch['id']}/rollback", headers=H, json={})).status_code == 409

            # Tomcat, one file: file + backup_path as before, and the same pair in backups
            r = await c.post("/apm/configure", headers=H, json={"agent_name": agent, "component": "tomcat", "action": "apply"})
            t = r.json()["data"]
            assert t["status"] == "applied_restart_required" and t["restart_required"] and t["rollback_available"]
            r = await c.post(f"/apm/configure/changes/{t['id']}/rollback", headers=H, json={})
            assert r.json()["data"]["status"] == "rolled_back"
            assert calls[-1]["backup_path"] == t["backup_path"] and calls[-1]["component"] == "tomcat"
            assert calls[-1]["backups"] == [{"file": t["file"], "backup_path": t["backup_path"]}]

            # the Setup page offers the servers and the agents for "Configure another server"
            d = (await c.get("/apm/setup", headers=H)).json()["data"]
            assert [s["component"] for s in d["configure_servers"]] == ["nginx", "apache", "iis", "tomcat", "wildfly", "weblogic"]    # v9.9.0: IIS
            assert isinstance(d["agents"], list) and d["configurable"]["tomcat"]
        finally:
            await c.aclose()
            async with get_async_session() as db:
                await db.execute(delete(ApmConfigChanges).where(ApmConfigChanges.agent_name == agent))
                await db.commit()
    asyncio.run(go())
