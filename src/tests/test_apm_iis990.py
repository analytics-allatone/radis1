"""v9.9.0 - Microsoft IIS in APM, server side.

  * rollups / samples / log status with server = "iis" are ingested and shown like any web server
  * the request path: Web server measured from "IIS log: time-taken", App server not a separate hop
  * APM -> Setup: an IIS component per site with what it logs, the guide (Windows) and Configure now
  * POST /apm/configure component iis passes `sites` and `request_id` to the agent; an old agent gets a hint

    cd src && WAF_IT_DB=1 python -m pytest tests/test_apm_iis990.py -q
"""
import asyncio
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DB = os.getenv("WAF_IT_DB") == "1"
FOLDER = "C:\\inetpub\\logs\\LogFiles\\W3SVC1"


def _tok(role="super_admin"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": f"{role}@iis990.test", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key,
                                                     algorithm=settings.jwt_algorithm)}


def test_guide_and_configure_info():
    from apm import setup as S
    g = S.iis_guide("windows", {"site": "Shop", "log_path": "D:\\logs\\W3SVC2", "config": {"inherits": False, "flags": "Date, Time"}})
    text = " ".join((st["text"] or "") + " " + (st["code"] or "") for st in g["steps"])
    assert g["title"] == "Microsoft IIS" and "[name='Shop'].logFile.logExtFileFlags:" in text and "TimeTaken" in text
    assert "This site logs now: Date, Time." in text and "D:\\logs\\W3SVC2" in text and "no iisreset" in g["confirm"]
    assert "siteDefaults.logFile" in " ".join(st["code"] or "" for st in S.iis_guide("windows")["steps"])
    assert "Windows only" in S.iis_guide("rhel")["steps"][0]["title"]
    ref = {r["engine"]: r for r in S.reference()}
    assert ref["iis"]["group"] == "Web servers" and set(ref["iis"]["variants"]) == {"rhel", "debian", "windows"}
    c = S.configure_info("web", "iis", "WIN1")
    assert c["supported"] and c["component"] == "iis" and c["needs_restart"] is False and "appcmd" in c["what"]
    assert ("iis", "Microsoft IIS (Windows)") in S.CONFIGURE_SERVERS


def test_web_component_for_an_iis_site():
    from apm import setup as S
    src = {"agent_name": "WIN1", "kind": "web", "engine": "iis", "name": FOLDER, "site": "Default Web Site", "status": "partial",
           "hint": "Request times are read.", "detail": {"format": "w3c", "lines": 50, "parsed": 50, "with_request_time": 50, "with_request_id": 0,
                                                         "fields": ["rt_ms"], "missing": ["X-Request-ID (custom field)"],
                                                         "config": {"elf_fields": "date time cs-method cs-uri-stem sc-status time-taken", "inherits": True,
                                                                    "conf_path": "C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config"}}}
    c = S.web_component(src, "Windows")
    assert c["engine"] == "iis" and c["title"] == "Microsoft IIS · WIN1 · Default Web Site" and c["state"] == "amber"
    assert c["guide"]["engine"] == "iis" and c["guide"]["os"] == "windows" and c["configure"]["component"] == "iis"
    f = {x["var"]: x for x in c["current"]["fields"]}
    assert f["time-taken"]["present"] and f["time-taken"]["required"] and not f["X-Request-ID (custom field)"]["present"]
    assert c["current"]["format_def"].endswith("time-taken")


def test_old_agent_hint():
    from apm import configure as CF
    assert "9.9.0" in CF._old_agent("iis", {"success": False, "error": "unknown component 'iis' (one of nginx, apache)"})["hint"]


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_iis_requests_through_the_api(monkeypatch):
    import httpx
    from apm import configure as CF
    agent = f"iis990-{uuid.uuid4().hex[:6]}"
    now = datetime.now(timezone.utc)
    t1 = (now - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:00Z")
    asked = []

    async def ask(a, command, args, timeout=60.0):
        asked.append(dict(args))
        comps = [{"kind": "site", "name": "Default Web Site", "id": "1", "ok": True, "format": "W3C", "enabled": True, "fields": "Date, Time, TimeTaken"}]
        if args["action"] == "preview":
            return {"success": True, "component": "iis", "file": "C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config",
                    "diff": "@@ siteDefaults.logFile.logExtFileFlags\n", "notes": ["1 IIS site(s)"], "components": comps, "left": [], "no_change": False}
        return {"success": True, "component": "iis", "applied": True, "status": "applied", "file": "C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config",
                "backup_path": "C:\\sentinel-agent\\apm-state\\apm-iis-20261119-140000.json", "diff": "@@ x\n", "notes": [], "components": comps,
                "tested": {"ok": True, "output": "read back"}, "reloaded": True, "restart_required": False}
    monkeypatch.setattr(CF, "_ask", ask)

    async def go():
        from main import app
        from db.db import create_db_and_tables
        from apm.ingest import ingest_apm
        await create_db_and_tables()
        hist = [0] * 11
        hist[5] = 30
        await ingest_apm("apm_web", [
            {"agent_name": agent, "kind": "rollup", "rows": [
                {"ts": t1, "server": "iis", "site": "default web site", "method": "GET", "route": "/orders/{n}", "count": 30, "errors_5xx": 1,
                 "errors_4xx": 0, "rt_n": 30, "rt_sum": 9000.0, "rt_max": 6100.0, "rt_p50": 200.0, "rt_p95": 900.0, "bytes": 1000, "hist": hist}]},
            {"agent_name": agent, "kind": "samples", "rows": [
                {"ts": now.isoformat(), "server": "iis", "site": "default web site", "method": "POST", "path": "/report/run.aspx", "status": 500,
                 "rt_ms": 6100.0, "client_ip": "49.36.10.3", "sample_reason": "slow", "weight": 1, "log_path": FOLDER, "request_id": f"apm-{agent}"}]},
            {"agent_name": agent, "kind": "status", "sources": [
                {"server": "iis", "log_path": FOLDER, "site": "Default Web Site", "status": "partial", "format": "w3c", "lines": 30, "parsed": 30,
                 "with_request_time": 30, "with_request_id": 0, "fields": ["rt_ms"], "missing": ["X-Request-ID (custom field)"],
                 "hint": "Request times are read.", "config": {"elf_fields": "date time cs-method cs-uri-stem sc-status time-taken", "iis": True}}]}])
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        H = _tok()
        try:
            o = (await c.get("/apm/overview", headers=H, params={"agent": agent, "hours": 1})).json()["data"]
            assert o["kpis"]["requests"] == 30 if "requests" in o["kpis"] else o["has_data"]
            comps = (await c.get("/apm/components", headers=H, params={"agent": agent, "hours": 1})).json()["data"]["tiles"]
            web = [t for t in comps if t["tier"] == "web"]
            assert web and "IIS" in web[0]["name"] + str(web[0].get("detail")), web
            assert (await c.get("/apm/component", headers=H, params={"id": web[0]["id"], "hours": 1})).status_code == 200
            r = (await c.get("/apm/requests", headers=H, params={"agent": agent, "hours": 1, "mode": "completed"})).json()["data"]["requests"]
            assert r[0]["web"]["server"] == "iis" and r[0]["hops"]["web"]["state"] == "measured" and r[0]["hops"]["web"]["by"] == "IIS log: time-taken"
            assert r[0]["hops"]["app"]["state"] == "absent" and "inside IIS" in r[0]["hops"]["app"]["reason"]
            d = (await c.get("/apm/request", headers=H, params={"key": r[0]["key"]})).json()["data"]
            assert d["web"]["rt_ms"] == 6100.0 and d["hops"]["web"]["state"] == "measured"
            s = (await c.get("/apm/setup", headers=H, params={"agent": agent})).json()["data"]
            comp = [x for x in s["components"] if x.get("engine") == "iis"]
            assert len(comp) == 1 and comp[0]["configure"]["component"] == "iis" and comp[0]["guide"]["title"] == "Microsoft IIS"
            assert any(x["engine"] == "iis" for x in s["reference"]) if "reference" in s else True

            body = {"agent_name": agent, "component": "iis", "action": "preview", "request_id": True, "sites": ["Default Web Site"]}
            p = (await c.post("/apm/configure", headers=H, json=body)).json()["data"]
            assert p["success"] and p["components"][0]["name"] == "Default Web Site"
            assert asked[-1]["request_id"] is True and asked[-1]["sites"] == ["Default Web Site"] and asked[-1]["component"] == "iis"
            a = (await c.post("/apm/configure", headers=H, json={**body, "action": "apply"})).json()["data"]
            assert a["success"] and a["status"] == "applied" and a["rollback_available"] and a["backup_path"].endswith(".json")
            assert asked[-1]["action"] == "apply" and asked[-1]["request_id"] is True
            rb = (await c.post(f"/apm/configure/changes/{a['id']}/rollback", headers=H, json={"reload": True})).json()["data"]
            assert rb["success"] and asked[-1]["action"] == "rollback" and asked[-1]["backup_path"] == a["backup_path"]
            assert (await c.post("/apm/configure", headers=_tok("analyst"), json=body)).status_code == 403
        finally:
            await c.aclose()
    asyncio.run(go())
