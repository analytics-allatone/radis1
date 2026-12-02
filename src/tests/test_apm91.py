"""v9.1 APM server tests: replication sample ingestion, DR pair model + verdict, the
DB-REPLICATION-* / DB-ROLE-CHANGE rules (one alert per window), the configuration change log
(apply / rollback with a fake agent), the kill-session endpoint (admin gated, audited, fake
agent), Forms & Reports ingestion, setup guide builders.

Pure parts always run; the end-to-end part needs the scratch PostgreSQL:

    cd src && set -a && . ../../apm.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_apm91.py -q
"""
from __future__ import annotations

import asyncio
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

IT = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")


# ── pure ────────────────────────────────────────────────────────────────────────
def test_sample_row_and_verdict():
    from apm import replication as R
    ev = {"timestamp": "2026-11-04T10:00:00Z", "service_name": "PRODCDB_DR", "category": "oracle_health",
          "replication": {"engine": "oracle", "role": "standby", "health": "broken", "apply_lag_s": 420, "transport_lag_s": 2,
                          "gap": True, "gap_detail": "thread 1: sequences 1021–1023", "apply_running": True, "errors": ["x"],
                          "peers": [{"name": "p"}], "mode": {"mrp_status": "WAIT_FOR_GAP", "nested": {"a": 1}},
                          "switchover_status": "NOT ALLOWED"}}
    row = R.sample_row("db-dr", ev)
    assert row["role"] == "standby" and row["apply_lag_s"] == 420.0 and row["gap"] is True and row["engine"] == "oracle"
    assert row["detail"]["mode"]["mrp_status"] == "WAIT_FOR_GAP" and isinstance(row["detail"]["mode"]["nested"], str)
    assert R.sample_row("a", {"service_name": "x"}) is None

    class Pair:
        lag_warn_s, lag_crit_s = 60.0, 300.0
    p = {"agent_name": "a", "service_name": "P", "role": "primary", "health": "ok", "errors": [], "stale": False}
    s = {"agent_name": "b", "service_name": "S", "role": "standby", "health": "ok", "apply_lag_s": 90, "errors": [], "stale": False, "gap": False}
    v = R.verdict(Pair(), p, s)
    assert v["state"] == "warn" and "apply lag 90 s" in v["reasons"][0]
    s2 = dict(s, apply_lag_s=420, gap=True, health="broken", errors=["managed recovery (MRP) is not running"], detail={"gap_detail": "seq 1-2"})
    v = R.verdict(Pair(), p, s2)
    assert v["state"] == "crit" and any("gap" in r for r in v["reasons"]) and any("MRP" in r for r in v["reasons"])
    v = R.verdict(Pair(), dict(p, role="standby"), dict(s, role="primary", apply_lag_s=1))
    assert v["state"] == "warn" and "swapped" in v["reasons"][0]
    v = R.verdict(Pair(), {"agent_name": "a", "service_name": "P", "role": None, "stale": True, "reason": "no sample"}, s)
    assert v["state"] == "unknown"


def test_setup_guides_and_configure_info():
    from apm import setup as S
    ref = {r["engine"]: r for r in S.reference()}
    assert {"weblogic", "forms", "reports"} <= set(ref)
    wl = ref["weblogic"]["variants"]["rhel"]
    assert "time-taken" in wl["steps"][0]["code"] and "cs(X-Request-ID)" in wl["steps"][0]["code"]
    assert "wlst" in wl["steps"][0]["where"].lower()
    assert "restart" in wl["steps"][1]["text"].lower()
    assert "WEBCOMMAND_ACCESS" in ref["reports"]["variants"]["rhel"]["steps"][0]["text"] or "webcommand_access" in ref["reports"]["variants"]["rhel"]["steps"][0]["code"]
    assert "APM_REPORTS_URL" in ref["reports"]["variants"]["rhel"]["steps"][1]["code"]
    assert S.configure_info("db", "postgresql", "a", "svc") == {"supported": True, "component": "postgresql", "agent_name": "a", "service_name": "svc",
                                                                "what": S.CONFIGURABLE["postgresql"], "needs_restart": True,
                                                                "file": None, "file_example": S.FILE_EXAMPLES["postgresql"]}
    # v9.5.2: WildFly / JBoss / Tomcat are configurable; httpd means apache; the reported main file is offered
    assert S.configure_info("app", "wildfly", "a", "s")["supported"] is True
    assert S.configure_info("app", "jboss", "a", "s")["component"] == "jboss"
    assert S.configure_info("app", "tomcat", "a", "s")["needs_restart"] is True
    assert S.configure_info("web", "httpd", "a", file="/opt/ohs/httpd.conf") | {"what": ""} == {
        "supported": True, "component": "apache", "agent_name": "a", "service_name": None, "what": "", "needs_restart": False,
        "file": "/opt/ohs/httpd.conf", "file_example": S.FILE_EXAMPLES["apache"]}
    assert S.configure_info("app", "gunicorn", "a", "s")["supported"] is False
    assert S.configure_info("app", "weblogic", "a", "s")["supported"] is True
    assert S.configure_info("waf", "waf", "g")["supported"] is False


def test_forms_row():
    from apm.ingest import forms_row
    ev = {"timestamp": "2026-11-04T10:00:00Z", "forms": {"sessions": 3, "cpu_pct": 4.5, "rss_bytes": 900, "oldest_s": 100, "by_user": {"hr": 2, "fin": 1},
                                                        "runtimes": [{"pid": 1, "user": "hr", "age_s": 5, "cpu_pct": 1, "rss_bytes": 300}]},
          "reports": [{"url": "u", "server": "rep1", "ok": True, "counts": {"running": 1, "queued": 2, "failed": 1, "finished": 4}, "jobs": [{"id": "1", "status": "running"}]}],
          "reports_procs": {"engines": 2}}
    r = forms_row("forms01", ev)
    assert (r["forms_sessions"], r["reports_running"], r["reports_queued"], r["reports_failed"], r["reports_engines"]) == (3, 1, 2, 1, 2)
    assert r["reports"][0]["jobs"][0]["status"] == "running"
    assert forms_row("a", {"timestamp": "x"}) is None


def test_rules_registered():
    from detections.engine import DEFAULT_RULES
    ids = {r["rule_id"] for r in DEFAULT_RULES}
    assert {"DB-REPLICATION-LAG", "DB-REPLICATION-BROKEN", "DB-ROLE-CHANGE"} <= ids


# ── end to end ──────────────────────────────────────────────────────────────────
@IT
def test_replication_pairs_rules_configure_and_kill():
    import httpx
    from sqlalchemy import delete, select
    from auth.jwt_auth import create_access_token
    from db.db import create_db_and_tables, get_async_session, push_data_to_db
    from main import app
    from models.db_replication_model import DbReplicationPairs, DbReplicationSamples
    from models.security_alert_model import SecurityAlerts
    from models.apm_model import ApmConfigChanges, ApmFormsReports
    from models.db_events_models import OracleDbEvents
    import apm.configure as CF
    from utils import audit as AU

    tag = uuid.uuid4().hex[:6]
    prim, dr = f"it91p-{tag}", f"it91d-{tag}"
    admin = create_access_token({"id": 1, "email": f"it91-{tag}@bank.in", "role": "super_admin"})
    analyst = create_access_token({"id": 2, "email": f"it91a-{tag}@bank.in", "role": "analyst"})
    H, HA = {"Authorization": f"Bearer {admin}"}, {"Authorization": f"Bearer {analyst}"}

    def repl(role, lag, health="ok", **kw):
        return {"engine": "oracle", "role": role, "health": health, "apply_lag_s": lag, "transport_lag_s": 1, "gap": False,
                "apply_running": True, "errors": [], "peers": [], "mode": {"open_mode": "READ WRITE"}, **kw}

    def health_event(agent, svc, r, ts=None):
        return {"meta_data": {"agent_name": agent, "main_ip": "10.0.0.1"},
                "event_data": [{"category": "oracle_health", "engine": "oracle", "service_name": svc, "action": "db_health",
                                "timestamp": (ts or datetime.now(timezone.utc)).isoformat(), "replication": r}]}

    calls = []

    async def fake_ask(agent, command, args, timeout=60.0):
        calls.append((agent, command, args))
        if command == "apm_configure":
            if args["action"] == "preview":
                return {"success": True, "file": "/etc/nginx/nginx.conf", "diff": "--- a\n+++ b\n+log_format guardlynx", "notes": ["n"], "no_change": False}
            if args["action"] == "apply":
                return {"success": True, "applied": True, "status": "applied_not_reloaded", "file": "/etc/nginx/nginx.conf",
                        "backup_path": "/etc/nginx/nginx.conf.guardlynx-20261104-101500.bak", "diff": "+x", "notes": ["n"],
                        "tested": {"ok": True, "output": "syntax is ok"}, "reloaded": False, "restart_required": False}
            if args["action"] == "rollback":
                return {"success": True, "kept_current_as": "/etc/nginx/nginx.conf.guardlynx-20261104-101600.rollback.bak",
                        "tested": {"ok": True}, "reloaded": False}
        if command == "db_kill_session":
            if args["session_id"] == "1,1":
                return {"success": False, "error": "ORA-01031: insufficient privileges", "hint": "GRANT ALTER SYSTEM TO MON;"}
            return {"success": True, "command": "ALTER SYSTEM KILL SESSION '132,4411' IMMEDIATE", "detail": "done"}
        if command == "apm_live":
            return {"services": [{"engine": "oracle", "service_name": "PRODCDB", "ok": True,
                                  "rows": [{"session_id": "132,4411", "digest": "abc", "statement": "SELECT ?", "elapsed_ms": 5}]}]}
        return {}

    async def go():
        await create_db_and_tables()
        async with get_async_session() as db:
            await db.execute(delete(DbReplicationPairs).where(DbReplicationPairs.name.like("it91%")))
            await db.commit()
        # ── ingestion: health events → samples
        t0 = datetime.now(timezone.utc)
        await push_data_to_db(health_event(prim, "PRODCDB", repl("primary", None), t0 - timedelta(minutes=3)))
        await push_data_to_db(health_event(dr, "PRODCDB_DR", repl("standby", 30), t0 - timedelta(minutes=3)))
        async with get_async_session() as db:
            rows = (await db.execute(select(DbReplicationSamples).where(DbReplicationSamples.agent_name.in_([prim, dr])))).scalars().all()
            assert {(r.service_name, r.role) for r in rows} == {("PRODCDB", "primary"), ("PRODCDB_DR", "standby")}
            assert (await db.execute(select(OracleDbEvents).where(OracleDbEvents.agent_name == dr))).scalars().first().replication["role"] == "standby"

        tr = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=tr, base_url="http://test") as c:
            r = await c.get("/api/v1/db/replication/candidates", headers=H)
            assert r.status_code == 200 and {x["service_name"] for x in r.json()["data"]["instances"] if x["agent_name"] in (prim, dr)} == {"PRODCDB", "PRODCDB_DR"}
            body = {"name": f"it91 {tag}", "engine": "oracle", "primary_agent": prim, "primary_service": "PRODCDB", "standby_agent": dr,
                    "standby_service": "PRODCDB_DR", "lag_warn_s": 60, "lag_crit_s": 300}
            r = await c.post("/api/v1/db/replication/pairs", headers=H, json={**body, "standby_agent": prim, "standby_service": "PRODCDB"})
            assert r.status_code == 400
            r = await c.post("/api/v1/db/replication/pairs", headers=H, json=body)
            assert r.status_code == 201, r.text
            d = r.json()["data"]
            pid = d["id"]
            assert d["state"] == "ok" and d["standby"]["role"] == "standby" and d["lag_s"] == 30 and d["current_primary"]["agent_name"] == prim
            r = await c.post("/api/v1/db/replication/pairs", headers=H, json=body)
            assert r.status_code == 409

            # ── lag grows beyond critical + gap → crit; rules fire once per window
            await push_data_to_db(health_event(dr, "PRODCDB_DR", repl("standby", 420, "broken", gap=True, gap_detail="seq 1021-1023",
                                                                           errors=["managed recovery (MRP) is not running"], apply_running=False)))
            r = await c.get("/api/v1/db/replication/pairs", headers=H)
            mine = [p for p in r.json()["data"]["pairs"] if p["id"] == pid][0]
            assert mine["state"] == "crit" and any("gap" in x for x in mine["reasons"])
            r = await c.get(f"/api/v1/db/replication/pairs/{pid}/history?hours=1", headers=H)
            assert r.status_code == 200 and r.json()["data"]["standby"][-1]["apply_lag_s"] == 420
            r = await c.get(f"/api/v1/db/replication/instance?agent_name={dr}&service_name=PRODCDB_DR", headers=H)
            assert r.json()["data"]["instance"]["gap"] is True and r.json()["data"]["pairs"][0]["id"] == pid
            r = await c.get("/api/v1/db/replication/summary", headers=H)
            assert r.json()["data"]["crit"] >= 1 and r.json()["data"]["worst"] == "crit"

            from detections.engine import load_rules, raise_alert, invalidate_rules
            from apm.replication import check_replication
            invalidate_rules()
            async with get_async_session() as db:
                await db.execute(delete(SecurityAlerts).where(SecurityAlerts.agent_name == dr))
                await db.commit()
                rules = await load_rules(db)
                n1 = await check_replication(db, rules, raise_alert)
                n2 = await check_replication(db, rules, raise_alert)            # same window → de-duplicated
                await db.commit()
                al = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.agent_name == dr))).scalars().all()
            ids = sorted(a.rule_id for a in al)
            assert n1 >= 2 and n2 == 0, (n1, n2)
            assert ids == ["DB-REPLICATION-BROKEN", "DB-REPLICATION-LAG"], ids
            assert "420 s" in [a for a in al if a.rule_id == "DB-REPLICATION-LAG"][0].detail

            # ── role change (failover): standby becomes primary → DB-ROLE-CHANGE, roles swapped warning
            await push_data_to_db(health_event(dr, "PRODCDB_DR", repl("primary", None)))
            await push_data_to_db(health_event(prim, "PRODCDB", repl("standby", 5)))
            r = await c.get("/api/v1/db/replication/pairs", headers=H)
            mine = [p for p in r.json()["data"]["pairs"] if p["id"] == pid][0]
            assert mine["last_role_change"]["to"] in ("primary", "standby") and mine["current_primary"]["agent_name"] == dr
            assert any("swapped" in x for x in mine["reasons"])
            async with get_async_session() as db:
                rules = await load_rules(db)
                n3 = await check_replication(db, rules, raise_alert)
                await db.commit()
                al = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.agent_name == dr, SecurityAlerts.rule_id == "DB-ROLE-CHANGE"))).scalars().all()
            assert n3 >= 1 and len(al) == 1

            r = await c.put(f"/api/v1/db/replication/pairs/{pid}", headers=H, json={**body, "enabled": False})
            assert r.status_code == 200 and r.json()["data"]["state"] == "disabled"

            # ── one-click configure: preview writes nothing, apply logs the change, rollback restores (fake agent)
            orig = CF._ask
            CF._ask = fake_ask
            try:
                r = await c.post("/api/v1/apm/configure", headers=HA, json={"agent_name": prim, "component": "nginx", "action": "preview"})
                assert r.status_code == 403                                         # analyst: not allowed
                r = await c.post("/api/v1/apm/configure", headers=H, json={"agent_name": prim, "component": "nginx", "action": "preview"})
                assert r.status_code == 200 and "+log_format guardlynx" in r.json()["data"]["diff"]
                async with get_async_session() as db:
                    assert (await db.execute(select(ApmConfigChanges).where(ApmConfigChanges.agent_name == prim))).scalars().first() is None
                r = await c.post("/api/v1/apm/configure", headers=H, json={"agent_name": prim, "component": "nginx", "action": "apply", "reload": True})
                assert r.status_code == 200, r.text
                ch = r.json()["data"]
                assert ch["status"] == "applied_not_reloaded" and ch["rollback_available"] and ch["backup_path"].endswith(".bak")
                assert calls[-1][2]["reload"] is True
                r = await c.get(f"/api/v1/apm/configure/changes?agent={prim}", headers=H)
                assert r.json()["data"]["changes"][0]["id"] == ch["id"]
                r = await c.post(f"/api/v1/apm/configure/changes/{ch['id']}/rollback", headers=H, json={"reload": False})
                assert r.status_code == 200 and r.json()["data"]["status"] == "rolled_back"
                assert calls[-1][2]["backup_path"] == ch["backup_path"]
                r = await c.post(f"/api/v1/apm/configure/changes/{ch['id']}/rollback", headers=H, json={"reload": False})
                assert r.status_code == 409
                r = await c.post("/api/v1/apm/configure/changes/999999/rollback", headers=H, json={})
                assert r.status_code == 404

                # ── sessions running a statement + kill (admin only, audited, grant hint)
                r = await c.get(f"/api/v1/apm/db/sessions?agent_name={prim}&service_name=PRODCDB&digest=abc", headers=H)
                assert r.status_code == 200 and r.json()["data"]["rows"][0]["session_id"] == "132,4411" and r.json()["data"]["source"] == "agent (now)"
                kill = {"agent_name": prim, "engine": "oracle", "service_name": "PRODCDB", "session_id": "132,4411", "mode": "kill"}
                r = await c.post("/api/v1/apm/db/kill-session", headers=HA, json=kill)
                assert r.status_code == 403
                r = await c.post("/api/v1/apm/db/kill-session", headers=H, json=kill)
                assert r.status_code == 200 and r.json()["data"]["success"] and "KILL SESSION" in r.json()["data"]["command"]
                r = await c.post("/api/v1/apm/db/kill-session", headers=H, json={**kill, "session_id": "1,1", "mode": "cancel"})
                assert r.status_code == 200 and not r.json()["data"]["success"] and "GRANT ALTER SYSTEM" in r.json()["data"]["hint"]
                r = await c.post("/api/v1/apm/db/kill-session", headers=H, json={**kill, "engine": "redis"})
                assert r.status_code == 422
            finally:
                CF._ask = orig
            async with get_async_session() as db:
                from models.audit_log_model import AuditLogs
                acts = [a.action for a in (await db.execute(select(AuditLogs).where(AuditLogs.actor_email == f"it91-{tag}@bank.in"))).scalars().all()]
            assert {"apm.configure.preview", "apm.configure.apply", "apm.configure.rollback", "apm.db.kill_session", "apm.db.cancel_session"} <= set(acts), acts

            # ── Forms & Reports ingestion
            await push_data_to_db({"meta_data": {"agent_name": prim, "main_ip": "1.1.1.1"}, "event_data": [{
                "category": "apm_web", "kind": "forms", "timestamp": datetime.now(timezone.utc).isoformat(),
                "forms": {"sessions": 2, "cpu_pct": 1.0, "rss_bytes": 10, "by_user": {"hr": 2}, "runtimes": []},
                "reports": [{"url": "u", "server": "rep1", "ok": True, "counts": {"running": 1, "queued": 0, "failed": 0, "finished": 2}, "jobs": []}],
                "reports_procs": {"engines": 1}, "sources": [{"kind": "forms", "name": "frmweb", "status": "ok", "detail": "2 Forms runtime process(es)"}]}]})
            r = await c.get(f"/api/v1/apm/forms?hours=1&agent={prim}", headers=H)
            d = r.json()["data"]
            assert d["agents"][0]["forms"]["sessions"] == 2 and d["agents"][0]["reports"]["running"] == 1
            r = await c.get(f"/api/v1/apm/setup?agent={prim}", headers=H)
            comps = [x for x in r.json()["data"]["components"] if x["kind"] == "forms"]
            assert comps and comps[0]["state"] == "green" and comps[0]["guide"]["engine"] == "forms"

            r = await c.delete(f"/api/v1/db/replication/pairs/{pid}", headers=H)
            assert r.status_code == 200
        async with get_async_session() as db:
            await db.execute(delete(DbReplicationSamples).where(DbReplicationSamples.agent_name.in_([prim, dr])))
            await db.execute(delete(ApmFormsReports).where(ApmFormsReports.agent_name == prim))
            from models.apm_model import ApmSources
            await db.execute(delete(ApmSources).where(ApmSources.agent_name == prim))
            await db.execute(delete(OracleDbEvents).where(OracleDbEvents.agent_name.in_([prim, dr])))
            await db.execute(delete(ApmConfigChanges).where(ApmConfigChanges.agent_name == prim))
            await db.commit()

    asyncio.run(go())
