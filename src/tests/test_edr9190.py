"""v9.19.0 - EDR: host isolation, file quarantine, threat hunting, storyline.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_edr9190.py -q
"""
import asyncio
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)
DB = os.getenv("WAF_IT_DB") == "1"
UTC = timezone.utc

from core.settings import settings  # noqa: E402
from edr import hunt  # noqa: E402


def _tok(role="super_admin", email="soc@v9190.test"):
    import jwt
    return {"Authorization": "Bearer " + jwt.encode({"sub": email, "id": 1, "email": email, "role": role, "type": "access",
                                                      "exp": int(time.time()) + 900}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}


# ── pure: the hunt query builder turns conditions into safe column filters ────
def test_hunt_catalog_and_validation():
    cat = {s["id"]: s for s in hunt.catalog()}
    assert set(cat) == {"process", "network", "file", "usb", "auth"}
    pf = {f["name"]: f for f in cat["process"]["fields"]}
    assert "process_command_line" in pf and pf["process_pid"]["type"] == "int"
    assert {o["op"] for o in pf["process_name"]["ops"]} >= {"eq", "contains", "in", "set"}
    assert hunt.validate("process", [{"field": "process_name", "op": "contains", "value": "x"}], "all") is None
    assert "unknown field" in hunt.validate("process", [{"field": "secret_column", "op": "eq", "value": "x"}], "all")
    assert "number" in hunt.validate("process", [{"field": "process_pid", "op": "gt", "value": "abc"}], "all")
    assert hunt.validate("nope", [], "all") and hunt.validate("process", [], "both")
    # a value with SQL/LIKE metacharacters is escaped, never interpreted
    cond = hunt._condition(hunt.SOURCES["process"]["model"], "process", {"field": "process_command_line", "op": "contains", "value": "100%' OR 1=1 --"})
    assert cond is not None


@pytest.mark.skipif(not DB, reason="needs PostgreSQL (WAF_IT_DB=1)")
def test_isolation_quarantine_hunt_storyline():
    import httpx
    from unittest.mock import patch

    replies = {}          # (command, mode) -> reply dict ; or a callable(args)->reply
    sent = []

    async def fake_mqtt(agent_name, command, args=None, timeout=None):
        sent.append((agent_name, command, args))
        key = (command, (args or {}).get("mode"))
        r = replies.get(key, replies.get(command))
        return r(args) if callable(r) else r

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete, select
        from models.agent_model import Agents
        from models.alerting_model import AlertDeliveries  # noqa: F401 (ensure metadata import order)
        from models.edr_model import HuntQueries, IsolationState, QuarantinedFiles
        from models.event_model import FileEvents, NetworkEvents, ProcessEvents
        from models.response_model import ResponseActions
        from models.security_alert_model import SecurityAlerts
        from models.audit_log_model import AuditLogs
        await create_db_and_tables()
        tag = uuid.uuid4().hex[:6]
        agent = f"win-{tag}"
        A = _tok()
        now = datetime.now(UTC)
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")

        async def wipe():
            async with get_async_session() as db:
                for m in (IsolationState, QuarantinedFiles, HuntQueries):
                    await db.execute(delete(m))
                await db.execute(delete(ResponseActions).where(ResponseActions.agent_name == agent))
                for m in (ProcessEvents, NetworkEvents, FileEvents):
                    await db.execute(delete(m).where(m.agent_name == agent))
                await db.execute(delete(SecurityAlerts).where(SecurityAlerts.agent_name == agent))
                await db.execute(delete(Agents).where(Agents.agent_name == agent))
                await db.commit()
        await wipe()
        try:
            async with get_async_session() as db:
                db.add(Agents(agent_name=agent, host_name=f"{agent}.corp", os="Windows", is_active=True, status="active", last_seen_at=now))
                await db.commit()

            with patch("utils.mqtt_utils.mqtt_request", fake_mqtt):
                # ─────────────── host isolation ───────────────
                replies[("isolate_host", "isolate")] = {"isolated": True, "mode": "isolate",
                                                         "allowed": {"all": ["10.9.9.9", "8.8.8.8"]}, "auto_release_at": (now + timedelta(hours=4)).isoformat(), "at": now.isoformat()}
                r = await c.post("/edr/isolate", headers=A, json={"agent_name": agent, "allow": ["8.8.8.8"], "auto_release_minutes": 240, "reason": "ransomware on host"})
                assert r.status_code == 200 and r.json()["data"]["isolated"] is True and r.json()["message"] == "Machine isolated."
                assert sent[-1][1] == "isolate_host" and sent[-1][2]["auto_release_minutes"] == 240 and sent[-1][2]["allow"] == ["8.8.8.8"]
                assert r.json()["data"]["allowed_effective"] == ["10.9.9.9", "8.8.8.8"] and r.json()["data"]["auto_release_at"]
                lst = (await c.get("/edr/isolation", headers=A)).json()["data"]
                assert lst["count"] == 1 and lst["isolated"][0]["agent_name"] == agent and lst["isolated"][0]["isolated_by"] == "soc@v9190.test"
                assert (await c.get(f"/edr/isolation/{agent}", headers=A)).json()["data"]["isolated"] is True
                # unknown agent / offline
                assert (await c.post("/edr/isolate", headers=A, json={"agent_name": "ghost"})).status_code == 404
                replies[("isolate_host", "isolate")] = None            # offline
                other = f"lin-{tag}"
                async with get_async_session() as db:
                    db.add(Agents(agent_name=other, is_active=True, status="active"))
                    await db.commit()
                r = await c.post("/edr/isolate", headers=A, json={"agent_name": other})
                assert r.status_code == 200 and r.json()["data"]["isolated"] is False and r.json()["data"]["last_result"] == "offline"
                async with get_async_session() as db:
                    await db.execute(delete(IsolationState).where(IsolationState.agent_name == other))
                    await db.execute(delete(Agents).where(Agents.agent_name == other))
                    await db.commit()
                # release
                replies[("isolate_host", "release")] = {"isolated": False, "mode": "release", "ok": True, "at": now.isoformat()}
                r = await c.post("/edr/release", headers=A, json={"agent_name": agent, "reason": "cleaned"})
                assert r.status_code == 200 and r.json()["data"]["isolated"] is False and r.json()["message"] == "Machine released."
                assert (await c.get("/edr/isolation", headers=A)).json()["data"]["count"] == 0
                async with get_async_session() as db:
                    st = (await db.execute(select(IsolationState).where(IsolationState.agent_name == agent))).scalars().first()
                    assert st.released_by == "soc@v9190.test" and st.released_at is not None
                    acts = [(a.kind, a.result) for a in (await db.execute(select(ResponseActions).where(ResponseActions.agent_name == agent, ResponseActions.kind == "isolate"))).scalars().all()]
                    assert ("isolate", "ok") in acts

                # ─────────────── file quarantine ───────────────
                sha = "a" * 64
                replies["quarantine_file"] = lambda args: ({"ok": True, "quarantine_id": "q_" + tag, "original_path": args["path"], "file_name": "evil.exe",
                                                            "sha256": sha, "size_bytes": 2048, "permissions": "0o644", "at": now.isoformat()} if args.get("mode") == "quarantine"
                                                           else {"ok": True, "quarantine_id": args.get("quarantine_id"), "restored_to": "C:\\\\tmp\\\\evil.exe", "at": now.isoformat()})
                r = await c.post("/edr/quarantine", headers=A, json={"agent_name": agent, "path": "C:\\tmp\\evil.exe", "sha256": sha, "reason": "trojan"})
                assert r.status_code == 200 and r.json()["data"]["status"] == "quarantined" and r.json()["data"]["sha256"] == sha
                assert sent[-1][2] == {"mode": "quarantine", "path": "C:\\tmp\\evil.exe", "reason": "trojan", "sha256": sha}
                qrow = r.json()["data"]["id"]
                ql = (await c.get("/edr/quarantine", headers=A)).json()["data"]
                assert ql["count"] == 1 and ql["files"][0]["file_name"] == "evil.exe"
                # a refused quarantine (critical / wrong hash) is reported, no row
                replies["quarantine_file"] = {"ok": False, "error": "refused: a system-critical file", "at": now.isoformat()}
                r = await c.post("/edr/quarantine", headers=A, json={"agent_name": agent, "path": "/bin/sh"})
                assert r.status_code == 200 and r.json()["data"]["ok"] is False and "system-critical" in r.json()["message"]
                assert (await c.get("/edr/quarantine", headers=A)).json()["data"]["count"] == 1
                # restore
                replies["quarantine_file"] = {"ok": True, "quarantine_id": "q_" + tag, "restored_to": "C:\\tmp\\evil.exe", "at": now.isoformat()}
                r = await c.post(f"/edr/quarantine/{qrow}/restore", headers=A, json={"overwrite": True})
                assert r.status_code == 200 and r.json()["data"]["status"] == "restored"
                assert (await c.post(f"/edr/quarantine/{qrow}/restore", headers=A, json={})).status_code == 409    # already restored

                # ─────────────── threat hunting ───────────────
                async with get_async_session() as db:
                    db.add_all([
                        ProcessEvents(agent_name=agent, action="exec", outcome="success", severity="high", collector="process",
                                      process_pid=4120, process_ppid=800, process_name="powershell.exe", process_executable="C:\\Windows\\ps.exe",
                                      process_command_line="powershell -enc ZQBj...", process_user="corp\\\\admin", process_sha256="b" * 64, risk_score=88.0,
                                      mitre_technique="T1059.001", process_start_time=now - timedelta(minutes=5), timestamp=now - timedelta(minutes=5)),
                        ProcessEvents(agent_name=agent, action="exec", outcome="success", severity="low", collector="process",
                                      process_pid=900, process_ppid=4120, process_name="whoami.exe", process_command_line="whoami /all",
                                      timestamp=now - timedelta(minutes=4)),
                        ProcessEvents(agent_name=agent, action="exec", outcome="success", severity="info", collector="process",
                                      process_pid=800, process_name="explorer.exe", timestamp=now - timedelta(minutes=9)),
                        NetworkEvents(agent_name=agent, action="connect", outcome="success", severity="high", collector="network",
                                      process_pid=4120, process_name="powershell.exe", network_direction="outbound", network_dst_ip="185.1.2.3",
                                      network_dst_port=443, network_dns_query="evil.example", ioc_match="feed:badhost", timestamp=now - timedelta(minutes=4)),
                        FileEvents(agent_name=agent, action="create", outcome="success", severity="medium", collector="file",
                                   file_path="C:\\tmp\\evil.exe", file_name="evil.exe", file_sha256="c" * 64, timestamp=now - timedelta(minutes=5)),
                    ])
                    await db.commit()
                cat = (await c.get("/edr/hunt/catalog", headers=A)).json()["data"]
                assert any(s["id"] == "process" for s in cat["sources"])
                # LOLBIN hunt
                r = await c.post("/edr/hunt", headers=A, json={"source": "process", "conditions": [{"field": "process_name", "op": "eq", "value": "powershell.exe"},
                                                                                                   {"field": "process_command_line", "op": "contains", "value": "-enc"}], "match": "all", "hours": 1})
                d = r.json()["data"]
                assert d["count"] == 1 and d["rows"][0]["process_name"] == "powershell.exe" and "process_command_line" in d["columns"]
                # injection attempt is treated as a literal (matches nothing), does not error or dump rows
                r = await c.post("/edr/hunt", headers=A, json={"source": "process", "conditions": [{"field": "process_command_line", "op": "contains", "value": "' OR 1=1 --"}], "hours": 1})
                assert r.status_code == 200 and r.json()["data"]["count"] == 0
                # bad field rejected
                assert (await c.post("/edr/hunt", headers=A, json={"source": "process", "conditions": [{"field": "pg_sleep", "op": "eq", "value": "1"}]})).status_code == 400
                # network hunt by IOC
                r = await c.post("/edr/hunt", headers=A, json={"source": "network", "conditions": [{"field": "ioc_match", "op": "set"}], "hours": 1})
                assert r.json()["data"]["count"] == 1 and r.json()["data"]["rows"][0]["network_dst_ip"] == "185.1.2.3"
                # save + list + delete
                r = await c.post("/edr/hunt/saved", headers=A, json={"name": "Encoded PowerShell", "source": "process",
                                                                     "conditions": [{"field": "process_command_line", "op": "contains", "value": "-enc"}], "match": "all"})
                assert r.status_code == 201
                sid = r.json()["data"]["id"]
                assert any(q["name"] == "Encoded PowerShell" for q in (await c.get("/edr/hunt/catalog", headers=A)).json()["data"]["saved"])
                assert (await c.post("/edr/hunt/saved", headers=A, json={"name": "bad", "source": "process", "conditions": [{"field": "nope", "op": "eq", "value": "1"}]})).status_code == 400
                assert (await c.delete(f"/edr/hunt/saved/{sid}", headers=A)).status_code == 200

                # ─────────────── storyline ───────────────
                async with get_async_session() as db:
                    al = SecurityAlerts(category="xdr", rule_id="PS-ENCODED-CMD", severity=4, agent_name=agent, agent_ip="10.0.0.5",
                                        entity="powershell.exe (pid 4120)", event_count=3, first_seen=now - timedelta(minutes=6), last_seen=now - timedelta(minutes=3),
                                        detail="encoded PowerShell spawned whoami", technique="T1059.001", status="open")
                    db.add(al)
                    await db.commit()
                    aid = al.id
                # a response action already taken on this host (the earlier isolate/release) is in the window via ts; add a fresh kill
                story = (await c.get(f"/edr/storyline/{aid}", headers=A)).json()["data"]
                assert story["matched"]["pid"] == 4120 and story["matched"]["found_process"] is True
                assert story["tree"]["process"]["name"] == "powershell.exe"
                assert [p["name"] for p in story["tree"]["parents"]] == ["explorer.exe"]          # ppid 800
                assert [k["name"] for k in story["tree"]["children"]] == ["whoami.exe"]            # ppid 4120
                assert any(n["dst_ip"] == "185.1.2.3" for n in story["network"])
                assert any(f["name"] == "evil.exe" for f in story["files"])
                kinds = [e["kind"] for e in story["timeline"]]
                assert "alert" in kinds and "process" in kinds and "network" in kinds
                assert (await c.get("/edr/storyline/99999999", headers=A)).status_code == 404

                # quarantine straight from an alert links back to it
                replies["quarantine_file"] = {"ok": True, "quarantine_id": "q_fromalert", "original_path": "C:\\tmp\\evil.exe", "file_name": "evil.exe", "sha256": "c" * 64, "at": now.isoformat()}
                r = await c.post("/edr/quarantine", headers=A, json={"agent_name": agent, "path": "C:\\tmp\\evil.exe", "from_alert_id": aid})
                assert r.status_code == 200 and r.json()["data"]["from_alert_id"] == aid
                story = (await c.get(f"/edr/storyline/{aid}", headers=A)).json()["data"]
                assert any(q["file_name"] == "evil.exe" for q in story["quarantined"])

                # ─────────────── audit ───────────────
                async with get_async_session() as db:
                    acts = {a.action for a in (await db.execute(select(AuditLogs).where(AuditLogs.actor_email == "soc@v9190.test", AuditLogs.action.like("edr.%")))).scalars().all()}
                    assert {"edr.isolate", "edr.release", "edr.quarantine", "edr.restore", "edr.hunt.save"} <= acts

                # ─────────────── RBAC: a view-only user cannot act ───────────────
                V = _tok(role="view_only", email="viewer@v9190.test")
                assert (await c.post("/edr/isolate", headers=V, json={"agent_name": agent})).status_code == 403
                assert (await c.post("/edr/quarantine", headers=V, json={"agent_name": agent, "path": "x"})).status_code == 403
                assert (await c.get("/edr/isolation", headers=V)).status_code in (200, 403)
        finally:
            await wipe()
            await c.aclose()
    asyncio.run(go())
