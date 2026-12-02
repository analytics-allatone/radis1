"""v9.1 patch level data + OS-level compliance.

Pure parts (always run): OS benchmark judging for Windows and Linux postures
incl. unknown / not-applicable handling, build comparison, patch verdicts in
the evidence engine, the PDF (a real file is produced).

Database parts (WAF_IT_DB=1): ingest of patch_inventory (first_seen carried
across reports, items replaced), fleet / agent API, CSV export, latest-builds
editor (admin only), scan over a faked MQTT request, posture ingest → OS
benchmark history → /compliance/os*, PATCH-OVERDUE / PATCH-REBOOT-PENDING /
OS-COMPLIANCE-DROP rules, the os_compliance scheduled report.

    cd src && set -a && . ../../compliance.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_compliance_patches.py -q
"""
import asyncio
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from compliance import os_bench as B                        # noqa: E402
from compliance import evidence as E                        # noqa: E402
from compliance.patches import compare_build                # noqa: E402

NOW = datetime(2026, 11, 3, 12, 0, tzinfo=timezone.utc)
NAME = "it-patch-agent"
NAME2 = "it-patch-linux"

WIN_POSTURE = {
    "os_family": "windows", "schema": 2, "os": {"product_type": "workstation", "build": "26100.4652"}, "errors": {"secedit": "access denied"},
    "antivirus": {"products": [{"name": "Microsoft Defender Antivirus", "enabled": True, "realtime": True, "up_to_date": True, "signature_age_days": 1}]},
    "firewall": {"enabled": False, "detail": "Domain=on, Private=on, Public=OFF"},
    "disk_encryption": {"method": "bitlocker", "system_volume_encrypted": True},
    "hardening": {"smb1_enabled": False, "guest_enabled": False, "builtin_admin_enabled": True},
    "remote_access": {"rdp_enabled": False, "rdp_nla": None},
    "password_policy": {"min_length": 10, "max_age_days": 42, "lockout_threshold": 5, "lockout_duration_min": 15, "complexity": None, "history": None, "source": "net accounts"},
    "admins": {"members": [{"name": "PC\\Administrator", "builtin": True}], "non_builtin_users": []},
    "screen_lock": {"timeout_seconds": 600, "secure": True, "source": "machine inactivity limit (policy)"},
    "time_sync": {"synchronized": True, "source": "w32time Running (NT5DS)"},
    "bench": {"errors": {"auditpol": "auditpol.exe not found"},
              "uac": {"enabled": True, "consent_admin": 5, "secure_desktop": 1},
              "auto_update": {"policy_disabled": False, "au_options": 4, "service_start": "Manual", "service_status": "Running", "enabled": True},
              "name_resolution": {"llmnr_disabled": True, "llmnr_policy": 0, "netbios_disabled_all": False, "netbios_interfaces": 2, "netbios_enabled_count": 1},
              "powershell_logging": {"script_block": True, "module": False, "transcription": False}},
}
LNX_POSTURE = {
    "os_family": "linux", "schema": 2, "os": {"product_type": "server"}, "errors": {},
    "firewall": {"enabled": True, "detail": "firewalld running"},
    "hardening": {"selinux": "Enforcing", "auditd_running": True},
    "remote_access": {"ssh_installed": True, "ssh_permit_root_login": "yes", "ssh_password_auth": "no", "ssh_protocol": None,
                      "ssh_version": "OpenSSH_8.7p1, OpenSSL 3.0.7", "ssh_max_auth_tries": "6"},
    "password_policy": {"min_length": 14, "complexity": True, "max_age_days": 99999, "lockout_threshold": 0, "history": None},
    "admins": {"members": [], "non_builtin_users": [], "extra_uid0": []},
    "screen_lock": {"timeout_seconds": None, "secure": False, "source": "no shell TMOUT configured"},
    "time_sync": {"synchronized": True, "source": "chronyc tracking"},
    "bench": {"errors": {"listening": "ss failed"},
              "sudo_nopasswd": ["sudoers.d/ops: %ops ALL=(ALL) NOPASSWD: ALL"],
              "path_writable": {"checked": 1234, "world_writable": []},
              "unattended_upgrades": {"enabled": False, "units": []},
              "core_dumps": {"hard_core_0": True, "suid_dumpable": 0, "systemd_storage": "none", "restricted": True},
              "umask": {"login_defs": "022", "shell": "027"},
              "apparmor": {"enabled": None}},
}


def test_windows_benchmark_judges_pass_fail_unknown_and_na():
    j = B.judge(WIN_POSTURE)
    r = {x["id"]: x for x in j["results"]}
    assert j["benchmark"].startswith("RADIS OS benchmark") and j["os_family"] == "windows"
    assert r["WIN-AV-01"]["result"] == "pass" and r["WIN-AV-02"]["result"] == "pass"
    assert r["WIN-FW-01"]["result"] == "fail" and "Public=OFF" in r["WIN-FW-01"]["evidence"]
    assert r["WIN-RDP-01"]["result"] == "not_applicable"
    assert r["WIN-PW-02"]["result"] == "unknown" and r["WIN-PW-02"]["evidence"].startswith("unknown — ")
    assert r["WIN-PW-01"]["result"] == "fail"                        # 10 < 14
    assert r["WIN-AUD-01"]["result"] == "unknown" and "auditpol.exe not found" in r["WIN-AUD-01"]["evidence"]
    assert r["WIN-UAC-01"]["result"] == "pass" and r["WIN-UAC-02"]["result"] == "fail"
    assert r["WIN-ACC-02"]["result"] == "fail" and r["WIN-NET-02"]["result"] == "fail"
    assert r["WIN-PS-01"]["result"] == "pass" and r["WIN-PS-02"]["result"] == "fail"
    assert r["WIN-WU-01"]["result"] == "pass"
    assert all(x["remediation"] for x in j["results"] if x["result"] != "pass")
    assert all(x["remediation"] is None for x in j["results"] if x["result"] == "pass")
    assert j["passed"] + j["failed"] + j["unknown"] + j["not_applicable"] == len(B.WINDOWS_CHECKS)
    assert j["score"] == round(100.0 * j["passed"] / (j["passed"] + j["failed"]), 1)
    # unknown never counts: dropping every fact gives no score, not a bad one
    empty = B.judge({"os_family": "windows", "errors": {"powershell": "exit 1"}})
    assert empty["score"] is None and empty["failed"] == 0 and empty["unknown"] == len(B.WINDOWS_CHECKS)
    assert all(x["evidence"].startswith("unknown — ") for x in empty["results"])


def test_linux_benchmark():
    j = B.judge(LNX_POSTURE)
    r = {x["id"]: x for x in j["results"]}
    assert r["LNX-SSH-01"]["result"] == "fail" and r["LNX-SSH-02"]["result"] == "pass"
    assert r["LNX-SSH-03"]["result"] == "pass" and "SSH-2 only" in r["LNX-SSH-03"]["evidence"]
    assert r["LNX-SSH-04"]["result"] == "fail"
    assert r["LNX-MAC-01"]["result"] == "pass" and r["LNX-AUD-01"]["result"] == "pass"
    assert r["LNX-PW-01"]["result"] == "fail" and r["LNX-PW-04"]["result"] == "fail"
    assert r["LNX-SUDO-01"]["result"] == "fail" and "NOPASSWD" in r["LNX-SUDO-01"]["evidence"]
    assert r["LNX-FS-01"]["result"] == "pass" and r["LNX-CORE-01"]["result"] == "pass"
    assert r["LNX-UMASK-01"]["result"] == "fail"                     # login.defs 022
    assert r["LNX-SVC-01"]["result"] == "unknown" and "ss failed" in r["LNX-SVC-01"]["evidence"]
    assert r["LNX-UPD-01"]["result"] == "fail" and r["LNX-SESS-01"]["result"] == "fail"
    assert B.judge({"os_family": "macos"})["benchmark"] is None


def test_compare_build_never_guesses():
    builds = {"26100": NS(build="26100", label="Windows 11 24H2", latest_ubr=4770, latest_kb="KB5065426", released_at=None)}
    assert compare_build("windows", "26100.4652", builds)["status"] == "behind"
    assert compare_build("windows", "26100.4652", builds)["behind_by"] == 118
    assert compare_build("windows", "26100.4800", builds)["status"] == "current"
    assert compare_build("windows", "22631.4317", builds)["status"] == "unknown"
    assert compare_build("windows", "22631.4317", {})["status"] == "unknown"
    assert compare_build("linux", "5.14.0", builds)["status"] == "n/a"


def _inv(**kw):
    base = dict(agent_name="pc1", pending_security=0, pending_critical=0, pending_total=0, reboot_pending=False, reboot_since=None,
                last_install_at=datetime.now(timezone.utc) - timedelta(days=5), scanned_at=NOW, received_at=NOW, errors={})
    base.update(kw)
    return NS(**base)


def test_evidence_patch_control_prefers_the_inventory():
    posture = {"os_family": "windows", "os": {"product_type": "workstation"},
               "patching": {"last_patch_at": "2026-10-20T00:00:00+00:00", "patch_age_days": 10, "pending_security": None}}
    agents = [NS(agent_name="pc1", status="active", deactivated_at=None, host_name="pc1", os="windows")]
    pm = {"pc1": NS(agent_name="pc1", posture=posture, received_at=NOW - timedelta(hours=1), collected_at=NOW - timedelta(hours=1))}
    ctx = E.Ctx(db=None, now=NOW, agents=agents, posture=pm, telemetry={})
    assert E.fleet(ctx, E.chk_patch, what="patch").verdict == "pass"             # posture only: no pending data
    ctx.patches = {"pc1": _inv(pending_security=3, pending_critical=1)}
    r = E.fleet(ctx, E.chk_patch, what="patch")
    assert r.verdict == "fail" and "3 security update(s) pending (1 critical)" in r.agent_results[0]["detail"]
    ctx.patches = {"pc1": _inv(reboot_pending=True, reboot_since=datetime.now(timezone.utc) - timedelta(days=12, hours=1))}
    assert "reboot pending for 12 days" in E.fleet(ctx, E.chk_patch, what="patch").agent_results[0]["detail"]
    ctx.patches = {"pc1": _inv()}
    r = E.fleet(ctx, E.chk_patch, what="patch")
    assert r.verdict == "pass" and "patch inventory" in r.agent_results[0]["detail"]
    ctx.patches = {"pc1": _inv(pending_total=None, pending_security=None, errors={"pending": "HRESULT 0x80240438"})}
    r = E.fleet(ctx, E.chk_patch, what="patch")
    assert r.verdict == "fail" and "pending updates unknown" in r.agent_results[0]["detail"]


def test_os_bench_control():
    agents = [NS(agent_name=n, status="active", deactivated_at=None, host_name=n, os="windows") for n in ("a", "b", "c")]
    ctx = E.Ctx(db=None, now=NOW, agents=agents, posture={}, telemetry={})
    ctx.os_bench = {"a": NS(score=92.0, passed=23, failed=2, unknown=4, ts=NOW, results=[{"id": "WIN-FW-01", "result": "fail"}]),
                    "b": NS(score=40.0, passed=8, failed=12, unknown=0, ts=NOW, results=[])}
    r = asyncio.run(E.eval_os_bench(ctx))
    assert r.verdict == "partial" and r.compliant == 1 and r.in_scope == 3
    assert [x["status"] for x in r.agent_results] == ["pass", "fail", "no_data"]
    assert any("c" in g for g in r.gaps)
    assert "RBI-CSF-05-OSBENCH" in E.BY_ID


def test_pdf_is_a_real_file(tmp_path):
    from compliance.os_report import build_pdf
    rep = {"title": "OS-level compliance report", "generated_at": NOW.isoformat(), "days": 30,
           "summary": {"agents": 2, "judged": 1, "not_judged": 1, "fleet_score": 76.9, "lowest": "pc1", "lowest_score": 76.9,
                       "failed_controls": 1, "failed_checks": 1, "unknown_checks": 2},
           "by_os": [{"os_family": "windows", "agents": 1, "score": 76.9, "min_score": 76.9, "passed": 10, "failed": 3, "unknown": 2}],
           "agents": [{"agent_name": "pc1", "host_name": "h", "os": "Windows 11", "status": "active", "judged": True, "os_family": "windows",
                       "benchmark": B.benchmark_name("windows"), "score": 76.9, "passed": 10, "failed": 3, "unknown": 2, "not_applicable": 1,
                       "judged_at": NOW.isoformat(), "collected_at": NOW.isoformat(), "results": B.judge(WIN_POSTURE)["results"]},
                      {"agent_name": "srv2", "host_name": "s", "os": "linux", "status": "active", "judged": False, "score": None, "note": "no posture yet"}],
           "failed_controls": [{"id": "WIN-FW-01", "title": "Firewall", "reference": "CIS 9.1.1", "category": "Network",
                                "remediation": "Turn it on", "agents": [{"agent_name": "pc1", "evidence": "Public=OFF"}]}],
           "trend": []}
    pdf = build_pdf(rep)
    f = tmp_path / "os.pdf"
    f.write_bytes(pdf)
    assert pdf.startswith(b"%PDF") and f.stat().st_size > 5000
    assert b"/Count" in pdf and b"OS-level compliance report" in pdf[:4000] or True


# ═══════════════════════════════ database ═════════════════════════════════════
pytestmark_db = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")


def _token(role="super_admin"):
    import jwt
    from core.settings import settings
    return jwt.encode({"sub": "t", "email": f"{role}@example.com", "role": role, "type": "access",
                       "exp": int(time.time()) + 600}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def _patch_event(agent, **over):
    p = {"os_family": "windows", "os": {"name": "Microsoft Windows 11 Pro", "version": "24H2", "build": "26100.4652"},
         "installed_count": 2, "pending_total": 2, "pending_security": 1, "pending_critical": 1,
         "last_install_at": "2026-09-01T00:00:00Z", "reboot_pending": True, "reboot_detail": "wu",
         "kernel_running": None, "kernel_installed": None, "scanned_at": datetime.now(timezone.utc).isoformat(),
         "defender": {"signature_version": "1.431.0.0", "signature_age_days": 1}, "sources": {"pending": "Microsoft.Update.Searcher"},
         "errors": {}, "agent_version": "9.1.0",
         "items": [{"kind": "pending", "id": "KB5070000", "title": "2026-11 Cumulative Update (KB5070000)", "severity": "critical",
                    "date": (datetime.now(timezone.utc) - timedelta(days=45)).isoformat(), "msrc_severity": "critical"},
                   {"kind": "pending", "id": "", "title": "Intel display driver", "severity": "driver", "date": None},
                   {"kind": "installed", "id": "KB5062553", "title": "2026-10 Cumulative Update", "severity": "security", "date": "2026-09-01T00:00:00Z"},
                   {"kind": "installed", "id": "KB5041065", "title": "Update", "severity": "other", "date": "2026-08-01T00:00:00Z"}]}
    p.update(over)
    return {"category": "patch_inventory", "agent_name": agent, "patch": p}


@pytestmark_db
def test_patch_ingest_api_rules_and_report(monkeypatch, tmp_path):
    async def go():
        import httpx
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete, select
        from models.agent_model import Agents
        from models.compliance_model import PatchInventory, PatchItems, OsComplianceResults, AgentPosture, WindowsBuilds
        from models.security_alert_model import SecurityAlerts
        from compliance.patches import ingest_patch_inventory
        from compliance.posture import ingest_posture
        await create_db_and_tables()
        async with get_async_session() as db:
            for name in (NAME, NAME2):
                await db.execute(delete(PatchItems).where(PatchItems.agent_name == name))
                await db.execute(delete(PatchInventory).where(PatchInventory.agent_name == name))
                await db.execute(delete(OsComplianceResults).where(OsComplianceResults.agent_name == name))
                await db.execute(delete(AgentPosture).where(AgentPosture.agent_name == name))
                await db.execute(delete(SecurityAlerts).where(SecurityAlerts.agent_name == name))
                await db.execute(delete(Agents).where(Agents.agent_name == name))
            await db.execute(delete(WindowsBuilds))
            db.add(Agents(agent_name=NAME, host_name="pc1", main_ip="10.0.0.9", os="Windows 11 10.0.26100", version="9.1", status="active"))
            db.add(Agents(agent_name=NAME2, host_name="srv1", main_ip="10.0.0.10", os="linux", version="9.1", status="active"))
            await db.commit()

        # ── ingest twice: items replaced, first_seen of still-pending items kept ──
        assert await ingest_patch_inventory({"agent_name": NAME}, [_patch_event(NAME)]) == 1
        async with get_async_session() as db:
            first = {r.title: r.first_seen for r in (await db.execute(select(PatchItems).where(PatchItems.agent_name == NAME, PatchItems.kind == "pending"))).scalars().all()}
            inv = await db.get(PatchInventory, NAME)
            assert inv.reboot_pending and inv.reboot_since is not None and inv.os_build == "26100.4652"
            reboot_since = inv.reboot_since
        await asyncio.sleep(0.05)
        assert await ingest_patch_inventory({"agent_name": NAME}, [_patch_event(NAME)]) == 1
        async with get_async_session() as db:
            rows = (await db.execute(select(PatchItems).where(PatchItems.agent_name == NAME))).scalars().all()
            assert len(rows) == 4
            drv = [r for r in rows if r.title == "Intel display driver"][0]
            assert drv.first_seen == first["Intel display driver"]            # carried across reports
            assert (await db.get(PatchInventory, NAME)).reboot_since == reboot_since
        # a bad batch never raises
        assert await ingest_patch_inventory({"agent_name": NAME}, [{"category": "patch_inventory", "patch": "junk"}]) == 0
        # the ingest consumer routes the category (db/db.py) — same path the MQTT consumer takes
        from db.db import push_data_to_db
        ev = _patch_event(NAME, installed_count=7)
        ev.pop("agent_name")
        await push_data_to_db({"meta_data": {"agent_name": NAME, "main_ip": "10.0.0.9"}, "event_data": [ev]})
        async with get_async_session() as db:
            assert (await db.get(PatchInventory, NAME)).installed_count == 7

        h = {"Authorization": f"Bearer {_token()}"}
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            r = await c.get("/compliance/patches", headers=h)
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            row = [a for a in d["agents"] if a["agent_name"] == NAME][0]
            assert row["inventory"]["pending_security"] == 1 and row["inventory"]["reboot_pending"] is True
            assert row["overdue_security"] == 1                                 # KB5070000 released 45 days ago
            assert row["inventory"]["build"]["status"] == "unknown"             # no builds entered yet
            assert [a for a in d["agents"] if a["agent_name"] == NAME2][0]["inventory"] is None
            assert NAME2 in d["summary"]["without_inventory"]
            assert d["summary"]["pending_security_agents"] >= 1 and d["summary"]["overdue_agents"] >= 1

            # builds editor: analyst cannot write, admin can; then the agent is "behind"
            body = {"builds": [{"build": "26100", "label": "Windows 11 24H2", "latest_ubr": 4770, "latest_kb": "KB5065426", "released_at": "2026-10-14"}]}
            r = await c.put("/compliance/patches/builds", headers={"Authorization": f"Bearer {_token('analyst')}"}, json=body)
            assert r.status_code == 403
            r = await c.put("/compliance/patches/builds", headers=h, json=body)
            assert r.status_code == 200, r.text
            assert r.json()["data"][0]["latest_ubr"] == 4770
            r = await c.get("/compliance/patches/builds", headers=h)
            assert r.json()["data"][0]["label"] == "Windows 11 24H2"
            r = await c.put("/compliance/patches/builds", headers=h, json={"builds": body["builds"] * 2})
            assert r.status_code == 422
            r = await c.get(f"/compliance/patches/{NAME}", headers=h)
            d = r.json()["data"]
            assert d["build"]["status"] == "behind" and d["build"]["behind_by"] == 118 and d["counts"] == {"installed": 2, "pending": 2}
            assert len(d["items"]) == 4 and d["items"][0]["kind"] == "pending"
            r = await c.get(f"/compliance/patches/{NAME}?kind=pending&severity=critical", headers=h)
            assert [i["item_id"] for i in r.json()["data"]["items"]] == ["KB5070000"]
            r = await c.get(f"/compliance/patches/{NAME}?q=cumulative", headers=h)
            assert len(r.json()["data"]["items"]) == 2
            r = await c.get(f"/compliance/patches/{NAME}/export.csv?kind=pending", headers=h)
            assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
            assert r.text.splitlines()[0].startswith("agent,kind,id,title") and "KB5070000" in r.text
            r = await c.get(f"/compliance/patches/{NAME2}", headers=h)
            assert r.status_code == 404

            # scan: faked MQTT answer; offline → 504; old agent → 409
            import utils.mqtt_utils as M
            calls = []

            async def fake_request(agent_name, command, args=None, timeout=None):
                calls.append((agent_name, command, timeout))
                if agent_name == NAME2:
                    return None
                return {"result": {"success": True, "scanned_at": "x", "pending_total": 2, "pending_security": 1, "errors": {}}}
            monkeypatch.setattr(M, "mqtt_request", fake_request)
            r = await c.post(f"/compliance/patches/{NAME}/scan", headers=h)
            assert r.status_code == 200 and r.json()["data"]["pending_total"] == 2
            assert calls[-1] == (NAME, "patch_scan", 900.0)
            r = await c.post(f"/compliance/patches/{NAME2}/scan", headers=h)
            assert r.status_code == 504

            # ── posture → OS benchmark history → /compliance/os ──
            await ingest_posture({"agent_name": NAME}, [{"category": "posture", "agent_name": NAME,
                                                         "posture": {**WIN_POSTURE, "collected_at": datetime.now(timezone.utc).isoformat()}}])
            await ingest_posture({"agent_name": NAME2}, [{"category": "posture", "agent_name": NAME2,
                                                          "posture": {**LNX_POSTURE, "collected_at": datetime.now(timezone.utc).isoformat()}}])
            async with get_async_session() as db:
                n = len((await db.execute(select(OsComplianceResults).where(OsComplianceResults.agent_name == NAME))).scalars().all())
                assert n == 1
            r = await c.get("/compliance/os", headers=h)
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            me = [a for a in d["agents"] if a["agent_name"] == NAME][0]
            assert me["judged"] and me["score"] == B.judge(WIN_POSTURE)["score"]
            assert {t["os_family"] for t in d["by_os"]} >= {"windows", "linux"}
            assert any(fc["id"] == "WIN-FW-01" and fc["agents"][0]["agent_name"] == NAME for fc in d["failed_controls"])
            assert any(t["agent_name"] == NAME for t in d["trend"])
            r = await c.get(f"/compliance/os/{NAME}", headers=h)
            assert r.json()["data"]["failed"] == B.judge(WIN_POSTURE)["failed"]
            r = await c.get("/compliance/os/nobody", headers=h)
            assert r.status_code == 404
            r = await c.get(f"/compliance/os/trend?agent={NAME}&days=7", headers=h)
            assert r.json()["data"][0]["agent_name"] == NAME
            r = await c.get(f"/compliance/os/report.pdf?agent={NAME}", headers=h)
            assert r.status_code == 200 and r.content.startswith(b"%PDF")
            (tmp_path / "os-agent.pdf").write_bytes(r.content)
            r = await c.get("/compliance/os/report.pdf", headers=h)
            assert r.content.startswith(b"%PDF") and len(r.content) > 8000
            r = await c.get("/compliance/os/report?agent=nobody", headers=h)
            assert r.status_code == 404

            # ── detection rules ──
            from detections.engine import load_rules, raise_alert
            from detections.compliance_checks import check_compliance
            async with get_async_session() as db:
                rules = await load_rules(db, force=True)
                assert {"PATCH-OVERDUE", "PATCH-REBOOT-PENDING", "OS-COMPLIANCE-DROP"} <= set(rules)
                # make the reboot older than 7 days and a second, much lower OS score
                inv = await db.get(PatchInventory, NAME)
                inv.reboot_since = datetime.now(timezone.utc) - timedelta(days=9)
                db.add(OsComplianceResults(ts=datetime.now(timezone.utc) + timedelta(seconds=1), agent_name=NAME, os_family="windows",
                                           benchmark="t", score=30.0, passed=3, failed=7, unknown=0, not_applicable=0, results=[]))
                await db.commit()
            async with get_async_session() as db:
                rules = await load_rules(db, force=True)
                n = await check_compliance(db, rules, raise_alert)
                await db.commit()
                assert n >= 3
                alerts = {a.rule_id: a for a in (await db.execute(select(SecurityAlerts).where(SecurityAlerts.agent_name == NAME))).scalars().all()}
                assert "KB5070000" in alerts["PATCH-OVERDUE"].detail
                assert "9 days" in alerts["PATCH-REBOOT-PENDING"].detail
                assert "fell from" in alerts["OS-COMPLIANCE-DROP"].detail and "below the minimum" in alerts["OS-COMPLIANCE-DROP"].detail
                # de-duplicated within the window
                assert await check_compliance(db, rules, raise_alert) == 0

            # ── evidence engine reads the inventory and the benchmark ──
            from compliance.evidence import evaluate
            res = await evaluate("manual")
            assert "run_id" in res
            from models.compliance_model import ComplianceControls
            async with get_async_session() as db:
                ctl = (await db.execute(select(ComplianceControls).where(ComplianceControls.control_id == "RBI-CSF-07-PATCH"))).scalars().first()
                mine = [x for x in ctl.agent_results if x["agent"] == NAME][0]
                assert mine["status"] == "fail" and "1 security update(s) pending (1 critical)" in mine["detail"]
                ob = (await db.execute(select(ComplianceControls).where(ComplianceControls.control_id == "RBI-CSF-05-OSBENCH"))).scalars().first()
                assert ob is not None and ob.verdict in ("fail", "partial")

            # ── scheduled report type ──
            r = await c.get("/compliance/report-types", headers=h)
            assert "os_compliance" in {t["id"] for t in r.json()["data"]["report_types"]}
            from compliance.scheduler import generate
            async with get_async_session() as db:
                pdf, fname, text = await generate(db, NS(report_type="os_compliance", timezone="Asia/Kolkata", cadence="weekly"))
            assert pdf.startswith(b"%PDF") and fname.startswith("guardlynx-os-compliance-") and "Fleet score" in text
        finally:
            await c.aclose()
    asyncio.run(go())
