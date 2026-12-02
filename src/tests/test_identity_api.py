"""Identity monitoring end to end (v9.1.1): ingestion of ad_event / pam_event / ad_inventory / pam_inventory
through db.push_data_to_db, the AD / PAM rules firing once per window (batch + sweep + inventory diff), the
Graph client against a fake service (token, paging, throttling, permissions), the Entra connector CRUD with
secret hygiene, Test / Sync with the ENTRA-* rules, the API read endpoints, account actions through a fake
agent and the PDF.

    cd src && set -a && . ../../identity.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_identity_api.py -q
"""
import asyncio
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")

DC = "it-id-dc01"
LX = "it-id-db02"
NOW = datetime.now(timezone.utc).replace(microsecond=0)


def _iso(minutes_ago: int) -> str:
    return (NOW - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _token(role="super_admin"):
    import jwt
    from core.settings import settings
    return jwt.encode({"sub": "t", "email": f"id-{role}@example.com", "role": role, "type": "access", "exp": int(time.time()) + 600},
                      settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def _ad(eid, minutes_ago, **f):
    base = {"category": "ad_event", "type": "identity", "source": "windows_security_log", "collector": "ad", "event_id": eid, "identity_category": "account",
            "action": "event", "outcome": "success", "severity": "info", "timestamp": _iso(minutes_ago), "computer": "DC-01.corp.example.com",
            "domain": "corp.example.com", "detail": {}}
    base.update(f)
    return base


def _pam(cat, action, minutes_ago, **f):
    base = {"category": "pam_event", "type": "identity", "source": "linux_pam", "collector": "pam", "identity_category": cat, "action": action,
            "outcome": "success", "severity": "info", "timestamp": _iso(minutes_ago), "computer": "db-02", "detail": {}}
    base.update(f)
    return base


def ad_snapshot(extra_admin: bool = False, failing: bool = False) -> dict:
    members = [{"name": "Administrator", "sid": "S-1-5-21-1-2-3-500", "class": "user"}, {"name": "it.admin", "sid": "S-1-5-21-1-2-3-1104", "class": "user"}]
    if extra_admin:
        members.append({"name": "svc-backup", "sid": "S-1-5-21-1-2-3-1125", "class": "user"})
    objects = [{"kind": "group", "name": "Domain Admins", "sid": None, "guid": None, "attributes": {"members": members, "member_count": len(members), "privileged": True}, "findings": []},
               {"kind": "group", "name": "Enterprise Admins", "sid": None, "guid": None, "attributes": {"members": members[:1], "member_count": 1, "privileged": True}, "findings": []},
               {"kind": "user", "name": "it.admin", "sid": "S-1-5-21-1-2-3-1104", "guid": None, "attributes": {"enabled": True, "last_logon_days": 0, "pwd_age_days": 65, "privileged_groups": ["Domain Admins"]}, "findings": ["privileged"]},
               {"kind": "user", "name": "svc-backup", "sid": "S-1-5-21-1-2-3-1125", "guid": None,
                "attributes": {"enabled": True, "last_logon": "2026-05-01T09:00:00Z", "last_logon_days": 188, "pwd_age_days": 1404, "spn": ["MSSQLSvc/db"], "privileged_groups": ["Domain Admins"] if extra_admin else []},
                "findings": ["stale", "pwd_never_expires", "kerberoastable", "pwd_older_than_year"] + (["privileged", "privileged_stale"] if extra_admin else [])},
               {"kind": "user", "name": "r.sharma", "sid": "S-1-5-21-1-2-3-2001", "guid": None, "attributes": {"enabled": True, "last_logon_days": 0, "pwd_age_days": 211, "privileged_groups": []}, "findings": ["asrep_roastable"]},
               {"kind": "dc", "name": "DC-01.corp.example.com", "sid": None, "guid": None, "attributes": {"ip": "10.20.0.1", "site": "HQ", "os": "Windows Server 2022", "gc": True, "read_only": False, "roles": ["PDCEmulator", "RIDMaster"]}, "findings": []},
               {"kind": "dc", "name": "DC-03.corp.example.com", "sid": None, "guid": None, "attributes": {"ip": "10.30.0.1", "site": "DR", "os": "Windows Server 2019", "gc": False, "read_only": True, "roles": []}, "findings": []},
               {"kind": "gpo", "name": "Default Domain Policy", "sid": None, "guid": "{31B2F340}", "attributes": {"modified": "2026-11-05T09:30:00Z" if extra_admin else "2026-10-01T09:30:00Z", "status": "AllSettingsEnabled"}, "findings": []},
               {"kind": "trust", "name": "partner.example.net", "sid": None, "guid": None, "attributes": {"direction": "BiDirectional", "sid_filtering": False}, "findings": ["sid_filtering_off"]}]
    partners = [{"partner": "CN=NTDS Settings,CN=DC-03,CN=Servers,CN=DR,CN=Sites,CN=Configuration,DC=corp", "partition": "DC=corp,DC=example,DC=com",
                 "last_success": (NOW - timedelta(minutes=42 if failing else 2)).isoformat(), "last_result": 1722 if failing else 0, "consecutive_failures": 4 if failing else 0}]
    summary = {"schema": 1, "source": "ActiveDirectory", "domain": "corp.example.com", "netbios": "CORP", "forest": "corp.example.com", "domain_mode": "Windows2016Domain",
               "fsmo": {"pdc": "DC-01.corp.example.com", "rid": "DC-01.corp.example.com", "infrastructure": "DC-01.corp.example.com", "schema": "DC-01.corp.example.com", "naming": "DC-01.corp.example.com"},
               "privileged_groups": {"Domain Admins": len(members), "Enterprise Admins": 1}, "privileged_accounts": len(members),
               "users": {"total": 412, "listed": 412, "enabled": 380, "disabled": 32, "stale": 14, "pwd_never_expires": 6, "privileged": len(members), "privileged_stale": 1 if extra_admin else 0,
                         "no_preauth": 1, "spn": 1, "locked": 0, "reversible": 0, "rc4_only": 0, "delegation": 0, "pwd_not_required": 0, "pwd_older_than_year": 3},
               "computers": {"total": 230, "listed": 230, "enabled": 220, "stale": 9, "old_os": 2, "by_os": {"Windows 11 Pro": 180}}, "groups_total": 44,
               "dcs": {"count": 2, "names": ["DC-01.corp.example.com", "DC-03.corp.example.com"], "read_only": 1, "global_catalogs": 1},
               "trusts": {"count": 1, "without_sid_filtering": 1}, "gpos": {"count": 1, "modified_7d": 1 if extra_admin else 0},
               "password_policy": {"min_length": 8, "max_age_days": 0, "history": 5, "complexity": True, "lockout_threshold": 0, "reversible": False, "findings": ["min_length_below_14", "no_lockout"]},
               "krbtgt": {"password_last_set": "2024-01-10T08:00:00Z", "age_days": 665}, "adminsdholder": {"acl_hash": "abc", "aces": 2}, "sysvol": {"engine": "DFSR", "state_text": "Normal"},
               "replication": {"partners": 1, "failing": 1 if failing else 0, "max_consecutive_failures": 4 if failing else 0, "oldest_success_hours": 0.7 if failing else 0.03, "partners_detail": partners},
               "dcdiag": {"ok": not failing, "failed_tests": ["Replications"] if failing else [], "lines": []}, "findings": {}, "errors": {}, "taken_at": NOW.isoformat()}
    return {"schema": 1, "domain": "corp.example.com", "taken_at": NOW.isoformat(), "summary": summary, "objects": objects, "errors": {}, "duration_ms": 1234,
            "agent_version": "9.1.1", "role": "dc", "collected_on": "DC-01"}


def pam_snapshot(second: bool = False) -> dict:
    grants = [{"who": "root", "host": "ALL", "spec": "(ALL:ALL) ALL", "file": "/etc/sudoers", "nopasswd": False}]
    keys = {"deploy": {"path": "/home/deploy/.ssh/authorized_keys", "keys": [{"type": "ssh-ed25519", "fingerprint": "SHA256:aaa", "comment": "deploy@ci"}]}}
    if second:
        grants.append({"who": "app-user", "host": "ALL", "spec": "(ALL) NOPASSWD:ALL", "file": "/etc/sudoers.d/app", "nopasswd": True})
        keys["oracle"] = {"path": "/home/oracle/.ssh/authorized_keys", "keys": [{"type": "ssh-rsa", "fingerprint": "SHA256:bbb", "comment": "oracle@db", "bits": 2048},
                                                                                {"type": "ssh-ed25519", "fingerprint": "SHA256:ccc", "comment": ""}]}
    findings = [{"id": "nullok", "severity": "high", "file": "/etc/pam.d/system-auth", "detail": "nullok"}]
    if second:
        findings.append({"id": "nopasswd_sudo", "severity": "high", "file": "app", "detail": "app: app-user ALL=(ALL) NOPASSWD:ALL"})
    return {"schema": 1, "taken_at": NOW.isoformat(), "os": "Linux-5.14-x86_64-with-glibc2.34", "findings": findings,
            "config_hashes": {"/etc/pam.d/sshd": "h1", "/etc/sudoers": "h2" if not second else "h2b"}, "config_errors": {},
            "facts": {"users_total": 40, "listed": 5, "shadow_readable": True, "uid0_extra": [] if not second else ["backdoor"], "empty_password": [], "no_expiry": ["root"], "system_with_shell": [],
                      "accounts": [{"name": "root", "uid": 0, "shell": "/bin/bash", "login_shell": True, "has_password": True, "locked": False, "last_password_change_days": 400, "max_days": 99999, "no_expiry": True},
                                   {"name": "r.sharma", "uid": 1001, "shell": "/bin/bash", "login_shell": True, "has_password": True, "locked": False, "last_password_change_days": 211, "max_days": 90, "no_expiry": False}]},
            "ssh_keys": {"users": keys, "errors": {}, "total": sum(len(v["keys"]) for v in keys.values())},
            "logins": {"last": [{"user": "root", "tty": "pts/0", "host": "203.0.113.9", "at": NOW.isoformat(), "still_logged_in": True}], "failed": [], "failed_by_user": {}, "never_logged_in": ["bin"], "lastlog": [], "errors": {}},
            "sudoers": {"grants": grants, "who": sorted({g["who"] for g in grants}), "nopasswd": [g["spec"] for g in grants if g["nopasswd"]], "groups": {"wheel": ["alice"] + (["r.sharma"] if second else [])}},
            "faillock": {"tool": "faillock", "deny": 3, "users": {}, "locked": [], "errors": {}},
            "summary": {"findings": len(findings), "by_severity": {"high": len(findings)}, "by_id": {}, "users_total": 40, "uid0_extra": 1 if second else 0, "empty_password": 0, "no_expiry": 1,
                        "sudoers": len(grants), "nopasswd": 1 if second else 0, "sudo_group_members": 2 if second else 1, "locked_out": 0, "config_files": 2,
                        "ssh_keys": sum(len(v["keys"]) for v in keys.values()), "ssh_key_users": len(keys), "failed_logins_btmp": 0, "last_logins": 1}, "agent_version": "9.1.1"}


async def _clean():
    from db.db import create_db_and_tables, get_async_session
    from sqlalchemy import delete, select
    from models.identity_model import AdEvents, AdInventory, AdObjectsSnapshot, PamEvents, PamInventory, EntraConnectors, EntraSignins, EntraAudit, EntraInventory
    from models.security_alert_model import SecurityAlerts
    from models.agent_model import Agents
    from models.audit_log_model import AuditLogs
    await create_db_and_tables()
    async with get_async_session() as db:
        for m in (AdEvents, AdInventory, PamEvents, PamInventory):
            await db.execute(delete(m).where(m.agent_name.in_((DC, LX))))
        await db.execute(delete(AdObjectsSnapshot).where(AdObjectsSnapshot.domain == "corp.example.com"))
        ids = [r.id for r in (await db.execute(select(EntraConnectors).where(EntraConnectors.name.like("it-entra-%")))).scalars().all()]
        for m in (EntraSignins, EntraAudit, EntraInventory):
            if ids:
                await db.execute(delete(m).where(m.connector_id.in_(ids)))
        await db.execute(delete(EntraConnectors).where(EntraConnectors.name.like("it-entra-%")))
        await db.execute(delete(SecurityAlerts).where(SecurityAlerts.rule_id.like("AD-%") | SecurityAlerts.rule_id.like("PAM-%") | SecurityAlerts.rule_id.like("ENTRA-%")))
        await db.execute(delete(AuditLogs).where(AuditLogs.action.like("identity.%")))
        for name, host, os_ in ((DC, "DC-01", "Windows Server 2022"), (LX, "db-02", "Linux")):
            if not (await db.execute(select(Agents).where(Agents.agent_name == name))).scalars().first():
                db.add(Agents(agent_name=name, host_name=host, mac_address=f"00:11:22:33:44:{len(name):02x}", os=os_, status="active", is_active=True))
        await db.commit()


async def _alerts(prefix: str) -> dict:
    from db.db import get_async_session
    from sqlalchemy import select
    from models.security_alert_model import SecurityAlerts
    async with get_async_session() as db:
        rows = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id.like(f"{prefix}%")))).scalars().all()
    out: dict = {}
    for r in rows:
        out.setdefault(r.rule_id, []).append(r)
    return out


def test_ad_pam_ingest_rules_and_api():
    async def go():
        from db.db import push_data_to_db, get_async_session
        from detections.engine import evaluate_batch, sweep
        from main import app
        await _clean()
        meta_dc = {"agent_name": DC, "main_ip": "10.20.0.1", "host_name": "DC-01"}
        meta_lx = {"agent_name": LX, "main_ip": "10.20.5.20", "host_name": "db-02"}
        # ── AD events: privileged add, GPO change, DCSync, log cleared, spray (one source, 25 users), brute force, lockouts
        events = [_ad(4728, 5, identity_category="group", action="member_added", severity="critical", privileged=True, subject_user="it.admin",
                      target_user="CN=svc-backup,OU=Service,DC=corp", target_group="Domain Admins", detail={"privileged": True, "privileged_group": "Domain Admins"}),
                  _ad(5136, 50, identity_category="object", action="gpo_modified", severity="high", subject_user="it.admin",
                      target_object="CN={31B2F340},CN=Policies,CN=System,DC=corp", detail={"gpo": True, "gpo_guid": "{31b2f340}", "attribute": "versionNumber", "operation": "value added", "value": "12"}),
                  _ad(4662, 7, identity_category="object", action="replication_access", severity="critical", subject_user="r.sharma", target_object="DC=corp,DC=example,DC=com",
                      detail={"dcsync": True, "replication_rights": ["DS-Replication-Get-Changes-All"], "subject_is_machine": False}),
                  _ad(4662, 8, identity_category="object", action="replication_access", severity="info", subject_user="DC-03$", target_object="DC=corp", detail={"dcsync": True, "subject_is_machine": True}),
                  _ad(1102, 9, identity_category="policy", action="log_cleared", severity="critical", subject_user="it.admin")]
        for i in range(25):
            events.append(_ad(4771, 3, identity_category="kerberos", action="preauth_failed", outcome="failure", severity="medium", target_user=f"user{i:02d}",
                              source_ip="10.20.5.44", detail={"status": "0x18", "bad_password": True}))
        for i in range(16):
            events.append(_ad(4776, 2, identity_category="kerberos", action="ntlm_validation", outcome="failure", severity="medium", target_user="r.sharma", source_ip="10.20.5.45", detail={}))
        for i in range(6):
            events.append(_ad(4740, 4, identity_category="account", action="lockout", severity="high", target_user="r.sharma" if i < 4 else f"u{i}", detail={"caller_computer": "FIN-PC-07"}))
        await push_data_to_db({"meta_data": meta_dc, "event_data": [dict(e) for e in events]})
        n1 = await evaluate_batch(DC, events)
        assert n1 >= 4, n1
        # ── PAM events
        pev = [_pam("pam_auth", "login", 10, severity="medium", target_user="root", username="root", source_ip="203.0.113.9", detail={"service": "sshd", "method": "password", "root": True}),
               _pam("sudo", "sudo", 11, severity="medium", subject_user="oracle", target_user="root", detail={"command": "/bin/su - oracle", "to_root": True, "tty": "pts/1"}),
               _pam("sudo", "sudo", 15, severity="medium", subject_user="r.sharma", target_user="root", detail={"command": "/bin/systemctl restart oracle", "to_root": True, "tty": "pts/2"}),
               _pam("account", "sudoer_added", 12, severity="critical", target_user="app-user", detail={"grant": {"who": "app-user", "host": "ALL", "spec": "(ALL) NOPASSWD:ALL", "file": "/etc/sudoers.d/app", "nopasswd": True}, "via": "sudoers"}),
               _pam("config", "config_changed", 12, severity="critical", target_object="/etc/pam.d/sshd",
                    detail={"files": ["/etc/pam.d/sshd"], "changes": [{"path": "/etc/pam.d/sshd", "kind": "modified", "diff": "--- a\n+++ b\n-auth required pam_faillock.so\n", "added_lines": 0, "removed_lines": 1}],
                            "new_findings": [{"id": "no_faillock", "severity": "high", "file": "/etc/pam.d", "detail": "no pam_faillock"}], "sudoers_added": [], "sudoers_removed": []}),
               _pam("account", "ssh_key_added", 13, severity="medium", target_user="oracle", detail={"fingerprint": "SHA256:bbb", "key_type": "ssh-rsa", "comment": "oracle@db", "path": "/home/oracle/.ssh/authorized_keys"}),
               _pam("account", "user_added", 14, severity="critical", target_user="backdoor", detail={"uid": 0, "uid0": True})]
        for i in range(22):
            pev.append(_pam("pam_auth", "auth_failed", 1, outcome="failure", severity="medium", target_user="admin", source_ip="198.51.100.7", detail={"service": "sshd", "reason": "bad credentials"}))
        await push_data_to_db({"meta_data": meta_lx, "event_data": [dict(e) for e in pev]})
        n2 = await evaluate_batch(LX, pev)
        assert n2 >= 5, n2
        await sweep()
        al = await _alerts("AD-")
        for rid in ("AD-PRIV-GROUP-CHANGE", "AD-GPO-CHANGE", "AD-DCSYNC", "AD-AUDIT-TAMPER", "AD-PASSWORD-SPRAY", "AD-BRUTE-FORCE", "AD-LOCKOUT-BURST"):
            assert rid in al, (rid, sorted(al))
        assert len(al["AD-DCSYNC"]) == 1 and al["AD-DCSYNC"][0].entity == "r.sharma"
        assert "25 accounts" in al["AD-PASSWORD-SPRAY"][0].detail
        assert "r.sharma" in al["AD-LOCKOUT-BURST"][0].detail
        pl = await _alerts("PAM-")
        for rid in ("PAM-ROOT-NEW-SOURCE", "PAM-SUDOERS-CHANGE", "PAM-CONFIG-CHANGE", "PAM-SSH-KEY-ADDED", "PAM-UID0-ADDED", "PAM-BRUTE-FORCE"):
            assert rid in pl, (rid, sorted(pl))
        assert "no_faillock" in pl["PAM-CONFIG-CHANGE"][0].detail
        # dedup: the same batch + sweep again → no new alert rows
        before = sum(len(v) for v in (await _alerts("AD-")).values()) + sum(len(v) for v in (await _alerts("PAM-")).values())
        await evaluate_batch(DC, events)
        await evaluate_batch(LX, pev)
        await sweep()
        after = sum(len(v) for v in (await _alerts("AD-")).values()) + sum(len(v) for v in (await _alerts("PAM-")).values())
        assert after == before, (before, after)
        # root from the same source again → not a new source
        await push_data_to_db({"meta_data": meta_lx, "event_data": [_pam("pam_auth", "login", 0, severity="medium", target_user="root", source_ip="203.0.113.9", detail={"service": "sshd"})]})
        await evaluate_batch(LX, [_pam("pam_auth", "login", 0, severity="medium", target_user="root", source_ip="203.0.113.9", detail={"service": "sshd"})])
        assert len((await _alerts("PAM-"))["PAM-ROOT-NEW-SOURCE"]) == 1
        # ── inventories: first (baseline) then second with a new admin, failing replication, GPO modified
        await push_data_to_db({"meta_data": meta_dc, "event_data": [{"category": "ad_inventory", "action": "ad_inventory", "timestamp": _iso(60), "snapshot": ad_snapshot()}]})
        assert "AD-NEW-ADMIN" not in await _alerts("AD-")
        snap2 = ad_snapshot(extra_admin=True, failing=True)
        snap2["taken_at"] = (NOW + timedelta(minutes=1)).isoformat()
        await push_data_to_db({"meta_data": meta_dc, "event_data": [{"category": "ad_inventory", "action": "ad_inventory", "timestamp": _iso(0), "snapshot": snap2}]})
        al = await _alerts("AD-")
        assert "AD-NEW-ADMIN" in al and "svc-backup" in al["AD-NEW-ADMIN"][0].detail
        assert "AD-REPLICATION-FAIL" in al and "4 consecutive" in al["AD-REPLICATION-FAIL"][0].detail
        assert "AD-STALE-PRIVILEGED" in al and "svc-backup" in al["AD-STALE-PRIVILEGED"][0].detail
        assert any("Default Domain Policy" in a.detail for a in al["AD-GPO-CHANGE"])
        await push_data_to_db({"meta_data": meta_lx, "event_data": [{"category": "pam_inventory", "action": "pam_inventory", "timestamp": _iso(60), "snapshot": pam_snapshot()}]})
        s2 = pam_snapshot(second=True)
        s2["taken_at"] = (NOW + timedelta(minutes=1)).isoformat()
        await push_data_to_db({"meta_data": meta_lx, "event_data": [{"category": "pam_inventory", "action": "pam_inventory", "timestamp": _iso(0), "snapshot": s2}]})
        pl = await _alerts("PAM-")
        assert any("SHA256:ccc" in a.detail for a in pl["PAM-SSH-KEY-ADDED"]), [a.detail for a in pl["PAM-SSH-KEY-ADDED"]]
        assert any("r.sharma is now in group wheel" in a.detail for a in pl["PAM-SUDOERS-CHANGE"])
        assert any(a.entity == "backdoor" for a in pl["PAM-UID0-ADDED"])

        # ── API
        h = {"Authorization": f"Bearer {_token()}"}
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            r = await c.get("/identity/summary", headers=h)
            assert r.status_code == 200
            d = r.json()["data"]
            assert any(x["domain"] == "corp.example.com" for x in d["domains"]) and d["pam_hosts"] >= 1
            r = await c.get("/identity/ad/overview?domain=corp.example.com&hours=24", headers=h)
            d = r.json()["data"]
            assert d["inventory"]["role"] == "dc" and d["kpis"]["privileged"] == 3 and d["kpis"]["privileged_added"] == 1
            assert d["kpis"]["lockouts"] == 6 and d["kpis"]["lockouts_top_user"] == "r.sharma" and d["kpis"]["lockouts_top_count"] == 4
            da = next(g for g in d["privileged_groups"] if g["name"] == "Domain Admins")
            assert da["added"] == ["svc-backup"] and da["members"] == 3
            dc1 = next(x for x in d["dcs"] if x["name"].startswith("DC-01"))
            assert dc1["agent"]["agent_name"] == DC and "PDC" in dc1["fsmo"]
            dc3 = next(x for x in d["dcs"] if x["name"].startswith("DC-03"))
            assert dc3["replication"]["state"] == "fail" and dc3["agent"] is None
            assert d["risky"]["total"] >= 2 and any(a["rule_id"] == "AD-PASSWORD-SPRAY" for a in d["alerts"])
            assert len(d["logons"]) >= 24 and sum(b["failure"] for b in d["logons"]) >= 41
            # the shared clock: a window ending before the events sees none of them
            r = await c.get(f"/identity/ad/overview?domain=corp.example.com&hours=1&at={(NOW - timedelta(hours=3)).isoformat()}", headers=h)
            assert r.json()["data"]["kpis"]["lockouts"] == 0
            r = await c.get("/identity/ad/events?domain=corp.example.com&category=kerberos&user=r.sharma&hours=24", headers=h)
            assert r.json()["data"]["total"] == 16
            r = await c.get("/identity/ad/events?event_id=4728&hours=24", headers=h)
            assert r.json()["data"]["items"][0]["target_group"] == "Domain Admins"
            r = await c.get("/identity/ad/objects?domain=corp.example.com&kind=user&finding=kerberoastable", headers=h)
            assert [o["name"] for o in r.json()["data"]["items"]] == ["svc-backup"]
            r = await c.get("/identity/ad/inventories?domain=corp.example.com", headers=h)
            assert len(r.json()["data"]) == 2 and r.json()["data"][0]["diff"]["privileged_groups"]["Domain Admins"]["added"] == ["svc-backup"]
            r = await c.get("/identity/entity/CORP%5Cr.sharma?domain=corp.example.com&hours=48", headers=h)
            d = r.json()["data"]
            assert d["object"]["findings"] == ["asrep_roastable"]
            srcs = {t["source"] for t in d["timeline"]}
            assert "ad" in srcs and "pam" in srcs, srcs
            assert any(l["agent_name"] == LX and l["account"] and l["sudo"] for l in d["linux"]), d["linux"]
            assert any(a["rule_id"] == "AD-BRUTE-FORCE" for a in d["alerts"])
            r = await c.get("/identity/pam/overview?hours=24", headers=h)
            d = r.json()["data"]
            assert d["kpis"]["root_logins"] == 2 and d["kpis"]["root_new_source"] == 1 and d["kpis"]["new_ssh_keys"] >= 1 and d["kpis"]["sudo_rule_changes"] >= 1
            sshd = next(f for f in d["facilities"] if f["facility"] == "sshd")
            assert sshd["failed"] == 22 and sshd["opened"] == 2
            host = next(x for x in d["hosts"] if x["agent_name"] == LX)
            assert host["changed"] and host["nopasswd"] == 1 and host["uid0_extra"] == 1
            assert d["sources"][0]["source_ip"] == "198.51.100.7" and d["sources"][0]["failures"] == 22
            r = await c.get("/identity/pam/events?agent_name=" + LX + "&service=sshd&outcome=failure&hours=24", headers=h)
            assert r.json()["data"]["total"] == 22
            r = await c.get(f"/identity/pam/inventory/{LX}", headers=h)
            d = r.json()["data"]
            assert d["latest"]["diff"]["sudoers"]["added"][0]["who"] == "app-user" and d["latest"]["diff"]["config"]["changed"] == ["/etc/sudoers"]
            assert d["previous"]["id"] < d["latest"]["id"] and d["config_changes"][0]["changes"][0]["diff"].startswith("---")
            assert {k["user"] for k in d["latest"]["diff"]["ssh_keys"]["added"]} == {"oracle"}
            r = await c.get("/identity/rules", headers=h)
            assert any(x["rule_id"] == "PAM-OFFHOURS-ADMIN" for x in r.json()["data"])
            r = await c.get("/identity/report?domain=corp.example.com", headers=h)
            rep = r.json()["data"]
            assert rep["policy"]["findings"] and any(a["name"] == "svc-backup" and a["privileged"] for a in rep["risky_accounts"])
            assert rep["pam"][0]["agent_name"] == LX and any(x["rule_id"] == "AD-NEW-ADMIN" for x in rep["alerts_by_rule"])
            r = await c.get("/identity/report.pdf?domain=corp.example.com", headers=h)
            assert r.status_code == 200 and r.content[:4] == b"%PDF" and len(r.content) > 5000
            # scheduled report type
            from compliance.scheduler import REPORT_TYPES, generate
            assert "identity" in REPORT_TYPES

            class S:
                report_type, cadence, timezone, filters = "identity", "weekly", "UTC", {"domain": "corp.example.com"}
            async with get_async_session() as db:
                pdf, fname, text = await generate(db, S())
            assert pdf[:4] == b"%PDF" and fname.startswith("guardlynx-identity-") and "privileged accounts 3" in text
            # ── account actions through a fake agent
            import api.v1.identity_api as api
            sent = []

            async def fake_mqtt(agent, cmd, args, timeout=30):
                sent.append((agent, cmd, dict(args)))
                if cmd == "ad_disable_user":
                    return {"result": {"success": True, "user": args["user"], "enabled": False, "was_enabled": True}}
                if cmd == "ad_reset_password":
                    return {"result": {"success": False, "error": "The password does not meet the complexity requirement"}}
                return None
            orig = api.mqtt_request
            api.mqtt_request = fake_mqtt
            try:
                r = await c.post("/identity/ad/action", headers=h, json={"user": "r.sharma", "action": "disable", "domain": "corp.example.com"})
                assert r.status_code == 200, r.text
                assert r.json()["data"]["agent"] == DC and r.json()["data"]["enabled"] is False
                r = await c.post("/identity/ad/action", headers={"Authorization": f"Bearer {_token('analyst')}"}, json={"user": "r.sharma", "action": "reset_password", "new_password": "Str0ng-Pass-2026!"})
                assert r.status_code == 403
                r = await c.post("/identity/ad/action", headers={"Authorization": f"Bearer {_token('viewer')}"}, json={"user": "r.sharma", "action": "disable"})
                assert r.status_code == 403
                r = await c.post("/identity/ad/action", headers=h, json={"user": "r.sharma", "action": "reset_password", "new_password": "Str0ng-Pass-2026!", "domain": "corp.example.com"})
                assert r.status_code == 502 and "complexity" in r.json()["detail"]
                r = await c.post("/identity/ad/action", headers=h, json={"user": "r.sharma", "action": "unlock", "agent_name": DC})
                assert r.status_code == 504
                r = await c.post("/identity/scan", headers=h, json={"kind": "ad", "domain": "corp.example.com"})
                assert r.status_code == 200 and r.json()["data"][0]["agent"] == DC and r.json()["data"][0]["ok"] is False
            finally:
                api.mqtt_request = orig
            assert sent[0] == (DC, "ad_disable_user", {"user": "r.sharma"})
            from models.audit_log_model import AuditLogs
            from sqlalchemy import select
            async with get_async_session() as db:
                logs = (await db.execute(select(AuditLogs).where(AuditLogs.action.like("identity.ad.%")))).scalars().all()
            assert {l.action for l in logs} >= {"identity.ad.disable", "identity.ad.reset_password", "identity.ad.unlock"}
            assert all("Str0ng" not in json.dumps(l.detail or {}) for l in logs)
        finally:
            await c.aclose()
    asyncio.run(go())


def test_graph_client_and_entra_connector(monkeypatch):
    from tests.fake_graph import FakeGraph
    from identity import graph as G
    from identity import entra as E

    async def go():
        from main import app
        from db.db import get_async_session
        from sqlalchemy import select
        from models.identity_model import EntraConnectors, EntraSignins, EntraInventory
        await _clean()
        fake = FakeGraph()
        sleeps = []

        async def fake_sleep(s):
            sleeps.append(s)
        # ── client: token, paging, throttling, 403 → GraphError with the permission hint
        g = G.GraphClient("tenant-1", "app-1", "SECRET-123", client=fake.client(), sleep=fake_sleep)
        rows = await g.signins(datetime(2026, 11, 1, tzinfo=timezone.utc))
        assert len(rows) == 6 and fake.tokens == 1 and g.stats["retries"] == 1 and sleeps == [1.0] and g.stats["pages"] == 3
        assert [r["id"] for r in rows] == [f"s-{i:04d}" for i in range(1, 7)]
        org = await g.organization()
        assert org["default_domain"] == "allatone.onmicrosoft.com" and fake.tokens == 1
        fake.deny.add("/identity/conditionalAccess")
        with pytest.raises(G.GraphError) as ei:
            await g.ca_policies()
        assert ei.value.status == 403 and "admin consent" in str(ei.value)
        fake.deny.clear()
        bad = G.GraphClient("tenant-1", "app-1", "WRONG", client=fake.client())
        with pytest.raises(G.GraphError):
            await bad.organization()
        assert G.parse_dt("2026-11-05T17:55:00.1234567Z").microsecond == 123456

        # the service uses the fake transport
        monkeypatch.setattr(E, "make_client", lambda row, client=None: G.GraphClient(row.tenant_id, E.creds_of(row).get("client_id", ""), E.creds_of(row).get("client_secret", ""),
                                                                                       client=fake.client(), sleep=fake_sleep))
        h = {"Authorization": f"Bearer {_token()}"}
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            r = await c.post("/identity/entra/connectors", headers=h, json={"name": "it-entra-1", "tenant_id": "tenant-1", "credentials": {"client_id": "app-1", "client_secret": "SECRET-123"},
                                                                           "config": {"sync_minutes": 5}})
            assert r.status_code == 201, r.text
            cid = r.json()["data"]["id"]
            assert "SECRET" not in r.text and r.json()["data"]["credential_hint"].startswith("client app-1")
            r = await c.post("/identity/entra/connectors", headers=h, json={"name": "it-entra-2", "tenant_id": "tenant-2", "credentials": {"client_id": "x"}})
            assert r.status_code == 400
            r = await c.post("/identity/entra/connectors", headers={"Authorization": f"Bearer {_token('analyst')}"}, json={"name": "it-entra-3", "tenant_id": "tenant-3", "credentials": {"client_id": "x", "client_secret": "y"}})
            assert r.status_code == 403
            r = await c.get("/identity/entra/connectors", headers=h)
            mine = next(x for x in r.json()["data"]["connectors"] if x["id"] == cid)
            assert "SECRET" not in r.text and mine["state"] == "warn" and any(p["permission"] == "AuditLog.Read.All" for p in r.json()["data"]["permissions"])
            # test
            r = await c.post(f"/identity/entra/connectors/{cid}/test", headers=h)
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert d["ok"] and d["tenant"] == "Allatone" and d["permissions"]["AuditLog.Read.All"] == "ok"
            fake.deny.add("/identityProtection/riskDetections")
            r = await c.post(f"/identity/entra/connectors/{cid}/test", headers=h)
            assert r.status_code == 424 and "IdentityRiskEvent.Read.All" in r.json()["detail"]
            fake.deny.clear()
            # sync
            r = await c.post(f"/identity/entra/connectors/{cid}/sync", headers=h)
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert d["new_signins"] == 6 and d["new_audits"] == 3 and d["errors"] == {}, d
            assert d["summary"]["global_admins"] == 2 and d["summary"]["global_admins_without_mfa"] == 1 and d["summary"]["pim_eligible"] == 1 and d["diff"]["first"]
            al = await _alerts("ENTRA-")
            for rid in ("ENTRA-RISKY-SIGNIN", "ENTRA-IMPOSSIBLE-TRAVEL", "ENTRA-LEGACY-AUTH", "ENTRA-NEW-GLOBAL-ADMIN", "ENTRA-CA-POLICY-CHANGE"):
                assert rid in al, (rid, sorted(al))
            assert len(al["ENTRA-IMPOSSIBLE-TRAVEL"]) == 1                 # sign-in + risk detection for the same user → one alert
            assert {a.entity for a in al["ENTRA-LEGACY-AUTH"]} == {"svc-mail@allatone.onmicrosoft.com:Authenticated SMTP", "r.sharma@allatone.onmicrosoft.com:Exchange ActiveSync"}
            # second sync: nothing new, a new global admin and a changed CA policy → diff-driven alerts
            fake.global_admins.append({"id": "ga3", "displayName": "New Admin", "userPrincipalName": "new.admin@allatone.onmicrosoft.com", "@odata.type": "#microsoft.graph.user"})
            fake.ca[0]["modifiedDateTime"] = "2026-11-05T17:00:00Z"
            fake.throttle_once = False
            r = await c.post(f"/identity/entra/connectors/{cid}/sync", headers=h)
            d = r.json()["data"]
            assert d["new_signins"] == 0 and d["new_audits"] == 0
            assert d["diff"]["roles"]["Global Administrator"]["added"] == ["new.admin@allatone.onmicrosoft.com"] and d["diff"]["ca_policies"]["changed"] == ["Block legacy auth"]
            al = await _alerts("ENTRA-")
            assert any("new.admin@allatone.onmicrosoft.com is now Global Administrator" in a.detail for a in al["ENTRA-NEW-GLOBAL-ADMIN"])
            async with get_async_session() as db:
                n = (await db.execute(select(EntraSignins).where(EntraSignins.connector_id == cid))).scalars().all()
                assert len(n) == 6 and sum(1 for s in n if s.legacy_auth) == 2 and sum(1 for s in n if not s.success) == 1
                assert (await db.execute(select(EntraInventory).where(EntraInventory.connector_id == cid))).scalars().all().__len__() == 2
            # overview + sign-ins + audit
            r = await c.get(f"/identity/entra/overview?connector_id={cid}&hours=24", headers=h)
            d = r.json()["data"]
            assert d["kpis"]["tenant"] == "allatone.onmicrosoft.com" and d["kpis"]["signins"] == 6 and d["kpis"]["risky_signins"] == 2 and d["kpis"]["legacy_signins"] == 2
            assert d["kpis"]["global_admins"] == 3 and d["kpis"]["global_admins_added"] == 1 and d["kpis"]["global_admins_without_mfa"] == 1
            assert d["inventory"]["ca_policies"][0]["name"] == "Block legacy auth" and d["signins"][0]["user"] == "r.sharma@allatone.onmicrosoft.com"
            r = await c.get(f"/identity/entra/signins?risky=true&hours=24&connector_id={cid}", headers=h)
            assert r.json()["data"]["total"] == 2
            r = await c.get(f"/identity/entra/signins?legacy=true&hours=24&connector_id={cid}", headers=h)
            assert {s["client_app"] for s in r.json()["data"]["items"]} == {"Exchange ActiveSync", "Authenticated SMTP"}
            r = await c.get(f"/identity/entra/audit?category=Policy&connector_id={cid}", headers=h)
            assert r.json()["data"]["total"] == 1 and r.json()["data"]["items"][0]["initiated_by"] == "it.admin@allatone.onmicrosoft.com"
            r = await c.get("/identity/entity/r.sharma?hours=48", headers=h)
            d = r.json()["data"]
            assert any(t["source"] == "entra" and "impossibleTravel" in t["text"] for t in d["timeline"]) and d["entra"]["risky"]["riskLevel"] == "medium"
            # patch keeps the secret when empty, clears the test; integrations section
            r = await c.patch(f"/identity/entra/connectors/{cid}", headers=h, json={"credentials": {"client_id": "", "client_secret": ""}, "config": {"sync_minutes": 15}})
            assert r.status_code == 200 and r.json()["data"]["config"]["sync_minutes"] == 15 and r.json()["data"]["credential_hint"].startswith("client app-1")
            r = await c.get("/integrations/summary", headers=h)
            sec = next(s for s in r.json()["data"]["sections"] if s["id"] == "identity")
            assert sec["configured"] >= 1 and any(i["name"] == "it-entra-1" and i["target"] == "allatone.onmicrosoft.com" and i["state"] == "ok" for i in sec["items"])
            r = await c.delete(f"/identity/entra/connectors/{cid}", headers=h)
            assert r.status_code == 200
            async with get_async_session() as db:
                assert not (await db.execute(select(EntraSignins).where(EntraSignins.connector_id == cid))).scalars().all()
        finally:
            await c.aclose()
    asyncio.run(go())
