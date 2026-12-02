"""v9.3 backups against the real database, the FastAPI routes, a fake agent and a fake S3 (HTTP).

    cd src && set -a && . ../../backup.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_backup_service.py -q

Destinations (secrets never returned, Test steps), policies (validation per OS / service, the key shown
once), admin-only + audit, Backup now -> the run state machine with a fake agent: multipart in batches,
a part refused once (expired URL) is re-signed, complete + verify + manifest + staging cleanup,
retention (keep last N deletes the oldest objects), a failing agent -> BACKUP-FAILED, cancel, retry,
log text, download link, restore steps, the schedule tick + BACKUP-MISSED, and the RADIS
self-backup with the real pg_dump against the sandbox PostgreSQL, encrypted, downloaded, decrypted and
read back with pg_restore --list.
"""
import asyncio
import base64
import glob
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")

P = "it-bk-"
AGENT = P + "agent"
WIN = P + "winagent"


def _tok(role="super_admin", email="bk-test@example.com"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": email, "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}


async def _clean():
    from db.db import create_db_and_tables, get_async_session
    from sqlalchemy import delete
    from models.agent_model import Agents
    from models.audit_log_model import AuditLogs
    from models.backup_model import BackupDestinations, BackupPolicies, BackupRuns
    from models.credential_model import CredentialStorage
    from models.security_alert_model import SecurityAlerts
    await create_db_and_tables()
    async with get_async_session() as db:
        await db.execute(delete(BackupRuns).where(BackupRuns.policy_name.like(P + "%")))
        await db.execute(delete(BackupPolicies).where(BackupPolicies.name.like(P + "%")))
        await db.execute(delete(BackupDestinations).where(BackupDestinations.name.like(P + "%")))
        await db.execute(delete(SecurityAlerts).where(SecurityAlerts.rule_id.like("BACKUP-%"), SecurityAlerts.entity.like("policy-%"),
                                                      SecurityAlerts.agent_name.in_([AGENT, WIN, "guardlynx-server"])))
        await db.execute(delete(AuditLogs).where(AuditLogs.actor_email == "bk-test@example.com"))
        await db.execute(delete(CredentialStorage).where(CredentialStorage.agent_name.like(P + "%")))
        await db.execute(delete(Agents).where(Agents.agent_name.like(P + "%")))
        await db.commit()
        db.add(Agents(agent_name=AGENT, os="Linux (Oracle Linux 8)", is_active=True, agent_version="9.3.0"))
        db.add(Agents(agent_name=WIN, os="Windows 11 Pro", is_active=True, agent_version="9.3.0"))
        db.add(CredentialStorage(agent_name=AGENT, engine="postgresql", host="127.0.0.1", port=5432, user_name="app",
                                 password_enc="hash", service_name=P + "pg", dbname="orders", is_active=True))
        await db.commit()


class FakeAgent:
    """Answers backup_run / backup_status / backup_upload / backup_cancel like agent/collectors/backup_agent.py,
    uploading byte ranges of a local file to the signed URLs (sync httpx), in the agent's reply envelope."""

    def __init__(self, size: int, refuse_once=(), fail_run: str = ""):
        self.data = os.urandom(size)
        self.calls: list[tuple[str, dict]] = []
        self.state, self.parts, self.batch, self.refuse = "dumping", {}, [], set(refuse_once)
        self.fail_run = fail_run
        self.polls = 0

    async def __call__(self, agent, command, args=None, timeout=None):
        self.calls.append((command, dict(args or {})))
        return {"request_id": "x", "command": command, "result": await asyncio.to_thread(self.handle, command, args or {})}

    def handle(self, command, args):
        art = {"name": "orders.dump", "size": len(self.data), "sha256": hashlib.sha256(self.data).hexdigest(), "format": "pg_dump custom"}
        if command == "backup_run":
            if self.fail_run:
                return {"success": False, "error": self.fail_run, "log": [{"t": "2026-11-06T00:00:00+00:00", "step": "failed", "detail": self.fail_run}]}
            return {"success": True, "job_id": args["job_id"], "state": "dumping", "staging": "/var/tmp/guardlynx-backup/" + args["job_id"],
                    "log": [{"t": "2026-11-06T00:00:00+00:00", "step": "precheck", "detail": "staging ok"}]}
        if command == "backup_status":
            self.polls += 1
            if self.state == "dumping" and self.polls >= 2:
                self.state = "ready"
            return {"success": True, "state": self.state, "artifact": art if self.state != "dumping" else None,
                    "parts": {n: self.parts[n] for n in self.batch if n in self.parts}, "bytes_done": 0, "log": []}
        if command == "backup_upload":
            self.batch = [str(p["n"]) for p in args["parts"]]
            for p in args["parts"]:
                n = int(p["n"])
                if n in self.refuse:
                    self.refuse.discard(n)
                    self.parts[str(n)] = {"n": n, "ok": False, "status": 403, "error": "HTTP 403: Request has expired", "attempts": 1}
                    continue
                body = self.data[p["offset"]:p["offset"] + p["length"]]
                h = dict(p.get("headers") or {})
                if args.get("md5"):
                    h["Content-MD5"] = base64.b64encode(hashlib.md5(body).digest()).decode()
                r = httpx.request(p["method"], p["url"], content=body, headers=h)
                self.parts[str(n)] = {"n": n, "ok": r.status_code < 300, "etag": r.headers.get("etag"), "status": r.status_code,
                                      "error": None if r.status_code < 300 else r.text[:200], "attempts": 1}
            self.state = "batch_done"
            return {"success": True, "state": "uploading"}
        if command == "backup_cancel":
            return {"success": True, "state": "cleaned"}
        return {"success": False, "error": "unsupported"}


@pytest.fixture()
def s3():
    from tests.fake_s3 import FakeS3
    f = FakeS3("backups", "AKIAFAKEFAKEFAKE0000", "fakesecret")
    url = f.start(0)
    yield f, url
    f.stop()


async def _dest(c, h, url, name=P + "s3"):
    r = await c.post("/backups/destinations", headers=h, json={"name": name, "provider": "s3compat", "bucket": "backups", "prefix": "glx",
                                                             "region": "us-east-1", "endpoint": url, "path_style": True,
                                                             "access_key_id": "AKIAFAKEFAKEFAKE0000", "secret_access_key": "fakesecret"})
    assert r.status_code == 201, r.text
    return r.json()["data"]


def test_destinations_policies_api(s3):
    f, url = s3

    async def go():
        from main import app
        from db.db import get_async_session
        from sqlalchemy import select
        from models.audit_log_model import AuditLogs
        from models.backup_model import BackupDestinations
        await _clean()
        h = _tok()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            assert (await c.get("/backups/destinations", headers=_tok("analyst", "an@example.com"))).status_code == 403
            d = await _dest(c, h, url)
            assert "fakesecret" not in json.dumps(d) and d["credential_hint"] == "access key AKIA...0000" and d["has_credentials"]
            async with get_async_session() as db:
                row = await db.get(BackupDestinations, d["id"])
                assert row.credentials_enc and "fakesecret" not in row.credentials_enc
            r = await c.post(f"/backups/destinations/{d['id']}/test", headers=h)
            assert r.status_code == 200 and r.json()["data"]["ok"] is True, r.text
            # a wrong secret: the exact provider error + the hint, stored on the destination
            r = await c.patch(f"/backups/destinations/{d['id']}", headers=h, json={"secret_access_key": "Bad-Secret-XYZ"})
            assert r.status_code == 200 and r.json()["data"]["last_test_ok"] is None
            r = await c.post(f"/backups/destinations/{d['id']}/test", headers=h)
            dd = r.json()["data"]
            assert dd["ok"] is False and "SignatureDoesNotMatch" in dd["steps"][0]["detail"] and "Bad-Secret-XYZ" not in r.text
            await c.patch(f"/backups/destinations/{d['id']}", headers=h, json={"secret_access_key": "fakesecret"})
            # validation
            for bad, msg in (({"provider": "s3", "region": "nowhere"}, "region"), ({"provider": "azure", "bucket": "Bad_Name"}, "container"),
                             ({"provider": "s3compat", "endpoint": "ftp://x"}, "endpoint")):
                body = {"name": P + "bad", "provider": "s3compat", "bucket": "backups", "region": "us-east-1", "endpoint": url,
                        "access_key_id": "AKIAFAKEFAKEFAKE0000", "secret_access_key": "x", **bad}
                r = await c.post("/backups/destinations", headers=h, json=body)
                assert r.status_code == 400 and msg in r.json()["detail"], (bad, r.text)
            # policies: OS-aware paths, configured service, key shown once
            r = await c.post("/backups/policies", headers=h, json={"name": P + "app-win", "kind": "app", "agent_name": WIN,
                                                                   "destination_id": d["id"], "source": {"preset": "custom", "paths": ["/etc/nginx"]}})
            assert r.status_code == 400 and "Windows" in r.json()["detail"]
            r = await c.post("/backups/policies", headers=h, json={"name": P + "iis-linux", "kind": "app", "agent_name": AGENT,
                                                                   "destination_id": d["id"], "source": {"preset": "iis", "paths": ["/x"]}})
            assert r.status_code == 400 and "IIS" in r.json()["detail"]
            r = await c.post("/backups/policies", headers=h, json={"name": P + "db-x", "kind": "database", "agent_name": AGENT, "destination_id": d["id"],
                                                                   "source": {"engine": "postgresql", "method": "pg_dump", "service_name": "nope"}})
            assert r.status_code == 400 and "no credential" in r.json()["detail"]
            r = await c.post("/backups/policies", headers=h, json={"name": P + "db-x", "kind": "database", "agent_name": AGENT, "destination_id": d["id"],
                                                                   "source": {"engine": "postgresql", "method": "pg_dump", "service_name": P + "pg"},
                                                                   "schedule": {"mode": "cron", "cron": "61 * * * *"}})
            assert r.status_code == 400 and "cron" in r.json()["detail"]
            r = await c.post("/backups/policies", headers=h, json={"name": P + "db", "kind": "database", "agent_name": AGENT, "destination_id": d["id"],
                                                                   "source": {"engine": "postgresql", "method": "pg_dump", "service_name": P + "pg"},
                                                                   "schedule": {"mode": "daily", "time": "02:00", "timezone": "Asia/Kolkata"},
                                                                   "options": {"encrypt": True}, "backup_user": "bk", "backup_password": "Sup3r-secret"})
            assert r.status_code == 201, r.text
            p = r.json()["data"]
            key = p["encryption_key"]
            assert len(base64.b64decode(key)) == 32 and p["encryption_key_id"] and p["next_run_at"] and "Sup3r" not in r.text
            g = (await c.get(f"/backups/policies/{p['id']}", headers=h)).json()["data"]
            assert "encryption_key" not in g and g["has_backup_credential"] and g["backup_credential_hint"] == "user bk"
            assert key not in (await c.get("/backups/policies", headers=h)).text
            r = await c.post(f"/backups/policies/{p['id']}/rotate-key", headers=h)
            assert r.status_code == 200 and r.json()["data"]["encryption_key"] != key
            # the destination cannot be deleted while used
            assert (await c.delete(f"/backups/destinations/{d['id']}", headers=h)).status_code == 409
            prev = (await c.post("/backups/schedule/preview", headers=h, json={"schedule": {"mode": "weekly", "weekdays": [0], "time": "01:00",
                                                                                          "timezone": "Europe/London"}, "count": 3})).json()["data"]
            assert prev["description"].startswith("Weekly on Mon") and len(prev["next"]) == 3
            async with get_async_session() as db:
                acts = {a.action for a in (await db.execute(select(AuditLogs).where(AuditLogs.actor_email == "bk-test@example.com"))).scalars().all()}
            assert {"backup.destination.create", "backup.destination.update", "backup.destination.test", "backup.policy.create",
                    "backup.policy.rotate_key"} <= acts
        finally:
            await c.aclose()
    asyncio.run(go())


def test_agent_run_multipart_retry_retention_and_alerts(s3, monkeypatch):
    f, url = s3

    async def go():
        from main import app
        from backup import service as SV
        from db.db import get_async_session
        from sqlalchemy import select
        from models.security_alert_model import SecurityAlerts
        await _clean()
        monkeypatch.setattr(SV, "POLL_SECONDS", 0.01)
        h = _tok()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            d = await _dest(c, h, url)
            r = await c.post("/backups/policies", headers=h, json={"name": P + "orders", "kind": "database", "agent_name": AGENT, "destination_id": d["id"],
                                                                   "source": {"engine": "postgresql", "method": "pg_dump", "service_name": P + "pg"},
                                                                   "keep_last": 1, "options": {"part_size_mb": 5, "upload_threads": 2}})
            p = r.json()["data"]
            run_ids = []
            for i in range(2):
                agent = FakeAgent(23 * 1024 * 1024 + 17, refuse_once={2} if i == 0 else ())
                monkeypatch.setitem(SV.SEND, "fn", agent)
                r = await c.post(f"/backups/policies/{p['id']}/run", headers=h)
                assert r.status_code == 201, r.text
                rid = r.json()["data"]["id"]
                run_ids.append(rid)
                assert (await c.post(f"/backups/policies/{p['id']}/run", headers=h)).status_code == 409     # one at a time
                await SV.drive(rid)
                x = (await c.get(f"/backups/runs/{rid}", headers=h)).json()["data"]
                assert x["state"] == "done", x
                key = x["objects"][0]["key"]
                assert f.objects[key] == agent.data and x["checksum"] == hashlib.sha256(agent.data).hexdigest()
                man = json.loads(f.objects[key + ".manifest.json"])
                assert man["object"]["sha256"] == x["checksum"] and man["policy"]["name"] == P + "orders" and man["encrypted"] is False
                cmds = [cmd for cmd, _ in agent.calls]
                assert cmds[0] == "backup_run" and cmds[-1] == "backup_cancel" and agent.calls[-1][1]["cleanup_only"] is True
                ups = [a for cmd, a in agent.calls if cmd == "backup_upload"]
                assert ups[0]["md5"] is True and len(ups[0]["parts"]) == 5          # 23 MiB in 5 MiB parts
                steps = " ".join(s["step"] for s in x["steps"])
                if i == 0:
                    assert len(ups) == 2 and [p_["n"] for p_ in ups[1]["parts"]] == [2] and "part retry" in steps
                assert "verified" in steps and "staging cleaned" in steps
                # nothing the agent got carries a cloud credential
                assert "fakesecret" not in json.dumps(agent.calls)
            # keep_last 1: the first run's objects were deleted by the second run
            first = (await c.get(f"/backups/runs/{run_ids[0]}", headers=h)).json()["data"]
            assert first["retention"]["deleted"] is True and first["objects"][0]["key"] not in f.objects
            assert (await c.post(f"/backups/runs/{run_ids[0]}/download-link", headers=h)).status_code == 409
            # download link + log + restore steps of the kept one
            r = await c.post(f"/backups/runs/{run_ids[1]}/download-link", headers=h, json={"ttl_minutes": 5})
            link = r.json()["data"]["links"][0]
            assert httpx.get(link["url"]).status_code == 200 and "X-Amz-Expires=300" in link["url"]
            log = (await c.get(f"/backups/runs/{run_ids[1]}/log", headers=h))
            assert log.status_code == 200 and "verified" in log.text and "attachment" in log.headers["content-disposition"]
            rs = (await c.get(f"/backups/runs/{run_ids[1]}/restore", headers=h)).json()["data"]
            assert rs["manual"] and any("pg_restore" in " ".join(s["commands"]) for s in rs["steps"])
            assert all(s["shell"].startswith(("Linux - bash", "Windows - PowerShell")) for s in rs["steps"])
            # failing agent -> BACKUP-FAILED, retry queues again
            monkeypatch.setitem(SV.SEND, "fn", FakeAgent(10, fail_run="not enough free space in /var/tmp/guardlynx-backup: 0.20 GB free"))
            rid = (await c.post(f"/backups/policies/{p['id']}/run", headers=h)).json()["data"]["id"]
            await SV.drive(rid)
            x = (await c.get(f"/backups/runs/{rid}", headers=h)).json()["data"]
            assert x["state"] == "failed" and "not enough free space" in x["error"]
            async with get_async_session() as db:
                al = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "BACKUP-FAILED",
                                                                   SecurityAlerts.agent_name == AGENT))).scalars().all()
            assert al and "not enough free space" in al[0].detail
            r = await c.post(f"/backups/runs/{rid}/retry", headers=h)
            assert r.status_code == 201 and r.json()["data"]["retry_of"] == rid
            # cancel a queued run
            nid = r.json()["data"]["id"]
            assert (await c.post(f"/backups/runs/{nid}/cancel", headers=h)).json()["data"]["state"] == "cancelled"
            # cancel while dumping: the agent is told to stop and clean up
            ag = FakeAgent(10)
            ag.polls = -1000                       # stays "dumping"
            monkeypatch.setitem(SV.SEND, "fn", ag)
            rid = (await c.post(f"/backups/policies/{p['id']}/run", headers=h)).json()["data"]["id"]
            task = asyncio.create_task(SV.drive(rid))
            for _ in range(200):
                await asyncio.sleep(0.02)
                if (await c.get(f"/backups/runs/{rid}", headers=h)).json()["data"]["state"] == "dumping":
                    break
            assert (await c.post(f"/backups/runs/{rid}/cancel", headers=h)).json()["data"]["state"] == "cancelling"
            await asyncio.wait_for(task, 10)
            assert (await c.get(f"/backups/runs/{rid}", headers=h)).json()["data"]["state"] == "cancelled"
            assert ("backup_cancel", {"job_id": f"glx-{rid}", "staging_dir": None}) in ag.calls
        finally:
            await c.aclose()
    asyncio.run(go())


def test_schedule_tick_and_missed_alert(s3, monkeypatch):
    f, url = s3

    async def go():
        from main import app
        from backup import service as SV
        from db.db import get_async_session
        from sqlalchemy import select
        from models.backup_model import BackupPolicies, BackupRuns
        from models.security_alert_model import SecurityAlerts
        await _clean()
        h = _tok()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            d = await _dest(c, h, url)
            p = (await c.post("/backups/policies", headers=h, json={"name": P + "sched", "kind": "app", "agent_name": AGENT, "destination_id": d["id"],
                                                                    "source": {"preset": "nginx", "paths": ["/etc/nginx"]},
                                                                    "schedule": {"mode": "daily", "time": "02:00", "timezone": "UTC"},
                                                                    "run_window": {"start": "01:00", "end": "05:00"}})).json()["data"]
        finally:
            await c.aclose()
        monkeypatch.setattr(SV, "drive", lambda rid: asyncio.sleep(0))      # only the scheduling is tested here
        async with get_async_session() as db:
            # the tick looks at every policy: park the others (another test's or the sandbox's) while the clock is faked
            others = [x for x in (await db.execute(select(BackupPolicies).where(BackupPolicies.id != p["id"],
                                                                                BackupPolicies.enabled.is_(True)))).scalars().all()]
            parked = [x.id for x in others]
            for x in others:
                x.enabled = False
            row = await db.get(BackupPolicies, p["id"])
            row.next_run_at = datetime(2026, 11, 6, 2, 0, tzinfo=timezone.utc)
            row.created_at = datetime(2026, 11, 1, tzinfo=timezone.utc)
            await db.commit()
        await SV.tick(now=datetime(2026, 11, 6, 6, 0, tzinfo=timezone.utc))          # due but outside the window: waits
        async with get_async_session() as db:
            assert not (await db.execute(select(BackupRuns).where(BackupRuns.policy_id == p["id"]))).scalars().all()
        await SV.tick(now=datetime(2026, 11, 7, 1, 30, tzinfo=timezone.utc))         # inside the window: one run, next slot
        async with get_async_session() as db:
            runs = (await db.execute(select(BackupRuns).where(BackupRuns.policy_id == p["id"]))).scalars().all()
            assert len(runs) == 1 and runs[0].trigger == "schedule"
            row = await db.get(BackupPolicies, p["id"])
            assert row.next_run_at == datetime(2026, 11, 7, 2, 0, tzinfo=timezone.utc)
            al = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "BACKUP-MISSED",
                                                               SecurityAlerts.entity == f"policy-{p['id']}"))).scalars().all()
            assert al and "no successful backup since" in al[0].detail
            for x in (await db.execute(select(BackupPolicies).where(BackupPolicies.id.in_(parked or [-1])))).scalars().all():
                x.enabled = True
            await db.commit()
    asyncio.run(go())


def test_guardlynx_self_backup_with_pg_dump(s3, monkeypatch, tmp_path):
    f, url = s3
    pg_restore = sorted(glob.glob("/usr/lib/postgresql/*/bin/pg_restore"))
    if not pg_restore:
        pytest.skip("pg_restore not installed")
    cfg = tmp_path / "hostcfg"
    (cfg / "certs").mkdir(parents=True)
    (cfg / ".env").write_text("CRED_ENC_KEY=test\n")
    (cfg / "docker-compose.yml").write_text("services: {}\n")
    (cfg / "certs" / "ca.crt").write_text("-----BEGIN CERTIFICATE-----\n")
    monkeypatch.setenv("BACKUP_HOST_CONFIG_DIR", str(cfg))
    monkeypatch.setenv("BACKUP_STAGING_DIR", str(tmp_path / "staging"))

    async def go():
        from main import app
        from backup import service as SV
        from backup import cryptfile as C
        await _clean()
        h = _tok()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            d = await _dest(c, h, url)
            p = (await c.post("/backups/policies", headers=h, json={"name": P + "self", "kind": "guardlynx", "destination_id": d["id"],
                                                                    "source": {"include": ["database", "env", "compose", "certs", "vpn"]},
                                                                    "options": {"encrypt": True, "part_size_mb": 5}})).json()["data"]
            key = base64.b64decode(p["encryption_key"])
            rid = (await c.post(f"/backups/policies/{p['id']}/run", headers=h)).json()["data"]["id"]
            await SV.drive(rid)
            x = (await c.get(f"/backups/runs/{rid}", headers=h)).json()["data"]
            assert x["state"] == "done", x
            assert x["agent_name"] == "guardlynx-server" and x["encrypted"] and x["key_id"] == p["encryption_key_id"]
            steps = " | ".join(f"{s['step']}: {s['detail']}" for s in x["steps"])
            assert "pg_dump" in steps and "vpn" in steps and "not in this backup" in steps          # no vpn/ in this config dir
            assert "PGPASSWORD" not in steps and os.environ.get("DB_PASSWORD", "pgpw") not in steps   # the password never on a command line
            link = (await c.post(f"/backups/runs/{rid}/download-link", headers=h)).json()["data"]["links"][0]
            enc = httpx.get(link["url"]).content
            assert hashlib.sha256(enc).hexdigest() == x["checksum"]
            out = io.BytesIO()
            C.decrypt_stream(io.BytesIO(enc), out, key)
            import tarfile
            tf = tarfile.open(fileobj=io.BytesIO(out.getvalue()))
            names = tf.getnames()
            assert {"guardlynx-db.dump", "config/.env", "config/docker-compose.yml", "config/certs/ca.crt", "MANIFEST.txt"} <= set(names)
            dump = tmp_path / "db.dump"
            dump.write_bytes(tf.extractfile("guardlynx-db.dump").read())
            lst = subprocess.run([pg_restore[-1], "--list", str(dump)], capture_output=True, text=True)
            assert lst.returncode == 0 and "backup_runs" in lst.stdout
            assert not os.listdir(tmp_path / "staging")           # staging cleaned
            rs = (await c.get(f"/backups/runs/{rid}/restore", headers=h)).json()["data"]["steps"]
            assert any("timescaledb_pre_restore" in " ".join(s["commands"]) for s in rs)
        finally:
            await c.aclose()
    asyncio.run(go())
