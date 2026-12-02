"""v9.6.0 end to end with REAL databases: the API, the backup service, a fake S3 over HTTP and the real agent code
(tests/agent_shim.py) against a PostgreSQL and a MariaDB instance - full backup, log backups, incremental,
restore to a second between two changes, chain retention, tampered object refused.

    cd src && WAF_IT_DB=1 GLX_PITR_PG=127.0.0.1:55440 GLX_PITR_MARIA=127.0.0.1:33306 python -m pytest tests/test_backup_pitr960.py -q

The instances need a user glx_backup / Bk-pass-2026 (PostgreSQL: REPLICATION; MariaDB: RELOAD, PROCESS, LOCK TABLES,
BINLOG MONITOR, REPLICATION SLAVE, SELECT), a database `shop` with a table orders(item), binary logging on (MariaDB),
and the test must run as root on the database machine (it starts the restored copies). GLX_PITR_PG_SOCK /
GLX_PITR_MARIA_SOCK: the admin sockets used to insert the test rows.
"""
import asyncio
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

PG, MARIA = os.getenv("GLX_PITR_PG"), os.getenv("GLX_PITR_MARIA")
PG_SOCK = os.getenv("GLX_PITR_PG_SOCK", "/var/lib/glx-test/pg")
MARIA_SOCK = os.getenv("GLX_PITR_MARIA_SOCK", "/var/lib/glx-test/maria/mysql.sock")
ROOT = os.getenv("GLX_PITR_DIR", "/var/lib/glx-test/it960")
pytestmark = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")

P = "it-pitr-"
AGENT = P + "agent"
AGENT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "agent")


def _tok():
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": "pitr-test@example.com", "role": "super_admin", "type": "access",
                                                      "exp": int(time.time()) + 3600}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}


class Shim:
    """mqtt_request stand-in: sends the command to the helper process running the real agent code."""

    def __init__(self, services: dict):
        env = dict(os.environ, GLX_SHIM_SERVICES=json.dumps(services))
        self.p = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(__file__), "agent_shim.py"), AGENT_DIR],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, text=True)
        self.lock = asyncio.Lock()
        self.calls = []

    async def __call__(self, agent, command, args=None, timeout=None):
        self.calls.append((command, json.dumps(args or {}, default=str)))
        async with self.lock:
            def io():
                self.p.stdin.write(json.dumps({"command": command, "args": args or {}}) + "\n")
                self.p.stdin.flush()
                return json.loads(self.p.stdout.readline())
            return await asyncio.to_thread(io)

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=20)


async def _clean():
    from db.db import create_db_and_tables, get_async_session
    from sqlalchemy import delete
    from models.agent_model import Agents
    from models.audit_log_model import AuditLogs
    from models.backup_model import BackupDestinations, BackupPolicies, BackupRestores, BackupRuns
    from models.credential_model import CredentialStorage
    from models.security_alert_model import SecurityAlerts
    await create_db_and_tables()
    async with get_async_session() as db:
        await db.execute(delete(BackupRestores).where(BackupRestores.policy_name.like(P + "%")))
        await db.execute(delete(BackupRuns).where(BackupRuns.policy_name.like(P + "%")))
        await db.execute(delete(BackupPolicies).where(BackupPolicies.name.like(P + "%")))
        await db.execute(delete(BackupDestinations).where(BackupDestinations.name.like(P + "%")))
        await db.execute(delete(SecurityAlerts).where(SecurityAlerts.rule_id.like("BACKUP-%"), SecurityAlerts.agent_name == AGENT))
        await db.execute(delete(AuditLogs).where(AuditLogs.actor_email == "pitr-test@example.com"))
        await db.execute(delete(CredentialStorage).where(CredentialStorage.agent_name == AGENT))
        await db.execute(delete(Agents).where(Agents.agent_name == AGENT))
        await db.commit()
        db.add(Agents(agent_name=AGENT, os="Linux (Ubuntu 24.04)", is_active=True, agent_version="9.6.0"))
        for eng, svc, hp in (("postgresql", P + "pg", PG), ("mariadb", P + "maria", MARIA)):
            db.add(CredentialStorage(agent_name=AGENT, engine=eng, host="127.0.0.1", port=int((hp or ":1").split(":")[1]), user_name="app", password_enc="x",
                                     service_name=svc, dbname="shop", is_active=True))
        await db.commit()


def _pg(sql: str, host: str = PG_SOCK, port: str = "") -> list:
    port = port or (PG or ":5432").split(":")[1]
    r = subprocess.run(["su", "postgres", "-c", f"psql -h {host} -p {port} -d shop -Atc \"{sql}\""], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r.stdout.split()


def _my(sql: str, sock: str = MARIA_SOCK) -> list:
    r = subprocess.run(["mariadb", f"--socket={sock}", "-u", "root", "-N", "-B", "-e", sql, "shop"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r.stdout.split()


async def _backup(c, h, SV, pid: int, btype=None) -> dict:
    r = await c.post(f"/backups/policies/{pid}/run", headers=h, json={"backup_type": btype} if btype else None)
    assert r.status_code == 201, r.text
    rid = r.json()["data"]["id"]
    await SV.drive(rid)
    x = (await c.get(f"/backups/runs/{rid}", headers=h)).json()["data"]
    assert x["state"] == "done", (x["error"], [s for s in x["steps"]][-6:])
    return x


async def _restore(c, h, RR, pid: int, when: datetime, d: str, port: int) -> dict:
    r = await c.post(f"/backups/policies/{pid}/restore", headers=h, json={"target_time": when.isoformat(), "dir": d, **({"port": port} if port else {})})
    assert r.status_code == 201, r.text
    rid = r.json()["data"]["id"]
    await RR.drive(rid)
    x = (await c.get(f"/backups/restores/{rid}", headers=h)).json()["data"]
    assert x["state"] == "done", (x["error"], x["steps"][-8:])
    return x


def _run(engine: str, monkeypatch):
    from tests.fake_s3 import FakeS3
    f = FakeS3("backups", "AKIAFAKEFAKEFAKE0000", "fakesecret")
    url = f.start(0)
    host, port = (PG if engine == "postgresql" else MARIA).split(":")
    svc = P + ("pg" if engine == "postgresql" else "maria")
    shim = Shim({svc: {"engine": engine, "host": host, "port": int(port), "dbname": "shop"}})
    work = os.path.join(ROOT, engine)
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, exist_ok=True)
    os.chmod(ROOT, 0o755)
    ins = (lambda t: _pg(f"insert into orders(item) values ('{t}')")) if engine == "postgresql" else (lambda t: _my(f"insert into orders(item) values ('{t}')"))
    stops = []

    async def go():
        from main import app
        from backup import restore_run as RR
        from backup import service as SV
        await _clean()
        monkeypatch.setattr(SV, "POLL_SECONDS", 0.2)
        monkeypatch.setattr(RR, "POLL_SECONDS", 0.3)
        monkeypatch.setitem(SV.SEND, "fn", shim)
        h = _tok()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1", timeout=600)
        try:
            if engine == "postgresql":
                _pg("select pg_drop_replication_slot(slot_name) from pg_replication_slots where slot_name like 'glx_%' and not active; delete from orders where item like 'it960-%'")
            else:
                _my("delete from orders where item like 'it960-%'")
            d = (await c.post("/backups/destinations", headers=h, json={
                "name": P + engine, "provider": "s3compat", "bucket": "backups", "prefix": "glx", "region": "us-east-1", "endpoint": url,
                "path_style": True, "access_key_id": "AKIAFAKEFAKEFAKE0000", "secret_access_key": "fakesecret"})).json()["data"]
            # a logical dump cannot be incremental: refused with the reason
            bad = await c.post("/backups/policies", headers=h, json={
                "name": P + "dump", "kind": "database", "agent_name": AGENT, "destination_id": d["id"],
                "source": {"engine": engine, "method": "pg_dump" if engine == "postgresql" else "mysqldump", "service_name": svc},
                "options": {"mode": "incremental"}})
            assert bad.status_code == 400 and "incremental" in bad.text
            r = await c.post("/backups/policies", headers=h, json={
                "name": P + engine, "kind": "database", "agent_name": AGENT, "destination_id": d["id"],
                "source": {"engine": engine, "method": "pg_basebackup" if engine == "postgresql" else "mariabackup", "service_name": svc,
                           "staging_dir": os.path.join(work, "staging")},
                "options": {"mode": "incremental", "pitr": True, "log_every_minutes": 5, "encrypt": True},
                "backup_user": "glx_backup", "backup_password": "Bk-pass-2026", "keep_last": 30})
            assert r.status_code == 201, r.text
            pol = r.json()["data"]
            pid = pol["id"]
            assert pol["capabilities"] == {**pol["capabilities"], "incremental": True, "pitr": True, "restore": True}
            assert (await c.post(f"/backups/policies/{pid}/run", headers=h, json={"backup_type": "log"})).status_code == 409    # no full yet

            full = await _backup(c, h, SV, pid)
            assert full["backup_type"] == "full" and full["chain_id"] == full["id"] and full["encrypted"] and full["saved_pct"] > 30
            ins("it960-A")
            await asyncio.sleep(1.6)
            t1 = datetime.now(timezone.utc)
            await asyncio.sleep(1.6)
            ins("it960-B")
            log1 = await _backup(c, h, SV, pid, "log")
            assert log1["backup_type"] == "log" and log1["chain_id"] == full["id"] and log1["parent_run_id"] == full["id"]
            ins("it960-C")
            await asyncio.sleep(1.6)
            t2 = datetime.now(timezone.utc)
            await asyncio.sleep(1.6)
            ins("it960-D")
            second = await _backup(c, h, SV, pid)                       # the mode asks for an incremental
            if engine == "postgresql":                                   # PostgreSQL < 17: the changes travel as WAL
                assert second["backup_type"] == "log" and second["requested_type"] == "incremental" and second["parent_run_id"] == log1["id"]
                assert "instead of incremental" in " ".join(s["detail"] for s in second["steps"])
            else:
                assert second["backup_type"] == "incremental" and second["parent_run_id"] == full["id"]
            log2 = await _backup(c, h, SV, pid, "log")
            # the bucket holds encrypted objects only; nothing the agent was sent carries a cloud credential
            assert "fakesecret" not in json.dumps(shim.calls)
            assert all(v[:7] == b"GLXENC1" for k, v in f.objects.items() if not k.endswith(".manifest.json"))

            # history hides successful log backups unless asked
            hist = (await c.get("/backups/runs", headers=h, params={"policy_id": pid})).json()["data"]["items"]
            assert all(x["backup_type"] != "log" or x["requested_type"] != "log" for x in hist)
            allr = (await c.get("/backups/runs", headers=h, params={"policy_id": pid, "logs": True})).json()["data"]["items"]
            assert len(allr) == 4

            pts = (await c.get(f"/backups/policies/{pid}/restore-points", headers=h)).json()["data"]
            w = pts["windows"][0]
            assert len(pts["windows"]) == 1 and w["any_second"] is True and w["from"] <= t1.isoformat() <= w["to"]
            plan = (await c.post(f"/backups/policies/{pid}/restore-plan", headers=h, json={"target_time": t1.isoformat()})).json()["data"]
            assert plan["exact"] is True and [x["id"] for x in plan["runs"]] == [full["id"], log1["id"]]
            far = await c.post(f"/backups/policies/{pid}/restore-plan", headers=h, json={"target_time": "2099-01-01T00:00:00Z"})
            assert far.status_code == 409 and "covers up to" in far.text
            # the target folder: never the original, never a relative path, never the original's port
            for body, word in (({"dir": "restore"}, "absolute"), ({"dir": work + "/r", "port": int(port)}, "original")):
                rr = await c.post(f"/backups/policies/{pid}/restore", headers=h, json={"target_time": t1.isoformat(), **body})
                assert rr.status_code == 400 and word in rr.text, rr.text

            base_port = 55470 if engine == "postgresql" else 33370
            for i, (when, want) in enumerate(((t1, ["it960-A"]), (t2, ["it960-A", "it960-B", "it960-C"]))):
                x = await _restore(c, h, RR, pid, when, os.path.join(work, f"restore{i}"), base_port + i)
                res = x["result"]
                stops.append(res["stop_command"])
                assert res["started"] and any("original was not touched" in s["detail"] for s in x["steps"]) and len(res["next_steps"]) >= 4
                assert any("SHA-256 match" in s["detail"] for s in x["steps"])
                got = (_pg("select item from orders where item like 'it960-%'", host=os.path.join(work, f"restore{i}"), port=str(base_port + i))
                       if engine == "postgresql" else _my("select item from orders where item like 'it960-%'", sock=res["socket"]))
                assert sorted(got) == want, (when, got)
            # the original still has everything
            now = _pg("select item from orders where item like 'it960-%'") if engine == "postgresql" else _my("select item from orders where item like 'it960-%'")
            assert sorted(now) == ["it960-A", "it960-B", "it960-C", "it960-D"]

            # a changed object in the bucket: the integrity check sees a size change, the restore refuses a content change
            key = full["objects"][0]["key"]
            good = f.objects[key]
            f.objects[key] = good[:200] + bytes([good[200] ^ 0xFF]) + good[201:]
            rr = await c.post(f"/backups/policies/{pid}/restore", headers=h, json={"target_time": t1.isoformat(), "dir": os.path.join(work, "restore-bad"),
                                                                                   "port": base_port + 5})
            await RR.drive(rr.json()["data"]["id"])
            badr = (await c.get(f"/backups/restores/{rr.json()['data']['id']}", headers=h)).json()["data"]
            assert badr["state"] == "failed" and "CHECKSUM MISMATCH" in badr["error"]
            f.objects[key] = good[:-10]
            v = (await c.post(f"/backups/policies/{pid}/verify", headers=h)).json()["data"]
            assert v["changed"] and v["changed"][0]["key"] == key and not v["missing"]
            del f.objects[key]
            v = (await c.post(f"/backups/policies/{pid}/verify", headers=h)).json()["data"]
            assert v["missing"] and v["missing"][0]["key"] == key
            from db.db import get_async_session
            from sqlalchemy import select
            from models.security_alert_model import SecurityAlerts
            async with get_async_session() as db:
                al = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "BACKUP-TAMPERED", SecurityAlerts.agent_name == AGENT))).scalars().all()
            assert al and key in al[0].detail
            f.objects[key] = good

            # a new chain (forced full); keep_last 1 then removes the WHOLE old chain, logs included
            full2 = await _backup(c, h, SV, pid, "full")
            assert full2["chain_id"] == full2["id"]
            await c.patch(f"/backups/policies/{pid}", headers=h, json={"keep_last": 1})
            full3 = await _backup(c, h, SV, pid, "full")
            gone = (await c.get("/backups/runs", headers=h, params={"policy_id": pid, "logs": True})).json()["data"]["items"]
            state = {x["id"]: bool((x["retention"] or {}).get("deleted")) for x in gone}
            assert all(state[i] for i in (full["id"], log1["id"], second["id"], log2["id"], full2["id"])) and not state[full3["id"]]
            assert key not in f.objects and len([k for k in f.objects if not k.endswith(".json")]) == 1
        finally:
            await c.aclose()
            if not os.getenv("GLX_PITR_KEEP"):               # GLX_PITR_KEEP=1 leaves the rows for a look at the console
                await _clean()
    try:
        asyncio.run(go())
    finally:
        for s in stops:
            subprocess.run(s, shell=True, capture_output=True)
        shim.close()
        f.stop()
        shutil.rmtree(work, ignore_errors=True)


@pytest.mark.skipif(not PG, reason="GLX_PITR_PG not set")
def test_postgresql_chain_restore_to_a_second(monkeypatch):
    _run("postgresql", monkeypatch)


@pytest.mark.skipif(not MARIA, reason="GLX_PITR_MARIA not set")
def test_mariadb_chain_restore_to_a_second(monkeypatch):
    _run("mariadb", monkeypatch)


def test_files_incremental_ransomware_freeze_and_restore(monkeypatch):
    """File backups: full, then only the changes; a restore brings the tree back as it was at a backup (files deleted
    by then are gone again); a mass change that looks like ransomware freezes retention and raises an alert."""
    from tests.fake_s3 import FakeS3
    f = FakeS3("backups", "AKIAFAKEFAKEFAKE0000", "fakesecret")
    url = f.start(0)
    shim = Shim({})
    work = os.path.join(ROOT, "files")
    shutil.rmtree(work, ignore_errors=True)
    site = os.path.join(work, "site")
    os.makedirs(os.path.join(site, "conf"))
    os.chmod(ROOT, 0o755)
    for i in range(40):
        with open(os.path.join(site, f"page{i}.html"), "w") as fh:
            fh.write(f"<html><body>page {i} " + os.urandom(3000).hex() + "</body></html>")
    with open(os.path.join(site, "conf", "app.conf"), "w") as fh:
        fh.write("workers = 4\n")

    async def go():
        from main import app
        from backup import restore_run as RR
        from backup import service as SV
        from db.db import get_async_session
        from sqlalchemy import select
        from models.security_alert_model import SecurityAlerts
        await _clean()
        monkeypatch.setattr(SV, "POLL_SECONDS", 0.1)
        monkeypatch.setattr(RR, "POLL_SECONDS", 0.2)
        monkeypatch.setitem(SV.SEND, "fn", shim)
        h = _tok()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1", timeout=300)
        try:
            d = (await c.post("/backups/destinations", headers=h, json={
                "name": P + "files", "provider": "s3compat", "bucket": "backups", "prefix": "glx", "region": "us-east-1", "endpoint": url,
                "path_style": True, "access_key_id": "AKIAFAKEFAKEFAKE0000", "secret_access_key": "fakesecret"})).json()["data"]
            bad = await c.post("/backups/policies", headers=h, json={
                "name": P + "nopitr", "kind": "app", "agent_name": AGENT, "destination_id": d["id"], "source": {"paths": [site]}, "options": {"pitr": True}})
            assert bad.status_code == 400 and "log backup" in bad.text
            r = await c.post("/backups/policies", headers=h, json={
                "name": P + "files", "kind": "app", "agent_name": AGENT, "destination_id": d["id"],
                "source": {"paths": [site], "staging_dir": os.path.join(work, "staging")}, "options": {"mode": "incremental"}, "keep_last": 1})
            assert r.status_code == 201, r.text
            pid = r.json()["data"]["id"]
            full = await _backup(c, h, SV, pid)
            assert full["backup_type"] == "full" and full["saved_pct"] > 30
            # change one file, add one, delete one
            await asyncio.sleep(1.1)
            with open(os.path.join(site, "page1.html"), "a") as fh:
                fh.write("<!-- edited -->")
            with open(os.path.join(site, "new.html"), "w") as fh:
                fh.write("<html>new</html>")
            os.remove(os.path.join(site, "page2.html"))
            inc = await _backup(c, h, SV, pid)
            assert inc["backup_type"] == "incremental" and inc["chain_id"] == full["id"] and inc["size_bytes"] < full["size_bytes"] / 3
            assert not (inc["flags"].get("ransomware") or {}).get("suspected")
            t_inc = datetime.fromisoformat(inc["covers_to"])
            # "ransomware": most files rewritten with random bytes, renamed, a ransom note
            await asyncio.sleep(1.1)
            for i in range(3, 40):
                os.remove(os.path.join(site, f"page{i}.html"))
                with open(os.path.join(site, f"page{i}.html.locked"), "wb") as fh:
                    fh.write(os.urandom(4096))
            with open(os.path.join(site, "HOW_TO_DECRYPT_FILES.txt"), "w") as fh:
                fh.write("pay")
            hit = await _backup(c, h, SV, pid)
            rw = hit["flags"]["ransomware"]
            assert hit["backup_type"] == "incremental" and rw["suspected"] and rw["ransom_ext"] >= 30 and rw["notes"] == 1
            pol = (await c.get(f"/backups/policies/{pid}", headers=h)).json()["data"]
            assert pol["protect"]["frozen"] is True and pol["protect"]["run_id"] == hit["id"]
            async with get_async_session() as db:
                al = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "BACKUP-RANSOMWARE", SecurityAlerts.agent_name == AGENT))).scalars().all()
            assert al and "ransomware" in al[0].detail and al[0].severity == 5
            # frozen: a new full backup deletes nothing although keep_last is 1
            full2 = await _backup(c, h, SV, pid, "full")
            assert "frozen" in " ".join(s["detail"] for s in full2["steps"] if s["step"] == "retention")
            assert full["objects"][0]["key"] in f.objects
            # restore to the moment of the clean incremental: the tree as it was then
            plan = (await c.post(f"/backups/policies/{pid}/restore-plan", headers=h, json={"target_time": t_inc.isoformat()})).json()["data"]
            assert [x["id"] for x in plan["runs"]] == [full["id"], inc["id"]] and not plan["notes"]
            late = (await c.post(f"/backups/policies/{pid}/restore-plan", headers=h, json={"target_time": hit["covers_to"]})).json()["data"]
            assert any("ransomware" in n for n in late["notes"])
            inside = await c.post(f"/backups/policies/{pid}/restore", headers=h, json={"target_time": t_inc.isoformat(), "dir": site + "/restore"})
            assert inside.status_code == 400 and "original" in inside.text
            x = await _restore(c, h, RR, pid, t_inc, os.path.join(work, "restored"), 0)
            tree = os.path.join(x["result"]["files_dir"], site.lstrip("/"))
            names = sorted(os.listdir(tree))
            assert "new.html" in names and "page2.html" not in names and "page3.html" in names and not any(n.endswith(".locked") for n in names)
            assert open(os.path.join(tree, "page1.html")).read().endswith("<!-- edited -->") and len(names) == 41   # 39 pages + new + conf
            assert sorted(os.listdir(site))[0] == "HOW_TO_DECRYPT_FILES.txt"                 # the original was not touched
            # release the freeze: the next backup applies retention again (whole first chain gone)
            assert (await c.post(f"/backups/policies/{pid}/release-freeze", headers=h)).status_code == 200
            assert (await c.post(f"/backups/policies/{pid}/release-freeze", headers=h)).status_code == 409
            full3 = await _backup(c, h, SV, pid, "full")
            assert full["objects"][0]["key"] not in f.objects and full3["objects"][0]["key"] in f.objects
        finally:
            await c.aclose()
            if not os.getenv("GLX_PITR_KEEP"):               # GLX_PITR_KEEP=1 leaves the rows for a look at the console
                await _clean()
    try:
        asyncio.run(go())
    finally:
        shim.close()
        f.stop()
        shutil.rmtree(work, ignore_errors=True)
