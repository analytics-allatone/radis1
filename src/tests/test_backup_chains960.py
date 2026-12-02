"""v9.6.0 backup chains: the type of the next backup, what a restore to a moment needs, retention by whole chains,
what each backup method can do, the restore target checks - pure logic - and (with a database) the loop that
queues log backups, raises BACKUP-LOG-GAP and keeps log backups out of the slots.

    cd src && python -m pytest tests/test_backup_chains960.py -q            (WAF_IT_DB=1 for the loop test)
"""
import asyncio
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backup import chains as C  # noqa: E402

T = datetime(2026, 11, 1, tzinfo=timezone.utc)
PG = {"engine": "postgresql", "method": "pg_basebackup"}


def r(i, typ, chain, parent, h, state="done", **k):
    return dict(id=i, state=state, backup_type=typ, chain_id=chain, parent_run_id=parent, finished_at=T + timedelta(hours=h),
                covers_to=T + timedelta(hours=h), size_bytes=10, **k)


RUNS = [r(1, "full", 1, None, 0), r(2, "log", 1, 1, 1), r(3, "log", 1, 2, 2), r(4, "incremental", 1, 1, 24), r(5, "log", 1, 3, 25),
        r(6, "log", 1, 5, 26), r(7, "full", 7, None, 168), r(8, "log", 7, 7, 169)]


def test_capabilities():
    assert C.capabilities("database", PG) == {**C.capabilities("database", PG), "incremental": True, "pitr": True, "restore": True}
    for eng, m in (("postgresql", "pg_dump"), ("mysql", "mysqldump"), ("oracle", "expdp")):
        cap = C.capabilities("database", {"engine": eng, "method": m})
        assert not cap["incremental"] and not cap["pitr"] and "logical dump" in cap["note"]
    assert C.capabilities("database", {"engine": "mongodb", "method": "mongodump"})["pitr"] is True
    assert C.capabilities("database", {"engine": "oracle", "method": "rman"}) == {**C.capabilities("database", {"engine": "oracle", "method": "rman"}),
                                                                                  "incremental": True, "pitr": True, "restore": False}
    assert C.capabilities("app", {})["incremental"] and not C.capabilities("app", {})["pitr"] and C.capabilities("app", {})["restore"]
    assert not C.capabilities("guardlynx", {})["incremental"]


def test_next_type():
    inc = {"mode": "incremental"}
    assert C.next_type({}, "database", PG, RUNS, T)[0] == "full"                                    # the policy's mode
    assert C.next_type(inc, "database", {"engine": "postgresql", "method": "pg_dump"}, RUNS, T)[0] == "full"
    assert C.next_type(inc, "database", PG, [], T) == ("full", "first backup of the policy (or the earlier ones were deleted)")
    assert C.next_type(inc, "database", PG, RUNS, T + timedelta(days=8))[0] == "incremental"
    assert C.next_type(inc, "database", PG, RUNS, T + timedelta(days=14))[0] == "full"              # full_every_days 7
    assert C.next_type({**inc, "full_every_days": 30}, "database", PG, RUNS, T + timedelta(days=14))[0] == "incremental"
    gone = [{**x, "deleted": True} if x["id"] in (7, 8) else x for x in RUNS]
    assert C.next_type(inc, "database", PG, gone, T + timedelta(days=2))[1].startswith("continues the chain of full backup #1")
    # pre-9.6 runs (no chain fields) are full backups, each its own chain
    old = [dict(id=3, state="done", backup_type="full", chain_id=3, parent_run_id=None, finished_at=T, covers_to=None, size_bytes=1)]
    assert C.next_type(inc, "app", {}, old, T + timedelta(hours=1))[0] == "incremental"


def test_windows_and_plan():
    w = C.windows(RUNS)
    assert [(x["chain_id"], x["any_second"], x["backups"], x["logs"]) for x in w] == [(1, True, 2, 4), (7, True, 1, 1)]
    assert w[0]["from"] == T and w[0]["to"] == T + timedelta(hours=26)
    pl = C.plan(RUNS, T + timedelta(hours=25, minutes=30), "database", PG)
    # the incremental taken at hour 24 is applied, then the logs after it up to the first that reaches the moment (+ the one before)
    assert (pl["chain_id"], pl["base"]["id"], [x["id"] for x in pl["incrementals"]], [x["id"] for x in pl["logs"]]) == (1, 1, [4], [3, 5, 6])
    assert pl["exact"] and pl["restored_to"] == T + timedelta(hours=25, minutes=30)
    early = C.plan(RUNS, T + timedelta(minutes=30), "database", PG)
    assert [x["id"] for x in early["logs"]] == [2] and not early["incrementals"]
    exact = C.plan(RUNS, T + timedelta(hours=24), "database", PG)                                  # exactly the incremental: no log needed
    assert [x["id"] for x in exact["incrementals"]] == [4] and exact["logs"] == [] and exact["exact"]
    # the time box of the console has whole seconds: a moment under a second outside a range means its edge
    frac = [dict(x, covers_to=x["covers_to"] + timedelta(milliseconds=883), finished_at=x["finished_at"] + timedelta(milliseconds=883)) for x in RUNS]
    assert C.plan(frac, T, "database", PG)["restored_to"] == T + timedelta(milliseconds=883)                       # floor of the first backup
    assert C.plan(frac, T + timedelta(hours=26, seconds=1), "database", PG)["restored_to"] == T + timedelta(hours=26, milliseconds=883)
    with pytest.raises(C.PlanError):
        C.plan(frac, T + timedelta(hours=26, seconds=2), "database", PG)
    with pytest.raises(C.PlanError, match="covers up to 2026-11-02T02:00"):
        C.plan(RUNS, T + timedelta(hours=40), "database", PG)                                      # between the chains: not covered
    with pytest.raises(C.PlanError, match="oldest backup"):
        C.plan(RUNS, T - timedelta(hours=1), "database", PG)
    with pytest.raises(C.PlanError, match="no successful backup"):
        C.plan([], T, "database", PG)
    # a hole in the logs (log 3 deleted): only up to log 2 is restorable to the second
    hole = [x for x in RUNS if x["id"] != 3]
    assert C.windows(hole)[0]["to"] == T + timedelta(hours=24) and C.windows(hole)[0]["any_second"]
    with pytest.raises(C.PlanError):
        C.plan(hole, T + timedelta(hours=25, minutes=30), "database", PG)
    # no log backups at all: the newest backup before the moment, and the plan says it is not exact
    nolog = [x for x in RUNS if x["backup_type"] != "log"]
    pl = C.plan(nolog, T + timedelta(hours=30), "app", {})
    assert not pl["exact"] and pl["restored_to"] == T + timedelta(hours=24) and [x["id"] for x in pl["incrementals"]] == [4] and not pl["any_second"]
    # a chain whose full backup is gone cannot be restored
    broken = [x for x in RUNS if x["id"] != 1]
    assert [x["chain_id"] for x in C.windows(broken)] == [7]


def test_retention_by_chains():
    now = T + timedelta(days=30)
    assert C.retention(RUNS, None, None, now) == []
    assert C.retention(RUNS, 1, None, now) == [1, 2, 3, 4, 5, 6]            # the whole old chain, never half of it
    assert C.retention(RUNS, 2, None, now) == []                            # 1 point in the newest chain: the old chain is still counted
    assert C.retention(RUNS, None, 3, T + timedelta(days=8)) == [1, 2, 3, 4, 5, 6]
    assert C.retention(RUNS, None, 3, T + timedelta(days=3)) == []          # chain 1 can still restore to day 1 + 2 h
    assert C.retention(RUNS[:6], 1, 1, now) == []                           # the newest chain always stays
    broken = [x for x in RUNS if x["id"] != 1]
    assert C.retention(broken, 5, None, now) == [2, 3, 4, 5, 6]             # leftovers of a chain without its full backup
    assert C.ratio(25, 100) == 75.0 and C.ratio(None, 100) is None and C.ratio(120, 100) == 0.0


def test_restore_target_checks():
    from backup import restore_run as RR
    ok = RR.check_target({"dir": "/var/restore/orders", "port": 5544}, False, {"engine": "postgresql", "port": 5432}, "database")
    assert ok == {"dir": "/var/restore/orders", "start": True, "port": 5544}
    assert RR.check_target({"dir": "D:\\restore\\site"}, True, {"paths": ["C:\\inetpub\\wwwroot"]}, "app") == {"dir": "D:\\restore\\site", "start": True}
    assert RR.check_target({"dir": "/r/pg"}, False, {"engine": "postgresql"}, "database")["port"] == 5433     # the default beside 5432
    for target, os_win, src, kind, word in (
            ({"dir": "restore"}, False, {}, "app", "absolute"),
            ({"dir": "D:\\restore"}, False, {}, "app", "operating system"),
            ({"dir": "/var/restore"}, True, {}, "app", "operating system"),
            ({"dir": "/var/www/site/old"}, False, {"paths": ["/var/www/site"]}, "app", "original"),
            ({"dir": "/var/www"}, False, {"paths": ["/var/www/site"]}, "app", "original"),
            ({"dir": "/r/pg", "port": 5432}, False, {"engine": "postgresql", "port": 5432}, "database", "original"),
            ({"dir": "/r/pg", "port": 80}, False, {"engine": "postgresql"}, "database", "1024"),
            ({"dir": "/r/pg", "os_user": "a b"}, False, {"engine": "postgresql"}, "database", "OS user")):
        with pytest.raises(ValueError, match=word):
            RR.check_target(target, os_win, src, kind)


@pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_loop_queues_log_backups_and_raises_log_gap(monkeypatch):
    P = "it-ch-"

    async def go():
        from sqlalchemy import delete, select
        from backup import restore_run as RR
        from backup import service as SV
        from db.db import create_db_and_tables, get_async_session
        from models.backup_model import BackupDestinations, BackupPolicies, BackupRuns
        from models.security_alert_model import SecurityAlerts
        await create_db_and_tables()

        async def clean():
            async with get_async_session() as db:
                await db.execute(delete(BackupRuns).where(BackupRuns.policy_name.like(P + "%")))
                await db.execute(delete(BackupPolicies).where(BackupPolicies.name.like(P + "%")))
                await db.execute(delete(BackupDestinations).where(BackupDestinations.name.like(P + "%")))
                await db.execute(delete(SecurityAlerts).where(SecurityAlerts.rule_id == "BACKUP-LOG-GAP", SecurityAlerts.agent_name == P + "agent"))
                await db.commit()
        await clean()
        started = []

        async def no_drive(rid):
            started.append(rid)

        async def no_tick():
            return None
        monkeypatch.setattr(SV, "drive", no_drive)
        monkeypatch.setattr(RR, "tick", no_tick)
        monkeypatch.setattr(SV, "max_concurrent", lambda: 1)
        now = datetime.now(timezone.utc)
        try:
            async with get_async_session() as db:
                d = BackupDestinations(name=P + "d", provider="s3compat", bucket="b")
                db.add(d)
                await db.flush()
                p = BackupPolicies(name=P + "pg", kind="database", agent_name=P + "agent", destination_id=d.id, enabled=True, source=PG,
                                   schedule={"mode": "manual"}, options={"mode": "incremental", "pitr": True, "log_every_minutes": 5},
                                   verified_at=now)
                q = BackupPolicies(name=P + "nopitr", kind="database", agent_name=P + "agent", destination_id=d.id, enabled=True, source=PG,
                                   schedule={"mode": "manual"}, options={"mode": "incremental"}, verified_at=now)
                db.add_all([p, q])
                await db.flush()
                pid = p.id
                await db.commit()
            await SV.tick(now)                                                          # no full backup yet: nothing queued
            async with get_async_session() as db:
                assert (await db.execute(select(BackupRuns).where(BackupRuns.policy_id == pid))).scalars().all() == []
                full = BackupRuns(policy_id=pid, policy_name=P + "pg", kind="database", agent_name=P + "agent", destination_id=1, state="done",
                                  backup_type="full", requested_type="full", finished_at=now - timedelta(hours=2), covers_to=now - timedelta(hours=2),
                                  objects=[], steps=[])
                db.add(full)
                await db.flush()
                full.chain_id = full.id
                # a long dump of another policy is running on the same agent and uses the only slot
                db.add(BackupRuns(policy_id=pid + 1, policy_name=P + "nopitr", kind="database", agent_name=P + "agent", destination_id=1, state="dumping",
                                  backup_type="full", requested_type="full", steps=[]))
                await db.commit()
            await SV.tick(now + timedelta(minutes=6))
            await asyncio.sleep(0.05)
            async with get_async_session() as db:
                rows = (await db.execute(select(BackupRuns).where(BackupRuns.policy_id == pid).order_by(BackupRuns.id))).scalars().all()
                log = rows[-1]
                assert len(rows) == 2 and log.requested_type == "log" and log.trigger == "log" and log.chain_id == rows[0].id and log.parent_run_id == rows[0].id
                assert log.id in started                                               # started although the slot is taken: logs do not wait for dumps
                pol = await db.get(BackupPolicies, pid)
                assert pol.next_log_at == now + timedelta(minutes=11) and pol.last_run_state is None
                # the newest restorable moment is 2 h old with logs due every 5 min: the gap alert
                al = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == "BACKUP-LOG-GAP", SecurityAlerts.agent_name == P + "agent"))).scalars().all()
                assert len(al) == 1 and "every 5 min" in al[0].detail
            await SV.tick(now + timedelta(minutes=12))                                  # the first log backup is still queued: no second one
            async with get_async_session() as db:
                assert len((await db.execute(select(BackupRuns).where(BackupRuns.policy_id == pid))).scalars().all()) == 2
        finally:
            await clean()
    asyncio.run(go())


def test_agent_version_gate():
    from backup import service as SV
    assert SV.agent_too_old("9.5.2") and SV.agent_too_old("9.3.0") and SV.agent_too_old("8.8")
    assert not SV.agent_too_old("9.6.0") and not SV.agent_too_old("9.6.1") and not SV.agent_too_old("10.0.0")
    assert not SV.agent_too_old(None) and not SV.agent_too_old("") and not SV.agent_too_old("dev")


@pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_old_agent_full_dump_is_recorded_as_full_and_gets_no_log_runs():
    """An agent before 9.6.0 ignores backup_type: what it uploads is a full backup and must be recorded as one; log
    backups are not queued for it at all."""
    P = "it-old-"

    async def go():
        from sqlalchemy import delete
        from backup import service as SV
        from db.db import create_db_and_tables, get_async_session
        from models.agent_model import Agents
        from models.backup_model import BackupDestinations, BackupPolicies, BackupRuns
        await create_db_and_tables()

        async def clean():
            async with get_async_session() as db:
                await db.execute(delete(BackupRuns).where(BackupRuns.policy_name.like(P + "%")))
                await db.execute(delete(BackupPolicies).where(BackupPolicies.name.like(P + "%")))
                await db.execute(delete(BackupDestinations).where(BackupDestinations.name.like(P + "%")))
                await db.execute(delete(Agents).where(Agents.agent_name == P + "agent"))
                await db.commit()
        await clean()
        try:
            async with get_async_session() as db:
                db.add(Agents(agent_name=P + "agent", os="Linux", is_active=True, agent_version="9.5.2"))
                d = BackupDestinations(name=P + "d", provider="s3compat", bucket="b")
                db.add(d)
                await db.flush()
                p = BackupPolicies(name=P + "pg", kind="database", agent_name=P + "agent", destination_id=d.id, enabled=True, source=PG,
                                   schedule={"mode": "manual"}, options={"mode": "incremental", "pitr": True})
                db.add(p)
                await db.flush()
                full = BackupRuns(policy_id=p.id, policy_name=p.name, kind="database", agent_name=p.agent_name, destination_id=d.id, state="done",
                                  backup_type="full", requested_type="full", finished_at=datetime.now(timezone.utc), objects=[], steps=[])
                db.add(full)
                await db.flush()
                full.chain_id = full.id
                await db.commit()
                with pytest.raises(ValueError, match="9.6.0 or newer"):
                    await SV.create_run(db, p, "log", backup_type="log")
                r = await SV.create_run(db, p, "manual")
                assert r.requested_type == "incremental" and r.chain_id == full.id
                await SV._apply_artifact(db, r, {"name": "pg_basebackup.tar.gz", "size": 10, "sha256": "x"})      # a 9.5 agent's answer
                assert r.backup_type == "full" and r.chain_id == r.id and r.parent_run_id is None
                assert "older than 9.6.0" in r.steps[-1]["detail"]
        finally:
            await clean()
    asyncio.run(go())
