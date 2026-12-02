"""v9.5.3 indexes: the performance indexes are declared once and join the model indexes; a missing
index is built CONCURRENTLY, an equivalent index under another name is not built twice, an index an
interrupted build left INVALID is dropped and built again, one builder per database; the Database
page API reports the state and builds on demand (RBAC: read to look, write to build).

    cd src && WAF_IT_DB=1 python -m pytest tests/test_db_indexes953.py -q
"""
import asyncio
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DB = os.getenv("WAF_IT_DB") == "1"


def test_perf_indexes_are_declared_on_real_columns():
    import db.db  # noqa: F401  registers models + performance indexes
    from db import indexes as IX
    from db.base import Base
    names = [p.name for p in IX.PERF_INDEXES]
    assert len(names) == len(set(names)), "duplicate index name"
    model_names = {ix.name for t in Base.metadata.sorted_tables for ix in t.indexes}
    for p in IX.PERF_INDEXES:
        assert len(p.name) <= 63, p.name
        t = Base.metadata.tables[p.table]
        for c in p.columns:
            assert c.partition(" ")[0] in t.c, f"{p.name}: {p.table}.{c}"
        assert p.name in model_names, f"{p.name} not attached to {p.table}"
        attached = [ix for ix in t.indexes if ix.name == p.name][0]
        assert [c.name for c in attached.columns] == [c.partition(" ")[0] for c in p.columns], p.name
        assert p.why
    # the composite indexes Timescale used to build only with TIMESCALE_ENABLED=true are declared too
    assert {"ix_auth_events_agent_ts", "uq_security_alerts_dedupe"} <= model_names
    assert IX.register() == 0                                   # idempotent
    d = IX.declared()
    assert [x["name"] for x in d[:3]] == names[:3]              # performance indexes first, in order
    # the time column of every event / monitoring table now leads an index
    from db import timescale as ts
    for table, col in {**ts.EVENT_TABLES, **ts.METRIC_TABLES}.items():
        t = Base.metadata.tables.get(table)
        if t is None:
            continue
        lead = {list(ix.columns)[0].name for ix in t.indexes}
        assert col in lead, f"{table}: no index starts with {col}"


def test_register_refuses_a_name_a_model_uses_for_other_columns():
    from sqlalchemy import Column, Index, Integer, MetaData, String, Table
    from db import indexes as IX
    md = MetaData()
    t = Table("auth_events", md, Column("id", Integer, primary_key=True), Column("agent_name", String), Column("timestamp", Integer))
    Index("ix_auth_events_ts", t.c.agent_name)
    with pytest.raises(ValueError, match="ix_auth_events_ts"):
        IX.register(md)


def test_equivalence_key_and_statements():
    from db import indexes as IX
    live = 'CREATE INDEX x ON public.network_events USING btree (agent_name, "timestamp" DESC) WHERE (container_id IS NOT NULL)'
    mine = "CREATE INDEX y ON network_events (agent_name, timestamp DESC) WHERE container_id IS NOT NULL"
    assert IX._key(live) == IX._key(mine)
    assert IX._key('CREATE INDEX t ON public.k8s_events USING btree (ts)') == IX._key("CREATE INDEX ix_k8s_events_ts ON k8s_events (ts DESC)")
    assert IX._key("CREATE INDEX a ON t (a, b)") != IX._key("CREATE INDEX a ON t (b, a)")
    assert IX._key("CREATE INDEX a ON t USING gin (a)") != IX._key("CREATE INDEX a ON t (a)")
    item = {"sql": "CREATE INDEX ix_a ON t (a, ts DESC) WHERE a IS NOT NULL"}
    assert IX.create_sql(item, False) == ("CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_a ON t (a, ts DESC) WHERE a IS NOT NULL", "concurrently")
    assert IX.create_sql(item, True) == ("CREATE INDEX IF NOT EXISTS ix_a ON t (a, ts DESC) WITH (timescaledb.transaction_per_chunk) "
                                         "WHERE a IS NOT NULL", "per_chunk")
    u = {"sql": "CREATE UNIQUE INDEX uq ON t (a)"}
    assert IX.create_sql(u, False)[0] == "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS uq ON t (a)"


def test_auto_build_follows_auto_create_tables(monkeypatch):
    from core.settings import settings
    from db import indexes as IX
    monkeypatch.setattr(settings, "db_auto_indexes", None)
    monkeypatch.setattr(settings, "auto_create_tables", False)
    assert IX.auto_enabled() is False
    monkeypatch.setattr(settings, "db_auto_indexes", True)
    assert IX.auto_enabled() is True
    monkeypatch.setattr(settings, "db_auto_indexes", None)
    monkeypatch.setattr(settings, "auto_create_tables", True)
    assert IX.auto_enabled() is True
    assert IX._mem(type("S", (), {"db_index_build_mem": "1GB"})) == "1GB"
    assert IX._mem(type("S", (), {"db_index_build_mem": "1GB'; DROP TABLE x; --"})) == "256MB"


def test_rbac_database_module():
    from auth import rbac
    assert "database" in rbac.MODULE_IDS
    roles = {r["key"]: r["permissions"] for r in rbac.BUILTIN_ROLES}
    assert roles["super_admin"]["database"] == "write" and roles["org_admin"]["database"] == "write"
    assert roles["analyst"]["database"] == "read" and roles["operator"]["database"] == "read"
    assert roles["read_only"]["database"] == "none" and roles["auditor"]["database"] == "read"
    assert rbac.module_for("/admin/database")[1] == "database" if hasattr(rbac, "module_for") else True


def _tok(role="super_admin"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": f"{role}@idx953.test", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key,
                                                     algorithm=settings.jwt_algorithm)}


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_builder_missing_twin_invalid_lock_and_api():
    import httpx
    from sqlalchemy import text

    async def go():
        from main import app
        from db.db import async_engine, create_db_and_tables
        from db import indexes as IX
        from db.locks import advisory_lock
        await create_db_and_tables()

        async def sql(*stmts):
            async with async_engine.connect() as c:
                c = await c.execution_options(isolation_level="AUTOCOMMIT")
                out = None
                for s in stmts:
                    out = await c.execute(text(s))
                return out

        async def states(*names):
            async with async_engine.connect() as c:
                p = {i["name"]: i for i in await c.run_sync(IX.plan)}
            return [p[n]["state"] for n in names], p

        await sql("DELETE FROM waf_node_metrics WHERE gateway_id = 953953",
                  "INSERT INTO waf_node_metrics (ts, gateway_id) SELECT now() - g * interval '1 minute', 953953 "
                  "FROM generate_series(1, 50) g",
                  "DROP INDEX IF EXISTS ix_k8s_metrics_ts", "DROP INDEX IF EXISTS ix_waf_node_metrics_ts",
                  "DROP INDEX IF EXISTS ix_k8s_events_ts", "DROP INDEX IF EXISTS idx953_twin",
                  "CREATE INDEX idx953_twin ON k8s_events (ts)",
                  "DELETE FROM db_index_builds WHERE index_name IN ('ix_k8s_metrics_ts', 'ix_waf_node_metrics_ts', 'ix_k8s_events_ts')")
        # an interrupted build: a UNIQUE build over duplicate gateway ids fails and leaves an INVALID index of that name
        try:
            await sql("CREATE UNIQUE INDEX CONCURRENTLY ix_waf_node_metrics_ts ON waf_node_metrics (gateway_id)")
            raise AssertionError("the unique build should have failed")
        except Exception as e:                                # noqa: BLE001
            assert "could not create unique index" in str(e) or "duplicate" in str(e).lower(), e
        st, plan = await states("ix_k8s_metrics_ts", "ix_waf_node_metrics_ts", "ix_k8s_events_ts")
        assert st == ["missing", "invalid", "covered"], st
        assert plan["ix_k8s_events_ts"]["covered_by"] == "idx953_twin"
        assert plan["ix_k8s_metrics_ts"]["perf"] and plan["ix_k8s_metrics_ts"]["why"]

        # one builder per database
        async with advisory_lock(IX.LOCK_KEY) as got:
            assert got
            res = await IX.build_missing("test", ["ix_k8s_metrics_ts"])
            assert res["locked"] is True and not res["built"]

        res = await IX.build_missing("test", ["ix_k8s_metrics_ts", "ix_waf_node_metrics_ts", "ix_k8s_events_ts"])
        assert sorted(res["built"]) == ["ix_k8s_metrics_ts", "ix_waf_node_metrics_ts"] and not res["failed"], res
        st, plan = await states("ix_k8s_metrics_ts", "ix_waf_node_metrics_ts", "ix_k8s_events_ts")
        assert st == ["ready", "ready", "covered"], st
        d = (await sql("SELECT pg_get_indexdef('ix_waf_node_metrics_ts'::regclass)")).scalar()
        assert "UNIQUE" not in d and "(ts DESC)" in d, d                 # the invalid one was replaced, not kept
        rows = (await sql("SELECT index_name, state, method, started_by, seconds FROM db_index_builds "
                          "WHERE index_name IN ('ix_k8s_metrics_ts', 'ix_waf_node_metrics_ts') ORDER BY index_name")).all()
        assert [(r[0], r[1], r[2], r[3]) for r in rows] == [("ix_k8s_metrics_ts", "done", "concurrently", "test"),
                                                            ("ix_waf_node_metrics_ts", "done", "concurrently", "test")], rows
        assert IX.builder_state()["running"] is False

        # the API
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            r = await c.get("/admin/database", headers=_tok())
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            by = {i["name"]: i for i in d["indexes"]}
            assert by["ix_k8s_metrics_ts"]["state"] == "ready" and by["ix_k8s_metrics_ts"]["last_build"]["state"] == "done"
            assert by["ix_k8s_events_ts"]["state"] == "covered" and by["ix_k8s_events_ts"]["covered_by"] == "idx953_twin"
            assert by["ix_k8s_metrics_ts"]["why"] and by["ix_k8s_metrics_ts"]["performance"] is True
            assert d["summary"]["total"] == len(d["indexes"]) and d["can_build"] is True
            assert d["facts"]["postgres_version"] and d["facts"]["database_bytes"] > 0
            assert d["tables"] and {"table", "rows", "bytes", "seq_scan", "idx_scan"} <= set(d["tables"][0])
            assert "available" in d["slow_queries"]
            assert (await c.get("/admin/database", headers=_tok("analyst"))).json()["data"]["can_build"] is False
            assert (await c.get("/admin/database", headers=_tok("view_only"))).status_code == 403
            assert (await c.post("/admin/database/indexes/build", headers=_tok("analyst"), json={})).status_code == 403

            # Build from the page: nothing to do for a ready index; a dropped one is built in the background
            r = await c.post("/admin/database/indexes/build", headers=_tok(), json={"names": ["ix_k8s_metrics_ts"]})
            assert r.status_code == 200 and r.json()["data"]["started"] is False, r.text
            await sql("DROP INDEX IF EXISTS ix_k8s_metrics_ts")
            r = await c.post("/admin/database/indexes/build", headers=_tok(), json={"names": ["ix_k8s_metrics_ts"]})
            assert r.json()["data"] == {"started": True, "count": 1, "reason": None}, r.text
            await asyncio.wait_for(IX._task, 60)
            st, _ = await states("ix_k8s_metrics_ts")
            assert st == ["ready"]
            last = (await sql("SELECT started_by, state FROM db_index_builds WHERE index_name = 'ix_k8s_metrics_ts' "
                              "ORDER BY started_at DESC LIMIT 1")).first()
            assert tuple(last) == ("super_admin@idx953.test", "done")
            audit = (await sql("SELECT action, outcome FROM audit_logs WHERE action = 'database.indexes.build' "
                               "ORDER BY id DESC LIMIT 1")).first()
            assert tuple(audit) == ("database.indexes.build", "success")
        finally:
            await c.aclose()
            await sql("DROP INDEX IF EXISTS idx953_twin", "DELETE FROM waf_node_metrics WHERE gateway_id = 953953")
            await IX.build_missing("test", ["ix_k8s_events_ts"])
    asyncio.run(go())
