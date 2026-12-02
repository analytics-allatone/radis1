"""v9.5 WAF autoscaling warm pool, end to end against PostgreSQL and the fake Oracle Cloud (no real OCI call):

    cd src && WAF_IT_DB=1 python -m pytest tests/test_waf_autoscale_pool_it.py -q

* warm_pool=1: the evaluation builds one standby node (pool "building", not counted as a node, does not block
  decisions) → VM → registered OFFLINE in both backend sets while it installs → serves → switched online →
  parks: isOffline=true + isDrain=false, SOFTSTOP, STOPPED → state "standby", gateway.standby (no WAF-GATEWAY-DOWN)
* high CPU → scale-out wakes the standby node (START, no new VM) → gateway reports again → serves → online →
  action succeeded; the pool is refilled afterwards (a new building node)
* scale-in with the pool short → the autoscaler node goes back to the pool (offline + stop), not terminated
"""
import asyncio
import os
import sys
from datetime import timedelta

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_waf_autoscale_it import IT, POLICY, Env, _code, _run  # noqa: E402

POOL_POLICY = {**POLICY, "warm_pool": 1}


async def _drive(env, jid, ticks=12):
    for _ in range(ticks):
        await env.pv_tick([jid])
    return await env.job(jid)


async def _set_eval_due(gid):
    from waf_engine import autoscale as AS
    AS._state["last_eval"] = None


@IT
def test_warm_pool_build_park_wake_and_return():
    from db.db import create_db_and_tables
    env = Env()
    st = env.st

    async def phase1():
        await create_db_and_tables()
        from sqlalchemy import select
        from db.db import get_async_session
        from models.cloud_model import WafCloudNodes
        async with env.client() as c:
            await env.setup(c)
            gid = st["gid"]
            r = await c.put(f"/api/v1/waf/autoscale/groups/{gid}/policy", headers=env.H, json={**POOL_POLICY, "warm_pool": 11})
            assert r.status_code == 400 and "warm pool" in r.json()["detail"]
            r = await c.put(f"/api/v1/waf/autoscale/groups/{gid}/policy", headers=env.H, json=POOL_POLICY)
            assert r.status_code == 200 and r.json()["data"]["policy"]["warm_pool"] == 1, r.text
            # calm load: no scale decision, but the pool is short → one standby node is built
            await env.metrics([f"it-{env.tag}-m1", f"it-{env.tag}-01"], 4, cpu=40.0)
            res = (await env.as_tick(gid, do_eval=True))["evaluated"][0]
            assert res["action"] is None and res["pool"].startswith("building standby node"), res
            async with get_async_session() as db:
                pj = (await db.execute(select(WafCloudNodes).where(WafCloudNodes.group_id == gid, WafCloudNodes.pool == "building"))).scalars().all()
            assert len(pj) == 1 and pj[0].autoscale
            st["p"] = pj[0].id
            # a second evaluation does not build another one, and the pool node blocks nothing
            res = (await env.as_tick(gid, do_eval=True))["evaluated"][0]
            assert res.get("pool") is None and res["blocked"] is None
            r = await c.get(f"/api/v1/waf/autoscale/groups/{gid}", headers=env.H)
            d = r.json()["data"]
            assert d["counts"]["nodes"] == 2 and d["pool"]["building"] == 1
            # VM → running → offline pre-registration while installing
            j = await _drive(env, st["p"], 6)
            assert j.step == "gateway", (j.step, j.error, j.steps[-3:])
            for _ in range(5):
                await env.pv_tick([st["p"]])
            posts = env.fake.requests("POST", r"/backends$")
            assert posts and all(x["body"]["isOffline"] is True and x["body"]["ipAddress"] == j.private_ip for x in posts), posts
            launch = env.fake.requests("POST", r"/instances$")[-1]["body"]
            r = await c.post("/api/v1/waf-cloud/bootstrap", json={"code": _code(launch)})
            st["tokens"][j.gateway_name] = r.json()["data"]["token"]
            st["pname"], st["pip"], st["piid"] = j.gateway_name, j.private_ip, j.instance_ocid
            await env.status(c, j.gateway_name, cpu=10, serving=True)
            # serves → online → done → park (offline + undrain, SOFTSTOP) → STOPPED → standby
            j = await _drive(env, st["p"], 20)
            assert j.state == "standby" and j.pool == "standby" and j.step == "standby", (j.state, j.step, j.error, j.steps[-4:])
            assert env.fake.calls.get("action:SOFTSTOP") == 1 and env.fake.instances[j.instance_ocid]["lifecycleState"] == "STOPPED"
            for s_ in ("http", "https"):
                b = next(b for b in env.fake.nlbs[st["nlb"]]["backendSets"][s_]["backends"] if b["ipAddress"] == st["pip"])
                assert b.get("isOffline") is True and b.get("isDrain") is False, b
            msgs = " | ".join(s["message"] for s in j.steps)
            assert "parking it in the warm pool" in msgs and "stopped standby node" in msgs
            from models.waf_model import WafGateways
            async with get_async_session() as db:
                g = (await db.execute(select(WafGateways).where(WafGateways.name == st["pname"]))).scalars().first()
                assert g.standby is True
            r = await c.get(f"/api/v1/waf/autoscale/groups/{gid}", headers=env.H)
            d = r.json()["data"]
            assert d["pool"]["standby"] == 1 and d["counts"]["nodes"] == 2
            assert next(n for n in d["nodes"] if n["name"] == st["pname"])["role"] == "warm pool (stopped standby)"
            # the standby node never raises WAF-GATEWAY-DOWN
            from detections.waf_gateway_checks import check_waf_gateways
            raised = []

            async def ra(db, rule, r, agent, entity, detail, **kw):
                raised.append((rule, entity))
                return True
            async with get_async_session() as db:
                g = (await db.execute(select(WafGateways).where(WafGateways.name == st["pname"]))).scalars().first()
                g.last_seen = g.last_seen - timedelta(hours=2)
                await db.commit()
                await check_waf_gateways(db, {"WAF-GATEWAY-DOWN": {"enabled": True, "params": {"minutes": 3}}}, ra)
            assert not any(e == st["pname"] for _, e in raised), raised

    async def phase2():     # scale-out: the standby node is started, no new VM
        async with env.client() as c:
            gid = st["gid"]
            launches = len(env.fake.requests("POST", r"/instances$"))
            from sqlalchemy import delete
            from db.db import get_async_session
            from models.waf_gateway_model import WafNodeMetrics
            async with get_async_session() as db:          # phase 1's calm samples would average the burst down
                await db.execute(delete(WafNodeMetrics))
                await db.commit()
            await env.metrics([f"it-{env.tag}-m1", f"it-{env.tag}-01"], 4, cpu=95.0)
            await env.status(c, f"it-{env.tag}-m1", cpu=95)
            await env.status(c, f"it-{env.tag}-01", cpu=94)
            res = (await env.as_tick(gid, do_eval=True))["evaluated"][0]
            assert res["action"] == "out" and res["started"], res
            st["a1"] = res["started"]
            await env.as_tick(gid, do_eval=False)
            a = await env.action(st["a1"])
            assert a.step == "provision" and a.job_ids == [st["p"]] and "warm-pool node(s)" in a.steps[-1]["message"], a.steps[-2:]
            j = await _drive(env, st["p"], 4)
            assert env.fake.calls.get("action:START") == 1 and j.step == "wake", (j.step, j.error, j.steps[-3:])
            assert "waiting for the gateway to report after the start" in j.steps[-1]["message"], j.steps[-2:]
            await env.status(c, st["pname"], cpu=20, serving=True)
            j = await _drive(env, st["p"], 10)
            assert j.state == "done" and j.pool is None, (j.state, j.step, j.error, j.steps[-3:])
            assert len(env.fake.requests("POST", r"/instances$")) == launches          # no new VM
            for s_ in ("http", "https"):
                b = next(b for b in env.fake.nlbs[st["nlb"]]["backendSets"][s_]["backends"] if b["ipAddress"] == st["pip"])
                assert b.get("isOffline") is False and b.get("isDrain") is False, b
            await env.as_tick(gid, do_eval=False)
            a = await env.action(st["a1"])
            assert a.state == "succeeded", a.steps[-3:]
            r = await c.get(f"/api/v1/waf/autoscale/groups/{gid}", headers=env.H)
            d = r.json()["data"]
            assert d["counts"]["nodes"] == 3 and next(n for n in d["nodes"] if n["name"] == st["pname"])["role"] == "auto-created (autoscaler)"

    async def phase3():     # scale-in with the pool short → back to the pool (stopped), not terminated
        from sqlalchemy import select, update
        from db.db import get_async_session
        from models.cloud_model import WafCloudNodes
        from models.waf_autoscale_model import WafScalingActions, WafScalingPolicies
        async with env.client() as c:
            gid = st["gid"]
            async with get_async_session() as db:      # past the cooldown, and stop the refill for this phase
                await db.execute(update(WafScalingActions).where(WafScalingActions.group_id == gid)
                                 .values(created_at=WafScalingActions.created_at - timedelta(hours=3),
                                         finished_at=WafScalingActions.finished_at - timedelta(hours=3)))
                await db.commit()
            for n in (f"it-{env.tag}-m1", f"it-{env.tag}-01", st["pname"]):
                await env.status(c, n, cpu=4, conns=1)
            r = await c.post(f"/api/v1/waf/autoscale/groups/{gid}/scale-in", headers=env.H, json={"confirm": True})
            assert r.status_code in (200, 201), r.text
            aid = r.json()["data"]["id"]
            terminated = len(env.fake.requests("DELETE", r"/instances/"))
            for _ in range(10):
                await env.as_tick(gid, do_eval=False)
                a = await env.action(aid)
                if a.step == "remove":
                    break
            assert a.step == "remove", (a.step, a.steps[-3:])
            await env.as_tick(gid, do_eval=False)
            j = await env.job(st["p"])
            assert j.step == "park" and j.pool == "parking", (j.step, j.pool)
            j = await _drive(env, st["p"], 12)
            assert j.state == "standby", (j.state, j.step, j.error, j.steps[-3:])
            await env.as_tick(gid, do_eval=False)
            a = await env.action(aid)
            assert a.state == "succeeded" and "warm pool" in a.steps[-1]["message"], a.steps[-2:]
            assert len(env.fake.requests("DELETE", r"/instances/")) == terminated     # not terminated
            assert env.fake.calls.get("action:SOFTSTOP") == 2
            async with get_async_session() as db:
                n = (await db.execute(select(WafCloudNodes).where(WafCloudNodes.group_id == gid, WafCloudNodes.pool.isnot(None)))).scalars().all()
                assert [(x.pool, x.state) for x in n] == [("standby", "standby")]
                assert (await db.execute(select(WafScalingPolicies.warm_pool).where(WafScalingPolicies.group_id == gid))).scalar() == 1

    _run(env, phase1, phase2, phase3)
