"""v9.6.2 APM code-level profiling on the server: the flame-graph maths, the always-on pull and the
on-demand session life cycle against a scripted agent, the API, and - with GLX_PROFILE_LIVE=1 and
py-spy on this machine - an end-to-end run through the REAL agent code profiling a real program.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_apm_profiling962.py -q
    cd src && WAF_IT_DB=1 GLX_PROFILE_LIVE=1 python -m pytest tests/test_apm_profiling962.py -q
"""
import asyncio
import json
import os
import shutil
import subprocess
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DB = os.getenv("WAF_IT_DB") == "1"
LIVE = os.getenv("GLX_PROFILE_LIVE") == "1" and shutil.which("py-spy") is not None
AGENT_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "agent")


# ── pure ─────────────────────────────────────────────────────────────────────
def test_merge_weights_samples_by_interval():
    from apm import profiling as P
    a = {"stacks": {"main;work": 10, "main;idle": 5}, "samples": 15, "interval_ms": 20.0, "seconds": 3.0, "tool": "py-spy"}
    b = {"stacks": {"main;work": 4}, "samples": 4, "interval_ms": 1000.0, "seconds": 4.0, "tool": "thread dumps", "truncated": True}
    st, tot = P.merge([a, b])
    assert st == {"main;work": 10 * 20 + 4 * 1000, "main;idle": 100}
    assert tot == {"samples": 19, "ms": 4300.0, "slices": 2, "seconds": 7.0, "tools": {"py-spy": 1, "thread dumps": 1}, "truncated": True}
    assert P.merge([]) == ({}, {"samples": 0, "ms": 0.0, "slices": 0, "seconds": 0.0, "tools": {}, "truncated": False})


def test_tree_top_functions_and_folding():
    from apm import profiling as P
    st = {"main;checkout;price": 600.0, "main;checkout;hash;update": 300.0, "main;checkout": 50.0, "main;wait": 50.0}
    t = P.tree(st)
    assert t["name"] == "all" and t["value"] == 1000.0 and [c["name"] for c in t["children"]] == ["main"]
    co = t["children"][0]["children"][0]
    assert co["name"] == "checkout" and co["value"] == 950.0 and co["self"] == 50.0
    assert [c["name"] for c in co["children"]] == ["price", "hash"]                       # heaviest first
    top = P.top_functions(st)
    assert top[0] == {"name": "price", "self_ms": 600.0, "total_ms": 600.0, "self_pct": 60.0, "total_pct": 60.0}
    by = {r["name"]: r for r in top}
    assert by["main"]["self_ms"] == 0.0 and by["main"]["total_pct"] == 100.0 and by["checkout"]["total_ms"] == 950.0
    rec = P.top_functions({"f;f;f": 10.0})                                               # recursion counts once
    assert rec == [{"name": "f", "self_ms": 10.0, "total_ms": 10.0, "self_pct": 100.0, "total_pct": 100.0}]
    # folding keeps the total and the heavy path
    big = {f"root;heavy;leaf{i}": 1000.0 for i in range(5)}
    big.update({f"root;light{i};x": 1.0 for i in range(400)})
    t = P.tree(big, max_nodes=20)

    def count(n):
        return 1 + sum(count(c) for c in n["children"])
    assert t["value"] == 5400.0 and count(t) <= 25
    root = t["children"][0]
    assert root["children"][0]["name"] == "heavy" and len(root["children"][0]["children"]) == 5
    assert root["children"][-1]["name"] == P.OTHER and root["children"][-1]["value"] == 400.0


def test_timeline_and_agent_version():
    from apm import profiling as P
    t0 = datetime(2026, 11, 13, 10, 0, tzinfo=timezone.utc)
    sl = [{"start": t0 + timedelta(minutes=i), "end": t0 + timedelta(minutes=i, seconds=10), "seconds": 10.0, "samples": 100,
           "interval_ms": 10.0, "stacks": {"a": 100 * (i + 1)}} for i in range(3)]
    tl = P.timeline(sl)
    assert [r["ms"] for r in tl] == [1000.0, 2000.0, 3000.0] and tl[0]["busy"] == 0.1 and tl[2]["busy"] == 0.3
    assert len(P.timeline(sl * 100, points=60)) <= 60
    assert P.agent_too_old("9.6.1") and P.agent_too_old("9.5.3") and not P.agent_too_old("9.6.2") and not P.agent_too_old("10.0.0")
    assert not P.agent_too_old(None) and not P.agent_too_old("dev")


# ── a scripted agent ─────────────────────────────────────────────────────────
class FakeAgent:
    """Answers the apm_profile_* commands the way the agent does, from a small script."""

    def __init__(self):
        self.calls = []
        self.online = True
        self.unsupported = False
        self.targets = [{"key": "java:orders.jar", "language": "java", "label": "orders.jar", "pids": [10, 11], "processes": 2, "user": "app",
                         "cpu_percent": 55.0, "rss_mb": 900.0, "cmdline": "java -jar orders.jar", "container": False,
                         "tool": {"name": "JDK Flight Recorder", "path": "/usr/bin/jcmd", "ready": True, "hint": "", "mode": "JFR"}},
                        {"key": "python:worker.py", "language": "python", "label": "worker.py", "pids": [20], "processes": 1, "user": "app",
                         "cpu_percent": 5.0, "rss_mb": 80.0, "cmdline": "python worker.py", "container": False,
                         "tool": {"name": "py-spy", "path": None, "ready": False, "hint": "pip install py-spy", "mode": ""}}]
        self.sessions = {}
        self.always = {}          # key -> {"seq", "slices": [...], "error"}

    @staticmethod
    def slice(seq, at, stacks=None, samples=100):
        return {"seq": seq, "start": at.isoformat(), "end": (at + timedelta(seconds=10)).isoformat(), "seconds": 10.0, "samples": samples,
                "interval_ms": 10.0, "tool": "JDK Flight Recorder", "language": "java", "label": "orders.jar", "pids": [10],
                "notes": [f"note {seq}"] if seq == 1 else [], "truncated": False,
                "stacks": stacks or {"Main.run;Orders.checkout;Price.rules": 70, "Main.run;Orders.checkout;Db.query": 30}}

    async def __call__(self, agent_name, command, args=None, timeout=None):
        args = args or {}
        self.calls.append((command, json.loads(json.dumps(args))))
        if not self.online:
            return None
        if self.unsupported:
            return {"result": {"success": False, "error": f"unsupported command {command!r} (category None)"}}
        if command == "apm_profile_targets":
            return {"result": {"success": True, "os": "linux", "targets": self.targets, "languages": [], "max_pids": 8}}
        if command == "apm_profile_start":
            t = next((x for x in self.targets if x["key"] == args["key"]), None)
            if t is None:
                return {"result": {"success": False, "error": "no running process matches this application"}}
            if not t["tool"]["ready"]:
                return {"result": {"success": False, "error": "py-spy is not available on this machine", "hint": t["tool"]["hint"]}}
            self.sessions[args["session_id"]] = {"state": "running", "slices": [], "seq": 0, "samples": 0}
            return {"result": {"success": True, "session_id": args["session_id"], "state": "running", "tool": t["tool"]["name"], "pids": t["pids"]}}
        if command == "apm_profile_status":
            s = self.sessions.get(args["session_id"])
            if s is None:
                return {"result": {"success": False, "state": "lost", "error": "unknown session"}}
            sl = [x for x in s["slices"] if x["seq"] > int(args.get("after") or 0)]
            return {"result": {"success": True, "state": s["state"], "progress": 100 if s["state"] == "done" else 50, "samples": s["samples"],
                               "slices": sl[:1], "last_seq": s["seq"], "more": len(sl) > 1, "tool": "JDK Flight Recorder",
                               "error": s.get("error"), "hint": s.get("hint")}}
        if command == "apm_profile_cancel":
            s = self.sessions.get(args["session_id"])
            if s:
                s["state"] = "cancelled"
            return {"result": {"success": True, "state": "cancelling"}}
        if command == "apm_profile_pull":
            out = []
            self.always = {k: v for k, v in self.always.items() if k in {t["key"] for t in args["targets"]}}
            for t in args["targets"]:
                a = self.always.setdefault(t["key"], {"seq": 0, "slices": [], "error": None})
                after = int((args.get("after") or {}).get(t["key"]) or 0)
                if after > a["seq"]:                      # as the agent: the server is ahead = this agent restarted
                    after = 0
                out.append({"key": t["key"], "slices": [x for x in a["slices"] if x["seq"] > after], "last_seq": a["seq"], "dropped": 0,
                            "error": a["error"], "hint": "start it" if a["error"] else None, "tool": "JDK Flight Recorder", "more": False})
            return {"result": {"success": True, "targets": out}}
        return {"result": {"success": False, "error": "unsupported"}}

    def add(self, sid, at, **kw):
        s = self.sessions[sid]
        s["seq"] += 1
        s["slices"].append(self.slice(s["seq"], at, **kw))
        s["samples"] += s["slices"][-1]["samples"]


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_api_always_on_and_sessions():
    import httpx

    tag = uuid.uuid4().hex[:6]
    agent = f"prof-{tag}"
    old = f"prof-old-{tag}"

    async def go():
        from main import app
        from auth.jwt_auth import create_access_token
        from db.db import create_db_and_tables, get_async_session
        from models.agent_model import Agents
        from models.apm_profile_model import ApmProfileSessions as S, ApmProfileSlices as L, ApmProfileTargets as T
        from apm import profiling as P
        from sqlalchemy import delete, select, func
        await create_db_and_tables()
        fake = FakeAgent()
        P.SEND["fn"] = fake
        P.STATS["last_pull"].clear()
        H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': f'it-{tag}@bank.in', 'role': 'super_admin'})}"}
        V = {"Authorization": f"Bearer {create_access_token({'id': 2, 'email': f'ro-{tag}@bank.in', 'role': 'analyst'})}"}
        async with get_async_session() as db:
            db.add_all([Agents(agent_name=agent, host_name="app1", os="Linux", is_active=True, agent_version="9.6.2"),
                        Agents(agent_name=old, host_name="app2", os="Linux", is_active=True, agent_version="9.6.0")])
            await db.commit()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1/apm/profiling")
        now = datetime.now(timezone.utc)
        try:
            # agents and what they can profile
            r = await c.get("/agents", headers=H)
            by = {a["agent_name"]: a for a in r.json()["data"]["agents"]}
            assert by[agent]["too_old"] is False and by[old]["too_old"] is True and by[agent]["always_on"] == 0
            assert [x["id"] for x in r.json()["data"]["languages"]] == ["java", "python", "nodejs", "php", "dotnet"]
            r = await c.get("/targets", params={"agent": agent}, headers=H)
            d = r.json()["data"]
            assert r.status_code == 200 and [t["key"] for t in d["targets"]] == ["java:orders.jar", "python:worker.py"], r.text
            assert d["targets"][0]["language_name"] == "Java" and d["targets"][1]["tool"]["ready"] is False and d["targets"][1]["tool"]["hint"]
            assert (await c.get("/targets", params={"agent": old}, headers=H)).status_code == 409
            assert (await c.get("/targets", params={"agent": "nope"}, headers=H)).status_code == 404
            fake.online = False
            assert (await c.get("/targets", params={"agent": agent}, headers=H)).status_code == 504
            fake.online = True

            # always on: admin only, validated, sent to the agent at once
            body = {"agent_name": agent, "key": "java:orders.jar", "enabled": True, "every_s": 60, "slice_s": 10}
            assert (await c.put("/always", json=body, headers=V)).status_code == 403
            assert (await c.put("/always", json={**body, "key": "cobol:x"}, headers=H)).status_code == 400
            assert (await c.put("/always", json={**body, "slice_s": 55}, headers=H)).status_code == 400
            assert (await c.put("/always", json={**body, "agent_name": old}, headers=H)).status_code == 409
            r = await c.put("/always", json=body, headers=H)
            t = r.json()["data"]
            assert r.status_code == 200 and t["status"] == "waiting" and t["enabled"] is True, r.text
            assert fake.calls[-1] == ("apm_profile_pull", {"targets": [{"key": "java:orders.jar", "hz": None, "every_s": 60, "slice_s": 10}],
                                                           "after": {"java:orders.jar": 0}})
            # the agent sampled two slices; the next pull stores them and acknowledges with `after`
            fake.always["java:orders.jar"].update(seq=2, slices=[fake.slice(1, now - timedelta(minutes=2)), fake.slice(2, now - timedelta(minutes=1))])
            async with get_async_session() as db:
                assert (await P.pull_agent(db, agent))["stored"] == 2
                assert (await P.pull_agent(db, agent))["stored"] == 0                      # nothing twice
            assert fake.calls[-1][1]["after"] == {"java:orders.jar": 2}
            r = await c.get("/always", params={"agent": agent}, headers=H)
            t = r.json()["data"]["targets"][0]
            assert t["status"] == "ok" and t["last_slice_at"] and t["tool"] == "JDK Flight Recorder"
            # the agent restarted (its numbering began again): the new slice 1 is stored, not skipped
            fake.always["java:orders.jar"].update(seq=1, slices=[fake.slice(1, now - timedelta(seconds=30))])
            async with get_async_session() as db:
                assert (await P.pull_agent(db, agent))["stored"] == 1
            # an error from the agent shows on the entry, with the hint
            fake.always["java:orders.jar"].update(slices=[], error="no running process matches this application any more")
            async with get_async_session() as db:
                await P.pull_agent(db, agent)
            t = (await c.get("/always", headers=H)).json()["data"]["targets"]
            t = next(x for x in t if x["agent_name"] == agent)
            assert t["status"] == "error" and "no running process" in t["error"] and t["hint"] == "start it"
            fake.always["java:orders.jar"]["error"] = None
            fake.online = False
            async with get_async_session() as db:
                await P.pull_agent(db, agent)
            assert next(x for x in (await c.get("/always", headers=H)).json()["data"]["targets"] if x["agent_name"] == agent)["status"] == "offline"
            fake.online = True

            # the flame graph of the always-on range
            r = await c.get("/flame", params={"agent": agent, "key": "java:orders.jar", "hours": 1}, headers=H)
            f = r.json()["data"]
            assert r.status_code == 200 and f["slices"] == 3 and f["samples"] == 300 and f["thread_ms"] == 3000.0, r.text
            assert f["tree"]["value"] == 3000.0 and f["tree"]["children"][0]["name"] == "Main.run"
            assert f["top"][0]["name"] == "Price.rules" and f["top"][0]["self_pct"] == 70.0 and f["busy"] == 0.1
            assert len(f["timeline"]) == 3 and f["notes"] == ["note 1"] and f["language"] == "java" and f["tools"] == {"JDK Flight Recorder": 3}
            assert (await c.get("/flame", params={"agent": agent, "key": "java:orders.jar", "hours": 1, "kind": "session"}, headers=H)).json()["data"]["slices"] == 0
            assert (await c.get("/flame", headers=H)).status_code == 400
            apps = (await c.get("/applications", headers=H)).json()["data"]["applications"]
            assert any(a["agent_name"] == agent and a["key"] == "java:orders.jar" and a["slices"] == 3 for a in apps)

            # on demand: refused by the agent -> failed with the hint; started -> followed by the loop
            assert (await c.post("/sessions", json={"agent_name": agent, "key": "java:orders.jar", "duration_s": 60}, headers=V)).status_code == 403
            assert (await c.post("/sessions", json={"agent_name": agent, "key": "java:orders.jar", "duration_s": 5}, headers=H)).status_code == 422
            assert (await c.post("/sessions", json={"agent_name": old, "key": "java:orders.jar", "duration_s": 60}, headers=H)).status_code == 409
            r = await c.post("/sessions", json={"agent_name": agent, "key": "python:worker.py", "duration_s": 60}, headers=H)
            bad = r.json()["data"]
            assert r.status_code == 201 and bad["state"] == "failed" and "py-spy" in bad["error"] and bad["hint"] == "pip install py-spy"
            r = await c.post("/sessions", json={"agent_name": agent, "key": "java:orders.jar", "duration_s": 60, "hz": 100}, headers=H)
            s = r.json()["data"]
            sid = s["id"]
            assert s["state"] == "running" and s["tool"] == "JDK Flight Recorder" and s["pids"] == [10, 11] and s["active"] is True
            assert (await c.post("/sessions", json={"agent_name": agent, "key": "java:orders.jar", "duration_s": 60}, headers=H)).status_code == 409
            assert (await c.delete(f"/sessions/{sid}", headers=H)).status_code == 409
            fake.add(sid, now - timedelta(seconds=40)); fake.add(sid, now - timedelta(seconds=20), stacks={"Main.run;Gc.collect": 50}, samples=50)
            await P.tick()                                                                  # two slices in one tick ("more")
            s = (await c.get(f"/sessions/{sid}", headers=H)).json()["data"]
            assert s["state"] == "running" and s["slices"] == 2 and s["samples"] == 150 and s["progress"] == 50 and s["notes"] == ["note 1"]
            f = (await c.get("/flame", params={"session_id": sid}, headers=H)).json()["data"]      # a partial graph while it runs
            assert f["session"]["id"] == sid and f["samples"] == 150 and {x["name"] for x in f["top"]} >= {"Price.rules", "Gc.collect"}
            fake.sessions[sid]["state"] = "done"
            await P.tick()
            s = (await c.get(f"/sessions/{sid}", headers=H)).json()["data"]
            assert s["state"] == "done" and s["progress"] == 100 and s["finished_at"] and s["active"] is False
            lst = (await c.get("/sessions", params={"agent": agent}, headers=H)).json()["data"]["sessions"]
            assert [x["state"] for x in lst] == ["done", "failed"]

            # cancel keeps what was sampled; a session whose agent restarted keeps it too
            r = await c.post("/sessions", json={"agent_name": agent, "key": "java:orders.jar", "duration_s": 600}, headers=H)
            sid2 = r.json()["data"]["id"]
            fake.add(sid2, now)
            r = await c.post(f"/sessions/{sid2}/cancel", headers=H)
            assert r.json()["data"]["state"] == "cancelled" and r.json()["data"]["slices"] == 1
            r = await c.post("/sessions", json={"agent_name": agent, "key": "java:orders.jar", "duration_s": 600}, headers=H)
            sid3 = r.json()["data"]["id"]
            fake.add(sid3, now)
            await P.tick()
            fake.sessions.pop(sid3)
            await P.tick()
            s = (await c.get(f"/sessions/{sid3}", headers=H)).json()["data"]
            assert s["state"] == "done" and "restarted" in s["error"] and s["slices"] == 1
            # an agent older than 9.6.2 that reports no version answers "unsupported command"
            fake.unsupported = True
            r = await c.post("/sessions", json={"agent_name": agent, "key": "java:orders.jar", "duration_s": 60}, headers=H)
            assert r.json()["data"]["state"] == "failed" and "older than 9.6.2" in r.json()["data"]["error"]
            assert (await c.get("/targets", params={"agent": agent}, headers=H)).status_code == 409
            fake.unsupported = False

            # delete: the session with its slices; the always-on entry (the agent gets the empty list)
            assert (await c.delete(f"/sessions/{sid}", headers=H)).status_code == 200
            async with get_async_session() as db:
                assert (await db.execute(select(func.count()).select_from(L).where(L.session_id == sid))).scalar() == 0
            tid = next(x for x in (await c.get("/always", headers=H)).json()["data"]["targets"] if x["agent_name"] == agent)["id"]
            assert (await c.delete(f"/always/{tid}", headers=V)).status_code == 403
            assert (await c.delete(f"/always/{tid}", headers=H)).status_code == 200
            assert fake.calls[-1] == ("apm_profile_pull", {"targets": [], "after": {}})
            assert (await c.delete(f"/always/{tid}", headers=H)).status_code == 404
            # retention
            async with get_async_session() as db:
                db.add(L(agent_name=agent, key="java:orders.jar", language="java", label="orders.jar", kind="always", seq=1,
                         start=now - timedelta(days=P.KEEP_ALWAYS_DAYS + 1), end=now - timedelta(days=P.KEEP_ALWAYS_DAYS + 1), stacks={"a": 1}))
                await db.commit()
                assert await P.cleanup(db) >= 1
        finally:
            await c.aclose()
            P.SEND.pop("fn", None)
            async with get_async_session() as db:
                await db.execute(delete(L).where(L.agent_name.in_((agent, old))))
                await db.execute(delete(S).where(S.agent_name.in_((agent, old))))
                await db.execute(delete(T).where(T.agent_name.in_((agent, old))))
                await db.execute(delete(Agents).where(Agents.agent_name.in_((agent, old))))
                await db.commit()

    asyncio.run(go())


# ── end to end through the real agent code ───────────────────────────────────
class Shim:
    def __init__(self):
        self.p = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(__file__), "agent_shim.py"), AGENT_DIR],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.lock = asyncio.Lock()

    async def __call__(self, agent_name, command, args=None, timeout=None):
        async with self.lock:
            def io():
                self.p.stdin.write(json.dumps({"command": command, "args": args or {}}) + "\n")
                self.p.stdin.flush()
                return json.loads(self.p.stdout.readline())
            return await asyncio.to_thread(io)

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=30)


@pytest.mark.skipif(not (DB and LIVE), reason="needs WAF_IT_DB=1, GLX_PROFILE_LIVE=1 and py-spy")
def test_end_to_end_real_agent_real_python_program(tmp_path):
    import httpx

    tag = uuid.uuid4().hex[:6]
    agent = f"prof-live-{tag}"
    name = f"glxlive{tag}.py"
    src = tmp_path / name
    src.write_text("import time\ndef price_rules(n):\n    s = 0\n    for i in range(n):\n        s += (i * 7) % 13\n    return s\n\n"
                   "def checkout():\n    price_rules(200000)\n\nwhile True:\n    checkout(); time.sleep(0.01)\n")
    prog = subprocess.Popen([sys.executable, str(src)], start_new_session=True)
    # the program must not be a child of the shim (the agent never profiles its own children)

    async def go():
        from main import app
        from auth.jwt_auth import create_access_token
        from db.db import create_db_and_tables, get_async_session
        from models.agent_model import Agents
        from models.apm_profile_model import ApmProfileSessions as S, ApmProfileSlices as L, ApmProfileTargets as T
        from apm import profiling as P
        from sqlalchemy import delete
        await create_db_and_tables()
        shim = Shim()
        P.SEND["fn"] = shim
        H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': f'it-{tag}@bank.in', 'role': 'super_admin'})}"}
        async with get_async_session() as db:
            db.add(Agents(agent_name=agent, host_name="live", os="Linux", is_active=True, agent_version="9.6.2"))
            await db.commit()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1/apm/profiling")
        key = f"python:{name}"
        try:
            d = (await c.get("/targets", params={"agent": agent}, headers=H)).json()["data"]
            t = next(x for x in d["targets"] if x["key"] == key)
            assert t["pids"] == [prog.pid] and t["tool"]["ready"] is True and t["tool"]["name"] == "py-spy"
            # on demand, 10 s
            s = (await c.post("/sessions", json={"agent_name": agent, "key": key, "duration_s": 10, "hz": 100}, headers=H)).json()["data"]
            assert s["state"] == "running", s
            end = time.time() + 60
            while time.time() < end:
                await P.tick()
                s = (await c.get(f"/sessions/{s['id']}", headers=H)).json()["data"]
                if not s["active"]:
                    break
                await asyncio.sleep(1)
            assert s["state"] == "done" and s["samples"] > 100 and s["tool"] == "py-spy", s
            f = (await c.get("/flame", params={"session_id": s["id"]}, headers=H)).json()["data"]
            assert f["top"][0]["name"] == f"price_rules ({name})" and f["top"][0]["self_pct"] > 50, f["top"][:3]
            path = []
            n = f["tree"]
            while n["children"]:
                n = n["children"][0]
                path.append(n["name"])
            assert path[-2:] == [f"checkout ({name})", f"price_rules ({name})"], path
            # always on: 3 s every 20 s; two pulls later the slices are stored
            r = await c.put("/always", json={"agent_name": agent, "key": key, "enabled": True, "every_s": 20, "slice_s": 3}, headers=H)
            assert r.status_code == 200, r.text
            end = time.time() + 40
            stored = 0
            while time.time() < end and not stored:
                await asyncio.sleep(2)
                async with get_async_session() as db:
                    stored = (await P.pull_agent(db, agent))["stored"]
            assert stored >= 1
            f = (await c.get("/flame", params={"agent": agent, "key": key, "hours": 1, "kind": "always"}, headers=H)).json()["data"]
            assert f["slices"] >= 1 and f["top"][0]["name"] == f"price_rules ({name})"
            t = (await c.get("/always", params={"agent": agent}, headers=H)).json()["data"]["targets"][0]
            assert t["status"] == "ok"
            assert (await c.delete(f"/always/{t['id']}", headers=H)).status_code == 200
        finally:
            await c.aclose()
            P.SEND.pop("fn", None)
            shim.close()
            async with get_async_session() as db:
                await db.execute(delete(L).where(L.agent_name == agent))
                await db.execute(delete(S).where(S.agent_name == agent))
                await db.execute(delete(T).where(T.agent_name == agent))
                await db.execute(delete(Agents).where(Agents.agent_name == agent))
                await db.commit()

    try:
        asyncio.run(go())
    finally:
        prog.kill()
