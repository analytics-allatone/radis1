#!/usr/bin/env python3
"""
apm_ingest_check.py — end-to-end check of the APM pipeline (a TEST FIXTURE, not a seeder).

    cd src && DB_ENDPOINT=… DB_NAME=… python scripts/apm_ingest_check.py \
        --url http://127.0.0.1:8000 --email admin@x --password '…' [--keep]

1. builds nginx access-log lines with known timings and runs them through the
   agent's own parser / rollup / sampler (agent/collectors/apm_web.py),
2. pushes the resulting apm_web and apm_db events through db.db.push_data_to_db —
   the exact function the MQTT ingest consumer calls,
3. registers a throw-away WAF gateway and posts per-request timings to
   /api/v1/waf-gateway/timings with its token,
4. calls every /api/v1/apm/* endpoint and checks the numbers against the input
   (v8.8: a customer-shaped nginx log WITHOUT timing on "apmchk-hrms01", the setup guide,
   client regions — test IPs are put in the geo cache apm_ip_geo — and app-server time),
5. removes everything it wrote (unless --keep).

All rows use the agent prefix "apmchk-" and site "chk.apm.test" so the check
never mixes with real data. Exit code 0 = all checks passed.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, SRC)
AGENT_APM_WEB = os.path.join(os.path.dirname(SRC), "agent", "collectors", "apm_web.py")

WEB_AGENT, DB_AGENT, SITE, GW = "apmchk-web-01", "apmchk-db-01", "chk.apm.test", "apmchk-gw"
WEB_IP = "10.250.0.11"
HIST_AGENT, HIST_SITE = "apmchk-hist-01", "hist.apm.test"
# the customer's case: nginx `main` format WITHOUT $request_time on hrms01, database on another host
HRMS_AGENT, HRMS_DB, HRMS_IP, HRMS_SITE = "apmchk-hrms01", "apmchk-hrms-db", "10.250.0.41", "hrms.apm.test"
HRMS_LOG = "/var/log/nginx/access.log"
# client geography used by the region checks (written to the geo cache, removed by cleanup)
GEO = {"152.59.40.77": "IN", "49.36.10.10": "IN", "81.2.69.142": "GB"}
RESULTS: list[tuple[str, bool, str]] = []


def check(name, cond, note=""):
    RESULTS.append((name, bool(cond), note))
    print(f"  {'PASS' if cond else 'FAIL':4}  {name}" + (f"  — {note}" if note else ""))


def near(a, b, tol=0.6):
    return a is not None and b is not None and abs(float(a) - float(b)) <= tol


def call(base, path, method="GET", token=None, body=None, headers=None):
    req = urllib.request.Request(base + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            t = r.read().decode()
            return r.status, (json.loads(t) if t else None)
    except urllib.error.HTTPError as e:
        t = e.read().decode()
        try:
            return e.code, json.loads(t)
        except ValueError:
            return e.code, t


def data(resp):
    st, body = resp
    if st >= 400 and st not in (503, 504):
        print(f"        HTTP {st}: {str(body)[:300]}")
    d = body.get("data") if isinstance(body, dict) and "data" in body else body
    return st, (d if isinstance(d, (dict, list)) else {})


# ── build the input ──────────────────────────────────────────────────────────
def load_agent_parser():
    """The agent's own module, loaded by path (agent/ is not importable next to src/: both have `utils`)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("agent_apm_web", AGENT_APM_WEB)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_web(now: float):
    AW = load_agent_parser()
    fmt = ('$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" '
           '"$http_user_agent" $request_time $upstream_response_time $upstream_connect_time $upstream_header_time '
           '$upstream_addr $request_id')
    parser = AW.compile_nginx(fmt, "apm")
    t0 = (int(now) // 60) * 60 - 120                          # a complete minute two minutes ago
    tb = (int(now) // 60) * 60 - 63 * 60                       # baseline: just outside the 1 h window

    def line(ts, ip, method, uri, status, rt, urt, rid):
        tl = datetime.fromtimestamp(ts, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
        return (f'{ip} - - [{tl}] "{method} {uri} HTTP/1.1" {status} 512 "-" "Mozilla/5.0 apmchk" '
                f'{rt:.3f} {urt:.3f} 0.001 {max(urt - 0.01, 0):.3f} 127.0.0.1:8080 {rid}')

    lines, rids = [], {"orders": [], "ledger": []}
    for i in range(100):
        rid = f"apmchk{i:026d}"
        rids["orders"].append(rid)
        lines.append(line(t0 + (i % 50), f"198.51.100.{i % 5 + 1}", "GET", f"/api/orders?tenant={i}&q=secret",
                          200, 0.200, 0.150, rid))
    for i in range(10):
        rid = f"apmchkL{i:025d}"
        rids["ledger"].append(rid)
        lines.append(line(t0 + 2 + i, "203.0.113.9", "POST", "/api/ledger/post", 500 if i < 5 else 200,
                          3.000, 2.900, rid))
    for i in range(60):
        lines.append(line(tb + (i % 50), "198.51.100.9", "GET", "/api/orders", 200, 0.100, 0.080, f"apmchkB{i:025d}"))

    roll, sampler = AW.Rollup(), AW.Sampler(rate=0.05, rng=random.Random(7))
    samples = []
    for ln in lines:
        r = AW.normalize(parser.parse(ln), "nginx", SITE)
        assert r and r["rt_ms"] is not None, ln
        roll.add(r)
        dcs = sampler.decide(r, now=r["ts"])
        if dcs:
            row = dict(r, ts=AW._iso(r["ts"]), log_path="/var/log/nginx/chk.log", sample_reason=dcs[0], weight=dcs[1])
            samples.append(row)
    rollups = roll.flush(now + 600)
    status = AW.source_status("nginx", "/var/log/nginx/chk.log", parser, SITE, len(lines), len(lines),
                              len(lines), len(lines), len(lines), None)
    return t0, rids, samples, rollups, status


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def mk_batch(agent, ip, events):
    return {"meta_data": {"agent_name": agent, "main_ip": ip}, "event_data": events}


async def _dispose():
    from db.db import async_engine
    await async_engine.dispose()


async def push(now, t0, samples, rollups, status):
    from db.db import push_data_to_db
    ev = lambda **k: {"severity": "info", "outcome": "success", "action": "apm", **k}  # noqa: E731
    web_events = [ev(category="apm_web", kind="samples", timestamp=iso(now), rows=samples),
                  ev(category="apm_web", kind="rollup", timestamp=iso(now), rows=rollups),
                  ev(category="apm_web", kind="status", timestamp=iso(now), sources=[status])]
    # evidence for ledger request #6 as the agent ships it (category apm_evidence), and the log
    # the agent could not read (status event)
    rid6, end6 = f"apmchkL{6:025d}", t0 + 8
    ev_rows = [
        {"request_id": rid6, "component": "web", "source": "/var/log/nginx/chk.log", "ts": iso(end6), "severity": None,
         "line": f'203.0.113.9 - - [x] "POST /api/ledger/post HTTP/1.1" 200 512 "-" "Mozilla" 3.000 2.900',
         "extra": {"rt_ms": 3000.0, "urt_ms": 2900.0, "status": 200}},
        {"request_id": rid6, "component": "web", "source": "/var/log/nginx/error.log", "ts": iso(end6), "severity": "warn",
         "line": '2026/10/29 06:10:08 [warn] 7#7: *41 an upstream response is buffered to a temporary file, client: '
                 '203.0.113.9, server: chk, request: "POST /api/ledger/post HTTP/1.1"',
         "extra": {"client_ip": "203.0.113.9", "path": "/api/ledger/post"}},
        {"request_id": rid6, "component": "app", "source": "/opt/wildfly/standalone/log/server.log", "ts": iso(end6 - 1),
         "severity": "error", "line": "2026-10-29 06:10:07,300 ERROR [c.x.Ledger] (default task-27) "
         "javax.persistence.LockTimeoutException: could not obtain lock", "extra": {"exception": "javax.persistence.LockTimeoutException"}},
    ]
    rid7 = f"apmchkL{7:025d}"
    ev_rows.append({"request_id": rid7, "component": "app", "source": "/opt/wildfly/standalone/log/access_log.log",
                    "ts": iso(t0 + 9), "severity": None,
                    "line": f'10.250.0.11 - - [x] "POST /api/ledger/post HTTP/1.1" 200 12 app_ms=2650 rid={rid7}',
                    "extra": {"app_ms": 2650.0, "status": 200}})
    web_events.append(ev(category="apm_evidence", kind="lines", timestamp=iso(now), rows=ev_rows))
    web_events.append(ev(category="apm_web", kind="status", timestamp=iso(now), sources=[status], evidence_sources=[
        {"component": "app", "log_path": "/opt/tomcat/logs/catalina.out", "kind": "app", "status": "unreadable", "lines": 0,
         "hint": "The agent cannot read /opt/tomcat/logs/catalina.out."}]))
    await push_data_to_db(mk_batch(WEB_AGENT, WEB_IP, web_events))
    stmts = [{"digest": "1111", "statement": "SELECT o.* FROM orders o WHERE o.tenant_id = $1", "db_name": "core",
              "user_name": "app", "calls": 300, "total_ms": 3000.0, "mean_ms": 10.0, "max_ms": 40.0, "rows": 300,
              "extra": {"shared_blks_read": 10}, "findings": []},
             {"digest": "2222", "statement": "UPDATE gl_balances SET amount = amount + $1 WHERE ledger_id = $2",
              "db_name": "core", "user_name": "app", "calls": 10, "total_ms": 25000.0, "mean_ms": 2500.0,
              "max_ms": 2950.0, "rows": 10, "extra": {}, "findings": []}]
    live_then = [{"session_id": "4243", "user_name": "app", "client_addr": WEB_IP, "state": "active",
                  "wait_class": "Lock", "wait_event": "transactionid", "elapsed_ms": 2500.0, "digest": "2222",
                  "statement": stmts[1]["statement"], "blocked_by": "4242", "db_name": "core"}]
    live_now = [dict(live_then[0], session_id="5001", elapsed_ms=1500.0),
                {"session_id": "5002", "user_name": "app", "client_addr": WEB_IP, "state": "active",
                 "wait_class": None, "wait_event": None, "elapsed_ms": 120.0, "digest": "1111",
                 "statement": stmts[0]["statement"], "blocked_by": None, "db_name": "core"}]
    db_events = [ev(category="apm_db", kind="statements", engine="postgresql", service_name="prod-core",
                    interval_s=60.0, timestamp=iso(t0 + 60), rows=stmts),
                 ev(category="apm_db", kind="live", engine="postgresql", service_name="prod-core",
                    timestamp=iso(t0 + 9), rows=live_then),
                 ev(category="apm_db", kind="live", engine="postgresql", service_name="prod-core",
                    timestamp=iso(time.time()), rows=live_now),
                 ev(category="apm_db", kind="status", engine="postgresql", service_name="prod-core",
                    status="ok", detail="2 statements tracked", hint=None)]
    # the database host's slow-query log line, shipped on its own (no request id)
    db_events.append(ev(category="apm_evidence", kind="lines", timestamp=iso(now), rows=[
        {"request_id": None, "component": "db", "source": "/var/log/mysql/mysql-slow.log", "ts": iso(t0 + 7),
         "line": "# Query_time: 3.900000  Lock_time: 0.500000 Rows_sent: 1  Rows_examined: 1200000\n"
                 "UPDATE gl_balances SET amount = amount + ? WHERE ledger_id = ?;",
         "extra": {"duration_ms": 3900.0, "lock_ms": 500.0, "rows_examined": 1200000}},
        {"request_id": None, "component": "db", "source": "/var/log/mysql/mysql-slow.log", "ts": iso(t0 - 600),
         "line": "# Query_time: 9.0 (another time — must not be attached)", "extra": {"duration_ms": 9000.0}}]))
    await push_data_to_db(mk_batch(DB_AGENT, "10.250.0.21", db_events))
    await _dispose()


def build_hrms(now: float):
    """hrms01 as the customer runs it: log_format main (combined) — no timing, no upstream, no request id."""
    AW = load_agent_parser()
    main = ('$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" '
            '"$http_user_agent" "$http_x_forwarded_for"')
    parser = AW.compile_nginx(main, "main")
    parser.meta = {"os": "linux", "distro": "ol", "distro_like": "fedora", "os_name": "Oracle Linux Server 8.9",
                   "conf_path": "/etc/nginx/nginx.conf", "version": "1.20.1", "file": "/etc/nginx/nginx.conf",
                   "context": "http", "directive": f"access_log {HRMS_LOG} main;", "format_file": "/etc/nginx/nginx.conf",
                   "format_def": main}
    t0 = (int(now) // 60) * 60 - 120

    def line(ts, ip, uri, status):
        tl = datetime.fromtimestamp(ts, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
        return f'{ip} - - [{tl}] "GET {uri} HTTP/1.1" {status} 0 "-" "Mozilla/5.0 apmchk" "-"'
    lines = [line(t0 + 3, "152.59.40.77", "/api/notifications/unread-count", 304)]
    lines += [line(t0 + 5 + i, "49.36.10.10", "/api/leave/balance", 200) for i in range(6)]
    lines += [line(t0 + 12 + i, "81.2.69.142", "/api/leave/balance", 500 if i == 0 else 200) for i in range(4)]
    roll, sampler = AW.Rollup(), AW.Sampler(rate=1.0, rng=random.Random(1))
    samples = []
    for ln in lines:
        r = AW.normalize(parser.parse(ln), "nginx", HRMS_SITE)
        assert r and r["rt_ms"] is None, ln
        roll.add(r)
        dcs = sampler.decide(r, now=r["ts"])
        samples.append(dict(r, ts=AW._iso(r["ts"]), log_path=HRMS_LOG, sample_reason=dcs[0], weight=dcs[1]))
    status = AW.source_status("nginx", HRMS_LOG, parser, HRMS_SITE, len(lines), len(lines), 0, 0, 0, None)
    return t0, samples, roll.flush(now + 600), status


async def push_hrms(now, t0, samples, rollups, status):
    from db.db import push_data_to_db
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    from db.db import get_async_session
    from models.apm_model import ApmIpGeo
    ev = lambda **k: {"severity": "info", "outcome": "success", "action": "apm", **k}  # noqa: E731
    await push_data_to_db(mk_batch(HRMS_AGENT, HRMS_IP, [
        ev(category="apm_web", kind="samples", timestamp=iso(now), rows=samples),
        ev(category="apm_web", kind="rollup", timestamp=iso(now), rows=rollups),
        ev(category="apm_web", kind="status", timestamp=iso(now), sources=[status])]))
    stm = [{"digest": "h1", "statement": "SELECT count(*) FROM notifications WHERE user_id = $1 AND read = false",
            "db_name": "hrms", "calls": 11, "total_ms": 440.0, "mean_ms": 40.0, "max_ms": 90.0, "rows": 11}]
    await push_data_to_db(mk_batch(HRMS_DB, "10.250.0.42", [
        ev(category="apm_db", kind="statements", engine="postgresql", service_name="hrms", interval_s=60.0,
           timestamp=iso(t0 + 60), rows=stm),
        ev(category="apm_db", kind="live", engine="postgresql", service_name="hrms", timestamp=iso(t0 + 4),
           rows=[{"session_id": "88", "client_addr": HRMS_IP, "state": "active", "elapsed_ms": 30.0, "digest": "h1",
                  "statement": stm[0]["statement"]}]),
        ev(category="apm_db", kind="status", engine="postgresql", service_name="hrms", status="unavailable",
           detail="pg_stat_statements is not installed in database 'hrms'", hint="Add pg_stat_statements …",
           conn={"user": "hrms_mon", "dbname": "hrms", "os": "linux"})]))
    async with get_async_session() as s:
        for ip, cc in GEO.items():
            await s.execute(pg_insert(ApmIpGeo).values(ip=ip, country=cc, source="apmchk", resolved_at=datetime.now(timezone.utc))
                            .on_conflict_do_update(index_elements=["ip"], set_={"country": cc, "source": "apmchk"}))
        await s.commit()
    await _dispose()


def hist_rollup(ts, rt_ms, n=100):
    """A rollup row exactly as the agent emits it (all n requests at rt_ms)."""
    from apm.analytics import HIST_BOUNDS
    h = [0] * (len(HIST_BOUNDS) + 1)
    h[next((i for i, b in enumerate(HIST_BOUNDS) if rt_ms <= b), len(HIST_BOUNDS))] = n
    return {"ts": iso(ts), "server": "nginx", "site": HIST_SITE, "method": "GET", "route": "/report", "count": n,
            "errors_5xx": 0, "errors_4xx": 0, "rt_n": n, "rt_sum": rt_ms * n, "rt_max": rt_ms, "rt_p50": rt_ms,
            "rt_p95": rt_ms, "up_n": 0, "up_sum": 0, "up_max": None, "up_p50": None, "up_p95": None,
            "uct_n": 0, "uct_sum": 0, "bytes": 0, "hist": h}


async def push_history(now):
    """6 days of steady 100 ms at the same hour of day, then 3 s in the last complete hour."""
    from db.db import push_data_to_db
    cur_hour = (int(now) // 3600) * 3600 - 3600
    rows = [hist_rollup(cur_hour - k * 86400 + 300, 100.0) for k in range(1, 7)]
    rows.append(hist_rollup(cur_hour + 300, 3000.0))
    await push_data_to_db(mk_batch(HIST_AGENT, "10.250.0.31", [
        {"category": "apm_web", "kind": "rollup", "severity": "info", "timestamp": iso(now), "rows": rows}]))
    await _dispose()


async def cleanup():
    from sqlalchemy import text
    from db.db import get_async_session
    async with get_async_session() as s:
        await s.execute(text(f"DELETE FROM apm_request_evidence WHERE agent_name LIKE 'apmchk-%' OR agent_name = 'gateway:{GW}'"))
        for t in ("apm_web_requests", "apm_web_rollups", "apm_db_statements", "apm_db_live", "apm_sources", "apm_plans"):
            await s.execute(text(f"DELETE FROM {t} WHERE agent_name LIKE 'apmchk-%'"))
        await s.execute(text(f"DELETE FROM apm_gateway_requests WHERE gateway_name = '{GW}'"))
        await s.execute(text("DELETE FROM apm_slos WHERE name LIKE 'apmchk %'"))
        await s.execute(text("DELETE FROM apm_transactions WHERE name LIKE 'apmchk %'"))
        await s.execute(text("DELETE FROM security_alerts WHERE rule_id LIKE 'APM-%' AND agent_name LIKE 'apmchk-%'"))
        await s.execute(text(f"DELETE FROM waf_gateways WHERE name = '{GW}'"))
        await s.execute(text("DELETE FROM apm_ip_geo WHERE source = 'apmchk'"))
        await s.commit()
    await _dispose()


async def put_cached_plan():
    from db.db import get_async_session
    from models.apm_model import ApmPlans
    from api.v1.apm_api import PlanRequest, plan_key
    body = PlanRequest(agent_name=DB_AGENT, engine="postgresql", service_name="prod-core", digest="2222")
    async with get_async_session() as s:
        s.add(ApmPlans(agent_name=DB_AGENT, engine="postgresql", service_name="prod-core", plan_key=plan_key(body),
                       digest="2222", plan={"tree": {"op": "Update on gl_balances", "object": "gl_balances", "rows": 1,
                                                     "cost": 8.3, "details": [], "children": [
                                                         {"op": "Index Scan using gl_balances_pkey", "object": "gl_balances",
                                                          "rows": 1, "cost": 8.29, "details": ["Index Cond: (ledger_id = $2)"],
                                                          "children": []}]},
                                            "raw": "[]", "command": "EXPLAIN (FORMAT JSON) …", "notes": [],
                                            "engine": "postgresql"},
                       requested_by="apmchk"))
        await s.commit()
    await _dispose()


# ── checks ───────────────────────────────────────────────────────────────────
def run_checks(base, token, t0, rids, samples):
    h = {"token": token}
    q = f"hours=1&agent={WEB_AGENT}&site={SITE}"

    st, d = data(call(base, f"/api/v1/apm/overview?{q}", **h))
    k = d["kpis"] if st == 200 else {}
    tiers = {t["key"]: t["ms"] for t in d.get("tiers", [])} if st == 200 else {}
    check("overview: 110 requests", k.get("requests") == 110, str(k.get("requests")))
    check("overview: 5xx rate 4.55 %", near(k.get("error_pct"), 4.55, 0.01), str(k.get("error_pct")))
    check("overview: avg 454.5 ms", near(k.get("avg_ms"), 454.5, 0.1), str(k.get("avg_ms")))
    check("overview: Apdex 0.909", near(k.get("apdex"), 0.909, 0.001), str(k.get("apdex")))
    check("overview: p95 3350 ms (histogram)", near(k.get("p95_ms"), 3350, 1), str(k.get("p95_ms")))
    check("overview: DB share 56 %", near(k.get("db_share_pct"), 56.0, 0.01), str(k.get("db_share_pct")))
    check("overview: tiers net 11 / web 54.5 / app 145.5 / db 254.5",
          near(tiers.get("net"), 11.0, 0.2) and near(tiers.get("web"), 54.5, 0.1) and near(tiers.get("app"), 145.5, 0.1)
          and near(tiers.get("db"), 254.5, 0.1), json.dumps(tiers))
    check("overview: p95-by-tier series present", len(d.get("tier_series", {}).get("buckets", [])) >= 1)
    check("overview: coverage web+gateway+db", d.get("coverage") == {"web": True, "gateway": True, "db": True},
          json.dumps(d.get("coverage")))

    st, d = data(call(base, f"/api/v1/apm/components?hours=1&agent={WEB_AGENT}", **h))
    tiles = {t["tier"]: t for t in d.get("tiles", [])} if st == 200 else {}
    check("components: web tile avg own 54.5 ms", near(tiles.get("web", {}).get("avg_ms"), 54.5, 0.1),
          str(tiles.get("web", {}).get("avg_ms")))
    check("components: app tile 145.5 ms", near(tiles.get("app", {}).get("avg_ms"), 145.5, 0.1),
          str(tiles.get("app", {}).get("avg_ms")))
    check("components: DB tile mean 90.3 ms over 310 calls", near(tiles.get("db", {}).get("avg_ms"), 90.32, 0.01),
          str(tiles.get("db", {}).get("avg_ms")))
    check("components: DB tile shows 1 blocked session", tiles.get("db", {}).get("blocked_now") == 1)

    for tid in [t["id"] for t in d.get("tiles", [])]:
        st2, c = data(call(base, "/api/v1/apm/component?hours=1&id=" + urllib.request.quote(tid), **h))
        check(f"component page {tid.split('|')[0]}", st2 == 200 and "stats" in c, str(st2))

    st, d = data(call(base, f"/api/v1/apm/slow-queries?hours=1&agent={WEB_AGENT}", **h))
    eng = (d.get("engines") or [{}])[0] if st == 200 else {}
    top = (eng.get("rows") or [{}])[0]
    check("slow queries: UPDATE first, 25 s total, mean 2.5 s", top.get("digest") == "2222" and
          near(top.get("total_ms"), 25000) and near(top.get("mean_ms"), 2500), json.dumps(top)[:120])
    check("slow queries: share 89.3 %", near(top.get("share_pct"), 89.3, 0.1), str(top.get("share_pct")))

    st, d = data(call(base, f"/api/v1/apm/requests?hours=1&site={SITE}", **h))
    reqs = d.get("requests", []) if st == 200 else []
    by = {r["request_id"]: r for r in reqs if r.get("request_id")}
    led = by.get(rids["ledger"][0], {})
    check("requests: ledger request joined (gateway + web)", led.get("gateway") and led.get("web"),
          json.dumps({k: bool(led.get(k)) for k in ("gateway", "web")}))
    check("requests: blocked request stage=blocked", (by.get("apmchkblocked") or {}).get("stage") == "blocked")
    check("requests: DB time attributed by window", (led.get("db") or {}).get("est_ms") is not None,
          str(led.get("db")))
    check("requests: query values dropped", all("secret" not in (r.get("path") or "") for r in reqs))
    check("requests: clients panel", any(c["ip"] == "203.0.113.9" for c in d.get("clients", [])))
    st, d = data(call(base, "/api/v1/apm/requests?hours=1&mode=live", **h))
    live = [r for r in d.get("requests", []) if r.get("live") and (r.get("db") or {}).get("agent_name") == DB_AGENT]
    check("requests live: 2 statements in flight", len(live) == 2, str(len(live)))
    st, d = data(call(base, f"/api/v1/apm/requests?hours=1&site={SITE}&ip=203.0.113.9&status=5xx", **h))
    check("requests: filter ip + 5xx → 5", st == 200 and d["total"] == 5, str(d.get("total")))

    st, d = data(call(base, "/api/v1/apm/request?key=rid:" + rids["ledger"][6], **h))
    check("request detail: gateway, web, app, db parts", st == 200 and d.get("gateway") and d.get("web")
          and d.get("app") and d.get("db"), str(st))
    if st == 200:
        check("request detail: statements from the same window", any(s["digest"] == "2222" for s in d["db"]["statements"]))
        check("request detail: running statement overlapping the request", len(d["db"]["live"]) >= 1)
        g = d["gateway"]
        check("request detail: gateway timings in ms", near(g["rt_ms"], 3012) and near(g["urt_ms"], 3002) and near(g["uct_ms"], 1))

    st, d = data(call(base, "/api/v1/apm/requests/" + rids["ledger"][6] + "/evidence", **h))
    c = d.get("components", {}) if st == 200 else {}
    web, app, dbc = c.get("web", {}), c.get("app", {}), c.get("db", {})
    check("evidence web: access + error-log lines, reason from timings",
          len(web.get("lines", [])) == 2 and (web.get("reason") or "").startswith(
              "upstream_response_time 2.90 s of 3.00 s total → app server"), str(web.get("reason")))
    check("evidence app: exception line, reason names it",
          "LockTimeoutException" in (app.get("reason") or "") and len(app.get("lines", [])) == 1, str(app.get("reason")))
    check("evidence db: slow-log line from the DB host correlated by window (the other one is not)",
          len(dbc.get("lines", [])) == 1 and dbc.get("reason") == "query took 3.90 s, 1.2M rows scanned, waited 500 ms on lock",
          str(dbc.get("reason")))
    check("evidence app: the unreadable log is reported with its path",
          any(m["path"] == "/opt/tomcat/logs/catalina.out" and m["status"] == "unreadable" for m in app.get("missing", [])))
    st, d = data(call(base, "/api/v1/apm/requests/apmchkblocked/evidence?component=waf", **h))
    wc = (d.get("components") or {}).get("waf", {}) if st == 200 else {}
    check("evidence waf: ModSecurity rule + matched variable → 403",
          wc.get("reason") == "ModSecurity rule 942100 (SQL Injection Attack Detected via libinjection) matched on ARGS:user → 403"
          and len(wc.get("lines", [])) == 2 and (wc.get("waf") or {}).get("category") == "sqli", str(wc.get("reason")))
    st, d = data(call(base, "/api/v1/apm/requests/" + rids["orders"][3] + "/evidence?component=app", **h))
    ac = (d.get("components") or {}).get("app", {}) if st == 200 else {}
    check("evidence: no lines → empty state with a note", st == 200 and ac.get("lines") == [] and ac.get("note"))
    st, _ = call(base, "/api/v1/apm/requests/nope-nope/evidence", token=token)
    check("evidence: unknown request → 404", st == 404, str(st))

    st, d = data(call(base, "/api/v1/apm/service-map?hours=1", **h))
    ids = {n["id"] for n in d.get("nodes", [])}
    edges = {(e["from"], e["to"]) for e in d.get("edges", [])}
    check("service map: clients → WAF → web → app → DB",
          (f"waf|{GW}", f"web|{WEB_AGENT}|nginx") in edges and (f"web|{WEB_AGENT}|nginx", f"app|{WEB_AGENT}|8080") in edges
          and (f"app|{WEB_AGENT}|8080", f"db|{DB_AGENT}|prod-core") in edges and ("clients", f"waf|{GW}") in edges,
          f"{len(ids)} nodes, {len(edges)} edges")

    st, s1 = data(call(base, "/api/v1/apm/slos", "POST", body={"name": "apmchk availability", "kind": "availability",
                                                             "site": SITE, "target_pct": 99.0, "window_days": 1}, **h))
    # the 1-day window also holds the 60 baseline requests from 63 min ago → 5 bad of 170
    check("SLO availability: 97.06 % (5 of 170 bad)", st == 201 and near(s1.get("current_pct"), 97.059, 0.01),
          f"{st} {s1.get('current_pct') if isinstance(s1, dict) else s1}")
    check("SLO availability: burn 1 h 4.55×, budget exhausted",
          isinstance(s1, dict) and near(s1.get("burn_1h"), 4.55, 0.01) and (s1.get("budget_left_pct") or 0) < 0)
    st, s2 = data(call(base, "/api/v1/apm/slos", "POST", body={"name": "apmchk latency", "kind": "latency",
                                                             "site": SITE, "threshold_ms": 500, "target_pct": 95.0,
                                                             "window_days": 1}, **h))
    check("SLO latency < 500 ms: 94.12 % (160 of 170 fast)", st == 201 and near(s2.get("current_pct"), 94.118, 0.01),
          str(s2.get("current_pct") if isinstance(s2, dict) else s2))
    if isinstance(s2, dict) and s2.get("id"):
        st3, _ = data(call(base, f"/api/v1/apm/slos/{s2['id']}", "DELETE", **h))
        check("SLO delete", st3 == 200)

    st, t = data(call(base, "/api/v1/apm/transactions", "POST", body={"name": "apmchk ledger post",
                                                                    "pattern": "/api/ledger/*", "method": "POST",
                                                                    "site": SITE}, **h))
    check("transaction create", st == 201, str(st))
    st, d = data(call(base, "/api/v1/apm/transactions?hours=1", **h))
    tx = next((x for x in d.get("transactions", []) if x["name"] == "apmchk ledger post"), {})
    check("transaction: 10 requests, 50 % fail, Apdex 0, p95 4850",
          tx.get("requests") == 10 and near(tx.get("fail_pct"), 50) and near(tx.get("apdex"), 0)
          and near(tx.get("p95_ms"), 4850, 1), json.dumps({k: tx.get(k) for k in ("requests", "fail_pct", "apdex", "p95_ms")}))
    check("transactions: GET /api/orders discovered",
          any(x["pattern"] == "/api/orders" and x["site"] == SITE for x in d.get("discovered", [])))

    st, d = data(call(base, "/api/v1/apm/anomalies", **h))
    an = next((r for r in d.get("rows", []) if r["agent_name"] == HIST_AGENT and r["kind"] == "p95"), {})
    check("anomalies: p95 4850 ms vs 7-day hour-of-day baseline 97.5 ms → anomalous",
          an.get("anomalous") and near(an.get("expected"), 97.5) and near(an.get("observed"), 4850) and an.get("z", 0) >= 3,
          json.dumps({k: an.get(k) for k in ("expected", "observed", "z")}))
    st, d = data(call(base, "/api/v1/apm/capacity", **h))
    cap = next((r for r in d.get("rows", []) if r["agent_name"] == HIST_AGENT), {})
    check("capacity: p95 trend of the history agent with a linear fit", cap.get("per_day", 0) > 0
          and cap.get("threshold") == 2000.0 and cap.get("state") in ("crit", "warn", "ok"),
          json.dumps({k: cap.get(k) for k in ("now", "per_day", "days_left", "state")}))

    for p in ("capacity", "anomalies", "sources", "filters"):
        st, d = data(call(base, f"/api/v1/apm/{p}", **h))
        check(f"{p} answers", st == 200, str(st))

    st, d = data(call(base, "/api/v1/apm/plan", "POST", body={"agent_name": DB_AGENT, "engine": "postgresql",
                                                             "service_name": "prod-core", "digest": "2222"}, **h))
    check("plan: served from the 24 h cache", st == 200 and d.get("cached") and d["tree"]["op"].startswith("Update"),
          str(st))
    st, d = data(call(base, "/api/v1/apm/plan", "POST", body={"agent_name": DB_AGENT, "engine": "postgresql",
                                                             "service_name": "prod-core", "digest": "9999"}, **h))
    check("plan: uncached → agent asked over MQTT (broker down here → 503/504)", st in (503, 504), str(st))
    st, d = data(call(base, "/api/v1/audit-logs?page_size=20", **h))
    items = (d or {}).get("items", []) if isinstance(d, dict) else []
    check("plan: audited", any(i.get("action") == "apm.explain" for i in items), f"{len(items)} audit rows")
    st, _ = call(base, "/api/v1/apm/overview")
    check("APM API locked without login", st in (401, 403), str(st))

    run_v88_checks(base, token, rids)

    # detection rules: the sweep runs every DETECTIONS_SWEEP_SECONDS
    deadline = time.time() + 90
    got = set()
    while time.time() < deadline:
        st, d = data(call(base, "/api/v1/apm/alerts?hours=1", **h))
        got = {a["rule_id"] for a in (d or []) if (a.get("agent_name") or "").startswith("apmchk-")}
        if {"APM-SLOW-QUERY", "APM-ERROR-RATE", "APM-LATENCY-SPIKE"} <= got:
            break
        time.sleep(5)
    check("detections: APM-SLOW-QUERY, APM-ERROR-RATE, APM-LATENCY-SPIKE raised",
          {"APM-SLOW-QUERY", "APM-ERROR-RATE", "APM-LATENCY-SPIKE"} <= got, ", ".join(sorted(got)))


def run_v88_checks(base, token, rids):
    """v8.8: the customer's untimed nginx log, setup guide, regions, app-server time, drill targets."""
    h = {"token": token}
    st, d = data(call(base, f"/api/v1/apm/requests?hours=1&agent={HRMS_AGENT}&limit=50", **h))
    reqs = d.get("requests", []) if st == 200 else []
    r304 = next((r for r in reqs if r.get("path") == "/api/notifications/unread-count"), {})
    hops = r304.get("hops") or {}
    check("hrms01: the 304 request is listed (log without timing)", r304.get("status") == 304, str(r304.get("key")))
    check("hrms01: web hop = reached, not timed, with the setup anchor of its log",
          (hops.get("web") or {}).get("state") == "untimed" and "$request_time" in ((hops.get("web") or {}).get("reason") or "")
          and (hops.get("web") or {}).get("fix") == "setup-web-apmchk-hrms01-var-log-nginx-access-log",
          json.dumps(hops.get("web"))[:200])
    check("hrms01: app hop says no upstream recorded (304)", ((hops.get("app") or {}).get("reason") or "").startswith(
        "no upstream recorded") and "304" in (hops.get("app") or {}).get("reason", ""), (hops.get("app") or {}).get("reason"))
    check("hrms01: every tier present (net/waf/web/app/db annotated)", set(hops) == {"net", "waf", "web", "app", "db"})
    check("hrms01: DB time still attributed (window, from the DB host's statements)",
          (r304.get("db") or {}).get("est_ms") is not None and (hops.get("db") or {}).get("state") == "measured",
          str(r304.get("db")))
    check("hrms01: client country from the geo cache", r304.get("country") == "IN" and r304.get("region") == "india",
          f"{r304.get('country')} {r304.get('region')}")
    st, x = data(call(base, "/api/v1/apm/request?key=" + urllib.request.quote(r304.get("key", "web:0")), **h))
    check("hrms01: request detail carries the same hops", st == 200 and (x.get("hops") or {}).get("web", {}).get("state") == "untimed")

    st, d = data(call(base, f"/api/v1/apm/setup?agent={HRMS_AGENT}", **h))
    comps = {c["kind"]: c for c in d.get("components", [])} if st == 200 else {}
    web = comps.get("web", {})
    fields = {f["var"]: f["present"] for f in (web.get("current") or {}).get("fields", [])}
    check("setup: hrms01 log is red with what it records now",
          web.get("state") == "red" and fields.get("$request_time") is False and fields.get("$upstream_response_time") is False
          and (web.get("current") or {}).get("config_file") == "/etc/nginx/nginx.conf", json.dumps(fields))
    g = web.get("guide") or {}
    codes = " ".join(s_["code"] or "" for s_ in g.get("steps", []))
    check("setup: nginx guide for Oracle Linux — where, exact lines, validate + reload",
          g.get("os") == "rhel" and "log_format guardlynx" in codes and f"access_log {HRMS_LOG} guardlynx;" in codes
          and "sudo nginx -t && sudo systemctl reload nginx" in codes and g.get("steps", [{}])[0].get("where") ==
          "/etc/nginx/nginx.conf → http { }", g.get("os"))
    st, d = data(call(base, "/api/v1/apm/setup", **h))
    dbc = next((c for c in d.get("components", []) if c["kind"] == "db" and c["agent_name"] == HRMS_DB), {})
    check("setup: DB guide grants the monitoring user the agent reported",
          dbc.get("state") == "red" and "GRANT pg_monitor TO hrms_mon;" in json.dumps(dbc.get("guide")), dbc.get("status"))
    check("setup: reference guides for every component and OS family",
          {r["engine"] for r in d.get("reference", [])} >= {"nginx", "apache", "wildfly", "tomcat", "postgresql", "mysql",
                                                            "oracle", "mongodb", "waf"})

    st, d = data(call(base, f"/api/v1/apm/regions?hours=1&agent={HRMS_AGENT}", **h))
    groups = {g_["key"]: g_ for g_ in d.get("groups", [])} if st == 200 else {}
    check("regions: India 7 requests, Europe 4 with 25 % 5xx (hrms01)",
          (groups.get("g:india") or {}).get("requests") == 7 and (groups.get("g:europe") or {}).get("requests") == 4
          and near((groups.get("g:europe") or {}).get("error_pct"), 25.0, 0.01), json.dumps(list(groups))[:160])
    check("regions: countries listed with their region", any(c["label"] == "IN" and c["group"] == "India"
                                                             for c in d.get("countries", [])))
    st, d = data(call(base, f"/api/v1/apm/regions?hours=1&site={SITE}", **h))
    groups = {g_["key"]: g_ for g_ in d.get("groups", [])} if st == 200 else {}
    check("regions: documentation / private client ranges are Internal, with timings",
          "g:internal" in groups and groups["g:internal"].get("p95_ms") is not None, json.dumps(list(groups)))
    st, d = data(call(base, f"/api/v1/apm/overview?hours=1&agent={HRMS_AGENT}&region=g:europe", **h))
    k = d.get("kpis", {}) if st == 200 else {}
    check("overview ?region=g:europe: 4 requests, 25 % errors, untimed → no average",
          k.get("requests") == 4 and near(k.get("error_pct"), 25.0, 0.01) and k.get("avg_ms") is None
          and (d.get("region") or {}).get("label") == "Europe", json.dumps(k)[:200])
    st, d = data(call(base, f"/api/v1/apm/overview?hours=1&site={SITE}&region=g:internal", **h))
    k = d.get("kpis", {}) if st == 200 else {}
    check("overview ?region=g:internal: p95 from the samples of internal clients",
          st == 200 and k.get("requests", 0) > 0 and k.get("p95_ms") is not None, json.dumps(k)[:200])
    st, d = data(call(base, f"/api/v1/apm/requests?hours=1&agent={HRMS_AGENT}&region=c:GB", **h))
    check("requests ?region=c:GB: only the 4 UK requests", st == 200 and d.get("total") == 4
          and all(r.get("country") == "GB" for r in d.get("requests", [])), str(d.get("total")))
    st, _ = call(base, "/api/v1/apm/overview?region=bogus", token=token)
    check("region filter validated", st == 422, str(st))

    st, d = data(call(base, "/api/v1/apm/request?key=rid:" + rids["ledger"][7], **h))
    check("app server's own time from its access log (app_ms + rid)",
          st == 200 and near((d.get("app") or {}).get("measured_ms"), 2650) and
          (d.get("hops") or {}).get("app", {}).get("state") == "measured", str((d.get("app") or {}).get("measured_ms")))
    st, d = data(call(base, "/api/v1/apm/request?key=rid:" + rids["ledger"][6], **h))
    check("request detail: all hops measured for the fully configured path",
          st == 200 and all(v["state"] == "measured" for v in (d.get("hops") or {}).values()),
          json.dumps({k_: v["state"] for k_, v in (d.get("hops") or {}).items()}))
    st, d = data(call(base, f"/api/v1/apm/component?hours=1&id=web|{WEB_AGENT}|nginx", **h))
    check("component page: engine_service key present for the engine-page link", st == 200 and "engine_service" in d)
    st, d = data(call(base, f"/api/v1/apm/component?hours=1&id=db|{HRMS_DB}|postgresql|hrms", **h))
    check("component page: no DB health record → no engine link (health_record false)",
          st == 200 and d.get("health_record") is False, str(d.get("health_record")))
    st, d = data(call(base, "/api/v1/apm/setup", **h))
    gw = next((c for c in d.get("components", []) if c["kind"] == "waf" and c["agent_name"] == GW), {})
    check("setup: the test gateway's ids are joined with the web log (per gateway)",
          gw.get("state") == "green" and gw.get("current", {}).get("joined_24h", 0) > 0, json.dumps(gw.get("current")))
    st, d = data(call(base, f"/api/v1/apm/overview?hours=1&agent={HRMS_AGENT}", **h))
    hint = next((x for x in d.get("hints", []) if x.get("kind") == "web"), {})
    check("overview hint links to the log's setup guide",
          hint.get("anchor") == "setup-web-apmchk-hrms01-var-log-nginx-access-log", str(hint.get("anchor")))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    ap.add_argument("--email", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--keep", action="store_true", help="leave the rows in place (to look at the UI)")
    a = ap.parse_args()
    base = a.url.rstrip("/")
    st, body = call(base, "/api/v1/login", "POST", body={"email": a.email, "password": a.password})
    token = ((body or {}).get("data") or {}).get("access_token") if isinstance(body, dict) else None
    if not token:
        print("login failed:", st, body)
        return 1
    print(f"\nAPM ingest check → {base}\n")
    asyncio.run(cleanup())
    now = time.time()
    t0, rids, samples, rollups, status = build_web(now)
    check("agent parser: status ok for a full timing format", status["status"] == "ok", status["status"])
    check("agent rollup: 110 requests in the test minute",
          sum(r["count"] for r in rollups if r["ts"].startswith(iso(t0)[:16])) == 110)
    asyncio.run(push(now, t0, samples, rollups, status))
    ht0, hs, hr, hst = build_hrms(now)
    check("hrms01 parser: status no_timing, hint names the file and the Setup page",
          hst["status"] == "no_timing" and "/etc/nginx/nginx.conf" in (hst["hint"] or "") and "Setup" in (hst["hint"] or ""),
          hst["hint"])
    asyncio.run(push_hrms(now, ht0, hs, hr, hst))
    asyncio.run(put_cached_plan())
    asyncio.run(push_history(now))

    # WAF gateway: register, then ship timings with its token
    st, g = data(call(base, "/api/v1/waf/gateways", "POST", token=token, body={"name": GW}))
    gtok = (g or {}).get("token") if isinstance(g, dict) else None
    check("gateway registered", bool(gtok), str(st))
    recs = []
    for i, rid in enumerate(rids["ledger"]):
        ts = t0 + 2 + i
        recs.append({"ts": datetime.fromtimestamp(ts, timezone.utc).isoformat(), "request_id": rid, "host": SITE,
                     "client_ip": "203.0.113.9", "country": "SG", "method": "POST", "uri": "/api/ledger/post?x=1",
                     "status": 500 if i < 5 else 200, "rt": "3.012", "uct": "0.001", "uht": "2.950", "urt": "3.002",
                     "upstream": f"{WEB_IP}:443", "tls": "TLSv1.3", "bytes": 512, "ua": "Mozilla/5.0 apmchk"})
    for i, rid in enumerate(rids["orders"][:20]):
        recs.append({"ts": datetime.fromtimestamp(t0 + (i % 50), timezone.utc).isoformat(), "request_id": rid,
                     "host": SITE, "client_ip": f"198.51.100.{i % 5 + 1}", "method": "GET",
                     "uri": f"/api/orders?tenant={i}&q=secret", "status": 200, "rt": "0.212", "uct": "0.001",
                     "uht": "0.190", "urt": "0.202", "upstream": f"{WEB_IP}:443", "tls": "TLSv1.3", "bytes": 512})
    recs.append({"ts": datetime.fromtimestamp(t0 + 30, timezone.utc).isoformat(), "request_id": "apmchkblocked",
                 "host": SITE, "client_ip": "185.220.101.44", "country": "DE", "method": "GET",
                 "uri": "/wp-login.php?user=admin'--", "status": 403, "rt": "0.006", "hit": "ip_blocklist",
                 "hit_action": "block", "ua": "curl/8.4", "rules": [{"id": "942100", "msg": "SQL Injection"}],
                 "evidence": [
                     {"source": "/var/log/sentinel-waf/modsec_audit.json", "rule_id": "949110", "severity": "2",
                      "line": json.dumps({"message": "Inbound Anomaly Score Exceeded (Total Score: 5)",
                                          "details": {"ruleId": "949110"}}), "extra": {}},
                     {"source": "/var/log/sentinel-waf/modsec_audit.json", "rule_id": "942100", "severity": "2",
                      "line": json.dumps({"message": "SQL Injection Attack Detected via libinjection", "details": {
                          "ruleId": "942100", "data": "Matched Data: s&sos found within ARGS:user: admin'--"}}),
                      "extra": {"data": "Matched Data: s&sos found within ARGS:user: admin'--"}}]})
    st, r = call(base, "/api/v1/waf-gateway/timings", "POST", body=recs, headers={"X-Gateway-Token": gtok or "x"})
    check("gateway timings accepted", st == 200 and (r or {}).get("stored") == 31, f"{st} {r}")
    st, _ = call(base, "/api/v1/waf-gateway/timings", "POST", body=recs[:1], headers={"X-Gateway-Token": "wrong"})
    check("gateway timings need a valid token", st == 401, str(st))

    # pure math used by the endpoints
    from apm import analytics as A
    check("math: Apdex / p95 from buckets", A.apdex([0, 0, 0, 0, 100, 0, 0, 0, 10, 0, 0]) == 0.909
          and A.hist_percentile([0, 0, 0, 0, 100, 0, 0, 0, 10, 0, 0], 0.95) == 3350.0)
    check("math: burn rate and SLO state", A.burn_rate(5, 110, 99.0) == 4.55 and A.slo_state(15, 1, 80) == "page"
          and A.slo_state(2, 1.5, 80) == "ticket" and A.slo_state(0.5, 0.5, 90) == "ok")
    check("math: days to threshold", A.days_to_threshold(80, 2, 90) == 5.0 and A.days_to_threshold(95, 1, 90) == 0.0
          and A.days_to_threshold(50, -1, 90) is None)

    try:
        run_checks(base, token, t0, rids, samples)
    finally:
        if not a.keep:
            asyncio.run(cleanup())
    failed = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} APM checks passed" + (f" — {len(failed)} FAILED" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
