"""APM - the WebLogic dashboard (v9.7.0): one page per agent that runs WebLogic.

    health     the latest reading of the WebLogic monitor (AppServerEvents, server = weblogic): state, version,
               JVM heap, threads (hogging / stuck), JDBC data sources, deployments, findings - and its series
    requests   WebLogic's own HTTP access logs, per server (AdminServer, WLS_FORMS, WLS_REPORTS ...): the
               rollups and samples the agent sends with server = "weblogic" (apm_web_rollups / _requests)
    logs       each access log's state (ok / no request time / unreadable, with what to do) and the Error /
               Critical / STUCK lines of the WebLogic server logs (apm_request_evidence, component app)

Read-only; every number comes from stored rows. An agent without any of the three is not listed.
"""
from __future__ import annotations

import re
from datetime import timedelta
from typing import Optional

from sqlalchemy import and_, func, select

from apm import queries as Q
from apm import wls_errors as WE
from apm.analytics import hist_percentile
from models.apm_model import ApmRequestEvidence as E, ApmSources as S
from models.appserver_events_model import AppServerEvents as A

R, W = Q.R, Q.W
SERVER = "weblogic"
BEA = re.compile(r"<(BEA-\d{6})>")
LOG_SERVER = re.compile(r"[\\/]servers[\\/]([^\\/]+)[\\/]logs[\\/]")


def _avg(total, n) -> Optional[float]:
    return round(float(total) / n, 1) if n else None


def _stats(row) -> dict:
    hist = Q.hist_of(row)
    n = int(row.count or 0)
    return {"requests": n, "errors_5xx": int(row.e5 or 0), "errors_4xx": int(row.e4 or 0),
            "error_pct": round(100.0 * int(row.e5 or 0) / n, 2) if n else None,
            "timed": int(row.rt_n or 0), "avg_ms": _avg(row.rt_sum or 0, int(row.rt_n or 0)),
            "p95_ms": hist_percentile(hist, 0.95, row.rt_max), "max_ms": round(float(row.rt_max), 1) if row.rt_max is not None else None}


_COLS = lambda: [func.coalesce(func.sum(R.count), 0).label("count"), func.coalesce(func.sum(R.errors_5xx), 0).label("e5"),   # noqa: E731
                 func.coalesce(func.sum(R.errors_4xx), 0).label("e4"), func.coalesce(func.sum(R.rt_n), 0).label("rt_n"),
                 func.coalesce(func.sum(R.rt_sum), 0).label("rt_sum"), func.max(R.rt_max).label("rt_max"), *Q.hist_cols()]


async def agents(db, since) -> list[str]:
    """Agents that have a WebLogic monitor reading, WebLogic requests or a WebLogic access log."""
    out = set(a for (a,) in (await db.execute(select(A.agent_name).where(A.server == SERVER, A.timestamp >= since).distinct())).all())
    out |= set(a for (a,) in (await db.execute(select(R.agent_name).where(R.server == SERVER, R.timestamp >= since).distinct())).all())
    out |= set(a for (a,) in (await db.execute(select(S.agent_name).where(S.kind == "web", S.engine == SERVER).distinct())).all())
    return sorted(x for x in out if x)


def _health(r: A) -> dict:
    threads = r.threads if isinstance(r.threads, dict) else {}
    ds = ((getattr(r, "datasources", None) or {}).get("datasources") or []) if isinstance(getattr(r, "datasources", None), dict) else []
    deps = ((getattr(r, "deployments", None) or {}).get("deployments") or []) if isinstance(getattr(r, "deployments", None), dict) else []
    return {"service_name": r.service_name, "at": Q._iso(r.timestamp), "status": r.health_status, "state": r.server_state,
            "version": r.app_version, "server_name": r.target_name, "host": r.app_host, "port": r.app_port,
            "error": r.inspect_error, "heap_pct": r.heap_pct, "heap_used": r.heap_used, "gc_time_ms": r.gc_time_ms,
            "uptime_ms": r.uptime_ms, "threads": {k: threads.get(k) for k in ("thread_count", "idle", "hogging", "stuck", "queue_length",
                                                                               "pending_user_requests", "throughput")},
            "datasources": [{"name": d.get("name"), "state": d.get("state"), "active": d.get("active"), "capacity": d.get("capacity"),
                             "available": d.get("available"), "waiting": d.get("waiting"), "wait_high": d.get("wait_high"),
                             "leaked": d.get("leaked"), "failed_reserve": d.get("failed_reserve"), "delay_ms": d.get("delay_ms")}
                            for d in ds[:60] if isinstance(d, dict)],
            "deployments": [{"name": d.get("name"), "type": d.get("type"), "status": d.get("status"), "state": d.get("state"),
                             "sessions": d.get("sessions_open")} for d in deps[:120] if isinstance(d, dict)],
            "deployments_ok": r.deployments_ok, "deployments_total": r.deployments_total,
            "findings": [f for f in (getattr(r, "findings", None) or []) if isinstance(f, dict)][:30]
            if isinstance(getattr(r, "findings", None), list) else []}


def fresh_logs(logs: list[dict], minutes: int = 30) -> list[dict]:
    """The access logs the agent reports now. A log it stopped reporting (v9.7.3: the same file under another
    spelling of its folder, which older agents followed twice; a removed server) stays in the table of
    sources with an old time - it is left out as soon as at least one log is current."""
    from datetime import datetime, timezone

    def age(s):
        try:
            return (datetime.now(timezone.utc) - datetime.fromisoformat(str(s.get("updated_at")).replace("Z", "+00:00"))).total_seconds()
        except (TypeError, ValueError):
            return float("inf")
    cur = [s for s in logs if age(s) <= minutes * 60]
    return cur or logs


async def dashboard(db, hours: float, agent: Optional[str] = None) -> dict:
    since = Q.now() - timedelta(hours=hours)
    names = await agents(db, since)
    if not names:
        return {"window_hours": hours, "agents": [], "agent": None,
                "hint": "No agent reports a WebLogic server. On the agent's component page press Connect WebLogic (Admin Server "
                        "URL, user, password); its requests appear here once Set up APM for this domain is done."}
    agent = agent if agent in names else names[0]
    step = Q.step_seconds(hours)

    # ---- health ----
    sub = (select(A.service_name, func.max(A.timestamp).label("t")).where(A.agent_name == agent, A.server == SERVER, A.timestamp >= since)
           .group_by(A.service_name)).subquery()
    latest = (await db.execute(select(A).join(sub, and_(A.service_name == sub.c.service_name, A.timestamp == sub.c.t))
                               .where(A.agent_name == agent, A.server == SERVER).order_by(A.service_name))).scalars().all()
    b = Q.bucket(A.timestamp, step).label("b")
    hs = (await db.execute(select(b, func.avg(A.heap_pct), func.max(A.thread_count), func.max(A.datasource_wait_total))
                           .where(A.agent_name == agent, A.server == SERVER, A.timestamp >= since).group_by(b).order_by(b))).all()

    # ---- requests ----
    base = [R.timestamp >= since, R.agent_name == agent, R.server == SERVER]
    total = _stats((await db.execute(select(*_COLS()).where(*base))).one())
    per = [{"server": s, **_stats(row)} for s, row in
           [(r.site, r) for r in (await db.execute(select(R.site, *_COLS()).where(*base).group_by(R.site).order_by(R.site))).all()]]
    rb = Q.bucket(R.timestamp, step).label("b")
    series = [{"t": Q._iso(r.b), "server": r.site, **{k: v for k, v in _stats(r).items() if k in ("requests", "errors_5xx", "avg_ms", "p95_ms")}}
              for r in (await db.execute(select(rb, R.site, *_COLS()).where(*base).group_by(rb, R.site).order_by(rb))).all()]
    routes = []
    for r in (await db.execute(select(R.site, R.method, R.route, *_COLS()).where(*base).group_by(R.site, R.method, R.route)
                               .order_by(func.coalesce(func.sum(R.rt_sum), 0).desc(), func.sum(R.count).desc()).limit(25))).all():
        routes.append({"server": r.site, "method": r.method, "route": r.route, **_stats(r)})
    from apm import clients as CL                          # v9.14: the visitor's address, not the web server's
    srows = (await db.execute(select(W).where(W.timestamp >= since, W.agent_name == agent, W.server == SERVER,
                                              W.sample_reason.in_(("slow", "error")))
                              .order_by(W.timestamp.desc()).limit(50))).scalars().all()
    samples = [{"at": Q._iso(w.timestamp), "server": w.site, "method": w.method, "path": w.path, "status": w.status, "ms": w.rt_ms,
                "client_ip": w.client_ip, "reason": w.sample_reason, "request_id": w.request_id,
                "key": f"rid:{w.request_id}" if w.request_id else f"web:{w.id}"} for w in srows]
    await CL.apply_samples(db, agent, samples, [w.id for w in srows])
    trows = (await db.execute(select(W).where(W.timestamp >= since, W.agent_name == agent, W.server == SERVER,
                                              W.rt_ms.isnot(None)).order_by(W.rt_ms.desc()).limit(10))).scalars().all()
    slowest = [{"at": Q._iso(w.timestamp), "server": w.site, "method": w.method, "path": w.path, "status": w.status, "ms": w.rt_ms,
                "client_ip": w.client_ip, "request_id": w.request_id, "key": f"rid:{w.request_id}" if w.request_id else f"web:{w.id}"}
               for w in trows]
    await CL.apply_samples(db, agent, slowest, [w.id for w in trows])

    # ---- logs ----
    logs = fresh_logs([s for s in await Q.sources(db, agent) if s["kind"] == "web" and s.get("engine") == SERVER])
    lines = (await db.execute(select(E).where(E.agent_name == agent, E.component == "app", E.ts >= since, E.request_id.is_(None),
                                              E.line.like("####<%")).order_by(E.ts.desc()).limit(200))).scalars().all()
    errors, by_code = [], {}
    for ln in lines:
        m = BEA.search(ln.line or "")
        code = m.group(1) if m else None
        srv = LOG_SERVER.search(ln.source or "")
        extra = ln.extra if isinstance(ln.extra, dict) else {}
        key = (code or "no code", extra.get("subsystem"))
        by_code[key] = by_code.get(key, 0) + 1
        if len(errors) < 100:
            errors.append({"at": Q._iso(ln.ts), "server": srv.group(1) if srv else None, "severity": ln.severity, "code": code,
                           "subsystem": extra.get("subsystem"), "thread": extra.get("thread"), "line": (ln.line or "")[:2000],
                           "source": ln.source, "diagnosis": WE.diagnose(ln.line)})
    no_timing = [s for s in logs if s.get("status") == "no_timing"]
    hint = None
    if not latest and not logs:
        hint = "This agent has not sent a WebLogic reading in this window."
    elif not logs:
        hint = ("The agent has not found a WebLogic access log on this machine (servers/<name>/logs/access.log under the domain). "
                "Requests need agent 9.7.0 or newer running on the WebLogic machine.")
    elif total["requests"] == 0:
        hint = "No request was logged by WebLogic in this window." + (
            " WebLogic writes its access log in blocks: a quiet server shows a request up to a minute late." if hours <= 1 else "")
    elif no_timing and total["timed"] == 0:
        hint = ("Requests are counted but none has a time yet: " + ", ".join(sorted(str(s.get("site")) for s in no_timing)) +
                " still write(s) the old log format. Use Set up APM for this domain, then restart the server(s) WebLogic lists.")
    return {"window_hours": hours, "step_seconds": step, "agents": names, "agent": agent, "hint": hint,
            "health": [_health(r) for r in latest],
            "health_series": [{"t": Q._iso(t), "heap_pct": round(float(h), 1) if h is not None else None, "threads": th, "ds_waiting": dw}
                              for t, h, th, dw in hs],
            "requests": {"total": total, "servers": per, "series": series, "routes": routes, "samples": samples, "slowest": slowest},
            "logs": {"access": logs, "errors": errors, "error_total": len(lines),
                     "by_code": sorted(({"code": c, "subsystem": sub_, "count": n} for (c, sub_), n in by_code.items()),
                                       key=lambda x: -x["count"])[:15]}}
