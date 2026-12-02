"""APM - the trace of one request (v9.10.0): its SQL, its timeline and what to do about its slowness.

session_sql()  the statements of the database session(s) that served the request, from apm_db_session_sql
               (Oracle: which cursor each session last ran, to the second). How surely they belong to the
               request is said with every answer:
                   ecid     the session carried the request's ECID                      (the same request)
                   client   the Forms runtime of the request's client -> its session    (the same user session)
                   time     application sessions that executed in the request's seconds (may hold other requests)
                   none     nothing stored for those seconds, with the reason
waterfall()    the hops of the request on one time axis (network, WAF, web server, app server, database) with
               the statements placed at the second they ran.
advice()       what the numbers of THIS request point to, most likely first: [{title, why, do: [...], area}].

No span is invented: durations per hop are the measured ones; a statement's own time inside one request is not
known without SQL trace or an application agent - its mean time overall is shown and said to be that.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy import and_, or_, select

from apm import wls_errors as WE
from models.apm_model import ApmDbSessionSql as X, ApmFormsReports as FR, ApmSources

INTERNAL_USERS = {"SYS", "SYSTEM", "DBSNMP", "SYSMAN", "AUDSYS", "GSMADMIN_INTERNAL", "XDB", "WMSYS", "MDSYS", "CTXSYS",
                  "ORACLE_OCM", "APPQOSSYS", "OJVMSYS", "LBACSYS", "DVSYS"}
INTERNAL_SQL = re.compile(r"\b(dba_[a-z_]+|[gv]_?\$[a-z_]+|x\$[a-z_]+|dbms_[a-z_]+|sys\.[a-z_$]+|wri\$_|wrh\$_|obj\$|user\$|"
                          r"pg_catalog\.|pg_stat_[a-z_]+|information_schema\.|performance_schema\.)", re.I)
LOOPBACK = ("127.", "::1", "0:0:0:0:0:0:0:1", "localhost")
SLOW_MS = 500.0             # below this a request is not explained as "slow"
SLACK = 1.5                 # seconds: the database's "last active" clock has one-second steps


def is_internal(stmt) -> bool:
    """A statement of the database itself or of a monitoring session (RADIS's own included)."""
    extra = stmt.extra if isinstance(getattr(stmt, "extra", None), dict) else {}
    if extra.get("internal"):
        return True
    u = str(getattr(stmt, "user_name", None) or "").upper()
    if u in INTERNAL_USERS:
        return True
    return bool(not u and INTERNAL_SQL.search(str(getattr(stmt, "statement", "") or "")))


def _is_forms(path: Optional[str]) -> bool:
    return str(path or "").lower().startswith("/forms/")


def _pid(v: Optional[str]) -> str:
    return re.split(r"[:\s]", str(v or "").strip())[0]


def _ecid_match(a: Optional[str], b: Optional[str]) -> bool:
    a, b = str(a or "").strip(), str(b or "").strip()
    if len(a) < 12 or len(b) < 12:
        return False
    return a == b or a.startswith(b) or b.startswith(a)


def _row(x: X, start: datetime) -> dict:
    return {"at": x.timestamp.isoformat(), "offset_ms": round((x.timestamp - start).total_seconds() * 1000.0), "digest": x.digest,
            "statement": x.statement, "mean_ms": x.mean_ms, "module": x.module, "action": x.action}


async def session_sql(db, item: dict, start: datetime, end: datetime, svcs: set, web_agent: Optional[str]) -> dict:
    """{match, note, sessions: [{session_id, user_name, program, module, client_addr, client_pid, statements: [...]}], total}"""
    svc_f = or_(*[and_(X.agent_name == a, X.service_name == s) for a, s in svcs]) if svcs else None
    if svc_f is None:
        return {"match": "none", "note": "No monitored database is linked to this request.", "sessions": [], "total": 0}
    lo, hi = start - timedelta(seconds=SLACK), end + timedelta(seconds=SLACK)
    rid = item.get("request_id")
    rows, match = [], "none"
    if rid and not str(rid).startswith("apm-"):                     # 1. the same ECID
        cand = (await db.execute(select(X).where(svc_f, X.timestamp >= lo - timedelta(seconds=30), X.timestamp <= hi + timedelta(seconds=30),
                                                 X.ecid.isnot(None)).order_by(X.timestamp).limit(2000))).scalars().all()
        rows = [x for x in cand if _ecid_match(x.ecid, rid)]
        match = "ecid" if rows else "none"
    window = None
    if not rows:
        window = (await db.execute(select(X).where(svc_f, X.timestamp >= lo, X.timestamp <= hi).order_by(X.timestamp).limit(3000))).scalars().all()
    client = item.get("client_ip")
    if not rows and window and _is_forms(item.get("path")) and client and not str(client).startswith(LOOPBACK) and web_agent:
        fr = (await db.execute(select(FR).where(FR.agent_name == web_agent, FR.timestamp >= start - timedelta(minutes=10),    # 2. the Forms runtime
                                                FR.timestamp <= end + timedelta(minutes=10))                                   # of this client
                               .order_by(FR.timestamp.desc()).limit(8))).scalars().all()
        pids = {str(r.get("pid")) for f in fr for r in (f.forms_runtimes or []) if isinstance(r, dict) and r.get("client") == client and r.get("pid")}
        if pids:
            rows = [x for x in window if _pid(x.client_pid) in pids]
            match = "client" if rows else "none"
    if not rows and window:                                         # 3. by the seconds the request ran in
        forms = [x for x in window if "frmweb" in str(x.program or "").lower()]
        rows = forms if (_is_forms(item.get("path")) and forms) else window
        match = "time"
    by: dict = {}
    for x in rows:
        s = by.setdefault(x.session_id, {"session_id": x.session_id, "user_name": x.user_name, "program": x.program, "module": x.module,
                                         "client_addr": x.client_addr, "client_pid": x.client_pid, "ecid": x.ecid,
                                         "service_name": x.service_name, "agent_name": x.agent_name, "engine": x.engine, "statements": []})
        if not any(st["digest"] == x.digest and st["at"] == x.timestamp.isoformat() for st in s["statements"]):
            s["statements"].append(_row(x, start))
        s["module"] = s["module"] or x.module
    sessions = sorted(by.values(), key=lambda s: -len(s["statements"]))[:12]
    for s in sessions:
        s["statements"] = s["statements"][:40]
    total = sum(len(s["statements"]) for s in sessions)
    note = {
        "ecid": "These statements were executed by the database session that carried this request's ECID - the request's own SQL.",
        "client": f"These statements were executed by the Forms session of the client {client} (its frmweb process -> its database "
                  "session) in the seconds this request ran.",
        "time": ("Statements that application sessions executed in the seconds this request ran"
                 + (" (Forms runtime sessions only)" if _is_forms(item.get("path")) and rows and "frmweb" in str(rows[0].program or "").lower() else "")
                 + ". The request could not be tied to one session"
                 + (": the server saw it from " + str(client) + " (a proxy or the same machine), not from the user's own address"
                    if client and str(client).startswith(LOOPBACK) else "")
                 + ", so other requests' statements of the same seconds are in the list too. Each session is shown separately."),
    }.get(match)
    if match == "none":
        note = await _why_none(db, svcs, end)
    return {"match": match, "note": note, "sessions": sessions, "total": total}


async def _why_none(db, svcs: set, end: datetime) -> str:
    for a, s in sorted(svcs):
        src = (await db.execute(select(ApmSources).where(ApmSources.agent_name == a, ApmSources.kind == "dbsess", ApmSources.name == s))).scalars().first()
        if src is not None and src.status != "ok":
            return (f"The agent cannot read which statements each session executes on {s}: {(src.detail or {}).get('detail') or src.status}. "
                    f"{src.hint or ''}").strip()
        if src is None:
            has = (await db.execute(select(X.id).where(X.agent_name == a, X.service_name == s).limit(1))).scalar()
            if has is None:
                return (f"No per-session statements have been received for {s} yet. They come from agent 9.10.0 or newer on the machine "
                        f"that monitors the database (Oracle: V$OPEN_CURSOR; other engines are not read per session yet).")
    return ("No application session executed a statement in the seconds this request ran - the request did not use the database, "
            "or its statements ran in a session that had closed its cursors before the agent's next look (every 20 s).")


# ── the timeline ───────────────────────────────────────────────────────────────
HOPS = (("net", "Network", "net"), ("waf", "WAF gateway", "waf"), ("web", "Web server", "web"), ("app", "App server", "app"),
        ("db", "Database", "db"))


def waterfall(item: dict, start: datetime, end: datetime, sql: Optional[dict]) -> dict:
    """Bars on one axis from the request's first to its last millisecond. The order is the path of the request;
    a hop without a measured time has ms = None and is drawn as a marker."""
    g, w, d, app = item.get("gateway") or {}, item.get("web") or {}, item.get("db") or {}, item.get("app") or {}
    total = max(float(w.get("rt_ms") or 0), float(g.get("rt_ms") or 0), 0.0)
    wls = (w.get("server") or "") == "weblogic"
    db_ms = float(d.get("est_ms") or 0) if d else 0.0
    up = (float(w["rt_ms"]) if wls and w.get("rt_ms") is not None else
          float(w["urt_ms"]) if w.get("urt_ms") is not None else
          float(app["measured_ms"]) if app.get("measured_ms") is not None else None)
    ms = {"net": None, "waf": None, "web": None, "app": None, "db": None}
    if g:
        ms["net"] = float(g.get("uct_ms") or 0) or None
        if g.get("rt_ms") is not None and g.get("urt_ms") is not None:
            ms["waf"] = max(float(g["rt_ms"]) - float(g["urt_ms"]), 0.0)
    if w.get("rt_ms") is not None:
        if up is not None:
            db_ms = min(db_ms, up)
            ms["app"] = max(up - db_ms, 0.0)
            ms["web"] = None if wls else max(float(w["rt_ms"]) - up, 0.0)
        else:
            db_ms = min(db_ms, float(w["rt_ms"]))
            ms["web"] = max(float(w["rt_ms"]) - db_ms, 0.0)
    ms["db"] = db_ms or None
    spans, cursor = [], 0.0
    for key, label, tier in HOPS:
        v = ms[key]
        hop = (item.get("hops") or {}).get(key) if isinstance(item.get("hops"), dict) else None
        spans.append({"key": key, "label": label, "tier": tier, "start_ms": round(cursor, 1), "ms": round(v, 1) if v is not None else None,
                      "state": (hop or {}).get("state")})
        cursor += v or 0.0
    marks = []
    for s in (sql or {}).get("sessions") or []:
        for st in s["statements"]:
            marks.append({"offset_ms": max(0, min(st["offset_ms"], round(total))) if total else 0, "at": st["at"], "digest": st["digest"],
                          "statement": st["statement"], "mean_ms": st["mean_ms"], "session_id": s["session_id"],
                          "program": s.get("program"), "module": st.get("module") or s.get("module")})
    marks.sort(key=lambda m: (m["offset_ms"], m["digest"] or ""))
    timed = w.get("rt_ms") is not None or g.get("rt_ms") is not None
    return {"total_ms": round(total, 1) if total else (0.0 if timed else None), "start": start.isoformat(), "end": end.isoformat(), "spans": spans,
            "sql": marks[:60], "sql_match": (sql or {}).get("match"), "modules": modules(sql),
            "note": "Hop times are the measured ones. A statement is placed at the second its session ran it (the database's clock "
                    "has one-second steps); its bar is its mean time over all executions, not its time in this request."}


def modules(sql: Optional[dict]) -> list[dict]:
    """v9.11.0 - which program and module (Oracle Forms: the form) the statements came from: per module the
    sessions, statements and the sum of the statements' mean times, largest first."""
    by: dict = {}
    for s in (sql or {}).get("sessions") or []:
        for st in s["statements"]:
            k = (st.get("module") or s.get("module") or "(no module)", s.get("program") or "(unknown program)")
            m = by.setdefault(k, {"module": k[0], "program": k[1], "sessions": set(), "statements": 0, "distinct": set(), "mean_ms": 0.0,
                                  "slowest": None, "user_name": s.get("user_name"), "client_addr": s.get("client_addr")})
            m["sessions"].add(s["session_id"])
            m["statements"] += 1
            m["distinct"].add(st["digest"])
            m["mean_ms"] += float(st.get("mean_ms") or 0)
            if m["slowest"] is None or (st.get("mean_ms") or 0) > (m["slowest"].get("mean_ms") or 0):
                m["slowest"] = {"digest": st["digest"], "statement": st["statement"], "mean_ms": st.get("mean_ms")}
    out = [{**m, "sessions": len(m["sessions"]), "distinct": len(m["distinct"]), "mean_ms": round(m["mean_ms"], 1)} for m in by.values()]
    return sorted(out, key=lambda m: -m["mean_ms"])[:20]


# ── what to do ────────────────────────────────────────────────────────────────
def _share(part: Optional[float], total: Optional[float]) -> float:
    return (float(part or 0) / float(total)) if total else 0.0


def advice(item: dict, wf: dict, sql: Optional[dict], evidence_lines: Optional[list] = None) -> list[dict]:
    """Findings for this request, most likely first. Every finding names the number it rests on."""
    out: list[dict] = []
    total = wf.get("total_ms") or 0.0
    ms = {s["key"]: s["ms"] for s in wf["spans"]}
    w, d, app = item.get("web") or {}, item.get("db") or {}, item.get("app") or {}
    a = app.get("appserver") or {}
    path = str(item.get("path") or "")
    status = item.get("status") or 0

    def add(area, title, why, do):
        out.append({"area": area, "title": title, "why": why, "do": [x for x in do if x]})

    def pct(k):
        return round(100 * _share(ms.get(k), total))

    # errors first: a failed request is not a slow request
    if isinstance(status, int) and status >= 500:
        add("error", f"The request failed with status {status}",
            "A 5xx answer comes from the server side: the application threw an error, or the server behind did not answer.",
            ["Open the App server and Web server pages of this request: the error lines of that moment are listed there, each with "
             "its meaning.", "A 502 / 503 / 504 means the server behind did not answer in time: look at its state (APM -> WebLogic -> Servers)."])
    for ln in (evidence_lines or [])[:40]:
        for e in WE.explain(str(ln.get("line") if isinstance(ln, dict) else ln), limit=2):
            if e["code"] in ("BEA-101020", "ConnRefused") or any(o["title"] == e["title"] for o in out):
                continue
            add(e["area"], f"{e['code']}: {e['title']}", e["cause"], e["fix"])
    # blocked in the database
    blocked = [x for x in (d.get("live") or []) if x.get("blocked_by")]
    if blocked:
        b = blocked[0]
        add("database", "A database session of this request waited for a lock",
            f"Session {b.get('session_id')} was blocked by session {b.get('blocked_by')} ({b.get('wait_event') or 'row lock'}) while this request ran.",
            ["Open the Database page of this request: the blocked statement is listed under Caught while running.",
             "Find what the blocking session is doing (DB health -> Sessions) and let it commit, or end it there if it was forgotten.",
             "If it happens often, the transaction that holds the lock is too long: commit sooner in the application."])
    stm = [s for s in (d.get("statements") or []) if not s.get("internal")]
    top = max(stm, key=lambda s: s.get("total_ms") or 0, default=None)
    sess_sql = [st for s in (sql or {}).get("sessions") or [] for st in s["statements"]]
    slow_sess = max(sess_sql, key=lambda s: s.get("mean_ms") or 0, default=None)
    slow = total >= SLOW_MS                                     # hop shares only explain a request that was slow
    if slow and _share(ms.get("db"), total) >= 0.4:
        cand = slow_sess if slow_sess and (slow_sess.get("mean_ms") or 0) >= 50 else top
        why = f"{pct('db')} % of this request's {round(total)} ms is database time."
        do = []
        if cand:
            why += f" The slowest statement linked to it: {str(cand.get('statement'))[:140]} (mean {round(cand.get('mean_ms') or 0)} ms)."
            do.append("Press Show execution plan for that statement on the Database page: a TABLE ACCESS FULL on a large table, or a "
                      "high row estimate that is wrong, is the usual reason.")
        do += ["An index on the columns of its WHERE / JOIN conditions, or fresh optimizer statistics (DBMS_STATS.GATHER_TABLE_STATS), "
               "usually brings it down.",
               "If the statement is fast alone but runs very often per request, the application calls it in a loop: fetch the rows in one statement."]
        for f in (cand or {}).get("findings") or []:
            do.append(f"The collector flagged it: {f}.")
        add("database", "Most of the time is in the database", why, do)
    elif slow and _share(ms.get("app"), total) >= 0.5:
        heap = a.get("heap_pct")
        if heap is not None and heap >= 85:
            add("memory", "The application server's heap is nearly full",
                f"{pct('app')} % of the time is in the application server and its JVM heap was {round(heap)} % used: the JVM spends its "
                f"time in garbage collection, which stops every request.",
                ["Raise -Xmx of this server (Servers -> Server Start -> Arguments, or setUserOverrides) and restart it in a quiet moment.",
                 "If the heap climbs back within hours, something keeps objects: take a heap dump and look for the growing class."])
        if (a.get("stuck_threads") or 0) > 0 or (a.get("hogging_threads") or 0) > 0:
            add("threads", "Threads of the application server are stuck or hogging",
                f"{a.get('stuck_threads') or 0} stuck and {a.get('hogging_threads') or 0} hogging thread(s) were reported when this request ran: requests wait "
                f"behind them.",
                ["APM -> WebLogic -> Logs and errors: the STUCK lines show where each thread waits (database, another system).",
                 "Fix that cause; a server with many stuck threads needs a restart to free them."])
        if (a.get("datasource_wait_total") or 0) > 0:
            add("database", "Requests wait for a free database connection",
                f"{a.get('datasource_wait_total')} request(s) were waiting for a JDBC connection: the pool is too small or connections are not given back.",
                ["Raise Maximum Capacity of the data source (Services -> Data Sources -> Connection Pool).",
                 "Leaked connections (APM -> WebLogic -> JDBC data sources) mean the application does not close them."])
        if _is_forms(path):
            add("forms", "The time is inside the Forms runtime, not in WebLogic itself",
                f"{pct('app')} % of the time is on the application-server hop and only {pct('db')} % is attributed to the database. For "
                f"/forms/lservlet the servlet only passes the message to the user's Forms runtime (frmweb) and waits for its answer: the "
                f"time is the form's own work - its triggers and PL/SQL, and the SQL it sends over its own database session.",
                [("Look at the statements of the Forms session on the Database page of this request: " +
                  (f"the slowest one has a mean of {round(slow_sess.get('mean_ms') or 0)} ms." if slow_sess else "none were recorded for these seconds."))
                 if sql and sql.get("match") != "none" else
                 "Per-session statements are not collected yet for this database: update the agent that monitors it to 9.10.0.",
                 "A form that runs a query per record (POST-QUERY triggers) is slow with many rows: reduce the records fetched, or join "
                 "the lookups into the block's query.",
                 "If every form is slow at the same time, look at the machine: CPU and memory of the frmweb processes (APM -> Forms & Reports)."])
        elif "/reports/" in path.lower():
            add("reports", "The time is the report's own run",
                f"{pct('app')} % of the time is on the application-server hop: rwservlet waits until the Reports engine has produced the output.",
                ["Look at the report's query on the Database page of this request and at the Reports job queue (APM -> Forms & Reports): "
                 "a queued job waits for a free engine.", "Raise the number of engines (maxengine) if jobs queue while the machine is idle."])
        elif not out:
            add("application", "The time is in the application's own code",
                f"{pct('app')} % of the time is on the application-server hop and little of it is database time.",
                ["Take Trace (thread dump) on the App server page while the request is slow: the threads show the method it is in.",
                 "Calls to other systems (web services, files, mail) made by the application are part of this time: check their answers.",
                 "Method-level timing needs an application agent (OpenTelemetry Java agent); RADIS does not instrument the code."])
    elif slow and _share(ms.get("web"), total) >= 0.6 and (w.get("server") or "") in ("nginx", "apache"):
        add("web", "The time is in the web server itself",
            f"{pct('web')} % of the time is the web server's own (not the server behind it).",
            ["A large answer to a slow client counts here: the web server waits until the client has taken the bytes "
             f"({w.get('bytes') or 0} bytes in this answer).",
             "For static files check the disk; for many slow uploads / downloads the client's line is the limit, not the server."])
    elif slow and _share(ms.get("web"), total) >= 0.6 and (w.get("server") or "") == "iis":
        add("application", "The time is inside IIS and the application it runs",
            f"{pct('web')} % of the time is on the IIS hop, which includes the ASP.NET application (IIS logs one time for both).",
            ["Look at the worker process (w3wp.exe) CPU and memory at that time, and at the SQL on the Database page.",
             "An application pool that just recycled is slow on its first requests (compilation): check the recycle time."])
    if slow and _share(ms.get("waf"), total) >= 0.4:
        add("waf", "The time is at the WAF gateway",
            f"{pct('waf')} % of the time is at the gateway: TLS, the rule checks and sending the answer to the client.",
            ["A slow client line shows here too. If every request shows it, look at the gateway's CPU (WAF -> Gateways)."])
    if not out and total:
        slowest = max(((k, v) for k, v in ms.items() if v), key=lambda x: x[1], default=None)
        add("info", "No single cause stands out" if slow else "This request was not slow",
            f"The request took {round(total)} ms" + (f"; its largest part is {dict((k, l) for k, l, _ in HOPS)[slowest[0]]} with {round(slowest[1])} ms" if slowest else "") + ".",
            ["Compare with the same path's usual time (APM -> Overview -> the path's 95th percentile): a single slow request among "
             "fast ones is usually a busy moment, not a fault."])
    if not total and wf.get("total_ms") == 0.0:
        add("info", "This hop logged the request as taking 0 ms",
            f"The {'web server' if (w.get('server') or '') != 'weblogic' else 'application server'} that wrote this line measured less than one "
            f"millisecond (or its log format records whole seconds). For a request passed on to another server this line is the proxy's; "
            f"the time is on the line of the server behind it.",
            ["Open the same request on the server behind it: Request flow, same time and path, the WebLogic line.",
             "If every request of this web server shows 0 ms, its log format records seconds (%T) instead of microseconds (%D): "
             "APM -> Setup -> the web server -> Configure now."])
    elif not total:
        add("setup", "This request has no time",
            "Its access log does not record the request time, so no hop can be measured.",
            ["APM -> Setup shows the log-format change for this server (Configure now)."])
    return out[:6]


# ── one statement, in full ────────────────────────────────────────────────────
async def sql_detail(db, agent: str, service: str, digest: str, hours: int = 24) -> dict:
    """v9.11.0 - everything stored about one statement of one database: totals over the window (executions,
    elapsed, mean per execution, rows, buffer gets, disk reads), the same per collection interval, which
    sessions / programs / modules ran it and when, and the sessions running it now."""
    from datetime import datetime, timezone
    from sqlalchemy import func
    from models.apm_model import ApmDbStatements as S, ApmDbLive as L
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=hours)
    f = [S.agent_name == agent, S.service_name == service, S.digest == digest, S.timestamp >= since]
    rows = (await db.execute(select(S).where(*f).order_by(S.timestamp.desc()).limit(2000))).scalars().all()
    calls = sum(int(r.calls or 0) for r in rows)
    total = sum(float(r.total_ms or 0) for r in rows)
    extra_sum: dict = {}
    for r in rows:
        for k, v in ((r.extra or {}) if isinstance(r.extra, dict) else {}).items():
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                extra_sum[k] = extra_sum.get(k, 0) + v
    newest = rows[0] if rows else None
    sx = (await db.execute(select(X).where(X.agent_name == agent, X.service_name == service, X.digest == digest, X.timestamp >= since)
                           .order_by(X.timestamp.desc()).limit(3000))).scalars().all()
    by_sess, by_mod = {}, {}
    for x in sx:
        s = by_sess.setdefault(x.session_id, {"session_id": x.session_id, "user_name": x.user_name, "program": x.program, "module": x.module,
                                              "client_addr": x.client_addr, "client_pid": x.client_pid, "executions_seen": 0,
                                              "first": x.timestamp, "last": x.timestamp})
        s["executions_seen"] += 1
        s["first"], s["last"] = min(s["first"], x.timestamp), max(s["last"], x.timestamp)
        k = (x.module or "(no module)", x.program or "(unknown program)")
        m = by_mod.setdefault(k, {"module": k[0], "program": k[1], "executions_seen": 0, "sessions": set(), "last": x.timestamp})
        m["executions_seen"] += 1
        m["sessions"].add(x.session_id)
        m["last"] = max(m["last"], x.timestamp)
    live = (await db.execute(select(L).where(L.agent_name == agent, L.service_name == service, L.digest == digest,
                                             L.timestamp >= now - timedelta(seconds=90)).order_by(L.timestamp.desc()).limit(50))).scalars().all()
    seen_live, running = set(), []
    for x in live:
        if x.session_id in seen_live:
            continue
        seen_live.add(x.session_id)
        running.append({"session_id": x.session_id, "user_name": x.user_name, "client_addr": x.client_addr, "state": x.state,
                        "wait_event": x.wait_event, "blocked_by": x.blocked_by, "elapsed_ms": x.elapsed_ms, "program": x.program, "seen_at": x.timestamp.isoformat()})
    statement = (newest.statement if newest else None) or (sx[0].statement if sx else None)
    return {"agent_name": agent, "service_name": service, "digest": digest, "engine": (newest.engine if newest else (sx[0].engine if sx else None)),
            "statement": statement, "window_hours": hours, "found": bool(rows or sx),
            "internal": bool(newest is not None and is_internal(newest)), "user_name": newest.user_name if newest else None,
            "totals": {"executions": calls, "elapsed_ms": round(total, 1), "mean_ms": round(total / calls, 3) if calls else None,
                       "max_mean_ms": round(max((float(r.mean_ms or 0) for r in rows), default=0.0), 3) if rows else None,
                       "rows": sum(int(getattr(r, "rows", 0) or 0) for r in rows) if rows and hasattr(S, "rows") else None,
                       "intervals": len(rows), **{k: round(v, 1) for k, v in extra_sum.items() if k in ("buffer_gets", "disk_reads", "shared_blks_read", "rows_examined")}},
            "findings": sorted({f for r in rows[:50] for f in (getattr(r, "findings", None) or []) if isinstance(f, str)}),
            "plan_hash": ((newest.extra or {}).get("plan_hash_value") if newest is not None and isinstance(newest.extra, dict) else None),
            "series": [{"t": r.timestamp.isoformat(), "executions": int(r.calls or 0), "elapsed_ms": round(float(r.total_ms or 0), 1),
                        "mean_ms": round(float(r.mean_ms or 0), 3) if r.mean_ms is not None else None} for r in rows[:300]][::-1],
            "sessions": sorted(({**s, "first": s["first"].isoformat(), "last": s["last"].isoformat()} for s in by_sess.values()),
                               key=lambda s: -s["executions_seen"])[:50],
            "modules": sorted(({**m, "sessions": len(m["sessions"]), "last": m["last"].isoformat()} for m in by_mod.values()),
                              key=lambda m: -m["executions_seen"])[:30],
            "running": running,
            "note": ("Executions and elapsed time are the database's own counters per collection interval (about a minute), summed over the "
                     "window. \"Seen\" counts are the agent's 20-second looks at each session, not every execution.")}
