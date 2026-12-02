"""WebLogic health rules, evaluated by detections.engine.sweep() (v9.11.0).

They read what the agents already send - the WebLogic health readings (app_server_events, server = weblogic)
and the server-log error lines (apm_request_evidence) - so no new collection is needed.

    WLS-SERVER-DOWN       the monitored WebLogic stopped answering / is not RUNNING, or its health is failed
    WLS-STUCK-THREADS     stuck threads reported (>= threshold)
    WLS-HEAP-HIGH         JVM heap above the threshold in every reading of the last minutes
    WLS-DATASOURCE        a JDBC data source is not Running, or requests wait for a connection (leaks: off by default)
    WLS-DEPLOYMENT-FAILED a deployment is not Active / its health is not ok
    WLS-ERROR-BURST       many <Error>/<Critical> lines in the server log, or one line of a critical kind
                          (out of memory, deadlock, boot identity, file lock, subsystem failed)

Alerts land in the SOC feed with agent_name = the agent and entity "weblogic:<service>[:<what>]"; the detail
names the numbers and, from apm/wls_errors.py, what usually solves it. Delivery follows the alert routing
like every other rule. Thresholds are the rule's params (Detection rules, or APM -> WebLogic -> Alerts).
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

WLS_RULES = [
    {"rule_id": "WLS-SERVER-DOWN", "name": "WebLogic server down or failed", "category": "weblogic", "severity": 5, "technique": None,
     "description": "The monitored WebLogic server has sent no healthy reading for the configured minutes, or reports a state other "
                    "than RUNNING / a failed health. Its applications are not served. One alert per server per window.",
     "params": {"minutes": 5, "window_minutes": 30}},
    {"rule_id": "WLS-STUCK-THREADS", "name": "WebLogic stuck threads", "category": "weblogic", "severity": 4, "technique": None,
     "description": "WebLogic reports stuck threads (a request running longer than Stuck Thread Max Time, 600 s by default) at or "
                    "above the threshold. Requests queue behind them. Take a thread dump (APM -> WebLogic -> Servers) to see where "
                    "each one waits.",
     "params": {"threads": 1, "window_minutes": 30}},
    {"rule_id": "WLS-HEAP-HIGH", "name": "WebLogic JVM heap nearly full", "category": "weblogic", "severity": 3, "technique": None,
     "description": "The JVM heap stayed above the threshold in every reading of the last minutes: the server spends its time in "
                    "garbage collection and may fail with OutOfMemoryError.",
     "params": {"percent": 90, "minutes": 10, "window_minutes": 60}},
    {"rule_id": "WLS-DATASOURCE", "name": "WebLogic JDBC data source problem", "category": "weblogic", "severity": 4, "technique": None,
     "description": "A JDBC data source is not Running, requests are waiting for a connection, or connections leak. The application "
                    "cannot reach its database or is slowed by the pool.",
     "params": {"waiting": 1, "leaked": 0, "window_minutes": 30}},
    {"rule_id": "WLS-DEPLOYMENT-FAILED", "name": "WebLogic deployment not active", "category": "weblogic", "severity": 4, "technique": None,
     "description": "An application or library of the domain is not in the state Active, or its health is not ok.",
     "params": {"window_minutes": 60}},
    {"rule_id": "WLS-ERROR-BURST", "name": "WebLogic server-log errors", "category": "weblogic", "severity": 3, "technique": None,
     "description": "The WebLogic server log shows many <Error> / <Critical> lines in the last minutes, or a single line of a "
                    "critical kind (OutOfMemoryError, deadlock, boot identity not valid, file lock, subsystem failed). The alert "
                    "names the most frequent code with what usually solves it.",
     "params": {"minutes": 15, "errors": 20, "window_minutes": 60}},
]

CRITICAL = re.compile(r"OutOfMemoryError|BEA-000394|deadlock detected|BEA-090402|BEA-141281|BEA-000386|BEA-000362|BEA-000383|BEA-090870")
BEA = re.compile(r"<(BEA-\d{6})>")
OK_STATES = {"RUNNING"}
OK_HEALTH = {"ok", "healthy", "running", "good", None, ""}


def _on(rules, rid):
    r = rules.get(rid)
    return r if (r and r["enabled"]) else None


def _fix(text: str) -> str:
    from apm import wls_errors as WE
    ex = WE.explain(text, limit=1)
    return f" {ex[0]['title']}: {ex[0]['fix'][0]}" if ex else ""


async def check_weblogic(db, rules: dict, raise_alert) -> int:
    if not any(_on(rules, r["rule_id"]) for r in WLS_RULES):
        return 0
    from models.appserver_events_model import AppServerEvents as A
    from models.apm_model import ApmRequestEvidence as E
    now = datetime.now(timezone.utc)
    raised = 0
    seen = (await db.execute(select(A.agent_name, A.service_name, func.max(A.timestamp)).where(
        A.server == "weblogic", A.timestamp >= now - timedelta(hours=24)).group_by(A.agent_name, A.service_name))).all()
    for agent, svc, last in seen:
        if last is not None and last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        ent = f"weblogic:{svc}"
        r = (await db.execute(select(A).where(A.agent_name == agent, A.service_name == svc, A.server == "weblogic")
                              .order_by(A.timestamp.desc()).limit(1))).scalars().first()
        if r is None:
            continue
        # --- down / failed
        rule = _on(rules, "WLS-SERVER-DOWN")
        if rule:
            mins = float(rule["params"].get("minutes", 5))
            silent = (now - last).total_seconds() / 60.0 if last else None
            state = str(r.server_state or "").upper()
            health = str(r.health_status or "").lower() or None
            why = None
            if silent is not None and mins <= silent < 24 * 60:
                why = f"no reading for {int(silent)} min (last at {last.strftime('%H:%M')} UTC)" + (f": {r.inspect_error}" if r.inspect_error else "")
            elif r.inspect_error and not state:
                why = f"the Administration Server cannot be asked: {str(r.inspect_error)[:300]}"
            elif state and state not in OK_STATES:
                why = f"state {state}"
            elif health in ("failed", "critical", "overloaded"):
                why = f"health {health}"
            if why and await raise_alert(db, "WLS-SERVER-DOWN", rule, agent, ent,
                                         f"WebLogic '{svc}' on {agent} is not serving: {why}. Check the server under APM -> WebLogic -> "
                                         f"Servers; a failed start is explained there." + _fix(str(r.inspect_error or "")),
                                         category="weblogic", phase="Impact"):
                raised += 1
        fresh = last is not None and (now - last) <= timedelta(minutes=15)
        if not fresh:
            continue
        th = r.threads if isinstance(r.threads, dict) else {}
        # --- stuck threads
        rule = _on(rules, "WLS-STUCK-THREADS")
        stuck = int(th.get("stuck") or 0)
        if rule and stuck >= int(rule["params"].get("threads", 1)):
            if await raise_alert(db, "WLS-STUCK-THREADS", rule, agent, ent,
                                 f"WebLogic '{svc}' on {agent} reports {stuck} stuck thread(s)"
                                 + (f" and {th.get('hogging')} hogging" if th.get("hogging") else "")
                                 + f" (queue {th.get('queue_length') or 0}). Requests wait behind them. Take a thread dump under APM -> "
                                   f"WebLogic -> Servers: it shows the application line each thread waits in and what it waits for "
                                   f"(database, another system, a lock).", count=stuck, category="weblogic", phase="Impact"):
                raised += 1
        # --- heap
        rule = _on(rules, "WLS-HEAP-HIGH")
        if rule and r.heap_pct is not None:
            pct, mins = float(rule["params"].get("percent", 90)), float(rule["params"].get("minutes", 10))
            lo, n = (await db.execute(select(func.min(A.heap_pct), func.count()).where(
                A.agent_name == agent, A.service_name == svc, A.server == "weblogic", A.timestamp >= now - timedelta(minutes=mins),
                A.heap_pct.isnot(None)))).one()
            if n and n >= 2 and lo is not None and float(lo) >= pct:
                if await raise_alert(db, "WLS-HEAP-HIGH", rule, agent, ent,
                                     f"The JVM heap of WebLogic '{svc}' on {agent} stayed at or above {int(pct)} % for {int(mins)} min "
                                     f"(now {round(float(r.heap_pct))} %, lowest {round(float(lo))} % in {n} readings). The server spends its time in "
                                     f"garbage collection. Raise -Xmx of the server (Server Start -> Arguments) and restart it in a quiet moment; "
                                     f"if it climbs back within hours, take a heap dump and look for the growing class.",
                                     category="weblogic", phase="Impact"):
                    raised += 1
        # --- data sources
        rule = _on(rules, "WLS-DATASOURCE")
        if rule:
            ds = ((r.datasources or {}).get("datasources") or []) if isinstance(r.datasources, dict) else []
            for d in ds:
                if not isinstance(d, dict) or not d.get("name"):
                    continue
                probs = []
                st = str(d.get("state") or "")
                if st and st.lower() not in ("running", "active"):
                    probs.append(f"state {st}")
                if int(d.get("waiting") or 0) >= int(rule["params"].get("waiting", 1)):
                    probs.append(f"{d.get('waiting')} request(s) waiting for a connection ({d.get('active')}/{d.get('capacity')} in use)")
                lk = int(rule["params"].get("leaked", 0) or 0)                 # 0 = off: WebLogic counts leaks since the server started
                if lk and int(d.get("leaked") or 0) >= lk:
                    probs.append(f"{d.get('leaked')} leaked connection(s)")
                if probs and await raise_alert(db, "WLS-DATASOURCE", rule, agent, f"{ent}:{d['name']}",
                                               f"JDBC data source '{d['name']}' of WebLogic '{svc}' on {agent}: {'; '.join(probs)}. "
                                               f"Not Running = the database cannot be reached (test it under Services -> Data Sources -> "
                                               f"Monitoring -> Testing; an ORA- code there says why). Waiting = raise Maximum Capacity or find "
                                               f"the slow statement. Leaked = the application does not close its connections.",
                                               category="weblogic", phase="Impact"):
                    raised += 1
        # --- deployments
        rule = _on(rules, "WLS-DEPLOYMENT-FAILED")
        if rule:
            deps = ((r.deployments or {}).get("deployments") or []) if isinstance(r.deployments, dict) else []
            bad = [d for d in deps if isinstance(d, dict) and d.get("name") and (
                (d.get("state") and "ACTIVE" not in str(d.get("state")).upper()) or
                (d.get("status") and str(d.get("status")).lower() in ("failed", "error", "critical")))]
            for d in bad[:10]:
                if await raise_alert(db, "WLS-DEPLOYMENT-FAILED", rule, agent, f"{ent}:{d['name']}",
                                     f"Deployment '{d['name']}' of WebLogic '{svc}' on {agent} is {d.get('state') or 'not active'}"
                                     + (f", status {d.get('status')}" if d.get("status") else "")
                                     + ". The reason is in the server log at its start (APM -> WebLogic -> Logs and errors: BEA-149205 / "
                                       "BEA-149231 with the exception). Start it again under Deployments -> Control after fixing that.",
                                     category="weblogic", phase="Impact"):
                    raised += 1
    # --- server-log errors (per agent)
    rule = _on(rules, "WLS-ERROR-BURST")
    if rule:
        mins, need = float(rule["params"].get("minutes", 15)), int(rule["params"].get("errors", 20))
        rows = (await db.execute(select(E.agent_name, E.line, E.severity).where(
            E.component == "app", E.ts >= now - timedelta(minutes=mins), E.line.like("####<%"),
            E.severity.in_(("error", "critical", "fatal", "emergency", "alert"))).order_by(E.ts.desc()).limit(3000))).all()
        by_agent: dict = {}
        for agent, line, sev in rows:
            a = by_agent.setdefault(agent, {"n": 0, "codes": {}, "critical": None, "sample": {}})
            a["n"] += 1
            m = BEA.search(line or "")
            code = m.group(1) if m else "no code"
            a["codes"][code] = a["codes"].get(code, 0) + 1
            a["sample"].setdefault(code, line)
            if a["critical"] is None and CRITICAL.search(line or ""):
                a["critical"] = line
        for agent, a in by_agent.items():
            if a["n"] < need and not a["critical"]:
                continue
            top = sorted(a["codes"].items(), key=lambda kv: -kv[1])[:3]
            lead = a["critical"] or a["sample"][top[0][0]]
            detail = (f"WebLogic on {agent}: {a['n']} error line(s) in the server log in {int(mins)} min"
                      + (" - including a critical one" if a["critical"] else "") + ". Most frequent: "
                      + ", ".join(f"{c} ({n})" for c, n in top) + f". Line: {str(lead)[:400]}." + _fix(str(lead))
                      + " All lines with their meaning: APM -> WebLogic -> Logs and errors.")
            if await raise_alert(db, "WLS-ERROR-BURST", rule, agent, "weblogic:server-log", detail, count=a["n"],
                                 category="weblogic", phase="Impact"):
                raised += 1
    return raised
