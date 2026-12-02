"""APM - the WebLogic report (v9.11.0): what an operations team reads every morning.

build_report(db, hours, agent)  per WebLogic agent: the servers' state now, requests / errors / slowest
                                requests of the window, stuck threads and heap (worst reading), data sources,
                                deployments not active, the server-log errors by code with what each means,
                                the WebLogic alerts raised, and "attention" - the lines that need a person.
build_pdf(rep) / summary_text(rep)  for the report scheduler (compliance/scheduler.py, report type "weblogic").
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional
from xml.sax.saxutils import escape

from sqlalchemy import func, select

from apm import weblogic as WL
from apm import wls_errors as WE


async def build_report(db, hours: int = 24, agent: Optional[str] = None) -> dict:
    from models.appserver_events_model import AppServerEvents as A
    from models.security_alert_model import SecurityAlerts as SA
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=hours)
    agents = [a for a in await WL.agents(db, since) if not agent or a == agent]
    out = []
    for ag in agents:
        d = await WL.dashboard(db, hours, ag)
        worst = (await db.execute(select(func.max(A.heap_pct), func.max(A.thread_count)).where(
            A.agent_name == ag, A.server == "weblogic", A.timestamp >= since))).one()
        stuck_max = 0
        for (th,) in (await db.execute(select(A.threads).where(A.agent_name == ag, A.server == "weblogic", A.timestamp >= since)
                                       .order_by(A.timestamp.desc()).limit(2000))).all():
            if isinstance(th, dict):
                stuck_max = max(stuck_max, int(th.get("stuck") or 0))
        codes = []
        for c in (d["logs"].get("by_code") or [])[:12]:
            ex = WE.explain(str(c.get("code") or "") + " " + str(c.get("sample") or ""), limit=1)
            codes.append({**c, "meaning": ex[0]["title"] if ex else None, "fix": ex[0]["fix"][0] if ex else None})
        alerts = (await db.execute(select(SA.rule_id, func.count(), func.max(SA.last_seen)).where(
            SA.agent_name == ag, SA.rule_id.like("WLS-%"), SA.last_seen >= since).group_by(SA.rule_id))).all()
        health = d.get("health") or []
        attention = []
        for h in health:
            if h.get("error"):
                attention.append(f"{h['service_name']}: the Administration Server could not be asked - {str(h['error'])[:200]}")
            elif str(h.get("state") or "").upper() not in ("RUNNING", ""):
                attention.append(f"{h['service_name']}: state {h.get('state')}")
            for ds in h.get("datasources") or []:
                if str(ds.get("state") or "").lower() not in ("running", "active", ""):
                    attention.append(f"data source {ds['name']}: state {ds.get('state')}")
                elif (ds.get("waiting") or 0) > 0:
                    attention.append(f"data source {ds['name']}: {ds['waiting']} request(s) waiting for a connection")
            for dp in h.get("deployments") or []:
                if dp.get("state") and "ACTIVE" not in str(dp["state"]).upper():
                    attention.append(f"deployment {dp['name']}: {dp['state']}")
        if stuck_max:
            attention.append(f"stuck threads: up to {stuck_max} in this period - take a thread dump when it happens (APM -> WebLogic -> Servers)")
        if worst[0] is not None and float(worst[0]) >= 90:
            attention.append(f"JVM heap reached {round(float(worst[0]))} %")
        tot = d["requests"]["total"]
        if tot.get("requests") and (tot.get("errors_5xx") or 0) / max(tot["requests"], 1) >= 0.02:
            attention.append(f"{tot['errors_5xx']} of {tot['requests']} requests failed (5xx)")
        for c in codes[:3]:
            if c.get("meaning"):
                attention.append(f"{c['count']}x {c['code']} - {c['meaning']}: {c['fix']}")
        ent = await _enterprise(db, ag, since, now, hours, d, health, tot, stuck_max, worst, alerts, attention)
        out.append({**ent, "agent": ag, "health": health, "requests": tot, "servers": d["requests"].get("servers") or [],
                    "slowest": d["requests"].get("slowest") or [], "error_total": d["logs"].get("error_total") or 0, "codes": codes,
                    "heap_max": round(float(worst[0]), 1) if worst[0] is not None else None, "stuck_max": stuck_max,
                    "alerts": [{"rule_id": r, "count": int(n), "last": t.isoformat() if t else None} for r, n, t in alerts],
                    "attention": attention[:14]})
    worst_status = "Critical" if any(a["status"] == "Critical" for a in out) else \
        "Needs attention" if any(a["status"] != "Healthy" for a in out) else "Healthy"
    avail = [a["availability"]["pct"] for a in out if a["availability"]["pct"] is not None]
    return {"title": "WebLogic report", "generated_at": now.isoformat(), "hours": hours, "since": since.isoformat(),
            "period": period_label(hours), "target_pct": AVAIL_TARGET,
            "agents": out, "summary": {"agents": len(out), "status": worst_status if out else "No data",
                                       "score": min([a["score"] for a in out] or [0]) if out else None,
                                       "availability_pct": min(avail) if avail else None,
                                       "avg_ms": _wavg([(a["requests"].get("avg_ms"), a["requests"].get("timed")) for a in out]),
                                       "p95_ms": max([a["requests"].get("p95_ms") or 0 for a in out] or [0]) or None,
                                       "error_pct": round(100.0 * sum((a["requests"].get("errors_5xx") or 0) for a in out)
                                                          / max(1, sum((a["requests"].get("requests") or 0) for a in out)), 2) if out else None,
                                       "heap_max": max([a["heap_max"] or 0 for a in out] or [0]) or None,
                                       "recommendations": sum(len(a["recommendations"]) for a in out), "requests": sum((a["requests"].get("requests") or 0) for a in out),
                                       "errors_5xx": sum((a["requests"].get("errors_5xx") or 0) for a in out),
                                       "log_errors": sum(a["error_total"] for a in out), "stuck_max": max([a["stuck_max"] for a in out] or [0]),
                                       "attention": sum(len(a["attention"]) for a in out),
                                       "alerts": sum(x["count"] for a in out for x in a["alerts"])}}


AVAIL_TARGET = 99.9


def period_label(hours: int) -> str:
    return {24: "Daily (last 24 hours)", 168: "Weekly (last 7 days)", 720: "Monthly (last 30 days)"}.get(int(hours), f"Last {hours} hours")


def _wavg(pairs) -> Optional[float]:
    n = sum(int(c or 0) for v, c in pairs if v is not None)
    return round(sum(float(v) * int(c or 0) for v, c in pairs if v is not None) / n, 1) if n else None


def score_of(down: bool, avail: Optional[float], stuck_max: int, heap_max: Optional[float], err_pct: Optional[float],
             ds_problem: bool, deploy_problem: bool, alert_kinds: int) -> tuple[int, str, list]:
    """The health score of one WebLogic machine for the period (100 = nothing found), its status and what lowered it."""
    score, why = 100, []
    for cond, pts, text in (
            (down, 40, "a server is not RUNNING or could not be asked"),
            (avail is not None and avail < AVAIL_TARGET, 10 if (avail or 0) >= 99 else 20, f"availability {avail} % is under the target of {AVAIL_TARGET} %"),
            (stuck_max > 0, 15, f"up to {stuck_max} stuck thread(s)"),
            (heap_max is not None and heap_max >= 90, 15, f"JVM heap reached {round(heap_max or 0)} %"),
            (err_pct is not None and err_pct >= 2, 10, f"{err_pct} % of the requests failed (5xx)"),
            (ds_problem, 10, "a JDBC data source is not healthy"),
            (deploy_problem, 10, "a deployment is not active"),
            (alert_kinds > 0, min(15, 5 * alert_kinds), f"{alert_kinds} kind(s) of WebLogic alert were raised")):
        if cond:
            score -= pts
            why.append({"points": pts, "text": text})
    score = max(0, score)
    return score, ("Healthy" if score >= 85 else "Needs attention" if score >= 60 else "Critical"), why


def recommend(down, avail, stuck_max, heap_max, heap_avg, err_pct, p95, ds_wait_max, restarts, codes, readings) -> list:
    """What an operations team should do next - each with the reason from this period's numbers."""
    r = []
    if not readings:
        return [{"title": "No health reading in this period", "why": "The agent sent no WebLogic health reading.",
                 "do": "Check that the agent runs and that the WebLogic sign-in is connected (the agent's WebLogic page)."}]
    if down:
        r.append({"title": "Bring every server back to RUNNING", "why": "A server is down or cannot be asked now.",
                  "do": "APM - WebLogic - Servers: Start it and read the explained error when it fails."})
    if stuck_max:
        r.append({"title": "Find what the stuck threads wait for", "why": f"Up to {stuck_max} thread(s) were stuck in this period.",
                  "do": "Take a thread dump while it happens (Servers - Thread dump): the request groups show the request, the line of "
                        "the application and what it waits for. Set a JDBC statement timeout so a hanging query cannot hold a thread."})
    if heap_max is not None and heap_max >= 90:
        r.append({"title": "Give the JVM more heap or find the leak", "why": f"Heap reached {round(heap_max)} % (average {round(heap_avg or 0)} %).",
                  "do": "When the average is also high, raise -Xmx in setUserOverrides / setDomainEnv; when it climbs steadily "
                        "between restarts, take a heap dump and look for the growing class."})
    elif heap_avg is not None and heap_avg >= 75:
        r.append({"title": "Watch the JVM heap", "why": f"The heap averaged {round(heap_avg)} % - little room for a peak.",
                  "do": "Plan a larger -Xmx before the busy season, and keep the heap alert at 90 %."})
    if ds_wait_max:
        r.append({"title": "Size the JDBC connection pool", "why": f"Up to {ds_wait_max} request(s) waited for a database connection.",
                  "do": "Raise Maximum Capacity of the data source (within what the database allows), switch on Inactive Connection "
                        "Timeout to reclaim leaked connections, and look for slow SQL that holds connections."})
    if err_pct is not None and err_pct >= 2:
        r.append({"title": "Lower the failed requests", "why": f"{err_pct} % of the requests ended with 5xx.",
                  "do": "Open the failed requests (APM - Requests, order by status) and the server-log errors by code in this report."})
    if p95 is not None and p95 >= 3000:
        r.append({"title": "Shorten the slow requests", "why": f"95 of 100 requests finish within {_ms(p95)} - the rest take longer.",
                  "do": "Start with the 10 slowest requests of this report: the Trace shows the hop and the statement that take the time."})
    if restarts:
        r.append({"title": "Explain the restarts", "why": f"The server restarted {restarts} time(s) in this period.",
                  "do": "Compare with the operations log below; a restart nobody asked for is a crash - read the server's .out file."})
    if avail is not None and avail < AVAIL_TARGET and not down:
        r.append({"title": "Availability is under the target", "why": f"{avail} % against {AVAIL_TARGET} %.",
                  "do": "Use the alert 'WebLogic server down or failed' with a channel that reaches the person on duty."})
    if codes:
        c = codes[0]
        if c.get("meaning"):
            r.append({"title": f"Most frequent log error: {c['code']}", "why": f"{c['count']} line(s) - {c['meaning']}.", "do": c.get("fix") or ""})
    if not r:
        r.append({"title": "Keep it this way", "why": "Nothing in this period needs a change.",
                  "do": "Keep the six WebLogic alerts on and this report scheduled; review the thresholds once a quarter."})
    return r[:8]


async def _enterprise(db, ag, since, now, hours, d, health, tot, stuck_max, worst, alerts, attention) -> dict:
    """v9.12.0 - what makes the report one for management: availability against a target, a health score,
    capacity, the trend per day, who started / stopped what, and recommendations."""
    from models.appserver_events_model import AppServerEvents as A
    from models.audit_log_model import AuditLogs as AU
    from apm import queries as Q
    rows = (await db.execute(select(A.service_name, A.timestamp, A.server_state, A.inspect_error, A.heap_pct, A.uptime_ms,
                                    A.datasource_wait_total, A.thread_count)
                             .where(A.agent_name == ag, A.server == "weblogic", A.timestamp >= since).order_by(A.timestamp).limit(60000))).all()
    per: dict = {}
    for svc, ts, state, err, heap, up, dsw, thr in rows:
        p = per.setdefault(svc, {"service_name": svc, "readings": 0, "healthy": 0, "restarts": 0, "_up": None, "down_since": None, "outages": 0})
        ok_ = (str(state or "").upper() == "RUNNING") and not err
        p["readings"] += 1
        p["healthy"] += 1 if ok_ else 0
        if not ok_ and p["down_since"] is None:
            p["down_since"], p["outages"] = ts, p["outages"] + 1
        elif ok_:
            p["down_since"] = None
        if up is not None and p["_up"] is not None and up < p["_up"] - 60000:
            p["restarts"] += 1
        p["_up"] = up if up is not None else p["_up"]
    services = [{"service_name": p["service_name"], "readings": p["readings"], "outages": p["outages"], "restarts": p["restarts"],
                 "pct": round(100.0 * p["healthy"] / p["readings"], 2) if p["readings"] else None} for p in per.values()]
    n_read = sum(p["readings"] for p in per.values())
    avail = round(100.0 * sum(p["healthy"] for p in per.values()) / n_read, 2) if n_read else None
    restarts = sum(p["restarts"] for p in per.values())
    heaps = [float(r[4]) for r in rows if r[4] is not None]
    heap_avg = round(sum(heaps) / len(heaps), 1) if heaps else None
    heap_max = float(worst[0]) if worst[0] is not None else None
    ds_wait_max = max([int(r[6] or 0) for r in rows] or [0])
    step = 86400 if hours > 48 else 3600
    b = Q.bucket(Q.R.timestamp, step).label("b")
    trend = []
    for r in (await db.execute(select(b, func.coalesce(func.sum(Q.R.count), 0), func.coalesce(func.sum(Q.R.errors_5xx), 0),
                                      func.coalesce(func.sum(Q.R.rt_sum), 0), func.coalesce(func.sum(Q.R.rt_n), 0), func.max(Q.R.rt_max))
                               .where(Q.R.timestamp >= since, Q.R.agent_name == ag, Q.R.server == "weblogic").group_by(b).order_by(b))).all():
        trend.append({"t": r[0].isoformat() if r[0] else None, "requests": int(r[1]), "errors_5xx": int(r[2]),
                      "avg_ms": round(float(r[3]) / int(r[4]), 1) if r[4] else None, "max_ms": round(float(r[5]), 1) if r[5] is not None else None})
    busiest = max(trend, key=lambda x: x["requests"]) if trend else None
    ops = []
    for a in (await db.execute(select(AU).where(AU.action.like("apm.weblogic.%"), AU.target_id == ag, AU.created_at >= since)
                               .order_by(AU.created_at.desc()).limit(40))).scalars().all():
        det = a.detail if isinstance(a.detail, dict) else {}
        ops.append({"at": a.created_at.isoformat() if a.created_at else None, "by": a.actor_email, "action": a.action.split(".")[-1],
                    "server": det.get("server"), "outcome": a.outcome, "error": (str(det.get("error"))[:200] if det.get("error") else None)})
    down = any(h.get("error") or str(h.get("state") or "RUNNING").upper() != "RUNNING" for h in health)
    ds_problem = any("data source" in x for x in attention)
    dep_problem = any(x.startswith("deployment ") for x in attention)
    err_pct = tot.get("error_pct")
    score, status, why = score_of(down, avail, stuck_max, heap_max, err_pct, ds_problem, dep_problem, len(alerts))
    codes = []
    for c in (d["logs"].get("by_code") or [])[:3]:
        ex = WE.explain(str(c.get("code") or ""), limit=1)
        codes.append({**c, "meaning": ex[0]["title"] if ex else None, "fix": ex[0]["fix"][0] if ex else None})
    return {"score": score, "status": status, "score_why": why,
            "availability": {"pct": avail, "target_pct": AVAIL_TARGET, "met": (avail is not None and avail >= AVAIL_TARGET),
                             "readings": n_read, "services": services, "restarts": restarts},
            "capacity": {"heap_avg": heap_avg, "heap_max": round(heap_max, 1) if heap_max is not None else None,
                         "threads_max": worst[1], "ds_waiting_max": ds_wait_max},
            "trend": trend, "trend_step": "day" if step == 86400 else "hour", "busiest": busiest, "operations": ops,
            "recommendations": recommend(down, avail, stuck_max, heap_max, heap_avg, err_pct, tot.get("p95_ms"), ds_wait_max, restarts, codes, n_read)}


def summary_text(rep: dict) -> str:
    s = rep["summary"]
    lines = [f"WebLogic report - last {rep['hours']} h - {rep['generated_at'][:16].replace('T', ' ')} UTC",
             f"Overall: {s.get('status')}" + (f" (score {s['score']}/100)" if s.get("score") is not None else "")
             + (f" - availability {s['availability_pct']} % (target {rep.get('target_pct')} %)" if s.get("availability_pct") is not None else ""),
             f"{s['agents']} WebLogic machine(s): {s['requests']} requests, {s['errors_5xx']} failed (5xx), {s['log_errors']} server-log "
             f"error line(s), up to {s['stuck_max']} stuck thread(s), {s['alerts']} alert(s) raised."]
    if not rep["agents"]:
        lines.append("No WebLogic reading was received in this period.")
    for a in rep["agents"]:
        lines.append("")
        lines.append(f"{a['agent']}: {a.get('status', '')} - " + ("needs attention" if a["attention"] else "nothing needs attention"))
        lines += [f"  - {x}" for x in a["attention"]]
        lines += [f"  > {x['title']}: {x['do']}" for x in (a.get("recommendations") or [])[:3]]
        if a["slowest"]:
            w = a["slowest"][0]
            lines.append(f"  slowest request: {w.get('method')} {str(w.get('path'))[:80]} on {w.get('server')} - {round((w.get('ms') or 0) / 1000.0, 2)} s")
    return "\n".join(lines)


def build_pdf(rep: dict) -> bytes:
    import io
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    NAVY, SLATE, MUTED, LINE, ALT = (colors.HexColor(x) for x in ("#0C447C", "#3d3d3a", "#73726c", "#D3D1C7", "#F5F7FA"))
    ss = getSampleStyleSheet()
    st = {"t": ParagraphStyle("t", parent=ss["Title"], fontSize=20, textColor=NAVY, leading=24, alignment=0),
          "sub": ParagraphStyle("s", parent=ss["Normal"], fontSize=9, textColor=MUTED, spaceAfter=6),
          "h2": ParagraphStyle("h2", parent=ss["Heading2"], fontSize=13, textColor=NAVY, spaceBefore=12, spaceAfter=4),
          "h3": ParagraphStyle("h3", parent=ss["Heading3"], fontSize=10, textColor=SLATE, spaceBefore=8, spaceAfter=3),
          "b": ParagraphStyle("b", parent=ss["Normal"], fontSize=9, textColor=SLATE, leading=13, spaceAfter=3),
          "c": ParagraphStyle("c", parent=ss["Normal"], fontSize=7.4, textColor=SLATE, leading=9.6),
          "ch": ParagraphStyle("ch", parent=ss["Normal"], fontSize=7.4, textColor=colors.white, leading=9.6)}

    def P(v, s="c"):
        return Paragraph(escape(str(v if v not in (None, "") else "-")), st[s])

    def table(head, rows, widths):
        t = Table([[Paragraph(f"<b>{escape(h)}</b>", st["ch"]) for h in head]] + rows, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("GRID", (0, 0), (-1, -1), 0.3, LINE), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ALT]),
                               ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                               ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
        return t

    W = A4[0] - 30 * mm
    s = rep["summary"]
    TONE = {"Healthy": "#1B7F3B", "Needs attention": "#B26A00", "Critical": "#B3261E"}
    el = [Paragraph("WebLogic operations report", st["t"]),
          Paragraph(escape(f"{rep.get('period') or ''} - {rep['since'][:16].replace('T', ' ')} to {rep['generated_at'][:16].replace('T', ' ')} UTC - RADIS"), st["sub"]),
          Paragraph("Executive summary", st["h2"]),
          Paragraph(f'Overall status: <font color="{TONE.get(s.get("status"), "#3d3d3a")}"><b>{escape(str(s.get("status")))}</b></font>'
                    + (f' - health score <b>{s["score"]}</b> of 100' if s.get("score") is not None else ""), st["b"])]
    el.append(table(["Availability", "Target", "Average response", "95th percentile", "Failed requests", "Highest heap"],
                    [[P(f"{s['availability_pct']} %" if s.get("availability_pct") is not None else None), P(f"{rep.get('target_pct')} %"),
                      P(_ms(s.get("avg_ms"))), P(_ms(s.get("p95_ms"))), P(f"{s['error_pct']} %" if s.get("error_pct") is not None else None),
                      P(f"{round(s['heap_max'])} %" if s.get("heap_max") else None)]], [W / 6] * 6))
    el.append(Spacer(1, 4))
    for a in rep["agents"]:
        for x in (a.get("attention") or [])[:4]:
            el.append(Paragraph("&bull; " + escape(f"{a['agent']}: {x}"), st["b"]))
    el.append(Spacer(1, 4))
    el.append(table(["WebLogic machines", "Requests", "Failed (5xx)", "Server-log errors", "Most stuck threads", "Alerts raised"],
                    [[P(s["agents"]), P(s["requests"]), P(s["errors_5xx"]), P(s["log_errors"]), P(s["stuck_max"]), P(s["alerts"])]], [W / 6] * 6))
    if not rep["agents"]:
        el.append(Paragraph("No WebLogic reading was received in this period.", st["b"]))
    for a in rep["agents"]:
        el.append(Paragraph(escape(a["agent"]), st["h2"]))
        el.append(Paragraph(f'Status: <font color="{TONE.get(a.get("status"), "#3d3d3a")}"><b>{escape(str(a.get("status")))}</b></font>'
                            f' - health score <b>{a.get("score")}</b> of 100'
                            + ("".join(f"<br/>&minus;{w['points']}: {escape(w['text'])}" for w in a.get("score_why") or [])), st["b"]))
        el.append(Paragraph("Needs attention" if a["attention"] else "Nothing needs attention in this period.", st["h3"]))
        for x in a["attention"]:
            el.append(Paragraph("&bull; " + escape(x), st["b"]))
        av, cap = a.get("availability") or {}, a.get("capacity") or {}
        if av.get("services"):
            el.append(Paragraph(f"Availability (target {av.get('target_pct')} %)", st["h3"]))
            el.append(table(["WebLogic", "Available", "Target met", "Outages", "Restarts", "Health readings"],
                            [[P(x["service_name"]), P(f"{x['pct']} %" if x["pct"] is not None else None),
                              P("yes" if (x["pct"] or 0) >= av.get("target_pct", 99.9) else "no"), P(x["outages"]), P(x["restarts"]), P(x["readings"])]
                             for x in av["services"]], [W * x for x in (0.3, 0.14, 0.14, 0.14, 0.14, 0.14)]))
            el.append(Paragraph("Available = the share of health readings in which the Administration Server answered and reported RUNNING.", st["sub"]))
        if cap:
            el.append(Paragraph("Capacity", st["h3"]))
            el.append(table(["Heap average", "Heap highest", "Most threads", "Most stuck threads", "Most requests waiting for a connection"],
                            [[P(f"{cap['heap_avg']} %" if cap.get("heap_avg") is not None else None), P(f"{cap['heap_max']} %" if cap.get("heap_max") is not None else None),
                              P(cap.get("threads_max")), P(a.get("stuck_max")), P(cap.get("ds_waiting_max"))]], [W / 5] * 5))
        if a.get("recommendations"):
            el.append(Paragraph("Recommendations", st["h3"]))
            el.append(table(["What to do", "Why (this period)", "How"],
                            [[P(x["title"]), P(x["why"]), P(x["do"])] for x in a["recommendations"]], [W * x for x in (0.24, 0.28, 0.48)]))
        if a.get("trend"):
            tr = a["trend"][-31:] if a.get("trend_step") == "day" else sorted(a["trend"], key=lambda x: -x["requests"])[:8]
            el.append(Paragraph("Requests per day" if a.get("trend_step") == "day" else "Busiest hours", st["h3"]))
            el.append(table(["Day (UTC)" if a.get("trend_step") == "day" else "Hour (UTC)", "Requests", "Failed (5xx)", "Average", "Slowest"],
                            [[P(str(x["t"] or "")[:10] if a.get("trend_step") == "day" else str(x["t"] or "")[:16].replace("T", " ")), P(x["requests"]),
                              P(x["errors_5xx"]), P(_ms(x["avg_ms"])), P(_ms(x["max_ms"]))] for x in tr], [W * x for x in (0.28, 0.18, 0.18, 0.18, 0.18)]))
        if a["health"]:
            el.append(Paragraph("Servers now", st["h3"]))
            el.append(table(["WebLogic", "State", "Heap", "Threads (stuck / hogging)", "Data sources", "Deployments active"],
                            [[P(h.get("service_name")), P(h.get("state") or h.get("status")), P(f"{round(h['heap_pct'])} %" if h.get("heap_pct") is not None else None),
                              P(f"{(h.get('threads') or {}).get('thread_count') or '-'} ({(h.get('threads') or {}).get('stuck') or 0} / {(h.get('threads') or {}).get('hogging') or 0})"),
                              P(len(h.get("datasources") or [])), P(f"{h.get('deployments_ok')}/{h.get('deployments_total')}" if h.get("deployments_total") else None)]
                             for h in a["health"]], [W * x for x in (0.22, 0.14, 0.1, 0.22, 0.14, 0.18)]))
        if a["servers"]:
            el.append(Paragraph("Requests per server", st["h3"]))
            el.append(table(["Server", "Requests", "Failed (5xx)", "Average", "95th percentile", "Slowest"],
                            [[P(x.get("server")), P(x.get("requests")), P(x.get("errors_5xx")), P(_ms(x.get("avg_ms"))), P(_ms(x.get("p95_ms"))), P(_ms(x.get("max_ms")))]
                             for x in a["servers"][:12]], [W * x for x in (0.3, 0.14, 0.14, 0.14, 0.14, 0.14)]))
        if a["slowest"]:
            el.append(Paragraph("Top 10 slowest requests", st["h3"]))
            el.append(table(["Time", "Request", "Server", "Status", "When (UTC)"],
                            [[P(_ms(x.get("ms"))), P(f"{x.get('method')} {str(x.get('path'))[:90]}"), P(x.get("server")), P(x.get("status")),
                              P(str(x.get("at") or "")[:16].replace("T", " "))] for x in a["slowest"]], [W * x for x in (0.1, 0.5, 0.16, 0.08, 0.16)]))
        if a["codes"]:
            el.append(Paragraph("Server-log errors by code", st["h3"]))
            el.append(table(["Code", "Lines", "Meaning", "What usually solves it"],
                            [[P(c.get("code")), P(c.get("count")), P(c.get("meaning") or c.get("subsystem")), P(c.get("fix"))] for c in a["codes"]],
                            [W * x for x in (0.14, 0.08, 0.3, 0.48)]))
        if a["alerts"]:
            el.append(Paragraph("Alerts raised", st["h3"]))
            el.append(table(["Rule", "Times", "Last (UTC)"], [[P(x["rule_id"]), P(x["count"]), P(str(x["last"] or "")[:16].replace("T", " "))] for x in a["alerts"]],
                            [W * 0.5, W * 0.2, W * 0.3]))
        if a.get("operations"):
            el.append(Paragraph("Operations log (start, stop, restart, thread dumps)", st["h3"]))
            el.append(table(["When (UTC)", "Who", "Action", "Server", "Outcome"],
                            [[P(str(x["at"] or "")[:16].replace("T", " ")), P(x["by"]), P(x["action"]), P(x["server"]),
                              P(x["outcome"] + (f" - {x['error']}" if x.get("error") else ""))] for x in a["operations"][:25]],
                            [W * x for x in (0.18, 0.26, 0.14, 0.16, 0.26)]))
        el.append(Spacer(1, 6))
    el.append(Paragraph("How to read this report", st["h3"]))
    el.append(Paragraph("The health score starts at 100 and loses points for what was found in the period (listed under each machine). "
                        "85 and above is Healthy, 60 to 84 Needs attention, below 60 Critical. All figures come from the readings of the "
                        "RADIS-Agent on the WebLogic machine: the Administration Server's health, WebLogic's access log and server log.", st["sub"]))

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(MUTED)
        canvas.drawString(15 * mm, 8 * mm, "RADIS - WebLogic operations report - confidential")
        canvas.drawRightString(A4[0] - 15 * mm, 8 * mm, f"Page {doc.page}")
        canvas.restoreState()
    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=14 * mm, bottomMargin=14 * mm,
                      title="WebLogic operations report", author="RADIS").build(el, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()


def _ms(v) -> Optional[str]:
    if v is None:
        return None
    v = float(v)
    return f"{v / 1000.0:.2f} s" if v >= 1000 else f"{round(v)} ms"
