"""Request evidence: the log lines behind a slow or blocked hop, and a one-line reason
derived ONLY from stored data (timings, matched rules, log-line measurements).

correlate() mirrors agent/collectors/apm_evidence.correlate(): it is used here for
database / app lines that were shipped without a request id (the database often
runs on another host than the web server).
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta
from typing import Any, Optional

from sqlalchemy import select, and_, or_
from sqlalchemy.ext.asyncio import AsyncSession

from apm import queries as Q
from models.apm_model import ApmRequestEvidence, ApmSources

E = ApmRequestEvidence
WINDOW_S = 2.0
COMPONENTS = ("waf", "web", "app", "db")
SCORING_RULES = ("949", "959", "980")          # CRS anomaly-score totals: not the cause


def fmt_ms(v: Optional[float]) -> str:
    if v is None:
        return "—"
    return f"{v / 1000:.2f} s" if v >= 1000 else f"{round(v)} ms"


def human(n: Optional[float]) -> str:
    if n is None:
        return "—"
    n = float(n)
    if n >= 1e6:
        return f"{n / 1e6:.1f}M"
    if n >= 1e3:
        return f"{n / 1e3:.1f}k"
    return str(int(n))


def correlate(lines: list[dict], req: dict, window: float = WINDOW_S, require_ids: bool = False) -> list[dict]:
    """Same rules as the agent: request id wins; otherwise inside [start−w, end+w] and every
    identifier the line carries (client IP, host, path) must agree with the request."""
    rid = req.get("request_id")
    start, end = req.get("start"), req.get("end")
    path = (req.get("path") or "").split("?", 1)[0]
    host = (req.get("host") or "").split(":")[0].lower()
    out = []
    for ln in lines:
        x = ln.get("extra") or {}
        lrid = ln.get("request_id")
        if lrid:
            if rid and lrid == rid:
                out.append(ln)
            continue
        t = ln.get("ts")
        if t is None or start is None or t < start - timedelta(seconds=window) or t > end + timedelta(seconds=window):
            continue
        carried = False
        if x.get("client_ip"):
            carried = True
            if req.get("client_ip") and x["client_ip"] != req["client_ip"]:
                continue
        if x.get("path"):
            carried = True
            if path and str(x["path"]).split("?", 1)[0] != path:
                continue
        if x.get("host"):
            carried = True
            if host and x["host"] != host:
                continue
        if require_ids and not carried:
            continue
        out.append(ln)
    out.sort(key=lambda r: r.get("ts"))
    return out


# ── reasons ────────────────────────────────────────────────────────────────
def _modsec_message(line: str) -> Optional[str]:
    try:
        return json.loads(line).get("message")
    except (ValueError, AttributeError):
        m = re.search(r'\[msg "([^"]+)"\]', line or "")
        return m.group(1) if m else None


def _matched_var(extra: dict, line: str) -> Optional[str]:
    for text in (extra.get("data"), extra.get("match"), line):
        m = re.search(r"(?:within|at) ((?:ARGS|ARGS_NAMES|REQUEST_HEADERS|REQUEST_COOKIES|REQUEST_BODY|REQUEST_URI|"
                      r"REQUEST_FILENAME|XML|FILES|REQUEST_LINE|QUERY_STRING)[A-Z_]*(?::[\w.\-\[\]]+)?)", str(text or ""))
        if m:
            return m.group(1).rstrip(":.")
    return None


def waf_category(rule_id: Optional[str]) -> Optional[str]:
    if not rule_id or not str(rule_id)[:3].isdigit():
        return None
    try:
        from waf_engine.gateway_render import FAMILY_CATEGORY
        from waf_engine.extra_rules import category_of
        return (category_of(rule_id) or FAMILY_CATEGORY.get(str(rule_id)[:3])
                or ("protocol" if str(rule_id)[:3] in ("911", "912", "920", "921") else None))
    except Exception:                                            # noqa: BLE001
        return None


def cause_rule(lines: list[dict], rules: list[dict]) -> Optional[dict]:
    """The rule that explains a block: the first matched rule that is not a score total."""
    for ln in lines:
        rid = ln.get("rule_id")
        if rid and not str(rid).startswith(SCORING_RULES):
            return {"id": rid, "msg": _modsec_message(ln.get("line") or ""), "var": _matched_var(ln.get("extra") or {}, ln.get("line") or "")}
    for r in rules or []:
        rid = str(r.get("id") or "")
        if rid and rid != "gateway" and not rid.startswith(SCORING_RULES):
            return {"id": rid, "msg": r.get("msg"), "var": None}
    return None


def derive_reason(component: str, req: dict, lines: list[dict]) -> Optional[str]:
    """One sentence, built only from the request's stored timings and the evidence lines."""
    g = req.get("gateway") or {}
    w = req.get("web") or {}
    d = req.get("db") or {}
    num = lambda v: v if isinstance(v, (int, float)) else None  # noqa: E731
    if component == "waf":
        if not g:
            return None
        status = g.get("status") or req.get("status")
        if g.get("verdict") == "block":
            c = cause_rule(lines, g.get("rules"))
            if c:
                return (f"ModSecurity rule {c['id']}" + (f" ({c['msg']})" if c.get("msg") else "")
                        + (f" matched on {c['var']}" if c.get("var") else "") + f" → {status or 403}")
            pol = next((r for r in g.get("rules") or [] if r.get("id") == "gateway"), None)
            if pol:
                return f"gateway policy {pol.get('msg')} → {status or 403}"
            return f"denied at the gateway → {status or 403} (no ModSecurity rule recorded)"
        rt, urt = num(g.get("rt_ms")), num(g.get("urt_ms"))
        if rt is None:
            return None
        own = rt - (urt or 0)
        msg = f"WAF / edge time {fmt_ms(own)} of {fmt_ms(rt)} total (gateway request_time − upstream_response_time)"
        c = cause_rule(lines, g.get("rules"))
        if c:
            msg += f"; rule {c['id']} matched but the site does not block it"
        return msg
    if component == "web":
        rt, urt = num(w.get("rt_ms")), num(w.get("urt_ms"))
        # the access-log line itself carries the timings (extra.rt_ms); the rest are error-log lines
        errs = [ln for ln in lines if "rt_ms" not in (ln.get("extra") or {}) and (
                (ln.get("source") or "").endswith(("error.log", "error_log")) or
                ln.get("severity") in ("error", "crit", "alert", "emerg"))]
        err_txt = None
        if errs:
            m = re.search(r"\*\d+ (.+?)(?:, client:|$)", errs[0].get("line") or "")
            err_txt = (m.group(1) if m else (errs[0].get("line") or ""))[:160]
        if rt is None:
            gr, gu = num(g.get("rt_ms")), num(g.get("urt_ms"))
            if gu is not None:
                return f"origin time {fmt_ms(gu)} of {fmt_ms(gr)} seen at the WAF gateway (no web-server log line)"
            return f"error log: {err_txt}" if err_txt else None
        if urt is not None and rt > 0 and urt / rt >= 0.5:
            msg = f"upstream_response_time {fmt_ms(urt)} of {fmt_ms(rt)} total → app server"
            if w.get("upstream_status"):
                msg += f" (upstream status {w['upstream_status']})"
        elif urt is not None:
            msg = f"web server own time {fmt_ms(rt - urt)} of {fmt_ms(rt)} (request_time − upstream_response_time)"
        else:
            msg = f"request_time {fmt_ms(rt)}, no upstream time logged" + (f", status {w.get('status')}" if w.get("status") else "")
        if err_txt:
            msg += f"; error log: {err_txt}"
        return msg
    if component == "app":
        exc = [ln for ln in lines if (ln.get("extra") or {}).get("exception") or ln.get("severity") in ("error", "fatal", "critical")]
        gc_all = [ln for ln in lines if re.search(r"\bGC\b|Pause (Young|Full)|thread ?pool|OutOfMemory", ln.get("line") or "", re.I)]
        # v9.10.0: an <Info> / <Notice> line (BEA-002959 "Self-tuning thread pool contains N running threads") reports the
        # pool's size - it is not a warning and not a cause
        info_only = [ln for ln in gc_all if re.search(r"<(Info|Notice|Debug)>", ln.get("line") or "") and "OutOfMemory" not in (ln.get("line") or "")]
        gcw = [ln for ln in gc_all if ln not in info_only]
        slow = [ln for ln in lines if re.search(r"\bslow\b|timed? ?out", ln.get("line") or "", re.I)]
        parts = []
        if exc:
            first = next(((ln.get("extra") or {}).get("exception") for ln in exc if (ln.get("extra") or {}).get("exception")), None)
            src = os.path.basename(exc[0].get("source") or "") or "the app log"
            parts.append(f"{len(exc)} error/exception line(s) in {src} during the request" + (f" (first: {first})" if first else ""))
        if gcw:
            parts.append(f"{len(gcw)} GC / thread-pool warning(s)")
        elif info_only:
            parts.append(f"{len(info_only)} informational thread-pool line(s) from WebLogic (the pool reporting its size - not a fault)")
        if slow and not exc:
            parts.append(f"{len(slow)} slow / timeout line(s)")
        urt = num(w.get("urt_ms"))
        if urt is not None:
            dbms = min(num(d.get("est_ms")) or 0.0, urt)
            parts.append(f"app time {fmt_ms(urt - dbms)} = upstream_response_time {fmt_ms(urt)} − DB time {fmt_ms(dbms)}")
        return "; ".join(parts) or None
    if component == "db":
        timed = [ln for ln in lines if (ln.get("extra") or {}).get("duration_ms") is not None]
        if timed:
            top = max(timed, key=lambda ln: ln["extra"]["duration_ms"])
            x = top["extra"]
            msg = f"query took {fmt_ms(x['duration_ms'])}"
            if x.get("rows_examined") is not None:
                msg += f", {human(x['rows_examined'])} rows scanned"
            if x.get("lock_ms"):
                msg += f", waited {fmt_ms(x['lock_ms'])} on lock"
            elif x.get("lock_wait") or any((ln.get("extra") or {}).get("lock_wait") for ln in lines):
                msg += ", waited on lock"
            return msg
        live = [x for x in d.get("live") or [] if x.get("wait_class") or x.get("blocked_by")]
        if live:
            x = max(live, key=lambda r: r.get("elapsed_ms") or 0)
            return (f"statement waited on {x.get('wait_class') or 'a wait'}"
                    + (f" · {x['wait_event']}" if x.get("wait_event") else "")
                    + (f", blocked by session {x['blocked_by']}" if x.get("blocked_by") else "")
                    + f" for {fmt_ms(x.get('elapsed_ms'))}")
        errs = [ln for ln in lines if ln.get("severity") in ("error", "fatal", "panic")]
        if errs:
            return f"database error: {(errs[0].get('line') or '')[:160]}"
        st = d.get("statements") or []
        if st:
            s = st[0]
            return (f"top statement in the same minute: mean {fmt_ms(s.get('mean_ms'))} over {s.get('calls')} call(s)"
                    f" (pg_stat_statements / performance_schema / V$SQLSTATS)")
        if num(d.get("est_ms")):
            return f"≈ {fmt_ms(d['est_ms'])} of database time attributed by time window"
        return None
    return None


# ── endpoint data ──────────────────────────────────────────────────────────
def _row(e: ApmRequestEvidence) -> dict:
    return {"id": e.id, "ts": e.ts, "request_id": e.request_id, "agent_name": e.agent_name, "component": e.component,
            "source": e.source, "line": e.line, "rule_id": e.rule_id, "severity": e.severity, "extra": e.extra or {}}


def _out(r: dict) -> dict:
    return {**r, "ts": r["ts"].isoformat() if isinstance(r["ts"], datetime) else r["ts"]}


async def request_evidence(db: AsyncSession, key: str, components: tuple = COMPONENTS) -> Optional[dict]:
    from apm.service import request_detail
    req = await request_detail(db, key)
    if req is None:
        return None
    rid = req.get("request_id")
    g, w = req.get("gateway") or {}, req.get("web") or {}
    end = datetime.fromisoformat(req["ts"])
    dur = float(w.get("rt_ms") or g.get("rt_ms") or (req.get("db") or {}).get("est_ms") or 0)
    window = {"request_id": rid, "start": end - timedelta(milliseconds=dur), "end": end,
              "client_ip": req.get("client_ip"), "host": req.get("site"), "path": req.get("path")}
    web_agent = w.get("agent_name") or (req.get("app") or {}).get("agent_name")
    db_agents = sorted({s["agent_name"] for s in (req.get("db") or {}).get("services") or []}
                       | ({(req.get("db") or {}).get("agent_name")} - {None}))
    by_comp: dict[str, list] = {c: [] for c in COMPONENTS}
    if rid:
        for e in (await db.execute(select(E).where(E.request_id == rid).order_by(E.ts).limit(400))).scalars().all():
            by_comp.setdefault(e.component, []).append(_row(e))
    # database / app lines shipped without a request id: correlate by time window
    agents = sorted(set(([web_agent] if web_agent else []) + db_agents))
    if agents:
        for comp in ("db", "app"):
            if comp not in components or by_comp[comp]:
                continue
            q = (select(E).where(E.component == comp, E.request_id.is_(None), E.agent_name.in_(agents),
                                 E.ts >= window["start"] - timedelta(seconds=WINDOW_S),
                                 E.ts <= window["end"] + timedelta(seconds=WINDOW_S)).order_by(E.ts).limit(200))
            rows = [_row(e) for e in (await db.execute(q)).scalars().all()]
            by_comp[comp] = correlate(rows, window)[:50]
    # sources the agents could not read (for the empty state)
    srcs = []
    if agents:
        srcs = (await db.execute(select(ApmSources).where(ApmSources.agent_name.in_(agents),
                                                          ApmSources.kind.in_(("log", "web"))))).scalars().all()
    out = {}
    for comp in components:
        lines = by_comp.get(comp, [])[:50]
        missing = []
        for s in srcs:
            comp_of = s.engine if s.kind == "log" else "web"
            bad = ("unreadable", "missing") if s.kind == "web" else ("unreadable", "missing", "not_found", "error")
            if comp_of == comp and s.status in bad:
                missing.append({"agent_name": s.agent_name, "path": s.name, "status": s.status, "hint": s.hint,
                                "looked_for": (s.detail or {}).get("looked_for")})
        note = None
        if not lines:
            if comp == "waf" and not g:
                note = "This request did not pass a RADIS WAF gateway."
            elif comp == "waf":
                note = "The gateway ships ModSecurity and error-log lines only for blocked, alerted, failed or slow requests."
            elif comp in ("web", "app", "db") and not web_agent and not db_agents:
                note = "No agent log is associated with this request."
            else:
                note = ("No log line was correlated with this request. Evidence is captured for slow or failed requests "
                        "(by request id, else by client, host and path within ±2 s).")
        cause = cause_rule(lines, g.get("rules")) if comp == "waf" else None
        out[comp] = {"component": comp, "reason": derive_reason(comp, req, lines), "lines": [_out(x) for x in lines],
                     "missing": missing, "note": note,
                     "waf": ({"rule_id": cause["id"], "category": waf_category(cause["id"]),
                              "event_id": (req.get("waf_event") or {}).get("id")} if cause else None)}
    return {"request_id": rid, "key": req["key"], "components": out}
