"""APM ingest — agent events (category apm_web / apm_db) and WAF gateway timings.

Called from db.db.push_data_to_db for the two APM categories. One agent event
carries many rows (a batch of request samples, a minute of rollups, one poll of
statement deltas), so each event fans out into its table here.
"""
from __future__ import annotations

import re
import ipaddress
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

from sqlalchemy import insert
from sqlalchemy.dialects.postgresql import insert as pg_insert

from db.db import get_async_session
from models.apm_model import (ApmWebRequests, ApmWebRollups, ApmGatewayRequests, ApmDbStatements,
                              ApmDbLive, ApmSources, ApmRequestEvidence, ApmFormsReports, ApmDbSessionSql)

COMPONENTS = ("waf", "web", "app", "db")

MAX_ROWS_PER_EVENT = 2000


def ts(v: Any, default: Optional[datetime] = None) -> datetime:
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    if isinstance(v, (int, float)):
        return datetime.fromtimestamp(float(v), timezone.utc)
    if isinstance(v, str) and v:
        try:
            d = datetime.fromisoformat(v.replace("Z", "+00:00"))
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return default or datetime.now(timezone.utc)


def _s(v: Any, n: int) -> Optional[str]:
    if v is None or v == "":
        return None
    return str(v)[:n]


def _f(v: Any) -> Optional[float]:
    try:
        return None if v is None or v == "" else float(v)
    except (TypeError, ValueError):
        return None


def _i(v: Any) -> Optional[int]:
    f = _f(v)
    return None if f is None else int(f)


def _ip(v: Any) -> Optional[str]:
    if not v:
        return None
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return None


def web_sample_row(agent: str, agent_ip: Optional[str], r: dict) -> dict:
    return {"timestamp": ts(r.get("ts")), "agent_name": agent, "agent_ip": _s(agent_ip, 64),
            "server": _s(r.get("server"), 16), "site": _s(r.get("site"), 255), "log_path": _s(r.get("log_path"), 512),
            "request_id": _s(r.get("request_id"), 64), "client_ip": _s(r.get("client_ip"), 64),
            "method": _s(r.get("method"), 12), "path": _s(r.get("path"), 512), "status": _i(r.get("status")),
            "bytes": _i(r.get("bytes")), "user_agent": _s(r.get("ua"), 300), "rt_ms": _f(r.get("rt_ms")),
            "urt_ms": _f(r.get("urt_ms")), "uct_ms": _f(r.get("uct_ms")), "uht_ms": _f(r.get("uht_ms")),
            "upstream_addr": _s(r.get("upstream_addr"), 128), "upstream_status": _s(r.get("upstream_status"), 32),
            "tls": _s(r.get("tls"), 16), "sample_reason": _s(r.get("sample_reason"), 16),
            "weight": _f(r.get("weight")) or 1.0}


_ROUTE_SESSION = re.compile(r";jsessionid=[^/?#]*", re.I)


def _route(route):
    """v9.16.1: /forms/lservlet;jsessionid=ABC!1 is stored as /forms/lservlet - the session id made every
    visitor a route of its own. Minute rows of the same route are added up when they are read."""
    return _ROUTE_SESSION.sub("", route) if route and ";" in route else route


def rollup_row(agent: str, r: dict) -> dict:
    hist = r.get("hist")
    if not (isinstance(hist, list) and all(isinstance(x, (int, float)) for x in hist)):
        hist = None
    return {"timestamp": ts(r.get("ts")), "agent_name": agent, "server": _s(r.get("server"), 16),
            "site": _s(r.get("site"), 255), "method": _s(r.get("method"), 12), "route": _route(_s(r.get("route"), 200)),
            "count": _i(r.get("count")) or 0, "errors_5xx": _i(r.get("errors_5xx")) or 0,
            "errors_4xx": _i(r.get("errors_4xx")) or 0, "rt_n": _i(r.get("rt_n")) or 0,
            "rt_sum": _f(r.get("rt_sum")) or 0.0, "rt_max": _f(r.get("rt_max")), "rt_p50": _f(r.get("rt_p50")),
            "rt_p95": _f(r.get("rt_p95")), "up_n": _i(r.get("up_n")) or 0, "up_sum": _f(r.get("up_sum")) or 0.0,
            "up_max": _f(r.get("up_max")), "up_p50": _f(r.get("up_p50")), "up_p95": _f(r.get("up_p95")),
            "uct_n": _i(r.get("uct_n")) or 0, "uct_sum": _f(r.get("uct_sum")) or 0.0,
            "bytes": _i(r.get("bytes")) or 0, "hist": hist}


def statement_row(agent: str, ev: dict, r: dict) -> dict:
    return {"timestamp": ts(ev.get("timestamp")), "agent_name": agent, "engine": _s(ev.get("engine"), 16),
            "service_name": _s(ev.get("service_name"), 255), "interval_s": _f(ev.get("interval_s")),
            "digest": _s(r.get("digest"), 64), "statement": _s(r.get("statement"), 4000),
            "db_name": _s(r.get("db_name"), 128), "user_name": _s(r.get("user_name"), 128),
            "calls": _i(r.get("calls")) or 0, "total_ms": _f(r.get("total_ms")) or 0.0,
            "mean_ms": _f(r.get("mean_ms")), "max_ms": _f(r.get("max_ms")), "rows": _i(r.get("rows")),
            "extra": r.get("extra") if isinstance(r.get("extra"), dict) else None,
            "findings": [str(x)[:200] for x in r.get("findings") or []][:10] or None}


def live_row(agent: str, ev: dict, r: dict) -> dict:
    return {"timestamp": ts(ev.get("timestamp")), "agent_name": agent, "engine": _s(ev.get("engine"), 16),
            "service_name": _s(ev.get("service_name"), 255), "session_id": _s(r.get("session_id"), 64),
            "user_name": _s(r.get("user_name"), 128), "client_addr": _s(r.get("client_addr"), 128),
            "client_port": _i(r.get("client_port")), "program": _s(r.get("program"), 255),
            "state": _s(r.get("state"), 64), "wait_class": _s(r.get("wait_class"), 64),
            "wait_event": _s(r.get("wait_event"), 255), "elapsed_ms": _f(r.get("elapsed_ms")),
            "digest": _s(r.get("digest"), 64), "statement": _s(r.get("statement"), 4000),
            "blocked_by": _s(r.get("blocked_by"), 255), "db_name": _s(r.get("db_name"), 128)}


def session_sql_row(agent: str, ev: dict, r: dict) -> Optional[dict]:
    """v9.10.0 - apm_db kind=session_sql: one statement one session executed, at r.ts."""
    if not r.get("digest") or not r.get("session_id"):
        return None
    return {"timestamp": ts(r.get("ts") or ev.get("timestamp")), "agent_name": agent, "engine": _s(ev.get("engine"), 16),
            "service_name": _s(ev.get("service_name"), 255), "session_id": _s(r.get("session_id"), 64),
            "user_name": _s(r.get("user_name"), 128), "client_addr": _s(r.get("client_addr"), 128),
            "client_pid": _s(r.get("client_pid"), 64), "program": _s(r.get("program"), 255), "module": _s(r.get("module"), 255),
            "action": _s(r.get("action"), 255), "client_id": _s(r.get("client_id"), 255), "ecid": _s(r.get("ecid"), 128),
            "digest": _s(r.get("digest"), 64), "statement": _s(r.get("statement"), 4000), "mean_ms": _f(r.get("mean_ms"))}


def evidence_row(agent: str, r: dict) -> Optional[dict]:
    comp = r.get("component")
    line = r.get("line")
    if comp not in COMPONENTS or not line:
        return None
    extra = r.get("extra") if isinstance(r.get("extra"), dict) else None
    return {"ts": ts(r.get("ts")), "request_id": _s(r.get("request_id"), 64), "agent_name": agent[:255],
            "component": comp, "source": _s(r.get("source"), 512), "line": str(line)[:4000],
            "rule_id": _s(r.get("rule_id"), 16), "severity": _s(r.get("severity"), 16), "extra": extra}


def forms_row(agent: str, ev: dict) -> Optional[dict]:
    """v9.1 — apm_web kind=forms (Oracle Forms runtimes + Reports Server queue) → apm_forms_reports row."""
    f = ev.get("forms") if isinstance(ev.get("forms"), dict) else {}
    reps = [r for r in (ev.get("reports") or []) if isinstance(r, dict)][:10]
    procs = ev.get("reports_procs") if isinstance(ev.get("reports_procs"), dict) else {}
    if not f and not reps and not procs:
        return None
    tot = {"running": 0, "queued": 0, "failed": 0, "finished": 0}
    for r in reps:
        c = r.get("counts") if isinstance(r.get("counts"), dict) else {}
        for k in tot:
            tot[k] += _i(c.get(k)) or 0
    return {"timestamp": ts(ev.get("timestamp")), "agent_name": agent[:255], "forms_sessions": _i(f.get("sessions")),
            "forms_cpu_pct": _f(f.get("cpu_pct")), "forms_rss_bytes": _i(f.get("rss_bytes")), "forms_oldest_s": _f(f.get("oldest_s")),
            "forms_by_user": {str(k)[:64]: _i(v) for k, v in list((f.get("by_user") or {}).items())[:200]} or None,
            "forms_runtimes": [{k: r.get(k) for k in ("pid", "user", "age_s", "cpu_pct", "rss_bytes", "client")}
                               for r in (f.get("runtimes") or [])[:50] if isinstance(r, dict)] or None,
            "reports_running": tot["running"] if reps else None, "reports_queued": tot["queued"] if reps else None,
            "reports_failed": tot["failed"] if reps else None, "reports_finished": tot["finished"] if reps else None,
            "reports_engines": _i(procs.get("engines")),
            "reports": [{"url": _s(r.get("url"), 512), "server": _s(r.get("server"), 128), "ok": bool(r.get("ok")),
                         "counts": r.get("counts"), "by_queue": r.get("by_queue"), "error": _s(r.get("error"), 400),
                         "hint": _s(r.get("hint"), 400),
                         "jobs": [{k: (str(j.get(k))[:200] if j.get(k) is not None else None)
                                   for k in ("id", "name", "type", "owner", "queue", "status", "queued", "started", "finished")}
                                  for j in (r.get("jobs") or [])[:50] if isinstance(j, dict)]} for r in reps] or None}


def _config(v: Any) -> dict:
    """Agent-reported configuration facts (config file, context, OS, version, monitoring user):
    scalar values only, bounded — never trusted for anything but display in the setup guide."""
    if not isinstance(v, dict):
        return {}
    out = {}
    for k, x in list(v.items())[:40]:
        if isinstance(x, (str, int, float, bool)) or x is None:
            out[str(k)[:40]] = x[:1500] if isinstance(x, str) else x
        elif isinstance(x, dict):
            out[str(k)[:40]] = {str(a)[:40]: b for a, b in list(x.items())[:20] if isinstance(b, (str, int, float, bool))}
    return out


async def _upsert_sources(session, rows: list[dict]):
    for r in rows:
        stmt = pg_insert(ApmSources).values(**r).on_conflict_do_update(
            constraint="uq_apm_source",
            set_={k: r[k] for k in ("engine", "site", "status", "detail", "hint", "updated_at")})
        await session.execute(stmt)


def _rows(ev: dict, key: str = "rows") -> Iterable[dict]:
    rows = ev.get(key)
    if not isinstance(rows, list):
        return []
    return [r for r in rows[:MAX_ROWS_PER_EVENT] if isinstance(r, dict)]


async def ingest_apm(category: str, events: list[dict]) -> dict:
    """Never raises: a bad batch is logged and dropped, ingest must not stall."""
    samples, rollups, stmts, live, sources, evidence, forms, sess = [], [], [], [], [], [], [], []
    now = datetime.now(timezone.utc)
    for ev in events:
        agent = ev.get("agent_name")
        if not agent:
            continue
        kind = ev.get("kind")
        if category == "apm_web":
            if kind == "samples":
                samples += [web_sample_row(agent, ev.get("agent_ip"), r) for r in _rows(ev)]
            elif kind == "rollup":
                rollups += [rollup_row(agent, r) for r in _rows(ev)]
            elif kind == "forms":                                  # v9.1 Oracle Forms & Reports
                fr = forms_row(agent, ev)
                if fr:
                    forms.append(fr)
                for s in _rows(ev, "sources"):
                    sources.append({"agent_name": agent, "kind": "forms", "engine": _s(s.get("kind"), 16),
                                    "name": _s(s.get("name"), 512), "site": None, "status": _s(s.get("status"), 16),
                                    "hint": _s(s.get("hint"), 2000), "detail": {"detail": _s(s.get("detail"), 1000)},
                                    "updated_at": now})
            elif kind == "status":
                for s in _rows(ev, "sources"):
                    if not s.get("log_path"):
                        continue
                    sources.append({"agent_name": agent, "kind": "web", "engine": _s(s.get("server"), 16),
                                    "name": _s(s.get("log_path"), 512), "site": _s(s.get("site"), 255),
                                    "status": _s(s.get("status"), 16), "hint": _s(s.get("hint"), 2000),
                                    "detail": {**{k: s.get(k) for k in ("format", "missing", "lines", "parsed",
                                                                        "with_request_time", "with_upstream",
                                                                        "with_request_id")},
                                               # v8.8: declared log fields + where the agent found the config
                                               "fields": [str(x)[:32] for x in (s.get("fields") or [])][:60],
                                               "config": _config(s.get("config"))},
                                    "updated_at": now})
                for s in _rows(ev, "evidence_sources"):
                    if not s.get("log_path") or s.get("component") not in COMPONENTS:
                        continue
                    sources.append({"agent_name": agent, "kind": "log", "engine": s["component"],
                                    "name": _s(s.get("log_path"), 512), "site": None, "status": _s(s.get("status"), 16),
                                    "hint": _s(s.get("hint"), 2000),
                                    "detail": {"kind": s.get("kind"), "lines": s.get("lines"),
                                               "looked_for": s.get("looked_for")}, "updated_at": now})
        elif category == "apm_evidence":
            evidence += [x for x in (evidence_row(agent, r) for r in _rows(ev)) if x]
        elif category == "apm_db":
            if kind == "statements":
                stmts += [statement_row(agent, ev, r) for r in _rows(ev)]
            elif kind == "live":
                live += [live_row(agent, ev, r) for r in _rows(ev)]
            elif kind == "session_sql":                            # v9.10.0
                got = [x for x in (session_sql_row(agent, ev, r) for r in _rows(ev)) if x]
                sess += got
                if got and ev.get("service_name"):
                    sources.append({"agent_name": agent, "kind": "dbsess", "engine": _s(ev.get("engine"), 16),
                                    "name": _s(ev.get("service_name"), 512), "site": None, "status": "ok", "hint": None,
                                    "detail": {"detail": "statements per session are read"}, "updated_at": now})
                if ev.get("error") and ev.get("service_name"):     # why the agent cannot read the sessions' statements
                    sources.append({"agent_name": agent, "kind": "dbsess", "engine": _s(ev.get("engine"), 16),
                                    "name": _s(ev.get("service_name"), 512), "site": None,
                                    "status": "unavailable", "hint": _s(ev.get("hint"), 2000),
                                    "detail": {"detail": _s(ev.get("error"), 1000)}, "updated_at": now})
            elif kind == "status" and ev.get("service_name"):
                sources.append({"agent_name": agent, "kind": "db", "engine": _s(ev.get("engine"), 16),
                                "name": _s(ev.get("service_name"), 512), "site": None,
                                "status": _s(ev.get("status"), 16), "hint": _s(ev.get("hint"), 2000),
                                "detail": {"detail": _s(ev.get("detail"), 1000), "conn": _config(ev.get("conn"))},
                                "updated_at": now})
    counts = {"samples": len(samples), "rollups": len(rollups), "statements": len(stmts),
              "live": len(live), "sources": len(sources), "evidence": len(evidence), "forms": len(forms), "session_sql": len(sess)}
    try:
        async with get_async_session() as session:
            for model, rows in ((ApmWebRequests, samples), (ApmWebRollups, rollups),
                                (ApmDbStatements, stmts), (ApmDbLive, live), (ApmRequestEvidence, evidence),
                                (ApmFormsReports, forms), (ApmDbSessionSql, sess)):
                if rows:
                    await session.execute(insert(model), rows)
            if sources:
                await _upsert_sources(session, sources)
            await session.commit()
    except Exception as e:                                       # noqa: BLE001
        print(f"[apm] {category}: batch rolled back ({e!r})"[:500])
        return {"error": str(e)[:200], **counts}
    return counts


def gateway_row(g, r) -> Optional[dict]:
    """One /waf-gateway/timings record → apm_gateway_requests row (None = invalid)."""
    ip = _ip(r.client_ip)
    if not ip:
        return None
    from apm.paths import sanitize_path
    rules = [{"id": str(x.get("id"))[:16], "msg": str(x.get("msg") or "")[:200]}
             for x in (r.rules or []) if isinstance(x, dict) and x.get("id")][:20]
    if r.hit:                                   # gateway policy (blocklist, geo, ACL, bot, custom) — not a CRS rule
        rules.append({"id": "gateway", "msg": f"{r.hit} ({r.hit_action or 'alert'})"[:200]})
    elif r.rate_limit in ("REJECTED", "REJECTED_DRY_RUN"):
        rules.append({"id": "gateway", "msg": f"rate limit {r.rate_limit}"})
    if r.hit_action == "block" or (r.status == 403 and (r.hit or rules)):
        verdict = "block"
    elif r.hit or rules or r.rate_limit in ("REJECTED", "REJECTED_DRY_RUN"):
        verdict = "alert"
    else:
        verdict = "pass"

    def ms(v):
        from apm.paths import seconds_to_ms
        return seconds_to_ms(v)
    return {"timestamp": ts(r.ts), "gateway_id": g.id, "gateway_name": _s(g.name, 120),
            "request_id": _s(r.request_id, 64), "site_id": r.site_id, "host": _s((r.host or "").split(":")[0].lower(), 255),
            "client_ip": ip, "country": _s((r.country or "").upper(), 8), "method": _s((r.method or "").upper(), 12),
            "path": sanitize_path(r.uri or "/"), "status": r.status, "rt_ms": ms(r.rt), "uct_ms": ms(r.uct),
            "uht_ms": ms(r.uht), "urt_ms": ms(r.urt), "upstream_addr": _s(r.upstream, 128),
            "tls": _s(r.tls if r.tls not in ("", "-") else None, 16), "bytes": r.bytes,
            "user_agent": _s(r.ua, 300), "waf_verdict": verdict, "waf_rules": rules or None}
