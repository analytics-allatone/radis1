"""v9.14.0 - WebLogic alerts a person defines, and the check that runs the moment data arrives.

Custom alerts (models.wls_alert_model.ApmWlsCustomAlerts), evaluated with the built-in WebLogic rules:

    log_text      the server log has `threshold` or more lines containing `match` (text or a BEA code) in the window
    slow_request  `min_count` or more requests took `threshold` ms or longer in the window (`match`: part of the path, optional)
    http_errors   `threshold` or more answers with status 500-599 in the window (`match`: part of the path, optional)
    heap          the JVM heap of a server is at or above `threshold` percent in its latest reading

An alert is raised as rule WLS-CUSTOM-<id>, once per machine per window, into the SOC feed and the
alert routing, like every other rule.

poke(): called by ingest when APM or app-server data of an agent arrives. The WebLogic rules (built-in
and custom) are then checked at once instead of with the next sweep (60 s), at most once every
POKE_GAP_S seconds.
"""
from __future__ import annotations

import asyncio
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

KINDS = {
    "log_text": {"label": "Text in the server log", "unit": "lines", "match": "Text or BEA code (required)", "default": 1},
    "slow_request": {"label": "Slow requests", "unit": "ms", "match": "Part of the path (optional)", "default": 5000},
    "http_errors": {"label": "HTTP 5xx answers", "unit": "answers", "match": "Part of the path (optional)", "default": 5},
    "heap": {"label": "JVM heap", "unit": "percent", "match": None, "default": 85},
}
POKE_GAP_S = 5.0
_poke = {"at": 0.0, "task": None, "runs": 0, "last_error": None}


def validate(d: dict) -> dict:
    """Checked and normalised fields of a custom alert; raises ValueError with a sentence."""
    kind = d.get("kind")
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {', '.join(KINDS)}")
    name = str(d.get("name") or "").strip()
    if not name:
        raise ValueError("give the alert a name")
    match = str(d.get("match") or "").strip() or None
    if kind == "log_text" and (not match or len(match) < 3):
        raise ValueError("give the text to look for in the server log (3 characters or more)")
    if kind == "heap":
        match = None
    try:
        th = float(d.get("threshold") if d.get("threshold") is not None else KINDS[kind]["default"])
    except (TypeError, ValueError):
        raise ValueError("the threshold must be a number") from None
    lim = {"log_text": (1, 100000), "slow_request": (1, 3600000), "http_errors": (1, 100000), "heap": (1, 100)}[kind]
    if not lim[0] <= th <= lim[1]:
        raise ValueError(f"the threshold must be between {lim[0]} and {lim[1]} {KINDS[kind]['unit']}")
    win = int(d.get("window_minutes") or 5)
    if not 1 <= win <= 1440:
        raise ValueError("the window must be between 1 and 1440 minutes")
    sev = int(d.get("severity") or 3)
    if not 1 <= sev <= 5:
        raise ValueError("the severity must be between 1 and 5")
    mc = int(d.get("min_count") or 1)
    if not 1 <= mc <= 100000:
        raise ValueError("the number of requests must be 1 or more")
    return {"name": name[:120], "kind": kind, "enabled": bool(d.get("enabled", True)), "agent_name": (str(d.get("agent_name") or "").strip() or None),
            "match": match[:300] if match else None, "threshold": th, "min_count": mc, "window_minutes": win, "severity": sev,
            "note": (str(d.get("note") or "").strip()[:2000] or None)}


def describe(a) -> str:
    """The alert in one sentence."""
    w = f"in {a.window_minutes} min"
    where = f" on {a.agent_name}" if a.agent_name else ""
    if a.kind == "log_text":
        return f"{int(a.threshold)} or more server-log line(s) containing '{a.match}' {w}{where}"
    if a.kind == "slow_request":
        return (f"{a.min_count} or more request(s)" + (f" to a path containing '{a.match}'" if a.match else "")
                + f" taking {int(a.threshold)} ms or longer {w}{where}")
    if a.kind == "http_errors":
        return f"{int(a.threshold)} or more HTTP 5xx answer(s)" + (f" from a path containing '{a.match}'" if a.match else "") + f" {w}{where}"
    return f"JVM heap at or above {int(a.threshold)} %{where}"


def _like(text: str) -> str:
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


async def check_custom(db, raise_alert) -> int:
    from models.apm_model import ApmRequestEvidence as E, ApmWebRequests as W
    from models.appserver_events_model import AppServerEvents as A
    from models.wls_alert_model import ApmWlsCustomAlerts as C
    alerts = (await db.execute(select(C).where(C.enabled.is_(True)))).scalars().all()
    if not alerts:
        return 0
    now, raised = datetime.now(timezone.utc), 0
    for a in alerts:
        since = now - timedelta(minutes=a.window_minutes)
        rule = {"enabled": True, "severity": a.severity, "params": {"window_minutes": a.window_minutes}, "technique": None, "name": a.name}
        rid = f"WLS-CUSTOM-{a.id}"
        hits = []                                           # (agent, count, what)
        if a.kind == "log_text":
            q = (select(E.agent_name, func.count(), func.max(E.line)).where(E.component == "app", E.ts >= since, E.line.ilike(_like(a.match), escape="\\"))
                 .group_by(E.agent_name))
            if a.agent_name:
                q = q.where(E.agent_name == a.agent_name)
            for agent, n, line in (await db.execute(q)).all():
                if n >= a.threshold:
                    hits.append((agent, n, f"{n} server-log line(s) containing '{a.match}' in {a.window_minutes} min. A line: {str(line)[:400]}"))
        elif a.kind in ("slow_request", "http_errors"):
            cond = [W.server == "weblogic", W.timestamp >= since]
            if a.agent_name:
                cond.append(W.agent_name == a.agent_name)
            if a.match:
                cond.append(W.path.ilike(_like(a.match), escape="\\"))
            if a.kind == "slow_request":
                q = select(W.agent_name, func.count(), func.max(W.rt_ms), func.max(W.path)).where(*cond, W.rt_ms >= a.threshold).group_by(W.agent_name)
                for agent, n, worst, path in (await db.execute(q)).all():
                    if n >= a.min_count:
                        hits.append((agent, n, f"{n} request(s) took {int(a.threshold)} ms or longer in {a.window_minutes} min; the slowest "
                                               f"{round(float(worst))} ms ({path}). Open APM -> WebLogic -> Slowest requests and click it for its trace"))
            else:
                q = select(W.agent_name, func.sum(W.weight), func.max(W.path)).where(*cond, W.status >= 500, W.status <= 599).group_by(W.agent_name)
                for agent, n, path in (await db.execute(q)).all():
                    if n is not None and float(n) >= a.threshold:
                        hits.append((agent, int(round(float(n))), f"{int(round(float(n)))} HTTP 5xx answer(s) in {a.window_minutes} min, for example {path}. "
                                                                  "The exception is in the server log: APM -> WebLogic -> Logs and errors"))
        elif a.kind == "heap":
            sub = (select(A.agent_name, A.service_name, func.max(A.timestamp).label("t")).where(A.server == "weblogic", A.timestamp >= now - timedelta(minutes=15))
                   .group_by(A.agent_name, A.service_name)).subquery()
            q = select(A.agent_name, A.service_name, A.heap_pct).join(sub, (A.agent_name == sub.c.agent_name) & (A.service_name == sub.c.service_name)
                                                                    & (A.timestamp == sub.c.t)).where(A.server == "weblogic", A.heap_pct >= a.threshold)
            if a.agent_name:
                q = q.where(A.agent_name == a.agent_name)
            for agent, svc, pct in (await db.execute(q)).all():
                hits.append((agent, 1, f"the JVM heap of '{svc}' is at {round(float(pct))} % (alert at {int(a.threshold)} %)"))
        for agent, n, what in hits:
            detail = f"{a.name}: WebLogic on {agent} - {what}." + (f" What to do: {a.note}" if a.note else "")
            if await raise_alert(db, rid, rule, agent, f"weblogic:custom:{a.id}", detail, count=int(n), category="weblogic", phase="Impact"):
                raised += 1
    return raised


async def run_now() -> int:
    """The WebLogic rules, built-in and custom, in their own session. Never raises."""
    from db.db import get_async_session
    from detections import engine as EN
    from detections.wls_checks import check_weblogic
    try:
        async with get_async_session() as db:
            rules = await EN.load_rules(db)
            n = await check_weblogic(db, rules, EN.raise_alert)
            n += await check_custom(db, EN.raise_alert)
            await db.commit()
        _poke["runs"] += 1
        _poke["last_error"] = None
        return n
    except Exception as e:                                   # noqa: BLE001 - a failed check must not stall ingest
        _poke["last_error"] = str(e)[:300]
        return 0


def poke() -> bool:
    """Ask for a check now. Returns True when one was scheduled (False: one ran in the last
    POKE_GAP_S seconds or is running, or there is no running event loop)."""
    t = _poke["task"]
    if t is not None and not t.done():
        return False
    if time.monotonic() - _poke["at"] < POKE_GAP_S:
        return False
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return False
    _poke["at"] = time.monotonic()
    _poke["task"] = loop.create_task(run_now())
    return True
