"""Oracle Forms & Reports (v9.1) — reads apm_forms_reports for /apm/forms."""
from __future__ import annotations

from datetime import timedelta
from typing import Optional

from sqlalchemy import select, func, and_

from apm import queries as Q
from models.apm_model import ApmFormsReports as F


def _row(r: F) -> dict:
    return {"ts": Q._iso(r.timestamp), "agent_name": r.agent_name,
            "forms": {"sessions": r.forms_sessions, "cpu_pct": r.forms_cpu_pct, "rss_bytes": r.forms_rss_bytes,
                      "oldest_s": r.forms_oldest_s, "by_user": r.forms_by_user or {}, "runtimes": r.forms_runtimes or []},
            "reports": {"running": r.reports_running, "queued": r.reports_queued, "failed": r.reports_failed,
                        "finished": r.reports_finished, "engines": r.reports_engines, "servers": r.reports or []}}


async def overview(db, hours: float, agent: Optional[str] = None) -> dict:
    since = Q.now() - timedelta(hours=hours)
    sub = (select(F.agent_name, func.max(F.timestamp).label("t")).where(F.timestamp >= since)
           .group_by(F.agent_name)).subquery()
    q = select(F).join(sub, and_(F.agent_name == sub.c.agent_name, F.timestamp == sub.c.t)).order_by(F.agent_name)
    if agent:
        q = q.where(F.agent_name == agent)
    latest = [_row(r) for r in (await db.execute(q)).scalars().all()]
    series = {}
    for a in [x["agent_name"] for x in latest]:
        rows = (await db.execute(select(F.timestamp, F.forms_sessions, F.forms_cpu_pct, F.reports_running, F.reports_queued,
                                        F.reports_failed).where(F.agent_name == a, F.timestamp >= since)
                                 .order_by(F.timestamp.asc()).limit(3000))).all()
        series[a] = [{"t": Q._iso(t), "sessions": s, "cpu_pct": c, "running": rr, "queued": rq, "failed": rf}
                     for t, s, c, rr, rq, rf in rows]
    srcs = [s for s in await Q.sources(db, agent) if s["kind"] == "forms"]
    return {"window_hours": hours, "agents": latest, "series": series, "sources": srcs,
            "hint": None if latest else ("No agent reported Oracle Forms (frmweb) or Reports (rwserver) processes in this "
                                         "window. Install the RADIS-Agent v9.1+ on the Forms / Reports host; set "
                                         "APM_REPORTS_URL for the Reports Server queue (APM → Setup → Oracle Reports Server).")}
