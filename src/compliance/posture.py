"""Ingest of the agents' endpoint posture reports (v8.8).

The agent's posture collector (agent/collectors/posture.py) sends one event
`{"category": "posture", "posture": {...}}` on start and every 6 h. Only the
latest report per agent is kept (agent_posture); the compliance engine reads it.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy.dialects.postgresql import insert as pg_insert

from db.db import get_async_session
from models.compliance_model import AgentPosture


def _ts(v):
    if not v:
        return None
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


async def ingest_posture(meta: dict, records: list[dict]) -> int:
    """Upsert the newest posture per agent from one ingest batch. Never raises."""
    latest: dict[str, dict] = {}
    for r in records:
        agent = r.get("agent_name") or meta.get("agent_name")
        p = r.get("posture")
        if not agent or not isinstance(p, dict):
            continue
        prev = latest.get(agent)
        if prev is None or str(p.get("collected_at") or "") >= str(prev.get("collected_at") or ""):
            latest[agent] = p
    if not latest:
        return 0
    now = datetime.now(timezone.utc)
    try:
        async with get_async_session() as db:
            rows = [{"agent_name": a, "os_family": p.get("os_family"), "collected_at": _ts(p.get("collected_at")) or now,
                     "received_at": now, "agent_version": str(p.get("agent_version") or "")[:32] or None,
                     "posture": p, "errors": p.get("errors") or {}} for a, p in latest.items()]
            stmt = pg_insert(AgentPosture).values(rows)
            stmt = stmt.on_conflict_do_update(index_elements=["agent_name"], set_={
                k: getattr(stmt.excluded, k) for k in ("os_family", "collected_at", "received_at",
                                                       "agent_version", "posture", "errors")})
            await db.execute(stmt)
            # v9.1: judge the OS benchmark on every report (score history → os_compliance_results)
            from compliance.os_bench import record
            for a, p in latest.items():
                try:
                    await record(db, a, p, _ts(p.get("collected_at")))
                except Exception as e:                           # noqa: BLE001
                    print(f"[posture] OS benchmark for {a} skipped: {e}")
            await db.commit()
        print(f"[posture] stored report for {', '.join(latest)}")
        from compliance.evidence import request_evaluation
        request_evaluation()
        return len(rows)
    except Exception as e:                                   # noqa: BLE001
        print(f"[posture] ingest failed: {e}")
        return 0
