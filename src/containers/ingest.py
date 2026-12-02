"""Ingest of the agent's container events (v9.4), called by db.db.push_data_to_db.

container_inventory  the agent's full container list (sent when something changed, else every 15 min):
                     container_hosts row upserted; every container upserted into `containers` (one row per
                     agent + container id); containers missing from the list get `gone_at`. Transitions become
                     container_events rows (seen, started, stopped with exit code, restarted, oom, privileged,
                     gone) and raise CONTAINER-RESTART-LOOP / CONTAINER-PRIVILEGED-NEW / CONTAINER-OOM.
container_stats      30 s samples -> container_stats (hypertable) and the last sample on the containers row.

Never raises: a malformed event is skipped with a log line (the ingest batch must go on).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import and_, bindparam, func, insert, select, update

from containers import rules as R

MAX_CONTAINERS = 5000


def _ts(v) -> datetime:
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    if isinstance(v, str) and v:
        try:
            d = datetime.fromisoformat(v.replace("Z", "+00:00"))
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _opt_ts(v) -> Optional[datetime]:
    return _ts(v) if v else None


def _s(v, n: int) -> Optional[str]:
    if v is None:
        return None
    return str(v)[:n]


def _int(v) -> Optional[int]:
    try:
        return int(v) if v is not None and v != "" else None
    except (TypeError, ValueError):
        return None


async def ingest_containers(cat: str, meta: dict, records: list[dict]) -> int:
    from db.db import get_async_session
    agent = (meta or {}).get("agent_name") or (records[0].get("agent_name") if records else None)
    if not agent:
        return 0
    n = 0
    try:
        async with get_async_session() as db:
            for ev in sorted(records, key=lambda e: str(e.get("timestamp") or "")):
                if cat == "container_inventory":
                    n += await ingest_inventory(db, agent, meta or {}, ev)
                else:
                    n += await ingest_stats(db, agent, ev)
            await db.commit()
    except Exception as e:  # noqa: BLE001
        print(f"[containers] {cat} from {agent} not stored: {e!r}")
    return n


def _host_values(ev: dict, meta: dict, ts: datetime, records: list[dict]) -> dict:
    k8s = ev.get("k8s") if isinstance(ev.get("k8s"), dict) else None
    return {"runtimes": ev.get("runtimes") or [], "absent": ev.get("absent") or {},
            "k8s_cluster": _s((k8s or {}).get("cluster") or meta.get("k8s_cluster"), 128),
            "k8s_node": _s((k8s or {}).get("node") or meta.get("k8s_node"), 255), "k8s": k8s,
            "agent_container": _s(ev.get("agent_container"), 64),
            "containers_total": len(records), "containers_running": sum(1 for r in records if r.get("state") == "running"),
            "inventory_at": ts, "updated_at": datetime.now(timezone.utc)}


def _row_values(rec: dict, cluster: Optional[str], ts: datetime) -> dict:
    k = rec.get("k8s") if isinstance(rec.get("k8s"), dict) else None
    return {
        "runtime": _s(rec.get("runtime") or "unknown", 32), "name": _s(rec.get("name"), 255), "image": _s(rec.get("image"), 512),
        "image_id": _s(rec.get("image_id"), 160), "image_digest": _s(rec.get("image_digest"), 160),
        "state": _s(rec.get("state") or "unknown", 32), "status_text": _s(rec.get("status_text"), 255),
        "started_at": _opt_ts(rec.get("started_at")), "finished_at": _opt_ts(rec.get("finished_at")),
        "created": _opt_ts(rec.get("created")), "exit_code": _int(rec.get("exit_code")),
        "oom_killed": rec.get("oom_killed") if isinstance(rec.get("oom_killed"), bool) else None,
        "reason": _s(rec.get("reason"), 300), "restart_count": _int(rec.get("restart_count")),
        "privileged": rec.get("privileged") if isinstance(rec.get("privileged"), bool) else None,
        "labels": rec.get("labels") or {}, "ports": rec.get("ports") or [], "mounts": rec.get("mounts") or [],
        "networks": rec.get("networks") or [], "ips": [str(i)[:64] for i in (rec.get("ips") or [])][:16], "network_mode": _s(rec.get("network_mode"), 128),
        "command": _s(rec.get("command"), 500), "actions": rec.get("actions") or [], "endpoint": _s(rec.get("endpoint"), 255),
        "k8s_cluster": _s(cluster, 128) if k else None, "k8s_namespace": _s((k or {}).get("namespace"), 255),
        "k8s_pod": _s((k or {}).get("pod"), 255), "k8s_container": _s((k or {}).get("container"), 255),
        "k8s_pod_uid": _s((k or {}).get("pod_uid"), 64), "k8s": k, "pid": _int(rec.get("pid")),
        "last_seen": ts, "gone_at": None,
    }


async def ingest_inventory(db, agent: str, meta: dict, ev: dict) -> int:
    from models.container_model import ContainerEvents, ContainerHosts, Containers
    from detections.engine import load_rules
    ts = _ts(ev.get("timestamp"))
    recs = [r for r in (ev.get("containers") or []) if isinstance(r, dict) and r.get("id")][:MAX_CONTAINERS]
    host_vals = _host_values(ev, meta, ts, recs)
    host = (await db.execute(select(ContainerHosts).where(ContainerHosts.agent_name == agent))).scalars().first()
    if host is None:
        host = ContainerHosts(agent_name=agent, **host_vals)
        db.add(host)
    else:
        if host.inventory_at and host.inventory_at > ts:
            return 0                                   # an older snapshot replayed from the agent's retry cache
        for k, v in host_vals.items():
            setattr(host, k, v)
    cluster = host_vals["k8s_cluster"]
    ids = [r["id"][:64] for r in recs]
    existing = {c.container_id: c for c in (await db.execute(
        select(Containers).where(Containers.agent_name == agent, Containers.container_id.in_(ids)))).scalars().all()} if ids else {}
    rules = await load_rules(db)
    events: list[dict] = []

    k8s_of = {r["id"][:64]: (r.get("k8s") or {}) for r in recs}

    def evt(cid, name, kind, **detail):
        k = k8s_of.get(cid) or {}
        if k.get("pod"):
            detail["k8s"] = f"{k.get('namespace')}/{k.get('pod')}/{k.get('container')}"
        events.append({"ts": ts, "agent_name": agent, "container_id": cid, "name": name, "kind": kind,
                       "detail": {k: v for k, v in detail.items() if v is not None}})

    alerts: list[tuple] = []

    async def restarted(cid, name, ent, vals, prev_rc):
        rc = vals["restart_count"]
        evt(cid, name, "restarted", restarts=rc - prev_rc, restart_count=rc, exit_code=vals["exit_code"], reason=vals["reason"])
        p = R.params(rules, "CONTAINER-RESTART-LOOP")
        window = max(1, int(p.get("window_minutes") or 15))
        cond = [ContainerEvents.agent_name == agent, ContainerEvents.kind == "restarted", ContainerEvents.ts >= ts - timedelta(minutes=window)]
        if vals["k8s_pod"]:        # Kubernetes: every restart is a new container id of the same pod container
            cond.append(ContainerEvents.detail["k8s"].astext == f"{vals['k8s_namespace']}/{vals['k8s_pod']}/{vals['k8s_container']}")
        else:
            cond.append(ContainerEvents.container_id == cid)
        recent = (await db.execute(select(ContainerEvents.detail).where(*cond))).scalars().all()
        total = (rc - prev_rc) + sum(int((d or {}).get("restarts") or 0) for d in recent)
        if total >= int(p.get("restarts") or 3):
            alerts.append(("CONTAINER-RESTART-LOOP", ent, f"{name} on {agent} restarted {total} times in {window} min "
                           f"(restart count {rc}; last exit code {vals['exit_code']}{', ' + vals['reason'] if vals['reason'] else ''}).", total))

    for rec in recs:
        cid = rec["id"][:64]
        vals = _row_values(rec, cluster, ts)
        name = vals["name"] or cid[:12]
        ent = R.entity_of(vals["name"], cid, rec.get("k8s"))
        row = existing.get(cid)
        if row is None:
            prev_k8s = None
            if vals["k8s_pod"] and vals["restart_count"] is not None:
                prev_k8s = (await db.execute(select(Containers.restart_count).where(
                    Containers.agent_name == agent, Containers.k8s_namespace == vals["k8s_namespace"], Containers.k8s_pod == vals["k8s_pod"],
                    Containers.k8s_container == vals["k8s_container"], Containers.container_id != cid, Containers.restart_count.isnot(None))
                    .order_by(Containers.first_seen.desc()).limit(1))).scalar()
            row = Containers(agent_name=agent, container_id=cid, first_seen=ts, **vals)
            db.add(row)
            evt(cid, name, "seen", state=vals["state"], image=vals["image"], restart_count=vals["restart_count"])
            if prev_k8s is not None and vals["restart_count"] > prev_k8s:
                await restarted(cid, name, ent, vals, prev_k8s)
            if vals["privileged"]:
                evt(cid, name, "privileged", image=vals["image"])
                alerts.append(("CONTAINER-PRIVILEGED-NEW", ent, f"Privileged container {name} ({vals['image'] or '?'}, {vals['runtime']}) on {agent}"
                               + (f", Kubernetes {vals['k8s_namespace']}/{vals['k8s_pod']}" if vals["k8s_pod"] else "")
                               + ": it has every capability and the host's devices.", 1))
            if vals["oom_killed"] or vals["reason"] == "OOMKilled":
                evt(cid, name, "oom", exit_code=vals["exit_code"], finished_at=rec.get("finished_at"))
                alerts.append(("CONTAINER-OOM", ent, f"{name} on {agent} was killed out of memory (exit code {vals['exit_code']})"
                               + (f" at {rec.get('finished_at')}" if rec.get("finished_at") else "") + ".", 1))
            continue
        prev_state, prev_rc, prev_priv = row.state, row.restart_count, row.privileged
        prev_oom, prev_fin, was_gone = (row.oom_killed or row.reason == "OOMKilled"), row.finished_at, row.gone_at is not None
        for k, v in vals.items():
            setattr(row, k, v)
        if was_gone:
            evt(cid, name, "seen", state=vals["state"], note="back after being gone")
        if prev_state != vals["state"]:
            if vals["state"] == "running":
                evt(cid, name, "started", previous=prev_state, started_at=rec.get("started_at"))
            elif vals["state"] in ("exited", "dead"):
                evt(cid, name, "stopped", previous=prev_state, exit_code=vals["exit_code"], reason=vals["reason"])
            else:
                evt(cid, name, vals["state"] or "unknown", previous=prev_state)
        rc = vals["restart_count"]
        if rc is not None and prev_rc is not None and rc > prev_rc:
            await restarted(cid, name, ent, vals, prev_rc)
        if vals["privileged"] and prev_priv is False:
            evt(cid, name, "privileged", image=vals["image"])
            alerts.append(("CONTAINER-PRIVILEGED-NEW", ent, f"{name} on {agent} now runs privileged ({vals['image'] or '?'}).", 1))
        oom_now = bool(vals["oom_killed"] or vals["reason"] == "OOMKilled")
        if oom_now and (not prev_oom or (vals["finished_at"] and vals["finished_at"] != prev_fin)):
            evt(cid, name, "oom", exit_code=vals["exit_code"], finished_at=rec.get("finished_at"))
            alerts.append(("CONTAINER-OOM", ent, f"{name} on {agent} was killed out of memory (exit code {vals['exit_code']})"
                           + (f" at {rec.get('finished_at')}" if rec.get("finished_at") else "") + ".", 1))
    # containers no longer reported by the agent
    gone = (await db.execute(select(Containers).where(Containers.agent_name == agent, Containers.gone_at.is_(None),
                                                       Containers.container_id.notin_(ids) if ids else Containers.id.isnot(None)))).scalars().all()
    for row in gone:
        row.gone_at = ts
        row.state = "gone" if row.state == "running" else row.state
        evt(row.container_id, row.name or row.container_id[:12], "gone", last_state=row.state)
    await db.flush()
    if events:
        await db.execute(insert(ContainerEvents), events)
    for rule_id, ent, detail, count in alerts:
        await R.alert(db, rule_id, agent, ent, detail, count)
    return len(recs)


async def ingest_stats(db, agent: str, ev: dict) -> int:
    from models.container_model import ContainerHosts, ContainerStats, Containers
    ts = _ts(ev.get("timestamp"))
    rows = []
    for s in ev.get("stats") or []:
        if not isinstance(s, dict) or not s.get("id"):
            continue
        rows.append({"ts": ts, "agent_name": agent, "container_id": str(s["id"])[:64],
                     "cpu_percent": s.get("cpu"), "mem_bytes": _int(s.get("mem")), "mem_limit": _int(s.get("lim")),
                     "rx_bytes": _int(s.get("rx")), "tx_bytes": _int(s.get("tx")), "rx_rate": s.get("rxr"), "tx_rate": s.get("txr"),
                     "pids": _int(s.get("pids"))})
    if not rows:
        return 0
    await db.execute(insert(ContainerStats), rows)
    conn = await db.connection()
    t = Containers.__table__
    await conn.execute(
        update(t).where(and_(t.c.agent_name == bindparam("b_agent"), t.c.container_id == bindparam("b_cid")))
        .values(cpu_percent=bindparam("b_cpu"), mem_bytes=bindparam("b_mem"), mem_limit=bindparam("b_lim"),
                rx_rate=bindparam("b_rxr"), tx_rate=bindparam("b_txr"), stats_at=bindparam("b_ts")),
        [{"b_agent": agent, "b_cid": r["container_id"], "b_cpu": r["cpu_percent"], "b_mem": r["mem_bytes"], "b_lim": r["mem_limit"],
          "b_rxr": r["rx_rate"], "b_txr": r["tx_rate"], "b_ts": ts} for r in rows])
    await db.execute(update(ContainerHosts).where(ContainerHosts.agent_name == agent).values(stats_at=ts))
    return len(rows)


async def counts(db) -> dict:
    """Small summary for smoke tests / health: containers known, running, hosts."""
    from models.container_model import ContainerHosts, Containers
    total = (await db.execute(select(func.count()).select_from(Containers).where(Containers.gone_at.is_(None)))).scalar() or 0
    hosts = (await db.execute(select(func.count()).select_from(ContainerHosts))).scalar() or 0
    return {"containers": int(total), "hosts": int(hosts)}
