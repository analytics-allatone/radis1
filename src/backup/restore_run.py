"""Restores to a point in time (v9.6.0): plan, start, drive, cancel.

A restore is run by an agent (`backup_restore`, agent/collectors/backup_restore.py) into a NEW folder
beside the original - RADIS never overwrites a database or a folder. For databases the copy is
started on another port and recovered to the chosen second; the admin checks it and switches over by
hand. The agent downloads each object with a short-lived signed GET URL and refuses any object whose
size or SHA-256 differs from what RADIS recorded when the backup was taken.

    queued -> running (downloading / restoring on the agent) -> done | failed | cancelled

The backup loop (backup/service.py tick) calls tick() here: one driver task per active restore,
resumed after a server restart (the agent keeps the job).
"""
from __future__ import annotations

import asyncio
import base64
import re
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select

from backup import chains as CH
from db.db import get_async_session
from models.backup_model import BackupDestinations, BackupPolicies, BackupRestores, BackupRuns

ACTIVE = ("queued", "running", "cancelling")
POLL_SECONDS = 4
URL_TTL = 6 * 3600
SILENT_LIMIT = timedelta(minutes=15)
AGENT_WAIT = timedelta(minutes=30)
_drivers: dict[int, asyncio.Task] = {}
PORTS = {"postgresql": 5433, "mysql": 3307, "mariadb": 3307}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(d) -> Optional[str]:
    return d.isoformat() if d else None


def step(r: BackupRestores, name: str, detail: str = "", t: Optional[str] = None) -> None:
    steps = list(r.steps or [])
    steps.append({"t": t or _iso(_now()), "step": name, "detail": (detail or "")[:4000]})
    r.steps = steps[-1000:]


def _run_view(x: dict) -> dict:
    return {"id": x["id"], "backup_type": x["backup_type"], "size_bytes": x.get("size_bytes"), "covers_to": _iso(x.get("covers_to") or x.get("finished_at")),
            "finished_at": _iso(x.get("finished_at")), "encrypted": bool(x.get("encrypted"))}


def plan_view(pl: dict, p: BackupPolicies, flagged: list[int]) -> dict:
    runs = [pl["base"]] + pl["incrementals"] + pl["logs"]
    w = pl["window"]
    notes = []
    if not pl["exact"]:
        notes.append("This policy has no log backups for that time: the restore brings back the newest backup taken before the moment "
                     f"you chose ({_iso(pl['restored_to'])}). Turn on continuous log backup for a restore to any second.")
    if flagged:
        notes.append(f"Backup(s) #{', #'.join(str(i) for i in flagged)} in this plan were taken while ransomware was suspected on the "
                     "source - choose a moment before them for a clean copy.")
    return {"chain_id": pl["chain_id"], "restored_to": _iso(pl["restored_to"]), "exact": pl["exact"], "any_second": pl["any_second"],
            "runs": [_run_view(x) for x in runs], "download_bytes": sum(int(x.get("size_bytes") or 0) for x in runs),
            "window": {"from": _iso(w["from"]), "to": _iso(w["to"]), "any_second": w["any_second"]},
            "engine": (p.source or {}).get("engine"), "method": (p.source or {}).get("method"), "kind": p.kind, "notes": notes,
            "default_port": PORTS.get(((p.source or {}).get("engine") or "").lower())}


async def make_plan(db, p: BackupPolicies, target: datetime) -> tuple[dict, dict]:
    """(plan from backup/chains.py, its view). Raises CH.PlanError."""
    from backup import service as SV
    runs = await SV.policy_runs(db, p.id)
    pl = CH.plan(runs, target, p.kind, p.source)
    ids = [x["id"] for x in [pl["base"]] + pl["incrementals"] + pl["logs"]]
    rows = (await db.execute(select(BackupRuns).where(BackupRuns.id.in_(ids)))).scalars().all()
    flagged = sorted(x.id for x in rows if ((x.flags or {}).get("ransomware") or {}).get("suspected"))
    return pl, plan_view(pl, p, flagged)


DIR_RE = re.compile(r"^(/[^\0]{2,400}|[A-Za-z]:\\[^\0]{2,400})$")


def check_target(target: dict, os_is_windows: bool, source: dict, kind: str) -> dict:
    """Clean {dir, port, start}; raises ValueError with the reason."""
    d = str(target.get("dir") or "").strip()
    if not DIR_RE.match(d):
        raise ValueError("restore folder: an absolute path, e.g. /var/restore/orders-2026-11-13 (Linux) or D:\\restore\\orders (Windows)")
    if os_is_windows != bool(re.match(r"^[A-Za-z]:\\", d)):
        raise ValueError("the restore folder does not match the agent's operating system "
                         + ("(Windows: D:\\restore\\orders)" if os_is_windows else "(Linux / Unix: /var/restore/orders)"))
    norm = d.rstrip("/\\").lower()
    for src in [str(x) for x in (source.get("paths") or [])] + [str(source.get("data_dir") or "")]:
        s = src.rstrip("/\\").lower()
        if s and (norm == s or norm.startswith(s + "/") or norm.startswith(s + "\\") or s.startswith(norm + "/") or s.startswith(norm + "\\")):
            raise ValueError(f"the restore folder must not be the original ({src}) or inside it - a restore never overwrites the original")
    out = {"dir": d, "start": bool(target.get("start", True))}
    if kind == "database":
        port = int(target.get("port") or PORTS.get((source.get("engine") or "").lower(), 0) or 0)
        if not 1024 <= port <= 65535:
            raise ValueError("port of the restored copy: 1024..65535 (not the port of the original database)")
        if source.get("port") and int(source["port"]) == port:
            raise ValueError(f"port {port} is the port of the original database - the copy needs another one")
        out["port"] = port
    if target.get("os_user"):
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_-]{0,31}$", str(target["os_user"])):
            raise ValueError("OS user: letters, digits, _ and -")
        out["os_user"] = str(target["os_user"])
    return out


async def create(db, p: BackupPolicies, target_time: datetime, agent_name: str, target: dict, user: Optional[str]) -> BackupRestores:
    cap = CH.capabilities(p.kind, p.source)
    if not cap["restore"]:
        raise ValueError("an automatic restore is not available for this backup method - use a run's Restore steps (History)")
    busy = (await db.execute(select(BackupRestores).where(BackupRestores.agent_name == agent_name, BackupRestores.state.in_(ACTIVE))
                             .limit(1))).scalars().first()
    if busy is not None:
        raise ValueError(f"restore #{busy.id} is still {busy.state} on {agent_name} - one at a time per agent")
    pl, view = await make_plan(db, p, target_time)
    r = BackupRestores(policy_id=p.id, policy_name=p.name, kind=p.kind, agent_name=agent_name, target_time=target_time,
                       restored_to=pl["restored_to"], plan=view, target=target, state="queued", steps=[], created_by=user,
                       progress={"phase": "queued"})
    step(r, "queued", f"restore of '{p.name}' to {_iso(target_time)} on {agent_name} into {target['dir']}"
                      + (f", port {target.get('port')}" if target.get("port") else "") + (f" by {user}" if user else "")
                      + f": full backup #{pl['base']['id']}" + (f", {len(pl['incrementals'])} incremental" if pl["incrementals"] else "")
                      + (f", {len(pl['logs'])} log backup(s)" if pl["logs"] else ""))
    db.add(r)
    await db.flush()
    return r


async def tick() -> None:
    async with get_async_session() as db:
        ids = (await db.execute(select(BackupRestores.id).where(BackupRestores.state.in_(ACTIVE)))).scalars().all()
    for rid in ids:
        if rid in _drivers and not _drivers[rid].done():
            continue
        t = asyncio.create_task(drive(rid))
        _drivers[rid] = t
        t.add_done_callback(lambda _t, rid=rid: _drivers.pop(rid, None) if _drivers.get(rid) is _t else None)


async def _finish(rid: int, state: str, error: Optional[str] = None, result: Optional[dict] = None) -> None:
    async with get_async_session() as db:
        r = await db.get(BackupRestores, rid)
        if r is None or r.state in ("done", "failed", "cancelled"):
            return
        r.state, r.error, r.finished_at = state, (error or None) and error[:4000], _now()
        if result is not None:
            r.result = result
        r.progress = {**(r.progress or {}), "phase": state}
        step(r, state, error or (f"the copy is in {(r.target or {}).get('dir')}; the original was not touched"))
        await db.commit()


def _merge_log(r: BackupRestores, log: list) -> None:
    seen = {(s.get("t"), s.get("step")) for s in (r.steps or []) if str(s.get("step", "")).startswith("agent: ")}
    for e in log or []:
        k = (e.get("t"), "agent: " + str(e.get("step")))
        if k not in seen:
            step(r, k[1], str(e.get("detail") or ""), t=e.get("t"))
            seen.add(k)


def next_steps(kind: str, engine: str, res: dict, target: dict) -> list[str]:
    """What the admin does with the restored copy (shown with the result)."""
    d = target.get("dir")
    if kind == "app":
        return [f"The files are in {res.get('files_dir')}, under their original paths.",
                "Compare them with the original and copy back what you need (stop the application first when you replace live files).",
                f"Delete {d} when you are done."]
    if not res.get("started"):
        return [f"The copy was prepared in {res.get('data_dir')} and not started. Start it with: {res.get('start_command')}",
                f"Delete {d} when you are done."]
    out = [f"The restored copy runs on port {res.get('port')} of this machine (reachable from the machine itself only). Connect: {res.get('connect')}",
           "Check the data. The original database was not touched and is still running.",
           "To use the copy: export what you need from it (pg_dump / mysqldump of the tables) and load it into the original, "
           "or stop the original and point the application at the copy.",
           f"Stop the copy: {res.get('stop_command')}", f"Delete {d} when you are done."]
    if engine == "postgresql":
        out.insert(2, "The copy runs with default settings when the original keeps postgresql.conf outside its data folder - "
                      "copy your settings in before using it for real work.")
    return out


async def drive(rid: int) -> None:
    """One restore from queued to done / failed / cancelled. Never raises."""
    from backup import service as SV
    from backup import stores as ST
    from models.agent_model import Agents
    job_id = f"rst-{rid}"
    try:
        async with get_async_session() as db:
            r = await db.get(BackupRestores, rid)
            if r is None:
                return
            agent = r.agent_name
            if r.state == "cancelling":
                await db.commit()
                await SV._send(agent, "backup_restore_cancel", {"job_id": job_id}, timeout=60)
                await _finish(rid, "cancelled", "cancelled by an admin; the restore folder was left for inspection - delete it by hand")
                return
            if r.state == "queued":
                p = await db.get(BackupPolicies, r.policy_id)
                d = await db.get(BackupDestinations, p.destination_id) if p else None
                a = (await db.execute(select(Agents).where(Agents.agent_name == agent))).scalars().first()
                if p is None or d is None:
                    await db.commit()
                    await _finish(rid, "failed", "the policy or its destination was deleted")
                    return
                if a is None or not a.is_active:
                    if _now() - (r.created_at or _now()) > AGENT_WAIT:
                        await db.commit()
                        await _finish(rid, "failed", f"agent {agent} stayed offline for {int(AGENT_WAIT.total_seconds() // 60)} min")
                    else:
                        await db.commit()
                    return
                ids = [x["id"] for x in (r.plan or {}).get("runs") or []]
                rows = {x.id: x for x in (await db.execute(select(BackupRuns).where(BackupRuns.id.in_(ids)))).scalars().all()}
                items, key_b64 = [], None
                try:
                    async with await SV.store_for(db, d) as s:
                        for i in ids:
                            x = rows.get(i)
                            obj = next((o for o in (x.objects or []) if o.get("role") == "backup"), None) if x else None
                            if x is None or obj is None or (x.retention or {}).get("deleted"):
                                raise ValueError(f"backup #{i} is no longer in the bucket (deleted by retention?) - make the plan again")
                            items.append({"role": x.backup_type or "full", "run_id": x.id, "name": (x.artifact or {}).get("name") or obj["key"].rsplit("/", 1)[-1],
                                          "url": await s.presign_get(obj["key"], URL_TTL), "size": obj.get("size"), "sha256": x.checksum,
                                          "encrypted": bool(x.encrypted), "position": x.position or {}})
                            if x.encrypted:
                                k = SV.policy_key(p, x.key_id)
                                if k is None:
                                    raise ValueError(f"backup #{i} is encrypted with key {x.key_id}, which the policy no longer holds")
                                if key_b64 is not None and key_b64 != base64.b64encode(k).decode():
                                    raise ValueError("the backups of this plan were encrypted with different keys (the key was rotated inside "
                                                     "the chain) - restore by hand with the runs' Restore steps")
                                key_b64 = base64.b64encode(k).decode()
                except (ValueError, ST.StoreError) as e:
                    await db.commit()
                    await _finish(rid, "failed", str(e))
                    return
                src = p.source or {}
                full = rows[ids[0]]
                args = {"job_id": job_id, "kind": p.kind, "engine": src.get("engine"), "method": src.get("method"),
                        "major": (full.position or {}).get("major"), "items": items, "target_time": _iso(r.target_time),
                        "any_second": bool((r.plan or {}).get("any_second")), "target": dict(r.target or {}),
                        "tool_path": src.get("tool_path")}
                if key_b64:
                    args["key_b64"] = key_b64
                r.state, r.started_at, r.last_poll_at = "running", _now(), _now()
                r.progress = {"phase": "downloading", "bytes_done": 0, "bytes_total": sum(int(i.get("size") or 0) for i in items)}
                step(r, "sent", f"backup_restore sent to {agent}: {len(items)} object(s), signed links valid {URL_TTL // 3600} h")
                await db.commit()
                rep = await SV._send(agent, "backup_restore", args, timeout=120)
                if rep is None or not rep.get("success"):
                    async with get_async_session() as db2:
                        r2 = await db2.get(BackupRestores, rid)
                        _merge_log(r2, (rep or {}).get("log") or [])
                        await db2.commit()
                    await _finish(rid, "failed", (rep or {}).get("error") or f"agent {agent} did not answer backup_restore "
                                  "(offline, or older than 9.6.0 without the restore commands)")
                    return
            else:
                await db.commit()
        while True:
            await asyncio.sleep(POLL_SECONDS)
            async with get_async_session() as db:
                r = await db.get(BackupRestores, rid)
                if r is None or r.state in ("done", "failed", "cancelled"):
                    return
                cancelling = r.state == "cancelling"
                await db.commit()
            if cancelling:
                await SV._send(agent, "backup_restore_cancel", {"job_id": job_id}, timeout=60)
                await _finish(rid, "cancelled", "cancelled by an admin; the restore folder was left for inspection - delete it by hand")
                return
            st = await SV._send(agent, "backup_restore_status", {"job_id": job_id}, timeout=30)
            async with get_async_session() as db:
                r = await db.get(BackupRestores, rid)
                if st is None or st.get("transport_error"):
                    silent = _now() - (r.last_poll_at or _now()) > SILENT_LIMIT
                    await db.commit()
                    if silent:
                        await _finish(rid, "failed", f"agent {agent} did not answer for {int(SILENT_LIMIT.total_seconds() // 60)} min - "
                                      "the restore may still be running there; check the restore folder")
                        return
                    continue
                r.last_poll_at = _now()
                _merge_log(r, st.get("log") or [])
                ast = st.get("state")
                r.progress = {"phase": ast, "bytes_done": int(st.get("bytes_done") or 0), "bytes_total": int(st.get("bytes_total") or 0)}
                p = await db.get(BackupPolicies, r.policy_id)
                target = dict(r.target or {})
                await db.commit()
            if ast in ("downloading", "restoring"):
                continue
            await SV._send(agent, "backup_restore_cancel", {"job_id": job_id}, timeout=30)      # the agent forgets the finished job
            if ast == "done":
                res = dict(st.get("result") or {})
                res["next_steps"] = next_steps(p.kind if p else "database", ((p.source or {}).get("engine") or "").lower() if p else "", res, target)
                await _finish(rid, "done", None, res)
            elif ast == "cancelled":
                await _finish(rid, "cancelled", "cancelled on the agent")
            else:
                await _finish(rid, "failed", f"agent: {st.get('error') or ast}")
            return
    except asyncio.CancelledError:
        raise
    except Exception as e:  # noqa: BLE001
        await _finish(rid, "failed", f"internal error: {e.__class__.__name__}: {e}")


def view(r: BackupRestores, full: bool = False) -> dict:
    v = {"id": r.id, "policy_id": r.policy_id, "policy_name": r.policy_name, "kind": r.kind, "agent_name": r.agent_name,
         "target_time": _iso(r.target_time), "restored_to": _iso(r.restored_to), "target": r.target or {}, "state": r.state,
         "progress": r.progress or {}, "error": r.error, "result": r.result, "created_by": r.created_by,
         "created_at": _iso(r.created_at), "started_at": _iso(r.started_at), "finished_at": _iso(r.finished_at),
         "last_step": (r.steps or [None])[-1], "runs": len((r.plan or {}).get("runs") or [])}
    if full:
        v["steps"] = r.steps or []
        v["plan"] = r.plan or {}
    return v
