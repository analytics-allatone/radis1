"""Upgrade batches and jobs (v9.1).

A batch names the agents (explicit list / groups / the whole fleet, optionally one
OS) and the release per OS. A job in any active state is `done` as soon as the agent's
status ping reports the target version (the command reply can be lost when the agent
stops right after answering). The loop (`run()`, every LOOP_SECONDS) drives it:

    queued ──(online, a free slot)──▶ sent ──▶ downloading ──▶ installing ──▶ restarting ──▶ verifying ──▶ done
                                       │ no reply / refused          │ helper rolled back        │ no version in 10 min
                                       ▼                             ▼                           ▼
                                     failed                      rolled_back                   failed
    offline agents wait (24 h, then `offline`); after `stop_after_failures` failures the batch stops and the
    rest is `skipped`; cancel stops sending (agents already installing finish); pause / resume.

The agent reports each step as an `agent_update_progress` event (handle_progress, from the
MQTT ingest) and answers the command once the download is verified and the detached helper
started. `done` is decided here: the agent's next status ping (bots/agent_activity_status.py)
must report `agent_version == to_version`; a `failed-<version>` marker in that ping means the
helper rolled back (its apply.log tail is kept on the job).
"""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select, func

from agent_updates import releases as R
from db.db import get_async_session
from models.agent_model import Agents, AgentGroups
from models.agent_update_model import AgentReleases, AgentUpdateBatches, AgentUpdateJobs

LOOP_SECONDS = 5
REPLY_TIMEOUT = 900.0            # the agent answers after the download is verified → long
VERIFY_TIMEOUT = timedelta(minutes=10)
OFFLINE_AFTER = timedelta(hours=24)
ACTIVE = ("sent", "downloading", "installing", "restarting", "verifying")
TERMINAL = ("done", "failed", "rolled_back", "offline", "skipped", "cancelled")
FAILURES = ("failed", "rolled_back")
BATCH_OPEN = ("queued", "running", "paused")
ALERT_RULE = "AGENT-UPDATE-FAILED"
ALERT = {"severity": 3, "name": "Agent upgrade failed", "technique": "", "params": {"window_minutes": 1}}
STEP_STATE = {"downloading": "downloading", "verified": "downloading", "installing": "installing", "restarting": "restarting"}
NO_SELF_UPDATE = ("this agent is older than 9.1.1 and has no self-update command: install 9.1.1 on it once by hand "
                  "(Installation page / UNINSTALL.md for a clean reinstall) - every later version is then one click")


def failure_reason(result: dict) -> str:
    """The agent's error for a refused / failed agent_update, with the pre-9.1.1 case spelled out: an agent
    without the command answers "unsupported command 'agent_update'", which tells the admin nothing."""
    reason = str(result.get("error") or "the agent refused")
    return NO_SELF_UPDATE if "unsupported command" in reason else reason


WIN_PRE_921 = ("Windows agents before 9.2.1 crash on the first progress line of a remote upgrade (service log in the "
               "ANSI code page: \"'charmap' codec can't encode character\"): build window_agent.exe 9.2.1 and install it on "
               "this machine by hand once (build-and-install.ps1); every later version is then one click")
STATS = {"ticks": 0, "sent": 0, "done": 0, "failed": 0, "last_error": None}
_tasks: set[asyncio.Task] = set()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(ts) -> Optional[str]:
    return ts.isoformat() if ts else None


def os_key(agent_os: Optional[str]) -> Optional[str]:
    s = (agent_os or "").lower()
    if "windows" in s:
        return "windows"
    if "linux" in s or any(k in s for k in ("ubuntu", "debian", "centos", "rhel", "red hat", "oracle", "suse", "fedora", "alma", "rocky")):
        return "linux"
    return None


def _step(job: AgentUpdateJobs, step: str, detail: str = "", t: Optional[str] = None) -> None:
    steps = list(job.steps or [])
    steps.append({"t": t or _iso(_now()), "step": step, "detail": detail})
    job.steps = steps[-80:]
    job.last_event_at = _now()


def _finish(job: AgentUpdateJobs, state: str, error: Optional[str] = None, detail: Optional[str] = None) -> None:
    job.state = state
    job.error = error
    job.finished_at = _now()
    _step(job, state, detail or error or "")
    if state == "done":
        STATS["done"] += 1
    elif state in FAILURES:
        STATS["failed"] += 1


# ── batch creation ──────────────────────────────────────────────────────────
async def resolve_agents(db, scope: dict) -> list[Agents]:
    kind = scope.get("kind") or "agents"
    q = select(Agents)
    if kind == "agents":
        names = [str(n) for n in (scope.get("agents") or [])]
        q = q.where(Agents.agent_name.in_(names or ["-"]))
    elif kind == "groups":
        ids = [int(g) for g in (scope.get("group_ids") or [])]
        q = q.where(Agents.group_id.in_(ids or [-1]))
    rows = (await db.execute(q.order_by(Agents.agent_name))).scalars().all()
    wanted_os = scope.get("os")
    if wanted_os:
        rows = [a for a in rows if os_key(a.os) == wanted_os]
    return rows


async def plan(db, scope: dict, release_ids: dict, allow_downgrade: bool = False) -> dict:
    """What a batch would do: per agent the OS, from → to version and whether it is skipped (and why).
    Used by POST /agent-updates/batches (preview=true) and by create_batch."""
    agents = await resolve_agents(db, scope)
    rels: dict[str, AgentReleases] = {}
    for osn in R.OSES:
        rid = (release_ids or {}).get(osn)
        if rid:
            r = await db.get(AgentReleases, int(rid))
            if r and r.os == osn:
                rels[osn] = r
    if not rels:
        current = await R.current_by_os(db)
        rels = {k: v for k, v in current.items()}
    items, groups = [], {g.id: g.group_name for g in (await db.execute(select(AgentGroups))).scalars().all()}
    for a in agents:
        osn = os_key(a.os)
        rel = rels.get(osn) if osn else None
        item = {"agent_name": a.agent_name, "os": osn, "group": groups.get(a.group_id), "online": bool(a.is_active),
                "from_version": a.agent_version, "to_version": rel.version if rel else None,
                "release_id": rel.id if rel else None, "skip": None,
                "warning": None if a.agent_version else "version unknown: agents before 9.1.1 cannot self-update - if this fails, install 9.1.1 on it once by hand"}
        if osn is None:
            item["skip"] = f"unknown operating system {a.os!r}"
        elif rel is None:
            item["skip"] = f"no {osn} release on the server"
        elif a.agent_version and R.version_tuple(a.agent_version) == R.version_tuple(rel.version):
            item["skip"] = f"already on {rel.version}"
        elif a.agent_version and R.version_tuple(a.agent_version) > R.version_tuple(rel.version) and not allow_downgrade:
            item["skip"] = f"newer than the release ({a.agent_version} > {rel.version}); allow_downgrade is off"
        elif osn == "windows" and a.agent_version and R.version_tuple(a.agent_version) < (9, 2, 1):
            item["skip"] = WIN_PRE_921
        elif rel.min_from_version and a.agent_version and R.version_tuple(a.agent_version) < R.version_tuple(rel.min_from_version):
            item["skip"] = f"agent {a.agent_version} is older than {rel.min_from_version} — reinstall from the Installation page"
        items.append(item)
    return {"agents": items, "releases": {k: {"id": v.id, "version": v.version, "size": v.size} for k, v in rels.items()},
            "to_upgrade": sum(1 for i in items if not i["skip"]), "skipped": sum(1 for i in items if i["skip"])}


async def create_batch(db, *, name: str, scope: dict, release_ids: dict, concurrency: int = 5, stop_after_failures: int = 3,
                       start_at: Optional[datetime] = None, created_by: Optional[str] = None, base_url: Optional[str] = None,
                       allow_downgrade: bool = False) -> tuple[AgentUpdateBatches, list[AgentUpdateJobs]]:
    p = await plan(db, scope, release_ids, allow_downgrade)
    batch = AgentUpdateBatches(name=name, scope={**scope, "base_url": base_url, "allow_downgrade": bool(allow_downgrade)},
                               releases={k: v["id"] for k, v in p["releases"].items()},
                               concurrency=max(1, min(int(concurrency or 5), 100)),
                               stop_after_failures=max(0, int(stop_after_failures if stop_after_failures is not None else 3)),
                               start_at=start_at, state="queued", created_by=created_by)
    db.add(batch)
    await db.flush()
    jobs = []
    for it in p["agents"]:
        j = AgentUpdateJobs(batch_id=batch.id, agent_name=it["agent_name"], os=it["os"], from_version=it["from_version"],
                            to_version=it["to_version"], release_id=it["release_id"], created_by=created_by, state="queued", steps=[])
        if it["skip"]:
            j.state, j.error, j.finished_at = "skipped", it["skip"], _now()
            j.steps = [{"t": _iso(_now()), "step": "skipped", "detail": it["skip"]}]
        db.add(j)
        jobs.append(j)
    await db.flush()
    batch.counts = _counts(jobs)
    if not any(j.state == "queued" for j in jobs):
        batch.state, batch.finished_at = "done", _now()
    await db.commit()
    return batch, jobs


def _counts(jobs: list[AgentUpdateJobs]) -> dict:
    c = {"total": len(jobs), "queued": 0, "active": 0, "done": 0, "failed": 0, "rolled_back": 0, "offline": 0, "skipped": 0, "cancelled": 0}
    for j in jobs:
        if j.state in ACTIVE:
            c["active"] += 1
        elif j.state in c:
            c[j.state] += 1
    return c


# ── the loop ────────────────────────────────────────────────────────────────
async def run() -> None:
    await asyncio.sleep(3)
    while True:
        try:
            await tick()
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            STATS["last_error"] = f"{e!r}"
            print(f"[agent-updates] tick failed: {e!r}")
        await asyncio.sleep(LOOP_SECONDS)


async def tick(send=None) -> None:
    """One pass over every open batch: start those whose window opened, send to free slots,
    verify restarted agents, time out, stop after failures, finish batches."""
    STATS["ticks"] += 1
    now = _now()
    async with get_async_session() as db:
        batches = (await db.execute(select(AgentUpdateBatches).where(AgentUpdateBatches.state.in_(BATCH_OPEN + ("cancelled", "stopped")),
                                                                     AgentUpdateBatches.finished_at.is_(None))
                                    .order_by(AgentUpdateBatches.id))).scalars().all()
        if not batches:
            return
        agents = {a.agent_name: a for a in (await db.execute(select(Agents))).scalars().all()}
        to_send: list[tuple[int, str, dict]] = []
        for b in batches:
            if b.state == "queued":
                if b.start_at and b.start_at > now:
                    continue
                b.state, b.started_at = "running", now
            jobs = (await db.execute(select(AgentUpdateJobs).where(AgentUpdateJobs.batch_id == b.id).order_by(AgentUpdateJobs.id))).scalars().all()
            _verify(jobs, agents, now)
            failures = sum(1 for j in jobs if j.state in FAILURES)
            if b.state == "running" and b.stop_after_failures and failures >= b.stop_after_failures:
                b.state = "stopped"
                b.error = f"stopped after {failures} failure(s)"
                for j in jobs:
                    if j.state == "queued":
                        _finish(j, "skipped", "batch stopped after too many failures")
            if b.state == "running":
                active = sum(1 for j in jobs if j.state in ACTIVE)
                for j in jobs:
                    if active >= b.concurrency:
                        break
                    if j.state != "queued":
                        continue
                    a = agents.get(j.agent_name)
                    if a is None:
                        _finish(j, "failed", "agent is no longer enrolled")
                        continue
                    if not a.is_active:
                        if now - (j.created_at or now) > OFFLINE_AFTER:
                            _finish(j, "offline", "agent stayed offline for 24 h")
                        continue
                    rel = await db.get(AgentReleases, j.release_id) if j.release_id else None
                    if rel is None:
                        _finish(j, "failed", "the release was deleted")
                        continue
                    token = await R.mint_token(db, rel.id, j.id, j.agent_name)
                    base = (b.scope or {}).get("base_url") or ""
                    from core.settings import settings
                    base = (settings.public_base_url or base).rstrip("/")
                    args = {"url": f"{base}/api/v1/agent-releases/{rel.id}/download", "token": token, "sha256": rel.sha256,
                            "version": rel.version, "size": int(rel.size or 0), "job_id": j.id,
                            "allow_downgrade": bool((b.scope or {}).get("allow_downgrade"))}
                    j.state, j.sent_at, j.started_at, j.attempts = "sent", now, j.started_at or now, (j.attempts or 0) + 1
                    j.from_version = a.agent_version or j.from_version
                    _step(j, "token", f"server: one-time download token issued for release #{rel.id} {rel.version} "
                                      f"({rel.file_name}, {rel.size} bytes, sha256 {str(rel.sha256)[:16]}...), valid {R.TOKEN_TTL_MINUTES} min")
                    _step(j, "sent", f"server: agent_update {rel.version} sent over MQTT to {j.agent_name} "
                                     f"(reported version {a.agent_version or 'unknown'}, {a.os}); waiting up to {int(REPLY_TIMEOUT // 60)} min for its answer")
                    to_send.append((j.id, j.agent_name, args))
                    active += 1
                    STATS["sent"] += 1
            if not any(j.state in ("queued",) + ACTIVE for j in jobs):
                if b.state in ("running", "cancelled", "stopped") and not b.finished_at:
                    b.finished_at = now
                    if b.state == "running":
                        b.state = "done"
                    await _alert_if_failed(db, b, jobs)
            b.counts = _counts(jobs)
        await db.commit()
    for job_id, agent_name, args in to_send:
        t = asyncio.create_task(_send(job_id, agent_name, args, send))
        _tasks.add(t)
        t.add_done_callback(_tasks.discard)


def _verify(jobs: list[AgentUpdateJobs], agents: dict, now: datetime) -> None:
    for j in jobs:
        if j.state not in ACTIVE:
            continue
        a = agents.get(j.agent_name)
        if a is None:
            _finish(j, "failed", "agent is no longer enrolled")
            continue
        rep = a.update_report if isinstance(a.update_report, dict) else {}
        rep_at = _parse(rep.get("at"))
        seen = a.last_seen_at
        after_reply = j.last_event_at or j.sent_at or now
        if a.agent_version and j.to_version and R.version_tuple(a.agent_version) == R.version_tuple(j.to_version) \
                and seen is not None and seen >= (j.sent_at or now):
            j.helper_log = rep.get("log") or j.helper_log
            _finish(j, "done", None, f"agent reports {a.agent_version}")
            continue
        if rep.get("failed") and j.to_version and R.version_tuple(rep["failed"]) == R.version_tuple(j.to_version) \
                and rep_at is not None and rep_at >= after_reply:
            j.helper_log = rep.get("log")
            _finish(j, "rolled_back", rep.get("reason") or "the update helper rolled back", None)
            continue
        if j.state == "restarting" and seen is not None and seen > after_reply:
            j.state = "verifying"
            _step(j, "verifying", f"agent is back, reports {a.agent_version or 'no version'}")
        if j.state in ("sent", "downloading") and now - after_reply <= VERIFY_TIMEOUT:
            continue                      # the agent is still working (or silent): the reply / its timeout decides
        if now - after_reply > VERIFY_TIMEOUT:
            j.helper_log = rep.get("log") or j.helper_log
            hint = ""
            if "win" in (a.os or "").lower() and a.agent_version and R.version_tuple(a.agent_version) < (9, 3, 4):
                hint = (" - Windows agents before 9.3.4 start the update helper inside the service, and the service "
                        "stop kills it; install 9.3.4 on this machine by hand once (Installation page / "
                        "build-and-install.ps1), later versions update from here")
            elif "win" in (a.os or "").lower() and a.agent_version and (9, 3, 4) <= R.version_tuple(a.agent_version) < (9, 4, 2):
                hint = (f" - Windows agents {a.agent_version} start the update helper as a scheduled task that Windows does "
                        f"not start on battery power (it stays 'Queued'): check `schtasks /Query /TN GuardLynx-Update-{j.to_version} "
                        "/V /FO LIST` on the machine; plug it in (the queued update then runs) or install 9.4.2 by hand once - "
                        "9.4.2 agents allow battery power and report a helper that does not start")
            _finish(j, "failed", f"the agent did not report version {j.to_version} within 10 minutes"
                    + (f" (it reports {a.agent_version})" if a.agent_version else " (no status ping)") + hint)


def _parse(s) -> Optional[datetime]:
    if not s:
        return None
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


async def _send(job_id: int, agent_name: str, args: dict, send=None) -> None:
    """Send agent_update and record the agent's answer (runs as a task: the agent only answers
    after the download is verified)."""
    from utils.mqtt_utils import mqtt_request
    reply, err = None, None
    try:
        reply = await (send or mqtt_request)(agent_name=agent_name, command="agent_update", args=args, timeout=REPLY_TIMEOUT)
    except Exception as e:  # noqa: BLE001 — MQTT down etc.
        err = f"could not send the command: {getattr(e, 'detail', None) or e}"
    await on_reply(job_id, reply, err)


async def on_reply(job_id: int, reply: Optional[dict], err: Optional[str] = None) -> None:
    async with get_async_session() as db:
        j = await db.get(AgentUpdateJobs, job_id)
        if j is None or j.state in TERMINAL:
            return
        result = (reply or {}).get("result") if isinstance(reply, dict) else None
        if reply is not None:
            _step(j, "reply", "agent answered: " + json.dumps(reply, default=str)[:1500])
        if err:
            _finish(j, "failed", err)
        elif reply is None:
            if j.state in ("sent", "downloading"):
                _finish(j, "failed", f"no answer from the agent within {int(REPLY_TIMEOUT // 60)} minutes")
        elif not isinstance(result, dict):
            _finish(j, "failed", f"unexpected answer: {str(reply)[:200]}")
        elif result.get("success"):
            for s in result.get("log") or []:
                if isinstance(s, dict) and s.get("step") not in {x.get("step") for x in (j.steps or [])}:
                    _step(j, s.get("step", "?"), s.get("detail", ""), s.get("t"))
            j.state = "restarting"
            _step(j, "restarting", result.get("message") or "installing — restarting")
        else:
            reason = failure_reason(result)
            if result.get("refused") and reason.startswith("already on"):
                _finish(j, "skipped", reason)
            else:
                _finish(j, "failed", reason)
        await db.commit()


async def handle_progress(agent_name: str, event: dict) -> None:
    """MQTT ingest: an `agent_update_progress` event from the agent."""
    job_id = event.get("job_id")
    if not job_id:
        return
    try:
        async with get_async_session() as db:
            j = await db.get(AgentUpdateJobs, int(job_id))
            if j is None or j.agent_name != agent_name or j.state in TERMINAL:
                return
            step = str(event.get("step") or event.get("action") or "")
            _step(j, step, str(event.get("detail") or ""), event.get("timestamp"))
            if step == "failed":
                _finish(j, "failed", str(event.get("detail") or "the agent reported a failure"))
            elif step == "refused":
                reason = str(event.get("detail") or "refused")
                _finish(j, "skipped" if reason.startswith("already on") else "failed", reason)
            elif step in STEP_STATE and j.state in ACTIVE and ACTIVE.index(STEP_STATE[step]) > ACTIVE.index(j.state):
                j.state = STEP_STATE[step]          # only forward: a late "installing" never undoes "restarting"
            await db.commit()
    except Exception as e:  # noqa: BLE001
        print(f"[agent-updates] progress from {agent_name} not recorded: {e!r}")


async def _alert_if_failed(db, batch: AgentUpdateBatches, jobs: list[AgentUpdateJobs]) -> None:
    bad = [j for j in jobs if j.state in FAILURES]
    if not bad:
        return
    try:
        from detections.engine import raise_alert
        names = ", ".join(j.agent_name for j in bad[:8]) + (" …" if len(bad) > 8 else "")
        detail = (f"Agent upgrade batch #{batch.id} ({batch.name}): {len(bad)} of {len(jobs)} agent(s) failed or rolled back — {names}. "
                  f"First error: {bad[0].error or '-'}. See Administration → Agent updates.")
        await raise_alert(db, ALERT_RULE, ALERT, bad[0].agent_name, f"batch-{batch.id}", detail, count=len(bad),
                          category="agent", phase="Maintenance")
    except Exception as e:  # noqa: BLE001
        print(f"[agent-updates] alert failed: {e!r}")


# ── control ─────────────────────────────────────────────────────────────────
async def set_batch_state(db, batch: AgentUpdateBatches, action: str) -> str:
    if action == "pause":
        if batch.state not in ("queued", "running"):
            raise ValueError(f"cannot pause a {batch.state} batch")
        batch.state = "paused"
    elif action == "resume":
        if batch.state != "paused":
            raise ValueError(f"cannot resume a {batch.state} batch")
        batch.state = "running"
    elif action == "cancel":
        if batch.state not in BATCH_OPEN:
            raise ValueError(f"cannot cancel a {batch.state} batch")
        batch.state = "cancelled"
        jobs = (await db.execute(select(AgentUpdateJobs).where(AgentUpdateJobs.batch_id == batch.id))).scalars().all()
        for j in jobs:
            if j.state == "queued":
                _finish(j, "cancelled", "batch cancelled")
        batch.counts = _counts(jobs)
        if not any(j.state in ACTIVE for j in jobs):
            batch.finished_at = _now()
    else:
        raise ValueError(f"unknown action {action!r}")
    await db.commit()
    return batch.state


async def retry_agent(db, agent_name: str, created_by: Optional[str], base_url: Optional[str]) -> AgentUpdateJobs:
    """A new job for one agent: in its last batch when that is still open, else a new one-agent batch."""
    last = (await db.execute(select(AgentUpdateJobs).where(AgentUpdateJobs.agent_name == agent_name)
                             .order_by(AgentUpdateJobs.id.desc()).limit(1))).scalars().first()
    batch = await db.get(AgentUpdateBatches, last.batch_id) if last else None
    if batch is not None and batch.state in BATCH_OPEN and not any(
            j.state in ("queued",) + ACTIVE for j in (await db.execute(select(AgentUpdateJobs).where(
                AgentUpdateJobs.batch_id == batch.id, AgentUpdateJobs.agent_name == agent_name))).scalars().all()):
        p = await plan(db, {"kind": "agents", "agents": [agent_name]}, batch.releases or {}, bool((batch.scope or {}).get("allow_downgrade")))
        it = p["agents"][0] if p["agents"] else None
        if it is None:
            raise ValueError("agent not found")
        if it["skip"]:
            raise ValueError(it["skip"])
        j = AgentUpdateJobs(batch_id=batch.id, agent_name=agent_name, os=it["os"], from_version=it["from_version"], to_version=it["to_version"],
                            release_id=it["release_id"], created_by=created_by, state="queued", steps=[{"t": _iso(_now()), "step": "retry", "detail": "queued again"}])
        db.add(j)
        await db.commit()
        return j
    b, jobs = await create_batch(db, name=f"Retry {agent_name}", scope={"kind": "agents", "agents": [agent_name]}, release_ids={},
                                 concurrency=1, stop_after_failures=0, created_by=created_by, base_url=base_url)
    if not jobs:
        raise ValueError("agent not found")
    if jobs[0].state == "skipped":
        raise ValueError(jobs[0].error)
    return jobs[0]


# ── views ───────────────────────────────────────────────────────────────────
def job_view(j: AgentUpdateJobs) -> dict:
    elapsed = None
    if j.started_at:
        end = j.finished_at or _now()
        elapsed = int((end - j.started_at).total_seconds())
    return {"id": j.id, "batch_id": j.batch_id, "agent_name": j.agent_name, "os": j.os, "from_version": j.from_version,
            "to_version": j.to_version, "release_id": j.release_id, "state": j.state, "steps": j.steps or [], "error": j.error,
            "helper_log": j.helper_log, "attempts": j.attempts, "created_at": _iso(j.created_at), "sent_at": _iso(j.sent_at),
            "started_at": _iso(j.started_at), "finished_at": _iso(j.finished_at), "last_event_at": _iso(j.last_event_at),
            "elapsed_s": elapsed, "created_by": j.created_by}


def batch_view(b: AgentUpdateBatches) -> dict:
    scope = dict(b.scope or {})
    scope.pop("base_url", None)
    return {"id": b.id, "name": b.name, "scope": scope, "releases": b.releases or {}, "concurrency": b.concurrency,
            "stop_after_failures": b.stop_after_failures, "start_at": _iso(b.start_at), "state": b.state, "counts": b.counts or {},
            "error": b.error, "created_by": b.created_by, "created_at": _iso(b.created_at), "started_at": _iso(b.started_at),
            "finished_at": _iso(b.finished_at)}


async def latest_jobs_by_agent(db) -> dict[str, AgentUpdateJobs]:
    """The newest job per agent (for /get-agents update_state)."""
    sub = select(AgentUpdateJobs.agent_name, func.max(AgentUpdateJobs.id).label("mid")).group_by(AgentUpdateJobs.agent_name).subquery()
    rows = (await db.execute(select(AgentUpdateJobs).join(sub, AgentUpdateJobs.id == sub.c.mid))).scalars().all()
    return {j.agent_name: j for j in rows}


async def fleet(db) -> dict:
    """Counts per OS and version, the current releases, how many agents are outdated."""
    agents = (await db.execute(select(Agents))).scalars().all()
    current = await R.current_by_os(db)
    per: dict[str, dict[str, int]] = {}
    outdated, unknown, up_to_date = 0, 0, 0
    outdated_names = []
    for a in agents:
        osn = os_key(a.os) or "other"
        v = a.agent_version or "unknown"
        per.setdefault(osn, {})
        per[osn][v] = per[osn].get(v, 0) + 1
        rel = current.get(osn)
        if not a.agent_version:
            unknown += 1
        elif rel and R.newer(rel.version, a.agent_version):
            outdated += 1
            outdated_names.append(a.agent_name)
        else:
            up_to_date += 1
    return {"total": len(agents), "outdated": outdated, "up_to_date": up_to_date, "unknown": unknown, "outdated_agents": outdated_names,
            "by_os": {osn: [{"version": v, "count": n} for v, n in sorted(vs.items(), key=lambda kv: R.version_tuple(kv[0]), reverse=True)]
                      for osn, vs in per.items()},
            "current": {osn: {"id": r.id, "version": r.version, "size": r.size, "file_name": r.file_name} for osn, r in current.items()}}


# ── full log (v9.2.1): everything the server and the agent recorded, as text ───────────────
def job_log_text(j: AgentUpdateJobs, b: Optional[AgentUpdateBatches] = None, agent: Optional[Agents] = None) -> str:
    """One plain-text log for a job: header, every step (server and agent) in order, the helper's
    apply.log and the agent's last update report. What the admin copies into a ticket."""
    lines = [f"RADIS-Agent upgrade log - job #{j.id} - {j.agent_name}",
             f"batch: #{j.batch_id}" + (f" {b.name}" if b and b.name else ""),
             f"from {j.from_version or 'unknown'} to {j.to_version} (release #{j.release_id})",
             f"state: {j.state}" + (f" - {j.error}" if j.error else ""),
             f"created {_iso(j.created_at)} - sent {_iso(j.sent_at)} - finished {_iso(j.finished_at)} - attempts {j.attempts or 0}"]
    if agent is not None:
        lines.append(f"agent now: version {agent.agent_version or 'unknown'}, os {agent.os}, online {bool(agent.is_active)}, "
                     f"last seen {_iso(agent.last_seen_at)}")
    lines += ["", "steps:"]
    for s in sorted(j.steps or [], key=lambda x: str(x.get("t") or "")):   # server and agent steps in time order
        lines.append(f"  {s.get('t') or '-':32} {str(s.get('step') or '?'):12} {s.get('detail') or ''}")
    if j.helper_log:
        lines += ["", "update helper log (apply.log on the machine):", j.helper_log.rstrip()]
    rep = agent.update_report if agent is not None and isinstance(agent.update_report, dict) else None
    if rep:
        lines += ["", "agent's last update report:", json.dumps({k: v for k, v in rep.items() if k != "log"}, indent=1, default=str)]
        if rep.get("log") and rep.get("log") != j.helper_log:
            lines += ["", "apply.log from the report:", str(rep["log"]).rstrip()]
    return "\n".join(lines) + "\n"


async def fetch_agent_log(db, j: AgentUpdateJobs, send=None) -> dict:
    """Ask the agent (agent_update_status) for its current state and apply.log tail and store the log on
    the job; returns the agent's answer or {"error"}."""
    from utils.mqtt_utils import mqtt_request
    try:
        reply = await (send or mqtt_request)(agent_name=j.agent_name, command="agent_update_status", args={}, timeout=20)
    except Exception as e:  # noqa: BLE001
        return {"error": f"could not reach the broker: {e}"}
    if not reply:
        return {"error": "no answer from the agent within 20 s (offline?)"}
    result = reply.get("result") if isinstance(reply, dict) else None
    if not isinstance(result, dict):
        return {"error": f"unexpected answer: {str(reply)[:200]}"}
    log = result.get("apply_log") or result.get("log")
    if log:
        j.helper_log = str(log)[-20000:]
    _step(j, "status", "agent status fetched: " + json.dumps({k: v for k, v in result.items() if k not in ("apply_log", "log")}, default=str)[:800])
    await db.commit()
    return result
