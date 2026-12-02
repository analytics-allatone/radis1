"""v9.15.0 - update WAF gateway nodes from the console, the chosen ones, one after the other.

The console signs in to each host over SSH (waf_engine.node_ssh) and starts the host's own
update-gateway.sh through a root-owned script the setup lines create. update-gateway.sh downloads
the gateway package from the console, builds the image, switches to it, and rolls back by itself
when the new version does not come up healthy. The console then waits until the node reports the
new version before it goes on to the next node; a node that fails stops the job, so a bad package
never reaches every gateway.

Nothing here runs by itself: a job starts only through POST /waf/admin/gateway-updates.
"""
from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.orm.attributes import flag_modified

from models.waf_model import WafGateways
from models.waf_ops_model import WafGatewayUpdateJobs, WafNodeAccess

POLL_S = 10.0
SCRIPT_MAX_S = 25 * 60          # image build + switch
REPORT_MAX_S = 4 * 60           # after the script ended well: until the node reports the new version
ALIVE_S = 120                   # a running job writes its heartbeat at every poll; older than this = its process is gone
_TASKS: dict = {}               # job id -> asyncio.Task (this process)
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(t) -> Optional[str]:
    return t.isoformat() if t else None


def clean(text: str) -> str:
    return _ANSI.sub("", text or "")


def exit_code(log: str) -> Optional[int]:
    from waf_engine.node_ssh import UPDATE_EXIT
    m = re.findall(re.escape(UPDATE_EXIT) + r"(\d+)", log or "")
    return int(m[-1]) if m else None


def reason(log: str) -> str:
    """The line of update-gateway.sh that says why it failed."""
    lines = [ln.strip() for ln in clean(log).splitlines() if ln.strip()]
    for ln in reversed(lines):
        if ln.startswith("✘") or "rolling back" in ln or "ROLL-BACK FAILED" in ln or "was not found" in ln:
            return ln.lstrip("✘ ").strip()[:400]
    return (lines[-2] if len(lines) > 1 else lines[-1] if lines else "update-gateway.sh ended without a message")[:400]


async def candidates(db) -> dict:
    """Every gateway node with what the update button needs to know about it."""
    from api.v1.waf_gateway_api import _gw_out, package_version, version_tuple
    from waf_engine import node_restart as NR
    latest = package_version()
    nodes = (await db.execute(select(WafGateways).order_by(WafGateways.name))).scalars().all()
    acc = {a.gateway_id: a for a in (await db.execute(select(WafNodeAccess))).scalars().all()}
    # v9.15.1: a node without SSH access whose machine got a stored key (with its private half) at creation
    from models.cloud_model import SshKeys, WafCloudNodes
    stored = [k for k in (await db.execute(select(SshKeys).order_by(SshKeys.name))).scalars().all() if k.private_enc]
    cks = {}
    if stored:
        for cn in (await db.execute(select(WafCloudNodes).where(WafCloudNodes.gateway_id.isnot(None)).order_by(WafCloudNodes.id))).scalars().all():
            ids = set(cn.ssh_key_ids or []) | ({k.id for k in stored if k.add_to_gateways} if cn.mode == "automatic" else set())
            k = next((k for k in stored if k.id in ids), None)
            if k:
                cks[cn.gateway_id] = {"id": k.id, "name": k.name}
    out = []
    for g in nodes:
        st = _gw_out(g)["status"]
        a = acc.get(g.id)
        needs = bool(latest and g.agent_version and version_tuple(g.agent_version) < version_tuple(latest))
        grp, peers = await NR.group_peers(db, g)
        healthy_peers = [p.name for p in peers if NR._healthy(p)]
        if g.status == "pending":
            why = "never connected: finish its installation first"
        elif g.standby:
            why = "a stopped standby of the warm pool: it is updated when it starts"
        elif a is None:
            ck = cks.get(g.id)
            why = (f"SSH access is not set up yet - press 'Set up with the creation key' (key “{ck['name']}”)" if ck else
                   "SSH access to its host is not set up (Host logs > SSH access, or add the private key of the machine's SSH key under Cloud & SSH keys)")
        elif not (a.host_key and a.last_test_ok):
            why = "SSH access is set up but its last Test did not succeed"
        elif not g.agent_version:
            why = "its version is not known yet"
        elif not needs:
            why = f"already on {g.agent_version}"
        else:
            why = None
        out.append({"id": g.id, "name": g.name, "status": st, "version": g.agent_version, "needs_update": needs, "can_update": why is None,
                    "why_not": why, "group": grp.name if grp else None, "healthy_peers": healthy_peers,
                    "last_healthy": bool(NR._healthy(g) and not healthy_peers), "ssh_host": a.host if a else None,
                    "creation_key": cks.get(g.id) if a is None and g.status != "pending" and not g.standby else None})
    return {"latest_version": latest, "nodes": out}


def alive(j: WafGatewayUpdateJobs) -> bool:
    """Is a job in state running really being worked on - by this process, or (several server processes)
    by another one that wrote its heartbeat a moment ago?"""
    if j.id in _TASKS:
        return True
    hb = j.heartbeat_at or j.created_at
    return bool(hb and (_now() - hb).total_seconds() < ALIVE_S)


def job_out(j: Optional[WafGatewayUpdateJobs]) -> Optional[dict]:
    if j is None:
        return None
    state = j.state
    if state == "running" and not alive(j):
        state = "interrupted"                              # the server restarted while it ran
    done = sum(1 for n in j.nodes if n["state"] == "done")
    return {"id": j.id, "state": state, "actor": j.actor, "target_version": j.target_version, "stop_requested": j.stop_requested,
            "nodes": j.nodes, "done": done, "total": len(j.nodes), "created_at": _iso(j.created_at), "ended_at": _iso(j.ended_at)}


async def _save(db, j: WafGatewayUpdateJobs):
    flag_modified(j, "nodes")
    j.heartbeat_at = _now()
    await db.commit()


async def _one(db, j: WafGatewayUpdateJobs, n: dict, poll_s: float, script_max: float, report_max: float) -> bool:
    """Update one node. Fills n in place; True when the node runs the target version."""
    from api.v1.waf_gateway_api import _gw_out, version_tuple
    from utils.crypto import decrypt
    from waf_engine import node_restart as NR
    from waf_engine import node_ssh as SSH
    g = await db.get(WafGateways, n["id"])
    acc = (await db.execute(select(WafNodeAccess).where(WafNodeAccess.gateway_id == n["id"]))).scalars().first()
    ident = await SSH.identity_for(db, acc) if acc else None

    def end(state, msg):
        n.update(state=state, message=msg, ended_at=_iso(_now()))
        return state == "done"
    n.update(state="running", started_at=_iso(_now()), **{"from": g.agent_version if g else None})
    await _save(db, j)
    if g is None:
        return end("failed", "the node was deleted")
    if g.agent_version and j.target_version and version_tuple(g.agent_version) >= version_tuple(j.target_version):
        return end("skipped", f"already on {g.agent_version}") or True
    if acc is None or ident is None or not (acc.host_key and acc.last_test_ok):
        return end("failed", "SSH access to its host is not ready (Host logs > SSH access > Test)")
    _, peers = await NR.group_peers(db, g)
    if NR._healthy(g) and not any(NR._healthy(p) for p in peers) and not j.allow_last:
        return end("failed", f"{g.name} is the only healthy node of its group: updating it takes its sites offline for the restart. "
                             "Tick 'also the last healthy node of a group' to allow it.")
    key = decrypt(ident.private_enc)
    try:
        if acc.ssh_key_id:
            # signed in with the machine's own key (full sudo, or root): the console writes the update script itself,
            # every time, so that the host always has the current one
            p = await SSH.run(acc, key, SSH.build("update_prepare", acc), timeout=30)
            if "radis-update:prepared" not in p["out"]:
                return end("failed", f"could not write the update script on {acc.host}: user {acc.username} may not use sudo without a password "
                                     f"({SSH.redact((p['err'] or p['out']).strip())[-200:] or 'no message'})")
        r = await SSH.run(acc, key, SSH.build("update", acc), timeout=40)
    except SSH.SshError as e:
        return end("failed", str(e))
    out = r["out"] + r["err"]
    if "radis-update:no-wrapper" in out or "radis-update:not-allowed" in out:
        return end("failed", f"the host is not prepared for the update button: run the setup lines of Host logs > SSH access on {acc.host} "
                             "again (they create the update script and allow it), then Test. Or sign in with the key that was attached "
                             "when the machine was created (Cloud & SSH keys > add its private key) - then nothing has to be run on the host.")
    if "radis-update:already-running" in out:
        return end("failed", f"update-gateway.sh is already running on {acc.host}: wait until it ends")
    if "radis-update:started" not in out:
        return end("failed", SSH.command_failure("update", acc, r) or f"the update did not start: {SSH.redact(out)[-300:]}")
    n["message"] = "update-gateway.sh is running on the host (download, build, switch)"
    await _save(db, j)
    t0, code, log, misses = asyncio.get_event_loop().time(), None, "", 0
    while code is None:
        await asyncio.sleep(poll_s)
        if asyncio.get_event_loop().time() - t0 > script_max:
            n["log"] = SSH.redact(clean(log))[-3000:]
            return end("failed", f"update-gateway.sh did not end within {int(script_max // 60)} minutes: look at the host "
                                 f"(~{acc.username}/{SSH.UPDATE_LOG})")
        try:
            lr = await SSH.run(acc, key, SSH.build("update_log", acc), timeout=20)
            log, misses = lr["out"], 0
        except SSH.SshError as e:                          # the host may be busy building: a few misses are normal
            misses += 1
            if misses >= 12:
                return end("failed", f"lost the connection to the host while it updated: {e}")
            continue
        code = exit_code(log)
        last = [ln for ln in clean(log).splitlines() if ln.strip()]
        n["log"] = SSH.redact(clean(log))[-3000:]
        if last:
            n["message"] = last[-1].strip()[:200]
        await _save(db, j)
    if code != 0:
        return end("failed", reason(log))
    # the script says it is healthy: wait until the node itself reports the new version
    t1 = asyncio.get_event_loop().time()
    while True:
        db.expire(g)
        g = await db.get(WafGateways, n["id"])
        if g and g.agent_version and version_tuple(g.agent_version) >= version_tuple(j.target_version) and _gw_out(g)["status"] in ("online", "error"):
            n["to"] = g.agent_version
            return end("done", f"runs {g.agent_version} and reports to the console")
        if asyncio.get_event_loop().time() - t1 > report_max:
            n["to"] = g.agent_version if g else None
            return end("failed", f"update-gateway.sh ended well, but the node did not report {j.target_version} to the console within "
                                 f"{int(report_max // 60)} minutes (it reports {n['to'] or 'nothing'})")
        await _save(db, j)                                 # heartbeat
        await asyncio.sleep(poll_s)


async def run_job(job_id: int, poll_s: float = POLL_S, script_max: float = SCRIPT_MAX_S, report_max: float = REPORT_MAX_S) -> None:
    """The job, node after node. Stops at the first node that fails, or after the node in progress
    when a stop was asked for."""
    from db.db import get_async_session
    from models.waf_gateway_model import WafGatewayLogs
    try:
        async with get_async_session() as db:
            j = await db.get(WafGatewayUpdateJobs, job_id)
            if j is None:
                return
            failed = False
            for n in j.nodes:
                await db.refresh(j, ["stop_requested"])
                if failed or j.stop_requested:
                    n.update(state="not_started", message="not started: an earlier node failed" if failed else "not started: the job was stopped")
                    continue
                try:
                    ok = await _one(db, j, n, poll_s, script_max, report_max)
                except Exception as e:                     # noqa: BLE001 - a node's failure must end as a state, not as a lost task
                    n.update(state="failed", message=f"{e.__class__.__name__}: {str(e)[:300]}", ended_at=_iso(_now()))
                    ok = False
                failed = failed or (not ok and n["state"] == "failed")
                db.add(WafGatewayLogs(gateway_id=n["id"], gateway_name=n["name"], kind="agent", level="notice" if n["state"] != "failed" else "error",
                                      message=f"update from the console by {j.actor}: {n['state']} - {n.get('message') or ''}"[:1000],
                                      detail={"job": j.id, "from": n.get("from"), "to": n.get("to")}))
                await _save(db, j)
            j.state = "failed" if failed else "stopped" if any(n["state"] == "not_started" for n in j.nodes) else "done"
            j.ended_at = _now()
            await _save(db, j)
    finally:
        _TASKS.pop(job_id, None)


async def running(db) -> Optional[WafGatewayUpdateJobs]:
    rows = (await db.execute(select(WafGatewayUpdateJobs).where(WafGatewayUpdateJobs.state == "running")
                             .order_by(WafGatewayUpdateJobs.id.desc()))).scalars().all()
    live = None
    for j in rows:
        if alive(j):
            live = live or j
        else:                                              # left over from before a restart of the server
            j.state, j.ended_at = "interrupted", _now()
            for n in j.nodes:
                if n["state"] in ("waiting", "running"):
                    n.update(state="not_started" if n["state"] == "waiting" else "failed",
                             message="the RADIS server restarted during the job: check this node's version; update-gateway.sh on the host "
                                     "finishes or rolls back by itself")
            flag_modified(j, "nodes")
    return live


def start(job_id: int, **kw) -> None:
    _TASKS[job_id] = asyncio.get_running_loop().create_task(run_job(job_id, **kw))
