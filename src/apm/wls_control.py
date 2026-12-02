"""APM - start / stop / restart of WebLogic servers (v9.8.0), server side of the agent command `wls_control`.

status()   the servers of the domain as the Administration Server reports them now (state, health, machine,
           restart required) and the actions of this agent session with every step. A failed action gets its
           `diagnosis`: the exact error (the innermost "Caused by" / the task error) and what the catalogue in
           apm/wls_errors.py knows about it.
control()  asks the agent to start / stop / force-stop / restart one server. The agent answers at once with
           the job; the console follows it through status(). A one-time administrator goes to the agent with
           the call and is never stored, logged or audited.
"""
from __future__ import annotations

from typing import Optional

from fastapi import HTTPException

from apm import wls_errors as WE
from apm.configure import _admin, _ask

ACTIONS = ("start", "stop", "force_stop", "restart")
OLD = "This agent is older than 9.8.0. Update it (Administration -> Agent updates), then try again."


def _old(res: dict) -> dict:
    e = str(res.get("error") or "").lower()
    if not res.get("success") and ("unknown command" in e or "not registered" in e or "unsupported command" in e):
        return {**res, "hint": OLD, "old_agent": True}
    return res


def job_view(j: dict) -> dict:
    """A job as the console shows it: with the diagnosis when it failed."""
    out = dict(j)
    if j.get("state") == "failed":
        lines = [str(x.get("line") or "") for x in (j.get("lines") or []) if isinstance(x, dict)]
        text = "\n".join([str(j.get("error") or ""), str(j.get("task_error") or ""), *lines])
        d = WE.diagnose(text)
        out["diagnosis"] = {"exact": j.get("task_error") if not d["exact"] else d["exact"], "explanations": d["explanations"],
                            "read_files": sorted({str(x.get("file")) for x in (j.get("lines") or []) if isinstance(x, dict) and x.get("file")})}
        if not lines:
            out["diagnosis"]["note"] = ("The agent found no error line written by this action in the server's output on its machine "
                                        "(<domain>/servers/<server>/logs/<server>.out). If the server runs on another machine, the "
                                        "reason is in that file there.")
    return out


async def _call(agent: str, args: dict, timeout: float = 40.0) -> dict:
    try:
        return _old(await _ask(agent, "wls_control", args, timeout))
    except HTTPException as e:
        if e.status_code == 504:
            raise HTTPException(504, f"agent {agent} did not answer. Is it online, and is it 9.8.0 or newer? "
                                     "(Administration -> Agent updates)")
        raise


async def status(agent: str, service_name: Optional[str]) -> dict:
    res = await _call(agent, {"action": "status", "service_name": service_name})
    res["jobs"] = [job_view(j) for j in (res.get("jobs") or []) if isinstance(j, dict)][::-1]
    busy = {j["server"]: j for j in res["jobs"][::-1] if j.get("state") == "running"}
    last = {}
    for j in res["jobs"][::-1]:
        last[j["server"]] = j
    for s in res.get("servers") or []:
        s["job"] = (busy.get(s["name"]) or {}).get("id")
        s["last_job"] = (last.get(s["name"]) or {}).get("id")
        s["can"] = [] if s.get("admin") or s["name"] in busy else (
            ["stop", "restart", "force_stop"] if s.get("state") == "RUNNING" else
            ["start"] if s.get("state") in ("SHUTDOWN", "FAILED_NOT_RESTARTABLE", "UNKNOWN") else ["force_stop"])
    for c in res.get("components") or []:                      # v9.11.0: Oracle HTTP Server
        c["job"] = (busy.get(c["name"]) or {}).get("id")
        c["can"] = [] if c["name"] in busy else (["stop", "restart"] if c.get("state") == "RUNNING" else
                                                 ["start"] if c.get("state") in ("SHUTDOWN", "FAILED", "FAILED_NOT_RESTARTABLE") else
                                                 ["start", "stop"] if c.get("state") == "UNKNOWN" else [])
        c["last_job"] = (last.get(c["name"]) or {}).get("id")
    if not res.get("success") and res.get("error"):
        res["diagnosis"] = WE.diagnose(str(res.get("error")))
    if res.get("success") and "components" not in res:           # v9.12.0: say why no Oracle HTTP Server is listed
        res["components"], res["components_note"] = [], ("The agent on this machine is older than 9.11.0 and cannot list or control "
                                                         "Oracle HTTP Server. Update it (Administration -> Agent updates, or run the "
                                                         "9.12.0 Windows installer on the machine), then press Refresh.")
        res["components_old_agent"] = True
    elif res.get("success") and not res.get("components") and not res.get("components_note"):
        res["components_note"] = ("WebLogic lists no system component in this domain. The agent on this machine is older than 9.12.0 "
                                  "and cannot look in the domain's config.xml; update it and press Refresh.")
        res["components_old_agent"] = True
    return {"agent_name": agent, "service_name": service_name, **res}


async def thread_dump(agent: str, service_name: Optional[str], server: str, admin: Optional[dict] = None, raw: bool = False,
                      threads: Optional[list] = None) -> dict:
    """v9.11.0 - a thread dump of one running server, read: stuck threads with the application line each waits in,
    what they wait for, the locks, the hot spots and what to do. `raw` adds the dump text itself.
    v9.12.0 - `groups`: the working threads grouped by the request they work on; `threads` narrows the whole
    answer (analysis, groups, text and raw dump) to those threads."""
    from apm import wls_threads as WT
    import time as _t
    res = await _call(agent, {"action": "thread_dump", "server": server, "service_name": service_name, **_admin(admin)}, 120.0)
    if not res.get("success"):
        return {"agent_name": agent, "server": server, **res, "diagnosis": WE.diagnose(str(res.get("error") or ""))}
    dump = str(res.pop("dump", "") or "")
    pool = res.pop("pool_threads", None) or []
    logs = WT.requests_from_log(res.pop("stuck_log", None) or [])
    total = len(WT.parse(dump))
    scope = None
    if threads:
        dump = WT.dump_of(dump, threads)
        scope = {"asked": len(threads), "found": len(WT.parse(dump)), "of": total}
    a = WT.analyse(dump)
    groups = WT.request_groups(dump, pool, logs, _t.time() * 1000)
    for g in groups:
        g["end"] = WT.end_options(g["waits_on"])
    from datetime import datetime, timezone
    at = datetime.fromtimestamp(float(res.get("taken_at") or 0), timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") if res.get("taken_at") else None
    return {"agent_name": agent, "service_name": service_name, **res, "analysis": a, "groups": groups, "scope": scope,
            "requests_known": bool(pool or logs), "size": len(dump),
            "text": WT.as_text(server, a, at), **({"dump": dump} if raw else {}),
            "note": None if a["parsed"] else ("None of these threads is in the dump any more - they finished." if threads else
                                              "The server answered, but the text is not a thread dump RADIS can read. Use Show the raw dump.")}


async def thread_logs(agent: str, service_name: Optional[str], server: str, threads: Optional[list] = None,
                      admin: Optional[dict] = None) -> dict:
    """v9.12.0 - the server-log records of the given threads (or, without threads, WebLogic's stuck-thread records),
    read by the agent from <domain>/servers/<server>/logs. `text` is the file to download."""
    res = await _call(agent, {"action": "thread_logs", "server": server, "service_name": service_name,
                              "threads": [str(t)[:300] for t in (threads or [])][:200], **_admin(admin)}, 90.0)
    if not res.get("success"):
        if "unknown action" in str(res.get("error") or ""):
            res["hint"] = "This agent is older than 9.12.0. Update it (Administration -> Agent updates), then try again."
        return {"agent_name": agent, "server": server, **res}
    recs = res.pop("records", None) or []
    head = [f"WebLogic server log - {server} - " + ("records of: " + "; ".join(res.get("threads") or []) if res.get("threads")
                                                    else "stuck-thread records (BEA-000337 / BEA-000339)"),
            "files: " + (", ".join(res.get("files") or []) or "none"),
            f"{len(recs)} record(s)" + (f" - the newest of {res.get('found')}" if res.get("truncated") else ""), ""]
    return {"agent_name": agent, "service_name": service_name, **res, "count": len(recs),
            "text": "\n".join(head) + "\n".join(str(r.get("text") or "") for r in recs)}


async def control(agent: str, service_name: Optional[str], server: str, action: str, by: Optional[str],
                  admin: Optional[dict] = None, kind: str = "server") -> dict:
    if action not in ACTIONS:
        raise HTTPException(400, f"action must be one of {', '.join(ACTIONS)}")
    res = await _call(agent, {"action": action, "server": server, "service_name": service_name, "by": by, "kind": kind, **_admin(admin)})
    if isinstance(res.get("job"), dict):
        res["job"] = job_view(res["job"])
    if isinstance(res.get("jobs"), list):
        res["jobs"] = [job_view(j) for j in res["jobs"] if isinstance(j, dict)][::-1]
    return {"agent_name": agent, "service_name": service_name, **res}


async def databases(db, hours: int = 48) -> list[dict]:
    """v9.12.0 - the monitored databases (agent, service, engine) seen in the last hours: where a session a stuck
    thread waits for can be ended."""
    from datetime import datetime, timedelta, timezone
    from sqlalchemy import select
    from models.apm_model import ApmDbLive as L, ApmDbStatements as S
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    seen: dict = {}
    for M in (S, L):
        for a, svc, eng in (await db.execute(select(M.agent_name, M.service_name, M.engine).where(M.timestamp >= since)
                                              .group_by(M.agent_name, M.service_name, M.engine))).all():
            if a and svc and eng:
                seen[(a, svc)] = {"agent_name": a, "service_name": svc, "engine": eng}
    return sorted(seen.values(), key=lambda d: (d["agent_name"], d["service_name"]))
