"""One-click APM setup (v9.1) — server side of the `apm_configure` agent command.

preview()   asks the agent for the diff (nothing written) — shown in the console before Apply.
apply()     asks the agent to back up, write, test and (when ticked) reload; records the result in
            apm_config_changes whatever happened (applied / failed_restored / failed), with the
            backup path so Rollback can restore it later.
rollback()  asks the agent to restore that backup; marks the change rolled back.
kill_session()  the `db_kill_session` command (Kill session / Cancel query) with the answer's grant hint.
v9.5.2  a change may span several files (nginx sites, Apache virtual hosts): the agent's `files`
            ([{file, backup_path}]), the Apache modules it switched on and the main file are kept in the
            change's result and sent back on Rollback, so every file is restored together.
live_sessions() fresh running statements from the agent (`apm_live`), else the stored snapshot, filtered
            to one statement — what "Kill the sessions running this statement" lists first.
"""
from __future__ import annotations

from datetime import timedelta
from typing import Any, Optional

from fastapi import HTTPException
from sqlalchemy import select

from apm import queries as Q
from models.apm_model import ApmConfigChanges as C

COMPONENTS = ("nginx", "apache", "tomcat", "wildfly", "jboss", "weblogic", "postgresql", "mysql", "mariadb", "mongodb", "oracle",
              "wls_domain", "iis")
NEEDS_990 = ("iis",)                                # v9.9.0: Microsoft IIS through appcmd
NEEDS_968 = ("wls_domain",)                         # v9.6.8: a whole WebLogic domain with the WebLogic sign-in
DOMAIN_TIMEOUT = 180.0                              # activating a change waits for every running server of the domain
NEEDS_952 = ("tomcat", "wildfly", "jboss")          # agents before 9.5.2 answer "unknown component"
AGENT_TIMEOUT = 60.0


async def _ask(agent: str, command: str, args: dict, timeout: float = AGENT_TIMEOUT) -> dict:
    from utils.mqtt_utils import mqtt_request
    resp = await mqtt_request(agent_name=agent, command=command, args=args, timeout=timeout)
    result = (resp or {}).get("result") if isinstance(resp, dict) else None
    if resp is None or result is None:
        raise HTTPException(504, f"agent {agent} did not answer (is it online and on v9.1+?)")
    if not isinstance(result, dict):
        raise HTTPException(502, f"agent {agent} answered with an unexpected result")
    return result


def change_dict(c: C) -> dict:
    r = c.result or {}
    return {"id": c.id, "created_at": c.created_at.isoformat() if c.created_at else None, "agent_name": c.agent_name,
            "component": c.component, "service_name": c.service_name, "file": c.file, "backup_path": c.backup_path,
            "diff": c.diff, "notes": c.notes or [], "status": c.status, "tested": c.tested, "reloaded": c.reloaded,
            "restart_required": c.restart_required, "rollback_available": c.rollback_available,
            "rolled_back_at": c.rolled_back_at.isoformat() if c.rolled_back_at else None,
            "rolled_back_by": c.rolled_back_by, "applied_by": c.applied_by, "error": c.error,
            "reload_output": r.get("reload_output"), "checks": r.get("checks"), "grants_missing": r.get("grants_missing"),
            "files": r.get("files") or [], "modules": r.get("modules") or [],
            "components": r.get("components") or [], "restart_servers": r.get("restart_servers") or [], "domain": r.get("domain"),
            "ohs": r.get("ohs"), "left": r.get("left") or []}


def _old_agent(component: str, res: dict) -> dict:
    """An agent before 9.5.2 does not know Tomcat / WildFly / JBoss: say so instead of "unknown component"."""
    if component in NEEDS_952 and "unknown component" in str(res.get("error") or ""):
        return {**res, "hint": "This agent is older than 9.5.2. Update it (Administration -> Agent updates), then try again."}
    if component in NEEDS_990 and "unknown component" in str(res.get("error") or ""):
        return {**res, "hint": "This agent is older than 9.9.0. Update it (Administration -> Agent updates), then try again."}
    if component in NEEDS_968 and "unknown component" in str(res.get("error") or ""):
        return {**res, "hint": "This agent is older than 9.6.8. Update it (Administration -> Agent updates), then try again."}
    return res


def _admin(admin: Optional[dict]) -> dict:
    """A WebLogic administrator typed for this one call: sent to the agent, never stored, logged or audited."""
    a = admin or {}
    return {"admin_user": a["user"], "admin_password": a.get("password") or ""} if a.get("user") else {}


def _timeout(component: str) -> float:
    return DOMAIN_TIMEOUT if component == "wls_domain" else AGENT_TIMEOUT


async def preview(agent: str, component: str, service_name: Optional[str], file: Optional[str], admin: Optional[dict] = None,
                  scope: Optional[dict] = None) -> dict:
    return _old_agent(component, await _ask(agent, "apm_configure", {"component": component, "action": "preview",
                                                                    "service_name": service_name, "file": file, **(scope or {}), **_admin(admin)},
                                            _timeout(component)))


async def apply(db, agent: str, component: str, service_name: Optional[str], file: Optional[str], reload: bool,
                user: Optional[str], admin: Optional[dict] = None, scope: Optional[dict] = None) -> dict:
    if scope and component == "wls_domain":                     # v9.6.9: a step. An agent before 9.6.9 would ignore the
        pre = await _ask(agent, "apm_configure", {"component": component, "action": "preview", "service_name": service_name,
                                                 **_admin(admin)}, _timeout(component))   # selection and change every server
        if pre.get("success") and "left" not in pre:
            return {"success": False, "component": component, "agent_name": agent, "status": "failed", "applied": False,
                    "rollback_available": False, "needs_admin": False, "no_change": False, "candidates": [],
                    "error": "this agent cannot change a selection: it is older than 9.6.9 and would change the whole domain",
                    "hint": "Nothing was changed. Update the agent (Administration -> Agent updates), then try again."}
    try:
        res = _old_agent(component, await _ask(agent, "apm_configure", {
            "component": component, "action": "apply", "service_name": service_name, "file": file, "reload": bool(reload),
            **(scope or {}), **_admin(admin)}, _timeout(component)))
    except HTTPException as e:
        c = C(agent_name=agent, component=component, service_name=service_name, file=file, status="failed",
              error=str(e.detail)[:1000], applied_by=user, rollback_available=False)
        db.add(c)
        await db.commit()
        raise
    applied = bool(res.get("applied"))
    status = res.get("status") or ("applied" if applied else ("no_change" if res.get("no_change") else "failed"))
    files = [{"file": str(f.get("file")), "backup_path": f.get("backup_path")} for f in (res.get("files") or [])
             if isinstance(f, dict) and f.get("file")][:400]
    extra = {k: res.get(k) for k in ("reload_output", "checks", "grants_missing", "hint", "main", "detected",
                                     "components", "restart_servers", "domain", "url", "ohs", "needs_admin", "left") if res.get(k) is not None}
    if files:
        extra["files"] = files
    if res.get("modules"):
        extra["modules"] = [str(m) for m in res["modules"]][:10]
    c = C(agent_name=agent, component=component, service_name=service_name, file=res.get("file") or file,
          backup_path=res.get("backup_path"), diff=(res.get("diff") or "")[:200000], notes=res.get("notes") or [],
          status=status, tested=res.get("tested"), reloaded=bool(res.get("reloaded")),
          restart_required=bool(res.get("restart_required")), rollback_available=applied and bool(res.get("backup_path")),
          applied_by=user, error=(res.get("error") or None), result=extra)
    db.add(c)
    await db.commit()
    await db.refresh(c)
    return {**change_dict(c), "success": bool(res.get("success")), "hint": res.get("hint"), "no_change": bool(res.get("no_change")),
            "candidates": res.get("candidates") or [], "needs_admin": bool(res.get("needs_admin"))}


async def rollback(db, change_id: int, reload: bool, user: Optional[str], admin: Optional[dict] = None) -> dict:
    c = await db.get(C, change_id)
    if c is None:
        raise HTTPException(404, "change not found")
    if not c.rollback_available or not c.backup_path:
        raise HTTPException(409, "this change has no backup to restore (already rolled back, or nothing was written)")
    r0 = c.result or {}
    args = {"component": c.component, "action": "rollback", "file": c.file, "backup_path": c.backup_path,
            "service_name": c.service_name, "reload": bool(reload)}
    backups = [f for f in (r0.get("files") or []) if f.get("backup_path")]
    if backups:                 # reported by agents 9.5.2+: every file of the change (a backup may live in guardlynx-backups)
        args.update(backups=backups, modules=r0.get("modules") or [], main=r0.get("main"))
    res = await _ask(c.agent_name, "apm_configure", {**args, **_admin(admin)}, _timeout(c.component))
    if res.get("success"):
        c.rollback_available = False
        c.status = "rolled_back"
        c.rolled_back_at = Q.now()
        c.rolled_back_by = user
        c.result = {**(c.result or {}), "rollback": {k: res.get(k) for k in ("kept_current_as", "tested", "reloaded", "reload_output",
                                                                            "restart_required")}}
        await db.commit()
        await db.refresh(c)
        return {**change_dict(c), "success": True, "rollback": c.result.get("rollback")}
    c.result = {**(c.result or {}), "rollback_error": res.get("error")}
    await db.commit()
    return {**change_dict(c), "success": False, "error": res.get("error"), "tested": res.get("tested"), "hint": res.get("hint"),
            "needs_admin": bool(res.get("needs_admin"))}


async def changes(db, agent: Optional[str] = None, component: Optional[str] = None, limit: int = 100) -> list[dict]:
    q = select(C).order_by(C.created_at.desc()).limit(limit)
    if agent:
        q = q.where(C.agent_name == agent)
    if component:
        q = q.where(C.component == component)
    return [change_dict(c) for c in (await db.execute(q)).scalars().all()]


# ── kill / cancel database sessions ────────────────────────────────────────────
async def kill_session(agent: str, engine: str, service_name: str, session_id: str, mode: str) -> dict:
    res = await _ask(agent, "db_kill_session", {"engine": engine, "service_name": service_name,
                                                "session_id": session_id, "mode": mode}, timeout=30.0)
    if not res.get("success") and "is not configured on this agent" in str(res.get("error") or "") and not res.get("hint"):
        res = {**res, "hint": f"the inspector for {service_name} is not running on {agent} (the agent restarted); "
                              "DB health → Sessions → Start the inspector now, then try again"}
    return res


async def live_sessions(db, agent: str, service_name: str, digest: Optional[str] = None,
                        statement: Optional[str] = None, fresh: bool = True) -> dict:
    """Running statements on one service, now. `fresh` asks the agent (apm_live); the stored
    snapshot (≤ 60 s old) is the fallback. digest / statement narrow the rows to one statement."""
    rows, source, error, hint, restorable = [], "stored", None, None, False
    if fresh:
        try:
            res = await _ask(agent, "apm_live", {}, timeout=20.0)
            for svc in res.get("services") or []:
                if svc.get("service_name") == service_name:
                    if svc.get("ok"):
                        rows = [{"id": None, "agent_name": agent, "engine": svc.get("engine"), "service_name": service_name, **r}
                                for r in (svc.get("rows") or []) if isinstance(r, dict)]
                        source = "agent (now)"
                    else:
                        error, hint = svc.get("error"), svc.get("hint")
                    break
            else:
                error = f"the agent has no running inspector for {service_name}"
                hint = ("The agent was restarted (an upgrade or a reboot) and the inspector did not start again. RADIS starts it "
                        "again within a minute, or use Start the inspector now. If it does not start, open Agents → the agent's "
                        "services → this monitor → Edit → Test to see why.")
                restorable = True
        except HTTPException as e:
            error = f"the agent could not be asked ({e.detail}) — showing the stored snapshot of the last 60 s"
    if source == "stored":
        rows = [Q.live_dict(x) for x in await Q.latest_live(db, 60.0, agent, service_name)]
    stmt_norm = (statement or "").strip()
    if digest or stmt_norm:
        rows = [r for r in rows if (digest and r.get("digest") == digest) or (stmt_norm and (r.get("statement") or "").strip() == stmt_norm)]
    if source == "stored" and error:
        source = "stored snapshot of the last 60 s (the agent could not read the database now)"
    return {"agent_name": agent, "service_name": service_name, "source": source, "error": error, "hint": hint, "rows": rows,
            "restorable": restorable,
            "engine": next((r.get("engine") for r in rows if r.get("engine")), None)}
