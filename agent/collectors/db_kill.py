"""
collectors/db_kill.py — `db_kill_session` agent command (v9.1).

Ends (or cancels the statement of) one database session, using the credential
the DB inspector already holds for that service (nothing is passed in from the
server but the service name, the session id and the mode):

    Oracle       kill    ALTER SYSTEM KILL SESSION 'sid,serial#' IMMEDIATE
                 cancel  ALTER SYSTEM CANCEL SQL 'sid,serial#'   (12.1+; older: DISCONNECT … POST_TRANSACTION)
    PostgreSQL   kill    SELECT pg_terminate_backend(pid)
                 cancel  SELECT pg_cancel_backend(pid)
    MySQL /      kill    KILL <id>
    MariaDB      cancel  KILL QUERY <id>
    MongoDB      both    db.adminCommand({killOp: 1, op: <opid>})   (there is no "cancel only")

statement(engine, session_id, mode) builds the exact statement (pure, unit-tested);
when the database refuses, the answer carries the exact GRANT the monitoring user
needs (`hint`). The console audits every call; this module only acts.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Optional, Tuple

MODES = ("kill", "cancel")
_ORA_SID = re.compile(r"^\s*(\d{1,10})\s*,\s*(\d{1,10})\s*$")
_INT = re.compile(r"^\d{1,12}$")
_MONGO_OP = re.compile(r"^[A-Za-z0-9_:.\-]{1,80}$")


class KillError(Exception):
    def __init__(self, detail: str, hint: str = ""):
        super().__init__(detail)
        self.detail, self.hint = detail, hint


def statement(engine: str, session_id: str, mode: str = "kill") -> Tuple[str, Any]:
    """(SQL text or command dict, parameters). Raises KillError on a malformed id / mode."""
    e = (engine or "").lower()
    if mode not in MODES:
        raise KillError(f"mode must be one of {MODES}")
    sid = str(session_id or "").strip()
    if e == "oracle":
        m = _ORA_SID.match(sid)
        if not m:
            raise KillError("an Oracle session is identified as 'sid,serial#'")
        s, ser = m.group(1), m.group(2)
        if mode == "kill":
            return f"ALTER SYSTEM KILL SESSION '{s},{ser}' IMMEDIATE", None
        return f"ALTER SYSTEM CANCEL SQL '{s},{ser}'", None
    if e == "postgresql":
        if not _INT.match(sid):
            raise KillError("a PostgreSQL session is identified by its backend pid")
        return ("SELECT pg_terminate_backend(%s)" if mode == "kill" else "SELECT pg_cancel_backend(%s)"), (int(sid),)
    if e in ("mysql", "mariadb"):
        if not _INT.match(sid):
            raise KillError("a MySQL session is identified by its connection id")
        return (f"KILL {int(sid)}" if mode == "kill" else f"KILL QUERY {int(sid)}"), None
    if e == "mongodb":
        if not _MONGO_OP.match(sid):
            raise KillError("a MongoDB operation is identified by its opid")
        op: Any = int(sid) if sid.lstrip("-").isdigit() else sid
        return {"killOp": 1, "op": op}, None
    raise KillError(f"kill session is not supported for {engine}")


def _grant_hint(engine: str, user: Optional[str], err: str) -> str:
    u = user or "<monitoring user>"
    low = err.lower()
    if engine == "oracle":
        if "ORA-01031" in err or "insufficient privileges" in low:
            return f"GRANT ALTER SYSTEM TO {u};   -- as SYS; narrower on 12.2+: no object-level alternative exists"
        if "ORA-00030" in err:
            return "the session no longer exists (already ended)"
        if "ORA-00031" in err:
            return "the session is marked for kill and will end when its current call finishes"
        if "ORA-02097" in err or "ORA-00907" in err:
            return "ALTER SYSTEM CANCEL SQL needs Oracle 12.1 or later; use Kill session on older versions"
    elif engine == "postgresql":
        if "permission denied" in low or "must be a member" in low or "superuser" in low:
            return f"GRANT pg_signal_backend TO {u};   -- superuser-owned sessions can only be ended by a superuser"
    elif engine in ("mysql", "mariadb"):
        if "1095" in err or "not owner of thread" in low:
            return (f"GRANT CONNECTION_ADMIN ON *.* TO '{u}'@'%';   -- MySQL 8; MariaDB / MySQL 5.7: "
                    f"GRANT SUPER ON *.* TO '{u}'@'%';")
        if "1094" in err or "unknown thread id" in low:
            return "the session no longer exists (already ended)"
    elif engine == "mongodb":
        if "not authorized" in low or "unauthorized" in low:
            return (f'db.getSiblingDB("admin").grantRolesToUser("{u}", [{{ role: "hostManager", db: "admin" }}])'
                    "   -- killOp on other users' operations needs hostManager (or killAnySession)")
    return ""


def _run(engine: str, params: dict, stmt: Any, args: Any) -> Dict[str, Any]:
    from collectors import apm_db as AD
    if engine == "postgresql":
        conn = AD.pg_connect(params)
        try:
            cur = conn.cursor()
            cur.execute(stmt, args)
            ok = cur.fetchone()[0]
            return {"ok": bool(ok), "detail": "signal sent" if ok else "no such backend (already ended?)"}
        finally:
            conn.close()
    if engine in ("mysql", "mariadb"):
        conn = AD.my_connect(params)
        try:
            with conn.cursor() as c:
                c.execute(stmt)
            return {"ok": True, "detail": "done"}
        finally:
            conn.close()
    if engine == "oracle":
        conn = AD.ora_connect(params)
        try:
            cur = conn.cursor()
            cur.execute(stmt)
            return {"ok": True, "detail": "done"}
        finally:
            conn.close()
    if engine == "mongodb":
        cli = AD.mongo_client(params)
        try:
            r = cli.admin.command(stmt)
            return {"ok": float(r.get("ok", 0)) == 1.0, "detail": r.get("info") or "killOp sent"}
        finally:
            cli.close()
    raise KillError(f"unsupported engine {engine}")


def db_kill_session(args: dict) -> Dict[str, Any]:
    """args: {engine, service_name, session_id, mode: kill|cancel}"""
    from collectors.apm_db import find_service
    try:
        svc = find_service(str(args.get("service_name") or ""), args.get("engine"))
        if not svc:
            return {"success": False, "error": f"service {args.get('service_name')!r} is not configured on this agent",
                    "hint": "Attach a database credential for it on the Agents page."}
        engine, name, params = svc
        mode = str(args.get("mode") or "kill").lower()
        stmt, pa = statement(engine, str(args.get("session_id") or ""), mode)
        shown = stmt if isinstance(stmt, str) else f"db.adminCommand({stmt})"
        try:
            res = _run(engine, params, stmt, pa)
        except KillError:
            raise
        except Exception as e:                                   # noqa: BLE001
            err = str(getattr(e, "detail", None) or e)[:400]
            hint = getattr(e, "hint", "") or _grant_hint(engine, params.get("user"), err)
            return {"success": False, "engine": engine, "service_name": name, "mode": mode, "command": shown,
                    "error": err, "hint": hint}
        return {"success": bool(res.get("ok")), "engine": engine, "service_name": name, "mode": mode,
                "session_id": str(args.get("session_id")), "command": shown, "detail": res.get("detail"),
                "error": None if res.get("ok") else res.get("detail")}
    except KillError as e:
        return {"success": False, "error": e.detail, "hint": e.hint}
    except Exception as e:                                       # noqa: BLE001
        return {"success": False, "error": str(e)[:400]}
