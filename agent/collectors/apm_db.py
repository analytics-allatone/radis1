"""
collectors/apm_db.py — statement-level database performance (APM).

Uses exactly the credentials the DB inspectors already receive: every service
started on this agent through the engines_handler (Agents page → attach a
database credential) is polled here too. No credential of its own.

Per engine
    PostgreSQL  pg_stat_statements (deltas between polls) + pg_stat_activity
    MySQL       performance_schema.events_statements_summary_by_digest (deltas)
                + events_statements_current / processlist
    Oracle      V$SQLSTATS (deltas) + V$SESSION (wait class, blocking session)
    MongoDB     system.profile (profiler level 1) + $currentOp

Emits category `apm_db`:
    kind=statements  {engine, service_name, interval_s, rows:[{digest, statement,
                     db_name, user_name, calls, total_ms, mean_ms, max_ms, rows, extra}]}
    kind=live        {engine, service_name, rows:[{session_id, user_name, client_addr,
                     state, wait_class, wait_event, elapsed_ms, digest, statement, blocked_by}]}
    kind=status      {engine, service_name, status, detail, hint}

When an extension or privilege is missing the collector says so (kind=status)
instead of failing. Statement text is normalised (literals → ?) before it
leaves the host.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

STATEMENT_MAX = 4000
TOP_PER_POLL = 50
SUPPORTED = ("postgresql", "mysql", "mariadb", "oracle", "mongodb")


def log(*a):
    print("[apm-db]", *a, flush=True)


class ApmUnavailable(Exception):
    """Statement stats cannot be read; `hint` says what to enable."""

    def __init__(self, detail: str, hint: str = "", status: str = "unavailable"):
        super().__init__(detail)
        self.detail, self.hint, self.status = detail, hint, status


# ── text helpers ───────────────────────────────────────────────────────────
_STR_LIT = re.compile(r"'(?:[^']|'')*'")
_NUM_LIT = re.compile(r"(?<![\w$:.])-?\b\d+(?:\.\d+)?\b")
_IN_LIST = re.compile(r"\(\s*\?(?:\s*,\s*\?)+\s*\)")


def normalize_sql(sql: Optional[str]) -> str:
    """Literals → ?, whitespace collapsed, IN (?, ?, ?) → IN (...). Bind
    placeholders ($1, :b1, ?) are kept. Applied to every statement shipped."""
    if not sql:
        return ""
    s = _STR_LIT.sub("?", str(sql))
    s = _NUM_LIT.sub("?", s)
    s = _IN_LIST.sub("(...)", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:STATEMENT_MAX]


def mask_literals(text: Optional[str]) -> str:
    """For plan output: hide string literals that came from a sample statement."""
    return _STR_LIT.sub("'?'", text or "")


def digest_of(*parts: Any) -> str:
    return hashlib.sha1("\x1f".join(str(p) for p in parts).encode()).hexdigest()[:16]


def _iso(epoch: Optional[float] = None) -> str:
    return datetime.fromtimestamp(epoch if epoch is not None else time.time(), timezone.utc) \
        .strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _f(v, default=0.0) -> float:
    try:
        return float(v) if v is not None else default
    except (TypeError, ValueError):
        return default


def delta_rows(prev: Dict[Any, dict], cur: Dict[Any, dict], first: bool) -> List[dict]:
    """Cumulative counters → per-interval rows. `cur[key]` = {calls, total_ms, rows, …};
    a counter that went backwards (reset / aged out) counts from zero."""
    out = []
    for k, c in cur.items():
        p = prev.get(k)
        if first and p is None:
            continue
        if p is None or c["calls"] < p["calls"] or c["total_ms"] < p["total_ms"] - 1e-6:
            dc, dt, dr = c["calls"], c["total_ms"], c.get("rows", 0)
            dx = dict(c.get("extra_cum") or {})
        else:
            dc, dt, dr = c["calls"] - p["calls"], c["total_ms"] - p["total_ms"], c.get("rows", 0) - p.get("rows", 0)
            dx = {kk: vv - (p.get("extra_cum") or {}).get(kk, 0) for kk, vv in (c.get("extra_cum") or {}).items()}
        if dc <= 0:
            continue
        row = {k2: v for k2, v in c.items() if k2 not in ("calls", "total_ms", "rows", "extra_cum")}
        row.update(calls=int(dc), total_ms=round(dt, 3), mean_ms=round(dt / dc, 3), rows=int(max(dr, 0)))
        extra = dict(row.get("extra") or {})
        extra.update({kk: vv for kk, vv in dx.items() if vv})
        row["extra"] = extra
        out.append(row)
    out.sort(key=lambda r: -r["total_ms"])
    return out[:TOP_PER_POLL]


def findings(engine: str, row: dict) -> List[str]:
    """Plain-language flags shown under a slow statement."""
    x, f = row.get("extra") or {}, []
    calls = max(row.get("calls") or 1, 1)
    if engine == "postgresql":
        if x.get("shared_blks_read", 0) > 1000 * calls:
            f.append("reads many blocks from disk per call")
        if x.get("temp_blks_written"):
            f.append("spills to temp files (work_mem)")
    elif engine in ("mysql", "mariadb"):
        if x.get("no_index_used"):
            f.append("no index used")
        ex = x.get("rows_examined", 0)
        if ex and row.get("rows") is not None and ex > 20 * max(row["rows"], 1) and ex > 1000:
            f.append(f"examines {int(ex / calls):,} rows per call to return {int(row['rows'] / calls):,}")
        if x.get("tmp_disk_tables"):
            f.append("on-disk temporary tables")
    elif engine == "oracle":
        if x.get("disk_reads", 0) > 1000 * calls:
            f.append("high physical reads per execution")
    elif engine == "mongodb":
        if "COLLSCAN" in str(x.get("plan_summary") or ""):
            f.append("COLLSCAN (no index)")
        de, nr = x.get("docs_examined", 0), row.get("rows") or 0
        if de and de > 20 * max(nr, 1) and de > 1000:
            f.append(f"{int(de):,} documents examined for {int(nr):,} returned")
    return f


# ── credentials from the running DB inspectors ─────────────────────────────
def configured_services(include_paused: bool = False) -> List[Tuple[str, str, dict]]:
    """[(engine, service_name, connection params)] for every database service the
    engines_handler is inspecting on this agent."""
    from utils import command_registry as cr
    from collectors.engines_handler import _canon, _build_params
    with cr._lock:
        entries = list(cr._running_threads.items())
        if include_paused:
            entries += list(cr._paused_threads.items())
    out = []
    for svc, e in entries:
        h, args = e.get("handler"), dict(e.get("args") or {})
        if type(h).__name__ != "EnginesHandler":
            continue
        engine = _canon(args.get("engine"))
        if engine not in SUPPORTED:
            continue
        out.append((engine, svc, _build_params(engine, args)))
    return out


def find_service(service_name: str, engine: Optional[str] = None) -> Optional[Tuple[str, str, dict]]:
    for eng, svc, params in configured_services(include_paused=True):
        if svc == service_name and (not engine or eng == engine or {eng, engine} == {"mysql", "mariadb"}):
            return eng, svc, params
    return None


# ── PostgreSQL ─────────────────────────────────────────────────────────────
def pg_connect(p: dict):
    import psycopg2
    conn = psycopg2.connect(host=p.get("host") or None, port=int(p.get("port") or 5432),
                            user=p.get("user"), password=p.get("password"),
                            dbname=p.get("dbname") or "postgres",
                            connect_timeout=int(p.get("connect_timeout", 8)),
                            application_name="sentinel_apm")
    conn.autocommit = True
    return conn


def pg_statements(p: dict) -> Dict[Any, dict]:
    conn = pg_connect(p)
    try:
        cur = conn.cursor()
        cur.execute("SET statement_timeout = 15000")
        cur.execute("SELECT extversion FROM pg_extension WHERE extname='pg_stat_statements'")
        if cur.fetchone() is None:
            raise ApmUnavailable(
                f"pg_stat_statements is not installed in database '{p.get('dbname') or 'postgres'}'",
                "Add pg_stat_statements to shared_preload_libraries in postgresql.conf, restart PostgreSQL, "
                f"then run CREATE EXTENSION pg_stat_statements; in database '{p.get('dbname') or 'postgres'}'.")
        cur.execute("SHOW server_version_num")
        ver = int(cur.fetchone()[0])
        tcol, mcol = ("total_exec_time", "max_exec_time") if ver >= 130000 else ("total_time", "max_time")
        try:
            cur.execute(f"""
                SELECT s.queryid::text, s.query, s.calls, s.{tcol}, s.{mcol}, s.rows,
                       s.shared_blks_hit, s.shared_blks_read, s.temp_blks_written,
                       d.datname, r.rolname
                FROM pg_stat_statements s
                LEFT JOIN pg_database d ON d.oid = s.dbid
                LEFT JOIN pg_roles r ON r.oid = s.userid
                WHERE s.calls > 0""")
        except Exception as e:                                  # noqa: BLE001
            msg = str(e)
            if "shared_preload_libraries" in msg:
                raise ApmUnavailable("pg_stat_statements is installed but not loaded",
                                     "Add pg_stat_statements to shared_preload_libraries and restart PostgreSQL.")
            raise
        out, hidden = {}, 0
        for qid, q, calls, total, mx, rows, hit, read, tmp, dat, rol in cur.fetchall():
            if q and "<insufficient privilege>" in q:
                hidden += 1
                continue
            if q and ("pg_stat_statements" in q or "pg_stat_activity" in q or "sentinel_apm" in q):
                continue
            out[(qid, dat, rol)] = {
                "digest": str(qid), "statement": normalize_sql(q), "db_name": dat, "user_name": rol,
                "calls": int(calls or 0), "total_ms": _f(total), "rows": int(rows or 0),
                "max_ms": round(_f(mx), 3),
                "extra_cum": {"shared_blks_hit": int(hit or 0), "shared_blks_read": int(read or 0),
                              "temp_blks_written": int(tmp or 0)}}
        if hidden and not out:
            raise ApmUnavailable(f"{hidden} statements hidden: insufficient privilege",
                                 f"GRANT pg_read_all_stats TO {p.get('user')};", status="partial")
        return out
    finally:
        conn.close()


def pg_live(p: dict) -> List[dict]:
    conn = pg_connect(p)
    try:
        cur = conn.cursor()
        cur.execute("SET statement_timeout = 5000")
        cur.execute("SHOW server_version_num")
        ver = int(cur.fetchone()[0])
        qid = "query_id::text" if ver >= 140000 else "NULL"
        cur.execute(f"""
            SELECT pid, usename, client_addr::text, client_port, application_name, state,
                   wait_event_type, wait_event,
                   EXTRACT(EPOCH FROM (now() - query_start)) * 1000,
                   {qid}, query, pg_blocking_pids(pid), datname
            FROM pg_stat_activity
            WHERE state = 'active' AND pid <> pg_backend_pid()
              AND backend_type = 'client backend'
              AND COALESCE(application_name, '') <> 'sentinel_apm'
              AND query NOT ILIKE '%%pg_stat_activity%%'
            ORDER BY query_start LIMIT 50""")
        rows = []
        for pid, usr, addr, port, app, state, wtype, wev, el, q_id, q, blk, dat in cur.fetchall():
            rows.append({"session_id": str(pid), "user_name": usr, "client_addr": addr, "client_port": port,
                         "program": app, "state": state, "wait_class": wtype, "wait_event": wev,
                         "elapsed_ms": round(_f(el), 1), "digest": q_id, "statement": normalize_sql(q),
                         "blocked_by": ",".join(str(b) for b in (blk or [])) or None, "db_name": dat})
        return rows
    finally:
        conn.close()


# ── MySQL / MariaDB ────────────────────────────────────────────────────────
def my_connect(p: dict):
    import pymysql
    kw = dict(host=p.get("host", "127.0.0.1"), port=int(p.get("port") or 3306),
              user=p.get("user"), password=p.get("password") or "",
              connect_timeout=int(p.get("connect_timeout", 8)), read_timeout=15)
    if p.get("unix_socket"):
        kw["unix_socket"] = p["unix_socket"]
    return pymysql.connect(**kw)


def my_statements(p: dict) -> Dict[Any, dict]:
    conn = my_connect(p)
    try:
        with conn.cursor() as c:
            c.execute("SELECT @@performance_schema")
            if not int((c.fetchone() or [0])[0] or 0):
                raise ApmUnavailable("performance_schema is OFF",
                                     "Set performance_schema=ON in my.cnf ([mysqld]) and restart MySQL.")
            try:
                c.execute("""
                    SELECT DIGEST, DIGEST_TEXT, SCHEMA_NAME, COUNT_STAR, SUM_TIMER_WAIT, MAX_TIMER_WAIT,
                           SUM_ROWS_SENT, SUM_ROWS_EXAMINED, SUM_NO_INDEX_USED, SUM_NO_GOOD_INDEX_USED,
                           SUM_CREATED_TMP_DISK_TABLES
                    FROM performance_schema.events_statements_summary_by_digest
                    WHERE DIGEST IS NOT NULL AND COUNT_STAR > 0""")
            except Exception as e:                              # noqa: BLE001
                if "1142" in str(e) or "denied" in str(e).lower():
                    raise ApmUnavailable("no access to performance_schema",
                                         f"GRANT SELECT ON performance_schema.* TO '{p.get('user')}'@'%';")
                raise
            out = {}
            for dg, txt, sch, cnt, tsum, tmax, rs, rex, noidx, nogood, tmpd in c.fetchall():
                if txt and ("performance_schema" in txt or "@@performance_schema" in txt):
                    continue
                out[(sch, dg)] = {
                    "digest": dg, "statement": normalize_sql(txt), "db_name": sch, "user_name": None,
                    "calls": int(cnt or 0), "total_ms": _f(tsum) / 1e9, "rows": int(rs or 0),
                    "max_ms": round(_f(tmax) / 1e9, 3),
                    "extra_cum": {"rows_examined": int(rex or 0), "no_index_used": int(noidx or 0),
                                  "no_good_index_used": int(nogood or 0), "tmp_disk_tables": int(tmpd or 0)}}
            return out
    finally:
        conn.close()


def my_live(p: dict) -> List[dict]:
    conn = my_connect(p)
    try:
        with conn.cursor() as c:
            rows = []
            try:
                c.execute("""
                    SELECT t.PROCESSLIST_ID, t.PROCESSLIST_USER, t.PROCESSLIST_HOST, t.PROCESSLIST_DB,
                           t.PROCESSLIST_STATE, e.TIMER_WAIT / 1e9, e.DIGEST, e.SQL_TEXT, w.EVENT_NAME
                    FROM performance_schema.events_statements_current e
                    JOIN performance_schema.threads t ON t.THREAD_ID = e.THREAD_ID
                    LEFT JOIN performance_schema.events_waits_current w ON w.THREAD_ID = e.THREAD_ID
                    WHERE e.END_EVENT_ID IS NULL AND t.PROCESSLIST_ID <> CONNECTION_ID()
                      AND t.PROCESSLIST_COMMAND = 'Query' LIMIT 50""")
                for pid, usr, host, db, state, el, dg, txt, wev in c.fetchall():
                    addr, _, port = (host or "").partition(":")
                    rows.append({"session_id": str(pid), "user_name": usr, "client_addr": addr or None,
                                 "client_port": int(port) if port.isdigit() else None, "state": state,
                                 "wait_class": (wev or "").split("/")[1] if wev and "/" in wev else None,
                                 "wait_event": wev, "elapsed_ms": round(_f(el), 1), "digest": dg,
                                 "statement": normalize_sql(txt), "db_name": db, "blocked_by": None})
            except Exception:                                   # noqa: BLE001
                c.execute("""SELECT ID, USER, HOST, DB, STATE, TIME, INFO FROM information_schema.PROCESSLIST
                             WHERE COMMAND = 'Query' AND ID <> CONNECTION_ID() LIMIT 50""")
                for pid, usr, host, db, state, secs, info in c.fetchall():
                    addr, _, port = (host or "").partition(":")
                    rows.append({"session_id": str(pid), "user_name": usr, "client_addr": addr or None,
                                 "client_port": int(port) if port.isdigit() else None, "state": state,
                                 "wait_class": None, "wait_event": state, "elapsed_ms": _f(secs) * 1000,
                                 "digest": None, "statement": normalize_sql(info), "db_name": db,
                                 "blocked_by": None})
            return rows
    finally:
        conn.close()


# ── Oracle ─────────────────────────────────────────────────────────────────
def ora_connect(p: dict):
    from collectors.dbprobe import _thin_guard
    _thin_guard.install()
    import oracledb
    from collectors.dbprobe.connect import oracle_connect_args
    # v9.5: the exact connect arguments of the DB inspector (collectors/dbprobe/oracle.py) - Oracle
    # service name / SID / TNS alias, SYSDBA, wallet. Before 9.5 this used `service_name`, which on
    # 9.3+ credentials is the monitor's name (e.g. "aryanfood"), not the Oracle service, so sessions,
    # kill, explain, workflow and backup failed with DPY-6001 while the inspector itself worked.
    kw = oracle_connect_args(p, oracledb)
    try:
        return oracledb.connect(**kw)
    except Exception as e:                                       # noqa: BLE001
        raise _ora_connect_error(e, p, kw) from e


def _ora_connect_error(e: Exception, p: dict, kw: dict) -> Exception:
    """The driver error plus what to change when the listener does not know the service / SID (ASCII)."""
    msg = str(e)
    if not any(code in msg for code in ("DPY-6001", "ORA-12514", "DPY-6003", "ORA-12505")):
        return e
    target = (f"Oracle service name '{p.get('oracle_service_name')}'" if p.get("oracle_service_name")
              else f"SID '{p.get('sid')}'" if p.get("sid")
              else f"TNS alias '{p.get('tns_alias')}'" if p.get("tns_alias")
              else f"service name '{p.get('service_name')}' (taken from the monitor's name - no Oracle service "
                   f"name is set on the credential)" if p.get("service_name") else "no service name")
    hint = (f"The listener at {p.get('host') or '127.0.0.1'}:{p.get('port') or 1521} does not know {target}. "
            "On the database server run 'lsnrctl services' (or SELECT name FROM v$services as SYSDBA) and put "
            "that name in the credential's 'Oracle service name' field (Agents -> the agent -> Credentials -> "
            "the Oracle credential -> Edit), or set the SID instead for a non-CDB database.")
    return ApmUnavailable(f"{msg[:300]}", hint)


def _ora_denied(e: Exception, p: dict):
    if "ORA-00942" in str(e) or "ORA-01031" in str(e):
        raise ApmUnavailable("no access to V$SQLSTATS / V$SESSION",
                             f"GRANT SELECT_CATALOG_ROLE TO {p.get('user')}; "
                             f"(or GRANT SELECT ON V_$SQLSTATS, V_$SESSION, V_$SQL, V_$SQL_PLAN)")
    raise e


def ora_statements(p: dict, since_seconds: Optional[float]) -> Dict[Any, dict]:
    conn = ora_connect(p)
    try:
        cur = conn.cursor()
        where = "executions > 0"
        if since_seconds:
            where += f" AND last_active_time > SYSDATE - {float(since_seconds) + 120:.0f}/86400"
        rows_ = None
        try:                                                    # v9.10.0: with the schema that parsed the statement
            cur.execute(f"""
                SELECT t.sql_id, t.plan_hash_value, t.executions, t.elapsed_time, t.rows_processed,
                       t.buffer_gets, t.disk_reads, SUBSTR(t.sql_text, 1, 1000),
                       (SELECT MAX(v.parsing_schema_name) FROM v$sql v WHERE v.sql_id = t.sql_id)
                FROM v$sqlstats t WHERE {where}""")
            rows_ = cur.fetchall()
        except Exception:                                       # noqa: BLE001
            rows_ = None                                        # no access to V$SQL: the older query, without the schema
        if rows_ is None:
            try:
                cur.execute(f"""
                    SELECT sql_id, plan_hash_value, executions, elapsed_time, rows_processed,
                           buffer_gets, disk_reads, SUBSTR(sql_text, 1, 1000), NULL
                    FROM v$sqlstats WHERE {where}""")
                rows_ = cur.fetchall()
            except Exception as e:                              # noqa: BLE001
                _ora_denied(e, p)
        me = str(p.get("user") or "").upper()
        out = {}
        for sid, ph, ex, el, rows, gets, reads, txt, schema in rows_:
            if txt and re.search(r"v\$sql|v\$session|v\$open_cursor|dbms_xplan", txt, re.I):
                continue
            internal = ora_internal(schema, txt, me)
            out[(sid, ph)] = {
                "digest": sid, "statement": normalize_sql(txt), "db_name": None, "user_name": schema or None,
                "calls": int(ex or 0), "total_ms": _f(el) / 1000.0, "rows": int(rows or 0), "max_ms": None,
                "extra": {"plan_hash_value": str(ph), **({"internal": True} if internal else {})},
                "extra_cum": {"buffer_gets": int(gets or 0), "disk_reads": int(reads or 0)}}
        return out
    finally:
        conn.close()


ORA_INTERNAL_USERS = {"SYS", "SYSTEM", "DBSNMP", "SYSMAN", "AUDSYS", "GSMADMIN_INTERNAL", "XDB", "WMSYS", "MDSYS", "CTXSYS",
                      "ORACLE_OCM", "APPQOSSYS", "SYSBACKUP", "SYSDG", "SYSKM", "SYSRAC", "OJVMSYS", "LBACSYS", "DVSYS"}
ORA_INTERNAL_SQL = re.compile(r"\b(dba_[a-z_]+|[gv]_?\$[a-z_]+|x\$[a-z_]+|dbms_[a-z_]+|sys\.[a-z_$]+|wri\$_|wrh\$_|obj\$|user\$)", re.I)
SESSION_SQL_EVERY = 20.0                                        # v9.10.0: how often the statements of each session are read


def ora_internal(schema: Optional[str], text: Optional[str], monitor_user: str = "") -> bool:
    """A statement of the database itself or of this monitor - not of an application."""
    u = str(schema or "").upper()
    if u and (u in ORA_INTERNAL_USERS or (monitor_user and u == monitor_user)):
        return True
    return bool(not u and text and ORA_INTERNAL_SQL.search(text))


def ora_session_sql(p: dict, since_seconds: float, now: Optional[float] = None) -> List[dict]:
    """v9.10.0 - which statement each application session executed, and when (to the second): the cursors a
    session holds (V$OPEN_CURSOR) with the time each was last active. This is what links a request to its SQL:
    the session is known by the client process (Forms: the frmweb process id), the machine, the module and,
    when the application server passes it on, the ECID. No Diagnostics Pack view is read."""
    now = time.time() if now is None else now
    conn = ora_connect(p)
    try:
        cur = conn.cursor()
        me = str(p.get("user") or "").upper()
        base = """
            SELECT s.sid || ',' || s.serial#, s.username, s.machine, s.process, s.program, s.module, s.action,
                   s.client_identifier, {ecid}, c.sql_id, (SYSDATE - c.last_sql_active_time) * 86400,
                   SUBSTR(NVL(q.sql_text, c.sql_text), 1, 1000), q.elapsed_time, q.executions
            FROM v$open_cursor c JOIN v$session s ON s.saddr = c.saddr
                 LEFT JOIN v$sqlstats q ON q.sql_id = c.sql_id
            WHERE c.last_sql_active_time > SYSDATE - {n:.0f}/86400
              AND s.type = 'USER' AND s.username IS NOT NULL
              AND s.sid <> SYS_CONTEXT('USERENV', 'SID') AND ROWNUM <= 3000"""
        n = float(since_seconds) + 5
        try:
            cur.execute(base.format(ecid="s.ecid", n=n))
        except Exception as e:                                  # noqa: BLE001
            if "ORA-00904" not in str(e):                       # not "invalid identifier": a real refusal
                if "ORA-00942" in str(e) or "ORA-01031" in str(e):
                    raise ApmUnavailable("no access to V$OPEN_CURSOR",
                                         f"GRANT SELECT ON V_$OPEN_CURSOR TO {p.get('user')}; (SELECT_CATALOG_ROLE includes it) - "
                                         f"needed to show which SQL a request's session executed")
                raise
            cur.execute(base.format(ecid="NULL", n=n))          # a database older than 11g: no ECID column
        out = []
        for sid, usr, mach, proc, prog, mod, act, cid, ecid, sqlid, age, txt, el, ex in cur.fetchall():
            if not sqlid or ora_internal(usr, None, me) or (txt and re.search(r"v\$sql|v\$session|v\$open_cursor", txt, re.I)):
                continue
            out.append({"session_id": sid, "user_name": usr, "client_addr": mach, "client_pid": str(proc)[:64] if proc else None,
                        "program": prog, "module": mod, "action": act, "client_id": cid, "ecid": ecid, "digest": sqlid,
                        "statement": normalize_sql(txt), "ts": now - max(_f(age), 0.0),
                        "mean_ms": round(_f(el) / max(int(ex or 0), 1) / 1000.0, 3) if el is not None else None})
        return out
    finally:
        conn.close()


def ora_live(p: dict) -> List[dict]:
    conn = ora_connect(p)
    try:
        cur = conn.cursor()
        try:
            cur.execute("""
                SELECT s.sid || ',' || s.serial#, s.username, s.machine, s.program, s.status,
                       s.wait_class, s.event, s.last_call_et * 1000, s.sql_id, s.blocking_session,
                       SUBSTR(q.sql_text, 1, 1000), s.module, s.port
                FROM v$session s LEFT JOIN v$sqlstats q ON q.sql_id = s.sql_id
                WHERE s.type = 'USER' AND s.status = 'ACTIVE'
                  AND s.sid <> SYS_CONTEXT('USERENV', 'SID')
                  AND ROWNUM <= 50""")
        except Exception as e:                                  # noqa: BLE001
            _ora_denied(e, p)
        rows = []
        for sid, usr, mach, prog, st, wc, ev, el, sqlid, blk, txt, mod, cport in cur.fetchall():
            # v9.4: v$session.port is the client's TCP port (the process workflow joins on it)
            rows.append({"session_id": sid, "user_name": usr, "client_addr": mach, "client_port": int(cport) if cport else None,
                         "program": prog or mod, "state": st, "wait_class": wc, "wait_event": ev,
                         "elapsed_ms": _f(el), "digest": sqlid, "statement": normalize_sql(txt),
                         "blocked_by": str(blk) if blk else None, "db_name": None})
        return rows
    finally:
        conn.close()


# ── MongoDB ────────────────────────────────────────────────────────────────
_SYS_DB = ("admin", "local", "config")


def mongo_client(p: dict):
    import pymongo
    kw = dict(serverSelectionTimeoutMS=8000, appname="sentinel_apm")
    if p.get("user"):
        kw["username"] = p["user"]
        kw["password"] = p.get("password") or ""
    return pymongo.MongoClient(host=p.get("host", "127.0.0.1"), port=int(p.get("port") or 27017), **kw)


_MONGO_OPS = {"$and", "$or", "$nor", "$in", "$nin", "$elemMatch", "$match", "$group", "$project",
              "$lookup", "$unwind", "$sort", "$limit", "$skip", "$gt", "$gte", "$lt", "$lte", "$ne", "$eq",
              "$exists", "$regex", "$not", "$all", "$size", "$expr", "$sum", "$avg", "$count", "$facet"}


def shape(v: Any, depth: int = 0) -> Any:
    """Replace values with '?', keep field names and operators (the query shape)."""
    if depth > 6:
        return "?"
    if isinstance(v, dict):
        out = {}
        for k in list(v.keys())[:30]:
            if k == "$sort":
                out[k] = v[k]                      # directions, not data
            elif k.startswith("$") and k not in _MONGO_OPS:
                out[k] = "?"
            else:
                out[k] = shape(v[k], depth + 1)
        return out
    if isinstance(v, list):
        return [shape(v[0], depth + 1)] if v else []
    return "?"


def mongo_statement(ent: dict) -> Tuple[str, str]:
    """profile entry → (normalized statement text, namespace)."""
    ns = ent.get("ns") or ""
    coll = ns.split(".", 1)[1] if "." in ns else ns
    cmd = ent.get("command") or ent.get("query") or {}
    op = ent.get("op") or "command"
    if "find" in cmd:
        txt = f"{coll}.find({json.dumps(shape(cmd.get('filter') or {}), default=str)})"
        if cmd.get("sort"):
            txt += f".sort({json.dumps(cmd['sort'], default=str)})"
    elif "aggregate" in cmd:
        txt = f"{coll}.aggregate({json.dumps(shape(cmd.get('pipeline') or []), default=str)})"
    elif op in ("update", "remove", "delete"):
        q = cmd.get("q") or (cmd.get("updates") or [{}])[0].get("q") if isinstance(cmd, dict) else {}
        txt = f"{coll}.{op}({json.dumps(shape(q or {}), default=str)})"
    elif op == "insert":
        txt = f"{coll}.insert(…)"
    else:
        keys = [k for k in cmd.keys() if not k.startswith("$") and k not in ("lsid", "txnNumber")][:3]
        txt = f"{coll}.{op}({', '.join(keys)})"
    return txt[:STATEMENT_MAX], ns


def mongo_statements(p: dict, state: dict) -> Dict[Any, dict]:
    cli = mongo_client(p)
    try:
        names = [d for d in cli.list_database_names() if d not in _SYS_DB][:20]
        on = [d for d in names if (cli[d].command("profile", -1) or {}).get("was", 0) > 0]
        if not on:
            raise ApmUnavailable(
                "the database profiler is off",
                "Enable it per database: db.setProfilingLevel(1, { slowms: 100 }) "
                "(or operationProfiling.mode: slowOp in mongod.conf).")
        last = state.setdefault("mongo_last", {})
        out: Dict[Any, dict] = {}
        for d in on:
            q = {"ns": {"$not": re.compile(r"\.system\.")}}
            if d in last:
                q["ts"] = {"$gt": last[d]}
            cur = cli[d]["system.profile"].find(q).sort("ts", 1).limit(5000)
            newest = last.get(d)
            for ent in cur:
                newest = ent.get("ts") or newest
                if (ent.get("appName") or "") == "sentinel_apm":
                    continue
                txt, ns = mongo_statement(ent)
                dg = ent.get("queryHash") or digest_of(ns, ent.get("op"), txt)
                key = (d, dg)
                r = out.setdefault(key, {"digest": dg, "statement": txt, "db_name": d, "user_name": ent.get("user"),
                                         "calls": 0, "total_ms": 0.0, "rows": 0, "max_ms": 0.0,
                                         "extra": {"ns": ns, "op": ent.get("op")},
                                         "extra_cum": {"docs_examined": 0, "keys_examined": 0}})
                ms = _f(ent.get("millis"))
                r["calls"] += 1
                r["total_ms"] += ms
                r["max_ms"] = max(r["max_ms"], ms)
                r["rows"] += int(ent.get("nreturned") or ent.get("nModified") or 0)
                r["extra_cum"]["docs_examined"] += int(ent.get("docsExamined") or 0)
                r["extra_cum"]["keys_examined"] += int(ent.get("keysExamined") or 0)
                if ent.get("planSummary"):
                    r["extra"]["plan_summary"] = str(ent["planSummary"])[:200]
            if newest is not None:
                first = d not in last
                last[d] = newest
                if first:
                    # baseline: drop what was already in the profiler before we started
                    for k in [k for k in out if k[0] == d]:
                        out.pop(k)
        return out
    finally:
        cli.close()


def mongo_live(p: dict) -> List[dict]:
    cli = mongo_client(p)
    try:
        res = cli.admin.command({"currentOp": 1, "active": True})
        rows = []
        for op in (res.get("inprog") or [])[:200]:
            ns = op.get("ns") or ""
            if not ns or ns.startswith(("admin.", "local.", "config.")) or op.get("appName") == "sentinel_apm":
                continue
            ent = {"ns": ns, "op": op.get("op"), "command": op.get("command") or {}}
            txt, _ = mongo_statement(ent)
            addr, _, port = (op.get("client") or "").rpartition(":")
            rows.append({"session_id": str(op.get("opid")), "user_name": None, "client_addr": addr or None,
                         "client_port": int(port) if port.isdigit() else None, "program": op.get("appName"),
                         "state": op.get("op"), "wait_class": "Lock" if op.get("waitingForLock") else None,
                         "wait_event": "waitingForLock" if op.get("waitingForLock") else op.get("planSummary"),
                         "elapsed_ms": round(_f(op.get("microsecs_running")) / 1000.0, 1),
                         "digest": op.get("queryHash"), "statement": txt, "blocked_by": None,
                         "db_name": ns.split(".", 1)[0]})
            if len(rows) >= 50:
                break
        return rows
    finally:
        cli.close()


# ── dispatch per engine ────────────────────────────────────────────────────
def poll_statements(engine: str, params: dict, state: dict, interval: float) -> Dict[Any, dict]:
    if engine == "postgresql":
        return pg_statements(params)
    if engine in ("mysql", "mariadb"):
        return my_statements(params)
    if engine == "oracle":
        return ora_statements(params, None if not state.get("prev") else interval * 2)
    if engine == "mongodb":
        return mongo_statements(params, state)
    return {}


def poll_live(engine: str, params: dict) -> List[dict]:
    if engine == "postgresql":
        return pg_live(params)
    if engine in ("mysql", "mariadb"):
        return my_live(params)
    if engine == "oracle":
        return ora_live(params)
    if engine == "mongodb":
        return mongo_live(params)
    return []


def live_snapshot() -> List[dict]:
    """`apm_live` command: running statements on every configured service, now."""
    out = []
    for engine, svc, params in configured_services():
        try:
            rows = poll_live(engine, params)
            out.append({"engine": engine, "service_name": svc, "rows": rows, "ok": True})
        except ApmUnavailable as e:
            out.append({"engine": engine, "service_name": svc, "rows": [], "ok": False,
                        "error": e.detail, "hint": e.hint})
        except Exception as e:                                  # noqa: BLE001
            out.append({"engine": engine, "service_name": svc, "rows": [], "ok": False, "error": str(e)[:300]})
    return out


# ── the collector ──────────────────────────────────────────────────────────
class ApmDbCollector:
    """Always-on: polls every configured DB service. Idle when there is none."""

    def __init__(self, dispatch: Callable, machine_info: dict, interval: float = 60.0,
                 live_interval: float = 10.0):
        self._dispatch = dispatch
        self._mi = machine_info
        self._interval = interval
        self._live_interval = live_interval
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._state: Dict[str, dict] = {}            # service -> {prev, last_poll, status_key, …}

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="apm-db", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def _run(self):
        while not self._stop.is_set():
            now = time.time()
            try:
                services = configured_services()
            except Exception as e:                              # noqa: BLE001
                log("cannot list DB services:", e)
                services = []
            for engine, svc, params in services:
                if self._stop.is_set():
                    break
                st = self._state.setdefault(svc, {"prev": None, "last_poll": 0.0, "last_live": 0.0,
                                                  "status_key": None, "status_at": 0.0})
                try:
                    if now - st["last_poll"] >= self._interval:
                        self._poll(engine, svc, params, st, now)
                    if now - st["last_live"] >= self._live_interval:
                        st["last_live"] = now
                        self._live(engine, svc, params, st)
                    if engine == "oracle" and now - st.get("last_sess", 0.0) >= SESSION_SQL_EVERY:
                        self._session_sql(svc, params, st, now)
                except Exception as e:                          # noqa: BLE001
                    log(f"{engine}/{svc}: {e!r}"[:300])
            # forget services that were removed
            names = {s for _, s, _ in services}
            for gone in [s for s in self._state if s not in names]:
                self._state.pop(gone, None)
            self._stop.wait(2.0)

    def _poll(self, engine, svc, params, st, now):
        interval = now - st["last_poll"] if st["last_poll"] else self._interval
        st["last_poll"] = now
        try:
            cur = poll_statements(engine, params, st, interval)
        except ApmUnavailable as e:
            self._status(engine, svc, st, e.status, e.detail, e.hint, params)
            return
        except Exception as e:                                  # noqa: BLE001
            self._status(engine, svc, st, "error", str(e)[:300],
                         "Check the credential on the Agents page and that the database is reachable.", params)
            return
        first = st["prev"] is None
        prev = st["prev"] or {}
        if engine == "oracle" and prev:
            merged = dict(prev)
            merged.update(cur)
            rows = delta_rows(prev, cur, first)
            st["prev"] = merged
        elif engine == "mongodb":
            # profiler entries are already per interval
            rows = []
            for c in sorted(cur.values(), key=lambda r: -r["total_ms"])[:TOP_PER_POLL]:
                r = {k: v for k, v in c.items() if k != "extra_cum"}
                r["extra"] = {**(c.get("extra") or {}), **c.get("extra_cum", {})}
                r["mean_ms"] = round(c["total_ms"] / max(c["calls"], 1), 3)
                r["total_ms"] = round(c["total_ms"], 3)
                rows.append(r)
            st["prev"] = {"seen": True}
        else:
            rows = delta_rows(prev, cur, first)
            st["prev"] = cur
        self._status(engine, svc, st, "ok", f"{len(cur)} statements tracked", None, params)
        if rows and (not first or engine == "mongodb"):      # mongo drops its own baseline
            for r in rows:
                r["findings"] = findings(engine, r)
            self._emit("statements", {"engine": engine, "service_name": svc,
                                      "interval_s": round(interval, 1), "rows": rows})

    def _live(self, engine, svc, params, st):
        try:
            rows = poll_live(engine, params)
        except ApmUnavailable:
            return                                   # the statements poll reports why
        except Exception as e:                                  # noqa: BLE001
            log(f"{engine}/{svc} live: {e!r}"[:200])
            return
        # only ship when something is running (or just stopped running)
        if rows or st.get("live_nonempty"):
            st["live_nonempty"] = bool(rows)
            self._emit("live", {"engine": engine, "service_name": svc, "rows": rows,
                                "blocked": sum(1 for r in rows if r.get("blocked_by"))})

    def _session_sql(self, svc, params, st, now):
        """Oracle: the statements each application session executed since the last look (deduplicated)."""
        since = (now - st["last_sess"]) if st.get("last_sess") else SESSION_SQL_EVERY
        st["last_sess"] = now
        try:
            rows = ora_session_sql(params, min(since, 300.0) + SESSION_SQL_EVERY, now)
        except ApmUnavailable as e:
            if st.get("sess_note") != e.detail:
                st["sess_note"] = e.detail
                self._emit("session_sql", {"engine": "oracle", "service_name": svc, "rows": [], "error": e.detail, "hint": e.hint})
            return
        except Exception as e:                                  # noqa: BLE001
            log(f"oracle/{svc} session sql: {e!r}"[:200])
            return
        st["sess_note"] = None
        seen = st.setdefault("sess_seen", {})
        fresh = []
        for r in rows:
            k = (r["session_id"], r["digest"], int(r["ts"]))
            if k in seen or any((r["session_id"], r["digest"], int(r["ts"]) + d) in seen for d in (-1, 1)):
                continue                                         # the same execution, seen at the last look (the clock rounds)
            seen[k] = now
            r["ts"] = _iso(r["ts"])
            fresh.append(r)
        for k in [k for k, t in seen.items() if now - t > 900]:
            seen.pop(k, None)
        for i in range(0, len(fresh), 400):
            self._emit("session_sql", {"engine": "oracle", "service_name": svc, "rows": fresh[i:i + 400]})

    def _status(self, engine, svc, st, status, detail, hint, params=None):
        key = (status, hint)
        now = time.time()
        if key == st["status_key"] and now - st["status_at"] < 600:
            return
        st["status_key"], st["status_at"] = key, now
        p = params or {}
        # who the agent connects as (never the password): the console's setup guide writes the
        # GRANT statements for exactly this user / database
        conn = {k: p.get(k) for k in ("user", "dbname", "host", "port") if p.get(k) not in (None, "")}
        try:
            import platform
            conn["os"] = platform.system().lower()
        except Exception:                                       # noqa: BLE001
            pass
        self._emit("status", {"engine": engine, "service_name": svc, "status": status,
                              "detail": detail, "hint": hint, "conn": conn},
                   severity="info" if status == "ok" else "low")

    def _emit(self, kind, body, severity="info"):
        ev = {"category": "apm_db", "kind": kind, "action": f"apm_{kind}", "severity": severity,
              "outcome": "success", "collector": "apm_db", "timestamp": _iso(), **body}
        try:
            self._dispatch(ev, self._mi)
        except Exception as e:                                  # noqa: BLE001
            log("dispatch failed:", e)
