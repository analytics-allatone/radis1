"""dbprobe/replication.py — Primary / DR (standby) state per engine (v9.1).

Every inspector adds a `replication` section with the same shape, so the console
can pair a primary with its standby and alert on lag / broken apply / role change:

    {"role": primary | standby | standalone | unknown,
     "health": ok | warn | broken | unknown,      # derived here from the engine's own flags
     "apply_lag_s", "transport_lag_s", "lag_bytes", "gap": bool, "gap_detail",
     "apply_running": bool|None, "transport_running": bool|None,
     "errors": [str], "peers": [{name, state, lag_s, …}],
     "mode": {engine specific: protection mode / open mode / sync state / gtid …},
     "switchover_status", "last_received", "last_applied",
     "source": "v$dataguard_stats … | pg_stat_replication … | SHOW REPLICA STATUS"}

The *_normalize() functions are pure (fixtures in agent/tests/test_apm91.py); the
*_collect() functions run the documented queries through the inspector's cursor.

    Oracle      V$DATABASE (role, open mode, protection mode, switchover status),
                V$DATAGUARD_STATS (apply / transport lag), V$ARCHIVE_GAP,
                V$MANAGED_STANDBY (MRP state), V$ARCHIVE_DEST_STATUS (errors)
    PostgreSQL  pg_is_in_recovery(); primary: pg_stat_replication + pg_replication_slots
                (lag bytes per standby); standby: pg_stat_wal_receiver, pg_last_wal_receive_lsn /
                pg_last_wal_replay_lsn, pg_last_xact_replay_timestamp
    MySQL /     SHOW REPLICA STATUS (SHOW SLAVE STATUS on older servers): IO / SQL threads,
    MariaDB     Seconds_Behind_Source, GTID sets, last errors; primary: SHOW REPLICAS
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional


def _f(v) -> Optional[float]:
    try:
        return None if v is None or v == "" else float(v)
    except (TypeError, ValueError):
        return None


def _interval_s(v: Any) -> Optional[float]:
    """'+00 00:00:12' (Oracle day-to-second), seconds, or None."""
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v)
    m = re.match(r"^\s*([+-])?(\d+)\s+(\d{1,2}):(\d{2}):(\d{2})(?:\.(\d+))?\s*$", str(v))
    if m:
        sign, d, h, mi, s, frac = m.groups()
        val = int(d) * 86400 + int(h) * 3600 + int(mi) * 60 + int(s) + (float("0." + frac) if frac else 0.0)
        return -val if sign == "-" else val
    return _f(v)


def _base(engine: str, source: str) -> Dict[str, Any]:
    return {"engine": engine, "role": "unknown", "health": "unknown", "apply_lag_s": None, "transport_lag_s": None,
            "lag_bytes": None, "gap": False, "gap_detail": None, "apply_running": None, "transport_running": None,
            "errors": [], "peers": [], "mode": {}, "switchover_status": None, "last_received": None,
            "last_applied": None, "source": source}


# ── Oracle Data Guard ───────────────────────────────────────────────────────────
def oracle_normalize(database: Optional[dict], dg_stats: Optional[List[dict]], gap: Optional[List[dict]],
                     managed: Optional[List[dict]], dests: Optional[List[dict]]) -> Dict[str, Any]:
    out = _base("oracle", "V$DATABASE, V$DATAGUARD_STATS, V$ARCHIVE_GAP, V$MANAGED_STANDBY, V$ARCHIVE_DEST_STATUS")
    d = {k.lower(): v for k, v in (database or {}).items()}
    role = (d.get("database_role") or "").upper()
    out["role"] = "primary" if role == "PRIMARY" else "standby" if "STANDBY" in role else "unknown" if not role else "standalone"
    out["mode"] = {"database_role": role or None, "open_mode": d.get("open_mode"),
                   "protection_mode": d.get("protection_mode"), "protection_level": d.get("protection_level"),
                   "dataguard_broker": d.get("dataguard_broker"), "force_logging": d.get("force_logging"),
                   "db_unique_name": d.get("db_unique_name"), "flashback_on": d.get("flashback_on")}
    out["switchover_status"] = d.get("switchover_status")
    stats = {str(r.get("name") or "").lower(): r for r in (dg_stats or []) if isinstance(r, dict)}
    out["apply_lag_s"] = _interval_s((stats.get("apply lag") or {}).get("value"))
    out["transport_lag_s"] = _interval_s((stats.get("transport lag") or {}).get("value"))
    if stats.get("apply finish time"):
        out["mode"]["apply_finish_time_s"] = _interval_s(stats["apply finish time"].get("value"))
    if stats.get("estimated startup time"):
        out["mode"]["estimated_startup_time_s"] = _interval_s(stats["estimated startup time"].get("value"))
    gaps = [r for r in (gap or []) if isinstance(r, dict)]
    if gaps:
        out["gap"] = True
        out["gap_detail"] = "; ".join(f"thread {r.get('thread#') or r.get('thread')}: sequences "
                                      f"{r.get('low_sequence#') or r.get('low_sequence')}–"
                                      f"{r.get('high_sequence#') or r.get('high_sequence')}" for r in gaps[:5])
    mrp = [r for r in (managed or []) if isinstance(r, dict) and str(r.get("process") or "").upper().startswith("MRP")]
    rfs = [r for r in (managed or []) if isinstance(r, dict) and str(r.get("process") or "").upper().startswith("RFS")]
    if out["role"] == "standby":
        out["apply_running"] = bool(mrp)
        out["transport_running"] = True if rfs else None          # RFS is absent between log shipments
        if mrp:
            out["mode"]["mrp_status"] = mrp[0].get("status")
            seq = mrp[0].get("sequence#") or mrp[0].get("sequence")
            if seq:
                out["last_applied"] = f"thread {mrp[0].get('thread#') or mrp[0].get('thread') or 1} seq {seq}"
            if str(mrp[0].get("status") or "").upper() in ("WAIT_FOR_GAP",):
                out["gap"] = True
                out["gap_detail"] = out["gap_detail"] or "MRP0 is WAIT_FOR_GAP"
    for r in (dests or []):
        if not isinstance(r, dict):
            continue
        st = str(r.get("status") or "").upper()
        err = r.get("error")
        peer = {"name": r.get("destination") or r.get("db_unique_name") or f"dest {r.get('dest_id')}",
                "dest_id": r.get("dest_id"), "state": st or None, "target": r.get("target"), "type": r.get("type"),
                "error": err, "gap_status": r.get("gap_status"), "applied_seq": r.get("applied_seq#") or r.get("applied_seq"),
                "archived_seq": r.get("archived_seq#") or r.get("archived_seq"), "synchronization_status": r.get("synchronization_status")}
        if str(r.get("target") or "").upper() in ("STANDBY", "REMOTE") or r.get("type") in ("PHYSICAL", "LOGICAL"):
            out["peers"].append(peer)
        if st in ("ERROR", "DEFERRED", "DISABLED", "BAD PARAM", "FULL") and st != "DEFERRED":
            out["errors"].append(f"archive dest {peer['name']}: {st}{' — ' + str(err) if err else ''}")
        elif err:
            out["errors"].append(f"archive dest {peer['name']}: {err}")
        if str(r.get("gap_status") or "").upper() in ("RESOLVABLE GAP", "UNRESOLVABLE GAP", "LOG SWITCH GAP"):
            out["gap"] = True
            out["gap_detail"] = out["gap_detail"] or f"{peer['name']}: {r.get('gap_status')}"
    if out["role"] == "standalone" or (out["role"] == "primary" and not out["peers"] and not dg_stats):
        out["health"] = "ok" if out["role"] == "primary" else "unknown"
        if out["role"] == "primary":
            out["mode"]["note"] = "no standby destination configured (not a Data Guard primary)"
            out["role"] = "standalone"
    elif out["role"] == "standby" and out["apply_running"] is False:
        out["health"] = "broken"
        out["errors"].append("managed recovery (MRP) is not running — redo is not being applied")
    elif out["gap"]:
        out["health"] = "broken"
    elif out["errors"]:
        out["health"] = "warn"
    else:
        out["health"] = "ok"
    return out


def oracle_collect(showq) -> Dict[str, Any]:
    """showq(sql) → list of dict rows (the Oracle inspector's helper)."""
    def safe(sql):
        try:
            return showq(sql)
        except Exception as e:                                   # noqa: BLE001
            return {"error": str(e)[:200]}
    db = safe("SELECT database_role, open_mode, protection_mode, protection_level, switchover_status, "
              "dataguard_broker, force_logging, db_unique_name, flashback_on FROM v$database")
    if isinstance(db, dict):
        out = _base("oracle", "V$DATABASE")
        out["errors"] = [f"V$DATABASE not readable: {db['error']}"]
        return out
    dg = safe("SELECT name, value, unit, time_computed, datum_time FROM v$dataguard_stats")
    gap = safe("SELECT thread#, low_sequence#, high_sequence# FROM v$archive_gap")
    mrp = safe("SELECT process, status, thread#, sequence#, block#, delay_mins FROM v$managed_standby "
               "WHERE process LIKE 'MRP%' OR process LIKE 'RFS%'")
    dests = safe("SELECT dest_id, destination, status, target, type, error, gap_status, applied_seq#, archived_seq#, "
                 "synchronization_status, db_unique_name FROM v$archive_dest_status "
                 "WHERE status <> 'INACTIVE' AND dest_id > 1")
    out = oracle_normalize(db[0] if db else None, dg if isinstance(dg, list) else None,
                           gap if isinstance(gap, list) else None, mrp if isinstance(mrp, list) else None,
                           dests if isinstance(dests, list) else None)
    for name, v in (("V$DATAGUARD_STATS", dg), ("V$ARCHIVE_GAP", gap), ("V$MANAGED_STANDBY", mrp), ("V$ARCHIVE_DEST_STATUS", dests)):
        if isinstance(v, dict):
            out["errors"].append(f"{name} not readable: {v['error']} (GRANT SELECT ON SYS.{name.replace('$', '_$')} TO <user>)")
    return out


# ── PostgreSQL streaming replication ────────────────────────────────────────────
def postgres_normalize(in_recovery: Optional[bool], stat_replication: Optional[List[dict]],
                       wal_receiver: Optional[dict], standby_lag: Optional[dict],
                       slots: Optional[List[dict]]) -> Dict[str, Any]:
    out = _base("postgresql", "pg_stat_replication, pg_replication_slots, pg_stat_wal_receiver, pg_last_wal_*_lsn")
    if in_recovery is None:
        return out
    if in_recovery:
        out["role"] = "standby"
        wr = wal_receiver or {}
        lag = standby_lag or {}
        out["transport_running"] = bool(wr) and str(wr.get("status") or "").lower() == "streaming"
        out["apply_running"] = True if lag.get("replay_lsn") else None
        out["apply_lag_s"] = _f(lag.get("replay_delay_s"))
        out["lag_bytes"] = _f(lag.get("receive_replay_lag_bytes"))
        out["last_received"] = lag.get("receive_lsn")
        out["last_applied"] = lag.get("replay_lsn")
        out["mode"] = {"wal_receiver_status": wr.get("status"), "sender_host": wr.get("sender_host"),
                       "slot_name": wr.get("slot_name"), "latest_end_time": wr.get("latest_end_time"),
                       "last_msg_receipt_time": wr.get("last_msg_receipt_time"), "paused": lag.get("paused"),
                       "conninfo_host": wr.get("sender_host")}
        if wr and wr.get("sender_host"):
            out["peers"].append({"name": f"primary {wr.get('sender_host')}:{wr.get('sender_port') or ''}",
                                 "state": wr.get("status"), "lag_s": out["apply_lag_s"]})
        if not wr:
            out["health"] = "broken"
            out["errors"].append("no WAL receiver — the standby is not streaming from its primary "
                                 "(pg_stat_wal_receiver is empty: check primary_conninfo and the primary's pg_hba.conf)")
        elif not out["transport_running"]:
            out["health"] = "broken"
            out["errors"].append(f"WAL receiver status is {wr.get('status')}")
        elif lag.get("paused"):
            out["health"] = "broken"
            out["errors"].append("WAL replay is paused (pg_wal_replay_pause)")
        else:
            out["health"] = "ok"
        return out
    out["role"] = "primary"
    peers = []
    for r in (stat_replication or []):
        if not isinstance(r, dict):
            continue
        st = str(r.get("state") or "")
        p = {"name": r.get("application_name") or r.get("client_addr") or "standby", "client_addr": r.get("client_addr"),
             "state": st, "sync_state": r.get("sync_state"), "write_lag_s": _f(r.get("write_lag_s")),
             "flush_lag_s": _f(r.get("flush_lag_s")), "replay_lag_s": _f(r.get("replay_lag_s")),
             "lag_bytes": _f(r.get("replay_lag_bytes")), "sent_lsn": r.get("sent_lsn"), "replay_lsn": r.get("replay_lsn"),
             "backend_start": r.get("backend_start")}
        p["lag_s"] = p["replay_lag_s"]
        peers.append(p)
        if st and st != "streaming":
            out["errors"].append(f"standby {p['name']} is {st} (not streaming)")
    out["peers"] = peers
    for s in (slots or []):
        if not isinstance(s, dict):
            continue
        if not s.get("active") and s.get("slot_type") == "physical":
            out["errors"].append(f"replication slot {s.get('slot_name')} is inactive — its standby is not connected; "
                                 f"WAL is retained ({s.get('retained_bytes') or '?'} bytes)")
    if peers:
        lags = [p["replay_lag_s"] for p in peers if p["replay_lag_s"] is not None]
        out["apply_lag_s"] = max(lags) if lags else None
        flags = [p["flush_lag_s"] for p in peers if p["flush_lag_s"] is not None]
        out["transport_lag_s"] = max(flags) if flags else None
        bytes_ = [p["lag_bytes"] for p in peers if p["lag_bytes"] is not None]
        out["lag_bytes"] = max(bytes_) if bytes_ else None
        out["transport_running"] = all(p["state"] == "streaming" for p in peers)
        out["apply_running"] = out["transport_running"]
        out["health"] = "broken" if not out["transport_running"] else ("warn" if out["errors"] else "ok")
    else:
        inactive = [s for s in (slots or []) if isinstance(s, dict) and not s.get("active")]
        if inactive:
            out["health"] = "broken"
            out["transport_running"] = False
            out["errors"].append("no standby connected, but replication slot(s) exist: the standby is down or cannot connect")
        else:
            out["role"] = "standalone"
            out["health"] = "ok"
            out["mode"]["note"] = "no standby connected and no replication slot (not a replication primary)"
    return out


def postgres_collect(cur) -> Dict[str, Any]:
    from collectors.dbprobe._util import rows, one, safe
    rec = safe(lambda: one(cur, "SELECT pg_is_in_recovery() AS r"), {})
    in_rec = rec.get("r") if rec else None
    if in_rec is None:
        return _base("postgresql", "pg_is_in_recovery")
    if in_rec:
        wr = safe(lambda: one(cur, """SELECT status, sender_host, sender_port, slot_name, latest_end_time::text,
                                              last_msg_receipt_time::text FROM pg_stat_wal_receiver"""), {})
        lag = safe(lambda: one(cur, """SELECT pg_last_wal_receive_lsn()::text AS receive_lsn,
                       pg_last_wal_replay_lsn()::text AS replay_lsn,
                       pg_wal_lsn_diff(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn()) AS receive_replay_lag_bytes,
                       CASE WHEN pg_last_wal_receive_lsn() = pg_last_wal_replay_lsn() THEN 0
                            ELSE EXTRACT(EPOCH FROM (now() - pg_last_xact_replay_timestamp())) END AS replay_delay_s,
                       pg_is_wal_replay_paused() AS paused"""), {})
        return postgres_normalize(True, None, wr or {}, lag or {}, None)
    sr = safe(lambda: rows(cur, """SELECT application_name, client_addr::text AS client_addr, state, sync_state,
                   sent_lsn::text AS sent_lsn, replay_lsn::text AS replay_lsn, backend_start::text AS backend_start,
                   EXTRACT(EPOCH FROM write_lag) AS write_lag_s, EXTRACT(EPOCH FROM flush_lag) AS flush_lag_s,
                   EXTRACT(EPOCH FROM replay_lag) AS replay_lag_s,
                   pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) AS replay_lag_bytes
            FROM pg_stat_replication"""), [])
    slots = safe(lambda: rows(cur, """SELECT slot_name, slot_type, active, wal_status,
                   pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn) AS retained_bytes FROM pg_replication_slots"""), [])
    if slots is None:                                            # PG < 13 has no wal_status
        slots = safe(lambda: rows(cur, """SELECT slot_name, slot_type, active,
                   pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn) AS retained_bytes FROM pg_replication_slots"""), [])
    return postgres_normalize(False, sr or [], None, None, slots or [])


# ── MySQL / MariaDB ─────────────────────────────────────────────────────────────
def _get(d: dict, *keys):
    for k in keys:
        if k in d and d[k] not in (None, ""):
            return d[k]
    return None


def mysql_normalize(replica_status: Optional[dict], replicas: Optional[List[dict]], engine: str = "mysql") -> Dict[str, Any]:
    out = _base(engine, "SHOW REPLICA STATUS / SHOW REPLICAS")
    rs = replica_status or {}
    if rs:
        out["role"] = "standby"
        io = str(_get(rs, "Replica_IO_Running", "Slave_IO_Running") or "").lower()
        sql = str(_get(rs, "Replica_SQL_Running", "Slave_SQL_Running") or "").lower()
        out["transport_running"] = io == "yes"
        out["apply_running"] = sql == "yes"
        out["apply_lag_s"] = _f(_get(rs, "Seconds_Behind_Source", "Seconds_Behind_Master"))
        out["mode"] = {"source_host": _get(rs, "Source_Host", "Master_Host"), "source_port": _get(rs, "Source_Port", "Master_Port"),
                       "io_state": _get(rs, "Replica_IO_State", "Slave_IO_State"),
                       "sql_state": _get(rs, "Replica_SQL_Running_State", "Slave_SQL_Running_State"),
                       "gtid_mode": bool(_get(rs, "Retrieved_Gtid_Set") or _get(rs, "Using_Gtid")),
                       "retrieved_gtid_set": _get(rs, "Retrieved_Gtid_Set"), "executed_gtid_set": _get(rs, "Executed_Gtid_Set"),
                       "gtid_io_pos": _get(rs, "Gtid_IO_Pos"), "using_gtid": _get(rs, "Using_Gtid"),
                       "source_log_file": _get(rs, "Source_Log_File", "Master_Log_File"),
                       "read_source_log_pos": _get(rs, "Read_Source_Log_Pos", "Read_Master_Log_Pos"),
                       "exec_source_log_pos": _get(rs, "Exec_Source_Log_Pos", "Exec_Master_Log_Pos"),
                       "channel": _get(rs, "Channel_Name"), "ssl_allowed": _get(rs, "Source_SSL_Allowed", "Master_SSL_Allowed")}
        rp, ep = _f(_get(rs, "Read_Source_Log_Pos", "Read_Master_Log_Pos")), _f(_get(rs, "Exec_Source_Log_Pos", "Exec_Master_Log_Pos"))
        same_file = _get(rs, "Source_Log_File", "Master_Log_File") == _get(rs, "Relay_Source_Log_File", "Relay_Master_Log_File")
        if rp is not None and ep is not None and same_file:
            out["lag_bytes"] = max(rp - ep, 0.0)
        out["last_received"] = f"{_get(rs, 'Source_Log_File', 'Master_Log_File')}:{_get(rs, 'Read_Source_Log_Pos', 'Read_Master_Log_Pos')}"
        out["last_applied"] = f"{_get(rs, 'Relay_Source_Log_File', 'Relay_Master_Log_File')}:{_get(rs, 'Exec_Source_Log_Pos', 'Exec_Master_Log_Pos')}"
        out["peers"].append({"name": f"source {out['mode']['source_host']}:{out['mode']['source_port'] or ''}",
                             "state": "connected" if out["transport_running"] else "disconnected", "lag_s": out["apply_lag_s"]})
        for k in ("Last_IO_Error", "Last_SQL_Error", "Last_Error"):
            if rs.get(k):
                out["errors"].append(f"{k.replace('_', ' ')}: {str(rs[k])[:300]}")
        # GTID gap: retrieved but not executed
        r_set, e_set = _get(rs, "Retrieved_Gtid_Set"), _get(rs, "Executed_Gtid_Set")
        if r_set and e_set and str(r_set).strip() and str(r_set).strip() not in str(e_set) and not out["apply_running"]:
            out["gap"] = True
            out["gap_detail"] = "transactions retrieved but not executed (Retrieved_Gtid_Set ahead of Executed_Gtid_Set)"
        if not out["transport_running"] or not out["apply_running"]:
            out["health"] = "broken"
            if not out["transport_running"]:
                out["errors"].insert(0, "IO thread is not running — not receiving from the source")
            if not out["apply_running"]:
                out["errors"].insert(0, "SQL (applier) thread is not running — relay log is not being applied")
        elif out["apply_lag_s"] is None:
            out["health"] = "warn"
            out["errors"].append("Seconds_Behind_Source is NULL while the threads run (reconnecting?)")
        else:
            out["health"] = "ok"
        return out
    reps = [r for r in (replicas or []) if isinstance(r, dict)]
    if reps:
        out["role"] = "primary"
        out["health"] = "ok"
        for r in reps:
            out["peers"].append({"name": f"{_get(r, 'Host') or '?'}:{_get(r, 'Port') or ''}", "server_id": _get(r, "Server_Id", "Server_id"),
                                 "state": "connected", "uuid": _get(r, "Replica_UUID", "Slave_UUID")})
        out["transport_running"] = True
        out["mode"] = {"note": "replica lag is measured on the replica (attach its credential to pair it)"}
    else:
        out["role"] = "standalone"
        out["health"] = "ok"
        out["mode"] = {"note": "no replica connected and this server is not a replica"}
    return out


def mysql_collect(q, q1, engine: str = "mysql") -> Dict[str, Any]:
    def safe(fn, default):
        try:
            return fn()
        except Exception:                                        # noqa: BLE001
            return default
    rs = safe(lambda: q1("SHOW REPLICA STATUS"), None)
    if rs is None:
        rs = safe(lambda: q1("SHOW SLAVE STATUS"), None)
    if rs is None:
        out = _base(engine, "SHOW REPLICA STATUS")
        out["errors"] = ["SHOW REPLICA STATUS denied: GRANT REPLICATION CLIENT ON *.* TO <user>;"]
        return out
    reps = safe(lambda: q("SHOW REPLICAS"), None)
    if reps is None:
        reps = safe(lambda: q("SHOW SLAVE HOSTS"), [])
    out = mysql_normalize(rs or None, reps or [], engine)
    if not rs:
        tl = safe(lambda: q("SHOW PROCESSLIST"), [])
        n = sum(1 for r in tl if "Binlog Dump" in str(r.get("Command") or ""))
        if n and out["role"] == "standalone":
            out["role"] = "primary"
            out["peers"] = [{"name": f"replica thread {r.get('Host')}", "state": "connected"} for r in tl
                            if "Binlog Dump" in str(r.get("Command") or "")]
            out["mode"] = {"note": f"{n} replica(s) connected (Binlog Dump threads); SHOW REPLICAS needs report_host on the replicas"}
    return out
