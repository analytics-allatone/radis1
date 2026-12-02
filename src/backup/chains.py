"""Backup chains (v9.6.0): which type the next backup is, what a restore to a moment needs, and
retention by whole chains. Pure functions on plain dicts - unit-tested (tests/test_backup_chains960.py).

A chain is a FULL backup, the INCREMENTAL backups that follow it and the LOG backups (WAL, binary
logs, archive logs, oplog) taken between them. chain id = run id of the full backup. Runs made before
9.6.0 have no chain fields: each is a full backup and a chain of its own.

    run dict: {id, state, backup_type, chain_id, parent_run_id, finished_at, covers_from, covers_to,
               deleted (bool), position, size_bytes}
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Optional

# engine / method pairs that can do more than a full backup (kept in step with the agent: backup_agent.py)
INCREMENTAL = {("postgresql", "pg_basebackup"), ("mysql", "mariabackup"), ("mariadb", "mariabackup"), ("mysql", "xtrabackup"),
               ("mariadb", "xtrabackup"), ("oracle", "rman")}
POINT_IN_TIME = INCREMENTAL | {("mongodb", "mongodump")}
MODES = ("full", "incremental")
LOG_MIN, LOG_MAX, LOG_DEFAULT = 1, 1440, 5
FULL_EVERY_DEFAULT = 7
SECOND = timedelta(seconds=1)


def capabilities(kind: str, source: Optional[dict]) -> dict:
    """What a policy of this kind / engine / method can do, with the reason when it cannot."""
    s = source or {}
    if kind == "app":
        return {"incremental": True, "pitr": False, "restore": True,
                "note": "Files: the first backup is full, the next ones contain only new and changed files. A restore brings the "
                        "folder back as it was at any backup."}
    if kind == "guardlynx":
        return {"incremental": False, "pitr": False, "restore": False, "note": "The RADIS self-backup is always a full backup."}
    em = ((s.get("engine") or "").lower(), (s.get("method") or "").lower())
    if em in INCREMENTAL:
        note = {"postgresql": "PostgreSQL 17 and newer take incremental base backups (summarize_wal = on); on older versions the "
                              "changes are copied as WAL, which needs continuous log backup.",
                "oracle": "RMAN level 0 / level 1 backups and archived logs (the database must run in ARCHIVELOG mode)."}.get(
            em[0], "Physical backups with mariabackup / xtrabackup: only changed pages after the first full backup; binary logs "
                   "for a restore to any second.")
        return {"incremental": True, "pitr": True, "restore": em[0] in ("postgresql", "mysql", "mariadb"), "note": note}
    if em in POINT_IN_TIME:
        return {"incremental": False, "pitr": True, "restore": False,
                "note": "mongodump with the oplog: full backups plus oplog backups between them (replica set only)."}
    return {"incremental": False, "pitr": False, "restore": False,
            "note": "This method writes a logical dump: every backup is full. For incremental backups and a restore to any second "
                    "choose pg_basebackup (PostgreSQL), mariabackup / xtrabackup (MariaDB / MySQL) or RMAN (Oracle)."}


def _t(r: dict) -> Optional[datetime]:
    return r.get("covers_to") or r.get("finished_at")


def usable(runs: list[dict]) -> list[dict]:
    """Successful backups whose objects are still in the bucket, oldest first."""
    return sorted((r for r in runs if r.get("state") == "done" and not r.get("deleted")), key=lambda r: r["id"])


def chain_of(r: dict) -> int:
    return int(r.get("chain_id") or r["id"])


def chains(runs: list[dict]) -> list[dict]:
    """[{id, full, incrementals[], logs[], runs[], start, end, size_bytes, broken}] oldest first. `end` is the newest
    moment the chain can restore to; a chain without its full backup is broken."""
    by: dict[int, list[dict]] = {}
    for r in usable(runs):
        by.setdefault(chain_of(r), []).append(r)
    out = []
    for cid in sorted(by):
        rs = by[cid]
        full = next((r for r in rs if r["id"] == cid and (r.get("backup_type") or "full") == "full"), None)
        inc = [r for r in rs if r.get("backup_type") == "incremental"]
        logs = [r for r in rs if r.get("backup_type") == "log"]
        ends = [x for x in (_t(r) for r in rs) if x]
        out.append({"id": cid, "full": full, "incrementals": inc, "logs": logs, "runs": rs, "broken": full is None,
                    "start": _t(full) if full else None, "end": max(ends) if ends else None,
                    "size_bytes": sum(int(r.get("size_bytes") or 0) for r in rs)})
    return out


def current_chain(runs: list[dict]) -> Optional[dict]:
    cs = [c for c in chains(runs) if not c["broken"]]
    return cs[-1] if cs else None


def next_type(options: Optional[dict], kind: str, source: Optional[dict], runs: list[dict], now: datetime) -> tuple[str, str]:
    """(full | incremental, why) for the next scheduled / manual backup of a policy."""
    o = options or {}
    cap = capabilities(kind, source)
    if (o.get("mode") or "full") != "incremental":
        return "full", "the policy takes a full backup every time"
    if not cap["incremental"]:
        return "full", "this backup method cannot take incremental backups"
    c = current_chain(runs)
    if c is None:
        return "full", "first backup of the policy (or the earlier ones were deleted)"
    every = int(o.get("full_every_days") or FULL_EVERY_DEFAULT)
    if c["start"] and now - c["start"] >= timedelta(days=every):
        return "full", f"the last full backup is {every} day(s) old or older - a new chain starts"
    last = [r for r in runs if chain_of(r) == c["id"] and (r.get("backup_type") or "full") != "log" and r.get("state") in ("done", "failed")]
    if last and sorted(last, key=lambda r: r["id"])[-1].get("state") == "failed" and (o.get("full_after_failure", True)):
        newest = sorted(last, key=lambda r: r["id"])[-1]
        if newest.get("backup_type") == "full":
            return "full", "the last full backup failed"
    return "incremental", f"continues the chain of full backup #{c['id']}"


def previous_for(runs: list[dict], chain_id: int, want: str) -> Optional[dict]:
    """The backup the next one continues from: for a log backup the newest log (else the newest base) of the chain,
    for an incremental the newest full / incremental."""
    rs = [r for r in usable(runs) if chain_of(r) == chain_id]
    if want == "log":
        logs = [r for r in rs if r.get("backup_type") == "log"]
        if logs:
            return logs[-1]
    base = [r for r in rs if (r.get("backup_type") or "full") != "log"]
    return base[-1] if base else None


def log_due(options: Optional[dict], kind: str, source: Optional[dict], runs: list[dict]) -> bool:
    o = options or {}
    return bool(o.get("pitr")) and capabilities(kind, source)["pitr"] and current_chain(runs) is not None


def log_interval(options: Optional[dict]) -> timedelta:
    try:
        n = int((options or {}).get("log_every_minutes") or LOG_DEFAULT)
    except (TypeError, ValueError):
        n = LOG_DEFAULT
    return timedelta(minutes=max(LOG_MIN, min(n, LOG_MAX)))


# ── restore ──────────────────────────────────────────────────────────────────
class PlanError(ValueError):
    pass


def windows(runs: list[dict]) -> list[dict]:
    """What can be restored: per chain {chain_id, from, to, any_second, points[]}. With log backups every second
    between `from` and `to` is restorable; without them only the moments of the backups (`points`)."""
    out = []
    for c in chains(runs):
        if c["broken"]:
            continue
        base = [c["full"]] + c["incrementals"]
        pts = sorted(x for x in (_t(r) for r in base) if x)
        logs = sorted(c["logs"], key=lambda r: r["id"])
        to = pts[-1] if pts else None
        any_second = False
        if logs:
            good = contiguous_logs(c["full"], logs)
            if good:
                any_second = True
                to = max(to, _t(good[-1])) if to else _t(good[-1])
        out.append({"chain_id": c["id"], "from": pts[0] if pts else None, "to": to, "any_second": any_second, "points": pts,
                    "backups": len(base), "logs": len(logs), "size_bytes": c["size_bytes"]})
    return out


def contiguous_logs(full: dict, logs: list[dict]) -> list[dict]:
    """The log backups that follow each other without a hole: the first one of the chain, then each one whose
    parent is the log before it. A missing / deleted / failed-and-skipped log backup ends the restorable range."""
    out: list[dict] = []
    for r in sorted(logs, key=lambda x: x["id"]):
        if out and r.get("parent_run_id") != out[-1]["id"]:
            break
        out.append(r)
    return out


def plan(runs: list[dict], target: datetime, kind: str, source: Optional[dict]) -> dict:
    """The backups a restore to `target` needs, in the order they are applied:
    {chain_id, base: full run, incrementals: [...], logs: [...], restored_to, any_second, exact: bool}.
    Raises PlanError (with what CAN be restored) when the moment is not covered."""
    ws = windows(runs)
    if not ws:
        raise PlanError("this policy has no successful backup in the bucket yet")
    # the console's time box works in whole seconds: a moment less than a second before the oldest backup, or after
    # the end of the range it falls in, means that edge (never the edge of another chain)
    first = min((w["from"] for w in ws if w["from"]), default=None)
    if first and timedelta(0) < first - target < SECOND:
        target = first
    fit = [w for w in ws if w["from"] and w["from"] <= target]
    if not fit:
        first = min(w["from"] for w in ws if w["from"])
        raise PlanError(f"the oldest backup is from {first.isoformat()} - nothing earlier can be restored")
    w = fit[-1]
    if w["to"] and timedelta(0) < target - w["to"] < SECOND:
        target = w["to"]
    c = next(x for x in chains(runs) if x["id"] == w["chain_id"])
    base_all = sorted([c["full"]] + c["incrementals"], key=lambda r: r["id"])
    base = [r for r in base_all if _t(r) and _t(r) <= target]
    if not base:
        raise PlanError(f"the full backup of that chain finished at {w['from'].isoformat()}")
    full, incs = base[0], base[1:]
    logs_all = contiguous_logs(c["full"], sorted(c["logs"], key=lambda r: r["id"])) if w["any_second"] else []
    need_logs: list[dict] = []
    restored_to = _t(base[-1])
    exact = restored_to == target
    if logs_all and target > restored_to:
        end = _t(logs_all[-1])
        if end and target > end:
            raise PlanError(f"the newest log backup of this chain covers up to {end.isoformat()} - choose that moment or an earlier one "
                            "(or wait for the next log backup)")
        # the logs written after the applied backup, up to the first one that reaches the moment - plus the one just
        # before (a log backup that ran while the backup was being packed may hold the first file the replay needs;
        # an extra older file is ignored by the replay)
        before = [r for r in logs_all if _t(r) and _t(r) <= restored_to]
        need_logs = before[-1:]
        for r in logs_all:
            ct = _t(r)
            if ct is None or ct <= restored_to:
                continue
            need_logs.append(r)
            if ct >= target:
                break
        restored_to, exact = target, True
    elif target > restored_to:
        exact = False                                  # no log backups: the newest backup before the moment
    return {"chain_id": c["id"], "base": full, "incrementals": incs, "logs": need_logs, "restored_to": restored_to,
            "any_second": bool(logs_all), "exact": exact, "window": w}


# ── retention by chains ──────────────────────────────────────────────────────
def retention(runs: list[dict], keep_last: Optional[int], keep_days: Optional[int], now: datetime) -> list[int]:
    """Run ids whose objects are deleted, oldest first. Whole chains only: a full backup is never deleted while
    an incremental or log backup that needs it is kept. keep_last counts restorable backups (full + incremental),
    keep_days looks at the newest moment a chain can restore to. The newest chain always stays. Chains whose full
    backup is gone (broken) are deleted with the first rule that applies."""
    if not keep_last and not keep_days:
        return []
    cs = chains(runs)
    good = [c for c in cs if not c["broken"]]
    out: list[int] = []
    kept_points = 0
    for i, c in enumerate(reversed(good)):
        points = 1 + len(c["incrementals"])
        keep = i == 0
        if keep_last and kept_points < int(keep_last):
            keep = True
        if keep_days and c["end"] and now - c["end"] < timedelta(days=int(keep_days)):
            keep = True
        kept_points += points
        if not keep:
            out.extend(r["id"] for r in c["runs"])
    newest_good = good[-1]["id"] if good else None
    for c in cs:
        if c["broken"] and (newest_good is None or c["id"] < newest_good):
            out.extend(r["id"] for r in c["runs"])
    return sorted(set(out))


def ratio(size: Optional[int], source: Optional[int]) -> Optional[float]:
    """Percent saved by compression (None when unknown)."""
    if not size or not source or source <= 0:
        return None
    return round(max(0.0, 100.0 - 100.0 * size / source), 1)
