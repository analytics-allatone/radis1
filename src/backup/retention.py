"""Retention: which successful backups to delete. Pure, unit-tested.

keep_last N  - the newest N successful backups of the policy are kept;
keep_days D  - every successful backup younger than D days is kept;
both set     - a backup is kept when EITHER rule keeps it (the newest N and everything of the last D days);
none set     - nothing is deleted.
The newest successful backup is never deleted, whatever the settings. Only objects RADIS wrote
(the run's recorded object keys) are deleted - never anything else in the bucket.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Optional


def select(runs: list[dict], keep_last: Optional[int], keep_days: Optional[int], now: datetime) -> list[int]:
    """runs: [{id, state, finished_at (aware datetime), deleted (bool)}] of ONE policy. Returns the run
    ids whose objects are to be deleted, oldest first."""
    if not keep_last and not keep_days:
        return []
    done = sorted((r for r in runs if r.get("state") == "done" and r.get("finished_at") and not r.get("deleted")),
                  key=lambda r: r["finished_at"], reverse=True)
    out = []
    for i, r in enumerate(done):
        if i == 0:
            continue                                   # the newest good backup always stays
        keep = False
        if keep_last and i < int(keep_last):
            keep = True
        if keep_days and now - r["finished_at"] < timedelta(days=int(keep_days)):
            keep = True
        if not keep:
            out.append(r["id"])
    return list(reversed(out))
