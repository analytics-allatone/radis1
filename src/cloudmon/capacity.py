"""Capacity fits shared by the Trends tab and the CLOUD-CAPACITY-FORECAST rule (database queries + the pure
fits of analytics.py)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select, func

from cloudmon import analytics as AN


async def cpu_peaks(db, days: int = 90, scope: Optional[int] = None, threshold: float = 80.0) -> list[dict]:
    """Per instance: slope of the daily peak CPU (pts/day) and the last peak, for instances whose peak is rising."""
    from models.cloud_metrics_model import CloudMetrics
    n = datetime.now(timezone.utc)
    conds = [CloudMetrics.metric == "cpu_percent", CloudMetrics.ts >= n - timedelta(days=days)]
    if scope:
        conds.append(CloudMetrics.account_id == scope)
    rows = (await db.execute(select(CloudMetrics.resource_id, func.max(CloudMetrics.resource_name), func.date_trunc("day", CloudMetrics.ts).label("d"), func.max(CloudMetrics.value))
                             .where(*conds).group_by(CloudMetrics.resource_id, "d").order_by(CloudMetrics.resource_id, "d"))).all()
    per: dict = {}
    for rid, nm, d, v in rows:
        per.setdefault(rid, {"name": nm or rid, "pts": []})["pts"].append(float(v))
    out = []
    for rid, x in per.items():
        if len(x["pts"]) >= 7:
            fit = AN.linear_fit(list(range(len(x["pts"]))), x["pts"])
            if fit and fit[0] > 0:
                out.append({"resource_id": rid, "name": x["name"], "slope_per_day": fit[0], "last": x["pts"][-1], "threshold": threshold, "r2": fit[2]})
    out.sort(key=lambda p: -p["slope_per_day"])
    return out


async def storage_growth(db, days: int = 90, scope: Optional[int] = None, quota_tb: float = 0.0) -> Optional[dict]:
    """Sum of bucket sizes per day → {bytes, per_day, quota_bytes}; None with fewer than 3 days."""
    from models.cloud_metrics_model import CloudMetrics
    n = datetime.now(timezone.utc)
    conds = [CloudMetrics.metric == "bucket_size_bytes", CloudMetrics.ts >= n - timedelta(days=days)]
    if scope:
        conds.append(CloudMetrics.account_id == scope)
    rows = (await db.execute(select(func.date_trunc("day", CloudMetrics.ts).label("d"), func.sum(CloudMetrics.value)).where(*conds).group_by("d").order_by("d"))).all()
    if len(rows) < 3:
        return None
    fit = AN.linear_fit(list(range(len(rows))), [float(v) for _, v in rows])
    return {"bytes": float(rows[-1][1]), "per_day": fit[0] if fit else None, "quota_bytes": quota_tb * 1024 ** 4 if quota_tb else None, "name": "object storage"}


async def db_storage_forecasts(db, days: int = 60, scope: Optional[int] = None) -> list[dict]:
    """Per managed database: storage % slope per day and the date 100% is reached (CLOUD-DB-STORAGE free-space forecast)."""
    from models.cloud_metrics_model import CloudMetrics
    n = datetime.now(timezone.utc)
    conds = [CloudMetrics.metric == "db_storage_percent", CloudMetrics.ts >= n - timedelta(days=days)]
    if scope:
        conds.append(CloudMetrics.account_id == scope)
    rows = (await db.execute(select(CloudMetrics.resource_id, func.max(CloudMetrics.resource_name), func.date_trunc("day", CloudMetrics.ts).label("d"), func.avg(CloudMetrics.value))
                             .where(*conds).group_by(CloudMetrics.resource_id, "d").order_by(CloudMetrics.resource_id, "d"))).all()
    per: dict = {}
    for rid, nm, d, v in rows:
        per.setdefault(rid, {"name": nm or rid, "pts": []})["pts"].append(float(v))
    out = []
    for rid, x in per.items():
        if len(x["pts"]) >= 5:
            fit = AN.linear_fit(list(range(len(x["pts"]))), x["pts"])
            if fit and fit[0] > 0:
                d = AN.cross_date(n, fit[0], x["pts"][-1], 100.0)
                out.append({"resource_id": rid, "name": x["name"], "slope_per_day": fit[0], "last": x["pts"][-1], "full_date": d.isoformat() if d else None,
                            "days_to_full": (d - n.date()).days if d else None})
    return out
