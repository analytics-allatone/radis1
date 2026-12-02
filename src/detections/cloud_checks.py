"""Cloud monitoring rules (v9.2), evaluated by detections.engine.sweep() over what cloudmon/collector.py stored.
Alerts carry agent_name "cloud:<account name>" and the resource / event as entity, so the SOC feed, notifications
and the Cloud monitoring page all see them; one alert per entity and window (raise_alert's de-duplication).

    CLOUD-RESOURCE-DOWN       an instance went from running to stopped / terminated with no audit event explaining it
    CLOUD-CPU-HIGH            average CPU over `minutes` ≥ `percent` (instances, managed databases)
    CLOUD-DISK-FULL           managed database storage ≥ `percent` or free space < `free_gb`
    CLOUD-SECURITY-GROUP-OPEN RADIS finding: 0.0.0.0/0 on a sensitive port (security group / list / NSG / firewall)
    CLOUD-AUDIT-SENSITIVE     IAM / key / policy / user changes, instance termination, security-rule and bucket-policy changes
    CLOUD-COST-SPIKE          yesterday's daily cost per account × service vs the 7-day average: Δ% ≥ pct and Δ ≥ amount
                              (overrides per account / service / tag in params.overrides, edited on the Cost tab)
    CLOUD-SYNC-FAILED         an account's sync has failed for `minutes`
    CLOUD-DB-REPLICA-LAG      replica / Data Guard / geo-replica lag ≥ `seconds`
    CLOUD-DB-STORAGE          storage ≥ `percent` or the free-space forecast reaches 100% in < `days`
    CLOUD-DB-CONNECTIONS      connections ≥ `percent` of the limit
    CLOUD-DB-BACKUP-MISSED    last successful backup older than `hours`
    CLOUD-DB-FAILOVER         failover / role change / maintenance restart event on a managed database
    CLOUD-LB-UNHEALTHY        unhealthy backends ≥ `backends` or 5xx rate ≥ `error_pct`
    CLOUD-QUEUE-BACKLOG       depth ≥ `depth`, oldest message ≥ `oldest_seconds` or dead-letter messages > 0
    CLOUD-FUNCTION-ERRORS     serverless error rate ≥ `error_pct`, throttles ≥ `throttles` or p95 duration ≥ `duration_ms`
    CLOUD-K8S-PODS            pods crash-looping / pending ≥ `pods` or nodes not ready
    CLOUD-FLOW-UNEXPECTED     first-ever egress destination for a resource (flow logs), enriched with the threat database verdict
    CLOUD-CAPACITY-FORECAST   a projected limit (CPU 80%, storage quota, DB storage 100%) is < `days` away
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone, date
from typing import Optional

from sqlalchemy import select, func, or_

CLOUD_RULES = [
    {"rule_id": "CLOUD-RESOURCE-DOWN", "name": "Cloud instance stopped unexpectedly", "category": "cloud", "severity": 4, "technique": "T1489",
     "description": "A compute instance changed from running to stopped / terminated and no audit event (stop, terminate, reboot by someone) explains it within the window.",
     "params": {"window_minutes": 60}},
    {"rule_id": "CLOUD-CPU-HIGH", "name": "Cloud CPU high", "category": "cloud", "severity": 3, "technique": "T1496",
     "description": "An instance or managed database averaged at or above the CPU threshold for the given minutes.", "params": {"percent": 80, "minutes": 15, "window_minutes": 60}},
    {"rule_id": "CLOUD-DISK-FULL", "name": "Cloud disk / database storage nearly full", "category": "cloud", "severity": 4, "technique": "T1499",
     "description": "A managed database's storage is above the threshold or its free space is below the minimum.", "params": {"percent": 90, "free_gb": 5, "window_minutes": 240}},
    {"rule_id": "CLOUD-SECURITY-GROUP-OPEN", "name": "Security group open to the internet", "category": "cloud", "severity": 4, "technique": "T1133",
     "description": "A security group / security list / NSG / firewall allows 0.0.0.0/0 on a sensitive port (SSH, RDP, database ports, Redis, MongoDB, SMB …).", "params": {"window_minutes": 1440}},
    {"rule_id": "CLOUD-AUDIT-SENSITIVE", "name": "Sensitive cloud audit event", "category": "cloud", "severity": 3, "technique": "T1098",
     "description": "IAM user / group / policy / key changes, instance termination, security-rule or bucket-policy changes, audit-trail changes in the provider's audit log.",
     "params": {"min_severity": 3, "window_minutes": 60}},
    {"rule_id": "CLOUD-COST-SPIKE", "name": "Cloud cost spike", "category": "cloud", "severity": 3, "technique": None,
     "description": "Yesterday's cost of an account × service grew by more than pct % and amount against its 7-day average. Overrides per account / service / tag on the Cost tab.",
     "params": {"pct": 30, "amount": 0, "overrides": [], "window_minutes": 1440}},
    {"rule_id": "CLOUD-SYNC-FAILED", "name": "Cloud account sync failing", "category": "cloud", "severity": 3, "technique": None,
     "description": "A monitored cloud account has not synced successfully for the given minutes (credentials, permissions, throttling or network).", "params": {"minutes": 30, "window_minutes": 240}},
    {"rule_id": "CLOUD-DB-REPLICA-LAG", "name": "Managed database replica lag", "category": "cloud", "severity": 4, "technique": None,
     "description": "Replica / Data Guard / geo-replica lag of a managed database is at or above the threshold.", "params": {"seconds": 300, "window_minutes": 60}},
    {"rule_id": "CLOUD-DB-STORAGE", "name": "Managed database storage", "category": "cloud", "severity": 3, "technique": None,
     "description": "Storage above the threshold, or the free-space forecast reaches 100% in fewer than the given days.", "params": {"percent": 85, "days": 30, "window_minutes": 240}},
    {"rule_id": "CLOUD-DB-CONNECTIONS", "name": "Managed database connections near the limit", "category": "cloud", "severity": 3, "technique": None,
     "description": "Connections at or above the given percentage of the engine's limit.", "params": {"percent": 80, "window_minutes": 60}},
    {"rule_id": "CLOUD-DB-BACKUP-MISSED", "name": "Managed database backup missed", "category": "cloud", "severity": 3, "technique": None,
     "description": "The last successful automatic backup is older than the schedule allows.", "params": {"hours": 36, "window_minutes": 720}},
    {"rule_id": "CLOUD-DB-FAILOVER", "name": "Managed database failover / role change", "category": "cloud", "severity": 3, "technique": None,
     "description": "A failover, role change, switchover or maintenance restart event for a managed database.", "params": {"window_minutes": 60}},
    {"rule_id": "CLOUD-LB-UNHEALTHY", "name": "Load balancer unhealthy backends / 5xx", "category": "cloud", "severity": 3, "technique": None,
     "description": "Unhealthy backends or a 5xx rate at or above the threshold.", "params": {"backends": 1, "error_pct": 2, "window_minutes": 60}},
    {"rule_id": "CLOUD-QUEUE-BACKLOG", "name": "Queue backlog", "category": "cloud", "severity": 3, "technique": None,
     "description": "Queue depth or oldest message age over the threshold, or dead-letter messages present.", "params": {"depth": 1000, "oldest_seconds": 600, "window_minutes": 60}},
    {"rule_id": "CLOUD-FUNCTION-ERRORS", "name": "Serverless function errors", "category": "cloud", "severity": 3, "technique": None,
     "description": "Error rate, throttles or duration of a serverless function over the threshold.", "params": {"error_pct": 2, "throttles": 1, "duration_ms": 10000, "window_minutes": 60}},
    {"rule_id": "CLOUD-K8S-PODS", "name": "Kubernetes pods crash-looping / nodes not ready", "category": "cloud", "severity": 3, "technique": None,
     "description": "Pods crash-looping or pending at or above the count, or nodes not ready.", "params": {"pods": 1, "window_minutes": 60}},
    {"rule_id": "CLOUD-FLOW-UNEXPECTED", "name": "Unexpected egress (first-ever destination)", "category": "cloud", "severity": 3, "technique": "T1041",
     "description": "A resource sent traffic to a destination it has never talked to (flow logs); the detail carries the threat database verdict of the destination.",
     "params": {"window_minutes": 1440}},
    {"rule_id": "CLOUD-CAPACITY-FORECAST", "name": "Capacity limit projected", "category": "cloud", "severity": 2, "technique": None,
     "description": "A trend fit projects a limit (daily peak CPU 80%, object storage quota, database storage 100%) in fewer than the given days.",
     "params": {"days": 30, "window_minutes": 1440}},
]

FAILOVER_WORDS = ("failover", "switchover", "rolechange", "role change", "promote", "reboot", "restart", "maintenance", "modifydbinstance")
_CACHE: dict = {"capacity_at": 0.0}


def _now():
    return datetime.now(timezone.utc)


async def _latest(db, metrics: list[str], minutes: int) -> dict[str, dict[str, float]]:
    from models.cloud_metrics_model import CloudMetrics
    rows = (await db.execute(select(CloudMetrics.resource_id, CloudMetrics.metric, CloudMetrics.value, CloudMetrics.ts, CloudMetrics.account_id)
                             .where(CloudMetrics.metric.in_(metrics), CloudMetrics.ts >= _now() - timedelta(minutes=minutes))
                             .order_by(CloudMetrics.resource_id, CloudMetrics.metric, CloudMetrics.ts.desc()))).all()
    out: dict = {}
    for rid, m, v, ts, aid in rows:
        d = out.setdefault(rid, {"_account": aid})
        if m not in d:
            d[m] = float(v)
    return out


async def check_cloud(db, rules: dict, raise_alert) -> int:
    """Entry point for the sweep. Never raises for a missing table (returns 0)."""
    from models.cloudmon_model import CloudMonAccounts
    try:
        accts = {a.id: a for a in (await db.execute(select(CloudMonAccounts))).scalars().all()}
    except Exception:  # noqa: BLE001 — table not created yet
        await db.rollback()
        return 0
    if not accts:
        return 0
    names = {aid: f"cloud:{a.name}" for aid, a in accts.items()}
    n = 0
    n += await _resource_down(db, rules, raise_alert, names)
    n += await _cpu_and_services(db, rules, raise_alert, names)
    n += await _findings(db, rules, raise_alert, names)
    n += await _audit(db, rules, raise_alert, names)
    n += await _cost_spike(db, rules, raise_alert, names)
    n += await _sync_failed(db, rules, raise_alert, accts)
    n += await _flows(db, rules, raise_alert, names)
    n += await _capacity(db, rules, raise_alert, names, accts)
    return n


async def _resource_down(db, rules, raise_alert, names) -> int:
    r = rules.get("CLOUD-RESOURCE-DOWN")
    if not (r and r["enabled"]):
        return 0
    from models.cloudmon_model import CloudResources, CloudEvents
    win = int(r["params"].get("window_minutes", 60))
    since = _now() - timedelta(minutes=win)
    rows = (await db.execute(select(CloudResources).where(CloudResources.resource_type == "instance", CloudResources.state_changed_at >= since,
                                                           CloudResources.prev_state.in_(["running", "available", "active"]),
                                                           CloudResources.state.in_(["stopped", "terminated", "stopping", "deallocated", "offline", "shutting-down"])))).scalars().all()
    raised = 0
    for x in rows:
        like = f"%{(x.name or x.resource_id)[-40:]}%"
        ev = (await db.execute(select(CloudEvents).where(CloudEvents.account_id == x.account_id, CloudEvents.timestamp >= x.state_changed_at - timedelta(minutes=win),
                                                         or_(CloudEvents.resource.ilike(like), CloudEvents.resource.ilike(f"%{x.resource_id[-30:]}%")),
                                                         or_(CloudEvents.action.ilike("%stop%"), CloudEvents.action.ilike("%terminat%"), CloudEvents.action.ilike("%delete%"),
                                                             CloudEvents.action.ilike("%reboot%"), CloudEvents.action.ilike("%InstanceAction%"), CloudEvents.action.ilike("%deallocate%"),
                                                             CloudEvents.action.ilike("%shutdown%"), CloudEvents.action.ilike("%poweroff%"))).limit(1))).scalars().first()
        if ev:
            continue
        if await raise_alert(db, "CLOUD-RESOURCE-DOWN", r, names.get(x.account_id, "cloud"), x.name or x.resource_id,
                             f"{x.name or x.resource_id} ({x.provider} {x.region}) went from {x.prev_state} to {x.state} at {x.state_changed_at:%H:%M} with no audit event explaining it",
                             category="cloud", phase="Impact"):
            raised += 1
    return raised


async def _cpu_and_services(db, rules, raise_alert, names) -> int:
    from models.cloudmon_model import CloudResources
    from models.cloud_metrics_model import CloudMetrics
    raised = 0
    cpu = rules.get("CLOUD-CPU-HIGH")
    res = {r.resource_id: r for r in (await db.execute(select(CloudResources).where(CloudResources.gone_at.is_(None)))).scalars().all()}
    if cpu and cpu["enabled"]:
        mins = int(cpu["params"].get("minutes", 15))
        thr = float(cpu["params"].get("percent", 80))
        rows = (await db.execute(select(CloudMetrics.resource_id, CloudMetrics.account_id, func.avg(CloudMetrics.value), func.count())
                                 .where(CloudMetrics.metric.in_(["cpu_percent", "db_cpu_percent"]), CloudMetrics.ts >= _now() - timedelta(minutes=mins))
                                 .group_by(CloudMetrics.resource_id, CloudMetrics.account_id).having(func.avg(CloudMetrics.value) >= thr))).all()
        for rid, aid, avg, cnt in rows:
            x = res.get(rid)
            nm = x.name if x else rid
            if await raise_alert(db, "CLOUD-CPU-HIGH", cpu, names.get(aid, "cloud"), nm, f"{nm}: CPU {float(avg):.0f}% average over the last {mins} min (threshold {thr:.0f}%)",
                                 category="cloud", phase="Impact"):
                raised += 1
    latest = await _latest(db, ["db_storage_percent", "db_free_storage_bytes", "db_replica_lag_s", "db_connections", "db_connections_limit", "db_backup_age_h",
                                "lb_unhealthy_hosts", "lb_requests", "lb_5xx", "queue_depth", "queue_oldest_s", "queue_dlq", "function_invocations", "function_errors",
                                "function_throttles", "function_duration_ms", "k8s_pods_crashloop", "k8s_pods_pending", "k8s_nodes_ready", "k8s_nodes_total"], 60)
    disk, dstor, dconn, dbk, lb, qu, fn, k8 = (rules.get(k) for k in ("CLOUD-DISK-FULL", "CLOUD-DB-STORAGE", "CLOUD-DB-CONNECTIONS", "CLOUD-DB-BACKUP-MISSED",
                                                                      "CLOUD-LB-UNHEALTHY", "CLOUD-QUEUE-BACKLOG", "CLOUD-FUNCTION-ERRORS", "CLOUD-K8S-PODS"))
    lag = rules.get("CLOUD-DB-REPLICA-LAG")
    for rid, m in latest.items():
        x = res.get(rid)
        if not x:
            continue
        who, nm, a = names.get(m["_account"], "cloud"), x.name or rid, x.attributes or {}
        if x.resource_type == "db":
            sp = m.get("db_storage_percent")
            if sp is None and m.get("db_free_storage_bytes") is not None and a.get("allocated_storage_bytes"):
                sp = 100 - m["db_free_storage_bytes"] / a["allocated_storage_bytes"] * 100
            free_gb = m["db_free_storage_bytes"] / 1024 ** 3 if m.get("db_free_storage_bytes") is not None else None
            if disk and disk["enabled"] and ((sp is not None and sp >= float(disk["params"].get("percent", 90))) or (free_gb is not None and free_gb < float(disk["params"].get("free_gb", 5)))):
                if await raise_alert(db, "CLOUD-DISK-FULL", disk, who, nm, f"{nm}: storage {sp:.0f}% used" if sp is not None else f"{nm}: only {free_gb:.1f} GB free", category="cloud", phase="Impact"):
                    raised += 1
            elif dstor and dstor["enabled"] and sp is not None and sp >= float(dstor["params"].get("percent", 85)):
                if await raise_alert(db, "CLOUD-DB-STORAGE", dstor, who, nm, f"{nm}: storage {sp:.0f}% used (threshold {dstor['params'].get('percent', 85)}%)", category="cloud", phase="Impact"):
                    raised += 1
            if lag and lag["enabled"] and m.get("db_replica_lag_s") is not None and m["db_replica_lag_s"] >= float(lag["params"].get("seconds", 300)):
                if await raise_alert(db, "CLOUD-DB-REPLICA-LAG", lag, who, nm, f"{nm}: replica lag {int(m['db_replica_lag_s'])} s (threshold {lag['params'].get('seconds', 300)} s)", category="cloud", phase="Impact"):
                    raised += 1
            lim = m.get("db_connections_limit") or a.get("connections_limit")
            if dconn and dconn["enabled"] and m.get("db_connections") is not None and lim and m["db_connections"] / float(lim) * 100 >= float(dconn["params"].get("percent", 80)):
                if await raise_alert(db, "CLOUD-DB-CONNECTIONS", dconn, who, nm, f"{nm}: {int(m['db_connections'])} of {int(lim)} connections ({m['db_connections'] / float(lim) * 100:.0f}%)", category="cloud", phase="Impact"):
                    raised += 1
            if dbk and dbk["enabled"] and m.get("db_backup_age_h") is not None and m["db_backup_age_h"] > float(dbk["params"].get("hours", 36)):
                if await raise_alert(db, "CLOUD-DB-BACKUP-MISSED", dbk, who, nm, f"{nm}: last successful backup {m['db_backup_age_h']:.0f} h ago (allowed {dbk['params'].get('hours', 36)} h)", category="cloud", phase="Impact"):
                    raised += 1
        elif x.resource_type == "lb" and lb and lb["enabled"]:
            uh = m.get("lb_unhealthy_hosts") or 0
            req, e5 = m.get("lb_requests"), m.get("lb_5xx")
            pct = e5 / req * 100 if req and e5 is not None else None
            if uh >= float(lb["params"].get("backends", 1)) or (pct is not None and pct >= float(lb["params"].get("error_pct", 2))):
                if await raise_alert(db, "CLOUD-LB-UNHEALTHY", lb, who, nm, f"{nm}: {int(uh)} unhealthy backend(s)" + (f", 5xx {pct:.1f}%" if pct is not None else ""), category="cloud", phase="Impact"):
                    raised += 1
        elif x.resource_type == "queue" and qu and qu["enabled"]:
            if (m.get("queue_dlq") or 0) > 0 or (m.get("queue_depth") or 0) >= float(qu["params"].get("depth", 1000)) or (m.get("queue_oldest_s") or 0) >= float(qu["params"].get("oldest_seconds", 600)):
                if await raise_alert(db, "CLOUD-QUEUE-BACKLOG", qu, who, nm, f"{nm}: depth {int(m.get('queue_depth') or 0)}, oldest message {int(m.get('queue_oldest_s') or 0)} s, dead letters {int(m.get('queue_dlq') or 0)}", category="cloud", phase="Impact"):
                    raised += 1
        elif x.resource_type == "function" and fn and fn["enabled"]:
            inv, err = m.get("function_invocations"), m.get("function_errors")
            pct = err / inv * 100 if inv and err is not None else None
            if (pct is not None and pct >= float(fn["params"].get("error_pct", 2))) or (m.get("function_throttles") or 0) >= float(fn["params"].get("throttles", 1)) or (m.get("function_duration_ms") or 0) >= float(fn["params"].get("duration_ms", 10000)):
                if await raise_alert(db, "CLOUD-FUNCTION-ERRORS", fn, who, nm, f"{nm}: errors {pct:.1f}%" if pct is not None else f"{nm}: {int(m.get('function_throttles') or 0)} throttles, duration {int(m.get('function_duration_ms') or 0)} ms", category="cloud", phase="Impact"):
                    raised += 1
        elif x.resource_type == "k8s" and k8 and k8["enabled"]:
            bad = (m.get("k8s_pods_crashloop") or 0) + (m.get("k8s_pods_pending") or 0)
            nodes_bad = m.get("k8s_nodes_ready") is not None and m.get("k8s_nodes_total") and m["k8s_nodes_ready"] < m["k8s_nodes_total"]
            if bad >= float(k8["params"].get("pods", 1)) or nodes_bad:
                if await raise_alert(db, "CLOUD-K8S-PODS", k8, who, nm, f"{nm}: {int(m.get('k8s_pods_crashloop') or 0)} crash-looping, {int(m.get('k8s_pods_pending') or 0)} pending" + (f", {int(m['k8s_nodes_ready'])}/{int(m['k8s_nodes_total'])} nodes ready" if nodes_bad else ""), category="cloud", phase="Impact"):
                    raised += 1
    # DB storage forecast
    if dstor and dstor["enabled"]:
        from cloudmon.capacity import db_storage_forecasts
        for f in await db_storage_forecasts(db):
            if f["days_to_full"] is not None and f["days_to_full"] < int(dstor["params"].get("days", 30)):
                x = res.get(f["resource_id"])
                if x and await raise_alert(db, "CLOUD-DB-STORAGE", dstor, names.get(x.account_id, "cloud"), f["name"], f"{f['name']}: storage {f['last']:.0f}% and growing {f['slope_per_day'] * 30:.1f} pts/month — full around {f['full_date']}", category="cloud", phase="Impact"):
                    raised += 1
    return raised


async def _findings(db, rules, raise_alert, names) -> int:
    r = rules.get("CLOUD-SECURITY-GROUP-OPEN")
    if not (r and r["enabled"]):
        return 0
    from models.cloudmon_model import CloudFindings
    raised = 0
    rows = (await db.execute(select(CloudFindings).where(CloudFindings.status == "active", CloudFindings.source == "GuardLynx", CloudFindings.category.in_(["open-port", "public-bucket", "public-db"]),
                                                          CloudFindings.alerted_at.is_(None)))).scalars().all()
    for f in rows:
        if await raise_alert(db, "CLOUD-SECURITY-GROUP-OPEN", r, names.get(f.account_id, "cloud"), f.resource or f.finding_id, f"{f.title} — {f.resource} ({f.provider} {f.region or ''})", category="cloud", phase="Initial Access"):
            raised += 1
        f.alerted_at = _now()
    return raised


async def _audit(db, rules, raise_alert, names) -> int:
    r = rules.get("CLOUD-AUDIT-SENSITIVE")
    fo = rules.get("CLOUD-DB-FAILOVER")
    if not ((r and r["enabled"]) or (fo and fo["enabled"])):
        return 0
    from models.cloudmon_model import CloudEvents
    win = int((r or fo)["params"].get("window_minutes", 60))
    rows = (await db.execute(select(CloudEvents).where(CloudEvents.timestamp >= _now() - timedelta(minutes=win)).order_by(CloudEvents.timestamp.desc()).limit(2000))).scalars().all()
    raised = 0
    for e in rows:
        act = (e.action or "").lower()
        if fo and fo["enabled"] and (e.category == "database" or "db" in act or "database" in act) and any(w in act for w in FAILOVER_WORDS):
            if await raise_alert(db, "CLOUD-DB-FAILOVER", fo, names.get(e.account_id, "cloud"), e.resource or e.action, f"{e.action} on {e.resource or '?'} by {e.actor or 'provider'} at {e.timestamp:%H:%M}", category="cloud", phase="Impact"):
                raised += 1
            continue
        if r and r["enabled"] and (e.severity or 1) >= int(r["params"].get("min_severity", 3)):
            if await raise_alert(db, "CLOUD-AUDIT-SENSITIVE", r, names.get(e.account_id, "cloud"), f"{e.action}:{e.actor or '?'}",
                                 f"{e.action} by {e.actor or 'unknown'} on {e.resource or e.service or '?'}" + (f" from {e.source_ip}" if e.source_ip else "") + f" ({e.outcome})",
                                 category="cloud", phase="Persistence" if e.category == "iam" else "Defense Evasion" if e.category == "network" else "Impact"):
                raised += 1
    return raised


def threshold_for(params: dict, account: str, service: str, tags: dict) -> tuple[float, float]:
    """(pct, amount) honouring overrides: tag > service > account > default."""
    pct, amt = float(params.get("pct", 30)), float(params.get("amount", 0))
    best = None
    for o in params.get("overrides") or []:
        sc, m = o.get("scope"), str(o.get("match") or "")
        if sc == "account" and m.lower() == (account or "").lower():
            best = best or o
        elif sc == "service" and m.lower() in (service or "").lower():
            best = o if not best or best.get("scope") == "account" else best
        elif sc == "tag" and "=" in m:
            k, v = m.split("=", 1)
            if str((tags or {}).get(k, "")) == v:
                best = o
    if best:
        return float(best.get("pct", pct)), float(best.get("amount", amt))
    return pct, amt


async def _cost_spike(db, rules, raise_alert, names) -> int:
    r = rules.get("CLOUD-COST-SPIKE")
    if not (r and r["enabled"]):
        return 0
    from models.cloudmon_model import CloudCosts
    y = _now().date() - timedelta(days=1)
    rows = (await db.execute(select(CloudCosts.account_id, CloudCosts.service, CloudCosts.day, func.sum(CloudCosts.amount), func.max(CloudCosts.currency))
                             .where(CloudCosts.day >= y - timedelta(days=7), CloudCosts.day <= y).group_by(CloudCosts.account_id, CloudCosts.service, CloudCosts.day))).all()
    per: dict = {}
    cur = {}
    for aid, svc, day, amt, c in rows:
        per.setdefault((aid, svc), {})[day] = float(amt)
        cur[(aid, svc)] = c
    raised = 0
    for (aid, svc), days in per.items():
        if y not in days:
            continue
        hist = [v for d, v in days.items() if d != y]
        if len(hist) < 3:
            continue
        avg = sum(hist) / len(hist)
        delta = days[y] - avg
        pct, amt = threshold_for(r["params"], names.get(aid, "")[6:], svc, {})
        if avg > 0 and delta / avg * 100 >= pct and delta >= amt:
            if await raise_alert(db, "CLOUD-COST-SPIKE", r, names.get(aid, "cloud"), svc, f"{svc}: {days[y]:,.2f} {cur.get((aid, svc)) or ''} on {y} vs 7-day average {avg:,.2f} (+{delta / avg * 100:.0f}%, +{delta:,.2f})",
                                 category="cloud", phase="Impact"):
                raised += 1
    return raised


async def _sync_failed(db, rules, raise_alert, accts) -> int:
    r = rules.get("CLOUD-SYNC-FAILED")
    if not (r and r["enabled"]):
        return 0
    mins = float(r["params"].get("minutes", 30))
    raised = 0
    for a in accts.values():
        if not a.enabled or a.last_sync_ok is not False or not a.last_sync:
            continue
        # failing for `minutes`: the last successful sync (state.last_ok_at, written by the collector) is older than that
        last_ok = None
        t = (a.state or {}).get("last_ok_at")
        if t:
            try:
                last_ok = datetime.fromisoformat(t)
            except ValueError:
                last_ok = None
        ref = last_ok or (a.created_at if a.created_at else a.last_sync)
        if ref and ref.tzinfo is None:
            ref = ref.replace(tzinfo=timezone.utc)
        if ref and _now() - ref >= timedelta(minutes=mins):
            if await raise_alert(db, "CLOUD-SYNC-FAILED", r, f"cloud:{a.name}", a.provider, f"{a.name} ({a.provider}) has not synced successfully for {int((_now() - ref).total_seconds() // 60)} min: {a.last_error}", category="cloud", phase="Impact"):
                raised += 1
    return raised


async def _flows(db, rules, raise_alert, names) -> int:
    r = rules.get("CLOUD-FLOW-UNEXPECTED")
    if not (r and r["enabled"]):
        return 0
    from models.cloudmon_model import CloudFlows, CloudResources
    rows = (await db.execute(select(CloudFlows).where(CloudFlows.unexpected.is_(True), CloudFlows.ts >= _now() - timedelta(minutes=30)).order_by(CloudFlows.bytes.desc()).limit(50))).scalars().all()
    if not rows:
        return 0
    res = {x.resource_id: x for x in (await db.execute(select(CloudResources).where(CloudResources.resource_id.in_([f.src_resource for f in rows if f.src_resource])))).scalars().all()}
    raised = 0
    for f in rows:
        nm = res[f.src_resource].name if f.src_resource in res else f.src_ip
        verdict = ""
        try:
            from threat.store import verdict_for
            v = await verdict_for(db, "ip", f.dst_ip)
            if v.get("verdict") and v["verdict"] not in ("unknown", "clean"):
                verdict = f"; threat database: {v['verdict']}" + (f" (score {v.get('score')})" if v.get("score") is not None else "")
            elif v.get("verdict"):
                verdict = f"; threat database: {v['verdict']}"
        except Exception:  # noqa: BLE001 — threat module optional
            pass
        if await raise_alert(db, "CLOUD-FLOW-UNEXPECTED", r, names.get(f.account_id, "cloud"), f"{nm}→{f.dst_ip}:{f.dst_port}",
                             f"{nm} sent {f.bytes / 1024 ** 2:.1f} MB to {f.dst_ip}:{f.dst_port} — first time ever for this resource{verdict}", category="cloud", phase="Exfiltration"):
            raised += 1
    return raised


async def _capacity(db, rules, raise_alert, names, accts) -> int:
    r = rules.get("CLOUD-CAPACITY-FORECAST")
    if not (r and r["enabled"]):
        return 0
    if time.monotonic() - _CACHE["capacity_at"] < 3600:
        return 0
    _CACHE["capacity_at"] = time.monotonic()
    from cloudmon import analytics as AN
    from cloudmon.capacity import cpu_peaks, storage_growth
    from models.cloudmon_model import CloudResources
    days = int(r["params"].get("days", 30))
    n = _now()
    raised = 0
    res = {x.resource_id: x for x in (await db.execute(select(CloudResources).where(CloudResources.gone_at.is_(None)))).scalars().all()}
    for p in await cpu_peaks(db):
        d = AN.cross_date(n, p["slope_per_day"], p["last"], 80)
        if d and (d - n.date()).days < days:
            x = res.get(p["resource_id"])
            if await raise_alert(db, "CLOUD-CAPACITY-FORECAST", r, names.get(x.account_id, "cloud") if x else "cloud", p["name"],
                                 f"{p['name']}: daily peak CPU ({p['last']:.0f}%) crosses 80% around {d} at +{p['slope_per_day'] * 30:.1f} pts/month", category="cloud", phase="Impact"):
                raised += 1
    for aid, a in accts.items():
        q = float((a.config or {}).get("storage_quota_tb") or 0)
        if not q:
            continue
        st = await storage_growth(db, scope=aid, quota_tb=q)
        if st and st.get("per_day"):
            d = AN.cross_date(n, st["per_day"], st["bytes"], st["quota_bytes"] * 0.9)
            if d and (d - n.date()).days < days:
                if await raise_alert(db, "CLOUD-CAPACITY-FORECAST", r, f"cloud:{a.name}", "object storage",
                                     f"{a.name}: object storage {st['bytes'] / 1024 ** 4:.2f} TB grows {st['per_day'] * 30 / 1024 ** 3:.0f} GB/month — 90% of the {q} TB quota around {d}", category="cloud", phase="Impact"):
                    raised += 1
    return raised
