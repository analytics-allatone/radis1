"""Patch level inventory (v9.1): ingest of the agents' `patch_inventory` events
and the summaries the Patches tab, the agent full view and the evidence
engine read.

Only the latest inventory per agent is kept (patch_inventory) with its item
list (patch_items, replaced on every report). Pending items keep `first_seen`
across reports so an update with no release date (Linux) still ages.
"""
from __future__ import annotations

from datetime import datetime, timezone, timedelta
from typing import Optional

from sqlalchemy import select, delete, func, desc
from sqlalchemy.dialects.postgresql import insert as pg_insert

from db.db import get_async_session
from models.compliance_model import PatchInventory, PatchItems, WindowsBuilds

SEVERITY_ORDER = {"critical": 0, "security": 1, "other": 2, "driver": 3, "definition": 4}


def _ts(v) -> Optional[datetime]:
    if not v:
        return None
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _iso(dt) -> Optional[str]:
    return dt.isoformat() if dt else None


def _int(v) -> Optional[int]:
    try:
        return int(v) if v is not None else None
    except (TypeError, ValueError):
        return None


async def ingest_patch_inventory(meta: dict, records: list[dict]) -> int:
    """Upsert the newest inventory per agent from one ingest batch and replace its items. Never raises."""
    latest: dict[str, dict] = {}
    for r in records:
        agent = r.get("agent_name") or meta.get("agent_name")
        p = r.get("patch")
        if not agent or not isinstance(p, dict):
            continue
        prev = latest.get(agent)
        if prev is None or str(p.get("scanned_at") or "") >= str(prev.get("scanned_at") or ""):
            latest[agent] = p
    if not latest:
        return 0
    now = datetime.now(timezone.utc)
    try:
        async with get_async_session() as db:
            for agent, p in latest.items():
                prev = await db.get(PatchInventory, agent)
                reboot = p.get("reboot_pending")
                reboot_since = None
                if reboot:
                    reboot_since = (prev.reboot_since if prev and prev.reboot_pending and prev.reboot_since else None) or _ts(p.get("scanned_at")) or now
                osr = p.get("os") or {}
                items = [i for i in (p.get("items") or []) if isinstance(i, dict)][:2000]
                # carry first_seen of pending items still pending
                old = {}
                if prev is not None:
                    rows = (await db.execute(select(PatchItems.item_id, PatchItems.title, PatchItems.first_seen)
                                             .where(PatchItems.agent_name == agent, PatchItems.kind == "pending"))).all()
                    old = {(r[0] or "", r[1] or ""): r[2] for r in rows}
                row = {
                    "agent_name": agent, "os_family": p.get("os_family"), "os_name": str(osr.get("name") or "")[:255] or None,
                    "os_version": str(osr.get("version") or "")[:64] or None, "os_build": str(osr.get("build") or "")[:64] or None,
                    "installed_count": _int(p.get("installed_count")), "pending_total": _int(p.get("pending_total")),
                    "pending_security": _int(p.get("pending_security")), "pending_critical": _int(p.get("pending_critical")),
                    "last_install_at": _ts(p.get("last_install_at")), "reboot_pending": reboot if isinstance(reboot, bool) else None,
                    "reboot_since": reboot_since, "kernel_running": str(p.get("kernel_running") or "")[:128] or None,
                    "kernel_installed": str(p.get("kernel_installed") or "")[:128] or None,
                    "scanned_at": _ts(p.get("scanned_at")) or now, "received_at": now,
                    "agent_version": str(p.get("agent_version") or "")[:32] or None,
                    "detail": {"defender": p.get("defender"), "sources": p.get("sources"), "reboot_detail": p.get("reboot_detail"),
                               "failed_installs": p.get("failed_installs"), "services_need_restart": p.get("services_need_restart"),
                               "items_truncated": p.get("items_truncated"), "duration_ms": p.get("duration_ms"),
                               "last_boot": osr.get("last_boot")},
                    "errors": p.get("errors") or {},
                }
                stmt = pg_insert(PatchInventory).values(**row)
                stmt = stmt.on_conflict_do_update(index_elements=["agent_name"], set_={k: getattr(stmt.excluded, k) for k in row if k != "agent_name"})
                await db.execute(stmt)
                await db.execute(delete(PatchItems).where(PatchItems.agent_name == agent))
                out = []
                for i in items:
                    kind = "pending" if i.get("kind") == "pending" else "installed"
                    item_id = str(i.get("id") or "")[:128]
                    title = str(i.get("title") or "")[:300]
                    date = _ts(i.get("date"))
                    first = old.get((item_id, title)) if kind == "pending" else None
                    extra = {k: i.get(k) for k in ("version", "arch", "repo", "advisory", "advisory_severity", "msrc_severity",
                                                   "downloaded", "reboot_required") if i.get(k) is not None}
                    out.append({"agent_name": agent, "kind": kind, "item_id": item_id or None, "title": title or None,
                                "severity": str(i.get("severity") or "other")[:16], "date": date,
                                "first_seen": (first or date or now) if kind == "pending" else None,
                                "source": str(i.get("source") or "")[:80] or None, "extra": extra or None})
                if out:
                    await db.execute(pg_insert(PatchItems), out)
            await db.commit()
        print(f"[patch] stored inventory for {', '.join(latest)}")
        from compliance.evidence import request_evaluation
        request_evaluation()
        return len(latest)
    except Exception as e:                                   # noqa: BLE001
        print(f"[patch] ingest failed: {e}")
        return 0


# ═══════════════════════════════ summaries ═════════════════════════════════════
def compare_build(os_family: Optional[str], os_build: Optional[str], builds: dict[str, WindowsBuilds]) -> dict:
    """Windows build vs the admin-maintained latest-builds table. Never guesses:
    no row for this build → status 'unknown'."""
    if os_family != "windows" or not os_build:
        return {"status": "n/a" if os_family != "windows" else "unknown", "latest": None, "behind_by": None, "label": None}
    major, _, ubr = str(os_build).partition(".")
    b = builds.get(major)
    if b is None or b.latest_ubr is None:
        return {"status": "unknown", "latest": None, "behind_by": None, "label": b.label if b else None,
                "note": "no latest build entered for this Windows version (Patches → Latest builds)"}
    try:
        cur = int(ubr)
    except ValueError:
        return {"status": "unknown", "latest": f"{major}.{b.latest_ubr}", "behind_by": None, "label": b.label, "note": "UBR not reported"}
    latest = f"{major}.{b.latest_ubr}"
    if cur >= b.latest_ubr:
        return {"status": "current", "latest": latest, "behind_by": 0, "label": b.label, "latest_kb": b.latest_kb}
    return {"status": "behind", "latest": latest, "behind_by": b.latest_ubr - cur, "label": b.label, "latest_kb": b.latest_kb,
            "released_at": _iso(b.released_at)}


def inventory_dict(r: PatchInventory, builds: dict | None = None, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    d = {"agent_name": r.agent_name, "os_family": r.os_family, "os_name": r.os_name, "os_version": r.os_version,
         "os_build": r.os_build, "installed_count": r.installed_count, "pending_total": r.pending_total,
         "pending_security": r.pending_security, "pending_critical": r.pending_critical,
         "last_install_at": _iso(r.last_install_at),
         "last_install_age_days": (now - r.last_install_at).days if r.last_install_at else None,
         "reboot_pending": r.reboot_pending, "reboot_since": _iso(r.reboot_since),
         "reboot_days": (now - r.reboot_since).days if r.reboot_pending and r.reboot_since else None,
         "kernel_running": r.kernel_running, "kernel_installed": r.kernel_installed,
         "scanned_at": _iso(r.scanned_at), "received_at": _iso(r.received_at),
         "scan_age_hours": round((now - r.received_at).total_seconds() / 3600, 1) if r.received_at else None,
         "agent_version": r.agent_version, "detail": r.detail or {}, "errors": r.errors or {}}
    if builds is not None:
        d["build"] = compare_build(r.os_family, r.os_build, builds)
    return d


async def load_builds(db) -> dict[str, WindowsBuilds]:
    return {b.build: b for b in (await db.execute(select(WindowsBuilds))).scalars().all()}


async def fleet(db, overdue_days: int = 30, reboot_days: int = 7) -> dict:
    """Fleet tiles + one row per enrolled agent (agents without an inventory included, inventory = null)."""
    from models.agent_model import Agents
    now = datetime.now(timezone.utc)
    agents = [a for a in (await db.execute(select(Agents).order_by(Agents.agent_name))).scalars().all()
              if a.deactivated_at is None and (a.status or "") not in ("removed", "uninstalled")]
    inv = {r.agent_name: r for r in (await db.execute(select(PatchInventory))).scalars().all()}
    builds = await load_builds(db)
    cutoff = now - timedelta(days=overdue_days)
    overdue_rows = (await db.execute(
        select(PatchItems.agent_name, func.count())
        .where(PatchItems.kind == "pending", PatchItems.severity.in_(("security", "critical")),
               func.coalesce(PatchItems.date, PatchItems.first_seen) <= cutoff)
        .group_by(PatchItems.agent_name))).all()
    overdue = {a: n for a, n in overdue_rows}
    # v9.16: once a patch policy is saved, "overdue" is judged by its SLA (critical / important / actively exploited,
    # exceptions left out) - the same count the PATCH-OVERDUE alert and the Policy tab use
    from models.patch_policy_model import PatchPolicy
    from patching import policy as PP
    sla = None
    if await db.get(PatchPolicy, 1) is not None:
        st = await PP.sla_status(db, now)
        overdue = {a["agent_name"]: len(a["overdue"]) for a in st["agents"]}
        sla = {"critical_days": st["policy"]["sla_critical_days"], "important_days": st["policy"]["sla_important_days"], **st["totals"]}
    rows = []
    for a in agents:
        r = inv.get(a.agent_name)
        d = {"agent_name": a.agent_name, "host_name": a.host_name, "agent_os": a.os, "status": a.status,
             "inventory": inventory_dict(r, builds, now) if r else None,
             "overdue_security": overdue.get(a.agent_name, 0) if r else None}
        rows.append(d)
    with_inv = [x for x in rows if x["inventory"]]
    tiles = {
        "agents": len(agents), "with_inventory": len(with_inv),
        "without_inventory": [x["agent_name"] for x in rows if not x["inventory"]],
        "pending_security_agents": sum(1 for x in with_inv if (x["inventory"]["pending_security"] or 0) > 0),
        "pending_security_total": sum(x["inventory"]["pending_security"] or 0 for x in with_inv),
        "overdue_agents": sum(1 for x in with_inv if (x["overdue_security"] or 0) > 0),
        "overdue_days": overdue_days,
        "sla": sla,
        "reboot_pending_agents": sum(1 for x in with_inv if x["inventory"]["reboot_pending"]),
        "reboot_overdue_agents": sum(1 for x in with_inv if x["inventory"]["reboot_pending"] and (x["inventory"]["reboot_days"] or 0) >= reboot_days),
        "reboot_days": reboot_days,
        "unknown_pending_agents": sum(1 for x in with_inv if x["inventory"]["pending_total"] is None),
        "behind_build_agents": sum(1 for x in with_inv if x["inventory"]["build"]["status"] == "behind"),
        "last_scan_at": max((x["inventory"]["received_at"] for x in with_inv), default=None),
        "oldest_scan_at": min((x["inventory"]["received_at"] for x in with_inv), default=None),
        "by_os": {},
    }
    for x in with_inv:
        fam = x["inventory"]["os_family"] or "unknown"
        t = tiles["by_os"].setdefault(fam, {"agents": 0, "pending_security": 0, "reboot_pending": 0})
        t["agents"] += 1
        t["pending_security"] += x["inventory"]["pending_security"] or 0
        t["reboot_pending"] += 1 if x["inventory"]["reboot_pending"] else 0
    return {"summary": tiles, "agents": rows, "generated_at": now.isoformat()}


async def agent_detail(db, agent_name: str, kind: Optional[str] = None, severity: Optional[str] = None,
                       q: Optional[str] = None, limit: int = 2000) -> Optional[dict]:
    r = await db.get(PatchInventory, agent_name)
    if r is None:
        return None
    builds = await load_builds(db)
    stmt = select(PatchItems).where(PatchItems.agent_name == agent_name)
    if kind in ("installed", "pending"):
        stmt = stmt.where(PatchItems.kind == kind)
    if severity:
        stmt = stmt.where(PatchItems.severity == severity)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(func.coalesce(PatchItems.item_id, "").ilike(like) | func.coalesce(PatchItems.title, "").ilike(like))
    items = (await db.execute(stmt.order_by(PatchItems.kind.desc(), PatchItems.severity, desc(PatchItems.date)).limit(limit))).scalars().all()
    now = datetime.now(timezone.utc)
    counts = {"installed": 0, "pending": 0}
    for n, k in (await db.execute(select(func.count(), PatchItems.kind).where(PatchItems.agent_name == agent_name).group_by(PatchItems.kind))).all():
        counts[k] = n
    return {**inventory_dict(r, builds, now), "counts": counts,
            "items": [{"id": i.id, "kind": i.kind, "item_id": i.item_id, "title": i.title, "severity": i.severity,
                       "date": _iso(i.date), "first_seen": _iso(i.first_seen),
                       "age_days": ((now - (i.date or i.first_seen)).days if (i.date or i.first_seen) else None),
                       "source": i.source, **(i.extra or {})} for i in items]}


def items_csv(detail: dict) -> str:
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["agent", "kind", "id", "title", "severity", "date", "first_seen", "age_days", "source", "version", "advisory", "msrc_severity"])
    for i in detail.get("items") or []:
        w.writerow([detail["agent_name"], i["kind"], i.get("item_id") or "", i.get("title") or "", i.get("severity") or "",
                    i.get("date") or "", i.get("first_seen") or "", i.get("age_days") if i.get("age_days") is not None else "",
                    i.get("source") or "", i.get("version") or "", i.get("advisory") or "", i.get("msrc_severity") or ""])
    return buf.getvalue()
