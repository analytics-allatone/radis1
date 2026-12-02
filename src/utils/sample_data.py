"""
utils/sample_data.py — find and remove rows created by the demo seeders of earlier versions.

Before v8.6 the demo seeders (compliance/seed*.py) ran by default, so production databases
upgraded from those versions still carry SAMPLE firewalls, network devices, two demo agents
with component history, compliance assets/deviations/schedules and demo WAF sites.

Every category matches only the exact identifiers the seeders wrote (names, keys, IPs
together with their "SAMPLE"/"demo-" markers), never a pattern that could catch real data.
Nothing is removed without an explicit request, and the demo WAF sites are only reported:
customers often adopt them (add rules, point them at real origins), so they are removed
from WAF → Sites by a person, not here.
"""
from __future__ import annotations

from sqlalchemy import and_, delete, func, or_, select

from db.base import Base

DEMO_AGENTS = {"app-server-01": ("app-server-01", "10.20.0.11"), "win-branch-07": ("WIN-BRANCH-07", "192.168.40.23")}
DEMO_WAF_ORIGINS = {"netbanking.guardlynx.in": "10.20.0.21", "otp.guardlynx.in": "10.20.0.24",
                    "partners.guardlynx.in": "10.20.0.31"}


def _tables():
    return Base.metadata.tables


async def _syslog(db, apply: bool) -> dict:
    from models.syslog_model import FirewallEvents, SyslogSources
    marked = or_(SyslogSources.name.like("SAMPLE %"), SyslogSources.notes.like("SAMPLE%"))
    rows = (await db.execute(select(SyslogSources.id, SyslogSources.name, SyslogSources.ip).where(marked))).all()
    ips = [r.ip for r in rows]
    n_ev = (await db.execute(select(func.count()).select_from(FirewallEvents)
                             .where(FirewallEvents.source_ip.in_(ips)))).scalar() if ips else 0
    if apply and rows:
        await db.execute(delete(FirewallEvents).where(FirewallEvents.source_ip.in_(ips)))
        await db.execute(delete(SyslogSources).where(SyslogSources.id.in_([r.id for r in rows])))
    return {"key": "syslog", "label": "Sample firewalls (Firewall Logs)", "selected": True,
            "count": len(rows) + (n_ev or 0),
            "detail": [f"{r.name} ({r.ip})" for r in rows] + ([f"{n_ev} firewall event(s) from them"] if n_ev else [])}


async def _netmon(db, apply: bool) -> dict:
    from models.netmon_model import DeviceConfigs, DeviceMetrics, NetworkDevices
    rows = (await db.execute(select(NetworkDevices.id, NetworkDevices.name, NetworkDevices.host)
                             .where(NetworkDevices.name.like("SAMPLE %")))).all()
    ids = [r.id for r in rows]
    if apply and ids:
        await db.execute(delete(DeviceMetrics).where(DeviceMetrics.device_id.in_(ids)))
        await db.execute(delete(DeviceConfigs).where(DeviceConfigs.device_id.in_(ids)))
        await db.execute(delete(NetworkDevices).where(NetworkDevices.id.in_(ids)))
    return {"key": "netmon", "label": "Sample network devices", "selected": True, "count": len(rows),
            "detail": [f"{r.name} ({r.host})" for r in rows]}


async def _agents(db, apply: bool) -> dict:
    """The two demo agents, only when name, host name AND IP all match what the seeder wrote."""
    from models.agent_model import Agents
    conds = [and_(Agents.agent_name == n, Agents.host_name == h, Agents.main_ip == ip)
             for n, (h, ip) in DEMO_AGENTS.items()]
    names = [r[0] for r in (await db.execute(select(Agents.agent_name).where(or_(*conds)))).all()]
    detail, total = [], 0
    if names:
        for t in _tables().values():
            if "agent_name" not in t.c or t.name == "agents":
                continue
            n = (await db.execute(select(func.count()).select_from(t).where(t.c.agent_name.in_(names)))).scalar() or 0
            if n:
                detail.append(f"{t.name}: {n} row(s)")
                total += n
                if apply:
                    await db.execute(delete(t).where(t.c.agent_name.in_(names)))
        if apply:
            await db.execute(delete(Agents).where(Agents.agent_name.in_(names)))
    return {"key": "agents", "label": "Sample agents and their components/history", "selected": True,
            "count": len(names) + total, "detail": ([f"agents: {', '.join(names)}"] if names else []) + detail}


async def _compliance(db, apply: bool) -> dict:
    from models.compliance_model import Assets, ComplianceDeviations, PatchStatus, ScheduledReports
    assets = (await db.execute(select(Assets.id, Assets.asset_key).where(
        Assets.asset_key.like("demo-%"), Assets.display_name.like("SAMPLE %")))).all()
    aids = [a.id for a in assets]
    patches = (await db.execute(select(func.count()).select_from(PatchStatus)
                                .where(PatchStatus.asset_id.in_(aids)))).scalar() if aids else 0
    devs = (await db.execute(select(ComplianceDeviations.id).where(
        ComplianceDeviations.detail.like("SAMPLE:%")))).scalars().all()
    scheds = (await db.execute(select(ScheduledReports.id, ScheduledReports.name, ScheduledReports.recipients))).all()
    sched_ids = [s.id for s in scheds if any(str(r).endswith("@sample-bank.in") for r in (s.recipients or []))]
    if apply:
        if aids:
            await db.execute(delete(PatchStatus).where(PatchStatus.asset_id.in_(aids)))
            await db.execute(delete(Assets).where(Assets.id.in_(aids)))
        if devs:
            await db.execute(delete(ComplianceDeviations).where(ComplianceDeviations.id.in_(devs)))
        if sched_ids:
            await db.execute(delete(ScheduledReports).where(ScheduledReports.id.in_(sched_ids)))
    detail = []
    if assets:
        detail.append(f"{len(assets)} sample asset(s) ({', '.join(a.asset_key for a in assets[:6])}{'…' if len(assets) > 6 else ''})")
    if patches:
        detail.append(f"{patches} patch-status row(s) of those assets")
    if devs:
        detail.append(f"{len(devs)} sample deviation(s)")
    if sched_ids:
        detail.append(f"{len(sched_ids)} sample scheduled report(s) addressed to @sample-bank.in")
    return {"key": "compliance", "label": "Sample compliance assets, deviations and schedules", "selected": True,
            "count": len(assets) + (patches or 0) + len(devs) + len(sched_ids), "detail": detail}


async def _waf(db, apply: bool) -> dict:
    """Report only — see module docstring."""
    from models.waf_model import WafSites
    rows = (await db.execute(select(WafSites.id, WafSites.hostname, WafSites.upstream))).all()
    demo = [r for r in rows if r.hostname in DEMO_WAF_ORIGINS
            and (r.upstream or "").split(":")[0] == DEMO_WAF_ORIGINS[r.hostname]]
    return {"key": "waf", "label": "Demo WAF sites (not removed here)", "selected": False, "report_only": True,
            "count": len(demo),
            "detail": [f"{r.hostname} → {r.upstream} (sample origin — point it at your real server or delete it "
                       f"in WAF → Sites)" for r in demo]}


FINDERS = {"syslog": _syslog, "netmon": _netmon, "agents": _agents, "compliance": _compliance, "waf": _waf}


async def scan(db) -> list[dict]:
    return [await f(db, False) for f in FINDERS.values()]


async def purge(db, keys: list[str]) -> list[dict]:
    done = []
    for k in keys:
        f = FINDERS.get(k)
        if f is None or k == "waf":
            continue
        done.append(await f(db, True))
    await db.commit()
    return done
