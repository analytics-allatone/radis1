"""What the Identity page, the drill-downs and the report read (v9.1.1). Every time window is
[to - hours, to] where `to` is the shared clock (`?at=` in the console URL) or now.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select, func, desc, or_, and_, cast, String

from models.agent_model import Agents
from models.event_model import AuthEvents
from models.identity_model import (AdEvents, AdInventory, AdObjectsSnapshot, PamEvents, PamInventory,
                                   EntraConnectors, EntraSignins, EntraAudit, EntraInventory)
from models.security_alert_model import SecurityAlerts

FAIL = ("fail", "failure", "failed", "denied", "invalid", "error")
OK = ("success", "succeeded", "ok", "accepted")
PRIV_ORDER = ["Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Backup Operators",
              "Server Operators", "Print Operators", "DnsAdmins", "Group Policy Creator Owners", "Key Admins", "Enterprise Key Admins"]


def window(hours: int, at: Optional[str]) -> tuple[datetime, datetime]:
    to = parse_at(at) or datetime.now(timezone.utc)
    return to - timedelta(hours=max(1, min(int(hours or 24), 24 * 90))), to


def parse_at(at: Optional[str]) -> Optional[datetime]:
    if not at:
        return None
    s = str(at).strip()
    if re.search(r" \d{2}:\d{2}$", s):                              # an unencoded "+05:30" offset arrives as a space
        s = s[:-6] + "+" + s[-5:]
    try:
        if re.fullmatch(r"\d{10,13}", s):
            n = int(s)
            return datetime.fromtimestamp(n / 1000 if n > 10**11 else n, tz=timezone.utc)
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def iso(v) -> Optional[str]:
    return v.isoformat() if isinstance(v, datetime) else v


def sam(name: Optional[str]) -> str:
    """'CORP\\r.sharma', 'r.sharma@corp.example.com', 'CN=r.sharma,OU=…' → 'r.sharma' (lower-case)."""
    n = (name or "").strip()
    if n.lower().startswith("cn="):
        n = n[3:].split(",")[0]
    if "\\" in n:
        n = n.split("\\")[-1]
    if "@" in n:
        n = n.split("@")[0]
    return n.lower()


def alert_out(a: SecurityAlerts) -> dict:
    return {"id": a.id, "rule_id": a.rule_id, "severity": a.severity, "agent_name": a.agent_name, "entity": a.entity, "event_count": a.event_count,
            "first_seen": iso(a.first_seen), "last_seen": iso(a.last_seen), "detail": a.detail, "technique": a.technique, "phase": a.phase, "status": a.status}


async def alerts(db, prefix: str, since: datetime, to: datetime, agents: Optional[set] = None, limit: int = 50) -> list[dict]:
    q = select(SecurityAlerts).where(SecurityAlerts.rule_id.like(f"{prefix}%"), SecurityAlerts.last_seen >= since, SecurityAlerts.first_seen <= to)
    if agents:
        q = q.where(SecurityAlerts.agent_name.in_(list(agents)))
    rows = (await db.execute(q.order_by(desc(SecurityAlerts.last_seen)).limit(limit))).scalars().all()
    return [alert_out(a) for a in rows]


# ── summary / domains ───────────────────────────────────────────────────────
async def summary(db) -> dict:
    """Domains (from ad_inventory), the agents that feed them, Linux hosts with PAM data and the Entra connectors."""
    out: dict = {"domains": [], "pam_hosts": 0, "entra": []}
    rows = (await db.execute(select(AdInventory.domain, AdInventory.agent_name, func.max(AdInventory.taken_at), func.max(AdInventory.role))
                             .group_by(AdInventory.domain, AdInventory.agent_name))).all()
    doms: dict[str, dict] = {}
    for domain, agent, taken, role in rows:
        d = doms.setdefault(domain or "(unknown)", {"domain": domain or "(unknown)", "agents": [], "last_inventory": None})
        d["agents"].append({"agent_name": agent, "role": role, "last_inventory": iso(taken)})
        if d["last_inventory"] is None or iso(taken) > d["last_inventory"]:
            d["last_inventory"] = iso(taken)
    ev_rows = (await db.execute(select(AdEvents.domain, AdEvents.agent_name, func.max(AdEvents.timestamp))
                                .where(AdEvents.timestamp >= datetime.now(timezone.utc) - timedelta(days=7))
                                .group_by(AdEvents.domain, AdEvents.agent_name))).all()
    for domain, agent, last in ev_rows:
        d = doms.setdefault(domain or "(unknown)", {"domain": domain or "(unknown)", "agents": [], "last_inventory": None})
        a = next((x for x in d["agents"] if x["agent_name"] == agent), None)
        if a is None:
            d["agents"].append({"agent_name": agent, "role": "dc", "last_inventory": None, "last_event": iso(last)})
        else:
            a["last_event"] = iso(last)
    out["domains"] = sorted(doms.values(), key=lambda d: d["domain"])
    out["pam_hosts"] = (await db.execute(select(func.count(func.distinct(PamInventory.agent_name))))).scalar() or 0
    out["pam_hosts_events_24h"] = (await db.execute(select(func.count(func.distinct(PamEvents.agent_name)))
                                                    .where(PamEvents.timestamp >= datetime.now(timezone.utc) - timedelta(hours=24)))).scalar() or 0
    from identity.entra import row_out, counts as entra_counts
    cnt = await entra_counts(db)
    out["entra"] = [row_out(r, cnt.get(r.id)) for r in (await db.execute(select(EntraConnectors).order_by(EntraConnectors.id))).scalars().all()]
    out["windows_agents"] = (await db.execute(select(func.count()).select_from(Agents).where(func.lower(Agents.os).like("%windows%")))).scalar() or 0
    out["linux_agents"] = (await db.execute(select(func.count()).select_from(Agents).where(func.lower(Agents.os).like("%linux%")))).scalar() or 0
    return out


async def latest_inventory(db, domain: Optional[str]) -> Optional[AdInventory]:
    q = select(AdInventory).order_by(desc(AdInventory.taken_at)).limit(1)
    if domain:
        q = q.where(AdInventory.domain == domain.lower())
    return (await db.execute(q)).scalars().first()


async def inventory_objects(db, inv_id: int, kind: Optional[str] = None) -> list[dict]:
    q = select(AdObjectsSnapshot).where(AdObjectsSnapshot.inventory_id == inv_id)
    if kind:
        q = q.where(AdObjectsSnapshot.kind == kind)
    rows = (await db.execute(q.order_by(AdObjectsSnapshot.kind, AdObjectsSnapshot.name))).scalars().all()
    return [{"id": o.id, "kind": o.kind, "name": o.name, "sid": o.sid, "guid": o.guid, "attributes": o.attributes or {}, "findings": o.findings or []} for o in rows]


def _agent_by_host(agents: list[Agents]) -> dict[str, Agents]:
    out = {}
    for a in agents:
        for k in (a.host_name, a.agent_name):
            if k:
                out[k.lower()] = a
                out[k.lower().split(".")[0]] = a
    return out


# ── AD overview ─────────────────────────────────────────────────────────────
async def ad_overview(db, domain: Optional[str], hours: int, at: Optional[str]) -> dict:
    since, to = window(hours, at)
    inv = await latest_inventory(db, domain)
    out: dict = {"domain": domain or (inv.domain if inv else None), "window": {"since": iso(since), "to": iso(to), "hours": hours},
                 "inventory": None, "kpis": {}, "dcs": [], "privileged_groups": [], "alerts": [], "logons": [], "risky": {}}
    agents_of_domain: set[str] = set()
    if inv:
        dom = inv.domain
        out["domain"] = dom
        agents_of_domain = {a for (a,) in (await db.execute(select(AdInventory.agent_name).where(AdInventory.domain == dom).distinct())).all()}
        agents_of_domain |= {a for (a,) in (await db.execute(select(AdEvents.agent_name).where(AdEvents.domain == dom, AdEvents.timestamp >= to - timedelta(days=7)).distinct())).all()}
        s = inv.summary or {}
        out["inventory"] = {"id": inv.id, "agent_name": inv.agent_name, "role": inv.role, "taken_at": iso(inv.taken_at), "source": inv.source,
                            "summary": s, "diff": inv.diff or {}, "errors": inv.errors or {}, "objects_count": inv.objects_count, "agent_version": inv.agent_version}
        objs = await inventory_objects(db, inv.id)
        groups = [o for o in objs if o["kind"] == "group"]
        gdiff = (inv.diff or {}).get("privileged_groups") or {}
        order = {n.lower(): i for i, n in enumerate(PRIV_ORDER)}
        groups.sort(key=lambda g: order.get((g["name"] or "").lower(), 99))
        out["privileged_groups"] = [{"name": g["name"], "members": g["attributes"].get("member_count", 0),
                                     "member_names": [m.get("name") for m in (g["attributes"].get("members") or [])][:50],
                                     "added": (gdiff.get(g["name"]) or {}).get("added") or [], "removed": (gdiff.get(g["name"]) or {}).get("removed") or []} for g in groups]
        added_total = sum(len(g["added"]) for g in out["privileged_groups"])
        removed_total = sum(len(g["removed"]) for g in out["privileged_groups"])
        # DCs: inventory + agent status + replication + logons/h
        agents = (await db.execute(select(Agents))).scalars().all()
        by_host = _agent_by_host(agents)
        rep = (s.get("replication") or {}).get("partners_detail") or []
        dcs_obj = [o for o in objs if o["kind"] == "dc"]
        names = [d["name"] for d in dcs_obj] or (s.get("dcs") or {}).get("names") or []
        logons = {}
        if names:
            dc_agents = [by_host[n.lower()].agent_name for n in names if n and n.lower() in by_host] + [by_host[n.lower().split(".")[0]].agent_name for n in names if n and n.lower().split(".")[0] in by_host]
            if dc_agents:
                rows = (await db.execute(select(AuthEvents.agent_name, func.count()).where(AuthEvents.agent_name.in_(dc_agents), AuthEvents.timestamp >= since,
                                                                                            AuthEvents.timestamp <= to, or_(*[func.lower(AuthEvents.outcome).like(f"%{o}%") for o in OK]))
                                         .group_by(AuthEvents.agent_name))).all()
                logons = {a: n for a, n in rows}
        for d in dcs_obj or [{"name": n, "attributes": {}} for n in names]:
            name = d["name"] or ""
            short = name.lower().split(".")[0]
            ag = by_host.get(name.lower()) or by_host.get(short)
            fail = [p for p in rep if short and short in (p.get("partner") or "").lower() and (int(p.get("consecutive_failures") or 0) > 0 or p.get("last_result") not in (None, 0, "0"))]
            partner_rows = [p for p in rep if short and short in (p.get("partner") or "").lower()]
            behind = None
            for p in partner_rows:
                ls = p.get("last_success")
                try:
                    dt = datetime.fromisoformat(str(ls).replace("Z", "+00:00")) if ls else None
                    if dt and dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    if dt:
                        mins = int((inv.taken_at - dt).total_seconds() // 60)
                        behind = max(behind or 0, mins)
                except ValueError:
                    pass
            is_self = inv.collected_on and short == str(inv.collected_on).lower().split(".")[0]
            dcd = s.get("dcdiag") or {}
            roles = d["attributes"].get("roles") or []
            fsmo = {m: n for n, m in (s.get("fsmo") or {}).items()}
            out["dcs"].append({"name": name, "ip": d["attributes"].get("ip"), "site": d["attributes"].get("site"), "os": d["attributes"].get("os"),
                               "gc": d["attributes"].get("gc"), "read_only": d["attributes"].get("read_only"),
                               "fsmo": [r.replace("Master", "").replace("Emulator", "").replace("Infrastructure", "Infra").replace("DomainNaming", "Naming") for r in roles]
                               or [k.upper() if k in ("pdc", "rid") else k.title() for k, v in (s.get("fsmo") or {}).items() if v and short in str(v).lower()],
                               "agent": {"agent_name": ag.agent_name, "status": ag.status, "last_seen": iso(ag.last_seen_at)} if ag else None,
                               "replication": {"partners": len(partner_rows), "failing": len(fail), "behind_min": behind,
                                               "state": "fail" if fail else ("lag" if (behind or 0) > 60 else "ok") if partner_rows or is_self else "unknown",
                                               "dcdiag_failed": dcd.get("failed_tests") if is_self else None},
                               "logons": logons.get(ag.agent_name) if ag else None, "collected_here": bool(is_self)})
        healthy = sum(1 for d in out["dcs"] if d["replication"]["state"] == "ok" and (not d["agent"] or d["agent"]["status"] in ("active", "online")))
        u = s.get("users") or {}
        out["kpis"] = {"dcs": len(out["dcs"]) or (s.get("dcs") or {}).get("count") or 0, "dcs_healthy": healthy,
                       "dcs_failing": sum(1 for d in out["dcs"] if d["replication"]["state"] in ("fail", "lag")),
                       "dcs_without_agent": sum(1 for d in out["dcs"] if not d["agent"]),
                       "privileged": s.get("privileged_accounts") or 0, "privileged_added": added_total, "privileged_removed": removed_total,
                       "domain_admins": (s.get("privileged_groups") or {}).get("Domain Admins"), "enterprise_admins": (s.get("privileged_groups") or {}).get("Enterprise Admins"),
                       "users_total": u.get("total"), "computers_total": (s.get("computers") or {}).get("total"), "groups_total": s.get("groups_total"),
                       "replication_failing": (s.get("replication") or {}).get("failing") or 0,
                       "oldest_replication_hours": (s.get("replication") or {}).get("oldest_success_hours")}
        out["risky"] = {"stale": u.get("stale", 0), "pwd_never_expires": u.get("pwd_never_expires", 0), "privileged_stale": u.get("privileged_stale", 0),
                        "admins_old_password": sum(1 for o in objs if o["kind"] == "user" and "privileged" in o["findings"] and "pwd_older_than_year" in o["findings"]),
                        "asrep_roastable": u.get("no_preauth", 0), "kerberoastable": u.get("spn", 0), "reversible": u.get("reversible", 0),
                        "rc4_only": u.get("rc4_only", 0), "unconstrained_delegation": u.get("delegation", 0), "locked": u.get("locked", 0),
                        "pwd_not_required": u.get("pwd_not_required", 0), "computers_old_os": (s.get("computers") or {}).get("old_os", 0),
                        "computers_stale": (s.get("computers") or {}).get("stale", 0)}
        out["risky"]["total"] = len({o["name"] for o in objs if o["kind"] == "user" and set(o["findings"]) & {"stale", "pwd_never_expires", "pwd_older_than_year", "asrep_roastable",
                                                                                                             "kerberoastable", "reversible_encryption", "rc4_only", "pwd_not_required",
                                                                                                             "unconstrained_delegation", "des_only"}})
    # lockouts in the window
    lq = select(func.count(), func.count(func.distinct(AdEvents.target_user))).where(AdEvents.event_id == 4740, AdEvents.timestamp >= since, AdEvents.timestamp <= to)
    tq = select(AdEvents.target_user, func.count()).where(AdEvents.event_id == 4740, AdEvents.timestamp >= since, AdEvents.timestamp <= to)
    if out["domain"]:
        lq = lq.where(or_(AdEvents.domain == out["domain"], AdEvents.agent_name.in_(list(agents_of_domain) or [""])))
        tq = tq.where(or_(AdEvents.domain == out["domain"], AdEvents.agent_name.in_(list(agents_of_domain) or [""])))
    total, users = (await db.execute(lq)).first() or (0, 0)
    top = (await db.execute(tq.group_by(AdEvents.target_user).order_by(desc(func.count())).limit(1))).first()
    out["kpis"].update({"lockouts": total or 0, "lockouts_users": users or 0, "lockouts_top_user": top[0] if top else None, "lockouts_top_count": top[1] if top else 0})
    # events by category in the window
    cq = select(AdEvents.identity_category, AdEvents.outcome, func.count()).where(AdEvents.timestamp >= since, AdEvents.timestamp <= to)
    if agents_of_domain:
        cq = cq.where(AdEvents.agent_name.in_(list(agents_of_domain)))
    out["events_by_category"] = [{"category": c, "outcome": o, "count": n} for c, o, n in (await db.execute(cq.group_by(AdEvents.identity_category, AdEvents.outcome))).all()]
    out["alerts"] = await alerts(db, "AD-", since, to, agents_of_domain or None)
    out["logons"] = await logon_series(db, agents_of_domain, since, to)
    return out


async def logon_series(db, agents: set[str], since: datetime, to: datetime) -> list[dict]:
    """Hourly successful / failed logons on the DCs (auth_events 4624 / 4625 from the DC agents) plus Kerberos failures from ad_events."""
    hours = max(1, int((to - since).total_seconds() // 3600))
    step = timedelta(hours=1) if hours <= 48 else timedelta(hours=6) if hours <= 24 * 14 else timedelta(days=1)
    buckets: dict[datetime, dict] = {}
    t = since.replace(minute=0, second=0, microsecond=0)
    while t <= to:
        buckets[t] = {"t": iso(t), "success": 0, "failure": 0}
        t += step

    def key(ts: datetime) -> datetime:
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        base = since.replace(minute=0, second=0, microsecond=0)
        n = int((ts - base).total_seconds() // step.total_seconds())
        return base + step * max(0, n)
    if agents:
        rows = (await db.execute(select(AuthEvents.timestamp, AuthEvents.outcome).where(AuthEvents.agent_name.in_(list(agents)), AuthEvents.timestamp >= since,
                                                                                         AuthEvents.timestamp <= to, AuthEvents.action.in_(("login", "logon", "logon_success", "logon_failure", "authentication"))
                                                                                         ).limit(200_000))).all()
        if not rows:
            rows = (await db.execute(select(AuthEvents.timestamp, AuthEvents.outcome).where(AuthEvents.agent_name.in_(list(agents)), AuthEvents.timestamp >= since,
                                                                                             AuthEvents.timestamp <= to).limit(200_000))).all()
        for ts, outcome in rows:
            k = key(ts)
            if k in buckets:
                o = (outcome or "").lower()
                bkey = "failure" if any(f in o for f in FAIL) else "success"   # hoisted: Cython can't compile
                buckets[k][bkey] += 1                                          # a generator in a subscript key

        krows = (await db.execute(select(AdEvents.timestamp, AdEvents.outcome).where(AdEvents.agent_name.in_(list(agents)), AdEvents.timestamp >= since, AdEvents.timestamp <= to,
                                                                                      AdEvents.event_id.in_((4768, 4771, 4776))).limit(200_000))).all()
        for ts, outcome in krows:
            k = key(ts)
            if k in buckets:
                buckets[k]["failure" if outcome == "failure" else "success"] += 1
    return list(buckets.values())


async def ad_events(db, domain: Optional[str], hours: int, at: Optional[str], category: Optional[str], user: Optional[str], computer: Optional[str],
                    event_id: Optional[int], q: Optional[str], severity: Optional[str], page: int, page_size: int) -> dict:
    since, to = window(hours, at)
    cond = [AdEvents.timestamp >= since, AdEvents.timestamp <= to]
    if domain:
        cond.append(AdEvents.domain == domain.lower())
    if category:
        cond.append(AdEvents.identity_category == category)
    if user:
        u = f"%{sam(user)}%"
        cond.append(or_(func.lower(AdEvents.target_user).like(u), func.lower(AdEvents.subject_user).like(u)))
    if computer:
        cond.append(func.lower(AdEvents.computer).like(f"%{computer.lower()}%"))
    if event_id:
        cond.append(AdEvents.event_id == int(event_id))
    if severity:
        cond.append(AdEvents.severity == severity)
    if q:
        like = f"%{q.lower()}%"
        cond.append(or_(func.lower(AdEvents.target_user).like(like), func.lower(AdEvents.subject_user).like(like), func.lower(AdEvents.target_group).like(like),
                        func.lower(AdEvents.target_object).like(like), func.lower(AdEvents.source_ip).like(like), func.lower(AdEvents.description).like(like),
                        cast(AdEvents.detail, String).ilike(like)))
    total = (await db.execute(select(func.count()).select_from(AdEvents).where(*cond))).scalar() or 0
    rows = (await db.execute(select(AdEvents).where(*cond).order_by(desc(AdEvents.timestamp)).offset((page - 1) * page_size).limit(page_size))).scalars().all()
    return {"total": total, "page": page, "page_size": page_size, "window": {"since": iso(since), "to": iso(to)},
            "items": [{"id": e.id, "timestamp": iso(e.timestamp), "agent_name": e.agent_name, "event_id": e.event_id, "category": e.identity_category, "action": e.action,
                       "outcome": e.outcome, "severity": e.severity, "description": e.description, "computer": e.computer, "domain": e.domain,
                       "subject_user": e.subject_user, "target_user": e.target_user, "target_group": e.target_group, "target_object": e.target_object,
                       "source_ip": e.source_ip, "privileged": e.privileged, "detail": e.detail or {}} for e in rows]}


async def ad_objects(db, domain: Optional[str], kind: Optional[str], finding: Optional[str], q: Optional[str], page: int, page_size: int) -> dict:
    inv = await latest_inventory(db, domain)
    if not inv:
        return {"total": 0, "items": [], "inventory": None}
    cond = [AdObjectsSnapshot.inventory_id == inv.id]
    if kind:
        cond.append(AdObjectsSnapshot.kind == kind)
    if finding:
        cond.append(cast(AdObjectsSnapshot.findings, String).like(f'%"{finding}"%'))
    if q:
        cond.append(func.lower(AdObjectsSnapshot.name).like(f"%{q.lower()}%"))
    total = (await db.execute(select(func.count()).select_from(AdObjectsSnapshot).where(*cond))).scalar() or 0
    rows = (await db.execute(select(AdObjectsSnapshot).where(*cond).order_by(AdObjectsSnapshot.kind, AdObjectsSnapshot.name)
                             .offset((page - 1) * page_size).limit(page_size))).scalars().all()
    return {"total": total, "page": page, "page_size": page_size, "inventory": {"id": inv.id, "taken_at": iso(inv.taken_at), "domain": inv.domain},
            "items": [{"id": o.id, "kind": o.kind, "name": o.name, "sid": o.sid, "guid": o.guid, "attributes": o.attributes or {}, "findings": o.findings or []} for o in rows]}


# ── user / computer drill-down ──────────────────────────────────────────────
async def entity(db, name: str, domain: Optional[str], hours: int, at: Optional[str]) -> dict:
    since, to = window(hours, at)
    s = sam(name)
    inv = await latest_inventory(db, domain)
    out: dict = {"name": name, "sam": s, "domain": inv.domain if inv else domain, "object": None, "groups": [], "timeline": [], "alerts": [],
                 "linux": [], "entra": {}, "workstations": [], "window": {"since": iso(since), "to": iso(to)}}
    if inv:
        objs = await inventory_objects(db, inv.id)
        obj = next((o for o in objs if o["kind"] in ("user", "computer") and sam(o["name"]) == s), None)
        if obj is None:
            obj = next((o for o in objs if o["kind"] in ("user", "computer") and sam(o["name"]) == s.rstrip("$")), None)
        out["object"] = obj
        out["groups"] = [g["name"] for g in objs if g["kind"] == "group" and any(sam(m.get("name")) == s for m in (g["attributes"].get("members") or []))]
        out["inventory_at"] = iso(inv.taken_at)
    like = f"%{s}%"
    ad_rows = (await db.execute(select(AdEvents).where(AdEvents.timestamp >= since, AdEvents.timestamp <= to,
                                                       or_(func.lower(AdEvents.target_user).like(like), func.lower(AdEvents.subject_user).like(like)))
                                .order_by(desc(AdEvents.timestamp)).limit(300))).scalars().all()
    for e in ad_rows:
        if sam(e.target_user) != s and sam(e.subject_user) != s:
            continue
        role = "target" if sam(e.target_user) == s else "subject"
        txt = e.description or e.action
        if e.target_group:
            txt = f"{e.action.replace('_', ' ')} {e.target_group}" + (f" by {e.subject_user}" if e.subject_user else "")
        elif e.event_id in (4768, 4769, 4771, 4776):
            txt = f"{e.description} — {(e.detail or {}).get('status_text') or e.outcome}" + (f" from {e.source_ip}" if e.source_ip else "")
        elif e.event_id == 4740:
            txt = f"locked out (from {(e.detail or {}).get('caller_computer') or '?'})"
        out["timeline"].append({"ts": iso(e.timestamp), "source": "ad", "severity": e.severity, "outcome": e.outcome, "where": e.computer or e.agent_name,
                                "text": txt, "role": role, "event_id": e.event_id, "detail": e.detail or {}})
    pam_rows = (await db.execute(select(PamEvents).where(PamEvents.timestamp >= since, PamEvents.timestamp <= to,
                                                         or_(func.lower(PamEvents.target_user) == s, func.lower(PamEvents.subject_user) == s))
                                 .order_by(desc(PamEvents.timestamp)).limit(300))).scalars().all()
    for e in pam_rows:
        d = e.detail or {}
        txt = {"sudo": f"sudo {d.get('command') or ''} as {e.target_user}", "su": f"su to {e.target_user}", "pam_auth": f"{e.action.replace('_', ' ')} via {e.service or '?'}"
               + (f" from {e.source_ip}" if e.source_ip else "")}.get(e.identity_category, f"{e.identity_category} {e.action.replace('_', ' ')}")
        out["timeline"].append({"ts": iso(e.timestamp), "source": "pam", "severity": e.severity, "outcome": e.outcome, "where": e.computer or e.agent_name,
                                "text": txt, "role": "subject" if sam(e.subject_user) == s else "target", "detail": d})
    sig = (await db.execute(select(EntraSignins).where(EntraSignins.ts >= since, EntraSignins.ts <= to, func.lower(EntraSignins.user_principal_name).like(f"{s}@%"))
                            .order_by(desc(EntraSignins.ts)).limit(200))).scalars().all()
    for e in sig:
        risk = ", ".join(e.risk_events or []) or (e.risk_level if e.risk_level not in (None, "none", "hidden") else "")
        out["timeline"].append({"ts": iso(e.ts), "source": "entra", "severity": "high" if risk else ("medium" if e.legacy_auth else "info"), "outcome": "success" if e.success else "failure",
                                "where": e.app, "text": f"{e.app or 'sign-in'} from {e.city or '?'}, {e.country or '?'}" + (f" — {risk}" if risk else "") + (" — legacy auth" if e.legacy_auth else "")
                                + ("" if e.success else f" — failed: {e.failure_reason or e.status_code}"), "detail": {"ip": e.ip, "client_app": e.client_app, "risk_state": e.risk_state}})
    out["timeline"].sort(key=lambda x: x["ts"] or "", reverse=True)
    out["timeline"] = out["timeline"][:400]
    # workstations from the DC auth events (4624 username + source)
    ws = (await db.execute(select(AuthEvents.auth_source_ip, AuthEvents.user_terminal, func.count()).where(AuthEvents.timestamp >= to - timedelta(days=30), AuthEvents.timestamp <= to,
                                                                                                           func.lower(AuthEvents.username).like(like))
                           .group_by(AuthEvents.auth_source_ip, AuthEvents.user_terminal).order_by(desc(func.count())).limit(10))).all()
    out["workstations"] = [{"source": ip, "terminal": t, "count": n} for ip, t, n in ws if ip or t]
    # Linux access: PAM inventories where the user has an account / sudo / keys
    invs = (await db.execute(select(PamInventory).order_by(PamInventory.agent_name, desc(PamInventory.taken_at)))).scalars().all()
    seen = set()
    for pi in invs:
        if pi.agent_name in seen:
            continue
        seen.add(pi.agent_name)
        acct = next((a for a in ((pi.facts or {}).get("accounts") or []) if (a.get("name") or "").lower() == s), None)
        sud = (pi.sudoers or {})
        has_sudo = any((g.get("who") or "").lower() in (s, f"%{s}") for g in sud.get("grants") or []) or any(s in [m.lower() for m in v] for v in (sud.get("groups") or {}).values())
        keys = ((pi.ssh_keys or {}).get("users") or {}).get(s) or {}
        if acct or has_sudo or keys:
            out["linux"].append({"agent_name": pi.agent_name, "host": pi.host or pi.agent_name, "account": bool(acct), "sudo": has_sudo, "ssh_keys": len(keys.get("keys") or []),
                                 "shell": (acct or {}).get("shell"), "locked": (acct or {}).get("locked"), "last_password_change_days": (acct or {}).get("last_password_change_days")})
    # Entra facts
    einv = (await db.execute(select(EntraInventory).order_by(desc(EntraInventory.taken_at)).limit(1))).scalars().first()
    if einv:
        roles = [r.get("name") for r in (einv.roles or []) if any(sam(m.get("upn") or m.get("name")) == s for m in r.get("members") or [])]
        risky = next((u for u in (einv.risky_users or []) if sam(u.get("userPrincipalName")) == s), None)
        mfa = None
        for r in einv.roles or []:
            for m in r.get("members") or []:
                if sam(m.get("upn")) == s and m.get("mfa_registered") is not None:
                    mfa = m.get("mfa_registered")
        out["entra"] = {"roles": roles, "risky": risky, "mfa_registered": mfa, "signins": len(sig),
                        "risk_detections": [d for d in (einv.risk_detections or []) if sam(d.get("userPrincipalName")) == s][:10]}
    al = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.last_seen >= since - timedelta(days=7), func.lower(SecurityAlerts.entity).like(like))
                           .order_by(desc(SecurityAlerts.last_seen)).limit(30))).scalars().all()
    out["alerts"] = [alert_out(a) for a in al]
    return out


# ── PAM ─────────────────────────────────────────────────────────────────────
async def pam_overview(db, agent: Optional[str], hours: int, at: Optional[str]) -> dict:
    since, to = window(hours, at)
    cond = [PamEvents.timestamp >= since, PamEvents.timestamp <= to]
    if agent:
        cond.append(PamEvents.agent_name == agent)
    out: dict = {"window": {"since": iso(since), "to": iso(to), "hours": hours}, "kpis": {}, "facilities": [], "hosts": [], "alerts": [], "users": [], "sources": []}
    # hosts: latest inventory per agent + events in window
    invs = (await db.execute(select(PamInventory).order_by(PamInventory.agent_name, desc(PamInventory.taken_at)))).scalars().all()
    latest: dict[str, PamInventory] = {}
    for pi in invs:
        latest.setdefault(pi.agent_name, pi)
    ev_hosts = {a: (n, last) for a, n, last in (await db.execute(select(PamEvents.agent_name, func.count(), func.max(PamEvents.timestamp)).where(*cond).group_by(PamEvents.agent_name))).all()}
    agents = {a.agent_name: a for a in (await db.execute(select(Agents).where(Agents.agent_name.in_(list(set(latest) | set(ev_hosts)) or [""])))).scalars().all()}
    for name in sorted(set(latest) | set(ev_hosts)):
        pi = latest.get(name)
        ag = agents.get(name)
        s = (pi.summary or {}) if pi else {}
        out["hosts"].append({"agent_name": name, "host": (pi.host if pi else None) or (ag.host_name if ag else None) or name, "os": pi.os if pi else (ag.os if ag else None),
                             "status": ag.status if ag else None, "events": ev_hosts.get(name, (0, None))[0], "last_event": iso(ev_hosts.get(name, (0, None))[1]),
                             "inventory_at": iso(pi.taken_at) if pi else None, "findings": s.get("findings", 0), "by_severity": s.get("by_severity") or {},
                             "locked_out": s.get("locked_out", 0), "nopasswd": s.get("nopasswd", 0), "sudoers": s.get("sudoers", 0), "ssh_keys": s.get("ssh_keys", 0),
                             "uid0_extra": s.get("uid0_extra", 0), "changed": bool((pi.diff or {}).get("changed")) if pi else False,
                             "source": None, "inventory_id": pi.id if pi else None})
    # facilities
    rows = (await db.execute(select(PamEvents.service, PamEvents.identity_category, PamEvents.outcome, func.count(), func.count(func.distinct(PamEvents.agent_name)))
                             .where(*cond).group_by(PamEvents.service, PamEvents.identity_category, PamEvents.outcome))).all()
    fac: dict[str, dict] = {}
    for svc, cat, outcome, n, hosts in rows:
        key = svc or cat
        f = fac.setdefault(key, {"facility": key, "opened": 0, "failed": 0, "hosts": 0, "categories": set()})
        f["failed" if outcome == "failure" else "opened"] += n
        f["hosts"] = max(f["hosts"], hosts)
        f["categories"].add(cat)
    out["facilities"] = sorted([{**f, "categories": sorted(f["categories"])} for f in fac.values()], key=lambda f: -(f["opened"] + f["failed"]))
    # KPIs
    root_logins = (await db.execute(select(func.count()).select_from(PamEvents).where(*cond, PamEvents.identity_category == "pam_auth", PamEvents.action == "login",
                                                                                      PamEvents.outcome == "success", PamEvents.target_user == "root"))).scalar() or 0
    al = await alerts(db, "PAM-", since, to, {agent} if agent else None, limit=100)
    out["alerts"] = al[:50]
    out["kpis"] = {"hosts": len(out["hosts"]), "hosts_reporting": len(ev_hosts), "hosts_inventory": len(latest), "root_logins": root_logins,
                   "root_new_source": sum(1 for a in al if a["rule_id"] == "PAM-ROOT-NEW-SOURCE"),
                   "sudo_rule_changes": sum(1 for a in al if a["rule_id"] == "PAM-SUDOERS-CHANGE"),
                   "sudo_change_detail": next((a["detail"] for a in al if a["rule_id"] == "PAM-SUDOERS-CHANGE"), None),
                   "new_ssh_keys": sum(1 for a in al if a["rule_id"] == "PAM-SSH-KEY-ADDED"),
                   "new_ssh_keys_detail": "; ".join(a["detail"].split(":", 1)[0] + ":" + a["detail"].split(":", 1)[1][:60] for a in al if a["rule_id"] == "PAM-SSH-KEY-ADDED")[:200] or None,
                   "config_changes": sum(1 for a in al if a["rule_id"] == "PAM-CONFIG-CHANGE"),
                   "failures": sum(f["failed"] for f in out["facilities"]), "events": sum(f["opened"] + f["failed"] for f in out["facilities"]),
                   "locked_out": sum(h["locked_out"] for h in out["hosts"]), "nopasswd": sum(h["nopasswd"] for h in out["hosts"])}
    users = (await db.execute(select(PamEvents.target_user, func.count(), func.count(func.distinct(PamEvents.agent_name))).where(*cond, PamEvents.target_user.isnot(None))
                              .group_by(PamEvents.target_user).order_by(desc(func.count())).limit(15))).all()
    fails = {u: n for u, n in (await db.execute(select(PamEvents.target_user, func.count()).where(*cond, PamEvents.outcome == "failure", PamEvents.target_user.isnot(None))
                                                .group_by(PamEvents.target_user))).all()}
    out["users"] = [{"user": u, "events": n, "hosts": h, "failures": fails.get(u, 0)} for u, n, h in users]
    srcs = (await db.execute(select(PamEvents.source_ip, func.count(), func.count(func.distinct(PamEvents.target_user)), func.count(func.distinct(PamEvents.agent_name)))
                             .where(*cond, PamEvents.source_ip.isnot(None)).group_by(PamEvents.source_ip).order_by(desc(func.count())).limit(15))).all()
    sfails = {ip: n for ip, n in (await db.execute(select(PamEvents.source_ip, func.count()).where(*cond, PamEvents.outcome == "failure", PamEvents.source_ip.isnot(None))
                                                   .group_by(PamEvents.source_ip))).all()}
    out["sources"] = [{"source_ip": ip, "events": n, "users": u, "hosts": h, "failures": sfails.get(ip, 0)} for ip, n, u, h in srcs]
    # timeline by facility
    out["timeline"] = await pam_series(db, cond, since, to)
    return out


async def pam_series(db, cond: list, since: datetime, to: datetime) -> list[dict]:
    hours = max(1, int((to - since).total_seconds() // 3600))
    step = timedelta(hours=1) if hours <= 48 else timedelta(hours=6) if hours <= 24 * 14 else timedelta(days=1)
    base = since.replace(minute=0, second=0, microsecond=0)
    buckets: dict[datetime, dict] = {}
    t = base
    while t <= to:
        buckets[t] = {"t": iso(t), "success": 0, "failure": 0}
        t += step
    rows = (await db.execute(select(PamEvents.timestamp, PamEvents.outcome).where(*cond).limit(200_000))).all()
    for ts, outcome in rows:
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        k = base + step * max(0, int((ts - base).total_seconds() // step.total_seconds()))
        if k in buckets:
            buckets[k]["failure" if outcome == "failure" else "success"] += 1
    return list(buckets.values())


async def pam_events(db, agent: Optional[str], hours: int, at: Optional[str], category: Optional[str], service: Optional[str], user: Optional[str],
                     source_ip: Optional[str], outcome: Optional[str], q: Optional[str], page: int, page_size: int) -> dict:
    since, to = window(hours, at)
    cond = [PamEvents.timestamp >= since, PamEvents.timestamp <= to]
    if agent:
        cond.append(PamEvents.agent_name == agent)
    if category:
        cond.append(PamEvents.identity_category == category)
    if service:
        cond.append(PamEvents.service == service)
    if user:
        cond.append(or_(func.lower(PamEvents.target_user) == user.lower(), func.lower(PamEvents.subject_user) == user.lower()))
    if source_ip:
        cond.append(PamEvents.source_ip == source_ip)
    if outcome:
        cond.append(PamEvents.outcome == outcome)
    if q:
        like = f"%{q.lower()}%"
        cond.append(or_(func.lower(PamEvents.target_user).like(like), func.lower(PamEvents.subject_user).like(like), func.lower(PamEvents.target_object).like(like),
                        func.lower(PamEvents.source_ip).like(like), func.lower(PamEvents.computer).like(like), cast(PamEvents.detail, String).ilike(like)))
    total = (await db.execute(select(func.count()).select_from(PamEvents).where(*cond))).scalar() or 0
    rows = (await db.execute(select(PamEvents).where(*cond).order_by(desc(PamEvents.timestamp)).offset((page - 1) * page_size).limit(page_size))).scalars().all()
    return {"total": total, "page": page, "page_size": page_size, "window": {"since": iso(since), "to": iso(to)},
            "items": [{"id": e.id, "timestamp": iso(e.timestamp), "agent_name": e.agent_name, "category": e.identity_category, "action": e.action, "outcome": e.outcome,
                       "severity": e.severity, "computer": e.computer, "service": e.service, "subject_user": e.subject_user, "target_user": e.target_user,
                       "target_group": e.target_group, "target_object": e.target_object, "source_ip": e.source_ip, "process_name": e.process_name,
                       "process_pid": e.process_pid, "detail": e.detail or {}} for e in rows]}


async def pam_inventory(db, agent: str) -> dict:
    rows = (await db.execute(select(PamInventory).where(PamInventory.agent_name == agent).order_by(desc(PamInventory.taken_at)).limit(2))).scalars().all()
    if not rows:
        return {"agent_name": agent, "latest": None, "previous": None, "config_changes": []}

    def out(pi: PamInventory) -> dict:
        return {"id": pi.id, "taken_at": iso(pi.taken_at), "host": pi.host, "os": pi.os, "summary": pi.summary or {}, "findings": pi.findings or [],
                "facts": pi.facts or {}, "sudoers": pi.sudoers or {}, "ssh_keys": pi.ssh_keys or {}, "logins": pi.logins or {}, "faillock": pi.faillock or {},
                "config_hashes": pi.config_hashes or {}, "config_errors": pi.config_errors or {}, "diff": pi.diff or {}, "agent_version": pi.agent_version}
    latest = out(rows[0])
    prev = out(rows[1]) if len(rows) > 1 else None
    changes = (await db.execute(select(PamEvents).where(PamEvents.agent_name == agent, PamEvents.identity_category == "config", PamEvents.action == "config_changed")
                                .order_by(desc(PamEvents.timestamp)).limit(20))).scalars().all()
    return {"agent_name": agent, "latest": latest, "previous": prev,
            "config_changes": [{"id": e.id, "timestamp": iso(e.timestamp), "severity": e.severity, "files": (e.detail or {}).get("files") or [],
                                "changes": (e.detail or {}).get("changes") or [], "new_findings": (e.detail or {}).get("new_findings") or [],
                                "sudoers_added": (e.detail or {}).get("sudoers_added") or [], "sudoers_removed": (e.detail or {}).get("sudoers_removed") or []} for e in changes]}


# ── Entra ───────────────────────────────────────────────────────────────────
async def entra_overview(db, connector_id: Optional[int], hours: int, at: Optional[str]) -> dict:
    since, to = window(hours, at)
    from identity.entra import row_out, counts as entra_counts
    rows = (await db.execute(select(EntraConnectors).order_by(EntraConnectors.id))).scalars().all()
    cnt = await entra_counts(db)
    conns = [row_out(r, cnt.get(r.id)) for r in rows]
    conn = next((r for r in rows if r.id == connector_id), rows[0] if rows else None)
    out: dict = {"connectors": conns, "connector": row_out(conn, cnt.get(conn.id)) if conn else None, "window": {"since": iso(since), "to": iso(to), "hours": hours},
                 "kpis": {}, "inventory": None, "alerts": [], "signins": [], "risk_by_type": {}}
    if not conn:
        return out
    cond = [EntraSignins.connector_id == conn.id, EntraSignins.ts >= since, EntraSignins.ts <= to]
    total = (await db.execute(select(func.count()).select_from(EntraSignins).where(*cond))).scalar() or 0
    failed = (await db.execute(select(func.count()).select_from(EntraSignins).where(*cond, EntraSignins.success.is_(False)))).scalar() or 0
    risky = (await db.execute(select(EntraSignins.risk_events).where(*cond, or_(EntraSignins.risk_level.in_(("medium", "high")), EntraSignins.risk_state.in_(("atRisk", "confirmedCompromised")),
                                                                                  cast(EntraSignins.risk_events, String) != "[]")))).all()
    risk_types: dict = {}
    for (evs,) in risky:
        for e in evs or []:
            risk_types[e] = risk_types.get(e, 0) + 1
    legacy = (await db.execute(select(func.count(), func.count(func.distinct(EntraSignins.user_principal_name))).where(*cond, EntraSignins.legacy_auth.is_(True), EntraSignins.success.is_(True)))).first()
    legacy_apps = [c for (c,) in (await db.execute(select(EntraSignins.client_app).where(*cond, EntraSignins.legacy_auth.is_(True)).distinct().limit(6))).all()]
    inv = (await db.execute(select(EntraInventory).where(EntraInventory.connector_id == conn.id).order_by(desc(EntraInventory.taken_at)).limit(1))).scalars().first()
    s = (inv.summary or {}) if inv else {}
    ga = next((r for r in ((inv.roles if inv else None) or []) if (r.get("name") or "").lower() in ("global administrator", "company administrator")), None)
    diff = (inv.diff or {}) if inv else {}
    ga_added = ((diff.get("roles") or {}).get("Global Administrator") or (diff.get("roles") or {}).get("Company Administrator") or {}).get("added") or []
    out["kpis"] = {"tenant": conn.tenant_domain or conn.tenant_id, "state": out["connector"]["state"], "sync_minutes": (conn.config or {}).get("sync_minutes"),
                   "last_sync": iso(conn.last_sync), "signins": total, "signins_failed": failed, "risky_signins": len(risky), "risk_by_type": risk_types,
                   "global_admins": s.get("global_admins"), "global_admins_added": len(ga_added), "global_admins_without_mfa": s.get("global_admins_without_mfa"),
                   "mfa_readable": s.get("mfa_readable"), "legacy_signins": legacy[0] if legacy else 0, "legacy_accounts": legacy[1] if legacy else 0,
                   "legacy_apps": [a for a in legacy_apps if a], "risky_users": s.get("risky_users"), "risk_detections": s.get("risk_detections"),
                   "ca_policies": s.get("ca_policies"), "ca_enabled": s.get("ca_enabled"), "pim_eligible": s.get("pim_eligible")}
    if inv:
        out["inventory"] = {"id": inv.id, "taken_at": iso(inv.taken_at), "summary": s, "diff": diff, "errors": inv.errors or {},
                            "roles": [{"name": r.get("name"), "members": r.get("members") or [], "eligible": r.get("eligible") or [],
                                       "added": ((diff.get("roles") or {}).get(r.get("name")) or {}).get("added") or [],
                                       "removed": ((diff.get("roles") or {}).get(r.get("name")) or {}).get("removed") or []} for r in (inv.roles or []) if r.get("members") or r.get("eligible")],
                            "global_admins": (ga or {}).get("members") or [], "risky_users": inv.risky_users or [], "risk_detections": (inv.risk_detections or [])[:100],
                            "ca_policies": inv.ca_policies or []}
    out["alerts"] = await alerts(db, "ENTRA-", since, to, {f"entra:{conn.name}"})
    sig = (await db.execute(select(EntraSignins).where(*cond).order_by(desc(EntraSignins.ts)).limit(50))).scalars().all()
    out["signins"] = [signin_out(e) for e in sig]
    return out


def signin_out(e: EntraSignins) -> dict:
    return {"id": e.id, "ts": iso(e.ts), "user": e.user_principal_name, "user_display_name": e.user_display_name, "app": e.app, "client_app": e.client_app, "ip": e.ip,
            "city": e.city, "country": e.country, "success": e.success, "status_code": e.status_code, "failure_reason": e.failure_reason, "interactive": e.interactive,
            "risk_level": e.risk_level, "risk_state": e.risk_state, "risk_events": e.risk_events or [], "conditional_access": e.conditional_access, "legacy_auth": e.legacy_auth}


async def entra_signins(db, connector_id: Optional[int], hours: int, at: Optional[str], user: Optional[str], app: Optional[str], risky: Optional[bool], legacy: Optional[bool],
                        failed: Optional[bool], q: Optional[str], page: int, page_size: int) -> dict:
    since, to = window(hours, at)
    cond = [EntraSignins.ts >= since, EntraSignins.ts <= to]
    if connector_id:
        cond.append(EntraSignins.connector_id == connector_id)
    if user:
        cond.append(func.lower(EntraSignins.user_principal_name).like(f"%{user.lower()}%"))
    if app:
        cond.append(func.lower(EntraSignins.app).like(f"%{app.lower()}%"))
    if risky:
        cond.append(or_(EntraSignins.risk_level.in_(("medium", "high")), EntraSignins.risk_state.in_(("atRisk", "confirmedCompromised")), cast(EntraSignins.risk_events, String) != "[]"))
    if legacy:
        cond.append(EntraSignins.legacy_auth.is_(True))
    if failed:
        cond.append(EntraSignins.success.is_(False))
    if q:
        like = f"%{q.lower()}%"
        cond.append(or_(func.lower(EntraSignins.user_principal_name).like(like), func.lower(EntraSignins.app).like(like), func.lower(EntraSignins.ip).like(like),
                        func.lower(EntraSignins.city).like(like), func.lower(EntraSignins.client_app).like(like)))
    total = (await db.execute(select(func.count()).select_from(EntraSignins).where(*cond))).scalar() or 0
    rows = (await db.execute(select(EntraSignins).where(*cond).order_by(desc(EntraSignins.ts)).offset((page - 1) * page_size).limit(page_size))).scalars().all()
    return {"total": total, "page": page, "page_size": page_size, "window": {"since": iso(since), "to": iso(to)}, "items": [signin_out(e) for e in rows]}


async def entra_audit(db, connector_id: Optional[int], hours: int, at: Optional[str], category: Optional[str], q: Optional[str], page: int, page_size: int) -> dict:
    since, to = window(hours, at)
    cond = [EntraAudit.ts >= since, EntraAudit.ts <= to]
    if connector_id:
        cond.append(EntraAudit.connector_id == connector_id)
    if category:
        cond.append(EntraAudit.category == category)
    if q:
        like = f"%{q.lower()}%"
        cond.append(or_(func.lower(EntraAudit.activity).like(like), func.lower(EntraAudit.initiated_by).like(like), cast(EntraAudit.targets, String).ilike(like)))
    total = (await db.execute(select(func.count()).select_from(EntraAudit).where(*cond))).scalar() or 0
    rows = (await db.execute(select(EntraAudit).where(*cond).order_by(desc(EntraAudit.ts)).offset((page - 1) * page_size).limit(page_size))).scalars().all()
    return {"total": total, "page": page, "page_size": page_size, "window": {"since": iso(since), "to": iso(to)},
            "items": [{"id": a.id, "ts": iso(a.ts), "activity": a.activity, "category": a.category, "result": a.result, "initiated_by": a.initiated_by,
                       "targets": a.targets or [], "service": a.service} for a in rows]}
