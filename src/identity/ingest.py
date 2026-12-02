"""Identity ingestion (v9.1.1): what the agents send → ad_events / pam_events / ad_inventory /
ad_objects_snapshot / pam_inventory, called by db.push_data_to_db for the categories
ad_event, pam_event, ad_inventory and pam_inventory.

Snapshots are diffed against the previous one of the same domain (AD) or host (PAM) so the console
can show "changed since last scan" and the rules can fire on new privileged members, new sudo rules,
new SSH keys and changed PAM files without re-scanning history:

  AD diff   {"previous_id", "previous_at", "privileged_groups": {group: {"added": [...], "removed": [...]}},
             "findings": {"added": {finding: [names]}, "removed": {...}}, "users_total_delta", "dcs": {"added", "removed"},
             "gpos": {"modified": [names]}, "trusts": {...}, "replication_failing_delta"}
  PAM diff  {"previous_id", "previous_at", "config": {"changed": [paths], "added": [paths], "removed": [paths]},
             "sudoers": {"added": [grants], "removed": [grants]}, "ssh_keys": {"added": [{user, fingerprint, type}], "removed": [...]},
             "findings": {"added": [...], "removed": [...]}, "uid0": {"added", "removed"}, "sudo_groups": {"added": [{group, member}]}}
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import insert, select, desc

from db.db import get_async_session
from models.identity_model import AdEvents, AdInventory, AdObjectsSnapshot, PamEvents, PamInventory

AD_EVENT_COLUMNS = {c for c in AdEvents.__table__.columns.keys()}
PAM_EVENT_COLUMNS = {c for c in PamEvents.__table__.columns.keys()}
MAX_OBJECTS_PER_INVENTORY = 25_000


def _ts(v) -> datetime:
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    s = str(v or "").strip()
    if not s:
        return datetime.now(timezone.utc)
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        try:
            dt = datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            return datetime.now(timezone.utc)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _str(v, n: int) -> Optional[str]:
    if v is None:
        return None
    s = str(v)
    return s[:n] if len(s) > n else s


def ad_event_row(agent: str, agent_ip: Optional[str], ev: dict) -> Optional[dict]:
    """One `ad_event` from the wire → ad_events row (None when it carries no event id)."""
    try:
        eid = int(ev.get("event_id") or 0)
    except (TypeError, ValueError):
        return None
    if not eid:
        return None
    row = {k: ev.get(k) for k in AD_EVENT_COLUMNS if k in ev}
    row.update({"agent_name": agent, "agent_ip": agent_ip, "timestamp": _ts(ev.get("timestamp")), "event_id": eid,
                "identity_category": _str(ev.get("identity_category") or "account", 16), "action": _str(ev.get("action") or "event", 64),
                "outcome": _str(ev.get("outcome") or "success", 16), "severity": _str(ev.get("severity") or "info", 16),
                "detail": ev.get("detail") if isinstance(ev.get("detail"), dict) else {},
                "privileged": ev.get("privileged") if isinstance(ev.get("privileged"), bool) else None})
    for k, n in (("computer", 255), ("domain", 255), ("subject_user", 255), ("subject_sid", 128), ("subject_domain", 255), ("target_user", 512),
                 ("target_sid", 128), ("target_domain", 255), ("target_group", 255), ("source_ip", 64), ("description", 2000)):
        row[k] = _str(ev.get(k), n)
    row["target_object"] = _str(ev.get("target_object"), 4000)
    row.pop("id", None)
    row.pop("ingested_at", None)
    return row


def pam_event_row(agent: str, agent_ip: Optional[str], ev: dict) -> dict:
    """One `pam_event` from the wire → pam_events row."""
    detail = ev.get("detail") if isinstance(ev.get("detail"), dict) else {}
    row = {"agent_name": agent, "agent_ip": agent_ip, "timestamp": _ts(ev.get("timestamp")),
           "identity_category": _str(ev.get("identity_category") or "pam_auth", 16), "action": _str(ev.get("action") or "event", 64),
           "outcome": _str(ev.get("outcome") or "success", 16), "severity": _str(ev.get("severity") or "info", 16),
           "computer": _str(ev.get("computer"), 255), "service": _str(detail.get("service") or ev.get("process_name"), 64),
           "subject_user": _str(ev.get("subject_user"), 255), "target_user": _str(ev.get("target_user"), 255),
           "target_group": _str(ev.get("target_group"), 255), "target_object": _str(ev.get("target_object"), 4000),
           "source_ip": _str(ev.get("source_ip"), 64), "process_name": _str(ev.get("process_name"), 128),
           "process_pid": ev.get("process_pid") if isinstance(ev.get("process_pid"), int) else None, "detail": detail}
    return row


# ── snapshot diffs ─────────────────────────────────────────────────────────
def _names(members) -> set:
    return {str((m or {}).get("name") or "").lower() for m in (members or []) if (m or {}).get("name")}


def ad_diff(prev_summary: Optional[dict], prev_objects: list[dict], summary: dict, objects: list[dict]) -> dict:
    """Diff of two AD snapshots (summaries + objects): privileged group membership, findings, DCs, GPOs, trusts."""
    if prev_summary is None:
        return {"first": True}
    out: dict = {}
    pg_old = {o["name"]: _names((o.get("attributes") or {}).get("members")) for o in prev_objects if o.get("kind") == "group"}
    pg_new = {o["name"]: _names((o.get("attributes") or {}).get("members")) for o in objects if o.get("kind") == "group"}
    groups = {}
    for g in sorted(set(pg_old) | set(pg_new)):
        a, b = pg_old.get(g, set()), pg_new.get(g, set())
        added, removed = sorted(b - a), sorted(a - b)
        if added or removed:
            groups[g] = {"added": added, "removed": removed}
    out["privileged_groups"] = groups

    def finding_map(objs):
        m: dict[str, set] = {}
        for o in objs:
            if o.get("kind") not in ("user", "computer", "trust", "gpo"):
                continue
            for f in o.get("findings") or []:
                m.setdefault(f, set()).add(f"{o.get('kind')}:{o.get('name')}")
        return m
    fo, fn = finding_map(prev_objects), finding_map(objects)
    out["findings"] = {"added": {f: sorted(fn[f] - fo.get(f, set())) for f in fn if fn[f] - fo.get(f, set())},
                       "removed": {f: sorted(fo[f] - fn.get(f, set())) for f in fo if fo[f] - fn.get(f, set())}}
    ut_old = ((prev_summary.get("users") or {}).get("total") or 0)
    ut_new = ((summary.get("users") or {}).get("total") or 0)
    out["users_total_delta"] = ut_new - ut_old
    dcs_old = set((prev_summary.get("dcs") or {}).get("names") or [])
    dcs_new = set((summary.get("dcs") or {}).get("names") or [])
    out["dcs"] = {"added": sorted(dcs_new - dcs_old), "removed": sorted(dcs_old - dcs_new)}
    gp_old = {o["name"]: (o.get("attributes") or {}).get("modified") for o in prev_objects if o.get("kind") == "gpo"}
    gp_new = {o["name"]: (o.get("attributes") or {}).get("modified") for o in objects if o.get("kind") == "gpo"}
    out["gpos"] = {"added": sorted(set(gp_new) - set(gp_old)), "removed": sorted(set(gp_old) - set(gp_new)),
                   "modified": sorted(n for n in gp_new if n in gp_old and gp_new[n] != gp_old[n])}
    tr_old = {o["name"] for o in prev_objects if o.get("kind") == "trust"}
    tr_new = {o["name"] for o in objects if o.get("kind") == "trust"}
    out["trusts"] = {"added": sorted(tr_new - tr_old), "removed": sorted(tr_old - tr_new)}
    out["replication_failing_delta"] = ((summary.get("replication") or {}).get("failing") or 0) - ((prev_summary.get("replication") or {}).get("failing") or 0)
    pol_old = set((prev_summary.get("password_policy") or {}).get("findings") or [])
    pol_new = set((summary.get("password_policy") or {}).get("findings") or [])
    out["password_policy"] = {"added": sorted(pol_new - pol_old), "removed": sorted(pol_old - pol_new),
                              "changed": {k: [(prev_summary.get("password_policy") or {}).get(k), (summary.get("password_policy") or {}).get(k)]
                                          for k in ("min_length", "max_age_days", "history", "complexity", "lockout_threshold", "reversible")
                                          if (prev_summary.get("password_policy") or {}).get(k) != (summary.get("password_policy") or {}).get(k)
                                          and k in (summary.get("password_policy") or {})}}
    if (prev_summary.get("adminsdholder") or {}).get("acl_hash") and (summary.get("adminsdholder") or {}).get("acl_hash") \
            and prev_summary["adminsdholder"]["acl_hash"] != summary["adminsdholder"]["acl_hash"]:
        out["adminsdholder_changed"] = True
    out["changed"] = bool(groups or out["findings"]["added"] or out["findings"]["removed"] or out["dcs"]["added"] or out["dcs"]["removed"]
                          or out["gpos"]["added"] or out["gpos"]["removed"] or out["gpos"]["modified"] or out["trusts"]["added"]
                          or out["trusts"]["removed"] or out["password_policy"]["changed"] or out.get("adminsdholder_changed"))
    return out


def _grant_key(g: dict) -> str:
    return f"{g.get('who')} {g.get('host')}={g.get('spec')}"


def pam_diff(prev: Optional[dict], snap: dict) -> dict:
    """Diff of two PAM snapshots: config hashes, sudoers grants, sudo-group members, authorized_keys, findings, UID-0."""
    if prev is None:
        return {"first": True}
    out: dict = {}
    ho, hn = prev.get("config_hashes") or {}, snap.get("config_hashes") or {}
    out["config"] = {"changed": sorted(p for p in hn if p in ho and hn[p] != ho[p]), "added": sorted(set(hn) - set(ho)), "removed": sorted(set(ho) - set(hn))}
    go = {_grant_key(g): g for g in ((prev.get("sudoers") or {}).get("grants") or [])}
    gn = {_grant_key(g): g for g in ((snap.get("sudoers") or {}).get("grants") or [])}
    out["sudoers"] = {"added": [gn[k] for k in gn if k not in go], "removed": [go[k] for k in go if k not in gn]}
    sgo, sgn = (prev.get("sudoers") or {}).get("groups") or {}, (snap.get("sudoers") or {}).get("groups") or {}
    out["sudo_groups"] = {"added": [{"group": g, "member": m} for g in sgn for m in sorted(set(sgn[g]) - set(sgo.get(g, [])))],
                          "removed": [{"group": g, "member": m} for g in sgo for m in sorted(set(sgo[g]) - set(sgn.get(g, [])))]}
    ko = {(u, k["fingerprint"]): k for u, info in ((prev.get("ssh_keys") or {}).get("users") or {}).items() for k in info.get("keys", [])}
    kn = {(u, k["fingerprint"]): k for u, info in ((snap.get("ssh_keys") or {}).get("users") or {}).items() for k in info.get("keys", [])}
    out["ssh_keys"] = {"added": [{"user": u, **kn[(u, f)]} for (u, f) in kn if (u, f) not in ko],
                       "removed": [{"user": u, **ko[(u, f)]} for (u, f) in ko if (u, f) not in kn]}
    fo = {(f.get("id"), f.get("file"), f.get("detail")) for f in (prev.get("findings") or [])}
    fn = {(f.get("id"), f.get("file"), f.get("detail")) for f in (snap.get("findings") or [])}
    out["findings"] = {"added": [{"id": a, "file": b, "detail": c} for (a, b, c) in sorted(fn - fo, key=str)],
                       "removed": [{"id": a, "file": b, "detail": c} for (a, b, c) in sorted(fo - fn, key=str)]}
    uo, un = set((prev.get("facts") or {}).get("uid0_extra") or []), set((snap.get("facts") or {}).get("uid0_extra") or [])
    out["uid0"] = {"added": sorted(un - uo), "removed": sorted(uo - un)}
    out["changed"] = bool(out["config"]["changed"] or out["config"]["added"] or out["config"]["removed"] or out["sudoers"]["added"]
                          or out["sudoers"]["removed"] or out["sudo_groups"]["added"] or out["ssh_keys"]["added"] or out["ssh_keys"]["removed"]
                          or out["findings"]["added"] or out["uid0"]["added"])
    return out


# ── ingestion ──────────────────────────────────────────────────────────────
async def ingest_identity(cat: str, meta: dict, records: list[dict]) -> int:
    agent = meta.get("agent_name") or (records[0].get("agent_name") if records else None)
    agent_ip = meta.get("main_ip")
    if not agent:
        return 0
    n = 0
    if cat == "ad_event":
        rows = [r for r in (ad_event_row(agent, agent_ip, ev) for ev in records) if r]
        if rows:
            async with get_async_session() as db:
                await db.execute(insert(AdEvents), rows)
                await db.commit()
            n = len(rows)
    elif cat == "pam_event":
        rows = [pam_event_row(agent, agent_ip, ev) for ev in records]
        if rows:
            async with get_async_session() as db:
                await db.execute(insert(PamEvents), rows)
                await db.commit()
            n = len(rows)
    elif cat == "ad_inventory":
        for ev in records:
            if await ingest_ad_inventory(agent, ev.get("snapshot") or {}):
                n += 1
    elif cat == "pam_inventory":
        for ev in records:
            if await ingest_pam_inventory(agent, meta, ev.get("snapshot") or {}):
                n += 1
    return n


async def ingest_ad_inventory(agent: str, snap: dict) -> Optional[int]:
    """Store one AD snapshot: ad_inventory row (+ diff vs the previous one of the domain) and its objects."""
    if not isinstance(snap, dict) or not (snap.get("summary") or snap.get("objects")):
        return None
    summary = snap.get("summary") or {}
    objects = [o for o in (snap.get("objects") or []) if isinstance(o, dict)][:MAX_OBJECTS_PER_INVENTORY]
    domain = (snap.get("domain") or summary.get("domain") or "").lower() or None
    async with get_async_session() as db:
        prev = None
        if domain:
            prev = (await db.execute(select(AdInventory).where(AdInventory.domain == domain).order_by(desc(AdInventory.taken_at)).limit(1))).scalars().first()
        prev_objects: list[dict] = []
        if prev:
            rows = (await db.execute(select(AdObjectsSnapshot.kind, AdObjectsSnapshot.name, AdObjectsSnapshot.attributes, AdObjectsSnapshot.findings)
                                     .where(AdObjectsSnapshot.inventory_id == prev.id))).all()
            prev_objects = [{"kind": k, "name": nm, "attributes": a or {}, "findings": f or []} for k, nm, a, f in rows]
        diff = ad_diff(prev.summary if prev else None, prev_objects, summary, objects)
        if prev:
            diff["previous_id"] = prev.id
            diff["previous_at"] = prev.taken_at.isoformat() if prev.taken_at else None
        inv = AdInventory(agent_name=agent, domain=domain, role=snap.get("role"), collected_on=snap.get("collected_on"),
                          taken_at=_ts(snap.get("taken_at")), source=summary.get("source"), summary=summary,
                          errors=snap.get("errors") or {}, diff=diff, objects_count=len(objects),
                          duration_ms=snap.get("duration_ms"), agent_version=_str(snap.get("agent_version"), 32))
        db.add(inv)
        await db.flush()
        if objects:
            await db.execute(insert(AdObjectsSnapshot), [
                {"inventory_id": inv.id, "domain": domain, "kind": _str(o.get("kind") or "user", 16), "name": _str(o.get("name"), 512),
                 "sid": _str(o.get("sid"), 128), "guid": _str(o.get("guid"), 64), "attributes": o.get("attributes") or {},
                 "findings": list(o.get("findings") or [])} for o in objects])
        await db.commit()
        inv_id = inv.id
    try:
        from detections.identity_checks import on_ad_inventory
        await on_ad_inventory(agent, domain, inv_id, summary, objects, diff)
    except Exception as e:                                        # noqa: BLE001 — rules must never block ingestion
        print(f"[identity] AD inventory rules skipped: {e}")
    return inv_id


async def ingest_pam_inventory(agent: str, meta: dict, snap: dict) -> Optional[int]:
    """Store one PAM snapshot (pam_inventory) with the diff against the host's previous snapshot."""
    if not isinstance(snap, dict) or not snap.get("summary"):
        return None
    async with get_async_session() as db:
        prev = (await db.execute(select(PamInventory).where(PamInventory.agent_name == agent).order_by(desc(PamInventory.taken_at)).limit(1))).scalars().first()
        prev_d = None
        if prev:
            prev_d = {"config_hashes": prev.config_hashes, "sudoers": prev.sudoers, "ssh_keys": prev.ssh_keys, "findings": prev.findings, "facts": prev.facts}
        diff = pam_diff(prev_d, snap)
        if prev:
            diff["previous_id"] = prev.id
            diff["previous_at"] = prev.taken_at.isoformat() if prev.taken_at else None
        inv = PamInventory(agent_name=agent, host=_str(meta.get("host_name"), 255), taken_at=_ts(snap.get("taken_at")), os=_str(snap.get("os"), 255),
                           summary=snap.get("summary") or {}, findings=snap.get("findings") or [], facts=snap.get("facts") or {},
                           sudoers=snap.get("sudoers") or {}, ssh_keys=snap.get("ssh_keys") or {}, logins=snap.get("logins") or {},
                           faillock=snap.get("faillock") or {}, config_hashes=snap.get("config_hashes") or {},
                           config_errors=snap.get("config_errors") or {}, diff=diff, agent_version=_str(snap.get("agent_version"), 32))
        db.add(inv)
        await db.commit()
        inv_id = inv.id
    try:
        from detections.identity_checks import on_pam_inventory
        await on_pam_inventory(agent, inv_id, snap, diff)
    except Exception as e:                                        # noqa: BLE001
        print(f"[identity] PAM inventory rules skipped: {e}")
    return inv_id
