"""Identity rules (v9.1.1) — Active Directory, Linux PAM and Entra ID, evaluated by detections.engine:

  check_identity_batch(db, rules, agent, events)   on every ingest batch that carries ad_event / pam_event:
      AD-PRIV-GROUP-CHANGE  a member added to / removed from a privileged group (4728/4732/4756 …)
      AD-GPO-CHANGE         a groupPolicyContainer object was modified / created / deleted (5136/5137/5141)
      AD-DCSYNC             DS-Replication-Get-Changes* granted to something that is not a DC (4662)
      AD-AUDIT-TAMPER       audit log cleared (1102), audit policy removed (4719), DSRM password set (4794)
      PAM-CONFIG-CHANGE     /etc/pam.d, /etc/security, login.defs or sudoers changed (with the diff)
      PAM-SUDOERS-CHANGE    a sudo grant or sudo-group member appeared
      PAM-SSH-KEY-ADDED     a new authorized_keys entry
      PAM-UID0-ADDED        a second UID-0 account
      PAM-ROOT-NEW-SOURCE   root logged in (sshd / login) from a source not seen in the last N days
      PAM-OFFHOURS-ADMIN    sudo / su to root or a root login outside the configured hours
  check_identity(db, rules, raise_alert)            every sweep (time windows that must also fire when quiet):
      AD-PASSWORD-SPRAY     one source, many accounts, few failures each (4771 / 4776 failures)
      AD-BRUTE-FORCE        many failures for one account
      AD-LOCKOUT-BURST      many 4740 lockouts in the window (per domain)
      AD-KERBEROS-PREAUTH-BURST  many 4771 from one source
      PAM-BRUTE-FORCE       many failures per facility from one source
  on_ad_inventory / on_pam_inventory               after a snapshot was stored (diff-driven):
      AD-NEW-ADMIN          privileged-group membership grew since the previous snapshot
      AD-REPLICATION-FAIL   a replication partner fails / last success older than N hours / dcdiag failed
      AD-STALE-PRIVILEGED   privileged accounts without a logon for 90 d or passwords older than a year
      AD-GPO-CHANGE, PAM-SUDOERS-CHANGE, PAM-SSH-KEY-ADDED, PAM-UID0-ADDED (from the diff, when the
      event stream missed them)
  on_entra_sync                                     after a Graph sync:
      ENTRA-RISKY-SIGNIN, ENTRA-IMPOSSIBLE-TRAVEL, ENTRA-LEGACY-AUTH, ENTRA-NEW-GLOBAL-ADMIN,
      ENTRA-CA-POLICY-CHANGE

Every alert goes through engine.raise_alert: same rule + agent + entity inside the window → one alert
whose count grows. Parameters live in detection_rules (Administration → Policies → Detection rules).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from sqlalchemy import select, func, desc

IDENTITY_RULES = [
    {"rule_id": "AD-PRIV-GROUP-CHANGE", "name": "Privileged AD group membership changed", "category": "identity", "severity": 5, "technique": "T1098",
     "description": "A member was added to or removed from Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account / Backup / Server / "
                    "Print Operators, DnsAdmins, Group Policy Creator Owners or Key Admins (events 4728/4729/4732/4733/4756/4757, matched by the group's RID).",
     "params": {"window_minutes": 60}},
    {"rule_id": "AD-NEW-ADMIN", "name": "New privileged account since the last scan", "category": "identity", "severity": 5, "technique": "T1098",
     "description": "The directory snapshot shows a privileged group with a member that was not there at the previous snapshot — raised even when the "
                    "Security log missed the change (audit policy off, log cleared).", "params": {"window_minutes": 720}},
    {"rule_id": "AD-PASSWORD-SPRAY", "name": "Password spray against the domain", "category": "identity", "severity": 4, "technique": "T1110.003",
     "description": "One source IP produced Kerberos pre-authentication / NTLM failures (4771, 4776) for N or more different accounts inside the window.",
     "params": {"accounts": 20, "window_minutes": 15}},
    {"rule_id": "AD-BRUTE-FORCE", "name": "Brute force against one domain account", "category": "identity", "severity": 4, "technique": "T1110.001",
     "description": "N or more Kerberos / NTLM failures for the same account inside the window (4771 bad password, 4776 failures).",
     "params": {"failures": 15, "window_minutes": 10}},
    {"rule_id": "AD-LOCKOUT-BURST", "name": "Burst of account lockouts", "category": "identity", "severity": 4, "technique": "T1110",
     "description": "N or more accounts locked out (4740) in the domain inside the window — a spray, a misconfigured service, or a scripted attack.",
     "params": {"lockouts": 5, "window_minutes": 15}},
    {"rule_id": "AD-KERBEROS-PREAUTH-BURST", "name": "Kerberos pre-authentication failures burst", "category": "identity", "severity": 3, "technique": "T1558",
     "description": "N or more 4771 pre-authentication failures from one source inside the window (AS-REP probing, wrong credentials in a loop).",
     "params": {"failures": 30, "window_minutes": 10}},
    {"rule_id": "AD-REPLICATION-FAIL", "name": "Domain controller replication failure", "category": "identity", "severity": 4, "technique": None,
     "description": "A replication partner reports consecutive failures, the last successful replication is older than N hours, or dcdiag reports a failed "
                    "test on the DC the agent runs on.", "params": {"max_hours_since_success": 2, "window_minutes": 360}},
    {"rule_id": "AD-GPO-CHANGE", "name": "Group Policy object changed", "category": "identity", "severity": 3, "technique": "T1484.001",
     "description": "A groupPolicyContainer was modified, created or deleted (5136/5137/5141 — needs the Directory Service Changes subcategory), or a GPO's "
                    "modification time moved between two snapshots.", "params": {"window_minutes": 60}},
    {"rule_id": "AD-STALE-PRIVILEGED", "name": "Stale or weak privileged accounts", "category": "identity", "severity": 3, "technique": "T1078.002",
     "description": "Privileged accounts that did not log on for 90 days, or whose password is older than a year — still enabled. One alert per domain per day.",
     "params": {"window_minutes": 1440}},
    {"rule_id": "AD-DCSYNC", "name": "DCSync replication request", "category": "identity", "severity": 5, "technique": "T1003.006",
     "description": "An account that is not a domain controller used DS-Replication-Get-Changes(-All) on the domain object (4662) — credential dumping.",
     "params": {"window_minutes": 60}},
    {"rule_id": "AD-AUDIT-TAMPER", "name": "Audit log cleared or audit policy weakened", "category": "identity", "severity": 5, "technique": "T1070.001",
     "description": "The Security log was cleared (1102), an audit subcategory was switched off (4719) or the DSRM administrator password was set (4794).",
     "params": {"window_minutes": 60}},
    {"rule_id": "PAM-CONFIG-CHANGE", "name": "PAM / login / sudoers configuration changed", "category": "identity", "severity": 3, "technique": "T1556.003",
     "description": "A file under /etc/pam.d, /etc/security, /etc/login.defs or /etc/sudoers(.d) changed on a Linux host; the alert carries the files "
                    "and the new weak settings the agent found in them.", "params": {"window_minutes": 60}},
    {"rule_id": "PAM-SUDOERS-CHANGE", "name": "New sudo rule or sudo-group member", "category": "identity", "severity": 4, "technique": "T1548.003",
     "description": "A sudoers grant appeared (critical when NOPASSWD) or a user was added to wheel / sudo / admin.", "params": {"window_minutes": 60}},
    {"rule_id": "PAM-SSH-KEY-ADDED", "name": "New SSH authorized key", "category": "identity", "severity": 3, "technique": "T1098.004",
     "description": "A key appeared in a user's authorized_keys that was not in the previous snapshot (root: high).", "params": {"window_minutes": 60}},
    {"rule_id": "PAM-UID0-ADDED", "name": "Second UID-0 account", "category": "identity", "severity": 5, "technique": "T1136.001",
     "description": "An account other than root with UID 0 was created or found.", "params": {"window_minutes": 1440}},
    {"rule_id": "PAM-ROOT-NEW-SOURCE", "name": "root login from a new source", "category": "identity", "severity": 4, "technique": "T1078.003",
     "description": "root logged in over sshd / console from an IP that had not logged in as root on this host in the last N days.",
     "params": {"lookback_days": 30, "window_minutes": 60}},
    {"rule_id": "PAM-BRUTE-FORCE", "name": "Brute force on a PAM facility", "category": "identity", "severity": 4, "technique": "T1110",
     "description": "N or more authentication failures for one facility (sshd, sudo, su, login, vsftpd, cockpit …) from one source inside the window.",
     "params": {"failures": 20, "window_minutes": 10}},
    {"rule_id": "PAM-OFFHOURS-ADMIN", "name": "Administrative login outside working hours", "category": "identity", "severity": 3, "technique": "T1078",
     "description": "sudo / su to root or a root login between end_hour and start_hour (local time of `timezone`) or at the weekend when weekends_off is on.",
     "params": {"start_hour": 8, "end_hour": 20, "timezone": "Asia/Kolkata", "weekends_off": False, "window_minutes": 60}},
    {"rule_id": "ENTRA-RISKY-SIGNIN", "name": "Risky Entra ID sign-in", "category": "identity", "severity": 4, "technique": "T1078.004",
     "description": "A sign-in Microsoft Entra ID Protection rated medium or high risk, or a user at risk (riskState atRisk / confirmedCompromised).",
     "params": {"min_level": "medium", "window_minutes": 60}},
    {"rule_id": "ENTRA-IMPOSSIBLE-TRAVEL", "name": "Impossible travel (Entra ID Protection)", "category": "identity", "severity": 4, "technique": "T1078.004",
     "description": "Graph reported an impossibleTravel / unlikelyTravel risk detection (riskEventTypes_v2 on the sign-in or identityProtection/riskDetections).",
     "params": {"window_minutes": 120}},
    {"rule_id": "ENTRA-LEGACY-AUTH", "name": "Legacy authentication sign-in", "category": "identity", "severity": 3, "technique": "T1078.004",
     "description": "A successful sign-in with a legacy protocol (IMAP, POP, SMTP, MAPI, Exchange ActiveSync, Authenticated SMTP, 'Other clients') that "
                    "bypasses MFA — block it with a Conditional Access policy.", "params": {"window_minutes": 1440}},
    {"rule_id": "ENTRA-NEW-GLOBAL-ADMIN", "name": "New Global Administrator (Entra ID)", "category": "identity", "severity": 5, "technique": "T1098.003",
     "description": "A member joined Global Administrator (or Privileged Role / Security Administrator) since the previous sync, or the audit log shows "
                    "'Add member to role' for one of them.", "params": {"window_minutes": 720}},
    {"rule_id": "ENTRA-CA-POLICY-CHANGE", "name": "Conditional Access policy changed", "category": "identity", "severity": 4, "technique": "T1556.009",
     "description": "A Conditional Access policy was added, updated or deleted (directory audit category Policy, or a changed policy between two syncs).",
     "params": {"window_minutes": 120}},
]

PRIV_ROLE_NAMES = {"global administrator", "privileged role administrator", "security administrator", "company administrator"}
LEGACY_CLIENTS = ("imap", "pop", "smtp", "mapi", "exchange activesync", "other clients", "authenticated smtp", "exchange web services",
                  "autodiscover", "offline address book", "outlook anywhere", "reporting web services")
FAIL = ("fail", "failure", "failed", "denied", "invalid", "error")


def _detail_str(d: dict, limit: int = 240) -> str:
    try:
        import json
        s = json.dumps(d, default=str)
    except Exception:                                             # noqa: BLE001
        s = str(d)
    return s if len(s) <= limit else s[:limit] + "…"


async def _ra(db, rules: dict, rule_id: str, agent: str, entity: str, detail: str, count: int = 1, phase: str = "") -> bool:
    """raise_alert when the rule exists and is enabled."""
    r = rules.get(rule_id)
    if not (r and r.get("enabled")):
        return False
    from detections.engine import raise_alert
    return await raise_alert(db, rule_id, r, agent, entity, detail, count=count, category="identity", phase=phase)


# ── in-batch (event-driven) ─────────────────────────────────────────────────
async def check_identity_batch(db, rules: dict, agent: str, events: list[dict]) -> int:
    n = 0
    for ev in events:
        cat = ev.get("category")
        if cat == "ad_event":
            n += await _ad_event(db, rules, agent, ev)
        elif cat == "pam_event":
            n += await _pam_event(db, rules, agent, ev)
    return n


async def _ad_event(db, rules: dict, agent: str, ev: dict) -> int:
    d = ev.get("detail") or {}
    eid = int(ev.get("event_id") or 0)
    dc = ev.get("computer") or agent
    who = ev.get("subject_user") or "?"
    if ev.get("identity_category") == "group" and ev.get("privileged"):
        verb = "added to" if ev.get("action") == "member_added" else "removed from"
        member = (ev.get("target_user") or "?").split(",")[0].replace("CN=", "")
        grp = d.get("privileged_group") or ev.get("target_group")
        return int(await _ra(db, rules, "AD-PRIV-GROUP-CHANGE", agent, f"{grp}:{member}",
                             f"{member} {verb} {grp} by {who} on {dc} (event {eid})", phase="Persistence"))
    if d.get("gpo"):
        return int(await _ra(db, rules, "AD-GPO-CHANGE", agent, ev.get("target_object") or d.get("gpo_guid") or "gpo",
                             f"GPO {d.get('gpo_guid') or ''} {ev.get('action', '').replace('gpo_', '')} by {who} on {dc}: attribute "
                             f"{d.get('attribute') or '?'} {d.get('operation') or ''} {str(d.get('value') or '')[:80]} (event {eid})", phase="Defense Evasion"))
    if d.get("dcsync") and not d.get("subject_is_machine"):
        return int(await _ra(db, rules, "AD-DCSYNC", agent, who, f"{who} requested {', '.join(d.get('replication_rights') or [])} on "
                             f"{ev.get('target_object') or 'the domain'} from DC {dc} (event 4662) — DCSync / credential dumping", phase="Credential Access"))
    if eid == 1102 or (eid == 4719 and d.get("removed")) or eid == 4794:
        what = {1102: "the Security log was cleared", 4719: f"audit policy removed: subcategory {d.get('subcategory_guid') or d.get('subcategory_id')}",
                4794: f"DSRM administrator password set (status {d.get('status')})"}[eid]
        return int(await _ra(db, rules, "AD-AUDIT-TAMPER", agent, f"{dc}:{eid}", f"{what} by {who} on {dc} (event {eid})", phase="Defense Evasion"))
    return 0


def _in_offhours(ts: datetime, p: dict) -> Optional[str]:
    try:
        from zoneinfo import ZoneInfo
        local = ts.astimezone(ZoneInfo(str(p.get("timezone") or "UTC")))
    except Exception:                                             # noqa: BLE001
        local = ts
    start, end = int(p.get("start_hour", 8)), int(p.get("end_hour", 20))
    if p.get("weekends_off") and local.weekday() >= 5:
        return f"{local.strftime('%a %H:%M')} (weekend)"
    if local.hour < start or local.hour >= end:
        return f"{local.strftime('%a %H:%M')} (outside {start:02d}:00–{end:02d}:00 {p.get('timezone') or 'UTC'})"
    return None


async def _pam_event(db, rules: dict, agent: str, ev: dict) -> int:
    from models.identity_model import PamEvents
    d = ev.get("detail") or {}
    host = ev.get("computer") or agent
    act = ev.get("action")
    cat = ev.get("identity_category")
    n = 0
    if cat == "config" and act == "config_changed":
        files = ", ".join(d.get("files") or [])[:200]
        weak = "; ".join(f"{f.get('id')} in {f.get('file')}" for f in (d.get("new_findings") or [])[:5])
        n += int(await _ra(db, rules, "PAM-CONFIG-CHANGE", agent, files or "pam", f"{host}: {files} changed" + (f" — new weak settings: {weak}" if weak else ""),
                           phase="Persistence"))
        for g in d.get("sudoers_added") or []:
            n += int(await _ra(db, rules, "PAM-SUDOERS-CHANGE", agent, f"{g.get('who')}@{g.get('file')}",
                               f"{host} {g.get('file')}: {g.get('who')} {g.get('host')}={g.get('spec')} added" + (" (NOPASSWD)" if g.get("nopasswd") else ""),
                               phase="Privilege Escalation"))
        return n
    if cat == "account" and act == "sudoer_added":
        via = d.get("group") or (d.get("grant") or {}).get("file") or d.get("via")
        n += int(await _ra(db, rules, "PAM-SUDOERS-CHANGE", agent, f"{ev.get('target_user')}@{via}",
                           f"{host}: {ev.get('target_user')} gained sudo via {via}" + (" (NOPASSWD)" if (d.get('grant') or {}).get('nopasswd') else ""),
                           phase="Privilege Escalation"))
        return n
    if cat == "account" and act == "group_member_added" and d.get("sudo_group"):
        return int(await _ra(db, rules, "PAM-SUDOERS-CHANGE", agent, f"{ev.get('target_user')}@{ev.get('target_group')}",
                             f"{host}: {ev.get('target_user')} added to group {ev.get('target_group')} by {ev.get('subject_user') or '?'}", phase="Privilege Escalation"))
    if cat == "account" and act == "ssh_key_added":
        return int(await _ra(db, rules, "PAM-SSH-KEY-ADDED", agent, f"{ev.get('target_user')}:{d.get('fingerprint')}",
                             f"{host}: new {d.get('key_type') or 'SSH'} key for {ev.get('target_user')} ({d.get('fingerprint')}{', ' + d['comment'] if d.get('comment') else ''}) in {d.get('path') or 'authorized_keys'}",
                             phase="Persistence"))
    if cat == "account" and (act == "uid0_added" or (act == "user_added" and d.get("uid0"))):
        return int(await _ra(db, rules, "PAM-UID0-ADDED", agent, ev.get("target_user") or "?", f"{host}: account {ev.get('target_user')} has UID 0", phase="Persistence"))
    is_root_login = cat == "pam_auth" and act == "login" and ev.get("outcome") == "success" and ev.get("target_user") == "root"
    is_root_sudo = cat in ("sudo", "su") and ev.get("outcome") == "success" and (d.get("to_root") or ev.get("target_user") == "root")
    if is_root_login and ev.get("source_ip"):
        r = rules.get("PAM-ROOT-NEW-SOURCE")
        if r and r.get("enabled"):
            days = int(r["params"].get("lookback_days", 30))
            ts = _parse_ts(ev.get("timestamp"))
            seen = (await db.execute(select(func.count()).select_from(PamEvents).where(
                PamEvents.agent_name == agent, PamEvents.identity_category == "pam_auth", PamEvents.action == "login",
                PamEvents.outcome == "success", PamEvents.target_user == "root", PamEvents.source_ip == ev["source_ip"],
                PamEvents.timestamp >= ts - timedelta(days=days), PamEvents.timestamp < ts - timedelta(seconds=1)))).scalar() or 0
            if not seen:
                n += int(await _ra(db, rules, "PAM-ROOT-NEW-SOURCE", agent, ev["source_ip"],
                                   f"{host}: root logged in via {d.get('service') or 'sshd'} ({d.get('method') or '?'}) from {ev['source_ip']} — first time in {days} days",
                                   phase="Initial Access"))
    if is_root_login or is_root_sudo:
        r = rules.get("PAM-OFFHOURS-ADMIN")
        if r and r.get("enabled"):
            why = _in_offhours(_parse_ts(ev.get("timestamp")), r["params"])
            if why:
                actor = ev.get("subject_user") or ev.get("target_user")
                what = f"root login via {d.get('service') or '?'}" if is_root_login else f"{cat} to root by {actor}: {d.get('command') or ''}".strip()
                n += int(await _ra(db, rules, "PAM-OFFHOURS-ADMIN", agent, f"{actor}", f"{host}: {what} at {why}", phase="Privilege Escalation"))
    return n


def _parse_ts(v) -> datetime:
    from identity.ingest import _ts
    return _ts(v)


# ── sweep (time windows) ────────────────────────────────────────────────────
async def check_identity(db, rules: dict, raise_alert: Callable) -> int:
    from models.identity_model import AdEvents, PamEvents
    now = datetime.now(timezone.utc)
    n = 0

    r = rules.get("AD-PASSWORD-SPRAY")
    if r and r["enabled"]:
        since = now - timedelta(minutes=int(r["params"].get("window_minutes", 15)))
        rows = (await db.execute(select(AdEvents.agent_name, AdEvents.source_ip, func.count(func.distinct(AdEvents.target_user)), func.count())
                                 .where(AdEvents.timestamp >= since, AdEvents.event_id.in_((4771, 4776, 4768)), AdEvents.outcome == "failure",
                                        AdEvents.source_ip.isnot(None))
                                 .group_by(AdEvents.agent_name, AdEvents.source_ip))).all()
        for agent, ip, users, total in rows:
            if users >= int(r["params"].get("accounts", 20)):
                if await raise_alert(db, "AD-PASSWORD-SPRAY", r, agent, ip, f"{ip}: {total} failures across {users} accounts in {r['params'].get('window_minutes', 15)} min "
                                     f"({total / max(users, 1):.1f} per account) — password spray", count=total, category="identity", phase="Credential Access"):
                    n += 1

    r = rules.get("AD-BRUTE-FORCE")
    if r and r["enabled"]:
        since = now - timedelta(minutes=int(r["params"].get("window_minutes", 10)))
        rows = (await db.execute(select(AdEvents.agent_name, AdEvents.target_user, func.count(), func.max(AdEvents.source_ip))
                                 .where(AdEvents.timestamp >= since, AdEvents.event_id.in_((4771, 4776, 4768)), AdEvents.outcome == "failure",
                                        AdEvents.target_user.isnot(None))
                                 .group_by(AdEvents.agent_name, AdEvents.target_user))).all()
        for agent, user, total, ip in rows:
            if total >= int(r["params"].get("failures", 15)):
                if await raise_alert(db, "AD-BRUTE-FORCE", r, agent, user, f"{total} Kerberos / NTLM failures for {user} in {r['params'].get('window_minutes', 10)} min"
                                     + (f" (last source {ip})" if ip else ""), count=total, category="identity", phase="Credential Access"):
                    n += 1

    r = rules.get("AD-LOCKOUT-BURST")
    if r and r["enabled"]:
        since = now - timedelta(minutes=int(r["params"].get("window_minutes", 15)))
        rows = (await db.execute(select(AdEvents.agent_name, AdEvents.domain, func.count(), func.count(func.distinct(AdEvents.target_user)))
                                 .where(AdEvents.timestamp >= since, AdEvents.event_id == 4740).group_by(AdEvents.agent_name, AdEvents.domain))).all()
        for agent, domain, total, users in rows:
            if total >= int(r["params"].get("lockouts", 5)):
                top = (await db.execute(select(AdEvents.target_user, func.count()).where(AdEvents.timestamp >= since, AdEvents.event_id == 4740,
                                                                                          AdEvents.agent_name == agent)
                                        .group_by(AdEvents.target_user).order_by(desc(func.count())).limit(1))).first()
                if await raise_alert(db, "AD-LOCKOUT-BURST", r, agent, domain or agent, f"{total} lockouts of {users} accounts in {r['params'].get('window_minutes', 15)} min on {agent}"
                                     + (f" — {top[1]} of them {top[0]}" if top else ""), count=total, category="identity", phase="Credential Access"):
                    n += 1

    r = rules.get("AD-KERBEROS-PREAUTH-BURST")
    if r and r["enabled"]:
        since = now - timedelta(minutes=int(r["params"].get("window_minutes", 10)))
        rows = (await db.execute(select(AdEvents.agent_name, AdEvents.source_ip, func.count())
                                 .where(AdEvents.timestamp >= since, AdEvents.event_id == 4771, AdEvents.source_ip.isnot(None))
                                 .group_by(AdEvents.agent_name, AdEvents.source_ip))).all()
        for agent, ip, total in rows:
            if total >= int(r["params"].get("failures", 30)):
                if await raise_alert(db, "AD-KERBEROS-PREAUTH-BURST", r, agent, ip, f"{total} Kerberos pre-authentication failures (4771) from {ip} in "
                                     f"{r['params'].get('window_minutes', 10)} min", count=total, category="identity", phase="Credential Access"):
                    n += 1

    r = rules.get("PAM-BRUTE-FORCE")
    if r and r["enabled"]:
        since = now - timedelta(minutes=int(r["params"].get("window_minutes", 10)))
        rows = (await db.execute(select(PamEvents.agent_name, PamEvents.service, PamEvents.source_ip, func.count(), func.count(func.distinct(PamEvents.target_user)))
                                 .where(PamEvents.timestamp >= since, PamEvents.outcome == "failure", PamEvents.identity_category.in_(("pam_auth", "sudo", "su")))
                                 .group_by(PamEvents.agent_name, PamEvents.service, PamEvents.source_ip))).all()
        for agent, svc, ip, total, users in rows:
            if total >= int(r["params"].get("failures", 20)):
                if await raise_alert(db, "PAM-BRUTE-FORCE", r, agent, f"{svc or 'pam'}@{ip or 'local'}", f"{total} failures on {svc or 'PAM'} from {ip or 'local'} "
                                     f"({users} user name{'s' if users != 1 else ''}) in {r['params'].get('window_minutes', 10)} min", count=total,
                                     category="identity", phase="Credential Access"):
                    n += 1
    return n


# ── inventory-driven ────────────────────────────────────────────────────────
async def on_ad_inventory(agent: str, domain: Optional[str], inv_id: int, summary: dict, objects: list[dict], diff: dict) -> int:
    from db.db import get_async_session
    from detections.engine import load_rules
    n = 0
    async with get_async_session() as db:
        rules = await load_rules(db)
        dom = domain or agent
        for g, ch in (diff.get("privileged_groups") or {}).items():
            for m in ch.get("added") or []:
                n += int(await _ra(db, rules, "AD-NEW-ADMIN", agent, f"{g}:{m}", f"{m} is now a member of {g} in {dom} (not at the previous snapshot "
                                   f"{(diff.get('previous_at') or '')[:16]})", phase="Persistence"))
        rep = summary.get("replication") or {}
        dcd = summary.get("dcdiag") or {}
        r = rules.get("AD-REPLICATION-FAIL")
        if r and r.get("enabled"):
            max_h = float(r["params"].get("max_hours_since_success", 2))
            failing = [p for p in (rep.get("partners_detail") or []) if int(p.get("consecutive_failures") or 0) > 0 or p.get("last_result") not in (None, 0, "0")]
            old = rep.get("oldest_success_hours")
            if failing or (old is not None and old > max_h) or (dcd and dcd.get("failed_tests")):
                parts = []
                for p in failing[:3]:
                    parts.append(f"{(p.get('partner') or '?').split(',')[0].replace('CN=NTDS Settings', '').strip(',')} / {(p.get('partition') or '').split(',')[0]}: "
                                 f"{p.get('consecutive_failures')} consecutive failure(s), result {p.get('last_result')}, last success {(p.get('last_success') or 'never')[:16]}")
                if old is not None and old > max_h:
                    parts.append(f"oldest successful replication {old} h ago")
                if dcd.get("failed_tests"):
                    parts.append(f"dcdiag failed: {', '.join(dcd['failed_tests'])}")
                n += int(await _ra(db, rules, "AD-REPLICATION-FAIL", agent, agent,
                                   f"{dom} on {agent}: " + "; ".join(parts), count=max(1, len(failing)), phase="Impact"))
        u = summary.get("users") or {}
        stale_priv = [o["name"] for o in objects if o.get("kind") == "user" and "privileged_stale" in (o.get("findings") or [])]
        old_pwd = [o["name"] for o in objects if o.get("kind") == "user" and "privileged" in (o.get("findings") or []) and "pwd_older_than_year" in (o.get("findings") or [])]
        if stale_priv or old_pwd:
            n += int(await _ra(db, rules, "AD-STALE-PRIVILEGED", agent, dom,
                               f"{dom}: {len(stale_priv)} privileged account(s) without a logon for 90 d ({', '.join(stale_priv[:6])}{'…' if len(stale_priv) > 6 else ''}); "
                               f"{len(old_pwd)} with a password older than a year ({', '.join(old_pwd[:6])}{'…' if len(old_pwd) > 6 else ''}) — of {u.get('privileged', 0)} privileged",
                               count=len(stale_priv) + len(old_pwd), phase="Persistence"))
        for name in (diff.get("gpos") or {}).get("modified") or []:
            n += int(await _ra(db, rules, "AD-GPO-CHANGE", agent, f"gpo:{name}", f"GPO '{name}' in {dom} was modified between the last two snapshots", phase="Defense Evasion"))
        await db.commit()
    return n


async def on_pam_inventory(agent: str, inv_id: int, snap: dict, diff: dict) -> int:
    from db.db import get_async_session
    from detections.engine import load_rules
    n = 0
    host = (snap.get("facts") or {}).get("host") or agent
    async with get_async_session() as db:
        rules = await load_rules(db)
        for g in (diff.get("sudoers") or {}).get("added") or []:
            n += int(await _ra(db, rules, "PAM-SUDOERS-CHANGE", agent, f"{g.get('who')}@{g.get('file')}",
                               f"{host} {g.get('file')}: {g.get('who')} {g.get('host')}={g.get('spec')} (new since the previous snapshot)" + (" NOPASSWD" if g.get("nopasswd") else ""),
                               phase="Privilege Escalation"))
        for m in (diff.get("sudo_groups") or {}).get("added") or []:
            n += int(await _ra(db, rules, "PAM-SUDOERS-CHANGE", agent, f"{m.get('member')}@{m.get('group')}",
                               f"{host}: {m.get('member')} is now in group {m.get('group')}", phase="Privilege Escalation"))
        for k in (diff.get("ssh_keys") or {}).get("added") or []:
            n += int(await _ra(db, rules, "PAM-SSH-KEY-ADDED", agent, f"{k.get('user')}:{k.get('fingerprint')}",
                               f"{host}: new {k.get('type')} key for {k.get('user')} ({k.get('fingerprint')}{', ' + k['comment'] if k.get('comment') else ''})", phase="Persistence"))
        for u in (diff.get("uid0") or {}).get("added") or []:
            n += int(await _ra(db, rules, "PAM-UID0-ADDED", agent, u, f"{host}: account {u} has UID 0", phase="Persistence"))
        await db.commit()
    return n


# ── Entra ───────────────────────────────────────────────────────────────────
def is_legacy_client(client_app: Optional[str]) -> bool:
    c = (client_app or "").lower()
    return bool(c) and any(k in c for k in LEGACY_CLIENTS)


async def on_entra_sync(db, rules: dict, connector, new_signins: list, new_audit: list, inventory: Optional[dict], diff: dict) -> int:
    """Rules after one sync. `new_signins` / `new_audit` are the rows inserted by this sync."""
    agent = f"entra:{connector.name}"
    n = 0
    r = rules.get("ENTRA-RISKY-SIGNIN")
    order = {"none": 0, "hidden": 0, "low": 1, "medium": 2, "high": 3}
    if r and r.get("enabled"):
        min_lvl = order.get(str(r["params"].get("min_level", "medium")).lower(), 2)
        for s in new_signins:
            lvl = order.get((s.get("risk_level") or "none").lower(), 0)
            if lvl >= min_lvl or (s.get("risk_state") in ("atRisk", "confirmedCompromised")):
                n += int(await _ra(db, rules, "ENTRA-RISKY-SIGNIN", agent, s.get("user_principal_name") or "?",
                                   f"{s.get('user_principal_name')}: {s.get('risk_level')} risk sign-in to {s.get('app') or '?'} from {s.get('ip') or '?'} "
                                   f"({s.get('city') or ''} {s.get('country') or ''}){' — ' + ', '.join(s.get('risk_events') or []) if s.get('risk_events') else ''}; "
                                   f"state {s.get('risk_state')}", phase="Initial Access"))
    for s in new_signins:
        evs = [str(x).lower() for x in (s.get("risk_events") or [])]
        if any(x in ("impossibletravel", "unlikelytravel") for x in evs):
            n += int(await _ra(db, rules, "ENTRA-IMPOSSIBLE-TRAVEL", agent, s.get("user_principal_name") or "?",
                               f"{s.get('user_principal_name')}: sign-in to {s.get('app') or '?'} from {s.get('ip') or '?'} ({s.get('city') or ''} {s.get('country') or ''}) "
                               f"flagged {', '.join(s.get('risk_events') or [])} by Entra ID Protection", phase="Initial Access"))
        if s.get("legacy_auth") and s.get("success"):
            n += int(await _ra(db, rules, "ENTRA-LEGACY-AUTH", agent, f"{s.get('user_principal_name')}:{s.get('client_app')}",
                               f"{s.get('user_principal_name')} signed in with {s.get('client_app')} ({s.get('app') or '?'}) from {s.get('ip') or '?'} — legacy "
                               f"authentication bypasses MFA", phase="Initial Access"))
    for d in (inventory or {}).get("risk_detections") or []:
        if str(d.get("riskEventType") or "").lower() in ("impossibletravel", "unlikelytravel") and d.get("riskState") in ("atRisk", "confirmedCompromised", None):
            n += int(await _ra(db, rules, "ENTRA-IMPOSSIBLE-TRAVEL", agent, d.get("userPrincipalName") or "?",
                               f"{d.get('userPrincipalName')}: {d.get('riskEventType')} detected {str(d.get('detectedDateTime') or '')[:16]} from {d.get('ipAddress') or '?'} "
                               f"({(d.get('location') or {}).get('city') or ''} {(d.get('location') or {}).get('countryOrRegion') or ''}), level {d.get('riskLevel')}",
                               phase="Initial Access"))
    for role, ch in (diff.get("roles") or {}).items():
        if role.lower() in PRIV_ROLE_NAMES:
            for m in ch.get("added") or []:
                n += int(await _ra(db, rules, "ENTRA-NEW-GLOBAL-ADMIN", agent, f"{role}:{m}", f"{m} is now {role} in tenant {connector.tenant_domain or connector.tenant_id} "
                                   f"(not at the previous sync)", phase="Persistence"))
    for a in new_audit:
        act = (a.get("activity") or "").lower()
        tgt = ", ".join(t.get("displayName") or t.get("userPrincipalName") or "" for t in (a.get("targets") or [])[:3])
        if act.startswith("add member to role") or act.startswith("add eligible member to role"):
            if any(k in tgt.lower() for k in PRIV_ROLE_NAMES):
                n += int(await _ra(db, rules, "ENTRA-NEW-GLOBAL-ADMIN", agent, f"audit:{a.get('graph_id')}", f"{a.get('activity')}: {tgt} by {a.get('initiated_by') or '?'} "
                                   f"({str(a.get('ts') or '')[:16]})", phase="Persistence"))
        if "conditional access policy" in act or ((a.get("category") or "").lower() == "policy" and "policy" in act):
            n += int(await _ra(db, rules, "ENTRA-CA-POLICY-CHANGE", agent, tgt or a.get("graph_id") or "policy",
                               f"{a.get('activity')}: {tgt or '?'} by {a.get('initiated_by') or '?'} ({str(a.get('ts') or '')[:16]})", phase="Defense Evasion"))
    for name in (diff.get("ca_policies") or {}).get("changed") or []:
        n += int(await _ra(db, rules, "ENTRA-CA-POLICY-CHANGE", agent, name, f"Conditional Access policy '{name}' changed between the last two syncs", phase="Defense Evasion"))
    for name in (diff.get("ca_policies") or {}).get("removed") or []:
        n += int(await _ra(db, rules, "ENTRA-CA-POLICY-CHANGE", agent, name, f"Conditional Access policy '{name}' was deleted", phase="Defense Evasion"))
    return n
