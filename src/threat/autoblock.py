"""Automatic blocking from the threat database (v9.1 §2).

The policy (threat_policy, one row) says WHICH indicators are blocked (verdict,
score threshold, types, sources, exceptions) and WHERE (WAF gateways / site deny
lists, endpoint agents with a direction, the email block list). Actions reuse
the platform's existing block lists so the Blocking dashboard shows them with
the reason:

    ip / cidr    blocked_ips  source "threat:<source>"  (+ site deny lists)   containment.block_ip
    sha256       software_blocks (network + run, scope all)                   models.response_model.SoftwareBlocks
    domain / url email_list_entries (kind domain)  + alert                    (endpoints block by IP only)
    ip (email)   email_list_entries (kind ip)

Every block is recorded in threat_blocks so `release()` can lift it when the
indicator ages out or turns clean — unless an admin set `kept_by_admin`.
Dry-run records the would-be block (action dry_run) and raises the alert only.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select

from models.threat_model import ThreatPolicy, ThreatBlocks, ThreatHits
from threat import feeds as F

ACTOR = "threat-engine"
SOURCE_LABEL = {"gti": "Google Threat Intelligence", "gsb": "Google Safe Browsing", "manual": "analyst",
                "urlhaus": "URLhaus", "feodo": "Feodo Tracker", "threatfox": "ThreatFox", "sslbl": "SSL Blacklist",
                "spamhaus": "Spamhaus DROP", "cins": "CINS Army", "blocklist": "blocklist.de", "tor": "Tor exit list",
                "et": "Emerging Threats"}


def _now():
    return datetime.now(timezone.utc)


async def get_policy(db) -> ThreatPolicy:
    p = (await db.execute(select(ThreatPolicy).where(ThreatPolicy.id == 1))).scalars().first()
    if not p:
        p = ThreatPolicy(id=1)
        db.add(p)
        await db.flush()
    return p


def policy_json(p: ThreatPolicy) -> dict:
    return {"enabled": p.enabled, "dry_run": p.dry_run, "block_malicious": p.block_malicious,
            "block_suspicious": p.block_suspicious, "min_score": p.min_score, "types": list(p.types or []),
            "scope_waf": p.scope_waf, "scope_endpoints": p.scope_endpoints, "endpoint_direction": p.endpoint_direction,
            "scope_email": p.scope_email, "sources": list(p.sources or []), "exceptions": list(p.exceptions or []),
            "unblock_on_clean": p.unblock_on_clean, "raise_alerts": p.raise_alerts, "updated_by": p.updated_by,
            "updated_at": p.updated_at.isoformat() if p.updated_at else None}


def source_label(src: Optional[str]) -> str:
    if not src:
        return "threat intelligence"
    if src.startswith("rule:"):
        return "custom policy"
    return SOURCE_LABEL.get(src, src)


def block_source(src: str) -> str:
    """`blocked_ips.source` is String(16): "threat:" + a ≤9-char source id."""
    return ("threat:" + (src or "ti"))[:16]


def reason_text(info: dict) -> str:
    """"Malicious per Google TI: Cobalt Strike C2, score 92"."""
    verdict = (info.get("verdict") or "unknown").capitalize()
    what = info.get("malware_family") or ", ".join(info.get("categories") or [])[:80] or "known-bad indicator"
    return f"{verdict} per {source_label(info.get('source'))}: {what}, score {int(info.get('score') or 0)}"


def excepted(policy: ThreatPolicy, type_: str, value: str) -> bool:
    """The policy's exception list: exact values, CIDR ranges covering an IP, parent domains."""
    for raw in policy.exceptions or []:
        t, c = F.classify(str(raw))
        if not t:
            continue
        if (t, c) == (type_, value):
            return True
        if t == "cidr" and type_ in ("ip", "cidr"):
            try:
                net = ipaddress.ip_network(c)
                tgt = ipaddress.ip_network(value, strict=False)
                if net.version == tgt.version and tgt.subnet_of(net):
                    return True
            except ValueError:
                continue
        if t == "domain" and type_ in ("domain", "url"):
            host = value if type_ == "domain" else (F.host_of_url(value) or "")
            if host == c or host.endswith("." + c):
                return True
    return False


def decide(policy: ThreatPolicy, type_: str, info: dict, value: str) -> tuple[bool, str]:
    """(should block, why not)."""
    if not policy.enabled:
        return False, "automatic blocking is off"
    v = info.get("verdict")
    if v == "malicious" and not policy.block_malicious:
        return False, "policy does not block malicious verdicts"
    if v == "suspicious" and not policy.block_suspicious:
        return False, "policy does not block suspicious verdicts"
    if v not in ("malicious", "suspicious"):
        return False, f"verdict {v} is not blockable"
    if int(info.get("score") or 0) < int(policy.min_score or 0):
        return False, f"score {info.get('score')} below the threshold {policy.min_score}"
    if type_ not in (policy.types or []):
        return False, f"indicator type {type_} is not in the policy"
    if policy.sources and info.get("source") not in policy.sources:
        return False, f"source {info.get('source')} is not in the policy"
    if excepted(policy, type_, value):
        return False, "on the policy's exception list"
    return True, ""


async def _existing(db, type_: str, value: str, target: str) -> Optional[ThreatBlocks]:
    return (await db.execute(select(ThreatBlocks).where(ThreatBlocks.indicator_type == type_, ThreatBlocks.indicator_value == value,
                                                        ThreatBlocks.target == target, ThreatBlocks.active.is_(True)))).scalars().first()


async def apply(db, policy: ThreatPolicy, type_: str, value: str, info: dict, context: Optional[dict] = None,
                who: str = ACTOR, source_override: Optional[str] = None) -> dict:
    """Block one indicator everywhere the policy says. Returns
    {"blocked": [targets], "dry_run": bool, "skipped": reason, "scopes": [...], "reason": text}.
    The caller commits and pushes `scopes` (containment.push_scopes)."""
    ok, why = decide(policy, type_, info, value)
    if not ok:
        return {"blocked": [], "dry_run": policy.dry_run, "skipped": why, "scopes": [], "reason": reason_text(info)}
    return await enforce(db, type_, value, info, who=who, dry_run=policy.dry_run, waf=policy.scope_waf,
                         endpoints=policy.scope_endpoints, direction=policy.endpoint_direction or "both",
                         email=policy.scope_email, source=source_override or info.get("source") or "ti")


async def enforce(db, type_: str, value: str, info: dict, who: str, dry_run: bool, waf: bool, endpoints: bool,
                  direction: str, email: bool, source: str, reason: Optional[str] = None,
                  expires_hours: Optional[int] = None) -> dict:
    """The actual block actions (also used by custom rules with their own flags)."""
    reason = reason or reason_text(info)
    targets: list[str] = []
    scopes: list = []
    now = _now()

    async def _record(target: str, ref: Optional[str] = None):
        ex = await _existing(db, type_, value, target)
        if ex:
            ex.reason, ex.verdict, ex.score = reason, info.get("verdict"), int(info.get("score") or 0)
            return
        db.add(ThreatBlocks(indicator_type=type_, indicator_value=value, source=source, verdict=info.get("verdict"),
                            score=int(info.get("score") or 0), reason=reason, target=target, target_ref=ref, active=True,
                            created_at=now))

    if dry_run:
        wants = []
        if type_ in ("ip", "cidr") and (waf or endpoints):
            wants.append("blocklist")
        if type_ == "sha256" and endpoints:
            wants.append("software")
        if email and type_ in ("ip", "domain", "url"):
            wants.append("email")
        return {"blocked": [], "would_block": wants, "dry_run": True, "skipped": None, "scopes": [], "reason": reason}

    if type_ in ("ip", "cidr") and (waf or endpoints):
        from waf_engine import containment
        r = await containment.block_ip(db, value, who, reason, source=block_source(source), deny_on_sites=waf,
                                       direction=direction if endpoints else None,
                                       scope="all" if endpoints else "none")
        scopes += [r["prev_scope"], r["scope"]]
        await _record("blocklist")
        targets.append("blocklist")
    if type_ == "sha256" and endpoints:
        from models.response_model import SoftwareBlocks
        existing = (await db.execute(select(SoftwareBlocks).where(SoftwareBlocks.sha256 == value, SoftwareBlocks.active.is_(True)))).scalars().first()
        if existing is None:
            name = (info.get("malware_family") or f"threat {value[:12]}…")[:255]
            row = SoftwareBlocks(name=name, sha256=value, path=None, block_network=True, net_direction="both", net_target="all",
                                 net_ips=[], block_run=True, block_by_name=False, match_name=False, remove_exec_bit=False,
                                 allow_critical=False, scope="all", scope_groups=[], scope_agents=[], reason=reason, active=True,
                                 expires_at=(now + timedelta(hours=expires_hours)) if expires_hours else None, created_by=who, created_at=now)
            db.add(row)
            await db.flush()
            existing = row
            scopes.append(("all", [], []))
        await _record("software", str(existing.id))
        targets.append("software")
    if email and type_ in ("ip", "domain", "url"):
        from models.email_model import EmailListEntries
        kind = "ip" if type_ == "ip" else "domain"
        ev = value if kind == "ip" else F.norm_domain((F.host_of_url(value) if type_ == "url" else value) or "")
        if ev:
            ex = (await db.execute(select(EmailListEntries).where(EmailListEntries.list_type == "block", EmailListEntries.kind == kind,
                                                                  EmailListEntries.value == ev))).scalars().first()
            if ex is None:
                ex = EmailListEntries(list_type="block", kind=kind, value=ev, note=reason, created_by=who,
                                      expires_at=(now + timedelta(hours=expires_hours)) if expires_hours else None)
                db.add(ex)
                await db.flush()
            await _record("email", str(ex.id))
            targets.append("email")
    return {"blocked": targets, "dry_run": False, "skipped": None if targets else "nothing to block for this type in the chosen scope",
            "scopes": [s for s in scopes if s], "reason": reason}


async def release(db, type_: str, value: str, why: str, who: str = ACTOR, force: bool = False) -> dict:
    """Lift every active automatic block of this indicator (honouring kept_by_admin unless `force`).
    Returns {"released": [targets], "kept": bool, "scopes": [...]}."""
    rows = (await db.execute(select(ThreatBlocks).where(ThreatBlocks.indicator_type == type_, ThreatBlocks.indicator_value == value,
                                                        ThreatBlocks.active.is_(True)))).scalars().all()
    released: list[str] = []
    scopes: list = []
    kept = False
    now = _now()
    for b in rows:
        if b.kept_by_admin and not force:
            kept = True
            continue
        if b.target == "blocklist":
            from waf_engine import containment
            r = await containment.release_ip(db, value, who)
            scopes.append(r["prev_scope"])
        elif b.target == "software" and b.target_ref:
            from models.response_model import SoftwareBlocks
            sw = await db.get(SoftwareBlocks, int(b.target_ref))
            if sw and sw.active:
                sw.active = False; sw.released_at = now; sw.released_by = who
                scopes.append((sw.scope or "all", list(sw.scope_groups or []), list(sw.scope_agents or [])))
        elif b.target == "email" and b.target_ref:
            from models.email_model import EmailListEntries
            e = await db.get(EmailListEntries, int(b.target_ref))
            if e:
                await db.delete(e)
        b.active = False; b.released_at = now; b.release_reason = why
        released.append(b.target)
    return {"released": released, "kept": kept, "scopes": [s for s in scopes if s]}


async def release_gone(db, pairs: list[tuple[str, str]]) -> dict:
    """Indicators that aged out of every source: lift their automatic blocks (not the kept ones)."""
    out = {"released": 0, "kept": 0, "scopes": []}
    policy = await get_policy(db)
    if not policy.unblock_on_clean:
        return out
    for t, v in pairs:
        r = await release(db, t, v, "indicator expired from every threat source")
        out["released"] += len(r["released"])
        out["kept"] += 1 if r["kept"] else 0
        out["scopes"] += r["scopes"]
    return out


async def record_hit(db, *, kind: str = "indicator", indicator_type: Optional[str] = None, indicator_value: Optional[str] = None,
                     source: Optional[str] = None, verdict: Optional[str] = None, score: Optional[int] = None,
                     rule_id: Optional[int] = None, rule_name: Optional[str] = None, event_type: Optional[str] = None,
                     event_ref: Optional[str] = None, agent_name: Optional[str] = None, site: Optional[str] = None,
                     entity: Optional[str] = None, action: str = "seen", action_detail: Optional[str] = None,
                     event: Optional[dict] = None) -> ThreatHits:
    h = ThreatHits(kind=kind, indicator_type=indicator_type, indicator_value=(indicator_value or "")[:2048] or None, source=source,
                   verdict=verdict, score=score, rule_id=rule_id, rule_name=rule_name, event_type=event_type, event_ref=event_ref,
                   agent_name=agent_name, site=site, entity=(entity or "")[:512] or None, action=action,
                   action_detail=(action_detail or "")[:2000] or None, event=trim_event(event or {}), timestamp=_now())
    db.add(h)
    return h


_KEEP = ("timestamp", "agent_name", "process_name", "process_executable", "process_sha256", "process_command_line", "process_pid",
         "process_user", "network_src_ip", "network_dst_ip", "network_dst_port", "network_direction", "network_dns_query",
         "file_path", "file_name", "file_sha256", "file_md5", "user_name", "username", "auth_source_ip", "outcome", "action",
         "src_ip", "dst_ip", "hostname", "path", "rule_kind", "sender", "sender_domain", "subject", "client_ip", "mailbox",
         "src_country", "status_code", "method", "vendor", "device_name", "id", "verdict", "score", "category")


def trim_event(ev: dict) -> dict:
    out = {}
    for k in _KEEP:
        if k in ev and ev[k] not in (None, ""):
            v = ev[k]
            out[k] = v.isoformat() if hasattr(v, "isoformat") else (str(v)[:300] if isinstance(v, str) else v)
    return out
