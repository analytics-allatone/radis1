"""Real-time, stateful detections — the layer between Sigma and UEBA.

Sigma answers "does THIS event match a signature". These rules answer
"what do the last N minutes add up to": brute force (many failures → maybe a
success), phishing indicators (lure-looking domains, Office spawning a shell),
resource anomalies (CPU/memory spikes or drops against each host's own
recent baseline). They run in two places:

  evaluate_batch(agent, events)  — on every ingest batch, as events land
  sweep()                        — every DETECTIONS_SWEEP_SECONDS for the
                                   time-window rules that must also fire
                                   when NO new event arrives (a quiet host
                                   whose CPU just dropped to zero)

Alerts go to security_alerts with de-duplication (same rule + agent + entity
within the rule's window → one alert whose event_count and last_seen grow),
then to detections/notify.py for delivery. Rule parameters live in the
detection_rules table so admins tune thresholds from the console.
"""
from __future__ import annotations

import asyncio
import statistics
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, func, or_

from core.settings import settings
from db.db import get_async_session
from models.detection_model import DetectionRules
from models.event_model import AuthEvents, NetworkEvents, ProcessEvents, CapacityMonitoringEvents
from models.security_alert_model import SecurityAlerts
from waf_engine.url_inspect import _host_findings, PHISH_HOST_WORDS, RISKY_TLDS
from detections.notify import deliver
from detections.apm_checks import APM_RULES, check_apm
from detections.waf_gateway_checks import WAF_GATEWAY_RULES, check_waf_gateways
from threat import THREAT_RULES  # v9.1: THREAT-INTEL-MATCH / THREAT-INTEL-BLOCK / THREAT-POLICY-MATCH
from detections.compliance_checks import COMPLIANCE_RULES, check_compliance   # v9.1 patches / OS benchmark
from detections.vpn_checks import VPN_RULES, check_vpn, check_vpn_peers   # v9.1 / v9.1.x
from detections.wls_checks import WLS_RULES, check_weblogic   # v9.11.0
from detections.identity_checks import IDENTITY_RULES, check_identity, check_identity_batch   # v9.1.1 AD / PAM / Entra
from detections.cloud_checks import CLOUD_RULES, check_cloud   # v9.2 cloud monitoring
from detections.dashboard_checks import DASHBOARD_RULES, check_dashboards   # v9.2 dashboards
from detections.vuln_checks import VULN_RULES, check_vuln   # v9.3 vulnerabilities
from detections.backup_checks import BACKUP_RULES   # v9.3 backups (raised by backup/service.py)

DEFAULT_RULES = [
    {"rule_id": "AUTH-BRUTE-FORCE", "name": "Brute-force login attempts", "category": "auth",
     "severity": 4, "technique": "T1110",
     "description": "N or more failed logins for the same account (or from the same source) within the window.",
     "params": {"failures": 8, "window_minutes": 10}},
    {"rule_id": "AUTH-BRUTE-FORCE-SUCCESS", "name": "Login success after brute force", "category": "auth",
     "severity": 5, "technique": "T1110",
     "description": "A successful login for an account that just had a burst of failures — the attack likely worked.",
     "params": {"failures": 5, "window_minutes": 15}},
    {"rule_id": "PHISH-LURE-DOMAIN", "name": "Phishing-style domain contacted", "category": "phishing",
     "severity": 3, "technique": "T1566",
     "description": "A host resolved a lure-looking domain: credential wording, punycode, high-abuse TLD, userinfo tricks.",
     "params": {"min_score": 35}},
    {"rule_id": "PHISH-OFFICE-SPAWN", "name": "Office application spawned a shell", "category": "phishing",
     "severity": 5, "technique": "T1204.002",
     "description": "Word/Excel/PowerPoint/Outlook started PowerShell, cmd, wscript, mshta or rundll32 — the classic malicious-attachment chain.",
     "params": {}},
    {"rule_id": "RESOURCE-CPU-SPIKE", "name": "CPU spike vs host baseline", "category": "resource",
     "severity": 3, "technique": "T1496",
     "description": "CPU far above the host's own recent baseline (z-score and absolute jump), e.g. crypto-mining or a runaway process.",
     "params": {"baseline_minutes": 120, "z": 3.0, "min_delta": 25}},
    {"rule_id": "RESOURCE-CPU-DROP", "name": "CPU drop vs host baseline", "category": "resource",
     "severity": 3, "technique": "T1489",
     "description": "CPU far below baseline — a workload that stopped, a service killed, or a host gone idle unexpectedly.",
     "params": {"baseline_minutes": 120, "z": 3.0, "min_delta": 25}},
    {"rule_id": "RESOURCE-MEM-SPIKE", "name": "Memory spike vs host baseline", "category": "resource",
     "severity": 3, "technique": "T1496",
     "description": "Memory far above the host's recent baseline.",
     "params": {"baseline_minutes": 120, "z": 3.0, "min_delta": 20}},
    {"rule_id": "RESOURCE-DISK-FULL", "name": "Disk nearly full", "category": "resource",
     "severity": 4, "technique": "T1499",
     "description": "A disk above the fill threshold — outages and log-loss follow.",
     "params": {"percent": 90}},
    # email security (email_security/pipeline.py raises these for scanned mail)
    {"rule_id": "EMAIL-PHISH", "name": "Phishing email received", "category": "email",
     "severity": 4, "technique": "T1566.002",
     "description": "A message scored as phishing: credential lure, malicious link, lookalike or spoofed sender.",
     "params": {"window_minutes": 60}},
    {"rule_id": "EMAIL-MALWARE", "name": "Malicious email attachment", "category": "email",
     "severity": 5, "technique": "T1566.001",
     "description": "Executable, script, double-extension or content-filter-detected malware attached to an email.",
     "params": {"window_minutes": 60}},
    {"rule_id": "EMAIL-SPOOF", "name": "Spoofed sender / lookalike domain", "category": "email",
     "severity": 4, "technique": "T1656",
     "description": "Mail claiming to be from our own domain that fails SPF/DMARC, display-name spoofing, or a lookalike sender domain.",
     "params": {"window_minutes": 60}},
    {"rule_id": "EMAIL-BEC", "name": "Business email compromise attempt", "category": "email",
     "severity": 5, "technique": "T1534",
     "description": "Payment or bank-detail change / urgent-request wording combined with a reply-to mismatch, spoofed or new sender.",
     "params": {"window_minutes": 120}},
    # v9.1 antivirus integrations (av/service.py raises it from synced vendor detections; severity follows the vendor's)
    {"rule_id": "AV-DETECTION", "name": "Antivirus detection", "category": "antivirus",
     "severity": 4, "technique": "T1204",
     "description": "A connected antivirus / EDR (Defender, CrowdStrike, Trend Micro, Sophos, Kaspersky, ESET) detected a threat on a host; one alert per host and file hash within the window.",
     "params": {"window_minutes": 1440}},
    # v9.1 agent upgrades (agent_updates/service.py raises it once per batch that had failures / rollbacks)
    {"rule_id": "AGENT-UPDATE-FAILED", "name": "Agent upgrade failed", "category": "agent",
     "severity": 3, "technique": "",
     "description": "An agent upgrade batch finished with agents that failed to update or were rolled back by the update helper; the batch page shows the helper log per agent.",
     "params": {"window_minutes": 1}},
] + APM_RULES + WAF_GATEWAY_RULES + THREAT_RULES + COMPLIANCE_RULES + VPN_RULES + IDENTITY_RULES + CLOUD_RULES + DASHBOARD_RULES + WLS_RULES   # v9.1.1 identity, v9.2 cloud, v9.11.0 weblogic
DEFAULT_RULES += VULN_RULES   # v9.3 vulnerabilities
DEFAULT_RULES += BACKUP_RULES   # v9.3 backups
from detections.autoscale_checks import AUTOSCALE_RULES   # noqa: E402  v9.4 WAF HA group autoscaling
DEFAULT_RULES += AUTOSCALE_RULES
from detections.patch_job_checks import PATCH_JOB_RULES   # noqa: E402  v9.3 patching
DEFAULT_RULES += PATCH_JOB_RULES
from detections.k8s_checks import K8S_RULES, check_k8s   # noqa: E402  v9.4 Kubernetes
DEFAULT_RULES += K8S_RULES
from containers.rules import CONTAINER_RULES   # noqa: E402  v9.4 containers (raised by containers/ingest.py)
DEFAULT_RULES += CONTAINER_RULES
from epp.service import ALERT_RULES as EPP_RULES   # noqa: E402  v9.20.0 endpoint protection (raised by epp/service.py)
DEFAULT_RULES += EPP_RULES

OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "onenote.exe"}
SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
          "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"}
FAIL = ("fail", "failure", "failed", "denied", "invalid", "error")
OK = ("success", "succeeded", "ok", "accepted")

STATS = {"batches": 0, "events": 0, "alerts": 0, "deduped": 0, "sweeps": 0,
         "last_sweep": None, "last_alert": None, "by_rule": {}}

_RULES: dict = {"at": 0.0, "rules": {}}


async def load_rules(db, force: bool = False) -> dict:
    if not force and time.monotonic() - _RULES["at"] < 30 and _RULES["rules"]:
        return _RULES["rules"]
    rows = (await db.execute(select(DetectionRules))).scalars().all()
    have = {r.rule_id for r in rows}
    missing = [r for r in DEFAULT_RULES if r["rule_id"] not in have]
    if missing:   # first run, or rules added by an upgrade (EMAIL-*, APM-*); existing rows are never touched
        for r in missing:
            db.add(DetectionRules(**{"enabled": True, **r}))   # a rule may ship enabled: False (VPN-PEER-DOWN)
        await db.commit()
        rows = (await db.execute(select(DetectionRules))).scalars().all()
    _RULES["rules"] = {r.rule_id: {"enabled": r.enabled, "severity": r.severity,
                                   "params": dict(r.params or {}), "technique": r.technique,
                                   "name": r.name} for r in rows}
    _RULES["at"] = time.monotonic()
    return _RULES["rules"]


def invalidate_rules():
    _RULES["at"] = 0.0


# ── alert sink with de-duplication ────────────────────────────────────────
async def raise_alert(db, rule_id: str, rule: dict, agent: str, entity: str,
                      detail: str, count: int = 1, category: str = "detection",
                      phase: str = "") -> bool:
    """Store (or de-duplicate into) a security alert and deliver its notification. v9.3: an
    Events allowlist entry with a rule matcher covering this alert drops it (nothing stored) or
    mutes it (stored with muted=true / status "muted", never delivered); returns False then."""
    now = datetime.now(timezone.utc)
    window = int(rule.get("params", {}).get("window_minutes", 30))
    from allowlist.service import check_alert as _allowlisted
    allow = await _allowlisted(rule_id, rule, agent, entity, category)
    if allow is not None and allow.action == "drop":
        STATS["allowlisted"] = STATS.get("allowlisted", 0) + 1
        return False
    is_muted = allow is not None
    existing = (await db.execute(
        select(SecurityAlerts).where(
            SecurityAlerts.rule_id == rule_id, SecurityAlerts.agent_name == agent,
            SecurityAlerts.entity == entity,
            (SecurityAlerts.muted.is_(True) if is_muted else SecurityAlerts.muted.isnot(True)),
            SecurityAlerts.last_seen >= now - timedelta(minutes=max(window, 30)))
        .order_by(SecurityAlerts.last_seen.desc()).limit(1))).scalars().first()
    if existing:
        existing.event_count = max(int(existing.event_count or 0), count)
        existing.last_seen = now
        existing.detail = detail
        STATS["deduped"] += 1
        return False
    if is_muted:
        db.add(SecurityAlerts(
            category=category, rule_id=rule_id, severity=int(rule.get("severity", 3)),
            agent_name=agent, entity=entity, event_count=count, first_seen=now, last_seen=now,
            detail=detail, technique=rule.get("technique"), phase=phase, status="muted",
            muted=True, allowlist_id=allow.id))
        STATS["allowlisted"] = STATS.get("allowlisted", 0) + 1
        return False
    db.add(SecurityAlerts(
        category=category, rule_id=rule_id, severity=int(rule.get("severity", 3)),
        agent_name=agent, entity=entity, event_count=count, first_seen=now, last_seen=now,
        detail=detail, technique=rule.get("technique"), phase=phase, status="new"))
    STATS["alerts"] += 1
    STATS["by_rule"][rule_id] = STATS["by_rule"].get(rule_id, 0) + 1
    STATS["last_alert"] = now.isoformat()
    asyncio.create_task(deliver(rule_id, rule, agent, entity, detail))   # the feature is found from the rule (detections/notify.py)
    return True


# ── auth: brute force ─────────────────────────────────────────────────────
async def check_brute_force(db, rules: dict, agents: set[str]) -> int:
    raised = 0
    r = rules.get("AUTH-BRUTE-FORCE")
    rs = rules.get("AUTH-BRUTE-FORCE-SUCCESS")
    if not (r and r["enabled"]) and not (rs and rs["enabled"]):
        return 0
    win = max(int(r["params"].get("window_minutes", 10)) if r else 10,
              int(rs["params"].get("window_minutes", 15)) if rs else 15)
    since = datetime.now(timezone.utc) - timedelta(minutes=win)
    fail_cond = or_(*[func.lower(AuthEvents.outcome).like(f"%{f}%") for f in FAIL])

    rows = (await db.execute(
        select(AuthEvents.agent_name, AuthEvents.username, AuthEvents.auth_source_ip,
               func.count(), func.max(AuthEvents.timestamp))
        .where(AuthEvents.agent_name.in_(agents), AuthEvents.timestamp >= since, fail_cond)
        .group_by(AuthEvents.agent_name, AuthEvents.username, AuthEvents.auth_source_ip))).all()

    for agent, user, src, n, last in rows:
        entity = f"{user or '?'}@{src or 'local'}"
        if r and r["enabled"] and n >= int(r["params"].get("failures", 8)):
            if await raise_alert(db, "AUTH-BRUTE-FORCE", r, agent, entity,
                                 f"{n} failed logins for {user or 'unknown user'} from {src or 'local'} "
                                 f"in the last {r['params'].get('window_minutes', 10)} min",
                                 count=n, category="authentication", phase="Credential Access"):
                raised += 1
        if rs and rs["enabled"] and n >= int(rs["params"].get("failures", 5)):
            ok = (await db.execute(
                select(func.count()).select_from(AuthEvents).where(
                    AuthEvents.agent_name == agent, AuthEvents.username == user,
                    AuthEvents.timestamp >= last,
                    or_(*[func.lower(AuthEvents.outcome).like(f"%{o}%") for o in OK])))).scalar()
            if ok:
                if await raise_alert(db, "AUTH-BRUTE-FORCE-SUCCESS", rs, agent, entity,
                                     f"Successful login for {user} after {n} failures from {src or 'local'} — "
                                     f"treat as compromised", count=n, category="authentication",
                                     phase="Initial Access"):
                    raised += 1
    return raised


# ── phishing indicators (in-batch) ────────────────────────────────────────
def lure_score(host: str) -> tuple[int, list[str]]:
    host = (host or "").lower().rstrip(".")
    if not host or host.endswith((".local", ".internal", ".lan")):
        return 0, []
    findings = _host_findings(host, None, "@" in host)
    score = sum({"low": 10, "medium": 25, "high": 45, "critical": 70}[f["severity"]] for f in findings)
    reasons = [f["name"] for f in findings]
    # brand-impersonation pattern: known brand word + extra tokens on a non-brand registrable domain
    brands = ("paypal", "microsoft", "office365", "google", "apple", "amazon", "sbi", "hdfc", "icici",
              "axis", "netflix", "dhl", "fedex", "whatsapp")
    labels = host.split(".")
    reg = ".".join(labels[-2:])
    if any(b in host for b in brands) and not any(reg.startswith(b) for b in brands):
        score += 35; reasons.append("Brand name outside its own domain")
    return score, reasons


async def check_phishing_batch(db, rules: dict, agent: str, events: list[dict]) -> int:
    raised = 0
    r = rules.get("PHISH-LURE-DOMAIN")
    if r and r["enabled"]:
        seen = set()
        for ev in events:
            if ev.get("category") != "network":
                continue
            host = str(ev.get("network_dns_query") or "").lower().rstrip(".")
            if not host or host in seen:
                continue
            seen.add(host)
            score, reasons = lure_score(host)
            if score >= int(r["params"].get("min_score", 35)):
                if await raise_alert(db, "PHISH-LURE-DOMAIN", r, agent, host,
                                     f"{ev.get('process_name') or 'a process'} resolved {host} — "
                                     f"{', '.join(reasons)} (score {score})",
                                     category="network", phase="Initial Access"):
                    raised += 1

    r = rules.get("PHISH-OFFICE-SPAWN")
    if r and r["enabled"]:
        for ev in events:
            if ev.get("category") != "process":
                continue
            child = str(ev.get("process_name") or "").lower()
            if child not in SHELLS:
                continue
            parent = str(ev.get("process_parent_name") or "").lower()
            if not parent and ev.get("process_ppid"):
                row = (await db.execute(
                    select(ProcessEvents.process_name).where(
                        ProcessEvents.agent_name == agent,
                        ProcessEvents.process_pid == int(ev["process_ppid"]))
                    .order_by(ProcessEvents.timestamp.desc()).limit(1))).scalar()
                parent = str(row or "").lower()
            if parent in OFFICE:
                if await raise_alert(db, "PHISH-OFFICE-SPAWN", r, agent, f"{parent} → {child}",
                                     f"{parent} launched {child}: {str(ev.get('process_command_line') or '')[:160]}",
                                     category="process", phase="Execution"):
                    raised += 1
    return raised


# ── resource anomalies (sweep) ────────────────────────────────────────────
async def check_resources(db, rules: dict) -> int:
    raised = 0
    cpu_up, cpu_dn = rules.get("RESOURCE-CPU-SPIKE"), rules.get("RESOURCE-CPU-DROP")
    mem_up, disk = rules.get("RESOURCE-MEM-SPIKE"), rules.get("RESOURCE-DISK-FULL")
    if not any(x and x["enabled"] for x in (cpu_up, cpu_dn, mem_up, disk)):
        return 0
    base_min = max(int((x or {"params": {}})["params"].get("baseline_minutes", 120)) for x in (cpu_up, cpu_dn, mem_up) if x)
    since = datetime.now(timezone.utc) - timedelta(minutes=base_min)
    rows = (await db.execute(
        select(CapacityMonitoringEvents.agent_name, CapacityMonitoringEvents.cpu_percent,
               CapacityMonitoringEvents.memory_percent, CapacityMonitoringEvents.disk_percent_max,
               CapacityMonitoringEvents.disk_percent, CapacityMonitoringEvents.timestamp)
        .where(CapacityMonitoringEvents.timestamp >= since)
        .order_by(CapacityMonitoringEvents.agent_name, CapacityMonitoringEvents.timestamp))).all()
    by_agent: dict[str, list] = {}
    for a, cpu, mem, dmax, dpct, ts in rows:
        by_agent.setdefault(a, []).append((cpu, mem, dmax if dmax is not None else dpct, ts))

    for agent, samples in by_agent.items():
        if len(samples) < 6:
            continue
        latest = samples[-1]
        hist = samples[:-1]
        for idx, rule, direction, label in ((0, cpu_up, 1, "CPU"), (0, cpu_dn, -1, "CPU"), (1, mem_up, 1, "Memory")):
            if not (rule and rule["enabled"]):
                continue
            vals = [s[idx] for s in hist if s[idx] is not None]
            x = latest[idx]
            if x is None or len(vals) < 5:
                continue
            mean = statistics.fmean(vals)
            sd = statistics.pstdev(vals) if len(vals) > 1 else 0.0
            z = (x - mean) / max(sd, 3.0)
            delta = x - mean
            if direction * z >= float(rule["params"].get("z", 3.0)) and abs(delta) >= float(rule["params"].get("min_delta", 25)):
                rid = "RESOURCE-CPU-SPIKE" if (idx == 0 and direction > 0) else "RESOURCE-CPU-DROP" if idx == 0 else "RESOURCE-MEM-SPIKE"
                if await raise_alert(db, rid, rule, agent, label.lower(),
                                     f"{label} {x:.0f}% vs baseline {mean:.0f}% (±{sd:.0f}) over the last "
                                     f"{rule['params'].get('baseline_minutes', 120)} min — z={z:.1f}",
                                     category="resource", phase="Impact"):
                    raised += 1
        if disk and disk["enabled"] and latest[2] is not None and latest[2] >= float(disk["params"].get("percent", 90)):
            if await raise_alert(db, "RESOURCE-DISK-FULL", disk, agent, "disk",
                                 f"Disk at {latest[2]:.0f}% (threshold {disk['params'].get('percent', 90)}%)",
                                 category="resource", phase="Impact"):
                raised += 1
    return raised


# ── entry points ──────────────────────────────────────────────────────────
async def evaluate_batch(agent: str, events: list[dict]) -> int:
    """Called by the ingest consumer for every flushed batch. Never raises."""
    if not settings.detections_enabled:
        return 0
    try:
        async with get_async_session() as db:
            rules = await load_rules(db)
            STATS["batches"] += 1
            STATS["events"] += len(events)
            n = 0
            n += await check_phishing_batch(db, rules, agent, events)
            if any(e.get("category") == "authentication" for e in events):
                n += await check_brute_force(db, rules, {agent})
            if any(e.get("category") in ("ad_event", "pam_event") for e in events):   # v9.1.1 identity
                n += await check_identity_batch(db, rules, agent, events)
            await db.commit()
            return n
    except Exception as e:                                   # noqa: BLE001
        print(f"[detect] batch evaluation skipped: {e}")
        return 0


async def sweep() -> int:
    async with get_async_session() as db:
        rules = await load_rules(db)
        n = await check_resources(db, rules)
        # brute-force windows for every agent that failed a login recently
        since = datetime.now(timezone.utc) - timedelta(minutes=15)
        agents = {a for (a,) in (await db.execute(
            select(AuthEvents.agent_name).where(AuthEvents.timestamp >= since).distinct())).all()}
        if agents:
            n += await check_brute_force(db, rules, agents)
        n += await check_apm(db, rules, raise_alert)
        n += await check_waf_gateways(db, rules, raise_alert)
        n += await check_compliance(db, rules, raise_alert)        # v9.1
        n += await check_weblogic(db, rules, raise_alert)        # v9.11.0
        from detections.wls_custom import check_custom as _wls_custom   # v9.14.0 alerts a person defined
        n += await _wls_custom(db, raise_alert)
        n += await check_vpn(db, rules, raise_alert)
        n += await check_vpn_peers(db, rules, raise_alert)
        n += await check_identity(db, rules, raise_alert)        # v9.1.1 identity
        n += await check_cloud(db, rules, raise_alert)        # v9.2
        n += await check_dashboards(db, rules, raise_alert)
        n += await check_vuln(db, rules, raise_alert)        # v9.3 vulnerabilities
        n += await check_k8s(db, rules, raise_alert)        # v9.4 Kubernetes
        await db.commit()
        try:   # v9.18.0: the installation's own threshold rules (Alerts -> a feature -> Custom rules)
            from alerting.service import evaluate_custom as _custom
            n += (await _custom())["raised"]
        except Exception as e:  # noqa: BLE001
            print(f"[detect] custom alert rules: {e!r}")
        STATS["sweeps"] += 1
        STATS["last_sweep"] = datetime.now(timezone.utc).isoformat()
        return n


async def run():
    print(f"[detect] real-time detection engine started (sweep every {settings.detections_sweep_seconds}s)")
    while True:
        try:
            await sweep()
        except asyncio.CancelledError:
            raise
        except Exception as e:                               # noqa: BLE001
            print(f"[detect] sweep skipped: {e}")
        await asyncio.sleep(settings.detections_sweep_seconds)
