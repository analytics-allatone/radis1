"""Evidence-based compliance engine (v8.8).

Every control in the built-in library is either

* **automated** — an evaluator reads data the platform actually has (agent
  inventory and heartbeat, endpoint posture reports, USB / auth events, brute-
  force detections, syslog / WAF / email-security configuration, console users,
  retention settings) and returns a verdict with the evidence it used: which
  agents, which data, observed when, and the coverage gaps (agents that did not
  report, sources that are not configured); or
* **manual** — no automatic source exists. It is shown as "Manual — attach
  evidence"; a person can upload evidence with an attestation (who, when, valid
  until). An attestation is recorded and reported but NEVER turns into "pass".

Verdicts: pass | partial | fail | not_assessed (automated, but no data to judge)
| manual. A control only passes on positive evidence covering everything in scope.

`evaluate(trigger)` writes regulatory_sources / compliance_controls (engine =
"evidence-v1"), a compliance_report_runs row and the deviation diff
(NEW / REOPENED / UNCHANGED / CLOSED against the previous run). It runs at
startup, every COMPLIANCE_EVAL_MINUTES, shortly after a posture report arrives,
and on POST /compliance/evaluate. It never runs while the dev-only sample data
flag is on, so sample rows and real results are never mixed.

Clause references cite the section of the RBI document (Annex 1 of the 2016
Cyber Security Framework circular; chapters of the 2023 IT Governance Master
Direction). The `origin_excerpt` texts are RADIS summaries, not quotations.
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Awaitable, Callable, Optional

from sqlalchemy import select, func, text, desc

from core.settings import settings
from db.db import get_async_session
from models.agent_model import Agents
from models.compliance_model import (AgentPosture, Assets, ComplianceAttestations, ComplianceControls,
                                     ComplianceDeviations, ComplianceReportRuns, RegulatorySources)

ENGINE = "evidence-v1"
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

SOURCES = [
    dict(code="RBI-CSF-2016", kind="framework", issuer="Reserve Bank of India",
         name="RBI Cyber Security Framework in Banks — Annex 1: Baseline Cyber Security and Resilience Requirements",
         version="DBS.CO/CSITE/BC.11/33.01.001/2015-16 (2 June 2016)",
         source_url="https://www.rbi.org.in/Scripts/NotificationUser.aspx?Id=10435"),
    dict(code="RBI-ITGOV-2023", kind="framework", issuer="Reserve Bank of India",
         name="RBI Master Direction on Information Technology Governance, Risk, Controls and Assurance Practices",
         version="7 November 2023 (effective 1 April 2024)",
         source_url="https://www.rbi.org.in/"),
    dict(code="DPDP-2023", kind="statute", issuer="Government of India (MeitY)",
         name="Digital Personal Data Protection Act, 2023 — security safeguards",
         version="Act 2023", source_url="https://www.meity.gov.in/"),
]
RBI_SOURCES = ("RBI-CSF-2016", "RBI-ITGOV-2023")


# ═════════════════════════════════ context ═════════════════════════════════════
def _ts(dt) -> Optional[str]:
    return dt.isoformat() if dt else None


def _aware(dt):
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


@dataclass
class Ctx:
    db: object
    now: datetime
    agents: list = field(default_factory=list)            # Agents rows in scope
    posture: dict = field(default_factory=dict)           # agent_name -> AgentPosture
    telemetry: dict = field(default_factory=dict)         # agent_name -> last event time (24 h)
    cache: dict = field(default_factory=dict)
    patches: dict = field(default_factory=dict)           # v9.1 agent_name -> PatchInventory (fresh ones only)
    os_bench: dict = field(default_factory=dict)          # v9.1 agent_name -> latest OsComplianceResults

    def fresh_posture(self, agent: str):
        p = self.posture.get(agent)
        if not p:
            return None
        if _aware(p.received_at) < self.now - timedelta(days=settings.compliance_posture_stale_days):
            return None
        return p


@dataclass
class Result:
    verdict: str
    reason: str
    evidence: list = field(default_factory=list)
    agent_results: list = field(default_factory=list)
    gaps: list = field(default_factory=list)
    in_scope: Optional[int] = None
    compliant: Optional[int] = None


def ev(type_, label, value, status="info", observed_at=None) -> dict:
    return {"type": type_, "label": label, "value": value, "status": status,
            "observed_at": observed_at if isinstance(observed_at, str) or observed_at is None else _ts(observed_at)}


async def q(db, sql: str, params: dict | None = None) -> Optional[list]:
    """Run one read inside a savepoint: a missing table or column yields None
    instead of aborting the evaluation transaction."""
    try:
        async with db.begin_nested():
            return (await db.execute(text(sql), params or {})).all()
    except Exception as e:                                          # noqa: BLE001
        print(f"[compliance] query skipped ({str(e).splitlines()[0][:120]})")
        return None


async def load_ctx(db) -> Ctx:
    now = datetime.now(timezone.utc)
    agents = [a for a in (await db.execute(select(Agents).order_by(Agents.agent_name))).scalars().all()
              if a.deactivated_at is None and (a.status or "") not in ("removed", "uninstalled")]
    posture = {p.agent_name: p for p in (await db.execute(select(AgentPosture))).scalars().all()}
    telemetry: dict[str, datetime] = {}
    since = now - timedelta(hours=24)
    for table in ("network_events", "process_events", "auth_events", "capacity_monitoring_events"):
        rows = await q(db, f"SELECT agent_name, max(timestamp) FROM {table} "
                           f"WHERE timestamp >= :s GROUP BY agent_name", {"s": since}) or []
        for name, at in rows:
            at = _aware(at)
            if name and at and (name not in telemetry or at > telemetry[name]):
                telemetry[name] = at
    ctx = Ctx(db=db, now=now, agents=agents, posture=posture, telemetry=telemetry)
    # v9.1: patch inventory (6-hourly) and the latest OS benchmark judgement per agent
    try:
        from models.compliance_model import PatchInventory
        stale = now - timedelta(days=settings.compliance_posture_stale_days)
        ctx.patches = {r.agent_name: r for r in (await db.execute(select(PatchInventory))).scalars().all()
                       if r.received_at and _aware(r.received_at) >= stale}
    except Exception as e:                                          # noqa: BLE001 — table missing on an old DB
        print(f"[compliance] patch inventory skipped ({str(e).splitlines()[0][:120]})")
    try:
        from compliance.os_report import latest_per_agent
        async with db.begin_nested():
            ctx.os_bench = await latest_per_agent(db)
    except Exception as e:                                          # noqa: BLE001
        print(f"[compliance] OS benchmark results skipped ({str(e).splitlines()[0][:120]})")
    return ctx


# ═════════════════════════ fleet (per-agent) evaluation ════════════════════════
PostureCheck = Callable[[dict, object], Optional[tuple]]


def fleet(ctx: Ctx, check: PostureCheck, *, what: str, applies: Callable[[dict], bool] = None,
          scope_label: str = "agents") -> Result:
    """Run `check(posture_dict, agent_row)` → ("pass"|"fail", detail) | None (no data)
    on every agent's fresh posture. Agents without a fresh report are coverage gaps."""
    results, gaps_no_report, out_of_scope = [], [], []
    for a in ctx.agents:
        p = ctx.fresh_posture(a.agent_name)
        if p is None:
            stale = ctx.posture.get(a.agent_name)
            results.append({"agent": a.agent_name, "status": "no_data",
                            "detail": (f"posture report is stale (last {_ts(stale.received_at)})" if stale
                                       else "no posture report yet (agent v8.8 posture collector)"),
                            "observed_at": _ts(stale.received_at) if stale else None})
            gaps_no_report.append(a.agent_name)
            continue
        data = dict(p.posture or {})
        if a.agent_name in ctx.patches:                             # v9.1: the patch collector's richer facts
            data["patch_inventory"] = ctx.patches[a.agent_name]
        if applies is not None and not applies(data):
            out_of_scope.append(a.agent_name)
            continue
        r = check(data, a)
        if r is None:
            results.append({"agent": a.agent_name, "status": "no_data",
                            "detail": f"the posture report has no {what} data"
                                      + (f" ({'; '.join(f'{k}: {v}' for k, v in (data.get('errors') or {}).items())[:160]})"
                                         if data.get("errors") else ""),
                            "observed_at": _ts(p.collected_at)})
            continue
        results.append({"agent": a.agent_name, "status": r[0], "detail": r[1], "observed_at": _ts(p.collected_at)})

    passed = [r for r in results if r["status"] == "pass"]
    failed = [r for r in results if r["status"] == "fail"]
    nodata = [r for r in results if r["status"] == "no_data"]
    gaps = []
    if not ctx.agents:
        gaps.append("No agents are enrolled — install the RADIS-Agent on in-scope machines.")
    if gaps_no_report:
        gaps.append(f"{len(gaps_no_report)} agent(s) have not sent a posture report in "
                    f"{settings.compliance_posture_stale_days} days: {', '.join(gaps_no_report[:12])}"
                    + (" …" if len(gaps_no_report) > 12 else "")
                    + " — deploy agent v8.8 (posture collector) and keep it online.")
    other_nodata = [r["agent"] for r in nodata if r["agent"] not in gaps_no_report]
    if other_nodata:
        gaps.append(f"{len(other_nodata)} agent(s) reported no {what} data: {', '.join(other_nodata[:12])}.")
    in_scope = len(results)
    if in_scope == 0:
        reason = (f"No {scope_label} in scope." if ctx.agents else "No agents enrolled.")
        if out_of_scope:
            reason = f"No {scope_label} in scope ({len(out_of_scope)} agent(s) are not {scope_label})."
        return Result("not_assessed", reason, gaps=gaps, in_scope=0, compliant=0,
                      evidence=[ev("live_observation", "Scope", reason)])
    if not passed and not failed:
        verdict, reason = "not_assessed", f"No {what} data from any {scope_label[:-1] if scope_label.endswith('s') else scope_label} yet."
    elif not failed and not nodata:
        verdict = "pass"
        reason = (f"The only {scope_label[:-1] if scope_label.endswith('s') else scope_label} in scope meets the requirement."
                  if len(passed) == 1 else f"All {len(passed)} {scope_label} meet the requirement.")
    elif not passed:
        verdict, reason = "fail", f"{len(failed)} of {in_scope} {scope_label} fail" + (f"; {len(nodata)} without data" if nodata else "") + "."
    else:
        verdict = "partial"
        reason = f"{len(passed)} of {in_scope} {scope_label} meet the requirement; {len(failed)} fail" + (f", {len(nodata)} without data" if nodata else "") + "."
    evidence = [ev("live_observation", f"{what.capitalize()} — per agent",
                   f"{len(passed)} pass · {len(failed)} fail · {len(nodata)} no data"
                   + (f" · {len(out_of_scope)} not in scope" if out_of_scope else ""),
                   "pass" if verdict == "pass" else "fail" if failed else "info",
                   max((r["observed_at"] for r in results if r["observed_at"]), default=None))]
    for r in failed[:15]:
        evidence.append(ev("config", r["agent"], r["detail"], "fail", r["observed_at"]))
    return Result(verdict, reason, evidence, results, gaps, in_scope, len(passed))


# ═══════════════════════════════ posture checks ════════════════════════════════
def chk_antivirus(p, a):
    av = p.get("antivirus")
    if not av:
        return None
    prods = av.get("products") or []
    good = [x for x in prods if x.get("enabled") and x.get("up_to_date") is not False and x.get("realtime") is not False]
    edr = av.get("edr_processes") or []
    if good or edr:
        names = sorted({x.get("name") for x in good if x.get("name")} | set(edr))
        return "pass", "active: " + ", ".join(names)
    if not prods:
        return "fail", "no anti-malware / EDR product found"
    return "fail", "; ".join(
        f"{x.get('name')}: {'on' if x.get('enabled') else 'OFF'}"
        + (", signatures out of date" if x.get("up_to_date") is False else "")
        + (", real-time protection OFF" if x.get("realtime") is False else "")
        + (f", signatures {x.get('signature_age_days')} d old" if x.get("signature_age_days") is not None else "")
        for x in prods)[:250]


def chk_firewall(p, a):
    fw = p.get("firewall")
    if not fw or fw.get("enabled") is None:
        return None
    return ("pass" if fw["enabled"] else "fail"), str(fw.get("detail") or ("enabled" if fw["enabled"] else "disabled"))[:250]


def chk_patch_inventory(inv, a):
    """v9.1: judge from the patch inventory (PatchInventory row) — pending security updates, reboot, last install."""
    lim = settings.compliance_patch_max_age_days
    now = datetime.now(timezone.utc)
    issues = []
    if inv.pending_security:
        issues.append(f"{inv.pending_security} security update(s) pending" + (f" ({inv.pending_critical} critical)" if inv.pending_critical else ""))
    age = (now - _aware(inv.last_install_at)).days if inv.last_install_at else None
    if age is not None and age > lim:
        issues.append(f"newest patch is {age} days old (limit {lim})")
    if inv.reboot_pending and inv.reboot_since and (now - _aware(inv.reboot_since)).days > 7:
        issues.append(f"reboot pending for {(now - _aware(inv.reboot_since)).days} days")
    if inv.pending_total is None and inv.pending_security is None:
        err = (inv.errors or {}).get("pending")
        if age is None:
            return None
        issues.append("pending updates unknown" + (f" ({str(err)[:80]})" if err else ""))
    last = f"last install {inv.last_install_at.date().isoformat() if inv.last_install_at else 'unknown'}"
    extra = f"; {inv.pending_total} update(s) pending in total" if inv.pending_total else ""
    if issues:
        return "fail", "; ".join(issues) + f" — {last}{extra} (patch inventory {inv.scanned_at.date().isoformat() if inv.scanned_at else ''})"
    return "pass", f"no pending security updates, {last}" + (f" ({age} d ago)" if age is not None else "") + extra + " — patch inventory"


def chk_patch(p, a):
    inv = p.get("patch_inventory")                                  # v9.1 patch collector (preferred)
    if inv is not None:
        r = chk_patch_inventory(inv, a)
        if r is not None:
            return r
    pt = p.get("patching")
    if not pt:
        return None
    age, sec, pend = pt.get("patch_age_days"), pt.get("pending_security"), pt.get("pending_updates")
    if age is None and sec is None:
        return None
    lim = settings.compliance_patch_max_age_days
    issues = []
    if sec:
        issues.append(f"{sec} security update(s) pending")
    if age is not None and age > lim:
        issues.append(f"newest patch is {age} days old (limit {lim})")
    last = f"last patch {pt.get('last_patch_at', '')[:10]}" + (f" ({pt.get('last_patch_id')})" if pt.get("last_patch_id") else "")
    extra = f"; {pend} update(s) pending" if pend else ""
    if issues:
        return "fail", "; ".join(issues) + f" — {last}{extra}"
    return "pass", f"{last}, {age} d ago" + (extra if not sec else "")


def chk_encryption(p, a):
    de = p.get("disk_encryption")
    if not de or de.get("system_volume_encrypted") is None:
        return None
    m = "BitLocker" if de.get("method") == "bitlocker" else "LUKS"
    if de["system_volume_encrypted"]:
        return "pass", f"system volume protected by {m}"
    return "fail", f"system volume not encrypted ({m})" + (f": {de.get('detail')}" if de.get("detail") else "")


def is_workstation(p) -> bool:
    return ((p.get("os") or {}).get("product_type") == "workstation")


def chk_admins(p, a):
    ad = p.get("admins")
    if not ad or ad.get("members") is None:
        return None
    extra = ad.get("non_builtin_users") or []
    if extra:
        return "fail", f"end users with local administrator rights: {', '.join(extra[:10])}"
    return "pass", "only built-in / domain administrative accounts in Administrators"


def chk_password(p, a):
    pp = p.get("password_policy")
    if not pp or all(pp.get(k) is None for k in ("min_length", "max_age_days", "lockout_threshold")):
        return None
    issues = []
    ml, mx, lo = pp.get("min_length"), pp.get("max_age_days"), pp.get("lockout_threshold")
    if ml is None or ml < settings.compliance_min_password_length:
        issues.append(f"minimum length {ml if ml is not None else 'not set'} (< {settings.compliance_min_password_length})")
    if pp.get("complexity") is False:
        issues.append("complexity not enforced")
    if mx is None or mx <= 0 or mx > settings.compliance_max_password_age_days:
        issues.append(f"maximum age {'never expires' if not mx or mx <= 0 or mx >= 99999 else f'{mx} d'} (> {settings.compliance_max_password_age_days} d)")
    if not lo or lo > settings.compliance_lockout_max_attempts:
        issues.append(f"account lockout {'off' if not lo else f'after {lo} attempts'} (needs 1–{settings.compliance_lockout_max_attempts})")
    summary = f"min length {ml}, complexity {'on' if pp.get('complexity') else 'off'}, max age {mx}, lockout {lo or 'off'} ({pp.get('source')})"
    if pp.get("note"):
        summary += f"; {pp['note']}"
    return ("fail", "; ".join(issues) + f" — {summary}") if issues else ("pass", summary)


def chk_screen_lock(p, a):
    sl = p.get("screen_lock")
    if not sl:
        return None
    t, lim = sl.get("timeout_seconds"), settings.compliance_session_lock_max_seconds
    if t and sl.get("secure") and t <= lim:
        return "pass", f"locks after {t} s ({sl.get('source')})"
    if t and t > lim:
        return "fail", f"locks only after {t} s (limit {lim} s) ({sl.get('source')})"
    return "fail", f"{sl.get('source') or 'no inactivity lock configured'}"


def chk_remote(p, a):
    ra = p.get("remote_access")
    if not ra:
        return None
    if p.get("os_family") == "linux":
        if not ra.get("ssh_installed"):
            return "pass", "no SSH server installed"
        v = (ra.get("ssh_permit_root_login") or "").lower()
        if not v:
            return None
        return ("pass" if v == "no" else "fail"), f"sshd PermitRootLogin {v} ({ra.get('ssh_source')})"
    if ra.get("rdp_enabled") is None:
        return None
    if not ra["rdp_enabled"]:
        return "pass", "Remote Desktop disabled"
    return ("pass", "Remote Desktop enabled with Network Level Authentication") if ra.get("rdp_nla") \
        else ("fail", "Remote Desktop enabled WITHOUT Network Level Authentication")


def chk_usb(p, a):
    u = p.get("usb_storage")
    if not u or u.get("blocked") is None:
        return None
    if u.get("blocked") or u.get("write_blocked"):
        return "pass", f"removable storage restricted ({u.get('detail')})"[:250]
    return "fail", "USB mass storage is not restricted"


def chk_time(p, a):
    t = p.get("time_sync")
    if not t or t.get("synchronized") is None:
        return None
    return ("pass" if t["synchronized"] else "fail"), f"{'synchronised' if t['synchronized'] else 'NOT synchronised'} ({t.get('source')})"


def chk_hardening(p, a):
    h = p.get("hardening")
    if not h:
        return None
    issues, checked = [], []
    if p.get("os_family") == "windows":
        if h.get("smb1_enabled") is not None:
            checked.append("SMBv1")
            if h["smb1_enabled"]:
                issues.append("SMBv1 server enabled")
        if h.get("guest_enabled") is not None:
            checked.append("Guest account")
            if h["guest_enabled"]:
                issues.append("Guest account enabled")
    else:
        if h.get("selinux"):
            checked.append("SELinux")
            if h["selinux"].lower() != "enforcing":
                issues.append(f"SELinux {h['selinux']}")
        if h.get("auditd_running") is not None:
            checked.append("auditd")
            if not h["auditd_running"]:
                issues.append("auditd not running")
    if not checked:
        return None
    return ("fail", "; ".join(issues)) if issues else ("pass", f"checked: {', '.join(checked)}")


async def eval_os_bench(ctx: Ctx) -> Result:
    """v9.1: every agent's latest OS benchmark score must reach COMPLIANCE_OS_BENCH_MIN_SCORE."""
    lim = settings.compliance_os_bench_min_score
    results, missing = [], []
    for a in ctx.agents:
        r = ctx.os_bench.get(a.agent_name)
        if r is None or r.score is None:
            missing.append(a.agent_name)
            results.append({"agent": a.agent_name, "status": "no_data", "observed_at": _ts(r.ts) if r else None,
                            "detail": "no OS benchmark judgement yet (agent v9.1 posture collector)" if r is None
                            else f"nothing could be judged ({r.unknown} unknown checks)"})
            continue
        fails = [x.get("id") for x in (r.results or []) if x.get("result") == "fail"]
        ok = r.score >= lim
        results.append({"agent": a.agent_name, "status": "pass" if ok else "fail", "observed_at": _ts(r.ts),
                        "detail": f"score {r.score:.0f}% ({r.passed} pass, {r.failed} fail, {r.unknown} unknown)"
                                  + (f": {', '.join(fails[:6])}" + (" …" if len(fails) > 6 else "") if fails else "")})
    passed = [x for x in results if x["status"] == "pass"]
    failed = [x for x in results if x["status"] == "fail"]
    gaps = []
    if not ctx.agents:
        gaps.append("No agents are enrolled — install the RADIS-Agent on in-scope machines.")
    if missing:
        gaps.append(f"{len(missing)} agent(s) have no OS benchmark judgement: {', '.join(missing[:12])}"
                    + (" …" if len(missing) > 12 else "") + " — deploy agent v9.1 and keep it online.")
    if not ctx.agents:
        return Result("not_assessed", "No agents enrolled.", gaps=gaps, in_scope=0, compliant=0)
    if not passed and not failed:
        return Result("not_assessed", "No OS benchmark judgement from any agent yet.", gaps=gaps, in_scope=len(results), compliant=0,
                      agent_results=results)
    if failed and not passed:
        verdict, reason = "fail", f"{len(failed)} of {len(results)} agents score below {lim}%."
    elif failed or missing:
        verdict, reason = "partial", f"{len(passed)} of {len(results)} agents reach {lim}%; {len(failed)} below" + (f", {len(missing)} without data" if missing else "") + "."
    else:
        verdict, reason = "pass", f"All {len(passed)} agents score {lim}% or more on the OS benchmark."
    evid = [ev("live_observation", "OS benchmark — per agent", f"{len(passed)} pass · {len(failed)} fail · {len(missing)} no data",
               "pass" if verdict == "pass" else "fail" if failed else "info",
               max((x["observed_at"] for x in results if x["observed_at"]), default=None))]
    for x in failed[:15]:
        evid.append(ev("config", x["agent"], x["detail"], "fail", x["observed_at"]))
    return Result(verdict, reason, evid, results, gaps, len(results), len(passed))



def posture_eval(check, what, **kw) -> Callable[[Ctx], Awaitable[Result]]:
    async def run(ctx: Ctx) -> Result:
        return fleet(ctx, check, what=what, **kw)
    return run


# ═══════════════════════════ non-posture evaluators ════════════════════════════
async def eval_inventory(ctx: Ctx) -> Result:
    if not ctx.agents:
        return Result("not_assessed", "No agents enrolled — the inventory has no automatic source.",
                      gaps=["No agents are enrolled — install the RADIS-Agent on in-scope machines."], in_scope=0, compliant=0)
    res, ok = [], 0
    for a in ctx.agents:
        p = ctx.fresh_posture(a.agent_name)
        os_name = ((p.posture or {}).get("os") or {}).get("name") if p else None
        online = (a.status == "active" and a.is_active) or a.agent_name in ctx.telemetry
        if online and p:
            ok += 1
            res.append({"agent": a.agent_name, "status": "pass",
                        "detail": f"{a.host_name or a.agent_name} · {os_name or a.os} · {a.main_ip or ''}".strip(" ·"),
                        "observed_at": _ts(p.received_at)})
        elif not online:
            res.append({"agent": a.agent_name, "status": "fail",
                        "detail": f"agent {a.status or 'not reporting'} — inventory facts not current",
                        "observed_at": _ts(ctx.telemetry.get(a.agent_name))})
        else:
            res.append({"agent": a.agent_name, "status": "no_data",
                        "detail": "online, but no posture report (OS build, patches) yet", "observed_at": None})
    n = len(ctx.agents)
    fails = sum(1 for r in res if r["status"] == "fail")
    nod = sum(1 for r in res if r["status"] == "no_data")
    verdict = "pass" if ok == n else ("fail" if ok == 0 and fails else "partial" if ok else "not_assessed")
    gaps = []
    if nod:
        gaps.append(f"{nod} agent(s) online without a posture report — deploy agent v8.8.")
    gaps.append("Assets without an agent (network devices, appliances, cloud services) are not discovered automatically — "
                "register them or attach an inventory export as evidence.")
    by_os: dict[str, int] = {}
    for a in ctx.agents:
        by_os[(a.os or "unknown").lower()] = by_os.get((a.os or "unknown").lower(), 0) + 1
    return Result(verdict, f"{ok} of {n} enrolled endpoints are online with a current posture report.",
                  [ev("live_observation", "Enrolled agents", f"{n} ({', '.join(f'{k} {v}' for k, v in sorted(by_os.items()))})",
                      "info", ctx.now),
                   ev("live_observation", "Online with current inventory facts", f"{ok}/{n}",
                      "pass" if ok == n else "fail", ctx.now)],
                  res, gaps, n, ok)


async def eval_monitoring(ctx: Ctx) -> Result:
    if not ctx.agents:
        return Result("not_assessed", "No agents enrolled.", gaps=["No agents are enrolled."], in_scope=0, compliant=0)
    res = []
    for a in ctx.agents:
        at = ctx.telemetry.get(a.agent_name)
        res.append({"agent": a.agent_name, "status": "pass" if at else "fail",
                    "detail": f"telemetry received {_ts(at)}" if at else f"no events in 24 h (status {a.status or 'unknown'})",
                    "observed_at": _ts(at)})
    ok = sum(1 for r in res if r["status"] == "pass")
    n = len(res)
    verdict = "pass" if ok == n else "fail" if ok == 0 else "partial"
    ev_ = [ev("live_observation", "Agents sending telemetry (24 h)", f"{ok}/{n}", "pass" if ok == n else "fail", ctx.now),
           ev("config", "Real-time detection engine", "enabled" if settings.detections_enabled else "DISABLED (DETECTIONS_ENABLED=false)",
              "pass" if settings.detections_enabled else "fail", ctx.now)]
    if not settings.detections_enabled:
        verdict = "fail" if verdict != "pass" else "partial"
    silent = [r["agent"] for r in res if r["status"] == "fail"]
    gaps = [f"{len(silent)} agent(s) sent no events in 24 h: {', '.join(silent[:12])}."] if silent else []
    return Result(verdict, f"{ok} of {n} agents delivered security telemetry in the last 24 h.", ev_, res, gaps, n, ok)


async def eval_auth_monitoring(ctx: Ctx) -> Result:
    db, now = ctx.db, ctx.now
    since7, since30 = now - timedelta(days=7), now - timedelta(days=30)
    auth_agents = dict((await db.execute(text(
        "SELECT agent_name, max(timestamp) FROM auth_events "
        "WHERE timestamp >= :s GROUP BY agent_name"), {"s": since7})).all())
    failed = (await db.execute(text(
        "SELECT count(*) FROM auth_events WHERE timestamp >= :s "
        "AND lower(outcome) IN ('failure','failed','fail')"), {"s": since30})).scalar() or 0
    bf = (await db.execute(text(
        "SELECT status, count(*), min(first_seen) FROM security_alerts WHERE rule_id LIKE 'AUTH-BRUTE-FORCE%' "
        "AND last_seen >= :s GROUP BY status"), {"s": since30})).all()
    open_old = (await db.execute(text(
        "SELECT count(*) FROM security_alerts WHERE rule_id LIKE 'AUTH-BRUTE-FORCE%' AND status IN ('new','open') "
        "AND first_seen < :s"), {"s": since7})).scalar() or 0
    res = []
    for a in ctx.agents:
        at = auth_agents.get(a.agent_name)
        res.append({"agent": a.agent_name, "status": "pass" if at else "fail",
                    "detail": f"authentication events received (last {_ts(_aware(at))})" if at else "no authentication events in 7 days",
                    "observed_at": _ts(_aware(at))})
    n, ok = len(res), sum(1 for r in res if r["status"] == "pass")
    bf_total = sum(c for _, c, _ in bf)
    evid = [ev("log", "Agents shipping authentication logs (7 d)", f"{ok}/{n}", "pass" if n and ok == n else "fail", now),
            ev("log", "Failed logins recorded (30 d)", f"{failed}", "info", now),
            ev("detection", "Brute-force detections (30 d)",
               f"{bf_total} — " + (", ".join(f"{s or 'new'}: {c}" for s, c, _ in bf) or "none raised"), "info", now),
            ev("config", "Real-time detection engine", "enabled" if settings.detections_enabled else "DISABLED",
               "pass" if settings.detections_enabled else "fail", now)]
    gaps = []
    if not n:
        return Result("not_assessed", "No agents enrolled.", evid, [], ["No agents are enrolled."], 0, 0)
    if open_old:
        evid.append(ev("detection", "Brute-force detections open > 7 days", f"{open_old} not reviewed", "fail", now))
    silent = [r["agent"] for r in res if r["status"] == "fail"]
    if silent:
        gaps.append(f"No authentication logs from {len(silent)} agent(s): {', '.join(silent[:12])}.")
    if ok == n and settings.detections_enabled and not open_old:
        verdict = "pass"
    elif ok == 0 or not settings.detections_enabled:
        verdict = "fail"
    else:
        verdict = "partial"
    reason = (f"{ok} of {n} agents ship authentication logs; brute-force detection "
              f"{'on' if settings.detections_enabled else 'OFF'}; {bf_total} brute-force detection(s) in 30 d"
              + (f", {open_old} open for more than 7 days" if open_old else "") + ".")
    return Result(verdict, reason, evid, res, gaps, n, ok)


async def eval_usb(ctx: Ctx) -> Result:
    r = fleet(ctx, chk_usb, what="removable-media restriction")
    rows = (await ctx.db.execute(text(
        "SELECT agent_name, count(*), count(DISTINCT usb_serial_number), max(timestamp) "
        "FROM usb_events WHERE timestamp >= :s GROUP BY agent_name"),
        {"s": ctx.now - timedelta(days=30)})).all()
    if rows:
        r.evidence.append(ev("log", "USB activity monitored (30 d)",
                             "; ".join(f"{a}: {n} event(s), {d} device(s)" for a, n, d, _ in rows[:10]), "info",
                             max(_aware(x[3]) for x in rows)))
    else:
        r.evidence.append(ev("log", "USB activity monitored (30 d)", "no USB events recorded", "info", ctx.now))
    return r


async def eval_retention(ctx: Ctx) -> Result:
    need = settings.compliance_log_retention_min_days
    ts = bool(await q(ctx.db, "SELECT 1 FROM pg_extension WHERE extname='timescaledb'"))
    if settings.timescale_enabled and ts:
        days = settings.event_retention_days
        value = f"TimescaleDB retention policy drops events after {days} days (EVENT_RETENTION_DAYS)"
        ok = days >= need
    else:
        days = None
        value = "no retention policy active (plain PostgreSQL) — events are kept until deleted"
        ok = True
    o = await q(ctx.db, "SELECT min(timestamp) FROM auth_events")
    oldest = _aware(o[0][0]) if o else None
    evid = [ev("config", "Event retention", value, "pass" if ok else "fail", ctx.now),
            ev("config", "Required minimum", f"{need} days (COMPLIANCE_LOG_RETENTION_MIN_DAYS)", "info", ctx.now)]
    if oldest:
        evid.append(ev("log", "Oldest authentication event held", f"{_ts(oldest)[:10]} ({(ctx.now - oldest).days} days)", "info", ctx.now))
    gaps = ["Tamper protection / off-site copies of the log store are not verified automatically — attach backup evidence."]
    if ok:
        return Result("pass", f"Security events are retained {'for ' + str(days) + ' days' if days else 'without expiry'} (≥ {need} required).", evid, [], gaps)
    return Result("fail", f"Events are dropped after {days} days; at least {need} are required — set EVENT_RETENTION_DAYS={need} or more.", evid, [], gaps)


async def eval_syslog(ctx: Ctx) -> Result:
    rows = (await ctx.db.execute(text(
        "SELECT name, vendor, ip, enabled, status, last_seen FROM syslog_sources "
        "WHERE name NOT LIKE 'SAMPLE%' AND COALESCE(notes,'') NOT LIKE 'SAMPLE%'"))).all()
    enabled = [r for r in rows if r.enabled]
    if not enabled:
        return Result("not_assessed", "No firewall / network device sends syslog to RADIS.",
                      [ev("config", "Syslog sources", "none registered", "fail", ctx.now)], [],
                      ["Point perimeter firewalls' syslog at the RADIS collector (XDR → Firewalls)."], 0, 0)
    day = ctx.now - timedelta(hours=24)
    res = []
    for r in enabled:
        ls = _aware(r.last_seen)
        res.append({"agent": f"{r.name} ({r.ip})", "status": "pass" if ls and ls >= day else "fail",
                    "detail": f"{r.vendor}, last log {_ts(ls) or 'never'}", "observed_at": _ts(ls)})
    ok = sum(1 for x in res if x["status"] == "pass")
    fw24 = (await ctx.db.execute(text("SELECT count(*) FROM firewall_events WHERE timestamp >= :s"), {"s": day})).scalar() or 0
    verdict = "pass" if ok == len(res) else "fail" if ok == 0 else "partial"
    return Result(verdict, f"{ok} of {len(res)} firewall/syslog sources delivered logs in the last 24 h.",
                  [ev("log", "Firewall events received (24 h)", str(fw24), "pass" if fw24 else "fail", ctx.now)]
                  + [ev("config", x["agent"], x["detail"], x["status"], x["observed_at"]) for x in res[:10]],
                  res, [f"{len(res) - ok} source(s) silent for 24 h."] if ok < len(res) else [], len(res), ok)


async def eval_waf(ctx: Ctx) -> Result:
    rows = (await ctx.db.execute(text(
        "SELECT name, hostname, mode, updated_at FROM waf_sites WHERE hostname NOT LIKE '%.guardlynx.in' "
        "AND name NOT LIKE 'SAMPLE%'"))).all()
    if not rows:
        return Result("not_assessed", "No web application is published through the RADIS WAF.",
                      [ev("config", "WAF sites", "none configured", "fail", ctx.now)], [],
                      ["Publish internet-facing applications through the WAF gateway (WAF → Sites)."], 0, 0)
    res = [{"agent": r.hostname, "status": "pass" if r.mode == "enforce" else "fail",
            "detail": f"mode {r.mode}", "observed_at": _ts(_aware(r.updated_at))} for r in rows]
    ok = sum(1 for x in res if x["status"] == "pass")
    verdict = "pass" if ok == len(res) else "fail" if ok == 0 else "partial"
    return Result(verdict, f"{ok} of {len(res)} WAF-protected sites are in enforce (blocking) mode.",
                  [ev("config", x["agent"], x["detail"], x["status"], x["observed_at"]) for x in res[:15]],
                  res, ["Applications not published through the WAF are not visible to this check."], len(res), ok)


async def eval_email(ctx: Ctx) -> Result:
    rows = (await ctx.db.execute(text(
        "SELECT name, kind, enabled, status, last_success_at, last_error FROM email_connectors"))).all()
    enabled = [r for r in rows if r.enabled]
    if not enabled:
        return Result("not_assessed", "No mail source is connected to RADIS email security.",
                      [ev("config", "Email connectors", "none enabled", "fail", ctx.now)], [],
                      ["Connect Microsoft 365, Google Workspace or the mail server (XDR → Email)."], 0, 0)
    day = ctx.now - timedelta(hours=24)
    res = []
    for r in enabled:
        ls = _aware(r.last_success_at)
        good = r.status == "ok" and ls and ls >= day
        res.append({"agent": f"{r.name} ({r.kind})", "status": "pass" if good else "fail",
                    "detail": f"status {r.status}, last success {_ts(ls) or 'never'}" + (f", error: {r.last_error[:80]}" if r.last_error and not good else ""),
                    "observed_at": _ts(ls)})
    ok = sum(1 for x in res if x["status"] == "pass")
    verdict = "pass" if ok == len(res) else "fail" if ok == 0 else "partial"
    return Result(verdict, f"{ok} of {len(res)} mail connectors scanned mail successfully in the last 24 h.",
                  [ev("config", x["agent"], x["detail"], x["status"], x["observed_at"]) for x in res], res, [], len(res), ok)


async def eval_console_mfa(ctx: Ctx) -> Result:
    rows = (await ctx.db.execute(text(
        "SELECT email, role, two_fa_enabled FROM users WHERE COALESCE(is_active, true) "
        "AND role IN ('super_admin','admin','analyst')"))).all()
    if not rows:
        return Result("not_assessed", "No privileged console users.", [], [], [], 0, 0)
    res = [{"agent": r.email, "status": "pass" if r.two_fa_enabled else "fail",
            "detail": f"{r.role}: two-factor {'on' if r.two_fa_enabled else 'OFF'}", "observed_at": _ts(ctx.now)} for r in rows]
    ok = sum(1 for x in res if x["status"] == "pass")
    verdict = "pass" if ok == len(res) else "fail" if ok == 0 else "partial"
    return Result(verdict, f"{ok} of {len(res)} privileged console users have two-factor authentication enabled.",
                  [ev("config", "RADIS console users (admin/analyst)", f"{ok}/{len(res)} with 2FA",
                      "pass" if verdict == "pass" else "fail", ctx.now)]
                  + [ev("config", x["agent"], x["detail"], "fail") for x in res if x["status"] == "fail"][:10],
                  res, ["Only the RADIS console is checked; MFA on servers, VPN and core banking needs separate evidence."],
                  len(res), ok)


async def eval_capacity(ctx: Ctx) -> Result:
    rows = dict((r[0], r[1:]) for r in (await ctx.db.execute(text(
        "SELECT agent_name, max(timestamp), avg(cpu_percent), avg(memory_percent), max(disk_percent_max) "
        "FROM capacity_monitoring_events WHERE timestamp >= :s GROUP BY agent_name"),
        {"s": ctx.now - timedelta(hours=24)})).all())
    if not ctx.agents:
        return Result("not_assessed", "No agents enrolled.", gaps=["No agents are enrolled."], in_scope=0, compliant=0)
    res = []
    for a in ctx.agents:
        r = rows.get(a.agent_name)
        if not r:
            res.append({"agent": a.agent_name, "status": "fail", "detail": "no capacity metrics in 24 h", "observed_at": None})
            continue
        last, cpu, mem, disk = r
        hot = [f"{k} {v:.0f}%" for k, v in (("CPU avg", cpu), ("memory avg", mem), ("disk max", disk)) if v is not None and v >= 90]
        res.append({"agent": a.agent_name, "status": "pass",
                    "detail": f"CPU avg {cpu or 0:.0f}%, memory avg {mem or 0:.0f}%, disk max {disk or 0:.0f}%"
                              + (f" — near capacity: {', '.join(hot)}" if hot else ""),
                    "observed_at": _ts(_aware(last))})
    ok = sum(1 for x in res if x["status"] == "pass")
    verdict = "pass" if ok == len(res) else "fail" if ok == 0 else "partial"
    hot = [x for x in res if "near capacity" in x["detail"]]
    evid = [ev("log", "Agents reporting capacity metrics (24 h)", f"{ok}/{len(res)}", "pass" if verdict == "pass" else "fail", ctx.now)]
    evid += [ev("log", x["agent"], x["detail"], "info", x["observed_at"]) for x in hot[:10]]
    return Result(verdict, f"Capacity is monitored on {ok} of {len(res)} agents" + (f"; {len(hot)} near capacity." if hot else "."),
                  evid, res, [], len(res), ok)


# ═══════════════════════════════ control library ═══════════════════════════════
@dataclass
class Control:
    control_id: str
    source: str
    category: str
    severity: str
    title: str
    requirement: str
    clause: str
    summary: str
    sources: list
    evaluator: Optional[Callable[[Ctx], Awaitable[Result]]] = None
    manual_evidence: Optional[str] = None       # what to attach when manual


def _P(check, what, **kw):
    return posture_eval(check, what, **kw)


CSF = "RBI CSF 2016, Annex 1"
ITG = "RBI IT Governance Master Direction 2023"
LIBRARY: list[Control] = [
    # ── RBI Cyber Security Framework, Annex 1 ────────────────────────────────
    Control("RBI-CSF-01-INVENTORY", "RBI-CSF-2016", "Asset inventory", "high",
            "Up-to-date inventory of IT assets",
            "Every endpoint and server in scope is inventoried with current OS and network facts.",
            f"{CSF} §1 — Inventory Management of Business IT Assets",
            "Summary: maintain an up-to-date inventory of business IT assets and their details.",
            ["agents (enrolment, status, host, IP)", "agent posture: OS name/build"], eval_inventory),
    Control("RBI-CSF-02-WHITELIST", "RBI-CSF-2016", "Application control", "high",
            "Prevent execution of unauthorised software",
            "Only authorised software may run (application whitelisting / AppLocker / WDAC).",
            f"{CSF} §2 — Preventing execution of unauthorised software",
            "Summary: maintain a list of authorised software and prevent installation/execution of unauthorised software.",
            [], None, "AppLocker/WDAC policy export or whitelisting tool report, with the date it was reviewed."),
    Control("RBI-CSF-03-ENV", "RBI-CSF-2016", "Physical & environmental", "medium",
            "Environmental controls for data centre and IT infrastructure",
            "Physical access, power, fire and environmental protection for IT infrastructure.",
            f"{CSF} §3 — Environmental Controls", "Summary: protect IT infrastructure against environmental threats.",
            [], None, "Latest data-centre audit / facility inspection report."),
    Control("RBI-CSF-04-FIREWALL", "RBI-CSF-2016", "Network security", "high",
            "Host firewall enabled on every endpoint",
            "The host firewall is on for every network profile on every managed endpoint.",
            f"{CSF} §4 — Network Management and Security", "Summary: boundary defences and segmentation, including host firewalls.",
            ["agent posture: Windows Firewall profiles / firewalld, ufw, nftables, iptables"], _P(chk_firewall, "host firewall")),
    Control("RBI-CSF-04-PERIMETER", "RBI-CSF-2016", "Network security", "high",
            "Perimeter firewall logs collected and monitored",
            "Every perimeter firewall / network security device sends its logs for central monitoring.",
            f"{CSF} §4 — Network Management and Security (with §16 log monitoring)",
            "Summary: monitor network boundary devices and their logs.",
            ["syslog sources", "firewall events (24 h)"], eval_syslog),
    Control("RBI-CSF-05-BASELINE", "RBI-CSF-2016", "Secure configuration", "medium",
            "Baseline secure configuration on endpoints",
            "Insecure legacy services are off (SMBv1, Guest account) and OS security modules are on (SELinux enforcing, auditd).",
            f"{CSF} §5 — Secure Configuration",
            "Summary: document and apply baseline security configurations to all categories of devices.",
            ["agent posture: SMBv1, Guest account, SELinux, auditd"], _P(chk_hardening, "baseline hardening")),
    Control("RBI-CSF-06-WAF", "RBI-CSF-2016", "Application security", "high",
            "Internet-facing applications protected by a web application firewall",
            "Every internet-facing web application is published through the WAF in blocking (enforce) mode.",
            f"{CSF} §6 — Application Security Life Cycle", "Summary: secure internet-facing applications, including WAF protection.",
            ["WAF sites and their mode"], eval_waf),
    Control("RBI-CSF-07-PATCH", "RBI-CSF-2016", "Patch management", "critical",
            "Operating-system patches applied promptly",
            f"No pending security updates, and the newest OS patch is at most {settings.compliance_patch_max_age_days} days old "
            "(COMPLIANCE_PATCH_MAX_AGE_DAYS).",
            f"{CSF} §7 — Patch/Vulnerability & Change Management",
            "Summary: follow a documented risk-based strategy for applying patches and fixing vulnerabilities.",
            ["patch inventory (agent v9.1): pending security / critical updates, last install, reboot pending",
             "agent posture: Windows hotfixes / Windows Update history", "agent posture: rpm/dpkg install times, pending (security) updates"],
            _P(chk_patch, "patch")),
    Control("RBI-CSF-05-OSBENCH", "RBI-CSF-2016", "Secure configuration", "high",
            "Endpoints meet the OS hardening benchmark",
            f"Every agent scores at least {settings.compliance_os_bench_min_score}% on the RADIS OS benchmark (CIS Level 1 aligned "
            "checks: anti-malware, firewall, encryption, UAC/SELinux, SSH, audit policy, password and lockout policy, logging, "
            "legacy protocols) — COMPLIANCE_OS_BENCH_MIN_SCORE.",
            f"{CSF} §5 — Secure Configuration (baseline standards)",
            "Summary: document and apply baseline security configurations to all categories of devices.",
            ["OS benchmark judgements (Compliance → OS compliance)"], eval_os_bench),
    Control("RBI-CSF-08-ADMIN", "RBI-CSF-2016", "Access control", "high",
            "No administrative rights for end users on workstations",
            "On end-user workstations only built-in / domain administrative accounts are members of local Administrators.",
            f"{CSF} §8 — User Access Control / Management",
            "Summary: disallow administrative rights on end-user workstations; grant access on a need-to-know basis.",
            ["agent posture: local Administrators members (Windows workstations)"],
            _P(chk_admins, "local administrator", applies=is_workstation, scope_label="Windows workstations")),
    Control("RBI-CSF-08-PASSWORD", "RBI-CSF-2016", "Access control", "high",
            "Password and account-lockout policy enforced",
            "Minimum length, complexity, maximum age and account lockout meet the bank's policy "
            "(COMPLIANCE_MIN_PASSWORD_LENGTH, COMPLIANCE_MAX_PASSWORD_AGE_DAYS, COMPLIANCE_LOCKOUT_MAX_ATTEMPTS).",
            f"{CSF} §8 — User Access Control / Management",
            "Summary: implement strong password and authentication controls.",
            ["agent posture: secedit / net accounts", "agent posture: login.defs, pwquality, faillock"],
            _P(chk_password, "password policy")),
    Control("RBI-CSF-08-SESSION", "RBI-CSF-2016", "Access control", "medium",
            "Inactive sessions lock automatically",
            f"Sessions lock after at most {settings.compliance_session_lock_max_seconds} s of inactivity (screen saver lock / shell TMOUT).",
            f"{CSF} §8 — User Access Control / Management", "Summary: protect unattended sessions.",
            ["agent posture: machine inactivity limit, screen-saver lock, TMOUT"], _P(chk_screen_lock, "session lock")),
    Control("RBI-CSF-08-REMOTE", "RBI-CSF-2016", "Access control", "high",
            "Privileged remote access hardened",
            "SSH does not allow direct root login; Remote Desktop requires Network Level Authentication.",
            f"{CSF} §8 — User Access Control / Management", "Summary: control and monitor privileged / remote administrative access.",
            ["agent posture: sshd PermitRootLogin, RDP / NLA"], _P(chk_remote, "remote access")),
    Control("RBI-CSF-08-CONSOLE-MFA", "RBI-CSF-2016", "Access control", "critical",
            "Multi-factor authentication for security-console administrators",
            "Every admin / analyst account of the RADIS console has two-factor authentication enabled.",
            f"{CSF} §8 — User Access Control / Management", "Summary: strong authentication for privileged access.",
            ["console users (role, two-factor)"], eval_console_mfa),
    Control("RBI-CSF-09-CUSTAUTH", "RBI-CSF-2016", "Customer authentication", "high",
            "Authentication framework for customers", "Customer-facing channels use adequate authentication (e.g. MFA / OTP).",
            f"{CSF} §9 — Authentication Framework for Customers", "Summary: implement authentication frameworks for customer transactions.",
            [], None, "Channel authentication design / last review sign-off."),
    Control("RBI-CSF-10-MAIL", "RBI-CSF-2016", "Email security", "high",
            "Secure mail and anti-phishing scanning in place",
            "Inbound mail of the bank is scanned for phishing and malware.",
            f"{CSF} §10 — Secure mail and messaging systems; §14 — Anti-Phishing",
            "Summary: secure mail systems and defend against phishing.",
            ["email-security connectors (status, last successful scan)"], eval_email),
    Control("RBI-CSF-11-VENDOR", "RBI-CSF-2016", "Third-party risk", "high",
            "Vendor risk management", "Vendors handling bank data or systems are risk-assessed and contractually bound.",
            f"{CSF} §11 — Vendor Risk Management", "Summary: manage risks from third-party service providers.",
            [], None, "Vendor risk register / latest assessments."),
    Control("RBI-CSF-12-USB", "RBI-CSF-2016", "Removable media", "high",
            "Removable media restricted",
            "USB mass storage is blocked (or write-blocked) on endpoints by policy; usage is monitored.",
            f"{CSF} §12 — Removable Media", "Summary: define and implement restrictions on the use of removable media.",
            ["agent posture: USBSTOR / removable-storage policy, usb-storage blacklist", "USB events (30 d)"], eval_usb),
    Control("RBI-CSF-13-ANTIMALWARE", "RBI-CSF-2016", "Threat defence", "critical",
            "Anti-malware / EDR active and up to date on every endpoint",
            "An anti-malware or EDR product is running with real-time protection and current signatures.",
            f"{CSF} §13 — Advanced Real-time Threat Defence and Management",
            "Summary: anti-malware with behavioural detection on all categories of devices.",
            ["agent posture: Defender status, SecurityCenter2 products, running EDR processes"], _P(chk_antivirus, "anti-malware")),
    Control("RBI-CSF-13-MONITORING", "RBI-CSF-2016", "Threat defence", "high",
            "Every endpoint delivers real-time security telemetry",
            "Each enrolled agent sent events in the last 24 h and the real-time detection engine is on.",
            f"{CSF} §13 — Advanced Real-time Threat Defence and Management", "Summary: real-time monitoring of endpoints.",
            ["agent heartbeat / events (24 h)", "detection engine setting"], eval_monitoring),
    Control("RBI-CSF-15-ENCRYPTION", "RBI-CSF-2016", "Data protection", "high",
            "Endpoint disks encrypted",
            "The system volume of every endpoint is encrypted (BitLocker / LUKS).",
            f"{CSF} §15 — Data Leak Prevention Strategy", "Summary: protect data at rest and prevent data leakage.",
            ["agent posture: BitLocker volumes / LUKS on the root volume"], _P(chk_encryption, "disk encryption")),
    Control("RBI-CSF-16-LOGMON", "RBI-CSF-2016", "Logging & monitoring", "high",
            "Authentication logs collected and brute-force attempts detected",
            "Every endpoint ships authentication logs; brute-force detection runs and its alerts are reviewed within 7 days.",
            f"{CSF} §16 — Maintenance, Monitoring, and Analysis of Audit Logs",
            "Summary: collect, monitor and analyse audit logs to detect attacks.",
            ["auth events (7 d / 30 d)", "AUTH-BRUTE-FORCE detections"], eval_auth_monitoring),
    Control("RBI-CSF-17-RETENTION", "RBI-CSF-2016", "Logging & monitoring", "medium",
            "Audit logs retained long enough",
            f"Security events are retained for at least {settings.compliance_log_retention_min_days} days "
            "(COMPLIANCE_LOG_RETENTION_MIN_DAYS; CERT-In's April 2022 direction requires 180 days).",
            f"{CSF} §17 — Audit Log Settings", "Summary: configure audit logging and retain logs.",
            ["EVENT_RETENTION_DAYS / TimescaleDB retention policy"], eval_retention),
    Control("RBI-CSF-17-TIMESYNC", "RBI-CSF-2016", "Logging & monitoring", "medium",
            "Endpoint clocks synchronised", "Every endpoint synchronises its clock with a reference time source so logs correlate.",
            f"{CSF} §17 — Audit Log Settings", "Summary: accurate time stamps on audit logs.",
            ["agent posture: w32time / timedatectl, chrony, ntpstat"], _P(chk_time, "time synchronisation")),
    Control("RBI-CSF-18-VAPT", "RBI-CSF-2016", "Vulnerability management", "high",
            "Vulnerability assessment, penetration testing and red-team exercises",
            "VA/PT is performed periodically on critical systems and findings are closed.",
            f"{CSF} §18 — Vulnerability Assessment, Penetration Test and Red Team Exercises",
            "Summary: periodic VA/PT and red-team exercises.", [], None, "Latest VA/PT report and closure tracker."),
    Control("RBI-CSF-19-IR", "RBI-CSF-2016", "Incident response", "critical",
            "Incident response and management", "A cyber crisis management plan exists and is exercised.",
            f"{CSF} §19 — Incident Response & Management", "Summary: incident response, including the cyber crisis management plan.",
            [], None, "Cyber crisis management plan and the last drill record."),
    Control("RBI-CSF-20-TXMON", "RBI-CSF-2016", "Fraud monitoring", "high",
            "Risk-based transaction monitoring", "Transactions are monitored with risk-based rules.",
            f"{CSF} §20 — Risk based transaction monitoring", "Summary: risk-based monitoring of transactions.",
            [], None, "Fraud-monitoring system rule review / report."),
    Control("RBI-CSF-22-FORENSICS", "RBI-CSF-2016", "Incident response", "medium",
            "Forensic readiness", "Forensic capability (in-house or contracted) is available.",
            f"{CSF} §22 — Forensics", "Summary: forensic investigation capability.", [], None,
            "Forensics retainer / procedure."),
    Control("RBI-CSF-23-AWARENESS", "RBI-CSF-2016", "Awareness", "medium",
            "User, employee and management awareness", "Staff complete cyber-security awareness training.",
            f"{CSF} §23 — User / Employee / Management Awareness", "Summary: awareness programmes for staff.",
            [], None, "Training completion report."),
    Control("RBI-CSF-24-CUSTEDU", "RBI-CSF-2016", "Awareness", "low",
            "Customer education and awareness", "Customers are informed about safe banking practices.",
            f"{CSF} §24 — Customer Education and Awareness", "Summary: customer awareness campaigns.",
            [], None, "Campaign material / schedule."),
    # ── RBI IT Governance Master Direction 2023 ─────────────────────────────
    Control("RBI-ITGOV-STRATEGY", "RBI-ITGOV-2023", "IT governance", "high",
            "Board-approved IT strategy and IT Strategy Committee",
            "An IT Strategy Committee of the Board operates and reviews IT/cyber risk.",
            f"{ITG}, Chapter II — IT Governance", "Summary: board-level IT governance structures and their functioning.",
            [], None, "IT Strategy Committee minutes / charter."),
    Control("RBI-ITGOV-INVENTORY", "RBI-ITGOV-2023", "IT services management", "high",
            "IT asset inventory maintained", "IT assets are inventoried with current configuration facts.",
            f"{ITG}, Chapter III — IT Infrastructure & Services Management",
            "Summary: maintain an inventory of IT assets.", ["agents", "agent posture: OS"], eval_inventory),
    Control("RBI-ITGOV-PATCH", "RBI-ITGOV-2023", "Change & patch management", "critical",
            "Patch management", "Patches are applied within the bank's defined timelines.",
            f"{ITG}, Chapter III — change and patch management",
            "Summary: documented change and patch management.",
            ["patch inventory (agent v9.1)", "agent posture: patch age / pending updates"], _P(chk_patch, "patch")),
    Control("RBI-ITGOV-CHANGE", "RBI-ITGOV-2023", "Change & patch management", "medium",
            "Production changes approved", "Changes to production follow an approved change record.",
            f"{ITG}, Chapter III — change and patch management", "Summary: controlled changes to production.",
            [], None, "Change-advisory records for the period."),
    Control("RBI-ITGOV-CAPACITY", "RBI-ITGOV-2023", "Capacity management", "medium",
            "Capacity of IT systems monitored", "CPU, memory and disk utilisation of systems is monitored continuously.",
            f"{ITG}, Chapter III — capacity management", "Summary: monitor capacity and performance of IT systems.",
            ["capacity metrics from agents (24 h)"], eval_capacity),
    Control("RBI-ITGOV-AUDITTRAIL", "RBI-ITGOV-2023", "Audit trails", "high",
            "Audit trails retained", f"Security events are retained for at least {settings.compliance_log_retention_min_days} days.",
            f"{ITG}, Chapter III — audit trails", "Summary: systems maintain and retain audit trails.",
            ["EVENT_RETENTION_DAYS"], eval_retention),
    Control("RBI-ITGOV-ACCESS", "RBI-ITGOV-2023", "Information security", "high",
            "Strong authentication for privileged users", "Privileged users of security systems use multi-factor authentication.",
            f"{ITG}, Chapter IV — Information & Cyber Security", "Summary: access control and strong authentication.",
            ["console users (two-factor)"], eval_console_mfa),
    Control("RBI-ITGOV-ENDPOINT", "RBI-ITGOV-2023", "Information security", "critical",
            "Endpoint protection", "Anti-malware / EDR protects every endpoint.",
            f"{ITG}, Chapter IV — Information & Cyber Security", "Summary: protect endpoints against malware.",
            ["agent posture: anti-malware"], _P(chk_antivirus, "anti-malware")),
    Control("RBI-ITGOV-BCP", "RBI-ITGOV-2023", "Resilience", "critical",
            "Business continuity, backups and DR drills",
            "Backups of critical systems are taken and restore-tested; DR drills are performed.",
            f"{ITG}, Chapter V — Business Continuity and Disaster Recovery",
            "Summary: BCP/DR policy, backups and periodic drills.", [], None,
            "Backup job report, last restore test and last DR drill record (backups are not visible to RADIS)."),
    Control("RBI-ITGOV-ISAUDIT", "RBI-ITGOV-2023", "Assurance", "high",
            "Information systems audit", "Risk-based IS audit is performed and findings tracked.",
            f"{ITG}, Chapter VI — Information Systems Audit", "Summary: independent IS audit function.",
            [], None, "Latest IS audit report and action-taken report."),
    Control("RBI-ITGOV-VENDOR", "RBI-ITGOV-2023", "Third-party risk", "high",
            "Third-party arrangements governed", "IT services from third parties are covered by agreements and reviewed.",
            f"{ITG}, Chapter III — third-party arrangements", "Summary: govern IT third-party arrangements.",
            [], None, "Vendor register and last review."),
    # ── DPDP Act 2023 ────────────────────────────────────────────────────────
    Control("DPDP-8-5-ENCRYPTION", "DPDP-2023", "Data protection", "high",
            "Personal data on endpoints encrypted at rest", "System volumes holding personal data are encrypted.",
            "DPDP Act 2023 §8(5) — reasonable security safeguards", "Summary: protect personal data with reasonable security safeguards.",
            ["agent posture: BitLocker / LUKS"], _P(chk_encryption, "disk encryption")),
    Control("DPDP-8-5-ACCESS", "DPDP-2023", "Data protection", "high",
            "Access to systems with personal data controlled", "Password and lockout policy enforced on endpoints.",
            "DPDP Act 2023 §8(5) — reasonable security safeguards", "Summary: access control as a security safeguard.",
            ["agent posture: password policy"], _P(chk_password, "password policy")),
    Control("DPDP-8-5-MONITORING", "DPDP-2023", "Data protection", "high",
            "Access to personal data monitored", "Authentication logs are collected and brute-force attempts detected.",
            "DPDP Act 2023 §8(5) — reasonable security safeguards", "Summary: monitoring as a security safeguard.",
            ["auth events", "brute-force detections"], eval_auth_monitoring),
    Control("DPDP-8-6-BREACH", "DPDP-2023", "Incident response", "critical",
            "Personal data breach intimation", "A procedure to inform the Board and affected Data Principals of a breach exists and is tested.",
            "DPDP Act 2023 §8(6) — intimation of personal data breach", "Summary: intimate breaches to the Board and Data Principals.",
            [], None, "Breach-notification procedure and last tabletop exercise."),
    Control("DPDP-8-7-ERASURE", "DPDP-2023", "Data protection", "medium",
            "Erasure when the purpose is served", "Personal data is erased when no longer needed.",
            "DPDP Act 2023 §8(7) — erasure of personal data", "Summary: erase personal data once the purpose is served.",
            [], None, "Retention schedule and deletion job evidence."),
]
BY_ID = {c.control_id: c for c in LIBRARY}


# ════════════════════════════════ attestations ═════════════════════════════════
async def attestations_by_control(db) -> dict[str, list]:
    rows = (await db.execute(select(ComplianceAttestations).where(ComplianceAttestations.revoked_at.is_(None))
                             .order_by(desc(ComplianceAttestations.attested_at)))).scalars().all()
    out: dict[str, list] = {}
    for a in rows:
        out.setdefault(a.control_id, []).append(a)
    return out


def attestation_dict(a) -> dict:
    now = datetime.now(timezone.utc)
    vu = _aware(a.valid_until)
    return {"id": a.id, "control_id": a.control_id, "statement": a.statement,
            "evidence_date": _ts(a.evidence_date), "valid_until": _ts(vu),
            "expired": bool(vu and vu < now), "file_name": a.file_name, "file_type": a.file_type,
            "file_size": a.file_size, "file_sha256": a.file_sha256,
            "attested_by": a.attested_by, "attested_at": _ts(a.attested_at)}


def manual_result(c: Control, atts: list) -> Result:
    valid = [a for a in atts if not (a.valid_until and _aware(a.valid_until) < datetime.now(timezone.utc))]
    evid = [ev("attestation", f"Attested by {a.attested_by}",
               a.statement[:300] + (f" (file: {a.file_name})" if a.file_name else ""), "info", a.attested_at)
            for a in valid[:5]]
    if valid:
        a = valid[0]
        reason = (f"Manual control — attested by {a.attested_by} on {_ts(a.attested_at)[:10]}"
                  + (f", valid until {_ts(a.valid_until)[:10]}" if a.valid_until else "")
                  + ". Reviewed by a person, not verified automatically.")
        gaps = []
    else:
        reason = "Manual — attach evidence. RADIS has no automatic source for this control."
        gaps = [f"No current attestation. Attach: {c.manual_evidence or 'supporting evidence'}"
                + (" (the previous attestation has expired)" if atts else "")]
    return Result("manual", reason, evid, [], gaps)


# ═══════════════════════════════════ engine ════════════════════════════════════
_LOCK = asyncio.Lock()
_DIRTY = asyncio.Event()
LAST: dict = {"at": None, "status": None, "error": None, "summary": None}


def request_evaluation() -> None:
    """Ask the background loop to re-evaluate soon (e.g. a posture report arrived)."""
    try:
        _DIRTY.set()
    except RuntimeError:
        pass


async def _sync_assets(db, ctx: Ctx) -> dict[str, int]:
    """Agents are the inventory's automatic source: one asset per agent."""
    existing = {a.asset_key: a for a in (await db.execute(
        select(Assets).where(Assets.asset_key.in_([a.agent_name for a in ctx.agents] or ["-"])))).scalars().all()}
    for a in ctx.agents:
        p = ctx.posture.get(a.agent_name)
        pd = (p.posture or {}) if p else {}
        osd = pd.get("os") or {}
        cls = {"workstation": "workstation", "server": "server", "domain_controller": "server"}.get(osd.get("product_type"), "server")
        row = existing.get(a.agent_name)
        if row is None:
            row = Assets(asset_key=a.agent_name, display_name=a.host_name or a.agent_name, asset_class=cls,
                         discovered_via="agent", managed=True, agent_name=a.agent_name, tags=["agent"])
            db.add(row)
            existing[a.agent_name] = row
        row.display_name = a.host_name or a.agent_name
        row.asset_class = cls
        row.agent_name = a.agent_name
        row.managed = True
        row.os_family = (osd.get("name") or a.os or "")[:64] or None
        row.os_version = (str(osd.get("build") or osd.get("version") or a.release or ""))[:64] or None
        seen = ctx.telemetry.get(a.agent_name) or (_aware(p.received_at) if p else None)
        if seen:
            row.last_seen = seen
    await db.flush()
    return {k: v.id for k, v in existing.items()}


async def evaluate(trigger: str = "scheduled") -> dict:
    """Evaluate every control from live data and store verdicts, a run and the deviation diff."""
    if settings.demo_seed_active:
        return {"skipped": "COMPLIANCE_DEMO_SEED is on (dev sample data) — the evidence engine does not run"}
    async with _LOCK:
        t0 = time.monotonic()
        async with get_async_session() as db:
            ctx = await load_ctx(db)
            now = ctx.now
            for s in SOURCES:
                row = (await db.execute(select(RegulatorySources).where(RegulatorySources.code == s["code"]))).scalars().first()
                if row is None:
                    row = RegulatorySources(code=s["code"])
                    db.add(row)
                for k, v in s.items():
                    setattr(row, k, v)
                row.sync_status = "builtin"
                row.sync_detail = "RADIS v8.8 control library — evaluated from live evidence"
                row.last_sync_at = now
                row.enabled = True
                row.controls_total = sum(1 for c in LIBRARY if c.source == s["code"])
            await db.flush()
            asset_ids = await _sync_assets(db, ctx)
            atts = await attestations_by_control(db)

            existing = {c.control_id: c for c in (await db.execute(
                select(ComplianceControls).where(ComplianceControls.engine == ENGINE))).scalars().all()}
            results: dict[str, Result] = {}
            memo: dict[int, Result] = {}
            for c in LIBRARY:
                try:
                    if c.evaluator is None:
                        r = manual_result(c, atts.get(c.control_id, []))
                    else:
                        key = id(c.evaluator)
                        r = memo.get(key)
                        if r is None:
                            async with db.begin_nested():
                                r = await c.evaluator(ctx)
                            memo[key] = r
                except Exception as e:                                   # noqa: BLE001
                    print(f"[compliance] {c.control_id} evaluation failed: {e!r}")
                    r = Result("not_assessed", f"Evaluation error: {e}"[:300], gaps=["The evaluator failed; see the API log."])
                results[c.control_id] = r
                row = existing.get(c.control_id)
                if row is None:
                    row = (await db.execute(select(ComplianceControls).where(
                        ComplianceControls.control_id == c.control_id))).scalars().first() or ComplianceControls(control_id=c.control_id)
                    db.add(row)
                row.source_code, row.title, row.category = c.source, c.title, c.category
                row.requirement, row.origin_clause, row.origin_excerpt = c.requirement, c.clause, c.summary
                row.severity, row.verdict, row.verdict_reason = c.severity, r.verdict, r.reason
                row.evidence, row.agent_results, row.coverage_gaps = r.evidence, r.agent_results, r.gaps
                row.evidence_sources = c.sources
                row.automation = "manual" if c.evaluator is None else "automated"
                row.engine = ENGINE
                row.assets_in_scope, row.assets_compliant = r.in_scope, r.compliant
                row.last_assessed_at = now
                row.next_review_at = now + timedelta(minutes=settings.compliance_eval_minutes)
            # controls no longer in the library stop being engine rows
            for cid, row in existing.items():
                if cid not in BY_ID:
                    row.engine = None
            await db.flush()

            counts = {}
            for r in results.values():
                counts[r.verdict] = counts.get(r.verdict, 0) + 1
            run = ComplianceReportRuns(run_at=now, trigger=trigger, status="ok",
                                       summary={"engine": ENGINE, "controls": counts,
                                                "agents": len(ctx.agents),
                                                "agents_with_posture": sum(1 for a in ctx.agents if ctx.fresh_posture(a.agent_name))})
            db.add(run)
            await db.flush()
            diff = await _deviations(db, run, results, asset_ids, now)
            run.summary = {**run.summary, **diff}
            run.duration_ms = int((time.monotonic() - t0) * 1000)
            await db.commit()
            LAST.update({"at": now.isoformat(), "status": "ok", "error": None, "summary": run.summary})
            return {"run_id": run.id, **run.summary, "duration_ms": run.duration_ms}


async def _deviations(db, run, results: dict, asset_ids: dict, now) -> dict:
    """One deviation per failing (control, agent) — or per control for fleet-level
    checks — kept across runs by deviation_key and diffed against the last run."""
    current: dict[str, dict] = {}
    for cid, r in results.items():
        c = BY_ID[cid]
        if r.verdict not in ("fail", "partial"):
            continue
        fails = [x for x in r.agent_results if x["status"] == "fail"]
        if fails:
            for x in fails:
                current[f"{cid}:{x['agent']}"] = {"control_id": cid, "severity": c.severity,
                                                 "asset_id": asset_ids.get(x["agent"]),
                                                 "detail": f"{x['agent']}: {x['detail']}"[:1000]}
        else:
            current[cid] = {"control_id": cid, "severity": c.severity, "asset_id": None, "detail": r.reason[:1000]}

    rows = (await db.execute(select(ComplianceDeviations).join(
        ComplianceControls, ComplianceControls.control_id == ComplianceDeviations.control_id)
        .where(ComplianceControls.engine == ENGINE))).scalars().all()
    by_key: dict[str, ComplianceDeviations] = {}
    for d in rows:                     # newest row per key wins
        if d.deviation_key not in by_key or (d.id or 0) > (by_key[d.deviation_key].id or 0):
            by_key[d.deviation_key] = d
    counts = {"NEW": 0, "REOPENED": 0, "UNCHANGED": 0, "CLOSED": 0}
    for key, cur in current.items():
        d = by_key.get(key)
        if d is None:
            db.add(ComplianceDeviations(deviation_key=key, control_id=cur["control_id"], asset_id=cur["asset_id"],
                                        severity=cur["severity"], state="open", change="NEW", run_id=run.id,
                                        first_seen_run_id=run.id, opened_at=now, detail=cur["detail"], routed_to=[]))
            counts["NEW"] += 1
            continue
        if d.state == "closed":
            d.change, d.reopened_count, d.closed_at = "REOPENED", (d.reopened_count or 0) + 1, None
            d.acknowledged_by = d.acknowledged_at = None
            counts["REOPENED"] += 1
        else:
            d.change = "UNCHANGED"
            counts["UNCHANGED"] += 1
        d.state, d.run_id, d.detail, d.severity, d.asset_id = "open", run.id, cur["detail"], cur["severity"], cur["asset_id"]
    for key, d in by_key.items():
        if key not in current and d.state == "open":
            d.state, d.change, d.closed_at, d.run_id = "closed", "CLOSED", now, run.id
            counts["CLOSED"] += 1
    await db.flush()
    return {"open": len(current), "new": counts["NEW"], "reopened": counts["REOPENED"],
            "closed": counts["CLOSED"], "unchanged": counts["UNCHANGED"]}


async def run() -> None:
    """Background loop: evaluate at startup, every COMPLIANCE_EVAL_MINUTES, and
    ~30 s after a posture report asks for it."""
    await asyncio.sleep(15)
    while True:
        try:
            r = await evaluate("scheduled")
            if r.get("skipped"):
                print(f"[compliance] {r['skipped']}")
            else:
                print(f"[compliance] evaluated {sum(r['controls'].values())} controls "
                      f"({', '.join(f'{k} {v}' for k, v in sorted(r['controls'].items()))}); "
                      f"deviations open {r['open']} (+{r['new']} new, {r['closed']} closed) in {r['duration_ms']} ms")
        except asyncio.CancelledError:
            raise
        except Exception as e:                                       # noqa: BLE001
            LAST.update({"at": datetime.now(timezone.utc).isoformat(), "status": "failed", "error": str(e)[:300]})
            print(f"[compliance] evaluation failed: {e!r}")
        _DIRTY.clear()
        try:
            await asyncio.wait_for(_DIRTY.wait(), timeout=max(5, settings.compliance_eval_minutes) * 60)
            await asyncio.sleep(30)          # let a burst of posture reports land first
        except asyncio.TimeoutError:
            pass
