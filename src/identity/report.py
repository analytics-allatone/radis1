"""Identity report (v9.1.1): domain hygiene + findings as JSON and PDF, on demand (Identity → Report)
and on a schedule (Administration → Policies → Scheduled reports, type `identity`).

Sections: domain overview (DCs, FSMO, replication, dcdiag, SYSVOL, krbtgt age, AdminSDHolder),
password / lockout policy with weak settings, privileged groups and their members (with the changes
since the previous snapshot), risky accounts (stale, never-expiring, AS-REP / Kerberoastable, RC4,
reversible, delegation, old admin passwords), computers (unsupported OS, stale), trusts and GPOs,
identity alerts of the window grouped by rule, Linux PAM posture per host (findings, NOPASSWD, keys),
Entra ID (global admins, MFA, risky users, legacy auth, CA policies). Real data only: a section
without data says what to enable.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from io import BytesIO
from typing import Optional
from xml.sax.saxutils import escape

from sqlalchemy import select, func, desc

from identity import queries as Q
from models.identity_model import PamInventory, EntraConnectors, EntraInventory, EntraSignins
from models.security_alert_model import SecurityAlerts

FINDING_LABEL = {"stale": "no logon > 90 d", "pwd_never_expires": "password never expires", "reversible_encryption": "reversible encryption",
                 "des_only": "DES only", "rc4_only": "RC4 only (no AES)", "asrep_roastable": "no Kerberos pre-auth (AS-REP roastable)",
                 "kerberoastable": "SPN on a user (Kerberoastable)", "locked": "locked out", "pwd_not_required": "password not required",
                 "unconstrained_delegation": "unconstrained delegation", "pwd_older_than_year": "password older than 1 year", "privileged": "privileged",
                 "privileged_stale": "privileged and stale", "unsupported_os": "unsupported OS", "sid_filtering_off": "SID filtering off",
                 "modified_recently": "modified in the last 7 days", "empty_privileged_group": "empty"}
POLICY_LABEL = {"min_length_below_14": "minimum length below 14", "complexity_off": "complexity off", "no_lockout": "no lockout threshold",
                "max_age_over_365_or_never": "maximum age over 365 days or never", "reversible_encryption": "reversible encryption enabled",
                "history_below_12": "history below 12"}


async def build_report(db, domain: Optional[str], days: int = 30) -> dict:
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    ov = await Q.ad_overview(db, domain, days * 24, None)
    rep: dict = {"title": f"Identity report — {ov.get('domain') or 'Active Directory'}", "generated_at": now.isoformat(), "domain": ov.get("domain"),
                 "window_days": days, "overview": ov, "privileged": ov.get("privileged_groups") or [], "risky_accounts": [], "computers": [], "trusts": [],
                 "gpos": [], "policy": {}, "alerts_by_rule": [], "pam": [], "entra": None, "notes": []}
    inv = ov.get("inventory")
    if inv:
        objs = await Q.inventory_objects(db, inv["id"])
        users = [o for o in objs if o["kind"] == "user"]
        risky = [o for o in users if set(o["findings"]) - {"privileged"}]
        risky.sort(key=lambda o: (-("privileged" in o["findings"]), -len(o["findings"]), o["name"] or ""))
        rep["risky_accounts"] = [{"name": o["name"], "privileged": "privileged" in o["findings"], "groups": o["attributes"].get("privileged_groups") or [],
                                  "findings": [FINDING_LABEL.get(f, f) for f in o["findings"] if f != "privileged"], "last_logon": o["attributes"].get("last_logon"),
                                  "pwd_age_days": o["attributes"].get("pwd_age_days"), "enabled": o["attributes"].get("enabled")} for o in risky[:300]]
        rep["computers"] = [{"name": o["name"], "os": o["attributes"].get("os"), "findings": [FINDING_LABEL.get(f, f) for f in o["findings"]],
                             "last_logon": o["attributes"].get("last_logon")} for o in objs if o["kind"] == "computer"][:200]
        rep["trusts"] = [{"name": o["name"], **{k: o["attributes"].get(k) for k in ("direction", "type", "sid_filtering", "selective_auth", "forest_transitive")},
                          "findings": [FINDING_LABEL.get(f, f) for f in o["findings"]]} for o in objs if o["kind"] == "trust"]
        rep["gpos"] = [{"name": o["name"], "modified": o["attributes"].get("modified"), "status": o["attributes"].get("status"),
                        "versions": f"{o['attributes'].get('computer_version')}/{o['attributes'].get('user_version')}",
                        "findings": [FINDING_LABEL.get(f, f) for f in o["findings"]]} for o in objs if o["kind"] == "gpo"][:200]
        pp = (inv["summary"].get("password_policy") or {})
        rep["policy"] = {**pp, "findings": [POLICY_LABEL.get(f, f) for f in (pp.get("findings") or [])], "fine_grained": inv["summary"].get("fine_grained_policies") or []}
    else:
        rep["notes"].append("No Active Directory snapshot yet: install the RADIS-Agent on a domain controller (it runs as LOCAL SYSTEM and sends the "
                            "directory snapshot every 6 hours; Identity → Scan now forces one).")
    rows = (await db.execute(select(SecurityAlerts.rule_id, func.count(), func.max(SecurityAlerts.severity), func.sum(SecurityAlerts.event_count))
                             .where(SecurityAlerts.last_seen >= since, SecurityAlerts.rule_id.like("AD-%") | SecurityAlerts.rule_id.like("PAM-%") | SecurityAlerts.rule_id.like("ENTRA-%"))
                             .group_by(SecurityAlerts.rule_id).order_by(desc(func.max(SecurityAlerts.severity)), desc(func.count())))).all()
    rep["alerts_by_rule"] = [{"rule_id": r, "alerts": n, "severity": sev, "events": int(ev or 0)} for r, n, sev, ev in rows]
    latest = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.last_seen >= since, SecurityAlerts.rule_id.like("AD-%") | SecurityAlerts.rule_id.like("PAM-%") | SecurityAlerts.rule_id.like("ENTRA-%"))
                               .order_by(desc(SecurityAlerts.severity), desc(SecurityAlerts.last_seen)).limit(60))).scalars().all()
    rep["alerts"] = [Q.alert_out(a) for a in latest]
    # PAM
    invs = (await db.execute(select(PamInventory).order_by(PamInventory.agent_name, desc(PamInventory.taken_at)))).scalars().all()
    seen = set()
    for pi in invs:
        if pi.agent_name in seen:
            continue
        seen.add(pi.agent_name)
        s = pi.summary or {}
        rep["pam"].append({"host": pi.host or pi.agent_name, "agent_name": pi.agent_name, "taken_at": Q.iso(pi.taken_at), "os": pi.os, "findings": s.get("findings", 0),
                           "by_severity": s.get("by_severity") or {}, "nopasswd": s.get("nopasswd", 0), "sudoers": s.get("sudoers", 0), "ssh_keys": s.get("ssh_keys", 0),
                           "uid0_extra": s.get("uid0_extra", 0), "empty_password": s.get("empty_password", 0), "locked_out": s.get("locked_out", 0),
                           "top_findings": [f"{f.get('id')}: {f.get('detail')}" for f in (pi.findings or []) if f.get("severity") in ("critical", "high")][:6]})
    if not rep["pam"]:
        rep["notes"].append("No Linux PAM snapshot yet: the Linux agent (9.2.1+) sends one every 6 hours; Identity → Linux (PAM) → Scan now forces one.")
    # Entra
    conns = (await db.execute(select(EntraConnectors).order_by(EntraConnectors.id))).scalars().all()
    if conns:
        ent = []
        for c in conns:
            inv_e = (await db.execute(select(EntraInventory).where(EntraInventory.connector_id == c.id).order_by(desc(EntraInventory.taken_at)).limit(1))).scalars().first()
            s = (inv_e.summary or {}) if inv_e else {}
            ga = next((r for r in ((inv_e.roles if inv_e else None) or []) if (r.get("name") or "").lower() in ("global administrator", "company administrator")), None)
            legacy = (await db.execute(select(func.count()).select_from(EntraSignins).where(EntraSignins.connector_id == c.id, EntraSignins.ts >= since, EntraSignins.legacy_auth.is_(True)))).scalar() or 0
            risky = (await db.execute(select(func.count()).select_from(EntraSignins).where(EntraSignins.connector_id == c.id, EntraSignins.ts >= since, EntraSignins.risk_level.in_(("medium", "high"))))).scalar() or 0
            ent.append({"name": c.name, "tenant": c.tenant_domain or c.tenant_id, "last_sync": Q.iso(c.last_sync), "error": c.error, "global_admins": s.get("global_admins"),
                        "global_admins_without_mfa": s.get("global_admins_without_mfa"), "mfa_readable": s.get("mfa_readable"), "risky_users": s.get("risky_users"),
                        "risk_detections": s.get("risk_detections"), "ca_policies": s.get("ca_policies"), "ca_enabled": s.get("ca_enabled"), "legacy_signins": legacy,
                        "risky_signins": risky, "admins": [m.get("upn") or m.get("name") for m in (ga or {}).get("members") or []][:30],
                        "risk_by_type": s.get("risk_by_type") or {}})
        rep["entra"] = ent
    else:
        rep["notes"].append("No Entra ID connector: Identity → Entra ID → Add connector (app registration with AuditLog.Read.All, Directory.Read.All, IdentityRiskEvent.Read.All).")
    return rep


def summary_text(rep: dict) -> str:
    k = (rep.get("overview") or {}).get("kpis") or {}
    r = (rep.get("overview") or {}).get("risky") or {}
    return (f"{rep['title']}\nDCs {k.get('dcs', 0)} ({k.get('dcs_healthy', 0)} healthy), privileged accounts {k.get('privileged', 0)} "
            f"(+{k.get('privileged_added', 0)} since the previous snapshot), lockouts {k.get('lockouts', 0)} in {rep['window_days']} d, "
            f"risky accounts {r.get('total', 0)}; {sum(a['alerts'] for a in rep['alerts_by_rule'])} identity alert(s) over {len(rep['alerts_by_rule'])} rule(s); "
            f"{len(rep['pam'])} Linux host(s) with a PAM snapshot" + (f"; Entra: {len(rep['entra'])} tenant(s)" if rep.get("entra") else "") + ".")


def build_pdf(rep: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    NAVY, SLATE, MUTED, LINE = (colors.HexColor(x) for x in ("#0C447C", "#3d3d3a", "#73726c", "#D3D1C7"))
    RED, AMBER, GREEN = colors.HexColor("#A32D2D"), colors.HexColor("#854F0B"), colors.HexColor("#3B6D11")
    ss = getSampleStyleSheet()
    st = {"title": ParagraphStyle("t", parent=ss["Title"], fontSize=19, textColor=NAVY, leading=23),
          "sub": ParagraphStyle("s", parent=ss["Normal"], fontSize=9.5, textColor=MUTED, leading=13),
          "h2": ParagraphStyle("h2", parent=ss["Heading2"], fontSize=13, textColor=NAVY, spaceBefore=10, spaceAfter=4),
          "body": ParagraphStyle("b", parent=ss["Normal"], fontSize=8.8, textColor=SLATE, leading=12, spaceAfter=3),
          "cell": ParagraphStyle("c", parent=ss["Normal"], fontSize=7.4, textColor=SLATE, leading=9.4),
          "cellh": ParagraphStyle("ch", parent=ss["Normal"], fontSize=7.4, textColor=colors.white, leading=9.4)}

    def P(t, s="body"):
        return Paragraph(escape(str(t if t is not None else "—")), st[s])

    def C(t, col=None):
        txt = escape(str(t if t is not None else "—"))
        return Paragraph(f'<font color="{col.hexval()}">{txt}</font>' if col else txt, st["cell"])

    def table(head, rows, widths):
        data = [[Paragraph(f"<b>{escape(h)}</b>", st["cellh"]) for h in head]] + rows
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), 0.3, LINE),
                               ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F5F7FA")]),
                               ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3)]))
        return t

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(MUTED)
        canvas.drawString(18 * mm, 10 * mm, f"RADIS — {rep['title']} — generated {rep['generated_at'][:16].replace('T', ' ')} UTC")
        canvas.drawRightString(192 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    W = 174 * mm
    el = [P(rep["title"], "title"), P(f"Generated {rep['generated_at'][:16].replace('T', ' ')} UTC · window {rep['window_days']} days · {summary_text(rep).split(chr(10), 1)[-1]}", "sub"), Spacer(1, 6)]
    for n in rep.get("notes") or []:
        el.append(P(n))
    ov = rep.get("overview") or {}
    inv = ov.get("inventory")
    if inv:
        s = inv["summary"]
        k = ov["kpis"]
        el.append(P("Domain overview", "h2"))
        facts = [["Domain / forest", f"{s.get('domain')} / {s.get('forest') or '—'} ({s.get('domain_mode') or '?'})"],
                 ["Snapshot", f"{inv['taken_at'][:16].replace('T', ' ')} UTC from {inv['agent_name']} ({inv['role'] or '?'}, {inv['source'] or '?'})"],
                 ["Users / computers / groups", f"{k.get('users_total')} / {k.get('computers_total')} / {k.get('groups_total')}"],
                 ["Domain controllers", f"{k.get('dcs')} ({k.get('dcs_healthy')} healthy, {k.get('dcs_failing')} failing or lagging, {k.get('dcs_without_agent')} without agent)"],
                 ["FSMO", ", ".join(f"{a.upper() if a in ('pdc', 'rid') else a.title()}: {b}" for a, b in (s.get("fsmo") or {}).items() if b)],
                 ["Replication", f"{(s.get('replication') or {}).get('partners', 0)} partner(s), {(s.get('replication') or {}).get('failing', 0)} failing, oldest success "
                                 f"{(s.get('replication') or {}).get('oldest_success_hours')} h ago"],
                 ["dcdiag", "ok" if (s.get("dcdiag") or {}).get("ok") else ("failed: " + ", ".join((s.get("dcdiag") or {}).get("failed_tests") or []) if s.get("dcdiag") else "not run")],
                 ["SYSVOL", f"{(s.get('sysvol') or {}).get('engine')} {(s.get('sysvol') or {}).get('state_text') or ''}"],
                 ["krbtgt password age", f"{(s.get('krbtgt') or {}).get('age_days')} days" + (" — rotate (older than 180 days)" if ((s.get("krbtgt") or {}).get("age_days") or 0) > 180 else "")],
                 ["AdminSDHolder ACL", f"{(s.get('adminsdholder') or {}).get('aces')} ACE(s), hash {(s.get('adminsdholder') or {}).get('acl_hash')}"],
                 ["DNS scavenging", "enabled" if (s.get("dns_scavenging") or {}).get("enabled") else "off / unknown"],
                 ["Lockouts in window", f"{k.get('lockouts')} ({k.get('lockouts_users')} accounts" + (f", top {k.get('lockouts_top_user')} ×{k.get('lockouts_top_count')}" if k.get("lockouts_top_user") else "") + ")"]]
        el.append(table(["Fact", "Value"], [[C(a), C(b)] for a, b in facts], [45 * mm, W - 45 * mm]))
        if ov.get("dcs"):
            el.append(P("Domain controllers", "h2"))
            el.append(table(["DC", "Site / OS", "FSMO", "Agent", "Replication", "Logons in window"],
                            [[C(d["name"]), C(f"{d.get('site') or ''} {d.get('os') or ''}"), C(", ".join(d["fsmo"]) or "—"),
                              C(d["agent"]["status"] if d["agent"] else "no agent", None if d["agent"] else AMBER),
                              C({"ok": "ok", "lag": f"{d['replication']['behind_min']} min behind", "fail": f"{d['replication']['failing']} failing", "unknown": "unknown"}[d["replication"]["state"]],
                                RED if d["replication"]["state"] == "fail" else AMBER if d["replication"]["state"] == "lag" else None),
                              C(d.get("logons"))] for d in ov["dcs"]], [40 * mm, 40 * mm, 28 * mm, 20 * mm, 26 * mm, 20 * mm]))
        pol = rep.get("policy") or {}
        el.append(P("Password and lockout policy", "h2"))
        el.append(P(f"Minimum length {pol.get('min_length')}, maximum age {pol.get('max_age_days')} d, history {pol.get('history')}, complexity {'on' if pol.get('complexity') else 'off'}, "
                    f"lockout threshold {pol.get('lockout_threshold')} (duration {pol.get('lockout_duration_min')} min, window {pol.get('lockout_window_min')} min), "
                    f"reversible encryption {'ON' if pol.get('reversible') else 'off'}. {len(pol.get('fine_grained') or [])} fine-grained policies."))
        if pol.get("findings"):
            el.append(Paragraph(f'<font color="{RED.hexval()}"><b>Weak settings:</b> {escape(", ".join(pol["findings"]))}</font>', st["body"]))
        el.append(P("Privileged groups", "h2"))
        el.append(table(["Group", "Members", "Added since previous snapshot", "Removed", "Member names"],
                        [[C(g["name"]), C(g["members"]), C(", ".join(g["added"]) or "—", RED if g["added"] else None), C(", ".join(g["removed"]) or "—", GREEN if g["removed"] else None),
                          C(", ".join(g["member_names"][:12]) + ("…" if len(g["member_names"]) > 12 else ""))] for g in rep["privileged"]], [34 * mm, 16 * mm, 36 * mm, 30 * mm, W - 116 * mm]))
        el.append(P(f"Risky accounts ({len(rep['risky_accounts'])})", "h2"))
        if rep["risky_accounts"]:
            el.append(table(["Account", "Privileged", "Findings", "Last logon", "Password age"],
                            [[C(a["name"]), C("yes" if a["privileged"] else "", RED if a["privileged"] else None), C(", ".join(a["findings"])),
                              C((a.get("last_logon") or "never")[:10]), C(f"{a.get('pwd_age_days')} d" if a.get("pwd_age_days") is not None else "—")] for a in rep["risky_accounts"][:120]],
                            [38 * mm, 18 * mm, W - 38 * mm - 18 * mm - 24 * mm - 22 * mm, 24 * mm, 22 * mm]))
        else:
            el.append(P("No account with a finding."))
        bad_comp = [c for c in rep["computers"] if c["findings"]]
        if bad_comp:
            el.append(P(f"Computers with findings ({len(bad_comp)})", "h2"))
            el.append(table(["Computer", "OS", "Findings", "Last logon"], [[C(c["name"]), C(c["os"]), C(", ".join(c["findings"])), C((c.get("last_logon") or "never")[:10])] for c in bad_comp[:80]],
                            [40 * mm, 60 * mm, W - 124 * mm, 24 * mm]))
        if rep["trusts"]:
            el.append(P("Trusts", "h2"))
            el.append(table(["Trust", "Direction", "Type", "SID filtering", "Selective auth", "Findings"],
                            [[C(t["name"]), C(t.get("direction")), C(t.get("type")), C("on" if t.get("sid_filtering") else "OFF", None if t.get("sid_filtering") else RED),
                              C("on" if t.get("selective_auth") else "off"), C(", ".join(t["findings"]) or "—")] for t in rep["trusts"]], [44 * mm, 24 * mm, 20 * mm, 22 * mm, 22 * mm, W - 132 * mm]))
        recent = [g for g in rep["gpos"] if g["findings"]]
        el.append(P(f"Group Policy objects ({len(rep['gpos'])}, {len(recent)} modified in the last 7 days)", "h2"))
        if recent:
            el.append(table(["GPO", "Modified", "Versions (computer/user)", "Status"], [[C(g["name"]), C((g.get("modified") or "")[:16].replace("T", " ")), C(g["versions"]), C(g.get("status"))] for g in recent[:40]],
                            [70 * mm, 34 * mm, 40 * mm, W - 144 * mm]))
    el.append(PageBreak())
    el.append(P(f"Identity alerts in the last {rep['window_days']} days", "h2"))
    if rep["alerts_by_rule"]:
        el.append(table(["Rule", "Alerts", "Max severity", "Events"], [[C(a["rule_id"]), C(a["alerts"]), C(a["severity"], RED if (a["severity"] or 0) >= 5 else AMBER if (a["severity"] or 0) >= 4 else None), C(a["events"])]
                                                                      for a in rep["alerts_by_rule"]], [60 * mm, 20 * mm, 26 * mm, W - 106 * mm]))
        el.append(Spacer(1, 6))
        el.append(table(["Last seen", "Rule", "Where", "Detail"], [[C((a["last_seen"] or "")[:16].replace("T", " ")), C(a["rule_id"]), C(a["agent_name"]), C(a["detail"])] for a in rep["alerts"][:60]],
                        [26 * mm, 40 * mm, 30 * mm, W - 96 * mm]))
    else:
        el.append(P("No identity alert in the window."))
    el.append(P(f"Linux PAM posture ({len(rep['pam'])} hosts)", "h2"))
    if rep["pam"]:
        el.append(table(["Host", "Snapshot", "Findings (crit/high)", "sudoers / NOPASSWD", "SSH keys", "UID-0 extra / empty pw / locked", "Top findings"],
                        [[C(h["host"]), C((h.get("taken_at") or "")[:16].replace("T", " ")),
                          C(f"{h['findings']} ({(h['by_severity'] or {}).get('critical', 0)}/{(h['by_severity'] or {}).get('high', 0)})", RED if (h['by_severity'] or {}).get('critical') else None),
                          C(f"{h['sudoers']} / {h['nopasswd']}", RED if h["nopasswd"] else None), C(h["ssh_keys"]),
                          C(f"{h['uid0_extra']} / {h['empty_password']} / {h['locked_out']}", RED if h["uid0_extra"] or h["empty_password"] else None),
                          C("; ".join(h["top_findings"]) or "—")] for h in rep["pam"]], [26 * mm, 24 * mm, 24 * mm, 22 * mm, 14 * mm, 26 * mm, W - 136 * mm]))
    if rep.get("entra"):
        el.append(P("Microsoft Entra ID", "h2"))
        for e in rep["entra"]:
            el.append(P(f"{e['name']} — tenant {e['tenant']}, last sync {(e.get('last_sync') or 'never')[:16].replace('T', ' ')}" + (f" — error: {e['error']}" if e.get("error") else "")))
            el.append(table(["Global admins", "Without MFA", "Risky users", "Risk detections (7 d)", "Risky sign-ins", "Legacy auth sign-ins", "CA policies (enabled)"],
                            [[C(e.get("global_admins")), C(e.get("global_admins_without_mfa") if e.get("mfa_readable") else "not readable", RED if e.get("global_admins_without_mfa") else None),
                              C(e.get("risky_users")), C(e.get("risk_detections")), C(e.get("risky_signins"), RED if e.get("risky_signins") else None),
                              C(e.get("legacy_signins"), AMBER if e.get("legacy_signins") else None), C(f"{e.get('ca_policies')} ({e.get('ca_enabled')})")]],
                            [24 * mm, 24 * mm, 22 * mm, 30 * mm, 24 * mm, 28 * mm, W - 152 * mm]))
            if e.get("admins"):
                el.append(P("Global administrators: " + ", ".join(e["admins"])))
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm, title=rep["title"], author="RADIS")
    doc.build(el, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
