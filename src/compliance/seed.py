"""
compliance/seed.py — SAMPLE data for the compliance dashboard.

Every string is prefixed or suffixed so it is obviously demo content
("SAMPLE", "demo-"). Seeding runs only when the tables are empty, and only when
COMPLIANCE_DEMO_SEED=true AND APP_ENV is not production (DEV ONLY, off by
default). While it is on, the evidence engine (compliance/evidence.py) does not
run, and with it off these rows are hidden from every view — sample and real
results are never mixed.

    POST /api/v1/compliance/seed-demo   (super_admin) — force (re)seed
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, delete, func
from sqlalchemy.ext.asyncio import AsyncSession

from models.compliance_model import (Assets, PatchStatus, RegulatorySources, ComplianceControls,
                                     ComplianceReportRuns, ComplianceDeviations, AlertRoutingRules,
                                     ScheduledReports)

NOW = datetime.now(timezone.utc)


def _d(days: float) -> datetime:
    return NOW - timedelta(days=days)


def _h(hours: float) -> datetime:
    return NOW - timedelta(hours=hours)


# ── assets ───────────────────────────────────────────────────────────────────
# (key, name, class, env, owner, criticality, os_family, os_version, agent, managed, via)
ASSETS = [
    ("demo-web-01", "SAMPLE web-01", "server", "prod", "Platform Team", "high", "Ubuntu", "24.04", "demo-web-01", True, "agent"),
    ("demo-web-02", "SAMPLE web-02", "server", "prod", "Platform Team", "high", "Ubuntu", "22.04", "demo-web-02", True, "agent"),
    ("demo-api-01", "SAMPLE api-01", "server", "prod", "Platform Team", "critical", "RHEL", "9.4", "demo-api-01", True, "agent"),
    ("demo-api-02", "SAMPLE api-02", "server", "prod", "Platform Team", "critical", "RHEL", "9.4", "demo-api-02", True, "agent"),
    ("demo-db-01", "SAMPLE db-01 (PostgreSQL)", "database", "prod", "DBA Team", "critical", "RHEL", "9.4", "demo-db-01", True, "agent"),
    ("demo-db-02", "SAMPLE db-02 (Oracle)", "database", "prod", "DBA Team", "critical", "Oracle Linux", "8.9", "demo-db-02", True, "agent"),
    ("demo-db-03", "SAMPLE db-03 (MySQL)", "database", "uat", "DBA Team", "medium", "Ubuntu", "22.04", None, False, "network-scan"),
    ("demo-ad-01", "SAMPLE ad-01 (Domain Controller)", "server", "prod", "Infra Team", "critical", "Windows Server", "2022", "demo-ad-01", True, "agent"),
    ("demo-file-01", "SAMPLE file-01", "server", "prod", "Infra Team", "medium", "Windows Server", "2016", "demo-file-01", True, "agent"),
    ("demo-legacy-01", "SAMPLE legacy-app-01", "server", "prod", "Core Banking", "high", "Windows Server", "2012 R2", None, False, "cmdb"),
    ("demo-ws-001", "SAMPLE ws-001", "workstation", "prod", "Operations", "low", "Windows", "11 23H2", "demo-ws-001", True, "agent"),
    ("demo-ws-002", "SAMPLE ws-002", "workstation", "prod", "Operations", "low", "Windows", "11 22H2", "demo-ws-002", True, "agent"),
    ("demo-ws-003", "SAMPLE ws-003", "workstation", "prod", "Finance", "medium", "Windows", "10 22H2", "demo-ws-003", True, "agent"),
    ("demo-ws-004", "SAMPLE ws-004", "workstation", "prod", "Finance", "medium", "macOS", "14.6", None, False, "network-scan"),
    ("demo-mac-01", "SAMPLE mac-01", "workstation", "prod", "Design", "low", "macOS", "15.0", "demo-mac-01", True, "agent"),
    ("demo-fw-01", "SAMPLE fw-01 (Edge firewall)", "network", "prod", "Network Team", "critical", "FortiOS", "7.4.4", None, True, "integration"),
    ("demo-sw-01", "SAMPLE sw-core-01", "network", "prod", "Network Team", "high", "NX-OS", "10.3", None, False, "network-scan"),
    ("demo-k8s-01", "SAMPLE k8s-node-01", "container", "prod", "Platform Team", "high", "Ubuntu", "24.04", "demo-k8s-01", True, "agent"),
    ("demo-k8s-02", "SAMPLE k8s-node-02", "container", "prod", "Platform Team", "high", "Ubuntu", "24.04", None, False, "cloud-api"),
    ("demo-s3-01", "SAMPLE object-store-prod", "cloud", "prod", "Platform Team", "high", None, None, None, True, "cloud-api"),
    ("demo-iam-01", "SAMPLE cloud-iam", "cloud", "prod", "Security", "critical", None, None, None, True, "cloud-api"),
    ("demo-unk-01", "SAMPLE unknown-10.20.4.77", "server", None, None, None, "Linux", None, None, False, "network-scan"),
]

# (asset_key, component_type, family, installed, current N, previous N-1, level, eos, exception, sla_due_days(+/-))
PATCH = [
    ("demo-web-01", "os", "Ubuntu", "24.04", "24.04", "22.04", "N", False, None, None),
    ("demo-web-02", "os", "Ubuntu", "22.04", "24.04", "22.04", "N-1", False, None, None),
    ("demo-api-01", "os", "RHEL", "9.4", "9.4", "9.3", "N", False, None, None),
    ("demo-api-02", "os", "RHEL", "9.4", "9.4", "9.3", "N", False, None, None),
    ("demo-db-01", "os", "RHEL", "9.4", "9.4", "9.3", "N", False, None, None),
    ("demo-db-02", "os", "Oracle Linux", "8.9", "9.4", "8.10", "older", False, "SAMPLE: vendor certification for Oracle 19c pending", 20),
    ("demo-db-03", "os", "Ubuntu", "22.04", "24.04", "22.04", "N-1", False, None, None),
    ("demo-ad-01", "os", "Windows Server", "2022", "2025", "2022", "N-1", False, None, None),
    ("demo-file-01", "os", "Windows Server", "2016", "2025", "2022", "older", False, None, -12),
    ("demo-legacy-01", "os", "Windows Server", "2012 R2", "2025", "2022", "eos", True, "SAMPLE: core banking vendor migration Q1 FY27 (approved by CISO)", 45),
    ("demo-ws-001", "os", "Windows", "11 23H2", "11 24H2", "11 23H2", "N-1", False, None, None),
    ("demo-ws-002", "os", "Windows", "11 22H2", "11 24H2", "11 23H2", "older", False, None, -3),
    ("demo-ws-003", "os", "Windows", "10 22H2", "11 24H2", "11 23H2", "eos", True, None, -30),
    ("demo-ws-004", "os", "macOS", "14.6", "15.0", "14.6", "N-1", False, None, None),
    ("demo-mac-01", "os", "macOS", "15.0", "15.0", "14.6", "N", False, None, None),
    ("demo-k8s-01", "os", "Ubuntu", "24.04", "24.04", "22.04", "N", False, None, None),
    ("demo-k8s-02", "os", "Ubuntu", "24.04", "24.04", "22.04", "N", False, None, None),
    ("demo-fw-01", "os", "FortiOS", "7.4.4", "7.4.5", "7.4.4", "N-1", False, None, None),
    ("demo-sw-01", "os", "NX-OS", "10.3", "10.4", "10.3", "N-1", False, None, None),
    # databases
    ("demo-db-01", "db", "PostgreSQL", "16.4", "17.0", "16.4", "N-1", False, None, None),
    ("demo-db-02", "db", "Oracle Database", "19c (19.24)", "23ai", "19c (19.24)", "N-1", False, None, None),
    ("demo-db-03", "db", "MySQL", "8.0.33", "9.1", "8.4", "older", False, None, -7),
    ("demo-api-01", "db", "Redis", "7.4", "7.4", "7.2", "N", False, None, None),
    ("demo-api-02", "db", "MongoDB", "6.0", "8.0", "7.0", "older", False, "SAMPLE: driver compatibility, upgrade scheduled 15 Nov", 24),
    ("demo-web-02", "db", "Redis", "6.2", "7.4", "7.2", "eos", True, None, -18),
]

SOURCES = [
    dict(code="RBI-ITGOV-2023", name="RBI Master Direction on IT Governance, Risk, Controls and Assurance Practices (2023)",
         kind="rbi_portal", issuer="Reserve Bank of India", version="2023-11-07",
         source_url="https://www.rbi.org.in/", last_sync_at=_h(6), sync_status="ok",
         sync_detail="SAMPLE: portal checked, no new circulars", controls_total=4),
    dict(code="RBI-CSF-2016", name="RBI Cyber Security Framework in Banks (2016) + Annex updates",
         kind="rbi_portal", issuer="Reserve Bank of India", version="2016-06-02 (incl. 2024 advisories)",
         source_url="https://www.rbi.org.in/", last_sync_at=_h(6), sync_status="ok",
         sync_detail="SAMPLE: 1 advisory ingested on last sync", controls_total=4),
    dict(code="RBI-ITO-2023", name="RBI Master Direction on Outsourcing of IT Services (2023)",
         kind="rbi_portal", issuer="Reserve Bank of India", version="2023-04-10",
         source_url="https://www.rbi.org.in/", last_sync_at=_d(3), sync_status="stale",
         sync_detail="SAMPLE: last two syncs timed out", controls_total=2),
    dict(code="DPDP-2023", name="Digital Personal Data Protection Act, 2023 + DPDP Rules",
         kind="statute", issuer="MeitY, Government of India", version="Act 2023 / Rules 2025",
         source_url="https://www.meity.gov.in/", last_sync_at=_d(1), sync_status="ok",
         sync_detail="SAMPLE: rule library v1.3", controls_total=3),
    dict(code="CUST-PDF-INFOSEC-V4", name="SAMPLE Customer Information Security Policy v4.2 (uploaded PDF)",
         kind="customer_pdf", issuer="Customer (uploaded)", version="4.2",
         document_name="SAMPLE_InfoSec_Policy_v4.2.pdf",
         document_sha256=hashlib.sha256(b"sample-pdf").hexdigest(),
         last_sync_at=_d(9), sync_status="manual", sync_detail="SAMPLE: 37 requirements extracted, 3 mapped as controls",
         controls_total=3, uploaded_by="ciso@sample-bank.in"),
]

EV_PASS, EV_FAIL, EV_INFO = "pass", "fail", "info"


def ev(type_, label, value, status=EV_INFO, hours_ago=2.0):
    return {"type": type_, "label": label, "value": value, "status": status,
            "observed_at": _h(hours_ago).isoformat()}


CONTROLS = [
    # ── the headline control: OTP flooding / CAPTCHA ──────────────────────
    dict(control_id="RBI-CSF-OTP-FLOOD", source_code="RBI-CSF-2016", category="Application security", severity="high",
         title="OTP request flooding must be rate-limited and bot-gated (CAPTCHA)",
         requirement="Customer-facing OTP endpoints must enforce per-destination and per-source rate limits and "
                     "require a bot challenge (CAPTCHA) after a threshold, so an attacker cannot flood a customer "
                     "with OTPs or exhaust SMS budget.",
         origin_clause="RBI Cyber Security Framework, Annex 1 §7 (Application security) + RBI advisory on OTP abuse",
         origin_excerpt="SAMPLE excerpt: 'Banks shall implement controls to detect and prevent automated abuse of "
                        "customer authentication flows, including flooding of one-time passwords.'",
         verdict="partial", owner="App Security",
         verdict_reason="Rate limit and CAPTCHA are configured, but the synthetic test still achieved 42 OTPs in "
                        "60 s to one number from rotating IPs — the per-destination limit is not enforced at the gateway.",
         assets_in_scope=2, assets_compliant=1,
         evidence=[
             ev("waf_rule", "WAF rule OTP-RL-01", "rate-limit 5 req / 60 s per source IP on /api/otp/send", EV_PASS, 1),
             ev("gateway_policy", "API gateway policy otp-send", "CAPTCHA (reCAPTCHA v3, score ≥ 0.5) required after 3 requests", EV_PASS, 1),
             ev("gateway_policy", "Per-destination (mobile number) limit", "NOT CONFIGURED — only per-IP limit present", EV_FAIL, 1),
             ev("synthetic_test", "Synthetic flood test #SAMPLE-2291", "42 OTPs delivered to +91-98xxxx0001 in 60 s using 12 source IPs", EV_FAIL, 3),
             ev("live_observation", "Live flood attempts (last 24 h)", "3 attempts from 2 ASNs; 2 blocked by WAF, 1 reached SMS provider (310 messages)", EV_FAIL, 0.5),
             ev("log", "SMS gateway spend anomaly", "+180% vs 7-day baseline between 02:10–02:40 IST", EV_INFO, 20),
         ],
         last_assessed_at=_h(1), next_review_at=NOW + timedelta(days=7)),

    dict(control_id="RBI-CSF-PATCH-N1", source_code="RBI-CSF-2016", category="Patch management", severity="high",
         title="Operating systems and databases kept at N or N-1 supported releases",
         requirement="Every in-scope asset runs a vendor-supported OS/DB release no older than one major version behind current (N-1).",
         origin_clause="RBI CSF Annex 1 §4 (Patch/vulnerability & change management)",
         origin_excerpt="SAMPLE excerpt: 'Banks should follow a documented risk-based strategy for inventorying IT components and applying patches.'",
         verdict="fail", owner="Infra Team", verdict_reason="4 assets on end-of-support releases, 6 older than N-1 without approved exception.",
         assets_in_scope=25, assets_compliant=15,
         evidence=[ev("config", "Patch posture scan", "25 components checked, 15 at N/N-1, 10 non-compliant", EV_FAIL, 2),
                   ev("config", "Approved exceptions", "3 exceptions on file (2 within validity)", EV_INFO, 2)],
         last_assessed_at=_h(2), next_review_at=NOW + timedelta(days=1)),

    dict(control_id="RBI-CSF-LOG-RET", source_code="RBI-CSF-2016", category="Logging & monitoring", severity="medium",
         title="Security logs retained ≥ 180 days and tamper-protected",
         requirement="Authentication, process, network and file events from all critical assets are centrally retained for at least 180 days.",
         origin_clause="RBI CSF Annex 1 §13 (Audit logs)", verdict="pass", owner="SOC",
         verdict_reason="Retention policy 365 d on event hypertables; WORM backup verified.", assets_in_scope=18, assets_compliant=18,
         evidence=[ev("config", "TimescaleDB retention policy", "auth/process/network/file: 365 days", EV_PASS, 4),
                   ev("config", "Backup immutability", "Object lock 400 d on sentinel-backups", EV_PASS, 30)],
         last_assessed_at=_h(4), next_review_at=NOW + timedelta(days=30)),

    dict(control_id="RBI-CSF-PRIV-MFA", source_code="RBI-CSF-2016", category="Access control", severity="critical",
         title="Privileged access requires multi-factor authentication",
         requirement="All administrative logins to servers, databases and the console enforce MFA.",
         origin_clause="RBI CSF Annex 1 §8 (User access control / management)", verdict="partial", owner="Security",
         verdict_reason="Console MFA enforced for 11/12 admins; 1 super_admin without 2FA.", assets_in_scope=12, assets_compliant=11,
         evidence=[ev("config", "Sentinel console users", "12 admin users, 11 with TOTP enabled", EV_FAIL, 1),
                   ev("live_observation", "Server sudo without MFA (7 d)", "0 occurrences", EV_PASS, 1)],
         last_assessed_at=_h(1), next_review_at=NOW + timedelta(days=7)),

    dict(control_id="RBI-ITGOV-ASSET-INV", source_code="RBI-ITGOV-2023", category="Asset management", severity="high",
         title="Complete, current inventory of IT assets with owners",
         requirement="Every asset has a named owner and classification; unmanaged assets are identified within 7 days of discovery.",
         origin_clause="Master Direction IT Governance 2023, Ch. IV §12", verdict="partial", owner="IT Governance",
         verdict_reason="22 assets inventoried; 1 discovered asset has no owner or classification.", assets_in_scope=22, assets_compliant=21,
         evidence=[ev("config", "Inventory completeness", "21/22 assets with owner + class", EV_FAIL, 2),
                   ev("live_observation", "Unmanaged assets", "7 without agent/integration coverage", EV_INFO, 2)],
         last_assessed_at=_h(2), next_review_at=NOW + timedelta(days=7)),

    dict(control_id="RBI-ITGOV-CHANGE", source_code="RBI-ITGOV-2023", category="Change management", severity="medium",
         title="Production changes follow an approved change record",
         requirement="Configuration/binary changes on production servers map to an approved change ticket.",
         origin_clause="Master Direction IT Governance 2023, Ch. V §17", verdict="pass", owner="Platform Team",
         verdict_reason="All 14 file-integrity alerts in the window matched change tickets.", assets_in_scope=10, assets_compliant=10,
         evidence=[ev("log", "File integrity events vs tickets", "14/14 matched (CHG-SAMPLE-4401…4414)", EV_PASS, 6)],
         last_assessed_at=_h(6), next_review_at=NOW + timedelta(days=7)),

    dict(control_id="RBI-ITGOV-BCP", source_code="RBI-ITGOV-2023", category="Resilience", severity="high",
         title="Backups restored-tested quarterly for critical systems",
         requirement="Critical databases have a successful restore test within the last 90 days.",
         origin_clause="Master Direction IT Governance 2023, Ch. VII §24", verdict="fail", owner="DBA Team",
         verdict_reason="db-02 (Oracle) last restore test 134 days ago.", assets_in_scope=3, assets_compliant=2,
         evidence=[ev("log", "Restore test records", "db-01: 21 d ago ✓, db-02: 134 d ago ✗, db-03: 40 d ago ✓", EV_FAIL, 12)],
         last_assessed_at=_h(12), next_review_at=NOW + timedelta(days=14)),

    dict(control_id="RBI-ITGOV-CAP", source_code="RBI-ITGOV-2023", category="Capacity", severity="low",
         title="Capacity headroom ≥ 20% on critical systems",
         requirement="CPU, memory and disk on critical assets stay below 80% sustained.",
         origin_clause="Master Direction IT Governance 2023, Ch. IV §14", verdict="pass", owner="Platform Team",
         verdict_reason="No critical asset above 80% for > 1 h in 7 d.", assets_in_scope=8, assets_compliant=8,
         evidence=[ev("log", "Capacity monitoring (7 d)", "max sustained: api-01 CPU 71%, db-01 disk 68%", EV_PASS, 1)],
         last_assessed_at=_h(1), next_review_at=NOW + timedelta(days=7)),

    dict(control_id="RBI-ITO-VENDOR-ACCESS", source_code="RBI-ITO-2023", category="Third-party access", severity="high",
         title="Vendor remote access is time-bound and logged",
         requirement="Outsourced vendor accounts expire automatically and every session is recorded.",
         origin_clause="Master Direction IT Outsourcing 2023, §11 (Access controls)", verdict="partial", owner="Security",
         verdict_reason="2 vendor accounts without expiry; sessions are logged.", assets_in_scope=6, assets_compliant=4,
         evidence=[ev("config", "Vendor accounts", "6 accounts, 2 with no expiry (SAMPLE-vendorA, SAMPLE-vendorB)", EV_FAIL, 5),
                   ev("log", "Remote sessions recorded (30 d)", "38/38", EV_PASS, 5)],
         last_assessed_at=_h(5), next_review_at=NOW + timedelta(days=7)),

    dict(control_id="RBI-ITO-DATA-LOC", source_code="RBI-ITO-2023", category="Data localisation", severity="critical",
         title="Outsourced processing keeps regulated data in India",
         requirement="Storage and processing locations of outsourced services for regulated data are in India.",
         origin_clause="Master Direction IT Outsourcing 2023, §15 + RBI data localisation circular", verdict="pass", owner="IT Governance",
         verdict_reason="All 4 cloud regions in scope are ap-south-1/ap-south-2.", assets_in_scope=4, assets_compliant=4,
         evidence=[ev("config", "Cloud regions in use", "ap-south-1, ap-south-2 only", EV_PASS, 24)],
         last_assessed_at=_d(1), next_review_at=NOW + timedelta(days=30)),

    dict(control_id="DPDP-RET-LIMIT", source_code="DPDP-2023", category="Data protection", severity="high",
         title="Personal data not retained beyond purpose",
         requirement="Personal data stores have a defined retention period and automated deletion.",
         origin_clause="DPDP Act 2023 §8(7); DPDP Rules Sch. III", verdict="partial", owner="Data Protection Officer",
         verdict_reason="3 of 4 PII stores have retention jobs; object-store-prod has none.", assets_in_scope=4, assets_compliant=3,
         evidence=[ev("config", "Retention jobs", "db-01 ✓, db-02 ✓, db-03 ✓, object-store-prod ✗", EV_FAIL, 8)],
         last_assessed_at=_h(8), next_review_at=NOW + timedelta(days=14)),

    dict(control_id="DPDP-BREACH-NOTIFY", source_code="DPDP-2023", category="Incident response", severity="critical",
         title="Breach notification to the Board and Data Principals within prescribed time",
         requirement="An incident playbook exists and a notification drill was completed in the last 12 months.",
         origin_clause="DPDP Act 2023 §8(6); DPDP Rules r.7", verdict="pass", owner="CISO",
         verdict_reason="Drill completed 2026-08-14 (SAMPLE).", assets_in_scope=1, assets_compliant=1,
         evidence=[ev("log", "Tabletop drill record", "SAMPLE-DRILL-2026-08, 72 h notification simulated", EV_PASS, 24 * 69)],
         last_assessed_at=_d(2), next_review_at=NOW + timedelta(days=60)),

    dict(control_id="DPDP-ENC-REST", source_code="DPDP-2023", category="Data protection", severity="high",
         title="Personal data encrypted at rest",
         requirement="Every datastore holding personal data uses encryption at rest with managed keys.",
         origin_clause="DPDP Rules r.6(1)(a) (reasonable security safeguards)", verdict="pass", owner="DBA Team",
         verdict_reason="TDE/at-rest encryption verified on all 4 PII stores.", assets_in_scope=4, assets_compliant=4,
         evidence=[ev("config", "Encryption at rest", "db-01 LUKS ✓, db-02 TDE ✓, db-03 LUKS ✓, object-store SSE-KMS ✓", EV_PASS, 8)],
         last_assessed_at=_h(8), next_review_at=NOW + timedelta(days=30)),

    dict(control_id="CUST-PWD-POLICY", source_code="CUST-PDF-INFOSEC-V4", category="Access control", severity="medium",
         title="Password policy: ≥ 12 chars, rotation ≤ 90 days, lockout after 5 failures",
         requirement="Directory and console password policies match the customer policy document §5.2.",
         origin_clause="SAMPLE Customer InfoSec Policy v4.2 §5.2", origin_excerpt="SAMPLE excerpt: 'Passwords shall be a minimum of twelve characters…'",
         verdict="fail", owner="Infra Team",
         verdict_reason="Domain policy minimum length is 10; console minimum is 10. Lockout configured correctly.", assets_in_scope=2, assets_compliant=0,
         evidence=[ev("config", "AD Default Domain Policy", "min length 10, max age 90 d, lockout 5/30 min", EV_FAIL, 3),
                   ev("config", "Sentinel console policy", "PASSWORD_MIN_LENGTH=10", EV_FAIL, 3)],
         last_assessed_at=_h(3), next_review_at=NOW + timedelta(days=7)),

    dict(control_id="CUST-USB-BLOCK", source_code="CUST-PDF-INFOSEC-V4", category="Endpoint security", severity="high",
         title="Removable media blocked on workstations except approved exceptions",
         requirement="USB mass storage is blocked on all workstations; transfers > 500 MB alert.",
         origin_clause="SAMPLE Customer InfoSec Policy v4.2 §9.1", verdict="partial", owner="Operations",
         verdict_reason="2 USB mount events on ws-003 in 7 days (Finance, no exception on file).", assets_in_scope=5, assets_compliant=4,
         evidence=[ev("live_observation", "USB mount events (7 d)", "ws-003: 2 mounts, 1.2 GB written", EV_FAIL, 9),
                   ev("config", "Approved USB exceptions", "0", EV_INFO, 9)],
         last_assessed_at=_h(9), next_review_at=NOW + timedelta(days=7)),

    dict(control_id="CUST-EDR-COVERAGE", source_code="CUST-PDF-INFOSEC-V4", category="Endpoint security", severity="high",
         title="Endpoint agent coverage ≥ 95% of in-scope assets",
         requirement="Every server and workstation runs the Sentinel agent and has reported in the last 24 h.",
         origin_clause="SAMPLE Customer InfoSec Policy v4.2 §9.4", verdict="fail", owner="Operations",
         verdict_reason="Coverage 68% (15/22) — 7 assets unmanaged.", assets_in_scope=22, assets_compliant=15,
         evidence=[ev("config", "Agent coverage", "15 of 22 inventoried assets have an active agent", EV_FAIL, 1)],
         last_assessed_at=_h(1), next_review_at=NOW + timedelta(days=1)),
]

# (deviation_key, control_id, asset_key|None, severity, state, change, detail)
DEVIATIONS = [
    ("RBI-CSF-OTP-FLOOD", "RBI-CSF-OTP-FLOOD", None, "high", "open", "NEW",
     "SAMPLE: per-destination OTP limit missing at gateway; synthetic flood succeeded"),
    ("RBI-CSF-PATCH-N1:demo-legacy-01", "RBI-CSF-PATCH-N1", "demo-legacy-01", "critical", "open", "UNCHANGED",
     "SAMPLE: Windows Server 2012 R2 end-of-support (approved exception until Q1 FY27)"),
    ("RBI-CSF-PATCH-N1:demo-ws-003", "RBI-CSF-PATCH-N1", "demo-ws-003", "high", "open", "REOPENED",
     "SAMPLE: Windows 10 22H2 EoS — was closed last week after upgrade ticket, rolled back"),
    ("RBI-CSF-PATCH-N1:demo-file-01", "RBI-CSF-PATCH-N1", "demo-file-01", "high", "open", "UNCHANGED",
     "SAMPLE: Windows Server 2016 two majors behind, SLA breached by 12 days"),
    ("RBI-CSF-PATCH-N1:demo-web-02:redis", "RBI-CSF-PATCH-N1", "demo-web-02", "medium", "open", "NEW",
     "SAMPLE: Redis 6.2 reached end-of-life"),
    ("RBI-CSF-PATCH-N1:demo-db-03:mysql", "RBI-CSF-PATCH-N1", "demo-db-03", "medium", "closed", "CLOSED",
     "SAMPLE: MySQL upgraded 8.0.33 → 8.4 on UAT (verified)"),
    ("RBI-CSF-PRIV-MFA", "RBI-CSF-PRIV-MFA", None, "critical", "open", "NEW",
     "SAMPLE: super_admin 'ops-lead@sample-bank.in' has 2FA disabled"),
    ("RBI-ITGOV-ASSET-INV:demo-unk-01", "RBI-ITGOV-ASSET-INV", "demo-unk-01", "medium", "open", "NEW",
     "SAMPLE: new host 10.20.4.77 discovered by network scan, no owner"),
    ("RBI-ITGOV-BCP:demo-db-02", "RBI-ITGOV-BCP", "demo-db-02", "high", "open", "UNCHANGED",
     "SAMPLE: Oracle restore test overdue (134 d)"),
    ("RBI-ITO-VENDOR-ACCESS", "RBI-ITO-VENDOR-ACCESS", None, "high", "open", "UNCHANGED",
     "SAMPLE: 2 vendor accounts without expiry"),
    ("DPDP-RET-LIMIT:demo-s3-01", "DPDP-RET-LIMIT", "demo-s3-01", "high", "open", "NEW",
     "SAMPLE: object-store-prod has no retention/deletion job"),
    ("CUST-PWD-POLICY", "CUST-PWD-POLICY", None, "medium", "open", "UNCHANGED",
     "SAMPLE: password minimum length 10 < policy 12"),
    ("CUST-USB-BLOCK:demo-ws-003", "CUST-USB-BLOCK", "demo-ws-003", "high", "open", "NEW",
     "SAMPLE: USB mass storage mounted on Finance workstation"),
    ("CUST-EDR-COVERAGE", "CUST-EDR-COVERAGE", None, "high", "open", "UNCHANGED",
     "SAMPLE: agent coverage 68% < 95%"),
    ("RBI-CSF-LOG-RET", "RBI-CSF-LOG-RET", None, "medium", "closed", "CLOSED",
     "SAMPLE: retention policy raised 90 d → 365 d"),
    ("RBI-ITGOV-CAP:demo-api-01", "RBI-ITGOV-CAP", "demo-api-01", "low", "closed", "CLOSED",
     "SAMPLE: api-01 CPU back under 80% after scale-out"),
]

ROUTING = [
    dict(name="Critical → CISO + SOC pager", match_severity=["critical"], match_change=["NEW", "REOPENED"],
         channels=[{"type": "email", "target": "ciso@sample-bank.in"}, {"type": "sms", "target": "+91-98xxxx0100"},
                   {"type": "slack", "target": "#soc-critical"}], escalate_after_minutes=30),
    dict(name="High → security team", match_severity=["high"], match_change=["NEW", "REOPENED"],
         channels=[{"type": "email", "target": "security@sample-bank.in"}, {"type": "teams", "target": "Security Ops"}],
         escalate_after_minutes=240),
    dict(name="RBI-sourced → compliance desk", match_source=["RBI-ITGOV-2023", "RBI-CSF-2016", "RBI-ITO-2023"],
         match_change=["NEW", "REOPENED", "CLOSED"],
         channels=[{"type": "email", "target": "compliance@sample-bank.in"}, {"type": "jira", "target": "COMP"}]),
    dict(name="DPDP → DPO", match_source=["DPDP-2023"], match_change=["NEW", "REOPENED"],
         channels=[{"type": "email", "target": "dpo@sample-bank.in"}]),
    dict(name="Patch SLA breaches → infra", match_category=["Patch management"], match_change=["NEW"],
         channels=[{"type": "jira", "target": "INFRA"}, {"type": "slack", "target": "#infra-patching"}]),
]

SCHEDULES = [
    dict(name="Daily compliance deviation digest", report_type="compliance", cadence="daily", cron="0 7 * * *",
         format="pdf", recipients=["ciso@sample-bank.in", "compliance@sample-bank.in"], channels=["email"],
         filters={"sections": ["overview", "deviations"]}, last_run_at=_h(10.5), last_status="ok",
         next_run_at=NOW + timedelta(hours=13.5)),
    dict(name="Weekly RBI readiness pack", report_type="compliance", cadence="weekly", cron="0 8 * * 1",
         format="pdf", recipients=["board-secretariat@sample-bank.in", "ciso@sample-bank.in"], channels=["email"],
         filters={"sources": ["RBI-ITGOV-2023", "RBI-CSF-2016", "RBI-ITO-2023"]}, last_run_at=_d(3), last_status="ok",
         next_run_at=NOW + timedelta(days=4)),
    dict(name="Weekly patching N-1 report", report_type="patching", cadence="weekly", cron="0 9 * * 2",
         format="xlsx", recipients=["infra-leads@sample-bank.in", "dba@sample-bank.in"], channels=["email", "slack"],
         filters={"environment": "prod"}, last_run_at=_d(2), last_status="failed",
         last_error="SAMPLE: SMTP relay timeout", next_run_at=NOW + timedelta(days=5)),
    dict(name="Daily inventory & coverage", report_type="inventory", cadence="daily", cron="30 6 * * *",
         format="html", recipients=["itops@sample-bank.in"], channels=["email"], filters={},
         last_run_at=_h(11), last_status="ok", next_run_at=NOW + timedelta(hours=13)),
    dict(name="Monthly SOC2 evidence bundle", report_type="soc2", cadence="monthly", cron="0 6 1 * *",
         format="pdf", recipients=["audit@sample-bank.in"], channels=["email"], filters={},
         last_run_at=_d(21), last_status="ok", next_run_at=NOW + timedelta(days=9)),
]


async def tables_empty(db: AsyncSession) -> bool:
    n = (await db.execute(select(func.count()).select_from(RegulatorySources))).scalar()
    return (n or 0) == 0


async def seed(db: AsyncSession, *, force: bool = False) -> dict:
    if not force and not await tables_empty(db):
        return {"seeded": False, "reason": "tables not empty"}

    if force:
        for model in (ComplianceDeviations, ComplianceReportRuns, ComplianceControls, PatchStatus,
                      Assets, RegulatorySources, AlertRoutingRules, ScheduledReports):
            await db.execute(delete(model))

    asset_ids: dict[str, int] = {}
    for key, name, cls, env, owner, crit, osf, osv, agent, managed, via in ASSETS:
        a = Assets(asset_key=key, display_name=name, asset_class=cls, environment=env, owner=owner,
                   criticality=crit, os_family=osf, os_version=osv, agent_name=agent, managed=managed,
                   discovered_via=via, first_seen=_d(30), last_seen=_h(0.3) if managed else _d(2),
                   tags=["sample"])
        db.add(a)
        await db.flush()
        asset_ids[key] = a.id

    for key, ctype, fam, inst, cur, prev, level, eos, exc, sla in PATCH:
        db.add(PatchStatus(asset_id=asset_ids[key], component_type=ctype, family=fam, installed_version=inst,
                           current_version=cur, previous_version=prev, level=level,
                           compliant=level in ("N", "N-1") or bool(exc),
                           end_of_support=eos, eos_date=_d(90) if eos else None,
                           exception_reason=exc, exception_until=NOW + timedelta(days=sla) if exc and sla else None,
                           sla_due=NOW + timedelta(days=sla) if sla is not None and not exc else None,
                           sla_breached=bool(sla is not None and sla < 0 and not exc), last_checked=_h(2)))

    for s in SOURCES:
        db.add(RegulatorySources(**s))
    await db.flush()                      # sources before controls (FK)
    for c in CONTROLS:
        db.add(ComplianceControls(**c))
    await db.flush()                      # controls before deviations (FK)

    prev_run = ComplianceReportRuns(run_at=_d(1), trigger="scheduled", status="ok",
                                    summary={"open": 11, "new": 2, "closed": 1, "reopened": 0}, duration_ms=4210)
    db.add(prev_run)
    await db.flush()
    run = ComplianceReportRuns(run_at=_h(1), trigger="scheduled", status="ok", duration_ms=4873,
                               summary={"open": 13, "new": 6, "closed": 3, "reopened": 1,
                                        "controls": {"pass": 6, "partial": 5, "fail": 4}})
    db.add(run)
    await db.flush()

    for key, ctrl, asset_key, sev, state, change, detail in DEVIATIONS:
        routed = []
        if change in ("NEW", "REOPENED"):
            if sev == "critical":
                routed = [{"channel": "email", "target": "ciso@sample-bank.in", "rule": "Critical → CISO + SOC pager"},
                          {"channel": "slack", "target": "#soc-critical", "rule": "Critical → CISO + SOC pager"}]
            elif sev == "high":
                routed = [{"channel": "email", "target": "security@sample-bank.in", "rule": "High → security team"}]
        if ctrl.startswith("RBI") and change != "UNCHANGED":
            routed.append({"channel": "jira", "target": "COMP", "rule": "RBI-sourced → compliance desk"})
        db.add(ComplianceDeviations(
            deviation_key=key, control_id=ctrl, asset_id=asset_ids.get(asset_key) if asset_key else None,
            severity=sev, state=state, change=change, run_id=run.id,
            first_seen_run_id=run.id if change == "NEW" else prev_run.id,
            opened_at=_h(1) if change == "NEW" else _d(6),
            closed_at=_h(1) if state == "closed" else None,
            reopened_count=1 if change == "REOPENED" else 0, detail=detail, routed_to=routed))

    for r in ROUTING:
        db.add(AlertRoutingRules(**r))
    for s in SCHEDULES:
        db.add(ScheduledReports(created_by="seed", **s))

    await db.commit()
    return {"seeded": True, "assets": len(ASSETS), "controls": len(CONTROLS), "deviations": len(DEVIATIONS)}
