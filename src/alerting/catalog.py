"""v9.18.0 - alert settings: the features, the metrics a custom rule can watch, and the built-in message templates."""
from datetime import timedelta

from sqlalchemy import func, select

# feature id -> label, the rule categories that belong to it (detections), order of the tabs
FEATURES = [
    {"id": "xdr", "label": "XDR", "categories": ["auth", "phishing", "antivirus", "agent", "threat", "endpoint"]},
    {"id": "waf", "label": "WAF", "categories": ["waf"]},
    {"id": "apm", "label": "APM", "categories": ["apm", "weblogic", "database"]},
    {"id": "dashboard", "label": "Dashboard", "categories": ["dashboard"]},
    {"id": "capacity", "label": "Capacity monitoring", "categories": ["resource"]},
    {"id": "identity", "label": "Identity", "categories": ["identity"]},
    {"id": "email", "label": "Email security", "categories": ["email"]},
    {"id": "cloud", "label": "Cloud", "categories": ["cloud"]},
    {"id": "kubernetes", "label": "Kubernetes & containers", "categories": ["kubernetes", "container"]},
    {"id": "backup", "label": "Backups", "categories": ["backup"]},
    {"id": "patching", "label": "Patching", "categories": ["patching"]},
    {"id": "compliance", "label": "Compliance", "categories": ["compliance"]},
    {"id": "vulnerability", "label": "Vulnerabilities", "categories": ["vulnerability"]},
    {"id": "vpn", "label": "VPN", "categories": ["vpn"]},
    {"id": "other", "label": "Other", "categories": []},
]
FEATURE_IDS = [f["id"] for f in FEATURES]
_BY_CATEGORY = {c: f["id"] for f in FEATURES for c in f["categories"]}
LABEL = {f["id"]: f["label"] for f in FEATURES}


def feature_of(category: str, rule_id: str = "") -> str:
    """The feature a rule belongs to. A custom rule's category is its feature id."""
    c = (category or "").lower()
    if c in FEATURE_IDS:
        return c
    return _BY_CATEGORY.get(c, "other")


# ── metrics for custom threshold rules ───────────────────────────────────────
# Each metric: what it is, its unit, what one row of the answer is ("entity"), and how the average of the last
# N minutes is read from the tables the feature already fills. Only metrics with a real source are listed.
METRICS = {
    "capacity": [
        {"id": "cpu_percent", "label": "CPU", "unit": "%", "entity": "machine"},
        {"id": "memory_percent", "label": "Memory", "unit": "%", "entity": "machine"},
        {"id": "swap_percent", "label": "Swap", "unit": "%", "entity": "machine"},
        {"id": "disk_percent_max", "label": "Fullest disk", "unit": "%", "entity": "machine"},
        {"id": "active_connections", "label": "Open network connections", "unit": "", "entity": "machine"},
        {"id": "bandwidth_mbps", "label": "Network traffic", "unit": "Mbit/s", "entity": "machine"},
    ],
    "apm": [
        {"id": "web_rps", "label": "Requests per second", "unit": "/s", "entity": "web server"},
        {"id": "web_error_pct", "label": "5xx error rate", "unit": "%", "entity": "web server"},
        {"id": "web_avg_ms", "label": "Average response time", "unit": "ms", "entity": "web server"},
    ],
    "waf": [
        {"id": "site_rpm", "label": "Requests per minute", "unit": "/min", "entity": "site"},
        {"id": "site_blocked_rpm", "label": "Blocked requests per minute", "unit": "/min", "entity": "site"},
        {"id": "site_error_pct", "label": "5xx error rate", "unit": "%", "entity": "site"},
        {"id": "site_avg_ms", "label": "Average response time", "unit": "ms", "entity": "site"},
    ],
    "dashboard": [
        {"id": "agent_silent_minutes", "label": "Minutes since an agent was last seen", "unit": "min", "entity": "machine"},
    ],
    "xdr": [
        {"id": "failed_logins", "label": "Failed sign-ins in the period", "unit": "", "entity": "machine"},
    ],
}
OPS = {">=": lambda v, t: v >= t, ">": lambda v, t: v > t, "<=": lambda v, t: v <= t, "<": lambda v, t: v < t}


def metric(feature: str, metric_id: str):
    return next((m for m in METRICS.get(feature, []) if m["id"] == metric_id), None)


async def measure(db, feature: str, metric_id: str, minutes: int, now) -> list[tuple[str, str, float]]:
    """[(agent, entity, value)] - the metric's average (or count) over the last `minutes`, one row per entity that
    reported in that time. An entity that reported nothing is not in the answer (no data is not a breach)."""
    since = now - timedelta(minutes=max(1, minutes))
    if feature == "capacity":
        from models.event_model import CapacityMonitoringEvents as C
        col = getattr(C, metric_id)
        rows = (await db.execute(select(C.agent_name, func.avg(col)).where(C.timestamp >= since, col.is_not(None)).group_by(C.agent_name))).all()
        return [(a, a, float(v)) for a, v in rows if v is not None]
    if feature == "apm":
        from models.apm_model import ApmWebRollups as R
        rows = (await db.execute(select(R.agent_name, R.server, func.sum(R.count), func.sum(R.errors_5xx), func.sum(R.rt_sum), func.sum(R.rt_n))
                                 .where(R.timestamp >= since).group_by(R.agent_name, R.server))).all()
        out = []
        for a, srv, n, e5, rt_sum, rt_n in rows:
            n = int(n or 0)
            if metric_id == "web_rps":
                v = n / (max(1, minutes) * 60)
            elif metric_id == "web_error_pct":
                if not n:
                    continue
                v = 100.0 * int(e5 or 0) / n
            else:
                if not rt_n:
                    continue
                v = float(rt_sum or 0) / int(rt_n)
            out.append((a, f"{srv} on {a}", float(v)))
        return out
    if feature == "waf":
        from models.waf_gateway_model import WafTrafficRollups as T
        rows = (await db.execute(select(T.hostname, func.sum(T.requests), func.sum(T.blocked), func.sum(T.s5xx), func.sum(T.rt_sum), func.sum(T.rt_n))
                                 .where(T.timestamp >= since, T.hostname.is_not(None)).group_by(T.hostname))).all()
        out = []
        for host, n, blocked, s5, rt_sum, rt_n in rows:
            n = int(n or 0)
            if metric_id == "site_rpm":
                v = n / max(1, minutes)
            elif metric_id == "site_blocked_rpm":
                v = int(blocked or 0) / max(1, minutes)
            elif metric_id == "site_error_pct":
                if not n:
                    continue
                v = 100.0 * int(s5 or 0) / n
            else:
                if not rt_n:
                    continue
                v = float(rt_sum or 0) / int(rt_n)
            out.append(("", host, float(v)))
        return out
    if feature == "dashboard":
        from models.agent_model import Agents as A
        rows = (await db.execute(select(A.agent_name, A.last_seen_at).where(A.last_seen_at.is_not(None)))).all()
        return [(a, a, (now - t).total_seconds() / 60.0) for a, t in rows]
    if feature == "xdr":
        from models.event_model import AuthEvents as E
        from sqlalchemy import or_
        bad = or_(*[func.lower(E.outcome).like(f"%{w}%") for w in ("fail", "denied", "invalid", "error")])     # as AUTH-BRUTE-FORCE reads it
        rows = (await db.execute(select(E.agent_name, func.count()).where(E.timestamp >= since, bad).group_by(E.agent_name))).all()
        return [(a, a, float(n)) for a, n in rows]
    return []


# ── message templates ────────────────────────────────────────────────────────
PLACEHOLDERS = [
    ("{severity}", "CRITICAL, HIGH, MEDIUM, LOW or INFO"), ("{rule_name}", "the alert's name"), ("{rule_id}", "its id, e.g. APM-ERROR-RATE"),
    ("{feature}", "XDR, WAF, APM ..."), ("{agent}", "the machine"), ("{entity}", "what it is about (user, site, disk ...)"),
    ("{detail}", "what was measured or seen"), ("{technique}", "MITRE ATT&CK technique, when the rule has one"),
    ("{time}", "when, UTC"), ("{console}", "the address of this console"),
]
_FOOT = "\n\nTime: {time}\nOpen {console} for the details."
BUILTIN_TEMPLATES = [
    {"builtin_key": "all", "feature": "all", "name": "Standard (all features)",
     "subject": "[RADIS {severity}] {rule_name} - {agent}",
     "body": "{rule_name} ({rule_id})\nSeverity: {severity}\nFeature: {feature}\nMachine: {agent}\nAbout: {entity}\n\n{detail}" + _FOOT},
    {"builtin_key": "all-short", "feature": "all", "name": "Short (chat and SMS)",
     "subject": "RADIS {severity}: {rule_name}", "body": "{severity} {rule_name} on {agent}: {detail}"},
    {"builtin_key": "xdr", "feature": "xdr", "name": "XDR - security alert",
     "subject": "[RADIS {severity}] Security alert: {rule_name} on {agent}",
     "body": "Security alert on {agent}\n\nWhat: {rule_name} ({rule_id})\nWho / what: {entity}\nSeen: {detail}\nTechnique: {technique}\nSeverity: {severity}\n\n"
             "Check the machine in SOC Center before acting; contain it there if the alert is confirmed." + _FOOT},
    {"builtin_key": "waf", "feature": "waf", "name": "WAF - site or gateway",
     "subject": "[RADIS {severity}] WAF: {rule_name} - {entity}",
     "body": "WAF alert\n\nWhat: {rule_name} ({rule_id})\nSite / gateway: {entity}\nDetail: {detail}\nSeverity: {severity}\n\nWAF -> Gateways and WAF -> Analytics show the current state." + _FOOT},
    {"builtin_key": "apm", "feature": "apm", "name": "APM - performance",
     "subject": "[RADIS {severity}] APM: {rule_name} - {entity}",
     "body": "Application performance alert\n\nWhat: {rule_name} ({rule_id})\nComponent: {entity}\nMachine: {agent}\nMeasured: {detail}\nSeverity: {severity}\n\n"
             "APM -> the component's page shows requests per second, response time, CPU and memory for that time." + _FOOT},
    {"builtin_key": "dashboard", "feature": "dashboard", "name": "Dashboard - panel or agent",
     "subject": "[RADIS {severity}] {rule_name} - {entity}",
     "body": "Dashboard alert\n\nWhat: {rule_name} ({rule_id})\nAbout: {entity}\nDetail: {detail}\nSeverity: {severity}" + _FOOT},
    {"builtin_key": "capacity", "feature": "capacity", "name": "Capacity - CPU, memory, disk",
     "subject": "[RADIS {severity}] Capacity: {rule_name} on {agent}",
     "body": "Capacity alert on {agent}\n\nWhat: {rule_name} ({rule_id})\nMeasured: {detail}\nSeverity: {severity}\n\nThe machine's capacity page shows the last hours." + _FOOT},
    {"builtin_key": "identity", "feature": "identity", "name": "Identity - directory and sign-ins",
     "subject": "[RADIS {severity}] Identity: {rule_name} - {entity}",
     "body": "Identity alert\n\nWhat: {rule_name} ({rule_id})\nAccount / object: {entity}\nSource: {agent}\nSeen: {detail}\nTechnique: {technique}\nSeverity: {severity}" + _FOOT},
    {"builtin_key": "cloud", "feature": "cloud", "name": "Cloud - resource, cost, exposure",
     "subject": "[RADIS {severity}] Cloud: {rule_name} - {entity}",
     "body": "Cloud alert\n\nWhat: {rule_name} ({rule_id})\nResource: {entity}\nAccount: {agent}\nDetail: {detail}\nSeverity: {severity}" + _FOOT},
    {"builtin_key": "backup", "feature": "backup", "name": "Backups",
     "subject": "[RADIS {severity}] Backup: {rule_name} - {entity}",
     "body": "Backup alert\n\nWhat: {rule_name} ({rule_id})\nPolicy / machine: {entity}\nDetail: {detail}\nSeverity: {severity}\n\nUntil it is fixed, the newest restorable copy is the last successful run." + _FOOT},
    {"builtin_key": "patching", "feature": "patching", "name": "Patching",
     "subject": "[RADIS {severity}] Patching: {rule_name} - {agent}",
     "body": "Patching alert\n\nWhat: {rule_name} ({rule_id})\nMachine: {agent}\nDetail: {detail}\nSeverity: {severity}" + _FOOT},
    {"builtin_key": "compliance", "feature": "compliance", "name": "Compliance",
     "subject": "[RADIS {severity}] Compliance: {rule_name}",
     "body": "Compliance alert\n\nWhat: {rule_name} ({rule_id})\nAbout: {entity}\nDetail: {detail}\nSeverity: {severity}" + _FOOT},
    {"builtin_key": "vulnerability", "feature": "vulnerability", "name": "Vulnerabilities",
     "subject": "[RADIS {severity}] Vulnerability: {rule_name} - {agent}",
     "body": "Vulnerability alert\n\nWhat: {rule_name} ({rule_id})\nMachine: {agent}\nAbout: {entity}\nDetail: {detail}\nSeverity: {severity}" + _FOOT},
    {"builtin_key": "kubernetes", "feature": "kubernetes", "name": "Kubernetes & containers",
     "subject": "[RADIS {severity}] {rule_name} - {entity}",
     "body": "Kubernetes / container alert\n\nWhat: {rule_name} ({rule_id})\nObject: {entity}\nCluster / host: {agent}\nDetail: {detail}\nSeverity: {severity}" + _FOOT},
    {"builtin_key": "email", "feature": "email", "name": "Email security",
     "subject": "[RADIS {severity}] Email: {rule_name} - {entity}",
     "body": "Email security alert\n\nWhat: {rule_name} ({rule_id})\nMailbox / sender: {entity}\nSeen: {detail}\nSeverity: {severity}" + _FOOT},
    {"builtin_key": "vpn", "feature": "vpn", "name": "VPN",
     "subject": "[RADIS {severity}] VPN: {rule_name} - {entity}",
     "body": "VPN alert\n\nWhat: {rule_name} ({rule_id})\nConnection: {entity}\nDetail: {detail}\nSeverity: {severity}" + _FOOT},
]
SEV_LABEL = {5: "CRITICAL", 4: "HIGH", 3: "MEDIUM", 2: "LOW", 1: "INFO"}
ALLOWED = {p[0][1:-1] for p in PLACEHOLDERS}


def template_problem(subject: str, body: str):
    """None, or what is wrong with a template in words (an unknown placeholder would be sent as text)."""
    import re
    if not (subject or "").strip() or not (body or "").strip():
        return "A template needs a subject and a text."
    unknown = sorted({m for m in re.findall(r"\{([^{}\s]*)\}", f"{subject}\n{body}") if m not in ALLOWED})
    if unknown:
        return "Unknown placeholder: " + ", ".join("{" + u + "}" for u in unknown) + ". Use the ones listed."
    return None


def render(text: str, ctx: dict) -> str:
    """Replaces the known placeholders only; anything else stays as written (no format() - a brace in a detail text
    must never break an alert)."""
    out = text or ""
    for k in ALLOWED:
        out = out.replace("{" + k + "}", str(ctx.get(k) if ctx.get(k) not in (None, "") else "-"))
    return out
