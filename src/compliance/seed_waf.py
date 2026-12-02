"""SAMPLE WAF sites, policies and attack telemetry (demo mode only).

Three protected applications with the managed baseline installed — the OTP
gateway carries the tight /otp/* rate limit the compliance control
RBI-CSF-OTP-FLOOD cites as evidence — plus ~600 attack events over the last
24 h so the analytics have shape. Idempotent: skipped if any site exists.
"""
import random
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.v1.waf_api import baseline_rules
from models.waf_model import WafSites, WafRules, WafEvents

rng = random.Random(42)

ATTACKS = [
    # kind, rule name, severity, weight, paths
    ("sqli", "SQL injection", "high", 22,
     ["/login", "/search?q=1%27%20OR%201=1--", "/api/accounts?id=1;DROP"]),
    ("xss", "Cross-site scripting", "medium", 16,
     ["/feedback", "/profile?name=<script>", "/comments"]),
    ("bot", "Bad bots & automation", "low", 30,
     ["/", "/otp/request", "/rates", "/branch-locator"]),
    ("scanner", "Vulnerability scanners", "medium", 12,
     ["/.env", "/wp-login.php", "/phpmyadmin/", "/.git/config"]),
    ("rce", "Remote code execution", "critical", 5,
     ["/cgi-bin/test", "/api/upload", "/actuator/gateway/routes"]),
    ("lfi", "Local/remote file inclusion", "high", 4,
     ["/download?f=../../etc/passwd", "/view?page=php://input"]),
    ("rate_limit", "OTP rate limit", "high", 8,
     ["/otp/request", "/otp/verify"]),
    ("geo_block", "Geo block list", "low", 3,
     ["/", "/login"]),
]
COUNTRIES = ["IN", "US", "CN", "RU", "BR", "VN", "KP", "NL", "SG", "DE"]
UAS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "python-requests/2.32",
       "curl/8.5.0", "sqlmap/1.8", "Mozilla/5.0 (X11; Linux x86_64)",
       "Go-http-client/2.0", "zgrab/0.x"]


async def seed_waf(db: AsyncSession) -> dict:
    if (await db.execute(select(WafSites))).scalars().first():
        return {"seeded": False}

    sites = [
        WafSites(name="Net Banking", hostname="netbanking.guardlynx.in",
                 upstream="10.20.0.21:8443", mode="enforce", tls=True,
                 owner="Digital Banking"),
        WafSites(name="OTP Gateway", hostname="otp.guardlynx.in",
                 upstream="10.20.0.24:8080", mode="enforce", tls=True,
                 owner="Payments"),
        WafSites(name="Partner Portal", hostname="partners.guardlynx.in",
                 upstream="10.20.0.31:8080", mode="monitor", tls=True,
                 owner="Alliances"),
    ]
    db.add_all(sites)
    await db.flush()

    for s in sites:
        for r in baseline_rules(s.id):
            # demo posture tweaks
            if s.hostname.startswith("otp.") and r.kind == "rate_limit":
                r.enabled = True
                r.name = "OTP rate limit"
                r.config = {"requests": 5, "per_seconds": 60, "scope": "ip",
                            "path": "/otp/*"}
            if s.hostname.startswith("netbanking.") and r.kind == "geo_block":
                r.enabled = True
                r.config = {"countries": ["KP", "RU"]}
            if s.mode == "monitor" and r.action == "block":
                r.action = "alert"
            db.add(r)
    db.add(WafRules(site_id=sites[0].id, kind="custom", name="Block /admin from internet",
                    action="block", enabled=True, position=1000,
                    config={"match": "path", "pattern": "/admin/*",
                            "condition": "src not in 10.0.0.0/8"}))
    await db.flush()

    now = datetime.now(timezone.utc)
    weights = [a[3] for a in ATTACKS]
    events = []
    for _ in range(620):
        kind, rname, sev, _, paths = rng.choices(ATTACKS, weights=weights)[0]
        site = rng.choices(sites, weights=[5, 3, 2])[0]
        enforce = site.mode == "enforce"
        action = ("block" if enforce and kind not in ("bot",)
                  else "challenge" if kind == "bot" and enforce else "alert")
        country = rng.choice(COUNTRIES)
        ip = f"{rng.randint(5, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        events.append(WafEvents(
            site_id=site.id, hostname=site.hostname, rule_kind=kind,
            rule_name=rname, action=action, src_ip=ip, src_country=country,
            method=rng.choice(["GET", "POST", "POST", "GET", "PUT"]),
            path=rng.choice(paths), user_agent=rng.choice(UAS),
            status_code=403 if action == "block" else (429 if kind == "rate_limit" else 200),
            severity=sev,
            detail=f"{rname} signature matched ({kind})",
            timestamp=now - timedelta(minutes=rng.uniform(1, 60 * 23.5))))
    # a visible OTP-flood burst from one IP in the last hour (compliance tie-in)
    flood_ip = "103.87.56.14"
    for i in range(35):
        events.append(WafEvents(
            site_id=sites[1].id, hostname=sites[1].hostname, rule_kind="rate_limit",
            rule_name="OTP rate limit", action="block", src_ip=flood_ip,
            src_country="IN", method="POST", path="/otp/request",
            user_agent="okhttp/4.12", status_code=429, severity="high",
            detail="More than 5 OTP requests in 60 s from one address",
            timestamp=now - timedelta(minutes=rng.uniform(2, 55))))
    db.add_all(events)
    await db.commit()
    return {"seeded": True, "sites": len(sites), "events": len(events)}


# ── origin-side endpoint telemetry for requests the WAF let through ──────────
# Requests the WAF did not stop (action "alert" — monitor-mode sites, alert-only
# rules) reach the origin. The agent on the origin server sees the inbound
# connection on the process serving the site; RCE attempts that got through
# leave a file behind. This is what the WAF drill-down pivots to.
ORIGINS = {
    "netbanking.guardlynx.in": dict(agent="app-server-01", ip="10.20.0.21", port=8443,
        process="nginx", exe="/usr/sbin/nginx", user="www-data",
        cmd="nginx: worker process", sha="5f1d7a9c3b2e8a40c6d1f09e7b3a2c4d8e6f1a0b9c7d5e3f2a1b0c9d8e7f6a5b",
        webroot="/var/www/netbanking"),
    "otp.guardlynx.in": dict(agent="app-server-01", ip="10.20.0.24", port=8080,
        process="java", exe="/usr/lib/jvm/java-17/bin/java", user="wildfly",
        cmd="java -D[Standalone] -server -Xms1g -Xmx4g -jar /opt/wildfly/jboss-modules.jar -mp /opt/wildfly/modules org.jboss.as.standalone",
        sha="a3c9e1f7b5d2048e6c1a9f3b7d5e2c0a8f6b4d1e9c7a5f3b1d0e8c6a4f2b9d7e", webroot="/opt/wildfly/standalone/deployments/otp.war"),
    "partners.guardlynx.in": dict(agent="app-server-01", ip="10.20.0.31", port=8080,
        process="node", exe="/usr/bin/node", user="partner",
        cmd="node /srv/partner-portal/server.js --port 8080",
        sha="c7e2a9f4d1b8063e5a2c9f7d4b1e8a6c3f0d9b7e5a2c1f8d6b4e9a7c5f3d1b0e", webroot="/srv/partner-portal/public"),
}
TAG = "sample-waf-origin"


async def seed_waf_origin(db: AsyncSession) -> dict:
    from sqlalchemy import func as _f
    from models.event_model import NetworkEvents, ProcessEvents, FileEvents
    done = (await db.execute(select(_f.count()).select_from(NetworkEvents)
                             .where(NetworkEvents.notes == TAG))).scalar() or 0
    if done:
        return {"seeded": False}
    passed = (await db.execute(select(WafEvents).where(WafEvents.action == "alert"))).scalars().all()
    if not passed:
        return {"seeded": False}
    r = random.Random(7)
    net, files, seen = [], [], set()
    for e in passed:
        o = ORIGINS.get(e.hostname)
        if not o:
            continue
        pid = {"nginx": 2311, "java": 1874, "node": 3920}[o["process"]]
        net.append(NetworkEvents(
            agent_name=o["agent"], action="connection_accepted", outcome="success",
            severity="medium" if e.severity in ("high", "critical") else "low",
            collector="network", tags=["waf-passed", e.rule_kind], notes=TAG,
            network_direction="inbound", network_transport="tcp", network_protocol="https" if o["port"] == 8443 else "http",
            network_src_ip=e.src_ip, network_src_port=r.randint(32768, 60999),
            network_dst_ip=o["ip"], network_dst_port=o["port"], network_connection_status="ESTABLISHED",
            network_is_private_ip=False, network_bytes_sent=r.randint(800, 48000), network_bytes_recv=r.randint(300, 9000),
            process_pid=pid, process_ppid=1, process_name=o["process"], process_executable=o["exe"],
            process_command_line=o["cmd"], process_user=o["user"],
            risk_score=0.8 if e.severity in ("high", "critical") else 0.3,
            mitre_tactic="Initial Access", mitre_technique="T1190",
            timestamp=e.timestamp + timedelta(milliseconds=r.randint(5, 80))))
        seen.add(e.hostname)
        if e.rule_kind == "rce":
            name = f"upd_{r.randint(1000, 9999)}.{'jsp' if o['process'] == 'java' else 'js' if o['process'] == 'node' else 'php'}"
            files.append(FileEvents(
                agent_name=o["agent"], action="created", outcome="success", severity="high",
                collector="file", tags=["waf-passed", "rce", "webshell-suspect"], notes=TAG,
                file_path=f"{o['webroot']}/uploads/{name}", file_name=name,
                file_extension=name.rsplit(".", 1)[1], file_directory=f"{o['webroot']}/uploads",
                file_size_bytes=r.randint(600, 4200), file_owner=o["user"], file_permissions="0644",
                file_sha256="%064x" % r.getrandbits(256), user_name=o["user"], risk_score=0.9,
                timestamp=e.timestamp + timedelta(seconds=r.randint(2, 40))))
    procs = [ProcessEvents(
        agent_name=o["agent"], action="running", outcome="success", severity="info", collector="process",
        tags=["web-origin"], notes=TAG,
        process_pid={"nginx": 2311, "java": 1874, "node": 3920}[o["process"]], process_ppid=1,
        process_name=o["process"], process_executable=o["exe"], process_command_line=o["cmd"],
        process_working_dir=o["webroot"], process_user=o["user"], process_sha256=o["sha"],
        process_cpu_percent=round(r.uniform(2, 18), 1), process_memory_rss_mb=round(r.uniform(120, 1400), 1),
        timestamp=datetime.now(timezone.utc) - timedelta(minutes=2)) for h, o in ORIGINS.items() if h in seen]
    db.add_all(net + files + procs)
    await db.commit()
    return {"seeded": True, "connections": len(net), "files": len(files), "processes": len(procs)}
