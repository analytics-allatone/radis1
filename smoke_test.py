#!/usr/bin/env python3
"""
smoke_test.py — is a running Sentinel server working properly?

Run it against ANY running instance (plain uvicorn or docker compose):

    python smoke_test.py --url http://localhost:8000 \
        --email you@company.com --password 'YourPassword'

First run on an empty database? Create the first super admin in the same go:

    python smoke_test.py --email you@company.com --password 'Strong-pass-2026' --create-admin

What it checks (read-only except two harmless writes marked below):
    1.  /api/health answers and the database is reachable
    2.  the UI (frontend build) is being served
    3.  API refuses requests without a login (security actually on)
    4.  login works and returns typed access/refresh tokens
    5.  every dashboard-feeding endpoint answers: overview, agents, alerts,
        compliance, syslog, XDR connections/flows, network devices, audit log
    6.  dashboard layout save + read-back        (write: your own layout)
    7.  syslog listener: sends ONE test line through the real UDP listener
        and confirms it was received                 (write: one SAMPLE event)
    9.  v9.1 threat intelligence: sources / stats / verdict / policy / rules read-only,
        rule validation + a test-run (nothing written)
    10. v9.3 backups: catalog / overview / destinations / policies / runs, schedule preview and the
        refusal of an invalid destination (nothing is written)
    11. v9.4 WAF autoscaling: groups, one group's Scaling view, history, the WAF-AUTOSCALE-* rules and
        the refusals (invalid policy, scale out without confirm) - nothing is saved or scaled
    12. v9.4 containers: list (+ the Kubernetes pod filter), hosts, flow map, 404 / invalid-cluster /
        unknown-token refusals, CONTAINER-* rules (nothing is written)
    13. v9.4 Kubernetes (clusters, help, status) and APM process workflow (targets) - read-only
    8.  v8.8 endpoint blocking: block one documentation address (198.51.100.254,
        outbound, perimeter-only scope) and unblock it; country drill-down;
        software-block preview and its safety refusal (nothing is blocked)

Needs only the Python standard library. Exit code 0 = all good.
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
import time
import urllib.error
import urllib.request

RESULTS: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, note: str = ""):
    RESULTS.append((name, ok, note))
    print(f"  {'PASS' if ok else 'FAIL':4}  {name}" + (f"  — {note}" if note else ""))


def call(base: str, path: str, method="GET", token: str | None = None, body=None, timeout=15):
    req = urllib.request.Request(base + path, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    data = json.dumps(body).encode() if body is not None else None
    try:
        with urllib.request.urlopen(req, data=data, timeout=timeout) as r:
            txt = r.read().decode()
            try:
                return r.status, json.loads(txt)
            except json.JSONDecodeError:
                return r.status, txt
    except urllib.error.HTTPError as e:
        txt = e.read().decode()
        try:
            return e.code, json.loads(txt)
        except json.JSONDecodeError:
            return e.code, txt
    except Exception as e:  # noqa: BLE001 — connection refused etc.
        return 0, str(e)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8000", help="base URL of the running server")
    ap.add_argument("--email", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--create-admin", action="store_true",
                    help="fresh database: sign up this email as the first super admin")
    ap.add_argument("--syslog-host", default=None, help="host for the UDP syslog check (default: from --url)")
    ap.add_argument("--syslog-port", type=int, default=None,
                    help="UDP port for the syslog check. Default: the port the app "
                         "listens on — correct for bare uvicorn, but docker compose "
                         "publishes it on 514, so pass --syslog-port 514 there.")
    ap.add_argument("--skip-syslog", action="store_true")
    args = ap.parse_args()
    base = args.url.rstrip("/")
    host = args.syslog_host or base.split("://", 1)[-1].split("/")[0].split(":")[0]

    print(f"\nSentinel smoke test → {base}\n")

    # 1. health ---------------------------------------------------------------
    st, body = call(base, "/api/health")
    if st == 0:
        record("server reachable", False, f"cannot connect: {body}")
        print("\nIs the server running?  cd src && uvicorn main:app --host 0.0.0.0 --port 8000")
        return 1
    db_ok = isinstance(body, dict) and body.get("database") is True
    record("health endpoint", st == 200 and db_ok,
           "database unreachable — check DB_* in .env and that PostgreSQL is running" if not db_ok else "")

    # 2. UI served ------------------------------------------------------------
    st, body = call(base, "/app/login")
    ui = st == 200 and isinstance(body, str) and "<html" in body.lower() and "frontend not built" not in str(body).lower()
    record("web console served", ui, "" if ui else "run: cd frontend && npm ci && npm run build")

    # 3. auth enforced --------------------------------------------------------
    st, _ = call(base, "/api/v1/get-agents")
    record("API locked without login", st in (401, 403), f"got HTTP {st}")

    # 4. login ----------------------------------------------------------------
    st, body = call(base, "/api/v1/login", "POST", body={"email": args.email, "password": args.password})
    token = None
    if st == 200:
        data = body.get("data") or {}
        if data.get("two_fa_enabled") and not data.get("access_token"):
            record("login", False, "this account has 2FA — the smoke test needs a non-2FA account")
        else:
            token = data.get("access_token")
            record("login", bool(token))
    elif st == 401 and args.create_admin:
        st2, body2 = call(base, "/api/v1/signup", "POST",
                          body={"name": "Admin", "email": args.email, "password": args.password})
        if st2 == 201:
            token = (body2.get("data") or {}).get("access_token")
            record("first super admin created + login", bool(token))
        else:
            record("signup (first admin)", False, str(body2)[:120])
    else:
        record("login", False, f"HTTP {st}: {str(body)[:100]}")
    if not token:
        _summary()
        return 1

    st, body = call(base, "/api/v1/me", token=token)
    me = (body.get("data") or {}) if isinstance(body, dict) else {}
    record("token accepted (/me)", st == 200 and me.get("email"), f"role={me.get('role')}")

    # 5. every dashboard endpoint --------------------------------------------
    checks = [
        ("overview summary (widget board)", "/api/v1/overview/summary?hours=24",
         lambda d: "agents" in d and "alerts" in d),
        ("agents list", "/api/v1/get-agents", lambda d: True),
        ("security alerts", "/api/v1/get-alerts?page_size=5", lambda d: "alerts" in d),
        ("compliance dashboard", "/api/v1/compliance/dashboard", lambda d: "overview" in d and "controls" in d),
        ("syslog status (listener)", "/api/v1/syslog/status", lambda d: "udp_port" in d),
        ("syslog overview", "/api/v1/syslog/overview?hours=24", lambda d: "timeline" in d),
        ("syslog sources", "/api/v1/syslog/sources", lambda d: isinstance(d, list)),
        ("XDR connections (map)", "/api/v1/xdr/connections?minutes=1440", lambda d: "arcs" in d and "totals" in d),
        ("XDR CIDR flows", "/api/v1/xdr/flows?minutes=1440", lambda d: "nodes" in d and "links" in d),
        ("network devices", "/api/v1/netmon/devices", lambda d: "devices" in d),
        ("network monitoring overview", "/api/v1/netmon/overview", lambda d: "devices" in d),
        ("audit log", "/api/v1/audit-logs?page_size=5", lambda d: "items" in d),
        ("WAF overview", "/api/v1/waf/overview?hours=24", lambda d: "kpis" in d and "sites" in d),
        ("WAF events", "/api/v1/waf/events?page_size=5", lambda d: "events" in d),
        ("WAF drill-down (category)", "/api/v1/waf/drilldown?dim=kind&value=bot&hours=168",
         lambda d: "kpis" in d and "policy" in d and "top_ips" in d),
        ("WAF drill-down (country)", "/api/v1/waf/drilldown?dim=country&value=IN&hours=168",
         lambda d: "kpis" in d and "events" in d),
        ("Detection rules", "/api/v1/detections/rules", lambda d: isinstance(d, list) and len(d) >= 7),
        ("WAF certificates", "/api/v1/waf/certificates", lambda d: isinstance(d, list)),
        ("WAF gateways", "/api/v1/waf/gateways", lambda d: isinstance(d, list)),
        ("WAF sites deployment (v9.0)", "/api/v1/waf/sites/deployment",
         lambda d: isinstance(d.get("sites"), list) and isinstance(d.get("banner"), list)),
        ("WAF gateway config preview", "/api/v1/waf/gateway/preview", lambda d: "http.conf" in d.get("files", {})),
        ("WAF gateway manifest (served sites)", "/api/v1/waf/gateway/preview", lambda d: isinstance(d.get("manifest"), list)),
        ("WAF proxy records (state)", "/api/v1/waf/hosts",
         lambda d: "records" in d and "public_ips" in d and all("state" in r for r in d["records"])),
        ("WAF drill-down (unknown country)", "/api/v1/waf/drilldown?dim=country&value=unknown&hours=168",
         lambda d: "kpis" in d and "unknown_country_reason" in d),
        ("WAF geo status", "/api/v1/waf/geo/status", lambda d: "unknown_events" in d and "unknown_reason" in d),
        ("WAF DNS provider kinds", "/api/v1/waf/dns/kinds",
         lambda d: {k["kind"] for k in d} >= {"godaddy", "hostinger", "cloudflare", "manual"}),
        ("WAF DNS providers", "/api/v1/waf/dns/providers", lambda d: isinstance(d, list)),
        ("WAF DNS changes", "/api/v1/waf/dns/changes", lambda d: isinstance(d, list)),
        ("WAF gateway HA groups", "/api/v1/waf/gateway-groups", lambda d: "groups" in d and "ungrouped" in d),
        ("WAF gateway logs", "/api/v1/waf/gateway-logs?hours=24", lambda d: "items" in d and "by_level" in d),
        # v9.0 — container output, outage records, deployment truth
        ("WAF gateway logs: container output (v9.0)", "/api/v1/waf/gateway-logs?hours=24&kind=container&level=info",
         lambda d: "items" in d and all(i["kind"] == "container" for i in d["items"])),
        ("WAF gateway logs: outages (v9.0)", "/api/v1/waf/gateway-logs?hours=168&kind=connectivity&level=info",
         lambda d: "items" in d and all(i["kind"] == "connectivity" for i in d["items"])),
        ("WAF gateways: serving / served manifest / connectivity (v9.0)", "/api/v1/waf/gateways",
         lambda d: isinstance(d, list) and all({"serving", "served_manifest", "serving_version", "connectivity"} <= set(g) for g in d)),
        ("WAF admin audit", "/api/v1/waf/audit?hours=168", lambda d: "items" in d and "total" in d),
        ("WAF traffic (live)", "/api/v1/waf/traffic?minutes=15", lambda d: "kpis" in d and "series" in d and "top" in d),
        ("WAF traffic (24 h)", "/api/v1/waf/traffic?hours=24", lambda d: d.get("range", {}).get("step_seconds") == 900),
        ("WAF configuration warnings", "/api/v1/waf/config-warnings", lambda d: "sites" in d and "gateways" in d),
        # v8.9 analytics dashboards
        ("WAF analytics requests", "/api/v1/waf/analytics/requests?hours=24",
         lambda d: "kpis" in d and "previous" in d and "series" in d and "path" in d.get("top", {}) and "capabilities" in d),
        ("WAF analytics visitors", "/api/v1/waf/analytics/visitors?hours=24", lambda d: "pageviews" in d.get("kpis", {}) and "country" in d.get("top", {})),
        ("WAF analytics performance", "/api/v1/waf/analytics/performance?hours=24", lambda d: "rt_p95" in d.get("kpis", {}) and "slowest_path" in d.get("top", {})),
        ("WAF analytics security", "/api/v1/waf/analytics/security?hours=24", lambda d: "mitigated" in d.get("kpis", {}) and "product" in d.get("top", {})),
        ("WAF analytics cache", "/api/v1/waf/analytics/cache?hours=24", lambda d: "cache_hit_rate" in d.get("kpis", {}) and "cache_settings" in d),
        ("WAF analytics origin", "/api/v1/waf/analytics/origin?hours=24", lambda d: "origin_reachability" in d.get("kpis", {}) and "endpoints" in d),
        ("WAF analytics DNS", "/api/v1/waf/analytics/dns?hours=24", lambda d: "records" in d and "checks_series" in d and "note" in d),
        ("WAF analytics filter", "/api/v1/waf/analytics/requests?hours=24&filter=country&value=IN", lambda d: (d.get("filter") or {}).get("dim") == "country"),
        ("WAF analytics live", "/api/v1/waf/analytics/requests?minutes=30", lambda d: d.get("range", {}).get("live") is True),
        ("WAF admin nodes (v8.9)", "/api/v1/waf/admin/nodes", lambda d: "nodes" in d and "groups" in d and "vm_note" in d),
        ("WAF admin scaling (v8.9)", "/api/v1/waf/admin/scaling", lambda d: isinstance(d, list)),
        # v9.1 threat intelligence (read-only)
        ("Threat sources + feed catalogue (v9.1)", "/api/v1/threat/sources",
         lambda d: isinstance(d.get("sources"), list) and {c["source_id"] for c in d.get("catalog", [])} >= {"urlhaus", "feodo", "threatfox", "spamhaus", "tor"} and "engine" in d),
        ("Threat database stats (v9.1)", "/api/v1/threat/stats", lambda d: "by_source" in d and "by_verdict" in d and "lookup_cache" in d),
        ("Threat verdict of a documentation address (v9.1)", "/api/v1/threat/verdict?value=198.51.100.254",
         lambda d: d.get("type") == "ip" and d.get("verdict") in ("malicious", "suspicious", "clean", "unknown") and "views" in d),
        ("Threat auto-block policy (v9.1)", "/api/v1/threat/policy", lambda d: "dry_run" in d and "types" in d and "exceptions" in d),
        ("Threat rules + editor schema (v9.1)", "/api/v1/threat/rules/schema", lambda d: "auth_source_ip" in d.get("fields", {}).get("auth", []) and "cidr" in d.get("ops", [])),
        ("Threat hits (v9.1)", "/api/v1/threat/hits?hours=24&page_size=5", lambda d: "items" in d and "by_action" in d),
        # v9.0 — Cloud & SSH keys, gateway node jobs (automatic OCI / manual one-liner)
        ("Cloud accounts (v9.0, no secrets)", "/api/v1/cloud/accounts",
         lambda d: isinstance(d, list) and all("key_enc" not in a and "private_key" not in a for a in d)),
        ("Cloud SSH keys (v9.0)", "/api/v1/cloud/ssh-keys", lambda d: isinstance(d, list)),
        ("WAF node jobs overview (v9.0)", "/api/v1/waf-cloud/overview",
         lambda d: "jobs" in d and "load_balancers" in d and "autoscale" in d and "control_url" in d),
        ("WAF node jobs (v9.0)", "/api/v1/waf-cloud/jobs", lambda d: isinstance(d, list)),
        # v9.1 — site-to-site VPN (sidecar may be absent: the status still answers with the reason)
        ("VPN status (v9.1, no secrets)", "/api/v1/vpn/status?host=10.10.0.9",
         lambda d: "sidecar" in d and "connections" in d and "host" in d and all("config_enc" not in c for c in d["connections"])),
        ("VPN connections (v9.1, admin)", "/api/v1/vpn/connections",
         lambda d: isinstance(d.get("connections"), list) and "sidecar" in d and all("config_enc" not in c and "private_key" not in json.dumps(c) for c in d["connections"])),
        ("VPN-DOWN detection rule (v9.1)", "/api/v1/detections/rules", lambda d: "VPN-DOWN" in {r.get("rule_id") for r in d}),
        ("Integrations VPN section (v9.1)", "/api/v1/integrations/summary", lambda d: any(s.get("id") == "vpn" for s in d.get("sections", []))),
        # v9.1.x — remote-access VPN server (RADIS as OpenVPN / WireGuard server); keys never in the response
        ("VPN remote-access server (v9.1.x, no secrets)", "/api/v1/vpn/server",
         lambda d: "server" in d and "profiles" in d and "sidecar" in d and "secrets" not in json.dumps(d["server"]) and "PRIVATE" not in json.dumps(d)),
        ("VPN remote-access profiles (v9.1.x)", "/api/v1/vpn/server/profiles",
         lambda d: isinstance(d, list) and all("secret_enc" not in p and "private_key" not in json.dumps(p) for p in d)),
        ("VPN remote-access events (v9.1.x)", "/api/v1/vpn/server/events?limit=5", lambda d: isinstance(d, list)),
        ("VPN-PEER-DOWN detection rule (v9.1.x, off by default)", "/api/v1/detections/rules", lambda d: "VPN-PEER-DOWN" in {r.get("rule_id") for r in d}),
        # v9.1.1 — identity monitoring (AD / PAM / Entra); empty answers are fine before the first agent snapshot
        ("Identity summary (v9.1.1)", "/api/v1/identity/summary", lambda d: "domains" in d and "entra" in d and "pam_hosts" in d),
        ("Identity AD overview (v9.1.1)", "/api/v1/identity/ad/overview?hours=24", lambda d: "kpis" in d and "dcs" in d and "logons" in d),
        ("Identity AD events (v9.1.1)", "/api/v1/identity/ad/events?hours=24", lambda d: isinstance(d.get("items"), list)),
        ("Identity PAM overview (v9.1.1)", "/api/v1/identity/pam/overview?hours=24", lambda d: "facilities" in d and "hosts" in d),
        ("Identity Entra connectors (v9.1.1, no secrets)", "/api/v1/identity/entra/connectors",
         lambda d: isinstance(d.get("connectors"), list) and "client_secret" not in json.dumps(d) and any(p["permission"] == "AuditLog.Read.All" for p in d["permissions"])),
        ("Identity Entra overview (v9.1.1)", "/api/v1/identity/entra/overview?hours=24", lambda d: "connectors" in d and "kpis" in d),
        ("Identity rules (v9.1.1)", "/api/v1/identity/rules", lambda d: {"AD-PRIV-GROUP-CHANGE", "PAM-SUDOERS-CHANGE", "ENTRA-RISKY-SIGNIN"} <= {r.get("rule_id") for r in d}),
        ("Identity report (v9.1.1)", "/api/v1/identity/report?days=7", lambda d: "alerts_by_rule" in d and "pam" in d),
        ("Integrations identity section (v9.1.1)", "/api/v1/integrations/summary", lambda d: any(s.get("id") == "identity" for s in d.get("sections", []))),
        # v9.2 — cloud monitoring (OCI / AWS / Azure / GCP / Linode) and the dashboard builder; no secrets anywhere
        ("Cloud monitoring accounts (v9.2, no secrets)", "/api/v1/cloudmon/accounts",
         lambda d: isinstance(d, list) and all("credentials_enc" not in a and "secret" not in json.dumps(a).lower().replace("secret_access_key_hint", "") for a in d)),
        ("Cloud monitoring help + policies (v9.2)", "/api/v1/cloudmon/accounts/help", lambda d: {"oci", "aws", "azure", "gcp", "linode"} <= set(d) and "ce:GetCostAndUsage" in json.dumps(d["aws"]["policy"])),
        ("Cloud monitoring catalog (v9.2)", "/api/v1/cloudmon/catalog", lambda d: any(p["id"] == "linode" for p in d["providers"]) and "instance" in d["metrics"]),
        ("Cloud monitoring overview (v9.2)", "/api/v1/cloudmon/overview", lambda d: "accounts" in d and "resources" in d and "cost" in d and "findings" in d),
        ("Cloud inventory (v9.2)", "/api/v1/cloudmon/inventory", lambda d: "resources" in d and "total" in d),
        ("Cloud managed services (v9.2)", "/api/v1/cloudmon/services", lambda d: "services" in d and "counts" in d),
        ("Cloud findings (v9.2)", "/api/v1/cloudmon/findings", lambda d: isinstance(d, list)),
        ("Cloud events (v9.2)", "/api/v1/cloudmon/events?hours=24", lambda d: isinstance(d, list)),
        ("Cloud cost summary (v9.2)", "/api/v1/cloudmon/costs/summary", lambda d: "has_data" in d and "no_cost" in d),
        ("Cloud cost delta (v9.2)", "/api/v1/cloudmon/costs/delta?period=month&by=service", lambda d: "totals" in d and "lines" in d and "normalised" in d),
        ("Cloud cost trend (v9.2)", "/api/v1/cloudmon/costs/trend", lambda d: "months" in d and "deltas" in d),
        ("Cloud trends + insights (v9.2)", "/api/v1/cloudmon/trends?range=30d", lambda d: "tiles" in d and "insights" in d),
        ("Cloud flows with a clock (v9.2)", "/api/v1/cloudmon/flows?window=5", lambda d: "nodes" in d and "edges" in d and "profile" in d and "timeline" in d),
        ("Cloud collector status (v9.2)", "/api/v1/cloudmon/status", lambda d: "passes" in d),
        ("CLOUD-* detection rules (v9.2)", "/api/v1/detections/rules",
         lambda d: {"CLOUD-CPU-HIGH", "CLOUD-SECURITY-GROUP-OPEN", "CLOUD-COST-SPIKE", "CLOUD-DB-REPLICA-LAG", "CLOUD-FLOW-UNEXPECTED", "CLOUD-CAPACITY-FORECAST", "DASHBOARD-THRESHOLD"} <= {r.get("rule_id") for r in d}),
        ("Dashboards list + starters (v9.2)", "/api/v1/dashboards", lambda d: "dashboards" in d and "sources_with_data" in d),
        # v9.3 — vulnerabilities (fleet / site / group); empty answers are fine before the first agent inventory
        ("Vulnerabilities filter options (v9.3)", "/api/v1/vuln/options", lambda d: "sites" in d and "groups" in d and "os" in d),
        ("Vulnerabilities overview (v9.3)", "/api/v1/vuln/overview", lambda d: {"totals", "hosts", "by_site", "by_group", "trend", "top_cves", "sources"} <= set(d)),
        ("Vulnerable hosts (v9.3)", "/api/v1/vuln/hosts", lambda d: isinstance(d.get("hosts"), list)),
        ("Vulnerability CVEs (v9.3)", "/api/v1/vuln/cves?limit=5", lambda d: "items" in d and "total" in d),
        ("Vulnerability missing patches (v9.3)", "/api/v1/vuln/patches", lambda d: "items" in d and "msrc_months_cached" in d),
        ("Vulnerability sources status (v9.3)", "/api/v1/vuln/sources", lambda d: {s["id"] for s in d["sources"]} == {"osv", "nvd", "msrc", "kev", "epss"}),
        ("Vulnerability settings (v9.3, no key)", "/api/v1/vuln/settings", lambda d: "nvd_api_key" in d and "nvd_api_key_enc" not in d),
        ("VULN-* detection rules (v9.3)", "/api/v1/detections/rules", lambda d: {"VULN-KEV-PRESENT", "VULN-CRITICAL-NEW"} <= {r.get("rule_id") for r in d}),
        ("Dashboards data-source catalogue (v9.2)", "/api/v1/dashboards/sources", lambda d: {"cloud", "agents", "db", "waf", "apm", "alerts", "sql"} <= set(d["sources"]) and "account" in d["values"]),
        # v9.4 — Kubernetes (API mode + node-agent mode); never a token, key or kubeconfig in any answer
        ("Kubernetes clusters (v9.4, no secrets)", "/api/v1/k8s/clusters",
         lambda d: isinstance(d, list) and all("credentials_enc" not in c and "token" not in c and "kubeconfig" not in c for c in d)),
        ("Kubernetes help: read-only ClusterRole + commands (v9.4)", "/api/v1/k8s/help",
         lambda d: "pods/log" in d["readonly_yaml"] and "secrets" not in d["readonly_yaml"] and any(c["shell"] == "bash" for c in d["commands"]) and {p["id"] for p in d["providers"]} >= {"oke", "eks", "aks", "gke", "self"}),
        ("Kubernetes collector status (v9.4)", "/api/v1/k8s/status", lambda d: "passes" in d),
        ("K8S-* detection rules (v9.4)", "/api/v1/detections/rules",
         lambda d: {"K8S-POD-CRASHLOOP", "K8S-NODE-NOTREADY", "K8S-DEPLOY-UNAVAILABLE", "K8S-OOMKILLED", "K8S-PRIVILEGED-POD", "K8S-HOSTPATH-MOUNT", "K8S-CLUSTER-ADMIN-BINDING", "K8S-API-UNREACHABLE"} <= {r.get("rule_id") for r in d}),
        ("Dashboards k8s source (v9.4)", "/api/v1/dashboards/sources", lambda d: "k8s" in d["sources"] and "cluster" in d["values"]),
        ("Events allowlist + runtime counters (v9.3)", "/api/v1/events/allowlist", lambda d: "entries" in d and "counts" in d and "runtime" in d),
        ("Events allowlist editor options (v9.3)", "/api/v1/events/allowlist/options", lambda d: "agents" in d and "groups" in d and {c["key"] for c in d["catalog"]} >= {"rule", "image", "sha256", "dst_ip", "raw"}),
        ("Events allowlist export (v9.3)", "/api/v1/events/allowlist/export", lambda d: "text" in d and "count" in d),
        ("Events hide muted detections by default (v9.3)", "/api/v1/get-alerts?page_size=1&muted_only=true", lambda d: "total" in d),
        ("WAF shared backend groups (v8.9)", "/api/v1/waf/backend-groups", lambda d: isinstance(d, list)),
        ("WAF scale-up detection rule (v8.9)", "/api/v1/detections/rules",
         lambda d: "WAF-SCALE-UP" in {r.get("rule_id") for r in d}),
        ("WAF gateway detection rules", "/api/v1/detections/rules",
         lambda d: {"WAF-GATEWAY-DOWN", "WAF-GATEWAY-SYNC"} <= {r.get("rule_id") for r in d}),
        ("Detection engine status", "/api/v1/detections/status", lambda d: "stats" in d or "enabled" in d),
        ("AI flows overview", "/api/v1/aiflows/overview?hours=168", lambda d: "kpis" in d),
        ("AI provider catalog", "/api/v1/aiflows/providers", lambda d: True),
        ("data access map", "/api/v1/aiflows/data-access", lambda d: "nodes" in d and "edges" in d),
        ("Email security overview", "/api/v1/email/overview?hours=24", lambda d: "kpis" in d and "trend" in d),
        ("Email messages", "/api/v1/email/messages?page_size=5", lambda d: "items" in d and "total" in d),
        ("Email quarantine", "/api/v1/email/quarantine", lambda d: "items" in d),
        ("Email policy", "/api/v1/email/policy", lambda d: "rules" in d and "org_domains" in d),
        ("Email allow/block lists", "/api/v1/email/lists", lambda d: isinstance(d, list)),
        ("Email connectors", "/api/v1/email/connectors", lambda d: isinstance(d, list)),
        ("Email setup instructions", "/api/v1/email/setup", lambda d: "check_policy_service" in d["mailserver"]["postfix_main_cf"]),
        ("Email status (poller / policy server)", "/api/v1/email/status", lambda d: "policy_server" in d),
        ("Syslog listener (public port, refused count)", "/api/v1/syslog/status", lambda d: "public_port" in d and "rejected" in d),
        ("Sample data scan (super admin)", "/api/v1/admin/sample-data", lambda d: "categories" in d),
        ("APM overview", "/api/v1/apm/overview?hours=24", lambda d: "kpis" in d and "tiers" in d and "hints" in d),
        ("APM components", "/api/v1/apm/components?hours=24", lambda d: "tiles" in d),
        ("APM request flow", "/api/v1/apm/requests?mode=all&hours=1", lambda d: "requests" in d and "clients" in d),
        ("APM service map + SLOs", "/api/v1/apm/service-map?hours=24", lambda d: "nodes" in d and "edges" in d),
        ("APM setup guide", "/api/v1/apm/setup", lambda d: "components" in d and len(d.get("reference", [])) >= 9),
        ("APM regions", "/api/v1/apm/regions?hours=24", lambda d: "groups" in d and "countries" in d),
        ("APM overview by region", "/api/v1/apm/overview?hours=24&region=g:india", lambda d: "kpis" in d and "region" in d),
        ("APM detection rules registered", "/api/v1/detections/rules",
         lambda d: {"APM-LATENCY-SPIKE", "APM-SLOW-QUERY", "APM-ERROR-RATE"} <= {r.get("rule_id") for r in d}),
        # v9.1 apm
        ("APM setup guide: WebLogic / Forms / Reports + configurable components", "/api/v1/apm/setup",
         lambda d: {"weblogic", "forms", "reports"} <= {r["engine"] for r in d.get("reference", [])} and "nginx" in d.get("configurable", {})),
        ("APM configuration change log", "/api/v1/apm/configure/changes", lambda d: "changes" in d),
        ("APM Forms & Reports", "/api/v1/apm/forms?hours=24", lambda d: "agents" in d and "series" in d),
        # v9.4 apm process workflow (read-only)
        ("APM process workflow targets (v9.4)", "/api/v1/apm/workflow/targets",
         lambda d: "agents" in d and "targets" in d and d.get("snapshot_every_s") == 300),
        ("DB replication pairs", "/api/v1/db/replication/pairs", lambda d: "pairs" in d),
        ("DB replication candidates", "/api/v1/db/replication/candidates", lambda d: "instances" in d),
        ("DB replication summary", "/api/v1/db/replication/summary", lambda d: "pairs" in d and "worst" in d),
        ("DB replication rules registered", "/api/v1/detections/rules",
         lambda d: {"DB-REPLICATION-LAG", "DB-REPLICATION-BROKEN", "DB-ROLE-CHANGE"} <= {r.get("rule_id") for r in d}),
        ("Integrations (live state of every integration)", "/api/v1/integrations/summary",
         lambda d: {"agents", "channels", "email", "syslog", "network", "waf", "grafana"}
         <= {s.get("id") for s in d.get("sections", [])} and all("state" in s for s in d["sections"])),
        ("profile carries the display time zone", "/api/v1/me", lambda d: "timezone" in d),
        # v8.8 — AI-flow matching sources, evidence-based compliance, scheduled reports
        ("AI flows: matching sources", "/api/v1/aiflows/overview?hours=24", lambda d: "provider_ips" in d.get("sources", {})),
        ("AI flows: software flow", "/api/v1/aiflows/software-flow?hours=24", lambda d: "workstations" in d),
        ("compliance RBI evidence report", "/api/v1/compliance/report?framework=rbi",
         lambda d: d.get("summary", {}).get("controls", 0) > 0 and "coverage_gaps" in d),
        ("compliance endpoint posture", "/api/v1/compliance/posture", lambda d: isinstance(d, list)),
        ("compliance attestations (manual control)", "/api/v1/compliance/controls/RBI-ITGOV-BCP/attestations",
         lambda d: isinstance(d, list)),
        ("scheduled reports", "/api/v1/compliance/scheduled-reports", lambda d: isinstance(d, list)),
        ("scheduled report types", "/api/v1/compliance/report-types",
         lambda d: {"rbi", "compliance", "soc2"} <= {t["id"] for t in d.get("report_types", [])}),
        # v9.1 — patch level data + OS-level compliance
        ("patch inventory fleet", "/api/v1/compliance/patches",
         lambda d: "summary" in d and isinstance(d.get("agents"), list) and "overdue_days" in d["summary"]),
        ("patch latest Windows builds", "/api/v1/compliance/patches/builds", lambda d: isinstance(d, list)),
        ("OS compliance report", "/api/v1/compliance/os",
         lambda d: "summary" in d and "by_os" in d and isinstance(d.get("agents"), list) and "trend" in d),
        ("OS compliance trend", "/api/v1/compliance/os/trend?days=7", lambda d: isinstance(d, list)),
        ("scheduled report type os_compliance", "/api/v1/compliance/report-types",
         lambda d: "os_compliance" in {t["id"] for t in d.get("report_types", [])}),
        # v9.3 install — server address picker, shell-labelled manual commands, per-technology credentials
        ("install server address candidates (v9.3)", "/api/v1/agents/install/addresses",
         lambda d: isinstance(d.get("items"), list) and "recommended" in d and "found" in d.get("certificate", {})),
        ("install manual commands per shell (v9.3)", "/api/v1/agents/install/manual-commands",
         lambda d: len(d.get("uninstall", [])) == 2 and len(d.get("upgrade", [])) == 3
         and all(c["command"].isascii() and c["label"] for c in d["uninstall"] + d["upgrade"])),
        ("monitor credential technologies (v9.3)", "/api/v1/monitor-credentials/technologies",
         lambda d: {"oracle", "postgresql", "apache", "nginx"} <= {t["key"] for t in d.get("technologies", [])}),
        ("monitor credentials list, no secrets (v9.3)", "/api/v1/monitor-credentials",
         lambda d: isinstance(d.get("items"), list) and not any("password" in i.get("values", {}) for i in d["items"])),
    ]
    listener = {}
    for name, path, good in checks:
        st, body = call(base, path, token=token)
        d = body.get("data") if isinstance(body, dict) else None
        if d is None:
            d = {}                      # keep [] as [] — an empty list is a valid answer
        ok = st == 200 and good(d)
        note = "" if ok else f"HTTP {st}: {str(body)[:90]}"
        if name.startswith("syslog status") and ok:
            listener = d
            note = f"udp/{d.get('udp_port')} tcp/{d.get('tcp_port')}, received={d.get('received')}"
        if name.startswith("XDR connections") and ok:
            note = f"{len(d.get('arcs', []))} arcs, {d.get('unlocated', 0)} unlocated"
        record(name, ok, note)

    # 4b. routing of the first protected site (none on a fresh install) ------
    st, body = call(base, "/api/v1/waf/sites", token=token)
    sites = body.get("data") if isinstance(body, dict) else None
    sites = sites.get("sites", []) if isinstance(sites, dict) else (sites or [])
    if sites and isinstance(sites[0], dict) and sites[0].get("id") is not None:
        sid = sites[0]["id"]
        st, body = call(base, f"/api/v1/waf/sites/{sid}/routing", token=token)
        d = (body.get("data") if isinstance(body, dict) else None) or {}
        record(f"WAF routing (site {sid})", st == 200 and "pools" in d and "routes" in d,
               "" if st == 200 else f"HTTP {st}: {str(body)[:90]}")
        st, body = call(base, f"/api/v1/waf/sites/{sid}/backends", token=token)
        d = (body.get("data") if isinstance(body, dict) else None) or {}
        record(f"WAF backends panel (site {sid}, v8.9)", st == 200 and "pools" in d and "hostnames" in d and "probing_gateways" in d,
               "" if st == 200 else f"HTTP {st}: {str(body)[:90]}")
        st, body = call(base, f"/api/v1/waf/sites/{sid}/deployment", token=token)
        d = (body.get("data") if isinstance(body, dict) else None) or {}
        record(f"WAF site deployment (site {sid}, v9.0)", st == 200 and "summary" in d and "gateways" in d,
               (d.get("summary") or {}).get("label", "") if st == 200 else f"HTTP {st}: {str(body)[:90]}")
        st, body = call(base, f"/api/v1/waf/sites/cert-candidates?hostname={sites[0].get('hostname')}&site_id={sid}", token=token)
        d = (body.get("data") if isinstance(body, dict) else None) or {}
        record(f"WAF site certificate candidates (site {sid}, v9.0)", st == 200 and "candidates" in d and "automatic_note" in d,
               "" if st == 200 else f"HTTP {st}: {str(body)[:90]}")
    else:
        record("WAF routing", True, "no protected sites yet — skipped")

    # 5a. WAF URL detection (harmless write: analyses one obvious SQLi URL) ---
    st, body = call(base, "/api/v1/waf/url-check", "POST", token=token,
                    body={"url": "http://smoke.test/item?id=1' OR '1'='1"})
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("WAF URL detection", st == 200 and d.get("verdict") in ("suspicious", "malicious"),
           f"verdict={d.get('verdict')} score={d.get('score')}")

    # 5b. agent components (needs an agent name; skipped on an empty fleet) ---
    st, body = call(base, "/api/v1/get-agents", token=token)
    agents = ((body.get("data") or {}).get("agents") or []) if isinstance(body, dict) else []
    if agents:
        name = agents[0].get("agent_name")
        st, body = call(base, f"/api/v1/agent-components?agent_name={name}", token=token)
        d = (body.get("data") if isinstance(body, dict) else None) or {}
        record("agent components", st == 200 and "components" in d,
               f"{name}: {len(d.get('components', []))} component(s)")
    else:
        record("agent components", True, "no agents enrolled yet — skipped")

    # 5b2. agent health (v8.9): the agent's own CPU per collector from its last snapshot --------
    if agents:
        name = agents[0].get("agent_name")
        st, body = call(base, f"/api/v1/agent-health?agent_name={name}&points=5", token=token)
        d = (body.get("data") if isinstance(body, dict) else None) or {}
        snap = d.get("snapshot")
        record("agent health", st == 200 and "snapshot" in d and "history" in d and "labels" in d,
               f"{name}: " + (f"{snap.get('agent_cpu_core_percent')}% of one core, throttled={bool(snap.get('agent_throttled'))}"
                              if snap else "no snapshot yet"))
        st, body = call(base, "/api/v1/agent-health?agent_name=no-such-agent-smoke", token=token)
        record("agent health: unknown agent is 404", st == 404)
        st, body = call(base, "/api/v1/agent-health/profile", "POST", token=token,
                        body={"agent_name": name, "seconds": 1})
        record("agent health: profile validates seconds (2–60)", st == 422)
    else:
        record("agent health", True, "no agents enrolled yet — skipped")

    # 5c. email security: score a block-list round trip (harmless, cleaned up) -
    probe_value = "smoke-test-block.invalid"
    st, body = call(base, "/api/v1/email/lists", "POST", token=token,
                    body={"list_type": "block", "entries": f"{probe_value}, not-valid@@", "note": "smoke test"})
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    added = [e for e in d.get("added", []) if e.get("value") == probe_value]
    record("Email block list add (multi-entry)", st == 200 and (added or probe_value in d.get("duplicates", []))
           and d.get("invalid") == ["not-valid@@"], f"HTTP {st}: {str(body)[:90]}" if st != 200 else "")
    st, body = call(base, "/api/v1/email/lists?list_type=block&q=smoke-test-block", token=token)
    ids = [e["id"] for e in ((body.get("data") if isinstance(body, dict) else None) or [])]
    if ids:
        st, _ = call(base, "/api/v1/email/lists/delete", "POST", token=token, body={"ids": ids})
    record("Email block list remove", bool(ids) and st == 200)
    st, body = call(base, "/api/v1/detections/rules", token=token)
    rules = {r.get("rule_id") for r in ((body.get("data") if isinstance(body, dict) else None) or [])}
    record("Email SOC rules registered", {"EMAIL-PHISH", "EMAIL-MALWARE", "EMAIL-SPOOF", "EMAIL-BEC"} <= rules)

    # 5d. VAPT (read-only: overview, branding, and an invalid target refused) --
    st, body = call(base, "/api/v1/vapt/overview", token=token)
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("VAPT overview", st == 200 and isinstance(d.get("targets"), list) and "max_rps" in (d.get("limits") or {}),
           f"{len(d.get('targets') or [])} target(s)" if st == 200 else f"HTTP {st}: {str(body)[:90]}")
    st, body = call(base, "/api/v1/vapt/branding", token=token)
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("VAPT report branding", st == 200 and bool(d.get("company_name")),
           f"{d.get('company_name')}, logo={'yes' if d.get('has_logo') else 'wordmark'}" if st == 200 else f"HTTP {st}")
    st, body = call(base, "/api/v1/vapt/targets", "POST", token=token, body={"url": "ftp://not-a-web-app"})
    record("VAPT refuses a non-HTTP target", st in (403, 422), f"HTTP {st}")
    # 5d. v8.8 endpoint blocking: direction + scope round trip (harmless, cleaned up) --
    st, body = call(base, "/api/v1/response/endpoint", token=token)
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("Endpoint IP-block status", st == 200 and "agents" in d and "groups" in d,
           f"{len(d.get('agents', []))} agent(s)" if st == 200 else f"HTTP {st}: {str(body)[:90]}")
    probe_ip = "198.51.100.254"
    st, body = call(base, "/api/v1/response/block", "POST", token=token,
                    body={"ip": probe_ip, "direction": "outbound", "scope": "none", "deny_on_sites": False,
                          "reason": "smoke test"})
    st2, body2 = call(base, "/api/v1/response/blocklist", token=token)
    rowp = next((r for r in ((body2.get("data") if isinstance(body2, dict) else None) or []) if r.get("ip") == probe_ip), {})
    st3, _ = call(base, "/api/v1/response/unblock", "POST", token=token, body={"ip": probe_ip})
    record("Block with direction/scope (+ unblock)", st == 200 and rowp.get("direction") == "outbound"
           and rowp.get("scope") == "none" and st3 == 200, f"HTTP {st}/{st2}/{st3}")
    st, body = call(base, "/api/v1/response/block", "POST", token=token, body={"ip": probe_ip, "direction": "sideways"})
    record("Block rejects a bad direction", st == 400)
    # v9.2 dashboards query engine: a query over the agents source answers (empty series are fine on a fresh install)
    st, body = call(base, "/api/v1/dashboards/query", method="POST", token=token,
                    body={"last": "1h", "queries": [{"ref": "A", "source": "agents", "metric": "cpu_percent", "group_by": ["agent"]}]})
    record("Dashboards query engine (v9.2)", st == 200 and "results" in (body.get("data") or {}) and "A" in body["data"]["results"], f"HTTP {st}")
    st, body = call(base, "/api/v1/dashboards/query", method="POST", token=token,
                    body={"last": "1h", "queries": [{"ref": "S", "source": "sql", "sql": "delete from cloud_metrics"}]})
    record("Dashboards SQL guard refuses writes (v9.2)", st == 200 and "only SELECT" in (body.get("data", {}).get("errors", {}).get("S") or ""), f"HTTP {st}")
    # v9.1 cloud images by OS family: no account in the smoke run → the route answers 404 (not 405 / 422)
    st, body = call(base, "/api/v1/cloud/accounts/0/images?shape=VM.Standard.E4.Flex", token=token)
    record("Cloud images by OS family route (v9.1)", st in (404, 403), f"HTTP {st}: {str(body)[:90]}")
    # 5d'. v9.1 multi-line lists: a range + an invalid entry with per-entry results and an expiry (cleaned up)
    st, body = call(base, "/api/v1/response/block", "POST", token=token,
                    body={"ips": ["198.51.100.248-198.51.100.249", "not-an-ip"], "skip_invalid": True, "scope": "none",
                          "deny_on_sites": False, "expires_hours": 1, "reason": "smoke test"})
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    res = d.get("results") or []
    st2, _ = call(base, "/api/v1/response/unblock", "POST", token=token, body={"ips": ["198.51.100.248/31"]})
    record("Block list: range → CIDR, per-entry results, expiry (v9.1)",
           st == 200 and d.get("ips") == ["198.51.100.248/31"] and d.get("invalid") == 1 and bool(d.get("expires_at"))
           and len(res) == 2 and res[1].get("ok") is False and st2 == 200,
           f"HTTP {st}/{st2}: {str(body)[:90]}" if st != 200 else "")
    st, body = call(base, "/api/v1/response/software-blocks/bulk", "POST", token=token,
                    body={"entries": ["svchost.exe", "sentinel-agent.exe"], "block_run": True})
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("Bulk software block refuses critical programs per entry (v9.1)",
           st == 200 and d.get("created") == 0 and len(d.get("results") or []) == 2
           and all(r.get("ok") is False for r in d.get("results") or []), f"HTTP {st}: {str(body)[:90]}" if st != 200 else "")
    st, body = call(base, "/api/v1/xdr/country/US?minutes=60", token=token)
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("XDR country drill-down", st == 200 and "totals" in d and "remote_ips" in d,
           "" if st == 200 else f"HTTP {st}: {str(body)[:90]}")
    st, body = call(base, "/api/v1/response/software", token=token)
    record("Blocked software list", st == 200 and isinstance(body.get("data") if isinstance(body, dict) else None, list))
    st, body = call(base, "/api/v1/response/software/preview", "POST", token=token,
                    body={"path": r"C:\Windows\System32\lsass.exe"})
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("Software block safety check", st == 200 and bool((d.get("safety") or {}).get("critical")))
    st, body = call(base, "/api/v1/response/software/block", "POST", token=token,
                    body={"path": r"C:\Windows\System32\lsass.exe", "block_run": True})
    record("Software block refuses a critical program", st == 400)
    # 5e. v8.9 Blocking dashboard: overview + items + unblock everywhere + undo (harmless probe, cleaned up)
    st, body = call(base, "/api/v1/response/blocking/overview", token=token)
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("Blocking overview KPIs", st == 200 and "by_type" in d and "by_state" in d and "gateways" in d and "agents" in d,
           f"{d.get('blocked')} blocked, {d.get('by_state', {}).get('not_enforced')} not enforced" if st == 200 else f"HTTP {st}: {str(body)[:90]}")
    probe_ip = "198.51.100.253"
    st0, _ = call(base, "/api/v1/response/block", "POST", token=token,
                  body={"ip": probe_ip, "direction": "inbound", "scope": "none", "deny_on_sites": False, "reason": "smoke test"})
    st, body = call(base, "/api/v1/response/blocking/items?type=ip&q=" + probe_ip, token=token)
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    rowp = next((r for r in d.get("items", []) if r.get("key") == f"ip:{probe_ip}"), {})
    record("Blocking items lists a new block with its enforcement state", st0 == 200 and st == 200 and rowp.get("state") in
           ("enforced", "partial", "pending", "not_enforced") and rowp.get("reason") == "smoke test" and "enforcement" in rowp,
           f"state={rowp.get('state')} where={rowp.get('enforcement', {}).get('enforcing')} reasons={rowp.get('enforcement', {}).get('reasons')}"
           if rowp else f"HTTP {st0}/{st}: {str(body)[:90]}")
    st, body = call(base, f"/api/v1/response/blocking/item?key=ip:{probe_ip}", token=token)
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("Blocking item drill-down (matrix + timeline)", st == 200 and "gateways" in d and "agents" in d and "timeline" in d)
    st, body = call(base, "/api/v1/response/blocking/unblock", "POST", token=token, body={"keys": [f"ip:{probe_ip}"]})
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    res = (d.get("results") or [{}])[0]
    snap = res.get("snapshot")
    record("Blocking unblock everywhere (audited, with undo snapshot)", st == 200 and d.get("released") == 1 and res.get("released")
           and "global blocklist" in (res.get("where") or []) and bool(snap), f"HTTP {st}: {str(body)[:90]}" if st != 200 else "")
    st, body = call(base, "/api/v1/response/blocking/items?status=unblocked&q=" + probe_ip, token=token)
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("Blocking lists the unblocked item (green, who/when)", st == 200 and any(
        r.get("key") == f"ip:{probe_ip}" and r.get("state") == "unblocked" and r.get("unblocked_by") for r in d.get("items", [])))
    if snap:
        st, body = call(base, "/api/v1/response/blocking/reblock", "POST", token=token, body={"snapshots": [snap]})
        d = (body.get("data") if isinstance(body, dict) else None) or {}
        st2, body2 = call(base, "/api/v1/response/blocking/items?type=ip&q=" + probe_ip, token=token)
        back = any(r.get("key") == f"ip:{probe_ip}" and r.get("active") for r in ((body2.get("data") or {}).get("items") or []))
        call(base, "/api/v1/response/blocking/unblock", "POST", token=token, body={"keys": [f"ip:{probe_ip}"]})   # clean up
        record("Blocking undo (re-block from snapshot)", st == 200 and d.get("restored") == 1 and back, f"HTTP {st}/{st2}")
    st, _ = call(base, "/api/v1/response/blocking/items?type=planet", token=token)
    record("Blocking items rejects an unknown type", st == 400)
    # 5e. v9.1 kill / trace / file drill-down / action history --------------
    st, body = call(base, "/api/v1/response/actions?hours=24", token=token)
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("Response action history (v9.1)", st == 200 and "actions" in d and "counts" in d, f"HTTP {st}")
    st, _ = call(base, "/api/v1/response/kill", "POST", token=token, body={"agent_name": "smoke-no-such-agent", "pid": 1})
    record("Kill refuses an unknown agent (v9.1)", st == 404, f"HTTP {st}")
    st, body = call(base, "/api/v1/response/kill", "POST", token=token, body={"agent_name": "smoke-no-such-agent"})
    record("Kill needs a selector (v9.1)", st in (400, 404), f"HTTP {st}")
    st, body = call(base, "/api/v1/response/trace", "POST", token=token, body={"ip": "203.0.113.250", "hours": 1})
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("Trace an address: history-only timeline saved (v9.1)", st == 200 and d.get("kind") == "ip" and "timeline" in d and d.get("id"),
           f"HTTP {st}: {str(body)[:90]}" if st != 200 else f"trace #{d.get('id')}, {len(d.get('timeline') or [])} event(s)")
    if d.get("id"):
        st, body = call(base, f"/api/v1/response/trace/{d['id']}", token=token)
        record("Saved trace re-read (v9.1)", st == 200 and (body.get("data") or {}).get("id") == d["id"], f"HTTP {st}")
    st, _ = call(base, "/api/v1/response/trace", "POST", token=token, body={"ip": "not-an-address"})
    record("Trace rejects a malformed address (v9.1)", st == 400, f"HTTP {st}")
    st, body = call(base, "/api/v1/xdr/file?sha256=" + "0" * 64, token=token)
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("File drill-down (v9.1)", st == 200 and "agents" in d and "timeline" in d and "software_blocks" in d, f"HTTP {st}")
    st, _ = call(base, "/api/v1/xdr/file", token=token)
    record("File drill-down needs path or sha256 (v9.1)", st == 400, f"HTTP {st}")
    st, body = call(base, "/api/v1/response/processes?agent_name=smoke-no-such-agent", token=token)
    record("Agent process list: unknown agent answers 404 (v9.1)", st == 404, f"HTTP {st}")
    st, body = call(base, "/api/v1/response/deny-list", "POST", token=token, body={"type": "ip", "value": "203.0.113.250", "reason": "smoke"})
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("Add to deny list answers plainly with or without the threat module (v9.1)", st == 200 and "available" in d,
           ("threat module present" if d.get("available") else "threat module not installed — said so") if st == 200 else f"HTTP {st}")
    # 5d-bis. v9.3 XDR drill-downs: port, subnet, desktops; trace export
    st, body = call(base, "/api/v1/xdr/port/443?hours=24", token=token)
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("Port drill-down (v9.3)", st == 200 and "listeners" in d and "connections" in d
           and (d.get("block") or {}).get("endpoint_port_block", {}).get("supported") is False, f"HTTP {st}")
    st, _ = call(base, "/api/v1/xdr/port/70000", token=token)
    record("Port drill-down rejects a bad port (v9.3)", st == 400, f"HTTP {st}")
    st, body = call(base, "/api/v1/xdr/subnet?cidr=10.0.0.0/24&hours=24", token=token)
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("Subnet drill-down (v9.3)", st == 200 and d.get("cidr") == "10.0.0.0/24" and "hosts" in d and "block_preview" in d, f"HTTP {st}")
    st, _ = call(base, "/api/v1/xdr/subnet?cidr=10.0.0.0/4", token=token)
    record("Subnet drill-down refuses a range wider than /8 (v9.3)", st == 400, f"HTTP {st}")
    st, body = call(base, "/api/v1/xdr/desktops", token=token)
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("Desktops list (v9.3)", st == 200 and "desktops" in d and "summary" in d, f"HTTP {st}: {len(d.get('desktops') or [])} desktop(s)")
    st, body = call(base, "/api/v1/xdr/desktops?format=csv", token=token)
    record("Desktops CSV export (v9.3)", st == 200 and isinstance(body, str) and "agent_name,host_name,users" in body, f"HTTP {st}")
    st, _ = call(base, "/api/v1/xdr/desktop/smoke-no-such-agent", token=token)
    record("Desktop drill-down: unknown agent answers 404 (v9.3)", st == 404, f"HTTP {st}")
    # v9.4 APM process workflow: validation answers (nothing is asked of any agent, nothing written)
    st, _ = call(base, "/api/v1/apm/workflow?agent_name=smoke-no-such-agent", token=token)
    record("APM workflow: unknown agent answers 404 (v9.4)", st == 404, f"HTTP {st}")
    st, _ = call(base, "/api/v1/apm/workflow?agent_name=smoke-no-such-agent&scope=rm%20-rf", token=token)
    record("APM workflow: a bad service scope answers 400 (v9.4)", st == 400, f"HTTP {st}")
    st, _ = call(base, "/api/v1/apm/workflow/diff?agent_name=smoke-no-such-agent&from=not-a-time", token=token)
    record("APM workflow diff: a bad time answers 400 (v9.4)", st == 400, f"HTTP {st}")
    st, body = call(base, "/api/v1/response/traces?limit=1", token=token)
    tl = (body.get("data") if isinstance(body, dict) else None) or []
    if tl:
        req = urllib.request.Request(f"{base}/api/v1/response/traces/{tl[0]['id']}/export?format=pdf")
        req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                pdf_ok, note = r.status == 200 and r.read(4) == b"%PDF", f"trace #{tl[0]['id']}"
        except Exception as e:  # noqa: BLE001
            pdf_ok, note = False, str(e)[:90]
        record("Trace export as PDF (v9.3)", pdf_ok, note)
        st, _ = call(base, f"/api/v1/response/traces/{tl[0]['id']}/export?format=xls", token=token)
        record("Trace export refuses an unknown format (v9.3)", st == 400, f"HTTP {st}")
    st, _ = call(base, "/api/v1/response/traces/999999999/export?format=pdf", token=token)
    record("Trace export: unknown trace answers 404 (v9.3)", st == 404, f"HTTP {st}")
    # 5e. v9.1 threat intelligence: a rule is validated with precise errors; a test-run writes nothing
    st, body = call(base, "/api/v1/threat/rules/test", "POST", token=token,
                    body={"rule": {"name": "", "event_type": "nope", "conditions": [], "actions": []}, "hours": 1})
    detail = str((body or {}).get("detail") if isinstance(body, dict) else body)
    record("Threat rule validation reports every problem (v9.1)", st == 400 and "name:" in detail and "event_type:" in detail and "actions:" in detail,
           "" if st == 400 else f"HTTP {st}")
    st, body = call(base, "/api/v1/threat/rules/test", "POST", token=token, body={"hours": 1, "rule": {
        "name": "smoke test", "event_type": "auth", "conditions": [{"field": "outcome", "op": "contains", "value": "fail"}],
        "window": {"minutes": 5, "count": 20, "group_by": "auth_source_ip"}, "actions": [{"type": "alert", "severity": 3}]}})
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("Threat rule test-run against stored events (v9.1)", st == 200 and "matched" in d and "would_fire" in d and "scanned" in d,
           f"{d.get('scanned', '?')} auth events scanned, {d.get('matched', '?')} matched" if st == 200 else f"HTTP {st}")
    # 5f. v9.3 Events allowlist: an entry is validated with precise errors; a preview writes nothing
    st, body = call(base, "/api/v1/events/allowlist", "POST", token=token,
                    body={"name": "", "action": "ignore", "matchers": {"category": ["process"]}})
    detail = str((body or {}).get("detail") if isinstance(body, dict) else body)
    record("Allowlist entry validation reports every problem (v9.3)",
           st == 400 and "name:" in detail and "reason:" in detail and "action:" in detail and "whole class" in detail,
           "" if st == 400 else f"HTTP {st}")
    st, body = call(base, "/api/v1/events/allowlist/preview", "POST", token=token,
                    body={"matchers": {"process": ["smoke-no-such-process.exe"]}})
    d = (body.get("data") if isinstance(body, dict) else None) or {}
    record("Allowlist preview counts stored events of 24 h / 7 d (v9.3)",
           st == 200 and d.get("events") == {"24h": 0, "7d": 0} and "scanned" in d,
           f"{d.get('scanned', '?')} events scanned" if st == 200 else f"HTTP {st}")
    st, _ = call(base, "/api/v1/events/allowlist/draft?alert_id=999999999", token=token)
    record("Allowlist draft of an unknown event is 404 (v9.3)", st == 404, f"HTTP {st}")
    st, _ = call(base, "/api/v1/threat/verdict?value=not%20an%20indicator%20!!", token=token)
    record("Threat verdict rejects a malformed value (v9.1)", st == 400)
    st, _ = call(base, "/api/v1/threat/sources", "POST", token=token, body={"kind": "feed", "source_id": "not-a-feed"})
    record("Threat source add rejects an unknown feed (v9.1)", st == 400)

    # 5d. RBI evidence PDF (v8.8) ---------------------------------------------
    req = urllib.request.Request(base + "/api/v1/compliance/report.pdf?framework=rbi")
    req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            pdf = r.read()
        record("compliance RBI report PDF", pdf.startswith(b"%PDF"), f"{len(pdf)} bytes")
    except Exception as e:  # noqa: BLE001
        record("compliance RBI report PDF", False, str(e)[:90])
    # 5e. v9.1 OS compliance PDF + unknown-agent 404 ------------------------------
    req = urllib.request.Request(base + "/api/v1/compliance/os/report.pdf")
    req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            pdf = r.read()
        record("OS compliance report PDF", pdf.startswith(b"%PDF"), f"{len(pdf)} bytes")
    except Exception as e:  # noqa: BLE001
        record("OS compliance report PDF", False, str(e)[:90])
    st, _ = call(base, "/api/v1/compliance/patches/no-such-agent-smoke", token=token)
    record("patch inventory of an unknown agent is 404", st == 404, f"HTTP {st}")

    # 5c. v9.0 live tail of a gateway's log (read-only) ------------------------
    st, body = call(base, "/api/v1/waf/gateways", token=token)
    gws = (body.get("data") or []) if isinstance(body, dict) else []
    if gws:
        st, body = call(base, f"/api/v1/waf/gateways/{gws[0]['id']}/logs/tail?limit=20", token=token)
        d = (body.get("data") or {}) if isinstance(body, dict) else {}
        st2, body2 = call(base, f"/api/v1/waf/gateways/{gws[0]['id']}/logs/tail?after_id={d.get('last_id') or 0}", token=token)
        record("WAF gateway live log tail (v9.0)", st == 200 and st2 == 200 and "items" in d and "last_id" in d,
               f"{gws[0]['name']}: {len(d.get('items') or [])} entries")
    else:
        st, _ = call(base, "/api/v1/waf/gateways/999999999/logs/tail", token=token)
        record("WAF gateway live log tail (v9.0)", st == 404, "no gateway registered — unknown id answers 404")
    # 5c. v9.0 one-line installer: an unknown code is refused without detail ---
    st, body = call(base, "/api/v1/waf-cloud/bootstrap.sh?code=gbc_smoke-test-unknown")
    st2, body2 = call(base, "/api/v1/waf-cloud/bootstrap", "POST", body={"code": "gbc_smoke-test-unknown"})
    record("WAF node bootstrap refuses an unknown code (v9.0)", st == 404 and st2 == 404,
           "" if st == st2 == 404 else f"HTTP {st} / {st2}")

    # 5e. v9.1 antivirus integrations (catalogue, CRUD with secret hygiene, push results) ----
    st, body = call(base, "/api/v1/av/vendors", token=token)
    vendors = (body.get("data") or []) if isinstance(body, dict) else []
    record("antivirus vendor catalogue (v9.1)", st == 200 and {v.get("vendor") for v in vendors} >= {"defender_local", "mde", "crowdstrike", "trendmicro", "sophos", "kaspersky", "eset"}
           and all(v.get("caps") and v.get("unsupported") for v in vendors), f"{len(vendors)} vendor(s)")
    st, body = call(base, "/api/v1/av/connectors", "POST", token=token,
                    body={"vendor": "kaspersky", "name": "smoke-test-ksc", "credentials": {"username": "smoke", "password": "Smoke-Secret-Value-1"},
                          "config": {"base_url": "https://127.0.0.1:9", "push_blocks": False}})
    cid = ((body.get("data") or {}) if isinstance(body, dict) else {}).get("id")
    record("antivirus connector add — secret never returned (v9.1)", st == 201 and bool(cid) and "Smoke-Secret-Value-1" not in str(body),
           f"HTTP {st}: {str(body)[:90]}" if st != 201 else "")
    if cid:
        st, body = call(base, f"/api/v1/av/connectors/{cid}/test", "POST", token=token, timeout=40)
        d = (body.get("data") or {}) if isinstance(body, dict) else {}
        record("antivirus connector test reports the vendor error (v9.1)", st == 200 and d.get("ok") is False and bool(d.get("error")) and "Smoke-Secret" not in str(body),
               (d.get("error") or "")[:80])
        st, body = call(base, f"/api/v1/av/connectors/{cid}/isolate", "POST", token=token, body={"agent_name": "smoke", "confirm": True})
        record("antivirus unsupported action answers 501 with the reason (v9.1)", st == 501 and "console" in str(body).lower(), f"HTTP {st}")
        st, body = call(base, "/api/v1/av/detections?hours=24", token=token)
        record("antivirus detections list (v9.1)", st == 200 and isinstance(((body.get("data") or {}) if isinstance(body, dict) else {}).get("items"), list))
        st, body = call(base, "/api/v1/av/push-results?kind=hash&value=" + "0" * 64, token=token)
        record("antivirus push results (v9.1)", st == 200 and isinstance(body.get("data"), list) if isinstance(body, dict) else False)
        st, body = call(base, "/api/v1/integrations/summary", token=token)
        secs = ((body.get("data") or {}) if isinstance(body, dict) else {}).get("sections") or []
        record("Integrations summary has the antivirus section (v9.1)", any(s.get("id") == "antivirus" for s in secs))
        st, _ = call(base, f"/api/v1/av/connectors/{cid}", "DELETE", token=token)
        record("antivirus connector delete (v9.1)", st == 200)

    # 5f. v9.1 agent releases + one-click upgrades --------------------------
    st, body = call(base, "/api/v1/agent-releases", token=token)
    rels = ((body.get("data") or {}) if isinstance(body, dict) else {}).get("releases")
    record("agent releases list (v9.1)", st == 200 and isinstance(rels, list)
           and any(r.get("os") == "linux" and r.get("is_current") for r in rels),
           "" if st == 200 and rels else "the bundled src/binaries/linux_agent should be registered as the current Linux release at start")
    st, body = call(base, "/api/v1/agent-releases/fleet", token=token)
    fl = (body.get("data") or {}) if isinstance(body, dict) else {}
    record("agent fleet versions (v9.1)", st == 200 and "outdated" in fl and "by_os" in fl and "current" in fl)
    st, body = call(base, "/api/v1/agent-updates/batches", token=token)
    record("agent upgrade batches list (v9.1)", st == 200 and isinstance(body.get("data"), list) if isinstance(body, dict) else False)
    st, body = call(base, "/api/v1/agent-updates/batches", "POST", token=token, body={"all": True, "preview": True})
    pl = (body.get("data") or {}) if isinstance(body, dict) else {}
    record("agent upgrade plan preview creates nothing (v9.1)", st == 201 and "agents" in pl and "to_upgrade" in pl, f"HTTP {st}: {str(body)[:80]}" if st != 201 else "")
    lin = next((r for r in (rels or []) if r.get("os") == "linux"), None)
    if lin:
        st, _ = call(base, f"/api/v1/agent-releases/{lin['id']}/download")
        record("agent release download needs a one-time token (v9.1)", st == 403, f"HTTP {st}")

    # 5g. v9.3 backups to cloud buckets (read-only; the invalid writes are refused, nothing is stored) ----
    st, body = call(base, "/api/v1/backups/catalog", token=token)
    cat = (body.get("data") or {}) if isinstance(body, dict) else {}
    record("backup catalog: 5 providers, DB methods, presets (v9.3)", st == 200 and {p.get("id") for p in cat.get("providers") or []} == {"oci", "s3", "azure", "gcs", "s3compat"}
           and any(e.get("engine") == "oracle" for e in cat.get("engines") or []), f"HTTP {st}")
    st, body = call(base, "/api/v1/backups/overview", token=token)
    ov = (body.get("data") or {}) if isinstance(body, dict) else {}
    record("backup overview + loop state (v9.3)", st == 200 and "active_runs" in ov and "loop" in ov,
           "" if (ov.get("self_backup") or {}).get("pg_dump") else "note: pg_dump not found in the API container - the self-backup cannot dump the database")
    for path, name in (("/api/v1/backups/destinations", "destinations"), ("/api/v1/backups/policies", "policies")):
        st, body = call(base, path, token=token)
        record(f"backup {name} list (v9.3)", st == 200 and isinstance(body.get("data"), list) if isinstance(body, dict) else False)
    st, body = call(base, "/api/v1/backups/runs?limit=5", token=token)
    record("backup run history (v9.3)", st == 200 and isinstance(((body.get("data") or {}) if isinstance(body, dict) else {}).get("items"), list))
    st, body = call(base, "/api/v1/backups/schedule/preview", "POST", token=token,
                    body={"schedule": {"mode": "daily", "time": "02:30", "timezone": "Asia/Kolkata"}, "count": 2})
    nx = ((body.get("data") or {}) if isinstance(body, dict) else {}).get("next") or []
    st2, _ = call(base, "/api/v1/backups/schedule/preview", "POST", token=token, body={"schedule": {"mode": "cron", "cron": "61 * * * *"}})
    record("backup schedule preview + cron validation (v9.3)", st == 200 and len(nx) == 2 and st2 == 400, f"HTTP {st} / {st2}")
    st, body = call(base, "/api/v1/backups/destinations", "POST", token=token,
                    body={"name": "smoke-invalid", "provider": "s3", "bucket": "b", "region": "nowhere", "access_key_id": "x", "secret_access_key": "Smoke-Secret"})
    record("backup destination validation refuses a bad region, secret not echoed (v9.3)", st == 400 and "Smoke-Secret" not in str(body), f"HTTP {st}")
    st, _ = call(base, "/api/v1/backups/runs/999999999/download-link", "POST", token=token, body={})
    record("backup download link of an unknown run answers 404 (v9.3)", st == 404, f"HTTP {st}")
    # 5g. v9.3 patch jobs (install / rollback / OS upgrade, schedules) - reads + validation only, nothing is started
    st, body = call(base, "/api/v1/patching/batches", token=token)
    record("patch job batches list (v9.3)", st == 200 and isinstance(body.get("data"), list) if isinstance(body, dict) else False)
    st, body = call(base, "/api/v1/patching/schedules", token=token)
    record("patch schedules list (v9.3)", st == 200 and isinstance(body.get("data"), list) if isinstance(body, dict) else False)
    st, body = call(base, "/api/v1/patching/schedules/preview", "POST", token=token,
                    body={"frequency": "weekly", "weekdays": [6], "window_start": "02:00", "window_minutes": 120, "timezone": "Asia/Kolkata", "count": 2})
    wins = ((body.get("data") or {}) if isinstance(body, dict) else {}).get("windows") or []
    record("patch schedule window preview in a time zone (v9.3)", st == 200 and len(wins) == 2 and "IST" in wins[0].get("local", ""),
           "" if st == 200 else f"HTTP {st}: {str(body)[:80]} (tzdata missing in the image?)")
    st, _ = call(base, "/api/v1/patching/schedules/preview", "POST", token=token, body={"frequency": "daily", "window_start": "02:00", "timezone": "Mars/Olympus"})
    record("patch schedule rejects an unknown time zone (v9.3)", st == 422, f"HTTP {st}")
    st, body = call(base, "/api/v1/patching/os-upgrade", token=token)
    record("OS upgrade status per agent (v9.3)", st == 200 and isinstance(((body.get("data") or {}) if isinstance(body, dict) else {}).get("agents"), list))
    st, body = call(base, "/api/v1/patching/plan", "POST", token=token, body={"all": True, "prechecks": False})
    pl = (body.get("data") or {}) if isinstance(body, dict) else {}
    record("patch job plan creates nothing (v9.3)", st == 200 and "agents" in pl and "pending_items" in pl, f"HTTP {st}" if st != 200 else "")
    st, _ = call(base, "/api/v1/patching/os-upgrade/upgrade", "POST", token=token,
                 body={"agent_name": "no-such-agent-smoke", "confirm_hostname": "x", "acknowledge_backup": True})
    record("OS upgrade refuses an unknown agent (v9.3)", st == 404, f"HTTP {st}")
    st, body = call(base, "/api/v1/detections/rules", token=token)
    rids = {r.get("rule_id") for r in ((body.get("data") or []) if isinstance(body, dict) else [])} if st == 200 else set()
    record("patch job rules registered (v9.3)", {"PATCH-INSTALL-FAILED", "PATCH-REBOOT-OVERDUE", "OS-UPGRADE-FAILED"} <= rids,
           "" if rids else f"HTTP {st}")
    # 5h. v9.4 containers (read-only; the refusals write nothing; no DaemonSet token is created) ----
    st, body = call(base, "/api/v1/containers", token=token)
    cd = (body.get("data") or {}) if isinstance(body, dict) else {}
    record("containers list (v9.4)", st == 200 and isinstance(cd.get("containers"), list) and "summary" in cd and "options" in cd,
           f"HTTP {st}: {len(cd.get('containers') or [])} container(s)")
    st, body = call(base, "/api/v1/containers?k8s_cluster=smoke-none&namespace=default&pod=none", token=token)
    record("containers list with the Kubernetes pod filter (v9.4 contract)",
           st == 200 and ((body.get("data") or {}) if isinstance(body, dict) else {}).get("containers") == [], f"HTTP {st}")
    st, body = call(base, "/api/v1/containers/hosts", token=token)
    record("container hosts (v9.4)", st == 200 and isinstance(((body.get("data") or {}) if isinstance(body, dict) else {}).get("hosts"), list))
    st, body = call(base, "/api/v1/containers/flow-map?window=15", token=token)
    fm = (body.get("data") or {}) if isinstance(body, dict) else {}
    record("container flow map (v9.4)", st == 200 and "nodes" in fm and "edges" in fm, f"HTTP {st}")
    st, _ = call(base, "/api/v1/containers/agent/no-such-agent-smoke/" + "0" * 12, token=token)
    record("container drill-down: unknown container answers 404 (v9.4)", st == 404, f"HTTP {st}")
    st, _ = call(base, "/api/v1/containers/k8s/daemonset.yaml?cluster=Not_Valid", token=token)
    record("DaemonSet manifest refuses an invalid cluster name (v9.4)", st in (403, 422), f"HTTP {st}")
    st, _ = call(base, "/api/v1/containers/k8s/enroll", "POST", body={"token": "glk8s_" + "x" * 30, "cluster": "smoke", "node": "n1"})
    record("node-agent enrollment refuses an unknown token (v9.4)", st in (401, 429), f"HTTP {st}")
    record("container rules registered (v9.4)", {"CONTAINER-RESTART-LOOP", "CONTAINER-PRIVILEGED-NEW", "CONTAINER-OOM"} <= rids,
           "" if rids else "rules not readable")

    # 5h. v9.4 WAF HA group autoscaling - reads + refusals only, nothing is scaled or saved
    st, body = call(base, "/api/v1/waf/autoscale/groups", token=token)
    grps = (body.get("data") or []) if isinstance(body, dict) else []
    record("WAF autoscaling groups (v9.4)", st == 200 and isinstance(grps, list) and all("effective_mode" in g for g in grps), f"HTTP {st}")
    if grps:
        st, body = call(base, f"/api/v1/waf/autoscale/groups/{grps[0]['id']}", token=token)
        gd = (body.get("data") or {}) if isinstance(body, dict) else {}
        record("WAF autoscaling group view: policy, decision, metrics, OCI readiness (v9.4)",
               st == 200 and "decision" in gd and "series" in gd and "oci" in gd and len(gd.get("metrics_meta") or []) == 5, f"HTTP {st}")
        st, body = call(base, f"/api/v1/waf/autoscale/groups/{grps[0]['id']}/policy", "PUT", token=token,
                        body={"enabled": True, "mode": "automatic", "min_nodes": 5, "max_nodes": 2})
        record("WAF autoscaling policy validation refuses min > max (v9.4)", st == 400, f"HTTP {st}")
        st, _ = call(base, f"/api/v1/waf/autoscale/groups/{grps[0]['id']}/scale-out", "POST", token=token, body={"count": 1})
        record("WAF scale out now needs confirm=true (v9.4)", st == 400, f"HTTP {st}")
        st, body = call(base, f"/api/v1/waf/autoscale/groups/{grps[0]['id']}/actions?limit=5", token=token)
        record("WAF autoscaling history (v9.4)", st == 200 and isinstance(((body.get("data") or {}) if isinstance(body, dict) else {}).get("items"), list), f"HTTP {st}")
    else:
        record("WAF autoscaling group view (v9.4)", True, "skipped: no HA group yet")
    st, _ = call(base, "/api/v1/waf/autoscale/actions/999999999", token=token)
    record("WAF autoscaling action of an unknown id answers 404 (v9.4)", st == 404, f"HTTP {st}")
    st, body = call(base, "/api/v1/detections/rules", token=token)
    rids = {r.get("rule_id") for r in ((body.get("data") or []) if isinstance(body, dict) else [])} if st == 200 else set()
    record("WAF autoscaling rules registered (v9.4)", {"WAF-AUTOSCALE-FAILED", "WAF-AUTOSCALE-RECOMMEND"} <= rids, "" if rids else f"HTTP {st}")

    # 6. dashboard layout round-trip (harmless write) -------------------------
    probe = {"version": 1, "widgets": [{"i": "smoke-1", "type": "clock", "x": 0, "y": 0, "w": 3, "h": 2}], "settings": {}}
    st, _ = call(base, "/api/v1/me/dashboard?board=smoke-test", "PUT", token=token, body=probe)
    st2, body2 = call(base, "/api/v1/me/dashboard?board=smoke-test", token=token)
    saved = isinstance(body2, dict) and (body2.get("data") or {}).get("widgets")
    record("dashboard layout save + read-back", st == 200 and st2 == 200 and bool(saved))

    # 6b. display time zone round-trip (restores the previous value) ----------
    st, body = call(base, "/api/v1/me", token=token)
    tz_before = ((body.get("data") or {}) if isinstance(body, dict) else {}).get("timezone") or ""
    st, body = call(base, "/api/v1/me", "PUT", token=token, body={"timezone": "Asia/Kolkata"})
    st_bad, _ = call(base, "/api/v1/me", "PUT", token=token, body={"timezone": "Mars/Olympus"})
    call(base, "/api/v1/me", "PUT", token=token, body={"timezone": tz_before})
    record("display time zone save + validation",
           st == 200 and ((body.get("data") or {}) if isinstance(body, dict) else {}).get("timezone") == "Asia/Kolkata"
           and st_bad == 422)

    # 6c. v9.3 RBAC: /me carries the role + permissions; the Users page endpoints answer ----------
    st, body = call(base, "/api/v1/me", token=token)
    me = (body.get("data") or {}) if isinstance(body, dict) else {}
    record("v9.3 /me role + per-module permissions",
           st == 200 and bool(me.get("role_name")) and isinstance(me.get("effective_permissions"), dict),
           f"role {me.get('role_name')!r}, organization {((me.get('organization') or me.get('home_organization')) or {}).get('name')!r}")
    for path in ("/api/v1/rbac/catalog", "/api/v1/rbac/roles", "/api/v1/rbac/users", "/api/v1/rbac/organizations",
                 "/api/v1/rbac/sites", "/api/v1/rbac/scope-options"):
        st, body = call(base, path, token=token)
        record(f"v9.3 GET {path}", st == 200, f"HTTP {st}")
    st, body = call(base, "/api/v1/rbac/roles", token=token)
    keys = {r.get("builtin_key") for r in ((body.get("data") or []) if isinstance(body, dict) else [])}
    record("v9.3 built-in roles present", {"super_admin", "org_admin", "analyst", "operator", "read_only", "auditor"} <= keys,
           ", ".join(sorted(k for k in keys if k)))
    st_bad, _ = call(base, "/api/v1/rbac/roles", "POST", token=None, body={"name": "x"})
    record("v9.3 RBAC endpoints need a login", st_bad in (401, 403), f"HTTP {st_bad}")

    # 7. syslog listener end-to-end -------------------------------------------
    if not args.skip_syslog and listener.get("udp_port"):
        port = args.syslog_port or int(listener["udp_port"])
        before = int(listener.get("received", 0))
        line = b'<164>%ASA-4-106023: Deny tcp src outside:203.0.113.99/4444 dst inside:10.0.0.99/22 by access-group "SMOKE_TEST"'
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.sendto(line, (host, port))
            s.close()
            time.sleep(2.5)
            st, body = call(base, "/api/v1/syslog/status", token=token)
            after = int(((body.get("data") or {}) if isinstance(body, dict) else {}).get("received", 0))
            record("syslog UDP line received", after > before,
                   f"{host}:{port} — received {before} → {after}" if after > before else
                   f"sent to {host}:{port} but counter did not move (firewall/port mapping?)")
        except OSError as e:
            record("syslog UDP line received", False, f"could not send to {host}:{port}: {e}")

    return _summary()


def _summary() -> int:
    failed = [r for r in RESULTS if not r[1]]
    print(f"\n{'=' * 56}\n  {len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed"
          + (f" — {len(failed)} FAILED" if failed else " — all good ✔") + f"\n{'=' * 56}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
