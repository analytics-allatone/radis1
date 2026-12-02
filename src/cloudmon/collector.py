"""The cloud monitoring collector: every 30 s it looks at every enabled account, runs the feeds whose
schedule is due (inventory 10 min, metrics 5 min, events 5 min, flows 5 min, cost daily — per account
in `schedules`), stores what came back and records the outcome on the account row.

    sync_account(db, acct, feeds)   one synchronous pass (also what "Sync now" and Test use)
    store(db, acct, collected)      upserts: resources (gone_at), metrics (watermark), events (event_id),
                                    findings (provider + RADIS-derived), costs, flows (+ baselines)
    test_account(acct)              credentials check → identity string

Per-account API budget: `budget_per_min` requests per minute (Budget.min_gap_s) and at most 5 × that
per pass; a throttled answer (429) backs off exponentially and marks the account "throttled" until the
next pass. Credentials are decrypted only inside the adapter and never logged. The loop runs in one
process at a time (pg advisory lock) so a second API replica does not double-collect.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import traceback
from datetime import datetime, timedelta, timezone, date
from typing import Any, Optional

from sqlalchemy import select, text, update, delete
from sqlalchemy.dialects.postgresql import insert as pg_insert

from cloudmon.base import (Budget, CloudError, Collected, Finding, PROVIDER_LABEL, SENSITIVE_PORTS, now, parse_ts, utc)

FEEDS = ("inventory", "metrics", "events", "findings", "cost", "flows")
DEFAULT_SCHEDULES = {"inventory_min": 10, "metrics_min": 5, "events_min": 5, "cost_hours": 24, "flows_min": 5}
LOCK_ID = 0x5EC10D5
LOOP_S = 30
STATE: dict[str, Any] = {"running": set(), "last_loop": None, "errors": 0, "passes": 0}
TRANSPORT: dict = {}            # tests: {"oci": MockTransport, "aws": ..., "sleep": no-op}
PUBLIC_PORT_LABEL = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1521: "Oracle", 1433: "SQL Server", 6379: "Redis",
                     27017: "MongoDB", 9200: "Elasticsearch", 5900: "VNC", 445: "SMB", 139: "NetBIOS", 23: "Telnet", 21: "FTP"}


def schedules_of(acct) -> dict:
    return {**DEFAULT_SCHEDULES, **(acct.schedules or {})}


def due_feeds(acct, at: Optional[datetime] = None) -> set[str]:
    """Feeds whose next-run time (state.next.<feed>) has passed."""
    at = at or now()
    nxt = ((acct.state or {}).get("next") or {})
    due = set()
    for f in FEEDS:
        n = parse_ts(nxt.get(f))
        if n is None or n <= at:
            due.add(f)
    th = parse_ts((acct.state or {}).get("throttled_until"))
    if th and th > at:
        return set()
    return due


def next_times(acct, ran: set[str], at: Optional[datetime] = None) -> dict:
    at = at or now()
    s = schedules_of(acct)
    nxt = dict(((acct.state or {}).get("next") or {}))
    mins = {"inventory": s["inventory_min"], "metrics": s["metrics_min"], "events": s["events_min"], "flows": s["flows_min"],
            "findings": s["inventory_min"], "cost": s["cost_hours"] * 60}
    for f in ran:
        nxt[f] = (at + timedelta(minutes=max(1, int(mins[f])))).isoformat()
    return nxt


# ── credentials ──────────────────────────────────────────────────────────────
def decrypt_credentials(acct) -> dict:
    from utils.crypto import decrypt
    try:
        return json.loads(decrypt(acct.credentials_enc) or "{}")
    except Exception:  # noqa: BLE001 — never echo the ciphertext
        raise CloudError(acct.provider, None, "Credentials", "the stored credentials cannot be decrypted (CRED_ENC_KEY changed?) — enter them again") from None


def budget_for(acct, minutes: int = 5) -> Budget:
    per_min = max(5, int(acct.budget_per_min or 60))
    return Budget(acct.provider, calls=per_min * minutes, min_gap_s=60.0 / per_min, sleep=TRANSPORT.get("sleep"))


# ── adapters ─────────────────────────────────────────────────────────────────
async def _oci_run(db, acct, feeds: set, state: dict, budget: Budget, windows: dict) -> Collected:
    from cloudmon import ocimon
    from models.cloud_model import CloudAccounts
    row = await db.get(CloudAccounts, acct.oci_account_id) if acct.oci_account_id else None
    if row is None:
        raise CloudError("oci", None, "NoKey", "no Oracle Cloud API key is linked — pick one from Cloud & SSH keys")
    comps = list((acct.config or {}).get("compartments") or [row.compartment_ocid])
    async with ocimon.client_for(row, budget=budget, transport=TRANSPORT.get("oci"), sleep=TRANSPORT.get("sleep")) as c:
        return await ocimon.collect(c, row.tenancy_ocid, comps, state, feeds=feeds, region=row.region, **windows)


async def _oci_test(db, acct) -> dict:
    from cloudmon import ocimon
    from models.cloud_model import CloudAccounts
    row = await db.get(CloudAccounts, acct.oci_account_id) if acct.oci_account_id else None
    if row is None:
        raise CloudError("oci", None, "NoKey", "no Oracle Cloud API key is linked — pick one from Cloud & SSH keys")
    async with ocimon.client_for(row, budget=Budget("oci", 20), transport=TRANSPORT.get("oci"), sleep=TRANSPORT.get("sleep"), interactive=True) as c:
        u = await c.get_user(row.user_ocid)
        comps = list((acct.config or {}).get("compartments") or [row.compartment_ocid])
        n = len(await c.list_all_instances(comps[0]))
    return {"identity": u.get("name"), "account": row.tenancy_ocid, "detail": f"{n} instance(s) visible in the first compartment"}


async def _aws_client(acct, budget: Budget):
    from cloudmon import aws
    cred = decrypt_credentials(acct)
    creds = aws.AwsCredentials(cred.get("access_key_id") or "", cred.get("secret_access_key") or "")
    client = aws.AwsClient(creds, budget=budget, transport=TRANSPORT.get("aws"))
    role = (acct.config or {}).get("role_arn")
    if role:
        try:
            assumed = await client.assume_role(role, (acct.config or {}).get("external_id"))
        finally:
            await client.aclose()
        client = aws.AwsClient(assumed, budget=budget, transport=TRANSPORT.get("aws"))
    return client


async def _aws_run(db, acct, feeds, state, budget, windows) -> Collected:
    from cloudmon import aws
    client = await _aws_client(acct, budget)
    try:
        return await aws.collect(client, list(acct.regions or aws.DEFAULT_REGIONS), (acct.config or {}).get("account_id"), state, feeds=feeds,
                                 flow_log_groups=(acct.config or {}).get("flow_log_groups") or {}, **windows)
    finally:
        await client.aclose()


async def _aws_test(db, acct) -> dict:
    client = await _aws_client(acct, Budget("aws", 20))
    try:
        ident = await client.get_caller_identity()
    finally:
        await client.aclose()
    return {"identity": ident.get("arn"), "account": ident.get("account"), "detail": f"user id {ident.get('user_id')}"}


async def _azure_run(db, acct, feeds, state, budget, windows) -> Collected:
    from cloudmon import azure
    cred = decrypt_credentials(acct)
    async with azure.AzureClient(cred.get("tenant_id") or "", cred.get("client_id") or "", cred.get("client_secret") or "", budget=budget,
                                 transport=TRANSPORT.get("azure")) as c:
        return await azure.collect(c, list((acct.config or {}).get("subscriptions") or []), state, feeds=feeds, workspace=(acct.config or {}).get("log_analytics_workspace"), **windows)


async def _azure_test(db, acct) -> dict:
    from cloudmon import azure
    cred = decrypt_credentials(acct)
    async with azure.AzureClient(cred.get("tenant_id") or "", cred.get("client_id") or "", cred.get("client_secret") or "", budget=Budget("azure", 20),
                                 transport=TRANSPORT.get("azure")) as c:
        subs = await c.list_subscriptions()
    return {"identity": f"service principal {cred.get('client_id', '')[-8:]}", "account": ", ".join(s.get("displayName") or s.get("subscriptionId") for s in subs[:5]),
            "detail": f"{len(subs)} subscription(s) visible"}


async def _gcp_run(db, acct, feeds, state, budget, windows) -> Collected:
    from cloudmon import gcp
    cred = decrypt_credentials(acct)
    async with gcp.GcpClient(cred.get("service_account") or {}, budget=budget, transport=TRANSPORT.get("gcp")) as c:
        return await gcp.collect(c, list((acct.config or {}).get("projects") or []), state, feeds=feeds, billing_table=(acct.config or {}).get("billing_table"), **windows)


async def _gcp_test(db, acct) -> dict:
    from cloudmon import gcp
    cred = decrypt_credentials(acct)
    async with gcp.GcpClient(cred.get("service_account") or {}, budget=Budget("gcp", 20), transport=TRANSPORT.get("gcp")) as c:
        projects = list((acct.config or {}).get("projects") or [])
        n = await c.count_instances(projects[0]) if projects else 0
    return {"identity": (cred.get("service_account") or {}).get("client_email"), "account": ", ".join(projects), "detail": f"{n} instance(s) in the first project"}


async def _linode_run(db, acct, feeds, state, budget, windows) -> Collected:
    from cloudmon import linode
    cred = decrypt_credentials(acct)
    async with linode.LinodeClient(cred.get("token") or "", budget=budget, transport=TRANSPORT.get("linode")) as c:
        return await linode.collect(c, state, feeds=feeds, **windows)


async def _linode_test(db, acct) -> dict:
    from cloudmon import linode
    cred = decrypt_credentials(acct)
    async with linode.LinodeClient(cred.get("token") or "", budget=Budget("linode", 20), transport=TRANSPORT.get("linode")) as c:
        return await linode.test(c)     # v9.5.4: one call per scope; missing scopes are listed, not a failure


ADAPTERS = {"oci": (_oci_run, _oci_test), "aws": (_aws_run, _aws_test), "azure": (_azure_run, _azure_test), "gcp": (_gcp_run, _gcp_test),
            "linode": (_linode_run, _linode_test)}


# ── windows ──────────────────────────────────────────────────────────────────
def windows_for(acct, feeds: set) -> dict:
    """Time windows of a pass from the account's cursors: metrics since the last stored point (max 3 h on a
    first run), events since the last pass (max 24 h on a first run, 2-minute overlap de-duplicated by event_id)."""
    st = acct.state or {}
    n = now()
    ms = parse_ts(st.get("metrics_until")) or (n - timedelta(hours=3))
    ms = max(ms, n - timedelta(hours=24))
    es = parse_ts(st.get("events_until")) or (n - timedelta(hours=24))
    es = max(es - timedelta(minutes=2), n - timedelta(days=7))
    fs = parse_ts(st.get("flows_until")) or (n - timedelta(minutes=15))
    fs = max(fs, n - timedelta(hours=6))
    return {"events_since": es, "events_until": n, "metrics_since": ms, "cost_days": 35 if not st.get("cost_day") else 7, "flows_since": fs}


# ── storage ──────────────────────────────────────────────────────────────────
def _ip_in(ip: Optional[str], nets: list[str]) -> bool:
    try:
        a = ipaddress.ip_address(ip or "")
    except ValueError:
        return False
    for n in nets:
        try:
            if a in ipaddress.ip_network(n, strict=False):
                return True
        except ValueError:
            continue
    return False


def derived_findings(provider: str, resources: list, events_recent: list) -> list[Finding]:
    """RADIS's own findings from the inventory: security groups / lists / firewalls open to the world on a
    sensitive port, public buckets, access keys older than 90 days, instances / volumes without a backup policy,
    publicly accessible managed databases."""
    out: list[Finding] = []
    for r in resources:
        a = r.attributes or {}
        if r.resource_type == "sg":
            ports = a.get("world_open_sensitive_ports") or []
            if ports:
                high = [p for p in ports if p in (22, 3389, 3306, 5432, 1521, 1433, 6379, 27017)]
                labels = ", ".join(f"{p} ({PUBLIC_PORT_LABEL.get(p, '?')})" for p in ports[:6]) + (" …" if len(ports) > 6 else "")
                out.append(Finding("GuardLynx", f"open:{r.resource_id}", "high" if high else "medium",
                                   f"{'Security group' if provider in ('aws', 'azure', 'gcp') else 'Firewall' if provider == 'linode' else 'Security list / NSG'} allows {labels} from 0.0.0.0/0",
                                   "Inbound rule open to the whole internet on a sensitive port. Restrict the source to known addresses or a VPN.",
                                   "open-port", r.name or r.resource_id, "sg", r.region, "active", None, now(), {"ports": ports}))
        elif r.resource_type == "bucket" and a.get("public") is True:
            out.append(Finding("GuardLynx", f"public-bucket:{r.resource_id}", "high", "Object storage bucket is public",
                               "Anonymous users can list or read objects. Make the bucket private unless it serves a public website.",
                               "public-bucket", r.name or r.resource_id, "bucket", r.region, "active", None, now(), {}))
        elif r.resource_type == "db" and a.get("public") is True:
            out.append(Finding("GuardLynx", f"public-db:{r.resource_id}", "high", f"Managed database is publicly accessible ({a.get('engine') or 'db'})",
                               "The database endpoint answers from the internet. Disable public accessibility or restrict its security group.",
                               "public-db", r.name or r.resource_id, "db", r.region, "active", None, now(), {}))
        elif r.resource_type == "key":
            age = a.get("age_days")
            if age is not None and age >= 90 and (r.state or "active") == "active":
                out.append(Finding("GuardLynx", f"old-key:{r.resource_id}", "medium", f"Access key older than 90 days ({int(age)} d)",
                                   "Long-lived keys widen the blast radius of a leak. Rotate the key and delete the old one.",
                                   "old-key", r.name or r.resource_id, "key", r.region, "active", None, now(), {"age_days": age}))
        elif r.resource_type in ("instance", "volume") and a.get("backup_policy", "n/a") in (None, "", False) and (r.state or "") in ("running", "available", "in-use"):
            out.append(Finding("GuardLynx", f"no-backup:{r.resource_id}", "low" if r.resource_type == "instance" else "medium",
                               f"{'VM' if r.resource_type == 'instance' else 'Volume'} has no backup policy",
                               "No automatic backup / snapshot policy is attached. Assign one so a bad change can be rolled back.",
                               "no-backup", r.name or r.resource_id, r.resource_type, r.region, "active", None, now(), {}))
    return out


def classify_flow(f, src_res: Optional[str], dst_res: Optional[str], types: dict, private_nets: list[str]) -> str:
    if (f.action or "").upper() == "REJECT":
        return "rejected"
    dst_t = types.get(dst_res or "")
    src_t = types.get(src_res or "")
    src_priv, dst_priv = _ip_in(f.src_ip, private_nets), _ip_in(f.dst_ip, private_nets)
    if dst_t == "db" or (f.dst_port in (1521, 3306, 5432, 1433, 27017) and src_priv and dst_priv):
        return "app_db"
    if dst_t in ("cache", "queue") or f.dst_port in (6379, 11211, 5672, 9092):
        return "cache_queue"
    if src_priv and not dst_priv:
        return "egress"
    if not src_priv and dst_priv:
        return "north_south"
    if src_t == "lb" or dst_t == "lb":
        return "north_south"
    return "internal"


async def store(db, acct, c: Collected, feeds: set) -> dict:
    """Write one Collected into the tables; returns the counts for last_summary."""
    from models.cloudmon_model import CloudResources, CloudEvents, CloudFindings, CloudCosts, CloudFlows, CloudFlowBaselines
    from models.cloud_metrics_model import CloudMetrics
    n = now()
    prov, aid = acct.provider, acct.id
    counts = {"resources": 0, "metrics": 0, "events": 0, "findings": 0, "costs": 0, "flows": 0}
    state = dict(acct.state or {})

    existing = {r.resource_id: r for r in (await db.execute(select(CloudResources).where(CloudResources.provider == prov, CloudResources.account_id == aid))).scalars().all()}
    if "inventory" in feeds and not c.partial:
        seen = set()
        for r in c.resources:
            seen.add(r.resource_id)
            row = existing.get(r.resource_id)
            if row is None:
                row = CloudResources(provider=prov, account_id=aid, resource_id=r.resource_id, first_seen=n)
                db.add(row)
                existing[r.resource_id] = row
            new_state = (r.state or "")[:64] or None
            if row.state != new_state and row.state is not None:
                row.prev_state, row.state_changed_at = row.state, n
            row.region, row.resource_type, row.name, row.state = r.region, r.resource_type, (r.name or "")[:256], new_state
            row.tags, row.attributes, row.last_seen, row.gone_at = r.tags or {}, r.attributes or {}, n, None
            counts["resources"] += 1
        for rid, row in existing.items():
            if rid not in seen and row.gone_at is None:
                row.gone_at = n
                if row.state not in ("terminated", "deleted"):
                    row.prev_state, row.state, row.state_changed_at = row.state, "terminated", n
        await db.flush()
        # RADIS-derived findings replace the previous derived set (resolved when gone)
        derived = derived_findings(prov, c.resources, c.events)
        c.findings = [f for f in c.findings if f.source != "GuardLynx"] + derived
        live_ids = {f.finding_id for f in derived}
        stale = (await db.execute(select(CloudFindings).where(CloudFindings.provider == prov, CloudFindings.account_id == aid, CloudFindings.source == "GuardLynx",
                                                            CloudFindings.status == "active"))).scalars().all()
        for s in stale:
            if s.finding_id not in live_ids:
                s.status, s.last_seen = "resolved", n
    types = {rid: row.resource_type for rid, row in existing.items()}
    names = {rid: row.name for rid, row in existing.items()}

    # metrics: watermark per account so a re-read of the same window stores nothing twice
    if c.metrics:
        wm = parse_ts(state.get("metrics_until"))
        rows, max_ts = [], wm
        for m in c.metrics:
            ts = utc(m.ts)
            if m.metric == "db_backup_age_h" or m.metric.startswith("k8s_nodes") or m.metric == "lb_unhealthy_hosts" and m.dims.get("raw") == "DescribeTargetHealth":
                pass        # snapshot metrics are stamped with the pass time; always new
            elif wm and ts <= wm:
                continue
            rows.append({"ts": ts, "provider": prov, "account_id": aid, "region": m.region, "resource_type": m.resource_type,
                         "resource_id": m.resource_id[:256], "resource_name": (m.resource_name or names.get(m.resource_id) or "")[:256] or None,
                         "metric": m.metric, "value": float(m.value), "unit": m.unit, "dims": m.dims or {}})
            if max_ts is None or ts > max_ts:
                max_ts = ts
        for i in range(0, len(rows), 2000):
            await db.execute(pg_insert(CloudMetrics), rows[i:i + 2000])
        counts["metrics"] = len(rows)
        if max_ts and "metrics" in feeds:
            state["metrics_until"] = max_ts.isoformat()
    elif "metrics" in feeds and not c.partial:
        state.setdefault("metrics_until", (n - timedelta(minutes=10)).isoformat())

    # events (dedupe by event_id within the window)
    if c.events:
        ids = [e.event_id for e in c.events if e.event_id]
        have = set()
        for i in range(0, len(ids), 500):
            have |= {x for (x,) in (await db.execute(select(CloudEvents.event_id).where(CloudEvents.provider == prov, CloudEvents.account_id == aid,
                                                                                         CloudEvents.event_id.in_(ids[i:i + 500])))).all()}
        rows = []
        for e in c.events:
            if e.event_id and e.event_id in have:
                continue
            have.add(e.event_id)
            rows.append({"provider": prov, "account_id": aid, "event_id": (e.event_id or "")[:256] or None, "timestamp": utc(e.timestamp),
                         "actor": (e.actor or "")[:256] or None, "action": (e.action or "")[:256] or None, "service": (e.service or "")[:128] or None,
                         "resource": (e.resource or "")[:512] or None, "region": e.region, "source_ip": (e.source_ip or "")[:64] or None,
                         "outcome": e.outcome, "severity": int((e.raw or {}).get("severity") or 1), "category": (e.raw or {}).get("category") or "other",
                         "mfa": e.mfa, "raw": e.raw or {}})
        for i in range(0, len(rows), 1000):
            await db.execute(pg_insert(CloudEvents), rows[i:i + 1000])
        counts["events"] = len(rows)
    if "events" in feeds and not c.partial:
        state["events_until"] = n.isoformat()

    # findings
    if c.findings:
        from cloudmon.base import SEV_NUM
        for f in c.findings:
            stmt = pg_insert(CloudFindings).values(provider=prov, account_id=aid, source=f.source, finding_id=f.finding_id[:512], severity=f.severity,
                                                   severity_num=SEV_NUM.get(f.severity, 1), title=(f.title or "")[:512], description=f.description,
                                                   category=(f.category or "")[:256] or None, resource=(f.resource or "")[:512] or None,
                                                   resource_type=(f.resource_type or "")[:128] or None, region=f.region, status=f.status,
                                                   first_seen=utc(f.first_seen) or n, last_seen=utc(f.last_seen) or n, raw=f.raw or {})
            stmt = stmt.on_conflict_do_update(constraint="uq_cloud_findings_id", set_={"severity": stmt.excluded.severity, "severity_num": stmt.excluded.severity_num,
                                                                                       "title": stmt.excluded.title, "description": stmt.excluded.description,
                                                                                       "status": stmt.excluded.status, "last_seen": stmt.excluded.last_seen,
                                                                                       "resource": stmt.excluded.resource, "raw": stmt.excluded.raw})
            await db.execute(stmt)
        counts["findings"] = len(c.findings)
    if "findings" in feeds and not c.partial:
        state["findings_since"] = (n - timedelta(hours=1)).isoformat()

    # costs
    if c.costs:
        agg: dict[tuple, dict] = {}
        for k in c.costs:
            key = (k.day, k.service[:256], (k.region or "")[:64], (k.resource_id or "")[:512])
            a = agg.setdefault(key, {"amount": 0.0, "currency": k.currency, "estimated": k.estimated, "tags": k.tags or {}})
            a["amount"] += float(k.amount)
        for (day, svc, reg, rid), a in agg.items():
            stmt = pg_insert(CloudCosts).values(provider=prov, account_id=aid, day=day, service=svc, region=reg, resource_id=rid, amount=round(a["amount"], 6),
                                                currency=a["currency"], estimated=a["estimated"], tags=a["tags"])
            stmt = stmt.on_conflict_do_update(constraint="uq_cloud_costs_day", set_={"amount": stmt.excluded.amount, "currency": stmt.excluded.currency,
                                                                                     "estimated": stmt.excluded.estimated, "updated_at": n})
            await db.execute(stmt)
        counts["costs"] = len(agg)
        state["cost_day"] = max(k.day for k in c.costs).isoformat()
    elif "cost" in feeds and not c.partial:
        state.setdefault("cost_day", n.date().isoformat())

    # flows: classify, match to inventory by IP, baseline for unexpected egress
    if c.flows:
        ip_to_res: dict[str, str] = {}
        private_nets: list[str] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        for rid, row in existing.items():
            a = row.attributes or {}
            for k in ("private_ip", "public_ip"):
                if a.get(k):
                    ip_to_res[a[k]] = rid
            for ip in a.get("ips") or []:
                if ip:
                    ip_to_res[ip] = rid
            if row.resource_type == "vcn" and a.get("cidr"):
                private_nets.append(a["cidr"])
        base = {(b.src_resource, b.dst_ip, b.dst_port): b for b in (await db.execute(select(CloudFlowBaselines).where(CloudFlowBaselines.provider == prov,
                                                                                                                      CloudFlowBaselines.account_id == aid))).scalars().all()}
        rows = []
        for f in c.flows:
            src_res, dst_res = ip_to_res.get(f.src_ip or ""), ip_to_res.get(f.dst_ip or "")
            cls = classify_flow(f, src_res, dst_res, types, private_nets)
            unexpected = False
            if cls == "egress" and src_res and (f.action or "ACCEPT").upper() == "ACCEPT":
                key = (src_res, f.dst_ip or "", int(f.dst_port or 0))
                b = base.get(key)
                if b is None:
                    unexpected = bool(state.get("flow_baseline_ready"))
                    b = CloudFlowBaselines(provider=prov, account_id=aid, src_resource=src_res, dst_ip=f.dst_ip or "", dst_port=int(f.dst_port or 0), bytes=0)
                    db.add(b)
                    base[key] = b
                b.last_seen = n
                b.bytes = int(b.bytes or 0) + int(f.bytes or 0)
            rows.append({"ts": utc(f.ts), "provider": prov, "account_id": aid, "network": f.network, "subnet": f.subnet, "src_ip": f.src_ip, "dst_ip": f.dst_ip,
                         "src_port": f.src_port, "dst_port": f.dst_port, "protocol": f.protocol, "bytes": int(f.bytes or 0), "packets": f.packets,
                         "action": (f.action or "ACCEPT").upper(), "src_resource": src_res, "dst_resource": dst_res, "flow_class": cls, "unexpected": unexpected,
                         "source": f.source, "raw": f.raw or {}})
        for i in range(0, len(rows), 2000):
            await db.execute(pg_insert(CloudFlows), rows[i:i + 2000])
        counts["flows"] = len(rows)
        state["flow_baseline_ready"] = True      # after the first stored pass, new destinations are "unexpected"
    if "flows" in feeds and not c.partial:
        state["flows_until"] = n.isoformat()
    acct.state = state
    return counts


# ── one pass ─────────────────────────────────────────────────────────────────
async def sync_account(db, acct, feeds: Optional[set] = None) -> dict:
    """Runs the given feeds (default: all due) for one account and records the outcome on the row.
    Returns {"ok", "error", "summary"}; never raises for provider errors (they land in last_error)."""
    feeds = set(feeds or due_feeds(acct) or FEEDS)
    run, _ = ADAPTERS[acct.provider]
    budget = budget_for(acct)
    n = now()
    state = dict(acct.state or {})
    summary: dict = {}
    try:
        c = await run(db, acct, feeds, state, budget, windows_for(acct, feeds))
        acct.state = {**(acct.state or {}), **state}        # cursors the adapter advanced (findings_since, events_complete …)
        counts = await store(db, acct, c, feeds)
        summary = {**counts, **budget.summary(), "notes": c.notes[:20], "partial": c.partial, "feeds": sorted(feeds)}
        st = dict(acct.state or {})
        st["next"] = next_times(acct, feeds, n)
        st["last_ok_at"] = n.isoformat()
        if budget.throttled >= 3:           # repeatedly throttled: give the provider a breather before the next pass
            st["throttled_until"] = (n + timedelta(minutes=2)).isoformat()
        else:
            st.pop("throttled_until", None)
        acct.state = st
        acct.last_sync, acct.last_sync_ok, acct.last_error, acct.last_summary = n, True, None, summary
        return {"ok": True, "error": None, "summary": summary}
    except CloudError as e:
        st = dict(acct.state or {})
        st["next"] = next_times(acct, feeds, n)
        if e.throttled:
            st["throttled_until"] = (n + timedelta(minutes=5)).isoformat()
        acct.state = st
        acct.last_sync, acct.last_sync_ok, acct.last_error = n, False, str(e)
        acct.last_summary = {**budget.summary(), "feeds": sorted(feeds), "throttled_error": e.throttled, "permission_error": e.permission, "auth_error": e.auth}
        return {"ok": False, "error": str(e), "summary": acct.last_summary}
    except Exception as e:  # noqa: BLE001 — a bug in one provider must not stop the loop
        st = dict(acct.state or {})
        st["next"] = next_times(acct, feeds, n)
        acct.state = st
        acct.last_sync, acct.last_sync_ok, acct.last_error = n, False, f"internal error: {e.__class__.__name__}: {str(e)[:300]}"
        print(f"[cloudmon] {acct.provider} {acct.name}: {traceback.format_exc()[-800:]}")
        return {"ok": False, "error": acct.last_error, "summary": {}}


async def test_account(db, acct) -> dict:
    """Credentials check through the provider's identity call; stores the result on the row."""
    _, test = ADAPTERS[acct.provider]
    acct.last_test_at = now()
    try:
        detail = await test(db, acct)
        acct.last_test_ok, acct.last_test_error, acct.last_test_detail = True, None, detail
    except CloudError as e:
        acct.last_test_ok, acct.last_test_error, acct.last_test_detail = False, str(e), None
    except Exception as e:  # noqa: BLE001
        acct.last_test_ok, acct.last_test_error, acct.last_test_detail = False, f"{e.__class__.__name__}: {str(e)[:300]}", None
    return {"ok": bool(acct.last_test_ok), "error": acct.last_test_error, "detail": acct.last_test_detail}


# ── live logs (service drill-down → Logs tab) ────────────────────────────────
async def fetch_logs(db, acct, resource, *, q: Optional[str], level: str, hours: float, source: Optional[str], limit: int) -> dict:
    """Dispatches to the provider module's `logs()` (RDS log files, OCI Logging search, Azure Log Analytics,
    Cloud Logging entries, Linode events) with a small budget; the answer lists the available sources so the
    console can offer them, and `note` says what to enable when nothing is configured."""
    import importlib
    mod_name = {"oci": "cloudmon.ocimon", "aws": "cloudmon.aws", "azure": "cloudmon.azure", "gcp": "cloudmon.gcp", "linode": "cloudmon.linode"}[acct.provider]
    mod = importlib.import_module(mod_name)
    fn = getattr(mod, "logs", None)
    if fn is None:
        return {"lines": [], "sources": [], "note": f"{PROVIDER_LABEL.get(acct.provider)} has no log API wired for this service type yet."}
    budget = Budget(acct.provider, calls=30, min_gap_s=0.0, sleep=TRANSPORT.get("sleep"))
    if acct.provider == "oci":
        from models.cloud_model import CloudAccounts
        from cloudmon import ocimon
        row = await db.get(CloudAccounts, acct.oci_account_id) if acct.oci_account_id else None
        if row is None:
            raise CloudError("oci", None, "NoKey", "no Oracle Cloud API key is linked")
        async with ocimon.client_for(row, budget=budget, transport=TRANSPORT.get("oci"), sleep=TRANSPORT.get("sleep"), interactive=True) as c:
            return await fn(c, acct, resource, q=q, level=level, hours=hours, source=source, limit=limit)
    if acct.provider == "aws":
        client = await _aws_client(acct, budget)
        try:
            return await fn(client, acct, resource, q=q, level=level, hours=hours, source=source, limit=limit)
        finally:
            await client.aclose()
    cred = decrypt_credentials(acct)
    if acct.provider == "azure":
        from cloudmon import azure
        async with azure.AzureClient(cred.get("tenant_id") or "", cred.get("client_id") or "", cred.get("client_secret") or "", budget=budget, transport=TRANSPORT.get("azure")) as c:
            return await fn(c, acct, resource, q=q, level=level, hours=hours, source=source, limit=limit)
    if acct.provider == "gcp":
        from cloudmon import gcp
        async with gcp.GcpClient(cred.get("service_account") or {}, budget=budget, transport=TRANSPORT.get("gcp")) as c:
            return await fn(c, acct, resource, q=q, level=level, hours=hours, source=source, limit=limit)
    from cloudmon import linode
    async with linode.LinodeClient(cred.get("token") or "", budget=budget, transport=TRANSPORT.get("linode")) as c:
        return await fn(c, acct, resource, q=q, level=level, hours=hours, source=source, limit=limit)


def filter_lines(lines: list[dict], q: Optional[str], level: str, limit: int) -> list[dict]:
    """Shared post-filter: regex / substring search on the message, level (error | warning | info | all), newest last, capped."""
    import re
    rx = None
    if q:
        try:
            rx = re.compile(q, re.I)
        except re.error:
            rx = re.compile(re.escape(q), re.I)
    out = []
    for l in lines:
        msg = str(l.get("message") or "")
        lv = (l.get("level") or "info").lower()
        if level == "error" and lv not in ("error", "fatal", "critical", "panic"):
            continue
        if level == "warning" and lv not in ("error", "fatal", "critical", "panic", "warning", "warn"):
            continue
        if rx and not rx.search(msg):
            continue
        out.append(l)
    out.sort(key=lambda l: l.get("at") or "")
    return out[-limit:]


# ── retention ────────────────────────────────────────────────────────────────
async def apply_retention(db) -> dict:
    """Deletes cloud_metrics / cloud_flows older than the account's retention_days (default: the global
    metrics_retention_days) and cloud_events older than event_retention_days — once a day, for installations
    without TimescaleDB retention policies (with Timescale the chunks are dropped by the policy instead)."""
    from core.settings import settings
    from models.cloudmon_model import CloudMonAccounts, CloudEvents, CloudFlows
    from models.cloud_metrics_model import CloudMetrics
    n = now()
    out = {"metrics": 0, "flows": 0, "events": 0}
    for a in (await db.execute(select(CloudMonAccounts))).scalars().all():
        days = int(a.retention_days or settings.metrics_retention_days or 30)
        cut = n - timedelta(days=days)
        for model, key in ((CloudMetrics, "metrics"), (CloudFlows, "flows")):
            r = await db.execute(delete(model).where(model.account_id == a.id, model.ts < cut))
            out[key] += r.rowcount or 0
        ecut = n - timedelta(days=int(a.retention_days or settings.event_retention_days or 90))
        r = await db.execute(delete(CloudEvents).where(CloudEvents.account_id == a.id, CloudEvents.timestamp < ecut))
        out["events"] += r.rowcount or 0
    return out


# ── the loop ─────────────────────────────────────────────────────────────────
async def pass_once() -> int:
    """One collector pass: every enabled account whose feeds are due, one after the other, under a
    session-level advisory lock (a second API replica skips the pass)."""
    from db.db import get_async_session
    from models.cloudmon_model import CloudMonAccounts
    ran = 0
    from db.locks import advisory_lock   # v9.3: lock on its own connection (the session swaps connections at commit)
    async with advisory_lock(LOCK_ID) as got, get_async_session() as db:
        if not got:
            return 0
        try:
            ids = [a.id for a in (await db.execute(select(CloudMonAccounts).where(CloudMonAccounts.enabled.is_(True)))).scalars().all()]
            for aid in ids:
                if aid in STATE["running"]:
                    continue
                acct = await db.get(CloudMonAccounts, aid)
                if acct is None or not acct.enabled:
                    continue
                due = due_feeds(acct)
                if not due:
                    continue
                STATE["running"].add(aid)
                try:
                    await sync_account(db, acct, due)
                    await db.commit()
                    ran += 1
                except Exception:  # noqa: BLE001
                    await db.rollback()
                    raise
                finally:
                    STATE["running"].discard(aid)
            last = parse_ts(STATE.get("retention_at"))
            if last is None or now() - last > timedelta(hours=24):
                STATE["retention"] = await apply_retention(db)
                await db.commit()
                STATE["retention_at"] = now().isoformat()
        finally:
            pass   # the lock is released by advisory_lock() on its own connection
    STATE["passes"] += 1
    STATE["last_loop"] = now().isoformat()
    return ran


async def run():
    print("[cloudmon] cloud monitoring collector started")
    while True:
        try:
            await pass_once()
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            STATE["errors"] += 1
            print(f"[cloudmon] pass skipped: {e.__class__.__name__}: {e}")
        await asyncio.sleep(LOOP_S)
