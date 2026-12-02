"""Linode (Akamai) through a personal access token (Authorization: Bearer; read-only scopes):

    GET /v4/profile, /v4/account                        identity (Test)
    GET /v4/linode/instances                            Linodes (status running|offline|…, type, region, ipv4[], specs, tags) — page/pages paging
    GET /v4/linode/instances/{id}/stats                 last 24 h stats (verified https://techdocs.akamai.com/linode-api/reference/get-linode-stats-2:
                                                        cpu [[ts_ms, percent]], io.io [[ts_ms, blocks/s]], io.swap, netv4.in/out/private_in/private_out
                                                        [[ts_ms, bits/s]], netv6.*; scope linodes:read_only)
    GET /v4/volumes                                     volumes (linode_id = attached, size)
    GET /v4/nodebalancers, /v4/nodebalancers/{id}/stats connections / traffic in|out — stats fields from the NodeBalancer statistics reference as remembered
    GET /v4/databases/instances                         managed databases (engine, status, hosts.primary, cluster_size, replication_type, updates)
    GET /v4/object-storage/buckets                      buckets (size, objects)
    GET /v4/lke/clusters, /v4/lke/clusters/{id}/pools   LKE clusters + node pools (nodes[].status)
    GET /v4/networking/firewalls                        firewalls (rules.inbound[] with addresses.ipv4 0.0.0.0/0 and ports)
    GET /v4/account/events                              account events (action, entity, username, status, created) — page paging
    GET /v4/account/invoices, /v4/account/transfer      cost (invoice totals per month; the current month's daily cost is not exposed, so
                                                        cost rows are the invoice total on the invoice date) and network transfer quota
Linode has no flow-log product; the Network flows tab says so for Linode accounts. Nothing here was run against a real account.

v9.5.4: a token without the scope an endpoint needs gets HTTP 401 "Your OAuth token is not authorized to use this
endpoint." (not 403). That is a missing scope, not a bad token: the client marks it permission=True with the scope
it lacks (SCOPES), collect() skips only that part and says which scopes to add, and Test checks every scope.
An invalid or expired token is a 401 with another reason ("Invalid Token") and still fails the account.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone, date
from typing import Any, Optional

import httpx

from cloudmon.base import (Budget, BudgetExhausted, CloudError, Collected, Cost, Event, Finding, Metric, Resource, parse_ts, now,
                           cidr_is_world, port_range_hits_sensitive)

API = "https://api.linode.com/v4"
STEP_S = 300
SENSITIVE_ACTIONS = ("user_create", "user_delete", "token_create", "token_delete", "user_ssh_key_add", "user_ssh_key_delete", "linode_delete", "firewall_rules_update",
                     "firewall_delete", "firewall_update", "password_reset", "account_settings_update", "oauth_client_create", "oauth_client_delete", "database_delete", "volume_delete")


# (path prefix, Cloud Manager label, OAuth scope) — the order is the order the Test shows them in
SCOPES = [("/linode/", "Linodes", "linodes:read_only"), ("/volumes", "Volumes", "volumes:read_only"),
          ("/nodebalancers", "NodeBalancers", "nodebalancers:read_only"), ("/databases/", "Databases", "databases:read_only"),
          ("/object-storage/", "Object Storage", "object_storage:read_only"), ("/lke/", "Kubernetes", "lke:read_only"),
          ("/networking/firewalls", "Firewalls", "firewall:read_only"), ("/account/events", "Events", "events:read_only"),
          ("/account", "Account", "account:read_only")]
# one cheap call per scope for the Test (page_size 25 is the API's minimum)
PROBES = [("Linodes", "/linode/instances"), ("Volumes", "/volumes"), ("NodeBalancers", "/nodebalancers"),
          ("Databases", "/databases/instances"), ("Object Storage", "/object-storage/buckets"), ("Kubernetes", "/lke/clusters"),
          ("Firewalls", "/networking/firewalls"), ("Events", "/account/events"), ("Account", "/account/invoices")]
TOKEN_HELP = ("Cloud Manager -> your profile (top right) -> API Tokens -> Create a Personal Access Token, set these to Read Only "
              "(or Select All -> Read Only), then paste the new token with Edit on this account")


def scope_for(path: str) -> tuple[str, str]:
    """(Cloud Manager label, OAuth scope) an API path needs."""
    for prefix, label, scope in SCOPES:
        if path.startswith(prefix):
            return label, scope
    return "Account", "account:read_only"


def missing_scope(status: Optional[int], reason: str) -> bool:
    """Linode's answer to a valid token that lacks the endpoint's scope (HTTP 401, not 403)."""
    return status == 401 and "not authorized to use this endpoint" in (reason or "").lower()


class LinodeClient:
    def __init__(self, token: str, budget: Optional[Budget] = None, transport=None, timeout: float = 30.0, max_attempts: int = 4):
        self.budget = budget or Budget("linode")
        self.max_attempts = max_attempts
        self._http = httpx.AsyncClient(transport=transport, timeout=httpx.Timeout(timeout, connect=10.0),
                                       headers={"user-agent": "GuardLynx-CloudMon/9.2", "authorization": f"Bearer {token}"})

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        await self._http.aclose()

    async def get(self, path: str, op: str = "", params: Optional[dict] = None) -> Any:
        attempt = 0
        while True:
            await self.budget.take()
            try:
                r = await self._http.get(API + path, params=params)
            except httpx.TimeoutException:
                err, retry = CloudError("linode", None, "Timeout", f"no answer within the timeout ({op})", operation=op), True
            except httpx.TransportError as e:
                err, retry = CloudError("linode", None, "NetworkError", f"{e.__class__.__name__}: {e}"[:300], operation=op), True
            else:
                if r.status_code == 200:
                    return r.json()
                code, msg = "Error", r.text[:300]
                try:
                    errs = r.json().get("errors") or []
                    if errs:
                        code, msg = errs[0].get("field") or f"HTTP{r.status_code}", errs[0].get("reason") or msg
                except ValueError:
                    pass
                throttled = r.status_code == 429
                if missing_scope(r.status_code, msg):
                    label, scope = scope_for(path)
                    err = CloudError("linode", r.status_code, "MissingScope", f"{msg.rstrip('.')} - the token lacks {label}: Read Only ({scope})",
                                     operation=op, permission=True)
                    err.scope_label, err.scope = label, scope
                    raise err
                err = CloudError("linode", r.status_code, code, msg, operation=op, throttled=throttled, permission=r.status_code == 403, auth=r.status_code == 401)
                if r.status_code == 403:
                    err.scope_label, err.scope = scope_for(path)
                retry = throttled or r.status_code >= 500
                if retry and attempt < self.max_attempts:
                    ra = r.headers.get("retry-after")
                    attempt += 1
                    if await self.budget.backoff(attempt, float(ra) if ra and ra.isdigit() else None, throttled=throttled):
                        continue
                raise err
            if retry and attempt < self.max_attempts:
                attempt += 1
                if await self.budget.backoff(attempt, None, throttled=False):
                    continue
            raise err

    async def paged(self, path: str, op: str, max_pages: int = 20, params: Optional[dict] = None) -> list:
        out = []
        for page in range(1, max_pages + 1):
            j = await self.get(path, op, {**(params or {}), "page": page, "page_size": 100})
            out.extend(j.get("data") or [])
            if page >= int(j.get("pages") or 1):
                break
        return out

    async def profile(self) -> dict:
        return await self.get("/profile", "profile")

    async def account(self) -> dict:
        return await self.get("/account", "account")


async def test(client: LinodeClient) -> dict:
    """Test: who the token belongs to (GET /profile works with any valid token), then one cheap call per scope.
    An invalid / expired token raises (auth). A token that can read nothing RADIS needs raises (permission) with
    the list of scopes to add. Otherwise returns {identity, account, scopes {label: "ok"|"missing"}, missing, detail}."""
    prof = await client.profile()
    scopes, account = {}, None
    for label, path in PROBES:
        try:
            await client.get(path, f"check {label}", {"page": 1, "page_size": 25})
            scopes[label] = "ok"
        except CloudError as e:
            if e.auth or not e.permission:
                raise
            scopes[label] = "missing"
    if scopes.get("Account") == "ok":
        try:
            acc = await client.account()
            account = acc.get("company") or acc.get("email")
        except CloudError:
            pass
    missing = [lb for lb, v in scopes.items() if v == "missing"]
    readable = [lb for lb, v in scopes.items() if v == "ok"]
    if not readable:
        raise CloudError("linode", 401, "MissingScope", f"the token is valid but can read none of what RADIS monitors: it lacks "
                                                         f"{', '.join(m + ': Read Only' for m in missing)}. {TOKEN_HELP}", permission=True)
    detail = f"can read {', '.join(readable)}" + (f"; missing {', '.join(m + ': Read Only' for m in missing)} - those parts are skipped" if missing else "")
    return {"identity": prof.get("username"), "account": account, "scopes": scopes, "missing": missing, "detail": detail,
            "help": TOKEN_HELP if missing else None}


def _series(points: list, since: datetime, mult: float = 1.0) -> list[tuple[datetime, float]]:
    out = []
    for p in points or []:
        try:
            ts = datetime.fromtimestamp(float(p[0]) / 1000.0, tz=timezone.utc)
        except (TypeError, ValueError, IndexError):
            continue
        if ts <= since or p[1] is None:
            continue
        out.append((ts, float(p[1]) * mult))
    return out


async def logs(client: LinodeClient, acct, resource, *, q: Optional[str], level: str, hours: float, source: Optional[str], limit: int) -> dict:
    """Linode has no per-resource log API; the Logs tab shows the account events that name the resource."""
    from cloudmon.collector import filter_lines
    evs = await client.paged("/account/events", "account events", 3)
    since = now() - timedelta(hours=hours)
    lines = []
    for e in evs:
        ent = e.get("entity") or {}
        if str(ent.get("id")) != str(resource.resource_id).rsplit(":", 1)[-1] and ent.get("label") != resource.name:
            continue
        ts = parse_ts(e.get("created"))
        if ts and ts < since:
            continue
        lines.append({"at": ts.isoformat() if ts else None, "level": "error" if e.get("status") == "failed" else "info", "message": f"{e.get('action')} by {e.get('username') or 'system'} ({e.get('status')})", "source": "account events"})
    return {"lines": filter_lines(lines, q, level, limit), "sources": ["account events"], "note": None if lines else "Linode exposes no per-service logs; only account events that name this resource are shown."}


async def collect(client: LinodeClient, state: dict, *, events_since: datetime, events_until: datetime, metrics_since: datetime, cost_days: int = 7,
                  feeds: Optional[set] = None, flows_since: Optional[datetime] = None) -> Collected:
    """One Linode sync: Linodes (+ stats), volumes, NodeBalancers (+ stats), managed databases, buckets, LKE, firewalls →
    account events → invoices + transfer. Each part needs its own token scope: a part whose scope the token lacks is
    skipped and named in the notes (first note); only when the token can read none of the asked parts does the sync
    fail, with the list of scopes to add."""
    feeds = feeds or {"inventory", "metrics", "events", "findings", "cost"}
    c = Collected()
    end = now().replace(microsecond=0)
    tried: list[str] = []
    skipped: dict[str, list[str]] = {}            # Cloud Manager label -> parts skipped

    async def part(what: str, fn) -> None:
        tried.append(what)
        try:
            await fn()
        except BudgetExhausted:
            raise
        except CloudError as e:
            if not e.permission:
                raise
            skipped.setdefault(getattr(e, "scope_label", None) or what, []).append(what)

    async def linodes():
        for l in await client.paged("/linode/instances", "list linodes"):
            rid = f"linode:{l['id']}"
            ips = l.get("ipv4") or []
            priv = next((ip for ip in ips if ip.startswith(("10.", "192.168."))), None)
            pub = next((ip for ip in ips if not ip.startswith(("10.", "192.168."))), None)
            if "inventory" in feeds:
                c.resources.append(Resource("instance", rid, l.get("label"), l.get("region"), (l.get("status") or "").lower(), {t: "" for t in (l.get("tags") or [])},
                                            {"type": l.get("type"), "vcpus": (l.get("specs") or {}).get("vcpus"), "memory_gb": round((l.get("specs") or {}).get("memory", 0) / 1024, 1),
                                             "disk_gb": round((l.get("specs") or {}).get("disk", 0) / 1024, 1), "private_ip": priv, "public_ip": pub, "public": bool(pub),
                                             "backup_policy": bool((l.get("backups") or {}).get("enabled")), "launched": l.get("created")}))
            if "metrics" in feeds and (l.get("status") or "") == "running":
                try:
                    st = await client.get(f"/linode/instances/{l['id']}/stats", f"stats {l.get('label')}")
                except CloudError as e:
                    if e.status in (400, 404):
                        c.notes.append(f"{l.get('label')}: stats not available yet ({e.message[:80]})")
                        continue
                    raise
                for ts, v in _series(st.get("cpu"), metrics_since):
                    c.metrics.append(Metric(ts, "instance", rid, "cpu_percent", v, "%", l.get("region"), l.get("label"), {"raw": "cpu"}))
                net = st.get("netv4") or {}
                for ts, v in _series(net.get("in"), metrics_since, STEP_S / 8.0):      # bits/s → bytes per 5 min
                    c.metrics.append(Metric(ts, "instance", rid, "net_in_bytes", v, "bytes", l.get("region"), l.get("label"), {"raw": "netv4.in"}))
                for ts, v in _series(net.get("out"), metrics_since, STEP_S / 8.0):
                    c.metrics.append(Metric(ts, "instance", rid, "net_out_bytes", v, "bytes", l.get("region"), l.get("label"), {"raw": "netv4.out"}))
                for ts, v in _series((st.get("io") or {}).get("io"), metrics_since):
                    c.metrics.append(Metric(ts, "instance", rid, "disk_iops", v, "", l.get("region"), l.get("label"), {"raw": "io.io"}))

    async def volumes():
        for v in await client.paged("/volumes", "list volumes"):
            c.resources.append(Resource("volume", f"volume:{v['id']}", v.get("label"), v.get("region"), (v.get("status") or "").lower(), {t: "" for t in (v.get("tags") or [])},
                                        {"size_gb": v.get("size"), "attached_to": f"linode:{v['linode_id']}" if v.get("linode_id") else None}))

    async def nodebalancers():
        for nb in await client.paged("/nodebalancers", "list nodebalancers"):
            rid = f"nodebalancer:{nb['id']}"
            c.resources.append(Resource("lb", rid, nb.get("label"), nb.get("region"), "active", {t: "" for t in (nb.get("tags") or [])}, {"kind": "nodebalancer", "ips": [nb.get("ipv4")], "public": True}))
            if "metrics" in feeds:
                try:
                    st = await client.get(f"/nodebalancers/{nb['id']}/stats", f"stats {nb.get('label')}")
                    d = st.get("data") or {}
                    for ts, v in _series(d.get("connections"), metrics_since):
                        c.metrics.append(Metric(ts, "lb", rid, "lb_requests", v, "", nb.get("region"), nb.get("label"), {"raw": "connections"}))
                    for ts, v in _series((d.get("traffic") or {}).get("in"), metrics_since, STEP_S / 8.0):
                        c.metrics.append(Metric(ts, "lb", rid, "lb_bytes", v, "bytes", nb.get("region"), nb.get("label"), {"raw": "traffic.in"}))
                except CloudError as e:
                    if e.status not in (400, 404):
                        raise

    async def databases():
        for d in await client.paged("/databases/instances", "list managed databases"):
            rid = f"database:{d['id']}"
            hosts = d.get("hosts") or {}
            c.resources.append(Resource("db", rid, d.get("label"), d.get("region"), (d.get("status") or "").lower(), {},
                                        {"engine": d.get("engine"), "version": d.get("version"), "type": d.get("type"), "endpoint": hosts.get("primary"), "port": d.get("port"),
                                         "ha": (d.get("cluster_size") or 1) > 1, "replication": d.get("replication_type"), "allow_list": d.get("allow_list"),
                                         "public": "0.0.0.0/0" in (d.get("allow_list") or []), "backup_policy": True, "maintenance": d.get("updates")}))

    async def buckets():
        for b in await client.paged("/object-storage/buckets", "list buckets"):
            rid = f"bucket:{b.get('cluster') or b.get('region')}/{b.get('label')}"
            c.resources.append(Resource("bucket", rid, b.get("label"), b.get("region") or b.get("cluster"), "available", {}, {"created": b.get("created"), "public": None}))
            if b.get("size") is not None:
                c.metrics.append(Metric(end, "bucket", rid, "bucket_size_bytes", float(b["size"]), "bytes", b.get("region"), b.get("label"), {"raw": "size"}))
            if b.get("objects") is not None:
                c.metrics.append(Metric(end, "bucket", rid, "bucket_objects", float(b["objects"]), "", b.get("region"), b.get("label"), {"raw": "objects"}))

    async def lke():
        for k in await client.paged("/lke/clusters", "list LKE clusters"):
            rid = f"lke:{k['id']}"
            total = ready = 0
            try:
                for pool in await client.paged(f"/lke/clusters/{k['id']}/pools", "list node pools", 3):
                    for n in pool.get("nodes") or []:
                        total += 1
                        ready += 1 if n.get("status") == "ready" else 0
            except CloudError as e:
                if not e.permission:
                    raise
            c.resources.append(Resource("k8s", rid, k.get("label"), k.get("region"), "active", {t: "" for t in (k.get("tags") or [])}, {"version": k.get("k8s_version"), "nodes": total}))
            c.metrics.append(Metric(end, "k8s", rid, "k8s_nodes_total", float(total), "", k.get("region"), k.get("label"), {"raw": "pools"}))
            c.metrics.append(Metric(end, "k8s", rid, "k8s_nodes_ready", float(ready), "", k.get("region"), k.get("label"), {"raw": "pools"}))

    async def firewalls():
        for fw in await client.paged("/networking/firewalls", "list firewalls"):
            ports = []
            for rule in ((fw.get("rules") or {}).get("inbound") or []):
                if rule.get("action") != "ACCEPT":
                    continue
                addrs = ((rule.get("addresses") or {}).get("ipv4") or []) + ((rule.get("addresses") or {}).get("ipv6") or [])
                if not any(cidr_is_world(a) for a in addrs):
                    continue
                proto = (rule.get("protocol") or "").upper()
                if proto in ("TCP",) and rule.get("ports"):
                    for part_ in str(rule["ports"]).split(","):
                        lo, _, hi = part_.strip().partition("-")
                        if lo.isdigit():
                            ports += port_range_hits_sensitive(int(lo), int(hi or lo))
                elif proto in ("TCP", "") or not rule.get("ports"):
                    ports += port_range_hits_sensitive(None, None)
            ports = sorted(set(ports))
            c.resources.append(Resource("sg", f"firewall:{fw['id']}", fw.get("label"), None, "open-to-world" if ports else "ok", {t: "" for t in (fw.get("tags") or [])},
                                        {"kind": "firewall", "world_open_sensitive_ports": ports, "status": fw.get("status"), "devices": [d.get("entity", {}).get("label") for d in (fw.get("devices") or [])]}))

    async def events():
        for e in await client.paged("/account/events", "account events", 5):
            ts = parse_ts(e.get("created"))
            if ts is None or ts < events_since or ts > events_until:
                continue
            act = e.get("action") or ""
            sev = 3 if act in SENSITIVE_ACTIONS else 2 if e.get("status") == "failed" or act.endswith(("_delete", "_shutdown")) else 1
            cat = "iam" if act.startswith(("user_", "token_", "oauth_", "password_", "account_")) else "network" if act.startswith("firewall") else "compute" if act.startswith("linode") else "database" if act.startswith("database") else "storage" if act.startswith(("volume", "bucket")) else "other"
            ent = e.get("entity") or {}
            c.events.append(Event(ts, str(e.get("id")), e.get("username"), act, ent.get("type"), ent.get("label"), None, None, "failure" if e.get("status") == "failed" else "success", None,
                                  {"category": cat, "severity": sev, "entity_id": ent.get("id"), "message": e.get("message")}))

    async def cost():
        for inv in await client.paged("/account/invoices", "invoices", 2):
            d = parse_ts(inv.get("date"))
            if d is None or (now() - d).days > 400:
                continue
            c.costs.append(Cost(d.date(), "Linode invoice", float(inv.get("total") or 0), "USD", False))
        tr = await client.get("/account/transfer", "transfer")
        c.metrics.append(Metric(end, "account", "account:transfer", "transfer_used_gb", float(tr.get("used") or 0), "GB", None, "network transfer", {"quota_gb": tr.get("quota"), "billable_gb": tr.get("billable")}))
        c.notes.append("cost: Linode exposes invoices (monthly totals), not daily cost — the Cost tab shows invoice totals on their dates")

    try:
        if "inventory" in feeds or "metrics" in feeds:
            await part("Linodes", linodes)
        if "inventory" in feeds:
            await part("volumes", volumes)
            await part("NodeBalancers", nodebalancers)
            await part("managed databases", databases)
            await part("object storage buckets", buckets)
            await part("Kubernetes (LKE) clusters", lke)
            await part("firewalls", firewalls)
        if "events" in feeds:
            await part("account events", events)
        if "cost" in feeds:
            await part("invoices and network transfer", cost)
        if "flows" in feeds:
            c.notes.append("flows: Linode has no flow-log product; the Network flows tab has nothing for this account")
    except BudgetExhausted as e:
        c.partial = True
        c.notes.append(str(e))
    if skipped:
        labels = list(skipped)
        lacks = ", ".join(f"{lb}: Read Only" for lb in labels)
        parts = ", ".join(w for lb in labels for w in skipped[lb])
        if sum(len(v) for v in skipped.values()) >= len(tried):
            raise CloudError("linode", 401, "MissingScope", f"the token can read none of {parts}: it lacks {lacks}. {TOKEN_HELP}", permission=True)
        c.notes.insert(0, f"token lacks {lacks} - skipped {parts}. {TOKEN_HELP}")
    return c
