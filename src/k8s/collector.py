"""The Kubernetes API collector (v9.4): every LOOP_S seconds, for every enabled cluster in mode api / both —

    inventory  every 60 s   list (limit / continue) of every kind in normalize.KINDS → k8s_objects, diffed by uid and
                            metadata.resourceVersion (unchanged objects are not rewritten; objects missing from a
                            complete list get deleted_at); per-kind 403 becomes a note, never a failure
    events     every pass   first a list of /api/v1/events, then a short watch from the stored resourceVersion
                            (allowWatchBookmarks); 410 Gone → list again; one row per (event uid, count)
    metrics    every 60 s   metrics.k8s.io (preferred version from discovery) nodes + pods → k8s_metrics, plus the
                            namespace / cluster roll-ups (pods by phase, restarts, nodes ready) from the inventory
    logs       on demand    fetch_logs() → pods/{name}/log (tailLines / sinceSeconds / previous, 2 MB cap)

A pass runs under a PostgreSQL advisory lock on its own connection (db/locks.py) so a second API process does not
double-collect; the network part of every due cluster runs concurrently (4 at a time), storage one cluster after the
other. Credentials are decrypted only inside client_for() and never logged.
Tests swap the HTTP layer through TRANSPORT {"k8s": httpx transport | {cluster name: transport}}.
"""
from __future__ import annotations

import asyncio
import json
import traceback
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import select, update, delete, and_, text
from sqlalchemy.dialects.postgresql import insert as pg_insert

from k8s import normalize as N
from k8s.client import K8sClient, K8sError, gather_limited

LOCK_ID = 0x5EC8A50
LOOP_S = 15
INVENTORY_S = 60
METRICS_S = 60
METRICS_RECHECK_S = 600            # metrics.k8s.io absent: look again every 10 min
EVENT_WATCH_S = 2                  # short watch per pass ("events continuously" at LOOP_S granularity)
EVENTS_FIRST_HOURS = 24            # first list stores events of the last 24 h only
TRANSPORT: dict = {}
STATE: dict[str, Any] = {"running": set(), "last_loop": None, "errors": 0, "passes": 0}


def now() -> datetime:
    return datetime.now(timezone.utc)


def _parse(v) -> Optional[datetime]:
    return N.ts(v)


# ── credentials / client ─────────────────────────────────────────────────────
def credentials(cluster) -> dict:
    from utils.crypto import decrypt
    if not cluster.credentials_enc:
        return {}
    try:
        return json.loads(decrypt(cluster.credentials_enc) or "{}")
    except Exception:  # noqa: BLE001 — never echo the ciphertext
        raise K8sError(None, "Credentials", "the stored credentials cannot be decrypted (CRED_ENC_KEY changed?) — enter them again") from None


def _transport_for(cluster):
    t = TRANSPORT.get("k8s")
    if isinstance(t, dict):
        return t.get(cluster.name)
    return t


def client_for(cluster, timeout: float = 20.0) -> K8sClient:
    if not cluster.api_server:
        raise K8sError(None, "NoApi", "this cluster has no API access configured (mode: agent on each node)")
    cred = credentials(cluster)
    return K8sClient(cluster.api_server, token=cred.get("token"), ca_pem=cred.get("ca_pem"), client_cert_pem=cred.get("client_cert_pem"),
                     client_key_pem=cred.get("client_key_pem"), verify_tls=bool(cluster.verify_tls), proxy_url=cluster.proxy_url or None,
                     transport=_transport_for(cluster), timeout=timeout)


def api_enabled(cluster) -> bool:
    return (cluster.mode or "api") in ("api", "both") and bool(cluster.api_server)


def _ns_path(path: str, ns: str) -> str:
    base, res = path.rsplit("/", 1)
    return f"{base}/namespaces/{ns}/{res}"


# ── one collection (network only) ────────────────────────────────────────────
@dataclass
class Collected:
    feeds: set
    objects: dict = field(default_factory=dict)        # kind → [raw objects] (only kinds listed completely)
    list_rv: dict = field(default_factory=dict)        # kind → list resourceVersion
    denied: list = field(default_factory=list)         # kinds the token may not list
    events: list = field(default_factory=list)         # raw core/v1 Event objects
    events_rv: Optional[str] = None
    events_relisted: bool = False
    node_metrics: list = field(default_factory=list)
    pod_metrics: list = field(default_factory=list)
    metrics_version: Optional[str] = None
    metrics_absent: bool = False
    metrics_checked: bool = False                      # discovery ran in this pass
    version: Optional[str] = None
    notes: list = field(default_factory=list)
    calls: int = 0


def due_feeds(cluster, at: Optional[datetime] = None) -> set:
    at = at or now()
    st = cluster.state or {}
    due = {"events"}
    for f, every in (("inventory", INVENTORY_S), ("metrics", METRICS_S)):
        last = _parse((st.get("last") or {}).get(f))
        if last is None or (at - last).total_seconds() >= every - 1:
            due.add(f)
    return due


async def _list_kind(c: K8sClient, kind: str, path: str, namespaces: list[str]) -> tuple[list, Optional[str], list]:
    if namespaces and kind in N.NAMESPACED:
        items, notes, rv = [], [], None
        for ns in namespaces:
            it, rv, nt = await c.list_all(_ns_path(path, ns), resource=kind)
            items.extend(it)
            notes.extend(nt)
        return items, rv, notes
    return await c.list_all(path, resource=kind)


async def collect(cluster, feeds: set) -> Collected:
    """Reads what is due from the API. Raises K8sError for 401 / an unreachable server (the whole pass fails);
    403 / 404 on one kind is a note and that kind is left untouched in the inventory."""
    st = dict(cluster.state or {})
    namespaces = [n for n in (cluster.namespaces or []) if n]
    out = Collected(feeds=set(feeds))
    async with client_for(cluster) as c:
        try:
            if "inventory" in feeds:
                v = await c.version()
                out.version = v.get("gitVersion")
                for kind, path, _, res in N.KINDS:
                    if namespaces and kind in ("Namespace",):
                        out.objects[kind] = [{"metadata": {"name": n, "uid": f"ns:{n}"}, "status": {"phase": "Active"}} for n in namespaces]
                        continue
                    try:
                        items, rv, notes = await _list_kind(c, kind, path, namespaces)
                    except K8sError as e:
                        if e.auth or e.status is None:
                            raise
                        if e.forbidden:
                            out.denied.append(res)
                            out.notes.append(f"no permission to list {res} (add it to the ClusterRole)")
                        elif e.not_found:
                            out.notes.append(f"{res}: not served by this cluster ({path})")
                        else:
                            out.notes.append(f"{res}: {e}")
                        continue
                    out.objects[kind] = items
                    out.list_rv[kind] = rv
                    out.notes.extend(notes)
            if "events" in feeds:
                await _collect_events(c, st, out, namespaces)
            if "metrics" in feeds:
                await _collect_metrics(c, st, out, namespaces)
        finally:
            out.calls = c.calls
    return out


async def _collect_events(c: K8sClient, st: dict, out: Collected, namespaces: list[str]) -> None:
    rv = st.get("events_rv")
    if rv and not namespaces and not st.get("events_watch_denied"):
        try:
            evs, last = await c.watch("/api/v1/events", rv, EVENT_WATCH_S, resource="events")
            out.events = [e.get("object") or {} for e in evs if e.get("type") in ("ADDED", "MODIFIED")]
            out.events_rv = last
            return
        except K8sError as e:
            if e.gone:
                out.notes.append("events: watch resourceVersion too old (410 Gone) — listed again")
            elif e.forbidden:
                st["events_watch_denied"] = True
                out.notes.append("events: no permission to watch — listing every pass instead")
            elif e.auth or e.status is None:
                raise
            else:
                out.notes.append(f"events watch: {e}")
    try:
        if namespaces:
            items, rv2 = [], None
            for ns in namespaces:
                it, rv2, _ = await c.list_all(f"/api/v1/namespaces/{ns}/events", resource="events")
                items.extend(it)
        else:
            items, rv2, _ = await c.list_all("/api/v1/events", resource="events")
    except K8sError as e:
        if e.auth or e.status is None:
            raise
        out.notes.append(f"events: {e}")
        return
    cut = now() - timedelta(hours=EVENTS_FIRST_HOURS)
    out.events = [e for e in items if (_event_ts(e) or now()) >= cut]
    out.events_rv = rv2
    out.events_relisted = True


async def _collect_metrics(c: K8sClient, st: dict, out: Collected, namespaces: list[str]) -> None:
    gv = st.get("metrics_version")
    checked = _parse(st.get("metrics_checked_at"))
    if not gv:
        if checked and (now() - checked).total_seconds() < METRICS_RECHECK_S and st.get("metrics_absent"):
            out.metrics_absent = True
            return
        out.metrics_checked = True
        try:
            gv = await c.metrics_version()
        except K8sError as e:
            if e.auth or e.status is None:
                raise
            out.notes.append(f"metrics.k8s.io discovery: {e}")
            gv = None
        if not gv:
            out.metrics_absent = True
            out.notes.append("metrics.k8s.io is not served — install metrics-server for CPU / memory per node and pod")
            return
    out.metrics_version = gv
    try:
        out.node_metrics = (await c.get_json(f"/apis/{gv}/nodes", resource="node metrics")).get("items") or []
    except K8sError as e:
        if e.auth or e.status is None:
            raise
        if e.not_found:              # metrics-server removed since the version was cached
            out.metrics_absent, out.metrics_version, out.metrics_checked = True, None, True
            out.notes.append("metrics.k8s.io is no longer served — install metrics-server for CPU / memory")
            return
        out.notes.append(f"node metrics: {e}")
    try:
        if namespaces:
            for ns in namespaces:
                out.pod_metrics.extend((await c.get_json(f"/apis/{gv}/namespaces/{ns}/pods", resource="pod metrics")).get("items") or [])
        else:
            out.pod_metrics = (await c.get_json(f"/apis/{gv}/pods", resource="pod metrics")).get("items") or []
    except K8sError as e:
        if e.auth or e.status is None:
            raise
        out.notes.append(f"pod metrics: {e}")


def _event_ts(e: dict) -> Optional[datetime]:
    return _parse(e.get("lastTimestamp")) or _parse(e.get("eventTime")) or _parse((e.get("series") or {}).get("lastObservedTime")) \
        or _parse(e.get("firstTimestamp")) or _parse((e.get("metadata") or {}).get("creationTimestamp"))


# ── storage ──────────────────────────────────────────────────────────────────
def _row(cluster_id: int, kind: str, obj: dict, at: datetime) -> dict:
    meta = obj.get("metadata") or {}
    ok, on = N.owner_of(meta)
    return {"cluster_id": cluster_id, "kind": kind, "namespace": meta.get("namespace") if kind in N.NAMESPACED else None,
            "name": (meta.get("name") or "")[:253], "uid": str(meta.get("uid") or f"{kind}:{meta.get('namespace')}/{meta.get('name')}")[:64],
            "resource_version": str(meta.get("resourceVersion") or "")[:32] or None, "summary": N.summarize(kind, obj),
            "labels": dict(meta.get("labels") or {}), "owner_kind": ok, "owner_name": (on or "")[:253] or None,
            "created": _parse(meta.get("creationTimestamp")), "last_seen": at, "deleted_at": None}


async def store_inventory(db, cluster, c: Collected, at: datetime) -> dict:
    """Upserts the kinds that were listed completely; rows of those kinds that the list no longer contains get
    deleted_at. Unchanged objects (same resourceVersion) are not rewritten."""
    from models.k8s_model import K8sObjects
    counts = {"objects": 0, "created": 0, "changed": 0, "deleted": 0}
    if not c.objects:
        return counts
    existing = {(k, u): (rv, d) for k, u, rv, d in (await db.execute(
        select(K8sObjects.kind, K8sObjects.uid, K8sObjects.resource_version, K8sObjects.deleted_at)
        .where(K8sObjects.cluster_id == cluster.id, K8sObjects.kind.in_(list(c.objects))))).all()}
    seen: set = set()
    batch: list[dict] = []
    for kind, items in c.objects.items():
        for obj in items:
            r = _row(cluster.id, kind, obj, at)
            key = (kind, r["uid"])
            seen.add(key)
            counts["objects"] += 1
            prev = existing.get(key)
            if prev is not None and prev[0] == r["resource_version"] and prev[1] is None:
                continue
            counts["created" if prev is None else "changed"] += 1
            batch.append(r)
    for i in range(0, len(batch), 500):
        stmt = pg_insert(K8sObjects).values(batch[i:i + 500])
        stmt = stmt.on_conflict_do_update(constraint="uq_k8s_objects_uid", set_={
            "namespace": stmt.excluded.namespace, "name": stmt.excluded.name, "resource_version": stmt.excluded.resource_version,
            "summary": stmt.excluded.summary, "labels": stmt.excluded.labels, "owner_kind": stmt.excluded.owner_kind, "owner_name": stmt.excluded.owner_name,
            "created": stmt.excluded.created, "last_seen": stmt.excluded.last_seen, "deleted_at": None})
        await db.execute(stmt)
    gone = [u for (k, u), (_, d) in existing.items() if (k, u) not in seen and d is None]
    by_kind: dict[str, list] = {}
    for (k, u), (_, d) in existing.items():
        if (k, u) not in seen and d is None:
            by_kind.setdefault(k, []).append(u)
    for k, uids in by_kind.items():
        for i in range(0, len(uids), 500):
            await db.execute(update(K8sObjects).where(K8sObjects.cluster_id == cluster.id, K8sObjects.kind == k, K8sObjects.uid.in_(uids[i:i + 500]))
                             .values(deleted_at=at))
    counts["deleted"] = len(gone)
    await db.execute(update(K8sObjects).where(K8sObjects.cluster_id == cluster.id, K8sObjects.kind.in_(list(c.objects)), K8sObjects.deleted_at.is_(None))
                     .values(last_seen=at))
    return counts


async def store_events(db, cluster, c: Collected) -> int:
    """One row per (event uid, count); a relist after 410 does not duplicate what is stored."""
    from models.k8s_model import K8sEvents
    if not c.events:
        return 0
    keys = []
    rows = []
    for e in c.events:
        meta = e.get("metadata") or {}
        io = e.get("involvedObject") or e.get("regarding") or {}
        uid = str(meta.get("uid") or "")[:64]
        cnt = int(e.get("count") or (e.get("series") or {}).get("count") or 1)
        tsv = _event_ts(e) or now()
        src = e.get("reportingComponent") or (e.get("source") or {}).get("component") or e.get("reportingController") or ""
        host = (e.get("source") or {}).get("host") or e.get("reportingInstance") or ""
        rows.append({"cluster_id": cluster.id, "ts": tsv, "first_ts": _parse(e.get("firstTimestamp")) or _parse(e.get("eventTime")) or tsv, "uid": uid or None,
                     "count": cnt, "type": (e.get("type") or "Normal")[:16], "reason": (e.get("reason") or "")[:128] or None,
                     "message": (e.get("message") or e.get("note") or "")[:2000] or None, "namespace": (io.get("namespace") or meta.get("namespace") or "")[:253] or None,
                     "kind": (io.get("kind") or "")[:40] or None, "name": (io.get("name") or "")[:253] or None,
                     "source": (f"{src} {host}".strip())[:255] or None})
        keys.append((uid, cnt))
    uids = sorted({u for u, _ in keys if u})
    have: set = set()
    for i in range(0, len(uids), 500):
        have |= {(u, int(n)) for u, n in (await db.execute(select(K8sEvents.uid, K8sEvents.count).where(K8sEvents.cluster_id == cluster.id,
                                                                                                         K8sEvents.uid.in_(uids[i:i + 500])))).all()}
    fresh, seen = [], set()
    for r in rows:
        k = (r["uid"], r["count"])
        if r["uid"] and (k in have or k in seen):
            continue
        seen.add(k)
        fresh.append(r)
    for i in range(0, len(fresh), 1000):
        await db.execute(pg_insert(K8sEvents), fresh[i:i + 1000])
    return len(fresh)


def rollups(cluster_id: int, objects: dict, at: datetime) -> list[dict]:
    """Namespace and cluster roll-ups from one complete inventory: pods by phase (+ crash-looping), container
    restarts, nodes ready / total."""
    rows: list[dict] = []
    ns: dict[str, dict] = {}
    for p in objects.get("Pod") or []:
        s = N.summarize("Pod", p)
        n = (p.get("metadata") or {}).get("namespace") or ""
        d = ns.setdefault(n, {"pods_running": 0, "pods_pending": 0, "pods_failed": 0, "pods_succeeded": 0, "pods_crashloop": 0, "restarts": 0})
        ph = (s.get("phase") or "").lower()
        if ph in ("running", "pending", "failed", "succeeded"):
            d[f"pods_{ph}"] += 1
        if s.get("status") == "CrashLoopBackOff":
            d["pods_crashloop"] += 1
        d["restarts"] += int(s.get("restarts") or 0)
    tot: dict[str, float] = {}
    for n, d in ns.items():
        for m, v in d.items():
            rows.append({"ts": at, "cluster_id": cluster_id, "scope": "namespace", "namespace": n, "name": n, "container": None, "metric": m, "value": float(v)})
            tot[m] = tot.get(m, 0) + v
    if "Node" in objects:
        nodes = [N.summarize("Node", x) for x in objects["Node"]]
        tot["nodes_total"] = len(nodes)
        tot["nodes_ready"] = sum(1 for x in nodes if x.get("ready"))
    for m, v in tot.items():
        rows.append({"ts": at, "cluster_id": cluster_id, "scope": "cluster", "namespace": None, "name": "", "container": None, "metric": m, "value": float(v)})
    return rows


async def store_metrics(db, cluster, c: Collected, at: datetime) -> int:
    from models.k8s_model import K8sMetrics, K8sObjects
    rows: list[dict] = []
    if c.objects.get("Pod") is not None and "inventory" in c.feeds:
        rows.extend(rollups(cluster.id, c.objects, at))
    alloc = {}
    if c.node_metrics:
        for nm, s in (await db.execute(select(K8sObjects.name, K8sObjects.summary).where(K8sObjects.cluster_id == cluster.id, K8sObjects.kind == "Node",
                                                                                        K8sObjects.deleted_at.is_(None)))).all():
            alloc[nm] = s or {}
    for m in c.node_metrics:
        name = (m.get("metadata") or {}).get("name")
        u = m.get("usage") or {}
        t = _parse(m.get("timestamp")) or at
        cpu, mem = N.quantity(u.get("cpu")), N.quantity(u.get("memory"))
        a = alloc.get(name) or {}
        for metric, v in (("cpu_cores", cpu), ("memory_bytes", mem),
                          ("cpu_percent", 100.0 * cpu / a["cpu_allocatable"] if cpu is not None and a.get("cpu_allocatable") else None),
                          ("memory_percent", 100.0 * mem / a["memory_allocatable"] if mem is not None and a.get("memory_allocatable") else None)):
            if v is not None:
                rows.append({"ts": t, "cluster_id": cluster.id, "scope": "node", "namespace": None, "name": name, "container": None, "metric": metric, "value": float(v)})
    ns_tot: dict[str, list] = {}
    for m in c.pod_metrics:
        meta = m.get("metadata") or {}
        t = _parse(m.get("timestamp")) or at
        pc = pm = 0.0
        for ct in m.get("containers") or []:
            u = ct.get("usage") or {}
            cpu, mem = N.quantity(u.get("cpu")) or 0.0, N.quantity(u.get("memory")) or 0.0
            pc += cpu
            pm += mem
            rows.append({"ts": t, "cluster_id": cluster.id, "scope": "container", "namespace": meta.get("namespace"), "name": meta.get("name"),
                         "container": ct.get("name"), "metric": "cpu_cores", "value": cpu})
            rows.append({"ts": t, "cluster_id": cluster.id, "scope": "container", "namespace": meta.get("namespace"), "name": meta.get("name"),
                         "container": ct.get("name"), "metric": "memory_bytes", "value": mem})
        rows.append({"ts": t, "cluster_id": cluster.id, "scope": "pod", "namespace": meta.get("namespace"), "name": meta.get("name"), "container": None, "metric": "cpu_cores", "value": pc})
        rows.append({"ts": t, "cluster_id": cluster.id, "scope": "pod", "namespace": meta.get("namespace"), "name": meta.get("name"), "container": None, "metric": "memory_bytes", "value": pm})
        a = ns_tot.setdefault(meta.get("namespace") or "", [0.0, 0.0])
        a[0] += pc
        a[1] += pm
    for n, (pc, pm) in ns_tot.items():
        rows.append({"ts": at, "cluster_id": cluster.id, "scope": "namespace", "namespace": n, "name": n, "container": None, "metric": "cpu_cores", "value": pc})
        rows.append({"ts": at, "cluster_id": cluster.id, "scope": "namespace", "namespace": n, "name": n, "container": None, "metric": "memory_bytes", "value": pm})
    if ns_tot:
        rows.append({"ts": at, "cluster_id": cluster.id, "scope": "cluster", "namespace": None, "name": "", "container": None, "metric": "cpu_cores", "value": sum(v[0] for v in ns_tot.values())})
        rows.append({"ts": at, "cluster_id": cluster.id, "scope": "cluster", "namespace": None, "name": "", "container": None, "metric": "memory_bytes", "value": sum(v[1] for v in ns_tot.values())})
    for i in range(0, len(rows), 2000):
        await db.execute(pg_insert(K8sMetrics), rows[i:i + 2000])
    return len(rows)


async def store(db, cluster, c: Collected, at: Optional[datetime] = None) -> dict:
    at = at or now()
    st = dict(cluster.state or {})
    counts = await store_inventory(db, cluster, c, at) if "inventory" in c.feeds else {}
    await db.flush()
    counts["events"] = await store_events(db, cluster, c) if "events" in c.feeds else 0
    counts["metrics"] = await store_metrics(db, cluster, c, at)
    last = dict(st.get("last") or {})
    for f in c.feeds:
        last[f] = at.isoformat()
    st["last"] = last
    if c.list_rv:
        st["list_rv"] = {**(st.get("list_rv") or {}), **c.list_rv}
    if c.events_rv:
        st["events_rv"] = c.events_rv
    if "metrics" in c.feeds:
        if c.metrics_checked:
            st["metrics_checked_at"] = at.isoformat()
        st["metrics_absent"] = c.metrics_absent
        st["metrics_version"] = None if c.metrics_absent else (c.metrics_version or st.get("metrics_version"))
    if c.denied or "inventory" in c.feeds:
        st["denied"] = sorted(set(c.denied))
    cluster.state = st
    if c.version:
        cluster.server_version = c.version[:64]
    return counts


# ── one pass for one cluster ─────────────────────────────────────────────────
async def sync_cluster(db, cluster, feeds: Optional[set] = None) -> dict:
    """Collect + store for one cluster; records the outcome on the row. Never raises for API errors."""
    if not api_enabled(cluster):
        return {"ok": True, "error": None, "summary": {"notes": ["agent mode — data comes from the node agents, nothing to read from the API"]}}
    feeds = set(feeds or due_feeds(cluster))
    try:
        c = await collect(cluster, feeds)
    except K8sError as e:
        return record_failure(cluster, e, feeds)
    except Exception as e:  # noqa: BLE001 — a bug must not stop the loop
        print(f"[k8s] {cluster.name}: {traceback.format_exc()[-800:]}")
        return record_failure(cluster, K8sError(None, "Internal", f"{e.__class__.__name__}: {str(e)[:200]}"), feeds)
    return await record_success(db, cluster, c)


async def record_success(db, cluster, c: Collected) -> dict:
    at = now()
    counts = await store(db, cluster, c, at)
    summary = {**counts, "calls": c.calls, "feeds": sorted(c.feeds), "notes": c.notes[:20], "denied": c.denied}
    if "inventory" in c.feeds or not cluster.last_summary:
        cluster.last_summary = summary
    else:
        cluster.last_summary = {**(cluster.last_summary or {}), "events": counts.get("events", 0), "metrics": counts.get("metrics", 0), "feeds": sorted(c.feeds)}
    cluster.last_sync, cluster.last_sync_ok, cluster.last_error, cluster.last_ok_at = at, True, None, at
    return {"ok": True, "error": None, "summary": summary}


def record_failure(cluster, e: K8sError, feeds: set) -> dict:
    at = now()
    cluster.last_sync, cluster.last_sync_ok, cluster.last_error = at, False, str(e)[:1000]
    st = dict(cluster.state or {})
    st["last_failed_at"] = at.isoformat()
    cluster.state = st
    cluster.last_summary = {**(cluster.last_summary or {}), "feeds": sorted(feeds), "auth_error": e.auth, "unreachable": e.status is None}
    return {"ok": False, "error": str(e), "summary": cluster.last_summary}


# ── Test ─────────────────────────────────────────────────────────────────────
async def test_cluster(cluster) -> dict:
    """GET /version, then a SelfSubjectAccessReview per permission in manifests.CHECKS (read set, the operator set,
    and `list secrets`, which a read-only account must NOT have), the SelfSubjectRulesReview of the first watched
    namespace (rules as the API server reports them; `incomplete` shown) and metrics.k8s.io discovery.
    Stores the result on the row: {"ok", "error", "detail"}."""
    from k8s.manifests import CHECKS
    cluster.last_test_at = now()
    try:
        async with client_for(cluster, timeout=15.0) as c:
            v = await c.version()
            checks = []
            for res, grp, verb, sub, label, need in CHECKS:
                try:
                    r = await c.access_review(verb, res, grp, sub)
                    checks.append({"label": label, "resource": f"{res}{'/' + sub if sub else ''}", "group": grp or "core", "verb": verb, "for": need,
                                   "allowed": r["allowed"], "reason": (r.get("reason") or "")[:200] or None})
                except K8sError as e:
                    if e.auth or e.status is None:
                        raise
                    checks.append({"label": label, "resource": res, "group": grp or "core", "verb": verb, "for": need, "allowed": None, "reason": str(e)[:200]})
            ns = ((cluster.namespaces or []) or ["default"])[0]
            rules: dict = {}
            try:
                rr = await c.rules_review(ns)
                rules = {"namespace": ns, "incomplete": bool(rr.get("incomplete")), "evaluation_error": rr.get("evaluationError"),
                         "resource_rules": [{"verbs": x.get("verbs") or [], "api_groups": x.get("apiGroups") or [], "resources": x.get("resources") or [],
                                             "names": x.get("resourceNames") or []} for x in (rr.get("resourceRules") or [])][:200]}
            except K8sError as e:
                if e.auth:
                    raise
                rules = {"namespace": ns, "error": str(e)[:200]}
            try:
                mv = await c.metrics_version()
            except K8sError:
                mv = None
        read_ok = [x for x in checks if x["for"] == "read"]
        detail = {"version": v.get("gitVersion"), "platform": v.get("platform"), "checks": checks, "rules": rules, "metrics_api": mv,
                  "read_allowed": sum(1 for x in read_ok if x["allowed"]), "read_total": len(read_ok),
                  "operator_allowed": [x["label"] for x in checks if x["for"] == "operator" and x["allowed"]],
                  "secrets_readable": any(x["for"] == "never" and x["allowed"] for x in checks)}
        cluster.server_version = (v.get("gitVersion") or "")[:64] or cluster.server_version
        cluster.last_test_ok, cluster.last_test_error, cluster.last_test_detail = True, None, detail
        return {"ok": True, "error": None, "detail": detail}
    except K8sError as e:
        cluster.last_test_ok, cluster.last_test_error, cluster.last_test_detail = False, str(e)[:1000], None
        return {"ok": False, "error": str(e), "detail": None}
    except Exception as e:  # noqa: BLE001
        cluster.last_test_ok, cluster.last_test_error, cluster.last_test_detail = False, f"{e.__class__.__name__}: {str(e)[:300]}", None
        return {"ok": False, "error": cluster.last_test_error, "detail": None}


# ── on demand: logs, live object, actions ────────────────────────────────────
async def fetch_logs(cluster, namespace: str, pod: str, *, container: Optional[str], tail: int, since: Optional[int], previous: bool) -> str:
    async with client_for(cluster, timeout=30.0) as c:
        return await c.pod_log(namespace, pod, container=container, tail_lines=tail, since_seconds=since, previous=previous, timestamps=True)


async def fetch_object(cluster, kind: str, namespace: Optional[str], name: str) -> dict:
    from urllib.parse import quote
    path = N.KIND_PATH[kind]
    if kind in N.NAMESPACED:
        path = _ns_path(path, quote(namespace or "", safe=""))
    async with client_for(cluster, timeout=15.0) as c:
        return await c.get(f"{path}/{quote(name, safe='')}", resource=kind)


ACTIONS = {"delete_pod": "Pod", "rollout_restart": None, "scale": None, "cordon": "Node", "uncordon": "Node"}


async def do_action(cluster, action: str, *, kind: Optional[str], namespace: Optional[str], name: str, replicas: Optional[int] = None) -> dict:
    """delete_pod (its controller recreates it), rollout_restart (Deployment / StatefulSet / DaemonSet: patches
    spec.template.metadata.annotations["kubectl.kubernetes.io/restartedAt"] like `kubectl rollout restart`), scale
    (Deployment / StatefulSet: merge-patch of the scale subresource spec.replicas), cordon / uncordon (Node:
    spec.unschedulable). Needs the operator ClusterRole; a 403 from the cluster is returned as K8sError."""
    from urllib.parse import quote
    q = lambda s: quote(s or "", safe="")   # noqa: E731
    async with client_for(cluster, timeout=20.0) as c:
        if action == "delete_pod":
            await c.delete(f"/api/v1/namespaces/{q(namespace)}/pods/{q(name)}", resource="pods (delete)")
            return {"done": f"pod {namespace}/{name} deleted — its controller creates a new one"}
        if action == "rollout_restart":
            if kind not in ("Deployment", "StatefulSet", "DaemonSet"):
                raise ValueError("rollout restart applies to a Deployment, StatefulSet or DaemonSet")
            res = {"Deployment": "deployments", "StatefulSet": "statefulsets", "DaemonSet": "daemonsets"}[kind]
            stamp = now().strftime("%Y-%m-%dT%H:%M:%SZ")
            await c.patch(f"/apis/apps/v1/namespaces/{q(namespace)}/{res}/{q(name)}",
                          {"spec": {"template": {"metadata": {"annotations": {"kubectl.kubernetes.io/restartedAt": stamp}}}}}, kind="strategic", resource=f"{res} (patch)")
            return {"done": f"{kind} {namespace}/{name} restarted (restartedAt {stamp})"}
        if action == "scale":
            if kind not in ("Deployment", "StatefulSet"):
                raise ValueError("scale applies to a Deployment or StatefulSet")
            if replicas is None or not 0 <= int(replicas) <= 500:
                raise ValueError("replicas must be between 0 and 500")
            res = {"Deployment": "deployments", "StatefulSet": "statefulsets"}[kind]
            r = await c.patch(f"/apis/apps/v1/namespaces/{q(namespace)}/{res}/{q(name)}/scale", {"spec": {"replicas": int(replicas)}}, resource=f"{res}/scale")
            return {"done": f"{kind} {namespace}/{name} scaled to {int(((r or {}).get('spec') or {}).get('replicas', replicas))}"}
        if action in ("cordon", "uncordon"):
            await c.patch(f"/api/v1/nodes/{q(name)}", {"spec": {"unschedulable": action == "cordon"}}, resource="nodes (patch)")
            return {"done": f"node {name} {'cordoned (no new pods are scheduled)' if action == 'cordon' else 'uncordoned'}"}
    raise ValueError(f"unknown action {action!r}")


# ── retention ────────────────────────────────────────────────────────────────
async def apply_retention(db) -> dict:
    """k8s_metrics older than metrics_retention_days, k8s_events older than event_retention_days, deleted
    inventory rows older than 30 days — once a day (with TimescaleDB the hypertable policies drop chunks too)."""
    from core.settings import settings
    from models.k8s_model import K8sEvents, K8sMetrics, K8sObjects
    n = now()
    out = {}
    r = await db.execute(delete(K8sMetrics).where(K8sMetrics.ts < n - timedelta(days=int(settings.metrics_retention_days or 30))))
    out["metrics"] = r.rowcount or 0
    r = await db.execute(delete(K8sEvents).where(K8sEvents.ts < n - timedelta(days=int(settings.event_retention_days or 90))))
    out["events"] = r.rowcount or 0
    r = await db.execute(delete(K8sObjects).where(K8sObjects.deleted_at < n - timedelta(days=30)))
    out["objects"] = r.rowcount or 0
    return out


# ── the loop ─────────────────────────────────────────────────────────────────
async def pass_once() -> int:
    """One pass: every enabled API-mode cluster whose feeds are due — network in parallel (4 at a time), then
    storage one by one, all under the advisory lock."""
    from db.db import get_async_session
    from db.locks import advisory_lock
    from models.k8s_model import K8sClusters
    ran = 0
    async with advisory_lock(LOCK_ID) as got, get_async_session() as db:
        if not got:
            return 0
        clusters = [c for c in (await db.execute(select(K8sClusters).where(K8sClusters.enabled.is_(True)))).scalars().all()
                    if api_enabled(c) and c.id not in STATE["running"]]
        plans = [(c, due_feeds(c)) for c in clusters]
        for c, _ in plans:
            STATE["running"].add(c.id)
        try:
            results = await gather_limited([collect(c, f) for c, f in plans], 4)
            for (c, feeds), res in zip(plans, results):
                try:
                    if isinstance(res, K8sError):
                        record_failure(c, res, feeds)
                    elif isinstance(res, BaseException):
                        record_failure(c, K8sError(None, "Internal", f"{res.__class__.__name__}: {str(res)[:200]}"), feeds)
                    else:
                        await record_success(db, c, res)
                    await db.commit()
                    ran += 1
                except Exception as e:  # noqa: BLE001
                    await db.rollback()
                    print(f"[k8s] store failed for {c.name}: {e.__class__.__name__}: {str(e)[:200]}")
        finally:
            for c, _ in plans:
                STATE["running"].discard(c.id)
        last = _parse(STATE.get("retention_at"))
        if last is None or now() - last > timedelta(hours=24):
            STATE["retention"] = await apply_retention(db)
            await db.commit()
            STATE["retention_at"] = now().isoformat()
    STATE["passes"] += 1
    STATE["last_loop"] = now().isoformat()
    return ran


async def run():
    print("[k8s] Kubernetes API collector started")
    while True:
        try:
            await pass_once()
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            STATE["errors"] += 1
            print(f"[k8s] pass skipped: {e.__class__.__name__}: {e}")
        await asyncio.sleep(LOOP_S)
