"""
appprobe/weblogic.py — Oracle WebLogic Server inspector (v9.1).

Reads the REST management API of a running server
    GET {admin_url}/management/weblogic/latest/serverRuntime/…
with the credential attached on the Agents page (user_name / password, HTTP
Basic auth — WebLogic's REST interface uses Basic, not Digest). `host` may be a
host name, host:port or a full URL (http://adminhost:7001 / https://…:7002).

Sections (same shape as the WildFly probe, so appserver_events stores them):
    connectivity_version  name, state, health, version, listen address/port, uptime
    jvm                   heap used / max / free %, uptime, Java version, GC (when exposed)
    threads               self-tuning thread pool: total / idle / hogging / stuck, queue length,
                          pending requests, throughput, completed requests
    thread_pools          work managers per application (completed / pending / stuck)
    datasources           JDBC data sources: state, active connections, waiting, leaked,
                          failed reserves, wait-time high
    deployments           applications (health, state) + components (sessions open)
    health_summary        the promoted figures
    jms                   JMS servers and their destinations (messages current / pending,
                          consumers)
    servlets              per servlet: invocations, average / high execution time (ms)

`build(data)` turns the raw REST answers into those sections and is pure (unit-
tested with fixtures); `inspect(params)` fetches and calls it.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

DRIVER = "requests"
DEFAULT_PORT = 7001
TIMEOUT = 8.0
MAX_APPS = 15
MAX_JMS = 20

_PLACEHOLDER = {"", "string", "none", "null", "host", "hostname"}


def base_url(host: Optional[str], port: Optional[int] = None, scheme: Optional[str] = None) -> str:
    """http://host:port for whatever the credential's host field holds (name, host:port or URL)."""
    h = str(host or "").strip()
    if h.lower() in _PLACEHOLDER:
        h = "127.0.0.1"
    if re.match(r"^https?://", h, re.I):
        return h.rstrip("/")
    if ":" in h and not h.startswith("["):
        hh, _, pp = h.rpartition(":")
        if pp.isdigit():
            h, port = hh, int(pp)
    p = int(port or DEFAULT_PORT)
    sc = (scheme or ("https" if p in (7002, 9002, 9003) else "http")).lower()
    return f"{sc}://{h}:{p}"


class WlsError(RuntimeError):
    pass


def _get(session, base: str, path: str, fields: Optional[str] = None, timeout: float = TIMEOUT) -> Any:
    url = base + "/management/weblogic/latest/serverRuntime" + path
    params = {"links": "none"}
    if fields:
        params["fields"] = fields
    r = session.get(url, params=params, headers={"Accept": "application/json", "X-Requested-By": "RADIS"},
                    timeout=timeout)
    if r.status_code == 401:
        raise WlsError("HTTP 401 — wrong user/password, or the user is not in a WebLogic security role "
                       "(Monitor is enough for reading runtime MBeans)")
    if r.status_code == 403:
        raise WlsError("HTTP 403 — the user may not read runtime MBeans (grant the Monitor role)")
    if r.status_code == 404:
        raise WlsError(f"HTTP 404 for {path or '/'} — not a WebLogic 12.2.1+ REST endpoint, or the REST API is disabled "
                       "(RestfulManagementServices must be enabled on the domain)")
    r.raise_for_status()
    return r.json() if r.text else {}


def _n(v, default=None):
    try:
        return None if v is None else (int(v) if float(v).is_integer() else float(v))
    except (TypeError, ValueError):
        return default


def _items(v) -> List[dict]:
    if isinstance(v, dict):
        v = v.get("items", v)
    return [x for x in (v or []) if isinstance(x, dict)] if isinstance(v, list) else []


# ── pure: raw REST answers → sections ──────────────────────────────────────────
def build(data: Dict[str, Any]) -> Dict[str, Any]:
    """data = {"root", "jvm", "threadpool", "datasources", "jms": {server: [destinations]},
               "jms_servers", "apps": [{app, components: [{comp, servlets}], workmanagers}]}"""
    root = data.get("root") or {}
    hs_ = root.get("healthState") or {}
    conn = {"backend": "api", "product_name": "Oracle WebLogic Server",
            "product_version": root.get("weblogicVersion") or root.get("versionString"),
            "name": root.get("name"), "server_state": root.get("state"),
            "health_state": hs_.get("state") if isinstance(hs_, dict) else hs_,
            "health_symptoms": hs_.get("symptoms") if isinstance(hs_, dict) else None,
            "listen_address": root.get("listenAddress"), "listen_port": root.get("listenPort"),
            "ssl_listen_port": root.get("SSLListenPort") or root.get("sslListenPort"),
            "admin_server": root.get("adminServer"), "activation_time": root.get("activationTime"),
            "open_sockets": _n(root.get("openSocketsCurrentCount")), "root_directory": root.get("rootDirectory"),
            "cluster": (root.get("clusterRuntime") or {}).get("name") if isinstance(root.get("clusterRuntime"), dict) else None}

    j = data.get("jvm") or {}
    heap_max = _n(j.get("heapSizeMax"))
    heap_cur = _n(j.get("heapSizeCurrent"))
    heap_free = _n(j.get("heapFreeCurrent"))
    heap_used = heap_cur - heap_free if heap_cur is not None and heap_free is not None else None
    heap_pct = round(heap_used * 100.0 / heap_max, 1) if heap_used is not None and heap_max else None
    jvm = {"heap_used": heap_used, "heap_max": heap_max, "heap_committed": heap_cur,
           "heap_free_pct": _n(j.get("heapFreePercent")), "heap_pct": heap_pct,
           "uptime_ms": _n(j.get("uptime")), "java_version": j.get("javaVersion"), "java_vendor": j.get("javaVendor"),
           "os": j.get("OSName") or j.get("osName"), "processors": _n(j.get("processors")),
           # JRockit / some HotSpot builds expose these; HotSpot usually does not
           "gc_count": _n(j.get("totalGarbageCollectionCount")),
           "gc_time_ms": _n(j.get("totalGarbageCollectionTime"))}

    t = data.get("threadpool") or {}
    threads = {"thread_count": _n(t.get("executeThreadTotalCount")), "idle": _n(t.get("executeThreadIdleCount")),
               "hogging": _n(t.get("hoggingThreadCount")), "stuck": _n(t.get("stuckThreadCount")),
               "standby": _n(t.get("standbyThreadCount")), "queue_length": _n(t.get("queueLength")),
               "pending_user_requests": _n(t.get("pendingUserRequestCount")), "throughput": _n(t.get("throughput")),
               "completed_requests": _n(t.get("completedRequestCount")),
               "overload_rejected": _n(t.get("overloadRejectedRequestsCount")),
               "min_threads_constraints_pending": _n(t.get("minThreadsConstraintsPending")),
               "shared_capacity": _n(t.get("sharedCapacityForWorkManagers"))}

    ds_out = []
    for d in _items(data.get("datasources")):
        ds_out.append({"name": d.get("name"), "state": d.get("state"), "enabled": d.get("state") in ("Running", None),
                       "active": _n(d.get("activeConnectionsCurrentCount")),
                       "active_high": _n(d.get("activeConnectionsHighCount")),
                       "capacity": _n(d.get("currCapacity")), "max_capacity": _n(d.get("currCapacityHighCount")),
                       "in_use": _n(d.get("activeConnectionsCurrentCount")),
                       "available": _n(d.get("numAvailable")), "unavailable": _n(d.get("numUnavailable")),
                       "waiting": _n(d.get("waitingForConnectionCurrentCount")),
                       "wait_count": _n(d.get("waitingForConnectionTotal")),
                       "wait_high": _n(d.get("waitingForConnectionHighCount")),
                       "wait_seconds_high": _n(d.get("waitSecondsHighCount")),
                       "failed_reserve": _n(d.get("failedReserveRequestCount")),
                       "leaked": _n(d.get("leakedConnectionCount")),
                       "connections_total": _n(d.get("connectionsTotalCount")),
                       "delay_ms": _n(d.get("connectionDelayTime")),
                       "reserve_requests": _n(d.get("reserveRequestCount"))})
    ds_wait = sum((d.get("waiting") or 0) for d in ds_out)
    ds_leak = sum((d.get("leaked") or 0) for d in ds_out)

    jms_servers = []
    for s in _items(data.get("jms_servers")):
        dests = []
        for dd in _items((data.get("jms") or {}).get(s.get("name"))):
            dests.append({"name": dd.get("name"), "type": dd.get("destinationType"),
                          "messages": _n(dd.get("messagesCurrentCount")), "pending": _n(dd.get("messagesPendingCount")),
                          "high": _n(dd.get("messagesHighCount")), "received": _n(dd.get("messagesReceivedCount")),
                          "consumers": _n(dd.get("consumersCurrentCount")), "state": dd.get("state")})
        jms_servers.append({"name": s.get("name"), "health": (s.get("healthState") or {}).get("state")
                            if isinstance(s.get("healthState"), dict) else s.get("healthState"),
                            "messages": _n(s.get("messagesCurrentCount")), "pending": _n(s.get("messagesPendingCount")),
                            "high": _n(s.get("messagesHighCount")), "received": _n(s.get("messagesReceivedCount")),
                            "destinations_count": _n(s.get("destinationsCurrentCount")), "destinations": dests[:MAX_JMS]})
    jms_pending = sum((s.get("pending") or 0) for s in jms_servers)

    deployments, servlets, wms = [], [], []
    sessions_open = 0
    for a in data.get("apps") or []:
        app = a.get("app") or {}
        h = app.get("healthState")
        comps = []
        for c in a.get("components") or []:
            comp = c.get("comp") or {}
            so = _n(comp.get("openSessionsCurrentCount"))
            sessions_open += so or 0
            comps.append({"name": comp.get("name"), "type": comp.get("type"), "status": comp.get("status"),
                          "context_root": comp.get("contextRoot"), "sessions_open": so,
                          "sessions_total": _n(comp.get("sessionsOpenedTotalCount")),
                          "sessions_high": _n(comp.get("openSessionsHighCount"))})
            for sv in _items(c.get("servlets")):
                inv = _n(sv.get("invocationTotalCount")) or 0
                servlets.append({"app": app.get("name"), "component": comp.get("name"), "name": sv.get("name"),
                                 "invocations": inv, "avg_ms": _n(sv.get("executionTimeAverage")),
                                 "high_ms": _n(sv.get("executionTimeHigh")), "total_ms": _n(sv.get("executionTimeTotal")),
                                 "pool_max_capacity": _n(sv.get("poolMaxCapacity")), "reload_total": _n(sv.get("reloadTotalCount"))})
        for w in _items(a.get("workmanagers")):
            wms.append({"app": app.get("name"), "name": w.get("name"), "completed": _n(w.get("completedRequests")),
                        "pending": _n(w.get("pendingRequests")), "stuck": _n(w.get("stuckThreadCount"))})
        deployments.append({"name": app.get("name"), "type": app.get("applicationType") or app.get("type"),
                            "health": h.get("state") if isinstance(h, dict) else h, "version": app.get("applicationVersion"),
                            "status": "OK" if (h.get("state") if isinstance(h, dict) else h) in ("HEALTH_OK", "ok", None) else "DEGRADED",
                            "enabled": True, "active_version": app.get("activeVersionState"),
                            "internal": app.get("internal"), "components": comps})
    servlets.sort(key=lambda s: -(s.get("total_ms") or 0))
    dep_ok = sum(1 for d in deployments if d["status"] == "OK")

    hs = {"reachable": True, "backend": "api", "server_state": conn["server_state"], "health_state": conn["health_state"],
          "product": f"Oracle WebLogic Server {conn['product_version'] or ''}".strip(),
          "heap_pct": heap_pct, "thread_count": threads["thread_count"], "stuck_threads": threads["stuck"],
          "hogging_threads": threads["hogging"], "queue_length": threads["queue_length"],
          "datasource_wait_total": ds_wait, "datasource_leaked": ds_leak, "jms_pending": jms_pending,
          "sessions_open": sessions_open, "deployments_ok": dep_ok, "deployments_total": len(deployments)}
    sections = {"connectivity_version": conn, "jvm": jvm, "threads": threads,
                "thread_pools": {"work_managers": wms}, "datasources": {"datasources": ds_out},
                "deployments": {"deployments": deployments, "total": len(deployments), "ok": dep_ok},
                "system_resources": None, "health_summary": hs,
                "jms": {"servers": jms_servers, "pending_total": jms_pending},
                "servlets": servlets[:60]}
    metrics = {"heap_pct": heap_pct, "heap_used": heap_used, "gc_time_ms": jvm["gc_time_ms"],
               "thread_count": threads["thread_count"], "datasource_wait_total": ds_wait,
               "deployments_ok": dep_ok, "deployments_total": len(deployments), "uptime_ms": jvm["uptime_ms"],
               "stuck_threads": threads["stuck"], "reachable": True}
    return {"version": conn["product_version"], "server": "weblogic", "backend": "api",
            "server_state": conn["server_state"], "metrics": metrics, "sections": sections}


def issues(res: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Plain-language findings derived from the sections (shown on the engine page)."""
    out = []
    s = res.get("sections") or {}
    th = s.get("threads") or {}
    if (th.get("stuck") or 0) > 0:
        out.append({"severity": "high", "code": "WLS-STUCK-THREADS",
                    "message": f"{th['stuck']} stuck thread(s) — requests running longer than StuckThreadMaxTime"})
    if (th.get("hogging") or 0) > 0:
        out.append({"severity": "medium", "code": "WLS-HOGGING-THREADS", "message": f"{th['hogging']} hogging thread(s)"})
    if (th.get("queue_length") or 0) > 0 or (th.get("pending_user_requests") or 0) > 0:
        out.append({"severity": "medium", "code": "WLS-QUEUE",
                    "message": f"requests queued: queue length {th.get('queue_length') or 0}, pending {th.get('pending_user_requests') or 0}"})
    for d in (s.get("datasources") or {}).get("datasources") or []:
        if d.get("state") not in (None, "Running"):
            out.append({"severity": "high", "code": "WLS-DS-STATE", "message": f"data source {d['name']} is {d['state']}"})
        if (d.get("waiting") or 0) > 0:
            out.append({"severity": "medium", "code": "WLS-DS-WAIT",
                        "message": f"{d['waiting']} thread(s) waiting for a connection of {d['name']}"})
        if (d.get("leaked") or 0) > 0:
            out.append({"severity": "medium", "code": "WLS-DS-LEAK", "message": f"{d['leaked']} leaked connection(s) in {d['name']}"})
    for sv in (s.get("jms") or {}).get("servers") or []:
        if (sv.get("pending") or 0) > 1000:
            out.append({"severity": "medium", "code": "WLS-JMS-PENDING", "message": f"JMS server {sv['name']}: {sv['pending']} pending messages"})
    for dep in (s.get("deployments") or {}).get("deployments") or []:
        if dep.get("status") != "OK":
            out.append({"severity": "high", "code": "WLS-APP-HEALTH", "message": f"application {dep['name']}: {dep.get('health')}"})
    hp = (s.get("jvm") or {}).get("heap_pct")
    if hp is not None and hp >= 90:
        out.append({"severity": "medium", "code": "WLS-HEAP", "message": f"heap {hp} % used"})
    return out


# ── fetch ───────────────────────────────────────────────────────────────────────
def fetch(base: str, user: Optional[str], password: Optional[str], verify_tls: bool = False) -> Dict[str, Any]:
    import requests
    s = requests.Session()
    if user:
        s.auth = (user, password or "")
    s.verify = verify_tls
    try:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    except Exception:                                            # noqa: BLE001
        pass
    data: Dict[str, Any] = {}
    data["root"] = _get(s, base, "", "name,state,healthState,weblogicVersion,listenAddress,listenPort,SSLListenPort,"
                                     "adminServer,activationTime,openSocketsCurrentCount,rootDirectory")

    def safe(fn):
        try:
            return fn()
        except Exception as e:                                   # noqa: BLE001
            return {"error": str(e)[:200]}
    data["jvm"] = safe(lambda: _get(s, base, "/JVMRuntime"))
    data["threadpool"] = safe(lambda: _get(s, base, "/threadPoolRuntime"))
    data["datasources"] = safe(lambda: _get(s, base, "/JDBCServiceRuntime/JDBCDataSourceRuntimeMBeans"))
    data["jms_servers"] = safe(lambda: _get(s, base, "/JMSRuntime/JMSServers",
                                            "name,healthState,messagesCurrentCount,messagesPendingCount,messagesHighCount,"
                                            "messagesReceivedCount,destinationsCurrentCount"))
    data["jms"] = {}
    for js in _items(data["jms_servers"])[:MAX_JMS]:
        data["jms"][js.get("name")] = safe(lambda n=js.get("name"): _get(
            s, base, f"/JMSRuntime/JMSServers/{n}/destinations",
            "name,destinationType,state,messagesCurrentCount,messagesPendingCount,messagesHighCount,messagesReceivedCount,"
            "consumersCurrentCount"))
    apps = []
    for app in _items(safe(lambda: _get(s, base, "/applicationRuntimes",
                                        "name,applicationType,healthState,applicationVersion,activeVersionState,internal")))[:MAX_APPS]:
        if app.get("internal"):
            continue
        name = app.get("name")
        comps = []
        for comp in _items(safe(lambda: _get(s, base, f"/applicationRuntimes/{name}/componentRuntimes",
                                             "name,type,status,contextRoot,openSessionsCurrentCount,"
                                             "sessionsOpenedTotalCount,openSessionsHighCount")))[:20]:
            sv = None
            if comp.get("type") == "WebAppComponentRuntime":
                sv = safe(lambda c=comp.get("name"): _get(
                    s, base, f"/applicationRuntimes/{name}/componentRuntimes/{c}/servlets",
                    "name,invocationTotalCount,executionTimeAverage,executionTimeHigh,executionTimeTotal,"
                    "poolMaxCapacity,reloadTotalCount"))
            comps.append({"comp": comp, "servlets": sv})
        wm = safe(lambda: _get(s, base, f"/applicationRuntimes/{name}/workManagerRuntimes",
                               "name,completedRequests,pendingRequests,stuckThreadCount"))
        apps.append({"app": app, "components": comps, "workmanagers": wm})
    data["apps"] = apps
    return data


def inspect(params: dict) -> Dict[str, Any]:
    p = params or {}
    base = base_url(p.get("host"), p.get("port"), p.get("scheme"))
    try:
        data = fetch(base, p.get("user_name") or p.get("user"), p.get("password"),
                     verify_tls=bool(p.get("verify_tls", False)))
    except Exception as e:                                       # noqa: BLE001
        msg = str(e)[:300]
        return {"version": None, "server": "weblogic", "backend": "api", "server_state": None,
                "metrics": {"reachable": False},
                "sections": {"connectivity_version": {"backend": "api", "error": msg, "url": base},
                             "health_summary": {"reachable": False, "error": msg}}}
    root = data.get("root") or {}
    if not root.get("state"):
        msg = "no serverRuntime data from the REST API (not WebLogic 12.2.1+, or RestfulManagementServices disabled)"
        return {"version": None, "server": "weblogic", "backend": "api", "server_state": None,
                "metrics": {"reachable": False},
                "sections": {"connectivity_version": {"backend": "api", "error": msg, "url": base},
                             "health_summary": {"reachable": False, "error": msg}}}
    res = build(data)
    res["sections"]["connectivity_version"]["url"] = base
    res["issues"] = issues(res)
    return res
