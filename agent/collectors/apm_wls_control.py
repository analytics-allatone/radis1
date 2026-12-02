"""
collectors/apm_wls_control.py - start / stop / restart the servers of a WebLogic domain (v9.8.0).

Command `wls_control`:

    args = {action: status | start | stop | force_stop | restart | thread_dump,
            server: the server (not for status),
            kind: "server" (default) | "component" - a system component of the domain, i.e. Oracle HTTP
                  Server (v9.11.0: start / stop / restart through systemComponentLifeCycleRuntimes),
            service_name: the WebLogic monitor on this agent (Admin Server URL, user, password),
            admin_user, admin_password: an Operators / Administrators user for this action (never stored on
                                        disk; kept in memory only until the action has finished),
            by: who pressed the button (shown with the action)}

How: the Administration Server's REST management API, the same calls its console makes -
    GET  /management/weblogic/latest/domainRuntime/serverLifeCycleRuntimes            state of every server
    GET  /management/weblogic/latest/domainRuntime/serverRuntimes                     health of the running ones
    POST /management/weblogic/latest/domainRuntime/serverLifeCycleRuntimes/<n>/start
    POST .../<n>/shutdown         (graceful: the domain's own graceful-shutdown settings apply)
    POST .../<n>/forceShutdown
with "Prefer: respond-async", so the call returns at once and the agent follows the state.

An action runs in a background thread ("job"); `status` returns the servers and the jobs with every step.
restart = shutdown, wait for SHUTDOWN, start, wait for RUNNING. When an action fails, the agent reads what
it can reach: the answer of WebLogic, the task's error, and the last error lines of the server's own
output and of Node Manager's log on this machine - the console explains them.

The Administration Server itself is refused: these calls go through it, so it cannot stop itself and be
started again this way. Nothing is ever started or stopped without the command.
"""
from __future__ import annotations

import glob
import os
import re
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from collectors import apm_weblogic as W

LIFE = "/domainRuntime/serverLifeCycleRuntimes"
COMP_LIFE = "/domainRuntime/systemComponentLifeCycleRuntimes"      # Oracle HTTP Server and other system components
DUMP_MAX = 900000
ASYNC = {"Prefer": "respond-async"}
ACTIONS = ("start", "stop", "force_stop", "restart")
START_TIMEOUT = 900.0
STOP_TIMEOUT = 300.0
POLL = 3.0
DOWN = ("SHUTDOWN", "FAILED_NOT_RESTARTABLE", "UNKNOWN")
BAD = ("FAILED", "FAILED_NOT_RESTARTABLE", "FAILED_RESTARTING", "FORCE_SHUTTING_DOWN_FAILED")
ERR_LINE = re.compile(r"<(Error|Critical|Emergency|Alert)>|Caused by:|Exception|BEA-\d{6}|ORA-\d{5}|FRM-\d{5}|REP-\d{4,5}|"
                      r"SEVERE|Could not|failed|refused", re.I)

_lock = threading.Lock()
_jobs: List[Dict[str, Any]] = []            # newest last; in memory only
_seq = [0]


def _now() -> float:
    return time.time()


def _step(job: dict, text: str) -> None:
    with _lock:
        job["steps"].append({"at": _now(), "text": str(text)[:600]})


def _public(job: dict) -> dict:
    return {k: v for k, v in job.items() if not k.startswith("_")}


def jobs() -> List[dict]:
    with _lock:
        return [_public(dict(j, steps=list(j["steps"]))) for j in _jobs[-20:]]


def running_for(server: str) -> Optional[dict]:
    with _lock:
        return next((j for j in _jobs if j["server"] == server and j["state"] == "running"), None)


# -- reading ---------------------------------------------------------------------------------------------
def _health(v: Any) -> Dict[str, Any]:
    if isinstance(v, dict):
        st = str(W._ci(v, "state") or "").lower() or None
        reasons = [str(r) for r in (W._ci(v, "symptoms") or W._ci(v, "reasonCode") or []) if r][:5] if isinstance(
            W._ci(v, "symptoms") or W._ci(v, "reasonCode") or [], list) else []
        return {"health": st, "health_part": W._ci(v, "subsystemName"), "health_reasons": reasons}
    return {"health": str(v).lower() if v else None, "health_part": None, "health_reasons": []}


def servers(session, base: str) -> Dict[str, Any]:
    """{domain, admin_server, servers: [{name, state, port, machine, admin, health, restart_required}]}"""
    dom = W.call(session, base, "GET", "/domainConfig", fields="name,adminServerName,rootDirectory")
    root = W._ci(dom, "rootDirectory")
    homes = [root] if root and os.path.isdir(str(root)) else None
    admin = W._ci(dom, "adminServerName")
    states = {s.get("name"): s.get("state") for s in W._items(W.call(session, base, "GET", LIFE, fields="name,state"))}
    run = {}
    try:
        for r in W._items(W.call(session, base, "GET", "/domainRuntime/serverRuntimes",
                                 fields="name,state,healthState,restartRequired,activationTime,openSocketsCurrentCount")):
            run[r.get("name")] = r
    except W.WlsSetupError:
        pass
    out = []
    for s in W._items(W.call(session, base, "GET", "/domainConfig/servers", fields="name,listenPort,machine")):
        name = s.get("name")
        if not name:
            continue
        m = s.get("machine")
        machine = (m[-1] if isinstance(m, list) and m else (W._ci(m, "name") if isinstance(m, dict) else m)) or None
        r = run.get(name) or {}
        out.append({"name": name, "state": states.get(name) or r.get("state") or "UNKNOWN", "port": s.get("listenPort"),
                    "machine": machine, "admin": name == admin, "restart_required": W._ci(r, "restartRequired") is True,
                    "started_at": (W._ci(r, "activationTime") or 0) / 1000.0 or None,
                    "sockets": W._ci(r, "openSocketsCurrentCount"), **_health(W._ci(r, "healthState"))})
    comps, note = components_with_note(session, base, homes)
    return {"domain": dom.get("name"), "admin_server": admin, "servers": out, "components": comps, "components_note": note,
            "domain_home": homes[0] if homes else None}


SYS_COMP = re.compile(r"<system-component>(.*?)</system-component>", re.S)
XML_TAG = lambda tag, text: (re.search(r"<%s>\s*([^<]+?)\s*</%s>" % (tag, tag), text) or [None, None])[1]   # noqa: E731


def _homes(domain_homes=None) -> List[str]:
    try:
        from collectors.apm_evidence import wls_domain_logs
        return list(wls_domain_logs(domain_homes).get("domains") or [])
    except Exception:                                            # noqa: BLE001
        return [h for h in (domain_homes or []) if h]


def _procs() -> List[str]:
    """Command lines of the running processes, lower case with forward slashes."""
    out = []
    try:
        import psutil
        for p in psutil.process_iter(["name", "cmdline"]):
            try:
                out.append((str(p.info.get("name") or "") + " " + " ".join(p.info.get("cmdline") or [])).replace("\\", "/").lower())
            except Exception:                                    # noqa: BLE001
                continue
    except Exception:                                            # noqa: BLE001
        pass
    return out


def local_state(name: str, procs: Optional[List[str]] = None) -> str:
    """RUNNING when an httpd process of this OHS instance is on the machine, else SHUTDOWN."""
    pat = re.compile(r"(?:/instances/|/ohs/|component_name=)%s(?![\w.-])" % re.escape(name.lower()))
    for c in (_procs() if procs is None else procs):
        if "httpd" in c and pat.search(c):
            return "RUNNING"
    return "SHUTDOWN"


def local_components(domain_homes=None, procs: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """v9.12.0 - the system components written in the domain's own config.xml on this machine (and the OHS
    instance folders under config/fmwconfig/components/OHS), with the state read from the process list."""
    out, seen = [], set()
    procs = _procs() if procs is None else procs
    for h in _homes(domain_homes):
        found = []
        try:
            with open(os.path.join(h, "config", "config.xml"), "r", encoding="utf-8", errors="replace") as f:
                xml = f.read()
            for blk in SYS_COMP.findall(xml):
                nm = XML_TAG("name", blk)
                if nm:
                    found.append((nm, XML_TAG("component-type", blk) or "OHS", XML_TAG("machine", blk)))
        except OSError:
            pass
        for sub in (os.path.join("config", "fmwconfig", "components", "OHS", "instances"), os.path.join("config", "fmwconfig", "components", "OHS")):
            d = os.path.join(h, sub)
            try:
                for nm in sorted(os.listdir(d)):
                    if nm != "instances" and os.path.isfile(os.path.join(d, nm, "httpd.conf")) and nm not in [x[0] for x in found]:
                        found.append((nm, "OHS", None))
            except OSError:
                pass
        for nm, typ, machine in found:
            if nm in seen:
                continue
            seen.add(nm)
            out.append({"name": nm, "type": typ, "machine": machine, "state": local_state(nm, procs) if typ.upper() == "OHS" else "UNKNOWN",
                        "kind": "component", "source": "local", "home": h})
    return out


def components_with_note(session, base: str, domain_homes=None, procs: Optional[List[str]] = None):
    """v9.12.0 - (components, note). First what WebLogic lists over REST; when it lists none (or refuses), what the
    domain's config.xml on this machine says. `note` tells in words why the list is empty or where it came from."""
    cfg, err = [], None
    try:
        cfg = W._items(W.call(session, base, "GET", "/domainConfig/systemComponents", fields="name,componentType,machine"))
    except Exception as e:                                       # noqa: BLE001
        err = str(e)[:300]
    states = {}
    if cfg:
        try:
            states = {c.get("name"): c.get("state") for c in W._items(W.call(session, base, "GET", COMP_LIFE, fields="name,state"))}
        except Exception:                                        # noqa: BLE001
            pass
    local = {c["name"]: c for c in local_components(domain_homes, procs)}
    out = []
    for c in cfg:
        if not c.get("name"):
            continue
        m = c.get("machine")
        machine = (m[-1] if isinstance(m, list) and m else (W._ci(m, "name") if isinstance(m, dict) else m)) or None
        st = str(states.get(c["name"]) or "UNKNOWN").upper()
        lc = local.get(c["name"])
        if st == "UNKNOWN" and lc:
            st = lc["state"]
        out.append({"name": c["name"], "type": W._ci(c, "componentType") or "OHS", "machine": machine, "state": st,
                    "kind": "component", "source": "rest", **({"home": lc["home"]} if lc else {})})
    if out:
        return out, None
    if local:
        return list(local.values()), ("WebLogic did not list its system components over REST" + (f" ({err})" if err else "")
                                      + "; these were read from the domain's config.xml on the agent's machine. Their state is "
                                        "read from the running processes, and Start / Stop run the domain's startComponent / "
                                        "stopComponent scripts.")
    homes = _homes(domain_homes)
    return [], ((f"WebLogic refused to list the system components: {err}. " if err else "WebLogic lists no system component in this domain. ")
                + ("The agent also found none in " + ", ".join(os.path.join(h, "config", "config.xml") for h in homes[:3]) + ". "
                   if homes else "The agent found no WebLogic domain folder on its machine to read config.xml from. ")
                + "An Oracle HTTP Server installed standalone (its own domain without an Administration Server) or an 11g one "
                  "run by OPMN is not registered in this domain and cannot be controlled from here.")


def components(session, base: str) -> List[Dict[str, Any]]:
    """The system components of the domain (Oracle HTTP Server): [{name, type, machine, state}]."""
    return components_with_note(session, base)[0]


def component_script(home: str, op: str, nt: Optional[bool] = None) -> str:
    nt = (os.name == "nt") if nt is None else nt
    return os.path.join(home, "bin", ("startComponent" if op == "start" else "stopComponent") + (".cmd" if nt else ".sh"))


def run_script(job: dict, home: str, name: str, op: str, password: str, runner=None, timeout: float = 600.0) -> bool:
    """v9.12.0 - start / stop one system component with the domain's own script (Node Manager does the work).
    The Node Manager password is given on standard input and is never written anywhere."""
    import subprocess
    script = component_script(home, op)
    if not os.path.isfile(script):
        raise W.WlsSetupError(f"{script} does not exist", hint="The domain's bin folder has no startComponent / stopComponent script: "
                              "this Oracle HTTP Server cannot be controlled from this machine.")
    cmd = (["cmd.exe", "/c", script, name] if os.name == "nt" else ["/bin/sh", script, name])
    _step(job, f"running {os.path.basename(script)} {name} (Node Manager must be running)")
    runner = runner or (lambda c, pw: subprocess.run(c, input=(pw + "\n").encode("utf-8", "replace"), stdout=subprocess.PIPE,
                                                     stderr=subprocess.STDOUT, timeout=timeout, cwd=os.path.dirname(script)))
    pr = runner(cmd, password or "")
    text = (pr.stdout or b"").decode("utf-8", "replace") if isinstance(pr.stdout, (bytes, bytearray)) else str(pr.stdout or "")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and (not password or password not in ln)]
    with _lock:
        job["script_output"] = [ln[:400] for ln in lines[-25:]]
    if pr.returncode != 0:
        tail = " | ".join(lines[-4:])[:600]
        low = text.lower()
        raise W.WlsSetupError(f"{os.path.basename(script)} {name} ended with code {pr.returncode}: {tail}",
                              needs_admin=("password" in low or "authentication" in low or "access denied" in low),
                              hint="The script asks Node Manager, with the Node Manager password. Type an administrator whose "
                                   "password is the Node Manager password (in most domains the user the domain was created "
                                   "with), and check that Node Manager is running.")
    return True


def run_local_job(job: dict, home: str, password: str, sleep=time.sleep, runner=None, state=None) -> dict:
    """start / stop / restart of a component known only from config.xml, with the domain's scripts."""
    name, action = job["server"], job["action"]
    state = state or (lambda: local_state(name))
    try:
        if action in ("stop", "restart"):
            if state() == "SHUTDOWN" and action == "stop":
                _step(job, f"{name} is already SHUTDOWN")
            elif state() != "SHUTDOWN":
                run_script(job, home, name, "stop", password, runner)
                for _ in range(20):
                    if state() == "SHUTDOWN":
                        break
                    sleep(1.5)
                _step(job, f"{name}: {state()}")
                if state() != "SHUTDOWN":
                    raise W.WlsSetupError(f"{name} still has running httpd processes after stopComponent")
        if action in ("start", "restart"):
            if state() == "RUNNING":
                _step(job, f"{name} is already RUNNING")
            else:
                run_script(job, home, name, "start", password, runner)
                for _ in range(20):
                    if state() == "RUNNING":
                        break
                    sleep(1.5)
                _step(job, f"{name}: {state()}")
                if state() != "RUNNING":
                    raise W.WlsSetupError(f"startComponent ended without an error, but no httpd process of {name} is running")
        with _lock:
            job["state"], job["ended"] = "done", _now()
    except W.WlsSetupError as e:
        with _lock:
            job.update(state="failed", ended=_now(), error=str(e)[:800], needs_admin=bool(e.needs_admin), hint=e.hint,
                       lines=[{"file": component_script(home, "start" if action == "start" else "stop"), "line": ln}
                              for ln in (job.get("script_output") or [])[-12:]])
        _step(job, "failed: " + str(e)[:300])
    except Exception as e:                                       # noqa: BLE001
        with _lock:
            job.update(state="failed", ended=_now(), error=f"{type(e).__name__}: {e}"[:800])
        _step(job, "failed: " + str(e)[:300])
    return job


THREAD_CORE = re.compile(r"^\[(?:STUCK|ACTIVE|STANDBY|HOGGING)\]\s*")
REC_START = re.compile(r"^(####)?<[A-Z][a-z]{2} \d{1,2}, \d{4}|^####<")
STUCK_REC = re.compile(r"BEA-00033[79]|StuckThread|has been busy for", re.I)
LOG_MAX = 800000


def thread_core(name: str) -> str:
    """The thread name without WebLogic's changing [STUCK] / [ACTIVE] prefix."""
    return THREAD_CORE.sub("", str(name or "")).strip()


def thread_logs(server: str, threads=None, domain_homes=None, max_bytes: int = 12000000) -> Dict[str, Any]:
    """v9.12.0 - the records of the server's log that belong to the given threads (every record that names one of
    them), or - without threads - WebLogic's stuck-thread records (BEA-000337 / BEA-000339). Whole records, with
    their stack traces, oldest first; the newest are kept when there are more than fit."""
    cores = [thread_core(t) for t in (threads or []) if thread_core(t)]
    files, recs, size = [], [], 0
    for h in _homes(domain_homes):
        lg = os.path.join(h, "servers", server, "logs")
        cands = sorted(glob.glob(os.path.join(lg, server + ".log*")), key=lambda p: os.path.getmtime(p) if os.path.exists(p) else 0)[-2:]
        cands += [p for p in (os.path.join(lg, server + ".out"),) if os.path.isfile(p)]
        for p in cands:
            lines = _tail(p, max_bytes)
            if not lines:
                continue
            files.append(p)
            cur: List[str] = []

            def flush():
                if not cur:
                    return
                rec = "\n".join(cur)
                if (any(c in rec for c in cores) if cores else bool(STUCK_REC.search(rec))):
                    recs.append({"file": p, "text": rec[:60000]})
            for ln in lines:
                if REC_START.match(ln):
                    flush()
                    cur = [ln]
                elif cur:
                    cur.append(ln)
            flush()
    kept, total = [], 0
    for r in reversed(recs):
        total += len(r["text"])
        if total > LOG_MAX:
            break
        kept.append(r)
    kept.reverse()
    return {"server": server, "files": files, "records": kept, "found": len(recs), "truncated": len(kept) < len(recs),
            "threads": cores, "note": None if files else
            f"The agent found no log of {server} on its machine (<domain>/servers/{server}/logs/{server}.log). "
            "If the server runs on another machine, its log is there."}


def pool_threads(session, base: str, name: str) -> List[Dict[str, Any]]:
    """What each execute thread is working on (ThreadPoolRuntime.executeThreads), when WebLogic gives it over REST."""
    try:
        r = W.call(session, base, "GET", f"/domainRuntime/serverRuntimes/{name}/threadPoolRuntime", fields="executeThreads", timeout=40.0)
    except Exception:                                            # noqa: BLE001
        return []
    out = []
    for t in (W._ci(r, "executeThreads") or []):
        if not isinstance(t, dict) or not W._ci(t, "name"):
            continue
        out.append({"name": str(W._ci(t, "name"))[:300], "request": (str(W._ci(t, "currentRequest") or "")[:1500] or None),
                    "started_ms": W._ci(t, "currentRequestStartTime"), "stuck": W._ci(t, "stuck") is True,
                    "hogger": W._ci(t, "hogger") is True, "standby": W._ci(t, "standby") is True, "idle": W._ci(t, "idle") is True,
                    "user": W._ci(t, "user"), "work_manager": W._ci(t, "workManagerName"), "application": W._ci(t, "applicationName"),
                    "module": W._ci(t, "moduleName"), "served": W._ci(t, "servicedRequestTotalCount")})
    return out[:600]


def domain_root(session, base: str) -> Optional[List[str]]:
    """The domain's folder as WebLogic reports it, when it is on this machine."""
    try:
        root = W._ci(W.call(session, base, "GET", "/domainConfig", fields="rootDirectory"), "rootDirectory")
        return [str(root)] if root and os.path.isdir(str(root)) else None
    except Exception:                                            # noqa: BLE001
        return None


def thread_dump(session, base: str, name: str, domain_homes=None) -> Dict[str, Any]:
    """v9.11.0 - the JVM thread dump of one running server (JVMRuntime.threadStackDump, the dump the
    Administration Console shows under Monitoring -> Threads -> Dump Thread Stacks)."""
    r = W.call(session, base, "GET", f"/domainRuntime/serverRuntimes/{name}/JVMRuntime",
               fields="threadStackDump,heapFreePercent,javaVersion,javaVMVendor,uptime", timeout=90.0)
    dump = str(W._ci(r, "threadStackDump") or "")
    return {"server": name, "taken_at": _now(), "dump": dump[:DUMP_MAX], "truncated": len(dump) > DUMP_MAX,
            "heap_free_pct": W._ci(r, "heapFreePercent"), "java": W._ci(r, "javaVersion"), "vendor": W._ci(r, "javaVMVendor"),
            "uptime_ms": W._ci(r, "uptime"), "pool_threads": pool_threads(session, base, name),
            "stuck_log": [x["text"][:6000] for x in thread_logs(name, None, domain_homes, 3000000)["records"][-60:]]}


def state_of(session, base: str, name: str, life: str = LIFE) -> str:
    try:
        return str(W.call(session, base, "GET", f"{life}/{name}", fields="name,state").get("state") or "UNKNOWN").upper()
    except W.WlsSetupError:
        return "UNKNOWN"


def task_error(session, base: str, name: str, op: str, life: str = LIFE) -> Optional[str]:
    """The error text of the newest lifecycle task of this server for this operation, when WebLogic has one."""
    try:
        tasks = W._items(W.call(session, base, "GET", f"{life}/{name}/tasks"))
    except W.WlsSetupError:
        return None
    mine = [t for t in tasks if str(W._ci(t, "operation") or "").lower().startswith(op.lower())] or tasks
    mine.sort(key=lambda t: W._ci(t, "startTimeAsLong") or W._ci(t, "beginTime") or 0)
    if not mine:
        return None
    t = mine[-1]
    err = W._ci(t, "taskError") or W._ci(t, "error")
    if isinstance(err, dict):
        err = W._ci(err, "message") or str(err)
    prog = str(W._ci(t, "progress") or W._ci(t, "taskStatus") or "")
    if err:
        return str(err)[:1500]
    return f"WebLogic reports the task as {prog}" if "fail" in prog.lower() else None


# -- the reason of a failure, from the files on this machine ---------------------------------------------
def _tail(path: str, max_bytes: int = 200000) -> List[str]:
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - max_bytes))
            return f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []


def failure_lines(server: str, since: float, domain_homes=None, limit: int = 40) -> List[Dict[str, str]]:
    """The last error lines of the server's output, its log and Node Manager's log, written since the action began."""
    try:
        from collectors.apm_evidence import wls_domain_logs
        homes = wls_domain_logs(domain_homes).get("domains") or []
    except Exception:                                            # noqa: BLE001
        homes = list(domain_homes or [])
    out: List[Dict[str, str]] = []
    for h in homes:
        logs = os.path.join(h, "servers", server, "logs")
        cands = [os.path.join(logs, server + ".out"), os.path.join(logs, server + ".log"),
                 os.path.join(h, "nodemanager", "nodemanager.log")]
        for p in cands:
            try:
                if os.path.getmtime(p) < since - 5:
                    continue                                     # not written by this action
            except OSError:
                continue
            nm = p.endswith("nodemanager.log")
            lines = [ln for ln in _tail(p)[-600:] if ERR_LINE.search(ln) and (not nm or server in ln or "SEVERE" in ln)]
            for ln in lines[-(limit // 2):]:
                out.append({"file": p, "line": ln.strip()[:900]})
    return out[-limit:]


# -- the job ---------------------------------------------------------------------------------------------
def _wait(session, base, job, name, want: Callable[[str], bool], timeout: float, sleep, poll: float, life: str = LIFE) -> str:
    end = _now() + timeout
    last = None
    while True:
        st = state_of(session, base, name, life)
        if st != last:
            _step(job, f"{name}: {st}")
            last = st
            with _lock:
                job["server_state"] = st
        if want(st) or st in BAD or _now() >= end:
            return st
        sleep(poll)


def _post(session, base, name, op, life: str = LIFE) -> Any:
    return W.call(session, base, "POST", f"{life}/{name}/{op}", body={}, write=True, extra_headers=ASYNC, timeout=60.0)


def _fail(session, base, job, name, op, msg: str, domain_homes=None) -> None:
    te = task_error(session, base, name, op, COMP_LIFE if job.get("kind") == "component" else LIFE)
    with _lock:
        job["state"], job["ended"], job["error"] = "failed", _now(), msg
        job["task_error"] = te
    lines = failure_lines(name, job["started"], domain_homes)
    with _lock:
        job["lines"] = lines


def run_job(job: dict, session, base: str, sleep=time.sleep, poll: float = POLL, start_timeout: float = START_TIMEOUT,
            stop_timeout: float = STOP_TIMEOUT, domain_homes=None) -> dict:
    name, action = job["server"], job["action"]
    comp = job.get("kind") == "component"
    life = COMP_LIFE if comp else LIFE
    via = "through Node Manager on its machine"
    try:
        if action in ("stop", "force_stop", "restart"):
            st = state_of(session, base, name, life)
            if st in DOWN and action != "restart":
                _step(job, f"{name} is already {st}")
            elif st not in DOWN:
                op = "forceShutdown" if (action == "force_stop" and not comp) else "shutdown"
                _step(job, f"asked WebLogic to {'force-stop' if op == 'forceShutdown' else 'stop'} {name}")
                _post(session, base, name, op, life)
                st = _wait(session, base, job, name, lambda s: s in DOWN, stop_timeout, sleep, poll, life)
                if st not in DOWN:
                    _fail(session, base, job, name, op,
                          f"{name} did not reach SHUTDOWN within {int(stop_timeout)} s (it is {st})" +
                          (": a graceful stop waits for the open sessions - use Force stop to end them" if op == "shutdown" else ""),
                          domain_homes)
                    return job
        if action in ("start", "restart"):
            st = state_of(session, base, name, life)
            if st == "RUNNING":
                _step(job, f"{name} is already RUNNING")
            else:
                _step(job, f"asked WebLogic to start {name} ({via})")
                _post(session, base, name, "start", life)
                st = _wait(session, base, job, name, lambda s: s == "RUNNING", start_timeout, sleep, poll, life)
                if st != "RUNNING":
                    _fail(session, base, job, name, "start",
                          f"{name} did not reach RUNNING" + (f" within {int(start_timeout)} s" if st not in BAD and st not in DOWN else "")
                          + f" (it is {st})", domain_homes)
                    return job
        with _lock:
            job["state"], job["ended"] = "done", _now()
    except W.WlsSetupError as e:
        with _lock:
            job["needs_admin"], job["hint"] = bool(e.needs_admin), e.hint
        _fail(session, base, job, name, "start" if action == "start" else "shutdown", str(e)[:800], domain_homes)
    except Exception as e:                                       # noqa: BLE001
        _fail(session, base, job, name, action, f"{type(e).__name__}: {e}"[:800], domain_homes)
    finally:
        try:
            session.close()                                      # the one-time password leaves memory with the session
        except Exception:                                        # noqa: BLE001
            pass
    return job


def new_job(server: str, action: str, by: Optional[str], kind: str = "server") -> dict:
    with _lock:
        _seq[0] += 1
        job = {"id": f"{int(_now())}-{_seq[0]}", "server": server, "action": action, "by": by, "state": "running", "kind": kind,
               "started": _now(), "ended": None, "error": None, "task_error": None, "lines": [], "steps": [],
               "server_state": None, "needs_admin": False, "hint": None}
        _jobs.append(job)
        del _jobs[:-40]
    return job


def wls_control(args: dict, session_factory=W.open_session, background: bool = True, **job_opts) -> Dict[str, Any]:
    action = str(args.get("action") or "status").lower()
    params = W.monitor_params(args.get("service_name"))
    if not params:
        return {"success": False, "error": "no WebLogic sign-in is running on this agent",
                "hint": "Press Connect WebLogic on the agent's WebLogic page first (Admin Server URL, user and password)."}
    try:
        session, base, who = session_factory(params, args.get("admin_user") or None, args.get("admin_password"))
    except Exception as e:                                       # noqa: BLE001
        return W._fail(e)
    if action == "status":
        try:
            return {"success": True, "url": base, "user": who, **servers(session, base), "jobs": jobs()}
        except Exception as e:                                   # noqa: BLE001
            return {**W._fail(e), "jobs": jobs()}
        finally:
            try:
                session.close()
            except Exception:                                    # noqa: BLE001
                pass
    name = str(args.get("server") or "").strip()
    if action == "thread_dump":
        try:
            return {"success": True, **thread_dump(session, base, name, domain_root(session, base))}
        except Exception as e:                                   # noqa: BLE001
            return W._fail(e)
        finally:
            try:
                session.close()
            except Exception:                                    # noqa: BLE001
                pass
    if action == "thread_logs":
        try:
            th = args.get("threads") if isinstance(args.get("threads"), list) else []
            return {"success": True, **thread_logs(name, [str(t) for t in th][:200], domain_root(session, base))}
        except Exception as e:                                   # noqa: BLE001
            return W._fail(e)
        finally:
            try:
                session.close()
            except Exception:                                    # noqa: BLE001
                pass
    if action not in ACTIONS:
        return {"success": False, "error": f"unknown action {action}"}
    try:
        dom = servers(session, base)
    except Exception as e:                                       # noqa: BLE001
        return W._fail(e)
    if str(args.get("kind") or "server") == "component":
        comp = next((c for c in dom["components"] if c["name"] == name), None)
        if comp is None:
            return {"success": False, "error": f"the domain has no system component named {name!r}",
                    "hint": "System components of this domain: " + (", ".join(c["name"] for c in dom["components"]) or "none")}
        if running_for(name):
            return {"success": False, "refused": "busy", "error": f"an action on {name} is still running", "jobs": jobs()}
        job = new_job(name, "stop" if action == "force_stop" else action, args.get("by"), "component")
        job["server_state"] = comp["state"]
        if comp.get("source") == "local":                        # v9.12.0: known from config.xml only - the domain's scripts
            job["via"] = "script"
            pw = ""
            try:
                pw = str((getattr(session, "auth", None) or ("", ""))[1] or "")
            finally:
                try:
                    session.close()
                except Exception:                                # noqa: BLE001
                    pass
            lk = {k: job_opts[k] for k in ("sleep", "runner", "state") if k in job_opts}
            if background:
                threading.Thread(target=run_local_job, args=(job, comp["home"], pw), kwargs=lk, name=f"ohs-{action}-{name}", daemon=True).start()
            else:
                run_local_job(job, comp["home"], pw, **lk)
            return {"success": True, "job": _public(dict(job, steps=list(job["steps"]))), "domain": dom["domain"], "user": who}
        job_opts = {k: v for k, v in job_opts.items() if k not in ("runner", "state")}
        if background:
            threading.Thread(target=run_job, args=(job, session, base), kwargs=job_opts, name=f"wls-{action}-{name}", daemon=True).start()
        else:
            run_job(job, session, base, **job_opts)
        return {"success": True, "job": _public(dict(job, steps=list(job["steps"]))), "domain": dom["domain"], "user": who}
    srv = next((s for s in dom["servers"] if s["name"] == name), None)
    if srv is None:
        return {"success": False, "error": f"the domain has no server named {name!r}",
                "hint": "Servers of this domain: " + ", ".join(s["name"] for s in dom["servers"])}
    if srv["admin"]:
        return {"success": False, "refused": "admin_server",
                "error": f"{name} is the Administration Server: it cannot be {'started' if action == 'start' else 'stopped or restarted'} from here",
                "hint": "RADIS controls servers through the Administration Server, so it cannot stop itself and be started again "
                        "this way. Stop and start it on its machine (startWebLogic / stopWebLogic in the domain's bin folder, "
                        "its Windows service, or Node Manager)."}
    if running_for(name):
        return {"success": False, "refused": "busy", "error": f"an action on {name} is still running", "jobs": jobs()}
    job = new_job(name, action, args.get("by"))
    job["server_state"] = srv["state"]
    if background:
        threading.Thread(target=run_job, args=(job, session, base), kwargs=job_opts, name=f"wls-{action}-{name}", daemon=True).start()
    else:
        run_job(job, session, base, **job_opts)
    return {"success": True, "job": _public(dict(job, steps=list(job["steps"]))), "domain": dom["domain"], "user": who}
