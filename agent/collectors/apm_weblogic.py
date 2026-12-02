"""
collectors/apm_weblogic.py - APM setup of a whole WebLogic domain with the WebLogic sign-in (v9.6.8).

`apm_configure` component `wls_domain`:

    args = {component: "wls_domain", action: preview | apply | rollback,
            service_name: the WebLogic monitor on this agent (its Admin Server URL, user and password),
            admin_user, admin_password: an Administrators user for this one call (never stored) - needed when
                                        the monitor's user is only in Monitors,
            reload: apply / rollback - also reload Oracle HTTP Server gracefully,
            servers: (apply, v9.6.9) only these servers in this step - absent = every server that needs it,
            ohs: (apply, v9.6.9) false = leave Oracle HTTP Server for a later step,
            backup_path: (rollback) the state file apply wrote}

What it changes, and how:

  WebLogic servers  Every server of the domain (AdminServer, WLS_FORMS, WLS_REPORTS, any managed server) gets
                    its HTTP access log in the extended format with time-taken, through the Administration
                    Server's REST management API in one edit session:
                        POST /management/weblogic/latest/edit/changeManager/startEdit
                        POST /management/weblogic/latest/edit/servers/<name>/webServer/webServerLog
                        POST /management/weblogic/latest/edit/changeManager/activate
                    Nothing is written to config.xml by hand and the Administration Server keeps running. An
                    edit session that somebody else holds, or changes that wait for activation, stop the run:
                    activating would also activate their changes. A failure cancels the session.
  Oracle HTTP       When an OHS runs on this machine: the existing Apache setup (apm_configure "apache") on the
  Server            configuration the server runs with AND on its master copy in the domain, backed up, tested
                    with httpd -t, reloaded gracefully when asked.

No server is ever restarted. After activation WebLogic says which servers need a restart for the change
(serverRuntime restartRequired); they are listed.

The REST calls are in small pure functions over a session object, tested against a stand-in for the
Administration Server (tests/test_apm_weblogic968.py).
"""
from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, List, Optional, Tuple

ELF_FIELDS = "date time time-taken bytes c-ip cs-method cs-uri sc-status cs(X-Request-ID)"
ELF_FIELDS_PLAIN = "date time time-taken bytes c-ip cs-method cs-uri sc-status"      # when the header field is refused
API = "/management/weblogic/latest"
TIMEOUT = 20.0
ACTIVATE_TIMEOUT = 120.0
STATE_PREFIX = "apm-wls-domain-"


class WlsSetupError(RuntimeError):
    def __init__(self, msg: str, needs_admin: bool = False, hint: Optional[str] = None):
        super().__init__(msg)
        self.needs_admin, self.hint = needs_admin, hint


# -- REST plumbing ---------------------------------------------------------------------------------------
def _ci(d: Any, key: str, default=None):
    """A value by its name whatever the case (the REST API writes ELFFields, older builds elfFields)."""
    if not isinstance(d, dict):
        return default
    if key in d:
        return d[key]
    low = key.lower()
    return next((v for k, v in d.items() if str(k).lower() == low), default)


def _key(d: Any, key: str) -> str:
    """The name the server itself uses for a property (so it is written back the same way)."""
    low = key.lower()
    return next((k for k in (d or {}) if str(k).lower() == low), key)


def _items(v: Any) -> List[dict]:
    return [i for i in (v.get("items") or [])] if isinstance(v, dict) else (v if isinstance(v, list) else [])


def _detail(r) -> str:
    try:
        j = r.json()
        if isinstance(j, dict):
            msgs = [str(m.get("message")) for m in (j.get("messages") or []) if isinstance(m, dict) and m.get("message")]
            return ("; ".join(msgs) or str(j.get("detail") or j.get("title") or ""))[:400]
    except Exception:                                            # noqa: BLE001
        pass
    return (getattr(r, "text", "") or "")[:300].strip()


def call(session, base: str, method: str, path: str, body: Optional[dict] = None, fields: Optional[str] = None,
         timeout: float = TIMEOUT, write: bool = False, extra_headers: Optional[dict] = None) -> Any:
    url = base + API + path
    params = {"links": "none"}
    if fields:
        params["fields"] = fields
    headers = {"Accept": "application/json", "X-Requested-By": "RADIS", **(extra_headers or {})}
    if method == "GET":
        r = session.get(url, params=params, headers=headers, timeout=timeout)
    else:
        r = session.post(url, params=params, headers={**headers, "Content-Type": "application/json"},
                         data=json.dumps(body or {}), timeout=timeout)
    if r.status_code == 401:
        raise WlsSetupError("WebLogic refused the sign-in (HTTP 401): wrong user or password", needs_admin=write,
                            hint="Check the user and password of the WebLogic sign-in.")
    if r.status_code == 403:
        raise WlsSetupError("this WebLogic user may read but not change the configuration (HTTP 403)" if write else
                            "this WebLogic user may not read the configuration (HTTP 403)", needs_admin=True,
                            hint="Changing the access-log format needs a user in the group Administrators. Enter one "
                                 "below for this one change - it is not stored.")
    if r.status_code == 404:
        raise WlsSetupError(f"WebLogic does not know {path} (HTTP 404)",
                            hint="The REST management API needs WebLogic 12.2.1 or newer, the Admin Server URL (not a managed "
                                 "server or Oracle HTTP Server), and RESTful Management Services enabled on the domain.")
    if r.status_code >= 400:
        raise WlsSetupError(f"WebLogic answered HTTP {r.status_code} for {path}: {_detail(r) or 'no reason given'}",
                            needs_admin=write and "not authorized" in _detail(r).lower())
    try:
        return r.json() if getattr(r, "text", "") else {}
    except Exception:                                            # noqa: BLE001
        return {}


# -- reading the domain ----------------------------------------------------------------------------------
def log_ok(log: dict) -> bool:
    return (str(_ci(log, "logFileFormat") or "").lower() == "extended"
            and "time-taken" in str(_ci(log, "ELFFields") or "").lower().split()
            and _ci(log, "loggingEnabled", True) is not False)


def read_domain(session, base: str) -> Dict[str, Any]:
    """{name, servers: [{name, port, state, log: {...}, ok}], components: [{name, type, state}], lock: {...}}"""
    dom = call(session, base, "GET", "/domainConfig", fields="name,adminServerName")
    servers = []
    states = {}
    try:
        for s in _items(call(session, base, "GET", "/domainRuntime/serverLifeCycleRuntimes", fields="name,state")):
            states[s.get("name")] = s.get("state")
    except WlsSetupError:
        pass
    for s in _items(call(session, base, "GET", "/domainConfig/servers", fields="name,listenPort")):
        name = s.get("name")
        if not name:
            continue
        log = call(session, base, "GET", f"/domainConfig/servers/{name}/webServer/webServerLog",
                   fields="logFileFormat,ELFFields,loggingEnabled,fileName")
        servers.append({"name": name, "port": s.get("listenPort"), "state": states.get(name), "log": log, "ok": log_ok(log),
                        "admin": name == _ci(dom, "adminServerName")})
    comps = []
    try:
        cstates = {c.get("name"): c.get("state") for c in
                   _items(call(session, base, "GET", "/domainRuntime/systemComponentLifeCycleRuntimes", fields="name,state"))}
        for c in _items(call(session, base, "GET", "/domainConfig/systemComponents", fields="name,componentType")):
            comps.append({"name": c.get("name"), "type": _ci(c, "componentType"), "state": cstates.get(c.get("name"))})
    except WlsSetupError:
        pass                                                     # a domain without system components (no OHS)
    return {"name": dom.get("name"), "servers": servers, "components": comps}


def edit_state(session, base: str) -> Dict[str, Any]:
    cm = call(session, base, "GET", "/edit/changeManager", fields="locked,lockOwner,hasChanges,mergeNeeded")
    return {"locked": bool(_ci(cm, "locked")), "owner": _ci(cm, "lockOwner"), "has_changes": bool(_ci(cm, "hasChanges"))}


def merged_fields(fmt: Any, existing: Any, wanted: str = ELF_FIELDS) -> str:
    """The field list to set (v9.7.4). A server that already writes the extended format keeps every field it
    has, in its order, and gets the missing ones added at the end - an Oracle Fusion Middleware domain (Forms,
    Reports) logs `ctx-ecid ctx-rid`, Oracle's request id, which Enterprise Manager uses; replacing the list
    would drop them. A server on the common format gets RADIS's list."""
    have = str(existing or "").split() if str(fmt or "").lower() == "extended" else []
    if not have:
        return wanted
    low = {x.lower() for x in have}
    return " ".join(have + [w for w in wanted.split() if w.lower() not in low])


def plan(domain: Dict[str, Any], only: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """The servers whose access log has no request time: [{server, before: {...}, after: {...}}]."""
    out = []
    for s in domain["servers"]:
        if s["ok"] or (only and s["name"] not in only):
            continue
        log = s["log"]
        before = {"logFileFormat": _ci(log, "logFileFormat"), "ELFFields": _ci(log, "ELFFields"),
                  "loggingEnabled": _ci(log, "loggingEnabled")}
        out.append({"server": s["name"], "before": before,
                    "after": {"logFileFormat": "extended", "ELFFields": merged_fields(before["logFileFormat"], before["ELFFields"]),
                              "loggingEnabled": True},
                    "keys": {k: _key(log, k) for k in ("logFileFormat", "ELFFields", "loggingEnabled")}})
    return out


def describe(changes: List[Dict[str, Any]], domain: Dict[str, Any]) -> str:
    """The change as text, in the shape of a diff (what the console shows before Apply)."""
    lines = []
    for c in changes:
        lines.append(f"--- WebLogic server {c['server']}: HTTP access log")
        lines.append(f"+++ WebLogic server {c['server']}: HTTP access log (new)")
        for k in ("logFileFormat", "ELFFields", "loggingEnabled"):
            b, a = c["before"].get(k), c["after"].get(k)
            if b != a:
                lines += [f"-{k}: {b}", f"+{k}: {a}"]
    return "\n".join(lines) + ("\n" if lines else "")


# -- changing it -----------------------------------------------------------------------------------------
def _set_logs(session, base: str, values: Dict[str, Dict[str, Any]]) -> None:
    for server, body in values.items():
        call(session, base, "POST", f"/edit/servers/{server}/webServer/webServerLog", body=body, write=True)


def edit(session, base: str, values: Dict[str, Dict[str, Any]], user: Optional[str] = None) -> Dict[str, Any]:
    """One edit session: start, set, activate. Any failure cancels the session, so nothing half-done is left
    waiting in the Administration Console. -> {activated: True}."""
    st = edit_state(session, base)
    if st["locked"] and st["owner"] and user and str(st["owner"]).lower() != str(user).lower():
        raise WlsSetupError(f"the WebLogic configuration is locked by {st['owner']} (an edit session is open)",
                            hint="Ask that administrator to activate or undo the changes (Administration Console: Change "
                                 "Center), then try again.")
    if st["has_changes"]:
        raise WlsSetupError("WebLogic has changes that wait for activation" + (f" (made by {st['owner']})" if st["owner"] else ""),
                            hint="RADIS will not activate somebody else's changes together with its own. Activate or "
                                 "undo them in the Administration Console (Change Center), then try again.")
    call(session, base, "POST", "/edit/changeManager/startEdit", write=True)
    try:
        _set_logs(session, base, values)
        call(session, base, "POST", "/edit/changeManager/activate", timeout=ACTIVATE_TIMEOUT, write=True)
    except Exception:
        try:
            call(session, base, "POST", "/edit/changeManager/cancelEdit", write=True)
        except Exception:                                        # noqa: BLE001
            pass
        raise
    return {"activated": True}


def restart_needed(session, base: str) -> List[str]:
    """The running servers that WebLogic says must restart for a change to take effect."""
    out = []
    try:
        for s in _items(call(session, base, "GET", "/domainRuntime/serverRuntimes", fields="name,restartRequired")):
            if _ci(s, "restartRequired") is True:
                out.append(s.get("name"))
    except WlsSetupError:
        pass
    return sorted(n for n in out if n)


# -- the agent side: which sign-in, where the state file goes --------------------------------------------
def monitor_params(service_name: Optional[str]) -> Optional[dict]:
    """Connection details of the WebLogic monitor running on this agent (the named one, else the only one)."""
    try:
        from utils import command_registry as cr
        from collectors.appserver_inspector import _build_params, _canon
        with cr._lock:
            entries = list(cr._running_threads.items()) + list(cr._paused_threads.items())
    except Exception:                                            # noqa: BLE001
        return None
    found = []
    for svc, e in entries:
        args = dict(e.get("args") or {})
        if type(e.get("handler")).__name__ != "AppServerInspector" or _canon(args.get("server") or args.get("engine")) != "weblogic":
            continue
        found.append((svc, _build_params(args)))
    named = next((p for svc, p in found if svc == service_name), None) if service_name else None
    return named or (found[0][1] if len(found) == 1 else None)       # one WebLogic sign-in on the agent: that one, whatever it is called


def open_session(params: dict, user: Optional[str], password: Optional[str]) -> Tuple[Any, str, str]:
    import requests
    from collectors.appprobe.weblogic import base_url
    s = requests.Session()
    who = user or params.get("user_name") or params.get("user") or ""
    s.auth = (who, password if user else (params.get("password") or ""))
    s.verify = bool(params.get("verify_tls", False))
    try:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    except Exception:                                            # noqa: BLE001
        pass
    return s, base_url(params.get("host"), params.get("port"), params.get("scheme")), who


def state_dir() -> str:
    d = os.environ.get("GLX_AGENT_STATE_DIR")
    if not d:
        try:
            from config.unique_info import app_dir
            d = os.path.join(app_dir(), "apm-state")
        except Exception:                                        # noqa: BLE001
            d = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "apm-state")
    os.makedirs(d, exist_ok=True)
    return d


def _ohs_here() -> bool:
    """An Oracle HTTP Server (or any Apache httpd) runs on this machine."""
    try:
        from collectors import apm_configure_web as WEB
        return bool(WEB.procs(WEB._is_httpd))
    except Exception:                                            # noqa: BLE001
        return False


def _apache(args: dict) -> Dict[str, Any]:
    from collectors.apm_configure import apm_configure
    return apm_configure(args)


def _fail(e: Exception, **extra) -> Dict[str, Any]:
    out = {"success": False, "component": "wls_domain", "error": str(e)[:500], **extra}
    if isinstance(e, WlsSetupError):
        out["needs_admin"], out["hint"] = e.needs_admin, e.hint
    elif "Connection" in type(e).__name__ or "connect" in str(e).lower():
        out["hint"] = ("The agent could not reach the Admin Server URL of the WebLogic sign-in. Is the Administration "
                       "Server running, and is the URL right from the agent's machine?")
    return out


def _summary(domain: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = [{"kind": "server", "name": s["name"], "state": s.get("state"), "port": s.get("port"), "ok": s["ok"],
             "format": _ci(s["log"], "logFileFormat"), "fields": _ci(s["log"], "ELFFields"), "file": _ci(s["log"], "fileName")}
            for s in domain["servers"]]
    rows += [{"kind": "component", "name": c["name"], "type": c.get("type"), "state": c.get("state")} for c in domain["components"]]
    return rows


def wls_domain(args: dict, session_factory=open_session) -> Dict[str, Any]:
    action = str(args.get("action") or "preview").lower()
    params = monitor_params(args.get("service_name"))
    if not params:
        return {"success": False, "component": "wls_domain",
                "error": "no WebLogic sign-in is running on this agent" + (f" under the name {args['service_name']!r}" if args.get("service_name") else ""),
                "hint": "Connect WebLogic first: the component page of the agent -> Connect WebLogic (Admin Server URL, user, password)."}
    admin_user = (args.get("admin_user") or "").strip() or None
    try:
        session, base, who = session_factory(params, admin_user, args.get("admin_password") if admin_user else None)
        if action == "rollback":
            return _rollback(args, session, base, who)
        domain = read_domain(session, base)
        changes = plan(domain)
        ohs = _apache({"component": "apache", "action": "preview"}) if _ohs_here() else None
        ohs_change = bool(ohs and ohs.get("success") and not ohs.get("no_change"))
        left: List[str] = []
        if action == "apply":                                    # v9.6.9: step by step - only what was ticked
            only = args.get("servers")
            if isinstance(only, list):
                unknown = [n for n in only if n not in {s["name"] for s in domain["servers"]}]
                if unknown:
                    return {"success": False, "component": "wls_domain", "action": action,
                            "error": f"not a server of the domain {domain.get('name')}: {', '.join(map(str, unknown))}"}
                left = [c["server"] for c in changes if c["server"] not in only]
                changes = [c for c in changes if c["server"] in only]
            if args.get("ohs") is False and ohs_change:
                ohs_change = False
                left.append("Oracle HTTP Server")
        notes = []
        todo = [c["server"] for c in changes]
        done = [s["name"] for s in domain["servers"] if s["ok"]]
        if todo:
            notes.append(f"{len(todo)} WebLogic server(s) get the extended access log with time-taken: {', '.join(todo)}")
        if left:
            notes.append(f"left as it is in this step (not ticked): {', '.join(left)}")
        if done:
            notes.append(f"already set: {', '.join(done)}")
        notes.append("the change is made through the Administration Server (one edit session, activated at once); "
                     "config.xml is not edited by hand and no server is restarted")
        comp_ohs = [c["name"] for c in domain["components"] if str(c.get("type") or "").upper() == "OHS"]
        if ohs is None and comp_ohs:
            notes.append(f"Oracle HTTP Server {', '.join(comp_ohs)} belongs to this domain but does not run on this machine: "
                         f"install the RADIS-Agent where it runs and use APM -> Setup there")
        elif ohs is not None and not ohs.get("success"):
            notes.append(f"Oracle HTTP Server on this machine: {ohs.get('error')}")
        elif ohs is not None:
            notes += [n if n.startswith("Oracle HTTP Server") else f"Oracle HTTP Server: {n}" for n in (ohs.get("notes") or [])]
        diff = describe(changes, domain) + ((ohs.get("diff") or "") if ohs_change else "")
        res: Dict[str, Any] = {"success": True, "component": "wls_domain", "action": action, "file": f"{base} (domain {domain.get('name')})",
                               "main": None, "diff": diff, "notes": notes, "applied": False, "backup_path": None,
                               "no_change": not changes and not ohs_change, "domain": domain.get("name"), "url": base,
                               "user": who, "components": _summary(domain), "tested": None, "reloaded": False,
                               "restart_required": False, "restart_servers": [], "left": left,
                               "ohs_pending": ohs_change if action == "preview" else None,
                               "files": (ohs.get("files") or []) if ohs_change else [],
                               "ohs": None if ohs is None else {k: ohs.get(k) for k in ("success", "file", "error", "hint", "no_change", "detected")}}
        if action == "preview" or res["no_change"]:
            if res["no_change"]:
                res["notes"] = notes + ["nothing to change"]
                res["restart_servers"] = restart_needed(session, base)
                res["restart_required"] = bool(res["restart_servers"])
            return res
        # ---- apply ----
        state: Dict[str, Any] = {"at": time.strftime("%Y-%m-%d %H:%M:%S"), "url": base, "domain": domain.get("name"), "servers": {}, "ohs": None}
        if changes:
            values = {c["server"]: {c["keys"][k]: v for k, v in c["after"].items()} for c in changes}
            try:
                edit(session, base, values, who)
            except WlsSetupError as e:
                if e.needs_admin or "elf" not in str(e).lower():
                    raise
                # a build that refuses the request-header field: the same change without it (timing is what matters)
                values = {srv: {k: (" ".join(x for x in str(v).split() if x.lower() != "cs(x-request-id)") if k.lower() == "elffields" else v)
                                for k, v in b.items()} for srv, b in values.items()}
                edit(session, base, values, who)
                res["notes"].append("this WebLogic refused the field cs(X-Request-ID); the log is written without it "
                                    "(request times are read, the request id is not)")
            state["servers"] = {c["server"]: {c["keys"][k]: v for k, v in c["before"].items() if v is not None} for c in changes}
            after = read_domain(session, base)
            missing = [s["name"] for s in after["servers"] if s["name"] in values and not s["ok"]]
            res["tested"] = {"ok": not missing, "output": "WebLogic reports the extended format with time-taken on every changed server"
                             if not missing else f"WebLogic still reports the old format on: {', '.join(missing)}"}
            res["components"] = _summary(after)
        if ohs_change:
            o = _apache({"component": "apache", "action": "apply", "reload": bool(args.get("reload"))})
            res["ohs"] = {k: o.get(k) for k in ("success", "file", "status", "error", "hint", "tested", "reloaded", "reload_output", "detected")}
            res["files"] = o.get("files") or []
            res["reloaded"] = bool(o.get("reloaded"))
            if o.get("applied"):
                state["ohs"] = {"file": o.get("file"), "backup_path": o.get("backup_path"), "main": o.get("main"),
                                "backups": [f for f in (o.get("files") or []) if f.get("backup_path")], "modules": o.get("modules") or []}
                if not o.get("reloaded"):
                    res["notes"].append("Oracle HTTP Server reads its configuration at a restart: restart it (Fusion Middleware "
                                        "Control, or tick the reload box next time) to start writing request times")
            else:
                res["notes"].append(f"Oracle HTTP Server was NOT changed: {o.get('error') or 'no change was made'}")
        if not state["servers"] and not state["ohs"]:
            res.update(success=False, status="failed", error=(res.get("ohs") or {}).get("error") or "nothing was changed")
            return res
        path = os.path.join(state_dir(), f"{STATE_PREFIX}{time.strftime('%Y%m%d-%H%M%S')}.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=1)
        res["backup_path"] = path
        res["applied"] = True
        res["restart_servers"] = restart_needed(session, base)
        res["restart_required"] = bool(res["restart_servers"])
        if res["restart_servers"]:
            res["notes"].append("WebLogic says these servers must restart before the new log format is written: "
                                + ", ".join(res["restart_servers"]) + ". RADIS never restarts a server: do it in a maintenance "
                                "window (Administration Console -> Servers -> Control)")
        elif state["servers"]:
            res["notes"].append("WebLogic reports no server that must restart. If a server still writes the old format after a "
                                "few requests, restart that server: some WebLogic versions read the access-log format only at start")
        ohs_failed = ohs_change and not state["ohs"]
        res["status"] = ("applied_restart_required" if res["restart_servers"] else
                         "applied_not_reloaded" if (state["ohs"] and not res["reloaded"]) or ohs_failed else "applied")
        if ohs_failed:
            res["error"] = f"the WebLogic servers were changed, Oracle HTTP Server was not: {(res.get('ohs') or {}).get('error')}"
        return res
    except Exception as e:                                       # noqa: BLE001
        return _fail(e, action=action)


def _rollback(args: dict, session, base: str, who: str) -> Dict[str, Any]:
    path = str(args.get("backup_path") or "")
    if not (os.path.basename(path).startswith(STATE_PREFIX) and os.path.realpath(os.path.dirname(path)) == os.path.realpath(state_dir())
            and os.path.isfile(path)):
        return {"success": False, "component": "wls_domain", "error": f"the saved state of that change was not found on the agent ({path})"}
    with open(path, encoding="utf-8") as fh:
        state = json.load(fh)
    res: Dict[str, Any] = {"success": True, "component": "wls_domain", "action": "rollback", "file": path, "reloaded": False,
                           "tested": None, "restart_required": False, "notes": []}
    if state.get("servers"):
        edit(session, base, state["servers"], who)
        res["notes"].append(f"WebLogic: the earlier access-log settings were put back on {', '.join(sorted(state['servers']))}")
        res["restart_servers"] = restart_needed(session, base)
        res["restart_required"] = bool(res["restart_servers"])
    o = state.get("ohs")
    if o:
        r = _apache({"component": "apache", "action": "rollback", "file": o.get("file"), "backup_path": o.get("backup_path"),
                     "backups": o.get("backups") or [], "modules": o.get("modules") or [], "main": o.get("main"),
                     "reload": bool(args.get("reload"))})
        res["tested"], res["reloaded"], res["reload_output"] = r.get("tested"), bool(r.get("reloaded")), r.get("reload_output")
        if not r.get("success"):
            res.update(success=False, error=f"WebLogic was put back; Oracle HTTP Server was not: {r.get('error')}")
            return res
        res["notes"].append("Oracle HTTP Server: the saved files were put back")
    os.replace(path, path + ".rolledback")
    return res
