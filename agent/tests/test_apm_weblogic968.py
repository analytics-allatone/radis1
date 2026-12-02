"""v9.6.8 - APM setup of a whole WebLogic domain with the WebLogic sign-in (collectors/apm_weblogic.py), and
Oracle HTTP Server: variables in its configuration, the log behind odl_rotatelogs, the master copy.

    cd agent && python -m pytest tests/test_apm_weblogic968.py -q

The Administration Server is a stand-in that keeps the access-log settings of each server, an edit lock and
pending changes - the REST shapes follow Oracle's documentation; no real WebLogic was used.
"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import apm_configure as C            # noqa: E402
from collectors import apm_configure_web as WEB      # noqa: E402
from collectors import apm_weblogic as W             # noqa: E402
from collectors import apm_web as AW                 # noqa: E402

BASE = "http://127.0.0.1:7001"


class Resp:
    def __init__(self, status=200, body=None):
        self.status_code, self._b = status, body
        self.text = "" if body is None else json.dumps(body)

    def json(self):
        return self._b


class Admin:
    """A WebLogic Administration Server as the REST API shows it."""

    def __init__(self, role="admin", refuse_header=False, dynamic=True):
        self.role, self.refuse_header, self.dynamic = role, refuse_header, dynamic
        self.logs = {n: {"logFileFormat": "common", "ELFFields": "date time cs-method cs-uri sc-status", "loggingEnabled": True,
                         "fileName": f"logs/access.log"} for n in ("AdminServer", "WLS_FORMS", "WLS_REPORTS")}
        self.pending, self.locked, self.owner, self.has_changes = {}, False, None, False
        self.restart, self.calls, self.auth = [], [], None

    def get(self, url, params=None, headers=None, timeout=None):
        path = url.split("/management/weblogic/latest", 1)[1]
        self.calls.append(("GET", path))
        if self.role == "none":
            return Resp(401)
        if path == "/domainConfig":
            return Resp(200, {"name": "forms_domain", "adminServerName": "AdminServer"})
        if path == "/domainConfig/servers":
            return Resp(200, {"items": [{"name": n, "listenPort": p} for n, p in (("AdminServer", 7001), ("WLS_FORMS", 9001), ("WLS_REPORTS", 9002))]})
        if path.startswith("/domainConfig/servers/") and path.endswith("/webServer/webServerLog"):
            return Resp(200, dict(self.logs[path.split("/")[3]]))
        if path == "/domainRuntime/serverLifeCycleRuntimes":
            return Resp(200, {"items": [{"name": n, "state": "RUNNING"} for n in self.logs]})
        if path == "/domainRuntime/serverRuntimes":
            return Resp(200, {"items": [{"name": n, "restartRequired": n in self.restart} for n in self.logs]})
        if path == "/domainConfig/systemComponents":
            return Resp(200, {"items": [{"name": "ohs1", "componentType": "OHS"}]})
        if path == "/domainRuntime/systemComponentLifeCycleRuntimes":
            return Resp(200, {"items": [{"name": "ohs1", "state": "RUNNING"}]})
        if path == "/edit/changeManager":
            return Resp(200, {"locked": self.locked, "lockOwner": self.owner, "hasChanges": self.has_changes})
        return Resp(404)

    def post(self, url, params=None, headers=None, data=None, timeout=None):
        path = url.split("/management/weblogic/latest", 1)[1]
        body = json.loads(data or "{}")
        self.calls.append(("POST", path))
        assert headers.get("X-Requested-By"), "WebLogic refuses a POST without X-Requested-By"
        if self.role == "none":
            return Resp(401)
        if self.role == "monitor":
            return Resp(403)
        if path == "/edit/changeManager/startEdit":
            self.locked, self.owner = True, self.auth[0]
            return Resp(200, {})
        if path == "/edit/changeManager/cancelEdit":
            self.pending, self.locked, self.owner = {}, False, None
            return Resp(200, {})
        if path == "/edit/changeManager/activate":
            for n, b in self.pending.items():
                self.logs[n].update(b)
                if not self.dynamic and n != "AdminServer":
                    self.restart.append(n)
            self.pending, self.locked, self.owner = {}, False, None
            return Resp(200, {})
        if path.startswith("/edit/servers/") and path.endswith("/webServer/webServerLog"):
            if self.refuse_header and "cs(" in str(body.get("ELFFields")):
                return Resp(400, {"messages": [{"message": "Invalid ELFFields value: unknown field cs(X-Request-ID)"}]})
            self.pending[path.split("/")[3]] = body
            return Resp(201, {})
        return Resp(404)


@pytest.fixture
def setup(monkeypatch, tmp_path):
    monkeypatch.setenv("GLX_AGENT_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(W, "monitor_params", lambda name: {"host": BASE, "user_name": "guardlynx_mon", "password": "mon-pw"})
    monkeypatch.setattr(W, "_ohs_here", lambda: False)

    def make(admin):
        def factory(params, user, password):
            admin.auth = (user or params["user_name"], password if user else params["password"])
            return admin, BASE, admin.auth[0]
        return lambda args: W.wls_domain(args, session_factory=factory)
    return make


def test_preview_lists_every_server_and_writes_nothing(setup):
    a = Admin()
    r = setup(a)({"action": "preview"})
    assert r["success"] and not r["applied"] and not r["no_change"] and r["domain"] == "forms_domain"
    assert [c["name"] for c in r["components"]] == ["AdminServer", "WLS_FORMS", "WLS_REPORTS", "ohs1"]
    assert "+logFileFormat: extended" in r["diff"] and "-logFileFormat: common" in r["diff"] and r["diff"].count("--- WebLogic server") == 3
    assert any("3 WebLogic server(s)" in n for n in r["notes"])
    assert any("ohs1 belongs to this domain but does not run on this machine" in n for n in r["notes"])
    assert not [c for c in a.calls if c[0] == "POST"]


def test_apply_changes_all_servers_in_one_edit_session_and_can_be_put_back(setup):
    a = Admin()
    run = setup(a)
    r = run({"action": "apply"})
    assert r["success"] and r["applied"] and r["status"] == "applied" and r["tested"]["ok"]
    posts = [p for m, p in a.calls if m == "POST"]
    assert posts[0] == "/edit/changeManager/startEdit" and posts[-1] == "/edit/changeManager/activate" and len(posts) == 5
    for n in ("AdminServer", "WLS_FORMS", "WLS_REPORTS"):
        assert a.logs[n]["logFileFormat"] == "extended" and "time-taken" in a.logs[n]["ELFFields"] and "cs(X-Request-ID)" in a.logs[n]["ELFFields"]
    assert not a.locked and r["restart_servers"] == [] and all(c["ok"] for c in r["components"] if c["kind"] == "server")
    assert os.path.isfile(r["backup_path"]) and "mon-pw" not in open(r["backup_path"]).read()
    again = run({"action": "apply"})
    assert again["no_change"] and not again["applied"]
    back = run({"action": "rollback", "backup_path": r["backup_path"]})
    assert back["success"] and a.logs["WLS_FORMS"] == {"logFileFormat": "common", "ELFFields": "date time cs-method cs-uri sc-status",
                                                       "loggingEnabled": True, "fileName": "logs/access.log"}
    assert not os.path.exists(r["backup_path"])
    assert run({"action": "rollback", "backup_path": "/etc/passwd"})["success"] is False


def test_a_monitor_user_cannot_change_and_an_administrator_is_asked_for_once(setup):
    a = Admin(role="monitor")
    run = setup(a)
    assert run({"action": "preview"})["success"]                       # reading works with the monitoring user
    r = run({"action": "apply"})
    assert r["success"] is False and r["needs_admin"] is True and "Administrators" in r["hint"]
    assert a.logs["WLS_FORMS"]["logFileFormat"] == "common"
    a.role = "admin"
    r = run({"action": "apply", "admin_user": "weblogic", "admin_password": "Adm1n-pw"})
    assert r["success"] and a.auth == ("weblogic", "Adm1n-pw") and r["user"] == "weblogic"
    assert "Adm1n-pw" not in json.dumps(r) and "Adm1n-pw" not in open(r["backup_path"]).read()


def test_other_peoples_pending_changes_are_never_activated(setup):
    a = Admin()
    a.has_changes, a.locked, a.owner = True, True, "weblogic"
    r = setup(a)({"action": "apply"})
    assert r["success"] is False and "locked by weblogic" in r["error"]
    a.locked, a.owner = False, None
    r = setup(a)({"action": "apply"})
    assert r["success"] is False and "wait for activation" in r["error"] and "Change Center" in r["hint"]
    assert not [p for m, p in a.calls if m == "POST"] and a.logs["AdminServer"]["logFileFormat"] == "common"


def test_a_failed_change_cancels_the_session_and_the_header_field_is_optional(setup):
    a = Admin(refuse_header=True)
    r = setup(a)({"action": "apply"})
    assert r["success"] and a.logs["WLS_REPORTS"]["ELFFields"] == W.ELF_FIELDS_PLAIN
    assert any("refused the field cs(X-Request-ID)" in n for n in r["notes"])
    assert [p for m, p in a.calls if m == "POST"].count("/edit/changeManager/cancelEdit") == 1 and not a.locked


def test_servers_that_need_a_restart_are_named_not_restarted(setup):
    a = Admin(dynamic=False)
    r = setup(a)({"action": "apply"})
    assert r["status"] == "applied_restart_required" and r["restart_servers"] == ["WLS_FORMS", "WLS_REPORTS"]
    assert any("never restarts a server" in n for n in r["notes"])
    assert not [p for m, p in a.calls if "shutdown" in p or "start" in p.rsplit("/", 1)[-1].lower() and "startEdit" not in p]


def test_no_sign_in_and_wrong_password(setup, monkeypatch):
    r = setup(Admin(role="none"))({"action": "preview"})
    assert r["success"] is False and "HTTP 401" in r["error"]
    monkeypatch.setattr(W, "monitor_params", lambda name: None)
    r = W.wls_domain({"action": "preview", "service_name": "weblogic"})
    assert r["success"] is False and "Connect WebLogic" in r["hint"]


# ---- Oracle HTTP Server ------------------------------------------------------------------------------------
OHS_CONF = '''ServerRoot "${ORACLE_HOME}/ohs"
LoadModule headers_module "${PRODUCT_HOME}/modules/mod_headers.so"
LoadModule unique_id_module "${PRODUCT_HOME}/modules/mod_unique_id.so"
LogFormat "%h %l %u %t %E \\"%r\\" %>s %b" common
CustomLog "||${PRODUCT_HOME}/bin/odl_rotatelogs ${ORACLE_INSTANCE}/servers/${COMPONENT_NAME}/logs/access_log 43200" common
IncludeOptional "${ORACLE_INSTANCE}/config/fmwconfig/components/${COMPONENT_TYPE}/instances/${COMPONENT_NAME}/ssl.conf"
'''
SSL_CONF = '''<VirtualHost *:4443>
  CustomLog "||${PRODUCT_HOME}/bin/odl_rotatelogs ${ORACLE_INSTANCE}/servers/${COMPONENT_NAME}/logs/ssl_access_log 43200" common
</VirtualHost>
'''


@pytest.fixture
def ohs(tmp_path, monkeypatch):
    dom = tmp_path / "domain"
    run = dom / "config/fmwconfig/components/OHS/instances/ohs1"
    master = dom / "config/fmwconfig/components/OHS/ohs1"
    logs = dom / "servers/ohs1/logs"
    for d in (run, master, logs):
        d.mkdir(parents=True)
    for d in (run, master):
        (d / "httpd.conf").write_text(OHS_CONF)
        (d / "ssl.conf").write_text(SSL_CONF)
    (logs / "access_log").write_text("")
    env = {"ORACLE_INSTANCE": str(dom), "COMPONENT_NAME": "ohs1", "COMPONENT_TYPE": "OHS", "PRODUCT_HOME": "/u01/ohs", "ORACLE_HOME": "/u01"}
    ctx = {"exe": "/u01/ohs/bin/httpd", "ctl": None, "base": [], "env": env, "main": str(run / "httpd.conf"), "root": "/u01/ohs",
           "version": "2.4.58", "running": True, "candidates": [], "tried": [], "debian": False}
    monkeypatch.setattr(WEB, "apache_locate", lambda explicit=None: dict(ctx))
    return {"dom": dom, "run": run, "master": master, "logs": logs, "env": env}


def test_ohs_includes_with_variables_are_followed_and_both_copies_get_the_change(ohs):
    plan = WEB.plan_apache_set({}, C.apache_switch, C.APACHE_LOG_FORMAT, C.APACHE_RID)
    changed = sorted(os.path.relpath(p, ohs["dom"] / "config/fmwconfig/components/OHS") for p in plan["files"])
    assert changed == ["instances/ohs1/httpd.conf", "instances/ohs1/ssl.conf", "ohs1/httpd.conf", "ohs1/ssl.conf"]
    new_run = plan["files"][WEB.real(str(ohs["run"] / "httpd.conf"))][1]
    assert "%D %{X-Request-ID}i\" guardlynx" in new_run and 'access_log 43200" guardlynx' in new_run
    assert plan["files"][WEB.real(str(ohs["master"] / "httpd.conf"))][1] == new_run
    assert 'ssl_access_log 43200" guardlynx' in plan["files"][WEB.real(str(ohs["master"] / "ssl.conf"))][1]
    assert any("master copy" in n for n in plan["notes"]) and plan["ctx"]["ohs"] is True


def test_a_master_copy_that_differs_gets_the_same_edits_not_the_running_text(ohs):
    (ohs["master"] / "httpd.conf").write_text(OHS_CONF + "# a comment only the master has\n")
    plan = WEB.plan_apache_set({}, C.apache_switch, C.APACHE_LOG_FORMAT, C.APACHE_RID)
    m = plan["files"][WEB.real(str(ohs["master"] / "httpd.conf"))][1]
    assert "# a comment only the master has" in m and "guardlynx" in m and m.count("LogFormat") == 2


def test_the_log_behind_odl_rotatelogs_is_found_and_read_with_its_format(ohs, monkeypatch):
    monkeypatch.setattr(AW, "_apache_conf_texts", lambda: [])
    monkeypatch.setattr(AW, "apache_info", lambda exe: {"engine": "apache"})
    found = AW.discover_logs([{"engine": "apache", "exe_path": "/u01/ohs/bin/httpd"}])
    paths = [p for _, p, _, _ in found]
    assert str(ohs["logs"] / "access_log") in paths and str(ohs["logs"] / "ssl_access_log") in paths
    # rotatelogs (not odl_): the newest file with the period's suffix is the one being written
    (ohs["logs"] / "x_log.1700000000").write_text("")
    (ohs["logs"] / "x_log.1700043200").write_text("")
    os.utime(ohs["logs"] / "x_log.1700000000", (1, 1))
    assert WEB.rotated_current(str(ohs["logs"] / "x_log")).endswith("x_log.1700043200")
    assert WEB.piped_log_file('"|/usr/bin/logger -t httpd"') is None
    assert C.apache_switch('CustomLog "|/usr/bin/logger -t httpd" common\n')[1] == 0


def test_domain_setup_includes_the_ohs_on_this_machine(setup, ohs, monkeypatch):
    a = Admin()
    monkeypatch.setattr(W, "_ohs_here", lambda: True)
    seen = []

    def apache(args):
        seen.append(args)
        if args["action"] == "preview":
            return {"success": True, "no_change": False, "diff": "--- httpd.conf\n+++ httpd.conf (new)\n+LogFormat guardlynx\n",
                    "notes": ["2 CustomLog directive(s) switched to guardlynx"], "files": [{"file": "httpd.conf", "backup_path": None}]}
        if args["action"] == "apply":
            return {"success": True, "applied": True, "status": "applied", "file": "httpd.conf", "main": "httpd.conf",
                    "backup_path": "httpd.conf.bak", "files": [{"file": "httpd.conf", "backup_path": "httpd.conf.bak"}],
                    "tested": {"ok": True, "output": "Syntax OK"}, "reloaded": bool(args.get("reload")), "modules": []}
        return {"success": True, "tested": {"ok": True, "output": "Syntax OK"}, "reloaded": False}
    monkeypatch.setattr(W, "_apache", apache)
    run = setup(a)
    monkeypatch.setattr(W, "_ohs_here", lambda: True)
    r = run({"action": "apply", "reload": True})
    assert r["success"] and r["reloaded"] and r["status"] == "applied" and "+LogFormat guardlynx" in r["diff"]
    assert r["ohs"]["tested"]["ok"] and r["files"] == [{"file": "httpd.conf", "backup_path": "httpd.conf.bak"}]
    back = run({"action": "rollback", "backup_path": r["backup_path"]})
    assert back["success"] and seen[-1]["action"] == "rollback" and seen[-1]["backup_path"] == "httpd.conf.bak"
    assert a.logs["AdminServer"]["logFileFormat"] == "common"


def test_over_real_http_with_basic_auth(monkeypatch, tmp_path):
    """The same stand-in behind a real HTTP server: the agent's own session (requests, basic auth, the
    X-Requested-By header, JSON bodies) is what talks to it."""
    import base64
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from urllib.parse import urlsplit
    admin = Admin()
    users = {"guardlynx_mon": ("mon-pw", "monitor"), "weblogic": ("Adm1n-pw", "admin")}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _do(self, method):
            try:
                u, _, p = base64.b64decode((self.headers.get("Authorization") or "Basic Og==").split()[1]).decode().partition(":")
            except Exception:
                u, p = "", ""
            admin.role = users[u][1] if u in users and users[u][0] == p else "none"
            admin.auth = (u, p)
            url = "http://x" + urlsplit(self.path).path
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode() if method == "POST" else None
            r = admin.get(url) if method == "GET" else admin.post(url, headers=dict(self.headers), data=body)
            out = r.text.encode()
            self.send_response(r.status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def do_GET(self):
            self._do("GET")

        def do_POST(self):
            self._do("POST")
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("GLX_AGENT_STATE_DIR", str(tmp_path / "state"))
        monkeypatch.setattr(W, "_ohs_here", lambda: False)
        monkeypatch.setattr(W, "monitor_params", lambda name: {"host": f"http://127.0.0.1:{srv.server_port}", "user_name": "guardlynx_mon", "password": "mon-pw"})
        r = C.apm_configure({"component": "wls_domain", "action": "preview"})
        assert r["success"] and len(r["components"]) == 4 and r["user"] == "guardlynx_mon", r
        r = C.apm_configure({"component": "wls_domain", "action": "apply"})
        assert r["success"] is False and r["needs_admin"] is True
        r = C.apm_configure({"component": "wls_domain", "action": "apply", "admin_user": "weblogic", "admin_password": "wrong"})
        assert r["success"] is False and "HTTP 401" in r["error"]
        r = C.apm_configure({"component": "wls_domain", "action": "apply", "admin_user": "weblogic", "admin_password": "Adm1n-pw"})
        assert r["success"] and r["applied"] and admin.logs["WLS_FORMS"]["logFileFormat"] == "extended", r
        r2 = C.apm_configure({"component": "wls_domain", "action": "rollback", "backup_path": r["backup_path"],
                              "admin_user": "weblogic", "admin_password": "Adm1n-pw"})
        assert r2["success"] and admin.logs["WLS_FORMS"]["logFileFormat"] == "common", r2
    finally:
        srv.shutdown()


def test_step_by_step_only_the_ticked_servers_then_the_rest(setup):
    """v9.6.9: one server now, the others later; each step has its own state file and rollback."""
    a = Admin()
    run = setup(a)
    r1 = run({"action": "apply", "servers": ["AdminServer"], "ohs": False})
    assert r1["success"] and r1["left"] == ["WLS_FORMS", "WLS_REPORTS"] and r1["diff"].count("--- WebLogic server") == 1
    assert a.logs["AdminServer"]["logFileFormat"] == "extended" and a.logs["WLS_FORMS"]["logFileFormat"] == "common"
    assert any("left as it is in this step" in n for n in r1["notes"])
    r2 = run({"action": "apply", "servers": ["WLS_FORMS", "WLS_REPORTS"]})
    assert r2["success"] and r2["left"] == [] and a.logs["WLS_REPORTS"]["logFileFormat"] == "extended"
    back = run({"action": "rollback", "backup_path": r2["backup_path"]})                    # only the second step is undone
    assert back["success"] and a.logs["WLS_FORMS"]["logFileFormat"] == "common" and a.logs["AdminServer"]["logFileFormat"] == "extended"
    assert run({"action": "apply", "servers": ["NoSuchServer"]})["success"] is False
    none = run({"action": "apply", "servers": [], "ohs": False})
    assert none["no_change"] and not none["applied"] and a.logs["WLS_FORMS"]["logFileFormat"] == "common"


def test_existing_extended_fields_are_kept_and_only_the_missing_ones_added_v974(setup):
    """An Oracle Fusion Middleware domain logs ctx-ecid / ctx-rid: the setup must not drop them."""
    fmw = "date time cs-method ctx-ecid ctx-rid cs-uri sc-status bytes"
    assert W.merged_fields("extended", fmw) == fmw + " time-taken c-ip cs(X-Request-ID)"
    assert W.merged_fields("common", fmw) == W.ELF_FIELDS and W.merged_fields("extended", "") == W.ELF_FIELDS
    assert W.merged_fields("extended", "DATE TIME Time-Taken bytes c-ip cs-method cs-uri sc-status cs(X-Request-ID)").count("ime-") == 1
    a = Admin()
    for n in a.logs:
        a.logs[n].update(logFileFormat="extended", ELFFields=fmw)
    r = setup(a)({"action": "apply"})
    assert r["success"] and a.logs["WLS_FORMS"]["ELFFields"] == fmw + " time-taken c-ip cs(X-Request-ID)"
    assert "-ELFFields: " + fmw in r["diff"] and "+ELFFields: " + fmw + " time-taken" in r["diff"]
    b = Admin(refuse_header=True)                                      # a build that refuses the header field: the rest is still kept
    for n in b.logs:
        b.logs[n].update(logFileFormat="extended", ELFFields=fmw)
    r = setup(b)({"action": "apply"})
    assert r["success"] and b.logs["WLS_FORMS"]["ELFFields"] == fmw + " time-taken c-ip"
