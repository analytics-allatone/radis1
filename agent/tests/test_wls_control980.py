"""v9.8.0 - start / stop / restart of WebLogic servers (collectors/apm_wls_control.py).

    cd agent && python -m pytest tests/test_wls_control980.py -q

The Administration Server is a stand-in (REST shapes after Oracle's reference); no real WebLogic was used.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import apm_weblogic as W             # noqa: E402
from collectors import apm_wls_control as C          # noqa: E402

BASE = "http://127.0.0.1:7001"
LIFE = "/domainRuntime/serverLifeCycleRuntimes"


class Resp:
    def __init__(self, status=200, body=None):
        self.status_code, self._b = status, body
        self.text = "" if body is None else json.dumps(body)

    def json(self):
        return self._b


class Admin:
    def __init__(self, role="admin", start_fails=None, stop_hangs=False):
        self.role, self.start_fails, self.stop_hangs = role, start_fails, stop_hangs
        self.state = {"AdminServer": "RUNNING", "WLS_FORMS": "RUNNING", "WLS_REPORTS": "SHUTDOWN"}
        self.next = {}                      # server -> states still to pass through
        self.posts, self.closed, self.tasks = [], False, {}

    def close(self):
        self.closed = True

    def _advance(self, n):
        if self.next.get(n):
            self.state[n] = self.next[n].pop(0)

    def get(self, url, params=None, headers=None, timeout=None):
        path = url.split("/management/weblogic/latest", 1)[1]
        if self.role == "none":
            return Resp(401)
        if path == "/domainConfig":
            return Resp(200, {"name": "allatone", "adminServerName": "AdminServer"})
        if path == "/domainConfig/servers":
            return Resp(200, {"items": [{"name": "AdminServer", "listenPort": 7001, "machine": None},
                                        {"name": "WLS_FORMS", "listenPort": 9001, "machine": ["machines", "AdminServerMachine"]},
                                        {"name": "WLS_REPORTS", "listenPort": 9002, "machine": ["machines", "AdminServerMachine"]}]})
        if path == LIFE:
            return Resp(200, {"items": [{"name": n, "state": s} for n, s in self.state.items()]})
        if path == "/domainRuntime/serverRuntimes":
            return Resp(200, {"items": [{"name": n, "state": s, "restartRequired": n == "WLS_FORMS",
                                         "healthState": {"state": "ok", "subsystemName": None, "symptoms": []}}
                                        for n, s in self.state.items() if s == "RUNNING"]})
        if path.startswith(LIFE + "/") and path.endswith("/tasks"):
            return Resp(200, {"items": self.tasks.get(path.split("/")[3], [])})
        if path.startswith(LIFE + "/"):
            n = path.split("/")[3]
            self._advance(n)
            return Resp(200, {"name": n, "state": self.state[n]})
        return Resp(404)

    def post(self, url, params=None, headers=None, data=None, timeout=None):
        path = url.split("/management/weblogic/latest", 1)[1]
        assert headers.get("X-Requested-By") and headers.get("Prefer") == "respond-async"
        if self.role == "monitor":
            return Resp(403)
        _, _, _, n, op = path.split("/")
        self.posts.append((n, op))
        if op in ("shutdown", "forceShutdown"):
            self.next[n] = ["SUSPENDING"] * 50 if (self.stop_hangs and op == "shutdown") else ["SUSPENDING", "SHUTTING_DOWN", "SHUTDOWN"]
        elif op == "start":
            if self.start_fails:
                self.next[n] = ["STARTING", "FAILED_NOT_RESTARTABLE"]
                self.tasks[n] = [{"operation": "start", "progress": "failed", "startTimeAsLong": 5,
                                  "taskError": self.start_fails}]
            else:
                self.next[n] = ["STARTING", "ADMIN", "RESUMING", "RUNNING"]
        return Resp(202, {"progress": "processing"})


def factory(admin):
    def f(params, user, password):
        admin.auth = (user or params["user_name"], password if user else params["password"])
        return admin, BASE, admin.auth[0]
    return f


def run(monkeypatch, admin, **args):
    monkeypatch.setattr(W, "monitor_params", lambda svc: {"user_name": "monitor", "password": "x", "host": "127.0.0.1", "port": 7001})
    monkeypatch.setattr(C, "failure_lines", getattr(admin, "lines", lambda *a, **k: []))
    return C.wls_control(args, session_factory=factory(admin), background=False, sleep=lambda s: None, poll=0,
                         stop_timeout=0.2, start_timeout=0.2) if args.get("action", "status") != "status" else \
        C.wls_control(args, session_factory=factory(admin))


def test_status_lists_every_server(monkeypatch):
    r = run(monkeypatch, Admin(), action="status")
    assert r["success"] and r["domain"] == "allatone" and r["admin_server"] == "AdminServer"
    by = {s["name"]: s for s in r["servers"]}
    assert by["WLS_FORMS"]["state"] == "RUNNING" and by["WLS_FORMS"]["health"] == "ok" and by["WLS_FORMS"]["restart_required"]
    assert by["WLS_REPORTS"]["state"] == "SHUTDOWN" and by["WLS_REPORTS"]["machine"] == "AdminServerMachine"
    assert by["AdminServer"]["admin"] and by["AdminServer"]["machine"] is None


def test_restart_stops_then_starts(monkeypatch):
    a = Admin()
    r = run(monkeypatch, a, action="restart", server="WLS_FORMS", by="kiran")
    j = r["job"]
    assert r["success"] and j["state"] == "done" and j["by"] == "kiran"
    assert a.posts == [("WLS_FORMS", "shutdown"), ("WLS_FORMS", "start")]
    text = " | ".join(s["text"] for s in j["steps"])
    assert "WLS_FORMS: SHUTDOWN" in text and text.rstrip().endswith("WLS_FORMS: RUNNING")
    assert a.closed                                    # the session (and a one-time password) is dropped


def test_start_and_stop_and_force(monkeypatch):
    a = Admin()
    assert run(monkeypatch, a, action="start", server="WLS_REPORTS")["job"]["state"] == "done"
    assert run(monkeypatch, a, action="stop", server="WLS_REPORTS")["job"]["state"] == "done"
    assert run(monkeypatch, a, action="force_stop", server="WLS_FORMS")["job"]["state"] == "done"
    assert a.posts == [("WLS_REPORTS", "start"), ("WLS_REPORTS", "shutdown"), ("WLS_FORMS", "forceShutdown")]


def test_nothing_is_sent_when_the_server_is_already_there(monkeypatch):
    a = Admin()
    j = run(monkeypatch, a, action="start", server="WLS_FORMS")["job"]
    assert j["state"] == "done" and a.posts == [] and "already RUNNING" in j["steps"][0]["text"]
    j = run(monkeypatch, a, action="stop", server="WLS_REPORTS")["job"]
    assert j["state"] == "done" and a.posts == []


def test_failed_start_brings_the_task_error_and_the_log_lines(monkeypatch):
    a = Admin(start_fails="java.io.IOException: Server failed to start up. See server output log for more details.")
    a.lines = lambda server, since, homes=None, limit=40: [
        {"file": "/d/servers/WLS_REPORTS/logs/WLS_REPORTS.out",
         "line": "<Critical> <Security> <BEA-090402> <Authentication denied: Boot identity not valid>"}]
    j = run(monkeypatch, a, action="start", server="WLS_REPORTS")["job"]
    assert j["state"] == "failed" and "FAILED_NOT_RESTARTABLE" in j["error"]
    assert "Server failed to start up" in j["task_error"] and "BEA-090402" in j["lines"][0]["line"]


def test_graceful_stop_that_waits_for_sessions_says_so(monkeypatch):
    j = run(monkeypatch, Admin(stop_hangs=True), action="stop", server="WLS_FORMS")["job"]
    assert j["state"] == "failed" and "Force stop" in j["error"] and "SUSPENDING" in j["error"]


def test_monitor_user_is_asked_for_an_administrator_and_the_typed_one_is_used(monkeypatch):
    j = run(monkeypatch, Admin(role="monitor"), action="stop", server="WLS_FORMS")["job"]
    assert j["state"] == "failed" and j["needs_admin"] and "403" in j["error"]
    a = Admin()
    j = run(monkeypatch, a, action="stop", server="WLS_FORMS", admin_user="weblogic", admin_password="one-time")["job"]
    assert j["state"] == "done" and a.auth == ("weblogic", "one-time")
    assert "one-time" not in json.dumps(C.jobs())      # never in what the agent reports


def test_the_administration_server_is_refused(monkeypatch):
    a = Admin()
    for act in ("stop", "restart", "start", "force_stop"):
        r = run(monkeypatch, a, action=act, server="AdminServer")
        assert not r["success"] and r["refused"] == "admin_server" and "Administration Server" in r["error"]
    assert a.posts == []


def test_unknown_server_and_second_action_on_a_busy_server(monkeypatch):
    a = Admin()
    r = run(monkeypatch, a, action="stop", server="WLS_X")
    assert not r["success"] and "WLS_FORMS" in r["hint"]
    busy = C.new_job("WLS_FORMS", "restart", None)
    try:
        r = run(monkeypatch, a, action="stop", server="WLS_FORMS")
        assert not r["success"] and r["refused"] == "busy" and a.posts == []
    finally:
        busy["state"] = "done"


def test_wrong_password_and_no_sign_in(monkeypatch):
    r = run(monkeypatch, Admin(role="none"), action="status")
    assert not r["success"] and "401" in r["error"]
    monkeypatch.setattr(W, "monitor_params", lambda svc: None)
    r = C.wls_control({"action": "status"})
    assert not r["success"] and "Connect WebLogic" in r["hint"]


def test_failure_lines_reads_only_files_written_by_the_action(tmp_path):
    logs = tmp_path / "servers" / "WLS_FORMS" / "logs"
    logs.mkdir(parents=True)
    out = logs / "WLS_FORMS.out"
    out.write_text("<Info> <Server> starting\n<Critical> <WebLogicServer> <BEA-000386> <Server subsystem failed. Reason: x>\n"
                   "Caused by: java.net.BindException: Address already in use\nplain line\n")
    old = logs / "WLS_FORMS.log"
    old.write_text("<Error> <old> <BEA-000001>\n")
    os.utime(old, (time.time() - 9000, time.time() - 9000))
    got = C.failure_lines("WLS_FORMS", time.time() - 60, [str(tmp_path)])
    text = "\n".join(g["line"] for g in got)
    assert "BEA-000386" in text and "BindException" in text and "plain line" not in text and "BEA-000001" not in text


def test_runtime_strings_are_ascii():
    src = open(C.__file__, encoding="utf-8").read()
    assert all(ord(ch) < 128 for ch in src)


# ── v9.11.0: Oracle HTTP Server (system components) and the thread dump ───────
COMP = "/domainRuntime/systemComponentLifeCycleRuntimes"
DUMP = ('"[STUCK] ExecuteThread: \'12\' for queue: \'weblogic.kernel.Default (self-tuning)\'" #45 daemon prio=1 tid=0x1 nid=0x2 runnable\n'
        '   java.lang.Thread.State: RUNNABLE\n\tat java.net.SocketInputStream.socketRead0(Native Method)\n'
        '\tat oracle.jdbc.driver.T4CPreparedStatement.executeQuery(T4CPreparedStatement.java:1)\n\tat com.aryan.orders.OrderDao.find(OrderDao.java:88)\n')


class Admin2(Admin):
    def __init__(self, **kw):
        super().__init__(**kw)
        self.comp = {"ohs1": "RUNNING"}

    def get(self, url, params=None, headers=None, timeout=None):
        path = url.split("/management/weblogic/latest", 1)[1]
        if self.role == "none":
            return Resp(401)
        if path == "/domainConfig/systemComponents":
            return Resp(200, {"items": [{"name": "ohs1", "componentType": "OHS", "machine": ["machines", "AdminServerMachine"]}]})
        if path == COMP:
            return Resp(200, {"items": [{"name": n, "state": s} for n, s in self.comp.items()]})
        if path.startswith(COMP + "/") and path.endswith("/tasks"):
            return Resp(200, {"items": []})
        if path.startswith(COMP + "/"):
            n = path.split("/")[3]
            if self.next.get(n):
                self.comp[n] = self.next[n].pop(0)
            return Resp(200, {"name": n, "state": self.comp[n]})
        if path == "/domainRuntime/serverRuntimes/WLS_FORMS/JVMRuntime":
            assert "threadStackDump" in (params or {}).get("fields", "")
            return Resp(200, {"threadStackDump": DUMP, "heapFreePercent": 23, "javaVersion": "1.8.0_391", "uptime": 86400000})
        if path.startswith("/domainRuntime/serverRuntimes/") and path.endswith("/JVMRuntime"):
            return Resp(404)
        return super().get(url, params, headers, timeout)

    def post(self, url, params=None, headers=None, data=None, timeout=None):
        path = url.split("/management/weblogic/latest", 1)[1]
        if path.startswith(COMP + "/"):
            if self.role == "monitor":
                return Resp(403)
            _, _, _, n, op = path.split("/")
            self.posts.append((n, op))
            self.next[n] = ["SHUTDOWN"] if op == "shutdown" else ["STARTING", "RUNNING"]
            return Resp(202, {})
        return super().post(url, params, headers, data, timeout)


def test_oracle_http_server_is_listed_and_restarted(monkeypatch):
    a = Admin2()
    r = run(monkeypatch, a, action="status")
    assert r["components"] == [{"name": "ohs1", "type": "OHS", "machine": "AdminServerMachine", "state": "RUNNING", "kind": "component", "source": "rest"}]
    j = run(monkeypatch, a, action="restart", server="ohs1", kind="component", by="kiran")["job"]
    assert j["state"] == "done" and j["kind"] == "component" and a.posts == [("ohs1", "shutdown"), ("ohs1", "start")]
    assert " | ".join(s["text"] for s in j["steps"]).endswith("ohs1: RUNNING")
    assert run(monkeypatch, a, action="stop", server="ohs1", kind="component")["job"]["state"] == "done" and a.comp["ohs1"] == "SHUTDOWN"
    j = run(monkeypatch, a, action="force_stop", server="ohs1", kind="component")["job"]       # a component has no force stop: a plain stop
    assert j["action"] == "stop" and j["state"] == "done"
    r = run(monkeypatch, a, action="stop", server="nope", kind="component")
    assert not r["success"] and "ohs1" in r["hint"]
    j = run(monkeypatch, Admin2(role="monitor"), action="stop", server="ohs1", kind="component")["job"]
    assert j["state"] == "failed" and j["needs_admin"]
    assert run(monkeypatch, Admin(), action="status")["components"] == []                    # a domain without system components


def test_thread_dump_comes_back_whole(monkeypatch):
    a = Admin2()
    r = run(monkeypatch, a, action="thread_dump", server="WLS_FORMS")
    assert r["success"] and r["server"] == "WLS_FORMS" and "[STUCK] ExecuteThread" in r["dump"] and r["heap_free_pct"] == 23
    assert r["truncated"] is False and a.closed and a.posts == []
    r = run(monkeypatch, Admin2(), action="thread_dump", server="WLS_REPORTS")               # not running: no runtime to ask
    assert not r["success"] and r["error"]
