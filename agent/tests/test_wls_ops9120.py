"""v9.12.0 - Oracle HTTP Server found in the domain's config.xml and controlled by the domain's scripts, the
records of a server log per thread, and what each execute thread works on.

    cd agent && python -m pytest tests/test_wls_ops9120.py -q

WebLogic, Node Manager and the scripts are stand-ins; no real Oracle HTTP Server was used.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import apm_weblogic as W             # noqa: E402
from collectors import apm_wls_control as C          # noqa: E402
from tests.test_wls_control980 import Admin, Admin2, Resp, factory   # noqa: E402

CONFIG = """<domain><name>allatone</name>
  <server><name>AdminServer</name></server>
  <system-component>
    <name>ohs1</name>
    <component-type>OHS</component-type>
    <machine>AdminServerMachine</machine>
  </system-component>
</domain>"""
RUN = ["httpd.exe c:/oracle/middleware/oracle_home/ohs/bin/httpd.exe -d c:/domains/allatone/config/fmwconfig/components/ohs/instances/ohs1 -f httpd.conf"]


def domain(tmp_path, scripts=True):
    h = tmp_path / "allatone"
    (h / "config").mkdir(parents=True)
    (h / "servers" / "WLS_FORMS" / "logs").mkdir(parents=True)
    (h / "config" / "config.xml").write_text(CONFIG)
    (h / "bin").mkdir()
    if scripts:
        for n in ("startComponent", "stopComponent"):
            (h / "bin" / (n + (".cmd" if os.name == "nt" else ".sh"))).write_text("rem")
    return str(h)


def test_ohs_is_read_from_config_xml_with_the_state_of_its_processes(tmp_path):
    h = domain(tmp_path)
    assert C.local_components([h], RUN) == [{"name": "ohs1", "type": "OHS", "machine": "AdminServerMachine", "state": "RUNNING",
                                             "kind": "component", "source": "local", "home": h}]
    assert C.local_components([h], ["java weblogic.Server"])[0]["state"] == "SHUTDOWN"
    assert C.local_state("ohs1", ["httpd.worker -d /u01/domains/x/config/fmwconfig/components/ohs/instances/ohs10 "]) == "SHUTDOWN"
    inst = tmp_path / "allatone" / "config" / "fmwconfig" / "components" / "OHS" / "instances" / "ohs2"
    inst.mkdir(parents=True)
    (inst / "httpd.conf").write_text("Listen 7777")
    assert [c["name"] for c in C.local_components([h], [])] == ["ohs1", "ohs2"]             # an instance folder counts too


def test_the_note_says_where_the_list_came_from_or_why_it_is_empty(tmp_path):
    h = domain(tmp_path)
    comps, note = C.components_with_note(Admin(), "http://127.0.0.1:7001", [h], RUN)        # WebLogic lists none: config.xml
    assert [c["name"] for c in comps] == ["ohs1"] and comps[0]["source"] == "local" and "config.xml" in note
    comps, note = C.components_with_note(Admin2(), "http://127.0.0.1:7001", [h], RUN)       # WebLogic lists it: REST wins
    assert comps[0]["source"] == "rest" and comps[0]["home"] == h and note is None
    comps, note = C.components_with_note(Admin(), "http://127.0.0.1:7001", [str(tmp_path / "none")], [])
    assert comps == [] and "standalone" in note and "OPMN" in note


class Pr:
    def __init__(self, code=0, out=b"Successfully stopped ohs1\n"):
        self.returncode, self.stdout = code, out


def local_job(tmp_path, action, running, runner, **kw):
    h = domain(tmp_path, **kw)
    state = {"s": "RUNNING" if running else "SHUTDOWN"}
    seen = []

    def run(cmd, pw):
        seen.append((cmd, pw))
        pr = runner(cmd, pw)
        if pr.returncode == 0:
            state["s"] = "RUNNING" if "startComponent" in cmd[-2] else "SHUTDOWN"
        return pr
    job = C.new_job("ohs1", action, "kiran", "component")
    C.run_local_job(job, h, "nm-secret", sleep=lambda s: None, runner=run, state=lambda: state["s"])
    return job, seen


def test_restart_runs_stop_then_start_and_the_password_stays_out_of_the_job(tmp_path):
    job, seen = local_job(tmp_path, "restart", True, lambda c, p: Pr(0, b"Enter Node Manager password: nm-secret\nSuccessfully done\n"))
    assert job["state"] == "done" and [os.path.basename(c[-2]).split(".")[0] for c, _ in seen] == ["stopComponent", "startComponent"]
    assert all(p == "nm-secret" and c[-1] == "ohs1" for c, p in seen) and "nm-secret" not in repr(job)
    job, seen = local_job(tmp_path / "b", "stop", False, lambda c, p: Pr())
    assert job["state"] == "done" and seen == [] and "already SHUTDOWN" in job["steps"][-1]["text"]


def test_a_refused_node_manager_password_asks_for_an_administrator(tmp_path):
    job, _ = local_job(tmp_path, "start", False, lambda c, p: Pr(1, b"Error: Access denied - invalid Node Manager password\n"))
    assert job["state"] == "failed" and job["needs_admin"] and "code 1" in job["error"] and job["lines"]
    job, _ = local_job(tmp_path / "c", "start", False, lambda c, p: Pr(), scripts=False)
    assert job["state"] == "failed" and "does not exist" in job["error"]


def test_control_of_a_config_xml_component_goes_to_the_script(tmp_path, monkeypatch):
    h = domain(tmp_path)
    monkeypatch.setattr(W, "monitor_params", lambda svc: {"user_name": "weblogic", "password": "wl-pass", "host": "127.0.0.1", "port": 7001})
    monkeypatch.setattr(C, "_homes", lambda d=None: [h])
    monkeypatch.setattr(C, "_procs", lambda: [])
    a = Admin()
    a.auth = None
    seen = []
    r = C.wls_control({"action": "start", "server": "ohs1", "kind": "component"}, session_factory=factory(a), background=False,
                      sleep=lambda s: None, runner=lambda c, p: seen.append(p) or Pr(), state=lambda: "RUNNING" if seen else "SHUTDOWN")
    assert r["success"] and r["job"]["state"] == "done" and r["job"]["via"] == "script" and seen == ["wl-pass"] and a.closed
    st = C.wls_control({"action": "status"}, session_factory=factory(Admin()))
    assert st["components"][0]["name"] == "ohs1" and "config.xml" in st["components_note"]


LOG = """####<Nov 19, 2026 6:01:02 PM IST> <Info> <Server> <ARYANFOOD> <WLS_FORMS> <[ACTIVE] ExecuteThread: '3' for queue: 'weblogic.kernel.Default (self-tuning)'> <<WLS Kernel>> <> <> <1> <BEA-002613> <Channel opened>
####<Nov 19, 2026 6:12:44 PM IST> <Error> <WebLogicServer> <ARYANFOOD> <WLS_FORMS> <[ACTIVE] ExecuteThread: '9' for queue: 'weblogic.kernel.Default (self-tuning)'> <<WLS Kernel>> <> <> <2> <BEA-000337> <[STUCK] ExecuteThread: '12' for queue: 'weblogic.kernel.Default (self-tuning)' has been busy for "612" seconds working on the request "Http Request Information: weblogic.servlet.internal.ServletRequestImpl@1b2c[POST /forms/lservlet;jsessionid=abc]
", which is more than the configured time (StuckThreadMaxTime) of "600" seconds. Stack trace:
	oracle.jdbc.driver.T4CMAREngine.unmarshalUB1(T4CMAREngine.java:1099)
	com.aryan.orders.OrderDao.findOpen(OrderDao.java:88)
>
####<Nov 19, 2026 6:13:00 PM IST> <Notice> <Server> <ARYANFOOD> <WLS_FORMS> <[ACTIVE] ExecuteThread: '12' for queue: 'weblogic.kernel.Default (self-tuning)'> <<WLS Kernel>> <> <> <3> <BEA-000000> <order 77 saved>
"""


def test_the_log_records_of_a_thread_come_whole(tmp_path):
    h = domain(tmp_path)
    (tmp_path / "allatone" / "servers" / "WLS_FORMS" / "logs" / "WLS_FORMS.log").write_text(LOG)
    r = C.thread_logs("WLS_FORMS", ["[STUCK] ExecuteThread: '12' for queue: 'weblogic.kernel.Default (self-tuning)'"], [h])
    assert r["found"] == 2 and "OrderDao.java:88" in r["records"][0]["text"] and "order 77 saved" in r["records"][1]["text"]
    assert r["threads"] == ["ExecuteThread: '12' for queue: 'weblogic.kernel.Default (self-tuning)'"] and r["note"] is None
    r = C.thread_logs("WLS_FORMS", None, [h])                                               # no thread: the stuck-thread records
    assert r["found"] == 1 and "BEA-000337" in r["records"][0]["text"]
    assert "found no log" in C.thread_logs("WLS_NONE", None, [h])["note"]


class Pool(Admin2):
    def get(self, url, params=None, headers=None, timeout=None):
        if url.endswith("/serverRuntimes/WLS_FORMS/threadPoolRuntime"):
            return Resp(200, {"executeThreads": [
                {"name": "[STUCK] ExecuteThread: '12' for queue: 'weblogic.kernel.Default (self-tuning)'", "stuck": True, "hogger": True,
                 "currentRequest": "Http Request Information: ServletRequestImpl@1[POST /forms/lservlet]", "currentRequestStartTime": 1795000000000,
                 "workManagerName": "default", "applicationName": "formsapp", "user": "<anonymous>"},
                {"name": "[STANDBY] ExecuteThread: '1' for queue: 'weblogic.kernel.Default (self-tuning)'", "standby": True}]})
        return super().get(url, params, headers, timeout)


def test_what_each_thread_works_on_comes_with_the_dump(monkeypatch):
    monkeypatch.setattr(W, "monitor_params", lambda svc: {"user_name": "monitor", "password": "x", "host": "127.0.0.1", "port": 7001})
    r = C.wls_control({"action": "thread_dump", "server": "WLS_FORMS"}, session_factory=factory(Pool()))
    assert r["success"] and len(r["pool_threads"]) == 2 and r["pool_threads"][0]["stuck"] and "lservlet" in r["pool_threads"][0]["request"]
    assert r["pool_threads"][0]["application"] == "formsapp" and r["stuck_log"] == []
    r = C.wls_control({"action": "thread_dump", "server": "WLS_FORMS"}, session_factory=factory(Admin2()))   # WebLogic gives none
    assert r["success"] and r["pool_threads"] == []


def test_runtime_strings_are_ascii():
    src = open(C.__file__, encoding="utf-8").read()
    assert all(ord(ch) < 128 for ch in src)
