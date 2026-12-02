"""apm_workflow (v9.4): socket tables from /proc/net/tcp and Windows `netstat -ano` fixtures,
process selection and grouping, same-host peer resolution through the 4-tuple, caps, DB session
targets, and a live run on this machine (a child server process and, when the sandbox
PostgreSQL answers, its pg_stat_activity row joined on the client port).

    cd agent && python -m pytest tests/test_apm_workflow.py -q
"""
import os
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest  # noqa: E402

from collectors import apm_workflow as WF     # noqa: E402
from utils import commands                    # noqa: E402

HDR = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def _line(n, local, remote, st, inode):
    return f"   {n}: {local} {remote} {st} 00000000:00000000 00:00000000 00000000     0        0 {inode} 1 0000000000000000 100 0 0 10 0\n"


# 8080 = 1F90, 80 = 0050, 50000 = C350, 54321 = D431, 5432 = 1538; 127.0.0.1 = 0100007F, 10.0.0.5 = 0500000A
PROC_TCP = HDR + "".join([
    _line(0, "00000000:1F90", "00000000:0000", "0A", 1001),      # java listens on 8080
    _line(1, "0100007F:1F90", "0100007F:C350", "01", 1002),      # java <- nginx (accepted socket)
    _line(2, "0100007F:C350", "0100007F:1F90", "01", 1003),      # nginx -> java
    _line(3, "0500000A:D431", "0600000A:1538", "01", 1004),      # java -> 10.0.0.6:5432
    _line(4, "00000000:0050", "00000000:0000", "0A", 1005),      # nginx listens on 80
    _line(5, "0500000A:0050", "6400A8C0:E001", "01", 1006),      # nginx <- 192.168.0.100:57345
])
PROC_TCP6 = HDR + _line(0, "0000000000000000FFFF00000500000A:D432", "0000000000000000FFFF00000600000A:1538", "01", 1007)
INODES = {"1001": 100, "1002": 100, "1003": 200, "1004": 100, "1005": 200, "1006": 201, "1007": 100}

NETSTAT = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:80             0.0.0.0:0              LISTENING       4
  TCP    0.0.0.0:7001           0.0.0.0:0              LISTENING       2200
  TCP    10.0.0.7:7001          10.0.0.9:51000         ESTABLISHED     2200
  TCP    10.0.0.7:52011         10.0.0.8:1521          ESTABLISHED     2200
  TCP    10.0.0.7:52012         10.0.0.8:1521          ESTABLISHED     2200
  TCP    10.0.0.7:52013         10.0.0.8:1521          TIME_WAIT       0
  TCP    [::]:7001              [::]:0                 LISTENING       2200
  TCP    [::1]:5000             [::1]:6000             ESTABLISHED     3300
  UDP    0.0.0.0:500            *:*                                    1100
"""


def test_proc_net_tcp_parser_and_grouping_with_same_host_peer():
    rows = WF.parse_proc_net_tcp(PROC_TCP, INODES) + WF.parse_proc_net_tcp(PROC_TCP6, INODES)
    assert rows[0] == {"pid": 100, "transport": "tcp", "lip": "0.0.0.0", "lport": 8080, "rip": None, "rport": None,
                       "status": "LISTEN"}
    assert rows[3]["lip"] == "10.0.0.5" and rows[3]["rip"] == "10.0.0.6" and rows[3]["rport"] == 5432
    assert rows[6]["lip"] == "10.0.0.5" and rows[6]["lport"] == 54322          # v4-mapped v6 folded to v4
    names = {100: "java", 200: "nginx", 201: "nginx", 1: "systemd"}
    ppids = {100: 1, 200: 1, 201: 200, 1: 0}
    cmd = {100: "/usr/bin/java -Dweblogic.Name=AdminServer weblogic.Server", 200: "nginx: master process"}
    groups = WF.listener_groups(WF.listening_by_pid(rows), names, cmd, ppids)
    assert [(g["name"], g["label"], g["ports"]) for g in groups] == [("java", "WebLogic", [8080]), ("nginx", "nginx", [80])]
    # the service = what listens on 80: nginx master + its worker (child)
    sel, capped = WF.select_processes({"ports": [80]}, rows, names, cmd, ppids)
    assert sel == {200: "listener", 201: "child"} and not capped
    listen = {r["lport"] for r in rows if r["status"] == "LISTEN"}
    edges, peers = WF.group_edges(rows, sel, listen, WF.owner_index(rows), {"10.0.0.5"})
    out = [e for e in edges if e["direction"] == "out"]
    assert len(out) == 1 and out[0]["pid"] == 200 and out[0]["remote_port"] == 8080 and out[0]["peer_pid"] == 100
    assert out[0]["client_ports"] == [50000] and out[0]["port_label"] == "http-alt"
    inbound = [e for e in edges if e["direction"] == "in"]
    assert inbound[0]["pid"] == 201 and inbound[0]["remote_ip"] == "192.168.0.100" and inbound[0]["client_ports"] == [57345]
    assert inbound[0]["peer_pid"] is None                                     # another host: the console resolves it
    assert peers == {100}
    # the peer's own side: inbound from nginx, outbound to the database with both client ports
    e2, _ = WF.group_edges(rows, [100], listen, WF.owner_index(rows), {"10.0.0.5"})
    db = [e for e in e2 if e["direction"] == "out" and e["remote_port"] == 5432]
    assert db[0]["count"] == 2 and sorted(db[0]["client_ports"]) == [54321, 54322] and db[0]["port_label"] == "PostgreSQL"
    loc = [e for e in e2 if e["direction"] == "in"][0]
    assert loc["local_port"] == 8080 and loc["peer_pid"] == 200


def test_netstat_parser_and_grouping_windows():
    rows = WF.parse_netstat(NETSTAT)
    assert len(rows) == 8                                                    # UDP and headers skipped
    assert rows[0] == {"pid": 4, "transport": "tcp", "lip": "0.0.0.0", "lport": 80, "rip": None, "rport": None, "status": "LISTEN"}
    assert rows[6]["lip"] == "::" and rows[6]["status"] == "LISTEN"
    assert rows[7]["lip"] == "::1" and rows[7]["rip"] == "::1" and rows[7]["rport"] == 6000
    names = {4: "System", 2200: "java.exe", 3300: "node.exe"}
    sel, _ = WF.select_processes({}, rows, names, {2200: "java.exe -cp x weblogic.Server"}, {2200: 1000})
    assert sel == {2200: "listener"}                                         # System (pid 4) is not an application
    listen = {r["lport"] for r in rows if r["status"] == "LISTEN"}
    edges, _ = WF.group_edges(rows, sel, listen, WF.owner_index(rows), {"10.0.0.7"})
    by = {(e["direction"], e["remote_ip"]): e for e in edges}
    assert by[("in", "10.0.0.9")]["local_port"] == 7001 and by[("in", "10.0.0.9")]["client_ports"] == [51000]
    ora = by[("out", "10.0.0.8")]
    assert ora["count"] == 2 and ora["client_ports"] == [52011, 52012] and ora["port_label"] == "Oracle"
    assert ora["states"] == {"ESTABLISHED": 2}                               # the TIME_WAIT row has no owner (pid 0)
    assert WF.classify("java.exe", "weblogic.Server")[1] == "WebLogic"
    assert WF.classify("frmweb.exe")[0] == "forms" and WF.classify("TNSLSNR.EXE")[0] == "listener"
    assert WF.classify("oracleORCL")[0] == "db" and WF.classify("ora_pmon_orcl")[0] == "db"
    assert WF.classify("svchost.exe") == (None, None)


def test_peer_mode_matches_and_caps():
    rows = WF.parse_proc_net_tcp(PROC_TCP, INODES)
    m = WF.find_matches([{"local_port": 8080, "remote_ip": "127.0.0.1", "remote_port": 50000},
                         {"local_port": 1, "remote_ip": "x"}, {"bad": 1}], rows)
    assert m == [{"local_port": 8080, "remote_ip": "127.0.0.1", "remote_port": 50000, "pid": 100}]
    # descendants are capped
    ppids = {i: 10 for i in range(11, 11 + WF.MAX_PROCS + 50)}
    ppids[10] = 1
    names = {i: "httpd" for i in ppids}
    lrows = [WF.conn_row(10, "tcp", "0.0.0.0", 80, None, None, "LISTEN")]
    sel, capped = WF.select_processes({"ports": [80]}, lrows, names, {}, ppids)
    assert capped and len(sel) == WF.MAX_PROCS and sel[10] == "listener"
    # client ports per edge are capped, the count is not
    many = [WF.conn_row(5, "tcp", "10.0.0.5", 30000 + i, "10.0.0.6", 5432, "ESTABLISHED") for i in range(WF.MAX_CLIENT_PORTS + 30)]
    edges, _ = WF.group_edges(many, [5], set(), {}, set())
    assert edges[0]["count"] == WF.MAX_CLIENT_PORTS + 30 and len(edges[0]["client_ports"]) == WF.MAX_CLIENT_PORTS


def test_container_attribution_from_cgroup():
    docker = "0::/system.slice/docker-" + "ab" * 32 + ".scope\n"
    k8s = "12:memory:/kubepods/burstable/pod1b2c3d4e-0000-4111-8222-123456789abc/" + "cd" * 32 + "\n"
    if WF.IS_WIN:
        pytest.skip("cgroups are Linux only")
    assert WF.container_of(1, reader=lambda _p: docker) == ("ab" * 6, None)
    assert WF.container_of(1, reader=lambda _p: k8s) == ("cd" * 6, "1b2c3d4e-0000-4111-8222-123456789abc")
    assert WF.container_of(1, reader=lambda _p: "0::/user.slice\n") == (None, None)


def test_db_targets_and_session_reader_budget():
    svcs = [("postgresql", "core", {"host": "127.0.0.1", "port": 5432}),
            ("oracle", "erp", {"host": "10.0.0.8", "port": 1521}),
            ("mysql", "shop", {"host": "db.example", "port": 3306}),
            ("redis", "cache", {"host": "127.0.0.1", "port": 6379})]
    # PostgreSQL listens here among the selected processes; Oracle is the endpoint of an outbound edge
    t = WF.db_targets(svcs, {"10.0.0.7"}, {"app01"}, {5432}, {("10.0.0.8", 1521)}, set(), set())
    assert [s for _e, s, _p in t] == ["core", "erp"]
    # peer mode: asked by port / by name
    assert [s for _e, s, _p in WF.db_targets(svcs, set(), set(), set(), set(), {6379}, set())] == ["cache"]
    assert [s for _e, s, _p in WF.db_targets(svcs, set(), set(), set(), set(), set(), {"shop"})] == ["shop"]
    calls = []

    def boom(_p):
        e = Exception("ORA-01031: insufficient privileges — x")
        e.hint = "GRANT SELECT ON V_$SESSION TO mon;"
        raise e
    res = WF.read_sessions([("postgresql", "core", {}), ("oracle", "erp", {}), ("redis", "cache", {})], time.time() + 5,
                           readers={"postgresql": lambda p: calls.append(p) or [{"session_id": "1"}] * (WF.MAX_SESSIONS + 2),
                                    "oracle": boom})
    assert res[0]["ok"] and len(res[0]["sessions"]) == WF.MAX_SESSIONS and res[0]["truncated"]
    assert not res[1]["ok"] and res[1]["error"].startswith("ORA-01031") and res[1]["hint"].startswith("GRANT")
    assert res[1]["error"].isascii()
    assert "not read for redis" in res[2]["error"]
    late = WF.read_sessions([("postgresql", "core", {})], time.time() - 1, readers={"postgresql": lambda p: []})
    assert not late[0]["ok"] and "time budget" in late[0]["error"]


def test_registered_and_cpu_budget(monkeypatch):
    commands.load()
    assert "apm_workflow" in commands.REGISTRY
    monkeypatch.setattr(WF, "CPU_BUDGET", -1.0)
    res = WF.apm_workflow({"pids": [os.getpid()], "sample": 0}, services_fn=lambda: [])
    assert res["success"] and any("CPU budget" in p for p in res["partial"])
    assert all(isinstance(p, str) and p.isascii() for p in res["partial"])


def _server_child():
    code = ("import socket,sys,time\n"
            "s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1',0)); s.listen(5)\n"
            "print(s.getsockname()[1], flush=True)\n"
            "c,_=s.accept(); time.sleep(30)\n")
    p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    port = int(p.stdout.readline())
    return p, port


def test_live_child_server_and_peer_through_the_four_tuple():
    p, port = _server_child()
    cli = socket.create_connection(("127.0.0.1", port))
    cport = cli.getsockname()[1]
    try:
        time.sleep(0.2)
        res = WF.apm_workflow({"ports": [port], "sample": 0.05}, services_fn=lambda: [])
    finally:
        cli.close()
        p.kill()
        p.wait()
    assert res["success"] and res["cpu_s"] < WF.CPU_BUDGET
    procs = {x["pid"]: x for x in res["processes"]}
    assert procs[p.pid]["why"] == "listener" and {"ip": "127.0.0.1", "port": port} in procs[p.pid]["listening"]
    assert procs[p.pid]["create_time"] and procs[p.pid]["memory_rss_mb"] is not None
    assert procs[os.getpid()]["why"] == "peer"                                 # the client: this test process
    inbound = [e for e in res["edges"] if e["pid"] == p.pid and e["direction"] == "in"]
    assert inbound and inbound[0]["peer_pid"] == os.getpid() and inbound[0]["client_ports"] == [cport]
    assert any(g["pids"] == [p.pid] and port in g["ports"] for g in res["services"])


def _pg_params():
    return {"host": "127.0.0.1", "port": int(os.getenv("PG_TEST_PORT", "55432")), "user": "sentinel", "password": "pgpw",
            "dbname": "postgres"}


def test_live_postgres_session_joined_on_client_port():
    psycopg2 = pytest.importorskip("psycopg2")
    try:
        conn = psycopg2.connect(connect_timeout=3, application_name="wf-test", **{k: v for k, v in _pg_params().items()})
    except Exception as e:                                                   # noqa: BLE001
        pytest.skip(f"sandbox PostgreSQL not reachable: {e}")
    try:
        backend = conn.get_backend_pid()
        cur = conn.cursor()
        cur.execute("SELECT client_port FROM pg_stat_activity WHERE pid = pg_backend_pid()")
        client_port = cur.fetchone()[0]
        res = WF.apm_workflow({"pids": [os.getpid()], "children": False, "sample": 0},
                              services_fn=lambda: [("postgresql", "sandbox", _pg_params())])
    finally:
        conn.close()
    edge = [e for e in res["edges"] if e["pid"] == os.getpid() and e["remote_port"] == _pg_params()["port"]]
    assert edge and client_port in edge[0]["client_ports"] and edge[0]["peer_pid"]           # the backend is on this host
    db = [d for d in res["db"] if d["service_name"] == "sandbox"]
    assert db and db[0]["ok"], db
    mine = [s for s in db[0]["sessions"] if s["client_port"] == client_port]
    assert mine and mine[0]["server_pid"] == backend and mine[0]["session_id"] == str(backend)
    assert mine[0]["program"] == "wf-test"
