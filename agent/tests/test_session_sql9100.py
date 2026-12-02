"""v9.10.0 - which SQL each Oracle session executed (collectors/apm_db.py: ora_session_sql), statements of the
database itself kept apart, and the client address of each Forms runtime.

    cd agent && python -m pytest tests/test_session_sql9100.py -q

The database is a stand-in cursor that answers the two queries; no Oracle was used.
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import apm_db as D                   # noqa: E402
from collectors import apm_forms as F                # noqa: E402

P = {"user": "guardlynx_mon", "host": "db", "service": "ALLATONE"}


class Cur:
    def __init__(self, conn):
        self.c = conn

    def execute(self, sql, *a):
        self.c.sql.append(sql)
        for needle, err in self.c.errors.items():
            if needle in sql:
                raise RuntimeError(err)
        self.rows = self.c.answer(sql)

    def fetchall(self):
        return self.rows


class Conn:
    def __init__(self, answer, errors=None):
        self.answer, self.errors, self.sql, self.closed = answer, errors or {}, [], False

    def cursor(self):
        return Cur(self)

    def close(self):
        self.closed = True


SESS = [
    # sid, user, machine, process, program, module, action, client id, ecid, sql_id, age s, text, elapsed us, executions
    ("131,4471", "ARYAN", "ARYANFOOD", "7412:8120", "frmweb.exe", "SALES_ORDER", "POST", None, "72e49659-9240", "7h3k2p9a", 3.0,
     "SELECT order_no FROM sales_orders WHERE party_code = 'P001' AND amount > 500", 2_640_000, 2),
    ("131,4471", "ARYAN", "ARYANFOOD", "7412:8120", "frmweb.exe", "SALES_ORDER", None, None, None, "b81xq02m", 12.0,
     "UPDATE stock_ledger SET qty = qty - 4 WHERE item_code = 'I-9'", 400_000, 40),
    ("9,1", "SYS", "DBHOST", "1", "oracle.exe", None, None, None, None, "sysstmt01", 1.0, "select obj# from obj$", 10, 1),
    ("77,2", "GUARDLYNX_MON", "X", "5", "python.exe", None, None, None, None, "monstmt01", 1.0, "select 1 from dual", 10, 1),
    ("131,4471", "ARYAN", "ARYANFOOD", "7412:8120", "frmweb.exe", None, None, None, None, None, 1.0, None, None, None),
]


def test_each_application_session_reports_its_statements_with_their_time(monkeypatch):
    conn = Conn(lambda sql: SESS)
    monkeypatch.setattr(D, "ora_connect", lambda p: conn)
    rows = D.ora_session_sql(P, 20.0, now=1_000_000.0)
    assert conn.closed and "v$open_cursor" in conn.sql[0] and "s.ecid" in conn.sql[0] and "SYS_CONTEXT('USERENV', 'SID')" in conn.sql[0]
    assert "active_session_history" not in conn.sql[0].lower()                 # no Diagnostics Pack view
    assert [r["digest"] for r in rows] == ["7h3k2p9a", "b81xq02m"]              # SYS, the monitor's own user and an empty cursor are left out
    a = rows[0]
    assert a["session_id"] == "131,4471" and a["client_pid"] == "7412:8120" and a["program"] == "frmweb.exe" and a["module"] == "SALES_ORDER"
    assert a["ecid"] == "72e49659-9240" and a["ts"] == 999_997.0 and a["mean_ms"] == 1320.0 and a["client_addr"] == "ARYANFOOD"
    assert "P001" not in a["statement"] and "500" not in a["statement"]         # literals are masked at the agent


def test_an_older_database_without_ecid_and_a_missing_grant(monkeypatch):
    conn = Conn(lambda sql: SESS, errors={"s.ecid": 'ORA-00904: "S"."ECID": invalid identifier'})
    monkeypatch.setattr(D, "ora_connect", lambda p: conn)
    rows = D.ora_session_sql(P, 20.0, now=100.0)
    assert len(conn.sql) == 2 and "NULL, c.sql_id" in conn.sql[1] and len(rows) == 2
    monkeypatch.setattr(D, "ora_connect", lambda p: Conn(lambda sql: [], errors={"v$open_cursor": "ORA-00942: table or view does not exist"}))
    try:
        D.ora_session_sql(P, 20.0)
        assert False
    except D.ApmUnavailable as e:
        assert "V$OPEN_CURSOR" in e.detail and "GRANT SELECT ON V_$OPEN_CURSOR TO guardlynx_mon" in e.hint


def test_the_collector_ships_each_execution_once(monkeypatch):
    out = []
    c = D.ApmDbCollector(lambda ev, mi: out.append(ev), {})
    st = {}
    age = [3.0]
    monkeypatch.setattr(D, "ora_connect", lambda p: Conn(lambda sql: [SESS[0][:10] + (age[0],) + SESS[0][11:]]))
    t = time.time()
    c._session_sql("ALLATONE", P, st, t)
    assert out[-1]["kind"] == "session_sql" and out[-1]["service_name"] == "ALLATONE" and len(out[-1]["rows"]) == 1
    assert out[-1]["rows"][0]["ts"].startswith("20") and out[-1]["category"] == "apm_db"
    age[0] = 23.4                                                               # 20 s later the same execution is still in the view
    c._session_sql("ALLATONE", P, st, t + 20)
    assert len(out) == 1
    age[0] = 2.0                                                                # the statement ran again
    c._session_sql("ALLATONE", P, st, t + 40)
    assert len(out) == 2 and len(out[-1]["rows"]) == 1
    # a missing grant is reported once, with the grant to give
    monkeypatch.setattr(D, "ora_connect", lambda p: Conn(lambda sql: [], errors={"v$open_cursor": "ORA-01031: insufficient privileges"}))
    c._session_sql("ALLATONE", P, st, t + 60)
    c._session_sql("ALLATONE", P, st, t + 80)
    assert len(out) == 3 and out[-1]["rows"] == [] and "V_$OPEN_CURSOR" in out[-1]["hint"]


def test_statements_carry_the_schema_and_mark_the_databases_own(monkeypatch):
    rows = [("a1", 1, 5, 9_000_000, 5, 10, 2, "SELECT * FROM sales_orders WHERE id = 7", "ARYAN"),
            ("m1", 2, 1, 2_580_000, 1, 10, 900, "SELECT df.tablespace_name FROM dba_data_files df", "GUARDLYNX_MON"),
            ("s1", 3, 1, 198_000, 1, 1, 0, "BEGIN sys.dbms_auto_report_internal.i_save_report (:1); END;", "SYS"),
            ("x1", 4, 1, 100, 1, 1, 0, "select sid from v$session", "ARYAN")]
    monkeypatch.setattr(D, "ora_connect", lambda p: Conn(lambda sql: rows))
    got = {k[0]: v for k, v in D.ora_statements(P, 60).items()}
    assert set(got) == {"a1", "m1", "s1"}
    assert got["a1"]["user_name"] == "ARYAN" and "internal" not in got["a1"]["extra"]
    assert got["m1"]["extra"]["internal"] is True and got["s1"]["extra"]["internal"] is True
    # no access to V$SQL: the older query still gives the statements; the database's own are known by what they read
    old = [r[:8] + (None,) for r in rows]
    conn = Conn(lambda sql: old, errors={"v$sql v": "ORA-00942"})
    monkeypatch.setattr(D, "ora_connect", lambda p: conn)
    got = {k[0]: v for k, v in D.ora_statements(P, 60).items()}
    assert len(conn.sql) == 2 and got["a1"]["user_name"] is None and "internal" not in got["a1"]["extra"]
    assert got["m1"]["extra"]["internal"] and got["s1"]["extra"]["internal"]


def test_forms_runtime_client_address():
    assert F.forms_client(["frmweb.exe", "server", "webfile=HTTP-0,0,1,default,192.168.1.44"]) == "192.168.1.44"
    assert F.forms_client("C:\\Oracle\\bin\\frmweb.exe server webfile=HTTP-0,0,0,default,10.20.4.17 extra") == "10.20.4.17"
    assert F.forms_client(["frmweb", "server"]) is None and F.forms_client(None) is None
    d = F.detect([{"name": "frmweb.exe", "pid": 7412, "username": "oracle", "create_time": time.time() - 60, "cpu_percent": 1.0,
                   "memory_info": {"rss": 1000}, "cmdline": ["frmweb.exe", "server", "webfile=HTTP-0,0,1,default,10.20.4.17"]}])
    assert d["forms"]["runtimes"][0]["client"] == "10.20.4.17" and d["forms"]["runtimes"][0]["pid"] == 7412


def test_runtime_strings_are_ascii():
    for mod in (D,):
        src = open(mod.__file__, encoding="utf-8").read()
        new = src[src.index("ORA_INTERNAL_USERS"):src.index("def ora_live(")]
        assert all(ord(ch) < 128 for ch in new)
