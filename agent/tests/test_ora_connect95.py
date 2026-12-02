"""v9.5: apm_db.ora_connect connects like the DB inspector (oracle_service_name before the monitor's
name) and turns a listener "service not registered" error into a hint naming the field to change."""
import os
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from collectors import apm_db as AD  # noqa: E402


def fake_oracledb(fail=None):
    calls = []
    m = types.ModuleType("oracledb")
    m.AUTH_MODE_SYSDBA = 2
    m.makedsn = lambda h, p, service_name=None, sid=None: f"{h}:{p}/{service_name or ('SID=' + str(sid))}"

    def connect(**kw):
        calls.append(kw)
        if fail:
            raise RuntimeError(fail)
        return "conn"
    m.connect = connect
    m.calls = calls
    return m


class OraConnect(unittest.TestCase):
    def _run(self, params, fail=None):
        ora = fake_oracledb(fail)
        guard = types.SimpleNamespace(install=lambda: None)
        with mock.patch.dict(sys.modules, {"oracledb": ora}), \
                mock.patch("collectors.dbprobe._thin_guard.install", guard.install):
            res = AD.ora_connect(params)
        return res, ora.calls

    def test_uses_oracle_service_name_not_monitor_name(self):
        res, calls = self._run({"service_name": "aryanfood", "oracle_service_name": "ARYANPDB", "host": "127.0.0.1",
                                "port": 1522, "user": "u", "password": "p"})
        self.assertEqual(res, "conn")
        self.assertEqual(calls[0]["dsn"], "127.0.0.1:1522/ARYANPDB")

    def test_sid_and_sysdba(self):
        _, calls = self._run({"service_name": "mon", "sid": "ORCL", "mode": "sysdba", "user": "u"})
        self.assertEqual(calls[0]["dsn"], "127.0.0.1:1521/SID=ORCL")
        self.assertEqual(calls[0]["mode"], 2)

    def test_pre93_service_name_still_works(self):
        _, calls = self._run({"service_name": "ORCLPDB1", "port": 1521})
        self.assertEqual(calls[0]["dsn"], "127.0.0.1:1521/ORCLPDB1")

    def test_listener_error_has_hint(self):
        err = ('DPY-6005: cannot connect to database. DPY-6001: Service "aryanfood" is not registered with the '
               'listener at host "127.0.0.1" port 1522. (Similar to ORA-12514)')
        with self.assertRaises(AD.ApmUnavailable) as cm:
            self._run({"service_name": "aryanfood", "port": 1522}, fail=err)
        self.assertIn("DPY-6001", cm.exception.detail)
        self.assertIn("Oracle service name", cm.exception.hint)
        self.assertIn("lsnrctl services", cm.exception.hint)
        self.assertIn("taken from the monitor's name", cm.exception.hint)
        cm.exception.hint.encode("ascii")

    def test_other_errors_unchanged(self):
        with self.assertRaises(RuntimeError):
            self._run({"oracle_service_name": "X"}, fail="ORA-01017: invalid username/password")


if __name__ == "__main__":
    unittest.main()
