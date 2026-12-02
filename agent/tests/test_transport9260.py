"""v9.26.0 - the agent's switch to the encrypted broker port (config/transport.py, collectors/transport_cmd.py).

    cd agent && python -m pytest tests/test_transport9260.py -q

No broker is contacted: the trial connection is replaced by a fake. Files are written to a temporary folder.
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import transport as T              # noqa: E402
from collectors import transport_cmd as C      # noqa: E402
from utils import commands                      # noqa: E402

PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"


class Producer:
    def __init__(self):
        self.server_ip, self.port, self.tls, self.ca_file = "10.0.0.5", 1883, False, None
        self.mqtt_user, self.mqtt_pass, self.switched = "web-01", "secret", None

    def switch_transport(self, **kw):
        self.switched = kw


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = mock.patch.object(T, "_dir", lambda: self.tmp.name)
        p.start(); self.addCleanup(p.stop)
        T._failures = 0
        T.LIVE.update(tls=None, port=None, since=None)
        self.prod = Producer()
        p = mock.patch.object(T, "PRODUCER", self.prod)
        p.start(); self.addCleanup(p.stop)
        p = mock.patch.object(C, "APPLY_DELAY", 0.01)
        p.start(); self.addCleanup(p.stop)


class TestState(Base):
    def test_save_load_clear(self):
        self.assertIsNone(T.load())
        T.save({"tls": False, "port": 1883, "ca_file": None, "confirmed": True})
        self.assertEqual(T.load()["port"], 1883)
        T.clear()
        self.assertIsNone(T.load())

    def test_unusable_files_are_ignored(self):
        for bad in ('{"tls": "yes", "port": 8883}', '{"tls": true, "port": 0}', '{"tls": true, "port": true}', "not json", "[]"):
            with open(os.path.join(self.tmp.name, T.FILE), "w") as fh:
                fh.write(bad)
            self.assertIsNone(T.load(), bad)

    def test_missing_ca_file_means_env_is_used(self):
        T.save({"tls": True, "port": 8883, "ca_file": os.path.join(self.tmp.name, "gone.crt"), "confirmed": True})
        self.assertIsNone(T.load())

    def test_write_ca_accepts_only_certificates(self):
        path = T.write_ca(PEM)
        self.assertTrue(open(path).read().startswith("-----BEGIN CERTIFICATE-----"))
        for bad in ("", "hello", PEM + "\n-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----"):
            with self.assertRaises(ValueError):
                T.write_ca(bad)

    def test_first_connection_confirms(self):
        T.save({"tls": True, "port": 8883, "ca_file": T.write_ca(PEM), "confirmed": False, "previous": {"tls": False, "port": 1883, "ca_file": None}})
        T.note_connected(False, 1883)                      # the old connection, still up: confirms nothing
        self.assertFalse(T.load()["confirmed"])
        T.note_connected(True, 8883)
        self.assertTrue(T.load()["confirmed"])
        self.assertEqual(T.current(), {"transport": "tls", "port": 8883})

    def test_switch_that_never_worked_is_undone(self):
        T.save({"tls": True, "port": 8883, "ca_file": T.write_ca(PEM), "confirmed": False, "previous": {"tls": False, "port": 1883, "ca_file": None}})
        for _ in range(T.MAX_UNCONFIRMED_FAILURES - 1):
            self.assertIsNone(T.note_failure())
        self.assertEqual(T.note_failure(), {"tls": False, "port": 1883, "ca_file": None})
        self.assertIsNone(T.load())                        # the file is gone: .env decides again

    def test_confirmed_connection_is_never_undone(self):
        T.save({"tls": True, "port": 8883, "ca_file": T.write_ca(PEM), "confirmed": True, "previous": {"tls": False, "port": 1883, "ca_file": None}})
        for _ in range(T.MAX_UNCONFIRMED_FAILURES * 3):
            self.assertIsNone(T.note_failure())
        self.assertTrue(T.load())

    def test_current_before_any_connection(self):
        self.assertEqual(T.current(), {"transport": None, "port": None})


class TestCommand(Base):
    def test_registered(self):
        commands.load()
        self.assertIn("transport_set", commands.REGISTRY)
        self.assertIn("transport_status", commands.REGISTRY)

    def test_bad_arguments(self):
        self.assertIn("tls must be", C.transport_set({"tls": "yes"})["error"])
        self.assertIn("port must be", C.transport_set({"tls": True, "port": "x"})["error"])
        self.assertIn("1 - 65535", C.transport_set({"tls": True, "port": 70000})["error"])
        self.assertIn("CA certificate", C.transport_set({"tls": True, "port": 8883, "ca_pem": "junk"})["error"])
        self.assertIsNone(T.load())

    def test_failed_trial_changes_nothing(self):
        with mock.patch.object(C, "trial", return_value=(False, "the server's certificate was not accepted: IP address mismatch")) as tr:
            r = C.transport_set({"tls": True, "port": 8883, "ca_pem": PEM})
        self.assertFalse(r["success"])
        self.assertIn("nothing was changed", r["error"])
        self.assertIn("IP address mismatch", r["error"])
        self.assertIsNone(T.load())
        self.assertIsNone(self.prod.switched)
        host, port, tls, ca, user, pw = tr.call_args[0]
        self.assertEqual((host, port, tls, user, pw), ("10.0.0.5", 8883, True, "web-01", "secret"))
        self.assertTrue(os.path.isfile(ca))

    def test_successful_trial_saves_and_reconnects(self):
        import time
        with mock.patch.object(C, "trial", return_value=(True, None)):
            r = C.transport_set({"tls": True, "port": 8883, "ca_pem": PEM})
        self.assertTrue(r["success"] and r["changed"])
        self.assertEqual(r["transport"], "tls")
        st = T.load()
        self.assertEqual((st["tls"], st["port"], st["confirmed"]), (True, 8883, False))
        self.assertEqual(st["previous"], {"tls": False, "port": 1883, "ca_file": None})
        for _ in range(100):
            if self.prod.switched:
                break
            time.sleep(0.02)
        self.assertEqual(self.prod.switched["port"], 8883)
        self.assertTrue(self.prod.switched["tls"])
        self.assertEqual(self.prod.switched["ca_file"], st["ca_file"])

    def test_already_connected_that_way(self):
        with mock.patch.object(C, "trial") as tr:
            r = C.transport_set({"tls": False, "port": 1883})
        self.assertTrue(r["success"])
        self.assertFalse(r["changed"])
        tr.assert_not_called()

    def test_back_to_plain_also_needs_a_working_trial(self):
        self.prod.tls, self.prod.port, self.prod.ca_file = True, 8883, "/x/ca.crt"
        with mock.patch.object(C, "trial", return_value=(False, "no answer")):
            self.assertFalse(C.transport_set({"tls": False, "port": 1883})["success"])
        self.assertIsNone(T.load())

    def test_no_connection_yet(self):
        with mock.patch.object(T, "PRODUCER", None):
            self.assertFalse(C.transport_set({"tls": True})["success"])

    def test_trial_reports_a_closed_port_in_words(self):
        ok, why = C.trial("127.0.0.1", 1, False, None, "u", "p")
        self.assertFalse(ok)
        self.assertTrue(why)


class TestProducer(unittest.TestCase):
    def test_switch_transport_and_revert(self):
        import asyncio
        from mqtt_producer import MQTTProducer

        async def go():
            p = MQTTProducer("10.0.0.5", "u", "p", "agent/events/a", agent_name="a", tls_insecure=True)
            p._loop = asyncio.get_running_loop()
            p.switch_transport(port=8883, tls=True, ca_file="/x/ca.crt")
            await asyncio.sleep(0)
            self.assertEqual((p.port, p.tls, p.ca_file, p.tls_insecure), (8883, True, "/x/ca.crt", False))
            self.assertTrue(p._reconnect.is_set())
            with mock.patch.object(T, "note_failure", return_value={"tls": False, "port": 1883, "ca_file": None}):
                p._note_failure()
            self.assertEqual((p.port, p.tls, p.ca_file), (1883, False, None))
        asyncio.run(go())

    def test_status_ping_reports_the_connection(self):
        from collectors import self_update
        with mock.patch.dict(T.LIVE, {"tls": True, "port": 8883}):
            out = self_update.active_test({})
        self.assertEqual((out["transport"], out["port"]), ("tls", 8883))


if __name__ == "__main__":
    unittest.main()
