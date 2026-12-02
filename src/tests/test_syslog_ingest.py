"""Syslog ingest: zone-less timestamps, line classification, value fitting (v8.8 fixes)."""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("DB_PASSWORD", "x")

from syslog_ingest.parsers import _parse_3164_ts, clean_text, parse  # noqa: E402

IST = timezone(timedelta(hours=5, minutes=30))


def stamp(dt):
    return dt.strftime("%b %d %H:%M:%S").replace(" 0", "  ", 1) if dt.day < 10 else dt.strftime("%b %d %H:%M:%S")


class Timestamps(unittest.TestCase):
    def setUp(self):
        self.rec = datetime(2026, 10, 30, 11, 30, 0, tzinfo=timezone.utc)      # 17:00 IST

    def test_ist_line_without_zone_is_inferred_not_moved_a_year_back(self):
        local = self.rec.astimezone(IST)
        ts = _parse_3164_ts(local.strftime("%b %d %H:%M:%S"), self.rec)
        self.assertEqual(ts, self.rec)

    def test_configured_zone_wins(self):
        from zoneinfo import ZoneInfo
        local = self.rec.astimezone(ZoneInfo("America/New_York"))       # EDT on 30 Oct (UTC-4)
        ts = _parse_3164_ts(local.strftime("%b %d %H:%M:%S"), self.rec, "America/New_York")
        self.assertEqual(ts, self.rec)

    def test_utc_device_unchanged(self):
        ts = _parse_3164_ts(self.rec.strftime("%b %d %H:%M:%S"), self.rec)
        self.assertEqual(ts, self.rec)

    def test_delayed_line_stays_in_the_past(self):
        earlier = self.rec - timedelta(hours=3)
        ts = _parse_3164_ts(earlier.strftime("%b %d %H:%M:%S"), self.rec)
        self.assertEqual(ts, earlier)

    def test_december_line_read_in_january(self):
        rec = datetime(2027, 1, 1, 0, 5, tzinfo=timezone.utc)
        ts = _parse_3164_ts("Dec 31 23:59:00", rec)
        self.assertEqual(ts.year, 2026)

    def test_device_clock_far_in_future_falls_back_to_receive_time(self):
        rec = self.rec
        future = (rec + timedelta(days=1, hours=1)).astimezone(timezone.utc)
        ev = parse(f"<13>{future.strftime('%b %d %H:%M:%S')} fw1 app: hi", "10.0.0.1", received=rec)
        self.assertEqual(ev["timestamp"], rec)
        self.assertIn("device_timestamp", ev["fields"])

    def test_rfc5424_with_offset_is_exact(self):
        ev = parse("<134>1 2026-10-30T17:00:00+05:30 fw1 app - - - hello", "10.0.0.1", received=self.rec)
        self.assertEqual(ev["timestamp"], self.rec)


class Classification(unittest.TestCase):
    rec = datetime(2026, 10, 30, 11, 30, tzinfo=timezone.utc)

    def p(self, line, vendor=None):
        return parse(line, "10.0.0.9", vendor, received=self.rec)

    def test_ssh_failed_login(self):
        ev = self.p("<38>Oct 30 11:30:00 h sshd[1]: Failed password for invalid user admin from 185.220.101.44 port 51234 ssh2")
        self.assertEqual((ev["event_type"], ev["action"], ev["src_ip"], ev["user_name"]),
                         ("auth", "login_failed", "185.220.101.44", "admin"))

    def test_ssh_accepted(self):
        ev = self.p("<86>Oct 30 11:30:00 h sshd[2]: Accepted publickey for opc from 152.59.40.77 port 60122 ssh2")
        self.assertEqual((ev["event_type"], ev["action"], ev["user_name"]), ("auth", "login", "opc"))

    def test_plain_system_line_is_not_a_parse_error(self):
        ev = self.p("<30>Oct 30 11:30:00 h systemd[1]: Started Session 42 of user opc.")
        self.assertEqual(ev["event_type"], "system")
        self.assertEqual(ev["app"], "systemd")

    def test_pfsense_filterlog_block(self):
        ev = self.p("<134>Oct 30 11:30:00 fw filterlog[42]: 5,,,1000102433,vtnet0,match,block,in,4,0x0,,64,0,0,none,6,tcp,60,"
                    "185.220.101.44,10.0.0.5,51234,22,0,S,1,,64240,,mss")
        self.assertEqual((ev["event_type"], ev["action"], ev["src_ip"], ev["dst_ip"], ev["dst_port"], ev["direction"]),
                         ("deny", "deny", "185.220.101.44", "10.0.0.5", 22, "inbound"))

    def test_ufw_block(self):
        ev = self.p("<4>Oct 30 11:30:00 h kernel: [UFW BLOCK] IN=eth0 OUT= SRC=45.155.205.233 DST=10.0.0.5 PROTO=TCP SPT=41234 DPT=3389")
        self.assertEqual((ev["event_type"], ev["src_ip"], ev["dst_port"]), ("deny", "45.155.205.233", 3389))

    def test_nul_and_control_characters_are_removed(self):
        ev = self.p("<13>Oct 30 11:30:00 scanner \x00\x01\x02 probe")
        self.assertNotIn("\x00", ev["raw"])
        self.assertEqual(clean_text("a\x00b\x1fc\td"), "abc\td")

    def test_configured_vendor_that_fails_is_counted_raw(self):
        ev = self.p("<13>Oct 30 11:30:00 fw this is not fortigate", "fortigate")
        self.assertIn(ev["event_type"], ("raw", "traffic", "system"))


class Fitting(unittest.TestCase):
    def test_values_fit_columns(self):
        from syslog_ingest.server import SyslogIngest
        rows = SyslogIngest._fit([{"source_ip": "1.2.3.4", "vendor": "generic", "event_type": "system",
                                   "timestamp": datetime.now(timezone.utc), "device_name": "H" * 500,
                                   "dst_port": 99999999999, "src_port": 70000, "raw": "x\x00y",
                                   "fields": {"k\x00": "v\x00" * 5000}, "not_a_column": 1}])
        r = rows[0]
        self.assertEqual(len(r["device_name"]), 128)
        self.assertIsNone(r["dst_port"])
        self.assertIsNone(r["src_port"])
        self.assertEqual(r["raw"], "xy")
        self.assertNotIn("not_a_column", r)
        self.assertEqual(list(r["fields"].keys()), ["k"])
        self.assertLessEqual(len(r["fields"]["k"]), 1024)


if __name__ == "__main__":
    unittest.main()
