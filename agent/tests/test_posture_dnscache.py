"""Unit tests for the v8.8 DNS-cache and posture collectors (stdlib unittest).

    cd agent && python -m unittest tests.test_posture_dnscache -v
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import dns_cache as D        # noqa: E402
from collectors import posture as P          # noqa: E402

IPCONFIG = """
Windows IP Configuration

    api.openai.com
    ----------------------------------------
    Record Name . . . . . : api.openai.com
    Record Type . . . . . : 1
    Time To Live  . . . . : 45
    Data Length . . . . . : 4
    Section . . . . . . . : Answer
    A (Host) Record . . . : 162.159.140.245

    Record Name . . . . . : api.openai.com
    Record Type . . . . . : 1
    Section . . . . . . . : Answer
    A (Host) Record . . . : 172.66.0.243

    chatgpt.com
    ----------------------------------------
    Record Name . . . . . : chatgpt.com
    Record Type . . . . . : 5
    CNAME Record  . . . . : chatgpt.com.cdn.cloudflare.net

    Record Name . . . . . : chatgpt.com.cdn.cloudflare.net
    Record Type . . . . . : 28
    AAAA Record . . . . . : 2606:4700:4400::ac40:9bd1

    1.0.0.127.in-addr.arpa
    ----------------------------------------
    Record Name . . . . . : 1.0.0.127.in-addr.arpa.
    PTR Record  . . . . . : localhost
"""

# German Windows: labels differ, the layout is the same
IPCONFIG_DE = """
    claude.ai
    ----------------------------------------
    Eintragsname  . . . . : claude.ai
    Eintragstyp . . . . . : 1
    (Host-)A-Eintrag  . . : 160.79.104.10
"""

RESOLVECTL = """Scope protocol=dns interface=ens3

api.anthropic.com IN A 160.79.104.10
www.example.org. IN AAAA 2606:2800:21f:cb07:6820:80da:af6b:8b2c
example.org IN CNAME example.net
"""


class DnsCacheParse(unittest.TestCase):
    def test_ipconfig(self):
        self.assertEqual(D.parse_ipconfig(IPCONFIG), {
            "api.openai.com": {"162.159.140.245", "172.66.0.243"},
            "chatgpt.com": {"2606:4700:4400::ac40:9bd1"}})

    def test_ipconfig_localized(self):
        self.assertEqual(D.parse_ipconfig(IPCONFIG_DE), {"claude.ai": {"160.79.104.10"}})

    def test_get_dnsclientcache_json(self):
        one = json.dumps({"Entry": "api.anthropic.com", "Data": "160.79.104.10", "Type": 1, "Status": 0})
        self.assertEqual(D.parse_get_dnsclientcache(one), {"api.anthropic.com": {"160.79.104.10"}})
        many = json.dumps([{"Entry": "a.example.com", "Data": "1.2.3.4", "Status": 0},
                           {"Entry": "neg.example.com", "Data": "", "Status": 9003}])
        self.assertEqual(D.parse_get_dnsclientcache(many), {"a.example.com": {"1.2.3.4"}})

    def test_resolvectl(self):
        self.assertEqual(D.parse_resolvectl(RESOLVECTL), {
            "api.anthropic.com": {"160.79.104.10"},
            "www.example.org": {"2606:2800:21f:cb07:6820:80da:af6b:8b2c"}})


class DnsCacheCollector(unittest.TestCase):
    def test_emits_new_changed_and_periodic_only(self):
        sent = []
        cache = {"api.openai.com": {"162.159.140.245"}}
        c = D.DnsCacheCollector(lambda e, mi: sent.append(e), {"agent_name": "pc1"},
                                reader=lambda: (cache, "ipconfig"))
        self.assertEqual(c.poll_once(), 1)
        ev = sent[0]
        self.assertEqual((ev["category"], ev["action"], ev["network_dns_query"], ev["network_dns_response"]),
                         ("network", "dns_cache", "api.openai.com", ["162.159.140.245"]))
        self.assertEqual(c.poll_once(), 0)                  # unchanged → nothing
        cache["api.openai.com"] = {"172.66.0.243"}
        self.assertEqual(c.poll_once(), 1)                  # addresses changed
        c._reemit = 0
        self.assertEqual(c.poll_once(), 1)                  # periodic re-emit

    def test_unavailable_cache_is_quiet(self):
        sent = []
        c = D.DnsCacheCollector(lambda e, mi: sent.append(e), {}, reader=lambda: (None, "none"))
        self.assertEqual(c.poll_once(), 0)
        self.assertEqual(sent, [])


WIN_RAW = {
    "errors": {"securitycenter": "Invalid namespace"},
    "os": {"caption": "Microsoft Windows 11 Pro", "version": "10.0.22631", "build": "22631", "ubr": 4317,
           "display_version": "23H2", "product_type": 1, "domain_joined": False, "domain": "WORKGROUP"},
    "defender": {"am_service_enabled": True, "antivirus_enabled": True, "realtime_enabled": True,
                 "signature_age_days": 1, "running_mode": "Normal"},
    "av_products": [{"name": "Windows Defender", "state": 397568}],
    "firewall": [{"name": "Domain", "enabled": True}, {"name": "Private", "enabled": True}, {"name": "Public", "enabled": False}],
    "bitlocker": [{"mount": "C:", "volume_type": "OperatingSystem", "protection": "On", "status": "FullyEncrypted"}],
    "hotfix": {"count": 5, "latest_id": "KB5044285", "latest_installed": "2026-10-09T00:00:00Z"},
    "wu_history": {"latest": "2026-10-15T10:00:00Z", "latest_title": "2026-10 Cumulative Update"},
    "local_admins": [{"name": "PC1\\Administrator", "class": "User", "sid": "S-1-5-21-1-2-3-500"},
                     {"name": "PC1\\priya", "class": "User", "sid": "S-1-5-21-1-2-3-1001"},
                     {"name": "BANK\\Domain Admins", "class": "Group", "sid": "S-1-5-21-9-9-9-512"}],
    "builtin_accounts": [{"sid": "S-1-5-21-1-2-3-500", "enabled": False}, {"sid": "S-1-5-21-1-2-3-501", "enabled": False}],
    "secedit": {"MinimumPasswordLength": "8", "PasswordComplexity": "1", "MaximumPasswordAge": "42",
                "PasswordHistorySize": "24", "LockoutBadCount": "5", "LockoutDuration": "15"},
    "screen_lock": {"machine_inactivity_seconds": 600, "users": []},
    "rdp": {"enabled": True, "nla": True},
    "smb1": False,
    "usb": {"usbstor_start": 4},
    "time": {"service": "Running", "type": "NTP", "status": "Source: time.windows.com"},
}


class PostureNormalize(unittest.TestCase):
    def test_windows(self):
        p = P.normalize_windows(WIN_RAW)
        self.assertEqual(p["os"]["product_type"], "workstation")
        self.assertEqual(p["os"]["build"], "22631.4317")
        self.assertTrue(p["antivirus"]["protected"])
        self.assertFalse(p["firewall"]["enabled"])
        self.assertIn("Public=OFF", p["firewall"]["detail"])
        self.assertTrue(p["disk_encryption"]["system_volume_encrypted"])
        self.assertEqual(p["patching"]["last_patch_id"], "2026-10 Cumulative Update")   # newest of hotfix / WU history
        self.assertEqual(p["admins"]["non_builtin_users"], ["PC1\\priya"])
        self.assertEqual((p["password_policy"]["min_length"], p["password_policy"]["lockout_threshold"]), (8, 5))
        self.assertEqual(p["screen_lock"]["timeout_seconds"], 600)
        self.assertTrue(p["usb_storage"]["blocked"])
        self.assertTrue(p["time_sync"]["synchronized"])
        self.assertEqual(p["hardening"], {"smb1_enabled": False, "guest_enabled": False, "builtin_admin_enabled": False})
        self.assertEqual(p["errors"], {"securitycenter": "Invalid namespace"})

    def test_av_product_state(self):
        self.assertEqual(P._av_state(397568), (True, True))      # 0x061100 on, current
        self.assertEqual(P._av_state(393472), (False, True))     # 0x060100 off
        self.assertEqual(P._av_state(397584), (True, False))     # 0x061110 on, out of date

    def test_net_accounts_fallback(self):
        txt = ("Minimum password length:                              10\n"
               "Maximum password age (days):                          Unlimited\n"
               "Lockout threshold:                                    Never\n")
        self.assertEqual(P.parse_net_accounts(txt), {"min_length": 10, "max_age_days": 0, "lockout_threshold": 0})

    def test_collect_never_raises_and_has_schema(self):
        d = P.collect()
        self.assertEqual(d["schema"], 2)
        self.assertIn(d["os_family"], ("windows", "linux"))
        self.assertIn("collected_at", d)


if __name__ == "__main__":
    unittest.main()
