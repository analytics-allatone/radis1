"""Identity collectors (v9.1.1): AD event parsing from the documented XML / positional shapes, the
directory snapshot from cmdlet JSON, repadmin / dcdiag parsing, the account actions, PAM lines for
every facility, config drift + sudoers diff, account facts, authorized_keys, wtmp/btmp/lastlog and
the command registry.

    cd agent && python -m pytest tests/test_identity.py -q
"""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import ad_collector as AD        # noqa: E402
from collectors import pam_collector as PAM      # noqa: E402
from collectors import identity_commands         # noqa: E402,F401
from utils import commands as REG                # noqa: E402

NOW = datetime(2026, 11, 5, 12, 0, tzinfo=timezone.utc)

# Event 4728 as Get-WinEvent .ToXml() renders it (field names from Microsoft's event reference)
XML_4728 = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}"/>
<EventID>4728</EventID><Version>0</Version><Level>0</Level><Task>13826</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords>
<TimeCreated SystemTime="2026-11-05T11:42:10.1234567Z"/><EventRecordID>1198765</EventRecordID><Correlation/>
<Execution ProcessID="712" ThreadID="4120"/><Channel>Security</Channel><Computer>DC-02.corp.example.com</Computer><Security/></System>
<EventData><Data Name="MemberName">CN=svc-backup,OU=Service,DC=corp,DC=example,DC=com</Data><Data Name="MemberSid">S-1-5-21-1-2-3-1125</Data>
<Data Name="TargetUserName">Domain Admins</Data><Data Name="TargetDomainName">CORP</Data><Data Name="TargetSid">S-1-5-21-1-2-3-512</Data>
<Data Name="SubjectUserSid">S-1-5-21-1-2-3-1104</Data><Data Name="SubjectUserName">it.admin</Data><Data Name="SubjectDomainName">CORP</Data>
<Data Name="SubjectLogonId">0x3e7a1</Data><Data Name="PrivilegeList">-</Data></EventData></Event>"""

SNAPSHOT_JSON = {
    "source": "ActiveDirectory", "errors": {}, "taken_at": "2026-11-05T11:00:00Z",
    "domain": {"name": "corp.example.com", "netbios": "CORP", "sid": "S-1-5-21-1-2-3", "dn": "DC=corp,DC=example,DC=com", "forest": "corp.example.com",
               "domain_mode": "Windows2016Domain", "forest_mode": "Windows2016Forest",
               "fsmo": {"pdc": "DC-01.corp.example.com", "rid": "DC-01.corp.example.com", "infrastructure": "DC-01.corp.example.com",
                        "schema": "DC-02.corp.example.com", "naming": "DC-02.corp.example.com"}},
    "dcs": [{"name": "DC-01.corp.example.com", "ip": "10.20.0.1", "site": "HQ", "os": "Windows Server 2022", "gc": True, "read_only": False, "roles": ["PDCEmulator", "RIDMaster", "InfrastructureMaster"]},
            {"name": "DC-02.corp.example.com", "ip": "10.20.0.2", "site": "HQ", "os": "Windows Server 2022", "gc": True, "read_only": False, "roles": ["SchemaMaster", "DomainNamingMaster"]},
            {"name": "DC-03.corp.example.com", "ip": "10.30.0.1", "site": "DR", "os": "Windows Server 2019", "gc": False, "read_only": True, "roles": []}],
    "password_policy": {"min_length": 8, "max_age_days": 0, "min_age_days": 1, "history": 5, "complexity": True, "reversible": False,
                        "lockout_threshold": 0, "lockout_duration_min": 30, "lockout_window_min": 30},
    "fine_grained_policies": [{"name": "Admins-PSO", "precedence": 10, "min_length": 16, "max_age_days": 90, "lockout_threshold": 5, "complexity": True, "applies_to": ["CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=com"]}],
    "trusts": [{"name": "partner.example.net", "direction": "BiDirectional", "type": "Forest", "transitive": False, "forest_transitive": True, "sid_filtering": False, "selective_auth": False}],
    "krbtgt": {"password_last_set": "2024-01-10T08:00:00Z"},
    "adminsdholder": {"sddl": "O:DAG:DAD:PAI(A;;LCRPLORC;;;AU)(A;;CCDCLCSWRPWPLOCRSDRCWDWO;;;BA)"},
    "privileged_groups": {"Domain Admins": [{"name": "Administrator", "sid": "S-1-5-21-1-2-3-500", "class": "user"}, {"name": "it.admin", "sid": "S-1-5-21-1-2-3-1104", "class": "user"},
                                            {"name": "svc-backup", "sid": "S-1-5-21-1-2-3-1125", "class": "user"}],
                          "Enterprise Admins": [{"name": "Administrator", "sid": "S-1-5-21-1-2-3-500", "class": "user"}],
                          "Schema Admins": [], "Account Operators": [{"name": "temp.helpdesk", "sid": "S-1-5-21-1-2-3-1300", "class": "user"}]},
    "users_total": 6, "groups_total": 44,
    "users": [
        {"name": "Administrator", "sid": "S-1-5-21-1-2-3-500", "enabled": True, "last_logon": "2026-11-04T10:00:00Z", "pwd_last_set": "2024-02-01T00:00:00Z", "created": "2019-01-01T00:00:00Z",
         "pwd_never_expires": True, "reversible": False, "des_only": False, "no_preauth": False, "spn": [], "admin_count": 1, "locked": False, "pwd_not_required": False, "enc_types": None, "delegation": False},
        {"name": "it.admin", "sid": "S-1-5-21-1-2-3-1104", "enabled": True, "last_logon": "2026-11-05T09:00:00Z", "pwd_last_set": "2026-09-01T00:00:00Z", "created": "2020-01-01T00:00:00Z",
         "pwd_never_expires": False, "reversible": False, "des_only": False, "no_preauth": False, "spn": [], "admin_count": 1, "locked": False, "pwd_not_required": False, "enc_types": 24, "delegation": False},
        {"name": "svc-backup", "sid": "S-1-5-21-1-2-3-1125", "enabled": True, "last_logon": "2026-05-01T09:00:00Z", "pwd_last_set": "2023-01-01T00:00:00Z", "created": "2020-01-01T00:00:00Z",
         "pwd_never_expires": True, "reversible": False, "des_only": False, "no_preauth": False, "spn": ["MSSQLSvc/db-01.corp.example.com:1433"], "admin_count": 1, "locked": False, "pwd_not_required": False, "enc_types": 4, "delegation": True},
        {"name": "r.sharma", "sid": "S-1-5-21-1-2-3-2001", "enabled": True, "last_logon": "2026-11-05T08:00:00Z", "pwd_last_set": "2026-04-08T00:00:00Z", "created": "2021-01-01T00:00:00Z",
         "pwd_never_expires": False, "reversible": False, "des_only": False, "no_preauth": True, "spn": [], "admin_count": 0, "locked": True, "pwd_not_required": False, "enc_types": None, "delegation": False},
        {"name": "old.user", "sid": "S-1-5-21-1-2-3-2002", "enabled": False, "last_logon": "2024-11-05T08:00:00Z", "pwd_last_set": "2024-04-08T00:00:00Z", "created": "2021-01-01T00:00:00Z",
         "pwd_never_expires": False, "reversible": False, "des_only": False, "no_preauth": False, "spn": [], "admin_count": 0, "locked": False, "pwd_not_required": False, "enc_types": None, "delegation": False},
        {"name": "krbtgt", "sid": "S-1-5-21-1-2-3-502", "enabled": False, "last_logon": None, "pwd_last_set": "2024-01-10T08:00:00Z", "created": "2019-01-01T00:00:00Z",
         "pwd_never_expires": False, "reversible": False, "des_only": False, "no_preauth": False, "spn": ["kadmin/changepw"], "admin_count": 1, "locked": False, "pwd_not_required": False, "enc_types": None, "delegation": False},
    ],
    "computers_total": 3,
    "computers": [{"name": "FIN-PC-07", "sid": "S-1-5-21-1-2-3-3001", "os": "Windows 11 Pro", "os_version": "10.0 (22631)", "last_logon": "2026-11-05T07:00:00Z", "pwd_last_set": "2026-10-01T00:00:00Z", "enabled": True, "created": "2023-01-01T00:00:00Z", "delegation": False},
                  {"name": "OLD-SRV-01", "sid": "S-1-5-21-1-2-3-3002", "os": "Windows Server 2008 R2 Standard", "os_version": "6.1 (7601)", "last_logon": "2026-01-05T07:00:00Z", "pwd_last_set": "2025-10-01T00:00:00Z", "enabled": True, "created": "2015-01-01T00:00:00Z", "delegation": False},
                  {"name": "DC-01", "sid": "S-1-5-21-1-2-3-1000", "os": "Windows Server 2022 Standard", "os_version": "10.0 (20348)", "last_logon": "2026-11-05T11:00:00Z", "pwd_last_set": "2026-10-20T00:00:00Z", "enabled": True, "created": "2022-01-01T00:00:00Z", "delegation": True}],
    "replication": [{"partner": "CN=NTDS Settings,CN=DC-01,CN=Servers,CN=HQ,CN=Sites,CN=Configuration,DC=corp,DC=example,DC=com", "partition": "DC=corp,DC=example,DC=com",
                     "last_success": "2026-11-05T10:58:00Z", "last_attempt": "2026-11-05T10:58:00Z", "last_result": 0, "consecutive_failures": 0},
                    {"partner": "CN=NTDS Settings,CN=DC-03,CN=Servers,CN=DR,CN=Sites,CN=Configuration,DC=corp,DC=example,DC=com", "partition": "DC=corp,DC=example,DC=com",
                     "last_success": "2026-11-05T10:18:00Z", "last_attempt": "2026-11-05T10:58:00Z", "last_result": 1722, "consecutive_failures": 4}],
    "dcdiag": "         ......................... DC-01 failed test Replications\n         ......................... DC-01 failed test SysVolCheck\n",
    "sysvol": {"engine": "DFSR", "state": 4, "state_text": "Normal"},
    "dns_scavenging": {"enabled": False, "interval_hours": 0, "last_run": None},
    "gpos": [{"name": "Default Domain Policy", "id": "{31B2F340-016D-11D2-945F-00C04FB984F9}", "modified": "2026-11-05T09:30:00Z", "created": "2019-01-01T00:00:00Z", "computer_version": 12, "user_version": 3, "status": "AllSettingsEnabled"},
             {"name": "Workstations-Baseline", "id": "{A1B2C3D4-0000-0000-0000-000000000001}", "modified": "2026-01-05T09:30:00Z", "created": "2021-01-01T00:00:00Z", "computer_version": 40, "user_version": 2, "status": "AllSettingsEnabled"}],
}

REPADMIN_CSV = """showrepl_COLUMNS,Destination DSA Site,Destination DSA,Naming Context,Source DSA Site,Source DSA,Transport Type,Number of Failures,Last Failure Time,Last Success Time,Last Failure Status
showrepl_INFO,HQ,DC-02,"DC=corp,DC=example,DC=com",HQ,DC-01,RPC,0,0,2026-11-05 10:58:00,0
showrepl_INFO,HQ,DC-02,"DC=corp,DC=example,DC=com",DR,DC-03,RPC,4,2026-11-05 10:58:00,2026-11-05 10:18:00,1722
"""


class AdEvents(unittest.TestCase):
    def test_xml_4728_privileged_group_add(self):
        ev = AD.parse_xml_event(XML_4728, domain="corp.example.com")
        self.assertEqual(ev["category"], "ad_event")
        self.assertEqual(ev["identity_category"], "group")
        self.assertEqual(ev["action"], "member_added")
        self.assertEqual(ev["target_group"], "Domain Admins")
        self.assertEqual(ev["target_user"], "CN=svc-backup,OU=Service,DC=corp,DC=example,DC=com")
        self.assertEqual(ev["subject_user"], "it.admin")
        self.assertEqual(ev["computer"], "DC-02.corp.example.com")
        self.assertEqual(ev["record_number"], 1198765)
        self.assertTrue(ev["privileged"])
        self.assertEqual(ev["detail"]["privileged_group"], "Domain Admins")
        self.assertEqual(ev["severity"], "critical")
        self.assertTrue(ev["timestamp"].startswith("2026-11-05T11:42:10"))

    def test_privileged_by_sid_even_when_localised(self):
        self.assertEqual(AD.is_privileged_group("Domänen-Admins", "S-1-5-21-1-2-3-512"), "Domain Admins")
        self.assertEqual(AD.is_privileged_group("CORP\\DnsAdmins"), "DnsAdmins")
        self.assertIsNone(AD.is_privileged_group("Finance-Reports", "S-1-5-21-1-2-3-4711"))

    def test_strings_4740_lockout(self):
        ev = AD.parse_strings(4740, ["r.sharma", "FIN-PC-07", "S-1-5-21-1-2-3-2001", "S-1-5-18", "DC-01$", "CORP", "0x3e7"], "2026-11-05T10:00:00Z", 55, "DC-01")
        self.assertEqual(ev["action"], "lockout")
        self.assertEqual(ev["target_user"], "r.sharma")
        self.assertEqual(ev["detail"]["caller_computer"], "FIN-PC-07")
        self.assertEqual(ev["username"], "r.sharma")

    def test_4771_preauth_failed_bad_password_and_rc4(self):
        ev = AD.parse_event_data(4771, {"TargetUserName": "r.sharma", "TargetSid": "S-1-5-21-1-2-3-2001", "ServiceName": "krbtgt/CORP",
                                        "TicketOptions": "0x40810010", "Status": "0x18", "PreAuthType": "2", "IpAddress": "::ffff:10.20.5.44",
                                        "IpPort": "51234"}, "2026-11-05T10:00:00Z")
        self.assertEqual(ev["outcome"], "failure")
        self.assertTrue(ev["detail"]["bad_password"])
        self.assertEqual(ev["source_ip"], "10.20.5.44")
        self.assertEqual(ev["auth_source_ip"], "10.20.5.44")
        self.assertEqual(ev["detail"]["status_text"], "bad password")

    def test_4768_without_preauth_is_asrep_roastable(self):
        ev = AD.parse_event_data(4768, {"TargetUserName": "svc-legacy", "TargetDomainName": "CORP", "ServiceName": "krbtgt", "Status": "0x0",
                                        "TicketEncryptionType": "0x17", "PreAuthType": "0", "IpAddress": "10.1.1.1"}, "2026-11-05T10:00:00Z")
        self.assertTrue(ev["detail"]["asrep_roastable"])
        self.assertTrue(ev["detail"]["rc4"])
        self.assertEqual(ev["severity"], "high")

    def test_4769_rc4_user_spn_is_kerberoast_candidate(self):
        ev = AD.parse_event_data(4769, {"TargetUserName": "r.sharma@CORP", "ServiceName": "svc-backup", "TicketEncryptionType": "0x17", "Status": "0x0",
                                        "IpAddress": "10.1.1.1"}, "2026-11-05T10:00:00Z")
        self.assertTrue(ev["detail"]["kerberoast_candidate"])
        ev2 = AD.parse_event_data(4769, {"TargetUserName": "r.sharma@CORP", "ServiceName": "FIN-PC-07$", "TicketEncryptionType": "0x12", "Status": "0x0"}, "2026-11-05T10:00:00Z")
        self.assertNotIn("kerberoast_candidate", ev2["detail"])

    def test_4662_dcsync_vs_dc_machine_account(self):
        props = "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2} {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"
        ev = AD.parse_event_data(4662, {"SubjectUserName": "r.sharma", "SubjectDomainName": "CORP", "ObjectServer": "DS", "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}",
                                        "ObjectName": "%{d4a1b2c3-...}", "OperationType": "Object Access", "AccessMask": "0x100", "Properties": props}, "2026-11-05T10:00:00Z")
        self.assertTrue(ev["detail"]["dcsync"])
        self.assertEqual(ev["severity"], "critical")
        self.assertEqual(ev["action"], "replication_access")
        ev2 = AD.parse_event_data(4662, {"SubjectUserName": "DC-02$", "ObjectName": "x", "Properties": props}, "2026-11-05T10:00:00Z")
        self.assertEqual(ev2["severity"], "info")
        self.assertIsNone(AD.parse_event_data(4662, {"SubjectUserName": "x", "Properties": "{nothing}"}, "2026-11-05T10:00:00Z"))

    def test_5136_gpo_change(self):
        ev = AD.parse_event_data(5136, {"SubjectUserName": "it.admin", "ObjectDN": "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=corp,DC=example,DC=com",
                                        "ObjectClass": "groupPolicyContainer", "AttributeLDAPDisplayName": "versionNumber", "AttributeValue": "786444",
                                        "OperationType": "%%14674"}, "2026-11-05T09:30:00Z")
        self.assertEqual(ev["action"], "gpo_modified")
        self.assertTrue(ev["detail"]["gpo"])
        self.assertEqual(ev["detail"]["gpo_guid"], "{31b2f340-016d-11d2-945f-00c04fb984f9}")
        self.assertEqual(ev["detail"]["operation"], "value added")

    def test_policy_events(self):
        ev = AD.parse_event_data(4719, {"SubjectUserName": "it.admin", "CategoryId": "%%8274", "SubcategoryId": "%%14080", "AuditPolicyChanges": "%%8449"}, "2026-11-05T10:00:00Z")
        self.assertTrue(ev["detail"]["removed"])
        self.assertEqual(ev["severity"], "critical")
        ev = AD.parse_event_data(1102, {"SubjectUserName": "it.admin"}, "2026-11-05T10:00:00Z")
        self.assertEqual(ev["action"], "log_cleared")
        self.assertIsNone(AD.parse_event_data(4624, {"TargetUserName": "x"}, "2026-11-05T10:00:00Z"))

    def test_4738_uac_flags(self):
        ev = AD.parse_event_data(4738, {"TargetUserName": "svc-x", "SubjectUserName": "it.admin", "UserAccountControl": "%%2089", "SamAccountName": "-"}, "2026-11-05T10:00:00Z")
        self.assertEqual(ev["severity"], "high")
        self.assertIn("2089", ev["detail"]["uac_flags"])


class AdSnapshot(unittest.TestCase):
    def test_build_snapshot(self):
        snap = AD.build_snapshot(json.loads(json.dumps(SNAPSHOT_JSON)), now=NOW)
        s = snap["summary"]
        self.assertEqual(snap["domain"], "corp.example.com")
        self.assertEqual(s["fsmo"]["pdc"], "DC-01.corp.example.com")
        self.assertEqual(s["dcs"]["count"], 3)
        self.assertEqual(s["dcs"]["read_only"], 1)
        self.assertEqual(s["privileged_groups"]["Domain Admins"], 3)
        self.assertEqual(s["privileged_accounts"], 4)
        u = s["users"]
        self.assertEqual(u["total"], 6)
        self.assertEqual(u["stale"], 1)                       # svc-backup (enabled, last logon May)
        self.assertEqual(u["privileged_stale"], 1)
        self.assertEqual(u["no_preauth"], 1)                  # r.sharma
        self.assertEqual(u["spn"], 1)                         # svc-backup (krbtgt excluded, disabled)
        self.assertEqual(u["locked"], 1)
        self.assertEqual(u["rc4_only"], 1)                    # svc-backup enc_types 4
        self.assertEqual(u["pwd_never_expires"], 2)
        self.assertEqual(u["delegation"], 1)
        by = {(o["kind"], o["name"]): o for o in snap["objects"]}
        self.assertIn("kerberoastable", by[("user", "svc-backup")]["findings"])
        self.assertIn("privileged_stale", by[("user", "svc-backup")]["findings"])
        self.assertIn("asrep_roastable", by[("user", "r.sharma")]["findings"])
        self.assertIn("locked", by[("user", "r.sharma")]["findings"])
        self.assertNotIn(("user", "krbtgt"), by)
        self.assertIn("unsupported_os", by[("computer", "OLD-SRV-01")]["findings"])
        self.assertIn("stale", by[("computer", "OLD-SRV-01")]["findings"])
        self.assertEqual(s["computers"]["old_os"], 1)
        self.assertIn("sid_filtering_off", by[("trust", "partner.example.net")]["findings"])
        self.assertIn("modified_recently", by[("gpo", "Default Domain Policy")]["findings"])
        self.assertEqual(s["gpos"]["modified_7d"], 1)
        self.assertEqual(set(s["password_policy"]["findings"]), {"min_length_below_14", "no_lockout", "max_age_over_365_or_never", "history_below_12"})
        self.assertEqual(s["krbtgt"]["age_days"], (NOW - datetime(2024, 1, 10, 8, tzinfo=timezone.utc)).days)
        self.assertEqual(s["replication"]["partners"], 2)
        self.assertEqual(s["replication"]["failing"], 1)
        self.assertEqual(s["replication"]["max_consecutive_failures"], 4)
        self.assertEqual(s["dcdiag"]["failed_tests"], ["Replications", "SysVolCheck"])
        self.assertFalse(s["dcdiag"]["ok"])
        self.assertEqual(s["findings"]["privileged"], 3)
        self.assertEqual(s["adminsdholder"]["aces"], 2)
        self.assertEqual(by[("group", "Schema Admins")]["attributes"]["member_count"], 0)

    def test_repadmin_csv_fallback_and_dcdiag(self):
        rows = AD.parse_repadmin_csv(REPADMIN_CSV)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]["partner"], "DC-03")
        self.assertEqual(rows[1]["consecutive_failures"], 4)
        self.assertEqual(rows[1]["last_result"], 1722)
        raw = {"domain": {"name": "x.local"}, "repadmin": REPADMIN_CSV, "users": [], "dcdiag": ""}
        s = AD.build_snapshot(raw, now=NOW)["summary"]
        self.assertEqual(s["replication"]["failing"], 1)
        self.assertTrue(s["dcdiag"]["ok"])
        self.assertEqual(AD.parse_dcdiag("")["failed_tests"], [])

    def test_powershell_date_shape(self):
        self.assertEqual(AD._dt("/Date(1762340400000)/").year, 2025)
        self.assertIsNone(AD._dt("garbage"))
        self.assertEqual(AD._enc_names(24), ["AES128", "AES256"])
        self.assertEqual(AD._enc_names(4), ["RC4"])
        self.assertIsNone(AD._enc_names(None))


class AdActions(unittest.TestCase):
    def test_account_action_with_fake_runner(self):
        seen = {}

        def runner(script, env):
            seen["script"] = script
            seen["env"] = env
            return 0, 'WARNING: x\n{"ok":true,"user":"r.sharma","dn":"CN=r.sharma,OU=Users,DC=corp","enabled":false,"locked":false,"pwd_last_set":null,"was_enabled":true}'
        res = AD.account_action("disable", {"user": "r.sharma"}, runner=runner)
        self.assertTrue(res["success"])
        self.assertEqual(res["action"], "disable")
        self.assertFalse(res["enabled"])
        self.assertTrue(res["was_enabled"])
        self.assertIn("Disable-ADAccount", seen["script"])
        self.assertEqual(seen["env"]["GLX_USER"], "r.sharma")
        self.assertNotIn("r.sharma", seen["script"])          # the user travels in the environment, not the script

    def test_reset_password_never_in_script_or_error(self):
        seen = {}

        def runner(script, env):
            seen.update(script=script, env=env)
            return 1, "Set-ADAccountPassword : The password does not meet the length, complexity, or history requirement of the domain.\n"
        res = AD.account_action("reset_password", {"user": "r.sharma", "new_password": "Str0ng-Pass-2026!"}, runner=runner)
        self.assertFalse(res["success"])
        self.assertNotIn("Str0ng", seen["script"])
        self.assertNotIn("Str0ng", res["error"])
        self.assertEqual(seen["env"]["GLX_MUSTCHANGE"], "1")
        self.assertIn("ChangePasswordAtLogon", seen["script"])
        short = AD.account_action("reset_password", {"user": "r.sharma", "new_password": "short"}, runner=runner)
        self.assertFalse(short["success"])

    def test_validation(self):
        self.assertFalse(AD.account_action("disable", {"user": "bad user; rm"}, runner=lambda s, e: (0, "{}"))["success"])
        self.assertFalse(AD.account_action("nuke", {"user": "x"}, runner=lambda s, e: (0, "{}"))["success"])
        if sys.platform != "win32":
            self.assertIn("Windows", AD.account_action("disable", {"user": "x"})["error"])
            self.assertEqual(AD.detect_role()["role"], "not_windows")
            self.assertFalse(AD.snapshot_now()["success"])

    def test_registry(self):
        REG.load()
        for name in ("ad_snapshot", "ad_disable_user", "ad_enable_user", "ad_unlock_user", "ad_reset_password", "pam_snapshot", "identity_status"):
            self.assertIn(name, REG.REGISTRY, name)
        st = REG.REGISTRY["identity_status"]({})
        self.assertTrue(st["success"])
        self.assertIn("ad", st)


# ── PAM ────────────────────────────────────────────────────────────────────
LINES = {
    "ssh_ok": "Nov  5 10:01:02 erp-app-01 sshd[2211]: Accepted publickey for deploy from 10.20.5.9 port 50322 ssh2: ED25519 SHA256:abc",
    "ssh_root": "Nov  5 13:22:00 erp-app-01 sshd[2299]: Accepted password for root from 203.0.113.9 port 40001 ssh2",
    "ssh_fail": "Nov  5 02:14:01 web-02 sshd[911]: Failed password for invalid user admin from 198.51.100.7 port 4444 ssh2",
    "ssh_invalid": "Nov  5 02:14:00 web-02 sshd[911]: Invalid user admin from 198.51.100.7 port 4444",
    "sudo_ok": "Nov  5 13:58:10 erp-app-01 sudo:   oracle : TTY=pts/1 ; PWD=/home/oracle ; USER=root ; COMMAND=/bin/su - oracle",
    "sudo_fail": "Nov  5 13:59:10 erp-app-01 sudo:   bob : 3 incorrect password attempts ; TTY=pts/2 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/bash",
    "sudo_denied": "Nov  5 14:00:10 erp-app-01 sudo:   bob : user NOT in sudoers ; TTY=pts/2 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/ls",
    "sudo_pam": "Nov  5 14:01:10 erp-app-01 sudo: pam_unix(sudo:auth): authentication failure; logname=bob uid=1001 euid=0 tty=/dev/pts/2 ruser=bob rhost=  user=bob",
    "su_ok": "Nov  5 14:02:10 db-02 su[3000]: (to oracle) app-user on pts/0",
    "su_ok_rhel": "Nov  5 14:02:11 db-02 su[3001]: Successful su for root by app-user",
    "su_fail": "Nov  5 14:03:10 db-02 su[3002]: FAILED SU (to root) app-user on pts/0",
    "login_fail": "Nov  5 14:04:10 db-02 login[777]: FAILED LOGIN (2) on '/dev/tty1' FOR 'root', Authentication failure",
    "login_ok": "Nov  5 14:05:10 db-02 login[778]: ROOT LOGIN ON tty1",
    "cron_open": "Nov  5 14:10:01 db-02 CRON[800]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)",
    "cron_close": "Nov  5 14:10:05 db-02 CRON[800]: pam_unix(cron:session): session closed for user root",
    "gdm_open": "Nov  5 14:11:01 ws-01 gdm-password][900]: pam_unix(gdm-password:session): session opened for user alice(uid=1000) by (uid=0)",
    "sshd_open": "Nov  5 14:12:01 erp-app-01 sshd[2400]: pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)",
    "vsftpd_fail": "Nov  5 14:13:01 ftp-01 vsftpd[1200]: pam_unix(vsftpd:auth): authentication failure; logname= uid=0 euid=0 tty=ftp ruser=anon rhost=198.51.100.9  user=anon",
    "polkit": "Nov  5 14:14:01 ws-01 polkitd[500]: pam_unix(polkit-1:auth): authentication failure; logname= uid=1000 euid=0 tty= ruser=alice rhost=  user=alice",
    "cockpit": "Nov  5 14:15:01 web-01 cockpit-session[1300]: pam_sss(cockpit:auth): authentication failure; logname= uid=0 euid=0 tty= ruser= rhost=10.1.1.5 user=bob",
    "faillock": "Nov  5 14:16:01 web-01 sshd[1400]: pam_faillock(sshd:auth): Consecutive login failures for user bob account temporarily locked",
    "useradd": "Nov  5 14:17:01 db-02 useradd[1500]: new user: name=backdoor, UID=0, GID=0, home=/root, shell=/bin/bash",
    "gpasswd": "Nov  5 14:18:01 db-02 gpasswd[1600]: user app-user added by root to group wheel",
    "usermod": "Nov  5 14:18:02 db-02 usermod[1601]: add 'bob' to group 'sudo'",
    "passwd": "Nov  5 14:19:01 db-02 passwd[1700]: pam_unix(passwd:chauthtok): password changed for alice",
    "expired": "Nov  5 14:20:01 db-02 sshd[1800]: pam_unix(sshd:account): account carol has expired (account expired)",
    "journal": json.dumps({"__REALTIME_TIMESTAMP": "1762350000000000", "_HOSTNAME": "web-03", "SYSLOG_IDENTIFIER": "sshd", "_PID": "42",
                           "MESSAGE": "Failed password for root from 198.51.100.8 port 2222 ssh2"}),
    "rfc3339": "2026-11-05T14:21:01.123456+05:30 web-04 sshd[50]: Accepted password for alice from 10.0.0.5 port 1 ssh2",
}


def one(key, tracker=None):
    evs = PAM.parse_pam_line(LINES[key], tracker, now=NOW)
    assert len(evs) == 1, (key, evs)
    return evs[0]


class PamLines(unittest.TestCase):
    def test_sshd(self):
        ev = one("ssh_ok")
        self.assertEqual((ev["category"], ev["identity_category"], ev["action"], ev["outcome"]), ("pam_event", "pam_auth", "login", "success"))
        self.assertEqual(ev["detail"]["method"], "publickey")
        self.assertEqual(ev["source_ip"], "10.20.5.9")
        self.assertEqual(ev["auth_source_ip"], "10.20.5.9")
        self.assertEqual(ev["computer"], "erp-app-01")
        self.assertEqual(ev["process_pid"], 2211)
        root = one("ssh_root")
        self.assertTrue(root["detail"]["root"])
        self.assertEqual(root["severity"], "medium")
        fail = one("ssh_fail")
        self.assertEqual(fail["outcome"], "failure")
        self.assertTrue(fail["detail"]["invalid_user"])
        self.assertEqual(one("ssh_invalid")["detail"]["reason"], "invalid user")

    def test_sudo(self):
        ok = one("sudo_ok")
        self.assertEqual((ok["identity_category"], ok["action"], ok["outcome"]), ("sudo", "sudo", "success"))
        self.assertEqual(ok["subject_user"], "oracle")
        self.assertEqual(ok["detail"]["command"], "/bin/su - oracle")
        self.assertTrue(ok["detail"]["to_root"])
        self.assertEqual(one("sudo_fail")["detail"]["attempts"], 3)
        self.assertEqual(one("sudo_denied")["action"], "sudo_denied")
        self.assertEqual(one("sudo_pam")["action"], "sudo_auth_failed")

    def test_su_login(self):
        self.assertEqual(one("su_ok")["target_user"], "oracle")
        r = one("su_ok_rhel")
        self.assertTrue(r["detail"]["to_root"])
        self.assertEqual(r["subject_user"], "app-user")
        self.assertEqual(one("su_fail")["action"], "su_failed")
        lf = one("login_fail")
        self.assertEqual(lf["target_user"], "root")
        self.assertEqual(lf["detail"]["attempt"], 2)
        lo = one("login_ok")
        self.assertEqual(lo["target_user"], "root")
        self.assertEqual(lo["detail"]["method"], "console")

    def test_sessions_by_facility(self):
        t = PAM.SessionTracker()
        c = one("cron_open", t)
        self.assertEqual(c["detail"]["service"], "cron")
        self.assertTrue(c["detail"]["non_interactive"])
        self.assertEqual(c["severity"], "info")            # root through cron is normal
        cl = one("cron_close", t)
        self.assertEqual(cl["detail"]["duration_s"], 4)
        g = one("gdm_open", t)
        self.assertEqual(g["detail"]["service"], "gdm-password")
        self.assertTrue(g["detail"]["interactive"])
        s = one("sshd_open", t)
        self.assertEqual(s["severity"], "medium")          # interactive root session

    def test_other_facilities(self):
        v = one("vsftpd_fail")
        self.assertEqual(v["detail"]["service"], "vsftpd")
        self.assertEqual(v["source_ip"], "198.51.100.9")
        self.assertEqual(one("polkit")["detail"]["service"], "polkit-1")
        c = one("cockpit")
        self.assertEqual(c["detail"]["module"], "pam_sss")
        self.assertEqual(c["target_user"], "bob")
        fl = one("faillock")
        self.assertEqual(fl["action"], "account_locked")
        self.assertTrue(fl["detail"]["lockout"])

    def test_accounts(self):
        u = one("useradd")
        self.assertEqual(u["severity"], "critical")
        self.assertTrue(u["detail"]["uid0"])
        g = one("gpasswd")
        self.assertEqual((g["target_group"], g["subject_user"]), ("wheel", "root"))
        self.assertTrue(g["detail"]["sudo_group"])
        self.assertTrue(one("usermod")["detail"]["sudo_group"])
        self.assertEqual(one("passwd")["action"], "password_changed")
        self.assertEqual(one("expired")["action"], "account_expired")

    def test_journald_and_rfc3339(self):
        j = one("journal")
        self.assertEqual(j["computer"], "web-03")
        self.assertEqual(j["target_user"], "root")
        self.assertEqual(j["timestamp"][:19], "2025-11-05T13:40:00")
        r = one("rfc3339")
        self.assertEqual(r["timestamp"][:19], "2026-11-05T08:51:01")
        self.assertEqual(PAM.parse_pam_line("", None), [])
        self.assertEqual(PAM.parse_pam_line("Nov  5 14:21:01 web-04 systemd[1]: Started session 5", None), [])


SUDOERS = "root ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL) ALL\nDefaults env_reset\n"
PAMD_SSHD = "auth required pam_sepermit.so\nauth substack password-auth\nauth include postlogin\naccount required pam_nologin.so\n"
PAMD_SYSAUTH = "auth required pam_env.so\nauth required pam_faillock.so preauth silent deny=5\nauth sufficient pam_unix.so nullok try_first_pass\nauth required pam_deny.so\npassword requisite pam_pwquality.so minlen=8\n"


class PamConfig(unittest.TestCase):
    def test_analyse_and_sudoers(self):
        contents = {"/etc/pam.d/sshd": PAMD_SSHD, "/etc/pam.d/system-auth": PAMD_SYSAUTH, "/etc/sudoers": SUDOERS,
                    "/etc/sudoers.d/app": "app-user ALL=(ALL) NOPASSWD:ALL\n", "/etc/login.defs": "PASS_MAX_DAYS 99999\nENCRYPT_METHOD SHA512\n",
                    "/etc/security/access.conf": "+ : ALL : ALL\n"}
        ids = {f["id"] for f in PAM.analyse_config(contents)}
        self.assertEqual(ids, {"nullok", "minlen_below_12", "nopasswd_sudo", "pass_max_days_over_365", "access_conf_allow_all"})
        sud = PAM.parse_sudoers(contents)
        self.assertEqual(sud["who"], ["%wheel", "app-user", "root"])
        self.assertEqual(len(sud["nopasswd"]), 1)
        no_lock = PAM.analyse_config({"/etc/pam.d/sshd": PAMD_SSHD})
        self.assertIn("no_faillock", {f["id"] for f in no_lock})
        permit = PAM.analyse_config({"/etc/pam.d/su": "auth sufficient pam_permit.so\n"})
        self.assertIn("pam_permit_in_auth", {f["id"] for f in permit})

    def test_diff_redacts(self):
        old = {"/etc/pam.d/sshd": PAMD_SSHD}
        new = {"/etc/pam.d/sshd": PAMD_SSHD.replace("pam_sepermit", "pam_permit") + "auth optional pam_exec.so password=hunter2\n", "/etc/sudoers.d/app": "x ALL=(ALL) ALL\n"}
        ch = PAM.diff_config(old, new)
        self.assertEqual({c["path"]: c["kind"] for c in ch}, {"/etc/pam.d/sshd": "modified", "/etc/sudoers.d/app": "added"})
        d = next(c for c in ch if c["path"] == "/etc/pam.d/sshd")["diff"]
        self.assertIn("<redacted>", d)
        self.assertNotIn("hunter2", d)
        self.assertEqual(PAM.diff_config(old, old), [])

    def test_account_facts(self):
        passwd = "root:x:0:0:root:/root:/bin/bash\nbin:x:1:1:bin:/bin:/sbin/nologin\nbackdoor:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nsvc:x:900:900::/opt/svc:/bin/bash\nempty:x:1001:1001::/home/empty:/bin/bash\n"
        today = int(NOW.timestamp() // 86400)
        shadow = f"root:$6$x:{today - 400}:0:99999:7:::\nalice:$6$y:{today - 211}:0:90:7:::\nempty::{today - 1}:0:99999:7:::\nsvc:!!:{today}:0:99999:7:::\n"
        f = PAM.account_facts(passwd, shadow, NOW)
        self.assertEqual(f["uid0_extra"], ["backdoor"])
        self.assertEqual(f["empty_password"], ["empty"])
        self.assertIn("root", f["no_expiry"])
        self.assertEqual(f["system_with_shell"], ["svc"])
        alice = next(a for a in f["accounts"] if a["name"] == "alice")
        self.assertEqual(alice["last_password_change_days"], 211)
        self.assertEqual(alice["max_days"], 90)
        self.assertFalse(alice["no_expiry"])
        self.assertTrue(PAM.account_facts(passwd, None, NOW)["shadow_readable"] is False)

    def test_build_snapshot_summary(self):
        passwd = "root:x:0:0:root:/root:/bin/bash\n"
        snap = PAM.build_snapshot({"/etc/sudoers": SUDOERS}, {}, passwd, None, "wheel:x:10:alice,bob\n",
                                  {"tool": "faillock", "deny": 3, "users": {"bob": {"failures": 3, "locked": True}}}, NOW,
                                  ssh_keys={"users": {"root": {"path": "/root/.ssh/authorized_keys", "keys": [{"type": "ssh-dss", "fingerprint": "SHA256:x", "comment": ""}]}}, "errors": {}},
                                  logins={"last": [{"user": "root"}], "failed": [{"user": "x"}, {"user": "x"}], "failed_by_user": {"x": 2}, "never_logged_in": ["bin"], "lastlog": [], "errors": {}})
        s = snap["summary"]
        self.assertEqual(s["locked_out"], 1)
        self.assertEqual(s["sudo_group_members"], 2)
        self.assertEqual(s["ssh_keys"], 1)
        self.assertEqual(s["failed_logins_btmp"], 2)
        self.assertIn("ssh_dsa_key", {f["id"] for f in snap["findings"]})
        self.assertIn("root_authorized_keys", {f["id"] for f in snap["findings"]})
        self.assertIn("shadow_unreadable", {f["id"] for f in snap["findings"]})
        self.assertEqual(snap["logins"]["never_logged_in"], ["bin"])


ED25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGxz0jSo7pDwcXuW9c0oY7a7h1T4kQ0jzjxb1wHt3jZL deploy@ci"
RSA_1024 = ("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC5ZQmW8oF8w9ZV3x1hBf5s9iXb8y0W6K1J3mYQ2b3Yd3wq9c1lS9mB8Q0mYh5r6t2S7w0hq3VdMKYJ7E3t9x"
            "0kT6I1d6o3Y7yM0YtFvK8a3Q1oP2Z4XwQeQ8wA0zW8nJ3d6o9Yb1T4r2Yk3x5V0hQ8zJ6M2YtJ1aQ== old@box")


class SshKeysAndLogins(unittest.TestCase):
    def test_parse_authorized_keys(self):
        text = f"# comment\n{ED25519}\nfrom=\"10.0.0.0/8\",command=\"/usr/bin/backup\" {ED25519.replace('deploy@ci', 'restricted')}\n{RSA_1024}\ngarbage line\n"
        keys = PAM.parse_authorized_keys(text)
        self.assertEqual(len(keys), 3)
        self.assertEqual(keys[0]["type"], "ssh-ed25519")
        self.assertTrue(keys[0]["fingerprint"].startswith("SHA256:"))
        self.assertEqual(keys[0]["comment"], "deploy@ci")
        self.assertTrue(keys[1]["restricted"])
        self.assertEqual(keys[1]["fingerprint"], keys[0]["fingerprint"])
        self.assertEqual(keys[2]["type"], "ssh-rsa")
        self.assertLessEqual(keys[2].get("bits", 0), 2048)
        self.assertNotIn("AAAA", json.dumps(keys))            # no key material kept

    def test_diff_authorized_keys_and_collect(self):
        before = {"users": {"deploy": {"path": "/home/deploy/.ssh/authorized_keys", "keys": PAM.parse_authorized_keys(ED25519)}}}
        after = {"users": {"deploy": {"path": "/home/deploy/.ssh/authorized_keys", "keys": PAM.parse_authorized_keys(ED25519 + "\n" + RSA_1024)},
                           "oracle": {"path": "/home/oracle/.ssh/authorized_keys", "keys": PAM.parse_authorized_keys(ED25519)}}}
        added = PAM.diff_authorized_keys(before, after)
        self.assertEqual(sorted((a["user"], a["type"]) for a in added), [("deploy", "ssh-rsa"), ("oracle", "ssh-ed25519")])
        self.assertEqual(PAM.diff_authorized_keys(None, after), [])
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "u", ".ssh"))
            with open(os.path.join(d, "u", ".ssh", "authorized_keys"), "w") as f:
                f.write(ED25519 + "\n")
            res = PAM.collect_authorized_keys(f"u:x:1000:1000::{os.path.join(d, 'u')}:/bin/bash\nnone:x:1001:1001::{os.path.join(d, 'none')}:/bin/bash\n")
            self.assertEqual(list(res["users"]), ["u"])
            self.assertEqual(len(res["users"]["u"]["keys"]), 1)

    def test_parse_last_and_lastlog(self):
        text = ("root     pts/0        203.0.113.9      Thu Nov  5 13:22:00 2026   still logged in\n"
                "deploy   pts/1        10.20.5.9        Thu Nov  5 10:01:02 2026 - Thu Nov  5 10:40:12 2026  (00:39)\n"
                "reboot   system boot  5.14.0-427.el9   Wed Nov  4 08:00:00 2026   still running\n"
                "alice    tty1                          Wed Nov  4 09:00:00 2026 - down   (01:00)\n\nwtmp begins Mon Oct  5 00:00:00 2026\n")
        rows = PAM.parse_last(text)
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]["host"], "203.0.113.9")
        self.assertTrue(rows[0]["still_logged_in"])
        self.assertEqual(rows[1]["duration"], "00:39")
        self.assertIsNotNone(rows[1]["end"])
        self.assertIsNone(rows[2]["host"])
        ll = PAM.parse_lastlog("Username         Port     From             Latest\nroot             pts/0    203.0.113.9      Thu Nov  5 13:22:00 +0000 2026\nbin                                        **Never logged in**\n"
                               "alice            tty1                      Wed Nov  4 09:00:00 +0530 2026\n")
        self.assertEqual(len(ll), 3)
        self.assertEqual(ll[0]["at"][:19], "2026-11-05T13:22:00")
        self.assertIsNone(ll[1]["at"])
        self.assertEqual(ll[2]["at"][:19], "2026-11-04T03:30:00")


class PamCollectorDrift(unittest.TestCase):
    def test_check_drift_emits_config_and_sudoer_events(self):
        events = []
        with tempfile.TemporaryDirectory() as d:
            pamd = os.path.join(d, "pam.d")
            sud = os.path.join(d, "sudoers.d")
            os.makedirs(pamd); os.makedirs(sud)
            with open(os.path.join(pamd, "sshd"), "w") as f:
                f.write(PAMD_SSHD)
            orig = PAM.config_files
            PAM.config_files = lambda: sorted([os.path.join(pamd, x) for x in os.listdir(pamd)] + [os.path.join(sud, x) for x in os.listdir(sud)])
            try:
                col = PAM.PamCollector(lambda ev, mi: events.append(ev), {"host_name": "db-02"}, log_path="/nonexistent")
                self.assertEqual(col.check_drift(NOW), [])               # baseline
                self.assertEqual(col.check_drift(NOW), [])               # unchanged
                with open(os.path.join(sud, "app"), "w") as f:
                    f.write("app-user ALL=(ALL) NOPASSWD:ALL\n")
                with open(os.path.join(pamd, "sshd"), "w") as f:
                    f.write(PAMD_SSHD.replace("auth required pam_sepermit.so\n", ""))
                ch = col.check_drift(NOW)
                self.assertEqual(len(ch), 2)
            finally:
                PAM.config_files = orig
        kinds = [(e["identity_category"], e["action"]) for e in events]
        self.assertIn(("config", "config_changed"), kinds)
        self.assertIn(("account", "sudoer_added"), kinds)
        cfg = next(e for e in events if e["action"] == "config_changed")
        self.assertEqual(cfg["category"], "pam_event")
        self.assertEqual(cfg["severity"], "critical")
        self.assertEqual(len(cfg["detail"]["sudoers_added"]), 1)
        self.assertTrue(cfg["detail"]["sudoers_added"][0]["nopasswd"])
        self.assertIn("nopasswd_sudo", {f["id"] for f in cfg["detail"]["new_findings"]})
        acct = next(e for e in events if e["action"] == "sudoer_added")
        self.assertEqual(acct["target_user"], "app-user")
        self.assertEqual(acct["severity"], "critical")

    def test_report_emits_new_key_and_uid0_events(self):
        events = []
        col = PAM.PamCollector(lambda ev, mi: events.append(ev), {"host_name": "db-02"}, log_path="/nonexistent")
        snaps = [
            {"facts": {"uid0_extra": []}, "sudoers": {"groups": {"wheel": ["alice"]}, "who": ["root"]}, "ssh_keys": {"users": {}}, "summary": {"findings": 0, "users_total": 1, "config_files": 0}, "taken_at": "t1"},
            {"facts": {"uid0_extra": ["backdoor"]}, "sudoers": {"groups": {"wheel": ["alice", "bob"]}, "who": ["root"]},
             "ssh_keys": {"users": {"oracle": {"path": "/home/oracle/.ssh/authorized_keys", "keys": [{"type": "ssh-ed25519", "fingerprint": "SHA256:new", "comment": "k"}]}}},
             "summary": {"findings": 1, "users_total": 2, "config_files": 0}, "taken_at": "t2"},
        ]
        it = iter(snaps)
        orig = PAM.collect_snapshot
        PAM.collect_snapshot = lambda now=None: next(it)
        try:
            col.report()
            col.report()
        finally:
            PAM.collect_snapshot = orig
        acts = [(e["category"], e.get("action"), e.get("target_user")) for e in events]
        self.assertEqual(acts.count(("pam_inventory", "pam_inventory", None)), 2)
        self.assertIn(("pam_event", "uid0_added", "backdoor"), acts)
        self.assertIn(("pam_event", "sudoer_added", "bob"), acts)
        self.assertIn(("pam_event", "ssh_key_added", "oracle"), acts)
        key_ev = next(e for e in events if e.get("action") == "ssh_key_added")
        self.assertEqual(key_ev["detail"]["fingerprint"], "SHA256:new")


if __name__ == "__main__":
    unittest.main()
