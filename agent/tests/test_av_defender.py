"""Microsoft Defender command module (collectors/av_defender.py) — parsing of the
Defender cmdlets' ConvertTo-Json output from fixtures (PowerShell 5.1 "/Date(ms)/"
dates and enum numbers, PowerShell 7 ISO dates), the scripts the commands build,
input validation, the Linux answer, and the command registry.

    cd agent && python -m pytest tests/test_av_defender.py -q
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import av_defender as AV         # noqa: E402
from utils import commands as REG                # noqa: E402

# Get-MpThreatDetection | ConvertTo-Json  (Windows PowerShell 5.1: enum ids, /Date()/ timestamps)
DETECTIONS_51 = r'''[
  {"ActionSuccess": true, "AdditionalActionsBitMask": 0, "AMProductVersion": "4.18.24090.11", "CleaningActionID": 2,
   "CurrentThreatExecutionStatusID": 1, "DetectionID": "{0B7A1C50-9D1E-4F8A-9F0E-6C6D9C2A1234}", "DetectionSourceTypeID": 3,
   "DomainUser": "CORP\\bob", "InitialDetectionTime": "\/Date(1762239600000)\/", "LastThreatStatusChangeTime": "\/Date(1762239660000)\/",
   "ProcessName": "C:\\Windows\\explorer.exe", "RemediationTime": "\/Date(1762239660000)\/",
   "Resources": ["file:_C:\\Users\\bob\\Downloads\\eicar.com", "webfile:_C:\\Users\\bob\\Downloads\\eicar.com|https://secure.eicar.org/eicar.com|pid:4120"],
   "ThreatID": 2147519003, "ThreatStatusErrorCode": 0, "ThreatStatusID": 3},
  {"ActionSuccess": true, "CleaningActionID": 3, "DetectionID": "{1B7A1C50-9D1E-4F8A-9F0E-6C6D9C2A5678}", "DetectionSourceTypeID": 1,
   "DomainUser": "NT AUTHORITY\\SYSTEM", "InitialDetectionTime": "\/Date(1762153200000)\/", "LastThreatStatusChangeTime": "\/Date(1762153260000)\/",
   "ProcessName": "Unknown", "Resources": ["containerfile:_C:\\tmp\\archive.zip", "file:_C:\\tmp\\archive.zip->payload.exe"],
   "ThreatID": 2147735503, "ThreatStatusID": 4}
]'''

THREATS_51 = r'''[
  {"CategoryID": 42, "DidThreatExecute": false, "IsActive": false, "Resources": ["file:_C:\\Users\\bob\\Downloads\\eicar.com"],
   "RollupStatus": 33, "SchemaVersion": "1.0.0.0", "SeverityID": 5, "ThreatID": 2147519003, "ThreatName": "Virus:DOS/EICAR_Test_File"},
  {"CategoryID": 8, "IsActive": false, "Resources": [], "SeverityID": 4, "ThreatID": 2147735503, "ThreatName": "Trojan:Win32/Wacatac.B!ml"}
]'''

# PowerShell 7 serialises dates as ISO and a single object without the array
STATUS_7 = r'''{"AMEngineVersion": "1.1.24090.11", "AMProductVersion": "4.18.24090.11", "AMServiceEnabled": true, "AntivirusEnabled": true,
  "AntivirusSignatureAge": 0, "AntivirusSignatureLastUpdated": "2026-11-04T06:12:00.0000000+00:00", "AntivirusSignatureVersion": "1.421.333.0",
  "BehaviorMonitorEnabled": true, "ComputerState": 0, "FullScanEndTime": null, "IsTamperProtected": true,
  "QuickScanEndTime": "2026-11-03T22:10:11.0000000+00:00", "RealTimeProtectionEnabled": true}'''
PREF_7 = r'''{"DisableRealtimeMonitoring": false, "ExclusionExtension": [".bak"], "ExclusionPath": ["C:\\Oracle\\oradata", "D:\\backups"],
  "ExclusionProcess": null, "MAPSReporting": 2, "PUAProtection": 1, "SubmitSamplesConsent": 1,
  "ThreatIDDefaultAction_Actions": [10, 6], "ThreatIDDefaultAction_Ids": [2147519003, 12345]}'''


class ParseTests(unittest.TestCase):
    def test_ps_dates(self):
        self.assertEqual(AV.ps_date("/Date(1762239600000)/"), "2025-11-04T07:00:00+00:00")
        self.assertEqual(AV.ps_date("2026-11-04T06:12:00.0000000+00:00")[:19], "2026-11-04T06:12:00")
        self.assertIsNone(AV.ps_date(None))
        self.assertIsNone(AV.ps_date(""))

    def test_resources(self):
        r = AV.split_resources(["file:_C:\\a\\b.exe", "webfile:_C:\\a\\b.exe|https://x/y|pid:1", "process:_pid:4120,ProcessStart:1337", "regkey:_HKLM\\x"])
        self.assertEqual(r["files"], ["C:\\a\\b.exe", "C:\\a\\b.exe"])
        self.assertEqual(r["urls"], ["https://x/y|pid:1"])
        self.assertEqual(r["process"], "pid:4120,ProcessStart:1337")
        self.assertEqual(r["other"], ["regkey:_HKLM\\x"])
        self.assertEqual(AV.split_resources(None), {"files": [], "process": None, "urls": [], "other": []})

    def test_detections_from_51_fixture(self):
        threats = AV.parse_threats(json.loads(THREATS_51))
        self.assertEqual(threats["2147519003"]["name"], "Virus:DOS/EICAR_Test_File")
        self.assertEqual(threats["2147519003"]["severity"], "severe")
        self.assertEqual(threats["2147519003"]["severity_level"], 5)
        dets = AV.parse_detections(json.loads(DETECTIONS_51), threats)
        self.assertEqual(len(dets), 2)
        d = dets[0]                                              # newest first
        self.assertEqual(d["threat"], "Virus:DOS/EICAR_Test_File")
        self.assertEqual(d["ts"], "2025-11-04T07:00:00+00:00")
        self.assertEqual(d["user"], "CORP\\bob")
        self.assertEqual(d["file"], "C:\\Users\\bob\\Downloads\\eicar.com")
        self.assertEqual(d["urls"], ["https://secure.eicar.org/eicar.com|pid:4120"])
        self.assertEqual(d["status"], "quarantined")
        self.assertEqual(d["action"], "quarantine")
        self.assertTrue(d["quarantined"] and d["action_success"])
        self.assertEqual(d["severity"], 5)
        d2 = dets[1]
        self.assertEqual(d2["threat"], "Trojan:Win32/Wacatac.B!ml")
        self.assertEqual(d2["status"], "removed")
        self.assertEqual(d2["action"], "remove")
        self.assertFalse(d2["quarantined"])
        self.assertEqual(d2["file"], "C:\\tmp\\archive.zip")

    def test_unknown_threat_id_still_parses(self):
        dets = AV.parse_detections(json.loads(DETECTIONS_51), {})
        self.assertEqual(dets[0]["threat"], "Threat 2147519003")
        self.assertEqual(dets[0]["severity"], 3)

    def test_status_from_7_fixture(self):
        st = AV.parse_status(AV._json(STATUS_7), AV._json(PREF_7))
        self.assertTrue(st["realtime_protection"] and st["tamper_protected"])
        self.assertEqual(st["signature_version"], "1.421.333.0")
        self.assertEqual(st["signature_updated"][:16], "2026-11-04T06:12")
        self.assertIsNone(st["full_scan_end"])
        self.assertEqual(st["exclusions"]["path"], ["C:\\Oracle\\oradata", "D:\\backups"])
        self.assertEqual(st["exclusions"]["extension"], [".bak"])
        self.assertEqual(st["exclusions"]["process"], [])
        self.assertEqual(st["threat_default_actions"], [{"threat_id": "2147519003", "action": "block"}, {"threat_id": "12345", "action": "allow"}])

    def test_json_helper(self):
        self.assertEqual(AV._json(""), [])
        self.assertEqual(AV._json("WARNING: x\n{\"a\": 1}"), [{"a": 1}])
        self.assertIsNone(AV._json("not json"))


class ScriptTests(unittest.TestCase):
    def test_scan_script(self):
        self.assertEqual(AV.scan_script("quick", None), "Start-MpScan -ScanType QuickScan")
        self.assertEqual(AV.scan_script("Full", None), "Start-MpScan -ScanType FullScan")
        self.assertEqual(AV.scan_script("custom", "C:\\Users\\bob\\Downloads"), 'Start-MpScan -ScanType CustomScan -ScanPath "C:\\Users\\bob\\Downloads"')
        with self.assertRaises(ValueError):
            AV.scan_script("custom", None)
        with self.assertRaises(ValueError):
            AV.scan_script("custom", 'C:\\x"; Remove-Item C:\\')          # no quoting / injection
        with self.assertRaises(ValueError):
            AV.scan_script("deep", None)

    def test_exclusion_script(self):
        self.assertEqual(AV.exclusion_script("add", "path", "C:\\Oracle\\oradata"), 'Add-MpPreference -ExclusionPath "C:\\Oracle\\oradata"')
        self.assertEqual(AV.exclusion_script("remove", "process", "sqlservr.exe"), 'Remove-MpPreference -ExclusionProcess "sqlservr.exe"')
        self.assertEqual(AV.exclusion_script("add", "extension", ".dbf"), 'Add-MpPreference -ExclusionExtension ".dbf"')
        for bad in [("drop", "path", "C:\\x"), ("add", "folder", "C:\\x"), ("add", "path", ""), ("add", "path", "C:\\x$(rm)")]:
            with self.assertRaises(ValueError):
                AV.exclusion_script(*bad)

    def test_threat_action_script(self):
        self.assertEqual(AV.threat_action_script("2147519003", "block", False),
                         ["Add-MpPreference -ThreatIDDefaultAction_Ids 2147519003 -ThreatIDDefaultAction_Actions 10"])
        self.assertEqual(AV.threat_action_script(2147519003, "Quarantine", True)[1], "Remove-MpThreat")
        with self.assertRaises(ValueError):
            AV.threat_action_script("abc", "block", False)
        with self.assertRaises(ValueError):
            AV.threat_action_script("1", "delete", False)


class CommandTests(unittest.TestCase):
    def test_registered_and_linux_answer(self):
        REG.load()
        for name in ("av_defender_status", "av_defender_threats", "av_defender_scan", "av_defender_exclusion",
                     "av_defender_threat_action", "av_defender_signatures"):
            self.assertIn(name, REG.REGISTRY)
        if sys.platform != "win32":
            r = REG.dispatch("av_defender_threats", {})
            self.assertFalse(r["success"])
            self.assertIn("Windows", r["error"])
            self.assertIs(r.get("supported"), False)

    def test_bad_args_are_refused_before_powershell(self):
        if sys.platform == "win32":
            self.assertFalse(AV.cmd_scan({"type": "custom"})["success"])
            self.assertFalse(AV.cmd_exclusion({"action": "add", "kind": "path", "value": ""})["success"])
            self.assertFalse(AV.cmd_threat_action({"threat_id": "x", "action": "block"})["success"])


if __name__ == "__main__":
    unittest.main()
