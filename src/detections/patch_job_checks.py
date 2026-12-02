"""Patch job rules (v9.3) - raised by patching/service.py, listed here so they appear in
Detections -> Rules (enable / disable, severity, the reboot-overdue hours)."""

PATCH_JOB_RULES = [
    {"rule_id": "PATCH-INSTALL-FAILED", "name": "Patch install / rollback failed", "category": "patching",
     "severity": 3, "technique": "",
     "description": "A patch install or rollback batch (Compliance -> Patches -> Patch jobs) finished with agents whose job failed: "
                    "updates not installed, package manager locked, pre-checks failed, verification after the reboot failed or "
                    "the machine did not come back. One alert per batch.",
     "params": {"window_minutes": 1}},
    {"rule_id": "PATCH-REBOOT-OVERDUE", "name": "Patched machine not rebooted", "category": "patching",
     "severity": 2, "technique": "",
     "description": "A patch job installed updates that need a reboot (policy 'never', or the reboot could not be scheduled) and the "
                    "agent still reports a pending reboot `hours` later - the fixes are not active yet. One alert per job.",
     "params": {"hours": 24, "window_minutes": 1}},
    {"rule_id": "OS-UPGRADE-FAILED", "name": "OS version upgrade failed", "category": "patching",
     "severity": 4, "technique": "",
     "description": "An OS version upgrade (leapp / do-release-upgrade / Windows feature update) failed or the machine did not "
                    "come back with the new version. Check the console of the machine; restore the snapshot / backup if it does not boot.",
     "params": {"window_minutes": 1}},
]
