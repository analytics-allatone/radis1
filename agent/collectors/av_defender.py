"""Microsoft Defender Antivirus on this endpoint (v9.1) — console commands.

Everything goes through the documented Defender PowerShell cmdlets (module
`Defender`, Windows 10/11 and Server 2016+; the agent runs as SYSTEM so no UAC):

    av_defender_status          Get-MpComputerStatus, Get-MpPreference (exclusions, PUA, cloud)
    av_defender_threats         Get-MpThreatDetection + Get-MpThreat → normalised detections / threats
    av_defender_scan            Start-MpScan -ScanType Quick|Full|CustomScan [-ScanPath]  (detached)
    av_defender_exclusion       Add-MpPreference / Remove-MpPreference -ExclusionPath|-ExclusionProcess|-ExclusionExtension
    av_defender_threat_action   Add-MpPreference -ThreatIDDefaultAction_Ids/-Actions  (+ Remove-MpThreat to remediate now)
    av_defender_signatures      Update-MpSignature

Reference: https://learn.microsoft.com/powershell/module/defender/ (Get-MpThreatDetection,
Get-MpThreat, Start-MpScan, Add-MpPreference, Set-MpPreference, Remove-MpThreat, Update-MpSignature).
Blocking a file hash or isolating the machine are NOT local Defender features — they are
Defender for Endpoint "Indicators" / "Isolate device" (cloud API); the console says so and offers
the MDE connector. The GuardLynx software block already stops a hash locally.

On Linux the commands answer success=false with "Microsoft Defender cmdlets need Windows".
Parsing (`parse_*`) is pure so it is tested from JSON fixtures (agent/tests/test_av_defender.py).
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from typing import Optional

from utils.commands import register

IS_WIN = sys.platform == "win32"
PS = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"]
PS_TIMEOUT = 60

# Microsoft's enums (Defender WMI classes MSFT_MpThreat / MSFT_MpThreatDetection / MSFT_MpPreference)
SEVERITY = {0: "unknown", 1: "low", 2: "moderate", 4: "high", 5: "severe"}
SEVERITY_LEVEL = {0: 3, 1: 2, 2: 3, 4: 4, 5: 5}                      # → RADIS 1..5
THREAT_STATUS = {0: "unknown", 1: "detected", 2: "cleaned", 3: "quarantined", 4: "removed", 5: "allowed", 6: "blocked",
                 102: "clean failed", 103: "quarantine failed", 104: "remove failed", 105: "allow failed",
                 106: "abandoned", 107: "block failed"}
CLEANING_ACTION = {0: "unknown", 1: "clean", 2: "quarantine", 3: "remove", 6: "allow", 8: "user defined",
                   9: "no action", 10: "block"}
ACTION_ID = {"clean": 1, "quarantine": 2, "remove": 3, "allow": 6, "noaction": 9, "block": 10}
SCAN_TYPES = {"quick": "QuickScan", "full": "FullScan", "custom": "CustomScan"}
EXCLUSION_KINDS = {"path": "ExclusionPath", "process": "ExclusionProcess", "extension": "ExclusionExtension"}
_PS_DATE = re.compile(r"^/Date\((-?\d+)\)/$")
_SAFE_PATH = re.compile(r"^[^\x00-\x1f\"'`$;|&<>]{1,1024}$")


def _run_ps(script: str, timeout: float = PS_TIMEOUT) -> tuple[int, str]:
    if not IS_WIN:
        return 1, "Microsoft Defender cmdlets need Windows"
    try:
        kw = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}
        p = subprocess.run(PS + [script], capture_output=True, text=True, timeout=timeout, **kw)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def _json(text: str):
    """ConvertTo-Json output: an object, an array, or nothing (no rows)."""
    t = (text or "").strip()
    if not t:
        return []
    start = min([i for i in (t.find("{"), t.find("[")) if i >= 0] or [0])
    try:
        v = json.loads(t[start:])
    except json.JSONDecodeError:
        return None
    return v if isinstance(v, list) else [v] if isinstance(v, dict) else []


def ps_date(v) -> Optional[str]:
    """PowerShell 5.1 serialises DateTime as "/Date(ms)/"; PowerShell 7 as ISO. → ISO UTC or None."""
    if v in (None, ""):
        return None
    if isinstance(v, dict) and "DateTime" in v:
        v = v.get("value") or v.get("DateTime")
    s = str(v).strip()
    m = _PS_DATE.match(s)
    if m:
        return datetime.fromtimestamp(int(m.group(1)) / 1000.0, timezone.utc).isoformat()
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        d = datetime.fromisoformat(s)
        return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat()
    except ValueError:
        return s


def _int(v, default=0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def split_resources(resources) -> dict:
    """Defender resources: "file:_C:\\x\\eicar.com", "process:_pid:1234,ProcessStart:…", "webfile:_C:\\dl.exe|https://…",
    "containerfile:_…", "regkey:_…" → {"files": [...], "process": str|None, "urls": [...], "other": [...]}."""
    out = {"files": [], "process": None, "urls": [], "other": []}
    for r in _list(resources):
        s = str(r)
        kind, _, rest = s.partition(":_")
        if not rest:
            out["other"].append(s)
            continue
        k = kind.lower()
        if k in ("file", "containerfile", "webfile"):
            path, _, url = rest.partition("|")
            out["files"].append(path)
            if url:
                out["urls"].append(url)
        elif k == "process":
            out["process"] = out["process"] or rest
        elif k in ("url", "uri", "internetfile"):
            out["urls"].append(rest)
        else:
            out["other"].append(s)
    return out


def parse_threats(rows) -> dict:
    """Get-MpThreat rows → {ThreatID: {name, severity, severity_level, category, is_active, did_remove}}."""
    out = {}
    for t in _list(rows) or []:
        if not isinstance(t, dict):
            continue
        tid = str(t.get("ThreatID"))
        sev = _int(t.get("SeverityID"))
        out[tid] = {"threat_id": tid, "name": t.get("ThreatName"), "severity": SEVERITY.get(sev, "unknown"),
                    "severity_level": SEVERITY_LEVEL.get(sev, 3), "category": _int(t.get("CategoryID")),
                    "is_active": bool(t.get("IsActive")), "did_remove": bool(t.get("DidThreatExecute")) if "DidThreatExecute" in t else None,
                    "resources": split_resources(t.get("Resources"))}
    return out


def parse_detections(rows, threats: Optional[dict] = None) -> list[dict]:
    """Get-MpThreatDetection rows → RADIS detections (one per DetectionID)."""
    threats = threats or {}
    out = []
    for d in _list(rows) or []:
        if not isinstance(d, dict):
            continue
        tid = str(d.get("ThreatID"))
        th = threats.get(tid, {})
        res = split_resources(d.get("Resources"))
        status = _int(d.get("ThreatStatusID"))
        cleaning = _int(d.get("CleaningActionID"))
        out.append({
            "id": str(d.get("DetectionID") or f"{tid}:{ps_date(d.get('InitialDetectionTime'))}"),
            "threat_id": tid, "threat": th.get("name") or f"Threat {tid}",
            "severity": th.get("severity_level", 3), "severity_label": th.get("severity", "unknown"),
            "ts": ps_date(d.get("InitialDetectionTime")), "last_ts": ps_date(d.get("LastThreatStatusChangeTime")),
            "user": d.get("DomainUser"), "process": d.get("ProcessName") or res["process"],
            "file": (res["files"] or [None])[0], "files": res["files"], "urls": res["urls"],
            "status": THREAT_STATUS.get(status, str(status)), "action": CLEANING_ACTION.get(cleaning, str(cleaning)),
            "action_success": bool(d.get("ActionSuccess")) if "ActionSuccess" in d else None,
            "detection_source": _int(d.get("DetectionSourceTypeID")),
            "quarantined": status == 3,
        })
    out.sort(key=lambda x: x.get("ts") or "", reverse=True)
    return out


def parse_status(status_rows, pref_rows) -> dict:
    st = (_list(status_rows) or [{}])[0] if status_rows else {}
    pr = (_list(pref_rows) or [{}])[0] if pref_rows else {}
    st = st if isinstance(st, dict) else {}
    pr = pr if isinstance(pr, dict) else {}
    return {
        "product_version": st.get("AMProductVersion"), "engine_version": st.get("AMEngineVersion"),
        "service_enabled": st.get("AMServiceEnabled"), "antivirus_enabled": st.get("AntivirusEnabled"),
        "realtime_protection": st.get("RealTimeProtectionEnabled"), "behavior_monitor": st.get("BehaviorMonitorEnabled"),
        "tamper_protected": st.get("IsTamperProtected"), "signature_version": st.get("AntivirusSignatureVersion"),
        "signature_updated": ps_date(st.get("AntivirusSignatureLastUpdated")), "signature_age_days": st.get("AntivirusSignatureAge"),
        "quick_scan_end": ps_date(st.get("QuickScanEndTime")), "full_scan_end": ps_date(st.get("FullScanEndTime")),
        "computer_state": st.get("ComputerState"),
        "exclusions": {"path": _list(pr.get("ExclusionPath")), "process": _list(pr.get("ExclusionProcess")),
                       "extension": _list(pr.get("ExclusionExtension"))},
        "pua_protection": pr.get("PUAProtection"), "cloud_protection": pr.get("MAPSReporting"),
        "submit_samples": pr.get("SubmitSamplesConsent"), "realtime_disabled_by_policy": pr.get("DisableRealtimeMonitoring"),
        "threat_default_actions": [{"threat_id": str(i), "action": CLEANING_ACTION.get(_int(a), str(a))}
                                   for i, a in zip(_list(pr.get("ThreatIDDefaultAction_Ids")), _list(pr.get("ThreatIDDefaultAction_Actions")))],
    }


# ── commands ────────────────────────────────────────────────────────────────
def _need_windows():
    return None if IS_WIN else {"success": False, "error": "Microsoft Defender cmdlets need Windows", "supported": False}


def cmd_status(args: dict) -> dict:
    """Defender state + preferences of this machine."""
    nw = _need_windows()
    if nw:
        return nw
    rc, out = _run_ps("Get-MpComputerStatus | ConvertTo-Json -Compress -Depth 2")
    if rc != 0 and not out.strip().startswith("{"):
        return {"success": False, "error": f"Get-MpComputerStatus failed: {out.strip()[:300] or 'Defender module not available'}"}
    rc2, out2 = _run_ps("Get-MpPreference | ConvertTo-Json -Compress -Depth 2")
    st, pr = _json(out), (_json(out2) if rc2 == 0 or out2.strip().startswith("{") else [])
    if st is None:
        return {"success": False, "error": "Get-MpComputerStatus returned something that is not JSON"}
    return {"success": True, "status": parse_status(st, pr or []), "ts": datetime.now(timezone.utc).isoformat()}


def cmd_threats(args: dict) -> dict:
    """Detections (Get-MpThreatDetection) with threat names / severities (Get-MpThreat)."""
    nw = _need_windows()
    if nw:
        return nw
    rc, out = _run_ps("Get-MpThreat | ConvertTo-Json -Compress -Depth 3")
    if rc != 0 and not out.strip().startswith(("{", "[")):
        return {"success": False, "error": f"Get-MpThreat failed: {out.strip()[:300] or 'Defender module not available'}"}
    threats = parse_threats(_json(out) or [])
    rc, out = _run_ps("Get-MpThreatDetection | ConvertTo-Json -Compress -Depth 3")
    if rc != 0 and not out.strip().startswith(("{", "[")):
        return {"success": False, "error": f"Get-MpThreatDetection failed: {out.strip()[:300]}"}
    dets = parse_detections(_json(out) or [], threats)
    since = (args or {}).get("since")
    if since:
        dets = [d for d in dets if (d.get("ts") or "") >= str(since)]
    return {"success": True, "detections": dets, "threats": list(threats.values()),
            "quarantined": [d for d in dets if d["quarantined"]], "ts": datetime.now(timezone.utc).isoformat()}


def scan_script(scan_type: str, path: Optional[str]) -> str:
    st = SCAN_TYPES.get(str(scan_type or "quick").lower())
    if not st:
        raise ValueError("scan type must be quick, full or custom")
    if st == "CustomScan":
        if not path or not _SAFE_PATH.match(path):
            raise ValueError("a custom scan needs a path (letters, digits, \\ / : . - _ space)")
        return f'Start-MpScan -ScanType CustomScan -ScanPath "{path}"'
    return f"Start-MpScan -ScanType {st}"


def cmd_scan(args: dict) -> dict:
    """Starts a scan detached (Start-MpScan blocks until the scan ends — a full scan can take an hour)."""
    nw = _need_windows()
    if nw:
        return nw
    try:
        script = scan_script((args or {}).get("type"), (args or {}).get("path"))
    except ValueError as e:
        return {"success": False, "error": str(e)}
    try:
        subprocess.Popen(PS + [script], creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0),
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as e:
        return {"success": False, "error": f"could not start PowerShell: {e}"}
    return {"success": True, "started": script, "note": "the scan runs in the background; results appear under Get-MpThreatDetection"}


def exclusion_script(action: str, kind: str, value: str) -> str:
    verb = {"add": "Add-MpPreference", "remove": "Remove-MpPreference"}.get(str(action or "").lower())
    param = EXCLUSION_KINDS.get(str(kind or "path").lower())
    if not verb or not param:
        raise ValueError("action must be add or remove; kind must be path, process or extension")
    v = (value or "").strip()
    if not v or not _SAFE_PATH.match(v):
        raise ValueError("the exclusion value is empty or contains characters that are not allowed")
    return f'{verb} -{param} "{v}"'


def cmd_exclusion(args: dict) -> dict:
    """Add / remove a Defender exclusion (path, process or extension)."""
    nw = _need_windows()
    if nw:
        return nw
    a = args or {}
    try:
        script = exclusion_script(a.get("action"), a.get("kind"), a.get("value"))
    except ValueError as e:
        return {"success": False, "error": str(e)}
    rc, out = _run_ps(script)
    if rc != 0:
        return {"success": False, "error": f"{script.split(' ')[0]} failed: {out.strip()[:300]}"}
    st = cmd_status({})
    return {"success": True, "applied": script, "exclusions": (st.get("status") or {}).get("exclusions") if st.get("success") else None}


def threat_action_script(threat_id, action: str, remediate: bool) -> list[str]:
    tid = str(threat_id or "").strip()
    if not tid.isdigit():
        raise ValueError("threat_id must be Defender's numeric ThreatID")
    code = ACTION_ID.get(str(action or "").lower().replace(" ", ""))
    if not code:
        raise ValueError("action must be clean, quarantine, remove, allow, block or noaction")
    scripts = [f"Add-MpPreference -ThreatIDDefaultAction_Ids {tid} -ThreatIDDefaultAction_Actions {code}"]
    if remediate:
        scripts.append("Remove-MpThreat")
    return scripts


def cmd_threat_action(args: dict) -> dict:
    """Default action for a threat id (Add-MpPreference -ThreatIDDefaultAction_*) and optionally remediate active threats now."""
    nw = _need_windows()
    if nw:
        return nw
    a = args or {}
    try:
        scripts = threat_action_script(a.get("threat_id"), a.get("action"), bool(a.get("remediate")))
    except ValueError as e:
        return {"success": False, "error": str(e)}
    for s in scripts:
        rc, out = _run_ps(s, timeout=300)
        if rc != 0:
            return {"success": False, "error": f"{s.split(' ')[0]} failed: {out.strip()[:300]}", "applied": scripts}
    return {"success": True, "applied": scripts}


def cmd_signatures(args: dict) -> dict:
    """Update-MpSignature."""
    nw = _need_windows()
    if nw:
        return nw
    rc, out = _run_ps("Update-MpSignature", timeout=300)
    if rc != 0:
        return {"success": False, "error": f"Update-MpSignature failed: {out.strip()[:300]}"}
    return {"success": True}


register("av_defender_status", cmd_status)
register("av_defender_threats", cmd_threats)
register("av_defender_scan", cmd_scan)
register("av_defender_exclusion", cmd_exclusion)
register("av_defender_threat_action", cmd_threat_action)
register("av_defender_signatures", cmd_signatures)
