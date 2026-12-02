"""
collectors/posture.py — endpoint security posture for compliance evidence (v8.8).

Reports, on start (after START_DELAY) and every INTERVAL (6 h), one `posture`
event describing how the machine is configured — the facts RBI Cyber Security
Framework / IT-governance controls are evaluated against on the server
(src/compliance/evidence.py):

  Windows (one PowerShell run, ~2–6 s):
    Defender (Get-MpComputerStatus) + AV/EDR registered in WMI SecurityCenter2,
    firewall profiles, BitLocker, newest installed hotfix / Windows Update history,
    local Administrators members, account & lockout policy (secedit, `net accounts`
    fallback), screen-lock / machine inactivity limit, OS build, RDP / NLA, SMBv1,
    USB mass-storage restriction, time service, domain membership
  Linux:
    firewalld / ufw / nftables / iptables state, LUKS on the root volume, newest
    package install time + pending (security) updates from the local package
    cache, sudo/wheel members + sudoers grants + extra UID-0 accounts,
    login.defs / pwquality / faillock policy, sshd PermitRootLogin, shell TMOUT,
    usb-storage blacklisting, time sync, SELinux, auditd, OS version
  v9.1 `bench` facts for the OS benchmark (server: compliance/os_bench.py):
    Windows UAC, audit policy, automatic updates, LLMNR / NetBIOS, PowerShell
    logging; Linux sudo NOPASSWD, world-writable PATH entries, unattended
    upgrades, core dumps, umask, AppArmor, listening services, ssh version.
  v9.1 the patch inventory collector (patch_collector.py) is started with this
    one, so agent.py needs no change.

Every check is independent and best-effort: a failure is recorded under
`errors` and the rest is still reported. Nothing is changed on the machine.
The console can ask for a fresh report with the `posture_scan` command.
"""
from __future__ import annotations

import base64
import glob
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Callable, Optional

INTERVAL = 6 * 3600.0
START_DELAY = 45.0
SCHEMA = 2            # v9.1: + bench facts (OS benchmark), ssh protocol/version

# security agents recognised by process name (both OSes) → product
EDR_PROCESSES = {
    "msmpeng.exe": "Microsoft Defender", "mssense.exe": "Microsoft Defender for Endpoint",
    "wdavdaemon": "Microsoft Defender for Endpoint (Linux)", "csfalconservice.exe": "CrowdStrike Falcon",
    "falcon-sensor": "CrowdStrike Falcon", "sentinelagent.exe": "SentinelOne", "sentinelone": "SentinelOne",
    "s1-agent": "SentinelOne", "cbdefense.exe": "VMware Carbon Black", "repmgr.exe": "VMware Carbon Black",
    "cbagentd": "VMware Carbon Black", "ds_agent": "Trend Micro Deep Security", "ds_agent.exe": "Trend Micro Deep Security",
    "ntrtscan.exe": "Trend Micro Apex One", "savservice.exe": "Sophos", "sophosfilescanner.exe": "Sophos",
    "sophos-spl": "Sophos", "savd": "Sophos", "ekrn.exe": "ESET", "esets_daemon": "ESET", "esets": "ESET",
    "xagt": "Trellix (FireEye) Endpoint", "xagt.exe": "Trellix (FireEye) Endpoint", "mfetp": "Trellix / McAfee",
    "mfeesp.exe": "Trellix / McAfee", "mcshield.exe": "Trellix / McAfee", "cylancesvc.exe": "Cylance",
    "cylancesvc": "Cylance", "cyserver": "Palo Alto Cortex XDR", "cyserver.exe": "Palo Alto Cortex XDR",
    "traps_pmd": "Palo Alto Cortex XDR", "ccsvchst.exe": "Symantec Endpoint Protection", "rtvscand": "Symantec",
    "kesl": "Kaspersky Endpoint Security", "avp.exe": "Kaspersky", "bdsecd": "Bitdefender", "epag.exe": "Bitdefender",
    "clamd": "ClamAV", "elastic-endpoint": "Elastic Defend", "elastic-endpoint.exe": "Elastic Defend",
    "qhsvc": "Quick Heal", "quick heal": "Quick Heal", "scsecsvc.exe": "Quick Heal / Seqrite",
}


def _run(cmd: list[str], timeout: float = 60.0) -> tuple[int, str]:
    try:
        kw = {}
        if sys.platform == "win32":
            kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        env = dict(os.environ, LC_ALL="C", LANG="C")
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env, **kw)
        raw = (p.stdout or b"") + (b"\n" + p.stderr if p.returncode and p.stderr else b"")
        for enc in ("utf-8", "cp437", "latin-1"):
            try:
                return p.returncode, raw.decode(enc)
            except UnicodeDecodeError:
                continue
        return p.returncode, raw.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _iso(ts: Optional[float]) -> Optional[str]:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts else None


def _age_days(iso: Optional[str]) -> Optional[int]:
    if not iso:
        return None
    try:
        dt = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0, (datetime.now(timezone.utc) - dt).days)
    except ValueError:
        return None


def _int(v) -> Optional[int]:
    try:
        return int(str(v).strip().split()[0])
    except (TypeError, ValueError, IndexError):
        return None


def edr_processes() -> list[str]:
    try:
        import psutil
        found = set()
        for p in psutil.process_iter(["name"]):
            n = (p.info.get("name") or "").lower()
            if n in EDR_PROCESSES:
                found.add(EDR_PROCESSES[n])
        return sorted(found)
    except Exception:
        return []


# ═════════════════════════════════ Windows ════════════════════════════════════
WIN_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$r = [ordered]@{ errors = @{} }
function D($v) { if ($v -is [datetime]) { return $v.ToUniversalTime().ToString('o') } ; return $v }
try { $os = Get-CimInstance Win32_OperatingSystem; $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  $cs = Get-CimInstance Win32_ComputerSystem
  $r.os = @{ caption=$os.Caption; version=$os.Version; build=$os.BuildNumber; ubr=$cv.UBR; display_version=$cv.DisplayVersion;
             product_type=[int]$os.ProductType; last_boot=(D $os.LastBootUpTime); domain_joined=[bool]$cs.PartOfDomain; domain=$cs.Domain } } catch { $r.errors.os = $_.Exception.Message }
try { $mp = Get-MpComputerStatus
  $r.defender = @{ am_service_enabled=$mp.AMServiceEnabled; antivirus_enabled=$mp.AntivirusEnabled; realtime_enabled=$mp.RealTimeProtectionEnabled;
                   signature_age_days=$mp.AntivirusSignatureAge; signature_updated=(D $mp.AntivirusSignatureLastUpdated);
                   tamper_protected=$mp.IsTamperProtected; running_mode=[string]$mp.AMRunningMode } } catch { $r.errors.defender = $_.Exception.Message }
try { $r.av_products = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { @{ name=$_.displayName; state=[int64]$_.productState } }) } catch { $r.errors.securitycenter = $_.Exception.Message }
try { $r.firewall = @(Get-NetFirewallProfile | ForEach-Object { @{ name=[string]$_.Name; enabled=([string]$_.Enabled -eq 'True'); default_inbound=[string]$_.DefaultInboundAction } }) } catch { $r.errors.firewall = $_.Exception.Message }
try { $r.bitlocker = @(Get-BitLockerVolume | ForEach-Object { @{ mount=$_.MountPoint; volume_type=[string]$_.VolumeType; protection=[string]$_.ProtectionStatus; status=[string]$_.VolumeStatus; percent=$_.EncryptionPercentage } }) }
catch { try { $r.bitlocker = @(Get-CimInstance -Namespace 'root/cimv2/Security/MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume | ForEach-Object { @{ mount=$_.DriveLetter; volume_type=$(if ($_.DriveLetter -eq $env:SystemDrive) {'OperatingSystem'} else {'Data'}); protection=$(if ($_.ProtectionStatus -eq 1) {'On'} else {'Off'}); status=[string]$_.ConversionStatus } }) } catch { $r.errors.bitlocker = $_.Exception.Message } }
try { $hf = @(Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending)
  $r.hotfix = @{ count=$hf.Count; latest_id=$(if ($hf.Count) { $hf[0].HotFixID }); latest_installed=$(if ($hf.Count) { D $hf[0].InstalledOn }) } } catch { $r.errors.hotfix = $_.Exception.Message }
try { $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $n = $s.GetTotalHistoryCount()
  $h = @($s.QueryHistory(0, [Math]::Min($n, 200)) | Where-Object { $_.ResultCode -eq 2 -and $_.Operation -eq 1 -and $_.Title -notmatch 'Security Intelligence|Definition Update|Defender Antivirus' } | Sort-Object Date -Descending)
  $r.wu_history = @{ latest=$(if ($h.Count) { D $h[0].Date }); latest_title=$(if ($h.Count) { $h[0].Title }); count=$h.Count } } catch { $r.errors.wu_history = $_.Exception.Message }
try { $r.local_admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { @{ name=$_.Name; class=[string]$_.ObjectClass; source=[string]$_.PrincipalSource; sid=$_.SID.Value } }) }
catch { try { $g = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
  $grp = [ADSI]"WinNT://$env:COMPUTERNAME/$g,group"
  $r.local_admins = @($grp.psbase.Invoke('Members') | ForEach-Object { $p = $_.GetType().InvokeMember('ADsPath','GetProperty',$null,$_,$null); $c = $_.GetType().InvokeMember('Class','GetProperty',$null,$_,$null); @{ name=($p -replace '^WinNT://','' -replace '/','\'); class=$c } }) } catch { $r.errors.local_admins = $_.Exception.Message } }
try { $r.builtin_accounts = @(Get-LocalUser | Where-Object { $_.SID.Value -match '-50[01]$' } | ForEach-Object { @{ name=$_.Name; sid=$_.SID.Value; enabled=[bool]$_.Enabled } }) } catch { $r.errors.builtin_accounts = $_.Exception.Message }
try { $tmp = Join-Path $env:TEMP ('gl_sec_' + [guid]::NewGuid().ToString() + '.inf'); secedit /export /cfg $tmp /areas SECURITYPOLICY | Out-Null
  $sa = @{}; Get-Content $tmp | ForEach-Object { if ($_ -match '^\s*(\w+)\s*=\s*(.+?)\s*$') { $sa[$matches[1]] = $matches[2] } }; Remove-Item $tmp -Force
  $r.secedit = $sa } catch { $r.errors.secedit = $_.Exception.Message }
try { $r.net_accounts = (net accounts | Out-String) } catch { $r.errors.net_accounts = $_.Exception.Message }
try { $sl = @{}; $m = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
  if ($m -and $m.InactivityTimeoutSecs) { $sl.machine_inactivity_seconds = [int]$m.InactivityTimeoutSecs }
  $pol = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop' -ErrorAction SilentlyContinue
  if ($pol) { $sl.policy = @{ active=$pol.ScreenSaveActive; secure=$pol.ScreenSaverIsSecure; timeout=$pol.ScreenSaveTimeOut } }
  $sl.users = @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' } | ForEach-Object {
     $u = $_.PSChildName; $p1 = Get-ItemProperty "Registry::HKEY_USERS\$u\Software\Policies\Microsoft\Windows\Control Panel\Desktop" -ErrorAction SilentlyContinue
     $p2 = Get-ItemProperty "Registry::HKEY_USERS\$u\Control Panel\Desktop" -ErrorAction SilentlyContinue
     @{ sid=$u; active=$(if ($p1.ScreenSaveActive) {$p1.ScreenSaveActive} else {$p2.ScreenSaveActive}); secure=$(if ($p1.ScreenSaverIsSecure) {$p1.ScreenSaverIsSecure} else {$p2.ScreenSaverIsSecure}); timeout=$(if ($p1.ScreenSaveTimeOut) {$p1.ScreenSaveTimeOut} else {$p2.ScreenSaveTimeOut}); by_policy=[bool]$p1 } })
  $r.screen_lock = $sl } catch { $r.errors.screen_lock = $_.Exception.Message }
try { $ts = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; $nla = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue
  $r.rdp = @{ enabled=($ts.fDenyTSConnections -eq 0); nla=($nla.UserAuthentication -eq 1) } } catch { $r.errors.rdp = $_.Exception.Message }
try { $r.smb1 = [bool](Get-SmbServerConfiguration).EnableSMB1Protocol } catch { $r.errors.smb1 = $_.Exception.Message }
try { $u = @{}; $st = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR' -ErrorAction SilentlyContinue; if ($st) { $u.usbstor_start = [int]$st.Start }
  $rs = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices' -ErrorAction SilentlyContinue; if ($rs) { $u.deny_all = [int]$rs.Deny_All }
  $rd = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}' -ErrorAction SilentlyContinue
  if ($rd) { $u.deny_read = [int]$rd.Deny_Read; $u.deny_write = [int]$rd.Deny_Write }
  $r.usb = $u } catch { $r.errors.usb = $_.Exception.Message }
try { $w = Get-Service w32time -ErrorAction SilentlyContinue; $tp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' -ErrorAction SilentlyContinue
  $r.time = @{ service=[string]$w.Status; type=$tp.Type; ntp_server=$tp.NtpServer; status=(w32tm /query /status 2>&1 | Out-String) } } catch { $r.errors.time = $_.Exception.Message }
$r | ConvertTo-Json -Depth 6 -Compress
"""


# v9.1 OS benchmark facts (judged on the server by compliance/os_bench.py): UAC,
# audit policy, automatic updates, LLMNR / NetBIOS, PowerShell logging. Second
# PowerShell run so a failure here never costs the v8.8 facts above.
WIN_BENCH_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$r = [ordered]@{ errors = @{} }
try { $u = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
  $r.uac = @{ enable_lua=$u.EnableLUA; consent_admin=$u.ConsentPromptBehaviorAdmin; consent_user=$u.ConsentPromptBehaviorUser; secure_desktop=$u.PromptOnSecureDesktop } } catch { $r.errors.uac = $_.Exception.Message }
try { $r.auditpol = (auditpol /get /category:* 2>&1 | Out-String) } catch { $r.errors.auditpol = $_.Exception.Message }
try { $au = @{}
  $p = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
  if ($p) { $au.policy_no_auto_update = $p.NoAutoUpdate; $au.policy_au_options = $p.AUOptions }
  $l = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update' -ErrorAction SilentlyContinue
  if ($l) { $au.au_options = $l.AUOptions }
  $svc = Get-Service wuauserv -ErrorAction SilentlyContinue; if ($svc) { $au.service_start = [string]$svc.StartType; $au.service_status = [string]$svc.Status }
  $r.auto_update = $au } catch { $r.errors.auto_update = $_.Exception.Message }
try { $n = @{}
  $d = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -ErrorAction SilentlyContinue
  $n.llmnr_policy = $(if ($d -and $d.PSObject.Properties['EnableMulticastNameResolution']) { [int]$d.EnableMulticastNameResolution } else { $null })
  $n.netbios_interfaces = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' -ErrorAction SilentlyContinue | ForEach-Object { $o = (Get-ItemProperty $_.PSPath).NetbiosOptions; @{ name=$_.PSChildName; option=$(if ($o -ne $null) { [int]$o } else { 0 }) } })
  $r.name_resolution = $n } catch { $r.errors.name_resolution = $_.Exception.Message }
try { $ps = @{}
  $sb = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ErrorAction SilentlyContinue
  $ps.script_block = $(if ($sb) { [int]$sb.EnableScriptBlockLogging } else { $null })
  $ml = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' -ErrorAction SilentlyContinue
  $ps.module = $(if ($ml) { [int]$ml.EnableModuleLogging } else { $null })
  $tr = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' -ErrorAction SilentlyContinue
  $ps.transcription = $(if ($tr) { [int]$tr.EnableTranscripting } else { $null })
  $r.powershell_logging = $ps } catch { $r.errors.powershell_logging = $_.Exception.Message }
$r | ConvertTo-Json -Depth 5 -Compress
"""


def _ps(script: str, timeout: float = 240.0) -> tuple[int, str]:
    enc = base64.b64encode(script.encode("utf-16-le")).decode()
    return _run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                 "-EncodedCommand", enc], timeout)


def parse_auditpol(text: str) -> dict:
    """`auditpol /get /category:*` (English) → {subcategory: 'Success and Failure' | 'Success' | 'Failure' | 'No Auditing'}."""
    out = {}
    for line in (text or "").splitlines():
        m = re.match(r"^\s{2,}(\S.*?)\s{2,}(Success and Failure|Success|Failure|No Auditing)\s*$", line)
        if m:
            out[m.group(1).strip()] = m.group(2)
    return out


def normalize_windows_bench(raw: dict) -> dict:
    """Second-run facts → `bench` block of the posture (pure; unit-tested)."""
    errors = dict(raw.get("errors") or {})
    b: dict = {"errors": errors}
    u = raw.get("uac")
    if u is not None:
        b["uac"] = {"enabled": _int(u.get("enable_lua")) == 1 if u.get("enable_lua") is not None else None,
                    "consent_admin": _int(u.get("consent_admin")), "secure_desktop": _int(u.get("secure_desktop"))}
    if raw.get("auditpol") is not None:
        b["audit_policy"] = parse_auditpol(raw.get("auditpol"))
    au = raw.get("auto_update")
    if au is not None:
        pol_off = _int(au.get("policy_no_auto_update")) == 1
        opt = _int(au.get("policy_au_options")) or _int(au.get("au_options"))
        b["auto_update"] = {"policy_disabled": pol_off, "au_options": opt, "service_start": au.get("service_start"),
                            "service_status": au.get("service_status"),
                            "enabled": (not pol_off) and opt != 1 and str(au.get("service_start") or "").lower() != "disabled"}
    n = raw.get("name_resolution")
    if n is not None:
        ifs = n.get("netbios_interfaces") or []
        b["name_resolution"] = {"llmnr_disabled": _int(n.get("llmnr_policy")) == 0 if n.get("llmnr_policy") is not None else False,
                                "llmnr_policy": _int(n.get("llmnr_policy")),
                                "netbios_disabled_all": bool(ifs) and all(_int(i.get("option")) == 2 for i in ifs),
                                "netbios_interfaces": len(ifs),
                                "netbios_enabled_count": sum(1 for i in ifs if _int(i.get("option")) != 2)}
    p = raw.get("powershell_logging")
    if p is not None:
        b["powershell_logging"] = {"script_block": _int(p.get("script_block")) == 1, "module": _int(p.get("module")) == 1,
                                   "transcription": _int(p.get("transcription")) == 1}
    return b


def parse_net_accounts(text: str) -> dict:
    """`net accounts` (English labels) → policy numbers; used when secedit is unavailable."""
    out = {}
    keys = {"minimum password length": "min_length", "maximum password age": "max_age_days",
            "length of password history maintained": "history", "lockout threshold": "lockout_threshold",
            "lockout duration": "lockout_duration_min"}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = re.sub(r"\(.*?\)", "", k).strip().lower()
        if k in keys:
            v = v.strip()
            out[keys[k]] = 0 if v.lower() in ("never", "none", "unlimited") else _int(v)
    return out


def _av_state(state) -> tuple[Optional[bool], Optional[bool]]:
    """WMI SecurityCenter2 productState → (enabled, up_to_date)."""
    try:
        s = int(state)
    except (TypeError, ValueError):
        return None, None
    return ((s >> 12) & 0xF) == 1, ((s >> 4) & 0xF) == 0


def normalize_windows(raw: dict) -> dict:
    errors = dict(raw.get("errors") or {})
    osr = raw.get("os") or {}
    ptype = {1: "workstation", 2: "domain_controller", 3: "server"}.get(_int(osr.get("product_type")), None)
    out: dict = {"os_family": "windows", "errors": errors}
    out["os"] = {"name": osr.get("caption"), "version": osr.get("display_version") or osr.get("version"),
                 "build": f"{osr.get('build')}.{osr.get('ubr')}" if osr.get("build") and osr.get("ubr") is not None else osr.get("build"),
                 "product_type": ptype, "last_boot": osr.get("last_boot")}
    out["domain"] = {"joined": osr.get("domain_joined"), "name": osr.get("domain")}

    # anti-malware
    products = []
    for p in raw.get("av_products") or []:
        en, utd = _av_state(p.get("state"))
        products.append({"name": p.get("name"), "enabled": en, "up_to_date": utd, "source": "SecurityCenter2"})
    d = raw.get("defender")
    if d:
        sig_age = _int(d.get("signature_age_days"))
        products.append({"name": "Microsoft Defender Antivirus", "source": "Get-MpComputerStatus",
                         "enabled": bool(d.get("antivirus_enabled") and d.get("am_service_enabled")) and str(d.get("running_mode") or "Normal") != "Passive Mode",
                         "realtime": d.get("realtime_enabled"), "up_to_date": sig_age is not None and sig_age <= 3,
                         "signature_age_days": sig_age, "signature_updated": d.get("signature_updated"),
                         "running_mode": d.get("running_mode"), "tamper_protected": d.get("tamper_protected")})
    out["antivirus"] = {"products": products, "edr_processes": edr_processes(),
                        "protected": any(p.get("enabled") and p.get("up_to_date") is not False
                                         and p.get("realtime") is not False for p in products) or None}

    fw = raw.get("firewall")
    if fw is not None:
        out["firewall"] = {"profiles": fw, "enabled": bool(fw) and all(p.get("enabled") for p in fw),
                           "backend": "windows-firewall",
                           "detail": ", ".join(f"{p.get('name')}={'on' if p.get('enabled') else 'OFF'}" for p in fw)}
    else:
        out["firewall"] = {"enabled": None, "detail": errors.get("firewall")}

    bl = raw.get("bitlocker")
    if bl is not None:
        vols = [{"mount": v.get("mount"), "os_volume": "operat" in str(v.get("volume_type", "")).lower(),
                 "encrypted": str(v.get("protection")).lower() in ("on", "1"), "status": v.get("status")} for v in bl]
        sysv = [v for v in vols if v["os_volume"]]
        out["disk_encryption"] = {"method": "bitlocker", "volumes": vols,
                                  "system_volume_encrypted": (sysv[0]["encrypted"] if sysv else None)}
    else:
        out["disk_encryption"] = {"method": "bitlocker", "system_volume_encrypted": None, "detail": errors.get("bitlocker")}

    hf, wu = raw.get("hotfix") or {}, raw.get("wu_history") or {}
    cands = [(hf.get("latest_installed"), hf.get("latest_id"), "Get-HotFix"),
             (wu.get("latest"), wu.get("latest_title"), "Windows Update history")]
    cands = [c for c in cands if c[0]]
    cands.sort(key=lambda c: c[0], reverse=True)
    last = cands[0] if cands else (None, None, None)
    out["patching"] = {"last_patch_at": last[0], "last_patch_id": last[1], "source": last[2],
                       "patch_age_days": _age_days(last[0]), "hotfix_count": hf.get("count"),
                       "pending_updates": None}

    members = []
    for m in raw.get("local_admins") or []:
        sid = str(m.get("sid") or "")
        cls = str(m.get("class") or "")
        name = str(m.get("name") or "")
        builtin = sid.endswith("-500") or sid.endswith("-512") or sid.startswith("S-1-12-1-") and cls.lower() == "group" \
            or name.lower().endswith("\\domain admins") or name.lower().endswith("\\administrator")
        members.append({"name": name, "type": cls.lower() or None, "source": m.get("source"), "builtin": bool(builtin)})
    out["admins"] = {"group": "Administrators", "members": members,
                     "non_builtin_users": [m["name"] for m in members if not m["builtin"] and (m["type"] or "user") == "user"]}
    if raw.get("local_admins") is None:
        out["admins"]["members"] = None

    sa = raw.get("secedit") or {}
    if sa:
        pp = {"min_length": _int(sa.get("MinimumPasswordLength")), "complexity": sa.get("PasswordComplexity") == "1",
              "max_age_days": _int(sa.get("MaximumPasswordAge")), "history": _int(sa.get("PasswordHistorySize")),
              "lockout_threshold": _int(sa.get("LockoutBadCount")), "lockout_duration_min": _int(sa.get("LockoutDuration")),
              "source": "secedit (local security policy)"}
    else:
        pp = {**parse_net_accounts(raw.get("net_accounts") or ""), "complexity": None, "source": "net accounts"}
    if (out["domain"] or {}).get("joined"):
        pp["note"] = "domain member: domain accounts follow the domain password policy"
    out["password_policy"] = pp

    sl = raw.get("screen_lock") or {}
    timeouts = []
    if sl.get("machine_inactivity_seconds"):
        timeouts.append(("machine inactivity limit (policy)", int(sl["machine_inactivity_seconds"]), True))
    pol = sl.get("policy") or {}
    if str(pol.get("active")) == "1" and str(pol.get("secure")) == "1" and _int(pol.get("timeout")):
        timeouts.append(("screen saver (machine policy)", _int(pol.get("timeout")), True))
    users = sl.get("users") or []
    user_ok = [u for u in users if str(u.get("active")) == "1" and str(u.get("secure")) == "1" and _int(u.get("timeout"))]
    if users and len(user_ok) == len(users):
        timeouts.append(("screen saver (every signed-in user)", max(_int(u.get("timeout")) for u in user_ok), False))
    best = min(timeouts, key=lambda t: t[1]) if timeouts else None
    out["screen_lock"] = {"timeout_seconds": best[1] if best else None, "secure": bool(best),
                          "source": best[0] if best else "no inactivity lock configured",
                          "users_checked": len(users)}

    rdp = raw.get("rdp") or {}
    out["remote_access"] = {"rdp_enabled": rdp.get("enabled"), "rdp_nla": rdp.get("nla")}
    usb = raw.get("usb") or {}
    blocked = usb.get("usbstor_start") == 4 or usb.get("deny_all") == 1 or (usb.get("deny_write") == 1 and usb.get("deny_read") == 1)
    out["usb_storage"] = {"blocked": bool(blocked), "write_blocked": bool(blocked or usb.get("deny_write") == 1),
                          "detail": usb or "no removable-storage restriction configured"}
    t = raw.get("time") or {}
    status = str(t.get("status") or "")
    synced = None
    if str(t.get("service")).lower() == "running":
        synced = not re.search(r"Local CMOS Clock|Free-running System Clock|0x80070426", status, re.I)
    elif t:
        synced = False
    out["time_sync"] = {"synchronized": synced, "source": f"w32time {t.get('service')} ({t.get('type')}) {t.get('ntp_server') or ''}".strip()}
    bi = {str(a.get("sid", ""))[-3:]: a for a in raw.get("builtin_accounts") or []}
    out["hardening"] = {"smb1_enabled": raw.get("smb1"),
                        "guest_enabled": (bi.get("501") or {}).get("enabled"),
                        "builtin_admin_enabled": (bi.get("500") or {}).get("enabled")}
    return out


def collect_windows() -> dict:
    rc, out = _ps(WIN_SCRIPT)
    start = out.find("{")
    try:
        raw = json.loads(out[start:]) if start >= 0 else {}
    except ValueError:
        raw = {}
    if not raw:
        return {"os_family": "windows", "errors": {"powershell": f"exit {rc}: {out.strip()[:300]}"}}
    data = normalize_windows(raw)
    rc2, out2 = _ps(WIN_BENCH_SCRIPT, 120.0)
    start = out2.find("{")
    try:
        raw2 = json.loads(out2[start:]) if start >= 0 else {}
    except ValueError:
        raw2 = {}
    if raw2:
        data["bench"] = normalize_windows_bench(raw2)
    else:
        data["errors"]["bench"] = f"benchmark facts: exit {rc2}: {out2.strip()[:200]}"
    return data


# ══════════════════════════════════ Linux ═════════════════════════════════════
def _os_release() -> dict:
    d = {}
    for line in _read("/etc/os-release").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            d[k.strip()] = v.strip().strip('"')
    if not d:
        rel = _read("/etc/redhat-release").strip()
        if rel:
            d = {"PRETTY_NAME": rel}
    return d


def linux_firewall() -> dict:
    found = []
    if shutil.which("firewall-cmd"):
        rc, out = _run(["firewall-cmd", "--state"], 20)
        if "running" in out and "not" not in out:
            found.append("firewalld running")
    if shutil.which("ufw"):
        rc, out = _run(["ufw", "status"], 20)
        if re.search(r"Status:\s*active", out):
            found.append("ufw active")
    nft_rules = 0
    if shutil.which("nft"):
        rc, out = _run(["nft", "list", "ruleset"], 20)
        if rc == 0:
            table = None
            for line in out.splitlines():
                s = line.strip()
                if s.startswith("table "):
                    table = s
                    continue
                if table and "guardlynx" in table:       # our own AI-policy table is not a host firewall
                    continue
                if re.search(r"hook input .*policy drop", s) or re.search(r"\b(drop|reject)\b", s) and not s.startswith("chain"):
                    nft_rules += 1
            if nft_rules:
                found.append(f"nftables: {nft_rules} drop/reject rule(s)")
    if shutil.which("iptables"):
        rc, out = _run(["iptables", "-S", "INPUT"], 20)
        if rc == 0:
            pol = re.search(r"^-P INPUT (\w+)", out, re.M)
            rules = [l for l in out.splitlines() if l.startswith("-A INPUT")]
            if (pol and pol.group(1) in ("DROP", "REJECT")) or any(("DROP" in l or "REJECT" in l) for l in rules):
                found.append(f"iptables INPUT policy {pol.group(1) if pol else '?'}, {len(rules)} rule(s)")
    return {"enabled": bool(found), "backend": found[0].split()[0].rstrip(":") if found else None,
            "detail": "; ".join(found) or "no active host firewall found (firewalld, ufw, nftables, iptables)"}


def linux_luks() -> dict:
    src = ""
    if shutil.which("findmnt"):
        rc, out = _run(["findmnt", "-no", "SOURCE", "/"], 10)
        src = out.strip().splitlines()[0] if rc == 0 and out.strip() else ""
    if not src:
        for line in _read("/proc/mounts").splitlines():
            parts = line.split()
            if len(parts) > 1 and parts[1] == "/":
                src = parts[0]
    crypt_root = None
    chain = ""
    if src and shutil.which("lsblk"):
        rc, out = _run(["lsblk", "-s", "-rno", "NAME,TYPE", src], 10)
        if rc == 0:
            chain = " ← ".join(l.strip() for l in out.splitlines() if l.strip())
            crypt_root = any(l.split()[-1] == "crypt" for l in out.splitlines() if l.split())
    vols = []
    if shutil.which("lsblk"):
        rc, out = _run(["lsblk", "-rno", "NAME,TYPE,FSTYPE,MOUNTPOINT"], 10)
        for l in out.splitlines() if rc == 0 else []:
            p = l.split()
            if len(p) >= 2 and (p[1] == "crypt" or (len(p) > 2 and p[2] == "crypto_LUKS")):
                vols.append({"name": p[0], "type": p[1], "mount": p[3] if len(p) > 3 else None})
    return {"method": "luks", "system_volume_encrypted": crypt_root, "root_source": src,
            "detail": chain or None, "volumes": vols}


def linux_patching() -> dict:
    last, source = None, None
    if shutil.which("rpm"):
        rc, out = _run(["rpm", "-qa", "--qf", "%{INSTALLTIME}\\n"], 120)
        ts = [int(x) for x in out.split() if x.isdigit()] if rc == 0 else []
        if ts:
            last, source = max(ts), "rpm install times"
    elif os.path.isdir("/var/lib/dpkg/info"):
        try:
            last = max(e.stat().st_mtime for e in os.scandir("/var/lib/dpkg/info") if e.name.endswith(".list"))
            source = "dpkg package lists"
        except (OSError, ValueError):
            pass
    pending = security = None
    tool = shutil.which("dnf") or shutil.which("yum")
    if tool:
        rc, out = _run([tool, "-C", "-q", "check-update"], 180)
        if rc in (0, 100):
            pending = sum(1 for l in out.splitlines()
                          if re.match(r"^\S+\.\S+\s+\S+\s+\S+\s*$", l) and not l.startswith(("Obsoleting", "Security:")))
            rc2, out2 = _run([tool, "-C", "-q", "updateinfo", "list", "security"] if "yum" in tool
                             else [tool, "-C", "-q", "updateinfo", "list", "--security"], 180)
            if rc2 == 0:
                security = sum(1 for l in out2.splitlines() if re.search(r"\b(RH|EL|AL|OL)\w*SA-|security", l, re.I) and len(l.split()) >= 3)
    elif shutil.which("apt-get"):
        rc, out = _run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], 180)
        if rc == 0:
            inst = [l for l in out.splitlines() if l.startswith("Inst ")]
            pending, security = len(inst), sum(1 for l in inst if "-security" in l)
    return {"last_patch_at": _iso(last), "source": source, "patch_age_days": _age_days(_iso(last)),
            "pending_updates": pending, "pending_security": security,
            "cache_note": "pending counts come from the local package cache (no repository call)"}


def linux_admins() -> dict:
    members, sudoers = [], []
    groups = {}
    for line in _read("/etc/group").splitlines():
        p = line.split(":")
        if len(p) >= 4 and p[0] in ("wheel", "sudo", "admin"):
            groups[p[0]] = [m for m in p[3].split(",") if m]
    for g, ms in groups.items():
        members += [{"name": m, "type": "user", "via": f"group {g}", "builtin": False} for m in ms]
    files = ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*"))
    for f in files:
        for line in _read(f).splitlines():
            s = line.strip()
            if not s or s.startswith(("#", "Defaults", "Cmnd_Alias", "User_Alias", "Host_Alias", "Runas_Alias", "@include", "#include")):
                continue
            if re.search(r"=\s*(\([^)]*\)\s*)?(NOPASSWD:\s*)?ALL\s*$", s):
                who = s.split()[0]
                sudoers.append({"grant": s[:160], "file": f})
                if who.startswith("%"):
                    g = who[1:]
                    if g not in groups:
                        gm = [l.split(":")[3] for l in _read("/etc/group").splitlines() if l.split(":")[0] == g and len(l.split(":")) >= 4]
                        for m in (gm[0].split(",") if gm and gm[0] else []):
                            members.append({"name": m, "type": "user", "via": f"sudoers %{g}", "builtin": False})
                elif who != "root":
                    members.append({"name": who, "type": "user", "via": f"sudoers ({os.path.basename(f)})", "builtin": False})
    uid0 = [l.split(":")[0] for l in _read("/etc/passwd").splitlines() if len(l.split(":")) > 2 and l.split(":")[2] == "0"]
    for u in uid0:
        members.append({"name": u, "type": "user", "via": "UID 0", "builtin": u == "root"})
    seen, uniq = set(), []
    for m in members:
        if (m["name"], m["via"]) not in seen:
            seen.add((m["name"], m["via"]))
            uniq.append(m)
    return {"group": "sudo / wheel", "members": uniq, "sudoers_all_grants": sudoers[:50],
            "non_builtin_users": sorted({m["name"] for m in uniq if not m["builtin"]}),
            "extra_uid0": [u for u in uid0 if u != "root"]}


def _conf_value(text: str, key: str, sep: str = None) -> Optional[str]:
    val = None
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split("=", 1) if sep == "=" else s.split(None, 1)
        if len(parts) == 2 and parts[0].strip() == key:
            val = parts[1].strip()
    return val


def linux_password_policy() -> dict:
    ld = _read("/etc/login.defs")
    pq = _read("/etc/security/pwquality.conf") + "\n" + "\n".join(_read(f) for f in sorted(glob.glob("/etc/security/pwquality.conf.d/*.conf")))
    pam = "\n".join(_read(f) for f in ("/etc/pam.d/system-auth", "/etc/pam.d/password-auth",
                                         "/etc/pam.d/common-password", "/etc/pam.d/common-auth"))
    minlen = _int(_conf_value(pq, "minlen", "="))
    m = re.search(r"pam_(?:pwquality|cracklib)\.so.*\bminlen=(\d+)", pam)
    if m:
        minlen = int(m.group(1))
    if minlen is None:
        minlen = _int(_conf_value(ld, "PASS_MIN_LEN"))
    minclass = _int(_conf_value(pq, "minclass", "="))
    credits = [_int(_conf_value(pq, k, "=")) for k in ("dcredit", "ucredit", "lcredit", "ocredit")]
    complexity = (minclass or 0) >= 3 or sum(1 for c in credits if c is not None and c < 0) >= 3
    deny = None
    m = re.search(r"pam_(?:faillock|tally2)\.so.*\bdeny=(\d+)", pam)
    if m:
        deny = int(m.group(1))
    fl = _read("/etc/security/faillock.conf")
    if deny is None and "pam_faillock" in pam:
        deny = _int(_conf_value(fl, "deny", "=")) or 3      # faillock default deny=3
    return {"min_length": minlen, "complexity": complexity, "max_age_days": _int(_conf_value(ld, "PASS_MAX_DAYS")),
            "lockout_threshold": deny or 0, "history": None,
            "source": "login.defs + pwquality + PAM (faillock/tally2)"}


def linux_ssh() -> dict:
    eff = {}
    if shutil.which("sshd") or os.path.exists("/usr/sbin/sshd"):
        rc, out = _run([shutil.which("sshd") or "/usr/sbin/sshd", "-T"], 15)
        if rc == 0:
            for line in out.splitlines():
                p = line.split(None, 1)
                if len(p) == 2:
                    eff[p[0].lower()] = p[1].strip()
    if not eff:
        cfg = _read("/etc/ssh/sshd_config")
        for k in ("PermitRootLogin", "PasswordAuthentication"):
            v = _conf_value(cfg, k)
            if v:
                eff[k.lower()] = v
        src = "sshd_config"
    else:
        src = "sshd -T"
    version = None
    if shutil.which("ssh"):
        try:                                       # `ssh -V` prints its version on stderr with exit 0
            pv = subprocess.run(["ssh", "-V"], capture_output=True, timeout=10)
            txt = (pv.stderr or pv.stdout or b"").decode("utf-8", "replace").strip()
            version = (txt.splitlines() or [None])[0]
        except (OSError, subprocess.TimeoutExpired):
            version = None
    proto = eff.get("protocol") or _conf_value(_read("/etc/ssh/sshd_config"), "Protocol")
    return {"ssh_permit_root_login": eff.get("permitrootlogin"), "ssh_password_auth": eff.get("passwordauthentication"),
            "ssh_protocol": proto, "ssh_version": version, "ssh_max_auth_tries": eff.get("maxauthtries"),
            "ssh_source": src if eff else None, "ssh_installed": bool(eff) or os.path.exists("/etc/ssh/sshd_config")}


# ── v9.1 OS benchmark facts (judged on the server by compliance/os_bench.py) ──
RISKY_PORTS = {21: "ftp", 23: "telnet", 69: "tftp", 111: "rpcbind", 512: "rexec", 513: "rlogin", 514: "rsh",
               2049: "nfs", 5900: "vnc", 6000: "x11"}


def parse_ss_listen(text: str) -> list[dict]:
    """`ss -tulnpH` → [{proto, addr, port, process}]; dedupes per (proto, port, addr)."""
    out, seen = [], set()
    for line in (text or "").splitlines():
        p = line.split()
        if len(p) < 5 or p[0] not in ("tcp", "udp"):
            continue
        local = p[4] if p[1] in ("LISTEN", "UNCONN") else p[3]
        addr, _, port = local.rpartition(":")
        if not port.isdigit():
            continue
        m = re.search(r'users:\(\("([^"]+)"', line)
        key = (p[0], int(port), addr)
        if key in seen:
            continue
        seen.add(key)
        out.append({"proto": p[0], "addr": addr.strip("[]"), "port": int(port), "process": m.group(1) if m else None})
    return out


def linux_sudo_nopasswd() -> list[str]:
    grants = []
    for f in ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*")):
        for line in _read(f).splitlines():
            s = line.strip()
            if s and not s.startswith("#") and "NOPASSWD" in s and not s.startswith("Defaults"):
                grants.append(f"{os.path.basename(f)}: {s[:140]}")
    return grants[:40]


def linux_world_writable_in_path() -> dict:
    dirs = []
    for d in (os.environ.get("PATH") or "").split(os.pathsep) + ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"]:
        if d and d not in dirs:
            dirs.append(d)
    bad, checked = [], 0
    for d in dirs:
        try:
            st = os.stat(d)
        except OSError:
            continue
        if st.st_mode & 0o002:
            bad.append(f"{d}/ (directory)")
        try:
            with os.scandir(d) as it:
                for e in it:
                    checked += 1
                    if checked > 20000:
                        break
                    try:
                        if e.is_file(follow_symlinks=False) and e.stat(follow_symlinks=False).st_mode & 0o002:
                            bad.append(e.path)
                    except OSError:
                        continue
        except OSError:
            continue
    return {"dirs": dirs, "checked": checked, "world_writable": bad[:50]}


def linux_unattended_upgrades() -> dict:
    found = []
    if shutil.which("systemctl"):
        for unit in ("dnf-automatic.timer", "dnf-automatic-install.timer", "dnf-automatic-download.timer", "yum-cron.service",
                     "unattended-upgrades.service", "apt-daily-upgrade.timer"):
            rc, out = _run(["systemctl", "is-enabled", unit], 5)
            if out.strip() in ("enabled", "static", "indirect") and rc == 0:
                found.append(unit)
    apt = _read("/etc/apt/apt.conf.d/20auto-upgrades")
    if re.search(r'Unattended-Upgrade\s+"1"', apt):
        found.append("apt 20auto-upgrades Unattended-Upgrade=1")
    dnf_auto = _read("/etc/dnf/automatic.conf")
    apply_updates = _conf_value(dnf_auto, "apply_updates", "=")
    return {"enabled": bool(found), "units": found, "dnf_apply_updates": apply_updates}


def linux_core_dumps() -> dict:
    limits = "\n".join([_read("/etc/security/limits.conf")] + [_read(f) for f in sorted(glob.glob("/etc/security/limits.d/*.conf"))])
    hard_core_0 = bool(re.search(r"^\s*\*\s+hard\s+core\s+0\s*$", limits, re.M))
    suid = None
    try:
        suid = int(_read("/proc/sys/fs/suid_dumpable").strip() or "-1")
    except ValueError:
        suid = None
    storage = _conf_value(_read("/etc/systemd/coredump.conf"), "Storage", "=")
    return {"hard_core_0": hard_core_0, "suid_dumpable": suid, "systemd_storage": storage,
            "restricted": hard_core_0 and suid == 0}


def linux_umask() -> dict:
    ld = _int(_conf_value(_read("/etc/login.defs"), "UMASK"))
    vals = []
    for f in ["/etc/profile", "/etc/bashrc", "/etc/bash.bashrc"] + sorted(glob.glob("/etc/profile.d/*.sh")):
        for m in re.finditer(r"^\s*umask\s+(\d{3,4})", _read(f), re.M):
            vals.append((m.group(1), f))
    best = None
    for v, f in vals:
        try:
            if best is None or int(v, 8) > int(best[0], 8):
                best = (v, f)
        except ValueError:
            continue
    try:
        ld_s = f"{ld:03d}" if ld is not None else None
    except (TypeError, ValueError):
        ld_s = None
    return {"login_defs": ld_s, "shell": best[0] if best else None, "shell_source": best[1] if best else None}


def linux_apparmor() -> dict:
    enabled = None
    if os.path.exists("/sys/module/apparmor/parameters/enabled"):
        enabled = _read("/sys/module/apparmor/parameters/enabled").strip().upper().startswith("Y")
    profiles = None
    if os.path.exists("/sys/kernel/security/apparmor/profiles"):
        profiles = sum(1 for l in _read("/sys/kernel/security/apparmor/profiles").splitlines() if "(enforce)" in l)
    return {"enabled": enabled, "enforced_profiles": profiles}


def linux_listening() -> dict:
    if not shutil.which("ss"):
        return {"available": False, "services": []}
    rc, out = _run(["ss", "-tulnpH"], 15)
    if rc != 0:
        rc, out = _run(["ss", "-tulnH"], 15)
    if rc != 0:
        return {"available": False, "services": [], "error": out.strip()[:120]}
    svcs = parse_ss_listen(out)
    risky = [s for s in svcs if s["port"] in RISKY_PORTS and s["addr"] not in ("127.0.0.1", "::1", "[::1]")]
    return {"available": True, "count": len(svcs), "services": svcs[:200],
            "risky": [{**s, "service": RISKY_PORTS[s["port"]]} for s in risky]}


def linux_bench() -> dict:
    b: dict = {"errors": {}}
    for key, fn in (("sudo_nopasswd", linux_sudo_nopasswd), ("path_writable", linux_world_writable_in_path),
                    ("unattended_upgrades", linux_unattended_upgrades), ("core_dumps", linux_core_dumps),
                    ("umask", linux_umask), ("apparmor", linux_apparmor), ("listening", linux_listening)):
        try:
            b[key] = fn()
        except Exception as e:                                   # noqa: BLE001
            b["errors"][key] = str(e)[:200]
    return b


def linux_tmout() -> dict:
    best = None
    for f in ["/etc/profile", "/etc/bashrc", "/etc/bash.bashrc"] + sorted(glob.glob("/etc/profile.d/*.sh")):
        for line in _read(f).splitlines():
            m = re.search(r"^\s*(?:readonly\s+|export\s+|declare\s+-[rx]+\s+)*TMOUT=(\d+)", line)
            if m and int(m.group(1)) > 0:
                v = int(m.group(1))
                if best is None or v < best[0]:
                    best = (v, f)
    return {"timeout_seconds": best[0] if best else None, "secure": bool(best),
            "source": f"TMOUT in {best[1]}" if best else "no shell TMOUT configured"}


def linux_usb() -> dict:
    rules = []
    for f in sorted(glob.glob("/etc/modprobe.d/*.conf")):
        for line in _read(f).splitlines():
            s = line.strip()
            if re.match(r"^(install\s+usb[-_]storage\s+/bin/(true|false)|blacklist\s+usb[-_]storage)\b", s):
                rules.append(f"{os.path.basename(f)}: {s}")
    loaded = "usb_storage" in _read("/proc/modules")
    blocked = any(r for r in rules if "install" in r) or (bool(rules) and not loaded)
    return {"blocked": bool(blocked), "write_blocked": bool(blocked), "module_loaded": loaded,
            "detail": "; ".join(rules) or "usb-storage module not restricted"}


def linux_time() -> dict:
    if shutil.which("timedatectl"):
        rc, out = _run(["timedatectl", "status"], 10)
        m = re.search(r"(?:NTP|System clock) synchronized:\s*(yes|no)", out)
        if m:
            return {"synchronized": m.group(1) == "yes", "source": "timedatectl"}
    if shutil.which("chronyc"):
        rc, out = _run(["chronyc", "tracking"], 10)
        if rc == 0:
            return {"synchronized": "Normal" in out, "source": "chronyc tracking"}
    if shutil.which("ntpstat"):
        rc, out = _run(["ntpstat"], 10)
        return {"synchronized": rc == 0, "source": "ntpstat"}
    return {"synchronized": None, "source": "no time-sync tool found"}


def linux_hardening() -> dict:
    se = None
    if shutil.which("getenforce"):
        rc, out = _run(["getenforce"], 5)
        se = out.strip() or None
    auditd = None
    if shutil.which("systemctl"):
        rc, out = _run(["systemctl", "is-active", "auditd"], 5)
        auditd = out.strip() == "active"
    if auditd is None:
        auditd = any(os.path.exists(f"/proc/{p}/comm") and _read(f"/proc/{p}/comm").strip() == "auditd"
                     for p in os.listdir("/proc") if p.isdigit())
    return {"selinux": se, "auditd_running": auditd}


def collect_linux() -> dict:
    out: dict = {"os_family": "linux", "errors": {}}
    rel = _os_release()
    out["os"] = {"name": rel.get("PRETTY_NAME") or platform.platform(), "version": rel.get("VERSION_ID"),
                 "id": rel.get("ID"), "kernel": platform.release(), "product_type": "server"}
    for key, fn in (("firewall", linux_firewall), ("disk_encryption", linux_luks), ("patching", linux_patching),
                    ("admins", linux_admins), ("password_policy", linux_password_policy),
                    ("remote_access", linux_ssh), ("screen_lock", linux_tmout), ("usb_storage", linux_usb),
                    ("time_sync", linux_time), ("hardening", linux_hardening), ("bench", linux_bench)):
        try:
            out[key] = fn()
        except Exception as e:                         # one failing check never hides the others
            out["errors"][key] = str(e)[:300]
    edr = edr_processes()
    out["antivirus"] = {"products": [{"name": n, "enabled": True, "up_to_date": None, "source": "running process"} for n in edr],
                        "edr_processes": edr, "protected": bool(edr)}
    return out


def collect() -> dict:
    t0 = time.monotonic()
    try:
        data = collect_windows() if sys.platform == "win32" else collect_linux()
    except Exception as e:
        data = {"os_family": "windows" if sys.platform == "win32" else "linux", "errors": {"collector": str(e)[:300]}}
    try:
        from version import AGENT_VERSION
    except Exception:
        AGENT_VERSION = None
    data.update({"schema": SCHEMA, "collected_at": datetime.now(timezone.utc).isoformat(),
                 "duration_ms": int((time.monotonic() - t0) * 1000), "agent_version": AGENT_VERSION})
    return data


class PostureCollector:
    def __init__(self, dispatch: Callable, machine_info: dict, interval: float = INTERVAL,
                 start_delay: float = START_DELAY):
        self._dispatch = dispatch
        self._mi = machine_info
        self._interval = max(600.0, float(interval))
        self._delay = float(start_delay)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self.last: Optional[dict] = None
        self._patch = None                           # v9.1 PatchCollector (collectors/patch_collector.py)

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="posture")
        self._thread.start()
        if self._patch is not None:                 # v9.1: patch inventory rides on the same lifecycle
            try:
                self._patch.start()
            except Exception as e:                   # noqa: BLE001
                print(f"[posture] patch collector failed to start: {e}")

    def stop(self):
        self._stop.set()
        if self._patch is not None:
            self._patch.stop()

    def _loop(self):
        if self._stop.wait(self._delay):
            return
        while not self._stop.is_set():
            self.report()
            self._stop.wait(self._interval)

    def report(self) -> dict:
        """Collect now and send one posture event; returns the posture."""
        with self._lock:                      # a command and the timer never run together
            data = collect()
            self.last = data
            ev = {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                  "category": "posture", "action": "posture_report", "outcome": "success",
                  "severity": "info", "collector": "posture", "posture": data}
            try:
                self._dispatch(ev, self._mi)
            except Exception as e:
                print(f"[posture] dispatch failed: {e}")
            n_err = len(data.get("errors") or {})
            print(f"[posture] report sent ({data.get('duration_ms')} ms{f', {n_err} check(s) failed' if n_err else ''})")
            return data


_INSTANCE: Optional[PostureCollector] = None


def create(dispatch: Callable, machine_info: dict) -> PostureCollector:
    global _INSTANCE
    _INSTANCE = PostureCollector(dispatch, machine_info)
    try:                                              # v9.1: the patch inventory collector shares this lifecycle,
        from collectors import patch_collector        # so agent.py needs no new line
        _INSTANCE._patch = patch_collector.create(dispatch, machine_info)
    except Exception as e:                            # noqa: BLE001
        print(f"[posture] patch collector unavailable: {e}")
    try:                                              # v9.3: software inventory for vulnerability matching (daily),
        from collectors import vuln_inventory         # started here too so agent.py needs no new line
        vuln_inventory.create(dispatch, machine_info).start()
    except Exception as e:                            # noqa: BLE001
        print(f"[posture] vulnerability inventory collector unavailable: {e}")
    try:                                              # v9.4: containers (Docker / Podman / CRI, Kubernetes node agent),
        from collectors.containers import collector as _containers   # started here too so agent.py needs no new line
        _c = _containers.create(dispatch, machine_info)
        if _c is not None:
            _c.start()
    except Exception as e:                            # noqa: BLE001
        print(f"[posture] containers collector unavailable: {e}")
    return _INSTANCE


def scan_now() -> dict:
    """`posture_scan` command: collect and send a report immediately."""
    if _INSTANCE is None:
        return {"success": False, "error": "posture collector is not running"}
    data = _INSTANCE.report()
    return {"success": True, "collected_at": data.get("collected_at"), "errors": data.get("errors") or {}}
