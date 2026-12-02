# RADIS-Agent - complete uninstall for Windows (v9.1, v9.5.5).
#   PowerShell as Administrator:
#   Set-ExecutionPolicy Bypass -Scope Process -Force; .\uninstall-windows.ps1
#   The installer saves a copy as C:\sentinel-agent\uninstall.ps1 (works offline).
#   The paste-only command that finds the server in .env is in src/scripts/UNINSTALL.md.
# Safe to run twice. Removes the service (NSSM or sc), stray processes, the
# install folder C:\sentinel-agent (binary, .env, logs, retry cache), every
# firewall rule the agent created ("RADIS ...") and the Image File Execution
# Options redirects it set for blocked programs (only keys marked GuardLynxBlock)
# and (v9.5.5) the RADIS VPN tunnel the installer set up (WireGuard tunnel
# service "guardlynx" / OpenVPN auto-start profile guardlynx.ovpn; WireGuard and
# OpenVPN themselves stay installed).
# Add -KeepConfig to keep the .env, logs and the tunnel profile.
param([switch]$KeepConfig, [switch]$Escaped)
$ErrorActionPreference = "Continue"
function Say($m) { Write-Host "[uninstall] $m" }
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Run this in PowerShell started as Administrator." -ForegroundColor Red; exit 1
}
$InstallDir = "C:\sentinel-agent"
$Services   = @("sentinel-agent", "guardlynx-agent")
# v9.5.5: never run from inside the folder that is about to be deleted (a window opened in
# C:\sentinel-agent kept the folder and the uninstall "finished with warnings")
try { Set-Location -Path $env:SystemRoot -ErrorAction Stop } catch { Set-Location -Path "C:\" -ErrorAction SilentlyContinue }
$EscTask    = "GuardLynx-Uninstall"

# 0. v9.3.5: started by the agent itself (Remove on the console)? NSSM kills the agent's whole process tree
#    when the service stops - that would kill this script too. Re-run it from a one-off SYSTEM scheduled task.
function Test-InServiceTree {
    $p = Get-CimInstance Win32_Process -Filter "ProcessId=$PID" -ErrorAction SilentlyContinue
    for ($i = 0; $p -and $i -lt 12; $i++) {
        $p = Get-CimInstance Win32_Process -Filter "ProcessId=$($p.ParentProcessId)" -ErrorAction SilentlyContinue
        if (-not $p) { break }
        if ($p.Name -ieq "nssm.exe" -or ($p.ExecutablePath -and $p.ExecutablePath -like "$InstallDir\*.exe")) { return $true }
    }
    return $false
}
if (-not $Escaped -and $PSCommandPath -and (Test-InServiceTree)) {
    $copy = Join-Path $env:ProgramData "GuardLynx-uninstall.ps1"
    Copy-Item -Path $PSCommandPath -Destination $copy -Force
    $argl = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $copy + '" -Escaped'
    if ($KeepConfig) { $argl += " -KeepConfig" }
    $started = $false
    try {
        # v9.4.2: allowed on battery power (schtasks /SC ONCE defaults leave the task "Queued" on a laptop on battery)
        $act = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $argl
        $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 1)
        $prn = New-ScheduledTaskPrincipal -UserId "S-1-5-18" -LogonType ServiceAccount -RunLevel Highest
        Register-ScheduledTask -TaskName $EscTask -Action $act -Settings $set -Principal $prn -Force -ErrorAction Stop | Out-Null
        Start-ScheduledTask -TaskName $EscTask -ErrorAction Stop
        $started = $true
    } catch {
        & schtasks.exe /Create /F /TN $EscTask /SC ONCE /ST 00:00 /RU SYSTEM /RL HIGHEST /TR ("powershell.exe " + $argl) 2>$null | Out-Null
        & schtasks.exe /Run /TN $EscTask 2>$null | Out-Null
        $started = ($LASTEXITCODE -eq 0)
    }
    if ($started) { Say "continuing outside the agent service (scheduled task $EscTask)"; exit 0 }
    Say "WARNING: could not start the scheduled task - continuing here"
}

# 1. service: stop (with a timeout), then delete, then wait until Windows has really removed it
foreach ($s in $Services) {
    $svc = Get-Service -Name $s -ErrorAction SilentlyContinue
    if (-not $svc) { continue }
    Say "stopping service $s"
    try { Stop-Service -Name $s -Force -ErrorAction Stop } catch { }
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Service -Name $s -ErrorAction SilentlyContinue).Status -ne "Stopped" -and (Get-Date) -lt $deadline) { Start-Sleep 1 }
    $nssm = Join-Path $InstallDir "nssm.exe"
    if (Test-Path $nssm) { & $nssm remove $s confirm 2>$null | Out-Null } else { sc.exe delete $s | Out-Null }
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Service -Name $s -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) { Start-Sleep 1 }
    if (Get-Service -Name $s -ErrorAction SilentlyContinue) { Say "WARNING: service $s is marked for deletion; it disappears after a reboot" } else { Say "service $s removed" }
}

# 2. processes still running (service exe, systray stand-in, agent run from source)
foreach ($n in @("sentinel-agent", "window_agent", "linux_agent", "systray")) {
    Get-Process -Name $n -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$InstallDir*" -or $n -ne "systray" } |
        ForEach-Object { try { $_ | Stop-Process -Force -ErrorAction Stop; Say "stopped $($_.Name) (pid $($_.Id))" } catch { } }
}
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like "*sentinel-agent-main\agent\main.py*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep 1

# 3. firewall rules the agent created
$rules = Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like "GuardLynx*" -or $_.DisplayName -like "Sentinel agent*" }
if ($rules) { $rules | Remove-NetFirewallRule -ErrorAction SilentlyContinue; Say "$($rules.Count) firewall rule(s) removed" } else { Say "no GuardLynx firewall rules" }
# fall back to netsh for very old rules
netsh advfirewall firewall delete rule name="GuardLynx IP block - inbound"  2>$null | Out-Null
netsh advfirewall firewall delete rule name="GuardLynx IP block - outbound" 2>$null | Out-Null
netsh advfirewall firewall delete rule name="GuardLynx software block"      2>$null | Out-Null
netsh advfirewall firewall delete rule name="GuardLynx AI policy"           2>$null | Out-Null

# 3b. v9.5.5: the RADIS VPN tunnel (installed by the agent installer when the agent connects through the
#     RADIS VPN). The tunnel service is removed; WireGuard / OpenVPN themselves stay installed.
$PF64 = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }   # also right from a 32-bit PowerShell
$WgExe = Join-Path $PF64 "WireGuard\wireguard.exe"
if (Get-Service -Name 'WireGuardTunnel$guardlynx' -ErrorAction SilentlyContinue) {
    if (Test-Path $WgExe) { & $WgExe /uninstalltunnelservice guardlynx 2>$null | Out-Null }
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Service -Name 'WireGuardTunnel$guardlynx' -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) { Start-Sleep 1 }
    if (Get-Service -Name 'WireGuardTunnel$guardlynx' -ErrorAction SilentlyContinue) {
        Stop-Service -Name 'WireGuardTunnel$guardlynx' -Force -ErrorAction SilentlyContinue; sc.exe delete 'WireGuardTunnel$guardlynx' | Out-Null
    }
    Say "WireGuard tunnel service guardlynx removed"
}
$OvpnAuto = Join-Path $PF64 "OpenVPN\config-auto\guardlynx.ovpn"
if (Test-Path $OvpnAuto) {
    Remove-Item -Path $OvpnAuto -Force -ErrorAction SilentlyContinue
    if ((Get-Service -Name OpenVPNService -ErrorAction SilentlyContinue).Status -eq "Running") { Restart-Service -Name OpenVPNService -ErrorAction SilentlyContinue }
    Say "OpenVPN profile guardlynx.ovpn removed from config-auto"
}

# 4. software-block redirects (Image File Execution Options) - only entries the agent marked
$n = 0
foreach ($view in @("HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
                    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options")) {
    if (-not (Test-Path $view)) { continue }
    Get-ChildItem $view -ErrorAction SilentlyContinue | ForEach-Object {
        $p = $_.PSPath
        $mark = Get-ItemProperty -Path $p -Name "GuardLynxBlock" -ErrorAction SilentlyContinue
        if ($mark) {
            Remove-ItemProperty -Path $p -Name "Debugger"       -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $p -Name "GuardLynxBlock" -ErrorAction SilentlyContinue
            $rest = (Get-Item $p).Property
            if (-not $rest) { Remove-Item -Path $p -ErrorAction SilentlyContinue }
            $n++
        }
    }
}
Say "$n blocked-program redirect(s) removed"

# 5. files (retry a few times: the log file can be held open for a second after the stop)
if (Test-Path $InstallDir) {
    if ($KeepConfig) {
        Get-ChildItem $InstallDir -Force | Where-Object { $_.Name -notin @(".env", "logs", "guardlynx.conf", "guardlynx.ovpn") } |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        Say "kept $InstallDir\.env, \logs and the VPN profile (-KeepConfig)"
    } else {
        for ($i = 0; $i -lt 5; $i++) {
            Remove-Item -Path $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
            if (-not (Test-Path $InstallDir)) { break }
            Start-Sleep 2
        }
        if (Test-Path $InstallDir) { Say "WARNING: $InstallDir could not be removed completely (a file is in use); delete it after a reboot" }
        else { Say "$InstallDir removed" }
    }
}
Remove-Item "$env:TEMP\nssm.zip", "$env:TEMP\nssm" -Recurse -Force -ErrorAction SilentlyContinue
Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like "GuardLynx*" -or $_.TaskName -like "sentinel-agent*" } |
    Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue

# 6. result
if ((Get-Service -Name sentinel-agent -ErrorAction SilentlyContinue) -or (Test-Path "$InstallDir\sentinel-agent.exe")) {
    Say "finished with warnings - see above (a reboot clears a service marked for deletion)"
} else {
    Say "DONE - RADIS-Agent removed from this machine."
}
Say "Now delete the machine on the console's Agents page so its MQTT account is removed."
if ($Escaped) {
    & schtasks.exe /Delete /TN $EscTask /F 2>$null | Out-Null
    Remove-Item -Path (Join-Path $env:ProgramData "GuardLynx-uninstall.ps1") -Force -ErrorAction SilentlyContinue
}
