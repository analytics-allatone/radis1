#Requires -RunAsAdministrator
# ============================================================
#  Sentinel Agent - Windows Installer
#  Usage (non-interactive):
#    $env:SERVER_URL='https://sentinel.example.com'; $env:AGENT_NAME='my-pc'; $env:ENROLL_TOKEN='...'; irm https://YOUR_HOST/api/v1/scripts/windows_install.ps1 | iex
#  Usage (interactive):
#    irm https://YOUR_HOST/api/v1/scripts/windows_install.ps1 | iex
#  v9.1.x - through the remote-access VPN (Installation page -> "Enroll through VPN"): add $env:VPN='wireguard' or 'openvpn'.
#    WireGuard: installed silently from the official MSI (download.wireguard.com) unless C:\sentinel-agent\wireguard-amd64.msi
#    is already there (PC without internet); the profile becomes the tunnel service "guardlynx".
#    OpenVPN: NOT automated - install OpenVPN community 2.6 (or OpenVPN Connect) first; the script then drops the profile
#    into config-auto and starts OpenVPNService, or tells you to import C:\sentinel-agent\guardlynx.ovpn by hand.
# ============================================================

$ErrorActionPreference = "Stop"

# ============================================================
# CONFIG - YOUR_HOST is replaced at serve time by FastAPI
# ============================================================
$ServerUrl      = if ($env:SERVER_URL) { $env:SERVER_URL.TrimEnd('/') } else { "https://YOUR_HOST" }
$DownloadUrl    = "$ServerUrl/api/v1/binaries/window_agent.exe"
$EnrollUrl      = "$ServerUrl/api/v1/agent-enroll"
$ExpectedSHA256 = ""

$InstallDir  = "C:\sentinel-agent"
$BinaryPath  = "$InstallDir\sentinel-agent.exe"
$EnvFile     = "$InstallDir\.env"
$LogDir      = "$InstallDir\logs"
$ServiceName = "sentinel-agent"

$VpnProfileUrl = "$ServerUrl/api/v1/vpn/server/profile-by-token"
$WireGuardMsiUrl = "https://download.wireguard.com/windows-client/wireguard-amd64-0.5.3.msi"
$VpnMode = if ($env:VPN) { $env:VPN.ToLower() } else { "" }
$VpnServerIP = ""

$NSSMUrl  = "$ServerUrl/api/v1/nssm"
$NSSMZip  = "$env:TEMP\nssm.zip"
$NSSMDir  = "$env:TEMP\nssm"

# ============================================================
# HELPERS
# ============================================================
function Log  { Write-Host "[+] $args" -ForegroundColor Green }
function Warn { Write-Host "[!] $args" -ForegroundColor Yellow }
function Die  { Write-Host "[x] $args" -ForegroundColor Red; exit 1 }
# v9.12.1: run a program without its output passing through PowerShell (see the WireGuard step).
# Returns @{ Code = exit code; Text = what the program wrote, one line }.
function Invoke-Quiet([string]$Exe, [string[]]$Arguments) {
    $Tmp = [System.IO.Path]::GetTempPath()
    $OutF = Join-Path $Tmp ("glx-out-" + [guid]::NewGuid().ToString("N") + ".txt")
    $ErrF = Join-Path $Tmp ("glx-err-" + [guid]::NewGuid().ToString("N") + ".txt")
    $Code = -1; $Text = ""
    try {
        $Pr = Start-Process -FilePath $Exe -ArgumentList $Arguments -Wait -PassThru -NoNewWindow -RedirectStandardOutput $OutF -RedirectStandardError $ErrF
        $Code = $Pr.ExitCode
        $Text = ((@(Get-Content $ErrF -ErrorAction SilentlyContinue) + @(Get-Content $OutF -ErrorAction SilentlyContinue)) -join " ").Trim()
    } catch {
        $Text = "$($_.Exception.Message)"
    } finally {
        Remove-Item $OutF, $ErrF -Force -ErrorAction SilentlyContinue
    }
    return @{ Code = $Code; Text = $Text }
}

# ============================================================
# COLLECT VALUES
# ============================================================
$AgentName   = $env:AGENT_NAME
$GroupName   = $env:GROUP_NAME
$EnrollToken = $env:ENROLL_TOKEN

if (-not $EnrollToken) {
    $EnrollToken = Read-Host "Enrollment token (from the Installation page)"
}
if (-not $EnrollToken) { Die "ENROLL_TOKEN is required. Copy the install command from the Installation page." }

if (-not $AgentName) {
    $Default   = $env:COMPUTERNAME
    $AgentName = Read-Host "Agent name [$Default]"
    if (-not $AgentName) { $AgentName = $Default }
}
if (-not $AgentName) { Die "AGENT_NAME is required." }

if (-not $GroupName) {
    $GroupName = Read-Host "Group name (optional, press Enter to skip)"
}

Log "Server     : $ServerUrl"
Log "Agent name : $AgentName"
Log "Group name : $(if ($GroupName) { $GroupName } else { 'none' })"

# ============================================================
# v9.1.x VPN - fetch the profile with the token BEFORE enrollment burns it
# (the server hands it out once; a failed install needs a new command)
# ============================================================
if ($VpnMode) {
    if ($VpnMode -notin @("wireguard", "openvpn")) { Die "VPN must be 'wireguard' or 'openvpn'." }
    foreach ($Dir in @($InstallDir)) { if (!(Test-Path $Dir)) { New-Item -ItemType Directory -Path $Dir | Out-Null } }
    Log "Fetching the VPN profile ($VpnMode) from $VpnProfileUrl"
    $PBody = @{ token = $EnrollToken; agent_name = $AgentName } | ConvertTo-Json -Compress
    try {
        $PResp = Invoke-RestMethod -Uri $VpnProfileUrl -Method Post -ContentType "application/json" -Body $PBody -UseBasicParsing
    } catch {
        Die "Could not fetch the VPN profile: $($_.Exception.Message). The token may be expired/used or the remote-access server is stopped - generate a new 'Enroll through VPN' command."
    }
    $P = $PResp.data
    if (-not $P.profile -or -not $P.server_ip) { Die "VPN profile response incomplete." }
    $VpnServerIP = $P.server_ip
    Log "VPN profile: $($P.protocol), this PC $($P.assigned_ip), RADIS at $VpnServerIP through the tunnel"

    if ($P.protocol -eq "wireguard") {
        $WgExe = "C:\Program Files\WireGuard\wireguard.exe"
        if (!(Test-Path $WgExe)) {
            $Msi = "$InstallDir\wireguard-amd64.msi"
            if (!(Test-Path $Msi)) {
                Log "Downloading WireGuard from $WireGuardMsiUrl (official). No internet on this PC? Copy that MSI to $Msi and run the command again."
                try { Invoke-WebRequest -Uri $WireGuardMsiUrl -OutFile $Msi -UseBasicParsing } catch { Die "WireGuard download failed: $_. Copy the MSI to $Msi and retry." }
            }
            Log "Installing WireGuard silently"
            $Pr = Start-Process msiexec.exe -ArgumentList "/i `"$Msi`" /qn DO_NOT_LAUNCH=1" -Wait -PassThru
            if ($Pr.ExitCode -ne 0 -or !(Test-Path $WgExe)) { Die "WireGuard MSI install failed (exit $($Pr.ExitCode))." }
        }
        $Conf = "$InstallDir\guardlynx.conf"
        Set-Content -Path $Conf -Value $P.profile -Encoding ASCII
        $CAcl = New-Object System.Security.AccessControl.FileSecurity
        $CAcl.SetAccessRuleProtection($true, $false)
        $CAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule("SYSTEM", "FullControl", "Allow")))
        $CAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule("Administrators", "FullControl", "Allow")))
        Set-Acl -Path $Conf -AclObject $CAcl
        # v9.12.1: wireguard.exe is run through Start-Process, never through the PowerShell pipeline. On a first
        # install it answers on stderr that the tunnel service does not exist, and Windows PowerShell 5.1 turns
        # redirected stderr of a program into a terminating error while ErrorActionPreference is Stop - the
        # installer ended there. Start-Process hands stderr to a file, so no PowerShell version can stop on it.
        $WgSvc = 'WireGuardTunnel$guardlynx'
        if (Get-Service -Name $WgSvc -ErrorAction SilentlyContinue) {
            Log "Removing the earlier WireGuard tunnel 'guardlynx'"
            $R = Invoke-Quiet $WgExe @('/uninstalltunnelservice', 'guardlynx')
            foreach ($i in 1..10) {
                if (-not (Get-Service -Name $WgSvc -ErrorAction SilentlyContinue)) { break }
                Start-Sleep -Seconds 1
            }
        }
        $R = Invoke-Quiet $WgExe @('/installtunnelservice', "`"$Conf`"")
        if ($R.Code -ne 0) { Die "wireguard.exe /installtunnelservice failed (exit $($R.Code)). $($R.Text)" }
        Log "WireGuard tunnel service 'guardlynx' installed (starts with Windows)"
    } else {
        $Ovpn = "$InstallDir\guardlynx.ovpn"
        Set-Content -Path $Ovpn -Value $P.profile -Encoding ASCII
        $OvpnExe = "C:\Program Files\OpenVPN\bin\openvpn.exe"
        $AutoDir = "C:\Program Files\OpenVPN\config-auto"
        if ((Test-Path $OvpnExe) -and (Test-Path "C:\Program Files\OpenVPN\config")) {
            if (!(Test-Path $AutoDir)) { New-Item -ItemType Directory -Path $AutoDir | Out-Null }
            Copy-Item $Ovpn "$AutoDir\guardlynx.ovpn" -Force
            Set-Service -Name OpenVPNService -StartupType Automatic -ErrorAction SilentlyContinue
            Restart-Service -Name OpenVPNService -ErrorAction SilentlyContinue
            Log "OpenVPN community: profile placed in $AutoDir and OpenVPNService restarted"
        } else {
            Warn "OpenVPN is not installed (community edition expected under C:\Program Files\OpenVPN)."
            Warn "Install OpenVPN 2.6 from https://openvpn.net/community-downloads/ (or OpenVPN Connect) and import $Ovpn, then re-run this command"
            Warn "with a NEW 'Enroll through VPN' command from the Installation page (this profile is already handed out)."
            Die "VPN client not available - installation stopped before enrollment."
        }
    }
    $Up = $false
    foreach ($i in 1..15) {
        if (Test-Connection -ComputerName $VpnServerIP -Count 1 -Quiet -ErrorAction SilentlyContinue) { $Up = $true; break }
        Start-Sleep -Seconds 2
    }
    if ($Up) { Log "RADIS answers at $VpnServerIP through the tunnel" } else { Warn "No reply from $VpnServerIP through the tunnel yet (UDP port reachable?). Continuing - the agent retries." }
}

# ============================================================
# ENROLL - one-time token -> per-agent broker credentials
# ============================================================
$Facts = @{
    host_name            = $env:COMPUTERNAME
    os                   = "Windows"
    release              = [System.Environment]::OSVersion.Version.ToString()
    version              = (Get-CimInstance Win32_OperatingSystem).Caption
    machine_architecture = $env:PROCESSOR_ARCHITECTURE
}
$Body = @{ token = $EnrollToken; agent_name = $AgentName; host_facts = $Facts } | ConvertTo-Json -Compress
try {
    $Enroll = Invoke-RestMethod -Uri $EnrollUrl -Method Post -ContentType "application/json" -Body $Body -UseBasicParsing
} catch {
    Die "Enrollment failed: $($_.Exception.Message). The token may be expired/used - generate a new install command."
}
$E = $Enroll.data
if (-not $E.mqtt_host -or -not $E.mqtt_user -or -not $E.mqtt_pass) { Die "Enrollment response incomplete." }
$ServerIP = $E.mqtt_host
if ($VpnServerIP) { $ServerIP = $VpnServerIP }   # v9.1.x: the broker is reached at the server's tunnel address
$MqttPort = $E.mqtt_port
$MqttUser = $E.mqtt_user
$MqttPass = $E.mqtt_pass
$MqttTls  = if ($E.mqtt_tls) { "true" } else { "false" }
# v9.26.0: encrypted connection - the server's CA certificate (PEM) the agent verifies the broker with
$MqttCaPem  = if ($E.mqtt_ca) { [string]$E.mqtt_ca } else { "" }
$MqttCaFile = ""
if ($VpnServerIP -and $MqttTls -eq "true" -and $MqttCaPem) {
    # the VPN tunnel already encrypts, and the broker's certificate does not carry the tunnel address
    $MqttTls = "false"; $MqttCaPem = ""
    if ($E.mqtt_plain_port) { $MqttPort = $E.mqtt_plain_port } else { $MqttPort = 1883 }
}
Log "Enrolled. Broker: ${ServerIP}:${MqttPort} (tls=$MqttTls) user=$MqttUser"

# ============================================================
# CREATE DIRECTORIES
# ============================================================
foreach ($Dir in @($InstallDir, $LogDir)) {
    if (!(Test-Path $Dir)) {
        New-Item -ItemType Directory -Path $Dir | Out-Null
        Log "Created $Dir"
    }
}

# ============================================================
# STOP AND REMOVE OLD SERVICE IF EXISTS
# ============================================================
$Existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($Existing) {
    Warn "Existing service found - removing..."
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 2
    Log "Old service removed."
}

# ============================================================
# DOWNLOAD BINARY - group_name passed here only, not stored
# ============================================================
$DownloadUrlWithParams = $DownloadUrl
Log "Downloading agent binary from $DownloadUrlWithParams"

try {
    Invoke-WebRequest -Uri $DownloadUrlWithParams -OutFile $BinaryPath -UseBasicParsing
} catch {
    Die "Download failed: $_"
}

if ($ExpectedSHA256) {
    $Got = (Get-FileHash -Path $BinaryPath -Algorithm SHA256).Hash
    if ($Got.ToLower() -ne $ExpectedSHA256.ToLower()) {
        Remove-Item $BinaryPath -Force
        Die "SHA-256 mismatch.`n  Expected: $ExpectedSHA256`n  Got: $Got"
    }
    Log "SHA-256 verified."
}

Log "Binary installed at $BinaryPath"

# ============================================================
# WRITE .env - only SERVER_IP and AGENT_NAME, no GROUP_NAME
# ============================================================
if ($MqttTls -eq "true" -and $MqttCaPem) {
    $MqttCaFile = "$InstallDir\radis-ca.crt"
    [System.IO.File]::WriteAllText($MqttCaFile, ($MqttCaPem.Trim() + "`n"), (New-Object System.Text.ASCIIEncoding))
    Log "Encrypted connection: the server's CA certificate is in $MqttCaFile"
}
$EnvContent = @"
# Sentinel Agent configuration - written by installer on $(Get-Date -Format 'yyyy-MM-ddTHH:mm:ssZ')
AGENT_NAME=$AgentName
SERVER_IP=$ServerIP
SERVER_URL=$ServerUrl
MQTT_PORT=$MqttPort
MQTT_USER=$MqttUser
MQTT_PASS=$MqttPass
MQTT_TLS=$MqttTls
MQTT_CA_FILE=$MqttCaFile
MQTT_TLS_INSECURE=false
"@

Set-Content -Path $EnvFile -Value $EnvContent -Encoding UTF8

# v9.1: keep the uninstaller next to the agent so it works without the server (offline uninstall)
try {
    Invoke-WebRequest -Uri "$ServerUrl/api/v1/scripts/uninstall-windows.ps1" -OutFile "$InstallDir\uninstall.ps1" -UseBasicParsing -TimeoutSec 20
    Write-Host "Uninstaller saved: $InstallDir\uninstall.ps1"
} catch { Write-Host "Uninstaller not saved (server did not provide it) - the one-line uninstall command still works." }

# Give SYSTEM and Administrators full access to .env
$Acl = New-Object System.Security.AccessControl.FileSecurity
$Acl.SetAccessRuleProtection($true, $false)
$Acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    "SYSTEM", "FullControl", "Allow")))
$Acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    "Administrators", "FullControl", "Allow")))
Set-Acl -Path $EnvFile -AclObject $Acl

Log "Wrote $EnvFile"

# ============================================================
# GIVE SYSTEM FULL ACCESS TO InstallDir
# ============================================================
$DirAcl = Get-Acl $InstallDir
$DirAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    "SYSTEM", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")))
Set-Acl -Path $InstallDir -AclObject $DirAcl
Log "Permissions set on $InstallDir"

# ============================================================
# DOWNLOAD AND EXTRACT NSSM
# ============================================================
Log "Downloading NSSM..."

try {
    Invoke-WebRequest -Uri $NSSMUrl -OutFile $NSSMZip -UseBasicParsing
} catch {
    Die "Failed to download NSSM: $_"
}

if (Test-Path $NSSMDir) {
    Remove-Item $NSSMDir -Recurse -Force
}

Expand-Archive -Path $NSSMZip -DestinationPath $NSSMDir -Force

$Found = Get-ChildItem -Path $NSSMDir -Recurse -Filter nssm.exe |
         Where-Object { $_.FullName -match "win64" } |
         Select-Object -First 1

if (-not $Found) { Die "nssm.exe not found after extraction." }
$NSSMExe = $Found.FullName
# v9.4.2: the service must not run nssm.exe from %TEMP% (cleaning the temp folder breaks the service)
$NSSMKeep = Join-Path $InstallDir "nssm.exe"
try { Copy-Item -Path $NSSMExe -Destination $NSSMKeep -Force -ErrorAction Stop; $NSSMExe = $NSSMKeep } catch { Log "WARNING: could not copy nssm.exe to $InstallDir - using $NSSMExe" }
Log "NSSM ready at $NSSMExe"

# ============================================================
# INSTALL AND CONFIGURE SERVICE
# ============================================================
Log "Installing Windows service..."

& $NSSMExe install $ServiceName $BinaryPath
if ($LASTEXITCODE -ne 0) { Die "NSSM install failed." }

# Working directory same as binary so .env is found
& $NSSMExe set $ServiceName AppDirectory     $InstallDir

# Startup
& $NSSMExe set $ServiceName Start            SERVICE_AUTO_START
& $NSSMExe set $ServiceName AppExit          Default Restart
& $NSSMExe set $ServiceName AppRestartDelay  5000

# Logging
& $NSSMExe set $ServiceName AppStdout        "$LogDir\agent.log"
& $NSSMExe set $ServiceName AppStderr        "$LogDir\agent.err"
& $NSSMExe set $ServiceName AppRotateFiles   1
& $NSSMExe set $ServiceName AppRotateOnline  1
& $NSSMExe set $ServiceName AppRotateBytes   10485760

# Inject env vars directly - ensures service always has them
# GROUP_NAME is intentionally excluded here
& $NSSMExe set $ServiceName AppEnvironmentExtra "SERVER_IP=$ServerIP" "AGENT_NAME=$AgentName" "MQTT_PORT=$MqttPort" "MQTT_USER=$MqttUser" "MQTT_PASS=$MqttPass" "MQTT_TLS=$MqttTls" "MQTT_CA_FILE=$MqttCaFile" "PYTHONUNBUFFERED=1"

& $NSSMExe set $ServiceName Description      "Sentinel security agent"

Log "Service configured."

# ============================================================
# START AND VERIFY
# ============================================================
Log "Starting service..."
& $NSSMExe start $ServiceName | Out-Null

Start-Sleep -Seconds 5

$Service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (-not $Service -or $Service.Status -ne "Running") {
    Warn "Service did NOT start cleanly."
    if (Test-Path "$LogDir\agent.err") {
        Warn "Last error log lines:"
        Get-Content "$LogDir\agent.err" -Tail 30
    } else {
        Warn "No error log found - try running manually:"
        Warn "  C:\sentinel-agent\sentinel-agent.exe"
    }
    sc.exe query $ServiceName
    Die "Installation failed - service is not running."
}

# ============================================================
# DONE
# ============================================================
Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Sentinel Agent installed successfully." -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Status        : $($Service.Status)" -ForegroundColor Green
Write-Host "  Binary        : $BinaryPath"
Write-Host "  Config file   : $EnvFile"
Write-Host "  Logs (stdout) : $LogDir\agent.log"
Write-Host "  Logs (stderr) : $LogDir\agent.err"
Write-Host "  Connected to  : $ServerIP$(if ($VpnServerIP) { " (through the $VpnMode tunnel)" })"
Write-Host "  Agent name    : $AgentName"
Write-Host ""
Write-Host "  Useful commands:" -ForegroundColor Yellow
Write-Host "    Get-Service $ServiceName"
Write-Host "    Restart-Service $ServiceName"
Write-Host "    Stop-Service $ServiceName"
Write-Host "    Get-Content $LogDir\agent.log -Tail 50 -Wait"
Write-Host "    Get-Content $LogDir\agent.err -Tail 50 -Wait"
Write-Host ""
Write-Host "  To uninstall:" -ForegroundColor Yellow
Write-Host "    & '$InstallDir\uninstall.ps1'        (PowerShell as Administrator; add -KeepConfig to keep the enrollment)"
Write-Host "    or copy the Uninstall command from the console: Installation page - Uninstall or upgrade an agent by hand"
Write-Host "    (do not just delete the folder: firewall rules and blocked-program redirects would stay)"
Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan