# Uninstalling the RADIS-Agent (v9.1, v9.5.5)

Nothing to type in except the command. No server address in it: the command reads the
server from the agent's own `.env`, uses the newest uninstaller from the server when it can
be reached, otherwise the copy saved on the machine at install time, and otherwise a
built-in minimal uninstall. It is safe to run twice.

## Linux — paste in a terminal

```bash
sudo bash -c 'set +e; cd /; E=/etc/sentinel-agent/.env; [ -f $E ] || E=/usr/local/bin/.env; v(){ grep -s "^$1=" $E | head -n 1 | cut -d= -f2- | tr -d "\042\047\r\t "; }; U=$(v SERVER_URL); U=${U%/}; H=$(v SERVER_IP); [ -z "$U" ] && [ -n "$H" ] && U="http://$H:8000"; S=/tmp/gl-uninstall.sh; rm -f $S; if [ -n "$U" ]; then curl -fsSL -m 15 "$U/api/v1/scripts/uninstall-linux.sh" -o $S 2>/dev/null || wget -q -T 15 -O $S "$U/api/v1/scripts/uninstall-linux.sh" 2>/dev/null; fi; if [ -s $S ] && grep -q "RADIS-Agent" $S && bash -n $S 2>/dev/null; then echo "[uninstall] using the uninstaller from $U"; bash $S "$@"; elif [ -f /etc/sentinel-agent/uninstall.sh ]; then echo "[uninstall] server not reachable - using the local uninstaller"; bash /etc/sentinel-agent/uninstall.sh "$@"; else echo "[uninstall] no uninstaller found - built-in removal"; systemctl stop sentinel-agent 2>/dev/null; systemctl disable sentinel-agent 2>/dev/null; rm -f /etc/systemd/system/sentinel-agent.service; systemctl daemon-reload 2>/dev/null; for p in $(pgrep -f "(^|/)(sentinel-agent|linux_agent)( |$)"); do [ "$p" = "$$" ] || [ "$p" = "$PPID" ] || tr "\0" " " < /proc/$p/cmdline 2>/dev/null | grep -q "uninstall\|bash -c" || kill -9 $p 2>/dev/null; done; for t in guardlynx_ipblock guardlynx_ai guardlynx_swblock; do nft delete table inet $t 2>/dev/null; done; for c in GUARDLYNX_IPB_IN GUARDLYNX_IPB_OUT GUARDLYNX_AI GUARDLYNX_SW; do for h in INPUT OUTPUT FORWARD; do while iptables -D $h -j $c 2>/dev/null; do :; done; done; iptables -F $c 2>/dev/null; iptables -X $c 2>/dev/null; done; for u in wg-quick@guardlynx openvpn-client@guardlynx; do systemctl disable --now $u 2>/dev/null; done; rm -rf /usr/local/bin/sentinel-agent /usr/local/bin/.env /usr/local/bin/retry_cache; if [ "$1" = "--keep-config" ]; then echo "[uninstall] kept /etc/sentinel-agent and the logs"; else rm -rf /etc/sentinel-agent /var/log/sentinel-agent /etc/wireguard/guardlynx.conf /etc/openvpn/client/guardlynx.conf; fi; echo "[uninstall] DONE - RADIS-Agent removed"; fi; rm -f $S' -- "$@"
```

Keep the enrollment and logs for a later reinstall: append ` --keep-config` after the final `"$@"`
(i.e. end the line with `-- --keep-config`).

## Windows — paste in PowerShell started as Administrator (one line)

```powershell
if(-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){ Write-Host '[uninstall] Run this in PowerShell started as Administrator (right-click Windows PowerShell - Run as administrator).' -ForegroundColor Red } else { Set-Location $env:SystemRoot; try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 } catch {}; $D='C:\sentinel-agent'; $envf=Get-Content "$D\.env" -ErrorAction SilentlyContinue; $U=([string]((($envf | Where-Object {$_ -like 'SERVER_URL=*'} | Select-Object -First 1) -replace '^SERVER_URL=','') -replace '["'' \t]','')).TrimEnd('/'); $H=[string]((($envf | Where-Object {$_ -like 'SERVER_IP=*'} | Select-Object -First 1) -replace '^SERVER_IP=','') -replace '["'' \t]',''); if(-not $U -and $H){$U="http://${H}:8000"}; $K=@{}; if($GLKeep){$K.KeepConfig=$true}; $S="$env:TEMP\gl-uninstall.ps1"; $T=$null; if($U){ try { Invoke-WebRequest -Uri "$U/api/v1/scripts/uninstall-windows.ps1" -OutFile $S -UseBasicParsing -TimeoutSec 15; $T=Get-Content $S -Raw; if($T -notlike '*GuardLynx agent*'){$T=$null} } catch {} }; if(-not $T -and (Test-Path "$D\uninstall.ps1")){ $T=Get-Content "$D\uninstall.ps1" -Raw; Write-Host '[uninstall] server not reachable - using the local uninstaller' } elseif($T){ Write-Host "[uninstall] using the uninstaller from $U" }; if($T){ & ([scriptblock]::Create($T)) @K } else { Write-Host '[uninstall] no uninstaller found - built-in removal'; Stop-Service sentinel-agent -Force -ErrorAction SilentlyContinue; if(Test-Path "$D\nssm.exe"){ & "$D\nssm.exe" remove sentinel-agent confirm 2>$null | Out-Null } else { sc.exe delete sentinel-agent | Out-Null }; Get-Process sentinel-agent,window_agent -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object DisplayName -like 'GuardLynx*' | Remove-NetFirewallRule -ErrorAction SilentlyContinue; foreach($v in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'){ Get-ChildItem $v -ErrorAction SilentlyContinue | Where-Object { Get-ItemProperty $_.PSPath -Name GuardLynxBlock -ErrorAction SilentlyContinue } | ForEach-Object { Remove-ItemProperty $_.PSPath -Name Debugger,GuardLynxBlock -ErrorAction SilentlyContinue } }; $wg="$env:ProgramFiles\WireGuard\wireguard.exe"; if((Get-Service 'WireGuardTunnel$guardlynx' -ErrorAction SilentlyContinue) -and (Test-Path $wg)){ & $wg /uninstalltunnelservice guardlynx 2>$null | Out-Null }; Remove-Item "$env:ProgramFiles\OpenVPN\config-auto\guardlynx.ovpn" -Force -ErrorAction SilentlyContinue; Start-Sleep 2; if(-not $GLKeep){ Remove-Item $D -Recurse -Force -ErrorAction SilentlyContinue }; Write-Host '[uninstall] DONE - GuardLynx agent removed' }; Remove-Item $S -ErrorAction SilentlyContinue }
```

Keep the enrollment and logs for a later reinstall: type `$GLKeep=1; ` in front of the command.

It refuses to start in a PowerShell window that is not *Run as administrator* and says so. It does not
depend on the machine's script execution policy (the uninstaller runs as a script block, like the
installer), switches on TLS 1.2 for HTTPS servers on older Windows, and leaves `C:\sentinel-agent` before
deleting it.

## Afterwards

Delete the machine on the console's **Agents** page so its MQTT account and enrollment are removed.

## What the uninstaller removes

Service (`sentinel-agent`, NSSM or sc / systemd), any running agent process, the install folder
(`C:\sentinel-agent`; `/usr/local/bin/sentinel-agent`, `/etc/sentinel-agent`,
`/var/log/sentinel-agent`), the retry cache, every firewall rule the agent created (`RADIS …`
rules; nftables `guardlynx_*` tables, iptables `GUARDLYNX_*` chains) and, on Windows, the
blocked-program redirects it set (only registry keys marked `GuardLynxBlock`), and the RADIS VPN
tunnel when the installer set one up (`wg-quick@guardlynx` / `openvpn-client@guardlynx`; on Windows the
WireGuard tunnel service `guardlynx` or the OpenVPN profile `config-auto\guardlynx.ovpn`). WireGuard and
OpenVPN themselves stay installed.

It does **not** undo the web / app / database server changes made with **APM → Configure** — they keep
working without the agent. Roll them back on the APM page before removing the agent if you want them gone.

## Do not remove it by hand

Stopping the service and deleting the folder (the hint older installers printed) leaves the firewall
rules and the blocked-program redirects behind — programs the agent blocked would stay blocked. Use the
command above, or the saved copy: Windows `& C:\sentinel-agent\uninstall.ps1` (as Administrator),
Linux `sudo bash /etc/sentinel-agent/uninstall.sh`.
