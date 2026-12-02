# GuardLynx 9.12.1 — Windows "Enroll through VPN" installer

9.12.1 changes one file on the **server**: `windows_install.ps1`, the script the Windows install command
downloads. Agents and WAF gateways need no update (the agent is 9.12.1 only so the numbers match; it is
the 9.12.0 agent). No database change. 9.12.1 contains 9.12.0 and everything before it.

## The error

```
[+] Installing WireGuard silently
wireguard.exe : ... [Error:  The specified service does not exist as an installed service.]
At line:112 char:9
+         & $WgExe /uninstalltunnelservice guardlynx 2>$null | Out-Null
```

**Why.** Before installing the tunnel the script removed an earlier one. On a first install there is
none, and `wireguard.exe` says so on its error output. Windows PowerShell 5.1 turns that message into a
stop of the whole script (the script runs with "stop on any error"). So the first install on every PC
ended there, after WireGuard itself was installed.

**The script is served by your GuardLynx server.** The PC downloads it at every run, so the error stays
until the server is updated - whatever you change on the PC. The line `At line:112 ... 2>$null` in your
picture is the old script; from 9.12.0 on that line no longer exists.

## What changed

* `wireguard.exe` is no longer run through the PowerShell pipeline at all. It is started as a process of
  its own with its messages written to a file, so no PowerShell version can stop on them.
* An earlier tunnel is removed only when its Windows service exists, and the script waits until it is gone.
* When WireGuard refuses to install the tunnel, the script stops with WireGuard's own message
  (`wireguard.exe /installtunnelservice failed (exit 5). Error: Access is denied.`).

9.12.0 already had a first fix (remove only when the service exists). 9.12.1 is the stricter form above.

## What you need to do

1. **Update the server.**

   ```bash
   # bash, on the GuardLynx server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.12.1.zip --yes
   ```

2. **Check that the server now serves the new script** (from any Windows PC):

   ```powershell
   # PowerShell, on the Windows PC
   (irm http://80.225.239.163:8000/api/v1/scripts/windows_install.ps1) -match 'Invoke-Quiet'
   ```

   `True` = new script. `False` = the server was not updated or not restarted.

3. **Generate a NEW "Enroll through VPN" command** on the Installation page (the earlier token was used
   by the failed run) and run it:

   ```powershell
   # PowerShell, as Administrator, on the Windows PC - paste the new command from the Installation page
   ```

   WireGuard is already installed on that PC from the failed run; the script sees that and goes on.

### If you cannot update the server right now

Take the new command from the Installation page and replace its last part
`irm http://.../windows_install.ps1 | iex` with these two lines - they remove the faulty line from the
old script before running it:

```powershell
# PowerShell, as Administrator, on the Windows PC (after the $env:... part of the generated command)
$s = irm http://80.225.239.163:8000/api/v1/scripts/windows_install.ps1
iex ($s.Replace('& $WgExe /uninstalltunnelservice guardlynx 2>$null | Out-Null', ''))
```

This is for a first install only (it skips removing an earlier tunnel).

## What was tested, and what was not

**Run here**

* The script's own WireGuard step and helper were **executed in PowerShell 7.4 on Linux** against a
  stand-in for `wireguard.exe` that answers like the real one (error text on its error output, exit 1):
  a first install (no tunnel service), a reinstall (service present: removed, then installed) and a
  refused install (stops with WireGuard's message). The whole script parses without an error and is ASCII.

**Not run here**

* **Windows and Windows PowerShell 5.1.** There is no Windows machine in this environment, so the script
  was not run on Windows, and the real `wireguard.exe`, the MSI install and the tunnel coming up were not
  exercised. The fix does not depend on the 5.1 behaviour that caused the error (the program's messages
  no longer reach PowerShell), which is why I expect it to hold - but the proof is your run. **If it
  stops again, send me the picture including the `At line:` number.**
