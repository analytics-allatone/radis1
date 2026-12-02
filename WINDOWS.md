# RADIS v8.7 on Windows — server deployment and agent build/rollout

All commands are PowerShell. "Admin PowerShell" = right-click PowerShell →
*Run as administrator*.

---------------------------------------------------------------------------

## Part 1 — Run the server on Windows (Docker Desktop)

### 1.1 Prerequisites (once)

* Windows 10/11 Pro/Enterprise or Windows Server 2022, 4 CPU, 8 GB RAM, 20 GB free disk.
* **Docker Desktop** with the WSL 2 backend, in *Linux containers* mode
  (`docker version` shows `OS/Arch: linux/amd64` under *Server*). Docker Desktop
  needs a paid subscription in companies above 250 staff or USD 10 M revenue.
* Optional: **Git for Windows** (gives Git Bash, used by `update.sh`).

> **Limitation of Docker Desktop:** by default it does not pass the real client
> IP into containers — every connection looks like it comes from the Docker
> gateway. The console, API, agents and MQTT are unaffected, but the **WAF
> gateway** (IP block-lists, geo-block, rate limits) and **firewall syslog**
> (sources are identified by sender IP) need the real IP. Run the WAF gateway,
> and preferably the syslog receiver, on a Linux host.

### 1.2 Fresh install

```powershell
Expand-Archive .\radis-v9.31.0.zip -DestinationPath C:\guardlynx
cd C:\guardlynx\sentinel-agent-main
Copy-Item .env.example .env
```

Generate the secrets (copy each output into `.env`):

```powershell
# JWT_SECRET_KEY (64 hex chars)
$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); -join ($b | % { $_.ToString('x2') })
# CRED_ENC_KEY (Fernet key)
$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b).Replace('+','-').Replace('/','_')
```

`notepad .env` and set at least:

| Key | Value |
|---|---|
| `APP_ENV` | `production` (refuses to start with default secrets — that is intended) |
| `JWT_SECRET_KEY`, `CRED_ENC_KEY` | the two values generated above |
| `DB_PASSWORD`, `MQTT_PASS`, `MQTT_ADMIN_PASS` | your own strong passwords |
| `PUBLIC_BASE_URL` | `http://<this-PC-LAN-IP>:8000` — agents download from here, never `localhost` |
| `MQTT_PUBLIC_HOST` | `<this-PC-LAN-IP>` — the broker address handed to agents |
| `CORS_ORIGINS` | `http://<this-PC-LAN-IP>:8000` |

Start it:

```powershell
docker compose up -d --build
docker compose ps                      # sentinel, sentinelpg, sentinelmqtt -> running / healthy
docker logs sentinel --tail 50         # no tracebacks; "[dynsec] ..." and "Application startup complete"
```

Open the Windows firewall for the other machines (agents, browsers, syslog):

```powershell
New-NetFirewallRule -DisplayName "GuardLynx console/API" -Direction Inbound -Protocol TCP -LocalPort 8000 -Action Allow
New-NetFirewallRule -DisplayName "GuardLynx MQTT"        -Direction Inbound -Protocol TCP -LocalPort 1883,8883 -Action Allow
New-NetFirewallRule -DisplayName "GuardLynx syslog"      -Direction Inbound -Protocol UDP -LocalPort 514 -Action Allow
# only if Postfix on another server uses Email security (and set EMAIL_POLICY_PUBLISH_IP=0.0.0.0 in .env):
New-NetFirewallRule -DisplayName "GuardLynx Postfix policy" -Direction Inbound -Protocol TCP -LocalPort 10040 -RemoteAddress <MTA-IP> -Action Allow
```

Browse to `http://<this-PC-LAN-IP>:8000`, create the first admin, then check
(needs Python on this PC; any machine that reaches port 8000 works):

```powershell
python smoke_test.py --url http://localhost:8000 --email <admin-email> --password '<password>' --skip-syslog
```

### 1.3 Upgrade an existing Windows server (8.6 → 8.7)

**Git Bash (recommended — backup, .env merge, health check and automatic rollback):**

```bash
cd /c/guardlynx/sentinel-agent-main
bash update.sh /c/Users/<you>/Downloads/radis-v9.31.0.zip --yes
```

**PowerShell only:**

```powershell
cd C:\guardlynx\sentinel-agent-main
# 1. back up the database
docker exec sentinelpg pg_dump -U <DB_USER> -d <DB_NAME> -Fc -f /tmp/pre-87.dump
docker cp sentinelpg:/tmp/pre-87.dump C:\guardlynx\pre-87.dump
# 2. unpack the update over the folder (entries start with sentinel-agent-main\)
Expand-Archive ..\radis-server-update-v9.31.0.zip -DestinationPath C:\guardlynx -Force
# 3. add the new settings (copy these lines from .env.example into .env):
#    EMAIL_POLICY_PORT, EMAIL_POLICY_BIND, EMAIL_POLICY_ALLOW, EMAIL_POLICY_PUBLISH_IP,
#    EMAIL_POLL_ENABLED, WAF_BIND_IP
# 4. rebuild and restart
docker compose build sentinel-api
docker compose up -d
docker logs sentinel --tail 50
```

Database: with `AUTO_CREATE_TABLES=true` the API adds the new tables/columns at
start. To apply the SQL yourself instead:

```powershell
Get-Content .\upgrade-v8.7.sql -Raw | docker exec -i sentinelpg psql -U <DB_USER> -d <DB_NAME> -v ON_ERROR_STOP=1
```

---------------------------------------------------------------------------

## Part 2 — Build the Windows agent exe

On any Windows 10/11 PC (it does not have to be the server).

1. Install **Python 3.11–3.14** from python.org — tick *Add python.exe to PATH*.
2. Unzip `radis-agent-9.31.0-windows.zip` (e.g. to `C:\build`; it creates the folder `radis-agent`).
3. Admin PowerShell in that folder:

   ```powershell
   cd C:\build\radis-agent
   powershell -ExecutionPolicy Bypass -File .\build-and-install.ps1 -BuildOnly
   ```

   It makes a private build venv (`.build-venv`), installs `requirements.txt`,
   runs PyInstaller with every collector included, and checks the exe prints
   `RADIS-Agent 9.6.2`. Result: `dist\window_agent.exe` (1–3 min).

   Without `-BuildOnly` it also installs/upgrades the agent **on this PC**
   (stops the service, keeps `C:\sentinel-agent\.env`, backs up the old exe,
   starts the service, shows the log).

If Microsoft Defender quarantines the new exe (common for PyInstaller one-file
builds), add an exclusion for the build folder and `C:\sentinel-agent`, then
build again.

---------------------------------------------------------------------------

## Part 3 — Roll the agent out to Windows machines

### 3.1 Publish the new exe on the server (once per build)

The server hands out whatever is in `src\binaries\window_agent.exe` (the folder
is mounted into the container — no rebuild, no restart).

```powershell
# server is Linux (e.g. the Oracle VM) - scp is built into Windows
scp .\dist\window_agent.exe opc@<server-ip>:~/sentinel-agent-main/src/binaries/window_agent.exe
# server is this Windows PC
Copy-Item .\dist\window_agent.exe C:\guardlynx\sentinel-agent-main\src\binaries\window_agent.exe -Force
```

Check: `http://<server>:8000/api/v1/binaries/window_agent.exe` downloads the new file.

### 3.2 New machine

1. Console → **Installation** → OS *Windows* → agent name (+ group) → copy the
   PowerShell one-liner (contains a one-time token, valid 60 min).
2. On the machine, Admin PowerShell → paste → Enter. It downloads the exe,
   enrolls (own MQTT account), writes `C:\sentinel-agent\.env`, installs the
   `sentinel-agent` service via NSSM and starts it.
3. The agent shows **active** on the Agents page within ~30 s.

### 3.3 Upgrade a machine that already runs 8.6 (keeps its enrollment)

```powershell
Stop-Service sentinel-agent
Copy-Item C:\sentinel-agent\sentinel-agent.exe C:\sentinel-agent\sentinel-agent.exe.bak -Force
Invoke-WebRequest http://<server>:8000/api/v1/binaries/window_agent.exe -OutFile C:\sentinel-agent\sentinel-agent.exe -UseBasicParsing
Start-Service sentinel-agent
```

(or copy `dist\window_agent.exe` there by hand; or run a fresh install command
from the console — it replaces the service and re-enrolls).

### 3.4 Verify on the machine

```powershell
& C:\sentinel-agent\sentinel-agent.exe --version          # RADIS-Agent 9.6.2
Get-Service sentinel-agent                                  # Running
Get-Content C:\sentinel-agent\logs\agent.log -Tail 40
```

The log should show `RADIS-Agent 9.6.2 — name=<name> broker=<ip>:1883`,
`[MQTT] listening for commands on server/command/<name>`, the collectors
"started", and `[ai-policy] v… observe` shortly after connect. Problems are in
`C:\sentinel-agent\logs\agent.err`.

### 3.5 Optional per-machine settings (`C:\sentinel-agent\.env`, then `Restart-Service sentinel-agent`)

APM finds nginx/Apache/WildFly by itself (it asks `nginx -T` for log paths).
Where logs are elsewhere, name them — the first `:` separates the server type,
so drive letters are fine:

```
APM_WEB_LOGS=nginx:C:\nginx\logs\access.log
APM_WEB_ERROR_LOGS=C:\nginx\logs\error.log
APM_APP_LOGS=C:\wildfly\standalone\log\server.log
APM_DB_LOGS=C:\Program Files\PostgreSQL\16\data\log\postgresql.log
```

**Agent CPU (v8.8, tightened in v8.9).** One line picks how hard the agent works; the
default needs no change. The active values are printed at start (`performance
profile: …` in `agent.log`) and the agent's own CPU is in every resource snapshot:
`agent_cpu_percent` (percent of the whole machine), `agent_cpu_core_percent`
(percent of one core — the number Task Manager's "CPU" column shows divided by
the core count) and, since 8.9, `agent_cpu_breakdown` per collector. The console
shows all of it in **Agents → open an agent → Agent health**, where **Profile
now** asks the agent to measure itself for 10 seconds and name the hottest
collector and its hottest functions.

**Self-limiting budget (v8.9).** `AGENT_CPU_BUDGET_PERCENT` (default 4, percent
of one core, judged on the mean of the last 60 s). When the agent is above it,
it steps its collectors down one notch at a time (longer intervals, hashing off
for larger files, longer network back-off …), logs the step and reports it in
the snapshot as `agent_throttled`; the console shows a **Throttled** badge with
exactly what was reduced. After 10 quiet minutes it steps back up. `0` turns the
budget off (the `max-visibility` profile has it off).

```
AGENT_PERF_PROFILE=balanced          # default · low = least CPU · max-visibility = shortest intervals
AGENT_CPU_BUDGET_PERCENT=4           # % of one core the agent keeps itself under (0 = off)
# single values can be overridden (clamped to safe bounds), e.g.
NETWORK_POLL_SECONDS=5
FILE_DEBOUNCE_SECONDS=2
FILE_HASH_MAX_MB=32
FILE_IGNORE_DIRS=C:\Users\Public\BuildCache;D:\scratch
FILE_IGNORE_PATTERNS=*\AppData\Local\Acme\*          # extra glob patterns, ";"-separated
FILE_HASH_EXTENSIONS=exe,dll,ps1,docx                  # replaces the built-in list of hashed types
FILE_DEFAULT_IGNORES=0                                 # 0 = watch the cache/temp/sync folders too
```

| key | balanced | low | max-visibility |
|---|---|---|---|
| `PROCESS_POLL_SECONDS` (new/exited processes) | 1.5 | 3 | 1 |
| `PROCESS_RESOURCE_SECONDS` (CPU/RAM spike scan, shared with the top-process snapshot) | 30 | 60 | 15 |
| `NETWORK_POLL_SECONDS` / `NETWORK_IDLE_MAX_SECONDS` | 2 / 10 | 5 / 15 | 1 / 1 |
| `USB_POLL_SECONDS` / `USB_FULL_RESCAN_SECONDS` | 10 / 120 | 15 / 300 | 2 / 15 |
| `AUTH_POLL_SECONDS` (Security log) | 5 | 10 | 2 |
| `AI_POLICY_WATCH_SECONDS` / `AI_POLICY_COUNTER_SECONDS` | 2 / 10 | 5 / 30 | 1 / 2 |
| `RESOURCE_POLL_SECONDS` / `RESOURCE_HEAVY_EVERY` | 10 / 3 | 30 / 3 | 10 / 1 |
| `APM_WEB_POLL_SECONDS` | 1 | 2 | 1 |
| `FILE_DEBOUNCE_SECONDS` (max one "update" per file per window) | 1 | 3 | 0 (off) |
| `FILE_HASH_MAX_MB` (larger files: no hashes; 0 = no limit) | 64 | 16 | 0 |
| `AGENT_CPU_BUDGET_PERCENT` (self-limit, % of one core; 0 = off) | 4 | 3 | 0 |

What the file watcher does on `C:\Users` since 8.9: browser and app caches,
`Temp`, OneDrive/Teams/Outlook stores, UWP package state, thumbnail and
notification caches, registry hive logs (`ntuser.dat*`, `*.log1`, `*.blf`, …)
and the Windows event logs are skipped by default (the full list is
`DEFAULT_IGNORE_PATTERNS_WINDOWS` in `agent/collectors/file_collector.py`), and
only executables, scripts, installers, documents, archives, keys and config
files are hashed — logs, databases and media are reported without hashes and
change-detected by size and time.

The full list with bounds is in `agent/config/perf.py`. On Linux the same keys go
in `/etc/sentinel-agent/.env` (then `systemctl restart sentinel-agent`).

AI & Data-Flow **Enforce** mode uses Windows Defender Firewall: it must be ON
for the active profile, and the service runs as LocalSystem (the installer's
default), which is allowed to add the rules. The console's Workstations tab
shows the exact error if either is not true.

### Uninstall

The agent keeps its own uninstaller (`C:\sentinel-agent\uninstall.ps1`, Linux
`/etc/sentinel-agent/uninstall.sh`), so no server address is needed and it works offline.
The paste-only commands for both systems are in `src/scripts/UNINSTALL.md` (also served at
`http://<server>:8000/api/v1/scripts/UNINSTALL.md`). Afterwards delete the machine on the
console's Agents page.
