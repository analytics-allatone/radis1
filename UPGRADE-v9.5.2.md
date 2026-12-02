# GuardLynx 9.5.2 — one-click configure for every web / app server, on Linux, Windows and Unix

9.5.2 fixes **APM → Setup → Configure now**. The change is in the **agent** (it does the work on the
server's machine) and in the console. **Server and agents must both be updated**; WAF gateways stay on 9.5.0.
There is no database change. 9.5.2 contains 9.5.1 (Enable HA on AWS / Azure / Google Cloud, database inspectors
restarted after an agent restart), so it can be installed straight over 9.5.0.

## What was wrong

| Server | What happened before | Now |
|---|---|---|
| **Apache httpd on Debian / Ubuntu** | Always failed: `Invalid command 'RequestHeader'` (mod_headers is off by default) and the backup was put back. The virtual-host files (where the `CustomLog` lines are) were never changed | mod_headers and mod_unique_id are switched on (`a2enmod`; rollback runs `a2dismod`); the request-id line sits inside `<IfModule>` so a missing module can never break the test; the main file **and every included file** is changed |
| **Apache httpd on RHEL / Oracle Linux / Rocky** | Always failed: the `LogFormat` line was written at the top of `httpd.conf`, before the modules are loaded | Written after the module lines, at server level |
| **Apache in another place** (Oracle HTTP Server, IBM HTTP Server, `/opt/...`, FreeBSD, AIX, Solaris, macOS) | "configuration file not found" — only three Linux paths were tried | Found through the running process (`-d` / `-f`, tested with the process' own environment), then `apachectl -V`, then the usual places on every OS |
| **Apache / nginx on Windows** | Not found; `nginx -t` and the reload ran without the install folder; Windows line ends were rewritten | Found through the running `httpd.exe` / `nginx.exe` and the usual folders; nginx runs with `-p <its folder>`; Apache is restarted with `httpd -k restart -n <service>`; CRLF files stay CRLF |
| **nginx** | Only `nginx.conf` was changed, not the site files it includes; `location { access_log off; return 204; }` on one line was corrupted (the test then failed); `stream { }` logs were switched to an http format | Every included file is changed; `access_log off`, comments and `stream { }` logs are left alone |
| **Tomcat, WildFly, JBoss EAP** | No Configure button at all ("manual steps only") | Configurable: Tomcat `server.xml` (access-log valve in every `<Host>`), WildFly / JBoss EAP `standalone*.xml` / `domain.xml` (undertow access log + `record-request-start-time`; JBoss AS 7 / EAP 6 web subsystem) |
| **Any server the agent did not find** | The message said "pass the file explicitly" but the window had nowhere to type it | A **Main configuration file** box with **Check again**, and the files the agent found as one-click choices |
| **A server no agent has reported yet** (Tomcat, a stopped server) | No way to start | **Configure another server**: pick the agent and the server |

Also new, for every server:

* A configuration that **already fails its own test** is not touched ("fails before any change, nothing was written").
* Every changed file is backed up first; a failed test puts **all** of them back and leaves no backup behind.
  **Rollback** restores all files of a change together.
* A backup is never written where the server would read it as configuration (`include sites-enabled/*`):
  it goes to `<main configuration folder>/guardlynx-backups/`.
* The window shows what was found: the binary, its version, running or not.

## 1. Upgrade the server

```bash
# bash, on the GuardLynx server
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.5.2.zip --yes
```

Windows server (PowerShell, as Administrator): see `WINDOWS.md` — `Expand-Archive ..\guardlynx-server-update-v9.5.2.zip`.

## 2. Upgrade the agents on the web / app servers to 9.5.2

* **Linux:** Administration → Agent updates → the bundled **Linux 9.5.2** → select the agents → Update.
* **Windows:** build once from `guardlynx-agent-9.5.2-windows.zip` and upload it under Administration → Agent updates:

```powershell
# PowerShell, on a Windows build machine
Expand-Archive .\guardlynx-agent-9.5.2-windows.zip -DestinationPath C:\build -Force
cd C:\build\guardlynx-agent
.\build-and-install.ps1 -BuildOnly      # result: dist\window_agent.exe  (GuardLynx agent 9.5.2)
```

* **Other Unix machines where you run the agent from source:** replace the installed `agent/` folder with the one in
  `sentinel-agent-v9.5.2.zip` and restart the agent.

An agent older than 9.5.2 still configures nginx / Apache the old way; for Tomcat / WildFly / JBoss the console answers
"This agent is older than 9.5.2. Update it".

## 3. Use it

**APM → Setup**

1. A server the agent already reports: open its card → **Configure now**.
2. Any other server: **Configure another server** → pick the agent → pick the server → **Find and configure**.
3. The window shows the file the agent found and the exact change. If it found none (or the wrong one), type the path
   in **Main configuration file** (a path on the agent's machine, for example `C:\Apache24\conf\httpd.conf`) and press
   **Check again**.
4. Tick **reload now** (nginx, Apache) and press **Apply**. Tomcat, WildFly / JBoss and WebLogic read their file at
   start: restart them yourself when it suits you — GuardLynx never restarts an app server.
5. **Configuration changes** below lists every change with **Rollback**.

| Server | File changed | Takes effect |
|---|---|---|
| nginx | `nginx.conf` + included files | reload (done when ticked) |
| Apache httpd, Oracle HTTP Server, IBM HTTP Server | `httpd.conf` / `apache2.conf` + included files (+ `a2enmod` on Debian / Ubuntu) | reload; Windows: service restart (done when ticked) |
| Tomcat | `<CATALINA_BASE>/conf/server.xml` — writes `logs/apm_access.log` | restart Tomcat |
| WildFly / JBoss EAP | `standalone*.xml` or `domain.xml` — writes `<log dir>/access_log.log` | restart (or `:reload` in jboss-cli). Do not change the configuration in the admin console before the restart: a running server writes its own copy back |
| WebLogic | `<domain>/config/config.xml` | restart, Admin Server stopped while applying (unchanged) |
| gunicorn, Node.js | no server configuration file — follow the reference steps on the same page | — |

IIS is not an APM web source yet, so there is nothing to configure for it.

## 4. What was tested, and what was not

Tested on real servers in the build environment (Ubuntu 24.04): Apache 2.4.58 in the Debian layout and in a
RHEL-style layout started with `-d` / `-f`, nginx 1.24 with site files, Tomcat 10.1 and WildFly 26.1 — apply, a
request, the new log line with time and request id, and rollback. The console window was driven in a browser against
the real Apache.

**Not tested on a real machine:** Windows (nginx, Apache, Tomcat service), Oracle HTTP Server, IBM HTTP Server,
JBoss EAP 6 / 7, AIX / Solaris / FreeBSD / macOS, WildFly in domain mode (only the file change was checked, not a
running domain). These paths are covered by tests with a simulated process list and command output only. Try
**Configure now** on one such server first and read the preview before Apply; nothing is written before Apply, and a
failed test restores every file.
