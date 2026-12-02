# GuardLynx 9.7.1 — a WebLogic request shows where its time belongs; the VPN image builds again

9.7.1 needs only the new **server**. Agents stay on 9.7.0, WAF gateways on 9.6.3. No database
change. 9.7.1 contains 9.7.0.

## What you reported, and what it does

| You reported | 9.7.1 |
|---|---|
| A WebLogic request (POST /forms/lservlet on wls_forms) is shown, but "not timed" — the time information is still not loaded | The request **is** read from WebLogic's access log; its line has no time in it. See "Why there is no time" — this is on the WebLogic side and needs one restart. What 9.7.1 changes is the request page: it showed WebLogic as a *web server* and advised changing a web server's log format, which was the wrong advice. |
| `docker compose --profile vpn up -d --build` fails: `boringtun (no such package)` | The VPN image is built on Alpine 3.22 with `wireguard-go`. |

## Why there is no time

GuardLynx shows the time that WebLogic writes into its access log (`time-taken`). In your
screenshot the request was read — method, path, status 200 — so the log is being followed; a
missing time means **WLS_FORMS is still writing the old (common) format**. *Set up APM for this
domain* stored the new format in the domain, but a running WebLogic server takes a new access-log
format only when it **starts**.

1. APM → **WebLogic** → *Logs and errors* → **Access logs**: each server shows its format.
   `common` + *no request time* = not restarted yet. `extended` + *request time read* = done.
2. Restart the servers that show `common` (Administration Console → Environment → Servers →
   Control → the server → Shutdown → *When work completes*, then Start). Restarting WLS_FORMS
   ends the Forms sessions on it: do it when users are off.
3. Open a Forms page, wait a minute (WebLogic writes its access log in blocks), look again.

If a server shows **extended** and requests still have no time, that is a fault on my side: send
me the first lines of `servers\WLS_FORMS\logs\access.log` (the lines starting with `#`) and three
request lines under them.

## The request page for a WebLogic request

* **Web server**: *no web server in front* — the request was recorded by WebLogic itself.
* **App server**: *WebLogic wls_forms · ARYANFOOD* with the request's time (minus the database
  time), or *not timed* with the reason and **Restart the WebLogic server**.
* Database, network and WAF are shown as before. The 133 ms on the database circle in your
  screenshot is statement time of the database in that minute attributed to the request — it is
  measured by the database, which is why it appears although WebLogic logged no time.

## VPN image

`vpn/Dockerfile`: `FROM alpine:3.22`, packages `wireguard-tools wireguard-go`. If your copy of
that file was changed by hand (yours asked for `boringtun`), the update replaces it. Then:

```bash
# bash, on the GuardLynx server (Linux), in the GuardLynx folder
sudo bash vpn/setup-vpn.sh --server --port 51820
```

## What you need to do

```bash
# bash, on the GuardLynx server (Linux)
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.7.1.zip --yes
```

Windows server (PowerShell, as Administrator): `Expand-Archive ..\guardlynx-server-update-v9.7.1.zip`
as in `WINDOWS.md`. Then restart the WebLogic servers that still write the common format.

## What was tested, and what was not

**Run:** the request page's logic for a WebLogic request with and without a time, and for an
nginx request (unchanged), on the server and in the console's tests.

**Not run:** the VPN image could not be built here (this environment cannot download images from
Docker Hub); the package `wireguard-go` was checked in Alpine 3.22's package list. No real
WebLogic server — I am reading your screenshot, not your log file.
