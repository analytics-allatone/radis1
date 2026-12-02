# GuardLynx 9.7.3 — WebLogic: every request counted once, and each log shows the fields it really has

9.7.3 needs the new **server** and **agent 9.7.3** on the WebLogic machine. WAF gateways stay on
9.6.3. No database change. 9.7.3 contains 9.7.2.

## What your screenshot shows (APM → WebLogic → Logs and errors, ARYANFOOD)

| What is on the screen | What it means | 9.7.3 |
|---|---|---|
| Every server is listed **twice** — once as `C:/Oracle/Middleware/Oracle_Home\user_projects\domains\allatone\…` and once as `C:\Oracle\MIDDLE~1\ORACLE~1\USER_P~1\domains\allatone\…` | **My fault.** Both are the same folder: WebLogic's processes report the domain once with long names and once with Windows short names (`MIDDLE~1`). The agent followed each spelling as a log of its own, so **every request was counted twice** (the two WLS_FORMS rows both say 1,874 lines). | The agent follows each real folder once. The old rows disappear from the table as soon as the new agent reports. |
| Format **extended**, but **no request time**, on WLS_FORMS (1,874 lines) and WLS_REPORTS (56) | The requests are read; the lines have no time in them. "extended" only says which *kind* of log it is — your servers were already writing the extended format, with WebLogic's default field list (`date time cs-method cs-uri sc-status`), which has no time. *Set up APM for this domain* added `time-taken` to the field list in the domain, but **a running server keeps the field list it started with**. | The table has a new column **Fields in the log**: the exact field list each log is written with right now. The advice names those fields. |
| AdminServer: *no request yet*, 0 lines | Nobody called the Admin Server since the agent started. Nothing wrong. | — |

So the times are missing for one reason: **WLS_FORMS and WLS_REPORTS have not been restarted since
the setup.**

## What to do for the times

1. Update the server and the agent (below).
2. Look at APM → WebLogic → Logs and errors → **Fields in the log**.
   * `date time cs-method cs-uri sc-status` (no `time-taken`) → that server still runs with the
     old list. **Restart it** — Administration Console → Environment → Servers → Control → tick
     the server → Shutdown → *When work completes*, then Start. Restarting WLS_FORMS ends the
     Forms sessions on it; do it when users are off.
   * `date time time-taken bytes c-ip cs-method cs-uri sc-status …` → done; times appear with the
     next requests (WebLogic writes its log in blocks, allow a minute).
3. If a server **was restarted** and its fields are still the old ones, the change did not reach
   that server. Open **Set up APM for this domain**: the window lists each server with *request
   time logged* / *no request time* as the Administration Server has it. Send me a screenshot of
   that window and I will see which of the two it is.

## The numbers already stored

Between installing agent 9.7.0 and this update, ARYANFOOD's WebLogic requests were counted twice
(requests, errors — the averages are not affected, each request was simply there twice). GuardLynx
cannot tell the copies apart afterwards, so those hours stay doubled in the history; from the
agent update on the counts are right.

## What you need to do

```bash
# bash, on the GuardLynx server (Linux)
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.7.3.zip --yes
```

If you have not run it since 9.7.2: `bash update.sh --enable-vpn` (once, for the VPN button).

Windows server (PowerShell, as Administrator): `Expand-Archive ..\guardlynx-server-update-v9.7.3.zip`
as in `WINDOWS.md`.

Then the agent on ARYANFOOD: build `guardlynx-agent-9.7.3-windows.zip` and install it as before
(`powershell -ExecutionPolicy Bypass -File .\build-and-install.ps1`).

## What was tested, and what was not

**Run:** one folder reached under two names is followed once (on Linux, with a link standing in
for the Windows short name); a log with WebLogic's default extended fields gives requests without
a time, reports its field list, and gives times as soon as a header with `time-taken` arrives;
the dashboard leaves out logs the agent stopped reporting.

**Not run:** Windows itself. The fix relies on Windows resolving `MIDDLE~1` to `Middleware`, which
is what its file API does, but I have no Windows machine here — **if the servers are still listed
twice after the agent update, tell me.** No real WebLogic server: I am reading your screenshot.
