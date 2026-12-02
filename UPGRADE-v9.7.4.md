# GuardLynx 9.7.4 — the WebLogic setup keeps Oracle's own log fields

9.7.4 needs the new **server** and **agent 9.7.4** on the WebLogic machine. WAF gateways stay on
9.6.3. No database change. 9.7.4 contains 9.7.3.

## What your field list says

You sent the list your server's access log is written with:

`date time cs-method ctx-ecid ctx-rid cs-uri sc-status bytes`

| It tells me | Meaning |
|---|---|
| There is no `time-taken` | That is why no request has a time. Nothing is wrong with reading the log. |
| It is Oracle Fusion Middleware's own list (`ctx-ecid ctx-rid` are Oracle's request id, the *ECID*) — not the list GuardLynx sets | The server is still running with the list it **started** with. Either it has not been restarted since *Set up APM for this domain*, or the setup was not applied to this server. |
| **A flaw in my setup** | Up to 9.7.3 the setup *replaced* the list with GuardLynx's own, which has no `ctx-ecid ctx-rid`. After a restart the times would have appeared, but Oracle's ECID would have been gone from the access log. Enterprise Manager uses it to tie a log line to a request. |

## What 9.7.4 changes

* **The setup adds, it does not replace.** A server that already writes the extended format keeps
  every field it has, in the same order, and gets only the missing ones at the end. For your
  servers the new list is

  `date time cs-method ctx-ecid ctx-rid cs-uri sc-status bytes time-taken c-ip cs(X-Request-ID)`

  The window shows the old and the new list per server before you apply.
* **Oracle's ECID is used as the request id** when the log has it. A WebLogic request then carries
  its ECID in APM (Request flow, the WebLogic dashboard), the same id you see in Enterprise
  Manager and in Oracle HTTP Server's log.

## What you need to do — in this order

1. **Update** the server and the agent on ARYANFOOD (below).
2. **If you already applied the setup with 9.6.8 – 9.7.3**: undo it first, so the domain gets
   Oracle's list back. APM → Setup → **Configuration changes** → the *wls_domain* entry →
   **Rollback** (enter the WebLogic administrator if asked). If there are several entries, roll
   back the newest first.
3. APM → WebLogic → **Set up APM for this domain** → check that each server's new list starts
   with `date time cs-method ctx-ecid ctx-rid …` and ends with `time-taken c-ip cs(X-Request-ID)`
   → **Apply**.
4. **Restart** WLS_FORMS and WLS_REPORTS (Administration Console → Environment → Servers →
   Control → Shutdown *When work completes*, then Start) when users are off. One restart is
   enough for steps 2 and 3 together — do not restart in between.
5. APM → WebLogic → Logs and errors → **Fields in the log** now shows the new list, and requests
   have a time.

If you never pressed Apply before, skip step 2.

```bash
# bash, on the GuardLynx server (Linux)
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.7.4.zip --yes
```

Windows server (PowerShell, as Administrator): `Expand-Archive ..\guardlynx-server-update-v9.7.4.zip`
as in `WINDOWS.md`. Agent: build `guardlynx-agent-9.7.4-windows.zip` and install it as before.

## What was tested, and what was not

**Run:** the merged list for your exact field list, for a server on the common format and for a
list that already has the fields; the setup against the stand-in Administration Server with
Fusion Middleware's list on every server (applied, shown in the diff, and with the header field
refused); a log line in the new format read with its time and its ECID.

**Not run:** a real WebLogic server. In particular I cannot confirm here that your WebLogic
accepts `time-taken` next to `ctx-ecid` — both are documented fields, and if the Administration
Server refuses the list, Apply cancels the edit and shows WebLogic's reason: send it to me.
