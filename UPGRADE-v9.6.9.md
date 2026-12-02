# GuardLynx 9.6.9 — the WebLogic domain setup, step by step

9.6.9 needs the new **server** and **agent 9.6.9** on the WebLogic machine. WAF gateways stay on
9.6.3. No database change. 9.6.9 contains 9.6.8 — if you have not installed 9.6.8, read
`UPGRADE-v9.6.8.md` first; everything in it still applies.

## What you asked for, and what it does

| You asked | 9.6.9 |
|---|---|
| Can the changes be made incrementally, so that we control what is changed | Yes. The window **Set up APM for this domain** now has a tick box on every component that would change. Untick what should wait, press Apply, check the result, and come back for the rest. |
| (your earlier question) Is there a backup that is restored when it fails | Unchanged from 9.6.8, written out below. |

## How a step works

1. Open the window (WebLogic page of the agent, or APM → Setup → the WebLogic component). Every
   server that has no request time yet, and Oracle HTTP Server, has a box
   **change <name> in this step** — all ticked at first, as in 9.6.8.
2. Untick what should wait. The button shows what it will do: **Apply to 1 of 4 selected**. With
   everything ticked it still reads **Apply to the whole domain**.
3. After Apply the window says **This step was applied. Still to do: …** and offers **Next step:
   choose from what is left**, which reads the domain again and shows only what remains.

A sensible order for a production Forms system: **AdminServer** first (no users on it), look at
its `access.log`; then **Oracle HTTP Server**; then **WLS_REPORTS**; **WLS_FORMS** last, together
with the restart you plan for it.

* Each step is its **own entry** under APM → Setup → Configuration changes, with its **own
  Rollback**. Rolling back step 2 leaves step 1 in place.
* A server that is already set has no box. A step with nothing ticked cannot be applied.
* Oracle HTTP Server is one unit: its files (`httpd.conf`, `ssl.conf`, both copies) change
  together or not at all.

## What is restored automatically, and what is not

| Situation | What happens |
|---|---|
| A WebLogic step fails part-way (a server refuses the setting, activation fails, the sign-in is refused) | The edit session is cancelled. WebLogic keeps the old settings on every server; nothing waits in the Change Center. |
| The OHS configuration test (`httpd -t`) fails after the files were written | All backups are copied back at once; OHS is not reloaded. |
| WebLogic was changed in a step and OHS, in the same step, failed | OHS is restored automatically. **The WebLogic servers stay changed**; the window says so and Rollback puts them back. To avoid this, do OHS in a step of its own. |
| A step succeeded and you want it undone later | Rollback on that entry: the earlier settings of those servers are sent back through the Administration Server, the OHS files are restored from `<file>.guardlynx-<timestamp>.bak`. |

The earlier WebLogic settings of each step are kept in a file on the agent
(`apm-state/apm-wls-domain-<timestamp>.json` next to the agent program). It holds server names and
log settings only — no user, no password.

## What you need to do

```bash
# bash, on the GuardLynx server (Linux)
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.6.9.zip --yes
```

Windows server (PowerShell, as Administrator): `Expand-Archive ..\guardlynx-server-update-v9.6.9.zip`
as in `WINDOWS.md`. Then update the agent on the WebLogic machine to 9.6.9 (Administration → Agent
updates; your own Windows build: `guardlynx-agent-9.6.9-windows.zip`, built as before). With an
agent still on 9.6.8, Apply with everything ticked works as in 9.6.8; a step with something
unticked is **refused** ("this agent … is older than 9.6.9") and nothing is changed.

## New in the API

`POST /apm/configure` with component `wls_domain`, action `apply`: `servers` (list of server names)
and `ohs` (false = leave Oracle HTTP Server). The answer has `left`. See `API-REFERENCE.md`.

## What was tested, and what was not

**Run:** against the stand-in for the Administration Server — one server in a first step, the
others in a second, rollback of the second step only, an unknown server name, an empty step; the
server passes the selection on only for Apply and refuses a step for an agent that is too old; the window in a browser test and at 1440 and 390 px.

**Not run:** the same as 9.6.8 — no real WebLogic Server, no real Oracle HTTP Server binary, no
Windows. Nothing in 9.6.9 changes what is sent to WebLogic for one server; it only sends fewer
servers per step.
