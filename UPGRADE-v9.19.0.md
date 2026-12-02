# RADIS 9.19.0 — EDR response: isolate a machine, quarantine a file, hunt in the telemetry, storyline of an alert

9.19.0 needs the new **server and the new agent**. Isolation and quarantine are done by the agent, so a
machine must run agent 9.19.0 before they work on it; hunting and storyline need the server only.
Three tables are added (`isolation_state`, `quarantined_files`, `hunt_queries`); nothing existing is
changed. Gateways are unchanged. 9.19.0 contains 9.18.0.

**Nothing happens by itself.** RADIS never isolates a machine or quarantines a file on its own; each is a
button with a confirmation in the page, and each is written to the audit trail.

## What you asked for, and where it is

| # | Function | Where in the console |
|---|---|---|
| 1 | **Host isolation** — cut a machine off the network, keep it under RADIS control, release it | A machine's page (Dashboard → the machine) → Activity card → **Isolate machine**. All isolated machines: **XDR → Blocking → Containment** |
| 2 | **File quarantine + restore** | A machine's page → Activity → *Files* → **Quarantine**; also in Threat hunting results (Files) and in a Storyline. Restore: **XDR → Blocking → Containment** |
| 3 | **Threat hunting** | **XDR → Threat hunting** (new menu entry) |
| 4 | **Storyline / incident view** | **Events** → the ⋯ menu of an alert → **Storyline** |

Not in this release, as agreed: a kernel-level real-time sensor (it needs a native driver and tests on real
machines). The agent keeps collecting by polling, as before.

## 1. Host isolation

**Isolate machine** asks for a reason, optional extra addresses to keep reachable, and *Release by itself
after* (1 hour, 4 hours — the default —, 24 hours, or "until I release it").

What the machine can still reach while isolated:

* the RADIS server (the agent's MQTT connection), so **Release always works**;
* DNS and DHCP (UDP 53/67/68, TCP 53 on Linux), ICMP (ping), loopback;
* the addresses you added.

Everything else is dropped in both directions, **including connections that were already open** and, on
Linux, traffic routed through the machine (containers).

| | How it is done | Release |
|---|---|---|
| Linux | nftables table `inet guardlynx_isolation` (iptables chain of the same name where nft is absent) | the table / chain is deleted |
| Windows | block rules named `GuardLynx isolation` in Windows Firewall for every address except the kept ones (a block rule wins over allow rules). The machine's default firewall policy is **not** changed | the rules are deleted |

Isolation is **refused** — nothing is changed, and the page says why — when:

* the agent cannot work out the address of the RADIS server (it would lock itself out);
* Windows Firewall is turned off on the machine (the rules would not be enforced);
* the firewall refuses a rule (what was added is taken back).

An agent that is offline or older than 9.19.0 gives *"The agent did not answer; nothing changed."*
If the agent restarts while isolated it applies the isolation again, and still releases at the set time
(immediately, if that time passed while it was down).

Rights: *Response actions — write*, and the machine must be in the user's scope.

## 2. File quarantine and restore

**Quarantine** moves the file into a folder `quarantine` next to the agent program (Linux: owner-only,
the file loses its execute permission). The file is **not deleted**. Its path, SHA-256, size, owner and
permissions are recorded. If the row shows a hash, *"only if the hash still matches"* is ticked: a file
that changed in the meantime is left alone.

The agent refuses: its own program, directories, symlinks, files over 2 GB, system files (`/bin/sh`,
`/etc/passwd`, … ; on Windows everything under `System32`, `SysWOW64`, `WinSxS`). On Windows a running
program is locked by the system — kill the process first.

**Restore** (XDR → Blocking → Containment → *Quarantined files* → Restore → **Apply restore**) puts the
file back at its place with its permissions and owner. If a file is there now, restore is refused unless
you tick *replace a file that is there now*.

## 3. Threat hunting

Choose what to search — **Processes, Network, Files, USB devices, Sign-ins** — add conditions
(field + operator + value; *all* or *any* must match), a time window (1 hour to 30 days) and optionally one
machine, then **Run hunt**. Up to 200 rows are shown with the total number of matches. A hunt can be
**saved** under a name and run again later. File results have a **Quarantine** button.

Example: *Processes · Command line contains `-enc` · Process name is `powershell.exe`*.

What you type is only ever a value compared with a fixed list of fields; it is never part of a database
query. Rights: *Events — read*. A user limited to some machines must choose one of them.

The search covers what the agents have stored. How far back that goes is your retention setting.

## 4. Storyline

For one alert: the alert, the **process** it names (found by PID or program name in the 30 minutes before
and after), its **parents and children**, its **network connections**, the **response actions** taken on
the machine, whether the machine is isolated, and one **timeline** of all of it. The process and files
have a Quarantine button.

Two honest limits:

* File events carry no process ID, so *Files* shows the file activity **of the machine** in that period
  (IOC hits first) — not proven to be this process.
* The agent polls. A process that started and ended between two polls is not in the telemetry; the page
  then says *"No matching process was found"*.

## 5. Roles

A new page right **Threat hunting** exists in Users → Roles. Roles saved before 9.19.0 get it from their
*Events* right. Isolation and quarantine use the existing *Response actions* right.

## 6. Install

Linux server (bash):

```bash
bash update.sh ~/Downloads/radis-v9.19.0.zip
```

Windows server: see `WINDOWS.md` (PowerShell / Git Bash, unchanged steps, new file names).

Agents: **Agent updates** in the console, as for every release. Until a machine has agent 9.19.0, Isolate
and Quarantine answer *"The agent did not answer"* for it; everything else works.

## 7. API (12 new endpoints, all under `/api/v1/edr`)

`GET /isolation`, `GET /isolation/{agent}`, `POST /isolate`, `POST /release`, `GET /quarantine`,
`POST /quarantine`, `POST /quarantine/{id}/restore`, `GET /hunt/catalog`, `POST /hunt`,
`POST /hunt/saved`, `DELETE /hunt/saved/{id}`, `GET /storyline/{alert_id}` — described in
`API-REFERENCE.md`.

## 8. What was tested, and what was not

Tested here:

* **Linux isolation with the real firewall and real traffic**, in a private network namespace: before isolating,
  connections to the "server" address and to another address both work, in and out; isolated, only the server
  address works in both directions and a connection that was already open to the other address dies; after
  Release everything works again. The iptables variant was loaded into the real iptables / ip6tables and removed
  again (rules checked, no traffic test).
* **Quarantine and restore on real files** (Linux): move into the vault, execute bit removed, hash check, restore
  with the original permissions, refusal to overwrite, refusal of system files / directories / symlinks, and an
  entry id that is a path (`../…`) never reaches outside the vault.
* Windows isolation: the exact `netsh` commands against a recording stand-in (block rules for everything except
  the kept addresses, refusal when the firewall is off, roll-back when a rule is refused).
* Server: isolate / release / quarantine / restore with the agent's answers simulated (success, refusal, offline),
  rights (a read-only user gets 403), hunting on all conditions including a text like `' OR 1=1 --` (matches
  nothing, no error), an unknown field (refused), storyline of a seeded alert.
* Console in a real browser (Chromium), 1440 px and 390 px, light and dark: the whole path — isolate with
  confirmation, hunt, save a hunt, quarantine a file from the results, storyline, Containment, restore, release.
  In this walk the console called the **real agent code**: quarantine and restore acted on a real file; the
  isolation rules were built for real but handed to a recorder instead of the firewall. No page was wider than the
  screen, no browser dialog appeared, no script error.
* Full suites on PostgreSQL 16: console 1,362 passed, 0 failed; server 785 passed, 5 failed, 17 skipped; agent 559
  passed, 2 failed, 5 skipped. The server failures are from the group that has failed in this build environment in
  every release since 9.11 (agent-update batches, antivirus connector fan-out, blocking overview, threat policies
  count) plus one agent-update test that failed only because the second run reused a database that already held
  the 9.18.0 agent — on a new database that file passes 6 of 6. The two agent failures are a software-block
  process-kill test (fails here in every release) and one APM live-socket test that passed 3 of 3 when run again.
  None of them touches the new code.

**Not tested — please check on one test machine before you rely on it:**

* **Windows isolation has never run on a real Windows machine.** The `netsh` commands are checked against
  a recording stand-in only. Before production use: isolate one test PC, confirm that a browser and RDP
  stop, that the machine stays *online* in RADIS, and that Release brings everything back. If RADIS shows
  the machine offline after isolating, wait for the automatic release (keep the default of 4 hours or
  choose 1 hour for the test) and tell me.
* On a Windows in a language other than English, the check "Windows Firewall is turned off" may not
  recognise the state; the rules are then added but not enforced.
* Quarantine and restore ran on Linux files only; on Windows not at all (ownership / ACLs are not
  restored on Windows — the file gets the ACL of the folder it returns to).
* Linux isolation ran in a private network namespace of the build machine, not on a production server
  with its own firewall (firewalld, ufw, Docker). Our table is separate and is removed whole on release,
  but check one such server first.
* No end-to-end run with a real agent over MQTT: server ↔ agent was tested with the agent's replies
  simulated on the server side and the agent's commands called directly on the agent side.
