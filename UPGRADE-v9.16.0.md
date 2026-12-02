# RADIS 9.16.0 — patch policy: monthly schedules, blackout dates, SLA by severity, exceptions, deferral and approval, rings, HA-aware order

First of two releases for the ten patching additions. 9.16.0 needs the new **server** only: the
agents and the gateways are not changed (the agent's version number moves with the release). New
tables and columns are added; nothing existing is changed. 9.16.0 contains 9.15.2.

Everything is under **Compliance → Patches → Patch operations**, which now has the tabs
**Patch jobs · Schedules · Policy · Approvals · Exceptions · Blackout dates · Rings · OS upgrade**.

## The ten items

| # | Item | Release | Where |
|---|---|---|---|
| 1 | Patch rings (Test → Pilot → Production), each only after the one before succeeded | **9.16.0** | Rings tab; "Patch in rings" on a schedule |
| 2 | Monthly schedules ("2nd Tuesday + 4 days", "last Sunday") | **9.16.0** | Schedule editor → Monthly |
| 3 | Deferral and approval | **9.16.0** | Policy tab (days); Approvals tab |
| 4 | Blackout dates | **9.16.0** | Blackout dates tab |
| 5 | Pre/post steps per schedule (stop WLS_FORMS / OHS before, start and health-check after) | 9.17.0 | opt-in per schedule with an acknowledgement, as you chose |
| 6 | HA-aware order | **9.16.0** | Rings tab (HA set); on by default in schedules and batches |
| 7 | Patch SLA by severity, overdue alert, actively exploited first | **9.16.0** | Policy tab; alert PATCH-OVERDUE |
| 8 | Exceptions with expiry, reason and approver | **9.16.0** | Exceptions tab |
| 9 | Third-party application patching (winget) | 9.17.0 | needs a new agent |
| 10 | Restore point / OCI snapshot before patching; monthly patch report PDF by e-mail | 9.17.0 | needs a new agent |

## 1. Monthly schedules

Install updates → Recurring schedule (or Schedules → Edit) → **Monthly**:

* **A weekday of the month**: 1st to 4th, the weekday, and "plus days after it" (0 to 27).
  *2nd Tuesday plus 4 days* = the Saturday after Microsoft's Patch Tuesday.
* **The last weekday**: *last Sunday*.
* **A day of the month**: 1 to 31; 31 means the last day of a shorter month.
* **Only in these months**: none ticked = every month. Tick Jan, Apr, Jul, Oct for Oracle's quarterly rhythm.

The editor shows the next four windows computed by the server in the schedule's time zone, and marks
a window that a blackout will skip. Daily and weekly schedules work as before.

## 2. Blackout dates

A name, a first and a last day (included), optionally **the same days every year**, a note.

* A schedule window that **starts or ends** on a blackout day — in the schedule's own time zone —
  is skipped. Nothing is installed or restarted; the schedule's last result says which blackout.
* A manual **Install updates** on a blackout day answers with a question; it starts only after you
  tick "Patch on this blackout day anyway". That is written to the audit log.
* A ring that would start on a blackout day moves to the next free day.

## 3. Patch SLA by severity

Policy tab: **critical within 7 days, important within 30 days** (defaults; yours to change), and
*an update against an actively exploited vulnerability (CISA KEV) gets the critical limit* (on by default).

* The alert **PATCH-OVERDUE** now uses these limits, names each overdue update with its age and its
  limit, puts the actively exploited ones first and says how many there are.
* "Machines against the SLA" lists every machine: within the SLA or overdue by how many days, counts
  per kind, and the overdue updates on request. The "Overdue" tile of the Patches page uses the same count once a policy is saved.
* An update's age counts from its release date. Where the package manager gives none (most Linux
  packages) it counts from the day the update was first seen pending.
* "Actively exploited" comes from the Vulnerabilities module: an open finding flagged KEV whose fix
  (KB, advisory or package) is this update. Without vulnerability data nothing is flagged.
* **Until you press Save** on the Policy tab, the `days` you may have set on the PATCH-OVERDUE rule
  stays the limit for important updates; critical ones are judged at 7 days from this release on.

## 4. Deferral and approval

Policy tab → **Deferral: install only updates released at least N days ago** (0 = off).

* A younger update is held back: the machine gets the other updates **by name** and the job's log
  lists what was held and for how many more days. If everything is held, the machine is skipped with that list.
* **Approvals tab**: every pending update with its age and on how many machines; *Approve* (with a
  reason) releases it on every machine and in every schedule from the next run; *Take back* undoes it.
* Updates you pick by name ("Specific updates") are **not** deferred — the pick is the approval.
* The rule needs a current update list. A machine whose list is missing or older than 48 hours is
  **not patched** and says so (press *Scan now*); the agent scans every 6 hours.

## 5. Exceptions with expiry

Exceptions tab → **Add exception**: a whole machine, one update on every machine, or one update on
one machine — with the **reason**, **who approved it**, and the **last day** (at most one year).

* An excepted update is not installed (also when picked by name), not counted as overdue, and named in the job's log.
* An excepted machine is skipped by every batch and schedule, with the reason and the approver.
* When the last day has passed, the exception ends by itself and patching resumes. *End now* ends it
  earlier. Creating, ending and expiring are each in the audit log.

## 6. Patch rings

Rings tab: tick machines, choose **Test / Pilot / Production**, Save. A machine without a ring is Production.

On a schedule tick **Patch in rings** and set **Days between the rings**:

* The window starts ring **Test** only.
* The next ring starts only when the ring before it has **finished with no failed machine and at
  least one patched machine**. Otherwise the remaining rings are not started and the schedule says
  why ("ring Production NOT started: ring Pilot did not succeed - 1 machine(s) failed").
* **0 days** = one ring after the other inside the same window. **n days** = each next ring n days
  later at the same local time with its own window; a missed ring window is not run late.
* A ring without machines is passed over.

## 7. HA-aware order

Rings tab → **HA set**: give the nodes of a cluster (or the gateways of one group) the same HA set name.

* Machines of one HA set are **never patched at the same time**, whatever "agents at a time" says.
* The next one starts only after the one before is **patched, verified and connected again**.
* If one **fails**, the others of its set are **left as they are**, so the service keeps a healthy node; their jobs say so.
* On by default for schedules and batches; it has no effect on machines without an HA set.

For WAF gateway **hosts** this applies when a RADIS agent runs on the host; updating the gateway
*program* node by node is the Update gateways button of 9.15.

## The package files have new names

| Until 9.15.2 | From 9.16.0 |
|---|---|
| `sentinel-agent-v<version>.zip` | `radis-v<version>.zip` |
| `guardlynx-server-update-v<version>.zip` | `radis-server-update-v<version>.zip` |
| `guardlynx-agent-<version>-windows.zip` (folder `guardlynx-agent`) | `radis-agent-<version>-windows.zip` (folder `radis-agent`) |

Only the file names changed. Inside, the top folder is still `sentinel-agent-main`, because that is the folder
your server is installed in and `update.sh` updates it in place. Always give `update.sh` the path of the zip, as
below: the `update.sh` already on your server looks only for the old name when it is run without a path.
Names that live on your machines - the service, the install folders, the firewall rule groups, the settings in
`.env` - are not renamed; that needs a migration and is not part of this release.

## What you need to do

1. Update the server:

   ```bash
   # bash, on the RADIS server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.16.0.zip --yes
   ```

2. Reload the console (Ctrl + F5).
3. Compliance → Patches → **Policy**: check the SLA days, set the time zone (Asia/Kolkata), press **Save**.
4. Optional: add blackout dates; put machines into rings and HA sets; edit a schedule to Monthly.

Existing schedules keep running unchanged: no rings, HA order on (no effect until HA sets exist), no deferral until you set one.

## New in the API

* `GET | PUT /patching/policy` · `GET /patching/sla`
* `GET /patching/updates` · `POST /patching/updates/approve` · `DELETE /patching/updates/approve?item_id=`
* `GET | POST /patching/blackouts` · `PUT | DELETE /patching/blackouts/{id}`
* `GET | POST /patching/exceptions` · `POST /patching/exceptions/{id}/end`
* `GET | PUT /patching/rings`
* Schedules: `frequency: monthly`, `monthly {type, nth, weekday, offset_days, day, months}`, `use_rings`, `ring_gap_days`, `ha_order`; windows carry `blackout`
* Batches: `ring`, `ha_order`, `blackout_acknowledged` (409 on a blackout day without it); `options` on a batch
* Plan: `ring`, `ha_set`, `exception` per machine

## What was tested, and what was not

**Run here**

* The calendar: 2nd Tuesday + 4 days, last Sunday, the last day of the month in leap and common
  years, quarterly rules, offsets that cross into the next month and the next year, India time.
* Blackout days in the schedule's zone, a window that only ends on a blocked day, yearly ranges
  across New Year, 29 February.
* On PostgreSQL 16 through the real API and the patch loop, with a stand-in for the agents' channel:
  the SLA with a KEV finding and an exception; the alert text; a skipped window and the manual
  confirmation; deferral, approval, taking it back, a stale update list; the three kinds of
  exception, ending and expiring; rings through success, failure, an offline ring, days between
  rings, a blackout that moves a ring, a missed ring window; an HA pair one at a time, waiting for
  the reconnect, and left alone after a failure.
* Console: every new form and table in browser tests; screenshots at 1440 and 390 px, light and dark.
* Full suites on a fresh PostgreSQL 16: console 1,317 passed; server 757 passed, 7 failed (the same seven as in every
  release since 9.11), 18 skipped; agent 539 passed, 2 failed.
* **About this build:** the workspace it is built in was replaced on 21 Nov; the source was restored from the
  9.15.2 package and the 9.16.0 changes were applied again from the session record, then everything above was run
  again. Two things differ from earlier builds: the three Windows-installer tests that need PowerShell were
  **skipped** (PowerShell is not installed in the new workspace), and two agent tests of the software-block
  process kill (`test_software_block.py`) **failed** there - the agent's code is unchanged since 9.15.2 apart from
  its version number, and the same tests passed in the old workspace, so this is treated as an effect of the new
  workspace, not confirmed further.

**Not run here — please treat as untested until you try them**

* **Real machines.** No agent installed anything in these tests. What reaches an agent is the same
  command as before, in one case with a list of names instead of "security updates" — on **Windows**
  the names are KB numbers (an update without a KB number is matched by its title), on **Linux**
  package names. Try one deferral run on one Windows and one Linux machine and read the job's log.
* **Critical + important on Oracle Linux with a deferral or an exception in force:** the held-back
  list is then built from the console's inventory, which knows "security" but not the vendor's
  Important/Moderate split, so moderate security updates can be included in that case. Without a
  deferral or exception the agent's own `--sec-severity` filter is used as before.
* **"Actively exploited"** depends on the Vulnerabilities feeds having run on your server.
* **A real month.** Rings several days apart and monthly windows were driven with a moved clock.
* E-mail or other notification when a ring stops is not part of this release; the schedule's last
  result and the existing PATCH-INSTALL-FAILED alert show it.
