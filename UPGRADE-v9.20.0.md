# RADIS 9.20.0 — Endpoint protection: file scanning, ransomware detection, policies, detections and Mitigate

9.20.0 needs the new **server and the new agent**. Seven tables are added (`epp_policies`,
`epp_policy_versions`, `epp_rules`, `epp_hashes`, `epp_exclusions`, `epp_detections`, `epp_agent_state`);
nothing existing is changed. Gateways are unchanged. 9.20.0 contains 9.19.0.

**Nothing changes on any machine by the upgrade.** The Default policy is created switched **Off**: no file
is scanned and nothing is done until you set a policy to Audit or Protect and press Save. The page says so
at the top.

## What you asked for, and where it is

New menu entry: **XDR → Endpoint protection**, one page with six tabs.

| # | Your list | 9.20.0 |
|---|---|---|
| 1 | Real-time file scanning | **New.** Files are checked when they are created or changed: hash blocklist, pattern rules, YARA rules. See section 2 for what "real-time" means here. |
| 2 | Process and application monitoring | Was there (unchanged). |
| 3 | Behavioural threat detection | Was there (Sigma, UEBA, built-in rules); **new**: ransomware behaviour. |
| 4 | Machine-learning malware detection | **Not a trained ML model.** New: *static heuristics*, a score with its reasons, advisory only. Section 2 says why. |
| 5 | Ransomware behaviour detection | **New**, with optional kill / kill-and-isolate. Section 3. |
| 6 | Endpoint isolation | 9.19.0; now also reachable from Mitigate and from the ransomware response. |
| 7 | Malicious process termination | Was there (Kill); now also automatic for ransomware and in Mitigate. |
| 8 | Quarantine and remediation | Quarantine: automatic in Protect mode and in Mitigate. **Remediate and Rollback are not in this release** (9.21.0). |

From your screenshot (the Mitigate panel): **Kill, Quarantine, Add to blocklist, Isolate, Mark as
resolved** in one step — on every detection. Unquarantine is *Restore* under XDR → Blocking →
Containment (9.19.0).

## 1. Policies: Off, Audit, Protect

A policy says what the agents check and what they may do by themselves. The **Default** policy applies to
every machine whose group has no policy of its own; **New policy** makes one for chosen agent groups (a
group can be in one policy).

| Mode | What the agents do |
|---|---|
| **Off** | Nothing is scanned, nothing is done. This is the state after the upgrade. |
| **Audit** | Everything is watched and reported. Nothing is ever quarantined, killed or isolated. |
| **Protect** | The agents act as the policy says. |

Recommended: run **Audit** for a week, look at the detections and mark false positives, then switch to
Protect. When you switch, the page asks first and shows how many detections the policy *would have acted
on* in the last 14 days and how many of those you marked as false positive.

Nothing is sent before **Save and send to agents**; **Cancel** puts the form back. Every save is a new
version (*Machines & history → Show versions*) with who changed what; any version can be **put back**.

An agent keeps its last policy on disk, so it protects after a restart before the server answers, and it
asks the server every 10 minutes whether its policy is still current.

## 2. File scanning

| Engine | What it finds | In Protect mode |
|---|---|---|
| **Hash blocklist** | A file whose SHA-256 is on your blocklist, or is a malicious hash of your threat-intelligence feeds | quarantined |
| **Pattern rules** | Text, hex or regular-expression strings you define (any / all / N of them, optional file extensions). Runs in every agent | quarantined |
| **YARA rules** | Standard YARA. Needs the YARA module in the agent (the Linux agent of this package has it) | quarantined |
| **Static heuristics** | Double extension (`slip.pdf.exe`), packer names, a set of process-injection APIs, encoded / download commands in scripts, a program named as a document | **reported only, always** |

Honest limits:

* **It is not on-access blocking.** The file is checked a moment *after* it is written (the agent's file
  watcher, normally within a few seconds). A file can be started before it is quarantined. Blocking a file
  at the moment it is opened needs a kernel driver, which RADIS does not have.
* **Only the folders the agent watches**: Linux `/etc /home /root /tmp /var/log /usr/bin /usr/sbin`,
  Windows `C:\Users`, `C:\Windows\System32`, `C:\ProgramData`. Elsewhere use **Machines → Scan…** (a
  folder, at most 2,000 files and 90 seconds per scan).
* **Heuristics are not machine learning.** A model that deserves that name must be trained on a large
  collection of malware and clean files, which I do not have here; shipping an untrained one would be a
  label without substance. The heuristics show their reasons and never touch a file.
* RADIS ships **six starter rules** (EICAR test file, Mimikatz strings, PowerShell download cradle, PHP web
  shell, reverse-shell one-liner, Office macro launching a shell), not a commercial signature feed.

**Rules & blocklist**: *Add a rule* checks the rule and lets you **try it on a pasted sample** before
saving; a wrong rule is refused with the reason in words. *Import YARA file* checks every rule alone and
imports the valid ones switched **off**. Each rule shows its hits and false positives of the last 30 days.
The blocklist takes one hash or a pasted list (`hash,name` per line).

## 3. Ransomware behaviour

Seen from the file activity of the watched folders, within the policy's window (default 30 files in 30 s):

* many files renamed to (or re-written as) **one unusual extension**;
* many files that **no longer match their type** (a `.pdf` that no longer starts `%PDF`, a text file that
  became random bytes);
* **ransom notes** appearing in three or more folders;
* a **guard file** changed (optional: a hidden `.radis-guard.docx` in each user's Documents folder);
* from the process list: commands that **delete shadow copies or backups** (`vssadmin delete shadows`,
  `wbadmin delete catalog`, `bcdedit … recoveryenabled no`, …).

The policy decides: **Report only**, **Kill the process**, or **Kill and isolate the machine** (the
isolation of 9.19.0, which releases itself after the time you set).

Honest limits:

* **Which process is killed:** the one that holds a file in the affected folders open for writing at that
  moment. If none does, the detection says *"no process could be tied to it; nothing was killed"* — the
  alert is still raised, and "Kill and isolate" still isolates. The agent itself, the operating system and
  critical programs are never killed; neither is a process name you put under Exclusions.
* **Some files are lost before it triggers**: by design it reacts after the threshold (in the test below,
  30 of 60 documents were renamed before the process died). Rollback of those files is planned for 9.21.0;
  until then: your backups.
* Backup or sync software that rewrites many files can look like this. Use Audit mode first and add an
  exclusion (folder or process name).

## 4. Detections and Mitigate

Every finding is a row under **Detections** *and* an alert in Events / SOC Center, delivered by your Alert
settings (three new alerts under XDR: malicious file, ransomware behaviour, suspicious file).

* Status: **New → Investigating → Resolved / False positive**; owner (*Assign to me*); analyst note.
* Click a row for the evidence: file, hash, where else in the fleet the hash was found, what happened.
* Tick several rows to mitigate, assign or mark them together.

**Mitigate** runs the ticked actions in a fixed order and shows the result of each one per machine; a
step that fails (machine offline, file already gone) is shown as failed and does not stop the others.
*Isolate* is pre-ticked only for ransomware detections. Needs write on *Endpoint protection* and on
*Response actions*.

## 5. Exclusions, Machines, roles

**Exclusions**: a folder, a file hash, or a process name, for one policy or all, with a required reason and
an optional expiry. Folders that every user can write to (`/tmp`, Downloads, Temp, a whole drive, all of
`/home` or `C:\Users`) are **refused**, because malware could hide there.

**Machines**: per machine its policy, state (Protected / Audit / Off / Policy out of date / No answer from
the agent), what its agent loaded (pattern rules, YARA or "no YARA in this agent", hashes, rule errors),
files checked, open detections; **Send policy** and **Scan…**.

**Roles**: a new right *Endpoint protection*. Roles saved before 9.20.0 get it from their *Response
actions* right.

## 6. Install

Linux server (bash):

```bash
bash update.sh ~/Downloads/radis-v9.20.0.zip
```

Windows server: see `WINDOWS.md`. Agents: **Agent updates** in the console. A machine with an agent before
9.20.0 shows *"No answer from the agent"* on the Machines tab and is not protected.

Optional, on the RADIS server (bash), so YARA rules are checked at the moment you save them instead of by
the agents:

```bash
pip install yara-python==4.5.4
```

Windows agent build: `build-and-install.ps1` installs YARA when a ready-made package exists for your
Python and continues without it otherwise (the Machines tab then shows *no YARA in this agent*; pattern
rules, the blocklist and heuristics work regardless).

## 7. API

27 new endpoints under `/api/v1/epp` (overview, detections, mitigate, policies and versions, rules, rule
test, YARA import, hashes, exclusions, machines, push, scan) — described in `API-REFERENCE.md`.

## 8. Not in this release

Planned for 9.21.0, as shown in the preview: automated-response playbooks, staged rollout to a pilot
group, **Remediate**, **Rollback** from Windows shadow copies, tamper protection (uninstall code),
scheduled reports, and a Mitigate button on the Events page and in the Storyline. After that: remote
terminal and bulk agent installation (SSH / WinRM / GPO / CSV).

## 9. What was tested, and what was not

Tested here:

* **End to end with the real parts**: a real MQTT broker (Mosquitto), the real RADIS server, and the real agent
  program connected to it (the file watcher pointed at a test folder instead of `/home`, `/tmp`, …; everything
  else as installed). Driven through the console in a real browser (Chromium):
  * state after the upgrade: the page says protection is switched off; a test virus file (EICAR) written while
    Off is **not** reported;
  * a policy for a group in **Audit**: the agent answers over MQTT and the Machines tab shows *Audit*; the EICAR
    file is reported (*Reported only*) and **left where it is**;
  * a new rule tried on a sample, a wrong rule refused with its reason, then saved;
  * switch to **Protect**: the page asks first and shows the numbers of the Audit period; after Save a file
    matching the new rule is **quarantined** within seconds (gone from disk, quarantine id recorded);
  * **ransomware**: a real process renamed 60 documents to `.lock3d` one after another; detected after 30, the
    process was **killed** (exit by SIGKILL), 29 documents were saved, an unrelated process was untouched;
  * **Mitigate** on the Audit finding: quarantine + add hash to the blocklist + resolve, each reported *done*;
    the same content under another name was then caught by the **hash engine**;
  * an exclusion for `/tmp` refused with its reason; a scan of a folder on the machine; policy version history;
  * every detection also appeared as an alert in Events.
  1440 px and 390 px, light and dark: no page wider than the screen, no browser dialog, no script error.
* The **packaged Linux agent binary** (not only the source) was started against the same broker and server: it
  connected, started Endpoint protection and reported **YARA 4.5.4 available**.
* Agent unit tests on real files: each engine finds what it should and nothing else (including limits such as
  "2 of 3 strings", file extensions, a clean file, a file over the size limit), a broken rule does not lose the
  others, heuristics give a score with reasons and never quarantine, restore after quarantine, the same finding
  is not reported twice within 10 minutes, each ransomware signal alone, ordinary bulk work (renames to `.bak`,
  rewriting text and PDF files) is **not** flagged, the guard file, exclusions.
* Server tests: what an agent receives in Off / Audit / Protect, policy clashes (name, group), version history
  and put-back, rule validation, YARA import (dry run, valid ones switched off), exclusions (six open folders
  refused), blocklist, detections with filters and handling, Mitigate with an agent that answers and one that
  does not, rights (a read-only user gets 403), audit entries. The agent's and the server's copy of the pattern
  matcher are run against the same rules and samples and must agree.
* Full suites on PostgreSQL 16: console 1,374 passed, 0 failed; server 791 passed, 4 failed, 17 skipped; agent
  574 passed, 1 failed, 5 skipped. The failures are from the group that fails in this build environment in every
  release since 9.11 (agent-update batches, antivirus connector fan-out, blocking overview, threat policy count;
  one software-block process-kill test in the agent). None of them touches the new code.

**Not tested — please check before you rely on it:**

* **Nothing of this ran on Windows.** The scanning and ransomware code is the same on both systems, but
  on Windows untested: finding the process that holds files open, quarantine of a file a program has
  locked, the hidden guard file, and the YARA package in the agent build. Try Audit mode on one Windows PC
  first, then Protect on that PC with the EICAR test file.
* Real malware and real ransomware were not used. The tests use the EICAR test file, harmless marker
  files and a script that renames documents. How well the starter rules and the thresholds do against
  real families I cannot say.
* Load: one agent and a few hundred files. The cost of scanning on a busy file server was not measured;
  the scanner rests three times as long as each scan took (about a quarter of one CPU core at most), and
  *Largest file to check* limits the work.
* "Kill and isolate" was not run end to end, because isolating the build machine would have cut the test
  off; kill alone and isolation alone (9.19.0, private network namespace) were.
