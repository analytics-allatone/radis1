# RADIS 9.24.0 — Phishing simulation, enterprise release 2 of 2: training & follow-up, approval, Microsoft 365 directory, report mailbox

A **server + console** release. The agent has no functional change (version only). Three tables are added
(`phish_lessons`, `phish_training`, `phish_manager_notices`) and new columns are added to `phish_audiences`,
`phish_campaigns` and `phish_settings`; all of it is additive and applied automatically at start. Gateways are
unchanged. 9.24.0 contains 9.23.0.

The guardrails are unchanged and apply to everything new: every e-mail this release can send — a lesson
reminder, a notice to a manager — goes only to an address inside your verified domains; the lesson page takes
option numbers and nothing else; no password a person types is ever read, sent or stored.

## 1. Training and follow-up (new "Training" tab)

- **A lesson for every clicker.** A person who clicks a simulation is given a short lesson with a few questions,
  on what they fell for (fake sign-in page, suspicious link, attachment, or general). The page they see after
  the click now has a **"Take the 3-minute lesson"** button. The lesson is passed with 60 % of the questions
  right (2 of 3, 3 of 4); a person can try again. The right answers are not in the page — the quiz is graded
  on the server.
- **Four built-in lessons**, and **your own**: write a lesson (title, topic, text, 1–12 questions) and it is used
  instead of the built-in one for that topic. Built-in lessons are read-only.
- **The Training tab** shows lessons assigned, completion rate, open and overdue; every assignment with its
  status, score, number of tries and reminders; filters; **Remind** for one person; **Assign a lesson** by hand
  to one address (inside your verified domains only).
- **Automatic reminders** by e-mail to people who have not finished: every *n* days, at most *m* times (Settings).
  If a reminder is refused by the mail provider, the reason is shown on the row and it is not retried in a loop.
- **Manager notice (off by default).** When a person has clicked in two or more simulations, their manager gets
  one short e-mail asking for a supportive conversation — at most once in 30 days per person, and only when the
  manager is a named address inside your verified domains (the Manager column of the audience). Check with HR /
  your works council before switching it on.

Reminders and manager notices are sent from the sending account of the campaign the person clicked in.

## 2. Approval before sending (Settings → "Approval before sending", off by default)

When switched on, **a second person must approve every campaign**:

- the author presses **Save & request approval** on the last step (with an optional note);
- another person with write access presses **Approve** or **Reject** (a reason is required to reject);
- **nobody can approve their own request** — the server refuses it, whatever the console shows;
- nothing starts without approval: not by hand, not by schedule, not by a recurring programme. A programme
  prepares its campaign and waits; **approving it sends it**. A scheduled campaign whose approval is missing at
  its start time goes back to a draft with the reason on its row;
- an approval covers **who is sent what**: changing the audience, template, landing page or sending account
  clears it. The name and the timing can still be changed.

Every request, approval, rejection and refused self-approval is written to the activity log, as is switching
the setting on or off. Approval needs two accounts with write access to Phishing simulation.

## 3. Audiences that follow Microsoft 365 (Audiences → New audience → "Microsoft 365 directory")

An audience can now be kept in step with your directory instead of an uploaded file. Choose the Entra ID
connector (Identity → Entra ID), optionally one department, and RADIS brings the people in — with name,
department and **manager**. It syncs again **every day** (and on "Sync now"): people who joined are added,
people who left are removed, so a campaign never goes to somebody who has left.

Always left out, and counted in the result: disabled accounts, guests, accounts without a mailbox, and every
address outside your verified domains. If Microsoft refuses, the reason is shown and the audience is left as it
was. People cannot be uploaded by hand into a directory audience.

**Needs:** the connector's app registration must have the application permission **User.Read.All** with admin
consent.

## 4. Report-phishing mailbox (Settings → "Report-phishing mailbox")

Staff forward suspicious e-mail to one address (for example `phishing@yourcompany.com`). RADIS reads that
mailbox every five minutes and marks a forwarded simulation as **reported** for the person it was sent to —
which lowers their risk score. Links rewritten by Microsoft Safe Links are recognised. Forwarded messages that
are **not** a simulation are counted and pointed out: they may be real phishing. A forward from outside your
verified domains never counts as a report.

**Needs:** a Microsoft 365 channel account (Alerts → Channel accounts) whose app registration has the
application permission **Mail.Read** with admin consent. Gmail mailboxes are not supported for this.
"Check now" reads it at once and shows the result or Microsoft's reason.

## Also

- Deleting an audience now asks first, in the page.
- On a phone, the buttons of a list row go under its text instead of squeezing it.

## Upgrade steps

```bash
# on the RADIS server, back up first
sudo chown -R opc:opc /home/opc/sentinel-agent-main      # only if an earlier update stopped with "Permission denied"
cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.24.0.zip --yes
```

The new tables and columns are created at start. No gateway restart. No agent update is needed. After the
update nothing changes by itself except that clickers get a lesson (Settings → Training to switch that off);
approval, manager notices, directory audiences and the report mailbox are all off until you set them up.

## What was tested, honestly

- **Server, real PostgreSQL and the real app** (`src/tests/test_phish9240.py`, 5 tests):
  - the built-in lessons, the pass mark, and that the lesson page carries neither the right answers nor a
    password field;
  - training end to end: click → one lesson (not two for two clicks), a submit upgrades the reason and the typed
    password is nowhere in the database, wrong answers fail, right answers complete; manual assignment refused
    for an outside address and for a duplicate; reminders by hand and by the scheduler pass (interval, limit,
    "overdue" wording, none for a finished lesson); training switched off assigns nothing;
  - manager notice: only for the second click, only to an internal manager, sent once;
  - approval: launch and schedule refused without it, self-approval refused (403), reject needs a reason, a
    changed audience clears it while a changed name does not, the scheduler refuses a scheduled campaign whose
    approval is gone, a programme's campaign waits and is sent on approval;
  - directory sync against a **fake Microsoft Graph**: who is taken and who is left out, a refused call leaves
    the audience untouched, the daily pass, no manual upload;
  - report mailbox against a **fake inbox**: Safe Links, a non-simulation counted, a forward from outside not
    counted, no double count, a refused read shown.
- **Console** (`frontend/src/Phish/Phish9240.test.js`, 8 tests); the new pages and dialogs were looked at in a
  browser in light and dark, desktop and phone width; the lesson page and its quiz were run in a real browser
  against a stubbed server.

### Not tested / known limits

- **No real Microsoft 365 tenant was used.** Directory sync and the report mailbox were tested against fakes
  that answer in Graph's documented shape. The first sync and the first "Check now" on your tenant are the
  real test; if either fails, the page shows Microsoft's reason — send it to us.
- **No real e-mail was sent** (reminders, manager notices); the mail provider is replaced in tests.
- The five-minute housekeeping pass (reminders, notices, daily sync, mailbox) was tested by calling its parts
  with chosen times, not by letting a server run for days.
- The report mailbox reads the **Inbox** of the mailbox, up to 50 new messages per pass, and recognises a
  simulation by its tracked link or hidden marker in the forwarded body. A report sent **as an attachment**
  (.eml/.msg) is not opened, so it is counted as "not a simulation". A report button inside Outlook is not
  part of this release.
- Directory audiences are Microsoft 365 only (no Google Workspace, no on-premises AD), filtered by one
  department; groups are not supported yet.
- Lessons are text and a quiz — no video, no SCORM, no certificate. Lesson text is written in HTML.
- Approval is one step (one approver); there is no approver list — anyone with write access other than the
  requester can approve.
