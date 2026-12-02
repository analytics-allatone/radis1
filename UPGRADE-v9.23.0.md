# RADIS 9.23.0 — Phishing simulation, enterprise release 1 of 2: dashboard, reports & risk scoring, scheduling & programmes

A **server + console** release. The agent has no functional change (version only). One table is added
(`phish_programs`) and new columns are added to `phish_campaigns` and `phish_targets`; all of it is additive and
applied automatically at start. Gateways are unchanged. 9.23.0 contains 9.22.1.

This is the first of two releases that take Phishing simulation to an enterprise level. **9.24.0** follows with
training lessons and follow-up, approval before sending, audiences synced from Microsoft 365, and a
report-phishing mailbox.

Nothing in this release changes the guardrails: recipients must be in your verified domains (checked at import
and again at every start, by hand or by schedule), and no password a person types is ever read, sent or stored.

## 1. The new dashboard (Overview)

The Overview is now a management dashboard:

- **Organisation risk score** (0–100) with its level and a scale showing where it sits.
- **Click rate, "would submit a password", reported, repeat clickers** — the click and report rates show how
  they moved between the last two campaigns ("▼ 10 pts better").
- **Trend across campaigns** — clicked, would submit and reported, as three lines.
- **People by risk level** — how many are high, medium and low.
- **Departments, riskiest first** and **People to coach first**.
- **Recent campaigns** and **Coming up** (scheduled campaigns and the next run of each programme).
- Buttons for the **executive report (PDF)** and **Excel**.

Until the first campaign has been sent, the page says so instead of showing zeros.

## 2. Reports and risk scoring (new "Reports" tab)

Every person who was sent a simulation gets a **risk score**, and the page says exactly how it is calculated:

- each simulation sent gives points for what the person did: **100** password submitted on the practice page,
  **60** clicked, **10** only opened, **0** nothing;
- **reporting the e-mail takes 40 points off** (never below 0) — it is the behaviour the programme wants;
- the score is the **weighted average of the last six simulations**, the newest counting most
  (1.0, 0.8, 0.6, 0.5, 0.4, 0.3);
- **High ≥ 50, Medium ≥ 20, Low < 20**. A department's and the organisation's score is the average of their
  people.

Only e-mails that were really sent count. People are matched across campaigns by e-mail address.

The Reports tab has the people table (score, level, change since their previous simulation, a small bar chart
of their last six, counts, last result) with search and filters (department, risk level, repeat clickers), a
click on a person for their full history, and the departments table.

**Exports** — each download is written to the activity log, because the files name individual employees:

- **Executive report (PDF)**: summary in words, KPIs, trend, departments, the 25 people to coach first, how the
  score is calculated.
- **Excel workbook**: sheets Summary, People, Departments, Campaigns.
- **CSV** of the people list, with the filters currently set.
- Per campaign (Results page): **Excel** or **CSV** of the per-recipient results.

## 3. Scheduling (campaign step 4, "Sender & schedule")

- **When to start**: when you press Launch, or **at a set date and time** — then the button is *Schedule
  campaign* and RADIS starts it by itself. At that moment it makes the same checks a manual launch makes; if one
  fails, the campaign goes back to a draft and shows the reason on its row. A scheduled campaign can be taken
  off the schedule again.
- **Spread the e-mails** over 1 hour up to 5 days instead of all at once.
- **Sending hours** (for example 09:00–17:00) and **Monday to Friday only**, in a chosen time zone. Time outside
  the window does not count towards the spread: an e-mail that falls there waits for the next allowed hour.

The Results page shows how many e-mails still wait and when the next one goes out. A background scheduler
(every 30 seconds) sends what is due. It never retries an e-mail the mail provider refused — that stays a
person's decision ("Send again"), so a wrong password cannot turn into a stream of refused sign-ins.

## 4. Recurring programmes (new "Programmes" tab)

A programme creates and sends a campaign to the same audience **every week, month or quarter**, by itself, and
**rotates through the templates you choose** so people do not get the same e-mail twice in a row. It uses the
same spread and sending-hours settings. It can be paused, edited and deleted (past campaigns are kept). If a
run cannot send, the reason is shown on the programme.

## 5. Excel uploads now work on every server

The server image has no Excel library, so an **.xlsx audience upload was refused** ("upload a CSV instead").
RADIS now reads and writes .xlsx itself, without a library. The audience template sent earlier uploads as is.
An old `.xls` file still has to be saved as `.xlsx` or `.csv` first.

Also: the Campaigns list showed only the twelve newest campaigns; it now shows all of them.

## Upgrade steps

```bash
# on the RADIS server, back up first
sudo chown -R opc:opc /home/opc/sentinel-agent-main      # only if an earlier update stopped with "Permission denied"
cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.23.0.zip --yes
```

The new table and columns are created at start. No gateway restart. No agent update is needed.

## What was tested, honestly

- **Server, real PostgreSQL and the real app** (`src/tests/test_phish9230.py`, 5 tests):
  - the score arithmetic, the levels, and a three-person example worked through by hand (scores 100 / 15 / 0,
    organisation 38, department averages, trend per campaign);
  - the send plan: spread inside a 09:00–17:00 window, a Friday-afternoon start continuing on Monday, a Saturday
    start waiting for Monday, no spread = all at once;
  - a campaign scheduled for a time: not started before it, started at it, e-mails sent only at their planned
    times, nothing sent when the window is closed, completed after the last one; "Send again" does not jump the
    plan; a scheduled start that cannot happen falls back to a draft with the reason, once;
  - a monthly programme: creates, starts and sends its campaign, not twice, rotates the template, moves from
    31 January to 28 February, does nothing while paused;
  - exports: a real PDF, a workbook with four sheets, a filtered CSV, the per-campaign export; an .xlsx upload
    read without a library; spreadsheet-formula injection neutralised in CSV and Excel.
- The Excel writer's output was opened with a strict Excel library, and a workbook written by that library was
  read by RADIS's reader.
- **Console** (`frontend/src/Phish/Phish9230.test.js`, 7 tests) and the pages were looked at in a browser in
  light and dark, desktop and phone width; the PDF was rendered and read.

### Not tested / known limits

- **No real e-mail was sent**, as before; the mail provider is replaced in tests.
- **The scheduler was tested by calling its pass directly with chosen times**, not by letting a server run for
  days. If the server is stopped when an e-mail is due, it goes out at the next pass after the restart; a
  programme that missed several runs makes one catch-up run, not one per missed period.
- The exports were not opened in Microsoft Excel itself here (no Excel on the build machine), only in a library
  that follows the same file format.
- Time zones are offered as a short list plus your browser's own; daylight-saving changes follow the time-zone
  database on the server.
- The risk score is RADIS's own transparent formula, not an industry standard; compare it over time inside your
  organisation, not with another product's score.
