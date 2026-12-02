# RADIS 9.21.0 — Phishing simulation (security awareness)

9.21.0 needs the **new server and the new console**. The **agent has no functional changes** — its version
is bumped to 9.21.0 only to keep the suite in step; existing 9.20.0 agents keep running and need no update,
and this release touches nothing on any endpoint. Eight tables are added
(`phish_audiences`, `phish_recipients`, `phish_templates`, `phish_landing_pages`, `phish_campaigns`,
`phish_targets`, `phish_events`, `phish_settings`); nothing existing is changed. Gateways are unchanged.
9.21.0 contains 9.20.0.

**Nothing is sent by the upgrade.** No campaign exists until you create one, and nothing leaves the server
until you fill in the Settings (verified domains + public URL) and press **Review & launch** on a campaign,
which asks for confirmation first.

New menu entry: **Monitoring → Phishing simulation**, one page with six tabs (Overview, Campaigns,
Audiences, Templates, Landing pages, Settings).

## What you asked for, and where it is

| # | Your request | 9.21.0 |
|---|---|---|
| 1 | Phishing simulation on all email, based on an **Excel upload** | **New.** Audiences → upload an Excel/CSV of your staff. External addresses are refused on import. |
| 2 | …or **domain based** (everyone at a domain) | **New.** An audience can be a verified internal domain. |
| 3 | A landing page / the methods used to "hack" a login | **New.** A credential **landing page** that looks like a sign-in but never reads, transmits or stores the password — it only records that a submission happened. |

Three further items you raised are **not in this release** and are noted at the end: the **Progist
ProDMARC** integration and outbound-email spam/DMARC tracking, the **Proface Web Solutions** integration,
and **URL / website blocking policies** (allow/deny lists, bulk allow). Those are separate features; this
release is the phishing simulation on its own.

## The one thing that matters most: no credential is ever captured

This is what separates a training exercise from a real attack, so it is built in, not a setting:

- The simulated sign-in page's password box is a **prop**. The page's script never reads the field, and on
  submit it posts an **empty body** (`{}`). The recipient then sees the "this was a phishing test" lesson.
- The server's submit endpoint **never reads the request body**. It records one thing: that a submission
  happened (a `phish_events` row of kind `submitted`).
- There is **no column anywhere** in the eight tables that could hold a typed credential. A test
  (`src/tests/test_phish9210.py`) posts a real password to the endpoint and asserts it appears nowhere in
  the database.

"Submitted" on the results page therefore means *this person would have handed a password to a real
attacker* — never the password itself.

## 1. Settings first (required before anything sends)

Open **Phishing simulation → Settings** and set two things:

- **Verified sending domains** — the only domains a recipient may belong to (e.g. `acme-corp.com`). A domain
  not listed here can never be imported into an audience or sent to. This is what makes external recipients
  impossible: they are refused at import, and again at launch.
- **Public base URL** — where recipients reach the open-pixel, click and report endpoints. It must be the
  server's public address **including the API path**, e.g. `https://radis.yourco.com/api/v1`. Tracked links
  will not resolve without it.

You also need at least one **verified e-mail channel account** (Gmail or Microsoft 365) under **Alerts →
channel accounts** — the simulation sends from the accounts you already use for alerts.

## 2. Audiences — your own people only

Build a reusable list from an **Excel/CSV upload** (columns: email, first name, last name, department,
manager — matched loosely) or a **verified internal domain**. Any address outside your verified domains is
rejected on import and returned to you; it is never stored. An audience can never contain an outsider.

## 3. Templates and landing pages

- **Templates** — the lure e-mail. Four built-ins ship (package delivery, shared document, benefits
  enrolment, password expiry); you can author your own with merge fields (`{{first_name}}`, `{{department}}`)
  and one `{{link}}` for the tracked link. Built-ins are read-only (duplicate to change). Every simulated
  e-mail carries a hidden `X-RADIS-Phishing-Simulation` header so your own inbox security can tell a drill
  from a real attack.
- **Landing pages** — two kinds: **Instant** (straight to the lesson) and **Login then reveal** (a generic
  placeholder sign-in that measures who would submit, then the lesson). RADIS will not build a page that
  clones a real third party's live sign-in; pages use a generic placeholder identity.

## 4. Campaigns

A five-step wizard: Audience → Template → Landing page → Sender & schedule → Review. Nothing is sent until
the explicit **Review & launch**, which asks for confirmation and, on launch, re-verifies every address is
inside your verified domains — refusing the whole run if any external address is present. Drafts are saved
as you go. Running campaigns can be cancelled; results are kept.

## 5. Results

Per campaign: the **Delivered → Opened → Clicked → Submitted → Reported** funnel with rates, and a
per-recipient table with each person's outcome and repeat-clicker flag. The Overview tab aggregates the
organisation click rate, report rate, repeat clickers and the riskiest departments.

## Access (RBAC)

A new module, **`awareness`** ("Phishing simulation"), gates the whole page. It is **not** granted to
existing roles automatically — because launching a phishing campaign is sensitive, a role must be given
`awareness` explicitly in **Users & access → Roles**. Read-only roles see results; only a role with
**write** on `awareness` can create or launch a campaign. Super admins have it already.

## Upgrade steps

This is a server + console release. On the RADIS server:

```bash
# back up first, then from the folder holding the server
bash update.sh ~/Downloads/radis-v9.21.0.zip --yes       # full package
# or, for an in-place server+console update:
#   unzip radis-server-update-v9.21.0.zip and restart the API + rebuild/serve the console
```

The eight new tables are created automatically on first start (additive; nothing existing changes). No
gateway restart is required. **No agent update is required** — the agent has no functional changes in
9.21.0, so existing 9.20.0 agents keep working as-is.

After restart: set the two Settings values, grant the `awareness` role, upload an audience, and run one
small Audit-style campaign against a test group before any wide send.

## What was tested, honestly

Verified against real PostgreSQL and the real FastAPI app (`src/tests/test_phish9210.py`, 5 tests) and in
the console (`frontend/src/Phish/Phish9210.test.js`, 7 tests):

- External recipients are refused at import **and** re-refused at launch (the whole run is stopped).
- The served login page posts an empty body and never reads the password field.
- The submit endpoint ignores the request body entirely (a real password posted to it is **nowhere** in the
  database; even a malformed body is accepted without being parsed).
- The open pixel, click → landing, submit and report endpoints work without authentication; the admin
  endpoints require it.
- The results funnel adds up (sent / opened / clicked / submitted / reported).
- The console: the launch confirm is **in the page** (never a browser dialog) and nothing is sent until it
  is confirmed; built-in templates are read-only; a template without `{{link}}` is refused in the page.

Full suites after the change: console **1,381 passed**; server phishing + RBAC suites green; nav/route
coverage green.

## What was NOT tested / known limits

- **No real e-mail was sent.** The send path is exercised with the real server and real rendering, but the
  SMTP/Graph send itself is mocked in tests. Before a real campaign, send one to yourself and confirm the
  tracked link, open pixel and landing page resolve through your public URL.
- **Open tracking is best-effort.** Many mail clients block remote images, so "Opened" undercounts — this is
  true of every phishing-simulation tool, not a RADIS limitation.
- **Deliverability depends on your own SPF/DKIM/DMARC** for the sending account. A simulated e-mail that
  lands in spam is a configuration issue on the sending domain, not a product bug.
- **The "report" endpoint** records a report when a recipient opens a report link; wiring a one-click
  "Report phishing" button in Outlook/Gmail to that link is an org-side step. Analysts can also mark a
  recipient as reported from the results table.
- **No scheduler daemon** sends campaigns at a future time yet: launch sends immediately. A scheduled
  `start_at` is stored but a campaign is sent when you launch it. Timed/staged sending is a later item.

## Not in this release (your other requests, noted for planning)

- **Progist ProDMARC integration + outbound e-mail spam/DMARC tracking** — pulling DMARC reports and
  monitoring your outbound mail reputation. Separate feature; needs the ProDMARC API details.
- **Proface Web Solutions integration** — needs confirmation of exactly what is integrated (API/data).
- **URL / website blocking policies** — policy-based allow/deny of websites and URLs, "site must not open",
  and bulk-allow of a site/IP. This is endpoint web filtering (an agent capability) and is its own release.
