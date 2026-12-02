# RADIS 9.25.2 — Trial verification mail: the Gmail sender saved in the console is used, and you can test it

A **server + console** release. The agent has no functional change (version only). No table is added or
changed. Gateways are unchanged. 9.25.2 contains 9.25.1.

## What was wrong

The trial's verification link (and the password-reset code) was sent **only** with a mail account written in
`.env`. Two things followed:

1. **A Gmail sender added in the console (Alerts → Channels → Add Sender) was never used for these mails.** It
   sent alerts and reports, but not verification links. Nothing on any page said so.
2. **An account in `.env` that did not work stopped everything**, and the only trace was one line in the
   server log. The usual reasons: `.env` was changed but the container was only restarted (Docker reads `.env`
   again only on `docker compose up -d`), the normal Gmail password was used instead of an app password, or
   the value had quotes around it.

So a customer filled in the form and then waited for a mail that could not come.

## What changed

- **The console's senders send these mails too.** Order: `SMTP_*` in `.env`, `GMAIL_*` in `.env`, `OUTLOOK_*`
  in `.env`, then every active, verified Gmail and Outlook 365 sender saved in the console, oldest first.
  **Every account is tried; the first one that works sends the mail.** A broken `.env` account no longer
  blocks a working console sender. A sender added in the console is used at once, no restart.
- **Administration → Customer accounts → "Mail for sign-up"** (new card) lists these accounts in order: label,
  the address it sends as, the mail server. **Send test mail** sends one test mail with *each* account and
  shows per account **sent** or **not sent** with the reason in words plus the mail server's own answer, e.g.
  - *The mail server refused the sign-in. For Gmail use a 16-character app password … [535 …]*
  - *This server could not reach the mail server: outgoing mail ports (587 and 465) are blocked …*
  - *The mail server's name could not be resolved: DNS does not work inside the RADIS container.*
  Half-filled settings are named too (`GMAIL_USER` set but `GMAIL_APP_PASSWORD` empty **in the running
  server**; an app password that is not 16 characters). Passwords are never shown. Each test is written to the
  audit log.
- **The same test from the command line**, with the settings the container really has:
  ```bash
  docker exec sentinel python mailtest.py you@gmail.com
  ```
- **Tolerant of how the values are typed.** Quotes around a value in `.env` and the blanks Google shows inside
  an app password (`abcd efgh ijkl mnop`) are removed, for `.env` and for console senders.
- **Port 465 as a second try for Gmail.** When `smtp.gmail.com:587` cannot be reached, port 465 is tried. A
  refused sign-in is not retried.
- **"Send the link again"** on the customer's "Check your email" screen (after 30 seconds), with an honest
  answer when it still cannot be sent.
- Mails carry a `Date` and a `Message-ID` header (fewer land in spam).
- Forgot password uses the same accounts, including for the users of a customer's RADIS.

## What you do

1. Install (below).
2. Open **Administration → Customer accounts → Mail for sign-up** and press **Send test mail** with your own
   address. One row must say **sent**.
3. If no row says sent, the row says why. For a Gmail account the fix is almost always: Google Account →
   Security → 2-Step Verification on → **App passwords** → create one → use those 16 letters as the password
   (in Alerts → Channels → Add Sender → Gmail, or as `GMAIL_APP_PASSWORD` in `.env` followed by
   `docker compose up -d`).

Customers who signed up while no mail went out are still in the list as "email not verified": open the
account and press **New verification link** (it is mailed now, and shown to you once).

## API

- `GET /api/v1/saas/admin/mail` — the accounts in the order they are tried, notes, `ready`. Super admin.
- `POST /api/v1/saas/admin/mail/test` `{to}` — one test mail per account, each with `ok` / `error`. 400, 409
  (no account), 429 (10 tests in 10 minutes). Super admin.
- `GET /api/v1/saas/admin/accounts` — `mail_ready` is now true when a console sender exists.

## Install

```bash
cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.25.2.zip --yes
```

No agent update and no gateway restart.

## How it was tested

**Live, in a real browser (Chromium) against the real server, a fresh PostgreSQL database and a mail server on
the build machine:**

- Trial sign-up → the verification mail arrived → "Send the link again" was locked for 30 seconds, then sent a
  second mail → the link from the second mail verified the address.
- The operator's "Mail for sign-up" card listed the `.env` account and a Gmail sender saved in the console;
  "Send test mail" delivered the test mail with the first and reported the second as not sent with its reason.
  Light, dark and phone width; no sideways scrolling.
- `mailtest.py` on the command line: notes for half-filled settings, one line per account.

**Automated:**

- Console: 1,419 of 1,419 tests pass (161 files). Console build compiles. (One layout line of the mail card was
  changed after the full run; the build and the sign-up / mail test files were run again and pass.)
- Server: 830 pass, 26 fail, 20 skipped. The 26 are the same tests that failed in 9.25.1 and 9.25.0 (compared
  name by name); none is in this area. New: `tests/test_mail9252.py` (8 tests), among them, with the database:
  no account → the page is told the mail was not sent; a broken Gmail sender plus a working one in the console
  → the working one sends the trial link; the test endpoint reports each; forgot password uses the same
  accounts; no password in any answer or audit entry.
- Agent build: OK (version only).

**Not tested:**

- **Sending through Google's real mail servers.** The build machine cannot reach `smtp.gmail.com`, and I do not
  have your account. The sign-in to Gmail, the app password and delivery to an inbox are therefore proven only
  by your own "Send test mail" on your server - that is what the button is for.
- Not run on your server (80.225.239.163).
- The port-465 second try is covered by a unit test with a simulated blocked port, not against a real network.
