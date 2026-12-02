# RADIS 9.25.1 — Trial sign-up and forgot password fixed, new sign-in pages

A **server + console** release. The agent has no functional change (version only). No table is added or
changed. Gateways are unchanged. 9.25.1 contains 9.25.0.

Both problems were reproduced first on 9.25.0, in a real browser against a real server and database, then fixed
and walked through again the same way (see "How it was tested").

## 1. Trial sign-up: the fields could not be typed in

**Cause.** On a server where the operator had not yet saved an agreement text, RADIS treated sign-up as closed
and disabled all six fields. A new SaaS installation is in exactly that state, so the form was dead from day one.

**Fix.**

- **Sign-up is open on a new installation.** Until you save an agreement text of your own, customers read and
  accept the **standard RADIS trial terms** (version `standard-1`): free trial for the trial period, nothing
  charged without confirmation or a purchase order, the customer's data stays the customer's and is deleted
  when the account ends, acceptable use, confidentiality, no warranty during the trial, Indian law. Your
  company name and the trial length are filled in. The acceptance records the version and the SHA-256 of the
  exact text, as before.
- **These terms are a general template, not legal advice.** Read them in **Administration → Customer accounts
  → Sign-up settings**, and replace them with your own text (with a new version name) when you have one. The
  page says which of the two is in force.
- **The form never shows fields that cannot be typed in.** When you switch sign-up off, or every trial place is
  taken, the page shows a plain notice instead of a form.
- A missing detail is marked on its field; an address that is not an e-mail address is refused before sending.
- When the verification mail cannot be sent, the visitor is told their sign-up is saved; server settings are no
  longer shown to visitors.

## 2. Forgot password

**What was wrong.**

1. The page said "code sent" for every address — also for one with no account, and also when the server could
   not send mail at all. So a user waited for a code that was never coming.
2. In SaaS mode the users of a customer's RADIS could **never** get a code: a customer RADIS deliberately holds
   no mail account, and nothing sent the mail for it.
3. A trial account that had no RADIS yet (between "password chosen" and "RADIS created") could not reset at all.
4. A browser that still held an old sign-in could send the request to the wrong RADIS.

**How it works now.**

1. Enter the e-mail address. RADIS **first checks that the address has an account**:
   - no account → "No RADIS account uses this email address." Nothing is sent.
   - account switched off → says so.
   - trial account not verified yet → says to open the verification link.
2. If it has an account, a **6-digit code is e-mailed to that address** (Gmail or any other mailbox), valid 15
   minutes, once, 5 tries. If the mail cannot be sent the page says so and does not move on; the exact reason
   is in the audit log and in the server log (`docker logs sentinel-api | grep "password reset code"`).
3. Enter the code ("Send a new code" is available after 30 seconds), choose the new password, sign in.

The users of a customer RADIS get their code through the operator's server (the customer RADIS still holds no
mail password). A trial account in set-up resets its trial password and continues the set-up.

**Telling a visitor that an address has no account** is what was asked for and is easier for users. It also
lets someone test which addresses have accounts (limited to 10 requests per IP and 5 per address in 15
minutes). To go back to one answer for every address, set `RESET_HIDE_UNKNOWN_EMAIL=true` in `.env`.

### Required: a mail account on the server

Codes and verification links are sent with the server's **system mail account**. Set ONE of these in `.env`,
then `docker compose up -d`:

```
# a Gmail account with an app password (Google account → Security → 2-Step Verification → App passwords)
GMAIL_USER=you@gmail.com
GMAIL_APP_PASSWORD=xxxxxxxxxxxxxxxx

# or any SMTP server (new in 9.25.1)
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_USER=radis@example.com
SMTP_PASSWORD=...
SMTP_FROM=radis@example.com
SMTP_SECURITY=starttls        # or ssl (port 465), or none
```

Without one, "Forgot password" now answers: *"The verification code could not be sent: this RADIS has no mail
account set up."*

## 3. New sign-in, forgot-password and trial pages

One frame for every page before sign-in: on the left what RADIS is, or the five steps of the trial with the
current one marked; on the right the form. Larger fields, the "Forgot password?" link beside the password
(it carries the address you already typed), a clear button to start a trial, a three-step bar on the reset
page, a 6-digit code box, show/hide on passwords. Light and dark theme; one column on a phone.

The first-user sign-up page of an on-premises RADIS (`/app/register`) keeps its old look.

## API

- `POST /forgot-password` — now 404 (no account), 403 (switched off), 409 (trial not verified / being
  created), 503 (mail not sent); 200 `{sent, expires_minutes}` only when the mail went out.
- `POST /reset-password` — for a trial account in set-up answers `{reset, trial_setup: true}`.
- `GET /saas/info` — `signup_open` no longer depends on the agreement text; new `agreement_standard`.
- `GET /saas/admin/settings` — new `agreement_is_standard`; returns the text in force.
- `POST /saas/internal/reset-mail` — new, used by a customer RADIS on the same machine only (keyed).

New settings: `SMTP_*`, `RESET_HIDE_UNKNOWN_EMAIL`, `SAAS_CONTROL_URL` (default `http://127.0.0.1:8000`; only
needed when the server does not listen on port 8000 inside its container).

## Install

```bash
cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.25.1.zip --yes
```

No agent update, no gateway restart. The customers' RADIS processes restart with the server.

## How it was tested

**Live, in a real browser (Chromium) against the real server in SaaS mode, a fresh PostgreSQL database, real
customer brokers and a local mail server that received every mail:**

- 9.25.0 first: all six trial fields disabled, typing failed; forgot password said "sent" for an unknown address.
- 9.25.1: typed into all six fields with the keyboard → verification mail arrived → opened the link → chose a
  password → payment details → standard terms accepted → the customer's RADIS was created as a real process
  with its own database → signed in to it.
- Forgot password for: an unknown address (refused, no mail), an unverified trial account (refused with the
  reason), a trial account in set-up (old password then refused, new one works), a user of the customer RADIS
  (code arrived through the operator's server; wrong code refused; old password refused; new password signs
  in; the used code is dead), the operator's own user in a browser that was already signed in, and the 6th
  request for one address (429).
- The same server without any mail account: both pages say the mail could not be sent.
- Pages looked at in light and dark, at desktop and phone width (no sideways scroll; typing works on the phone).

**Not tested:** sending through Gmail itself or any real mail provider — the build machine cannot reach one,
so delivery to a real Gmail inbox (and whether it lands in spam) is unproven. Not run on your server.

Automated: see the release message for the counts of this build.
