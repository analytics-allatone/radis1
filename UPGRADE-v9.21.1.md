# RADIS 9.21.1 — Trial sign-up fixes + self-service password reset

A small **server + console** release. The **agent has no functional changes** (its version is bumped to
9.21.1 only to keep the suite in step); existing agents keep running and need no update. One additive table
is added (`password_resets`); nothing existing is changed. Gateways are unchanged. 9.21.1 contains 9.21.0.

Two things were reported and fixed.

## 1. The 30-day trial sign-up page

**The "Login" button in the top-right was invisible.** Its label was being painted in the dark text colour
*on top of* the dark button background (dark-on-dark in the light theme, light-on-light in the dark theme),
so the button looked like a solid blank box. This was a CSS specificity bug: the generic header-link colour
rule (`.header .nav-menu a`) out-ranked the shared button styling and overrode the label colour. The button's
own colours are now scoped so they win in both themes — white "Login" on navy in light mode, dark on light in
dark mode.

**The form could look "dead" (nothing typeable) when sign-up is closed.** The six inputs and the
*Create my trial account* button are deliberately **disabled whenever sign-up is not open** — that happens
when the operator has **not yet entered the trial agreement text**, or when **every trial place is already
taken** (`places_left` reached 0). Previously a disabled field looked the same as an open one, so a closed
form read as broken. Disabled fields are now clearly greyed with a "not-allowed" cursor, and the existing
"Sign-up is closed / all places are taken — contact …" banner still explains why.

> If your trial inputs will not accept typing, the sign-up is closed, not broken. In the operator's
> **SaaS settings**, enter the **agreement text** (this is what turns sign-up on) and confirm the
> **maximum number of accounts** leaves places free. `GET /api/v1/saas/info` shows the live
> `signup_open` / `places_left` the page reads.

(No behaviour of the sign-up flow itself changed — when sign-up is open the form works as before.)

## 2. "Forgot password?" now works

The **Forgot password** link on the sign-in page opened a three-step page (email → code → new password) that
called back-end endpoints **which did not exist** — every attempt failed with "Failed to send verification
code". The back end for it has now been built.

How it works:

1. **Request a code** — enter your email. If that address has an account, a **6-digit code** is emailed to it
   (valid 15 minutes, single-use). The page always says the same thing whether or not the address is
   registered, so it never reveals which emails exist.
2. **Enter the code** — a wrong code is refused and counts against a small attempt limit (5); after that the
   code is dead and you request a new one.
3. **Choose a new password** — it must meet the normal password policy (the server returns the exact rule if
   it does not); the code is then burned and you sign in with the new password.

Security properties built in:

- Only the **hash** of the code is stored (like a password) — a database leak never yields a usable code.
- Codes **expire** (15 min), are **single-use**, and are **attempt-limited** (5 wrong tries).
- Every step is **rate-limited** — 10 requests per IP and 5 per address per 15 minutes — and **audited**
  (`auth.password.reset_requested`, `auth.password.reset`).
- The flow **never discloses** whether an email address has an account.

### Required: a mail account on the server

The reset code is sent with the server's **system mail account** — the same one used elsewhere — configured
in `.env` as either `GMAIL_USER` + `GMAIL_APP_PASSWORD` or the Outlook/M365 settings. **Without a mail
account configured, no code can be delivered** (the request still succeeds silently so it cannot be used to
probe for accounts; the failure is written to the audit log for the administrator). Set this up before
relying on self-service reset.

New endpoints (public, no token), under `/api/v1`:

- `POST /forgot-password` `{email}` → always `200` with a generic message.
- `POST /verify-code` `{email, code}` → `200` if the code is valid; `400` otherwise.
- `POST /reset-password` `{email, code, newPassword}` → `200` on success; `400` for a bad/expired/used code;
  `422` if the new password fails the policy.

## Upgrade steps

Server + console release. On the RADIS server:

```bash
# back up first, then from the folder holding the server
bash update.sh ~/Downloads/radis-v9.21.1.zip --yes       # full package
# or, for an in-place server+console update:
#   unzip radis-server-update-v9.21.1.zip and restart the API + rebuild/serve the console
```

The one new table (`password_resets`) is created automatically on first start (additive; nothing existing
changes). No gateway restart is required. **No agent update is required.**

## What was tested, honestly

- **Password reset, end to end against real PostgreSQL and the real app** (`src/tests/test_forgot9211.py`):
  a code is emailed and is **not** returned by the API; only its hash is stored; a wrong code is refused and
  counts against the attempt limit; the right code verifies without consuming it; a weak new password is
  refused (422); a valid reset changes the password and burns the code (reuse → 400); after 5 wrong tries even
  the correct code is dead; the three endpoints need no authentication; the "forgot" step answers identically
  for a known and an unknown address.
- **The Login button** was checked rendered in a browser in both light and dark themes: the label is now
  readable (white-on-navy / dark-on-light) where before it was invisible.
- The trial sign-up form was confirmed fully typeable when sign-up is open, and clearly disabled (greyed, with
  the "closed" banner) when it is not.

### Not tested / notes

- **No real email was sent** in the test — the send is mocked, as elsewhere. Before relying on reset in
  production, trigger one for your own account and confirm the code arrives through your configured mail
  account. Delivery depends on that account's SPF/DKIM being in order.
- Pre-existing, unrelated: `tests/test_rbac_api.py::test_rbac_two_orgs_scopes_and_writes` was already failing
  in this environment before these changes (a multi-org agent/alert scoping assertion); it is untouched here.

## Still not in this release (your other requests, noted for planning)

Unchanged from 9.21.0: the **Progist ProDMARC** integration and outbound-email spam/DMARC tracking, the
**Proface Web Solutions** integration (needs confirmation of what it integrates), and **URL / website blocking
policies** (allow/deny lists, "site must not open", bulk-allow — endpoint web filtering, its own release).
