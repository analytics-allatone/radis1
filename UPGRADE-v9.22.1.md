# RADIS 9.22.1 — Phishing simulation: a refused e-mail now says why

A **server + console** release. The agent has no functional change (version only). No tables are added or
changed. Gateways are unchanged. 9.22.1 contains 9.22.0.

## What was reported

"Not a single mail delivered in Phishing simulation."

## What was wrong in RADIS

When the mail provider refused an e-mail, RADIS stored the provider's reason and then **hid it**:

- the launch only said "0 sent, N failed" — never why;
- the campaign was marked **Completed** although nothing had gone out;
- the refused recipients were **never retried** ("Send pending" skipped them);
- the results page had no place that showed the reason.

So a wrong password on the sending account, a blocked port or a Microsoft 365 permission looked the same as
"sent and ignored". 9.22.1 does not change how e-mail is sent; it makes every refusal visible and retryable,
and adds a way to test before a campaign.

**This release cannot tell which cause applies on your server — after the update the product will.** Open the
campaign: the reason is at the top of its results.

## What 9.22.1 does

1. **The reason is shown.** The launch message and the campaign's results say how many e-mails could not be
   sent and the mail provider's own answer, grouped ("… (11 recipients)"). Each refused recipient is listed as
   **Not sent** with the reason.
2. **Known causes come with what to do**, for example:
   - Gmail `535 Username and Password not accepted` → the account needs an **App Password** (Google account →
     Security → 2-Step Verification → App passwords), not the normal password;
   - a time-out / "connection refused" → the RADIS server cannot reach `smtp.gmail.com` port 587 or
     `graph.microsoft.com` port 443 — outgoing traffic must be allowed;
   - Microsoft 365 `ErrorAccessDenied` → the app needs the **Mail.Send application permission** with admin
     consent (this text already existed for alerts and is now shown here too);
   - a sending limit reached.
3. **"Send again to N not sent".** A campaign stays **Running** while anyone is unsent; the button retries
   exactly those. People already sent are never sent twice. It also works for a campaign that 9.21 / 9.22.0
   closed as Completed although nothing went out — no need to build the campaign again.
4. **"Send a test e-mail first"** (campaign step 4, Sender). Sends the chosen template once, from the chosen
   account, to one address **inside your verified domains** (subject prefixed `[TEST]`). If it is refused, the
   reason appears on the page. If it arrives, its link opens a page saying "The link works" — which proves the
   public base URL is reachable from that person's computer. Nothing is recorded and no campaign is created.
5. **"Sent, but nobody opened it"** — when e-mails were sent and nothing has been opened, the results explain
   that "sent" means *the provider accepted it*, not that it reached the inbox: a simulated phishing e-mail
   looks like phishing, so mail security often moves it to Junk or quarantine. The funnel's first step is now
   labelled **Sent** (it used to say "Delivered", which RADIS cannot know).
6. If the sending account's credentials cannot be read at all, the launch now fails with that reason instead of
   reporting an empty success.

Also in this release — **the updater checks file ownership first.** `update.sh` stopped half-way with a
thousand "Permission denied" lines when files of the install belonged to `root`. It now checks every path the
package will write **before changing anything** and prints the one command to run
(`sudo chown -R <user>:<group> '<folder>'`). This check is part of the installed `update.sh`, so it takes effect
from the update *after* this one.

## After the update: find your reason

1. Phishing simulation → Campaigns → open the campaign that delivered nothing.
2. Read the red box at the top: it is the mail provider's answer. Fix what it says (usually under **Alerts**,
   on the sending account).
3. Press **Send again to N not sent**.

If there is no red box and the funnel shows e-mails as **Sent**, RADIS handed them over successfully and they
were filtered afterwards: look in Junk / Spam and in the mail-security quarantine. To let simulations through in
Microsoft 365: Defender portal → Email & collaboration → Policies & rules → Threat policies → Advanced delivery
→ Phishing simulation. Sending from a Microsoft 365 mailbox of your own organisation is filtered less than
sending from a Gmail address.

## Upgrade steps

```bash
# on the RADIS server, back up first
sudo chown -R opc:opc /home/opc/sentinel-agent-main      # only if an earlier update stopped with "Permission denied"
cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.22.1.zip --yes
```

Nothing to migrate. No gateway restart. No agent update is needed for this release.

## What was tested, honestly

- **Server, real PostgreSQL and the real app** (`src/tests/test_phish9221.py`): with a mail provider that
  refuses every send, the launch reports 0 sent / 2 not sent with the reason and the campaign stays Running;
  the results list both people as Not sent with the reason; after the cause is fixed for one, then both, "Send
  again" sends only the unsent and nobody receives it twice; the campaign completes only when everyone was
  sent; a campaign closed by an older version can be sent again; unreadable credentials fail the launch with
  the reason. The test e-mail is refused for an address outside the verified domains, shows the provider's
  reason when refused, and its link opens without a login and records nothing.
- **Console** (`frontend/src/Phish/Phish9221.test.js`, 3 tests).
- The ownership pre-check of `update.sh` was run as a non-root user against files owned by root, including a
  hidden file.

### Not tested / known limits

- **No real e-mail was sent.** The provider is replaced in the tests, as before; the Gmail and Microsoft 365
  send code itself is unchanged and was not exercised against the real services here. The test e-mail button is
  the way to exercise it on your server.
- RADIS cannot see what happens after the provider accepts a message (junk, quarantine, a bounce that arrives
  later in the sender's mailbox). Check the sending mailbox for bounce messages.
- The hints cover the common refusals; any other refusal is shown as the provider's own text.
- `update.sh` itself was not run end to end here (it needs Docker); only its new check was.
