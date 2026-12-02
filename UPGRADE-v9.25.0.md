# RADIS 9.25.0 — Mail security: SPF, DKIM and DMARC, DMARC reports and the sending report

A **server + console** release. The agent has no functional change (version only). Five tables are added
(`email_auth_domains`, `dmarc_reports`, `dmarc_rows`, `email_auth_settings`, `email_auth_tests`); they are
created automatically at start. Nothing existing is changed. Gateways are unchanged. 9.25.0 contains 9.24.0.

Where: **Email security → SPF · DKIM · DMARC** (new tab).

RADIS only **reads**: public DNS, report files, and mailboxes through your mail connectors. It never changes
your DNS and never sends an e-mail in this feature.

## 1. Your domains, checked

Add the domain you send e-mail from (the part after @). RADIS reads its public DNS at once and again every day:

- **SPF** — is there one record, how does it end (`-all`, `~all`, `?all`, `+all`), and how many DNS lookups it
  needs through all its includes (the limit is 10; over it SPF fails for all your mail). The include tree is
  shown.
- **DKIM** — DNS cannot list selectors, so RADIS tries the names you give, about thirty usual ones, and every
  selector that receivers named in your DMARC reports. For each key found: type, size, test mode, revoked.
- **DMARC** — the policy (none / quarantine / reject), percentage, subdomain policy, where reports go, and
  whether an outside report address is authorised to receive them.

Each domain gets a **grade A–F** (score 0–100: SPF 30, DKIM 25, DMARC 45), a plain statement — **"Protected
against spoofing"** or **"Can be spoofed"** — and its place on the ladder **None → Monitoring → Quarantine →
Reject**.

**Next steps** tell you what to do, in order, with the exact DNS record (host, type, value) and a Copy button.
RADIS does not tell you to enforce while your own mail is failing: the move to quarantine or reject is offered
only when at least 100 reported messages in 30 days pass at 98% or more.

A domain that does not exist in DNS is refused with that reason, not shown as "no SPF record".

## 2. DMARC reports: who sends as you

Receivers (Google, Microsoft, Yahoo and others) e-mail one report a day to the `rua` address of your DMARC
record. Two ways to get them into RADIS:

- **Upload DMARC reports** — choose the attachments (`.xml`, `.xml.gz`, `.zip`; up to 200 files of 25 MB).
- **Reports mailbox** — RADIS reads that mailbox's inbox every hour through a **Microsoft 365 mail connector**
  and stores the attached reports. Read-only: nothing is moved or deleted. Admin only. The connector's app must
  be allowed to read that mailbox.

A report is stored only for a domain you monitor (or a subdomain of it); the same report is never stored twice.

**Who sends as you** shows, for 7 / 30 / 90 days: messages, DMARC pass rate, SPF and DKIM alignment, a
per-day chart, and every sending address with its host name and what it is:

| Label | Meaning |
|---|---|
| Authorised | everything from it passes DMARC |
| Partly passing | some passes, some fails |
| Yours, needs fixing | it authenticates as your domain but does not pass DMARC |
| Forwarded | the receiver said it was a forwarder or mailing list |
| Unknown sender | nothing ties it to you — possibly someone forging your domain |

## 3. Sending report: delivered, spam or refused

- **By receiving provider** — for mail showing your domain in the From line: how much each provider delivered,
  sent to spam (quarantine) or refused. This comes from the DMARC reports.
- **Your own mail server** — when a mail-server connector (Postfix / Exchange logs) feeds RADIS: sent, accepted
  by the other side, bounced, still waiting, and the last 25 failures with what the other server said.
- **Placement test: inbox or junk?** — RADIS gives you a code. You send one ordinary e-mail from your domain
  with the code in the subject to a mailbox that a Microsoft 365 or Google Workspace connector can read. RADIS
  then says **inbox or junk**, and what that provider decided about SPF, DKIM and DMARC.

**What no tool can show:** providers do not report when their content filter puts a *delivered* message into a
person's junk folder. "Delivered" in the provider table means "not stopped by DMARC". The placement test is the
way to see real inbox-or-junk placement, one mailbox at a time. Mail sent through Microsoft 365 or Google
Workspace has no per-message delivery log available to RADIS.

## Roles

Any signed-in role can read. Admin and analyst add domains, check, upload and start tests. Only an admin
deletes a domain (its stored reports go with it) and sets the reports mailbox. Writes are in the audit log.

## Upgrade steps

```bash
# on the RADIS server, back up first
cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.25.0.zip --yes
```

No gateway restart. No agent update is needed. The RADIS server must be able to resolve public DNS (it already
needs this for other features). To switch the hourly/daily background pass off: `EMAIL_AUTH_ENABLED=false`.

## What was tested, honestly

- **Server** (`src/tests/test_emailauth9250.py`, 8 tests, real PostgreSQL and the real app for the last one):
  - SPF: status for each ending, two records, lookups counted through nested includes, a loop ends, a broken
    include is named, over 10 lookups is an error, a flattened record is offered only when it is safe;
  - DKIM: 2048- and 1024-bit keys measured, test mode, revoked key, named selector without a key;
  - DMARC: missing, monitoring, partial, reject, subdomain inheriting the parent's `sp`, unauthorised outside
    report address, invalid policy, two records; a failed DNS lookup is "unknown", never "missing";
  - grading and next steps, including "do not enforce at 81% pass" and "40 messages is not evidence";
  - reports read from `.xml`, `.gz`, `.zip`; a decompression bomb, a DTD/entity file and non-reports refused;
  - end to end through the API: add (bad input, duplicate, non-existent domain, read-only role refused),
    upload (stored / duplicate / foreign domain / unreadable), totals, trend, senders, per-provider delivery,
    mail-server log, reports mailbox, hourly pass, placement test, delete.
- **Console** (`frontend/src/Email/EmailAuth.test.js`, 8 tests) and the pages looked at in a browser with
  sample data, light and dark, desktop and phone width.

### Not tested / known limits

- **No real DNS lookup was made.** The build machine's network answers "no such domain" for every name, so every
  DNS answer in the tests is a stand-in. The first real check will be on your server.
- **No real Microsoft 365 or Google mailbox was read.** The reports mailbox and the placement test ran against a
  stand-in for Microsoft Graph; the Google Workspace path of the placement test has no automated test at all.
  If "Check now" fails, the page shows the provider's reason.
- **Only real report files will prove the parser**: it follows the standard format and was tested with files
  written to that format, not with files from Google or Microsoft.
- The reports mailbox works with Microsoft 365 only. For Google Workspace, upload the attachments.
- Forensic (per-message, `ruf`) reports are not read. Few providers send them.
- No alert is raised when a record changes or a new unknown sender appears; the page shows it when you look.
- BIMI, MTA-STS and TLS reports are not covered.
- "What it is" for a sender is worked out from the report's results alone; RADIS does not know which services
  you have signed up for.
- The organisational-domain rule (for a subdomain without its own DMARC record) knows common two-part suffixes
  such as `co.in` and `co.uk`, not the full public-suffix list.
- The flattened SPF record lists today's addresses of your providers; they can change them without notice.
