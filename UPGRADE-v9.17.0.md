# RADIS 9.17.0 — one package, two ways to run it: on-premises, or SaaS with many customer accounts

9.17.0 is the first SaaS release ("SaaS core"). The same package installs both ways:

* **On-premises** — the default, and what every existing installation stays after this update. One
  company, one database. No sign-up page, no trial, nothing new on screen.
* **SaaS multi-account** — switched on with one command. Your RADIS becomes the operator's RADIS and
  the front door: customers sign up, verify their email, accept the agreement and get a **complete
  RADIS of their own** for a 30-day trial.

9.17.0 contains 9.16.1. The agent and the gateway are unchanged (the agent's version number moves
with the release). Four tables are added (`saas_accounts`, `saas_tokens`, `saas_events`,
`saas_settings`); nothing existing is changed.

**Not in this release: taking money.** No payment gateway is connected. The payment step records the
customer's UPI ID and GSTIN and says on the page that nothing is debited. UPI autopay with ₹1 and
monthly GST invoices through PhonePe are the next SaaS release (see "What comes next").

## What you asked for, and where it is

| # | You asked | 9.17.0 |
|---|---|---|
| 1 | Account with first name, last name, contact number, email, designation, company name; then a verify link | **Done.** `…/app/trial`. All six are required. The link is mailed, works once and for 24 hours. |
| — | Login | **Done.** After the link the customer chooses a password (12 characters or more) and signs in. The normal sign-in page is used by everybody. |
| 2.1 | UPI with ₹1 autodebit | **Recorded only.** The UPI ID is stored; no mandate is created, no ₹1 is debited. Needs the PhonePe release. |
| 2.2 | Monthly billing with GST | **Shown and recorded.** Price + GST 18 % is shown from the price you set; GSTIN is stored. Invoices and debits need the PhonePe release. Until then you record payments by hand (**Record payment**). |
| 3 | Online agreement between the customer and Allatone Solutions Private Limited | **Done.** You enter the text; the customer ticks, types their full name and accepts. Stored: name, designation, email, time, IP address, version, and the SHA-256 of the exact text. |
| 4 | Trial account with the company name on `http://80.225.239.163:8000` | **Done.** Created automatically when the agreement is accepted, in about 10 seconds here. |
| 4.1 | Separate database | **Done.** `radis_<company>`, a PostgreSQL database of its own. |
| 4.2 | Dashboard / product separated; the user is super user in its database | **Done.** The person who signed up is the super admin of that RADIS and adds their own users and agents. |
| 4.3 | A complete new RADIS system | **Done, literally:** each customer gets its own running RADIS process with its own keys and its own agent channel (section 2). |
| 5 | After 21 days final confirmation for billing / PO | **Done.** From day 21 the customer's console asks: monthly billing, purchase order, or end the trial. One email is sent on day 21. You are told the answer by email. |

## 1. Switching SaaS mode on

```bash
# bash, on the RADIS server (Linux), in the RADIS folder - after the update below
bash saas-mode.sh enable http://80.225.239.163:8000 20
```

`20` is the number of customer RADIS that may run at the same time. The command

* writes `DEPLOY_MODE=saas`, `PUBLIC_BASE_URL`, a generated `SAAS_MQTT_SECRET`, `SAAS_MAX_ACCOUNTS`
  and the port settings to `.env` (a copy of the old `.env` is kept next to it);
* starts one more container, `radis-tenant-mqtt` (the customers' message brokers);
* restarts RADIS.

**Open TCP ports 21001–21020 in the Oracle Cloud security list and the host firewall.** Customer
number N's agents connect to port 21000 + N. Without the ports, sign-up and the consoles work but
the customers' agents cannot connect.

Then, signed in as a super admin of your RADIS: **Administration → Customer accounts → Sign-up
settings**. Enter the **agreement text** (with a version name) and the **price per month**.
*Sign-up stays closed until an agreement text is saved* — nobody can accept a placeholder.

```bash
# bash - what mode is this installation in?
bash saas-mode.sh status
# bash - back to on-premises (deletes nothing; customers cannot sign in while it is off)
bash saas-mode.sh disable
```

A new installation is on-premises until `saas-mode.sh enable` is run: that command is the
"on-premises or SaaS" choice at installation.

## 2. How one customer is kept apart from another

Each customer gets **its own RADIS**: the same program as your server, started by your server as a
separate process, with

| Its own… | Which means |
|---|---|
| PostgreSQL database `radis_<company>` | no table is shared; a customer's RADIS is started with its own database only. All of them use the server's one PostgreSQL login — a separate database login per customer is not in this release |
| JWT signing key | a sign-in token of one customer is refused by every other RADIS, and by yours |
| Credential encryption key | secrets a customer stores cannot be decrypted by another customer's RADIS |
| Message broker (port 21000 + N) | an agent name, topic or password of one customer does not exist in another customer's broker |
| Memory | they are different processes; nothing is cached in common |

Everybody uses the **one address**. The server decides per request where it goes: the sign-in page
looks the email up; afterwards a cookie (`radis_acct`) names the company. The cookie is only a
signpost — each RADIS checks every request against its own key. A customer's agents and gateways are
given the address `http://…:8000/t/<company>`.

Your own staff are users of your RADIS as before and are never sent to a customer's RADIS.

**Costs you should plan for**

* **Memory:** about **250 MB per customer RADIS** right after start, measured here with empty
  databases; expect more with agents connected. 20 customers ≈ 5–8 GB on top of your own RADIS.
* **PostgreSQL connections:** up to 15 per customer RADIS.
* **One server.** All customers run on this machine. A second server is not part of this release.

## 3. The customer's path

1. `…/app/trial` — the six details. *Check your email.*
2. The link — *Email verified*, choose a password.
3. **Payment details** — UPI ID, optional GSTIN, the monthly amount with GST. The page says: *no
   payment is taken on this page*.
4. **Agreement** — your text, a tick, the full name typed.
5. *Your RADIS is being created* → *Your RADIS is ready*: company, database, role, agent port, trial end.
6. Sign in on the normal page. Every console page shows **Trial: day N of 30**.
7. From **day 21**: *Please tell us how you want to continue* — only a super admin of that RADIS can
   answer; the answer can be changed until the last day.

| Answer | What happens |
|---|---|
| Monthly billing by UPI | The RADIS keeps running after day 30 (state *confirmed*). You are told; you contact the customer. Nothing is debited by RADIS. |
| Purchase order (number + accounts email) | Same: keeps running, you are told. |
| End the trial | Stops on the last day. |
| No answer | Stops on the last day (state *suspended*). The database is kept. |

If the customer signs in on the normal page before their RADIS exists, they are sent to the set-up
pages to continue.

## 4. Your page: Administration → Customer accounts

The list: company, contact, state, trial day, the customer's answer, whether its RADIS runs and its
memory. Click a company for its details, the agreement record, the full history and the last lines
of its RADIS log (passwords in it are replaced by `***`).

| Button | When | What it does |
|---|---|---|
| New verification link | email not verified | makes a link, tries to mail it, shows it once so you can send it yourself |
| Extend trial | trial, confirmed, suspended | 1–90 more days with a reason; a suspended trial runs again |
| Record payment | any account with a RADIS | "paid until" date; the account becomes *paid* and runs until the end of that day |
| Suspend / Start again | running / suspended | stops or starts that customer's RADIS, with a reason |
| Create again | creation failed | tries the creation again; the customer repeats nothing |
| End and delete | suspended, failed, not yet created | **deletes the customer's database**. Needs the company name typed and a reason; refused while the RADIS runs. The account row and the agreement record stay. |

Nothing is deleted automatically, ever. A trial that ends is suspended; its database stays until you
delete it. Every action is in the account's history and in the audit log.

The page also says in words what is missing for sign-up to work (no mail account, `PUBLIC_BASE_URL`
not set, …).

**Mail.** Verification links, the day-21 question and "your RADIS is ready" are sent with the mail
account RADIS already uses (`GMAIL_USER` / `GMAIL_APP_PASSWORD`, or the Outlook settings, in `.env`).
Without one, the sign-up page tells the customer that the mail could not be sent, and you pass the
link on from the accounts page. Set `SAAS_NOTIFY_EMAIL=you@…` in `.env` to be told about sign-ups,
day-21 answers, failures and a full server.

## What you need to do

1. Update the server (on-premises stays on-premises):

   ```bash
   # bash, on the RADIS server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.17.0.zip --yes
   ```

2. Only if you want SaaS mode: section 1 (the command, the firewall ports, the agreement text and price).
3. Try one sign-up yourself with a second email address before telling a customer.

## Settings (`.env`)

| Setting | Default | |
|---|---|---|
| `DEPLOY_MODE` | `onprem` | `saas` is written by `saas-mode.sh enable` |
| `PUBLIC_BASE_URL` | — | the address customers use; needed in SaaS mode |
| `SAAS_MAX_ACCOUNTS` | 20 | customer RADIS at the same time; also the number of brokers |
| `SAAS_TRIAL_DAYS` / `SAAS_CONFIRM_DAY` / `SAAS_GRACE_DAYS` | 30 / 21 / 0 | |
| `SAAS_MQTT_PORT_BASE` / `SAAS_MQTT_PORTS` | 21000 / 21001-21020 | agent ports; keep both in step (`saas-mode.sh` does) |
| `SAAS_MQTT_SECRET` | generated | the brokers' passwords come from it — keep it, back it up with `.env` |
| `SAAS_NOTIFY_EMAIL` | — | where the operator's notices go |
| `SAAS_DB_ADMIN_URL` | — | only with an external PostgreSQL whose RADIS login may not create databases |
| `SAAS_OPERATOR_NAME` | Allatone Solutions Private Limited | the name on the pages and mails |

## New in the API

* Public: `GET /saas/info` · `POST /saas/signup` · `POST /saas/verify` · `POST /saas/password` · `POST /saas/login`
* Onboarding token: `GET /saas/onboarding` · `POST /saas/onboarding/payment` · `POST /saas/onboarding/agreement`
* Customer's console: `GET /saas/trial` · `POST /saas/trial/confirm`
* Operator (super admin): `GET /saas/admin/accounts[/{id}]` · `POST /saas/admin/accounts/{id}/extend|paid|suspend|resume|verify-link|retry|delete` · `GET|PUT /saas/admin/settings`
* `GET /me`: `deployment {mode, company_slug}`
* On an on-premises RADIS every `/saas/...` endpoint except `info` answers 404.

## What was tested, and what was not

**Run here**

* **Two real customer RADIS, end to end, as real processes** (the automated test
  `test_live_two_customers_are_two_separate_radis`): a real SaaS server, the real broker script with
  real Mosquitto brokers, two companies signed up through the public address. Checked: each gets its
  own database, process and port; sign-in at the one address reaches the right RADIS; a wrong
  password sets no cookie; **a token of customer 1 is refused by customer 2's RADIS, by the
  operator's RADIS, and with a forged cookie or address**; each sees only its own users; the same
  agent name `web01` enrolls in both through `/t/<company>` and gets different passwords on different
  ports; customer 1's agent password is refused by customer 2's broker; **a message published by
  customer 1's agent does not arrive on customer 2's broker**; the day-21 answer with another
  customer's token is refused; suspending one stops only that one, sign-in then says why, and after
  *Start again* the same data is back; the customers' processes end with the server.
* **A real Chromium through the whole path**: sign-in page → trial sign-up → the operator's page
  makes the link → verify → password → payment details → agreement → *being created* → *ready* (10
  seconds) → sign in → the trial banner in the customer's console; the customer does not see
  *Customer accounts*, the operator does.
* On PostgreSQL through the real API: every refusal of the path (bad fields, used or old links, weak
  password, agreement before payment details, changed agreement version, full server); the signer is
  the only user of the new database with the password they chose; no secret, password or token in
  any answer of the operator's page; extend, suspend, start again, record payment, the clock (day-21
  mail once, suspension after the last day and after paid time, never a deletion), a creation that
  fails (half-made database removed, reason shown, retry works), delete (company name, database gone,
  agreement record kept); on-premises: every SaaS endpoint 404.
* Phone width (390 px) and dark theme: the sign-up pages and the accounts page have no sideways overflow.
* Full suites on a fresh PostgreSQL 16: console 1,338 passed; server 772 passed, 8 failed, 17 skipped; agent 541
  passed, 2 failed, 5 skipped. The 8 server failures are the same seven as in every release since 9.11 plus one
  Apache set-up test that failed in this run and passed when run again alone, and in the run before. The 2 agent
  failures are the two software-block process-kill tests that fail in this build workspace since 9.16.0; the
  agent's code is unchanged. The three Windows-installer tests that need PowerShell were skipped, as before.

**Not run here — please treat as untested until you try them**

* **Docker.** There is no Docker in the build environment. `saas-mode.sh` was run with the
  `docker compose` line replaced; the new `radis-tenant-mqtt` service in `docker-compose.yml` was
  checked for syntax only, and the broker script was run directly, not inside the
  `eclipse-mosquitto` image. **The first `saas-mode.sh enable` on your server is the first real
  run.** If it fails, send me `docker compose logs --tail=40 radis-tenant-mqtt sentinel-api`.
  `bash saas-mode.sh disable` puts everything back.
* **A real agent against a customer's RADIS.** Enrollment and the broker were tested with the real
  API and real brokers, but no agent binary was installed. The agent is given a server address with a
  path (`…:8000/t/<company>`) for the first time — install **one Linux and one Windows agent** in a
  test customer first and check that it appears, stays connected and can be upgraded.
* **WAF gateways, syslog, the mail policy service and the VPN inside a customer's RADIS.** A
  customer's RADIS does not listen for syslog (port 514), the Postfix policy port or the VPN: those
  ports belong to your RADIS. WAF gateway registration through `/t/<company>` was not tried.
* **Agent traffic of customers is not encrypted in transit** in this release (the customers' brokers
  listen without TLS, like port 1883 of your own). TLS for them comes with the domain and
  certificate work below.
* **Real mail delivery** (the mail account was a stand-in), and **many customers at once** (two were
  run; memory and database connections for 20 are estimated, not measured).
* **A server restart with customers running** was tested with two; start-up time with 20 was not.

## What comes next (not in 9.17.0)

1. **PhonePe**: UPI autopay with ₹1, monthly debits, GST invoices by mail, failed-debit handling.
   Needs your PhonePe merchant account and — because gateways call back over HTTPS —
   **a domain name with an HTTPS certificate** for the server.
2. TLS for the customers' agent ports.
3. Then patching part 2 (pre/post steps, restore point and OCI snapshot, winget, monthly PDF report).
