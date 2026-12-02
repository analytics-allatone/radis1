# RADIS 9.18.0 — Alerts: settings for every feature, recipients, templates, your own threshold rules; Design system inside Settings

9.18.0 needs the new **server** only. Agents and gateways are unchanged (the agent's version number
moves with the release). Five tables are added (`alert_policies`, `alert_recipient_groups`,
`alert_templates`, `alert_metric_rules`, `alert_deliveries`); nothing existing is changed.
9.18.0 contains 9.17.0.

**Nothing changes for your alerts until you press Save on the new page.** As long as nothing is saved
there, alerts go out exactly as before (the `ALERT_*` settings of `.env`). The page says so at the top.

## What you asked for, and where it is

| # | You asked | 9.18.0 |
|---|---|---|
| 1 | Move "Design system" into Settings as a tab; more interactive and beautiful | **Settings → Design system** (second tab). The menu entry is gone; the old address still opens it. New: click a colour to copy its token, a search for tokens, jump buttons to each section, and a **Playground** (section 4). |
| 2 | Change "Messages" to "Alerts" and add a tab "Alerts" | The menu entry is **Alerts**. The page has two tabs: **Alert settings** (new) and **Channels** (what the Messages page was — receivers and sender accounts, unchanged). |
| 3 | Inside Alerts, tabs for every category / feature | **All features · XDR · WAF · APM · Dashboard · Capacity monitoring · Identity · Email security · Cloud · Kubernetes & containers · Backups · Patching · Compliance · Vulnerabilities · VPN**, then **Recipient groups · Templates · History**. Each feature tab shows its number of alerts. |
| 3.1 | When a threshold is reached, send alerts as set | The 105 built-in alerts and your own rules are delivered by these settings: on / off, lowest severity, receivers, sender, template, "not again within N minutes". |
| 3.2 | Enterprise-level settings per feature; each metric configurable | Per alert: on / off, severity, **every numeric threshold** (percent, minutes, counts…). Three levels of delivery: all features → a feature → one alert. Plus **your own threshold rules** on a feature's metrics (section 2). |
| 3.3 | Predefined templates per feature | 16 built-in templates: one per feature, a standard one and a short one for chat / SMS. Read-only; can be copied. |
| 3.4 | Custom template per feature, and one for all features | **Templates → Add a template** (or **Copy** a built-in one): for one feature or for *All features*. Choose it at any level. |
| 3.5 | Sending / receiving mail id or group attached to alerts | Receivers at every level: a **recipient group**, a channel of the Channels tab, or a typed e-mail address. **E-mail is sent from**: one of your e-mail sender accounts. |

## 1. How delivery is decided: three levels

An alert takes each setting from the **nearest level that sets it**:

1. **the alert itself** — *Delivery…* in its row;
2. **its feature** — the card at the top of the feature's tab;
3. **All features** — the first tab.

Every field can be left at **As above**. Next to each field the page says where the value in force
comes from (*set here*, *from this feature*, *from All features*, *default*).

| Field | Meaning |
|---|---|
| Send alerts | On / Off |
| Lowest severity that is sent | Info, Low, Medium, High or Critical "and above" |
| Not again within (minutes) | the same alert for the same machine is not sent again in that time; 0 = no limit |
| Message template | built-in or yours |
| E-mail is sent from | an e-mail sender account of the Channels tab; default: the first one |
| Receivers | groups, channels, e-mail addresses |

**Send a test** sends one message marked `[TEST]` to the receivers shown — saved or not — and lists
for each receiver *sent* or *NOT sent* with the reason. A test ignores "Off" and the severity limit.

An alert that is not sent still appears in SOC Center as before; delivery never blocks detection.

## 2. Thresholds, and your own rules

**Built-in alerts** (each feature tab): the table shows every alert with its description, state,
severity and its numbers — for example *Disk nearly full: percent 90*, *APM error rate: percent 2,
window minutes 5, min requests 50*. Change them and press **Save** in that row (Cancel puts them back).

**Your own threshold rules** (under the table, where the feature has metrics):

| Feature | Metrics you can set a limit on |
|---|---|
| Capacity monitoring | CPU %, memory %, swap %, fullest disk %, open network connections, network traffic (Mbit/s) — per machine |
| APM | requests per second, 5xx error rate %, average response time — per web server |
| WAF | requests per minute, blocked requests per minute, 5xx error rate %, average response time — per site |
| Dashboard | minutes since an agent was last seen — per machine |
| XDR | failed sign-ins in the period — per machine |

A rule is: a name, the metric, a comparison (`>=`, `>`, `<=`, `<`), the threshold, **the period in
minutes** (the *average* of that period is compared — or the count, for failed sign-ins), the
severity, and *everything* or *only these names*. Rules are checked with every detection sweep (once
a minute). Each machine / site / web server over the limit raises one alert in SOC Center and is
delivered by the settings; the same alert is not raised again for 30 minutes (or the rule's period,
if longer). The list shows the **last check**: how many were checked and which are over the limit.

Something that sent no data in the period is not "over the limit" — no data raises nothing.

## 3. Recipient groups, templates, history

* **Recipient groups** — a name for a set of channels and e-mail addresses (*SOC team*, *DBA on
  call*). A group that is still used cannot be deleted; the message says where.
* **Templates** — subject and text with placeholders: `{severity}` `{rule_name}` `{rule_id}`
  `{feature}` `{agent}` `{entity}` `{detail}` `{technique}` `{time}` `{console}`. Buttons insert
  them; a **preview with sample values** updates as you type. An unknown placeholder is named and
  Save is blocked, so nothing like `{hostname}` is ever sent as text.
* **History** — every alert since 9.18: who got it, who did not and why, and alerts that were not
  sent at all with the reason (*switched off*, *below the lowest severity*, *cool-down*, *no receiver*).

**Which receivers work**

| Receiver (Channels tab) | Sent through |
|---|---|
| E-mail | an e-mail sender account (Gmail, Outlook 365); if there is none, the mail account of `.env` |
| Slack, Discord | the webhook address of the receiver itself |
| Telegram, WhatsApp, SMS, Teams, Jira | a sender account of the same kind — without one the History says *no sender account for …* |

Only administrators can change alert settings; everyone who can open the page can read them. Every
change is in the audit log (receivers as a count, never the addresses).

## 4. Design system

**Settings → Design system**. Same content as before (it is read from the running stylesheet), plus:

* a coloured header and **jump buttons** to Colour, Fills, Type, Space, Components, Playground;
* **click a colour** to copy its token (`var(--accent)`); it says *Copied*;
* **Find a colour token** by name or by what it is used for;
* **Playground**: choose Button, Badge or Alert, a variant, a size, a state and your own text — the
  preview is the real component in the theme you are in, and **Copy classes** gives the class names.

`/app/design-system` still works and opens the tab.

## What you need to do

1. Update the server:

   ```bash
   # bash, on the RADIS server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.18.0.zip --yes
   ```

2. Reload the console (Ctrl + F5).
3. **Alerts → Channels**: make sure there is an e-mail **sender account** and the receivers you want.
4. **Alerts → Alert settings → All features**: choose receivers, press **Send a test**, then **Save**.
5. Per feature: adjust thresholds, add your own rules, choose other receivers or templates where needed.

## New in the API

* `GET /alerting/overview` · `PUT /alerting/policy/global` · `PUT /alerting/policy/feature/{id}` · `PUT /alerting/policy/rule/{rule_id}`
* `POST|PUT|DELETE /alerting/groups[/{id}]` · `POST|PUT|DELETE /alerting/templates[/{id}]` · `POST /alerting/templates/preview`
* `POST|PUT|DELETE /alerting/custom-rules[/{id}]` · `POST /alerting/test` · `GET /alerting/deliveries`
* Thresholds of built-in alerts: the existing `PATCH /detections/rules/{rule_id}`

## One thing I found that you should decide on

The passwords of the **sender accounts** (Channels tab) are stored encrypted, but with a key that is
written in the program's source and is the same on every installation
(`src/api/v1/channel_account_api.py`). This is how it was before 9.18 and I did not change it in
this release. Anyone who has the source and a copy of your database could read those passwords. I
recommend moving them to your installation's own key (`CRED_ENC_KEY`) with an automatic one-time
re-encryption — a small release of its own. Say so and I will build it next.

## What was tested, and what was not

**Run here**

* On PostgreSQL through the real API and the real detection path: the three levels (which level
  decides each field); groups with channels and addresses, the same address once; built-in templates
  read-only, own templates with known placeholders only; a custom CPU rule on real capacity samples
  raises one alert for the machine over the limit and none for the calm one, is delivered to a
  group's three receivers with the chosen sender and template, and is not raised twice; lowest
  severity, switched off, cool-down; a receiver whose mail server refuses and a Telegram receiver
  without a sender account are reported as not sent while the others are sent; the test button; the
  history; the audit entries contain no address; an alert raised by the detection engine itself goes
  out by the settings; **with nothing saved, the old `.env` delivery is used unchanged**.
* Every metric a custom rule can use (capacity, APM, WAF, dashboard, XDR) read against rows as the agents and
  gateways store them, with the expected values.
* The senders themselves were stand-ins: **no real e-mail, Slack or Telegram message left this
  environment.**
* A real Chromium: the menu shows Alerts and no Design system entry; the old design-system address
  opens the Settings tab; copy, search and playground work; on the Alerts page a receiver was
  saved, a test was sent (and honestly failed: no sender account in the demo), a threshold was
  changed and a custom rule created. 1440 and 390 px, light and dark, no sideways overflow.
* Full suites on a fresh PostgreSQL 16: console 1,350 passed; server 780 passed, 7 failed (the same seven as in every
  release since 9.11), 17 skipped; agent 541 passed, 2 failed (the two software-block process-kill tests that fail in
  this build workspace since 9.16.0; the agent's code is unchanged), 5 skipped. The three Windows-installer tests
  that need PowerShell were skipped, as before.

**Not run here — please treat as untested until you try them**

* **Real delivery** through your Gmail / Outlook 365 / Slack / Telegram / WhatsApp / SMS / Teams /
  Jira accounts. Use **Send a test** for each kind of receiver you rely on before you depend on it.
* **Custom rules on your real data volumes.** Each rule runs one grouped query per minute; with many
  rules on a large events table this was not measured.
* The cool-down ("not again within") is kept in memory: after a server restart the first repeat of
  an alert is sent again.
