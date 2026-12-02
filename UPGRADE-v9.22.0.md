# RADIS 9.22.0 — SentinelOne connector, and a setup checklist for phishing simulation

A **server + console** release. The agent has no functional change (its version is 9.22.0 to keep the suite in
step; 9.21.2 agents keep working). No tables are added or changed. Gateways are unchanged. 9.22.0 contains
9.21.2.

## 1. SentinelOne (EDR) integration — new

RADIS already had EDR connectors for Microsoft Defender, CrowdStrike, Trend Vision One, Sophos, Kaspersky and
ESET. **SentinelOne Singularity** is now the eighth, in the same place: **Administration → Integrations →
Antivirus / EDR → Add connector → SentinelOne Singularity**.

What it does:

| | |
|---|---|
| **Threats → RADIS** | SentinelOne threats are read on every sync and stored as detections; each new one raises a SOC alert (`AV-DETECTION`) on the matching RADIS agent. Ransomware is severity 5, "malicious" 4, "suspicious" 3. |
| **Agent inventory** | SentinelOne agents are matched to RADIS agents by host name or MAC address. |
| **Block a file hash** | A hash blocked in RADIS is added to the SentinelOne blocklist (one entry each for Windows, macOS and Linux), and removed again when unblocked. |
| **Isolate / release** | "Isolate" disconnects the machine from the network in SentinelOne; "Release" reconnects it. |
| **Scan** | Starts a full disk scan on the machine. |

What you enter:

- **API token** — of a SentinelOne *service user* (SentinelOne console → Settings → Users → Service Users). Its
  role must be allowed to view threats and endpoints, manage the blocklist, and disconnect / reconnect and scan
  endpoints. The token is stored encrypted and is never shown again.
- **Console URL** — `https://your-console.sentinelone.net`.
- **Site IDs** (optional) — limits reading and the blocklist to those sites. Empty = the whole account.
- **Blocklist a hash for these systems** — `windows,macos,linux` by default.

Then press **Test**: it answers with the number of agents the token can see, or says in words what is wrong
(no console URL, authentication failed, the role lacks a permission).

What SentinelOne cannot do through this connector, and why (also shown on the card):

- **Blocking an IP, domain or URL** — the SentinelOne blocklist holds file hashes only; network blocking is
  Firewall Control policy in the SentinelOne console.
- **SHA-256 blocklist entries** — RADIS sends the hash as SHA-256. SentinelOne enforces SHA-256 entries only on
  management and agent versions that support them; older ones need SHA-1.
- **Scanning one path** — a scan is always a full disk scan.
- **Exclusions** — managed in the SentinelOne console.

## 2. Phishing simulation — help for "No public base URL configured"

Launching a campaign failed with *"No public base URL configured — tracked links would not resolve"* and did not
say what to do.

**What the message means.** Every simulated e-mail contains a link that leads back to the RADIS server. RADIS
has to be told the address the recipients' computers use to reach it. Until that is set, no campaign can be
sent.

**How to set it (works on 9.21.x too):** Phishing simulation → **Settings** → **Public base URL** → the server's
address ending in `/api/v1`, for example `http://80.225.239.163:8000/api/v1` → **Save settings**.

New in 9.22.0:

- **A setup checklist, "Before you can send".** It lists the four things a campaign needs — verified sending
  domains, the public base URL, a verified Gmail / Microsoft 365 sending account, and an audience with people —
  each marked *Done* or *To do*, with one sentence on how to fix it and a button that opens the place where it
  is set. It is on the Settings tab, and it appears on the Campaigns tab and on the Review step **only while
  something is missing**.
- **"Use this server's address"** next to the Public base URL fills in the address you are using the console
  on, plus `/api/v1`. A note explains that the recipients must be able to open that address (not `localhost`,
  not an address only reachable on your own PC).
- **The error messages now say where to go and give an example**, for the missing public base URL, a missing
  verified domain, and a sending account that is not Gmail / Microsoft 365.
- A public base URL that does not start with `http://` or `https://` is refused when saving; one that does not
  end in `/api/v1` is saved but the checklist warns that the links will not open.
- **Audiences: "Download the list template (CSV)"** — the columns the importer reads (Email, First name, Last
  name, Department, Manager) with two example rows. Only Email is required.

## Upgrade steps

```bash
# on the RADIS server, back up first
bash update.sh ~/Downloads/radis-v9.22.0.zip --yes        # full package
# or the smaller server + console package: radis-server-update-v9.22.0.zip, then restart the API
```

Nothing to migrate. No gateway restart. No agent update is needed for this release (machines that need the
9.21.2 rollback fix still need their agent updated to 9.21.2 or later).

## What was tested, honestly

- **SentinelOne connector against a fake SentinelOne console** (`src/tests/test_av_connectors.py`, 3 new tests):
  the `ApiToken` header, threats read over two pages by cursor, severity mapping, agents and host lookup by
  name / id / MAC, the blocklist (one entry per operating system, account-wide or per site, removal by stored
  id and by hash), disconnect / reconnect, scan, the explicit "unsupported" answers, and errors said in words
  (no console URL, wrong token, one operating system refused, no agent affected, rate limit).
- **Through the RADIS API with real PostgreSQL** (`src/tests/test_sentinelone9220.py`): the token is never
  returned, Test and Sync work, two threats become two detections and SOC alerts on the matching RADIS agent,
  a second sync creates nothing new, and Isolate reaches SentinelOne as a disconnect of the right agent id.
- **Phishing checklist** — server (`src/tests/test_phish9210.py`, real PostgreSQL): the checklist reports each
  missing item with its fix text; a URL without `http(s)://` is refused; a URL not ending in `/api/v1` warns;
  launching without a public base URL is refused with the place to set it. Console
  (`frontend/src/Phish/Phish9220.test.js`, 3 tests).

### Not tested / known limits

- **No live SentinelOne console was called.** The routes, parameters and field names were taken from the
  open-source SentinelOne client in the Cortex XSOAR content repository, not from a tenant. Please press
  **Test** and run one **Sync** against your console and send the answer if anything is refused; the first
  real run is the real test. Isolation and blocklist changes act on real machines — try them on one test
  machine first.
- Each sync reads at most 10 000 threats (10 pages of 1 000).
- SentinelOne "alerts" from custom STAR rules, Deep Visibility queries, threat mitigation actions (kill,
  quarantine, rollback) and firewall rules are not part of this connector.
- Pre-existing and unrelated: `tests/test_av_api.py::test_connectors_sync_fanout_and_dashboard` fails with and
  without this change (a fixture with a fixed date that is now older than the sync window), as does
  `tests/test_rbac_api.py::test_rbac_two_orgs_scopes_and_writes`.

## Not in this release — waiting for information

- **Progist ProDMARC** — no public API documentation was found. Needed from Progist: the API or report-export
  documentation and a test account or sample data.
- **"Proface Web Solutions"** — the vendor could not be identified (possibly Prophaze, a web application
  firewall). Needed: the exact product name and its API documentation.
- Still open from earlier: website / API uptime and SSL-expiry monitoring, custom WAF error responses, URL /
  website blocking policies.
