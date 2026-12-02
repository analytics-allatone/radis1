# RADIS v9.1 — antivirus integrations (block / apply rules / read detections)

The customer asked for "integration with different antivirus software/process to block/apply
rules". v9.1 adds **Administration → Integrations → Antivirus**: connectors for **Microsoft
Defender** (two ways: Defender Antivirus on the endpoints through the RADIS-Agent, and the
Defender for Endpoint cloud API), **CrowdStrike Falcon**, **Trend Vision One**, **Sophos
Central**, **Kaspersky Security Center** and **ESET PROTECT**. With a connector RADIS

* **reads the vendor's detections** on a schedule (every 10 min by default; `Sync now` on the
  card) into `av_detections`, matches each AV host to a RADIS-Agent (hostname / MAC /
  manual map) and raises the SOC alert **`AV-DETECTION`** (one per host and file hash per day;
  severity follows the vendor's). Detections are listed on the Antivirus section and on the
  agent's full view;
* **pushes every block RADIS makes** — a software block's sha256, a blocked IP (console,
  IP drill-down, WAF console, Blocking dashboard, bot auto-block) — to every enabled connector
  whose "Also push RADIS blocks" option is on (default) and that can block that kind. The
  Blocking dashboard shows the result per connector ("Defender ✓ · Sophos ✗ (401)") in the
  *Enforced where* column and in the item drawer; an unblock asks the vendors to remove the
  indicator again. Domains and URLs can be pushed by hand ("Push an indicator");
* **isolates / releases a host and starts a scan** from the agent's full view (Isolate
  confirms in the page; every action is audited `av.*`).

Credentials are Fernet-encrypted with `CRED_ENC_KEY`, never returned by the API and never
logged (the card shows the last characters of the secret only).

## What each vendor can do through its documented API

| Vendor | detections | block hash | block IP / domain / URL | remove | isolate | scan | other |
|---|---|---|---|---|---|---|---|
| Defender (endpoint agents) | ✓ Get-MpThreatDetection | — needs MDE¹ | — needs MDE¹ | — | — needs MDE¹ | ✓ Start-MpScan | quarantine, exclusions, per-threat default action, status / preferences |
| Defender for Endpoint | ✓ alerts | ✓ indicator Block | ✓ / ✓ / ✓ (single IPs, no CIDR) | ✓ | ✓ | ✓ | — |
| CrowdStrike Falcon | ✓ alerts v2 | ✓ IOC prevent | detect only² / detect / — | ✓ | ✓ contain | — | hosts |
| Trend Vision One | ✓ Workbench | ✓ Suspicious Object block | ✓ / ✓ / ✓ | ✓ | ✓ | — | hosts |
| Sophos Central | ✓ SIEM events | ✓ Blocked items | — | ✓ | ✓ (XDR/MTR licence) | ✓ | hosts |
| Kaspersky Security Center | ✓ events | — ³ | — ³ | — | — ³ | ✓ runs a KSC task | hosts |
| ESET PROTECT | ✓ detections (SHA-1) | — ⁴ | — ⁴ | — | — ⁴ | — ⁴ | devices |

¹ Custom indicators and device isolation are Defender for Endpoint features; add an MDE
connector. A GuardLynx software block already stops the hash on every agent.
² Falcon prevents file hashes only; IP / domain IOCs raise detections.
³ The KSC Open API documents hosts, events and tasks; block lists and network isolation are
policy sections — do them in the KSC console.
⁴ ESET Connect documents detections and devices for PROTECT; blocked hashes and isolation are
ESET Inspect features.

Every "—" is reported by the API as `501` with the reason, and shown on the card ("what this
vendor cannot do"); nothing is guessed silently.

## What you must do

**Server:** `docker compose up -d --build` as usual. Tables are created at startup (additive):
`av_connectors`, `av_detections`, `av_host_map`, `av_push_results`; new detection rule
`AV-DETECTION`. No new environment key (`CRED_ENC_KEY` must already be set).

**Agents (Windows):** rebuild and redeploy the agent (`build-and-install.ps1`) for the
"Microsoft Defender (endpoint agents)" connector — it adds the `av_defender_*` commands. Linux
agents need no change (Defender cmdlets are Windows only; other vendors are cloud APIs).

**Gateway:** no change.

**Third-party accounts** (shown in the Add drawer under "You need"):

* *Defender for Endpoint*: an Entra app registration with application permissions
  `Ti.ReadWrite.All`, `Alert.Read.All`, `Machine.Read.All`, `Machine.Isolate`, `Machine.Scan`
  (admin consent); tenant id, client id, client secret. API host `api.security.microsoft.com`
  (configurable).
* *CrowdStrike*: an API client with scopes IOC Manager (write), Alerts (read), Hosts (read +
  write); choose the cloud region (us-1 / us-2 / eu-1 / us-gov-1).
* *Trend Vision One*: an API key with Response Management, Suspicious Object Management,
  Workbench and Endpoint inventory roles; region.
* *Sophos Central*: a tenant service-principal (client id / secret); isolation needs Intercept X
  Advanced with XDR/MTR.
* *Kaspersky*: KSC URL (`https://ksc:13299`), an internal KSC user with rights to read hosts /
  events and run tasks; the id of a virus-scan task for "Scan".
* *ESET PROTECT*: an ESET Business Account API user and the region of the Web Console.

## Honest limits — nothing ran against a real vendor

The sandbox has no vendor tenant. Every connector was exercised against a **fake service**
(`src/tests/fake_av.py`) that implements the vendor's auth flow and realistic bodies, and the
routes / fields were checked against the vendors' published references (cited at the top of each
`src/av/<vendor>.py`). Verified from primary sources: Microsoft (indicators, isolate, alerts),
CrowdStrike (routes from CrowdStrike's own falconpy client definitions), Sophos (token / whoami /
SIEM events from Sophos' own SIEM integration; isolation routes from the Sophos API release
note), Kaspersky (KSC Open API reference + worked examples), ESET (ESET Connect endpoints from
Elastic's official ESET PROTECT integration). Taken from third-party integration references
rather than the vendor page itself: Trend Vision One request bodies, Sophos blocked-items body,
Falcon alert entity field names. Please connect each vendor on a pilot with someone watching the
vendor console; the first sync reads the last 7 days. The Defender PowerShell parsing is tested
from fixture output of PowerShell 5.1 and 7, not on a Windows machine.
