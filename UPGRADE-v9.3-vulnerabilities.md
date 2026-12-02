# RADIS v9.3 — Vulnerabilities (fleet, site and group)

The customer asked: *"instead of VAPT → there must be a Vulnerability option which will show entire
site/group based vulnerabilities from all agents"*. v9.3 replaces the **Protection → VAPT** menu entry
with **Protection → Vulnerabilities** (`/app/vulnerabilities`). The web scanner is unchanged and is
now the **Web scans** tab of the same page; `/app/vapt` (and links such as `/app/vapt?scan=31`) open
that tab.

| Tab | What it shows |
| --- | --- |
| **Overview** | open findings by severity, CVEs in the CISA KEV catalog, hosts affected, 30-day trend, by site, by group, most vulnerable hosts, top CVEs, hosts not assessed yet (and why) |
| **Hosts** | per agent: critical / high / medium / low, KEV, accepted risks, last inventory; click → host drill-down (inventory facts, how each source matched, findings, installed software with its CPE mapping, **Scan now**, **Site**) |
| **CVEs** | aggregated across the scope: CVE, severity, CVSS, EPSS, KEV, affected hosts, products, fixed version / KB, source + confidence, first seen; click → every affected host with installed and fixed version |
| **Missing patches** | pending updates from the patch inventory (Compliance → Patches): Windows KB / Linux package, severity, the CVEs each one fixes, KEV CVEs, hosts, pending since |
| **Web scans** | the existing VAPT page, unchanged |

Filters in the URL (shareable links, Back works): **site, group, severity, KEV only, OS, product,
state** (open / accepted / fixed / all). Exports: **CSV** (hosts, CVEs, findings, missing patches)
and **PDF** for the fleet, a site or a group; **Schedule…** creates a scheduled report (report type
`vulnerabilities`, filters = the current site / group / OS / severity / KEV) that is also listed under
Policies → Scheduled reports.

**Accept risk** (admin / analyst): select findings → reason (required) + expiry date (at most one
year) → Save. Accepted findings leave the open counts, keep being matched, return to open on the date
(audited `vuln.accept.expired`) or when reopened. Every acceptance / reopen is audited (`vuln.accept`,
`vuln.reopen`).

**Site** = the *Location* of the host's asset in the compliance asset register; set it on the host
drill-down (admin, audited `vuln.site.set`). *Group* = the agent group.

## Where the data comes from

| Hosts | Source | How it decides | Confidence |
| --- | --- | --- | --- |
| RHEL family (RHEL, Oracle Linux, Alma, Rocky, CentOS Stream) | **Vendor advisories** read by the agent from the local repository metadata: `dnf -C updateinfo list --with-cve` / `yum -C updateinfo list cves` | the advisory's fixed package version is compared with the installed one (rpm EVR) on the server | high |
| AlmaLinux, Rocky Linux, Red Hat, Debian, Ubuntu | **OSV.dev** `POST /v1/querybatch` + `GET /v1/vulns/{id}` — ecosystems `AlmaLinux:N`, `Rocky Linux:N`, `Red Hat:enterprise_linux:N::baseos/appstream`, `Debian:N`, `Ubuntu:YY.MM[:LTS]` (source package names; Red Hat binary names) | OSV says which records apply; the server re-evaluates the record's version ranges with rpm EVR / dpkg ordering and drops what it cannot prove | high with a fixed version, medium when no fix is published |
| Windows OS | **MSRC CVRF API v3.0** (`/cvrf/v3.0/cvrf/yyyy-Mmm`, last 6 months by default) | the vendor fix for the exact product name (e.g. *Windows 11 Version 23H2 for x64-based Systems*, *Windows Server 2022*) has a FixedBuild above the host's build.UBR | high |
| Windows programs (registry Uninstall keys) | **NVD CVE API 2.0** (`virtualMatchString=cpe:2.3:a:<vendor>:<product>`) | the program is mapped to a CPE only by a curated rule (Chrome, Firefox / ESR, Thunderbird, Edge, VS Code, 7-Zip, Notepad++, VLC, WinRAR, PuTTY, WinSCP, FileZilla, Wireshark, Adobe Acrobat / Reader, TeamViewer, AnyDesk, Python, Node.js, Git, OpenSSL, PostgreSQL, MySQL, MariaDB, Tomcat, VMware Tools, VirtualBox, KeePass, LibreOffice, Foxit, Docker Desktop, OpenVPN, Opera, FortiClient, GlobalProtect, Cisco AnyConnect / Secure Client, Citrix Workspace) or an admin rule; a CVE counts only when its applicability statement names that CPE with a version range or the exact version (never "all versions"), on Windows | high when the publisher also matched, medium otherwise / for admin rules |
| all | **CISA KEV** catalog (cisa.gov feed, fallback the official github.com/cisagov/kev-data mirror) | KEV flag, CISA due date, ransomware use | — |
| all | **FIRST EPSS** (`api.first.org/data/v1/epss`, 100 CVEs per call) | exploit probability and percentile | — |
| all | **NVD** `cveId=` | CVSS score / vector, description, CWE for CVEs a source did not score | — |

Severity = CVSS base score bucket (9.0+ critical, 7.0+ high, 4.0+ medium, else low; NVD's score when
available, else the advisory's CVSS v3 vector computed on the server), or the vendor's word (Red Hat /
MSRC / Ubuntu priority) when there is no score, else *Unrated*. Programs and packages without any
mapping are listed on the host as *not mapped — not matched* and counted; they are never guessed.

Missing patches: Windows KBs list the CVEs from the cached MSRC months (a KB older than the cache shows
"not known"); Linux packages list the CVEs of the host's vendor advisories.

### What is NOT covered (accuracy limits)
* **Oracle Linux and CentOS have no OSV ecosystem** (checked against the OSV schema's ecosystem list) —
  they rely on the vendor advisories the agent reads (`updateinfo`). If the host's repository metadata
  has no security information (CentOS 7 base repositories, a host without access to its repositories),
  nothing is reported for its packages; the host drill-down says so ("vendor: skipped …").
* The vendor advisories come from the agent's **local metadata cache** (`-C`, never a refresh): run
  `dnf makecache` / `yum makecache` (or let `dnf-makecache.timer` run) for current data.
* Windows programs outside the curated list are not matched until an admin adds a mapping (Sources &
  settings → Windows program → CPE mappings). Java (Oracle / OpenJDK), Microsoft Office, .NET and SQL
  Server are not matched through the NVD (their version schemes do not map reliably); Office / .NET /
  SQL Server fixes appear under Missing patches when Windows Update offers them.
* Windows Server "version 23H2" / semi-annual channel and Windows 10 LTSC use the MSRC product names
  as published; an OS whose name is not in the cached documents is reported as "not in the cached
  MSRC documents" instead of guessed.
* CVSS v4-only vectors are not computed locally; the score comes from the NVD when it publishes one.
* The NVD without an API key allows 5 requests per 30 s: the first match of a fleet with many distinct
  programs, and CVSS enrichment of thousands of CVEs, takes a while (it continues pass after pass).

## What the customer must do

### Server
1. `git pull`, `docker compose up -d --build sentinel`. New tables `vuln_inventory`, `vuln_findings`,
   `vuln_cve_cache`, `vuln_source_cache`, `vuln_settings` are created at startup (the release step adds
   them to the upgrade SQL). Ordinary tables (not hypertables).
2. **Outbound HTTPS** from the API container (direct or through the host's proxy — `HTTPS_PROXY` /
   `NO_PROXY` are honoured) to:
   `api.osv.dev`, `services.nvd.nist.gov`, `api.msrc.microsoft.com`, `www.cisa.gov` (or
   `raw.githubusercontent.com`), `api.first.org`. Without it the page shows **"Sources unreachable:
   … since …"** and keeps the last results; nothing is marked fixed because a source is down.
3. Optional: an **NVD API key** (free, https://nvd.nist.gov/developers/request-an-api-key) under
   Vulnerabilities → Sources & settings (admin). Stored Fernet-encrypted with `CRED_ENC_KEY`, never
   returned or logged; raises the NVD limit to 50 requests per 30 s.
4. New optional environment key: `VULN_MATCHING_ENABLED=0` stops the matching service (e.g. on a
   second API replica; a PostgreSQL advisory lock already keeps two replicas from matching together).

### Agents (Windows and Linux)
Upgrade to agent 9.3 (Agent updates). The new collector `vuln_inventory` starts with the posture
collector (no config change), sends the inventory **10 minutes after start and then daily**, and on
**Scan now** (command `vuln_scan`). It reads only: `rpm -qa` / `dnf|yum -C updateinfo` /
`dpkg-query -W` on Linux, the registry Uninstall keys and `CurrentVersion` with `winreg` on Windows (no
PowerShell). Large inventories are sent compactly and split under the 900 KB event limit. Agents
older than 9.3 appear under "not assessed yet" with the reason.

For current vendor advisories on RHEL-family hosts:
*Linux - bash as root:* `dnf makecache` (or `yum makecache` on EL7) — normally done by the
`dnf-makecache.timer` / yum-cron already.

macOS is not supported.

### Rules
* `VULN-KEV-PRESENT` (severity 5) — an endpoint has an open finding whose CVE is in CISA KEV.
* `VULN-CRITICAL-NEW` (severity 4) — a new critical finding on an endpoint.

Each finding alerts once per rule (one alert per host per sweep lists them all). Enable / disable under
Policies → Detection rules.

## API
`/api/v1/vuln/*`: `options`, `overview`, `hosts`, `hosts/{agent}` (`?software=1`),
`PUT hosts/{agent}/site`, `POST hosts/{agent}/scan`, `cves`, `cves/{cve}`, `findings`,
`POST findings/accept`, `POST findings/reopen`, `patches`, `export.csv?kind=hosts|cves|findings|patches`,
`report`, `report.pdf`, `sources`, `POST sources/sync`, `settings` (GET / PUT), `rules`. Every list takes
`site, group, os, severity, kev, product, state`.

## Verification references
* OSV: https://google.github.io/osv.dev/post-v1-querybatch/ , https://google.github.io/osv.dev/get-v1-vulns/ ,
  OSV schema (ecosystems, ranges, severity): https://ossf.github.io/osv-schema/ (source docs/schema.md in github.com/ossf/osv-schema)
* NVD: https://nvd.nist.gov/developers/vulnerabilities , https://nvd.nist.gov/developers/start-here#RateLimits
* MSRC: https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API (docs/swagger.json, PowerShell module)
* CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog , https://github.com/cisagov/kev-data
* FIRST EPSS: https://www.first.org/epss/api
