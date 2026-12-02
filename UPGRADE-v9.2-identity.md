# RADIS v9.2 — Identity monitoring (Active Directory, Linux PAM, Entra ID)

The customer asked for "Windows machine Active Directory monitoring / Linux PAM monitoring". v9.2
adds **Monitoring → Identity** (`/app/identity`) with four sources and 23 detection rules:

* **Active Directory** — the RADIS-Agent on every **domain controller** follows the Security
  log (account management, group membership, Kerberos, directory object changes, audit policy,
  log cleared, DCSync) and sends a **directory snapshot** every 6 hours (DCs, FSMO roles,
  replication, dcdiag, SYSVOL, password / lockout policy, privileged group members, stale / never-
  expiring / roastable accounts, computers, trusts, GPOs, krbtgt age, AdminSDHolder ACL). A member
  server with the RSAT ActiveDirectory module can send the snapshot instead (`AD_MONITOR=1`).
* **Linux PAM** — the Linux agent tails `/var/log/secure` / `auth.log` (journald when neither
  exists) for every PAM facility (sshd, sudo, su, login, cron, gdm / sddm, polkit, vsftpd, cockpit,
  …), watches `/etc/pam.d`, `/etc/security/*`, `/etc/login.defs`, `/etc/sudoers(.d)` for changes
  (alert with the unified diff), and sends a snapshot every 6 hours: weak PAM settings, password
  aging (as `chage -l` reports it), sudoers grants and groups, SSH `authorized_keys` per user,
  `last` / `lastb` / `lastlog`, faillock counters.
* **Entra ID** — a Microsoft Graph app registration syncs sign-in logs, directory audit logs,
  risk detections, risky users, directory roles (+ PIM eligible), Conditional Access policies and
  the MFA registration report every 10 minutes.
* **User drill-down** — one timeline of AD + PAM + Entra for a user or computer, the account
  facts, and **Disable / Enable / Unlock / Reset password** executed on a domain controller
  through the agent (confirmed in the page, admin / analyst gated, audited `identity.ad.*`).
* **Report** — the domain-hygiene PDF (on demand and scheduled: Administration → Policies →
  Scheduled reports, report type *Identity*).

The shared clock `?at=<ISO>` in the console URL makes every window end at that instant (the
same key the Cloud network flows use), so one moment can be followed across pages.

## What the customer must do

### Server
1. `git pull`, `docker compose up -d --build sentinel`. The new tables (`ad_events`,
   `ad_inventory`, `ad_objects_snapshot`, `pam_events`, `pam_inventory`, `entra_connectors`,
   `entra_signins`, `entra_audit`, `entra_inventory`) are created at startup (`AUTO_CREATE_TABLES`)
   or by `upgrade-v9.1.sql` (tools/upgrade-sql.py). The event tables become TimescaleDB
   hypertables on `timestamp` / `ts`.
2. No new environment key. `CRED_ENC_KEY` (already set) encrypts the Entra client secret.

### Domain controllers (Windows)
1. Install / update the agent to 9.2.1 on **every** domain controller (Agents → Installation →
   Windows). The installer registers the service as **LOCAL SYSTEM** — that account reads the
   Security log and queries the directory; no stored domain credentials. The agent detects the
   DC role itself (`Win32_ComputerSystem.DomainRole` 4/5) and prints
   `[ad] domain controller of <domain>: Security log + directory snapshot` at start.
2. On the **Default Domain Controllers Policy** (Advanced Audit Policy Configuration) enable
   Success + Failure for: Account Logon (Credential Validation, Kerberos Authentication Service,
   Kerberos Service Ticket Operations), Account Management (User / Computer / Security Group
   Management), Logon/Logoff (Logon, Account Lockout, Special Logon), Policy Change (Audit Policy
   Change, Authentication Policy Change), **DS Access → Directory Service Changes** (GPO changes
   5136/5137/5141 and object changes need it) and Directory Service Access (DCSync detection via
   4662 — add a SACL for *Replicating Directory Changes* on the domain object if it is not there).
3. Optional: a **member server** can send the directory snapshot instead of / in addition to the
   DCs. Install RSAT (`Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0`)
   and set `AD_MONITOR=1` in the agent's `.env`. Without RSAT the agent uses ADSI
   (System.DirectoryServices): users, computers, groups, trusts, GPO list and krbtgt age come
   through; replication metadata, fine-grained policies and GPO versions need RSAT.
4. The first snapshot is sent two minutes after start (**Scan now** on the page forces one). The
   snapshot runs PowerShell at BELOW_NORMAL priority; on a 100 000-user forest the user list is
   capped at 20 000 (counts stay complete).

### Linux hosts
1. Update the Linux agents to 9.2.1 (the `linux_agent` build, glibc 2.17). They must run as
   **root** to read `/etc/shadow` (password aging), `/var/log/btmp` (failed logins) and other
   users' `authorized_keys`; without root the snapshot says what it could not read.
2. Nothing else: the collector finds `/var/log/secure` (RHEL) or `/var/log/auth.log` (Debian), or
   `journalctl -o json -f` on auth/authpriv when neither exists. `watchdog` (already in the agent
   requirements) gives instant config-change detection; otherwise the files are re-hashed every
   60 s.

### Entra ID (Microsoft Entra admin center)
1. **App registrations → New registration** (single tenant), then **Certificates & secrets →
   New client secret** (note the value once).
2. **API permissions → Microsoft Graph → Application permissions**, then **Grant admin consent**:

   | Permission | Needed for |
   |---|---|
   | `AuditLog.Read.All` (required) | sign-in logs, directory audit logs, MFA registration report |
   | `Directory.Read.All` (required) | organization, directory roles and members, users |
   | `IdentityRiskEvent.Read.All` (required) | risk detections (impossible travel, anonymous IP, password spray, leaked credentials …) |
   | `IdentityRiskyUser.Read.All` (optional) | risky users |
   | `Policy.Read.All` (optional) | Conditional Access policies (ENTRA-CA-POLICY-CHANGE between syncs) |
   | `RoleManagement.Read.Directory` (optional) | PIM eligible assignments |

   Risk detections, risky users and the MFA registration report need a Microsoft Entra ID P1/P2
   licence in the tenant; without it those calls answer 403/402 and the connector reports them as
   "not readable" while sign-ins, audits and roles keep working.
3. **Identity → Entra ID → Add connector**: tenant id (directory id or `*.onmicrosoft.com`),
   application (client) id, client secret, sync interval. **Test** touches every permission and
   lists which ones answered; **Sync now** runs the first sync (sign-ins of the last 24 h by
   default, `signin_hours` in the connector options).

## Detection rules (Administration → Policies → Detection rules; parameters editable)

| Rule | Severity | Fires on |
|---|---|---|
| AD-PRIV-GROUP-CHANGE | 5 | member added / removed in a privileged group (4728/4729/4732/4733/4756/4757, matched by RID) |
| AD-NEW-ADMIN | 5 | a privileged group grew between two snapshots (even when the log missed it) |
| AD-DCSYNC | 5 | DS-Replication-Get-Changes* by a non-DC account (4662) |
| AD-AUDIT-TAMPER | 5 | Security log cleared (1102), audit subcategory removed (4719), DSRM password set (4794) |
| AD-PASSWORD-SPRAY | 4 | one source, ≥ 20 accounts with Kerberos / NTLM failures in 15 min |
| AD-BRUTE-FORCE | 4 | ≥ 15 failures for one account in 10 min |
| AD-LOCKOUT-BURST | 4 | ≥ 5 lockouts (4740) in 15 min |
| AD-REPLICATION-FAIL | 4 | a partner with consecutive failures, last success older than 2 h, or a failed dcdiag test |
| AD-KERBEROS-PREAUTH-BURST | 3 | ≥ 30 × 4771 from one source in 10 min |
| AD-GPO-CHANGE | 3 | groupPolicyContainer modified / created / deleted, or a GPO modified between snapshots |
| AD-STALE-PRIVILEGED | 3 | privileged accounts without a logon for 90 d or with a password older than a year (daily) |
| PAM-UID0-ADDED | 5 | a second UID-0 account |
| PAM-SUDOERS-CHANGE | 4 | new sudo grant (NOPASSWD = critical) or new wheel / sudo / admin member |
| PAM-ROOT-NEW-SOURCE | 4 | root login from an IP not seen as root on the host in 30 d |
| PAM-BRUTE-FORCE | 4 | ≥ 20 failures on one facility from one source in 10 min |
| PAM-CONFIG-CHANGE | 3 | `/etc/pam.d`, `/etc/security`, `login.defs`, sudoers changed (diff attached) |
| PAM-SSH-KEY-ADDED | 3 | new authorized_keys entry |
| PAM-OFFHOURS-ADMIN | 3 | sudo / su to root or root login outside 08–20 (`timezone`, optional weekends) |
| ENTRA-NEW-GLOBAL-ADMIN | 5 | Global / Privileged Role / Security Administrator gained a member (sync diff or audit) |
| ENTRA-RISKY-SIGNIN | 4 | sign-in rated medium / high by Entra ID Protection, or a user at risk |
| ENTRA-IMPOSSIBLE-TRAVEL | 4 | impossibleTravel / unlikelyTravel risk detection (Graph's own detection) |
| ENTRA-CA-POLICY-CHANGE | 4 | Conditional Access policy added / updated / deleted |
| ENTRA-LEGACY-AUTH | 3 | successful sign-in with IMAP / POP / SMTP / MAPI / ActiveSync / other legacy clients |

## API (see API-REFERENCE.md)
`/api/v1/identity/summary`, `/identity/ad/overview|events|objects|inventories`, `/identity/entity/{name}`,
`POST /identity/ad/action`, `POST /identity/scan`, `/identity/pam/overview|events|inventory/{agent}`,
`/identity/entra/connectors` (+ `/test`, `/sync`), `/identity/entra/overview|signins|audit`,
`/identity/rules`, `/identity/report` and `/identity/report.pdf`. Agent commands: `ad_snapshot`,
`ad_disable_user`, `ad_enable_user`, `ad_unlock_user`, `ad_reset_password`, `pam_snapshot`,
`identity_status`.

## Limits
* Built and tested in a sandbox without a Windows domain, a Linux fleet or an Entra tenant: the
  Windows parsers run on Microsoft's documented event XML / cmdlet JSON shapes, the PAM parsers on
  real log lines of RHEL / Debian hosts, the Graph client on a fake service (paging, throttling,
  permissions). Please run the first snapshot on one DC and one Linux host and send the agent log
  (`[ad] …`, `[pam] …` lines) if anything is reported as unreadable.
* The "logons per DC" chart uses the 4624/4625 stream of the existing auth collector plus the
  Kerberos / NTLM events; a DC whose agent is older than 9.2.1 shows no logons.
* `ad_reset_password` sends the new password to the DC agent over the MQTT channel (TLS when the
  broker is configured with it, as the installer does); the password is never logged or returned.
